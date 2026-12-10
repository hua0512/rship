//! Single-shot, sequential resumable, and parallel multipart upload state machines.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::task::{JoinError, JoinSet};
use tracing::debug;

use crate::adaptive::{FalconController, TransferLane};
use crate::backend::{
    BackendPath, ChunkUpload, CompletedPart, ReconcileOutcome, StorageBackend, UploadInit,
    UploadProgress, UploadSessionInit,
};
use crate::bandwidth::BandwidthLimiter;
use crate::buffer::BufferPool;
use crate::chunking::part_byte_range;
use crate::clock::Clock;
use crate::error::{Error, ErrorKind, Result, RetryClass};
use crate::progress::{ActiveTransferGuard, TransferProgress};
use crate::source::{
    ByteStream, DataSource, RemoteRangeReadable, SeekableSource, bounded_range_stream,
};
use crate::state::{DstPrecondition, JournalStore, OperationRecord, OperationState, SourceVersion};
use crate::types::{ByteRange, Entry};

use super::task::{TransferCtx, cancelled, unless_cancelled};
use super::verify::{PartCrcs, SequentialVerifier, new_failure_slot, take_failure};
use super::{
    BackoffJitter, CancelFlag, EngineConfig, MAX_NO_PROGRESS_LOOPS, RetryQuota, backoff_sleep,
    is_retryable, verify_source_unchanged,
};

/// The source file an upload reads: its listing entry and full path, the version the
/// transfer was planned against, and the `--strict-source` snapshot when one was taken.
#[derive(Clone, Copy)]
pub(super) struct UploadSource<'a> {
    pub(super) entry: &'a Entry,
    pub(super) path: &'a BackendPath,
    pub(super) expected: &'a SourceVersion,
    pub(super) snapshot: Option<&'a Arc<dyn SeekableSource>>,
}

impl UploadSource<'_> {
    /// Freshness re-checks are pointless on a frozen snapshot, and on an ETag-pinned read
    /// unless the source is deleted afterwards (`move`).
    fn skips_freshness_checks(&self, ctx: &TransferCtx<'_>) -> bool {
        let version_pinned = ctx.src_caps.supports_version_pinned_read && self.entry.etag.is_some();
        self.snapshot.is_some() || (version_pinned && !ctx.cfg.delete_source_after_transfer)
    }

    fn body_source<'a>(&'a self, ctx: &'a TransferCtx<'_>) -> BodySource<'a> {
        BodySource {
            src: ctx.src,
            entry: self.entry,
            path: self.path,
            snapshot: self.snapshot,
            pool: ctx.pool,
        }
    }

    async fn verify_unchanged(&self, ctx: &TransferCtx<'_>) -> Result<()> {
        verify_source_unchanged(ctx.src, self.path, self.expected).await
    }
}

/// Where a body is read from: the source entry on its backend, or the `--strict-source`
/// snapshot of it.
#[derive(Clone, Copy)]
pub(super) struct BodySource<'a> {
    pub(super) src: &'a Arc<dyn StorageBackend>,
    pub(super) entry: &'a Entry,
    pub(super) path: &'a BackendPath,
    pub(super) snapshot: Option<&'a Arc<dyn SeekableSource>>,
    pub(super) pool: &'a BufferPool,
}

/// Wrappers applied to a body read from the source, innermost first: `--bwlimit` pacing,
/// then progress accounting (per-slot when the file has a progress slot), then Falcon byte
/// accounting.
#[derive(Clone, Copy)]
pub(super) struct BodyHooks<'a> {
    pub(super) cancel: &'a CancelFlag,
    pub(super) bwlimit: Option<&'a Arc<BandwidthLimiter>>,
    pub(super) progress: Option<&'a Arc<TransferProgress>>,
    pub(super) slot_guard: Option<&'a ActiveTransferGuard>,
    pub(super) falcon: Option<(&'a Arc<FalconController>, TransferLane)>,
}

impl<'a> BodyHooks<'a> {
    /// Pacing only (no progress or Falcon accounting).
    pub(super) fn paced(
        cancel: &'a CancelFlag,
        bwlimit: Option<&'a Arc<BandwidthLimiter>>,
    ) -> Self {
        Self {
            cancel,
            bwlimit,
            progress: None,
            slot_guard: None,
            falcon: None,
        }
    }

    fn apply(&self, mut stream: ByteStream) -> ByteStream {
        if let Some(lim) = self.bwlimit {
            stream = lim.wrap_stream(stream, self.cancel.clone());
        }
        if let Some(guard) = self.slot_guard {
            stream = guard.track_stream(stream);
        } else if let Some(prog) = self.progress {
            stream = prog.track_stream(stream);
        }
        if let Some((fc, lane)) = self.falcon {
            stream = fc.track_stream(lane, stream);
        }
        stream
    }
}

/// Open `range` of the source as a body stream wrapped in `hooks`. An empty range is an
/// empty, unwrapped stream.
pub(super) async fn open_range_body(
    from: BodySource<'_>,
    range: ByteRange,
    hooks: BodyHooks<'_>,
) -> Result<ByteStream> {
    let ByteRange { offset, len } = range;
    if len == 0 {
        return Ok(Box::pin(futures::stream::empty()));
    }
    let stream = if let Some(snap) = from.snapshot {
        bounded_range_stream(snap.clone(), offset, len, from.pool.clone())
    } else {
        let ds = from
            .src
            .open_read_entry(from.entry, from.path, Some(range))
            .await?;
        match ds {
            DataSource::LocalSeekable(seekable) => {
                bounded_range_stream(seekable, offset, len, from.pool.clone())
            }
            DataSource::RemoteRangeReadable(remote) => remote.open_range(range).await?,
            DataSource::SequentialStream { stream, .. } => stream,
        }
    };
    Ok(hooks.apply(stream))
}

/// Tell Falcon about a throttling response so it can lower the lane's concurrency.
fn note_throttle(e: &Error, falcon: Option<(&Arc<FalconController>, TransferLane)>) {
    if e.retry == RetryClass::Throttled
        && let Some((fc, lane)) = falcon
    {
        fc.record_throttle(lane);
    }
}

/// Retry budget of one request loop: the run's retry settings and quota, and the retries
/// taken since the last success. Owned so spawned part tasks can carry a copy.
#[derive(Clone)]
struct Retries {
    max_retries: u32,
    base_delay: Duration,
    max_delay: Duration,
    jitter: Arc<BackoffJitter>,
    quota: Arc<dyn RetryQuota>,
    attempt: u32,
    last_was_timeout: bool,
}

impl Retries {
    fn new(cfg: &EngineConfig, quota: &Arc<dyn RetryQuota>) -> Self {
        Self {
            max_retries: cfg.max_retries,
            base_delay: cfg.base_retry_delay,
            max_delay: cfg.max_retry_delay,
            jitter: cfg.jitter(),
            quota: quota.clone(),
            attempt: 0,
            last_was_timeout: false,
        }
    }

    /// Whether `e` is worth another try: a retryable class with retries left.
    fn allows(&self, e: &Error) -> bool {
        is_retryable(e) && self.attempt < self.max_retries
    }

    /// Refund the retry quota for a success.
    fn record_success(&self) {
        self.quota
            .record_success(self.attempt > 0, self.last_was_timeout);
    }

    /// Start counting afresh after a success.
    fn reset(&mut self) {
        self.attempt = 0;
        self.last_was_timeout = false;
    }

    /// Spend one retry on `e`: draw from the retry quota (failing with `e` when it is empty)
    /// and sleep the backoff.
    async fn back_off(
        &mut self,
        e: Error,
        clock: &Arc<dyn Clock>,
        cancel: &CancelFlag,
    ) -> Result<()> {
        let is_timeout = e.kind == ErrorKind::Timeout;
        if !self.quota.try_acquire(is_timeout) {
            return Err(e);
        }
        self.last_was_timeout = is_timeout;
        self.attempt += 1;
        backoff_sleep(
            &e,
            self.attempt,
            self.base_delay,
            self.max_delay,
            &self.jitter,
            clock,
            cancel,
        )
        .await
    }
}

/// Record a freshly opened upload session in `op` (the caller journals it).
fn adopt_session(op: &mut OperationRecord, opened: UploadSessionInit, now: i64) {
    op.session_token = Some(opened.session_token);
    op.backend_meta = opened.backend_meta;
    op.remote_op_id = opened.remote_op_id;
    op.expires_at = opened.expires_at_unix_secs;
    op.state = OperationState::Active;
    op.updated_at = now;
}

/// The source changed under an open session: abort the session and retire its op.
async fn abandon_session(ctx: &TransferCtx<'_>, op: &OperationRecord) -> Result<()> {
    let _ = ctx.dst.abort_upload(op).await;
    ctx.journal.delete_operation(&op.op_id).await
}

/// Pre-commit source freshness re-check for a session whose bytes are all uploaded.
/// Returns whether the source was verified (`false` when the check is skipped); a changed
/// source abandons the session.
async fn verify_fresh_before_finish(
    ctx: &TransferCtx<'_>,
    source: &UploadSource<'_>,
    op: &OperationRecord,
    skip_freshness: bool,
) -> Result<bool> {
    if skip_freshness {
        return Ok(false);
    }
    if let Err(e) = source.verify_unchanged(ctx).await {
        abandon_session(ctx, op).await?;
        return Err(e);
    }
    Ok(true)
}

/// Upload the whole file in one request. Returns the committed entry and whether the source
/// was verified unchanged after it was read.
pub(super) async fn run_single_shot(
    ctx: &TransferCtx<'_>,
    source: UploadSource<'_>,
    op: &mut OperationRecord,
    init: &UploadInit,
    persist_op: bool,
) -> Result<(Entry, bool)> {
    let atomic_single = ctx.src_caps.supports_atomic_single_read;
    let version_pinned = ctx.src_caps.supports_version_pinned_read && source.entry.etag.is_some();
    let skip_pre_read_first =
        atomic_single || version_pinned || matches!(init.precondition, DstPrecondition::Absent);
    let mut retries = Retries::new(ctx.cfg, ctx.retry_quota);
    loop {
        if ctx.cancel.is_cancelled() {
            return Err(cancelled());
        }
        // On attempt 0, skip the redundant pre-read `stat` when creating a new file (`Absent`),
        // when the source returns an atomic single-GET snapshot (S3/Swift/GCS/Azure/GDrive/
        // OneDrive/Dropbox), or when reads are ETag-pinned (`If-Match`).
        if source.snapshot.is_none() && (retries.attempt > 0 || !skip_pre_read_first) {
            source.verify_unchanged(ctx).await?;
        }

        // Record `Completing` intent BEFORE issuing single-shot write when journaling is active.
        if persist_op && (op.state != OperationState::Completing || retries.attempt > 0) {
            ctx.journal_state(op, OperationState::Completing).await?;
        }

        let stream = open_range_body(
            source.body_source(ctx),
            ByteRange {
                offset: 0,
                len: init.total_size,
            },
            ctx.body_hooks(),
        )
        .await?;
        let put_res = unless_cancelled(ctx.cancel, ctx.dst.put_single_shot(init, stream)).await?;
        match put_res {
            Ok(entry) => {
                retries.record_success();
                // Post-read freshness verification: skip when reading a frozen `--strict-source`
                // snapshot OR when the single-GET source read is an atomic snapshot (or ETag-
                // pinned). For `move` (`delete_source_after_transfer`), returning
                // `verified_fresh = false` ensures `finish_committed_transfer` still runs
                // `verify_source_unchanged` right before `src.delete()`.
                let verified_fresh =
                    if source.snapshot.is_none() && !(atomic_single || version_pinned) {
                        source.verify_unchanged(ctx).await?;
                        true
                    } else {
                        false
                    };
                return Ok((entry, verified_fresh));
            }
            // `RetryClass::Integrity` (checksum mismatch) is deliberately NOT retryable here:
            // the object may be committed with wrong bytes, and reconcile only matches op id
            // and size. The caller discards the attempt and restarts from scratch.
            Err(e) if retries.allows(&e) => {
                note_throttle(&e, ctx.falcon);
                // Check if write actually committed before retrying!
                if let Ok(ReconcileOutcome::Committed(entry)) =
                    ctx.dst.reconcile_operation(op).await
                {
                    retries.record_success();
                    return Ok((entry, false));
                }
                retries.back_off(e, ctx.clock, ctx.cancel).await?;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Upload the file as consecutive chunks of one resumable session, resuming at the offset the
/// server confirms and reopening the session when the server loses it.
pub(super) async fn run_sequential_resumable(
    ctx: &TransferCtx<'_>,
    source: UploadSource<'_>,
    op: &mut OperationRecord,
    init: &UploadInit,
) -> Result<(Entry, bool)> {
    let mut upload = SequentialUpload {
        ctx,
        skip_freshness: source.skips_freshness_checks(ctx),
        source,
        op,
        init,
        session_restarts: 0,
    };
    loop {
        if ctx.cancel.is_cancelled() {
            return Err(cancelled());
        }
        let offset = match upload.open_or_resume().await? {
            SessionStart::At(offset) => offset,
            SessionStart::Committed(entry) => return Ok((entry, false)),
            SessionStart::Restart => continue,
        };
        match upload.send_chunks(offset).await? {
            ChunkRun::AllSent => return upload.finish().await,
            ChunkRun::Committed(entry, verified_fresh) => return Ok((entry, verified_fresh)),
            ChunkRun::Restart => continue,
        }
    }
}

/// Where a sequential session (re)starts.
enum SessionStart {
    /// Upload from this plaintext offset.
    At(u64),
    /// The upload already completed on the server.
    Committed(Entry),
    /// The session was lost and journaled for reopening.
    Restart,
}

/// How a run of chunk uploads ended.
enum ChunkRun {
    /// Every byte was sent; the session still needs `finish_upload`.
    AllSent,
    /// The upload committed (with whether the source was verified fresh afterwards).
    Committed(Entry, bool),
    /// The session was lost and journaled for reopening.
    Restart,
}

/// Where the server's progress says a retried sequential upload continues.
enum Recovery {
    /// Continue from this offset.
    Offset(u64),
    /// The progress query failed: retry from the current offset.
    KeepOffset,
    Committed(Entry),
    Restart,
}

/// One sequential resumable upload: the journal record it advances and the session restarts
/// it has spent.
struct SequentialUpload<'c, 'a> {
    ctx: &'c TransferCtx<'a>,
    source: UploadSource<'c>,
    op: &'c mut OperationRecord,
    init: &'c UploadInit,
    skip_freshness: bool,
    session_restarts: u32,
}

impl SequentialUpload<'_, '_> {
    /// Open the session if needed, or query existing session progress.
    async fn open_or_resume(&mut self) -> Result<SessionStart> {
        let (ctx, total_size) = (self.ctx, self.init.total_size);
        if self.op.session_token.is_none() {
            let opened = unless_cancelled(ctx.cancel, ctx.dst.begin_upload(self.init)).await??;
            adopt_session(self.op, opened, ctx.clock.now_unix_secs());
            self.op.confirmed_offset = 0;
            ctx.journal.put_operation(self.op).await?;
            return Ok(SessionStart::At(0));
        }
        let progress = unless_cancelled(ctx.cancel, ctx.dst.query_upload(self.op)).await??;
        match progress {
            UploadProgress::AlreadyCompleted(entry) => Ok(SessionStart::Committed(entry)),
            UploadProgress::SequentialOffset(off) => {
                if off > total_size {
                    return Err(Error::protocol(format!(
                        "server reported offset {off} > total_size {total_size}"
                    )));
                }
                self.op.confirmed_offset = off;
                if off < total_size {
                    self.op.state = OperationState::Active;
                }
                self.op.updated_at = ctx.clock.now_unix_secs();
                ctx.journal.put_operation(self.op).await?;
                Ok(SessionStart::At(off))
            }
            UploadProgress::Expired => {
                match self
                    .reconcile_or_restart(|| {
                        Error::session_expired("resumable session expired repeatedly")
                    })
                    .await?
                {
                    Some(entry) => Ok(SessionStart::Committed(entry)),
                    None => Ok(SessionStart::Restart),
                }
            }
            UploadProgress::CompletedParts(_) => Err(Error::protocol(
                "sequential backend returned CompletedParts progress",
            )),
        }
    }

    /// The server lost the session: accept the upload if it committed after all, otherwise
    /// count a session restart (failing with `exhausted()` past `max_retries`) and journal the
    /// op for a fresh session.
    async fn reconcile_or_restart(
        &mut self,
        exhausted: impl FnOnce() -> Error,
    ) -> Result<Option<Entry>> {
        let ctx = self.ctx;
        if let ReconcileOutcome::Committed(entry) = ctx.dst.reconcile_operation(self.op).await? {
            return Ok(Some(entry));
        }
        self.session_restarts += 1;
        if self.session_restarts > ctx.cfg.max_retries {
            return Err(exhausted());
        }
        self.op.session_token = None;
        self.op.confirmed_offset = 0;
        self.op.state = OperationState::Intent;
        ctx.journal.put_operation(self.op).await?;
        Ok(None)
    }

    /// Upload chunks from `offset` until every byte is sent, the server reports the upload
    /// complete, or the session is lost.
    async fn send_chunks(&mut self, mut offset: u64) -> Result<ChunkRun> {
        let ctx = self.ctx;
        let total_size = self.init.total_size;
        let mut no_progress_count = 0u32;
        let mut retries = Retries::new(ctx.cfg, ctx.retry_quota);
        // Whole-object verification of the ranged chunk reads (see `engine::verify`).
        let verifier = if self.source.snapshot.is_none() && offset == 0 {
            SequentialVerifier::for_entry(self.source.entry, total_size)
        } else {
            None
        };
        let verify_failure = new_failure_slot();
        let shared_remote = self.open_shared_remote(offset).await;

        while offset < total_size {
            if ctx.cancel.is_cancelled() {
                return Err(cancelled());
            }

            let remaining = total_size - offset;
            let len = remaining.min(self.op.planned_chunk_size);
            let is_final = offset + len == total_size;
            let part_number = (offset / self.op.planned_chunk_size) as u32 + 1;

            // Pre-final-commit source freshness re-check + `Completing` intent!
            if is_final {
                if !self.skip_freshness {
                    self.source.verify_unchanged(ctx).await.inspect_err(|_| {
                        debug!(path = %self.op.dst_nfc_path, "source mutated before final chunk; aborting session");
                    })?;
                }
                ctx.journal_state(self.op, OperationState::Completing)
                    .await?;
            }

            let body = self
                .open_chunk_body(shared_remote.as_ref(), offset, len)
                .await?;
            let body = match &verifier {
                Some(v) => v.wrap(offset, len, body, verify_failure.clone()),
                None => body,
            };
            let chunk = ChunkUpload {
                part_number,
                offset,
                len,
                total_size,
                body,
            };

            let chunk_res =
                unless_cancelled(ctx.cancel, ctx.dst.upload_chunk(self.op, chunk)).await?;
            if let Some(e) = take_failure(&verify_failure) {
                return Err(e);
            }
            match chunk_res {
                Ok(ack) => {
                    retries.record_success();
                    retries.reset();
                    if let Some(entry) = ack.completed {
                        // Final check that source didn't mutate during the final chunk read!
                        let verified_fresh = if !self.skip_freshness {
                            self.source.verify_unchanged(ctx).await?;
                            true
                        } else {
                            false
                        };
                        return Ok(ChunkRun::Committed(entry, verified_fresh));
                    }
                    let next = ack.next_offset.unwrap_or(offset + len);
                    if next <= offset {
                        no_progress_count += 1;
                        if no_progress_count >= MAX_NO_PROGRESS_LOOPS {
                            return Err(Error::protocol(format!(
                                "no upload progress after {no_progress_count} consecutive chunks at offset {offset}"
                            )));
                        }
                    } else {
                        no_progress_count = 0;
                    }
                    offset = next;
                    self.op.confirmed_offset = offset;
                    self.op.updated_at = ctx.clock.now_unix_secs();
                    ctx.journal.put_operation(self.op).await?;
                }
                Err(e) if e.retry == RetryClass::SourceMutated => {
                    abandon_session(ctx, self.op).await?;
                    return Err(e);
                }
                Err(e) if e.retry == RetryClass::SessionExpired => {
                    return Ok(match self.reconcile_or_restart(|| e).await? {
                        Some(entry) => ChunkRun::Committed(entry, false),
                        None => ChunkRun::Restart,
                    });
                }
                Err(e) if retries.allows(&e) => {
                    note_throttle(&e, ctx.falcon);
                    retries.back_off(e, ctx.clock, ctx.cancel).await?;
                    match self.query_offset_after_retry(&retries).await? {
                        Recovery::Offset(server_off) => offset = server_off,
                        Recovery::KeepOffset => {}
                        Recovery::Committed(entry) => return Ok(ChunkRun::Committed(entry, false)),
                        Recovery::Restart => return Ok(ChunkRun::Restart),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(ChunkRun::AllSent)
    }

    /// Reuse `RemoteRangeReadable` handles (e.g. cloud-to-cloud or `crypt` sources) across
    /// sequential chunks to avoid repeating remote `stat`/header RPCs per chunk, while
    /// re-opening `LocalSeekable` paths per 256 MiB chunk (~3 µs) to detect live path swaps.
    async fn open_shared_remote(&self, offset: u64) -> Option<Arc<dyn RemoteRangeReadable>> {
        let ctx = self.ctx;
        if self.source.snapshot.is_none()
            && offset < self.init.total_size
            && ctx.src.capabilities().supports_range_read
            && !ctx.src_caps.io_profile.local_seekable_reads
        {
            match ctx
                .src
                .open_read_entry(self.source.entry, self.source.path, None)
                .await
            {
                Ok(DataSource::RemoteRangeReadable(r)) => Some(r),
                _ => None,
            }
        } else {
            None
        }
    }

    async fn open_chunk_body(
        &self,
        shared_remote: Option<&Arc<dyn RemoteRangeReadable>>,
        offset: u64,
        len: u64,
    ) -> Result<ByteStream> {
        let range = ByteRange { offset, len };
        match shared_remote {
            Some(remote) => Ok(self.ctx.body_hooks().apply(remote.open_range(range).await?)),
            None => {
                open_range_body(
                    self.source.body_source(self.ctx),
                    range,
                    self.ctx.body_hooks(),
                )
                .await
            }
        }
    }

    /// After a retryable chunk failure and its backoff, query the exact server offset before
    /// re-issuing the chunk (GDrive `308` rule!).
    async fn query_offset_after_retry(&mut self, retries: &Retries) -> Result<Recovery> {
        let ctx = self.ctx;
        match ctx.dst.query_upload(self.op).await {
            Ok(UploadProgress::AlreadyCompleted(entry)) => {
                retries.record_success();
                Ok(Recovery::Committed(entry))
            }
            Ok(UploadProgress::SequentialOffset(server_off)) => {
                if server_off > self.init.total_size {
                    return Err(Error::protocol("server offset exceeds file size"));
                }
                self.op.confirmed_offset = server_off;
                ctx.journal_state(self.op, OperationState::Active).await?;
                Ok(Recovery::Offset(server_off))
            }
            Ok(UploadProgress::Expired) => {
                match self
                    .reconcile_or_restart(|| {
                        Error::session_expired("session expired during recovery")
                    })
                    .await?
                {
                    Some(entry) => {
                        retries.record_success();
                        Ok(Recovery::Committed(entry))
                    }
                    None => Ok(Recovery::Restart),
                }
            }
            Ok(UploadProgress::CompletedParts(_)) => {
                Err(Error::protocol("unexpected CompletedParts response"))
            }
            // Keep current offset and let retry loop try again.
            Err(_) => Ok(Recovery::KeepOffset),
        }
    }

    /// All bytes uploaded; verify source unchanged before calling `finish_upload`.
    async fn finish(&mut self) -> Result<(Entry, bool)> {
        let ctx = self.ctx;
        let verified_fresh =
            verify_fresh_before_finish(ctx, &self.source, self.op, self.skip_freshness).await?;
        ctx.journal_state(self.op, OperationState::Completing)
            .await?;
        let entry = unless_cancelled(ctx.cancel, ctx.dst.finish_upload(self.op, &[])).await??;
        Ok((entry, verified_fresh))
    }
}

/// Upload the file as parts of one multipart session, several at a time, keeping a durable
/// manifest of acknowledged parts so a resumed session re-sends only what the server lacks.
pub(super) async fn run_parallel_multipart(
    ctx: &TransferCtx<'_>,
    source: UploadSource<'_>,
    op: &mut OperationRecord,
    init: &UploadInit,
) -> Result<(Entry, bool)> {
    let skip_freshness = source.skips_freshness_checks(ctx);
    let chunk_size = op.planned_chunk_size;
    let total_parts = init.total_size.div_ceil(chunk_size) as u32;

    let mut session_restarts = 0u32;
    loop {
        if ctx.cancel.is_cancelled() {
            return Err(cancelled());
        }

        let verified_parts =
            match open_or_resume_multipart(ctx, op, init, &mut session_restarts).await? {
                MultipartStart::Parts(parts) => parts,
                MultipartStart::Committed(entry) => return Ok((entry, false)),
                MultipartStart::Restart => continue,
            };

        // Upload missing parts with bounded `part_concurrency` and fail-fast cancellation.
        let missing: Vec<u32> = (1..=total_parts)
            .filter(|pn| !verified_parts.contains_key(pn))
            .collect();
        // Whole-object CRC-32C over per-part CRCs, only when this process streams every part.
        let part_crcs = if source.snapshot.is_none() && verified_parts.is_empty() {
            PartCrcs::for_entry(source.entry)
        } else {
            None
        };
        let (shared_remote, shared_local) =
            open_shared_part_source(ctx, &source, missing.is_empty()).await;
        let max_conc = part_concurrency(ctx, total_parts);
        let uploader = Arc::new(PartUploader {
            src: ctx.src.clone(),
            dst: ctx.dst.clone(),
            journal: ctx.journal.clone(),
            pool: ctx.pool.clone(),
            clock: ctx.clock.clone(),
            cancel: ctx.cancel.clone(),
            bwlimit: ctx.bwlimit.cloned(),
            progress: ctx.progress.cloned(),
            slot_counter: ctx.slot_guard.map(ActiveTransferGuard::slot_counter),
            falcon: ctx.falcon.map(|(fc, lane)| (fc.clone(), lane)),
            retries: Retries::new(ctx.cfg, ctx.retry_quota),
            part_crcs: part_crcs.clone(),
            read_from: source.snapshot.cloned().or(shared_local),
            shared_remote,
            src_entry: source.entry.clone(),
            src_path: source.path.clone(),
            op: op.clone(),
            completed: Mutex::new(verified_parts),
            total_size: init.total_size,
            chunk_size,
        });

        if let Some(e) = upload_missing_parts(ctx, &uploader, missing, max_conc).await {
            if e.retry == RetryClass::SessionExpired && session_restarts < ctx.cfg.max_retries {
                session_restarts += 1;
                restart_multipart_session(ctx, op).await?;
                continue;
            }
            if e.retry == RetryClass::SourceMutated {
                abandon_session(ctx, op).await?;
            }
            return Err(e);
        }

        // Pre-commit whole-object check of the ranged part reads (integrity errors make the
        // caller abort this session and restart the transfer from scratch).
        if let Some(pc) = &part_crcs {
            pc.verify(total_parts)?;
        }

        // Pre-commit source freshness re-check!
        let verified_fresh = verify_fresh_before_finish(ctx, &source, op, skip_freshness).await?;

        let mut parts: Vec<CompletedPart> =
            uploader.completed.lock().await.values().cloned().collect();
        parts.sort_by_key(|p| p.part_number);

        ctx.journal_state(op, OperationState::Completing).await?;

        let finish_res = unless_cancelled(ctx.cancel, ctx.dst.finish_upload(op, &parts)).await?;
        return match finish_res {
            Ok(entry) => Ok((entry, verified_fresh)),
            Err(e) if e.retry == RetryClass::SessionExpired => {
                if let ReconcileOutcome::Committed(entry) = ctx.dst.reconcile_operation(op).await? {
                    return Ok((entry, false));
                }
                Err(e)
            }
            Err(e) => Err(e),
        };
    }
}

/// Where a multipart session (re)starts.
enum MultipartStart {
    /// Parts the server holds that this source version provably uploaded.
    Parts(HashMap<u32, CompletedPart>),
    /// The upload already completed on the server.
    Committed(Entry),
    /// The session was unusable and has been journaled for reopening.
    Restart,
}

/// Journal `op` for a fresh multipart session.
async fn restart_multipart_session(ctx: &TransferCtx<'_>, op: &mut OperationRecord) -> Result<()> {
    op.session_token = None;
    op.state = OperationState::Intent;
    ctx.journal.put_operation(op).await
}

/// Open the session if needed, or reconcile the local durable manifest against the
/// server's `ListParts` to find the parts that need not be sent again.
async fn open_or_resume_multipart(
    ctx: &TransferCtx<'_>,
    op: &mut OperationRecord,
    init: &UploadInit,
    session_restarts: &mut u32,
) -> Result<MultipartStart> {
    if op.session_token.is_none() {
        let opened = unless_cancelled(ctx.cancel, ctx.dst.begin_upload(init)).await??;
        adopt_session(op, opened, ctx.clock.now_unix_secs());
        ctx.journal.put_operation(op).await?;
        return Ok(MultipartStart::Parts(HashMap::new()));
    }

    // Reconcile local durable manifest against server `ListParts`!
    let local_parts: HashMap<u32, CompletedPart> = ctx
        .journal
        .list_parts(&op.op_id)
        .await?
        .into_iter()
        .map(|p| (p.part_number, p))
        .collect();

    let progress = unless_cancelled(ctx.cancel, ctx.dst.query_upload(op)).await??;
    match progress {
        UploadProgress::AlreadyCompleted(entry) => Ok(MultipartStart::Committed(entry)),
        UploadProgress::CompletedParts(server_parts) => {
            let mut verified_parts = HashMap::new();
            for sp in server_parts {
                let Ok((_, expected_len)) =
                    part_byte_range(init.total_size, op.planned_chunk_size, sp.part_number)
                else {
                    // Server has geometry incompatible with locked `chunk_size` -> restart!
                    let _ = ctx.dst.abort_upload(op).await;
                    restart_multipart_session(ctx, op).await?;
                    return Ok(MultipartStart::Restart);
                };
                // Only trust a server part if its size matches expected geometry AND
                // our local durable manifest proves we uploaded that exact ETag from this source version.
                if sp.length == expected_len
                    && local_parts
                        .get(&sp.part_number)
                        .is_some_and(|lp| lp.etag == sp.etag && lp.length == expected_len)
                {
                    verified_parts.insert(sp.part_number, sp);
                }
            }
            Ok(MultipartStart::Parts(verified_parts))
        }
        UploadProgress::Expired => {
            if let ReconcileOutcome::Committed(entry) = ctx.dst.reconcile_operation(op).await? {
                return Ok(MultipartStart::Committed(entry));
            }
            *session_restarts += 1;
            if *session_restarts > ctx.cfg.max_retries {
                return Err(Error::session_expired(
                    "multipart session expired repeatedly",
                ));
            }
            restart_multipart_session(ctx, op).await?;
            Ok(MultipartStart::Restart)
        }
        UploadProgress::SequentialOffset(_) => Err(Error::protocol(
            "parallel backend returned SequentialOffset",
        )),
    }
}

/// Open the source handle ONCE before fanning out parallel parts:
/// - Remote range-readable sources avoid repeating `stat` or encrypted header fetches.
/// - Local seekable sources share ONE `LocalSeekableFile` across all parts (zero per-part open/stat).
async fn open_shared_part_source(
    ctx: &TransferCtx<'_>,
    source: &UploadSource<'_>,
    nothing_missing: bool,
) -> (
    Option<Arc<dyn RemoteRangeReadable>>,
    Option<Arc<dyn SeekableSource>>,
) {
    if source.snapshot.is_some() || nothing_missing || !ctx.src.capabilities().supports_range_read {
        return (None, None);
    }
    match ctx
        .src
        .open_read_entry(source.entry, source.path, None)
        .await
    {
        Ok(DataSource::RemoteRangeReadable(r)) => (Some(r), None),
        Ok(DataSource::LocalSeekable(s)) => (None, Some(s)),
        _ => (None, None),
    }
}

/// How many parts of this file upload at once.
fn part_concurrency(ctx: &TransferCtx<'_>, total_parts: u32) -> usize {
    let cfg = ctx.cfg;
    let (src_io, dst_io) = (ctx.src_caps.io_profile, ctx.dst.capabilities().io_profile);
    let is_local_dst = dst_io.local_disk_backed;
    let is_local_crypt_pair = is_local_dst
        && (dst_io.encrypts_content || (src_io.encrypts_content && src_io.local_disk_backed));
    if !is_local_dst
        && cfg.part_concurrency == 4
        && total_parts >= 6
        && ctx.pool.available_bytes() >= 8 * 1024 * 1024
    {
        // High-BDP cloud object stores (S3/R2/GCS/Azure) benefit from 8 parallel
        // parts to saturate 1-10 Gbps links on large single files.
        8usize.min(total_parts as usize)
    } else if is_local_crypt_pair && cfg.part_concurrency == 4 {
        // Local NVMe + STREAM OAE2 encrypt/decrypt saturates >1 GiB/s at 2 parallel
        // parts while halving off-pool AEAD pipeline & writer memory (explicit user
        // `--part-concurrency` overrides are still honored).
        2usize.min(total_parts as usize)
    } else {
        cfg.part_concurrency.max(1)
    }
}

/// Upload every part in `missing`, at most `max_conc` at a time, stopping at the first
/// failure. Returns that failure, if any, once every spawned part task has finished.
async fn upload_missing_parts(
    ctx: &TransferCtx<'_>,
    uploader: &Arc<PartUploader>,
    missing: Vec<u32>,
    max_conc: usize,
) -> Option<Error> {
    let mut join_set: JoinSet<Result<()>> = JoinSet::new();
    let mut first_err: Option<Error> = None;

    // When Falcon is active, dynamically bound multipart part concurrency to Falcon's live
    // lane concurrency (divided across active files in the lane, floored at 1 so an already-
    // admitted file can never deadlock even when `current_c == 1`).
    let effective_max_conc = || -> usize {
        match ctx.falcon {
            Some((fc, lane)) => {
                let c = fc.concurrency(lane);
                let active_files = fc.in_flight(lane).max(1);
                (c / active_files).min(max_conc).max(1)
            }
            None => max_conc,
        }
    };

    for pn in missing {
        while join_set.len() >= effective_max_conc() {
            tokio::select! {
                biased;
                () = ctx.cancel.cancelled() => {
                    first_err = Some(cancelled());
                    join_set.abort_all();
                    break;
                }
                maybe_res = join_set.join_next() => {
                    if let Some(res) = maybe_res
                        && let Some(e) = part_task_failure(res)
                    {
                        first_err = Some(e);
                        join_set.abort_all();
                        break;
                    }
                }
            }
        }
        if first_err.is_some() {
            break;
        }
        if ctx.cancel.is_cancelled() {
            first_err = Some(cancelled());
            join_set.abort_all();
            break;
        }
        join_set.spawn(uploader.clone().upload_part(pn));
    }

    while !join_set.is_empty() {
        if first_err.is_some() {
            let _ = join_set.join_next().await;
            continue;
        }
        tokio::select! {
            biased;
            () = ctx.cancel.cancelled() => {
                first_err = Some(cancelled());
                join_set.abort_all();
            }
            maybe_res = join_set.join_next() => {
                let Some(res) = maybe_res else { break };
                let failure = match res {
                    Err(e) if e.is_cancelled() => None,
                    res => part_task_failure(res),
                };
                if let Some(e) = failure {
                    first_err = Some(e);
                    join_set.abort_all();
                }
            }
        }
    }
    first_err
}

/// The error a finished part task ended with, if any (a panic is a protocol error).
fn part_task_failure(res: std::result::Result<Result<()>, JoinError>) -> Option<Error> {
    match res {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e),
        Err(e) => Some(Error::protocol(format!("part task panicked: {e}"))),
    }
}

/// Everything the part tasks of one multipart session share. Owned because part tasks are
/// spawned; they hold it through an `Arc`.
struct PartUploader {
    src: Arc<dyn StorageBackend>,
    dst: Arc<dyn StorageBackend>,
    journal: Arc<dyn JournalStore>,
    pool: BufferPool,
    clock: Arc<dyn Clock>,
    cancel: CancelFlag,
    bwlimit: Option<Arc<BandwidthLimiter>>,
    progress: Option<Arc<TransferProgress>>,
    /// Byte counter of the file's progress slot, when it has one.
    slot_counter: Option<Arc<AtomicU64>>,
    falcon: Option<(Arc<FalconController>, TransferLane)>,
    /// Retry settings; each part starts from a copy.
    retries: Retries,
    part_crcs: Option<Arc<PartCrcs>>,
    /// Seekable source every part reads from: the `--strict-source` snapshot or a shared local
    /// file handle.
    read_from: Option<Arc<dyn SeekableSource>>,
    /// Shared remote range reader, when the source is remote.
    shared_remote: Option<Arc<dyn RemoteRangeReadable>>,
    src_entry: Entry,
    src_path: BackendPath,
    /// The session's operation record as of the start of this session.
    op: OperationRecord,
    /// Parts acknowledged so far (including the ones verified on resume).
    completed: Mutex<HashMap<u32, CompletedPart>>,
    total_size: u64,
    chunk_size: u64,
}

impl PartUploader {
    /// Upload part `pn`, retrying retryable failures, and add it to the durable part
    /// manifest once the destination acknowledges it.
    async fn upload_part(self: Arc<Self>, pn: u32) -> Result<()> {
        let (offset, len) = part_byte_range(self.total_size, self.chunk_size, pn)?;
        let mut retries = self.retries.clone();
        loop {
            if self.cancel.is_cancelled() {
                return Err(Error::cancelled("cancelled"));
            }
            let body = self.open_part_body(pn, offset, len).await?;
            let chunk = ChunkUpload {
                part_number: pn,
                offset,
                len,
                total_size: self.total_size,
                body,
            };
            let chunk_res =
                unless_cancelled(&self.cancel, self.dst.upload_chunk(&self.op, chunk)).await?;
            match chunk_res {
                Ok(ack) => {
                    retries.record_success();
                    let etag = ack
                        .etag
                        .ok_or_else(|| Error::protocol(format!("missing ETag for part {pn}")))?;
                    let cp = CompletedPart {
                        part_number: pn,
                        offset,
                        length: len,
                        etag,
                        checksum: ack.checksum,
                    };
                    self.journal.upsert_part(&self.op.op_id, &cp).await?;
                    self.completed.lock().await.insert(pn, cp);
                    return Ok(());
                }
                Err(e) if retries.allows(&e) => {
                    note_throttle(&e, self.falcon.as_ref().map(|(fc, lane)| (fc, *lane)));
                    retries.back_off(e, &self.clock, &self.cancel).await?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Open part `pn`'s body: paced by `--bwlimit`, checked by the per-part CRCs, then
    /// counted for progress and Falcon.
    async fn open_part_body(&self, pn: u32, offset: u64, len: u64) -> Result<ByteStream> {
        let paced = BodyHooks::paced(&self.cancel, self.bwlimit.as_ref());
        let mut body = if let Some(ref remote) = self.shared_remote {
            paced.apply(remote.open_range(ByteRange { offset, len }).await?)
        } else {
            open_range_body(
                BodySource {
                    src: &self.src,
                    entry: &self.src_entry,
                    path: &self.src_path,
                    snapshot: self.read_from.as_ref(),
                    pool: &self.pool,
                },
                ByteRange { offset, len },
                paced,
            )
            .await?
        };
        if let Some(ref pc) = self.part_crcs {
            body = pc.wrap(pn, len, body);
        }
        if let Some(ref prog) = self.progress {
            body = match &self.slot_counter {
                Some(ctr) => prog.track_stream_with_slot(body, ctr.clone()),
                None => prog.track_stream(body),
            };
        }
        if let Some((ref fc, lane)) = self.falcon {
            body = fc.track_stream(lane, body);
        }
        Ok(body)
    }
}
