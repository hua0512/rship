//! Per-file transfer task execution: server-side copy, `--strict-source` snapshots,
//! checksum verification, upload protocol dispatch, and `move` source cleanup.

use std::future::Future;
use std::ops::ControlFlow;
use std::sync::Arc;
use tracing::{info, warn};

use crate::adaptive::{FalconController, TransferLane};
use crate::backend::{BackendPath, ReconcileOutcome, StorageBackend, UploadInit};
use crate::bandwidth::BandwidthLimiter;
use crate::buffer::BufferPool;
use crate::chunking::{UploadPlan, plan_upload};
use crate::clock::Clock;
use crate::error::{Error, Result};
use crate::path::RelPath;
use crate::progress::{ActiveTransferGuard, TransferProgress};
use crate::source::{SeekableSource, SpoolSeekableSource};
use crate::state::{
    DstPrecondition, JournalStore, OperationRecord, OperationState, SourceVersion,
    compute_session_key, integrity_marker_key,
};
use crate::types::{ByteRange, Capabilities, Entry, HashKind, UploadTopology};

use super::protocols::{
    BodyHooks, BodySource, UploadSource, open_range_body, run_parallel_multipart,
    run_sequential_resumable, run_single_shot,
};
use super::{
    CancelFlag, EngineConfig, RetryQuota, generate_op_id, join_prefix, make_baseline,
    should_persist_baseline, verify_committed_checksum, verify_source_unchanged,
};

/// Upper bound on fresh whole-file retries after a data-integrity failure (also capped by
/// [`EngineConfig::max_retries`]).
const MAX_INTEGRITY_RETRIES: u32 = 2;

pub(crate) struct TransferTask {
    pub(crate) src: Entry,
    pub(crate) dst_rel: RelPath,
    pub(crate) existing_dst_node_id: Option<crate::types::NodeId>,
    pub(crate) precondition: DstPrecondition,
    pub(crate) needs_checksum_verify: bool,
    pub(crate) dst_existing: Option<Entry>,
    pub(crate) wire_key: Option<String>,
    /// Set under `--force-type-replace` when replacing a destination directory with a file.
    pub(crate) replace_dst_dir: Option<BackendPath>,
    /// When `true` (used by `BisyncEngine`), skip calling `commit_verified_transfer` inside
    /// `execute_transfer_task` and return `op_id_to_retire` so the caller fuses operation
    /// retirement and dual-side baseline upsert into a single transaction.
    pub(crate) defer_op_commit: bool,
}

pub(crate) enum TransferOutcome {
    Transferred {
        bytes: u64,
        source_deleted: bool,
        entry: Entry,
        op_id_to_retire: Option<String>,
    },
    ServerSideCopied {
        bytes: u64,
        source_deleted: bool,
        entry: Entry,
        op_id_to_retire: Option<String>,
    },
    Skipped {
        source_deleted: bool,
    },
}

/// Everything one file transfer works with but does not own: both backends, the journal,
/// runtime handles, per-file progress hooks and the run's configuration.
/// [`execute_transfer_task`] builds one per file; every phase and upload protocol borrows it.
#[derive(Clone, Copy)]
pub(super) struct TransferCtx<'a> {
    pub(super) src: &'a Arc<dyn StorageBackend>,
    pub(super) dst: &'a Arc<dyn StorageBackend>,
    pub(super) journal: &'a Arc<dyn JournalStore>,
    pub(super) pool: &'a BufferPool,
    pub(super) clock: &'a Arc<dyn Clock>,
    pub(super) cancel: &'a CancelFlag,
    pub(super) bwlimit: Option<&'a Arc<BandwidthLimiter>>,
    pub(super) progress: Option<&'a Arc<TransferProgress>>,
    pub(super) slot_guard: Option<&'a ActiveTransferGuard>,
    pub(super) falcon: Option<(&'a Arc<FalconController>, TransferLane)>,
    pub(super) cfg: &'a EngineConfig,
    pub(super) pair_key: &'a str,
    pub(super) src_caps: &'a Capabilities,
    pub(super) dst_caps: &'a Capabilities,
    pub(super) retry_quota: &'a Arc<dyn RetryQuota>,
}

impl<'a> TransferCtx<'a> {
    /// `--bwlimit` pacing plus progress and Falcon byte accounting for this file's bodies.
    pub(super) fn body_hooks(&self) -> BodyHooks<'a> {
        BodyHooks {
            cancel: self.cancel,
            bwlimit: self.bwlimit,
            progress: self.progress,
            slot_guard: self.slot_guard,
            falcon: self.falcon,
        }
    }

    /// Move `op` to `state`, stamp it, and journal it.
    pub(super) async fn journal_state(
        &self,
        op: &mut OperationRecord,
        state: OperationState,
    ) -> Result<()> {
        op.state = state;
        op.updated_at = self.clock.now_unix_secs();
        self.journal.put_operation(op).await
    }
}

/// The error every transfer phase returns when the user cancels it.
pub(super) fn cancelled() -> Error {
    Error::cancelled("transfer cancelled by user")
}

/// Await `fut` unless the transfer is cancelled first (checked before `fut` is polled).
pub(super) async fn unless_cancelled<T>(
    cancel: &CancelFlag,
    fut: impl Future<Output = T>,
) -> Result<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(cancelled()),
        res = fut => Ok(res),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_transfer_task(
    src: &Arc<dyn StorageBackend>,
    dst: &Arc<dyn StorageBackend>,
    journal: &Arc<dyn JournalStore>,
    pool: &BufferPool,
    clock: &Arc<dyn Clock>,
    cancel: &CancelFlag,
    bwlimit: Option<&Arc<BandwidthLimiter>>,
    progress: Option<&Arc<TransferProgress>>,
    slot_guard: Option<&ActiveTransferGuard>,
    falcon: Option<(&Arc<FalconController>, TransferLane)>,
    cfg: &EngineConfig,
    pair_key: &str,
    src_caps: &Capabilities,
    dst_caps: &Capabilities,
    mut task: TransferTask,
    replaced: Option<&mut super::safety::RemovedTree>,
) -> Result<TransferOutcome> {
    let retry_quota = cfg.resolve_retry_quota();
    let ctx = TransferCtx {
        src,
        dst,
        journal,
        pool,
        clock,
        cancel,
        bwlimit,
        progress,
        slot_guard,
        falcon,
        cfg,
        pair_key,
        src_caps,
        dst_caps,
        retry_quota: &retry_quota,
    };
    let src_full_path = BackendPath::join_prefixed(
        &cfg.src_prefix,
        task.src.raw_path(),
        &task.src.nfc_path,
        task.src.node_id.clone(),
        Some(task.src.kind),
    )?;
    let dst_full_rel = join_prefix(&cfg.dst_prefix, &task.dst_rel)?;

    if let Some(ref dir_bp) = task.replace_dst_dir {
        replace_destination_dir(&ctx, &task.src, &src_full_path, dir_bp, replaced).await?;
    }

    if task.needs_checksum_verify
        && let Some(dst_e) = &task.dst_existing
        && let Some(source_deleted) =
            skip_if_content_matches(&ctx, &task.src, dst_e, &src_full_path).await?
    {
        return Ok(TransferOutcome::Skipped { source_deleted });
    }

    // Optional `--backup-dir`: archive existing destination file BEFORE overwriting it!
    // Placed strictly after checksum fast-skip so identical skipped files are NOT backed up.
    if let Some(ref bk) = cfg.backup_dir
        && let Some(ref dst_e) = task.dst_existing
        && dst_e.kind == crate::types::EntryKind::File
        && !cfg.dry_run
    {
        let dst_full_bp = dst_entry_path(&cfg.dst_prefix, dst_e)?;
        archive_dst_file_to_backup(
            dst,
            &cfg.dst_prefix,
            bk,
            &task.dst_rel,
            dst_e.raw_path.as_deref(),
            Some(dst_e),
            &dst_full_bp,
            journal,
            pool,
            clock,
            cancel,
            bwlimit,
            cfg,
        )
        .await?;
    }

    let max_fresh_attempts = cfg.max_retries.min(MAX_INTEGRITY_RETRIES);
    let mut fresh_attempts = 0u32;
    loop {
        let res = transfer_attempt(&ctx, &src_full_path, &dst_full_rel, &mut task).await;
        match res {
            Err(err)
                if err.is_integrity()
                    && fresh_attempts < max_fresh_attempts
                    && !cancel.is_cancelled()
                    && retry_quota.try_acquire(false) =>
            {
                fresh_attempts += 1;
                warn!(
                    path = %task.dst_rel,
                    attempt = fresh_attempts,
                    error = %err,
                    "checksum mismatch; restarting transfer from scratch"
                );
            }
            Ok(outcome) => {
                // A completed, verified transfer replaced any corrupt object recorded by an
                // integrity marker for this path.
                clear_integrity_marker(journal, src, dst, &src_full_path, &dst_full_rel).await?;
                return Ok(outcome);
            }
            Err(err) => return Err(err),
        }
    }
}

/// Full backend path of an existing destination entry.
pub(super) fn dst_entry_path(prefix: &RelPath, dst_e: &Entry) -> Result<BackendPath> {
    BackendPath::join_prefixed(
        prefix,
        dst_e.raw_path(),
        &dst_e.nfc_path,
        dst_e.node_id.clone(),
        Some(dst_e.kind),
    )
}

/// `--force-type-replace`: remove the conflicting destination directory (or object-store
/// `<dir>/` marker) BEFORE uploading the replacement file with `DstPrecondition::Absent`.
/// `delete` is never recursive, so the directory's children are removed explicitly, and
/// only once the replacement source is confirmed to be the version that was planned.
async fn replace_destination_dir(
    ctx: &TransferCtx<'_>,
    src_entry: &Entry,
    src_full_path: &BackendPath,
    dir_bp: &BackendPath,
    replaced: Option<&mut super::safety::RemovedTree>,
) -> Result<()> {
    let full_dir_bp = BackendPath::join_prefixed(
        &ctx.cfg.dst_prefix,
        dir_bp.raw_path(),
        &dir_bp.nfc_path,
        dir_bp.node_id.clone(),
        Some(crate::types::EntryKind::Directory),
    )?;
    verify_source_unchanged(
        ctx.src,
        src_full_path,
        &SourceVersion::from_entry(src_entry),
    )
    .await?;
    // `--backup-dir`: nothing the run deletes is lost. Archive every file under the
    // directory first; if one cannot be archived, the directory is not replaced.
    if let Some(ref bk) = ctx.cfg.backup_dir
        && !ctx.cfg.dry_run
    {
        archive_dir_tree_to_backup(ctx, bk, &full_dir_bp).await?;
    }
    super::safety::remove_dir_tree(ctx.dst, &full_dir_bp, replaced).await
}

/// Optional checksum fast-skip when sizes match & a comparable hash exists. Returns
/// `Some(source_deleted)` when both sides hold the same bytes (and, for `move`, the source
/// was then deleted), `None` when the file must be transferred.
///
/// Prefer any hash already present on destination or source metadata (e.g. S3 single-part
/// MD5 ETag) before falling back to `best_common_hash`, and query any remote backend BEFORE
/// reading potentially multi-GiB local files.
async fn skip_if_content_matches(
    ctx: &TransferCtx<'_>,
    src_entry: &Entry,
    dst_e: &Entry,
    src_full_path: &BackendPath,
) -> Result<Option<bool>> {
    let Some((hash_kind, cached_src_hex, cached_dst_hex)) =
        choose_skip_hash(src_entry, dst_e, ctx.src_caps, ctx.dst_caps)
    else {
        return Ok(None);
    };
    let fetch_src_first = cached_src_hex.is_none()
        && cached_dst_hex.is_none()
        && ctx.dst_caps.io_profile.local_filesystem
        && !ctx.src_caps.io_profile.local_filesystem;

    let compute_src = || async {
        ctx.src
            .compute_hash(src_full_path, hash_kind)
            .await
            .ok()
            .flatten()
            .map(|c| c.hex)
    };
    let compute_dst = || async {
        let dst_bp = dst_entry_path(&ctx.cfg.dst_prefix, dst_e)?;
        Ok::<_, Error>(
            ctx.dst
                .compute_hash(&dst_bp, hash_kind)
                .await
                .ok()
                .flatten()
                .map(|c| c.hex),
        )
    };
    let (src_hex, dst_hex) = if fetch_src_first {
        let sh = compute_src().await;
        let dh = if sh.is_some() {
            compute_dst().await?
        } else {
            None
        };
        (sh, dh)
    } else {
        let dh = match cached_dst_hex {
            Some(h) => Some(h.to_owned()),
            None => compute_dst().await?,
        };
        let sh = if dh.is_some() {
            match cached_src_hex {
                Some(h) => Some(h.to_owned()),
                None => compute_src().await,
            }
        } else {
            None
        };
        (sh, dh)
    };

    let (Some(sh), Some(dh)) = (src_hex, dst_hex) else {
        return Ok(None);
    };
    if !sh.eq_ignore_ascii_case(&dh) {
        return Ok(None);
    }
    let source_deleted = if ctx.cfg.delete_source_after_transfer && !ctx.cfg.dry_run {
        super::verify_and_delete_skipped_move_source(
            ctx.src,
            ctx.dst,
            &ctx.cfg.dst_prefix,
            src_full_path,
            Some(dst_e),
            &SourceVersion::from_entry(src_entry),
        )
        .await?;
        true
    } else {
        false
    };
    Ok(Some(source_deleted))
}

/// The hash the checksum fast-skip compares, with any value already known for the source
/// and the destination: a destination hash the source can compute, else a source hash the
/// destination can compute, else the strongest hash both compute.
fn choose_skip_hash<'e>(
    src_entry: &'e Entry,
    dst_e: &'e Entry,
    src_caps: &Capabilities,
    dst_caps: &Capabilities,
) -> Option<(HashKind, Option<&'e str>, Option<&'e str>)> {
    dst_e
        .checksum
        .as_ref()
        .filter(|ck| src_caps.hashes.contains(&ck.kind))
        .map(|ck| {
            let src_cached = src_entry
                .checksum
                .as_ref()
                .filter(|s| s.kind == ck.kind)
                .map(|s| s.hex.as_str());
            (ck.kind, src_cached, Some(ck.hex.as_str()))
        })
        .or_else(|| {
            src_entry
                .checksum
                .as_ref()
                .filter(|ck| dst_caps.hashes.contains(&ck.kind))
                .map(|ck| (ck.kind, Some(ck.hex.as_str()), None))
        })
        .or_else(|| {
            src_caps
                .best_common_hash(dst_caps)
                .map(|hk| (hk, None, None))
        })
}

fn pair_session_key(
    src: &Arc<dyn StorageBackend>,
    dst: &Arc<dyn StorageBackend>,
    src_full_path: &BackendPath,
    dst_full_rel: &RelPath,
) -> String {
    compute_session_key(
        &src.endpoint_identity(),
        src_full_path.raw_path(),
        &dst.endpoint_identity(),
        dst_full_rel,
    )
}

async fn clear_integrity_marker(
    journal: &Arc<dyn JournalStore>,
    src: &Arc<dyn StorageBackend>,
    dst: &Arc<dyn StorageBackend>,
    src_full_path: &BackendPath,
    dst_full_rel: &RelPath,
) -> Result<()> {
    let key = integrity_marker_key(&pair_session_key(src, dst, src_full_path, dst_full_rel));
    if let Some(marker) = journal.get_operation_by_key(&key).await?
        && marker.state == OperationState::IntegrityFailed
    {
        journal.delete_operation(&marker.op_id).await?;
    }
    Ok(())
}

/// The file one attempt transfers: full paths on both sides, both endpoints, the journal
/// session key, and the source version the transfer was planned against.
struct AttemptFile<'a> {
    src_path: &'a BackendPath,
    /// Full destination path (destination prefix included).
    dst_rel: &'a RelPath,
    /// `dst_rel` as the path handed to `sync_durable_file`.
    dst_sync_bp: BackendPath,
    src_endpoint: String,
    dst_endpoint: String,
    session_key: String,
    src_ver: SourceVersion,
}

impl<'a> AttemptFile<'a> {
    fn new(
        ctx: &TransferCtx<'_>,
        src_entry: &Entry,
        src_path: &'a BackendPath,
        dst_rel: &'a RelPath,
    ) -> Self {
        let src_endpoint = ctx.src.endpoint_identity();
        let dst_endpoint = ctx.dst.endpoint_identity();
        let session_key =
            compute_session_key(&src_endpoint, src_path.raw_path(), &dst_endpoint, dst_rel);
        Self {
            src_path,
            dst_rel,
            dst_sync_bp: BackendPath::from_rel(dst_rel.clone()),
            src_endpoint,
            dst_endpoint,
            session_key,
            src_ver: SourceVersion::from_entry(src_entry),
        }
    }
}

/// What the journal holds for this file from an earlier attempt or run:
/// - `Continue(None)`: nothing usable, so start a fresh operation;
/// - `Continue(Some(op))`: a live session to resume, locked to its `planned_chunk_size`;
/// - `Break(outcome)`: an earlier run already committed this exact transfer, and it has now
///   been recorded.
type PriorOp = ControlFlow<TransferOutcome, Option<OperationRecord>>;

/// How an attempt moves the data, and how it journals the operation before the first
/// remote side effect.
struct Route {
    /// Try server-side copy (or the local kernel fast copy) first.
    try_ssc: bool,
    single_shot: bool,
    /// Do not journal the operation at all (see [`Route::choose`]).
    skip_op_journal: bool,
    /// Journal a new operation directly as `Completing` instead of `Intent`.
    direct_completing: bool,
}

impl Route {
    fn choose(
        ctx: &TransferCtx<'_>,
        file: &AttemptFile<'_>,
        src_size: u64,
        plan: UploadPlan,
        resuming: bool,
    ) -> Self {
        let (cfg, dst_caps) = (ctx.cfg, ctx.dst_caps);
        let try_ssc = cfg.allow_server_side_copy
            && dst_caps.supports_server_side_copy
            && ctx.dst.can_server_side_copy_from(&file.src_endpoint)
            && !(dst_caps.io_profile.local_filesystem
                && (ctx.bwlimit.is_some() || cfg.strict_source));
        let single_shot = matches!(plan, UploadPlan::SingleShot { .. });
        // Atomic single-shot PUTs and small SSCs on duplicate-free backends have no
        // multi-part session state to resume or orphan on crash. Skipping the `operations`
        // WAL write + immediate delete eliminates 2 SQLite transactions per object while
        // preserving crash idempotence.
        // Destinations that defer durability always journal the operation: a leftover
        // `Completing` op is how the next run knows a file may not have reached stable storage.
        let skip_op_journal = !resuming
            && !cfg.strict_source
            && !dst_caps.allows_duplicate_names
            && !ctx.dst.defers_durable_writes()
            && ((single_shot && !dst_caps.io_profile.local_filesystem)
                || (try_ssc && src_size <= dst_caps.single_shot_max_bytes));
        // When dispatching directly into single-shot or native fast/server-side copy,
        // persist `Completing` directly in one write instead of writing `Intent`
        // followed microseconds later by `Completing`.
        let direct_completing =
            (try_ssc && !resuming) || (single_shot && !try_ssc && !cfg.strict_source);
        Self {
            try_ssc,
            single_shot,
            skip_op_journal,
            direct_completing,
        }
    }
}

/// The operation record of one attempt and whether it has been written to the journal.
struct AttemptOp {
    rec: OperationRecord,
    persisted: bool,
}

impl AttemptOp {
    /// The op id to commit or retire, when the op is in the journal.
    fn journaled_id(&self) -> Option<&str> {
        self.persisted.then_some(self.rec.op_id.as_str())
    }

    /// Journal the op in `state` (it is in the journal from now on).
    async fn journal_as(&mut self, ctx: &TransferCtx<'_>, state: OperationState) -> Result<()> {
        ctx.journal_state(&mut self.rec, state).await?;
        self.persisted = true;
        Ok(())
    }
}

/// One end-to-end transfer attempt (journal lookup/reconcile, write-ahead intent, upload,
/// post-commit verification, commit, and `move` source cleanup).
async fn transfer_attempt(
    ctx: &TransferCtx<'_>,
    src_full_path: &BackendPath,
    dst_full_rel: &RelPath,
    task: &mut TransferTask,
) -> Result<TransferOutcome> {
    if let Some(fresh) = ctx
        .src
        .refresh_source_entry(&task.src, src_full_path)
        .await?
    {
        task.src = Entry {
            nfc_path: task.src.nfc_path.clone(),
            raw_path: task.src.raw_path.clone(),
            ..fresh
        };
    }
    let file = AttemptFile::new(ctx, &task.src, src_full_path, dst_full_rel);
    // A destination flagged by an integrity marker holds bytes that failed verification:
    // never accept a reconciled commit for it without a fresh, verified transfer.
    let integrity_marked = ctx
        .journal
        .get_operation_by_key(&integrity_marker_key(&file.session_key))
        .await?
        .is_some_and(|m| m.state == OperationState::IntegrityFailed);

    let plan = plan_upload(task.src.size, ctx.dst_caps, ctx.cfg.chunk_size_override)?;

    let active_op = match resume_or_reconcile(ctx, &file, task, integrity_marked).await? {
        ControlFlow::Break(outcome) => return Ok(outcome),
        ControlFlow::Continue(active_op) => active_op,
    };
    let route = Route::choose(ctx, &file, task.src.size, plan, active_op.is_some());
    let mut op = write_ahead_intent(ctx, &file, task, active_op, &route, plan).await?;
    let mut init = upload_init(&op.rec, task, file.dst_rel);
    pregenerate_destination_id(ctx, &mut op, &mut init).await?;

    if route.try_ssc
        && op.rec.session_token.is_none()
        && let Some(outcome) =
            try_server_side_copy(ctx, &file, task, &mut op, &init, route.single_shot).await?
    {
        return Ok(outcome);
    }

    let strict_spool = snapshot_strict_source(ctx, &file, &task.src).await?;
    let strict_snapshot: Option<Arc<dyn SeekableSource>> = strict_spool
        .as_ref()
        .map(|s| s.clone() as Arc<dyn SeekableSource>);

    let upload_outcome = upload_and_commit(
        ctx,
        &file,
        task,
        &mut op,
        &init,
        plan,
        strict_snapshot.as_ref(),
    )
    .await;

    drop(strict_snapshot);
    if let Some(spool) = strict_spool {
        spool.cleanup_async().await;
    }
    if let Err(err) = &upload_outcome
        && err.is_integrity()
    {
        // The upload committed (or may have committed) bytes that do not match the
        // source. Never reconcile them into success: discard the object if this attempt
        // created it and retire the journal entry so no later run accepts it either.
        discard_corrupt_commit(ctx, &op.rec, op.persisted, file.dst_rel, None, task).await?;
    }
    upload_outcome
}

/// Check for an existing durable journal entry for this file (resume or reconcile!).
async fn resume_or_reconcile(
    ctx: &TransferCtx<'_>,
    file: &AttemptFile<'_>,
    task: &mut TransferTask,
    integrity_marked: bool,
) -> Result<PriorOp> {
    let Some(existing) = ctx.journal.get_operation_by_key(&file.session_key).await? else {
        return Ok(ControlFlow::Continue(None));
    };
    if existing.state == OperationState::Completing
        || existing.state == OperationState::NeedsReconciliation
    {
        return reconcile_prior_operation(ctx, file, task, existing, integrity_marked).await;
    }
    if existing.src_version == file.src_ver && existing.state == OperationState::Active {
        // Valid resumable session — lock strictly to `existing.planned_chunk_size`!
        return Ok(ControlFlow::Continue(Some(existing)));
    }
    // Source changed or stale Intent -> abort remote/staging session and start clean.
    let _ = ctx.dst.abort_upload(&existing).await;
    ctx.journal.delete_operation(&existing.op_id).await?;
    Ok(ControlFlow::Continue(None))
}

/// An earlier run got as far as committing (`Completing`) or left an ambiguous result: ask
/// the destination what happened to that operation.
async fn reconcile_prior_operation(
    ctx: &TransferCtx<'_>,
    file: &AttemptFile<'_>,
    task: &mut TransferTask,
    existing: OperationRecord,
    integrity_marked: bool,
) -> Result<PriorOp> {
    match ctx.dst.reconcile_operation(&existing).await? {
        ReconcileOutcome::Committed(committed_entry) => {
            accept_or_retire_prior_commit(
                ctx,
                file,
                task,
                existing,
                committed_entry,
                integrity_marked,
            )
            .await
        }
        ReconcileOutcome::NotCommitted => {
            if existing.src_version == file.src_ver && existing.session_token.is_some() {
                // Resumable/multipart session has not committed yet (e.g. crashed after
                // persisting `Completing` but before the final chunk / `finish_upload`
                // reached the server). Preserve the live session so the protocol machine
                // queries server progress and uploads at most the remaining chunk instead
                // of discarding all previously completed parts.
                Ok(ControlFlow::Continue(Some(existing)))
            } else {
                let _ = ctx.dst.abort_upload(&existing).await;
                ctx.journal.delete_operation(&existing.op_id).await?;
                Ok(ControlFlow::Continue(None))
            }
        }
        ReconcileOutcome::Ambiguous(msg) => Err(Error::conflict(format!(
            "operation `{}` requires manual reconciliation: {msg}",
            existing.op_id
        ))),
    }
}

/// An earlier run's operation committed `committed_entry`. Record it as this transfer when it
/// is provably the current source's bytes; otherwise discard or retire it so the caller
/// transfers the file afresh.
async fn accept_or_retire_prior_commit(
    ctx: &TransferCtx<'_>,
    file: &AttemptFile<'_>,
    task: &mut TransferTask,
    existing: OperationRecord,
    committed_entry: Entry,
    integrity_marked: bool,
) -> Result<PriorOp> {
    let checksum_check = verify_committed_checksum(&task.src, &committed_entry);
    // On a destination that defers durability, the reconciled file may have
    // kept its size, mtime and identity through a power loss that dropped
    // its data: trust it only when a hash both sides compute matches.
    let metadata_matches =
        existing.src_version == file.src_ver && checksum_check.is_ok() && !integrity_marked;
    let content_unverified = metadata_matches
        && ctx.dst.defers_durable_writes()
        && !super::content_matches_by_common_hash(
            ctx.src,
            ctx.dst,
            ctx.src_caps,
            ctx.dst_caps,
            file.src_path,
            &BackendPath::from_rel(file.dst_rel.clone())
                .with_node_id(committed_entry.node_id.clone())
                .with_kind(Some(crate::types::EntryKind::File)),
        )
        .await;
    if metadata_matches && !content_unverified {
        info!(path = %task.dst_rel, op_id = %existing.op_id, "reconciled previously committed upload");
        let (op_id_to_retire, source_deleted) = finish_committed_transfer(
            ctx,
            file,
            task,
            &committed_entry,
            Some(existing.op_id.as_str()),
        )
        .await?;
        return Ok(ControlFlow::Break(TransferOutcome::Transferred {
            bytes: 0,
            source_deleted,
            entry: committed_entry,
            op_id_to_retire,
        }));
    }
    if let Err(err) = checksum_check
        && existing.src_version == file.src_ver
    {
        // A crashed earlier run committed bytes that do not match the source:
        // never accept them. Discard the object if that run created it and
        // fall through to a fresh transfer.
        warn!(path = %task.dst_rel, op_id = %existing.op_id, error = %err, "discarding reconciled commit that fails checksum verification");
        discard_corrupt_commit(
            ctx,
            &existing,
            true,
            file.dst_rel,
            Some(committed_entry),
            task,
        )
        .await?;
    } else {
        // Stale op committed an older source version, or a destination that
        // defers durability holds a file that is not verifiably intact: retire
        // the op, update overwrite target metadata if this task assumed
        // `Absent`, and fall through to a fresh transfer of the source.
        if !content_unverified {
            info!(
                path = %task.dst_rel,
                op_id = %existing.op_id,
                "retired stale committed operation after source changed; re-uploading updated source"
            );
        } else {
            warn!(
                path = %task.dst_rel,
                op_id = %existing.op_id,
                "destination file from an interrupted run is not verifiably intact; transferring it again"
            );
        }
        ctx.journal.delete_operation(&existing.op_id).await?;
        if committed_entry.node_id.is_some() {
            task.existing_dst_node_id = committed_entry.node_id.clone();
        }
        if matches!(task.precondition, DstPrecondition::Absent) {
            task.precondition = existing_precondition(&committed_entry);
        }
    }
    Ok(ControlFlow::Continue(None))
}

/// Precondition that targets exactly the object `entry` describes.
fn existing_precondition(entry: &Entry) -> DstPrecondition {
    DstPrecondition::Existing {
        node_id: entry.node_id.clone(),
        etag: entry.etag.clone(),
        mtime_ns: entry.mtime_ns,
        size: entry.size,
    }
}

/// WRITE-AHEAD INTENT: persist the operation BEFORE the first remote side effect (or adopt
/// the resumed one, which is already in the journal).
async fn write_ahead_intent(
    ctx: &TransferCtx<'_>,
    file: &AttemptFile<'_>,
    task: &TransferTask,
    active_op: Option<OperationRecord>,
    route: &Route,
    plan: UploadPlan,
) -> Result<AttemptOp> {
    let persisted = !route.skip_op_journal;
    if let Some(rec) = active_op {
        return Ok(AttemptOp { rec, persisted });
    }
    let planned_chunk_size = match plan {
        UploadPlan::SingleShot { total_size } => total_size.max(1),
        UploadPlan::Resumable { chunk_size, .. } => chunk_size,
    };
    let op_id = generate_op_id(ctx.clock, &file.session_key);
    let now_s = ctx.clock.now_unix_secs();
    let rec = OperationRecord {
        op_id,
        session_key: file.session_key.clone(),
        job_id: ctx.cfg.job_id.clone(),
        src_endpoint: file.src_endpoint.clone(),
        dst_endpoint: file.dst_endpoint.clone(),
        src_raw_path: file.src_path.raw_path().to_string(),
        dst_raw_path: file.dst_rel.as_str().to_string(),
        dst_nfc_path: file.dst_rel.clone(),
        src_version: file.src_ver.clone(),
        dst_precondition: task.precondition.clone(),
        existing_dst_node_id: task.existing_dst_node_id.clone(),
        remote_op_id: None,
        backend_kind: ctx.dst.kind().to_string(),
        session_token: None,
        backend_meta: String::new(),
        planned_chunk_size,
        confirmed_offset: 0,
        state: if route.direct_completing {
            OperationState::Completing
        } else {
            OperationState::Intent
        },
        created_at: now_s,
        updated_at: now_s,
        expires_at: None,
    };
    if persisted {
        ctx.journal.put_operation(&rec).await?;
    }
    Ok(AttemptOp { rec, persisted })
}

fn upload_init(op: &OperationRecord, task: &TransferTask, dst_full_rel: &RelPath) -> UploadInit {
    UploadInit {
        op_id: op.op_id.clone(),
        dst_path: dst_full_rel.clone(),
        existing_node_id: op.existing_dst_node_id.clone(),
        pregenerated_id: op.remote_op_id.clone().map(crate::types::NodeId),
        total_size: task.src.size,
        src_mtime_ns: task.src.mtime_ns,
        planned_chunk_size: op.planned_chunk_size,
        checksums: task.src.checksum.clone().into_iter().collect(),
        precondition: op.dst_precondition.clone(),
        src_etag: task.src.etag.clone(),
    }
}

/// D5 write-ahead ID pre-generation: for backends allowing duplicate sibling names
/// (e.g. Google Drive), pre-generate the destination node ID and persist it into
/// `op.remote_op_id` BEFORE executing `server_side_copy`, `put_single_shot`, or
/// `begin_upload` so crash reconciliation looks up the exact ID with zero duplicates.
async fn pregenerate_destination_id(
    ctx: &TransferCtx<'_>,
    op: &mut AttemptOp,
    init: &mut UploadInit,
) -> Result<()> {
    if op.rec.remote_op_id.is_some()
        || op.rec.existing_dst_node_id.is_some()
        || !ctx.dst_caps.allows_duplicate_names
        || op.rec.session_token.is_some()
    {
        return Ok(());
    }
    if ctx.cancel.is_cancelled() {
        return Err(cancelled());
    }
    let prepared = unless_cancelled(ctx.cancel, ctx.dst.prepare_operation_id(init)).await??;
    if let Some(pre_id) = prepared {
        op.rec.remote_op_id = Some(pre_id.0.clone());
        op.rec.updated_at = ctx.clock.now_unix_secs();
        if op.persisted {
            ctx.journal.put_operation(&op.rec).await?;
        }
        init.pregenerated_id = Some(pre_id);
    }
    Ok(())
}

/// Zero-local-bandwidth Server-Side Copy (GDrive / S3 / etc.) and OS-native
/// kernel fast-copy (`CopyFileExW` / `copy_file_range` / `fclonefileat` on Local).
///
/// Returns `None` when the destination declines the copy; the attempt then streams the
/// data instead.
async fn try_server_side_copy(
    ctx: &TransferCtx<'_>,
    file: &AttemptFile<'_>,
    task: &mut TransferTask,
    op: &mut AttemptOp,
    init: &UploadInit,
    single_shot: bool,
) -> Result<Option<TransferOutcome>> {
    if op.persisted && op.rec.state != OperationState::Completing {
        ctx.journal_state(&mut op.rec, OperationState::Completing)
            .await?;
    }

    let ssc_res = unless_cancelled(
        ctx.cancel,
        ctx.dst
            .server_side_copy(&file.src_endpoint, file.src_path, init),
    )
    .await??;
    let Some(entry) = ssc_res else {
        // Fallback to streaming relay cleanly: ensure resumable/strict-source uploads are journaled.
        if !single_shot || ctx.cfg.strict_source || ctx.dst_caps.allows_duplicate_names {
            op.journal_as(ctx, OperationState::Intent).await?;
        }
        return Ok(None);
    };
    if let Err(err) = verify_copied_entry(&task.src, &entry) {
        discard_corrupt_commit(ctx, &op.rec, op.persisted, file.dst_rel, Some(entry), task).await?;
        return Err(err);
    }
    if let Some((fc, lane)) = ctx.falcon {
        fc.record_bytes(lane, task.src.size);
    }
    if let Some(g) = ctx.slot_guard {
        g.add_bytes(task.src.size);
    } else if let Some(p) = ctx.progress {
        p.add_bytes_done(task.src.size);
    }
    let (op_id_to_retire, source_deleted) =
        finish_committed_transfer(ctx, file, task, &entry, op.journaled_id()).await?;
    let bytes = task.src.size;
    Ok(Some(if ctx.dst_caps.io_profile.local_filesystem {
        TransferOutcome::Transferred {
            bytes,
            source_deleted,
            entry,
            op_id_to_retire,
        }
    } else {
        TransferOutcome::ServerSideCopied {
            bytes,
            source_deleted,
            entry,
            op_id_to_retire,
        }
    }))
}

/// Check the object a server-side copy produced against the source entry. The engine never saw
/// the bytes, and many servers report no checksum, so the size is compared as well.
fn verify_copied_entry(src: &Entry, copied: &Entry) -> Result<()> {
    if copied.size != src.size {
        return Err(Error::integrity(format!(
            "server-side copy of `{}` has {} bytes, but the source has {}",
            src.nfc_path, copied.size, src.size
        )));
    }
    verify_committed_checksum(src, copied)
}

/// Optional `--strict-source`: freeze source into a private quota-bounded local snapshot
/// BEFORE uploading so live writers cannot cause mid-upload `SourceMutated` loops!
async fn snapshot_strict_source(
    ctx: &TransferCtx<'_>,
    file: &AttemptFile<'_>,
    src_entry: &Entry,
) -> Result<Option<Arc<SpoolSeekableSource>>> {
    let cfg = ctx.cfg;
    if !cfg.strict_source {
        return Ok(None);
    }
    if src_entry.size > cfg.strict_source_max_bytes {
        return Err(Error::invalid_geometry(format!(
            "--strict-source snapshot refused for `{}`: size {} exceeds quota {}",
            src_entry.nfc_path, src_entry.size, cfg.strict_source_max_bytes
        )));
    }
    // Every engine entry point gives the run a private scratch dir when the embedder
    // configured none (`EngineConfig::ensure_run_scratch_dir`): snapshots are plaintext
    // copies and never go to a fixed, shared temp path.
    let spool_dir = match (&cfg.strict_source_dir, &cfg.scratch_dir) {
        (Some(dir), _) => dir.clone(),
        (None, Some(scratch)) => scratch.ensure_subdir("strict-source").await?,
        (None, None) => {
            return Err(Error::config(
                "--strict-source needs a snapshot or scratch directory",
            ));
        }
    };
    let raw_stream = open_range_body(
        BodySource {
            src: ctx.src,
            entry: src_entry,
            path: file.src_path,
            snapshot: None,
            pool: ctx.pool,
        },
        ByteRange {
            offset: 0,
            len: src_entry.size,
        },
        BodyHooks::paced(ctx.cancel, None),
    )
    .await?;
    let snap =
        SpoolSeekableSource::from_stream(raw_stream, &spool_dir, cfg.strict_source_max_bytes)
            .await?;
    if snap.total_len() != src_entry.size {
        snap.cleanup_async().await;
        return Err(Error::source_mutated(format!(
            "--strict-source snapshot length mismatch for `{}` (expected {}, got {})",
            src_entry.nfc_path,
            src_entry.size,
            snap.total_len()
        )));
    }
    if let Err(err) = verify_source_unchanged(ctx.src, file.src_path, &file.src_ver).await {
        snap.cleanup_async().await;
        return Err(err);
    }
    Ok(Some(snap))
}

/// Move the data with the protocol the plan picked, verify the committed object end to end,
/// and record the commit.
async fn upload_and_commit(
    ctx: &TransferCtx<'_>,
    file: &AttemptFile<'_>,
    task: &TransferTask,
    op: &mut AttemptOp,
    init: &UploadInit,
    plan: UploadPlan,
    strict_snapshot: Option<&Arc<dyn SeekableSource>>,
) -> Result<TransferOutcome> {
    let source = UploadSource {
        entry: &task.src,
        path: file.src_path,
        expected: &file.src_ver,
        snapshot: strict_snapshot,
    };
    // Single-shot fast path (unless resuming an already-opened resumable session).
    let entry = if matches!(plan, UploadPlan::SingleShot { .. }) && op.rec.session_token.is_none() {
        run_single_shot(ctx, source, &mut op.rec, init, op.persisted).await?
    } else {
        // Ensure resumable / multipart sessions are always write-ahead journaled before beginning.
        if !op.persisted {
            op.journal_as(ctx, OperationState::Intent).await?;
        }
        // Resumable chunked / multipart path!
        let topology = match plan {
            UploadPlan::Resumable { topology, .. } => topology,
            UploadPlan::SingleShot { .. } => ctx.dst_caps.upload_topology,
        };
        match topology {
            UploadTopology::Sequential => {
                run_sequential_resumable(ctx, source, &mut op.rec, init).await?
            }
            UploadTopology::ParallelParts => {
                run_parallel_multipart(ctx, source, &mut op.rec, init).await?
            }
        }
    };

    verify_committed_checksum(&task.src, &entry)?;

    let (op_id_to_retire, source_deleted) =
        finish_committed_transfer(ctx, file, task, &entry, op.journaled_id()).await?;
    Ok(TransferOutcome::Transferred {
        bytes: task.src.size,
        source_deleted,
        entry,
        op_id_to_retire,
    })
}

/// Discard the outcome of a transfer attempt whose committed bytes failed checksum
/// verification (or whose backend reported a checksum mismatch).
///
/// - Aborts any open resumable/multipart session.
/// - If reconcile proves the object at the destination was written by `op` AND the path
///   had no object before the transfer (`DstPrecondition::Absent`), deletes it. A
///   pre-existing destination version is never deleted.
/// - If a corrupt (or possibly corrupt) object is left in place, persists an
///   [`OperationState::IntegrityFailed`] marker so later runs re-transfer the path instead
///   of planning a skip (no baseline, no `move` source delete) until a verified transfer.
/// - Retires the journal entry so no later run reconciles the corrupt object into success.
/// - Updates `task` so a fresh attempt targets whatever now exists at the destination.
async fn discard_corrupt_commit(
    ctx: &TransferCtx<'_>,
    op: &OperationRecord,
    op_persisted: bool,
    dst_full_rel: &RelPath,
    committed: Option<Entry>,
    task: &mut TransferTask,
) -> Result<()> {
    let (dst, journal) = (ctx.dst, ctx.journal);
    if op.session_token.is_some() {
        let _ = dst.abort_upload(op).await;
    }
    // `Some(true)`: a corrupt object written by `op` is still in place; `Some(false)`: none
    // is (never committed, or deleted); `None`: unknown (reconcile failed).
    let mut corrupt_left: Option<bool> = Some(false);
    let committed = match committed {
        Some(entry) => Some(entry),
        None => match dst.reconcile_operation(op).await {
            Ok(ReconcileOutcome::Committed(entry)) => Some(entry),
            Ok(ReconcileOutcome::NotCommitted) => None,
            Ok(ReconcileOutcome::Ambiguous(_)) | Err(_) => {
                corrupt_left = None;
                None
            }
        },
    };
    if let Some(entry) = committed {
        let mut deleted = false;
        if matches!(op.dst_precondition, DstPrecondition::Absent) {
            let bp = BackendPath {
                raw_path: None,
                nfc_path: dst_full_rel.clone(),
                node_id: entry.node_id.clone(),
                kind: Some(crate::types::EntryKind::File),
            };
            match dst.delete(&bp).await {
                Ok(()) => deleted = true,
                Err(e) => {
                    warn!(path = %dst_full_rel, error = %e, "failed to delete corrupt destination object");
                }
            }
        }
        if deleted {
            task.existing_dst_node_id = None;
            task.precondition = DstPrecondition::Absent;
        } else {
            corrupt_left = Some(true);
            if entry.node_id.is_some() {
                task.existing_dst_node_id = entry.node_id.clone();
            }
            task.precondition = existing_precondition(&entry);
        }
    }
    if corrupt_left != Some(false) {
        // Persist the marker BEFORE retiring the op: a crash in between leaves both, and
        // either one keeps the corrupt object from being trusted.
        let marker_key = integrity_marker_key(&op.session_key);
        let now = ctx.clock.now_unix_secs();
        let marker = OperationRecord {
            op_id: format!("{marker_key}:marker"),
            session_key: marker_key,
            state: OperationState::IntegrityFailed,
            // Identity of the corrupt object left in place (`Any` when unknown), so later
            // runs can tell whether the path still holds it.
            dst_precondition: if corrupt_left == Some(true) {
                task.precondition.clone()
            } else {
                DstPrecondition::Any
            },
            session_token: None,
            remote_op_id: None,
            backend_meta: String::new(),
            confirmed_offset: 0,
            created_at: now,
            updated_at: now,
            expires_at: None,
            ..op.clone()
        };
        journal.put_operation(&marker).await?;
    }
    if op_persisted {
        journal.delete_operation(&op.op_id).await?;
    }
    Ok(())
}

/// Record a verified, committed destination file in the journal (with a baseline when one
/// is due) and, for `move`, delete its source. Returns `(op_id_to_retire, source_deleted)`.
///
/// - `defer_op_commit` (bisync): nothing is written; the op id is handed back so the caller
///   commits it together with its dual-side baseline.
/// - `move`: the destination file is synced durably first, then the record is committed
///   with [`JournalStore::commit_verified_transfer_durable`] (not held back for a batch
///   flush), and only then is the source verified unchanged and deleted. So both the data
///   and the record are durable before the only other copy goes away.
/// - otherwise the record goes through [`JournalStore::commit_verified_transfer`], which the
///   engine's durability fence holds back until the destination's next batch flush.
async fn finish_committed_transfer(
    ctx: &TransferCtx<'_>,
    file: &AttemptFile<'_>,
    task: &TransferTask,
    committed: &Entry,
    op_id: Option<&str>,
) -> Result<(Option<String>, bool)> {
    let cfg = ctx.cfg;
    let baseline = (!task.defer_op_commit
        && should_persist_baseline(cfg, &task.src, committed, ctx.src_caps, ctx.dst_caps))
    .then(|| make_baseline(ctx.pair_key, &task.dst_rel, &task.src, committed, ctx.clock));
    let moving = cfg.delete_source_after_transfer && !cfg.dry_run;
    if moving {
        ctx.dst.sync_durable_file(&file.dst_sync_bp).await?;
    }
    let op_id_to_retire = if task.defer_op_commit {
        op_id.map(str::to_string)
    } else {
        if op_id.is_some() || baseline.is_some() {
            let bytes = task.src.size;
            if moving {
                ctx.journal
                    .commit_verified_transfer_durable(op_id, baseline.as_ref(), &cfg.job_id, bytes)
                    .await?;
            } else {
                ctx.journal
                    .commit_verified_transfer(op_id, baseline.as_ref(), &cfg.job_id, bytes)
                    .await?;
            }
        }
        None
    };
    if !moving {
        return Ok((op_id_to_retire, false));
    }
    // The source can change during remote finalization or either durability flush.
    verify_source_unchanged(ctx.src, file.src_path, &file.src_ver).await?;
    ctx.src.delete(file.src_path).await?;
    Ok((op_id_to_retire, true))
}

/// Archive every file under the destination directory `dir` (a full backend path) into
/// `backup` before `--force-type-replace` removes the directory. Files are listed and archived
/// one by one, so memory stays bounded; the first file that cannot be archived fails the call
/// before anything is deleted.
async fn archive_dir_tree_to_backup(
    ctx: &TransferCtx<'_>,
    backup: &super::BackupTarget,
    dir: &BackendPath,
) -> Result<()> {
    use futures::StreamExt;
    let (dst, cfg, cancel) = (ctx.dst, ctx.cfg, ctx.cancel);
    let mut entries = match dst
        .list_with_options(&dir.nfc_path, &crate::backend::ListOptions::recursive())
        .await
    {
        Ok(s) => s,
        Err(e) if e.kind == crate::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    while let Some(item) = entries.next().await {
        if cancel.is_cancelled() {
            return Err(Error::cancelled(
                "cancelled while archiving a replaced directory",
            ));
        }
        let entry = item?;
        if entry.kind != crate::types::EntryKind::File {
            continue;
        }
        let Some(rel) = super::strip_rel_prefix(&entry.nfc_path, &cfg.dst_prefix) else {
            continue;
        };
        let raw_rel = super::strip_raw_prefix(entry.raw_path(), cfg.dst_prefix.as_str())
            .unwrap_or_else(|| rel.as_str().to_string());
        let full_bp =
            BackendPath::from_entry(&entry).with_kind(Some(crate::types::EntryKind::File));
        let mut rel_entry = entry;
        rel_entry.nfc_path = rel.clone();
        rel_entry.set_raw_path(&raw_rel);
        let archived = archive_dst_file_to_backup(
            dst,
            &cfg.dst_prefix,
            backup,
            &rel,
            rel_entry.raw_path.as_deref(),
            Some(&rel_entry),
            &full_bp,
            ctx.journal,
            ctx.pool,
            ctx.clock,
            cancel,
            ctx.bwlimit,
            cfg,
        )
        .await;
        if let Err(mut e) = archived {
            // A file removed since the listing has nothing left to archive (or to remove).
            // Anything else, including a failed re-check, keeps the directory.
            if !cancel.is_cancelled() && matches!(dst.stat(&full_bp).await, Ok(None)) {
                continue;
            }
            e.message = format!(
                "backup before replacing directory `{}`: `{rel}`: {}",
                dir.nfc_path, e.message
            );
            return Err(e);
        }
    }
    Ok(())
}

/// Archive an existing destination file into `cfg.backup_dir` before overwriting or deleting it.
/// Prefers zero-bandwidth server-side copy when possible, falling back seamlessly to streaming
/// single-shot / resumable / parallel multipart copy via `execute_transfer_task`.
///
/// Returns `false` when, without a known `dst_entry_opt`, a `stat` finds nothing at
/// `dst_full_bp`: the file is already gone, so there was nothing to archive.
#[allow(clippy::too_many_arguments)]
pub(super) async fn archive_dst_file_to_backup(
    dst: &Arc<dyn StorageBackend>,
    dst_prefix: &RelPath,
    backup: &super::BackupTarget,
    dst_rel: &RelPath,
    dst_rel_raw: Option<&str>,
    dst_entry_opt: Option<&Entry>,
    dst_full_bp: &BackendPath,
    journal: &Arc<dyn JournalStore>,
    pool: &BufferPool,
    clock: &Arc<dyn Clock>,
    cancel: &CancelFlag,
    bwlimit: Option<&Arc<BandwidthLimiter>>,
    cfg: &EngineConfig,
) -> Result<bool> {
    let mut src_entry = match dst_entry_opt {
        Some(e) if e.kind == crate::types::EntryKind::File => e.clone(),
        Some(_) => return Ok(true),
        None => match dst.stat(dst_full_bp).await? {
            Some(mut e) if e.kind == crate::types::EntryKind::File => {
                // `stat` returns paths relative to backend root, whereas `bcfg.src_prefix`
                // holds `dst_prefix`; reset to `dst_rel` while preserving any NFD `dst_rel_raw`
                // so `join_prefixed` addresses the exact wire key without double-prefixing.
                e.nfc_path = dst_rel.clone();
                e.raw_path = dst_rel_raw.and_then(|r| crate::types::raw_path_override(dst_rel, r));
                e
            }
            Some(_) => return Ok(true),
            None => return Ok(false),
        },
    };
    src_entry.nfc_path = dst_rel.clone();

    let bk_full_rel = join_prefix(&backup.prefix, dst_rel)?;
    if let Some(parent) = bk_full_rel.parent()
        && !parent.is_root()
        && backup.mark_dir_if_new(&parent)
    {
        let _ = backup.backend.mkdir(&parent).await;
    }

    let bk_caps = backup.backend.capabilities();
    let existing_bk_node_id = if bk_caps.allows_duplicate_names {
        backup
            .backend
            .stat(&BackendPath::from_rel(bk_full_rel))
            .await
            .ok()
            .flatten()
            .and_then(|e| e.node_id)
    } else {
        None
    };

    let bcfg = backup_engine_config(cfg, dst_prefix, backup);
    let dst_caps = dst.capabilities();
    let bk_pair = crate::state::compute_pair_key(
        &dst.endpoint_identity(),
        &backup.backend.endpoint_identity(),
    );
    let task = TransferTask {
        src: src_entry,
        dst_rel: dst_rel.clone(),
        existing_dst_node_id: existing_bk_node_id,
        precondition: DstPrecondition::Any,
        needs_checksum_verify: false,
        dst_existing: None,
        wire_key: None,
        replace_dst_dir: None,
        defer_op_commit: false,
    };
    let bk_sync_path = BackendPath::from_rel(join_prefix(&backup.prefix, dst_rel)?);
    let _ = Box::pin(execute_transfer_task(
        dst,
        &backup.backend,
        journal,
        pool,
        clock,
        cancel,
        bwlimit,
        None,
        None,
        None,
        &bcfg,
        &bk_pair,
        &dst_caps,
        &bk_caps,
        task,
        None,
    ))
    .await?;
    // The caller overwrites or deletes the original right after this returns, so the
    // archived copy must not be one whose data a power loss can still drop.
    if backup.backend.defers_durable_writes() {
        backup.backend.sync_durable_file(&bk_sync_path).await?;
    }
    Ok(true)
}

/// Engine configuration of a `--backup-dir` copy: a plain `copy` from the destination
/// (under `dst_prefix`) into the backup prefix, with no deletes, no baselines, and the run's
/// retry, chunking and scratch settings.
fn backup_engine_config(
    cfg: &EngineConfig,
    dst_prefix: &RelPath,
    backup: &super::BackupTarget,
) -> EngineConfig {
    let mut bcfg = EngineConfig::new(
        format!("{}-backup", cfg.job_id),
        crate::state::JobMode::Copy,
        &cfg.dst_spec,
        "backup-dir",
    );
    bcfg.src_prefix = dst_prefix.clone();
    bcfg.dst_prefix = backup.prefix.clone();
    bcfg.delete = false;
    bcfg.delete_source_after_transfer = false;
    bcfg.baseline_mode = crate::state::BaselineMode::None;
    bcfg.allow_server_side_copy = cfg.allow_server_side_copy;
    bcfg.max_retries = cfg.max_retries;
    bcfg.base_retry_delay = cfg.base_retry_delay;
    bcfg.max_retry_delay = cfg.max_retry_delay;
    bcfg.retry_quota = cfg.retry_quota.clone();
    bcfg.retry_jitter = cfg.retry_jitter.clone();
    bcfg.part_concurrency = cfg.part_concurrency;
    bcfg.chunk_size_override = cfg.chunk_size_override;
    bcfg.scratch_dir = cfg.scratch_dir.clone();
    bcfg
}
