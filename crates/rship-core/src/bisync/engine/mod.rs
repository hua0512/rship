//! [`BisyncEngine`] coordinator: concurrent dual-side observation, keyset-paginated
//! O(changed files) planning, directory staging, and job lifecycle tracking.
//!
//! [`BisyncEngine::run`] reads as its phases: read the pair's history
//! ([`PairHistory`]), observe both sides and plan and execute copies chunk by chunk
//! (streaming merge or index), pause if cancelled, make copies durable, check the delete
//! limits, delete (Phase 3), retire stale baselines and record the pair state.
//!
//! "Unknown is not absent" (see the module docs of [`super`]) is enforced here:
//! - [`indexed::SideObservation`] / [`incomplete_side_error`]: a side that was not listed completely
//!   aborts the run before any mutation the listing would have to justify;
//! - [`attributes_admit`] and [`RunState::hold`]: a path whose entry fails an attribute
//!   filter on either side, or that collides with a same-side twin, is never planned;
//! - [`merge::BaselineRetireCursor`] (streaming) and [`ListedPaths`] (indexed): a baseline row is
//!   retired only when neither listing reported its path;
//! - [`RunState::restart`]: a merge that has to be started over through the index drops the
//!   deletes it planned, and the second comparison never acts on a path the first one wrote.

mod chunk;
mod indexed;
mod merge;
mod state;

use futures::StreamExt;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use tracing::warn;

use super::{
    BisyncAction, BisyncConfig, BisyncReport, BisyncWorkOutcome, ConflictStrategy,
    a_matches_baseline, b_matches_baseline, is_resync_pending, make_bisync_baseline,
    pair_state_filter_hash, plan_three_tree,
};
use crate::backend::{BackendPath, ListOptions, StorageBackend};
use crate::bandwidth::BandwidthLimiter;
use crate::buffer::BufferPool;
use crate::clock::Clock;
use crate::engine::diff::{
    DeleteSpillLog, DeleteTarget, DiffItem, StreamingMergeDiffSource, cmp_slash_key,
};
use crate::engine::{
    CancelFlag, DurabilityFence, FileTransferResult, ListingError, MAX_REPORT_ERRORS,
    ProtectedDirs, TransferErrorInfo, check_backend_roots, item_listing_error,
    make_prefixed_pair_key, strip_raw_prefix,
};
use crate::error::{Error, ErrorKind, Result, RetryClass};
use crate::filter::FilterSet;
use crate::path::RelPath;
use crate::progress::{EventSink, JobEventEmitter, JobEventGuard, TransferPhase, TransferProgress};
use crate::state::{
    BisyncPairState, ConflictKind, JobMode, JobRecord, JobStatus, JournalStore, OperationRecord,
    SourceVersion, SyncDiffIndex,
};
use crate::types::{Capabilities, Entry, EntryKind};

use indexed::ListedPaths;
use merge::MergeEnd;
use state::{ActiveOps, KeepRows, RunState, delete_limit_breach};

const DIFF_PAGE_SIZE: usize = 512;

/// The deletes planned on one side: files, and directories by depth (deleted deepest
/// first). Both spill to disk past their RAM cap.
pub(super) struct SideDeleteLogs {
    pub(super) files: DeleteSpillLog,
    pub(super) dirs: BTreeMap<usize, DeleteSpillLog>,
    scratch_dir: Option<Arc<dyn crate::state::RunScratchDir>>,
}

impl SideDeleteLogs {
    fn new(scratch_dir: Option<Arc<dyn crate::state::RunScratchDir>>) -> Self {
        Self {
            files: DeleteSpillLog::new(scratch_dir.clone()),
            dirs: BTreeMap::new(),
            scratch_dir,
        }
    }

    /// Hand the logs to Phase 3, leaving empty ones in their place.
    fn take(&mut self) -> Self {
        let empty = Self::new(self.scratch_dir.clone());
        std::mem::replace(self, empty)
    }

    async fn push_entry(&mut self, e: Entry) -> Result<()> {
        let kind = e.kind;
        let expected_version =
            (kind != EntryKind::Directory).then(|| SourceVersion::from_entry(&e));
        let bp = BackendPath::from_entry(&e);
        let nfc = e.nfc_path;
        let target = DeleteTarget {
            nfc_path: nfc.clone(),
            backend_path: bp,
            kind,
            expected_version,
        };
        if kind == EntryKind::Directory {
            let depth = nfc.segments().count();
            self.dirs
                .entry(depth)
                .or_insert_with(|| DeleteSpillLog::new(self.scratch_dir.clone()))
                .push_async(target)
                .await
        } else {
            self.files.push_async(target).await
        }
    }
}

/// Whether `path`'s baseline row is this run's to judge: the file is inside the filter's
/// name scope (a row for an excluded path, or one under a pruned directory, is kept).
fn in_name_scope(filter: &FilterSet, path: &RelPath) -> bool {
    if !filter.matches_file(path) {
        return false;
    }
    let s = path.as_str();
    !s.match_indices('/')
        .any(|(i, _)| filter.should_prune_dir_str(&s[..i]))
}

/// The error a run aborts with when `side` was not listed completely. Anything that side
/// did not report is unknown, not absent, so no copy, conflict resolution, directory or
/// baseline may rely on it. A root that does not exist is an error too: bisync never
/// creates it.
fn incomplete_side_error(
    side: &str,
    spec: &str,
    root_missing: bool,
    first_error: Option<&TransferErrorInfo>,
    nothing_changed: bool,
) -> Error {
    let outcome = if nothing_changed {
        "nothing was changed on either side"
    } else {
        "nothing was changed after the listing failed"
    };
    if root_missing {
        return Error::not_found(format!(
            "bisync side {side} root `{spec}` does not exist; {outcome}. Create it (or correct the path) and run bisync again"
        ));
    }
    let (kind, retry, detail) = match first_error {
        Some(info) => (info.kind, info.retry_class, info.message.as_str()),
        None => (
            ErrorKind::Io,
            RetryClass::Permanent,
            "the listing ended early",
        ),
    };
    Error::new(
        kind,
        retry,
        format!(
            "bisync side {side} (`{spec}`) could not be listed completely, so files it did not report cannot be told apart from deleted ones; {outcome}: {detail}"
        ),
    )
}

/// Attribute rules (`--min/max-size`, `--min/max-age`) can pass on one side and fail on
/// the other. A path whose entry fails them on either side is held: it is neither
/// transferred, overwritten nor deleted on either side, and its baseline is untouched.
fn attributes_admit(filter: &FilterSet, a: Option<&Entry>, b: Option<&Entry>, now_ns: i64) -> bool {
    a.is_none_or(|e| filter.matches_entry_attributes(e, now_ns))
        && b.is_none_or(|e| filter.matches_entry_attributes(e, now_ns))
}

/// One side of the pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Side {
    A,
    B,
}

impl Side {
    pub(super) fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// How messages name the side.
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
}

/// What every phase of one run reads: its configuration, the pair and the run's shared
/// services, fixed once the pair's history is known.
pub(super) struct RunCtx<'a> {
    pub(super) cfg: &'a BisyncConfig,
    pub(super) pair_key: &'a str,
    /// The pair's baseline rows are not a merge base this run ([`PairHistory::resync`]).
    pub(super) resync: bool,
    /// Phases 1 and 2 run over one streaming merge of both listings instead of the index
    /// ([`can_stream_merge`]).
    pub(super) streaming: bool,
    pub(super) a_caps: Capabilities,
    pub(super) b_caps: Capabilities,
    pub(super) bwlimit: Option<&'a Arc<BandwidthLimiter>>,
    pub(super) emitter: &'a JobEventEmitter,
    /// When observation started: the reference time of the age filters.
    pub(super) scan_started_ns: i64,
}

impl RunCtx<'_> {
    pub(super) fn prefix(&self, side: Side) -> &RelPath {
        match side {
            Side::A => &self.cfg.a_prefix,
            Side::B => &self.cfg.b_prefix,
        }
    }

    pub(super) fn caps(&self, side: Side) -> &Capabilities {
        match side {
            Side::A => &self.a_caps,
            Side::B => &self.b_caps,
        }
    }

    fn spec(&self, side: Side) -> &str {
        match side {
            Side::A => &self.cfg.a_spec,
            Side::B => &self.cfg.b_spec,
        }
    }

    fn mkdir_concurrency(&self) -> usize {
        self.cfg.transfers.clamp(1, 8)
    }

    fn copy_concurrency(&self) -> usize {
        self.cfg.transfers.max(1)
    }

    pub(super) fn delete_concurrency(&self) -> usize {
        self.cfg.transfers.clamp(1, 16)
    }
}

/// What the journal records about the pair, read before anything else, and what that
/// makes of this run.
struct PairHistory {
    pair_key: String,
    /// The pair state the last bisync of the pair left.
    prev: Option<BisyncPairState>,
    /// No completed bisync is recorded for the pair ([`BisyncReport::implicit_resync`]).
    implicit_resync: bool,
    /// `--resync` or an implicit resync: the pair's baseline rows are not a merge base.
    resync: bool,
    /// The pair has baseline rows (not looked up under `--resync` or
    /// `--force-empty-side`).
    has_existing_baselines: bool,
    /// `filter_hash` of the pair state written before the run completes cleanly.
    interim_filter_hash: String,
}

impl PairHistory {
    /// The empty-side guard applies: both sides held files after the last run, or the
    /// pair has baselines.
    fn needs_empty_side_guard(&self, cfg: &BisyncConfig) -> bool {
        !cfg.resync
            && !cfg.force_empty_side
            && (self
                .prev
                .as_ref()
                .is_some_and(|prev| prev.last_a_files > 0 && prev.last_b_files > 0)
                || self.has_existing_baselines)
    }

    /// Empty-side disaster guard: one side observed no file while the other observed
    /// some, although both held files last time (or baselines exist). Such a side is more
    /// likely unmounted or unreachable than emptied, so the run stops before mirroring it.
    fn check_empty_side(&self, cfg: &BisyncConfig, obs_a: u64, obs_b: u64) -> Result<()> {
        if cfg.resync || cfg.force_empty_side {
            return Ok(());
        }
        let empty_side = if obs_a == 0 && obs_b > 0 {
            Some("side A")
        } else if obs_b == 0 && obs_a > 0 {
            Some("side B")
        } else {
            None
        };
        if let Some(side) = empty_side {
            if let Some(ref prev) = self.prev
                && prev.last_a_files > 0
                && prev.last_b_files > 0
            {
                return Err(Error::precondition_failed(format!(
                    "bisync empty-side safety guard: {side} unexpectedly observed 0 files (previously {} on A, {} on B); check mounts/credentials or pass --force-empty-side",
                    prev.last_a_files, prev.last_b_files
                )));
            }
            if self.has_existing_baselines {
                return Err(Error::precondition_failed(format!(
                    "bisync empty-side safety guard: {side} unexpectedly observed 0 files while prior sync baselines exist; check mounts/credentials or pass --force-empty-side or --resync"
                )));
            }
        }
        Ok(())
    }

    /// The pair state written while the run has not completed cleanly: under a resync its
    /// `filter_hash` keeps the `resync-pending:` mark ([`Self::interim_filter_hash`]).
    fn interim_state(&self, obs_a: u64, obs_b: u64, now_s: i64) -> BisyncPairState {
        BisyncPairState {
            pair_key: self.pair_key.clone(),
            filter_hash: self.interim_filter_hash.clone(),
            last_a_files: obs_a,
            last_b_files: obs_b,
            updated_at: now_s,
        }
    }
}

/// Whether Phases 1 and 2 can run over one zero-disk streaming merge of both listings:
/// both sides list in UTF-8 order and are case-sensitive, and no `--files-from` applies.
fn can_stream_merge(
    cfg: &BisyncConfig,
    pair: &PairHistory,
    a_caps: &Capabilities,
    b_caps: &Capabilities,
) -> bool {
    // When filters are active alongside the empty-side guard, use the full-observation
    // `SyncDiffIndex` path so we know exact post-filter file counts on both sides BEFORE
    // any Phase 2 mutation. For unfiltered ordered S3/GCS/Azure streams, Gear 1 Page 1
    // proves non-emptiness in O(1) RAM before item 0!
    a_caps.supports_ordered_utf8_list
        && b_caps.supports_ordered_utf8_list
        && a_caps.case_sensitive
        && b_caps.case_sensitive
        && cfg.filter.files_from_paths().is_none()
        && !(pair.needs_empty_side_guard(cfg) && !cfg.filter.is_empty())
}

pub struct BisyncEngine {
    pub(super) side_a: Arc<dyn StorageBackend>,
    pub(super) side_b: Arc<dyn StorageBackend>,
    /// The caller's journal wrapped in a [`DurabilityFence`] over both sides.
    pub(super) journal: Arc<dyn JournalStore>,
    pub(super) fence: Arc<DurabilityFence>,
    pub(super) pool: BufferPool,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) cancel: CancelFlag,
    pub(super) progress: Option<Arc<TransferProgress>>,
    pub(super) events: Option<Arc<dyn EventSink>>,
}

impl BisyncEngine {
    pub fn new(
        side_a: Arc<dyn StorageBackend>,
        side_b: Arc<dyn StorageBackend>,
        journal: Arc<dyn JournalStore>,
        pool: BufferPool,
        clock: Arc<dyn Clock>,
        cancel: CancelFlag,
    ) -> Self {
        let fence =
            DurabilityFence::new(journal, vec![side_a.clone(), side_b.clone()], clock.clone());
        Self {
            side_a,
            side_b,
            journal: fence.clone(),
            fence,
            pool,
            clock,
            cancel,
            progress: None,
            events: None,
        }
    }

    pub fn with_progress(mut self, progress: Arc<TransferProgress>) -> Self {
        self.progress = Some(progress);
        self
    }

    pub fn with_event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.events = Some(sink);
        self
    }

    fn set_phase(&self, emitter: &JobEventEmitter, phase: TransferPhase) {
        if let Some(p) = &self.progress {
            p.set_phase(phase);
        }
        emitter.emit_phase(phase);
    }

    pub(super) fn backend(&self, side: Side) -> &Arc<dyn StorageBackend> {
        match side {
            Side::A => &self.side_a,
            Side::B => &self.side_b,
        }
    }

    /// Count and emit a per-item error, then hand it back for the report.
    pub(super) fn counted_error(
        &self,
        emitter: &JobEventEmitter,
        info: TransferErrorInfo,
    ) -> TransferErrorInfo {
        if let Some(p) = &self.progress {
            p.inc_errors();
        }
        emitter.emit_error(info.clone());
        info
    }

    pub async fn run(
        &self,
        cfg: &BisyncConfig,
        index: Arc<dyn SyncDiffIndex>,
    ) -> Result<BisyncReport> {
        // One retry budget for the whole run, shared by every per-file transfer.
        let mut run_cfg = cfg.clone();
        run_cfg.run_retry_quota = Some(Arc::new(crate::engine::TokenBucketRetryQuota::default()));
        let cfg = &run_cfg;
        check_backend_roots(
            self.side_a.as_ref(),
            &cfg.a_prefix,
            self.side_b.as_ref(),
            &cfg.b_prefix,
            &cfg.filter,
        )?;
        crate::engine::validate_max_delete_percent(cfg.max_delete_percent)?;
        let bwlimit = self.bandwidth_limiter(cfg)?;

        let (event_guard, emitter) =
            JobEventGuard::start(&cfg.job_id, JobMode::Sync, self.events.clone());

        let mut started_job: Option<JobRecord> = None;
        let run_res = self
            .run_phases(cfg, &index, bwlimit.as_ref(), &emitter, &mut started_job)
            .await;

        match run_res {
            Ok(report) => {
                event_guard.finish(
                    report.copied_a_to_b + report.copied_b_to_a,
                    report.converged_skipped,
                    report.bytes_transferred,
                    report.errors.len(),
                    report.conflicts.len(),
                    report.cancelled,
                );
                Ok(report)
            }
            Err(err) => {
                if let Some(mut job) = started_job
                    && job.status == JobStatus::Running
                {
                    let fail_status = if err.retry == crate::error::RetryClass::Cancelled
                        || self.cancel.is_cancelled()
                    {
                        JobStatus::Paused
                    } else {
                        JobStatus::Failed
                    };
                    let _ = self.finish_job(&mut job, fail_status, cfg.dry_run).await;
                }
                event_guard.finish_err(&err);
                Err(err)
            }
        }
    }

    /// The run's bandwidth limit: the time-of-day schedule, else the fixed rate.
    fn bandwidth_limiter(&self, cfg: &BisyncConfig) -> Result<Option<Arc<BandwidthLimiter>>> {
        if let Some(ref sched) = cfg.bwlimit_schedule {
            Ok(Some(BandwidthLimiter::from_schedule_with_clock(
                sched.clone(),
                self.clock.clone(),
            )?))
        } else {
            cfg.bwlimit_bytes_per_sec
                .map(|rate| BandwidthLimiter::new_with_clock(rate, self.clock.clone()))
                .transpose()
        }
    }

    /// The phases of a run, in order. `started_job` receives the job record once it is
    /// written, so [`Self::run`] can close the job when a phase fails.
    async fn run_phases(
        &self,
        cfg: &BisyncConfig,
        index: &Arc<dyn SyncDiffIndex>,
        bwlimit: Option<&Arc<BandwidthLimiter>>,
        emitter: &JobEventEmitter,
        started_job: &mut Option<JobRecord>,
    ) -> Result<BisyncReport> {
        let now_s = self.clock.now_unix_secs();
        let scan_started_ns = self.clock.now_unix_nanos();
        let pair = self.read_pair_history(cfg).await?;
        let job = started_job.insert(self.start_job(cfg, now_s).await?);

        let a_caps = self.side_a.capabilities();
        let b_caps = self.side_b.capabilities();
        let active_ops = self.load_active_ops_for_bisync(cfg).await?;
        let sides = (self.side_a.clone(), self.side_b.clone());
        let mut run = RunState::new(job, cfg, pair.implicit_resync, active_ops, sides);
        let mut ctx = RunCtx {
            cfg,
            pair_key: &pair.pair_key,
            resync: pair.resync,
            streaming: can_stream_merge(cfg, &pair, &a_caps, &b_caps),
            a_caps,
            b_caps,
            bwlimit,
            emitter,
            scan_started_ns,
        };

        // Phases 1 and 2: observe both sides, then plan and execute copies, conflict
        // resolutions and directories chunk by chunk. Deletes are only queued.
        let merged = if ctx.streaming {
            self.reconcile_streaming(&ctx, &pair, &mut run).await?
        } else {
            MergeEnd::NeedsIndex
        };
        let allow_deletes = match merged {
            MergeEnd::Reconciled { allow_deletes } => allow_deletes,
            MergeEnd::NeedsIndex => {
                if ctx.streaming {
                    // Start over like the run after an interrupted one, which trusts only
                    // copies that are durable and recorded.
                    if !cfg.dry_run {
                        self.fence.drain().await?;
                    }
                    let active_ops = self.load_active_ops_for_bisync(cfg).await?;
                    run.restart(cfg, now_s, active_ops);
                    ctx.streaming = false;
                }
                self.reconcile_indexed(&ctx, &pair, &mut run, index).await?
            }
        };

        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        if run.report.cancelled {
            return self.pause_cancelled_run(&ctx, &pair, run).await;
        }

        self.set_phase(emitter, TransferPhase::Finalizing);

        // Flush deferred local writes on both sides, then commit the baselines held
        // back behind that flush, BEFORE Phase-3 deletes (D2 batch durability).
        if !cfg.dry_run {
            self.fence.drain().await?;
        }

        let deletes_tripped = self.enforce_delete_limits(&ctx, &mut run);

        // Phase 3: Apply deletions & retire stale baseline rows ONLY if both sides were
        // observed completely and zero errors occurred on observations & copies!
        let deleted_files = if allow_deletes
            && !deletes_tripped
            && !run.report.has_errors()
            && !run.report.cancelled
        {
            self.apply_deletes(&ctx, &mut run).await?
        } else {
            if (!allow_deletes || run.report.has_errors()) && run.planned_deletes > 0 {
                warn!("skipping bisync deletions due to observation/transfer errors");
            }
            (0, 0)
        };

        self.finish_run(&ctx, &pair, run, deleted_files).await
    }

    /// Read what the journal records about the pair and decide what its baseline rows are
    /// worth to this run. Fails when the filter rules changed since the last bisync.
    async fn read_pair_history(&self, cfg: &BisyncConfig) -> Result<PairHistory> {
        let pair_key = make_prefixed_pair_key(
            &self.side_a.endpoint_identity(),
            &cfg.a_prefix,
            &self.side_b.endpoint_identity(),
            &cfg.b_prefix,
        );
        let prev = self.journal.get_bisync_state(&pair_key).await?;
        // Baseline rows are a three-way merge base only once a bisync of this pair has
        // completed (one-way `copy`/`sync` runs share the pair key and write rows they
        // never retire). Without one, or after a resync that did not complete, the run
        // is a union merge like `--resync`.
        let prev_resync_pending = prev
            .as_ref()
            .is_some_and(|prev| is_resync_pending(&prev.filter_hash));
        let implicit_resync = !cfg.resync && (prev.is_none() || prev_resync_pending);
        let resync = cfg.resync || implicit_resync;
        let has_existing_baselines = if cfg.resync || cfg.force_empty_side {
            false
        } else {
            !self
                .journal
                .next_baseline_page(&pair_key, None, 1)
                .await?
                .is_empty()
        };
        let cur_filter_hash = cfg.filter.fingerprint_sha256();
        if !resync
            && let Some(ref prev) = prev
            && prev.filter_hash != cur_filter_hash
        {
            return Err(Error::precondition_failed(
                "bisync filter rules changed since last sync; re-run with --resync to rebuild baseline safely",
            ));
        }
        // Pair state written before this run completes cleanly: a resync stays pending
        // until then, so an interrupted one is redone rather than trusted.
        let interim_filter_hash = pair_state_filter_hash(cur_filter_hash, resync);
        if implicit_resync {
            tracing::info!(
                pair_key = %pair_key,
                "no completed bisync recorded for this pair: merging both sides like --resync (no deletions)"
            );
        }
        Ok(PairHistory {
            pair_key,
            prev,
            implicit_resync,
            resync,
            has_existing_baselines,
            interim_filter_hash,
        })
    }

    /// Record the job as running (not in a dry run).
    async fn start_job(&self, cfg: &BisyncConfig, now_s: i64) -> Result<JobRecord> {
        let job = JobRecord {
            job_id: cfg.job_id.clone(),
            mode: JobMode::Sync,
            src_spec: cfg.a_spec.clone(),
            dst_spec: cfg.b_spec.clone(),
            status: JobStatus::Running,
            files_total: 0,
            files_done: 0,
            bytes_total: 0,
            bytes_done: 0,
            created_at: now_s,
            updated_at: now_s,
            options_json: None,
            resume_cursor: None,
        };
        if !cfg.dry_run {
            self.journal.upsert_job(&job).await?;
        }
        Ok(job)
    }

    /// Pause a cancelled run. Nothing is deleted.
    async fn pause_cancelled_run(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: RunState<'_>,
    ) -> Result<BisyncReport> {
        self.persist_pending_resync(ctx, pair, &run).await;
        run.job.bytes_done = run.report.bytes_transferred;
        self.finish_job(run.job, JobStatus::Paused, ctx.cfg.dry_run)
            .await?;
        Ok(run.report)
    }

    /// A resync that did not complete cleanly but created files records the pair state
    /// with them counted, still `resync-pending:` (best effort).
    async fn persist_pending_resync(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: &RunState<'_>,
    ) {
        let (created_a, created_b) = (run.a.created_files, run.b.created_files);
        if !ctx.cfg.dry_run && pair.resync && (created_a > 0 || created_b > 0) {
            let _ = self
                .journal
                .upsert_bisync_state(&pair.interim_state(
                    run.a.observed_files.saturating_add(created_a),
                    run.b.observed_files.saturating_add(created_b),
                    self.clock.now_unix_secs(),
                ))
                .await;
        }
    }

    /// Enforce `--max-delete` (explicit count or default percentage) circuit breaker
    /// BEFORE performing any deletion! A trip is reported as an error, which keeps Phase 3
    /// from running. Returns whether it tripped.
    fn enforce_delete_limits(&self, ctx: &RunCtx<'_>, run: &mut RunState<'_>) -> bool {
        let Some(msg) = delete_limit_breach(ctx.cfg, run) else {
            return false;
        };
        let err = Error::precondition_failed(msg.clone());
        let info = TransferErrorInfo::from_error_with_message(None, &err, msg);
        run.report.push_error(self.counted_error(ctx.emitter, info));
        true
    }

    /// Phase 3: delete what the run planned, side A then side B, then retire the baseline
    /// rows of files gone from both sides. Returns the files deleted on each side.
    async fn apply_deletes(&self, ctx: &RunCtx<'_>, run: &mut RunState<'_>) -> Result<(u64, u64)> {
        let (deleted_a, deleted_files_a) = self
            .execute_side_delete_logs(
                ctx,
                Side::A,
                run.a.deletes.take(),
                &run.a.protected,
                &mut run.report,
            )
            .await?;
        run.report.deleted_on_a += deleted_a;

        let mut deleted_files_b = 0;
        if !run.report.cancelled {
            let (deleted_b, del_files_b) = self
                .execute_side_delete_logs(
                    ctx,
                    Side::B,
                    run.b.deletes.take(),
                    &run.b.protected,
                    &mut run.report,
                )
                .await?;
            run.report.deleted_on_b += deleted_b;
            deleted_files_b = del_files_b;
        }

        if !ctx.cfg.dry_run && !run.report.cancelled && !run.report.has_errors() {
            self.retire_stale_baselines(ctx, run).await?;
        }
        Ok((deleted_files_a, deleted_files_b))
    }

    /// Retire the baseline rows of files gone from both sides (clean runs only): on the
    /// indexed path the rows no listing reported, on the streaming path the rows the merge
    /// collected.
    async fn retire_stale_baselines(&self, ctx: &RunCtx<'_>, run: &mut RunState<'_>) -> Result<()> {
        if let Some(listed) = &run.listed_paths {
            self.retire_unlisted_baselines(ctx.pair_key, listed, &run.keep_rows, &ctx.cfg.filter)
                .await
        } else if !run.deferred_retires.is_empty() {
            let log = std::mem::replace(&mut run.deferred_retires, DeleteSpillLog::new(None));
            self.retire_deferred_baselines(ctx.pair_key, log, &run.keep_rows, &mut run.report)
                .await
        } else {
            Ok(())
        }
    }

    /// Retire every baseline row of the pair whose path neither listing reported (a file
    /// deleted on both sides), within the filter's name scope. Indexed path, clean runs only.
    async fn retire_unlisted_baselines(
        &self,
        pair_key: &str,
        listed: &ListedPaths,
        keep: &KeepRows,
        filter: &FilterSet,
    ) -> Result<()> {
        if listed.overflowed || keep.overflowed {
            return Ok(());
        }
        let mut after: Option<String> = None;
        let mut stale: Vec<RelPath> = Vec::new();
        loop {
            if self.cancel.is_cancelled() {
                return Ok(());
            }
            let page = match self
                .journal
                .next_baseline_page(pair_key, after.as_deref(), DIFF_PAGE_SIZE)
                .await
            {
                Ok(page) => page,
                Err(e) if e.kind == ErrorKind::Unsupported => {
                    warn!("journal cannot page baselines; stale bisync baselines are kept");
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            let Some(last) = page.last() else {
                return Ok(());
            };
            after = Some(last.nfc_path.as_str().to_string());
            stale.clear();
            for row in page {
                if row.kind == EntryKind::File
                    && !listed.contains(&row.nfc_path)
                    && !keep.contains(&row.nfc_path)
                    && in_name_scope(filter, &row.nfc_path)
                {
                    stale.push(row.nfc_path);
                }
            }
            if !stale.is_empty() {
                self.journal
                    .delete_baselines_batch(pair_key, &stale)
                    .await?;
            }
        }
    }

    /// Retire the baseline rows a streaming run collected ([`merge::BaselineRetireCursor`]),
    /// except the rows it keeps ([`KeepRows`]). Clean runs only.
    async fn retire_deferred_baselines(
        &self,
        pair_key: &str,
        log: DeleteSpillLog,
        keep: &KeepRows,
        report: &mut BisyncReport,
    ) -> Result<()> {
        let mut reader = log.into_reader_async().await?;
        let mut raw_chunk = Vec::with_capacity(DIFF_PAGE_SIZE);
        let mut keys = Vec::with_capacity(DIFF_PAGE_SIZE);
        while reader
            .next_chunk_async(DIFF_PAGE_SIZE, &mut raw_chunk)
            .await?
            > 0
        {
            if self.cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            keys.clear();
            for item in raw_chunk.drain(..) {
                if !keep.contains(&item.nfc_path) {
                    keys.push(item.nfc_path);
                }
            }
            if !keys.is_empty() {
                self.journal.delete_baselines_batch(pair_key, &keys).await?;
            }
        }
        Ok(())
    }

    /// Close the run: the job's final status and, for a clean run, the pair state that
    /// makes the pair's baselines a merge base for the next run.
    async fn finish_run(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        mut run: RunState<'_>,
        (deleted_files_a, deleted_files_b): (u64, u64),
    ) -> Result<BisyncReport> {
        let cfg = ctx.cfg;
        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        let status = if run.report.cancelled {
            JobStatus::Paused
        } else if run.report.has_errors() {
            JobStatus::Failed
        } else if run.report.has_conflicts() {
            JobStatus::CompletedWithConflicts
        } else {
            JobStatus::Completed
        };
        run.job.bytes_done = run.report.bytes_transferred;
        self.finish_job(run.job, status, cfg.dry_run).await?;
        let report = &run.report;
        if !cfg.dry_run
            && !report.cancelled
            && !report.has_errors()
            && report.a_observation_complete
            && report.b_observation_complete
        {
            // A clean run: every baseline row of the pair is now trustworthy (a resync
            // dropped or rewrote every row it did not confirm and retired the rest),
            // unless retirement had to be skipped past its memory bound.
            let retire_skipped =
                run.keep_rows.overflowed || run.listed_paths.as_ref().is_some_and(|l| l.overflowed);
            let final_a_files = run
                .a
                .observed_files
                .saturating_add(run.a.created_files)
                .saturating_sub(deleted_files_a);
            let final_b_files = run
                .b
                .observed_files
                .saturating_add(run.b.created_files)
                .saturating_sub(deleted_files_b);
            self.journal
                .upsert_bisync_state(&BisyncPairState {
                    pair_key: pair.pair_key.clone(),
                    filter_hash: pair_state_filter_hash(
                        cfg.filter.fingerprint_sha256(),
                        pair.resync && retire_skipped,
                    ),
                    last_a_files: final_a_files,
                    last_b_files: final_b_files,
                    updated_at: self.clock.now_unix_secs(),
                })
                .await?;
        } else {
            self.persist_pending_resync(ctx, pair, &run).await;
        }
        self.set_phase(ctx.emitter, TransferPhase::Completed);
        Ok(run.report)
    }

    /// Mark the job failed, then return `err` (or the journal's error if that failed).
    async fn fail_job(&self, job: &mut JobRecord, dry_run: bool, err: Error) -> Error {
        match self.finish_job(job, JobStatus::Failed, dry_run).await {
            Ok(()) => err,
            Err(journal_err) => journal_err,
        }
    }

    async fn finish_job(
        &self,
        job: &mut JobRecord,
        status: JobStatus,
        dry_run: bool,
    ) -> Result<()> {
        if !dry_run {
            job.status = status;
            job.updated_at = self.clock.now_unix_secs();
            self.journal.upsert_job(job).await?;
        }
        Ok(())
    }
}
