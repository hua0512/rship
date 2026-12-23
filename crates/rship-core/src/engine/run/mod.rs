//! Full directory Observation -> Planning -> Transfer -> (`--delete-after`) engine loop.
//!
//! [`TransferEngine::run`] validates the request, starts the job, picks a planning
//! strategy and closes the job. Each strategy lists both sides, pairs entries, applies the
//! admission rules of [`super::safety`] and feeds the admitted source entries to the shared
//! consumer ([`consumer::SourcePass`]), which decides and dispatches them. Destination-only
//! entries become a [`delete::DeletePlan`], run after the transfers (or, on the indexed
//! path, before or during them):
//!
//! - [`streaming`]: ordered two-pointer merge of two sorted listings (S3, GCS, Azure).
//! - [`pipelined`]: unordered source listing against a bounded destination snapshot, so
//!   transfers start while the source is still being listed.
//! - [`indexed`]: both sides observed into the run's `SyncDiffIndex` first (every other
//!   case, including the pipelined path once its destination snapshot overflows).
//!
//! `--files-from` without `--delete` and single-file transfers take the direct-stat paths
//! in `super::single_file` instead.

mod consumer;
mod delete;
mod indexed;
mod observed;
mod pipelined;
mod streaming;

use futures::StreamExt;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tracing::info;

use crate::backend::BackendPath;
use crate::error::{Result, RetryClass};
use crate::path::RelPath;
use crate::progress::{JobEventEmitter, JobEventGuard, TransferPhase};
use crate::state::{BaselineMode, JobMode, JobRecord, JobStatus, SyncDiffIndex};
use crate::types::{Capabilities, EntryKind};

use super::diff::SafeWatermarkTracker;
use super::pool::TransferWorkerPool;
use super::task::archive_dst_file_to_backup;
use super::{
    DeleteMode, EngineConfig, RunReport, TransferEngine, TransferErrorInfo, check_backend_roots,
    make_prefixed_pair_key, validate_backup_dir_overlap, validate_max_delete_percent,
};
pub(in crate::engine) use consumer::{ActiveOps, PlanCtx, SourceSkip};
use consumer::{ObservedSrcDirs, mkdir_concurrency};
pub(in crate::engine) use indexed::IndexObservation;
pub(in crate::engine) use observed::ObservedSide;
pub use observed::{ListingError, item_listing_error};
use streaming::MergeOutcome;

pub(super) const STREAM_MERGE_BATCH_SIZE: usize = 1000;
pub(super) const DELETE_FILE_CHUNK: usize = 1000;

pub(super) type PageMkdirItem = (RelPath, Option<(RelPath, BackendPath)>, Option<String>);

pub(super) fn resolve_final_status(report: &RunReport) -> JobStatus {
    if report.cancelled {
        JobStatus::Paused
    } else if !report.errors.is_empty() {
        JobStatus::Failed
    } else if !report.conflicts.is_empty() {
        JobStatus::CompletedWithConflicts
    } else {
        JobStatus::Completed
    }
}

/// What every planning strategy of one [`TransferEngine::run`] shares.
pub(super) struct RunCtx<'a> {
    pub(super) cfg: &'a EngineConfig,
    pub(super) pair_key: &'a str,
    pub(super) emitter: &'a JobEventEmitter,
    pub(super) scan_started_ns: i64,
    /// `sync` with `--delete`: destination-only entries are planned for deletion.
    pub(super) will_delete: bool,
    pub(super) src_caps: Capabilities,
    pub(super) dst_caps: Capabilities,
    /// Progress of the earlier attempts of a resumed job; this run's counters add to it.
    pub(super) base_files_done: u64,
    pub(super) base_bytes_done: u64,
}

impl RunCtx<'_> {
    /// Zero-disk streaming merge-join fast path for ordered UTF-8 case-sensitive object
    /// stores (S3, GCS, Azure):
    /// - Small buckets (<= 1,000 objects/side): Gear 1 executes 1 RPC/side, knows exact
    ///   totals immediately, creates 0 disk files, and starts transferring on Page 1.
    /// - Massive buckets (40M+ objects): Gear 2 dynamic midpoint work-stealing bisection
    ///   streams in O(1) RAM with zero SQLite index and zero local disk amplification.
    fn can_stream_merge(&self) -> bool {
        self.src_caps.supports_ordered_utf8_list
            && self.dst_caps.supports_ordered_utf8_list
            && self.src_caps.case_sensitive
            && self.dst_caps.case_sensitive
            && self.cfg.filter.files_from_paths().is_none()
            && !self.cfg.no_traverse
            && self.deletes_only_after_transfers()
    }

    /// Pipelined unordered streaming: no duplicate names on the source and a
    /// case-sensitive destination, so no collision can surface mid-stream (not in dry
    /// runs).
    fn can_pipeline_unordered(&self) -> bool {
        !self.cfg.dry_run
            && !self.src_caps.allows_duplicate_names
            && self.dst_caps.case_sensitive
            && self.cfg.filter.files_from_paths().is_none()
            && !self.cfg.no_traverse
            && self.deletes_only_after_transfers()
    }

    /// No deletes, or `--delete-after`: the only delete mode the streaming strategies
    /// support (they learn the destination-only entries while transferring).
    fn deletes_only_after_transfers(&self) -> bool {
        !(self.will_delete && self.cfg.delete_mode != DeleteMode::After)
    }

    /// Set the job's done counters from `report` (plus the earlier attempts').
    fn sync_job_counters(&self, job: &mut JobRecord, report: &RunReport) {
        job.files_done = self
            .base_files_done
            .saturating_add(report.files_transferred);
        job.bytes_done = self
            .base_bytes_done
            .saturating_add(report.bytes_transferred);
    }
}

/// Whether planned destination deletes may run: both sides were completely observed and
/// nothing failed so far. A failed or partial listing is unknown state, never absence.
fn deletes_allowed(report: &RunReport) -> bool {
    report.src_observation_complete && report.dst_observation_complete && report.errors.is_empty()
}

impl TransferEngine {
    /// Execute a full Observation -> Planning -> Transfer -> (--delete-after) run.
    pub async fn run(
        &self,
        cfg: &EngineConfig,
        index: Arc<dyn SyncDiffIndex>,
    ) -> Result<RunReport> {
        let mut run_cfg = cfg.clone();
        run_cfg.pin_run_retry_quota(self.dst.as_ref());
        run_cfg.ensure_run_scratch_dir();
        let cfg = &run_cfg;
        validate_max_delete_percent(cfg.max_delete_percent)?;
        let will_delete = cfg.delete && matches!(cfg.mode, JobMode::Sync);
        self.validate_roots(cfg)?;

        // Streaming direct-stat fast path for `--files-from` without `--delete`:
        // bypasses `SyncDiffIndex` completely so 500k-line manifests stream in 512-file
        // chunks with `O(1)` memory and zero disk index amplification.
        if !will_delete && let Some(listed) = cfg.filter.files_from_paths() {
            return self.run_file_list(cfg, listed).await;
        }

        let now_s = self.clock.now_unix_secs();
        let scan_started_ns = self.clock.now_unix_nanos();
        let pair_key = make_prefixed_pair_key(
            &self.src.endpoint_identity(),
            &cfg.src_prefix,
            &self.dst.endpoint_identity(),
            &cfg.dst_prefix,
        );
        let mut job = self.start_job(cfg, now_s).await?;
        let mut report = RunReport {
            job_id: cfg.job_id.clone(),
            ..Default::default()
        };
        let (event_guard, emitter) =
            JobEventGuard::start(&cfg.job_id, cfg.mode, self.events.clone());
        let ctx = RunCtx {
            cfg,
            pair_key: &pair_key,
            emitter: &emitter,
            scan_started_ns,
            will_delete,
            src_caps: self.src.capabilities(),
            dst_caps: self.dst.capabilities(),
            base_files_done: job.files_done,
            base_bytes_done: job.bytes_done,
        };
        let res = self
            .run_strategy(&ctx, index, &mut job, &mut report)
            .await
            .map(|()| report);
        self.close_job(&event_guard, res, Some(&mut job), cfg.dry_run)
            .await
    }

    /// Refuse overlapping source and destination trees, and a `--backup-dir` overlapping
    /// either, before scanning or mutating anything (rclone `TestSyncOverlap`,
    /// `TestSyncOverlapWithFilter`, `TestSyncBackupDir`).
    pub(super) fn validate_roots(&self, cfg: &EngineConfig) -> Result<()> {
        check_backend_roots(
            self.src.as_ref(),
            &cfg.src_prefix,
            self.dst.as_ref(),
            &cfg.dst_prefix,
            &cfg.filter,
        )?;
        if let Some(ref bk) = cfg.backup_dir {
            validate_backup_dir_overlap(
                self.src.as_ref(),
                &cfg.src_prefix,
                self.dst.as_ref(),
                &cfg.dst_prefix,
                bk,
            )?;
        }
        Ok(())
    }

    /// Write the job row of a directory run before it starts (not in dry runs). A resumed
    /// job keeps its creation time, and its done counters carry the earlier attempts'
    /// progress, which this run adds to.
    async fn start_job(&self, cfg: &EngineConfig, now_s: i64) -> Result<JobRecord> {
        let prev_job = if !cfg.dry_run {
            self.journal.get_job(&cfg.job_id).await?
        } else {
            None
        };
        let base_files_done = prev_job.as_ref().map_or(0, |j| j.files_done);
        let base_bytes_done = prev_job.as_ref().map_or(0, |j| j.bytes_done);
        let created_at = prev_job.as_ref().map_or(now_s, |j| j.created_at);
        let job = JobRecord {
            job_id: cfg.job_id.clone(),
            mode: cfg.mode,
            src_spec: cfg.src_spec.clone(),
            dst_spec: cfg.dst_spec.clone(),
            status: JobStatus::Running,
            files_total: base_files_done,
            files_done: base_files_done,
            bytes_total: base_bytes_done,
            bytes_done: base_bytes_done,
            created_at,
            updated_at: now_s,
            options_json: cfg.options_json.clone(),
            resume_cursor: cfg.resume_cursor.clone(),
        };
        if !cfg.dry_run {
            self.journal.upsert_job(&job).await?;
        }
        Ok(job)
    }

    /// Pick the planning strategy and run it.
    async fn run_strategy(
        &self,
        ctx: &RunCtx<'_>,
        index: Arc<dyn SyncDiffIndex>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        if ctx.can_stream_merge() {
            match self.run_streaming_merge(ctx, job, report).await? {
                MergeOutcome::Done => return Ok(()),
                MergeOutcome::NeedsIndex => {}
            }
            info!("too many names sort differently in the two stores; comparing them by index");
            let merged = report.restart_comparison(cfg.dry_run);
            let observed = self
                .observe_both_sides(cfg, ctx.scan_started_ns, &index)
                .await;
            self.run_indexed(ctx, &index, observed, job, report).await?;
            // The second comparison found what the merge had transferred unchanged.
            if !cfg.delete_source_after_transfer {
                report.files_skipped = report.files_skipped.saturating_sub(merged);
            }
            return Ok(());
        }

        // Phase 1: Observation — either pipelined unordered streaming (`!allows_duplicate_names`
        // on `src` + case-sensitive `dst`), direct-stat (`--no-traverse` / `--files-from` without
        // `--delete`), or concurrent full-tree observation into adaptive hybrid SyncIndex.
        self.set_phase(ctx.emitter, TransferPhase::Observing);
        let observed = if ctx.can_pipeline_unordered() {
            match self
                .observe_dst_for_pipeline(cfg, ctx.scan_started_ns, &index)
                .await
            {
                pipelined::DstPipelineLoad::InMemory(snapshot) => {
                    return self
                        .run_pipelined_unordered(ctx, snapshot, &index, job, report)
                        .await;
                }
                pipelined::DstPipelineLoad::SpilledToIndex(observed) => observed,
            }
        } else if let Some(listed) = cfg.filter.files_from_paths()
            && (cfg.no_traverse || !ctx.will_delete)
        {
            self.observe_files_from(cfg, listed, ctx.scan_started_ns, &index)
                .await
        } else {
            self.observe_both_sides(cfg, ctx.scan_started_ns, &index)
                .await
        };
        self.run_indexed(ctx, &index, observed, job, report).await
    }

    /// End a run's job and event stream. On success: `JobFinished` with the report's
    /// totals (the job row was already finished by the run). On an error: a job row still
    /// `Running` is marked `Paused` (cancelled) or `Failed`, and `JobFinished` carries the
    /// error.
    pub(in crate::engine) async fn close_job(
        &self,
        event_guard: &JobEventGuard,
        res: Result<RunReport>,
        job: Option<&mut JobRecord>,
        dry_run: bool,
    ) -> Result<RunReport> {
        match res {
            Ok(report) => {
                event_guard.finish(
                    report.files_transferred,
                    report.files_skipped,
                    report.bytes_transferred,
                    report.errors.len(),
                    report.conflicts.len(),
                    report.cancelled,
                );
                Ok(report)
            }
            Err(err) => {
                if let Some(job) = job
                    && job.status == JobStatus::Running
                {
                    let fail_status =
                        if err.retry == RetryClass::Cancelled || self.cancel.is_cancelled() {
                            JobStatus::Paused
                        } else {
                            JobStatus::Failed
                        };
                    let _ = self.finish_job(job, fail_status, dry_run).await;
                }
                event_guard.finish_err(&err);
                Err(err)
            }
        }
    }

    /// Count, announce and record one run error.
    pub(in crate::engine) fn report_error(
        &self,
        emitter: &JobEventEmitter,
        report: &mut RunReport,
        info: TransferErrorInfo,
    ) {
        if let Some(p) = &self.progress {
            p.inc_errors();
        }
        emitter.emit_error(info.clone());
        report.push_error(info);
    }

    /// The end of the transfers, common to every directory strategy once its
    /// [`consumer::SourcePass`] finished: make the transferred data durable and remove the
    /// source directories a `move --delete-empty-src-dirs` emptied. Returns `false` when
    /// the run was cancelled; the job is then paused ([`Self::pause_job`]).
    async fn end_transfers(
        &self,
        ctx: &RunCtx<'_>,
        observed_src_dirs: ObservedSrcDirs,
        watermark: Option<&SafeWatermarkTracker>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<bool> {
        self.set_phase(ctx.emitter, TransferPhase::Finalizing);
        if !ctx.cfg.dry_run {
            self.fence.drain().await?;
        }
        // Optional empty source directory cleanup after `move` (strictly gated on zero errors),
        // executed deepest-depth-first with bounded sibling concurrency.
        self.cleanup_empty_src_dirs(
            ctx.cfg,
            observed_src_dirs.into_by_depth(),
            mkdir_concurrency(ctx.cfg),
            report,
        )
        .await;
        if self.cancel.is_cancelled() {
            self.pause_job(ctx, watermark, job, report).await?;
            return Ok(false);
        }
        Ok(true)
    }

    /// Mark the run cancelled and the job `Paused`, keeping the resume cursor of what
    /// completed (streaming merge).
    async fn pause_job(
        &self,
        ctx: &RunCtx<'_>,
        watermark: Option<&SafeWatermarkTracker>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        report.cancelled = true;
        if let Some(cur) = watermark.and_then(SafeWatermarkTracker::current_watermark) {
            job.resume_cursor = Some(cur);
        }
        self.finish_job(job, JobStatus::Paused, ctx.cfg.dry_run)
            .await
    }

    /// Finish the job with the status the report calls for. A paused or failed job keeps a
    /// resume cursor (the watermark of what completed, on the streaming merge); any other
    /// clears it.
    async fn complete_job(
        &self,
        ctx: &RunCtx<'_>,
        watermark: Option<&SafeWatermarkTracker>,
        job: &mut JobRecord,
        report: &RunReport,
    ) -> Result<()> {
        let final_status = resolve_final_status(report);
        if matches!(final_status, JobStatus::Paused | JobStatus::Failed) {
            if let Some(cur) = watermark.and_then(SafeWatermarkTracker::current_watermark) {
                job.resume_cursor = Some(cur);
            }
        } else {
            job.resume_cursor = None;
        }
        ctx.sync_job_counters(job, report);
        self.finish_job(job, final_status, ctx.cfg.dry_run).await?;
        self.set_phase(ctx.emitter, TransferPhase::Completed);
        Ok(())
    }

    /// Spawn a 2-second debounced progress heartbeat task flushing live counters (and
    /// optional streaming resume watermark) to `journal.db`. Runs < 2s pay 0 extra writes.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_job_heartbeat(
        &self,
        job: &JobRecord,
        pool: &TransferWorkerPool,
        planned_files_total: Arc<AtomicU64>,
        planned_bytes_total: Arc<AtomicU64>,
        base_files_done: u64,
        base_bytes_done: u64,
        watermark: Option<SafeWatermarkTracker>,
    ) -> AbortOnDrop {
        let (done_files, done_bytes) = pool.progress_counters();
        let journal = self.journal.clone();
        let clock = self.clock.clone();
        let cancel = self.cancel.clone();
        let mut hb_job = job.clone();
        AbortOnDrop::new(tokio::spawn(async move {
            // Instant-sleep virtual clocks (DST) advance time on every `sleep`, so a
            // wall-clock debounce loop would spin virtual time; skip background ticks
            // and let finalization persist exact counters deterministically.
            if clock.is_instant_sleep() {
                return;
            }
            let mut last = (
                base_files_done,
                base_files_done,
                base_bytes_done,
                base_bytes_done,
            );
            let mut last_cursor: Option<String> = hb_job.resume_cursor.clone();
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = clock.sleep(Duration::from_secs(2)) => {
                        let cur = (
                            planned_files_total.load(Ordering::Relaxed),
                            base_files_done.saturating_add(done_files.load(Ordering::Relaxed)),
                            planned_bytes_total.load(Ordering::Relaxed),
                            base_bytes_done.saturating_add(done_bytes.load(Ordering::Relaxed)),
                        );
                        let cur_cursor = watermark
                            .as_ref()
                            .and_then(SafeWatermarkTracker::current_watermark)
                            .or_else(|| hb_job.resume_cursor.clone());
                        if cur != last || cur_cursor != last_cursor {
                            last = cur;
                            last_cursor = cur_cursor.clone();
                            hb_job.files_total = cur.0;
                            hb_job.files_done = cur.1;
                            hb_job.bytes_total = cur.2;
                            hb_job.bytes_done = cur.3;
                            hb_job.resume_cursor = cur_cursor;
                            hb_job.updated_at = clock.now_unix_secs();
                            let _ = journal.upsert_job(&hb_job).await;
                        }
                    }
                }
            }
        }))
    }

    /// Create missing destination directories depth-by-depth concurrently (handling
    /// optional `--force-type-replace` file backup + deletion before `mkdir`).
    pub(super) async fn execute_page_mkdirs(
        &self,
        plan: &PlanCtx<'_>,
        page_mkdirs: BTreeMap<usize, Vec<PageMkdirItem>>,
        mkdir_conc: usize,
        bwlimit: Option<&Arc<crate::bandwidth::BandwidthLimiter>>,
        watermark: Option<&SafeWatermarkTracker>,
        report: &mut RunReport,
    ) {
        let (cfg, emitter) = (plan.cfg, plan.emitter);
        if !page_mkdirs.is_empty() {
            self.set_phase(emitter, TransferPhase::CreatingDirs);
        }
        let mut replaced_file_baselines: Vec<RelPath> = Vec::new();
        for (_depth, dirs) in page_mkdirs {
            if self.cancel.is_cancelled() {
                break;
            }
            let mut results = futures::stream::iter(dirs)
                .map(|(target, replace_file, wk)| async move {
                    let (replaced_nfc, res) = self
                        .create_dst_dir(cfg, &target, replace_file, bwlimit)
                        .await;
                    (target, replaced_nfc, wk, res)
                })
                .buffer_unordered(mkdir_conc);
            while let Some((target, replaced_nfc, wk, res)) = results.next().await {
                if let Some(nfc) = replaced_nfc {
                    report.record_deleted(Some(emitter), nfc.as_str(), EntryKind::File, false);
                    if cfg.baseline_mode != BaselineMode::None {
                        replaced_file_baselines.push(nfc);
                    }
                }
                if let Err(e) = res {
                    if let (Some(wm), Some(wk)) = (watermark, wk.as_deref()) {
                        wm.mark_completed(wk, false);
                    }
                    if e.kind == crate::ErrorKind::Cancelled || self.cancel.is_cancelled() {
                        break;
                    }
                    let msg = format!("mkdir `{target}`: {e}");
                    let info = TransferErrorInfo::from_error_with_message(
                        Some(target.as_str().to_string()),
                        &e,
                        msg,
                    );
                    self.report_error(emitter, report, info);
                } else {
                    if let (Some(wm), Some(wk)) = (watermark, wk.as_deref()) {
                        wm.mark_completed(wk, true);
                    }
                    self.record_dir_created(report);
                }
            }
        }
        if !replaced_file_baselines.is_empty() {
            let _ = self
                .journal
                .delete_baselines_batch(plan.pair_key, &replaced_file_baselines)
                .await;
        }
    }

    /// Create one destination directory. Under `--force-type-replace` the file it replaces
    /// is archived first (`--backup-dir`) and deleted; its path is returned once deleted.
    async fn create_dst_dir(
        &self,
        cfg: &EngineConfig,
        target: &RelPath,
        replace_file: Option<(RelPath, BackendPath)>,
        bwlimit: Option<&Arc<crate::bandwidth::BandwidthLimiter>>,
    ) -> (Option<RelPath>, Result<()>) {
        let mut replaced_nfc = None;
        if let Some((nfc, full_del)) = replace_file {
            if let Some(ref bk) = cfg.backup_dir
                && !cfg.dry_run
                && let Err(e) = archive_dst_file_to_backup(
                    &self.dst,
                    &cfg.dst_prefix,
                    bk,
                    &nfc,
                    full_del.raw_path.as_deref(),
                    None,
                    &full_del,
                    &self.journal,
                    &self.pool,
                    &self.clock,
                    &self.cancel,
                    bwlimit,
                    cfg,
                )
                .await
            {
                return (None, Err(e));
            }
            if let Err(e) = self.dst.delete(&full_del).await {
                return (None, Err(e));
            }
            replaced_nfc = Some(nfc);
        }
        let res = tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(crate::Error::cancelled("transfer cancelled during mkdir")),
            r = self.dst.mkdir(target) => r,
        };
        (replaced_nfc, res)
    }

    pub(super) async fn cleanup_empty_src_dirs(
        &self,
        cfg: &EngineConfig,
        observed_src_dirs: BTreeMap<usize, Vec<BackendPath>>,
        mkdir_conc: usize,
        report: &RunReport,
    ) {
        if !(cfg.delete_source_after_transfer
            && cfg.delete_empty_src_dirs
            && !cfg.dry_run
            && !self.cancel.is_cancelled()
            && report.errors.is_empty()
            && report.conflicts.is_empty())
        {
            return;
        }
        for (_depth, dirs) in observed_src_dirs.into_iter().rev() {
            if self.cancel.is_cancelled() {
                break;
            }
            let src = self.src.clone();
            let mut stream = futures::stream::iter(dirs)
                .map(move |bp| {
                    let src = src.clone();
                    async move {
                        if let Ok(mut ls) = src.list_stream(&bp.nfc_path, false).await
                            && ls.next().await.is_none()
                        {
                            let _ = src.delete(&bp).await;
                        }
                    }
                })
                .buffer_unordered(mkdir_conc);
            while stream.next().await.is_some() {}
        }
    }
}

/// RAII guard that aborts a spawned background task whenever dropped (e.g. on early `?` return).
pub(super) struct AbortOnDrop(Option<tokio::task::JoinHandle<()>>);

impl AbortOnDrop {
    fn new(handle: tokio::task::JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    pub(super) async fn abort_and_await(mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
            let _ = h.await;
        }
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}
