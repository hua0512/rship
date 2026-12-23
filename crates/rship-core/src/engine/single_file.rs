//! Direct single-file (`run_single_file`) and explicit file-list (`run_file_list`)
//! fast paths without directory tree crawling or `SqliteSyncIndex` overhead.
//!
//! Neither feeds the shared consumer of the directory strategies (`run::consumer`): the
//! single-file path runs its one transfer inline, and the file-list path starts its worker
//! pool only with its first transfer, keeps no heartbeat and never creates directories or
//! deletes. Both reuse its pieces: the per-entry decision, skip handling, dry-run
//! recording and the job close-out.

use futures::StreamExt;
use std::sync::Arc;

use crate::adaptive::{FalconConfig, FalconController, TransferLane};
use crate::backend::{BackendPath, StorageBackend};
use crate::error::{Error, Result, RetryClass};
use crate::path::RelPath;
use crate::planner::{PlanOptions, PlannedAction, PlannedTransfer};
use crate::progress::{JobEventEmitter, JobEventGuard, TransferPhase};
use crate::state::{JobRecord, JobStatus, compute_pair_key};
use crate::types::{Capabilities, Entry, EntryKind};

use super::move_skips::{MoveSkipRunner, submit_move_skips};
use super::pool::TransferWorkerPool;
use super::run::{ActiveOps, PlanCtx, SourceSkip, resolve_final_status};
use super::task::{TransferOutcome, TransferTask, execute_transfer_task};
use super::{
    CancelFlag, DIFF_PAGE_SIZE, EngineConfig, FileTransferResult, PlannedMoveSkip, RunReport,
    TransferEngine, TransferErrorInfo, join_prefix, needs_baseline_lookup, push_file_result,
    rebase_stat_entry,
};

/// A job row for a run that does not resume earlier progress.
fn new_job_record(cfg: &EngineConfig, now_s: i64) -> JobRecord {
    JobRecord {
        job_id: cfg.job_id.clone(),
        mode: cfg.mode,
        src_spec: cfg.src_spec.clone(),
        dst_spec: cfg.dst_spec.clone(),
        status: JobStatus::Running,
        files_total: 0,
        files_done: 0,
        bytes_total: 0,
        bytes_done: 0,
        created_at: now_s,
        updated_at: now_s,
        options_json: cfg.options_json.clone(),
        resume_cursor: None,
    }
}

/// A report for a direct-stat run, whose observation is complete unless a `stat` fails.
fn new_report(cfg: &EngineConfig) -> RunReport {
    RunReport {
        job_id: cfg.job_id.clone(),
        src_observation_complete: true,
        dst_observation_complete: true,
        ..Default::default()
    }
}

/// Planner options of a direct-stat run: it never deletes.
fn no_delete_plan_options(cfg: &EngineConfig, scan_started_ns: i64) -> PlanOptions {
    PlanOptions {
        delete: false,
        max_delete: None,
        checksum_mode: cfg.require_content_match(),
        force_type_replace: cfg.force_type_replace,
        scan_started_unix_ns: scan_started_ns,
        src_observation_complete: true,
        dst_observation_complete: true,
    }
}

/// One `--files-from` path after both `stat`s.
struct ListedPath {
    rel: RelPath,
    /// `None` when the source does not exist or is a directory.
    src: Option<Entry>,
    dst: Option<Entry>,
    err: Option<Error>,
}

impl ListedPath {
    fn skipped(rel: RelPath) -> Self {
        Self {
            rel,
            src: None,
            dst: None,
            err: None,
        }
    }
}

/// `stat` one listed path on both sides (the destination only for a source file).
async fn stat_listed_path(
    src: Arc<dyn StorageBackend>,
    dst: Arc<dyn StorageBackend>,
    src_prefix: RelPath,
    dst_prefix: RelPath,
    cancel: CancelFlag,
    rel: RelPath,
) -> ListedPath {
    if cancel.is_cancelled() || rel.is_root() {
        return ListedPath::skipped(rel);
    }
    let src_bp = match join_prefix(&src_prefix, &rel) {
        Ok(p) => BackendPath::from_rel(p),
        Err(e) => {
            return ListedPath {
                err: Some(e),
                ..ListedPath::skipped(rel)
            };
        }
    };
    let src_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return ListedPath::skipped(rel),
        res = src.stat(&src_bp) => res,
    };
    let src_entry = match src_res {
        Ok(Some(e)) => rebase_stat_entry(e, &rel, &src_prefix),
        Ok(None) => return ListedPath::skipped(rel),
        Err(e) => {
            return ListedPath {
                err: Some(e),
                ..ListedPath::skipped(rel)
            };
        }
    };
    match src_entry.kind {
        EntryKind::File => {}
        // Not followed: planned like a symlink a directory walk finds (counted in
        // `symlinks_skipped`, never transferred, and never deleted by a `move`), so its
        // destination does not matter.
        EntryKind::Symlink => {
            return ListedPath {
                src: Some(src_entry),
                ..ListedPath::skipped(rel)
            };
        }
        _ => return ListedPath::skipped(rel),
    }
    let dst_bp = match join_prefix(&dst_prefix, &rel) {
        Ok(p) => BackendPath::from_rel(p),
        Err(e) => {
            return ListedPath {
                rel,
                src: Some(src_entry),
                dst: None,
                err: Some(e),
            };
        }
    };
    let dst_res = tokio::select! {
        biased;
        () = cancel.cancelled() => return ListedPath::skipped(rel),
        res = dst.stat(&dst_bp) => res,
    };
    let (dst, err) = match dst_res {
        Ok(Some(de)) => (Some(rebase_stat_entry(de, &rel, &dst_prefix)), None),
        Ok(None) => (None, None),
        Err(e) => (None, Some(e)),
    };
    ListedPath {
        rel,
        src: Some(src_entry),
        dst,
        err,
    }
}

/// One `--files-from` run without `--delete`: the listed paths are `stat`ed in chunks of
/// [`DIFF_PAGE_SIZE`], decided and dispatched. The worker pool starts with the first
/// transfer, sized for at most the number of listed paths.
struct FileListPass<'a> {
    engine: &'a TransferEngine,
    plan: PlanCtx<'a>,
    listed_paths: usize,
    active_ops: ActiveOps,
    pool: Option<TransferWorkerPool>,
    move_skips: Option<MoveSkipRunner>,
    /// The worker pool stopped accepting tasks (every worker exited).
    closed: bool,
    /// The missing-source-root check ran (once, at the first missing path).
    root_checked: bool,
}

impl FileListPass<'_> {
    /// `stat` one chunk of listed paths, both sides, concurrently.
    async fn stat_chunk(&self, chunk: &[RelPath]) -> Vec<ListedPath> {
        let engine = self.engine;
        let cfg = self.plan.cfg;
        let max_stat = if self.plan.src_caps.io_profile.local_filesystem
            && self.plan.dst_caps.io_profile.local_filesystem
        {
            16
        } else {
            64
        };
        futures::stream::iter(chunk.iter().cloned())
            .map(|rel| {
                stat_listed_path(
                    engine.src.clone(),
                    engine.dst.clone(),
                    cfg.src_prefix.clone(),
                    cfg.dst_prefix.clone(),
                    engine.cancel.clone(),
                    rel,
                )
            })
            .buffer_unordered(cfg.transfers.clamp(1, max_stat))
            .collect()
            .await
    }

    /// D3: a missing source root makes every listed `stat` say "not found", which would
    /// otherwise look like a run with nothing to do. Checked once, at the first missing
    /// path; returns `true` (after reporting the error) when the root is missing.
    async fn source_root_missing(&mut self, chunk: &[ListedPath], report: &mut RunReport) -> bool {
        if self.root_checked || !chunk.iter().any(|p| p.src.is_none() && p.err.is_none()) {
            return false;
        }
        self.root_checked = true;
        let Some(e) = self
            .engine
            .missing_source_root(&self.plan.cfg.src_prefix)
            .await
        else {
            return false;
        };
        report.src_observation_complete = false;
        self.engine.report_error(
            self.plan.emitter,
            report,
            TransferErrorInfo::from_error(None, &e),
        );
        true
    }

    /// Decide and dispatch one chunk of `stat`ed paths.
    async fn dispatch_chunk(
        &mut self,
        chunk: Vec<ListedPath>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        let engine = self.engine;
        let cfg = self.plan.cfg;
        let scan_started_ns = self.plan.opts.scan_started_unix_ns;
        let mut baselines = engine
            .fetch_baselines(
                &self.plan,
                chunk.iter().filter_map(|p| {
                    if p.err.is_some() {
                        return None;
                    }
                    let src = p.src.as_ref()?;
                    let dst = p.dst.as_ref()?;
                    cfg.filter
                        .matches_entry(src, scan_started_ns)
                        .then_some((src, dst))
                }),
            )
            .await?;

        let mut move_skips: Vec<PlannedMoveSkip> = Vec::new();
        for listed in chunk {
            if engine.cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            if let Some(e) = listed.err {
                report.src_observation_complete = false;
                if let Some(p) = &engine.progress {
                    p.add_planned_error();
                }
                let info = TransferErrorInfo::from_error(Some(listed.rel.as_str().to_string()), &e);
                report.push_error(info);
                push_file_result(
                    &mut report.file_results,
                    &mut report.file_results_truncated,
                    Some(self.plan.emitter),
                    FileTransferResult::failed(listed.rel.as_str(), &e),
                );
                continue;
            }
            let Some(src) = listed.src else {
                continue;
            };
            if !cfg.filter.matches_entry(&src, scan_started_ns) {
                continue;
            }
            let baseline = baselines.remove(&src.nfc_path);
            let Some(action) = engine
                .decide_listed_item(
                    &self.plan,
                    &mut self.active_ops,
                    &src,
                    listed.dst.as_ref(),
                    baseline.as_ref(),
                    report,
                )
                .await?
            else {
                continue;
            };
            match action {
                PlannedAction::Skip => {
                    if let SourceSkip::MoveSource(skip) = engine
                        .handle_source_skip(
                            &self.plan,
                            &mut self.active_ops,
                            &src,
                            listed.dst,
                            report,
                        )
                        .await?
                    {
                        move_skips.push(skip);
                    }
                }
                PlannedAction::Transfer(pt) => {
                    if !self.transfer(*pt, listed.dst, job, report).await? {
                        self.closed = true;
                        break;
                    }
                }
                PlannedAction::Conflict(c) => {
                    self.plan.emitter.emit_conflict(c.clone());
                    report.push_conflict(c);
                }
                PlannedAction::Mkdir { .. }
                | PlannedAction::ReplaceWithDir { .. }
                | PlannedAction::Delete { .. } => {}
            }
        }
        submit_move_skips(self.move_skips.as_ref(), move_skips).await;
        Ok(())
    }

    /// Record a planned transfer (a dry run) or hand it to the workers, starting them with
    /// the first one. Returns `false` when no worker accepts work any more.
    async fn transfer(
        &mut self,
        pt: PlannedTransfer,
        dst_existing: Option<Entry>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<bool> {
        let engine = self.engine;
        let cfg = self.plan.cfg;
        let size = pt.src.size;
        job.files_total += 1;
        job.bytes_total = job.bytes_total.saturating_add(size);
        if let Some(p) = &engine.progress {
            p.add_planned_file(size);
        }
        if cfg.dry_run {
            engine
                .record_dry_run_transfer(
                    cfg,
                    &pt.dst_path,
                    size,
                    pt.replace_dst_dir.as_ref(),
                    self.plan.emitter,
                    report,
                )
                .await?;
            return Ok(true);
        }
        if self.pool.is_none() {
            engine.set_phase(self.plan.emitter, TransferPhase::Transferring);
            self.pool = Some(TransferWorkerPool::spawn(
                engine,
                cfg,
                self.plan.pair_key,
                self.plan.src_caps,
                self.plan.dst_caps,
                self.plan.emitter,
                cfg.build_bwlimit(&engine.clock)?,
                Some(self.listed_paths),
                None,
            )?);
        }
        let task = TransferTask {
            src: pt.src,
            dst_rel: pt.dst_path,
            existing_dst_node_id: pt.existing_dst_node_id,
            precondition: pt.precondition,
            needs_checksum_verify: pt.needs_checksum_verify,
            dst_existing,
            wire_key: None,
            replace_dst_dir: pt.replace_dst_dir,
            defer_op_commit: false,
        };
        Ok(match &self.pool {
            Some(pool) => pool.send(task).await,
            None => true,
        })
    }

    /// Early-error path: abort the `move` skip executor and the workers, keeping the job
    /// counters of what already finished.
    async fn abort(&mut self, job: &mut JobRecord) {
        if let Some(runner) = self.move_skips.take() {
            runner.abort().await;
        }
        if let Some(pool) = self.pool.take() {
            let (done_files, done_bytes) = pool.progress_counters();
            pool.abort_and_join().await;
            job.files_done = done_files.load(std::sync::atomic::Ordering::Relaxed);
            job.bytes_done = done_bytes.load(std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Wait for every dispatched transfer and queued `move` skip and merge their outcomes.
    async fn finish(&mut self, report: &mut RunReport) {
        if let Some(pool) = self.pool.take() {
            pool.finish(report).await;
        }
        if let Some(runner) = self.move_skips.take() {
            runner.finish(report).await;
        }
    }
}

/// The fixed inputs of one single-file run.
struct SingleFileRun<'a> {
    /// The caller's configuration.
    cfg: &'a EngineConfig,
    /// `cfg` with root prefixes, because `src_path` and `dst_rel` already carry full
    /// backend-relative paths.
    eff_cfg: EngineConfig,
    pair_key: String,
    src_caps: Capabilities,
    dst_caps: Capabilities,
    emitter: &'a JobEventEmitter,
    dst_rel: &'a RelPath,
}

impl TransferEngine {
    /// Execute a single-file `copy` / `move` / `copyto` / `moveto` transfer directly
    /// from `src_path` on `self.src` to `dst_rel` on `self.dst` with full write-ahead
    /// journaling, resumable chunks, server-side copy fast path, `--strict-source`,
    /// `--bwlimit`, `--checksum`, and `move` source-deletion guarantees.
    pub async fn run_single_file(
        &self,
        cfg: &EngineConfig,
        src_path: &BackendPath,
        dst_rel: &RelPath,
    ) -> Result<RunReport> {
        if dst_rel.is_root() {
            return Err(Error::invalid_path(
                "single-file destination path cannot be root",
            ));
        }
        let src_endpoint = self.src.endpoint_identity();
        let dst_endpoint = self.dst.endpoint_identity();
        let same_file = if src_endpoint == dst_endpoint {
            src_path.nfc_path == *dst_rel
                || ((!self.src.capabilities().case_sensitive
                    || !self.dst.capabilities().case_sensitive)
                    && src_path.nfc_path.fold_key_cow() == dst_rel.fold_key_cow())
        } else {
            // Two configured roots can name the same object via different prefixes.
            super::normalize_endpoint_path(&src_endpoint, &src_path.nfc_path).is_some_and(|src| {
                Some(src) == super::normalize_endpoint_path(&dst_endpoint, dst_rel)
            })
        };
        if same_file {
            return Err(Error::invalid_path(format!(
                "source and destination refer to the same file `{dst_rel}`"
            )));
        }
        if let Some(ref bk) = cfg.backup_dir {
            super::validate_backup_dir_overlap(
                self.src.as_ref(),
                &src_path.nfc_path,
                self.dst.as_ref(),
                dst_rel,
                bk,
            )?;
        }

        let pair_key = compute_pair_key(&src_endpoint, &dst_endpoint);

        let (event_guard, emitter) =
            JobEventGuard::start(&cfg.job_id, cfg.mode, self.events.clone());
        let mut started_job: Option<JobRecord> = None;
        let res = self
            .single_file_pass(cfg, src_path, dst_rel, pair_key, &emitter, &mut started_job)
            .await;
        self.close_job(&event_guard, res, started_job.as_mut(), cfg.dry_run)
            .await
    }

    /// `stat` both sides, start the job (in `started_job`), decide, and transfer or skip.
    async fn single_file_pass(
        &self,
        cfg: &EngineConfig,
        src_path: &BackendPath,
        dst_rel: &RelPath,
        pair_key: String,
        emitter: &JobEventEmitter,
        started_job: &mut Option<JobRecord>,
    ) -> Result<RunReport> {
        self.set_phase(emitter, TransferPhase::Observing);
        let src_entry = self.stat_single_source(src_path).await?;
        let dst_bp = BackendPath::from_rel(dst_rel.clone());
        let dst_existing = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                return Err(Error::cancelled("transfer cancelled during destination stat"));
            }
            res = self.dst.stat(&dst_bp) => res?,
        };
        if let Some(ref de) = dst_existing
            && de.kind == EntryKind::Directory
        {
            return Err(Error::invalid_path(format!(
                "destination `{dst_rel}` is an existing directory"
            )));
        }

        let now_s = self.clock.now_unix_secs();
        let scan_started_ns = self.clock.now_unix_nanos();
        let job_rec = new_job_record(cfg, now_s);
        if !cfg.dry_run {
            self.journal.upsert_job(&job_rec).await?;
        }
        let job = started_job.insert(job_rec);
        let mut report = new_report(cfg);

        let src_caps = self.src.capabilities();
        let dst_caps = self.dst.capabilities();
        let plan_opts = no_delete_plan_options(cfg, scan_started_ns);
        let mtime_tolerance_ns =
            i64::try_from(src_caps.effective_mtime_tolerance(&dst_caps).as_nanos())
                .unwrap_or(i64::MAX);
        let baseline = match dst_existing.as_ref() {
            Some(d)
                if needs_baseline_lookup(
                    cfg,
                    &src_entry,
                    d,
                    &dst_caps,
                    mtime_tolerance_ns,
                    scan_started_ns,
                ) =>
            {
                self.journal.get_baseline(&pair_key, dst_rel).await?
            }
            _ => None,
        };

        let mut eff_cfg = cfg.clone();
        eff_cfg.src_prefix = RelPath::root();
        eff_cfg.dst_prefix = RelPath::root();
        eff_cfg.pin_run_retry_quota(self.dst.as_ref());
        eff_cfg.ensure_run_scratch_dir();
        let run = SingleFileRun {
            cfg,
            eff_cfg,
            pair_key,
            src_caps,
            dst_caps,
            emitter,
            dst_rel,
        };

        let mut active_ops = self.load_active_ops_for_pair(cfg).await?;
        let plan = PlanCtx {
            cfg: &run.eff_cfg,
            pair_key: &run.pair_key,
            src_caps: &run.src_caps,
            dst_caps: &run.dst_caps,
            opts: plan_opts,
            emitter,
        };
        let action = self
            .decide_source_item(
                &plan,
                &mut active_ops,
                &src_entry,
                dst_rel,
                dst_existing.as_ref(),
                baseline.as_ref(),
            )
            .await?;
        match action {
            PlannedAction::Skip => {
                self.retire_skipped_operation(
                    cfg,
                    &run.pair_key,
                    &run.src_caps,
                    &run.dst_caps,
                    &mut active_ops,
                    &src_entry,
                    src_path.raw_path(),
                    dst_rel,
                    dst_rel,
                    dst_existing.as_ref(),
                )
                .await?;
                self.handle_planned_file_skip(
                    &plan,
                    &src_entry,
                    src_path,
                    dst_rel.as_str(),
                    dst_existing.as_ref(),
                    &mut report,
                )
                .await;
            }
            PlannedAction::Transfer(pt) => {
                let size = pt.src.size;
                job.files_total = 1;
                job.bytes_total = size;
                if let Some(p) = &self.progress {
                    p.add_planned_file(size);
                }
                self.set_phase(emitter, TransferPhase::Transferring);
                emitter.emit_file_started(dst_rel.as_str(), size);
                if cfg.dry_run {
                    self.record_dry_run_transfer(
                        cfg,
                        dst_rel,
                        size,
                        pt.replace_dst_dir.as_ref(),
                        emitter,
                        &mut report,
                    )
                    .await?;
                } else {
                    self.transfer_single_file(&run, *pt, dst_existing, &mut report)
                        .await?;
                }
            }
            PlannedAction::Conflict(c) => {
                emitter.emit_conflict(c.clone());
                report.push_conflict(c);
            }
            PlannedAction::Mkdir { .. }
            | PlannedAction::ReplaceWithDir { .. }
            | PlannedAction::Delete { .. } => {}
        }

        self.finish_direct_job(cfg, emitter, job, &mut report)
            .await?;
        Ok(report)
    }

    /// `stat` the source of a single-file run: it must exist and be a file (a symlink is
    /// not followed).
    async fn stat_single_source(&self, src_path: &BackendPath) -> Result<Entry> {
        let src_stat = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                return Err(Error::cancelled("transfer cancelled during source stat"));
            }
            res = self.src.stat(src_path) => res?,
        };
        let Some(mut src_entry) = src_stat else {
            return Err(Error::not_found(format!(
                "source file `{}` not found",
                src_path.nfc_path
            )));
        };
        match src_entry.kind {
            EntryKind::File => {}
            // Directory walks skip symlinks (links are not followed); a single-file run
            // has nothing else to do, so it says so.
            EntryKind::Symlink => {
                return Err(Error::invalid_path(format!(
                    "source `{}` is a symlink, and links are not followed (pass -L/--copy-links to copy what it points to)",
                    src_path.nfc_path
                )));
            }
            _ => {
                return Err(Error::invalid_path(format!(
                    "source `{}` is a directory, not a file",
                    src_path.nfc_path
                )));
            }
        }
        if src_entry.raw_path().is_empty() {
            src_entry.set_raw_path(src_path.raw_path());
        }
        if src_entry.node_id.is_none() {
            src_entry.node_id = src_path.node_id.clone();
        }
        Ok(src_entry)
    }

    /// Run the one transfer of a single-file run inline (with its own Falcon controller
    /// under `--adaptive`) and record its outcome.
    async fn transfer_single_file(
        &self,
        run: &SingleFileRun<'_>,
        pt: PlannedTransfer,
        dst_existing: Option<Entry>,
        report: &mut RunReport,
    ) -> Result<()> {
        let eff_cfg = &run.eff_cfg;
        let dst_rel = run.dst_rel;
        let size = pt.src.size;
        let bwlimit = run.cfg.build_bwlimit(&self.clock)?;
        let falcon = if eff_cfg.adaptive_concurrency {
            let fcfg = eff_cfg
                .falcon_config
                .clone()
                .unwrap_or_else(|| FalconConfig::from_max_transfers(eff_cfg.transfers));
            let ctrl = Arc::new(FalconController::with_clock(fcfg, self.clock.clone()));
            let lane = ctrl.classify(size);
            if let Some(p) = &self.progress {
                p.set_falcon_concurrency(
                    ctrl.concurrency(TransferLane::SmallPipelined),
                    ctrl.concurrency(TransferLane::LargeStreaming),
                );
            }
            Some((ctrl, lane))
        } else {
            None
        };
        let _lane_permit = match falcon.as_ref() {
            Some((ctrl, lane)) => Some(ctrl.acquire_permit(*lane).await),
            None => None,
        };
        let slot_guard = self
            .progress
            .as_ref()
            .map(|p| p.start_transfer(dst_rel.as_str(), size, ""));
        let task = TransferTask {
            src: pt.src,
            dst_rel: dst_rel.clone(),
            existing_dst_node_id: pt.existing_dst_node_id,
            precondition: pt.precondition,
            needs_checksum_verify: pt.needs_checksum_verify,
            dst_existing,
            wire_key: None,
            replace_dst_dir: pt.replace_dst_dir,
            defer_op_commit: false,
        };
        let mut replaced = task.replace_dst_dir.is_some().then(|| {
            super::safety::RemovedTree::new(eff_cfg.dst_prefix.clone(), Some(run.emitter.clone()))
        });
        let res = execute_transfer_task(
            &self.src,
            &self.dst,
            &self.journal,
            &self.pool,
            &self.clock,
            &self.cancel,
            bwlimit.as_ref(),
            self.progress.as_ref(),
            slot_guard.as_ref(),
            falcon.as_ref().map(|(c, l)| (c, *l)),
            eff_cfg,
            &run.pair_key,
            &run.src_caps,
            &run.dst_caps,
            task,
            replaced.as_mut(),
        )
        .await;
        if let Some(replaced) = replaced {
            replaced.merge_into(report);
        }
        drop(slot_guard);
        if let Some((ref fctrl, lane)) = falcon {
            match &res {
                Ok(
                    TransferOutcome::Transferred { .. } | TransferOutcome::ServerSideCopied { .. },
                ) => {
                    fctrl.record_transfer(lane, 0, 0, 0);
                }
                Err(e) if matches!(e.retry, RetryClass::Throttled | RetryClass::Retryable) => {
                    let is_throttle = u32::from(e.retry == RetryClass::Throttled);
                    let is_transient = u32::from(e.retry == RetryClass::Retryable);
                    fctrl.record_transfer(lane, 0, is_throttle, is_transient);
                }
                _ => {}
            }
            report.final_small_concurrency = Some(fctrl.concurrency(TransferLane::SmallPipelined));
            report.final_large_concurrency = Some(fctrl.concurrency(TransferLane::LargeStreaming));
            if let Some(p) = &self.progress {
                p.set_falcon_concurrency(
                    fctrl.concurrency(TransferLane::SmallPipelined),
                    fctrl.concurrency(TransferLane::LargeStreaming),
                );
            }
        }
        self.record_single_file_outcome(res, size, dst_rel, run.emitter, report);
        Ok(())
    }

    /// Count the outcome of a single-file transfer into `report`, as a worker does for
    /// the directory paths.
    fn record_single_file_outcome(
        &self,
        res: Result<TransferOutcome>,
        size: u64,
        dst_rel: &RelPath,
        emitter: &JobEventEmitter,
        report: &mut RunReport,
    ) {
        let result = match res {
            Ok(TransferOutcome::Transferred {
                bytes,
                source_deleted,
                ..
            }) => {
                report.files_transferred = 1;
                report.bytes_transferred = bytes;
                if source_deleted {
                    report.sources_deleted = 1;
                }
                if let Some(p) = &self.progress {
                    p.inc_files_done();
                    if source_deleted {
                        p.inc_sources_deleted();
                    }
                }
                FileTransferResult::transferred(dst_rel.as_str(), bytes, source_deleted)
            }
            Ok(TransferOutcome::ServerSideCopied {
                bytes,
                source_deleted,
                ..
            }) => {
                report.files_transferred = 1;
                report.server_side_copies = 1;
                report.bytes_transferred = bytes;
                if source_deleted {
                    report.sources_deleted = 1;
                }
                if let Some(p) = &self.progress {
                    p.inc_files_done();
                    p.inc_server_side_copies();
                    if source_deleted {
                        p.inc_sources_deleted();
                    }
                }
                FileTransferResult::server_side_copied(dst_rel.as_str(), bytes, source_deleted)
            }
            Ok(TransferOutcome::Skipped { source_deleted }) => {
                report.files_skipped = 1;
                if source_deleted {
                    report.sources_deleted = 1;
                }
                if let Some(p) = &self.progress {
                    p.record_worker_skip(size);
                    if source_deleted {
                        p.inc_sources_deleted();
                    }
                }
                FileTransferResult::skipped(dst_rel.as_str(), source_deleted)
            }
            Err(e) if e.retry == RetryClass::Cancelled => {
                report.cancelled = true;
                return;
            }
            Err(e) => {
                if let Some(p) = &self.progress {
                    p.inc_errors();
                }
                report.push_error(TransferErrorInfo::from_error(
                    Some(dst_rel.as_str().to_string()),
                    &e,
                ));
                FileTransferResult::failed(dst_rel.as_str(), &e)
            }
        };
        push_file_result(
            &mut report.file_results,
            &mut report.file_results_truncated,
            Some(emitter),
            result,
        );
    }

    /// Finish a direct-stat job: make the transferred data durable, then record the final
    /// status (`Paused` when cancelled) and the done counters.
    async fn finish_direct_job(
        &self,
        cfg: &EngineConfig,
        emitter: &JobEventEmitter,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        self.set_phase(emitter, TransferPhase::Finalizing);
        if !cfg.dry_run {
            self.fence.drain().await?;
        }
        if self.cancel.is_cancelled() {
            report.cancelled = true;
        }
        let final_status = resolve_final_status(report);
        job.files_done = report.files_transferred;
        job.bytes_done = report.bytes_transferred;
        self.finish_job(job, final_status, cfg.dry_run).await?;
        self.set_phase(emitter, TransferPhase::Completed);
        Ok(())
    }

    /// Ergonomic direct-stat batch transfer (`copy` / `move`) over an explicit list of
    /// relative file paths — requires NO `SqliteSyncIndex` and performs ZERO directory
    /// tree listing on either `src` or `dst` (ideal for Rust crate embedders like `rust-srec`
    /// uploading explicit `[.jpg, .mp4]` batches from directories containing live `.flv` files).
    pub async fn run_file_list(&self, cfg: &EngineConfig, files: &[RelPath]) -> Result<RunReport> {
        let mut run_cfg = cfg.clone();
        run_cfg.pin_run_retry_quota(self.dst.as_ref());
        run_cfg.ensure_run_scratch_dir();
        let cfg = &run_cfg;
        self.validate_roots(cfg)?;

        let now_s = self.clock.now_unix_secs();
        let scan_started_ns = self.clock.now_unix_nanos();
        let pair_key = super::make_prefixed_pair_key(
            &self.src.endpoint_identity(),
            &cfg.src_prefix,
            &self.dst.endpoint_identity(),
            &cfg.dst_prefix,
        );
        let mut job = new_job_record(cfg, now_s);
        if !cfg.dry_run {
            self.journal.upsert_job(&job).await?;
        }
        let mut report = new_report(cfg);
        let (event_guard, emitter) =
            JobEventGuard::start(&cfg.job_id, cfg.mode, self.events.clone());

        self.set_phase(&emitter, TransferPhase::Observing);
        let src_caps = self.src.capabilities();
        let dst_caps = self.dst.capabilities();
        let res = async {
            let mut pass = FileListPass {
                engine: self,
                plan: PlanCtx {
                    cfg,
                    pair_key: &pair_key,
                    src_caps: &src_caps,
                    dst_caps: &dst_caps,
                    opts: no_delete_plan_options(cfg, scan_started_ns),
                    emitter: &emitter,
                },
                listed_paths: files.len(),
                active_ops: self.load_active_ops_for_pair(cfg).await?,
                pool: None,
                move_skips: MoveSkipRunner::spawn_for(self, cfg, None, &emitter),
                closed: false,
                root_checked: false,
            };
            let list_res = self
                .feed_file_list(&mut pass, files, &mut job, &mut report)
                .await;
            if let Err(err) = list_res {
                pass.abort(&mut job).await;
                return Err(err);
            }
            pass.finish(&mut report).await;
            self.finish_direct_job(cfg, &emitter, &mut job, &mut report)
                .await
        }
        .await
        .map(|()| report);
        self.close_job(&event_guard, res, Some(&mut job), cfg.dry_run)
            .await
    }

    /// `stat`, decide and dispatch the listed paths chunk by chunk, until the list ends,
    /// the run is cancelled, the workers stop accepting work, or the source root turns
    /// out to be missing.
    async fn feed_file_list(
        &self,
        pass: &mut FileListPass<'_>,
        files: &[RelPath],
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        for file_chunk in files.chunks(DIFF_PAGE_SIZE) {
            if self.cancel.is_cancelled() || pass.closed {
                report.cancelled = self.cancel.is_cancelled();
                break;
            }
            let chunk = pass.stat_chunk(file_chunk).await;
            if pass.source_root_missing(&chunk, report).await {
                break;
            }
            pass.dispatch_chunk(chunk, job, report).await?;
        }
        Ok(())
    }
}
