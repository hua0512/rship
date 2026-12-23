//! The shared consumer of every directory planning strategy (indexed, pipelined,
//! streaming merge).
//!
//! A strategy lists and pairs entries, applies the admission rules of
//! [`super::super::safety`], and hands each admitted source entry to a [`SourcePass`] as a
//! [`SourceItem`]. The pass owns everything after that: the per-item decision, dry-run
//! recording, directory creation, dispatch to the transfer workers and to the `move` skip
//! executor, the progress heartbeat, report counters and events. Strategies keep what
//! genuinely differs between them: listing order, memory bounds, pipelining, and when
//! destination-only entries become planned deletions.
//!
//! The decision helpers on [`TransferEngine`] at the end of this file
//! ([`TransferEngine::decide_source_item`], [`TransferEngine::handle_source_skip`],
//! [`TransferEngine::record_dry_run_transfer`], [`TransferEngine::fetch_baselines`]) are
//! also used by the single-file and file-list paths, which do not run a [`SourcePass`].

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::backend::BackendPath;
use crate::bandwidth::BandwidthLimiter;
use crate::error::{Error, Result};
use crate::path::RelPath;
use crate::planner::{PlanOptions, PlannedAction, PlannedTransfer, plan_source_item};
use crate::progress::{JobEventEmitter, TransferPhase};
use crate::state::{
    BaselineRecord, ConflictKind, JobRecord, OperationRecord, SourceVersion, SyncConflict,
};
use crate::types::{Capabilities, Entry, EntryKind};

use super::super::diff::SafeWatermarkTracker;
use super::super::move_skips::{MoveSkipRunner, submit_move_skips};
use super::super::pool::TransferWorkerPool;
use super::super::task::TransferTask;
use super::super::{
    EngineConfig, FileTransferResult, MAX_OBSERVED_SRC_DIRS, PlannedMoveSkip, ProtectedDirs,
    RunReport, TransferEngine, TransferErrorInfo, join_prefix, needs_baseline_lookup,
    push_file_result,
};
use super::{AbortOnDrop, PageMkdirItem, RunCtx};

/// Crashed operations of this `(src, dst)` pair, by session key
/// ([`TransferEngine::load_active_ops_for_pair`]).
pub(in crate::engine) type ActiveOps = HashMap<String, OperationRecord>;

/// The fixed inputs of deciding one source entry, shared by every one-way planning path.
pub(in crate::engine) struct PlanCtx<'a> {
    pub(in crate::engine) cfg: &'a EngineConfig,
    pub(in crate::engine) pair_key: &'a str,
    pub(in crate::engine) src_caps: &'a Capabilities,
    pub(in crate::engine) dst_caps: &'a Capabilities,
    pub(in crate::engine) opts: PlanOptions,
    pub(in crate::engine) emitter: &'a JobEventEmitter,
}

impl PlanCtx<'_> {
    fn mtime_tolerance_ns(&self) -> i64 {
        i64::try_from(
            self.src_caps
                .effective_mtime_tolerance(self.dst_caps)
                .as_nanos(),
        )
        .unwrap_or(i64::MAX)
    }
}

/// What [`TransferEngine::handle_source_skip`] did with a planned skip.
pub(in crate::engine) enum SourceSkip {
    /// A `move` whose destination already holds the file: the source still has to be
    /// verified unchanged and deleted, by the caller's move-skip executor.
    MoveSource(PlannedMoveSkip),
    /// Recorded in the report; `ok` is `false` when that recorded an error.
    Done { ok: bool },
}

/// One source entry a strategy admitted for planning, with its destination counterpart.
pub(super) struct SourceItem {
    pub(super) src: Entry,
    pub(super) dst: Option<Entry>,
    /// The entry's resume-watermark key (streaming merge only).
    pub(super) wire_key: Option<String>,
}

impl SourceItem {
    pub(super) fn new(src: Entry, dst: Option<Entry>) -> Self {
        Self {
            src,
            dst,
            wire_key: None,
        }
    }
}

/// Source directories seen by a pass, by depth, for `move --delete-empty-src-dirs` (at
/// most [`MAX_OBSERVED_SRC_DIRS`]).
#[derive(Default)]
pub(super) struct ObservedSrcDirs {
    by_depth: BTreeMap<usize, Vec<BackendPath>>,
    count: usize,
}

impl ObservedSrcDirs {
    pub(super) fn into_by_depth(self) -> BTreeMap<usize, Vec<BackendPath>> {
        self.by_depth
    }

    fn track(&mut self, cfg: &EngineConfig, src: &Entry) -> Result<()> {
        if src.kind == EntryKind::Directory
            && cfg.delete_empty_src_dirs
            && self.count < MAX_OBSERVED_SRC_DIRS
        {
            let bp = BackendPath::join_prefixed(
                &cfg.src_prefix,
                src.raw_path(),
                &src.nfc_path,
                src.node_id.clone(),
                Some(EntryKind::Directory),
            )?;
            let depth = src.nfc_path.segments().count();
            self.by_depth.entry(depth).or_default().push(bp);
            self.count += 1;
        }
        Ok(())
    }
}

/// The work one batch of source items turned into.
#[derive(Default)]
struct BatchWork {
    mkdirs: BTreeMap<usize, Vec<PageMkdirItem>>,
    transfers: Vec<TransferTask>,
    move_skips: Vec<PlannedMoveSkip>,
}

/// The shared consumer of admitted source items for one directory run (see the module
/// docs). Created once the run is ready to transfer; [`Self::finish`] or [`Self::abort`]
/// ends it.
pub(super) struct SourcePass<'a> {
    engine: &'a TransferEngine,
    ctx: &'a RunCtx<'a>,
    plan: PlanCtx<'a>,
    active_ops: ActiveOps,
    bwlimit: Option<Arc<BandwidthLimiter>>,
    watermark: Option<SafeWatermarkTracker>,
    /// `None` in dry runs.
    pool: Option<TransferWorkerPool>,
    move_skips: Option<MoveSkipRunner>,
    heartbeat: Option<AbortOnDrop>,
    planned_files_total: Arc<AtomicU64>,
    planned_bytes_total: Arc<AtomicU64>,
    mkdir_conc: usize,
    observed_src_dirs: ObservedSrcDirs,
    /// The worker pool stopped accepting tasks (every worker exited): the strategy stops
    /// listing, so the source was not fully observed.
    closed: bool,
}

/// What a finished [`SourcePass`] leaves for the end of the run.
pub(super) struct FinishedPass {
    pub(super) observed_src_dirs: ObservedSrcDirs,
    pub(super) watermark: Option<SafeWatermarkTracker>,
}

impl<'a> SourcePass<'a> {
    /// Load the crashed operations of the pair, then (outside dry runs) spawn the transfer
    /// workers, the `move` skip executor and the 2-second progress heartbeat.
    ///
    /// The journal read comes first so a failure returns before any task needs aborting.
    pub(super) async fn start(
        engine: &'a TransferEngine,
        ctx: &'a RunCtx<'a>,
        job: &JobRecord,
        opts: PlanOptions,
        bwlimit: Option<Arc<BandwidthLimiter>>,
        watermark: Option<SafeWatermarkTracker>,
    ) -> Result<Self> {
        let cfg = ctx.cfg;
        let active_ops = engine.load_active_ops_for_pair(cfg).await?;
        let pool = if cfg.dry_run {
            None
        } else {
            Some(TransferWorkerPool::spawn(
                engine,
                cfg,
                ctx.pair_key,
                &ctx.src_caps,
                &ctx.dst_caps,
                ctx.emitter,
                bwlimit.clone(),
                None,
                watermark.clone(),
            )?)
        };
        let move_skips = MoveSkipRunner::spawn_for(engine, cfg, watermark.clone(), ctx.emitter);
        // 2-second debounced progress heartbeat for `journal.db`:
        // - Runs < 2s pay 0 extra SQLite writes.
        // - Hour-long jobs (even with zero-WAL single-shot + `--baseline=auto`) flush live
        //   `(files_total, files_done, bytes_total, bytes_done)` every 2s so `rship status`
        //   reflects real progress and hard crashes preserve recent counters.
        let planned_files_total = Arc::new(AtomicU64::new(ctx.base_files_done));
        let planned_bytes_total = Arc::new(AtomicU64::new(ctx.base_bytes_done));
        let heartbeat = pool.as_ref().map(|pool| {
            engine.spawn_job_heartbeat(
                job,
                pool,
                planned_files_total.clone(),
                planned_bytes_total.clone(),
                ctx.base_files_done,
                ctx.base_bytes_done,
                watermark.clone(),
            )
        });
        Ok(Self {
            engine,
            ctx,
            plan: PlanCtx {
                cfg,
                pair_key: ctx.pair_key,
                src_caps: &ctx.src_caps,
                dst_caps: &ctx.dst_caps,
                opts,
                emitter: ctx.emitter,
            },
            active_ops,
            bwlimit,
            watermark,
            pool,
            move_skips,
            heartbeat,
            planned_files_total,
            planned_bytes_total,
            mkdir_conc: mkdir_concurrency(cfg),
            observed_src_dirs: ObservedSrcDirs::default(),
            closed: false,
        })
    }

    /// `true` once the worker pool refused a task; the strategy must stop listing.
    pub(super) fn is_closed(&self) -> bool {
        self.closed
    }

    /// Decide and dispatch one batch of admitted source items: look up the baselines the
    /// batch needs in one query, decide every item, record what a dry run would do, create
    /// missing directories (parents first), hand transfers to the workers and queue `move`
    /// source deletions.
    pub(super) async fn dispatch(
        &mut self,
        items: Vec<SourceItem>,
        keep: &mut ProtectedDirs,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        // Durable `sync_baseline` rows are fetched only for ambiguous same-size files that
        // cannot be decided from live checksums or destination mtimes.
        let mut baselines = self
            .engine
            .fetch_baselines(
                &self.plan,
                items
                    .iter()
                    .filter_map(|it| Some((&it.src, it.dst.as_ref()?))),
            )
            .await?;
        let mut work = BatchWork::default();
        for item in items {
            self.observed_src_dirs.track(self.plan.cfg, &item.src)?;
            let baseline = baselines.remove(&item.src.nfc_path);
            let Some(action) = self
                .engine
                .decide_listed_item(
                    &self.plan,
                    &mut self.active_ops,
                    &item.src,
                    item.dst.as_ref(),
                    baseline.as_ref(),
                    report,
                )
                .await?
            else {
                self.mark_completed(item.wire_key.as_deref(), false);
                continue;
            };
            self.apply(action, item, keep, job, report, &mut work)
                .await?;
        }

        // Create missing directories depth-by-depth concurrently so parent folders exist
        // before children and remote APIs aren't serialized 1-by-1.
        self.engine
            .execute_page_mkdirs(
                &self.plan,
                work.mkdirs,
                self.mkdir_conc,
                self.bwlimit.as_ref(),
                self.watermark.as_ref(),
                report,
            )
            .await;
        self.send_transfers(work.transfers).await;
        submit_move_skips(self.move_skips.as_ref(), work.move_skips).await;
        Ok(())
    }

    /// Record or queue what `action` does for `item`.
    async fn apply(
        &mut self,
        action: PlannedAction,
        item: SourceItem,
        keep: &mut ProtectedDirs,
        job: &mut JobRecord,
        report: &mut RunReport,
        work: &mut BatchWork,
    ) -> Result<()> {
        let engine = self.engine;
        let cfg = self.plan.cfg;
        let emitter = self.plan.emitter;
        let SourceItem { src, dst, wire_key } = item;
        match action {
            PlannedAction::Skip => {
                match engine
                    .handle_source_skip(&self.plan, &mut self.active_ops, &src, dst, report)
                    .await?
                {
                    SourceSkip::MoveSource(mut skip) => {
                        skip.wire_key = wire_key;
                        work.move_skips.push(skip);
                    }
                    SourceSkip::Done { ok } => self.mark_completed(wire_key.as_deref(), ok),
                }
            }
            PlannedAction::Mkdir { path } => {
                let target = join_prefix(&cfg.dst_prefix, &path)?;
                if cfg.dry_run {
                    engine.record_dir_created(report);
                    self.mark_completed(wire_key.as_deref(), true);
                } else {
                    let depth = target.segments().count();
                    work.mkdirs
                        .entry(depth)
                        .or_default()
                        .push((target, None, wire_key));
                }
            }
            PlannedAction::ReplaceWithDir {
                path,
                dst_to_delete,
            } => {
                let target = join_prefix(&cfg.dst_prefix, &path)?;
                if cfg.dry_run {
                    report.record_deleted(
                        Some(emitter),
                        path.as_str(),
                        dst_to_delete.kind.unwrap_or(EntryKind::File),
                        true,
                    );
                    engine.record_dir_created(report);
                    self.mark_completed(wire_key.as_deref(), true);
                } else {
                    let full_del = BackendPath::join_prefixed(
                        &cfg.dst_prefix,
                        dst_to_delete.raw_path(),
                        &dst_to_delete.nfc_path,
                        dst_to_delete.node_id.clone(),
                        Some(EntryKind::File),
                    )?;
                    let depth = target.segments().count();
                    work.mkdirs.entry(depth).or_default().push((
                        target,
                        Some((path, full_del)),
                        wire_key,
                    ));
                }
            }
            PlannedAction::Transfer(pt) => {
                let PlannedTransfer {
                    src,
                    dst_path,
                    existing_dst_node_id,
                    precondition,
                    needs_checksum_verify,
                    replace_dst_dir,
                } = *pt;
                let size = src.size;
                job.files_total += 1;
                job.bytes_total = job.bytes_total.saturating_add(size);
                self.planned_files_total
                    .store(job.files_total, Ordering::Relaxed);
                self.planned_bytes_total
                    .store(job.bytes_total, Ordering::Relaxed);
                if let Some(p) = &engine.progress {
                    p.add_planned_file(size);
                }
                if replace_dst_dir.is_some() {
                    keep.mark_replaced(&dst_path);
                }
                if cfg.dry_run {
                    engine
                        .record_dry_run_transfer(
                            cfg,
                            &dst_path,
                            size,
                            replace_dst_dir.as_ref(),
                            emitter,
                            report,
                        )
                        .await?;
                    self.mark_completed(wire_key.as_deref(), true);
                    return Ok(());
                }
                work.transfers.push(TransferTask {
                    src,
                    dst_rel: dst_path,
                    existing_dst_node_id,
                    precondition,
                    needs_checksum_verify,
                    dst_existing: dst,
                    wire_key,
                    replace_dst_dir,
                    defer_op_commit: false,
                });
            }
            PlannedAction::Conflict(c) => {
                self.mark_completed(wire_key.as_deref(), false);
                emitter.emit_conflict(c.clone());
                report.push_conflict(c);
            }
            PlannedAction::Delete { .. } => self.mark_completed(wire_key.as_deref(), true),
        }
        Ok(())
    }

    /// Tell the resume watermark (streaming merge) that `wire_key` is done.
    fn mark_completed(&self, wire_key: Option<&str>, ok: bool) {
        if let (Some(wm), Some(wk)) = (&self.watermark, wire_key) {
            wm.mark_completed(wk, ok);
        }
    }

    /// Hand `transfers` to the workers, stopping on cancellation or when no worker accepts
    /// work any more ([`Self::is_closed`]).
    async fn send_transfers(&mut self, transfers: Vec<TransferTask>) {
        if transfers.is_empty() {
            return;
        }
        self.engine
            .set_phase(self.plan.emitter, TransferPhase::Transferring);
        let Some(pool) = &self.pool else {
            return;
        };
        for task in transfers {
            if self.engine.cancel.is_cancelled() {
                break;
            }
            if !pool.send(task).await {
                self.closed = true;
                break;
            }
        }
    }

    /// Early-error path (the caller returns the error): abort the `move` skip executor, the
    /// heartbeat and the workers, keeping the job counters of what already finished.
    pub(super) async fn abort(mut self, job: &mut JobRecord) {
        if let Some(runner) = self.move_skips.take() {
            runner.abort().await;
        }
        if let Some(hb) = self.heartbeat.take() {
            hb.abort_and_await().await;
        }
        if let Some(pool) = self.pool.take() {
            let (done_files, done_bytes) = pool.progress_counters();
            pool.abort_and_join().await;
            job.files_done = self
                .ctx
                .base_files_done
                .saturating_add(done_files.load(Ordering::Relaxed));
            job.bytes_done = self
                .ctx
                .base_bytes_done
                .saturating_add(done_bytes.load(Ordering::Relaxed));
        }
    }

    /// Wait for every dispatched transfer and queued `move` skip, merge their outcomes into
    /// `report`, stop the heartbeat, and sync the job counters from `report` (so even an
    /// early `Paused` never writes progress back to 0).
    pub(super) async fn finish(
        mut self,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> FinishedPass {
        if let Some(pool) = self.pool.take() {
            pool.finish(report).await;
        }
        if let Some(runner) = self.move_skips.take() {
            runner.finish(report).await;
        }
        if let Some(hb) = self.heartbeat.take() {
            hb.abort_and_await().await;
        }
        self.ctx.sync_job_counters(job, report);
        FinishedPass {
            observed_src_dirs: std::mem::take(&mut self.observed_src_dirs),
            watermark: self.watermark.take(),
        }
    }
}

/// Concurrency of directory creation and of the empty-source-directory cleanup.
pub(super) fn mkdir_concurrency(cfg: &EngineConfig) -> usize {
    cfg.transfers.clamp(1, 8)
}

impl TransferEngine {
    /// [`Self::decide_source_item`] for one of many entries: a `move` whose source and
    /// destination are the same file is a conflict for that path, and a file whose identity
    /// cannot be read is a failed file (`None`, already reported). Neither ends the run.
    pub(in crate::engine) async fn decide_listed_item(
        &self,
        plan: &PlanCtx<'_>,
        active_ops: &mut ActiveOps,
        src: &Entry,
        dst: Option<&Entry>,
        baseline: Option<&BaselineRecord>,
        report: &mut RunReport,
    ) -> Result<Option<PlannedAction>> {
        let rel = &src.nfc_path;
        match self.moves_onto_itself(plan, src, dst).await {
            Ok(false) => {}
            Ok(true) => {
                return Ok(Some(PlannedAction::Conflict(SyncConflict {
                    nfc_path: rel.clone(),
                    kind: ConflictKind::SameFile,
                    detail: format!(
                        "source and destination `{rel}` refer to the same file; both names were kept"
                    ),
                })));
            }
            Err(e) if e.is_cancelled() => return Err(e),
            Err(e) => {
                if let Some(p) = &self.progress {
                    p.add_planned_error();
                }
                report.push_error(TransferErrorInfo::from_error(
                    Some(rel.as_str().to_string()),
                    &e,
                ));
                push_file_result(
                    &mut report.file_results,
                    &mut report.file_results_truncated,
                    Some(plan.emitter),
                    FileTransferResult::failed(rel.as_str(), &e),
                );
                return Ok(None);
            }
        }
        self.decide_distinct_item(plan, active_ops, src, rel, dst, baseline)
            .await
            .map(Some)
    }

    /// Decide one source entry: the planner's action, turned into a transfer when an
    /// integrity marker flags the destination or when a crash left it unverifiable
    /// ([`Self::force_transfer_if_integrity_marked`], [`Self::distrust_unflushed_skip`]).
    pub(in crate::engine) async fn decide_source_item(
        &self,
        plan: &PlanCtx<'_>,
        active_ops: &mut ActiveOps,
        src: &Entry,
        dst_rel: &RelPath,
        dst: Option<&Entry>,
        baseline: Option<&BaselineRecord>,
    ) -> Result<PlannedAction> {
        if self.moves_onto_itself(plan, src, dst).await? {
            return Err(Error::conflict(format!(
                "move source and destination `{dst_rel}` refer to the same object"
            )));
        }
        self.decide_distinct_item(plan, active_ops, src, dst_rel, dst, baseline)
            .await
    }

    async fn decide_distinct_item(
        &self,
        plan: &PlanCtx<'_>,
        active_ops: &mut ActiveOps,
        src: &Entry,
        dst_rel: &RelPath,
        dst: Option<&Entry>,
        baseline: Option<&BaselineRecord>,
    ) -> Result<PlannedAction> {
        let action = plan_source_item(src, dst, baseline, plan.src_caps, plan.dst_caps, &plan.opts);
        let action = self
            .force_transfer_if_integrity_marked(plan.cfg, active_ops, src, dst, dst_rel, action)?;
        self.distrust_unflushed_skip(
            plan.cfg,
            plan.src_caps,
            plan.dst_caps,
            active_ops,
            src,
            dst_rel,
            dst,
            action,
        )
        .await
    }

    /// Whether a `move` would delete the file it is moving to: source and destination are
    /// two names of one file, or one file reached twice.
    async fn moves_onto_itself(
        &self,
        plan: &PlanCtx<'_>,
        src: &Entry,
        dst: Option<&Entry>,
    ) -> Result<bool> {
        let Some(dst) = dst else { return Ok(false) };
        if !plan.cfg.delete_source_after_transfer
            || src.kind != EntryKind::File
            || dst.kind != EntryKind::File
        {
            return Ok(false);
        }
        let local =
            plan.src_caps.io_profile.local_filesystem && plan.dst_caps.io_profile.local_filesystem;
        if let (Some(a), Some(b)) = (&src.node_id, &dst.node_id) {
            return Ok(
                a == b && (local || self.src.endpoint_identity() == self.dst.endpoint_identity())
            );
        }
        if !local {
            return Ok(false);
        }
        let src_path = BackendPath::join_prefixed(
            &plan.cfg.src_prefix,
            src.raw_path(),
            &src.nfc_path,
            src.node_id.clone(),
            Some(src.kind),
        )?;
        let dst_path = super::super::task::dst_entry_path(&plan.cfg.dst_prefix, dst)?;
        let (a, b) = tokio::try_join!(
            self.src.local_file_identity(&src_path),
            self.dst.local_file_identity(&dst_path),
        )?;
        Ok(a.is_some() && a == b)
    }

    /// The `sync_baseline` rows of the `(source, destination)` pairs whose decision needs
    /// one ([`needs_baseline_lookup`]), in one journal query.
    pub(in crate::engine) async fn fetch_baselines<'e>(
        &self,
        plan: &PlanCtx<'_>,
        pairs: impl Iterator<Item = (&'e Entry, &'e Entry)>,
    ) -> Result<HashMap<RelPath, BaselineRecord>> {
        let tolerance_ns = plan.mtime_tolerance_ns();
        let paths: Vec<RelPath> = pairs
            .filter(|(src, dst)| {
                needs_baseline_lookup(
                    plan.cfg,
                    src,
                    dst,
                    plan.dst_caps,
                    tolerance_ns,
                    plan.opts.scan_started_unix_ns,
                )
            })
            .map(|(src, _)| src.nfc_path.clone())
            .collect();
        if paths.is_empty() {
            return Ok(HashMap::new());
        }
        self.journal
            .get_baselines_batch(plan.pair_key, &paths)
            .await
    }

    /// Handle a planned `Skip` of one source entry. A file first retires any operation a
    /// crash left for it; then in a `move` its source still has to be verified and deleted
    /// ([`SourceSkip::MoveSource`]), and otherwise it is counted as skipped. A symlink is
    /// counted as not followed (and never deleted by a `move`); a directory needs nothing.
    pub(in crate::engine) async fn handle_source_skip(
        &self,
        plan: &PlanCtx<'_>,
        active_ops: &mut ActiveOps,
        src: &Entry,
        dst: Option<Entry>,
        report: &mut RunReport,
    ) -> Result<SourceSkip> {
        let cfg = plan.cfg;
        if src.kind != EntryKind::File {
            if src.kind != EntryKind::Directory {
                self.record_symlink_skip(report);
            }
            return Ok(SourceSkip::Done { ok: true });
        }
        let src_bp = BackendPath::join_prefixed(
            &cfg.src_prefix,
            src.raw_path(),
            &src.nfc_path,
            src.node_id.clone(),
            Some(EntryKind::File),
        )?;
        let dst_full_rel = join_prefix(&cfg.dst_prefix, &src.nfc_path)?;
        self.retire_skipped_operation(
            cfg,
            plan.pair_key,
            plan.src_caps,
            plan.dst_caps,
            active_ops,
            src,
            src_bp.raw_path(),
            &src.nfc_path,
            &dst_full_rel,
            dst.as_ref(),
        )
        .await?;
        if cfg.delete_source_after_transfer && !cfg.dry_run {
            return Ok(SourceSkip::MoveSource(PlannedMoveSkip {
                src_bp,
                dst_entry: Box::new(
                    dst.ok_or_else(|| Error::conflict("move skip has no destination"))?,
                ),
                result_path: src.nfc_path.as_str().into(),
                expected_ver: SourceVersion::from_entry(src),
                wire_key: None,
            }));
        }
        let errors_before = report.errors.len();
        self.handle_planned_file_skip(
            plan,
            src,
            &src_bp,
            src.nfc_path.as_str(),
            dst.as_ref(),
            report,
        )
        .await;
        Ok(SourceSkip::Done {
            ok: report.errors.len() == errors_before,
        })
    }

    /// Record a transfer a dry run would make: the deletions a `--force-type-replace` of a
    /// destination directory would make ([`Self::record_planned_replacement`]), the
    /// counters and progress, and a [`FileTransferResult::planned`] file result.
    pub(in crate::engine) async fn record_dry_run_transfer(
        &self,
        cfg: &EngineConfig,
        dst_path: &RelPath,
        size: u64,
        replace_dst_dir: Option<&BackendPath>,
        emitter: &JobEventEmitter,
        report: &mut RunReport,
    ) -> Result<()> {
        if let Some(dir) = replace_dst_dir {
            self.record_planned_replacement(cfg, dst_path, dir, emitter, report)
                .await?;
        }
        report.files_transferred += 1;
        report.bytes_transferred = report.bytes_transferred.saturating_add(size);
        if cfg.delete_source_after_transfer {
            report.sources_deleted += 1;
        }
        if let Some(p) = &self.progress {
            p.inc_files_done();
            p.add_bytes_done(size);
            if cfg.delete_source_after_transfer {
                p.inc_sources_deleted();
            }
        }
        push_file_result(
            &mut report.file_results,
            &mut report.file_results_truncated,
            Some(emitter),
            FileTransferResult::planned(dst_path.as_str(), size, cfg.delete_source_after_transfer),
        );
        Ok(())
    }

    /// Count one directory created (or that a dry run would create), if the destination
    /// stores directories at all.
    pub(super) fn record_dir_created(&self, report: &mut RunReport) {
        if !self.dst.stores_directories() {
            return;
        }
        report.dirs_created += 1;
        if let Some(p) = &self.progress {
            p.inc_dirs_created();
        }
    }
}
