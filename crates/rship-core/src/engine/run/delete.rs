//! Destination-only deletion passes (`--delete-before`, `--delete-during`, `--delete-after`),
//! `--backup-dir` archival before delete, `--max-delete` circuit breaker, and `DeleteSpillLog` replay.

use futures::StreamExt;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use tracing::{debug, info};

use crate::backend::{BackendPath, DeleteBatchOutcome, StorageBackend};
use crate::error::{Error, Result};
use crate::notice::{Notice, emit_notice};
use crate::path::RelPath;
use crate::planner::PlanOptions;
use crate::state::{BaselineMode, RunScratchDir, SyncDiffIndex};
use crate::types::{Entry, EntryKind};

use super::super::diff::{DeleteSpillLog, DeleteTarget};
use super::super::report::high_delete_warning_message;
use super::super::safety::{self, DirDeleteDecision, DirDeleteOutcome};
use super::super::task::archive_dst_file_to_backup;
use super::super::{
    DIFF_PAGE_SIZE, EngineConfig, ProtectedDirs, RunReport, TransferEngine, TransferErrorInfo,
};
use super::{DELETE_FILE_CHUNK, RunCtx};

/// Protect the ancestors of every destination entry that has a source counterpart (those
/// entries are never deleted), for delete passes that run before the source pass. Also
/// mark the destination directories `--force-type-replace` will replace with a source
/// file ([`ProtectedDirs::mark_replaced`]), so the early delete pass leaves their subtrees
/// to the replacement, as the later passes do.
pub(super) async fn protect_paired_dst_ancestors(
    index: &Arc<dyn SyncDiffIndex>,
    keep: &mut ProtectedDirs,
    cfg: &EngineConfig,
    scan_started_ns: i64,
    conflict_paths: &HashSet<RelPath>,
) -> Result<()> {
    let mut after_id = 0i64;
    loop {
        let page = index.next_src_page(after_id, DIFF_PAGE_SIZE).await?;
        if page.is_empty() {
            return Ok(());
        }
        for row in page {
            after_id = row.row_id;
            if let Some(dst) = row.dst {
                keep.protect_ancestors(&dst.nfc_path);
                if cfg.force_type_replace
                    && dst.kind == EntryKind::Directory
                    && let Some(src) = &row.src
                    && src.kind == EntryKind::File
                    && !conflict_paths.contains(&src.nfc_path)
                    && cfg.filter.matches_entry(src, scan_started_ns)
                {
                    keep.mark_replaced(&dst.nfc_path);
                }
            }
        }
    }
}

/// Destination-only entries planned for deletion. Every planned delete is logged (in RAM,
/// spilling to disk past a bound) before the first one runs, so the totals are known up
/// front: the circuit breakers and the high-delete warning are decided before anything is
/// deleted.
pub(super) struct DeletePlan {
    files: DeleteSpillLog,
    /// Directories by depth, deleted deepest first after every file.
    dirs: BTreeMap<usize, DeleteSpillLog>,
    scratch_dir: Option<Arc<dyn RunScratchDir>>,
    dst: Arc<dyn StorageBackend>,
    /// Every planned delete, including those past `--max-delete` (not logged).
    planned: u64,
    /// The planned deletes that are not directories (`--max-delete-percent`).
    planned_files: u64,
}

impl DeletePlan {
    pub(super) fn new(cfg: &EngineConfig, dst: Arc<dyn StorageBackend>) -> Self {
        Self {
            files: DeleteSpillLog::new(cfg.scratch_dir.clone()),
            dirs: BTreeMap::new(),
            scratch_dir: cfg.scratch_dir.clone(),
            dst,
            planned: 0,
            planned_files: 0,
        }
    }

    /// Plan one destination-only entry ([`safety::plan_dst_only`]). A directory something
    /// already known to survive lies under is not planned. Returns whether
    /// [`safety::plan_dst_only`] made the entry a delete target; when it did not, the entry
    /// survives and its ancestors are protected.
    pub(super) async fn plan(
        &mut self,
        cfg: &EngineConfig,
        dst_entry: Entry,
        conflicted: bool,
        plan_opts: &PlanOptions,
        keep: &mut ProtectedDirs,
    ) -> Result<bool> {
        if self.dst.entry_is_read_only(&dst_entry) {
            debug!(path = %dst_entry.nfc_path, "keeping a read-only destination entry");
            keep.protect_ancestors(&dst_entry.nfc_path);
            return Ok(false);
        }
        let Some((dst, kind)) = safety::plan_dst_only(
            &dst_entry,
            &cfg.filter,
            plan_opts.scan_started_unix_ns,
            conflicted,
            plan_opts,
            keep,
        ) else {
            return Ok(false);
        };
        if kind == EntryKind::Directory
            && keep.dir_delete_decision(&dst_entry.nfc_path) == DirDeleteDecision::Keep
        {
            return Ok(true);
        }
        self.planned += 1;
        if kind != EntryKind::Directory {
            self.planned_files += 1;
        }
        if cfg.max_delete.is_some_and(|limit| self.planned > limit) {
            return Ok(true);
        }
        let target = DeleteTarget {
            nfc_path: dst_entry.nfc_path,
            backend_path: dst,
            kind,
            expected_version: None,
        };
        if kind == EntryKind::Directory {
            let depth = target.nfc_path.segments().count();
            self.dirs
                .entry(depth)
                .or_insert_with(|| DeleteSpillLog::new(self.scratch_dir.clone()))
                .push_async(target)
                .await?;
        } else {
            self.files.push_async(target).await?;
        }
        Ok(true)
    }
}

/// One chunk of destination files ready to delete ([`TransferEngine::archive_file_chunk`]).
struct FileDeletes {
    /// Full backend paths to delete.
    targets: Vec<BackendPath>,
    /// The destination-relative path and kind of each target, by its full NFC path.
    by_full: HashMap<String, (RelPath, EntryKind)>,
    /// Files found already gone while archiving them.
    gone: Vec<RelPath>,
}

impl TransferEngine {
    /// Delete one chunk of destination files. A file whose backup or delete fails survives
    /// the run, so its ancestors are protected from the directory pass that follows. A file
    /// that is already gone (found missing before its backup, or reported missing by the
    /// backend's delete) is neither an error nor counted as deleted: it goes to
    /// [`RunReport::deletes_already_gone`].
    async fn delete_dst_file_chunk(
        &self,
        ctx: &RunCtx<'_>,
        chunk: &[(RelPath, BackendPath)],
        keep: &mut ProtectedDirs,
        bwlimit: Option<&Arc<crate::bandwidth::BandwidthLimiter>>,
        report: &mut RunReport,
    ) -> Result<u64> {
        let FileDeletes {
            targets,
            by_full,
            gone,
        } = self
            .archive_file_chunk(ctx, chunk, keep, bwlimit, report)
            .await?;
        let clear_base = ctx.cfg.baseline_mode != BaselineMode::None;
        if targets.is_empty() {
            if clear_base && !gone.is_empty() {
                let _ = self
                    .journal
                    .delete_baselines_batch(ctx.pair_key, &gone)
                    .await;
            }
            return Ok(0);
        }
        match self.dst.delete_batch_detailed(&targets).await {
            Ok(outcome) => {
                let (deleted, mut forget) =
                    self.record_file_deletes(ctx, &targets, &by_full, outcome, keep, report);
                if clear_base {
                    let mut gone_then_deleted = gone;
                    gone_then_deleted.append(&mut forget);
                    if !gone_then_deleted.is_empty() {
                        let _ = self
                            .journal
                            .delete_baselines_batch(ctx.pair_key, &gone_then_deleted)
                            .await;
                    }
                }
                Ok(deleted)
            }
            Err(e) => {
                for (nfc, _) in by_full.values() {
                    keep.protect_ancestors(nfc);
                }
                let msg = format!("batch delete failed: {e}");
                self.report_error(
                    ctx.emitter,
                    report,
                    TransferErrorInfo::from_error_with_message(None, &e, msg),
                );
                Ok(0)
            }
        }
    }

    /// Prepare one chunk of planned file deletes: with `--backup-dir` (not in dry runs),
    /// archive each file first. A file found gone is not deleted; one whose archive failed
    /// is kept (an error, and its ancestors are protected).
    async fn archive_file_chunk(
        &self,
        ctx: &RunCtx<'_>,
        chunk: &[(RelPath, BackendPath)],
        keep: &mut ProtectedDirs,
        bwlimit: Option<&Arc<crate::bandwidth::BandwidthLimiter>>,
        report: &mut RunReport,
    ) -> Result<FileDeletes> {
        let cfg = ctx.cfg;
        let mut deletes = FileDeletes {
            targets: Vec::with_capacity(chunk.len()),
            by_full: HashMap::with_capacity(chunk.len()),
            gone: Vec::new(),
        };
        for (nfc, target) in chunk {
            let full_bp = BackendPath::join_prefixed(
                &cfg.dst_prefix,
                target.raw_path(),
                &target.nfc_path,
                target.node_id.clone(),
                target.kind.or(Some(EntryKind::File)),
            )?;
            if let Some(ref bk) = cfg.backup_dir
                && !cfg.dry_run
            {
                match archive_dst_file_to_backup(
                    &self.dst,
                    &cfg.dst_prefix,
                    bk,
                    nfc,
                    target.raw_path.as_deref(),
                    None,
                    &full_bp,
                    &self.journal,
                    &self.pool,
                    &self.clock,
                    &self.cancel,
                    bwlimit,
                    cfg,
                )
                .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        // Nothing there any more: nothing to archive, nothing to delete.
                        report.deletes_already_gone += 1;
                        deletes.gone.push(nfc.clone());
                        continue;
                    }
                    Err(err) => {
                        keep.protect_ancestors(nfc);
                        let msg = format!("backup before delete `{nfc}`: {err}");
                        self.report_error(
                            ctx.emitter,
                            report,
                            TransferErrorInfo::from_error_with_message(
                                Some(nfc.as_str().to_string()),
                                &err,
                                msg,
                            ),
                        );
                        continue;
                    }
                }
            }
            deletes.by_full.insert(
                full_bp.nfc_path.as_str().to_string(),
                (nfc.clone(), target.kind.unwrap_or(EntryKind::File)),
            );
            deletes.targets.push(full_bp);
        }
        Ok(deletes)
    }

    /// Record what one batch delete of `targets` did: each failure is an error (its
    /// ancestors are protected), each target already gone counts in
    /// [`RunReport::deletes_already_gone`], every other one is deleted. Returns the number
    /// deleted and the paths whose baselines to forget (deleted or gone; only when
    /// baselines are kept).
    fn record_file_deletes(
        &self,
        ctx: &RunCtx<'_>,
        targets: &[BackendPath],
        by_full: &HashMap<String, (RelPath, EntryKind)>,
        outcome: DeleteBatchOutcome,
        keep: &mut ProtectedDirs,
        report: &mut RunReport,
    ) -> (u64, Vec<RelPath>) {
        let clear_base = ctx.cfg.baseline_mode != BaselineMode::None;
        let mut failed_keys = HashSet::with_capacity(outcome.failures.len());
        let gone_keys: HashSet<&str> = outcome
            .already_gone
            .iter()
            .map(|bp| bp.nfc_path.as_str())
            .collect();
        for (fbp, err) in outcome.failures {
            let key = fbp.nfc_path.as_str().to_string();
            let label = by_full
                .get(&key)
                .map(|(r, _)| r.as_str())
                .unwrap_or(fbp.nfc_path.as_str());
            if let Some((nfc, _)) = by_full.get(&key) {
                keep.protect_ancestors(nfc);
            }
            let msg = format!("delete `{label}`: {err}");
            self.report_error(
                ctx.emitter,
                report,
                TransferErrorInfo::from_error_with_message(Some(label.to_string()), &err, msg),
            );
            failed_keys.insert(key);
        }
        let mut deleted = 0u64;
        let mut forget = Vec::new();
        for bp in targets {
            let key = bp.nfc_path.as_str();
            if failed_keys.contains(key) {
                continue;
            }
            let (nfc, kind) = by_full
                .get(key)
                .cloned()
                .unwrap_or_else(|| (bp.nfc_path.clone(), EntryKind::File));
            if gone_keys.contains(key) {
                // Someone else removed it after planning: not deleted by this run.
                report.deletes_already_gone += 1;
                if clear_base {
                    forget.push(nfc);
                }
                continue;
            }
            report.record_deleted(Some(ctx.emitter), nfc.as_str(), kind, false);
            if clear_base {
                forget.push(nfc);
            }
            deleted += 1;
            if let Some(p) = &self.progress {
                p.inc_items_deleted();
            }
        }
        (deleted, forget)
    }

    /// Run a [`DeletePlan`]: check the `--max-delete` / `--max-delete-percent` circuit
    /// breakers, announce a high delete ratio, then delete (or, in a dry run, report) the
    /// planned files and then the planned directories, deepest first.
    pub(super) async fn execute_delete_plan(
        &self,
        ctx: &RunCtx<'_>,
        plan: DeletePlan,
        keep: &mut ProtectedDirs,
        observed_dst_files: u64,
        bwlimit: Option<&Arc<crate::bandwidth::BandwidthLimiter>>,
        report: &mut RunReport,
    ) -> Result<()> {
        let DeletePlan {
            files,
            dirs,
            planned,
            planned_files,
            ..
        } = plan;
        if self.delete_limit_tripped(ctx, planned, planned_files, observed_dst_files, report) {
            return Ok(());
        }
        if report.cancelled {
            return Ok(());
        }

        // Announced before the first delete (and in dry runs): `sync` warns and proceeds
        // when it is about to delete more than half of the destination files it observed.
        self.announce_high_delete_ratio(ctx.cfg, planned_files, observed_dst_files, report);

        if !files.is_empty() {
            if ctx.cfg.dry_run {
                record_planned_file_deletes(ctx, files, keep, report).await?;
            } else {
                self.delete_planned_files(ctx, files, keep, bwlimit, report)
                    .await?;
            }
        }
        self.delete_planned_dirs(ctx, dirs, keep, report).await
    }

    /// `--max-delete` (a count of every planned delete) or, without it,
    /// `--max-delete-percent` (planned file deletes against the destination files observed):
    /// when the plan exceeds it, report the error and return `true` (nothing is deleted).
    fn delete_limit_tripped(
        &self,
        ctx: &RunCtx<'_>,
        planned: u64,
        planned_files: u64,
        observed_dst_files: u64,
        report: &mut RunReport,
    ) -> bool {
        let cfg = ctx.cfg;
        let msg = if let Some(limit) = cfg.max_delete {
            if planned <= limit {
                return false;
            }
            format!(
                "delete circuit breaker tripped: planned {planned} deletions exceeds --max-delete={limit}"
            )
        } else if let Some(pct) = cfg.max_delete_percent
            && observed_dst_files > 0
        {
            let limit = ((observed_dst_files as f64) * pct / 100.0).floor() as u64;
            if planned_files <= limit {
                return false;
            }
            format!(
                "delete circuit breaker tripped: planned {planned_files} file deletions exceeds --max-delete={pct}% ({limit} of {observed_dst_files} observed destination files)"
            )
        } else {
            return false;
        };
        let err = Error::precondition_failed(msg.clone());
        self.report_error(
            ctx.emitter,
            report,
            TransferErrorInfo::from_error_with_message(None, &err, msg),
        );
        true
    }

    /// Delete the planned destination files chunk by chunk. Anything under a directory a
    /// `--force-type-replace` transfer replaces is left to that replacement.
    async fn delete_planned_files(
        &self,
        ctx: &RunCtx<'_>,
        files: DeleteSpillLog,
        keep: &mut ProtectedDirs,
        bwlimit: Option<&Arc<crate::bandwidth::BandwidthLimiter>>,
        report: &mut RunReport,
    ) -> Result<()> {
        let mut reader = files.into_reader_async().await?;
        let mut raw_chunk = Vec::with_capacity(DELETE_FILE_CHUNK);
        let mut pair_chunk = Vec::with_capacity(DELETE_FILE_CHUNK);
        while reader
            .next_chunk_async(DELETE_FILE_CHUNK, &mut raw_chunk)
            .await?
            > 0
        {
            if self.cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            pair_chunk.clear();
            let mut replaced_nfcs = Vec::new();
            for item in raw_chunk.drain(..) {
                if keep.is_kept(&item.nfc_path) {
                    continue;
                }
                // `--force-type-replace` removes (and archives) everything under a
                // directory it replaces, and reports it: never touch it here.
                if keep.is_under_replaced(&item.nfc_path) {
                    replaced_nfcs.push(item.nfc_path);
                } else {
                    pair_chunk.push((item.nfc_path, item.backend_path));
                }
            }
            self.clear_replaced_baselines(ctx.cfg, ctx.pair_key, &replaced_nfcs)
                .await;
            self.delete_dst_file_chunk(ctx, &pair_chunk, keep, bwlimit, report)
                .await?;
        }
        Ok(())
    }

    /// Delete (or, in a dry run, report) the planned directories, deepest first, after
    /// every file delete, and each one only if nothing under it survives (C2: `delete` is
    /// never recursive, and a directory that turns out not to be empty is kept, not a
    /// failure). A kept or failed directory protects its ancestors before the next,
    /// shallower depth runs.
    async fn delete_planned_dirs(
        &self,
        ctx: &RunCtx<'_>,
        dirs: BTreeMap<usize, DeleteSpillLog>,
        keep: &mut ProtectedDirs,
        report: &mut RunReport,
    ) -> Result<()> {
        for (_depth, dir_log) in dirs.into_iter().rev() {
            if self.cancel.is_cancelled() || report.cancelled {
                report.cancelled = true;
                break;
            }
            if ctx.cfg.dry_run {
                record_planned_dir_deletes(ctx, dir_log, keep, report).await?;
                continue;
            }
            let mut reader = dir_log.into_reader_async().await?;
            let mut raw_chunk = Vec::with_capacity(DELETE_FILE_CHUNK);
            while reader
                .next_chunk_async(DELETE_FILE_CHUNK, &mut raw_chunk)
                .await?
                > 0
            {
                if self.cancel.is_cancelled() {
                    report.cancelled = true;
                    break;
                }
                self.delete_dir_chunk(ctx, &mut raw_chunk, keep, report)
                    .await?;
            }
        }
        Ok(())
    }

    /// Delete one chunk of planned directories of the same depth, concurrently.
    async fn delete_dir_chunk(
        &self,
        ctx: &RunCtx<'_>,
        raw_chunk: &mut Vec<DeleteTarget>,
        keep: &mut ProtectedDirs,
        report: &mut RunReport,
    ) -> Result<()> {
        let (cfg, emitter) = (ctx.cfg, ctx.emitter);
        let mut targets = Vec::with_capacity(raw_chunk.len());
        let mut replaced_nfcs = Vec::new();
        for item in raw_chunk.drain(..) {
            if keep.is_kept(&item.nfc_path) {
                continue;
            }
            if keep.is_under_replaced(&item.nfc_path) {
                replaced_nfcs.push(item.nfc_path);
                continue;
            }
            let decision = keep.dir_delete_decision(&item.nfc_path);
            if decision == DirDeleteDecision::Keep {
                continue;
            }
            let node_id = item.backend_path.node_id.clone();
            let full_target = BackendPath::join_prefixed(
                &cfg.dst_prefix,
                item.backend_path.raw_path(),
                &item.backend_path.nfc_path,
                node_id,
                Some(EntryKind::Directory),
            )?;
            targets.push((item.nfc_path, full_target, decision));
        }
        self.clear_replaced_baselines(cfg, ctx.pair_key, &replaced_nfcs)
            .await;
        if targets.is_empty() {
            return Ok(());
        }
        let delete_dir_conc = cfg.transfers.clamp(1, 16);
        let dst = self.dst.clone();
        let cancel = self.cancel.clone();
        let clear_base = cfg.baseline_mode != BaselineMode::None;
        let mut stream = futures::stream::iter(targets)
            .map(move |(nfc, full_target, decision)| {
                let dst = dst.clone();
                let cancel = cancel.clone();
                async move {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    Some((
                        nfc,
                        safety::delete_dst_dir(&dst, &full_target, decision).await,
                    ))
                }
            })
            .buffer_unordered(delete_dir_conc);

        let mut deleted_dir_nfcs = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Some((nfc, DirDeleteOutcome::Deleted)) => {
                    report.record_deleted(Some(emitter), nfc.as_str(), EntryKind::Directory, false);
                    if clear_base {
                        deleted_dir_nfcs.push(nfc);
                    }
                    if let Some(p) = &self.progress {
                        p.inc_items_deleted();
                    }
                }
                Some((nfc, DirDeleteOutcome::AlreadyGone)) => {
                    report.deletes_already_gone += 1;
                    if clear_base {
                        deleted_dir_nfcs.push(nfc);
                    }
                }
                Some((nfc, DirDeleteOutcome::Kept)) => {
                    keep.protect_ancestors(&nfc);
                }
                Some((nfc, DirDeleteOutcome::Failed(e))) => {
                    keep.protect_ancestors(&nfc);
                    let msg = format!("delete `{nfc}`: {e}");
                    self.report_error(
                        emitter,
                        report,
                        TransferErrorInfo::from_error_with_message(
                            Some(nfc.as_str().to_string()),
                            &e,
                            msg,
                        ),
                    );
                }
                None => report.cancelled = true,
            }
        }
        if !deleted_dir_nfcs.is_empty() {
            let _ = self
                .journal
                .delete_baselines_batch(ctx.pair_key, &deleted_dir_nfcs)
                .await;
        }
        Ok(())
    }

    /// Forget the baselines of planned deletions under a replaced directory: the replacement
    /// removes those entries.
    async fn clear_replaced_baselines(&self, cfg: &EngineConfig, pair_key: &str, nfcs: &[RelPath]) {
        if !nfcs.is_empty() && cfg.baseline_mode != BaselineMode::None {
            let _ = self.journal.delete_baselines_batch(pair_key, nfcs).await;
        }
    }

    /// Warn, before the delete phase starts, when it is about to delete more than half of
    /// the destination files the run observed: sets [`RunReport::high_delete_warning`] and
    /// emits [`Notice::HighDeleteRatio`]. Policy is unchanged: without `--max-delete` the
    /// run proceeds.
    pub(in crate::engine) fn announce_high_delete_ratio(
        &self,
        cfg: &EngineConfig,
        planned_file_deletes: u64,
        observed_dst_files: u64,
        report: &mut RunReport,
    ) {
        if observed_dst_files == 0 || planned_file_deletes.saturating_mul(2) <= observed_dst_files {
            return;
        }
        let msg =
            high_delete_warning_message(planned_file_deletes, observed_dst_files, cfg.dry_run);
        info!("{msg}");
        emit_notice(&Notice::HighDeleteRatio {
            job_id: cfg.job_id.clone(),
            planned_file_deletes,
            observed_files: observed_dst_files,
            dry_run: cfg.dry_run,
        });
        report.high_delete_warning = Some(msg);
    }
}

/// Dry run: report every planned file delete (a replaced directory's subtree is reported by
/// the replacement).
async fn record_planned_file_deletes(
    ctx: &RunCtx<'_>,
    files: DeleteSpillLog,
    keep: &ProtectedDirs,
    report: &mut RunReport,
) -> Result<()> {
    let mut reader = files.into_reader_async().await?;
    let mut raw_chunk = Vec::with_capacity(DELETE_FILE_CHUNK);
    while reader
        .next_chunk_async(DELETE_FILE_CHUNK, &mut raw_chunk)
        .await?
        > 0
    {
        for item in raw_chunk.drain(..) {
            if keep.is_under_replaced(&item.nfc_path) || keep.is_kept(&item.nfc_path) {
                continue;
            }
            report.record_deleted(Some(ctx.emitter), item.nfc_path.as_str(), item.kind, true);
        }
    }
    Ok(())
}

/// Dry run: report the planned directory deletes of one depth that the real run would
/// attempt (not under a replaced directory, nothing known to survive under it).
async fn record_planned_dir_deletes(
    ctx: &RunCtx<'_>,
    dir_log: DeleteSpillLog,
    keep: &ProtectedDirs,
    report: &mut RunReport,
) -> Result<()> {
    let mut reader = dir_log.into_reader_async().await?;
    let mut raw_chunk = Vec::with_capacity(DELETE_FILE_CHUNK);
    while reader
        .next_chunk_async(DELETE_FILE_CHUNK, &mut raw_chunk)
        .await?
        > 0
    {
        for item in raw_chunk.drain(..) {
            if !keep.is_under_replaced(&item.nfc_path)
                && !keep.is_kept(&item.nfc_path)
                && keep.dir_delete_decision(&item.nfc_path) != DirDeleteDecision::Keep
            {
                report.record_deleted(
                    Some(ctx.emitter),
                    item.nfc_path.as_str(),
                    EntryKind::Directory,
                    true,
                );
            }
        }
    }
    Ok(())
}
