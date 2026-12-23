//! Indexed strategy: both sides are observed into the run's `SyncDiffIndex` first, then
//! the source rows are paged out of the index into the shared consumer. The only strategy
//! that supports `--delete-before` and `--delete-during`, because it knows every
//! destination-only entry before the first transfer.

use std::collections::HashSet;
use std::sync::Arc;
use tracing::warn;

use crate::error::Result;
use crate::path::RelPath;
use crate::planner::PlanOptions;
use crate::state::{JobRecord, SyncConflict, SyncDiffIndex};

use super::super::report::push_file_result;
use super::super::safety;
use super::super::{
    DIFF_PAGE_SIZE, DeleteMode, EngineConfig, FileTransferResult, ProtectedDirs, RunReport,
    TransferEngine, TransferErrorInfo,
};
use super::consumer::{FinishedPass, SourceItem, SourcePass};
use super::delete::{DeletePlan, protect_paired_dst_ancestors};
use super::observed::ObservedSide;
use super::{RunCtx, deletes_allowed};

/// Both sides of a run observed into its `SyncDiffIndex`.
pub(in crate::engine) struct IndexObservation {
    pub(in crate::engine) src_ok: bool,
    pub(in crate::engine) src_errs: Vec<TransferErrorInfo>,
    pub(in crate::engine) dst_ok: bool,
    pub(in crate::engine) dst_errs: Vec<TransferErrorInfo>,
    /// Every destination entry a source entry can pair with reached the index, or is held
    /// in `protected_dst_dirs`. `false` when listing the destination, or writing it to the
    /// index, failed: a source entry would then look new where the destination's state is
    /// unknown.
    pub(in crate::engine) dst_known: bool,
    /// Destination files that pass the filter (`--max-delete-percent`, high-delete notice).
    pub(in crate::engine) observed_dst_files: u64,
    /// Destination directories that hold an entry the filter excluded or pruned.
    pub(in crate::engine) protected_dst_dirs: ProtectedDirs,
}

/// The pieces of an indexed run that its delete passes share.
struct IndexedDeletes<'a> {
    index: &'a Arc<dyn SyncDiffIndex>,
    conflict_paths: HashSet<RelPath>,
    plan_opts: PlanOptions,
    observed_dst_files: u64,
    bwlimit: Option<Arc<crate::bandwidth::BandwidthLimiter>>,
}

impl IndexObservation {
    pub(super) fn new(src: ObservedSide, dst: ObservedSide) -> Self {
        Self {
            src_ok: src.complete,
            src_errs: src.errs,
            dst_ok: dst.complete,
            dst_errs: dst.errs,
            dst_known: dst.known,
            observed_dst_files: dst.files,
            protected_dst_dirs: dst.keep,
        }
    }
}

impl TransferEngine {
    /// Observe both sides concurrently into `index` (the full-tree observation).
    pub(super) async fn observe_both_sides(
        &self,
        cfg: &EngineConfig,
        scan_started_ns: i64,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> IndexObservation {
        let (src, dst) = tokio::join!(
            self.observe_side(
                &self.src,
                &cfg.src_prefix,
                cfg,
                scan_started_ns,
                true,
                index
            ),
            self.observe_side(
                &self.dst,
                &cfg.dst_prefix,
                cfg,
                scan_started_ns,
                false,
                index
            ),
        );
        IndexObservation::new(src, dst)
    }

    /// Run the indexed strategy over an observed `index`: report the observation errors
    /// and conflicts, then `--delete-before` deletes, the source pass (with
    /// `--delete-during` deletes after its last dispatch), and `--delete-after` deletes.
    pub(super) async fn run_indexed(
        &self,
        ctx: &RunCtx<'_>,
        index: &Arc<dyn SyncDiffIndex>,
        observed: IndexObservation,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let IndexObservation {
            src_ok,
            src_errs,
            dst_ok,
            dst_errs,
            dst_known,
            observed_dst_files,
            protected_dst_dirs: mut keep,
        } = observed;
        report.src_observation_complete = src_ok;
        report.dst_observation_complete = dst_ok;
        self.record_observation_errors(ctx, src_errs.into_iter().chain(dst_errs), report);

        if self.cancel.is_cancelled() {
            return self.pause_job(ctx, None, job, report).await;
        }
        // Unknown is not absent: a source entry whose destination counterpart the failed
        // listing missed would be transferred as new, over whatever is there.
        if !dst_known {
            warn!("skipping transfers because the destination could not be listed completely");
            return self.complete_job(ctx, None, job, report).await;
        }

        let conflicts = index
            .finalize_and_detect_conflicts(ctx.dst_caps.case_sensitive)
            .await?;
        let conflict_paths = self.record_index_conflicts(ctx, conflicts, &mut keep, report);

        let plan_opts = PlanOptions {
            delete: ctx.will_delete,
            max_delete: cfg.max_delete,
            checksum_mode: cfg.require_content_match(),
            force_type_replace: cfg.force_type_replace,
            scan_started_unix_ns: ctx.scan_started_ns,
            src_observation_complete: src_ok,
            dst_observation_complete: dst_ok,
        };
        let deletes = IndexedDeletes {
            index,
            conflict_paths,
            plan_opts,
            observed_dst_files,
            bwlimit: cfg.build_bwlimit(&self.clock)?,
        };

        // `--delete-before`: remove extraneous destination items BEFORE starting Phase 2 transfers
        // (strictly gated on Observation Completeness Gate + `--max-delete` circuit breaker!).
        let delete_mode = ctx.will_delete.then_some(cfg.delete_mode);
        if delete_mode == Some(DeleteMode::Before) {
            if deletes_allowed(report) {
                // The source pass has not run yet: learn which destination entries it
                // will keep (every one paired with a source entry) before deleting.
                protect_paired_dst_ancestors(
                    index,
                    &mut keep,
                    cfg,
                    ctx.scan_started_ns,
                    &deletes.conflict_paths,
                )
                .await?;
                self.run_indexed_deletes(ctx, &deletes, &mut keep, report)
                    .await?;
            } else {
                warn!("skipping --delete-before deletions because observation had errors");
            }
            if report.cancelled {
                return self.pause_job(ctx, None, job, report).await;
            }
            if !report.errors.is_empty() {
                return self.complete_job(ctx, None, job, report).await;
            }
        }

        // Phase 2: the source pass (Mkdir + Transfers), fed page by page from the index.
        let mut pass = SourcePass::start(
            self,
            ctx,
            job,
            deletes.plan_opts.clone(),
            deletes.bwlimit.clone(),
            None,
        )
        .await?;
        // Wrapped so ANY early `?` deterministically aborts and joins both the worker pool
        // and the heartbeat task before returning.
        let pass_res = async {
            self.feed_index_source_rows(ctx, &mut pass, &deletes, &mut keep, job, report)
                .await?;
            // `--delete-during`: execute destination deletions while transfer workers are
            // actively running (still strictly gated on complete Phase 1 observation +
            // `--max-delete`!). A closed pool (every worker exited) stopped the feed early:
            // its error reaches the report only when the pass finishes, and the
            // directories of the source rows never fed are not protected.
            if delete_mode == Some(DeleteMode::During) {
                if pass.is_closed() {
                    warn!("skipping --delete-during deletions because the transfer workers exited");
                } else if deletes_allowed(report) {
                    self.run_indexed_deletes(ctx, &deletes, &mut keep, report)
                        .await?;
                } else {
                    warn!("skipping --delete-during deletions because observation had errors");
                }
            }
            Ok(())
        }
        .await;
        if let Err(err) = pass_res {
            pass.abort(job).await;
            return Err(err);
        }
        let FinishedPass {
            observed_src_dirs, ..
        } = pass.finish(job, report).await;
        if !self
            .end_transfers(ctx, observed_src_dirs, None, job, report)
            .await?
        {
            return Ok(());
        }

        // Phase 3: `--delete-after` destination-only pass (STRICTLY gated on observation
        // completeness + zero transfer errors + `--max-delete` circuit breaker).
        if delete_mode == Some(DeleteMode::After) {
            if deletes_allowed(report) {
                self.run_indexed_deletes(ctx, &deletes, &mut keep, report)
                    .await?;
            } else {
                warn!("skipping destination deletions because source scan or transfers had errors");
            }
        }
        self.complete_job(ctx, None, job, report).await
    }

    /// Page the source rows out of the index into `pass`. A source entry at a conflicted
    /// path, or one an entry-attribute filter excludes, is not planned; its destination
    /// counterpart survives either way.
    async fn feed_index_source_rows(
        &self,
        ctx: &RunCtx<'_>,
        pass: &mut SourcePass<'_>,
        deletes: &IndexedDeletes<'_>,
        keep: &mut ProtectedDirs,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let mut after_id = 0i64;
        loop {
            if self.cancel.is_cancelled() || pass.is_closed() {
                return Ok(());
            }
            let page = deletes
                .index
                .next_src_page(after_id, DIFF_PAGE_SIZE)
                .await?;
            if page.is_empty() {
                return Ok(());
            }
            let mut items = Vec::with_capacity(page.len());
            for row in page {
                after_id = row.row_id;
                let Some(src) = row.src else { continue };
                let admitted = safety::admit_source_entry(
                    &cfg.filter,
                    &src,
                    row.dst.as_ref(),
                    deletes.plan_opts.scan_started_unix_ns,
                    keep,
                );
                if !admitted || deletes.conflict_paths.contains(&src.nfc_path) {
                    continue;
                }
                items.push(SourceItem::new(src, row.dst));
            }
            pass.dispatch(items, keep, job, report).await?;
        }
    }

    /// Plan the index's destination-only rows and run the deletes (`--delete-before`,
    /// `--delete-during` or `--delete-after`).
    async fn run_indexed_deletes(
        &self,
        ctx: &RunCtx<'_>,
        deletes: &IndexedDeletes<'_>,
        keep: &mut ProtectedDirs,
        report: &mut RunReport,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let mut plan = DeletePlan::new(cfg, self.dst.clone());
        let mut dst_after_id = 0i64;
        loop {
            if self.cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            let page = deletes
                .index
                .next_dst_only_page(dst_after_id, DIFF_PAGE_SIZE)
                .await?;
            if page.is_empty() {
                break;
            }
            for row in page {
                dst_after_id = row.row_id;
                let Some(dst_entry) = row.dst else { continue };
                let conflicted = deletes.conflict_paths.contains(&dst_entry.nfc_path);
                plan.plan(cfg, dst_entry, conflicted, &deletes.plan_opts, keep)
                    .await?;
            }
        }
        self.execute_delete_plan(
            ctx,
            plan,
            keep,
            deletes.observed_dst_files,
            deletes.bwlimit.as_ref(),
            report,
        )
        .await
    }

    /// Report the errors of the observation. One that names a path becomes that path's
    /// failed file result; the others are run errors.
    pub(super) fn record_observation_errors(
        &self,
        ctx: &RunCtx<'_>,
        errors: impl Iterator<Item = TransferErrorInfo>,
        report: &mut RunReport,
    ) {
        for info in errors {
            let Some(path) = info.path.clone() else {
                self.report_error(ctx.emitter, report, info);
                continue;
            };
            if let Some(p) = &self.progress {
                p.add_planned_error();
            }
            let result = FileTransferResult::from_error_info(path, &info);
            report.push_error(info);
            push_file_result(
                &mut report.file_results,
                &mut report.file_results_truncated,
                Some(ctx.emitter),
                result,
            );
        }
    }

    /// Report the index's conflicts. Conflicted paths are never mutated or deleted: they
    /// survive the run. Returns them.
    fn record_index_conflicts(
        &self,
        ctx: &RunCtx<'_>,
        conflicts: Vec<SyncConflict>,
        keep: &mut ProtectedDirs,
        report: &mut RunReport,
    ) -> HashSet<RelPath> {
        let conflict_paths = conflicts.iter().map(|c| c.nfc_path.clone()).collect();
        for c in conflicts {
            keep.protect_ancestors(&c.nfc_path);
            ctx.emitter.emit_conflict(c.clone());
            report.push_conflict(c);
        }
        conflict_paths
    }
}
