//! Zero-disk two-pointer streaming merge-join loop for ordered UTF-8 object stores
//! (`S3`, `GCS`, `Azure`).

use tracing::warn;

use crate::backend::ListOptions;
use crate::error::Result;
use crate::path::RelPath;
use crate::planner::PlanOptions;
use crate::progress::TransferPhase;
use crate::state::JobRecord;
use crate::types::EntryKind;

use super::super::diff::{DiffItem, SafeWatermarkTracker, StreamingMergeDiffSource, provider_key};
use super::super::safety;
use super::super::{ProtectedDirs, RunReport, TransferEngine};
use super::consumer::{FinishedPass, SourceItem, SourcePass};
use super::delete::DeletePlan;
use super::{RunCtx, STREAM_MERGE_BATCH_SIZE, deletes_allowed};

/// What the merge learns about the destination while it streams.
struct MergeDst {
    /// Directories that hold a surviving entry.
    keep: ProtectedDirs,
    /// Destination-only entries planned for deletion (run after the transfers).
    deletes: DeletePlan,
    /// Destination files that pass the filter (`--max-delete-percent`, high-delete notice).
    observed_files: u64,
    /// Listing the destination failed: from then on a source entry may be paired with a
    /// destination entry the listing never returned, so the merge stopped there.
    listing_failed: bool,
}

/// How [`TransferEngine::run_streaming_merge`] ended.
pub(super) enum MergeOutcome {
    Done,
    /// The merge stopped before the end of the listings; nothing was deleted.
    NeedsIndex,
}

impl TransferEngine {
    /// Zero-disk two-pointer streaming merge-join loop for ordered UTF-8 object stores
    /// (`S3`, `GCS`, `Azure`).
    pub(super) async fn run_streaming_merge(
        &self,
        ctx: &RunCtx<'_>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<MergeOutcome> {
        let cfg = ctx.cfg;
        self.set_phase(ctx.emitter, TransferPhase::Observing);

        let src_pruner = ListOptions::recursive()
            .with_filter_pruning(&cfg.filter, &RelPath::root())
            .dir_pruner()
            .cloned();
        // Ordered pages are already relative to each side's prefix.
        let pruned_dst_dirs = safety::PrunedDirSink::default();
        let dst_pruner = pruned_dst_dirs.pruner(&cfg.filter, &RelPath::root());
        let initial_cursor = if !ctx.will_delete {
            cfg.resume_cursor.clone()
        } else {
            None
        };

        let mut diff = StreamingMergeDiffSource::start(
            self.src.clone(),
            cfg.src_prefix.clone(),
            self.dst.clone(),
            cfg.dst_prefix.clone(),
            initial_cursor,
            src_pruner,
            dst_pruner,
            self.cancel.clone(),
        )
        .await?
        // Never transfer or delete an entry at a path a conflict was reported for.
        .with_conflict_blocking()
        .with_stop_on_overflow();
        // C1: a destination bucket/root that does not exist is an empty destination.
        diff.treat_missing_dst_root_as_empty();

        if let Some(p) = &self.progress {
            p.set_totals_discovered(diff.totals_known_immediately());
        }

        let watermark = if diff.supports_resume_cursor() && !ctx.will_delete && !cfg.dry_run {
            Some(SafeWatermarkTracker::new())
        } else {
            None
        };

        let bwlimit = cfg.build_bwlimit(&self.clock)?;
        let plan_opts = PlanOptions {
            delete: ctx.will_delete,
            max_delete: cfg.max_delete,
            checksum_mode: cfg.require_content_match(),
            force_type_replace: cfg.force_type_replace,
            scan_started_unix_ns: ctx.scan_started_ns,
            // Completeness is checked strictly before executing Phase 3 deletes below.
            src_observation_complete: true,
            dst_observation_complete: true,
        };
        let mut pass = SourcePass::start(
            self,
            ctx,
            job,
            plan_opts.clone(),
            bwlimit.clone(),
            watermark.clone(),
        )
        .await?;

        let mut dst = MergeDst {
            keep: ProtectedDirs::default(),
            deletes: DeletePlan::new(cfg, self.dst.clone()),
            observed_files: 0,
            listing_failed: false,
        };
        let merge_res: Result<()> = async {
            loop {
                if self.cancel.is_cancelled() || pass.is_closed() {
                    return Ok(());
                }
                let (items, hit_eof) = self
                    .next_merge_batch(
                        ctx,
                        &mut diff,
                        watermark.as_ref(),
                        &plan_opts,
                        &mut dst,
                        report,
                    )
                    .await?;
                pass.dispatch(items, &mut dst.keep, job, report).await?;
                if hit_eof || dst.listing_failed {
                    return Ok(());
                }
            }
        }
        .await;
        if let Err(err) = merge_res {
            pass.abort(job).await;
            return Err(err);
        }

        if let Some(p) = &self.progress {
            p.set_totals_discovered(true);
        }
        for info in diff.drain_errors() {
            self.report_error(ctx.emitter, report, info);
        }
        if diff.overflowed() && !pass.is_closed() && !self.cancel.is_cancelled() {
            // Too many names sort differently in the two stores to pair them in memory.
            // What was dispatched so far is complete; the index strategy compares the rest.
            pass.finish(job, report).await;
            return Ok(MergeOutcome::NeedsIndex);
        }
        // A closed producer (every transfer worker exited) or a failed destination listing
        // stopped the merge early, so the source was not fully observed and planned deletes
        // must not run.
        report.src_observation_complete = diff.src_complete()
            && !pass.is_closed()
            && !dst.listing_failed
            && !self.cancel.is_cancelled();
        report.dst_observation_complete = diff.dst_complete() && !self.cancel.is_cancelled();

        let FinishedPass {
            observed_src_dirs,
            watermark,
        } = pass.finish(job, report).await;
        if !self
            .end_transfers(ctx, observed_src_dirs, watermark.as_ref(), job, report)
            .await?
        {
            return Ok(MergeOutcome::Done);
        }

        // Phase 3: `--delete-after` from the delete plan (STRICTLY gated on complete
        // observation + zero transfer errors + `--max-delete` circuit breaker).
        let MergeDst {
            mut keep,
            deletes,
            observed_files,
            ..
        } = dst;
        keep.absorb(pruned_dst_dirs.take());
        if ctx.will_delete {
            if deletes_allowed(report) {
                self.execute_delete_plan(
                    ctx,
                    deletes,
                    &mut keep,
                    observed_files,
                    bwlimit.as_ref(),
                    report,
                )
                .await?;
            } else {
                warn!("skipping destination deletions because source scan or transfers had errors");
            }
        }
        self.complete_job(ctx, watermark.as_ref(), job, report)
            .await?;
        Ok(MergeOutcome::Done)
    }

    /// Pull up to [`STREAM_MERGE_BATCH_SIZE`] admitted source items from the merge.
    /// Destination-only entries become planned deletes, conflicts are reported, and a
    /// destination entry at a conflicted path, paired with a source entry, or excluded by
    /// the filter survives. Returns the batch and whether the merge reached its end, or
    /// stopped because listing the destination failed ([`MergeDst::listing_failed`]).
    async fn next_merge_batch(
        &self,
        ctx: &RunCtx<'_>,
        diff: &mut StreamingMergeDiffSource,
        watermark: Option<&SafeWatermarkTracker>,
        plan_opts: &PlanOptions,
        dst: &mut MergeDst,
        report: &mut RunReport,
    ) -> Result<(Vec<SourceItem>, bool)> {
        let cfg = ctx.cfg;
        let scan_started_ns = ctx.scan_started_ns;
        let mut batch = Vec::with_capacity(STREAM_MERGE_BATCH_SIZE);
        while batch.len() < STREAM_MERGE_BATCH_SIZE {
            if self.cancel.is_cancelled() {
                break;
            }
            let Some(item) = diff.next_item().await else {
                if let Some(wm) = watermark {
                    wm.set_buffered_floor(None);
                }
                return Ok((batch, true));
            };
            if !diff.dst_complete() {
                // Unknown is not absent: this item, and every later one, may pair a source
                // entry with a destination entry the failed listing never returned, so
                // nothing from here on is planned. The run ends with the listing error, and
                // the resume cursor never passes this item.
                if let Some(wm) = watermark {
                    wm.set_buffered_floor(diff.min_buffered_src_wire_key());
                    if let Some(src) = merged_source(&item) {
                        wm.mark_completed(&provider_key(self.src.as_ref(), src), false);
                    }
                }
                dst.listing_failed = true;
                return Ok((batch, true));
            }
            if let Some(wm) = watermark {
                wm.set_buffered_floor(diff.min_buffered_src_wire_key());
            }
            // A late item's destination entry may already be planned for deletion.
            if diff.last_item_was_late()
                && !matches!(item, DiffItem::SrcOnly(_) | DiffItem::DstOnly(_))
                && let Some(path) = item.path()
            {
                dst.keep.keep_entry(path);
            }
            match item {
                DiffItem::Conflict(c) => {
                    if let Some(wm) = watermark {
                        wm.mark_completed(c.nfc_path.as_str(), false);
                    }
                    dst.keep.protect_ancestors(&c.nfc_path);
                    ctx.emitter.emit_conflict(c.clone());
                    report.push_conflict(c);
                }
                DiffItem::Blocked { src, dst: blocked } => {
                    // At a conflicted path (already reported): neither side is
                    // transferred or deleted, and the destination entry survives.
                    if let Some(d) = blocked {
                        dst.keep.protect_ancestors(&d.nfc_path);
                    }
                    if let (Some(wm), Some(s)) = (watermark, src) {
                        wm.mark_completed(&provider_key(self.src.as_ref(), &s), false);
                    }
                }
                DiffItem::DstOnly(dst_entry) => {
                    if dst_entry.kind == EntryKind::File
                        && cfg.filter.matches_entry(&dst_entry, scan_started_ns)
                    {
                        dst.observed_files += 1;
                    }
                    let wk = provider_key(self.dst.as_ref(), &dst_entry);
                    let planned = dst
                        .deletes
                        .plan(cfg, dst_entry, false, plan_opts, &mut dst.keep)
                        .await?;
                    if !planned && let Some(wm) = watermark {
                        wm.mark_skipped(&wk);
                    }
                }
                DiffItem::SrcOnly(src_entry) => {
                    let wk = provider_key(self.src.as_ref(), &src_entry);
                    if !cfg.filter.matches_entry(&src_entry, scan_started_ns) {
                        if let Some(wm) = watermark {
                            wm.mark_skipped(&wk);
                        }
                        continue;
                    }
                    // Register immediately in `in_flight` BEFORE batch staging so no
                    // later skipped key in the 1,000-row batch can leapfrog `resume_cursor`!
                    if let Some(wm) = watermark {
                        wm.mark_dispatched(wk.clone());
                    }
                    batch.push(SourceItem {
                        src: src_entry,
                        dst: None,
                        wire_key: Some(wk),
                    });
                }
                DiffItem::Both { src, dst: paired } => {
                    if paired.kind == EntryKind::File
                        && cfg.filter.matches_entry(&paired, scan_started_ns)
                    {
                        dst.observed_files += 1;
                    }
                    let wk = provider_key(self.src.as_ref(), &src);
                    // `paired` survives either way. If `src` is excluded (path rules,
                    // `--min/max-size`, `--min/max-age`), neither is it transferred.
                    let admitted = safety::admit_source_entry(
                        &cfg.filter,
                        &src,
                        Some(&paired),
                        scan_started_ns,
                        &mut dst.keep,
                    ) && cfg.filter.matches_entry_path(&src);
                    if !admitted {
                        if let Some(wm) = watermark {
                            wm.mark_skipped(&wk);
                        }
                        continue;
                    }
                    if let Some(wm) = watermark {
                        wm.mark_dispatched(wk.clone());
                    }
                    batch.push(SourceItem {
                        src,
                        dst: Some(paired),
                        wire_key: Some(wk),
                    });
                }
            }
        }
        Ok((batch, false))
    }
}

/// The source entry a merge item carries, if any.
fn merged_source(item: &DiffItem) -> Option<&crate::types::Entry> {
    match item {
        DiffItem::SrcOnly(src) | DiffItem::Both { src, .. } => Some(src),
        DiffItem::Blocked { src, .. } => src.as_ref(),
        DiffItem::DstOnly(_) | DiffItem::Conflict(_) => None,
    }
}
