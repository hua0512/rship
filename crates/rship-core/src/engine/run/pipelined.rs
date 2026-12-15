//! Pipelined unordered transfer loop (P8) for non-ordered backends (`Local`, `SFTP`,
//! `WebDAV`, `Local -> S3`, `Local -> GDrive`, etc.): observes a bounded destination
//! snapshot first, then streams source entries directly into `TransferWorkerPool` as
//! listing progresses without waiting for full source materialization in `SyncDiffIndex`.
//!
//! Safety invariants preserved identically to the indexed path:
//! - Only activates when `!src_caps.allows_duplicate_names && dst_caps.case_sensitive`
//!   (and `--delete-after` or no deletes) so duplicate/case collisions are impossible mid-stream.
//! - Pure-ASCII source entries stream immediately into workers; any non-ASCII or NFD-distinct
//!   entries are deferred until source listing EOF for exact `UnicodeNfcCollision` checking
//!   (including singleton contractions such as Kelvin `U+212A` -> `'K'`). Deferred entries
//!   are flushed in bounded batches into the run's `SyncDiffIndex` (which spills to disk on
//!   large trees), so their memory is bounded by the index, not by the tree size.
//! - Destination snapshots exceeding `PIPELINE_MAX_DST_ENTRIES` transparently spill into
//!   `SyncDiffIndex` without re-listing, keeping RAM strictly `O(1)` bounded on huge trees.
//! - Phase 3 `--delete-after` strictly enforces the Observation Completeness Gate,
//!   conflict exclusion, protected dirs, and `--max-delete` circuit breakers.

use futures::StreamExt;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tracing::warn;

use crate::backend::{BackendPath, EntryStream, ListOptions};
use crate::error::Result;
use crate::path::RelPath;
use crate::planner::PlanOptions;
use crate::state::{ConflictKind, JobRecord, SyncConflict, SyncDiffIndex};
use crate::types::Entry;

use super::super::safety;
use super::super::{
    EngineConfig, MAX_REPORT_ERRORS, OBSERVE_BATCH_SIZE, ProtectedDirs, RunReport, TransferEngine,
    TransferErrorInfo, join_prefix, relative_to_prefix,
};
use super::consumer::{FinishedPass, SourceItem, SourcePass};
use super::delete::DeletePlan;
use super::indexed::IndexObservation;
use super::{RunCtx, deletes_allowed};

/// Upper bound on in-memory destination entries held by the unordered pipelined fast path.
/// Larger destinations spill into `SyncDiffIndex`.
///
/// Each entry costs about 300 bytes in the map (key, inline `Entry`, path and node-id
/// strings), and the table doubles its bucket array at 7/8 load, briefly holding both
/// arrays. `28_672` is 7/8 of `32_768` buckets, so the snapshot never grows past that
/// bucket array: about 10 MiB resident. At the old `65_536` the map alone peaked at about
/// 44 MiB during its last doubling, which pushed a warm local sync of 100,000 files to
/// 80 MiB peak RSS.
pub(super) const PIPELINE_MAX_DST_ENTRIES: usize = 28_672;
/// Maximum immediately-ready source entries coalesced into one baseline/mkdir/transfer batch.
const PIPELINE_BATCH_SIZE: usize = 128;

/// The destination of a pipelined run, observed in memory.
pub(super) struct DstSnapshot {
    /// Destination entries by path; the source pass removes every entry it pairs, so what
    /// remains at the end is destination-only.
    map: HashMap<RelPath, Entry>,
    /// Paths several destination entries share.
    conflicts: Vec<SyncConflict>,
    side: DstSide,
}

/// What observing the destination learned besides its entries.
#[derive(Default)]
struct DstSide {
    ok: bool,
    errs: Vec<TransferErrorInfo>,
    /// Destination files that pass the filter (`--max-delete-percent`, high-delete notice).
    observed_files: u64,
    /// Directories that hold an entry the filter excluded or pruned.
    keep: ProtectedDirs,
}

impl DstSide {
    fn failed(errs: Vec<TransferErrorInfo>, keep: ProtectedDirs) -> Self {
        Self {
            ok: false,
            errs,
            observed_files: 0,
            keep,
        }
    }

    /// Admit one listed destination entry (already relative to the sync root), counting
    /// the files that pass the filter.
    fn admit(&mut self, cfg: &EngineConfig, scan_started_ns: i64, entry: &Entry) -> bool {
        if !safety::admit_dst_entry(&cfg.filter, entry, &mut self.keep) {
            return false;
        }
        if safety::is_observed_dst_file(&cfg.filter, entry, scan_started_ns) {
            self.observed_files += 1;
        }
        true
    }

    /// Record a listing error: the destination was not fully observed.
    fn listing_error(&mut self, dst_name: &str, err: &crate::Error) {
        self.ok = false;
        if self.errs.len() < MAX_REPORT_ERRORS {
            self.errs.push(TransferErrorInfo::from_error_with_message(
                None,
                err,
                format!("observe `{dst_name}` error: {err}"),
            ));
        }
    }

    /// Record a failed write into the run's index: the destination was not fully observed.
    fn index_error(&mut self, err: &crate::Error, what: &str) {
        self.ok = false;
        self.errs.push(TransferErrorInfo::from_error_with_message(
            None,
            err,
            format!("sync index {what} failed: {err}"),
        ));
    }
}

pub(super) enum DstPipelineLoad {
    InMemory(DstSnapshot),
    /// The destination outgrew [`PIPELINE_MAX_DST_ENTRIES`]: both sides were observed into
    /// the run's index, and the indexed strategy takes over.
    SpilledToIndex(IndexObservation),
}

/// The source listing of a pipelined run, as it streams.
struct SrcListing {
    ok: bool,
    /// Listing errors reported so far (at most [`MAX_REPORT_ERRORS`]).
    err_count: usize,
    /// Pure-ASCII entries ready for dispatch.
    batch: Vec<Entry>,
    /// Non-ASCII / NFD entries waiting for listing EOF (exact NFC collision detection).
    /// They are buffered in at most `OBSERVE_BATCH_SIZE` entries and then flushed into the
    /// run's `SyncDiffIndex`, which spills to disk on large trees, so a tree of millions
    /// of CJK names never sits in RAM.
    deferred: Vec<Entry>,
    deferred_total: usize,
    /// No index write of deferred entries failed.
    deferred_ok: bool,
    eof: bool,
}

/// The state of a pipelined source pass shared by its phases.
struct PipelineState<'a> {
    /// Holds the deferred non-ASCII / NFD source entries.
    index: &'a Arc<dyn SyncDiffIndex>,
    dst_map: HashMap<RelPath, Entry>,
    conflict_paths: HashSet<RelPath>,
    keep: ProtectedDirs,
}

impl TransferEngine {
    /// Load destination entries into a bounded in-memory map for unordered pipelining.
    /// If destination exceeds `PIPELINE_MAX_DST_ENTRIES`, flushes what was read so far into
    /// `index` and finishes observing both sides concurrently into `index` with zero wasted RPCs.
    pub(super) async fn observe_dst_for_pipeline(
        &self,
        cfg: &EngineConfig,
        scan_started_ns: i64,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> DstPipelineLoad {
        let pruned_dst_dirs = safety::PrunedDirSink::default();
        let list_opts = pruned_dst_dirs.list_options(
            &cfg.filter,
            &cfg.dst_prefix,
            crate::engine::mode_prefers_full_sync(cfg.mode),
        );
        let in_memory = |map, conflicts, side| {
            DstPipelineLoad::InMemory(DstSnapshot {
                map,
                conflicts,
                side,
            })
        };
        let stream_res = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                return in_memory(HashMap::new(), Vec::new(), DstSide::failed(Vec::new(), ProtectedDirs::default()));
            }
            res = safety::list_dst_root(&self.dst, &cfg.dst_prefix, &list_opts) => res,
        };
        let mut stream = match stream_res {
            Ok(s) => s,
            Err(e) => {
                let err = TransferErrorInfo::from_error_with_message(
                    None,
                    &e,
                    format!("list `{}` failed: {e}", self.dst.name()),
                );
                return in_memory(
                    HashMap::new(),
                    Vec::new(),
                    DstSide::failed(vec![err], ProtectedDirs::default()),
                );
            }
        };

        let mut side = DstSide {
            ok: true,
            ..DstSide::default()
        };
        let mut dst_map: HashMap<RelPath, Entry> = HashMap::new();
        let mut dst_dup_counts: HashMap<RelPath, usize> = HashMap::new();
        let mut dst_extra_dups: Vec<Entry> = Vec::new();

        let cancelled = self.cancel.cancelled();
        tokio::pin!(cancelled);
        loop {
            let item = tokio::select! {
                biased;
                () = &mut cancelled => {
                    side.ok = false;
                    break;
                }
                next = stream.next() => match next {
                    Some(item) => item,
                    None => break,
                },
            };
            let entry = match item {
                Ok(entry) => entry,
                Err(e) => {
                    side.listing_error(self.dst.name(), &e);
                    continue;
                }
            };
            let Some(entry) = relative_to_prefix(entry, &cfg.dst_prefix) else {
                continue;
            };
            // Path rules here; entry-attribute rules after pairing (see
            // `safety::admit_source_entry` / `safety::plan_dst_only`).
            if !side.admit(cfg, scan_started_ns, &entry) {
                continue;
            }
            if dst_map.len() >= PIPELINE_MAX_DST_ENTRIES {
                // Destination is large: spill buffered entries + remaining stream into
                // `SyncDiffIndex` while concurrently observing `src` into `index`.
                // The buffered entries are moved out of the map batch by batch, never
                // copied into a second full-size buffer next to it.
                let initial_spill = dst_map
                    .into_values()
                    .chain(dst_extra_dups)
                    .chain(std::iter::once(entry));
                let ((src_ok, _, src_errs, _), mut side) = tokio::join!(
                    self.observe_side(
                        &self.src,
                        &cfg.src_prefix,
                        cfg,
                        scan_started_ns,
                        true,
                        index
                    ),
                    self.spill_dst_into_index(
                        cfg,
                        scan_started_ns,
                        index,
                        initial_spill,
                        stream,
                        side
                    ),
                );
                side.keep.absorb(pruned_dst_dirs.take());
                return DstPipelineLoad::SpilledToIndex(IndexObservation {
                    src_ok,
                    src_errs,
                    dst_ok: side.ok,
                    dst_errs: side.errs,
                    dst_known: side.ok,
                    observed_dst_files: side.observed_files,
                    protected_dst_dirs: side.keep,
                });
            }

            if dst_map.contains_key(&entry.nfc_path) {
                *dst_dup_counts.entry(entry.nfc_path.clone()).or_insert(1) += 1;
                dst_extra_dups.push(entry);
            } else {
                dst_map.insert(entry.nfc_path.clone(), entry);
            }
        }

        let dst_conflicts = dst_dup_counts
            .into_iter()
            .map(|(nfc, cnt)| SyncConflict {
                detail: format!("{cnt} destination entries share path `{nfc}`"),
                nfc_path: nfc,
                kind: ConflictKind::DuplicateDestinationName,
            })
            .collect();
        side.keep.absorb(pruned_dst_dirs.take());
        in_memory(dst_map, dst_conflicts, side)
    }

    /// Move the destination entries read so far (`initial`) and the rest of the listing
    /// into `index`, in batches of [`OBSERVE_BATCH_SIZE`].
    async fn spill_dst_into_index(
        &self,
        cfg: &EngineConfig,
        scan_started_ns: i64,
        index: &Arc<dyn SyncDiffIndex>,
        initial: impl Iterator<Item = Entry>,
        mut stream: EntryStream,
        mut side: DstSide,
    ) -> DstSide {
        let mut batch = Vec::with_capacity(OBSERVE_BATCH_SIZE);
        for e in initial {
            batch.push(e);
            if batch.len() >= OBSERVE_BATCH_SIZE {
                let flush = std::mem::replace(&mut batch, Vec::with_capacity(OBSERVE_BATCH_SIZE));
                if let Err(err) = index.insert_dst_batch(flush).await {
                    side.index_error(&err, "insert");
                    return side;
                }
            }
        }
        while let Some(it) = stream.next().await {
            if self.cancel.is_cancelled() {
                side.ok = false;
                break;
            }
            let entry = match it {
                Ok(entry) => entry,
                Err(err) => {
                    side.listing_error(self.dst.name(), &err);
                    continue;
                }
            };
            let Some(entry) = relative_to_prefix(entry, &cfg.dst_prefix) else {
                continue;
            };
            if !side.admit(cfg, scan_started_ns, &entry) {
                continue;
            }
            batch.push(entry);
            if batch.len() >= OBSERVE_BATCH_SIZE {
                let flush = std::mem::replace(&mut batch, Vec::with_capacity(OBSERVE_BATCH_SIZE));
                if let Err(err) = index.insert_dst_batch(flush).await {
                    side.index_error(&err, "insert");
                    break;
                }
            }
        }
        if !batch.is_empty()
            && let Err(err) = index.insert_dst_batch(batch).await
        {
            side.index_error(&err, "flush");
        }
        side
    }

    /// Pipelined unordered transfer execution: streams source entries directly into
    /// `TransferWorkerPool` against an in-memory destination snapshot so transfers begin
    /// immediately while `src` listing is still running.
    pub(super) async fn run_pipelined_unordered(
        &self,
        ctx: &RunCtx<'_>,
        snapshot: DstSnapshot,
        index: &Arc<dyn SyncDiffIndex>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let DstSnapshot {
            map: dst_map,
            conflicts: dst_conflicts,
            side,
        } = snapshot;
        report.dst_observation_complete = side.ok;
        for info in side.errs {
            self.report_error(ctx.emitter, report, info);
        }

        if self.cancel.is_cancelled() {
            return self.pause_job(ctx, None, job, report).await;
        }
        // Unknown is not absent: a source entry whose destination counterpart the failed
        // listing missed would be transferred as new, over whatever is there.
        if !side.ok {
            warn!("skipping transfers because the destination could not be listed completely");
            return self.complete_job(ctx, None, job, report).await;
        }

        let mut state = PipelineState {
            index,
            dst_map,
            conflict_paths: dst_conflicts.iter().map(|c| c.nfc_path.clone()).collect(),
            keep: side.keep,
        };
        for c in dst_conflicts {
            state.keep.protect_ancestors(&c.nfc_path);
            ctx.emitter.emit_conflict(c.clone());
            report.push_conflict(c);
        }

        let bwlimit = cfg.build_bwlimit(&self.clock)?;
        let plan_opts = PlanOptions {
            delete: ctx.will_delete,
            max_delete: cfg.max_delete,
            checksum_mode: cfg.require_content_match(),
            force_type_replace: cfg.force_type_replace,
            scan_started_unix_ns: ctx.scan_started_ns,
            // Completeness is strictly checked before Phase 3 deletions below.
            src_observation_complete: true,
            dst_observation_complete: side.ok,
        };
        let mut pass = SourcePass::start(self, ctx, job, plan_opts, bwlimit.clone(), None).await?;
        if let Some(p) = &self.progress {
            p.set_totals_discovered(false);
        }

        let mut src = SrcListing {
            ok: true,
            err_count: 0,
            batch: Vec::with_capacity(PIPELINE_BATCH_SIZE),
            deferred: Vec::new(),
            deferred_total: 0,
            deferred_ok: true,
            eof: false,
        };
        let producer_res: Result<()> = async {
            self.stream_source_into_pass(ctx, &mut src, &mut pass, &mut state, job, report)
                .await?;
            self.dispatch_deferred_source(ctx, &mut src, &mut pass, &mut state, job, report)
                .await
        }
        .await;
        if let Err(err) = producer_res {
            pass.abort(job).await;
            return Err(err);
        }

        if let Some(p) = &self.progress {
            p.set_totals_discovered(true);
        }
        // Set when the worker pool stops accepting tasks (every worker exited): listing
        // stopped early, so the source was NOT fully observed and Phase 3 deletes must not
        // run.
        report.src_observation_complete =
            src.ok && !pass.is_closed() && !self.cancel.is_cancelled();

        let FinishedPass {
            observed_src_dirs, ..
        } = pass.finish(job, report).await;
        if !self
            .end_transfers(ctx, observed_src_dirs, None, job, report)
            .await?
        {
            return Ok(());
        }

        // Phase 3: `--delete-after` over remaining unmatched destination entries (STRICTLY gated
        // on complete observation on BOTH sides + zero transfer errors + `--max-delete`).
        if ctx.will_delete {
            if deletes_allowed(report) {
                self.delete_unpaired_dst(ctx, state, side.observed_files, bwlimit.as_ref(), report)
                    .await?;
            } else {
                warn!("skipping destination deletions because source scan or transfers had errors");
            }
        }
        self.complete_job(ctx, None, job, report).await
    }

    /// List the source and dispatch its pure-ASCII entries in batches as they arrive,
    /// deferring the others to the index. Stops at listing EOF, on cancellation, or when
    /// the pass closes.
    async fn stream_source_into_pass(
        &self,
        ctx: &RunCtx<'_>,
        src: &mut SrcListing,
        pass: &mut SourcePass<'_>,
        state: &mut PipelineState<'_>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let list_opts = ListOptions::recursive()
            .with_prefer_full_sync(crate::engine::mode_prefers_full_sync(cfg.mode))
            .with_filter_pruning(&cfg.filter, &cfg.src_prefix);
        let src_stream_res = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                src.ok = false;
                return Ok(());
            }
            res = self.src.list_with_options(&cfg.src_prefix, &list_opts) => res,
        };
        let mut src_stream = match src_stream_res {
            Ok(s) => s,
            Err(e) => {
                src.ok = false;
                let info = TransferErrorInfo::from_error_with_message(
                    None,
                    &e,
                    format!("list `{}` failed: {e}", self.src.name()),
                );
                self.report_error(ctx.emitter, report, info);
                return Ok(());
            }
        };

        let cancelled = self.cancel.cancelled();
        tokio::pin!(cancelled);
        while !self.cancel.is_cancelled() && !pass.is_closed() && !src.eof {
            src.batch.clear();
            let first = tokio::select! {
                biased;
                () = &mut cancelled => {
                    src.ok = false;
                    break;
                }
                item = src_stream.next() => item,
            };
            let Some(first_item) = first else {
                break;
            };
            self.ingest_pipelined_src_item(first_item, ctx, src, report);

            // Drain additional immediately-ready source entries without blocking when the
            // underlying listing stream is waiting on network/disk I/O, so transfers begin
            // immediately while slow listings continue in the background.
            while src.batch.len() < PIPELINE_BATCH_SIZE && src.deferred.len() < OBSERVE_BATCH_SIZE {
                if self.cancel.is_cancelled() {
                    src.ok = false;
                    break;
                }
                tokio::select! {
                    biased;
                    item = src_stream.next() => {
                        match item {
                            Some(it) => self.ingest_pipelined_src_item(it, ctx, src, report),
                            None => {
                                src.eof = true;
                                break;
                            }
                        }
                    }
                    () = std::future::ready(()) => {
                        break;
                    }
                }
            }

            if !src.batch.is_empty() {
                self.dispatch_pipelined_batch(&mut src.batch, ctx, pass, state, job, report)
                    .await?;
            }
            if src.deferred.len() >= OBSERVE_BATCH_SIZE {
                src.deferred_total += src.deferred.len();
                self.flush_deferred_to_index(state.index, src, ctx, report)
                    .await;
            }
        }
        Ok(())
    }

    /// Once the source listing is done, reconcile the deferred non-ASCII / NFD entries in
    /// the index (exact Unicode NFC collision detection) and dispatch the ones without a
    /// collision.
    async fn dispatch_deferred_source(
        &self,
        ctx: &RunCtx<'_>,
        src: &mut SrcListing,
        pass: &mut SourcePass<'_>,
        state: &mut PipelineState<'_>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        src.deferred_total += src.deferred.len();
        if src.deferred_total == 0 {
            return Ok(());
        }
        self.flush_deferred_to_index(state.index, src, ctx, report)
            .await;
        if !src.deferred_ok || self.cancel.is_cancelled() || pass.is_closed() {
            return Ok(());
        }
        // The index only holds deferred source entries (the destination snapshot is in
        // `dst_map`), so its conflicts are exactly the source NFC/duplicate collisions
        // among deferred names.
        for conflict in state
            .index
            .finalize_and_detect_conflicts(ctx.dst_caps.case_sensitive)
            .await?
        {
            state.conflict_paths.insert(conflict.nfc_path.clone());
            state.keep.protect_ancestors(&conflict.nfc_path);
            ctx.emitter.emit_conflict(conflict.clone());
            report.push_conflict(conflict);
        }

        let mut after_id = 0i64;
        loop {
            if self.cancel.is_cancelled() || pass.is_closed() {
                return Ok(());
            }
            let page = state
                .index
                .next_src_page(after_id, PIPELINE_BATCH_SIZE)
                .await?;
            if page.is_empty() {
                return Ok(());
            }
            let mut ready: Vec<Entry> = Vec::with_capacity(page.len());
            for row in page {
                after_id = row.row_id;
                let Some(e) = row.src else { continue };
                if state.conflict_paths.contains(&e.nfc_path) {
                    continue;
                }
                if self.contracts_onto_ascii_sibling(ctx, &e).await? {
                    let conflict = SyncConflict {
                        detail: format!(
                            "source entry `{}` collides under Unicode NFC with `{}`",
                            e.raw_path(),
                            e.nfc_path
                        ),
                        nfc_path: e.nfc_path.clone(),
                        kind: ConflictKind::UnicodeNfcCollision,
                    };
                    state.keep.protect_ancestors(&e.nfc_path);
                    state.conflict_paths.insert(e.nfc_path);
                    ctx.emitter.emit_conflict(conflict.clone());
                    report.push_conflict(conflict);
                    continue;
                }
                ready.push(e);
            }
            if ready.is_empty() {
                continue;
            }
            self.dispatch_pipelined_batch(&mut ready, ctx, pass, state, job, report)
                .await?;
        }
    }

    /// Rare singleton contraction to ASCII (e.g., Kelvin `U+212A` -> `'K'`): `true` when a
    /// distinct ASCII sibling exists on the source under the same NFC path.
    async fn contracts_onto_ascii_sibling(&self, ctx: &RunCtx<'_>, e: &Entry) -> Result<bool> {
        if !(e.has_distinct_raw_path() && e.nfc_path.as_str().is_ascii()) {
            return Ok(false);
        }
        let ascii_bp = BackendPath::from_rel(join_prefix(&ctx.cfg.src_prefix, &e.nfc_path)?);
        Ok(matches!(
            self.src.stat(&ascii_bp).await,
            Ok(Some(live)) if live.raw_path() != e.raw_path()
        ))
    }

    /// Plan the destination entries the source pass did not pair, and run the deletes.
    async fn delete_unpaired_dst(
        &self,
        ctx: &RunCtx<'_>,
        state: PipelineState<'_>,
        observed_dst_files: u64,
        bwlimit: Option<&Arc<crate::bandwidth::BandwidthLimiter>>,
        report: &mut RunReport,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let PipelineState {
            dst_map,
            conflict_paths,
            mut keep,
            ..
        } = state;
        let delete_plan_opts = PlanOptions {
            delete: true,
            max_delete: cfg.max_delete,
            checksum_mode: cfg.require_content_match(),
            force_type_replace: cfg.force_type_replace,
            scan_started_unix_ns: ctx.scan_started_ns,
            src_observation_complete: report.src_observation_complete,
            dst_observation_complete: report.dst_observation_complete,
        };
        let mut plan = DeletePlan::new(cfg);
        for (_, dst_entry) in dst_map {
            let conflicted = conflict_paths.contains(&dst_entry.nfc_path);
            plan.plan(cfg, dst_entry, conflicted, &delete_plan_opts, &mut keep)
                .await?;
        }
        self.execute_delete_plan(ctx, plan, &mut keep, observed_dst_files, bwlimit, report)
            .await
    }

    /// Move the buffered deferred (non-ASCII / NFD) source entries into `index`. On an
    /// index failure the remaining deferred entries are dropped and the source observation
    /// is marked incomplete so Phase 3 deletes cannot run.
    async fn flush_deferred_to_index(
        &self,
        index: &Arc<dyn SyncDiffIndex>,
        src: &mut SrcListing,
        ctx: &RunCtx<'_>,
        report: &mut RunReport,
    ) {
        let entries = std::mem::take(&mut src.deferred);
        if entries.is_empty() || !src.deferred_ok {
            return;
        }
        if let Err(e) = index.insert_src_batch(entries).await {
            src.deferred_ok = false;
            src.ok = false;
            let info = TransferErrorInfo::from_error_with_message(
                None,
                &e,
                format!("sync index insert failed: {e}"),
            );
            self.report_error(ctx.emitter, report, info);
        }
    }

    /// Take one source listing item: an entry ready for dispatch, a deferred non-ASCII /
    /// NFD entry, or a listing error (the source is then not fully observed).
    fn ingest_pipelined_src_item(
        &self,
        item: Result<Entry>,
        ctx: &RunCtx<'_>,
        src: &mut SrcListing,
        report: &mut RunReport,
    ) {
        match item {
            Ok(entry) => {
                let Some(entry) = relative_to_prefix(entry, &ctx.cfg.src_prefix) else {
                    return;
                };
                // Path rules only: entry-attribute rules apply after pairing, in
                // `dispatch_pipelined_batch`, so a filtered source still shields its
                // destination counterpart.
                if !ctx.cfg.filter.matches_entry_path(&entry) {
                    return;
                }
                if !entry.nfc_path.as_str().is_ascii() || entry.has_distinct_raw_path() {
                    src.deferred.push(entry);
                } else {
                    src.batch.push(entry);
                }
            }
            Err(e) => {
                src.ok = false;
                if src.err_count < MAX_REPORT_ERRORS {
                    src.err_count += 1;
                    let info = TransferErrorInfo::from_error_with_message(
                        None,
                        &e,
                        format!("observe `{}` error: {e}", self.src.name()),
                    );
                    self.report_error(ctx.emitter, report, info);
                }
            }
        }
    }

    /// Pair a batch of source entries with the destination snapshot, admit them
    /// ([`safety::admit_source_entry`]) and hand them to the pass. A source entry at a
    /// conflicted path stays unpaired, so its destination entry is kept by the delete plan.
    async fn dispatch_pipelined_batch(
        &self,
        batch: &mut Vec<Entry>,
        ctx: &RunCtx<'_>,
        pass: &mut SourcePass<'_>,
        state: &mut PipelineState<'_>,
        job: &mut JobRecord,
        report: &mut RunReport,
    ) -> Result<()> {
        let mut items = Vec::with_capacity(batch.len());
        for src_entry in batch.drain(..) {
            if state.conflict_paths.contains(&src_entry.nfc_path) {
                continue;
            }
            let dst_opt = state.dst_map.remove(&src_entry.nfc_path);
            if !safety::admit_source_entry(
                &ctx.cfg.filter,
                &src_entry,
                dst_opt.as_ref(),
                ctx.scan_started_ns,
                &mut state.keep,
            ) {
                continue;
            }
            items.push(SourceItem::new(src_entry, dst_opt));
        }
        pass.dispatch(items, &mut state.keep, job, report).await
    }
}
