//! Phases 1 and 2 over one streaming merge of two ordered listings.

use super::*;

/// A path ordered like the streaming merge ([`cmp_slash_key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SlashKey(RelPath);

impl Ord for SlashKey {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_slash_key(self.0.as_str(), other.0.as_str())
    }
}

impl PartialOrd for SlashKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Walks the pair's `sync_baseline` rows alongside the streaming merge, in the merge's own
/// order ([`cmp_slash_key`]), and collects every row whose path neither listing reported
/// into a bounded [`DeleteSpillLog`]. Nothing is deleted here: the log is committed in
/// Phase 3 of a clean run only.
///
/// Rows are paged in `nfc_path` byte order, which differs from merge order when one name
/// extends another with a byte below `/` (`.env` / `.env.local`, `README` / `README.md`).
/// Before deciding at merge key `k`, rows are loaded until the last loaded key is at least
/// `k/` in byte order: every row not yet loaded then sorts after `k` in merge order. Rows
/// are kept in merge order, so memory stays at about one page plus the few loaded rows that
/// are prefixes of the current key.
pub(super) struct BaselineRetireCursor<'a> {
    pub(super) journal: &'a Arc<dyn JournalStore>,
    pub(super) pair_key: &'a str,
    pub(super) filter: &'a FilterSet,
    pub(super) enabled: bool,
    pub(super) rows: BTreeSet<SlashKey>,
    pub(super) last_loaded: Option<String>,
    pub(super) eof: bool,
    pub(super) last_visited: Option<RelPath>,
}

impl<'a> BaselineRetireCursor<'a> {
    pub(super) fn new(
        journal: &'a Arc<dyn JournalStore>,
        pair_key: &'a str,
        filter: &'a FilterSet,
        enabled: bool,
    ) -> Self {
        Self {
            journal,
            pair_key,
            filter,
            enabled,
            rows: BTreeSet::new(),
            last_loaded: None,
            eof: !enabled,
            last_visited: None,
        }
    }

    pub(super) async fn load_page(&mut self) -> Result<()> {
        let page = self
            .journal
            .next_baseline_page(self.pair_key, self.last_loaded.as_deref(), DIFF_PAGE_SIZE)
            .await?;
        match page.last() {
            Some(last) => self.last_loaded = Some(last.nfc_path.as_str().to_string()),
            None => self.eof = true,
        }
        for row in page {
            if row.kind == EntryKind::File {
                self.rows.insert(SlashKey(row.nfc_path));
            }
        }
        Ok(())
    }

    /// Queue `path`'s row for retirement, unless the path is outside the filter's name
    /// scope (an excluded or pruned path is not this run's to judge).
    pub(super) async fn retire(&self, path: RelPath, log: &mut DeleteSpillLog) -> Result<()> {
        if !in_name_scope(self.filter, &path) {
            return Ok(());
        }
        log.push_async(DeleteTarget {
            backend_path: BackendPath::from_rel(path.clone()),
            nfc_path: path,
            kind: EntryKind::File,
            expected_version: None,
        })
        .await
    }

    /// The merge reached `path` (on either side, filtered or not): every row before it is
    /// stale. The row at it is kept when `keeps_row` (something other than a directory is
    /// there, or the path is held); a file row at a path that is now a directory wherever
    /// it exists is stale too. A path behind the merge front (an out-of-order item) goes to
    /// `keep` instead.
    pub(super) async fn visit(
        &mut self,
        path: &RelPath,
        keeps_row: bool,
        log: &mut DeleteSpillLog,
        keep: &mut KeepRows,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if let Some(last) = &self.last_visited {
            match cmp_slash_key(path.as_str(), last.as_str()) {
                Ordering::Less => {
                    keep.insert(path);
                    return Ok(());
                }
                Ordering::Equal => return Ok(()),
                Ordering::Greater => {}
            }
        }
        let bound = format!("{}/", path.as_str());
        while !self.eof
            && self
                .last_loaded
                .as_deref()
                .is_none_or(|last| last < bound.as_str())
        {
            self.load_page().await?;
        }
        while let Some(front) = self.rows.first() {
            match cmp_slash_key(front.0.as_str(), path.as_str()) {
                Ordering::Less => {
                    if let Some(stale) = self.rows.pop_first() {
                        self.retire(stale.0, log).await?;
                    }
                }
                Ordering::Equal => {
                    if let Some(row) = self.rows.pop_first()
                        && !keeps_row
                    {
                        self.retire(row.0, log).await?;
                    }
                    break;
                }
                Ordering::Greater => break,
            }
        }
        self.last_visited = Some(path.clone());
        Ok(())
    }

    /// The merge ended (both listings complete): every row not visited is stale.
    pub(super) async fn finish(&mut self, log: &mut DeleteSpillLog) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        loop {
            while let Some(stale) = self.rows.pop_first() {
                self.retire(stale.0, log).await?;
            }
            if self.eof {
                return Ok(());
            }
            self.load_page().await?;
        }
    }
}

/// How a streaming merge ended ([`BisyncEngine::reconcile_streaming`]).
pub(super) enum MergeEnd {
    /// Phases 1 and 2 are over.
    Reconciled { allow_deletes: bool },
    /// Too many names sort differently in the two stores to pair them in memory. Copies may
    /// have been made; no delete was.
    NeedsIndex,
}

/// Phase 1 of a streaming run: the merge of both ordered listings.
pub(super) struct StreamingMerge<'a> {
    pub(super) diff: StreamingMergeDiffSource,
    /// Collects the baseline rows neither listing reports into
    /// [`RunState::deferred_retires`].
    pub(super) retire_cursor: BaselineRetireCursor<'a>,
    /// Both listings ended.
    pub(super) hit_eof: bool,
}

impl StreamingMerge<'_> {
    /// Fill `chunk_pairs` with up to [`DIFF_PAGE_SIZE`] pairs to plan, holding or skipping
    /// the other items, until the merge ends or the run is cancelled.
    pub(super) async fn fill_chunk(
        &mut self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        cancel: &CancelFlag,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<()> {
        while chunk_pairs.len() < DIFF_PAGE_SIZE {
            if cancel.is_cancelled() {
                run.report.cancelled = true;
                break;
            }
            let Some(item) = self.diff.next_item().await else {
                self.hit_eof = true;
                break;
            };
            self.admit(ctx, run, item, chunk_pairs).await?;
        }
        Ok(())
    }

    /// Route one merged item: out of the filter's name scope, held, or planned.
    pub(super) async fn admit(
        &mut self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        item: DiffItem,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<()> {
        let filter = &ctx.cfg.filter;
        let now_ns = ctx.scan_started_ns;
        if self.diff.last_item_was_late()
            && !matches!(item, DiffItem::SrcOnly(_) | DiffItem::DstOnly(_))
            && let Some(path) = item.path()
        {
            // One side's entry may already be planned for deletion.
            run.a.protected.keep_entry(path);
            run.b.protected.keep_entry(path);
        }
        match item {
            DiffItem::Conflict(c) => {
                // Reported out of merge order; its entries (if any) follow as `Blocked`.
                run.keep_rows.insert(&c.nfc_path);
                run.hold(&c.nfc_path);
                ctx.emitter.emit_conflict(c.clone());
                run.report.push_conflict(c);
            }
            DiffItem::Blocked { src, dst } => {
                let Some(path) = src.as_ref().or(dst.as_ref()).map(|e| e.nfc_path.clone()) else {
                    return Ok(());
                };
                self.visit(run, &path, true).await?;
                if let Some(a) = &src {
                    run.a.count_observed(a, filter, now_ns);
                }
                if let Some(b) = &dst {
                    run.b.count_observed(b, filter, now_ns);
                }
                run.hold(&path);
            }
            DiffItem::SrcOnly(a) => {
                self.admit_one_sided(ctx, run, Side::A, a, chunk_pairs)
                    .await?
            }
            DiffItem::DstOnly(b) => {
                self.admit_one_sided(ctx, run, Side::B, b, chunk_pairs)
                    .await?
            }
            DiffItem::Both { src: a, dst: b } => {
                self.visit(
                    run,
                    &a.nfc_path,
                    a.kind != EntryKind::Directory || b.kind != EntryKind::Directory,
                )
                .await?;
                let a_in = filter.matches_entry_path(&a);
                let b_in = filter.matches_entry_path(&b);
                if !a_in && !b_in {
                    run.a.protected.protect_ancestors(&a.nfc_path);
                    run.b.protected.protect_ancestors(&b.nfc_path);
                    return Ok(());
                }
                if a_in {
                    run.a.count_observed(&a, filter, now_ns);
                }
                if b_in {
                    run.b.count_observed(&b, filter, now_ns);
                }
                if a_in && b_in && attributes_admit(filter, Some(&a), Some(&b), now_ns) {
                    chunk_pairs.push((Some(a), Some(b)));
                } else {
                    // A name or attribute rule matched one side only (e.g. a fresh edit
                    // under `--min-age`): leave both sides and the baseline alone rather
                    // than overwrite or delete either.
                    run.hold(&a.nfc_path);
                }
            }
        }
        Ok(())
    }

    /// An entry listed on `side` only.
    pub(super) async fn admit_one_sided(
        &mut self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        side: Side,
        e: Entry,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<()> {
        let filter = &ctx.cfg.filter;
        self.visit(run, &e.nfc_path, e.kind != EntryKind::Directory)
            .await?;
        if !filter.matches_entry_path(&e) {
            run.side_mut(side).protected.protect_ancestors(&e.nfc_path);
            return Ok(());
        }
        run.side_mut(side)
            .count_observed(&e, filter, ctx.scan_started_ns);
        if attributes_admit(filter, Some(&e), None, ctx.scan_started_ns) {
            chunk_pairs.push(match side {
                Side::A => (Some(e), None),
                Side::B => (None, Some(e)),
            });
        } else {
            run.hold(&e.nfc_path);
        }
        Ok(())
    }

    pub(super) async fn visit(
        &mut self,
        run: &mut RunState<'_>,
        path: &RelPath,
        keeps_row: bool,
    ) -> Result<()> {
        self.retire_cursor
            .visit(
                path,
                keeps_row,
                &mut run.deferred_retires,
                &mut run.keep_rows,
            )
            .await
    }
}

impl BisyncEngine {
    /// Phases 1 and 2 over ordered listings (S3/GCS/Azure): one zero-disk streaming merge
    /// of both listings, planned and executed chunk by chunk as it goes. Phase 3 may delete
    /// if the merge reached its end with both listings complete and nothing failed.
    pub(super) async fn reconcile_streaming(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: &mut RunState<'_>,
    ) -> Result<MergeEnd> {
        let cfg = ctx.cfg;
        self.set_phase(ctx.emitter, TransferPhase::Observing);
        let mut merge = self.start_streaming_merge(ctx).await?;

        // No chunk is executed before the empty-side guard is cleared (see
        // `clear_streaming_empty_side_guard`).
        let mut guard_cleared = !pair.needs_empty_side_guard(cfg);
        let mut early_state_persisted = false;
        let mut mutated = false;
        let mut chunk_pairs: Vec<(Option<Entry>, Option<Entry>)> =
            Vec::with_capacity(DIFF_PAGE_SIZE);
        loop {
            if self.cancel.is_cancelled() {
                run.report.cancelled = true;
                break;
            }
            chunk_pairs.clear();
            merge
                .fill_chunk(ctx, run, &self.cancel, &mut chunk_pairs)
                .await?;
            if run.report.cancelled {
                break;
            }

            // Unknown is not absent: once a side's listing failed, every item yielded
            // since may stand for a path that side simply did not report.
            if !merge.diff.src_complete() || !merge.diff.dst_complete() {
                let err = self.incomplete_stream_error(ctx, &mut merge.diff, !mutated);
                return Err(self.fail_job(run.job, cfg.dry_run, err).await);
            }
            if merge.diff.overflowed() {
                return Ok(MergeEnd::NeedsIndex);
            }

            let has_work = !chunk_pairs.is_empty() || !run.held.is_empty();
            if !guard_cleared && has_work {
                if !self
                    .clear_streaming_empty_side_guard(ctx, pair, run, merge.hit_eof, mutated)
                    .await?
                {
                    // Cancelled while probing a side.
                    break;
                }
                guard_cleared = true;
            }

            if guard_cleared && has_work {
                let (obs_a, obs_b) = (run.a.observed_files, run.b.observed_files);
                if !early_state_persisted && !cfg.dry_run && pair.resync && (obs_a > 0 || obs_b > 0)
                {
                    // Persisted before the first mutation, so an interrupted first run
                    // still arms the empty-side guard and is resynced, not trusted.
                    self.journal
                        .upsert_bisync_state(&pair.interim_state(
                            obs_a,
                            obs_b,
                            self.clock.now_unix_secs(),
                        ))
                        .await?;
                    early_state_persisted = true;
                }
                mutated = true;
                self.process_bisync_chunk(ctx, run, &mut chunk_pairs)
                    .await?;
            }
            if merge.hit_eof || run.report.cancelled {
                break;
            }
        }

        if let Some(p) = &self.progress {
            p.set_totals_discovered(true);
        }
        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        // Only a merge that reached its end with both listings complete observed
        // both sides (the loop aborts on an incomplete listing).
        let complete = merge.hit_eof && !run.report.cancelled;
        run.report.a_observation_complete = complete;
        run.report.b_observation_complete = complete;
        if complete {
            if let Err(e) = pair.check_empty_side(cfg, run.a.observed_files, run.b.observed_files) {
                return Err(self.fail_job(run.job, cfg.dry_run, e).await);
            }
            if !run.report.has_errors() {
                merge
                    .retire_cursor
                    .finish(&mut run.deferred_retires)
                    .await?;
            }
        }
        Ok(MergeEnd::Reconciled {
            allow_deletes: complete && !run.report.has_errors(),
        })
    }

    /// Start the merge of both listings, pruned by the filter's name rules.
    pub(super) async fn start_streaming_merge<'s>(
        &'s self,
        ctx: &RunCtx<'s>,
    ) -> Result<StreamingMerge<'s>> {
        let cfg = ctx.cfg;
        let dir_pruner = ListOptions::recursive()
            .with_filter_pruning(&cfg.filter, &RelPath::root())
            .dir_pruner()
            .cloned();
        // Never plan an entry at a path a same-side collision was reported for: the
        // colliding side yields nothing there, so its peer would look one-sided.
        let diff = StreamingMergeDiffSource::start(
            self.side_a.clone(),
            cfg.a_prefix.clone(),
            self.side_b.clone(),
            cfg.b_prefix.clone(),
            None,
            dir_pruner.clone(),
            dir_pruner,
            self.cancel.clone(),
        )
        .await?
        .with_conflict_blocking()
        .with_stop_on_overflow();
        if let Some(p) = &self.progress {
            p.set_totals_discovered(diff.totals_known_immediately());
        }
        Ok(StreamingMerge {
            diff,
            // Stale baseline rows (paths neither listing reports) are collected into
            // `deferred_retires` and deleted in Phase 3 of a clean run only.
            retire_cursor: BaselineRetireCursor::new(
                &self.journal,
                ctx.pair_key,
                &cfg.filter,
                !cfg.dry_run,
            ),
            hit_eof: false,
        })
    }

    /// Pre-mutation empty-side disaster guard of a streaming run (O(1) RAM). Do NOT
    /// execute any Phase 2 mutations (`process_bisync_chunk`) until either:
    /// - Both sides are proven to contain >= 1 post-filter `File`, OR
    /// - EOF/probe proves BOTH sides have 0 matching files (0 & 0 is allowed).
    ///
    /// If one side has 0 matching files and the other has >= 1 (even when filters
    /// exclude Page 1 files or Page 1 had >1,000 empty directory markers), abort cleanly
    /// with zero mutations! Returns `false` when the run was cancelled during a probe.
    pub(super) async fn clear_streaming_empty_side_guard(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: &mut RunState<'_>,
        hit_eof: bool,
        mutated: bool,
    ) -> Result<bool> {
        let cfg = ctx.cfg;
        let (obs_a, obs_b) = (run.a.observed_files, run.b.observed_files);
        if obs_a > 0 && obs_b > 0 {
            return Ok(true);
        }
        let (files_a, files_b) = if hit_eof {
            (obs_a, obs_b)
        } else {
            // First chunk filled while at least one side has not yet yielded a matching
            // file (e.g. wiped side or >1,000 leading empty dir markers). Probe ONLY the
            // zero-file side(s) in O(1) RAM, short-circuiting on the first matching file
            // before executing any mutation!
            let mut found = [obs_a > 0, obs_b > 0];
            for (i, side) in [Side::A, Side::B].into_iter().enumerate() {
                if found[i] {
                    continue;
                }
                match backend_has_any_matching_file(
                    self.backend(side),
                    ctx.prefix(side),
                    &cfg.filter,
                    ctx.scan_started_ns,
                    &self.cancel,
                )
                .await
                {
                    Ok(has) => found[i] = has,
                    Err(e) if e.is_cancelled() || self.cancel.is_cancelled() => {
                        run.report.cancelled = true;
                        return Ok(false);
                    }
                    Err(e) => {
                        let info = TransferErrorInfo::from_error(None, &e);
                        ctx.emitter.emit_error(info.clone());
                        let err = incomplete_side_error(
                            side.label(),
                            ctx.spec(side),
                            e.kind == ErrorKind::NotFound,
                            Some(&info),
                            !mutated,
                        );
                        return Err(self.fail_job(run.job, cfg.dry_run, err).await);
                    }
                }
            }
            (u64::from(found[0]), u64::from(found[1]))
        };
        if let Err(e) = pair.check_empty_side(cfg, files_a, files_b) {
            return Err(self.fail_job(run.job, cfg.dry_run, e).await);
        }
        Ok(true)
    }

    /// The error for a streaming run whose listing turned out incomplete; the listing
    /// errors are reported as events.
    pub(super) fn incomplete_stream_error(
        &self,
        ctx: &RunCtx<'_>,
        diff: &mut StreamingMergeDiffSource,
        nothing_changed: bool,
    ) -> Error {
        let (a_errors, b_errors) = diff.drain_errors_by_side();
        for info in a_errors.iter().chain(b_errors.iter()) {
            if let Some(p) = &self.progress {
                p.inc_errors();
            }
            ctx.emitter.emit_error(info.clone());
        }
        if !diff.src_complete() {
            incomplete_side_error(
                "A",
                &ctx.cfg.a_spec,
                diff.src_root_missing(),
                a_errors.first(),
                nothing_changed,
            )
        } else {
            incomplete_side_error(
                "B",
                &ctx.cfg.b_spec,
                diff.dst_root_missing(),
                b_errors.first(),
                nothing_changed,
            )
        }
    }
}

/// O(1)-memory short-circuiting probe checking whether `backend` under `prefix` contains
/// at least one `EntryKind::File` matching `filter`. Returns `Ok(true)` as soon as the
/// first matching file is observed, `Ok(false)` only after a clean EOF, and the listing
/// error (or a cancellation error) otherwise, so a failed probe never reads as "empty".
pub(super) async fn backend_has_any_matching_file(
    backend: &Arc<dyn StorageBackend>,
    prefix: &RelPath,
    filter: &FilterSet,
    now_ns: i64,
    cancel: &CancelFlag,
) -> Result<bool> {
    let cancelled_err = || Error::cancelled("bisync empty-side probe cancelled");
    if cancel.is_cancelled() {
        return Err(cancelled_err());
    }
    // Short-circuit 1-file probe: do NOT force a cold full-tree bootstrap (`prefer_full_sync = false`).
    let opts = ListOptions::recursive().with_filter_pruning(filter, prefix);
    let mut stream = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(cancelled_err()),
        res = backend.list_with_options(prefix, &opts) => res?,
    };
    let cancelled = cancel.cancelled();
    tokio::pin!(cancelled);
    loop {
        let item = tokio::select! {
            biased;
            () = &mut cancelled => return Err(cancelled_err()),
            next = stream.next() => next,
        };
        let Some(item) = item else {
            break;
        };
        let mut entry = item?;
        if !prefix.is_root() {
            let Some(stripped) = entry.nfc_path.strip_prefix(prefix) else {
                continue;
            };
            if stripped.is_root() {
                continue;
            }
            entry.nfc_path = stripped;
        }
        if entry.kind == EntryKind::File && filter.matches_entry(&entry, now_ns) {
            return Ok(true);
        }
    }
    Ok(false)
}
