//! Phases 1 and 2 over the run's index: both sides are listed completely, then compared.

use super::*;

pub(super) const OBSERVE_BATCH_SIZE: usize = 2000;

/// Listed-path hashes the indexed path keeps for baseline retirement (128 MiB). Past it,
/// nothing is retired in that run.
pub(super) const MAX_LISTED_TRACKED: usize = 16 * 1024 * 1024;

pub(super) fn path_hash(path: &RelPath) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    path.as_str().hash(&mut h);
    h.finish()
}

/// Hashes of every non-directory path either listing reported (filtered or not), so the
/// indexed path can retire baseline rows of files gone from both sides (8 bytes per listed
/// path). A hash collision only keeps a stale row one more run.
#[derive(Default)]
pub(super) struct ListedPaths {
    pub(super) hashes: Vec<u64>,
    pub(super) overflowed: bool,
}

impl ListedPaths {
    pub(super) fn note(&mut self, path: &RelPath) {
        if self.overflowed {
            return;
        }
        if self.hashes.len() >= MAX_LISTED_TRACKED {
            self.hashes = Vec::new();
            self.overflowed = true;
            return;
        }
        self.hashes.push(path_hash(path));
    }

    pub(super) fn merge(mut a: Self, b: Self) -> Self {
        if a.overflowed || b.overflowed {
            return Self {
                hashes: Vec::new(),
                overflowed: true,
            };
        }
        a.hashes.extend(b.hashes);
        a.hashes.sort_unstable();
        a.hashes.dedup();
        a
    }

    /// After an overflow every path counts as listed.
    pub(super) fn contains(&self, path: &RelPath) -> bool {
        self.overflowed || self.hashes.binary_search(&path_hash(path)).is_ok()
    }
}

/// What Phase 1 learned about one side (indexed path).
#[derive(Default)]
pub(super) struct SideObservation {
    pub(super) complete: bool,
    /// The listing reported that the side's root does not exist.
    pub(super) root_missing: bool,
    /// Files passing the whole filter (name and attribute rules).
    pub(super) files: u64,
    pub(super) errors: Vec<TransferErrorInfo>,
    /// Items that exist but could not be listed ([`Error::for_item`]).
    pub(super) unlisted: Vec<RelPath>,
    /// Ancestors of entries excluded by name rules.
    pub(super) protected: ProtectedDirs,
    pub(super) listed: ListedPaths,
}

impl BisyncEngine {
    /// Phases 1 and 2 over any listings: list both sides completely into `index`, then
    /// plan and execute the index page by page. Returns whether Phase 3 may delete:
    /// nothing failed. A run cancelled while listing returns with `report.cancelled` set.
    pub(super) async fn reconcile_indexed(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: &mut RunState<'_>,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> Result<bool> {
        let cfg = ctx.cfg;
        // Phase 1: Concurrently observe both sides into adaptive hybrid SyncDiffIndex.
        self.set_phase(ctx.emitter, TransferPhase::Observing);
        let (obs_a, obs_b) = tokio::join!(
            self.observe(ctx, Side::A, index),
            self.observe(ctx, Side::B, index),
        );
        for info in obs_a.errors.iter().chain(obs_b.errors.iter()) {
            if let Some(p) = &self.progress {
                p.inc_errors();
            }
            ctx.emitter.emit_error(info.clone());
        }

        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
            return Ok(false);
        }

        // Unknown is not absent: a side that was not listed completely (a failed or
        // partial listing, a root that does not exist) aborts the run before Phase 2,
        // so nothing is copied, resolved, created or recorded on its account.
        for (obs, side) in [(&obs_a, Side::A), (&obs_b, Side::B)] {
            if !obs.complete {
                let err = incomplete_side_error(
                    side.label(),
                    ctx.spec(side),
                    obs.root_missing,
                    obs.errors.first(),
                    true,
                );
                return Err(self.fail_job(run.job, cfg.dry_run, err).await);
            }
        }
        run.a.protected = obs_a.protected;
        run.b.protected = obs_b.protected;
        // An item one side could not list is left alone on both sides. Its error keeps
        // every delete of this run off.
        for info in obs_a.errors.into_iter().chain(obs_b.errors) {
            run.report.push_error(info);
        }
        for path in obs_a.unlisted.iter().chain(&obs_b.unlisted) {
            let held = run.a.protected.hold_unlisted(path) && run.b.protected.hold_unlisted(path);
            if !held {
                let err = Error::state_store("too many items could not be listed");
                return Err(self.fail_job(run.job, cfg.dry_run, err).await);
            }
        }
        // Files an abandoned merge created do not count, or they would dilute the
        // empty-side and `--max-delete-percent` guards.
        run.a.observed_files = obs_a.files.saturating_sub(run.a.created_files);
        run.b.observed_files = obs_b.files.saturating_sub(run.b.created_files);
        run.report.a_observation_complete = true;
        run.report.b_observation_complete = true;
        run.listed_paths = Some(ListedPaths::merge(obs_a.listed, obs_b.listed));

        let (obs_a, obs_b) = (run.a.observed_files, run.b.observed_files);
        if let Err(e) = pair.check_empty_side(cfg, obs_a, obs_b) {
            return Err(self.fail_job(run.job, cfg.dry_run, e).await);
        }

        let blocked_paths = self.report_index_conflicts(ctx, run, index).await?;

        // Persist the pair state right after Phase 1 observation (before Phase 2
        // transfers start) so an interrupted first run never leaves the empty-side
        // guard unarmed on the next run, and an interrupted resync is redone.
        if !cfg.dry_run && pair.resync && (obs_a > 0 || obs_b > 0) {
            self.journal
                .upsert_bisync_state(&pair.interim_state(obs_a, obs_b, self.clock.now_unix_secs()))
                .await?;
        }

        self.reconcile_index_pages(ctx, run, index, &blocked_paths)
            .await?;
        Ok(!run.report.has_errors())
    }

    /// Finish the index and report the collisions it found (duplicate, NFC or case
    /// twins). Their paths are blocked: held on both sides, never planned.
    pub(super) async fn report_index_conflicts(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> Result<HashSet<RelPath>> {
        let both_case_sensitive = ctx.a_caps.case_sensitive && ctx.b_caps.case_sensitive;
        let index_conflicts = index
            .finalize_and_detect_conflicts(both_case_sensitive)
            .await?;
        let blocked_paths: HashSet<RelPath> =
            index_conflicts.iter().map(|c| c.nfc_path.clone()).collect();
        for c in index_conflicts {
            ctx.emitter.emit_conflict(c.clone());
            run.report.push_conflict(c);
        }
        Ok(blocked_paths)
    }

    /// Phase 2 (indexed): Stream Pass A (every A entry with its B peer) and Pass B
    /// (entries on B only) in bounded 512-row chunks (O(chunk) RAM!). A blocked path, or
    /// one whose entry fails an attribute rule on either side, is held, not planned.
    pub(super) async fn reconcile_index_pages(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        index: &Arc<dyn SyncDiffIndex>,
        blocked_paths: &HashSet<RelPath>,
    ) -> Result<()> {
        let mut chunk_pairs: Vec<(Option<Entry>, Option<Entry>)> =
            Vec::with_capacity(DIFF_PAGE_SIZE);
        for dst_only_pass in [false, true] {
            let mut after = 0i64;
            loop {
                if self.cancel.is_cancelled() {
                    run.report.cancelled = true;
                }
                if run.report.cancelled {
                    break;
                }
                let page = if dst_only_pass {
                    index.next_dst_only_page(after, DIFF_PAGE_SIZE).await?
                } else {
                    index.next_src_page(after, DIFF_PAGE_SIZE).await?
                };
                if page.is_empty() {
                    break;
                }
                chunk_pairs.clear();
                for row in page {
                    after = row.row_id;
                    let (a, b) = if dst_only_pass {
                        (None, row.dst)
                    } else {
                        match row.src {
                            Some(a) => (Some(a), row.dst),
                            None => continue,
                        }
                    };
                    let Some(path) = a.as_ref().or(b.as_ref()).map(|e| e.nfc_path.clone()) else {
                        continue;
                    };
                    if blocked_paths.contains(&path)
                        || run.a.protected.is_unlisted(&path)
                        || !attributes_admit(
                            &ctx.cfg.filter,
                            a.as_ref(),
                            b.as_ref(),
                            ctx.scan_started_ns,
                        )
                    {
                        run.hold(&path);
                        continue;
                    }
                    chunk_pairs.push((a, b));
                }
                if !chunk_pairs.is_empty() || !run.held.is_empty() {
                    self.process_bisync_chunk(ctx, run, &mut chunk_pairs)
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// Phase 1 (indexed path): list one side completely into `index`.
    ///
    /// Entries excluded by name rules are dropped (they are out of scope on both sides
    /// alike). Entries that fail an attribute rule are still indexed, so their path is known
    /// to exist on this side and is held in Phase 2 instead of looking absent. Every listed
    /// path is recorded in [`SideObservation::listed`] for baseline retirement.
    pub(super) async fn observe(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> SideObservation {
        let backend = self.backend(side);
        let prefix = ctx.prefix(side);
        let filter = &ctx.cfg.filter;
        let mut obs = SideObservation {
            complete: true,
            ..Default::default()
        };
        let list_opts = crate::backend::ListOptions::recursive()
            .with_prefer_full_sync(true)
            .with_filter_pruning(filter, prefix);
        let stream_res = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                obs.complete = false;
                return obs;
            }
            res = backend.list_with_options(prefix, &list_opts) => res,
        };
        let mut stream = match stream_res {
            Ok(s) => s,
            Err(e) => {
                obs.complete = false;
                // C1: listing a root that does not exist fails with `NotFound`.
                obs.root_missing = e.kind == ErrorKind::NotFound;
                obs.errors.push(TransferErrorInfo::from_error_with_message(
                    None,
                    &e,
                    format!("bisync list `{}` failed: {e}", backend.name()),
                ));
                return obs;
            }
        };
        let mut listed_any = false;
        let mut batch = Vec::with_capacity(OBSERVE_BATCH_SIZE);
        let cancelled = self.cancel.cancelled();
        tokio::pin!(cancelled);
        loop {
            let item = tokio::select! {
                biased;
                () = &mut cancelled => {
                    obs.complete = false;
                    break;
                }
                next = stream.next() => match next {
                    Some(item) => item,
                    None => break,
                },
            };
            match item {
                Ok(mut entry) => {
                    listed_any = true;
                    if !prefix.is_root() {
                        let old_raw = entry.raw_path.take();
                        if let Some(rel) = entry.nfc_path.strip_prefix(prefix) {
                            entry.nfc_path = rel;
                        } else {
                            continue;
                        }
                        if let Some(raw_full) = old_raw
                            && let Some(raw_rel) = strip_raw_prefix(&raw_full, prefix.as_str())
                        {
                            entry.set_raw_path(&raw_rel);
                        }
                    }
                    if entry.nfc_path.is_root() {
                        continue;
                    }
                    // A file row at a path that is now a directory wherever it exists is
                    // stale, so only non-directories keep a row.
                    if entry.kind != EntryKind::Directory {
                        obs.listed.note(&entry.nfc_path);
                    }
                    if !filter.matches_entry_path(&entry) {
                        obs.protected.protect_ancestors(&entry.nfc_path);
                        continue;
                    }
                    if entry.kind == EntryKind::File
                        && filter.matches_entry_attributes(&entry, ctx.scan_started_ns)
                    {
                        obs.files += 1;
                    }
                    batch.push(entry);
                    if batch.len() >= OBSERVE_BATCH_SIZE {
                        let chunk =
                            std::mem::replace(&mut batch, Vec::with_capacity(OBSERVE_BATCH_SIZE));
                        let res = match side {
                            Side::A => index.insert_src_batch(chunk).await,
                            Side::B => index.insert_dst_batch(chunk).await,
                        };
                        if let Err(e) = res {
                            obs.errors.push(TransferErrorInfo::from_error_with_message(
                                None,
                                &e,
                                format!("bisync index insert failed: {e}"),
                            ));
                            obs.complete = false;
                            break;
                        }
                    }
                }
                Err(e) => {
                    if obs.complete && !listed_any && e.kind == ErrorKind::NotFound {
                        obs.root_missing = true;
                    }
                    let info = match item_listing_error(backend.name(), prefix, filter, &e) {
                        ListingError::Excluded(path) => {
                            obs.protected.protect_ancestors(&path);
                            continue;
                        }
                        ListingError::Item(path, info) => {
                            listed_any = true;
                            obs.listed.note(&path);
                            obs.unlisted.push(path);
                            info
                        }
                        ListingError::Listing(info) => {
                            obs.complete = false;
                            info
                        }
                    };
                    if obs.errors.len() < MAX_REPORT_ERRORS {
                        obs.errors.push(info);
                    }
                }
            }
        }
        if !batch.is_empty() {
            let res = match side {
                Side::A => index.insert_src_batch(batch).await,
                Side::B => index.insert_dst_batch(batch).await,
            };
            if let Err(e) = res {
                obs.errors.push(TransferErrorInfo::from_error_with_message(
                    None,
                    &e,
                    format!("bisync index flush failed: {e}"),
                ));
                obs.complete = false;
            }
        }
        obs
    }
}
