//! What a run accumulates from its first listing until it ends.

use super::*;

/// Paths kept out of baseline retirement (conflicts, out-of-order items, conflict copies).
/// Past it, nothing is retired in that run.
pub(super) const MAX_KEEP_ROWS: usize = 1 << 20;

/// Baseline rows a clean run keeps although no listing reported their path at its merge
/// position: conflicted paths and items yielded out of merge order (late Unicode
/// contractions), and the keep-both conflict copies the run wrote itself.
#[derive(Default)]
pub(super) struct KeepRows {
    pub(super) paths: HashSet<RelPath>,
    pub(super) overflowed: bool,
}

impl KeepRows {
    pub(super) fn insert(&mut self, path: &RelPath) {
        if self.overflowed || self.paths.contains(path) {
            return;
        }
        if self.paths.len() >= MAX_KEEP_ROWS {
            self.paths = HashSet::new();
            self.overflowed = true;
            return;
        }
        self.paths.insert(path.clone());
    }

    /// After an overflow every row is kept.
    pub(super) fn contains(&self, path: &RelPath) -> bool {
        self.overflowed || self.paths.contains(path)
    }
}

/// Leftover journal operations of transfers between the two sides, by pair-relative path.
pub(super) type ActiveOps = HashMap<RelPath, Vec<OperationRecord>>;

/// What a run learns and plans for one side.
pub(super) struct SideState {
    pub(super) backend: Arc<dyn StorageBackend>,
    /// Files observed on the side that pass the whole filter (name and attribute rules).
    pub(super) observed_files: u64,
    /// Files this run created on the side.
    pub(super) created_files: u64,
    /// Planned file deletes on the side, for `--max-delete-percent`.
    pub(super) planned_file_deletes: u64,
    pub(super) deletes: SideDeleteLogs,
    /// Directories something survives under, which Phase 3 never deletes.
    pub(super) protected: ProtectedDirs,
}

impl SideState {
    pub(super) fn new(
        backend: Arc<dyn StorageBackend>,
        scratch_dir: Option<Arc<dyn crate::state::RunScratchDir>>,
    ) -> Self {
        Self {
            backend,
            observed_files: 0,
            created_files: 0,
            planned_file_deletes: 0,
            deletes: SideDeleteLogs::new(scratch_dir),
            protected: ProtectedDirs::default(),
        }
    }

    /// Count `e` if it is a file passing the whole filter (streaming path).
    pub(super) fn count_observed(&mut self, e: &Entry, filter: &FilterSet, now_ns: i64) {
        if e.kind == EntryKind::File && filter.matches_entry(e, now_ns) {
            self.observed_files += 1;
        }
    }
}

/// What a run accumulates from Phase 1 until it ends. Every collection here is bounded
/// (the delete logs spill to disk, the path sets give up past their caps), so neither side
/// is ever held in memory as a whole.
pub(super) struct RunState<'j> {
    pub(super) job: &'j mut JobRecord,
    pub(super) report: BisyncReport,
    pub(super) a: SideState,
    pub(super) b: SideState,
    /// Paths left alone this run (see [`RunState::hold`]) that the next chunk has not
    /// handled yet.
    pub(super) held: Vec<RelPath>,
    /// Deletes planned on both sides, for `--max-delete`.
    pub(super) planned_deletes: u64,
    pub(super) keep_rows: KeepRows,
    /// Indexed path: every listed path, for [`BisyncEngine::retire_unlisted_baselines`].
    pub(super) listed_paths: Option<ListedPaths>,
    /// Streaming path: baseline rows neither listing reported, retired in Phase 3 of a
    /// clean run only.
    pub(super) deferred_retires: DeleteSpillLog,
    pub(super) active_ops: ActiveOps,
    /// Pairs counted as converged whose baseline row this run wrote.
    pub(super) converged_rows: u64,
    /// Conflicts resolved by a delete that Phase 3 has yet to make.
    pub(super) resolved_by_delete: u64,
    /// Set by [`Self::restart`] to the time the run started, in seconds: a baseline row at
    /// least this new was written by the abandoned merge.
    pub(super) restarted_run_since: Option<i64>,
}

impl<'j> RunState<'j> {
    pub(super) fn new(
        job: &'j mut JobRecord,
        cfg: &BisyncConfig,
        implicit_resync: bool,
        active_ops: ActiveOps,
        (side_a, side_b): (Arc<dyn StorageBackend>, Arc<dyn StorageBackend>),
    ) -> Self {
        Self {
            job,
            report: BisyncReport {
                job_id: cfg.job_id.clone(),
                implicit_resync,
                ..Default::default()
            },
            a: SideState::new(side_a, cfg.scratch_dir.clone()),
            b: SideState::new(side_b, cfg.scratch_dir.clone()),
            held: Vec::new(),
            planned_deletes: 0,
            keep_rows: KeepRows::default(),
            listed_paths: None,
            deferred_retires: DeleteSpillLog::new(cfg.scratch_dir.clone()),
            active_ops,
            converged_rows: 0,
            resolved_by_delete: 0,
            restarted_run_since: None,
        }
    }

    /// Forget everything an abandoned merge observed and planned, and keep what it did: the
    /// copies and their counters, the files it created and its errors. The pair is then
    /// compared again from the start. A dry run did nothing, so nothing is kept.
    pub(super) fn restart(&mut self, cfg: &BisyncConfig, started_s: i64, active_ops: ActiveOps) {
        for side in [&mut self.a, &mut self.b] {
            let created_files = if cfg.dry_run { 0 } else { side.created_files };
            *side = SideState {
                created_files,
                ..SideState::new(side.backend.clone(), cfg.scratch_dir.clone())
            };
        }
        self.held.clear();
        self.planned_deletes = 0;
        self.keep_rows = KeepRows::default();
        self.deferred_retires = DeleteSpillLog::new(cfg.scratch_dir.clone());
        self.active_ops = active_ops;
        if cfg.dry_run {
            self.job.files_total = 0;
            self.job.bytes_total = 0;
            self.report = BisyncReport {
                job_id: std::mem::take(&mut self.report.job_id),
                implicit_resync: self.report.implicit_resync,
                ..Default::default()
            };
        } else {
            // Reported again by the second comparison.
            self.report.conflicts.clear();
            self.report.conflicts_truncated = 0;
            self.report.converged_skipped = self.converged_rows;
            self.report.conflicts_resolved -= std::mem::take(&mut self.resolved_by_delete);
            self.restarted_run_since = Some(started_s);
        }
    }

    pub(super) fn side_mut(&mut self, side: Side) -> &mut SideState {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }

    /// Hold `path` for this run: it is neither copied, overwritten nor deleted on either
    /// side, its directories survive on both sides, and under a resync its baseline row is
    /// dropped by the next chunk.
    pub(super) fn hold(&mut self, path: &RelPath) {
        self.a.protected.protect_ancestors(path);
        self.b.protected.protect_ancestors(path);
        self.held.push(path.clone());
    }

    /// Queue `e` for deletion on `side` in Phase 3. Past an explicit `--max-delete` only
    /// the count grows: the run trips the breaker before Phase 3 anyway.
    pub(super) async fn plan_delete(
        &mut self,
        side: Side,
        e: Entry,
        max_delete: Option<u64>,
    ) -> Result<()> {
        if self.side_mut(side).backend.entry_is_read_only(&e) {
            tracing::debug!(path = %e.nfc_path, "keeping an entry this backend cannot delete");
            self.side_mut(side).protected.protect_ancestors(&e.nfc_path);
            return Ok(());
        }
        self.planned_deletes += 1;
        let planned_deletes = self.planned_deletes;
        let side = self.side_mut(side);
        if e.kind != EntryKind::Directory {
            side.planned_file_deletes += 1;
        }
        if max_delete.is_none_or(|lim| planned_deletes <= lim) {
            side.deletes.push_entry(e).await?;
        }
        Ok(())
    }
}

/// The `--max-delete` circuit breaker (an explicit count, else a percentage of the files
/// observed), evaluated on the planned deletes. Returns why it trips.
pub(super) fn delete_limit_breach(cfg: &BisyncConfig, run: &RunState<'_>) -> Option<String> {
    let planned_deletes = run.planned_deletes;
    let (observed_a_files, observed_b_files) = (run.a.observed_files, run.b.observed_files);
    let (planned_file_deletes_a, planned_file_deletes_b) =
        (run.a.planned_file_deletes, run.b.planned_file_deletes);
    if let Some(lim) = cfg.max_delete {
        (planned_deletes > lim).then(|| {
            format!(
                "bisync delete circuit breaker tripped: {planned_deletes} deletions exceed --max-delete={lim}"
            )
        })
    } else if let Some(pct) = cfg.max_delete_percent
        && !(cfg.force_empty_side && (observed_a_files == 0 || observed_b_files == 0))
    {
        let limit_for = |obs: u64| ((obs as f64) * pct / 100.0).floor() as u64;
        let total_file_deletes = planned_file_deletes_a.saturating_add(planned_file_deletes_b);
        let total_obs = observed_a_files.max(observed_b_files);
        if observed_a_files > 0 && planned_file_deletes_a > limit_for(observed_a_files) {
            let lim = limit_for(observed_a_files);
            Some(format!(
                "bisync delete circuit breaker tripped: planned {planned_file_deletes_a} file deletions on side A exceeds --max-delete={pct}% ({lim} of {observed_a_files} observed files)"
            ))
        } else if observed_b_files > 0 && planned_file_deletes_b > limit_for(observed_b_files) {
            let lim = limit_for(observed_b_files);
            Some(format!(
                "bisync delete circuit breaker tripped: planned {planned_file_deletes_b} file deletions on side B exceeds --max-delete={pct}% ({lim} of {observed_b_files} observed files)"
            ))
        } else if total_obs > 0 && total_file_deletes > limit_for(total_obs) {
            let lim = limit_for(total_obs);
            Some(format!(
                "bisync delete circuit breaker tripped: planned {total_file_deletes} file deletions exceeds --max-delete={pct}% ({lim} of {total_obs} observed files)"
            ))
        } else {
            None
        }
    } else {
        None
    }
}
