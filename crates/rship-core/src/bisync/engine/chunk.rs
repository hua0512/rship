//! Plan one bounded chunk of pairs against its baseline rows and execute it.

use super::*;

/// A planned action and the pair it was planned for.
pub(super) struct PlannedAction {
    pub(super) action: BisyncAction,
    pub(super) nfc_path: RelPath,
    /// Both sides hold a file at the path (a no-op counts as converged).
    pub(super) both_files: bool,
}

/// What one chunk queues for execution after planning.
#[derive(Default)]
pub(super) struct ChunkWork {
    pub(super) mkdirs_a: BTreeMap<usize, Vec<RelPath>>,
    pub(super) mkdirs_b: BTreeMap<usize, Vec<RelPath>>,
    pub(super) stale_baselines: Vec<RelPath>,
    /// Copies and conflict resolutions, executed concurrently.
    pub(super) transfers: Vec<BisyncAction>,
}

impl ChunkWork {
    /// Directories are created shallowest first.
    pub(super) fn queue_mkdir(&mut self, side: Side, rel: RelPath) {
        let mkdirs = match side {
            Side::A => &mut self.mkdirs_a,
            Side::B => &mut self.mkdirs_b,
        };
        mkdirs.entry(rel.segments().count()).or_default().push(rel);
    }
}

/// Sizes of the files `action` copies, for the job's and the progress display's totals:
/// one per copy, three for a keep-both of a path edited on both sides (B's version to the
/// conflict path on each side, then A's version over B's).
pub(super) fn planned_transfer_sizes(
    action: &BisyncAction,
    strategy: ConflictStrategy,
) -> impl Iterator<Item = u64> {
    let sizes = match action {
        BisyncAction::CopyAToB { a, .. } => [Some(a.size), None, None],
        BisyncAction::CopyBToA { b, .. } => [Some(b.size), None, None],
        BisyncAction::Conflict {
            kind: ConflictKind::TypeFlipFileOverDir | ConflictKind::TypeFlipDirOverFile,
            ..
        } => [None; 3],
        BisyncAction::Conflict { a, b, .. } => match (strategy, a, b) {
            (ConflictStrategy::PreferA, Some(ae), _) => [Some(ae.size), None, None],
            (ConflictStrategy::PreferB, _, Some(be)) => [Some(be.size), None, None],
            (ConflictStrategy::KeepBoth, Some(ae), Some(be)) => {
                [Some(be.size), Some(be.size), Some(ae.size)]
            }
            (ConflictStrategy::KeepBoth, Some(e), None)
            | (ConflictStrategy::KeepBoth, None, Some(e)) => [Some(e.size), None, None],
            _ => [None; 3],
        },
        _ => [None; 3],
    };
    sizes.into_iter().flatten()
}

impl BisyncEngine {
    /// Plan and immediately execute one bounded `<= 512`-item chunk of bisync pairs,
    /// keeping work queues strictly `O(chunk)` in RAM while buffering deletions into
    /// hybrid [`SideDeleteLogs`] until Phase 3 completeness + `--max-delete` checks pass.
    ///
    /// `run.held` lists paths left alone this run (see [`RunState::hold`]).
    pub(super) async fn process_bisync_chunk(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let planned = self.plan_chunk(ctx, run, chunk_pairs).await?;
        let mut work = ChunkWork::default();
        for planned_action in planned {
            self.classify_planned_action(ctx, run, &mut work, planned_action)
                .await?;
        }

        if !work.stale_baselines.is_empty() && !cfg.dry_run {
            if ctx.streaming {
                for rel in work.stale_baselines {
                    run.deferred_retires
                        .push_async(DeleteTarget {
                            backend_path: BackendPath::from_rel(rel.clone()),
                            nfc_path: rel,
                            kind: EntryKind::File,
                            expected_version: None,
                        })
                        .await?;
                }
            } else {
                let _ = self
                    .journal
                    .delete_baselines_batch(ctx.pair_key, &work.stale_baselines)
                    .await;
            }
        }

        if !work.mkdirs_a.is_empty() || !work.mkdirs_b.is_empty() {
            self.set_phase(ctx.emitter, TransferPhase::CreatingDirs);
            self.execute_mkdirs_by_depth(ctx, Side::A, work.mkdirs_a, &mut run.report)
                .await?;
            if !run.report.cancelled {
                self.execute_mkdirs_by_depth(ctx, Side::B, work.mkdirs_b, &mut run.report)
                    .await?;
            }
        }

        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        if run.report.cancelled || work.transfers.is_empty() {
            return Ok(());
        }
        self.count_planned_transfers(cfg, run.job, &work.transfers);
        self.execute_chunk_transfers(ctx, run, work.transfers).await
    }

    /// Plan every pair of the chunk against its baseline row.
    ///
    /// Under `resync` the pair's baseline rows are not a merge base: a row is only used
    /// when both sides still match it (the file is unchanged on both since it was
    /// recorded), and every other row of the chunk's paths and held paths is dropped
    /// before anything is executed, so a row written before the resync can never be
    /// trusted later.
    pub(super) async fn plan_chunk(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<Vec<PlannedAction>> {
        let paths: Vec<RelPath> = chunk_pairs
            .iter()
            .filter_map(|(a, b)| a.as_ref().or(b.as_ref()).map(|e| e.nfc_path.clone()))
            .collect();
        let mut baselines = if paths.is_empty() {
            HashMap::new()
        } else {
            self.journal
                .get_baselines_batch(ctx.pair_key, &paths)
                .await?
        };
        let tol_ns = ctx
            .a_caps
            .effective_mtime_tolerance(&ctx.b_caps)
            .as_nanos()
            .min(i64::MAX as u128) as i64;

        let mut untrusted_rows: Vec<RelPath> = Vec::new();
        let mut planned = Vec::with_capacity(chunk_pairs.len());
        for (a_opt, b_opt) in chunk_pairs.drain(..) {
            let nfc_path = match (&a_opt, &b_opt) {
                (Some(a), _) => a.nfc_path.clone(),
                (None, Some(b)) => b.nfc_path.clone(),
                (None, None) => continue,
            };
            let mut base = baselines.remove(&nfc_path);
            if let (Some(since), Some(row)) = (run.restarted_run_since, &base)
                && row.updated_at >= since
            {
                // The abandoned merge brought this path in sync and counted it. A listing
                // that disagrees may lag behind the copy, and acting on it could delete or
                // overwrite the original: leave the path to the next run.
                let in_sync = matches!(
                    (&a_opt, &b_opt),
                    (Some(a), Some(b))
                        if a_matches_baseline(a, row, tol_ns) && b_matches_baseline(b, row, tol_ns)
                );
                if !in_sync {
                    run.a.protected.protect_ancestors(&nfc_path);
                    run.b.protected.protect_ancestors(&nfc_path);
                }
                continue;
            }
            if ctx.resync
                && let Some(o) = &base
            {
                let witnessed = matches!(
                    (&a_opt, &b_opt),
                    (Some(a), Some(b))
                        if a.kind == EntryKind::File
                            && b.kind == EntryKind::File
                            && a_matches_baseline(a, o, tol_ns)
                            && b_matches_baseline(b, o, tol_ns)
                );
                if !witnessed {
                    untrusted_rows.push(nfc_path.clone());
                    base = None;
                }
            }
            let both_files = a_opt.as_ref().is_some_and(|a| a.kind == EntryKind::File)
                && b_opt.as_ref().is_some_and(|b| b.kind == EntryKind::File);
            // Deletes are only queued here; Phase 3 decides whether they run.
            let action = plan_three_tree(
                a_opt.as_ref(),
                b_opt.as_ref(),
                base.as_ref(),
                &ctx.a_caps,
                &ctx.b_caps,
                true,
            );
            let action = self.force_copy_if_integrity_marked(
                action,
                a_opt.as_ref(),
                b_opt.as_ref(),
                &nfc_path,
                &run.active_ops,
            );
            planned.push(PlannedAction {
                action,
                nfc_path,
                both_files,
            });
        }
        if ctx.resync {
            untrusted_rows.append(&mut run.held);
        }
        run.held.clear();
        if !ctx.cfg.dry_run && !untrusted_rows.is_empty() {
            self.journal
                .delete_baselines_batch(ctx.pair_key, &untrusted_rows)
                .await?;
        }
        Ok(planned)
    }

    /// Act on a planned action right away (converged pairs, queued deletes) or queue it
    /// for this chunk's directory or transfer step.
    pub(super) async fn classify_planned_action(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        work: &mut ChunkWork,
        planned: PlannedAction,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let PlannedAction {
            action,
            nfc_path,
            both_files,
        } = planned;
        match action {
            BisyncAction::Noop => {
                if both_files {
                    if !cfg.dry_run
                        && let Some(ops) = run.active_ops.remove(&nfc_path)
                    {
                        self.retire_bisync_ops(ops, false).await?;
                    }
                    run.report.converged_skipped += 1;
                    if let Some(p) = &self.progress {
                        p.add_planned_skip();
                    }
                }
            }
            BisyncAction::ConvergedUpdateBaseline { a, b } => {
                if !cfg.dry_run
                    && let Some(redo) = self
                        .distrust_unflushed_convergence(cfg, &a, &b, &mut run.active_ops)
                        .await?
                {
                    work.transfers.push(redo);
                    return Ok(());
                }
                run.report.converged_skipped += 1;
                run.converged_rows += 1;
                if let Some(p) = &self.progress {
                    p.add_planned_skip();
                }
                if !cfg.dry_run {
                    let rec = make_bisync_baseline(ctx.pair_key, &a, &b, &self.clock);
                    let retire_op_id = match run.active_ops.remove(&a.nfc_path) {
                        Some(ops) => self.retire_bisync_ops(ops, true).await?,
                        None => None,
                    };
                    self.journal
                        .commit_verified_transfer(
                            retire_op_id.as_deref(),
                            Some(&rec),
                            &cfg.job_id,
                            0,
                        )
                        .await?;
                }
                ctx.emitter
                    .emit_file_completed(FileTransferResult::skipped(a.nfc_path.as_str(), false));
            }
            BisyncAction::RetireStaleBaseline(rel) => {
                if !cfg.dry_run {
                    work.stale_baselines.push(rel);
                }
            }
            BisyncAction::MkdirOnA(rel) => work.queue_mkdir(Side::A, rel),
            BisyncAction::MkdirOnB(rel) => work.queue_mkdir(Side::B, rel),
            BisyncAction::DeleteOnA(e) => run.plan_delete(Side::A, e, cfg.max_delete).await?,
            BisyncAction::DeleteOnB(e) => run.plan_delete(Side::B, e, cfg.max_delete).await?,
            other => work.transfers.push(other),
        }
        Ok(())
    }

    /// Add the copies of `transfers` to the job's and the progress display's totals.
    pub(super) fn count_planned_transfers(
        &self,
        cfg: &BisyncConfig,
        job: &mut JobRecord,
        transfers: &[BisyncAction],
    ) {
        for size in transfers
            .iter()
            .flat_map(|action| planned_transfer_sizes(action, cfg.conflict_strategy))
        {
            job.files_total += 1;
            job.bytes_total = job.bytes_total.saturating_add(size);
            if let Some(p) = &self.progress {
                p.add_planned_file(size);
            }
        }
    }

    /// Execute the chunk's copies and conflict resolutions concurrently and fold each
    /// outcome into the run as it completes.
    pub(super) async fn execute_chunk_transfers(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        transfers: Vec<BisyncAction>,
    ) -> Result<()> {
        self.set_phase(ctx.emitter, TransferPhase::Transferring);
        let track_reverse_ops = !ctx.cfg.dry_run && !run.active_ops.is_empty();
        let a_ep = track_reverse_ops.then(|| self.side_a.endpoint_identity());
        let b_ep = track_reverse_ops.then(|| self.side_b.endpoint_identity());
        let mut outcomes = futures::stream::iter(transfers)
            .map(|action| {
                let copy_meta = if track_reverse_ops {
                    match &action {
                        BisyncAction::CopyAToB { a, .. } => {
                            Some((a.nfc_path.clone(), b_ep.clone().unwrap_or_default()))
                        }
                        BisyncAction::CopyBToA { b, .. } => {
                            Some((b.nfc_path.clone(), a_ep.clone().unwrap_or_default()))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                async move {
                    let res = self.execute_work_action(ctx, action).await;
                    (copy_meta, res)
                }
            })
            .buffer_unordered(ctx.copy_concurrency());

        while let Some((copy_meta, res)) = outcomes.next().await {
            self.apply_work_outcome(ctx, run, copy_meta, res?).await?;
        }
        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        Ok(())
    }

    /// Fold one executed action into the run: counters and records, the operations the
    /// copy made obsolete, a keep-both copy's baseline kept out of retirement, and the
    /// delete a prefer-a / prefer-b resolution queues. `copy_meta` names a plain copy's
    /// path and the endpoint it wrote to.
    pub(super) async fn apply_work_outcome(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        copy_meta: Option<(RelPath, String)>,
        out: BisyncWorkOutcome,
    ) -> Result<()> {
        let report = &mut run.report;
        if out.cancelled {
            report.cancelled = true;
        }
        if !out.cancelled
            && out.errors.is_empty()
            && let Some((rel, committed_dst_ep)) = copy_meta
            && let Some(ops) = run.active_ops.remove(&rel)
        {
            let reverse_ops: Vec<_> = ops
                .into_iter()
                .filter(|op| op.dst_endpoint != committed_dst_ep)
                .collect();
            if !reverse_ops.is_empty() {
                self.retire_bisync_ops(reverse_ops, false).await?;
            }
        }
        report.copied_a_to_b += out.copied_a_to_b;
        report.copied_b_to_a += out.copied_b_to_a;
        run.a.created_files += out.created_on_a;
        run.b.created_files += out.created_on_b;
        run.job.files_done = run.job.files_done.saturating_add(out.files_done);
        report.bytes_transferred = report
            .bytes_transferred
            .saturating_add(out.bytes_transferred);
        report.conflicts_resolved += out.conflicts_resolved;
        for record in out.records {
            report.push_action(record);
        }
        if let Some(c) = out.conflict {
            report.push_conflict(c);
        }
        if let Some(copy) = &out.conflict_copy {
            // Neither listing reported it: keep its fresh baseline out of retirement.
            run.keep_rows.insert(copy);
        }
        for err in out.errors {
            report.push_error(err);
        }
        if out.extra_delete_a.is_some() || out.extra_delete_b.is_some() {
            run.resolved_by_delete += out.conflicts_resolved;
        }
        if let Some(da) = out.extra_delete_a {
            run.plan_delete(Side::A, da, ctx.cfg.max_delete).await?;
        }
        if let Some(db) = out.extra_delete_b {
            run.plan_delete(Side::B, db, ctx.cfg.max_delete).await?;
        }
        Ok(())
    }

    pub(super) async fn load_active_ops_for_bisync(&self, cfg: &BisyncConfig) -> Result<ActiveOps> {
        if cfg.dry_run {
            return Ok(HashMap::new());
        }
        let ops = self.journal.list_active_operations().await?;
        if ops.is_empty() {
            return Ok(HashMap::new());
        }
        let a_ep = self.side_a.endpoint_identity();
        let b_ep = self.side_b.endpoint_identity();
        let mut map: ActiveOps = HashMap::new();
        for op in ops {
            let rel_opt = if op.src_endpoint == a_ep && op.dst_endpoint == b_ep {
                op.dst_nfc_path.strip_prefix(&cfg.b_prefix)
            } else if op.src_endpoint == b_ep && op.dst_endpoint == a_ep {
                op.dst_nfc_path.strip_prefix(&cfg.a_prefix)
            } else {
                None
            };
            if let Some(rel) = rel_opt
                && !rel.is_root()
            {
                map.entry(rel).or_default().push(op);
            }
        }
        Ok(map)
    }

    /// A path with an [`crate::state::OperationState::IntegrityFailed`] marker holds
    /// corrupt bytes on the marker's destination side. While that side still holds the
    /// recorded corrupt object, the path is never treated as in sync (no baseline over it)
    /// and the corrupt copy is never propagated: it is re-copied from the good side.
    pub(super) fn force_copy_if_integrity_marked(
        &self,
        action: BisyncAction,
        a: Option<&Entry>,
        b: Option<&Entry>,
        nfc_path: &RelPath,
        active_ops: &ActiveOps,
    ) -> BisyncAction {
        let Some(marker) = active_ops.get(nfc_path).and_then(|ops| {
            ops.iter()
                .find(|o| o.state == crate::state::OperationState::IntegrityFailed)
        }) else {
            return action;
        };
        let (Some(a), Some(b)) = (a, b) else {
            return action;
        };
        if a.kind != EntryKind::File || b.kind != EntryKind::File {
            return action;
        }
        let corrupt_on_b = marker.dst_endpoint == self.side_b.endpoint_identity();
        let corrupt = if corrupt_on_b { b } else { a };
        if !crate::state::integrity_marker_matches(marker, corrupt) {
            // The corrupt object was replaced since (e.g. edited by the user): plan normally.
            return action;
        }
        tracing::warn!(path = %nfc_path, "bisync side holds bytes that failed checksum verification; re-copying from the other side");
        if corrupt_on_b {
            BisyncAction::CopyAToB {
                a: a.clone(),
                b_existing: Some(b.clone()),
            }
        } else {
            BisyncAction::CopyBToA {
                b: b.clone(),
                a_existing: Some(a.clone()),
            }
        }
    }

    /// Crash-recovery guard (see `TransferEngine::distrust_unflushed_skip`): sides that look
    /// converged by size and mtime are only trusted when no leftover `Completing` operation
    /// wrote one of them to a side that defers durability, or when a common content hash
    /// matches. Otherwise the leftover operations are dropped and the copy is redone in the
    /// direction the interrupted operation ran, overwriting the possibly unflushed file.
    pub(super) async fn distrust_unflushed_convergence(
        &self,
        cfg: &BisyncConfig,
        a: &Entry,
        b: &Entry,
        active_ops: &mut ActiveOps,
    ) -> Result<Option<BisyncAction>> {
        if a.kind != EntryKind::File || b.kind != EntryKind::File {
            return Ok(None);
        }
        let b_ep = self.side_b.endpoint_identity();
        let Some(written_b) = active_ops.get(&a.nfc_path).and_then(|ops| {
            ops.iter()
                .rev()
                .find(|op| {
                    matches!(
                        op.state,
                        crate::state::OperationState::Completing
                            | crate::state::OperationState::NeedsReconciliation
                    )
                })
                .map(|op| op.dst_endpoint == b_ep)
        }) else {
            return Ok(None);
        };
        let written_side = if written_b {
            &self.side_b
        } else {
            &self.side_a
        };
        if !written_side.defers_durable_writes() {
            return Ok(None);
        }
        let a_bp = BackendPath::join_prefixed(
            &cfg.a_prefix,
            a.raw_path(),
            &a.nfc_path,
            a.node_id.clone(),
            Some(EntryKind::File),
        )?;
        let b_bp = BackendPath::join_prefixed(
            &cfg.b_prefix,
            b.raw_path(),
            &b.nfc_path,
            b.node_id.clone(),
            Some(EntryKind::File),
        )?;
        let a_caps = self.side_a.capabilities();
        let b_caps = self.side_b.capabilities();
        let content_matches = match a_caps.best_common_hash(&b_caps) {
            Some(kind) => {
                let (ha, hb) = tokio::join!(
                    self.side_a.compute_hash(&a_bp, kind),
                    self.side_b.compute_hash(&b_bp, kind)
                );
                matches!((ha, hb), (Ok(Some(x)), Ok(Some(y))) if x.hex.eq_ignore_ascii_case(&y.hex))
            }
            None => false,
        };
        if content_matches {
            return Ok(None);
        }
        tracing::warn!(
            path = %a.nfc_path,
            "bisync file written by an interrupted run is not verifiably intact; copying it again"
        );
        if let Some(ops) = active_ops.remove(&a.nfc_path) {
            self.retire_bisync_ops(ops, false).await?;
        }
        Ok(Some(if written_b {
            BisyncAction::CopyAToB {
                a: a.clone(),
                b_existing: Some(b.clone()),
            }
        } else {
            BisyncAction::CopyBToA {
                b: b.clone(),
                a_existing: Some(a.clone()),
            }
        }))
    }

    pub(super) async fn retire_bisync_ops(
        &self,
        ops: Vec<OperationRecord>,
        keep_last_for_atomic_commit: bool,
    ) -> Result<Option<String>> {
        // Integrity markers are cleared only by a verified transfer of the path.
        let ops: Vec<_> = ops
            .into_iter()
            .filter(|o| o.state != crate::state::OperationState::IntegrityFailed)
            .collect();
        if ops.is_empty() {
            return Ok(None);
        }
        let b_ep = self.side_b.endpoint_identity();
        let mut atomic_id: Option<String> = None;
        for op in ops {
            if op.session_token.is_some()
                && !matches!(
                    op.state,
                    crate::state::OperationState::Completing
                        | crate::state::OperationState::NeedsReconciliation
                )
            {
                let dst_side = if op.dst_endpoint == b_ep {
                    &self.side_b
                } else {
                    &self.side_a
                };
                let _ = dst_side.abort_upload(&op).await;
            }
            if keep_last_for_atomic_commit {
                if let Some(prev) = atomic_id.replace(op.op_id) {
                    self.journal.delete_operation(&prev).await?;
                }
            } else {
                self.journal.delete_operation(&op.op_id).await?;
            }
        }
        Ok(atomic_id)
    }

    pub(super) async fn execute_mkdirs_by_depth(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        mkdirs: BTreeMap<usize, Vec<RelPath>>,
        report: &mut BisyncReport,
    ) -> Result<()> {
        let backend = self.backend(side);
        if !backend.stores_directories() {
            return Ok(());
        }
        let prefix = ctx.prefix(side);
        let side_label = side.label();
        for (_depth, dirs) in mkdirs {
            if self.cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            if ctx.cfg.dry_run {
                report.dirs_created += dirs.len() as u64;
                continue;
            }
            let mut targets = Vec::with_capacity(dirs.len());
            for rel in dirs {
                targets.push(prefix.join_path(&rel));
            }
            let b = backend.clone();
            let cancel = self.cancel.clone();
            let mut stream = futures::stream::iter(targets)
                .map(move |target| {
                    let b = b.clone();
                    let c = cancel.clone();
                    async move {
                        if c.is_cancelled() {
                            return (target, None);
                        }
                        tokio::select! {
                            biased;
                            () = c.cancelled() => (target, None),
                            res = b.mkdir(&target) => (target, Some(res)),
                        }
                    }
                })
                .buffer_unordered(ctx.mkdir_concurrency());
            let cancelled = self.cancel.cancelled();
            tokio::pin!(cancelled);
            loop {
                let next_item = tokio::select! {
                    biased;
                    () = &mut cancelled => {
                        report.cancelled = true;
                        return Ok(());
                    }
                    item = stream.next() => item,
                };
                let Some((target, opt_res)) = next_item else {
                    break;
                };
                let Some(res) = opt_res else {
                    report.cancelled = true;
                    return Ok(());
                };
                if let Err(e) = res {
                    if e.kind == crate::ErrorKind::Cancelled || self.cancel.is_cancelled() {
                        report.cancelled = true;
                        return Ok(());
                    }
                    let msg = format!("mkdir {side_label} `{target}`: {e}");
                    let info = TransferErrorInfo::from_error_with_message(
                        Some(target.as_str().to_string()),
                        &e,
                        msg,
                    );
                    report.push_error(self.counted_error(ctx.emitter, info));
                } else {
                    report.dirs_created += 1;
                    if let Some(p) = &self.progress {
                        p.inc_dirs_created();
                    }
                }
            }
        }
        Ok(())
    }
}
