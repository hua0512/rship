//! Execution helpers for [`BisyncEngine`]: file transfers, conflict strategies
//! (`KeepBoth`, `PreferA`, `PreferB`, `Abort`), and ordered batch/reverse-depth deletions.

use futures::StreamExt;
use std::collections::{BTreeMap, HashMap, HashSet};
use tracing::info;

use super::engine::{RunCtx, Side, SideDeleteLogs};
use super::{
    BisyncAction, BisyncActionKind, BisyncActionRecord, BisyncEngine, BisyncReport,
    BisyncWorkOutcome, ConflictStrategy, live_version_matches, make_bisync_baseline,
    make_conflict_path,
};
use crate::backend::BackendPath;
use crate::engine::diff::{DeleteSpillLog, DeleteTarget};
use crate::engine::task::{TransferOutcome, TransferTask, execute_transfer_task};
use crate::engine::{
    DirDeleteDecision, DirDeleteOutcome, EngineConfig, FileTransferResult, ProtectedDirs,
    TransferErrorInfo, delete_dst_dir,
};
use crate::error::{Error, Result};
use crate::path::RelPath;
use crate::state::{
    BaselineMode, BaselineRecord, ConflictKind, DstPrecondition, JobMode, SourceVersion,
    SyncConflict,
};
use crate::types::{Entry, EntryKind};

/// Delete targets read from a spill log at a time.
const DELETE_CHUNK: usize = 1000;

/// How one copy, and the commit of its baseline, ended.
enum CopyResult {
    /// Copied, made durable and recorded.
    Done,
    Cancelled,
    /// The copy failed (the run goes on; the error is reported for the path).
    Failed(Error),
}

/// The live state of a planned file delete's target, re-checked before the delete.
enum VerifyDeleteOutcome {
    Cancelled,
    ReadyToDelete(RelPath, BackendPath),
    AlreadyGone(RelPath),
    ModifiedConcurrently(RelPath),
    StatFailed(RelPath, Error),
}

/// The file deletes of one chunk whose targets still match the listing.
#[derive(Default)]
struct VerifiedDeletes {
    targets: Vec<BackendPath>,
    /// Pair-relative path of each target, by its full path.
    nfc_by_full: HashMap<String, RelPath>,
    /// Targets already gone: counted as deleted, not sent to `delete_batch`.
    already_gone: u64,
}

impl BisyncWorkOutcome {
    /// Count the one copy this action made into `to` (`created`: nothing was at the target).
    fn count_copy(&mut self, to: Side, size: u64, created: bool) {
        match to {
            Side::B => {
                self.copied_a_to_b = 1;
                if created {
                    self.created_on_b = 1;
                }
            }
            Side::A => {
                self.copied_b_to_a = 1;
                if created {
                    self.created_on_a = 1;
                }
            }
        }
        self.files_done = 1;
        self.bytes_transferred = size;
    }

    /// Count a keep-both of a path edited on both sides: side B's version copied to the
    /// conflict path on both sides (a new file on each), then side A's version over B's.
    fn count_keep_both(&mut self, a_size: u64, b_size: u64) {
        self.copied_a_to_b = 1;
        self.copied_b_to_a = 1;
        self.created_on_a = 1;
        self.created_on_b = 1;
        self.files_done = 3;
        self.bytes_transferred = a_size.saturating_add(b_size).saturating_add(b_size);
        self.conflicts_resolved = 1;
    }
}

/// Report a delete on `side` (done, or planned in a dry run) as an event and an action.
fn record_delete(
    ctx: &RunCtx<'_>,
    side: Side,
    report: &mut BisyncReport,
    path: &RelPath,
    kind: EntryKind,
) {
    let (action, side_name) = match side {
        Side::A => (BisyncActionKind::DeleteOnA, "a"),
        Side::B => (BisyncActionKind::DeleteOnB, "b"),
    };
    ctx.emitter
        .emit_item_deleted(path.as_str(), kind, ctx.cfg.dry_run, Some(side_name));
    report.push_action(BisyncActionRecord::new(action, path.as_str()).with_kind(kind));
}

fn conflict_copy_error(conflict_rel: &RelPath, e: &Error) -> TransferErrorInfo {
    TransferErrorInfo::from_error_with_message(
        Some(conflict_rel.as_str().to_string()),
        e,
        format!("keep-both conflict copy `{conflict_rel}`: {e}"),
    )
}

impl BisyncEngine {
    /// Execute one planned action and describe what it did (or, in a dry run, would do) in
    /// [`BisyncWorkOutcome::records`].
    pub(super) async fn execute_work_action(
        &self,
        ctx: &RunCtx<'_>,
        action: BisyncAction,
    ) -> Result<BisyncWorkOutcome> {
        let (path, conflict) = match &action {
            BisyncAction::CopyAToB { a, .. } => (Some(a.nfc_path.clone()), false),
            BisyncAction::CopyBToA { b, .. } => (Some(b.nfc_path.clone()), false),
            BisyncAction::Conflict { nfc_path, .. } => (Some(nfc_path.clone()), true),
            _ => (None, false),
        };
        let mut out = self.execute_work_action_inner(ctx, action).await?;
        let Some(path) = path else {
            return Ok(out);
        };
        if conflict && out.conflicts_resolved > 0 {
            let detail = match ctx.cfg.conflict_strategy {
                ConflictStrategy::PreferA => "prefer-a: side A's version wins".to_string(),
                ConflictStrategy::PreferB => "prefer-b: side B's version wins".to_string(),
                _ => match &out.conflict_copy {
                    Some(copy) => {
                        format!("keep-both: side B's version is kept as `{copy}` on both sides")
                    }
                    None => "keep-both: both versions are kept".to_string(),
                },
            };
            out.records.push(
                BisyncActionRecord::new(BisyncActionKind::ConflictResolved, path.as_str())
                    .with_detail(detail),
            );
        }
        if conflict {
            return Ok(out);
        }
        if out.copied_a_to_b > 0 {
            out.records.push(BisyncActionRecord::new(
                BisyncActionKind::CopyAToB,
                path.as_str(),
            ));
        }
        if out.copied_b_to_a > 0 {
            out.records.push(BisyncActionRecord::new(
                BisyncActionKind::CopyBToA,
                path.as_str(),
            ));
        }
        Ok(out)
    }

    async fn execute_work_action_inner(
        &self,
        ctx: &RunCtx<'_>,
        action: BisyncAction,
    ) -> Result<BisyncWorkOutcome> {
        if self.cancel.is_cancelled() {
            return Ok(BisyncWorkOutcome {
                cancelled: true,
                ..Default::default()
            });
        }
        match action {
            BisyncAction::CopyAToB { a, b_existing } => {
                self.execute_copy(ctx, Side::A, a, b_existing).await
            }
            BisyncAction::CopyBToA { b, a_existing } => {
                self.execute_copy(ctx, Side::B, b, a_existing).await
            }
            BisyncAction::Conflict {
                nfc_path,
                kind,
                a,
                b,
                detail,
            } => {
                let conflict = SyncConflict {
                    nfc_path,
                    kind,
                    detail,
                };
                self.resolve_conflict(ctx, conflict, a, b).await
            }
            _ => Ok(BisyncWorkOutcome::default()),
        }
    }

    /// A planned copy of `src` from side `from` to the other side, over `dst_existing`.
    async fn execute_copy(
        &self,
        ctx: &RunCtx<'_>,
        from: Side,
        src: Entry,
        dst_existing: Option<Entry>,
    ) -> Result<BisyncWorkOutcome> {
        let mut out = BisyncWorkOutcome::default();
        let to = from.other();
        let path = src.nfc_path.as_str();
        ctx.emitter.emit_file_started(path, src.size);
        if ctx.cfg.dry_run {
            out.count_copy(to, src.size, dst_existing.is_none());
            self.count_dry_run_progress(1, src.size);
            ctx.emitter
                .emit_file_completed(FileTransferResult::transferred(path, src.size, false));
            return Ok(out);
        }
        match self
            .copy_and_commit(ctx, from, &src, dst_existing.as_ref(), &src.nfc_path)
            .await?
        {
            CopyResult::Done => {
                out.count_copy(to, src.size, dst_existing.is_none());
                if let Some(p) = &self.progress {
                    p.inc_files_done();
                }
                ctx.emitter
                    .emit_file_completed(FileTransferResult::transferred(path, src.size, false));
            }
            CopyResult::Cancelled => out.cancelled = true,
            CopyResult::Failed(e) => {
                if let Some(p) = &self.progress {
                    p.inc_errors();
                }
                let msg = format!(
                    "copy {}->{} `{}`: {e}",
                    from.label(),
                    to.label(),
                    src.nfc_path
                );
                out.errors.push(TransferErrorInfo::from_error_with_message(
                    Some(path.to_string()),
                    &e,
                    msg.clone(),
                ));
                ctx.emitter
                    .emit_file_completed(FileTransferResult::failed_with_message(path, &e, msg));
            }
        }
        Ok(out)
    }

    /// Resolve a conflict with `--conflict-strategy`. A type flip, or the `abort`
    /// strategy, changes nothing and reports the conflict.
    async fn resolve_conflict(
        &self,
        ctx: &RunCtx<'_>,
        conflict: SyncConflict,
        a: Option<Entry>,
        b: Option<Entry>,
    ) -> Result<BisyncWorkOutcome> {
        ctx.emitter.emit_conflict(conflict.clone());
        let is_type_flip = matches!(
            conflict.kind,
            ConflictKind::TypeFlipFileOverDir | ConflictKind::TypeFlipDirOverFile
        );
        let strategy = ctx.cfg.conflict_strategy;
        if is_type_flip || strategy == ConflictStrategy::Abort {
            return Ok(BisyncWorkOutcome {
                conflict: Some(conflict),
                ..Default::default()
            });
        }
        let path = &conflict.nfc_path;
        match (strategy, a, b) {
            // The preferred side's version is copied over the other side's; where it was
            // deleted, the other side's version is deleted too.
            (ConflictStrategy::PreferA, Some(ae), b) => {
                self.resolve_by_copy(ctx, Side::A, path, ae, b, "conflict prefer-a")
                    .await
            }
            (ConflictStrategy::PreferA, None, Some(be)) => Ok(BisyncWorkOutcome {
                extra_delete_b: Some(be),
                conflicts_resolved: 1,
                ..Default::default()
            }),
            (ConflictStrategy::PreferB, a, Some(be)) => {
                self.resolve_by_copy(ctx, Side::B, path, be, a, "conflict prefer-b")
                    .await
            }
            (ConflictStrategy::PreferB, Some(ae), None) => Ok(BisyncWorkOutcome {
                extra_delete_a: Some(ae),
                conflicts_resolved: 1,
                ..Default::default()
            }),
            (ConflictStrategy::KeepBoth, Some(ae), Some(be)) => {
                self.keep_both(ctx, path, ae, be).await
            }
            // Edited on one side, deleted on the other: keep-both restores the edit.
            (ConflictStrategy::KeepBoth, Some(ae), None) => {
                self.resolve_by_copy(ctx, Side::A, path, ae, None, "keep-both revive")
                    .await
            }
            (ConflictStrategy::KeepBoth, None, Some(be)) => {
                self.resolve_by_copy(ctx, Side::B, path, be, None, "keep-both revive")
                    .await
            }
            _ => Ok(BisyncWorkOutcome::default()),
        }
    }

    /// Resolve a conflict by copying side `from`'s version of `path` to the other side.
    /// `what` names the resolution in error messages.
    async fn resolve_by_copy(
        &self,
        ctx: &RunCtx<'_>,
        from: Side,
        path: &RelPath,
        src: Entry,
        dst_existing: Option<Entry>,
        what: &str,
    ) -> Result<BisyncWorkOutcome> {
        let mut out = BisyncWorkOutcome::default();
        let to = from.other();
        let created = dst_existing.is_none();
        if ctx.cfg.dry_run {
            out.count_copy(to, src.size, created);
            out.conflicts_resolved = 1;
            self.count_dry_run_progress(1, src.size);
            return Ok(out);
        }
        match self
            .copy_and_commit(ctx, from, &src, dst_existing.as_ref(), path)
            .await?
        {
            CopyResult::Done => {
                out.count_copy(to, src.size, created);
                out.conflicts_resolved = 1;
                if let Some(p) = &self.progress {
                    p.inc_files_done();
                }
            }
            CopyResult::Cancelled => out.cancelled = true,
            CopyResult::Failed(e) => {
                let info = TransferErrorInfo::from_error_with_message(
                    Some(path.as_str().to_string()),
                    &e,
                    format!("{what} `{path}`: {e}"),
                );
                out.errors.push(self.counted_error(ctx.emitter, info));
            }
        }
        Ok(out)
    }

    /// Keep-both of a path edited on both sides, so neither edit is lost: side B's version
    /// is copied to the conflict path on both sides and recorded first, then side A's
    /// version is copied over B's at the path.
    async fn keep_both(
        &self,
        ctx: &RunCtx<'_>,
        path: &RelPath,
        ae: Entry,
        be: Entry,
    ) -> Result<BisyncWorkOutcome> {
        let mut out = BisyncWorkOutcome::default();
        let conflict_rel = make_conflict_path(path, self.clock.now_unix_secs())?;
        info!(
            path = %path,
            conflict_copy = %conflict_rel,
            "preserving concurrent bisync conflict copy (keep-both)"
        );
        if ctx.cfg.dry_run {
            out.conflict_copy = Some(conflict_rel);
            out.count_keep_both(ae.size, be.size);
            self.count_dry_run_progress(3, be.size.saturating_add(be.size).saturating_add(ae.size));
            return Ok(out);
        }
        let (on_a, on_b) = tokio::join!(
            self.copy_one(ctx, Side::B, Side::A, &be, None, &conflict_rel),
            self.copy_one(ctx, Side::B, Side::B, &be, None, &conflict_rel),
        );
        match (on_a, on_b) {
            (Ok(on_a), Ok(on_b)) => {
                if let Some(p) = &self.progress {
                    p.inc_files_done();
                    p.inc_files_done();
                }
                self.commit_conflict_copies(ctx, &conflict_rel, on_a, on_b, be.size)
                    .await?;
                out.conflict_copy = Some(conflict_rel);
                match self
                    .copy_and_commit(ctx, Side::A, &ae, Some(&be), path)
                    .await?
                {
                    CopyResult::Done => {
                        out.count_keep_both(ae.size, be.size);
                        if let Some(p) = &self.progress {
                            p.inc_files_done();
                        }
                    }
                    CopyResult::Cancelled => out.cancelled = true,
                    CopyResult::Failed(e) => {
                        let info = TransferErrorInfo::from_error_with_message(
                            Some(path.as_str().to_string()),
                            &e,
                            format!("keep-both canonical copy `{path}`: {e}"),
                        );
                        out.errors.push(self.counted_error(ctx.emitter, info));
                    }
                }
            }
            (Err(e1), Err(e2)) => {
                if e1.is_cancelled() || e2.is_cancelled() {
                    out.cancelled = true;
                } else {
                    if let Some(p) = &self.progress {
                        p.inc_errors();
                        p.inc_errors();
                        p.record_worker_skip(ae.size);
                    }
                    for e in [e1, e2] {
                        let info = conflict_copy_error(&conflict_rel, &e);
                        ctx.emitter.emit_error(info.clone());
                        out.errors.push(info);
                    }
                }
            }
            (Ok(on_a), Err(e)) => {
                self.remove_orphan_conflict_copy(ctx, Side::A, &conflict_rel, on_a)
                    .await;
                self.conflict_copy_failed(ctx, &mut out, &conflict_rel, e, ae.size, be.size);
            }
            (Err(e), Ok(on_b)) => {
                self.remove_orphan_conflict_copy(ctx, Side::B, &conflict_rel, on_b)
                    .await;
                self.conflict_copy_failed(ctx, &mut out, &conflict_rel, e, ae.size, be.size);
            }
        }
        Ok(out)
    }

    /// Record both keep-both conflict copies in one baseline row.
    async fn commit_conflict_copies(
        &self,
        ctx: &RunCtx<'_>,
        conflict_rel: &RelPath,
        (on_a, a_op): (Entry, Option<String>),
        (on_b, b_op): (Entry, Option<String>),
        b_size: u64,
    ) -> Result<()> {
        // Both conflict copies are durable before A's operation is retired and the pair
        // is recorded.
        let fenced = self
            .make_copies_durable(ctx, &[(Side::A, conflict_rel), (Side::B, conflict_rel)])
            .await?;
        if let Some(id) = a_op {
            self.journal.delete_operation(&id).await?;
        }
        let baseline = make_bisync_baseline(ctx.pair_key, &on_a, &on_b, &self.clock);
        self.commit_copy_record(
            ctx,
            fenced,
            b_op.as_deref(),
            &baseline,
            b_size.saturating_add(b_size),
        )
        .await
    }

    /// Best-effort cleanup of the orphan conflict copy on `side` (its twin on the other
    /// side failed), so the next bisync run does not propagate a half-written twin.
    async fn remove_orphan_conflict_copy(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        conflict_rel: &RelPath,
        (written, op_id): (Entry, Option<String>),
    ) {
        if let Ok(full) = BackendPath::join_prefixed(
            ctx.prefix(side),
            conflict_rel.as_str(),
            conflict_rel,
            written.node_id.clone(),
            Some(EntryKind::File),
        ) {
            let _ = self.backend(side).delete(&full).await;
        }
        if let Some(id) = op_id {
            let _ = self.journal.delete_operation(&id).await;
        }
    }

    /// One of the two keep-both conflict copies failed: report it unless cancelled.
    fn conflict_copy_failed(
        &self,
        ctx: &RunCtx<'_>,
        out: &mut BisyncWorkOutcome,
        conflict_rel: &RelPath,
        e: Error,
        a_size: u64,
        b_size: u64,
    ) {
        if e.is_cancelled() {
            out.cancelled = true;
            return;
        }
        if let Some(p) = &self.progress {
            p.record_worker_skip(b_size);
            p.inc_errors();
            p.record_worker_skip(a_size);
        }
        let info = conflict_copy_error(conflict_rel, &e);
        ctx.emitter.emit_error(info.clone());
        out.errors.push(info);
    }

    /// A dry run copies nothing, so the progress display counts what it would copy.
    fn count_dry_run_progress(&self, files: u64, bytes: u64) {
        if let Some(p) = &self.progress {
            for _ in 0..files {
                p.inc_files_done();
            }
            p.add_bytes_done(bytes);
        }
    }

    /// Phase 3 for one side: delete the planned files, then the planned directories
    /// deepest first. Returns how many entries were deleted, and how many of them were
    /// files (in a dry run: would be).
    pub(super) async fn execute_side_delete_logs(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        logs: SideDeleteLogs,
        protected_dirs: &ProtectedDirs,
        report: &mut BisyncReport,
    ) -> Result<(u64, u64)> {
        let total_items =
            logs.files.len() + logs.dirs.values().map(DeleteSpillLog::len).sum::<u64>();
        if total_items == 0 {
            return Ok((0, 0));
        }
        if ctx.cfg.dry_run {
            return self
                .list_planned_deletes(ctx, side, logs, protected_dirs, report)
                .await;
        }
        let deleted_files = self
            .delete_planned_files(ctx, side, logs.files, protected_dirs, report)
            .await?;
        let deleted_dirs = self
            .delete_planned_dirs(ctx, side, logs.dirs, protected_dirs, report)
            .await?;
        Ok((deleted_files + deleted_dirs, deleted_files))
    }

    /// Dry run of Phase 3 for one side: report every delete the real run would make.
    async fn list_planned_deletes(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        logs: SideDeleteLogs,
        protected_dirs: &ProtectedDirs,
        report: &mut BisyncReport,
    ) -> Result<(u64, u64)> {
        let mut file_items = 0u64;
        let mut reader = logs.files.into_reader_async().await?;
        let mut chunk = Vec::with_capacity(DELETE_CHUNK);
        while reader.next_chunk_async(DELETE_CHUNK, &mut chunk).await? > 0 {
            for item in chunk.drain(..) {
                if !protected_dirs.is_kept(&item.nfc_path) {
                    record_delete(ctx, side, report, &item.nfc_path, item.kind);
                    file_items += 1;
                }
            }
        }
        // Deepest first, like the real run.
        let mut dir_items = 0u64;
        for (_depth, dir_log) in logs.dirs.into_iter().rev() {
            let mut reader = dir_log.into_reader_async().await?;
            let mut chunk = Vec::with_capacity(DELETE_CHUNK);
            while reader.next_chunk_async(DELETE_CHUNK, &mut chunk).await? > 0 {
                for item in chunk.drain(..) {
                    if !protected_dirs.is_kept(&item.nfc_path)
                        && protected_dirs.dir_delete_decision(&item.nfc_path)
                            != DirDeleteDecision::Keep
                    {
                        record_delete(ctx, side, report, &item.nfc_path, EntryKind::Directory);
                        dir_items += 1;
                    }
                }
            }
        }
        Ok((file_items + dir_items, file_items))
    }

    /// Delete the planned files of `side`, a chunk at a time. Returns how many are gone.
    async fn delete_planned_files(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        files_log: DeleteSpillLog,
        protected: &ProtectedDirs,
        report: &mut BisyncReport,
    ) -> Result<u64> {
        if files_log.is_empty() {
            return Ok(0);
        }
        let mut deleted = 0u64;
        let mut reader = files_log.into_reader_async().await?;
        let mut chunk: Vec<DeleteTarget> = Vec::with_capacity(DELETE_CHUNK);
        while reader.next_chunk_async(DELETE_CHUNK, &mut chunk).await? > 0 {
            if self.cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            chunk.retain(|item| !protected.is_kept(&item.nfc_path));
            let verified = self
                .verify_file_deletes(ctx, side, &mut chunk, report)
                .await?;
            deleted += verified.already_gone;
            if report.cancelled {
                break;
            }
            deleted += self
                .delete_verified_files(ctx, side, verified, report)
                .await;
            if report.cancelled {
                break;
            }
        }
        Ok(deleted)
    }

    /// Re-stat each target of `chunk` concurrently and keep the ones whose live version
    /// still matches Phase-1 observation; a concurrently modified file is never deleted.
    /// A target already gone is recorded as deleted (and its baseline row removed) here.
    async fn verify_file_deletes(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        chunk: &mut Vec<DeleteTarget>,
        report: &mut BisyncReport,
    ) -> Result<VerifiedDeletes> {
        let backend = self.backend(side);
        let prefix = ctx.prefix(side);
        let mut candidates = Vec::with_capacity(chunk.len());
        for item in chunk.drain(..) {
            let node_id = item.backend_path.node_id.clone();
            let full_bp = BackendPath::join_prefixed(
                prefix,
                item.backend_path.raw_path(),
                &item.backend_path.nfc_path,
                node_id,
                Some(item.kind),
            )?;
            candidates.push((item, full_bp));
        }

        // Re-stat each candidate concurrently (bounded by the delete concurrency) and
        // verify its live version still matches Phase-1 observation before issuing
        // `delete_batch`.
        let b_verify = backend.clone();
        let cancel_verify = self.cancel.clone();
        let granularity = backend.capabilities().mtime_granularity;
        let mut verify_stream = futures::stream::iter(candidates)
            .map(move |(item, full_bp)| {
                let b = b_verify.clone();
                let cancel = cancel_verify.clone();
                async move {
                    if cancel.is_cancelled() {
                        return VerifyDeleteOutcome::Cancelled;
                    }
                    let Some(expected) = item.expected_version else {
                        return VerifyDeleteOutcome::ReadyToDelete(item.nfc_path, full_bp);
                    };
                    match b.stat(&full_bp).await {
                        Ok(None) => VerifyDeleteOutcome::AlreadyGone(item.nfc_path),
                        Ok(Some(live))
                            if live.kind == item.kind
                                && live_version_matches(&expected, &live, granularity) =>
                        {
                            VerifyDeleteOutcome::ReadyToDelete(item.nfc_path, full_bp)
                        }
                        Ok(Some(_)) => VerifyDeleteOutcome::ModifiedConcurrently(item.nfc_path),
                        Err(err) if err.is_cancelled() || cancel.is_cancelled() => {
                            VerifyDeleteOutcome::Cancelled
                        }
                        Err(err) => VerifyDeleteOutcome::StatFailed(item.nfc_path, err),
                    }
                }
            })
            .buffer_unordered(ctx.delete_concurrency());

        let side_label = side.label();
        let mut verified = VerifiedDeletes::default();
        let mut already_gone_nfcs = Vec::new();
        while let Some(res) = verify_stream.next().await {
            match res {
                VerifyDeleteOutcome::Cancelled => {
                    report.cancelled = true;
                }
                VerifyDeleteOutcome::ReadyToDelete(nfc, full_bp) => {
                    verified
                        .nfc_by_full
                        .insert(full_bp.nfc_path.as_str().to_string(), nfc);
                    verified.targets.push(full_bp);
                }
                VerifyDeleteOutcome::AlreadyGone(nfc) => {
                    record_delete(ctx, side, report, &nfc, EntryKind::File);
                    already_gone_nfcs.push(nfc);
                    verified.already_gone += 1;
                    if let Some(p) = &self.progress {
                        p.inc_items_deleted();
                    }
                }
                VerifyDeleteOutcome::ModifiedConcurrently(nfc) => {
                    let err = Error::precondition_failed(format!(
                        "delete {side_label} `{nfc}`: target modified concurrently since observation; skipping delete"
                    ));
                    let info = TransferErrorInfo::from_error(Some(nfc.as_str().to_string()), &err);
                    report.push_error(self.counted_error(ctx.emitter, info));
                }
                VerifyDeleteOutcome::StatFailed(nfc, err) => {
                    let msg = format!("re-stat before delete {side_label} `{nfc}`: {err}");
                    let info = TransferErrorInfo::from_error_with_message(
                        Some(nfc.as_str().to_string()),
                        &err,
                        msg,
                    );
                    report.push_error(self.counted_error(ctx.emitter, info));
                }
            }
        }
        if !already_gone_nfcs.is_empty() {
            let _ = self
                .journal
                .delete_baselines_batch(ctx.pair_key, &already_gone_nfcs)
                .await;
        }
        Ok(verified)
    }

    /// Delete the verified targets in one `delete_batch`; each one deleted is recorded and
    /// its baseline row removed. Returns how many were deleted.
    async fn delete_verified_files(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        verified: VerifiedDeletes,
        report: &mut BisyncReport,
    ) -> u64 {
        let VerifiedDeletes {
            targets,
            nfc_by_full,
            ..
        } = verified;
        if targets.is_empty() {
            return 0;
        }
        let side_label = side.label();
        match self.backend(side).delete_batch(&targets).await {
            Ok(failures) => {
                let mut failed_keys = HashSet::with_capacity(failures.len());
                for (fbp, err) in failures {
                    let key = fbp.nfc_path.as_str().to_string();
                    let label = nfc_by_full
                        .get(&key)
                        .map(|r| r.as_str())
                        .unwrap_or(fbp.nfc_path.as_str());
                    let msg = format!("delete {side_label} `{label}`: {err}");
                    let info = TransferErrorInfo::from_error_with_message(
                        Some(label.to_string()),
                        &err,
                        msg,
                    );
                    report.push_error(self.counted_error(ctx.emitter, info));
                    failed_keys.insert(key);
                }
                let mut deleted = 0u64;
                let mut deleted_nfcs = Vec::new();
                for bp in &targets {
                    let key = bp.nfc_path.as_str();
                    if !failed_keys.contains(key) {
                        if let Some(nfc) = nfc_by_full.get(key) {
                            record_delete(
                                ctx,
                                side,
                                report,
                                nfc,
                                bp.kind.unwrap_or(EntryKind::File),
                            );
                            deleted_nfcs.push(nfc.clone());
                        }
                        deleted += 1;
                        if let Some(p) = &self.progress {
                            p.inc_items_deleted();
                        }
                    }
                }
                if !deleted_nfcs.is_empty() {
                    let _ = self
                        .journal
                        .delete_baselines_batch(ctx.pair_key, &deleted_nfcs)
                        .await;
                }
                deleted
            }
            Err(err) if err.is_cancelled() || self.cancel.is_cancelled() => {
                report.cancelled = true;
                0
            }
            Err(err) => {
                let msg = format!("batch delete {side_label} failed: {err}");
                let info = TransferErrorInfo::from_error_with_message(None, &err, msg);
                report.push_error(self.counted_error(ctx.emitter, info));
                0
            }
        }
    }

    /// Delete the planned directories of `side`, deepest first. Returns how many are gone.
    async fn delete_planned_dirs(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        dirs_logs: BTreeMap<usize, DeleteSpillLog>,
        protected_dirs: &ProtectedDirs,
        report: &mut BisyncReport,
    ) -> Result<u64> {
        let mut deleted = 0u64;
        for (_depth, dir_log) in dirs_logs.into_iter().rev() {
            if self.cancel.is_cancelled() || report.cancelled {
                report.cancelled = true;
                break;
            }
            let mut reader = dir_log.into_reader_async().await?;
            let mut chunk: Vec<DeleteTarget> = Vec::with_capacity(DELETE_CHUNK);
            while reader.next_chunk_async(DELETE_CHUNK, &mut chunk).await? > 0 {
                if self.cancel.is_cancelled() {
                    report.cancelled = true;
                    break;
                }
                deleted += self
                    .delete_dir_chunk(ctx, side, &mut chunk, protected_dirs, report)
                    .await?;
            }
        }
        Ok(deleted)
    }

    async fn delete_dir_chunk(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        chunk: &mut Vec<DeleteTarget>,
        protected_dirs: &ProtectedDirs,
        report: &mut BisyncReport,
    ) -> Result<u64> {
        // Directories go through the one-way engine's survivor-aware path: a
        // directory something survives under is kept, and the delete itself is
        // never recursive (a child that appeared since is kept, not an error).
        let mut targets = Vec::with_capacity(chunk.len());
        for item in chunk.drain(..) {
            let decision = protected_dirs.dir_delete_decision(&item.nfc_path);
            if decision == DirDeleteDecision::Keep || protected_dirs.is_kept(&item.nfc_path) {
                continue;
            }
            let node_id = item.backend_path.node_id.clone();
            let bp = BackendPath::join_prefixed(
                ctx.prefix(side),
                item.backend_path.raw_path(),
                &item.backend_path.nfc_path,
                node_id,
                Some(item.kind),
            )?;
            targets.push((item.nfc_path, bp, decision));
        }
        if targets.is_empty() {
            return Ok(0);
        }
        let b = self.backend(side).clone();
        let cancel = self.cancel.clone();
        let mut stream = futures::stream::iter(targets)
            .map(move |(nfc, bp, decision)| {
                let b = b.clone();
                let cancel = cancel.clone();
                async move {
                    if cancel.is_cancelled() {
                        return None;
                    }
                    match delete_dst_dir(&b, &bp, decision).await {
                        DirDeleteOutcome::Deleted => Some(Ok(Some(nfc))),
                        // Gone since the listing, or a directory the backend does not
                        // store: nothing was deleted.
                        DirDeleteOutcome::AlreadyGone | DirDeleteOutcome::Kept => Some(Ok(None)),
                        DirDeleteOutcome::Failed(err)
                            if err.is_cancelled() || cancel.is_cancelled() =>
                        {
                            None
                        }
                        DirDeleteOutcome::Failed(err) => Some(Err((nfc, err))),
                    }
                }
            })
            .buffer_unordered(ctx.delete_concurrency());

        let mut deleted = 0u64;
        let mut deleted_dir_nfcs = Vec::new();
        while let Some(res) = stream.next().await {
            match res {
                Some(Ok(None)) => {}
                Some(Ok(Some(nfc))) => {
                    record_delete(ctx, side, report, &nfc, EntryKind::Directory);
                    deleted_dir_nfcs.push(nfc);
                    deleted += 1;
                    if let Some(p) = &self.progress {
                        p.inc_items_deleted();
                    }
                }
                Some(Err((nfc, err))) => {
                    let msg = format!("delete {} `{nfc}`: {err}", side.label());
                    let info = TransferErrorInfo::from_error_with_message(
                        Some(nfc.as_str().to_string()),
                        &err,
                        msg,
                    );
                    report.push_error(self.counted_error(ctx.emitter, info));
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
        Ok(deleted)
    }

    /// Make the files a copy wrote durable before any record vouches for them, in every
    /// `--fsync` mode. A side that defers durability (`--fsync=batch`) is covered by the
    /// run's durability fence, which holds the record back until that side was flushed, so
    /// it is not synced twice. Any other written file is synced now (`sync_durable_file`
    /// syncs regardless of `--fsync`; it is a no-op for backends whose writes are durable
    /// on commit). Returns whether the record must go through the fence.
    pub(super) async fn make_copies_durable(
        &self,
        ctx: &RunCtx<'_>,
        written: &[(Side, &RelPath)],
    ) -> Result<bool> {
        let mut fenced = false;
        for &(side, rel) in written {
            let backend = self.backend(side);
            if backend.defers_durable_writes() {
                fenced = true;
            } else {
                backend
                    .sync_durable_file(&BackendPath::from_rel(ctx.prefix(side).join_path(rel)))
                    .await?;
            }
        }
        Ok(fenced)
    }

    /// Commit the record (baseline and retired operation) of a copy whose written files
    /// [`Self::make_copies_durable`] handled: through the fence when it said so, otherwise
    /// durably, so a power loss can never leave a baseline vouching for data not on disk
    /// (which the next run would read as "deleted here" or "changed here").
    pub(super) async fn commit_copy_record(
        &self,
        ctx: &RunCtx<'_>,
        fenced: bool,
        op_id: Option<&str>,
        baseline: &BaselineRecord,
        bytes: u64,
    ) -> Result<()> {
        let job_id = &ctx.cfg.job_id;
        if fenced {
            self.journal
                .commit_verified_transfer(op_id, Some(baseline), job_id, bytes)
                .await
        } else {
            self.journal
                .commit_verified_transfer_durable(op_id, Some(baseline), job_id, bytes)
                .await
        }
    }

    /// [`Self::make_copies_durable`] then [`Self::commit_copy_record`].
    pub(super) async fn commit_copy(
        &self,
        ctx: &RunCtx<'_>,
        written: &[(Side, &RelPath)],
        op_id: Option<&str>,
        baseline: &BaselineRecord,
        bytes: u64,
    ) -> Result<()> {
        let fenced = self.make_copies_durable(ctx, written).await?;
        self.commit_copy_record(ctx, fenced, op_id, baseline, bytes)
            .await
    }

    /// Copy `src` from side `from` to `dst_rel` on the other side, then record the pair's
    /// baseline, which is written only once the copy is durable ([`Self::commit_copy`]).
    async fn copy_and_commit(
        &self,
        ctx: &RunCtx<'_>,
        from: Side,
        src: &Entry,
        dst_existing: Option<&Entry>,
        dst_rel: &RelPath,
    ) -> Result<CopyResult> {
        let to = from.other();
        let (written, op_id) = match self
            .copy_one(ctx, from, to, src, dst_existing, dst_rel)
            .await
        {
            Ok(copied) => copied,
            Err(e) if e.is_cancelled() => return Ok(CopyResult::Cancelled),
            Err(e) => return Ok(CopyResult::Failed(e)),
        };
        let baseline = match from {
            Side::A => make_bisync_baseline(ctx.pair_key, src, &written, &self.clock),
            Side::B => make_bisync_baseline(ctx.pair_key, &written, src, &self.clock),
        };
        self.commit_copy(ctx, &[(to, dst_rel)], op_id.as_deref(), &baseline, src.size)
            .await?;
        Ok(CopyResult::Done)
    }

    /// Execute one bisync file transfer via the unified [`execute_transfer_task`] pipeline:
    /// automatically unlocks `> 5 GiB` parallel multipart / resumable sequential uploads,
    /// write-ahead crash recovery, retries, and zero-bandwidth server-side copy while letting
    /// bisync commit its own dual-side baseline record on verification.
    pub(super) async fn copy_one(
        &self,
        ctx: &RunCtx<'_>,
        from: Side,
        to: Side,
        src_entry: &Entry,
        dst_existing: Option<&Entry>,
        dst_rel: &RelPath,
    ) -> Result<(Entry, Option<String>)> {
        let cfg = ctx.cfg;
        let (src, dst) = (self.backend(from), self.backend(to));
        let mut tcfg = EngineConfig::new(&cfg.job_id, JobMode::Copy, &cfg.a_spec, &cfg.b_spec);
        tcfg.src_prefix = ctx.prefix(from).clone();
        tcfg.dst_prefix = ctx.prefix(to).clone();
        tcfg.delete = false;
        tcfg.delete_source_after_transfer = false;
        tcfg.baseline_mode = BaselineMode::None;
        tcfg.allow_server_side_copy = true;
        tcfg.scratch_dir = cfg.scratch_dir.clone();
        tcfg.retry_quota = cfg.transfer_retry_quota(dst.as_ref());
        tcfg.retry_jitter = cfg.retry_jitter.clone();

        let precondition = match dst_existing {
            Some(d) => DstPrecondition::Existing {
                node_id: d.node_id.clone(),
                etag: d.etag.clone(),
                mtime_ns: d.mtime_ns,
                size: d.size,
            },
            None => DstPrecondition::Absent,
        };
        if !ctx.caps(to).supports_conditional_write {
            self.check_target_unchanged(ctx, to, dst_existing, dst_rel)
                .await?;
        }
        let task = TransferTask {
            src: src_entry.clone(),
            dst_rel: dst_rel.clone(),
            existing_dst_node_id: dst_existing.and_then(|e| e.node_id.clone()),
            precondition,
            needs_checksum_verify: false,
            dst_existing: dst_existing.cloned(),
            wire_key: None,
            replace_dst_dir: None,
            defer_op_commit: true,
        };

        let slot_guard = self
            .progress
            .as_ref()
            .map(|prog| prog.start_transfer(dst_rel.as_str(), src_entry.size, ""));
        let outcome = execute_transfer_task(
            src,
            dst,
            &self.journal,
            &self.pool,
            &self.clock,
            &self.cancel,
            ctx.bwlimit,
            self.progress.as_ref(),
            slot_guard.as_ref(),
            None,
            &tcfg,
            ctx.pair_key,
            ctx.caps(from),
            ctx.caps(to),
            task,
            None,
        )
        .await?;
        drop(slot_guard);

        match outcome {
            TransferOutcome::Transferred {
                mut entry,
                op_id_to_retire,
                ..
            }
            | TransferOutcome::ServerSideCopied {
                mut entry,
                op_id_to_retire,
                ..
            } => {
                // Normalize `nfc_path` to sync-root-relative path for `make_bisync_baseline`.
                entry.nfc_path = dst_rel.clone();
                Ok((entry, op_id_to_retire))
            }
            TransferOutcome::Skipped { .. } => Err(Error::protocol(
                "unexpected Skipped outcome during bisync copy_one",
            )),
        }
    }

    /// A target that cannot enforce the transfer's precondition itself is re-checked
    /// first, so a destination that changed (or appeared) after the listing is never
    /// clobbered.
    async fn check_target_unchanged(
        &self,
        ctx: &RunCtx<'_>,
        to: Side,
        dst_existing: Option<&Entry>,
        dst_rel: &RelPath,
    ) -> Result<()> {
        let dst = self.backend(to);
        let dst_prefix = ctx.prefix(to);
        match dst_existing {
            Some(obs) => {
                let dst_bp = BackendPath::join_prefixed(
                    dst_prefix,
                    obs.raw_path(),
                    dst_rel,
                    obs.node_id.clone(),
                    Some(obs.kind),
                )?;
                let expected = SourceVersion::from_entry(obs);
                match dst.stat(&dst_bp).await? {
                    Some(live)
                        if live.kind == obs.kind
                            && live_version_matches(
                                &expected,
                                &live,
                                ctx.caps(to).mtime_granularity,
                            ) => {}
                    Some(live) => {
                        return Err(Error::precondition_failed(format!(
                            "destination `{dst_rel}` modified concurrently since observation (expected {:?}, observed {:?}); refusing overwrite",
                            expected,
                            SourceVersion::from_entry(&live),
                        )));
                    }
                    None => {
                        return Err(Error::precondition_failed(format!(
                            "destination `{dst_rel}` disappeared concurrently since observation; refusing overwrite"
                        )));
                    }
                }
            }
            None => {
                // A create relies on the target being absent. Without a native
                // conditional create (S3 providers without `If-None-Match`, ...), an
                // object created after the listing would be overwritten silently.
                let dst_bp =
                    BackendPath::join_prefixed(dst_prefix, dst_rel.as_str(), dst_rel, None, None)?;
                if let Some(live) = dst.stat(&dst_bp).await? {
                    return Err(Error::precondition_failed(format!(
                        "destination `{dst_rel}` appeared since observation ({:?}, {} bytes); refusing to overwrite it, the next bisync sees both versions and resolves them as a conflict",
                        live.kind, live.size,
                    )));
                }
            }
        }
        Ok(())
    }
}
