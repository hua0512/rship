//! Bounded-memory, write-ahead-journaled Transfer & Sync Engine.
//!
//! Enforces every P0 invariant from `PLAN.md` v2:
//! - Pull-driven bounded work admission (`mpsc::channel(256)` -> fixed workers).
//! - Write-ahead `Intent` persisted BEFORE first remote mutation.
//! - Resumed sessions locked strictly to persisted `planned_chunk_size`.
//! - Pre-commit source freshness re-verification (detects live TOCTOU mutations).
//! - Ambiguous commit reconciliation before restarting on `SessionExpired` or `Completing`.
//! - Observation Completeness Gate + `--delete-after` + `--max-delete` circuit breaker.
//! - Clean `SIGINT` cancellation preserving resumable sessions.

mod config;
pub mod diff;
mod fence;
mod move_skips;
mod pool;
mod protocols;
mod report;
mod run;
mod safety;
mod single_file;
pub(crate) mod task;
mod verify;

use futures::StreamExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::backend::{BackendPath, ListOptions, StorageBackend};
use crate::buffer::BufferPool;
use crate::clock::Clock;
use crate::error::{Error, ErrorKind, Result, RetryClass};
use crate::filter::FilterSet;
use crate::path::RelPath;
use crate::progress::{EventSink, JobEventEmitter, TransferPhase, TransferProgress};
use crate::state::{
    BaselineMode, BaselineRecord, JobMode, JobRecord, JobStatus, JournalStore, SourceVersion,
    SyncDiffIndex,
};
use crate::types::{Capabilities, Entry, EntryKind};

pub(crate) use config::validate_backup_dir_overlap;
pub use config::{
    BackoffJitter, BackupTarget, DEFAULT_MAX_RETRY_DELAY, DeleteMode, EngineConfig, RetryQuota,
    TokenBucketRetryQuota,
};
pub use fence::DurabilityFence;
use report::push_file_result;
pub use report::{
    CancelFlag, DeletedEntry, FileTransferResult, FileTransferStatus, MAX_REPORT_CONFLICTS,
    MAX_REPORT_DELETED, MAX_REPORT_ERRORS, MAX_REPORT_FILE_RESULTS, RunReport, TransferErrorInfo,
    high_delete_warning_message,
};
pub(crate) use safety::{DirDeleteDecision, DirDeleteOutcome, ProtectedDirs, delete_dst_dir};

const DIFF_PAGE_SIZE: usize = 512;
const OBSERVE_BATCH_SIZE: usize = 2000;
const WORK_QUEUE_CAPACITY: usize = 256;
const MAX_NO_PROGRESS_LOOPS: u32 = 3;
/// Upper bound on tracked source directories for `move --delete-empty-src-dirs`.
pub const MAX_OBSERVED_SRC_DIRS: usize = 65_536;

pub struct TransferEngine {
    src: Arc<dyn StorageBackend>,
    dst: Arc<dyn StorageBackend>,
    /// The caller's journal wrapped in [`DurabilityFence`] over `dst`.
    journal: Arc<dyn JournalStore>,
    fence: Arc<DurabilityFence>,
    pool: BufferPool,
    clock: Arc<dyn Clock>,
    cancel: CancelFlag,
    progress: Option<Arc<TransferProgress>>,
    events: Option<Arc<dyn EventSink>>,
}

/// Whether a transfer job in `mode` should request a full persistent mirror sync
/// (`ListOptions::prefer_full_sync`) when listing endpoints.
///
/// Only [`JobMode::Sync`] sets `prefer_full_sync = true`; [`JobMode::Copy`] and
/// [`JobMode::Move`] stream directly without triggering a cold full-drive bootstrap.
#[inline]
pub(crate) fn mode_prefers_full_sync(mode: JobMode) -> bool {
    matches!(mode, JobMode::Sync)
}

impl TransferEngine {
    /// Build an engine copying `src` to `dst`.
    ///
    /// `journal` is wrapped in a [`DurabilityFence`] over `dst`, so when `dst` defers
    /// durability (`LocalBackend` with `FsyncMode::Batch`) no baseline row, operation
    /// retirement or finished job status is committed before the destination data it
    /// vouches for has been flushed.
    pub fn new(
        src: Arc<dyn StorageBackend>,
        dst: Arc<dyn StorageBackend>,
        journal: Arc<dyn JournalStore>,
        pool: BufferPool,
        clock: Arc<dyn Clock>,
        cancel: CancelFlag,
    ) -> Self {
        let fence = DurabilityFence::new(journal, vec![dst.clone()], clock.clone());
        Self {
            src,
            dst,
            journal: fence.clone(),
            fence,
            pool,
            clock,
            cancel,
            progress: None,
            events: None,
        }
    }

    pub fn with_progress(mut self, progress: Arc<TransferProgress>) -> Self {
        self.progress = Some(progress);
        self
    }

    pub fn with_event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.events = Some(sink);
        self
    }

    pub(super) fn set_phase(&self, emitter: &JobEventEmitter, phase: TransferPhase) {
        if let Some(p) = &self.progress {
            p.set_phase(phase);
        }
        emitter.emit_phase(phase);
    }

    async fn finish_job(
        &self,
        job: &mut JobRecord,
        status: JobStatus,
        dry_run: bool,
    ) -> Result<()> {
        if !dry_run {
            job.status = status;
            job.updated_at = self.clock.now_unix_secs();
            self.journal.upsert_job(job).await?;
        }
        Ok(())
    }

    /// Preload any active operations belonging to `(self.src, self.dst)` so files that
    /// already converged on destination (e.g. crash between remote commit and
    /// `commit_verified_transfer`) retire their dangling journal entry cleanly on skip.
    ///
    /// Returns an empty map in `O(1)` when `dry_run` is set or no crashed operations exist,
    /// adding zero per-file overhead on normal runs.
    pub(super) async fn load_active_ops_for_pair(
        &self,
        cfg: &EngineConfig,
    ) -> Result<std::collections::HashMap<String, crate::state::OperationRecord>> {
        if cfg.dry_run {
            return Ok(std::collections::HashMap::new());
        }
        let ops = self.journal.list_active_operations().await?;
        if ops.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let src_ep = self.src.endpoint_identity();
        let dst_ep = self.dst.endpoint_identity();
        let mut map = std::collections::HashMap::new();
        for op in ops {
            if op.src_endpoint == src_ep && op.dst_endpoint == dst_ep {
                map.entry(op.session_key.clone()).or_insert(op);
            }
        }
        Ok(map)
    }

    /// Retire a dangling journal [`crate::state::OperationRecord`] for a file that the
    /// planner already verified as converged (`PlannedAction::Skip`).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn retire_skipped_operation(
        &self,
        cfg: &EngineConfig,
        pair_key: &str,
        src_caps: &Capabilities,
        dst_caps: &Capabilities,
        active_ops: &mut std::collections::HashMap<String, crate::state::OperationRecord>,
        src_entry: &Entry,
        src_full_raw: &str,
        dst_rel: &RelPath,
        dst_full_rel: &RelPath,
        dst_entry: Option<&Entry>,
    ) -> Result<()> {
        if active_ops.is_empty() || cfg.dry_run {
            return Ok(());
        }
        let session_key = crate::state::compute_session_key(
            &self.src.endpoint_identity(),
            src_full_raw,
            &self.dst.endpoint_identity(),
            dst_full_rel,
        );
        let Some(op) = active_ops.remove(&session_key) else {
            return Ok(());
        };
        if op.session_token.is_some()
            && !matches!(
                op.state,
                crate::state::OperationState::Completing
                    | crate::state::OperationState::NeedsReconciliation
            )
        {
            let _ = self.dst.abort_upload(&op).await;
        }
        if let Some(dst_e) = dst_entry
            && should_persist_baseline(cfg, src_entry, dst_e, src_caps, dst_caps)
        {
            let baseline = make_baseline(pair_key, dst_rel, src_entry, dst_e, &self.clock);
            self.journal
                .commit_verified_transfer(Some(&op.op_id), Some(&baseline), &cfg.job_id, 0)
                .await?;
        } else {
            self.journal.delete_operation(&op.op_id).await?;
        }
        Ok(())
    }

    /// Turn a planned skip into a fresh transfer when an
    /// [`crate::state::OperationState::IntegrityFailed`] marker flags the path: the
    /// destination holds bytes that failed checksum verification, so a size/mtime match
    /// proves nothing, and neither a baseline nor a `move` source delete may trust it.
    pub(super) fn force_transfer_if_integrity_marked(
        &self,
        cfg: &EngineConfig,
        active_ops: &std::collections::HashMap<String, crate::state::OperationRecord>,
        src_entry: &Entry,
        dst_entry: Option<&Entry>,
        dst_rel: &RelPath,
        action: crate::planner::PlannedAction,
    ) -> Result<crate::planner::PlannedAction> {
        use crate::planner::{PlannedAction, PlannedTransfer};
        if !matches!(action, PlannedAction::Skip)
            || src_entry.kind != EntryKind::File
            || active_ops.is_empty()
        {
            return Ok(action);
        }
        let src_bp = BackendPath::join_prefixed(
            &cfg.src_prefix,
            src_entry.raw_path(),
            &src_entry.nfc_path,
            src_entry.node_id.clone(),
            Some(EntryKind::File),
        )?;
        let dst_full_rel = join_prefix(&cfg.dst_prefix, dst_rel)?;
        let session_key = crate::state::compute_session_key(
            &self.src.endpoint_identity(),
            src_bp.raw_path(),
            &self.dst.endpoint_identity(),
            &dst_full_rel,
        );
        let marked = active_ops
            .get(&crate::state::integrity_marker_key(&session_key))
            .is_some_and(|m| m.state == crate::state::OperationState::IntegrityFailed);
        if !marked {
            return Ok(action);
        }
        tracing::warn!(path = %dst_rel, "destination failed checksum verification earlier; re-transferring instead of skipping");
        let precondition = match dst_entry {
            Some(d) => crate::state::DstPrecondition::Existing {
                node_id: d.node_id.clone(),
                etag: d.etag.clone(),
                mtime_ns: d.mtime_ns,
                size: d.size,
            },
            None => crate::state::DstPrecondition::Any,
        };
        Ok(PlannedAction::Transfer(Box::new(PlannedTransfer {
            src: src_entry.clone(),
            dst_path: dst_rel.clone(),
            existing_dst_node_id: dst_entry.and_then(|d| d.node_id.clone()),
            precondition,
            needs_checksum_verify: false,
            replace_dst_dir: None,
        })))
    }

    /// Crash-recovery guard for destinations that defer durability (`LocalBackend` with
    /// `FsyncMode::Batch`): never trust a listing match for a file that still has a
    /// `Completing` operation left over from an earlier run.
    ///
    /// The durability fence only retires an operation after the destination flush that
    /// covered the file's data, so a leftover `Completing` operation means the file may have
    /// been renamed into place without its data reaching stable storage. After a power loss
    /// some filesystems keep the size and mtime but not the contents, which the planner's
    /// size + mtime comparison cannot see. Such a `Skip` is only kept when a content hash
    /// common to both sides matches; otherwise the operation is dropped and the file is
    /// transferred again over the existing destination. Hashing runs at most once per
    /// leftover operation, i.e. only after a crash.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn distrust_unflushed_skip(
        &self,
        cfg: &EngineConfig,
        src_caps: &Capabilities,
        dst_caps: &Capabilities,
        active_ops: &mut std::collections::HashMap<String, crate::state::OperationRecord>,
        src_entry: &Entry,
        dst_rel: &RelPath,
        dst_entry: Option<&Entry>,
        action: crate::planner::PlannedAction,
    ) -> Result<crate::planner::PlannedAction> {
        use crate::planner::{PlannedAction, PlannedTransfer};
        if !matches!(action, PlannedAction::Skip)
            || active_ops.is_empty()
            || cfg.dry_run
            || src_entry.kind != EntryKind::File
            || !self.dst.defers_durable_writes()
        {
            return Ok(action);
        }
        let Some(dst_e) = dst_entry.filter(|d| d.kind == EntryKind::File) else {
            return Ok(action);
        };
        let src_bp = BackendPath::join_prefixed(
            &cfg.src_prefix,
            src_entry.raw_path(),
            &src_entry.nfc_path,
            src_entry.node_id.clone(),
            Some(EntryKind::File),
        )?;
        let dst_full_rel = join_prefix(&cfg.dst_prefix, dst_rel)?;
        let session_key = crate::state::compute_session_key(
            &self.src.endpoint_identity(),
            src_bp.raw_path(),
            &self.dst.endpoint_identity(),
            &dst_full_rel,
        );
        let leftover_completing = active_ops.get(&session_key).is_some_and(|op| {
            matches!(
                op.state,
                crate::state::OperationState::Completing
                    | crate::state::OperationState::NeedsReconciliation
            )
        });
        if !leftover_completing {
            return Ok(action);
        }
        let dst_bp = BackendPath::join_prefixed(
            &cfg.dst_prefix,
            dst_e.raw_path(),
            &dst_e.nfc_path,
            dst_e.node_id.clone(),
            Some(EntryKind::File),
        )?;
        if content_matches_by_common_hash(
            &self.src, &self.dst, src_caps, dst_caps, &src_bp, &dst_bp,
        )
        .await
        {
            return Ok(action);
        }
        tracing::warn!(
            path = %src_entry.nfc_path,
            "destination file from an interrupted run is not verifiably intact; transferring it again"
        );
        if let Some(op) = active_ops.remove(&session_key) {
            self.journal.delete_operation(&op.op_id).await?;
        }
        Ok(PlannedAction::Transfer(Box::new(PlannedTransfer {
            src: src_entry.clone(),
            dst_path: dst_rel.clone(),
            existing_dst_node_id: dst_e.node_id.clone(),
            precondition: crate::state::DstPrecondition::Existing {
                node_id: dst_e.node_id.clone(),
                etag: dst_e.etag.clone(),
                mtime_ns: dst_e.mtime_ns,
                size: dst_e.size,
            },
            needs_checksum_verify: false,
            replace_dst_dir: None,
        })))
    }

    /// Handle a planning-level `PlannedAction::Skip` for a regular file across `run`,
    /// `run_single_file`, and `run_file_list`, keeping `files_skipped`, `sources_deleted`,
    /// `errors`, `error_details`, `file_results`, `TransferProgress`, and `EventSink`
    /// consistent with worker-level skips.
    async fn handle_planned_file_skip(
        &self,
        plan: &run::PlanCtx<'_>,
        src_entry: &Entry,
        src_bp: &BackendPath,
        result_path: &str,
        dst_entry: Option<&Entry>,
        report: &mut RunReport,
    ) {
        let cfg = plan.cfg;
        let emitter = plan.emitter;
        if src_entry.kind == EntryKind::Symlink {
            // Not followed and never transferred, so a `move` must not delete it either.
            self.record_symlink_skip(report);
            return;
        }
        if cfg.delete_source_after_transfer {
            if cfg.dry_run {
                report.files_skipped += 1;
                report.sources_deleted += 1;
                if let Some(p) = &self.progress {
                    p.add_planned_skip();
                    p.inc_sources_deleted();
                }
                push_file_result(
                    &mut report.file_results,
                    &mut report.file_results_truncated,
                    Some(emitter),
                    FileTransferResult::skipped(result_path, true),
                );
                return;
            }

            let expected_ver = SourceVersion::from_entry(src_entry);
            let del_res = verify_and_delete_skipped_move_source(
                &self.src,
                &self.dst,
                &cfg.dst_prefix,
                src_bp,
                dst_entry,
                &expected_ver,
            )
            .await;
            record_move_skip_outcome(
                self.progress.as_ref(),
                result_path,
                src_bp,
                del_res,
                emitter,
                report,
            );
        } else {
            report.files_skipped += 1;
            if let Some(p) = &self.progress {
                p.add_planned_skip();
            }
            push_file_result(
                &mut report.file_results,
                &mut report.file_results_truncated,
                Some(emitter),
                FileTransferResult::skipped(result_path, false),
            );
        }
    }

    /// Dry run of a `--force-type-replace` replacement of the destination directory `dir`
    /// (at `dst_path`): report everything under it and the directory itself as deletions,
    /// in the order the real replacement removes them (files, then directories deepest
    /// first, then `dst_path`). The delete phase skips this subtree, so each entry is
    /// reported once. A listing error is a run error; the directory is still reported.
    pub(super) async fn record_planned_replacement(
        &self,
        cfg: &EngineConfig,
        dst_path: &RelPath,
        dir: &BackendPath,
        emitter: &JobEventEmitter,
        report: &mut RunReport,
    ) -> Result<()> {
        let full = BackendPath::join_prefixed(
            &cfg.dst_prefix,
            dir.raw_path(),
            &dir.nfc_path,
            dir.node_id.clone(),
            Some(EntryKind::Directory),
        )?;
        let listed: Result<Vec<RelPath>> = async {
            let mut entries = match self
                .dst
                .list_with_options(&full.nfc_path, &ListOptions::recursive())
                .await
            {
                Ok(s) => s,
                Err(e) if e.kind == ErrorKind::NotFound => return Ok(Vec::new()),
                Err(e) => return Err(e),
            };
            let mut dirs = Vec::new();
            while let Some(item) = entries.next().await {
                let entry = item?;
                if entry.nfc_path == full.nfc_path {
                    continue;
                }
                let rel = strip_rel_prefix(&entry.nfc_path, &cfg.dst_prefix)
                    .unwrap_or_else(|| entry.nfc_path.clone());
                if entry.kind == EntryKind::Directory {
                    dirs.push(rel);
                } else {
                    report.record_deleted(Some(emitter), rel.as_str(), entry.kind, true);
                }
            }
            Ok(dirs)
        }
        .await;
        match listed {
            Ok(mut dirs) => {
                dirs.sort_by_key(|d| std::cmp::Reverse(d.segments().count()));
                for d in dirs {
                    report.record_deleted(Some(emitter), d.as_str(), EntryKind::Directory, true);
                }
            }
            Err(e) => {
                if let Some(p) = &self.progress {
                    p.inc_errors();
                }
                let msg = format!("list `{dst_path}` to plan its replacement: {e}");
                let info = TransferErrorInfo::from_error_with_message(
                    Some(dst_path.as_str().to_string()),
                    &e,
                    msg,
                );
                emitter.emit_error(info.clone());
                report.push_error(info);
            }
        }
        report.record_deleted(Some(emitter), dst_path.as_str(), EntryKind::Directory, true);
        Ok(())
    }

    /// Count a source symlink that is skipped because links are not followed (no
    /// `--copy-links`). Kept apart from [`RunReport::files_skipped`] (unchanged files).
    pub(super) fn record_symlink_skip(&self, report: &mut RunReport) {
        report.symlinks_skipped += 1;
        if let Some(p) = &self.progress {
            p.add_planned_skip();
        }
    }

    /// Observe one side of the pair into `index`.
    ///
    /// Path-based filter rules apply here. Entry-attribute rules (`--min/max-size`,
    /// `--min/max-age`) apply after pairing ([`safety::admit_source_entry`],
    /// [`safety::plan_dst_only`]), so a source entry that fails them still shields its
    /// destination counterpart from deletion. On the destination side, a missing root lists
    /// as empty (C1), and every entry the filter excludes, including subtrees pruned by a
    /// directory rule, protects its ancestor directories.
    async fn observe_side(
        &self,
        backend: &Arc<dyn StorageBackend>,
        prefix: &RelPath,
        cfg: &EngineConfig,
        scan_started_ns: i64,
        is_src: bool,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> (bool, u64, Vec<TransferErrorInfo>, ProtectedDirs) {
        let filter = &cfg.filter;
        let mut errors = Vec::new();
        let mut complete = true;
        let mut files_observed = 0u64;
        let mut protected_dirs = ProtectedDirs::default();
        let pruned_dst_dirs = safety::PrunedDirSink::default();
        let stream_res = if is_src {
            let list_opts = ListOptions::recursive()
                .with_prefer_full_sync(mode_prefers_full_sync(cfg.mode))
                .with_filter_pruning(filter, prefix);
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => {
                    return (false, 0, errors, protected_dirs);
                }
                res = backend.list_with_options(prefix, &list_opts) => res,
            }
        } else {
            let list_opts =
                pruned_dst_dirs.list_options(filter, prefix, mode_prefers_full_sync(cfg.mode));
            tokio::select! {
                biased;
                () = self.cancel.cancelled() => {
                    return (false, 0, errors, protected_dirs);
                }
                res = safety::list_dst_root(backend, prefix, &list_opts) => res,
            }
        };
        let stream = match stream_res {
            Ok(s) => s,
            Err(e) => {
                errors.push(TransferErrorInfo::from_error_with_message(
                    None,
                    &e,
                    format!("list `{}` failed: {e}", backend.name()),
                ));
                return (false, 0, errors, protected_dirs);
            }
        };

        let mut stream = stream;
        let mut batch = Vec::with_capacity(OBSERVE_BATCH_SIZE);
        let cancelled = self.cancel.cancelled();
        tokio::pin!(cancelled);
        loop {
            let item = tokio::select! {
                biased;
                () = &mut cancelled => {
                    complete = false;
                    break;
                }
                next = stream.next() => match next {
                    Some(item) => item,
                    None => break,
                },
            };
            match item {
                Ok(entry) => {
                    let Some(entry) = relative_to_prefix(entry, prefix) else {
                        continue;
                    };
                    let admitted = if is_src {
                        filter.matches_entry_path(&entry)
                    } else {
                        safety::admit_dst_entry(filter, &entry, &mut protected_dirs)
                    };
                    if !admitted {
                        continue;
                    }
                    if safety::is_observed_dst_file(filter, &entry, scan_started_ns) {
                        files_observed += 1;
                    }
                    batch.push(entry);
                    if batch.len() >= OBSERVE_BATCH_SIZE {
                        let to_flush =
                            std::mem::replace(&mut batch, Vec::with_capacity(OBSERVE_BATCH_SIZE));
                        if let Err(e) = flush_batch(index, is_src, to_flush).await {
                            errors.push(TransferErrorInfo::from_error_with_message(
                                None,
                                &e,
                                format!("sync index insert failed: {e}"),
                            ));
                            complete = false;
                            break;
                        }
                    }
                }
                Err(e) => {
                    complete = false;
                    if errors.len() < MAX_REPORT_ERRORS {
                        errors.push(TransferErrorInfo::from_error_with_message(
                            None,
                            &e,
                            format!("observe `{}` error: {e}", backend.name()),
                        ));
                    }
                }
            }
        }
        if !batch.is_empty()
            && let Err(e) = flush_batch(index, is_src, batch).await
        {
            errors.push(TransferErrorInfo::from_error_with_message(
                None,
                &e,
                format!("sync index flush failed: {e}"),
            ));
            complete = false;
        }
        protected_dirs.absorb(pruned_dst_dirs.take());
        (complete, files_observed, errors, protected_dirs)
    }

    /// D3 for `--files-from`: listed paths are `stat`ed one by one, and a missing source root
    /// makes every `stat` report "not found", which would otherwise look like a run with
    /// nothing to do. Called once a listed path turns out to be missing; returns the error
    /// when the source root itself does not exist.
    pub(super) async fn missing_source_root(&self, src_prefix: &RelPath) -> Option<Error> {
        let err = match self.src.list_stream(src_prefix, false).await {
            Err(e) => e,
            Ok(mut entries) => match entries.next().await {
                Some(Err(e)) => e,
                _ => return None,
            },
        };
        (err.kind == ErrorKind::NotFound).then(|| {
            Error::not_found(format!(
                "source root `{}` on `{}` does not exist: {err}",
                src_prefix,
                self.src.name()
            ))
        })
    }

    /// Direct-stat (`--no-traverse`) observation for `--files-from` lists: stats ONLY
    /// the explicitly listed relative paths on source & destination without crawling
    /// either directory tree (avoiding in-progress sibling files like `.flv` locally
    /// and avoiding remote `files.list` / `changes.list` calls on Google Drive).
    pub(in crate::engine) async fn observe_files_from(
        &self,
        cfg: &EngineConfig,
        listed: &[RelPath],
        scan_started_ns: i64,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> run::IndexObservation {
        let mut src_ok = true;
        let mut dst_ok = true;
        // A failed `stat` keeps its path out of the index on both sides; a failed index
        // write leaves source rows without their destination rows.
        let mut dst_index_ok = true;
        let mut dst_files_observed = 0u64;
        let mut src_errs = Vec::new();
        let mut dst_errs = Vec::new();
        let mut src_batch = Vec::with_capacity(listed.len().min(OBSERVE_BATCH_SIZE));
        let mut dst_batch = Vec::with_capacity(listed.len().min(OBSERVE_BATCH_SIZE));

        let max_stat = if self.src.capabilities().io_profile.local_filesystem
            && self.dst.capabilities().io_profile.local_filesystem
        {
            16
        } else {
            64
        };
        let mut stream = futures::stream::iter(listed.iter().cloned())
            .map(|rel| {
                stat_listed_for_index(
                    self.src.clone(),
                    self.dst.clone(),
                    cfg.src_prefix.clone(),
                    cfg.dst_prefix.clone(),
                    self.cancel.clone(),
                    rel,
                )
            })
            .buffer_unordered(cfg.transfers.clamp(1, max_stat));

        let mut any_src_missing = false;
        while let Some(path) = stream.next().await {
            any_src_missing |= path.src_missing;
            if self.cancel.is_cancelled() {
                src_ok = false;
                dst_ok = false;
                break;
            }
            if let Some(e) = path.src_err {
                src_ok = false;
                if src_errs.len() < MAX_REPORT_ERRORS {
                    src_errs.push(e);
                }
                continue;
            }
            if let Some(e) = path.dst_err {
                dst_ok = false;
                if dst_errs.len() < MAX_REPORT_ERRORS {
                    dst_errs.push(e);
                }
                continue;
            }
            if let Some(se) = path.src
                && cfg.filter.matches_entry(&se, scan_started_ns)
            {
                src_batch.push(se);
                if let Some(de) = path.dst {
                    if de.kind == EntryKind::File {
                        dst_files_observed += 1;
                    }
                    dst_batch.push(de);
                }
                if src_batch.len() >= OBSERVE_BATCH_SIZE {
                    let sb =
                        std::mem::replace(&mut src_batch, Vec::with_capacity(OBSERVE_BATCH_SIZE));
                    if let Err(e) = index.insert_src_batch(sb).await {
                        src_ok = false;
                        src_errs.push(index_write_error(&e, "insert"));
                        break;
                    }
                }
                if dst_batch.len() >= OBSERVE_BATCH_SIZE {
                    let db =
                        std::mem::replace(&mut dst_batch, Vec::with_capacity(OBSERVE_BATCH_SIZE));
                    if let Err(e) = index.insert_dst_batch(db).await {
                        dst_ok = false;
                        dst_index_ok = false;
                        dst_errs.push(index_write_error(&e, "insert"));
                        break;
                    }
                }
            }
        }

        if !src_batch.is_empty()
            && let Err(e) = index.insert_src_batch(src_batch).await
        {
            src_ok = false;
            src_errs.push(index_write_error(&e, "flush"));
        }
        if !dst_batch.is_empty()
            && let Err(e) = index.insert_dst_batch(dst_batch).await
        {
            dst_ok = false;
            dst_index_ok = false;
            dst_errs.push(index_write_error(&e, "flush"));
        }
        if any_src_missing
            && src_ok
            && let Some(e) = self.missing_source_root(&cfg.src_prefix).await
        {
            src_ok = false;
            src_errs.push(TransferErrorInfo::from_error(None, &e));
        }

        run::IndexObservation {
            src_ok,
            src_errs,
            dst_ok,
            dst_errs,
            dst_known: dst_index_ok,
            observed_dst_files: dst_files_observed,
            protected_dst_dirs: ProtectedDirs::default(),
        }
    }
}

/// A failed write of observed entries into the run's index (`what`: `insert` or `flush`).
fn index_write_error(err: &Error, what: &str) -> TransferErrorInfo {
    TransferErrorInfo::from_error_with_message(
        None,
        err,
        format!("sync index {what} failed: {err}"),
    )
}

/// One `--files-from` path `stat`ed for the index (`--no-traverse`).
struct ListedForIndex {
    src: Option<Entry>,
    dst: Option<Entry>,
    src_err: Option<TransferErrorInfo>,
    dst_err: Option<TransferErrorInfo>,
    /// The source does not exist (skipped, unless the whole source root is missing).
    src_missing: bool,
}

impl ListedForIndex {
    const NOTHING: Self = Self {
        src: None,
        dst: None,
        src_err: None,
        dst_err: None,
        src_missing: false,
    };
}

/// `stat` one `--files-from` path on both sides for [`TransferEngine::observe_files_from`].
async fn stat_listed_for_index(
    src: Arc<dyn StorageBackend>,
    dst: Arc<dyn StorageBackend>,
    src_prefix: RelPath,
    dst_prefix: RelPath,
    cancel: CancelFlag,
    rel: RelPath,
) -> ListedForIndex {
    if cancel.is_cancelled() {
        return ListedForIndex::NOTHING;
    }
    let rel_str = rel.as_str().to_string();
    let src_bp = match join_prefix(&src_prefix, &rel) {
        Ok(p) => BackendPath::from_rel(p),
        Err(e) => {
            return ListedForIndex {
                src_err: Some(TransferErrorInfo::from_error(Some(rel_str), &e)),
                ..ListedForIndex::NOTHING
            };
        }
    };
    let src_entry = match src.stat(&src_bp).await {
        Ok(Some(e)) => rebase_stat_entry(e, &rel, &src_prefix),
        Ok(None) => {
            // Missing source file (e.g. already moved & deleted on an earlier
            // partial-failure run): skip cleanly, unless the whole source root
            // is missing (checked once after the scan).
            return ListedForIndex {
                src_missing: true,
                ..ListedForIndex::NOTHING
            };
        }
        Err(e) => {
            let msg = format!("stat source `{}` failed: {e}", src_bp.nfc_path);
            return ListedForIndex {
                src_err: Some(TransferErrorInfo::from_error_with_message(
                    Some(rel_str),
                    &e,
                    msg,
                )),
                ..ListedForIndex::NOTHING
            };
        }
    };
    let with_src = ListedForIndex {
        src: Some(src_entry),
        ..ListedForIndex::NOTHING
    };
    if cancel.is_cancelled() {
        return with_src;
    }
    let dst_bp = match join_prefix(&dst_prefix, &rel) {
        Ok(p) => BackendPath::from_rel(p),
        Err(e) => {
            return ListedForIndex {
                dst_err: Some(TransferErrorInfo::from_error(Some(rel_str), &e)),
                ..with_src
            };
        }
    };
    match dst.stat(&dst_bp).await {
        Ok(Some(de)) => ListedForIndex {
            dst: Some(rebase_stat_entry(de, &rel, &dst_prefix)),
            ..with_src
        },
        Ok(None) => with_src,
        Err(e) => {
            let msg = format!("stat destination `{}` failed: {e}", dst_bp.nfc_path);
            ListedForIndex {
                dst_err: Some(TransferErrorInfo::from_error_with_message(
                    Some(rel_str),
                    &e,
                    msg,
                )),
                ..with_src
            }
        }
    }
}

/// Whether `src_path` and `dst_path` hold the same bytes according to the strongest hash
/// both backends compute. `false` when there is no common hash or either side fails to
/// produce one.
///
/// This is the only evidence that makes a destination file left by a crash on a backend
/// that defers durability ([`StorageBackend::defers_durable_writes`]) trustworthy: a power
/// loss can keep its size, mtime and identity while dropping its data.
pub(crate) async fn content_matches_by_common_hash(
    src: &Arc<dyn StorageBackend>,
    dst: &Arc<dyn StorageBackend>,
    src_caps: &Capabilities,
    dst_caps: &Capabilities,
    src_path: &BackendPath,
    dst_path: &BackendPath,
) -> bool {
    let Some(kind) = src_caps.best_common_hash(dst_caps) else {
        return false;
    };
    let (s, d) = tokio::join!(
        src.compute_hash(src_path, kind),
        dst.compute_hash(dst_path, kind)
    );
    matches!((s, d), (Ok(Some(a)), Ok(Some(b))) if a.hex.eq_ignore_ascii_case(&b.hex))
}

pub(crate) fn validate_max_delete_percent(pct: Option<f64>) -> Result<()> {
    if let Some(p) = pct
        && (!p.is_finite() || !(0.0..=100.0).contains(&p))
    {
        return Err(Error::config(format!(
            "max_delete_percent must be between 0.0 and 100.0 (got {p})"
        )));
    }
    Ok(())
}

async fn flush_batch(
    index: &Arc<dyn SyncDiffIndex>,
    is_src: bool,
    batch: Vec<Entry>,
) -> Result<()> {
    if is_src {
        index.insert_src_batch(batch).await
    } else {
        index.insert_dst_batch(batch).await
    }
}

async fn verify_source_unchanged(
    src: &Arc<dyn StorageBackend>,
    src_path: &BackendPath,
    expected: &SourceVersion,
) -> Result<()> {
    let Some(now) = src.stat(src_path).await? else {
        return Err(Error::source_mutated(format!(
            "source `{}` disappeared during transfer",
            src_path.raw_path()
        )));
    };
    let cur = SourceVersion::from_entry(&now);
    if cur != *expected {
        return Err(Error::source_mutated(format!(
            "source `{}` mutated during transfer (expected {:?}, observed {:?})",
            src_path.raw_path(),
            expected,
            cur
        )));
    }
    Ok(())
}

pub(crate) fn is_retryable(e: &Error) -> bool {
    !e.retries_exhausted && matches!(e.retry, RetryClass::Retryable | RetryClass::Throttled)
}

pub(crate) fn compute_backoff_delay(
    err: &Error,
    attempt: u32,
    base_delay: Duration,
    max_retry_delay: Duration,
    jitter: &BackoffJitter,
) -> Duration {
    if let Some(ra) = err.retry_after {
        return ra.min(max_retry_delay);
    }
    let shift = attempt.saturating_sub(1);
    let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
    let ceiling = base_delay.saturating_mul(mult).min(max_retry_delay);
    let max_ns = ceiling.as_nanos().min(u128::from(u64::MAX)) as u64;
    if max_ns == 0 {
        return Duration::ZERO;
    }
    let sample_ns = if max_ns == u64::MAX {
        jitter.next_u64()
    } else {
        let span = u128::from(max_ns) + 1;
        ((u128::from(jitter.next_u64()) * span) >> 64) as u64
    };
    Duration::from_nanos(sample_ns)
}

async fn backoff_sleep(
    err: &Error,
    attempt: u32,
    base_delay: Duration,
    max_retry_delay: Duration,
    jitter: &BackoffJitter,
    clock: &Arc<dyn Clock>,
    cancel: &CancelFlag,
) -> Result<()> {
    let delay = compute_backoff_delay(err, attempt, base_delay, max_retry_delay, jitter);
    if cancel.is_cancelled() {
        return Err(Error::cancelled("cancelled during retry backoff"));
    }
    if !delay.is_zero() {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                return Err(Error::cancelled("cancelled during retry backoff"));
            }
            () = clock.sleep(delay) => {}
        }
    }
    if cancel.is_cancelled() {
        return Err(Error::cancelled("cancelled during retry backoff"));
    }
    Ok(())
}

pub(super) struct PlannedMoveSkip {
    pub(super) src_bp: BackendPath,
    pub(super) dst_entry: Box<Entry>,
    pub(super) result_path: Box<str>,
    pub(super) expected_ver: SourceVersion,
    pub(super) wire_key: Option<String>,
}

/// Record the outcome of one planned `move` skip (verify + delete of the source).
/// Returns `true` when the source was deleted.
pub(super) fn record_move_skip_outcome(
    progress: Option<&Arc<TransferProgress>>,
    result_path: &str,
    src_bp: &BackendPath,
    del_res: Result<()>,
    emitter: &JobEventEmitter,
    report: &mut RunReport,
) -> bool {
    match del_res {
        Ok(()) => {
            report.files_skipped += 1;
            report.sources_deleted += 1;
            if let Some(p) = progress {
                p.add_planned_skip();
                p.inc_sources_deleted();
            }
            push_file_result(
                &mut report.file_results,
                &mut report.file_results_truncated,
                Some(emitter),
                FileTransferResult::skipped(result_path, true),
            );
            true
        }
        Err(e) => {
            if let Some(p) = progress {
                p.add_planned_error();
            }
            let msg = format!("delete moved source `{}`: {e}", src_bp.nfc_path);
            let info = TransferErrorInfo::from_error_with_message(
                Some(result_path.to_string()),
                &e,
                msg.clone(),
            );
            report.push_error(info);
            push_file_result(
                &mut report.file_results,
                &mut report.file_results_truncated,
                Some(emitter),
                FileTransferResult::failed_with_message(result_path, &e, msg),
            );
            false
        }
    }
}

async fn verify_and_delete_skipped_move_source(
    src: &Arc<dyn StorageBackend>,
    dst: &Arc<dyn StorageBackend>,
    dst_prefix: &RelPath,
    src_bp: &BackendPath,
    dst_entry: Option<&Entry>,
    expected_ver: &SourceVersion,
) -> Result<()> {
    let expected = dst_entry.ok_or_else(|| Error::conflict("move skip has no destination"))?;
    let dst_sync_bp = task::dst_entry_path(dst_prefix, expected)?;
    dst.sync_durable_file(&dst_sync_bp).await?;
    // The destination may have vanished or been replaced since listing or hashing.
    let current = dst.stat(&dst_sync_bp).await?.ok_or_else(|| {
        Error::conflict(format!(
            "move destination `{}` disappeared",
            dst_sync_bp.raw_path()
        ))
    })?;
    if current.kind != EntryKind::File
        || current.size != expected.size
        || current.mtime_ns != expected.mtime_ns
        || (expected.node_id.is_some() && expected.node_id != current.node_id)
        || (expected.etag.is_some() && expected.etag != current.etag)
        || (expected.ctime_ns.is_some() && expected.ctime_ns != current.ctime_ns)
    {
        return Err(Error::conflict(format!(
            "move destination `{}` changed",
            dst_sync_bp.raw_path()
        )));
    }
    verify_committed_checksum(expected, &current)?;
    verify_source_unchanged(src, src_bp, expected_ver).await?;
    src.delete(src_bp).await
}

pub(super) fn has_comparable_full_checksums(src: &Entry, dst: &Entry) -> bool {
    matches!(
        (&src.checksum, &dst.checksum),
        (Some(sh), Some(dh))
            if sh.kind == dh.kind
                && !sh.hex.contains('-')
                && !dh.hex.contains('-')
    )
}

/// End-to-end post-commit checksum verification (C3): whenever both the source entry and
/// the provider's committed destination entry carry comparable full-object (non-multipart)
/// checksums of the same [`crate::types::HashKind`], reject any mismatch loudly before
/// persisting a baseline or deleting a moved source. Mismatches are reported as
/// [`Error::integrity`] so they are never reconciled into success.
pub(super) fn verify_committed_checksum(src: &Entry, dst: &Entry) -> Result<()> {
    if let (Some(sh), Some(dh)) = (&src.checksum, &dst.checksum)
        && has_comparable_full_checksums(src, dst)
        && !sh.hex.eq_ignore_ascii_case(&dh.hex)
    {
        return Err(Error::integrity(format!(
            "end-to-end checksum mismatch for `{}` ({:?}: source {} != destination {})",
            src.nfc_path, sh.kind, sh.hex, dh.hex
        )));
    }
    Ok(())
}

/// Decide whether a verified transfer needs a durable `sync_baseline` row.
///
/// In `BaselineMode::Auto` (default):
/// - `move` NEVER writes a baseline (the source is deleted after verification).
/// - Transfers whose destination preserves mtime (`dst_caps.can_set_mtime`) skip baselines.
/// - Transfers where both source and committed destination already carry matching
///   non-multipart full-object checksums (e.g., single-part S3 -> S3 MD5 ETags) skip
///   baselines because incremental re-runs compare live hashes directly in O(1).
/// - All other transfers (e.g., `local -> S3`, or multipart S3 objects whose composite
///   ETag cannot be matched without re-hashing) persist a baseline row.
pub(super) fn should_persist_baseline(
    cfg: &EngineConfig,
    src: &Entry,
    committed_dst: &Entry,
    _src_caps: &Capabilities,
    dst_caps: &Capabilities,
) -> bool {
    if cfg.delete_source_after_transfer || matches!(cfg.mode, JobMode::Move) {
        return false;
    }
    match cfg.baseline_mode {
        BaselineMode::None => false,
        BaselineMode::All => true,
        BaselineMode::Auto => {
            if dst_caps.can_set_mtime {
                return false;
            }
            if let (Some(sh), Some(dh)) = (&src.checksum, &committed_dst.checksum)
                && sh.kind == dh.kind
                && !sh.hex.contains('-')
                && !dh.hex.contains('-')
                && sh.hex.eq_ignore_ascii_case(&dh.hex)
            {
                return false;
            }
            true
        }
    }
}

/// Decide whether planning a `(src, dst)` file pair requires querying `sync_baseline`.
pub(super) fn needs_baseline_lookup(
    cfg: &EngineConfig,
    src: &Entry,
    dst: &Entry,
    dst_caps: &Capabilities,
    mtime_tolerance_ns: i64,
    scan_started_ns: i64,
) -> bool {
    if cfg.require_content_match() || cfg.baseline_mode == BaselineMode::None {
        return false;
    }
    if src.kind != EntryKind::File || dst.kind != EntryKind::File || src.size != dst.size {
        return false;
    }
    if has_comparable_full_checksums(src, dst) {
        return false;
    }
    let tol = u64::try_from(mtime_tolerance_ns).unwrap_or(0);
    let src_racily_clean = scan_started_ns.abs_diff(src.mtime_ns) <= tol;
    !(dst_caps.can_set_mtime && !src_racily_clean && src.mtime_ns.abs_diff(dst.mtime_ns) <= tol)
}

fn make_baseline(
    pair_key: &str,
    rel: &RelPath,
    src: &Entry,
    dst: &Entry,
    clock: &Arc<dyn Clock>,
) -> BaselineRecord {
    let (hash_kind, hash_hex) = match (&dst.checksum, &src.checksum) {
        (Some(c), _) | (None, Some(c)) => (Some(c.kind), Some(c.hex.clone())),
        (None, None) => (None, None),
    };
    BaselineRecord {
        pair_key: pair_key.to_string(),
        nfc_path: rel.clone(),
        kind: EntryKind::File,
        src_node_id: src.node_id.clone(),
        dst_node_id: dst.node_id.clone(),
        size: dst.size,
        src_mtime_ns: src.mtime_ns,
        dst_mtime_ns: dst.mtime_ns,
        dst_etag: dst.etag.clone(),
        hash_kind,
        hash_hex,
        updated_at: clock.now_unix_secs(),
    }
}

fn generate_op_id(clock: &Arc<dyn Clock>, session_key: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = clock.now_unix_nanos();
    let short_key = &session_key[..12.min(session_key.len())];
    format!("op-{ts:x}-{seq:x}-{short_key}")
}

pub(crate) fn join_prefix(prefix: &RelPath, rel: &RelPath) -> Result<RelPath> {
    Ok(prefix.join_path(rel))
}

pub(crate) fn strip_rel_prefix(path: &RelPath, prefix: &RelPath) -> Option<RelPath> {
    path.strip_prefix(prefix)
}

/// Make a listed `entry` relative to the listing `prefix` (its NFC path, and its raw path
/// when that has the prefix too). `None` for the prefix itself or an entry outside it.
pub(super) fn relative_to_prefix(mut entry: Entry, prefix: &RelPath) -> Option<Entry> {
    if !prefix.is_root() {
        let old_raw = entry.raw_path.take();
        entry.nfc_path = strip_rel_prefix(&entry.nfc_path, prefix)?;
        if let Some(raw_full) = old_raw
            && let Some(raw_rel) = strip_raw_prefix(&raw_full, prefix.as_str())
        {
            entry.set_raw_path(&raw_rel);
        }
    }
    (!entry.nfc_path.is_root()).then_some(entry)
}

/// Make an entry `stat`ed at `prefix`/`rel` relative to the sync root: its NFC path becomes
/// `rel` and its raw path loses the prefix.
pub(super) fn rebase_stat_entry(mut entry: Entry, rel: &RelPath, prefix: &RelPath) -> Entry {
    let old_raw = entry.raw_path.take();
    entry.nfc_path = rel.clone();
    if let Some(raw_full) = old_raw {
        if prefix.is_root() {
            entry.set_raw_path(&raw_full);
        } else if let Some(raw_rel) = strip_raw_prefix(&raw_full, prefix.as_str()) {
            entry.set_raw_path(&raw_rel);
        }
    }
    entry
}

pub(crate) fn strip_raw_prefix(raw: &str, prefix: &str) -> Option<String> {
    if prefix.is_empty() {
        return Some(raw.to_string());
    }
    if raw == prefix {
        return Some(String::new());
    }
    raw.strip_prefix(prefix)
        .and_then(|r| r.strip_prefix('/'))
        .map(str::to_string)
}

/// Compute a deterministic pair key from two backend identities and their active sub-prefixes.
pub(crate) fn make_prefixed_pair_key(
    src_endpoint: &str,
    src_prefix: &RelPath,
    dst_endpoint: &str,
    dst_prefix: &RelPath,
) -> String {
    let format_ep = |ep: &str, prefix: &RelPath| -> String {
        if prefix.is_root() {
            ep.to_string()
        } else {
            format!("{}/{}", ep.trim_end_matches('/'), prefix)
        }
    };
    crate::state::compute_pair_key(
        &format_ep(src_endpoint, src_prefix),
        &format_ep(dst_endpoint, dst_prefix),
    )
}

pub(crate) fn check_backend_roots(
    src: &dyn StorageBackend,
    src_prefix: &RelPath,
    dst: &dyn StorageBackend,
    dst_prefix: &RelPath,
    filter: &FilterSet,
) -> Result<()> {
    let src_endpoint = src.endpoint_identity();
    let dst_endpoint = dst.endpoint_identity();
    if src_endpoint == dst_endpoint
        && (!src.capabilities().case_sensitive || !dst.capabilities().case_sensitive)
    {
        let a = src_prefix.fold_key_cow();
        let b = dst_prefix.fold_key_cow();
        if a == b
            || nested_subpath(&b, &a).is_some()
            || (nested_subpath(&a, &b).is_some()
                && nested_subpath(src_prefix.as_str(), dst_prefix.as_str()).is_none())
        {
            return Err(Error::conflict(format!(
                "overlapping roots on a case-insensitive backend: `{src_prefix}` and `{dst_prefix}`"
            )));
        }
    }
    check_overlapping_roots(&src_endpoint, src_prefix, &dst_endpoint, dst_prefix, filter)
}

/// Prevent catastrophic self-overwrites, infinite recursion (`sync /a /a/b`),
/// and destructive parent wipes (`sync /a/b /a`) on overlapping roots
/// (inspired by rclone `TestSyncOverlap` & `TestSyncOverlapWithFilter`).
pub fn check_overlapping_roots(
    src_endpoint: &str,
    src_prefix: &RelPath,
    dst_endpoint: &str,
    dst_prefix: &RelPath,
    filter: &FilterSet,
) -> Result<()> {
    let src_full = normalize_endpoint_path(src_endpoint, src_prefix);
    let dst_full = normalize_endpoint_path(dst_endpoint, dst_prefix);

    let Some((src_scheme, src_path)) = src_full else {
        return Ok(());
    };
    let Some((dst_scheme, dst_path)) = dst_full else {
        return Ok(());
    };
    if src_scheme != dst_scheme {
        return Ok(());
    }

    // Identical root is always fatal overlap.
    if src_path == dst_path {
        return Err(Error::conflict(format!(
            "overlapping source and destination roots: `{src_endpoint}` == `{dst_endpoint}`"
        )));
    }

    // Case 1: destination is nested inside source (e.g. `src=/a`, `dst=/a/sub`).
    // Allowed ONLY if `filter` explicitly prunes that relative subdir in `src`!
    if let Some(rel_in_src) = nested_subpath(&src_path, &dst_path) {
        if let Ok(rel) = RelPath::parse(&rel_in_src)
            && filter.should_prune_dir(&rel)
        {
            return Ok(());
        }
        return Err(Error::conflict(format!(
            "overlapping roots: destination `{dst_endpoint}` is inside source `{src_endpoint}` (exclude `{rel_in_src}/` to allow)"
        )));
    }

    // Case 2: source is nested inside destination (e.g. `src=/a/sub`, `dst=/a`).
    if nested_subpath(&dst_path, &src_path).is_some() {
        return Err(Error::conflict(format!(
            "overlapping roots: source `{src_endpoint}` is inside destination `{dst_endpoint}`"
        )));
    }

    Ok(())
}

fn normalize_endpoint_path(endpoint: &str, prefix: &RelPath) -> Option<(String, String)> {
    let (scheme, rest) = endpoint.split_once("://")?;
    let mut path = rest.replace('\\', "/");
    // Strip Windows verbatim prefix `//?/` if canonicalized.
    if let Some(stripped) = path.strip_prefix("//?/") {
        path = stripped.to_string();
    }
    let path = path.trim_end_matches('/');
    let joined = if prefix.is_root() {
        path.to_string()
    } else if path.is_empty() {
        prefix.as_str().to_string()
    } else {
        format!("{path}/{}", prefix.as_str())
    };
    // On Windows local endpoints, compare paths case-insensitively.
    let norm = if cfg!(windows) && scheme == "local" {
        joined.to_lowercase()
    } else {
        joined
    };
    Some((scheme.to_string(), norm))
}

fn nested_subpath(parent: &str, child: &str) -> Option<String> {
    if parent.is_empty() {
        return if child.is_empty() {
            None
        } else {
            Some(child.to_string())
        };
    }
    child
        .strip_prefix(parent)
        .and_then(|rest| rest.strip_prefix('/'))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests;
