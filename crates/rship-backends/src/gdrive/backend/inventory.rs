//! Google Drive incremental `changes.list` inventory sync and ID-graph projection.

use rship_core::backend::{EntryStream, ListOptions};
use rship_core::clock::Clock;
use rship_core::path::RelPath;
use rship_core::state::{
    BOOTSTRAP_HEARTBEAT_INTERVAL_SECS, BootstrapBegin, DeltaChangeBatch, DeltaCommitOutcome,
    DeltaNodeRecord, DeltaScope, InventoryLockGuard, MetadataCacheMode, delta_scope_lock_key,
};
use rship_core::types::{Entry, EntryKind, NodeId};
use rship_core::{Error, ErrorKind, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedMutexGuard, mpsc};
use tracing::{info, warn};
use unicode_normalization::UnicodeNormalization;

use crate::gdrive::changes::{
    ChangesSyncReport, MAX_SHORTCUT_CHAIN_HOPS, ShortcutTargetKind, decode_shortcut_ref,
    delta_node_to_entry, encode_shortcut_ref, join_raw_seg, project_graph_to_entries,
    shortcut_target_to_entry,
};
use crate::gdrive::query::{
    FOLDER_MIME, SHORTCUT_MIME, is_exportable_workspace_doc, parse_rfc3339_nanos,
};

use super::tree::listing::{
    AncestorNode, BoundedDirTracker, PendingFileShortcut, resolve_and_emit_file_shortcuts,
};
use super::tree::{ChangesPageOutcome, ProbeFileOutcome, RemoteChildrenPage, ResolvedDriveNode};
use super::{DriveChange, DriveFile, GdriveBackend, MAX_ANCESTOR_HOPS};

const INVENTORY_FLUSH_BATCH: usize = 2_000;
const MAX_ANCESTRY_CACHE_ENTRIES: usize = 16_384;
const MAX_CRAWL_CONCURRENCY: usize = 8;
/// Upper bound on `changes.list` pages fetched during a lazy point-operation L1 cursor
/// check (`stat`, `mkdir`, single-file upload/delete) or stale-cache healing step. Larger
/// backlogs fall back directly to live remote resolution + L0 cache instead of stalling.
pub(super) const MAX_POINT_OP_CHANGE_PAGES: usize = 10;
/// Bounded wait for optional cross-process `"sync"` lock coalescing during `catch_up`.
/// If another process still holds the lock after this budget, `catch_up` proceeds without
/// it and relies on token CAS for correctness.
const CATCH_UP_COALESCE_WAIT: Duration = Duration::from_secs(2);
/// Maximum CAS retry attempts in `catch_up` before returning `CatchUpOutcome::NeedsLive`.
const MAX_CATCH_UP_CAS_ATTEMPTS: usize = 3;
/// Short negative-cache backoff when another task/process holds the `"sync"` lock during
/// a point-op L1 validation check.
const POINT_OP_LOCK_BUSY_BACKOFF_MS: i64 = 2_000;
/// Negative-cache backoff after a failed, incomplete, or oversized point-op L1 validation.
const POINT_OP_FAILURE_BACKOFF_MS: i64 = 30_000;

/// Policy controlling an incremental [`GdriveBackend::catch_up`] pass.
#[derive(Debug, Clone, Copy)]
pub(super) struct CatchUpPolicy {
    pub allow_rebuild: bool,
    pub max_pages: Option<usize>,
}

/// Reason why [`GdriveBackend::catch_up`] asked callers to fall back to live remote APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NeedsLiveReason {
    NoToken,
    TokenExpired,
    MemCapExceeded,
    MaxPagesExceeded,
    Overflowed,
    BootstrapBusy,
    CasRetriesExhausted,
}

/// Result of an incremental [`GdriveBackend::catch_up`] pass.
#[derive(Debug)]
pub(super) enum CatchUpOutcome {
    /// Incremental `changes.list` catch-up succeeded (or returned `incomplete_search = true`
    /// without committing so callers can decide how to proceed).
    Fresh(ChangesSyncReport),
    /// A rebuild via leased Shadow Generation bootstrap ran and completed (check
    /// `report.incomplete_search` before serving from the snapshot).
    Rebuilt(ChangesSyncReport),
    /// Callers must stream/resolve live instead of reading from L1.
    NeedsLive(NeedsLiveReason),
}

enum CrawlMovedInOutcome {
    Complete,
    ExceededCap,
}

enum BootstrapCrawlStop {
    Done,
    Overflowed,
    LeaseLost,
}

fn is_validation_fresh(validated_at: Option<i64>, now_secs: i64, ttl_secs: i64) -> bool {
    validated_at.is_some_and(|va| now_secs >= va && now_secs.saturating_sub(va) <= ttl_secs)
}

fn make_bootstrap_lease_owner(clock: &dyn Clock) -> String {
    static OWNER_SEQ: AtomicU64 = AtomicU64::new(1);
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown".to_string());
    let pid = std::process::id();
    let seq = OWNER_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = seq
        .wrapping_mul(6364136223846793005)
        .wrapping_add(clock.now_unix_nanos() as u64);
    format!("{host}:{pid}:{rand:016x}")
}

fn sync_coalesce_poll_delay(attempt: u32, clock: &dyn Clock) -> Duration {
    static JITTER_SEQ: AtomicU64 = AtomicU64::new(1);
    let base_ms: u64 = match attempt {
        0 => 5,
        1 => 10,
        2 => 20,
        3 => 35,
        _ => 40,
    };
    let seq = JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let mix = seq
        .wrapping_mul(6364136223846793005)
        .wrapping_add(u64::from(std::process::id()))
        .wrapping_add(clock.now_unix_nanos() as u64);
    let jitter_ms = (mix >> 32) % 11;
    Duration::from_millis((base_ms + jitter_ms).min(50))
}

impl GdriveBackend {
    /// Returns `true` when this scope previously overflowed `max_inventory_nodes`
    /// and is still inside its `overflow_cooldown_secs` window.
    pub(super) async fn is_in_overflow_cooldown(&self, scope: &DeltaScope) -> bool {
        let Ok(Some(overflowed_at)) = self.inner.inventory.get_overflowed_at(scope).await else {
            return false;
        };
        let now = self.inner.clock.now_unix_secs();
        let cooldown = self.inner.cfg.overflow_cooldown_secs.max(0);
        now >= overflowed_at && now.saturating_sub(overflowed_at) < cooldown
    }

    fn record_l1_point_op_failure(&self, scope: &DeltaScope, detail: &str) {
        let now_ms = self.inner.clock.now_unix_nanos().div_euclid(1_000_000);
        let deadline = now_ms.saturating_add(POINT_OP_FAILURE_BACKOFF_MS);
        self.inner
            .l1_retry_after_unix_ms
            .fetch_max(deadline, Ordering::AcqRel);
        let prev_warn = self
            .inner
            .l1_warn_after_unix_ms
            .fetch_max(deadline, Ordering::AcqRel);
        if prev_warn <= now_ms {
            warn!(
                remote = %scope.remote_name,
                detail,
                backoff_secs = POINT_OP_FAILURE_BACKOFF_MS / 1_000,
                "point-op L1 cursor validation fell back to live Drive lookup; suppressing retries for backoff window"
            );
        }
    }

    /// Determine whether the persisted L1 SQLite inventory is fresh enough for a point
    /// operation (`stat`, `mkdir`, `delete`, single-file upload/read) to trust cached
    /// directory/shortcut records.
    ///
    /// Never waits on any lock and never triggers a full bootstrap:
    /// 1. Returns `false` if not in `Auto`/`Full`, `l1_validation_ttl == 0`, or in `Auto`
    ///    overflow cooldown.
    /// 2. Reads `get_validation_state`; returns `false` if no token or no active generation.
    /// 3. If `now - validated_at <= l1_validation_ttl`, returns `true` with zero locks/RPCs.
    /// 4. If `now < l1_retry_after_unix_ms`, returns `false` immediately.
    /// 5. Performs ONE non-blocking try-lock attempt (`sync_lock` + `try_acquire_scope_lock`).
    ///    If busy, backs off 2s and returns `false`.
    /// 6. Re-reads validation state under the guard; returns `true` if now fresh.
    /// 7. Runs bounded `catch_up(allow_rebuild = false, max_pages = Some(MAX_POINT_OP_CHANGE_PAGES))`.
    ///    On `NeedsLive`, incomplete, or non-cancelled error, backs off 30s (at most one
    ///    `warn!` per window) and returns `false`.
    pub(super) async fn ensure_l1_ready_for_point_op(&self, scope: &DeltaScope) -> Result<bool> {
        // 1. Mode / TTL / overflow-cooldown gate.
        let mode = self.inner.cfg.effective_metadata_cache();
        if !matches!(mode, MetadataCacheMode::Auto | MetadataCacheMode::Full) {
            return Ok(false);
        }
        let ttl = self.inner.cfg.l1_validation_ttl;
        if ttl.is_zero() {
            return Ok(false);
        }
        if mode == MetadataCacheMode::Auto && self.is_in_overflow_cooldown(scope).await {
            return Ok(false);
        }

        // 2. Persisted validation state check.
        let Some(vs) = self.inner.inventory.get_validation_state(scope).await? else {
            return Ok(false);
        };
        if vs.token.is_none() || vs.active_generation.is_none() {
            return Ok(false);
        }

        // 3. TTL fast path: zero locks, zero RPCs.
        let now_ns = self.inner.clock.now_unix_nanos();
        let now_secs = now_ns.div_euclid(1_000_000_000);
        let now_ms = now_ns.div_euclid(1_000_000);
        let ttl_secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        if is_validation_fresh(vs.validated_at, now_secs, ttl_secs) {
            return Ok(true);
        }

        // 4. Negative-cache check.
        if now_ms < self.inner.l1_retry_after_unix_ms.load(Ordering::Acquire) {
            return Ok(false);
        }

        // 5. Single non-blocking lock attempt (in-process + cross-process). Never waits.
        let Ok(local_guard) = Arc::clone(&self.inner.sync_lock).try_lock_owned() else {
            self.inner.l1_retry_after_unix_ms.fetch_max(
                now_ms.saturating_add(POINT_OP_LOCK_BUSY_BACKOFF_MS),
                Ordering::AcqRel,
            );
            return Ok(false);
        };
        let sync_lock_key = delta_scope_lock_key(scope, "sync");
        let cross_guard = match self.inner.scope_locker.try_acquire(&sync_lock_key).await {
            Ok(Some(g)) => Some(g),
            Ok(None) => {
                self.inner.l1_retry_after_unix_ms.fetch_max(
                    now_ms.saturating_add(POINT_OP_LOCK_BUSY_BACKOFF_MS),
                    Ordering::AcqRel,
                );
                return Ok(false);
            }
            Err(e) if e.kind == ErrorKind::Cancelled => return Err(e),
            Err(e) => {
                self.record_l1_point_op_failure(scope, &e.to_string());
                return Ok(false);
            }
        };

        // 6. Re-check validation state under the guard.
        let Some(vs2) = self.inner.inventory.get_validation_state(scope).await? else {
            return Ok(false);
        };
        if vs2.token.is_none() || vs2.active_generation.is_none() {
            return Ok(false);
        }
        let now_secs2 = self.inner.clock.now_unix_secs();
        if is_validation_fresh(vs2.validated_at, now_secs2, ttl_secs) {
            return Ok(true);
        }

        // 7. Bounded incremental catch-up (never rebuilds).
        match self
            .catch_up_with_locks(
                CatchUpPolicy {
                    allow_rebuild: false,
                    max_pages: Some(MAX_POINT_OP_CHANGE_PAGES),
                },
                local_guard,
                cross_guard,
            )
            .await
        {
            Ok(CatchUpOutcome::Fresh(report))
                if !report.incomplete_search && !report.overflowed && !report.bootstrap_busy =>
            {
                Ok(true)
            }
            Ok(CatchUpOutcome::Fresh(_)) => {
                self.record_l1_point_op_failure(
                    scope,
                    "Drive changes.list returned incompleteSearch=true",
                );
                Ok(false)
            }
            Ok(CatchUpOutcome::NeedsLive(reason)) => {
                self.record_l1_point_op_failure(scope, &format!("needs live ({reason:?})"));
                Ok(false)
            }
            Ok(CatchUpOutcome::Rebuilt(_)) => {
                self.record_l1_point_op_failure(scope, "unexpected rebuild on point op");
                Ok(false)
            }
            Err(e) if e.kind == ErrorKind::Cancelled => Err(e),
            Err(e) => {
                self.record_l1_point_op_failure(scope, &e.to_string());
                Ok(false)
            }
        }
    }

    /// Crawl moved-in directories page-by-page concurrently (8-way BFS) WITHOUT writing to
    /// SQLite mid-crawl, so an incomplete or failed crawl never leaves partial nodes behind
    /// and even a massive flat directory never aggregates all pages in RAM before tripping
    /// `max_nodes_cap`.
    async fn crawl_moved_in_subtrees(
        &self,
        seed_dirs: Vec<String>,
        max_nodes_cap: usize,
        upserts: &mut HashMap<String, DeltaNodeRecord>,
        seen_upserted_ids: &mut HashSet<String>,
        report: &mut ChangesSyncReport,
    ) -> Result<CrawlMovedInOutcome> {
        if seed_dirs.is_empty() {
            return Ok(CrawlMovedInOutcome::Complete);
        }

        let mut visited_dirs: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, Option<String>)> = VecDeque::new();
        for dir_id in seed_dirs {
            if visited_dirs.insert(dir_id.clone()) {
                queue.push_back((dir_id, None));
            }
        }

        type BfsPageItem = (String, bool, Result<RemoteChildrenPage>);
        let mut in_flight: tokio::task::JoinSet<BfsPageItem> = tokio::task::JoinSet::new();

        loop {
            while in_flight.len() < MAX_CRAWL_CONCURRENCY {
                let Some((dir_id, page_token)) = queue.pop_front() else {
                    break;
                };
                let is_first_page = page_token.is_none();
                let b = self.clone();
                in_flight.spawn(async move {
                    let res = b
                        .list_children_remote_page(&dir_id, page_token.as_deref())
                        .await;
                    (dir_id, is_first_page, res)
                });
            }
            let Some(joined) = in_flight.join_next().await else {
                break;
            };
            let (dir_id, is_first_page, res) = joined
                .map_err(|e| Error::protocol(format!("gdrive inventory crawl task failed: {e}")))?;
            let page = match res {
                Ok(v) => v,
                Err(e) => {
                    in_flight.abort_all();
                    return Err(e);
                }
            };
            if is_first_page {
                report.crawled_moved_in_dirs += 1;
            }
            if page.incomplete_search {
                report.incomplete_search = true;
            }
            if let Some(next_tok) = page.next_page_token {
                queue.push_front((dir_id.clone(), Some(next_tok)));
            }
            for f in page.files {
                if (!self.inner.cfg.trashed_only && f.trashed)
                    || is_exportable_workspace_doc(&f.mime_type)
                {
                    continue;
                }
                if f.mime_type == SHORTCUT_MIME {
                    let Some(sd) = &f.shortcut_details else {
                        continue;
                    };
                    if sd.target_mime_type != FOLDER_MIME
                        && is_exportable_workspace_doc(&sd.target_mime_type)
                    {
                        continue;
                    }
                    self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
                }
                let rec = self.drive_file_to_node(&f, Some(&dir_id));
                if rec.kind == EntryKind::Directory {
                    self.insert_dir_cache(&dir_id, &f.name, &f.id);
                    if visited_dirs.insert(rec.file_id.clone()) {
                        queue.push_back((rec.file_id.clone(), None));
                    }
                }
                seen_upserted_ids.insert(rec.file_id.clone());
                upserts.insert(rec.file_id.clone(), rec);

                if upserts.len() > max_nodes_cap || visited_dirs.len() > max_nodes_cap {
                    in_flight.abort_all();
                    return Ok(CrawlMovedInOutcome::ExceededCap);
                }
            }
        }
        Ok(CrawlMovedInOutcome::Complete)
    }

    /// Flush one staging batch into `session.generation`, refreshing the bootstrap lease
    /// heartbeat in the same transaction, and enqueue only directories newly inserted by
    /// SQLite `INSERT OR IGNORE` (zero unbounded in-RAM `visited_dirs` set).
    #[allow(clippy::too_many_arguments)]
    async fn flush_bootstrap_staging_batch(
        &self,
        scope: &DeltaScope,
        generation: i64,
        is_auto: bool,
        max_nodes: usize,
        pending_batch: &mut Vec<DeltaNodeRecord>,
        pending_has_dirs: &mut bool,
        total_inserted: &mut usize,
        last_heartbeat_secs: &mut i64,
        stack: &mut Vec<(String, Option<String>)>,
        report: &mut ChangesSyncReport,
    ) -> Result<Option<BootstrapCrawlStop>> {
        if pending_batch.is_empty() {
            *pending_has_dirs = false;
            return Ok(None);
        }
        let chunk = std::mem::take(pending_batch);
        *pending_has_dirs = false;
        let now = self.inner.clock.now_unix_secs();
        let res = self
            .inner
            .inventory
            .write_bootstrap_chunk(scope, generation, chunk, now)
            .await?;
        if !res.lease_held {
            return Ok(Some(BootstrapCrawlStop::LeaseLost));
        }
        *last_heartbeat_secs = now;
        *total_inserted = total_inserted.saturating_add(res.inserted);
        report.upserted_nodes = *total_inserted;
        if is_auto && *total_inserted > max_nodes {
            return Ok(Some(BootstrapCrawlStop::Overflowed));
        }
        let actual_root = self.inner.actual_root_id.get().map(String::as_str);
        for dir_id in res.new_dir_ids {
            if dir_id != scope.root_id && actual_root != Some(dir_id.as_str()) {
                stack.push((dir_id, None));
            }
        }
        Ok(None)
    }

    /// Perform a leased full-scope Shadow Generation bootstrap without holding any
    /// cross-process `"sync"` lock or in-process `sync_lock`.
    ///
    /// If another process/task currently holds a live bootstrap lease for this scope (or
    /// takes over the lease mid-crawl), returns `Ok(ChangesSyncReport { bootstrap_busy: true, .. })`
    /// without waiting so callers can stream live immediately.
    pub async fn bootstrap_inventory(&self) -> Result<ChangesSyncReport> {
        let scope = self.scope();
        let is_auto = self.inner.cfg.effective_metadata_cache() == MetadataCacheMode::Auto;
        if is_auto && self.is_in_overflow_cooldown(&scope).await {
            return Ok(ChangesSyncReport {
                bootstrapped: true,
                overflowed: true,
                ..Default::default()
            });
        }

        let start_token = self.get_start_page_token().await?;
        let owner = make_bootstrap_lease_owner(self.inner.clock.as_ref());
        let begin_now = self.inner.clock.now_unix_secs();
        let session = match self
            .inner
            .inventory
            .begin_bootstrap(&scope, begin_now, &owner)
            .await?
        {
            BootstrapBegin::Started(session) => session,
            BootstrapBegin::Busy {
                lease_generation,
                lease_owner,
                heartbeat_at,
            } => {
                info!(
                    remote = %scope.remote_name,
                    lease_generation,
                    ?lease_owner,
                    heartbeat_at,
                    "another rship process holds a live Google Drive bootstrap lease; streaming live"
                );
                return Ok(ChangesSyncReport {
                    bootstrapped: false,
                    bootstrap_busy: true,
                    ..Default::default()
                });
            }
        };

        let mut report = ChangesSyncReport {
            bootstrapped: true,
            ..Default::default()
        };
        let max_nodes = self.inner.cfg.max_inventory_nodes;
        let mut stack: Vec<(String, Option<String>)> = vec![(scope.root_id.clone(), None)];
        let mut pending_batch: Vec<DeltaNodeRecord> = Vec::with_capacity(INVENTORY_FLUSH_BATCH);
        let mut pending_has_dirs = false;
        let mut total_inserted = 0usize;
        let mut last_heartbeat_secs = begin_now;

        type DfsPageItem = (String, Result<RemoteChildrenPage>);
        let mut in_flight: tokio::task::JoinSet<DfsPageItem> = tokio::task::JoinSet::new();

        let crawl_res: Result<BootstrapCrawlStop> = async {
            loop {
                while in_flight.len() < MAX_CRAWL_CONCURRENCY {
                    let Some((dir_id, page_token)) = stack.pop() else {
                        break;
                    };
                    let b = self.clone();
                    in_flight.spawn(async move {
                        let res = b
                            .list_children_remote_page(&dir_id, page_token.as_deref())
                            .await;
                        (dir_id, res)
                    });
                }

                // Keep all crawl workers fed when newly discovered dirs are buffered in `pending_batch`.
                if in_flight.len() < MAX_CRAWL_CONCURRENCY && stack.is_empty() && pending_has_dirs {
                    if let Some(stop) = self
                        .flush_bootstrap_staging_batch(
                            &scope,
                            session.generation,
                            is_auto,
                            max_nodes,
                            &mut pending_batch,
                            &mut pending_has_dirs,
                            &mut total_inserted,
                            &mut last_heartbeat_secs,
                            &mut stack,
                            &mut report,
                        )
                        .await?
                    {
                        return Ok(stop);
                    }
                    if !stack.is_empty() {
                        continue;
                    }
                }

                if in_flight.is_empty() {
                    if !pending_batch.is_empty() {
                        if let Some(stop) = self
                            .flush_bootstrap_staging_batch(
                                &scope,
                                session.generation,
                                is_auto,
                                max_nodes,
                                &mut pending_batch,
                                &mut pending_has_dirs,
                                &mut total_inserted,
                                &mut last_heartbeat_secs,
                                &mut stack,
                                &mut report,
                            )
                            .await?
                        {
                            return Ok(stop);
                        }
                        if !stack.is_empty() {
                            continue;
                        }
                    }
                    break;
                }

                // Refresh lease heartbeat proactively if `BOOTSTRAP_HEARTBEAT_INTERVAL_SECS` elapsed.
                let hb_check_now = self.inner.clock.now_unix_secs();
                if hb_check_now.saturating_sub(last_heartbeat_secs)
                    >= BOOTSTRAP_HEARTBEAT_INTERVAL_SECS
                {
                    if !self
                        .inner
                        .inventory
                        .heartbeat_bootstrap(&scope, session.generation, hb_check_now)
                        .await?
                    {
                        return Ok(BootstrapCrawlStop::LeaseLost);
                    }
                    last_heartbeat_secs = hb_check_now;
                }

                let joined = if self.inner.clock.is_instant_sleep() {
                    in_flight.join_next().await
                } else {
                    let since = self
                        .inner
                        .clock
                        .now_unix_secs()
                        .saturating_sub(last_heartbeat_secs)
                        .max(0);
                    let wait_secs = (BOOTSTRAP_HEARTBEAT_INTERVAL_SECS - since).max(1) as u64;
                    tokio::select! {
                        next = in_flight.join_next() => next,
                        () = self.inner.clock.sleep(Duration::from_secs(wait_secs)) => {
                            let hb_now = self.inner.clock.now_unix_secs();
                            if !self
                                .inner
                                .inventory
                                .heartbeat_bootstrap(&scope, session.generation, hb_now)
                                .await?
                            {
                                return Ok(BootstrapCrawlStop::LeaseLost);
                            }
                            last_heartbeat_secs = hb_now;
                            continue;
                        }
                    }
                };
                let Some(joined) = joined else {
                    continue;
                };

                let (dir_id, res) = joined.map_err(|e| {
                    Error::protocol(format!("gdrive inventory bootstrap task failed: {e}"))
                })?;
                let page = res?;
                report.pages_processed += 1;
                if page.incomplete_search {
                    report.incomplete_search = true;
                }
                if let Some(next_tok) = page.next_page_token {
                    stack.push((dir_id.clone(), Some(next_tok)));
                }

                for f in page.files {
                    if (!self.inner.cfg.trashed_only && f.trashed)
                        || is_exportable_workspace_doc(&f.mime_type)
                    {
                        continue;
                    }
                    if f.mime_type == SHORTCUT_MIME {
                        let Some(sd) = &f.shortcut_details else {
                            continue;
                        };
                        if sd.target_mime_type != FOLDER_MIME
                            && is_exportable_workspace_doc(&sd.target_mime_type)
                        {
                            continue;
                        }
                        self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
                    }
                    let rec = self.drive_file_to_node(&f, Some(&dir_id));
                    if rec.kind == EntryKind::Directory {
                        self.insert_dir_cache(&dir_id, &f.name, &f.id);
                        pending_has_dirs = true;
                    }
                    pending_batch.push(rec);

                    if pending_batch.len() >= INVENTORY_FLUSH_BATCH
                        && let Some(stop) = self
                            .flush_bootstrap_staging_batch(
                                &scope,
                                session.generation,
                                is_auto,
                                max_nodes,
                                &mut pending_batch,
                                &mut pending_has_dirs,
                                &mut total_inserted,
                                &mut last_heartbeat_secs,
                                &mut stack,
                                &mut report,
                            )
                            .await?
                    {
                        return Ok(stop);
                    }
                }
            }
            Ok(BootstrapCrawlStop::Done)
        }
        .await;

        let stop = match crawl_res {
            Ok(s) => s,
            Err(e) => {
                in_flight.abort_all();
                let _ = self
                    .inner
                    .inventory
                    .abort_bootstrap(&scope, session.generation)
                    .await;
                return Err(e);
            }
        };

        match stop {
            BootstrapCrawlStop::LeaseLost => {
                in_flight.abort_all();
                let _ = self
                    .inner
                    .inventory
                    .abort_bootstrap(&scope, session.generation)
                    .await;
                info!(
                    remote = %scope.remote_name,
                    generation = session.generation,
                    "Google Drive bootstrap lease was taken over mid-crawl; aborting quietly and streaming live"
                );
                return Ok(ChangesSyncReport {
                    bootstrapped: false,
                    bootstrap_busy: true,
                    ..Default::default()
                });
            }
            BootstrapCrawlStop::Overflowed => {
                in_flight.abort_all();
                let now = self.inner.clock.now_unix_secs();
                let _ = self
                    .inner
                    .inventory
                    .abort_bootstrap(&scope, session.generation)
                    .await;
                let _ = self.inner.inventory.mark_overflowed(&scope, now).await;
                let _ = self
                    .inner
                    .inventory
                    .prune_inactive_generations(&scope, now)
                    .await;
                warn!(
                    remote = %scope.remote_name,
                    max_inventory_nodes = max_nodes,
                    inserted = total_inserted,
                    "Google Drive inventory exceeded max_inventory_nodes in auto mode; invalidated snapshot, recorded overflow cooldown, and falling back to streaming traversal (narrow root_folder_id or set metadata_cache = \"full\" to override)"
                );
                report.overflowed = true;
                return Ok(report);
            }
            BootstrapCrawlStop::Done => {}
        }

        // Observation Completeness Gate: abort staging generation if Drive reported
        // `incompleteSearch=true` so any active generation remains clean and intact.
        if report.incomplete_search {
            let _ = self
                .inner
                .inventory
                .abort_bootstrap(&scope, session.generation)
                .await;
            return Ok(report);
        }

        let commit_now = self.inner.clock.now_unix_secs();
        match self
            .inner
            .inventory
            .commit_bootstrap(&scope, &session, Some(start_token.clone()), commit_now)
            .await?
        {
            DeltaCommitOutcome::Applied => {
                report.new_start_page_token = Some(start_token);
                let _ = self
                    .inner
                    .inventory
                    .prune_inactive_generations(&scope, commit_now)
                    .await;
            }
            DeltaCommitOutcome::StaleToken { current_token } => {
                warn!(
                    remote = %scope.remote_name,
                    ?current_token,
                    generation = session.generation,
                    "concurrent inventory commit superseded shadow-generation bootstrap; discarded staging generation"
                );
                if current_token.is_none() {
                    report.bootstrapped = false;
                    report.bootstrap_busy = true;
                }
                report.new_start_page_token = current_token;
            }
        }

        Ok(report)
    }

    async fn try_acquire_sync_lock_bounded(
        &self,
        scope: &DeltaScope,
        max_wait: Duration,
    ) -> Result<Option<InventoryLockGuard>> {
        let sync_lock_key = delta_scope_lock_key(scope, "sync");
        let start = Instant::now();
        let mut waited = Duration::ZERO;
        let mut attempt = 0u32;
        loop {
            if let Some(guard) = self.inner.scope_locker.try_acquire(&sync_lock_key).await? {
                return Ok(Some(guard));
            }
            let elapsed = if self.inner.clock.is_instant_sleep() {
                waited
            } else {
                start.elapsed().max(waited)
            };
            if elapsed >= max_wait {
                return Ok(None);
            }
            let remaining = max_wait.saturating_sub(elapsed);
            let delay = sync_coalesce_poll_delay(attempt, self.inner.clock.as_ref()).min(remaining);
            attempt = attempt.saturating_add(1);
            self.inner.clock.sleep(delay).await;
            waited = waited.saturating_add(delay);
        }
    }

    async fn run_rebuild_for_catch_up(&self) -> Result<CatchUpOutcome> {
        let report = self.bootstrap_inventory().await?;
        if report.overflowed {
            return Ok(CatchUpOutcome::NeedsLive(NeedsLiveReason::Overflowed));
        }
        if report.bootstrap_busy {
            return Ok(CatchUpOutcome::NeedsLive(NeedsLiveReason::BootstrapBusy));
        }
        Ok(CatchUpOutcome::Rebuilt(report))
    }

    /// Incrementally replay Google Drive `changes.list` into the scope's `delta_nodes` shard
    /// (allowing leased shadow-generation rebuilds when the token is absent/expired or the
    /// change backlog exceeds `sync_changes_mem_cap`).
    pub async fn sync_changes(&self) -> Result<ChangesSyncReport> {
        match self
            .catch_up(CatchUpPolicy {
                allow_rebuild: true,
                max_pages: None,
            })
            .await?
        {
            CatchUpOutcome::Fresh(report) | CatchUpOutcome::Rebuilt(report) => Ok(report),
            CatchUpOutcome::NeedsLive(NeedsLiveReason::Overflowed) => Ok(ChangesSyncReport {
                bootstrapped: true,
                overflowed: true,
                ..Default::default()
            }),
            CatchUpOutcome::NeedsLive(
                NeedsLiveReason::BootstrapBusy | NeedsLiveReason::CasRetriesExhausted,
            ) => Ok(ChangesSyncReport {
                bootstrap_busy: true,
                ..Default::default()
            }),
            CatchUpOutcome::NeedsLive(_) => Ok(ChangesSyncReport::default()),
        }
    }

    /// Unified incremental catch-up entry point for listings, point-op L1 validation,
    /// cache healing, and explicit `sync_changes`.
    ///
    /// Coalesces in-process via `sync_lock` and cross-process via a bounded 2s try-lock
    /// on `"sync"` (proceeding without the lock if still contended, relying on token CAS).
    /// Drops all locks before launching a leased bootstrap when `policy.allow_rebuild` is true.
    pub(super) async fn catch_up(&self, policy: CatchUpPolicy) -> Result<CatchUpOutcome> {
        let scope = self.scope();
        let local_guard = Arc::clone(&self.inner.sync_lock).lock_owned().await;
        let cross_guard = match self
            .try_acquire_sync_lock_bounded(&scope, CATCH_UP_COALESCE_WAIT)
            .await
        {
            Ok(g) => g,
            Err(e) if e.kind == ErrorKind::Cancelled => return Err(e),
            Err(e) => {
                warn!(
                    remote = %scope.remote_name,
                    error = %e,
                    "cross-process sync coalescing lock unavailable; proceeding with token CAS"
                );
                None
            }
        };
        self.catch_up_with_locks(policy, local_guard, cross_guard)
            .await
    }

    async fn catch_up_with_locks(
        &self,
        policy: CatchUpPolicy,
        local_guard: OwnedMutexGuard<()>,
        cross_guard: Option<InventoryLockGuard>,
    ) -> Result<CatchUpOutcome> {
        let scope = self.scope();
        let mut locks = Some((local_guard, cross_guard));

        for attempt in 0..MAX_CATCH_UP_CAS_ATTEMPTS {
            let Some(mut page_token) = self.inner.inventory.get_change_token(&scope).await? else {
                drop(locks.take());
                return if policy.allow_rebuild {
                    self.run_rebuild_for_catch_up().await
                } else {
                    Ok(CatchUpOutcome::NeedsLive(NeedsLiveReason::NoToken))
                };
            };
            let initial_token = page_token.clone();

            let mut report = ChangesSyncReport::default();
            let mut all_changes: Vec<DriveChange> = Vec::new();
            let mem_cap = self.inner.cfg.sync_changes_mem_cap;
            let mut fallback_reason: Option<NeedsLiveReason> = None;

            let final_new_token: Option<String> = loop {
                match self.fetch_changes_page(&page_token).await? {
                    ChangesPageOutcome::TokenExpired => {
                        fallback_reason = Some(NeedsLiveReason::TokenExpired);
                        break None;
                    }
                    ChangesPageOutcome::Page(page) => {
                        report.pages_processed += 1;
                        all_changes.extend(page.changes);

                        if all_changes.len() > mem_cap {
                            fallback_reason = Some(NeedsLiveReason::MemCapExceeded);
                            break None;
                        }
                        if policy
                            .max_pages
                            .is_some_and(|lim| report.pages_processed > lim)
                        {
                            fallback_reason = Some(NeedsLiveReason::MaxPagesExceeded);
                            break None;
                        }

                        if let Some(next) = page.next_page_token
                            && !next.is_empty()
                        {
                            if policy
                                .max_pages
                                .is_some_and(|lim| report.pages_processed >= lim)
                            {
                                fallback_reason = Some(NeedsLiveReason::MaxPagesExceeded);
                                break None;
                            }
                            page_token = next;
                            continue;
                        }
                        break page.new_start_page_token;
                    }
                }
            };

            if let Some(reason) = fallback_reason {
                drop(all_changes);
                if policy.allow_rebuild {
                    match reason {
                        NeedsLiveReason::TokenExpired => warn!(
                            remote = %scope.remote_name,
                            "Google Drive changes pageToken expired (410/400); rebuilding inventory in a shadow generation"
                        ),
                        NeedsLiveReason::MemCapExceeded => info!(
                            remote = %scope.remote_name,
                            sync_changes_mem_cap = mem_cap,
                            "Google Drive incremental changes backlog exceeded sync_changes_mem_cap; switching to bounded streaming shadow-generation rebuild"
                        ),
                        _ => {}
                    }
                    // Release every lock before crawling so no peer waits on this rebuild.
                    drop(locks.take());
                    return self.run_rebuild_for_catch_up().await;
                }
                if reason == NeedsLiveReason::TokenExpired {
                    warn!(
                        remote = %scope.remote_name,
                        "Google Drive changes pageToken expired (410/400) while rebuild is disallowed; falling back to live lookup"
                    );
                }
                return Ok(CatchUpOutcome::NeedsLive(reason));
            }

            // Query ONLY the changed `file_id`s from persistent inventory (O(delta) instead of
            // loading the entire million-node Drive graph into RAM).
            let mut unique_changed_ids: Vec<String> = Vec::with_capacity(all_changes.len());
            {
                let mut seen_ids = HashSet::with_capacity(all_changes.len());
                for ch in &all_changes {
                    if seen_ids.insert(ch.file_id.clone()) {
                        unique_changed_ids.push(ch.file_id.clone());
                    }
                }
            }
            let mut existing_nodes: HashMap<String, DeltaNodeRecord> =
                HashMap::with_capacity(unique_changed_ids.len());
            for chunk in unique_changed_ids.chunks(INVENTORY_FLUSH_BATCH) {
                let part = self.inner.inventory.get_nodes_batch(&scope, chunk).await?;
                existing_nodes.extend(part);
            }

            let (shared_top_files, shared_top_ids, shared_top_incomplete) =
                if self.inner.cfg.shared_with_me {
                    let (files, inc) = self.list_children_remote(&scope.root_id).await?;
                    let mut ids = HashSet::with_capacity(files.len());
                    for f in &files {
                        if (self.inner.cfg.trashed_only || !f.trashed)
                            && !is_exportable_workspace_doc(&f.mime_type)
                        {
                            ids.insert(f.id.clone());
                        }
                    }
                    (files, ids, inc)
                } else {
                    (Vec::new(), HashSet::new(), false)
                };
            if shared_top_incomplete {
                report.incomplete_search = true;
            }

            // Pre-populate updated parent pointers from all non-removed changes so a child
            // appearing before its newly-moved parent in the same batch resolves cleanly.
            let mut batch_parents: HashMap<String, Option<String>> = HashMap::new();
            for ch in &all_changes {
                if ch.removed {
                    batch_parents.insert(ch.file_id.clone(), None);
                } else if let Some(f) = &ch.file {
                    if !self.inner.cfg.trashed_only && f.trashed {
                        batch_parents.insert(f.id.clone(), None);
                    } else if self.inner.cfg.shared_with_me
                        && !f.trashed
                        && (f.shared_with_me_time.is_some() || shared_top_ids.contains(&f.id))
                    {
                        batch_parents.insert(f.id.clone(), Some(scope.root_id.clone()));
                    } else {
                        batch_parents.insert(f.id.clone(), f.parents.first().cloned());
                    }
                }
            }
            let mut ancestry_cache: HashMap<String, Option<String>> = HashMap::new();

            let mut upserts: HashMap<String, DeltaNodeRecord> = HashMap::new();
            let mut seen_upserted_ids: HashSet<String> = HashSet::new();
            let mut remove_file_ids: Vec<String> = Vec::new();
            let mut evict_subtree_root_ids: Vec<String> = Vec::new();
            let mut moved_in_dirs: Vec<String> = Vec::new();
            let mut suppressed_ids: HashSet<String> = HashSet::new();

            for ch in all_changes {
                let was_known = existing_nodes.get(&ch.file_id);

                // Case 1: `removed: true` (often accompanied by `file: null`!)
                if ch.removed || ch.file.is_none() {
                    self.invalidate_dir_cache_for_id(&ch.file_id);
                    if was_known.is_some_and(|n| n.kind == EntryKind::Directory) {
                        evict_subtree_root_ids.push(ch.file_id.clone());
                        report.evicted_subtrees += 1;
                    } else {
                        remove_file_ids.push(ch.file_id.clone());
                        report.removed_nodes += 1;
                    }
                    upserts.remove(&ch.file_id);
                    seen_upserted_ids.remove(&ch.file_id);
                    suppressed_ids.insert(ch.file_id);
                    continue;
                }

                let file = ch.file.expect("checked ch.file.is_none() above");

                // Case 2: Trashed item -> evict subtree for directories, remove file/shortcut otherwise.
                if !self.inner.cfg.trashed_only && file.trashed {
                    self.invalidate_dir_cache_for_id(&file.id);
                    if file.mime_type == FOLDER_MIME
                        || was_known.is_some_and(|n| n.kind == EntryKind::Directory)
                    {
                        evict_subtree_root_ids.push(file.id.clone());
                        report.evicted_subtrees += 1;
                    } else {
                        remove_file_ids.push(file.id.clone());
                        report.removed_nodes += 1;
                    }
                    upserts.remove(&file.id);
                    seen_upserted_ids.remove(&file.id);
                    suppressed_ids.insert(file.id);
                    continue;
                }

                // Case 3: Export-only Workspace docs (and shortcuts to them) are excluded.
                let is_workspace_doc_shortcut = file.mime_type == SHORTCUT_MIME
                    && file.shortcut_details.as_ref().is_none_or(|sd| {
                        sd.target_mime_type != FOLDER_MIME
                            && is_exportable_workspace_doc(&sd.target_mime_type)
                    });
                if is_exportable_workspace_doc(&file.mime_type) || is_workspace_doc_shortcut {
                    self.invalidate_dir_cache_for_id(&file.id);
                    if was_known.is_some() {
                        remove_file_ids.push(file.id.clone());
                        report.removed_nodes += 1;
                    }
                    suppressed_ids.insert(file.id);
                    continue;
                }

                // Case 4: Live file/folder/shortcut -> check whether its current ancestry leads to `scope.root_id`!
                let mut in_scope = self
                    .is_under_root(
                        &scope,
                        &file.id,
                        file.parents.first().map(String::as_str),
                        &scope.root_id,
                        &batch_parents,
                        &mut ancestry_cache,
                    )
                    .await?;
                let mut fallback_parent: Option<&str> = None;
                if !in_scope
                    && self.inner.cfg.shared_with_me
                    && (file.shared_with_me_time.is_some() || shared_top_ids.contains(&file.id))
                {
                    in_scope = true;
                    fallback_parent = Some(scope.root_id.as_str());
                }

                if !in_scope {
                    // Moved OUT of tracked root -> evict entire subtree if it was tracked!
                    self.invalidate_dir_cache_for_id(&file.id);
                    if let Some(prev) = was_known {
                        if prev.kind == EntryKind::Directory || file.mime_type == FOLDER_MIME {
                            evict_subtree_root_ids.push(file.id.clone());
                            report.evicted_subtrees += 1;
                        } else {
                            remove_file_ids.push(file.id.clone());
                            report.removed_nodes += 1;
                        }
                    }
                    upserts.remove(&file.id);
                    seen_upserted_ids.remove(&file.id);
                    continue;
                }

                // Inside tracked root!
                if file.mime_type == SHORTCUT_MIME
                    && let Some(sd) = &file.shortcut_details
                {
                    self.record_shortcut_target(&file.id, &sd.target_id, &sd.target_mime_type);
                }
                if file.mime_type == FOLDER_MIME {
                    self.invalidate_dir_cache_for_id(&file.id);
                }
                let rec = self.drive_file_to_node(&file, fallback_parent);
                let is_dir = rec.kind == EntryKind::Directory;
                seen_upserted_ids.insert(rec.file_id.clone());
                upserts.insert(rec.file_id.clone(), rec);

                // If this is a real directory that was NOT previously tracked (newly created or
                // moved IN from outside `root_id`), crawl its subtree because Drive's
                // `changes.list` does NOT emit change events for pre-existing descendants!
                if is_dir && was_known.is_none() {
                    moved_in_dirs.push(file.id.clone());
                }
            }

            if self.inner.cfg.shared_with_me && !shared_top_files.is_empty() {
                let mut dir_ids_to_check: Vec<String> = Vec::new();
                for f in &shared_top_files {
                    if f.mime_type == FOLDER_MIME
                        && (self.inner.cfg.trashed_only || !f.trashed)
                        && !suppressed_ids.contains(&f.id)
                        && !upserts.contains_key(&f.id)
                        && !existing_nodes.contains_key(&f.id)
                    {
                        dir_ids_to_check.push(f.id.clone());
                    }
                }
                let known_shared_dirs = if dir_ids_to_check.is_empty() {
                    HashMap::new()
                } else {
                    self.inner
                        .inventory
                        .get_nodes_batch(&scope, &dir_ids_to_check)
                        .await?
                };
                for f in shared_top_files {
                    if (!self.inner.cfg.trashed_only && f.trashed)
                        || is_exportable_workspace_doc(&f.mime_type)
                        || suppressed_ids.contains(&f.id)
                        || upserts.contains_key(&f.id)
                    {
                        continue;
                    }
                    if f.mime_type == SHORTCUT_MIME {
                        let Some(sd) = &f.shortcut_details else {
                            continue;
                        };
                        if sd.target_mime_type != FOLDER_MIME
                            && is_exportable_workspace_doc(&sd.target_mime_type)
                        {
                            continue;
                        }
                        self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
                    }
                    let rec = self.drive_file_to_node(&f, Some(scope.root_id.as_str()));
                    let is_dir = rec.kind == EntryKind::Directory;
                    let dir_was_known =
                        existing_nodes.contains_key(&f.id) || known_shared_dirs.contains_key(&f.id);
                    seen_upserted_ids.insert(rec.file_id.clone());
                    upserts.insert(rec.file_id.clone(), rec);
                    if is_dir && !dir_was_known {
                        moved_in_dirs.push(f.id);
                    }
                }
            }

            // Prune any directory that was moved-in earlier in the batch and later
            // removed, trashed, or moved out before crawling its subtree.
            moved_in_dirs.retain(|id| upserts.contains_key(id));

            // Crawl moved-in directories WITHOUT flushing mid-crawl, bounded by `sync_changes_mem_cap`.
            match self
                .crawl_moved_in_subtrees(
                    moved_in_dirs,
                    mem_cap,
                    &mut upserts,
                    &mut seen_upserted_ids,
                    &mut report,
                )
                .await?
            {
                CrawlMovedInOutcome::Complete => {}
                CrawlMovedInOutcome::ExceededCap => {
                    info!(
                        remote = %scope.remote_name,
                        upserts = upserts.len(),
                        sync_changes_mem_cap = mem_cap,
                        "Google Drive moved-in subtree crawl exceeded sync_changes_mem_cap"
                    );
                    drop(upserts);
                    drop(seen_upserted_ids);
                    drop(existing_nodes);
                    drop(batch_parents);
                    drop(ancestry_cache);
                    if policy.allow_rebuild {
                        // Drop every lock guard before running the leased bootstrap.
                        drop(locks.take());
                        return self.run_rebuild_for_catch_up().await;
                    }
                    return Ok(CatchUpOutcome::NeedsLive(NeedsLiveReason::MemCapExceeded));
                }
            }

            let upsert_vec: Vec<DeltaNodeRecord> = upserts.into_values().collect();
            report.upserted_nodes = seen_upserted_ids.len();

            // Atomic Observation Completeness Gate: when `incompleteSearch=true` occurred,
            // skip `apply_change_batch_cas` completely so `delta_nodes` and `scope_meta.token`
            // remain at the prior atomic checkpoint and callers decide how to react.
            if report.incomplete_search {
                return Ok(CatchUpOutcome::Fresh(report));
            }

            let now = self.inner.clock.now_unix_secs();
            report.new_start_page_token = final_new_token.clone();
            match self
                .inner
                .inventory
                .apply_change_batch_cas(
                    &scope,
                    DeltaChangeBatch {
                        expected_token: Some(initial_token),
                        upserts: upsert_vec,
                        remove_file_ids,
                        evict_subtree_root_ids,
                        new_start_page_token: final_new_token,
                        validated_at: Some(now),
                        updated_at: now,
                    },
                )
                .await?
            {
                DeltaCommitOutcome::Applied => return Ok(CatchUpOutcome::Fresh(report)),
                DeltaCommitOutcome::StaleToken { current_token } => {
                    warn!(
                        remote = %scope.remote_name,
                        ?current_token,
                        attempt = attempt + 1,
                        "Google Drive inventory token advanced concurrently during catch_up; retrying from current cursor"
                    );
                    continue;
                }
            }
        }

        Ok(CatchUpOutcome::NeedsLive(
            NeedsLiveReason::CasRetriesExhausted,
        ))
    }

    /// Project the cached `delta_nodes` ID graph into [`Entry`] items.
    pub async fn project_cached_entries(
        &self,
        prefix: &RelPath,
        recursive: bool,
    ) -> Result<Vec<Entry>> {
        let scope = self.scope();
        let nodes = self.inner.inventory.list_all_nodes(&scope).await?;
        Ok(project_graph_to_entries(
            &nodes,
            &scope.root_id,
            prefix,
            recursive,
        ))
    }

    /// Stream cached `gdrive_nodes` directory-by-directory over a bounded channel with
    /// O(single directory) peak RAM, inline directory-subtree pruning, and full
    /// file/folder shortcut resolution (in-corpus and external targets).
    pub async fn stream_cached_entries(
        &self,
        prefix: &RelPath,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        let scope = self.scope();
        let Some(pinned_gen) = self.inner.inventory.get_active_generation(&scope).await? else {
            return Err(Error::state_store(
                "Google Drive inventory snapshot was cleared or deactivated before listing",
            ));
        };
        let base_depth = prefix.segments().count();
        let effective_max_depth = options.effective_max_depth();

        let mut current_id = scope.root_id.clone();
        let mut raw_acc = String::new();
        let mut nfc_acc = RelPath::root();
        let mut start_from_shortcut = false;
        let mut start_ancestors = AncestorNode::root(scope.root_id.as_str());

        if !prefix.is_root() {
            let segs: Vec<&str> = prefix.segments().collect();
            for (idx, seg) in segs.iter().enumerate() {
                let is_last = idx + 1 == segs.len();
                let Some(mut kids) = self
                    .inner
                    .inventory
                    .find_children_by_name_at_generation(&scope, pinned_gen, &current_id, seg)
                    .await?
                else {
                    return Err(Error::state_store(
                        "Google Drive inventory generation changed or was cleared during prefix resolution; aborting to prevent torn observation",
                    ));
                };
                kids.sort_by(|a, b| a.nfc_name.cmp(&b.nfc_name).then(a.file_id.cmp(&b.file_id)));
                let next = kids.into_iter().find(|k| {
                    let is_dir_or_dir_sc = k.kind == EntryKind::Directory
                        || decode_shortcut_ref(k)
                            .is_some_and(|(tk, _)| tk != ShortcutTargetKind::File);
                    (is_last || is_dir_or_dir_sc) && (k.nfc_name == *seg || k.raw_name == *seg)
                });
                match next {
                    Some(node) if is_last && node.kind == EntryKind::File => {
                        let raw_path = join_raw_seg(&raw_acc, &node.raw_name);
                        let Ok(nfc_path) = nfc_acc.join(&node.nfc_name) else {
                            return Ok(Box::pin(futures::stream::empty()));
                        };
                        let entry = delta_node_to_entry(node, raw_path, nfc_path);
                        return Ok(Box::pin(futures::stream::once(async move { Ok(entry) })));
                    }
                    Some(node) if node.kind == EntryKind::Symlink => {
                        let Some((mut target_kind, mut target_id_owned)) =
                            decode_shortcut_ref(&node).map(|(tk, t)| (tk, t.to_string()))
                        else {
                            return Ok(Box::pin(futures::stream::empty()));
                        };
                        raw_acc = join_raw_seg(&raw_acc, &node.raw_name);
                        let Ok(joined) = nfc_acc.join(&node.nfc_name) else {
                            return Ok(Box::pin(futures::stream::empty()));
                        };
                        nfc_acc = joined;

                        // Follow any in-corpus shortcut hops first before checking external targets.
                        let mut hop_seen = HashSet::new();
                        hop_seen.insert(node.file_id.clone());
                        let mut resolved_local_target: Option<DeltaNodeRecord> = None;
                        let mut external_target = false;
                        let mut resolved_root = false;
                        for _ in 0..MAX_SHORTCUT_CHAIN_HOPS {
                            if !hop_seen.insert(target_id_owned.clone()) {
                                return Ok(Box::pin(futures::stream::empty()));
                            }
                            if target_id_owned == scope.root_id {
                                target_kind = ShortcutTargetKind::Folder;
                                resolved_root = true;
                                break;
                            }
                            let Some(target_node_opt) = self
                                .inner
                                .inventory
                                .get_node_at_generation(&scope, pinned_gen, &target_id_owned)
                                .await?
                            else {
                                return Err(Error::state_store(
                                    "Google Drive inventory generation changed or was cleared during shortcut prefix resolution; aborting to prevent torn observation",
                                ));
                            };
                            if let Some(t) = target_node_opt {
                                if !self.inner.cfg.trashed_only && t.trashed {
                                    return Ok(Box::pin(futures::stream::empty()));
                                }
                                if let Some((next_tk, next_t)) = decode_shortcut_ref(&t) {
                                    target_kind = next_tk;
                                    target_id_owned = next_t.to_string();
                                    continue;
                                }
                                target_kind = if t.kind == EntryKind::Directory {
                                    ShortcutTargetKind::Folder
                                } else {
                                    ShortcutTargetKind::File
                                };
                                resolved_local_target = Some(t);
                                break;
                            } else {
                                external_target = true;
                                break;
                            }
                        }

                        if !external_target && !resolved_root && resolved_local_target.is_none() {
                            return Ok(Box::pin(futures::stream::empty()));
                        }

                        if external_target {
                            // Target is outside local corpus: resolve remotely!
                            if target_kind == ShortcutTargetKind::ChainedShortcut || is_last {
                                let ProbeFileOutcome::Found(f) =
                                    self.get_file_by_id_tolerating_403(&target_id_owned).await?
                                else {
                                    return Ok(Box::pin(futures::stream::empty()));
                                };
                                let Some(target) = self.resolve_shortcut_target(*f).await? else {
                                    return Ok(Box::pin(futures::stream::empty()));
                                };
                                if target.mime_type != FOLDER_MIME {
                                    if !is_last {
                                        return Ok(Box::pin(futures::stream::empty()));
                                    }
                                    let mut entry =
                                        self.drive_file_to_entry(&target, raw_acc, nfc_acc);
                                    entry.node_id = Some(NodeId(node.file_id));
                                    entry.parent_id = node.parent_id.map(NodeId);
                                    return Ok(Box::pin(futures::stream::once(async move {
                                        Ok(entry)
                                    })));
                                }
                                target_kind = ShortcutTargetKind::Folder;
                                target_id_owned = target.id;
                                let in_corpus = if target_id_owned == scope.root_id {
                                    true
                                } else {
                                    let Some(node_opt) = self
                                        .inner
                                        .inventory
                                        .get_node_at_generation(
                                            &scope,
                                            pinned_gen,
                                            &target_id_owned,
                                        )
                                        .await?
                                    else {
                                        return Err(Error::state_store(
                                            "Google Drive inventory generation changed or was cleared during shortcut prefix resolution; aborting to prevent torn observation",
                                        ));
                                    };
                                    node_opt.is_some()
                                };
                                if in_corpus {
                                    if start_ancestors.contains(&target_id_owned) {
                                        return Ok(Box::pin(futures::stream::empty()));
                                    }
                                    start_ancestors = AncestorNode::push(
                                        &start_ancestors,
                                        target_id_owned.as_str(),
                                    );
                                    current_id = target_id_owned;
                                    start_from_shortcut = true;
                                    continue;
                                }
                            }

                            if !is_last {
                                if target_kind != ShortcutTargetKind::Folder {
                                    return Ok(Box::pin(futures::stream::empty()));
                                }
                                let Some(resolved) = self
                                    .resolve_rel_path_from_id(
                                        &target_id_owned,
                                        &segs[idx + 1..],
                                        true,
                                    )
                                    .await?
                                else {
                                    return Ok(Box::pin(futures::stream::empty()));
                                };
                                if resolved.effective_mime() != FOLDER_MIME {
                                    let entry =
                                        resolved.into_entry(self, prefix.as_str(), prefix.clone());
                                    return Ok(Box::pin(futures::stream::once(async move {
                                        Ok(entry)
                                    })));
                                }
                                return Ok(self.stream_remote_dir_from_id(
                                    resolved.content_id().to_string(),
                                    prefix.as_str().to_string(),
                                    prefix.clone(),
                                    base_depth,
                                    effective_max_depth,
                                    true,
                                    options.dir_pruner().cloned(),
                                ));
                            }
                            return Ok(self.stream_remote_dir_from_id(
                                target_id_owned,
                                raw_acc,
                                nfc_acc,
                                base_depth,
                                effective_max_depth,
                                true,
                                options.dir_pruner().cloned(),
                            ));
                        }

                        let is_folder = target_kind == ShortcutTargetKind::Folder;
                        if is_last && !is_folder {
                            let entry = shortcut_target_to_entry(
                                &node.file_id,
                                node.parent_id.as_deref(),
                                node.mtime_ns,
                                false,
                                resolved_local_target.as_ref(),
                                raw_acc,
                                nfc_acc,
                            );
                            return Ok(Box::pin(futures::stream::once(async move { Ok(entry) })));
                        }
                        if !is_folder || start_ancestors.contains(&target_id_owned) {
                            return Ok(Box::pin(futures::stream::empty()));
                        }
                        start_ancestors =
                            AncestorNode::push(&start_ancestors, target_id_owned.as_str());
                        current_id = target_id_owned;
                        start_from_shortcut = true;
                    }
                    Some(dir) => {
                        raw_acc = join_raw_seg(&raw_acc, &dir.raw_name);
                        if let Ok(joined) = nfc_acc.join(&dir.nfc_name) {
                            nfc_acc = joined;
                        }
                        if start_ancestors.contains(&dir.file_id) {
                            return Ok(Box::pin(futures::stream::empty()));
                        }
                        start_ancestors =
                            AncestorNode::push(&start_ancestors, dir.file_id.as_str());
                        current_id = dir.file_id;
                    }
                    None => {
                        return Ok(Box::pin(futures::stream::empty()));
                    }
                }
            }
        }

        if effective_max_depth == Some(0) {
            return Ok(Box::pin(futures::stream::empty()));
        }

        if !prefix.is_root()
            && self.inner.inventory.get_active_generation(&scope).await? != Some(pinned_gen)
        {
            return Err(Error::state_store(
                "Google Drive inventory generation changed during prefix resolution; aborting to prevent torn observation",
            ));
        }

        enum QueueSource {
            Local {
                dir_id: String,
            },
            Remote {
                dir_id: String,
                page_token: Option<String>,
            },
        }
        struct CachedQueueItem {
            source: QueueSource,
            dir_raw: String,
            dir_nfc: RelPath,
            ancestors: std::sync::Arc<AncestorNode>,
            from_shortcut: bool,
        }

        let (tx, rx) = mpsc::channel::<Result<Entry>>(256);
        let backend = self.clone();
        let inventory = self.inner.inventory.clone();
        let pruner = options.dir_pruner().cloned();
        let actual_root_id = self.inner.actual_root_id.get().cloned();

        tokio::spawn(async move {
            let mut tracker = BoundedDirTracker::new(0);
            let mut queue: VecDeque<CachedQueueItem> = VecDeque::new();
            queue.push_back(CachedQueueItem {
                source: QueueSource::Local { dir_id: current_id },
                dir_raw: raw_acc,
                dir_nfc: nfc_acc,
                ancestors: start_ancestors,
                from_shortcut: start_from_shortcut,
            });

            while let Some(item) = queue.pop_front() {
                if tx.is_closed() {
                    return;
                }
                match item.source {
                    QueueSource::Local { dir_id } => {
                        let mut children = match inventory
                            .list_children_at_generation(&scope, pinned_gen, &dir_id)
                            .await
                        {
                            Ok(Some(c)) => c,
                            Ok(None) => {
                                let _ = tx
                                    .send(Err(Error::state_store(
                                        "Google Drive inventory generation changed or was cleared during listing; aborting to prevent torn observation",
                                    )))
                                    .await;
                                return;
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e)).await;
                                return;
                            }
                        };
                        children.sort_by(|a, b| {
                            a.nfc_name.cmp(&b.nfc_name).then(a.file_id.cmp(&b.file_id))
                        });

                        let mut pending_file_shortcuts: Vec<PendingFileShortcut> = Vec::new();
                        let mut in_corpus_targets: HashMap<String, DeltaNodeRecord> =
                            HashMap::new();
                        let mut local_shortcut_ids: Vec<(
                            DeltaNodeRecord,
                            bool,
                            String,
                            RelPath,
                            String,
                        )> = Vec::new();

                        // Collect shortcut target IDs to batch-lookup in `inventory` in one query.
                        let mut lookup_ids: Vec<String> = Vec::new();
                        for child in &children {
                            if let Some((tk, tid)) = decode_shortcut_ref(child)
                                && tk != ShortcutTargetKind::Folder
                            {
                                lookup_ids.push(tid.to_string());
                            }
                        }
                        if !lookup_ids.is_empty() {
                            match inventory
                                .get_nodes_batch_at_generation(&scope, pinned_gen, &lookup_ids)
                                .await
                            {
                                Ok(Some(found)) => {
                                    in_corpus_targets = found;
                                }
                                Ok(None) => {
                                    let _ = tx
                                        .send(Err(Error::state_store(
                                            "Google Drive inventory generation changed or was cleared during shortcut target resolution; aborting to prevent torn observation",
                                        )))
                                        .await;
                                    return;
                                }
                                Err(e) => {
                                    let _ = tx.send(Err(e)).await;
                                    return;
                                }
                            }
                        }

                        for child in children {
                            if tx.is_closed() {
                                return;
                            }
                            let Ok(child_nfc) = item.dir_nfc.join(&child.nfc_name) else {
                                continue;
                            };
                            let rel_depth = child_nfc.segments().count().saturating_sub(base_depth);
                            if effective_max_depth.is_some_and(|limit| rel_depth > limit) {
                                continue;
                            }
                            let can_descend =
                                effective_max_depth.is_none_or(|limit| rel_depth < limit);
                            let child_raw = join_raw_seg(&item.dir_raw, &child.raw_name);

                            if let Some((tk, tid)) = decode_shortcut_ref(&child) {
                                let tid_owned = tid.to_string();
                                match tk {
                                    ShortcutTargetKind::Folder => {
                                        if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                            continue;
                                        }
                                        if !tracker.try_enter(
                                            &item.ancestors,
                                            &tid_owned,
                                            actual_root_id.as_deref(),
                                        ) {
                                            warn!(
                                                shortcut_id = %child.file_id,
                                                target_id = %tid_owned,
                                                path = %child_nfc,
                                                "detected cyclic Google Drive folder shortcut in inventory; breaking loop"
                                            );
                                            continue;
                                        }
                                        let entry = shortcut_target_to_entry(
                                            &child.file_id,
                                            child.parent_id.as_deref(),
                                            child.mtime_ns,
                                            true,
                                            None,
                                            child_raw.clone(),
                                            child_nfc.clone(),
                                        );
                                        if tx.send(Ok(entry)).await.is_err() {
                                            return;
                                        }
                                        if can_descend {
                                            local_shortcut_ids.push((
                                                child, true, child_raw, child_nfc, tid_owned,
                                            ));
                                        }
                                    }
                                    ShortcutTargetKind::File => {
                                        if let Some(target_rec) = in_corpus_targets.get(&tid_owned)
                                            && target_rec.kind != EntryKind::Symlink
                                        {
                                            if !backend.inner.cfg.trashed_only && target_rec.trashed
                                            {
                                                continue;
                                            }
                                            let entry = shortcut_target_to_entry(
                                                &child.file_id,
                                                child.parent_id.as_deref(),
                                                child.mtime_ns,
                                                target_rec.kind == EntryKind::Directory,
                                                Some(target_rec),
                                                child_raw,
                                                child_nfc,
                                            );
                                            if tx.send(Ok(entry)).await.is_err() {
                                                return;
                                            }
                                        } else {
                                            pending_file_shortcuts.push(PendingFileShortcut {
                                                shortcut_id: child.file_id,
                                                shortcut_parent_id: dir_id.clone(),
                                                shortcut_mtime_ns: child.mtime_ns,
                                                target_id: tid_owned,
                                                child_raw,
                                                child_nfc,
                                            });
                                        }
                                    }
                                    ShortcutTargetKind::ChainedShortcut => {
                                        let mut hop_seen = HashSet::new();
                                        hop_seen.insert(child.file_id.clone());
                                        let mut cur_tid = tid_owned;
                                        let mut local_resolved: Option<DeltaNodeRecord> = None;
                                        let mut external_tid: Option<String> = None;
                                        let mut resolved_root = false;

                                        for hop in 0..8 {
                                            if !hop_seen.insert(cur_tid.clone()) {
                                                break;
                                            }
                                            if cur_tid == scope.root_id {
                                                resolved_root = true;
                                                break;
                                            }
                                            let next_rec = if hop == 0 {
                                                in_corpus_targets.get(&cur_tid).cloned()
                                            } else {
                                                match inventory
                                                    .get_node_at_generation(
                                                        &scope, pinned_gen, &cur_tid,
                                                    )
                                                    .await
                                                {
                                                    Ok(Some(opt)) => opt,
                                                    Ok(None) => {
                                                        let _ = tx
                                                            .send(Err(Error::state_store(
                                                                "Google Drive inventory generation changed or was cleared during chained shortcut resolution; aborting to prevent torn observation",
                                                            )))
                                                            .await;
                                                        return;
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(Err(e)).await;
                                                        return;
                                                    }
                                                }
                                            };
                                            let Some(rec) = next_rec else {
                                                external_tid = Some(cur_tid);
                                                break;
                                            };
                                            if !backend.inner.cfg.trashed_only && rec.trashed {
                                                break;
                                            }
                                            if let Some((_, next_t)) = decode_shortcut_ref(&rec) {
                                                cur_tid = next_t.to_string();
                                                continue;
                                            }
                                            local_resolved = Some(rec);
                                            break;
                                        }

                                        if resolved_root {
                                            if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                                continue;
                                            }
                                            if !tracker.try_enter(
                                                &item.ancestors,
                                                &scope.root_id,
                                                actual_root_id.as_deref(),
                                            ) {
                                                continue;
                                            }
                                            let entry = shortcut_target_to_entry(
                                                &child.file_id,
                                                child.parent_id.as_deref(),
                                                child.mtime_ns,
                                                true,
                                                None,
                                                child_raw.clone(),
                                                child_nfc.clone(),
                                            );
                                            if tx.send(Ok(entry)).await.is_err() {
                                                return;
                                            }
                                            if can_descend {
                                                local_shortcut_ids.push((
                                                    child,
                                                    true,
                                                    child_raw,
                                                    child_nfc,
                                                    scope.root_id.clone(),
                                                ));
                                            }
                                        } else if let Some(target_rec) = local_resolved {
                                            let target_is_dir =
                                                target_rec.kind == EntryKind::Directory;
                                            if target_is_dir {
                                                if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                                    continue;
                                                }
                                                if !tracker.try_enter(
                                                    &item.ancestors,
                                                    &target_rec.file_id,
                                                    actual_root_id.as_deref(),
                                                ) {
                                                    continue;
                                                }
                                            }
                                            let entry = shortcut_target_to_entry(
                                                &child.file_id,
                                                child.parent_id.as_deref(),
                                                child.mtime_ns,
                                                target_is_dir,
                                                Some(&target_rec),
                                                child_raw.clone(),
                                                child_nfc.clone(),
                                            );
                                            if tx.send(Ok(entry)).await.is_err() {
                                                return;
                                            }
                                            if target_is_dir && can_descend {
                                                let tid_final = target_rec.file_id.clone();
                                                local_shortcut_ids.push((
                                                    child, true, child_raw, child_nfc, tid_final,
                                                ));
                                            }
                                        } else if let Some(ext_id) = external_tid {
                                            let resolved = match backend
                                                .get_file_by_id_tolerating_403(&ext_id)
                                                .await
                                            {
                                                Ok(ProbeFileOutcome::Found(f)) => {
                                                    let f = *f;
                                                    if f.mime_type == SHORTCUT_MIME {
                                                        backend.resolve_shortcut_target(f).await
                                                    } else if (!backend.inner.cfg.trashed_only
                                                        && f.trashed)
                                                        || is_exportable_workspace_doc(&f.mime_type)
                                                    {
                                                        Ok(None)
                                                    } else {
                                                        Ok(Some(f))
                                                    }
                                                }
                                                Ok(
                                                    ProbeFileOutcome::NotFound
                                                    | ProbeFileOutcome::Forbidden,
                                                ) => Ok(None),
                                                Err(e) => Err(e),
                                            };
                                            match resolved {
                                                Ok(Some(target)) => {
                                                    if hop_seen.contains(&target.id) {
                                                        continue;
                                                    }
                                                    let target_is_dir =
                                                        target.mime_type == FOLDER_MIME;
                                                    if target_is_dir {
                                                        if pruner
                                                            .as_ref()
                                                            .is_some_and(|p| p(&child_nfc))
                                                        {
                                                            continue;
                                                        }
                                                        if !tracker.try_enter(
                                                            &item.ancestors,
                                                            &target.id,
                                                            actual_root_id.as_deref(),
                                                        ) {
                                                            continue;
                                                        }
                                                    }
                                                    let mut entry = backend.drive_file_to_entry(
                                                        &target,
                                                        child_raw.clone(),
                                                        child_nfc.clone(),
                                                    );
                                                    entry.node_id =
                                                        Some(NodeId(child.file_id.clone()));
                                                    entry.parent_id =
                                                        child.parent_id.clone().map(NodeId);
                                                    if tx.send(Ok(entry)).await.is_err() {
                                                        return;
                                                    }
                                                    if target_is_dir && can_descend {
                                                        local_shortcut_ids.push((
                                                            child, true, child_raw, child_nfc,
                                                            target.id,
                                                        ));
                                                    }
                                                }
                                                Ok(None) => {}
                                                Err(e) => {
                                                    let _ = tx.send(Err(e)).await;
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                }
                                continue;
                            }

                            let is_dir = child.kind == EntryKind::Directory;
                            if is_dir && pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                continue;
                            }
                            let next_id = if is_dir
                                && can_descend
                                && tracker.try_enter(
                                    &item.ancestors,
                                    &child.file_id,
                                    actual_root_id.as_deref(),
                                ) {
                                Some(child.file_id.clone())
                            } else {
                                None
                            };
                            let entry =
                                delta_node_to_entry(child, child_raw.clone(), child_nfc.clone());
                            if tx.send(Ok(entry)).await.is_err() {
                                return;
                            }
                            if let Some(fid) = next_id {
                                let next_anc = AncestorNode::push(&item.ancestors, fid.as_str());
                                queue.push_back(CachedQueueItem {
                                    source: QueueSource::Local { dir_id: fid },
                                    dir_raw: child_raw,
                                    dir_nfc: child_nfc,
                                    ancestors: next_anc,
                                    from_shortcut: item.from_shortcut,
                                });
                            }
                        }

                        if !pending_file_shortcuts.is_empty()
                            && !resolve_and_emit_file_shortcuts(
                                &backend,
                                pending_file_shortcuts,
                                &tx,
                            )
                            .await
                        {
                            return;
                        }

                        for (_sc, _is_folder, child_raw, child_nfc, tid_owned) in local_shortcut_ids
                        {
                            let in_corpus = if tid_owned == scope.root_id {
                                true
                            } else {
                                match inventory
                                    .get_node_at_generation(&scope, pinned_gen, &tid_owned)
                                    .await
                                {
                                    Ok(Some(opt)) => opt.is_some(),
                                    Ok(None) => {
                                        let _ = tx
                                            .send(Err(Error::state_store(
                                                "Google Drive inventory generation changed or was cleared during folder shortcut resolution; aborting to prevent torn observation",
                                            )))
                                            .await;
                                        return;
                                    }
                                    Err(e) => {
                                        let _ = tx.send(Err(e)).await;
                                        return;
                                    }
                                }
                            };
                            let next_anc = AncestorNode::push(&item.ancestors, tid_owned.as_str());
                            let source = if in_corpus {
                                QueueSource::Local { dir_id: tid_owned }
                            } else {
                                QueueSource::Remote {
                                    dir_id: tid_owned,
                                    page_token: None,
                                }
                            };
                            queue.push_back(CachedQueueItem {
                                source,
                                dir_raw: child_raw,
                                dir_nfc: child_nfc,
                                ancestors: next_anc,
                                from_shortcut: true,
                            });
                        }
                    }
                    QueueSource::Remote { dir_id, page_token } => {
                        let page = match backend
                            .list_children_remote_page(&dir_id, page_token.as_deref())
                            .await
                        {
                            Ok(p) => p,
                            Err(e)
                                if item.from_shortcut
                                    && matches!(
                                        e.kind,
                                        ErrorKind::PermissionDenied | ErrorKind::NotFound
                                    ) =>
                            {
                                warn!(
                                    dir_id = %dir_id,
                                    path = %item.dir_nfc,
                                    error = %e,
                                    "skipping inaccessible external folder shortcut target in changes-feed mode"
                                );
                                continue;
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e)).await;
                                return;
                            }
                        };
                        if page.incomplete_search {
                            let _ = tx
                                .send(Err(Error::protocol(
                                    "Google Drive returned incompleteSearch=true during shortcut target listing; blocking incomplete observation",
                                )))
                                .await;
                            return;
                        }
                        let mut pending_file_shortcuts: Vec<PendingFileShortcut> = Vec::new();
                        for file in page.files {
                            if (!backend.inner.cfg.trashed_only && file.trashed)
                                || is_exportable_workspace_doc(&file.mime_type)
                            {
                                continue;
                            }
                            let Ok(child_nfc) = item.dir_nfc.join(&file.name) else {
                                continue;
                            };
                            let rel_depth = child_nfc.segments().count().saturating_sub(base_depth);
                            if effective_max_depth.is_some_and(|limit| rel_depth > limit) {
                                continue;
                            }
                            let can_descend =
                                effective_max_depth.is_none_or(|limit| rel_depth < limit);
                            let child_raw = join_raw_seg(&item.dir_raw, &file.name);

                            if file.mime_type == SHORTCUT_MIME {
                                let Some(sd) = &file.shortcut_details else {
                                    continue;
                                };
                                let sc_mtime = file
                                    .modified_time
                                    .as_deref()
                                    .map(parse_rfc3339_nanos)
                                    .unwrap_or(0);
                                if sd.target_mime_type == FOLDER_MIME {
                                    if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                        continue;
                                    }
                                    if !tracker.try_enter(
                                        &item.ancestors,
                                        &sd.target_id,
                                        actual_root_id.as_deref(),
                                    ) {
                                        continue;
                                    }
                                    let entry = shortcut_target_to_entry(
                                        &file.id,
                                        Some(&dir_id),
                                        sc_mtime,
                                        true,
                                        None,
                                        child_raw.clone(),
                                        child_nfc.clone(),
                                    );
                                    if tx.send(Ok(entry)).await.is_err() {
                                        return;
                                    }
                                    if can_descend {
                                        let next_anc = AncestorNode::push(
                                            &item.ancestors,
                                            sd.target_id.as_str(),
                                        );
                                        queue.push_back(CachedQueueItem {
                                            source: QueueSource::Remote {
                                                dir_id: sd.target_id.clone(),
                                                page_token: None,
                                            },
                                            dir_raw: child_raw,
                                            dir_nfc: child_nfc,
                                            ancestors: next_anc,
                                            from_shortcut: true,
                                        });
                                    }
                                } else if sd.target_mime_type == SHORTCUT_MIME {
                                    match backend.resolve_shortcut_target(file.clone()).await {
                                        Ok(Some(resolved_target)) => {
                                            let resolved_is_dir =
                                                resolved_target.mime_type == FOLDER_MIME;
                                            if resolved_is_dir {
                                                if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                                    continue;
                                                }
                                                if !tracker.try_enter(
                                                    &item.ancestors,
                                                    &resolved_target.id,
                                                    actual_root_id.as_deref(),
                                                ) {
                                                    continue;
                                                }
                                            }
                                            let entry = ResolvedDriveNode {
                                                node: file,
                                                target: Some(resolved_target.clone()),
                                            }
                                            .into_entry(
                                                &backend,
                                                child_raw.clone(),
                                                child_nfc.clone(),
                                            );
                                            if tx.send(Ok(entry)).await.is_err() {
                                                return;
                                            }
                                            if resolved_is_dir && can_descend {
                                                let next_anc = AncestorNode::push(
                                                    &item.ancestors,
                                                    resolved_target.id.as_str(),
                                                );
                                                queue.push_back(CachedQueueItem {
                                                    source: QueueSource::Remote {
                                                        dir_id: resolved_target.id,
                                                        page_token: None,
                                                    },
                                                    dir_raw: child_raw,
                                                    dir_nfc: child_nfc,
                                                    ancestors: next_anc,
                                                    from_shortcut: true,
                                                });
                                            }
                                        }
                                        Ok(None) => {}
                                        Err(e) => {
                                            let _ = tx.send(Err(e)).await;
                                            return;
                                        }
                                    }
                                } else if !is_exportable_workspace_doc(&sd.target_mime_type) {
                                    pending_file_shortcuts.push(PendingFileShortcut {
                                        shortcut_id: file.id,
                                        shortcut_parent_id: dir_id.clone(),
                                        shortcut_mtime_ns: sc_mtime,
                                        target_id: sd.target_id.clone(),
                                        child_raw,
                                        child_nfc,
                                    });
                                }
                                continue;
                            }

                            let is_dir = file.mime_type == FOLDER_MIME;
                            if is_dir && pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                continue;
                            }
                            let next_id = if is_dir
                                && can_descend
                                && tracker.try_enter(
                                    &item.ancestors,
                                    &file.id,
                                    actual_root_id.as_deref(),
                                ) {
                                Some(file.id.clone())
                            } else {
                                None
                            };
                            let entry = backend.drive_file_to_entry(
                                &file,
                                child_raw.clone(),
                                child_nfc.clone(),
                            );
                            if tx.send(Ok(entry)).await.is_err() {
                                return;
                            }
                            if let Some(fid) = next_id {
                                let next_anc = AncestorNode::push(&item.ancestors, fid.as_str());
                                queue.push_back(CachedQueueItem {
                                    source: QueueSource::Remote {
                                        dir_id: fid,
                                        page_token: None,
                                    },
                                    dir_raw: child_raw,
                                    dir_nfc: child_nfc,
                                    ancestors: next_anc,
                                    from_shortcut: true,
                                });
                            }
                        }

                        if !pending_file_shortcuts.is_empty()
                            && !resolve_and_emit_file_shortcuts(
                                &backend,
                                pending_file_shortcuts,
                                &tx,
                            )
                            .await
                        {
                            return;
                        }
                        if let Some(next_tok) = page.next_page_token {
                            queue.push_front(CachedQueueItem {
                                source: QueueSource::Remote {
                                    dir_id,
                                    page_token: Some(next_tok),
                                },
                                dir_raw: item.dir_raw,
                                dir_nfc: item.dir_nfc,
                                ancestors: item.ancestors,
                                from_shortcut: item.from_shortcut,
                            });
                        }
                    }
                }
            }
        });

        Ok(crate::common::rx_to_entry_stream(rx))
    }

    pub(super) async fn is_under_root(
        &self,
        scope: &DeltaScope,
        file_id: &str,
        initial_parent: Option<&str>,
        root_id: &str,
        batch_parents: &HashMap<String, Option<String>>,
        ancestry_cache: &mut HashMap<String, Option<String>>,
    ) -> Result<bool> {
        if file_id == root_id {
            return Ok(true);
        }
        let mut cursor = initial_parent.map(str::to_string);
        let mut seen = HashSet::new();
        seen.insert(file_id.to_string());

        for _ in 0..MAX_ANCESTOR_HOPS {
            let Some(pid) = cursor else {
                return Ok(false);
            };
            if pid == root_id
                || (root_id == "root"
                    && self
                        .inner
                        .actual_root_id
                        .get()
                        .is_some_and(|actual| actual == &pid))
            {
                return Ok(true);
            }
            if !seen.insert(pid.clone()) {
                // Parent cycle -> treat as outside root.
                return Ok(false);
            }
            if let Some(next_p) = batch_parents.get(&pid) {
                cursor = next_p.clone();
                continue;
            }
            if let Some(next_p) = ancestry_cache.get(&pid) {
                cursor = next_p.clone();
                continue;
            }
            // Check persistent SQLite inventory before probing Drive over HTTP!
            if let Some(local_node) = self.inner.inventory.get_node(scope, &pid).await? {
                if ancestry_cache.len() >= MAX_ANCESTRY_CACHE_ENTRIES {
                    ancestry_cache.clear();
                }
                if !self.inner.cfg.trashed_only && local_node.trashed {
                    ancestry_cache.insert(pid, None);
                    return Ok(false);
                }
                let next_p = local_node.parent_id;
                ancestry_cache.insert(pid, next_p.clone());
                cursor = next_p;
                continue;
            }
            // If tracking `"root"` (and not in `shared_with_me` mode), resolve its real
            // alphanumeric Drive ID once before treating an uncached top-level parent as outside root!
            if root_id == "root"
                && !self.inner.cfg.shared_with_me
                && self.inner.actual_root_id.get().is_none()
                && let Some(actual_root) = self.ensure_actual_root_id().await?
                && actual_root == pid
            {
                return Ok(true);
            }
            // Unknown parent not in local graph -> probe Drive once, tolerating 403 on
            // unrelated Shared Drive / "Shared with me" parent folders!
            if ancestry_cache.len() >= MAX_ANCESTRY_CACHE_ENTRIES {
                ancestry_cache.clear();
            }
            match self.get_file_by_id_tolerating_403(&pid).await? {
                ProbeFileOutcome::Found(parent_file)
                    if self.inner.cfg.trashed_only || !parent_file.trashed =>
                {
                    let next_p = parent_file.parents.first().cloned();
                    ancestry_cache.insert(pid, next_p.clone());
                    cursor = next_p;
                }
                ProbeFileOutcome::Found(_)
                | ProbeFileOutcome::NotFound
                | ProbeFileOutcome::Forbidden => {
                    ancestry_cache.insert(pid, None);
                    return Ok(false);
                }
            }
        }
        Ok(false)
    }

    pub(super) fn drive_file_to_node(
        &self,
        f: &DriveFile,
        fallback_parent: Option<&str>,
    ) -> DeltaNodeRecord {
        let mtime_ns = f
            .modified_time
            .as_deref()
            .map(parse_rfc3339_nanos)
            .unwrap_or(0);
        let nfc_name: String = f.name.nfc().collect();
        let (kind, size, md5) = if f.mime_type == SHORTCUT_MIME {
            let encoded = f
                .shortcut_details
                .as_ref()
                .map(|sd| encode_shortcut_ref(&sd.target_mime_type, &sd.target_id));
            (EntryKind::Symlink, 0, encoded)
        } else if f.mime_type == FOLDER_MIME {
            (EntryKind::Directory, 0, f.md5_checksum.clone())
        } else {
            (EntryKind::File, f.size, f.md5_checksum.clone())
        };
        DeltaNodeRecord {
            file_id: f.id.clone(),
            parent_id: self.normalize_parent_id(f.parents.first().cloned(), fallback_parent),
            raw_name: f.name.clone(),
            nfc_name,
            kind,
            size,
            mtime_ns,
            md5,
            trashed: f.trashed,
            generation: 1,
            updated_at: self.inner.clock.now_unix_secs(),
        }
    }

    pub(super) fn drive_file_to_entry(
        &self,
        f: &DriveFile,
        raw_path: impl AsRef<str>,
        nfc_path: RelPath,
    ) -> Entry {
        let is_dir = f.mime_type == FOLDER_MIME
            || (f.mime_type == SHORTCUT_MIME
                && f.shortcut_details
                    .as_ref()
                    .is_some_and(|sd| sd.target_mime_type == FOLDER_MIME));
        let kind = if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let mtime_ns = f
            .modified_time
            .as_deref()
            .map(parse_rfc3339_nanos)
            .unwrap_or(0);
        let checksum = if is_dir { None } else { f.best_checksum() };
        Entry {
            node_id: Some(NodeId(f.id.clone())),
            parent_id: f.parents.first().cloned().map(NodeId),
            raw_path: rship_core::types::raw_path_override(&nfc_path, raw_path.as_ref()),
            nfc_path,
            kind,
            size: if is_dir { 0 } else { f.size },
            mtime_ns,
            ctime_ns: None,
            etag: if is_dir { None } else { f.md5_checksum.clone() },
            checksum,
        }
    }

    /// Persist a single Drive file/shortcut metadata record into the local `inventory` cache
    /// when a delta-tracked inventory (`change_token`) is active for this scope.
    pub(super) async fn cache_node(&self, f: &DriveFile, fallback_parent: Option<&str>) {
        if !self.inner.cfg.effective_use_changes_feed() {
            return;
        }
        if (!self.inner.cfg.trashed_only && f.trashed) || is_exportable_workspace_doc(&f.mime_type)
        {
            return;
        }
        if f.mime_type == SHORTCUT_MIME
            && f.shortcut_details.as_ref().is_none_or(|sd| {
                sd.target_mime_type != FOLDER_MIME
                    && is_exportable_workspace_doc(&sd.target_mime_type)
            })
        {
            return;
        }
        let scope = self.scope();
        if self.inner.cfg.effective_metadata_cache() == MetadataCacheMode::Auto
            && self.is_in_overflow_cooldown(&scope).await
        {
            return;
        }
        // Never write orphan nodes into persistent SQLite before a delta `change_token`
        // exists (e.g. cold `MetadataCacheMode::Auto` single-file uploads), so unverified
        // rows can never outlive external renames or trashes.
        if self
            .inner
            .inventory
            .get_change_token(&scope)
            .await
            .ok()
            .flatten()
            .is_none()
        {
            return;
        }
        if fallback_parent.is_none()
            && !self.inner.cfg.shared_with_me
            && self.inner.cfg.effective_root_id() == "root"
            && self.inner.actual_root_id.get().is_none()
            && f.parents.first().is_some_and(|p| p != "root")
        {
            let _ = self.ensure_actual_root_id().await;
        }
        let rec = self.drive_file_to_node(f, fallback_parent);
        let _ = self
            .inner
            .inventory
            .apply_change_batch(
                &scope,
                DeltaChangeBatch {
                    expected_token: None,
                    upserts: vec![rec],
                    remove_file_ids: vec![],
                    evict_subtree_root_ids: vec![],
                    new_start_page_token: None,
                    validated_at: None,
                    updated_at: self.inner.clock.now_unix_secs(),
                },
            )
            .await;
    }
}
