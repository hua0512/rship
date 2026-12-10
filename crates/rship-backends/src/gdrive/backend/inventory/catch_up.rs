//! Incremental `changes.list` catch-up, token CAS commits, and root-ancestry checks.

use rship_core::state::{
    DeltaChangeBatch, DeltaCommitOutcome, DeltaNodeRecord, DeltaScope, InventoryLockGuard,
};
use rship_core::types::EntryKind;
use rship_core::{ErrorKind, Result};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::OwnedMutexGuard;
use tracing::{info, warn};

use crate::common::delta::{
    CATCH_UP_COALESCE_WAIT, MAX_CATCH_UP_CAS_ATTEMPTS, try_acquire_sync_lock_bounded,
};
use crate::gdrive::changes::ChangesSyncReport;
use crate::gdrive::query::{FOLDER_MIME, SHORTCUT_MIME, is_exportable_workspace_doc};

use super::super::tree::{ChangesPageOutcome, ProbeFileOutcome};
use super::super::{DriveChange, DriveFile, GdriveBackend, MAX_ANCESTOR_HOPS, RawDriveChange};

enum ChangeKind {
    File(Box<DriveChange>),
    Ignore,
    Resync(String),
}
use super::bootstrap::CrawlMovedInOutcome;
use super::{
    CatchUpOutcome, CatchUpPolicy, FeedCoverage, INVENTORY_FLUSH_BATCH, MAX_ANCESTRY_CACHE_ENTRIES,
    NeedsLiveReason,
};

impl GdriveBackend {
    /// Top level of the shared-with-me root, read one page at a time: the ids of every
    /// eligible item (the change loop uses them to recognise top-level shared items, whose
    /// parents the feed cannot place under the root) and only the items that are new or
    /// differ from their stored record. Memory and the commit batch grow with what changed,
    /// not with everything shared with the user; the id set stays proportional to the
    /// number of top-level shared items.
    async fn shared_top_level_changes(
        &self,
        scope: &DeltaScope,
    ) -> Result<(Vec<DriveFile>, HashSet<String>, bool)> {
        let mut changed = Vec::new();
        let mut ids = HashSet::new();
        let mut incomplete = false;
        let mut page_token: Option<String> = None;
        loop {
            let page = self
                .list_children_remote_page(&scope.root_id, page_token.as_deref())
                .await?;
            incomplete |= page.incomplete_search;
            let page_ids: Vec<String> = page.files.iter().map(|f| f.id.clone()).collect();
            let stored = self
                .inner
                .inventory
                .get_nodes_batch(scope, &page_ids)
                .await?;
            for f in page.files {
                if (self.inner.cfg.trashed_only || !f.trashed)
                    && !is_exportable_workspace_doc(&f.mime_type)
                {
                    ids.insert(f.id.clone());
                }
                let unchanged = stored.get(&f.id).is_some_and(|prev| {
                    same_node_state(prev, &self.drive_file_to_node(&f, Some(&scope.root_id)))
                });
                if !unchanged {
                    changed.push(f);
                } else if let Some(sd) = &f.shortcut_details
                    && f.mime_type == SHORTCUT_MIME
                    && (sd.target_mime_type == FOLDER_MIME
                        || !is_exportable_workspace_doc(&sd.target_mime_type))
                {
                    self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
                }
            }
            match page.next_page_token {
                Some(tok) => page_token = Some(tok),
                None => break,
            }
        }
        Ok((changed, ids, incomplete))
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
    pub(in crate::gdrive::backend) async fn catch_up(
        &self,
        policy: CatchUpPolicy,
    ) -> Result<CatchUpOutcome> {
        let scope = self.scope();
        let local_guard = Arc::clone(&self.inner.sync_lock).lock_owned().await;
        let cross_guard = match try_acquire_sync_lock_bounded(
            self.inner.scope_locker.as_ref(),
            &scope,
            self.inner.clock.as_ref(),
            CATCH_UP_COALESCE_WAIT,
        )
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

    /// One catch-up while holding the coalescing locks: read the change feed, plan the
    /// batch that brings the snapshot up to date, and commit it with a token
    /// compare-and-swap, starting over from the current token when a peer advanced it.
    pub(super) async fn catch_up_with_locks(
        &self,
        policy: CatchUpPolicy,
        local_guard: OwnedMutexGuard<()>,
        cross_guard: Option<InventoryLockGuard>,
    ) -> Result<CatchUpOutcome> {
        if let FeedCoverage::Uncovered(reason) = self.feed_coverage().await? {
            return Err(Self::uncovered_feed_error(reason));
        }
        let scope = self.scope();
        let mut locks = Some((local_guard, cross_guard));

        for attempt in 0..MAX_CATCH_UP_CAS_ATTEMPTS {
            let Some(initial_token) = self.inner.inventory.get_change_token(&scope).await? else {
                drop(locks.take());
                return if policy.allow_rebuild {
                    self.run_rebuild_for_catch_up().await
                } else {
                    Ok(CatchUpOutcome::NeedsLive(NeedsLiveReason::NoToken))
                };
            };

            let mut report = ChangesSyncReport::default();
            let (latest_changes, final_new_token) = match self
                .read_change_feed(&scope, &initial_token, policy, &mut report)
                .await?
            {
                FeedRead::Complete {
                    changes,
                    new_start_page_token,
                } => (changes, new_start_page_token),
                FeedRead::Unusable(reason) => {
                    if policy.allow_rebuild {
                        self.log_feed_rebuild(&scope, reason);
                        // Release every lock before crawling so no peer waits on this rebuild.
                        drop(locks.take());
                        return self.run_rebuild_for_catch_up().await;
                    }
                    return Ok(self.needs_live_without_rebuild(&scope, reason, &initial_token));
                }
            };

            let Some(plan) = self
                .plan_change_batch(&scope, latest_changes, &mut report)
                .await?
            else {
                // The moved-in subtree crawl exceeded `sync_changes_mem_cap`.
                if policy.allow_rebuild {
                    // Drop every lock guard before running the leased bootstrap.
                    drop(locks.take());
                    return self.run_rebuild_for_catch_up().await;
                }
                return Ok(CatchUpOutcome::NeedsLive(NeedsLiveReason::MemCapExceeded));
            };

            // Atomic Observation Completeness Gate: when `incompleteSearch=true` occurred,
            // skip `apply_change_batch_cas` completely so `delta_nodes` and `scope_meta.token`
            // remain at the prior atomic checkpoint and callers decide how to react.
            if report.incomplete_search {
                return Ok(CatchUpOutcome::Fresh(report));
            }

            let now = self.inner.clock.now_unix_secs();
            report.new_start_page_token = final_new_token.clone();
            let batch = plan.into_batch(initial_token, final_new_token, now);
            match self
                .inner
                .inventory
                .apply_change_batch_cas(&scope, batch)
                .await?
            {
                DeltaCommitOutcome::Applied => {
                    self.clear_stale_catch_up_token();
                    self.note_l1_validated_at(Some(now));
                    return Ok(CatchUpOutcome::Fresh(report));
                }
                DeltaCommitOutcome::StaleToken { current_token } => {
                    warn!(
                        remote = %scope.remote_name,
                        ?current_token,
                        attempt = attempt + 1,
                        "Google Drive inventory token advanced concurrently during catch_up; retrying from current cursor"
                    );
                }
            }
        }

        Ok(CatchUpOutcome::NeedsLive(
            NeedsLiveReason::CasRetriesExhausted,
        ))
    }

    /// Read `changes.list` from `start_token` to its end, keeping only the latest change
    /// per item.
    async fn read_change_feed(
        &self,
        scope: &DeltaScope,
        start_token: &str,
        policy: CatchUpPolicy,
        report: &mut ChangesSyncReport,
    ) -> Result<FeedRead> {
        let mut page_token = start_token.to_string();
        // Deduplicate by `file_id` on the fly (Drive `changes.list` returns full current
        // snapshots, so the last entry for a `file_id` is authoritative) and skip
        // export-only Workspace docs (which are never stored in `delta_nodes`) BEFORE
        // counting against `sync_changes_mem_cap`.
        let mut latest_changes: HashMap<String, DriveChange> = HashMap::new();
        let mem_cap = self.inner.cfg.sync_changes_mem_cap;
        loop {
            let page = match self.fetch_changes_page(&page_token).await? {
                ChangesPageOutcome::TokenExpired => {
                    return Ok(FeedRead::Unusable(NeedsLiveReason::TokenExpired));
                }
                ChangesPageOutcome::Page(page) => page,
            };
            report.pages_processed += 1;
            let mut needs_resync = false;
            for raw in page.changes {
                let ch = match self.classify_change(raw) {
                    ChangeKind::File(ch) => *ch,
                    ChangeKind::Ignore => continue,
                    ChangeKind::Resync(reason) => {
                        warn!(
                            remote = %scope.remote_name,
                            reason = %reason,
                            "Google Drive change feed cannot be applied incrementally"
                        );
                        needs_resync = true;
                        break;
                    }
                };
                if !ch.removed
                    && ch
                        .file
                        .as_ref()
                        .is_some_and(|f| is_exportable_workspace_doc(&f.mime_type))
                {
                    continue;
                }
                latest_changes.insert(ch.file_id.clone(), ch);
            }

            if needs_resync {
                // The snapshot cannot be updated from this feed: rebuild it (or
                // list live) exactly like after an expired page token.
                return Ok(FeedRead::Unusable(NeedsLiveReason::TokenExpired));
            }
            if latest_changes.len() > mem_cap {
                return Ok(FeedRead::Unusable(NeedsLiveReason::MemCapExceeded));
            }
            if policy
                .max_pages
                .is_some_and(|lim| report.pages_processed > lim)
            {
                return Ok(FeedRead::Unusable(NeedsLiveReason::MaxPagesExceeded));
            }

            if let Some(next) = page.next_page_token
                && !next.is_empty()
            {
                if policy
                    .max_pages
                    .is_some_and(|lim| report.pages_processed >= lim)
                {
                    return Ok(FeedRead::Unusable(NeedsLiveReason::MaxPagesExceeded));
                }
                page_token = next;
                continue;
            }
            return Ok(FeedRead::Complete {
                changes: latest_changes,
                new_start_page_token: page.new_start_page_token,
            });
        }
    }

    /// Log why an unusable feed makes the catch-up rebuild the inventory.
    fn log_feed_rebuild(&self, scope: &DeltaScope, reason: NeedsLiveReason) {
        match reason {
            NeedsLiveReason::TokenExpired => warn!(
                remote = %scope.remote_name,
                "Google Drive changes pageToken expired (410/400); rebuilding inventory in a shadow generation"
            ),
            NeedsLiveReason::MemCapExceeded => info!(
                remote = %scope.remote_name,
                sync_changes_mem_cap = self.inner.cfg.sync_changes_mem_cap,
                "Google Drive incremental changes backlog exceeded sync_changes_mem_cap; switching to bounded streaming shadow-generation rebuild"
            ),
            _ => {}
        }
    }

    /// Fall back to live lookups for an unusable feed when a rebuild is not allowed.
    fn needs_live_without_rebuild(
        &self,
        scope: &DeltaScope,
        reason: NeedsLiveReason,
        initial_token: &str,
    ) -> CatchUpOutcome {
        if reason == NeedsLiveReason::TokenExpired {
            warn!(
                remote = %scope.remote_name,
                "Google Drive changes pageToken expired (410/400) while rebuild is disallowed; falling back to live lookup"
            );
        }
        // Remember in-process that `initial_token` cannot catch up without a rebuild so
        // repeat `ls`/`copy` calls on this backend stream live immediately without
        // re-fetching wasted pages while leaving `scope_meta.token` intact.
        if matches!(
            reason,
            NeedsLiveReason::TokenExpired
                | NeedsLiveReason::MemCapExceeded
                | NeedsLiveReason::MaxPagesExceeded
        ) {
            self.mark_token_stale_for_catch_up(initial_token);
        }
        CatchUpOutcome::NeedsLive(reason)
    }

    /// Turn the latest change per item into the batch that brings the snapshot up to
    /// date, including the subtrees of folders that moved into the scope. `None` when
    /// crawling those subtrees exceeds `sync_changes_mem_cap`.
    async fn plan_change_batch(
        &self,
        scope: &DeltaScope,
        latest_changes: HashMap<String, DriveChange>,
        report: &mut ChangesSyncReport,
    ) -> Result<Option<ChangePlan>> {
        let existing_nodes = self.load_changed_nodes(scope, &latest_changes).await?;
        let (shared_top_files, shared_top_ids, shared_top_incomplete) =
            if self.inner.cfg.shared_with_me {
                self.shared_top_level_changes(scope).await?
            } else {
                (Vec::new(), HashSet::new(), false)
            };
        if shared_top_incomplete {
            report.incomplete_search = true;
        }
        let batch_parents = self.batch_parents(scope, &latest_changes, &shared_top_ids);

        let mut planner = ChangePlanner {
            backend: self,
            scope,
            existing_nodes,
            shared_top_ids,
            batch_parents,
            ancestry_cache: HashMap::new(),
            plan: ChangePlan::default(),
        };
        for (_, ch) in latest_changes {
            planner.plan_change(ch).await?;
        }
        if self.inner.cfg.shared_with_me && !shared_top_files.is_empty() {
            planner.plan_shared_top_level(shared_top_files).await?;
        }
        let mut plan = planner.into_plan();
        report.removed_nodes = plan.remove_file_ids.len();
        report.evicted_subtrees = plan.evict_subtree_root_ids.len();

        // Prune any directory that was moved-in earlier in the batch and later
        // removed, trashed, or moved out before crawling its subtree.
        let upserts = &plan.upserts;
        plan.moved_in_dirs.retain(|id| upserts.contains_key(id));

        // Crawl moved-in directories WITHOUT flushing mid-crawl, bounded by `sync_changes_mem_cap`.
        let mem_cap = self.inner.cfg.sync_changes_mem_cap;
        match self
            .crawl_moved_in_subtrees(
                std::mem::take(&mut plan.moved_in_dirs),
                mem_cap,
                &mut plan.upserts,
                report,
            )
            .await?
        {
            CrawlMovedInOutcome::Complete => {}
            CrawlMovedInOutcome::ExceededCap => {
                info!(
                    remote = %scope.remote_name,
                    upserts = plan.upserts.len(),
                    sync_changes_mem_cap = mem_cap,
                    "Google Drive moved-in subtree crawl exceeded sync_changes_mem_cap"
                );
                return Ok(None);
            }
        }
        report.upserted_nodes = plan.upserts.len();
        Ok(Some(plan))
    }

    /// Stored records of the changed items, queried for ONLY the unique changed
    /// `file_id`s (O(delta) instead of loading the entire million-node Drive graph into
    /// RAM).
    async fn load_changed_nodes(
        &self,
        scope: &DeltaScope,
        latest_changes: &HashMap<String, DriveChange>,
    ) -> Result<HashMap<String, DeltaNodeRecord>> {
        let unique_changed_ids: Vec<String> = latest_changes.keys().cloned().collect();
        let mut existing_nodes: HashMap<String, DeltaNodeRecord> =
            HashMap::with_capacity(unique_changed_ids.len());
        for chunk in unique_changed_ids.chunks(INVENTORY_FLUSH_BATCH) {
            let part = self.inner.inventory.get_nodes_batch(scope, chunk).await?;
            existing_nodes.extend(part);
        }
        Ok(existing_nodes)
    }

    /// Updated parent pointers from all changes (`None` for removed or trashed items), so
    /// a child appearing before its newly-moved parent in the same batch resolves cleanly.
    fn batch_parents(
        &self,
        scope: &DeltaScope,
        latest_changes: &HashMap<String, DriveChange>,
        shared_top_ids: &HashSet<String>,
    ) -> HashMap<String, Option<String>> {
        let mut batch_parents: HashMap<String, Option<String>> =
            HashMap::with_capacity(latest_changes.len());
        for ch in latest_changes.values() {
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
        batch_parents
    }

    /// Sort one raw feed entry: a file change to apply, an entry about a shared drive
    /// itself to skip, or something the snapshot cannot absorb incrementally.
    fn classify_change(&self, raw: RawDriveChange) -> ChangeKind {
        let is_drive_change = raw.change_type.as_deref() == Some("drive");
        if !is_drive_change && let Some(file_id) = raw.file_id.filter(|id| !id.is_empty()) {
            return ChangeKind::File(Box::new(DriveChange {
                file_id,
                removed: raw.removed,
                file: raw.file,
            }));
        }
        if is_drive_change {
            // Renames and membership changes of a shared drive do not change any path
            // below it. Losing access to the drive that holds the root does: rebuild,
            // which reports the missing root instead of serving the old snapshot.
            let ours = matches!(
                self.inner.feed_coverage.get(),
                Some(FeedCoverage::SharedDrive(d)) if raw.drive_id.as_deref() == Some(d.as_str())
            );
            if raw.removed && ours {
                return ChangeKind::Resync(format!(
                    "shared drive `{}` holding the root was removed or is no longer accessible",
                    raw.drive_id.unwrap_or_default()
                ));
            }
            return ChangeKind::Ignore;
        }
        ChangeKind::Resync(format!(
            "change entry without fileId (changeType {:?})",
            raw.change_type
        ))
    }

    pub(in crate::gdrive::backend) async fn is_under_root(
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
}

/// Whether two records describe the same item state (ignoring bookkeeping fields).
fn same_node_state(a: &DeltaNodeRecord, b: &DeltaNodeRecord) -> bool {
    a.parent_id == b.parent_id
        && a.raw_name == b.raw_name
        && a.nfc_name == b.nfc_name
        && a.kind == b.kind
        && a.size == b.size
        && a.mtime_ns == b.mtime_ns
        && a.md5 == b.md5
        && a.trashed == b.trashed
}

/// How reading the change feed ended.
enum FeedRead {
    /// The whole feed was read: the latest change per item, and the token to resume from.
    Complete {
        changes: HashMap<String, DriveChange>,
        new_start_page_token: Option<String>,
    },
    /// The feed cannot bring the snapshot up to date (see the reason).
    Unusable(NeedsLiveReason),
}

/// What one catch-up attempt commits, built change by change.
#[derive(Default)]
struct ChangePlan {
    /// Records to write, by id (the moved-in crawl's included); its size is the
    /// report's `upserted_nodes`.
    upserts: HashMap<String, DeltaNodeRecord>,
    remove_file_ids: Vec<String>,
    evict_subtree_root_ids: Vec<String>,
    /// Real directories that were NOT previously tracked (newly created or moved IN from
    /// outside `root_id`). Their subtrees are crawled because Drive's `changes.list`
    /// does NOT emit change events for pre-existing descendants!
    moved_in_dirs: Vec<String>,
    /// Ids the feed removed, trashed, or excluded as export-only Workspace docs; the
    /// shared top-level pass must not add them back.
    suppressed_ids: HashSet<String>,
}

impl ChangePlan {
    /// Remove `id` from the snapshot: its whole subtree when `subtree`, otherwise the
    /// item alone.
    fn remove(&mut self, id: &str, subtree: bool) {
        if subtree {
            self.evict_subtree_root_ids.push(id.to_string());
        } else {
            self.remove_file_ids.push(id.to_string());
        }
    }

    fn upsert(&mut self, rec: DeltaNodeRecord) {
        self.upserts.insert(rec.file_id.clone(), rec);
    }

    fn forget_upsert(&mut self, id: &str) {
        self.upserts.remove(id);
    }

    fn into_batch(
        self,
        expected_token: String,
        new_start_page_token: Option<String>,
        now: i64,
    ) -> DeltaChangeBatch {
        DeltaChangeBatch {
            expected_token: Some(expected_token),
            upserts: self.upserts.into_values().collect(),
            remove_file_ids: self.remove_file_ids,
            evict_subtree_root_ids: self.evict_subtree_root_ids,
            new_start_page_token,
            validated_at: Some(now),
            updated_at: now,
        }
    }
}

/// Places each change of one catch-up attempt into its [`ChangePlan`].
struct ChangePlanner<'a> {
    backend: &'a GdriveBackend,
    scope: &'a DeltaScope,
    /// Stored records of the changed items.
    existing_nodes: HashMap<String, DeltaNodeRecord>,
    /// Ids of the eligible top-level items of the shared-with-me root.
    shared_top_ids: HashSet<String>,
    /// See [`GdriveBackend::batch_parents`].
    batch_parents: HashMap<String, Option<String>>,
    /// Parents of ancestors looked up so far (see [`GdriveBackend::is_under_root`]).
    ancestry_cache: HashMap<String, Option<String>>,
    plan: ChangePlan,
}

impl ChangePlanner<'_> {
    /// The plan; every lookup table is dropped here, before the moved-in crawl.
    fn into_plan(self) -> ChangePlan {
        self.plan
    }

    async fn plan_change(&mut self, ch: DriveChange) -> Result<()> {
        let backend = self.backend;
        let was_known = self.existing_nodes.get(&ch.file_id);

        // Case 1: `removed: true` (often accompanied by `file: null`!)
        if ch.removed || ch.file.is_none() {
            backend.invalidate_dir_cache_for_id(&ch.file_id);
            let was_dir = was_known.is_some_and(|n| n.kind == EntryKind::Directory);
            self.plan.remove(&ch.file_id, was_dir);
            self.plan.forget_upsert(&ch.file_id);
            self.plan.suppressed_ids.insert(ch.file_id);
            return Ok(());
        }

        let file = ch.file.expect("checked ch.file.is_none() above");

        // Case 2: Trashed item -> evict subtree for directories, remove file/shortcut otherwise.
        if !backend.inner.cfg.trashed_only && file.trashed {
            backend.invalidate_dir_cache_for_id(&file.id);
            let is_dir = file.mime_type == FOLDER_MIME
                || was_known.is_some_and(|n| n.kind == EntryKind::Directory);
            self.plan.remove(&file.id, is_dir);
            self.plan.forget_upsert(&file.id);
            self.plan.suppressed_ids.insert(file.id);
            return Ok(());
        }

        // Case 3: Export-only Workspace docs (and shortcuts to them) are excluded.
        let is_workspace_doc_shortcut = file.mime_type == SHORTCUT_MIME
            && file.shortcut_details.as_ref().is_none_or(|sd| {
                sd.target_mime_type != FOLDER_MIME
                    && is_exportable_workspace_doc(&sd.target_mime_type)
            });
        if is_exportable_workspace_doc(&file.mime_type) || is_workspace_doc_shortcut {
            backend.invalidate_dir_cache_for_id(&file.id);
            if was_known.is_some() {
                self.plan.remove(&file.id, false);
            }
            self.plan.suppressed_ids.insert(file.id);
            return Ok(());
        }

        // Case 4: Live file/folder/shortcut.
        self.plan_live_item(&ch.file_id, file).await
    }

    /// Place the live file, folder or shortcut of the change `change_id` by whether its
    /// current ancestry leads to `scope.root_id`.
    async fn plan_live_item(&mut self, change_id: &str, file: DriveFile) -> Result<()> {
        let backend = self.backend;
        let scope = self.scope;
        let was_known = self.existing_nodes.get(change_id);
        let mut in_scope = backend
            .is_under_root(
                scope,
                &file.id,
                file.parents.first().map(String::as_str),
                &scope.root_id,
                &self.batch_parents,
                &mut self.ancestry_cache,
            )
            .await?;
        let mut fallback_parent: Option<&str> = None;
        if !in_scope
            && backend.inner.cfg.shared_with_me
            && (file.shared_with_me_time.is_some() || self.shared_top_ids.contains(&file.id))
        {
            in_scope = true;
            fallback_parent = Some(scope.root_id.as_str());
        }

        if !in_scope {
            // Moved OUT of tracked root -> evict entire subtree if it was tracked!
            backend.invalidate_dir_cache_for_id(&file.id);
            if let Some(prev) = was_known {
                self.plan.remove(
                    &file.id,
                    prev.kind == EntryKind::Directory || file.mime_type == FOLDER_MIME,
                );
            }
            self.plan.forget_upsert(&file.id);
            return Ok(());
        }

        // Inside tracked root!
        if file.mime_type == SHORTCUT_MIME
            && let Some(sd) = &file.shortcut_details
        {
            backend.record_shortcut_target(&file.id, &sd.target_id, &sd.target_mime_type);
        }
        let rec = backend.drive_file_to_node(&file, fallback_parent);
        let is_dir = rec.kind == EntryKind::Directory;
        if is_dir {
            // Only evict L0 dir_id_cache when a folder is newly discovered or its
            // path identity (parent, name, kind, trashed) actually changed — avoiding
            // wiping cached subtrees on metadata/mtime echoes of our own newly created
            // folders during mid-transfer 60s L1 validations.
            let identity_changed = was_known.is_none_or(|prev| {
                prev.kind != EntryKind::Directory
                    || prev.parent_id != rec.parent_id
                    || prev.nfc_name != rec.nfc_name
                    || prev.raw_name != rec.raw_name
                    || prev.trashed != rec.trashed
            });
            if identity_changed {
                backend.invalidate_dir_cache_for_id(&file.id);
            }
        } else if file.mime_type != SHORTCUT_MIME {
            backend.record_regular_file(&file.id);
        }
        let moved_in = is_dir && was_known.is_none();
        self.plan.upsert(rec);
        if moved_in {
            self.plan.moved_in_dirs.push(file.id);
        }
        Ok(())
    }

    /// Add the top-level shared-with-me items that changed but have no change entry.
    async fn plan_shared_top_level(&mut self, shared_top_files: Vec<DriveFile>) -> Result<()> {
        let backend = self.backend;
        let trashed_only = backend.inner.cfg.trashed_only;
        let mut dir_ids_to_check: Vec<String> = Vec::new();
        for f in &shared_top_files {
            if f.mime_type == FOLDER_MIME
                && (trashed_only || !f.trashed)
                && !self.plan.suppressed_ids.contains(&f.id)
                && !self.plan.upserts.contains_key(&f.id)
                && !self.existing_nodes.contains_key(&f.id)
            {
                dir_ids_to_check.push(f.id.clone());
            }
        }
        let known_shared_dirs = if dir_ids_to_check.is_empty() {
            HashMap::new()
        } else {
            backend
                .inner
                .inventory
                .get_nodes_batch(self.scope, &dir_ids_to_check)
                .await?
        };
        for f in shared_top_files {
            if self.plan.suppressed_ids.contains(&f.id)
                || self.plan.upserts.contains_key(&f.id)
                || !backend.admit_listed_item(&f)
            {
                continue;
            }
            let rec = backend.drive_file_to_node(&f, Some(self.scope.root_id.as_str()));
            let is_dir = rec.kind == EntryKind::Directory;
            let dir_was_known =
                self.existing_nodes.contains_key(&f.id) || known_shared_dirs.contains_key(&f.id);
            self.plan.upsert(rec);
            if is_dir && !dir_was_known {
                self.plan.moved_in_dirs.push(f.id);
            }
        }
        Ok(())
    }
}
