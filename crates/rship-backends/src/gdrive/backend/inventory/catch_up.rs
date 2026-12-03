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
use super::super::{DriveChange, GdriveBackend, MAX_ANCESTOR_HOPS};
use super::bootstrap::CrawlMovedInOutcome;
use super::{
    CatchUpOutcome, CatchUpPolicy, INVENTORY_FLUSH_BATCH, MAX_ANCESTRY_CACHE_ENTRIES,
    NeedsLiveReason,
};

impl GdriveBackend {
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

    pub(super) async fn catch_up_with_locks(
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
            // Deduplicate by `file_id` on the fly (Drive `changes.list` returns full current
            // snapshots, so the last entry for a `file_id` is authoritative) and skip
            // export-only Workspace docs (which are never stored in `delta_nodes`) BEFORE
            // counting against `sync_changes_mem_cap`.
            let mut latest_changes: HashMap<String, DriveChange> = HashMap::new();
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
                        for ch in page.changes {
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

                        if latest_changes.len() > mem_cap {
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
                drop(latest_changes);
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
                // Remember in-process that `initial_token` cannot catch up without a rebuild so
                // repeat `ls`/`copy` calls on this backend stream live immediately without
                // re-fetching wasted pages while leaving `scope_meta.token` intact.
                if matches!(
                    reason,
                    NeedsLiveReason::TokenExpired
                        | NeedsLiveReason::MemCapExceeded
                        | NeedsLiveReason::MaxPagesExceeded
                ) {
                    self.mark_token_stale_for_catch_up(&initial_token);
                }
                return Ok(CatchUpOutcome::NeedsLive(reason));
            }

            // Query ONLY the unique changed `file_id`s from persistent inventory (O(delta)
            // instead of loading the entire million-node Drive graph into RAM).
            let unique_changed_ids: Vec<String> = latest_changes.keys().cloned().collect();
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
            let mut ancestry_cache: HashMap<String, Option<String>> = HashMap::new();

            let mut upserts: HashMap<String, DeltaNodeRecord> = HashMap::new();
            let mut seen_upserted_ids: HashSet<String> = HashSet::new();
            let mut remove_file_ids: Vec<String> = Vec::new();
            let mut evict_subtree_root_ids: Vec<String> = Vec::new();
            let mut moved_in_dirs: Vec<String> = Vec::new();
            let mut suppressed_ids: HashSet<String> = HashSet::new();

            for (_, ch) in latest_changes {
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
                let rec = self.drive_file_to_node(&file, fallback_parent);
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
                        self.invalidate_dir_cache_for_id(&file.id);
                    }
                } else if file.mime_type != SHORTCUT_MIME {
                    self.record_regular_file(&file.id);
                }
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
                    continue;
                }
            }
        }

        Ok(CatchUpOutcome::NeedsLive(
            NeedsLiveReason::CasRetriesExhausted,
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
