//! ID-keyed `gdrive_nodes` graph cache and Google Drive `changes.list`
//! incremental synchronization engine.
//!
//! Handles all Drive change-feed edge cases (`CONFORMANCE_TESTS.md` §4):
//! - `removed: true` with empty/null `file` payload.
//! - `trashed: true` recursive subtree eviction for folders.
//! - Folder moved **into** tracked root -> recursive subtree crawl of its
//!   children (since `changes.list` only reports the moved folder itself!).
//! - Folder moved **out of** tracked root -> recursive subtree eviction from
//!   `gdrive_nodes`.
//! - `incompleteSearch: true` gate: refuses to advance `startPageToken` when
//!   any crawl page is incomplete, preserving Observation Completeness.

use async_trait::async_trait;
use rship_core::Result;
use rship_core::path::RelPath;
use rship_core::state::{
    BOOTSTRAP_LEASE_TTL_SECS, BootstrapBegin, BootstrapChunkResult, BootstrapSession,
    DeltaChangeBatch, DeltaCommitOutcome, DeltaInventoryStore, DeltaNodeRecord, DeltaScope,
    InProcessScopeLocker, InventoryLockGuard, ScopeLocker, ValidationState, delta_scope_lock_key,
};
use rship_core::types::{Checksum, Entry, EntryKind, HashKind, NodeId};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::RwLock;

/// Summary returned by [`crate::gdrive::GdriveBackend::bootstrap_inventory`] and
/// [`crate::gdrive::GdriveBackend::sync_changes`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangesSyncReport {
    pub bootstrapped: bool,
    pub pages_processed: usize,
    pub upserted_nodes: usize,
    pub removed_nodes: usize,
    pub crawled_moved_in_dirs: usize,
    pub evicted_subtrees: usize,
    pub incomplete_search: bool,
    /// Set when `MetadataCacheMode::Auto` aborted a cold full bootstrap after exceeding
    /// `max_inventory_nodes` and recorded the `overflowed_at` circuit breaker.
    pub overflowed: bool,
    /// Set when another task or process holds the scope's bootstrap lease (or took it over
    /// mid-crawl), signalling callers to stream live without waiting.
    pub bootstrap_busy: bool,
    pub new_start_page_token: Option<String>,
}

/// Thread-safe in-memory [`DeltaInventoryStore`] used as default when no SQLite
/// `StateActor` is wired (e.g. unit tests or ephemeral invocations).
#[derive(Debug, Default)]
pub struct InMemoryGdriveStore {
    inner: RwLock<HashMap<DeltaScope, InMemScopeState>>,
    scope_locker: InProcessScopeLocker,
}

#[derive(Debug, Default)]
struct InMemScopeState {
    token: Option<String>,
    active_generation: i64,
    last_allocated_gen: i64,
    overflowed_at: Option<i64>,
    validated_at: Option<i64>,
    lease_generation: Option<i64>,
    lease_owner: Option<String>,
    lease_heartbeat_at: Option<i64>,
    /// Keyed by `generation` -> `file_id -> DeltaNodeRecord`.
    generations: HashMap<i64, HashMap<String, DeltaNodeRecord>>,
}

impl InMemoryGdriveStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ScopeLocker for InMemoryGdriveStore {
    async fn acquire(&self, key: &str) -> Result<InventoryLockGuard> {
        self.scope_locker.acquire(key).await
    }

    async fn try_acquire(&self, key: &str) -> Result<Option<InventoryLockGuard>> {
        self.scope_locker.try_acquire(key).await
    }
}

#[async_trait]
impl DeltaInventoryStore for InMemoryGdriveStore {
    async fn get_change_token(&self, scope: &DeltaScope) -> Result<Option<String>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        Ok(guard.get(scope).and_then(|s| s.token.clone()))
    }

    async fn apply_change_batch_cas(
        &self,
        scope: &DeltaScope,
        batch: DeltaChangeBatch,
    ) -> Result<DeltaCommitOutcome> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        let st = guard.entry(scope.clone()).or_default();

        if let Some(ref expected) = batch.expected_token
            && st.token.as_deref() != Some(expected.as_str())
        {
            return Ok(DeltaCommitOutcome::StaleToken {
                current_token: st.token.clone(),
            });
        }

        if st.active_generation == 0 {
            st.last_allocated_gen = st.last_allocated_gen.saturating_add(1);
            st.active_generation = st.last_allocated_gen;
        }
        let active_gen = st.active_generation;
        let bucket = st.generations.entry(active_gen).or_default();

        // 1. Upserts first, so the subtree evictions below walk the parent pointers this
        // batch establishes: a node re-parented by this batch is not evicted with its former
        // ancestor. A node both upserted and evicted or removed ends up removed. Mirrors
        // the SQLite store (`rship_state` `apply_change_batch_cas_impl`).
        for mut rec in batch.upserts {
            rec.generation = active_gen;
            bucket.insert(rec.file_id.clone(), rec);
        }

        // 2. Recursive cycle-safe subtree eviction.
        for root_id in &batch.evict_subtree_root_ids {
            let mut to_remove = HashSet::new();
            let mut queue = VecDeque::new();
            queue.push_back(root_id.clone());
            while let Some(fid) = queue.pop_front() {
                if !to_remove.insert(fid.clone()) {
                    continue;
                }
                for (child_id, rec) in bucket.iter() {
                    if rec.parent_id.as_deref() == Some(fid.as_str())
                        && !to_remove.contains(child_id)
                    {
                        queue.push_back(child_id.clone());
                    }
                }
            }
            for fid in to_remove {
                bucket.remove(&fid);
            }
        }

        // 3. Individual removals.
        for fid in &batch.remove_file_ids {
            bucket.remove(fid);
        }

        // 4. Atomic token + validation timestamp update.
        if let Some(tok) = batch.new_start_page_token {
            st.token = Some(tok);
            st.overflowed_at = None;
        }
        if let Some(validated_at) = batch.validated_at {
            st.validated_at = Some(validated_at);
        }
        Ok(DeltaCommitOutcome::Applied)
    }

    async fn get_node(&self, scope: &DeltaScope, file_id: &str) -> Result<Option<DeltaNodeRecord>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        Ok(guard
            .get(scope)
            .filter(|s| s.active_generation > 0)
            .and_then(|s| s.generations.get(&s.active_generation))
            .and_then(|m| m.get(file_id))
            .cloned())
    }

    async fn get_nodes_batch(
        &self,
        scope: &DeltaScope,
        file_ids: &[String],
    ) -> Result<HashMap<String, DeltaNodeRecord>> {
        if file_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        let Some(m) = guard
            .get(scope)
            .filter(|s| s.active_generation > 0)
            .and_then(|s| s.generations.get(&s.active_generation))
        else {
            return Ok(HashMap::new());
        };
        let mut out = HashMap::with_capacity(file_ids.len());
        for fid in file_ids {
            if let Some(rec) = m.get(fid)
                && !rec.trashed
            {
                out.insert(fid.clone(), rec.clone());
            }
        }
        Ok(out)
    }

    async fn list_children(
        &self,
        scope: &DeltaScope,
        parent_id: &str,
    ) -> Result<Vec<DeltaNodeRecord>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        let Some(m) = guard
            .get(scope)
            .filter(|s| s.active_generation > 0)
            .and_then(|s| s.generations.get(&s.active_generation))
        else {
            return Ok(Vec::new());
        };
        Ok(m.values()
            .filter(|n| !n.trashed && n.parent_id.as_deref() == Some(parent_id))
            .cloned()
            .collect())
    }

    async fn get_active_generation(&self, scope: &DeltaScope) -> Result<Option<i64>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        Ok(guard
            .get(scope)
            .map(|s| s.active_generation)
            .filter(|&g| g > 0))
    }

    async fn list_children_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        parent_id: &str,
    ) -> Result<Option<Vec<DeltaNodeRecord>>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        let Some(st) = guard.get(scope) else {
            return Ok(None);
        };
        if st.active_generation != generation || generation <= 0 {
            return Ok(None);
        }
        let rows = st
            .generations
            .get(&generation)
            .map(|m| {
                m.values()
                    .filter(|n| !n.trashed && n.parent_id.as_deref() == Some(parent_id))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(rows))
    }

    async fn find_children_by_name(
        &self,
        scope: &DeltaScope,
        parent_id: &str,
        name: &str,
    ) -> Result<Vec<DeltaNodeRecord>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        let Some(m) = guard
            .get(scope)
            .filter(|s| s.active_generation > 0)
            .and_then(|s| s.generations.get(&s.active_generation))
        else {
            return Ok(Vec::new());
        };
        Ok(m.values()
            .filter(|n| {
                !n.trashed
                    && n.parent_id.as_deref() == Some(parent_id)
                    && (n.raw_name == name || n.nfc_name == name)
            })
            .cloned()
            .collect())
    }

    async fn find_children_by_name_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        parent_id: &str,
        name: &str,
    ) -> Result<Option<Vec<DeltaNodeRecord>>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        let Some(st) = guard.get(scope) else {
            return Ok(None);
        };
        if st.active_generation != generation || generation <= 0 {
            return Ok(None);
        }
        let rows = st
            .generations
            .get(&generation)
            .map(|m| {
                m.values()
                    .filter(|n| {
                        !n.trashed
                            && n.parent_id.as_deref() == Some(parent_id)
                            && (n.raw_name == name || n.nfc_name == name)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(rows))
    }

    async fn get_node_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        file_id: &str,
    ) -> Result<Option<Option<DeltaNodeRecord>>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        let Some(st) = guard.get(scope) else {
            return Ok(None);
        };
        if st.active_generation != generation || generation <= 0 {
            return Ok(None);
        }
        let rec = st
            .generations
            .get(&generation)
            .and_then(|m| m.get(file_id))
            .cloned();
        Ok(Some(rec))
    }

    async fn get_nodes_batch_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        file_ids: &[String],
    ) -> Result<Option<HashMap<String, DeltaNodeRecord>>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        let Some(st) = guard.get(scope) else {
            return Ok(None);
        };
        if st.active_generation != generation || generation <= 0 {
            return Ok(None);
        }
        let mut out = HashMap::with_capacity(file_ids.len());
        if let Some(m) = st.generations.get(&generation) {
            for fid in file_ids {
                if let Some(rec) = m.get(fid)
                    && !rec.trashed
                {
                    out.insert(fid.clone(), rec.clone());
                }
            }
        }
        Ok(Some(out))
    }

    async fn list_all_nodes(&self, scope: &DeltaScope) -> Result<Vec<DeltaNodeRecord>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        let Some(m) = guard
            .get(scope)
            .filter(|s| s.active_generation > 0)
            .and_then(|s| s.generations.get(&s.active_generation))
        else {
            return Ok(Vec::new());
        };
        Ok(m.values().filter(|n| !n.trashed).cloned().collect())
    }

    async fn clear_inventory(&self, scope: &DeltaScope) -> Result<()> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        if let Some(st) = guard.get_mut(scope) {
            st.active_generation = 0;
            st.token = None;
            st.overflowed_at = None;
            st.validated_at = None;
            let leased = st.lease_generation;
            st.generations.retain(|&gen_id, _| leased == Some(gen_id));
        }
        Ok(())
    }

    async fn begin_bootstrap(
        &self,
        scope: &DeltaScope,
        now_unix_secs: i64,
        owner: &str,
    ) -> Result<BootstrapBegin> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        let st = guard.entry(scope.clone()).or_default();
        let lease_cutoff = now_unix_secs.saturating_sub(BOOTSTRAP_LEASE_TTL_SECS);
        if let (Some(lg), Some(hb)) = (st.lease_generation, st.lease_heartbeat_at)
            && hb >= lease_cutoff
        {
            return Ok(BootstrapBegin::Busy {
                lease_generation: lg,
                lease_owner: st.lease_owner.clone(),
                heartbeat_at: hb,
            });
        }
        st.last_allocated_gen = st.last_allocated_gen.saturating_add(1);
        let my_gen = st.last_allocated_gen;
        st.lease_generation = Some(my_gen);
        st.lease_owner = Some(owner.to_string());
        st.lease_heartbeat_at = Some(now_unix_secs);
        Ok(BootstrapBegin::Started(BootstrapSession {
            generation: my_gen,
            expected_active_generation: st.active_generation,
            expected_token: st.token.clone(),
        }))
    }

    async fn heartbeat_bootstrap(
        &self,
        scope: &DeltaScope,
        generation: i64,
        now_unix_secs: i64,
    ) -> Result<bool> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        let Some(st) = guard.get_mut(scope) else {
            return Ok(false);
        };
        let lease_cutoff = now_unix_secs.saturating_sub(BOOTSTRAP_LEASE_TTL_SECS);
        if st.lease_generation == Some(generation)
            && st.lease_heartbeat_at.is_some_and(|hb| hb >= lease_cutoff)
        {
            st.lease_heartbeat_at = Some(now_unix_secs);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn write_bootstrap_chunk(
        &self,
        scope: &DeltaScope,
        generation: i64,
        nodes: Vec<DeltaNodeRecord>,
        now_unix_secs: i64,
    ) -> Result<BootstrapChunkResult> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        let Some(st) = guard.get_mut(scope) else {
            return Ok(BootstrapChunkResult {
                inserted: 0,
                new_dir_ids: Vec::new(),
                lease_held: false,
            });
        };
        let lease_cutoff = now_unix_secs.saturating_sub(BOOTSTRAP_LEASE_TTL_SECS);
        if st.lease_generation != Some(generation)
            || !st.lease_heartbeat_at.is_some_and(|hb| hb >= lease_cutoff)
        {
            return Ok(BootstrapChunkResult {
                inserted: 0,
                new_dir_ids: Vec::new(),
                lease_held: false,
            });
        }
        st.lease_heartbeat_at = Some(now_unix_secs);
        let bucket = st.generations.entry(generation).or_default();
        let mut inserted = 0usize;
        let mut new_dir_ids = Vec::new();
        for mut rec in nodes {
            if !bucket.contains_key(&rec.file_id) {
                inserted += 1;
                if rec.kind == EntryKind::Directory {
                    new_dir_ids.push(rec.file_id.clone());
                }
                rec.generation = generation;
                bucket.insert(rec.file_id.clone(), rec);
            }
        }
        Ok(BootstrapChunkResult {
            inserted,
            new_dir_ids,
            lease_held: true,
        })
    }

    async fn commit_bootstrap(
        &self,
        scope: &DeltaScope,
        session: &BootstrapSession,
        start_page_token: Option<String>,
        now_unix_secs: i64,
    ) -> Result<DeltaCommitOutcome> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        let st = guard.entry(scope.clone()).or_default();
        let lease_cutoff = now_unix_secs.saturating_sub(BOOTSTRAP_LEASE_TTL_SECS);
        let lease_live = st.lease_generation == Some(session.generation)
            && st.lease_heartbeat_at.is_some_and(|hb| hb >= lease_cutoff);
        if st.active_generation != session.expected_active_generation
            || st.token != session.expected_token
            || !lease_live
        {
            if st.lease_generation == Some(session.generation) {
                st.lease_generation = None;
                st.lease_owner = None;
                st.lease_heartbeat_at = None;
            }
            if st.active_generation != session.generation {
                st.generations.remove(&session.generation);
            }
            return Ok(DeltaCommitOutcome::StaleToken {
                current_token: st.token.clone(),
            });
        }
        st.active_generation = session.generation;
        st.token = start_page_token;
        st.overflowed_at = None;
        st.validated_at = Some(now_unix_secs);
        st.lease_generation = None;
        st.lease_owner = None;
        st.lease_heartbeat_at = None;
        Ok(DeltaCommitOutcome::Applied)
    }

    async fn abort_bootstrap(&self, scope: &DeltaScope, generation: i64) -> Result<()> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        if let Some(st) = guard.get_mut(scope) {
            if st.lease_generation == Some(generation) {
                st.lease_generation = None;
                st.lease_owner = None;
                st.lease_heartbeat_at = None;
            }
            if st.active_generation != generation {
                st.generations.remove(&generation);
            }
        }
        Ok(())
    }

    async fn prune_inactive_generations(
        &self,
        scope: &DeltaScope,
        now_unix_secs: i64,
    ) -> Result<usize> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        let Some(st) = guard.get_mut(scope) else {
            return Ok(0);
        };
        let active = st.active_generation;
        let lease_cutoff = now_unix_secs.saturating_sub(BOOTSTRAP_LEASE_TTL_SECS);
        let live_lease = match (st.lease_generation, st.lease_heartbeat_at) {
            (Some(lg), Some(hb)) if hb >= lease_cutoff => Some(lg),
            _ => None,
        };
        let mut removed = 0usize;
        st.generations.retain(|&gen_id, map| {
            if gen_id == active || live_lease == Some(gen_id) {
                true
            } else {
                removed += map.len();
                false
            }
        });
        Ok(removed)
    }

    async fn get_validation_state(&self, scope: &DeltaScope) -> Result<Option<ValidationState>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        Ok(guard.get(scope).map(|st| ValidationState {
            token: st.token.clone(),
            validated_at: st.validated_at,
            active_generation: (st.active_generation > 0).then_some(st.active_generation),
            overflowed_at: st.overflowed_at,
        }))
    }

    async fn get_overflowed_at(&self, scope: &DeltaScope) -> Result<Option<i64>> {
        let guard = self.inner.read().expect("gdrive mem store poisoned");
        Ok(guard.get(scope).and_then(|s| s.overflowed_at))
    }

    async fn mark_overflowed(&self, scope: &DeltaScope, now_unix_secs: i64) -> Result<()> {
        let mut guard = self.inner.write().expect("gdrive mem store poisoned");
        let st = guard.entry(scope.clone()).or_default();
        st.overflowed_at = Some(now_unix_secs);
        st.active_generation = 0;
        st.token = None;
        st.validated_at = None;
        Ok(())
    }

    async fn acquire_scope_lock(
        &self,
        scope: &DeltaScope,
        purpose: &str,
    ) -> Result<Option<InventoryLockGuard>> {
        let key = delta_scope_lock_key(scope, purpose);
        Ok(Some(self.scope_locker.acquire(&key).await?))
    }

    async fn try_acquire_scope_lock(
        &self,
        scope: &DeltaScope,
        purpose: &str,
    ) -> Result<Option<InventoryLockGuard>> {
        let key = delta_scope_lock_key(scope, purpose);
        self.scope_locker.try_acquire(&key).await
    }
}

use super::query::{FOLDER_MIME, SHORTCUT_MIME};

pub(crate) const MAX_SHORTCUT_CHAIN_HOPS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShortcutTargetKind {
    Folder,
    File,
    ChainedShortcut,
}

pub(crate) fn encode_shortcut_ref(target_mime_type: &str, target_id: &str) -> String {
    if target_mime_type == FOLDER_MIME {
        format!("sc:d:{target_id}")
    } else if target_mime_type == SHORTCUT_MIME {
        format!("sc:c:{target_id}")
    } else {
        format!("sc:f:{target_id}")
    }
}

pub(crate) fn decode_shortcut_ref(rec: &DeltaNodeRecord) -> Option<(ShortcutTargetKind, &str)> {
    if rec.kind != EntryKind::Symlink {
        return None;
    }
    let raw = rec.md5.as_deref()?;
    if let Some(tid) = raw.strip_prefix("sc:d:") {
        Some((ShortcutTargetKind::Folder, tid))
    } else if let Some(tid) = raw.strip_prefix("sc:c:") {
        Some((ShortcutTargetKind::ChainedShortcut, tid))
    } else if let Some(tid) = raw.strip_prefix("sc:f:") {
        Some((ShortcutTargetKind::File, tid))
    } else {
        None
    }
}

pub(crate) fn join_raw_seg(base: &str, seg: &str) -> String {
    if base.is_empty() {
        seg.to_string()
    } else {
        format!("{base}/{seg}")
    }
}

/// Raw and NFC paths of `node` below `dir_raw`/`dir_nfc`, its Drive names encoded as
/// path segments (see `gdrive::names`); `None` for a name no segment can represent.
fn encoded_child_paths(
    dir_raw: &str,
    dir_nfc: &RelPath,
    node: &DeltaNodeRecord,
) -> Option<(String, RelPath)> {
    let raw_seg = crate::gdrive::names::drive_name_to_segment(&node.raw_name)?;
    let nfc_seg = crate::gdrive::names::drive_name_to_segment(&node.nfc_name)?;
    Some((
        join_raw_seg(dir_raw, &raw_seg),
        dir_nfc.join(&nfc_seg).ok()?,
    ))
}

/// What stands for a native Google document in place of a checksum, both in an entry's
/// etag and in the checksum slot of an inventory row: `export:{ext}:{document id}:{sha256}`
/// of its export. The digest is empty until the export was measured (its size is then
/// unknown too).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExportTag<'a> {
    pub ext: &'a str,
    pub doc_id: &'a str,
    pub sha256: &'a str,
}

impl<'a> ExportTag<'a> {
    pub(crate) fn parse(tag: &'a str) -> Option<Self> {
        let (ext, rest) = tag.strip_prefix("export:")?.split_once(':')?;
        let (doc_id, sha256) = rest.split_once(':')?;
        Some(Self {
            ext,
            doc_id,
            sha256,
        })
    }

    pub(crate) fn is_measured(&self) -> bool {
        !self.sha256.is_empty()
    }
}

impl std::fmt::Display for ExportTag<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "export:{}:{}:{}", self.ext, self.doc_id, self.sha256)
    }
}

/// The checksum in an inventory row's checksum slot: a file's MD5, or the SHA-256 of a
/// document's export once that was measured.
pub(crate) fn stored_checksum(slot: &str) -> Option<Checksum> {
    let (kind, hex) = match ExportTag::parse(slot) {
        Some(tag) if !tag.is_measured() => return None,
        Some(tag) => (HashKind::Sha256, tag.sha256),
        None => (HashKind::Md5, slot),
    };
    Some(Checksum {
        kind,
        hex: hex.into(),
    })
}

pub(crate) fn delta_node_to_entry(
    node: DeltaNodeRecord,
    raw_path: impl AsRef<str>,
    nfc_path: RelPath,
) -> Entry {
    if let Some((target_kind, _)) = decode_shortcut_ref(&node) {
        return Entry {
            node_id: Some(NodeId(node.file_id)),
            parent_id: node.parent_id.map(NodeId),
            raw_path: rship_core::types::raw_path_override(&nfc_path, raw_path.as_ref()),
            nfc_path,
            kind: if target_kind == ShortcutTargetKind::Folder {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            size: 0,
            mtime_ns: node.mtime_ns,
            ctime_ns: None,
            etag: None,
            checksum: None,
        };
    }
    let checksum = if node.kind == EntryKind::Directory {
        None
    } else {
        node.md5.as_deref().and_then(stored_checksum)
    };
    Entry {
        node_id: Some(NodeId(node.file_id)),
        parent_id: node.parent_id.map(NodeId),
        raw_path: rship_core::types::raw_path_override(&nfc_path, raw_path.as_ref()),
        nfc_path,
        kind: node.kind,
        size: if node.kind == EntryKind::Directory {
            0
        } else {
            node.size
        },
        mtime_ns: node.mtime_ns,
        ctime_ns: None,
        etag: if node.kind == EntryKind::Directory {
            None
        } else {
            node.md5
        },
        checksum,
    }
}

pub(crate) fn shortcut_target_to_entry(
    shortcut_id: &str,
    shortcut_parent_id: Option<&str>,
    shortcut_mtime_ns: i64,
    is_folder: bool,
    target: Option<&DeltaNodeRecord>,
    raw_path: impl AsRef<str>,
    nfc_path: RelPath,
) -> Entry {
    if is_folder {
        return Entry {
            node_id: Some(NodeId(shortcut_id.to_string())),
            parent_id: shortcut_parent_id.map(|s| NodeId(s.to_string())),
            raw_path: rship_core::types::raw_path_override(&nfc_path, raw_path.as_ref()),
            nfc_path,
            kind: EntryKind::Directory,
            size: 0,
            mtime_ns: shortcut_mtime_ns,
            ctime_ns: None,
            etag: None,
            checksum: None,
        };
    }
    let (size, mtime_ns, etag, checksum) = if let Some(t) = target {
        let ck = t.md5.as_deref().and_then(stored_checksum);
        (t.size, t.mtime_ns, t.md5.clone(), ck)
    } else {
        (0, shortcut_mtime_ns, None, None)
    };
    Entry {
        node_id: Some(NodeId(shortcut_id.to_string())),
        parent_id: shortcut_parent_id.map(|s| NodeId(s.to_string())),
        raw_path: rship_core::types::raw_path_override(&nfc_path, raw_path.as_ref()),
        nfc_path,
        kind: EntryKind::File,
        size,
        mtime_ns,
        ctime_ns: None,
        etag,
        checksum,
    }
}

fn resolve_graph_shortcut<'a>(
    by_id: &HashMap<&'a str, &'a DeltaNodeRecord>,
    node: &'a DeltaNodeRecord,
) -> Option<(bool, &'a str, Option<&'a DeltaNodeRecord>)> {
    let (mut target_kind, mut target_id) = decode_shortcut_ref(node)?;
    let mut visited: HashSet<&str> = HashSet::new();
    visited.insert(node.file_id.as_str());

    for _ in 0..MAX_SHORTCUT_CHAIN_HOPS {
        if !visited.insert(target_id) {
            return None;
        }
        let Some(target) = by_id.get(target_id).copied() else {
            return Some((target_kind == ShortcutTargetKind::Folder, target_id, None));
        };
        if target.trashed {
            return None;
        }
        if let Some((next_kind, next_target_id)) = decode_shortcut_ref(target) {
            target_kind = next_kind;
            target_id = next_target_id;
            continue;
        }
        let target_is_folder = target.kind == EntryKind::Directory;
        return Some((target_is_folder, target_id, Some(target)));
    }
    None
}

/// Project an ID-keyed node map (`file_id -> DeltaNodeRecord`) rooted at
/// `root_id` into canonical `Entry` objects, guarding against parent cycles
/// and preserving duplicate sibling names cleanly.
pub fn project_graph_to_entries(
    nodes: &[DeltaNodeRecord],
    root_id: &str,
    prefix: &RelPath,
    recursive: bool,
) -> Vec<Entry> {
    let mut by_id: HashMap<&str, &DeltaNodeRecord> = HashMap::with_capacity(nodes.len());
    let mut children_by_parent: HashMap<&str, Vec<&DeltaNodeRecord>> = HashMap::new();
    for n in nodes {
        if n.trashed {
            continue;
        }
        by_id.insert(n.file_id.as_str(), n);
        if let Some(pid) = n.parent_id.as_deref() {
            children_by_parent.entry(pid).or_default().push(n);
        }
    }
    for list in children_by_parent.values_mut() {
        list.sort_by(|a, b| a.nfc_name.cmp(&b.nfc_name).then(a.file_id.cmp(&b.file_id)));
    }

    // Resolve `prefix` to starting folder ID(s) or a direct single-file match.
    let mut start_ids: Vec<(String, String, RelPath, Vec<String>)> = vec![(
        root_id.to_string(),
        String::new(),
        RelPath::root(),
        vec![root_id.to_string()],
    )];
    if !prefix.is_root() {
        let segs: Vec<&str> = prefix.segments().collect();
        let mut current_id = root_id.to_string();
        let mut raw_acc = String::new();
        let mut nfc_acc = RelPath::root();
        let mut ancestors = vec![root_id.to_string()];
        let mut found = true;
        for (idx, seg) in segs.iter().enumerate() {
            let is_last = idx + 1 == segs.len();
            let Ok(drive_name) = crate::gdrive::names::segment_to_drive_name(seg) else {
                return Vec::new();
            };
            let seg: &str = &drive_name;
            let next = children_by_parent
                .get(current_id.as_str())
                .and_then(|kids| {
                    kids.iter()
                        .find(|k| {
                            let is_dir_or_dir_sc = k.kind == EntryKind::Directory
                                || (k.kind == EntryKind::Symlink
                                    && resolve_graph_shortcut(&by_id, k)
                                        .is_some_and(|(is_d, _, _)| is_d));
                            (is_last || is_dir_or_dir_sc)
                                && (k.nfc_name == seg || k.raw_name == seg)
                        })
                        .copied()
                });
            match next {
                Some(node) if is_last && node.kind == EntryKind::File => {
                    let Some((raw_path, nfc_path)) = encoded_child_paths(&raw_acc, &nfc_acc, node)
                    else {
                        return Vec::new();
                    };
                    return vec![delta_node_to_entry(node.clone(), raw_path, nfc_path)];
                }
                Some(node) if node.kind == EntryKind::Symlink => {
                    let Some((is_folder, target_id, target_rec)) =
                        resolve_graph_shortcut(&by_id, node)
                    else {
                        return Vec::new();
                    };
                    let Some((raw, nfc)) = encoded_child_paths(&raw_acc, &nfc_acc, node) else {
                        return Vec::new();
                    };
                    (raw_acc, nfc_acc) = (raw, nfc);
                    if is_last && !is_folder {
                        return vec![shortcut_target_to_entry(
                            &node.file_id,
                            node.parent_id.as_deref(),
                            node.mtime_ns,
                            false,
                            target_rec,
                            raw_acc,
                            nfc_acc,
                        )];
                    }
                    if !is_folder || ancestors.iter().any(|a| a == target_id) {
                        return Vec::new();
                    }
                    ancestors.push(target_id.to_string());
                    current_id = target_id.to_string();
                }
                Some(dir) => {
                    let Some((raw, nfc)) = encoded_child_paths(&raw_acc, &nfc_acc, dir) else {
                        return Vec::new();
                    };
                    (raw_acc, nfc_acc) = (raw, nfc);
                    if ancestors.iter().any(|a| a == &dir.file_id) {
                        return Vec::new();
                    }
                    ancestors.push(dir.file_id.clone());
                    current_id = dir.file_id.clone();
                }
                None => {
                    found = false;
                    break;
                }
            }
        }
        if !found {
            return Vec::new();
        }
        start_ids = vec![(current_id, raw_acc, nfc_acc, ancestors)];
    }

    let mut out = Vec::new();
    let mut queue: VecDeque<(String, String, RelPath, Vec<String>)> =
        start_ids.into_iter().collect();

    while let Some((dir_id, dir_raw, dir_nfc, ancestors)) = queue.pop_front() {
        let Some(children) = children_by_parent.get(dir_id.as_str()) else {
            continue;
        };
        for child in children {
            let Some((child_raw, child_nfc)) = encoded_child_paths(&dir_raw, &dir_nfc, child)
            else {
                continue;
            };

            if child.kind == EntryKind::Symlink {
                let Some((is_folder, target_id, target_rec)) =
                    resolve_graph_shortcut(&by_id, child)
                else {
                    continue;
                };
                if is_folder && ancestors.iter().any(|a| a == target_id) {
                    continue;
                }
                out.push(shortcut_target_to_entry(
                    &child.file_id,
                    child.parent_id.as_deref(),
                    child.mtime_ns,
                    is_folder,
                    target_rec,
                    child_raw.clone(),
                    child_nfc.clone(),
                ));
                if recursive && is_folder && !ancestors.iter().any(|a| a == target_id) {
                    let mut next_anc = ancestors.clone();
                    next_anc.push(target_id.to_string());
                    queue.push_back((target_id.to_string(), child_raw, child_nfc, next_anc));
                }
                continue;
            }

            let is_dir = child.kind == EntryKind::Directory;
            out.push(delta_node_to_entry(
                (*child).clone(),
                child_raw.clone(),
                child_nfc.clone(),
            ));
            if recursive && is_dir && !ancestors.iter().any(|a| a == &child.file_id) {
                let mut next_anc = ancestors.clone();
                next_anc.push(child.file_id.clone());
                queue.push_back((child.file_id.clone(), child_raw, child_nfc, next_anc));
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Twin of the SQLite store test: a folder moved out of a directory evicted in the
    /// same batch keeps its unchanged descendants.
    #[tokio::test]
    async fn in_memory_store_eviction_spares_nodes_reparented_in_the_same_batch() {
        let store = InMemoryGdriveStore::new();
        let scope = DeltaScope::new("gd-mem", "alice@example.com", "root", "root");
        let node = |id: &str, parent: &str, kind: EntryKind| DeltaNodeRecord {
            file_id: id.into(),
            parent_id: Some(parent.into()),
            raw_name: id.into(),
            nfc_name: id.into(),
            kind,
            size: 0,
            mtime_ns: 1,
            md5: None,
            trashed: false,
            generation: 0,
            updated_at: 1,
        };
        store
            .apply_change_batch(
                &scope,
                DeltaChangeBatch {
                    upserts: vec![
                        node("A", "root", EntryKind::Directory),
                        node("T", "root", EntryKind::Directory),
                        node("B", "A", EntryKind::Directory),
                        node("C", "B", EntryKind::Directory),
                        node("deep", "C", EntryKind::File),
                    ],
                    new_start_page_token: Some("tok-1".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        store
            .apply_change_batch(
                &scope,
                DeltaChangeBatch {
                    expected_token: Some("tok-1".into()),
                    upserts: vec![node("B", "T", EntryKind::Directory)],
                    evict_subtree_root_ids: vec!["A".into()],
                    new_start_page_token: Some("tok-2".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let mut ids: Vec<String> = store
            .list_all_nodes(&scope)
            .await
            .unwrap()
            .into_iter()
            .map(|n| n.file_id)
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["B", "C", "T", "deep"]);
    }

    #[tokio::test]
    async fn in_memory_gdrive_store_mirrors_v3_lease_validation_prune_and_try_lock() {
        let store = InMemoryGdriveStore::new();
        let scope = DeltaScope::new("gd-mem", "alice@example.com", "root", "root");
        let mk_node = |id: &str| DeltaNodeRecord {
            file_id: id.into(),
            parent_id: Some("root".into()),
            raw_name: format!("{id}.txt"),
            nfc_name: format!("{id}.txt"),
            kind: EntryKind::File,
            size: 1,
            mtime_ns: 1,
            md5: None,
            trashed: false,
            generation: 0,
            updated_at: 100,
        };

        let BootstrapBegin::Started(s1) = store
            .begin_bootstrap(&scope, 1_000, "owner-a")
            .await
            .unwrap()
        else {
            panic!("initial begin must start");
        };
        assert_eq!(
            store
                .begin_bootstrap(&scope, 1_000 + BOOTSTRAP_LEASE_TTL_SECS, "owner-b")
                .await
                .unwrap(),
            BootstrapBegin::Busy {
                lease_generation: 1,
                lease_owner: Some("owner-a".into()),
                heartbeat_at: 1_000,
            }
        );
        let c1 = store
            .write_bootstrap_chunk(&scope, s1.generation, vec![mk_node("f1")], 1_050)
            .await
            .unwrap();
        assert!(c1.lease_held);
        assert_eq!(c1.inserted, 1);

        // Takeover after expiry (1050 + 121).
        let t_takeover = 1_050 + BOOTSTRAP_LEASE_TTL_SECS + 1;
        let BootstrapBegin::Started(s2) = store
            .begin_bootstrap(&scope, t_takeover, "owner-b")
            .await
            .unwrap()
        else {
            panic!("expired lease must allow takeover");
        };
        assert_eq!(s2.generation, 2);
        assert!(
            !store
                .heartbeat_bootstrap(&scope, s1.generation, t_takeover)
                .await
                .unwrap()
        );
        let lost = store
            .write_bootstrap_chunk(&scope, s1.generation, vec![mk_node("f_lost")], t_takeover)
            .await
            .unwrap();
        assert!(!lost.lease_held);
        assert!(matches!(
            store
                .commit_bootstrap(&scope, &s1, Some("tok-old".into()), t_takeover)
                .await
                .unwrap(),
            DeltaCommitOutcome::StaleToken { .. }
        ));

        let c2 = store
            .write_bootstrap_chunk(&scope, s2.generation, vec![mk_node("f2")], t_takeover + 1)
            .await
            .unwrap();
        assert!(c2.lease_held);
        // Prune while s2 is live keeps s2 rows.
        assert_eq!(
            store
                .prune_inactive_generations(&scope, t_takeover + 2)
                .await
                .unwrap(),
            0
        );
        assert_eq!(
            store
                .commit_bootstrap(&scope, &s2, Some("tok-2".into()), t_takeover + 3)
                .await
                .unwrap(),
            DeltaCommitOutcome::Applied
        );
        assert_eq!(
            store.get_validation_state(&scope).await.unwrap(),
            Some(ValidationState {
                token: Some("tok-2".into()),
                validated_at: Some(t_takeover + 3),
                active_generation: Some(2),
                overflowed_at: None,
            })
        );

        // Expired lease cannot be revived after peer prune (prevents activating a torn generation).
        let t0 = t_takeover + 100;
        let BootstrapBegin::Started(s3) = store
            .begin_bootstrap(&scope, t0, "stalled-builder")
            .await
            .unwrap()
        else {
            panic!("gen 3 begin must start");
        };
        assert_eq!(s3.generation, 3);
        let c3 = store
            .write_bootstrap_chunk(&scope, s3.generation, vec![mk_node("f3_staged")], t0)
            .await
            .unwrap();
        assert!(c3.lease_held);
        assert_eq!(c3.inserted, 1);

        let t_prune = t0 + BOOTSTRAP_LEASE_TTL_SECS + 1;
        assert_eq!(
            store
                .prune_inactive_generations(&scope, t_prune)
                .await
                .unwrap(),
            1,
            "peer prune must delete expired gen 3 staging rows"
        );

        let t_wake = t0 + BOOTSTRAP_LEASE_TTL_SECS + 2;
        assert!(
            !store
                .heartbeat_bootstrap(&scope, s3.generation, t_wake)
                .await
                .unwrap(),
            "expired lease must not be revived by heartbeat_bootstrap"
        );
        let late = store
            .write_bootstrap_chunk(&scope, s3.generation, vec![mk_node("f3_late")], t_wake)
            .await
            .unwrap();
        assert!(!late.lease_held);
        assert_eq!(late.inserted, 0);
        assert_eq!(
            store
                .commit_bootstrap(&scope, &s3, Some("tok-3".into()), t_wake)
                .await
                .unwrap(),
            DeltaCommitOutcome::StaleToken {
                current_token: Some("tok-2".into()),
            }
        );
        assert_eq!(
            store.get_validation_state(&scope).await.unwrap(),
            Some(ValidationState {
                token: Some("tok-2".into()),
                validated_at: Some(t_takeover + 3),
                active_generation: Some(2),
                overflowed_at: None,
            })
        );
        let active_nodes = store.list_all_nodes(&scope).await.unwrap();
        assert_eq!(active_nodes.len(), 1);
        assert_eq!(active_nodes[0].file_id, "f2");

        // try_acquire_scope_lock enforces in-process non-blocking mutual exclusion.
        let g = store
            .try_acquire_scope_lock(&scope, "sync")
            .await
            .unwrap()
            .expect("uncontended try_acquire must succeed");
        assert!(
            store
                .try_acquire_scope_lock(&scope, "sync")
                .await
                .unwrap()
                .is_none()
        );
        drop(g);
        assert!(
            store
                .try_acquire_scope_lock(&scope, "sync")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn export_tags_round_trip_and_never_match_a_checksum() {
        for text in ["export:docx:doc-1:abc", "export:pdf:doc-1:"] {
            let tag = ExportTag::parse(text).unwrap();
            assert_eq!(tag.doc_id, "doc-1");
            assert_eq!(tag.to_string(), text);
            assert_eq!(tag.is_measured(), stored_checksum(text).is_some());
        }
        assert_eq!(
            stored_checksum("export:docx:doc-1:abc").unwrap().kind,
            HashKind::Sha256
        );
        for other in [
            "900150983cd24fb0d6963f7d28e17f72",
            "sc:f:doc-1",
            "export:docx",
        ] {
            assert!(ExportTag::parse(other).is_none(), "{other}");
        }
    }
}
