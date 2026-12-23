use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::faults::{ChaosOp, InjectedFault, chaos_checksum_mismatch};
use super::{FailpointCoordinator, FaultSchedule};
use crate::backend::{
    BackendPath, ChunkAck, ChunkUpload, CompletedPart, DeleteBatchOutcome, EntryStream,
    ReconcileOutcome, StorageBackend, UploadInit, UploadProgress, UploadSessionInit,
};
use crate::error::{Error, Result};
use crate::path::RelPath;
use crate::source::{ByteStream, DataSource, MemorySource};
use crate::state::OperationRecord;
use crate::types::{
    ByteRange, Capabilities, Checksum, ChunkAlignment, Entry, EntryKind, HashKind, NodeId,
    UploadTopology,
};

#[derive(Debug, Clone)]
struct StoredItem {
    entry: Entry,
    data: Vec<u8>,
    op_id: Option<String>,
}

#[derive(Debug, Clone)]
struct ActiveSession {
    dst_path: RelPath,
    op_id: String,
    src_mtime_ns: i64,
    total_size: u64,
    buf: Vec<u8>,
    parts: BTreeMap<u32, (u64, Vec<u8>, String)>,
}

#[derive(Debug)]
struct ChaosInner {
    items: Vec<StoredItem>,
    sessions: HashMap<String, ActiveSession>,
    faults: FaultSchedule,
    failpoints: Option<FailpointCoordinator>,
    read_counts: HashMap<String, u32>,
    next_id: u64,
    upload_requests: u64,
    put_single_shot_calls: u64,
    begin_upload_calls: u64,
    upload_chunk_calls: u64,
    finish_upload_calls: u64,
    bytes_uploaded: u64,
    /// Every path passed to `delete`, in call order.
    delete_log: Vec<String>,
    /// Path prefixes whose entries exist but are hidden from listings (like
    /// `LocalBackend`'s `.rship.part.*` staging files).
    hidden_from_listing: Vec<String>,
    /// Paths listed once more and then removed, as if another process deleted them right
    /// after that listing ([`ChaosBackend::remove_after_next_listing`]).
    remove_after_listing: Vec<String>,
    /// Paths listed as an item error ([`ChaosBackend::fail_listing_of`]).
    unlistable: Vec<String>,
    /// Node ids of read-only files ([`ChaosBackend::set_read_only`]).
    read_only: Vec<NodeId>,
    /// Sizes listed instead of the real ones ([`ChaosBackend::list_with_size`]).
    listed_sizes: HashMap<String, u64>,
}

impl ChaosInner {
    /// Remove the entries of `listed` armed by [`ChaosBackend::remove_after_next_listing`].
    fn remove_listed(&mut self, listed: &[Entry]) {
        if self.remove_after_listing.is_empty() {
            return;
        }
        let hit: Vec<String> = listed
            .iter()
            .map(|e| e.nfc_path.as_str().to_string())
            .filter(|p| self.remove_after_listing.contains(p))
            .collect();
        if hit.is_empty() {
            return;
        }
        self.remove_after_listing.retain(|p| !hit.contains(p));
        self.items
            .retain(|i| !hit.iter().any(|p| p == i.entry.nfc_path.as_str()));
    }
}

/// A store's kind and how it writes a file name into its key.
type StoredNames = (&'static str, fn(&str) -> String);

/// `(gated destination path, semaphore)` for [`ChaosBackend::set_put_gate`].
type PutGate = (String, Arc<tokio::sync::Semaphore>);

#[derive(Debug, Clone)]
pub struct ChaosBackend {
    name: String,
    caps: Capabilities,
    inner: Arc<Mutex<ChaosInner>>,
    hide_checksums: bool,
    crc32c_checksums: bool,
    /// The kind and the stored form of names ([`ChaosBackend::with_stored_names`]).
    stored_names: Option<StoredNames>,
    delete_gate: Arc<Mutex<Option<Arc<tokio::sync::Semaphore>>>>,
    put_gate: Arc<Mutex<Option<PutGate>>>,
    #[cfg(test)]
    pub(crate) finish_barrier: Option<Arc<tokio::sync::Barrier>>,
    retry_quota: Arc<Mutex<Option<Arc<dyn crate::engine::RetryQuota>>>>,
}

impl ChaosBackend {
    pub fn new(name: impl Into<String>, caps: Capabilities) -> Self {
        Self {
            name: name.into(),
            caps,
            inner: Arc::new(Mutex::new(ChaosInner {
                items: Vec::new(),
                sessions: HashMap::new(),
                faults: FaultSchedule::default(),
                failpoints: None,
                read_counts: HashMap::new(),
                next_id: 1,
                upload_requests: 0,
                put_single_shot_calls: 0,
                begin_upload_calls: 0,
                upload_chunk_calls: 0,
                finish_upload_calls: 0,
                bytes_uploaded: 0,
                delete_log: Vec::new(),
                hidden_from_listing: Vec::new(),
                remove_after_listing: Vec::new(),
                unlistable: Vec::new(),
                read_only: Vec::new(),
                listed_sizes: HashMap::new(),
            })),
            stored_names: None,
            hide_checksums: false,
            crc32c_checksums: false,
            delete_gate: Arc::new(Mutex::new(None)),
            put_gate: Arc::new(Mutex::new(None)),
            #[cfg(test)]
            finish_barrier: None,
            retry_quota: Arc::new(Mutex::new(None)),
        }
    }

    /// Strip content checksums from every entry this backend returns (listing, `stat`,
    /// and committed uploads), like a local filesystem or WebDAV server that exposes only
    /// size and mtime.
    pub fn without_listing_checksums(mut self) -> Self {
        self.hide_checksums = true;
        self
    }

    /// Advertise a full-object CRC-32C (instead of SHA-256) on files inserted with
    /// [`Self::insert_file`], like GCS composite objects or S3 full-object CRC32C.
    pub fn with_crc32c_checksums(mut self) -> Self {
        self.crc32c_checksums = true;
        self
    }

    /// Make every `delete` wait for one permit of `gate` (a permit is returned after each
    /// delete). `None` removes the gate.
    pub fn set_delete_gate(&self, gate: Option<Arc<tokio::sync::Semaphore>>) {
        *self.delete_gate.lock().unwrap() = gate;
    }

    /// Make `put_single_shot` of `path` wait for one permit of `gate` before committing.
    pub fn set_put_gate(&self, gate: Option<(String, Arc<tokio::sync::Semaphore>)>) {
        *self.put_gate.lock().unwrap() = gate;
    }

    /// Expose `quota` through [`StorageBackend::retry_quota`] (a per-remote shared budget).
    pub fn set_retry_quota(&self, quota: Option<Arc<dyn crate::engine::RetryQuota>>) {
        *self.retry_quota.lock().unwrap() = quota;
    }

    fn present(&self, mut entry: Entry) -> Entry {
        if self.hide_checksums {
            entry.checksum = None;
        }
        entry
    }

    pub fn sequential_gdrive_like(name: impl Into<String>, chunk_size: u64) -> Self {
        Self::new(
            name,
            Capabilities {
                hashes: vec![HashKind::Sha256],
                mtime_granularity: Duration::from_millis(1),
                can_set_mtime: true,
                upload_topology: UploadTopology::Sequential,
                chunk_alignment: ChunkAlignment::MultipleOf {
                    align_bytes: 256 * 1024,
                    max_chunk_bytes: None,
                },
                single_shot_max_bytes: 16 * 1024,
                default_chunk_size: chunk_size,
                allows_duplicate_names: true,
                case_sensitive: true,
                supports_node_id: true,
                supports_range_read: true,
                supports_atomic_single_read: false,
                supports_version_pinned_read: false,
                supports_ordered_utf8_list: false,
                supports_conditional_write: false,
                supports_change_feed: true,
                supports_server_side_copy: true,
                default_write_qps: None,
                io_profile: crate::types::IoProfile::NETWORK.with_local_seekable_reads(true),
            },
        )
    }

    pub fn parallel_s3_like(name: impl Into<String>, part_size: u64) -> Self {
        Self::new(
            name,
            Capabilities {
                hashes: vec![HashKind::Sha256],
                mtime_granularity: Duration::from_secs(1),
                can_set_mtime: false,
                upload_topology: UploadTopology::ParallelParts,
                chunk_alignment: ChunkAlignment::MinSizeWithMaxParts {
                    min_bytes: part_size,
                    max_bytes: 5 * 1024 * 1024 * 1024,
                    max_parts: 10_000,
                    max_object_bytes: 5 * 1024 * 1024 * 1024 * 1024,
                    require_equal_non_final_parts: true,
                },
                single_shot_max_bytes: 16 * 1024,
                default_chunk_size: part_size,
                allows_duplicate_names: false,
                case_sensitive: true,
                supports_node_id: false,
                supports_range_read: true,
                supports_atomic_single_read: true,
                supports_version_pinned_read: true,
                supports_ordered_utf8_list: false,
                supports_conditional_write: true,
                supports_change_feed: false,
                supports_server_side_copy: true,
                default_write_qps: None,
                io_profile: crate::types::IoProfile::NETWORK.with_local_seekable_reads(true),
            },
        )
    }

    /// The key `list_ordered_page` sorts and pages by.
    fn page_key(&self, entry: &Entry) -> String {
        match self.stored_names {
            Some((_, stored_name)) => {
                let mut key = stored_name(entry.raw_path());
                if entry.kind == EntryKind::Directory {
                    key.push('/');
                }
                key
            }
            None => entry.nfc_path.as_str().to_string(),
        }
    }

    pub fn set_faults(&self, faults: FaultSchedule) {
        self.inner.lock().unwrap().faults = faults;
    }

    pub fn set_failpoints(&self, failpoints: Option<FailpointCoordinator>) {
        self.inner.lock().unwrap().failpoints = failpoints;
    }

    pub fn with_caps(mut self, f: impl FnOnce(&mut Capabilities)) -> Self {
        f(&mut self.caps);
        self
    }

    /// List in the order of `stored_name(path)`, like an object store whose keys escape
    /// some characters of the file name. `kind` names that scheme.
    pub fn with_stored_names(
        mut self,
        kind: &'static str,
        stored_name: fn(&str) -> String,
    ) -> Self {
        self.caps.supports_ordered_utf8_list = true;
        self.stored_names = Some((kind, stored_name));
        self
    }

    /// `list_stream` yields an [`Error::for_item`] for the file at `nfc_path` instead of
    /// its entry.
    pub fn fail_listing_of(&self, nfc_path: &str) {
        let mut g = self.inner.lock().unwrap();
        g.unlistable.push(nfc_path.to_string());
    }

    pub fn clear_unlistable(&self) {
        self.inner.lock().unwrap().unlistable.clear();
    }

    /// Make the file at `nfc_path` one this backend never replaces or deletes.
    pub fn set_read_only(&self, nfc_path: &str) {
        let mut g = self.inner.lock().unwrap();
        let ids: Vec<NodeId> = g
            .items
            .iter()
            .filter(|i| i.entry.nfc_path.as_str() == nfc_path)
            .filter_map(|i| i.entry.node_id.clone())
            .collect();
        g.read_only.extend(ids);
    }

    /// List the file at `nfc_path` with the estimated size `size`;
    /// `refresh_source_entry` reports the real one.
    pub fn list_with_size(&self, nfc_path: &str, size: u64) {
        let mut g = self.inner.lock().unwrap();
        g.listed_sizes.insert(nfc_path.to_string(), size);
    }

    /// Add `new_path` as another name of the file at `nfc_path` (same node id).
    pub fn link_file(&self, nfc_path: &str, new_path: &str) {
        let mut g = self.inner.lock().unwrap();
        let mut link = g
            .items
            .iter()
            .find(|i| i.entry.nfc_path.as_str() == nfc_path)
            .cloned()
            .expect("linked file exists");
        link.entry.nfc_path = RelPath::parse(new_path).unwrap();
        g.items.push(link);
    }

    pub fn upload_request_count(&self) -> u64 {
        self.inner.lock().unwrap().upload_requests
    }

    pub fn put_single_shot_calls(&self) -> u64 {
        self.inner.lock().unwrap().put_single_shot_calls
    }

    pub fn begin_upload_calls(&self) -> u64 {
        self.inner.lock().unwrap().begin_upload_calls
    }

    pub fn upload_chunk_calls(&self) -> u64 {
        self.inner.lock().unwrap().upload_chunk_calls
    }

    pub fn finish_upload_calls(&self) -> u64 {
        self.inner.lock().unwrap().finish_upload_calls
    }

    pub fn bytes_uploaded(&self) -> u64 {
        self.inner.lock().unwrap().bytes_uploaded
    }

    /// Randomized faults injected so far by this backend's seeded [`FaultSchedule`].
    pub fn random_faults_injected(&self) -> u32 {
        self.inner.lock().unwrap().faults.random_faults_injected()
    }

    pub fn reset_upload_metrics(&self) {
        let mut g = self.inner.lock().unwrap();
        g.upload_requests = 0;
        g.put_single_shot_calls = 0;
        g.begin_upload_calls = 0;
        g.upload_chunk_calls = 0;
        g.finish_upload_calls = 0;
        g.bytes_uploaded = 0;
    }

    pub fn active_session_count(&self) -> usize {
        self.inner.lock().unwrap().sessions.len()
    }

    pub fn all_files(&self) -> BTreeMap<String, Vec<u8>> {
        let g = self.inner.lock().unwrap();
        g.items
            .iter()
            .filter(|i| i.entry.kind == EntryKind::File)
            .map(|i| (i.entry.nfc_path.as_str().to_string(), i.data.clone()))
            .collect()
    }

    pub fn insert_file(&self, raw_path: &str, data: Vec<u8>, mtime_ns: i64) {
        let mut g = self.inner.lock().unwrap();
        let id = g.next_id;
        g.next_id += 1;
        let hash = sha256_hex(&data);
        let nfc_path = RelPath::parse(raw_path).unwrap();
        let entry = Entry {
            node_id: Some(NodeId(format!("n-{id}"))),
            parent_id: None,
            raw_path: crate::types::raw_path_override(&nfc_path, raw_path),
            nfc_path,
            kind: EntryKind::File,
            size: data.len() as u64,
            mtime_ns,
            ctime_ns: Some(mtime_ns),
            etag: Some(format!("\"{}\"", &hash[..16])),
            checksum: Some(if self.crc32c_checksums {
                Checksum {
                    kind: HashKind::Crc32c,
                    hex: crate::crc32c::crc32c_hex(crate::crc32c::crc32c(&data)),
                }
            } else {
                Checksum {
                    kind: HashKind::Sha256,
                    hex: hash,
                }
            }),
        };
        g.items.push(StoredItem {
            entry,
            data,
            op_id: None,
        });
    }

    pub fn get_file_bytes(&self, nfc_path: &str) -> Option<Vec<u8>> {
        let g = self.inner.lock().unwrap();
        g.items
            .iter()
            .find(|i| i.entry.nfc_path.as_str() == nfc_path && i.entry.kind == EntryKind::File)
            .map(|i| i.data.clone())
    }

    pub fn file_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .items
            .iter()
            .filter(|i| i.entry.kind == EntryKind::File)
            .count()
    }

    /// Insert an explicit directory entry (like `mkdir`, without failpoints or faults).
    pub fn insert_dir(&self, path: &str) {
        let mut g = self.inner.lock().unwrap();
        let nfc_path = RelPath::parse(path).unwrap();
        if g.items
            .iter()
            .any(|i| i.entry.nfc_path == nfc_path && i.entry.kind == EntryKind::Directory)
        {
            return;
        }
        let id = g.next_id;
        g.next_id += 1;
        g.items.push(StoredItem {
            entry: Entry {
                node_id: Some(NodeId(format!("d-{id}"))),
                parent_id: None,
                raw_path: crate::types::raw_path_override(&nfc_path, path),
                nfc_path,
                kind: EntryKind::Directory,
                size: 0,
                mtime_ns: 0,
                ctime_ns: None,
                etag: None,
                checksum: None,
            },
            data: Vec::new(),
            op_id: None,
        });
    }

    /// Whether an entry of `kind` exists at `nfc_path`.
    pub fn has_entry(&self, nfc_path: &str, kind: EntryKind) -> bool {
        self.inner
            .lock()
            .unwrap()
            .items
            .iter()
            .any(|i| i.entry.nfc_path.as_str() == nfc_path && i.entry.kind == kind)
    }

    /// Every path `delete` was called with so far, in call order.
    pub fn delete_log(&self) -> Vec<String> {
        self.inner.lock().unwrap().delete_log.clone()
    }

    /// Hide every entry at or under `prefix` from `list_stream` / `list_ordered_page`
    /// while keeping it stored (`stat`, `delete` and directory emptiness still see it),
    /// like `LocalBackend` hides its `.rship.part.*` staging files.
    pub fn hide_from_listing(&self, prefix: &str) {
        self.inner
            .lock()
            .unwrap()
            .hidden_from_listing
            .push(prefix.to_string());
    }

    /// The next listing that includes `nfc_path` still lists it, then the entry is removed,
    /// as if another process deleted it right after that listing (so a run plans for an
    /// entry that is gone by the time it acts on it).
    pub fn remove_after_next_listing(&self, nfc_path: &str) {
        self.inner
            .lock()
            .unwrap()
            .remove_after_listing
            .push(nfc_path.to_string());
    }

    /// Replace the stored bytes of the file at `nfc_path` with zeros of the same length
    /// while keeping its listed metadata (size, mtime, node id, advertised checksum) and
    /// the operation that committed it, like a power loss after a non-durable write.
    pub fn zero_file_bytes(&self, nfc_path: &str) {
        let mut g = self.inner.lock().unwrap();
        if let Some(item) = g
            .items
            .iter_mut()
            .find(|i| i.entry.nfc_path.as_str() == nfc_path && i.entry.kind == EntryKind::File)
        {
            item.data.iter_mut().for_each(|b| *b = 0);
        }
    }
}

/// Whether `path` lies strictly below directory `dir` (`dir` itself excluded).
fn is_under(path: &RelPath, dir: &RelPath) -> bool {
    (dir.is_root() && !path.is_root())
        || path
            .as_str()
            .strip_prefix(dir.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_hidden(hidden: &[String], path: &RelPath) -> bool {
    hidden.iter().any(|h| {
        let p = path.as_str();
        p == h
            || p.strip_prefix(h.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

#[async_trait]
impl StorageBackend for ChaosBackend {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        self.stored_names.map_or("chaos", |(kind, _)| kind)
    }

    fn ordered_wire_path<'a>(&self, raw: &'a str) -> std::borrow::Cow<'a, str> {
        match self.stored_names {
            Some((_, stored_name)) => stored_name(raw).into(),
            None => raw.into(),
        }
    }

    fn entry_is_read_only(&self, entry: &Entry) -> bool {
        let g = self.inner.lock().unwrap();
        entry
            .node_id
            .as_ref()
            .is_some_and(|id| g.read_only.contains(id))
    }

    async fn refresh_source_entry(
        &self,
        _entry: &Entry,
        path: &BackendPath,
    ) -> Result<Option<Entry>> {
        let estimated = {
            let g = self.inner.lock().unwrap();
            g.listed_sizes.contains_key(path.nfc_path.as_str())
        };
        if estimated {
            self.stat(path).await
        } else {
            Ok(None)
        }
    }

    fn endpoint_identity(&self) -> String {
        format!("chaos://{}", self.name)
    }

    fn capabilities(&self) -> Capabilities {
        self.caps.clone()
    }

    fn retry_quota(&self) -> Option<Arc<dyn crate::engine::RetryQuota>> {
        self.retry_quota.lock().unwrap().clone()
    }

    async fn stat(&self, path: &BackendPath) -> Result<Option<Entry>> {
        let mut g = self.inner.lock().unwrap();
        if let Some(fault) = g.faults.next_fault(ChaosOp::Stat) {
            return Err(fault.into_error());
        }
        Ok(g.items
            .iter()
            .find(|i| {
                path.node_id
                    .as_ref()
                    .is_some_and(|nid| i.entry.node_id.as_ref() == Some(nid))
                    || i.entry.raw_path() == path.raw_path()
                    || i.entry.nfc_path == path.nfc_path
            })
            .map(|i| self.present(i.entry.clone())))
    }

    /// Directory semantics (C1): a non-root `prefix` exists when an entry sits at it or
    /// under it; a missing one fails with `NotFound`. (`list_ordered_page` keeps object-store
    /// semantics, where a missing key prefix is simply empty.)
    async fn list_stream(&self, prefix: &RelPath, recursive: bool) -> Result<EntryStream> {
        let (mut items, inject_err, random_err) = {
            let mut g = self.inner.lock().unwrap();
            let rnd = g.faults.next_fault(ChaosOp::List);
            if !prefix.is_root()
                && !g
                    .items
                    .iter()
                    .any(|i| i.entry.nfc_path == *prefix || is_under(&i.entry.nfc_path, prefix))
            {
                return Err(Error::not_found(format!(
                    "chaos `{}`: directory `{prefix}` does not exist",
                    self.name
                )));
            }
            let base_depth = prefix.segments().count();
            let mut list: Vec<Entry> = g
                .items
                .iter()
                .filter(|i| {
                    (prefix.is_root() || is_under(&i.entry.nfc_path, prefix))
                        && (recursive || i.entry.nfc_path.segments().count() <= base_depth + 1)
                        && !is_hidden(&g.hidden_from_listing, &i.entry.nfc_path)
                })
                .map(|i| self.present(i.entry.clone()))
                .collect();
            g.remove_listed(&list);
            for entry in &mut list {
                if let Some(size) = g.listed_sizes.get(entry.nfc_path.as_str()) {
                    entry.size = *size;
                    entry.checksum = None;
                }
            }
            (list, g.faults.inject_list_error, rnd)
        };
        if self.caps.supports_ordered_utf8_list {
            items.sort_by(|a, b| a.nfc_path.as_str().cmp(b.nfc_path.as_str()));
        }
        let unlistable = self.inner.lock().unwrap().unlistable.clone();
        let mut results: Vec<Result<Entry>> = items
            .into_iter()
            .map(|entry| {
                if unlistable.iter().any(|p| p == entry.nfc_path.as_str()) {
                    return Err(
                        Error::unsupported("injected item listing error").for_item(entry.nfc_path)
                    );
                }
                Ok(entry)
            })
            .collect();
        if let Some(fault) = random_err {
            let keep = results.len() / 2;
            results.truncate(keep);
            results.push(Err(fault.into_error()));
        } else if inject_err {
            results.push(Err(Error::network("injected partial listing error")));
        }
        Ok(Box::pin(futures::stream::iter(results)))
    }

    async fn list_ordered_page(
        &self,
        prefix: &RelPath,
        start_after: Option<&str>,
        continuation: Option<&str>,
        max_keys: u32,
    ) -> Result<crate::backend::OrderedListPage> {
        if !self.caps.supports_ordered_utf8_list {
            return Err(Error::unsupported(
                "backend `chaos` does not support ordered UTF-8 range listing",
            ));
        }
        let mut g = self.inner.lock().unwrap();
        if let Some(fault) = g.faults.next_fault(ChaosOp::List) {
            return Err(fault.into_error());
        }
        if g.faults.inject_list_error {
            return Err(Error::network("injected ordered listing error"));
        }
        let after = continuation.or(start_after);
        // Entries, keys and cursors of an ordered page are relative to `prefix`.
        let mut items: Vec<Entry> = g
            .items
            .iter()
            .filter(|i| !is_hidden(&g.hidden_from_listing, &i.entry.nfc_path))
            .filter_map(|i| {
                crate::engine::relative_to_prefix(self.present(i.entry.clone()), prefix)
            })
            .filter(|e| after.is_none_or(|a| self.page_key(e).as_str() > a))
            .collect();
        items.sort_by_cached_key(|e| self.page_key(e));
        let limit = (max_keys as usize).max(1);
        let is_truncated = items.len() > limit;
        if is_truncated {
            items.truncate(limit);
        }
        g.remove_listed(&items);
        let last_wire_key = items.last().map(|e| self.page_key(e));
        let next_cursor = if is_truncated {
            last_wire_key.clone()
        } else {
            None
        };
        Ok(crate::backend::OrderedListPage {
            entries: items,
            is_truncated,
            next_cursor,
            last_wire_key,
            supports_start_after: true,
        })
    }

    async fn mkdir(&self, path: &RelPath) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        if let Some(ref fp) = g.failpoints {
            fp.check_not_crashed()?;
        }
        if g.items
            .iter()
            .any(|i| i.entry.nfc_path == *path && i.entry.kind == EntryKind::Directory)
        {
            return Ok(());
        }
        let id = g.next_id;
        g.next_id += 1;
        g.items.push(StoredItem {
            entry: Entry {
                node_id: Some(NodeId(format!("d-{id}"))),
                parent_id: None,
                raw_path: None,
                nfc_path: path.clone(),
                kind: EntryKind::Directory,
                size: 0,
                mtime_ns: 0,
                ctime_ns: None,
                etag: None,
                checksum: None,
            },
            data: Vec::new(),
            op_id: None,
        });
        Ok(())
    }

    /// Like a local filesystem, the in-memory store knows whether each path existed.
    async fn delete_batch_detailed(&self, paths: &[BackendPath]) -> Result<DeleteBatchOutcome> {
        use futures::StreamExt;
        let results: Vec<(BackendPath, bool, Result<()>)> =
            futures::stream::iter(paths.iter().cloned())
                .map(|bp| async move {
                    let present = self.inner.lock().unwrap().items.iter().any(|i| {
                        i.entry.raw_path() == bp.raw_path() || i.entry.nfc_path == bp.nfc_path
                    });
                    let res = self.delete(&bp).await;
                    (bp, present, res)
                })
                .buffer_unordered(16)
                .collect()
                .await;
        let mut failures = Vec::new();
        let mut already_gone = Vec::new();
        for (bp, present, res) in results {
            match res {
                Ok(()) if present => {}
                Ok(()) => already_gone.push(bp),
                Err(e) => failures.push((bp, e)),
            }
        }
        Ok(DeleteBatchOutcome::new(failures, already_gone))
    }

    async fn delete(&self, path: &BackendPath) -> Result<()> {
        let gate = self.delete_gate.lock().unwrap().clone();
        let _permit = match gate {
            Some(sem) => Some(
                sem.acquire_owned()
                    .await
                    .map_err(|_| Error::cancelled("delete gate closed"))?,
            ),
            None => None,
        };
        let mut g = self.inner.lock().unwrap();
        g.delete_log.push(path.nfc_path.as_str().to_string());
        let fp = g.failpoints.clone();
        if let Some(ref c) = fp {
            c.check_not_crashed()?;
        }
        if let Some(fault) = g.faults.next_fault(ChaosOp::Delete) {
            return Err(fault.into_error());
        }
        if g.faults.fail_delete_paths.contains(path.nfc_path.as_str()) {
            return Err(Error::permission_denied(format!(
                "injected delete failure for `{}`",
                path.nfc_path
            )));
        }
        // C2: a directory is only removed when it has no child at all (hidden ones too).
        let matches = |i: &StoredItem| {
            i.entry.raw_path() == path.raw_path() || i.entry.nfc_path == path.nfc_path
        };
        let has_children = !path.nfc_path.is_root()
            && g.items
                .iter()
                .any(|i| is_under(&i.entry.nfc_path, &path.nfc_path));
        let targets_dir = path.kind == Some(EntryKind::Directory)
            || g.items
                .iter()
                .any(|i| i.entry.kind == EntryKind::Directory && matches(i))
            || !g.items.iter().any(matches);
        if targets_dir && has_children {
            return Err(Error::directory_not_empty(format!(
                "chaos `{}`: directory `{}` is not empty",
                self.name, path.nfc_path
            )));
        }
        if let Some(ref c) = fp {
            c.hit("remote:delete:before")?;
        }
        g.items
            .retain(|i| i.entry.raw_path() != path.raw_path() && i.entry.nfc_path != path.nfc_path);
        if let Some(ref c) = fp {
            c.hit("remote:delete:after")?;
        }
        Ok(())
    }

    async fn compute_hash(&self, path: &BackendPath, kind: HashKind) -> Result<Option<Checksum>> {
        if kind != HashKind::Sha256 {
            return Ok(None);
        }
        let g = self.inner.lock().unwrap();
        Ok(g.items
            .iter()
            .find(|i| i.entry.raw_path() == path.raw_path() || i.entry.nfc_path == path.nfc_path)
            .map(|i| Checksum {
                kind: HashKind::Sha256,
                hex: sha256_hex(&i.data),
            }))
    }

    async fn open_read(&self, path: &BackendPath, range: Option<ByteRange>) -> Result<DataSource> {
        let mut g = self.inner.lock().unwrap();
        let count = {
            let c = g
                .read_counts
                .entry(path.raw_path().to_string())
                .or_insert(0);
            *c += 1;
            *c
        };

        // Optional live middle-byte mutation fault injection!
        if let Some((target_raw, trigger_at)) = g.faults.mutate_source_after_reads.clone()
            && target_raw == path.raw_path()
            && count == trigger_at
            && let Some(item) = g
                .items
                .iter_mut()
                .find(|i| i.entry.raw_path() == path.raw_path())
            && !item.data.is_empty()
        {
            let mid = item.data.len() / 2;
            item.data[mid] ^= 0xFF;
            item.entry.ctime_ns = Some(item.entry.ctime_ns.unwrap_or(0) + 1);
            item.entry.checksum = Some(Checksum {
                kind: HashKind::Sha256,
                hex: sha256_hex(&item.data),
            });
        }

        let mut data = g
            .items
            .iter()
            .find(|i| i.entry.raw_path() == path.raw_path() || i.entry.nfc_path == path.nfc_path)
            .ok_or_else(|| Error::not_found(format!("missing `{}`", path.raw_path())))?
            .data
            .clone();
        if g.faults.corrupt_reads_remaining > 0 && !data.is_empty() {
            // Bytes delivered by this read differ from the stored object (and from its
            // advertised checksum), e.g. corruption on a ranged GET.
            g.faults.corrupt_reads_remaining -= 1;
            let mid = match range {
                Some(r) if r.len > 0 => (r.offset + r.len / 2) as usize,
                _ => data.len() / 2,
            };
            if let Some(b) = data.get_mut(mid) {
                *b ^= 0x33;
            }
        }
        Ok(DataSource::LocalSeekable(Arc::new(MemorySource::new(
            Bytes::from(data),
        ))))
    }

    async fn put_single_shot(&self, init: &UploadInit, mut body: ByteStream) -> Result<Entry> {
        let gate = self
            .put_gate
            .lock()
            .unwrap()
            .clone()
            .filter(|(path, _)| path == init.dst_path.as_str());
        if let Some((_, sem)) = gate {
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| Error::cancelled("put gate closed"))?;
        }
        {
            let g = self.inner.lock().unwrap();
            if let Some(ref fp) = g.failpoints {
                fp.check_not_crashed()?;
            }
            if g.faults.fail_put_paths.contains(init.dst_path.as_str()) {
                return Err(Error::permission_denied(format!(
                    "injected permanent put failure for `{}`",
                    init.dst_path
                )));
            }
            if g.faults.panic_on_upload {
                drop(g);
                panic!("injected backend panic in put_single_shot");
            }
        }
        let mut data = Vec::with_capacity(init.total_size as usize);
        while let Some(chunk) = body.next().await {
            data.extend_from_slice(&chunk?);
        }
        if data.len() as u64 != init.total_size {
            return Err(Error::source_mutated(format!(
                "short EOF on put_single_shot: expected {}, got {}",
                init.total_size,
                data.len()
            )));
        }
        let mut g = self.inner.lock().unwrap();
        let fp = g.failpoints.clone();
        if let Some(ref c) = fp {
            c.check_not_crashed()?;
        }
        g.upload_requests += 1;
        g.put_single_shot_calls += 1;
        g.bytes_uploaded += data.len() as u64;
        let rnd_fault = g.faults.next_fault(ChaosOp::PutSingleShot);
        if let Some(ref f) = rnd_fault
            && !matches!(f, InjectedFault::LostCommitResponse)
        {
            return Err(f.clone().into_error());
        }
        if g.faults
            .fail_put_transient_paths
            .contains(init.dst_path.as_str())
        {
            return Err(Error::network(format!(
                "503 injected transient put failure for `{}`",
                init.dst_path
            )));
        }
        if let Some(ref c) = fp {
            c.hit("remote:put_single_shot:before")?;
        }
        let (data, mismatch) = maybe_corrupt(&mut g, data);
        let entry = commit_into_store(&mut g, &init.dst_path, &init.op_id, init.src_mtime_ns, data);
        let entry = self.present(entry);
        if mismatch {
            return Err(chaos_checksum_mismatch("put_single_shot"));
        }
        if let Some(ref c) = fp {
            c.hit("remote:put_single_shot:after")?;
        }
        if let Some(InjectedFault::LostCommitResponse) = rnd_fault {
            return Err(InjectedFault::LostCommitResponse.into_error());
        }
        if g.faults.drop_final_commit_response_remaining > 0 {
            g.faults.drop_final_commit_response_remaining -= 1;
            return Err(Error::network(
                "injected lost response after single-shot commit",
            ));
        }
        Ok(entry)
    }

    async fn begin_upload(&self, init: &UploadInit) -> Result<UploadSessionInit> {
        let mut g = self.inner.lock().unwrap();
        let fp = g.failpoints.clone();
        if let Some(ref c) = fp {
            c.check_not_crashed()?;
        }
        if let Some(fault) = g.faults.next_fault(ChaosOp::BeginUpload) {
            return Err(fault.into_error());
        }
        if g.faults.panic_on_upload {
            drop(g);
            panic!("injected backend panic in begin_upload");
        }
        if let Some(ref c) = fp {
            c.hit("remote:begin_upload:before")?;
        }
        g.upload_requests += 1;
        g.begin_upload_calls += 1;
        let id = g.next_id;
        g.next_id += 1;
        let token = format!("sess-{id}");
        g.sessions.insert(
            token.clone(),
            ActiveSession {
                dst_path: init.dst_path.clone(),
                op_id: init.op_id.clone(),
                src_mtime_ns: init.src_mtime_ns,
                total_size: init.total_size,
                buf: Vec::new(),
                parts: BTreeMap::new(),
            },
        );
        if let Some(ref c) = fp {
            c.hit("remote:begin_upload:after")?;
        }
        Ok(UploadSessionInit {
            session_token: token,
            backend_meta: "{}".into(),
            remote_op_id: Some(init.op_id.clone()),
            expires_at_unix_secs: None,
        })
    }

    async fn query_upload(&self, op: &OperationRecord) -> Result<UploadProgress> {
        let mut g = self.inner.lock().unwrap();
        let Some(token) = &op.session_token else {
            return Ok(UploadProgress::Expired);
        };
        if let Some(fault) = g.faults.next_fault(ChaosOp::QueryUpload) {
            match fault {
                InjectedFault::SessionExpired => {
                    g.sessions.remove(token);
                    return Ok(UploadProgress::Expired);
                }
                other => return Err(other.into_error()),
            }
        }
        if g.faults.expire_session_remaining > 0 {
            g.faults.expire_session_remaining -= 1;
            g.sessions.remove(token);
            return Ok(UploadProgress::Expired);
        }
        let Some(sess) = g.sessions.get(token) else {
            return Ok(UploadProgress::Expired);
        };
        match self.caps.upload_topology {
            UploadTopology::Sequential => {
                Ok(UploadProgress::SequentialOffset(sess.buf.len() as u64))
            }
            UploadTopology::ParallelParts => {
                let parts = sess
                    .parts
                    .iter()
                    .map(|(&pn, (off, bytes, etag))| CompletedPart {
                        part_number: pn,
                        offset: *off,
                        length: bytes.len() as u64,
                        etag: etag.clone(),
                        checksum: None,
                    })
                    .collect();
                Ok(UploadProgress::CompletedParts(parts))
            }
        }
    }

    async fn upload_chunk(&self, op: &OperationRecord, mut chunk: ChunkUpload) -> Result<ChunkAck> {
        {
            let g = self.inner.lock().unwrap();
            if let Some(ref fp) = g.failpoints {
                fp.check_not_crashed()?;
            }
        }
        let mut payload = Vec::with_capacity(chunk.len as usize);
        while let Some(slice) = chunk.body.next().await {
            payload.extend_from_slice(&slice?);
        }

        let mut g = self.inner.lock().unwrap();
        let fp = g.failpoints.clone();
        if let Some(ref c) = fp {
            c.check_not_crashed()?;
        }
        g.upload_requests += 1;
        g.upload_chunk_calls += 1;
        g.bytes_uploaded += payload.len() as u64;

        if g.faults.fail_chunk_rate_limit_remaining > 0 {
            g.faults.fail_chunk_rate_limit_remaining -= 1;
            return Err(Error::rate_limited(
                "injected 429",
                Some(Duration::from_millis(1)),
            ));
        }

        let token = op
            .session_token
            .as_ref()
            .ok_or_else(|| Error::session_expired("missing session token"))?;

        if g.faults.expire_session_remaining > 0 {
            g.faults.expire_session_remaining -= 1;
            g.sessions.remove(token);
            return Err(Error::session_expired("injected session expiry"));
        }

        let rnd_fault = g.faults.next_fault(ChaosOp::UploadChunk);
        let mut rnd_partial_drop = false;
        if let Some(fault) = rnd_fault {
            match fault {
                InjectedFault::SessionExpired => {
                    g.sessions.remove(token);
                    return Err(fault.into_error());
                }
                InjectedFault::PartialChunkDrop => {
                    if self.caps.upload_topology == UploadTopology::Sequential {
                        rnd_partial_drop = true;
                    } else {
                        return Err(fault.into_error());
                    }
                }
                other => return Err(other.into_error()),
            }
        }

        if let Some(ref c) = fp {
            c.hit("remote:upload_chunk:before")?;
        }

        match self.caps.upload_topology {
            UploadTopology::Sequential => {
                let drop_partial = if rnd_partial_drop {
                    true
                } else if g.faults.drop_after_partial_chunk_remaining > 0 {
                    g.faults.drop_after_partial_chunk_remaining -= 1;
                    true
                } else {
                    false
                };

                let sess = g
                    .sessions
                    .get_mut(token)
                    .ok_or_else(|| Error::session_expired("session gone"))?;
                if chunk.offset != sess.buf.len() as u64 {
                    return Err(Error::protocol(format!(
                        "sequential offset mismatch: got {}, expected {}",
                        chunk.offset,
                        sess.buf.len()
                    )));
                }
                if drop_partial && payload.len() >= 2 {
                    // Persist half of the chunk (simulating Drive 308 partial persist) then drop socket!
                    let half = payload.len() / 2;
                    sess.buf.extend_from_slice(&payload[..half]);
                    return Err(Error::network("injected mid-chunk socket drop"));
                }
                sess.buf.extend_from_slice(&payload);
                let new_off = sess.buf.len() as u64;
                if new_off == sess.total_size {
                    let sess = g.sessions.remove(token).unwrap();
                    let (buf, mismatch) = maybe_corrupt(&mut g, sess.buf);
                    let entry = commit_into_store(
                        &mut g,
                        &sess.dst_path,
                        &sess.op_id,
                        sess.src_mtime_ns,
                        buf,
                    );
                    let entry = self.present(entry);
                    if mismatch {
                        return Err(chaos_checksum_mismatch("final sequential chunk"));
                    }
                    if let Some(ref c) = fp {
                        c.hit("remote:upload_chunk:after")?;
                    }
                    if matches!(
                        g.faults.next_fault(ChaosOp::FinishUpload),
                        Some(InjectedFault::LostCommitResponse)
                    ) {
                        return Err(InjectedFault::LostCommitResponse.into_error());
                    }
                    if g.faults.drop_final_commit_response_remaining > 0 {
                        g.faults.drop_final_commit_response_remaining -= 1;
                        return Err(Error::network(
                            "injected lost response after final sequential PUT",
                        ));
                    }
                    Ok(ChunkAck {
                        next_offset: Some(new_off),
                        etag: None,
                        completed: Some(entry),
                        checksum: None,
                    })
                } else {
                    if let Some(ref c) = fp {
                        c.hit("remote:upload_chunk:after")?;
                    }
                    Ok(ChunkAck {
                        next_offset: Some(new_off),
                        etag: None,
                        completed: None,
                        checksum: None,
                    })
                }
            }
            UploadTopology::ParallelParts => {
                let etag = format!("\"{}\"", &sha256_hex(&payload)[..16]);
                let sess = g
                    .sessions
                    .get_mut(token)
                    .ok_or_else(|| Error::session_expired("session gone"))?;
                sess.parts
                    .insert(chunk.part_number, (chunk.offset, payload, etag.clone()));
                if let Some(ref c) = fp {
                    c.hit("remote:upload_chunk:after")?;
                }
                Ok(ChunkAck {
                    next_offset: None,
                    etag: Some(etag),
                    completed: None,
                    checksum: None,
                })
            }
        }
    }

    async fn finish_upload(&self, op: &OperationRecord, parts: &[CompletedPart]) -> Result<Entry> {
        #[cfg(test)]
        if let Some(barrier) = &self.finish_barrier {
            barrier.wait().await;
            barrier.wait().await;
        }
        let mut g = self.inner.lock().unwrap();
        let fp = g.failpoints.clone();
        if let Some(ref c) = fp {
            c.check_not_crashed()?;
        }
        let rnd_fault = g.faults.next_fault(ChaosOp::FinishUpload);
        if let Some(ref f) = rnd_fault
            && !matches!(f, InjectedFault::LostCommitResponse)
        {
            return Err(f.clone().into_error());
        }
        if let Some(ref c) = fp {
            c.hit("remote:finish_upload:before")?;
        }
        let token = op
            .session_token
            .as_ref()
            .ok_or_else(|| Error::session_expired("missing session token"))?;
        let sess = g
            .sessions
            .remove(token)
            .ok_or_else(|| Error::session_expired("NoSuchUpload"))?;
        g.finish_upload_calls += 1;
        let mut assembled = Vec::with_capacity(sess.total_size as usize);
        for p in parts {
            let (_, bytes, etag) = sess
                .parts
                .get(&p.part_number)
                .ok_or_else(|| Error::protocol(format!("missing part {}", p.part_number)))?;
            if etag != &p.etag {
                return Err(Error::protocol("ETag mismatch on finish_upload"));
            }
            assembled.extend_from_slice(bytes);
        }
        let (assembled, mismatch) = maybe_corrupt(&mut g, assembled);
        let entry = commit_into_store(
            &mut g,
            &sess.dst_path,
            &sess.op_id,
            sess.src_mtime_ns,
            assembled,
        );
        let entry = self.present(entry);
        if mismatch {
            return Err(chaos_checksum_mismatch("finish_upload"));
        }
        if let Some(ref c) = fp {
            c.hit("remote:finish_upload:after")?;
        }
        if let Some(InjectedFault::LostCommitResponse) = rnd_fault {
            return Err(InjectedFault::LostCommitResponse.into_error());
        }
        if g.faults.drop_final_commit_response_remaining > 0 {
            g.faults.drop_final_commit_response_remaining -= 1;
            return Err(Error::network(
                "injected lost response after CompleteMultipartUpload",
            ));
        }
        Ok(entry)
    }

    async fn abort_upload(&self, op: &OperationRecord) -> Result<()> {
        let mut g = self.inner.lock().unwrap();
        if let Some(ref fp) = g.failpoints {
            fp.check_not_crashed()?;
        }
        if let Some(tok) = &op.session_token {
            g.sessions.remove(tok);
        }
        Ok(())
    }

    async fn reconcile_operation(&self, op: &OperationRecord) -> Result<ReconcileOutcome> {
        let mut g = self.inner.lock().unwrap();
        if let Some(fault) = g.faults.next_fault(ChaosOp::ReconcileOperation) {
            return Err(fault.into_error());
        }
        if let Some(item) = g
            .items
            .iter()
            .find(|i| i.op_id.as_deref() == Some(op.op_id.as_str()))
        {
            return Ok(ReconcileOutcome::Committed(
                self.present(item.entry.clone()),
            ));
        }
        Ok(ReconcileOutcome::NotCommitted)
    }
}

/// Apply a pending [`FaultSchedule::corrupt_commit_remaining`] fault: flip one byte of
/// `data` and report whether the backend should surface a checksum mismatch.
fn maybe_corrupt(g: &mut ChaosInner, mut data: Vec<u8>) -> (Vec<u8>, bool) {
    if g.faults.corrupt_commit_remaining == 0 || data.is_empty() {
        return (data, false);
    }
    g.faults.corrupt_commit_remaining -= 1;
    let mid = data.len() / 2;
    data[mid] ^= 0x5A;
    (data, g.faults.corrupt_commit_reports_mismatch)
}

fn commit_into_store(
    g: &mut ChaosInner,
    dst_path: &RelPath,
    op_id: &str,
    mtime_ns: i64,
    data: Vec<u8>,
) -> Entry {
    g.items
        .retain(|i| i.entry.nfc_path != *dst_path || i.entry.kind != EntryKind::File);
    let id = g.next_id;
    g.next_id += 1;
    let hash = sha256_hex(&data);
    let entry = Entry {
        node_id: Some(NodeId(format!("n-{id}"))),
        parent_id: None,
        raw_path: None,
        nfc_path: dst_path.clone(),
        kind: EntryKind::File,
        size: data.len() as u64,
        mtime_ns,
        ctime_ns: Some(mtime_ns),
        etag: Some(format!("\"{}\"", &hash[..16])),
        checksum: Some(Checksum {
            kind: HashKind::Sha256,
            hex: hash,
        }),
    };
    g.items.push(StoredItem {
        entry: entry.clone(),
        data,
        op_id: Some(op_id.to_string()),
    });
    entry
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}
