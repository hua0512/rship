//! Durable write-ahead operation journal, dual-side baseline, and disk-backed
//! sync diff index trait contracts (implemented by `rship-state` on SQLite).

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// Lazily-materialized per-job ephemeral scratch directory provider (implemented by
/// `rship_state::LazyRunDir`) so engine subsystems (`--strict-source`, `DeleteSpillLog`)
/// never touch the filesystem on small/normal runs while still cleaning up atomically
/// on `Drop` and `SIGKILL` crash sweeps.
#[async_trait]
pub trait RunScratchDir: fmt::Debug + Send + Sync {
    /// Lazily create and return the scratch subdirectory `name`.
    ///
    /// Async so implementations can wait for contended locks without blocking the executor
    /// thread (which would stall a `current_thread` runtime entirely).
    async fn ensure_subdir(&self, name: &str) -> Result<PathBuf>;
}

use crate::backend::CompletedPart;
use crate::clock::Clock;
use crate::error::{Error, Result};
use crate::path::RelPath;
use crate::types::{Entry, EntryKind, HashKind, NodeId};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OperationState {
    /// Persisted BEFORE the first remote side effect.
    Intent,
    /// Remote session opened (`session_token` persisted).
    Active,
    /// Persisted BEFORE issuing the final commit request (single-shot, final GDrive PUT, or S3 Complete).
    Completing,
    /// Verified destination commit; ready for retirement.
    Verified,
    Aborted,
    Expired,
    NeedsReconciliation,
    /// Journal marker (not a transfer session): the destination object at this
    /// `(source, destination)` pair failed checksum verification and could not be removed
    /// (delete failed, or the corrupt upload replaced a pre-existing version). Until a
    /// verified transfer clears it, planned skips of this path become fresh transfers,
    /// so neither a baseline nor a `move` source delete can trust the corrupt object.
    /// Stored under [`integrity_marker_key`]`(session_key)`.
    IntegrityFailed,
}

/// Session key of the [`OperationState::IntegrityFailed`] marker for `session_key`.
pub fn integrity_marker_key(session_key: &str) -> String {
    format!("integrity:{session_key}")
}

/// Whether `entry` (observed on the marker's destination side) may still be the corrupt
/// object recorded by an [`OperationState::IntegrityFailed`] `marker`. Unknown identity
/// counts as a match (conservative).
pub fn integrity_marker_matches(marker: &OperationRecord, entry: &crate::types::Entry) -> bool {
    match &marker.dst_precondition {
        DstPrecondition::Existing {
            etag,
            size,
            mtime_ns,
            ..
        } => match (etag, &entry.etag) {
            (Some(recorded), Some(current)) => recorded == current,
            _ => *size == entry.size && *mtime_ns == entry.mtime_ns,
        },
        _ => true,
    }
}

impl OperationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intent => "intent",
            Self::Active => "active",
            Self::Completing => "completing",
            Self::Verified => "verified",
            Self::Aborted => "aborted",
            Self::Expired => "expired",
            Self::NeedsReconciliation => "needs_reconciliation",
            Self::IntegrityFailed => "integrity_failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "intent" => Some(Self::Intent),
            "active" => Some(Self::Active),
            "completing" => Some(Self::Completing),
            "verified" => Some(Self::Verified),
            "aborted" => Some(Self::Aborted),
            "expired" => Some(Self::Expired),
            "needs_reconciliation" => Some(Self::NeedsReconciliation),
            "integrity_failed" => Some(Self::IntegrityFailed),
            _ => None,
        }
    }
}

impl fmt::Display for OperationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OperationState {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| Error::invalid_path(format!("unknown operation state `{s}`")))
    }
}

/// Source version tuple bound across retries and checked before final commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceVersion {
    pub node_id: Option<NodeId>,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: Option<i64>,
    pub etag: Option<String>,
}

impl SourceVersion {
    pub fn from_entry(e: &Entry) -> Self {
        Self {
            node_id: e.node_id.clone(),
            size: e.size,
            mtime_ns: e.mtime_ns,
            ctime_ns: e.ctime_ns,
            etag: e.etag.clone(),
        }
    }
}

/// Expected destination state authorizing an upload/overwrite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum DstPrecondition {
    Any,
    Absent,
    Existing {
        node_id: Option<NodeId>,
        etag: Option<String>,
        mtime_ns: i64,
        size: u64,
    },
}

impl DstPrecondition {
    /// Whether the destination may already exist under this precondition (anything but
    /// [`Self::Absent`]).
    pub fn may_exist(&self) -> bool {
        !matches!(self, Self::Absent)
    }
}

/// Durable write-ahead journal entry for one file transfer operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationRecord {
    pub op_id: String,
    pub session_key: String,
    pub job_id: String,
    pub src_endpoint: String,
    pub dst_endpoint: String,
    pub src_raw_path: String,
    pub dst_raw_path: String,
    pub dst_nfc_path: RelPath,
    pub src_version: SourceVersion,
    pub dst_precondition: DstPrecondition,
    pub existing_dst_node_id: Option<NodeId>,
    pub remote_op_id: Option<String>,
    pub backend_kind: String,
    pub session_token: Option<String>,
    pub backend_meta: String,
    pub planned_chunk_size: u64,
    pub confirmed_offset: u64,
    pub state: OperationState,
    pub created_at: i64,
    pub updated_at: i64,
    pub expires_at: Option<i64>,
}

/// Dual-side verified baseline record (`sync_baseline`) storing BOTH source and
/// destination metadata so S3 server-assigned `LastModified`/`ETag` never cause
/// false diffs and future `bisync` has a complete merge-base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineRecord {
    pub pair_key: String,
    pub nfc_path: RelPath,
    pub kind: EntryKind,
    pub src_node_id: Option<NodeId>,
    pub dst_node_id: Option<NodeId>,
    pub size: u64,
    pub src_mtime_ns: i64,
    pub dst_mtime_ns: i64,
    pub dst_etag: Option<String>,
    pub hash_kind: Option<HashKind>,
    pub hash_hex: Option<String>,
    pub updated_at: i64,
}

/// Durable per-pair bisync guard metadata (`bisync_state` in `journal.db`) tracking
/// the last committed filter fingerprint and post-sync file counts so filter drift
/// or an unmounted/empty side cannot silently wipe the peer tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BisyncPairState {
    pub pair_key: String,
    pub filter_hash: String,
    pub last_a_files: u64,
    pub last_b_files: u64,
    pub updated_at: i64,
}

/// Controls when verified transfers write durable `sync_baseline` rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum BaselineMode {
    /// Persist baseline rows only when incremental re-runs need them:
    /// never on `move`, skipped when destination preserves mtime or both sides
    /// expose matching full-object non-multipart checksums, persisted otherwise
    /// (e.g. `local -> S3`, multipart S3 objects with composite ETags).
    #[default]
    Auto,
    /// Always persist a `sync_baseline` row for every verified transfer.
    All,
    /// Never read or write `sync_baseline` rows (stateless / one-shot migration).
    None,
}

impl BaselineMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::All => "all",
            Self::None => "none",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "all" => Some(Self::All),
            "none" | "off" => Some(Self::None),
            _ => None,
        }
    }
}

impl fmt::Display for BaselineMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for BaselineMode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| Error::invalid_path(format!("unknown baseline mode `{s}`")))
    }
}

/// Controls how delta-capable cloud backends (e.g. Google Drive) manage local
/// directory and node metadata caches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MetadataCacheMode {
    /// Use in-process LRU directory caching for point operations and narrow listings;
    /// use/materialize persistent delta inventory when a change token already exists
    /// or when [`crate::backend::ListOptions::prefer_full_sync`] is `true`
    /// (e.g. `sync`, `bisync`, `check`, `dedupe`).
    #[default]
    Auto,
    /// Use in-process LRU directory caching only; never bootstrap or read a full
    /// persistent delta inventory mirror (recommended for giant shared drives).
    Sparse,
    /// Always use and materialize the persistent delta inventory mirror on listings,
    /// bootstrapping on cold start regardless of [`crate::backend::ListOptions::prefer_full_sync`].
    Full,
    /// Disable both persistent delta inventory and in-memory directory ID caching
    /// (pure stateless remote lookups).
    Off,
}

impl<'de> Deserialize<'de> for MetadataCacheMode {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "invalid metadata cache mode `{raw}` (supported: auto, sparse, full, off, none)"
            ))
        })
    }
}

impl MetadataCacheMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Sparse => "sparse",
            Self::Full => "full",
            Self::Off => "off",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "sparse" => Some(Self::Sparse),
            "full" => Some(Self::Full),
            "off" | "none" => Some(Self::Off),
            _ => None,
        }
    }

    /// Returns `true` if this policy may read or materialize a persistent delta inventory.
    pub fn uses_persistent_inventory(self) -> bool {
        matches!(self, Self::Auto | Self::Full)
    }

    /// Returns `true` if this policy enables in-process L0 directory ID caching.
    pub fn uses_in_memory_cache(self) -> bool {
        !matches!(self, Self::Off)
    }
}

impl fmt::Display for MetadataCacheMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MetadataCacheMode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| {
            Error::config(format!(
                "invalid metadata cache mode `{s}` (supported: auto, sparse, full, off)"
            ))
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JobMode {
    Copy,
    Sync,
    Move,
}

impl JobMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Sync => "sync",
            Self::Move => "move",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "copy" => Some(Self::Copy),
            "sync" => Some(Self::Sync),
            "move" => Some(Self::Move),
            _ => None,
        }
    }
}

impl fmt::Display for JobMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JobMode {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| Error::invalid_path(format!("unknown job mode `{s}`")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JobStatus {
    Running,
    Paused,
    Completed,
    CompletedWithConflicts,
    Failed,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::CompletedWithConflicts => "completed_with_conflicts",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "running" => Some(Self::Running),
            "paused" => Some(Self::Paused),
            "completed" => Some(Self::Completed),
            "completed_with_conflicts" => Some(Self::CompletedWithConflicts),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

impl fmt::Display for JobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JobStatus {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s).ok_or_else(|| Error::invalid_path(format!("unknown job status `{s}`")))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub job_id: String,
    pub mode: JobMode,
    pub src_spec: String,
    pub dst_spec: String,
    pub status: JobStatus,
    pub files_total: u64,
    pub files_done: u64,
    pub bytes_total: u64,
    pub bytes_done: u64,
    pub created_at: i64,
    pub updated_at: i64,
    /// Optional serialized JSON of CLI/engine run options so `rship resume <job_id>`
    /// restores original filters, chunking, strict-source, and move flags faithfully.
    #[serde(default)]
    pub options_json: Option<String>,
    /// Safe `StartAfter` watermark key strictly preceding all in-flight or failed keys in
    /// streaming object-store transfers, enabling O(1) crash-resume skipping millions of keys.
    #[serde(default)]
    pub resume_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ConflictKind {
    DuplicateSourceName,
    DuplicateDestinationName,
    UnicodeNfcCollision,
    CaseInsensitiveCollision,
    TypeFlipFileOverDir,
    TypeFlipDirOverFile,
    ConcurrentBisyncEdit,
    ModifyDeleteConflict,
    /// A `move` whose source and destination are the same file.
    SameFile,
}

impl ConflictKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateSourceName => "duplicate_source_name",
            Self::DuplicateDestinationName => "duplicate_destination_name",
            Self::UnicodeNfcCollision => "unicode_nfc_collision",
            Self::CaseInsensitiveCollision => "case_insensitive_collision",
            Self::TypeFlipFileOverDir => "type_flip_file_over_dir",
            Self::TypeFlipDirOverFile => "type_flip_dir_over_file",
            Self::ConcurrentBisyncEdit => "concurrent_bisync_edit",
            Self::ModifyDeleteConflict => "modify_delete_conflict",
            Self::SameFile => "same_file",
        }
    }
}

impl fmt::Display for ConflictKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncConflict {
    pub nfc_path: RelPath,
    pub kind: ConflictKind,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DiffRow {
    pub row_id: i64,
    pub src: Option<Entry>,
    pub dst: Option<Entry>,
}

/// Deterministic key identifying a `(src_endpoint, src_path, dst_endpoint, dst_path)` pair.
pub fn compute_session_key(
    src_endpoint: &str,
    src_raw_path: &str,
    dst_endpoint: &str,
    dst_nfc_path: &RelPath,
) -> String {
    let mut h = Sha256::new();
    h.update(src_endpoint.as_bytes());
    h.update([0u8]);
    h.update(src_raw_path.as_bytes());
    h.update([0u8]);
    h.update(dst_endpoint.as_bytes());
    h.update([0u8]);
    h.update(dst_nfc_path.as_str().as_bytes());
    hex::encode(h.finalize())
}

pub fn compute_pair_key(src_endpoint: &str, dst_endpoint: &str) -> String {
    let mut h = Sha256::new();
    h.update(src_endpoint.as_bytes());
    h.update([0u8]);
    h.update(dst_endpoint.as_bytes());
    hex::encode(h.finalize())
}

/// Durable journal & baseline contract implemented by `rship-state::StateActor`.
#[async_trait]
pub trait JournalStore: Send + Sync {
    async fn upsert_job(&self, job: &JobRecord) -> Result<()>;
    async fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>>;
    async fn list_jobs(&self, limit: usize) -> Result<Vec<JobRecord>>;

    /// Persist write-ahead intent BEFORE any remote mutation.
    async fn put_operation(&self, op: &OperationRecord) -> Result<()>;
    async fn get_operation_by_key(&self, session_key: &str) -> Result<Option<OperationRecord>>;
    async fn list_active_operations(&self) -> Result<Vec<OperationRecord>>;
    async fn delete_operation(&self, op_id: &str) -> Result<()>;

    async fn upsert_part(&self, op_id: &str, part: &CompletedPart) -> Result<()>;
    async fn list_parts(&self, op_id: &str) -> Result<Vec<CompletedPart>>;

    /// Atomically commit verified transfer result: optionally upsert `sync_baseline`,
    /// optionally delete retired operation (cascading parts), and increment job counters.
    async fn commit_verified_transfer(
        &self,
        op_id: Option<&str>,
        baseline: Option<&BaselineRecord>,
        job_id: &str,
        bytes_transferred: u64,
    ) -> Result<()>;

    /// Same as [`Self::commit_verified_transfer`], for a destination file whose data the
    /// caller has already made durable (e.g. `StorageBackend::sync_durable_file` before a
    /// `move` deletes its source).
    ///
    /// Durability-fencing wrappers (the engine's `DurabilityFence`) hold ordinary commits
    /// back until the next destination flush; this variant is written immediately, so it is
    /// durable before the caller goes on to delete the source.
    async fn commit_verified_transfer_durable(
        &self,
        op_id: Option<&str>,
        baseline: Option<&BaselineRecord>,
        job_id: &str,
        bytes_transferred: u64,
    ) -> Result<()> {
        self.commit_verified_transfer(op_id, baseline, job_id, bytes_transferred)
            .await
    }

    async fn get_baseline(
        &self,
        pair_key: &str,
        nfc_path: &RelPath,
    ) -> Result<Option<BaselineRecord>>;

    /// Fetch multiple baseline records for `pair_key` in a single round-trip.
    async fn get_baselines_batch(
        &self,
        pair_key: &str,
        nfc_paths: &[RelPath],
    ) -> Result<HashMap<RelPath, BaselineRecord>> {
        let mut out = HashMap::with_capacity(nfc_paths.len());
        for p in nfc_paths {
            if let Some(b) = self.get_baseline(pair_key, p).await? {
                out.insert(p.clone(), b);
            }
        }
        Ok(out)
    }

    async fn delete_baseline(&self, pair_key: &str, nfc_path: &RelPath) -> Result<()>;

    /// Delete multiple baseline records for `pair_key` in a single batched transaction.
    async fn delete_baselines_batch(&self, pair_key: &str, nfc_paths: &[RelPath]) -> Result<()> {
        for p in nfc_paths {
            self.delete_baseline(pair_key, p).await?;
        }
        Ok(())
    }

    /// Delete all baseline rows for `pair_key` (used by `bisync --resync` to reset a pair's merge-base).
    async fn delete_pair_baselines(&self, pair_key: &str) -> Result<()> {
        let _ = pair_key;
        Err(crate::error::Error::unsupported(
            "JournalStore::delete_pair_baselines is not implemented for this store",
        ))
    }

    /// Forward cursor pagination over `sync_baseline` rows for `pair_key` in ascending
    /// `nfc_path` order (`WHERE nfc_path > after_nfc_path ORDER BY nfc_path LIMIT limit`).
    async fn next_baseline_page(
        &self,
        pair_key: &str,
        after_nfc_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<BaselineRecord>> {
        let _ = (pair_key, after_nfc_path, limit);
        Err(crate::error::Error::unsupported(
            "JournalStore::next_baseline_page is not implemented for this store",
        ))
    }

    /// Read durable bisync safety metadata (last filter fingerprint + file counts) for `pair_key`.
    async fn get_bisync_state(&self, pair_key: &str) -> Result<Option<BisyncPairState>> {
        let _ = pair_key;
        Err(crate::error::Error::unsupported(
            "JournalStore::get_bisync_state is not implemented for this store",
        ))
    }

    /// Persist durable bisync safety metadata for `pair_key` after a completed run.
    async fn upsert_bisync_state(&self, state: &BisyncPairState) -> Result<()> {
        let _ = state;
        Err(crate::error::Error::unsupported(
            "JournalStore::upsert_bisync_state is not implemented for this store",
        ))
    }
}

/// Disk-backed ephemeral per-run observation & diff index.
///
/// Crucially stores entries by surrogate row ID (NOT unique `rel_path PRIMARY KEY`)
/// with non-unique `nfc_path` and `fold_path` indexes built after bulk load.
#[async_trait]
pub trait SyncDiffIndex: Send + Sync {
    async fn insert_src_batch(&self, entries: Vec<Entry>) -> Result<()>;
    async fn insert_dst_batch(&self, entries: Vec<Entry>) -> Result<()>;

    /// Build post-load non-unique indexes and compute duplicate/NFC/case collisions.
    async fn finalize_and_detect_conflicts(
        &self,
        dst_case_sensitive: bool,
    ) -> Result<Vec<SyncConflict>>;

    async fn list_conflicts(&self) -> Result<Vec<SyncConflict>>;

    /// Keyset-paginated source pass (`WHERE s.id > after_id ORDER BY s.id LIMIT limit`).
    async fn next_src_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>>;

    /// Keyset-paginated destination-only pass (`WHERE d.id > after_id AND no matching src`).
    async fn next_dst_only_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>>;
}

/// Scope key isolating incremental delta change tokens and ID-keyed node graphs by
/// `(remote_name, principal, corpus_id, root_id, view_flags)` (e.g. Google Drive `changes.list`,
/// OneDrive `/delta`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DeltaScope {
    pub remote_name: String,
    pub principal: String,
    pub corpus_id: String,
    pub root_id: String,
    /// View-mode fingerprint isolating incompatible node projections on the same remote/corpus
    /// (e.g. Google Drive `shared_with_me` / `trashed_only` flags).
    #[serde(default)]
    pub view_flags: String,
}

impl DeltaScope {
    /// Construct a [`DeltaScope`] with empty `view_flags`.
    pub fn new(
        remote_name: impl Into<String>,
        principal: impl Into<String>,
        corpus_id: impl Into<String>,
        root_id: impl Into<String>,
    ) -> Self {
        Self {
            remote_name: remote_name.into(),
            principal: principal.into(),
            corpus_id: corpus_id.into(),
            root_id: root_id.into(),
            view_flags: String::new(),
        }
    }

    /// Attach a canonical view-mode fingerprint (e.g. `"shared_with_me|trashed_only"`).
    pub fn with_view_flags(mut self, view_flags: impl Into<String>) -> Self {
        self.view_flags = view_flags.into();
        self
    }
}

/// Durable ID-keyed cloud node record persisted in the local delta inventory cache.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeltaNodeRecord {
    pub file_id: String,
    pub parent_id: Option<String>,
    pub raw_name: String,
    pub nfc_name: String,
    pub kind: EntryKind,
    pub size: u64,
    pub mtime_ns: i64,
    pub md5: Option<String>,
    pub trashed: bool,
    pub generation: i64,
    pub updated_at: i64,
}

/// Lease TTL (seconds) for an in-flight Shadow Generation inventory bootstrap.
///
/// A bootstrap lease whose `lease_heartbeat_at` is strictly older than
/// `now_unix_secs - BOOTSTRAP_LEASE_TTL_SECS` is considered expired and may be
/// taken over by a new bootstrap or reclaimed by inactive-generation pruning.
pub const BOOTSTRAP_LEASE_TTL_SECS: i64 = 120;

/// Target interval (seconds) between bootstrap lease heartbeats during a crawl.
pub const BOOTSTRAP_HEARTBEAT_INTERVAL_SECS: i64 = 30;

/// Atomic mutation batch applied to the delta node graph and change token in a
/// single durable SQLite transaction.
#[derive(Debug, Clone, Default)]
pub struct DeltaChangeBatch {
    pub upserts: Vec<DeltaNodeRecord>,
    /// Individual `file_id`s to delete from the node graph.
    pub remove_file_ids: Vec<String>,
    /// Root `file_id`s whose entire descendant subtrees (and themselves) must be evicted.
    pub evict_subtree_root_ids: Vec<String>,
    /// If `Some`, CAS precondition requiring the currently stored change token to match
    /// before committing (otherwise the transaction rolls back with [`DeltaCommitOutcome::StaleToken`]).
    pub expected_token: Option<String>,
    /// If `Some`, atomically publishes `new_start_page_token`.
    pub new_start_page_token: Option<String>,
    /// If `Some` and the CAS precondition succeeds, atomically writes `scope_meta.validated_at`
    /// in the same transaction, even when the batch contains zero node mutations.
    pub validated_at: Option<i64>,
    pub updated_at: i64,
}

/// Outcome of a CAS-guarded [`DeltaInventoryStore`] commit or bootstrap activation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaCommitOutcome {
    /// Mutation batch or staging generation was committed atomically.
    Applied,
    /// A concurrent writer already advanced the scope's change token or active generation;
    /// this commit was rolled back without regressing state.
    StaleToken { current_token: Option<String> },
}

/// Allocated Shadow Generation staging session returned by [`DeltaInventoryStore::begin_bootstrap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapSession {
    /// Monotonically allocated staging generation number (unique per bootstrap attempt).
    pub generation: i64,
    /// Active generation observed when this bootstrap started (CAS guard on commit).
    pub expected_active_generation: i64,
    /// Change token observed when this bootstrap started (CAS guard on commit).
    pub expected_token: Option<String>,
}

/// Outcome of attempting to acquire a Shadow Generation bootstrap lease via
/// [`DeltaInventoryStore::begin_bootstrap`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapBegin {
    /// Lease acquired and a fresh monotonic staging generation was allocated.
    Started(BootstrapSession),
    /// Another task or process currently holds a live bootstrap lease for this scope.
    Busy {
        lease_generation: i64,
        lease_owner: Option<String>,
        heartbeat_at: i64,
    },
}

/// Persisted cursor, overflow, and validation timestamp metadata for a [`DeltaScope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationState {
    pub token: Option<String>,
    pub validated_at: Option<i64>,
    pub active_generation: Option<i64>,
    pub overflowed_at: Option<i64>,
}

impl ValidationState {
    /// Returns `true` when this scope holds both a committed delta cursor and an active MVCC generation.
    pub fn has_active_snapshot(&self) -> bool {
        self.token.is_some() && self.active_generation.is_some()
    }

    /// Returns `true` when `validated_at` is present and within `ttl` of `now_secs` (inclusive),
    /// rejecting future timestamps (clock skew).
    pub fn is_fresh(&self, now_secs: i64, ttl: Duration) -> bool {
        if ttl.is_zero() {
            return false;
        }
        let ttl_secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        self.validated_at
            .is_some_and(|va| now_secs >= va && now_secs.saturating_sub(va) <= ttl_secs)
    }

    /// Returns `true` when `overflowed_at` is present and still inside `cooldown_secs`.
    pub fn is_overflow_in_cooldown(&self, now_secs: i64, cooldown_secs: i64) -> bool {
        let Some(overflowed_at) = self.overflowed_at else {
            return false;
        };
        let cooldown = cooldown_secs.max(0);
        now_secs >= overflowed_at && now_secs.saturating_sub(overflowed_at) < cooldown
    }
}

/// Lock-free, provider-agnostic per-backend tracker for L1 delta-cache validation TTLs and
/// point-operation negative backoff.
///
/// Delta-capable backends (Google Drive, and future OneDrive `/delta` or Dropbox
/// `list_folder/continue` caches) share this tracker so L0 in-memory hits execute with
/// **zero SQLite actor IPCs** while inside `l1_validation_ttl`, while still triggering a
/// single bounded L1 refresh once the observed TTL expires (unless suppressed by an active
/// lock-busy or failure backoff window).
#[derive(Debug)]
pub struct L1ValidationTracker {
    validated_at_unix_secs: AtomicI64,
    retry_after_unix_ms: AtomicI64,
    warn_after_unix_ms: AtomicI64,
}

impl Default for L1ValidationTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl L1ValidationTracker {
    /// Construct a fresh tracker with no observed L1 snapshot and no active backoff.
    pub const fn new() -> Self {
        Self {
            validated_at_unix_secs: AtomicI64::new(i64::MIN),
            retry_after_unix_ms: AtomicI64::new(i64::MIN),
            warn_after_unix_ms: AtomicI64::new(i64::MIN),
        }
    }

    /// Record an observed or freshly committed L1 `validated_at` timestamp (Unix seconds).
    pub fn note_validated_at(&self, validated_at: Option<i64>) {
        if let Some(ts) = validated_at {
            self.validated_at_unix_secs.store(ts, Ordering::Release);
        }
    }

    /// Returns `true` while an active point-op backoff window suppresses L1 refresh attempts.
    pub fn is_in_backoff(&self, now_ms: i64) -> bool {
        now_ms < self.retry_after_unix_ms.load(Ordering::Acquire)
    }

    /// Suppress point-op L1 refresh attempts until at least `now_ms + backoff_ms`.
    pub fn backoff_for_ms(&self, now_ms: i64, backoff_ms: i64) {
        self.retry_after_unix_ms
            .fetch_max(now_ms.saturating_add(backoff_ms), Ordering::AcqRel);
    }

    /// Record a point-op L1 validation failure backoff window and return `true` at most once
    /// per backoff window so callers emit a single rate-limited `warn!`.
    pub fn record_failure_backoff(&self, now_ms: i64, backoff_ms: i64) -> bool {
        let deadline = now_ms.saturating_add(backoff_ms);
        self.retry_after_unix_ms
            .fetch_max(deadline, Ordering::AcqRel);
        let prev_warn = self
            .warn_after_unix_ms
            .fetch_max(deadline, Ordering::AcqRel);
        prev_warn <= now_ms
    }

    /// Returns `true` when this backend instance previously observed an active L1 snapshot
    /// whose `ttl` has now expired (and no backoff window is currently active), signalling
    /// that an L0 cache hit should run one bounded L1 validation before trusting L0.
    pub fn is_observed_ttl_expired(
        &self,
        mode: MetadataCacheMode,
        ttl: Duration,
        clock: &dyn Clock,
    ) -> bool {
        if !matches!(mode, MetadataCacheMode::Auto | MetadataCacheMode::Full) || ttl.is_zero() {
            return false;
        }
        let prev = self.validated_at_unix_secs.load(Ordering::Acquire);
        if prev == i64::MIN {
            return false;
        }
        let now_ns = clock.now_unix_nanos();
        let now_secs = now_ns.div_euclid(1_000_000_000);
        let now_ms = now_ns.div_euclid(1_000_000);
        if self.is_in_backoff(now_ms) {
            return false;
        }
        let ttl_secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        !(now_secs >= prev && now_secs.saturating_sub(prev) <= ttl_secs)
    }
}

/// Outcome of streaming one batch of nodes into a staging bootstrap generation via
/// `INSERT OR IGNORE` (deduplicating multi-parent nodes inside SQLite with bounded RAM).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootstrapChunkResult {
    /// Number of newly inserted nodes in this staging generation.
    pub inserted: usize,
    /// `file_id`s of newly inserted directories that have not been visited yet in this generation.
    pub new_dir_ids: Vec<String>,
    /// Whether `generation` still holds the scope's bootstrap lease after writing this chunk.
    /// Callers MUST abort the crawl when `false`.
    pub lease_held: bool,
}

/// Opaque RAII guard returned by [`ScopeLocker::acquire`] / [`ScopeLocker::try_acquire`]
/// (and [`DeltaInventoryStore::acquire_scope_lock`]) keeping an exclusive intra-process and
/// (when backed by disk) cross-process lock alive until dropped.
pub type InventoryLockGuard = Box<dyn Send + Sync>;

/// Compute the canonical logical lock key for `(scope, purpose)`.
///
/// The format (`inventory::<remote>::<principal>::<corpus>::<root>::<view_flags>::<purpose>`)
/// is fixed so lock file paths stay byte-identical across versions and between
/// `StateActor` and `FileScopeLocker`.
pub fn delta_scope_lock_key(scope: &DeltaScope, purpose: &str) -> String {
    format!(
        "inventory::{}::{}::{}::{}::{}::{}",
        scope.remote_name,
        scope.principal,
        scope.corpus_id,
        scope.root_id,
        scope.view_flags,
        purpose
    )
}

/// Lock-only advisory exclusion abstraction, independent of any persistent SQLite inventory.
///
/// Disk-backed implementations (such as `rship_state::FileScopeLocker` and
/// `rship_state::StateActor`) serialize both intra-process tasks and concurrent OS processes
/// on the same logical key, regardless of metadata cache mode (`auto`, `sparse`, `full`, `off`).
#[async_trait]
pub trait ScopeLocker: Send + Sync {
    /// Acquire the exclusive lock for `key`, waiting asynchronously with bounded jittered
    /// polling (driven by the locker's [`crate::clock::Clock`], cancellable on future drop)
    /// up to the configured timeout (default: `300s`).
    async fn acquire(&self, key: &str) -> Result<InventoryLockGuard>;

    /// Perform a single non-blocking attempt to acquire the exclusive lock for `key`,
    /// covering both in-process and (when disk-backed) cross-process tiers.
    /// Returns `Ok(None)` immediately when the lock is currently held.
    async fn try_acquire(&self, key: &str) -> Result<Option<InventoryLockGuard>>;
}

const MAX_IN_PROCESS_SCOPE_LOCKS_SOFT_CAP: usize = 1024;

/// In-process-only [`ScopeLocker`] backed by per-key async mutexes (`Weak` map).
///
/// Used only when no state directory is available (for example, ephemeral SDK clients or
/// in-memory tests). **Provides no cross-process exclusion**: concurrent OS processes do
/// not serialize against one another.
#[derive(Debug, Default, Clone)]
pub struct InProcessScopeLocker {
    locks: Arc<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>>,
}

impl InProcessScopeLocker {
    /// Construct a new in-process-only [`ScopeLocker`].
    pub fn new() -> Self {
        Self::default()
    }

    fn lock_for(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(key).and_then(Weak::upgrade) {
            return existing;
        }
        if map.len() >= MAX_IN_PROCESS_SCOPE_LOCKS_SOFT_CAP {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        map.insert(key.to_string(), Arc::downgrade(&lock));
        lock
    }
}

#[async_trait]
impl ScopeLocker for InProcessScopeLocker {
    async fn acquire(&self, key: &str) -> Result<InventoryLockGuard> {
        let guard = self.lock_for(key).lock_owned().await;
        Ok(Box::new(guard))
    }

    async fn try_acquire(&self, key: &str) -> Result<Option<InventoryLockGuard>> {
        match self.lock_for(key).try_lock_owned() {
            Ok(guard) => Ok(Some(Box::new(guard))),
            Err(_) => Ok(None),
        }
    }
}

/// Provider-agnostic durable ID-keyed delta inventory & change-feed token persistence contract.
#[async_trait]
pub trait DeltaInventoryStore: Send + Sync {
    async fn get_change_token(&self, scope: &DeltaScope) -> Result<Option<String>>;

    /// Atomically apply node upserts, removals, recursive subtree evictions, and
    /// optional change-token update in ONE durable transaction (honoring optional
    /// [`DeltaChangeBatch::expected_token`] CAS precondition).
    ///
    /// Upserts are applied first; subtree evictions then walk the resulting parent
    /// pointers, so a node this batch re-parents is not evicted with its former ancestor
    /// (only if its new location is inside an evicted subtree). Individual removals come
    /// last. A node that is both upserted and evicted or removed ends up removed.
    async fn apply_change_batch_cas(
        &self,
        scope: &DeltaScope,
        batch: DeltaChangeBatch,
    ) -> Result<DeltaCommitOutcome>;

    /// Convenience wrapper around [`Self::apply_change_batch_cas`] discarding the outcome.
    async fn apply_change_batch(&self, scope: &DeltaScope, batch: DeltaChangeBatch) -> Result<()> {
        let _ = self.apply_change_batch_cas(scope, batch).await?;
        Ok(())
    }

    async fn get_node(&self, scope: &DeltaScope, file_id: &str) -> Result<Option<DeltaNodeRecord>>;

    /// Fetch multiple live delta node records by `file_id` in a single round-trip.
    async fn get_nodes_batch(
        &self,
        scope: &DeltaScope,
        file_ids: &[String],
    ) -> Result<HashMap<String, DeltaNodeRecord>> {
        let mut out = HashMap::with_capacity(file_ids.len());
        for fid in file_ids {
            if let Some(node) = self.get_node(scope, fid).await?
                && !node.trashed
            {
                out.insert(fid.clone(), node);
            }
        }
        Ok(out)
    }

    async fn list_children(
        &self,
        scope: &DeltaScope,
        parent_id: &str,
    ) -> Result<Vec<DeltaNodeRecord>>;

    /// Return the currently active MVCC generation (`> 0`) for `scope`, if an active
    /// snapshot exists.
    async fn get_active_generation(&self, scope: &DeltaScope) -> Result<Option<i64>> {
        let _ = scope;
        Ok(None)
    }

    /// List children of `parent_id` pinned to a specific `generation`.
    ///
    /// Returns `Ok(None)` if `scope`'s active generation has changed or been cleared/overflowed
    /// since the listing started, allowing streaming readers to fail closed instead of emitting
    /// a torn/truncated tree.
    async fn list_children_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        parent_id: &str,
    ) -> Result<Option<Vec<DeltaNodeRecord>>> {
        let _ = generation;
        Ok(Some(self.list_children(scope, parent_id).await?))
    }

    async fn find_children_by_name(
        &self,
        scope: &DeltaScope,
        parent_id: &str,
        name: &str,
    ) -> Result<Vec<DeltaNodeRecord>>;

    /// Find non-trashed children of `parent_id` matching `name` (raw or NFC), pinned to
    /// `generation`.
    ///
    /// Returns `Ok(None)` if `scope`'s active generation has changed or been cleared/overflowed
    /// since the caller pinned `generation`, allowing prefix walks to fail closed instead of
    /// returning an empty stream.
    async fn find_children_by_name_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        parent_id: &str,
        name: &str,
    ) -> Result<Option<Vec<DeltaNodeRecord>>> {
        if generation <= 0 || self.get_active_generation(scope).await? != Some(generation) {
            return Ok(None);
        }
        Ok(Some(
            self.find_children_by_name(scope, parent_id, name).await?,
        ))
    }

    /// Fetch a single node by `file_id`, pinned to `generation`.
    ///
    /// Returns `Ok(None)` if `scope`'s active generation has changed or been cleared/overflowed;
    /// returns `Ok(Some(None))` when `generation` is still active and `file_id` is absent;
    /// returns `Ok(Some(Some(record)))` when present.
    async fn get_node_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        file_id: &str,
    ) -> Result<Option<Option<DeltaNodeRecord>>> {
        if generation <= 0 || self.get_active_generation(scope).await? != Some(generation) {
            return Ok(None);
        }
        Ok(Some(self.get_node(scope, file_id).await?))
    }

    /// Fetch multiple live (non-trashed) nodes by `file_id`, pinned to `generation`.
    ///
    /// Returns `Ok(None)` if `scope`'s active generation has changed or been cleared/overflowed.
    async fn get_nodes_batch_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        file_ids: &[String],
    ) -> Result<Option<HashMap<String, DeltaNodeRecord>>> {
        if generation <= 0 || self.get_active_generation(scope).await? != Some(generation) {
            return Ok(None);
        }
        Ok(Some(self.get_nodes_batch(scope, file_ids).await?))
    }

    async fn list_all_nodes(&self, scope: &DeltaScope) -> Result<Vec<DeltaNodeRecord>>;

    /// Deactivate the active snapshot and clear stored rows for `scope` while preserving
    /// monotonic generation allocation and never deleting a live leased generation's rows.
    async fn clear_inventory(&self, scope: &DeltaScope) -> Result<()>;

    /// Atomically acquire the scope's bootstrap lease and allocate a monotonically
    /// increasing Shadow Generation for streaming a full inventory bootstrap without
    /// clearing or blocking readers of the active snapshot.
    ///
    /// Returns [`BootstrapBegin::Busy`] if another writer holds a live lease
    /// (`lease_heartbeat_at >= now_unix_secs - BOOTSTRAP_LEASE_TTL_SECS`). An expired
    /// lease is replaced atomically in the same transaction.
    async fn begin_bootstrap(
        &self,
        scope: &DeltaScope,
        now_unix_secs: i64,
        owner: &str,
    ) -> Result<BootstrapBegin>;

    /// Refresh the bootstrap lease heartbeat for `generation` at `now_unix_secs` if and
    /// only if `lease_generation == generation` and the lease is still live
    /// (`lease_heartbeat_at >= now_unix_secs - BOOTSTRAP_LEASE_TTL_SECS`). Returns `false`
    /// if the lease has expired, was taken over, or was already released; an expired lease
    /// can never be revived.
    async fn heartbeat_bootstrap(
        &self,
        scope: &DeltaScope,
        generation: i64,
        now_unix_secs: i64,
    ) -> Result<bool>;

    /// Stream a batch of discovered nodes into staging `generation` using `INSERT OR IGNORE`,
    /// refreshing the bootstrap lease heartbeat in the same transaction only when `generation`
    /// still holds a live lease (`lease_heartbeat_at >= now_unix_secs - BOOTSTRAP_LEASE_TTL_SECS`).
    /// If the lease has expired or been lost, inserts nothing and reports
    /// [`BootstrapChunkResult::lease_held`] as `false`; callers MUST abort the crawl.
    async fn write_bootstrap_chunk(
        &self,
        scope: &DeltaScope,
        generation: i64,
        nodes: Vec<DeltaNodeRecord>,
        now_unix_secs: i64,
    ) -> Result<BootstrapChunkResult>;

    /// Atomically activate `session.generation`, publish `start_page_token`, set
    /// `validated_at = now_unix_secs`, and release the bootstrap lease via CAS on
    /// `(active_generation, token, lease_generation)` while the lease is still live
    /// (`lease_heartbeat_at >= now_unix_secs - BOOTSTRAP_LEASE_TTL_SECS`). If the CAS fails,
    /// clears our lease if still owned, deletes `session.generation` rows in chunks, and
    /// returns [`DeltaCommitOutcome::StaleToken`].
    async fn commit_bootstrap(
        &self,
        scope: &DeltaScope,
        session: &BootstrapSession,
        start_page_token: Option<String>,
        now_unix_secs: i64,
    ) -> Result<DeltaCommitOutcome>;

    /// Release the bootstrap lease if owned by `generation` and discard its staging rows
    /// (chunked) without touching the active generation.
    async fn abort_bootstrap(&self, scope: &DeltaScope, generation: i64) -> Result<()>;

    /// Delete rows belonging to inactive generations (`generation != active_generation`
    /// and not protected by a live bootstrap lease at `now_unix_secs`) in bounded chunks.
    /// Safe to invoke without holding any external cross-process lock.
    async fn prune_inactive_generations(
        &self,
        scope: &DeltaScope,
        now_unix_secs: i64,
    ) -> Result<usize>;

    /// Read the persisted cursor token, last validation timestamp (`validated_at`), and
    /// active generation for `scope`, if a `scope_meta` record exists.
    async fn get_validation_state(&self, scope: &DeltaScope) -> Result<Option<ValidationState>>;

    /// Return the Unix timestamp when `scope` last hit the `max_inventory_nodes` circuit
    /// breaker, if set.
    async fn get_overflowed_at(&self, scope: &DeltaScope) -> Result<Option<i64>> {
        let _ = scope;
        Ok(None)
    }

    /// Record that `scope` exceeded `max_inventory_nodes` at `now_unix_secs` so subsequent
    /// runs skip repeated cold bootstrap thrashing during the cooldown window.
    async fn mark_overflowed(&self, scope: &DeltaScope, now_unix_secs: i64) -> Result<()> {
        let _ = (scope, now_unix_secs);
        Ok(())
    }

    /// Acquire an exclusive advisory lock for `(scope, purpose)` (e.g. `"sync"` for
    /// change-feed sync coalescing or `"mkdir:<prefix>"` for remote folder creation).
    ///
    /// Disk-backed stores (such as `StateActor`) serialize callers across both in-process
    /// tasks and concurrent CLI processes; ephemeral/mock stores default to a no-op.
    async fn acquire_scope_lock(
        &self,
        _scope: &DeltaScope,
        _purpose: &str,
    ) -> Result<Option<InventoryLockGuard>> {
        Ok(None)
    }

    /// Perform a single non-blocking attempt to acquire the exclusive advisory lock for
    /// `(scope, purpose)`, covering both in-process and (when disk-backed) cross-process
    /// tiers. Returns `Ok(None)` when the lock is currently held by another task or process.
    ///
    /// Ephemeral/mock stores without disk locking default to an unlocked no-op guard; stores
    /// with in-process or OS file locking override this to perform a single `try_lock`.
    async fn try_acquire_scope_lock(
        &self,
        _scope: &DeltaScope,
        _purpose: &str,
    ) -> Result<Option<InventoryLockGuard>> {
        Ok(Some(Box::new(())))
    }
}

#[derive(Debug, Default)]
struct MemoryJournalInner {
    jobs: HashMap<String, JobRecord>,
    ops: HashMap<String, OperationRecord>,
    parts: HashMap<String, Vec<CompletedPart>>,
    baselines: HashMap<(String, RelPath), BaselineRecord>,
    bisync_states: HashMap<String, BisyncPairState>,
}

/// Ephemeral, SQLite-free in-memory [`JournalStore`] for stateless transfers,
/// minimal SDK builds (`--no-default-features`), and deterministic tests.
#[derive(Debug, Default)]
pub struct MemoryJournalStore {
    inner: Mutex<MemoryJournalInner>,
}

impl MemoryJournalStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl JournalStore for MemoryJournalStore {
    async fn upsert_job(&self, job: &JobRecord) -> Result<()> {
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        g.jobs.insert(job.job_id.clone(), job.clone());
        Ok(())
    }

    async fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>> {
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        Ok(g.jobs.get(job_id).cloned())
    }

    async fn list_jobs(&self, limit: usize) -> Result<Vec<JobRecord>> {
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        let mut jobs: Vec<JobRecord> = g.jobs.values().cloned().collect();
        jobs.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.created_at.cmp(&a.created_at))
        });
        jobs.truncate(limit);
        Ok(jobs)
    }

    async fn put_operation(&self, op: &OperationRecord) -> Result<()> {
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        if op.session_token.is_none() && op.state == OperationState::Intent {
            g.parts.remove(&op.op_id);
        }
        g.ops.insert(op.op_id.clone(), op.clone());
        Ok(())
    }

    async fn get_operation_by_key(&self, session_key: &str) -> Result<Option<OperationRecord>> {
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        Ok(g.ops
            .values()
            .filter(|op| op.session_key == session_key)
            .max_by_key(|op| op.updated_at)
            .cloned())
    }

    async fn list_active_operations(&self) -> Result<Vec<OperationRecord>> {
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        let mut ops: Vec<OperationRecord> = g.ops.values().cloned().collect();
        ops.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        Ok(ops)
    }

    async fn delete_operation(&self, op_id: &str) -> Result<()> {
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        g.ops.remove(op_id);
        g.parts.remove(op_id);
        Ok(())
    }

    async fn upsert_part(&self, op_id: &str, part: &CompletedPart) -> Result<()> {
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        let list = g.parts.entry(op_id.to_string()).or_default();
        if let Some(existing) = list.iter_mut().find(|p| p.part_number == part.part_number) {
            *existing = part.clone();
        } else {
            list.push(part.clone());
            list.sort_by_key(|p| p.part_number);
        }
        Ok(())
    }

    async fn list_parts(&self, op_id: &str) -> Result<Vec<CompletedPart>> {
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        Ok(g.parts.get(op_id).cloned().unwrap_or_default())
    }

    async fn commit_verified_transfer(
        &self,
        op_id: Option<&str>,
        baseline: Option<&BaselineRecord>,
        job_id: &str,
        bytes_transferred: u64,
    ) -> Result<()> {
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        if let Some(base) = baseline {
            g.baselines
                .insert((base.pair_key.clone(), base.nfc_path.clone()), base.clone());
        }
        if let Some(id) = op_id {
            g.ops.remove(id);
            g.parts.remove(id);
        }
        if let Some(job) = g.jobs.get_mut(job_id) {
            job.files_done = job.files_done.saturating_add(1);
            job.bytes_done = job.bytes_done.saturating_add(bytes_transferred);
            if let Some(base) = baseline {
                job.updated_at = job.updated_at.max(base.updated_at);
            }
        }
        Ok(())
    }

    async fn get_baseline(
        &self,
        pair_key: &str,
        nfc_path: &RelPath,
    ) -> Result<Option<BaselineRecord>> {
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        Ok(g.baselines
            .get(&(pair_key.to_string(), nfc_path.clone()))
            .cloned())
    }

    async fn get_baselines_batch(
        &self,
        pair_key: &str,
        nfc_paths: &[RelPath],
    ) -> Result<HashMap<RelPath, BaselineRecord>> {
        if nfc_paths.is_empty() {
            return Ok(HashMap::new());
        }
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        let mut out = HashMap::with_capacity(nfc_paths.len());
        let pk = pair_key.to_string();
        for p in nfc_paths {
            if let Some(rec) = g.baselines.get(&(pk.clone(), p.clone())) {
                out.insert(p.clone(), rec.clone());
            }
        }
        Ok(out)
    }

    async fn delete_baseline(&self, pair_key: &str, nfc_path: &RelPath) -> Result<()> {
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        g.baselines
            .remove(&(pair_key.to_string(), nfc_path.clone()));
        Ok(())
    }

    async fn delete_baselines_batch(&self, pair_key: &str, nfc_paths: &[RelPath]) -> Result<()> {
        if nfc_paths.is_empty() {
            return Ok(());
        }
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        let pk = pair_key.to_string();
        for p in nfc_paths {
            g.baselines.remove(&(pk.clone(), p.clone()));
        }
        Ok(())
    }

    async fn delete_pair_baselines(&self, pair_key: &str) -> Result<()> {
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        g.baselines.retain(|(pk, _), _| pk != pair_key);
        Ok(())
    }

    async fn next_baseline_page(
        &self,
        pair_key: &str,
        after_nfc_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<BaselineRecord>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        let mut rows: Vec<BaselineRecord> = g
            .baselines
            .iter()
            .filter(|((pk, nfc), _)| {
                pk == pair_key && after_nfc_path.is_none_or(|after| nfc.as_str() > after)
            })
            .map(|(_, rec)| rec.clone())
            .collect();
        rows.sort_by(|a, b| a.nfc_path.as_str().cmp(b.nfc_path.as_str()));
        rows.truncate(limit);
        Ok(rows)
    }

    async fn get_bisync_state(&self, pair_key: &str) -> Result<Option<BisyncPairState>> {
        let g = self.inner.lock().expect("memory journal mutex poisoned");
        Ok(g.bisync_states.get(pair_key).cloned())
    }

    async fn upsert_bisync_state(&self, state: &BisyncPairState) -> Result<()> {
        let mut g = self.inner.lock().expect("memory journal mutex poisoned");
        g.bisync_states
            .insert(state.pair_key.clone(), state.clone());
        Ok(())
    }
}

#[derive(Debug, Default)]
struct MemorySyncIndexInner {
    src: Vec<(i64, Entry)>,
    dst: Vec<(i64, Entry)>,
    src_nfc: HashSet<RelPath>,
    dst_by_nfc: HashMap<RelPath, Entry>,
    conflicts: Vec<SyncConflict>,
}

/// Ephemeral, SQLite-free in-memory [`SyncDiffIndex`] with full duplicate, Unicode
/// NFC, and case-insensitive collision detection for lightweight SDK builds and tests.
///
/// For large trees (hundreds of thousands of files), prefer `rship_state::SqliteSyncIndex`
/// to keep peak RSS strictly bounded.
#[derive(Debug, Default)]
pub struct MemorySyncIndex {
    inner: Mutex<MemorySyncIndexInner>,
}

impl MemorySyncIndex {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl SyncDiffIndex for MemorySyncIndex {
    async fn insert_src_batch(&self, entries: Vec<Entry>) -> Result<()> {
        let mut g = self.inner.lock().expect("memory sync index mutex poisoned");
        for e in entries {
            let id = g.src.len() as i64 + 1;
            g.src.push((id, e));
        }
        Ok(())
    }

    async fn insert_dst_batch(&self, entries: Vec<Entry>) -> Result<()> {
        let mut g = self.inner.lock().expect("memory sync index mutex poisoned");
        for e in entries {
            let id = g.dst.len() as i64 + 1;
            g.dst.push((id, e));
        }
        Ok(())
    }

    async fn finalize_and_detect_conflicts(
        &self,
        dst_case_sensitive: bool,
    ) -> Result<Vec<SyncConflict>> {
        let mut g = self.inner.lock().expect("memory sync index mutex poisoned");
        let inner = &mut *g;
        inner.src_nfc.clear();
        inner.dst_by_nfc.clear();
        inner.conflicts.clear();

        let mut src_counts: HashMap<RelPath, (usize, HashSet<String>)> = HashMap::new();
        for (_, e) in &inner.src {
            inner.src_nfc.insert(e.nfc_path.clone());
            let entry = src_counts
                .entry(e.nfc_path.clone())
                .or_insert_with(|| (0, HashSet::new()));
            entry.0 += 1;
            entry.1.insert(e.raw_path().to_string());
        }
        for (nfc, (cnt, raws)) in src_counts {
            if cnt > 1 {
                let kind = if raws.len() > 1 {
                    ConflictKind::UnicodeNfcCollision
                } else {
                    ConflictKind::DuplicateSourceName
                };
                inner.conflicts.push(SyncConflict {
                    detail: format!("{cnt} source entries map to NFC path `{nfc}`"),
                    nfc_path: nfc,
                    kind,
                });
            }
        }

        let mut dst_counts: HashMap<RelPath, usize> = HashMap::new();
        for (_, e) in &inner.dst {
            inner
                .dst_by_nfc
                .entry(e.nfc_path.clone())
                .or_insert_with(|| e.clone());
            *dst_counts.entry(e.nfc_path.clone()).or_insert(0) += 1;
        }
        for (nfc, cnt) in dst_counts {
            if cnt > 1 {
                inner.conflicts.push(SyncConflict {
                    detail: format!("{cnt} destination entries share path `{nfc}`"),
                    nfc_path: nfc,
                    kind: ConflictKind::DuplicateDestinationName,
                });
            }
        }

        if !dst_case_sensitive {
            let mut fold_groups: HashMap<String, HashSet<RelPath>> = HashMap::new();
            for (_, e) in &inner.src {
                fold_groups
                    .entry(e.nfc_path.fold_key())
                    .or_default()
                    .insert(e.nfc_path.clone());
            }
            for (_, e) in &inner.dst {
                fold_groups
                    .entry(e.nfc_path.fold_key())
                    .or_default()
                    .insert(e.nfc_path.clone());
            }
            for (fold, paths) in fold_groups {
                if paths.len() > 1 {
                    let mut sorted: Vec<RelPath> = paths.into_iter().collect();
                    sorted.sort();
                    for nfc in sorted {
                        inner.conflicts.push(SyncConflict {
                            detail: format!("`{nfc}` collides case-insensitively on `{fold}`"),
                            nfc_path: nfc,
                            kind: ConflictKind::CaseInsensitiveCollision,
                        });
                    }
                }
            }
        }

        Ok(inner.conflicts.clone())
    }

    async fn list_conflicts(&self) -> Result<Vec<SyncConflict>> {
        let g = self.inner.lock().expect("memory sync index mutex poisoned");
        Ok(g.conflicts.clone())
    }

    async fn next_src_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>> {
        let g = self.inner.lock().expect("memory sync index mutex poisoned");
        let start = usize::try_from(after_id.max(0)).unwrap_or(usize::MAX);
        if start >= g.src.len() {
            return Ok(Vec::new());
        }
        Ok(g.src[start..]
            .iter()
            .take(limit)
            .map(|(id, src)| DiffRow {
                row_id: *id,
                dst: g.dst_by_nfc.get(&src.nfc_path).cloned(),
                src: Some(src.clone()),
            })
            .collect())
    }

    async fn next_dst_only_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>> {
        let g = self.inner.lock().expect("memory sync index mutex poisoned");
        let start = usize::try_from(after_id.max(0)).unwrap_or(usize::MAX);
        if start >= g.dst.len() {
            return Ok(Vec::new());
        }
        Ok(g.dst[start..]
            .iter()
            .filter(|(_, dst)| !g.src_nfc.contains(&dst.nfc_path))
            .take(limit)
            .map(|(id, dst)| DiffRow {
                row_id: *id,
                src: None,
                dst: Some(dst.clone()),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::VirtualClock;

    #[test]
    fn validation_state_and_l1_tracker_enforce_ttl_and_backoff() {
        let vs = ValidationState {
            token: Some("tok-1".into()),
            validated_at: Some(1_000),
            active_generation: Some(1),
            overflowed_at: Some(900),
        };
        assert!(vs.has_active_snapshot());
        assert!(vs.is_fresh(1_060, Duration::from_secs(60)));
        assert!(!vs.is_fresh(1_061, Duration::from_secs(60)));
        assert!(!vs.is_fresh(999, Duration::from_secs(60)));
        assert!(!vs.is_fresh(1_000, Duration::ZERO));
        assert!(vs.is_overflow_in_cooldown(950, 100));
        assert!(!vs.is_overflow_in_cooldown(1_000, 100));

        let clock = VirtualClock::new(1_000);
        let tracker = L1ValidationTracker::new();
        let ttl = Duration::from_secs(60);

        // Cold process (no observed L1 snapshot) never forces L1 refresh on L0 hits.
        assert!(!tracker.is_observed_ttl_expired(MetadataCacheMode::Auto, ttl, &clock));

        tracker.note_validated_at(Some(1_000));
        assert!(!tracker.is_observed_ttl_expired(MetadataCacheMode::Auto, ttl, &clock));

        clock.advance(Duration::from_secs(61));
        assert!(tracker.is_observed_ttl_expired(MetadataCacheMode::Auto, ttl, &clock));
        assert!(!tracker.is_observed_ttl_expired(MetadataCacheMode::Sparse, ttl, &clock));

        // Failure backoff suppresses TTL refresh and emits at most one warning per window.
        let now_ms = clock.now_unix_nanos().div_euclid(1_000_000);
        assert!(tracker.record_failure_backoff(now_ms, 30_000));
        // Second failure 1s later extends backoff to now_ms + 31s without emitting a second warn.
        assert!(!tracker.record_failure_backoff(now_ms + 1_000, 30_000));
        assert!(!tracker.is_observed_ttl_expired(MetadataCacheMode::Auto, ttl, &clock));

        clock.advance(Duration::from_secs(30));
        assert!(!tracker.is_observed_ttl_expired(MetadataCacheMode::Auto, ttl, &clock));
        clock.advance(Duration::from_secs(1));
        assert!(tracker.is_observed_ttl_expired(MetadataCacheMode::Auto, ttl, &clock));
    }
}
