//! High-level ergonomic [`RshipClient`], [`ClientBuilder`], [`TransferBuilder`],
//! [`BisyncBuilder`], and [`TransferTarget`] SDK entrypoints.

mod bisync;
mod builder;
mod transfer;

pub use bisync::BisyncBuilder;
pub use builder::ClientBuilder;
pub use transfer::TransferBuilder;

use rship_core::backend::{BackendPath, EntryStream, ListOptions, StorageBackend};
use rship_core::buffer::BufferPool;
use rship_core::clock::Clock;
use rship_core::failover::FailoverPool;
use rship_core::path::{RelPath, TargetPath};
use rship_core::source::DataSource;
use rship_core::state::{
    DeltaInventoryStore, InProcessScopeLocker, JobMode, JournalStore, MemoryJournalStore,
    MemorySyncIndex, ScopeLocker, SyncDiffIndex,
};
use rship_core::types::{ByteRange, Entry, EntryKind, FsyncMode, StorageQuota};
use rship_core::{Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
#[cfg(any(feature = "http", feature = "sqlite"))]
use std::sync::Mutex;
#[cfg(feature = "sqlite")]
use std::sync::atomic::AtomicI64;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use tokio::sync::Notify;

use crate::config::{AppConfig, AppPaths, RuntimeOptions};
use crate::factory::{
    InMemoryCredentials, ResolveContext, build_remote_backend, extract_remote_unit,
    resolve_file_target_path, resolve_target_path, target_needs_inventory_with_override,
    target_needs_transport,
};

use transfer::TransferShape;

/// Target specification accepted by [`RshipClient`] transfers and filesystem operations.
///
/// Accepts string specs (`"gdrive2:2026/video.mp4"`, `"./local/dir"`), local [`Path`]s,
/// pre-parsed [`TargetPath`]s, or pre-resolved `(Arc<dyn StorageBackend>, RelPath)` pairs
/// (such as leased backends from [`FailoverPool`] without redundant resolution).
#[derive(Clone)]
#[non_exhaustive]
pub enum TransferTarget {
    /// Unparsed target specification string (`local/path` or `remote:path`).
    Spec(String),
    /// Pre-parsed [`TargetPath`].
    Parsed(TargetPath),
    /// Pre-resolved [`StorageBackend`] with a backend-relative [`RelPath`].
    Backend {
        /// Concrete backend handle to reuse directly.
        backend: Arc<dyn StorageBackend>,
        /// Relative path or prefix within `backend`.
        path: RelPath,
    },
}

impl TransferTarget {
    /// Construct a target from an unparsed string spec.
    pub fn spec(spec: impl Into<String>) -> Self {
        Self::Spec(spec.into())
    }

    /// Construct a target from an already-parsed [`TargetPath`].
    pub fn parsed(target: TargetPath) -> Self {
        Self::Parsed(target)
    }

    /// Construct a target directly from a resolved [`StorageBackend`] and relative path.
    pub fn backend(backend: Arc<dyn StorageBackend>, path: RelPath) -> Self {
        Self::Backend { backend, path }
    }

    /// Configured remote name this target refers to (`None` for local paths, pre-resolved
    /// backends and unparsable specs, which resolution reports separately).
    pub(super) fn remote_name(&self) -> Option<String> {
        let parsed;
        let target = match self {
            Self::Spec(spec) => {
                parsed = TargetPath::parse(spec).ok()?;
                &parsed
            }
            Self::Parsed(tp) => tp,
            Self::Backend { .. } => return None,
        };
        match target {
            TargetPath::Remote { remote, .. } => Some(remote.clone()),
            TargetPath::Local(_) => None,
        }
    }

    /// Reserve the process slots of every remote among `targets` in one ordered batch (see
    /// [`RshipClient::reserve_process_slots`]), before any of them is resolved.
    pub(super) async fn reserve_slots_for(
        client: &RshipClient,
        targets: &[Option<&TransferTarget>],
        cancel: &rship_core::engine::CancelFlag,
    ) -> Result<()> {
        let remotes: Vec<String> = targets
            .iter()
            .flatten()
            .filter_map(|t| t.remote_name())
            .collect();
        let refs: Vec<&str> = remotes.iter().map(String::as_str).collect();
        client.reserve_process_slots(&refs, Some(cancel)).await
    }

    pub(super) fn display_label(&self) -> String {
        match self {
            Self::Spec(s) => s.clone(),
            Self::Parsed(tp) => tp.to_string(),
            Self::Backend { backend, path } => {
                if path.is_root() {
                    format!("{}:", backend.name())
                } else {
                    format!("{}:{}", backend.name(), path)
                }
            }
        }
    }
}

impl fmt::Debug for TransferTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spec(s) => f.debug_tuple("Spec").field(s).finish(),
            Self::Parsed(tp) => f.debug_tuple("Parsed").field(tp).finish(),
            Self::Backend { backend, path } => f
                .debug_struct("Backend")
                .field("name", &backend.name())
                .field("kind", &backend.kind())
                .field("path", path)
                .finish(),
        }
    }
}

impl fmt::Display for TransferTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_label())
    }
}

impl From<&str> for TransferTarget {
    fn from(s: &str) -> Self {
        Self::Spec(s.to_string())
    }
}

impl From<String> for TransferTarget {
    fn from(s: String) -> Self {
        Self::Spec(s)
    }
}

impl From<&String> for TransferTarget {
    fn from(s: &String) -> Self {
        Self::Spec(s.clone())
    }
}

impl From<PathBuf> for TransferTarget {
    fn from(p: PathBuf) -> Self {
        Self::Parsed(TargetPath::Local(p))
    }
}

impl From<&Path> for TransferTarget {
    fn from(p: &Path) -> Self {
        Self::Parsed(TargetPath::Local(p.to_path_buf()))
    }
}

impl From<TargetPath> for TransferTarget {
    fn from(tp: TargetPath) -> Self {
        Self::Parsed(tp)
    }
}

impl From<(Arc<dyn StorageBackend>, RelPath)> for TransferTarget {
    fn from((backend, path): (Arc<dyn StorageBackend>, RelPath)) -> Self {
        Self::Backend { backend, path }
    }
}

/// Result of resolving a target that may point to either a directory/prefix or a single file.
#[derive(Clone)]
#[non_exhaustive]
pub struct ResolvedTarget {
    /// Resolved storage backend handle.
    pub backend: Arc<dyn StorageBackend>,
    /// Backend-relative prefix or single-file path.
    pub prefix: RelPath,
    /// Populated when the target points directly to a single regular file.
    pub single_file: Option<Entry>,
}

impl fmt::Debug for ResolvedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedTarget")
            .field("backend", &self.backend.name())
            .field("kind", &self.backend.kind())
            .field("prefix", &self.prefix)
            .field("single_file", &self.single_file)
            .finish()
    }
}

/// Fallible, thread-safe lazily-initialized shared resource cell.
#[cfg(any(feature = "http", feature = "sqlite"))]
struct LazyResource<T> {
    slot: Mutex<Option<T>>,
}

#[cfg(any(feature = "http", feature = "sqlite"))]
impl<T: Clone> LazyResource<T> {
    fn get_if_init(&self) -> Option<T> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn new(initial: Option<T>) -> Self {
        Self {
            slot: Mutex::new(initial),
        }
    }

    fn get_or_try_init(&self, init: impl FnOnce() -> Result<T>) -> Result<T> {
        let mut guard = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.clone());
        }
        let created = init()?;
        *guard = Some(created.clone());
        Ok(created)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BackendCacheKey {
    remote: String,
    unit: Option<String>,
    copy_links: bool,
    fsync_mode: FsyncMode,
}

pub(super) struct ActiveJobGuard {
    inner: Arc<ClientInner>,
}

impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        if self.inner.active_jobs.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.shutdown_notify.notify_waiters();
        }
    }
}

pub(super) struct ClientParts {
    pub(super) app_cfg: AppConfig,
    pub(super) paths: AppPaths,
    pub(super) runtime_options: RuntimeOptions,
    pub(super) memory_creds: InMemoryCredentials,
    pub(super) ephemeral: bool,
    #[cfg(feature = "sqlite")]
    pub(super) ephemeral_index_dir: Option<PathBuf>,
    pub(super) allow_changes_feed: bool,
    pub(super) pool: BufferPool,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) memory_journal: Option<Arc<dyn JournalStore>>,
    #[cfg(feature = "http")]
    pub(super) transport_config: rship_transport::TransportConfig,
    #[cfg(feature = "http")]
    pub(super) explicit_transport: Option<rship_transport::HttpTransport>,
    pub(super) custom_backends: BTreeMap<String, Arc<dyn StorageBackend>>,
}

struct ClientInner {
    app_cfg: AppConfig,
    paths: AppPaths,
    runtime_options: RuntimeOptions,
    memory_creds: InMemoryCredentials,
    ephemeral: bool,
    #[cfg(feature = "sqlite")]
    ephemeral_index_dir: Option<PathBuf>,
    allow_changes_feed: bool,
    pool: BufferPool,
    clock: Arc<dyn Clock>,
    memory_journal: Option<Arc<dyn JournalStore>>,
    #[cfg(feature = "sqlite")]
    state_actor: LazyResource<Arc<rship_state::StateActor>>,
    #[cfg(feature = "sqlite")]
    file_scope_locker: LazyResource<Arc<rship_state::FileScopeLocker>>,
    ephemeral_scope_locker: Arc<InProcessScopeLocker>,
    #[cfg(feature = "sqlite")]
    last_maintenance_check_secs: AtomicI64,
    #[cfg(feature = "http")]
    transport_config: rship_transport::TransportConfig,
    #[cfg(feature = "http")]
    transport: LazyResource<rship_transport::HttpTransport>,
    #[cfg(feature = "http")]
    process_slots: Mutex<HashMap<String, rship_transport::ProcessSlotGuard>>,
    #[cfg(feature = "http")]
    process_slot_acquirers: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Wakes in-flight process-slot waits when [`RshipClient::shutdown`] starts.
    #[cfg(feature = "http")]
    shutdown_started: Notify,
    custom_backends: BTreeMap<String, Arc<dyn StorageBackend>>,
    backend_cache: RwLock<HashMap<BackendCacheKey, Arc<dyn StorageBackend>>>,
    shutting_down: AtomicBool,
    active_jobs: AtomicUsize,
    shutdown_notify: Notify,
}

/// High-level, cheaply cloneable (`Arc`-backed), thread-safe `rship` SDK client.
///
/// Shares a single [`BufferPool`], durable or ephemeral [`JournalStore`], split-plane
/// HTTP transport (when `http` is enabled), and a synchronized cache of constructed
/// storage backends across concurrent transfers and filesystem operations (preserving
/// Google Drive folder-ID caches, write-QPS limiters, OAuth refresh singleflight state,
/// and SFTP connection pools).
#[derive(Clone)]
pub struct RshipClient {
    inner: Arc<ClientInner>,
}

impl fmt::Debug for RshipClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RshipClient")
            .field("ephemeral", &self.inner.ephemeral)
            .field(
                "remotes",
                &self.inner.app_cfg.remotes.keys().collect::<Vec<_>>(),
            )
            .field(
                "custom_backends",
                &self.inner.custom_backends.keys().collect::<Vec<_>>(),
            )
            .field("buffer_pool_max_bytes", &self.inner.pool.max_bytes())
            .field(
                "active_jobs",
                &self.inner.active_jobs.load(Ordering::Relaxed),
            )
            .field(
                "shutting_down",
                &self.inner.shutting_down.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl RshipClient {
    pub(super) fn from_parts(parts: ClientParts) -> Self {
        Self {
            inner: Arc::new(ClientInner {
                app_cfg: parts.app_cfg,
                paths: parts.paths,
                runtime_options: parts.runtime_options,
                memory_creds: parts.memory_creds,
                ephemeral: parts.ephemeral,
                #[cfg(feature = "sqlite")]
                ephemeral_index_dir: parts.ephemeral_index_dir,
                allow_changes_feed: parts.allow_changes_feed,
                pool: parts.pool,
                clock: parts.clock,
                memory_journal: parts.memory_journal,
                #[cfg(feature = "sqlite")]
                state_actor: LazyResource::new(None),
                #[cfg(feature = "sqlite")]
                file_scope_locker: LazyResource::new(None),
                ephemeral_scope_locker: Arc::new(InProcessScopeLocker::new()),
                #[cfg(feature = "sqlite")]
                last_maintenance_check_secs: AtomicI64::new(i64::MIN),
                #[cfg(feature = "http")]
                transport_config: parts.transport_config,
                #[cfg(feature = "http")]
                transport: LazyResource::new(parts.explicit_transport),
                #[cfg(feature = "http")]
                process_slots: Mutex::new(HashMap::new()),
                #[cfg(feature = "http")]
                process_slot_acquirers: Mutex::new(HashMap::new()),
                #[cfg(feature = "http")]
                shutdown_started: Notify::new(),
                custom_backends: parts.custom_backends,
                backend_cache: RwLock::new(HashMap::new()),
                shutting_down: AtomicBool::new(false),
                active_jobs: AtomicUsize::new(0),
                shutdown_notify: Notify::new(),
            }),
        }
    }

    /// Start configuring a new [`RshipClient`] with [`ClientBuilder`].
    pub fn builder() -> ClientBuilder {
        ClientBuilder::new()
    }

    /// Construct an in-memory, zero-disk-state client using [`MemoryJournalStore`] and
    /// [`MemorySyncIndex`] (ideal for stateless scripts, local transfers, and tests).
    ///
    /// Note: [`MemorySyncIndex`] holds observed directory entries in RAM during full-tree
    /// `sync`/`copy`/`bisync` scans. For very large directory trees (100k+ entries), either
    /// use a persistent client or configure [`ClientBuilder::ephemeral_index_dir`] (requires
    /// the `sqlite` feature) to spill the diff index to temporary disk.
    #[cfg_attr(not(feature = "sqlite"), allow(rustdoc::broken_intra_doc_links))]
    pub fn ephemeral() -> Result<Self> {
        ClientBuilder::new().ephemeral().build()
    }

    /// Access the resolved declarative configuration.
    pub fn config(&self) -> &AppConfig {
        &self.inner.app_cfg
    }

    /// Access the process-level runtime overrides active on this client.
    pub fn runtime_options(&self) -> &RuntimeOptions {
        &self.inner.runtime_options
    }

    /// Access the resolved config/state directory layout.
    pub fn paths(&self) -> &AppPaths {
        &self.inner.paths
    }

    /// Access the shared memory-bounded [`BufferPool`].
    pub fn buffer_pool(&self) -> &BufferPool {
        &self.inner.pool
    }

    pub(super) fn clock(&self) -> &Arc<dyn Clock> {
        &self.inner.clock
    }

    /// Lazily open (if persistent and not yet initialized) and return the durable SQLite
    /// [`rship_state::StateActor`], or `Ok(None)` in ephemeral mode.
    #[cfg(feature = "sqlite")]
    pub fn state_actor(&self) -> Result<Option<Arc<rship_state::StateActor>>> {
        if self.inner.ephemeral {
            return Ok(None);
        }
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(Error::cancelled("rship client is shutting down"));
        }
        let actor = self.inner.state_actor.get_or_try_init(|| {
            Ok(Arc::new(
                rship_state::StateActor::open(&self.inner.paths.state_dir)?
                    .with_clock(self.inner.clock.clone()),
            ))
        })?;
        Ok(Some(actor))
    }

    /// Return a handle to the shared operation journal and baseline store, lazily opening
    /// `journal.db` on first use in persistent mode.
    pub fn journal(&self) -> Result<Arc<dyn JournalStore>> {
        if let Some(mem) = &self.inner.memory_journal {
            return Ok(mem.clone());
        }
        #[cfg(feature = "sqlite")]
        {
            if let Some(actor) = self.state_actor()? {
                return Ok(actor);
            }
        }
        Ok(Arc::new(MemoryJournalStore::new()))
    }

    /// Lazily initialize and return a cheaply cloned handle to the shared split-plane
    /// HTTP transport.
    #[cfg(feature = "http")]
    pub fn transport(&self) -> Result<rship_transport::HttpTransport> {
        self.inner.transport.get_or_try_init(|| {
            let mut cfg = self.inner.transport_config.clone();
            if cfg.shared_cooldown.is_none() && !self.inner.ephemeral {
                cfg = cfg.with_shared_cooldown(Arc::new(rship_transport::FileCooldownStore::new(
                    self.inner.paths.state_dir.clone(),
                )));
            }
            rship_transport::HttpTransport::new_with_clock(cfg, self.inner.clock.clone())
        })
    }

    /// Evict all cached remote [`StorageBackend`] instances so subsequent calls rebuild them.
    pub fn clear_backend_cache(&self) {
        if let Ok(mut cache) = self.inner.backend_cache.write() {
            cache.clear();
        }
    }

    /// Flush any pending durable SQLite WAL frames to disk (no-op in ephemeral mode or when
    /// the SQLite actor was never opened).
    pub async fn flush(&self) -> Result<()> {
        #[cfg(feature = "sqlite")]
        if let Some(actor) = self.inner.state_actor.get_if_init() {
            actor.flush().await?;
        }
        Ok(())
    }

    /// Run a throttled, provider-agnostic state-directory housekeeping pass using `policy`
    /// (sweeping stale `runs/`, `locks/`, expired `operations`, old terminal `jobs`, and
    /// empty leftover `inventory/` shards).
    ///
    /// No-op in ephemeral mode (except sweeping `ephemeral_index_dir` when configured) or
    /// when a pass ran within `policy.min_interval`.
    #[cfg(feature = "sqlite")]
    pub async fn run_maintenance(
        &self,
        policy: &rship_state::MaintenancePolicy,
    ) -> Result<rship_state::MaintenanceReport> {
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Ok(rship_state::MaintenanceReport::default());
        }
        if self.inner.ephemeral {
            if let Some(dir) = &self.inner.ephemeral_index_dir {
                let swept_runs = rship_state::sync_index::sweep_stale_runs_with_min_age_async(
                    dir.clone(),
                    policy.run_min_age,
                )
                .await;
                let mut report = rship_state::MaintenanceReport::default();
                report.ran = true;
                report.swept_runs = swept_runs;
                return Ok(report);
            }
            return Ok(rship_state::MaintenanceReport::default());
        }
        // Lazily attach to an already-existing `journal.db` so `client.run_maintenance(...)`
        // on a fresh `RshipClient` still prunes `jobs`/`operations` without creating `state_dir`
        // when no state exists yet.
        let actor = match self.inner.state_actor.get_if_init() {
            Some(a) => Some(a),
            None if self.inner.paths.journal_db_path().is_file() => self.state_actor()?,
            None => None,
        };
        let mut report = rship_state::run_throttled_maintenance_with_clock(
            &self.inner.paths.state_dir,
            actor.as_deref(),
            policy,
            self.inner.clock.as_ref(),
        )
        .await?;
        if report.ran
            && let Some(dir) = &self.inner.ephemeral_index_dir
            && dir != &self.inner.paths.ephemeral_dir()
        {
            report.swept_runs += rship_state::sync_index::sweep_stale_runs_with_min_age_async(
                dir.clone(),
                policy.run_min_age,
            )
            .await;
        }
        Ok(report)
    }

    /// Best-effort in-process and cross-process throttled housekeeping using
    /// [`rship_state::MaintenancePolicy::default`].
    ///
    /// Uses an in-process atomic timestamp check so high-frequency workloads pay zero
    /// syscalls between hourly passes, and never fails the enclosing operation on error.
    #[cfg(feature = "sqlite")]
    pub async fn maybe_run_maintenance(&self) {
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return;
        }
        if self.inner.ephemeral && self.inner.ephemeral_index_dir.is_none() {
            return;
        }
        let policy = rship_state::MaintenancePolicy::default();
        let interval_secs = i64::try_from(policy.min_interval.as_secs()).unwrap_or(3600);
        let now_secs = self.inner.clock.now_unix_secs();
        let prev = self
            .inner
            .last_maintenance_check_secs
            .load(Ordering::Acquire);
        // Treat future timestamps (`prev > now_secs`, e.g. backward clock jump) as stale so
        // the check heals instead of wedging until wall time catches up.
        if prev != i64::MIN && prev <= now_secs && now_secs - prev < interval_secs {
            return;
        }
        if self
            .inner
            .last_maintenance_check_secs
            .compare_exchange(prev, now_secs, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let _ = self.run_maintenance(&policy).await;
    }

    /// Gracefully reject new jobs, wait for all in-flight transfers and bisync runs to
    /// finish, clear cached backends, flush SQLite WAL, and join the background actor thread.
    ///
    /// Returns an error if the final WAL checkpoint fails or the background actor thread
    /// panicked. Safe to call multiple times after a clean shutdown.
    pub async fn shutdown(&self) -> Result<()> {
        self.inner.shutting_down.store(true, Ordering::Release);
        // Abort process-slot waits (they hold job guards that would block the loop below).
        #[cfg(feature = "http")]
        self.inner.shutdown_started.notify_waiters();
        loop {
            let notified = self.inner.shutdown_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.inner.active_jobs.load(Ordering::Acquire) == 0 {
                break;
            }
            notified.await;
        }
        #[cfg(feature = "http")]
        rship_transport::oauth::drain_inflight_refreshes(std::time::Duration::from_secs(10)).await;
        // Persist throttle windows queued by the last requests so peers still see them
        // (bounded: a contended cooldown file skips within its own 50ms budget).
        #[cfg(feature = "http")]
        if let Some(transport) = self.inner.transport.get_if_init() {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                transport.flush_shared_cooldown_writes(),
            )
            .await;
        }
        self.clear_backend_cache();
        #[cfg(feature = "http")]
        {
            self.inner
                .process_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
        #[cfg(feature = "sqlite")]
        if let Some(actor) = self.inner.state_actor.get_if_init() {
            actor.shutdown().await?;
        }
        Ok(())
    }

    pub(super) fn acquire_job_guard(&self) -> Result<ActiveJobGuard> {
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(Error::cancelled("rship client is shutting down"));
        }
        self.inner.active_jobs.fetch_add(1, Ordering::AcqRel);
        if self.inner.shutting_down.load(Ordering::Acquire) {
            if self.inner.active_jobs.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.inner.shutdown_notify.notify_waiters();
            }
            return Err(Error::cancelled("rship client is shutting down"));
        }
        Ok(ActiveJobGuard {
            inner: self.inner.clone(),
        })
    }

    fn scope_locker_without_inventory(&self) -> Result<Arc<dyn ScopeLocker>> {
        if self.inner.ephemeral {
            return Ok(self.inner.ephemeral_scope_locker.clone());
        }
        #[cfg(feature = "sqlite")]
        {
            let locker = self.inner.file_scope_locker.get_or_try_init(|| {
                Ok(Arc::new(
                    rship_state::FileScopeLocker::new(&self.inner.paths.state_dir)
                        .with_clock(self.inner.clock.clone()),
                ))
            })?;
            Ok(locker)
        }
        #[cfg(not(feature = "sqlite"))]
        Ok(self.inner.ephemeral_scope_locker.clone())
    }

    fn resolve_ctx_with<'a>(
        &'a self,
        #[cfg(feature = "http")] transport: Option<&'a rship_transport::HttpTransport>,
        inventory: Option<Arc<dyn DeltaInventoryStore>>,
        scope_locker: Option<Arc<dyn ScopeLocker>>,
        pool_override: Option<BufferPool>,
        copy_links: bool,
        fsync_mode: FsyncMode,
    ) -> ResolveContext<'a> {
        let mut rt_opts = self.inner.runtime_options.clone();
        rt_opts.copy_links = copy_links;
        rt_opts.fsync_mode = fsync_mode;
        let ctx = ResolveContext::new(&self.inner.app_cfg, &self.inner.paths)
            .with_inventory(inventory)
            .with_scope_locker(scope_locker)
            .with_allow_changes_feed(self.inner.allow_changes_feed)
            .with_custom_backends(&self.inner.custom_backends)
            .with_clock(self.inner.clock.clone())
            .with_buffer_pool(pool_override.unwrap_or_else(|| self.inner.pool.clone()))
            .with_runtime_options(rt_opts)
            .with_memory_credentials(&self.inner.memory_creds);
        #[cfg(feature = "http")]
        let ctx = if let Some(t) = transport {
            ctx.with_transport(t)
        } else {
            ctx
        };
        ctx
    }

    async fn ensure_process_slots_async(&self, remote: &str) -> Result<()> {
        self.reserve_process_slots(&[remote], None).await
    }

    /// Reserve the cross-process `max_concurrent_processes` slots needed by every remote in
    /// `remotes`, before resolving any of them.
    ///
    /// Commands that use several remotes must call this once with all of them. Slots are
    /// acquired in sorted `quota_group` order, so concurrent processes needing several
    /// groups (e.g. `copy a: b:` racing `copy b: a:`) cannot deadlock. A wait is unbounded
    /// unless this client already holds a slot in a later-ordered group; that wait is
    /// bounded by [`rship_transport::OUT_OF_ORDER_SLOT_WAIT_TIMEOUT`] and fails with
    /// `ErrorKind::LockBusy`.
    ///
    /// Waits end with `ErrorKind::Cancelled` when `cancel` fires or [`Self::shutdown`]
    /// starts, and can also be cancelled by dropping the future. Slots stay held (at most one
    /// per `quota_group`) until the client is dropped or shut down. Remotes without
    /// `max_concurrent_processes`, custom backends and ephemeral clients need no slots.
    pub async fn reserve_process_slots(
        &self,
        remotes: &[&str],
        cancel: Option<&rship_core::engine::CancelFlag>,
    ) -> Result<()> {
        #[cfg(feature = "http")]
        {
            let mut reqs: Vec<(String, String, usize)> = Vec::new();
            for remote in remotes {
                if self.inner.custom_backends.contains_key(*remote) {
                    continue;
                }
                for req in
                    crate::factory::collect_process_slot_requirements(&self.inner.app_cfg, remote)?
                {
                    if !reqs.iter().any(|(_, qg, _)| *qg == req.1) {
                        reqs.push(req);
                    }
                }
            }
            if self.inner.ephemeral {
                return Ok(());
            }
            reqs.sort_by(|a, b| a.1.cmp(&b.1));
            for (rname, quota_group, max_slots) in reqs {
                self.acquire_one_process_slot(&rname, &quota_group, max_slots, cancel)
                    .await?;
            }
        }
        #[cfg(not(feature = "http"))]
        let _ = (remotes, cancel);
        Ok(())
    }

    #[cfg(feature = "http")]
    fn holds_process_slot(&self, quota_group: &str) -> bool {
        self.inner
            .process_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(quota_group)
    }

    #[cfg(feature = "http")]
    fn process_slot_acquirer(&self, quota_group: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.inner
            .process_slot_acquirers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(quota_group.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    #[cfg(feature = "http")]
    async fn acquire_one_process_slot(
        &self,
        rname: &str,
        quota_group: &str,
        max_slots: usize,
        cancel: Option<&rship_core::engine::CancelFlag>,
    ) -> Result<()> {
        if self.holds_process_slot(quota_group) {
            return Ok(());
        }
        let acquirer = self.process_slot_acquirer(quota_group);
        let _acquiring = self
            .wait_unless_cancelled(async { Ok(acquirer.lock_owned().await) }, cancel)
            .await?;
        if self.holds_process_slot(quota_group) {
            return Ok(());
        }
        // Lock ordering: waiting indefinitely while holding a later-ordered group could
        // deadlock against a process acquiring the same groups in the opposite order.
        let holds_later_group = self
            .inner
            .process_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .any(|held| held.as_str() > quota_group);
        let timeout = holds_later_group.then_some(rship_transport::OUT_OF_ORDER_SLOT_WAIT_TIMEOUT);
        let guard = self
            .wait_unless_cancelled(
                rship_transport::acquire_process_slot(
                    &self.inner.paths.state_dir,
                    quota_group,
                    rname,
                    max_slots,
                    self.inner.clock.as_ref(),
                    timeout,
                ),
                cancel,
            )
            .await?;
        if self.inner.shutting_down.load(Ordering::Acquire) {
            // Shutdown started while the slot was being taken: never hold it past shutdown.
            drop(guard);
            return Err(Error::cancelled("rship client is shutting down"));
        }
        self.inner
            .process_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(quota_group.to_string())
            .or_insert(guard);
        Ok(())
    }

    /// Run a process-slot wait, ending it with `ErrorKind::Cancelled` when `cancel` fires or
    /// [`Self::shutdown`] starts.
    #[cfg(feature = "http")]
    async fn wait_unless_cancelled<T>(
        &self,
        wait: impl std::future::Future<Output = Result<T>>,
        cancel: Option<&rship_core::engine::CancelFlag>,
    ) -> Result<T> {
        let shutdown = self.inner.shutdown_started.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(Error::cancelled("rship client is shutting down"));
        }
        let cancelled = async move {
            match cancel {
                Some(flag) => flag.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            res = wait => res,
            () = &mut shutdown => Err(Error::cancelled("rship client is shutting down")),
            () = cancelled => Err(Error::cancelled("cancelled while waiting for a process slot")),
        }
    }

    fn try_ensure_process_slots_sync(&self, remote: &str) -> Result<()> {
        #[cfg(feature = "http")]
        {
            let reqs =
                crate::factory::collect_process_slot_requirements(&self.inner.app_cfg, remote)?;
            if reqs.is_empty() || self.inner.ephemeral {
                return Ok(());
            }
            for (rname, quota_group, max_slots) in reqs {
                if self.holds_process_slot(&quota_group) {
                    continue;
                }
                if self.inner.shutting_down.load(Ordering::Acquire) {
                    return Err(Error::cancelled("rship client is shutting down"));
                }
                // An async acquisition for this group is in progress on this client: taking
                // the slot here could leave that waiter polling forever against it.
                let acquirer = self.process_slot_acquirer(&quota_group);
                let Ok(_acquiring) = acquirer.try_lock() else {
                    return Err(Error::lock_busy(format!(
                        "a process slot for remote `{rname}` (quota group `{quota_group}`) is already being acquired by this client; use async resolution (`resolve_async`) to wait"
                    )));
                };
                if self.holds_process_slot(&quota_group) {
                    continue;
                }
                let Some(guard) = rship_transport::try_acquire_process_slot_once(
                    &self.inner.paths.state_dir,
                    &quota_group,
                    max_slots,
                )?
                else {
                    return Err(Error::lock_busy(format!(
                        "all {max_slots} process slots for remote `{rname}` (quota group `{quota_group}`) are currently busy; use async resolution (`resolve_async`) to wait"
                    )));
                };
                self.inner
                    .process_slots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry(quota_group)
                    .or_insert(guard);
            }
        }
        #[cfg(not(feature = "http"))]
        let _ = remote;
        Ok(())
    }

    fn resolve_cached_remote(
        &self,
        remote: &str,
        path: RelPath,
        pool_override: Option<BufferPool>,
        copy_links_override: Option<bool>,
        fsync_mode_override: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        if let Some(custom) = self.inner.custom_backends.get(remote) {
            return Ok((custom.clone(), path));
        }
        self.try_ensure_process_slots_sync(remote)?;
        self.resolve_cached_remote_unlocked(
            remote,
            path,
            pool_override,
            copy_links_override,
            fsync_mode_override,
        )
    }

    async fn resolve_cached_remote_async(
        &self,
        remote: &str,
        path: RelPath,
        pool_override: Option<BufferPool>,
        copy_links_override: Option<bool>,
        fsync_mode_override: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        if let Some(custom) = self.inner.custom_backends.get(remote) {
            return Ok((custom.clone(), path));
        }
        self.ensure_process_slots_async(remote).await?;
        self.resolve_cached_remote_unlocked(
            remote,
            path,
            pool_override,
            copy_links_override,
            fsync_mode_override,
        )
    }

    fn resolve_cached_remote_unlocked(
        &self,
        remote: &str,
        path: RelPath,
        pool_override: Option<BufferPool>,
        copy_links_override: Option<bool>,
        fsync_mode_override: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        if let Some(custom) = self.inner.custom_backends.get(remote) {
            return Ok((custom.clone(), path));
        }
        let Some(rcfg) = self.inner.app_cfg.remotes.get(remote) else {
            return Err(Error::config(format!(
                "remote `{remote}` is not configured"
            )));
        };
        let copy_links = copy_links_override.unwrap_or(self.inner.runtime_options.copy_links);
        let fsync_mode = fsync_mode_override.unwrap_or(self.inner.runtime_options.fsync_mode);
        let use_cache = pool_override.is_none();
        let (unit, rel) = extract_remote_unit(remote, rcfg, path.clone())?;
        let key = BackendCacheKey {
            remote: remote.to_string(),
            unit,
            copy_links,
            fsync_mode,
        };
        if use_cache
            && let Ok(cache) = self.inner.backend_cache.read()
            && let Some(cached) = cache.get(&key)
        {
            return Ok((cached.clone(), rel));
        }
        let target = TargetPath::Remote {
            remote: remote.to_string(),
            path: path.clone(),
        };
        let need_transport = target_needs_transport(&target, &self.inner.app_cfg);
        let need_inventory = target_needs_inventory_with_override(
            &target,
            &self.inner.app_cfg,
            self.inner.allow_changes_feed,
            self.inner.runtime_options.metadata_cache,
        );
        #[cfg(feature = "http")]
        let transport_guard = if need_transport {
            Some(self.transport()?)
        } else {
            None
        };
        #[cfg(not(feature = "http"))]
        let _ = need_transport;
        let inventory: Option<Arc<dyn DeltaInventoryStore>>;
        let scope_locker: Option<Arc<dyn ScopeLocker>>;
        #[cfg(feature = "sqlite")]
        if need_inventory {
            if let Some(actor) = self.state_actor()? {
                inventory = Some(actor.clone());
                scope_locker = Some(actor);
            } else {
                inventory = None;
                scope_locker = Some(self.inner.ephemeral_scope_locker.clone());
            }
        } else {
            inventory = None;
            scope_locker = Some(self.scope_locker_without_inventory()?);
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = need_inventory;
            inventory = None;
            scope_locker = Some(self.scope_locker_without_inventory()?);
        }
        let ctx = self.resolve_ctx_with(
            #[cfg(feature = "http")]
            transport_guard.as_ref(),
            inventory,
            scope_locker,
            pool_override,
            copy_links,
            fsync_mode,
        );
        let (built, built_rel) = build_remote_backend(remote, rcfg, path, &ctx)?;
        if use_cache && let Ok(mut cache) = self.inner.backend_cache.write() {
            let shared = cache.entry(key).or_insert_with(|| built.clone());
            return Ok((shared.clone(), built_rel));
        }
        Ok((built, built_rel))
    }

    /// Resolve a target (string spec, [`Path`], [`TargetPath`], or pre-resolved backend)
    /// to its shared [`StorageBackend`] handle and backend-relative [`RelPath`] prefix.
    pub fn resolve(
        &self,
        target: impl Into<TransferTarget>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target(&target.into(), None, None, None)
    }

    /// Resolve a target with optional per-call [`BufferPool`] and `copy_links` overrides.
    pub fn resolve_with_options(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target(&target.into(), pool_override, copy_links, None)
    }

    /// Resolve a target with optional per-call [`BufferPool`], `copy_links`, and [`FsyncMode`] overrides.
    pub fn resolve_with_fsync(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target(&target.into(), pool_override, copy_links, fsync_mode)
    }

    /// Asynchronously resolve a target (string spec, [`Path`], [`TargetPath`], or pre-resolved
    /// backend) to its shared [`StorageBackend`] handle and backend-relative [`RelPath`] prefix.
    ///
    /// When the target remote configures `max_concurrent_processes`, waits cancellably for an
    /// available cross-process slot (emitting [`rship_core::notice::Notice::LockWait`] after 1.5s)
    /// and holds the slot until this client is dropped or shut down.
    pub async fn resolve_async(
        &self,
        target: impl Into<TransferTarget>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target_async(&target.into(), None, None, None)
            .await
    }

    /// Asynchronously resolve a target with optional per-call [`BufferPool`] and `copy_links`
    /// overrides, waiting cancellably for any configured `max_concurrent_processes` slot.
    pub async fn resolve_with_options_async(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target_async(&target.into(), pool_override, copy_links, None)
            .await
    }

    /// Asynchronously resolve a target with optional per-call [`BufferPool`], `copy_links`,
    /// and [`FsyncMode`] overrides, waiting cancellably for any configured
    /// `max_concurrent_processes` slot.
    pub async fn resolve_with_fsync_async(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target_async(&target.into(), pool_override, copy_links, fsync_mode)
            .await
    }

    pub(super) async fn resolve_target_async(
        &self,
        target: &TransferTarget,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match target {
            TransferTarget::Backend { backend, path } => Ok((backend.clone(), path.clone())),
            TransferTarget::Spec(spec) => {
                let parsed = TargetPath::parse(spec)?;
                self.resolve_parsed_async(&parsed, pool_override, copy_links, fsync_mode)
                    .await
            }
            TransferTarget::Parsed(parsed) => {
                self.resolve_parsed_async(parsed, pool_override, copy_links, fsync_mode)
                    .await
            }
        }
    }

    async fn resolve_parsed_async(
        &self,
        parsed: &TargetPath,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match parsed {
            TargetPath::Local(_) => {
                self.resolve_parsed(parsed, pool_override, copy_links, fsync_mode)
            }
            TargetPath::Remote { remote, path } => {
                self.resolve_cached_remote_async(
                    remote,
                    path.clone(),
                    pool_override,
                    copy_links,
                    fsync_mode,
                )
                .await
            }
        }
    }

    pub(super) fn resolve_target(
        &self,
        target: &TransferTarget,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match target {
            TransferTarget::Backend { backend, path } => Ok((backend.clone(), path.clone())),
            TransferTarget::Spec(spec) => {
                let parsed = TargetPath::parse(spec)?;
                self.resolve_parsed(&parsed, pool_override, copy_links, fsync_mode)
            }
            TransferTarget::Parsed(parsed) => {
                self.resolve_parsed(parsed, pool_override, copy_links, fsync_mode)
            }
        }
    }

    fn resolve_parsed(
        &self,
        parsed: &TargetPath,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match parsed {
            TargetPath::Local(_) => {
                let eff_copy_links = copy_links.unwrap_or(self.inner.runtime_options.copy_links);
                let eff_fsync_mode = fsync_mode.unwrap_or(self.inner.runtime_options.fsync_mode);
                let ctx = self.resolve_ctx_with(
                    #[cfg(feature = "http")]
                    None,
                    None,
                    None,
                    pool_override,
                    eff_copy_links,
                    eff_fsync_mode,
                );
                resolve_target_path(parsed, &ctx)
            }
            TargetPath::Remote { remote, path } => self.resolve_cached_remote(
                remote,
                path.clone(),
                pool_override,
                copy_links,
                fsync_mode,
            ),
        }
    }

    /// Resolve an explicit single-file target specification.
    pub fn resolve_file(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target(&target.into(), create_local_parent, None, None, None)
    }

    /// Resolve an explicit single-file target with optional per-call [`BufferPool`] and `copy_links` overrides.
    pub fn resolve_file_with_options(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target(
            &target.into(),
            create_local_parent,
            pool_override,
            copy_links,
            None,
        )
    }

    /// Resolve an explicit single-file target with optional per-call [`BufferPool`], `copy_links`,
    /// and [`FsyncMode`] overrides.
    pub fn resolve_file_with_fsync(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target(
            &target.into(),
            create_local_parent,
            pool_override,
            copy_links,
            fsync_mode,
        )
    }

    /// Asynchronously resolve an explicit single-file target specification, waiting
    /// cancellably for any configured `max_concurrent_processes` slot.
    pub async fn resolve_file_async(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target_async(&target.into(), create_local_parent, None, None, None)
            .await
    }

    /// Asynchronously resolve an explicit single-file target with optional per-call
    /// [`BufferPool`], `copy_links`, and [`FsyncMode`] overrides, waiting cancellably
    /// for any configured `max_concurrent_processes` slot.
    pub async fn resolve_file_with_fsync_async(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target_async(
            &target.into(),
            create_local_parent,
            pool_override,
            copy_links,
            fsync_mode,
        )
        .await
    }

    pub(super) async fn resolve_file_target_async(
        &self,
        target: &TransferTarget,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match target {
            TransferTarget::Backend { backend, path } => {
                if path.is_root() {
                    return Err(Error::invalid_path(format!(
                        "file target `{}:` must specify a file path, not backend root",
                        backend.name()
                    )));
                }
                Ok((backend.clone(), path.clone()))
            }
            TransferTarget::Spec(spec) => {
                let parsed = TargetPath::parse(spec)?;
                self.resolve_file_parsed_async(
                    &parsed,
                    create_local_parent,
                    pool_override,
                    copy_links,
                    fsync_mode,
                )
                .await
            }
            TransferTarget::Parsed(parsed) => {
                self.resolve_file_parsed_async(
                    parsed,
                    create_local_parent,
                    pool_override,
                    copy_links,
                    fsync_mode,
                )
                .await
            }
        }
    }

    async fn resolve_file_parsed_async(
        &self,
        parsed: &TargetPath,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match parsed {
            TargetPath::Local(_) => self.resolve_file_parsed(
                parsed,
                create_local_parent,
                pool_override,
                copy_links,
                fsync_mode,
            ),
            TargetPath::Remote { remote, path } => {
                let (backend, rel) = self
                    .resolve_cached_remote_async(
                        remote,
                        path.clone(),
                        pool_override,
                        copy_links,
                        fsync_mode,
                    )
                    .await?;
                if rel.is_root() {
                    return Err(Error::invalid_path(format!(
                        "file target `{parsed}` must specify a file path, not remote root"
                    )));
                }
                Ok((backend, rel))
            }
        }
    }

    pub(super) fn resolve_file_target(
        &self,
        target: &TransferTarget,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match target {
            TransferTarget::Backend { backend, path } => {
                if path.is_root() {
                    return Err(Error::invalid_path(format!(
                        "file target `{}:` must specify a file path, not backend root",
                        backend.name()
                    )));
                }
                Ok((backend.clone(), path.clone()))
            }
            TransferTarget::Spec(spec) => {
                let parsed = TargetPath::parse(spec)?;
                self.resolve_file_parsed(
                    &parsed,
                    create_local_parent,
                    pool_override,
                    copy_links,
                    fsync_mode,
                )
            }
            TransferTarget::Parsed(parsed) => self.resolve_file_parsed(
                parsed,
                create_local_parent,
                pool_override,
                copy_links,
                fsync_mode,
            ),
        }
    }

    fn resolve_file_parsed(
        &self,
        parsed: &TargetPath,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match parsed {
            TargetPath::Local(_) => {
                let eff_copy_links = copy_links.unwrap_or(self.inner.runtime_options.copy_links);
                let eff_fsync_mode = fsync_mode.unwrap_or(self.inner.runtime_options.fsync_mode);
                let ctx = self.resolve_ctx_with(
                    #[cfg(feature = "http")]
                    None,
                    None,
                    None,
                    pool_override,
                    eff_copy_links,
                    eff_fsync_mode,
                );
                resolve_file_target_path(parsed, &ctx, create_local_parent)
            }
            TargetPath::Remote { remote, path } => {
                let (backend, rel) = self.resolve_cached_remote(
                    remote,
                    path.clone(),
                    pool_override,
                    copy_links,
                    fsync_mode,
                )?;
                if rel.is_root() {
                    return Err(Error::invalid_path(format!(
                        "file target `{parsed}` must specify a file path, not remote root"
                    )));
                }
                Ok((backend, rel))
            }
        }
    }

    /// Resolve a target that may be either a directory/prefix OR an individual file
    /// (local path or `remote:path/to/file`).
    pub async fn resolve_any(&self, target: impl Into<TransferTarget>) -> Result<ResolvedTarget> {
        self.resolve_any_with_options(target, None, None).await
    }

    /// Resolve a directory-or-file target with optional per-call [`BufferPool`] and `copy_links` overrides.
    pub async fn resolve_any_with_options(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
    ) -> Result<ResolvedTarget> {
        let target = target.into();
        let local_path = match &target {
            TransferTarget::Spec(spec) => match TargetPath::parse(spec) {
                Ok(TargetPath::Local(p)) => Some(p),
                _ => None,
            },
            TransferTarget::Parsed(TargetPath::Local(p)) => Some(p.clone()),
            _ => None,
        };
        if let Some(ref p) = local_path
            && std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir())
        {
            let (backend, rel) = self
                .resolve_file_target_async(&target, false, pool_override, copy_links, None)
                .await?;
            let single_file = backend.stat(&BackendPath::from_rel(rel.clone())).await?;
            return Ok(ResolvedTarget {
                backend,
                prefix: rel,
                single_file,
            });
        }

        let (backend, prefix) = self
            .resolve_target_async(&target, pool_override, copy_links, None)
            .await?;
        if !prefix.is_root()
            && let Some(entry) = backend.stat(&BackendPath::from_rel(prefix.clone())).await?
            && entry.kind == EntryKind::File
        {
            return Ok(ResolvedTarget {
                backend,
                prefix,
                single_file: Some(entry),
            });
        }

        Ok(ResolvedTarget {
            backend,
            prefix,
            single_file: None,
        })
    }

    /// Probe connectivity for a bucketless S3/GCS/Azure remote (`remote:` with no default
    /// bucket/container), returning `Ok(Some(endpoint_identity))` when a service-level probe
    /// succeeded or `Ok(None)` when the remote should be tested via normal directory listing.
    pub async fn probe_bucketless_remote(&self, remote: &str) -> Result<Option<String>> {
        let Some(rcfg) = self.inner.app_cfg.remotes.get(remote) else {
            return Err(Error::config(format!(
                "remote `{remote}` is not configured"
            )));
        };
        self.ensure_process_slots_async(remote).await?;
        let target = TargetPath::Remote {
            remote: remote.to_string(),
            path: RelPath::root(),
        };
        let need_transport = target_needs_transport(&target, &self.inner.app_cfg);
        #[cfg(feature = "http")]
        let transport_guard = if need_transport {
            Some(self.transport()?)
        } else {
            None
        };
        #[cfg(not(feature = "http"))]
        let _ = need_transport;
        let ctx = self.resolve_ctx_with(
            #[cfg(feature = "http")]
            transport_guard.as_ref(),
            None,
            None,
            None,
            self.inner.runtime_options.copy_links,
            self.inner.runtime_options.fsync_mode,
        );
        crate::factory::probe_bucketless_remote(remote, rcfg, &ctx).await
    }

    /// Build a multi-account [`FailoverPool`] from named configured or registered remotes
    /// (e.g. `&["gdrive2", "gdrive3", "gdrive4"]`), sharing this client's cached backend instances.
    pub fn failover_pool(&self, remote_names: &[&str]) -> Result<FailoverPool> {
        let mut accounts = Vec::with_capacity(remote_names.len());
        for &name in remote_names {
            let spec = if name.contains(':') {
                name.to_string()
            } else {
                format!("{name}:")
            };
            let (backend, _) = self.resolve(spec)?;
            accounts.push((name.to_string(), backend));
        }
        FailoverPool::with_clock(accounts, self.inner.clock.clone())
    }

    /// Start building a `copy` transfer (copies new/changed files without deleting destination extras).
    pub fn copy(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Copy,
            src.into(),
            dst.into(),
            TransferShape::Directory,
        )
    }

    /// Start building a one-way `sync` transfer (mirrors `src` to `dst`, deleting destination extras).
    pub fn sync(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Sync,
            src.into(),
            dst.into(),
            TransferShape::Directory,
        )
    }

    /// Start building a verified `move` transfer (deletes each source file only after verified commit).
    pub fn move_path(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Move,
            src.into(),
            dst.into(),
            TransferShape::Directory,
        )
    }

    /// Start building an exact single-file `copy_file` (`copyto`) transfer.
    pub fn copy_file(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Copy,
            src.into(),
            dst.into(),
            TransferShape::SingleFile,
        )
    }

    /// Start building an exact single-file `move_file` (`moveto`) transfer.
    pub fn move_file(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Move,
            src.into(),
            dst.into(),
            TransferShape::SingleFile,
        )
    }

    /// Start building a direct-stat batch `copy_files` transfer over an explicit list of relative
    /// file paths (skips full directory listing and requires no sync diff index).
    pub fn copy_files<I, S>(
        &self,
        src_dir: impl Into<TransferTarget>,
        dst_dir: impl Into<TransferTarget>,
        files: I,
    ) -> TransferBuilder<'_>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let raw_files: Vec<String> = files.into_iter().map(Into::into).collect();
        TransferBuilder::new(
            self,
            JobMode::Copy,
            src_dir.into(),
            dst_dir.into(),
            TransferShape::FileList(raw_files),
        )
    }

    /// Start building a verified direct-stat batch `move_files` transfer over an explicit list of
    /// relative file paths (skips full directory listing and leaves unlisted sibling files untouched).
    pub fn move_files<I, S>(
        &self,
        src_dir: impl Into<TransferTarget>,
        dst_dir: impl Into<TransferTarget>,
        files: I,
    ) -> TransferBuilder<'_>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let raw_files: Vec<String> = files.into_iter().map(Into::into).collect();
        TransferBuilder::new(
            self,
            JobMode::Move,
            src_dir.into(),
            dst_dir.into(),
            TransferShape::FileList(raw_files),
        )
    }

    /// Start building a Three-Tree bidirectional sync (`bisync`) job.
    pub fn bisync(
        &self,
        side_a: impl Into<TransferTarget>,
        side_b: impl Into<TransferTarget>,
    ) -> BisyncBuilder<'_> {
        BisyncBuilder::new(self, side_a.into(), side_b.into())
    }

    /// Query metadata for a single local or remote path.
    pub async fn stat(&self, target: impl Into<TransferTarget>) -> Result<Option<Entry>> {
        let target = target.into();
        let (backend, rel) = match self
            .resolve_file_target_async(&target, false, None, None, None)
            .await
        {
            Ok(pair) => pair,
            Err(_) => self.resolve_target_async(&target, None, None, None).await?,
        };
        backend.stat(&BackendPath::from_rel(rel)).await
    }

    /// Stream entries under `target` using extensible [`ListOptions`].
    pub async fn list(
        &self,
        target: impl Into<TransferTarget>,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        let (backend, prefix) = self.resolve_async(target).await?;
        backend.list_with_options(&prefix, options).await
    }

    /// Ensure directory path `target` exists (idempotent).
    pub async fn mkdir(&self, target: impl Into<TransferTarget>) -> Result<()> {
        let (backend, rel) = self.resolve_async(target).await?;
        backend.mkdir(&rel).await
    }

    /// Delete a single file or empty directory at `target`.
    pub async fn delete(&self, target: impl Into<TransferTarget>) -> Result<()> {
        let target = target.into();
        let (backend, rel) = match self
            .resolve_file_target_async(&target, false, None, None, None)
            .await
        {
            Ok(pair) => pair,
            Err(_) => self.resolve_target_async(&target, None, None, None).await?,
        };
        backend.delete(&BackendPath::from_rel(rel)).await
    }

    /// Perform a zero-data-transfer server-side rename within the same parent directory.
    pub async fn rename(&self, target: impl Into<TransferTarget>, new_name: &str) -> Result<Entry> {
        let (backend, rel) = self.resolve_file_async(target, false).await?;
        backend.rename(&BackendPath::from_rel(rel), new_name).await
    }

    /// Query storage capacity and quota information for `target` (if supported by the backend).
    pub async fn about(&self, target: impl Into<TransferTarget>) -> Result<Option<StorageQuota>> {
        let (backend, _) = self.resolve_async(target).await?;
        backend.about().await
    }

    /// Open a local or remote file for streaming or seekable range reads.
    pub async fn open_read(
        &self,
        target: impl Into<TransferTarget>,
        range: Option<ByteRange>,
    ) -> Result<DataSource> {
        let (backend, rel) = self.resolve_file_async(target, false).await?;
        backend.open_read(&BackendPath::from_rel(rel), range).await
    }

    pub(super) fn open_sync_index(&self, job_id: &str) -> Result<Arc<dyn SyncDiffIndex>> {
        #[cfg(feature = "sqlite")]
        {
            if let Some(dir) = &self.inner.ephemeral_index_dir {
                return Ok(Arc::new(rship_state::SqliteSyncIndex::open_temp(
                    dir, job_id,
                )?));
            }
            if !self.inner.ephemeral {
                return Ok(Arc::new(rship_state::SqliteSyncIndex::open_temp(
                    &self.inner.paths.ephemeral_dir(),
                    job_id,
                )?));
            }
        }
        let _ = job_id;
        Ok(Arc::new(MemorySyncIndex::new()))
    }
}

pub(super) fn next_job_id(prefix: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "{prefix}-{}-{:x}-{seq}",
        rship_core::time::format_compact_utc(rship_core::time::now_unix_secs()),
        std::process::id()
    )
}
