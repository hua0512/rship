//! High-level ergonomic [`RshipClient`], [`ClientBuilder`], [`TransferBuilder`],
//! [`BisyncBuilder`], and [`TransferTarget`] SDK entrypoints.

mod bisync;
mod builder;
mod job;
mod ops;
mod resolve;
mod settings;
mod slots;
mod transfer;

pub use bisync::{BisyncBuilder, PreparedBisync};
pub use builder::ClientBuilder;
pub use transfer::{PreparedTransfer, TransferBuilder};

use rship_core::backend::StorageBackend;
use rship_core::buffer::BufferPool;
use rship_core::clock::Clock;
use rship_core::path::{RelPath, TargetPath};
use rship_core::state::{
    DeltaInventoryStore, InProcessScopeLocker, JournalStore, MemoryJournalStore, ScopeLocker,
};
use rship_core::types::{Entry, FsyncMode};
use rship_core::{Error, Result};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};
#[cfg(any(feature = "http", feature = "sqlite"))]
use std::sync::Mutex;
#[cfg(feature = "sqlite")]
use std::sync::atomic::AtomicI64;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, Weak};
use tokio::sync::Notify;

use crate::config::{AppConfig, AppPaths, RuntimeOptions};
use crate::factory::{InMemoryCredentials, ResolveContext};

/// Target specification accepted by [`RshipClient`] transfers and filesystem operations.
///
/// Accepts string specs (`"gdrive2:2026/video.mp4"`, `"./local/dir"`), local [`Path`]s,
/// pre-parsed [`TargetPath`]s, or pre-resolved `(Arc<dyn StorageBackend>, RelPath)` pairs
/// (such as leased backends from [`rship_core::failover::FailoverPool`] without redundant resolution).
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
            // Idle: let `rship gc --prune-baselines` prune the pairs this client used.
            #[cfg(feature = "sqlite")]
            if let Some(actor) = self.inner.state_actor.get_if_init() {
                actor.release_idle_baselines();
            }
            self.inner.shutdown_notify.notify_waiters();
        }
    }
}

pub(super) struct ClientParts {
    pub(super) app_cfg: AppConfig,
    pub(super) paths: AppPaths,
    pub(super) runtime_options: RuntimeOptions,
    pub(super) explicit_copy_links: Option<bool>,
    pub(super) explicit_fsync_mode: Option<FsyncMode>,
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
    /// `copy_links` / `fsync_mode` of [`Self::runtime_options`] when set on the
    /// [`ClientBuilder`], which then win over the config's in transfers.
    explicit_copy_links: Option<bool>,
    explicit_fsync_mode: Option<FsyncMode>,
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
    /// Weak cache for `RemoteConfig::Crypt` overlays built with an explicit per-job
    /// `pool_override`: shares the exact same backend (and inner GDrive L0 cache / locks)
    /// across `src`, `dst`, and `--backup-dir` within a job without retaining ephemeral
    /// `BufferPool`s once the job finishes.
    ephemeral_pool_backend_cache:
        RwLock<HashMap<(BackendCacheKey, usize), Weak<dyn StorageBackend>>>,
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
                explicit_copy_links: parts.explicit_copy_links,
                explicit_fsync_mode: parts.explicit_fsync_mode,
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
                ephemeral_pool_backend_cache: RwLock::new(HashMap::new()),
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
    ///
    /// [`MemorySyncIndex`]: rship_core::state::MemorySyncIndex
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

    /// The `copy_links` set on the [`ClientBuilder`], if it was.
    pub(super) fn explicit_copy_links(&self) -> Option<bool> {
        self.inner.explicit_copy_links
    }

    /// The `fsync_mode` set on the [`ClientBuilder`], if it was.
    pub(super) fn explicit_fsync_mode(&self) -> Option<FsyncMode> {
        self.inner.explicit_fsync_mode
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
        if let Ok(mut cache) = self.inner.ephemeral_pool_backend_cache.write() {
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
    /// (sweeping stale `<state_dir>/runs/` and `locks/`, dead and abandoned `operations`,
    /// old `jobs`, and empty leftover `inventory/` shards). Rows of a job that any process
    /// is running are never touched.
    ///
    /// In ephemeral mode only `<ephemeral_index_dir>/rship-runs/` is swept (when configured);
    /// a pass is skipped when one ran within `policy.min_interval`.
    #[cfg(feature = "sqlite")]
    pub async fn run_maintenance(
        &self,
        policy: &rship_state::MaintenancePolicy,
    ) -> Result<rship_state::MaintenanceReport> {
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Ok(rship_state::MaintenanceReport::default());
        }
        if self.inner.ephemeral {
            if let Some(runs_dir) = self.ephemeral_runs_dir() {
                let swept_runs = rship_state::sync_index::sweep_stale_runs_with_min_age_async(
                    runs_dir,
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
            && let Some(runs_dir) = self.ephemeral_runs_dir()
            && runs_dir != self.inner.paths.ephemeral_dir()
        {
            report.swept_runs += rship_state::sync_index::sweep_stale_runs_with_min_age_async(
                runs_dir,
                policy.run_min_age,
            )
            .await;
        }
        Ok(report)
    }

    /// `<ephemeral_index_dir>/rship-runs`: the directory rship owns inside a caller-supplied
    /// index directory (the caller's directory itself is never swept).
    #[cfg(feature = "sqlite")]
    fn ephemeral_runs_dir(&self) -> Option<PathBuf> {
        self.inner
            .ephemeral_index_dir
            .as_ref()
            .map(|dir| dir.join(rship_state::DEDICATED_RUNS_SUBDIR))
    }

    /// Mark `job_id` as running for the rest of this process's work on it, by taking its
    /// liveness lock `<state_dir>/locks/jobs/<job>.lock` ([`rship_state::JobLock`]).
    ///
    /// While the returned lock is held, `rship gc` (even `--all`) and automatic maintenance in
    /// any process leave the job's journal rows alone, and `rship status` shows the job as
    /// running; a `running` job whose lock is free is shown as interrupted. The transfer and
    /// bisync builders take it automatically; call this when driving the engine directly.
    ///
    /// Returns `Ok(None)` when this client keeps no on-disk journal (ephemeral or in-memory
    /// journal), and [`ErrorKind::LockBusy`](rship_core::ErrorKind::LockBusy) when another
    /// process is running the same job.
    #[cfg(feature = "sqlite")]
    pub async fn acquire_job_lock(&self, job_id: &str) -> Result<Option<rship_state::JobLock>> {
        if self.inner.ephemeral || self.inner.memory_journal.is_some() {
            return Ok(None);
        }
        rship_state::JobLock::acquire(&self.inner.paths.state_dir, job_id)
            .await
            .map(Some)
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
        // Callers hold their job's liveness lock (see `acquire_job_lock`) before this runs,
        // so the pass never prunes the rows the job is about to resume from.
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
