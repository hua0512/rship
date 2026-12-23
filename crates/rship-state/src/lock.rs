//! Cross-platform exclusive advisory process lock preventing two `rship`
//! processes from mutating the same destination target concurrently.

use async_trait::async_trait;
use rship_core::clock::{Clock, SystemClock};
use rship_core::notice::{Notice, emit_notice};
use rship_core::state::{InventoryLockGuard, ScopeLocker};
use rship_core::{Error, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime};

use crate::private_fs::create_private_dir_all;

/// Default timeout for waiting on cross-process scope locks (`300s`).
pub const DEFAULT_SCOPE_LOCK_TIMEOUT: Duration = Duration::from_secs(300);

const SCOPE_LOCK_WAIT_NOTICE_AFTER: Duration = Duration::from_millis(1500);

const MAX_SCOPE_LOCKS_SOFT_CAP: usize = 1024;

const MAX_LOCK_ACQUIRE_RETRIES: usize = 8;
/// Extra attempts after finding the lock held. `sweep_stale_locks` briefly locks a stale
/// file before unlinking it; that is not a real holder, so a few short backoffs (about
/// 30 ms in total) let the sweep finish before reporting the lock as busy.
const MAX_BUSY_RETRIES: usize = 4;

/// Maximum consecutive `open()` `PermissionDenied` retries in `acquire_file_async`
/// (guarding transient Windows NTFS delete-pending races with `sweep_stale_locks` while
/// failing fast with the real `Error::io` on permanent read-only directory / ACL errors).
#[cfg(windows)]
const MAX_TRANSIENT_OPEN_DENIED_RETRIES: u32 = 16;

enum TryAcquireInternal {
    Acquired(ProcessLock),
    Busy,
    #[cfg(windows)]
    OpenPermissionDenied(std::io::Error),
}
/// Outcome of a single non-blocking, zero-sleep lock acquisition attempt.
#[must_use]
pub enum TryAcquireOutcome {
    /// Exclusive lock acquired and verified against the live directory entry.
    Acquired(ProcessLock),
    /// Lock is currently held by another process or transiently unlinked/delete-pending.
    Busy,
}

#[must_use]
pub struct ProcessLock {
    _file: File,
    path: PathBuf,
}

impl Drop for ProcessLock {
    /// Unlocks explicitly: closing the file releases the lock only once every copy of it is
    /// closed, and a child process that any thread is starting holds one until it runs its own
    /// program.
    fn drop(&mut self) {
        let _ = self._file.unlock();
    }
}

impl ProcessLock {
    /// Acquire a non-blocking exclusive lock for `scope_key` under `lock_dir`.
    pub fn try_acquire(lock_dir: &Path, scope_key: &str) -> Result<Self> {
        let path = scope_lock_path(lock_dir, scope_key)?;
        Self::try_acquire_file(&path)
    }

    /// Perform a single non-blocking, zero-sleep attempt to acquire an exclusive lock for
    /// `scope_key` under `lock_dir`. Suitable for driving from async polling loops without
    /// blocking executor threads.
    pub fn try_acquire_once(lock_dir: &Path, scope_key: &str) -> Result<TryAcquireOutcome> {
        let path = scope_lock_path(lock_dir, scope_key)?;
        Self::try_acquire_file_once(&path)
    }

    /// Perform a single non-blocking, zero-sleep attempt to acquire an exclusive lock
    /// directly on `path`. Returns [`TryAcquireOutcome::Busy`] when the lock is held by
    /// another process or transiently unlinked mid-probe, and `Err(Error::io(..))` on
    /// filesystem open errors (including `PermissionDenied`). Callers that want bounded
    /// retry on transient Windows delete-pending `PermissionDenied` races should use
    /// [`Self::acquire_file_async`].
    pub fn try_acquire_file_once(path: &Path) -> Result<TryAcquireOutcome> {
        match Self::try_acquire_file_once_internal(path)? {
            TryAcquireInternal::Acquired(lock) => Ok(TryAcquireOutcome::Acquired(lock)),
            TryAcquireInternal::Busy => Ok(TryAcquireOutcome::Busy),
            #[cfg(windows)]
            TryAcquireInternal::OpenPermissionDenied(err) => Err(Error::io(
                format!("open lock file `{}`", path.display()),
                err,
            )),
        }
    }

    /// Like [`Self::try_acquire_file_once`], but reports a transient Windows delete-pending
    /// `PermissionDenied` (a lock file being unlinked by a sweep) as
    /// [`TryAcquireOutcome::Busy`] so polling callers retry instead of failing.
    pub(crate) fn try_acquire_file_once_retrying_delete_pending(
        path: &Path,
    ) -> Result<TryAcquireOutcome> {
        match Self::try_acquire_file_once_internal(path)? {
            TryAcquireInternal::Acquired(lock) => Ok(TryAcquireOutcome::Acquired(lock)),
            TryAcquireInternal::Busy => Ok(TryAcquireOutcome::Busy),
            #[cfg(windows)]
            TryAcquireInternal::OpenPermissionDenied(_) => Ok(TryAcquireOutcome::Busy),
        }
    }

    fn try_acquire_file_once_internal(path: &Path) -> Result<TryAcquireInternal> {
        ensure_lock_parent_dir(path)?;

        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
        {
            Ok(f) => f,
            // On Windows, a stale lock file unlinked by a concurrent `sweep_stale_locks`
            // stays briefly delete-pending until the sweeper drops its handle, surfacing
            // as `PermissionDenied`. Return a distinct transient variant so `acquire_file_async`
            // retries briefly (~300ms) but fails fast on permanent read-only/ACL errors.
            #[cfg(windows)]
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Ok(TryAcquireInternal::OpenPermissionDenied(e));
            }
            Err(e) => return Err(Error::io(format!("open lock file `{}`", path.display()), e)),
        };

        match try_lock_exclusive(&file, path)? {
            LockAttempt::Locked => {}
            LockAttempt::Busy => return Ok(TryAcquireInternal::Busy),
        }

        if verify_locked_file_matches_path(&file, path)? {
            Ok(TryAcquireInternal::Acquired(Self {
                _file: file,
                path: path.to_path_buf(),
            }))
        } else {
            drop(file);
            Ok(TryAcquireInternal::Busy)
        }
    }

    /// Asynchronously acquire an exclusive lock for `scope_key` under `lock_dir` using
    /// zero-sleep [`Self::try_acquire_file_once`] probes and bounded jittered `Clock::sleep`
    /// polling (`5ms..=50ms`). Dropping the returned future cancels immediately without
    /// stranding a blocking thread in `flock`/`LockFileEx`.
    pub async fn acquire_async(
        lock_dir: &Path,
        scope_key: &str,
        clock: &dyn Clock,
        timeout: Duration,
    ) -> Result<Self> {
        // Pure in-memory path computation (`ensure_lock_parent_dir` inside
        // `try_acquire_file_once_internal` creates `lock_dir` lazily on the blocking pool),
        // cutting uncontended acquisitions from 2 `spawn_blocking` hops down to 1.
        let path = scope_lock_file_path(lock_dir, scope_key);
        let (resource, remote) = parse_scope_lock_notice_target(scope_key);
        Self::acquire_file_async_inner(&path, clock, timeout, Some((resource, remote))).await
    }

    /// Asynchronously acquire an exclusive lock directly on `path` with bounded jittered
    /// polling via `clock`, returning [`Error::lock_busy`] if `timeout` elapses first.
    /// Dropping the returned future cancels immediately.
    pub async fn acquire_file_async(
        path: &Path,
        clock: &dyn Clock,
        timeout: Duration,
    ) -> Result<Self> {
        let resource = path.display().to_string();
        Self::acquire_file_async_inner(path, clock, timeout, Some((&resource, None))).await
    }

    async fn acquire_file_async_inner(
        path: &Path,
        clock: &dyn Clock,
        timeout: Duration,
        notice_target: Option<(&str, Option<&str>)>,
    ) -> Result<Self> {
        let start = Instant::now();
        let mut waited = Duration::ZERO;
        let mut attempt = 0u32;
        let mut noticed = false;
        #[cfg(windows)]
        let mut consecutive_open_denied = 0u32;

        loop {
            let p = path.to_path_buf();
            let outcome =
                tokio::task::spawn_blocking(move || Self::try_acquire_file_once_internal(&p))
                    .await
                    .map_err(|e| Error::state_store(format!("async lock probe join: {e}")))??;

            match outcome {
                TryAcquireInternal::Acquired(lock) => return Ok(lock),
                #[cfg(windows)]
                TryAcquireInternal::OpenPermissionDenied(err) => {
                    consecutive_open_denied = consecutive_open_denied.saturating_add(1);
                    if consecutive_open_denied >= MAX_TRANSIENT_OPEN_DENIED_RETRIES {
                        return Err(Error::io(
                            format!("open lock file `{}`", path.display()),
                            err,
                        ));
                    }
                    let elapsed = if clock.is_instant_sleep() {
                        waited
                    } else {
                        start.elapsed().max(waited)
                    };
                    if elapsed >= timeout {
                        return Err(Error::io(
                            format!("open lock file `{}`", path.display()),
                            err,
                        ));
                    }
                    let remaining = timeout.saturating_sub(elapsed);
                    let delay = async_poll_delay_with_jitter(attempt, clock).min(remaining);
                    attempt = attempt.saturating_add(1);
                    clock.sleep(delay).await;
                    waited = waited.saturating_add(delay);
                }
                TryAcquireInternal::Busy => {
                    #[cfg(windows)]
                    {
                        consecutive_open_denied = 0;
                    }
                    let elapsed = if clock.is_instant_sleep() {
                        waited
                    } else {
                        start.elapsed().max(waited)
                    };
                    if !noticed
                        && elapsed >= SCOPE_LOCK_WAIT_NOTICE_AFTER
                        && let Some((resource, remote)) = notice_target
                    {
                        noticed = true;
                        emit_notice(&Notice::LockWait {
                            resource: resource.to_string(),
                            remote: remote.map(str::to_string),
                            waited: elapsed,
                            timeout,
                        });
                    }
                    if elapsed >= timeout {
                        let waited_str = if timeout.as_secs() > 0 && timeout.subsec_millis() == 0 {
                            format!("{}s", timeout.as_secs())
                        } else {
                            format!("{}ms", timeout.as_millis())
                        };
                        return Err(Error::lock_busy(format!(
                            "timed out after {waited_str} waiting for exclusive lock `{}` held by another rship process",
                            path.display()
                        )));
                    }
                    let remaining = timeout.saturating_sub(elapsed);
                    let delay = async_poll_delay_with_jitter(attempt, clock).min(remaining);
                    attempt = attempt.saturating_add(1);
                    clock.sleep(delay).await;
                    waited = waited.saturating_add(delay);
                }
            }
        }
    }

    /// Acquire a blocking exclusive lock for `scope_key` under `lock_dir`, waiting
    /// in the OS kernel until any competing process releases the lock.
    pub fn acquire_blocking(lock_dir: &Path, scope_key: &str) -> Result<Self> {
        let path = scope_lock_path(lock_dir, scope_key)?;
        Self::acquire_file_blocking(&path)
    }

    /// Acquire a non-blocking exclusive lock directly on `lock_path`.
    pub fn try_acquire_file(path: &Path) -> Result<Self> {
        ensure_lock_parent_dir(path)?;

        let mut busy_retries = 0usize;
        for attempt in 0..MAX_LOCK_ACQUIRE_RETRIES + MAX_BUSY_RETRIES {
            let Some(file) = open_lock_file_step(path, attempt)? else {
                continue;
            };

            match try_lock_exclusive(&file, path)? {
                LockAttempt::Locked => {}
                LockAttempt::Busy if busy_retries < MAX_BUSY_RETRIES => {
                    busy_retries += 1;
                    drop(file);
                    backoff_acquire_retry(busy_retries);
                    continue;
                }
                LockAttempt::Busy => return Err(lock_busy_error(path)),
            }

            // Verify our locked handle still points to the live file currently at `path`
            // (guarding against an unlink/replace race with `sweep_stale_locks`).
            if verify_locked_file_matches_path(&file, path)? {
                return Ok(Self {
                    _file: file,
                    path: path.to_path_buf(),
                });
            }

            // Drop the stale handle BEFORE retrying so the OS can finish removing any
            // unlinked/delete-pending entry at `path`.
            drop(file);
            backoff_acquire_retry(attempt);
        }

        Err(Error::lock_busy(format!(
            "lock file `{}` was repeatedly unlinked during acquisition",
            path.display()
        )))
    }

    /// Acquire a blocking exclusive lock directly on `path`, verifying against
    /// concurrent `sweep_stale_locks` unlinks before returning.
    pub fn acquire_file_blocking(path: &Path) -> Result<Self> {
        ensure_lock_parent_dir(path)?;

        for attempt in 0..MAX_LOCK_ACQUIRE_RETRIES {
            let Some(file) = open_lock_file_step(path, attempt)? else {
                continue;
            };

            file.lock()
                .map_err(|e| Error::io(format!("lock file `{}`", path.display()), e))?;

            if verify_locked_file_matches_path(&file, path)? {
                return Ok(Self {
                    _file: file,
                    path: path.to_path_buf(),
                });
            }

            drop(file);
            backoff_acquire_retry(attempt);
        }

        Err(Error::lock_busy(format!(
            "lock file `{}` was repeatedly unlinked during blocking acquisition",
            path.display()
        )))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn file_mut(&mut self) -> &mut File {
        &mut self._file
    }
}

/// Compute the deterministic lock file path `<lock_dir>/<sha256(scope_key)[..24]>.lock`
/// without touching the filesystem.
pub fn scope_lock_file_path(lock_dir: &Path, scope_key: &str) -> PathBuf {
    let mut h = Sha256::new();
    h.update(scope_key.as_bytes());
    let name = format!("{}.lock", &hex::encode(h.finalize())[..24]);
    lock_dir.join(name)
}

fn scope_lock_path(lock_dir: &Path, scope_key: &str) -> Result<PathBuf> {
    create_private_dir_all(lock_dir)
        .map_err(|e| Error::io(format!("create lock dir `{}`", lock_dir.display()), e))?;
    Ok(scope_lock_file_path(lock_dir, scope_key))
}

type LocalScopeLockMap = Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>;

/// Holds the cross-process OS file lock (released first) and the in-process async mutex
/// guard (released second so woken intra-process tasks immediately see the OS lock free).
struct FileScopeGuard {
    _process_lock: ProcessLock,
    _local_guard: tokio::sync::OwnedMutexGuard<()>,
}

/// Lock-only, SQLite-free cross-process [`ScopeLocker`] using `<state_dir>/locks/`.
///
/// The locks directory is created lazily on the first lock acquisition (never in
/// [`Self::new`]). Uses the same [`ProcessLock`] file hashing and in-process `Weak`
/// mutex map as [`crate::StateActor`], so processes using different metadata cache modes
/// (`auto` vs `sparse`/`off`) or different `rship` versions serialize on the exact same
/// lock files.
#[derive(Clone)]
pub struct FileScopeLocker {
    locks_dir: PathBuf,
    local_locks: Arc<LocalScopeLockMap>,
    clock: Arc<dyn Clock>,
    timeout: Duration,
}

impl FileScopeLocker {
    /// Create a [`FileScopeLocker`] rooted at `<state_dir>/locks/` without creating any
    /// directories or opening SQLite.
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        Self {
            locks_dir: state_dir.as_ref().join("locks"),
            local_locks: Arc::new(Mutex::new(HashMap::new())),
            clock: SystemClock::shared(),
            timeout: DEFAULT_SCOPE_LOCK_TIMEOUT,
        }
    }

    /// Inject a custom [`Clock`] (e.g. `VirtualClock` in tests) for bounded async polling.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Override the maximum wait duration before [`ScopeLocker::acquire`] returns
    /// `ErrorKind::LockBusy` (default: [`DEFAULT_SCOPE_LOCK_TIMEOUT`] = `300s`).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Return the `<state_dir>/locks` directory used by this locker.
    pub fn locks_dir(&self) -> &Path {
        &self.locks_dir
    }

    /// Compute the exact on-disk `.lock` file path for logical `key` without creating files.
    pub fn lock_file_path(&self, key: &str) -> PathBuf {
        scope_lock_file_path(&self.locks_dir, key)
    }

    fn local_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.local_locks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(key).and_then(Weak::upgrade) {
            return existing;
        }
        if map.len() >= MAX_SCOPE_LOCKS_SOFT_CAP {
            map.retain(|_, weak| weak.strong_count() > 0);
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        map.insert(key.to_string(), Arc::downgrade(&lock));
        lock
    }
}

#[async_trait]
impl ScopeLocker for FileScopeLocker {
    async fn acquire(&self, key: &str) -> Result<InventoryLockGuard> {
        // Serialize intra-process callers asynchronously first so waiting tasks never pin
        // Tokio blocking threads before acquiring the OS file lock.
        let local_guard = self.local_lock(key).lock_owned().await;
        let process_lock =
            ProcessLock::acquire_async(&self.locks_dir, key, self.clock.as_ref(), self.timeout)
                .await
                .map_err(|e| {
                    if e.is_lock_busy() {
                        format_scope_lock_timeout_error(self.timeout, key)
                    } else {
                        e
                    }
                })?;
        Ok(Box::new(FileScopeGuard {
            _process_lock: process_lock,
            _local_guard: local_guard,
        }))
    }

    async fn try_acquire(&self, key: &str) -> Result<Option<InventoryLockGuard>> {
        let Ok(local_guard) = self.local_lock(key).try_lock_owned() else {
            return Ok(None);
        };
        let dir = self.locks_dir.clone();
        let lock_key = key.to_string();
        let outcome =
            tokio::task::spawn_blocking(move || ProcessLock::try_acquire_once(&dir, &lock_key))
                .await
                .map_err(|e| Error::state_store(format!("try scope lock probe join: {e}")))??;
        match outcome {
            TryAcquireOutcome::Acquired(process_lock) => Ok(Some(Box::new(FileScopeGuard {
                _process_lock: process_lock,
                _local_guard: local_guard,
            }))),
            TryAcquireOutcome::Busy => Ok(None),
        }
    }
}

fn parse_scope_lock_notice_target(key: &str) -> (&str, Option<&str>) {
    let mut parts = key.splitn(7, "::");
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some("inventory"), Some(remote), Some(_), Some(_), Some(_), Some(_), Some(purpose)) => {
            (purpose, Some(remote))
        }
        _ => (key, None),
    }
}

fn format_scope_lock_timeout_error(timeout: Duration, key: &str) -> Error {
    let waited = if timeout.as_secs() > 0 && timeout.subsec_millis() == 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    };
    let mut parts = key.splitn(7, "::");
    let resource = match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some("inventory"), Some(remote), Some(_), Some(_), Some(_), Some(_), Some(purpose)) => {
            if let Some(prefix) = purpose.strip_prefix("mkdir:") {
                format!("folder-creation lock for `{prefix}` on remote `{remote}`")
            } else {
                format!("`{purpose}` lock for remote `{remote}`")
            }
        }
        _ => format!("scope lock `{key}`"),
    };
    Error::lock_busy(format!(
        "timed out after {waited} waiting for the {resource} held by another rship process"
    ))
}

fn ensure_lock_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        create_private_dir_all(parent)
            .map_err(|e| Error::io(format!("create lock dir `{}`", parent.display()), e))?;
    }
    Ok(())
}

/// Open `path` for exclusive locking, returning `Ok(None)` when a transient Windows
/// delete-pending `PermissionDenied` should be retried on the next loop iteration.
#[cfg_attr(not(windows), allow(unused_variables))]
fn open_lock_file_step(path: &Path, attempt: usize) -> Result<Option<File>> {
    match OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
    {
        Ok(f) => Ok(Some(f)),
        // On Windows, a stale lock file unlinked by a concurrent `sweep_stale_locks`
        // stays briefly delete-pending until the sweeper drops its handle, during
        // which `CreateFileW` returns `ERROR_ACCESS_DENIED` (`PermissionDenied`).
        #[cfg(windows)]
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                && attempt + 1 < MAX_LOCK_ACQUIRE_RETRIES =>
        {
            backoff_acquire_retry(attempt);
            Ok(None)
        }
        Err(e) => Err(Error::io(format!("open lock file `{}`", path.display()), e)),
    }
}

/// Count unlocked `.lock` files under `lock_dir` whose modification time is older than
/// `max_age`, without modifying or unlinking any file (for `--dry-run` preview).
pub fn count_stale_locks(lock_dir: &Path, max_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(lock_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut stale = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("lock") {
            continue;
        }
        if !max_age.is_zero()
            && let Ok(meta) = entry.metadata()
            && let Ok(modified) = meta.modified()
            && let Ok(age) = now.duration_since(modified)
            && age < max_age
        {
            continue;
        }
        let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) else {
            continue;
        };
        if file.try_lock().is_ok() {
            stale += 1;
        }
        drop(file);
    }
    stale
}

/// Remove unlocked `.lock` files under `lock_dir` whose modification time is older
/// than `max_age` (prevents unbounded inode accumulation from one-off lock scopes).
pub fn sweep_stale_locks(lock_dir: &Path, max_age: Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(lock_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut swept = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("lock") {
            continue;
        }
        if !max_age.is_zero()
            && let Ok(meta) = entry.metadata()
            && let Ok(modified) = meta.modified()
            && let Ok(age) = now.duration_since(modified)
            && age < max_age
        {
            continue;
        }
        // Open existing file only (`create(false)`) so racing sweepers never recreate
        // a lock file that another sweeper just unlinked.
        let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) else {
            continue;
        };
        if file.try_lock().is_err() {
            continue;
        }
        // Verify our locked handle still refers to the live directory entry before unlinking.
        if !matches!(verify_locked_file_matches_path(&file, &path), Ok(true)) {
            continue;
        }
        // Unlink WHILE STILL HOLDING the exclusive lock so no other process can acquire
        // this file and have its lock file unlinked out from under it.
        if std::fs::remove_file(&path).is_ok() {
            swept += 1;
        }
        drop(file);
    }
    swept
}

fn lock_tree_dirs(locks_dir: &Path) -> [PathBuf; 3] {
    [
        locks_dir.to_path_buf(),
        locks_dir.join(crate::liveness::JOB_LOCKS_SUBDIR),
        locks_dir.join(crate::liveness::BASELINE_LEASES_SUBDIR),
    ]
}

/// [`sweep_stale_locks`] over `<state_dir>/locks/` and its job-lock and baseline-lease
/// subdirectories (see [`crate::liveness`]).
pub fn sweep_stale_lock_tree(locks_dir: &Path, max_age: Duration) -> usize {
    lock_tree_dirs(locks_dir)
        .iter()
        .map(|dir| sweep_stale_locks(dir, max_age))
        .sum()
}

/// [`count_stale_locks`] over the same directories as [`sweep_stale_lock_tree`].
pub fn count_stale_lock_tree(locks_dir: &Path, max_age: Duration) -> usize {
    lock_tree_dirs(locks_dir)
        .iter()
        .map(|dir| count_stale_locks(dir, max_age))
        .sum()
}

fn backoff_acquire_retry(attempt: usize) {
    if attempt == 0 {
        std::thread::yield_now();
    } else {
        let ms = (1u64 << attempt.min(4)).min(15);
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Bounded jittered poll interval (`5ms..=50ms`) for async lock acquisition.
///
/// Uses bounded-jitter polling to stay gentle on CPU and filesystem metadata while
/// spreading out competing probes; there is no FIFO fairness guarantee across processes.
fn async_poll_delay_with_jitter(attempt: u32, clock: &dyn Clock) -> Duration {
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
    let jitter_ms = (mix >> 32) % 11; // 0..=10ms -> total 5..=50ms
    Duration::from_millis((base_ms + jitter_ms).min(50))
}

#[cfg(unix)]
pub(crate) fn verify_locked_file_matches_path(file: &File, path: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let fd_meta = file
        .metadata()
        .map_err(|e| Error::io(format!("stat open lock fd `{}`", path.display()), e))?;
    let path_meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(Error::io(format!("stat lock path `{}`", path.display()), e));
        }
    };
    Ok(fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino())
}

#[cfg(windows)]
pub(crate) fn verify_locked_file_matches_path(file: &File, path: &Path) -> Result<bool> {
    use std::os::windows::fs::MetadataExt;
    let fd_meta = file
        .metadata()
        .map_err(|e| Error::io(format!("stat open lock handle `{}`", path.display()), e))?;
    let path_meta = match std::fs::metadata(path) {
        Ok(m) => m,
        // On Windows NTFS, a file unlinked while open enters delete-pending state,
        // surfacing as `PermissionDenied` or `NotFound`.
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(false);
        }
        Err(e) => {
            return Err(Error::io(format!("stat lock path `{}`", path.display()), e));
        }
    };
    if fd_meta.creation_time() != path_meta.creation_time() {
        return Ok(false);
    }
    // Probe-open the path: a delete-pending entry fails immediately with `PermissionDenied`,
    // and if `path` was replaced by a different unlocked file within the same timestamp tick,
    // `probe.try_lock()` would succeed instead of returning `WouldBlock` against `file`'s lock.
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(probe) => {
            let probe_meta = probe
                .metadata()
                .map_err(|e| Error::io(format!("stat lock probe `{}`", path.display()), e))?;
            if fd_meta.creation_time() != probe_meta.creation_time() {
                return Ok(false);
            }
            match probe.try_lock() {
                Err(std::fs::TryLockError::WouldBlock) => Ok(true),
                Ok(()) => Ok(false),
                Err(std::fs::TryLockError::Error(e)) => Err(Error::io(
                    format!("verify lock probe `{}`", path.display()),
                    e,
                )),
            }
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(Error::io(
            format!("verify lock path `{}`", path.display()),
            e,
        )),
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn verify_locked_file_matches_path(_file: &File, path: &Path) -> Result<bool> {
    Ok(path.exists())
}

enum LockAttempt {
    Locked,
    Busy,
}

fn try_lock_exclusive(file: &File, path: &Path) -> Result<LockAttempt> {
    match file.try_lock() {
        Ok(()) => Ok(LockAttempt::Locked),
        Err(std::fs::TryLockError::WouldBlock) => Ok(LockAttempt::Busy),
        Err(std::fs::TryLockError::Error(err)) => Err(Error::io(
            format!("acquire exclusive lock `{}`", path.display()),
            err,
        )),
    }
}

fn lock_busy_error(path: &Path) -> Error {
    Error::lock_busy(format!(
        "another rship process already holds exclusive lock `{}`",
        path.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn exclusive_lock_blocks_second_holder_and_releases_on_drop() {
        let dir = TempDir::new().unwrap();
        let lock1 = ProcessLock::try_acquire(dir.path(), "dst://bucket/prefix").unwrap();
        assert!(ProcessLock::try_acquire(dir.path(), "dst://bucket/prefix").is_err());
        drop(lock1);
        let _lock2 = ProcessLock::try_acquire(dir.path(), "dst://bucket/prefix").unwrap();
    }

    /// A child process that is being started holds copies of every open file until it runs its
    /// own program. Such a copy must not keep a lock its owner has already given up.
    #[test]
    fn dropping_a_lock_releases_it_while_a_copy_of_its_file_is_open() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("copied.lock");
        let lock = ProcessLock::try_acquire_file(&path).unwrap();
        let copy = lock._file.try_clone().unwrap();
        drop(lock);
        let _again = ProcessLock::try_acquire_file(&path).unwrap();
        drop(copy);
    }

    // Unlinking a file that another handle has open is a Unix-only move.
    #[cfg(unix)]
    #[test]
    fn d9_acquire_waits_out_a_sweeper_briefly_holding_a_stale_lock() {
        use std::sync::mpsc;

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("stale.lock");
        std::fs::write(&path, b"").unwrap();
        let (locked_tx, locked_rx) = mpsc::channel();
        let sweeper_path = path.clone();
        // What `sweep_stale_locks` does: lock the stale file, unlink it, then release.
        let sweeper = std::thread::spawn(move || {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&sweeper_path)
                .unwrap();
            file.try_lock().unwrap();
            locked_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(5));
            std::fs::remove_file(&sweeper_path).unwrap();
            drop(file);
        });
        locked_rx.recv().unwrap();
        let lock = ProcessLock::try_acquire_file(&path)
            .expect("a sweeper's momentary lock on a stale file is not a real holder");
        sweeper.join().unwrap();
        assert!(
            path.exists(),
            "the acquired lock file must be the live entry"
        );
        assert!(ProcessLock::try_acquire_file(&path).is_err());
        drop(lock);
    }

    #[test]
    fn d9_sweep_stale_locks_never_allows_dual_holders_under_contention() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = TempDir::new().unwrap();
        let lock_dir = Arc::new(dir.path().to_path_buf());
        let stop = Arc::new(AtomicBool::new(false));
        let active_holders = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let acquisitions = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..4 {
            let d = lock_dir.clone();
            let s = stop.clone();
            let active = active_holders.clone();
            let max_c = max_concurrent.clone();
            let acq = acquisitions.clone();
            handles.push(std::thread::spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    if let Ok(lock) = ProcessLock::try_acquire(&d, "contended-scope") {
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_c.fetch_max(cur, Ordering::SeqCst);
                        acq.fetch_add(1, Ordering::Relaxed);
                        std::thread::yield_now();
                        active.fetch_sub(1, Ordering::SeqCst);
                        drop(lock);
                    } else {
                        std::thread::yield_now();
                    }
                }
            }));
        }

        for _ in 0..2 {
            let d = lock_dir.clone();
            let s = stop.clone();
            handles.push(std::thread::spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    let _ = sweep_stale_locks(&d, Duration::ZERO);
                    std::thread::yield_now();
                }
            }));
        }

        std::thread::sleep(Duration::from_millis(500));
        stop.store(true, Ordering::Relaxed);
        for h in handles {
            h.join().unwrap();
        }

        assert!(
            acquisitions.load(Ordering::Relaxed) > 0,
            "workers should have acquired the lock at least once"
        );
        assert_eq!(
            max_concurrent.load(Ordering::SeqCst),
            1,
            "sweep_stale_locks race allowed multiple simultaneous lock holders!"
        );
    }

    #[test]
    fn d9_sweep_stale_locks_keeps_active_lock_and_sweeps_stale_lock() {
        let dir = TempDir::new().unwrap();
        let active = ProcessLock::try_acquire(dir.path(), "active-scope").unwrap();
        let stale = ProcessLock::try_acquire(dir.path(), "stale-scope").unwrap();
        let stale_path = stale.path().to_path_buf();
        let active_path = active.path().to_path_buf();
        drop(stale);

        let swept = sweep_stale_locks(dir.path(), Duration::ZERO);
        assert_eq!(swept, 1, "only the unlocked stale lock should be swept");
        assert!(!stale_path.exists(), "stale lock file must be removed");
        assert!(active_path.exists(), "active lock file must NOT be removed");
        assert!(
            ProcessLock::try_acquire(dir.path(), "active-scope").is_err(),
            "active lock must still block a second holder after sweep"
        );
        drop(active);
    }

    #[test]
    fn d9_unlink_while_locked_and_probe_os_delete_behavior() {
        // Test what happens when a lock file is unlinked while another holder holds it,
        // and verify `try_acquire_file` on a replaced/unlinked lock file still guarantees
        // mutual exclusion on the live path.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("race.lock");

        let lock1 = ProcessLock::try_acquire_file(&path).unwrap();
        // Unlink while locked (this is what the fixed sweeper does before drop).
        let rm_res = std::fs::remove_file(&path);
        assert!(
            rm_res.is_ok(),
            "remove_file while holding exclusive lock should succeed: {rm_res:?}"
        );
        // While `lock1` is still open after `remove_file`:
        // - On Unix: `path` no longer exists and a new `try_acquire_file` creates a new inode.
        // - On Windows: `path` is delete-pending until `lock1` drops; once `lock1` drops,
        //   `path` disappears cleanly and a new `try_acquire_file` succeeds on a live file.
        drop(lock1);
        assert!(
            !path.exists(),
            "lock file must be gone once the sweeping holder drops its lock"
        );
        let lock2 = ProcessLock::try_acquire_file(&path).unwrap();
        assert!(path.exists());
        assert!(ProcessLock::try_acquire_file(&path).is_err());
        drop(lock2);
    }

    #[test]
    fn d9_verify_locked_file_detects_unlinked_and_replaced_handles() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("verify.lock");

        let file1 = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        file1.try_lock().unwrap();

        assert!(
            verify_locked_file_matches_path(&file1, &path).unwrap(),
            "live locked handle must match its path"
        );

        // Unlink the file while holding `file1` locked.
        std::fs::remove_file(&path).unwrap();
        assert!(
            !verify_locked_file_matches_path(&file1, &path).unwrap(),
            "unlinked/delete-pending lock handle must NOT match path"
        );

        #[cfg(unix)]
        {
            // On Unix, creating a new file at `path` gives a distinct inode; `file1` must
            // still fail the `(dev, ino)` check while `try_acquire_file` locks the live path.
            let lock2 = ProcessLock::try_acquire_file(&path).unwrap();
            assert!(
                !verify_locked_file_matches_path(&file1, &path).unwrap(),
                "stale handle pointing to unlinked inode must fail inode check against new file"
            );
            assert!(ProcessLock::try_acquire_file(&path).is_err());
            drop(lock2);
        }

        drop(file1);
    }

    #[test]
    fn d9_try_acquire_retries_cleanly_across_concurrent_unlink() {
        use std::sync::{Arc, Barrier};

        let dir = TempDir::new().unwrap();
        let path = Arc::new(dir.path().join("retry_unlink.lock"));
        let barrier = Arc::new(Barrier::new(2));

        let holder_path = path.clone();
        let holder_barrier = barrier.clone();
        let holder = std::thread::spawn(move || {
            let lock = ProcessLock::try_acquire_file(&holder_path).unwrap();
            std::fs::remove_file(&*holder_path).unwrap();
            // Release the contender right while `lock` is still held & unlinked/delete-pending.
            holder_barrier.wait();
            std::thread::sleep(Duration::from_millis(10));
            drop(lock);
        });

        barrier.wait();
        let lock2 = ProcessLock::try_acquire_file(&path)
            .expect("try_acquire_file must retry cleanly onto the live path after unlink");
        holder.join().unwrap();

        assert!(path.exists());
        assert!(
            ProcessLock::try_acquire_file(&path).is_err(),
            "acquired lock after retry must enforce mutual exclusion"
        );
        drop(lock2);
    }

    #[test]
    fn d9_acquire_blocking_serializes_concurrent_holders_and_sweep() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = TempDir::new().unwrap();
        let dir_path = Arc::new(dir.path().to_path_buf());
        let active_holders = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let completed = Arc::new(AtomicUsize::new(0));

        let mut threads = Vec::new();
        for _ in 0..4 {
            let d = dir_path.clone();
            let active = active_holders.clone();
            let max_c = max_concurrent.clone();
            let done = completed.clone();
            threads.push(std::thread::spawn(move || {
                for _ in 0..15 {
                    let guard = ProcessLock::acquire_blocking(&d, "blocking-scope").unwrap();
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_c.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(2));
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(guard);
                    done.fetch_add(1, Ordering::SeqCst);
                }
            }));
        }

        let sweeper = {
            let d = dir_path.clone();
            let s = stop.clone();
            std::thread::spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    let _ = sweep_stale_locks(&d, Duration::ZERO);
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
        };

        for t in threads {
            t.join().unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        sweeper.join().unwrap();

        assert_eq!(completed.load(Ordering::SeqCst), 60);
        assert_eq!(
            max_concurrent.load(Ordering::SeqCst),
            1,
            "acquire_blocking must never allow simultaneous lock holders even under sweep_stale_locks"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn phase1_acquire_async_cancels_on_drop_and_respects_virtual_clock_timeout() {
        use rship_core::ErrorKind;
        use rship_core::clock::{SystemClock, VirtualClock};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("async-cancel.lock");

        // 1. Hold lock: zero-sleep `try_acquire_file_once` returns `Busy` immediately.
        let holder = match ProcessLock::try_acquire_file_once(&path).unwrap() {
            TryAcquireOutcome::Acquired(g) => g,
            TryAcquireOutcome::Busy => panic!("fresh lock must acquire immediately"),
        };
        assert!(matches!(
            ProcessLock::try_acquire_file_once(&path).unwrap(),
            TryAcquireOutcome::Busy
        ));

        // 2. VirtualClock instant-sleep reaches timeout deterministically without hanging.
        let vclock = VirtualClock::new_instant_sleep(1_700_000_000);
        let err = ProcessLock::acquire_file_async(&path, &vclock, Duration::from_millis(120))
            .await
            .err()
            .expect("contended async lock must time out");
        assert_eq!(err.kind, ErrorKind::LockBusy);

        // 3. Dropping an awaiting `acquire_file_async` future cancels cleanly within milliseconds
        //    and never strands or corrupts subsequent acquisitions once the holder releases.
        let sys_clock = SystemClock::shared();
        let wait_fut =
            ProcessLock::acquire_file_async(&path, sys_clock.as_ref(), Duration::from_secs(30));
        let cancel_res = tokio::time::timeout(Duration::from_millis(40), wait_fut).await;
        assert!(
            cancel_res.is_err(),
            "future must be dropped cleanly on timeout/cancel"
        );

        drop(holder);
        let reacquired =
            ProcessLock::acquire_file_async(&path, sys_clock.as_ref(), Duration::from_secs(5))
                .await
                .expect("lock must become immediately acquirable after holder release");
        drop(reacquired);

        // 4. Concurrent async tasks + background `sweep_stale_locks` serialize with max_concurrent == 1.
        let dir_path = Arc::new(dir.path().to_path_buf());
        let active = Arc::new(AtomicUsize::new(0));
        let max_c = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let sweeper = {
            let d = dir_path.clone();
            let s = stop.clone();
            std::thread::spawn(move || {
                while !s.load(Ordering::Relaxed) {
                    let _ = sweep_stale_locks(&d, Duration::ZERO);
                    std::thread::yield_now();
                }
            })
        };

        let mut tasks = Vec::new();
        for _ in 0..4 {
            let d = dir_path.clone();
            let active = active.clone();
            let max_c = max_c.clone();
            let clock = SystemClock::shared();
            tasks.push(tokio::spawn(async move {
                for _ in 0..10 {
                    let guard = ProcessLock::acquire_async(
                        &d,
                        "async-scope",
                        clock.as_ref(),
                        Duration::from_secs(10),
                    )
                    .await
                    .unwrap();
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_c.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    drop(guard);
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        stop.store(true, Ordering::Relaxed);
        sweeper.join().unwrap();
        assert_eq!(max_c.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn phase2_file_scope_locker_lazy_dir_byte_identical_path_and_state_actor_cross_exclusion()
    {
        use rship_core::ErrorKind;
        use rship_core::clock::VirtualClock;
        use rship_core::state::{
            DeltaInventoryStore, DeltaScope, InProcessScopeLocker, ScopeLocker,
            delta_scope_lock_key,
        };

        let parent = TempDir::new().unwrap();
        let state_dir = parent.path().join("lazy-state");
        let locker_a = FileScopeLocker::new(&state_dir);

        // 1. Constructing FileScopeLocker must create ZERO directories and ZERO SQLite files.
        assert!(!state_dir.exists());
        assert!(!locker_a.locks_dir().exists());

        // 2. Lock file path must be byte-identical to the legacy SHA-256 format used by StateActor.
        let scope = DeltaScope::new("gd-prod", "alice@example.com", "root", "root")
            .with_view_flags("shared_with_me");
        for purpose in ["sync", "mkdir:records/2026/12/03"] {
            let key = delta_scope_lock_key(&scope, purpose);
            let legacy_key = format!(
                "inventory::{}::{}::{}::{}::{}::{}",
                scope.remote_name,
                scope.principal,
                scope.corpus_id,
                scope.root_id,
                scope.view_flags,
                purpose
            );
            assert_eq!(key, legacy_key);
            let mut h = Sha256::new();
            h.update(legacy_key.as_bytes());
            let expected_path = state_dir
                .join("locks")
                .join(format!("{}.lock", &hex::encode(h.finalize())[..24]));
            assert_eq!(locker_a.lock_file_path(&key), expected_path);
        }

        // 3. First lock lazily creates `<state_dir>/locks/` ONLY (never journal.db / inventory/).
        let mkdir_key = delta_scope_lock_key(&scope, "mkdir:records/2026");
        let guard_a = locker_a
            .try_acquire(&mkdir_key)
            .await
            .unwrap()
            .expect("uncontended FileScopeLocker::try_acquire must succeed");
        assert!(locker_a.locks_dir().is_dir());
        assert!(!state_dir.join("journal.db").exists());
        assert!(!state_dir.join("inventory").exists());
        assert!(locker_a.lock_file_path(&mkdir_key).is_file());

        // 4. Independent FileScopeLocker on the same state_dir is excluded immediately, and
        //    its `acquire` respects 300s default timeout (via VirtualClock) and names resource.
        let vclock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let locker_b = FileScopeLocker::new(&state_dir).with_clock(vclock.clone());
        assert!(
            tokio::time::timeout(Duration::from_secs(10), locker_b.try_acquire(&mkdir_key))
                .await
                .expect("try_acquire must not block")
                .unwrap()
                .is_none(),
            "independent FileScopeLocker must see held lock as busy"
        );
        let start_ns = vclock.now_unix_nanos();
        let timeout_err = locker_b
            .acquire(&mkdir_key)
            .await
            .err()
            .expect("contended acquire must time out");
        assert_eq!(timeout_err.kind, ErrorKind::LockBusy);
        assert_eq!((vclock.now_unix_nanos() - start_ns) / 1_000_000, 300_000);
        assert!(
            timeout_err.message().contains("300s")
                && timeout_err.message().contains("records/2026")
                && timeout_err.message().contains("gd-prod"),
            "timeout message must name resource: {}",
            timeout_err.message()
        );

        // 5. StateActor and FileScopeLocker serialize on the exact same OS lock file!
        let actor = crate::StateActor::open(&state_dir).unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(10),
                actor.try_acquire_scope_lock(&scope, "mkdir:records/2026"),
            )
            .await
            .expect("StateActor::try_acquire_scope_lock must not block")
            .unwrap()
            .is_none(),
            "FileScopeLocker guard must exclude StateActor on the same logical key"
        );
        drop(guard_a);

        // Reverse direction: StateActor::acquire_scope_lock excludes FileScopeLocker::try_acquire!
        let actor_guard = actor
            .acquire_scope_lock(&scope, "sync")
            .await
            .unwrap()
            .expect("StateActor must acquire sync lock");
        let sync_key = delta_scope_lock_key(&scope, "sync");
        assert!(
            tokio::time::timeout(Duration::from_secs(10), locker_b.try_acquire(&sync_key))
                .await
                .expect("FileScopeLocker::try_acquire must not block")
                .unwrap()
                .is_none(),
            "StateActor lock must exclude FileScopeLocker on the same logical key"
        );

        // Cancellation: dropping a waiting `FileScopeLocker::acquire` future cancels cleanly.
        let waiter_real = FileScopeLocker::new(&state_dir);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), waiter_real.acquire(&sync_key))
                .await
                .is_err(),
            "waiting FileScopeLocker::acquire must cancel cleanly when dropped"
        );
        drop(actor_guard);
        let reacquired =
            tokio::time::timeout(Duration::from_secs(10), waiter_real.acquire(&sync_key))
                .await
                .expect("lock must be acquirable after release")
                .unwrap();
        drop(reacquired);
        actor.shutdown().await.unwrap();

        // 6. InProcessScopeLocker serializes within a process cleanly.
        let mem_locker = InProcessScopeLocker::new();
        let mg = mem_locker.try_acquire("k1").await.unwrap().unwrap();
        assert!(mem_locker.try_acquire("k1").await.unwrap().is_none());
        drop(mg);
        assert!(mem_locker.try_acquire("k1").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn phase3_r12_scope_lock_wait_emits_lock_wait_notice() {
        use rship_core::clock::VirtualClock;
        use rship_core::notice::{Notice, clear_notice_hook, set_notice_hook};
        use rship_core::state::{DeltaScope, delta_scope_lock_key};

        let dir = TempDir::new().unwrap();
        let scope = DeltaScope::new("gdrive", "alice@example.com", "root", "root");
        let key = delta_scope_lock_key(&scope, "mkdir:2026-12-03");

        let holder = FileScopeLocker::new(dir.path());
        let _guard = holder
            .try_acquire(&key)
            .await
            .unwrap()
            .expect("holder must acquire lock");

        let captured: Arc<Mutex<Vec<Notice>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_c = Arc::clone(&captured);
        set_notice_hook(Arc::new(move |n| {
            // Only this test's wait: `cargo test` runs other lock tests in parallel.
            if matches!(n, Notice::LockWait { resource, .. } if resource == "mkdir:2026-12-03") {
                cap_c.lock().unwrap().push(n.clone());
            }
        }));

        let vclock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let waiter = FileScopeLocker::new(dir.path())
            .with_clock(vclock)
            .with_timeout(Duration::from_secs(5));
        let err = waiter
            .acquire(&key)
            .await
            .err()
            .expect("contended scope lock must time out");
        clear_notice_hook();

        assert_eq!(err.kind, rship_core::ErrorKind::LockBusy);
        let notices = captured.lock().unwrap();
        assert_eq!(
            notices.len(),
            1,
            "scope lock wait >1.5s must emit exactly one LockWait notice"
        );
        match &notices[0] {
            Notice::LockWait {
                resource,
                remote,
                waited,
                timeout,
            } => {
                assert_eq!(resource, "mkdir:2026-12-03");
                assert_eq!(remote.as_deref(), Some("gdrive"));
                assert!(*waited >= Duration::from_millis(1500));
                assert_eq!(*timeout, Duration::from_secs(5));
            }
            other => panic!("unexpected notice: {other:?}"),
        }
    }

    #[test]
    fn phase3_r16_try_acquire_file_once_returns_io_error_on_permission_denied() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("readonly.lock");
        std::fs::write(&path, b"").unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).unwrap();

        // Only assert when the OS enforces the read-only bit (e.g. non-root Unix & Windows).
        let os_enforces = matches!(
            OpenOptions::new().read(true).write(true).open(&path),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
        );
        if os_enforces {
            let res = ProcessLock::try_acquire_file_once(&path);
            let err = match res {
                Ok(TryAcquireOutcome::Busy) => {
                    panic!("open PermissionDenied must return Err(Error::io), never Busy")
                }
                Ok(TryAcquireOutcome::Acquired(_)) => {
                    panic!("read-only lock file should not be acquirable")
                }
                Err(e) => e,
            };
            assert_eq!(err.kind, rship_core::ErrorKind::PermissionDenied);
        }

        // Restore writable permissions so TempDir cleans up cleanly on all OSes.
        let mut restore = std::fs::metadata(&path).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        restore.set_readonly(false);
        let _ = std::fs::set_permissions(&path, restore);
    }
}
