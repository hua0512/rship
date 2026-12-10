//! Lazy per-run ephemeral scratch directory (`LazyRunDir`) and race-free stale-run sweeper.

use rship_core::{Error, Result};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime};

use crate::lock::ProcessLock;
use crate::private_fs::create_private_dir_all;

const SWEEP_MIN_AGE: Duration = Duration::from_secs(10);
/// Default minimum directory age before sweeping an unlocked `run-*` directory.
pub const DEFAULT_RUN_SWEEP_MIN_AGE: Duration = SWEEP_MIN_AGE;
/// Marker file rship writes into every runs directory it owns. The sweepers only ever touch
/// a directory that carries it (or `<state_dir>/runs`, rship's own layout).
pub const RUNS_DIR_MARKER: &str = ".rship-runs";
/// Subdirectory rship creates (and owns) inside a caller-supplied scratch directory such as
/// the SDK's `ClientBuilder::ephemeral_index_dir`, so it never sweeps the caller's own files.
pub const DEDICATED_RUNS_SUBDIR: &str = "rship-runs";
/// Minimum age before a loose legacy `sync-*.db` file (written by pre-`run-*` versions) is
/// swept; an old-version process may still be using a younger one.
const LEGACY_SYNC_DB_MIN_AGE: Duration = Duration::from_secs(24 * 3600);
const RUNS_DIR_MARKER_TEXT: &[u8] =
    b"rship scratch directory: rship may delete stale run-* entries here.\n";
const GC_LOCK_MAX_ATTEMPTS: u32 = 40;
const GC_LOCK_RETRY_DELAY: Duration = Duration::from_millis(25);

fn sanitize_job_id(job_id: &str) -> String {
    job_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Run a synchronous filesystem/lock operation without stalling a Tokio multi-thread worker
/// pool. Falls back directly on `current_thread` runtimes or non-Tokio threads where
/// `block_in_place` is unsupported.
pub(super) fn run_blocking_fs<T>(f: impl FnOnce() -> T) -> T {
    if let Ok(handle) = tokio::runtime::Handle::try_current()
        && handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    {
        return tokio::task::block_in_place(f);
    }
    f()
}

/// Ensure the configured `SQLITE_TMPDIR` directory exists lazily right before opening
/// any spilled SQLite database or running `VACUUM` (zero syscalls on read-only CLI commands
/// or small runs; re-creates cleanly if removed under a long-running daemon). Directories it
/// creates are owner-only on Unix (the CLI points it at `<state_dir>/runs/sqlite-tmp`).
pub(crate) fn ensure_sqlite_tmpdir_exists() {
    if let Some(dir) = std::env::var_os("SQLITE_TMPDIR") {
        let p = PathBuf::from(dir);
        if !p.as_os_str().is_empty() && !p.is_dir() {
            let _ = create_private_dir_all(&p);
        }
    }
}

enum InitAttempt {
    Ready(PathBuf),
    GcLockContended(Error),
}

struct InitializedRunDir {
    dir: PathBuf,
    run_lock: Option<ProcessLock>,
}

impl Drop for InitializedRunDir {
    fn drop(&mut self) {
        run_blocking_fs(|| {
            // Release the `.run.lock` handle BEFORE removing the directory (Windows requirement).
            let _ = self.run_lock.take();
            let _ = std::fs::remove_dir_all(&self.dir);
        });
    }
}

struct LazyRunDirInner {
    runs_dir: PathBuf,
    /// Caller-owned parent of `runs_dir` (see [`LazyRunDir::in_shared_dir`]): created with
    /// default permissions if missing, never made owner-only.
    shared_parent: Option<PathBuf>,
    safe_id: String,
    init_done: AtomicBool,
    initialized: StdMutex<Option<InitializedRunDir>>,
}

impl LazyRunDirInner {
    fn planned_path(&self) -> PathBuf {
        self.runs_dir.join(format!("run-{}", self.safe_id))
    }

    /// Perform a single non-blocking attempt to materialize `<runs_dir>/run-<job_id>/` and
    /// acquire `.run.lock` under `.gc.lock`. Never sleeps internally so async callers can
    /// retry with `tokio::time::sleep` instead of blocking a thread.
    fn try_init_once(&self) -> Result<InitAttempt> {
        if self.init_done.load(Ordering::Acquire) {
            return Ok(InitAttempt::Ready(self.planned_path()));
        }

        let mut guard = self.initialized.lock().expect("LazyRunDir mutex poisoned");
        if let Some(ref init) = *guard {
            return Ok(InitAttempt::Ready(init.dir.clone()));
        }

        if let Some(parent) = &self.shared_parent {
            std::fs::create_dir_all(parent)
                .map_err(|e| Error::io(format!("create index dir `{}`", parent.display()), e))?;
        }
        create_private_dir_all(&self.runs_dir)
            .map_err(|e| Error::io(format!("create runs dir `{}`", self.runs_dir.display()), e))?;
        // `runs_dir` is rship's by contract (see `LazyRunDir::new`); mark it so the sweepers
        // recognise it.
        claim_runs_dir(&self.runs_dir);
        // Coordinate briefly with `.gc.lock` so a concurrent sweeper cannot unlink
        // the brand-new directory between `create_dir_all` and `.run.lock` acquisition.
        let gc_lock_path = self.runs_dir.join(".gc.lock");
        let gc_guard = match ProcessLock::try_acquire_file(&gc_lock_path) {
            Ok(lock) => lock,
            Err(e) => return Ok(InitAttempt::GcLockContended(e)),
        };

        let dir = self.planned_path();
        create_private_dir_all(&dir)
            .map_err(|e| Error::io(format!("create run dir `{}`", dir.display()), e))?;
        let lock = ProcessLock::try_acquire_file(&dir.join(".run.lock"))?;
        drop(gc_guard);

        *guard = Some(InitializedRunDir {
            dir: dir.clone(),
            run_lock: Some(lock),
        });
        self.init_done.store(true, Ordering::Release);
        Ok(InitAttempt::Ready(dir))
    }
}

/// Lazily-materialized per-job ephemeral scratch directory `<runs_dir>/run-<job_id>/`
/// guarded by `.run.lock`.
///
/// Small/everyday runs that never spill to SQLite, `--strict-source`, S3 disk spools,
/// or `delete.log` never create any directory or lock file on disk. When the last
/// [`LazyRunDir`] clone drops, the entire `run-<job_id>/` tree is deleted automatically.
///
/// `runs_dir` must be a directory dedicated to rship (for example `<state_dir>/runs`; use
/// [`Self::in_shared_dir`] for a directory inside a caller's scratch directory): on first use
/// rship writes [`RUNS_DIR_MARKER`] into it, which allows the stale-run sweepers to clean it.
///
/// On Unix every directory it creates is owner-only (`0700`): run directories hold plaintext
/// spools and indexes. Directories that already exist keep their mode.
#[derive(Clone)]
pub struct LazyRunDir {
    inner: Arc<LazyRunDirInner>,
}

impl LazyRunDir {
    /// Run directories under the rship-owned `runs_dir` (normally `<state_dir>/runs`). It and
    /// any missing ancestors, such as a state directory that does not exist yet, are created
    /// owner-only on Unix.
    pub fn new(runs_dir: PathBuf, job_id: impl AsRef<str>) -> Self {
        Self::with_parts(runs_dir, None, job_id.as_ref())
    }

    /// Run directories under `<dir>/`[`DEDICATED_RUNS_SUBDIR`] inside the caller-supplied
    /// scratch directory `dir` (such as the SDK's `ephemeral_index_dir`). Only
    /// `DEDICATED_RUNS_SUBDIR` and what rship creates below it are owner-only on Unix; `dir`
    /// itself is created with default permissions if missing and otherwise never modified.
    pub fn in_shared_dir(dir: &Path, job_id: impl AsRef<str>) -> Self {
        Self::with_parts(
            dir.join(DEDICATED_RUNS_SUBDIR),
            Some(dir.to_path_buf()),
            job_id.as_ref(),
        )
    }

    fn with_parts(runs_dir: PathBuf, shared_parent: Option<PathBuf>, job_id: &str) -> Self {
        Self {
            inner: Arc::new(LazyRunDirInner {
                runs_dir,
                shared_parent,
                safe_id: sanitize_job_id(job_id),
                init_done: AtomicBool::new(false),
                initialized: StdMutex::new(None),
            }),
        }
    }

    /// Return the planned path of `<runs_dir>/run-<job_id>/` without creating it.
    pub fn planned_path(&self) -> PathBuf {
        self.inner.planned_path()
    }

    /// Whether this run directory has been materialized on disk.
    pub fn is_initialized(&self) -> bool {
        self.inner.init_done.load(Ordering::Acquire)
    }

    /// Lazily create `<runs_dir>/run-<job_id>/` and acquire `.run.lock` race-freely
    /// against concurrent [`sweep_stale_runs`] calls.
    ///
    /// On a Tokio multi-thread worker this transitions via `block_in_place` so GC-lock
    /// retries never stall the async executor. Async callers (especially on
    /// `current_thread` runtimes) should prefer [`Self::ensure_dir_async`].
    pub fn ensure_dir(&self) -> Result<PathBuf> {
        if self.inner.init_done.load(Ordering::Acquire) {
            return Ok(self.planned_path());
        }
        run_blocking_fs(|| {
            for attempt in 0..GC_LOCK_MAX_ATTEMPTS {
                match self.inner.try_init_once()? {
                    InitAttempt::Ready(dir) => return Ok(dir),
                    InitAttempt::GcLockContended(_) if attempt + 1 < GC_LOCK_MAX_ATTEMPTS => {
                        std::thread::sleep(GC_LOCK_RETRY_DELAY);
                    }
                    InitAttempt::GcLockContended(e) => return Err(e),
                }
            }
            unreachable!("loop always returns")
        })
    }

    /// Async version of [`Self::ensure_dir`] that runs filesystem and lock operations on
    /// Tokio's blocking pool and awaits [`tokio::time::sleep`] between `.gc.lock` retries,
    /// keeping async executor threads completely unblocked on both `multi_thread` and
    /// `current_thread` runtimes.
    pub async fn ensure_dir_async(&self) -> Result<PathBuf> {
        if self.inner.init_done.load(Ordering::Acquire) {
            return Ok(self.planned_path());
        }
        for attempt in 0..GC_LOCK_MAX_ATTEMPTS {
            let inner = self.inner.clone();
            let outcome = tokio::task::spawn_blocking(move || inner.try_init_once())
                .await
                .map_err(|e| Error::state_store(format!("ensure_dir_async join: {e}")))??;
            match outcome {
                InitAttempt::Ready(dir) => return Ok(dir),
                InitAttempt::GcLockContended(_) if attempt + 1 < GC_LOCK_MAX_ATTEMPTS => {
                    // Deliberately real time, not `Clock::sleep`: this waits for another
                    // *process* to release its `.gc.lock` file lock. An instant-sleep DST
                    // clock would burn every retry before that process could make progress.
                    tokio::time::sleep(GC_LOCK_RETRY_DELAY).await;
                }
                InitAttempt::GcLockContended(e) => return Err(e),
            }
        }
        unreachable!("loop always returns")
    }

    /// Lazily create and return `<runs_dir>/run-<job_id>/<name>`.
    pub fn ensure_subdir(&self, name: &str) -> Result<PathBuf> {
        run_blocking_fs(|| {
            let sub = self.ensure_dir()?.join(name);
            create_private_dir_all(&sub)
                .map_err(|e| Error::io(format!("create run subdir `{}`", sub.display()), e))?;
            Ok(sub)
        })
    }

    /// Async version of [`Self::ensure_subdir`], running all filesystem work off async threads.
    pub async fn ensure_subdir_async(&self, name: &str) -> Result<PathBuf> {
        let sub = self.ensure_dir_async().await?.join(name);
        let sub_clone = sub.clone();
        tokio::task::spawn_blocking(move || {
            create_private_dir_all(&sub_clone)
                .map_err(|e| Error::io(format!("create run subdir `{}`", sub_clone.display()), e))
        })
        .await
        .map_err(|e| Error::state_store(format!("ensure_subdir_async join: {e}")))??;
        Ok(sub)
    }
}

impl std::fmt::Debug for LazyRunDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LazyRunDir")
            .field("planned_path", &self.planned_path())
            .field("initialized", &self.is_initialized())
            .finish()
    }
}

#[async_trait::async_trait]
impl rship_core::state::RunScratchDir for LazyRunDir {
    async fn ensure_subdir(&self, name: &str) -> Result<PathBuf> {
        self.ensure_subdir_async(name).await
    }
}

/// Whether `runs_dir` carries [`RUNS_DIR_MARKER`].
fn runs_dir_is_owned(runs_dir: &Path) -> bool {
    runs_dir.join(RUNS_DIR_MARKER).is_file()
}

/// Mark an existing `runs_dir` as rship-owned (idempotent, best effort).
fn claim_runs_dir(runs_dir: &Path) {
    let marker = runs_dir.join(RUNS_DIR_MARKER);
    if marker.is_file() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&marker)
    {
        use std::io::Write;
        let _ = f.write_all(RUNS_DIR_MARKER_TEXT);
    }
}

fn is_legacy_sync_db_name(name: &str) -> bool {
    name.starts_with("sync-")
        && (name.ends_with(".db")
            || name.ends_with(".db-journal")
            || name.ends_with(".db-wal")
            || name.ends_with(".db-shm"))
}

fn older_than(meta: &std::fs::Metadata, now: SystemTime, min_age: Duration) -> bool {
    if min_age.is_zero() {
        return true;
    }
    meta.modified()
        .ok()
        .and_then(|m| now.duration_since(m).ok())
        .is_some_and(|age| age >= min_age)
}

/// How a `run-*` directory inside an owned runs dir is held.
enum RunDirState {
    /// `.run.lock` is held by a live process.
    Locked,
    /// `.run.lock` exists and is free, or the directory has none (a crash between creating the
    /// directory and its lock). Never creates a lock file.
    Unlocked,
}

fn run_dir_state(dir: &Path) -> RunDirState {
    let lock_path = dir.join(".run.lock");
    match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
    {
        Ok(file) => match file.try_lock() {
            Ok(()) => RunDirState::Unlocked,
            Err(_) => RunDirState::Locked,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RunDirState::Unlocked,
        Err(_) => RunDirState::Locked,
    }
}

/// Reclaim orphaned `run-*` directories (and legacy `sync-*.db` files older than 24 h) under
/// `runs_dir` left behind by crashed processes. Active runs holding `.run.lock` and
/// brand-new directories (< 10s old) are skipped safely.
///
/// Does nothing unless `runs_dir` carries [`RUNS_DIR_MARKER`] (written by [`LazyRunDir`]): rship
/// never deletes or creates files in a directory it has not established as its own. Use
/// [`sweep_state_dir_runs_async`] for `<state_dir>/runs`.
pub fn sweep_stale_runs(runs_dir: &Path) -> usize {
    sweep_stale_runs_with_min_age(runs_dir, SWEEP_MIN_AGE)
}

/// Same as [`sweep_stale_runs`] with an explicit minimum directory age guard.
///
/// On a Tokio multi-thread worker this transitions via `block_in_place` so filesystem
/// traversal never stalls async tasks. Async callers can also use
/// [`sweep_stale_runs_with_min_age_async`].
pub fn sweep_stale_runs_with_min_age(runs_dir: &Path, min_age: Duration) -> usize {
    run_blocking_fs(|| sweep_runs_blocking(runs_dir, min_age, false))
}

/// Async version of [`sweep_stale_runs`] executing on Tokio's blocking pool.
pub async fn sweep_stale_runs_async(runs_dir: PathBuf) -> usize {
    sweep_stale_runs_with_min_age_async(runs_dir, SWEEP_MIN_AGE).await
}

/// Async version of [`sweep_stale_runs_with_min_age`] executing on Tokio's blocking pool.
pub async fn sweep_stale_runs_with_min_age_async(runs_dir: PathBuf, min_age: Duration) -> usize {
    tokio::task::spawn_blocking(move || sweep_runs_blocking(&runs_dir, min_age, false))
        .await
        .unwrap_or(0)
}

/// Count what [`sweep_stale_runs_with_min_age`] would remove, without creating or deleting
/// anything (for `--dry-run` preview).
pub fn count_stale_runs(runs_dir: &Path, min_age: Duration) -> usize {
    run_blocking_fs(|| count_runs_blocking(runs_dir, min_age, false))
}

/// Async version of [`count_stale_runs`] executing on Tokio's blocking pool.
pub async fn count_stale_runs_async(runs_dir: PathBuf, min_age: Duration) -> usize {
    tokio::task::spawn_blocking(move || count_runs_blocking(&runs_dir, min_age, false))
        .await
        .unwrap_or(0)
}

/// Sweep `<state_dir>/runs`: stale `run-*` directories (`run_min_age`) and orphaned SQLite
/// sort files under `runs/sqlite-tmp` (`sqlite_tmp_min_age`). `<state_dir>/runs` is rship's
/// own layout, so a directory created before [`RUNS_DIR_MARKER`] existed (v0.1.0/v0.1.1) is
/// adopted. Returns `(run dirs, sqlite temp files)`.
pub async fn sweep_state_dir_runs_async(
    state_dir: PathBuf,
    run_min_age: Duration,
    sqlite_tmp_min_age: Duration,
) -> (usize, usize) {
    tokio::task::spawn_blocking(move || {
        let runs_dir = state_dir.join("runs");
        if !runs_dir.is_dir() {
            return (0, 0);
        }
        claim_runs_dir(&runs_dir);
        (
            sweep_runs_blocking(&runs_dir, run_min_age, true),
            sweep_sqlite_tmp_blocking(&runs_dir, sqlite_tmp_min_age, true),
        )
    })
    .await
    .unwrap_or((0, 0))
}

/// Count what [`sweep_state_dir_runs_async`] would remove, without writing anything.
pub async fn count_state_dir_runs_async(
    state_dir: PathBuf,
    run_min_age: Duration,
    sqlite_tmp_min_age: Duration,
) -> (usize, usize) {
    tokio::task::spawn_blocking(move || {
        let runs_dir = state_dir.join("runs");
        (
            count_runs_blocking(&runs_dir, run_min_age, true),
            count_sqlite_tmp_blocking(&runs_dir, sqlite_tmp_min_age, true),
        )
    })
    .await
    .unwrap_or((0, 0))
}

fn count_runs_blocking(runs_dir: &Path, min_age: Duration, assume_owned: bool) -> usize {
    if !runs_dir.is_dir() || !(assume_owned || runs_dir_is_owned(runs_dir)) {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(runs_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let legacy_min_age = min_age.max(LEGACY_SYNC_DB_MIN_AGE);
    let mut stale = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() && name.starts_with("run-") {
            if older_than(&meta, now, min_age)
                && matches!(run_dir_state(&path), RunDirState::Unlocked)
            {
                stale += 1;
            }
        } else if meta.is_file()
            && is_legacy_sync_db_name(&name)
            && older_than(&meta, now, legacy_min_age)
        {
            stale += 1;
        }
    }
    stale
}

fn sweep_runs_blocking(runs_dir: &Path, min_age: Duration, assume_owned: bool) -> usize {
    if !runs_dir.is_dir() || !(assume_owned || runs_dir_is_owned(runs_dir)) {
        return 0;
    }
    // Non-blocking coordination lock with `LazyRunDir::ensure_dir`: if another process is
    // currently creating a run dir or sweeping, skip cleanly without blocking startup.
    let Ok(_gc_lock) = ProcessLock::try_acquire_file(&runs_dir.join(".gc.lock")) else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(runs_dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let legacy_min_age = min_age.max(LEGACY_SYNC_DB_MIN_AGE);
    let mut reclaimed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() && name.starts_with("run-") {
            // `.gc.lock` keeps `LazyRunDir` from (re)initializing a run dir while we decide,
            // and the `.run.lock` probe handle is closed before removal (Windows).
            if older_than(&meta, now, min_age)
                && matches!(run_dir_state(&path), RunDirState::Unlocked)
                && std::fs::remove_dir_all(&path).is_ok()
            {
                reclaimed += 1;
            }
        } else if meta.is_file()
            && is_legacy_sync_db_name(&name)
            && older_than(&meta, now, legacy_min_age)
            && std::fs::remove_file(&path).is_ok()
        {
            reclaimed += 1;
        }
    }
    reclaimed
}

/// Count orphaned SQLite external-sort temp files under `<runs_dir>/sqlite-tmp`
/// without creating `.gc.lock` or deleting anything (for `--dry-run` preview).
/// Requires [`RUNS_DIR_MARKER`] like [`sweep_stale_runs`].
pub async fn count_stale_sqlite_tmp_async(runs_dir: PathBuf, min_age: Duration) -> usize {
    tokio::task::spawn_blocking(move || count_sqlite_tmp_blocking(&runs_dir, min_age, false))
        .await
        .unwrap_or(0)
}

fn count_sqlite_tmp_blocking(runs_dir: &Path, min_age: Duration, assume_owned: bool) -> usize {
    let sqlite_tmp_dir = runs_dir.join("sqlite-tmp");
    if !sqlite_tmp_dir.is_dir() || !(assume_owned || runs_dir_is_owned(runs_dir)) {
        return 0;
    }
    let now = SystemTime::now();
    if has_any_active_run_dir(runs_dir, now) {
        return 0;
    }
    let Ok(tmp_entries) = std::fs::read_dir(&sqlite_tmp_dir) else {
        return 0;
    };
    let mut stale = 0usize;
    for entry in tmp_entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_file() && older_than(&meta, now, min_age) {
            stale += 1;
        }
    }
    stale
}

/// Reclaim orphaned SQLite external-sort temp files under `<runs_dir>/sqlite-tmp`
/// (used on Unix via `SQLITE_TMPDIR`; SQLite's Windows VFS uses `GetTempPathW` instead).
///
/// Skips cleanly whenever any `run-*` directory under `runs_dir` is active or locked, and
/// skips files younger than `min_age`. Requires [`RUNS_DIR_MARKER`] like
/// [`sweep_stale_runs`].
pub async fn sweep_stale_sqlite_tmp_async(runs_dir: PathBuf, min_age: Duration) -> usize {
    tokio::task::spawn_blocking(move || sweep_sqlite_tmp_blocking(&runs_dir, min_age, false))
        .await
        .unwrap_or(0)
}

fn has_any_active_run_dir(runs_dir: &Path, now: SystemTime) -> bool {
    let Ok(entries) = std::fs::read_dir(runs_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if !path.is_dir() || !name.starts_with("run-") {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && !older_than(&meta, now, SWEEP_MIN_AGE)
        {
            return true;
        }
        if matches!(run_dir_state(&path), RunDirState::Locked) {
            return true;
        }
    }
    false
}

fn sweep_sqlite_tmp_blocking(runs_dir: &Path, min_age: Duration, assume_owned: bool) -> usize {
    let sqlite_tmp_dir = runs_dir.join("sqlite-tmp");
    if !sqlite_tmp_dir.is_dir() || !(assume_owned || runs_dir_is_owned(runs_dir)) {
        return 0;
    }
    let Ok(_gc_lock) = ProcessLock::try_acquire_file(&runs_dir.join(".gc.lock")) else {
        return 0;
    };
    let now = SystemTime::now();
    if has_any_active_run_dir(runs_dir, now) {
        return 0;
    }
    let Ok(tmp_entries) = std::fs::read_dir(&sqlite_tmp_dir) else {
        return 0;
    };
    let mut reclaimed = 0usize;
    for entry in tmp_entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_file() && older_than(&meta, now, min_age) && std::fs::remove_file(&path).is_ok()
        {
            reclaimed += 1;
        }
    }
    reclaimed
}
