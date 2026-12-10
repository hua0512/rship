//! Cross-process liveness for journal rows: per-job locks and per-baseline-pair leases.
//!
//! Files under `<state_dir>` already coordinate through [`ProcessLock`]. Journal rows
//! (`jobs`, `operations`, `bisync_state`) and baseline shards had no equivalent, so pruning
//! could only fall back on wall-clock age. This module adds two lock families:
//!
//! - `<state_dir>/locks/jobs/<job>.lock`: held exclusively by the process running a job, for
//!   the whole run ([`JobLock`]). `rship status`, `rship gc` and automatic maintenance probe
//!   it ([`probe_job`], [`lock_job_if_not_running`]) and never touch the rows of a live job.
//! - `<state_dir>/locks/baselines/<pair>.lock`: a shared lease that a [`crate::StateActor`]
//!   holds on every baseline pair it has used since its client last went idle.
//!   `rship gc --prune-baselines` takes it exclusively before deleting a shard, so a pair in
//!   use is never pruned.
//!
//! Probes take a *shared* lock and never create files, so read-only commands and dry runs
//! leave the state directory untouched. A running job holds an *exclusive* lock.

use rship_core::{Error, Result};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::lock::{ProcessLock, TryAcquireOutcome, verify_locked_file_matches_path};
use crate::private_fs::create_private_dir_all;

/// Subdirectory of `<state_dir>/locks/` holding per-job liveness locks.
pub const JOB_LOCKS_SUBDIR: &str = "jobs";
/// Subdirectory of `<state_dir>/locks/` holding per-baseline-pair leases.
pub const BASELINE_LEASES_SUBDIR: &str = "baselines";

/// How long [`JobLock::acquire`] keeps retrying while only short-lived probes (gc,
/// maintenance, `rship status`) hold the job's lock file.
const JOB_LOCK_PROBE_WAIT: Duration = Duration::from_secs(30);
/// Consecutive "held exclusively" observations, [`JOB_LOCK_RETRY_DELAY`] apart, before
/// [`JobLock::acquire`] concludes another process is running the job. A stale-lock sweep
/// also holds the file exclusively, but only for microseconds.
const JOB_LOCK_RUNNER_STRIKES: u32 = 5;
const JOB_LOCK_RETRY_DELAY: Duration = Duration::from_millis(20);
/// Bounded wait for a pair lease while `rship gc --prune-baselines` holds the pair
/// exclusively (it only unlinks three files and deletes one row).
const PAIR_LEASE_WAIT: Duration = Duration::from_secs(5);

/// File-name stem for an arbitrary key: the key itself when it is short and made of
/// `[A-Za-z0-9_-]`, otherwise its SHA-256 in hex.
pub(crate) fn safe_file_stem(key: &str) -> String {
    if !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        key.to_string()
    } else {
        let mut h = Sha256::new();
        h.update(key.as_bytes());
        hex::encode(h.finalize())
    }
}

/// Path of the liveness lock for `job_id`: `<state_dir>/locks/jobs/<job>.lock`.
pub fn job_lock_path(state_dir: &Path, job_id: &str) -> PathBuf {
    state_dir
        .join("locks")
        .join(JOB_LOCKS_SUBDIR)
        .join(format!("{}.lock", safe_file_stem(job_id)))
}

/// Path of the lease file for the baseline shard whose file stem is `shard_stem`.
pub(crate) fn pair_lease_path(state_dir: &Path, shard_stem: &str) -> PathBuf {
    state_dir
        .join("locks")
        .join(BASELINE_LEASES_SUBDIR)
        .join(format!("{shard_stem}.lock"))
}

/// Exclusive liveness lock held by the process running a job (see the module docs).
///
/// Dropping it marks the job as no longer running.
#[must_use = "the job counts as running only while the lock is held"]
pub struct JobLock {
    _lock: ProcessLock,
    job_id: String,
}

impl std::fmt::Debug for JobLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobLock")
            .field("job_id", &self.job_id)
            .finish()
    }
}

enum JobLockAttempt {
    Acquired(ProcessLock),
    /// Only shared probes hold the file (or it was unlinked mid-attempt): retry shortly.
    HeldByProbe,
    /// Something holds the file exclusively: another process runs the job, or a stale-lock
    /// sweep is unlinking it this instant.
    HeldExclusively,
}

/// `NotFound` (unlinked mid-attempt) or, on Windows, `PermissionDenied` from a file that is
/// delete-pending after a sweep or a probe removed it: transient, retry.
fn is_transient_open_error(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
        || (cfg!(windows) && e.kind() == std::io::ErrorKind::PermissionDenied)
}

fn try_job_lock_once(path: &Path) -> Result<JobLockAttempt> {
    match ProcessLock::try_acquire_file_once_retrying_delete_pending(path)? {
        TryAcquireOutcome::Acquired(lock) => Ok(JobLockAttempt::Acquired(lock)),
        TryAcquireOutcome::Busy => {
            let file = match OpenOptions::new().read(true).write(true).open(path) {
                Ok(f) => f,
                Err(e) if is_transient_open_error(&e) => {
                    return Ok(JobLockAttempt::HeldByProbe);
                }
                Err(e) => {
                    return Err(Error::io(format!("open job lock `{}`", path.display()), e));
                }
            };
            match file.try_lock_shared() {
                Ok(()) => Ok(JobLockAttempt::HeldByProbe),
                Err(TryLockError::WouldBlock) => Ok(JobLockAttempt::HeldExclusively),
                Err(TryLockError::Error(e)) => {
                    Err(Error::io(format!("probe job lock `{}`", path.display()), e))
                }
            }
        }
    }
}

impl JobLock {
    /// Mark `job_id` as running by taking its exclusive liveness lock under `state_dir`.
    ///
    /// Waits (up to 30 s) while `rship gc`, maintenance or `rship status` briefly probe the
    /// job. Returns [`Error::lock_busy`] when another process is running the same job.
    pub async fn acquire(state_dir: &Path, job_id: &str) -> Result<Self> {
        let path = job_lock_path(state_dir, job_id);
        let started = Instant::now();
        let mut exclusive_strikes = 0u32;
        loop {
            let p = path.clone();
            let attempt = tokio::task::spawn_blocking(move || try_job_lock_once(&p))
                .await
                .map_err(|e| Error::state_store(format!("job lock task join: {e}")))??;
            match attempt {
                JobLockAttempt::Acquired(lock) => {
                    return Ok(Self {
                        _lock: lock,
                        job_id: job_id.to_string(),
                    });
                }
                JobLockAttempt::HeldExclusively => {
                    exclusive_strikes += 1;
                    if exclusive_strikes >= JOB_LOCK_RUNNER_STRIKES {
                        return Err(Error::lock_busy(format!(
                            "job `{job_id}` is already running in another rship process"
                        )));
                    }
                }
                JobLockAttempt::HeldByProbe => {
                    exclusive_strikes = 0;
                    if started.elapsed() >= JOB_LOCK_PROBE_WAIT {
                        return Err(Error::lock_busy(format!(
                            "job `{job_id}` is locked by `rship gc` or maintenance in another \
                             process; try again when it finishes"
                        )));
                    }
                }
            }
            // Real time on purpose: this waits for another *process* to release a file lock.
            tokio::time::sleep(JOB_LOCK_RETRY_DELAY).await;
        }
    }

    /// The job this lock marks as running.
    pub fn job_id(&self) -> &str {
        &self.job_id
    }
}

/// Result of probing a job's liveness lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobLiveness {
    /// A process holds the job's lock: the job is running right now.
    Running,
    /// No process holds the lock. A `running` job row in this state was interrupted.
    NotRunning,
}

impl JobLiveness {
    /// `true` for [`JobLiveness::Running`].
    pub fn is_running(self) -> bool {
        matches!(self, Self::Running)
    }
}

/// Shared probe lock on a job that is not running. While it is held, the job cannot start
/// (its [`JobLock::acquire`] waits), so the caller can safely remove the job's rows.
///
/// A lock file created just for the probe is removed again when the guard drops (unless a
/// job grabbed it meanwhile), so probing leaves no files behind.
#[must_use = "the job is only kept from starting while the guard is held"]
pub struct JobProbeGuard {
    file: Option<File>,
    remove_on_drop: Option<PathBuf>,
}

impl JobProbeGuard {
    /// A guard for a job that has no lock file (it never ran under a version with job locks,
    /// or the file was swept): nothing to hold.
    pub(crate) fn without_lock_file() -> Self {
        Self {
            file: None,
            remove_on_drop: None,
        }
    }
}

impl Drop for JobProbeGuard {
    fn drop(&mut self) {
        if let (Some(file), Some(path)) = (self.file.take(), self.remove_on_drop.take()) {
            // Unlink only while holding the file exclusively, like `sweep_stale_locks`: if a
            // job took it in the meantime, leave it alone.
            let _ = file.unlock();
            if file.try_lock().is_ok()
                && matches!(verify_locked_file_matches_path(&file, &path), Ok(true))
            {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

impl std::fmt::Debug for JobProbeGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobProbeGuard")
            .field("holds_lock_file", &self.file.is_some())
            .finish()
    }
}

/// Probe whether a process is running `job_id`, without creating any file.
///
/// Errors (for example an unreadable lock file) count as [`JobLiveness::Running`] so callers
/// err on the side of keeping state.
pub fn probe_job(state_dir: &Path, job_id: &str) -> JobLiveness {
    match lock_job_if_not_running(state_dir, job_id, false) {
        Some(_) => JobLiveness::NotRunning,
        None => JobLiveness::Running,
    }
}

/// Take a shared probe lock on `job_id` if no process is running it; `None` if it is running
/// (or its state cannot be determined).
///
/// With `create = false` a missing lock file means "not running" and nothing is created; the
/// guard then holds no file. With `create = true` the lock file is created so the guard also
/// keeps the job from starting while the caller works (used by `rship gc` before aborting
/// remote sessions).
pub fn lock_job_if_not_running(
    state_dir: &Path,
    job_id: &str,
    create: bool,
) -> Option<JobProbeGuard> {
    let path = job_lock_path(state_dir, job_id);
    if create && let Some(parent) = path.parent() {
        create_private_dir_all(parent).ok()?;
    }
    for _ in 0..4 {
        let mut created = false;
        let opened = if create {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(f) => {
                    created = true;
                    Ok(f)
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    OpenOptions::new().read(true).write(true).open(&path)
                }
                Err(e) => Err(e),
            }
        } else {
            OpenOptions::new().read(true).write(true).open(&path)
        };
        let file = match opened {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if create {
                    // Unlinked between `create_new` and `open`: try again.
                    continue;
                }
                return Some(JobProbeGuard::without_lock_file());
            }
            Err(_) => return None,
        };
        if file.try_lock_shared().is_err() {
            return None;
        }
        match verify_locked_file_matches_path(&file, &path) {
            Ok(true) => {
                return Some(JobProbeGuard {
                    file: Some(file),
                    remove_on_drop: created.then(|| path.clone()),
                });
            }
            // Unlinked by a stale-lock sweep between open and lock: probe the live file.
            Ok(false) => {
                drop(file);
                if !create && !path.exists() {
                    return Some(JobProbeGuard::without_lock_file());
                }
            }
            Err(_) => return None,
        }
    }
    None
}

/// Shared lease on a baseline pair, held by a [`crate::StateActor`] while it uses the pair.
pub(crate) struct PairLease {
    _file: File,
}

/// Take a shared lease on the baseline shard `shard_stem`, waiting briefly while
/// `rship gc --prune-baselines` holds it exclusively. Best effort: `None` on I/O errors
/// (for example a read-only state directory), in which case the pair is simply unprotected.
pub(crate) fn acquire_pair_lease(state_dir: &Path, shard_stem: &str) -> Option<PairLease> {
    let path = pair_lease_path(state_dir, shard_stem);
    if let Some(parent) = path.parent() {
        create_private_dir_all(parent).ok()?;
    }
    let started = Instant::now();
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
        {
            Ok(file) => match file.try_lock_shared() {
                Ok(()) => match verify_locked_file_matches_path(&file, &path) {
                    Ok(true) => return Some(PairLease { _file: file }),
                    Ok(false) => {}
                    Err(_) => return None,
                },
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(_)) => return None,
            },
            Err(e) if is_transient_open_error(&e) => {}
            Err(_) => return None,
        }
        if started.elapsed() >= PAIR_LEASE_WAIT {
            return None;
        }
        std::thread::sleep(JOB_LOCK_RETRY_DELAY);
    }
}

/// Outcome of trying to take a baseline pair exclusively for pruning.
pub(crate) enum PairExclusive {
    /// No process holds a lease. `Some(lock)` when the lease file exists (or was created);
    /// unlink it with [`remove_lease_file_while_locked`] after removing the shard.
    Free(Option<ProcessLock>),
    /// A process holds a lease: the pair is in use.
    InUse,
}

/// Try to take the pair `shard_stem` exclusively. With `create = false` (dry run) nothing is
/// created and a free pair is released immediately.
pub(crate) fn try_lock_pair_exclusive(
    state_dir: &Path,
    shard_stem: &str,
    create: bool,
) -> PairExclusive {
    let path = pair_lease_path(state_dir, shard_stem);
    if create {
        return match ProcessLock::try_acquire_file_once(&path) {
            Ok(TryAcquireOutcome::Acquired(lock)) => PairExclusive::Free(Some(lock)),
            Ok(TryAcquireOutcome::Busy) | Err(_) => PairExclusive::InUse,
        };
    }
    match OpenOptions::new().read(true).write(true).open(&path) {
        Ok(file) => match file.try_lock() {
            Ok(()) => PairExclusive::Free(None),
            Err(_) => PairExclusive::InUse,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => PairExclusive::Free(None),
        Err(_) => PairExclusive::InUse,
    }
}

/// Unlink a lease file while still holding its exclusive lock, so no other process can take
/// a lease on the about-to-vanish inode.
pub(crate) fn remove_lease_file_while_locked(lock: ProcessLock) {
    let _ = std::fs::remove_file(lock.path());
    drop(lock);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[tokio::test]
    async fn job_lock_marks_job_running_until_dropped_and_rejects_a_second_runner() {
        let dir = TempDir::new().unwrap();
        assert_eq!(probe_job(dir.path(), "job-1"), JobLiveness::NotRunning);
        assert!(
            !dir.path().join("locks").exists(),
            "probing must not create any file"
        );

        let lock = JobLock::acquire(dir.path(), "job-1").await.unwrap();
        assert_eq!(lock.job_id(), "job-1");
        assert_eq!(probe_job(dir.path(), "job-1"), JobLiveness::Running);
        assert!(lock_job_if_not_running(dir.path(), "job-1", true).is_none());
        assert_eq!(probe_job(dir.path(), "job-2"), JobLiveness::NotRunning);

        let err = JobLock::acquire(dir.path(), "job-1").await.unwrap_err();
        assert_eq!(err.kind(), rship_core::ErrorKind::LockBusy);
        assert!(err.to_string().contains("already running"), "{err}");

        drop(lock);
        assert_eq!(probe_job(dir.path(), "job-1"), JobLiveness::NotRunning);
    }

    #[test]
    fn probe_guard_removes_the_lock_file_it_created() {
        let dir = TempDir::new().unwrap();
        let guard = lock_job_if_not_running(dir.path(), "job-g", true).unwrap();
        let path = job_lock_path(dir.path(), "job-g");
        assert!(path.exists());
        assert_eq!(probe_job(dir.path(), "job-g"), JobLiveness::NotRunning);
        drop(guard);
        assert!(
            !path.exists(),
            "a probe must not leave its lock file behind"
        );
    }

    #[tokio::test]
    async fn job_lock_waits_for_a_probe_guard_instead_of_failing() {
        let dir = TempDir::new().unwrap();
        let guard = lock_job_if_not_running(dir.path(), "job-p", true).unwrap();
        let state_dir = dir.path().to_path_buf();
        let acquire = tokio::spawn(async move { JobLock::acquire(&state_dir, "job-p").await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !acquire.is_finished(),
            "a probe guard must hold the job back, not fail it"
        );
        drop(guard);
        let lock = acquire.await.unwrap().unwrap();
        assert_eq!(probe_job(dir.path(), "job-p"), JobLiveness::Running);
        drop(lock);
    }

    #[test]
    fn long_or_unsafe_job_ids_map_to_hashed_lock_names() {
        let dir = Path::new("/state");
        let plain = job_lock_path(dir, "job-20261210-1a2b-1");
        assert!(plain.ends_with("locks/jobs/job-20261210-1a2b-1.lock"));
        let odd = job_lock_path(dir, "../../etc/passwd");
        let name = odd.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 64 + ".lock".len());
        assert!(odd.starts_with("/state/locks/jobs"));
    }

    #[test]
    fn pair_lease_blocks_exclusive_prune_and_dry_run_creates_nothing() {
        let dir = TempDir::new().unwrap();
        assert!(matches!(
            try_lock_pair_exclusive(dir.path(), "pair-a", false),
            PairExclusive::Free(None)
        ));
        assert!(!dir.path().join("locks").exists());

        let lease = acquire_pair_lease(dir.path(), "pair-a").unwrap();
        assert!(matches!(
            try_lock_pair_exclusive(dir.path(), "pair-a", false),
            PairExclusive::InUse
        ));
        assert!(matches!(
            try_lock_pair_exclusive(dir.path(), "pair-a", true),
            PairExclusive::InUse
        ));
        drop(lease);
        match try_lock_pair_exclusive(dir.path(), "pair-a", true) {
            PairExclusive::Free(Some(lock)) => remove_lease_file_while_locked(lock),
            _ => panic!("a released lease must let gc take the pair"),
        }
        assert!(!pair_lease_path(dir.path(), "pair-a").exists());
    }
}
