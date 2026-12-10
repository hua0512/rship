//! Per-job state shared by [`super::TransferBuilder`] and [`super::BisyncBuilder`] runs: the
//! job's run directory and sync index, its liveness lock, and advisory process locks.

use rship_core::Result;
use rship_core::state::{MemorySyncIndex, RunScratchDir, SyncDiffIndex};
use std::sync::Arc;

use super::RshipClient;

impl RshipClient {
    /// The scratch space of job `job_id`: its run directory, if this client keeps one, and
    /// the sync diff index that spills into it.
    pub(super) fn job_scratch(&self, job_id: &str) -> JobScratch {
        #[cfg(feature = "sqlite")]
        {
            let run_dir = if let Some(dir) = &self.inner.ephemeral_index_dir {
                // `<dir>/rship-runs` (see `ephemeral_runs_dir`); the caller's `dir` keeps its
                // permissions.
                Some(rship_state::LazyRunDir::in_shared_dir(dir, job_id))
            } else if !self.inner.ephemeral {
                Some(rship_state::LazyRunDir::new(
                    self.inner.paths.ephemeral_dir(),
                    job_id,
                ))
            } else {
                None
            };
            JobScratch { run_dir }
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = job_id;
            JobScratch {}
        }
    }

    /// Start running job `job_id`: mark it as running by taking its liveness lock (see
    /// [`Self::acquire_job_lock`]), then run throttled maintenance, so the pass never prunes
    /// the rows the job is about to resume from. A dry run does neither.
    ///
    /// Hold the returned guard until the run ends.
    pub(super) async fn start_job(&self, job_id: &str, dry_run: bool) -> Result<RunningJob> {
        #[cfg(feature = "sqlite")]
        {
            if dry_run {
                return Ok(RunningJob { _lock: None });
            }
            let lock = self.acquire_job_lock(job_id).await?;
            self.maybe_run_maintenance().await;
            Ok(RunningJob { _lock: lock })
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (job_id, dry_run);
            Ok(RunningJob {})
        }
    }

    /// Take the advisory cross-process lock on `scope` (`<state_dir>/locks/<hash>.lock`),
    /// failing with [`ErrorKind::LockBusy`](rship_core::ErrorKind::LockBusy) while another
    /// holder has it. Clients without a state directory (ephemeral, in-memory journal, or
    /// built without `sqlite`) take no lock.
    pub(super) fn try_scope_lock(&self, scope: &str) -> Result<ScopeLock> {
        #[cfg(feature = "sqlite")]
        {
            if self.inner.ephemeral || self.inner.memory_journal.is_some() {
                return Ok(ScopeLock { _lock: None });
            }
            let lock = rship_state::ProcessLock::try_acquire(&self.paths().locks_dir(), scope)?;
            Ok(ScopeLock { _lock: Some(lock) })
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = scope;
            Ok(ScopeLock {})
        }
    }
}

/// Scratch space of one job: its lazily created run directory `<runs>/run-<job>/` (owner-only
/// on Unix, removed when the last handle drops, swept by maintenance after a crash) and the
/// sync diff index that spills into it.
///
/// One run directory serves the index and the engine's scratch files (`--strict-source`
/// snapshots, spilled delete logs): it holds an exclusive `.run.lock`, so two handles for the
/// same job could not both create it.
pub(super) struct JobScratch {
    #[cfg(feature = "sqlite")]
    run_dir: Option<rship_state::LazyRunDir>,
}

impl JobScratch {
    /// The run directory as the engine's `scratch_dir`, or `None` when this client keeps no
    /// run directories (the engine then uses a private temporary directory per run).
    pub(super) fn scratch_dir(&self) -> Option<Arc<dyn RunScratchDir>> {
        #[cfg(feature = "sqlite")]
        if let Some(dir) = &self.run_dir {
            return Some(Arc::new(dir.clone()));
        }
        None
    }

    /// A sync diff index that spills into the run directory, or an in-memory one.
    pub(super) fn open_sync_index(&self) -> Arc<dyn SyncDiffIndex> {
        #[cfg(feature = "sqlite")]
        if let Some(dir) = &self.run_dir {
            return Arc::new(rship_state::SqliteSyncIndex::open_with_run_dir(
                dir.clone(),
                rship_state::DEFAULT_RAM_SPILL_THRESHOLD,
            ));
        }
        Arc::new(MemorySyncIndex::new())
    }
}

/// A job's liveness lock, held from [`RshipClient::start_job`] until the run ends.
pub(super) struct RunningJob {
    #[cfg(feature = "sqlite")]
    _lock: Option<rship_state::JobLock>,
}

/// An advisory cross-process lock from [`RshipClient::try_scope_lock`], released on drop.
pub(super) struct ScopeLock {
    #[cfg(feature = "sqlite")]
    _lock: Option<rship_state::ProcessLock>,
}
