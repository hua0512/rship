//! Bundled SQLite durable state store (`StateActor`), ephemeral per-run
//! disk-backed sorted-merge `SqliteSyncIndex`, stale-run sweeper, cross-platform
//! exclusive process lock, and job/baseline liveness locks.

#![forbid(unsafe_code)]

pub mod actor;
mod inspect;
pub mod liveness;
pub mod lock;
pub mod maintenance;
mod private_fs;
pub(crate) mod schema;
pub mod sync_index;

pub use actor::StateActor;
pub use inspect::JournalInspector;
pub use liveness::{
    JobLiveness, JobLock, JobProbeGuard, job_lock_path, lock_job_if_not_running, probe_job,
};
pub use lock::{
    DEFAULT_SCOPE_LOCK_TIMEOUT, FileScopeLocker, ProcessLock, TryAcquireOutcome,
    count_stale_lock_tree, count_stale_locks, scope_lock_file_path, sweep_stale_lock_tree,
    sweep_stale_locks,
};
pub use maintenance::{
    BaselinePruneReport, BaselineUsage, InventoryPruneReport, JobPrunePolicy, JobPruneReport,
    MaintenancePolicy, MaintenanceReport, OperationPrunePolicy, PrunedBaselinePair, baseline_usage,
    delete_remote_inventories_in_dir, run_throttled_maintenance,
    run_throttled_maintenance_with_clock,
};
pub use sync_index::{
    AdaptiveHybridDiffIndex, DEDICATED_RUNS_SUBDIR, DEFAULT_RAM_SPILL_THRESHOLD, LazyRunDir,
    SqliteSyncIndex, count_stale_runs, sweep_stale_runs, sweep_stale_runs_with_min_age,
};
