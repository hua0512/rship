//! Bundled SQLite durable state store (`StateActor`), ephemeral per-run
//! disk-backed sorted-merge `SqliteSyncIndex`, stale-run sweeper, and
//! cross-platform exclusive process lock.

#![forbid(unsafe_code)]

pub mod actor;
pub mod lock;
pub mod maintenance;
pub(crate) mod schema;
pub mod sync_index;

pub use actor::StateActor;
pub use lock::{
    DEFAULT_SCOPE_LOCK_TIMEOUT, FileScopeLocker, ProcessLock, TryAcquireOutcome, count_stale_locks,
    scope_lock_file_path, sweep_stale_locks,
};
pub use maintenance::{
    InventoryPruneReport, JobPrunePolicy, MaintenancePolicy, MaintenanceReport,
    OperationPrunePolicy, delete_remote_inventories_in_dir, run_throttled_maintenance,
    run_throttled_maintenance_with_clock,
};
pub use sync_index::{
    AdaptiveHybridDiffIndex, DEFAULT_RAM_SPILL_THRESHOLD, LazyRunDir, SqliteSyncIndex,
    count_stale_runs, sweep_stale_runs, sweep_stale_runs_with_min_age,
};
