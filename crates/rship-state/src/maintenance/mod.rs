//! Provider-agnostic state maintenance: throttled automatic housekeeping,
//! inventory shard inspection/pruning, and SQLite space reclamation helpers.

mod baselines;
mod inventory;
#[cfg(test)]
mod tests;
mod throttle;

use std::time::Duration;

pub(crate) use baselines::prune_baseline_dir;
pub use baselines::{BaselineUsage, baseline_usage};
pub(crate) use inventory::{
    InventoryPruneAction, classify_inventory_shard, delete_remote_inventories_inner,
    delete_remote_rows_in_conn, inspect_inventory_conn_with_need, open_inventory_for_inspect,
    prune_inventory_dir,
};
pub use inventory::{delete_remote_inventories_in_dir, prune_inventory_dir_standalone};
pub(crate) use throttle::maybe_vacuum_conn;
pub use throttle::{run_throttled_maintenance, run_throttled_maintenance_with_clock};

/// Retention policy for pruning old rows from `journal.db`'s `jobs` table.
///
/// Whatever the policy, a job is never pruned while a row in `operations` references it or
/// while a process is running it (its liveness lock is held, see [`crate::liveness`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobPrunePolicy {
    /// Minimum age before eligible job rows may be deleted.
    pub max_age: Duration,
    /// Always preserve at least this many most-recent job rows regardless of age.
    pub keep_recent: usize,
    /// When `false` (safe automatic default), terminal `completed` and
    /// `completed_with_conflicts` jobs are pruned after `max_age`, and other jobs (`failed`,
    /// `paused`, interrupted `running`) only after `abandoned_after`.
    /// When `true` (explicit GC), non-terminal jobs (`failed`, `paused`, and stale
    /// `running` jobs older than 1h) are also eligible after `max_age`.
    pub include_non_terminal: bool,
    /// With `include_non_terminal = false`: minimum idle time after which a `failed`,
    /// `paused` or interrupted `running` job is pruned too. `None` keeps them until an
    /// explicit `rship gc --all`.
    pub abandoned_after: Option<Duration>,
}

impl Default for JobPrunePolicy {
    fn default() -> Self {
        Self {
            max_age: Duration::from_secs(30 * 86_400),
            keep_recent: 1_000,
            include_non_terminal: false,
            abandoned_after: Some(Duration::from_secs(90 * 86_400)),
        }
    }
}

/// Outcome of a job-history prune.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JobPruneReport {
    /// Job rows removed (or matched in dry-run mode).
    pub pruned: usize,
    /// Jobs that matched the policy but were kept because a process is running them.
    pub skipped_running: Vec<String>,
}

/// Provider-agnostic policy for pruning dead rows from `journal.db`'s `operations` table.
///
/// Safety invariants enforced regardless of policy values:
/// - Rows of a job that a process is running (liveness lock held) are **never** pruned.
/// - `IntegrityFailed` markers are **never** pruned.
/// - `Completing` and `NeedsReconciliation` rows are **never** auto-pruned.
/// - `Active` rows with `expires_at IS NULL` (e.g. non-expiring multipart/staging uploads)
///   are **never** auto-pruned without an explicit remote/staging abort via `rship gc --all`.
/// - A resumable `Active` session is never pruned just because its locally stamped
///   `expires_at` passed: some backends extend the deadline server-side, and a resume asks
///   the backend (`query_upload`) whether the session really expired. Any later transfer of
///   the same file pair can resume it, whatever job created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationPrunePolicy {
    /// An expiring `Active` session counts as abandoned, and is pruned, once its row, its
    /// job row (if any) and its local `expires_at` are all older than this.
    pub abandoned_after: Duration,
    /// Age threshold before pruning `Intent` rows that never opened a remote session
    /// (`session_token IS NULL`), as well as already-dead `Aborted`, `Expired`, and
    /// `Verified` rows.
    pub stale_intent_age: Duration,
}

impl Default for OperationPrunePolicy {
    fn default() -> Self {
        Self {
            abandoned_after: Duration::from_secs(30 * 86_400),
            stale_intent_age: Duration::from_secs(24 * 3600),
        }
    }
}

/// One baseline pair removed by `rship gc --prune-baselines`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PrunedBaselinePair {
    /// Shard file stem (the pair key for engine-generated pairs).
    pub pair_key: String,
    /// Bytes reclaimed (`.db` + `-wal` + `-shm`).
    pub bytes: u64,
    /// Last-use time (newest mtime of the shard files), Unix seconds.
    pub last_used_unix_secs: Option<i64>,
}

/// Summary returned by baseline pruning ([`crate::StateActor::prune_baselines`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BaselinePruneReport {
    /// Baseline shards inspected.
    pub scanned: usize,
    /// Shards removed (or matched in dry-run mode), with their `bisync_state` rows.
    pub removed: Vec<PrunedBaselinePair>,
    /// Total bytes of `removed`.
    pub reclaimed_bytes: u64,
    /// Old enough shards kept because a process holds a lease on the pair (it is in use).
    pub skipped_in_use: usize,
    /// `bisync_state` rows without a shard, removed by the same age rule.
    pub removed_orphan_bisync_states: usize,
    /// Per-shard failures (the shard is kept).
    pub errors: Vec<String>,
}

/// Summary returned by provider-agnostic `<state_dir>/inventory/*.db` pruning.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct InventoryPruneReport {
    /// Total `.db` shards inspected under `<state_dir>/inventory/`.
    pub scanned: usize,
    /// Shards (or partially-orphaned remote groups) removed because owning `remote_name`s
    /// were absent from configured remotes.
    pub removed_orphans: usize,
    /// Shards removed because their last activity exceeded the requested idle threshold.
    pub removed_idle: usize,
    /// Empty 0-row leftover shards removed.
    pub removed_empty: usize,
    /// Legacy v1 inventory shards (`gdrive_nodes`/`change_tokens` without `scope_meta`) removed.
    pub removed_legacy: usize,
    /// Estimated total bytes reclaimed (`.db` + `-wal` + `-shm`).
    pub reclaimed_bytes: u64,
    /// Shards skipped because another process held an active lock or the file was unreadable.
    pub skipped_busy: usize,
}

impl InventoryPruneReport {
    /// Total number of inventory shards removed (or matched in dry-run mode).
    pub fn total_removed(&self) -> usize {
        self.removed_orphans + self.removed_idle + self.removed_empty + self.removed_legacy
    }
}

/// Policy for throttled, low-overhead automatic housekeeping across `<state_dir>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaintenancePolicy {
    /// Minimum wall-clock interval between automatic maintenance passes across processes.
    pub min_interval: Duration,
    /// Minimum age before unlocked `.lock` files under `locks/` are swept.
    pub lock_max_age: Duration,
    /// Minimum age before unlocked `run-*` scratch directories under `runs/` are swept.
    pub run_min_age: Duration,
    /// Automatic `jobs` history pruning policy (terminal-only by default).
    pub jobs: JobPrunePolicy,
    /// Automatic dead `operations` pruning policy.
    pub operations: OperationPrunePolicy,
    /// Whether automatic maintenance should remove empty 0-row leftover and legacy v1 inventory shards.
    pub prune_empty_inventories: bool,
    /// Minimum age before an empty 0-row inventory shard may be removed automatically.
    pub empty_inventory_min_age: Duration,
}

impl Default for MaintenancePolicy {
    fn default() -> Self {
        Self {
            min_interval: Duration::from_secs(3600),
            lock_max_age: Duration::from_secs(24 * 3600),
            run_min_age: Duration::from_secs(10),
            jobs: JobPrunePolicy::default(),
            operations: OperationPrunePolicy::default(),
            prune_empty_inventories: true,
            empty_inventory_min_age: Duration::from_secs(3600),
        }
    }
}

/// Summary returned by [`run_throttled_maintenance`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MaintenanceReport {
    /// `true` if a maintenance pass executed; `false` if skipped by throttle or lock contention.
    pub ran: bool,
    pub swept_runs: usize,
    pub swept_sqlite_tmp: usize,
    pub swept_locks: usize,
    pub pruned_jobs: usize,
    pub pruned_operations: usize,
    pub pruned_empty_inventories: usize,
    pub pruned_legacy_inventories: usize,
}
