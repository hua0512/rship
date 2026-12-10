//! Cross-process throttled state maintenance and opportunistic SQLite `VACUUM`.

use rship_core::clock::{Clock, SystemClock};
use rship_core::{Error, Result};
use rusqlite::Connection;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::actor::{StateActor, checkpoint_wal};
use crate::lock::{ProcessLock, sweep_stale_lock_tree};
use crate::schema::is_sqlite_busy;
use crate::sync_index::{ensure_sqlite_tmpdir_exists, sweep_state_dir_runs_async};

use super::inventory::prune_inventory_dir_standalone;
use super::{MaintenancePolicy, MaintenanceReport};

/// Minimum age floor for sweeping `runs/sqlite-tmp` files during maintenance so live
/// SQLite `VACUUM` or statement-journal temp files are never unlinked on Unix.
const SQLITE_TMP_MIN_AGE: Duration = Duration::from_secs(24 * 3600);

struct BusyTimeoutGuard<'a> {
    conn: &'a Connection,
    restore: Duration,
}

impl Drop for BusyTimeoutGuard<'_> {
    fn drop(&mut self) {
        let _ = self.conn.busy_timeout(self.restore);
    }
}

/// Opportunistically run `VACUUM` + WAL truncate on `conn` when dead pages exceed the
/// threshold, or unconditionally when `force` is `true` (compacting half-empty B-tree pages
/// and indexes even if `freelist_count == 0`).
///
/// Lowers `busy_timeout` to 50 ms before running any PRAGMA or `VACUUM` and always restores
/// `restore_timeout` on exit, silently skipping when another process holds the DB.
pub(crate) fn maybe_vacuum_conn(
    conn: &Connection,
    min_pages: u64,
    min_free_ratio: f64,
    force: bool,
    restore_timeout: Duration,
) -> Result<bool> {
    let _guard = BusyTimeoutGuard {
        conn,
        restore: restore_timeout,
    };
    let _ = conn.busy_timeout(Duration::from_millis(50));

    if !force {
        let page_count: u64 = match conn.query_row("PRAGMA page_count;", [], |r| r.get::<_, i64>(0))
        {
            Ok(v) => v.max(0) as u64,
            Err(e) if is_sqlite_busy(&e) => return Ok(false),
            Err(e) => return Err(Error::state_store(format!("read sqlite page_count: {e}"))),
        };
        let freelist_count: u64 =
            match conn.query_row("PRAGMA freelist_count;", [], |r| r.get::<_, i64>(0)) {
                Ok(v) => v.max(0) as u64,
                Err(e) if is_sqlite_busy(&e) => return Ok(false),
                Err(e) => {
                    return Err(Error::state_store(format!(
                        "read sqlite freelist_count: {e}"
                    )));
                }
            };
        if freelist_count == 0 || page_count < min_pages {
            return Ok(false);
        }
        let ratio = (freelist_count as f64) / (page_count.max(1) as f64);
        if ratio < min_free_ratio {
            return Ok(false);
        }
    }

    ensure_sqlite_tmpdir_exists();
    match conn.execute_batch("VACUUM;") {
        Ok(()) => {
            let _ = checkpoint_wal(conn);
            Ok(true)
        }
        Err(e) if is_sqlite_busy(&e) => Ok(false),
        Err(e) => Err(Error::state_store(format!("sqlite VACUUM: {e}"))),
    }
}

fn read_maintenance_timestamp(lock: &mut ProcessLock) -> Option<i64> {
    let f = lock.file_mut();
    if f.seek(SeekFrom::Start(0)).is_err() {
        return None;
    }
    let mut buf = String::new();
    if f.read_to_string(&mut buf).is_err() {
        return None;
    }
    buf.trim().parse::<i64>().ok()
}

fn write_maintenance_timestamp(lock: &mut ProcessLock, unix_secs: i64) {
    let f = lock.file_mut();
    if f.seek(SeekFrom::Start(0)).is_ok()
        && f.set_len(0).is_ok()
        && f.write_all(format!("{unix_secs}\n").as_bytes()).is_ok()
    {
        let _ = f.flush();
        let target_mtime = if unix_secs >= 0 {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(unix_secs as u64))
                .unwrap_or_else(SystemTime::now)
        } else {
            SystemTime::now()
        };
        let _ = f.set_modified(target_mtime);
    }
}

/// Run a cross-process throttled, non-blocking housekeeping pass over `state_dir` using the
/// system wall clock.
///
/// See [`run_throttled_maintenance_with_clock`] for details and deterministic clock injection.
pub async fn run_throttled_maintenance(
    state_dir: &Path,
    actor: Option<&StateActor>,
    policy: &MaintenancePolicy,
) -> Result<MaintenanceReport> {
    run_throttled_maintenance_with_clock(state_dir, actor, policy, &SystemClock).await
}

/// Run a cross-process throttled, non-blocking housekeeping pass over `state_dir` using an
/// explicit [`Clock`] for throttling timestamps and journal/inventory retention cutoffs.
///
/// - Fast path: a single `stat` on `<state_dir>/.maintenance.lock` skips work immediately
///   when a pass ran within `policy.min_interval` (backward clock jumps self-heal).
/// - Coordination: acquires a non-blocking exclusive lock on `.maintenance.lock`; if another
///   process is already running maintenance, skips immediately without waiting.
/// - Safe scope: never creates `state_dir`, never touches rows of a running job (its
///   liveness lock is held), never deletes `IntegrityFailed`/`Completing`/
///   `NeedsReconciliation`/non-expiring `Active` operations or a resumable session that is
///   not abandoned (see [`super::OperationPrunePolicy`]), never deletes `baselines/`, and
///   never deletes non-empty v2/v3 `inventory/` shards (only empty leftover shards and
///   obsolete legacy v1 shards lacking `scope_meta`).
/// - Only sweeps `<state_dir>/runs`, never any other directory.
pub async fn run_throttled_maintenance_with_clock(
    state_dir: &Path,
    actor: Option<&StateActor>,
    policy: &MaintenancePolicy,
    clock: &dyn Clock,
) -> Result<MaintenanceReport> {
    let state_dir_owned = state_dir.to_path_buf();
    let min_interval = policy.min_interval;
    let start_secs = clock.now_unix_secs();

    let acquired: Option<(ProcessLock, i64)> = tokio::task::spawn_blocking(move || {
        if !state_dir_owned.is_dir() {
            return None;
        }
        let marker = state_dir_owned.join(".maintenance.lock");
        let min_interval_secs = i64::try_from(min_interval.as_secs()).unwrap_or(i64::MAX);
        if !min_interval.is_zero()
            && let Ok(meta) = std::fs::metadata(&marker)
            && meta.len() > 0
            && let Ok(modified) = meta.modified()
            && let Ok(mod_dur) = modified.duration_since(UNIX_EPOCH)
            && let Ok(mod_secs) = i64::try_from(mod_dur.as_secs())
            && mod_secs <= start_secs
            && start_secs - mod_secs < min_interval_secs
        {
            return None;
        }
        let mut lock = match ProcessLock::try_acquire_file_once(&marker).ok()? {
            crate::lock::TryAcquireOutcome::Acquired(lock) => lock,
            crate::lock::TryAcquireOutcome::Busy => return None,
        };
        // Treat future timestamps (`last_ts > start_secs`, e.g. backward wall-clock jump)
        // as stale so maintenance runs once and heals the stored timestamp and mtime.
        if !min_interval.is_zero()
            && let Some(last_ts) = read_maintenance_timestamp(&mut lock)
            && last_ts <= start_secs
            && start_secs - last_ts < min_interval_secs
        {
            return None;
        }
        Some((lock, start_secs))
    })
    .await
    .map_err(|e| Error::state_store(format!("maintenance lock task join: {e}")))?;

    let Some((lock, now_secs)) = acquired else {
        return Ok(MaintenanceReport::default());
    };

    let locks_dir = state_dir.join("locks");
    let lock_max_age = policy.lock_max_age;

    let sqlite_tmp_age = policy.run_min_age.max(SQLITE_TMP_MIN_AGE);
    let (swept_runs, swept_sqlite_tmp) =
        sweep_state_dir_runs_async(state_dir.to_path_buf(), policy.run_min_age, sqlite_tmp_age)
            .await;
    let swept_locks =
        tokio::task::spawn_blocking(move || sweep_stale_lock_tree(&locks_dir, lock_max_age))
            .await
            .unwrap_or(0);

    let mut pruned_operations = 0usize;
    let mut pruned_jobs = 0usize;
    let mut pruned_empty_inventories = 0usize;
    let mut pruned_legacy_inventories = 0usize;
    let mut skipped_existing_journal = false;

    if let Some(actor) = actor {
        pruned_operations = actor
            .prune_expired_operations(&policy.operations, now_secs)
            .await
            .unwrap_or(0);
        pruned_jobs = actor.prune_jobs(&policy.jobs, now_secs).await.unwrap_or(0);
        if policy.prune_empty_inventories {
            let inv = actor
                .prune_inventories(None, None, policy.empty_inventory_min_age, false, now_secs)
                .await
                .unwrap_or_default();
            pruned_empty_inventories = inv.removed_empty;
            pruned_legacy_inventories = inv.removed_legacy;
        }
    } else {
        if policy.prune_empty_inventories {
            let state_dir_inv = state_dir.to_path_buf();
            let empty_min_age = policy.empty_inventory_min_age;
            let inv = tokio::task::spawn_blocking(move || {
                prune_inventory_dir_standalone(
                    &state_dir_inv,
                    None,
                    None,
                    empty_min_age,
                    false,
                    now_secs,
                )
                .unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            pruned_empty_inventories = inv.removed_empty;
            pruned_legacy_inventories = inv.removed_legacy;
        }
        skipped_existing_journal = state_dir.join("journal.db").is_file();
    }

    // Only stamp `.maintenance.lock` if we did not skip an existing `journal.db` due to a
    // missing `actor` — otherwise a partial pass would suppress journal pruning across all
    // processes for the next `min_interval`.
    let finish_secs = clock.now_unix_secs();
    let _ = tokio::task::spawn_blocking(move || {
        let mut lock = lock;
        if !skipped_existing_journal {
            write_maintenance_timestamp(&mut lock, finish_secs);
        }
        drop(lock);
    })
    .await;

    Ok(MaintenanceReport {
        ran: true,
        swept_runs,
        swept_sqlite_tmp,
        swept_locks,
        pruned_jobs,
        pruned_operations,
        pruned_empty_inventories,
        pruned_legacy_inventories,
    })
}
