//! Baseline shard accounting (`rship status`/`rship gc`) and explicit pruning
//! (`rship gc --prune-baselines --older-than <D>`).
//!
//! Baselines are never removed automatically: losing a pair's baseline silently changes what
//! the next `bisync` (or baseline-assisted `sync`) does. The explicit prune selects shards by
//! last-use time, which is the newest mtime of the shard's `.db`/`-wal` files; a
//! [`crate::StateActor`] refreshes the `.db` mtime whenever it opens a shard, so reads count
//! as use. Pairs leased by a process that is using them are skipped.

use rship_core::{Error, Result};
use rusqlite::{Connection, params};
use std::path::Path;
use std::time::Duration;

use super::inventory::{sqlite_file_group_bytes, sqlite_file_group_mtime_secs};
use super::{BaselinePruneReport, PrunedBaselinePair};
use crate::actor::remove_sqlite_files;
use crate::liveness::{
    PairExclusive, remove_lease_file_while_locked, safe_file_stem, try_lock_pair_exclusive,
};

/// Number and total on-disk size of baseline shards under `<state_dir>/baselines/`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BaselineUsage {
    /// Number of `<pair>.db` shards.
    pub shards: usize,
    /// Total bytes of the shards including `-wal` and `-shm` files.
    pub bytes: u64,
}

fn shard_paths(state_dir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(entries) = std::fs::read_dir(state_dir.join("baselines")) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("db"))
        .collect()
}

/// Count baseline shards and their total size without opening or modifying anything.
pub fn baseline_usage(state_dir: &Path) -> BaselineUsage {
    let mut usage = BaselineUsage::default();
    for path in shard_paths(state_dir) {
        usage.shards += 1;
        usage.bytes += sqlite_file_group_bytes(&path);
    }
    usage
}

/// Remove (or, with `dry_run`, only report) baseline shards last used before
/// `now - older_than`, together with their `bisync_state` rows in `journal`, skipping leased
/// pairs. `before_remove(stem)` runs right before a shard's files are unlinked so the caller
/// can close its own connection. `bisync_state` rows without a shard that are older than the
/// cutoff are removed too.
pub(crate) fn prune_baseline_dir(
    state_dir: &Path,
    journal: Option<&Connection>,
    older_than: Duration,
    now_unix_secs: i64,
    dry_run: bool,
    mut before_remove: impl FnMut(&str),
) -> Result<BaselinePruneReport> {
    let cutoff =
        now_unix_secs.saturating_sub(i64::try_from(older_than.as_secs()).unwrap_or(i64::MAX));
    let mut report = BaselinePruneReport::default();

    for path in shard_paths(state_dir) {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned) else {
            continue;
        };
        report.scanned += 1;
        let last_used = sqlite_file_group_mtime_secs(&path);
        // Unknown or recent last use: keep.
        if !last_used.is_some_and(|t| t <= cutoff) {
            continue;
        }
        let bytes = sqlite_file_group_bytes(&path);
        let lease = match try_lock_pair_exclusive(state_dir, &stem, !dry_run) {
            PairExclusive::InUse => {
                report.skipped_in_use += 1;
                continue;
            }
            PairExclusive::Free(lease) => lease,
        };
        if !dry_run {
            before_remove(&stem);
            if let Err(e) = remove_sqlite_files(&path) {
                report
                    .errors
                    .push(format!("remove baseline shard `{stem}`: {e}"));
                continue;
            }
            if let Some(conn) = journal
                && let Err(e) =
                    conn.execute("DELETE FROM bisync_state WHERE pair_key = ?1", [&stem])
            {
                report
                    .errors
                    .push(format!("remove bisync_state for `{stem}`: {e}"));
            }
            if let Some(lock) = lease {
                remove_lease_file_while_locked(lock);
            }
        }
        report.reclaimed_bytes += bytes;
        report.removed.push(PrunedBaselinePair {
            pair_key: stem,
            bytes,
            last_used_unix_secs: last_used,
        });
    }

    if let Some(conn) = journal {
        let orphans: Vec<String> = {
            let mut stmt = conn
                .prepare("SELECT pair_key FROM bisync_state WHERE updated_at <= ?1")
                .map_err(|e| Error::state_store(format!("prepare bisync_state scan: {e}")))?;
            let rows = stmt
                .query_map(params![cutoff], |r| r.get::<_, String>(0))
                .map_err(|e| Error::state_store(format!("query bisync_state scan: {e}")))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| Error::state_store(format!("read bisync_state: {e}")))?);
            }
            out
        };
        for pair_key in orphans {
            let stem = safe_file_stem(&pair_key);
            if state_dir
                .join("baselines")
                .join(format!("{stem}.db"))
                .exists()
            {
                continue;
            }
            let lease = match try_lock_pair_exclusive(state_dir, &stem, !dry_run) {
                PairExclusive::InUse => continue,
                PairExclusive::Free(lease) => lease,
            };
            if !dry_run {
                if let Err(e) =
                    conn.execute("DELETE FROM bisync_state WHERE pair_key = ?1", [&pair_key])
                {
                    report
                        .errors
                        .push(format!("remove orphan bisync_state `{pair_key}`: {e}"));
                    continue;
                }
                if let Some(lock) = lease {
                    remove_lease_file_while_locked(lock);
                }
            }
            report.removed_orphan_bisync_states += 1;
        }
    }
    Ok(report)
}
