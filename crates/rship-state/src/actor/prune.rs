//! Durable journal pruning (`jobs` & `operations`) and in-memory inventory pruning
//! executed on the `StateActor` worker thread.

use rship_core::{Error, Result};
use rusqlite::{Connection, ToSql, params};
use std::collections::HashSet;
use std::sync::RwLock;
use std::time::Duration;

use super::{ActiveOpIndex, ActorState};
use crate::maintenance::{
    InventoryPruneAction, InventoryPruneReport, JobPrunePolicy, OperationPrunePolicy,
    classify_inventory_shard, delete_remote_rows_in_conn, inspect_inventory_conn_with_need,
};

/// Minimum staleness floor for pruning `status = 'running'` job rows even under
/// `include_non_terminal = true` with a short `--older-than` (protects active in-flight
/// transfers whose small single-shot writes or initial scan have 0 rows in `operations`).
const RUNNING_JOB_STALE_FLOOR_SECS: i64 = 3600;

pub(super) fn execute_prune_jobs(
    conn: &mut Connection,
    policy: JobPrunePolicy,
    now_unix_secs: i64,
    dry_run: bool,
    ignore_op_ids: &[String],
) -> Result<usize> {
    let max_age_secs = i64::try_from(policy.max_age.as_secs()).unwrap_or(i64::MAX);
    let cutoff = now_unix_secs.saturating_sub(max_age_secs);
    let running_cutoff = cutoff.min(now_unix_secs.saturating_sub(RUNNING_JOB_STALE_FLOOR_SECS));
    let keep_recent = i64::try_from(policy.keep_recent).unwrap_or(i64::MAX);

    // Use `rowid NOT IN (SELECT rowid ...)` so SQLite serves the subquery from a pure
    // covering index scan on `idx_jobs_updated_created(updated_at, created_at)`.
    let (base_where, param_vals): (&str, Vec<&dyn ToSql>) = if policy.include_non_terminal {
        (
            "updated_at <= ?1
             AND (status != 'running' OR updated_at <= ?3)
             AND rowid NOT IN (
                 SELECT rowid FROM jobs
                 ORDER BY updated_at DESC, created_at DESC, rowid DESC
                 LIMIT ?2
             )",
            vec![&cutoff, &keep_recent, &running_cutoff],
        )
    } else {
        (
            "status IN ('completed', 'completed_with_conflicts')
             AND updated_at <= ?1
             AND rowid NOT IN (
                 SELECT rowid FROM jobs
                 ORDER BY updated_at DESC, created_at DESC, rowid DESC
                 LIMIT ?2
             )",
            vec![&cutoff, &keep_recent],
        )
    };

    if dry_run {
        if ignore_op_ids.is_empty() {
            let count: i64 = conn
                .query_row(
                    &format!(
                        "SELECT COUNT(*) FROM jobs
                         WHERE {base_where}
                           AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.job_id = jobs.job_id)"
                    ),
                    param_vals.as_slice(),
                    |r| r.get(0),
                )
                .map_err(|e| Error::state_store(format!("count prunable jobs: {e}")))?;
            return Ok(count.max(0) as usize);
        }
        let ignored: HashSet<&str> = ignore_op_ids.iter().map(String::as_str).collect();
        let mut protected_job_ids: HashSet<String> = HashSet::new();
        {
            let mut stmt = conn
                .prepare("SELECT op_id, job_id FROM operations")
                .map_err(|e| Error::state_store(format!("prepare dry-run ops scan: {e}")))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| Error::state_store(format!("query dry-run ops scan: {e}")))?;
            for r in rows {
                let (op_id, job_id) =
                    r.map_err(|e| Error::state_store(format!("read dry-run op: {e}")))?;
                if !ignored.contains(op_id.as_str()) {
                    protected_job_ids.insert(job_id);
                }
            }
        }
        let mut stmt = conn
            .prepare(&format!("SELECT job_id FROM jobs WHERE {base_where}"))
            .map_err(|e| Error::state_store(format!("prepare dry-run jobs scan: {e}")))?;
        let rows = stmt
            .query_map(param_vals.as_slice(), |r| r.get::<_, String>(0))
            .map_err(|e| Error::state_store(format!("query dry-run jobs scan: {e}")))?;
        let mut count = 0usize;
        for r in rows {
            let job_id = r.map_err(|e| Error::state_store(format!("read dry-run job_id: {e}")))?;
            if !protected_job_ids.contains(&job_id) {
                count += 1;
            }
        }
        return Ok(count);
    }

    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin prune jobs tx: {e}")))?;
    let deleted = tx
        .execute(
            &format!(
                "DELETE FROM jobs
                 WHERE {base_where}
                   AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.job_id = jobs.job_id)"
            ),
            param_vals.as_slice(),
        )
        .map_err(|e| Error::state_store(format!("prune jobs: {e}")))?;
    tx.commit()
        .map_err(|e| Error::state_store(format!("commit prune jobs tx: {e}")))?;
    Ok(deleted)
}

pub(super) fn execute_prune_expired_operations(
    conn: &mut Connection,
    policy: OperationPrunePolicy,
    now_unix_secs: i64,
    active_ops: &RwLock<ActiveOpIndex>,
) -> Result<usize> {
    let grace_secs = i64::try_from(policy.expiry_grace.as_secs()).unwrap_or(i64::MAX);
    let stale_secs = i64::try_from(policy.stale_intent_age.as_secs()).unwrap_or(i64::MAX);
    let expired_cutoff = now_unix_secs.saturating_sub(grace_secs);
    let stale_cutoff = now_unix_secs.saturating_sub(stale_secs);

    // Strictly provider-agnostic safety filter:
    // - NEVER removes `integrity_failed`, `completing`, `needs_reconciliation`,
    //   or `active` rows with `expires_at IS NULL`.
    // - `operation_parts` rows cascade-delete via `ON DELETE CASCADE`.
    const PREDICATE: &str = "
        (state = 'active' AND expires_at IS NOT NULL AND expires_at <= ?1)
        OR (state = 'intent' AND session_token IS NULL AND updated_at <= ?2)
        OR (state IN ('aborted', 'expired', 'verified') AND updated_at <= ?2)
    ";

    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin prune expired ops tx: {e}")))?;

    let deleted_ids: Vec<String> = {
        let mut stmt = tx
            .prepare(&format!("SELECT op_id FROM operations WHERE {PREDICATE}"))
            .map_err(|e| Error::state_store(format!("prepare select expired ops: {e}")))?;
        let rows = stmt
            .query_map(params![expired_cutoff, stale_cutoff], |r| {
                r.get::<_, String>(0)
            })
            .map_err(|e| Error::state_store(format!("query expired ops: {e}")))?;
        let mut ids = Vec::new();
        for r in rows {
            ids.push(r.map_err(|e| Error::state_store(format!("read expired op_id: {e}")))?);
        }
        ids
    };

    if deleted_ids.is_empty() {
        tx.commit()
            .map_err(|e| Error::state_store(format!("commit empty prune expired ops tx: {e}")))?;
        return Ok(0);
    }

    let deleted = tx
        .execute(
            &format!("DELETE FROM operations WHERE {PREDICATE}"),
            params![expired_cutoff, stale_cutoff],
        )
        .map_err(|e| Error::state_store(format!("delete expired ops: {e}")))?;
    tx.commit()
        .map_err(|e| Error::state_store(format!("commit prune expired ops tx: {e}")))?;

    if let Ok(mut idx_map) = active_ops.write() {
        for op_id in &deleted_ids {
            idx_map.remove(op_id);
        }
    }
    Ok(deleted)
}

pub(super) fn delete_remote_inventories_in_memory(
    state: &mut ActorState,
    remote_name: &str,
) -> Result<usize> {
    let mut removed = 0usize;
    let mut empty_keys = Vec::new();
    for (key, shard) in &mut state.inventories {
        let deleted = delete_remote_rows_in_conn(&shard.conn, remote_name)?;
        if deleted > 0 {
            removed += 1;
            let still_has_rows = inspect_inventory_conn_with_need(&shard.conn, false, false)?
                .is_some_and(|i| i.has_any_rows);
            if !still_has_rows {
                empty_keys.push(key.clone());
            }
        }
    }
    for k in empty_keys {
        state.inventories.remove(&k);
    }
    Ok(removed)
}

pub(super) fn prune_inventories_in_memory(
    state: &mut ActorState,
    active_remotes: Option<&HashSet<String>>,
    max_idle_age: Option<Duration>,
    dry_run: bool,
    now_unix_secs: i64,
) -> Result<InventoryPruneReport> {
    let mut report = InventoryPruneReport::default();
    let mut drop_keys = Vec::new();
    let need_remotes = active_remotes.is_some();
    let need_max_updated_at = max_idle_age.is_some();

    for (key, shard) in &mut state.inventories {
        report.scanned += 1;
        let Some(inspection) =
            inspect_inventory_conn_with_need(&shard.conn, need_remotes, need_max_updated_at)?
        else {
            continue;
        };
        let Some(action) = classify_inventory_shard(
            &inspection,
            None,
            active_remotes,
            max_idle_age,
            Duration::ZERO,
            now_unix_secs,
        ) else {
            continue;
        };

        match action {
            InventoryPruneAction::RemoveEmpty => {
                if !dry_run {
                    drop_keys.push(key.clone());
                }
                report.removed_empty += 1;
            }
            InventoryPruneAction::RemoveOrphan => {
                if !dry_run {
                    drop_keys.push(key.clone());
                }
                report.removed_orphans += 1;
            }
            InventoryPruneAction::RemoveIdle => {
                if !dry_run {
                    drop_keys.push(key.clone());
                }
                report.removed_idle += 1;
            }
            InventoryPruneAction::DeletePartialOrphans(orphans) => {
                if !dry_run {
                    for orphan in &orphans {
                        let _ = delete_remote_rows_in_conn(&shard.conn, orphan);
                    }
                }
                report.removed_orphans += 1;
            }
        }
    }

    for k in drop_keys {
        state.inventories.remove(&k);
    }
    Ok(report)
}
