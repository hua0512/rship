//! Durable journal pruning (`jobs` & `operations`), executed on the `StateActor` worker
//! thread. The dry-run job preview also runs on read-only connections
//! ([`crate::JournalInspector`]).
//!
//! Journal rows carry no liveness of their own: a row belongs to a *running* job when that
//! job's liveness lock (`<state_dir>/locks/jobs/<job>.lock`, see [`crate::liveness`]) is
//! held. Pruning never touches rows of a running job.

use rship_core::{Error, Result};
use rusqlite::{Connection, ToSql, params};
use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::liveness::{JobProbeGuard, lock_job_if_not_running};
use crate::maintenance::{JobPrunePolicy, JobPruneReport, OperationPrunePolicy};

/// Minimum staleness floor for pruning `status = 'running'` job rows even under
/// `include_non_terminal = true` with a short `--older-than`. Jobs started by rship versions
/// without job liveness locks are not detectable as running, so this floor still protects
/// them.
const RUNNING_JOB_STALE_FLOOR_SECS: i64 = 3600;

/// Outcome of probing a job before removing its rows.
enum JobGate {
    Free(JobProbeGuard),
    Running,
}

fn gate_job(state_dir: Option<&Path>, job_id: &str) -> JobGate {
    match state_dir {
        // In-memory stores have no other process and no job locks.
        None => JobGate::Free(JobProbeGuard::without_lock_file()),
        Some(dir) => match lock_job_if_not_running(dir, job_id, false) {
            Some(guard) => JobGate::Free(guard),
            None => JobGate::Running,
        },
    }
}

/// Build the `WHERE` clause (and its parameters) selecting jobs eligible under `policy`.
fn job_prune_filter(policy: &JobPrunePolicy, now_unix_secs: i64) -> (&'static str, Vec<i64>) {
    let max_age_secs = i64::try_from(policy.max_age.as_secs()).unwrap_or(i64::MAX);
    let cutoff = now_unix_secs.saturating_sub(max_age_secs);
    let running_cutoff = cutoff.min(now_unix_secs.saturating_sub(RUNNING_JOB_STALE_FLOOR_SECS));
    let keep_recent = i64::try_from(policy.keep_recent).unwrap_or(i64::MAX);

    // `rowid NOT IN (SELECT rowid ...)` lets SQLite serve the subquery from a pure covering
    // index scan on `idx_jobs_updated_created(updated_at, created_at)`.
    if policy.include_non_terminal {
        (
            "updated_at <= ?1
             AND (status != 'running' OR updated_at <= ?3)
             AND rowid NOT IN (
                 SELECT rowid FROM jobs
                 ORDER BY updated_at DESC, created_at DESC, rowid DESC
                 LIMIT ?2
             )",
            vec![cutoff, keep_recent, running_cutoff],
        )
    } else {
        // Terminal jobs after `max_age`; failed, paused and interrupted jobs only once they
        // have been untouched for `abandoned_after` (`i64::MIN` disables that branch).
        let abandoned_cutoff = policy.abandoned_after.map_or(i64::MIN, |d| {
            now_unix_secs.saturating_sub(i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        });
        (
            "(
                 (status IN ('completed', 'completed_with_conflicts') AND updated_at <= ?1)
                 OR (status NOT IN ('completed', 'completed_with_conflicts')
                     AND updated_at <= ?4
                     AND (status != 'running' OR updated_at <= ?3))
             )
             AND rowid NOT IN (
                 SELECT rowid FROM jobs
                 ORDER BY updated_at DESC, created_at DESC, rowid DESC
                 LIMIT ?2
             )",
            vec![cutoff, keep_recent, running_cutoff, abandoned_cutoff],
        )
    }
}

fn collect_strings(
    conn: &Connection,
    sql: &str,
    params: &[&dyn ToSql],
    what: &str,
) -> Result<Vec<String>> {
    let mut stmt = conn
        .prepare(sql)
        .map_err(|e| Error::state_store(format!("prepare {what}: {e}")))?;
    let rows = stmt
        .query_map(params, |r| r.get::<_, String>(0))
        .map_err(|e| Error::state_store(format!("query {what}: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| Error::state_store(format!("read {what}: {e}")))?);
    }
    Ok(out)
}

/// Count the jobs `policy` would prune, without writing anything. Jobs whose only
/// remaining operations are listed in `ignore_op_ids` (deleted by the same `rship gc` pass)
/// count as prunable; running jobs are reported separately.
pub(crate) fn preview_prune_jobs(
    conn: &Connection,
    policy: JobPrunePolicy,
    now_unix_secs: i64,
    ignore_op_ids: &[String],
    state_dir: Option<&Path>,
) -> Result<JobPruneReport> {
    let (base_where, values) = job_prune_filter(&policy, now_unix_secs);
    let params: Vec<&dyn ToSql> = values.iter().map(|v| v as &dyn ToSql).collect();

    let candidates = if ignore_op_ids.is_empty() {
        collect_strings(
            conn,
            &format!(
                "SELECT job_id FROM jobs
                 WHERE {base_where}
                   AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.job_id = jobs.job_id)"
            ),
            &params,
            "prunable jobs",
        )?
    } else {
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
        collect_strings(
            conn,
            &format!("SELECT job_id FROM jobs WHERE {base_where}"),
            &params,
            "dry-run jobs scan",
        )?
        .into_iter()
        .filter(|job_id| !protected_job_ids.contains(job_id))
        .collect()
    };

    let mut report = JobPruneReport::default();
    for job_id in candidates {
        match gate_job(state_dir, &job_id) {
            JobGate::Free(_) => report.pruned += 1,
            JobGate::Running => report.skipped_running.push(job_id),
        }
    }
    Ok(report)
}

pub(crate) fn execute_prune_jobs(
    conn: &mut Connection,
    policy: JobPrunePolicy,
    now_unix_secs: i64,
    dry_run: bool,
    ignore_op_ids: &[String],
    state_dir: Option<&Path>,
) -> Result<JobPruneReport> {
    if dry_run {
        return preview_prune_jobs(conn, policy, now_unix_secs, ignore_op_ids, state_dir);
    }
    let (base_where, values) = job_prune_filter(&policy, now_unix_secs);
    let params: Vec<&dyn ToSql> = values.iter().map(|v| v as &dyn ToSql).collect();

    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin prune jobs tx: {e}")))?;
    let candidates = collect_strings(
        &tx,
        &format!(
            "SELECT job_id FROM jobs
             WHERE {base_where}
               AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.job_id = jobs.job_id)"
        ),
        &params,
        "prunable jobs",
    )?;

    let mut report = JobPruneReport::default();
    // Probe guards stay held until the deletes commit, so a job cannot start meanwhile.
    let mut guards = Vec::new();
    {
        let mut del = tx
            .prepare(
                "DELETE FROM jobs
                 WHERE job_id = ?1
                   AND NOT EXISTS (SELECT 1 FROM operations o WHERE o.job_id = jobs.job_id)",
            )
            .map_err(|e| Error::state_store(format!("prepare prune job: {e}")))?;
        for job_id in candidates {
            match gate_job(state_dir, &job_id) {
                JobGate::Running => report.skipped_running.push(job_id),
                JobGate::Free(guard) => {
                    report.pruned += del
                        .execute([&job_id])
                        .map_err(|e| Error::state_store(format!("prune jobs: {e}")))?;
                    guards.push(guard);
                }
            }
        }
    }
    tx.commit()
        .map_err(|e| Error::state_store(format!("commit prune jobs tx: {e}")))?;
    drop(guards);
    Ok(report)
}

pub(crate) fn execute_prune_expired_operations(
    conn: &mut Connection,
    policy: OperationPrunePolicy,
    now_unix_secs: i64,
    state_dir: Option<&Path>,
) -> Result<usize> {
    let abandon_secs = i64::try_from(policy.abandoned_after.as_secs()).unwrap_or(i64::MAX);
    let stale_secs = i64::try_from(policy.stale_intent_age.as_secs()).unwrap_or(i64::MAX);
    let abandon_cutoff = now_unix_secs.saturating_sub(abandon_secs);
    let stale_cutoff = now_unix_secs.saturating_sub(stale_secs);

    // Strictly provider-agnostic safety filter:
    // - NEVER removes `integrity_failed`, `completing`, `needs_reconciliation`, or `active`
    //   rows with `expires_at IS NULL` (their remote session needs an explicit abort).
    // - An expiring `active` row goes only once it is abandoned: neither the row nor its job
    //   has been touched for `abandoned_after`, and its local deadline passed that long ago
    //   too. A passed `expires_at` alone proves nothing (OneDrive, for one, extends the
    //   deadline server-side); only the backend can say at resume time that a session expired.
    // - Rows of a running job are filtered out below.
    // - `operation_parts` rows cascade-delete via `ON DELETE CASCADE`.
    const PREDICATE: &str = "
        (state = 'intent' AND session_token IS NULL AND updated_at <= ?2)
        OR (state IN ('aborted', 'expired', 'verified') AND updated_at <= ?2)
        OR (state = 'active' AND expires_at IS NOT NULL
            AND expires_at <= ?1 AND updated_at <= ?1
            AND NOT EXISTS (
                SELECT 1 FROM jobs j
                WHERE j.job_id = operations.job_id AND j.updated_at > ?1
            ))
    ";

    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin prune expired ops tx: {e}")))?;

    let candidates: Vec<(String, String)> = {
        let mut stmt = tx
            .prepare(&format!(
                "SELECT op_id, job_id FROM operations WHERE {PREDICATE}"
            ))
            .map_err(|e| Error::state_store(format!("prepare select expired ops: {e}")))?;
        let rows = stmt
            .query_map(params![abandon_cutoff, stale_cutoff], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| Error::state_store(format!("query expired ops: {e}")))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| Error::state_store(format!("read expired op: {e}")))?);
        }
        out
    };

    let mut gates: HashMap<String, Option<JobProbeGuard>> = HashMap::new();
    let mut deleted = 0usize;
    {
        let mut del = tx
            .prepare("DELETE FROM operations WHERE op_id = ?1")
            .map_err(|e| Error::state_store(format!("prepare delete expired op: {e}")))?;
        for (op_id, job_id) in candidates {
            let free = gates
                .entry(job_id)
                .or_insert_with_key(|job_id| match gate_job(state_dir, job_id) {
                    JobGate::Free(guard) => Some(guard),
                    JobGate::Running => None,
                })
                .is_some();
            if free {
                deleted += del
                    .execute([&op_id])
                    .map_err(|e| Error::state_store(format!("delete expired op: {e}")))?;
            }
        }
    }
    tx.commit()
        .map_err(|e| Error::state_store(format!("commit prune expired ops tx: {e}")))?;
    drop(gates);
    Ok(deleted)
}
