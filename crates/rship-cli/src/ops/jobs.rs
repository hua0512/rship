//! Durable SQLite journal & job lifecycle commands: `resume`, `status`, `gc`.

use anyhow::Result;
use futures::StreamExt;
use rship_core::state::{JobRecord, JobStatus, JournalStore, OperationRecord, OperationState};
use std::collections::{BTreeSet, HashMap};
use std::process::ExitCode;

use crate::errors;
use crate::ops::CliRuntime;
use crate::ops::transfer::{
    PersistedJobOptions, ResolvedTransferRequest, ResumeOverrides, execute_resolved_transfer,
};
use crate::providers::abort_operation_for_gc;
use crate::ui;

pub async fn execute_resume(
    job_id: String,
    overrides: ResumeOverrides,
    rt: &mut CliRuntime<'_>,
) -> Result<ExitCode> {
    let actor = rt.state_actor()?;
    let Some(job) = actor.get_job(&job_id).await? else {
        return Err(rship_core::Error::not_found(format!(
            "job `{job_id}` not found in {}",
            rt.paths.journal_db_path().display()
        ))
        .into());
    };
    let mut persisted: PersistedJobOptions = job
        .options_json
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| PersistedJobOptions {
            transfers: rt.app_cfg.defaults.transfers,
            part_concurrency: rt.app_cfg.defaults.part_concurrency,
            ..Default::default()
        });
    if persisted.filters.files_from.is_none()
        && let Some(ref ff_path) = persisted.filters.files_from_path
    {
        let text = std::fs::read_to_string(ff_path).map_err(|e| {
            rship_core::Error::io(
                format!("reload --files-from manifest `{ff_path}` for resume"),
                e,
            )
        })?;
        persisted.filters.files_from = Some(rship_core::filter::parse_files_from(&text));
    }
    let req = ResolvedTransferRequest::from_persisted(job_id, job, persisted, overrides);
    Box::pin(execute_resolved_transfer(req, rt)).await
}

/// A `running` job row whose liveness lock no process holds was interrupted (crash, kill,
/// power loss); it can be resumed.
fn effective_status(job: &JobRecord, running: bool) -> &'static str {
    if job.status == JobStatus::Running && !running {
        "interrupted"
    } else {
        job.status.as_str()
    }
}

pub async fn execute_status(limit: usize, json: bool, rt: &mut CliRuntime<'_>) -> Result<ExitCode> {
    // Read-only: never create the state dir, migrate the schema, or create `-wal`/`-shm`
    // (a `StateActor` would). A missing journal simply has no jobs yet.
    let state_dir = rt.paths.state_dir.clone();
    let (jobs, ops) = {
        let dir = state_dir.clone();
        tokio::task::spawn_blocking(move || -> Result<_> {
            match rship_state::JournalInspector::open(&dir)? {
                Some(inspector) => Ok((inspector.list_jobs(limit)?, inspector.list_operations()?)),
                None => Ok((Vec::new(), Vec::new())),
            }
        })
        .await
        .map_err(|e| anyhow::anyhow!("read journal: {e}"))??
    };
    let running: Vec<bool> = jobs
        .iter()
        .map(|j| rship_state::probe_job(&state_dir, &j.job_id).is_running())
        .collect();
    let baselines = rship_state::baseline_usage(&state_dir);
    if json {
        let jobs_json: Vec<serde_json::Value> = jobs
            .iter()
            .zip(&running)
            .map(|(j, &is_running)| {
                let mut v = serde_json::to_value(j).unwrap_or(serde_json::Value::Null);
                if let Some(obj) = v.as_object_mut() {
                    obj.insert(
                        "status".into(),
                        serde_json::Value::from(effective_status(j, is_running)),
                    );
                    obj.insert("running".into(), serde_json::Value::from(is_running));
                }
                v
            })
            .collect();
        outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "jobs": jobs_json,
                "active_operations": ops,
                "baselines": {
                    "shards": baselines.shards,
                    "bytes": baselines.bytes,
                },
            }))?
        )?;
    } else {
        let st = ui::Style::stdout();
        outln!(
            "{} {}",
            st.bold("Recent jobs"),
            st.dim(&format!("({})", jobs.len()))
        )?;
        let mut interrupted: Vec<&str> = Vec::new();
        if jobs.is_empty() {
            outln!("  {}", st.dim("No recent jobs."))?;
        } else {
            for (j, &is_running) in jobs.iter().zip(&running) {
                let status = effective_status(j, is_running);
                if status == "interrupted" {
                    interrupted.push(&j.job_id);
                }
                let bytes_str = format!(
                    "{}/{}",
                    rship_core::progress::format_human_bytes(j.bytes_done),
                    rship_core::progress::format_human_bytes(j.bytes_total)
                );
                outln!(
                    "  {}  {:<4}  {}  {}  {}  {} {} {}",
                    st.dim(&j.job_id),
                    st.bold(j.mode.as_str()),
                    st.status_badge(&format!("{status:<18}")),
                    st.dim(&format!("{}/{} files", j.files_done, j.files_total)),
                    st.dim(&format!("{bytes_str:>19}")),
                    j.src_spec,
                    st.sym_arrow(),
                    j.dst_spec
                )?;
            }
        }
        if let Some(first) = interrupted.first() {
            outln!(
                "  {} {} interrupted job(s) can be resumed, e.g. {}",
                st.sym_warn(),
                interrupted.len(),
                st.accent_bold(&format!("rship resume {first}"))
            )?;
        }
        outln!(
            "\n{} {}",
            st.bold("Active / resumable operations"),
            st.dim(&format!("({})", ops.len()))
        )?;
        if ops.is_empty() {
            outln!("  {}", st.dim("No active operations."))?;
        } else {
            for o in &ops {
                let off_str = format!(
                    "{}/{}",
                    rship_core::progress::format_human_bytes(o.confirmed_offset),
                    rship_core::progress::format_human_bytes(o.src_version.size)
                );
                outln!(
                    "  {}  {}  {}  {}  {}",
                    st.dim(&o.op_id),
                    st.dim(&format!("job={}", o.job_id)),
                    st.status_badge(&format!("{:<10}", o.state.as_str())),
                    st.dim(&off_str),
                    o.dst_nfc_path
                )?;
            }
        }
        outln!(
            "\n{} {}",
            st.bold("Baselines"),
            st.dim(&format!(
                "{} pair shard(s), {}",
                baselines.shards,
                rship_core::progress::format_human_bytes(baselines.bytes)
            ))
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

pub struct GcRequest {
    pub all: bool,
    pub remote_multipart: Option<String>,
    pub older_than: Option<String>,
    pub prune_inventory: bool,
    pub prune_baselines: bool,
    pub vacuum: bool,
    pub dry_run: bool,
    pub json: bool,
}

fn parse_non_negative_duration_secs(raw: &str) -> Result<(i64, i64)> {
    let ns = rship_core::filter::parse_duration_nanos(raw)?;
    if ns < 0 {
        return Err(rship_core::Error::config(format!(
            "--older-than must be non-negative (got `{raw}`)"
        ))
        .into());
    }
    let secs = if ns == 0 {
        0
    } else {
        ns.saturating_add(999_999_999) / 1_000_000_000
    };
    Ok((ns, secs))
}

const DEFAULT_INTENT_STALE_SECS: i64 = 24 * 3600;
const MIN_LIVE_INTENT_FLOOR_SECS: i64 = 3600;
const DEFAULT_LOCK_AND_TMP_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

#[derive(Default)]
struct GcSummary {
    dry_run: bool,
    cleaned_operations: usize,
    pruned_jobs: usize,
    swept_runs: usize,
    swept_sqlite_tmp: usize,
    swept_locks: usize,
    inventory: rship_state::InventoryPruneReport,
    /// `Some` when `--prune-baselines` ran.
    baselines_pruned: Option<rship_state::BaselinePruneReport>,
    /// Baseline shards on disk after this pass (or now, in dry-run mode).
    baselines_left: rship_state::BaselineUsage,
    /// Jobs that matched but were skipped because a process is running them.
    skipped_running_jobs: BTreeSet<String>,
    /// Operations of those jobs that matched but were skipped.
    skipped_running_operations: usize,
    vacuumed: bool,
    errors: Vec<String>,
}

fn build_gc_job_policy(
    all: bool,
    prune_inventory: bool,
    explicit_older_than: Option<std::time::Duration>,
) -> rship_state::JobPrunePolicy {
    let default_job_max_age = std::time::Duration::from_secs(30 * 86_400);
    if all {
        rship_state::JobPrunePolicy {
            max_age: explicit_older_than.unwrap_or(default_job_max_age),
            keep_recent: if explicit_older_than.is_some() {
                0
            } else {
                100
            },
            include_non_terminal: true,
            abandoned_after: None,
        }
    } else if prune_inventory {
        // `--prune-inventory --older-than <D>` targets idle inventory caches; keep the safe
        // default job-history floor so pruning inventories never wipes recent jobs.
        rship_state::JobPrunePolicy::default()
    } else if let Some(age) = explicit_older_than {
        rship_state::JobPrunePolicy {
            max_age: age,
            keep_recent: 0,
            ..rship_state::JobPrunePolicy::default()
        }
    } else {
        rship_state::JobPrunePolicy::default()
    }
}

/// Whether an `active` (resumable) row is abandoned, by the rule automatic maintenance uses
/// (`OperationPrunePolicy`): it has a local deadline, and the row, that deadline, and its job
/// row (if any) are all older than `window`. A passed `expires_at` alone proves nothing; only
/// the backend can say at resume time that a session expired. Running jobs are filtered out
/// separately.
fn is_abandoned_active_op(
    op: &OperationRecord,
    window: std::time::Duration,
    now_secs: i64,
    job_updated_at: &HashMap<String, i64>,
) -> bool {
    let cutoff = now_secs.saturating_sub(i64::try_from(window.as_secs()).unwrap_or(i64::MAX));
    op.state == OperationState::Active
        && op.expires_at.is_some_and(|exp| exp <= cutoff)
        && op.updated_at <= cutoff
        && job_updated_at
            .get(&op.job_id)
            .is_none_or(|&updated| updated <= cutoff)
}

fn is_op_eligible_for_gc(
    op: &OperationRecord,
    all: bool,
    prune_inventory: bool,
    explicit_older_than: Option<std::time::Duration>,
    now_secs: i64,
    job_updated_at: &HashMap<String, i64>,
) -> bool {
    // Integrity markers protect a corrupt destination from being trusted by a later
    // skip or `move`; only a verified transfer of that path may clear them.
    if op.state == OperationState::IntegrityFailed {
        return false;
    }
    let is_older_than_cutoff = explicit_older_than.is_some_and(|age| {
        let cutoff = now_secs.saturating_sub(i64::try_from(age.as_secs()).unwrap_or(i64::MAX));
        op.updated_at <= cutoff
    });
    if all {
        // `--all` explicitly opts into live `Active`, `Completing`, `Intent`, and
        // `NeedsReconciliation` rows; `--older-than` narrows `--all` rather than bypassing it.
        return explicit_older_than.is_none() || is_older_than_cutoff;
    }
    // Without `--all`:
    // - NEVER delete `Completing`, `NeedsReconciliation`, or non-expiring `Active` ops.
    // - Delete an expiring `Active` op only once it is abandoned (30 days, or `--older-than`).
    // - Protect in-flight `Intent` rows (`session_token.is_none()` + minimum staleness floor).
    // - When `--older-than` is passed without `--prune-inventory`, narrow eligible ops by age.
    let op_age_filter = if prune_inventory {
        None
    } else {
        explicit_older_than
    };
    let matches_age = op_age_filter.is_none() || is_older_than_cutoff;
    match op.state {
        OperationState::Verified | OperationState::Aborted | OperationState::Expired => matches_age,
        OperationState::Active => is_abandoned_active_op(
            op,
            op_age_filter.unwrap_or(rship_state::OperationPrunePolicy::default().abandoned_after),
            now_secs,
            job_updated_at,
        ),
        OperationState::Intent => {
            let intent_age_secs = op_age_filter.map_or(DEFAULT_INTENT_STALE_SECS, |d| {
                i64::try_from(d.as_secs())
                    .unwrap_or(i64::MAX)
                    .max(MIN_LIVE_INTENT_FLOOR_SECS)
            });
            op.session_token.is_none() && op.updated_at <= now_secs.saturating_sub(intent_age_secs)
        }
        OperationState::Completing
        | OperationState::NeedsReconciliation
        | OperationState::IntegrityFailed
        | _ => false,
    }
}

/// Never abort `Completing`, `NeedsReconciliation`, or `Verified` operations (commit may still
/// be in flight or already finalized). Every removed `Active` session is aborted remotely, with
/// or without `--all` (an already-expired session reports not-found, which counts as done);
/// already aborted or expired rows only need their local staging cleaned.
fn op_needs_abort_for_gc(op: &OperationRecord) -> bool {
    match op.state {
        OperationState::Completing
        | OperationState::NeedsReconciliation
        | OperationState::Verified => false,
        OperationState::Active => true,
        OperationState::Intent => op.session_token.is_some() || op.backend_kind == "local",
        OperationState::Aborted | OperationState::Expired => op.backend_kind == "local",
        _ => false,
    }
}

async fn execute_remote_multipart_gc(
    target: String,
    older_than: Option<String>,
    dry_run: bool,
    json: bool,
    rt: &mut CliRuntime<'_>,
) -> Result<ExitCode> {
    let older_than_str = older_than.as_deref().unwrap_or("7d");
    let (older_than_ns, older_than_secs) = parse_non_negative_duration_secs(older_than_str)?;
    let now_secs = rship_core::time::now_unix_secs();
    let cutoff_secs = now_secs.saturating_sub(older_than_secs);

    let (backend, prefix) = rt.resolve_backend(&target, None).await?;
    let uploads = backend.list_incomplete_uploads(&prefix).await?;
    let mut eligible = Vec::new();
    let mut skipped_recent = 0usize;
    for u in uploads {
        let is_old = if older_than_ns == 0 {
            true
        } else {
            u.initiated_unix_secs.is_some_and(|ts| ts <= cutoff_secs)
        };
        if is_old {
            eligible.push(u);
        } else {
            skipped_recent += 1;
        }
    }

    let mut aborted = 0usize;
    let mut errors: Vec<String> = Vec::new();
    if dry_run {
        aborted = eligible.len();
    } else {
        let b = backend.clone();
        let mut stream = futures::stream::iter(eligible.iter().cloned())
            .map(move |u| {
                let b = b.clone();
                async move {
                    let res = b.abort_incomplete_upload(&u).await;
                    (u, res)
                }
            })
            .buffer_unordered(8);
        while let Some((u, res)) = stream.next().await {
            match res {
                Ok(()) => aborted += 1,
                Err(e) => errors.push(format!("abort `{}` ({}): {e}", u.key, u.upload_id)),
            }
        }
    }

    if json {
        outln!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": errors.is_empty(),
                "target": target,
                "dry_run": dry_run,
                "older_than": older_than_str,
                "matched": eligible.len(),
                "aborted": aborted,
                "skipped_recent": skipped_recent,
                "errors": errors,
            }))?
        )?;
    } else {
        let st = ui::Style::stdout();
        let verb = if dry_run { "would abort" } else { "aborted" };
        outln!(
            "{} {verb} {} incomplete multipart upload(s) on `{target}` (older than {older_than_str}, {skipped_recent} recent kept)",
            if errors.is_empty() {
                st.sym_ok()
            } else {
                st.sym_warn()
            },
            st.bold(&aborted.to_string()),
        )?;
        for e in &errors {
            eprintln!("{} {e}", ui::Style::stderr().sym_err());
        }
    }
    Ok(if errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(errors::EXIT_ERROR)
    })
}

async fn sweep_or_count_ephemeral(
    rt: &CliRuntime<'_>,
    lock_max_age: std::time::Duration,
    dry_run: bool,
) -> (usize, usize, usize) {
    let state_dir = rt.paths.state_dir.clone();
    let locks_dir = rt.paths.locks_dir();
    let run_min_age = rship_state::sync_index::DEFAULT_RUN_SWEEP_MIN_AGE;
    if dry_run {
        let (runs, sqlite_tmp) = rship_state::sync_index::count_state_dir_runs_async(
            state_dir,
            run_min_age,
            DEFAULT_LOCK_AND_TMP_AGE,
        )
        .await;
        let locks = tokio::task::spawn_blocking(move || {
            rship_state::count_stale_lock_tree(&locks_dir, lock_max_age)
        })
        .await
        .unwrap_or(0);
        (runs, sqlite_tmp, locks)
    } else {
        let (runs, sqlite_tmp) = rship_state::sync_index::sweep_state_dir_runs_async(
            state_dir,
            run_min_age,
            DEFAULT_LOCK_AND_TMP_AGE,
        )
        .await;
        let locks = tokio::task::spawn_blocking(move || {
            rship_state::sweep_stale_lock_tree(&locks_dir, lock_max_age)
        })
        .await
        .unwrap_or(0);
        (runs, sqlite_tmp, locks)
    }
}

/// Distinct job ids of `active` operations (whose eligibility depends on their job row).
fn active_op_job_ids(ops: &[OperationRecord]) -> BTreeSet<String> {
    ops.iter()
        .filter(|o| o.state == OperationState::Active)
        .map(|o| o.job_id.clone())
        .collect()
}

/// Eligible operations grouped by job, in first-seen order.
fn group_eligible_ops(
    ops: Vec<OperationRecord>,
    all: bool,
    prune_inventory: bool,
    explicit_older_than: Option<std::time::Duration>,
    now_secs: i64,
    job_updated_at: &HashMap<String, i64>,
) -> Vec<(String, Vec<OperationRecord>)> {
    let mut groups: Vec<(String, Vec<OperationRecord>)> = Vec::new();
    for op in ops {
        if !is_op_eligible_for_gc(
            &op,
            all,
            prune_inventory,
            explicit_older_than,
            now_secs,
            job_updated_at,
        ) {
            continue;
        }
        match groups.iter_mut().find(|(job, _)| *job == op.job_id) {
            Some((_, list)) => list.push(op),
            None => groups.push((op.job_id.clone(), vec![op])),
        }
    }
    groups
}

pub async fn execute_gc(req: GcRequest, rt: &mut CliRuntime<'_>) -> Result<ExitCode> {
    let GcRequest {
        all,
        remote_multipart,
        older_than,
        prune_inventory,
        prune_baselines,
        vacuum,
        dry_run,
        json,
    } = req;

    if let Some(target) = remote_multipart {
        return execute_remote_multipart_gc(target, older_than, dry_run, json, rt).await;
    }

    let explicit_older_than = match older_than.as_deref() {
        Some(raw) => {
            let (_, secs) = parse_non_negative_duration_secs(raw)?;
            Some(std::time::Duration::from_secs(secs.max(0) as u64))
        }
        None => None,
    };
    let baseline_age = match (prune_baselines, explicit_older_than) {
        (false, _) => None,
        (true, Some(age)) => Some(age),
        (true, None) => {
            return Err(rship_core::Error::config(
                "--prune-baselines requires --older-than (e.g. `--older-than 90d`)",
            )
            .into());
        }
    };

    let mut summary = GcSummary {
        dry_run,
        ..Default::default()
    };
    if dry_run && !rt.paths.state_dir.exists() {
        return emit_gc_summary(&summary, json);
    }

    let now_secs = rship_core::time::now_unix_secs();
    // `--prune-baselines --older-than <D>` targets baselines; like `--prune-inventory`, keep
    // the default job-history floor instead of applying `<D>` to jobs.
    let job_policy =
        build_gc_job_policy(all, prune_inventory || prune_baselines, explicit_older_than);
    let active_remotes = if (prune_inventory || all) && rt.paths.config_file.exists() {
        Some(rt.app_cfg.remotes.keys().cloned().collect())
    } else {
        None
    };
    let max_idle_age = prune_inventory.then_some(explicit_older_than).flatten();
    let empty_min_age = if all {
        std::time::Duration::ZERO
    } else {
        std::time::Duration::from_secs(60)
    };
    let state_dir = rt.paths.state_dir.clone();
    let op_age_filter = if prune_baselines && !all {
        None
    } else {
        explicit_older_than
    };

    if dry_run {
        // Strictly read-only: no `StateActor` (it would create files, migrate the schema and
        // checkpoint the WAL); `journal.db` is opened `SQLITE_OPEN_READ_ONLY`.
        let inspector = rship_state::JournalInspector::open(&state_dir)?;
        if let Some(inspector) = &inspector {
            let ops = inspector.list_operations()?;
            let mut job_updated_at = HashMap::new();
            for job_id in active_op_job_ids(&ops) {
                if let Some(job) = inspector.get_job(&job_id)? {
                    job_updated_at.insert(job_id, job.updated_at);
                }
            }
            let mut matched_op_ids: Vec<String> = Vec::new();
            for (job_id, ops) in group_eligible_ops(
                ops,
                all,
                prune_inventory,
                op_age_filter,
                now_secs,
                &job_updated_at,
            ) {
                if rship_state::probe_job(&state_dir, &job_id).is_running() {
                    summary.skipped_running_operations += ops.len();
                    summary.skipped_running_jobs.insert(job_id);
                    continue;
                }
                summary.cleaned_operations += ops.len();
                matched_op_ids.extend(ops.into_iter().map(|o| o.op_id));
            }
            let jobs = inspector.preview_prune_jobs(&job_policy, now_secs, &matched_op_ids)?;
            summary.pruned_jobs = jobs.pruned;
            summary.skipped_running_jobs.extend(jobs.skipped_running);
            if let Some(age) = baseline_age {
                summary.baselines_pruned = Some(inspector.preview_prune_baselines(age, now_secs)?);
            }
        }
        let inv_dir = state_dir.clone();
        summary.inventory = tokio::task::spawn_blocking(move || {
            rship_state::maintenance::prune_inventory_dir_standalone(
                &inv_dir,
                active_remotes.as_ref(),
                max_idle_age,
                empty_min_age,
                true,
                now_secs,
            )
        })
        .await
        .map_err(|e| rship_core::Error::state_store(format!("inventory prune join: {e}")))??;
    } else if rt.paths.journal_db_path().is_file() {
        let actor = rt.state_actor()?;
        let ops = actor.list_active_operations().await?;
        let mut job_updated_at = HashMap::new();
        for job_id in active_op_job_ids(&ops) {
            if let Some(job) = actor.get_job(&job_id).await? {
                job_updated_at.insert(job_id, job.updated_at);
            }
        }
        for (job_id, ops) in group_eligible_ops(
            ops,
            all,
            prune_inventory,
            op_age_filter,
            now_secs,
            &job_updated_at,
        ) {
            // Hold the job back from starting (a shared probe lock) while its sessions are
            // aborted and its rows deleted; skip it entirely if a process is running it.
            let Some(_probe) = rship_state::lock_job_if_not_running(&state_dir, &job_id, true)
            else {
                summary.skipped_running_operations += ops.len();
                summary.skipped_running_jobs.insert(job_id);
                continue;
            };
            for op in ops {
                if op_needs_abort_for_gc(&op) {
                    let app_cfg = rt.app_cfg;
                    let paths = rt.paths;
                    let rt_opts = rt.runtime_options.clone();
                    let transport = if op.backend_kind == "local" || op.backend_kind == "sftp" {
                        None
                    } else {
                        Some(rt.transport()?)
                    };
                    if let Err(e) =
                        abort_operation_for_gc(&op, app_cfg, paths, transport.as_ref(), &rt_opts)
                            .await
                    {
                        summary.errors.push(format!(
                            "abort operation `{}` ({}): {e}",
                            op.op_id, op.dst_nfc_path
                        ));
                        // Retain the journal entry so the remote upload is not silently orphaned.
                        continue;
                    }
                }
                actor.delete_operation(&op.op_id).await?;
                summary.cleaned_operations += 1;
            }
        }

        let jobs = actor
            .prune_jobs_report(&job_policy, now_secs, false, Vec::new())
            .await?;
        summary.pruned_jobs = jobs.pruned;
        summary.skipped_running_jobs.extend(jobs.skipped_running);
        if let Some(age) = baseline_age {
            let report = actor.prune_baselines(age, now_secs, false).await?;
            summary.errors.extend(report.errors.iter().cloned());
            summary.baselines_pruned = Some(report);
        }
        summary.inventory = actor
            .prune_inventories(active_remotes, max_idle_age, empty_min_age, false, now_secs)
            .await?;
        summary.vacuumed = actor.vacuum_journal(vacuum).await?;
        actor.flush().await?;
    } else {
        // No `journal.db` on disk: avoid creating `state_dir`/`journal.db` and prune any
        // standalone inventory shards directly.
        let inv_dir = state_dir.clone();
        summary.inventory = tokio::task::spawn_blocking(move || {
            rship_state::maintenance::prune_inventory_dir_standalone(
                &inv_dir,
                active_remotes.as_ref(),
                max_idle_age,
                empty_min_age,
                false,
                now_secs,
            )
        })
        .await
        .map_err(|e| rship_core::Error::state_store(format!("inventory prune join: {e}")))??;
    }

    let lock_max_age = if (prune_inventory || prune_baselines) && !all {
        DEFAULT_LOCK_AND_TMP_AGE
    } else {
        explicit_older_than.map_or(DEFAULT_LOCK_AND_TMP_AGE, |d| {
            d.min(DEFAULT_LOCK_AND_TMP_AGE)
        })
    };
    let (swept_runs, swept_sqlite_tmp, swept_locks) =
        sweep_or_count_ephemeral(rt, lock_max_age, dry_run).await;
    summary.swept_runs = swept_runs;
    summary.swept_sqlite_tmp = swept_sqlite_tmp;
    summary.swept_locks = swept_locks;
    summary.baselines_left = rship_state::baseline_usage(&state_dir);

    emit_gc_summary(&summary, json)
}

fn gc_summary_json(summary: &GcSummary) -> serde_json::Value {
    let pruned_baselines: Vec<serde_json::Value> = summary
        .baselines_pruned
        .iter()
        .flat_map(|r| r.removed.iter())
        .map(|p| {
            serde_json::json!({
                "pair_key": p.pair_key,
                "bytes": p.bytes,
                "last_used_unix_secs": p.last_used_unix_secs,
            })
        })
        .collect();
    let baselines = summary.baselines_pruned.as_ref();
    serde_json::json!({
        "ok": summary.errors.is_empty(),
        "dry_run": summary.dry_run,
        "cleaned_operations": summary.cleaned_operations,
        "pruned_jobs": summary.pruned_jobs,
        "skipped_running_jobs": summary.skipped_running_jobs,
        "skipped_running_operations": summary.skipped_running_operations,
        "swept_run_dirs": summary.swept_runs,
        "swept_sqlite_tmp": summary.swept_sqlite_tmp,
        "swept_locks": summary.swept_locks,
        "pruned_inventory_shards": summary.inventory.total_removed(),
        "pruned_legacy_inventory_shards": summary.inventory.removed_legacy,
        "reclaimed_inventory_bytes": summary.inventory.reclaimed_bytes,
        "pruned_baselines": pruned_baselines,
        "reclaimed_baseline_bytes": baselines.map_or(0, |r| r.reclaimed_bytes),
        "skipped_in_use_baselines": baselines.map_or(0, |r| r.skipped_in_use),
        "pruned_orphan_bisync_states": baselines.map_or(0, |r| r.removed_orphan_bisync_states),
        "baseline_shards": summary.baselines_left.shards,
        "baseline_bytes": summary.baselines_left.bytes,
        "vacuumed": summary.vacuumed,
        "errors": summary.errors,
    })
}

fn emit_gc_summary(summary: &GcSummary, json: bool) -> Result<ExitCode> {
    if json {
        outln!(
            "{}",
            serde_json::to_string_pretty(&gc_summary_json(summary))?
        )?;
    } else {
        let st = ui::Style::stdout();
        let verb = if summary.dry_run {
            "would clean"
        } else {
            "cleaned"
        };
        let mut parts = vec![format!(
            "{} operation(s)",
            st.bold(&summary.cleaned_operations.to_string())
        )];
        if summary.pruned_jobs > 0 {
            parts.push(format!(
                "{} job(s)",
                st.bold(&summary.pruned_jobs.to_string())
            ));
        }
        if summary.inventory.total_removed() > 0 {
            let legacy_note = if summary.inventory.removed_legacy > 0 {
                format!(", {} legacy v1", summary.inventory.removed_legacy)
            } else {
                String::new()
            };
            parts.push(format!(
                "{} inventory shard(s) ({}{})",
                st.bold(&summary.inventory.total_removed().to_string()),
                rship_core::progress::format_human_bytes(summary.inventory.reclaimed_bytes),
                legacy_note,
            ));
        }
        if summary.swept_runs > 0 {
            parts.push(format!(
                "{} stale run dir(s)",
                st.bold(&summary.swept_runs.to_string())
            ));
        }
        if summary.swept_sqlite_tmp > 0 {
            parts.push(format!(
                "{} stale sqlite temp file(s)",
                st.bold(&summary.swept_sqlite_tmp.to_string())
            ));
        }
        if summary.swept_locks > 0 {
            parts.push(format!(
                "{} stale lock(s)",
                st.bold(&summary.swept_locks.to_string())
            ));
        }
        if let Some(b) = &summary.baselines_pruned
            && (!b.removed.is_empty() || b.removed_orphan_bisync_states > 0)
        {
            parts.push(format!(
                "{} baseline shard(s) ({})",
                st.bold(&b.removed.len().to_string()),
                rship_core::progress::format_human_bytes(b.reclaimed_bytes),
            ));
        }
        if summary.vacuumed {
            parts.push("vacuumed journal.db".to_string());
        }
        outln!(
            "{} {verb} {}",
            if summary.errors.is_empty() {
                st.sym_ok()
            } else {
                st.sym_warn()
            },
            parts.join(", ")
        )?;
        if !summary.skipped_running_jobs.is_empty() {
            let ids: Vec<&str> = summary
                .skipped_running_jobs
                .iter()
                .map(String::as_str)
                .collect();
            outln!(
                "  {} skipped {} operation(s) and the records of {} running job(s): {}",
                st.sym_warn(),
                summary.skipped_running_operations,
                ids.len(),
                ids.join(", ")
            )?;
        }
        if let Some(b) = &summary.baselines_pruned {
            if summary.dry_run {
                for p in &b.removed {
                    outln!(
                        "  {} {} ({})",
                        st.dim("would remove baseline"),
                        p.pair_key,
                        rship_core::progress::format_human_bytes(p.bytes)
                    )?;
                }
            }
            if b.skipped_in_use > 0 {
                outln!(
                    "  {} kept {} baseline shard(s) in use by a running process",
                    st.sym_warn(),
                    b.skipped_in_use
                )?;
            }
        }
        outln!(
            "  {}",
            st.dim(&format!(
                "baselines: {} pair shard(s), {}",
                summary.baselines_left.shards,
                rship_core::progress::format_human_bytes(summary.baselines_left.bytes)
            ))
        )?;
        for e in &summary.errors {
            eprintln!("{} {e}", ui::Style::stderr().sym_err());
        }
    }
    Ok(if summary.errors.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(errors::EXIT_ERROR)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rship_core::path::RelPath;
    use rship_core::state::{DstPrecondition, SourceVersion};

    fn active_op(
        job_id: &str,
        kind: &str,
        updated_at: i64,
        expires_at: Option<i64>,
    ) -> OperationRecord {
        OperationRecord {
            op_id: "op".into(),
            session_key: "key".into(),
            job_id: job_id.into(),
            src_endpoint: "local://a".into(),
            dst_endpoint: format!("{kind}://b"),
            src_raw_path: "f".into(),
            dst_raw_path: "f".into(),
            dst_nfc_path: RelPath::parse("f").unwrap(),
            src_version: SourceVersion {
                node_id: None,
                size: 1,
                mtime_ns: 1,
                ctime_ns: None,
                etag: None,
            },
            dst_precondition: DstPrecondition::Absent,
            existing_dst_node_id: None,
            remote_op_id: None,
            backend_kind: kind.into(),
            session_token: Some("sess".into()),
            backend_meta: String::new(),
            planned_chunk_size: 1,
            confirmed_offset: 0,
            state: OperationState::Active,
            created_at: updated_at,
            updated_at,
            expires_at,
        }
    }

    /// Plain `gc` removes an `active` row only once it is abandoned (row, job row and local
    /// deadline all older than 30 days, or than `--older-than`).
    #[test]
    fn r12_plain_gc_active_rows_follow_the_abandonment_rule() {
        let now = 2_000_000_000i64;
        let day = 86_400i64;
        let no_jobs = HashMap::new();
        let eligible = |op: &OperationRecord, older: Option<u64>, jobs: &HashMap<String, i64>| {
            is_op_eligible_for_gc(
                op,
                false,
                false,
                older.map(std::time::Duration::from_secs),
                now,
                jobs,
            )
        };

        // Locally expired two hours ago: not garbage.
        assert!(!eligible(
            &active_op("j", "gcs", now - 7200, Some(now - 7200)),
            None,
            &no_jobs
        ));
        // Abandoned for 40 days with its job row gone: garbage.
        let abandoned = active_op("j", "gcs", now - 40 * day, Some(now - 35 * day));
        assert!(eligible(&abandoned, None, &no_jobs));
        // ...but not while its job row was touched recently (paused yesterday).
        let recent_job = HashMap::from([("j".to_string(), now - day)]);
        assert!(!eligible(&abandoned, None, &recent_job));
        // Non-expiring sessions need `--all` (and its remote abort).
        assert!(!eligible(
            &active_op("j", "s3", now - 90 * day, None),
            None,
            &no_jobs
        ));
        // `--older-than` replaces the 30-day window.
        let three_days = active_op("j", "gcs", now - 3 * day, Some(now - 2 * day));
        assert!(!eligible(&three_days, None, &no_jobs));
        assert!(eligible(&three_days, Some(day as u64), &no_jobs));
        assert!(!eligible(&three_days, Some(7 * day as u64), &no_jobs));
        // With `--prune-inventory`, `--older-than` is the inventory age, not the session window.
        assert!(!is_op_eligible_for_gc(
            &three_days,
            false,
            true,
            Some(std::time::Duration::from_secs(day as u64)),
            now,
            &no_jobs,
        ));
    }

    /// Every `active` row gc removes is aborted remotely first, with or without `--all`.
    #[test]
    fn r12_gc_aborts_every_removed_active_session() {
        for kind in ["gcs", "onedrive", "s3", "local"] {
            assert!(op_needs_abort_for_gc(&active_op("j", kind, 1, Some(1))));
            assert!(op_needs_abort_for_gc(&active_op("j", kind, 1, None)));
        }
        let mut completing = active_op("j", "gcs", 1, None);
        completing.state = OperationState::Completing;
        assert!(!op_needs_abort_for_gc(&completing));
    }

    #[test]
    fn phase3_r11_gc_summary_json_reports_legacy_inventory_shards() {
        let mut summary = GcSummary::default();
        summary.inventory.removed_legacy = 2;
        summary.inventory.removed_empty = 1;
        summary.inventory.reclaimed_bytes = 65_536;
        let json = gc_summary_json(&summary);
        assert_eq!(json["pruned_inventory_shards"], 3);
        assert_eq!(json["pruned_legacy_inventory_shards"], 2);
        assert_eq!(json["reclaimed_inventory_bytes"], 65_536);
    }
}
