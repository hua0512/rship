//! Durable SQLite journal & job lifecycle commands: `resume`, `status`, `gc`.

use anyhow::Result;
use futures::StreamExt;
use rship_core::state::{JournalStore, OperationRecord, OperationState};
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

pub async fn execute_status(limit: usize, json: bool, rt: &mut CliRuntime<'_>) -> Result<ExitCode> {
    let actor = rt.state_actor()?;
    let jobs = actor.list_jobs(limit).await?;
    let ops = actor.list_active_operations().await?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "jobs": jobs,
                "active_operations": ops,
            }))?
        );
    } else {
        let st = ui::Style::stdout();
        println!(
            "{} {}",
            st.bold("Recent jobs"),
            st.dim(&format!("({})", jobs.len()))
        );
        if jobs.is_empty() {
            println!("  {}", st.dim("No recent jobs."));
        } else {
            for j in &jobs {
                let bytes_str = format!(
                    "{}/{}",
                    rship_core::progress::format_human_bytes(j.bytes_done),
                    rship_core::progress::format_human_bytes(j.bytes_total)
                );
                println!(
                    "  {}  {:<4}  {}  {}  {}  {} {} {}",
                    st.dim(&j.job_id),
                    st.bold(j.mode.as_str()),
                    st.status_badge(&format!("{:<18}", j.status.as_str())),
                    st.dim(&format!("{}/{} files", j.files_done, j.files_total)),
                    st.dim(&format!("{bytes_str:>19}")),
                    j.src_spec,
                    st.sym_arrow(),
                    j.dst_spec
                );
            }
        }
        println!(
            "\n{} {}",
            st.bold("Active / resumable operations"),
            st.dim(&format!("({})", ops.len()))
        );
        if ops.is_empty() {
            println!("  {}", st.dim("No active operations."));
        } else {
            for o in &ops {
                let off_str = format!(
                    "{}/{}",
                    rship_core::progress::format_human_bytes(o.confirmed_offset),
                    rship_core::progress::format_human_bytes(o.src_version.size)
                );
                println!(
                    "  {}  {}  {}  {}  {}",
                    st.dim(&o.op_id),
                    st.dim(&format!("job={}", o.job_id)),
                    st.status_badge(&format!("{:<10}", o.state.as_str())),
                    st.dim(&off_str),
                    o.dst_nfc_path
                );
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub struct GcRequest {
    pub all: bool,
    pub remote_multipart: Option<String>,
    pub older_than: Option<String>,
    pub prune_inventory: bool,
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

const EXPIRED_ACTIVE_GRACE_SECS: i64 = 3600;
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
        }
    } else if prune_inventory {
        // `--prune-inventory --older-than <D>` targets idle inventory caches; keep the safe
        // default job-history floor so pruning inventories never wipes recent jobs.
        rship_state::JobPrunePolicy::default()
    } else if let Some(age) = explicit_older_than {
        rship_state::JobPrunePolicy {
            max_age: age,
            keep_recent: 0,
            include_non_terminal: false,
        }
    } else {
        rship_state::JobPrunePolicy::default()
    }
}

fn is_expired_active_op(op: &OperationRecord, now_secs: i64) -> bool {
    op.state == OperationState::Active
        && op
            .expires_at
            .is_some_and(|exp| exp <= now_secs.saturating_sub(EXPIRED_ACTIVE_GRACE_SECS))
}

fn is_op_eligible_for_gc(
    op: &OperationRecord,
    all: bool,
    prune_inventory: bool,
    explicit_older_than: Option<std::time::Duration>,
    now_secs: i64,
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
    // - NEVER delete `Completing`, `NeedsReconciliation`, or live/non-expiring `Active` ops.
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
        OperationState::Active => is_expired_active_op(op, now_secs) && matches_age,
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
/// be in flight or already finalized), and skip network aborts for already-expired/aborted sessions.
fn op_needs_abort_for_gc(op: &OperationRecord, is_expired_active: bool) -> bool {
    match op.state {
        OperationState::Completing
        | OperationState::NeedsReconciliation
        | OperationState::Verified => false,
        OperationState::Active => !is_expired_active || op.backend_kind == "local",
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
        println!(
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
        );
    } else {
        let st = ui::Style::stdout();
        let verb = if dry_run { "would abort" } else { "aborted" };
        println!(
            "{} {verb} {} incomplete multipart upload(s) on `{target}` (older than {older_than_str}, {skipped_recent} recent kept)",
            if errors.is_empty() {
                st.sym_ok()
            } else {
                st.sym_warn()
            },
            st.bold(&aborted.to_string()),
        );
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
    let runs_dir = rt.paths.ephemeral_dir();
    let locks_dir = rt.paths.locks_dir();
    if dry_run {
        let runs = rship_state::sync_index::count_stale_runs_async(
            runs_dir.clone(),
            rship_state::sync_index::DEFAULT_RUN_SWEEP_MIN_AGE,
        )
        .await;
        let sqlite_tmp = rship_state::sync_index::count_stale_sqlite_tmp_async(
            runs_dir,
            DEFAULT_LOCK_AND_TMP_AGE,
        )
        .await;
        let locks = tokio::task::spawn_blocking(move || {
            rship_state::count_stale_locks(&locks_dir, lock_max_age)
        })
        .await
        .unwrap_or(0);
        (runs, sqlite_tmp, locks)
    } else {
        let runs = rship_state::sync_index::sweep_stale_runs_async(runs_dir.clone()).await;
        let sqlite_tmp = rship_state::sync_index::sweep_stale_sqlite_tmp_async(
            runs_dir,
            DEFAULT_LOCK_AND_TMP_AGE,
        )
        .await;
        let locks = tokio::task::spawn_blocking(move || {
            rship_state::sweep_stale_locks(&locks_dir, lock_max_age)
        })
        .await
        .unwrap_or(0);
        (runs, sqlite_tmp, locks)
    }
}

pub async fn execute_gc(req: GcRequest, rt: &mut CliRuntime<'_>) -> Result<ExitCode> {
    let GcRequest {
        all,
        remote_multipart,
        older_than,
        prune_inventory,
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

    let mut summary = GcSummary {
        dry_run,
        ..Default::default()
    };
    if dry_run && !rt.paths.state_dir.exists() {
        return emit_gc_summary(&summary, json);
    }

    let now_secs = rship_core::time::now_unix_secs();
    let job_policy = build_gc_job_policy(all, prune_inventory, explicit_older_than);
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

    if rt.paths.journal_db_path().is_file() {
        let actor = rt.state_actor()?;
        let ops = actor.list_active_operations().await?;
        let mut matched_op_ids: Vec<String> = Vec::new();
        for op in ops {
            if !is_op_eligible_for_gc(&op, all, prune_inventory, explicit_older_than, now_secs) {
                continue;
            }
            if dry_run {
                matched_op_ids.push(op.op_id);
                summary.cleaned_operations += 1;
                continue;
            }
            let is_expired_active = is_expired_active_op(&op, now_secs);
            if op_needs_abort_for_gc(&op, is_expired_active) {
                let app_cfg = rt.app_cfg;
                let paths = rt.paths;
                let rt_opts = rt.runtime_options.clone();
                let transport = if op.backend_kind == "local" || op.backend_kind == "sftp" {
                    None
                } else {
                    Some(rt.transport()?)
                };
                if let Err(e) =
                    abort_operation_for_gc(&op, app_cfg, paths, transport.as_ref(), &rt_opts).await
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

        summary.pruned_jobs = if dry_run {
            actor
                .prune_jobs_preview(&job_policy, now_secs, true, matched_op_ids)
                .await?
        } else {
            actor
                .prune_jobs_with_dry_run(&job_policy, now_secs, false)
                .await?
        };
        summary.inventory = actor
            .prune_inventories(
                active_remotes,
                max_idle_age,
                empty_min_age,
                dry_run,
                now_secs,
            )
            .await?;
        if !dry_run {
            summary.vacuumed = actor.vacuum_journal(vacuum).await?;
            actor.flush().await?;
        }
    } else {
        // No `journal.db` on disk: avoid creating `state_dir`/`journal.db` and prune/preview
        // any standalone inventory shards directly.
        let state_dir = rt.paths.state_dir.clone();
        summary.inventory = tokio::task::spawn_blocking(move || {
            rship_state::maintenance::prune_inventory_dir_standalone(
                &state_dir,
                active_remotes.as_ref(),
                max_idle_age,
                empty_min_age,
                dry_run,
                now_secs,
            )
        })
        .await
        .map_err(|e| rship_core::Error::state_store(format!("inventory prune join: {e}")))??;
    }

    let lock_max_age = if prune_inventory && !all {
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

    emit_gc_summary(&summary, json)
}

fn gc_summary_json(summary: &GcSummary) -> serde_json::Value {
    serde_json::json!({
        "ok": summary.errors.is_empty(),
        "dry_run": summary.dry_run,
        "cleaned_operations": summary.cleaned_operations,
        "pruned_jobs": summary.pruned_jobs,
        "swept_run_dirs": summary.swept_runs,
        "swept_sqlite_tmp": summary.swept_sqlite_tmp,
        "swept_locks": summary.swept_locks,
        "pruned_inventory_shards": summary.inventory.total_removed(),
        "pruned_legacy_inventory_shards": summary.inventory.removed_legacy,
        "reclaimed_inventory_bytes": summary.inventory.reclaimed_bytes,
        "vacuumed": summary.vacuumed,
        "errors": summary.errors,
    })
}

fn emit_gc_summary(summary: &GcSummary, json: bool) -> Result<ExitCode> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&gc_summary_json(summary))?
        );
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
        if summary.vacuumed {
            parts.push("vacuumed journal.db".to_string());
        }
        println!(
            "{} {verb} {}",
            if summary.errors.is_empty() {
                st.sym_ok()
            } else {
                st.sym_warn()
            },
            parts.join(", ")
        );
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
