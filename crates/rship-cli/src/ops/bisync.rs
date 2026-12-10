//! Safe Three-Tree bidirectional sync (`rship bisync`) orchestration.

use anyhow::Result;
use rship::{BisyncBuilder, RshipClient, TransferTarget};
use rship_core::bandwidth::BandwidthSchedule;
use rship_core::bisync::{BisyncActionKind, BisyncReport, ConflictStrategy};
use rship_core::buffer::BufferPool;
use rship_core::engine::CancelFlag;
use rship_core::filter::FilterSet;
use rship_core::memory::MemoryBudget;
use rship_core::progress::{TransferProgress, format_human_bytes};
use rship_core::types::FsyncMode;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use crate::cli::BisyncArgs;
use crate::tui::LiveDashboardHandle;
use crate::ui::{PLAN_LIST_LIMIT, Style, format_duration_human};
use rship::config::{parse_byte_size, parse_conflict_strategy, parse_max_delete};

use super::{CliRuntime, resolve_display_mode, spawn_signal_handler};

pub async fn execute_bisync(args: BisyncArgs, rt: &mut CliRuntime<'_>) -> Result<ExitCode> {
    let settings = BisyncSettings::parse(&args, rt)?;

    // Link this run's cancel flag to the process-lifetime signal listener before anything
    // else, so a signal during resolution, locking or setup is never lost.
    let cancel = CancelFlag::new();
    let signal_tracker = spawn_signal_handler(cancel.clone());

    let (a, b) = super::run_with_interrupt_signal(resolve_sides(&args, &settings, rt)).await?;
    let state_actor = rt.state_actor()?;

    let progress = TransferProgress::new();
    let pool = settings.pool.clone();
    let prepared = bisync_builder(rt.client(), &args, settings, a, b)
        .cancel_on(cancel)
        .progress(progress.clone())
        // Takes the pair lock (unless `no_lock` or a dry run) before the live display starts.
        .prepare()
        .await?;

    let started = Instant::now();
    let display_mode = resolve_display_mode(
        args.json,
        false,
        None,
        args.tui,
        args.progress,
        rt.t_opts.stderr_logs_active,
    );
    let dashboard = LiveDashboardHandle::spawn(display_mode, "BISYNC", progress, pool);
    // Marks the job as running and runs maintenance (not in a dry run), then bisyncs.
    let run_res = prepared.run().await;
    if let Some(d) = dashboard {
        d.stop(run_res.is_ok()).await;
    }
    let report = run_res.map_err(|err| signal_tracker.run_error(err))?;
    state_actor.flush().await?;

    let error_category = report.primary_error_category();
    let exit_code = signal_tracker.report_exit_code(error_category);
    if args.json {
        print_json_report(&args, &report, exit_code, error_category)?;
    } else {
        print_human_report(&args, &report, started.elapsed());
    }
    Ok(ExitCode::from(exit_code))
}

/// `bisync` options, layered over the active profile and parsed.
struct BisyncSettings {
    strategy: ConflictStrategy,
    transfers: usize,
    copy_links: bool,
    /// This job's own buffer pool, capped by `--max-buffer-mem`.
    pool: BufferPool,
    bwlimit_schedule: Option<BandwidthSchedule>,
    filter: FilterSet,
    fsync_mode: FsyncMode,
    /// `--max-delete` as `(count, percent)`; `None` keeps the default 50% cap.
    max_delete: Option<(Option<u64>, Option<f64>)>,
    no_lock: bool,
}

impl BisyncSettings {
    fn parse(args: &BisyncArgs, rt: &CliRuntime<'_>) -> Result<Self> {
        let profile = rt.profile();
        let strategy_raw = args
            .conflict_strategy
            .as_deref()
            .or(profile.conflict_strategy.as_deref())
            .unwrap_or("keep-both");
        let strategy = parse_conflict_strategy(strategy_raw)?;

        let transfers = args.transfers.or(profile.transfers).unwrap_or(4).max(1);
        let copy_links = args.copy_links || profile.copy_links.unwrap_or(false);
        let user_buf_cap = args
            .max_buffer_mem
            .as_deref()
            .or(profile.max_buffer_mem.as_deref())
            .map(parse_byte_size)
            .transpose()?;
        let bwlimit_schedule = args
            .bwlimit
            .as_deref()
            .or(profile.bwlimit.as_deref())
            .map(BandwidthSchedule::parse)
            .transpose()?
            .flatten();
        let filter = FilterSet::from_options(&rt.build_filter_options(&args.filters)?)?;
        let fsync_mode: FsyncMode = args
            .fsync
            .as_deref()
            .or(profile.fsync.as_deref())
            .unwrap_or("batch")
            .parse()?;
        let max_delete = args
            .max_delete
            .as_deref()
            .or(profile.max_delete.as_deref())
            .map(parse_max_delete)
            .transpose()?;
        let no_lock = profile.no_lock.unwrap_or(false);

        let budget = MemoryBudget::resolve(user_buf_cap);
        let pool = BufferPool::new(budget.buffer_pool_bytes, budget.stream_slice_bytes)?;
        Ok(Self {
            strategy,
            transfers,
            copy_links,
            pool,
            bwlimit_schedule,
            filter,
            fsync_mode,
            max_delete,
            no_lock,
        })
    }
}

/// Resolve both sides with the job's pool, after reserving their remotes' process slots in
/// one ordered batch.
async fn resolve_sides(
    args: &BisyncArgs,
    settings: &BisyncSettings,
    rt: &CliRuntime<'_>,
) -> Result<(TransferTarget, TransferTarget)> {
    rt.reserve_process_slots(&[args.path_a.as_str(), args.path_b.as_str()])
        .await?;
    let pool = Some(settings.pool.clone());
    let (a, a_prefix) = rt
        .resolve_backend_with_options(
            &args.path_a,
            pool.clone(),
            settings.copy_links,
            Some(settings.fsync_mode),
        )
        .await?;
    let (b, b_prefix) = rt
        .resolve_backend_with_options(
            &args.path_b,
            pool,
            settings.copy_links,
            Some(settings.fsync_mode),
        )
        .await?;
    Ok((
        TransferTarget::backend(a, a_prefix),
        TransferTarget::backend(b, b_prefix),
    ))
}

/// The SDK bisync of the resolved sides `a` and `b`, with every option set from the
/// command line and profile.
fn bisync_builder<'c>(
    client: &'c RshipClient,
    args: &BisyncArgs,
    settings: BisyncSettings,
    a: TransferTarget,
    b: TransferTarget,
) -> BisyncBuilder<'c> {
    let job_id = format!(
        "bisync-{}-{:x}",
        rship_core::time::format_compact_utc(rship_core::time::now_unix_secs()),
        std::process::id()
    );
    let mut builder = client
        .bisync(a, b)
        // The settings already layer `[defaults]`, `--profile` and the flags; the builder's
        // own fallback to the config would put a setting back where a flag cleared it
        // (`--max-delete off`, `--bwlimit off`).
        .use_config_defaults(false)
        .job_id(job_id)
        .job_specs(&args.path_a, &args.path_b)
        .buffer_pool(settings.pool)
        .transfers(settings.transfers)
        .conflict_strategy(settings.strategy)
        .resync(args.resync)
        .force_empty_side(args.force_empty_side)
        .dry_run(args.dry_run)
        .filter(settings.filter)
        .pair_lock(!settings.no_lock);
    if let Some((count, percent)) = settings.max_delete {
        builder = builder.max_delete_limits(count, percent);
    }
    if let Some(schedule) = settings.bwlimit_schedule {
        builder = builder.bwlimit_schedule(schedule);
    }
    builder
}

/// The `--json` report of a finished bisync.
fn print_json_report(
    args: &BisyncArgs,
    report: &BisyncReport,
    exit_code: u8,
    error_category: Option<rship_core::ErrorCategory>,
) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "ok": report.is_success(),
            "exit_code": exit_code,
            "error_category": error_category,
            "job_id": report.job_id,
            "copied_a_to_b": report.copied_a_to_b,
            "copied_b_to_a": report.copied_b_to_a,
            "deleted_on_a": report.deleted_on_a,
            "deleted_on_b": report.deleted_on_b,
            "dirs_created": report.dirs_created,
            "converged_skipped": report.converged_skipped,
            "conflicts_resolved": report.conflicts_resolved,
            "bytes_transferred": report.bytes_transferred,
            "conflicts": report.conflicts,
            "errors": report.errors,
            "error_details": report.error_details,
            "cancelled": report.cancelled,
            "implicit_resync": report.implicit_resync,
            "dry_run": args.dry_run,
            "actions": report.actions,
            "actions_truncated": report.actions_truncated,
        }))?
    );
    Ok(())
}

/// The human report of a finished bisync: the summary line and, for a dry run, the plan on
/// stdout; the implicit-resync note, conflicts and errors on stderr.
fn print_human_report(args: &BisyncArgs, report: &BisyncReport, elapsed: Duration) {
    let elapsed = format_duration_human(elapsed);
    let st = Style::stdout();
    let err_st = Style::stderr();
    let sym = if !report.errors.is_empty() {
        st.sym_err()
    } else if report.cancelled || !report.conflicts.is_empty() || args.dry_run {
        st.sym_warn()
    } else {
        st.sym_ok()
    };
    let verb = if args.dry_run {
        "bisync (dry-run)"
    } else {
        "bisync"
    };
    let dot = format!(" {} ", st.sym_dot());
    let mut parts = vec![
        format!("{} a→b", st.bold(&report.copied_a_to_b.to_string())),
        format!("{} b→a", st.bold(&report.copied_b_to_a.to_string())),
    ];
    if report.deleted_on_a > 0 || report.deleted_on_b > 0 {
        parts.push(st.warn(&format!(
            "del {}/{}",
            report.deleted_on_a, report.deleted_on_b
        )));
    }
    if report.converged_skipped > 0 {
        parts.push(st.dim(&format!("{} skipped", report.converged_skipped)));
    }
    if report.conflicts_resolved > 0 {
        parts.push(st.warn(&format!("{} resolved", report.conflicts_resolved)));
    }
    if !report.conflicts.is_empty() {
        parts.push(st.warn_bold(&format!("{} conflicts", report.conflicts.len())));
    }
    if !report.errors.is_empty() {
        parts.push(st.err_bold(&format!("{} errors", report.errors.len())));
    }
    println!(
        "{sym} {}  {} {} {} in {elapsed}  {}",
        st.bold(verb),
        parts.join(&dot),
        st.sym_dot(),
        st.bold(&format_human_bytes(report.bytes_transferred)),
        st.dim(&format!("[{}]", report.job_id))
    );
    if args.dry_run {
        print_bisync_dry_run_plan(&st, report);
    }
    if report.implicit_resync {
        eprintln!(
            "{} {}",
            err_st.sym_warn(),
            err_st.warn(
                "no completed bisync of this pair is recorded: both sides were merged like --resync (nothing was deleted on either side)"
            )
        );
    }
    for c in &report.conflicts {
        eprintln!(
            "{} {} `{}`: {}",
            err_st.sym_warn(),
            err_st.warn_bold(&format!("conflict [{:?}]", c.kind)),
            c.nfc_path,
            c.detail
        );
    }
    for e in &report.errors {
        eprintln!("{} {}", err_st.sym_err(), e);
    }
}

/// The human plan of a bisync dry run: at most [`PLAN_LIST_LIMIT`] actions, then how many
/// more.
fn print_bisync_dry_run_plan(st: &Style, report: &BisyncReport) {
    if report.actions_total == 0 {
        println!(
            "  {}",
            st.dim("dry run: nothing would be copied, deleted or resolved")
        );
        return;
    }
    println!(
        "  {}",
        st.dim("dry run: nothing was copied, deleted or resolved; this run would:")
    );
    for a in report.actions.iter().take(PLAN_LIST_LIMIT) {
        let dir = if a.kind == Some(rship_core::types::EntryKind::Directory) {
            "/"
        } else {
            ""
        };
        let (label, painted) = match a.action {
            BisyncActionKind::CopyAToB => ("copy a→b", false),
            BisyncActionKind::CopyBToA => ("copy b→a", false),
            BisyncActionKind::DeleteOnA => ("delete on a", true),
            BisyncActionKind::DeleteOnB => ("delete on b", true),
            BisyncActionKind::ConflictResolved => ("conflict", true),
            _ => ("other", false),
        };
        let label = format!("{label:<11}");
        let label = if painted {
            st.warn(&label)
        } else {
            st.ok(&label)
        };
        match &a.detail {
            Some(detail) => println!("    {label}  {}{dir}  ({detail})", a.path),
            None => println!("    {label}  {}{dir}", a.path),
        }
    }
    let shown = report.actions.len().min(PLAN_LIST_LIMIT) as u64;
    let more = report.actions_total.saturating_sub(shown);
    if more > 0 {
        println!("    {}", st.dim(&format!("… and {more} more")));
    }
}
