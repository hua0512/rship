//! Directory and single-file `copy`, `sync`, `move`, `copyto`, `moveto`, and `resume` orchestration.

use anyhow::{Context, Result};
use rship::config::TransferProfile;
use rship::{RshipClient, TransferBuilder, TransferTarget};
use rship_core::backend::{BackendPath, StorageBackend};
use rship_core::bandwidth::BandwidthSchedule;
use rship_core::buffer::{BufferPool, BufferPoolStats};
use rship_core::engine::{CancelFlag, DeleteMode, RunReport};
use rship_core::filter::{FilterOptions, FilterSet};
use rship_core::memory::MemoryBudget;
use rship_core::path::{RelPath, TargetPath};
use rship_core::progress::{EventSink, TransferProgress, format_human_bytes};
use rship_core::state::{BaselineMode, JobMode, JobRecord};
use rship_core::types::{Entry, EntryKind, FsyncMode};
use serde::{Deserialize, Serialize};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cli::TransferArgs;
use crate::providers::build_filter_options_with_profile;
use crate::tui::{JsonErrorEventSink, LiveDashboardHandle, PlanCollectorSink};
use crate::ui::{
    PLAN_LIST_LIMIT, Style, format_duration_human, format_rate, plural, print_planned_deletions,
};
use rship::config::{parse_baseline_mode, parse_byte_size, parse_delete_mode, parse_max_delete};

use super::{CliRuntime, parse_duration_opt, resolve_display_mode, spawn_signal_handler};

/// Engine retries per file when neither the command line nor the job's saved options set
/// `--retries` (the engine's own default).
const DEFAULT_RETRIES: u32 = 5;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedJobOptions {
    pub transfers: usize,
    pub adaptive: bool,
    pub part_concurrency: usize,
    pub chunk_size: Option<String>,
    pub max_buffer_mem: Option<String>,
    pub max_delete: Option<u64>,
    #[serde(default)]
    pub max_delete_percent: Option<f64>,
    #[serde(default)]
    pub fsync: Option<String>,
    pub checksum: bool,
    pub force_type_replace: bool,
    #[serde(default)]
    pub copy_links: bool,
    #[serde(default)]
    pub backup_dir: Option<String>,
    #[serde(default)]
    pub delete_mode: Option<DeleteMode>,
    pub bwlimit: Option<String>,
    pub strict_source: bool,
    pub strict_source_max_size: Option<String>,
    pub no_server_side_copy: bool,
    #[serde(default)]
    pub retries: Option<u32>,
    #[serde(default)]
    pub no_traverse: bool,
    #[serde(default)]
    pub baseline: Option<String>,
    #[serde(default)]
    pub no_lock: bool,
    pub delete_empty_src_dirs: bool,
    pub single_file_rename: bool,
    pub filters: FilterOptions,
}

/// Optional CLI overrides allowed when resuming an existing job via `rship resume`.
#[derive(Debug, Default)]
pub struct ResumeOverrides {
    pub transfers: Option<usize>,
    pub max_buffer_mem: Option<String>,
    pub bwlimit: Option<String>,
    pub json_progress: bool,
    pub stats: Option<String>,
    pub tui: bool,
    pub json: bool,
}

/// Fully resolved transfer request shared by fresh CLI transfers and `rship resume`.
///
/// Resolving `[defaults] -> [profiles.<name>] -> CLI flags` once into this struct keeps
/// `execute_transfer` and `execute_resume` clean and guarantees resumed jobs preserve
/// their original persisted options verbatim.
pub struct ResolvedTransferRequest {
    pub mode: JobMode,
    pub src: String,
    pub dst: String,
    pub opts: PersistedJobOptions,
    pub dry_run: bool,
    pub json_progress: bool,
    pub stats: Option<String>,
    pub progress: bool,
    pub tui: bool,
    pub json: bool,
    pub existing_job_id: Option<String>,
    pub resume_cursor: Option<String>,
}

impl ResolvedTransferRequest {
    /// Resolve a fresh CLI transfer by layering `args` on top of `profile`.
    pub fn from_cli(
        mode: JobMode,
        args: TransferArgs,
        delete_empty_src_dirs: bool,
        single_file_rename: bool,
        profile: &TransferProfile,
    ) -> Result<Self> {
        let filters = build_filter_options_with_profile(&args.filters, profile)?;
        let transfers = args.transfers.or(profile.transfers).unwrap_or(4).max(1);
        let part_concurrency = args
            .part_concurrency
            .or(profile.part_concurrency)
            .unwrap_or(4)
            .max(1);
        let adaptive = if args.adaptive {
            true
        } else if args.no_adaptive {
            false
        } else {
            profile.adaptive.unwrap_or(false)
        };
        let delete_mode = resolve_delete_mode(&args, profile)?;
        let max_delete_raw = args.max_delete.as_deref().or(profile.max_delete.as_deref());
        let (max_delete, max_delete_percent) = max_delete_raw
            .map(parse_max_delete)
            .transpose()?
            .unwrap_or((None, None));
        let fsync_raw = args
            .fsync
            .as_deref()
            .or(profile.fsync.as_deref())
            .unwrap_or("batch");
        let fsync_mode: FsyncMode = fsync_raw.parse()?;
        let baseline_raw = args
            .baseline
            .as_deref()
            .or(profile.baseline.as_deref())
            .unwrap_or("auto");
        let baseline_mode = parse_baseline_mode(baseline_raw)?;

        let opts = PersistedJobOptions {
            transfers,
            adaptive,
            part_concurrency,
            chunk_size: args.chunk_size.or_else(|| profile.chunk_size.clone()),
            max_buffer_mem: args
                .max_buffer_mem
                .or_else(|| profile.max_buffer_mem.clone()),
            max_delete,
            max_delete_percent,
            fsync: Some(fsync_mode.as_str().to_string()),
            checksum: args.checksum || profile.checksum.unwrap_or(false),
            force_type_replace: args.force_type_replace
                || profile.force_type_replace.unwrap_or(false),
            copy_links: args.copy_links || profile.copy_links.unwrap_or(false),
            backup_dir: args.backup_dir.or_else(|| profile.backup_dir.clone()),
            delete_mode: Some(delete_mode),
            bwlimit: args.bwlimit.or_else(|| profile.bwlimit.clone()),
            strict_source: args.strict_source || profile.strict_source.unwrap_or(false),
            strict_source_max_size: args
                .strict_source_max_size
                .or_else(|| profile.strict_source_max_size.clone()),
            no_server_side_copy: args.no_server_side_copy
                || profile.no_server_side_copy.unwrap_or(false),
            retries: args.retries.or(profile.retries),
            no_traverse: args.no_traverse,
            baseline: Some(baseline_mode.as_str().to_string()),
            no_lock: args.no_lock || profile.no_lock.unwrap_or(false),
            delete_empty_src_dirs,
            single_file_rename,
            filters,
        };

        Ok(Self {
            mode,
            src: args.src,
            dst: args.dst,
            opts,
            dry_run: args.dry_run,
            json_progress: args.json_progress,
            stats: args.stats,
            progress: args.progress,
            tui: args.tui,
            json: args.json,
            existing_job_id: None,
            resume_cursor: None,
        })
    }

    /// Reconstruct a transfer request from a persisted SQLite job record + explicit `resume` flags.
    pub fn from_persisted(
        job_id: String,
        job: JobRecord,
        mut persisted: PersistedJobOptions,
        overrides: ResumeOverrides,
    ) -> Self {
        persisted.transfers = overrides.transfers.unwrap_or(persisted.transfers).max(1);
        persisted.part_concurrency = persisted.part_concurrency.max(1);
        if let Some(mem) = overrides.max_buffer_mem {
            persisted.max_buffer_mem = Some(mem);
        }
        if let Some(bw) = overrides.bwlimit {
            persisted.bwlimit = Some(bw);
        }
        Self {
            mode: job.mode,
            src: job.src_spec,
            dst: job.dst_spec,
            opts: persisted,
            dry_run: false,
            json_progress: overrides.json_progress,
            stats: overrides.stats,
            progress: false,
            tui: overrides.tui,
            json: overrides.json,
            existing_job_id: Some(job_id),
            resume_cursor: job.resume_cursor,
        }
    }
}

fn resolve_delete_mode(args: &TransferArgs, profile: &TransferProfile) -> Result<DeleteMode> {
    if args.delete_before {
        return Ok(DeleteMode::Before);
    }
    if args.delete_during {
        return Ok(DeleteMode::During);
    }
    if args.delete_after {
        return Ok(DeleteMode::After);
    }
    let raw = args
        .delete_mode
        .as_deref()
        .or(profile.delete_mode.as_deref());
    match raw {
        Some(mode) => Ok(parse_delete_mode(mode)?),
        None => Ok(DeleteMode::After),
    }
}

pub async fn execute_transfer(
    mode: JobMode,
    args: TransferArgs,
    delete_empty_src_dirs: bool,
    single_file_rename: bool,
    rt: &mut CliRuntime<'_>,
) -> Result<ExitCode> {
    let req = ResolvedTransferRequest::from_cli(
        mode,
        args,
        delete_empty_src_dirs,
        single_file_rename,
        rt.profile(),
    )?;
    execute_resolved_transfer(req, rt).await
}

pub async fn execute_resolved_transfer(
    req: ResolvedTransferRequest,
    rt: &mut CliRuntime<'_>,
) -> Result<ExitCode> {
    let settings = RunSettings::parse(&req)?;

    // Link this run's cancel flag to the process-lifetime signal listener before anything
    // else, so a signal during resolution, locking or setup is never lost.
    let cancel = CancelFlag::new();
    let signal_tracker = spawn_signal_handler(cancel.clone());

    let targets = super::run_with_interrupt_signal(resolve_targets(&req, &settings, rt)).await?;
    let state_actor = rt.state_actor()?;

    let progress = TransferProgress::new();
    let (event_sink, plan) = event_sinks(&req);
    let pool = settings.pool.clone();
    let stats_interval = settings.stats_interval;
    let mut builder = transfer_builder(rt.client(), &req, settings, targets)
        .cancel_on(cancel)
        .progress(progress.clone());
    if let Some(sink) = event_sink {
        builder = builder.event_sink(sink);
    }
    // Takes the destination lock (unless `--no-lock` or a dry run) before the live display
    // starts, so a busy destination fails without drawing anything.
    let prepared = builder.prepare().await?;

    let started = Instant::now();
    let display_mode = resolve_display_mode(
        req.json,
        req.json_progress,
        stats_interval,
        req.tui,
        req.progress,
        rt.t_opts.stderr_logs_active,
    );
    let title = req.mode.as_str().to_ascii_uppercase();
    let dashboard = LiveDashboardHandle::spawn(display_mode, title, progress, pool.clone());
    // Marks the job as running and runs maintenance (not in a dry run), then transfers.
    let run_res = prepared.run().await;
    if let Some(d) = dashboard {
        d.stop(run_res.is_ok()).await;
    }
    let report = run_res.map_err(|err| signal_tracker.run_error(err))?;
    state_actor.flush().await?;

    let stats = pool.stats();
    let error_category = report.primary_error_category();
    let exit_code = signal_tracker.report_exit_code(error_category);
    if req.json {
        print_json_report(&req, &report, exit_code, error_category, &stats)?;
    } else {
        print_human_report(&req, &report, started.elapsed(), &stats, plan.as_deref())?;
    }
    Ok(ExitCode::from(exit_code))
}

/// The run's event sink: `--json-progress` error lines and, for a human dry run, a collector
/// of the planned transfers (also returned, to print them) that forwards to the former.
fn event_sinks(
    req: &ResolvedTransferRequest,
) -> (Option<Arc<dyn EventSink>>, Option<Arc<PlanCollectorSink>>) {
    let json_sink: Option<Arc<dyn EventSink>> = req
        .json_progress
        .then(|| JsonErrorEventSink::new(req.mode.as_str()) as Arc<dyn EventSink>);
    let plan = (req.dry_run && !req.json)
        .then(|| PlanCollectorSink::new(json_sink.clone(), PLAN_LIST_LIMIT));
    match plan {
        Some(plan) => (Some(plan.clone() as Arc<dyn EventSink>), Some(plan)),
        None => (json_sink, None),
    }
}

/// Options of a [`ResolvedTransferRequest`] parsed into the values the run uses.
struct RunSettings {
    filter: FilterSet,
    /// This job's own buffer pool, capped by `--max-buffer-mem`.
    pool: BufferPool,
    chunk_size: Option<u64>,
    bwlimit_schedule: Option<BandwidthSchedule>,
    delete_mode: DeleteMode,
    strict_source_max_bytes: Option<u64>,
    baseline_mode: BaselineMode,
    fsync_mode: FsyncMode,
    stats_interval: Option<Duration>,
}

impl RunSettings {
    fn parse(req: &ResolvedTransferRequest) -> Result<Self> {
        let opts = &req.opts;
        let filter = FilterSet::from_options(&opts.filters)?;
        let user_buf_cap = opts
            .max_buffer_mem
            .as_deref()
            .map(parse_byte_size)
            .transpose()?;
        let chunk_size = opts
            .chunk_size
            .as_deref()
            .map(parse_byte_size)
            .transpose()?;
        let bwlimit_schedule = opts
            .bwlimit
            .as_deref()
            .map(BandwidthSchedule::parse)
            .transpose()?
            .flatten();
        let delete_mode = opts.delete_mode.unwrap_or(DeleteMode::After);
        let strict_source_max_bytes = opts
            .strict_source_max_size
            .as_deref()
            .map(parse_byte_size)
            .transpose()?;
        let baseline_raw = opts.baseline.as_deref().unwrap_or("auto");
        let baseline_mode = parse_baseline_mode(baseline_raw)?;
        let fsync_mode: FsyncMode = opts.fsync.as_deref().unwrap_or("batch").parse()?;
        let stats_interval = parse_duration_opt(req.stats.as_deref(), "--stats")?;
        let budget = MemoryBudget::resolve(user_buf_cap);
        let pool = BufferPool::new(budget.buffer_pool_bytes, budget.stream_slice_bytes)?;
        Ok(Self {
            filter,
            pool,
            chunk_size,
            bwlimit_schedule,
            delete_mode,
            strict_source_max_bytes,
            baseline_mode,
            fsync_mode,
            stats_interval,
        })
    }
}

/// Where a transfer reads and writes, resolved by the CLI.
enum Endpoints {
    /// One file, to exactly `dst_rel` (`copyto` / `moveto`, or a single source file copied or
    /// moved into the destination directory).
    SingleFile {
        src: Arc<dyn StorageBackend>,
        src_rel: RelPath,
        /// The source's `stat` entry, when the CLI looked it up to tell a remote file from a
        /// directory.
        src_entry: Option<Entry>,
        dst: Arc<dyn StorageBackend>,
        dst_rel: RelPath,
    },
    /// The tree under `src_prefix` into `dst_prefix`.
    Tree {
        src: Arc<dyn StorageBackend>,
        src_prefix: RelPath,
        dst: Arc<dyn StorageBackend>,
        dst_prefix: RelPath,
    },
}

struct ResolvedTargets {
    endpoints: Endpoints,
    backup_dir: Option<(Arc<dyn StorageBackend>, RelPath)>,
}

/// Resolve the source, destination and `--backup-dir` of `req` with the job's pool, after
/// reserving every remote's process slot in one ordered batch.
async fn resolve_targets(
    req: &ResolvedTransferRequest,
    settings: &RunSettings,
    rt: &CliRuntime<'_>,
) -> Result<ResolvedTargets> {
    let opts = &req.opts;
    let mut slot_specs = vec![req.src.as_str(), req.dst.as_str()];
    slot_specs.extend(opts.backup_dir.as_deref());
    rt.reserve_process_slots(&slot_specs).await?;
    let endpoints = if opts.single_file_rename {
        resolve_file_to_file(req, settings, rt).await?
    } else {
        resolve_tree_or_file_into_dir(req, settings, rt).await?
    };
    let backup_dir = match &opts.backup_dir {
        Some(bd) => Some(
            rt.resolve_backend_with_options(
                bd,
                Some(settings.pool.clone()),
                false,
                Some(settings.fsync_mode),
            )
            .await?,
        ),
        None => None,
    };
    Ok(ResolvedTargets {
        endpoints,
        backup_dir,
    })
}

/// `copyto` / `moveto`: the source file to exactly the destination path.
async fn resolve_file_to_file(
    req: &ResolvedTransferRequest,
    settings: &RunSettings,
    rt: &CliRuntime<'_>,
) -> Result<Endpoints> {
    let (src, src_rel) = rt
        .resolve_file_target_with_copy_links(
            &req.src,
            false,
            Some(settings.pool.clone()),
            req.opts.copy_links,
        )
        .await?;
    let (dst, dst_rel) = rt
        .resolve_file_target_with_options(
            &req.dst,
            !req.dry_run,
            Some(settings.pool.clone()),
            false,
            Some(settings.fsync_mode),
        )
        .await?;
    Ok(Endpoints::SingleFile {
        src,
        src_rel,
        src_entry: None,
        dst,
        dst_rel,
    })
}

/// `copy` / `sync` / `move`: the source tree into the destination directory, or, for `copy`
/// and `move` of a single file (local, or a remote path that `stat`s as a file), that file
/// into it.
async fn resolve_tree_or_file_into_dir(
    req: &ResolvedTransferRequest,
    settings: &RunSettings,
    rt: &CliRuntime<'_>,
) -> Result<Endpoints> {
    let pool = Some(settings.pool.clone());
    let copy_links = req.opts.copy_links;
    let may_be_file = !matches!(req.mode, JobMode::Sync);
    let parsed_src =
        TargetPath::parse(&req.src).with_context(|| format!("invalid path `{}`", req.src))?;
    let is_local_file = matches!(&parsed_src, TargetPath::Local(p) if if copy_links { std::fs::metadata(p) } else { std::fs::symlink_metadata(p) }.is_ok_and(|m| m.is_file()));

    if is_local_file && may_be_file {
        let (src, src_rel) = rt
            .resolve_file_target_with_copy_links(&req.src, false, pool, copy_links)
            .await?;
        let (dst, dst_prefix) = resolve_destination_dir(req, settings, rt).await?;
        let dst_rel = dst_prefix.join_path(&src_rel);
        return Ok(Endpoints::SingleFile {
            src,
            src_rel,
            src_entry: None,
            dst,
            dst_rel,
        });
    }

    let (src, src_prefix) = rt
        .resolve_backend_with_copy_links(&req.src, pool.clone(), copy_links)
        .await?;
    let src_file = if may_be_file && !src_prefix.is_root() {
        let stat_path = BackendPath::from_rel(src_prefix.clone());
        let stat_res = src.stat(&stat_path).await.map_err(anyhow::Error::from)?;
        stat_res.filter(|e| e.kind == EntryKind::File)
    } else {
        None
    };
    if let Some(src_entry) = src_file {
        let file_name = src_prefix
            .segments()
            .last()
            .ok_or_else(|| anyhow::anyhow!("invalid single-file source `{}`", req.src))?;
        let (dst, dst_prefix) = resolve_destination_dir(req, settings, rt).await?;
        let dst_rel = dst_prefix.join_path(&RelPath::parse(file_name)?);
        return Ok(Endpoints::SingleFile {
            src,
            src_rel: src_prefix,
            src_entry: Some(src_entry),
            dst,
            dst_rel,
        });
    }

    let (dst, dst_prefix) = rt
        .resolve_backend_with_options(&req.dst, pool, false, Some(settings.fsync_mode))
        .await?;
    Ok(Endpoints::Tree {
        src,
        src_prefix,
        dst,
        dst_prefix,
    })
}

/// The directory a single source file is copied or moved into; a local one is created first
/// (not in a dry run).
async fn resolve_destination_dir(
    req: &ResolvedTransferRequest,
    settings: &RunSettings,
    rt: &CliRuntime<'_>,
) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
    if !req.dry_run
        && let Ok(TargetPath::Local(dst_dir)) = TargetPath::parse(&req.dst)
    {
        std::fs::create_dir_all(&dst_dir)
            .with_context(|| format!("create destination `{}`", dst_dir.display()))?;
    }
    rt.resolve_backend_with_options(
        &req.dst,
        Some(settings.pool.clone()),
        false,
        Some(settings.fsync_mode),
    )
    .await
}

/// The SDK transfer for `req` between the resolved `targets`, with every engine option set
/// from the request, so no `[defaults]` value of the client's config leaks in (a resumed job
/// keeps the options it was started with).
fn transfer_builder<'c>(
    client: &'c RshipClient,
    req: &ResolvedTransferRequest,
    settings: RunSettings,
    targets: ResolvedTargets,
) -> TransferBuilder<'c> {
    let opts = &req.opts;
    let mut b = match targets.endpoints {
        Endpoints::SingleFile {
            src,
            src_rel,
            src_entry,
            dst,
            dst_rel,
        } => {
            let b = client.transfer_file(
                req.mode,
                TransferTarget::backend(src, src_rel),
                TransferTarget::backend(dst, dst_rel),
            );
            match src_entry {
                Some(entry) => b.source_entry(entry),
                None => b,
            }
        }
        Endpoints::Tree {
            src,
            src_prefix,
            dst,
            dst_prefix,
        } => client.transfer(
            req.mode,
            TransferTarget::backend(src, src_prefix),
            TransferTarget::backend(dst, dst_prefix),
        ),
    };
    let job_id = req.existing_job_id.clone().unwrap_or_else(|| {
        format!(
            "job-{}-{:x}",
            rship_core::time::format_compact_utc(rship_core::time::now_unix_secs()),
            std::process::id()
        )
    });
    b = b
        // The options below already layer `[defaults]`, `--profile` and the flags; the
        // builder's own fallback to the config would put a setting back where a flag
        // cleared it (`--max-delete off`, `--bwlimit off`).
        .use_config_defaults(false)
        .job_id(job_id)
        .job_specs(&req.src, &req.dst)
        .buffer_pool(settings.pool)
        .transfers(opts.transfers)
        .adaptive_concurrency(opts.adaptive)
        .part_concurrency(opts.part_concurrency)
        .delete_mode(settings.delete_mode)
        .delete_empty_src_dirs(opts.delete_empty_src_dirs)
        .checksum(opts.checksum)
        .dry_run(req.dry_run)
        .force_type_replace(opts.force_type_replace)
        .retries(opts.retries.unwrap_or(DEFAULT_RETRIES))
        .filter(settings.filter)
        .strict_source(opts.strict_source)
        .allow_server_side_copy(!opts.no_server_side_copy)
        .no_traverse(opts.no_traverse)
        .baseline_mode(settings.baseline_mode)
        // Fine-grained (one file, one `--files-from` batch or one prefix), so concurrent
        // processes writing distinct targets on one remote never block each other.
        .destination_lock(!opts.no_lock);
    if let Some(bytes) = settings.chunk_size {
        b = b.chunk_size(bytes);
    }
    if let Some(n) = opts.max_delete {
        b = b.max_delete(n);
    }
    if let Some(pct) = opts.max_delete_percent {
        b = b.max_delete_percent(pct);
    }
    if let Some((backend, prefix)) = targets.backup_dir {
        b = b.backup_dir(TransferTarget::backend(backend, prefix));
    }
    if let Some(schedule) = settings.bwlimit_schedule {
        b = b.bwlimit_schedule(schedule);
    }
    if let Some(bytes) = settings.strict_source_max_bytes {
        b = b.strict_source_max_bytes(bytes);
    }
    // Saved with the job so `rship resume` restores these options.
    if let Ok(json) = serde_json::to_string(opts) {
        b = b.job_options_json(json);
    }
    if let Some(cursor) = &req.resume_cursor {
        b = b.resume_cursor(cursor.clone());
    }
    b
}

/// The `--json` report of a finished transfer.
fn print_json_report(
    req: &ResolvedTransferRequest,
    report: &RunReport,
    exit_code: u8,
    error_category: Option<rship_core::ErrorCategory>,
    stats: &BufferPoolStats,
) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "ok": report.is_success(),
            "exit_code": exit_code,
            "error_category": error_category,
            "job_id": report.job_id,
            "mode": req.mode.as_str(),
            "files_transferred": report.files_transferred,
            "files_skipped": report.files_skipped,
            "server_side_copies": report.server_side_copies,
            "sources_deleted": report.sources_deleted,
            "dirs_created": report.dirs_created,
            "items_deleted": report.items_deleted,
            "files_deleted": report.files_deleted,
            "dirs_deleted": report.dirs_deleted,
            "deleted_items": report.deleted_items,
            "deleted_items_truncated": report.deleted_items_truncated,
            "deletes_already_gone": report.deletes_already_gone,
            "symlinks_skipped": report.symlinks_skipped,
            "dry_run": req.dry_run,
            "bytes_transferred": report.bytes_transferred,
            "conflicts": report.conflicts,
            "errors": report.errors,
            "error_details": report.error_details,
            "high_delete_warning": report.high_delete_warning,
            "files": report.file_results,
            "files_truncated": report.file_results_truncated,
            "cancelled": report.cancelled,
            "buffer_pool_peak_bytes": stats.peak_bytes(),
            "buffer_pool_cap_bytes": stats.max_bytes(),
            "final_small_concurrency": report.final_small_concurrency,
            "final_large_concurrency": report.final_large_concurrency,
        }))?
    );
    Ok(())
}

/// The human report of a finished transfer: the summary line and, for a dry run, the plan
/// on stdout; symlink, conflict, error and resume notes on stderr (left to the JSON lines
/// under `--json-progress`).
fn print_human_report(
    req: &ResolvedTransferRequest,
    report: &RunReport,
    elapsed: Duration,
    stats: &BufferPoolStats,
    plan: Option<&PlanCollectorSink>,
) -> Result<()> {
    let st = Style::stdout();
    println!("{}", summary_line(&st, req, report, elapsed, stats));
    if let Some(plan) = plan {
        print_dry_run_plan(&st, req.mode, report, &plan.transfers())?;
    }
    // The high-delete warning was already printed, before the delete phase started
    // (`Notice::HighDeleteRatio`).
    if !req.json_progress {
        print_run_notes(report);
    }
    Ok(())
}

/// `✓ sync  3 transferred · 1 file deleted ·  12 KiB in 0.1s (…)  [pool … · job-…]`.
fn summary_line(
    st: &Style,
    req: &ResolvedTransferRequest,
    report: &RunReport,
    elapsed: Duration,
    stats: &BufferPoolStats,
) -> String {
    let sym = if !report.errors.is_empty() {
        st.sym_err()
    } else if report.cancelled || !report.conflicts.is_empty() || req.dry_run {
        st.sym_warn()
    } else {
        st.sym_ok()
    };
    let verb = if req.dry_run {
        format!("{} (dry-run)", req.mode.as_str())
    } else {
        req.mode.as_str().to_string()
    };

    let mut parts: Vec<String> = Vec::new();
    parts.push(format!(
        "{} transferred",
        st.bold(&report.files_transferred.to_string())
    ));
    if report.server_side_copies > 0 {
        parts.push(st.accent(&format!("{} server-side", report.server_side_copies)));
    }
    if report.files_skipped > 0 {
        parts.push(st.dim(&format!("{} skipped", report.files_skipped)));
    }
    if report.symlinks_skipped > 0 {
        parts.push(st.warn(&format!(
            "{} not followed",
            plural(report.symlinks_skipped, "symlink", "symlinks")
        )));
    }
    if report.dirs_created > 0 {
        parts.push(st.dim(&format!("{} dirs", report.dirs_created)));
    }
    if report.files_deleted > 0 {
        parts.push(st.warn(&format!(
            "{} deleted",
            plural(report.files_deleted, "file", "files")
        )));
    }
    if report.dirs_deleted > 0 {
        parts.push(st.warn(&format!(
            "{} deleted",
            plural(report.dirs_deleted, "dir", "dirs")
        )));
    }
    if report.deletes_already_gone > 0 {
        parts.push(st.dim(&format!("{} already gone", report.deletes_already_gone)));
    }
    if report.sources_deleted > 0 {
        parts.push(st.dim(&format!("{} moved", report.sources_deleted)));
    }
    if !report.conflicts.is_empty() {
        parts.push(st.warn_bold(&format!("{} conflicts", report.conflicts.len())));
    }
    if !report.errors.is_empty() {
        parts.push(st.err_bold(&format!("{} errors", report.errors.len())));
    }

    let rate_suffix = format_rate(report.bytes_transferred, elapsed)
        .map(|r| format!(" ({r})"))
        .unwrap_or_default();
    let transfer_perf = format!(
        "{} in {}{}",
        st.bold(&format_human_bytes(report.bytes_transferred)),
        format_duration_human(elapsed),
        st.ok(&rate_suffix),
    );
    let dot = format!(" {} ", st.sym_dot());
    let meta = st.dim(&format!(
        "[pool {}/{} · {}]",
        format_human_bytes(stats.peak_bytes() as u64),
        format_human_bytes(stats.max_bytes() as u64),
        report.job_id,
    ));
    format!(
        "{sym} {}  {}{}  {transfer_perf}  {meta}",
        st.bold(&verb),
        parts.join(&dot),
        if parts.is_empty() { "" } else { " ·" },
    )
}

/// Symlinks not followed, conflicts, errors and, after an interruption, how to resume.
fn print_run_notes(report: &RunReport) {
    let err_st = Style::stderr();
    if report.symlinks_skipped > 0 {
        eprintln!(
            "{} {} skipped: links are not followed; pass -L/--copy-links to copy what they point to",
            err_st.sym_warn(),
            plural(report.symlinks_skipped, "symlink", "symlinks")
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
    if report.cancelled {
        eprintln!(
            "{} interrupted; resumable state preserved — run: {}",
            err_st.sym_warn(),
            err_st.accent_bold(&format!("rship resume {}", report.job_id))
        );
    }
}

/// The human plan of a dry run: what it would transfer and delete, at most
/// [`PLAN_LIST_LIMIT`] lines of each, then how many more.
fn print_dry_run_plan(
    st: &Style,
    mode: JobMode,
    report: &RunReport,
    transfers: &[String],
) -> Result<()> {
    let transfer_verb = if matches!(mode, JobMode::Move) {
        "move"
    } else {
        "transfer"
    };
    if report.files_transferred == 0 && report.items_deleted == 0 {
        outln!(
            "  {}",
            st.dim("dry run: nothing would be transferred or deleted")
        )?;
        return Ok(());
    }
    outln!(
        "  {}",
        st.dim("dry run: nothing was transferred or deleted; this run would:")
    )?;
    for path in transfers {
        outln!("    {}  {path}", st.ok(&format!("{transfer_verb:<8}")))?;
    }
    let more = report
        .files_transferred
        .saturating_sub(transfers.len() as u64);
    if more > 0 {
        outln!(
            "    {}",
            st.dim(&format!("… and {more} more to {transfer_verb}"))
        )?;
    }
    print_planned_deletions(st, &report.deleted_items, report.items_deleted)
}
