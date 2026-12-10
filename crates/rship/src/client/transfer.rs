use rship_core::Result;
use rship_core::adaptive::FalconConfig;
use rship_core::backend::{BackendPath, StorageBackend};
use rship_core::bandwidth::BandwidthSchedule;
use rship_core::buffer::BufferPool;
use rship_core::engine::{CancelFlag, DeleteMode, EngineConfig, RunReport, TransferEngine};
use rship_core::filter::{FilterOptions, FilterSet};
use rship_core::path::RelPath;
use rship_core::progress::{EventSink, FnEventSink, TransferEvent, TransferProgress};
use rship_core::state::{BaselineMode, JobMode, JournalStore};
use rship_core::types::{Entry, FsyncMode};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::job::{JobScratch, ScopeLock};
use super::settings::{ConfigDefaults, FilterChoice, explicit_or};
use super::{ActiveJobGuard, RshipClient, TransferTarget, next_job_id};
use crate::config::{parse_baseline_mode, parse_byte_size, parse_delete_mode, parse_max_delete};

#[derive(Debug)]
pub(super) enum TransferShape {
    Directory,
    SingleFile,
    FileList(Vec<String>),
}

/// Fluent builder for executing a `copy`, `sync`, `move`, single-file, or explicit
/// file-list transfer through [`RshipClient`].
///
/// Options the builder leaves unset fall back to the client's config: the selected
/// [`profile`](Self::profile) layered over `[defaults]` (see [`DefaultsConfig`] for the
/// settings that apply), then the built-in defaults. An option set on the builder always
/// wins, even when it is set to its built-in default.
///
/// [`DefaultsConfig`]: crate::config::DefaultsConfig
#[must_use = "transfer builders do nothing unless `.run().await` is called"]
pub struct TransferBuilder<'a> {
    client: &'a RshipClient,
    mode: JobMode,
    src: TransferTarget,
    dst: TransferTarget,
    shape: TransferShape,
    job_id: Option<String>,
    // Options with a config setting: `None` until the builder sets them.
    transfers: Option<usize>,
    part_concurrency: Option<usize>,
    chunk_size: Option<u64>,
    delete_mode: Option<DeleteMode>,
    /// `(max_delete, max_delete_percent)`, set together.
    delete_limits: Option<(Option<u64>, Option<f64>)>,
    fsync_mode: Option<FsyncMode>,
    copy_links: Option<bool>,
    backup_dir: Option<TransferTarget>,
    checksum: Option<bool>,
    force_type_replace: Option<bool>,
    max_retries: Option<u32>,
    filter: FilterChoice,
    bwlimit: Option<u64>,
    bwlimit_schedule: Option<BandwidthSchedule>,
    adaptive_concurrency: Option<bool>,
    strict_source: Option<bool>,
    strict_source_max_bytes: Option<u64>,
    allow_server_side_copy: Option<bool>,
    baseline_mode: Option<BaselineMode>,
    destination_lock: Option<bool>,
    profile: Option<String>,
    use_config_defaults: bool,
    // Options without a config setting.
    delete: bool,
    dry_run: bool,
    base_retry_delay: Duration,
    falcon_config: Option<FalconConfig>,
    delete_empty_src_dirs: bool,
    strict_source_dir: Option<PathBuf>,
    no_traverse: bool,
    cancel: Option<CancelFlag>,
    progress: Option<Arc<TransferProgress>>,
    event_sink: Option<Arc<dyn EventSink>>,
    pool: Option<BufferPool>,
    job_specs: Option<(String, String)>,
    source_entry: Option<Entry>,
    job_options_json: Option<String>,
    resume_cursor: Option<String>,
}

impl fmt::Debug for TransferBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferBuilder")
            .field("mode", &self.mode)
            .field("src", &self.src)
            .field("dst", &self.dst)
            .field("shape", &self.shape)
            .field("job_id", &self.job_id)
            .field("transfers", &self.transfers)
            .field("part_concurrency", &self.part_concurrency)
            .field("delete", &self.delete)
            .field("dry_run", &self.dry_run)
            .field("checksum", &self.checksum)
            .field("destination_lock", &self.destination_lock)
            .field("profile", &self.profile)
            .field("use_config_defaults", &self.use_config_defaults)
            .finish()
    }
}

impl<'a> TransferBuilder<'a> {
    pub(super) fn new(
        client: &'a RshipClient,
        mode: JobMode,
        src: TransferTarget,
        dst: TransferTarget,
        shape: TransferShape,
    ) -> Self {
        Self {
            client,
            mode,
            src,
            dst,
            shape,
            job_id: None,
            transfers: None,
            part_concurrency: None,
            chunk_size: None,
            delete_mode: None,
            delete_limits: None,
            fsync_mode: None,
            copy_links: None,
            backup_dir: None,
            checksum: None,
            force_type_replace: None,
            max_retries: None,
            filter: FilterChoice::default(),
            bwlimit: None,
            bwlimit_schedule: None,
            adaptive_concurrency: None,
            strict_source: None,
            strict_source_max_bytes: None,
            allow_server_side_copy: None,
            baseline_mode: None,
            destination_lock: None,
            profile: None,
            use_config_defaults: true,
            delete: matches!(mode, JobMode::Sync),
            dry_run: false,
            base_retry_delay: Duration::from_millis(50),
            falcon_config: None,
            delete_empty_src_dirs: false,
            strict_source_dir: None,
            no_traverse: false,
            cancel: None,
            progress: None,
            event_sink: None,
            pool: None,
            job_specs: None,
            source_entry: None,
            job_options_json: None,
            resume_cursor: None,
        }
    }

    /// Set a custom durable job identifier (otherwise auto-generated).
    pub fn job_id(mut self, id: impl Into<String>) -> Self {
        self.job_id = Some(id.into());
        self
    }

    /// Set concurrent file worker count (`--transfers`).
    pub fn transfers(mut self, n: usize) -> Self {
        self.transfers = Some(n.max(1));
        self
    }

    /// Set concurrent parts per multipart upload (`--part-concurrency`).
    pub fn part_concurrency(mut self, n: usize) -> Self {
        self.part_concurrency = Some(n.max(1));
        self
    }

    /// Override the resumable/multipart chunk size in bytes.
    pub fn chunk_size(mut self, bytes: u64) -> Self {
        self.chunk_size = Some(bytes);
        self
    }

    /// Cap sustained transfer throughput in bytes/sec (`--bwlimit`).
    pub fn bwlimit(mut self, bytes_per_sec: u64) -> Self {
        self.bwlimit = Some(bytes_per_sec);
        self
    }

    /// Apply a time-of-day bandwidth schedule (`--bwlimit` timetable).
    pub fn bwlimit_schedule(mut self, schedule: BandwidthSchedule) -> Self {
        self.bwlimit_schedule = Some(schedule);
        self
    }

    /// Compare files by checksum instead of size + mtime (`--checksum`).
    pub fn checksum(mut self, enabled: bool) -> Self {
        self.checksum = Some(enabled);
        self
    }

    /// Simulate the transfer without mutating destination or deleting sources.
    pub fn dry_run(mut self, enabled: bool) -> Self {
        self.dry_run = enabled;
        self
    }

    /// Enable or disable destination deletion for `sync` runs.
    pub fn delete(mut self, enabled: bool) -> Self {
        self.delete = enabled;
        self
    }

    /// Configure when extraneous destination files are deleted during `sync`
    /// (`DeleteMode::After`, `DeleteMode::During`, or `DeleteMode::Before`).
    pub fn delete_mode(mut self, mode: DeleteMode) -> Self {
        self.delete_mode = Some(mode);
        self
    }

    /// Trip the deletion circuit breaker if planned deletes exceed `limit`.
    pub fn max_delete(mut self, limit: u64) -> Self {
        let (_, percent) = self.delete_limits.unwrap_or_default();
        self.delete_limits = Some((Some(limit), percent));
        self
    }

    /// Trip the deletion circuit breaker if planned file deletes exceed `percent`% (`0.0..=100.0`)
    /// of observed destination files (when [`Self::max_delete`] is not set).
    pub fn max_delete_percent(mut self, percent: f64) -> Self {
        let (count, _) = self.delete_limits.unwrap_or_default();
        self.delete_limits = Some((count, Some(percent)));
        self
    }

    /// Set both deletion caps at once, where `None` disables that cap: `(None, None)` runs
    /// without a cap even when the config sets `max_delete` (the CLI's `--max-delete off`).
    pub fn max_delete_limits(
        mut self,
        max_delete: Option<u64>,
        max_delete_percent: Option<f64>,
    ) -> Self {
        self.delete_limits = Some((max_delete, max_delete_percent));
        self
    }

    /// Override the local filesystem durability policy (`--fsync=always|batch|never`) for this
    /// transfer. When unset: the client's
    /// [`ClientBuilder::fsync_mode`](super::ClientBuilder::fsync_mode) if it was set, else the
    /// config's `fsync`, else `batch`.
    pub fn fsync_mode(mut self, mode: FsyncMode) -> Self {
        self.fsync_mode = Some(mode);
        self
    }

    /// Follow symlinks in a local source and copy what they point to (`-L` /
    /// `--copy-links`); otherwise they are skipped. When unset: the client's
    /// [`ClientBuilder::copy_links`](super::ClientBuilder::copy_links) if it was set, else
    /// the config's `copy_links`, else `false`.
    pub fn copy_links(mut self, enabled: bool) -> Self {
        self.copy_links = Some(enabled);
        self
    }

    /// Archive overwritten or deleted destination files into `target` (`--backup-dir`).
    pub fn backup_dir(mut self, target: impl Into<TransferTarget>) -> Self {
        self.backup_dir = Some(target.into());
        self
    }

    /// When moving directories, prune empty source directories after all transfers succeed.
    pub fn delete_empty_src_dirs(mut self, enabled: bool) -> Self {
        self.delete_empty_src_dirs = enabled;
        self
    }

    /// Allow replacing a destination file with a directory (or vice versa).
    pub fn force_type_replace(mut self, enabled: bool) -> Self {
        self.force_type_replace = Some(enabled);
        self
    }

    /// Set high-level per-file/chunk retry count (`--retries`).
    pub fn retries(mut self, count: u32) -> Self {
        self.max_retries = Some(count);
        self
    }

    /// Set the base exponential backoff delay between retries.
    pub fn base_retry_delay(mut self, delay: Duration) -> Self {
        self.base_retry_delay = delay;
        self
    }

    /// Enable Falcon dual-lane online adaptive concurrency control.
    pub fn adaptive_concurrency(mut self, enabled: bool) -> Self {
        self.adaptive_concurrency = Some(enabled);
        self
    }

    /// Provide an explicit [`FalconConfig`] for adaptive concurrency.
    pub fn falcon_config(mut self, cfg: FalconConfig) -> Self {
        self.falcon_config = Some(cfg);
        self.adaptive_concurrency = Some(true);
        self
    }

    /// Snapshot source files locally before uploading to prevent `SourceMutated` loops.
    pub fn strict_source(mut self, enabled: bool) -> Self {
        self.strict_source = Some(enabled);
        self
    }

    /// Set the maximum snapshot size allowed under [`Self::strict_source`].
    pub fn strict_source_max_bytes(mut self, max_bytes: u64) -> Self {
        self.strict_source_max_bytes = Some(max_bytes);
        self
    }

    /// Set the directory used for [`Self::strict_source`] snapshots.
    pub fn strict_source_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.strict_source_dir = Some(dir.into());
        self
    }

    /// Enable or disable zero-bandwidth cloud server-side copy / local fast-copy.
    pub fn allow_server_side_copy(mut self, allow: bool) -> Self {
        self.allow_server_side_copy = Some(allow);
        self
    }

    /// Skip full tree listing when filtering via an explicit file list (`--no-traverse`).
    pub fn no_traverse(mut self, enabled: bool) -> Self {
        self.no_traverse = enabled;
        self
    }

    /// Control when verified transfers persist durable `sync_baseline` rows (`auto`, `all`, `none`).
    pub fn baseline_mode(mut self, mode: BaselineMode) -> Self {
        self.baseline_mode = Some(mode);
        self
    }

    /// Add an include glob pattern (to those of the config, unless [`Self::filter_options`]
    /// or [`Self::filter`] replaces them).
    pub fn include(mut self, pattern: impl Into<String>) -> Self {
        self.filter.include(pattern.into());
        self
    }

    /// Add an exclude glob pattern (to those of the config, unless [`Self::filter_options`]
    /// or [`Self::filter`] replaces them).
    pub fn exclude(mut self, pattern: impl Into<String>) -> Self {
        self.filter.exclude(pattern.into());
        self
    }

    /// Replace all filter options, including the config's filter settings, with `opts`.
    pub fn filter_options(mut self, opts: FilterOptions) -> Self {
        self.filter.replace(opts);
        self
    }

    /// Supply a pre-compiled [`FilterSet`], used instead of every other filter option.
    pub fn filter(mut self, filter: FilterSet) -> Self {
        self.filter.compiled(filter);
        self
    }

    /// Fall back to the `[profiles.<name>]` preset of the client's config, layered over
    /// `[defaults]`, for options this builder leaves unset (the CLI's `--profile`). An
    /// unknown name fails [`Self::prepare`] with
    /// [`ErrorKind::Config`](rship_core::ErrorKind::Config).
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = Some(name.into());
        self
    }

    /// Whether options this builder leaves unset fall back to the client's config (the
    /// selected [`profile`](Self::profile) over `[defaults]`) before the built-in defaults
    /// (default `true`). Turn it off when the caller has already layered the config itself,
    /// as the CLI does with its own flags.
    pub fn use_config_defaults(mut self, enabled: bool) -> Self {
        self.use_config_defaults = enabled;
        self
    }

    /// Attach a cooperative [`CancelFlag`] for graceful cancellation.
    pub fn cancel_on(mut self, cancel: CancelFlag) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Attach a lock-free [`TransferProgress`] handle for live polling.
    pub fn progress(mut self, progress: Arc<TransferProgress>) -> Self {
        self.progress = Some(progress);
        self
    }

    /// Attach an [`EventSink`] to receive push [`TransferEvent`] notifications.
    pub fn event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.event_sink = Some(sink);
        self
    }

    /// Attach a closure callback to receive push [`TransferEvent`] notifications.
    pub fn on_event<F>(mut self, callback: F) -> Self
    where
        F: Fn(TransferEvent) + Send + Sync + 'static,
    {
        self.event_sink = Some(FnEventSink::new(callback));
        self
    }

    /// Run this transfer on `pool` instead of the client's shared [`BufferPool`]. The engine
    /// reads into it, and the targets this builder resolves are built with it (backends
    /// that keep a pool, such as `crypt`, then use it too), so one job can get its own
    /// memory cap.
    pub fn buffer_pool(mut self, pool: BufferPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Record `src` and `dst` as the job's source and destination specs (the `src_spec` and
    /// `dst_spec` of its [`JobRecord`](rship_core::state::JobRecord), shown by
    /// `rship status`) instead of labels derived from the targets. Useful with pre-resolved
    /// [`TransferTarget::Backend`] targets, whose derived label is `<backend name>:<path>`.
    pub fn job_specs(mut self, src: impl Into<String>, dst: impl Into<String>) -> Self {
        self.job_specs = Some((src.into(), dst.into()));
        self
    }

    /// Address the source of a single-file transfer ([`RshipClient::copy_file`],
    /// [`RshipClient::move_file`], [`RshipClient::transfer_file`]) through `entry`, the
    /// [`Entry`] an earlier `stat` of the source on the same backend returned, instead of the
    /// source target's path: the engine then sees the entry's backend-native path and id.
    /// Other transfers ignore it.
    pub fn source_entry(mut self, entry: Entry) -> Self {
        self.source_entry = Some(entry);
        self
    }

    /// Store `json` in the job's [`JobRecord::options_json`](rship_core::state::JobRecord)
    /// so a later run can restore the options this job was started with (`rship resume`
    /// stores its command-line options there).
    pub fn job_options_json(mut self, json: impl Into<String>) -> Self {
        self.job_options_json = Some(json.into());
        self
    }

    /// Continue an interrupted job from `cursor`, the
    /// [`JobRecord::resume_cursor`](rship_core::state::JobRecord) it recorded: ordered
    /// object-store listings of `copy` and `move` then start after it. Set [`Self::job_id`]
    /// to that job.
    pub fn resume_cursor(mut self, cursor: impl Into<String>) -> Self {
        self.resume_cursor = Some(cursor.into());
        self
    }

    /// Hold an advisory cross-process lock on the destination for the whole run (default
    /// `false`, or `!no_lock` from the config; the CLI takes it unless `--no-lock`), so two
    /// processes never write the same destination at once: the destination file of a
    /// single-file transfer, the exact file list of a [`RshipClient::copy_files`]-style or
    /// `--files-from` transfer, otherwise the destination prefix. While another holder has
    /// it, [`Self::prepare`] and [`Self::run`] fail with
    /// [`ErrorKind::LockBusy`](rship_core::ErrorKind::LockBusy).
    ///
    /// Scopes are compared exactly: overlapping prefixes (`a` and `a/b`) do not exclude each
    /// other. Dry runs and clients without a state directory (ephemeral clients, or builds
    /// without the `sqlite` feature) take no lock.
    pub fn destination_lock(mut self, enabled: bool) -> Self {
        self.destination_lock = Some(enabled);
        self
    }

    /// Resolve the options (see [`TransferBuilder`] for how unset ones fall back to the
    /// config) and the targets, open the journal and take the destination lock (see
    /// [`Self::destination_lock`]) without starting the transfer, so a caller can fail fast
    /// on an invalid setting or a busy destination before it sets up anything else.
    ///
    /// Waits for the process slots of every remote involved first (see
    /// [`RshipClient::reserve_process_slots`]). [`PreparedTransfer::run`] then starts the
    /// job; dropping the prepared transfer instead releases everything it holds.
    pub async fn prepare(mut self) -> Result<PreparedTransfer<'a>> {
        let job_guard = self.client.acquire_job_guard()?;
        let settings = self.resolve_settings()?;
        let job_id = self.job_id.take().unwrap_or_else(|| next_job_id("job"));
        let cancel = self.cancel.take().unwrap_or_default();
        let pool_override = self.pool.take();
        let pool = pool_override
            .clone()
            .unwrap_or_else(|| self.client.buffer_pool().clone());

        // Take every remote's process slot up front, in one ordered batch, so this job never
        // holds one remote's slot while waiting for another's.
        TransferTarget::reserve_slots_for(
            self.client,
            &[
                Some(&self.src),
                Some(&self.dst),
                settings.backup_dir.as_ref(),
            ],
            &cancel,
        )
        .await?;
        let shape = std::mem::replace(&mut self.shape, TransferShape::Directory);
        let endpoints = self
            .resolve_endpoints(shape, &settings, pool_override.clone())
            .await?;
        let backup = match &settings.backup_dir {
            Some(target) => Some(
                self.client
                    .resolve_target_async(target, pool_override, None, settings.fsync_mode)
                    .await?,
            ),
            None => None,
        };

        let scratch = self.client.job_scratch(&job_id);
        let destination_lock = settings.destination_lock;
        let cfg = self.engine_config(job_id, settings, &endpoints, backup, &scratch);

        let journal = self.client.journal()?;
        // Fine-grained, so concurrent processes writing distinct files, distinct
        // `--files-from` batches or distinct sub-prefixes of one remote never block each
        // other, while overlapping full-prefix runs do.
        let destination_lock = if destination_lock && !self.dry_run {
            Some(
                self.client
                    .try_scope_lock(&endpoints.destination_lock_scope(&cfg))?,
            )
        } else {
            None
        };

        Ok(PreparedTransfer {
            client: self.client,
            _job_guard: job_guard,
            cfg,
            endpoints,
            journal,
            pool,
            cancel,
            progress: self.progress,
            event_sink: self.event_sink,
            scratch,
            _destination_lock: destination_lock,
        })
    }

    /// Execute the configured transfer and return its [`RunReport`]: [`Self::prepare`], then
    /// [`PreparedTransfer::run`].
    pub async fn run(self) -> Result<RunReport> {
        self.prepare().await?.run().await
    }

    /// Every option with a config setting, resolved: the builder's value, else the config's
    /// (selected profile over `[defaults]`), else the built-in default. A config value is
    /// parsed only when the builder left its option unset.
    fn resolve_settings(&mut self) -> Result<TransferSettings> {
        let client = self.client;
        let config = ConfigDefaults::load(
            client.config(),
            self.profile.as_deref(),
            self.use_config_defaults,
        )?;
        let (max_delete, max_delete_percent) = explicit_or(self.delete_limits, || {
            config.parsed("max_delete", |o| o.max_delete.as_deref(), parse_max_delete)
        })?
        .unwrap_or_default();
        // `bwlimit` and `bwlimit_schedule` are one setting: either one set on the builder
        // keeps the config's limit out.
        let bwlimit_schedule = if self.bwlimit.is_some() || self.bwlimit_schedule.is_some() {
            self.bwlimit_schedule.take()
        } else {
            config
                .parsed(
                    "bwlimit",
                    |o| o.bwlimit.as_deref(),
                    BandwidthSchedule::parse,
                )?
                .flatten()
        };
        let backup_dir = match self.backup_dir.take() {
            Some(target) => Some(target),
            None => config
                .value(|o| o.backup_dir.clone())
                .map(TransferTarget::Spec),
        };
        Ok(TransferSettings {
            transfers: self.transfers.or(config.transfers()).unwrap_or(4).max(1),
            part_concurrency: self
                .part_concurrency
                .or(config.part_concurrency())
                .unwrap_or(4)
                .max(1),
            chunk_size: explicit_or(self.chunk_size, || {
                config.parsed("chunk_size", |o| o.chunk_size.as_deref(), parse_byte_size)
            })?,
            delete_mode: explicit_or(self.delete_mode, || {
                config.parsed(
                    "delete_mode",
                    |o| o.delete_mode.as_deref(),
                    parse_delete_mode,
                )
            })?
            .unwrap_or_default(),
            max_delete,
            max_delete_percent,
            fsync_mode: explicit_or(self.fsync_mode.or(client.explicit_fsync_mode()), || {
                config.parsed("fsync", |o| o.fsync.as_deref(), str::parse::<FsyncMode>)
            })?,
            copy_links: self
                .copy_links
                .or(client.explicit_copy_links())
                .or(config.value(|o| o.copy_links)),
            backup_dir,
            checksum: self
                .checksum
                .or(config.value(|o| o.checksum))
                .unwrap_or(false),
            force_type_replace: self
                .force_type_replace
                .or(config.value(|o| o.force_type_replace))
                .unwrap_or(false),
            max_retries: self
                .max_retries
                .or(config.value(|o| o.retries))
                .unwrap_or(5),
            filter: std::mem::take(&mut self.filter).resolve(&config)?,
            bwlimit_schedule,
            adaptive_concurrency: self
                .adaptive_concurrency
                .or(config.value(|o| o.adaptive))
                .unwrap_or(false),
            strict_source: self
                .strict_source
                .or(config.value(|o| o.strict_source))
                .unwrap_or(false),
            strict_source_max_bytes: explicit_or(self.strict_source_max_bytes, || {
                config.parsed(
                    "strict_source_max_size",
                    |o| o.strict_source_max_size.as_deref(),
                    parse_byte_size,
                )
            })?
            .unwrap_or(256 * 1024 * 1024),
            allow_server_side_copy: self
                .allow_server_side_copy
                .or(config.value(|o| o.no_server_side_copy.map(|off| !off)))
                .unwrap_or(true),
            baseline_mode: explicit_or(self.baseline_mode, || {
                config.parsed("baseline", |o| o.baseline.as_deref(), parse_baseline_mode)
            })?
            .unwrap_or_default(),
            destination_lock: self
                .destination_lock
                .or(config.value(|o| o.no_lock.map(|off| !off)))
                .unwrap_or(false),
        })
    }

    /// The engine configuration of this transfer between the resolved `endpoints`.
    fn engine_config(
        &mut self,
        job_id: String,
        settings: TransferSettings,
        endpoints: &Endpoints,
        backup: Option<(Arc<dyn StorageBackend>, RelPath)>,
        scratch: &JobScratch,
    ) -> EngineConfig {
        let (src_spec, dst_spec) = self
            .job_specs
            .take()
            .unwrap_or_else(|| (self.src.display_label(), self.dst.display_label()));
        let mut cfg = EngineConfig::new(job_id, self.mode, src_spec, dst_spec)
            .with_prefixes(endpoints.src_prefix.clone(), endpoints.dst_prefix.clone())
            .with_transfers(settings.transfers)
            .with_part_concurrency(settings.part_concurrency)
            .with_chunk_size(settings.chunk_size)
            .with_delete(self.delete && matches!(self.mode, JobMode::Sync))
            .with_delete_mode(settings.delete_mode)
            .with_max_delete(settings.max_delete)
            .with_max_delete_percent(settings.max_delete_percent)
            .with_checksum(settings.checksum)
            .with_dry_run(self.dry_run)
            .with_force_type_replace(settings.force_type_replace)
            .with_max_retries(settings.max_retries)
            .with_base_retry_delay(self.base_retry_delay)
            .with_filter(settings.filter)
            .with_bwlimit(self.bwlimit)
            .with_bwlimit_schedule(settings.bwlimit_schedule)
            .with_adaptive_concurrency(settings.adaptive_concurrency)
            .with_falcon_config(self.falcon_config.take())
            .with_delete_source_after_transfer(matches!(self.mode, JobMode::Move))
            .with_delete_empty_src_dirs(self.delete_empty_src_dirs)
            .with_strict_source(settings.strict_source)
            .with_strict_source_dir(self.strict_source_dir.take())
            .with_strict_source_max_bytes(settings.strict_source_max_bytes)
            .with_allow_server_side_copy(settings.allow_server_side_copy)
            .with_no_traverse(self.no_traverse || matches!(endpoints.work, Work::FileList(_)))
            .with_baseline_mode(settings.baseline_mode)
            .with_options_json(self.job_options_json.take())
            .with_resume_cursor(self.resume_cursor.take())
            .with_scratch_dir(scratch.scratch_dir());
        if let Some((backend, prefix)) = backup {
            cfg = cfg.with_backup_dir(backend, prefix);
        }
        cfg
    }

    /// Resolve the source and destination of a transfer of `shape`, building them with
    /// `pool` when set.
    async fn resolve_endpoints(
        &mut self,
        shape: TransferShape,
        settings: &TransferSettings,
        pool: Option<BufferPool>,
    ) -> Result<Endpoints> {
        let client = self.client;
        let (copy_links, fsync_mode) = (settings.copy_links, settings.fsync_mode);
        if let TransferShape::SingleFile = shape {
            let (src, src_rel) = client
                .resolve_file_target_async(&self.src, false, pool.clone(), copy_links, None)
                .await?;
            let (dst, dst_rel) = client
                .resolve_file_target_async(&self.dst, !self.dry_run, pool, None, fsync_mode)
                .await?;
            let src_path = match self.source_entry.take() {
                Some(entry) => BackendPath::from_entry(&entry),
                None => BackendPath::from_rel(src_rel),
            };
            return Ok(Endpoints {
                src,
                dst,
                src_prefix: RelPath::root(),
                dst_prefix: RelPath::root(),
                work: Work::SingleFile { src_path, dst_rel },
            });
        }
        let work = match shape {
            TransferShape::FileList(raw_files) => {
                let mut rels = Vec::with_capacity(raw_files.len());
                for raw in raw_files {
                    let rel = RelPath::parse(&raw)?;
                    if !rel.is_root() {
                        rels.push(rel);
                    }
                }
                Work::FileList(rels)
            }
            TransferShape::Directory | TransferShape::SingleFile => Work::Tree,
        };
        let (src, src_prefix) = client
            .resolve_target_async(&self.src, pool.clone(), copy_links, None)
            .await?;
        let (dst, dst_prefix) = client
            .resolve_target_async(&self.dst, pool, None, fsync_mode)
            .await?;
        Ok(Endpoints {
            src,
            dst,
            src_prefix,
            dst_prefix,
            work,
        })
    }
}

/// The options of a transfer that have a config setting, resolved by
/// [`TransferBuilder::resolve_settings`].
struct TransferSettings {
    transfers: usize,
    part_concurrency: usize,
    chunk_size: Option<u64>,
    delete_mode: DeleteMode,
    max_delete: Option<u64>,
    max_delete_percent: Option<f64>,
    /// `None`: the client's built-in default.
    fsync_mode: Option<FsyncMode>,
    /// `None`: the client's built-in default.
    copy_links: Option<bool>,
    backup_dir: Option<TransferTarget>,
    checksum: bool,
    force_type_replace: bool,
    max_retries: u32,
    filter: FilterSet,
    bwlimit_schedule: Option<BandwidthSchedule>,
    adaptive_concurrency: bool,
    strict_source: bool,
    strict_source_max_bytes: u64,
    allow_server_side_copy: bool,
    baseline_mode: BaselineMode,
    destination_lock: bool,
}

/// What the engine transfers between the resolved endpoints.
enum Work {
    /// The tree under the source prefix, listed and diffed through a sync index.
    Tree,
    /// One file.
    SingleFile {
        src_path: BackendPath,
        dst_rel: RelPath,
    },
    /// An explicit list of files under the source prefix, stat-ed one by one.
    FileList(Vec<RelPath>),
}

/// The resolved source and destination of a transfer.
struct Endpoints {
    src: Arc<dyn StorageBackend>,
    dst: Arc<dyn StorageBackend>,
    src_prefix: RelPath,
    dst_prefix: RelPath,
    work: Work,
}

impl Endpoints {
    /// Scope of the advisory destination lock (see [`TransferBuilder::destination_lock`]).
    fn destination_lock_scope(&self, cfg: &EngineConfig) -> String {
        let endpoint = self.dst.endpoint_identity();
        let listed = match &self.work {
            Work::SingleFile { dst_rel, .. } => return format!("{endpoint}::file::{dst_rel}"),
            Work::FileList(rels) => Some(rels.as_slice()),
            Work::Tree => cfg.filter.files_from_paths(),
        };
        match listed {
            Some(listed) => {
                use std::collections::hash_map::DefaultHasher;
                use std::hash::{Hash, Hasher};
                let mut h = DefaultHasher::new();
                for p in listed {
                    p.as_str().hash(&mut h);
                }
                format!(
                    "{endpoint}::files::{}::{:016x}",
                    self.dst_prefix,
                    h.finish()
                )
            }
            None => format!("{endpoint}::prefix::{}", self.dst_prefix),
        }
    }
}

/// A transfer whose targets are resolved and whose destination lock, if requested, is held;
/// returned by [`TransferBuilder::prepare`]. [`Self::run`] starts it.
///
/// Dropping it without running releases everything it holds and starts nothing.
#[must_use = "a prepared transfer does nothing unless `.run().await` is called"]
pub struct PreparedTransfer<'a> {
    client: &'a RshipClient,
    _job_guard: ActiveJobGuard,
    cfg: EngineConfig,
    endpoints: Endpoints,
    journal: Arc<dyn JournalStore>,
    pool: BufferPool,
    cancel: CancelFlag,
    progress: Option<Arc<TransferProgress>>,
    event_sink: Option<Arc<dyn EventSink>>,
    scratch: JobScratch,
    _destination_lock: Option<ScopeLock>,
}

impl fmt::Debug for PreparedTransfer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedTransfer")
            .field("job_id", &self.cfg.job_id)
            .field("mode", &self.cfg.mode)
            .field("src", &self.cfg.src_spec)
            .field("dst", &self.cfg.dst_spec)
            .field("dry_run", &self.cfg.dry_run)
            .finish()
    }
}

impl PreparedTransfer<'_> {
    /// The identifier of the job this transfer runs as.
    pub fn job_id(&self) -> &str {
        &self.cfg.job_id
    }

    /// Run the transfer and return its [`RunReport`].
    ///
    /// Marks the job as running for the whole run (see [`RshipClient::acquire_job_lock`])
    /// and runs throttled maintenance first; a dry run does neither.
    #[cfg_attr(not(feature = "sqlite"), allow(rustdoc::broken_intra_doc_links))]
    pub async fn run(self) -> Result<RunReport> {
        let _running = self
            .client
            .start_job(&self.cfg.job_id, self.cfg.dry_run)
            .await?;
        let Endpoints { src, dst, work, .. } = self.endpoints;
        let mut engine = TransferEngine::new(
            src,
            dst,
            self.journal,
            self.pool,
            self.client.clock().clone(),
            self.cancel,
        );
        if let Some(p) = self.progress {
            engine = engine.with_progress(p);
        }
        if let Some(s) = self.event_sink {
            engine = engine.with_event_sink(s);
        }
        match work {
            Work::SingleFile { src_path, dst_rel } => {
                engine.run_single_file(&self.cfg, &src_path, &dst_rel).await
            }
            Work::FileList(rels) => engine.run_file_list(&self.cfg, &rels).await,
            Work::Tree => engine.run(&self.cfg, self.scratch.open_sync_index()).await,
        }
    }
}
