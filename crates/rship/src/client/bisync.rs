use rship_core::Result;
use rship_core::backend::StorageBackend;
use rship_core::bandwidth::BandwidthSchedule;
use rship_core::bisync::{BisyncConfig, BisyncEngine, BisyncReport, ConflictStrategy};
use rship_core::buffer::BufferPool;
use rship_core::engine::CancelFlag;
use rship_core::filter::{FilterOptions, FilterSet};
use rship_core::progress::{EventSink, FnEventSink, TransferEvent, TransferProgress};
use rship_core::state::JournalStore;
use rship_core::types::FsyncMode;
use std::fmt;
use std::sync::Arc;

use super::job::{JobScratch, ScopeLock};
use super::settings::{ConfigDefaults, FilterChoice, explicit_or};
use super::{ActiveJobGuard, RshipClient, TransferTarget, next_job_id};
use crate::config::{parse_conflict_strategy, parse_max_delete};

/// Fluent builder for Three-Tree bidirectional synchronization (`bisync`).
///
/// Options the builder leaves unset fall back to the client's config: the selected
/// [`profile`](Self::profile) layered over `[defaults]` (see [`DefaultsConfig`] for the
/// settings that apply), then the built-in defaults. An option set on the builder always
/// wins, even when it is set to its built-in default.
///
/// [`DefaultsConfig`]: crate::config::DefaultsConfig
#[must_use = "bisync builders do nothing unless `.run().await` is called"]
pub struct BisyncBuilder<'a> {
    client: &'a RshipClient,
    side_a: TransferTarget,
    side_b: TransferTarget,
    job_id: Option<String>,
    // Options with a config setting: `None` until the builder sets them.
    transfers: Option<usize>,
    conflict_strategy: Option<ConflictStrategy>,
    /// `(max_delete, max_delete_percent)`, set together.
    delete_limits: Option<(Option<u64>, Option<f64>)>,
    fsync_mode: Option<FsyncMode>,
    copy_links: Option<bool>,
    filter: FilterChoice,
    bwlimit: Option<u64>,
    bwlimit_schedule: Option<BandwidthSchedule>,
    pair_lock: Option<bool>,
    profile: Option<String>,
    use_config_defaults: bool,
    // Options without a config setting.
    resync: bool,
    force_empty_side: bool,
    dry_run: bool,
    cancel: Option<CancelFlag>,
    progress: Option<Arc<TransferProgress>>,
    event_sink: Option<Arc<dyn EventSink>>,
    pool: Option<BufferPool>,
    job_specs: Option<(String, String)>,
}

impl fmt::Debug for BisyncBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BisyncBuilder")
            .field("side_a", &self.side_a)
            .field("side_b", &self.side_b)
            .field("job_id", &self.job_id)
            .field("transfers", &self.transfers)
            .field("conflict_strategy", &self.conflict_strategy)
            .field("resync", &self.resync)
            .field("dry_run", &self.dry_run)
            .field("pair_lock", &self.pair_lock)
            .field("profile", &self.profile)
            .field("use_config_defaults", &self.use_config_defaults)
            .finish()
    }
}

/// The default deletion caps of a bisync: no count, 50% of each side's files.
const DEFAULT_DELETE_LIMITS: (Option<u64>, Option<f64>) = (None, Some(50.0));

impl<'a> BisyncBuilder<'a> {
    pub(super) fn new(
        client: &'a RshipClient,
        side_a: TransferTarget,
        side_b: TransferTarget,
    ) -> Self {
        Self {
            client,
            side_a,
            side_b,
            job_id: None,
            transfers: None,
            conflict_strategy: None,
            delete_limits: None,
            fsync_mode: None,
            copy_links: None,
            filter: FilterChoice::default(),
            bwlimit: None,
            bwlimit_schedule: None,
            pair_lock: None,
            profile: None,
            use_config_defaults: true,
            resync: false,
            force_empty_side: false,
            dry_run: false,
            cancel: None,
            progress: None,
            event_sink: None,
            pool: None,
            job_specs: None,
        }
    }

    /// Set a custom durable job identifier.
    pub fn job_id(mut self, id: impl Into<String>) -> Self {
        self.job_id = Some(id.into());
        self
    }

    /// Set concurrent file worker count (`--transfers`).
    pub fn transfers(mut self, n: usize) -> Self {
        self.transfers = Some(n.max(1));
        self
    }

    /// Set how concurrent edits on both sides are reconciled.
    pub fn conflict_strategy(mut self, strategy: ConflictStrategy) -> Self {
        self.conflict_strategy = Some(strategy);
        self
    }

    /// Allow merging two non-empty trees with no prior baseline.
    pub fn resync(mut self, enabled: bool) -> Self {
        self.resync = enabled;
        self
    }

    /// Bypass the empty-side wipe circuit breaker when one side legitimately became empty.
    pub fn force_empty_side(mut self, enabled: bool) -> Self {
        self.force_empty_side = enabled;
        self
    }

    /// Cap total deletions across both sides.
    pub fn max_delete(mut self, limit: u64) -> Self {
        let (_, percent) = self.delete_limits.unwrap_or(DEFAULT_DELETE_LIMITS);
        self.delete_limits = Some((Some(limit), percent));
        self
    }

    /// Cap file deletions as a percentage (`0.0..=100.0`, default `50.0`) of observed files
    /// on each side when [`Self::max_delete`] is not set.
    pub fn max_delete_percent(mut self, percent: f64) -> Self {
        let (count, _) = self.delete_limits.unwrap_or(DEFAULT_DELETE_LIMITS);
        self.delete_limits = Some((count, Some(percent)));
        self
    }

    /// Override the local filesystem durability policy (`--fsync=always|batch|never`) for
    /// this bisync run. When unset: the client's
    /// [`ClientBuilder::fsync_mode`](super::ClientBuilder::fsync_mode) if it was set, else the
    /// config's `fsync`, else `batch`.
    pub fn fsync_mode(mut self, mode: FsyncMode) -> Self {
        self.fsync_mode = Some(mode);
        self
    }

    /// Follow symlinks on a local side and sync what they point to (`-L` /
    /// `--copy-links`); otherwise they are skipped. When unset: the client's
    /// [`ClientBuilder::copy_links`](super::ClientBuilder::copy_links) if it was set, else
    /// the config's `copy_links`, else `false`.
    pub fn copy_links(mut self, enabled: bool) -> Self {
        self.copy_links = Some(enabled);
        self
    }

    /// Simulate the bisync run without mutating either side.
    pub fn dry_run(mut self, enabled: bool) -> Self {
        self.dry_run = enabled;
        self
    }

    /// Cap sustained transfer throughput in bytes/sec.
    pub fn bwlimit(mut self, bytes_per_sec: u64) -> Self {
        self.bwlimit = Some(bytes_per_sec);
        self
    }

    /// Apply a time-of-day bandwidth schedule (`--bwlimit` timetable).
    pub fn bwlimit_schedule(mut self, schedule: BandwidthSchedule) -> Self {
        self.bwlimit_schedule = Some(schedule);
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

    /// Attach a cooperative [`CancelFlag`].
    pub fn cancel_on(mut self, cancel: CancelFlag) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Attach a lock-free [`TransferProgress`] handle.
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

    /// Set both deletion caps at once, where `None` disables that cap: `(None, None)`
    /// removes the default 50% cap (the CLI's `--max-delete off`), and any cap from the
    /// config.
    pub fn max_delete_limits(
        mut self,
        max_delete: Option<u64>,
        max_delete_percent: Option<f64>,
    ) -> Self {
        self.delete_limits = Some((max_delete, max_delete_percent));
        self
    }

    /// Run this bisync on `pool` instead of the client's shared [`BufferPool`]. The engine
    /// reads into it, and the sides this builder resolves are built with it (backends that
    /// keep a pool, such as `crypt`, then use it too), so one job can get its own memory cap.
    pub fn buffer_pool(mut self, pool: BufferPool) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Record `a` and `b` as the job's side specs (the `src_spec` and `dst_spec` of its
    /// [`JobRecord`](rship_core::state::JobRecord), shown by `rship status`) instead of
    /// labels derived from the targets. Useful with pre-resolved
    /// [`TransferTarget::Backend`] targets, whose derived label is `<backend name>:<path>`.
    pub fn job_specs(mut self, a: impl Into<String>, b: impl Into<String>) -> Self {
        self.job_specs = Some((a.into(), b.into()));
        self
    }

    /// Hold the per-pair cross-process lock for the whole run (default `true`, or `!no_lock`
    /// from the config), so two processes, CLI or SDK, never bisync the same pair at once:
    /// two concurrent runs would plan against the same baselines. While another holder has
    /// it, [`Self::prepare`] and [`Self::run`] fail with
    /// [`ErrorKind::LockBusy`](rship_core::ErrorKind::LockBusy). Disable it only when the
    /// caller serializes runs of a pair itself (the CLI's `no_lock` setting). Dry runs and
    /// clients without a state directory take no lock.
    pub fn pair_lock(mut self, enabled: bool) -> Self {
        self.pair_lock = Some(enabled);
        self
    }

    /// Every option with a config setting, resolved: the builder's value, else the config's
    /// (selected profile over `[defaults]`), else the built-in default. A config value is
    /// parsed only when the builder left its option unset.
    fn resolve_settings(&mut self) -> Result<BisyncSettings> {
        let client = self.client;
        let config = ConfigDefaults::load(
            client.config(),
            self.profile.as_deref(),
            self.use_config_defaults,
        )?;
        let (max_delete, max_delete_percent) = explicit_or(self.delete_limits, || {
            config.parsed("max_delete", |o| o.max_delete.as_deref(), parse_max_delete)
        })?
        .unwrap_or(DEFAULT_DELETE_LIMITS);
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
        Ok(BisyncSettings {
            transfers: self.transfers.or(config.transfers()).unwrap_or(4).max(1),
            conflict_strategy: explicit_or(self.conflict_strategy, || {
                config.parsed(
                    "conflict_strategy",
                    |o| o.conflict_strategy.as_deref(),
                    parse_conflict_strategy,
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
            filter: std::mem::take(&mut self.filter).resolve(&config)?,
            bwlimit_schedule,
            pair_lock: self
                .pair_lock
                .or(config.value(|o| o.no_lock.map(|off| !off)))
                .unwrap_or(true),
        })
    }

    /// Resolve the options (see [`BisyncBuilder`] for how unset ones fall back to the
    /// config) and both sides, take the pair lock (see [`Self::pair_lock`]) and open the
    /// journal without starting the run, so a caller can fail fast on an invalid setting or a
    /// busy pair before it sets up anything else.
    ///
    /// Waits for the process slots of both sides' remotes first (see
    /// [`RshipClient::reserve_process_slots`]). [`PreparedBisync::run`] then starts the job;
    /// dropping the prepared bisync instead releases everything it holds.
    pub async fn prepare(mut self) -> Result<PreparedBisync<'a>> {
        let job_guard = self.client.acquire_job_guard()?;
        let settings = self.resolve_settings()?;
        let job_id = self.job_id.unwrap_or_else(|| next_job_id("bisync"));
        let cancel = self.cancel.unwrap_or_default();
        let pool = self
            .pool
            .clone()
            .unwrap_or_else(|| self.client.buffer_pool().clone());
        // Take both sides' process slots up front, in one ordered batch.
        TransferTarget::reserve_slots_for(
            self.client,
            &[Some(&self.side_a), Some(&self.side_b)],
            &cancel,
        )
        .await?;
        let (a, a_prefix) = self
            .client
            .resolve_target_async(
                &self.side_a,
                self.pool.clone(),
                settings.copy_links,
                settings.fsync_mode,
            )
            .await?;
        let (b, b_prefix) = self
            .client
            .resolve_target_async(
                &self.side_b,
                self.pool,
                settings.copy_links,
                settings.fsync_mode,
            )
            .await?;
        let (a_spec, b_spec) = self
            .job_specs
            .unwrap_or_else(|| (self.side_a.display_label(), self.side_b.display_label()));
        let scratch = self.client.job_scratch(&job_id);
        let cfg = BisyncConfig::new(job_id, a_spec, b_spec)
            .with_prefixes(a_prefix, b_prefix)
            .with_transfers(settings.transfers)
            .with_conflict_strategy(settings.conflict_strategy)
            .with_resync(self.resync)
            .with_force_empty_side(self.force_empty_side)
            .with_max_delete(settings.max_delete)
            .with_max_delete_percent(settings.max_delete_percent)
            .with_dry_run(self.dry_run)
            .with_filter(settings.filter)
            .with_bwlimit(self.bwlimit)
            .with_bwlimit_schedule(settings.bwlimit_schedule)
            .with_scratch_dir(scratch.scratch_dir());

        // One bisync per endpoint pair at a time across processes (the CLI takes the same
        // lock): two concurrent runs would plan against the same baselines.
        let pair_lock = if settings.pair_lock && !self.dry_run {
            Some(
                self.client
                    .try_scope_lock(&rship_core::bisync::pair_lock_scope(
                        &a.endpoint_identity(),
                        &b.endpoint_identity(),
                    ))?,
            )
        } else {
            None
        };
        let journal = self.client.journal()?;
        Ok(PreparedBisync {
            client: self.client,
            _job_guard: job_guard,
            cfg,
            a,
            b,
            journal,
            pool,
            cancel,
            progress: self.progress,
            event_sink: self.event_sink,
            scratch,
            _pair_lock: pair_lock,
        })
    }

    /// Execute the Three-Tree bidirectional sync and return its [`BisyncReport`]:
    /// [`Self::prepare`], then [`PreparedBisync::run`].
    pub async fn run(self) -> Result<BisyncReport> {
        self.prepare().await?.run().await
    }
}

/// The options of a bisync that have a config setting, resolved by
/// [`BisyncBuilder::resolve_settings`].
struct BisyncSettings {
    transfers: usize,
    conflict_strategy: ConflictStrategy,
    max_delete: Option<u64>,
    max_delete_percent: Option<f64>,
    /// `None`: the client's built-in default.
    fsync_mode: Option<FsyncMode>,
    /// `None`: the client's built-in default.
    copy_links: Option<bool>,
    filter: FilterSet,
    bwlimit_schedule: Option<BandwidthSchedule>,
    pair_lock: bool,
}

/// A bisync whose sides are resolved and whose pair lock, if requested, is held; returned by
/// [`BisyncBuilder::prepare`]. [`Self::run`] starts it.
///
/// Dropping it without running releases everything it holds and starts nothing.
#[must_use = "a prepared bisync does nothing unless `.run().await` is called"]
pub struct PreparedBisync<'a> {
    client: &'a RshipClient,
    _job_guard: ActiveJobGuard,
    cfg: BisyncConfig,
    a: Arc<dyn StorageBackend>,
    b: Arc<dyn StorageBackend>,
    journal: Arc<dyn JournalStore>,
    pool: BufferPool,
    cancel: CancelFlag,
    progress: Option<Arc<TransferProgress>>,
    event_sink: Option<Arc<dyn EventSink>>,
    scratch: JobScratch,
    _pair_lock: Option<ScopeLock>,
}

impl fmt::Debug for PreparedBisync<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedBisync")
            .field("job_id", &self.cfg.job_id)
            .field("side_a", &self.cfg.a_spec)
            .field("side_b", &self.cfg.b_spec)
            .field("dry_run", &self.cfg.dry_run)
            .finish()
    }
}

impl PreparedBisync<'_> {
    /// The identifier of the job this bisync runs as.
    pub fn job_id(&self) -> &str {
        &self.cfg.job_id
    }

    /// Run the bisync and return its [`BisyncReport`].
    ///
    /// Marks the job as running for the whole run (see [`RshipClient::acquire_job_lock`])
    /// and runs throttled maintenance first; a dry run does neither.
    #[cfg_attr(not(feature = "sqlite"), allow(rustdoc::broken_intra_doc_links))]
    pub async fn run(self) -> Result<BisyncReport> {
        let _running = self
            .client
            .start_job(&self.cfg.job_id, self.cfg.dry_run)
            .await?;
        let mut engine = BisyncEngine::new(
            self.a,
            self.b,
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
        engine.run(&self.cfg, self.scratch.open_sync_index()).await
    }
}
