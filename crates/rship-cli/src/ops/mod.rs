//! High-level CLI operation orchestration modules (`transfer`, `bisync`, `check`, `fs`, `inspect`, `jobs`, `config_ops`).

pub mod bisync;
pub mod check;
pub mod config_ops;
pub mod fs;
pub mod inspect;
pub mod jobs;
pub mod transfer;

use anyhow::{Context, Result};
use futures::StreamExt;
pub use rship::ResolvedTarget;
use rship_core::ErrorCategory;
use rship_core::backend::{ListOptions, StorageBackend};
use rship_core::buffer::BufferPool;
use rship_core::engine::{CancelFlag, ListingError, TransferErrorInfo, item_listing_error};
use rship_core::filter::{FilterSet, parse_duration_nanos};
use rship_core::path::{RelPath, TargetPath};
use rship_core::state::SyncDiffIndex;
use rship_core::types::{Entry, FsyncMode};
use rship_state::{SqliteSyncIndex, StateActor};
use rship_transport::{HttpDumpMode, HttpTransport, TransportConfig};
use std::collections::BTreeSet;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::cli::{Cli, Command, FilterArgs};
use crate::errors::exit_code_for_category;
use crate::providers::{build_filter_options_with_profile, strip_prefix_raw};
use crate::tui::LiveDisplayMode;
use crate::ui::Style;
use rship::config::{AppConfig, AppPaths, TransferProfile};
use rship_core::filter::FilterOptions;

pub struct TransportOverrides {
    pub ca_cert: Option<PathBuf>,
    pub proxy: Option<String>,
    pub connect_timeout: Option<String>,
    pub stall_timeout: Option<String>,
    pub control_timeout: Option<String>,
    pub long_control_timeout: Option<String>,
    pub finalize_timeout: Option<String>,
    pub data_total_timeout: Option<String>,
    pub max_control_response: Option<String>,
    pub tps_limit: Option<f64>,
    pub pool_max_idle_per_host: Option<usize>,
    pub dump_mode: HttpDumpMode,
    pub stderr_logs_active: bool,
}

impl TransportOverrides {
    /// Resolve network/transport settings with `CLI flags > --profile > [defaults]` precedence.
    pub fn from_cli_and_profile(
        cli: &Cli,
        profile: &TransferProfile,
        dump_mode: HttpDumpMode,
    ) -> Result<Self> {
        let raw_tps = cli.tpslimit.or(profile.tpslimit);
        let tps_limit = match raw_tps {
            Some(tps) if !tps.is_finite() || tps < 0.0 => {
                return Err(rship_core::Error::config(format!(
                    "--tpslimit must be a non-negative finite number (0 = unlimited; got {tps})"
                ))
                .into());
            }
            Some(0.0) => None,
            other => other,
        };
        let default_transfers = profile.transfers.unwrap_or(4).max(1);
        let desired_idle_pool = match &cli.command {
            Command::Copy(a) | Command::Copyto(a) | Command::Sync(a) | Command::Moveto(a) => Some(
                a.transfers
                    .unwrap_or(default_transfers)
                    .saturating_mul(2)
                    .clamp(32, 512),
            ),
            Command::Move(m) => Some(
                m.transfer
                    .transfers
                    .unwrap_or(default_transfers)
                    .saturating_mul(2)
                    .clamp(32, 512),
            ),
            Command::Bisync(b) => Some(
                b.transfers
                    .unwrap_or(default_transfers)
                    .saturating_mul(2)
                    .clamp(32, 512),
            ),
            Command::Resume { transfers, .. } => {
                transfers.map(|t| t.saturating_mul(2).clamp(32, 512))
            }
            _ => None,
        };
        let stderr_logs_active =
            cli.log_file.is_none() && (dump_mode != HttpDumpMode::None || cli.verbose > 0);
        Ok(Self {
            ca_cert: cli.ca_cert.clone().or_else(|| profile.ca_cert.clone()),
            proxy: cli.proxy.clone().or_else(|| profile.proxy.clone()),
            connect_timeout: cli
                .connect_timeout
                .clone()
                .or_else(|| profile.connect_timeout.clone()),
            stall_timeout: cli
                .stall_timeout
                .clone()
                .or_else(|| profile.stall_timeout.clone()),
            control_timeout: cli
                .control_timeout
                .clone()
                .or_else(|| profile.control_timeout.clone()),
            long_control_timeout: cli
                .long_control_timeout
                .clone()
                .or_else(|| profile.long_control_timeout.clone()),
            finalize_timeout: cli
                .finalize_timeout
                .clone()
                .or_else(|| profile.finalize_timeout.clone()),
            data_total_timeout: cli
                .data_total_timeout
                .clone()
                .or_else(|| profile.data_total_timeout.clone()),
            max_control_response: cli
                .max_control_response
                .clone()
                .or_else(|| profile.max_control_response.clone()),
            tps_limit,
            pool_max_idle_per_host: desired_idle_pool,
            dump_mode,
            stderr_logs_active,
        })
    }

    fn to_transport_config(&self) -> Result<TransportConfig> {
        let mut cfg = TransportConfig::default();
        cfg.ca_cert_path = self.ca_cert.clone();
        cfg.proxy_url = self.proxy.clone();
        if let Some(d) = parse_duration_opt(self.connect_timeout.as_deref(), "--connect-timeout")? {
            cfg.connect_timeout = d;
        }
        if let Some(d) = parse_duration_opt(self.stall_timeout.as_deref(), "--stall-timeout")? {
            cfg.data_stall_timeout = d;
        }
        if let Some(d) = parse_duration_opt(self.control_timeout.as_deref(), "--control-timeout")? {
            cfg.control_timeout = d;
        }
        if let Some(d) = parse_duration_opt(
            self.long_control_timeout.as_deref(),
            "--long-control-timeout",
        )? {
            cfg.long_control_timeout = d;
        }
        if let Some(d) = parse_duration_opt(self.finalize_timeout.as_deref(), "--finalize-timeout")?
        {
            cfg.data_finalize_timeout = d;
        }
        if let Some(cap) =
            parse_optional_cap(self.data_total_timeout.as_deref(), "--data-total-timeout")?
        {
            cfg.data_total_timeout = cap;
        }
        if let Some(raw) = self.max_control_response.as_deref() {
            let bytes = rship::config::parse_byte_size(raw)
                .with_context(|| format!("invalid --max-control-response `{raw}`"))?;
            if bytes == 0 {
                return Err(
                    rship_core::Error::config("--max-control-response must be positive").into(),
                );
            }
            cfg.max_control_response_bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        }
        if let Some(tps) = self.tps_limit {
            if !tps.is_finite() || tps < 0.0 {
                return Err(rship_core::Error::config(format!(
                    "--tpslimit must be a non-negative finite number (0 = unlimited; got {tps})"
                ))
                .into());
            }
            if tps > 0.0 {
                cfg.default_rate_limit.tps_limit = Some(tps);
            }
        }
        if let Some(idle) = self.pool_max_idle_per_host {
            cfg.pool_max_idle_per_host = idle.max(1);
        }
        cfg.dump_mode = self.dump_mode;
        Ok(cfg)
    }
}

/// `m:backup` is a local path everywhere, because `m:` is a drive on Windows. Where there are
/// no drives it was more likely meant as a remote, so say so, once per target.
pub(crate) fn warn_if_drive_like(spec: &str) {
    static WARNED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    let drive_like = matches!(spec.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic());
    if cfg!(windows) || !drive_like {
        return;
    }
    let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
    if warned.insert(spec.to_string()) {
        eprintln!(
            "warning: `{spec}` is a local path: remote names need at least two characters (write `./{spec}` to use the local path without this warning)"
        );
    }
}

/// Lazily initialized per-invocation CLI runtime backed by [`rship::RshipClient`].
///
/// Pure local and SFTP commands skip TLS root-cert loading and HTTP pool allocation;
/// commands that do not touch `journal.db` or Google Drive `changes.list` skip opening
/// `StateActor` and spawning its background SQLite thread completely.
pub struct CliRuntime<'a> {
    pub paths: &'a AppPaths,
    pub app_cfg: &'a AppConfig,
    pub profile: TransferProfile,
    pub t_opts: &'a TransportOverrides,
    pub runtime_options: rship::RuntimeOptions,
    client: rship::RshipClient,
}

impl<'a> CliRuntime<'a> {
    pub fn new(
        paths: &'a AppPaths,
        app_cfg: &'a AppConfig,
        profile: TransferProfile,
        t_opts: &'a TransportOverrides,
        allow_changes_feed: bool,
        runtime_options: rship::RuntimeOptions,
    ) -> Result<Self> {
        let transport_cfg = t_opts.to_transport_config()?;
        let client = rship::RshipClient::builder()
            .paths(paths.clone())
            .config(app_cfg.clone())
            .allow_changes_feed(allow_changes_feed)
            .runtime_options(runtime_options.clone())
            .transport_config(transport_cfg)
            .build()?;
        Ok(Self {
            paths,
            app_cfg,
            profile,
            t_opts,
            runtime_options,
            client,
        })
    }

    /// Access the effective [`TransferProfile`] (`[defaults]` overlaid with `--profile`).
    pub fn profile(&self) -> &TransferProfile {
        &self.profile
    }

    /// Build [`FilterOptions`] layering explicit CLI [`FilterArgs`] over the active profile.
    pub fn build_filter_options(&self, args: &FilterArgs) -> Result<FilterOptions> {
        build_filter_options_with_profile(args, &self.profile)
    }

    /// Access the underlying shared lazy [`rship::RshipClient`].
    pub fn client(&self) -> &rship::RshipClient {
        &self.client
    }

    pub fn transport(&self) -> Result<HttpTransport> {
        Ok(self.client.transport()?)
    }

    pub fn state_actor(&self) -> Result<Arc<StateActor>> {
        self.client
            .state_actor()?
            .ok_or_else(|| anyhow::anyhow!("CLI runtime unexpectedly created without SQLite actor"))
    }

    fn ensure_remote_configured(&self, spec: &str) -> Result<()> {
        warn_if_drive_like(spec);
        if let Ok(TargetPath::Remote { remote, .. }) = TargetPath::parse(spec)
            && !self.app_cfg.remotes.contains_key(&remote)
        {
            let enabled: Vec<&str> = crate::providers::registered_providers()
                .into_iter()
                .map(|p| p.kind())
                .filter(|k| *k != "local")
                .collect();
            return Err(rship_core::Error::config(format!(
                "remote `{remote}` is not configured (run `rship auth {} {remote}` or `rship config import-rclone`)",
                enabled.join("|")
            ))
            .into());
        }
        Ok(())
    }

    /// Reserve the cross-process `max_concurrent_processes` slots of every remote among
    /// `specs` in one ordered batch, before resolving any of them, so a command using several
    /// remotes never holds one remote's slot while waiting for another's (see
    /// [`rship::RshipClient::reserve_process_slots`]).
    pub async fn reserve_process_slots(&self, specs: &[&str]) -> Result<()> {
        let remotes: Vec<String> = specs
            .iter()
            .filter_map(|spec| match TargetPath::parse(spec) {
                Ok(TargetPath::Remote { remote, .. }) => Some(remote),
                _ => None,
            })
            .collect();
        let refs: Vec<&str> = remotes.iter().map(String::as_str).collect();
        let cancel = crate::signals::cancel_flag();
        Ok(self
            .client
            .reserve_process_slots(&refs, Some(&cancel))
            .await?)
    }

    pub async fn resolve_backend(
        &self,
        spec: &str,
        pool: Option<BufferPool>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_backend_with_copy_links(spec, pool, false)
            .await
    }

    pub async fn resolve_backend_with_copy_links(
        &self,
        spec: &str,
        pool: Option<BufferPool>,
        copy_links: bool,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_backend_with_options(spec, pool, copy_links, None)
            .await
    }

    pub async fn resolve_backend_with_options(
        &self,
        spec: &str,
        pool: Option<BufferPool>,
        copy_links: bool,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.ensure_remote_configured(spec)?;
        Ok(self
            .client
            .resolve_with_fsync_async(spec, pool, Some(copy_links), fsync_mode)
            .await?)
    }

    pub async fn resolve_file_target(
        &self,
        spec: &str,
        create_local_parent: bool,
        pool: Option<BufferPool>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target_with_options(spec, create_local_parent, pool, false, None)
            .await
    }

    pub async fn resolve_file_target_with_copy_links(
        &self,
        spec: &str,
        create_local_parent: bool,
        pool: Option<BufferPool>,
        copy_links: bool,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target_with_options(spec, create_local_parent, pool, copy_links, None)
            .await
    }

    pub async fn resolve_file_target_with_options(
        &self,
        spec: &str,
        create_local_parent: bool,
        pool: Option<BufferPool>,
        copy_links: bool,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.ensure_remote_configured(spec)?;
        Ok(self
            .client
            .resolve_file_with_fsync_async(
                spec,
                create_local_parent,
                pool,
                Some(copy_links),
                fsync_mode,
            )
            .await?)
    }

    /// Resolve a CLI target that may be either a directory/prefix OR a single file
    /// (local path or `remote:path/to/file`), enabling `ls`, `size`, `tree`, `hashsum`,
    /// `check`, and `delete` to work seamlessly on individual files as well as directories.
    pub async fn resolve_any_target(
        &self,
        spec: &str,
        pool: Option<BufferPool>,
    ) -> Result<ResolvedTarget> {
        self.ensure_remote_configured(spec)?;
        Ok(self
            .client
            .resolve_any_with_options(spec, pool, None)
            .await?)
    }

    pub async fn shutdown(self) -> Result<()> {
        Ok(self.client.shutdown().await?)
    }
}

pub fn parse_duration_opt(raw: Option<&str>, flag: &str) -> Result<Option<Duration>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let ns = parse_duration_nanos(s)
        .map_err(|e| rship_core::Error::config(format!("invalid {flag} `{s}`: {e}")))?;
    if ns <= 0 {
        return Err(rship_core::Error::config(format!("{flag} must be positive")).into());
    }
    Ok(Some(Duration::from_nanos(ns as u64)))
}

/// Parse an optional duration cap where `off`/`none`/`0` explicitly disable it.
///
/// Returns `None` when unset, `Some(None)` for an explicit "no cap", and `Some(Some(d))`
/// for a positive duration.
pub fn parse_optional_cap(raw: Option<&str>, flag: &str) -> Result<Option<Option<Duration>>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if ["off", "none", "0"]
        .iter()
        .any(|v| trimmed.eq_ignore_ascii_case(v))
    {
        return Ok(Some(None));
    }
    Ok(Some(parse_duration_opt(Some(trimmed), flag)?))
}

pub fn validate_transport_overrides(opts: &TransportOverrides) -> Result<()> {
    if let Some(ca_cert) = opts.ca_cert.as_deref() {
        rship_transport::validate_ca_cert_path(ca_cert)?;
    }
    if let Some(proxy) = opts.proxy.as_deref() {
        rship_transport::validate_proxy_url(proxy)?;
    }
    let _ = opts.to_transport_config()?;
    Ok(())
}

pub fn build_transport(opts: &TransportOverrides) -> Result<HttpTransport> {
    HttpTransport::new(opts.to_transport_config()?).context("failed to initialize HTTP transport")
}

pub use crate::signals::InterruptSignal;

/// Exit code of the signal that cancelled a cooperative transfer / bisync run (backed by
/// the process-lifetime listener in [`crate::signals`]).
#[derive(Clone, Copy, Default)]
pub struct SignalExitTracker;

impl SignalExitTracker {
    pub fn recorded_exit_code(&self) -> Option<u8> {
        crate::signals::recorded_exit_code()
    }

    pub fn exit_code_or(&self, fallback: u8) -> u8 {
        self.recorded_exit_code().unwrap_or(fallback)
    }

    /// The CLI error for a run that failed with `err`: a cancellation a signal caused exits
    /// with that signal's code (`130` / `143`).
    pub fn run_error(&self, err: rship_core::Error) -> anyhow::Error {
        if err.is_cancelled()
            && let Some(code) = self.recorded_exit_code()
        {
            return crate::errors::signal_cancelled_err(err.to_string(), code);
        }
        err.into()
    }

    /// Exit code of a finished run whose most severe error is in `category` (see
    /// `primary_error_category`): a cancelled run exits with the code of the signal that
    /// cancelled it.
    pub fn report_exit_code(&self, category: Option<rship_core::ErrorCategory>) -> u8 {
        match category {
            Some(rship_core::ErrorCategory::Cancelled) => {
                self.exit_code_or(crate::errors::EXIT_CANCELLED)
            }
            Some(cat) => crate::errors::exit_code_for_category(cat),
            None => crate::errors::EXIT_OK,
        }
    }
}

/// Wait for the first `SIGINT` (Ctrl-C) or, on Unix, `SIGTERM` (resolving at once if one
/// already arrived), then acknowledge it: the caller handles the cancellation itself,
/// typically by returning a signal-cancel error.
pub async fn wait_for_interrupt_signal() -> InterruptSignal {
    let sig = crate::signals::subscribe().interrupted().await;
    crate::signals::ack_cancellation();
    crate::tui::restore_cursor_if_hidden();
    sig
}

/// Run `fut` until it completes or the first `SIGINT` / `SIGTERM` arrives (including one
/// that arrived earlier). On a signal, `fut` is dropped and a signal-cancel error carrying
/// `130` / `143` is returned.
///
/// A `fut` that blocks its thread (a synchronous stdout write to a stalled pipe) cannot be
/// dropped here; the process-lifetime listener then exits after
/// [`crate::signals::SIGNAL_ACK_GRACE`].
pub async fn run_with_interrupt_signal<T, F>(fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    let mut sub = crate::signals::subscribe();
    tokio::select! {
        res = fut => res,
        sig = sub.interrupted() => {
            crate::signals::ack_cancellation();
            crate::tui::restore_cursor_if_hidden();
            Err(crate::errors::signal_cancelled_err(
                format!("operation interrupted by {}", sig.as_str()),
                sig.exit_code(),
            ))
        }
    }
}

/// Link `cancel` to the process-lifetime signal listener for commands that cancel
/// cooperatively (transfer, bisync): the first signal, including one that arrived before
/// this call, cancels `cancel` so the engine flushes the journal, keeps resumable state and
/// exits with `130` / `143`. A second signal exits immediately.
pub fn spawn_signal_handler(cancel: CancelFlag) -> SignalExitTracker {
    let mut sub = crate::signals::subscribe();
    tokio::spawn(async move {
        sub.interrupted().await;
        crate::signals::ack_cancellation();
        cancel.cancel();
    });
    SignalExitTracker
}

pub fn resolve_display_mode(
    json: bool,
    json_progress: bool,
    stats_interval: Option<Duration>,
    tui: bool,
    progress: bool,
    stderr_logs_active: bool,
) -> LiveDisplayMode {
    if json_progress {
        LiveDisplayMode::JsonLines {
            interval: stats_interval.unwrap_or(Duration::from_secs(1)),
        }
    } else if json || !crate::ui::stderr_supports_ansi() {
        LiveDisplayMode::Off
    } else if tui {
        LiveDisplayMode::MultiTaskTui
    } else if progress {
        LiveDisplayMode::SingleLine
    } else if stderr_logs_active {
        // Avoid ANSI cursor-rewrite collisions with `--dump headers` / `-v` logs on stderr.
        LiveDisplayMode::Off
    } else if io::stderr().is_terminal() {
        LiveDisplayMode::MultiTaskTui
    } else {
        LiveDisplayMode::Off
    }
}

/// The items a command's listing could not report ([`rship_core::Error::for_item`]). The
/// command goes on without them, then prints them and fails with their error.
#[derive(Default)]
pub(super) struct UnlistedItems {
    pub(super) errors: Vec<TransferErrorInfo>,
}

impl UnlistedItems {
    /// The entry of one listed item, or `None` for an item that could not be listed (kept
    /// here unless `filter` excludes it). Any other listing error ends the command.
    pub(super) fn admit(
        &mut self,
        item: rship_core::Result<Entry>,
        backend: &dyn StorageBackend,
        prefix: &RelPath,
        filter: &FilterSet,
    ) -> Result<Option<Entry>> {
        let err = match item {
            Ok(entry) => return Ok(Some(entry)),
            Err(err) => err,
        };
        match item_listing_error(backend.name(), prefix, filter, &err) {
            ListingError::Listing(_) => Err(err.into()),
            ListingError::Item(_, info) => {
                self.errors.push(info);
                Ok(None)
            }
            ListingError::Excluded(_) => Ok(None),
        }
    }

    /// Print the items to stderr and return the command's exit code.
    pub(super) fn report(&self) -> ExitCode {
        let st = Style::stderr();
        for info in &self.errors {
            eprintln!("{} {}", st.sym_err(), info.message);
        }
        ErrorCategory::primary(self.errors.iter().map(|e| e.category))
            .map_or(ExitCode::SUCCESS, |category| {
                ExitCode::from(exit_code_for_category(category))
            })
    }
}

pub(super) async fn observe_into_index(
    backend: &Arc<dyn StorageBackend>,
    prefix: &RelPath,
    filter: &FilterSet,
    now_ns: i64,
    is_src: bool,
    index: &Arc<SqliteSyncIndex>,
) -> (bool, Vec<TransferErrorInfo>) {
    let mut errors = Vec::new();
    let mut complete = true;
    let list_opts = ListOptions::recursive()
        .with_prefer_full_sync(true)
        .with_filter_pruning(filter, prefix);
    let mut stream = match backend.list_with_options(prefix, &list_opts).await {
        Ok(s) => s,
        Err(e) => {
            errors.push(TransferErrorInfo::from_error_with_message(
                None,
                &e,
                format!("list `{}` failed: {e}", backend.name()),
            ));
            return (false, errors);
        }
    };
    let mut batch: Vec<Entry> = Vec::with_capacity(2000);
    while let Some(item) = stream.next().await {
        match item {
            Ok(mut entry) => {
                if !prefix.is_root() {
                    let Some(rel) = entry.nfc_path.strip_prefix(prefix) else {
                        continue;
                    };
                    let old_raw = entry.raw_path.take();
                    entry.nfc_path = rel;
                    if let Some(raw) = old_raw
                        && let Some(raw_rel) = strip_prefix_raw(&raw, prefix.as_str())
                    {
                        entry.set_raw_path(&raw_rel);
                    }
                }
                if entry.nfc_path.is_root() {
                    continue;
                }
                if !filter.matches_entry(&entry, now_ns) {
                    continue;
                }
                batch.push(entry);
                if batch.len() >= 2000 {
                    let flush = std::mem::replace(&mut batch, Vec::with_capacity(2000));
                    let res = if is_src {
                        index.insert_src_batch(flush).await
                    } else {
                        index.insert_dst_batch(flush).await
                    };
                    if let Err(e) = res {
                        errors.push(TransferErrorInfo::from_error_with_message(
                            None,
                            &e,
                            format!("index insert failed: {e}"),
                        ));
                        complete = false;
                        break;
                    }
                }
            }
            Err(e) => {
                if let ListingError::Listing(info) | ListingError::Item(_, info) =
                    item_listing_error(backend.name(), prefix, filter, &e)
                {
                    complete = false;
                    errors.push(info);
                }
            }
        }
    }
    if !batch.is_empty() {
        let res = if is_src {
            index.insert_src_batch(batch).await
        } else {
            index.insert_dst_batch(batch).await
        };
        if let Err(e) = res {
            errors.push(TransferErrorInfo::from_error_with_message(
                None,
                &e,
                format!("index flush failed: {e}"),
            ));
            complete = false;
        }
    }
    (complete, errors)
}

#[cfg(test)]
mod transport_override_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn network_flags_and_profile_keys_wire_transport_timeouts_and_limits() {
        let defaults = TransportOverrides::from_cli_and_profile(
            &Cli::try_parse_from(["rship", "ls", "/tmp"]).unwrap(),
            &TransferProfile::new(),
            HttpDumpMode::None,
        )
        .unwrap()
        .to_transport_config()
        .unwrap();
        assert_eq!(
            defaults.data_total_timeout, None,
            "no wall-clock cap by default"
        );

        // CLI flags win over the profile; unset flags fall back to the profile.
        let mut profile = TransferProfile::new();
        profile.long_control_timeout = Some("1h".into());
        profile.finalize_timeout = Some("7m".into());
        profile.data_total_timeout = Some("24h".into());
        let cli = Cli::try_parse_from([
            "rship",
            "--long-control-timeout",
            "20m",
            "--data-total-timeout",
            "12h",
            "ls",
            "/tmp",
        ])
        .unwrap();
        let cfg = TransportOverrides::from_cli_and_profile(&cli, &profile, HttpDumpMode::None)
            .unwrap()
            .to_transport_config()
            .unwrap();
        assert_eq!(cfg.long_control_timeout, Duration::from_secs(20 * 60));
        assert_eq!(cfg.data_finalize_timeout, Duration::from_secs(7 * 60));
        assert_eq!(cfg.data_total_timeout, Some(Duration::from_secs(12 * 3600)));

        // `off` explicitly disables a cap inherited from config.
        let cli =
            Cli::try_parse_from(["rship", "--data-total-timeout", "off", "ls", "/tmp"]).unwrap();
        let cfg = TransportOverrides::from_cli_and_profile(&cli, &profile, HttpDumpMode::None)
            .unwrap()
            .to_transport_config()
            .unwrap();
        assert_eq!(cfg.data_total_timeout, None);

        assert_eq!(
            cfg.max_control_response_bytes,
            rship_transport::client::DEFAULT_MAX_CONTROL_RESPONSE_BYTES
        );
        profile.max_control_response = Some("64M".into());
        let cfg = TransportOverrides::from_cli_and_profile(&cli, &profile, HttpDumpMode::None)
            .unwrap()
            .to_transport_config()
            .unwrap();
        assert_eq!(cfg.max_control_response_bytes, 64 * 1024 * 1024);
        let cli =
            Cli::try_parse_from(["rship", "--max-control-response", "256K", "ls", "/tmp"]).unwrap();
        let cfg = TransportOverrides::from_cli_and_profile(&cli, &profile, HttpDumpMode::None)
            .unwrap()
            .to_transport_config()
            .unwrap();
        assert_eq!(cfg.max_control_response_bytes, 256 * 1024);

        let cli =
            Cli::try_parse_from(["rship", "--finalize-timeout", "soon", "ls", "/tmp"]).unwrap();
        let err = TransportOverrides::from_cli_and_profile(&cli, &profile, HttpDumpMode::None)
            .unwrap()
            .to_transport_config()
            .unwrap_err();
        assert!(err.to_string().contains("--finalize-timeout"), "{err}");
    }
}

#[cfg(test)]
mod unlisted_items_tests {
    use super::*;
    use rship_backends::local::LocalBackend;
    use rship_core::Error;

    fn admit(
        unlisted: &mut UnlistedItems,
        filter: &FilterSet,
        err: Error,
    ) -> Result<Option<Entry>> {
        let dir = tempfile::tempdir().unwrap();
        let backend = LocalBackend::new("remote", dir.path()).unwrap();
        let prefix = RelPath::parse("base").unwrap();
        unlisted.admit(Err(err), &backend, &prefix, filter)
    }

    #[test]
    fn one_unlistable_item_is_reported_and_the_rest_goes_on() {
        let item = |path: &str| {
            Error::unsupported("cannot be listed").for_item(RelPath::parse(path).unwrap())
        };
        let filter = FilterSet::new(&[], &["*.tmp".to_string()]).unwrap();

        let mut unlisted = UnlistedItems::default();
        assert!(
            admit(&mut unlisted, &filter, item("base/skip.tmp"))
                .unwrap()
                .is_none()
        );
        assert_eq!(unlisted.report(), ExitCode::SUCCESS);

        assert!(
            admit(&mut unlisted, &filter, item("base/dir/a.txt"))
                .unwrap()
                .is_none()
        );
        assert_eq!(unlisted.errors.len(), 1);
        assert_eq!(unlisted.errors[0].path.as_deref(), Some("dir/a.txt"));
        assert_eq!(
            unlisted.report(),
            ExitCode::from(exit_code_for_category(ErrorCategory::Config))
        );

        // Any other listing error still ends the command.
        assert!(admit(&mut unlisted, &filter, Error::network("connection reset")).is_err());
    }
}
