//! Feature-gated backend construction, target path resolution, and `rclone.conf`
//! import shared by [`crate::RshipClient`] and `rship-cli`.

mod backends;
mod rclone_import;
#[cfg(test)]
mod tests;

pub use backends::probe_bucketless_remote;
#[allow(unused_imports)]
use backends::*;

pub(crate) use rclone_import::import_rclone_conf_in_memory;
pub use rclone_import::{RcloneImportSummary, import_rclone_conf};

use rship_core::backend::StorageBackend;
use rship_core::path::{RelPath, TargetPath};
use rship_core::state::{DeltaInventoryStore, MetadataCacheMode, ScopeLocker};
use rship_core::{Error, Result};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use crate::config::{AppConfig, AppPaths, RemoteConfig, RuntimeOptions};

/// In-memory credential overlay used by ephemeral [`crate::RshipClient`] instances so
/// `rclone.conf` imports never persist OAuth tokens or Service Account keys to disk.
#[derive(Default)]
#[allow(dead_code)]
pub(crate) struct InMemoryCredentials {
    #[cfg(feature = "http")]
    pub(crate) tokens: BTreeMap<String, rship_transport::oauth::OAuthToken>,
    #[cfg(feature = "http")]
    pub(crate) service_accounts: BTreeMap<String, String>,
}

impl std::fmt::Debug for InMemoryCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut ds = f.debug_struct("InMemoryCredentials");
        #[cfg(feature = "http")]
        {
            ds.field("token_remotes", &self.tokens.keys().collect::<Vec<_>>());
            ds.field(
                "service_account_remotes",
                &self.service_accounts.keys().collect::<Vec<_>>(),
            );
        }
        ds.finish()
    }
}

/// Shared runtime context used to instantiate storage backends from [`AppConfig`].
#[must_use]
pub struct ResolveContext<'a> {
    app_cfg: &'a AppConfig,
    #[allow(dead_code)]
    paths: &'a AppPaths,
    #[cfg(feature = "http")]
    transport: Option<&'a rship_transport::HttpTransport>,
    #[allow(dead_code)]
    inventory: Option<Arc<dyn DeltaInventoryStore>>,
    #[allow(dead_code)]
    scope_locker: Option<Arc<dyn ScopeLocker>>,
    #[allow(dead_code)]
    allow_changes_feed: bool,
    custom_backends: Option<&'a BTreeMap<String, Arc<dyn StorageBackend>>>,
    #[allow(dead_code)]
    clock: Option<Arc<dyn rship_core::clock::Clock>>,
    #[allow(dead_code)]
    buffer_pool: Option<rship_core::buffer::BufferPool>,
    #[allow(dead_code)]
    runtime_options: RuntimeOptions,
    #[allow(dead_code)]
    memory_creds: Option<&'a InMemoryCredentials>,
    depth: u8,
}

impl std::fmt::Debug for ResolveContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolveContext")
            .field("remotes", &self.app_cfg.remotes.keys().collect::<Vec<_>>())
            .field("allow_changes_feed", &self.allow_changes_feed)
            .field("runtime_options", &self.runtime_options)
            .field("depth", &self.depth)
            .finish()
    }
}

impl<'a> ResolveContext<'a> {
    /// Create a minimal resolution context with default flags.
    pub fn new(app_cfg: &'a AppConfig, paths: &'a AppPaths) -> Self {
        Self {
            app_cfg,
            paths,
            #[cfg(feature = "http")]
            transport: None,
            inventory: None,
            scope_locker: None,
            allow_changes_feed: true,
            custom_backends: None,
            clock: None,
            buffer_pool: None,
            runtime_options: RuntimeOptions::default(),
            memory_creds: None,
            depth: 0,
        }
    }

    /// Attach a shared split-plane HTTP transport for cloud backends.
    #[cfg(feature = "http")]
    pub fn with_transport(mut self, transport: &'a rship_transport::HttpTransport) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Attach an optional durable delta inventory store (used by Google Drive `changes.list`).
    pub fn with_inventory(mut self, inventory: Option<Arc<dyn DeltaInventoryStore>>) -> Self {
        self.inventory = inventory;
        self
    }

    /// Attach an independent [`ScopeLocker`] used to serialize cross-process folder creation
    /// and sync coalescing regardless of metadata cache mode (`auto`, `sparse`, `full`, `off`).
    pub fn with_scope_locker(mut self, scope_locker: Option<Arc<dyn ScopeLocker>>) -> Self {
        self.scope_locker = scope_locker;
        self
    }

    /// Enable or disable incremental change-feed syncing when supported by the backend.
    pub fn with_allow_changes_feed(mut self, allow: bool) -> Self {
        self.allow_changes_feed = allow;
        self
    }

    /// Attach programmatically registered backends overriding `app_cfg.remotes`.
    pub fn with_custom_backends(
        mut self,
        backends: &'a BTreeMap<String, Arc<dyn StorageBackend>>,
    ) -> Self {
        self.custom_backends = Some(backends);
        self
    }

    /// Override the clock used for auth token expiration and backend timestamps.
    pub fn with_clock(mut self, clock: Arc<dyn rship_core::clock::Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Share an engine-level [`rship_core::buffer::BufferPool`] with overlay backends (e.g. `crypt`).
    pub fn with_buffer_pool(mut self, pool: rship_core::buffer::BufferPool) -> Self {
        self.buffer_pool = Some(pool);
        self
    }

    /// Apply ephemeral runtime overrides (e.g. GDrive upload-limit fast-fail, low-level retries).
    pub fn with_runtime_options(mut self, options: RuntimeOptions) -> Self {
        self.runtime_options = options;
        self
    }

    pub(crate) fn with_memory_credentials(mut self, creds: &'a InMemoryCredentials) -> Self {
        self.memory_creds = Some(creds);
        self
    }

    #[cfg(feature = "crypt")]
    fn nested(&self) -> Self {
        Self {
            app_cfg: self.app_cfg,
            paths: self.paths,
            #[cfg(feature = "http")]
            transport: self.transport,
            inventory: self.inventory.clone(),
            scope_locker: self.scope_locker.clone(),
            allow_changes_feed: self.allow_changes_feed,
            custom_backends: self.custom_backends,
            clock: self.clock.clone(),
            buffer_pool: self.buffer_pool.clone(),
            runtime_options: self.runtime_options.clone(),
            memory_creds: self.memory_creds,
            depth: self.depth + 1,
        }
    }

    #[cfg(any(
        feature = "gdrive",
        feature = "s3",
        feature = "gcs",
        feature = "azureblob"
    ))]
    fn clock_arc(&self) -> Arc<dyn rship_core::clock::Clock> {
        self.clock
            .clone()
            .unwrap_or_else(rship_core::clock::SystemClock::shared)
    }

    #[cfg(any(
        feature = "gdrive",
        feature = "s3",
        feature = "onedrive",
        feature = "webdav",
        feature = "dropbox",
        feature = "gcs",
        feature = "azureblob"
    ))]
    fn require_transport(&self, kind: &str) -> Result<&'a rship_transport::HttpTransport> {
        self.transport.ok_or_else(|| {
            Error::protocol(format!(
                "HTTP transport is required to construct `{kind}` backend"
            ))
        })
    }

    #[cfg(any(
        feature = "gdrive",
        feature = "onedrive",
        feature = "dropbox",
        feature = "gcs"
    ))]
    fn token_store_for(
        &self,
        remote: &str,
        disk_path: std::path::PathBuf,
    ) -> Arc<dyn rship_transport::oauth::TokenStore> {
        if let Some(tok) = self.memory_creds.and_then(|creds| creds.tokens.get(remote)) {
            return Arc::new(rship_transport::oauth::InMemoryTokenStore::new(Some(
                tok.clone(),
            )));
        }
        Arc::new(rship_transport::oauth::FileTokenStore::new(disk_path))
    }

    #[cfg(any(feature = "gdrive", feature = "gcs"))]
    fn in_memory_sa_json(&self, remote: &str) -> Option<&str> {
        self.memory_creds
            .and_then(|creds| creds.service_accounts.get(remote))
            .map(String::as_str)
    }
}

/// Return `true` if resolving `target` requires an initialized HTTP transport.
///
/// Pure local paths and SSH/SFTP remotes return `false`, letting callers skip TLS
/// root-certificate loading and HTTP connection pool allocation when not needed.
pub fn target_needs_transport(target: &TargetPath, cfg: &AppConfig) -> bool {
    let mut current: Option<&str> = None;
    for step in 0..=4 {
        let parsed = if step == 0 {
            target.clone()
        } else {
            let Some(spec) = current else {
                return false;
            };
            let Ok(tp) = TargetPath::parse(spec) else {
                return false;
            };
            tp
        };
        match parsed {
            TargetPath::Local(_) => return false,
            TargetPath::Remote { remote, .. } => match cfg.remotes.get(&remote) {
                Some(RemoteConfig::Local(_) | RemoteConfig::Sftp(_)) | None => return false,
                Some(RemoteConfig::Crypt(c)) => current = Some(c.remote.as_str()),
                Some(_) => return true,
            },
        }
    }
    false
}

/// Return `true` if resolving string spec `spec` requires an initialized HTTP transport.
pub fn spec_needs_transport(spec: &str, cfg: &AppConfig) -> bool {
    let Ok(parsed) = TargetPath::parse(spec) else {
        return false;
    };
    target_needs_transport(&parsed, cfg)
}

/// Return `true` if resolving `target` uses a persistent [`DeltaInventoryStore`] (currently
/// Google Drive with incremental `changes.list` enabled, including through `crypt` overlays).
pub fn target_needs_inventory(
    target: &TargetPath,
    cfg: &AppConfig,
    allow_changes_feed: bool,
) -> bool {
    target_needs_inventory_with_override(target, cfg, allow_changes_feed, None)
}

/// Resolve the effective [`MetadataCacheMode`] for a Google Drive remote following
/// Phase 2.2 precedence:
/// - `--no-changes-feed` (`!allow_changes_feed`) forces `Sparse`.
/// - Otherwise: process override (`--metadata-cache` / `RSHIP_METADATA_CACHE`), then
///   remote `metadata_cache`, then legacy `use_changes_feed` (`true` -> `Auto`, `false` -> `Sparse`),
///   then default (`Auto` when a state store is available, else `Sparse`).
/// - Modes requiring persistent inventory downgrade to `Sparse` when no inventory store is available.
pub(crate) fn resolve_gdrive_metadata_cache(
    allow_changes_feed: bool,
    override_mode: Option<MetadataCacheMode>,
    remote_mode: Option<MetadataCacheMode>,
    legacy_use_changes_feed: Option<bool>,
    has_inventory: bool,
) -> MetadataCacheMode {
    if !allow_changes_feed {
        return MetadataCacheMode::Sparse;
    }
    let requested = override_mode
        .or(remote_mode)
        .or_else(|| {
            legacy_use_changes_feed.map(|enabled| {
                if enabled {
                    MetadataCacheMode::Auto
                } else {
                    MetadataCacheMode::Sparse
                }
            })
        })
        .unwrap_or(if has_inventory {
            MetadataCacheMode::Auto
        } else {
            MetadataCacheMode::Sparse
        });
    if !has_inventory && requested.uses_persistent_inventory() {
        MetadataCacheMode::Sparse
    } else {
        requested
    }
}

/// Same as [`target_needs_inventory`], taking an optional process-level
/// [`MetadataCacheMode`] override (e.g. `--metadata-cache=sparse|off|auto|full`).
pub fn target_needs_inventory_with_override(
    target: &TargetPath,
    cfg: &AppConfig,
    allow_changes_feed: bool,
    metadata_cache_override: Option<MetadataCacheMode>,
) -> bool {
    if !allow_changes_feed {
        return false;
    }
    let mut current: Option<&str> = None;
    for step in 0..=4 {
        let parsed = if step == 0 {
            target.clone()
        } else {
            let Some(spec) = current else {
                return false;
            };
            let Ok(tp) = TargetPath::parse(spec) else {
                return false;
            };
            tp
        };
        match parsed {
            TargetPath::Local(_) => return false,
            TargetPath::Remote { remote, .. } => match cfg.remotes.get(&remote) {
                Some(RemoteConfig::Gdrive(g)) => {
                    return resolve_gdrive_metadata_cache(
                        allow_changes_feed,
                        metadata_cache_override,
                        g.metadata_cache,
                        g.use_changes_feed,
                        true,
                    )
                    .uses_persistent_inventory();
                }
                Some(RemoteConfig::Crypt(c)) => current = Some(c.remote.as_str()),
                _ => return false,
            },
        }
    }
    false
}

/// Return `true` if resolving string spec `spec` uses a persistent [`DeltaInventoryStore`].
pub fn spec_needs_inventory(spec: &str, cfg: &AppConfig, allow_changes_feed: bool) -> bool {
    let Ok(parsed) = TargetPath::parse(spec) else {
        return false;
    };
    target_needs_inventory(&parsed, cfg, allow_changes_feed)
}

/// Resolve a target spec (`local/path` or `remote:sub/path`) into its [`StorageBackend`]
/// and backend-relative [`RelPath`] prefix.
pub fn resolve_backend(
    spec: &str,
    ctx: &ResolveContext<'_>,
) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
    resolve_target_path(&TargetPath::parse(spec)?, ctx)
}

/// Resolve an already-parsed [`TargetPath`] into its [`StorageBackend`] and relative prefix.
pub fn resolve_target_path(
    target: &TargetPath,
    ctx: &ResolveContext<'_>,
) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
    if ctx.depth > 4 {
        return Err(Error::invalid_path(format!(
            "crypt remote nesting cycle detected while resolving `{target}`"
        )));
    }
    match target {
        TargetPath::Local(path) => {
            let cfg = RemoteConfig::local(path.clone());
            build_remote_backend("local", &cfg, RelPath::root(), ctx)
        }
        TargetPath::Remote { remote, path } => {
            if let Some(custom) = ctx.custom_backends.and_then(|m| m.get(remote)) {
                return Ok((custom.clone(), path.clone()));
            }
            let Some(rcfg) = ctx.app_cfg.remotes.get(remote) else {
                return Err(Error::config(format!(
                    "remote `{remote}` is not configured"
                )));
            };
            build_remote_backend(remote, rcfg, path.clone(), ctx)
        }
    }
}

/// Resolve an explicit single-file target (ensuring local paths map to `(parent_dir, file_name)`
/// so `copy_file` / `move_file` never treat a file name as a directory root).
pub fn resolve_file_target(
    spec: &str,
    ctx: &ResolveContext<'_>,
    create_local_parent: bool,
) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
    resolve_file_target_path(&TargetPath::parse(spec)?, ctx, create_local_parent)
}

/// Resolve an already-parsed single-file [`TargetPath`].
pub fn resolve_file_target_path(
    target: &TargetPath,
    ctx: &ResolveContext<'_>,
    create_local_parent: bool,
) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
    match target {
        TargetPath::Local(path) => {
            let file_name = path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
                Error::invalid_path(format!(
                    "local file path `{}` has no file name",
                    path.display()
                ))
            })?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            if create_local_parent {
                std::fs::create_dir_all(parent)
                    .map_err(|e| Error::io(format!("create parent `{}`", parent.display()), e))?;
            }
            let cfg = RemoteConfig::local(parent);
            let (backend, _) = build_remote_backend("local", &cfg, RelPath::root(), ctx)?;
            // Direct Windows paths follow Win32 alias rules. Normalise before
            // comparing identities, so moving "x" to "x." cannot delete x.
            #[cfg(windows)]
            let file_name = if path.as_os_str().to_string_lossy().starts_with(r"\\?\") {
                file_name
            } else {
                file_name.trim_end_matches([' ', '.'])
            };
            #[cfg(windows)]
            let leaf = rship_backends::local::windows_file_path(file_name)?;
            #[cfg(not(windows))]
            let leaf = RelPath::parse(file_name)?;
            Ok((backend, leaf))
        }
        TargetPath::Remote { .. } => {
            let (backend, rel) = resolve_target_path(target, ctx)?;
            if rel.is_root() {
                return Err(Error::invalid_path(format!(
                    "file target `{target}` must specify a file path, not remote root"
                )));
            }
            Ok((backend, rel))
        }
    }
}

/// Split bucket/container prefix for bucketless S3/GCS/Azure remotes so callers and
/// backend caches share the exact same key derivation logic.
pub(crate) fn extract_remote_unit(
    remote_name: &str,
    cfg: &RemoteConfig,
    sub_path: RelPath,
) -> Result<(Option<String>, RelPath)> {
    match cfg {
        RemoteConfig::S3(scfg) => {
            let (bucket, rel) = split_bucket_or_container(
                remote_name,
                "S3",
                "bucket",
                scfg.bucket.as_deref(),
                sub_path,
            )?;
            Ok((Some(bucket), rel))
        }
        RemoteConfig::Gcs(gcfg) => {
            let (bucket, rel) = split_bucket_or_container(
                remote_name,
                "GCS",
                "bucket",
                gcfg.bucket.as_deref(),
                sub_path,
            )?;
            Ok((Some(bucket), rel))
        }
        RemoteConfig::Azureblob(acfg) => {
            #[cfg(feature = "azureblob")]
            let (_, _, inferred_container) = resolve_azureblob_sas_and_container(acfg, false)?;
            #[cfg(not(feature = "azureblob"))]
            let inferred_container = acfg
                .container
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let (container, rel) = split_bucket_or_container(
                remote_name,
                "Azure Blob",
                "container",
                inferred_container.as_deref(),
                sub_path,
            )?;
            Ok((Some(container), rel))
        }
        _ => Ok((None, sub_path)),
    }
}

/// Collect any opt-in cross-process slot requirements (`(remote_name, quota_group, max_slots)`)
/// along the remote chain starting at `remote_name` (following `Crypt` overlays).
///
/// Validates `quota_group` and `max_concurrent_processes` even when unset/zero, returning
/// `ErrorKind::Config` for `max_concurrent_processes = 0` or empty `quota_group`.
/// Returns an empty `Vec` when `max_concurrent_processes` is unset (zero FS activity).
#[cfg(feature = "http")]
pub(crate) fn collect_process_slot_requirements(
    app_cfg: &AppConfig,
    remote_name: &str,
) -> Result<Vec<(String, String, usize)>> {
    let mut out = Vec::new();
    let mut current_remote = remote_name.to_string();
    for _ in 0..=4 {
        let Some(rcfg) = app_cfg.remotes.get(&current_remote) else {
            break;
        };
        rcfg.validate_coordination(&current_remote)?;
        match rcfg {
            RemoteConfig::Crypt(c) => match TargetPath::parse(&c.remote) {
                Ok(TargetPath::Remote { remote, .. }) => current_remote = remote,
                _ => break,
            },
            other => {
                if let Some(max_slots) = other.max_concurrent_processes() {
                    let qg = other.effective_quota_group(&current_remote).to_string();
                    check_quota_group_slot_agreement(app_cfg, &current_remote, &qg, max_slots)?;
                    out.push((current_remote, qg, max_slots));
                }
                break;
            }
        }
    }
    Ok(out)
}

/// Every remote sharing a `quota_group` must agree on `max_concurrent_processes`: an alias
/// without the key (unlimited) or with a different `N` would bypass or split the group's cap.
#[cfg(feature = "http")]
fn check_quota_group_slot_agreement(
    app_cfg: &AppConfig,
    remote_name: &str,
    quota_group: &str,
    max_slots: usize,
) -> Result<()> {
    for (name, rcfg) in &app_cfg.remotes {
        if name == remote_name
            || matches!(
                rcfg,
                RemoteConfig::Local(_) | RemoteConfig::Sftp(_) | RemoteConfig::Crypt(_)
            )
            || rcfg.effective_quota_group(name) != quota_group
        {
            continue;
        }
        let other = rcfg.max_concurrent_processes();
        if other != Some(max_slots) {
            let other = other.map_or_else(|| "unset".to_string(), |n| n.to_string());
            return Err(Error::config(format!(
                "remotes `{remote_name}` and `{name}` share quota group `{quota_group}` but set different `max_concurrent_processes` ({max_slots} vs {other}); set the same value on every remote in the group"
            )));
        }
    }
    Ok(())
}

/// `cfg` with the transfer settings its backend can't use corrected, so that a remote saved
/// with such a value still works. Each correction is logged once per process.
fn usable_config(remote_name: &str, cfg: &RemoteConfig) -> RemoteConfig {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static WARNED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let mut usable = cfg.clone();
    for change in usable.fit_to_backend_limits() {
        let message = format!("remote `{remote_name}`: {change}");
        let first = WARNED
            .get_or_init(|| Mutex::new(HashSet::new()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(message.clone());
        if first {
            tracing::warn!("{message}; correct the saved value to stop this warning");
        }
    }
    usable
}

/// Build a concrete [`StorageBackend`] from a declarative [`RemoteConfig`].
#[allow(unused_variables)]
pub fn build_remote_backend(
    remote_name: &str,
    cfg: &RemoteConfig,
    sub_path: RelPath,
    ctx: &ResolveContext<'_>,
) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
    cfg.validate_coordination(remote_name)?;
    let cfg = &usable_config(remote_name, cfg);
    match cfg {
        RemoteConfig::Local(lcfg) => {
            #[cfg(feature = "local")]
            {
                let backend = build_local(ctx, remote_name, lcfg)?;
                Ok((Arc::new(backend), sub_path))
            }
            #[cfg(not(feature = "local"))]
            {
                Err(Error::unsupported(
                    "provider `local` is not enabled in this build (enable feature `local`)",
                ))
            }
        }
        RemoteConfig::Gdrive(gcfg) => {
            #[cfg(feature = "gdrive")]
            {
                let b = build_gdrive(ctx, remote_name, gcfg)?;
                Ok((Arc::new(b), sub_path))
            }
            #[cfg(not(feature = "gdrive"))]
            {
                Err(Error::unsupported(
                    "provider `gdrive` is not enabled in this build (enable feature `gdrive`)",
                ))
            }
        }
        RemoteConfig::S3(scfg) => {
            #[cfg(feature = "s3")]
            {
                let (bucket, rel_path) = split_bucket_or_container(
                    remote_name,
                    "S3",
                    "bucket",
                    scfg.bucket.as_deref(),
                    sub_path,
                )?;
                let b = build_s3(ctx, remote_name, scfg, &bucket)?;
                Ok((Arc::new(b), rel_path))
            }
            #[cfg(not(feature = "s3"))]
            {
                Err(Error::unsupported(
                    "provider `s3` is not enabled in this build (enable feature `s3`)",
                ))
            }
        }
        RemoteConfig::Onedrive(ocfg) => {
            #[cfg(feature = "onedrive")]
            {
                let b = build_onedrive(ctx, remote_name, ocfg)?;
                Ok((Arc::new(b), sub_path))
            }
            #[cfg(not(feature = "onedrive"))]
            {
                Err(Error::unsupported(
                    "provider `onedrive` is not enabled in this build (enable feature `onedrive`)",
                ))
            }
        }
        RemoteConfig::Webdav(wcfg) => {
            #[cfg(feature = "webdav")]
            {
                let b = build_webdav(ctx, remote_name, wcfg)?;
                Ok((Arc::new(b), sub_path))
            }
            #[cfg(not(feature = "webdav"))]
            {
                Err(Error::unsupported(
                    "provider `webdav` is not enabled in this build (enable feature `webdav`)",
                ))
            }
        }
        RemoteConfig::Sftp(scfg) => {
            #[cfg(feature = "sftp")]
            {
                let b = build_sftp(ctx, remote_name, scfg)?;
                Ok((Arc::new(b), sub_path))
            }
            #[cfg(not(feature = "sftp"))]
            {
                Err(Error::unsupported(
                    "provider `sftp` is not enabled in this build (enable feature `sftp`)",
                ))
            }
        }
        RemoteConfig::Dropbox(dcfg) => {
            #[cfg(feature = "dropbox")]
            {
                let b = build_dropbox(ctx, remote_name, dcfg)?;
                Ok((Arc::new(b), sub_path))
            }
            #[cfg(not(feature = "dropbox"))]
            {
                Err(Error::unsupported(
                    "provider `dropbox` is not enabled in this build (enable feature `dropbox`)",
                ))
            }
        }
        RemoteConfig::Gcs(gcfg) => {
            #[cfg(feature = "gcs")]
            {
                let (bucket, rel_path) = split_bucket_or_container(
                    remote_name,
                    "GCS",
                    "bucket",
                    gcfg.bucket.as_deref(),
                    sub_path,
                )?;
                let b = build_gcs(ctx, remote_name, gcfg, &bucket)?;
                Ok((Arc::new(b), rel_path))
            }
            #[cfg(not(feature = "gcs"))]
            {
                Err(Error::unsupported(
                    "provider `gcs` is not enabled in this build (enable feature `gcs`)",
                ))
            }
        }
        RemoteConfig::Azureblob(acfg) => {
            #[cfg(feature = "azureblob")]
            {
                let (resolved_sas, sas_meta, configured_container) =
                    resolve_azureblob_sas_and_container(acfg, true)?;
                let (container, rel_path) = split_bucket_or_container(
                    remote_name,
                    "Azure Blob",
                    "container",
                    configured_container.as_deref(),
                    sub_path,
                )?;
                let b = build_azureblob(
                    ctx,
                    remote_name,
                    acfg,
                    &container,
                    resolved_sas.as_deref(),
                    sas_meta.as_ref(),
                )?;
                Ok((Arc::new(b), rel_path))
            }
            #[cfg(not(feature = "azureblob"))]
            {
                Err(Error::unsupported(
                    "provider `azureblob` is not enabled in this build (enable feature `azureblob`)",
                ))
            }
        }
        RemoteConfig::Crypt(ccfg) => {
            #[cfg(feature = "crypt")]
            {
                build_crypt(ctx, remote_name, ccfg, sub_path)
            }
            #[cfg(not(feature = "crypt"))]
            {
                Err(Error::unsupported(
                    "provider `crypt` is not enabled in this build (enable feature `crypt`)",
                ))
            }
        }
    }
}

fn split_bucket_or_container(
    remote_name: &str,
    provider_label: &str,
    unit_label: &str,
    configured: Option<&str>,
    sub_path: RelPath,
) -> Result<(String, RelPath)> {
    if let Some(val) = configured
        && !val.trim().is_empty()
    {
        return Ok((val.to_string(), sub_path));
    }
    let mut segs = sub_path.segments();
    let Some(first) = segs.next() else {
        return Err(Error::config(format!(
            "{provider_label} remote `{remote_name}` has no default `{unit_label}`; specify `{remote_name}:<{unit_label}>/[path]`"
        )));
    };
    let rest: Vec<&str> = segs.collect();
    let sub = if rest.is_empty() {
        RelPath::root()
    } else {
        RelPath::parse(&rest.join("/"))?
    };
    Ok((first.to_string(), sub))
}
