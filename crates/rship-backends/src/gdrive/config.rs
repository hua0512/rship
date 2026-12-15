//! Configuration for [`crate::gdrive::GdriveBackend`].

use rship_core::state::MetadataCacheMode;
use std::time::Duration;

pub const DEFAULT_API_BASE_URL: &str = "https://www.googleapis.com/drive/v3";
pub const DEFAULT_UPLOAD_BASE_URL: &str = "https://www.googleapis.com/upload/drive/v3";
pub const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_SCOPE: &str = "https://www.googleapis.com/auth/drive";

pub const GDRIVE_CHUNK_ALIGN_BYTES: u64 = 256 * 1024;
pub const GDRIVE_SINGLE_SHOT_MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const GDRIVE_DEFAULT_CHUNK_SIZE: u64 = 256 * 1024 * 1024;
pub const GDRIVE_DEFAULT_WRITE_QPS: f64 = 8.0;
pub const GDRIVE_DEFAULT_MAX_INVENTORY_NODES: usize = 500_000;
pub const GDRIVE_DEFAULT_OVERFLOW_COOLDOWN_SECS: i64 = 7 * 24 * 60 * 60;
pub const GDRIVE_DEFAULT_SYNC_CHANGES_MEM_CAP: usize = 20_000;
/// Default duration for which a validated persistent L1 inventory cursor (`validated_at`)
/// is trusted by point operations without re-checking `changes.list` (`60s`).
pub const GDRIVE_DEFAULT_L1_VALIDATION_TTL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct GdriveConfig {
    pub remote_name: String,
    pub skip_gdocs: bool,
    pub export_formats: String,

    pub api_base_url: String,
    pub upload_base_url: String,
    pub token_url: String,
    pub auth_url: String,
    /// Root folder ID (`"root"` for My Drive, or a specific folder/Shared Drive ID).
    pub root_folder_id: String,
    /// Optional Shared Drive (`team_drive`) ID. When set, queries use
    /// `corpora=drive&driveId=<id>` and `supportsAllDrives=true&includeItemsFromAllDrives=true`.
    pub shared_drive_id: Option<String>,
    pub scope: String,
    /// Optional write/create QPS limit (default: 8.0 creates/sec, dynamically backed off by CUBIC on 403/429).
    pub write_qps: Option<f64>,
    /// Files `<= single_shot_max_bytes` use 1-request `uploadType=multipart`.
    pub single_shot_max_bytes: u64,
    /// Default resumable chunk size (must be a positive multiple of 256 KiB).
    pub default_chunk_size: u64,
    /// Move deleted files to Drive Trash instead of permanently deleting them.
    pub use_trash_on_delete: bool,
    /// When enabled, `list_stream` synchronizes the durable `gdrive_nodes` ID graph via
    /// `changes.list` and projects listings from local SQLite inventory instead of
    /// recursively crawling Drive folders on every run.
    pub use_changes_feed: bool,
    /// Optional explicit metadata cache policy overriding [`Self::use_changes_feed`]:
    /// - `Auto`: L0 in-process LRU + incremental SQLite inventory when a `change_token`
    ///   already exists or `ListOptions::prefer_full_sync` is `true` (zero upfront full-drive
    ///   bootstrap on cold narrow listings / `ls`).
    /// - `Sparse`: L0 in-process LRU only; never bootstraps or queries persistent L1 inventory.
    /// - `Full`: Always synchronize/bootstrap persistent L1 inventory on listings.
    /// - `Off`: Stateless remote lookups (disables both L0 and L1 caches).
    pub metadata_cache: Option<MetadataCacheMode>,
    /// Maximum node budget for cold full inventory bootstrap under `MetadataCacheMode::Auto`
    /// (default: `500_000`). Exceeding this cap aborts the staging generation, records
    /// `overflowed_at`, and falls back to streaming remote traversal.
    pub max_inventory_nodes: usize,
    /// Cooldown duration (seconds) after hitting `max_inventory_nodes` during which `Auto`
    /// listings skip repeated cold bootstraps (default: 7 days).
    pub overflow_cooldown_secs: i64,
    /// Maximum cumulative changes / moved-in nodes buffered in RAM during `sync_changes`
    /// before switching to a bounded-memory streaming Shadow Generation rebuild (default: `20_000`).
    pub sync_changes_mem_cap: usize,
    /// Duration for which a recently validated L1 persistent inventory cursor
    /// (`scope_meta.validated_at`) is trusted by point operations without re-checking
    /// `changes.list` (default: `60s`). Setting `Duration::ZERO` disables L1 trust for point ops.
    pub l1_validation_ttl: Duration,
    /// When enabled (`--drive-stop-on-upload-limit`), treat HTTP `403 userRateLimitExceeded`
    /// with `"User rate limit exceeded."` as a fatal `ErrorKind::QuotaExceeded` (750 GiB/day cap)
    /// so transfers fail fast instead of retrying.
    pub stop_on_upload_limit: bool,
    /// Only list/query files shared with the user (`sharedWithMe = true`) at root.
    pub shared_with_me: bool,
    /// Only list/query trashed files (`trashed = true`).
    pub trashed_only: bool,
    pub max_retries: u32,
    pub base_retry_delay: Duration,
    pub max_retry_delay: Duration,
    /// Optional cross-process quota group name (shared across remote aliases targeting the
    /// same upstream account; defaults to `remote_name`).
    pub quota_group: Option<String>,
}

impl GdriveConfig {
    pub fn with_skip_gdocs(mut self, value: bool) -> Self {
        self.skip_gdocs = value;
        self
    }
    pub fn with_export_formats(mut self, value: String) -> Self {
        self.export_formats = value;
        self
    }

    pub fn new(remote_name: impl Into<String>) -> Self {
        Self {
            remote_name: remote_name.into(),
            skip_gdocs: false,
            export_formats: "docx,xlsx,pptx,svg".into(),

            api_base_url: DEFAULT_API_BASE_URL.to_string(),
            upload_base_url: DEFAULT_UPLOAD_BASE_URL.to_string(),
            token_url: DEFAULT_TOKEN_URL.to_string(),
            auth_url: DEFAULT_AUTH_URL.to_string(),
            root_folder_id: "root".to_string(),
            shared_drive_id: None,
            scope: DEFAULT_SCOPE.to_string(),
            write_qps: Some(GDRIVE_DEFAULT_WRITE_QPS),
            single_shot_max_bytes: GDRIVE_SINGLE_SHOT_MAX_BYTES,
            default_chunk_size: GDRIVE_DEFAULT_CHUNK_SIZE,
            use_trash_on_delete: true,
            use_changes_feed: false,
            metadata_cache: None,
            max_inventory_nodes: GDRIVE_DEFAULT_MAX_INVENTORY_NODES,
            overflow_cooldown_secs: GDRIVE_DEFAULT_OVERFLOW_COOLDOWN_SECS,
            sync_changes_mem_cap: GDRIVE_DEFAULT_SYNC_CHANGES_MEM_CAP,
            l1_validation_ttl: GDRIVE_DEFAULT_L1_VALIDATION_TTL,
            stop_on_upload_limit: false,
            shared_with_me: false,
            trashed_only: false,
            max_retries: 6,
            base_retry_delay: Duration::from_millis(200),
            max_retry_delay: rship_core::engine::DEFAULT_MAX_RETRY_DELAY,
            quota_group: None,
        }
    }

    pub fn with_quota_group(mut self, quota_group: impl Into<String>) -> Self {
        self.quota_group = Some(quota_group.into());
        self
    }

    /// Returns `true` when this backend targets Google Drive's hidden `appDataFolder`
    /// space (`drive.appfolder` / `drive.appdata` scope or `root_folder_id == "appDataFolder"`).
    pub fn is_app_data_folder(&self) -> bool {
        if self.root_folder_id == "appDataFolder" {
            return true;
        }
        if self.shared_drive_id.is_some()
            || (!self.root_folder_id.is_empty() && self.root_folder_id != "root")
            || self.scope.trim().is_empty()
        {
            return false;
        }
        let resolved = resolve_gdrive_scope(&self.scope);
        resolved
            .split_ascii_whitespace()
            .all(|s| s == "https://www.googleapis.com/auth/drive.appdata")
    }

    /// Stable corpus ID used to scope `gdrive_nodes` and `change_tokens`.
    pub fn corpus_id(&self) -> &str {
        self.shared_drive_id
            .as_deref()
            .unwrap_or_else(|| self.effective_root_id())
    }

    /// Effective starting root folder ID (Shared Drive ID or `"appDataFolder"` when
    /// `root_folder_id` is `"root"` or empty).
    pub fn effective_root_id(&self) -> &str {
        if let Some(drive_id) = &self.shared_drive_id
            && (self.root_folder_id.is_empty() || self.root_folder_id == "root")
        {
            return drive_id;
        }
        if self.is_app_data_folder()
            && (self.root_folder_id.is_empty() || self.root_folder_id == "root")
        {
            return "appDataFolder";
        }
        if self.root_folder_id.is_empty() {
            "root"
        } else {
            &self.root_folder_id
        }
    }

    pub fn with_root_folder_id(mut self, id: impl Into<String>) -> Self {
        self.root_folder_id = id.into();
        self
    }

    pub fn with_shared_drive_id(mut self, id: impl Into<String>) -> Self {
        self.shared_drive_id = Some(id.into());
        self
    }

    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = scope.into();
        self
    }

    pub fn with_write_qps(mut self, qps: Option<f64>) -> Self {
        self.write_qps = qps;
        self
    }

    pub fn with_default_chunk_size(mut self, bytes: u64) -> Self {
        self.default_chunk_size = bytes;
        self
    }

    pub fn with_use_trash_on_delete(mut self, use_trash: bool) -> Self {
        self.use_trash_on_delete = use_trash;
        self
    }

    pub fn with_use_changes_feed(mut self, enabled: bool) -> Self {
        self.use_changes_feed = enabled;
        self.metadata_cache = Some(if enabled {
            MetadataCacheMode::Auto
        } else {
            MetadataCacheMode::Sparse
        });
        self
    }

    pub fn with_metadata_cache(mut self, mode: MetadataCacheMode) -> Self {
        self.metadata_cache = Some(mode);
        self.use_changes_feed = mode.uses_persistent_inventory();
        self
    }

    pub fn with_max_inventory_nodes(mut self, cap: usize) -> Self {
        self.max_inventory_nodes = cap;
        self
    }

    pub fn with_overflow_cooldown_secs(mut self, secs: i64) -> Self {
        self.overflow_cooldown_secs = secs;
        self
    }

    pub fn with_sync_changes_mem_cap(mut self, cap: usize) -> Self {
        self.sync_changes_mem_cap = cap;
        self
    }

    /// Override how long a validated L1 persistent inventory cursor is trusted by point
    /// operations before re-checking `changes.list` (default: `60s`; `Duration::ZERO` disables).
    pub fn with_l1_validation_ttl(mut self, ttl: Duration) -> Self {
        self.l1_validation_ttl = ttl;
        self
    }

    /// Resolve the effective [`MetadataCacheMode`]. When [`Self::metadata_cache`] is `None`,
    /// maps legacy [`Self::use_changes_feed`] (`true` -> `Auto`, `false` -> `Sparse`).
    pub fn effective_metadata_cache(&self) -> MetadataCacheMode {
        self.metadata_cache.unwrap_or(if self.use_changes_feed {
            MetadataCacheMode::Auto
        } else {
            MetadataCacheMode::Sparse
        })
    }

    /// Returns `true` when persistent `changes.list` inventory may be used.
    pub fn effective_use_changes_feed(&self) -> bool {
        self.effective_metadata_cache().uses_persistent_inventory()
    }

    /// Returns `true` when in-process L0 directory ID caching is enabled.
    pub fn uses_l0_dir_cache(&self) -> bool {
        self.effective_metadata_cache().uses_in_memory_cache()
    }

    pub fn with_stop_on_upload_limit(mut self, stop: bool) -> Self {
        self.stop_on_upload_limit = stop;
        self
    }

    pub fn with_shared_with_me(mut self, enabled: bool) -> Self {
        self.shared_with_me = enabled;
        self
    }

    pub fn with_trashed_only(mut self, enabled: bool) -> Self {
        self.trashed_only = enabled;
        self
    }

    pub fn with_max_retries(mut self, retries: u32) -> Self {
        self.max_retries = retries;
        self
    }

    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = url.into();
        self
    }

    pub fn with_upload_base_url(mut self, url: impl Into<String>) -> Self {
        self.upload_base_url = url.into();
        self
    }
}

/// Resolve a comma- or whitespace-separated list of Google Drive scope aliases or full
/// OAuth2 scope URLs into a space-delimited canonical scope string.
pub fn resolve_gdrive_scope(raw: &str) -> String {
    let mut resolved: Vec<String> = Vec::new();
    for token in raw.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mapped = match trimmed.to_ascii_lowercase().as_str() {
            "drive" | "full" => DEFAULT_SCOPE.to_string(),
            "drive.readonly" | "readonly" | "read_only" => {
                "https://www.googleapis.com/auth/drive.readonly".to_string()
            }
            "drive.file" | "file" => "https://www.googleapis.com/auth/drive.file".to_string(),
            "drive.appfolder" | "drive.appdata" | "appfolder" | "appdata" => {
                "https://www.googleapis.com/auth/drive.appdata".to_string()
            }
            "drive.metadata.readonly" => {
                "https://www.googleapis.com/auth/drive.metadata.readonly".to_string()
            }
            "drive.metadata" => "https://www.googleapis.com/auth/drive.metadata".to_string(),
            "drive.photos.readonly" => {
                "https://www.googleapis.com/auth/drive.photos.readonly".to_string()
            }
            lower if lower.starts_with("https://") || lower.starts_with("http://") => {
                trimmed.to_string()
            }
            _ => format!("https://www.googleapis.com/auth/{trimmed}"),
        };
        if !resolved.contains(&mapped) {
            resolved.push(mapped);
        }
    }
    if resolved.is_empty() {
        DEFAULT_SCOPE.to_string()
    } else {
        resolved.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_uses_trash_on_delete_and_resolves_scopes() {
        let cfg = GdriveConfig::new("gd");
        assert!(cfg.use_trash_on_delete);
        assert!(!cfg.shared_with_me);
        assert!(!cfg.trashed_only);
        assert!(!cfg.is_app_data_folder());
        assert_eq!(cfg.effective_root_id(), "root");

        assert_eq!(resolve_gdrive_scope(""), DEFAULT_SCOPE);
        assert_eq!(resolve_gdrive_scope("   "), DEFAULT_SCOPE);
        assert_eq!(resolve_gdrive_scope("full"), DEFAULT_SCOPE);
        assert_eq!(
            resolve_gdrive_scope("readonly"),
            "https://www.googleapis.com/auth/drive.readonly"
        );
        assert_eq!(
            resolve_gdrive_scope("drive.appfolder"),
            "https://www.googleapis.com/auth/drive.appdata"
        );
        assert_eq!(
            resolve_gdrive_scope("drive.readonly, drive.metadata.readonly, drive.readonly"),
            "https://www.googleapis.com/auth/drive.readonly https://www.googleapis.com/auth/drive.metadata.readonly"
        );
        assert_eq!(
            resolve_gdrive_scope("https://www.googleapis.com/auth/drive.file"),
            "https://www.googleapis.com/auth/drive.file"
        );

        let app_cfg = GdriveConfig::new("app").with_scope("drive.appfolder");
        assert!(app_cfg.is_app_data_folder());
        assert_eq!(app_cfg.effective_root_id(), "appDataFolder");
        assert_eq!(app_cfg.corpus_id(), "appDataFolder");

        let multi_cfg = GdriveConfig::new("multi").with_scope("drive,drive.appfolder");
        assert!(!multi_cfg.is_app_data_folder());
        assert_eq!(multi_cfg.effective_root_id(), "root");
    }

    #[test]
    fn phase2_gdrive_config_legacy_use_changes_feed_mapping_and_builder_consistency() {
        // Default: use_changes_feed = false -> Sparse.
        let def = GdriveConfig::new("gd");
        assert_eq!(def.effective_metadata_cache(), MetadataCacheMode::Sparse);
        assert!(!def.effective_use_changes_feed());

        // Legacy field mutation `use_changes_feed = true` -> Auto (NOT Full!).
        let mut legacy = GdriveConfig::new("gd");
        legacy.use_changes_feed = true;
        assert_eq!(legacy.effective_metadata_cache(), MetadataCacheMode::Auto);
        assert!(legacy.effective_use_changes_feed());

        // `with_use_changes_feed(true)` -> Auto and keeps `metadata_cache` consistent.
        let via_builder = GdriveConfig::new("gd").with_use_changes_feed(true);
        assert_eq!(via_builder.metadata_cache, Some(MetadataCacheMode::Auto));
        assert_eq!(
            via_builder.effective_metadata_cache(),
            MetadataCacheMode::Auto
        );

        // Calling `with_use_changes_feed(false)` AFTER `with_metadata_cache(Auto)` must override to Sparse!
        let downgraded = GdriveConfig::new("gd")
            .with_metadata_cache(MetadataCacheMode::Auto)
            .with_use_changes_feed(false);
        assert_eq!(downgraded.metadata_cache, Some(MetadataCacheMode::Sparse));
        assert_eq!(
            downgraded.effective_metadata_cache(),
            MetadataCacheMode::Sparse
        );
        assert!(!downgraded.use_changes_feed);

        // Calling `with_use_changes_feed(true)` AFTER `with_metadata_cache(Full)` updates `metadata_cache` to Auto.
        let changed = GdriveConfig::new("gd")
            .with_metadata_cache(MetadataCacheMode::Full)
            .with_use_changes_feed(true);
        assert_eq!(changed.metadata_cache, Some(MetadataCacheMode::Auto));
        assert_eq!(changed.effective_metadata_cache(), MetadataCacheMode::Auto);

        // Calling `with_metadata_cache(Full)` AFTER `with_use_changes_feed(false)` keeps both consistent.
        let upgraded = GdriveConfig::new("gd")
            .with_use_changes_feed(false)
            .with_metadata_cache(MetadataCacheMode::Full);
        assert_eq!(upgraded.metadata_cache, Some(MetadataCacheMode::Full));
        assert!(upgraded.use_changes_feed);
        assert_eq!(upgraded.effective_metadata_cache(), MetadataCacheMode::Full);
    }
}
