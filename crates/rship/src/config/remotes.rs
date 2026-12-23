use rship_core::types::BackendKind;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::secrets::is_keyring_ref;

use super::REDACTED_SECRET;

fn debug_secret_opt(opt: &Option<String>) -> Option<&str> {
    opt.as_deref().map(|v| {
        if is_keyring_ref(v) {
            v
        } else {
            REDACTED_SECRET
        }
    })
}

fn debug_secret_headers(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(k, v)| {
            let shown = if is_keyring_ref(v) {
                v.as_str()
            } else {
                REDACTED_SECRET
            };
            (k.as_str(), shown)
        })
        .collect()
}

/// Mask credentials embedded in a URL-valued setting for display: `user:pass@` userinfo and,
/// when the HTTP transport is compiled in, credential-bearing query parameters (signatures,
/// SAS tokens, OAuth codes). Used by `Debug`, `rship config show`, and `rship config list`.
pub fn redact_url_credentials(url: &str) -> String {
    #[cfg(feature = "http")]
    {
        rship_transport::redact_url_for_dump(url)
    }
    #[cfg(not(feature = "http"))]
    {
        // Conservative fallback: masks everything before the last `@` of the URL.
        super::profiles::redact_proxy_url(url)
    }
}

fn debug_url_opt(opt: &Option<String>) -> Option<String> {
    opt.as_deref().map(redact_url_credentials)
}

fn redact_opt(field: &mut Option<String>) {
    if let Some(v) = field.as_mut()
        && !is_keyring_ref(v)
    {
        *v = REDACTED_SECRET.to_string();
    }
}

pub(crate) fn validate_quota_coordination(
    remote_name: &str,
    quota_group: Option<&str>,
    max_concurrent_processes: Option<usize>,
) -> rship_core::Result<()> {
    if let Some(qg) = quota_group
        && qg.trim().is_empty()
    {
        return Err(rship_core::Error::config(format!(
            "invalid `quota_group` for remote `{remote_name}`: must not be empty"
        )));
    }
    if let Some(0) = max_concurrent_processes {
        return Err(rship_core::Error::config(format!(
            "invalid `max_concurrent_processes` `0` for remote `{remote_name}`: must be >= 1"
        )));
    }
    Ok(())
}

/// Declarative Google Drive v3 remote configuration.
#[must_use]
#[derive(Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GdriveRemoteConfig {
    /// Largest file to upload in one request, in bytes (0 always uploads in chunks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_cutoff: Option<u64>,
    /// Upload chunk size in bytes, a multiple of 256 KiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u64>,
    /// Hide native Google Workspace files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_gdocs: Option<bool>,
    /// Ordered comma-separated Drive export extensions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_formats: Option<String>,

    /// OAuth 2.0 Desktop client ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// OAuth 2.0 client secret (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Starting folder ID (`"root"` for My Drive, or a specific folder/Shared Drive ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_folder_id: Option<String>,
    /// Optional Google Shared Drive (`team_drive`) ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_drive_id: Option<String>,
    /// OAuth scope URL or alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Path to a Google Service Account JSON key file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_file: Option<PathBuf>,
    /// Domain-Wide Delegation user email (`sub` claim) for Service Accounts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impersonate: Option<String>,
    /// Move deleted items to Trash instead of permanently deleting them (default: `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_trash: Option<bool>,
    /// Enable incremental `changes.list` local SQLite inventory syncing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_changes_feed: Option<bool>,
    /// Metadata cache policy (`auto`, `sparse`, `full`, `off`). Overrides `use_changes_feed`
    /// when set (`auto` avoids cold full-drive bootstrapping on narrow/streaming listings).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_cache: Option<rship_core::state::MetadataCacheMode>,
    /// Maximum node budget for cold full inventory bootstrap under `metadata_cache = "auto"`
    /// (must be `> 0`; default: `500_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inventory_nodes: Option<usize>,
    /// Cooldown duration after hitting `max_inventory_nodes` during which `auto` skips
    /// repeated cold bootstraps (e.g. `"7d"`, `"12h"`, `"0s"`; default: `"7d"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow_cooldown: Option<String>,
    /// Maximum cumulative changes / moved-in nodes buffered in RAM during incremental
    /// `changes.list` catch-up before switching to a streaming shadow-generation rebuild
    /// (must be `> 0`; default: `20_000`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_changes_mem_cap: Option<usize>,
    /// Duration for which a validated L1 persistent inventory cursor is trusted by point
    /// operations without re-checking `changes.list` (e.g. `"60s"`, `"5m"`; `"0s"` disables
    /// trusting L1 for point operations; default: `"60s"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub l1_validation_ttl: Option<String>,
    /// Only list/query files shared with the user (`sharedWithMe = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_with_me: Option<bool>,
    /// Only list/query trashed files (`trashed = true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trashed_only: Option<bool>,
    /// Per-remote file creation/write QPS ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_qps: Option<f64>,
    /// Fast-fail with `QuotaExceeded` on HTTP `403 userRateLimitExceeded` uploads (750 GiB/day cap).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_on_upload_limit: Option<bool>,
    /// Per-remote low-level HTTP retry limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
    /// Custom Google Drive API base URL (testing/proxies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    /// Custom Google Drive upload base URL (testing/proxies).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_base_url: Option<String>,
    /// Custom OAuth token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Custom OAuth authorization endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    /// Optional static Bearer access token (testing or short-lived automation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Optional cross-process quota group name sharing 429 cooldowns and process slots
    /// across multiple remote aliases targeting the same account (defaults to remote name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_group: Option<String>,
    /// Optional opt-in cap on concurrent `rship` processes using this remote's quota group
    /// (`>= 1`; unset = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_processes: Option<usize>,
}

impl GdriveRemoteConfig {
    /// Upload cutoff in bytes.
    pub fn with_upload_cutoff(mut self, bytes: u64) -> Self {
        self.upload_cutoff = Some(bytes);
        self
    }
    /// Chunk size in bytes.
    pub fn with_chunk_size(mut self, bytes: u64) -> Self {
        self.chunk_size = Some(bytes);
        self
    }
    /// Hide native Google Workspace files.
    pub fn with_skip_gdocs(mut self, value: bool) -> Self {
        self.skip_gdocs = Some(value);
        self
    }
    /// Ordered comma-separated Drive export extensions.
    pub fn with_export_formats(mut self, value: String) -> Self {
        self.export_formats = Some(value);
        self
    }

    /// Create an empty Google Drive remote configuration ready for fluent customization.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the OAuth 2.0 client ID.
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Set the OAuth 2.0 client secret (inline or `keyring://rship/...`).
    pub fn with_client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// Set the starting Google Drive folder ID (`"root"` or specific folder ID).
    pub fn with_root_folder_id(mut self, folder_id: impl Into<String>) -> Self {
        self.root_folder_id = Some(folder_id.into());
        self
    }

    /// Set the Google Shared Drive (`team_drive`) ID.
    pub fn with_shared_drive_id(mut self, drive_id: impl Into<String>) -> Self {
        self.shared_drive_id = Some(drive_id.into());
        self
    }

    /// Set the OAuth scope URL or alias.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Set the path to a Google Service Account JSON key file.
    pub fn with_service_account_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.service_account_file = Some(path.into());
        self
    }

    /// Set the Domain-Wide Delegation user email (`sub` claim) for Service Accounts.
    pub fn with_impersonate(mut self, email: impl Into<String>) -> Self {
        self.impersonate = Some(email.into());
        self
    }

    /// Control whether deletes move files to Trash (`true`) or delete permanently (`false`).
    pub fn with_use_trash(mut self, use_trash: bool) -> Self {
        self.use_trash = Some(use_trash);
        self
    }

    /// Enable or disable incremental `changes.list` local SQLite inventory syncing.
    pub fn with_use_changes_feed(mut self, enabled: bool) -> Self {
        self.use_changes_feed = Some(enabled);
        self
    }

    /// Configure the metadata cache policy (`auto`, `sparse`, `full`, `off`).
    pub fn with_metadata_cache(mut self, mode: rship_core::state::MetadataCacheMode) -> Self {
        self.metadata_cache = Some(mode);
        self
    }

    /// Set the maximum node budget for cold full inventory bootstrap in `auto` mode (`> 0`).
    pub fn with_max_inventory_nodes(mut self, max_nodes: usize) -> Self {
        self.max_inventory_nodes = Some(max_nodes);
        self
    }

    /// Set the cooldown duration string after hitting `max_inventory_nodes` (e.g. `"7d"`, `"12h"`).
    pub fn with_overflow_cooldown(mut self, cooldown: impl Into<String>) -> Self {
        self.overflow_cooldown = Some(cooldown.into());
        self
    }

    /// Set the maximum cumulative change-feed / moved-in nodes buffered in RAM during catch-up (`> 0`).
    pub fn with_sync_changes_mem_cap(mut self, cap: usize) -> Self {
        self.sync_changes_mem_cap = Some(cap);
        self
    }

    /// Set the L1 validation TTL duration string for point operations (e.g. `"60s"`, `"0s"` to disable).
    pub fn with_l1_validation_ttl(mut self, ttl: impl Into<String>) -> Self {
        self.l1_validation_ttl = Some(ttl.into());
        self
    }

    /// Parse and validate [`Self::overflow_cooldown`] into whole seconds.
    pub fn parse_overflow_cooldown_secs(
        &self,
        remote_name: &str,
    ) -> rship_core::Result<Option<i64>> {
        let Some(raw) = self.overflow_cooldown.as_deref() else {
            return Ok(None);
        };
        let nanos = rship_core::filter::parse_duration_nanos(raw).map_err(|e| {
            rship_core::Error::config(format!(
                "invalid `overflow_cooldown` `{raw}` for gdrive remote `{remote_name}`: {e}"
            ))
        })?;
        if nanos < 0 {
            return Err(rship_core::Error::config(format!(
                "invalid `overflow_cooldown` `{raw}` for gdrive remote `{remote_name}`: duration must be non-negative"
            )));
        }
        if nanos > 0 && nanos < 1_000_000_000 {
            return Err(rship_core::Error::config(format!(
                "invalid `overflow_cooldown` `{raw}` for gdrive remote `{remote_name}`: duration must be at least 1s or `0s`"
            )));
        }
        Ok(Some(nanos / 1_000_000_000))
    }

    /// Parse and validate [`Self::l1_validation_ttl`] into a [`std::time::Duration`].
    pub fn parse_l1_validation_ttl(
        &self,
        remote_name: &str,
    ) -> rship_core::Result<Option<std::time::Duration>> {
        let Some(raw) = self.l1_validation_ttl.as_deref() else {
            return Ok(None);
        };
        let nanos = rship_core::filter::parse_duration_nanos(raw).map_err(|e| {
            rship_core::Error::config(format!(
                "invalid `l1_validation_ttl` `{raw}` for gdrive remote `{remote_name}`: {e}"
            ))
        })?;
        if nanos < 0 {
            return Err(rship_core::Error::config(format!(
                "invalid `l1_validation_ttl` `{raw}` for gdrive remote `{remote_name}`: duration must be non-negative"
            )));
        }
        Ok(Some(std::time::Duration::from_nanos(nanos as u64)))
    }

    /// Validate all Google Drive tuning settings, returning [`rship_core::ErrorKind::Config`]
    /// with a descriptive message on invalid values.
    pub fn validate(&self, remote_name: &str) -> rship_core::Result<()> {
        if let Some(0) = self.max_inventory_nodes {
            return Err(rship_core::Error::config(format!(
                "invalid `max_inventory_nodes` `0` for gdrive remote `{remote_name}`: must be greater than 0"
            )));
        }
        if let Some(0) = self.sync_changes_mem_cap {
            return Err(rship_core::Error::config(format!(
                "invalid `sync_changes_mem_cap` `0` for gdrive remote `{remote_name}`: must be greater than 0"
            )));
        }
        let _ = self.parse_overflow_cooldown_secs(remote_name)?;
        let _ = self.parse_l1_validation_ttl(remote_name)?;
        validate_quota_coordination(
            remote_name,
            self.quota_group.as_deref(),
            self.max_concurrent_processes,
        )?;
        Ok(())
    }

    /// Filter listings to files shared with the user (`sharedWithMe = true`).
    pub fn with_shared_with_me(mut self, enabled: bool) -> Self {
        self.shared_with_me = Some(enabled);
        self
    }

    /// Filter listings to trashed files (`trashed = true`).
    pub fn with_trashed_only(mut self, enabled: bool) -> Self {
        self.trashed_only = Some(enabled);
        self
    }

    /// Set the per-remote file creation/write QPS ceiling.
    pub fn with_write_qps(mut self, qps: f64) -> Self {
        self.write_qps = Some(qps);
        self
    }

    /// Fast-fail on HTTP `403 userRateLimitExceeded` daily upload quota errors.
    pub fn with_stop_on_upload_limit(mut self, stop: bool) -> Self {
        self.stop_on_upload_limit = Some(stop);
        self
    }

    /// Set the per-remote low-level HTTP retry limit.
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = Some(max_retries);
        self
    }

    /// Override the Google Drive API base URL (testing or custom proxies).
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = Some(url.into());
        self
    }

    /// Override the Google Drive upload base URL (testing or custom proxies).
    pub fn with_upload_base_url(mut self, url: impl Into<String>) -> Self {
        self.upload_base_url = Some(url.into());
        self
    }

    /// Override the OAuth token endpoint URL.
    pub fn with_token_url(mut self, url: impl Into<String>) -> Self {
        self.token_url = Some(url.into());
        self
    }

    /// Override the OAuth authorization endpoint URL.
    pub fn with_auth_url(mut self, url: impl Into<String>) -> Self {
        self.auth_url = Some(url.into());
        self
    }

    /// Set a static Bearer access token (testing or short-lived automation).
    pub fn with_access_token(mut self, token: impl Into<String>) -> Self {
        self.access_token = Some(token.into());
        self
    }

    /// Set the cross-process quota group name sharing 429 cooldowns and process slots.
    pub fn with_quota_group(mut self, quota_group: impl Into<String>) -> Self {
        self.quota_group = Some(quota_group.into());
        self
    }

    /// Limit concurrent `rship` processes sharing this remote's quota group (`>= 1`).
    pub fn with_max_concurrent_processes(mut self, max_processes: usize) -> Self {
        self.max_concurrent_processes = Some(max_processes);
        self
    }
}

impl std::fmt::Debug for GdriveRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GdriveRemoteConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &debug_secret_opt(&self.client_secret))
            .field("root_folder_id", &self.root_folder_id)
            .field("shared_drive_id", &self.shared_drive_id)
            .field("scope", &self.scope)
            .field("service_account_file", &self.service_account_file)
            .field("impersonate", &self.impersonate)
            .field("use_trash", &self.use_trash)
            .field("use_changes_feed", &self.use_changes_feed)
            .field("metadata_cache", &self.metadata_cache)
            .field("max_inventory_nodes", &self.max_inventory_nodes)
            .field("overflow_cooldown", &self.overflow_cooldown)
            .field("sync_changes_mem_cap", &self.sync_changes_mem_cap)
            .field("l1_validation_ttl", &self.l1_validation_ttl)
            .field("shared_with_me", &self.shared_with_me)
            .field("trashed_only", &self.trashed_only)
            .field("write_qps", &self.write_qps)
            .field("stop_on_upload_limit", &self.stop_on_upload_limit)
            .field("max_retries", &self.max_retries)
            .field("api_base_url", &debug_url_opt(&self.api_base_url))
            .field("upload_base_url", &debug_url_opt(&self.upload_base_url))
            .field("token_url", &debug_url_opt(&self.token_url))
            .field("auth_url", &debug_url_opt(&self.auth_url))
            .field("access_token", &debug_secret_opt(&self.access_token))
            .field("quota_group", &self.quota_group)
            .field("max_concurrent_processes", &self.max_concurrent_processes)
            .finish()
    }
}

/// Declarative S3-compatible remote configuration (AWS, R2, MinIO, OSS, B2, etc.).
#[must_use]
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct S3RemoteConfig {
    /// Largest object to copy on the server in one request, in bytes, at most 5 GiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_cutoff: Option<u64>,
    /// Largest file to upload in one request, in bytes, at most 5 GiB (0 always uses parts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_cutoff: Option<u64>,
    /// Smallest upload part in bytes, at most 5 GiB.
    ///
    /// Files up to 1 GiB use parts of at least 16 MiB, files up to 32 GiB at least 64 MiB and
    /// larger files at least 128 MiB, so only a larger value has an effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u64>,
    /// Manage zero-byte directory markers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_markers: Option<bool>,
    /// Ask S3 for URL-encoded object keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_url_encode: Option<bool>,
    /// Accept S3 requester charges for bucket requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_pays: Option<bool>,
    /// S3 list API generation (1 or 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_version: Option<u8>,
    /// Maximum S3 keys per list page (1 to 1000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_chunk: Option<u32>,

    /// S3 provider profile name (e.g. `"aws"`, `"r2"`, `"minio"`, `"oss"`, `"b2"`).
    #[serde(default = "default_s3_provider")]
    pub provider: String,
    /// Optional default bucket name (if omitted, `<bucket>/...` is read from target path).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    /// Optional key prefix within the bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// S3 region name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// Custom S3 endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// AWS Access Key ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    /// AWS Secret Access Key (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access_key: Option<String>,
    /// Optional AWS STS session token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    /// Resolve credentials from environment variables, `~/.aws/credentials`, ECS, or EC2 IMDSv2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_auth: Option<bool>,
    /// Named AWS profile in `~/.aws/credentials` / `~/.aws/config` (enables dynamic credential chain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Override path-style vs virtual-hosted-style addressing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force_path_style: Option<bool>,
    /// Force real SHA-256 payload signing even over HTTPS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict_sigv4: Option<bool>,
    /// Payload signing mode override: `"auto"` (default), `"unsigned"`, or `"strict_sha256"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_signing: Option<String>,
    /// Send `If-Match: <etag>` on source `GetObject` range reads (default: `true`; set `false`
    /// for S3 gateways such as older OpenStack Swift S3 that reject or mis-handle `If-Match`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_read_etag: Option<bool>,
    /// Optional storage class header (`x-amz-storage-class`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    /// Server-Side Encryption mode: `"AES256"` (`sse-s3`) or `"aws:kms"` (`sse-kms`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sse: Option<String>,
    /// Optional AWS KMS Key ID or ARN used when `sse = "aws:kms"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms_key_id: Option<String>,
    /// Send native provider checksum headers on uploads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_upload_checksum: Option<bool>,
    /// Parallel prefix listing worker count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_prefix_concurrency: Option<usize>,
    /// Optional cross-process quota group name sharing 429 cooldowns and process slots
    /// across multiple remote aliases (defaults to remote name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_group: Option<String>,
    /// Optional opt-in cap on concurrent `rship` processes using this remote's quota group
    /// (`>= 1`; unset = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_processes: Option<usize>,
}

impl Default for S3RemoteConfig {
    fn default() -> Self {
        Self {
            provider: default_s3_provider(),
            bucket: None,
            prefix: None,
            region: None,
            endpoint: None,
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            env_auth: None,
            profile: None,
            force_path_style: None,
            copy_cutoff: None,
            upload_cutoff: None,
            chunk_size: None,
            directory_markers: Some(false),
            list_url_encode: None,
            requester_pays: None,
            list_version: None,
            list_chunk: None,
            strict_sigv4: None,
            payload_signing: None,
            pin_read_etag: None,
            storage_class: None,
            sse: None,
            kms_key_id: None,
            send_upload_checksum: None,
            list_prefix_concurrency: None,
            quota_group: None,
            max_concurrent_processes: None,
        }
    }
}

impl S3RemoteConfig {
    /// Copy cutoff in bytes.
    pub fn with_copy_cutoff(mut self, bytes: u64) -> Self {
        self.copy_cutoff = Some(bytes);
        self
    }
    /// Upload cutoff in bytes.
    pub fn with_upload_cutoff(mut self, bytes: u64) -> Self {
        self.upload_cutoff = Some(bytes);
        self
    }
    /// Chunk size in bytes.
    pub fn with_chunk_size(mut self, bytes: u64) -> Self {
        self.chunk_size = Some(bytes);
        self
    }
    /// Manage zero-byte directory markers.
    pub fn with_directory_markers(mut self, value: bool) -> Self {
        self.directory_markers = Some(value);
        self
    }
    /// Ask S3 for URL-encoded object keys.
    pub fn with_list_url_encode(mut self, value: bool) -> Self {
        self.list_url_encode = Some(value);
        self
    }

    /// Accept S3 requester charges for bucket requests.
    pub fn with_requester_pays(mut self, value: bool) -> Self {
        self.requester_pays = Some(value);
        self
    }

    /// S3 list API generation (1 or 2).
    pub fn with_list_version(mut self, value: u8) -> Self {
        self.list_version = Some(value);
        self
    }
    /// Maximum S3 keys per list page.
    pub fn with_list_chunk(mut self, value: u32) -> Self {
        self.list_chunk = Some(value);
        self
    }

    /// Create an S3-compatible remote configuration for `provider` (e.g. `"aws"`, `"r2"`, `"minio"`).
    pub fn new(provider: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            ..Self::default()
        }
    }

    /// Set the default S3 bucket name.
    pub fn with_bucket(mut self, bucket: impl Into<String>) -> Self {
        self.bucket = Some(bucket.into());
        self
    }

    /// Set the default object key prefix inside the bucket.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Set the S3 signing/endpoint region.
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = Some(region.into());
        self
    }

    /// Set a custom S3 endpoint URL (required for R2, MinIO, B2, etc.).
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Set the AWS Access Key ID.
    pub fn with_access_key_id(mut self, access_key_id: impl Into<String>) -> Self {
        self.access_key_id = Some(access_key_id.into());
        self
    }

    /// Set the AWS Secret Access Key (inline or `keyring://rship/...`).
    pub fn with_secret_access_key(mut self, secret_access_key: impl Into<String>) -> Self {
        self.secret_access_key = Some(secret_access_key.into());
        self
    }

    /// Set static `(access_key_id, secret_access_key)` credentials together.
    pub fn with_credentials(
        mut self,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
    ) -> Self {
        self.access_key_id = Some(access_key_id.into());
        self.secret_access_key = Some(secret_access_key.into());
        self
    }

    /// Set an optional AWS STS session token.
    pub fn with_session_token(mut self, session_token: impl Into<String>) -> Self {
        self.session_token = Some(session_token.into());
        self
    }

    /// Enable or disable dynamic AWS credential resolution (`env`, `~/.aws`, ECS, IMDSv2).
    pub fn with_env_auth(mut self, env_auth: bool) -> Self {
        self.env_auth = Some(env_auth);
        self
    }

    /// Select a named AWS profile from `~/.aws/credentials` / `~/.aws/config`.
    pub fn with_profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = Some(profile.into());
        self
    }

    /// Override path-style vs virtual-hosted-style bucket addressing.
    pub fn with_force_path_style(mut self, force_path_style: bool) -> Self {
        self.force_path_style = Some(force_path_style);
        self
    }

    /// Force strict SHA-256 payload signing even over HTTPS.
    pub fn with_strict_sigv4(mut self, strict: bool) -> Self {
        self.strict_sigv4 = Some(strict);
        self
    }

    /// Set payload signing mode (`"auto"`, `"unsigned"`, or `"strict_sha256"`).
    pub fn with_payload_signing(mut self, mode: impl Into<String>) -> Self {
        self.payload_signing = Some(mode.into());
        self
    }

    /// Control whether `If-Match: <etag>` is sent on source range reads.
    pub fn with_pin_read_etag(mut self, pin: bool) -> Self {
        self.pin_read_etag = Some(pin);
        self
    }

    /// Set the S3 storage class header (`x-amz-storage-class`).
    pub fn with_storage_class(mut self, storage_class: impl Into<String>) -> Self {
        self.storage_class = Some(storage_class.into());
        self
    }

    /// Set Server-Side Encryption mode (`"AES256"` or `"aws:kms"`).
    pub fn with_sse(mut self, sse: impl Into<String>) -> Self {
        self.sse = Some(sse.into());
        self
    }

    /// Set the AWS KMS key ID or ARN used when `sse = "aws:kms"`.
    pub fn with_kms_key_id(mut self, kms_key_id: impl Into<String>) -> Self {
        self.kms_key_id = Some(kms_key_id.into());
        self
    }

    /// Control whether native checksum headers are attached to uploads.
    pub fn with_send_upload_checksum(mut self, send: bool) -> Self {
        self.send_upload_checksum = Some(send);
        self
    }

    /// Set parallel prefix listing worker concurrency.
    pub fn with_list_prefix_concurrency(mut self, concurrency: usize) -> Self {
        self.list_prefix_concurrency = Some(concurrency);
        self
    }

    /// Set the cross-process quota group name sharing 429 cooldowns and process slots.
    pub fn with_quota_group(mut self, quota_group: impl Into<String>) -> Self {
        self.quota_group = Some(quota_group.into());
        self
    }

    /// Limit concurrent `rship` processes sharing this remote's quota group (`>= 1`).
    pub fn with_max_concurrent_processes(mut self, max_processes: usize) -> Self {
        self.max_concurrent_processes = Some(max_processes);
        self
    }
}

impl std::fmt::Debug for S3RemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3RemoteConfig")
            .field("provider", &self.provider)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("endpoint", &debug_url_opt(&self.endpoint))
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &debug_secret_opt(&self.secret_access_key),
            )
            .field("session_token", &debug_secret_opt(&self.session_token))
            .field("env_auth", &self.env_auth)
            .field("profile", &self.profile)
            .field("force_path_style", &self.force_path_style)
            .field("strict_sigv4", &self.strict_sigv4)
            .field("payload_signing", &self.payload_signing)
            .field("pin_read_etag", &self.pin_read_etag)
            .field("storage_class", &self.storage_class)
            .field("sse", &self.sse)
            .field("kms_key_id", &self.kms_key_id)
            .field("send_upload_checksum", &self.send_upload_checksum)
            .field("list_prefix_concurrency", &self.list_prefix_concurrency)
            .field("quota_group", &self.quota_group)
            .field("max_concurrent_processes", &self.max_concurrent_processes)
            .finish()
    }
}

fn default_s3_provider() -> String {
    "aws".to_string()
}

/// Declarative Microsoft OneDrive / SharePoint remote configuration.
#[must_use]
#[derive(Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct OnedriveRemoteConfig {
    /// Microsoft Entra ID Application (client) ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Optional OAuth client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Optional specific SharePoint/OneDrive `drive_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_id: Option<String>,
    /// Sovereign Microsoft Cloud region (`"global"`, `"us"`, `"de"`, `"cn"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// OneDrive drive flavor (`"personal"`, `"business"`, `"documentLibrary"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive_type: Option<String>,
    /// Resumable upload chunk size in bytes (must be a multiple of 320 KiB, up to 60 MiB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u64>,
    /// OAuth scopes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Custom Microsoft Graph API base URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    /// Custom OAuth authorization endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    /// Custom OAuth token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Optional static Bearer access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Optional cross-process quota group name sharing 429 cooldowns and process slots
    /// across multiple remote aliases (defaults to remote name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_group: Option<String>,
    /// Optional opt-in cap on concurrent `rship` processes using this remote's quota group
    /// (`>= 1`; unset = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_processes: Option<usize>,
    /// Accept Word, Excel and PowerPoint uploads that a business or SharePoint document
    /// library stores with different content (it writes library metadata into them). Such
    /// uploads are reported with a warning and their stored content is not verified.
    /// Not allowed with `drive_type = "personal"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_rewritten_office_uploads: Option<bool>,
}

impl OnedriveRemoteConfig {
    /// Create an empty OneDrive remote configuration ready for fluent customization.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the Microsoft Entra ID Application (client) ID.
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Set the OAuth client secret (inline or `keyring://rship/...`).
    pub fn with_client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// Target a specific SharePoint or OneDrive `drive_id`.
    pub fn with_drive_id(mut self, drive_id: impl Into<String>) -> Self {
        self.drive_id = Some(drive_id.into());
        self
    }

    /// Set the Microsoft Graph sovereign cloud region (`"global"`, `"us"`, `"de"`, `"cn"`).
    pub fn with_region(mut self, region: impl Into<String>) -> Self {
        self.region = Some(region.into());
        self
    }

    /// Set the OneDrive drive flavor (`"personal"`, `"business"`, `"documentLibrary"`).
    pub fn with_drive_type(mut self, drive_type: impl Into<String>) -> Self {
        self.drive_type = Some(drive_type.into());
        self
    }

    /// Set the resumable upload chunk size in bytes (320 KiB-aligned, max 60 MiB).
    pub fn with_chunk_size(mut self, chunk_size: u64) -> Self {
        self.chunk_size = Some(chunk_size);
        self
    }

    /// Set the OAuth scope string.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Override the Microsoft Graph API base URL.
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = Some(url.into());
        self
    }

    /// Override the OAuth authorization endpoint URL.
    pub fn with_auth_url(mut self, url: impl Into<String>) -> Self {
        self.auth_url = Some(url.into());
        self
    }

    /// Override the OAuth token endpoint URL.
    pub fn with_token_url(mut self, url: impl Into<String>) -> Self {
        self.token_url = Some(url.into());
        self
    }

    /// Set a static Bearer access token.
    pub fn with_access_token(mut self, token: impl Into<String>) -> Self {
        self.access_token = Some(token.into());
        self
    }

    /// Set the cross-process quota group name sharing 429 cooldowns and process slots.
    pub fn with_quota_group(mut self, quota_group: impl Into<String>) -> Self {
        self.quota_group = Some(quota_group.into());
        self
    }

    /// Limit concurrent `rship` processes sharing this remote's quota group (`>= 1`).
    pub fn with_max_concurrent_processes(mut self, max_processes: usize) -> Self {
        self.max_concurrent_processes = Some(max_processes);
        self
    }

    /// Accept Office uploads a business or SharePoint library stores with different
    /// content, leaving them unverified (see the field documentation).
    pub fn with_accept_rewritten_office_uploads(mut self, accept: bool) -> Self {
        self.accept_rewritten_office_uploads = Some(accept);
        self
    }
}

impl std::fmt::Debug for OnedriveRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnedriveRemoteConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &debug_secret_opt(&self.client_secret))
            .field("drive_id", &self.drive_id)
            .field("region", &self.region)
            .field("drive_type", &self.drive_type)
            .field("chunk_size", &self.chunk_size)
            .field("scope", &self.scope)
            .field("api_base_url", &debug_url_opt(&self.api_base_url))
            .field("auth_url", &debug_url_opt(&self.auth_url))
            .field("token_url", &debug_url_opt(&self.token_url))
            .field("access_token", &debug_secret_opt(&self.access_token))
            .field("quota_group", &self.quota_group)
            .field("max_concurrent_processes", &self.max_concurrent_processes)
            .field(
                "accept_rewritten_office_uploads",
                &self.accept_rewritten_office_uploads,
            )
            .finish()
    }
}

/// Declarative WebDAV remote configuration.
#[must_use]
#[derive(Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WebdavRemoteConfig {
    /// Base WebDAV endpoint URL.
    pub url: String,
    /// Optional server vendor profile (`nextcloud`, `owncloud`, `alist`, `synology`, `infinicloud`, `generic`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    /// Basic auth username.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Basic auth password (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Bearer token auth (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    /// External command configured in `rclone.conf` (`bearer_token_command`).
    /// Not executed automatically at runtime; requires explicit `bearer_token` or Basic auth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token_command: Option<String>,
    /// Custom HTTP headers `(name, value)` applied to all WebDAV requests
    /// (values may use `keyring://rship/...` pointers and are redacted in `Debug`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<(String, String)>,
    /// Nextcloud/ownCloud: size in bytes above which files are sent in chunks of that size, at
    /// most 100 MiB each. Zero disables chunked uploads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nextcloud_chunk_size: Option<u64>,
    /// Custom Nextcloud/OwnCloud chunked upload staging URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunked_upload_root: Option<String>,
    /// Optional cross-process quota group name sharing 429 cooldowns and process slots
    /// across multiple remote aliases (defaults to remote name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_group: Option<String>,
    /// Optional opt-in cap on concurrent `rship` processes using this remote's quota group
    /// (`>= 1`; unset = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_processes: Option<usize>,
}

impl WebdavRemoteConfig {
    /// Create a WebDAV remote configuration targeting `url`.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            ..Self::default()
        }
    }

    /// Nextcloud chunk size in bytes. Zero disables chunking.
    pub fn with_nextcloud_chunk_size(mut self, value: u64) -> Self {
        self.nextcloud_chunk_size = Some(value);
        self
    }

    /// Set the WebDAV server vendor profile (`nextcloud`, `owncloud`, `alist`, `synology`, `infinicloud`, `generic`).
    pub fn with_vendor(mut self, vendor: impl Into<String>) -> Self {
        self.vendor = Some(vendor.into());
        self
    }

    /// Set the HTTP Basic auth username.
    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Set the HTTP Basic auth password (inline or `keyring://rship/...`).
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Set HTTP Basic auth `(username, password)` together.
    pub fn with_basic_auth(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    /// Set HTTP Bearer token authentication (inline or `keyring://rship/...`).
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        self.bearer_token = Some(token.into());
        self
    }

    /// Record an external `bearer_token_command` (not executed automatically).
    pub fn with_bearer_token_command(mut self, cmd: impl Into<String>) -> Self {
        self.bearer_token_command = Some(cmd.into());
        self
    }

    /// Replace custom HTTP headers sent with every WebDAV request.
    pub fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.headers = headers;
        self
    }

    /// Append a custom HTTP header `(name, value)` to every WebDAV request.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Set a custom Nextcloud/OwnCloud chunked upload staging root URL.
    pub fn with_chunked_upload_root(mut self, root: impl Into<String>) -> Self {
        self.chunked_upload_root = Some(root.into());
        self
    }

    /// Set the cross-process quota group name sharing 429 cooldowns and process slots.
    pub fn with_quota_group(mut self, quota_group: impl Into<String>) -> Self {
        self.quota_group = Some(quota_group.into());
        self
    }

    /// Limit concurrent `rship` processes sharing this remote's quota group (`>= 1`).
    pub fn with_max_concurrent_processes(mut self, max_processes: usize) -> Self {
        self.max_concurrent_processes = Some(max_processes);
        self
    }
}

impl std::fmt::Debug for WebdavRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebdavRemoteConfig")
            .field("url", &redact_url_credentials(&self.url))
            .field("vendor", &self.vendor)
            .field("username", &self.username)
            .field("password", &debug_secret_opt(&self.password))
            .field("bearer_token", &debug_secret_opt(&self.bearer_token))
            .field(
                "bearer_token_command",
                &debug_secret_opt(&self.bearer_token_command),
            )
            .field("headers", &debug_secret_headers(&self.headers))
            .field(
                "chunked_upload_root",
                &debug_url_opt(&self.chunked_upload_root),
            )
            .field("quota_group", &self.quota_group)
            .field("max_concurrent_processes", &self.max_concurrent_processes)
            .finish()
    }
}

/// Declarative SSH/SFTP remote configuration.
#[must_use]
#[derive(Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SftpRemoteConfig {
    /// Make server-side copies as hard links, which share their data with the source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_is_hardlink: Option<bool>,
    /// Don't run checksum commands on the server over SSH. Unset means `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disable_hashcheck: Option<bool>,

    /// SSH server hostname or IP address.
    pub host: String,
    /// SSH TCP port (default: 22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// SSH login username.
    pub user: String,
    /// Optional remote root directory path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_path: Option<String>,
    /// Password authentication secret (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Path to SSH private key file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Inline SSH private key PEM material (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_pem: Option<String>,
    /// Passphrase for encrypted SSH private key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_passphrase: Option<String>,
    /// Host key verification policy (`accept-new`, `strict`, `insecure`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key_policy: Option<String>,
    /// Custom OpenSSH `known_hosts` file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_hosts_path: Option<PathBuf>,
}

impl SftpRemoteConfig {
    /// Allow shared-inode server copies.
    pub fn with_copy_is_hardlink(mut self, value: bool) -> Self {
        self.copy_is_hardlink = Some(value);
        self
    }
    /// Disable SSH checksum commands.
    pub fn with_disable_hashcheck(mut self, value: bool) -> Self {
        self.disable_hashcheck = Some(value);
        self
    }

    /// Create an SFTP remote configuration for `user@host`.
    pub fn new(host: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            user: user.into(),
            ..Self::default()
        }
    }

    /// Set the SSH TCP port (defaults to 22).
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Set the remote root directory path.
    pub fn with_root_path(mut self, root_path: impl Into<String>) -> Self {
        self.root_path = Some(root_path.into());
        self
    }

    /// Set SSH password authentication (inline or `keyring://rship/...`).
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Set the path to an SSH private key file.
    pub fn with_key_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.key_file = Some(path.into());
        self
    }

    /// Set inline SSH private key PEM material (inline or `keyring://rship/...`).
    pub fn with_key_pem(mut self, pem: impl Into<String>) -> Self {
        self.key_pem = Some(pem.into());
        self
    }

    /// Set the passphrase for an encrypted SSH private key.
    pub fn with_key_passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.key_passphrase = Some(passphrase.into());
        self
    }

    /// Set the SSH host key verification policy (`accept-new`, `strict`, `insecure`).
    pub fn with_host_key_policy(mut self, policy: impl Into<String>) -> Self {
        self.host_key_policy = Some(policy.into());
        self
    }

    /// Set a custom OpenSSH `known_hosts` file path.
    pub fn with_known_hosts_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.known_hosts_path = Some(path.into());
        self
    }
}

impl std::fmt::Debug for SftpRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpRemoteConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("root_path", &self.root_path)
            .field("password", &debug_secret_opt(&self.password))
            .field("key_file", &self.key_file)
            .field("key_pem", &debug_secret_opt(&self.key_pem))
            .field("key_passphrase", &debug_secret_opt(&self.key_passphrase))
            .field("host_key_policy", &self.host_key_policy)
            .field("known_hosts_path", &self.known_hosts_path)
            .finish()
    }
}

/// Declarative Dropbox v2 remote configuration.
#[must_use]
#[derive(Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DropboxRemoteConfig {
    /// Upload chunk size in bytes, a multiple of 4 MiB up to 148 MiB.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u64>,
    /// Dropbox session commit mode: `off` (default), `sync` or `async`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_mode: Option<String>,
    /// Maximum commits per Dropbox batch, up to 1000 (0 uses the default of the mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<usize>,
    /// Dropbox batch collection window in milliseconds, up to 60000 (0 uses the default of the
    /// mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_timeout_ms: Option<u64>,

    /// Dropbox App Key (`client_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Optional Dropbox App Secret (`client_secret`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Optional starting root path inside Dropbox.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_path: Option<String>,
    /// Optional Dropbox namespace ID / path-root override (`Dropbox-API-Path-Root`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_namespace: Option<String>,
    /// Optional Dropbox team member ID (`dbmid:...`) or email to impersonate (`Dropbox-API-Select-User`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impersonate: Option<String>,
    /// Whether to include/query shared folders (`--dropbox-shared-folders`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_folders: Option<bool>,
    /// Custom Dropbox RPC API base URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    /// Custom Dropbox Content API base URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base_url: Option<String>,
    /// Custom OAuth authorization endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    /// Custom OAuth token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Optional static Bearer access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Optional cross-process quota group name sharing 429 cooldowns and process slots
    /// across multiple remote aliases (defaults to remote name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_group: Option<String>,
    /// Optional opt-in cap on concurrent `rship` processes using this remote's quota group
    /// (`>= 1`; unset = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_processes: Option<usize>,
}

impl DropboxRemoteConfig {
    /// Chunk size in bytes.
    pub fn with_chunk_size(mut self, bytes: u64) -> Self {
        self.chunk_size = Some(bytes);
        self
    }
    /// Dropbox session commit mode (off or sync).
    pub fn with_batch_mode(mut self, value: String) -> Self {
        self.batch_mode = Some(value);
        self
    }
    /// Maximum commits per Dropbox batch.
    pub fn with_batch_size(mut self, value: usize) -> Self {
        self.batch_size = Some(value);
        self
    }
    /// Dropbox batch collection window in milliseconds.
    pub fn with_batch_timeout_ms(mut self, value: u64) -> Self {
        self.batch_timeout_ms = Some(value);
        self
    }

    /// Create an empty Dropbox remote configuration ready for fluent customization.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the Dropbox App Key (`client_id`).
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Set the Dropbox App Secret (`client_secret`, inline or `keyring://rship/...`).
    pub fn with_client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// Set the starting root path inside Dropbox.
    pub fn with_root_path(mut self, root_path: impl Into<String>) -> Self {
        self.root_path = Some(root_path.into());
        self
    }

    /// Set the Dropbox namespace ID / path-root override (`Dropbox-API-Path-Root`).
    pub fn with_root_namespace(mut self, root_namespace: impl Into<String>) -> Self {
        self.root_namespace = Some(root_namespace.into());
        self
    }

    /// Set the Dropbox team member ID (`dbmid:...`) or email to impersonate (`Dropbox-API-Select-User`).
    pub fn with_impersonate(mut self, impersonate: impl Into<String>) -> Self {
        self.impersonate = Some(impersonate.into());
        self
    }

    /// Enable or disable querying Dropbox shared folders.
    pub fn with_shared_folders(mut self, enabled: bool) -> Self {
        self.shared_folders = Some(enabled);
        self
    }

    /// Override the Dropbox RPC API base URL.
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = Some(url.into());
        self
    }

    /// Override the Dropbox Content API base URL.
    pub fn with_content_base_url(mut self, url: impl Into<String>) -> Self {
        self.content_base_url = Some(url.into());
        self
    }

    /// Override the OAuth authorization endpoint URL.
    pub fn with_auth_url(mut self, url: impl Into<String>) -> Self {
        self.auth_url = Some(url.into());
        self
    }

    /// Override the OAuth token endpoint URL.
    pub fn with_token_url(mut self, url: impl Into<String>) -> Self {
        self.token_url = Some(url.into());
        self
    }

    /// Set a static Bearer access token.
    pub fn with_access_token(mut self, token: impl Into<String>) -> Self {
        self.access_token = Some(token.into());
        self
    }

    /// Set the cross-process quota group name sharing 429 cooldowns and process slots.
    pub fn with_quota_group(mut self, quota_group: impl Into<String>) -> Self {
        self.quota_group = Some(quota_group.into());
        self
    }

    /// Limit concurrent `rship` processes sharing this remote's quota group (`>= 1`).
    pub fn with_max_concurrent_processes(mut self, max_processes: usize) -> Self {
        self.max_concurrent_processes = Some(max_processes);
        self
    }
}

impl std::fmt::Debug for DropboxRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DropboxRemoteConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &debug_secret_opt(&self.client_secret))
            .field("root_path", &self.root_path)
            .field("root_namespace", &self.root_namespace)
            .field("impersonate", &self.impersonate)
            .field("shared_folders", &self.shared_folders)
            .field("api_base_url", &debug_url_opt(&self.api_base_url))
            .field("content_base_url", &debug_url_opt(&self.content_base_url))
            .field("auth_url", &debug_url_opt(&self.auth_url))
            .field("token_url", &debug_url_opt(&self.token_url))
            .field("access_token", &debug_secret_opt(&self.access_token))
            .field("quota_group", &self.quota_group)
            .field("max_concurrent_processes", &self.max_concurrent_processes)
            .finish()
    }
}

/// Declarative Google Cloud Storage (GCS) JSON API remote configuration.
#[must_use]
#[derive(Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct GcsRemoteConfig {
    /// Manage zero-byte directory markers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory_markers: Option<bool>,

    /// Optional default GCS bucket name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    /// Optional object prefix within the bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Optional GCP project number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_number: Option<String>,
    /// Optional billing project ID sent as `userProject` for Requester Pays buckets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_project: Option<String>,
    /// Optional GCS storage class (`STANDARD`, `NEARLINE`, `COLDLINE`, `ARCHIVE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class: Option<String>,
    /// OAuth 2.0 client ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// OAuth 2.0 client secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// OAuth scope URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Path to a Google Service Account JSON key file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_account_file: Option<PathBuf>,
    /// Optional Domain-Wide Delegation user email.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impersonate: Option<String>,
    /// Resolve ambient GCP environment/metadata credentials (`env_auth` in `rclone.conf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_auth: Option<bool>,
    /// Access public buckets without authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymous: Option<bool>,
    /// Custom GCS root endpoint URL (derives JSON API & upload base URLs unless overridden).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Custom GCS JSON API base URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_base_url: Option<String>,
    /// Custom GCS upload API base URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_base_url: Option<String>,
    /// Custom OAuth authorization endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    /// Custom OAuth token endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// Optional static Bearer access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// Optional cross-process quota group name sharing 429 cooldowns and process slots
    /// across multiple remote aliases (defaults to remote name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_group: Option<String>,
    /// Optional opt-in cap on concurrent `rship` processes using this remote's quota group
    /// (`>= 1`; unset = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_processes: Option<usize>,
}

impl GcsRemoteConfig {
    /// Manage zero-byte directory markers.
    pub fn with_directory_markers(mut self, value: bool) -> Self {
        self.directory_markers = Some(value);
        self
    }

    /// Create an empty Google Cloud Storage remote configuration ready for fluent customization.
    pub fn new() -> Self {
        Self {
            directory_markers: Some(false),
            ..Self::default()
        }
    }

    /// Set the default GCS bucket name.
    pub fn with_bucket(mut self, bucket: impl Into<String>) -> Self {
        self.bucket = Some(bucket.into());
        self
    }

    /// Set the default object prefix inside the bucket.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Set the GCP project number.
    pub fn with_project_number(mut self, project_number: impl Into<String>) -> Self {
        self.project_number = Some(project_number.into());
        self
    }

    /// Set the billing project ID (`userProject`) for Requester Pays buckets.
    pub fn with_user_project(mut self, user_project: impl Into<String>) -> Self {
        self.user_project = Some(user_project.into());
        self
    }

    /// Set the default GCS storage class (`STANDARD`, `NEARLINE`, `COLDLINE`, `ARCHIVE`).
    pub fn with_storage_class(mut self, storage_class: impl Into<String>) -> Self {
        self.storage_class = Some(storage_class.into());
        self
    }

    /// Set the OAuth 2.0 client ID.
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Set the OAuth 2.0 client secret (inline or `keyring://rship/...`).
    pub fn with_client_secret(mut self, client_secret: impl Into<String>) -> Self {
        self.client_secret = Some(client_secret.into());
        self
    }

    /// Set the OAuth scope URL.
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Set the path to a Google Service Account JSON key file.
    pub fn with_service_account_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.service_account_file = Some(path.into());
        self
    }

    /// Set the Domain-Wide Delegation user email for Service Accounts.
    pub fn with_impersonate(mut self, email: impl Into<String>) -> Self {
        self.impersonate = Some(email.into());
        self
    }

    /// Enable or disable ambient GCP environment credential resolution (`env_auth`).
    pub fn with_env_auth(mut self, env_auth: bool) -> Self {
        self.env_auth = Some(env_auth);
        self
    }

    /// Enable or disable anonymous access for public GCS buckets.
    pub fn with_anonymous(mut self, anonymous: bool) -> Self {
        self.anonymous = Some(anonymous);
        self
    }

    /// Set a custom GCS root endpoint URL (derives API and upload base URLs unless overridden).
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Override the GCS JSON API base URL.
    pub fn with_api_base_url(mut self, url: impl Into<String>) -> Self {
        self.api_base_url = Some(url.into());
        self
    }

    /// Override the GCS upload API base URL.
    pub fn with_upload_base_url(mut self, url: impl Into<String>) -> Self {
        self.upload_base_url = Some(url.into());
        self
    }

    /// Override the OAuth authorization endpoint URL.
    pub fn with_auth_url(mut self, url: impl Into<String>) -> Self {
        self.auth_url = Some(url.into());
        self
    }

    /// Override the OAuth token endpoint URL.
    pub fn with_token_url(mut self, url: impl Into<String>) -> Self {
        self.token_url = Some(url.into());
        self
    }

    /// Set a static Bearer access token.
    pub fn with_access_token(mut self, token: impl Into<String>) -> Self {
        self.access_token = Some(token.into());
        self
    }

    /// Set the cross-process quota group name sharing 429 cooldowns and process slots.
    pub fn with_quota_group(mut self, quota_group: impl Into<String>) -> Self {
        self.quota_group = Some(quota_group.into());
        self
    }

    /// Limit concurrent `rship` processes sharing this remote's quota group (`>= 1`).
    pub fn with_max_concurrent_processes(mut self, max_processes: usize) -> Self {
        self.max_concurrent_processes = Some(max_processes);
        self
    }
}

impl std::fmt::Debug for GcsRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcsRemoteConfig")
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("project_number", &self.project_number)
            .field("user_project", &self.user_project)
            .field("storage_class", &self.storage_class)
            .field("client_id", &self.client_id)
            .field("client_secret", &debug_secret_opt(&self.client_secret))
            .field("scope", &self.scope)
            .field("service_account_file", &self.service_account_file)
            .field("impersonate", &self.impersonate)
            .field("env_auth", &self.env_auth)
            .field("anonymous", &self.anonymous)
            .field("endpoint", &debug_url_opt(&self.endpoint))
            .field("api_base_url", &debug_url_opt(&self.api_base_url))
            .field("upload_base_url", &debug_url_opt(&self.upload_base_url))
            .field("auth_url", &debug_url_opt(&self.auth_url))
            .field("token_url", &debug_url_opt(&self.token_url))
            .field("access_token", &debug_secret_opt(&self.access_token))
            .field("quota_group", &self.quota_group)
            .field("max_concurrent_processes", &self.max_concurrent_processes)
            .finish()
    }
}

/// Declarative Azure Blob Storage remote configuration.
#[must_use]
#[derive(Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AzureblobRemoteConfig {
    /// Smallest upload block in bytes, 256 KiB to 4000 MiB; also the block size of block copies.
    ///
    /// Files up to 1 GiB use blocks of at least 16 MiB, files up to 32 GiB at least 64 MiB and
    /// larger files at least 128 MiB, so only a larger value changes uploads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size: Option<u64>,
    /// Blobs of at least this many bytes are copied block by block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_cutoff: Option<u64>,
    /// Concurrent Azure block copy requests (1 to 32).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub copy_concurrency: Option<usize>,

    /// Azure storage account name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Optional default container name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
    /// Optional blob prefix within the container.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// Base64 Shared Key secret (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Pre-signed SAS URL or query token (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_url: Option<String>,
    /// Custom Azure Blob / Azurite endpoint URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Optional blob access tier (`Hot`, `Cool`, `Cold`, `Archive`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_tier: Option<String>,
    /// Access public containers anonymously.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anonymous: Option<bool>,
    /// Optional cross-process quota group name sharing 429 cooldowns and process slots
    /// across multiple remote aliases (defaults to remote name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_group: Option<String>,
    /// Optional opt-in cap on concurrent `rship` processes using this remote's quota group
    /// (`>= 1`; unset = unlimited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_processes: Option<usize>,
}

impl AzureblobRemoteConfig {
    /// Chunk size in bytes.
    pub fn with_chunk_size(mut self, bytes: u64) -> Self {
        self.chunk_size = Some(bytes);
        self
    }
    /// Threshold for block copies in bytes.
    pub fn with_copy_cutoff(mut self, value: u64) -> Self {
        self.copy_cutoff = Some(value);
        self
    }
    /// Concurrent Azure block copy requests.
    pub fn with_copy_concurrency(mut self, value: usize) -> Self {
        self.copy_concurrency = Some(value);
        self
    }

    /// Create an empty Azure Blob Storage remote configuration ready for fluent customization.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the Azure storage account name.
    pub fn with_account(mut self, account: impl Into<String>) -> Self {
        self.account = Some(account.into());
        self
    }

    /// Set the default Azure Blob container name.
    pub fn with_container(mut self, container: impl Into<String>) -> Self {
        self.container = Some(container.into());
        self
    }

    /// Set the default blob prefix inside the container.
    pub fn with_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.prefix = Some(prefix.into());
        self
    }

    /// Set the base64 Shared Key secret (inline or `keyring://rship/...`).
    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Set a pre-signed SAS URL or query token (inline or `keyring://rship/...`).
    pub fn with_sas_url(mut self, sas_url: impl Into<String>) -> Self {
        self.sas_url = Some(sas_url.into());
        self
    }

    /// Override the Azure Blob / Azurite endpoint URL.
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = Some(endpoint.into());
        self
    }

    /// Set the default blob access tier (`Hot`, `Cool`, `Cold`, `Archive`).
    pub fn with_access_tier(mut self, access_tier: impl Into<String>) -> Self {
        self.access_tier = Some(access_tier.into());
        self
    }

    /// Enable or disable anonymous access for public containers.
    pub fn with_anonymous(mut self, anonymous: bool) -> Self {
        self.anonymous = Some(anonymous);
        self
    }

    /// Set the cross-process quota group name sharing 429 cooldowns and process slots.
    pub fn with_quota_group(mut self, quota_group: impl Into<String>) -> Self {
        self.quota_group = Some(quota_group.into());
        self
    }

    /// Limit concurrent `rship` processes sharing this remote's quota group (`>= 1`).
    pub fn with_max_concurrent_processes(mut self, max_processes: usize) -> Self {
        self.max_concurrent_processes = Some(max_processes);
        self
    }
}

impl std::fmt::Debug for AzureblobRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AzureblobRemoteConfig")
            .field("account", &self.account)
            .field("container", &self.container)
            .field("prefix", &self.prefix)
            .field("key", &debug_secret_opt(&self.key))
            .field("sas_url", &debug_secret_opt(&self.sas_url))
            .field("endpoint", &debug_url_opt(&self.endpoint))
            .field("access_tier", &self.access_tier)
            .field("anonymous", &self.anonymous)
            .field("quota_group", &self.quota_group)
            .field("max_concurrent_processes", &self.max_concurrent_processes)
            .finish()
    }
}

/// Key-derivation record of a passphrase `crypt` vault: the random per-vault salt and the
/// Argon2id cost parameters the vault was created with.
///
/// Without this record the passphrase alone cannot reproduce the vault key, so back up the
/// remote's config entry. Parameters are read at open time, which lets later versions use
/// stronger defaults for new vaults without breaking existing ones.
///
/// A passphrase vault with no `kdf` record is a legacy rship 0.1 vault: it opens with the 0.1
/// derivation (a fixed salt shared by every such vault, or the optional `salt` string, and
/// 19 MiB / 2 passes / 1 lane) and emits a [`rship_core::notice::Notice::LegacyCryptKdf`].
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CryptKdfConfig {
    /// Key-derivation function. Only `"argon2id"` (Argon2 version 0x13) is supported.
    pub algorithm: String,
    /// Random per-vault salt as lowercase hex; at least 16 bytes. Not secret.
    pub salt: String,
    /// Argon2id memory cost in KiB.
    pub memory_kib: u32,
    /// Argon2id number of passes.
    pub iterations: u32,
    /// Argon2id number of lanes.
    pub parallelism: u32,
}

impl CryptKdfConfig {
    /// The only supported `algorithm` value.
    pub const ARGON2ID: &'static str = "argon2id";

    /// Describe an Argon2id derivation with an explicit hex `salt` and cost parameters.
    pub fn argon2id(
        salt_hex: impl Into<String>,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Self {
        Self {
            algorithm: Self::ARGON2ID.to_string(),
            salt: salt_hex.into(),
            memory_kib,
            iterations,
            parallelism,
        }
    }

    /// A new record for a new vault: a random 16-byte salt from the OS CSPRNG and the default
    /// Argon2id parameters (32 MiB, 3 passes, 1 lane; see `rship_crypto::Argon2idParams::DEFAULT`).
    ///
    /// # Errors
    ///
    /// Fails only if the operating system cannot supply random bytes.
    #[cfg(feature = "crypt")]
    pub fn generate() -> rship_core::Result<Self> {
        let p = rship_crypto::Argon2idParams::DEFAULT;
        Self::generate_with(p.memory_kib, p.iterations, p.parallelism)
    }

    /// A new record for a new vault with a random 16-byte salt and explicit Argon2id cost
    /// parameters (for vaults that want more than the default).
    ///
    /// # Errors
    ///
    /// Fails if the parameters are outside rship's accepted bounds or the operating system
    /// cannot supply random bytes.
    #[cfg(feature = "crypt")]
    pub fn generate_with(
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> rship_core::Result<Self> {
        rship_crypto::Argon2idParams {
            memory_kib,
            iterations,
            parallelism,
        }
        .validate()?;
        let salt = rship_crypto::generate_salt()?;
        Ok(Self::argon2id(
            hex_lower(&salt),
            memory_kib,
            iterations,
            parallelism,
        ))
    }
}

#[cfg(feature = "crypt")]
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Declarative STREAM OAE2 client-side encryption overlay remote configuration.
///
/// A passphrase vault needs its [`CryptKdfConfig`] record to open: create new vaults with
/// [`CryptRemoteConfig::with_kdf`] (for example `CryptKdfConfig::generate()?`) and store the
/// resulting config. A passphrase config without `kdf` opens as a legacy rship 0.1 vault.
#[must_use]
#[derive(Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CryptRemoteConfig {
    /// Underlying remote target, e.g. `my-s3:bucket/vault`, `gdrive:vault`, or `/local/vault`.
    pub remote: String,
    /// Passphrase for Argon2id key derivation (or `keyring://rship/...` pointer).
    /// Can also be supplied via the `RSHIP_CRYPT_PASSWORD` environment variable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Direct 64-character hex master key (or `keyring://rship/...` pointer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_hex: Option<String>,
    /// Legacy rship 0.1 salt string (at least 8 bytes), used only by passphrase vaults
    /// without a `kdf` record. New vaults record a random salt in `kdf` instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,
    /// Argon2id salt and parameters of a passphrase vault (see [`CryptKdfConfig`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<CryptKdfConfig>,
    /// Filename encryption mode: `"standard"` (default, deterministic base32 SIV) or `"off"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename_encryption: Option<String>,
}

impl CryptRemoteConfig {
    /// Create a STREAM OAE2 encryption overlay wrapping `remote` (e.g. `"my-s3:bucket/vault"`).
    pub fn new(remote: impl Into<String>) -> Self {
        Self {
            remote: remote.into(),
            ..Self::default()
        }
    }

    /// Set the Argon2id passphrase (inline or `keyring://rship/...`).
    ///
    /// Pair it with [`CryptRemoteConfig::with_kdf`] for a new vault; without a `kdf` record
    /// the passphrase opens a vault with the legacy rship 0.1 derivation.
    pub fn with_password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Set a direct 64-character hex master key (inline or `keyring://rship/...`).
    pub fn with_key_hex(mut self, key_hex: impl Into<String>) -> Self {
        self.key_hex = Some(key_hex.into());
        self
    }

    /// Set the legacy rship 0.1 salt string of an existing vault (at least 8 bytes).
    ///
    /// Only for opening vaults created by rship 0.1 with a custom salt; a too-short salt makes
    /// opening the remote fail. New vaults use [`CryptRemoteConfig::with_kdf`].
    pub fn with_salt(mut self, salt: impl Into<String>) -> Self {
        self.salt = Some(salt.into());
        self
    }

    /// Set the key-derivation record (random salt and Argon2id parameters) of a passphrase vault.
    pub fn with_kdf(mut self, kdf: CryptKdfConfig) -> Self {
        self.kdf = Some(kdf);
        self
    }

    /// Set the filename encryption mode (`"standard"` or `"off"`).
    pub fn with_filename_encryption(mut self, mode: impl Into<String>) -> Self {
        self.filename_encryption = Some(mode.into());
        self
    }
}

impl std::fmt::Debug for CryptRemoteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CryptRemoteConfig")
            .field("remote", &self.remote)
            .field("password", &debug_secret_opt(&self.password))
            .field("key_hex", &debug_secret_opt(&self.key_hex))
            .field("salt", &self.salt)
            .field("kdf", &self.kdf)
            .field("filename_encryption", &self.filename_encryption)
            .finish()
    }
}

/// Declarative local filesystem directory remote configuration.
#[must_use]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct LocalRemoteConfig {
    /// Root directory path on disk.
    pub root: PathBuf,
    /// Filename encoding mode: `"identity"` (default) or `"windows_safe"` (`WindowsSafe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
}

impl LocalRemoteConfig {
    /// Create a local filesystem remote configuration rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            encoding: None,
        }
    }

    /// Set the filename encoding mode (`"identity"` or `"windows_safe"`).
    pub fn with_encoding(mut self, encoding: impl Into<String>) -> Self {
        self.encoding = Some(encoding.into());
        self
    }
}

/// Tagged union of all supported declarative remote configurations.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum RemoteConfig {
    /// Local filesystem directory remote.
    Local(Box<LocalRemoteConfig>),
    /// Google Drive v3 remote.
    Gdrive(Box<GdriveRemoteConfig>),
    /// S3-compatible object storage remote.
    S3(Box<S3RemoteConfig>),
    /// Microsoft OneDrive / SharePoint remote.
    Onedrive(Box<OnedriveRemoteConfig>),
    /// WebDAV remote.
    Webdav(Box<WebdavRemoteConfig>),
    /// SSH/SFTP remote.
    Sftp(Box<SftpRemoteConfig>),
    /// Dropbox v2 remote.
    Dropbox(Box<DropboxRemoteConfig>),
    /// Google Cloud Storage remote.
    Gcs(Box<GcsRemoteConfig>),
    /// Azure Blob Storage remote.
    Azureblob(Box<AzureblobRemoteConfig>),
    /// Client-side STREAM OAE2 encryption overlay remote.
    Crypt(Box<CryptRemoteConfig>),
}

impl RemoteConfig {
    /// Construct a local filesystem remote rooted at `root`.
    pub fn local(root: impl Into<PathBuf>) -> Self {
        Self::Local(Box::new(LocalRemoteConfig::new(root)))
    }

    /// Construct a Google Drive remote from [`GdriveRemoteConfig`].
    pub fn gdrive(cfg: GdriveRemoteConfig) -> Self {
        Self::Gdrive(Box::new(cfg))
    }

    /// Construct an S3-compatible remote from [`S3RemoteConfig`].
    pub fn s3(cfg: S3RemoteConfig) -> Self {
        Self::S3(Box::new(cfg))
    }

    /// Construct a Microsoft OneDrive remote from [`OnedriveRemoteConfig`].
    pub fn onedrive(cfg: OnedriveRemoteConfig) -> Self {
        Self::Onedrive(Box::new(cfg))
    }

    /// Construct a WebDAV remote from [`WebdavRemoteConfig`].
    pub fn webdav(cfg: WebdavRemoteConfig) -> Self {
        Self::Webdav(Box::new(cfg))
    }

    /// Construct an SSH/SFTP remote from [`SftpRemoteConfig`].
    pub fn sftp(cfg: SftpRemoteConfig) -> Self {
        Self::Sftp(Box::new(cfg))
    }

    /// Construct a Dropbox remote from [`DropboxRemoteConfig`].
    pub fn dropbox(cfg: DropboxRemoteConfig) -> Self {
        Self::Dropbox(Box::new(cfg))
    }

    /// Construct a Google Cloud Storage remote from [`GcsRemoteConfig`].
    pub fn gcs(cfg: GcsRemoteConfig) -> Self {
        Self::Gcs(Box::new(cfg))
    }

    /// Construct an Azure Blob Storage remote from [`AzureblobRemoteConfig`].
    pub fn azureblob(cfg: AzureblobRemoteConfig) -> Self {
        Self::Azureblob(Box::new(cfg))
    }

    /// Construct a STREAM OAE2 encryption overlay remote from [`CryptRemoteConfig`].
    pub fn crypt(cfg: CryptRemoteConfig) -> Self {
        Self::Crypt(Box::new(cfg))
    }

    /// Canonical lowercase driver identifier string.
    pub fn kind_str(&self) -> &'static str {
        self.kind().as_str()
    }

    /// Strongly-typed backend driver kind.
    pub fn kind(&self) -> BackendKind {
        match self {
            Self::Local(_) => BackendKind::Local,
            Self::Gdrive(_) => BackendKind::Gdrive,
            Self::S3(_) => BackendKind::S3,
            Self::Onedrive(_) => BackendKind::Onedrive,
            Self::Webdav(_) => BackendKind::Webdav,
            Self::Sftp(_) => BackendKind::Sftp,
            Self::Dropbox(_) => BackendKind::Dropbox,
            Self::Gcs(_) => BackendKind::Gcs,
            Self::Azureblob(_) => BackendKind::Azureblob,
            Self::Crypt(_) => BackendKind::Crypt,
        }
    }

    /// Whether constructing this backend retains `ctx.buffer_pool` inside the returned
    /// `StorageBackend` instance.
    ///
    /// Kept as an exhaustive `match` (no `_` wildcard) so every future `RemoteConfig` variant
    /// or overlay must declare its pool-retention semantics at compile time:
    /// - `false`: safely shares `RshipClient`'s strong `backend_cache` even when a per-job
    ///   `pool_override` is passed (preserving L0 caches and in-process locks across `src`,
    ///   `dst`, and `--backup-dir`).
    /// - `true`: cached via `ephemeral_pool_backend_cache` (`Weak` keyed by `(key, pool_id)`)
    ///   when a `pool_override` is passed so ephemeral job pools are never retained across jobs.
    pub(crate) fn retains_buffer_pool(&self) -> bool {
        match self {
            Self::Crypt(_) => true,
            Self::Local(_)
            | Self::Gdrive(_)
            | Self::S3(_)
            | Self::Onedrive(_)
            | Self::Webdav(_)
            | Self::Sftp(_)
            | Self::Dropbox(_)
            | Self::Gcs(_)
            | Self::Azureblob(_) => false,
        }
    }

    /// Configured optional `quota_group` on HTTP remotes (`None` for non-HTTP remotes or default).
    pub fn configured_quota_group(&self) -> Option<&str> {
        match self {
            Self::Gdrive(c) => c.quota_group.as_deref(),
            Self::S3(c) => c.quota_group.as_deref(),
            Self::Onedrive(c) => c.quota_group.as_deref(),
            Self::Webdav(c) => c.quota_group.as_deref(),
            Self::Dropbox(c) => c.quota_group.as_deref(),
            Self::Gcs(c) => c.quota_group.as_deref(),
            Self::Azureblob(c) => c.quota_group.as_deref(),
            Self::Local(_) | Self::Sftp(_) | Self::Crypt(_) => None,
        }
    }

    /// Effective cross-process quota group name for `remote_name` (defaults to `remote_name`).
    pub fn effective_quota_group<'a>(&'a self, remote_name: &'a str) -> &'a str {
        self.configured_quota_group()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(remote_name)
    }

    /// Configured optional `max_concurrent_processes` limit on HTTP remotes (`None` = unlimited).
    pub fn max_concurrent_processes(&self) -> Option<usize> {
        match self {
            Self::Gdrive(c) => c.max_concurrent_processes,
            Self::S3(c) => c.max_concurrent_processes,
            Self::Onedrive(c) => c.max_concurrent_processes,
            Self::Webdav(c) => c.max_concurrent_processes,
            Self::Dropbox(c) => c.max_concurrent_processes,
            Self::Gcs(c) => c.max_concurrent_processes,
            Self::Azureblob(c) => c.max_concurrent_processes,
            Self::Local(_) | Self::Sftp(_) | Self::Crypt(_) => None,
        }
    }

    /// Validate cross-process coordination keys (`quota_group`, `max_concurrent_processes`).
    pub fn validate_coordination(&self, remote_name: &str) -> rship_core::Result<()> {
        validate_quota_coordination(
            remote_name,
            self.configured_quota_group(),
            self.max_concurrent_processes(),
        )
    }

    /// Visit every `(field_name, field_value)` secret slot on this remote configuration.
    ///
    /// Serves as the single source of truth for secret redaction, inline-secret counting,
    /// storage badges, and OS Keyring cleanup.
    pub fn visit_secrets(&self, mut f: impl FnMut(&'static str, &Option<String>)) {
        match self {
            Self::Local(_) => {}
            Self::Gdrive(g) => {
                f("client_secret", &g.client_secret);
                f("access_token", &g.access_token);
            }
            Self::S3(s) => {
                f("secret_access_key", &s.secret_access_key);
                f("session_token", &s.session_token);
            }
            Self::Onedrive(o) => {
                f("client_secret", &o.client_secret);
                f("access_token", &o.access_token);
            }
            Self::Webdav(w) => {
                f("password", &w.password);
                f("bearer_token", &w.bearer_token);
                f("bearer_token_command", &w.bearer_token_command);
            }
            Self::Sftp(s) => {
                f("password", &s.password);
                f("key_passphrase", &s.key_passphrase);
                f("key_pem", &s.key_pem);
            }
            Self::Dropbox(d) => {
                f("client_secret", &d.client_secret);
                f("access_token", &d.access_token);
            }
            Self::Gcs(g) => {
                f("client_secret", &g.client_secret);
                f("access_token", &g.access_token);
            }
            Self::Azureblob(a) => {
                f("key", &a.key);
                f("sas_url", &a.sas_url);
            }
            Self::Crypt(c) => {
                f("password", &c.password);
                f("key_hex", &c.key_hex);
            }
        }
    }

    /// Mutably visit every `(field_name, field_value)` secret slot on this remote configuration.
    pub fn visit_secrets_mut(&mut self, mut f: impl FnMut(&'static str, &mut Option<String>)) {
        match self {
            Self::Local(_) => {}
            Self::Gdrive(g) => {
                f("client_secret", &mut g.client_secret);
                f("access_token", &mut g.access_token);
            }
            Self::S3(s) => {
                f("secret_access_key", &mut s.secret_access_key);
                f("session_token", &mut s.session_token);
            }
            Self::Onedrive(o) => {
                f("client_secret", &mut o.client_secret);
                f("access_token", &mut o.access_token);
            }
            Self::Webdav(w) => {
                f("password", &mut w.password);
                f("bearer_token", &mut w.bearer_token);
                f("bearer_token_command", &mut w.bearer_token_command);
            }
            Self::Sftp(s) => {
                f("password", &mut s.password);
                f("key_passphrase", &mut s.key_passphrase);
                f("key_pem", &mut s.key_pem);
            }
            Self::Dropbox(d) => {
                f("client_secret", &mut d.client_secret);
                f("access_token", &mut d.access_token);
            }
            Self::Gcs(g) => {
                f("client_secret", &mut g.client_secret);
                f("access_token", &mut g.access_token);
            }
            Self::Azureblob(a) => {
                f("key", &mut a.key);
                f("sas_url", &mut a.sas_url);
            }
            Self::Crypt(c) => {
                f("password", &mut c.password);
                f("key_hex", &mut c.key_hex);
            }
        }
    }

    /// Mutably visit every URL-valued setting (endpoints, base URLs, OAuth URLs), which may
    /// embed `user:pass@` credentials or signed query parameters.
    pub fn visit_urls_mut(&mut self, mut f: impl FnMut(&mut String)) {
        let mut opt = |field: &mut Option<String>| {
            if let Some(v) = field.as_mut() {
                f(v);
            }
        };
        match self {
            Self::Local(_) | Self::Sftp(_) | Self::Crypt(_) => {}
            Self::Gdrive(g) => {
                opt(&mut g.api_base_url);
                opt(&mut g.upload_base_url);
                opt(&mut g.auth_url);
                opt(&mut g.token_url);
            }
            Self::S3(s) => opt(&mut s.endpoint),
            Self::Onedrive(o) => {
                opt(&mut o.api_base_url);
                opt(&mut o.auth_url);
                opt(&mut o.token_url);
            }
            Self::Webdav(w) => {
                f(&mut w.url);
                if let Some(v) = w.chunked_upload_root.as_mut() {
                    f(v);
                }
            }
            Self::Dropbox(d) => {
                opt(&mut d.api_base_url);
                opt(&mut d.content_base_url);
                opt(&mut d.auth_url);
                opt(&mut d.token_url);
            }
            Self::Gcs(g) => {
                opt(&mut g.endpoint);
                opt(&mut g.api_base_url);
                opt(&mut g.upload_base_url);
                opt(&mut g.auth_url);
                opt(&mut g.token_url);
            }
            Self::Azureblob(a) => opt(&mut a.endpoint),
        }
    }

    /// Mask all inline secrets in place (preserving safe `keyring://` references), including
    /// credentials embedded in URL-valued settings.
    pub fn redact_in_place(&mut self) {
        self.visit_secrets_mut(|_, field| redact_opt(field));
        self.visit_urls_mut(|url| *url = redact_url_credentials(url));
        if let Self::Webdav(w) = self {
            for (_, val) in &mut w.headers {
                if !is_keyring_ref(val) {
                    *val = REDACTED_SECRET.to_string();
                }
            }
        }
    }
}

impl From<LocalRemoteConfig> for RemoteConfig {
    fn from(cfg: LocalRemoteConfig) -> Self {
        Self::Local(Box::new(cfg))
    }
}

impl From<GdriveRemoteConfig> for RemoteConfig {
    fn from(cfg: GdriveRemoteConfig) -> Self {
        Self::gdrive(cfg)
    }
}

impl From<S3RemoteConfig> for RemoteConfig {
    fn from(cfg: S3RemoteConfig) -> Self {
        Self::s3(cfg)
    }
}

impl From<OnedriveRemoteConfig> for RemoteConfig {
    fn from(cfg: OnedriveRemoteConfig) -> Self {
        Self::onedrive(cfg)
    }
}

impl From<WebdavRemoteConfig> for RemoteConfig {
    fn from(cfg: WebdavRemoteConfig) -> Self {
        Self::webdav(cfg)
    }
}

impl From<SftpRemoteConfig> for RemoteConfig {
    fn from(cfg: SftpRemoteConfig) -> Self {
        Self::sftp(cfg)
    }
}

impl From<DropboxRemoteConfig> for RemoteConfig {
    fn from(cfg: DropboxRemoteConfig) -> Self {
        Self::dropbox(cfg)
    }
}

impl From<GcsRemoteConfig> for RemoteConfig {
    fn from(cfg: GcsRemoteConfig) -> Self {
        Self::gcs(cfg)
    }
}

impl From<AzureblobRemoteConfig> for RemoteConfig {
    fn from(cfg: AzureblobRemoteConfig) -> Self {
        Self::azureblob(cfg)
    }
}

impl From<CryptRemoteConfig> for RemoteConfig {
    fn from(cfg: CryptRemoteConfig) -> Self {
        Self::crypt(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use std::collections::BTreeMap;

    #[test]
    fn legacy_toml_without_new_fields_deserializes_and_omits_empty_defaults() {
        let legacy_toml = r#"
[remotes.loc]
type = "local"
root = "/var/backups"

[remotes.gd]
type = "gdrive"
client_id = "cid"

[remotes.od]
type = "onedrive"
client_id = "od-cid"

[remotes.dav]
type = "webdav"
url = "https://dav.example.com"

[remotes.sf]
type = "sftp"
host = "sftp.example.com"
user = "alice"

[remotes.dbx]
type = "dropbox"
client_id = "dbx-cid"

[remotes.gcs]
type = "gcs"
bucket = "my-gcs"
"#;
        let parsed: AppConfig = toml::from_str(legacy_toml).expect("legacy TOML must deserialize");

        match parsed.remotes.get("loc") {
            Some(RemoteConfig::Local(l)) => {
                assert_eq!(l.root, PathBuf::from("/var/backups"));
                assert_eq!(l.encoding, None);
            }
            other => panic!("expected Local, got {other:?}"),
        }
        match parsed.remotes.get("gd") {
            Some(RemoteConfig::Gdrive(g)) => {
                assert_eq!(g.use_trash, None);
                assert_eq!(g.shared_with_me, None);
                assert_eq!(g.trashed_only, None);
            }
            other => panic!("expected Gdrive, got {other:?}"),
        }
        match parsed.remotes.get("od") {
            Some(RemoteConfig::Onedrive(o)) => {
                assert_eq!(o.region, None);
                assert_eq!(o.drive_type, None);
                assert_eq!(o.chunk_size, None);
            }
            other => panic!("expected Onedrive, got {other:?}"),
        }
        match parsed.remotes.get("dav") {
            Some(RemoteConfig::Webdav(w)) => {
                assert!(w.headers.is_empty());
                assert_eq!(w.bearer_token_command, None);
            }
            other => panic!("expected Webdav, got {other:?}"),
        }
        match parsed.remotes.get("sf") {
            Some(RemoteConfig::Sftp(s)) => {
                assert_eq!(s.key_pem, None);
            }
            other => panic!("expected Sftp, got {other:?}"),
        }
        match parsed.remotes.get("dbx") {
            Some(RemoteConfig::Dropbox(d)) => {
                assert_eq!(d.root_namespace, None);
                assert_eq!(d.impersonate, None);
                assert_eq!(d.shared_folders, None);
            }
            other => panic!("expected Dropbox, got {other:?}"),
        }
        match parsed.remotes.get("gcs") {
            Some(RemoteConfig::Gcs(g)) => {
                assert_eq!(g.endpoint, None);
                assert_eq!(g.user_project, None);
                assert_eq!(g.env_auth, None);
            }
            other => panic!("expected Gcs, got {other:?}"),
        }

        let serialized = toml::to_string(&parsed).unwrap();
        assert!(!serialized.contains("encoding"));
        assert!(!serialized.contains("shared_with_me"));
        assert!(!serialized.contains("headers"));
        assert!(!serialized.contains("bearer_token_command"));
        assert!(!serialized.contains("key_pem"));
        assert!(!serialized.contains("user_project"));
    }

    /// Credentials embedded in URL-valued fields (`https://user:pass@host/...`) must be
    /// masked by `Debug` and by `AppConfig::redacted` (what `rship config show` prints).
    #[test]
    fn url_userinfo_is_redacted_in_debug_and_config_show() {
        let webdav = WebdavRemoteConfig::new(
            "https://alice:dav-pass-123@cloud.example.com/remote.php/dav/files/alice",
        )
        .with_chunked_upload_root("https://alice:dav-pass-123@cloud.example.com/uploads");
        let s3 = S3RemoteConfig::new("minio")
            .with_endpoint("https://AKIAX:s3-pass-456@minio.local:9000");
        let mut gcs = GcsRemoteConfig::new();
        gcs.endpoint = Some("http://u:gcs-pass-789@127.0.0.1:4443".into());
        gcs.token_url = Some("https://u:tok-pass-000@oauth.example.com/token".into());
        let mut az = AzureblobRemoteConfig::new();
        az.endpoint = Some("https://acct:az-pass-321@acct.blob.example.com".into());
        let mut gd = GdriveRemoteConfig::new();
        gd.auth_url = Some("https://u:gd-pass-654@accounts.example.com/auth".into());

        let cfg = crate::config::AppConfig::new()
            .with_remote("dav", webdav)
            .with_remote("s3", s3)
            .with_remote("gcs", RemoteConfig::Gcs(Box::new(gcs)))
            .with_remote("az", RemoteConfig::Azureblob(Box::new(az)))
            .with_remote("gd", RemoteConfig::Gdrive(Box::new(gd)));
        let secrets = [
            "dav-pass-123",
            "s3-pass-456",
            "gcs-pass-789",
            "tok-pass-000",
            "az-pass-321",
            "gd-pass-654",
        ];
        let debug = format!("{cfg:?}");
        let shown = toml::to_string_pretty(&cfg.redacted()).unwrap();
        for secret in secrets {
            assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
            assert!(
                !shown.contains(secret),
                "config show leaked {secret}: {shown}"
            );
        }
        // Hosts stay visible so the output remains useful.
        assert!(shown.contains("cloud.example.com"), "{shown}");
        assert!(shown.contains("minio.local:9000"), "{shown}");
        assert!(debug.contains("cloud.example.com"), "{debug}");
        // `--show-secrets` (no redaction) still round-trips the real value.
        assert!(
            toml::to_string_pretty(&cfg)
                .unwrap()
                .contains("dav-pass-123")
        );
    }

    #[test]
    fn local_remote_config_encoding_roundtrips_and_converts() {
        let cfg = LocalRemoteConfig::new("/tmp/root").with_encoding("windows_safe");
        let app = AppConfig::new().with_remote("loc", cfg);
        let toml_str = toml::to_string(&app).unwrap();
        assert!(toml_str.contains("encoding = \"windows_safe\""));

        let decoded: AppConfig = toml::from_str(&toml_str).unwrap();
        match decoded.remotes.get("loc") {
            Some(RemoteConfig::Local(l)) => {
                assert_eq!(l.root, PathBuf::from("/tmp/root"));
                assert_eq!(l.encoding.as_deref(), Some("windows_safe"));
            }
            other => panic!("expected Local, got {other:?}"),
        }
    }

    #[test]
    fn builders_populate_new_fields_and_debug_visit_redact_handle_secrets() {
        let gd = GdriveRemoteConfig::new()
            .with_shared_with_me(true)
            .with_trashed_only(true);
        assert_eq!(gd.shared_with_me, Some(true));
        assert_eq!(gd.trashed_only, Some(true));

        let od = OnedriveRemoteConfig::new()
            .with_region("cn")
            .with_drive_type("business")
            .with_chunk_size(5 * 1024 * 1024);
        assert_eq!(od.region.as_deref(), Some("cn"));
        assert_eq!(od.drive_type.as_deref(), Some("business"));
        assert_eq!(od.chunk_size, Some(5 * 1024 * 1024));

        let dbx = DropboxRemoteConfig::new()
            .with_root_namespace("ns:42")
            .with_impersonate("dbmid:u1")
            .with_shared_folders(true);
        assert_eq!(dbx.root_namespace.as_deref(), Some("ns:42"));
        assert_eq!(dbx.impersonate.as_deref(), Some("dbmid:u1"));
        assert_eq!(dbx.shared_folders, Some(true));

        let gcs = GcsRemoteConfig::new()
            .with_endpoint("http://127.0.0.1:4443")
            .with_user_project("pay-proj")
            .with_env_auth(true);
        assert_eq!(gcs.endpoint.as_deref(), Some("http://127.0.0.1:4443"));
        assert_eq!(gcs.user_project.as_deref(), Some("pay-proj"));
        assert_eq!(gcs.env_auth, Some(true));

        let mut dav_rcfg: RemoteConfig = WebdavRemoteConfig::new("https://dav.example.com")
            .with_header("X-Secret-Header", "inline-header-secret")
            .with_header("X-Keyring-Header", "keyring://rship/dav.hdr")
            .with_bearer_token_command("secret-cmd --token")
            .into();
        let mut sftp_rcfg: RemoteConfig = SftpRemoteConfig::new("host", "alice")
            .with_key_pem("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_BODY")
            .into();

        // Debug must redact inline secrets/header values/commands while keeping keyring refs & header names.
        let dav_dbg = format!("{dav_rcfg:?}");
        assert!(dav_dbg.contains("X-Secret-Header"));
        assert!(!dav_dbg.contains("inline-header-secret"));
        assert!(dav_dbg.contains("keyring://rship/dav.hdr"));
        assert!(!dav_dbg.contains("secret-cmd"));
        assert!(dav_dbg.contains(REDACTED_SECRET));

        let sftp_dbg = format!("{sftp_rcfg:?}");
        assert!(!sftp_dbg.contains("SECRET_KEY_BODY"));
        assert!(sftp_dbg.contains(REDACTED_SECRET));

        // visit_secrets must yield bearer_token_command and key_pem.
        let mut dav_slots = BTreeMap::new();
        dav_rcfg.visit_secrets(|k, v| {
            dav_slots.insert(k, v.clone());
        });
        assert_eq!(
            dav_slots
                .get("bearer_token_command")
                .and_then(|v| v.as_deref()),
            Some("secret-cmd --token")
        );

        let mut sftp_slots = BTreeMap::new();
        sftp_rcfg.visit_secrets(|k, v| {
            sftp_slots.insert(k, v.clone());
        });
        assert_eq!(
            sftp_slots.get("key_pem").and_then(|v| v.as_deref()),
            Some("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_BODY")
        );

        // visit_secrets_mut & redact_in_place must mask inline values and preserve keyring refs.
        dav_rcfg.redact_in_place();
        match &dav_rcfg {
            RemoteConfig::Webdav(w) => {
                assert_eq!(w.bearer_token_command.as_deref(), Some(REDACTED_SECRET));
                assert_eq!(
                    w.headers,
                    vec![
                        ("X-Secret-Header".to_string(), REDACTED_SECRET.to_string()),
                        (
                            "X-Keyring-Header".to_string(),
                            "keyring://rship/dav.hdr".to_string()
                        ),
                    ]
                );
            }
            other => panic!("expected Webdav, got {other:?}"),
        }

        sftp_rcfg.redact_in_place();
        match &sftp_rcfg {
            RemoteConfig::Sftp(s) => {
                assert_eq!(s.key_pem.as_deref(), Some(REDACTED_SECRET));
            }
            other => panic!("expected Sftp, got {other:?}"),
        }
    }

    #[test]
    fn phase2_metadata_cache_mode_serde_and_gdrive_tuning_validation() {
        use rship_core::ErrorKind;
        use rship_core::state::MetadataCacheMode;
        use std::time::Duration;

        // 1. MetadataCacheMode custom Deserialize accepts any case + `none` alias in JSON & TOML;
        //    Serialize always stays lowercase.
        for (raw, expected, canonical) in [
            ("auto", MetadataCacheMode::Auto, "auto"),
            ("AUTO", MetadataCacheMode::Auto, "auto"),
            ("Auto", MetadataCacheMode::Auto, "auto"),
            ("SpArSe", MetadataCacheMode::Sparse, "sparse"),
            ("FULL", MetadataCacheMode::Full, "full"),
            ("Off", MetadataCacheMode::Off, "off"),
            ("none", MetadataCacheMode::Off, "off"),
            ("NONE", MetadataCacheMode::Off, "off"),
        ] {
            let json_in = format!("\"{raw}\"");
            let from_json: MetadataCacheMode = serde_json::from_str(&json_in).unwrap();
            assert_eq!(from_json, expected);
            assert_eq!(
                serde_json::to_string(&from_json).unwrap(),
                format!("\"{canonical}\"")
            );

            let toml_in = format!(
                "[remotes.gd]\ntype = \"gdrive\"\nmetadata_cache = \"{raw}\"\naccess_token = \"t\"\n"
            );
            let app: AppConfig = toml::from_str(&toml_in).unwrap();
            let RemoteConfig::Gdrive(g) = app.remotes.get("gd").unwrap() else {
                panic!("expected gdrive");
            };
            assert_eq!(g.metadata_cache, Some(expected));
            let toml_out = toml::to_string(&app).unwrap();
            assert!(
                toml_out.contains(&format!("metadata_cache = \"{canonical}\"")),
                "expected lowercase serialization `{canonical}`, got:\n{toml_out}"
            );
        }

        // Unknown metadata_cache value must fail deserialization in both JSON and TOML.
        assert!(serde_json::from_str::<MetadataCacheMode>("\"invalid\"").is_err());
        assert!(
            toml::from_str::<AppConfig>(
                "[remotes.gd]\ntype = \"gdrive\"\nmetadata_cache = \"bogus\"\n"
            )
            .is_err()
        );

        // 2. Parse & roundtrip the 4 new gdrive tuning keys.
        let toml_cfg = r#"
[remotes.gd]
type = "gdrive"
metadata_cache = "AUTO"
max_inventory_nodes = 250000
overflow_cooldown = "12h"
sync_changes_mem_cap = 10000
l1_validation_ttl = "0s"
access_token = "tok"
"#;
        let app: AppConfig = toml::from_str(toml_cfg).unwrap();
        let RemoteConfig::Gdrive(g) = app.remotes.get("gd").unwrap() else {
            panic!("expected gdrive");
        };
        assert_eq!(g.metadata_cache, Some(MetadataCacheMode::Auto));
        assert_eq!(g.max_inventory_nodes, Some(250_000));
        assert_eq!(g.overflow_cooldown.as_deref(), Some("12h"));
        assert_eq!(g.sync_changes_mem_cap, Some(10_000));
        assert_eq!(g.l1_validation_ttl.as_deref(), Some("0s"));
        g.validate("gd").unwrap();
        assert_eq!(
            g.parse_overflow_cooldown_secs("gd").unwrap(),
            Some(12 * 3600)
        );
        assert_eq!(
            g.parse_l1_validation_ttl("gd").unwrap(),
            Some(Duration::ZERO)
        );

        let seven_days = GdriveRemoteConfig::new()
            .with_overflow_cooldown("7d")
            .with_l1_validation_ttl("90s")
            .with_max_inventory_nodes(100)
            .with_sync_changes_mem_cap(50);
        seven_days.validate("gd2").unwrap();
        assert_eq!(
            seven_days.parse_overflow_cooldown_secs("gd2").unwrap(),
            Some(7 * 86_400)
        );
        assert_eq!(
            seven_days.parse_l1_validation_ttl("gd2").unwrap(),
            Some(Duration::from_secs(90))
        );

        // 3. Invalid values must fail with ErrorKind::Config and clear messages.
        let bad_cases = [
            GdriveRemoteConfig::new().with_max_inventory_nodes(0),
            GdriveRemoteConfig::new().with_sync_changes_mem_cap(0),
            GdriveRemoteConfig::new().with_overflow_cooldown(""),
            GdriveRemoteConfig::new().with_overflow_cooldown("-7d"),
            GdriveRemoteConfig::new().with_overflow_cooldown("7q"),
            GdriveRemoteConfig::new().with_overflow_cooldown("500ms"),
            GdriveRemoteConfig::new().with_l1_validation_ttl(""),
            GdriveRemoteConfig::new().with_l1_validation_ttl("-10s"),
            GdriveRemoteConfig::new().with_l1_validation_ttl("bogus"),
        ];
        for bad in bad_cases {
            let err = bad
                .validate("gd_bad")
                .expect_err("invalid gdrive tuning config must fail validation");
            assert_eq!(err.kind, ErrorKind::Config, "unexpected error kind: {err}");
        }
    }
}
