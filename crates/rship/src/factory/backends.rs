//! Builds one kind of backend each from its remote configuration.

use super::*;

#[cfg(feature = "local")]
pub(super) fn parse_local_encoding(
    remote_name: &str,
    raw: Option<&str>,
) -> Result<rship_core::encoding::EncodingMode> {
    use rship_core::encoding::EncodingMode;
    match raw.map(str::trim).unwrap_or("") {
        "" => Ok(EncodingMode::Identity),
        s => match s.to_ascii_lowercase().as_str() {
            "identity" | "none" | "raw" => Ok(EncodingMode::Identity),
            "windows_safe" | "windows-safe" | "windowssafe" | "windows" => {
                Ok(EncodingMode::WindowsSafe)
            }
            other => Err(Error::config(format!(
                "unknown local encoding `{other}` for remote `{remote_name}` (expected: identity, windows_safe)"
            ))),
        },
    }
}

#[cfg(feature = "local")]
pub(super) fn build_local(
    ctx: &ResolveContext<'_>,
    remote_name: &str,
    lcfg: &crate::config::LocalRemoteConfig,
) -> Result<rship_backends::local::LocalBackend> {
    let encoding = parse_local_encoding(remote_name, lcfg.encoding.as_deref())?;
    Ok(
        rship_backends::local::LocalBackend::new(remote_name, &lcfg.root)?
            .with_follow_symlinks(ctx.runtime_options.copy_links)
            .with_fsync_mode(ctx.runtime_options.fsync_mode)
            .with_encoding(encoding),
    )
}

#[cfg(feature = "gdrive")]
pub(super) fn build_gdrive(
    ctx: &ResolveContext<'_>,
    remote: &str,
    rcfg: &crate::config::GdriveRemoteConfig,
) -> Result<rship_backends::gdrive::GdriveBackend> {
    use crate::secrets::{resolve_opt_secret, resolve_secret};
    use rship_backends::gdrive::{
        AuthProvider, GdriveBackend, GdriveConfig, OAuth2AuthProvider, ServiceAccountAuthProvider,
        ServiceAccountKey, StaticBearerAuth,
    };

    let transport = ctx.require_transport("gdrive")?;
    let mut cfg = GdriveConfig::new(remote);
    if let Some(v) = &rcfg.api_base_url {
        cfg.api_base_url = v.clone();
    }
    if let Some(v) = &rcfg.upload_base_url {
        cfg.upload_base_url = v.clone();
    }
    if let Some(v) = &rcfg.token_url {
        cfg.token_url = v.clone();
    }
    if let Some(v) = &rcfg.auth_url {
        cfg.auth_url = v.clone();
    }
    if let Some(v) = &rcfg.root_folder_id {
        cfg.root_folder_id = v.clone();
    }
    cfg.shared_drive_id = rcfg.shared_drive_id.clone();
    if let Some(v) = &rcfg.scope
        && !v.trim().is_empty()
    {
        cfg.scope = rship_backends::gdrive::resolve_gdrive_scope(v);
    }
    cfg.use_trash_on_delete = rcfg.use_trash.unwrap_or(true);
    cfg.shared_with_me = rcfg.shared_with_me.unwrap_or(false);
    cfg.trashed_only = rcfg.trashed_only.unwrap_or(false);
    if let Some(value) = rcfg.upload_cutoff {
        cfg.single_shot_max_bytes = value;
    }
    if let Some(value) = rcfg.chunk_size {
        cfg.default_chunk_size = value;
    }
    if let Some(value) = &rcfg.skip_gdocs {
        cfg.skip_gdocs = *value;
    }
    if let Some(value) = &rcfg.export_formats {
        cfg.export_formats = value.clone();
    }

    let resolved_cache = resolve_gdrive_metadata_cache(
        ctx.allow_changes_feed,
        ctx.runtime_options.metadata_cache,
        rcfg.metadata_cache,
        rcfg.use_changes_feed,
        ctx.inventory.is_some(),
    );
    cfg = cfg.with_metadata_cache(resolved_cache);
    rcfg.validate(remote)?;
    if let Some(max_nodes) = rcfg.max_inventory_nodes {
        cfg = cfg.with_max_inventory_nodes(max_nodes);
    }
    if let Some(cooldown_secs) = rcfg.parse_overflow_cooldown_secs(remote)? {
        cfg = cfg.with_overflow_cooldown_secs(cooldown_secs);
    }
    if let Some(mem_cap) = rcfg.sync_changes_mem_cap {
        cfg = cfg.with_sync_changes_mem_cap(mem_cap);
    }
    if let Some(ttl) = rcfg.parse_l1_validation_ttl(remote)? {
        cfg = cfg.with_l1_validation_ttl(ttl);
    }
    if let Some(v) = rcfg.write_qps {
        cfg.write_qps = Some(v);
    }
    cfg.stop_on_upload_limit = ctx.runtime_options.gdrive_stop_on_upload_limit
        || rcfg.stop_on_upload_limit.unwrap_or(false);
    if let Some(retries) = ctx
        .runtime_options
        .gdrive_low_level_retries
        .or(rcfg.max_retries)
    {
        cfg.max_retries = retries;
    }
    cfg.quota_group = rcfg
        .quota_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let clock = ctx.clock_arc();
    let auth: Arc<dyn AuthProvider> = if let Some(sa_json) = ctx.in_memory_sa_json(remote) {
        let sa_key = ServiceAccountKey::from_json_str(sa_json)?;
        Arc::new(ServiceAccountAuthProvider::new(
            sa_key,
            cfg.scope.clone(),
            rcfg.impersonate.clone(),
            rcfg.token_url.clone(),
            transport.clone(),
            clock.clone(),
        )?)
    } else if let Some(sa_path) = &rcfg.service_account_file {
        let sa_key = ServiceAccountKey::from_file(sa_path)?;
        Arc::new(ServiceAccountAuthProvider::new(
            sa_key,
            cfg.scope.clone(),
            rcfg.impersonate.clone(),
            rcfg.token_url.clone(),
            transport.clone(),
            clock.clone(),
        )?)
    } else if let Some(tok_raw) = &rcfg.access_token
        && rcfg.client_id.is_none()
    {
        Arc::new(StaticBearerAuth::new(remote, resolve_secret(tok_raw)?))
    } else {
        let client_id = rcfg.client_id.clone().ok_or_else(|| {
            Error::permission_denied(format!(
                "gdrive remote `{remote}` is missing `client_id` (configure via OAuth2 or service account)"
            ))
        })?;
        let client_secret = resolve_opt_secret(rcfg.client_secret.as_deref())?.unwrap_or_default();
        let store = ctx.token_store_for(remote, ctx.paths.token_file_for(remote));
        Arc::new(OAuth2AuthProvider::new(
            remote,
            client_id,
            client_secret,
            cfg.token_url.clone(),
            transport.clone(),
            store,
            clock.clone(),
        )?)
    };

    let scope_locker: Arc<dyn ScopeLocker> = if let Some(locker) = ctx.scope_locker.clone() {
        locker
    } else {
        #[cfg(feature = "sqlite")]
        {
            Arc::new(
                rship_state::FileScopeLocker::new(&ctx.paths.state_dir).with_clock(clock.clone()),
            )
        }
        #[cfg(not(feature = "sqlite"))]
        {
            Arc::new(rship_core::state::InProcessScopeLocker::new())
        }
    };

    Ok(GdriveBackend::new(
        cfg,
        transport.clone(),
        auth,
        ctx.inventory.clone(),
        Some(scope_locker),
        Some(clock),
    ))
}

/// Probe connectivity and credentials for a configured remote that has no default bucket or
/// container (e.g. an S3 remote imported from `rclone.conf` with `bucket = None`).
///
/// Returns `Ok(Some(endpoint_identity))` when a service-level probe (such as S3 `ListBuckets`)
/// succeeded, or `Ok(None)` when standard [`resolve_backend`] should be used instead.
#[allow(unused_variables)]
pub async fn probe_bucketless_remote(
    remote_name: &str,
    cfg: &RemoteConfig,
    ctx: &ResolveContext<'_>,
) -> Result<Option<String>> {
    cfg.validate_coordination(remote_name)?;
    let cfg = &usable_config(remote_name, cfg);
    match cfg {
        #[cfg(feature = "s3")]
        RemoteConfig::S3(scfg) if scfg.bucket.as_deref().is_none_or(|b| b.trim().is_empty()) => {
            let transport = ctx.require_transport("s3")?;
            let s3_cfg = build_s3_config(remote_name, scfg, "")?;
            let ep = rship_backends::s3::S3Backend::probe_service(
                &s3_cfg,
                transport,
                Some(ctx.clock_arc()),
            )
            .await?;
            Ok(Some(ep))
        }
        _ => Ok(None),
    }
}

#[cfg(feature = "s3")]
pub(super) fn build_s3_config(
    remote: &str,
    rcfg: &crate::config::S3RemoteConfig,
    bucket: &str,
) -> Result<rship_backends::s3::S3Config> {
    use crate::secrets::{resolve_opt_secret, resolve_secret};
    use rship_backends::s3::{
        PayloadSigningMode, S3Config, S3CredentialSource, S3Credentials, S3Provider,
        S3ServerSideEncryption,
    };

    let provider = S3Provider::parse(&rcfg.provider).ok_or_else(|| {
        Error::config(format!(
            "unknown S3 provider `{}` for remote `{remote}`",
            rcfg.provider
        ))
    })?;
    let use_chain = (rcfg.env_auth.unwrap_or(false) || rcfg.profile.is_some())
        && (rcfg.access_key_id.is_none() || rcfg.secret_access_key.is_none());
    let (creds, cred_source) = if use_chain {
        (
            S3Credentials::new("", ""),
            Some(S3CredentialSource::aws_chain(rcfg.profile.clone())),
        )
    } else {
        let ak = rcfg.access_key_id.clone().ok_or_else(|| {
            Error::permission_denied(format!("S3 remote `{remote}` missing `access_key_id`"))
        })?;
        let sk_raw = rcfg.secret_access_key.as_deref().ok_or_else(|| {
            Error::permission_denied(format!("S3 remote `{remote}` missing `secret_access_key`"))
        })?;
        let sk = resolve_secret(sk_raw)?;
        let st = resolve_opt_secret(rcfg.session_token.as_deref())?;
        (S3Credentials::new(ak, sk).with_session_token(st), None)
    };

    let mut cfg = S3Config::new(remote, provider, bucket, creds);
    cfg.credential_source = cred_source;
    if let Some(ref sse_raw) = rcfg.sse {
        let parsed = S3ServerSideEncryption::parse(sse_raw, rcfg.kms_key_id.clone()).ok_or_else(
            || {
                Error::config(format!(
                    "unknown S3 SSE mode `{sse_raw}` for remote `{remote}` (expected: AES256, aws:kms)"
                ))
            },
        )?;
        if matches!(parsed, S3ServerSideEncryption::Aes256)
            && rcfg
                .kms_key_id
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty())
        {
            return Err(Error::config(format!(
                "S3 remote `{remote}` specifies `kms_key_id` with `sse = \"AES256\"` (use `sse = \"aws:kms\"`)"
            )));
        }
        cfg.server_side_encryption = Some(parsed);
    } else if let Some(key_id) = rcfg
        .kms_key_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cfg.server_side_encryption = Some(S3ServerSideEncryption::AwsKms {
            key_id: Some(key_id.to_string()),
        });
    }
    if let Some(p) = &rcfg.prefix {
        cfg.prefix = p.clone();
    }
    if let Some(r) = &rcfg.region {
        cfg.region = r.clone();
    }
    cfg.endpoint = rcfg.endpoint.clone();
    let listing_defaults = S3Provider::listing_defaults(&rcfg.provider);
    cfg.force_path_style = rcfg
        .force_path_style
        .or_else(|| listing_defaults.map(|d| d.1));
    cfg.list_url_encode = rcfg
        .list_url_encode
        .or_else(|| listing_defaults.map(|d| d.2))
        .unwrap_or(cfg.list_url_encode);
    cfg.requester_pays = rcfg.requester_pays.unwrap_or(false);
    if let Some((version, _, _)) = listing_defaults {
        cfg.list_version = version;
    }
    cfg.max_single_copy_bytes = rcfg.copy_cutoff;
    cfg.single_shot_max_bytes = rcfg.upload_cutoff;
    cfg.default_chunk_size = rcfg.chunk_size;
    cfg.directory_markers = rcfg.directory_markers.unwrap_or(true);
    if let Some(value) = &rcfg.list_version {
        cfg.list_version = *value;
    }
    if let Some(value) = &rcfg.list_chunk {
        cfg.list_chunk = *value;
    }

    if let Some(mode) = &rcfg.payload_signing {
        cfg.payload_signing = PayloadSigningMode::parse(mode).ok_or_else(|| {
            Error::config(format!(
                "unknown S3 payload_signing mode `{mode}` for remote `{remote}` (expected: auto, unsigned, strict_sha256)"
            ))
        })?;
    } else if rcfg.strict_sigv4.unwrap_or(false) {
        cfg.payload_signing = PayloadSigningMode::StrictSha256;
    }
    if let Some(pin) = rcfg.pin_read_etag {
        cfg.pin_read_etag = pin;
    }
    cfg.storage_class = rcfg.storage_class.clone();
    if let Some(ck) = rcfg.send_upload_checksum {
        cfg.send_upload_checksum = ck;
    }
    if let Some(conc) = rcfg.list_prefix_concurrency {
        cfg.list_prefix_concurrency = conc.max(1);
    }
    cfg.quota_group = rcfg
        .quota_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(cfg)
}

#[cfg(feature = "s3")]
pub(super) fn build_s3(
    ctx: &ResolveContext<'_>,
    remote: &str,
    rcfg: &crate::config::S3RemoteConfig,
    bucket: &str,
) -> Result<rship_backends::s3::S3Backend> {
    let transport = ctx.require_transport("s3")?;
    let mut cfg = build_s3_config(remote, rcfg, bucket)?;
    cfg.spool_dir = Some(ctx.paths.s3_spool_dir());
    rship_backends::s3::S3Backend::new(cfg, transport.clone(), Some(ctx.clock_arc()))
}

#[cfg(feature = "onedrive")]
pub(super) fn build_onedrive(
    ctx: &ResolveContext<'_>,
    remote: &str,
    rcfg: &crate::config::OnedriveRemoteConfig,
) -> Result<rship_backends::onedrive::OnedriveBackend> {
    use crate::secrets::{resolve_opt_secret, resolve_secret};
    use rship_backends::onedrive::{
        MAX_ONEDRIVE_CHUNK_BYTES, ONEDRIVE_CHUNK_ALIGN_BYTES, OnedriveAuthProvider,
        OnedriveBackend, OnedriveConfig, OnedriveDriveType, OnedriveOAuth2Auth, OnedriveRegion,
    };

    let transport = ctx.require_transport("onedrive")?;
    let mut cfg = OnedriveConfig::new(remote);
    cfg.drive_id = rcfg.drive_id.clone();
    if let Some(raw_region) = &rcfg.region
        && !raw_region.trim().is_empty()
    {
        let region = OnedriveRegion::parse(raw_region).ok_or_else(|| {
            Error::config(format!(
                "unknown OneDrive region `{raw_region}` for remote `{remote}` (expected: global, us, de, cn)"
            ))
        })?;
        cfg = cfg.with_region(region);
    }
    if let Some(raw_dt) = &rcfg.drive_type
        && !raw_dt.trim().is_empty()
    {
        let dt = OnedriveDriveType::parse(raw_dt).ok_or_else(|| {
            Error::config(format!(
                "unknown OneDrive drive_type `{raw_dt}` for remote `{remote}` (expected: personal, business, documentLibrary)"
            ))
        })?;
        cfg = cfg.with_drive_type(dt);
    }
    if rcfg.accept_rewritten_office_uploads == Some(true) {
        if cfg.drive_type == Some(OnedriveDriveType::Personal) {
            return Err(Error::config(format!(
                "`accept_rewritten_office_uploads` does not apply to remote `{remote}` with drive_type `personal` (personal OneDrive stores uploads unchanged)"
            )));
        }
        cfg = cfg.with_accept_rewritten_office_uploads(true);
    }
    if let Some(cs) = rcfg.chunk_size {
        if !(ONEDRIVE_CHUNK_ALIGN_BYTES..=MAX_ONEDRIVE_CHUNK_BYTES).contains(&cs)
            || !cs.is_multiple_of(ONEDRIVE_CHUNK_ALIGN_BYTES)
        {
            return Err(Error::config(format!(
                "invalid OneDrive chunk_size `{cs}` for remote `{remote}` (must be a multiple of {ONEDRIVE_CHUNK_ALIGN_BYTES} bytes between {ONEDRIVE_CHUNK_ALIGN_BYTES} and {MAX_ONEDRIVE_CHUNK_BYTES})"
            )));
        }
        cfg = cfg.with_chunk_size(cs);
    }
    if let Some(v) = &rcfg.api_base_url {
        cfg.api_base_url = v.clone();
    }
    if let Some(v) = &rcfg.auth_url {
        cfg.auth_url = v.clone();
    }
    if let Some(v) = &rcfg.token_url {
        cfg.token_url = v.clone();
    }
    if let Some(v) = &rcfg.scope {
        cfg.scope = v.clone();
    }
    cfg.quota_group = rcfg
        .quota_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let auth: Arc<dyn OnedriveAuthProvider> = if let Some(tok_raw) = &rcfg.access_token
        && rcfg.client_id.is_none()
    {
        Arc::new(rship_transport::oauth::StaticBearerAuth::new(
            remote,
            resolve_secret(tok_raw)?,
        ))
    } else {
        let client_id = rcfg.client_id.clone().ok_or_else(|| {
            Error::permission_denied(format!("onedrive remote `{remote}` is missing `client_id`"))
        })?;
        let client_secret = resolve_opt_secret(rcfg.client_secret.as_deref())?;
        let store = ctx.token_store_for(remote, ctx.paths.onedrive_token_file_for(remote));
        Arc::new(OnedriveOAuth2Auth::new(
            client_id,
            client_secret,
            cfg.token_url.clone(),
            cfg.scope.clone(),
            remote,
            transport.clone(),
            store,
        )?)
    };

    OnedriveBackend::new(cfg, auth, transport.clone())
}

#[cfg(feature = "webdav")]
pub(super) fn build_webdav(
    ctx: &ResolveContext<'_>,
    remote: &str,
    rcfg: &crate::config::WebdavRemoteConfig,
) -> Result<rship_backends::webdav::WebdavBackend> {
    use crate::secrets::{resolve_opt_secret, resolve_secret};
    use rship_backends::webdav::{WebdavAuth, WebdavBackend, WebdavConfig, WebdavVendor};

    let transport = ctx.require_transport("webdav")?;
    let mut cfg = WebdavConfig::new(remote, &rcfg.url);
    if let Some(v) = &rcfg.vendor {
        cfg.vendor = WebdavVendor::parse(v).ok_or_else(|| {
            Error::config(format!("unknown WebDAV vendor `{v}` for remote `{remote}`"))
        })?;
    }
    cfg.chunked_upload_root = rcfg.chunked_upload_root.clone();
    if let Some(size) = rcfg.nextcloud_chunk_size {
        cfg.default_chunk_size = Some(size);
        cfg.single_shot_max_bytes = Some(size);
    }
    cfg.quota_group = rcfg
        .quota_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if !rcfg.headers.is_empty() {
        let mut resolved_headers = Vec::with_capacity(rcfg.headers.len());
        for (name, val) in &rcfg.headers {
            resolved_headers.push((name.clone(), resolve_secret(val)?));
        }
        cfg = cfg.with_headers(resolved_headers);
    }
    if let Some(tok_raw) = &rcfg.bearer_token {
        cfg.auth = WebdavAuth::Bearer {
            token: resolve_secret(tok_raw)?,
        };
    } else if let Some(user) = &rcfg.username {
        let pw = resolve_opt_secret(rcfg.password.as_deref())?.unwrap_or_default();
        cfg.auth = WebdavAuth::Basic {
            username: user.clone(),
            password: pw,
        };
    } else if rcfg
        .bearer_token_command
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err(Error::config(format!(
            "WebDAV remote `{remote}` sets `bearer_token_command`, which is not executed automatically; configure `bearer_token` or `username`/`password` instead"
        )));
    }
    WebdavBackend::new(cfg, transport.clone())
}

#[cfg(feature = "sftp")]
pub(super) fn build_sftp(
    ctx: &ResolveContext<'_>,
    remote: &str,
    rcfg: &crate::config::SftpRemoteConfig,
) -> Result<rship_backends::sftp::SftpBackend> {
    use crate::secrets::{resolve_opt_secret, resolve_secret};
    use rship_backends::sftp::{HostKeyPolicy, SftpAuth, SftpBackend, SftpConfig};

    let auth = if let Some(key_path) = &rcfg.key_file {
        SftpAuth::KeyFile {
            path: key_path.clone(),
            passphrase: resolve_opt_secret(rcfg.key_passphrase.as_deref())?,
        }
    } else if let Some(pem_raw) = &rcfg.key_pem {
        SftpAuth::KeyPem {
            pem: resolve_secret(pem_raw)?,
            passphrase: resolve_opt_secret(rcfg.key_passphrase.as_deref())?,
        }
    } else if let Some(pw_raw) = &rcfg.password {
        SftpAuth::Password(resolve_secret(pw_raw)?)
    } else {
        return Err(Error::permission_denied(format!(
            "sftp remote `{remote}` requires `key_file`, `key_pem`, or `password`"
        )));
    };
    let mut cfg = SftpConfig::new(remote, &rcfg.host, &rcfg.user, auth);
    if let Some(value) = &rcfg.copy_is_hardlink {
        cfg.copy_is_hardlink = *value;
    }
    if let Some(value) = &rcfg.disable_hashcheck {
        cfg.disable_hashcheck = *value;
    }

    #[cfg(feature = "http")]
    if let Some(t) = ctx.transport {
        cfg.connect_timeout = t.config().connect_timeout;
        cfg.io_timeout = t.config().data_stall_timeout;
    }
    if let Some(d) = ctx.runtime_options.sftp_connect_timeout {
        cfg.connect_timeout = d;
    }
    if let Some(d) = ctx.runtime_options.sftp_io_timeout {
        cfg.io_timeout = d;
    }
    if let Some(port) = rcfg.port {
        cfg.port = port;
    }
    if let Some(rp) = &rcfg.root_path {
        cfg.root_path = rp.clone();
    }
    if let Some(pol) = &rcfg.host_key_policy {
        cfg.host_key_policy = HostKeyPolicy::parse(pol).ok_or_else(|| {
            Error::invalid_path(format!(
                "invalid SFTP host_key_policy `{pol}` (accept-new, strict, insecure)"
            ))
        })?;
    }
    cfg.known_hosts_path = rcfg.known_hosts_path.clone();
    SftpBackend::new(cfg)
}

#[cfg(feature = "dropbox")]
pub(super) fn build_dropbox(
    ctx: &ResolveContext<'_>,
    remote: &str,
    rcfg: &crate::config::DropboxRemoteConfig,
) -> Result<rship_backends::dropbox::DropboxBackend> {
    use crate::secrets::{resolve_opt_secret, resolve_secret};
    use rship_backends::dropbox::{
        DropboxAuthProvider, DropboxBackend, DropboxConfig, DropboxOAuth2Auth,
    };

    let transport = ctx.require_transport("dropbox")?;
    let mut cfg = DropboxConfig::new(remote);
    if let Some(v) = &rcfg.root_path {
        cfg.root_path = v.clone();
    }
    cfg.root_namespace = rcfg.root_namespace.clone();
    if let Some(value) = rcfg.chunk_size {
        cfg.default_chunk_size = value;
    }
    if let Some(value) = &rcfg.batch_mode {
        cfg.batch_mode = value.clone();
    }
    if let Some(value) = &rcfg.batch_size {
        cfg.batch_size = *value;
    }
    if let Some(value) = &rcfg.batch_timeout_ms {
        cfg.batch_timeout_ms = *value;
    }

    cfg.impersonate = rcfg.impersonate.clone();
    if let Some(sf) = rcfg.shared_folders {
        cfg.shared_folders = sf;
    }
    if let Some(v) = &rcfg.api_base_url {
        cfg.api_base_url = v.clone();
    }
    if let Some(v) = &rcfg.content_base_url {
        cfg.content_base_url = v.clone();
    }
    if let Some(v) = &rcfg.auth_url {
        cfg.auth_url = v.clone();
    }
    if let Some(v) = &rcfg.token_url {
        cfg.token_url = v.clone();
    }
    cfg.quota_group = rcfg
        .quota_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let auth: Arc<dyn DropboxAuthProvider> = if let Some(tok_raw) = &rcfg.access_token
        && rcfg.client_id.is_none()
    {
        Arc::new(rship_transport::oauth::StaticBearerAuth::new(
            remote,
            resolve_secret(tok_raw)?,
        ))
    } else {
        let client_id = rcfg.client_id.clone().ok_or_else(|| {
            Error::permission_denied(format!("dropbox remote `{remote}` is missing `client_id`"))
        })?;
        let client_secret = resolve_opt_secret(rcfg.client_secret.as_deref())?;
        let store = ctx.token_store_for(remote, ctx.paths.dropbox_token_file_for(remote));
        Arc::new(DropboxOAuth2Auth::new(
            client_id,
            client_secret,
            cfg.token_url.clone(),
            remote,
            transport.clone(),
            store,
        )?)
    };

    DropboxBackend::new(cfg, auth, transport.clone())
}

#[cfg(feature = "gcs")]
pub(super) fn build_gcs(
    ctx: &ResolveContext<'_>,
    remote: &str,
    rcfg: &crate::config::GcsRemoteConfig,
    bucket: &str,
) -> Result<rship_backends::gcs::GcsBackend> {
    use crate::secrets::{resolve_opt_secret, resolve_secret};
    use rship_backends::gcs::{
        GcsAuthProvider, GcsBackend, GcsConfig, GcsOAuth2Auth, ServiceAccountAuthProvider,
        ServiceAccountKey,
    };

    let transport = ctx.require_transport("gcs")?;
    let mut cfg = GcsConfig::new(remote, bucket);
    if let Some(p) = &rcfg.prefix {
        cfg.prefix = p.clone();
    }
    cfg.project_number = rcfg.project_number.clone();
    if let Some(up) = &rcfg.user_project {
        cfg = cfg.with_user_project(up);
    }
    cfg.storage_class = rcfg.storage_class.clone();
    if let Some(ep) = &rcfg.endpoint
        && !ep.trim().is_empty()
    {
        cfg = cfg.with_endpoint(ep);
    }
    if let Some(v) = &rcfg.api_base_url {
        cfg.api_base_url = v.clone();
    }
    if let Some(v) = &rcfg.upload_base_url {
        cfg.upload_base_url = v.clone();
    }
    if let Some(v) = &rcfg.auth_url {
        cfg.auth_url = v.clone();
    }
    if let Some(v) = &rcfg.token_url {
        cfg.token_url = v.clone();
    }
    if let Some(v) = &rcfg.scope
        && !v.trim().is_empty()
    {
        cfg.scope = rship_backends::gcs::resolve_gcs_scope(v);
    }
    cfg.anonymous = rcfg.anonymous.unwrap_or(false);
    cfg.directory_markers = rcfg.directory_markers.unwrap_or(true);

    cfg.quota_group = rcfg
        .quota_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let auth: Option<Arc<dyn GcsAuthProvider>> = if cfg.anonymous {
        None
    } else if let Some(sa_json) = ctx.in_memory_sa_json(remote) {
        let sa_key = ServiceAccountKey::from_json_str(sa_json)?;
        Some(Arc::new(ServiceAccountAuthProvider::new(
            sa_key,
            cfg.scope.clone(),
            rcfg.impersonate.clone(),
            rcfg.token_url.clone(),
            transport.clone(),
            ctx.clock_arc(),
        )?))
    } else if let Some(sa_path) = &rcfg.service_account_file {
        let sa_key = ServiceAccountKey::from_file(sa_path)?;
        Some(Arc::new(ServiceAccountAuthProvider::new(
            sa_key,
            cfg.scope.clone(),
            rcfg.impersonate.clone(),
            rcfg.token_url.clone(),
            transport.clone(),
            ctx.clock_arc(),
        )?))
    } else if let Some(tok_raw) = &rcfg.access_token
        && rcfg.client_id.is_none()
    {
        Some(Arc::new(rship_transport::oauth::StaticBearerAuth::new(
            remote,
            resolve_secret(tok_raw)?,
        )))
    } else {
        let client_id = rcfg.client_id.clone().ok_or_else(|| {
            if rcfg.env_auth.unwrap_or(false) {
                Error::unsupported(format!(
                    "GCS remote `{remote}` sets `env_auth = true`, but automatic ADC/metadata-server credentials are not yet implemented; configure `service_account_file`, `client_id`, `access_token`, or `anonymous=true`"
                ))
            } else {
                Error::permission_denied(format!(
                    "GCS remote `{remote}` needs `service_account_file`, `client_id`, `access_token`, or `anonymous=true`"
                ))
            }
        })?;
        let client_secret = resolve_opt_secret(rcfg.client_secret.as_deref())?;
        let store = ctx.token_store_for(remote, ctx.paths.gcs_token_file_for(remote));
        Some(Arc::new(GcsOAuth2Auth::new(
            client_id,
            client_secret,
            cfg.token_url.clone(),
            remote,
            transport.clone(),
            store,
        )?))
    };

    GcsBackend::new(cfg, auth, transport.clone())
}

#[cfg(feature = "azureblob")]
pub(super) fn resolve_azureblob_sas_and_container(
    acfg: &crate::config::AzureblobRemoteConfig,
    resolve_sas_even_if_container_set: bool,
) -> Result<(
    Option<String>,
    Option<rship_backends::azureblob::SasUrlMetadata>,
    Option<String>,
)> {
    let explicit_container = acfg
        .container
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let anonymous = acfg.anonymous.unwrap_or(false);
    let need_sas =
        !anonymous && (resolve_sas_even_if_container_set || explicit_container.is_none());
    let resolved_sas = if need_sas {
        if let Some(raw_sas) = acfg.sas_url.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(crate::secrets::resolve_secret(raw_sas)?)
        } else {
            None
        }
    } else {
        None
    };
    let sas_meta = resolved_sas
        .as_deref()
        .map(rship_backends::azureblob::extract_sas_url_metadata);
    let container = explicit_container.or_else(|| {
        sas_meta
            .as_ref()
            .and_then(|m| m.container.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });
    Ok((resolved_sas, sas_meta, container))
}

#[cfg(feature = "azureblob")]
pub(super) fn build_azureblob(
    ctx: &ResolveContext<'_>,
    remote: &str,
    rcfg: &crate::config::AzureblobRemoteConfig,
    container: &str,
    resolved_sas: Option<&str>,
    sas_meta: Option<&rship_backends::azureblob::SasUrlMetadata>,
) -> Result<rship_backends::azureblob::AzureBlobBackend> {
    use crate::secrets::resolve_secret;
    use rship_backends::azureblob::{AzureAuth, AzureBlobBackend, AzureBlobConfig};

    let transport = ctx.require_transport("azureblob")?;
    let account = rcfg
        .account
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| sas_meta.and_then(|m| m.account.clone()))
        .unwrap_or_else(|| "azure".to_string());
    let mut cfg = AzureBlobConfig::new(remote, account.clone(), container);
    if let Some(value) = rcfg.chunk_size {
        cfg.block_size = value;
    }
    if let Some(value) = &rcfg.copy_cutoff {
        cfg.copy_cutoff = *value;
    }
    if let Some(value) = &rcfg.copy_concurrency {
        cfg.copy_concurrency = *value;
    }

    if let Some(p) = &rcfg.prefix {
        cfg.prefix = p.clone();
    }
    cfg.endpoint = rcfg
        .endpoint
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| sas_meta.and_then(|m| m.endpoint.clone()));
    cfg.access_tier = rcfg.access_tier.clone();
    cfg.quota_group = rcfg
        .quota_group
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let auth = if rcfg.anonymous.unwrap_or(false) {
        AzureAuth::Anonymous
    } else if let Some(sas) = resolved_sas {
        AzureAuth::sas_token(sas)?
    } else if let Some(raw_key) = &rcfg.key {
        let resolved_key = resolve_secret(raw_key)?;
        AzureAuth::shared_key(account, &resolved_key)?
    } else {
        return Err(Error::permission_denied(format!(
            "Azure Blob remote `{remote}` missing credentials (`key`, `sas_url`, or `anonymous=true`)"
        )));
    };

    AzureBlobBackend::new(cfg, auth, transport.clone(), Some(ctx.clock_arc()))
}

#[cfg(feature = "crypt")]
pub(super) fn build_crypt(
    ctx: &ResolveContext<'_>,
    remote_name: &str,
    ccfg: &crate::config::CryptRemoteConfig,
    sub_path: RelPath,
) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
    use rship_crypto::{CryptoBackend, CryptoConfig, FilenameEncryption};

    let nested_ctx = ctx.nested();
    let (inner_backend, inner_prefix) = resolve_backend(&ccfg.remote, &nested_ctx)?;
    let master = crypt_master_key(remote_name, ccfg, |var| std::env::var(var).ok())?;
    let fname_mode = match ccfg
        .filename_encryption
        .as_deref()
        .unwrap_or("standard")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "standard" | "std" => FilenameEncryption::Standard,
        "off" | "none" => FilenameEncryption::Off,
        other => {
            return Err(Error::config(format!(
                "unknown crypt filename_encryption `{other}` for remote `{remote_name}` (expected: standard, off)"
            )));
        }
    };
    let mut crypt_cfg = CryptoConfig::new(remote_name).with_inner_prefix(inner_prefix);
    crypt_cfg.filename_encryption = fname_mode;
    let mut crypto = CryptoBackend::new(inner_backend, crypt_cfg, master.derive_subkeys())?;
    if let Some(pool) = &ctx.buffer_pool {
        crypto = crypto.with_buffer_pool(pool.clone());
    }
    Ok((Arc::new(crypto), sub_path))
}

/// Environment variable supplying a crypt passphrase when the remote config stores none.
#[cfg(feature = "crypt")]
pub(super) const CRYPT_PASSWORD_ENV: &str = "RSHIP_CRYPT_PASSWORD";

/// Derive the master key of crypt remote `remote_name`.
///
/// `key_hex` wins when present. Otherwise the passphrase (config, keyring, or
/// [`CRYPT_PASSWORD_ENV`] via `env`) is stretched with the remote's recorded `kdf` salt and
/// parameters or, for a vault without a `kdf` record, with the legacy rship 0.1 derivation
/// (which emits [`rship_core::notice::Notice::LegacyCryptKdf`] once per remote per process).
#[cfg(feature = "crypt")]
pub(super) fn crypt_master_key(
    remote_name: &str,
    ccfg: &crate::config::CryptRemoteConfig,
    env: impl Fn(&str) -> Option<String>,
) -> Result<rship_crypto::MasterKey> {
    use crate::secrets::resolve_opt_secret;
    use rship_crypto::MasterKey;
    use zeroize::Zeroizing;

    if let Some(hex_k) = resolve_opt_secret(ccfg.key_hex.as_deref())?.map(Zeroizing::new) {
        return MasterKey::from_hex(&hex_k);
    }
    let passphrase = match resolve_opt_secret(ccfg.password.as_deref())? {
        Some(pw) => Zeroizing::new(pw),
        None => Zeroizing::new(env(CRYPT_PASSWORD_ENV).ok_or_else(|| {
            Error::permission_denied(format!(
                "crypt remote `{remote_name}` requires `key_hex`, `password`, or `{CRYPT_PASSWORD_ENV}`"
            ))
        })?),
    };
    match (&ccfg.kdf, ccfg.salt.as_deref()) {
        (Some(_), Some(_)) => Err(Error::config(format!(
            "crypt remote `{remote_name}` sets both `kdf` and the legacy `salt`; `salt` applies \
             only to rship 0.1 vaults without a `kdf` record, so remove one of them"
        ))),
        (Some(kdf), None) => {
            let (salt, params) = crypt_kdf_params(remote_name, kdf)?;
            MasterKey::from_passphrase_argon2id(&passphrase, &salt, params)
        }
        (None, salt) => {
            if let Some(s) = salt
                && s.len() < rship_crypto::keys::LEGACY_MIN_SALT_LEN
            {
                return Err(Error::config(format!(
                    "crypt remote `{remote_name}` has a {}-byte `salt`; salts must be at least {} \
                     bytes. rship 0.1 ignored shorter salts and used its built-in salt, so a vault \
                     created that way opens after you delete the `salt` line",
                    s.len(),
                    rship_crypto::keys::LEGACY_MIN_SALT_LEN
                )));
            }
            let key = MasterKey::from_passphrase_legacy(&passphrase, salt.map(str::as_bytes))?;
            note_legacy_crypt_kdf(remote_name, salt.is_none());
            Ok(key)
        }
    }
}

/// Validate a recorded `kdf` and decode it into Argon2id inputs.
#[cfg(feature = "crypt")]
pub(super) fn crypt_kdf_params(
    remote_name: &str,
    kdf: &crate::config::CryptKdfConfig,
) -> Result<(Vec<u8>, rship_crypto::Argon2idParams)> {
    if !kdf
        .algorithm
        .trim()
        .eq_ignore_ascii_case(crate::config::CryptKdfConfig::ARGON2ID)
    {
        return Err(Error::config(format!(
            "crypt remote `{remote_name}` has unsupported kdf algorithm `{}` (expected `argon2id`)",
            kdf.algorithm
        )));
    }
    let salt = decode_hex(kdf.salt.trim()).ok_or_else(|| {
        Error::config(format!(
            "crypt remote `{remote_name}` has a `kdf.salt` that is not valid hex"
        ))
    })?;
    if salt.len() < rship_crypto::MIN_SALT_LEN {
        return Err(Error::config(format!(
            "crypt remote `{remote_name}` has a {}-byte `kdf.salt`; it must be at least {} bytes",
            salt.len(),
            rship_crypto::MIN_SALT_LEN
        )));
    }
    let params = rship_crypto::Argon2idParams {
        memory_kib: kdf.memory_kib,
        iterations: kdf.iterations,
        parallelism: kdf.parallelism,
    };
    params
        .validate()
        .map_err(|e| Error::config(format!("crypt remote `{remote_name}` kdf: {}", e.message)))?;
    Ok((salt, params))
}

#[cfg(feature = "crypt")]
pub(super) fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some((hi * 16 + lo) as u8)
        })
        .collect()
}

/// Emit [`rship_core::notice::Notice::LegacyCryptKdf`] the first time `remote_name` is opened
/// with the legacy derivation in this process.
#[cfg(feature = "crypt")]
pub(super) fn note_legacy_crypt_kdf(remote_name: &str, shared_salt: bool) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};

    static WARNED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let first = WARNED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(remote_name.to_string());
    if first {
        rship_core::notice::emit_notice(&rship_core::notice::Notice::LegacyCryptKdf {
            remote: remote_name.to_string(),
            shared_salt,
        });
    }
}
