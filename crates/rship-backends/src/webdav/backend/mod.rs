//! Production constant-memory WebDAV [`StorageBackend`] with Nextcloud/OwnCloud
//! Chunked Upload v2 crash-resume, server-side `COPY`, and zero-RAM `Range` streaming.

mod ops;
mod transfer;

use async_trait::async_trait;
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use rship_core::backend::{
    BackendPath, ChunkAck, ChunkUpload, CompletedPart, EntryStream, ListOptions, ReconcileOutcome,
    StorageBackend, UploadInit, UploadProgress, UploadSessionInit,
};
use rship_core::notice::Notice;
use rship_core::path::RelPath;
use rship_core::source::{ByteStream, DataSource};
use rship_core::state::{InProcessScopeLocker, OperationRecord};
use rship_core::types::{
    ByteRange, Capabilities, Checksum, ChunkAlignment, Entry, HashKind, StorageQuota,
    UploadTopology,
};
use rship_core::{Error, ErrorKind, Result, RetryClass};
use rship_transport::{HttpTransport, LimiterScope, ScopedLimiter, parse_retry_after};
use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock, Mutex as StdMutex};
use std::time::Duration;
use url::Url;

use crate::common::http::{
    HttpResponse, Idempotency, PolicyDecision, ReconcileAction, RetryPolicyConfig,
    StreamedResponse, execute_streaming_with_policy, execute_with_policy,
    execute_with_reconcile_policy, sensitive_header_value,
};
use crate::common::lock_unpoisoned;
use crate::webdav::config::{
    DEFAULT_NEXTCLOUD_PART_CONCURRENCY, DEFAULT_WEBDAV_CHUNK_SIZE, DEFAULT_WEBDAV_SINGLE_SHOT_MAX,
    MAX_NEXTCLOUD_CHUNK_BYTES, MAX_NEXTCLOUD_PARTS, WebdavAuth, WebdavChunkNaming, WebdavConfig,
    strip_userinfo,
};
use crate::webdav::xml::{
    DavPropItem, DavResponse, PROPFIND_ALL_BODY, parse_multistatus, parse_multistatus_responses,
    parse_multistatus_statuses,
};

pub(super) const MAX_WEBDAV_REDIRECTS: usize = 5;

/// Most directories `known_dirs` learns from listings, to bound its memory on huge trees.
/// A directory left out costs one extra `MKCOL`.
const MAX_LISTED_KNOWN_DIRS: usize = 65_536;

pub(super) static METHOD_PROPFIND: LazyLock<Method> =
    LazyLock::new(|| Method::from_bytes(b"PROPFIND").expect("valid PROPFIND method"));
pub(super) static METHOD_MKCOL: LazyLock<Method> =
    LazyLock::new(|| Method::from_bytes(b"MKCOL").expect("valid MKCOL method"));
pub(super) static METHOD_COPY: LazyLock<Method> =
    LazyLock::new(|| Method::from_bytes(b"COPY").expect("valid COPY method"));
pub(super) static METHOD_MOVE: LazyLock<Method> =
    LazyLock::new(|| Method::from_bytes(b"MOVE").expect("valid MOVE method"));

struct WebdavInner {
    cfg: WebdavConfig,
    base_url: String,
    /// Percent-decoded path of `base_url`, without a trailing slash.
    base_path: String,
    /// See [`endpoint_identity`].
    identity: String,
    chunked_root: Option<String>,
    transport: HttpTransport,
    no_redirect_control: reqwest::Client,
    no_redirect_data: reqwest::Client,
    control_limiter: Arc<ScopedLimiter>,
    data_limiter: Arc<ScopedLimiter>,
    auth_header: Option<HeaderValue>,
    custom_headers: Vec<(HeaderName, HeaderValue)>,
    mkdir_lock: InProcessScopeLocker,
    /// Collections that exist as far as this backend knows: created by it or seen in a
    /// listing. Another program may have removed them since; a `409` evicts them.
    known_dirs: StdMutex<HashSet<String>>,
    /// The server answered `COPY` with `405` or `501`: do not ask again.
    copy_unsupported: AtomicBool,
}

#[derive(Clone)]
pub struct WebdavBackend {
    inner: Arc<WebdavInner>,
}

/// The notice to show when `cfg` sends Basic or Bearer credentials over plain `http://` to
/// a host that is not loopback, where anyone on the network path can read them.
fn plaintext_credentials_notice(cfg: &WebdavConfig, url: &Url) -> Option<Notice> {
    let scheme = match &cfg.auth {
        WebdavAuth::None => return None,
        WebdavAuth::Basic { .. } => "Basic",
        WebdavAuth::Bearer { .. } => "Bearer",
    };
    if !url.scheme().eq_ignore_ascii_case("http") {
        return None;
    }
    let loopback = match url.host()? {
        url::Host::Domain(name) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            name == "localhost" || name.ends_with(".localhost")
        }
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };
    (!loopback).then(|| Notice::PlaintextCredentials {
        remote: cfg.remote_name.clone(),
        scheme: scheme.to_string(),
        host: url.host_str().unwrap_or_default().to_string(),
    })
}

/// Move `user:password@` out of `url` into `cfg.auth`, so that it reaches neither the
/// journal, error messages nor `Destination` headers. Configured credentials win.
fn take_url_credentials(cfg: &mut WebdavConfig, url: &mut Url) {
    if url.username().is_empty() && url.password().is_none() {
        return;
    }
    let configured = !matches!(cfg.auth, WebdavAuth::None)
        || cfg
            .headers
            .iter()
            .any(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"));
    if !configured {
        cfg.auth = WebdavAuth::Basic {
            username: percent_decode_path(url.username()),
            password: percent_decode_path(url.password().unwrap_or_default()),
        };
    }
    strip_userinfo(url);
    cfg.url = url.to_string();
}

/// Endpoint identity: the base URL and the account.
///
/// Servers such as Synology or InfiniCLOUD serve each user their own files at one URL, so the
/// URL alone would let a `COPY` read the destination account's file instead of the source's.
/// Tokens and login headers name no user; the remote name stands in for one.
fn endpoint_identity(cfg: &WebdavConfig, base_url: &str) -> String {
    let segment = crate::common::http::percent_encode_segment;
    let has_login_header = cfg.headers.iter().any(|(name, _)| {
        let name = name.trim();
        name.eq_ignore_ascii_case("authorization") || name.eq_ignore_ascii_case("cookie")
    });
    let account = match &cfg.auth {
        WebdavAuth::Basic { username, .. } => format!("{}@", segment(username)),
        WebdavAuth::Bearer { .. } => format!("bearer:{}@", segment(&cfg.remote_name)),
        WebdavAuth::None if has_login_header => {
            format!("headers:{}@", segment(&cfg.remote_name))
        }
        WebdavAuth::None => String::new(),
    };
    format!("webdav://{account}{base_url}")
}

/// Emit `notice` the first time `remote` produces it in this process.
fn emit_notice_once_per_remote(notice: &Notice, remote: &str) {
    static NOTED: LazyLock<StdMutex<HashSet<String>>> =
        LazyLock::new(|| StdMutex::new(HashSet::new()));
    if lock_unpoisoned(&NOTED).insert(remote.to_string()) {
        rship_core::notice::emit_notice(notice);
    }
}

impl WebdavBackend {
    pub fn new(mut cfg: WebdavConfig, transport: HttpTransport) -> Result<Self> {
        let raw_base = cfg.normalized_base_url();
        let mut parsed = Url::parse(&raw_base).map_err(|e| {
            Error::protocol(format!(
                "invalid WebDAV URL `{}`: {e}",
                rship_transport::redact_url_for_dump(&raw_base)
            ))
        })?;
        take_url_credentials(&mut cfg, &mut parsed);
        parsed.set_query(None);
        parsed.set_fragment(None);
        let base_url = parsed.as_str().trim_end_matches('/').to_string();
        let base_path = percent_decode_path(parsed.path())
            .trim_end_matches('/')
            .to_string();
        let identity = endpoint_identity(&cfg, &base_url);
        let chunked_root = cfg.resolve_chunked_upload_root();
        if let Some(notice) = plaintext_credentials_notice(&cfg, &parsed) {
            emit_notice_once_per_remote(&notice, &cfg.remote_name);
        }

        let auth_header = match &cfg.auth {
            WebdavAuth::None => None,
            WebdavAuth::Basic { username, password } => {
                let raw = format!("{username}:{password}");
                let b64 = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
                Some(sensitive_header_value(
                    &format!("Basic {b64}"),
                    "WebDAV Basic Authorization",
                )?)
            }
            WebdavAuth::Bearer { token } => Some(sensitive_header_value(
                &format!("Bearer {token}"),
                "WebDAV Bearer Authorization",
            )?),
        };

        let mut custom_headers = Vec::with_capacity(cfg.headers.len());
        for (k, v) in &cfg.headers {
            let name = HeaderName::from_bytes(k.trim().as_bytes())
                .map_err(|e| Error::config(format!("invalid WebDAV header name `{k}`: {e}")))?;
            let val = sensitive_header_value(v.trim(), &format!("WebDAV header `{k}`"))?;
            custom_headers.push((name, val));
        }

        let no_redirect_control = build_no_redirect_control_client(transport.config())?;
        let no_redirect_data = build_no_redirect_data_client(transport.config())?;

        let principal = match &cfg.auth {
            WebdavAuth::Basic { username, .. } => username.clone(),
            WebdavAuth::Bearer { .. } => "bearer".to_string(),
            WebdavAuth::None => "anonymous".to_string(),
        };
        let scope = LimiterScope::new(&cfg.remote_name, principal)
            .with_opt_quota_group(cfg.quota_group.clone());
        let limiter_cfg = transport.config().default_rate_limit.clone();
        let control_limiter =
            transport.control_limiter_for_with_config(scope.clone(), limiter_cfg.clone());
        let data_limiter = transport.data_limiter_for_with_config(scope, limiter_cfg);

        Ok(Self {
            inner: Arc::new(WebdavInner {
                cfg,
                base_url,
                base_path,
                identity,
                chunked_root,
                transport,
                no_redirect_control,
                no_redirect_data,
                control_limiter,
                data_limiter,
                auth_header,
                custom_headers,
                mkdir_lock: InProcessScopeLocker::default(),
                known_dirs: StdMutex::new(HashSet::new()),
                copy_unsupported: AtomicBool::new(false),
            }),
        })
    }

    fn url_for_rel(&self, rel: &str) -> String {
        let trimmed = rel.trim_matches('/');
        if trimmed.is_empty() {
            self.inner.base_url.clone()
        } else {
            format!(
                "{}/{}",
                self.inner.base_url,
                self.encode_remote_path(trimmed)
            )
        }
    }

    fn dir_url_for_rel(&self, rel: &str) -> String {
        let trimmed = rel.trim_matches('/');
        if trimmed.is_empty() {
            format!("{}/", self.inner.base_url)
        } else {
            format!(
                "{}/{}/",
                self.inner.base_url,
                self.encode_remote_path(trimmed)
            )
        }
    }

    fn ensure_trailing_slash(url: &str) -> String {
        if url.ends_with('/') {
            url.to_string()
        } else {
            format!("{url}/")
        }
    }

    /// Remember that a listing showed the collection `raw_rel`, so an upload into it does not
    /// try to create it. Only for a name the server stores the way rship writes it: `MKCOL`
    /// and `PUT` address the NFC spelling, which may be another collection.
    fn note_listed_dir(&self, raw_rel: &str, rel: &RelPath) {
        if rel.is_root() || raw_rel != rel.as_str() {
            return;
        }
        let mut dirs = lock_unpoisoned(&self.inner.known_dirs);
        if dirs.len() < MAX_LISTED_KNOWN_DIRS {
            dirs.insert(raw_rel.to_string());
        }
    }

    /// If `err` is a `409` (RFC 4918: an ancestor is missing) for a request that writes `dst`,
    /// forget its ancestors. Returns whether they were believed to exist: the request is then
    /// worth repeating, because the next attempt creates them.
    fn forget_missing_parent(&self, err: &Error, dst: &RelPath) -> bool {
        if err.kind != ErrorKind::PreconditionFailed || !err.message().contains("HTTP 409") {
            return false;
        }
        let Some(parent) = dst.parent().filter(|p| !p.is_root()) else {
            return false;
        };
        let known = lock_unpoisoned(&self.inner.known_dirs).contains(parent.as_str());
        self.evict_known_dir_chain(&parent);
        known
    }

    fn evict_known_dir_chain(&self, rel: &RelPath) {
        let mut dirs = lock_unpoisoned(&self.inner.known_dirs);
        let target = rel.as_str();
        if target.is_empty() {
            return;
        }
        let prefix = format!("{target}/");
        dirs.retain(|d| d != target && !d.starts_with(&prefix));
        let mut cur = target;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            dirs.remove(parent);
            cur = parent;
        }
    }

    fn href_to_rel(&self, href: &str) -> Option<(String, RelPath)> {
        let is_http = href
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
            || href
                .get(..8)
                .is_some_and(|s| s.eq_ignore_ascii_case("https://"));
        let path_part = if is_http {
            Url::parse(href).ok()?.path().to_string()
        } else {
            href.to_string()
        };
        let decoded = percent_decode_path(&path_part);
        let decoded_trimmed = decoded.trim_end_matches('/');
        let base_trimmed = self.inner.base_path.as_str();

        let rel_raw = if base_trimmed.is_empty() {
            decoded_trimmed.trim_start_matches('/')
        } else if decoded_trimmed == base_trimmed {
            ""
        } else {
            decoded_trimmed
                .strip_prefix(base_trimmed)?
                .strip_prefix('/')?
        };

        if rel_raw.is_empty() {
            return Some((String::new(), RelPath::root()));
        }
        let decoded;
        let rel_raw =
            if self.inner.cfg.vendor == crate::webdav::config::WebdavVendor::SharepointNtlm {
                decoded = crate::common::wire::Wire::Sharepoint.decode(rel_raw);
                decoded.as_str()
            } else {
                rel_raw
            };
        let rel = RelPath::parse(rel_raw).ok()?;
        Some((rel_raw.to_string(), rel))
    }

    /// Apply vendor name rules before escaping URL path components.
    fn encode_remote_path(&self, rel: &str) -> String {
        if self.inner.cfg.vendor == crate::webdav::config::WebdavVendor::SharepointNtlm {
            encode_url_path(&crate::common::wire::Wire::Sharepoint.encode(rel))
        } else {
            encode_url_path(rel)
        }
    }
    /// The configured base path, percent-decoded, for messages.
    fn decoded_base_path(&self) -> &str {
        match self.inner.base_path.as_str() {
            "" => "/",
            path => path,
        }
    }

    fn apply_auth(&self, headers: &mut HeaderMap) {
        if let Some(auth) = &self.inner.auth_header {
            headers.insert(http::header::AUTHORIZATION, auth.clone());
        }
    }

    fn apply_request_headers(&self, headers: &mut HeaderMap) {
        for (name, val) in &self.inner.custom_headers {
            if !headers.contains_key(name) {
                headers.insert(name.clone(), val.clone());
            }
        }
        self.apply_auth(headers);
    }

    #[doc(hidden)]
    pub fn apply_auth_header(&self, headers: &mut HeaderMap) {
        self.apply_auth(headers);
    }

    /// Whether uploads use Nextcloud's numbered chunks, which may arrive in any order.
    fn numbers_chunks(&self) -> bool {
        self.inner.chunked_root.is_some()
            && self.inner.cfg.vendor.chunk_naming() == WebdavChunkNaming::NumericPart
    }

    fn control_retry_config(&self, long_timeout: bool) -> RetryPolicyConfig {
        let mut cfg = self.inner.cfg.retry_policy();
        if long_timeout {
            cfg = cfg.with_request_timeout(self.inner.transport.config().long_control_timeout);
        }
        cfg
    }

    fn build_control_request(
        &self,
        method: Method,
        url: &str,
        extra_headers: &HeaderMap,
        body: Bytes,
    ) -> reqwest::RequestBuilder {
        let mut headers = extra_headers.clone();
        self.apply_request_headers(&mut headers);
        self.inner
            .no_redirect_control
            .request(method, url)
            .headers(headers)
            .body(body)
    }

    /// Send a data-plane request built on the no-redirect data client. The transport runs
    /// it on that client in every `--dump` mode.
    pub(super) async fn send_no_redirect_data_request(
        &self,
        context: &str,
        req: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response> {
        self.inner.transport.send_data_request(context, req).await
    }

    async fn control_idempotent_request(
        &self,
        context: &str,
        method: Method,
        url: &str,
        extra_headers: HeaderMap,
        body: Bytes,
        allowed_status: Option<StatusCode>,
    ) -> Result<(StatusCode, HeaderMap, Bytes)> {
        let policy_cfg = self.control_retry_config(false);
        let mut active_url = url.to_string();
        for hop in 0..=MAX_WEBDAV_REDIRECTS {
            let redirect_slot: Arc<StdMutex<Option<Result<String>>>> =
                Arc::new(StdMutex::new(None));
            let res = execute_with_policy(
                &self.inner.transport,
                &self.inner.control_limiter,
                context,
                &policy_cfg,
                Idempotency::Idempotent,
                || {
                    let req = self.build_control_request(
                        method.clone(),
                        &active_url,
                        &extra_headers,
                        body.clone(),
                    );
                    async move { Ok(req) }
                },
                |resp: HttpResponse| {
                    if is_method_preserving_redirect(resp.status) {
                        let redir =
                            resolve_same_origin_redirect(context, &active_url, &resp.headers);
                        *lock_unpoisoned(&redirect_slot) = Some(redir);
                        return PolicyDecision::Fail(Error::protocol("WebDAV redirect"));
                    }
                    if resp.status.is_success() || allowed_status == Some(resp.status) {
                        return PolicyDecision::Ok((resp.status, resp.headers, resp.body));
                    }
                    dav_error_decision(context, resp.status, &resp.headers, &resp.body, false)
                },
            )
            .await;

            if let Some(redir) = lock_unpoisoned(&redirect_slot).take() {
                if hop == MAX_WEBDAV_REDIRECTS {
                    return Err(Error::protocol(format!(
                        "{context}: exceeded {MAX_WEBDAV_REDIRECTS} redirects"
                    )));
                }
                active_url = redir?;
                continue;
            }
            return res;
        }
        unreachable!("loop returns on final hop or success/error")
    }

    async fn execute_reconcile_control<T, BuildFn, ClassifyFn, ReconcileFn, ReconcileFut>(
        &self,
        context: &str,
        url: &str,
        policy_cfg: &RetryPolicyConfig,
        mut build_req: BuildFn,
        mut classify: ClassifyFn,
        mut reconcile: ReconcileFn,
    ) -> Result<T>
    where
        BuildFn: FnMut(&str) -> reqwest::RequestBuilder,
        ClassifyFn: FnMut(HttpResponse) -> PolicyDecision<T>,
        ReconcileFn: FnMut(Error, String) -> ReconcileFut,
        ReconcileFut: Future<Output = Result<ReconcileAction<T>>>,
    {
        let mut active_url = url.to_string();
        for hop in 0..=MAX_WEBDAV_REDIRECTS {
            let redirect_slot: Arc<StdMutex<Option<Result<String>>>> =
                Arc::new(StdMutex::new(None));
            let res = execute_with_reconcile_policy(
                &self.inner.transport,
                &self.inner.control_limiter,
                context,
                policy_cfg,
                Idempotency::NonIdempotent,
                || {
                    let req = build_req(&active_url);
                    async move { Ok(req) }
                },
                |resp: HttpResponse| {
                    if is_method_preserving_redirect(resp.status) {
                        let redir =
                            resolve_same_origin_redirect(context, &active_url, &resp.headers);
                        *lock_unpoisoned(&redirect_slot) = Some(redir);
                        return PolicyDecision::Fail(Error::protocol("WebDAV redirect"));
                    }
                    classify(resp)
                },
                |err| reconcile(err, active_url.clone()),
            )
            .await;

            if let Some(redir) = lock_unpoisoned(&redirect_slot).take() {
                if hop == MAX_WEBDAV_REDIRECTS {
                    return Err(Error::protocol(format!(
                        "{context}: exceeded {MAX_WEBDAV_REDIRECTS} redirects"
                    )));
                }
                active_url = redir?;
                continue;
            }
            return res;
        }
        unreachable!("loop returns on final hop or success/error")
    }

    async fn mkcol_reconciled(&self, context: &str, url: &str) -> Result<()> {
        let empty = HeaderMap::new();
        self.mkcol_reconciled_with_headers(context, url, &empty)
            .await
    }

    async fn mkcol_reconciled_with_headers(
        &self,
        context: &str,
        url: &str,
        extra_headers: &HeaderMap,
    ) -> Result<()> {
        let policy_cfg = self.control_retry_config(false);
        let mkcol_url = Self::ensure_trailing_slash(url);

        self.execute_reconcile_control(
            context,
            &mkcol_url,
            &policy_cfg,
            |active_url| {
                self.build_control_request(
                    METHOD_MKCOL.clone(),
                    active_url,
                    extra_headers,
                    Bytes::new(),
                )
            },
            |resp: HttpResponse| {
                if resp.status.is_success() {
                    return PolicyDecision::Ok(());
                }
                let err =
                    classify_dav_status(context, resp.status, &resp.headers, &resp.body, false);
                // RFC 4918: HTTP 405 Method Not Allowed on MKCOL signals a resource already exists
                // at `url` (either an existing collection or a conflicting non-collection). Reconcile
                // via PROPFIND depth 0 to verify it is a collection rather than blindly succeeding.
                if resp.status == StatusCode::METHOD_NOT_ALLOWED {
                    return PolicyDecision::Reconcile(err);
                }
                PolicyDecision::from_error(err)
            },
            |err, active_url| async move {
                let is_ambiguous = err.is_retryable();
                let probe_url = Self::ensure_trailing_slash(&active_url);
                let items = self
                    .propfind(&probe_url, "0", PROPFIND_ALL_BODY, true)
                    .await?;
                match items.and_then(|v| v.into_iter().next()) {
                    Some(item) if item.is_collection => Ok(ReconcileAction::Resolved(())),
                    Some(_) => Ok(ReconcileAction::Fail(err)),
                    None if is_ambiguous => Ok(ReconcileAction::Retry(err)),
                    None => Ok(ReconcileAction::Fail(err)),
                }
            },
        )
        .await
    }

    async fn delete_reconciled(&self, context: &str, url: &str) -> Result<()> {
        self.delete_reconciled_if_match(context, url, None, None)
            .await
    }

    /// `DELETE url`, conditional on `If-Match: <if_match>` when given (a `412` then
    /// surfaces as `PreconditionFailed` mentioning `HTTP 412`).
    async fn delete_reconciled_if_match(
        &self,
        context: &str,
        url: &str,
        if_match: Option<&str>,
        checked_path: Option<&BackendPath>,
    ) -> Result<()> {
        let policy_cfg = self.control_retry_config(false);
        let mut headers = HeaderMap::new();
        if let Some(etag) = if_match {
            headers.insert(
                http::header::IF_MATCH,
                HeaderValue::from_str(etag)
                    .map_err(|e| Error::protocol(format!("invalid If-Match ETag `{etag}`: {e}")))?,
            );
        }

        self.execute_reconcile_control(
            context,
            url,
            &policy_cfg,
            |active_url| {
                self.build_control_request(Method::DELETE, active_url, &headers, Bytes::new())
            },
            |resp: HttpResponse| {
                if resp.status == StatusCode::NOT_FOUND || resp.status == StatusCode::GONE {
                    return PolicyDecision::Ok(());
                }
                dav_mutation_policy_decision(context, resp, false, |_| ())
            },
            |err, active_url| async move {
                if let Some(path) = checked_path {
                    return self.reconcile_delete(&active_url, path, err).await;
                }
                let items = self
                    .propfind(&active_url, "0", PROPFIND_ALL_BODY, true)
                    .await?;
                if items.is_none_or(|v| v.is_empty()) {
                    Ok(ReconcileAction::Resolved(()))
                } else {
                    Ok(ReconcileAction::Retry(err))
                }
            },
        )
        .await
    }

    async fn ensure_parent_dirs(&self, rel: &RelPath) -> Result<()> {
        let Some(parent) = rel.parent() else {
            return Ok(());
        };
        if parent.is_root() {
            return Ok(());
        }
        self.mkdir_impl(&parent).await
    }

    async fn propfind(
        &self,
        url: &str,
        depth: &str,
        body: &'static str,
        allow_404: bool,
    ) -> Result<Option<Vec<DavPropItem>>> {
        let resp_body = self.propfind_body(url, depth, body, allow_404).await?;
        resp_body.map(|b| parse_multistatus(&b)).transpose()
    }

    /// Buffered `PROPFIND` returning one [`DavResponse`] per `<response>`, the ones whose
    /// properties the server refused included, or `None` on `404`.
    async fn propfind_responses(&self, url: &str, depth: &str) -> Result<Option<Vec<DavResponse>>> {
        let resp_body = self
            .propfind_body(url, depth, PROPFIND_ALL_BODY, true)
            .await?;
        resp_body
            .map(|b| parse_multistatus_responses(&b))
            .transpose()
    }

    fn propfind_headers(depth: &str) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("depth"),
            HeaderValue::from_str(depth)
                .map_err(|e| Error::protocol(format!("Depth header: {e}")))?,
        );
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        Ok(headers)
    }

    async fn propfind_body(
        &self,
        url: &str,
        depth: &str,
        body: &'static str,
        allow_404: bool,
    ) -> Result<Option<Bytes>> {
        let (status, _, resp_body) = self
            .control_idempotent_request(
                "PROPFIND",
                METHOD_PROPFIND.clone(),
                url,
                Self::propfind_headers(depth)?,
                Bytes::from_static(body.as_bytes()),
                allow_404.then_some(StatusCode::NOT_FOUND),
            )
            .await?;
        Ok((status != StatusCode::NOT_FOUND).then_some(resp_body))
    }

    /// `PROPFIND` of every property in [`PROPFIND_ALL_BODY`] whose multistatus body is
    /// handed to `consume` as a stream, for listings too large to buffer. `Ok(None)` on
    /// `404`. Same-origin redirects are followed as in [`Self::control_idempotent_request`].
    ///
    /// `consume` must be restartable: a retryable failure while the body streams (a stall
    /// or a reset) re-sends the request and runs `consume` again from the start.
    async fn propfind_streaming<T, ConsumeFn, ConsumeFut>(
        &self,
        url: &str,
        depth: &str,
        consume: ConsumeFn,
    ) -> Result<Option<T>>
    where
        ConsumeFn: Fn(StreamedResponse) -> ConsumeFut,
        ConsumeFut: Future<Output = Result<T>>,
    {
        let headers = Self::propfind_headers(depth)?;
        let policy_cfg = self.control_retry_config(false);
        let consume = &consume;
        let mut active_url = url.to_string();
        for hop in 0..=MAX_WEBDAV_REDIRECTS {
            let redirect_slot: Arc<StdMutex<Option<Result<String>>>> =
                Arc::new(StdMutex::new(None));
            let res = execute_streaming_with_policy(
                &self.inner.transport,
                &self.inner.control_limiter,
                "PROPFIND",
                &policy_cfg,
                || {
                    let req = self.build_control_request(
                        METHOD_PROPFIND.clone(),
                        &active_url,
                        &headers,
                        Bytes::from_static(PROPFIND_ALL_BODY.as_bytes()),
                    );
                    async move { Ok(req) }
                },
                |status, _| status.is_success(),
                |resp: HttpResponse| {
                    if is_method_preserving_redirect(resp.status) {
                        let redir =
                            resolve_same_origin_redirect("PROPFIND", &active_url, &resp.headers);
                        *lock_unpoisoned(&redirect_slot) = Some(redir);
                        return PolicyDecision::Fail(Error::protocol("WebDAV redirect"));
                    }
                    if resp.status == StatusCode::NOT_FOUND {
                        return PolicyDecision::Ok(None);
                    }
                    dav_error_decision("PROPFIND", resp.status, &resp.headers, &resp.body, false)
                },
                |streamed| {
                    let fut = consume(streamed);
                    async move { fut.await.map(Some) }
                },
            )
            .await;

            if let Some(redir) = lock_unpoisoned(&redirect_slot).take() {
                if hop == MAX_WEBDAV_REDIRECTS {
                    return Err(Error::protocol(format!(
                        "PROPFIND: exceeded {MAX_WEBDAV_REDIRECTS} redirects"
                    )));
                }
                active_url = redir?;
                continue;
            }
            return res;
        }
        unreachable!("loop returns on final hop or success/error")
    }
}

fn apply_proxy_and_ca(
    mut builder: reqwest::ClientBuilder,
    tcfg: &rship_transport::TransportConfig,
) -> Result<reqwest::ClientBuilder> {
    if let Some(proxy_url) = tcfg
        .proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let proxy = reqwest::Proxy::all(proxy_url)
            .map_err(|e| Error::config(format!("invalid proxy URL in WebDAV client: {e}")))?;
        builder = builder.proxy(proxy);
    }

    if let Some(ca_path) = tcfg.ca_cert_path.as_deref() {
        let pem = std::fs::read(ca_path).map_err(|e| {
            Error::config(format!("read custom CA cert `{}`: {e}", ca_path.display()))
                .with_source(e)
        })?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| {
            Error::config(format!(
                "parse custom CA PEM bundle `{}`: {e}",
                ca_path.display()
            ))
        })?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    Ok(builder)
}

fn build_no_redirect_control_client(
    tcfg: &rship_transport::TransportConfig,
) -> Result<reqwest::Client> {
    let builder = reqwest::Client::builder()
        .user_agent(&tcfg.user_agent)
        .connect_timeout(tcfg.connect_timeout)
        .timeout(tcfg.control_timeout)
        .pool_max_idle_per_host(tcfg.pool_max_idle_per_host)
        .tcp_nodelay(true)
        .redirect(reqwest::redirect::Policy::none());
    apply_proxy_and_ca(builder, tcfg)?
        .build()
        .map_err(|e| Error::protocol(format!("build WebDAV no-redirect control client: {e}")))
}

fn build_no_redirect_data_client(
    tcfg: &rship_transport::TransportConfig,
) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(&tcfg.user_agent)
        .connect_timeout(tcfg.connect_timeout)
        .pool_max_idle_per_host(tcfg.pool_max_idle_per_host)
        .tcp_nodelay(true)
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(reqwest::redirect::Policy::none());
    if tcfg.data_http1_only {
        builder = builder.http1_only();
    }
    apply_proxy_and_ca(builder, tcfg)?
        .build()
        .map_err(|e| Error::protocol(format!("build WebDAV no-redirect data client: {e}")))
}

#[inline]
pub(super) fn is_method_preserving_redirect(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 307 | 308)
}

pub(super) fn resolve_same_origin_redirect(
    context: &str,
    current_url: &str,
    headers: &HeaderMap,
) -> Result<String> {
    let location = headers
        .get(http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::protocol(format!(
                "{context}: HTTP redirect without valid Location header"
            ))
        })?;
    let current = Url::parse(current_url).map_err(|e| {
        Error::protocol(format!(
            "{context}: invalid current URL `{current_url}`: {e}"
        ))
    })?;
    let target = current.join(location).map_err(|e| {
        Error::protocol(format!(
            "{context}: invalid redirect Location `{location}`: {e}"
        ))
    })?;
    if target.scheme() != current.scheme()
        || target.host_str() != current.host_str()
        || target.port_or_known_default() != current.port_or_known_default()
    {
        return Err(Error::protocol(format!(
            "{context}: refusing cross-origin WebDAV redirect from `{}` to `{}`",
            current.origin().ascii_serialization(),
            target.origin().ascii_serialization(),
        )));
    }
    Ok(target.to_string())
}

pub(super) fn dav_error_decision<T>(
    context: &str,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
    is_upload_session: bool,
) -> PolicyDecision<T> {
    PolicyDecision::from_error(classify_dav_status(
        context,
        status,
        headers,
        body,
        is_upload_session,
    ))
}

pub(super) fn dav_mutation_policy_decision<T>(
    context: &str,
    resp: HttpResponse,
    is_upload_session: bool,
    on_ok: impl FnOnce(HttpResponse) -> T,
) -> PolicyDecision<T> {
    if resp.status == StatusCode::MULTI_STATUS {
        let statuses = match parse_multistatus_statuses(&resp.body) {
            Ok(s) => s,
            Err(e) => return PolicyDecision::Fail(e),
        };
        if statuses.is_empty() {
            return PolicyDecision::Fail(Error::protocol(format!(
                "{context}: HTTP 207 Multi-Status contained no response statuses"
            )));
        }
        let failures: Vec<(StatusCode, String)> = statuses
            .iter()
            .filter_map(|item| match item.status_code {
                Some(code) if (200..300).contains(&code) => None,
                Some(code) => StatusCode::from_u16(code)
                    .ok()
                    .map(|sc| (sc, item.href.clone())),
                None => Some((StatusCode::BAD_GATEWAY, item.href.clone())),
            })
            .collect();
        if !failures.is_empty() {
            let mut first_retryable: Option<Error> = None;
            for (sc, href) in failures {
                let sub_ctx = if href.is_empty() {
                    context.to_string()
                } else {
                    format!("{context} ({href})")
                };
                let err =
                    classify_dav_status(&sub_ctx, sc, &resp.headers, &resp.body, is_upload_session);
                if !err.is_retryable() {
                    return PolicyDecision::Fail(err);
                }
                if first_retryable.is_none() {
                    first_retryable = Some(err);
                }
            }
            if let Some(err) = first_retryable {
                return PolicyDecision::from_error(err);
            }
        }
        return PolicyDecision::Ok(on_ok(resp));
    }
    if resp.status.is_success() {
        return PolicyDecision::Ok(on_ok(resp));
    }
    dav_error_decision(
        context,
        resp.status,
        &resp.headers,
        &resp.body,
        is_upload_session,
    )
}

fn classify_dav_status(
    context: &str,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
    is_upload_session: bool,
) -> Error {
    let retry_after = parse_retry_after(headers);
    let snippet = String::from_utf8_lossy(&body[..body.len().min(200)]);
    let msg = format!("{context}: HTTP {} ({snippet})", status.as_u16());
    let mut err = match status.as_u16() {
        401 | 403 => Error::new(ErrorKind::PermissionDenied, RetryClass::Permanent, msg),
        404 | 410 if is_upload_session => {
            Error::new(ErrorKind::NotFound, RetryClass::SessionExpired, msg)
        }
        404 | 410 => Error::new(ErrorKind::NotFound, RetryClass::Permanent, msg),
        408 => Error::new(ErrorKind::Timeout, RetryClass::Retryable, msg),
        409 | 412 => Error::new(ErrorKind::PreconditionFailed, RetryClass::Permanent, msg),
        423 => Error::new(ErrorKind::LockBusy, RetryClass::Retryable, msg),
        429 | 503 => Error::new(ErrorKind::RateLimited, RetryClass::Throttled, msg),
        507 => Error::new(ErrorKind::QuotaExceeded, RetryClass::Permanent, msg),
        500..=599 => Error::new(ErrorKind::Network, RetryClass::Retryable, msg),
        _ => Error::new(ErrorKind::Protocol, RetryClass::Permanent, msg),
    };
    if let Some(ra) = retry_after {
        err = err.with_retry_after(ra);
    }
    err
}

fn encode_url_path(path: &str) -> String {
    crate::common::http::percent_encode_path(path)
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_path(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                decode_hex_nibble(bytes[i + 1]),
                decode_hex_nibble(bytes[i + 2]),
            )
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[async_trait]
impl StorageBackend for WebdavBackend {
    /// Engine transfer retries share this account's control-plane retry bucket with the
    /// backend's own HTTP retries, so the two layers cannot each spend a full budget.
    fn retry_quota(&self) -> Option<Arc<dyn rship_core::RetryQuota>> {
        Some(self.inner.control_limiter.clone())
    }

    fn name(&self) -> &str {
        &self.inner.cfg.remote_name
    }

    fn kind(&self) -> &'static str {
        "webdav"
    }

    fn endpoint_identity(&self) -> String {
        self.inner.identity.clone()
    }

    fn capabilities(&self) -> Capabilities {
        let supports_chunked = self.inner.chunked_root.is_some();
        let single_shot_max = if supports_chunked {
            self.inner
                .cfg
                .single_shot_max_bytes
                .unwrap_or(DEFAULT_WEBDAV_SINGLE_SHOT_MAX)
        } else {
            u64::MAX
        };
        let default_chunk = self
            .inner
            .cfg
            .default_chunk_size
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_WEBDAV_CHUNK_SIZE);

        Capabilities {
            // No server-guaranteed content hash. Nextcloud/ownCloud `OC-Checksum` values are
            // client-supplied metadata (Nextcloud never validates them), so they are only
            // used inside this backend (see `transfer.rs`) and never reported as
            // `Entry::checksum`.
            hashes: vec![],
            mtime_granularity: Duration::from_secs(1),
            can_set_mtime: self.inner.cfg.vendor.supports_oc_mtime(),
            // Nextcloud takes numbered chunks in any order; ownCloud's byte ranges are sent
            // one after another.
            upload_topology: if self.numbers_chunks() {
                UploadTopology::ParallelParts
            } else {
                UploadTopology::Sequential
            },
            chunk_alignment: if self.numbers_chunks() {
                // Nextcloud numbers chunks 1..=10,000: the planner grows the chunk size for
                // large files and rejects a file that cannot fit before uploading anything.
                ChunkAlignment::MultipleOfMaxParts {
                    align_bytes: 1,
                    max_chunk_bytes: MAX_NEXTCLOUD_CHUNK_BYTES,
                    max_parts: MAX_NEXTCLOUD_PARTS,
                }
            } else {
                ChunkAlignment::MultipleOf {
                    align_bytes: 1,
                    max_chunk_bytes: supports_chunked.then_some(MAX_NEXTCLOUD_CHUNK_BYTES),
                }
            },
            single_shot_max_bytes: single_shot_max,
            default_chunk_size: default_chunk,
            allows_duplicate_names: false,
            case_sensitive: true,
            supports_node_id: false,
            supports_range_read: true,
            supports_atomic_single_read: false,
            supports_version_pinned_read: false,
            supports_ordered_utf8_list: false,
            supports_conditional_write: false,
            supports_change_feed: false,
            supports_server_side_copy: true,
            default_write_qps: None,
            io_profile: rship_core::types::IoProfile::NETWORK,
        }
    }

    fn default_part_concurrency(&self) -> Option<usize> {
        self.numbers_chunks()
            .then_some(DEFAULT_NEXTCLOUD_PART_CONCURRENCY)
    }

    async fn stat(&self, path: &BackendPath) -> Result<Option<Entry>> {
        self.stat_impl(path).await
    }

    async fn list_stream(&self, prefix: &RelPath, recursive: bool) -> Result<EntryStream> {
        self.list_with_options(prefix, &ListOptions::new().with_recursive(recursive))
            .await
    }

    async fn list_with_options(
        &self,
        prefix: &RelPath,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        self.list_with_options_impl(prefix, options).await
    }

    async fn mkdir(&self, path: &RelPath) -> Result<()> {
        self.mkdir_verified(path).await
    }

    async fn delete(&self, path: &BackendPath) -> Result<()> {
        self.delete_impl(path).await
    }

    async fn compute_hash(&self, _path: &BackendPath, _kind: HashKind) -> Result<Option<Checksum>> {
        Ok(None)
    }

    async fn open_read(&self, path: &BackendPath, range: Option<ByteRange>) -> Result<DataSource> {
        self.open_read_impl(path, range).await
    }

    async fn open_read_entry(
        &self,
        entry: &Entry,
        path: &BackendPath,
        range: Option<ByteRange>,
    ) -> Result<DataSource> {
        self.open_read_entry_impl(entry, path, range).await
    }

    async fn put_single_shot(&self, init: &UploadInit, body: ByteStream) -> Result<Entry> {
        self.put_single_shot_impl(init, body).await
    }

    async fn begin_upload(&self, init: &UploadInit) -> Result<UploadSessionInit> {
        self.begin_upload_impl(init).await
    }

    async fn query_upload(&self, op: &OperationRecord) -> Result<UploadProgress> {
        self.query_upload_impl(op).await
    }

    async fn upload_chunk(&self, op: &OperationRecord, chunk: ChunkUpload) -> Result<ChunkAck> {
        self.upload_chunk_impl(op, chunk).await
    }

    async fn finish_upload(&self, op: &OperationRecord, parts: &[CompletedPart]) -> Result<Entry> {
        self.finish_upload_impl(op, parts).await
    }

    async fn abort_upload(&self, op: &OperationRecord) -> Result<()> {
        self.abort_upload_impl(op).await
    }

    async fn reconcile_operation(&self, op: &OperationRecord) -> Result<ReconcileOutcome> {
        self.reconcile_operation_impl(op).await
    }

    fn can_server_side_copy_from(&self, src_endpoint: &str) -> bool {
        self.can_server_side_copy_from_impl(src_endpoint)
    }

    async fn server_side_copy(
        &self,
        src_endpoint: &str,
        src_path: &BackendPath,
        init: &UploadInit,
    ) -> Result<Option<Entry>> {
        self.server_side_copy_impl(src_endpoint, src_path, init)
            .await
    }

    async fn rename(&self, path: &BackendPath, new_name: &str) -> Result<Entry> {
        self.rename_impl(path, new_name).await
    }

    async fn about(&self) -> Result<Option<StorageQuota>> {
        self.about_impl().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rship_transport::TransportConfig;

    #[test]
    fn percent_decode_path_handles_malformed_multibyte_percent_without_panic() {
        assert_eq!(
            percent_decode_path("dir/hello%20world.txt"),
            "dir/hello world.txt"
        );
        assert_eq!(percent_decode_path("dir/%aé.txt"), "dir/%aé.txt");
        assert_eq!(percent_decode_path("dir/%中.txt"), "dir/%中.txt");
    }

    #[test]
    fn plain_http_credentials_are_noticed_once_per_remote_and_loopback_is_exempt() {
        let basic = || WebdavAuth::Basic {
            username: "u".into(),
            password: "p".into(),
        };
        let notice = |url: &str, auth: WebdavAuth| {
            let mut cfg = WebdavConfig::new("dav-plain", url);
            cfg.auth = auth;
            plaintext_credentials_notice(&cfg, &Url::parse(url).unwrap())
        };
        let expect = |scheme: &str, host: &str| {
            Some(Notice::PlaintextCredentials {
                remote: "dav-plain".into(),
                scheme: scheme.into(),
                host: host.into(),
            })
        };
        assert_eq!(
            notice("http://nas.example/dav", basic()),
            expect("Basic", "nas.example")
        );
        assert_eq!(
            notice(
                "http://192.168.1.5:8080/dav",
                WebdavAuth::Bearer { token: "t".into() }
            ),
            expect("Bearer", "192.168.1.5")
        );
        for quiet in [
            "https://nas.example/dav",
            "http://localhost:8080/dav",
            "http://dav.localhost/dav",
            "http://127.0.0.1:8080/dav",
            "http://[::1]:8080/dav",
        ] {
            assert_eq!(notice(quiet, basic()), None, "{quiet}");
        }
        assert_eq!(notice("http://nas.example/dav", WebdavAuth::None), None);

        // Opening the same remote again (another job in this process) stays quiet.
        let seen: Arc<StdMutex<Vec<Notice>>> = Arc::default();
        let sink = Arc::clone(&seen);
        rship_core::notice::set_notice_hook(Arc::new(move |n| {
            lock_unpoisoned(&sink).push(n.clone());
        }));
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        for _ in 0..2 {
            let mut cfg = WebdavConfig::new("dav-plain-once", "http://nas.example/dav");
            cfg.auth = basic();
            WebdavBackend::new(cfg, transport.clone()).unwrap();
        }
        rship_core::notice::clear_notice_hook();
        let ours = lock_unpoisoned(&seen)
            .iter()
            .filter(|n| {
                matches!(n, Notice::PlaintextCredentials { remote, .. } if remote == "dav-plain-once")
            })
            .count();
        assert_eq!(ours, 1);
    }

    #[test]
    fn basic_and_bearer_auth_headers_are_marked_sensitive() {
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();

        let mut basic_cfg = WebdavConfig::new("dav-basic", "https://dav.example.com/files");
        basic_cfg.auth = WebdavAuth::Basic {
            username: "alice".into(),
            password: "super-secret-dav-password".into(),
        };
        let basic_backend = WebdavBackend::new(basic_cfg, transport.clone()).unwrap();
        let mut basic_hdrs = HeaderMap::new();
        basic_backend.apply_auth(&mut basic_hdrs);
        let basic_val = basic_hdrs
            .get(http::header::AUTHORIZATION)
            .expect("Basic Authorization header must be present");
        assert!(basic_val.is_sensitive());
        assert!(!format!("{basic_val:?}").contains("Basic "));

        let mut bearer_cfg = WebdavConfig::new("dav-bearer", "https://dav.example.com/files");
        bearer_cfg.auth = WebdavAuth::Bearer {
            token: "super-secret-dav-token-12345".into(),
        };
        let bearer_backend = WebdavBackend::new(bearer_cfg, transport.clone()).unwrap();
        let mut bearer_hdrs = HeaderMap::new();
        bearer_backend.apply_auth(&mut bearer_hdrs);
        let bearer_val = bearer_hdrs
            .get(http::header::AUTHORIZATION)
            .expect("Bearer Authorization header must be present");
        assert!(bearer_val.is_sensitive());
        assert!(!format!("{bearer_val:?}").contains("super-secret-dav-token-12345"));

        let anon_backend = WebdavBackend::new(
            WebdavConfig::new("dav-anon", "https://dav.example.com/files"),
            transport,
        )
        .unwrap();
        let mut anon_hdrs = HeaderMap::new();
        anon_backend.apply_auth(&mut anon_hdrs);
        assert!(anon_hdrs.get(http::header::AUTHORIZATION).is_none());
    }

    #[test]
    fn classify_dav_status_distinguishes_throttled_timeout_retryable_and_permanent() {
        let mut hdrs = HeaderMap::new();
        hdrs.insert(http::header::RETRY_AFTER, HeaderValue::from_static("7"));

        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            let err = classify_dav_status("op", status, &hdrs, b"busy", false);
            assert_eq!(err.kind, ErrorKind::RateLimited);
            assert_eq!(err.retry, RetryClass::Throttled);
            assert!(err.is_throttled());
            assert_eq!(err.retry_after, Some(Duration::from_secs(7)));
        }

        let timeout = classify_dav_status(
            "op",
            StatusCode::REQUEST_TIMEOUT,
            &HeaderMap::new(),
            b"",
            false,
        );
        assert_eq!(timeout.kind, ErrorKind::Timeout);
        assert_eq!(timeout.retry, RetryClass::Retryable);
        assert!(!timeout.is_throttled());

        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let err = classify_dav_status("op", status, &HeaderMap::new(), b"err", false);
            assert_eq!(err.kind, ErrorKind::Network);
            assert_eq!(err.retry, RetryClass::Retryable);
            assert!(!err.is_throttled());
        }

        let quota = classify_dav_status(
            "op",
            StatusCode::INSUFFICIENT_STORAGE,
            &HeaderMap::new(),
            b"",
            false,
        );
        assert_eq!(quota.kind, ErrorKind::QuotaExceeded);
        assert_eq!(quota.retry, RetryClass::Permanent);

        let expired =
            classify_dav_status("op", StatusCode::NOT_FOUND, &HeaderMap::new(), b"", true);
        assert_eq!(expired.kind, ErrorKind::NotFound);
        assert_eq!(expired.retry, RetryClass::SessionExpired);

        let locked = classify_dav_status(
            "op",
            StatusCode::LOCKED,
            &HeaderMap::new(),
            b"locked",
            false,
        );
        assert_eq!(locked.kind, ErrorKind::LockBusy);
        assert_eq!(locked.retry, RetryClass::Retryable);
        assert!(locked.is_retryable());
    }

    #[test]
    fn nextcloud_chunk_plan_fits_the_10000_chunk_limit_or_is_rejected_up_front() {
        use crate::webdav::config::WebdavVendor;
        use rship_core::chunking::{UploadPlan, plan_upload};
        const GIB: u64 = 1 << 30;

        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        let mut cfg = WebdavConfig::new("nc", "https://cloud.example.com/remote.php/dav/files/a");
        cfg.vendor = WebdavVendor::Nextcloud;
        let nc = WebdavBackend::new(cfg, transport.clone()).unwrap();
        let caps = nc.capabilities();

        // 120 GiB at the 10 MiB default chunk would be 12,288 chunks: it used to fail at
        // chunk 10,001 after sending ~97.7 GiB, on every retry.
        match plan_upload(120 * GIB, &caps, None).unwrap() {
            UploadPlan::Resumable {
                chunk_size,
                total_parts,
                ..
            } => {
                assert!(total_parts <= MAX_NEXTCLOUD_PARTS, "{total_parts}");
                assert!(chunk_size <= MAX_NEXTCLOUD_CHUNK_BYTES);
            }
            other => panic!("{other:?}"),
        }
        // Small files keep the configured chunk size.
        match plan_upload(GIB, &caps, None).unwrap() {
            UploadPlan::Resumable { chunk_size, .. } => {
                assert_eq!(chunk_size, DEFAULT_WEBDAV_CHUNK_SIZE);
            }
            other => panic!("{other:?}"),
        }
        // More than 10,000 x 100 MiB cannot be uploaded at all: rejected before any request.
        let err = plan_upload(1024 * GIB, &caps, None).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidGeometry, "{err:?}");
        assert!(err.message().contains("10000 chunks"), "{err}");

        // Byte-range chunk naming (ownCloud and others) has no chunk-count limit.
        let mut oc = WebdavConfig::new("oc", "https://oc.example.com/remote.php/dav/files/a");
        oc.vendor = WebdavVendor::Owncloud;
        let oc = WebdavBackend::new(oc, transport).unwrap();
        assert!(matches!(
            oc.capabilities().chunk_alignment,
            ChunkAlignment::MultipleOf { .. }
        ));
    }

    #[test]
    fn href_to_rel_handles_case_insensitive_scheme_and_encoded_base_url() {
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        let cfg = WebdavConfig::new("dav-enc", "https://dav.example.com/my files/café");
        let backend = WebdavBackend::new(cfg, transport).unwrap();
        assert_eq!(
            backend.url_for_rel("sub dir/a b.txt"),
            "https://dav.example.com/my%20files/caf%C3%A9/sub%20dir/a%20b.txt"
        );
        assert_eq!(
            backend.dir_url_for_rel("sub dir"),
            "https://dav.example.com/my%20files/caf%C3%A9/sub%20dir/"
        );
        assert_eq!(
            backend.dir_url_for_rel(""),
            "https://dav.example.com/my%20files/caf%C3%A9/"
        );
        let (raw, rel) = backend
            .href_to_rel("HTTPS://dav.example.com/my%20files/caf%C3%A9/sub%20dir/a%20b.txt")
            .expect("uppercase HTTPS scheme must match");
        assert_eq!(raw, "sub dir/a b.txt");
        assert_eq!(rel.as_str(), "sub dir/a b.txt");

        let (raw2, rel2) = backend
            .href_to_rel("HTTP://dav.example.com/my%20files/caf%C3%A9/note.txt")
            .expect("uppercase HTTP scheme must match");
        assert_eq!(raw2, "note.txt");
        assert_eq!(rel2.as_str(), "note.txt");
    }
}
