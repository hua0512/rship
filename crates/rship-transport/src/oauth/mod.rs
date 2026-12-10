//! Shared OAuth 2.0 Desktop PKCE loopback (`127.0.0.1:0`), atomic `0600` token
//! persistence, and single-flight `401` refresh manager shared across all OAuth2
//! cloud backends (Google Drive, Microsoft OneDrive, future Dropbox/Box/etc.).

mod pkce;
mod store;
#[cfg(test)]
mod tests;

use async_trait::async_trait;
use rship_core::clock::Clock;
use rship_core::notice::{Notice, emit_notice};
use rship_core::{Error, ErrorKind, Result, RetryClass};
use serde::{Deserialize, Deserializer, Serialize};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard};

use crate::{HttpTransport, LimiterScope, parse_retry_after};

pub use pkce::{DEFAULT_OAUTH_CALLBACK_PORT, PkceConfig, PkceSession};
pub use store::{FileTokenStore, InMemoryTokenStore, TokenLockAttempt, TokenStore};

/// Proactive refresh window before token expiry (seconds).
pub const PROACTIVE_REFRESH_MARGIN_SECS: i64 = 60;

const OAUTH_LOCK_TIMEOUT: Duration = Duration::from_secs(300);
const OAUTH_LOCK_WAIT_NOTICE_AFTER: Duration = Duration::from_millis(1500);
/// Drain wait after which exit announces it is finishing a token refresh.
const REFRESH_DRAIN_NOTICE_AFTER: Duration = Duration::from_secs(1);
const MAX_OAUTH_TRANSIENT_OPEN_RETRIES: u32 = 16;

/// Count of shielded refresh tasks still persisting a rotated refresh token. Production uses
/// the process-wide [`INFLIGHT_REFRESHES`]; tests build private registries so refreshes in
/// tests running in parallel never affect each other's drains.
struct InflightRefreshRegistry {
    count: AtomicUsize,
    notify: Notify,
    /// Set when a drain timed out while refreshes were still in flight; reset whenever the
    /// in-flight count enters or leaves zero. Later drains return at once while it is set, so
    /// repeated drains on one exit path share a single budget.
    gave_up: AtomicBool,
}

static INFLIGHT_REFRESHES: LazyLock<InflightRefreshRegistry> =
    LazyLock::new(InflightRefreshRegistry::new);

/// Counts one refresh as in flight on its registry until dropped.
struct InflightRefreshGuard<'a>(&'a InflightRefreshRegistry);

impl InflightRefreshRegistry {
    fn new() -> Self {
        Self {
            count: AtomicUsize::new(0),
            notify: Notify::new(),
            gave_up: AtomicBool::new(false),
        }
    }

    fn enter(&self) -> InflightRefreshGuard<'_> {
        if self.count.fetch_add(1, Ordering::AcqRel) == 0 {
            self.gave_up.store(false, Ordering::Release);
        }
        InflightRefreshGuard(self)
    }

    /// See [`drain_inflight_refreshes`].
    async fn drain(&self, timeout: Duration) {
        if self.count.load(Ordering::Acquire) == 0 || self.gave_up.load(Ordering::Acquire) {
            return;
        }
        let wait = async {
            loop {
                let notified = self.notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.count.load(Ordering::Acquire) == 0 {
                    break;
                }
                notified.await;
            }
        };
        tokio::pin!(wait);
        let notice_after = REFRESH_DRAIN_NOTICE_AFTER.min(timeout);
        if tokio::time::timeout(notice_after, &mut wait).await.is_ok() {
            return;
        }
        rship_core::notice::emit_notice(&rship_core::notice::Notice::RefreshDrain {
            waited: notice_after,
            timeout,
        });
        if tokio::time::timeout(timeout.saturating_sub(notice_after), &mut wait)
            .await
            .is_err()
            && self.count.load(Ordering::Acquire) > 0
        {
            self.gave_up.store(true, Ordering::Release);
        }
    }
}

impl Drop for InflightRefreshGuard<'_> {
    fn drop(&mut self) {
        let reg = self.0;
        if reg.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            reg.gave_up.store(false, Ordering::Release);
            reg.notify.notify_waiters();
        }
    }
}

/// Wait up to `timeout` for any in-flight shielded OAuth2 refresh tasks in this
/// process to finish persisting their rotated refresh tokens and releasing their
/// `<token_file>.lock` guards.
///
/// Idempotent and safe to call when no refresh is in flight (returns immediately).
/// Repeated calls share one budget: once a drain has timed out on the refreshes still in
/// flight, later calls return immediately until those refreshes finish. A wait longer than
/// `1s` emits [`rship_core::notice::Notice::RefreshDrain`] once.
pub async fn drain_inflight_refreshes(timeout: Duration) {
    INFLIGHT_REFRESHES.drain(timeout).await;
}

fn default_bearer() -> String {
    "Bearer".to_string()
}

fn deserialize_null_bearer<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_else(default_bearer))
}

/// `""` (or whitespace) means "no value": some IdPs send `"refresh_token": ""` on refresh.
fn deserialize_non_empty_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.filter(|s| !s.trim().is_empty()))
}

fn has_refresh_token(token: &OAuthToken) -> bool {
    token
        .refresh_token
        .as_deref()
        .is_some_and(|rt| !rt.trim().is_empty())
}

fn deserialize_null_i64<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<i64>::deserialize(deserializer)?.unwrap_or(0))
}

/// Normalized OAuth 2.0 bearer token persisted on disk or held in memory.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthToken {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(
        default = "default_bearer",
        deserialize_with = "deserialize_null_bearer"
    )]
    pub token_type: String,
    #[serde(
        default,
        alias = "expires_at_unix",
        deserialize_with = "deserialize_null_i64"
    )]
    pub expires_at_unix_secs: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl std::fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthToken")
            .field(
                "access_token",
                &if self.access_token.is_empty() {
                    "<empty>"
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_type", &self.token_type)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("scope", &self.scope)
            .finish()
    }
}

impl OAuthToken {
    /// Compute the proactive refresh margin for a token minted with `ttl_secs`
    /// (`expires_in`). Clamps `ttl / 2` to `[0, PROACTIVE_REFRESH_MARGIN_SECS]` so
    /// short-lived tokens (e.g. `expires_in = 30` or `60`) do not refresh on every call.
    pub fn effective_refresh_margin_for_ttl(ttl_secs: i64) -> i64 {
        (ttl_secs.max(1) / 2).clamp(0, PROACTIVE_REFRESH_MARGIN_SECS)
    }

    /// Returns `true` when `access_token` is non-empty and still has more than
    /// `refresh_margin_secs` (clamped to `[0, PROACTIVE_REFRESH_MARGIN_SECS]`)
    /// remaining before expiry.
    pub fn is_valid_at_with_margin(&self, now_unix_secs: i64, refresh_margin_secs: i64) -> bool {
        let margin = refresh_margin_secs.clamp(0, PROACTIVE_REFRESH_MARGIN_SECS);
        !self.access_token.is_empty()
            && self.expires_at_unix_secs > now_unix_secs.saturating_add(margin)
    }

    /// Returns `true` when `access_token` is non-empty and still has more than
    /// `PROACTIVE_REFRESH_MARGIN_SECS` remaining before expiry.
    pub fn is_valid_at(&self, now_unix_secs: i64) -> bool {
        self.is_valid_at_with_margin(now_unix_secs, PROACTIVE_REFRESH_MARGIN_SECS)
    }

    /// Inverse convenience check used by callers checking expiration.
    pub fn is_expired_at(&self, now_unix_secs: i64) -> bool {
        !self.is_valid_at(now_unix_secs)
    }
}

/// On-disk JSON representation preserving backward compatibility with legacy
/// `OAuthToken` files while persisting optional per-token proactive refresh margins.
#[derive(Clone, Serialize, Deserialize)]
struct StoredOAuthToken {
    #[serde(flatten)]
    token: OAuthToken,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh_margin_secs: Option<i64>,
}

/// Provider-agnostic OAuth bearer token provider with single-flight `401` refresh.
#[async_trait]
pub trait OAuthProvider: Send + Sync {
    /// Stable principal identifier used for rate-limiter & delta-inventory scoping.
    fn principal(&self) -> &str;

    /// Obtain a valid Bearer access token (proactively refreshing if close to expiry).
    async fn access_token(&self) -> Result<String>;

    /// Force a single-flight token refresh after an HTTP `401 Unauthorized` response.
    /// If another concurrent request already refreshed `rejected_token`, returns the
    /// newly cached token without triggering a redundant token endpoint call.
    async fn force_refresh(&self, rejected_token: &str) -> Result<String>;
}

/// Static bearer token provider for tests or ephemeral tokens.
///
/// Parameter order is `(principal, token)`: `principal` identifies the account
/// for rate-limiter and delta-inventory scoping, while `token` is the raw bearer secret.
#[derive(Clone)]
pub struct StaticBearerAuth {
    principal: String,
    token: String,
}

impl std::fmt::Debug for StaticBearerAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticBearerAuth")
            .field("principal", &self.principal)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

impl StaticBearerAuth {
    /// Construct a static bearer auth provider from `(principal, token)`.
    ///
    /// Pass the account/user identifier first (`principal`) and the bearer secret
    /// second (`token`).
    pub fn new(principal: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            principal: principal.into(),
            token: token.into(),
        }
    }
}

#[async_trait]
impl OAuthProvider for StaticBearerAuth {
    fn principal(&self) -> &str {
        &self.principal
    }

    async fn access_token(&self) -> Result<String> {
        Ok(self.token.clone())
    }

    async fn force_refresh(&self, _rejected_token: &str) -> Result<String> {
        Err(Error::new(
            ErrorKind::PermissionDenied,
            RetryClass::Permanent,
            "static bearer token rejected (401) and no refresh credentials are configured",
        ))
    }
}

#[derive(Deserialize)]
struct TokenEndpointResponse {
    access_token: String,
    /// An empty value is treated as absent, so the existing refresh token is kept.
    #[serde(default, deserialize_with = "deserialize_non_empty_string")]
    refresh_token: Option<String>,
    #[serde(default)]
    token_type: Option<String>,
    #[serde(default = "default_expires_in")]
    expires_in: i64,
    #[serde(default)]
    scope: Option<String>,
}

fn default_expires_in() -> i64 {
    3600
}

/// Configuration for [`OAuth2TokenManager`].
#[derive(Clone)]
pub struct OAuth2RefreshConfig {
    pub principal: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub token_url: String,
    /// Optional `scope` sent on `refresh_token` grant (required by Microsoft Graph,
    /// omitted by Google OAuth2).
    pub refresh_scope: Option<String>,
    /// Human-readable guidance when no `refresh_token` is persisted.
    pub missing_refresh_hint: String,
    /// Optional extra hint appended to HTTP refresh errors (e.g. Google Testing 7-day note).
    pub refresh_error_hint: Option<String>,
}

impl std::fmt::Debug for OAuth2RefreshConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2RefreshConfig")
            .field("principal", &self.principal)
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_url", &self.token_url)
            .field("refresh_scope", &self.refresh_scope)
            .finish()
    }
}

#[derive(Clone)]
struct CachedToken {
    token: OAuthToken,
    refresh_margin_secs: Option<i64>,
    /// `true` while this token was minted by a refresh but could not be written to the
    /// [`TokenStore`]. The in-memory copy is then authoritative: IdPs such as Microsoft
    /// rotate refresh tokens, so the persisted record holds an already-revoked one.
    unpersisted: bool,
}

impl CachedToken {
    fn effective_refresh_margin_secs(&self) -> i64 {
        self.refresh_margin_secs
            .unwrap_or(PROACTIVE_REFRESH_MARGIN_SECS)
            .clamp(0, PROACTIVE_REFRESH_MARGIN_SECS)
    }

    fn is_valid_at(&self, now_unix_secs: i64) -> bool {
        self.token
            .is_valid_at_with_margin(now_unix_secs, self.effective_refresh_margin_secs())
    }
}

enum CachedState {
    Unloaded,
    Loaded(Option<CachedToken>),
}

struct RefreshLockGuard(Option<Box<dyn Send>>);

impl RefreshLockGuard {
    /// Release any underlying OS file lock on the blocking threadpool so async
    /// worker threads are never stalled by file unlock/close syscalls.
    async fn release(mut self) {
        if let Some(lock) = self.0.take() {
            let _ = tokio::task::spawn_blocking(move || drop(lock)).await;
        }
    }
}

/// Single-flight OAuth2 refresh manager usable by any OAuth2 cloud provider.
pub struct OAuth2TokenManager {
    cfg: Arc<OAuth2RefreshConfig>,
    transport: HttpTransport,
    store: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock>,
    cached: Arc<Mutex<CachedState>>,
    max_retries: u32,
    base_delay: Duration,
    max_delay: Duration,
}

impl OAuth2TokenManager {
    pub fn new(
        cfg: OAuth2RefreshConfig,
        transport: HttpTransport,
        store: Arc<dyn TokenStore>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        Ok(Self {
            cfg: Arc::new(cfg),
            transport,
            store,
            clock,
            cached: Arc::new(Mutex::new(CachedState::Unloaded)),
            max_retries: 4,
            base_delay: Duration::from_millis(200),
            max_delay: Duration::from_secs(30),
        })
    }

    /// Override the bounded retry policy used on transient OAuth2 token endpoint errors
    /// (`429`, `408`, `5xx`, and retryable transport/timeout errors).
    pub fn with_retry_config(
        mut self,
        max_retries: u32,
        base_delay: Duration,
        max_delay: Duration,
    ) -> Self {
        self.max_retries = max_retries;
        self.base_delay = base_delay;
        self.max_delay = max_delay;
        self
    }

    async fn load_store(&self) -> Result<Option<CachedToken>> {
        load_token_store(&self.store).await
    }

    async fn lock_store_refresh(&self) -> Result<RefreshLockGuard> {
        let start = Instant::now();
        let mut waited = Duration::ZERO;
        let mut attempt = 0u32;
        let mut consecutive_transient = 0u32;
        let mut noticed = false;

        loop {
            let store = Arc::clone(&self.store);
            let outcome = tokio::task::spawn_blocking(move || store.try_lock_refresh_once())
                .await
                .map_err(|e| {
                    Error::protocol(format!("OAuth2 token store lock task failed: {e}"))
                })??;

            match outcome {
                TokenLockAttempt::NotNeeded => return Ok(RefreshLockGuard(None)),
                TokenLockAttempt::Acquired(lock) => return Ok(RefreshLockGuard(Some(lock))),
                TokenLockAttempt::Unsupported => {
                    // Custom store only implements blocking `lock_refresh`: acquire it off
                    // the async worker pool so worker threads never block. Note that
                    // dropping the caller future cannot interrupt a blocking `lock_refresh`.
                    let store = Arc::clone(&self.store);
                    let guard = tokio::task::spawn_blocking(move || store.lock_refresh())
                        .await
                        .map_err(|e| {
                            Error::protocol(format!(
                                "OAuth2 token store blocking lock task failed: {e}"
                            ))
                        })??;
                    return Ok(RefreshLockGuard(guard));
                }
                TokenLockAttempt::TransientContention(err) => {
                    consecutive_transient = consecutive_transient.saturating_add(1);
                    if consecutive_transient >= MAX_OAUTH_TRANSIENT_OPEN_RETRIES {
                        return Err(err);
                    }
                    let elapsed = if self.clock.is_instant_sleep() {
                        waited
                    } else {
                        start.elapsed().max(waited)
                    };
                    if elapsed >= OAUTH_LOCK_TIMEOUT {
                        return Err(err);
                    }
                    let remaining = OAUTH_LOCK_TIMEOUT.saturating_sub(elapsed);
                    let delay =
                        oauth_poll_delay_with_jitter(attempt, self.clock.as_ref()).min(remaining);
                    attempt = attempt.saturating_add(1);
                    self.clock.sleep(delay).await;
                    waited = waited.saturating_add(delay);
                }
                TokenLockAttempt::Busy => {
                    consecutive_transient = 0;
                    let elapsed = if self.clock.is_instant_sleep() {
                        waited
                    } else {
                        start.elapsed().max(waited)
                    };
                    if !noticed && elapsed >= OAUTH_LOCK_WAIT_NOTICE_AFTER {
                        noticed = true;
                        tracing::info!(
                            principal = %self.cfg.principal,
                            waited_ms = elapsed.as_millis() as u64,
                            "waiting for another rship process refreshing OAuth2 token"
                        );
                        emit_notice(&Notice::LockWait {
                            resource: "oauth2_refresh".to_string(),
                            remote: Some(self.cfg.principal.clone()),
                            waited: elapsed,
                            timeout: OAUTH_LOCK_TIMEOUT,
                        });
                    }
                    if elapsed >= OAUTH_LOCK_TIMEOUT {
                        return Err(Error::lock_busy(format!(
                            "timed out after {}s waiting for the OAuth2 token refresh lock for `{}` held by another rship process",
                            OAUTH_LOCK_TIMEOUT.as_secs(),
                            self.cfg.principal
                        )));
                    }
                    let remaining = OAUTH_LOCK_TIMEOUT.saturating_sub(elapsed);
                    let delay =
                        oauth_poll_delay_with_jitter(attempt, self.clock.as_ref()).min(remaining);
                    attempt = attempt.saturating_add(1);
                    self.clock.sleep(delay).await;
                    waited = waited.saturating_add(delay);
                }
            }
        }
    }

    async fn refresh_locked(
        &self,
        guard: OwnedMutexGuard<CachedState>,
        rejected_token: Option<&str>,
    ) -> Result<String> {
        let lock_guard = self.lock_store_refresh().await?;

        // Shield the entire critical section (re-read, token POST, body read, parse,
        // store persist, shared cache update, and `<token_file>.lock` release) inside a
        // spawned task so dropping/cancelling the caller future can never strand a
        // rotated refresh token or drop `<token_file>.lock` before persistence completes.
        let inflight_guard = INFLIGHT_REFRESHES.enter();
        let deps = RefreshDeps {
            cfg: Arc::clone(&self.cfg),
            transport: self.transport.clone(),
            store: Arc::clone(&self.store),
            clock: Arc::clone(&self.clock),
            max_retries: self.max_retries,
            base_delay: self.base_delay,
            max_delay: self.max_delay,
        };
        let rejected_owned = rejected_token.map(str::to_string);

        let handle = tokio::spawn(async move {
            let _inflight = inflight_guard;
            let mut guard = guard;
            let res = refresh_with_store_lock(&deps, &mut guard, rejected_owned.as_deref()).await;
            lock_guard.release().await;
            drop(guard);
            res
        });

        handle
            .await
            .map_err(|e| Error::protocol(format!("OAuth2 refresh task failed: {e}")))?
    }
}

async fn load_token_store(store: &Arc<dyn TokenStore>) -> Result<Option<CachedToken>> {
    let store = Arc::clone(store);
    let loaded = tokio::task::spawn_blocking(move || store.load_with_margin())
        .await
        .map_err(|e| Error::protocol(format!("OAuth2 token store load task failed: {e}")))??;
    Ok(loaded.map(|(token, refresh_margin_secs)| CachedToken {
        token,
        refresh_margin_secs,
        unpersisted: false,
    }))
}

async fn save_token_store(
    store: &Arc<dyn TokenStore>,
    token: OAuthToken,
    refresh_margin_secs: Option<i64>,
) -> Result<()> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || store.save_with_margin(&token, refresh_margin_secs))
        .await
        .map_err(|e| Error::protocol(format!("OAuth2 token store save task failed: {e}")))?
}

/// Limiter scope for OAuth2 token refreshes.
///
/// The shared cooldown file is keyed only by quota group and plane, so the quota group is
/// derived from the token endpoint and principal: a `429` from one provider's token
/// endpoint must never pause refreshes for unrelated providers or accounts.
fn oauth_refresh_limiter_scope(cfg: &OAuth2RefreshConfig) -> LimiterScope {
    LimiterScope::new("oauth2", &cfg.principal).with_quota_group(format!(
        "oauth2\0{}\0{}",
        cfg.token_url.trim(),
        cfg.principal
    ))
}

/// What the shielded refresh task owns: the manager's configuration, transport, token
/// store, clock and retry settings.
struct RefreshDeps {
    cfg: Arc<OAuth2RefreshConfig>,
    transport: HttpTransport,
    store: Arc<dyn TokenStore>,
    clock: Arc<dyn Clock>,
    max_retries: u32,
    base_delay: Duration,
    max_delay: Duration,
}

async fn refresh_with_store_lock(
    deps: &RefreshDeps,
    guard: &mut CachedState,
    rejected_token: Option<&str>,
) -> Result<String> {
    let cfg: &OAuth2RefreshConfig = &deps.cfg;
    let (transport, store, clock) = (&deps.transport, &deps.store, &deps.clock);
    let (max_retries, base_delay, max_delay) = (deps.max_retries, deps.base_delay, deps.max_delay);
    // A previous refresh could not persist its (possibly rotated) token: retry the save
    // first. While it still fails, keep using the in-memory token and do NOT adopt the
    // stale persisted record, whose refresh_token the IdP may already have revoked.
    let mut memory_is_authoritative = false;
    if let CachedState::Loaded(Some(cached)) = &mut *guard
        && cached.unpersisted
    {
        match save_token_store(store, cached.token.clone(), cached.refresh_margin_secs).await {
            Ok(()) => cached.unpersisted = false,
            Err(e) => {
                tracing::warn!(
                    principal = %cfg.principal,
                    "OAuth2 token store still unwritable; keeping rotated token in memory: {e}"
                );
                memory_is_authoritative = true;
            }
        }
    }

    // Re-read the backing store under the cross-process lock: if another
    // process/instance already refreshed (and potentially rotated the
    // refresh_token), adopt that valid token and skip the HTTP refresh.
    if !memory_is_authoritative && let Some(mut fresh) = load_token_store(store).await? {
        // Never trade a usable in-memory refresh token for a persisted record without one
        // (written by an older rship, another tool, or a hand edit): the refresh token is
        // the only credential that survives the access token's expiry.
        if !has_refresh_token(&fresh.token)
            && let CachedState::Loaded(Some(current)) = &*guard
            && has_refresh_token(&current.token)
        {
            tracing::warn!(
                principal = %cfg.principal,
                "OAuth2 token store record has no refresh token; keeping the one held in memory"
            );
            fresh.token.refresh_token = current.token.refresh_token.clone();
        }
        let now = clock.now_unix_secs();
        let not_rejected =
            rejected_token.is_none_or(|rejected| fresh.token.access_token != rejected);
        if not_rejected && fresh.is_valid_at(now) {
            let access = fresh.token.access_token.clone();
            *guard = CachedState::Loaded(Some(fresh));
            return Ok(access);
        }
        // Adopt the freshest persisted record even when expired/rejected so we
        // use any rotated `refresh_token` written by a peer.
        *guard = CachedState::Loaded(Some(fresh));
    }

    let current = match guard {
        CachedState::Loaded(opt) => opt.as_ref(),
        CachedState::Unloaded => None,
    };
    let refresh_token = current
        .and_then(|c| c.token.refresh_token.clone())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::new(
                ErrorKind::PermissionDenied,
                RetryClass::Permanent,
                format!(
                    "no OAuth refresh_token available; {}",
                    cfg.missing_refresh_hint
                ),
            )
        })?;
    let prev_scope = current.and_then(|c| c.token.scope.clone());

    let mut form: Vec<(&str, &str)> = vec![
        ("grant_type", "refresh_token"),
        ("client_id", cfg.client_id.as_str()),
        ("refresh_token", refresh_token.as_str()),
    ];
    if let Some(sec) = cfg.client_secret.as_deref().filter(|s| !s.is_empty()) {
        form.push(("client_secret", sec));
    }
    if let Some(scope) = cfg
        .refresh_scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        form.push(("scope", scope));
    }

    let limiter = transport.control_limiter_for(oauth_refresh_limiter_scope(cfg));
    let hint_suffix = cfg
        .refresh_error_hint
        .as_deref()
        .map(|h| format!(" ({h})"))
        .unwrap_or_default();

    // This retry loop mirrors `common::http::execute_with_policy` in `rship-backends`, which
    // this crate cannot depend on. It also differs on purpose: it sleeps on the manager's
    // clock, runs inside the shielded task that holds the cross-process refresh lock, and
    // treats every non-transient error as a permanent credential failure with the IdP hint.
    // Keep its retry-quota and throttle-cooldown accounting in step with the shared loop.
    let mut attempt: u32 = 0;
    let mut had_timeout = false;
    let body = loop {
        limiter.acquire_send_permit().await;
        let req = transport.control_client().post(&cfg.token_url).form(&form);

        let step_err = match transport
            .send_control_request("refresh OAuth2 token", req)
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                let headers = resp.headers().clone();
                match transport.read_control_body(resp).await {
                    Ok(body) if status.is_success() => {
                        limiter.record_success(attempt > 0, had_timeout);
                        break body;
                    }
                    Ok(body) => {
                        let msg = String::from_utf8_lossy(&body);
                        let err_msg = format!(
                            "OAuth2 token refresh failed (HTTP {}): {}{hint_suffix}",
                            status.as_u16(),
                            msg.trim()
                        );
                        let retry_after = parse_retry_after(&headers);
                        if status.as_u16() == 429 {
                            Error::rate_limited(err_msg, retry_after)
                        } else if status.as_u16() == 408 {
                            let mut err = Error::timeout(err_msg);
                            if let Some(ra) = retry_after {
                                err = err.with_retry_after(ra);
                            }
                            err
                        } else if status.is_server_error() {
                            let retry = if status.as_u16() == 503 {
                                RetryClass::Throttled
                            } else {
                                RetryClass::Retryable
                            };
                            let mut err = Error::new(ErrorKind::Network, retry, err_msg);
                            if let Some(ra) = retry_after {
                                err = err.with_retry_after(ra);
                            }
                            err
                        } else {
                            return Err(Error::new(
                                ErrorKind::PermissionDenied,
                                RetryClass::Permanent,
                                err_msg,
                            ));
                        }
                    }
                    Err(e) => e,
                }
            }
            Err(e) => e,
        };

        if !step_err.is_retryable() {
            return Err(step_err);
        }
        let is_timeout = step_err.kind == ErrorKind::Timeout;
        let is_throttled = step_err.is_throttled();
        had_timeout |= is_timeout;
        if is_throttled {
            limiter.record_throttle();
        }
        if attempt < max_retries && limiter.try_acquire_retry_quota(is_timeout) {
            attempt += 1;
            let delay = limiter.backoff_delay(attempt, base_delay, max_delay, step_err.retry_after);
            if is_throttled {
                let local_pause = step_err
                    .retry_after
                    .unwrap_or(Duration::ZERO)
                    .min(max_delay);
                let signal = step_err.retry_after.unwrap_or(delay);
                let shared_window = signal
                    .max(crate::MIN_SHARED_THROTTLE_COOLDOWN)
                    .min(max_delay);
                limiter.record_throttle_cooldown(local_pause, shared_window);
            }
            if !delay.is_zero() {
                clock.sleep(delay).await;
            }
            continue;
        }
        if is_throttled {
            let local_pause = step_err
                .retry_after
                .unwrap_or(Duration::ZERO)
                .min(max_delay);
            let signal = step_err.retry_after.unwrap_or(Duration::ZERO);
            let shared_window = signal
                .max(crate::MIN_SHARED_THROTTLE_COOLDOWN)
                .min(max_delay);
            limiter.record_throttle_cooldown(local_pause, shared_window);
        }
        return Err(step_err.with_retries_exhausted());
    };

    let parsed: TokenEndpointResponse = serde_json::from_slice(&body)
        .map_err(|e| Error::protocol(format!("parse OAuth2 refresh response: {e}")))?;

    let now = clock.now_unix_secs();
    let ttl = parsed.expires_in.max(1);
    let margin = OAuthToken::effective_refresh_margin_for_ttl(ttl);
    let updated = OAuthToken {
        access_token: parsed.access_token.clone(),
        // Most IdPs omit refresh_token on refresh responses — preserve existing one!
        refresh_token: parsed.refresh_token.or(Some(refresh_token)),
        token_type: parsed.token_type.unwrap_or_else(default_bearer),
        expires_at_unix_secs: now + ttl,
        scope: parsed.scope.or(prev_scope),
    };
    // Update memory FIRST: the IdP may have rotated (and revoked) the old refresh token,
    // so losing `updated` on a failed save would strand the credential.
    *guard = CachedState::Loaded(Some(CachedToken {
        token: updated.clone(),
        refresh_margin_secs: Some(margin),
        unpersisted: true,
    }));
    match save_token_store(store, updated, Some(margin)).await {
        Ok(()) => {
            if let CachedState::Loaded(Some(cached)) = &mut *guard {
                cached.unpersisted = false;
            }
        }
        Err(e) => {
            // The access token is valid; keep serving it and retry persistence on the
            // next refresh. Surface the failure so the user can fix the token store.
            tracing::warn!(
                principal = %cfg.principal,
                "OAuth2 token refreshed but persisting it failed (will retry on next refresh): {e}"
            );
        }
    }
    Ok(parsed.access_token)
}

fn oauth_poll_delay_with_jitter(attempt: u32, clock: &dyn Clock) -> Duration {
    static JITTER_SEQ: AtomicU64 = AtomicU64::new(1);
    let base_ms: u64 = match attempt {
        0 => 5,
        1 => 10,
        2 => 20,
        3 => 35,
        _ => 40,
    };
    let seq = JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let mix = seq
        .wrapping_mul(6364136223846793005)
        .wrapping_add(u64::from(std::process::id()))
        .wrapping_add(clock.now_unix_nanos() as u64);
    let jitter_ms = (mix >> 32) % 11; // 0..=10ms -> total 5..=50ms
    Duration::from_millis((base_ms + jitter_ms).min(50))
}

#[async_trait]
impl OAuthProvider for OAuth2TokenManager {
    fn principal(&self) -> &str {
        &self.cfg.principal
    }

    async fn access_token(&self) -> Result<String> {
        let mut guard = Arc::clone(&self.cached).lock_owned().await;
        if matches!(*guard, CachedState::Unloaded) {
            let initial = self.load_store().await?;
            *guard = CachedState::Loaded(initial);
        }
        let now = self.clock.now_unix_secs();
        if let CachedState::Loaded(Some(tok)) = &*guard
            && tok.is_valid_at(now)
        {
            return Ok(tok.token.access_token.clone());
        }
        self.refresh_locked(guard, None).await
    }

    async fn force_refresh(&self, rejected_token: &str) -> Result<String> {
        let mut guard = Arc::clone(&self.cached).lock_owned().await;
        if matches!(*guard, CachedState::Unloaded) {
            let initial = self.load_store().await?;
            *guard = CachedState::Loaded(initial);
        }
        let now = self.clock.now_unix_secs();
        if let CachedState::Loaded(Some(tok)) = &*guard
            && tok.token.access_token != rejected_token
            && tok.is_valid_at(now)
        {
            return Ok(tok.token.access_token.clone());
        }
        self.refresh_locked(guard, Some(rejected_token)).await
    }
}
