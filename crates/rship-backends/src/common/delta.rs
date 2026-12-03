//! Provider-agnostic delta-cache coordination primitives shared by incremental cloud
//! drivers (Google Drive `changes.list`, and future OneDrive `/delta` or Dropbox
//! `list_folder/continue` caches).
//!
//! Deliberately protocol-neutral: each provider keeps its own native wire format and
//! storage projection while sharing:
//! - Lease owner generation for Shadow Generation bootstraps ([`make_bootstrap_lease_owner`]);
//! - Bounded jittered cross-process `"sync"` lock coalescing ([`try_acquire_sync_lock_bounded`]);
//! - The 7-step lock-free TTL + single-IPC + non-blocking try-lock + bounded-catch-up point-op
//!   L1 validation state machine ([`ensure_l1_point_op_ready`]).

use rship_core::clock::Clock;
use rship_core::state::{
    DeltaInventoryStore, DeltaScope, InventoryLockGuard, L1ValidationTracker, MetadataCacheMode,
    ScopeLocker, delta_scope_lock_key,
};
use rship_core::{ErrorKind, Result};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tracing::warn;

/// Upper bound on delta change-feed pages fetched during a lazy point-operation L1 cursor
/// check (`stat`, `mkdir`, single-file upload/delete), stale-cache healing step, or
/// `!allow_rebuild` read-only listing. Larger backlogs fall back directly to live remote
/// resolution + L0 cache instead of stalling.
pub const MAX_POINT_OP_CHANGE_PAGES: usize = 10;

/// Bounded wait for optional cross-process `"sync"` lock coalescing during incremental
/// catch-up. If another process still holds the lock after this budget, catch-up proceeds
/// without it and relies on token CAS for correctness.
pub const CATCH_UP_COALESCE_WAIT: Duration = Duration::from_secs(2);

/// Maximum token-CAS retry attempts during incremental catch-up before returning
/// [`DeltaNeedsLiveReason::CasRetriesExhausted`].
pub const MAX_CATCH_UP_CAS_ATTEMPTS: usize = 3;

/// Short negative-cache backoff (ms) when another task/process holds the `"sync"` lock
/// during a point-op L1 validation check.
pub const POINT_OP_LOCK_BUSY_BACKOFF_MS: i64 = 2_000;

/// Negative-cache backoff (ms) after a failed, incomplete, or oversized point-op L1
/// validation check (at most one `warn!` is emitted per window).
pub const POINT_OP_FAILURE_BACKOFF_MS: i64 = 30_000;

/// Policy controlling an incremental delta catch-up pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeltaCatchUpPolicy {
    /// Whether an absent/expired cursor or memory-cap overflow may trigger a leased
    /// Shadow Generation full rebuild. Must be `false` on point ops and read-only listings.
    pub allow_rebuild: bool,
    /// Optional hard cap on change-feed pages fetched during this pass.
    pub max_pages: Option<usize>,
}

/// Reason why an incremental delta catch-up asked callers to fall back to live remote APIs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaNeedsLiveReason {
    NoToken,
    TokenExpired,
    MemCapExceeded,
    MaxPagesExceeded,
    Overflowed,
    BootstrapBusy,
    CasRetriesExhausted,
}

/// Generic outcome of an incremental delta catch-up pass parameterized by the provider's
/// sync report type `R`.
#[derive(Debug)]
pub enum DeltaCatchUpOutcome<R> {
    /// Incremental change-feed catch-up succeeded (callers still inspect `R` for
    /// provider-specific incompleteness flags before trusting the snapshot).
    Fresh(R),
    /// A rebuild via leased Shadow Generation bootstrap ran and completed.
    Rebuilt(R),
    /// Callers must stream/resolve live instead of reading from L1.
    NeedsLive(DeltaNeedsLiveReason),
}

/// Configuration knobs read by [`ensure_l1_point_op_ready`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointOpValidationConfig {
    pub mode: MetadataCacheMode,
    pub l1_validation_ttl: Duration,
    pub overflow_cooldown_secs: i64,
}

/// Provider-neutral status returned by the bounded catch-up callback invoked from
/// [`ensure_l1_point_op_ready`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointOpCatchUpStatus {
    /// Cursor catch-up committed a fresh snapshot; point op may trust L1.
    Fresh,
    /// Catch-up could not confirm freshness (incomplete search, expired cursor, page cap,
    /// overflow, etc.); enter failure backoff with the supplied diagnostic detail.
    Fallback(String),
}

/// Generate a unique lease-owner string (`<host>:<pid>:<rand>`) for
/// [`DeltaInventoryStore::begin_bootstrap`].
pub fn make_bootstrap_lease_owner(clock: &dyn Clock) -> String {
    static OWNER_SEQ: AtomicU64 = AtomicU64::new(1);
    let host = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown".to_string());
    let pid = std::process::id();
    let seq = OWNER_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = seq
        .wrapping_mul(6364136223846793005)
        .wrapping_add(clock.now_unix_nanos() as u64);
    format!("{host}:{pid}:{rand:016x}")
}

/// Bounded jittered polling delay (`5ms..=50ms`) used when coalescing concurrent `"sync"`
/// lock attempts across processes.
pub fn sync_coalesce_poll_delay(attempt: u32, clock: &dyn Clock) -> Duration {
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
    let jitter_ms = (mix >> 32) % 11;
    Duration::from_millis((base_ms + jitter_ms).min(50))
}

/// Try to acquire the cross-process `"sync"` lock for `scope` with bounded jittered polling
/// up to `max_wait`, returning `Ok(None)` cleanly if contention outlasts the budget so
/// callers can fall through to token-CAS concurrency control.
pub async fn try_acquire_sync_lock_bounded(
    scope_locker: &dyn ScopeLocker,
    scope: &DeltaScope,
    clock: &dyn Clock,
    max_wait: Duration,
) -> Result<Option<InventoryLockGuard>> {
    let sync_lock_key = delta_scope_lock_key(scope, "sync");
    let start = Instant::now();
    let mut waited = Duration::ZERO;
    let mut attempt = 0u32;
    loop {
        if let Some(guard) = scope_locker.try_acquire(&sync_lock_key).await? {
            return Ok(Some(guard));
        }
        let elapsed = if clock.is_instant_sleep() {
            waited
        } else {
            start.elapsed().max(waited)
        };
        if elapsed >= max_wait {
            return Ok(None);
        }
        let remaining = max_wait.saturating_sub(elapsed);
        let delay = sync_coalesce_poll_delay(attempt, clock).min(remaining);
        attempt = attempt.saturating_add(1);
        clock.sleep(delay).await;
        waited = waited.saturating_add(delay);
    }
}

/// Record a point-op L1 validation failure into `tracker` and emit at most one `warn!`
/// per [`POINT_OP_FAILURE_BACKOFF_MS`] window.
pub fn record_point_op_l1_failure(
    tracker: &L1ValidationTracker,
    clock: &dyn Clock,
    remote_name: &str,
    detail: &str,
) {
    let now_ms = clock.now_unix_nanos().div_euclid(1_000_000);
    if tracker.record_failure_backoff(now_ms, POINT_OP_FAILURE_BACKOFF_MS) {
        warn!(
            remote = %remote_name,
            detail,
            backoff_secs = POINT_OP_FAILURE_BACKOFF_MS / 1_000,
            "point-op L1 cursor validation fell back to live remote lookup; suppressing retries for backoff window"
        );
    }
}

/// Provider-agnostic 7-step point-operation L1 validation state machine.
///
/// Never waits on any lock and never triggers a full rebuild:
/// 1. Returns `false` if not in `Auto`/`Full` or `l1_validation_ttl == 0`.
/// 2. Reads `get_validation_state` in ONE actor IPC (checking both `Auto` overflow cooldown
///    and active snapshot presence).
/// 3. If `now - validated_at <= l1_validation_ttl`, records the observed timestamp in
///    `tracker` and returns `true` with zero locks and zero RPCs.
/// 4. If `tracker.is_in_backoff(now_ms)`, returns `false` immediately.
/// 5. Performs ONE non-blocking try-lock (`sync_lock` + `scope_locker.try_acquire("sync")`);
///    if busy, backs off [`POINT_OP_LOCK_BUSY_BACKOFF_MS`] and returns `false`.
/// 6. Re-reads `get_validation_state` under the guards; returns `true` if now fresh.
/// 7. Runs `run_catch_up` with `DeltaCatchUpPolicy { allow_rebuild: false, max_pages: Some(MAX_POINT_OP_CHANGE_PAGES) }`.
///    On fallback or non-cancelled error, backs off [`POINT_OP_FAILURE_BACKOFF_MS`] (at most
///    one `warn!` per window) and returns `false`.
#[allow(clippy::too_many_arguments)]
pub async fn ensure_l1_point_op_ready<F, Fut>(
    cfg: PointOpValidationConfig,
    scope: &DeltaScope,
    inventory: &dyn DeltaInventoryStore,
    scope_locker: &dyn ScopeLocker,
    sync_lock: &Arc<Mutex<()>>,
    tracker: &L1ValidationTracker,
    clock: &dyn Clock,
    run_catch_up: F,
) -> Result<bool>
where
    F: FnOnce(DeltaCatchUpPolicy, OwnedMutexGuard<()>, Option<InventoryLockGuard>) -> Fut,
    Fut: Future<Output = Result<PointOpCatchUpStatus>>,
{
    // 1. Mode / TTL gate.
    if !matches!(cfg.mode, MetadataCacheMode::Auto | MetadataCacheMode::Full)
        || cfg.l1_validation_ttl.is_zero()
    {
        return Ok(false);
    }

    // 2. Single persisted validation + overflow state check (1 actor IPC instead of 2).
    let Some(vs) = inventory.get_validation_state(scope).await? else {
        return Ok(false);
    };
    let now_ns = clock.now_unix_nanos();
    let now_secs = now_ns.div_euclid(1_000_000_000);
    let now_ms = now_ns.div_euclid(1_000_000);
    if cfg.mode == MetadataCacheMode::Auto
        && vs.is_overflow_in_cooldown(now_secs, cfg.overflow_cooldown_secs)
    {
        return Ok(false);
    }
    if !vs.has_active_snapshot() {
        return Ok(false);
    }

    // 3. TTL fast path: zero locks, zero RPCs.
    if vs.is_fresh(now_secs, cfg.l1_validation_ttl) {
        tracker.note_validated_at(vs.validated_at);
        return Ok(true);
    }

    // 4. Negative-cache check.
    if tracker.is_in_backoff(now_ms) {
        return Ok(false);
    }

    // 5. Single non-blocking lock attempt (in-process + cross-process). Never waits.
    let Ok(local_guard) = Arc::clone(sync_lock).try_lock_owned() else {
        tracker.backoff_for_ms(now_ms, POINT_OP_LOCK_BUSY_BACKOFF_MS);
        return Ok(false);
    };
    let sync_lock_key = delta_scope_lock_key(scope, "sync");
    let cross_guard = match scope_locker.try_acquire(&sync_lock_key).await {
        Ok(Some(g)) => Some(g),
        Ok(None) => {
            tracker.backoff_for_ms(now_ms, POINT_OP_LOCK_BUSY_BACKOFF_MS);
            return Ok(false);
        }
        Err(e) if e.kind == ErrorKind::Cancelled => return Err(e),
        Err(e) => {
            record_point_op_l1_failure(tracker, clock, &scope.remote_name, &e.to_string());
            return Ok(false);
        }
    };

    // 6. Re-check validation state under the guard.
    let Some(vs2) = inventory.get_validation_state(scope).await? else {
        return Ok(false);
    };
    if !vs2.has_active_snapshot() {
        return Ok(false);
    }
    let now_secs2 = clock.now_unix_secs();
    if vs2.is_fresh(now_secs2, cfg.l1_validation_ttl) {
        tracker.note_validated_at(vs2.validated_at);
        return Ok(true);
    }

    // 7. Bounded incremental catch-up (never rebuilds).
    let policy = DeltaCatchUpPolicy {
        allow_rebuild: false,
        max_pages: Some(MAX_POINT_OP_CHANGE_PAGES),
    };
    match run_catch_up(policy, local_guard, cross_guard).await {
        Ok(PointOpCatchUpStatus::Fresh) => Ok(true),
        Ok(PointOpCatchUpStatus::Fallback(detail)) => {
            record_point_op_l1_failure(tracker, clock, &scope.remote_name, &detail);
            Ok(false)
        }
        Err(e) if e.kind == ErrorKind::Cancelled => Err(e),
        Err(e) => {
            record_point_op_l1_failure(tracker, clock, &scope.remote_name, &e.to_string());
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use rship_core::clock::VirtualClock;
    use rship_core::state::{
        BootstrapBegin, BootstrapChunkResult, BootstrapSession, DeltaChangeBatch,
        DeltaCommitOutcome, DeltaNodeRecord, InProcessScopeLocker, ValidationState,
    };
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::AtomicUsize;

    struct StubValidationStore {
        state: StdMutex<Option<ValidationState>>,
    }

    impl StubValidationStore {
        fn new() -> Self {
            Self {
                state: StdMutex::new(None),
            }
        }
    }

    #[async_trait]
    impl DeltaInventoryStore for StubValidationStore {
        async fn get_change_token(&self, _scope: &DeltaScope) -> Result<Option<String>> {
            Ok(self
                .state
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|s| s.token.clone()))
        }

        async fn apply_change_batch_cas(
            &self,
            _scope: &DeltaScope,
            batch: DeltaChangeBatch,
        ) -> Result<DeltaCommitOutcome> {
            let mut g = self.state.lock().unwrap();
            let entry = g.get_or_insert(ValidationState {
                token: None,
                validated_at: None,
                active_generation: Some(1),
                overflowed_at: None,
            });
            if let Some(tok) = batch.new_start_page_token {
                entry.token = Some(tok);
            }
            if let Some(va) = batch.validated_at {
                entry.validated_at = Some(va);
            }
            Ok(DeltaCommitOutcome::Applied)
        }

        async fn get_node(
            &self,
            _scope: &DeltaScope,
            _file_id: &str,
        ) -> Result<Option<DeltaNodeRecord>> {
            Ok(None)
        }

        async fn list_children(
            &self,
            _scope: &DeltaScope,
            _parent_id: &str,
        ) -> Result<Vec<DeltaNodeRecord>> {
            Ok(Vec::new())
        }

        async fn find_children_by_name(
            &self,
            _scope: &DeltaScope,
            _parent_id: &str,
            _name: &str,
        ) -> Result<Vec<DeltaNodeRecord>> {
            Ok(Vec::new())
        }

        async fn list_all_nodes(&self, _scope: &DeltaScope) -> Result<Vec<DeltaNodeRecord>> {
            Ok(Vec::new())
        }

        async fn clear_inventory(&self, _scope: &DeltaScope) -> Result<()> {
            *self.state.lock().unwrap() = None;
            Ok(())
        }

        async fn begin_bootstrap(
            &self,
            _scope: &DeltaScope,
            _now_unix_secs: i64,
            _owner: &str,
        ) -> Result<BootstrapBegin> {
            Ok(BootstrapBegin::Started(BootstrapSession {
                generation: 1,
                expected_active_generation: 0,
                expected_token: None,
            }))
        }

        async fn heartbeat_bootstrap(
            &self,
            _scope: &DeltaScope,
            _generation: i64,
            _now_unix_secs: i64,
        ) -> Result<bool> {
            Ok(true)
        }

        async fn write_bootstrap_chunk(
            &self,
            _scope: &DeltaScope,
            _generation: i64,
            _nodes: Vec<DeltaNodeRecord>,
            _now_unix_secs: i64,
        ) -> Result<BootstrapChunkResult> {
            Ok(BootstrapChunkResult {
                inserted: 0,
                new_dir_ids: Vec::new(),
                lease_held: true,
            })
        }

        async fn commit_bootstrap(
            &self,
            _scope: &DeltaScope,
            _session: &BootstrapSession,
            _start_page_token: Option<String>,
            _now_unix_secs: i64,
        ) -> Result<DeltaCommitOutcome> {
            Ok(DeltaCommitOutcome::Applied)
        }

        async fn abort_bootstrap(&self, _scope: &DeltaScope, _generation: i64) -> Result<()> {
            Ok(())
        }

        async fn prune_inactive_generations(
            &self,
            _scope: &DeltaScope,
            _now_unix_secs: i64,
        ) -> Result<usize> {
            Ok(0)
        }

        async fn get_validation_state(
            &self,
            _scope: &DeltaScope,
        ) -> Result<Option<ValidationState>> {
            Ok(self.state.lock().unwrap().clone())
        }
    }

    #[tokio::test]
    async fn point_op_ready_fast_path_lock_busy_and_failure_backoff() {
        let store = StubValidationStore::new();
        let locker = InProcessScopeLocker::new();
        let sync_lock = Arc::new(Mutex::new(()));
        let tracker = L1ValidationTracker::new();
        let clock = VirtualClock::new_instant_sleep(10_000);
        let scope = DeltaScope::new("od", "acct", "drive-1", "root");
        let cfg = PointOpValidationConfig {
            mode: MetadataCacheMode::Auto,
            l1_validation_ttl: Duration::from_secs(60),
            overflow_cooldown_secs: 604_800,
        };

        // Cold store (no token) returns false without invoking catch-up.
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let ready = ensure_l1_point_op_ready(
            cfg,
            &scope,
            &store,
            &locker,
            &sync_lock,
            &tracker,
            &clock,
            |_p, _lg, _cg| async move {
                calls_c.fetch_add(1, Ordering::Relaxed);
                Ok(PointOpCatchUpStatus::Fresh)
            },
        )
        .await
        .unwrap();
        assert!(!ready);
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        // Seed fresh validated snapshot -> returns true with 0 catch-up calls and updates tracker.
        store
            .apply_change_batch(
                &scope,
                DeltaChangeBatch {
                    new_start_page_token: Some("tok-1".into()),
                    validated_at: Some(10_000),
                    updated_at: 10_000,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let calls_c = Arc::clone(&calls);
        let ready = ensure_l1_point_op_ready(
            cfg,
            &scope,
            &store,
            &locker,
            &sync_lock,
            &tracker,
            &clock,
            |_p, _lg, _cg| async move {
                calls_c.fetch_add(1, Ordering::Relaxed);
                Ok(PointOpCatchUpStatus::Fresh)
            },
        )
        .await
        .unwrap();
        assert!(ready);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(!tracker.is_observed_ttl_expired(cfg.mode, cfg.l1_validation_ttl, &clock));

        // Advance past 60s TTL while sync_lock is held -> backs off 2s without waiting.
        clock.advance(Duration::from_secs(65));
        let held = sync_lock.lock().await;
        let calls_c = Arc::clone(&calls);
        let ready = ensure_l1_point_op_ready(
            cfg,
            &scope,
            &store,
            &locker,
            &sync_lock,
            &tracker,
            &clock,
            |_p, _lg, _cg| async move {
                calls_c.fetch_add(1, Ordering::Relaxed);
                Ok(PointOpCatchUpStatus::Fresh)
            },
        )
        .await
        .unwrap();
        assert!(!ready);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        drop(held);

        // Still inside 2s lock-busy backoff -> suppressed even after lock released.
        clock.advance(Duration::from_secs(1));
        let calls_c = Arc::clone(&calls);
        let ready = ensure_l1_point_op_ready(
            cfg,
            &scope,
            &store,
            &locker,
            &sync_lock,
            &tracker,
            &clock,
            |_p, _lg, _cg| async move {
                calls_c.fetch_add(1, Ordering::Relaxed);
                Ok(PointOpCatchUpStatus::Fresh)
            },
        )
        .await
        .unwrap();
        assert!(!ready);
        assert_eq!(calls.load(Ordering::Relaxed), 0);

        // Past 2s backoff -> invokes bounded catch-up once; fallback triggers 30s backoff.
        clock.advance(Duration::from_secs(2));
        let calls_c = Arc::clone(&calls);
        let ready = ensure_l1_point_op_ready(
            cfg,
            &scope,
            &store,
            &locker,
            &sync_lock,
            &tracker,
            &clock,
            |policy, _lg, _cg| async move {
                assert!(!policy.allow_rebuild);
                assert_eq!(policy.max_pages, Some(MAX_POINT_OP_CHANGE_PAGES));
                calls_c.fetch_add(1, Ordering::Relaxed);
                Ok(PointOpCatchUpStatus::Fallback("stale cursor".into()))
            },
        )
        .await
        .unwrap();
        assert!(!ready);
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Inside 30s failure backoff -> no second catch-up attempt.
        clock.advance(Duration::from_secs(15));
        let calls_c = Arc::clone(&calls);
        let ready = ensure_l1_point_op_ready(
            cfg,
            &scope,
            &store,
            &locker,
            &sync_lock,
            &tracker,
            &clock,
            |_p, _lg, _cg| async move {
                calls_c.fetch_add(1, Ordering::Relaxed);
                Ok(PointOpCatchUpStatus::Fresh)
            },
        )
        .await
        .unwrap();
        assert!(!ready);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn sync_lock_bounded_coalescing_returns_none_after_budget_on_virtual_clock() {
        let locker = InProcessScopeLocker::new();
        let clock = VirtualClock::new_instant_sleep(1_000);
        let scope = DeltaScope::new("dbx", "acct", "ns-1", "root");
        let key = delta_scope_lock_key(&scope, "sync");
        let _held = locker.acquire(&key).await.unwrap();

        let t0_ms = clock.now_unix_nanos().div_euclid(1_000_000);
        let res = try_acquire_sync_lock_bounded(&locker, &scope, &clock, CATCH_UP_COALESCE_WAIT)
            .await
            .unwrap();
        assert!(res.is_none());
        let elapsed_ms = clock.now_unix_nanos().div_euclid(1_000_000) - t0_ms;
        assert_eq!(elapsed_ms, 2_000);
    }
}
