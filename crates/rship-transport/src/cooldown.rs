//! Decoupled, provider-agnostic cross-process 429 / throttle cooldown coordination.
//!
//! Each `(quota_group, plane)` limiter scope maps to a tiny atomic JSON file under
//! `<state_dir>/cooldowns/<hash>.json` (no SQLite lock or `StateActor` coupling).
//!
//! Safety invariants:
//! - **Zero side effects when `state_dir` is absent**: [`FileCooldownStore`] never creates
//!   `state_dir` itself. If `state_dir` does not already exist on disk, reads return `None` and
//!   writes are silent no-ops. Only the direct `cooldowns/` child directory is created via
//!   non-recursive `create_dir`.
//! - **Bounded blast radius & timestamp validation**: persisted records are validated against
//!   the caller's clock (`updated_at_ms <= now + 5s`, `0 <= backoff_until_ms - updated_at_ms <= max_cooldown`,
//!   `backoff_until_ms <= now + max_cooldown + 5s`). Invalid or corrupt records are ignored on
//!   read and overwritten on write.
//! - **Serialized monotonic merge**: writes take a per-scope lock file `cooldowns/<hash>.lock`
//!   (non-blocking `try_lock` bounded at 50ms; skip on contention), re-read, merge the max of
//!   valid windows, stream to a unique sibling temp file, and rename into place with bounded
//!   retry backoff `(1, 2, 4ms)`, opportunistically sweeping stale `.*.tmp` files older than 1h.

use crate::limiter::{LimiterPlane, LimiterScope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Default hard ceiling for cross-process shared 429 cooldown windows (`30s`).
pub const DEFAULT_SHARED_COOLDOWN_MAX: Duration = Duration::from_secs(30);

/// Maximum tolerated forward clock skew (`5s`) when validating persisted cooldown timestamps.
pub const COOLDOWN_CLOCK_SKEW_TOLERANCE_MS: i64 = 5_000;

/// Maximum time a writer will retry `try_lock` on `cooldowns/<hash>.lock` before skipping.
const COOLDOWN_LOCK_RETRY_BUDGET: Duration = Duration::from_millis(50);

/// Bounded backoff intervals (ms) used when retrying transient rename contention.
const COOLDOWN_RENAME_BACKOFF_MS: [u64; 3] = [1, 2, 4];

/// Age threshold (`1 hour`) after which orphaned `cooldowns/.*.tmp` files are deleted.
const STALE_COOLDOWN_TMP_MAX_AGE: Duration = Duration::from_secs(3600);

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Optional cross-process 429 / throttle cooldown store shared across independent
/// `rship` processes hitting the same `(quota_group, plane)` scope.
pub trait SharedCooldownStore: Send + Sync + std::fmt::Debug {
    /// Maximum cooldown ceiling enforced by this store (defaults to [`DEFAULT_SHARED_COOLDOWN_MAX`]).
    fn max_cooldown(&self) -> Duration {
        DEFAULT_SHARED_COOLDOWN_MAX
    }

    /// Return the currently recorded valid shared backoff deadline (Unix epoch milliseconds)
    /// for `scope` evaluated at `now_ms`, if any. Implementations must be fast, best-effort,
    /// ignore invalid/corrupt records, and never create files or directories on read.
    fn read_backoff_until_ms(&self, scope: &LimiterScope, now_ms: i64) -> Option<i64>;

    /// Persist a shared backoff deadline (Unix epoch milliseconds) for `scope`.
    /// Implementations must clamp `backoff_until_ms` to a safe ceiling relative to `now_ms`,
    /// never shrink an already-longer valid deadline, overwrite invalid/corrupt records,
    /// and never create `state_dir` if absent.
    ///
    /// Returns `false` only when the deadline should have been persisted but was not (lock
    /// contention past the retry budget, or an I/O failure), so callers can retry the
    /// broadcast on their next throttle. Deliberate no-ops (absent `state_dir`, an already
    /// expired deadline, an existing longer window) return `true`.
    ///
    /// Note: callers on async runtimes should dispatch this via `tokio::task::spawn_blocking`
    /// so lock/rename I/O never stalls an async worker thread.
    fn record_backoff_until_ms(
        &self,
        scope: &LimiterScope,
        backoff_until_ms: i64,
        now_ms: i64,
    ) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct CooldownRecord {
    backoff_until_ms: i64,
    updated_at_ms: i64,
}

impl CooldownRecord {
    /// Validate a persisted record against `now_ms` and `max_cooldown_ms`.
    ///
    /// A record is INVALID if any of these holds:
    /// - `updated_at_ms > now_ms + 5_000`
    /// - `backoff_until_ms - updated_at_ms > max_cooldown_ms` (or `< 0`, or overflows `i64`)
    /// - `backoff_until_ms > now_ms + max_cooldown_ms + 5_000`
    fn is_valid(&self, now_ms: i64, max_cooldown_ms: i64) -> bool {
        if max_cooldown_ms <= 0 {
            return false;
        }
        if self.updated_at_ms > now_ms.saturating_add(COOLDOWN_CLOCK_SKEW_TOLERANCE_MS) {
            return false;
        }
        match self.backoff_until_ms.checked_sub(self.updated_at_ms) {
            Some(span) if (0..=max_cooldown_ms).contains(&span) => {}
            _ => return false,
        }
        let max_allowed_until = now_ms
            .saturating_add(max_cooldown_ms)
            .saturating_add(COOLDOWN_CLOCK_SKEW_TOLERANCE_MS);
        self.backoff_until_ms <= max_allowed_until
    }
}

/// Atomic JSON file-backed [`SharedCooldownStore`] storing per-scope cooldown markers in
/// `<state_dir>/cooldowns/<hash>.json`.
#[derive(Debug, Clone)]
pub struct FileCooldownStore {
    state_dir: PathBuf,
    max_cooldown: Duration,
}

impl FileCooldownStore {
    /// Create a cooldown store rooted at `state_dir` (`<state_dir>/cooldowns/*.json`) with
    /// the default [`DEFAULT_SHARED_COOLDOWN_MAX`] (`30s`) ceiling.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            max_cooldown: DEFAULT_SHARED_COOLDOWN_MAX,
        }
    }

    /// Override the maximum persisted cooldown ceiling.
    pub fn with_max_cooldown(mut self, max_cooldown: Duration) -> Self {
        self.max_cooldown = max_cooldown;
        self
    }

    /// Directory holding per-scope cooldown JSON markers (`<state_dir>/cooldowns`).
    pub fn cooldowns_dir(&self) -> PathBuf {
        self.state_dir.join("cooldowns")
    }

    /// Deterministic JSON marker path for `scope` under `<state_dir>/cooldowns/`.
    pub fn cooldown_file_path(&self, scope: &LimiterScope) -> PathBuf {
        self.cooldowns_dir()
            .join(format!("{}.json", cooldown_scope_hash(scope)))
    }

    /// Deterministic per-scope writer lock path for `scope` under `<state_dir>/cooldowns/`.
    pub fn cooldown_lock_path(&self, scope: &LimiterScope) -> PathBuf {
        self.cooldowns_dir()
            .join(format!("{}.lock", cooldown_scope_hash(scope)))
    }

    fn max_cooldown_ms(&self) -> i64 {
        self.max_cooldown.as_millis().min(i64::MAX as u128) as i64
    }
}

impl SharedCooldownStore for FileCooldownStore {
    fn max_cooldown(&self) -> Duration {
        self.max_cooldown
    }

    fn read_backoff_until_ms(&self, scope: &LimiterScope, now_ms: i64) -> Option<i64> {
        let path = self.cooldown_file_path(scope);
        let record = read_record_file(&path)?;
        if !record.is_valid(now_ms, self.max_cooldown_ms()) {
            return None;
        }
        Some(record.backoff_until_ms)
    }

    fn record_backoff_until_ms(
        &self,
        scope: &LimiterScope,
        backoff_until_ms: i64,
        now_ms: i64,
    ) -> bool {
        // Strict side-effect guard: never create `state_dir` itself on stateless invocations.
        if !self.state_dir.is_dir() {
            return true;
        }
        let max_ms = self.max_cooldown_ms();
        if max_ms <= 0 || backoff_until_ms <= now_ms {
            return true;
        }
        let max_until = now_ms.saturating_add(max_ms);
        let mut final_until = backoff_until_ms.min(max_until);

        // Non-recursive `create_dir`: only creates `<state_dir>/cooldowns` if `state_dir`
        // still exists; never recreates a concurrently-removed `state_dir`. Owner-only, like
        // the rest of the state directory.
        let dir = self.cooldowns_dir();
        match rship_core::private_fs::create_private_dir(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                if !dir.is_dir() {
                    return false;
                }
            }
            // `state_dir` vanished concurrently: a deliberate no-op, like the guard above.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
            Err(_) => return false,
        }

        let lock_path = self.cooldown_lock_path(scope);
        let Some(_lock_file) = try_acquire_cooldown_lock(&lock_path, COOLDOWN_LOCK_RETRY_BUDGET)
        else {
            // Contended past the 50ms budget: best-effort skip (the caller may retry).
            return false;
        };

        let target = self.cooldown_file_path(scope);
        // Under the per-scope lock: re-read and merge the max of VALID windows only.
        // Corrupt or invalid records (far-future, excess span, etc.) are overwritten.
        if let Some(existing) = read_record_file(&target)
            && existing.is_valid(now_ms, max_ms)
        {
            let existing_clamped = existing.backoff_until_ms.min(max_until);
            if existing_clamped >= final_until {
                sweep_stale_cooldown_tmps(&dir);
                return true;
            }
            final_until = final_until.max(existing_clamped);
        }

        let record = CooldownRecord {
            backoff_until_ms: final_until,
            updated_at_ms: now_ms,
        };
        let Ok(payload) = serde_json::to_vec(&record) else {
            return false;
        };

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            ".{}.{}.{}.tmp",
            cooldown_scope_hash(scope),
            std::process::id(),
            seq
        );
        let tmp_path = dir.join(tmp_name);
        if std::fs::write(&tmp_path, &payload).is_err() {
            let _ = std::fs::remove_file(&tmp_path);
            return false;
        }

        // Atomic replacement with bounded retry backoff (1, 2, 4ms) on transient contention
        // (runs inside `spawn_blocking` when called from async code).
        let mut renamed = false;
        for (attempt, backoff_ms) in COOLDOWN_RENAME_BACKOFF_MS.iter().enumerate() {
            match std::fs::rename(&tmp_path, &target) {
                Ok(()) => {
                    renamed = true;
                    break;
                }
                Err(e) if is_transient_rename_contention(&e) => {
                    std::thread::sleep(Duration::from_millis(*backoff_ms));
                    if attempt + 1 == COOLDOWN_RENAME_BACKOFF_MS.len()
                        && std::fs::rename(&tmp_path, &target).is_ok()
                    {
                        renamed = true;
                    }
                }
                Err(_) => break,
            }
        }
        if !renamed {
            let _ = std::fs::remove_file(&tmp_path);
        }

        sweep_stale_cooldown_tmps(&dir);
        renamed
    }
}

/// Acquire `lock_path` with single-probe `try_lock` retries bounded at `budget`.
///
/// Always invoked from blocking I/O context (`spawn_blocking` in async callers).
fn try_acquire_cooldown_lock(lock_path: &Path, budget: Duration) -> Option<File> {
    let start = Instant::now();
    let mut attempt: u32 = 0;
    loop {
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path);
        match opened {
            Ok(file) => match file.try_lock() {
                Ok(()) => return Some(file),
                Err(std::fs::TryLockError::WouldBlock) => {}
                Err(std::fs::TryLockError::Error(_)) => return None,
            },
            Err(e) if is_transient_rename_contention(&e) => {}
            Err(_) => return None,
        }

        let elapsed = start.elapsed();
        if elapsed >= budget {
            return None;
        }
        let remaining = budget.saturating_sub(elapsed);
        if attempt < 2 {
            std::thread::yield_now();
        } else {
            let backoff_ms = match attempt {
                2 => 1,
                3 => 2,
                4 => 4,
                _ => 5,
            };
            std::thread::sleep(Duration::from_millis(backoff_ms).min(remaining));
        }
        attempt = attempt.saturating_add(1);
    }
}

/// Opportunistically remove orphaned `cooldowns/.*.tmp` files older than 1 hour.
fn sweep_stale_cooldown_tmps(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !(name.starts_with('.') && name.ends_with(".tmp")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if let Ok(age) = now.duration_since(modified)
            && age >= STALE_COOLDOWN_TMP_MAX_AGE
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn is_transient_rename_contention(err: &std::io::Error) -> bool {
    if matches!(
        err.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AlreadyExists
    ) {
        return true;
    }
    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33)
        matches!(err.raw_os_error(), Some(5 | 32 | 33))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn read_record_file(path: &Path) -> Option<CooldownRecord> {
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Compute the deterministic cooldown scope hash:
/// `sha256("rship-cooldown-v2\0" + quota_group + "\0" + plane)` (first 24 lowercase hex chars).
pub fn cooldown_scope_hash(scope: &LimiterScope) -> String {
    let mut h = Sha256::new();
    h.update(b"rship-cooldown-v2\0");
    h.update(scope.effective_quota_group().as_bytes());
    h.update(b"\0");
    let plane_tag = match scope.plane {
        None => "any",
        Some(LimiterPlane::Control) => "control",
        Some(LimiterPlane::Data) => "data",
    };
    h.update(plane_tag.as_bytes());
    let digest = h.finalize();
    let mut hex = String::with_capacity(24);
    for b in &digest[..12] {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HttpTransport, LimiterScope, RateLimiterConfig, ScopedLimiter, TransportConfig};
    use rship_core::clock::{Clock, VirtualClock};
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "rship-cooldown-test-{tag}-{}-{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn phase4_file_cooldown_store_zero_side_effects_when_state_dir_absent() {
        let root = TempDirGuard::new("absent");
        let missing_state = root.path().join("never_created_state_dir");
        let store = FileCooldownStore::new(&missing_state);
        let scope = LimiterScope::control("gdrive", "alice@example.com");
        let now_ms = 1_700_000_000_000i64;

        // 1. Non-existent state_dir: zero side effects.
        assert_eq!(store.read_backoff_until_ms(&scope, now_ms), None);
        store.record_backoff_until_ms(&scope, now_ms + 10_000, now_ms);
        assert!(
            !missing_state.exists(),
            "FileCooldownStore must never create a non-existent state_dir (stateless safety)"
        );

        // 2. Existing state_dir: writes succeed and are readable by peer stores.
        let rw_store = FileCooldownStore::new(root.path());
        rw_store.record_backoff_until_ms(&scope, now_ms + 10_000, now_ms);
        assert_eq!(
            rw_store.read_backoff_until_ms(&scope, now_ms),
            Some(now_ms + 10_000),
            "existing state_dir must persist and return valid cooldown records"
        );
    }

    #[tokio::test]
    async fn phase4_cross_process_shared_cooldown_staggers_peer_engages_cubic_and_caps_30s() {
        let root = TempDirGuard::new("cross-proc");
        let clock_a = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let clock_b = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let now_ms = 1_700_000_000_000i64;

        let store_a: Arc<dyn SharedCooldownStore> = Arc::new(FileCooldownStore::new(root.path()));
        let store_b: Arc<dyn SharedCooldownStore> = Arc::new(FileCooldownStore::new(root.path()));

        let transport_a = HttpTransport::new_with_clock(
            TransportConfig::default().with_shared_cooldown(Arc::clone(&store_a)),
            clock_a.clone(),
        )
        .unwrap();
        let transport_b = HttpTransport::new_with_clock(
            TransportConfig::default().with_shared_cooldown(Arc::clone(&store_b)),
            clock_b.clone(),
        )
        .unwrap();

        let ctrl_scope = LimiterScope::control("gdrive", "alice@example.com");
        let data_scope = LimiterScope::data("gdrive", "alice@example.com");
        let other_scope = LimiterScope::control("s3", "bob@example.com");

        // Process A hits HTTP 429 with huge `Retry-After: 86400s` -> must cap at 30s!
        let lim_a = transport_a.limiter_for(ctrl_scope.clone());
        lim_a.record_throttle_with_retry_after(Some(Duration::from_secs(86_400)));
        lim_a.flush_shared_cooldown_writes().await;

        let persisted = store_b
            .read_backoff_until_ms(&ctrl_scope, now_ms)
            .expect("cooldown file must be written when state_dir exists");
        assert_eq!(
            persisted,
            now_ms + 30_000,
            "persisted cooldown deadline must be capped at 30s"
        );
        // Unrelated plane and unrelated remote remain completely isolated.
        assert_eq!(store_b.read_backoff_until_ms(&data_scope, now_ms), None);
        assert_eq!(store_b.read_backoff_until_ms(&other_scope, now_ms), None);

        // Recording a shorter cooldown (2s) must NOT shrink the existing 30s deadline.
        store_a.record_backoff_until_ms(&ctrl_scope, now_ms + 2_000, now_ms);
        assert_eq!(
            store_b.read_backoff_until_ms(&ctrl_scope, now_ms),
            Some(now_ms + 30_000),
            "shorter cooldown must never overwrite a longer active window"
        );

        // Process B acquires a send permit -> must observe the 30s cooldown, engage CUBIC
        // slowdown, and sleep [30_000ms, 31_500ms] (with randomized anti-re-burst jitter)!
        let lim_b = transport_b.limiter_for(ctrl_scope.clone());
        assert!(!lim_b.snapshot().cubic_enabled);
        let before_ns = clock_b.now_unix_nanos();
        lim_b.acquire_send_permit().await;
        let slept_ms = (clock_b.now_unix_nanos() - before_ns) / 1_000_000;
        assert!(
            (30_000..=31_500).contains(&slept_ms),
            "peer CLI must sleep remaining 30s + [0..=1500ms] jitter, got {slept_ms}ms"
        );
        assert!(
            lim_b.snapshot().cubic_enabled,
            "observing shared 429 cooldown must engage peer local CUBIC slowdown"
        );
    }

    #[tokio::test]
    async fn phase4_hot_path_throttles_shared_cooldown_polls_to_once_per_second() {
        #[derive(Debug)]
        struct CountingStore {
            reads: AtomicUsize,
        }
        impl SharedCooldownStore for CountingStore {
            fn read_backoff_until_ms(&self, _scope: &LimiterScope, _now_ms: i64) -> Option<i64> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                None
            }
            fn record_backoff_until_ms(&self, _scope: &LimiterScope, _u: i64, _n: i64) -> bool {
                true
            }
        }

        let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let store = Arc::new(CountingStore {
            reads: AtomicUsize::new(0),
        });
        let lim = ScopedLimiter::with_shared_cooldown(
            LimiterScope::control("gdrive", "alice@example.com"),
            RateLimiterConfig::default(),
            clock.clone(),
            Some(store.clone()),
        );

        // 50 requests within 500ms must poll the store only ONCE.
        for _ in 0..50 {
            lim.acquire_send_permit().await;
            clock.advance(Duration::from_millis(10));
        }
        assert_eq!(store.reads.load(Ordering::SeqCst), 1);

        // Advancing past 1s triggers the next poll cleanly.
        clock.advance(Duration::from_secs(1));
        lim.acquire_send_permit().await;
        assert_eq!(store.reads.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn phase4_r5b_no_burst_after_peer_window_expiry_respects_tpslimit() {
        // 4.1: `--tpslimit 2` with 8 queued requests across a 10s peer window.
        // Request timestamps after expiry must respect 2/s (no thundering burst inside jitter).
        let root = TempDirGuard::new("r5b-tps");
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let store: Arc<dyn SharedCooldownStore> = Arc::new(FileCooldownStore::new(root.path()));

        let scope = LimiterScope::control("gdrive", "alice@example.com");
        let lim = Arc::new(ScopedLimiter::with_shared_cooldown(
            scope.clone(),
            RateLimiterConfig::new()
                .with_tps_limit(2.0)
                .with_tps_burst(1.0),
            clock.clone(),
            Some(Arc::clone(&store)),
        ));

        // Warm up measured send rate (~100/s) so peer CUBIC cut lands at ~70/s >> 2/s,
        // ensuring TPS pacing (2/s) is the active post-expiry constraint under test.
        for _ in 0..50 {
            lim.record_success(false, false);
        }
        clock.advance(Duration::from_millis(500));
        for _ in 0..50 {
            lim.record_success(false, false);
        }
        clock.advance(Duration::from_millis(500));
        lim.record_success(false, false);

        // Peer writes a 10s cooldown window starting at `t0`.
        let t0_ns = clock.now_unix_nanos();
        let t0_ms = t0_ns / 1_000_000;
        store.record_backoff_until_ms(&scope, t0_ms + 10_000, t0_ms);

        // Queue 8 concurrent requests at `t0` across the 10s peer window.
        let mut handles = Vec::new();
        for _ in 0..8 {
            let lim_c = Arc::clone(&lim);
            let clk_c = Arc::clone(&clock);
            handles.push(tokio::spawn(async move {
                lim_c.acquire_send_permit().await;
                (clk_c.now_unix_nanos() - t0_ns) / 1_000_000
            }));
        }

        let mut timestamps_ms = Vec::with_capacity(8);
        for h in handles {
            timestamps_ms.push(h.await.unwrap());
        }
        timestamps_ms.sort_unstable();

        // Every request must wait until after the 10s peer window expires.
        assert!(
            timestamps_ms[0] >= 10_000,
            "first permit must not fire before 10s window expiry: {timestamps_ms:?}"
        );
        // With `--tpslimit 2` (burst 1 => 500ms per permit), 8 requests MUST span >= 3.5s
        // after the first permit (whereas reserving tokens before the 10s sleep compressed
        // all 8 permits into the 0..1.5s jitter band).
        let post_expiry_span_ms = timestamps_ms[7] - timestamps_ms[0];
        assert!(
            post_expiry_span_ms >= 3_450,
            "8 requests at 2/s (burst 1) must span >= 3500ms after expiry, got {post_expiry_span_ms}ms: {timestamps_ms:?}"
        );
        // Every sliding 1-second window [t, t + 950ms) contains at most 2 requests.
        for (i, &start) in timestamps_ms.iter().enumerate() {
            let count_in_sec = timestamps_ms[i..]
                .iter()
                .take_while(|&&ts| ts < start + 950)
                .count();
            assert!(
                count_in_sec <= 2,
                "burst exceeded 2 req/s starting at {start}ms: {timestamps_ms:?}"
            );
        }
    }

    #[tokio::test]
    async fn phase4_r5b_loops_and_repolls_when_window_is_extended_during_sleep() {
        #[derive(Debug)]
        struct ExtendingStore {
            t0_ms: i64,
            reads: AtomicUsize,
        }
        impl SharedCooldownStore for ExtendingStore {
            fn read_backoff_until_ms(&self, _scope: &LimiterScope, now_ms: i64) -> Option<i64> {
                let n = self.reads.fetch_add(1, Ordering::SeqCst);
                let deadline = if n == 0 {
                    self.t0_ms + 3_000
                } else {
                    self.t0_ms + 7_000
                };
                (deadline > now_ms).then_some(deadline)
            }
            fn record_backoff_until_ms(&self, _scope: &LimiterScope, _u: i64, _n: i64) -> bool {
                true
            }
        }

        let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let t0_ms = clock.now_unix_nanos() / 1_000_000;
        let store = Arc::new(ExtendingStore {
            t0_ms,
            reads: AtomicUsize::new(0),
        });
        let lim = ScopedLimiter::with_shared_cooldown(
            LimiterScope::control("gdrive", "u"),
            RateLimiterConfig::new(),
            clock.clone(),
            Some(store.clone()),
        );
        lim.acquire_send_permit().await;
        let elapsed_ms = clock.now_unix_nanos() / 1_000_000 - t0_ms;
        assert!(
            elapsed_ms >= 7_000,
            "acquire_send_permit must re-poll after waking and sleep extended window (>=7000ms), got {elapsed_ms}ms"
        );
        assert!(store.reads.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn phase4_r5a_record_validation_far_future_backwards_clock_and_corrupt_replacement() {
        let root = TempDirGuard::new("r5a-validation");
        let store = Arc::new(FileCooldownStore::new(root.path()));
        let scope = LimiterScope::control("gdrive", "alice@example.com");
        let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let now_ms = clock.now_unix_nanos() / 1_000_000;
        std::fs::create_dir_all(store.cooldowns_dir()).unwrap();

        // 1. Far-future records (all three invalidation rules) must be ignored (no stall)
        //    and overwritten by the next legitimate write.
        let invalid_records = [
            // Rule 1: updated_at_ms > now + 5_000
            format!(
                r#"{{"backoff_until_ms":{},"updated_at_ms":{}}}"#,
                now_ms + 20_000,
                now_ms + 5_001
            ),
            // Rule 2: backoff_until_ms - updated_at_ms > max_cooldown (30s)
            format!(
                r#"{{"backoff_until_ms":{},"updated_at_ms":{}}}"#,
                now_ms + 30_001,
                now_ms
            ),
            // Rule 3: far-future backoff_until_ms > now + max_cooldown + 5_000
            format!(
                r#"{{"backoff_until_ms":{},"updated_at_ms":{}}}"#,
                now_ms + 3_600_000,
                now_ms + 3_590_000
            ),
        ];
        for raw in invalid_records {
            std::fs::write(store.cooldown_file_path(&scope), &raw).unwrap();
            assert_eq!(
                store.read_backoff_until_ms(&scope, now_ms),
                None,
                "invalid record must be ignored on read: {raw}"
            );
            let lim = ScopedLimiter::with_shared_cooldown(
                scope.clone(),
                RateLimiterConfig::new(),
                clock.clone(),
                Some(store.clone()),
            );
            let before_ns = clock.now_unix_nanos();
            lim.acquire_send_permit().await;
            assert_eq!(
                clock.now_unix_nanos() - before_ns,
                0,
                "far-future/invalid record must cause zero stall: {raw}"
            );
            // Writer must overwrite the invalid record ("never shrink" applies only to valid ones).
            store.record_backoff_until_ms(&scope, now_ms + 4_000, now_ms);
            assert_eq!(
                store.read_backoff_until_ms(&scope, now_ms),
                Some(now_ms + 4_000),
                "writer must overwrite invalid record: {raw}"
            );
        }

        // 2. Corrupt JSON record is ignored on read (no stall) and replaced on write.
        std::fs::write(store.cooldown_file_path(&scope), b"{corrupt json!!").unwrap();
        assert_eq!(store.read_backoff_until_ms(&scope, now_ms), None);
        let lim_corrupt = ScopedLimiter::with_shared_cooldown(
            scope.clone(),
            RateLimiterConfig::new(),
            clock.clone(),
            Some(store.clone()),
        );
        let before_corrupt = clock.now_unix_nanos();
        lim_corrupt.acquire_send_permit().await;
        assert_eq!(clock.now_unix_nanos() - before_corrupt, 0);
        store.record_backoff_until_ms(&scope, now_ms + 6_000, now_ms);
        assert_eq!(
            store.read_backoff_until_ms(&scope, now_ms),
            Some(now_ms + 6_000)
        );

        // 3. Backwards wall-clock step causes at most ONE capped wait (never stalls for hours).
        // 3a: Large backwards step (1 hour) after in-memory own cooldown is already cached.
        let clock_back = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let lim_back = ScopedLimiter::with_shared_cooldown(
            scope.clone(),
            RateLimiterConfig::new(),
            clock_back.clone(),
            Some(store.clone()),
        );
        lim_back
            .record_throttle_with_cooldown(Some(Duration::from_secs(10)), Duration::from_secs(1));
        lim_back.flush_shared_cooldown_writes().await;
        // Step wall clock backwards by 1 hour.
        let jumped_ns = (1_700_000_000 - 3_600) * 1_000_000_000;
        clock_back.set_unix_nanos(jumped_ns);
        lim_back.acquire_send_permit().await;
        let first_wait_ms = (clock_back.now_unix_nanos() - jumped_ns) / 1_000_000;
        assert!(
            first_wait_ms <= 30_000,
            "backwards clock step must cap own wait to <= 30s, got {first_wait_ms}ms"
        );
        // Immediate follow-up permit must not wait another 30s (at most ONE capped wait).
        let after_first = clock_back.now_unix_nanos();
        lim_back.acquire_send_permit().await;
        let second_wait_ms = (clock_back.now_unix_nanos() - after_first) / 1_000_000;
        assert!(
            second_wait_ms < 2_000,
            "second permit after backwards step must not repeat capped wait, got {second_wait_ms}ms"
        );

        // 3b: Small backwards step (4s, within 5s tolerance) on a full 30s peer record must
        // still cap the total sleep to <= max_cooldown + jitter (31.5s), not 34s+.
        let clock_skew = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let skew_t0_ms = clock_skew.now_unix_nanos() / 1_000_000;
        let skew_scope = LimiterScope::control("gdrive-skew", "u");
        store.record_backoff_until_ms(&skew_scope, skew_t0_ms + 30_000, skew_t0_ms);
        // Step clock back 4 seconds before peer reads the 30s record.
        let stepped_ns = (1_700_000_000 - 4) * 1_000_000_000;
        clock_skew.set_unix_nanos(stepped_ns);
        let lim_skew = ScopedLimiter::with_shared_cooldown(
            skew_scope,
            RateLimiterConfig::new(),
            clock_skew.clone(),
            Some(store.clone()),
        );
        lim_skew.acquire_send_permit().await;
        let skew_wait_ms = (clock_skew.now_unix_nanos() - stepped_ns) / 1_000_000;
        assert!(
            (30_000..=31_500).contains(&skew_wait_ms),
            "computed sleep with 4s skew must be capped at max_cooldown + jitter [30000..=31500ms], got {skew_wait_ms}ms"
        );
    }

    #[test]
    fn phase4_r5c_concurrent_writers_1000_iterations_always_keep_30s_window() {
        let root = TempDirGuard::new("r5c-race-1000");
        let store = Arc::new(FileCooldownStore::new(root.path()));
        let scope = LimiterScope::control("gdrive", "alice@example.com");
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let iterations = 1_000i64;
        let base_ms = 1_700_000_000_000i64;

        let s_short = Arc::clone(&store);
        let b_short = Arc::clone(&barrier);
        let sc_short = scope.clone();
        let t_short = std::thread::spawn(move || {
            for i in 0..iterations {
                let iter_now = base_ms + i * 60_000;
                b_short.wait();
                s_short.record_backoff_until_ms(&sc_short, iter_now + 2_000, iter_now);
                b_short.wait();
            }
        });

        let s_long = Arc::clone(&store);
        let b_long = Arc::clone(&barrier);
        let sc_long = scope.clone();
        let t_long = std::thread::spawn(move || {
            // Never assert inside the loop: a panic here would leave the other thread blocked
            // on the barrier forever (a hang under `cargo test`, which has no test timeout).
            let mut written = 0usize;
            let mut violations = Vec::new();
            for i in 0..iterations {
                let iter_now = base_ms + i * 60_000;
                b_long.wait();
                // `false`: skipped after the 50ms lock budget, which a busy machine can hit
                // while the other writer holds the lock. Only a written window must survive.
                let persisted =
                    s_long.record_backoff_until_ms(&sc_long, iter_now + 30_000, iter_now);
                b_long.wait();
                if persisted {
                    written += 1;
                    let seen = s_long.read_backoff_until_ms(&sc_long, iter_now);
                    if seen != Some(iter_now + 30_000) {
                        violations.push((i, seen));
                    }
                }
            }
            (written, violations)
        });

        t_short.join().unwrap();
        let (written, violations) = t_long.join().unwrap();
        assert!(
            violations.is_empty(),
            "a shorter 2s window overwrote a concurrent 30s window (iteration, seen): \
             {violations:?}"
        );
        assert!(written > 0, "no 30s window was ever written");
    }

    #[test]
    fn phase4_r16_cooldown_lock_skip_stale_tmp_cleanup_and_never_recreates_state_dir() {
        let root = TempDirGuard::new("r16-hygiene");
        let store = FileCooldownStore::new(root.path());
        let scope = LimiterScope::control("s3", "bucket");
        let now_ms = 1_700_000_000_000i64;

        // Seed cooldowns/ and stale vs fresh `.*.tmp` files.
        std::fs::create_dir_all(store.cooldowns_dir()).unwrap();
        let stale_tmp = store.cooldowns_dir().join(".stale-orphan.123.0.tmp");
        let fresh_tmp = store.cooldowns_dir().join(".fresh-inflight.123.1.tmp");
        {
            let f = std::fs::File::create(&stale_tmp).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(3700))
                .unwrap();
        }
        std::fs::write(&fresh_tmp, b"inflight").unwrap();

        // 1. Writing sweeps >1h stale `.*.tmp` while preserving fresh `.*.tmp`.
        store.record_backoff_until_ms(&scope, now_ms + 5_000, now_ms);
        assert!(
            !stale_tmp.exists(),
            "stale .*.tmp file older than 1h must be opportunistically deleted on write"
        );
        assert!(
            fresh_tmp.exists(),
            "fresh .*.tmp file must not be deleted during write"
        );
        assert_eq!(
            store.read_backoff_until_ms(&scope, now_ms),
            Some(now_ms + 5_000)
        );

        // 2. When the per-scope lock file is held by another process, write skips within ~50ms budget.
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(store.cooldown_lock_path(&scope))
            .unwrap();
        lock_file.try_lock().unwrap();
        let t0 = Instant::now();
        store.record_backoff_until_ms(&scope, now_ms + 25_000, now_ms);
        let elapsed = t0.elapsed();
        drop(lock_file);
        assert!(
            elapsed >= Duration::from_millis(45) && elapsed < Duration::from_millis(500),
            "contended write must skip after ~50ms budget, took {elapsed:?}"
        );
        assert_eq!(
            store.read_backoff_until_ms(&scope, now_ms),
            Some(now_ms + 5_000),
            "skipped write must not have modified the locked cooldown file"
        );

        // 3. Removing state_dir prevents subsequent writes from recreating it.
        let removed_state = root.path().join("ephemeral_removed");
        std::fs::create_dir(&removed_state).unwrap();
        let store_removed = FileCooldownStore::new(&removed_state);
        std::fs::remove_dir(&removed_state).unwrap();
        store_removed.record_backoff_until_ms(&scope, now_ms + 10_000, now_ms);
        assert!(
            !removed_state.exists(),
            "FileCooldownStore must never recreate a removed state_dir"
        );
    }

    #[tokio::test]
    async fn phase4_r5e_own_throttle_exact_pause_no_jitter_single_cubic_cut_with_and_without_store()
    {
        let root = TempDirGuard::new("r5e-own");
        let scope = LimiterScope::control("gdrive", "alice@example.com");

        for with_store in [false, true] {
            let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
            let store: Option<Arc<dyn SharedCooldownStore>> = if with_store {
                Some(Arc::new(FileCooldownStore::new(root.path())))
            } else {
                None
            };
            let lim = ScopedLimiter::with_shared_cooldown(
                scope.clone(),
                RateLimiterConfig::new(),
                clock.clone(),
                store,
            );

            // Warm up measured send rate to ~100/s so CUBIC cut is cleanly observable.
            for _ in 0..50 {
                lim.record_success(false, false);
            }
            clock.advance(Duration::from_millis(500));
            for _ in 0..50 {
                lim.record_success(false, false);
            }
            clock.advance(Duration::from_millis(500));
            lim.record_success(false, false);
            assert!(!lim.snapshot().cubic_enabled);

            // Own throttle signal: cuts CUBIC once and sets exact 5s window (no wake jitter).
            lim.record_throttle_with_cooldown(Some(Duration::from_secs(5)), Duration::from_secs(1));
            lim.flush_shared_cooldown_writes().await;

            let snap_after_record = lim.snapshot();
            assert!(snap_after_record.cubic_enabled);
            let before_ns = clock.now_unix_nanos();
            lim.acquire_send_permit().await;
            let slept_ms = (clock.now_unix_nanos() - before_ns) / 1_000_000;
            assert_eq!(
                slept_ms, 5_000,
                "own throttle pause must be exact window (5000ms) with ZERO wake jitter (with_store={with_store}), got {slept_ms}ms"
            );
            assert!(
                (lim.snapshot().fill_rate - snap_after_record.fill_rate).abs() < 1e-9,
                "own throttle must cut CUBIC exactly once (no duplicate cut during acquire_send_permit, with_store={with_store})"
            );
        }

        // Peer observing the file from a fresh limiter gets jitter [0..=1500ms] and exactly ONE
        // CUBIC cut per wave across multiple permits in the same wave.
        let peer_clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let peer_store: Arc<dyn SharedCooldownStore> =
            Arc::new(FileCooldownStore::new(root.path()));
        let t0_ms = peer_clock.now_unix_nanos() / 1_000_000;
        peer_store.record_backoff_until_ms(&scope, t0_ms + 5_000, t0_ms);
        let peer_lim = ScopedLimiter::with_shared_cooldown(
            scope,
            RateLimiterConfig::new(),
            peer_clock.clone(),
            Some(peer_store),
        );
        // Warm up peer measured send rate.
        for _ in 0..50 {
            peer_lim.record_success(false, false);
        }
        peer_clock.advance(Duration::from_millis(500));
        for _ in 0..50 {
            peer_lim.record_success(false, false);
        }
        peer_clock.advance(Duration::from_millis(500));
        peer_lim.record_success(false, false);
        let t1_ms = peer_clock.now_unix_nanos() / 1_000_000;
        let peer_store2 = FileCooldownStore::new(root.path());
        peer_store2.record_backoff_until_ms(peer_lim.scope(), t1_ms + 5_000, t1_ms);

        let before = peer_clock.now_unix_nanos();
        peer_lim.acquire_send_permit().await;
        let peer_slept_ms = (peer_clock.now_unix_nanos() - before) / 1_000_000;
        assert!(
            (5_000..=6_500).contains(&peer_slept_ms),
            "peer window must sleep remaining 5000ms + 0..=1500ms jitter, got {peer_slept_ms}ms"
        );
        assert!(peer_lim.snapshot().cubic_enabled);
        assert!(
            peer_lim.snapshot().fill_rate >= 30.0,
            "peer wave must apply exactly one beta cut, got fill_rate={}",
            peer_lim.snapshot().fill_rate
        );
    }

    #[tokio::test]
    async fn phase4_r16_concurrent_tasks_claim_poll_slot_before_reading_file() {
        #[derive(Debug)]
        struct CountingStore {
            reads: AtomicUsize,
        }
        impl SharedCooldownStore for CountingStore {
            fn read_backoff_until_ms(&self, _scope: &LimiterScope, _now_ms: i64) -> Option<i64> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                None
            }
            fn record_backoff_until_ms(&self, _scope: &LimiterScope, _u: i64, _n: i64) -> bool {
                true
            }
        }

        let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let store = Arc::new(CountingStore {
            reads: AtomicUsize::new(0),
        });
        let lim = Arc::new(ScopedLimiter::with_shared_cooldown(
            LimiterScope::control("gdrive", "u"),
            RateLimiterConfig::new(),
            clock,
            Some(store.clone()),
        ));

        let mut handles = Vec::new();
        for _ in 0..16 {
            let l = Arc::clone(&lim);
            handles.push(tokio::spawn(async move {
                l.acquire_send_permit().await;
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
        assert_eq!(
            store.reads.load(Ordering::SeqCst),
            1,
            "16 concurrent tasks on the same 1s tick must claim last_shared_poll_ms before reading and poll only once"
        );
    }

    #[tokio::test]
    async fn phase4_r5f_quota_group_shares_cooldown_across_remote_aliases_with_v2_hash() {
        let root = TempDirGuard::new("r5f-quota-group");
        let store_a = Arc::new(FileCooldownStore::new(root.path()));
        let store_b = Arc::new(FileCooldownStore::new(root.path()));

        let alias_a =
            LimiterScope::control("gdrive-work", "gdrive-work").with_quota_group("google-acct-1");
        let alias_b = LimiterScope::control("gdrive-backup", "gdrive-backup")
            .with_quota_group("google-acct-1");
        let alias_b_data =
            LimiterScope::data("gdrive-backup", "gdrive-backup").with_quota_group("google-acct-1");
        let ungrouped_a = LimiterScope::control("gdrive-work", "u");
        let ungrouped_b = LimiterScope::control("gdrive-backup", "u");

        // Exact v2 key derivation: sha256("rship-cooldown-v2\0" + quota_group + "\0" + plane).
        let expected_digest = Sha256::digest(b"rship-cooldown-v2\0google-acct-1\0control");
        let mut expected_hex = String::with_capacity(24);
        for b in &expected_digest[..12] {
            let _ = write!(&mut expected_hex, "{b:02x}");
        }
        assert_eq!(cooldown_scope_hash(&alias_a), expected_hex);
        assert_eq!(
            store_a.cooldown_file_path(&alias_a),
            store_b.cooldown_file_path(&alias_b),
            "different remote aliases in the same quota_group must share the cooldown file"
        );
        assert_ne!(
            store_a.cooldown_file_path(&alias_a),
            store_b.cooldown_file_path(&alias_b_data),
            "control and data planes remain isolated within a quota_group"
        );
        assert_ne!(
            store_a.cooldown_file_path(&ungrouped_a),
            store_b.cooldown_file_path(&ungrouped_b),
            "remotes without quota_group default to remote name isolation"
        );

        let clock_a = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let clock_b = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let lim_a = ScopedLimiter::with_shared_cooldown(
            alias_a,
            RateLimiterConfig::new(),
            clock_a,
            Some(store_a),
        );
        let lim_b = ScopedLimiter::with_shared_cooldown(
            alias_b,
            RateLimiterConfig::new(),
            clock_b.clone(),
            Some(store_b),
        );

        lim_a.record_throttle_with_retry_after(Some(Duration::from_secs(4)));
        lim_a.flush_shared_cooldown_writes().await;

        let before = clock_b.now_unix_nanos();
        lim_b.acquire_send_permit().await;
        let slept_ms = (clock_b.now_unix_nanos() - before) / 1_000_000;
        assert!(
            (4_000..=5_500).contains(&slept_ms),
            "peer alias in same quota_group must honor 4s cooldown + jitter, got {slept_ms}ms"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn phase4_acceptance_multi_limiter_429_storm_bounded_throttles_and_no_tps_burst() {
        // 4.9: 4 separate limiters with separate FileCooldownStores sharing a dir against a
        // mock returning 429 + Retry-After: 5 for 5s, with `--tpslimit 2`.
        let root = TempDirGuard::new("acceptance-429-storm");
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let t0_ns = clock.now_unix_nanos();
        let throttle_until_ns = t0_ns + 5_000_000_000;

        let client_count = 4usize;
        let reqs_per_client = 4usize;
        let throttled_total = Arc::new(AtomicUsize::new(0));
        let succeeded_total = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();

        for idx in 0..client_count {
            let store: Arc<dyn SharedCooldownStore> = Arc::new(FileCooldownStore::new(root.path()));
            let scope = LimiterScope::control(format!("remote-{idx}"), format!("u-{idx}"))
                .with_quota_group("shared-api");
            let lim = Arc::new(ScopedLimiter::with_shared_cooldown(
                scope,
                RateLimiterConfig::new()
                    .with_tps_limit(2.0)
                    .with_tps_burst(1.0),
                clock.clone(),
                Some(store),
            ));
            // Warm up each client's CUBIC measured rate so TPS (2/s) is the post-expiry cap.
            for _ in 0..20 {
                lim.record_success(false, false);
            }
            let clk = Arc::clone(&clock);
            let throttled = Arc::clone(&throttled_total);
            let succeeded = Arc::clone(&succeeded_total);
            handles.push(tokio::spawn(async move {
                // Stagger starts across 0ms, 1200ms, 2400ms, 3600ms so peer clients hit the
                // shared cooldown written by client 0 instead of sending 429s during the window.
                if idx > 0 {
                    clk.sleep(Duration::from_millis((idx as u64) * 1_200)).await;
                }
                let mut ok_timestamps_ms = Vec::with_capacity(reqs_per_client);
                for _ in 0..reqs_per_client {
                    loop {
                        lim.acquire_send_permit().await;
                        let now_ns = clk.now_unix_nanos();
                        if now_ns < throttle_until_ns {
                            throttled.fetch_add(1, Ordering::SeqCst);
                            lim.record_throttle_with_retry_after(Some(Duration::from_secs(5)));
                            lim.flush_shared_cooldown_writes().await;
                            // Retry loop re-acquires permit, which honors the recorded 5s window.
                            continue;
                        }
                        lim.record_success(false, false);
                        succeeded.fetch_add(1, Ordering::SeqCst);
                        ok_timestamps_ms.push((now_ns - t0_ns) / 1_000_000);
                        break;
                    }
                }
                ok_timestamps_ms
            }));
        }

        let mut per_client_ts = Vec::new();
        for h in handles {
            per_client_ts.push(h.await.unwrap());
        }

        assert_eq!(
            succeeded_total.load(Ordering::SeqCst),
            client_count * reqs_per_client
        );
        let total_429 = throttled_total.load(Ordering::SeqCst);
        assert!(
            total_429 <= client_count + 2,
            "total throttled requests across {client_count} clients must be <= clients + 2, got {total_429}"
        );
        assert!(
            total_429 >= 1,
            "at least the initial probe must observe 429 to seed the cooldown"
        );

        // Verify no single client bursts above `--tpslimit 2` after window expiry.
        for (idx, ts) in per_client_ts.iter().enumerate() {
            assert_eq!(ts.len(), reqs_per_client);
            assert!(
                ts[0] >= 5_000,
                "client {idx} succeeded before 5s throttle window expired: {ts:?}"
            );
            let span_ms = ts[reqs_per_client - 1] - ts[0];
            assert!(
                span_ms >= 1_450,
                "client {idx} 4 post-expiry requests at 2/s (burst 1) must span >= 1500ms, got {span_ms}ms: {ts:?}"
            );
        }

        // Absent state_dir creates zero files or directories even under active 429 storms.
        let missing_dir = root.path().join("absent-state-dir");
        let absent_store: Arc<dyn SharedCooldownStore> =
            Arc::new(FileCooldownStore::new(&missing_dir));
        let absent_lim = ScopedLimiter::with_shared_cooldown(
            LimiterScope::control("remote-absent", "u"),
            RateLimiterConfig::new(),
            clock,
            Some(absent_store),
        );
        absent_lim.record_throttle_with_retry_after(Some(Duration::from_secs(5)));
        absent_lim.flush_shared_cooldown_writes().await;
        assert!(
            !missing_dir.exists(),
            "absent state_dir must remain untouched with zero files created"
        );
    }

    /// Warm a limiter's measured send rate (~100/s) so CUBIC cuts are cleanly observable.
    fn warm_up(lim: &ScopedLimiter, clock: &VirtualClock) {
        for _ in 0..50 {
            lim.record_success(false, false);
        }
        clock.advance(Duration::from_millis(500));
        for _ in 0..50 {
            lim.record_success(false, false);
        }
        clock.advance(Duration::from_millis(500));
        lim.record_success(false, false);
    }

    /// Shared store returning a scripted sequence of deadlines (one per read; the last one
    /// sticks), modelling peers that keep extending the window while this process sleeps.
    #[derive(Debug, Default)]
    struct ScriptedStore {
        script: std::sync::Mutex<std::collections::VecDeque<i64>>,
        current: std::sync::atomic::AtomicI64,
    }
    impl ScriptedStore {
        fn push(&self, deadline_ms: i64) {
            self.script.lock().unwrap().push_back(deadline_ms);
        }
    }
    impl SharedCooldownStore for ScriptedStore {
        fn read_backoff_until_ms(&self, _scope: &LimiterScope, now_ms: i64) -> Option<i64> {
            if let Some(next) = self.script.lock().unwrap().pop_front() {
                self.current.store(next, Ordering::SeqCst);
            }
            let deadline = self.current.load(Ordering::SeqCst);
            (deadline > now_ms).then_some(deadline)
        }
        fn record_backoff_until_ms(&self, _scope: &LimiterScope, _u: i64, _n: i64) -> bool {
            true
        }
    }

    fn now_ms_of(clock: &VirtualClock) -> i64 {
        clock.now_unix_nanos() / 1_000_000
    }

    #[tokio::test]
    async fn phase6_near_simultaneous_throttles_take_one_cut_and_wake_at_own_deadline() {
        // A is throttled at t, B at t+200ms, both `Retry-After: 5`. B's merged deadline in the
        // shared file is the same storm for A: A must wake exactly at its own deadline with no
        // second CUBIC cut and no wake jitter (and likewise B at its own).
        let root = TempDirGuard::new("p6-same-storm");
        let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let scope = LimiterScope::control("gdrive", "alice@example.com");
        let mk = || {
            ScopedLimiter::with_shared_cooldown(
                scope.clone(),
                RateLimiterConfig::new(),
                clock.clone(),
                Some(Arc::new(FileCooldownStore::new(root.path())) as Arc<dyn SharedCooldownStore>),
            )
        };
        let (a, b) = (mk(), mk());
        warm_up(&a, &clock);
        warm_up(&b, &clock);

        let t0_ms = now_ms_of(&clock);
        a.record_throttle_with_retry_after(Some(Duration::from_secs(5)));
        a.flush_shared_cooldown_writes().await;
        clock.advance(Duration::from_millis(200));
        b.record_throttle_with_retry_after(Some(Duration::from_secs(5)));
        b.flush_shared_cooldown_writes().await;

        let fill_a = a.snapshot().fill_rate;
        a.acquire_send_permit().await;
        assert_eq!(
            now_ms_of(&clock) - t0_ms,
            5_000,
            "A must wake at its own deadline, not at B's merged deadline plus jitter"
        );
        assert!(
            (a.snapshot().fill_rate - fill_a).abs() < 1e-9,
            "A must not take a second CUBIC cut for the same storm"
        );

        let fill_b = b.snapshot().fill_rate;
        b.acquire_send_permit().await;
        assert_eq!(now_ms_of(&clock) - t0_ms, 5_200);
        assert!((b.snapshot().fill_rate - fill_b).abs() < 1e-9);
    }

    #[tokio::test]
    async fn phase6_idle_observer_cuts_once_per_contiguous_storm_and_again_for_a_new_wave() {
        let scope = LimiterScope::control("gdrive", "alice@example.com");
        let run = |extend: bool| {
            let scope = scope.clone();
            async move {
                let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
                let store = Arc::new(ScriptedStore::default());
                let lim = ScopedLimiter::with_shared_cooldown(
                    scope,
                    RateLimiterConfig::new(),
                    clock.clone(),
                    Some(store.clone() as Arc<dyn SharedCooldownStore>),
                );
                warm_up(&lim, &clock);
                let t1 = now_ms_of(&clock);
                store.push(t1 + 3_000);
                if extend {
                    // Written by another peer while this observer sleeps through the first window.
                    store.push(t1 + 7_000);
                }
                lim.acquire_send_permit().await;
                (lim, clock, store, t1)
            }
        };

        let (single, _, _, _) = run(false).await;
        let (extended, clock, store, t1) = run(true).await;
        assert!(
            now_ms_of(&clock) >= t1 + 7_000,
            "observer must honour the extended window"
        );
        assert!(
            (extended.snapshot().fill_rate - single.snapshot().fill_rate).abs() < 1e-9,
            "an extension of an active window must not cut CUBIC again: extended={} single={}",
            extended.snapshot().fill_rate,
            single.snapshot().fill_rate
        );

        // After a quiet gap, a new peer window is a new wave and cuts again.
        clock.advance(Duration::from_secs(10));
        let before = extended.snapshot().fill_rate;
        store.push(now_ms_of(&clock) + 3_000);
        extended.acquire_send_permit().await;
        assert!(
            extended.snapshot().fill_rate < before,
            "a separate wave after a quiet gap must cut CUBIC once more"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn phase6_queued_paced_permits_never_fire_inside_a_new_cooldown_window() {
        // `--tpslimit 1`: six queued permits reserve 0s, 1s, ... 5s. A `429` with
        // `Retry-After: 30` for an earlier request arrives at 500ms. No queued permit may
        // fire inside the window, and they must be re-paced (1/s) after it ends.
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let lim = Arc::new(ScopedLimiter::new(
            LimiterScope::control("gdrive", "alice@example.com"),
            RateLimiterConfig::new().with_tps_limit(1.0),
            clock.clone(),
        ));
        warm_up(&lim, &clock);
        let t0_ns = clock.now_unix_nanos();
        let mut handles = Vec::new();
        for _ in 0..6 {
            let (lim, clk) = (Arc::clone(&lim), Arc::clone(&clock));
            handles.push(tokio::spawn(async move {
                lim.acquire_send_permit().await;
                (clk.now_unix_nanos() - t0_ns) / 1_000_000
            }));
        }
        {
            let (lim, clk) = (Arc::clone(&lim), Arc::clone(&clock));
            tokio::spawn(async move {
                clk.sleep(Duration::from_millis(500)).await;
                lim.record_throttle_with_retry_after(Some(Duration::from_secs(30)));
            })
            .await
            .unwrap();
        }
        let mut ts = Vec::new();
        for h in handles {
            ts.push(h.await.unwrap());
        }
        ts.sort_unstable();
        assert_eq!(
            ts[0], 0,
            "the first permit had a token before the throttle: {ts:?}"
        );
        for &t in &ts[1..] {
            assert!(
                t >= 30_500,
                "a queued permit fired inside the 30s window: {ts:?}"
            );
        }
        for pair in ts[1..].windows(2) {
            assert!(
                pair[1] - pair[0] >= 950,
                "permits must be re-paced at 1/s after the window: {ts:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn phase6_default_burst_is_not_released_at_once_when_an_own_window_ends() {
        // `--tpslimit 2` with the DEFAULT burst (2): 8 waiters across a 10s own window all
        // wake together; the bucket refilled during the window must not release a burst.
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let lim = Arc::new(ScopedLimiter::new(
            LimiterScope::control("gdrive", "alice@example.com"),
            RateLimiterConfig::new().with_tps_limit(2.0),
            clock.clone(),
        ));
        warm_up(&lim, &clock);
        let t0_ns = clock.now_unix_nanos();
        lim.record_throttle_with_retry_after(Some(Duration::from_secs(10)));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let (lim, clk) = (Arc::clone(&lim), Arc::clone(&clock));
            handles.push(tokio::spawn(async move {
                lim.acquire_send_permit().await;
                (clk.now_unix_nanos() - t0_ns) / 1_000_000
            }));
        }
        let mut ts = Vec::new();
        for h in handles {
            ts.push(h.await.unwrap());
        }
        ts.sort_unstable();
        assert!(ts[0] >= 10_000, "{ts:?}");
        for (i, &start) in ts.iter().enumerate() {
            let in_one_sec = ts[i..].iter().take_while(|&&t| t < start + 950).count();
            assert!(
                in_one_sec <= 2,
                "more than --tpslimit permits within one second after the window: {ts:?}"
            );
        }
    }

    #[tokio::test]
    async fn phase6_skipped_shared_write_is_retried_by_the_next_throttle() {
        let root = TempDirGuard::new("p6-write-retry");
        let store = Arc::new(FileCooldownStore::new(root.path()));
        let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let scope = LimiterScope::control("gdrive", "alice@example.com");
        let lim = ScopedLimiter::with_shared_cooldown(
            scope.clone(),
            RateLimiterConfig::new(),
            clock.clone(),
            Some(store.clone() as Arc<dyn SharedCooldownStore>),
        );
        std::fs::create_dir_all(store.cooldowns_dir()).unwrap();
        let t0_ms = now_ms_of(&clock);

        // Another process holds the per-scope lock: the first broadcast is skipped.
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(store.cooldown_lock_path(&scope))
            .unwrap();
        lock_file.try_lock().unwrap();
        lim.record_throttle_with_retry_after(Some(Duration::from_secs(5)));
        lim.flush_shared_cooldown_writes().await;
        drop(lock_file);
        assert_eq!(store.read_backoff_until_ms(&scope, t0_ms), None);

        // The next throttle (inside the 250ms coalescing margin) must retry the broadcast.
        clock.advance(Duration::from_millis(100));
        lim.record_throttle_with_retry_after(Some(Duration::from_secs(5)));
        lim.flush_shared_cooldown_writes().await;
        assert_eq!(
            store.read_backoff_until_ms(&scope, t0_ms),
            Some(t0_ms + 5_100),
            "a skipped write must not be coalesced away by the next throttle"
        );
    }

    #[tokio::test]
    async fn perf_headerless_throttle_broadcasts_1s_to_peers_without_freezing_local_workers() {
        // Headerless 429 / 503 SlowDown (`retry_after = None`) must still persist the 1s
        // cross-process floor so peer processes polling at 1 Hz observe it, while NOT
        // freezing sibling in-process workers for 1s and NOT mistaking its own 1s broadcast
        // file for a peer wave.
        let root = TempDirGuard::new("perf-headerless-cooldown");
        let store = Arc::new(FileCooldownStore::new(root.path()));
        let clock_a = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let clock_b = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let scope = LimiterScope::data("s3", "bucket").with_quota_group("aws-acct");
        let lim_a = ScopedLimiter::with_shared_cooldown(
            scope.clone(),
            RateLimiterConfig::new(),
            clock_a.clone(),
            Some(store.clone() as Arc<dyn SharedCooldownStore>),
        );
        let lim_b = ScopedLimiter::with_shared_cooldown(
            scope.clone(),
            RateLimiterConfig::new(),
            clock_b.clone(),
            Some(store.clone() as Arc<dyn SharedCooldownStore>),
        );
        warm_up(&lim_a, &clock_a);
        warm_up(&lim_b, &clock_b);

        let t0_ms = now_ms_of(&clock_a);
        lim_a.record_throttle_with_cooldown(None, crate::DEFAULT_DATA_THROTTLE_COOLDOWN);
        lim_a.flush_shared_cooldown_writes().await;

        // 1. Cross-process store receives the 1s floor.
        assert_eq!(
            store.read_backoff_until_ms(&scope, t0_ms),
            Some(t0_ms + 1_000),
            "headerless throttle must still broadcast 1s cooldown floor to peers"
        );

        // 2. Sibling worker on the same limiter (`lim_a`) does NOT freeze for 1s, even on
        //    its first shared-file poll tick (must recognize own broadcast as same storm).
        let fill_before = lim_a.snapshot().fill_rate;
        let before_a_ms = now_ms_of(&clock_a);
        lim_a.acquire_send_permit().await;
        let waited_a_ms = now_ms_of(&clock_a) - before_a_ms;
        assert!(
            waited_a_ms < 200,
            "sibling in-process worker must not be frozen for 1s on headerless throttle, waited {waited_a_ms}ms"
        );
        assert!(
            (lim_a.snapshot().fill_rate - fill_before).abs() < 1e-9,
            "own broadcast must not apply a second CUBIC cut"
        );

        // 3. Peer process (`lim_b`) DOES observe the 1s shared cooldown + jitter and cuts CUBIC.
        assert!(!lim_b.snapshot().cubic_enabled);
        let before_b_ms = now_ms_of(&clock_b);
        lim_b.acquire_send_permit().await;
        let waited_b_ms = now_ms_of(&clock_b) - before_b_ms;
        assert!(
            (1_000..=2_500).contains(&waited_b_ms),
            "peer must honor 1s broadcast + 0..=1500ms jitter, got {waited_b_ms}ms"
        );
        assert!(lim_b.snapshot().cubic_enabled);
    }
}
