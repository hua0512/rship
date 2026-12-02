//! Decoupled, provider-agnostic cross-process 429 / throttle cooldown coordination.
//!
//! Each `(remote, principal, plane)` limiter scope maps to a tiny atomic JSON file under
//! `<state_dir>/cooldowns/<hash>.json` (no SQLite lock or `StateActor` coupling).
//!
//! Safety invariants:
//! - **Zero side effects on stateless/dry-run invocations**: [`FileCooldownStore`] never creates
//!   `state_dir` itself. If `state_dir` does not already exist on disk, reads return `None` and
//!   writes are silent no-ops.
//! - **Bounded blast radius**: persisted backoff deadlines are strictly clamped to
//!   `now + max_cooldown` (default `30s`), protecting against clock skew or hostile
//!   `Retry-After: 86400` headers.
//! - **Atomic replacement**: writes stream to a unique sibling temp file and rename into place,
//!   cleaning up the temp file on any I/O failure.

use crate::limiter::{LimiterPlane, LimiterScope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Default hard ceiling for cross-process shared 429 cooldown windows (`30s`).
pub const DEFAULT_SHARED_COOLDOWN_MAX: Duration = Duration::from_secs(30);

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Optional cross-process 429 / throttle cooldown store shared across independent
/// `rship` processes hitting the same `(remote, principal, plane)` scope.
pub trait SharedCooldownStore: Send + Sync + std::fmt::Debug {
    /// Maximum cooldown ceiling enforced by this store (defaults to [`DEFAULT_SHARED_COOLDOWN_MAX`]).
    fn max_cooldown(&self) -> Duration {
        DEFAULT_SHARED_COOLDOWN_MAX
    }

    /// Return the currently recorded shared backoff deadline (Unix epoch milliseconds)
    /// for `scope`, if any. Implementations must be fast, best-effort, and never create
    /// files or directories on read.
    fn read_backoff_until_ms(&self, scope: &LimiterScope) -> Option<i64>;

    /// Persist a shared backoff deadline (Unix epoch milliseconds) for `scope`.
    /// Implementations must clamp `backoff_until_ms` to a safe ceiling relative to `now_ms`,
    /// never shrink an already-longer valid deadline, and avoid creating `state_dir` if absent.
    fn record_backoff_until_ms(&self, scope: &LimiterScope, backoff_until_ms: i64, now_ms: i64);
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct CooldownRecord {
    backoff_until_ms: i64,
    updated_at_ms: i64,
}

/// Atomic JSON file-backed [`SharedCooldownStore`] storing per-scope cooldown markers in
/// `<state_dir>/cooldowns/<hash>.json`.
#[derive(Debug, Clone)]
pub struct FileCooldownStore {
    state_dir: PathBuf,
    max_cooldown: Duration,
    read_only: bool,
}

impl FileCooldownStore {
    /// Create a cooldown store rooted at `state_dir` (`<state_dir>/cooldowns/*.json`) with
    /// the default [`DEFAULT_SHARED_COOLDOWN_MAX`] (`30s`) ceiling.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            max_cooldown: DEFAULT_SHARED_COOLDOWN_MAX,
            read_only: false,
        }
    }

    /// Override the maximum persisted cooldown ceiling.
    pub fn with_max_cooldown(mut self, max_cooldown: Duration) -> Self {
        self.max_cooldown = max_cooldown;
        self
    }

    /// Configure read-only mode (e.g. for `--dry-run` or read-only inspection commands).
    /// When `true`, existing peer cooldown files are still respected on read, while writes
    /// are strict no-ops that never create directories or files.
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    /// Directory holding per-scope cooldown JSON markers (`<state_dir>/cooldowns`).
    pub fn cooldowns_dir(&self) -> PathBuf {
        self.state_dir.join("cooldowns")
    }

    /// Deterministic file path for `scope` under `<state_dir>/cooldowns/`.
    pub fn cooldown_file_path(&self, scope: &LimiterScope) -> PathBuf {
        self.cooldowns_dir()
            .join(format!("{}.json", cooldown_scope_hash(scope)))
    }

    fn max_cooldown_ms(&self) -> i64 {
        self.max_cooldown.as_millis().min(i64::MAX as u128) as i64
    }
}

impl SharedCooldownStore for FileCooldownStore {
    fn max_cooldown(&self) -> Duration {
        self.max_cooldown
    }

    fn read_backoff_until_ms(&self, scope: &LimiterScope) -> Option<i64> {
        let path = self.cooldown_file_path(scope);
        read_record_file(&path).map(|r| r.backoff_until_ms)
    }

    fn record_backoff_until_ms(&self, scope: &LimiterScope, backoff_until_ms: i64, now_ms: i64) {
        // Strict side-effect guard: never write in read-only / `--dry-run` mode, and never
        // create `state_dir` itself on stateless invocations.
        if self.read_only || !self.state_dir.is_dir() {
            return;
        }
        let max_ms = self.max_cooldown_ms();
        if max_ms <= 0 || backoff_until_ms <= now_ms {
            return;
        }
        let max_until = now_ms.saturating_add(max_ms);
        let mut clamped_until = backoff_until_ms.min(max_until);

        let dir = self.cooldowns_dir();
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let target = self.cooldown_file_path(scope);
        // Never shrink an existing valid longer cooldown window (within the ceiling).
        if let Some(existing) = read_record_file(&target) {
            let existing_clamped = existing.backoff_until_ms.min(max_until);
            if existing_clamped >= clamped_until {
                return;
            }
            clamped_until = clamped_until.max(existing_clamped);
        }

        let record = CooldownRecord {
            backoff_until_ms: clamped_until,
            updated_at_ms: now_ms,
        };
        let Ok(payload) = serde_json::to_vec(&record) else {
            return;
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
            return;
        }

        // Best-effort atomic rename (with brief retry on transient Windows sharing/lock contention).
        for attempt in 0..3 {
            match std::fs::rename(&tmp_path, &target) {
                Ok(()) => return,
                Err(e) if attempt < 2 && is_transient_rename_contention(&e) => {
                    std::thread::yield_now();
                }
                Err(_) => break,
            }
        }
        let _ = std::fs::remove_file(&tmp_path);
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

fn cooldown_scope_hash(scope: &LimiterScope) -> String {
    let mut h = Sha256::new();
    h.update(b"rship-cooldown-v1\0");
    h.update(scope.remote.as_bytes());
    h.update(b"\0");
    h.update(scope.principal.as_bytes());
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

        // 1. Non-existent state_dir: zero side effects.
        assert_eq!(store.read_backoff_until_ms(&scope), None);
        store.record_backoff_until_ms(&scope, 1_700_000_010_000, 1_700_000_000_000);
        assert!(
            !missing_state.exists(),
            "FileCooldownStore must never create a non-existent state_dir (dry-run / stateless safety)"
        );

        // 2. Existing state_dir with `read_only = true` (`--dry-run` / read-only commands):
        //    must create zero `cooldowns/` directory or files, while still reading peer markers.
        let ro_store = FileCooldownStore::new(root.path()).with_read_only(true);
        ro_store.record_backoff_until_ms(&scope, 1_700_000_010_000, 1_700_000_000_000);
        assert!(
            !ro_store.cooldowns_dir().exists(),
            "read-only FileCooldownStore must never create cooldowns/ even when state_dir exists"
        );
        let rw_store = FileCooldownStore::new(root.path());
        rw_store.record_backoff_until_ms(&scope, 1_700_000_010_000, 1_700_000_000_000);
        assert_eq!(
            ro_store.read_backoff_until_ms(&scope),
            Some(1_700_000_010_000),
            "read-only FileCooldownStore must still observe peer cooldowns"
        );
    }

    #[tokio::test]
    async fn phase4_cross_process_shared_cooldown_staggers_peer_engages_cubic_and_caps_30s() {
        let root = TempDirGuard::new("cross-proc");
        let clock_a = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
        let clock_b = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));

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

        let persisted = store_b
            .read_backoff_until_ms(&ctrl_scope)
            .expect("cooldown file must be written when state_dir exists");
        assert_eq!(
            persisted,
            1_700_000_000_000 + 30_000,
            "persisted cooldown deadline must be capped at 30s"
        );
        // Unrelated plane and unrelated remote remain completely isolated.
        assert_eq!(store_b.read_backoff_until_ms(&data_scope), None);
        assert_eq!(store_b.read_backoff_until_ms(&other_scope), None);

        // Recording a shorter cooldown (2s) must NOT shrink the existing 30s deadline.
        store_a.record_backoff_until_ms(&ctrl_scope, 1_700_000_000_000 + 2_000, 1_700_000_000_000);
        assert_eq!(
            store_b.read_backoff_until_ms(&ctrl_scope),
            Some(1_700_000_000_000 + 30_000),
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
            fn read_backoff_until_ms(&self, _scope: &LimiterScope) -> Option<i64> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                None
            }
            fn record_backoff_until_ms(&self, _scope: &LimiterScope, _u: i64, _n: i64) {}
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
}
