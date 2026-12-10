//! Opt-in cross-process concurrency slot locks (`max_concurrent_processes`).
//!
//! When a remote configures `max_concurrent_processes = N` (`N >= 1`), clients acquire one
//! of `N` advisory exclusive lock files under
//! `<state_dir>/locks/slots/<sha256(quota_group)>.<i>.lock` (`i` in `0..N`) before building
//! the backend and hold the OS file lock until the client/runtime is dropped.
//!
//! When `max_concurrent_processes` is unset, callers must never invoke this module, ensuring
//! zero filesystem activity.

use rship_core::clock::Clock;
use rship_core::notice::{Notice, emit_notice};
use rship_core::{Error, Result};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Wait duration (`1.5s`) after which a process blocked on process slots emits
/// [`Notice::LockWait`] via the global notice hook.
const PROCESS_SLOT_WAIT_NOTICE_AFTER: Duration = Duration::from_millis(1_500);

/// Bounded wait (`300s`, matching the cross-process scope-lock timeout) for a slot that a
/// client must acquire while already holding a slot in a later-ordered quota group. Waiting
/// indefinitely there could deadlock against a process acquiring in the opposite order.
pub const OUT_OF_ORDER_SLOT_WAIT_TIMEOUT: Duration = Duration::from_secs(300);

/// Guard holding an acquired cross-process concurrency slot lock.
///
/// Releasing (dropping) this guard closes the underlying OS file handle and immediately
/// frees the slot for waiting processes (and for crashes, the OS kernel reclaims the lock).
#[derive(Debug)]
#[must_use]
pub struct ProcessSlotGuard {
    _file: File,
    path: PathBuf,
    quota_group: String,
    slot_index: usize,
}

impl ProcessSlotGuard {
    /// On-disk path of the held slot lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Logical quota group name guarded by this slot.
    pub fn quota_group(&self) -> &str {
        &self.quota_group
    }

    /// Zero-based slot index (`0..max_concurrent_processes`) acquired by this process.
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }
}

/// Compute the deterministic slot lock file path
/// `<state_dir>/locks/slots/<sha256(quota_group)>.<slot_index>.lock` without touching disk.
pub fn process_slot_lock_path(state_dir: &Path, quota_group: &str, slot_index: usize) -> PathBuf {
    let digest = Sha256::digest(quota_group.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    state_dir
        .join("locks")
        .join("slots")
        .join(format!("{hex}.{slot_index}.lock"))
}

/// Perform a single non-blocking probe across slots `0..max_slots` for `quota_group`.
///
/// Returns `Ok(Some(guard))` if a slot was acquired immediately, `Ok(None)` if all `max_slots`
/// are currently held by other clients/processes, or `Err(ErrorKind::Config)` if `max_slots == 0`.
pub fn try_acquire_process_slot_once(
    state_dir: &Path,
    quota_group: &str,
    max_slots: usize,
) -> Result<Option<ProcessSlotGuard>> {
    if max_slots == 0 {
        return Err(Error::config(format!(
            "invalid `max_concurrent_processes` `0` for quota group `{quota_group}`: must be >= 1"
        )));
    }
    let slots_dir = state_dir.join("locks").join("slots");
    // Possibly the first to create `<state_dir>` and `locks/`: owner-only, like the rest of
    // the state directory.
    rship_core::private_fs::create_private_dir_all(&slots_dir).map_err(|e| {
        Error::io(
            format!("create process slot lock dir `{}`", slots_dir.display()),
            e,
        )
    })?;

    for slot_index in 0..max_slots {
        let path = process_slot_lock_path(state_dir, quota_group, slot_index);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| Error::io(format!("open process slot lock `{}`", path.display()), e))?;
        match file.try_lock() {
            Ok(()) => {
                return Ok(Some(ProcessSlotGuard {
                    _file: file,
                    path,
                    quota_group: quota_group.to_string(),
                    slot_index,
                }));
            }
            Err(std::fs::TryLockError::WouldBlock) => continue,
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(Error::io(
                    format!("acquire process slot lock `{}`", path.display()),
                    e,
                ));
            }
        }
    }
    Ok(None)
}

/// Asynchronously acquire one of `max_slots` cross-process slot locks for `quota_group`
/// under `<state_dir>/locks/slots/`.
///
/// - Probes slots `0..max_slots` non-blocking inside `tokio::task::spawn_blocking`.
/// - When all slots are busy, polls with bounded jittered `Clock::sleep` (`5ms..=50ms`)
///   until `timeout` (`None` waits indefinitely); dropping the returned future cancels
///   immediately without stranding blocking threads.
/// - Returns `ErrorKind::LockBusy` once a bounded `timeout` elapses.
/// - Emits [`Notice::LockWait`] (with `timeout = Duration::ZERO` for unbounded waits) once
///   after waiting at least `1.5s`.
pub async fn acquire_process_slot(
    state_dir: &Path,
    quota_group: &str,
    remote_name: &str,
    max_slots: usize,
    clock: &dyn Clock,
    timeout: Option<Duration>,
) -> Result<ProcessSlotGuard> {
    if max_slots == 0 {
        return Err(Error::config(format!(
            "invalid `max_concurrent_processes` `0` for remote `{remote_name}` (quota group `{quota_group}`): must be >= 1"
        )));
    }
    let start = Instant::now();
    let mut waited = Duration::ZERO;
    let mut attempt: u32 = 0;
    let mut noticed = false;

    loop {
        let state_dir_owned = state_dir.to_path_buf();
        let qg_owned = quota_group.to_string();
        let probe = tokio::task::spawn_blocking(move || {
            try_acquire_process_slot_once(&state_dir_owned, &qg_owned, max_slots)
        })
        .await
        .map_err(|e| Error::state_store(format!("process slot probe join: {e}")))??;

        if let Some(guard) = probe {
            return Ok(guard);
        }

        let elapsed = if clock.is_instant_sleep() {
            waited
        } else {
            start.elapsed().max(waited)
        };
        if let Some(limit) = timeout
            && elapsed >= limit
        {
            return Err(Error::lock_busy(format!(
                "timed out after {}s waiting for one of {max_slots} process slots for remote `{remote_name}` (quota group `{quota_group}`)",
                limit.as_secs()
            )));
        }
        if !noticed && elapsed >= PROCESS_SLOT_WAIT_NOTICE_AFTER {
            noticed = true;
            emit_notice(&Notice::LockWait {
                resource: format!("process slot ({max_slots} max) for quota group `{quota_group}`"),
                remote: Some(remote_name.to_string()),
                waited: elapsed,
                timeout: timeout.unwrap_or(Duration::ZERO),
            });
        }

        let delay = slot_poll_delay_with_jitter(attempt, clock);
        attempt = attempt.saturating_add(1);
        clock.sleep(delay).await;
        waited = waited.saturating_add(delay);
    }
}

/// Bounded jittered poll interval (`5ms..=50ms`) for waiting on cross-process slots.
///
/// Uses bounded-jitter polling with no FIFO fairness guarantee across processes.
fn slot_poll_delay_with_jitter(attempt: u32, clock: &dyn Clock) -> Duration {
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
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(u64::from(std::process::id()))
        .wrapping_add(clock.now_unix_nanos() as u64);
    let jitter_ms = mix % 11; // 0..=10ms -> capped at 50ms
    Duration::from_millis((base_ms + jitter_ms).min(50))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rship_core::ErrorKind;
    use rship_core::clock::VirtualClock;
    use std::sync::{Arc, Mutex};
    use tokio::sync::Notify;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "rship-slots-test-{tag}-{}-{seq}",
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

    struct ClearNoticeHookOnDrop;
    impl Drop for ClearNoticeHookOnDrop {
        fn drop(&mut self) {
            rship_core::notice::clear_notice_hook();
        }
    }

    #[tokio::test]
    async fn phase4_process_slots_n2_third_waits_emits_notice_and_acquires_on_drop() {
        let _hook_lock = crate::NOTICE_HOOK_TEST_LOCK.lock().await;
        let dir = TempDirGuard::new("n2-wait-notice");
        let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));

        let g1 = acquire_process_slot(dir.path(), "acct-a", "gd-1", 2, clock.as_ref(), None)
            .await
            .expect("slot 1");
        let g2 = acquire_process_slot(dir.path(), "acct-a", "gd-2", 2, clock.as_ref(), None)
            .await
            .expect("slot 2");
        assert_ne!(g1.slot_index(), g2.slot_index());
        assert_eq!(
            g1.path(),
            process_slot_lock_path(dir.path(), "acct-a", g1.slot_index())
        );

        let captured: Arc<Mutex<Vec<Notice>>> = Arc::new(Mutex::new(Vec::new()));
        let noticed = Arc::new(Notify::new());
        let cap_c = Arc::clone(&captured);
        let not_c = Arc::clone(&noticed);
        rship_core::notice::set_notice_hook(Arc::new(move |n| {
            // Only this test's waiter: tests running in parallel emit their own notices.
            if matches!(n, Notice::LockWait { remote: Some(r), .. } if r == "gd-3") {
                cap_c.lock().unwrap().push(n.clone());
                not_c.notify_waiters();
            }
        }));
        let _clear = ClearNoticeHookOnDrop;

        let state_dir = dir.path().to_path_buf();
        let clk_waiter = Arc::clone(&clock);
        let mut waiter = tokio::spawn(async move {
            acquire_process_slot(&state_dir, "acct-a", "gd-3", 2, clk_waiter.as_ref(), None).await
        });

        // Wait until the waiter crosses 1.5s virtual wait and emits Notice::LockWait.
        tokio::time::timeout(Duration::from_secs(5), noticed.notified())
            .await
            .expect("Notice::LockWait must fire after 1.5s virtual wait");

        // Waiter must still be blocked while both slots are held.
        assert!(
            !waiter.is_finished(),
            "3rd acquirer must wait while both N=2 slots are held"
        );

        {
            let notices = captured.lock().unwrap();
            assert_eq!(notices.len(), 1);
            match &notices[0] {
                Notice::LockWait {
                    resource,
                    remote,
                    waited,
                    timeout,
                } => {
                    assert!(
                        resource.contains("acct-a"),
                        "unexpected resource: {resource}"
                    );
                    assert_eq!(remote.as_deref(), Some("gd-3"));
                    assert!(*waited >= Duration::from_millis(1_500));
                    assert_eq!(*timeout, Duration::ZERO);
                }
                other => panic!("unexpected notice: {other:?}"),
            }
        }

        // Release slot 1 -> waiter 3 immediately acquires the freed slot.
        let freed_idx = g1.slot_index();
        drop(g1);
        let g3 = tokio::time::timeout(Duration::from_secs(5), &mut waiter)
            .await
            .expect("waiter must unblock promptly after slot release")
            .unwrap()
            .unwrap();
        assert_eq!(g3.slot_index(), freed_idx);
        drop(g2);
        drop(g3);
    }

    #[tokio::test]
    async fn phase4_process_slots_cancellation_and_zero_validation() {
        let _hook_lock = crate::NOTICE_HOOK_TEST_LOCK.lock().await;
        let dir = TempDirGuard::new("cancel-and-zero");
        let missing = dir.path().join("never_created");
        let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));

        // max_concurrent_processes = 0 fails with Config error and creates zero files.
        let err = acquire_process_slot(&missing, "acct-z", "gd-z", 0, clock.as_ref(), None)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Config);
        assert!(
            !missing.exists(),
            "zero-slot config error must perform zero filesystem activity"
        );

        // Hold the sole slot (N=1), start a waiter, wait for notice, then drop/cancel the waiter.
        let g1 = acquire_process_slot(dir.path(), "acct-c", "gd-1", 1, clock.as_ref(), None)
            .await
            .unwrap();
        let noticed = Arc::new(Notify::new());
        let not_c = Arc::clone(&noticed);
        rship_core::notice::set_notice_hook(Arc::new(move |n| {
            // Only this test's waiter: tests running in parallel emit their own notices.
            if matches!(n, Notice::LockWait { resource, remote: Some(r), .. }
                if r == "gd-2" && resource.contains("`acct-c`"))
            {
                not_c.notify_waiters();
            }
        }));
        let _clear = ClearNoticeHookOnDrop;

        let state_dir = dir.path().to_path_buf();
        let clk_c = Arc::clone(&clock);
        let handle = tokio::spawn(async move {
            acquire_process_slot(&state_dir, "acct-c", "gd-2", 1, clk_c.as_ref(), None).await
        });
        tokio::time::timeout(Duration::from_secs(5), noticed.notified())
            .await
            .expect("waiter must emit notice while blocked");
        handle.abort();
        let _ = handle.await;

        // Dropping g1 must leave the slot cleanly acquirable (cancelled waiter leaked nothing).
        drop(g1);
        let g_after = try_acquire_process_slot_once(dir.path(), "acct-c", 1)
            .unwrap()
            .expect("slot must be immediately free after holder drop and waiter cancellation");
        assert_eq!(g_after.slot_index(), 0);
    }
}
