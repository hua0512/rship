//! Process-global advisory notice hook for long-running background waits.
//!
//! Internal coordination points (cross-process scope locks, OAuth2 token refresh
//! locks, and opt-in process concurrency slots) call [`emit_notice`] when a wait
//! exceeds the interactive notice threshold (1.5s). Opening an encrypted remote that
//! uses a legacy key derivation, or a remote that sends credentials over plain `http://`,
//! also emits a notice. Without a registered hook,
//! [`emit_notice`] is a no-op.
//!
//! The `rship` CLI installs a hook at startup to surface notices on `stderr`
//! (as structured JSONL under `--json-progress` or a single human line in plain
//! mode, printed above an active live display). SDK embedders may install
//! their own hook via [`set_notice_hook`] to integrate notices into their own
//! UI, event stream, or structured logging.

use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Type-erased callback invoked when [`emit_notice`] publishes a [`Notice`].
pub type NoticeHook = Arc<dyn Fn(&Notice) + Send + Sync>;

/// Advisory runtime notice surfaced to CLI users and SDK embedders.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Notice {
    /// Waiting on a cross-process advisory lock held by another `rship` process.
    LockWait {
        /// Human-readable resource identifier (e.g. `"mkdir:2026-12-03"`, `"oauth2_refresh"`).
        resource: String,
        /// Optional remote or principal name associated with the wait.
        remote: Option<String>,
        /// Elapsed wait duration when this notice was emitted.
        waited: Duration,
        /// Configured wait timeout (`Duration::ZERO` when unbounded).
        timeout: Duration,
    },
    /// Exit is waiting for an in-flight OAuth2 token refresh to persist its rotated
    /// refresh token (emitted once the wait exceeds `1s`).
    RefreshDrain {
        /// Elapsed wait duration when this notice was emitted.
        waited: Duration,
        /// Maximum time the drain waits before giving up.
        timeout: Duration,
    },
    /// A passphrase `crypt` remote was opened with the legacy rship 0.1 key derivation
    /// because its config records no `kdf` salt and parameters. Emitted once per remote
    /// per process.
    ///
    /// Such a vault derives its key with Argon2id at 19 MiB / 2 passes and, unless it sets
    /// its own `salt`, a salt shared by every vault of this kind, so one precomputed
    /// dictionary attacks all of them. Migrate by creating a new vault remote (which records
    /// a random salt) and copying the data across.
    LegacyCryptKdf {
        /// Name of the `crypt` remote.
        remote: String,
        /// `true` when the vault uses the built-in salt shared by every legacy vault.
        shared_salt: bool,
    },
    /// A remote sends its credentials over plain `http://` to a host that is not loopback,
    /// so anyone on the network path can read and reuse them. Emitted once per remote per
    /// process.
    PlaintextCredentials {
        /// Name of the remote.
        remote: String,
        /// Authentication scheme sent in clear (e.g. `"Basic"`, `"Bearer"`).
        scheme: String,
        /// Host the credentials are sent to.
        host: String,
    },
    /// A `sync` is about to delete (or, in a dry run, would delete) more than half of the
    /// destination files it observed. Emitted once, before the first delete; the run
    /// proceeds unless `--max-delete` is set. The same text is kept in
    /// [`crate::engine::RunReport::high_delete_warning`]
    /// (see [`crate::engine::high_delete_warning_message`]).
    HighDeleteRatio {
        /// Job that plans the deletions.
        job_id: String,
        /// Destination files planned for deletion.
        planned_file_deletes: u64,
        /// Destination files the run observed.
        observed_files: u64,
        /// `true` for a dry run (nothing is deleted).
        dry_run: bool,
    },
}

static NOTICE_HOOK: RwLock<Option<NoticeHook>> = RwLock::new(None);

/// Install or replace the process-global [`Notice`] hook.
///
/// SDK embedders may call this at startup to observe advisory notices such as
/// cross-process lock waits. Calling it again replaces the previously installed
/// hook.
pub fn set_notice_hook(hook: NoticeHook) {
    let mut guard = NOTICE_HOOK.write().unwrap_or_else(|e| e.into_inner());
    *guard = Some(hook);
}

/// Remove any installed process-global [`Notice`] hook, restoring no-op behaviour.
pub fn clear_notice_hook() {
    let mut guard = NOTICE_HOOK.write().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

/// Deliver `notice` to the installed process-global hook, if any.
///
/// No-op when no hook is installed. The hook `Arc` is cloned before invocation
/// so callbacks never execute while holding the global lock.
pub fn emit_notice(notice: &Notice) {
    let hook = {
        let guard = NOTICE_HOOK.read().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    };
    if let Some(h) = hook {
        h(notice);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serialize in-process tests that mutate the global hook.
    static TEST_HOOK_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn emit_notice_is_noop_without_hook_and_invokes_registered_hook() {
        let _guard = TEST_HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        clear_notice_hook();

        let sample = Notice::LockWait {
            resource: "mkdir:2026-12-03".to_string(),
            remote: Some("gdrive".to_string()),
            waited: Duration::from_millis(1500),
            timeout: Duration::from_secs(300),
        };
        // No hook installed: must be a clean no-op.
        emit_notice(&sample);

        let seen: Arc<Mutex<Vec<Notice>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen);
        set_notice_hook(Arc::new(move |n| {
            seen_c.lock().unwrap().push(n.clone());
        }));

        emit_notice(&sample);
        clear_notice_hook();
        emit_notice(&sample);

        let captured = seen.lock().unwrap();
        assert_eq!(captured.as_slice(), &[sample]);
    }
}
