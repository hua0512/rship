//! The state-directory entries `rship-transport` can be first to create (process slot locks,
//! shared cooldowns, OAuth token files) are owner-only from `mkdir` on.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::oauth::{FileTokenStore, OAuthToken, TokenStore};
use crate::{FileCooldownStore, LimiterScope, SharedCooldownStore, try_acquire_process_slot_once};

const TEST_NAME: &str = "state_dirs_created_by_transport_are_owner_only_under_a_permissive_umask";
/// Set (to the scratch root) only in the child copy of the test binary started with
/// `umask 000`; the umask is process-wide, so the checks never run in the shared process.
const CHILD_ROOT_ENV: &str = "RSHIP_TEST_TRANSPORT_PRIVATE_DIRS_ROOT";

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat `{}`: {e}", path.display()))
        .permissions()
        .mode()
        & 0o777
}

fn check(root: &Path) {
    let probe = root.join("umask-probe");
    std::fs::create_dir(&probe).unwrap();
    assert_eq!(mode(&probe), 0o777, "the child must run under umask 000");

    // Process slots on a state dir that does not exist yet create it, `locks/` and
    // `locks/slots/`.
    let state = root.join("slots/state");
    let slot = try_acquire_process_slot_once(&state, "gdrive:alice", 1)
        .unwrap()
        .expect("a free slot");
    for dir in ["", "locks", "locks/slots"] {
        assert_eq!(mode(&state.join(dir)), 0o700, "`{dir}`");
    }
    drop(slot);

    // Shared cooldowns: `<state_dir>/cooldowns/` (the state dir itself must already exist).
    let state = root.join("cooldown-state");
    std::fs::create_dir(&state).unwrap();
    let store = FileCooldownStore::new(&state);
    let scope = LimiterScope::control("gdrive", "alice@example.com");
    let now_ms = 1_700_000_000_000i64;
    assert!(store.record_backoff_until_ms(&scope, now_ms + 10_000, now_ms));
    assert_eq!(mode(&store.cooldowns_dir()), 0o700);
    assert_eq!(mode(&state), 0o777, "the existing state dir keeps its mode");

    // OAuth token store: a missing token dir is created owner-only, an existing one keeps
    // its mode (it is no longer `chmod`-ed).
    let token = OAuthToken {
        access_token: "at".into(),
        refresh_token: Some("rt".into()),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 0,
        scope: None,
    };
    let fresh = root.join("tokens-fresh/nested/gdrive.json");
    FileTokenStore::new(&fresh).save(&token).unwrap();
    for dir in ["tokens-fresh", "tokens-fresh/nested"] {
        assert_eq!(mode(&root.join(dir)), 0o700, "`{dir}`");
    }
    let existing = root.join("tokens-existing");
    std::fs::create_dir(&existing).unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
    FileTokenStore::new(existing.join("gdrive.json"))
        .save(&token)
        .unwrap();
    assert_eq!(mode(&existing), 0o755);
}

#[test]
fn state_dirs_created_by_transport_are_owner_only_under_a_permissive_umask() {
    if let Some(root) = std::env::var_os(CHILD_ROOT_ENV) {
        check(Path::new(&root));
        return;
    }
    let tmp = rship_core::private_fs::PrivateTempDir::new("rship-transport-private-dirs-").unwrap();
    let test_path = format!("private_dirs_tests::{TEST_NAME}");
    let out = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("umask 000 && exec \"$0\" \"$@\"")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", &test_path, "--nocapture", "--test-threads=1"])
        .env(CHILD_ROOT_ENV, tmp.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child test run failed ({}):\n--- stdout\n{stdout}\n--- stderr\n{stderr}",
        out.status
    );
}
