//! Owner-only creation of rship's private state on Unix.
//!
//! The state directory holds upload session tokens, plaintext paths (`journal.db`, baseline
//! and inventory shards) and plaintext spools (`runs/`), so on Unix every directory rship
//! creates for it is `0700` and every SQLite file `0600`, set when the entry is created
//! rather than with a later `chmod`. Entries that already exist keep their mode: their owner
//! may have chosen it. Windows keeps the inherited ACLs.

use std::path::Path;

/// Create `dir` and any missing ancestors, owner-only on Unix (shared with the other crates
/// that create directories under the state dir).
pub(crate) use rship_core::private_fs::create_private_dir_all;

/// On Unix, create the SQLite database `path` empty and owner-only (`0600`) if it does not
/// exist yet, right before SQLite opens it. SQLite gives the `-wal`, `-shm` and rollback
/// journal files it creates later the mode of the database file, so they are `0600` too.
/// An existing file keeps its mode. Best effort: on failure SQLite's own open reports the
/// error. No-op elsewhere.
pub(crate) fn precreate_private_db_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(all(test, unix))]
mod tests {
    use crate::lock::ProcessLock;
    use crate::sync_index::ensure_sqlite_tmpdir_exists;
    use crate::{JobLock, LazyRunDir, StateActor, lock_job_if_not_running};
    use rship_core::path::RelPath;
    use rship_core::state::{
        BaselineRecord, BootstrapBegin, DeltaInventoryStore, DeltaScope, JournalStore,
        compute_pair_key,
    };
    use rship_core::types::EntryKind;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    const TEST_NAME: &str = "r12_fresh_state_is_owner_only_under_a_permissive_umask";
    /// Set (to the scratch root) only in the child copy of the test binary started with
    /// `umask 000`; the umask is process-wide, so the checks never run in the shared process.
    const CHILD_ROOT_ENV: &str = "RSHIP_TEST_PRIVATE_FS_ROOT";

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path)
            .unwrap_or_else(|e| panic!("stat `{}`: {e}", path.display()))
            .permissions()
            .mode()
            & 0o777
    }

    fn assert_mode(path: &Path, expected: u32) {
        assert_eq!(
            mode(path),
            expected,
            "`{}` has mode {:o}, expected {expected:o}",
            path.display(),
            mode(path)
        );
    }

    fn is_sqlite_file(name: &str) -> bool {
        name.ends_with(".db") || name.ends_with(".db-wal") || name.ends_with(".db-shm")
    }

    /// Every directory under (and including) `dir` is `0700` and every SQLite file `0600`.
    /// Returns the number of SQLite files seen.
    fn assert_private_tree(dir: &Path) -> usize {
        assert_mode(dir, 0o700);
        let mut sqlite_files = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                sqlite_files += assert_private_tree(&path);
            } else if is_sqlite_file(&entry.file_name().to_string_lossy()) {
                assert_mode(&path, 0o600);
                sqlite_files += 1;
            }
        }
        sqlite_files
    }

    fn baseline(pair_key: &str) -> BaselineRecord {
        BaselineRecord {
            pair_key: pair_key.into(),
            nfc_path: RelPath::parse("f.txt").unwrap(),
            kind: EntryKind::File,
            size: 7,
            src_mtime_ns: 100,
            dst_mtime_ns: 100,
            src_node_id: None,
            dst_node_id: None,
            dst_etag: None,
            hash_kind: None,
            hash_hex: None,
            updated_at: 1,
        }
    }

    async fn check_modes_with_permissive_umask(root: &Path) {
        let probe = root.join("umask-probe");
        std::fs::create_dir(&probe).unwrap();
        assert_mode(&probe, 0o777);

        // Journal, baseline shard (and its pair lease under `locks/baselines`), inventory
        // shard, created by a state actor on a state dir that does not exist yet.
        let state = root.join("actor/state");
        let actor = StateActor::open(&state).unwrap();
        let pair = compute_pair_key("local://src", "local://dst");
        actor
            .commit_verified_transfer(None, Some(&baseline(&pair)), "job-1", 7)
            .await
            .unwrap();
        actor.flush().await.unwrap();
        let scope = DeltaScope::new("gd", "alice@example.com", "drive-1", "root");
        let BootstrapBegin::Started(_) = actor.begin_bootstrap(&scope, 100, "owner").await.unwrap()
        else {
            panic!("a fresh scope must start a bootstrap");
        };
        for sub in ["", "baselines", "inventory", "locks/baselines"] {
            assert!(state.join(sub).is_dir(), "missing `{sub}`");
        }
        for f in ["journal.db", "journal.db-wal", "journal.db-shm"] {
            assert!(state.join(f).is_file(), "missing `{f}`");
        }
        // journal (3) + baseline shard (3) + inventory shard (at least the `.db`).
        let sqlite_files = assert_private_tree(&root.join("actor"));
        assert!(sqlite_files >= 7, "only {sqlite_files} SQLite files");
        drop(actor);

        // Lock directories, each created first by a different path.
        let state = root.join("job-lock/state");
        let _job = JobLock::acquire(&state, "job-1").await.unwrap();
        assert!(state.join("locks/jobs").is_dir());
        assert_private_tree(&root.join("job-lock"));

        let state = root.join("gc-probe/state");
        let _probe = lock_job_if_not_running(&state, "job-1", true).unwrap();
        assert!(state.join("locks/jobs").is_dir());
        assert_private_tree(&root.join("gc-probe"));

        let state = root.join("scope-lock/state");
        let _scope = ProcessLock::try_acquire(&state.join("locks"), "dst://bucket").unwrap();
        assert_private_tree(&root.join("scope-lock"));

        // Scratch: `<state_dir>/runs` (created by the first spooling command, possibly before
        // any journal exists), its run dir and subdirectories, and the SQLite sort dir.
        let state = root.join("runs/state");
        let run = LazyRunDir::new(state.join("runs"), "job-1");
        let spool = run.ensure_subdir_async("spool").await.unwrap();
        assert!(spool.is_dir());
        assert_private_tree(&root.join("runs"));

        let sqlite_tmp = Path::new(&std::env::var_os("SQLITE_TMPDIR").unwrap()).to_path_buf();
        assert!(!sqlite_tmp.exists());
        ensure_sqlite_tmpdir_exists();
        assert!(sqlite_tmp.is_dir());
        assert_private_tree(&root.join("sqlite-tmp"));

        // A caller-supplied scratch dir (the SDK's `ephemeral_index_dir`): only `rship-runs/`
        // and below are owner-only; the caller's dir keeps its mode, or gets the defaults
        // when rship has to create it.
        for (caller, existed) in [(root.join("caller"), true), (root.join("absent"), false)] {
            if existed {
                std::fs::create_dir(&caller).unwrap();
                std::fs::set_permissions(&caller, std::fs::Permissions::from_mode(0o775)).unwrap();
            }
            let run = LazyRunDir::in_shared_dir(&caller, "job-1");
            run.ensure_subdir_async("spool").await.unwrap();
            assert_mode(&caller, if existed { 0o775 } else { 0o777 });
            assert_private_tree(&caller.join(crate::DEDICATED_RUNS_SUBDIR));
        }

        // A state dir that already exists keeps the mode its owner gave it.
        let existing = root.join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o750)).unwrap();
        let actor = StateActor::open(&existing).unwrap();
        actor.flush().await.unwrap();
        assert_mode(&existing, 0o750);
        assert_mode(&existing.join("journal.db"), 0o600);
        drop(actor);
    }

    /// On Unix every directory rship creates for its state is `0700` from `mkdir` on and every
    /// SQLite file (with its `-wal`/`-shm`) `0600`, even under `umask 000`.
    #[tokio::test]
    async fn r12_fresh_state_is_owner_only_under_a_permissive_umask() {
        if let Some(root) = std::env::var_os(CHILD_ROOT_ENV) {
            check_modes_with_permissive_umask(Path::new(&root)).await;
            return;
        }
        let tmp = tempfile::tempdir().unwrap();
        let test_path = format!(
            "{}::{TEST_NAME}",
            module_path!().split_once("::").unwrap().1
        );
        let out = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("umask 000 && exec \"$0\" \"$@\"")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", &test_path, "--nocapture", "--test-threads=1"])
            .env(CHILD_ROOT_ENV, tmp.path())
            .env(
                "SQLITE_TMPDIR",
                tmp.path().join("sqlite-tmp/state/runs/sqlite-tmp"),
            )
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
}
