//! Owner-only directories for rship's private state and scratch space.
//!
//! The state directory holds upload session tokens, OAuth tokens, plaintext paths and
//! plaintext spools, so on Unix every directory rship creates there is `0700` from `mkdir`
//! on, never `chmod`-ed afterwards. Directories that already exist keep their mode: their
//! owner may have chosen it. Windows keeps the inherited ACLs.
//!
//! [`PrivateTempDir`] and [`PrivateTempScratch`] are the fallback scratch space when an
//! embedder configures none: a uniquely named directory under the system temp directory,
//! created exclusively (so a name another local user planted, as a directory or a symlink,
//! is never reused) and removed when the owner is dropped.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::error::{Error, Result};
use crate::state::RunScratchDir;

/// Create `dir` and any missing ancestors, like [`std::fs::create_dir_all`]. On Unix each
/// directory this call creates is owner-only (`0700`) from `mkdir` on; existing directories
/// are left as they are.
pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Create the single directory `dir` (its parent must exist), owner-only (`0700`) on Unix.
/// Fails with [`io::ErrorKind::AlreadyExists`] when anything, including a symlink, already
/// exists at `dir`.
pub fn create_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(dir)
    }
}

/// An unpredictable 64-bit value: `RandomState` keys come from the OS random source.
fn random_suffix() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(SEQ.fetch_add(1, Ordering::Relaxed));
    h.write_u32(std::process::id());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    h.write_u128(now.as_nanos());
    h.finish()
}

/// A private, uniquely named directory removed (with its contents) on drop.
#[derive(Debug)]
pub struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    /// Create `<system temp dir>/<prefix><random>` (see [`Self::new_in`]).
    pub fn new(prefix: &str) -> io::Result<Self> {
        Self::new_in(&std::env::temp_dir(), prefix)
    }

    /// Create `<parent>/<prefix><random>` owner-only with exclusive-create semantics: a name
    /// that already exists is never reused, a fresh random name is tried instead.
    pub fn new_in(parent: &Path, prefix: &str) -> io::Result<Self> {
        let mut last_err = None;
        for _ in 0..16 {
            let path = parent.join(format!("{prefix}{:016x}", random_suffix()));
            match create_private_dir(&path) {
                Ok(()) => return Ok(Self { path }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last_err = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| io::Error::other("no free temporary directory name")))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Run scratch space under the system temp directory for engines run without a configured
/// [`RunScratchDir`] (embedders that set no `scratch_dir`). The private directory is created
/// on first use and removed when the last handle is dropped, at the end of the run.
#[derive(Debug, Default)]
pub struct PrivateTempScratch {
    dir: Mutex<Option<PrivateTempDir>>,
}

impl PrivateTempScratch {
    pub fn new() -> Self {
        Self::default()
    }

    /// The private directory, if it was created.
    pub fn path(&self) -> Option<PathBuf> {
        self.dir
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|d| d.path().to_path_buf())
    }

    fn ensure_subdir_blocking(&self, name: &str) -> Result<PathBuf> {
        let mut guard = self.dir.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let created = PrivateTempDir::new("rship-run-")
                .map_err(|e| Error::io("create private temporary scratch directory", e))?;
            *guard = Some(created);
        }
        let base = guard.as_ref().expect("created above").path().to_path_buf();
        drop(guard);
        let sub = base.join(name);
        create_private_dir_all(&sub)
            .map_err(|e| Error::io(format!("create scratch dir `{}`", sub.display()), e))?;
        Ok(sub)
    }
}

#[async_trait::async_trait]
impl RunScratchDir for PrivateTempScratch {
    async fn ensure_subdir(&self, name: &str) -> Result<PathBuf> {
        self.ensure_subdir_blocking(name)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const TEST_NAME: &str = "private_dirs_are_owner_only_under_a_permissive_umask";
    /// Set (to the scratch root) only in the child copy of the test binary started with
    /// `umask 000`; the umask is process-wide, so the checks never run in the shared process.
    const CHILD_ROOT_ENV: &str = "RSHIP_TEST_CORE_PRIVATE_FS_ROOT";

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap_or_else(|e| panic!("stat `{}`: {e}", path.display()))
            .permissions()
            .mode()
            & 0o777
    }

    async fn check(root: &Path) {
        let probe = root.join("umask-probe");
        std::fs::create_dir(&probe).unwrap();
        assert_eq!(mode(&probe), 0o777, "the child must run under umask 000");

        create_private_dir_all(&root.join("a/b/c")).unwrap();
        for d in ["a", "a/b", "a/b/c"] {
            assert_eq!(mode(&root.join(d)), 0o700, "{d}");
        }
        create_private_dir(&root.join("a/single")).unwrap();
        assert_eq!(mode(&root.join("a/single")), 0o700);
        assert_eq!(
            create_private_dir(&root.join("a/single"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );

        // An existing directory keeps its mode.
        let existing = root.join("existing");
        std::fs::create_dir(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir_all(&existing.join("sub")).unwrap();
        assert_eq!(mode(&existing), 0o755);
        assert_eq!(mode(&existing.join("sub")), 0o700);

        let tmp = PrivateTempDir::new_in(root, "t-").unwrap();
        assert_eq!(mode(tmp.path()), 0o700);
        let path = tmp.path().to_path_buf();
        std::fs::write(path.join("f"), b"x").unwrap();
        drop(tmp);
        assert!(!path.exists(), "dropped temp dir must be removed");

        let scratch = PrivateTempScratch::new();
        assert!(
            scratch.path().is_none(),
            "nothing is created before first use"
        );
        let sub = scratch.ensure_subdir("strict-source").await.unwrap();
        let base = scratch.path().unwrap();
        assert_eq!(mode(&base), 0o700);
        assert_eq!(mode(&sub), 0o700);
        drop(scratch);
        assert!(!base.exists(), "scratch removed at the end of the run");
    }

    #[tokio::test]
    async fn private_dirs_are_owner_only_under_a_permissive_umask() {
        if let Some(root) = std::env::var_os(CHILD_ROOT_ENV) {
            check(Path::new(&root)).await;
            return;
        }
        let tmp = PrivateTempDir::new("rship-core-private-fs-test-").unwrap();
        let test_path = format!("private_fs::tests::{TEST_NAME}");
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

    /// A name planted at the predictable path (a symlink to a directory the attacker owns)
    /// is never followed: the private dir gets a fresh random name.
    #[test]
    fn private_temp_dir_never_reuses_an_existing_name() {
        let root = PrivateTempDir::new("rship-core-planted-").unwrap();
        let target = root.path().join("attacker");
        std::fs::create_dir(&target).unwrap();
        for i in 0..4 {
            std::os::unix::fs::symlink(&target, root.path().join(format!("link{i}"))).unwrap();
        }
        let a = PrivateTempDir::new_in(root.path(), "t-").unwrap();
        let b = PrivateTempDir::new_in(root.path(), "t-").unwrap();
        assert_ne!(a.path(), b.path());
        assert!(!std::fs::symlink_metadata(a.path()).unwrap().is_symlink());
        assert!(std::fs::read_dir(&target).unwrap().next().is_none());
    }
}
