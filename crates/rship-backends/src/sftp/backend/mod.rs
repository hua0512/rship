//! SSH/SFTP [`StorageBackend`] built on `russh` + `russh-sftp`.

mod known_hosts;
mod ops;
mod pool;
mod transfer;

use async_trait::async_trait;
use rship_core::backend::{
    BackendPath, ChunkAck, ChunkUpload, CompletedPart, EntryStream, ListOptions, ReconcileOutcome,
    StorageBackend, UploadInit, UploadProgress, UploadSessionInit,
};
use rship_core::path::RelPath;
use rship_core::source::{ByteStream, DataSource};
use rship_core::state::{InProcessScopeLocker, OperationRecord};
use rship_core::types::{
    ByteRange, Capabilities, Checksum, ChunkAlignment, Entry, EntryKind, HashKind, StorageQuota,
    UploadTopology,
};
use rship_core::{Error, Result};
use std::collections::HashSet;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use crate::common::names::NameCodec;
use crate::sftp::config::SftpConfig;

use pool::{PooledRawConn, PooledSftpConn, SftpPool};

const PART_PREFIX: &str = ".rship.part.";
const BAK_PREFIX: &str = ".rship.bak.";
/// Slowest rate at which a server may hash a file before rship gives up on it. Low enough
/// for a small NAS that hashes several files at once.
const MIN_HASH_BYTES_PER_SEC: u64 = 1024 * 1024;

struct SftpInner {
    cfg: SftpConfig,
    root_norm: String,
    pool: Arc<SftpPool>,
    known_dirs: StdMutex<HashSet<String>>,
    mkdir_lock: InProcessScopeLocker,
}

#[derive(Clone)]
pub struct SftpBackend {
    inner: Arc<SftpInner>,
}

fn normalize_root_path(s: &str) -> String {
    if s.is_empty() || s == "~" || s == "~/" {
        return String::new();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        return rest.trim_matches('/').to_string();
    }
    if s.chars().all(|c| c == '/') {
        return "/".to_string();
    }
    s.trim_end_matches('/').to_string()
}

/// Shell command that prints the `tool` digest of the file at `remote`.
///
/// Only octal digits of the path enter the shell. A sentinel keeps trailing line breaks
/// through the command substitution, and the redirection keeps `tool` from reading the path
/// as an option. `sh -c` makes the command independent of the login shell: fish and csh do
/// not run POSIX syntax themselves.
fn checksum_command(tool: &str, remote: &str) -> String {
    use std::fmt::Write as _;
    let mut octal = String::with_capacity(remote.len() * 4);
    for byte in remote.bytes() {
        let _ = write!(octal, "\\{byte:03o}");
    }
    format!("sh -c 'p=$(printf \"{octal}x\") && {tool} < \"${{p%x}}\"'")
}

/// How long the server may take to hash `size` bytes. A server that has stopped responding
/// altogether is noticed earlier, by the SSH keepalives.
fn hash_time_limit(io_timeout: Duration, size: u64) -> Duration {
    io_timeout.saturating_add(Duration::from_secs(size / MIN_HASH_BYTES_PER_SEC))
}

impl SftpBackend {
    pub fn new(cfg: SftpConfig) -> Result<Self> {
        if cfg.host.trim().is_empty() {
            return Err(Error::protocol("SFTP config missing `host`"));
        }
        let root_norm = normalize_root_path(&cfg.root_path);
        Ok(Self {
            inner: Arc::new(SftpInner {
                cfg,
                root_norm,
                pool: SftpPool::new(),
                known_dirs: StdMutex::new(HashSet::new()),
                mkdir_lock: InProcessScopeLocker::default(),
            }),
        })
    }

    /// Native SFTP rename to a vacant path on the same endpoint. The journaled
    /// transfer engine keeps its verified copy and delete protocol for Move.
    pub async fn move_remote(&self, src: &BackendPath, dst: &BackendPath) -> Result<Entry> {
        if src.nfc_path.is_root() || dst.nfc_path.is_root() {
            return Err(Error::invalid_path("SFTP root move"));
        }
        if self.stat(dst).await?.is_some() {
            return Err(Error::already_exists("SFTP rename target exists"));
        }
        self.ensure_parent_dirs(&dst.nfc_path).await?;
        let mut conn = self.acquire_conn().await?;
        conn.session()
            .rename(
                self.remote_path(src.raw_path())?,
                self.remote_path(dst.raw_path())?,
            )
            .await
            .map_err(|e| pool::map_sftp_err("rename", e))?;
        conn.mark_healthy();
        drop(conn);
        self.forget_dir_chain(&src.nfc_path);
        self.stat(dst)
            .await?
            .ok_or_else(|| Error::conflict("SFTP rename destination disappeared"))
    }
    /// The server path of `rel`. A name holding `\` is listed under an encoded segment
    /// (see [`NameCodec::Posix`]); every operation addresses the server through here, which
    /// decodes it back to the exact name.
    fn remote_path(&self, rel: &str) -> Result<String> {
        let trimmed = rel.trim_matches('/');
        let names = NameCodec::Posix.segments_to_names(trimmed).ok_or_else(|| {
            Error::invalid_path(format!(
                "`{trimmed}` cannot be an SFTP path: `‛` before `‛` or `＼` is reserved for encoding `\\` in names"
            ))
        })?;
        Ok(match (self.inner.root_norm.as_str(), names.is_empty()) {
            ("", true) => ".".to_string(),
            ("", false) => names.into_owned(),
            ("/", true) => "/".to_string(),
            ("/", false) => format!("/{names}"),
            (root, true) => root.to_string(),
            (root, false) => format!("{root}/{names}"),
        })
    }

    /// `<parent>/<prefix><op_id>`: a sibling of `final_remote` named by the operation id
    /// only. Embedding the file name too would push long names past the server's
    /// `NAME_MAX` (255 bytes on most filesystems), so such files could never be uploaded.
    fn sibling_temp_path(&self, final_remote: &str, prefix: &str, op_id: &str) -> String {
        let safe_id: String = op_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        match final_remote.rsplit_once('/') {
            Some(("", _)) => format!("/{prefix}{safe_id}"),
            Some((parent, _)) => format!("{parent}/{prefix}{safe_id}"),
            None => format!("{prefix}{safe_id}"),
        }
    }

    fn staging_remote_path(&self, final_remote: &str, op_id: &str) -> String {
        self.sibling_temp_path(final_remote, PART_PREFIX, op_id)
    }

    fn backup_remote_path(&self, final_remote: &str, op_id: &str) -> String {
        self.sibling_temp_path(final_remote, BAK_PREFIX, op_id)
    }

    async fn acquire_conn(&self) -> Result<PooledSftpConn> {
        self.inner.pool.acquire(&self.inner.cfg).await
    }

    /// A raw SFTP session for incremental directory reads (see [`pool::PooledSession`]).
    async fn acquire_raw_conn(&self) -> Result<PooledRawConn> {
        self.inner.pool.acquire(&self.inner.cfg).await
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
}

#[async_trait]
impl StorageBackend for SftpBackend {
    fn name(&self) -> &str {
        &self.inner.cfg.remote_name
    }

    fn kind(&self) -> &'static str {
        "sftp"
    }

    fn endpoint_identity(&self) -> String {
        format!(
            "sftp://{}@{}:{}/{}",
            self.inner.cfg.user, self.inner.cfg.host, self.inner.cfg.port, self.inner.root_norm
        )
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            hashes: if self.inner.cfg.disable_hashcheck {
                vec![]
            } else {
                vec![HashKind::Sha256, HashKind::Sha1, HashKind::Md5]
            },
            mtime_granularity: Duration::from_secs(1),
            can_set_mtime: true,
            upload_topology: UploadTopology::Sequential,
            chunk_alignment: ChunkAlignment::MultipleOf {
                align_bytes: 64 * 1024,
                max_chunk_bytes: None,
            },
            single_shot_max_bytes: self.inner.cfg.single_shot_max_bytes,
            default_chunk_size: self.inner.cfg.default_chunk_size,
            allows_duplicate_names: false,
            case_sensitive: true,
            supports_node_id: false,
            supports_range_read: true,
            supports_atomic_single_read: false,
            supports_version_pinned_read: false,
            supports_ordered_utf8_list: false,
            supports_conditional_write: false,
            supports_change_feed: false,
            supports_server_side_copy: self.inner.cfg.copy_is_hardlink,
            default_write_qps: None,
            io_profile: rship_core::types::IoProfile::NETWORK,
        }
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
        // Explicit mkdir must verify its target, even when a previous upload cached it.
        crate::common::lock_unpoisoned(&self.inner.known_dirs).remove(path.as_str());
        match self.mkdir_impl(path).await {
            Err(err) if err.kind == rship_core::ErrorKind::NotFound => {
                self.forget_dir_chain(path);
                self.mkdir_impl(path).await
            }
            other => other,
        }
    }

    async fn delete(&self, path: &BackendPath) -> Result<()> {
        self.delete_impl(path).await
    }

    async fn compute_hash(&self, path: &BackendPath, kind: HashKind) -> Result<Option<Checksum>> {
        if self.inner.cfg.disable_hashcheck || path.nfc_path.is_root() {
            return Ok(None);
        }
        let (tool, len) = match kind {
            HashKind::Sha256 => ("sha256sum", 64),
            HashKind::Sha1 => ("sha1sum", 40),
            HashKind::Md5 => ("md5sum", 32),
            _ => return Ok(None),
        };
        let size = match self.stat_impl(path).await? {
            Some(entry) if entry.kind == EntryKind::File => entry.size,
            _ => return Ok(None),
        };
        let command = checksum_command(tool, &self.remote_path(path.raw_path())?);
        let cfg = &self.inner.cfg;
        let limit = hash_time_limit(cfg.io_timeout, size);
        let Some(out) = self.inner.pool.run_command(cfg, command, limit).await? else {
            return Ok(None);
        };
        let Some(value) = std::str::from_utf8(&out)
            .ok()
            .and_then(|s| s.trim_end().strip_suffix("  -"))
        else {
            return Ok(None);
        };
        Ok(
            (value.len() == len && value.bytes().all(|b| b.is_ascii_hexdigit())).then(|| {
                Checksum {
                    kind,
                    hex: value.to_ascii_lowercase(),
                }
            }),
        )
    }

    fn can_server_side_copy_from(&self, endpoint: &str) -> bool {
        self.inner.cfg.copy_is_hardlink && endpoint == self.endpoint_identity()
    }
    async fn server_side_copy(
        &self,
        endpoint: &str,
        src: &BackendPath,
        init: &UploadInit,
    ) -> Result<Option<Entry>> {
        if !self.can_server_side_copy_from(endpoint)
            || src.nfc_path == init.dst_path
            || matches!(
                init.precondition,
                rship_core::state::DstPrecondition::Existing { .. }
            )
        {
            return Ok(None);
        }
        let dst = BackendPath::from_rel(init.dst_path.clone());
        if self.stat(&dst).await?.is_some() {
            return Ok(None);
        }
        let source = self
            .stat(src)
            .await?
            .ok_or_else(|| Error::not_found("SFTP link source missing"))?;
        if source.kind != EntryKind::File
            || source.size != init.total_size
            || source.mtime_ns != init.src_mtime_ns
        {
            return Ok(None);
        }
        let (src_remote, dst_remote) = (
            self.remote_path(src.raw_path())?,
            self.remote_path(dst.raw_path())?,
        );
        let link = || async {
            self.ensure_parent_dirs(&init.dst_path).await?;
            let mut conn = self.acquire_conn().await?;
            let linked = conn
                .session()
                .hardlink(src_remote.as_str(), dst_remote.as_str())
                .await;
            if !matches!(&linked, Err(e) if pool::is_sftp_connection_error(e)) {
                conn.mark_healthy();
            }
            Ok::<_, Error>(linked)
        };
        let mut linked = link().await?;
        if matches!(&linked, Err(e) if pool::is_sftp_not_found(e)) {
            // A cached ancestor may have disappeared, as in `open_staging`.
            self.forget_dir_chain(&init.dst_path);
            linked = link().await?;
        }
        match linked {
            Ok(true) => {}
            Ok(false) => return Ok(None),
            Err(e) if pool::is_sftp_connection_error(&e) => {
                return Err(pool::map_sftp_err("hardlink", e));
            }
            // The server refuses this link: another filesystem, a file of another user under
            // `fs.protected_hardlinks`, no hard links at all. Copying the bytes still works,
            // and reports the real problem if it does not.
            Err(russh_sftp::client::error::Error::Status(_)) => return Ok(None),
            Err(e) => return Err(pool::map_sftp_err("hardlink", e)),
        }
        let entry = self
            .stat(&dst)
            .await?
            .ok_or_else(|| Error::conflict("SFTP link disappeared"))?;
        if entry.size != source.size || entry.mtime_ns != source.mtime_ns {
            return Err(Error::source_mutated("SFTP link changed"));
        }
        Ok(Some(entry))
    }

    async fn rename(&self, path: &BackendPath, new_name: &str) -> Result<Entry> {
        let parent = path
            .nfc_path
            .parent()
            .ok_or_else(|| Error::invalid_path("cannot rename SFTP root"))?;
        let rel = parent.join(new_name)?;
        let raw = path
            .raw_path()
            .rsplit_once('/')
            .map_or_else(|| new_name.to_string(), |(p, _)| format!("{p}/{new_name}"));
        self.move_remote(path, &BackendPath::new(raw, rel, None))
            .await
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

    async fn about(&self) -> Result<Option<StorageQuota>> {
        self.about_impl().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sftp::config::SftpAuth;
    use std::collections::HashSet;

    fn make_backend_with_root(root_path: &str) -> SftpBackend {
        let mut cfg = SftpConfig::new("r", "host.test", "alice", SftpAuth::Password("pw".into()));
        cfg.root_path = root_path.to_string();
        SftpBackend::new(cfg).unwrap()
    }

    #[test]
    fn sftp_root_preserves_leading_and_trailing_spaces() {
        let root = make_backend_with_root(" backup ");
        assert_eq!(root.remote_path("log ").unwrap(), " backup /log ");
        assert_ne!(
            root.endpoint_identity(),
            make_backend_with_root("backup").endpoint_identity()
        );
        assert_eq!(make_backend_with_root(" ").remote_path("").unwrap(), " ");
    }

    #[test]
    fn preserves_root_slash_and_expands_tilde_root_paths() {
        let b_slash = make_backend_with_root("/");
        assert_eq!(b_slash.remote_path("").unwrap(), "/");
        assert_eq!(b_slash.remote_path("etc/hosts").unwrap(), "/etc/hosts");

        let b_tilde = make_backend_with_root("~");
        assert_eq!(b_tilde.remote_path("").unwrap(), ".");
        assert_eq!(b_tilde.remote_path("a/b").unwrap(), "a/b");

        let b_tilde_slash = make_backend_with_root("~/");
        assert_eq!(b_tilde_slash.remote_path("").unwrap(), ".");
        assert_eq!(b_tilde_slash.remote_path("a").unwrap(), "a");

        let b_tilde_sub = make_backend_with_root("~/backups/");
        assert_eq!(b_tilde_sub.remote_path("").unwrap(), "backups");
        assert_eq!(
            b_tilde_sub.remote_path("file.tar").unwrap(),
            "backups/file.tar"
        );
    }

    #[test]
    fn remote_path_decodes_names_holding_a_backslash() {
        let b = make_backend_with_root("/data");
        assert_eq!(
            b.remote_path("dir＼x/back＼slash.txt").unwrap(),
            "/data/dir\\x/back\\slash.txt"
        );
        assert_eq!(b.remote_path("a‛＼b").unwrap(), "/data/a＼b");
        let err = b.remote_path("dir/a‛‛").unwrap_err();
        assert_eq!(err.kind, rship_core::ErrorKind::InvalidPath);
        // A literal `\` is not a segment any listing produces.
        assert!(b.remote_path("a\\b").is_err());
    }

    #[test]
    fn hash_time_limit_grows_with_the_file() {
        let io_timeout = Duration::from_secs(30);
        assert_eq!(hash_time_limit(io_timeout, 0), io_timeout);
        assert_eq!(hash_time_limit(io_timeout, 4096), io_timeout);
        assert_eq!(
            hash_time_limit(io_timeout, 100 << 30),
            Duration::from_secs(30 + 100 * 1024)
        );
        assert!(hash_time_limit(Duration::MAX, u64::MAX) >= io_timeout);
    }

    /// The login shell gets the command as one string, so every name must survive it.
    #[cfg(target_os = "linux")]
    #[test]
    fn checksum_command_reads_exactly_the_named_file() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "plain",
            "-n",
            "two  spaces ",
            "new\nline\n",
            "it's \"$(touch pwned)\" `x` \\ %s \\x41",
            "* ? [a] {b} !! ; & | > <",
            "雪",
        ] {
            std::fs::write(dir.path().join(name), name).unwrap();
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(checksum_command("cat", name))
                .current_dir(dir.path())
                .output()
                .unwrap();
            assert_eq!(out.stdout, name.as_bytes(), "{name:?}: {out:?}");
            assert!(out.stderr.is_empty(), "{name:?}: {out:?}");
        }
        assert!(!dir.path().join("pwned").exists());
    }

    #[test]
    fn staging_and_backup_names_use_the_op_id_only() {
        let b = make_backend_with_root("/data");
        let long_name = "n".repeat(250);
        let final_remote = b.remote_path(&format!("dir/{long_name}")).unwrap();
        let part = b.staging_remote_path(&final_remote, "op-18f2a-3-abcdef012345");
        let bak = b.backup_remote_path(&final_remote, "op-18f2a-3-abcdef012345");
        assert_eq!(part, "/data/dir/.rship.part.op-18f2a-3-abcdef012345");
        assert_eq!(bak, "/data/dir/.rship.bak.op-18f2a-3-abcdef012345");
        // A 250-byte file name fits; the staging leaf stays far below NAME_MAX.
        assert!(part.rsplit('/').next().unwrap().len() < 64);

        assert_eq!(
            b.staging_remote_path("/top.bin", "op/odd id"),
            "/.rship.part.op_odd_id"
        );
        assert_eq!(b.staging_remote_path("rel.bin", "op-1"), ".rship.part.op-1");
    }

    #[test]
    fn endpoint_identity_is_pairwise_distinct_across_root_forms() {
        let ids: HashSet<String> = ["", "data", "/", "/data"]
            .into_iter()
            .map(|r| make_backend_with_root(r).endpoint_identity())
            .collect();
        assert_eq!(
            ids.len(),
            4,
            "expected 4 distinct endpoint identities: {ids:?}"
        );
    }
}
