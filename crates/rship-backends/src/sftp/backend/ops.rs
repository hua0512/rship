//! SFTP metadata, concurrent directory listing, directory creation, deletion,
//! and `statvfs@openssh.com` quota reporting.

use rship_core::backend::{BackendPath, DirPruner, EntryStream, ListOptions};
use rship_core::path::RelPath;
use rship_core::state::ScopeLocker;
use rship_core::types::{Entry, EntryKind, StorageQuota};
use rship_core::{Error, ErrorKind, Result};
use russh_sftp::client::error::Error as SftpClientError;
use russh_sftp::protocol::{File as SftpDirFile, FileAttributes, StatusCode as SftpStatus};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::mpsc;

use crate::common::lock_unpoisoned;
use crate::common::names::NameCodec;

use super::pool::{
    MAX_LIST_CONCURRENCY, PooledRawConn, SftpOpError, is_sftp_connection_error, is_sftp_not_found,
    map_sftp_err,
};
use super::{BAK_PREFIX, PART_PREFIX, SftpBackend};

pub(super) fn is_special_node(meta: &FileAttributes) -> bool {
    let type_bits = meta.permissions.unwrap_or(0) & 0xF000;
    type_bits != 0 && !meta.is_dir() && !meta.is_regular() && !meta.is_symlink()
}

pub(super) fn is_regular_file_attrs(meta: &FileAttributes) -> bool {
    meta.is_regular() || (meta.permissions.unwrap_or(0) & 0xF000) == 0
}

pub(super) fn file_size(meta: &FileAttributes, path: &str) -> Result<u64> {
    meta.size
        .ok_or_else(|| Error::protocol(format!("SFTP file `{path}` has no size")))
}

pub(super) fn attrs_to_entry(
    meta: &FileAttributes,
    raw_path: impl AsRef<str>,
    nfc_path: RelPath,
) -> Result<Option<Entry>> {
    if is_special_node(meta) {
        return Ok(None);
    }
    let kind = if meta.is_dir() {
        EntryKind::Directory
    } else if meta.is_symlink() {
        EntryKind::Symlink
    } else {
        EntryKind::File
    };
    let size = if kind == EntryKind::File {
        file_size(meta, raw_path.as_ref())?
    } else {
        0
    };
    let mtime_ns = meta
        .mtime
        .map(|s| i64::from(s) * 1_000_000_000)
        .unwrap_or(0);
    Ok(Some(Entry {
        node_id: None,
        parent_id: None,
        raw_path: rship_core::types::raw_path_override(&nfc_path, raw_path.as_ref()),
        nfc_path,
        kind,
        size,
        mtime_ns,
        ctime_ns: None,
        etag: None,
        checksum: None,
    }))
}

/// One directory queued for listing: its raw remote spelling and its canonical path.
struct DirJob {
    raw: String,
    nfc: RelPath,
}

enum DirOutcome {
    /// The directory was listed (or reported as unreadable); queue these subdirectories.
    Continue(Vec<DirJob>),
    /// The consumer dropped the stream, or an error ended the walk.
    Stop,
}

enum ReadDirError {
    /// The directory does not exist (any more).
    Vanished,
    Sftp(SftpClientError),
    Core(Error),
}

/// State shared by the listing tasks of one `list_with_options` call.
struct ListCtx {
    backend: SftpBackend,
    tx: mpsc::Sender<Result<Entry>>,
    base_depth: usize,
    max_depth: Option<usize>,
    pruner: Option<DirPruner>,
}

impl ListCtx {
    async fn list_dir(&self, job: DirJob) -> DirOutcome {
        let rpath = match self.backend.remote_path(&job.raw) {
            Ok(p) => p,
            Err(e) => return self.fail(e).await,
        };
        let mut subdirs = Vec::new();
        let mut emitted = false;
        let mut retried = false;
        loop {
            let mut conn = match self.backend.acquire_raw_conn().await {
                Ok(c) => c,
                Err(e) => return self.fail(e).await,
            };
            match self
                .read_dir_batches(&mut conn, &rpath, &job, &mut subdirs, &mut emitted)
                .await
            {
                Ok(true) => return DirOutcome::Continue(subdirs),
                Ok(false) => return DirOutcome::Stop,
                Err(ReadDirError::Vanished) => {
                    // The parent listed this directory, so it existed: the listing must
                    // report itself incomplete instead of just being shorter.
                    let err = Error::not_found(format!(
                        "SFTP directory `{rpath}` vanished while it was being listed; the listing is incomplete"
                    ));
                    return if self.tx.send(Err(err)).await.is_ok() {
                        DirOutcome::Continue(Vec::new())
                    } else {
                        DirOutcome::Stop
                    };
                }
                // A stale pooled connection is retried once, but only before anything of
                // this directory was emitted: a second pass would duplicate entries.
                Err(ReadDirError::Sftp(e)) if !emitted && !retried && conn.can_retry_stale(&e) => {
                    retried = true;
                    drop(conn);
                    continue;
                }
                Err(ReadDirError::Sftp(e)) => {
                    return self
                        .fail(map_sftp_err(&format!("SFTP read_dir `{rpath}`"), e))
                        .await;
                }
                Err(ReadDirError::Core(e)) => return self.fail(e).await,
            }
        }
    }

    async fn fail(&self, err: Error) -> DirOutcome {
        let _ = self.tx.send(Err(err)).await;
        DirOutcome::Stop
    }

    /// Read one directory with raw `OPENDIR`/`READDIR`/`CLOSE` requests, emitting each
    /// batch as it arrives. `Ok(false)` means the consumer dropped the stream. Marks
    /// `conn` healthy only when the directory handle was closed cleanly.
    async fn read_dir_batches(
        &self,
        conn: &mut PooledRawConn,
        rpath: &str,
        job: &DirJob,
        subdirs: &mut Vec<DirJob>,
        emitted: &mut bool,
    ) -> std::result::Result<bool, ReadDirError> {
        let io_timeout = self.backend.inner.cfg.io_timeout;
        let raw = conn.session_arc();
        let handle = match tokio::time::timeout(io_timeout, raw.opendir(rpath)).await {
            Err(_) => {
                return Err(ReadDirError::Core(Error::timeout(format!(
                    "SFTP opendir `{rpath}` got no reply within {io_timeout:?}"
                ))));
            }
            Ok(Err(e)) if is_sftp_not_found(&e) => {
                conn.mark_healthy();
                return Err(ReadDirError::Vanished);
            }
            Ok(Err(e)) => {
                if !is_sftp_connection_error(&e) {
                    conn.mark_healthy();
                }
                return Err(ReadDirError::Sftp(e));
            }
            Ok(Ok(h)) => h.handle,
        };

        let read = async {
            loop {
                // `io_timeout` bounds each request, so a large directory that keeps
                // answering is never mistaken for a stalled one.
                let batch =
                    match tokio::time::timeout(io_timeout, raw.readdir(handle.clone())).await {
                        Err(_) => {
                            return Err(ReadDirError::Core(Error::timeout(format!(
                                "SFTP readdir `{rpath}` got no reply within {io_timeout:?}"
                            ))));
                        }
                        Ok(Err(SftpClientError::Status(s))) if s.status_code == SftpStatus::Eof => {
                            return Ok(true);
                        }
                        Ok(Err(e)) if is_sftp_not_found(&e) => return Err(ReadDirError::Vanished),
                        Ok(Err(e)) => return Err(ReadDirError::Sftp(e)),
                        Ok(Ok(name)) => name.files,
                    };
                for file in batch {
                    if !self.handle_entry(file, rpath, job, subdirs, emitted).await {
                        return Ok(false);
                    }
                }
            }
        }
        .await;

        let transport_broken = match &read {
            Err(ReadDirError::Sftp(e)) => is_sftp_connection_error(e),
            Err(ReadDirError::Core(e)) => e.kind() == ErrorKind::Timeout,
            _ => false,
        };
        if !transport_broken
            && matches!(
                tokio::time::timeout(io_timeout, raw.close(handle)).await,
                Ok(Ok(_))
            )
        {
            conn.mark_healthy();
        }
        read
    }

    /// Emit one directory entry, or an `Err` item when it cannot be represented. Returns
    /// `false` when the consumer dropped the stream.
    async fn handle_entry(
        &self,
        file: SftpDirFile,
        rpath: &str,
        job: &DirJob,
        subdirs: &mut Vec<DirJob>,
        emitted: &mut bool,
    ) -> bool {
        // `russh-sftp` decodes names lossily: bytes that are not UTF-8 arrive as U+FFFD, and
        // that spelling would not address the file again.
        let name = file.filename;
        if name.contains('\u{FFFD}') {
            return self
                .emit(
                    Err(Error::invalid_path(format!(
                        "SFTP entry `{name}` in `{rpath}` has a name that is not valid UTF-8 and cannot be listed; the listing is incomplete"
                    ))),
                    emitted,
                )
                .await;
        }
        if name.is_empty() || name == "." || name == ".." || name.starts_with(PART_PREFIX) {
            return true;
        }
        if name.starts_with(BAK_PREFIX) {
            // The only copy of a file's previous version after an overwrite was interrupted
            // between its two renames (servers without `posix-rename@openssh.com`).
            return self
                .emit(
                    Err(Error::conflict(format!(
                        "SFTP `{rpath}/{name}` is the backup of a file whose overwrite was interrupted; \
                         rship restores it when it next reconciles that transfer. Until then the listing is incomplete"
                    ))),
                    emitted,
                )
                .await;
        }
        if name.contains(['/', '\0']) {
            return self
                .emit(
                    Err(Error::invalid_path(format!(
                        "SFTP entry `{}` in `{rpath}` contains `/` or NUL and cannot be listed; the listing is incomplete",
                        name.escape_debug()
                    ))),
                    emitted,
                )
                .await;
        }
        // A Unix name may hold `\`, which a path segment cannot: it is listed under its
        // encoded segment, which `remote_path` decodes back to the exact name. Empty names
        // were skipped above.
        let Some(seg) = NameCodec::Posix.name_to_segment(&name) else {
            return true;
        };
        let raw_rel = if job.raw.is_empty() {
            seg.to_string()
        } else {
            format!("{}/{seg}", job.raw)
        };
        let nfc_rel = match job.nfc.join(&seg) {
            Ok(r) => r,
            Err(e) => {
                return self
                    .emit(
                        Err(Error::invalid_path(format!(
                            "SFTP entry `{raw_rel}` cannot be represented as a path ({e}); the listing is incomplete"
                        ))),
                        emitted,
                    )
                    .await;
            }
        };
        let rel_depth = nfc_rel.segments().count().saturating_sub(self.base_depth);
        if self.max_depth.is_some_and(|limit| rel_depth > limit) {
            return true;
        }
        let attrs = file.attrs;
        let is_dir = attrs.is_dir();
        if is_dir && self.pruner.as_ref().is_some_and(|p| p(&nfc_rel)) {
            return true;
        }
        // FIFOs, sockets and devices are skipped, as on the local backend.
        let entry = match attrs_to_entry(&attrs, &raw_rel, nfc_rel.clone()) {
            Ok(Some(entry)) => entry,
            Ok(None) => return true,
            Err(err) => return self.emit(Err(err), emitted).await,
        };
        if !self.emit(Ok(entry), emitted).await {
            return false;
        }
        if is_dir && self.max_depth.is_none_or(|limit| rel_depth < limit) {
            subdirs.push(DirJob {
                raw: raw_rel,
                nfc: nfc_rel,
            });
        }
        true
    }

    async fn emit(&self, item: Result<Entry>, emitted: &mut bool) -> bool {
        *emitted = true;
        self.tx.send(item).await.is_ok()
    }
}

impl SftpBackend {
    pub(super) async fn stat_impl(&self, path: &BackendPath) -> Result<Option<Entry>> {
        let raw_rel = path.raw_path();
        let rpath = self.remote_path(raw_rel)?;
        self.with_sftp_retry("stat", |sftp| {
            let rpath = rpath.clone();
            async move {
                match sftp.symlink_metadata(&rpath).await {
                    Ok(meta) => attrs_to_entry(&meta, raw_rel, path.nfc_path.clone())
                        .map_err(SftpOpError::Core),
                    Err(e) if is_sftp_not_found(&e) => Ok(None),
                    Err(e) => Err(SftpOpError::Sftp(e)),
                }
            }
        })
        .await
    }

    /// List `prefix` breadth-first, up to [`MAX_LIST_CONCURRENCY`] directories at a time.
    ///
    /// - The start directory must exist: a missing root or prefix component fails this
    ///   call with `NotFound` (C1). A start path that is not a directory lists as empty.
    /// - Each directory is read with raw `READDIR` requests and every batch is emitted as
    ///   it arrives, so memory does not grow with directory size, and `io_timeout` bounds
    ///   each request (an idle bound), not the whole directory.
    /// - Anything the walk cannot reach or represent (a directory that vanished after its
    ///   parent listed it, a name that is not UTF-8 or not a valid path segment, an
    ///   interrupted overwrite's backup) becomes an `Err` item, never a silent skip, so the
    ///   engine knows the listing is incomplete.
    pub(super) async fn list_with_options_impl(
        &self,
        prefix: &RelPath,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        let start_raw = prefix.as_str().to_string();
        let start_rpath = self.remote_path(&start_raw)?;
        let start_kind = self
            .with_sftp_retry("stat SFTP listing root", |sftp| {
                let rpath = start_rpath.clone();
                async move {
                    // `stat` follows symlinks, as `opendir` does: a root that is a symlink to
                    // a directory lists that directory.
                    match sftp.metadata(&rpath).await {
                        Ok(meta) => Ok(Some(meta.is_dir())),
                        Err(e) if is_sftp_not_found(&e) => Ok(None),
                        Err(e) => Err(SftpOpError::Sftp(e)),
                    }
                }
            })
            .await?;
        let Some(start_is_dir) = start_kind else {
            return Err(Error::not_found(if prefix.is_root() {
                format!(
                    "SFTP root `{start_rpath}` does not exist on {}",
                    self.inner.cfg.host
                )
            } else {
                format!(
                    "SFTP directory `{start_rpath}` does not exist on {}",
                    self.inner.cfg.host
                )
            }));
        };
        let effective_max_depth = options.effective_max_depth();
        if !start_is_dir || effective_max_depth == Some(0) {
            return Ok(Box::pin(futures::stream::empty()));
        }

        let (tx, rx) = mpsc::channel::<Result<Entry>>(256);
        let ctx = Arc::new(ListCtx {
            backend: self.clone(),
            tx,
            base_depth: prefix.segments().count(),
            max_depth: effective_max_depth,
            pruner: options.dir_pruner().cloned(),
        });
        let start = DirJob {
            raw: start_raw,
            nfc: prefix.clone(),
        };

        tokio::spawn(async move {
            let mut queue: VecDeque<DirJob> = VecDeque::new();
            queue.push_back(start);
            let mut in_flight: tokio::task::JoinSet<DirOutcome> = tokio::task::JoinSet::new();

            loop {
                if ctx.tx.is_closed() {
                    in_flight.abort_all();
                    return;
                }
                while in_flight.len() < MAX_LIST_CONCURRENCY {
                    let Some(job) = queue.pop_front() else {
                        break;
                    };
                    let ctx = Arc::clone(&ctx);
                    in_flight.spawn(async move { ctx.list_dir(job).await });
                }
                let Some(joined) = in_flight.join_next().await else {
                    break;
                };
                match joined {
                    Ok(DirOutcome::Continue(subdirs)) => queue.extend(subdirs),
                    Ok(DirOutcome::Stop) => {
                        in_flight.abort_all();
                        return;
                    }
                    Err(e) => {
                        let _ = ctx
                            .tx
                            .send(Err(Error::protocol(format!("SFTP list task failed: {e}"))))
                            .await;
                        in_flight.abort_all();
                        return;
                    }
                }
            }
        });

        Ok(crate::common::rx_to_entry_stream(rx))
    }

    pub(super) fn forget_dir_chain(&self, path: &RelPath) {
        let mut dirs = lock_unpoisoned(&self.inner.known_dirs);
        let mut current = path.as_str();
        loop {
            dirs.remove(current);
            let Some((parent, _)) = current.rsplit_once('/') else {
                break;
            };
            current = parent;
        }
    }

    pub(super) async fn mkdir_impl(&self, path: &RelPath) -> Result<()> {
        if path.is_root() || lock_unpoisoned(&self.inner.known_dirs).contains(path.as_str()) {
            return Ok(());
        }
        let mut acc = String::new();
        for seg in path.segments() {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            if lock_unpoisoned(&self.inner.known_dirs).contains(&acc) {
                continue;
            }
            let _guard = self.inner.mkdir_lock.acquire(&acc).await?;
            if lock_unpoisoned(&self.inner.known_dirs).contains(&acc) {
                continue;
            }
            let rpath = self.remote_path(&acc)?;
            let rpath = rpath.as_str();
            self.with_sftp_retry("mkdir", |sftp| async move {
                match sftp.symlink_metadata(rpath).await {
                    Ok(m) if m.is_dir() => {}
                    Ok(_) => {
                        return Err(SftpOpError::Core(Error::conflict(format!(
                            "SFTP mkdir `{rpath}` blocked by existing file"
                        ))));
                    }
                    Err(e) if is_sftp_not_found(&e) => {
                        if let Err(ce) = sftp.create_dir(rpath).await
                            && !sftp.symlink_metadata(rpath).await.is_ok_and(|m| m.is_dir())
                        {
                            return Err(SftpOpError::Sftp(ce));
                        }
                    }
                    Err(e) => return Err(SftpOpError::Sftp(e)),
                }
                Ok(())
            })
            .await?;
            lock_unpoisoned(&self.inner.known_dirs).insert(acc.clone());
        }
        Ok(())
    }

    pub(super) async fn delete_impl(&self, path: &BackendPath) -> Result<()> {
        if path.nfc_path.is_root() {
            return Ok(());
        }
        let raw_rel = path.raw_path();
        let rpath = self.remote_path(raw_rel)?;
        let rmdir_failure = self
            .with_sftp_retry("delete", |sftp| {
                let rpath = rpath.clone();
                async move {
                    let meta = match sftp.symlink_metadata(&rpath).await {
                        Ok(m) => m,
                        Err(e) if is_sftp_not_found(&e) => return Ok(None),
                        Err(e) => return Err(SftpOpError::Sftp(e)),
                    };
                    // `rmdir` never removes a directory with children (C2); a symlink is
                    // removed itself, never what it points to.
                    let is_dir = meta.is_dir();
                    let res = if is_dir {
                        sftp.remove_dir(&rpath).await
                    } else {
                        sftp.remove_file(&rpath).await
                    };
                    match res {
                        Ok(()) => Ok(None),
                        Err(e) if is_sftp_not_found(&e) => Ok(None),
                        Err(e) if is_dir && !is_sftp_connection_error(&e) => Ok(Some(e)),
                        Err(e) => Err(SftpOpError::Sftp(e)),
                    }
                }
            })
            .await?;
        let Some(rmdir_err) = rmdir_failure else {
            lock_unpoisoned(&self.inner.known_dirs).remove(path.nfc_path.as_str());
            return Ok(());
        };
        // SFTP v3 reports a non-empty directory as a generic `SSH_FX_FAILURE`: look inside
        // (every name counts, including staging files and backups the listing hides).
        if self.dir_has_children(&rpath).await? {
            return Err(Error::directory_not_empty(format!(
                "SFTP directory `{rpath}` is not empty"
            )));
        }
        Err(map_sftp_err(&format!("SFTP rmdir `{rpath}`"), rmdir_err))
    }

    /// Whether the directory `rpath` has any entry other than `.` and `..`, reading at most
    /// until the first one.
    async fn dir_has_children(&self, rpath: &str) -> Result<bool> {
        let io_timeout = self.inner.cfg.io_timeout;
        let mut conn = self.acquire_raw_conn().await?;
        let raw = conn.session_arc();
        let stalled = || {
            Error::timeout(format!(
                "SFTP read `{rpath}` got no reply within {io_timeout:?}"
            ))
        };
        let handle = match tokio::time::timeout(io_timeout, raw.opendir(rpath)).await {
            Err(_) => return Err(stalled()),
            Ok(Err(e)) if is_sftp_not_found(&e) => {
                conn.mark_healthy();
                return Ok(false);
            }
            Ok(Err(e)) => {
                if !is_sftp_connection_error(&e) {
                    conn.mark_healthy();
                }
                return Err(map_sftp_err(&format!("SFTP opendir `{rpath}`"), e));
            }
            Ok(Ok(h)) => h.handle,
        };
        let found = loop {
            match tokio::time::timeout(io_timeout, raw.readdir(handle.clone())).await {
                Err(_) => return Err(stalled()),
                Ok(Err(SftpClientError::Status(s))) if s.status_code == SftpStatus::Eof => {
                    break Ok(false);
                }
                Ok(Err(e)) => break Err(e),
                Ok(Ok(name)) => {
                    if name
                        .files
                        .iter()
                        .any(|f| f.filename != "." && f.filename != "..")
                    {
                        break Ok(true);
                    }
                }
            }
        };
        let connection_lost = matches!(&found, Err(e) if is_sftp_connection_error(e));
        if !connection_lost
            && matches!(
                tokio::time::timeout(io_timeout, raw.close(handle)).await,
                Ok(Ok(_))
            )
        {
            conn.mark_healthy();
        }
        found.map_err(|e| map_sftp_err(&format!("SFTP readdir `{rpath}`"), e))
    }

    pub(super) async fn about_impl(&self) -> Result<Option<StorageQuota>> {
        let rpath = self.remote_path("")?;
        let res = self
            .with_sftp_retry("about", |sftp| {
                let rpath = rpath.clone();
                async move {
                    match sftp.fs_info(&rpath).await {
                        Ok(Some(st)) => {
                            let unit = if st.fragment_size > 0 {
                                st.fragment_size
                            } else {
                                st.block_size
                            };
                            let total = st.blocks.saturating_mul(unit);
                            let free_avail = st.blocks_avail.saturating_mul(unit);
                            let free_total = st.blocks_free.saturating_mul(unit);
                            Ok(Some(StorageQuota {
                                total_bytes: Some(total),
                                used_bytes: Some(total.saturating_sub(free_total)),
                                free_bytes: Some(free_avail),
                                trashed_bytes: None,
                            }))
                        }
                        Ok(None) => Ok(None),
                        Err(e) => Err(SftpOpError::Sftp(e)),
                    }
                }
            })
            .await;
        Ok(res.unwrap_or(None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs_with_mode(mode: u32, size: u64) -> FileAttributes {
        FileAttributes {
            size: Some(size),
            permissions: Some(mode),
            mtime: Some(1_700_000_000),
            ..Default::default()
        }
    }

    #[test]
    fn attrs_to_entry_skips_posix_special_nodes_and_preserves_regular_and_untyped() {
        let nfc = RelPath::parse("item").unwrap();
        for special_mode in [0o010644, 0o020644, 0o050644, 0o060644, 0o140755] {
            assert!(
                attrs_to_entry(&attrs_with_mode(special_mode, 0), "item", nfc.clone())
                    .unwrap()
                    .is_none(),
                "mode {special_mode:#o} must be skipped"
            );
        }
        let reg = attrs_to_entry(&attrs_with_mode(0o100644, 123), "item", nfc.clone())
            .unwrap()
            .unwrap();
        assert_eq!(reg.kind, EntryKind::File);
        assert_eq!(reg.size, 123);

        let untyped = FileAttributes {
            size: Some(99),
            permissions: None,
            mtime: Some(1_700_000_000),
            ..Default::default()
        };
        let untyped_entry = attrs_to_entry(&untyped, "item", nfc).unwrap().unwrap();
        assert_eq!(untyped_entry.kind, EntryKind::File);
        assert_eq!(untyped_entry.size, 99);
    }
}
