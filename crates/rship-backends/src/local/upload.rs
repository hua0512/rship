//! Local single-shot and resumable `ParallelParts` staging uploads with CRC-32C
//! part-manifest crash recovery and atomic commit/reconciliation.

use super::fs_util::{
    StagedCommit, StagingGuard, cache_verified_dir, commit_staging_file, create_staging_exclusive,
    ensure_no_symlink_escape, ensure_no_symlink_escape_cached, entry_raw_override,
    metadata_to_entry, open_append_shared, open_read_shared_opt, open_write_shared,
    staging_manifest_path,
};
use super::{LocalBackend, SMALL_SINGLE_SHOT_INLINE_MAX};
use crate::common::crc32c_update;
use futures::StreamExt;
use rship_core::backend::{
    ChunkAck, ChunkUpload, CompletedPart, ReconcileOutcome, UploadInit, UploadProgress,
    UploadSessionInit,
};
use rship_core::source::ByteStream;
use rship_core::state::OperationRecord;
use rship_core::types::Entry;
use rship_core::{Error, ErrorKind, Result};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;

const STREAM_WRITER_BUF_BYTES: usize = 256 * 1024;
/// Buffers per streaming writer: one being filled, the rest queued or being written.
const STREAM_WRITER_BUFS: usize = 4;

enum WriteMsg {
    /// A buffer of at most [`STREAM_WRITER_BUF_BYTES`], handed back once written.
    Data(Vec<u8>),
    Commit,
}

/// The writer thread stopped early; join it to learn why.
struct WriterGone;

/// Feeds one blocking file writer through a fixed set of reused buffers.
///
/// Each incoming frame is copied into a buffer the async side owns and dropped at once, and
/// the writer hands every buffer back after writing it, so the writer thread never frees
/// memory that a Tokio worker allocated. Under mimalloc's cross-thread page reclaim those
/// frees made blocking writers adopt worker pages and keep them while idle, so download peak
/// RSS grew with part concurrency and on busy CPUs (150 MiB for 8 parts of a 2.5 GiB Drive
/// download; 120 MiB for a vault read on one core). Dropping frames on arrival also lets the
/// HTTP client reuse its read buffer rather than allocate a new one while frames are queued.
/// One writer holds at most `STREAM_WRITER_BUFS` buffers; a full set waits for the disk.
struct WriteFeed {
    tx: mpsc::Sender<WriteMsg>,
    spare_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    fill: Option<Vec<u8>>,
    allocated: usize,
}

/// The writer thread's end of a [`WriteFeed`].
struct WriteSink {
    rx: mpsc::Receiver<WriteMsg>,
    spare_tx: mpsc::UnboundedSender<Vec<u8>>,
}

impl WriteFeed {
    fn new() -> (Self, WriteSink) {
        let (tx, rx) = mpsc::channel(STREAM_WRITER_BUFS);
        let (spare_tx, spare_rx) = mpsc::unbounded_channel();
        let feed = Self {
            tx,
            spare_rx,
            fill: None,
            allocated: 0,
        };
        (feed, WriteSink { rx, spare_tx })
    }

    /// Copy `data` into the buffers, sending each one that fills.
    async fn push(&mut self, mut data: &[u8]) -> std::result::Result<(), WriterGone> {
        while !data.is_empty() {
            let mut buf = match self.fill.take() {
                Some(buf) => buf,
                None => self.spare().await?,
            };
            let n = (STREAM_WRITER_BUF_BYTES - buf.len()).min(data.len());
            buf.extend_from_slice(&data[..n]);
            data = &data[n..];
            if buf.len() == STREAM_WRITER_BUF_BYTES {
                self.send(buf).await?;
            } else {
                self.fill = Some(buf);
            }
        }
        Ok(())
    }

    async fn spare(&mut self) -> std::result::Result<Vec<u8>, WriterGone> {
        if let Ok(buf) = self.spare_rx.try_recv() {
            return Ok(buf);
        }
        if self.allocated < STREAM_WRITER_BUFS {
            self.allocated += 1;
            return Ok(Vec::with_capacity(STREAM_WRITER_BUF_BYTES));
        }
        self.spare_rx.recv().await.ok_or(WriterGone)
    }

    async fn send(&mut self, buf: Vec<u8>) -> std::result::Result<(), WriterGone> {
        self.tx
            .send(WriteMsg::Data(buf))
            .await
            .map_err(|_| WriterGone)
    }

    /// Send the last partial buffer and the commit marker. Drop the feed only after joining
    /// the writer, so the buffers it hands back are freed here rather than on its thread.
    async fn commit(&mut self) -> std::result::Result<(), WriterGone> {
        if let Some(buf) = self.fill.take().filter(|b| !b.is_empty()) {
            self.send(buf).await?;
        }
        self.tx.send(WriteMsg::Commit).await.map_err(|_| WriterGone)
    }
}

impl WriteSink {
    /// Write each buffer to `file`, after passing it to `inspect`, and hand it back. Returns
    /// `Ok(false)` if the async side hung up before the commit marker.
    fn write_until_commit(
        &mut self,
        file: &mut File,
        mut inspect: impl FnMut(&[u8]),
    ) -> std::io::Result<bool> {
        while let Some(msg) = self.rx.blocking_recv() {
            match msg {
                WriteMsg::Data(mut buf) => {
                    inspect(&buf);
                    file.write_all(&buf)?;
                    buf.clear();
                    // A closed channel means the feed is gone; the buffer is freed here then.
                    let _ = self.spare_tx.send(buf);
                }
                WriteMsg::Commit => return Ok(true),
            }
        }
        Ok(false)
    }
}

/// Prefix of a session token whose staging path is not valid Unicode (see
/// [`staging_path_to_token`]). No absolute path starts with it.
const RAW_PATH_TOKEN_PREFIX: &str = "rship-raw-path-hex:";

/// Encode a staging path as an upload session token without losing anything. A path that is
/// valid Unicode is stored as is, so tokens recorded by older versions still decode; any
/// other path is stored as hex behind [`RAW_PATH_TOKEN_PREFIX`] (its bytes on Unix, its
/// UTF-16 code units on Windows), where a lossy conversion would point a resumed upload at a
/// different path and make it look expired.
pub(super) fn staging_path_to_token(path: &Path) -> String {
    use std::fmt::Write as _;
    if let Some(s) = path.to_str()
        && !s.starts_with(RAW_PATH_TOKEN_PREFIX)
    {
        return s.to_owned();
    }
    let mut token = String::from(RAW_PATH_TOKEN_PREFIX);
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        for b in path.as_os_str().as_bytes() {
            let _ = write!(token, "{b:02x}");
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        for unit in path.as_os_str().encode_wide() {
            let _ = write!(token, "{unit:04x}");
        }
    }
    token
}

/// Decode a token from [`staging_path_to_token`]. A malformed hex token decodes to itself,
/// a path that does not exist, so the upload is treated as expired.
pub(super) fn staging_path_from_token(token: &str) -> PathBuf {
    let Some(hex) = token.strip_prefix(RAW_PATH_TOKEN_PREFIX) else {
        return PathBuf::from(token);
    };
    #[cfg(unix)]
    const DIGITS: usize = 2;
    #[cfg(windows)]
    const DIGITS: usize = 4;
    if hex.is_empty() || !hex.is_ascii() || hex.len() % DIGITS != 0 {
        return PathBuf::from(token);
    }
    #[cfg(unix)]
    let parse = |digits: &str| u8::from_str_radix(digits, 16).ok();
    #[cfg(windows)]
    let parse = |digits: &str| u16::from_str_radix(digits, 16).ok();
    let units: Option<Vec<_>> = (0..hex.len())
        .step_by(DIGITS)
        .map(|i| parse(&hex[i..i + DIGITS]))
        .collect();
    let Some(units) = units else {
        return PathBuf::from(token);
    };
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(units))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_wide(&units))
    }
}

struct RecordedPart {
    offset: u64,
    length: u64,
    crc32c: u32,
}

fn parse_parts_manifest(
    manifest_path: &Path,
    expected_total: u64,
) -> Result<Option<HashMap<u32, RecordedPart>>> {
    let mut f = match open_read_shared_opt(manifest_path, false) {
        Ok(f) => f,
        Err(e) if e.kind == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut manifest_raw = String::new();
    f.read_to_string(&mut manifest_raw).map_err(|e| {
        Error::io(
            format!("read part manifest `{}`", manifest_path.display()),
            e,
        )
    })?;
    let mut recorded = HashMap::new();
    for line in manifest_raw.lines() {
        let mut cols = line.split_ascii_whitespace();
        let (Some(pn_s), Some(off_s), Some(len_s), Some(crc_s)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        if let (Ok(pn), Ok(offset), Ok(length), Ok(crc32c)) = (
            pn_s.parse::<u32>(),
            off_s.parse::<u64>(),
            len_s.parse::<u64>(),
            u32::from_str_radix(crc_s, 16),
        ) && (length > 0 || expected_total == 0)
            && offset
                .checked_add(length)
                .is_some_and(|end| end <= expected_total)
        {
            recorded.insert(
                pn,
                RecordedPart {
                    offset,
                    length,
                    crc32c,
                },
            );
        }
    }
    Ok(Some(recorded))
}

fn validate_completed_parts(parts: &[CompletedPart], expected_size: u64) -> Result<()> {
    if expected_size == 0 {
        if !parts.is_empty() {
            return Err(Error::invalid_geometry(format!(
                "non-empty parts list ({}) for 0-byte upload",
                parts.len()
            )));
        }
        return Ok(());
    }
    if parts.is_empty() {
        return Err(Error::invalid_geometry(format!(
            "incomplete upload: empty parts list for {expected_size}-byte upload"
        )));
    }
    let mut sorted: Vec<&CompletedPart> = parts.iter().collect();
    sorted.sort_by_key(|p| (p.offset, p.part_number));
    let mut cursor = 0u64;
    for p in sorted {
        if p.length == 0 {
            return Err(Error::invalid_geometry(format!(
                "zero-length part {} at offset {}",
                p.part_number, p.offset
            )));
        }
        if p.offset != cursor {
            return Err(Error::invalid_geometry(format!(
                "non-contiguous part {}: expected offset {cursor}, got {}",
                p.part_number, p.offset
            )));
        }
        cursor = p.offset.checked_add(p.length).ok_or_else(|| {
            Error::invalid_geometry(format!("part {} length overflow", p.part_number))
        })?;
        if cursor > expected_size {
            return Err(Error::invalid_geometry(format!(
                "part {} exceeds expected upload size ({cursor} > {expected_size})",
                p.part_number
            )));
        }
    }
    if cursor != expected_size {
        return Err(Error::invalid_geometry(format!(
            "incomplete upload coverage: covered {cursor} of {expected_size} bytes"
        )));
    }
    Ok(())
}

impl LocalBackend {
    pub(super) async fn put_single_shot_impl(
        &self,
        init: &UploadInit,
        mut body: ByteStream,
    ) -> Result<Entry> {
        let root = self.root.clone();
        let encoding = self.encoding;
        let final_path = self
            .resolve_write_path(&init.dst_path, init.precondition.may_exist())
            .await?;
        let part_path = self.staging_path(&final_path, &init.op_id);
        let src_mtime_ns = init.src_mtime_ns;
        let dst_rel = init.dst_path.clone();

        // Fast small-file path (<= 256 KiB): collect exact payload and perform symlink
        // check, parent dir creation, atomic staging write, mtime, rename, and stat in
        // ONE `spawn_blocking` call (eliminating 4+ thread-pool handoffs per file).
        if init.total_size <= SMALL_SINGLE_SHOT_INLINE_MAX {
            let expected = init.total_size as usize;
            let mut payload = Vec::with_capacity(expected);
            while let Some(chunk) = body.next().await {
                let data = chunk?;
                if payload.len().saturating_add(data.len()) > expected {
                    return Err(Error::source_mutated(format!(
                        "oversized write: expected {} bytes, exceeded stream limit",
                        init.total_size
                    )));
                }
                payload.extend_from_slice(&data);
            }
            if payload.len() != expected {
                return Err(Error::source_mutated(format!(
                    "short write: expected {} bytes, got {}",
                    init.total_size,
                    payload.len()
                )));
            }
            let verified_dirs = self.verified_dirs.clone();
            let precondition = init.precondition.clone();
            let durability = self.durability.clone();
            let skip_leaf = matches!(precondition, rship_core::state::DstPrecondition::Absent);

            return tokio::task::spawn_blocking(move || {
                let parent_exists =
                    ensure_no_symlink_escape_cached(&root, &final_path, &verified_dirs, skip_leaf)?;
                if !parent_exists && let Some(parent) = final_path.parent() {
                    durability.create_dir_all(parent)?;
                    cache_verified_dir(&verified_dirs, &root, &final_path)?;
                }
                let mut guard = StagingGuard::new(part_path.clone());
                let mut file = create_staging_exclusive(&part_path)?;
                if !payload.is_empty() {
                    file.write_all(&payload).map_err(|e| {
                        Error::io(format!("write staging `{}`", part_path.display()), e)
                    })?;
                }
                let durable = durability.commit_durably();
                let entry = commit_staging_file(
                    file,
                    StagedCommit {
                        part_path: &part_path,
                        final_path: &final_path,
                        root: &root,
                        encoding,
                        dst_rel,
                        mtime_ns: src_mtime_ns,
                        precondition: &precondition,
                        durable,
                        use_in_handle_rename: false,
                    },
                )?;
                guard.disarm();
                durability.after_commit(&final_path)?;
                Ok(entry)
            })
            .await
            .map_err(|e| Error::protocol(format!("small put_single_shot join: {e}")))?;
        }

        // Large single-shot streaming path (> 256 KiB): pipeline incoming chunks to ONE
        // dedicated `spawn_blocking` writer through a `WriteFeed` (<= 1 MiB in flight) so
        // reading/decryption and disk I/O overlap without per-chunk thread-pool handoffs.
        let precondition = init.precondition.clone();
        let durability = self.durability.clone();
        let verified_dirs = self.verified_dirs.clone();
        let skip_leaf = matches!(precondition, rship_core::state::DstPrecondition::Absent);
        let (mut feed, mut sink) = WriteFeed::new();
        let writer_handle = tokio::task::spawn_blocking(move || {
            // Same symlink-escape policy as the small-file path above.
            let parent_exists =
                ensure_no_symlink_escape_cached(&root, &final_path, &verified_dirs, skip_leaf)?;
            if !parent_exists && let Some(parent) = final_path.parent() {
                durability.create_dir_all(parent)?;
                cache_verified_dir(&verified_dirs, &root, &final_path)?;
            }
            let mut guard = StagingGuard::new(part_path.clone());
            let mut file = create_staging_exclusive(&part_path)?;
            let committed = sink
                .write_until_commit(&mut file, |_| {})
                .map_err(|e| Error::io(format!("write staging `{}`", part_path.display()), e))?;
            if !committed {
                return Err(Error::cancelled("single-shot upload aborted before commit"));
            }

            let durable = durability.commit_durably();
            let entry = commit_staging_file(
                file,
                StagedCommit {
                    part_path: &part_path,
                    final_path: &final_path,
                    root: &root,
                    encoding,
                    dst_rel,
                    mtime_ns: src_mtime_ns,
                    precondition: &precondition,
                    durable,
                    use_in_handle_rename: false,
                },
            )?;
            guard.disarm();
            durability.after_commit(&final_path)?;
            Ok(entry)
        });

        let mut written = 0u64;
        while let Some(chunk) = body.next().await {
            let data = match chunk {
                Ok(b) => b,
                Err(e) => {
                    drop(feed);
                    let _ = writer_handle.await;
                    return Err(e);
                }
            };
            if data.is_empty() {
                continue;
            }
            written = written.saturating_add(data.len() as u64);
            if written > init.total_size {
                drop(feed);
                let _ = writer_handle.await;
                return Err(Error::source_mutated(format!(
                    "oversized write: expected {} bytes, received {written}",
                    init.total_size
                )));
            }
            if feed.push(&data).await.is_err() {
                return writer_handle
                    .await
                    .map_err(|e| Error::protocol(format!("writer join: {e}")))?;
            }
        }

        if written != init.total_size {
            drop(feed);
            let _ = writer_handle.await;
            return Err(Error::source_mutated(format!(
                "short write: expected {} bytes, got {written}",
                init.total_size
            )));
        }

        let _ = feed.commit().await;
        writer_handle
            .await
            .map_err(|e| Error::protocol(format!("commit join: {e}")))?
    }

    pub(super) async fn begin_upload_impl(&self, init: &UploadInit) -> Result<UploadSessionInit> {
        let root = self.root.clone();
        let final_path = self
            .resolve_write_path(&init.dst_path, init.precondition.may_exist())
            .await?;
        let part_path = self.staging_path(&final_path, &init.op_id);
        let manifest_path = staging_manifest_path(&part_path);
        let total_size = init.total_size;
        let pp = part_path.clone();
        let mp = manifest_path.clone();
        let fp = final_path.clone();
        let durability = self.durability.clone();
        tokio::task::spawn_blocking(move || {
            let parent_exists = ensure_no_symlink_escape(&root, &fp)?;
            if !parent_exists && let Some(parent) = fp.parent() {
                durability.create_dir_all(parent)?;
            }
            let _ = std::fs::remove_file(&mp);
            let mut guard = StagingGuard::with_manifest(pp.clone(), mp);
            let f = create_staging_exclusive(&pp)?;
            if total_size > 0 {
                f.set_len(total_size)
                    .map_err(|e| Error::io(format!("preallocate part `{}`", pp.display()), e))?;
            }
            guard.disarm();
            Ok::<_, Error>(())
        })
        .await
        .map_err(|e| Error::protocol(format!("begin_upload join: {e}")))??;

        Ok(UploadSessionInit {
            session_token: staging_path_to_token(&part_path),
            backend_meta: final_path.to_string_lossy().into_owned(),
            remote_op_id: Some(init.op_id.clone()),
            expires_at_unix_secs: None,
        })
    }

    pub(super) async fn query_upload_impl(&self, op: &OperationRecord) -> Result<UploadProgress> {
        let Some(tok) = &op.session_token else {
            return Ok(UploadProgress::Expired);
        };
        let root = self.root.clone();
        let part_path = staging_path_from_token(tok);
        let manifest_path = staging_manifest_path(&part_path);
        let expected_total = op.src_version.size;

        tokio::task::spawn_blocking(move || {
            ensure_no_symlink_escape(&root, &part_path)?;
            ensure_no_symlink_escape(&root, &manifest_path)?;
            let meta = match std::fs::symlink_metadata(&part_path) {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(UploadProgress::Expired);
                }
                Err(e) => {
                    return Err(Error::io(
                        format!("query part `{}`", part_path.display()),
                        e,
                    ));
                }
            };
            if !meta.is_file() || meta.len() != expected_total {
                return Ok(UploadProgress::Expired);
            }

            let Some(recorded) = parse_parts_manifest(&manifest_path, expected_total)? else {
                return Ok(UploadProgress::CompletedParts(Vec::new()));
            };

            if recorded.is_empty() {
                return Ok(UploadProgress::CompletedParts(Vec::new()));
            }

            let mut f = open_read_shared_opt(&part_path, false)?;
            let mut verify_buf = vec![0u8; 64 * 1024];
            let mut verified = Vec::with_capacity(recorded.len());

            for (pn, rec) in recorded {
                if f.seek(SeekFrom::Start(rec.offset)).is_err() {
                    continue;
                }
                let mut crc = u32::MAX;
                let mut rem = rec.length;
                let mut ok = true;
                while rem > 0 {
                    let want = (rem as usize).min(verify_buf.len());
                    match f.read(&mut verify_buf[..want]) {
                        Ok(0) => {
                            ok = false;
                            break;
                        }
                        Ok(n) => {
                            crc = crc32c_update(crc, &verify_buf[..n]);
                            rem -= n as u64;
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok && !crc == rec.crc32c {
                    verified.push(CompletedPart {
                        part_number: pn,
                        offset: rec.offset,
                        length: rec.length,
                        etag: format!("crc32c:{:08x}", rec.crc32c),
                        checksum: None,
                    });
                }
            }

            verified.sort_by_key(|p| p.part_number);
            Ok(UploadProgress::CompletedParts(verified))
        })
        .await
        .map_err(|e| Error::protocol(format!("query_upload join: {e}")))?
    }

    pub(super) async fn upload_chunk_impl(
        &self,
        op: &OperationRecord,
        mut chunk: ChunkUpload,
    ) -> Result<ChunkAck> {
        let tok = op
            .session_token
            .as_ref()
            .ok_or_else(|| Error::session_expired("missing local staging path"))?;
        let expected_total = op.src_version.size;
        if chunk.total_size != expected_total {
            return Err(Error::invalid_geometry(format!(
                "chunk total_size ({}) != expected operation size ({expected_total})",
                chunk.total_size
            )));
        }
        let part_number = chunk.part_number;
        let offset = chunk.offset;
        let expected_len = chunk.len;
        if offset
            .checked_add(expected_len)
            .is_none_or(|end| end > expected_total)
        {
            return Err(Error::invalid_geometry(format!(
                "chunk {part_number} range [{offset}..+{expected_len}) exceeds total_size {expected_total}"
            )));
        }

        let root = self.root.clone();
        let part_path = staging_path_from_token(tok);
        let manifest_path = staging_manifest_path(&part_path);

        let (mut feed, mut sink) = WriteFeed::new();
        let writer_handle = tokio::task::spawn_blocking(move || {
            ensure_no_symlink_escape(&root, &part_path)?;
            ensure_no_symlink_escape(&root, &manifest_path)?;
            let mut f = match open_write_shared(&part_path) {
                Ok(f) => f,
                Err(e) if e.kind == ErrorKind::NotFound => {
                    return Err(Error::session_expired(format!(
                        "local staging part `{}` missing",
                        part_path.display()
                    )));
                }
                Err(e) => return Err(e),
            };
            let part_meta = f
                .metadata()
                .map_err(|e| Error::io(format!("stat part `{}`", part_path.display()), e))?;
            if !part_meta.is_file() || part_meta.len() != expected_total {
                return Err(Error::session_expired(format!(
                    "local staging part `{}` invalid or resized",
                    part_path.display()
                )));
            }
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| Error::io("seek part", e))?;
            let mut crc = u32::MAX;
            let committed = sink
                .write_until_commit(&mut f, |data| crc = crc32c_update(crc, data))
                .map_err(|e| Error::io("write part chunk", e))?;
            if !committed {
                return Err(Error::cancelled("chunk upload aborted before commit"));
            }
            drop(f);

            let checksum = !crc;
            let line = format!("{part_number} {offset} {expected_len} {checksum:08x}\n");
            let mut mf = open_append_shared(&manifest_path)?;
            mf.write_all(line.as_bytes())
                .map_err(|e| Error::io("write part manifest", e))?;
            Ok::<u32, Error>(checksum)
        });

        let mut written = 0u64;
        while let Some(slice) = chunk.body.next().await {
            let data = match slice {
                Ok(b) => b,
                Err(e) => {
                    drop(feed);
                    let _ = writer_handle.await;
                    return Err(e);
                }
            };
            if data.is_empty() {
                continue;
            }
            written = written.saturating_add(data.len() as u64);
            if written > expected_len {
                drop(feed);
                let _ = writer_handle.await;
                return Err(Error::source_mutated(format!(
                    "oversized part {part_number}: expected {expected_len} bytes, received {written}"
                )));
            }
            if feed.push(&data).await.is_err() {
                writer_handle
                    .await
                    .map_err(|e| Error::protocol(format!("chunk writer join: {e}")))??;
                return Err(Error::protocol("chunk writer closed unexpectedly"));
            }
        }

        if written != expected_len {
            drop(feed);
            let _ = writer_handle.await;
            return Err(Error::source_mutated(format!(
                "short part {part_number}: expected {expected_len} bytes, got {written}"
            )));
        }

        let _ = feed.commit().await;
        let checksum = writer_handle
            .await
            .map_err(|e| Error::protocol(format!("chunk commit join: {e}")))??;
        drop(feed);

        let next_offset = offset
            .checked_add(written)
            .ok_or_else(|| Error::invalid_geometry("chunk next_offset overflow"))?;
        Ok(ChunkAck {
            next_offset: Some(next_offset),
            etag: Some(format!("crc32c:{checksum:08x}")),
            completed: None,
            checksum: None,
        })
    }

    pub(super) async fn finish_upload_impl(
        &self,
        op: &OperationRecord,
        parts: &[CompletedPart],
    ) -> Result<Entry> {
        let tok = op
            .session_token
            .as_ref()
            .ok_or_else(|| Error::session_expired("missing local staging path"))?;
        let expected_size = op.src_version.size;
        validate_completed_parts(parts, expected_size)?;

        let root = self.root.clone();
        let encoding = self.encoding;
        let part_path = staging_path_from_token(tok);
        let manifest_path = staging_manifest_path(&part_path);
        let final_path = self
            .resolve_write_path(&op.dst_nfc_path, op.dst_precondition.may_exist())
            .await?;
        let mtime_ns = op.src_version.mtime_ns;
        let nfc_path = op.dst_nfc_path.clone();
        let precondition = op.dst_precondition.clone();
        let durability = self.durability.clone();
        let parts_owned: Vec<CompletedPart> = parts.to_vec();

        tokio::task::spawn_blocking(move || {
            // Re-validate containment immediately before opening/renaming (TOCTOU symlink defense).
            ensure_no_symlink_escape(&root, &final_path)?;
            ensure_no_symlink_escape(&root, &part_path)?;
            ensure_no_symlink_escape(&root, &manifest_path)?;

            // Declare guard BEFORE `f` so on commit failure `f` closes before `guard` unlinks,
            // while remaining disarmed until completeness validation passes so incomplete calls
            // preserve resumable staging.
            let mut guard = StagingGuard::disarmed();
            let f = match open_write_shared(&part_path) {
                Ok(f) => f,
                Err(e) if e.kind == ErrorKind::NotFound => {
                    return Err(Error::session_expired(format!(
                        "local staging part `{}` missing",
                        part_path.display()
                    )));
                }
                Err(e) => return Err(e),
            };
            let part_meta = f
                .metadata()
                .map_err(|e| Error::io(format!("stat part `{}`", part_path.display()), e))?;
            if !part_meta.is_file() || part_meta.len() != expected_size {
                return Err(Error::session_expired(format!(
                    "staged part length mismatch ({} != {expected_size})",
                    part_meta.len()
                )));
            }

            if expected_size > 0 {
                let Some(recorded) = parse_parts_manifest(&manifest_path, expected_size)? else {
                    return Err(Error::protocol(format!(
                        "missing local staging manifest `{}`",
                        manifest_path.display()
                    )));
                };
                for p in &parts_owned {
                    let Some(rec) = recorded.get(&p.part_number) else {
                        return Err(Error::invalid_geometry(format!(
                            "part {} missing from staging manifest",
                            p.part_number
                        )));
                    };
                    if rec.offset != p.offset || rec.length != p.length {
                        return Err(Error::invalid_geometry(format!(
                            "part {} geometry mismatch against manifest",
                            p.part_number
                        )));
                    }
                    let expected_etag = format!("crc32c:{:08x}", rec.crc32c);
                    if p.etag != expected_etag {
                        return Err(Error::integrity(format!(
                            "part {} etag mismatch (expected {expected_etag}, got {})",
                            p.part_number, p.etag
                        )));
                    }
                }
            }

            guard.arm(part_path.clone(), manifest_path.clone());
            let durable = durability.commit_durably();
            let entry = commit_staging_file(
                f,
                StagedCommit {
                    part_path: &part_path,
                    final_path: &final_path,
                    root: &root,
                    encoding,
                    dst_rel: nfc_path,
                    mtime_ns,
                    precondition: &precondition,
                    durable,
                    use_in_handle_rename: false,
                },
            )?;
            let _ = std::fs::remove_file(&manifest_path);
            guard.disarm();
            durability.after_commit(&final_path)?;
            Ok(entry)
        })
        .await
        .map_err(|e| Error::protocol(format!("finish_upload join: {e}")))?
    }

    pub(super) async fn abort_upload_impl(&self, op: &OperationRecord) -> Result<()> {
        let root = self.root.clone();
        let final_path = self.resolve_write_path(&op.dst_nfc_path, false).await?;
        let part_path = op
            .session_token
            .as_ref()
            .map(|tok| staging_path_from_token(tok))
            .unwrap_or_else(|| self.staging_path(&final_path, &op.op_id));
        let manifest_path = staging_manifest_path(&part_path);
        tokio::task::spawn_blocking(move || {
            ensure_no_symlink_escape(&root, &part_path)?;
            ensure_no_symlink_escape(&root, &manifest_path)?;
            for p in [&part_path, &manifest_path] {
                match std::fs::remove_file(p) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(Error::io(
                            format!("remove local staging file `{}`", p.display()),
                            e,
                        ));
                    }
                }
            }
            Ok::<_, Error>(())
        })
        .await
        .map_err(|e| Error::protocol(format!("abort_upload join: {e}")))?
    }

    pub(super) async fn reconcile_operation_impl(
        &self,
        op: &OperationRecord,
    ) -> Result<ReconcileOutcome> {
        let root = self.root.clone();
        let encoding = self.encoding;
        let final_path = self.resolve_write_path(&op.dst_nfc_path, true).await?;
        let part_path = op
            .session_token
            .as_ref()
            .map(|tok| staging_path_from_token(tok))
            .unwrap_or_else(|| self.staging_path(&final_path, &op.op_id));
        let nfc_path = op.dst_nfc_path.clone();
        let op_c = op.clone();

        tokio::task::spawn_blocking(move || {
            // Proof: staging part gone, source size and mtime, and an inode (dev+ino) that
            // differs from the planner's pre-op file, since publication renames a new inode
            // into place. Size and mtime alone never prove a commit (see `common::reconcile`).
            if part_path.exists() {
                return Ok(ReconcileOutcome::NotCommitted);
            }
            let Ok(meta) = std::fs::symlink_metadata(&final_path) else {
                return Ok(ReconcileOutcome::NotCommitted);
            };
            if !meta.is_file() {
                return Ok(ReconcileOutcome::NotCommitted);
            }
            let raw_override = entry_raw_override(&root, &final_path, &nfc_path, encoding);
            let Some(entry) = metadata_to_entry(&meta, raw_override, nfc_path) else {
                return Ok(ReconcileOutcome::NotCommitted);
            };
            let pre_op = crate::common::reconcile::PreOpState::from_precondition(
                &op_c.dst_precondition,
                |node_id, _| node_id.as_ref().map(|n| n.0.clone()),
            );
            let identity = entry.node_id.as_ref().map(|n| n.0.clone());
            Ok(crate::common::reconcile::judge_reconciled_object(
                &op_c,
                entry,
                identity.as_deref(),
                &pre_op,
                Some(2_000_000_000),
                "local reconcile",
            ))
        })
        .await
        .map_err(|e| Error::protocol(format!("reconcile join: {e}")))?
    }
}
