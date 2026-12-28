//! The engine decides local-filesystem handling from [`IoProfile`] flags, never from
//! backend names (review 2026-12 finding 7).

use super::super::*;
use crate::backend::{
    ChunkAck, ChunkUpload, CompletedPart, EntryStream, ReconcileOutcome, UploadInit,
    UploadProgress, UploadSessionInit,
};
use crate::chaos::ChaosBackend;
use crate::clock::VirtualClock;
use crate::source::{ByteStream, DataSource};
use crate::state::{JobMode, MemoryJournalStore, MemorySyncIndex, OperationRecord};
use crate::types::{ByteRange, Checksum, HashKind, IoProfile};
use async_trait::async_trait;
use std::sync::atomic::{AtomicU64, Ordering};

/// A server-side-copy-capable destination whose name and [`IoProfile`] are chosen by the test.
struct SscDst {
    inner: Arc<ChaosBackend>,
    kind: &'static str,
    io: IoProfile,
    ssc_calls: AtomicU64,
    /// Bytes missing from every server-side copy (the server copied another file).
    ssc_short_by: u64,
}

#[async_trait]
impl StorageBackend for SscDst {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn kind(&self) -> &'static str {
        self.kind
    }
    fn endpoint_identity(&self) -> String {
        format!("ssc-dst://{}", self.inner.name())
    }
    fn capabilities(&self) -> Capabilities {
        let mut caps = self.inner.capabilities();
        caps.supports_server_side_copy = true;
        caps.io_profile = self.io;
        caps
    }
    async fn stat(&self, path: &BackendPath) -> Result<Option<Entry>> {
        self.inner.stat(path).await
    }
    async fn list_stream(&self, prefix: &RelPath, recursive: bool) -> Result<EntryStream> {
        self.inner.list_stream(prefix, recursive).await
    }
    async fn mkdir(&self, path: &RelPath) -> Result<()> {
        self.inner.mkdir(path).await
    }
    async fn delete(&self, path: &BackendPath) -> Result<()> {
        self.inner.delete(path).await
    }
    async fn compute_hash(&self, path: &BackendPath, kind: HashKind) -> Result<Option<Checksum>> {
        self.inner.compute_hash(path, kind).await
    }
    async fn open_read(&self, path: &BackendPath, range: Option<ByteRange>) -> Result<DataSource> {
        self.inner.open_read(path, range).await
    }
    async fn put_single_shot(&self, init: &UploadInit, body: ByteStream) -> Result<Entry> {
        self.inner.put_single_shot(init, body).await
    }
    async fn begin_upload(&self, init: &UploadInit) -> Result<UploadSessionInit> {
        self.inner.begin_upload(init).await
    }
    async fn query_upload(&self, op: &OperationRecord) -> Result<UploadProgress> {
        self.inner.query_upload(op).await
    }
    async fn upload_chunk(&self, op: &OperationRecord, chunk: ChunkUpload) -> Result<ChunkAck> {
        self.inner.upload_chunk(op, chunk).await
    }
    async fn finish_upload(&self, op: &OperationRecord, parts: &[CompletedPart]) -> Result<Entry> {
        self.inner.finish_upload(op, parts).await
    }
    async fn abort_upload(&self, op: &OperationRecord) -> Result<()> {
        self.inner.abort_upload(op).await
    }
    async fn reconcile_operation(&self, op: &OperationRecord) -> Result<ReconcileOutcome> {
        self.inner.reconcile_operation(op).await
    }
    fn can_server_side_copy_from(&self, _src_endpoint: &str) -> bool {
        true
    }
    async fn server_side_copy(
        &self,
        _src_endpoint: &str,
        _src_path: &BackendPath,
        init: &UploadInit,
    ) -> Result<Option<Entry>> {
        self.ssc_calls.fetch_add(1, Ordering::Relaxed);
        let size = init.total_size - self.ssc_short_by;
        let entry = Entry::file(init.dst_path.clone(), size, init.src_mtime_ns);
        self.inner.insert_file(
            init.dst_path.as_str(),
            vec![0u8; size as usize],
            init.src_mtime_ns,
        );
        Ok(Some(entry))
    }
}

async fn copy_one(kind: &'static str, io: IoProfile, bwlimit: bool) -> (RunReport, u64) {
    let src = Arc::new(ChaosBackend::sequential_gdrive_like("src", 256 * 1024));
    src.insert_file("a.bin", vec![1u8; 1024], 1_700_000_000_000_000_000);
    let dst = Arc::new(SscDst {
        inner: Arc::new(ChaosBackend::sequential_gdrive_like("dst", 256 * 1024)),
        kind,
        io,
        ssc_calls: AtomicU64::new(0),
        ssc_short_by: 0,
    });
    let engine = TransferEngine::new(
        src,
        dst.clone(),
        Arc::new(MemoryJournalStore::new()),
        BufferPool::new(512 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new_instant_sleep(1_700_000_000)),
        CancelFlag::new(),
    );
    let mut cfg = EngineConfig::new("job-io-profile", JobMode::Copy, "src", "dst");
    if bwlimit {
        cfg.bwlimit_bytes_per_sec = Some(1024 * 1024 * 1024);
    }
    let rep = engine
        .run(&cfg, Arc::new(MemorySyncIndex::new()))
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    // A server-side copy also counts as a transferred file.
    assert_eq!(rep.files_transferred, 1);
    (rep, dst.ssc_calls.load(Ordering::Relaxed))
}

/// A destination declaring a local filesystem gets local server-side-copy handling whatever
/// its name: the copy is reported as a transfer and is not attempted under `--bwlimit`. A
/// backend named `local` that declares network I/O gets network handling.
#[tokio::test]
async fn server_side_copy_handling_follows_the_io_profile_not_the_backend_name() {
    let (rep, calls) = copy_one("memfs", IoProfile::LOCAL_FILESYSTEM, false).await;
    assert_eq!(calls, 1);
    assert_eq!(rep.server_side_copies, 0, "a local copy is a transfer");
    assert_eq!(rep.file_results[0].status, FileTransferStatus::Transferred);

    let (rep, calls) = copy_one("memfs", IoProfile::LOCAL_FILESYSTEM, true).await;
    assert_eq!(calls, 0, "a local copy would bypass --bwlimit");
    assert_eq!(rep.files_transferred, 1);

    let (rep, calls) = copy_one("local", IoProfile::NETWORK, false).await;
    assert_eq!(calls, 1);
    assert_eq!(rep.server_side_copies, 1);
    assert_eq!(
        rep.file_results[0].status,
        FileTransferStatus::ServerSideCopied
    );

    let (rep, calls) = copy_one("local", IoProfile::NETWORK, true).await;
    assert_eq!(calls, 1, "a remote copy moves no bytes through --bwlimit");
    assert_eq!(rep.server_side_copies, 1);
}

#[test]
fn io_profile_presets() {
    assert_eq!(IoProfile::default(), IoProfile::NETWORK);
    assert_eq!(Capabilities::default().io_profile, IoProfile::NETWORK);
    let local = IoProfile::LOCAL_FILESYSTEM;
    assert!(local.local_filesystem && local.local_seekable_reads && local.local_disk_backed);
    assert!(!local.encrypts_content);
    let chaos = ChaosBackend::sequential_gdrive_like("c", 256 * 1024).capabilities();
    assert_eq!(
        chaos.io_profile,
        IoProfile::NETWORK.with_local_seekable_reads(true),
        "the in-memory test backend reads through local seekable handles"
    );
}

/// A server-side copy of another size than the source is not that file: `move` must report it
/// and keep the source. Stores without checksums give no other sign.
#[tokio::test]
async fn move_keeps_the_source_when_a_server_side_copy_has_another_size() {
    let src = Arc::new(ChaosBackend::sequential_gdrive_like("src", 256 * 1024));
    src.insert_file("a.bin", vec![1u8; 1024], 1_700_000_000_000_000_000);
    let dst = Arc::new(SscDst {
        inner: Arc::new(ChaosBackend::sequential_gdrive_like("dst", 256 * 1024)),
        kind: "webdav",
        io: IoProfile::NETWORK,
        ssc_calls: AtomicU64::new(0),
        ssc_short_by: 1,
    });
    let engine = TransferEngine::new(
        src.clone(),
        dst.clone(),
        Arc::new(MemoryJournalStore::new()),
        BufferPool::new(512 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new_instant_sleep(1_700_000_000)),
        CancelFlag::new(),
    );
    let cfg = EngineConfig::new("job-short-copy", JobMode::Move, "src", "dst");
    let rep = engine
        .run(&cfg, Arc::new(MemorySyncIndex::new()))
        .await
        .unwrap();
    assert!(!rep.is_success());
    assert!(dst.ssc_calls.load(Ordering::Relaxed) > 0);
    let path = |p: &str| BackendPath::from_rel(RelPath::parse(p).unwrap());
    assert!(src.stat(&path("a.bin")).await.unwrap().is_some());
    assert!(dst.stat(&path("a.bin")).await.unwrap().is_none());
}
