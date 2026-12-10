//! Symlinks on the direct-stat paths (`--files-from`, single file).

use super::super::*;
use crate::backend::{
    ChunkAck, ChunkUpload, CompletedPart, EntryStream, ReconcileOutcome, UploadInit,
    UploadProgress, UploadSessionInit,
};
use crate::chaos::ChaosBackend;
use crate::clock::VirtualClock;
use crate::filter::FilterOptions;
use crate::source::{ByteStream, DataSource};
use crate::state::{JobMode, MemoryJournalStore, MemorySyncIndex, OperationRecord};
use crate::types::{ByteRange, Checksum, HashKind};
use async_trait::async_trait;
use futures::StreamExt;
use std::collections::HashSet;

/// A source whose entries at `links` are symlinks (not followed), as the local backend
/// reports them without `--copy-links`.
struct LinkingSrc {
    inner: Arc<ChaosBackend>,
    links: HashSet<String>,
}

impl LinkingSrc {
    fn as_link(&self, mut entry: Entry) -> Entry {
        if self.links.contains(entry.nfc_path.as_str()) {
            entry.kind = EntryKind::Symlink;
        }
        entry
    }
}

#[async_trait]
impl StorageBackend for LinkingSrc {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn kind(&self) -> &'static str {
        "linking"
    }
    fn endpoint_identity(&self) -> String {
        format!("linking://{}", self.inner.name())
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn stat(&self, path: &BackendPath) -> Result<Option<Entry>> {
        Ok(self.inner.stat(path).await?.map(|e| self.as_link(e)))
    }
    async fn list_stream(&self, prefix: &RelPath, recursive: bool) -> Result<EntryStream> {
        let links = self.links.clone();
        let stream = self.inner.list_stream(prefix, recursive).await?;
        Ok(Box::pin(stream.map(move |item| {
            item.map(|mut e| {
                if links.contains(e.nfc_path.as_str()) {
                    e.kind = EntryKind::Symlink;
                }
                e
            })
        })))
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
}

const MTIME: i64 = 1_700_000_000_000_000_000;

/// A source holding `a.txt` and `link.txt` (a symlink), an empty destination, and an
/// engine between them.
fn linking_pair() -> (Arc<ChaosBackend>, Arc<ChaosBackend>, TransferEngine) {
    let src = Arc::new(ChaosBackend::sequential_gdrive_like("src", 256 * 1024));
    src.insert_file("a.txt", b"a".to_vec(), MTIME);
    src.insert_file("link.txt", b"a".to_vec(), MTIME);
    let dst = Arc::new(ChaosBackend::sequential_gdrive_like("dst", 256 * 1024));
    let engine = TransferEngine::new(
        Arc::new(LinkingSrc {
            inner: src.clone(),
            links: HashSet::from(["link.txt".to_string()]),
        }),
        dst.clone(),
        Arc::new(MemoryJournalStore::new()),
        BufferPool::new(512 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new_instant_sleep(1_700_000_000)),
        CancelFlag::new(),
    );
    (src, dst, engine)
}

/// `--files-from` naming a symlink counts it as not followed, as a directory walk does,
/// instead of dropping it silently; a `move` never deletes it.
#[tokio::test]
async fn files_from_counts_a_listed_symlink_as_not_followed() {
    for mode in [JobMode::Copy, JobMode::Move] {
        let (src, dst, engine) = linking_pair();
        let walk = EngineConfig::new("job-walk-link", mode, "src:", "dst:").with_dry_run(true);
        let rep = engine
            .run(&walk, Arc::new(MemorySyncIndex::new()))
            .await
            .unwrap();
        assert_eq!(
            rep.symlinks_skipped, 1,
            "{mode:?}: a directory walk counts it"
        );

        let filter = FilterOptions::new()
            .with_files_from(["a.txt", "link.txt"])
            .build()
            .unwrap();
        let cfg =
            EngineConfig::new("job-files-from-link", mode, "src:", "dst:").with_filter(filter);
        let rep = engine
            .run(&cfg, Arc::new(MemorySyncIndex::new()))
            .await
            .unwrap();
        assert!(rep.is_success(), "{mode:?}: {:?}", rep.errors);
        assert_eq!(
            (
                rep.files_transferred,
                rep.files_skipped,
                rep.symlinks_skipped
            ),
            (1, 0, 1),
            "{mode:?}"
        );
        assert!(dst.get_file_bytes("a.txt").is_some(), "{mode:?}");
        assert!(
            dst.get_file_bytes("link.txt").is_none(),
            "{mode:?}: a symlink is never transferred"
        );
        assert!(
            src.get_file_bytes("link.txt").is_some(),
            "{mode:?}: a symlink that was not transferred is never deleted"
        );
    }
}

/// `copyto` / `moveto` of a symlink fail saying the source is a symlink (links are not
/// followed), not that it is a directory, and change nothing.
#[tokio::test]
async fn single_file_symlink_source_is_refused_as_a_symlink() {
    for mode in [JobMode::Copy, JobMode::Move] {
        let (src, dst, engine) = linking_pair();
        let cfg = EngineConfig::new("job-single-link", mode, "src:link.txt", "dst:out.txt");
        let err = engine
            .run_single_file(
                &cfg,
                &BackendPath::from_rel(RelPath::parse("link.txt").unwrap()),
                &RelPath::parse("out.txt").unwrap(),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidPath, "{mode:?}: {err}");
        assert!(
            err.message.contains("is a symlink") && !err.message.contains("directory"),
            "{mode:?}: {err}"
        );
        assert!(src.get_file_bytes("link.txt").is_some(), "{mode:?}");
        assert!(dst.get_file_bytes("out.txt").is_none(), "{mode:?}");
    }
}
