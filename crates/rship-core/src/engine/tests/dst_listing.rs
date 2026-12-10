//! A destination listing that fails part-way leaves the destination's state unknown, which
//! is not the same as absent: no planning strategy transfers over it.

use super::super::*;
use crate::backend::{
    ChunkAck, ChunkUpload, CompletedPart, EntryStream, OrderedListPage, ReconcileOutcome,
    UploadInit, UploadProgress, UploadSessionInit,
};
use crate::chaos::ChaosBackend;
use crate::clock::VirtualClock;
use crate::source::{ByteStream, DataSource};
use crate::state::{
    JobMode, JobStatus, JournalStore, MemoryJournalStore, MemorySyncIndex, OperationRecord,
};
use crate::types::{ByteRange, Checksum, HashKind};
use async_trait::async_trait;
use futures::StreamExt;

/// A destination whose listing returns its first `visible` entries and then fails: the
/// unordered listing ends in an error, and the ordered listing's first page is truncated
/// there and the next page fails. A prefix that does not exist still lists as missing.
struct PartialListDst {
    inner: Arc<ChaosBackend>,
    visible: usize,
}

#[async_trait]
impl StorageBackend for PartialListDst {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn kind(&self) -> &'static str {
        "partial-list"
    }
    fn endpoint_identity(&self) -> String {
        format!("partial-list://{}", self.inner.name())
    }
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }
    async fn stat(&self, path: &BackendPath) -> Result<Option<Entry>> {
        self.inner.stat(path).await
    }
    async fn list_stream(&self, prefix: &RelPath, recursive: bool) -> Result<EntryStream> {
        let listed: Vec<Result<Entry>> = self
            .inner
            .list_stream(prefix, recursive)
            .await?
            .collect()
            .await;
        let mut items: Vec<Result<Entry>> = listed.into_iter().take(self.visible).collect();
        items.push(Err(Error::network("listing interrupted")));
        Ok(Box::pin(futures::stream::iter(items)))
    }
    async fn list_ordered_page(
        &self,
        prefix: &RelPath,
        start_after: Option<&str>,
        continuation: Option<&str>,
        _max_keys: u32,
    ) -> Result<OrderedListPage> {
        if start_after.is_some() || continuation.is_some() {
            return Err(Error::network("listing interrupted"));
        }
        let page = self
            .inner
            .list_ordered_page(prefix, None, None, self.visible as u32)
            .await?;
        Ok(OrderedListPage {
            supports_start_after: false,
            ..page
        })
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
const FILES: usize = 10;
const VISIBLE: usize = 3;

#[derive(Clone, Copy, Debug)]
enum Strategy {
    /// Unordered source without duplicate names, case-sensitive destination.
    Pipelined,
    /// A source that allows duplicate names forces the full-index path.
    Indexed,
    /// Both sides list in UTF-8 order.
    StreamingMerge,
}

const STRATEGIES: [Strategy; 3] = [
    Strategy::Pipelined,
    Strategy::Indexed,
    Strategy::StreamingMerge,
];

fn backends(strategy: Strategy) -> (ChaosBackend, ChaosBackend) {
    let unordered = |name: &str| ChaosBackend::parallel_s3_like(name, 128 * 1024);
    match strategy {
        Strategy::Pipelined => (unordered("src"), unordered("dst")),
        Strategy::Indexed => (
            ChaosBackend::sequential_gdrive_like("src", 128 * 1024),
            unordered("dst"),
        ),
        Strategy::StreamingMerge => {
            let ordered =
                |name: &str| unordered(name).with_caps(|c| c.supports_ordered_utf8_list = true);
            (ordered("src"), ordered("dst"))
        }
    }
}

fn engine(
    src: ChaosBackend,
    dst: &Arc<ChaosBackend>,
    journal: &Arc<MemoryJournalStore>,
) -> TransferEngine {
    TransferEngine::new(
        Arc::new(src),
        Arc::new(PartialListDst {
            inner: dst.clone(),
            visible: VISIBLE,
        }),
        journal.clone(),
        BufferPool::new(512 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new_instant_sleep(1_700_000_000)),
        CancelFlag::new(),
    )
}

/// The destination already holds every source file, but listing it fails after a few
/// entries. Before, the pipelined and indexed paths planned every file the listing missed
/// as new, and the streaming merge every file after the failure, re-uploading them over
/// destination files the run never saw. Now nothing is transferred or deleted, and the job
/// fails with the listing error; a streaming merge's resume cursor stays before the first
/// file it did not plan, so `resume` lists it again.
#[tokio::test]
async fn failed_destination_listing_transfers_nothing() {
    for strategy in STRATEGIES {
        for mode in [JobMode::Copy, JobMode::Sync] {
            let (src, dst) = backends(strategy);
            let dst = Arc::new(dst);
            for i in 0..FILES {
                src.insert_file(&format!("f{i:02}.txt"), b"same".to_vec(), MTIME);
                dst.insert_file(&format!("f{i:02}.txt"), b"same".to_vec(), MTIME);
            }
            let journal = Arc::new(MemoryJournalStore::new());
            let cfg = EngineConfig::new("job-dst-listing", mode, "src:", "dst:");
            let rep = engine(src, &dst, &journal)
                .run(&cfg, Arc::new(MemorySyncIndex::new()))
                .await
                .unwrap();

            let ctx = format!("{strategy:?} {mode:?}");
            assert!(!rep.is_success(), "{ctx}: the listing error fails the run");
            assert!(!rep.errors.is_empty(), "{ctx}");
            assert!(!rep.dst_observation_complete, "{ctx}");
            assert_eq!(rep.files_transferred, 0, "{ctx}");
            assert_eq!(rep.items_deleted, 0, "{ctx}");
            assert_eq!(dst.file_count(), FILES, "{ctx}");

            let job = journal.get_job(&cfg.job_id).await.unwrap().unwrap();
            assert_eq!(job.status, JobStatus::Failed, "{ctx}");
            let first_unseen = format!("f{VISIBLE:02}.txt");
            assert!(
                job.resume_cursor
                    .as_deref()
                    .is_none_or(|c| c < first_unseen.as_str()),
                "{ctx}: resume cursor {:?} skips files the run never planned",
                job.resume_cursor
            );
        }
    }
}

/// A destination root that does not exist yet is an empty destination, not a failed
/// listing: copying into a new directory transfers everything.
#[tokio::test]
async fn copy_into_a_missing_destination_root_still_transfers() {
    for strategy in STRATEGIES {
        let (src, dst) = backends(strategy);
        let dst = Arc::new(dst);
        for i in 0..FILES {
            src.insert_file(&format!("f{i:02}.txt"), b"src".to_vec(), MTIME);
        }
        let cfg = EngineConfig::new("job-dst-new-root", JobMode::Copy, "src:", "dst:new")
            .with_prefixes(RelPath::root(), RelPath::parse("new").unwrap());
        let rep = engine(src, &dst, &Arc::new(MemoryJournalStore::new()))
            .run(&cfg, Arc::new(MemorySyncIndex::new()))
            .await
            .unwrap();

        assert!(rep.is_success(), "{strategy:?}: {:?}", rep.errors);
        assert_eq!(rep.files_transferred, FILES as u64, "{strategy:?}");
        for i in 0..FILES {
            assert_eq!(
                dst.get_file_bytes(&format!("new/f{i:02}.txt")).as_deref(),
                Some(&b"src"[..]),
                "{strategy:?}"
            );
        }
    }
}
