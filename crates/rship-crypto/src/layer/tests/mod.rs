mod conformance_and_reads;
mod durability_hooks;
pub(crate) mod legacy_fixture;
mod multipart_backends;
mod name_limits;
mod nonce_reuse;
mod prop;
mod tight_pool;

use super::*;
use std::sync::OnceLock;

pub(super) fn pipeline_slot_test_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// The semaphore is process-wide. Other crypto tests may still be using it
/// when our uploads finish. Acquire the entire budget atomically so a leaked
/// permit still fails the test without racing concurrent producers.
pub(super) async fn assert_pipeline_slots_released() {
    let slots = encrypt_pipeline_slots();
    let _all = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        slots.acquire_many(MAX_GLOBAL_ENCRYPT_PIPELINES as u32),
    )
    .await
    .expect("encryption pipeline permits did not drain")
    .expect("encryption pipeline semaphore closed");
    assert_eq!(slots.available_permits(), 0, "pipeline budget grew");
}

pub(super) fn assert_pool_clean(pool: &BufferPool) {
    assert_eq!(
        pool.available_bytes(),
        pool.max_bytes(),
        "buffer pool leaked permits: available={} max={} stats={:?}",
        pool.available_bytes(),
        pool.max_bytes(),
        pool.stats()
    );
    assert_eq!(
        pool.stats().in_use_bytes(),
        0,
        "buffer pool still reports in-use bytes: {:?}",
        pool.stats()
    );
}

pub(super) async fn drain_byte_stream(mut stream: ByteStream) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

pub(super) async fn upload_test_blob_via_bounded_stream(
    crypto: &CryptoBackend,
    name: &str,
    payload: &[u8],
    pool: &BufferPool,
) -> Result<Entry> {
    use rship_core::source::{MemorySource, SeekableSource, bounded_range_stream};

    let rel = RelPath::parse(name)?;
    let src: Arc<dyn SeekableSource> = Arc::new(MemorySource::new(payload.to_vec()));
    let body = bounded_range_stream(src, 0, payload.len() as u64, pool.clone());
    let init = UploadInit {
        op_id: format!("op-{name}"),
        dst_path: rel,
        existing_node_id: None,
        pregenerated_id: None,
        total_size: payload.len() as u64,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 256 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    };
    crypto.put_single_shot(&init, body).await
}

#[tokio::test]
async fn crypto_backend_list_with_options_propagates_prefer_full_sync_under_standard_encryption() {
    use crate::keys::MasterKey;
    use rship_backends::local::LocalBackend;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tempfile::TempDir;

    struct SpyListBackend {
        inner: Arc<LocalBackend>,
        saw_prefer_full_sync: Arc<AtomicBool>,
    }

    #[async_trait]
    impl StorageBackend for SpyListBackend {
        fn name(&self) -> &str {
            "spy"
        }
        fn kind(&self) -> &'static str {
            "gdrive"
        }
        fn endpoint_identity(&self) -> String {
            "spy://root".into()
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        async fn stat(&self, path: &BackendPath) -> Result<Option<Entry>> {
            self.inner.stat(path).await
        }
        async fn list_stream(&self, prefix: &RelPath, recursive: bool) -> Result<EntryStream> {
            self.inner.list_stream(prefix, recursive).await
        }
        async fn list_with_options(
            &self,
            prefix: &RelPath,
            options: &ListOptions,
        ) -> Result<EntryStream> {
            self.saw_prefer_full_sync
                .store(options.prefer_full_sync, Ordering::SeqCst);
            self.inner.list_with_options(prefix, options).await
        }
        async fn mkdir(&self, path: &RelPath) -> Result<()> {
            self.inner.mkdir(path).await
        }
        async fn delete(&self, path: &BackendPath) -> Result<()> {
            self.inner.delete(path).await
        }
        async fn compute_hash(
            &self,
            path: &BackendPath,
            kind: HashKind,
        ) -> Result<Option<Checksum>> {
            self.inner.compute_hash(path, kind).await
        }
        async fn open_read(
            &self,
            path: &BackendPath,
            range: Option<ByteRange>,
        ) -> Result<DataSource> {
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
        async fn finish_upload(
            &self,
            op: &OperationRecord,
            parts: &[CompletedPart],
        ) -> Result<Entry> {
            self.inner.finish_upload(op, parts).await
        }
        async fn abort_upload(&self, op: &OperationRecord) -> Result<()> {
            self.inner.abort_upload(op).await
        }
        async fn reconcile_operation(&self, op: &OperationRecord) -> Result<ReconcileOutcome> {
            self.inner.reconcile_operation(op).await
        }
    }

    let tmp = TempDir::new().unwrap();
    // The vault root must exist: listing a missing root is `NotFound`.
    std::fs::create_dir(tmp.path().join("vault")).unwrap();
    let local = Arc::new(LocalBackend::new("local", tmp.path()).unwrap());
    let flag = Arc::new(AtomicBool::new(false));
    let spy: Arc<dyn StorageBackend> = Arc::new(SpyListBackend {
        inner: local,
        saw_prefer_full_sync: Arc::clone(&flag),
    });
    let keys = MasterKey::from_bytes([0x42u8; 32]).derive_subkeys();
    let mut cfg = CryptoConfig::new("crypt-spy");
    cfg.filename_encryption = FilenameEncryption::Standard;
    cfg.inner_prefix = RelPath::parse("vault").unwrap();
    let crypto = CryptoBackend::new(spy, cfg, keys).unwrap();

    let _ = crypto
        .list_with_options(
            &RelPath::root(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    assert!(
        flag.load(Ordering::SeqCst),
        "CryptoBackend must preserve prefer_full_sync even when filename_encryption=Standard and inner_prefix!=root"
    );
}
