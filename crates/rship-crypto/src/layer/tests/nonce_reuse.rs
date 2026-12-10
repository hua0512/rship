//! A chunk retried after the source changed must never put a second, different ciphertext
//! under the same (key, nonce) on the wire.
//!
//! The mock provider records every byte it receives at every object offset, including the
//! bytes of attempts it then fails. Because the nonce of a ciphertext byte is fixed by its
//! offset within one upload session, two different bytes recorded at the same offset mean
//! two different plaintexts were encrypted under the same key and nonce.

use super::super::*;
use crate::keys::MasterKey;
use rship_core::types::UploadTopology;
use std::sync::atomic::{AtomicU32, Ordering};

const BLOCK: u64 = PLAINTEXT_CHUNK_LEN as u64;

/// `(session, object offset, bytes)` of every upload body the provider received.
type ReceivedLog = Arc<StdMutex<Vec<(String, u64, Vec<u8>)>>>;

#[derive(Clone)]
struct RecordingProvider {
    topology: UploadTopology,
    alignment: ChunkAlignment,
    /// Upload calls still to fail (after the body was fully received).
    fail_next: Arc<AtomicU32>,
    /// Every `(session, object offset, bytes)` the provider ever received.
    received: ReceivedLog,
}

impl RecordingProvider {
    fn new(topology: UploadTopology, alignment: ChunkAlignment) -> Self {
        Self {
            topology,
            alignment,
            fail_next: Arc::new(AtomicU32::new(0)),
            received: Arc::new(StdMutex::new(Vec::new())),
        }
    }

    /// Panic if two different bytes were ever received at the same offset of one session.
    fn assert_no_conflicting_ciphertext(&self) {
        let mut seen: HashMap<(String, u64), u8> = HashMap::new();
        for (session, offset, bytes) in self.received.lock().unwrap().iter() {
            for (i, b) in bytes.iter().enumerate() {
                let pos = offset + i as u64;
                if let Some(prev) = seen.insert((session.clone(), pos), *b) {
                    assert_eq!(
                        prev, *b,
                        "provider received two different ciphertext bytes at offset {pos} of \
                         session {session}: same key and nonce reused for different plaintext"
                    );
                }
            }
        }
    }
}

#[async_trait]
impl StorageBackend for RecordingProvider {
    fn name(&self) -> &str {
        "recording"
    }
    fn kind(&self) -> &'static str {
        "s3"
    }
    fn endpoint_identity(&self) -> String {
        "recording://".into()
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            hashes: vec![],
            mtime_granularity: std::time::Duration::from_millis(1),
            can_set_mtime: false,
            upload_topology: self.topology,
            chunk_alignment: self.alignment,
            single_shot_max_bytes: 0,
            default_chunk_size: 8 * BLOCK,
            allows_duplicate_names: false,
            case_sensitive: true,
            supports_node_id: false,
            supports_range_read: true,
            supports_atomic_single_read: true,
            supports_version_pinned_read: false,
            supports_ordered_utf8_list: false,
            supports_conditional_write: false,
            supports_change_feed: false,
            supports_server_side_copy: false,
            default_write_qps: None,
            io_profile: rship_core::types::IoProfile::NETWORK,
        }
    }
    async fn stat(&self, _path: &BackendPath) -> Result<Option<Entry>> {
        Ok(None)
    }
    async fn list_stream(&self, _prefix: &RelPath, _recursive: bool) -> Result<EntryStream> {
        Ok(Box::pin(futures::stream::empty()))
    }
    async fn mkdir(&self, _path: &RelPath) -> Result<()> {
        Ok(())
    }
    async fn delete(&self, _path: &BackendPath) -> Result<()> {
        Ok(())
    }
    async fn compute_hash(&self, _path: &BackendPath, _kind: HashKind) -> Result<Option<Checksum>> {
        Ok(None)
    }
    async fn open_read(
        &self,
        _path: &BackendPath,
        _range: Option<ByteRange>,
    ) -> Result<DataSource> {
        Err(Error::not_found("write-only mock"))
    }
    async fn put_single_shot(&self, _init: &UploadInit, _body: ByteStream) -> Result<Entry> {
        Err(Error::unsupported("mock supports sessions only"))
    }
    async fn begin_upload(&self, init: &UploadInit) -> Result<UploadSessionInit> {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        Ok(UploadSessionInit {
            session_token: format!("{}-{}", init.op_id, SEQ.fetch_add(1, Ordering::SeqCst)),
            backend_meta: String::new(),
            remote_op_id: None,
            expires_at_unix_secs: None,
        })
    }
    async fn query_upload(&self, _op: &OperationRecord) -> Result<UploadProgress> {
        Ok(UploadProgress::Expired)
    }
    async fn upload_chunk(&self, op: &OperationRecord, mut chunk: ChunkUpload) -> Result<ChunkAck> {
        let mut bytes = Vec::new();
        while let Some(c) = chunk.body.next().await {
            bytes.extend_from_slice(&c?);
        }
        let session = op.session_token.clone().unwrap_or_default();
        self.received
            .lock()
            .unwrap()
            .push((session, chunk.offset, bytes));
        if self
            .fail_next
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(Error::network(
                "injected connection reset after upload body",
            ));
        }
        Ok(ChunkAck {
            next_offset: Some(chunk.offset + chunk.len),
            etag: Some(format!("\"part-{}\"", chunk.part_number)),
            completed: None,
            checksum: None,
        })
    }
    async fn finish_upload(&self, op: &OperationRecord, _parts: &[CompletedPart]) -> Result<Entry> {
        Ok(Entry {
            node_id: None,
            parent_id: None,
            raw_path: None,
            nfc_path: op.dst_nfc_path.clone(),
            kind: EntryKind::File,
            size: op.src_version.size,
            mtime_ns: 0,
            ctime_ns: None,
            etag: None,
            checksum: None,
        })
    }
    async fn abort_upload(&self, _op: &OperationRecord) -> Result<()> {
        Ok(())
    }
    async fn reconcile_operation(&self, _op: &OperationRecord) -> Result<ReconcileOutcome> {
        Ok(ReconcileOutcome::NotCommitted)
    }
}

fn plaintext(len: u64, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(13).wrapping_add(seed))
        .collect()
}

fn body(bytes: &[u8]) -> ByteStream {
    let b = Bytes::copy_from_slice(bytes);
    Box::pin(futures::stream::once(async move { Ok(b) }))
}

async fn begin(crypto: &CryptoBackend, op_id: &str, total: u64, chunk: u64) -> OperationRecord {
    let rel = RelPath::parse("file.bin").unwrap();
    let init = UploadInit {
        op_id: op_id.into(),
        dst_path: rel.clone(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: total,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: chunk,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    };
    let sess = crypto.begin_upload(&init).await.unwrap();
    let mut op = super::multipart_backends::make_op_record(
        op_id,
        rel,
        total,
        chunk,
        &sess,
        crypto.endpoint_identity(),
    );
    op.op_id = op_id.into();
    op
}

async fn upload(
    crypto: &CryptoBackend,
    op: &OperationRecord,
    part: u32,
    offset: u64,
    data: &[u8],
    total: u64,
) -> Result<ChunkAck> {
    crypto
        .upload_chunk(
            op,
            ChunkUpload::new(part, offset, data.len() as u64, total, body(data)),
        )
        .await
}

fn crypto_over(inner: &RecordingProvider) -> CryptoBackend {
    let keys = MasterKey::from_bytes([0x5au8; 32]).derive_subkeys();
    CryptoBackend::new(Arc::new(inner.clone()), CryptoConfig::new("vault"), keys).unwrap()
}

/// The three ciphertext framing paths of `CryptoBackend::upload_chunk`.
fn providers() -> Vec<(&'static str, RecordingProvider)> {
    vec![
        (
            "plain",
            RecordingProvider::new(UploadTopology::ParallelParts, ChunkAlignment::Arbitrary),
        ),
        (
            "seq-align",
            RecordingProvider::new(
                UploadTopology::Sequential,
                ChunkAlignment::MultipleOf {
                    align_bytes: 256 * 1024,
                    max_chunk_bytes: None,
                },
            ),
        ),
        (
            "equal-parts",
            RecordingProvider::new(
                UploadTopology::ParallelParts,
                ChunkAlignment::MinSizeWithMaxParts {
                    min_bytes: BLOCK,
                    max_bytes: 64 * BLOCK,
                    max_parts: 10_000,
                    max_object_bytes: u64::MAX / 2,
                    require_equal_non_final_parts: true,
                },
            ),
        ),
    ]
}

#[tokio::test]
async fn retried_chunk_with_changed_source_never_reuses_a_nonce() {
    for (label, inner) in providers() {
        let crypto = crypto_over(&inner);
        let chunk = 4 * BLOCK;
        let total = 8 * BLOCK;
        let op = begin(&crypto, &format!("op-{label}"), total, chunk).await;
        let original = plaintext(total, 1);

        upload(&crypto, &op, 1, 0, &original[..chunk as usize], total)
            .await
            .unwrap();
        // The second chunk reaches the provider, then the connection drops.
        inner.fail_next.store(1, Ordering::SeqCst);
        let first = upload(&crypto, &op, 2, chunk, &original[chunk as usize..], total).await;
        assert!(first.is_err(), "{label}: injected failure must surface");

        // The file is modified in place before the engine re-reads the range for the retry.
        let mut modified = original.clone();
        modified[(chunk + BLOCK + 17) as usize] ^= 0xff;
        let retry = upload(&crypto, &op, 2, chunk, &modified[chunk as usize..], total).await;

        inner.assert_no_conflicting_ciphertext();
        let err = retry.expect_err("retry with changed plaintext must fail");
        assert!(err.is_source_mutated(), "{label}: {err}");
    }
}

#[tokio::test]
async fn retried_chunk_with_unchanged_source_still_succeeds() {
    for (label, inner) in providers() {
        let crypto = crypto_over(&inner);
        let chunk = 4 * BLOCK;
        let total = 8 * BLOCK + 123;
        let op = begin(&crypto, &format!("same-{label}"), total, chunk).await;
        let data = plaintext(total, 2);

        upload(&crypto, &op, 1, 0, &data[..chunk as usize], total)
            .await
            .unwrap();
        inner.fail_next.store(1, Ordering::SeqCst);
        assert!(
            upload(
                &crypto,
                &op,
                2,
                chunk,
                &data[chunk as usize..2 * chunk as usize],
                total
            )
            .await
            .is_err()
        );
        upload(
            &crypto,
            &op,
            2,
            chunk,
            &data[chunk as usize..2 * chunk as usize],
            total,
        )
        .await
        .unwrap_or_else(|e| panic!("{label}: identical retry must succeed: {e}"));
        upload(
            &crypto,
            &op,
            3,
            2 * chunk,
            &data[2 * chunk as usize..],
            total,
        )
        .await
        .unwrap_or_else(|e| panic!("{label}: final chunk: {e}"));
        inner.assert_no_conflicting_ciphertext();
    }
}

#[tokio::test]
async fn new_session_after_source_change_gets_a_fresh_nonce() {
    let inner = RecordingProvider::new(UploadTopology::ParallelParts, ChunkAlignment::Arbitrary);
    let crypto = crypto_over(&inner);
    let total = 2 * BLOCK;
    let op = begin(&crypto, "restart", total, total).await;
    inner.fail_next.store(1, Ordering::SeqCst);
    assert!(
        upload(&crypto, &op, 1, 0, &plaintext(total, 3), total)
            .await
            .is_err()
    );
    crypto.abort_upload(&op).await.unwrap();

    // The engine restarts the operation with a new session (and so a new header).
    let op2 = begin(&crypto, "restart", total, total).await;
    upload(&crypto, &op2, 1, 0, &plaintext(total, 4), total)
        .await
        .unwrap();
    inner.assert_no_conflicting_ciphertext();
}

#[tokio::test]
async fn retry_of_a_block_whose_tag_was_dropped_fails_closed_with_session_expired() {
    let inner = RecordingProvider::new(UploadTopology::ParallelParts, ChunkAlignment::Arbitrary);
    let crypto = crypto_over(&inner).with_ledger_block_cap(4);
    let chunk = 4 * BLOCK;
    let total = 12 * BLOCK;
    let data = plaintext(total, 5);
    let op = begin(&crypto, "capped", total, chunk).await;
    for part in 0..2u64 {
        let range = (part * chunk) as usize..((part + 1) * chunk) as usize;
        upload(
            &crypto,
            &op,
            part as u32 + 1,
            part * chunk,
            &data[range],
            total,
        )
        .await
        .unwrap();
    }
    // Blocks of part 1 were acknowledged and dropped past the cap: re-sending them cannot be
    // checked, so the session must restart with a fresh nonce rather than risk reuse.
    let err = upload(&crypto, &op, 1, 0, &data[..chunk as usize], total)
        .await
        .unwrap_err();
    assert_eq!(err.retry, rship_core::RetryClass::SessionExpired, "{err}");
    // In-flight and recent blocks are still checked exactly.
    let range = (2 * chunk) as usize..total as usize;
    upload(&crypto, &op, 3, 2 * chunk, &data[range], total)
        .await
        .unwrap();
    inner.assert_no_conflicting_ciphertext();
}
