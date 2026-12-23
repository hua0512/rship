//! Regression tests for the 2026-12 object-store review: listing / delete safety contracts,
//! strict listing bodies, committed mtimes, SSE-KMS ETags, ranged-read validation and
//! listed keys that cannot be represented as paths.

use axum::http::StatusCode;
use futures::StreamExt;
use md5::{Digest as _, Md5};
use rship_backends::local::LocalBackend;
use rship_backends::s3::{PayloadSigningMode, S3Backend, S3Config, S3Credentials, S3Provider};
use rship_core::ErrorKind;
use rship_core::backend::{BackendPath, ReconcileOutcome, StorageBackend};
use rship_core::buffer::BufferPool;
use rship_core::clock::{Clock, SystemClock};
use rship_core::conformance::{
    assert_dir_delete_is_non_recursive, assert_missing_bucket_is_not_found,
};
use rship_core::engine::{CancelFlag, EngineConfig, RunReport, TransferEngine};
use rship_core::path::RelPath;
use rship_core::source::DataSource;
use rship_core::state::{DstPrecondition, JobMode, OperationRecord, OperationState, SourceVersion};
use rship_core::types::{ByteRange, EntryKind, HashKind};
use rship_state::{SqliteSyncIndex, StateActor};
use rship_transport::{HttpTransport, TransportConfig};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::common::InjectedFault;
use crate::mock_server::{Conversion, MockS3Object, MockS3Server, mock_last_modified, mock_now_ns};

fn transport() -> HttpTransport {
    HttpTransport::new(TransportConfig::default()).unwrap()
}

fn backend(cfg: S3Config) -> Arc<S3Backend> {
    Arc::new(S3Backend::new(cfg, transport(), None).unwrap())
}

fn seed(srv: &MockS3Server, key: &str, data: &[u8]) {
    let etag = format!("\"{}\"", hex::encode(Md5::digest(data)));
    seed_with(srv, key, data, &etag, &mock_last_modified(mock_now_ns()));
}

fn seed_with(srv: &MockS3Server, key: &str, data: &[u8], etag: &str, last_modified: &str) {
    srv.state.lock().unwrap().objects.insert(
        key.to_string(),
        MockS3Object {
            data: data.to_vec(),
            etag: etag.to_string(),
            last_modified: last_modified.to_string(),
            metadata: HashMap::new(),
            checksum_crc64nvme: None,
            checksum_crc32c: None,
        },
    );
}

async fn collect(
    backend: &S3Backend,
    prefix: &str,
) -> rship_core::Result<Vec<rship_core::types::Entry>> {
    let mut stream = backend
        .list_stream(&RelPath::parse(prefix).unwrap(), true)
        .await?;
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        out.push(item?);
    }
    Ok(out)
}

fn write_old_file(path: &Path, data: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, data).unwrap();
    let f = std::fs::File::options().write(true).open(path).unwrap();
    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
        .unwrap();
}

async fn sync_once(
    src: Arc<dyn StorageBackend>,
    dst: Arc<dyn StorageBackend>,
    journal: &Arc<StateActor>,
    job: &str,
) -> RunReport {
    let engine = TransferEngine::new(
        src,
        dst,
        journal.clone(),
        BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    );
    let cfg = EngineConfig::new(job, JobMode::Sync, "src", "dst");
    engine
        .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
        .await
        .unwrap()
}

// -------------------------------------------------------------------------------------
// Contracts C1 / C2
// -------------------------------------------------------------------------------------

#[tokio::test]
async fn s3_contract_missing_bucket_is_not_found_from_the_call() {
    let srv = MockS3Server::start("real-bucket", "us-east-1").await;
    for split in [1, 4] {
        let mut cfg = srv.config(S3Provider::Aws, "no-such-bucket", "us-east-1");
        cfg.list_prefix_concurrency = split;
        let b = backend(cfg);
        assert_missing_bucket_is_not_found(b.clone() as Arc<dyn StorageBackend>).await;
        let err = b
            .list_ordered_page(&RelPath::root(), None, None, 100)
            .await
            .expect_err("ordered listing of a missing bucket");
        assert_eq!(err.kind, ErrorKind::NotFound);
    }

    // An empty key prefix inside an existing bucket is a valid, empty listing.
    let b = backend(srv.config(S3Provider::Aws, "real-bucket", "us-east-1"));
    assert!(collect(&b, "nothing/here").await.unwrap().is_empty());
}

#[tokio::test]
async fn s3_contract_dir_delete_is_non_recursive() {
    let srv = MockS3Server::start("c2-bucket", "us-east-1").await;
    let b = backend(
        srv.config(S3Provider::Aws, "c2-bucket", "us-east-1")
            .with_directory_markers(true),
    );
    let clock: Arc<dyn Clock> = SystemClock::shared();
    assert_dir_delete_is_non_recursive(b.clone() as Arc<dyn StorageBackend>, clock).await;

    // A child the listing hides (its key cannot be represented as a path) still blocks
    // the delete, as does a child without a directory marker of its own.
    b.mkdir(&RelPath::parse("hidden").unwrap()).await.unwrap();
    seed(&srv, "hidden/../escape.txt", b"x");
    let dir = BackendPath::from_rel(RelPath::parse("hidden").unwrap())
        .with_kind(Some(EntryKind::Directory));
    let err = b.delete(&dir).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty);
    assert!(srv.state.lock().unwrap().objects.contains_key("hidden/"));
    assert!(
        srv.state
            .lock()
            .unwrap()
            .objects
            .contains_key("hidden/../escape.txt")
    );

    // `delete_batch` follows the same contract, and removes a directory whose children
    // are in the same batch (files first).
    let failures = b.delete_batch(std::slice::from_ref(&dir)).await.unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].1.kind, ErrorKind::DirectoryNotEmpty);

    b.mkdir(&RelPath::parse("batch").unwrap()).await.unwrap();
    seed(&srv, "batch/a.txt", b"a");
    let failures = b
        .delete_batch(&[
            BackendPath::from_rel(RelPath::parse("batch").unwrap())
                .with_kind(Some(EntryKind::Directory)),
            BackendPath::from_rel(RelPath::parse("batch/a.txt").unwrap())
                .with_kind(Some(EntryKind::File)),
        ])
        .await
        .unwrap();
    assert!(failures.is_empty(), "{failures:?}");
    let g = srv.state.lock().unwrap();
    assert!(!g.objects.contains_key("batch/"));
    assert!(!g.objects.contains_key("batch/a.txt"));
}

// -------------------------------------------------------------------------------------
// Finding 4: a 200 that is not a complete listing is an error, never an empty last page
// -------------------------------------------------------------------------------------

#[tokio::test]
async fn s3_list_rejects_200_bodies_that_are_not_a_listing() {
    let srv = MockS3Server::start("strict-bucket", "us-east-1").await;
    seed(&srv, "a.txt", b"a");
    let mut cfg = srv.config(S3Provider::Aws, "strict-bucket", "us-east-1");
    cfg.max_retries = 1;
    let b = backend(cfg);
    let faults = srv.fault_injector();

    let bad_bodies = [
        "",
        "{}",
        "<html><body>Please sign in to the hotel Wi-Fi</body></html>",
        "<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a.txt</Key>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a.txt</Key><Size>x</Size></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a.txt</Key></Contents></ListBucketResult>",
    ];
    for body in bad_bodies {
        faults.clear_queues();
        faults.push_many(
            "ListObjectsV2",
            std::iter::repeat_n(InjectedFault::json_error(StatusCode::OK, body), 4),
        );
        let err = collect(&b, "")
            .await
            .expect_err(&format!("200 body {body:?} must not list as empty"));
        assert_ne!(err.kind, ErrorKind::NotFound, "{body:?}");
    }

    // An `<Error>` document inside a `200` is classified like the error it carries.
    faults.clear_queues();
    faults.push(
        "ListObjectsV2",
        InjectedFault::ok_200_xml_error("NoSuchBucket", "The specified bucket does not exist"),
    );
    let err = collect(&b, "").await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::NotFound);

    faults.clear_queues();
    assert_eq!(collect(&b, "").await.unwrap().len(), 1);
}

#[tokio::test]
async fn s3_list_failure_on_a_later_page_is_an_error_item() {
    let srv = MockS3Server::start("pages-bucket", "us-east-1").await;
    for i in 0..1001 {
        seed(&srv, &format!("k/{i:05}.txt"), b"x");
    }
    let mut cfg = srv.config(S3Provider::Aws, "pages-bucket", "us-east-1");
    cfg.max_retries = 1;
    let b = backend(cfg);
    let faults = srv.fault_injector();
    faults.push(
        "ListObjectsV2",
        InjectedFault::slow_finalize(Duration::ZERO),
    );
    faults.push_many(
        "ListObjectsV2",
        std::iter::repeat_n(InjectedFault::json_error(StatusCode::OK, "{}"), 4),
    );
    let mut stream = b.list_stream(&RelPath::root(), true).await.unwrap();
    let mut ok = 0;
    let mut err = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(_) => ok += 1,
            Err(e) => err = Some(e),
        }
    }
    assert_eq!(ok, 1000);
    assert!(
        err.is_some(),
        "a failed second page must surface as an error item"
    );
}

#[tokio::test]
async fn s3_list_prefix_split_sub_prefix_failure_is_an_error_item() {
    let srv = MockS3Server::start("split-bucket", "us-east-1").await;
    for d in ["a", "b", "c"] {
        seed(&srv, &format!("{d}/f.txt"), b"x");
    }
    let mut cfg = srv.config(S3Provider::Aws, "split-bucket", "us-east-1");
    cfg.list_prefix_concurrency = 4;
    cfg.max_retries = 0;
    let b = backend(cfg);
    let faults = srv.fault_injector();
    // Top-level probe succeeds, then one sub-prefix listing fails.
    faults.push(
        "ListObjectsV2",
        InjectedFault::slow_finalize(Duration::ZERO),
    );
    faults.push(
        "ListObjectsV2",
        InjectedFault::xml_error(StatusCode::FORBIDDEN, "AccessDenied", "denied"),
    );
    let mut stream = b.list_stream(&RelPath::root(), true).await.unwrap();
    let mut saw_err = false;
    while let Some(item) = stream.next().await {
        saw_err |= item.is_err();
    }
    assert!(
        saw_err,
        "a failed sub-prefix listing must not end as a complete listing"
    );
}

// -------------------------------------------------------------------------------------
// Finding 2 + mtime: committed mtime is what a later listing / stat reports
// -------------------------------------------------------------------------------------

#[tokio::test]
async fn s3_stat_and_listing_agree_on_mtime_when_listing_has_milliseconds() {
    let srv = MockS3Server::start("mtime-bucket", "us-east-1").await;
    seed_with(
        &srv,
        "ms.txt",
        b"ms",
        &format!("\"{}\"", hex::encode(Md5::digest(b"ms"))),
        "2026-11-24T12:00:00.789Z",
    );
    let b = backend(srv.config(S3Provider::Minio, "mtime-bucket", "us-east-1"));
    let listed = collect(&b, "").await.unwrap();
    let stat = b
        .stat(&BackendPath::from_rel(RelPath::parse("ms.txt").unwrap()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(listed[0].mtime_ns, stat.mtime_ns);
    // 2026-11-24T12:00:00Z: milliseconds dropped, as `HeadObject` reports.
    assert_eq!(stat.mtime_ns, 1_795_521_600_000_000_000);
    let page = b
        .list_ordered_page(&RelPath::root(), None, None, 10)
        .await
        .unwrap();
    assert_eq!(page.entries[0].mtime_ns, stat.mtime_ns);
}

/// AWS stamps a multipart object with the time the upload was INITIATED and returns no
/// `Last-Modified` on Complete; a single PUT is stamped with the time the request started.
/// Both uploads here take over two seconds, so recording the response `Date` would never
/// match the listing and every sync would upload the files again.
#[tokio::test]
async fn s3_slow_uploads_record_listed_mtime_and_second_sync_transfers_nothing() {
    let srv = MockS3Server::start("resync-bucket", "us-east-1").await;
    let mut cfg = srv.config(S3Provider::Aws, "resync-bucket", "us-east-1");
    cfg.payload_signing = PayloadSigningMode::Unsigned;
    cfg.single_shot_max_bytes = Some(64 * 1024);
    cfg.min_part_bytes_override = Some(64 * 1024);
    cfg.default_chunk_size = Some(64 * 1024);
    let dst = backend(cfg);

    let tmp = tempfile::TempDir::new().unwrap();
    let src_dir = tmp.path().join("src");
    write_old_file(&src_dir.join("small.bin"), &vec![7u8; 1024]);
    write_old_file(
        &src_dir.join("big.bin"),
        &(0..200 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>(),
    );
    let local: Arc<dyn StorageBackend> = Arc::new(LocalBackend::new("local", &src_dir).unwrap());
    let journal = Arc::new(StateActor::open(&tmp.path().join("state")).unwrap());

    let faults = srv.fault_injector();
    faults.push(
        "CompleteMultipartUpload",
        InjectedFault::slow_finalize(Duration::from_millis(2100)),
    );
    faults.push(
        "PutObject",
        InjectedFault::slow_finalize(Duration::from_millis(2100)),
    );
    let dst: Arc<dyn StorageBackend> = dst;
    let r1 = sync_once(local.clone(), dst.clone(), &journal, "resync").await;
    assert!(r1.errors.is_empty(), "{:?}", r1.errors);
    assert_eq!(r1.files_transferred, 2);
    assert_eq!(
        srv.state.lock().unwrap().counters.complete_multipart_calls,
        1
    );

    let r2 = sync_once(local, dst, &journal, "resync").await;
    assert!(r2.errors.is_empty(), "{:?}", r2.errors);
    assert_eq!(
        r2.files_transferred, 0,
        "a second sync must not upload unchanged files again"
    );
    journal.shutdown().await.unwrap();
}

// -------------------------------------------------------------------------------------
// Finding 3: SSE-KMS ETags are not MD5s
// -------------------------------------------------------------------------------------

/// Bucket default SSE-KMS (nothing in the remote config): listed 32-hex ETags must not
/// be reported as MD5s. As a source they would be sent as `Content-MD5` (every
/// single-part copy fails with `BadDigest`); as a destination every object would look
/// changed on every run.
#[tokio::test]
async fn s3_bucket_default_kms_etags_are_not_md5_as_source_or_destination() {
    let kms_srv = MockS3Server::start("kms-bucket", "us-east-1").await;
    kms_srv.state.lock().unwrap().faults.sse_kms_mode = true;
    let plain_srv = MockS3Server::start("plain-bucket", "us-east-1").await;
    let mut kms_cfg = kms_srv.config(S3Provider::Aws, "kms-bucket", "us-east-1");
    kms_cfg.payload_signing = PayloadSigningMode::Unsigned;
    kms_cfg.send_upload_checksum = false;
    let mut plain_cfg = plain_srv.config(S3Provider::Aws, "plain-bucket", "us-east-1");
    plain_cfg.payload_signing = PayloadSigningMode::Unsigned;
    plain_cfg.send_upload_checksum = false;
    let kms = backend(kms_cfg);
    let plain = backend(plain_cfg);

    // Objects written by another tool under the bucket's default KMS encryption.
    for (k, data) in [("a.txt", b"alpha".as_slice()), ("b/c.txt", b"charlie")] {
        let mut salted = data.to_vec();
        salted.extend_from_slice(b"\0kms-data-key");
        seed_with(
            &kms_srv,
            k,
            data,
            &format!("\"{}\"", hex::encode(Md5::digest(&salted))),
            &mock_last_modified(mock_now_ns() - 10_000_000_000),
        );
    }
    let listed = collect(&kms, "").await.unwrap();
    assert!(listed.iter().all(|e| e.checksum.is_none()), "{listed:?}");
    assert_eq!(
        kms_srv
            .state
            .lock()
            .unwrap()
            .counters
            .get_bucket_encryption_calls,
        1
    );

    let tmp = tempfile::TempDir::new().unwrap();
    let journal = Arc::new(StateActor::open(&tmp.path().join("state")).unwrap());
    let kms_dyn: Arc<dyn StorageBackend> = kms.clone();
    let plain_dyn: Arc<dyn StorageBackend> = plain.clone();
    let r1 = sync_once(kms_dyn.clone(), plain_dyn.clone(), &journal, "kms-src").await;
    assert!(r1.errors.is_empty(), "{:?}", r1.errors);
    assert_eq!(r1.files_transferred, 2);

    // Destination with default KMS: the second run must not upload again. (Sources are
    // old enough not to be "racily clean" against the scan start.)
    let src_srv = MockS3Server::start("plain-src", "us-east-1").await;
    let mut src_cfg = src_srv.config(S3Provider::Aws, "plain-src", "us-east-1");
    src_cfg.payload_signing = PayloadSigningMode::Unsigned;
    src_cfg.send_upload_checksum = false;
    let plain_src: Arc<dyn StorageBackend> = backend(src_cfg);
    let old = mock_last_modified(mock_now_ns() - 10_000_000_000);
    for (k, data) in [("x1.txt", b"x-one".as_slice()), ("d/x2.txt", b"x-two")] {
        seed_with(
            &src_srv,
            k,
            data,
            &format!("\"{}\"", hex::encode(Md5::digest(data))),
            &old,
        );
    }
    let local_dir = tmp.path().join("local");
    write_old_file(&local_dir.join("x.txt"), b"xray");
    let local: Arc<dyn StorageBackend> = Arc::new(LocalBackend::new("local", &local_dir).unwrap());
    let r2 = sync_once(plain_src.clone(), kms_dyn.clone(), &journal, "kms-dst").await;
    assert!(r2.errors.is_empty(), "{:?}", r2.errors);
    let r3 = sync_once(plain_src, kms_dyn.clone(), &journal, "kms-dst").await;
    assert!(r3.errors.is_empty(), "{:?}", r3.errors);
    assert_eq!(
        r3.files_transferred, 0,
        "KMS destination re-uploaded unchanged files"
    );
    let r4 = sync_once(local.clone(), kms_dyn.clone(), &journal, "local-kms").await;
    assert!(r4.errors.is_empty(), "{:?}", r4.errors);
    let r5 = sync_once(local, kms_dyn, &journal, "local-kms").await;
    assert_eq!(r5.files_transferred, 0);
    journal.shutdown().await.unwrap();
}

#[tokio::test]
async fn s3_kms_detected_by_sampling_when_bucket_encryption_is_unreadable() {
    let srv = MockS3Server::start("kms-denied", "us-east-1").await;
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.sse_kms_mode = true;
        g.faults.deny_get_bucket_encryption = true;
    }
    let kms = backend(srv.config(S3Provider::Aws, "kms-denied", "us-east-1"));
    seed_with(
        &srv,
        "k.txt",
        b"k",
        "\"0123456789abcdef0123456789abcdef\"",
        &mock_last_modified(mock_now_ns()),
    );
    let listed = collect(&kms, "").await.unwrap();
    assert_eq!(listed[0].checksum, None);
    assert_eq!(srv.state.lock().unwrap().counters.head_object_calls, 1);

    // A plain bucket whose encryption config is unreadable keeps listed MD5s.
    let srv2 = MockS3Server::start("plain-denied", "us-east-1").await;
    srv2.state.lock().unwrap().faults.deny_get_bucket_encryption = true;
    seed(&srv2, "p.txt", b"p");
    let plain = backend(srv2.config(S3Provider::Aws, "plain-denied", "us-east-1"));
    let listed = collect(&plain, "").await.unwrap();
    assert_eq!(
        listed[0].checksum.as_ref().map(|c| c.kind),
        Some(HashKind::Md5)
    );
    // The probe runs once per backend instance.
    let _ = collect(&plain, "").await.unwrap();
    let g = srv2.state.lock().unwrap();
    assert_eq!(g.counters.get_bucket_encryption_calls, 1);
    assert_eq!(g.counters.head_object_calls, 1);
}

// -------------------------------------------------------------------------------------
// Finding 9: ranged reads check Content-Range
// -------------------------------------------------------------------------------------

#[tokio::test]
async fn s3_range_reader_rejects_a_206_for_another_range() {
    let srv = MockS3Server::start("range-bucket", "us-east-1").await;
    let data: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    seed(&srv, "r.bin", &data);
    let b = backend(srv.config(S3Provider::Aws, "range-bucket", "us-east-1"));
    let DataSource::RemoteRangeReadable(reader) = b
        .open_read(
            &BackendPath::from_rel(RelPath::parse("r.bin").unwrap()),
            None,
        )
        .await
        .unwrap()
    else {
        panic!("expected a range reader");
    };
    srv.state.lock().unwrap().faults.shift_next_range_reply = true;
    let err = reader
        .open_range(ByteRange {
            offset: 100,
            len: 200,
        })
        .await
        .err()
        .expect("a 206 for bytes 101-300 must not be accepted for bytes 100-299");
    assert_eq!(err.kind, ErrorKind::Protocol);

    let mut ok = reader
        .open_range(ByteRange {
            offset: 100,
            len: 200,
        })
        .await
        .unwrap();
    let mut got = Vec::new();
    while let Some(c) = ok.next().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(got, data[100..300]);
}

// -------------------------------------------------------------------------------------
// Finding 8: keys that cannot be represented as paths
// -------------------------------------------------------------------------------------

#[tokio::test]
async fn s3_unrepresentable_keys_are_skipped_without_ending_the_listing() {
    let srv = MockS3Server::start("dots-bucket", "us-east-1").await;
    seed(&srv, "a/../escape.txt", b"x");
    seed(&srv, "a/./self.txt", b"y");
    seed(&srv, "a/ok.txt", b"z");
    seed(&srv, "b.txt", b"b");
    for split in [1, 4] {
        let mut cfg = srv.config(S3Provider::Aws, "dots-bucket", "us-east-1");
        cfg.list_prefix_concurrency = split;
        let b = backend(cfg);
        let mut paths: Vec<String> = collect(&b, "")
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.nfc_path.as_str().to_string())
            .collect();
        paths.sort();
        assert_eq!(paths, vec!["a/ok.txt", "b.txt"], "split={split}");
    }
    // The directory holding them is never deleted: its raw keys are children.
    let b = backend(srv.config(S3Provider::Aws, "dots-bucket", "us-east-1"));
    b.delete(
        &BackendPath::from_rel(RelPath::parse("a/ok.txt").unwrap())
            .with_kind(Some(EntryKind::File)),
    )
    .await
    .unwrap();
    let err = b
        .delete(
            &BackendPath::from_rel(RelPath::parse("a").unwrap())
                .with_kind(Some(EntryKind::Directory)),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty);
}

#[tokio::test]
async fn s3_batch_delete_distinguishes_cr_crlf_and_lf() {
    let srv = MockS3Server::start("cr-bucket", "us-east-1").await;
    let b = backend(srv.config(S3Provider::Aws, "cr-bucket", "us-east-1"));
    for key in ["a\rb", "a\r\nb", "a\nb"] {
        seed(&srv, key, b"value");
    }
    let to_delete = ["a\rb", "a\r\nb"].map(|key| {
        BackendPath::from_rel(RelPath::parse(key).unwrap()).with_kind(Some(EntryKind::File))
    });
    assert!(b.delete_batch(&to_delete).await.unwrap().is_empty());
    let g = srv.state.lock().unwrap();
    assert_eq!(g.objects.len(), 1);
    assert_eq!(g.objects["a\nb"].data, b"value");
}

#[tokio::test]
async fn s3_split_listing_stops_dispatching_after_failed_first_wave() {
    let srv = MockS3Server::start("bounded", "us-east-1").await;
    for i in 0..64 {
        seed(&srv, &format!("d{i}/f"), b"x");
    }
    let mut cfg = srv.config(S3Provider::Aws, "bounded", "us-east-1");
    cfg.list_prefix_concurrency = 2;
    cfg.max_retries = 0;
    let b = backend(cfg);
    let faults = srv.fault_injector();
    faults.push(
        "ListObjectsV2",
        InjectedFault::slow_finalize(Duration::ZERO),
    );
    faults.push_many(
        "ListObjectsV2",
        std::iter::repeat_n(
            InjectedFault::xml_error(StatusCode::FORBIDDEN, "AccessDenied", "denied"),
            64,
        ),
    );
    assert!(collect(&b, "").await.is_err());
    assert!(srv.state.lock().unwrap().counters.list_objects_calls <= 3);
}

#[tokio::test]
async fn s3_mkdir_preserves_nonempty_trailing_slash_keys() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let b = backend(
        srv.config(S3Provider::Aws, "dirs", "us-east-1")
            .with_directory_markers(true),
    );
    seed(&srv, "file/", b"keep");
    assert!(b.mkdir(&RelPath::parse("file").unwrap()).await.is_err());
    assert_eq!(srv.state.lock().unwrap().objects["file/"].data, b"keep");
    let dir = RelPath::parse("dir").unwrap();
    b.mkdir(&dir).await.unwrap();
    b.mkdir(&dir).await.unwrap();
}

#[tokio::test]
async fn s3_dir_cleanup_only_deletes_a_verified_marker() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let b = backend(
        srv.config(S3Provider::Aws, "dirs", "us-east-1")
            .with_directory_markers(true),
    );
    seed(&srv, "file/", b"keep");
    let path = BackendPath::from_rel(RelPath::parse("file").unwrap());
    for candidate in [
        path.clone(),
        path.clone().with_kind(Some(EntryKind::Directory)),
    ] {
        assert_eq!(
            b.delete(&candidate).await.unwrap_err().kind,
            ErrorKind::DirectoryNotEmpty
        );
        assert_eq!(srv.state.lock().unwrap().objects["file/"].data, b"keep");
    }
    assert!(b.stat(&path).await.unwrap().is_none());
    let page = b
        .list_ordered_page(&RelPath::root(), None, None, 10)
        .await
        .unwrap();
    let listed = &page.entries[0];
    assert_eq!(
        (listed.kind, listed.raw_path(), listed.size),
        (EntryKind::File, "file/", 4)
    );
    let raw = BackendPath::from_entry(listed);
    let entry = b.stat(&raw).await.unwrap().unwrap();
    assert_eq!(
        (entry.kind, entry.raw_path(), entry.size),
        (EntryKind::File, "file/", 4)
    );
    b.delete(&raw).await.unwrap();
    assert!(!srv.state.lock().unwrap().objects.contains_key("file/"));
}

#[tokio::test]
async fn s3_dir_cleanup_preserves_a_replaced_marker() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let b = backend(
        srv.config(S3Provider::Aws, "dirs", "us-east-1")
            .with_directory_markers(true),
    );
    let dir =
        BackendPath::from_rel(RelPath::parse("dir").unwrap()).with_kind(Some(EntryKind::Directory));
    b.mkdir(&dir.nfc_path).await.unwrap();
    b.delete(&dir).await.unwrap();
    assert!(!srv.state.lock().unwrap().objects.contains_key("dir/"));
    srv.state.lock().unwrap().faults.replace_before_delete = true;
    b.delete(&dir).await.unwrap();
    assert!(
        srv.state.lock().unwrap().faults.replace_before_delete,
        "absent marker must not trigger DELETE"
    );
    b.mkdir(&dir.nfc_path).await.unwrap();
    assert_eq!(
        b.delete(&dir).await.unwrap_err().kind,
        ErrorKind::PreconditionFailed
    );
    assert_eq!(srv.state.lock().unwrap().objects["dir/"].data, b"new");
}

#[tokio::test]
async fn parity_implicit_directory_is_virtual() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let b = backend(srv.config(S3Provider::Aws, "dirs", "us-east-1"));
    let state = &srv.state;
    b.mkdir(&RelPath::parse("empty").unwrap()).await.unwrap();
    assert!(!state.lock().unwrap().objects.contains_key("empty/"));
}

#[tokio::test]
async fn parity_legacy_list_pagination_and_backslash() {
    let srv = MockS3Server::start("legacy", "us-east-1").await;
    let b = backend(
        srv.config(S3Provider::Generic, "legacy", "us-east-1")
            .with_list_url_encode(false)
            .with_requester_pays(true)
            .with_list_version(1)
            .with_list_chunk(1),
    );
    for name in ["a", "b", r"c\d"] {
        seed(&srv, name, b"abc")
    }
    let entries = collect(&b, "").await.unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[2].nfc_path.as_str(), "c＼d");
    assert_eq!(b.ordered_wire_path(entries[2].raw_path()), r"c\d");
    let path = BackendPath::from_entry(&entries[2]);
    assert_eq!(b.stat(&path).await.unwrap().unwrap().size, 3);
    assert_eq!(
        srv.state.lock().unwrap().counters.list_requests,
        vec![(true, 1); 3]
    );
    assert_eq!(
        srv.state.lock().unwrap().counters.unencoded_requester_lists,
        3
    );
}

#[tokio::test]
async fn parity_upload_creates_enabled_parent_markers() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let b = backend(
        srv.config(S3Provider::Aws, "dirs", "us-east-1")
            .with_directory_markers(true),
    );
    let state = &srv.state;
    let init = rship_core::backend::UploadInit {
        op_id: "nested".into(),
        dst_path: RelPath::parse("one/two/file").unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 3,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 4096,
        checksums: vec![],
        precondition: rship_core::state::DstPrecondition::Absent,
        src_etag: None,
    };
    b.put_single_shot(
        &init,
        Box::pin(futures::stream::once(async {
            Ok(bytes::Bytes::from_static(b"abc"))
        })),
    )
    .await
    .unwrap();
    for dir in ["one/", "one/two/"] {
        assert!(state.lock().unwrap().objects.contains_key(dir), "{dir}");
    }
}

#[tokio::test]
async fn stat_finds_child_behind_nonempty_marker_with_tiny_pages() {
    let srv = MockS3Server::start("s3test", "us-east-1").await;
    seed(&srv, "x/", b"payload");
    seed(&srv, "x/child", b"keep");
    for limit in [2, 1] {
        let b = backend(
            srv.config(S3Provider::Aws, "s3test", "us-east-1")
                .with_list_chunk(limit),
        );
        let res = b
            .stat(&BackendPath::from_rel(RelPath::parse("x").unwrap()))
            .await;
        assert!(res.unwrap().is_some_and(|e| e.kind == EntryKind::Directory));
        let page = b
            .list_ordered_page(&RelPath::root(), None, None, 100)
            .await
            .unwrap();
        assert_eq!(page.is_truncated, limit == 1);
    }
}

// -------------------------------------------------------------------------------------
// Directory markers
// -------------------------------------------------------------------------------------

fn dir_path(name: &str) -> BackendPath {
    BackendPath::from_rel(RelPath::parse(name).unwrap()).with_kind(Some(EntryKind::Directory))
}

async fn upload(b: &S3Backend, path: &str) -> rship_core::Result<rship_core::types::Entry> {
    let init = rship_core::backend::UploadInit {
        op_id: format!("up-{path}"),
        dst_path: RelPath::parse(path).unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 3,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 4096,
        checksums: vec![],
        precondition: rship_core::state::DstPrecondition::Any,
        src_etag: None,
    };
    let body = futures::stream::once(async { Ok(bytes::Bytes::from_static(b"abc")) });
    b.put_single_shot(&init, Box::pin(body)).await
}

/// Markers enabled, no HTTP retries.
fn marker_backend(srv: &MockS3Server, provider: S3Provider) -> Arc<S3Backend> {
    let mut cfg = srv
        .config(provider, "dirs", "us-east-1")
        .with_directory_markers(true);
    cfg.max_retries = 0;
    backend(cfg)
}

#[tokio::test]
async fn s3_markers_work_on_providers_without_conditional_requests() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.forbid_if_none_match = true;
        g.faults.forbid_delete_if_match = true;
    }
    let b = marker_backend(&srv, S3Provider::Wasabi);
    let dir = RelPath::parse("a/b").unwrap();
    b.mkdir(&dir).await.unwrap();
    b.mkdir(&dir).await.unwrap();
    upload(&b, "c/d/file").await.unwrap();
    for key in ["a/", "a/b/", "c/", "c/d/", "c/d/file"] {
        assert!(srv.state.lock().unwrap().objects.contains_key(key), "{key}");
    }
    b.delete(&dir_path("a/b")).await.unwrap();
    assert!(!srv.state.lock().unwrap().objects.contains_key("a/b/"));

    // Without `If-None-Match` a stored object is found by asking first, never overwritten.
    seed(&srv, "file/", b"keep");
    assert_eq!(
        b.mkdir(&RelPath::parse("file").unwrap())
            .await
            .unwrap_err()
            .kind,
        ErrorKind::PreconditionFailed
    );
    upload(&b, "file/child").await.unwrap();
    assert_eq!(srv.state.lock().unwrap().objects["file/"].data, b"keep");
    assert_eq!(
        srv.state.lock().unwrap().counters.seen_if_none_match_count,
        0
    );

    // Without `If-Match` the marker is read again before it is deleted: here the listing
    // still shows the empty marker that `late/` replaced.
    seed(&srv, "late/", b"keep");
    srv.fault_injector().push(
        "ListObjectsV2",
        InjectedFault::json_error(
            StatusCode::OK,
            "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>late/</Key><LastModified>2026-11-24T00:00:00.000Z</LastModified><ETag>&quot;d41d8cd98f00b204e9800998ecf8427e&quot;</ETag><Size>0</Size></Contents></ListBucketResult>",
        ),
    );
    assert_eq!(
        b.delete(&dir_path("late")).await.unwrap_err().kind,
        ErrorKind::DirectoryNotEmpty
    );
    assert_eq!(srv.state.lock().unwrap().objects["late/"].data, b"keep");
}

#[tokio::test]
async fn s3_uploads_write_each_ancestor_marker_once() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let b = marker_backend(&srv, S3Provider::Aws);
    for i in 0..10 {
        upload(&b, &format!("a/b/c/d/{i}")).await.unwrap();
    }
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(g.counters.put_object_calls, 10 + 4);
        assert_eq!(g.counters.head_object_calls, 0);
    }

    // A new backend finds the markers in place and does not need to read them.
    let again = marker_backend(&srv, S3Provider::Aws);
    upload(&again, "a/b/c/d/x").await.unwrap();
    upload(&again, "a/b/c/d/y").await.unwrap();
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(g.counters.put_object_calls, 14 + 4 + 2);
        assert_eq!(g.counters.head_object_calls, 0);
    }

    // Deleting a directory forgets its marker.
    upload(&b, "gone/f").await.unwrap();
    b.delete(
        &BackendPath::from_rel(RelPath::parse("gone/f").unwrap()).with_kind(Some(EntryKind::File)),
    )
    .await
    .unwrap();
    b.delete(&dir_path("gone")).await.unwrap();
    assert!(!srv.state.lock().unwrap().objects.contains_key("gone/"));
    upload(&b, "gone/f").await.unwrap();
    assert!(srv.state.lock().unwrap().objects.contains_key("gone/"));
}

#[tokio::test]
async fn s3_upload_succeeds_when_ancestor_markers_cannot_be_written() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let b = marker_backend(&srv, S3Provider::Aws);
    let denied = || InjectedFault::xml_error(StatusCode::FORBIDDEN, "AccessDenied", "no");
    let faults = srv.fault_injector();
    faults.push_many("PutObject", [denied(), denied()]);
    upload(&b, "one/two/f").await.unwrap();
    // The refused markers are not tried again for the next file.
    upload(&b, "one/two/g").await.unwrap();
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(g.counters.put_object_calls, 2 + 2);
        assert!(g.objects.contains_key("one/two/g"));
        assert!(!g.objects.contains_key("one/two/"));
    }

    // A transient failure does not fail the upload either, and the next file tries again.
    faults.push(
        "PutObject",
        InjectedFault::xml_error(StatusCode::INTERNAL_SERVER_ERROR, "InternalError", "busy"),
    );
    upload(&b, "later/f").await.unwrap();
    assert!(!srv.state.lock().unwrap().objects.contains_key("later/"));
    upload(&b, "later/g").await.unwrap();
    assert!(srv.state.lock().unwrap().objects.contains_key("later/"));

    // An explicit mkdir reports the error of its own directory ...
    faults.push("PutObject", denied());
    let dir = RelPath::parse("one/two").unwrap();
    assert_eq!(
        b.mkdir(&dir).await.unwrap_err().kind,
        ErrorKind::PermissionDenied
    );
    // ... and creates it when that is possible, whatever its ancestors allow.
    b.mkdir(&dir).await.unwrap();
    assert!(srv.state.lock().unwrap().objects.contains_key("one/two/"));

    // A nonempty object at an ancestor key does not block uploads below it.
    seed(&srv, "file/", b"keep");
    upload(&b, "file/child").await.unwrap();
    assert_eq!(srv.state.lock().unwrap().objects["file/"].data, b"keep");
}

#[tokio::test]
async fn s3_concurrent_marker_writes_are_retried_not_reported() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let mut cfg = srv
        .config(S3Provider::Aws, "dirs", "us-east-1")
        .with_directory_markers(true);
    cfg.max_retries = 2;
    cfg.base_retry_delay = Duration::from_millis(1);
    cfg.max_retry_delay = Duration::from_millis(2);
    let b = backend(cfg);
    let dir = RelPath::parse("raced").unwrap();
    // 409: another request for the key is in progress, and nothing may be stored yet.
    srv.fault_injector().push(
        "PutObject",
        InjectedFault::xml_error(
            StatusCode::CONFLICT,
            "ConditionalRequestConflict",
            "The conditional request cannot succeed due to a conflicting operation.",
        ),
    );
    b.mkdir(&dir).await.unwrap();
    assert!(srv.state.lock().unwrap().objects.contains_key("raced/"));
    assert_eq!(srv.state.lock().unwrap().counters.head_object_calls, 0);

    // 412, but the marker is deleted before it is read back.
    let dir = RelPath::parse("removed").unwrap();
    srv.fault_injector().push(
        "PutObject",
        InjectedFault::xml_error(
            StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "exists",
        ),
    );
    b.mkdir(&dir).await.unwrap();
    assert!(srv.state.lock().unwrap().objects.contains_key("removed/"));
}

#[tokio::test]
async fn s3_directory_deletes_that_do_nothing_are_not_reported_as_deletes() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    seed(&srv, "old/", b"");
    let off = backend(srv.config(S3Provider::Aws, "dirs", "us-east-1"));
    let paths = [dir_path("old"), dir_path("virtual")];
    let outcome = off.delete_batch_detailed(&paths).await.unwrap();
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.already_gone, paths);
    assert!(srv.state.lock().unwrap().objects.contains_key("old/"));

    let tmp = tempfile::TempDir::new().unwrap();
    write_old_file(&tmp.path().join("f"), b"x");
    let src = Arc::new(LocalBackend::new("local", tmp.path()).unwrap());
    let state_dir = tempfile::TempDir::new().unwrap();
    let journal = Arc::new(StateActor::open(state_dir.path()).unwrap());
    let report = sync_once(src, off, &journal, "markers-off").await;
    assert_eq!(report.dirs_deleted, 0);
    assert_eq!(report.deletes_already_gone, 1);

    let on = marker_backend(&srv, S3Provider::Aws);
    let outcome = on.delete_batch_detailed(&paths).await.unwrap();
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.already_gone, [dir_path("virtual")]);
    assert!(!srv.state.lock().unwrap().objects.contains_key("old/"));
}

#[tokio::test]
async fn s3_v1_listing_keeps_spaces_in_the_next_marker() {
    let srv = MockS3Server::start("legacy", "us-east-1").await;
    let keys = [" a", "!b", "0", "c", "d ", "e"];
    for key in keys {
        seed(&srv, key, b"abc");
    }
    for chunk in [1, 5] {
        let b = backend(
            srv.config(S3Provider::Generic, "legacy", "us-east-1")
                .with_list_url_encode(false)
                .with_list_version(1)
                .with_list_chunk(chunk),
        );
        let listed: Vec<String> = collect(&b, "")
            .await
            .unwrap()
            .iter()
            .map(|e| b.ordered_wire_path(e.raw_path()).into_owned())
            .collect();
        assert_eq!(listed, keys, "list_chunk {chunk}");
    }
}

/// `HEAD` replies of objects stored with `Content-Encoding: gzip` keep their length, for
/// `stat`, directory markers and the check after an interrupted commit.
#[tokio::test]
async fn s3_head_reads_objects_stored_with_gzip_encoding() {
    for conversion in [Conversion::Never, Conversion::Google, Conversion::R2] {
        let srv = MockS3Server::start("dirs", "us-east-1").await;
        seed(&srv, "logs.gz", b"abc");
        seed(&srv, "dir/", b"");
        let etag = {
            let mut g = srv.state.lock().unwrap();
            g.faults.conversion = conversion;
            for object in g.objects.values_mut() {
                object
                    .metadata
                    .insert("content-encoding".into(), "gzip".into());
            }
            g.objects["logs.gz"].etag.clone()
        };
        let b = marker_backend(&srv, S3Provider::Generic);

        let file = b.stat(&dir_path("logs.gz")).await.unwrap().unwrap();
        assert_eq!((file.kind, file.size), (EntryKind::File, 3));
        let dir = b.stat(&dir_path("dir")).await.unwrap().unwrap();
        assert_eq!(dir.kind, EntryKind::Directory);
        b.mkdir(&RelPath::parse("dir").unwrap()).await.unwrap();

        // The old destination is still there, so the interrupted upload did not commit.
        let path = RelPath::parse("logs.gz").unwrap();
        let outcome = b
            .reconcile_operation(&OperationRecord {
                op_id: "op-new".into(),
                session_key: "session".into(),
                job_id: "job".into(),
                src_endpoint: "src://".into(),
                dst_endpoint: b.endpoint_identity(),
                src_raw_path: path.as_str().into(),
                dst_raw_path: path.as_str().into(),
                dst_nfc_path: path,
                src_version: SourceVersion {
                    size: 9,
                    mtime_ns: 0,
                    ctime_ns: None,
                    etag: None,
                    node_id: None,
                },
                dst_precondition: DstPrecondition::Existing {
                    node_id: None,
                    etag: Some(etag),
                    mtime_ns: 0,
                    size: 3,
                },
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: "s3".into(),
                session_token: None,
                backend_meta: String::new(),
                planned_chunk_size: 9,
                confirmed_offset: 0,
                state: OperationState::Active,
                created_at: 0,
                updated_at: 0,
                expires_at: None,
            })
            .await
            .unwrap();
        assert!(
            matches!(outcome, ReconcileOutcome::NotCommitted),
            "{outcome:?}"
        );
    }
}

/// Google Cloud Storage and Cloudflare R2 convert some objects unless they are asked for in the
/// form they are stored in, which differs from object to object.
#[tokio::test]
async fn s3_reads_objects_as_stored_from_servers_that_convert_them() {
    for conversion in [
        Conversion::Never,
        Conversion::Google,
        Conversion::R2,
        Conversion::NoLengths,
    ] {
        let srv = MockS3Server::start("dirs", "us-east-1").await;
        let objects: [(&str, &[u8]); 2] =
            [("notes.md", b"plain text"), ("logs.gz", b"stored gzip")];
        for (key, data) in objects {
            seed(&srv, key, data);
        }
        {
            let mut g = srv.state.lock().unwrap();
            g.faults.conversion = conversion;
            g.objects
                .get_mut("logs.gz")
                .unwrap()
                .metadata
                .insert("content-encoding".into(), "gzip".into());
        }
        let b = marker_backend(&srv, S3Provider::Generic);
        for entry in collect(&b, "").await.unwrap() {
            let name = entry.nfc_path.as_str();
            let (_, stored) = objects.iter().find(|(key, _)| *key == name).unwrap();
            let len = stored.len() as u64;
            let DataSource::RemoteRangeReadable(source) = b
                .open_read_entry(&entry, &BackendPath::from_entry(&entry), None)
                .await
                .unwrap()
            else {
                panic!("S3 sources are read by range");
            };
            let ranges: &[(u64, u64)] = if conversion == Conversion::NoLengths {
                &[(0, len)]
            } else {
                let stat = b.stat(&dir_path(name)).await.unwrap().unwrap();
                assert_eq!((stat.size, stat.etag), (len, entry.etag.clone()));
                &[(0, len), (2, 3), (5, len - 5)]
            };
            for &(offset, len) in ranges {
                let mut stream = source.open_range(ByteRange { offset, len }).await.unwrap();
                let mut got = Vec::new();
                while let Some(chunk) = stream.next().await {
                    got.extend_from_slice(&chunk.unwrap());
                }
                let want = &stored[offset as usize..(offset + len) as usize];
                assert_eq!(got, want, "{name} {offset}+{len} {conversion:?}");
            }
        }
    }
}

/// A server that accepts the `HEAD` and never answers costs one control timeout.
#[tokio::test]
async fn s3_head_has_a_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            open.push(socket);
        }
    });
    let transport = HttpTransport::new(
        TransportConfig::default().with_control_timeout(Duration::from_millis(200)),
    )
    .unwrap();
    let mut cfg = S3Config::new(
        "silent",
        S3Provider::Generic,
        "bucket",
        S3Credentials::new("key", "secret"),
    );
    cfg.endpoint = Some(url);
    cfg.force_path_style = Some(true);
    cfg.max_retries = 0;
    let b = S3Backend::new(cfg, transport, None).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(10), b.stat(&dir_path("file")))
        .await
        .expect("the HEAD must time out");
    assert_eq!(reply.unwrap_err().kind, ErrorKind::Timeout);
    server.abort();
}

#[tokio::test]
async fn s3_stores_directories_only_with_markers() {
    let srv = MockS3Server::start("dirs", "us-east-1").await;
    let dir = RelPath::parse("dir").unwrap();

    let off = backend(srv.config(S3Provider::Generic, "dirs", "us-east-1"));
    off.mkdir(&dir).await.unwrap();
    assert!(!off.stores_directories());
    assert!(srv.state.lock().unwrap().objects.is_empty());

    let on = marker_backend(&srv, S3Provider::Generic);
    on.mkdir(&dir).await.unwrap();
    assert!(on.stores_directories());
    assert!(srv.state.lock().unwrap().objects.contains_key("dir/"));
}
