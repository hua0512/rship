//! Reusable rclone-inspired backend conformance & corner-case test suite.
//!
//! Every `StorageBackend` implementation (`ChaosBackend`, `LocalBackend`, and
//! future M2 `GdriveBackend` & M3 `S3Backend`) should invoke
//! [`run_backend_conformance`] in its test suite to verify uniform protocol
//! compliance across all corner cases.
//!
//! The safety contracts the engine's delete planning depends on are separate checks, so a
//! backend opts in once it honours them:
//!
//! - [`assert_missing_root_is_not_found`] (backends with real directories) and
//!   [`assert_missing_bucket_is_not_found`] (object stores, given a backend whose bucket or
//!   container does not exist): listing a missing root fails with `ErrorKind::NotFound`.
//! - [`assert_dir_delete_is_non_recursive`]: `delete` on a directory with children fails
//!   with `ErrorKind::DirectoryNotEmpty` and removes nothing.

use bytes::Bytes;
use futures::StreamExt;
use std::sync::Arc;

use crate::backend::{BackendPath, ChunkUpload, StorageBackend, UploadInit};
use crate::backend::{EntryStream, ListOptions};
use crate::buffer::BufferPool;
use crate::clock::Clock;
use crate::error::{Error, ErrorKind, Result};
use crate::path::RelPath;
use crate::source::{ByteStream, DataSource, MemorySource, bounded_range_stream};
use crate::state::{DstPrecondition, OperationRecord, OperationState, SourceVersion};
use crate::types::{ByteRange, HashKind};

/// Run the full backend conformance matrix against a fresh empty `backend`.
pub async fn run_backend_conformance(backend: Arc<dyn StorageBackend>, clock: Arc<dyn Clock>) {
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).expect("pool");

    test_list_not_found_and_empty(&backend).await;
    test_delete_not_found_idempotent(&backend).await;
    test_mkdir_nested_and_idempotent(&backend).await;
    test_put_zero_length(&backend, &clock).await;
    test_overwrite_shorter_and_longer(&backend, &clock, &pool).await;
    test_put_short_eof_preserves_existing(&backend, &clock).await;
    test_put_stream_error_preserves_existing(&backend, &clock).await;
    test_open_range_and_partial_read(&backend, &clock, &pool).await;
    test_early_list_drop_no_leak(&backend, &clock).await;
    test_chunked_short_eof_aborts_cleanly(&backend, &clock).await;
    test_special_filenames_roundtrip(&backend, &clock, &pool).await;
    test_boundary_range_and_extreme_timestamps(&backend, &clock, &pool).await;

    assert_eq!(
        pool.stats().in_use_units,
        0,
        "buffer pool leaked permits during conformance suite"
    );
}

async fn read_all(
    backend: &Arc<dyn StorageBackend>,
    path: &RelPath,
    range: Option<ByteRange>,
    pool: &BufferPool,
) -> Vec<u8> {
    let bp = BackendPath::from_rel(path.clone());
    match backend.open_read(&bp, range).await.expect("open_read") {
        DataSource::LocalSeekable(src) => {
            let (off, len) = match range {
                Some(r) => (r.offset, r.len),
                None => (0, src.total_len()),
            };
            let mut stream = bounded_range_stream(src, off, len, pool.clone());
            let mut out = Vec::new();
            while let Some(chunk) = stream.next().await {
                out.extend_from_slice(&chunk.expect("chunk"));
            }
            out
        }
        DataSource::RemoteRangeReadable(remote) => {
            let r = range.unwrap_or(ByteRange {
                offset: 0,
                len: remote.total_len(),
            });
            let mut stream = remote.open_range(r).await.expect("open_range");
            let mut out = Vec::new();
            while let Some(chunk) = stream.next().await {
                out.extend_from_slice(&chunk.expect("chunk"));
            }
            out
        }
        DataSource::SequentialStream { mut stream, .. } => {
            let mut out = Vec::new();
            while let Some(chunk) = stream.next().await {
                out.extend_from_slice(&chunk.expect("chunk"));
            }
            out
        }
    }
}

fn single_shot_init(op_id: &str, path: &RelPath, total_size: u64, mtime_ns: i64) -> UploadInit {
    UploadInit {
        op_id: op_id.to_string(),
        dst_path: path.clone(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size,
        src_mtime_ns: mtime_ns,
        planned_chunk_size: total_size.max(1),
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    }
}

async fn test_list_not_found_and_empty(backend: &Arc<dyn StorageBackend>) {
    // A missing prefix either fails with `NotFound` (the contract checked by
    // `assert_missing_root_is_not_found`) or, on object stores and on backends not yet
    // checked against that contract, lists as empty. It never yields entries.
    let missing = RelPath::parse("definitely/does/not/exist").unwrap();
    match first_list_item(backend.list_stream(&missing, true).await).await {
        ListProbe::NotFound | ListProbe::NotFoundInStream | ListProbe::Empty => {}
        other => panic!(
            "listing a missing prefix on `{}` must be NotFound or empty, got {other}",
            backend.kind()
        ),
    }

    let mut root_s = backend
        .list_stream(&RelPath::root(), true)
        .await
        .expect("list empty root");
    assert!(root_s.next().await.is_none());
}

/// Outcome of listing a prefix, reduced to what the missing-root contract cares about.
enum ListProbe {
    /// The call itself failed with `ErrorKind::NotFound` (what the contract requires).
    NotFound,
    /// The call succeeded but the stream's first item was `ErrorKind::NotFound`.
    NotFoundInStream,
    /// The listing succeeded and yielded nothing.
    Empty,
    /// The listing yielded at least one entry (its path).
    Entries(String),
    /// The call or the first item failed with another error.
    OtherError(String),
}

impl std::fmt::Display for ListProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("Err(NotFound) from the call"),
            Self::NotFoundInStream => f.write_str("a stream whose first item is Err(NotFound)"),
            Self::Empty => f.write_str("an empty listing"),
            Self::Entries(first) => write!(f, "a listing yielding `{first}`"),
            Self::OtherError(e) => write!(f, "another error: {e}"),
        }
    }
}

async fn first_list_item(res: Result<EntryStream>) -> ListProbe {
    match res {
        Err(e) if e.kind == ErrorKind::NotFound => ListProbe::NotFound,
        Err(e) => ListProbe::OtherError(e.to_string()),
        Ok(mut stream) => match stream.next().await {
            None => ListProbe::Empty,
            Some(Ok(entry)) => ListProbe::Entries(entry.nfc_path.as_str().to_string()),
            Some(Err(e)) if e.kind == ErrorKind::NotFound => ListProbe::NotFoundInStream,
            Some(Err(e)) => ListProbe::OtherError(e.to_string()),
        },
    }
}

fn expect_not_found(backend: &Arc<dyn StorageBackend>, what: &str, probe: ListProbe) {
    assert!(
        matches!(probe, ListProbe::NotFound),
        "backend `{}`: {what} must return Err(ErrorKind::NotFound) from the call, got {probe}",
        backend.kind()
    );
}

/// C1 (missing root is an error): on a backend with real directories, listing a prefix
/// that does not exist fails with [`ErrorKind::NotFound`] instead of listing as empty,
/// through both [`StorageBackend::list_stream`] and
/// [`StorageBackend::list_with_options`]. An existing empty directory still lists as empty.
///
/// Run against a fresh, empty backend whose root exists. Object stores, where a missing
/// key prefix is legitimately empty, use [`assert_missing_bucket_is_not_found`] instead.
pub async fn assert_missing_root_is_not_found(backend: Arc<dyn StorageBackend>) {
    let missing = RelPath::parse("c1-missing-root").unwrap();
    expect_not_found(
        &backend,
        "list_stream of a missing top-level directory",
        first_list_item(backend.list_stream(&missing, true).await).await,
    );
    expect_not_found(
        &backend,
        "shallow list_stream of a missing top-level directory",
        first_list_item(backend.list_stream(&missing, false).await).await,
    );
    expect_not_found(
        &backend,
        "list_with_options of a missing top-level directory",
        first_list_item(
            backend
                .list_with_options(&missing, &ListOptions::recursive())
                .await,
        )
        .await,
    );

    let existing = RelPath::parse("c1-exists/empty").unwrap();
    backend
        .mkdir(&RelPath::parse("c1-exists").unwrap())
        .await
        .expect("mkdir c1-exists");
    backend
        .mkdir(&existing)
        .await
        .expect("mkdir c1-exists/empty");
    let nested_missing = RelPath::parse("c1-exists/empty/typo").unwrap();
    expect_not_found(
        &backend,
        "list_stream of a missing directory inside an existing one",
        first_list_item(backend.list_stream(&nested_missing, true).await).await,
    );
    expect_not_found(
        &backend,
        "list_with_options of a missing directory inside an existing one",
        first_list_item(
            backend
                .list_with_options(&nested_missing, &ListOptions::recursive())
                .await,
        )
        .await,
    );
    match first_list_item(backend.list_stream(&existing, true).await).await {
        ListProbe::Empty => {}
        other => panic!(
            "backend `{}`: an existing empty directory must list as empty, got {other}",
            backend.kind()
        ),
    }

    backend
        .delete(
            &BackendPath::from_rel(existing).with_kind(Some(crate::types::EntryKind::Directory)),
        )
        .await
        .expect("cleanup c1-exists/empty");
    let _ = backend
        .delete(
            &BackendPath::from_rel(RelPath::parse("c1-exists").unwrap())
                .with_kind(Some(crate::types::EntryKind::Directory)),
        )
        .await;
}

/// C1 for object stores: `backend` must be configured for a bucket or container that does
/// not exist. Listing its root fails with [`ErrorKind::NotFound`] instead of listing as an
/// empty bucket.
pub async fn assert_missing_bucket_is_not_found(backend: Arc<dyn StorageBackend>) {
    expect_not_found(
        &backend,
        "list_stream of the root of a missing bucket",
        first_list_item(backend.list_stream(&RelPath::root(), true).await).await,
    );
    expect_not_found(
        &backend,
        "list_with_options of the root of a missing bucket",
        first_list_item(
            backend
                .list_with_options(&RelPath::root(), &ListOptions::recursive())
                .await,
        )
        .await,
    );
}

/// C2 (`delete` is never recursive): deleting a directory that has a child fails with
/// [`ErrorKind::DirectoryNotEmpty`] and removes nothing, whether the [`BackendPath`] says
/// it is a directory or carries no kind; once its children are gone the same delete
/// succeeds.
///
/// Children a backend hides from its own listing must also block the delete; that part is
/// backend-specific, so each backend's own tests should add a hidden child and assert the
/// same `DirectoryNotEmpty` outcome.
pub async fn assert_dir_delete_is_non_recursive(
    backend: Arc<dyn StorageBackend>,
    clock: Arc<dyn Clock>,
) {
    use crate::types::EntryKind;
    let kind = backend.kind();
    let parent = RelPath::parse("c2-tree").unwrap();
    let child = RelPath::parse("c2-tree/child").unwrap();
    let file = RelPath::parse("c2-tree/child/leaf.txt").unwrap();
    backend.mkdir(&parent).await.expect("mkdir c2-tree");
    backend.mkdir(&child).await.expect("mkdir c2-tree/child");
    let init = single_shot_init("op-c2-leaf", &file, 4, clock.now_unix_nanos());
    backend
        .put_single_shot(
            &init,
            Box::pin(futures::stream::once(async {
                Ok(Bytes::from_static(b"leaf"))
            })),
        )
        .await
        .expect("put c2-tree/child/leaf.txt");

    let dir_path =
        |p: &RelPath| BackendPath::from_rel(p.clone()).with_kind(Some(EntryKind::Directory));
    let exists = |p: RelPath| {
        let backend = backend.clone();
        async move {
            backend
                .stat(&BackendPath::from_rel(p))
                .await
                .expect("stat during C2 check")
                .is_some()
        }
    };

    for target in [
        dir_path(&parent),
        BackendPath::from_rel(parent.clone()),
        dir_path(&child),
    ] {
        match backend.delete(&target).await {
            Err(e) if e.kind == ErrorKind::DirectoryNotEmpty => {}
            other => panic!(
                "backend `{kind}`: deleting non-empty directory `{target}` (kind {:?}) must fail with DirectoryNotEmpty, got {other:?}",
                target.kind
            ),
        }
        assert!(
            exists(file.clone()).await,
            "backend `{kind}`: a refused directory delete removed `{file}`"
        );
        assert!(
            exists(child.clone()).await && exists(parent.clone()).await,
            "backend `{kind}`: a refused directory delete removed a directory"
        );
    }

    backend
        .delete(&BackendPath::from_rel(file.clone()).with_kind(Some(EntryKind::File)))
        .await
        .expect("delete leaf file");
    backend
        .delete(&dir_path(&child))
        .await
        .unwrap_or_else(|e| panic!("backend `{kind}`: deleting an empty directory failed: {e}"));
    backend
        .delete(&dir_path(&parent))
        .await
        .unwrap_or_else(|e| panic!("backend `{kind}`: deleting an empty directory failed: {e}"));
    assert!(
        !exists(parent).await,
        "backend `{kind}`: an empty directory survived its delete"
    );
}

async fn test_delete_not_found_idempotent(backend: &Arc<dyn StorageBackend>) {
    let missing = BackendPath::from_rel(RelPath::parse("ghost/file.txt").unwrap());
    backend
        .delete(&missing)
        .await
        .expect("delete missing path must be idempotent");
}

async fn test_mkdir_nested_and_idempotent(backend: &Arc<dyn StorageBackend>) {
    let dir = RelPath::parse("conformance/nested/empty_dir").unwrap();
    backend.mkdir(&dir).await.expect("mkdir nested");
    backend.mkdir(&dir).await.expect("mkdir idempotent");
    let st = backend
        .stat(&BackendPath::from_rel(dir))
        .await
        .expect("stat dir");
    assert!(st.is_some(), "created directory should be observable");
}

async fn test_put_zero_length(backend: &Arc<dyn StorageBackend>, clock: &Arc<dyn Clock>) {
    let path = RelPath::parse("conformance/zero.bin").unwrap();
    let init = single_shot_init("op-zero", &path, 0, clock.now_unix_nanos());
    let body: ByteStream = Box::pin(futures::stream::empty());
    let entry = backend
        .put_single_shot(&init, body)
        .await
        .expect("put 0-byte file");
    assert_eq!(entry.size, 0);

    let st = backend
        .stat(&BackendPath::from_rel(path.clone()))
        .await
        .expect("stat 0-byte")
        .expect("0-byte exists");
    assert_eq!(st.size, 0);

    let pool = BufferPool::new(512 * 1024, 256 * 1024).unwrap();
    assert!(read_all(backend, &path, None, &pool).await.is_empty());
}

async fn test_overwrite_shorter_and_longer(
    backend: &Arc<dyn StorageBackend>,
    clock: &Arc<dyn Clock>,
    pool: &BufferPool,
) {
    let path = RelPath::parse("conformance/overwrite.dat").unwrap();
    let mtime = clock.now_unix_nanos();

    // 1. Write 4 KiB
    let v1 = vec![0xABu8; 4096];
    let init1 = single_shot_init("op-ow-1", &path, v1.len() as u64, mtime);
    let b1: ByteStream = Box::pin(futures::stream::once(async move { Ok(Bytes::from(v1)) }));
    backend.put_single_shot(&init1, b1).await.expect("put v1");

    // 2. Overwrite with shorter 13 bytes -> NO trailing garbage bytes!
    let v2 = b"short payload".to_vec();
    let init2 = single_shot_init("op-ow-2", &path, v2.len() as u64, mtime + 1_000_000_000);
    let b2: ByteStream = Box::pin(futures::stream::once(async move { Ok(Bytes::from(v2)) }));
    backend.put_single_shot(&init2, b2).await.expect("put v2");
    assert_eq!(read_all(backend, &path, None, pool).await, b"short payload");

    // 3. Overwrite with longer 12 KiB
    let v3: Vec<u8> = (0..12288).map(|i| (i % 251) as u8).collect();
    let init3 = single_shot_init("op-ow-3", &path, v3.len() as u64, mtime + 2_000_000_000);
    let v3_clone = v3.clone();
    let b3: ByteStream = Box::pin(futures::stream::once(
        async move { Ok(Bytes::from(v3_clone)) },
    ));
    backend.put_single_shot(&init3, b3).await.expect("put v3");
    assert_eq!(read_all(backend, &path, None, pool).await, v3);

    // Check hash if supported.
    if backend.capabilities().hashes.contains(&HashKind::Sha256) {
        let h = backend
            .compute_hash(&BackendPath::from_rel(path), HashKind::Sha256)
            .await
            .expect("compute_hash");
        assert!(h.is_some());
    }
}

async fn test_put_short_eof_preserves_existing(
    backend: &Arc<dyn StorageBackend>,
    clock: &Arc<dyn Clock>,
) {
    let path = RelPath::parse("conformance/preserve_eof.bin").unwrap();
    let mtime = clock.now_unix_nanos();
    let original = b"original-good-data-do-not-corrupt".to_vec();

    // Seed original good file.
    let init0 = single_shot_init("op-pre-eof", &path, original.len() as u64, mtime);
    let orig_c = original.clone();
    let b0: ByteStream = Box::pin(futures::stream::once(
        async move { Ok(Bytes::from(orig_c)) },
    ));
    backend
        .put_single_shot(&init0, b0)
        .await
        .expect("seed file");

    // Attempt overwrite declaring 1000 bytes but yielding only 10 bytes (Short EOF)!
    let init_bad = single_shot_init("op-short-eof", &path, 1000, mtime + 1_000_000_000);
    let bad_stream: ByteStream = Box::pin(futures::stream::once(async {
        Ok(Bytes::from_static(b"0123456789"))
    }));
    let res = backend.put_single_shot(&init_bad, bad_stream).await;
    assert!(res.is_err(), "short EOF single-shot must fail");

    // Original file MUST remain 100% intact!
    let pool = BufferPool::new(512 * 1024, 256 * 1024).unwrap();
    assert_eq!(read_all(backend, &path, None, &pool).await, original);
}

async fn test_put_stream_error_preserves_existing(
    backend: &Arc<dyn StorageBackend>,
    clock: &Arc<dyn Clock>,
) {
    let path = RelPath::parse("conformance/preserve_err.bin").unwrap();
    let mtime = clock.now_unix_nanos();
    let original = b"intact-before-error".to_vec();

    let init0 = single_shot_init("op-pre-err", &path, original.len() as u64, mtime);
    let orig_c = original.clone();
    let b0: ByteStream = Box::pin(futures::stream::once(
        async move { Ok(Bytes::from(orig_c)) },
    ));
    backend
        .put_single_shot(&init0, b0)
        .await
        .expect("seed file");

    let init_err = single_shot_init("op-stream-err", &path, 100, mtime + 1_000_000_000);
    let err_stream: ByteStream = Box::pin(futures::stream::iter(vec![
        Ok(Bytes::from_static(b"partial")),
        Err(Error::network("injected mid-stream failure")),
    ]));
    let res = backend.put_single_shot(&init_err, err_stream).await;
    assert!(res.is_err(), "stream error must fail put");

    let pool = BufferPool::new(512 * 1024, 256 * 1024).unwrap();
    assert_eq!(read_all(backend, &path, None, &pool).await, original);
}

async fn test_open_range_and_partial_read(
    backend: &Arc<dyn StorageBackend>,
    clock: &Arc<dyn Clock>,
    pool: &BufferPool,
) {
    let path = RelPath::parse("conformance/range.bin").unwrap();
    let data: Vec<u8> = (0..10_000).map(|i| (i % 256) as u8).collect();
    let init = single_shot_init("op-range", &path, data.len() as u64, clock.now_unix_nanos());
    let data_c = data.clone();
    let body: ByteStream = Box::pin(futures::stream::once(
        async move { Ok(Bytes::from(data_c)) },
    ));
    backend
        .put_single_shot(&init, body)
        .await
        .expect("put range.bin");

    // Prefix slice
    assert_eq!(
        read_all(
            backend,
            &path,
            Some(ByteRange {
                offset: 0,
                len: 500
            }),
            pool
        )
        .await,
        data[..500]
    );
    // Middle slice
    assert_eq!(
        read_all(
            backend,
            &path,
            Some(ByteRange {
                offset: 3333,
                len: 1234
            }),
            pool
        )
        .await,
        data[3333..3333 + 1234]
    );
    // Tail slice
    assert_eq!(
        read_all(
            backend,
            &path,
            Some(ByteRange {
                offset: 9500,
                len: 500
            }),
            pool
        )
        .await,
        data[9500..]
    );
}

async fn test_early_list_drop_no_leak(backend: &Arc<dyn StorageBackend>, clock: &Arc<dyn Clock>) {
    let mtime = clock.now_unix_nanos();
    for i in 0..20 {
        let p = RelPath::parse(&format!("conformance/drop_list/f{i}.txt")).unwrap();
        let init = single_shot_init(&format!("op-dl-{i}"), &p, 3, mtime);
        let body: ByteStream = Box::pin(futures::stream::once(async {
            Ok(Bytes::from_static(b"abc"))
        }));
        backend.put_single_shot(&init, body).await.expect("seed");
    }
    let dir = RelPath::parse("conformance/drop_list").unwrap();
    let mut stream = backend.list_stream(&dir, true).await.expect("list");
    let first = stream.next().await;
    assert!(first.is_some());
    // Drop stream immediately without draining remaining 19 items -> must not deadlock/leak!
    drop(stream);
}

async fn test_chunked_short_eof_aborts_cleanly(
    backend: &Arc<dyn StorageBackend>,
    clock: &Arc<dyn Clock>,
) {
    let path = RelPath::parse("conformance/chunked_short.bin").unwrap();
    let mtime = clock.now_unix_nanos();
    let caps = backend.capabilities();
    let chunk_size = match caps.chunk_alignment {
        crate::types::ChunkAlignment::Arbitrary => caps.default_chunk_size.clamp(1024, 256 * 1024),
        crate::types::ChunkAlignment::MultipleOf { align_bytes, .. }
        | crate::types::ChunkAlignment::MultipleOfMaxParts { align_bytes, .. } => {
            let align = align_bytes.max(1);
            let target = caps.default_chunk_size.clamp(1024, 256 * 1024);
            target.div_ceil(align) * align
        }
        crate::types::ChunkAlignment::MinSizeWithMaxParts { min_bytes, .. } => caps
            .default_chunk_size
            .min(256 * 1024)
            .max(min_bytes)
            .max(1024),
    };
    let init = UploadInit {
        op_id: "op-chunk-short".into(),
        dst_path: path.clone(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: chunk_size * 2,
        src_mtime_ns: mtime,
        planned_chunk_size: chunk_size,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };
    let opened = backend.begin_upload(&init).await.expect("begin_upload");
    let op = OperationRecord {
        op_id: init.op_id.clone(),
        session_key: "sk".into(),
        job_id: "j".into(),
        src_endpoint: "test://src".into(),
        dst_endpoint: backend.endpoint_identity(),
        src_raw_path: path.as_str().into(),
        dst_raw_path: path.as_str().into(),
        dst_nfc_path: path.clone(),
        src_version: SourceVersion {
            node_id: None,
            size: init.total_size,
            mtime_ns: mtime,
            ctime_ns: None,
            etag: None,
        },
        dst_precondition: DstPrecondition::Absent,
        existing_dst_node_id: None,
        remote_op_id: opened.remote_op_id,
        backend_kind: backend.kind().into(),
        session_token: Some(opened.session_token),
        backend_meta: opened.backend_meta,
        planned_chunk_size: chunk_size,
        confirmed_offset: 0,
        state: OperationState::Active,
        created_at: 0,
        updated_at: 0,
        expires_at: None,
    };

    // Feed a short MemorySource into bounded_range_stream declaring chunk_size bytes.
    let short_src = Arc::new(MemorySource::new(Bytes::from(vec![1u8; 64])));
    let pool = BufferPool::new(512 * 1024, 256 * 1024).unwrap();
    let short_body = bounded_range_stream(short_src, 0, chunk_size, pool.clone());
    let chunk = ChunkUpload {
        part_number: 1,
        offset: 0,
        len: chunk_size,
        total_size: init.total_size,
        body: short_body,
    };
    let res = backend.upload_chunk(&op, chunk).await;
    assert!(res.is_err(), "chunked short EOF must fail");

    backend.abort_upload(&op).await.expect("abort_upload");
    assert!(
        backend
            .stat(&BackendPath::from_rel(path))
            .await
            .expect("stat")
            .is_none(),
        "aborted chunked upload must not publish partial object"
    );
    assert_eq!(pool.stats().in_use_units, 0);
}

/// rclone `TestFsEncoding`-inspired special filename round-trip: verifies spaces, `+`,
/// `%20`, `#`, `&`, `;`, quotes, Unicode, and 4-byte Emoji survive put -> stat -> list ->
/// read -> delete cleanly without URL double-encoding, XML escaping bugs, or truncation.
async fn test_special_filenames_roundtrip(
    backend: &Arc<dyn StorageBackend>,
    clock: &Arc<dyn Clock>,
    pool: &BufferPool,
) {
    let kind = backend.kind();
    let is_windows_fs =
        (backend.capabilities().io_profile.local_filesystem || kind == "sftp") && cfg!(windows);
    let forbids_xml_angles = is_windows_fs || kind == "onedrive" || kind == "dropbox";

    let mut names: Vec<&str> = vec![
        "hello world+plus%20pct.txt",
        "hash#1&amp;semi'quote[1].txt",
        "café_中文_🚀_emoji.bin",
    ];
    if !forbids_xml_angles {
        names.push("query?a=1&b=2<tag>.txt");
    }

    if kind != "sftp" || !cfg!(windows) {
        names.extend([
            "tail.",
            "tail．",
            "space ",
            "space␠",
            "quote‛␠",
            "~tilde",
            "～tilde",
        ]);
    }
    if matches!(kind, "onedrive" | "local") {
        names.extend(["a:b?<>|*", "a：b？＜＞｜＊", "NUL.txt"]);
    }
    if matches!(
        kind,
        "gcs" | "azureblob" | "onedrive" | "local" | "gdrive" | "s3"
    ) {
        names.extend(["a\r\nb", "a␍␊b"]);
    }
    let mtime = clock.now_unix_nanos();
    let mut created = Vec::new();
    for (idx, name) in names.iter().enumerate() {
        let rel = RelPath::parse(&format!("conformance/enc/{name}")).expect("parse special rel");
        let payload = format!("payload-{idx}-{name}").into_bytes();
        let init = single_shot_init(&format!("op-enc-{idx}"), &rel, payload.len() as u64, mtime);
        let body_bytes = payload.clone();
        let body: ByteStream =
            Box::pin(futures::stream::once(
                async move { Ok(Bytes::from(body_bytes)) },
            ));
        let put_entry = backend
            .put_single_shot(&init, body)
            .await
            .unwrap_or_else(|e| panic!("put special filename `{name}` on `{kind}` failed: {e}"));
        assert_eq!(put_entry.size, payload.len() as u64);

        let st = backend
            .stat(&BackendPath::from_rel(rel.clone()))
            .await
            .unwrap_or_else(|e| panic!("stat special filename `{name}` on `{kind}` failed: {e}"))
            .unwrap_or_else(|| panic!("stat missing special filename `{name}` on `{kind}`"));
        assert_eq!(st.size, payload.len() as u64);

        let got = read_all(backend, &rel, None, pool).await;
        assert_eq!(
            got, payload,
            "round-trip payload mismatch for `{name}` on `{kind}`"
        );
        created.push((rel, st));
    }

    // List directory and verify every special filename appears with matching NFC path.
    let dir = RelPath::parse("conformance/enc").unwrap();
    let mut stream = backend
        .list_stream(&dir, true)
        .await
        .unwrap_or_else(|e| panic!("list special dir on `{kind}` failed: {e}"));
    let mut listed = std::collections::HashSet::new();
    while let Some(item) = stream.next().await {
        let e = item.unwrap_or_else(|e| panic!("list item error on `{kind}`: {e}"));
        listed.insert(e.nfc_path);
    }
    for (rel, _) in &created {
        assert!(
            listed.contains(rel),
            "listed entries on `{kind}` missing special filename `{rel}` (saw: {listed:?})"
        );
    }

    // Delete every created special file and confirm disappearance.
    for (rel, st) in created {
        let bp = BackendPath::from_entry(&st);
        backend
            .delete(&bp)
            .await
            .unwrap_or_else(|e| panic!("delete special filename `{rel}` on `{kind}` failed: {e}"));
        assert!(
            backend
                .stat(&BackendPath::from_rel(rel.clone()))
                .await
                .expect("stat after delete")
                .is_none(),
            "special filename `{rel}` still exists after delete on `{kind}`"
        );
    }
}

/// rclone `TestFsOpenOption` & `TestFsSetModTime` boundary tests:
/// - 0-byte empty range read, 1-byte file & last-byte range read, `offset == size` empty range.
/// - Extreme timestamps (near Unix epoch 1970 and future 2040-01-01).
async fn test_boundary_range_and_extreme_timestamps(
    backend: &Arc<dyn StorageBackend>,
    clock: &Arc<dyn Clock>,
    pool: &BufferPool,
) {
    let kind = backend.kind();

    // 1. 0-byte file with explicit zero-length range [0..0).
    let zero_path = RelPath::parse("conformance/bounds/empty.bin").unwrap();
    let init0 = single_shot_init("op-bnd-0", &zero_path, 0, clock.now_unix_nanos());
    backend
        .put_single_shot(&init0, Box::pin(futures::stream::empty()))
        .await
        .expect("put empty bounds file");
    assert!(
        read_all(
            backend,
            &zero_path,
            Some(ByteRange { offset: 0, len: 0 }),
            pool
        )
        .await
        .is_empty()
    );

    // 2. 1-byte file: read full, read single last byte, read zero-length tail at offset == size.
    let one_path = RelPath::parse("conformance/bounds/one.bin").unwrap();
    let init1 = single_shot_init("op-bnd-1", &one_path, 1, clock.now_unix_nanos());
    backend
        .put_single_shot(
            &init1,
            Box::pin(futures::stream::once(async {
                Ok(Bytes::from_static(b"Z"))
            })),
        )
        .await
        .expect("put 1-byte file");
    assert_eq!(
        read_all(
            backend,
            &one_path,
            Some(ByteRange { offset: 0, len: 1 }),
            pool
        )
        .await,
        b"Z"
    );
    assert!(
        read_all(
            backend,
            &one_path,
            Some(ByteRange { offset: 1, len: 0 }),
            pool
        )
        .await
        .is_empty()
    );

    // 3. Extreme timestamps: 1970-01-02 (86400s) and 2040-01-01 (2_208_988_800s).
    for (tag, ts_secs) in [("epoch1970", 86_400i64), ("future2040", 2_208_988_800i64)] {
        let p = RelPath::parse(&format!("conformance/bounds/ts_{tag}.bin")).unwrap();
        let ts_ns = ts_secs * 1_000_000_000;
        let init = single_shot_init(&format!("op-ts-{tag}"), &p, 4, ts_ns);
        backend
            .put_single_shot(
                &init,
                Box::pin(futures::stream::once(async {
                    Ok(Bytes::from_static(b"time"))
                })),
            )
            .await
            .unwrap_or_else(|e| panic!("put with {tag} timestamp on `{kind}` failed: {e}"));
        let st = backend
            .stat(&BackendPath::from_rel(p.clone()))
            .await
            .expect("stat ts file")
            .expect("ts file exists");
        assert_eq!(st.size, 4);
        if backend.capabilities().can_set_mtime {
            let tol = i64::try_from(backend.capabilities().mtime_granularity.as_nanos())
                .unwrap_or(1_000_000_000)
                .max(2_000_000_000);
            assert!(
                (st.mtime_ns - ts_ns).abs() <= tol,
                "backend `{kind}` failed to preserve {tag} mtime (expected {ts_ns}, got {}, tol {tol})",
                st.mtime_ns
            );
        }
    }
}
