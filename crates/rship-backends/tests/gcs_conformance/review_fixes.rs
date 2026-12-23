//! Regression tests for the 2026-12 object-store review: missing-bucket and non-recursive
//! delete contracts, strict listing replies, proof of ownership in `finish_upload`,
//! ranged-read validation and listed names that cannot be represented as paths.

use crate::common::InjectedFault;
use crate::mock_server::{MockGcsObject, make_backend, make_backend_with_config, spawn_mock_gcs};
use axum::http::StatusCode;
use futures::StreamExt;
use rship_backends::gcs::GcsBackend;
use rship_core::ErrorKind;
use rship_core::backend::{BackendPath, StorageBackend, UploadInit};
use rship_core::clock::SystemClock;
use rship_core::conformance::{
    assert_dir_delete_is_non_recursive, assert_missing_bucket_is_not_found,
};
use rship_core::path::RelPath;
use rship_core::source::DataSource;
use rship_core::state::{DstPrecondition, OperationRecord, OperationState, SourceVersion};
use rship_core::types::{ByteRange, EntryKind};
use std::sync::Arc;
use std::time::Duration;

async fn collect(
    backend: &GcsBackend,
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

fn op_for(
    backend: &GcsBackend,
    op_id: &str,
    key: &str,
    size: u64,
    session: Option<String>,
) -> OperationRecord {
    let init = UploadInit {
        op_id: op_id.into(),
        dst_path: RelPath::parse(key).unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: size,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 256 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    };
    OperationRecord {
        op_id: init.op_id.clone(),
        session_key: format!("sk-{op_id}"),
        job_id: "j-gcs-review".into(),
        src_endpoint: "local://src".into(),
        dst_endpoint: backend.endpoint_identity(),
        src_raw_path: key.into(),
        dst_raw_path: key.into(),
        dst_nfc_path: init.dst_path.clone(),
        src_version: SourceVersion {
            node_id: None,
            size,
            mtime_ns: init.src_mtime_ns,
            ctime_ns: None,
            etag: None,
        },
        dst_precondition: init.precondition.clone(),
        existing_dst_node_id: None,
        remote_op_id: None,
        backend_kind: "gcs".into(),
        session_token: session,
        backend_meta: serde_json::json!({ "full_key": key }).to_string(),
        planned_chunk_size: init.planned_chunk_size,
        confirmed_offset: 0,
        state: OperationState::Active,
        created_at: 0,
        updated_at: 0,
        expires_at: None,
    }
}

#[tokio::test]
async fn gcs_contract_missing_bucket_is_not_found_from_the_call() {
    let (base_url, _) = spawn_mock_gcs().await;
    let missing = make_backend_with_config(&base_url, |c| c.bucket = "no-such-bucket".into());
    assert_missing_bucket_is_not_found(missing.clone() as Arc<dyn StorageBackend>).await;
    let err = missing
        .list_ordered_page(&RelPath::root(), None, None, 100)
        .await
        .expect_err("ordered listing of a missing bucket");
    assert_eq!(err.kind, ErrorKind::NotFound);

    // An empty prefix in an existing bucket is a valid, empty listing.
    let real = make_backend(&base_url);
    assert!(collect(&real, "nothing/here").await.unwrap().is_empty());
}

#[tokio::test]
async fn gcs_contract_dir_delete_is_non_recursive() {
    let (base_url, state) = spawn_mock_gcs().await;
    let b =
        crate::mock_server::make_backend_with_config(&base_url, |cfg| cfg.directory_markers = true);
    assert_dir_delete_is_non_recursive(b.clone() as Arc<dyn StorageBackend>, SystemClock::shared())
        .await;

    // A child the listing cannot represent still blocks the delete.
    b.mkdir(&RelPath::parse("hidden").unwrap()).await.unwrap();
    state
        .lock()
        .unwrap()
        .seed_object("hidden/../escape.txt", b"x".to_vec());
    let err = b
        .delete(
            &BackendPath::from_rel(RelPath::parse("hidden").unwrap())
                .with_kind(Some(EntryKind::Directory)),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty);
    assert!(state.lock().unwrap().objects.contains_key("hidden/"));
}

#[tokio::test]
async fn gcs_list_404_or_garbage_on_any_page_is_an_error() {
    let (base_url, state) = spawn_mock_gcs().await;
    {
        let mut g = state.lock().unwrap();
        for i in 0..5 {
            g.seed_object(format!("p/{i}.txt"), b"x".to_vec());
        }
    }
    let b = make_backend_with_config(&base_url, |c| {
        c.max_retries = 1;
        c.base_retry_delay = Duration::from_millis(1);
        c.max_retry_delay = Duration::from_millis(2);
    });
    let faults = state.lock().unwrap().faults.clone();

    for body in ["", "{}", "<html>captive portal</html>", "{\"items\": []}"] {
        faults.clear_queues();
        faults.push_many(
            "ListObjects",
            std::iter::repeat_n(InjectedFault::json_error(StatusCode::OK, body), 4),
        );
        assert!(
            b.list_stream(&RelPath::root(), true).await.is_err(),
            "200 body {body:?} must not list as empty"
        );
    }

    // The mock pages two objects at a time: the second page fails.
    for fault in [
        InjectedFault::json_error(
            StatusCode::NOT_FOUND,
            r#"{"error":{"code":404,"message":"The specified bucket does not exist."}}"#,
        ),
        InjectedFault::json_error(StatusCode::OK, "{}"),
    ] {
        faults.clear_queues();
        faults.push("ListObjects", InjectedFault::slow_finalize(Duration::ZERO));
        faults.push_many("ListObjects", std::iter::repeat_n(fault, 4));
        let mut stream = b.list_stream(&RelPath::root(), true).await.unwrap();
        let mut ok = 0;
        let mut saw_err = false;
        while let Some(item) = stream.next().await {
            match item {
                Ok(_) => ok += 1,
                Err(_) => saw_err = true,
            }
        }
        assert_eq!(ok, 2);
        assert!(
            saw_err,
            "a failed later page must not end the listing cleanly"
        );
    }
    faults.clear_queues();
    assert_eq!(collect(&b, "").await.unwrap().len(), 5);
}

/// When the resumable session is gone, the object at the key is only the commit if it
/// carries this operation's op-id and size: an older object must never be returned.
#[tokio::test]
async fn gcs_finish_upload_never_adopts_an_unproven_object() {
    let (base_url, state) = spawn_mock_gcs().await;
    let b = make_backend(&base_url);
    state
        .lock()
        .unwrap()
        .seed_object("dst/file.bin", b"older content".to_vec());

    // No session at all (expired) and the object at the key is somebody else's.
    let op = op_for(&b, "op-new", "dst/file.bin", 13, None);
    let err = b.finish_upload(&op, &[]).await.unwrap_err();
    assert_ne!(err.kind, ErrorKind::NotFound);
    let gone = op_for(
        &b,
        "op-new",
        "dst/file.bin",
        13,
        Some(format!("{base_url}/upload/session/expired-session")),
    );
    assert!(b.finish_upload(&gone, &[]).await.is_err());

    // A live session that has not received all bytes is not complete either.
    let init = UploadInit {
        op_id: "op-new".into(),
        dst_path: RelPath::parse("dst/file.bin").unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 13,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 256 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    };
    let sess = b.begin_upload(&init).await.unwrap();
    let live = op_for(&b, "op-new", "dst/file.bin", 13, Some(sess.session_token));
    let err = b.finish_upload(&live, &[]).await.unwrap_err();
    assert!(err.message.contains("not complete"), "{err}");

    // Our own commit (op-id and size match) is recognised.
    state
        .lock()
        .unwrap()
        .objects
        .get_mut("dst/file.bin")
        .unwrap()
        .metadata
        .insert("rship-op-id".into(), "op-new".into());
    let entry = b.finish_upload(&op, &[]).await.unwrap();
    assert_eq!(entry.size, 13);
}

#[tokio::test]
async fn gcs_range_reader_rejects_a_206_for_another_range() {
    let (base_url, state) = spawn_mock_gcs().await;
    let data: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    state.lock().unwrap().seed_object("r.bin", data.clone());
    let b = make_backend(&base_url);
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
    state.lock().unwrap().shift_next_range_reply = true;
    let err = reader
        .open_range(ByteRange {
            offset: 100,
            len: 200,
        })
        .await
        .err()
        .expect("a 206 for another range must be rejected");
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

#[tokio::test]
async fn gcs_unrepresentable_names_are_skipped_without_ending_the_listing() {
    let (base_url, state) = spawn_mock_gcs().await;
    {
        let mut g = state.lock().unwrap();
        g.seed_object("a/../escape.txt", b"x".to_vec());
        g.seed_object("a/./self.txt", b"y".to_vec());
        g.seed_object("a/ok.txt", b"z".to_vec());
        g.seed_object("b.txt", b"b".to_vec());
    }
    let b = make_backend(&base_url);
    let mut paths: Vec<String> = collect(&b, "")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.nfc_path.as_str().to_string())
        .collect();
    paths.sort();
    assert_eq!(paths, vec!["a/ok.txt", "b.txt"]);
}

#[tokio::test]
async fn gcs_rename_preserves_a_replaced_source_generation() {
    let (url, state) = spawn_mock_gcs().await;
    let backend =
        crate::mock_server::make_backend_with_config(&url, |c| c.directory_markers = true);
    {
        let mut g = state.lock().unwrap();
        g.seed_object("src", b"old".to_vec());
        g.replace_before_delete = true;
    }
    let src = BackendPath::from_rel(RelPath::parse("src").unwrap());
    assert_eq!(
        backend.rename(&src, "dst").await.unwrap_err().kind,
        ErrorKind::PreconditionFailed
    );
    let g = state.lock().unwrap();
    assert_eq!(g.objects["src"].data, b"new");
    assert_eq!(g.objects["dst"].data, b"old");
}

#[tokio::test]
async fn gcs_nonempty_ordered_page_rejects_repeated_cursor() {
    let (url, state) = spawn_mock_gcs().await;
    let backend =
        crate::mock_server::make_backend_with_config(&url, |c| c.directory_markers = true);
    let body = r#"{
        "kind":"storage#objects",
        "items":[{"name":"x","size":"1"}],
        "nextPageToken":"same"
    }"#;
    state.lock().unwrap().faults.push(
        "ListObjects",
        InjectedFault::json_error(StatusCode::OK, body),
    );
    let err = backend
        .list_ordered_page(&RelPath::root(), None, Some("same"), 100)
        .await
        .expect_err("duplicate continuation token on a nonempty page");
    assert_eq!(err.kind, ErrorKind::Protocol);
}

#[tokio::test]
async fn gcs_raw_keys_roundtrip_across_stat_rename_delete() {
    let (url, state) = spawn_mock_gcs().await;
    let backend = make_backend_with_config(&url, |c| c.prefix = "p".into());
    {
        let mut g = state.lock().unwrap();
        g.seed_object("p//x", b"old".to_vec());
        g.seed_object("p/x", b"neighbor".to_vec());
    }
    let entries = collect(&backend, "").await.unwrap();
    let src = BackendPath::from_entry(entries.iter().find(|e| e.raw_path() == "/x").unwrap());
    assert_eq!(backend.stat(&src).await.unwrap().unwrap().size, 3);
    let dst = backend.rename(&src, "y").await.unwrap();
    assert_eq!(dst.raw_path(), "/y");
    backend
        .delete(&BackendPath::from_entry(&dst))
        .await
        .unwrap();
    let g = state.lock().unwrap();
    assert_eq!(g.objects.len(), 1);
    assert_eq!(g.objects["p/x"].data, b"neighbor");
}

#[tokio::test]
async fn gcs_mkdir_preserves_nonempty_trailing_slash_keys() {
    let (url, state) = spawn_mock_gcs().await;
    let b = crate::mock_server::make_backend_with_config(&url, |c| c.directory_markers = true);
    state.lock().unwrap().seed_object("file/", b"keep".to_vec());
    assert!(b.mkdir(&RelPath::parse("file").unwrap()).await.is_err());
    assert_eq!(state.lock().unwrap().objects["file/"].data, b"keep");
    let dir = RelPath::parse("dir").unwrap();
    b.mkdir(&dir).await.unwrap();
    b.mkdir(&dir).await.unwrap();
}

#[tokio::test]
async fn gcs_dir_cleanup_only_deletes_a_verified_marker() {
    let (url, state) = spawn_mock_gcs().await;
    let b = crate::mock_server::make_backend_with_config(&url, |c| c.directory_markers = true);
    state.lock().unwrap().seed_object("file/", b"keep".to_vec());
    let path = BackendPath::from_rel(RelPath::parse("file").unwrap());
    for candidate in [
        path.clone(),
        path.clone().with_kind(Some(EntryKind::Directory)),
    ] {
        assert_eq!(
            b.delete(&candidate).await.unwrap_err().kind,
            ErrorKind::DirectoryNotEmpty
        );
        assert_eq!(state.lock().unwrap().objects["file/"].data, b"keep");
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
    assert!(!state.lock().unwrap().objects.contains_key("file/"));
}

#[tokio::test]
async fn gcs_dir_cleanup_preserves_a_replaced_marker() {
    let (url, state) = spawn_mock_gcs().await;
    let b = crate::mock_server::make_backend_with_config(&url, |c| c.directory_markers = true);
    let dir =
        BackendPath::from_rel(RelPath::parse("dir").unwrap()).with_kind(Some(EntryKind::Directory));
    b.mkdir(&dir.nfc_path).await.unwrap();
    b.delete(&dir).await.unwrap();
    assert!(!state.lock().unwrap().objects.contains_key("dir/"));
    state.lock().unwrap().replace_before_delete = true;
    b.delete(&dir).await.unwrap();
    assert!(
        state.lock().unwrap().replace_before_delete,
        "absent marker must not trigger DELETE"
    );
    b.mkdir(&dir.nfc_path).await.unwrap();
    assert_eq!(
        b.delete(&dir).await.unwrap_err().kind,
        ErrorKind::PreconditionFailed
    );
    assert_eq!(state.lock().unwrap().objects["dir/"].data, b"new");
}

#[cfg(feature = "local")]
#[tokio::test]
async fn gcs_move_with_dir_cleanup_transfers_slash_file_bytes() {
    use rship_backends::local::LocalBackend;
    use rship_core::buffer::BufferPool;
    use rship_core::engine::{CancelFlag, EngineConfig, TransferEngine};
    use rship_core::state::{JobMode, MemoryJournalStore, MemorySyncIndex};
    let (url, state) = spawn_mock_gcs().await;
    let b = crate::mock_server::make_backend_with_config(&url, |c| c.directory_markers = true);
    state.lock().unwrap().seed_object("file/", b"keep".to_vec());
    let temp = tempfile::TempDir::new().unwrap();
    let local = Arc::new(LocalBackend::new("local", temp.path()).unwrap());
    let engine = TransferEngine::new(
        b,
        local,
        Arc::new(MemoryJournalStore::new()),
        BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    );
    let cfg = EngineConfig::new("move-slash", JobMode::Move, "remote", "local")
        .with_delete_empty_src_dirs(true);
    engine
        .run(&cfg, Arc::new(MemorySyncIndex::new()))
        .await
        .unwrap();
    assert_eq!(std::fs::read(temp.path().join("file")).unwrap(), b"keep");
    assert!(!state.lock().unwrap().objects.contains_key("file/"));
}

#[tokio::test]
async fn gcs_missing_size_never_implies_an_empty_object() {
    let (url, state) = spawn_mock_gcs().await;
    let b = crate::mock_server::make_backend_with_config(&url, |c| c.directory_markers = true);
    let path = BackendPath::from_rel(RelPath::parse("file").unwrap());
    let invalid = InjectedFault::json_error(StatusCode::OK, r#"{"name":"file","generation":"1"}"#);
    state
        .lock()
        .unwrap()
        .faults
        .push("GetObjectMeta", invalid.clone());
    assert!(b.stat(&path).await.is_err());
    state.lock().unwrap().faults.push("GetObjectMeta", invalid);
    assert!(b.open_read(&path, None).await.is_err());
    state.lock().unwrap().faults.push(
        "ListObjects",
        InjectedFault::json_error(
            StatusCode::OK,
            r#"{"kind":"storage#objects","items":[{"name":"file/"}]}"#,
        ),
    );
    assert!(collect(&b, "").await.is_err());
}

#[tokio::test]
async fn parity_implicit_directory_is_virtual() {
    let (url, state) = spawn_mock_gcs().await;
    let b = make_backend(&url);
    b.mkdir(&RelPath::parse("empty").unwrap()).await.unwrap();
    assert!(!state.lock().unwrap().objects.contains_key("empty/"));
}

#[tokio::test]
async fn parity_upload_creates_enabled_parent_markers() {
    let (url, state) = spawn_mock_gcs().await;
    let b = make_backend_with_config(&url, |cfg| cfg.directory_markers = true);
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
async fn rename_trailing_slash_file_uses_exact_generation_and_key() {
    let (url, state) = spawn_mock_gcs().await;
    let backend = make_backend(&url);
    state.lock().unwrap().seed_object("x/", b"OLD".to_vec());
    let src = collect(&backend, "").await.unwrap().remove(0);
    assert_eq!(src.raw_path(), "x/");
    state.lock().unwrap().seed_object("x", b"NEIGHBOR".to_vec());
    let dst = backend
        .rename(&BackendPath::from_entry(&src), "y")
        .await
        .unwrap();
    assert_eq!(dst.raw_path(), "y");
    let g = state.lock().unwrap();
    assert_eq!(g.objects["x"].data, b"NEIGHBOR");
    assert_eq!(g.objects["y"].data, b"OLD");
    assert!(!g.objects.contains_key("x/"));
}

/// Mock operation name of a directory-marker write; files use `UploadMultipart`.
const MARKER_OP: &str = "UploadMedia";

fn dir_path(name: &str) -> BackendPath {
    BackendPath::from_rel(RelPath::parse(name).unwrap()).with_kind(Some(EntryKind::Directory))
}

async fn upload(b: &GcsBackend, path: &str) -> rship_core::Result<rship_core::types::Entry> {
    let init = UploadInit {
        op_id: format!("up-{path}"),
        dst_path: RelPath::parse(path).unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 3,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 256 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    };
    let body = futures::stream::once(async { Ok(bytes::Bytes::from_static(b"abc")) });
    b.put_single_shot(&init, Box::pin(body)).await
}

#[tokio::test]
async fn gcs_uploads_write_each_ancestor_marker_once() {
    let (url, state) = spawn_mock_gcs().await;
    let faults = state.lock().unwrap().faults.clone();
    let b = make_backend_with_config(&url, |c| c.directory_markers = true);
    for i in 0..10 {
        upload(&b, &format!("a/b/c/d/{i}")).await.unwrap();
    }
    assert_eq!(faults.requests_seen(), 10 + 4);

    // A new backend finds the markers in place and does not need to read them.
    let again = make_backend_with_config(&url, |c| c.directory_markers = true);
    upload(&again, "a/b/c/d/x").await.unwrap();
    upload(&again, "a/b/c/d/y").await.unwrap();
    assert_eq!(faults.requests_seen(), 14 + 4 + 2);

    // Deleting a directory forgets its marker.
    upload(&b, "gone/f").await.unwrap();
    let file = BackendPath::from_rel(RelPath::parse("gone/f").unwrap());
    b.delete(&file.with_kind(Some(EntryKind::File)))
        .await
        .unwrap();
    b.delete(&dir_path("gone")).await.unwrap();
    assert!(!state.lock().unwrap().objects.contains_key("gone/"));
    upload(&b, "gone/f").await.unwrap();
    assert!(state.lock().unwrap().objects.contains_key("gone/"));
}

#[tokio::test]
async fn gcs_upload_succeeds_when_ancestor_markers_cannot_be_written() {
    let (url, state) = spawn_mock_gcs().await;
    let b = make_backend_with_config(&url, |c| c.directory_markers = true);
    // A nonempty object at an ancestor key does not block uploads below it.
    state.lock().unwrap().seed_object("file/", b"keep".to_vec());
    upload(&b, "file/child").await.unwrap();
    assert_eq!(state.lock().unwrap().objects["file/"].data, b"keep");
    assert!(b.mkdir(&RelPath::parse("file").unwrap()).await.is_err());

    // Nor does a refused marker, which is not tried again for the next file.
    let faults = state.lock().unwrap().faults.clone();
    let denied = || InjectedFault::json_error(StatusCode::FORBIDDEN, r#"{"error":"no"}"#);
    faults.push_many(MARKER_OP, [denied(), denied()]);
    let before = faults.op_requests(MARKER_OP);
    upload(&b, "one/two/f").await.unwrap();
    upload(&b, "one/two/g").await.unwrap();
    assert_eq!(faults.op_requests(MARKER_OP), before + 2);
    assert!(state.lock().unwrap().objects.contains_key("one/two/g"));
    assert!(!state.lock().unwrap().objects.contains_key("one/two/"));

    // An explicit mkdir reports the error of its own directory.
    faults.push(MARKER_OP, denied());
    let dir = RelPath::parse("one/two").unwrap();
    assert_eq!(
        b.mkdir(&dir).await.unwrap_err().kind,
        ErrorKind::PermissionDenied
    );
    b.mkdir(&dir).await.unwrap();
    assert!(state.lock().unwrap().objects.contains_key("one/two/"));
}

#[tokio::test]
async fn gcs_directory_deletes_that_do_nothing_are_not_reported_as_deletes() {
    let (url, state) = spawn_mock_gcs().await;
    let on = make_backend_with_config(&url, |c| c.directory_markers = true);
    on.mkdir(&RelPath::parse("old").unwrap()).await.unwrap();
    let paths = [dir_path("old"), dir_path("virtual")];

    let off = make_backend(&url);
    let outcome = off.delete_batch_detailed(&paths).await.unwrap();
    assert!(outcome.failures.is_empty());
    let mut gone = outcome.already_gone;
    gone.sort_by(|a, b| a.nfc_path.cmp(&b.nfc_path));
    assert_eq!(gone, paths);
    assert!(state.lock().unwrap().objects.contains_key("old/"));

    let outcome = on.delete_batch_detailed(&paths).await.unwrap();
    assert!(outcome.failures.is_empty());
    assert_eq!(outcome.already_gone, [dir_path("virtual")]);
    assert!(!state.lock().unwrap().objects.contains_key("old/"));
}

/// Sizes come from the object's JSON metadata, so the stored encoding does not affect them.
#[tokio::test]
async fn gcs_metadata_reads_objects_stored_with_gzip_encoding() {
    let (url, state) = spawn_mock_gcs().await;
    for (name, data) in [("logs.gz", b"abc".to_vec()), ("dir/", Vec::new())] {
        let mut g = state.lock().unwrap();
        let generation = g.alloc_gen();
        g.objects.insert(
            name.into(),
            MockGcsObject {
                name: name.into(),
                data,
                generation,
                content_encoding: Some("gzip".into()),
                gzip_uncompressed: Some(b"uncompressed".to_vec()),
                ..Default::default()
            },
        );
    }
    let b = make_backend_with_config(&url, |c| c.directory_markers = true);
    let file = BackendPath::from_rel(RelPath::parse("logs.gz").unwrap());
    let file = b.stat(&file).await.unwrap().unwrap();
    assert_eq!((file.kind, file.size), (EntryKind::File, 3));
    let dir = b.stat(&dir_path("dir")).await.unwrap().unwrap();
    assert_eq!(dir.kind, EntryKind::Directory);
    b.mkdir(&RelPath::parse("dir").unwrap()).await.unwrap();
}

#[tokio::test]
async fn gcs_stores_directories_only_with_markers() {
    let (url, state) = spawn_mock_gcs().await;
    let dir = RelPath::parse("dir").unwrap();

    let off = make_backend(&url);
    off.mkdir(&dir).await.unwrap();
    assert!(!off.stores_directories());
    assert!(state.lock().unwrap().objects.is_empty());

    let on = make_backend_with_config(&url, |c| c.directory_markers = true);
    on.mkdir(&dir).await.unwrap();
    assert!(on.stores_directories());
    assert!(state.lock().unwrap().objects.contains_key("dir/"));
}
