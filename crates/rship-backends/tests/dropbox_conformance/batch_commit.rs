//! Dropbox batch commits (`batch_mode = "sync"` or `"async"`): the reply format, which
//! result belongs to which file, per-item failures, and committing a closed session again
//! without uploading its bytes a second time.

use crate::common::InjectedFault;
use crate::mock_server::{
    ClosedAppendReply, MockDropboxState, batch_backend, batch_backend_with, make_backend,
    spawn_mock_dropbox,
};
use axum::http::StatusCode;
use rship_backends::dropbox::DropboxBackend;
use rship_core::backend::{ChunkAck, ChunkUpload, StorageBackend, UploadInit, UploadProgress};
use rship_core::path::RelPath;
use rship_core::state::{DstPrecondition, OperationRecord, OperationState, SourceVersion};
use rship_core::{ErrorKind, Result};
use rship_transport::TransportConfig;
use serde_json::json;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MTIME_NS: i64 = 1_700_000_000_000_000_000;

/// Open an upload session for `path` and return the operation that drives it.
async fn begin(dbx: &DropboxBackend, path: &str, size: usize) -> OperationRecord {
    let rel = RelPath::parse(path).unwrap();
    let init = UploadInit {
        op_id: format!("op-{path}"),
        dst_path: rel.clone(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: size as u64,
        src_mtime_ns: MTIME_NS,
        planned_chunk_size: 64 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };
    let sess = dbx.begin_upload(&init).await.unwrap();
    OperationRecord {
        op_id: init.op_id,
        session_key: format!("sk-{path}"),
        job_id: "job".into(),
        src_endpoint: "local://src".into(),
        dst_endpoint: dbx.endpoint_identity(),
        src_raw_path: path.into(),
        dst_raw_path: path.into(),
        dst_nfc_path: rel,
        src_version: SourceVersion {
            node_id: None,
            size: size as u64,
            mtime_ns: MTIME_NS,
            ctime_ns: None,
            etag: None,
        },
        dst_precondition: DstPrecondition::Absent,
        existing_dst_node_id: None,
        remote_op_id: sess.remote_op_id,
        backend_kind: "dropbox".into(),
        session_token: Some(sess.session_token),
        backend_meta: sess.backend_meta,
        planned_chunk_size: 64 * 1024,
        confirmed_offset: 0,
        state: OperationState::Completing,
        created_at: 0,
        updated_at: 0,
        expires_at: None,
    }
}

/// Send all of `payload` as the only, final chunk of `op`'s session.
async fn send(dbx: &DropboxBackend, op: &OperationRecord, payload: &[u8]) -> Result<ChunkAck> {
    let (len, body) = (payload.len() as u64, bytes::Bytes::copy_from_slice(payload));
    let body = Box::pin(futures::stream::once(async move { Ok(body) }));
    dbx.upload_chunk(op, ChunkUpload::new(1, 0, len, len, body))
        .await
}

async fn upload(dbx: &DropboxBackend, path: &str, payload: &[u8]) -> Result<ChunkAck> {
    let op = begin(dbx, path, payload.len()).await;
    send(dbx, &op, payload).await
}

fn requests(st: &Arc<Mutex<MockDropboxState>>, op: &str) -> usize {
    st.lock().unwrap().fault_injector().op_requests(op)
}

fn write_error(tag: &str) -> serde_json::Value {
    json!({".tag": "path", "path": {".tag": tag}})
}

#[tokio::test]
async fn each_file_gets_its_own_result_even_when_the_batch_reply_is_out_of_order() {
    let (url, st) = spawn_mock_dropbox().await;
    let dbx = batch_backend(&url);
    st.lock().unwrap().reverse_batch_results_once = true;
    let (a, b) = tokio::join!(
        upload(&dbx, "a.bin", b"payload of file a"),
        upload(&dbx, "b.bin", b"payload of file b"),
    );
    assert_eq!(
        requests(&st, "finish_batch"),
        1,
        "both files share one batch"
    );
    let g = st.lock().unwrap();
    for (ack, key) in [(a, "/a.bin"), (b, "/b.bin")] {
        let entry = ack.unwrap().completed.unwrap();
        assert_eq!(entry.etag.as_deref(), Some(g.entries[key].rev.as_str()));
        assert_eq!(format!("/{}", entry.nfc_path), key);
    }
}

#[tokio::test]
async fn a_result_for_another_path_is_not_accepted_as_this_file() {
    let (url, st) = spawn_mock_dropbox().await;
    let dbx = batch_backend(&url);
    st.lock().unwrap().misdirect_batch_commit_to = Some("/elsewhere.bin".into());
    let err = upload(&dbx, "a.bin", b"payload").await.unwrap_err();
    // Not an integrity error: that would make the engine delete whatever is at `a.bin`.
    assert_eq!(err.kind, ErrorKind::Protocol, "{err}");
    assert!(err.message.contains("/elsewhere.bin"), "{err}");
}

#[tokio::test]
async fn batch_item_failures_are_classified_like_individual_finish_failures() {
    let (url, st) = spawn_mock_dropbox().await;
    let batch = batch_backend(&url);
    let single = make_backend(&url);
    for (failure, kind, reason) in [
        (
            write_error("insufficient_space"),
            ErrorKind::QuotaExceeded,
            "insufficient_space",
        ),
        (
            write_error("member_folder_insufficient_space"),
            ErrorKind::QuotaExceeded,
            "member_folder_insufficient_space",
        ),
        (
            write_error("disallowed_name"),
            ErrorKind::Protocol,
            "disallowed_name",
        ),
        (
            write_error("no_write_permission"),
            ErrorKind::Protocol,
            "no_write_permission",
        ),
        (
            json!({".tag": "path", "path": {".tag": "conflict", "conflict": {".tag": "file"}}}),
            ErrorKind::Protocol,
            "path/conflict/file",
        ),
        (
            json!({".tag": "content_hash_mismatch"}),
            ErrorKind::Integrity,
            "content_hash_mismatch",
        ),
    ] {
        st.lock()
            .unwrap()
            .fail_batch_item("/a.bin", failure.clone(), 1);
        let from_batch = upload(&batch, "a.bin", b"payload").await.unwrap_err();
        let summary = format!("{reason}/.");
        st.lock().unwrap().fault_injector().push(
            "upload_session_finish",
            InjectedFault::json_error(
                StatusCode::CONFLICT,
                json!({"error_summary": summary, "error": failure}).to_string(),
            ),
        );
        let from_single = upload(&single, "a.bin", b"payload").await.unwrap_err();
        assert_eq!(from_batch.kind, kind, "{from_batch}");
        assert_eq!(from_batch.kind, from_single.kind, "{from_single}");
        assert_eq!(from_batch.retry, from_single.retry, "{from_single}");
        assert!(from_batch.message.contains(reason), "{from_batch}");
    }
}

#[tokio::test]
async fn contention_commits_the_closed_session_again_instead_of_uploading_again() {
    for reply in [
        ClosedAppendReply::Closed,
        ClosedAppendReply::IncorrectOffset,
    ] {
        for failure in [
            write_error("too_many_write_operations"),
            json!({".tag": "too_many_write_operations"}),
        ] {
            let (url, st) = spawn_mock_dropbox().await;
            {
                let mut g = st.lock().unwrap();
                g.closed_append_reply = reply;
                g.fail_batch_item("/a.bin", failure, 2);
            }
            let dbx = batch_backend_with(&url, |_| {}, TransportConfig::default());
            let ack = upload(&dbx, "a.bin", b"payload").await.unwrap();
            assert!(ack.completed.is_some(), "{reply:?}");
            assert_eq!(requests(&st, "upload_session_start"), 1);
            assert_eq!(requests(&st, "finish_batch"), 3);
            assert_eq!(st.lock().unwrap().appended_bytes, 7);
        }
    }
}

/// A commit that keeps failing leaves the bytes in the closed session. Whatever Dropbox
/// answers for it, the upload resumes at the end and only the commit is repeated.
#[tokio::test]
async fn a_closed_session_reports_all_its_bytes_and_can_still_be_committed() {
    for reply in [
        ClosedAppendReply::Closed,
        ClosedAppendReply::IncorrectOffset,
    ] {
        for finish_rejects_closed_sessions in [false, true] {
            let (url, st) = spawn_mock_dropbox().await;
            {
                let mut g = st.lock().unwrap();
                g.closed_append_reply = reply;
                g.finish_rejects_closed_sessions = finish_rejects_closed_sessions;
                g.fail_batch_item("/a.bin", write_error("too_many_write_operations"), 2);
            }
            let quick =
                batch_backend_with(&url, |cfg| cfg.max_retries = 1, TransportConfig::default());
            let op = begin(&quick, "a.bin", 7).await;
            let err = send(&quick, &op, b"payload").await.unwrap_err();
            assert_eq!(err.kind, ErrorKind::RateLimited, "{err}");
            assert!(!err.is_retryable(), "the backend already retried: {err}");

            // Another process, even one with batching turned off, finishes the upload.
            let later = make_backend(&url);
            let progress = later.query_upload(&op).await.unwrap();
            assert!(
                matches!(progress, UploadProgress::SequentialOffset(7)),
                "{reply:?}: {progress:?}"
            );
            let entry = later.finish_upload(&op, &[]).await.unwrap();
            assert_eq!(entry.size, 7);
            assert_eq!(st.lock().unwrap().appended_bytes, 7);
        }
    }
}

/// The final append's reply is lost after Dropbox closed the session: sending the chunk
/// again must find the bytes instead of giving the session up.
#[tokio::test]
async fn a_repeated_final_chunk_finds_the_closed_session_complete() {
    for reply in [
        ClosedAppendReply::Closed,
        ClosedAppendReply::IncorrectOffset,
    ] {
        for batching in [true, false] {
            let (url, st) = spawn_mock_dropbox().await;
            st.lock().unwrap().closed_append_reply = reply;
            let dbx = batch_backend(&url);
            st.lock().unwrap().fault_injector().push(
                "upload_session_append_v2",
                InjectedFault::commit_then_reset(),
            );
            let op = begin(&dbx, "a.bin", 7).await;
            assert!(
                send(&dbx, &op, b"payload")
                    .await
                    .unwrap_err()
                    .is_retryable()
            );
            let again = if batching { dbx } else { make_backend(&url) };
            let ack = send(&again, &op, b"payload").await.unwrap();
            assert_eq!(ack.next_offset, Some(7), "{reply:?} batching={batching}");
            assert!(ack.completed.is_none());
            assert_eq!(again.finish_upload(&op, &[]).await.unwrap().size, 7);
            assert_eq!(st.lock().unwrap().appended_bytes, 7);
        }
    }
}

#[tokio::test]
async fn a_session_that_was_already_committed_is_reported_as_expired() {
    for closed in [false, true] {
        let (url, st) = spawn_mock_dropbox().await;
        st.lock().unwrap().committed_sessions_answer_closed = closed;
        let dbx = batch_backend(&url);
        let op = begin(&dbx, "a.bin", 7).await;
        send(&dbx, &op, b"payload").await.unwrap();
        // Someone else replaced the file, so nothing proves the commit any more.
        st.lock().unwrap().entries.clear();
        let progress = dbx.query_upload(&op).await.unwrap();
        assert!(
            matches!(progress, UploadProgress::Expired),
            "closed={closed}: {progress:?}"
        );
        let err = dbx.finish_upload(&op, &[]).await.unwrap_err();
        assert!(err.is_session_expired(), "closed={closed}: {err}");
        assert!(st.lock().unwrap().entries.is_empty(), "nothing committed");
    }
}

#[tokio::test]
async fn a_slow_batch_commit_gets_the_time_of_a_single_finish_and_is_sent_once() {
    let (url, st) = spawn_mock_dropbox().await;
    let transport = || {
        TransportConfig::default()
            .with_control_timeout(Duration::from_millis(250))
            .with_long_control_timeout(Duration::from_secs(10))
    };
    let dbx = batch_backend_with(&url, |_| {}, transport());
    st.lock().unwrap().fault_injector().push(
        "finish_batch",
        InjectedFault::slow_finalize(Duration::from_millis(900)),
    );
    let ack = upload(&dbx, "a.bin", b"payload").await.unwrap();
    assert!(ack.completed.is_some());
    assert_eq!(requests(&st, "finish_batch"), 1);
}

/// The connection breaks before Dropbox handled the batch. The destination is looked up
/// first; only then is the commit sent again.
#[tokio::test]
async fn a_batch_commit_that_never_arrived_is_sent_again_after_a_lookup() {
    let (url, st) = spawn_mock_dropbox().await;
    let dbx = batch_backend(&url);
    st.lock().unwrap().fault_injector().push(
        "finish_batch",
        InjectedFault::mid_body_reset(axum::body::Bytes::new()),
    );
    let ack = upload(&dbx, "a.bin", b"payload").await.unwrap();
    assert!(ack.completed.is_some());
    assert_eq!(requests(&st, "finish_batch"), 2);
    assert!(requests(&st, "get_metadata") >= 1);
    assert_eq!(requests(&st, "upload_session_start"), 1);
}

/// A backend can outlive the runtime its first batch ran on.
#[test]
fn batching_keeps_working_on_a_new_runtime() {
    let server = tokio::runtime::Runtime::new().unwrap();
    let (url, _st) = server.block_on(spawn_mock_dropbox());
    let dbx = batch_backend(&url);
    for name in ["a.bin", "b.bin"] {
        let client = tokio::runtime::Runtime::new().unwrap();
        let ack = client.block_on(upload(&dbx, name, b"payload")).unwrap();
        assert!(ack.completed.is_some(), "{name}");
    }
}

/// Tests that run the transfer engine against a local directory.
#[cfg(feature = "local")]
mod with_local {
    use super::*;
    use rship_core::buffer::BufferPool;
    use rship_core::clock::SystemClock;
    use rship_core::engine::{CancelFlag, EngineConfig, RunReport, TransferEngine};
    use rship_core::state::JobMode;
    use rship_state::{SqliteSyncIndex, StateActor};

    const FILE_SIZE: usize = 150_000;

    struct Source {
        dir: tempfile::TempDir,
        state: Arc<StateActor>,
    }

    impl Source {
        /// A local tree holding one three-chunk file at `rel`.
        fn with_file(rel: &str) -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, vec![7u8; FILE_SIZE]).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + Duration::from_nanos(MTIME_NS as u64))
                .unwrap();
            Self {
                dir,
                state: Arc::new(StateActor::open_in_memory().unwrap()),
            }
        }

        async fn run(&self, dbx: Arc<DropboxBackend>, mode: JobMode) -> RunReport {
            let local = Arc::new(
                rship_backends::local::LocalBackend::new("local", self.dir.path()).unwrap(),
            );
            let engine = TransferEngine::new(
                local,
                dbx,
                self.state.clone(),
                BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
                SystemClock::shared(),
                CancelFlag::new(),
            );
            let cfg = EngineConfig::new("job-dbx-batch", mode, "local", "dbx");
            engine
                .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
                .await
                .unwrap()
        }
    }

    fn quick(url: &str, max_retries: u32) -> Arc<DropboxBackend> {
        batch_backend_with(
            url,
            |cfg| {
                cfg.max_retries = max_retries;
                cfg.batch_timeout_ms = 20;
            },
            TransportConfig::default(),
        )
    }

    /// Dropbox reports `success` metadata next to `.tag`, not under a `success` key.
    #[tokio::test]
    async fn move_with_batching_completes_in_one_run() {
        let (url, st) = spawn_mock_dropbox().await;
        let src = Source::with_file("a.bin");
        let rep = src.run(quick(&url, 2), JobMode::Move).await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_eq!(rep.files_transferred, 1);
        assert!(!src.dir.path().join("a.bin").exists());
        assert_eq!(
            st.lock().unwrap().entries["/a.bin"].data,
            vec![7u8; FILE_SIZE]
        );
    }

    /// Dropbox ignores case and reports the casing of folders that already exist.
    #[tokio::test]
    async fn upload_into_a_folder_with_other_casing_is_kept() {
        let (url, st) = spawn_mock_dropbox().await;
        st.lock().unwrap().ensure_parents("/Photos/Trip/x");
        let src = Source::with_file("photos/trip/x.bin");
        let rep = src.run(quick(&url, 2), JobMode::Copy).await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        {
            let g = st.lock().unwrap();
            assert_eq!(g.entries["/photos/trip/x.bin"].path, "/Photos/Trip/x.bin");
        }
        assert_eq!(requests(&st, "upload_session_start"), 1);
        assert_eq!(requests(&st, "delete_v2"), 0);

        let rep = src.run(quick(&url, 2), JobMode::Copy).await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_eq!(
            rep.files_transferred, 0,
            "the second run finds it unchanged"
        );
    }

    /// Dropbox stays busy for the whole first run. The next run commits the bytes the
    /// session already holds.
    #[tokio::test]
    async fn the_next_run_commits_what_a_busy_dropbox_refused() {
        for reply in [
            ClosedAppendReply::Closed,
            ClosedAppendReply::IncorrectOffset,
        ] {
            let (url, st) = spawn_mock_dropbox().await;
            {
                let mut g = st.lock().unwrap();
                g.closed_append_reply = reply;
                g.finish_rejects_closed_sessions = true;
                g.fail_batch_item("/a.bin", write_error("too_many_write_operations"), 2);
            }
            let src = Source::with_file("a.bin");
            let rep = src.run(quick(&url, 1), JobMode::Copy).await;
            assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
            assert!(
                rep.errors[0].contains("too_many_write_operations"),
                "{:?}",
                rep.errors
            );
            let rep = src.run(quick(&url, 1), JobMode::Copy).await;
            assert!(rep.errors.is_empty(), "{reply:?}: {:?}", rep.errors);
            assert_eq!(requests(&st, "upload_session_start"), 1, "{reply:?}");
            let g = st.lock().unwrap();
            assert_eq!(g.appended_bytes, FILE_SIZE as u64, "{reply:?}");
            assert_eq!(g.entries["/a.bin"].data.len(), FILE_SIZE);
        }
    }
}
