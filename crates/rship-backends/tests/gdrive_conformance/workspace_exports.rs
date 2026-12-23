//! Native Google documents listed as exports: one that cannot be exported, name
//! collisions, read-only protection, reuse of measurements, and exports whose bytes
//! differ between two downloads.

use axum::http::StatusCode;
use futures::StreamExt;
use rship_backends::gdrive::{FOLDER_MIME, GdriveBackend, SHORTCUT_MIME, StaticBearerAuth};
use rship_core::backend::{BackendPath, ListOptions, StorageBackend};
use rship_core::buffer::BufferPool;
use rship_core::clock::SystemClock;
use rship_core::engine::{CancelFlag, EngineConfig, TransferEngine};
use rship_core::path::RelPath;
use rship_core::source::DataSource;
use rship_core::state::{
    DstPrecondition, InProcessScopeLocker, InventoryLockGuard, JobMode, MetadataCacheMode,
    ScopeLocker, SyncDiffIndex,
};
use rship_core::types::{ByteRange, Entry, HashKind, NodeId};
use rship_core::{Error, ErrorKind};
use rship_state::{SqliteSyncIndex, StateActor};
use rship_transport::{HttpTransport, TransportConfig};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::mock_server::{MockChangeItem, MockChangePage, MockFile, MockGdriveServer};
use crate::review_fixes::{
    BIN, GDOC, body, cached_backend, collect_listing, insert_files, is_live, mock_file, paths,
    shortcut, single_shot,
};

const LATER: &str = "2026-12-01T00:00:00.000Z";

/// Every entry of a recursive listing, sorted by path, and every error it yielded.
pub(crate) async fn list_all(backend: &dyn StorageBackend) -> (Vec<Entry>, Vec<Error>) {
    let mut stream = backend
        .list_with_options(&RelPath::root(), &ListOptions::recursive())
        .await
        .unwrap();
    let (mut entries, mut errors) = (Vec::new(), Vec::new());
    while let Some(item) = stream.next().await {
        match item {
            Ok(e) => entries.push(e),
            Err(e) => errors.push(e),
        }
    }
    entries.sort_by(|a, b| a.nfc_path.as_str().cmp(b.nfc_path.as_str()));
    (entries, errors)
}

fn names(entries: &[Entry]) -> Vec<&str> {
    entries.iter().map(|e| e.nfc_path.as_str()).collect()
}

/// The paths of the items a listing reported as impossible to list.
fn failed_items(errors: &[Error]) -> Vec<&str> {
    errors
        .iter()
        .map(|e| {
            e.item_path()
                .unwrap_or_else(|| panic!("the whole listing failed: {e}"))
                .as_str()
        })
        .collect()
}

fn rel(path: &str) -> BackendPath {
    BackendPath::from_rel(RelPath::parse(path).unwrap())
}

fn fail_export(srv: &MockGdriveServer, id: &str, status: StatusCode, reason: &str) {
    srv.state.lock().unwrap().faults.export_errors.insert(
        id.into(),
        (
            status,
            format!(
                r#"{{"error":{{"code":{},"message":"{reason}","errors":[{{"reason":"{reason}"}}]}}}}"#,
                status.as_u16()
            ),
        ),
    );
}

fn export_calls(srv: &MockGdriveServer) -> usize {
    srv.state.lock().unwrap().counters.export_calls
}

fn start_token(srv: &MockGdriveServer, token: &str) {
    srv.state.lock().unwrap().start_page_token = token.into();
}

fn push_change(srv: &MockGdriveServer, from: &str, to: &str, files: Vec<MockFile>) {
    let items = files
        .into_iter()
        .map(|f| MockChangeItem {
            file_id: f.id.clone(),
            file: Some(f),
            removed: false,
        })
        .collect();
    srv.state.lock().unwrap().changes_by_token.insert(
        from.into(),
        MockChangePage {
            items,
            next_page_token: None,
            new_start_page_token: Some(to.into()),
        },
    );
}

/// Another process on the same inventory as [`cached_backend`].
fn reopened(srv: &MockGdriveServer, name: &str, actor: &Arc<StateActor>) -> GdriveBackend {
    GdriveBackend::new(
        srv.config(name)
            .with_root_folder_id("root")
            .with_metadata_cache(MetadataCacheMode::Full),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice", "tok")),
        Some(actor.clone()),
        Some(actor.clone()),
        None,
    )
}

async fn read(
    backend: &dyn StorageBackend,
    entry: &Entry,
    range: Option<ByteRange>,
) -> rship_core::Result<Vec<u8>> {
    let source = backend
        .open_read_entry(entry, &BackendPath::from_entry(entry), range)
        .await?;
    drain(source).await
}

async fn drain(source: DataSource) -> rship_core::Result<Vec<u8>> {
    let DataSource::SequentialStream { mut stream, .. } = source else {
        panic!("an export is a sequential stream")
    };
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

/// `bytes` have the size and the SHA-256 `entry` announces.
fn assert_matches(entry: &Entry, bytes: &[u8]) {
    let checksum = entry.checksum.as_ref().unwrap();
    assert_eq!(entry.size, bytes.len() as u64);
    assert_eq!(checksum.kind, HashKind::Sha256);
    assert_eq!(checksum.hex, hex::encode(Sha256::digest(bytes)));
}

// ===== One document that cannot be exported =====

/// A folder reached through a folder shortcut, outside the listed root.
fn linked_folder(srv: &MockGdriveServer) {
    insert_files(
        srv,
        [
            mock_file("ext", "ext", FOLDER_MIME, "elsewhere"),
            mock_file("ext-doc", "Huge", GDOC, "ext"),
            mock_file("ext-txt", "plain.txt", BIN, "ext"),
            shortcut("link", "linked", "root", "ext", FOLDER_MIME),
        ],
    );
    start_token(srv, "t0");
}

#[tokio::test]
async fn failed_export_never_hides_the_folder_behind_a_shortcut() {
    for (status, reason) in [
        (StatusCode::FORBIDDEN, "exportSizeLimitExceeded"),
        (StatusCode::NOT_FOUND, "notFound"),
    ] {
        let srv = MockGdriveServer::start().await;
        linked_folder(&srv);
        fail_export(&srv, "ext-doc", status, reason);
        let (cached, _actor) = cached_backend(&srv, "cached", "root");
        for backend in [srv.backend("live"), cached] {
            let (entries, errors) = list_all(&backend).await;
            assert_eq!(names(&entries), ["linked", "linked/plain.txt"]);
            assert_eq!(failed_items(&errors), ["linked/Huge.docx"]);
            // Never mistaken for an item that is gone.
            assert!(
                !matches!(
                    errors[0].kind,
                    ErrorKind::NotFound | ErrorKind::PermissionDenied
                ),
                "{}",
                errors[0]
            );
        }
    }
}

#[tokio::test]
async fn failed_export_never_lets_sync_delete_local_copies() {
    let srv = MockGdriveServer::start().await;
    linked_folder(&srv);
    fail_export(
        &srv,
        "ext-doc",
        StatusCode::FORBIDDEN,
        "exportSizeLimitExceeded",
    );
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(tmp.path().join("linked")).unwrap();
    for name in ["linked/Huge.docx", "linked/plain.txt", "stale.txt"] {
        std::fs::write(tmp.path().join(name), b"local copy").unwrap();
    }
    let report = TransferEngine::new(
        Arc::new(srv.backend("source")),
        Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap()),
        Arc::new(StateActor::open_in_memory().unwrap()),
        BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    )
    .run(
        &EngineConfig::new("exports", JobMode::Sync, "drive", "local"),
        Arc::new(SqliteSyncIndex::open_in_memory().unwrap()),
    )
    .await
    .unwrap();
    assert!(
        report.errors.iter().any(|e| e.contains("Huge")),
        "{:?}",
        report.errors
    );
    for name in ["linked/Huge.docx", "linked/plain.txt", "stale.txt"] {
        assert!(tmp.path().join(name).exists(), "{name} was deleted");
    }
}

#[tokio::test]
async fn unexportable_document_blocks_neither_listing_feed_nor_uploads() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("empty-doc", "Empty", GDOC, "root"),
            mock_file("doc", "Report", GDOC, "root"),
            mock_file("txt", "a.txt", BIN, "root"),
        ],
    );
    start_token(&srv, "t0");
    let (cached, _actor) = cached_backend(&srv, "cached", "root");
    for backend in [&srv.backend("live"), &cached] {
        let (entries, errors) = list_all(backend).await;
        assert_eq!(names(&entries), ["Report.docx", "a.txt"]);
        assert_eq!(failed_items(&errors), ["Empty.docx"]);
        assert!(
            errors[0].to_string().contains("Empty.docx"),
            "{}",
            errors[0]
        );
    }

    // The feed passes over it, and reports a document that became too large.
    let mut big = mock_file("doc", "Report", GDOC, "root");
    big.modified_time = LATER.into();
    fail_export(
        &srv,
        "doc",
        StatusCode::FORBIDDEN,
        "exportSizeLimitExceeded",
    );
    insert_files(&srv, [big.clone(), mock_file("new", "b.txt", BIN, "root")]);
    push_change(
        &srv,
        "t0",
        "t1",
        vec![big, mock_file("new", "b.txt", BIN, "root")],
    );
    let report = cached.sync_changes().await.unwrap();
    assert_eq!(report.new_start_page_token.as_deref(), Some("t1"));
    let (entries, errors) = list_all(&cached).await;
    assert_eq!(names(&entries), ["a.txt", "b.txt"]);
    let mut failed = failed_items(&errors);
    failed.sort_unstable();
    assert_eq!(failed, ["Empty.docx", "Report.docx"]);

    let uploaded = cached
        .put_single_shot(
            &single_shot("c.txt", b"new file", DstPrecondition::Absent),
            body(b"new file"),
        )
        .await
        .unwrap();
    assert_eq!(uploaded.size, 8);
}

#[tokio::test]
async fn change_feed_never_exports() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("dir", "dir", FOLDER_MIME, "root"),
            mock_file("outside", "outside", FOLDER_MIME, "elsewhere"),
        ],
    );
    start_token(&srv, "t0");
    let (backend, _actor) = cached_backend(&srv, "cached", "root");
    assert!(backend.bootstrap_inventory().await.unwrap().bootstrapped);

    let inside = mock_file("in", "In", GDOC, "dir");
    let outside = mock_file("out", "Out", GDOC, "outside");
    insert_files(&srv, [inside.clone(), outside.clone()]);
    push_change(&srv, "t0", "t1", vec![inside, outside]);
    let report = backend.sync_changes().await.unwrap();
    assert_eq!(report.new_start_page_token.as_deref(), Some("t1"));
    assert_eq!(report.upserted_nodes, 1);
    assert_eq!(export_calls(&srv), 0);

    let (entries, errors) = list_all(&backend).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(names(&entries), ["dir", "dir/In.docx"]);
    assert_eq!(export_calls(&srv), 1, "only the document in scope");
}

// ===== Name collisions =====

#[tokio::test]
async fn ordinary_file_wins_over_an_export_of_the_same_name() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            // Listed before and after the file it collides with, on pages of one item.
            mock_file("a-doc", "Report", GDOC, "root"),
            mock_file("b-file", "Report.docx", BIN, "root"),
            shortcut("c-alias", "Report", "root", "a-doc", GDOC),
            mock_file("d-doc", "Other", GDOC, "root"),
            // An ordinary shortcut has the name as well.
            mock_file("e-doc", "Linked", GDOC, "root"),
            shortcut("f-link", "Linked.docx", "root", "target", BIN),
            mock_file("target", "target.bin", BIN, "elsewhere"),
        ],
    );
    srv.state.lock().unwrap().faults.list_page_size = Some(1);
    start_token(&srv, "t0");
    let (cached, _actor) = cached_backend(&srv, "cached", "root");
    for backend in [&srv.backend("live"), &cached] {
        let (entries, errors) = list_all(backend).await;
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(
            names(&entries),
            ["Linked.docx", "Other.docx", "Report.docx"]
        );
        for (entry, id) in entries.iter().zip(["f-link", "d-doc", "b-file"]) {
            assert_eq!(entry.node_id.as_ref().unwrap().0, id);
        }
        let stat = backend.stat(&rel("Report.docx")).await.unwrap().unwrap();
        assert_eq!(stat.node_id.unwrap().0, "b-file");

        let single = collect_listing(backend, "Report.docx", &ListOptions::recursive())
            .await
            .unwrap();
        assert_eq!(paths(&single), ["Report.docx"]);
    }

    // It keeps syncing: an upload replaces the ordinary file, not the document.
    srv.backend("live")
        .put_single_shot(
            &single_shot("Report.docx", b"updated", DstPrecondition::Any),
            body(b"updated"),
        )
        .await
        .unwrap();
    assert_eq!(
        srv.state.lock().unwrap().files["b-file"].data,
        b"updated".to_vec()
    );
    assert!(is_live(&srv, "a-doc") && is_live(&srv, "c-alias"));
}

#[tokio::test]
async fn broken_shortcut_never_hides_a_document_of_the_same_name() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("doc", "Report", GDOC, "root"),
            shortcut("broken", "Report.docx", "root", "gone", BIN),
        ],
    );
    start_token(&srv, "t0");
    let (cached, _actor) = cached_backend(&srv, "cached", "root");
    for backend in [&srv.backend("live"), &cached] {
        let (entries, errors) = list_all(backend).await;
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(names(&entries), ["Report.docx"]);
        assert_eq!(entries[0].node_id.as_ref().unwrap().0, "doc");
    }
}

#[tokio::test]
async fn equally_named_ordinary_files_resolve_to_one_of_them() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("one", "same.docx", BIN, "root"),
            mock_file("two", "same.docx", BIN, "root"),
        ],
    );
    let backend = srv.backend("duplicates");
    let entry = backend.stat(&rel("same.docx")).await.unwrap().unwrap();
    assert_eq!(entry.node_id.unwrap().0, "one");

    // Two documents with one exported name stay ambiguous: neither is preferred.
    insert_files(
        &srv,
        [
            mock_file("doc-1", "Twin", GDOC, "root"),
            mock_file("doc-2", "Twin", GDOC, "root"),
        ],
    );
    let err = backend.stat(&rel("Twin.docx")).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Conflict);
}

// ===== Read-only protection =====

#[tokio::test]
async fn upload_over_a_document_shortcut_is_refused_before_anything_is_written() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("doc", "Secret", GDOC, "root"),
            shortcut("alias", "Alias", "root", "doc", GDOC),
            shortcut("chain", "Chain.docx", "root", "alias", SHORTCUT_MIME),
        ],
    );
    start_token(&srv, "t0");
    let (cached, _actor) = cached_backend(&srv, "cached", "root");
    for backend in [&cached, &srv.backend("live")] {
        let (entries, errors) = list_all(backend).await;
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(names(&entries), ["Alias.docx", "Chain.docx", "Secret.docx"]);
        for entry in &entries {
            for by_id in [true, false] {
                let mut init = single_shot(entry.nfc_path.as_str(), b"local", DstPrecondition::Any);
                init.existing_node_id = by_id.then(|| entry.node_id.clone().unwrap());
                let err = backend
                    .put_single_shot(&init, body(b"local"))
                    .await
                    .unwrap_err();
                assert_eq!(err.kind, ErrorKind::Conflict, "{}: {err}", entry.nfc_path);
            }
        }
    }
    let state = srv.state.lock().unwrap();
    assert_eq!(state.counters.multipart_post, 0);
    assert_eq!(state.counters.multipart_patch, 0);
    assert_eq!(state.files.len(), 3);
    assert!(state.files.values().all(|f| !f.trashed));
}

#[tokio::test]
async fn documents_are_never_copied_on_the_server() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("doc", "Report", GDOC, "root"),
            shortcut("alias", "Alias", "root", "doc", GDOC),
        ],
    );
    start_token(&srv, "t0");
    let (cached, _actor) = cached_backend(&srv, "cached", "root");
    for backend in [&cached, &srv.backend("live"), &srv.backend("cold")] {
        if backend.name() != "cold" {
            list_all(backend).await;
        }
        for (id, path) in [("doc", "Report.docx"), ("alias", "Alias.docx")] {
            // Without the entry's etag, only the backend can tell that it is an export.
            for node_id in [Some(NodeId(id.into())), None] {
                let source = BackendPath::new(path, RelPath::parse(path).unwrap(), node_id);
                let copied = backend
                    .server_side_copy(
                        &backend.endpoint_identity(),
                        &source,
                        &single_shot("copy.docx", b"exported", DstPrecondition::Absent),
                    )
                    .await
                    .unwrap();
                assert!(copied.is_none(), "{path}");
            }
        }
    }
    assert_eq!(srv.state.lock().unwrap().counters.copy_calls, 0);
}

#[tokio::test]
async fn exported_entries_are_read_only_also_from_the_sync_index() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("doc", "Report", GDOC, "root"),
            mock_file("txt", "a.txt", BIN, "root"),
            mock_file("dir", "dir", FOLDER_MIME, "root"),
            shortcut("alias", "Alias", "root", "doc", GDOC),
            shortcut("link", "link.txt", "root", "txt", BIN),
        ],
    );
    let listed = srv.backend("lists");
    let (entries, _) = list_all(&listed).await;
    let index = SqliteSyncIndex::open_in_memory().unwrap();
    index.insert_dst_batch(entries.clone()).await.unwrap();
    index.finalize_and_detect_conflicts(true).await.unwrap();
    let stored: Vec<Entry> = index
        .next_dst_only_page(0, 100)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|row| row.dst)
        .collect();
    assert_eq!(stored.len(), 5);
    // Another instance, which has observed nothing.
    let fresh = srv.backend("fresh");
    for entry in entries.iter().chain(&stored) {
        let path = entry.nfc_path.as_str();
        assert_eq!(
            fresh.entry_is_read_only(entry),
            path == "Report.docx" || path == "Alias.docx",
            "{path}"
        );
    }
}

/// Records the keys of the cross-process locks a backend takes.
#[derive(Default)]
struct RecordingLocker {
    locks: InProcessScopeLocker,
    keys: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl ScopeLocker for RecordingLocker {
    async fn acquire(&self, key: &str) -> rship_core::Result<InventoryLockGuard> {
        self.keys.lock().unwrap().push(key.into());
        self.locks.acquire(key).await
    }

    async fn try_acquire(&self, key: &str) -> rship_core::Result<Option<InventoryLockGuard>> {
        self.locks.try_acquire(key).await
    }
}

#[tokio::test]
async fn folder_creation_lock_does_not_depend_on_export_settings() {
    let srv = MockGdriveServer::start().await;
    let mut keys = Vec::new();
    for (skip, formats) in [(true, ""), (false, ""), (false, "pdf")] {
        let locker = Arc::new(RecordingLocker::default());
        let backend = GdriveBackend::new(
            srv.config("locks")
                .with_skip_gdocs(skip)
                .with_export_formats(formats.into()),
            HttpTransport::new(TransportConfig::default()).unwrap(),
            Arc::new(StaticBearerAuth::new("alice", "tok")),
            None,
            Some(locker.clone()),
            None,
        );
        backend
            .mkdir(&RelPath::parse(&format!("dir-{}", keys.len())).unwrap())
            .await
            .unwrap();
        let taken: Vec<String> = locker.keys.lock().unwrap().clone();
        let key = taken.iter().find(|k| k.contains("::mkdir:")).unwrap();
        keys.push(key.split("mkdir:").next().unwrap().to_string());
    }
    assert_eq!(keys[0], keys[1]);
    assert_eq!(keys[0], keys[2]);
}

// ===== Measurements =====

#[tokio::test]
async fn unchanged_documents_are_not_exported_again() {
    let srv = MockGdriveServer::start().await;
    let doc = mock_file("doc", "Report", GDOC, "root");
    insert_files(
        &srv,
        [
            doc.clone(),
            mock_file("other", "Other", GDOC, "root"),
            shortcut("alias", "Alias", "root", "doc", GDOC),
        ],
    );
    start_token(&srv, "t0");
    let (backend, actor) = cached_backend(&srv, "cached", "root");
    let (first, errors) = list_all(&backend).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(names(&first), ["Alias.docx", "Other.docx", "Report.docx"]);
    assert_eq!(export_calls(&srv), 2, "once per document, not per path");

    // Another process, a rebuilt inventory and a rename without an edit all reuse it.
    let backend = reopened(&srv, "cached", &actor);
    assert_eq!(list_all(&backend).await.0, first);
    backend.stat(&rel("Report.docx")).await.unwrap().unwrap();
    assert!(backend.bootstrap_inventory().await.unwrap().bootstrapped);
    let backend = reopened(&srv, "cached", &actor);
    assert_eq!(list_all(&backend).await.0, first);
    let mut renamed = doc.clone();
    renamed.name = "Renamed".into();
    insert_files(&srv, [renamed.clone()]);
    push_change(&srv, "t0", "t1", vec![renamed.clone()]);
    let backend = reopened(&srv, "cached", &actor);
    let (entries, _) = list_all(&backend).await;
    assert_eq!(
        names(&entries),
        ["Alias.docx", "Other.docx", "Renamed.docx"]
    );
    assert_eq!(export_calls(&srv), 2);

    // An edited document is exported again, alone.
    renamed.modified_time = LATER.into();
    insert_files(&srv, [renamed.clone()]);
    push_change(&srv, "t1", "t2", vec![renamed]);
    assert!(list_all(&backend).await.1.is_empty());
    assert_eq!(export_calls(&srv), 3);
}

#[tokio::test]
async fn shared_with_me_catch_up_does_not_export_again() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("s1", "One", GDOC, "owner_a"),
            mock_file("s2", "Two", GDOC, "owner_b"),
        ],
    );
    {
        let mut g = srv.state.lock().unwrap();
        for id in ["s1", "s2"] {
            g.shared_with_me_times
                .insert(id.into(), "2026-11-24T00:00:00.000Z".into());
        }
        g.start_page_token = "t0".into();
    }
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let mut cfg = srv
        .config("shared")
        .with_metadata_cache(MetadataCacheMode::Full);
    cfg.shared_with_me = true;
    let backend = GdriveBackend::new(
        cfg,
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice", "tok")),
        Some(actor.clone()),
        Some(actor),
        None,
    );
    assert_eq!(names(&list_all(&backend).await.0), ["One.docx", "Two.docx"]);
    assert_eq!(export_calls(&srv), 2);
    let quiet = backend.sync_changes().await.unwrap();
    assert_eq!(quiet.upserted_nodes, 0, "{quiet:?}");
    assert_eq!(names(&list_all(&backend).await.0), ["One.docx", "Two.docx"]);
    assert_eq!(export_calls(&srv), 2);
}

#[tokio::test]
async fn only_a_few_documents_are_exported_at_once() {
    let srv = MockGdriveServer::start().await;
    for d in 0..10 {
        let dir = format!("dir-{d}");
        insert_files(&srv, [mock_file(&dir, &dir, FOLDER_MIME, "root")]);
        insert_files(
            &srv,
            (0..6).map(|i| mock_file(&format!("doc-{d}-{i}"), &format!("Doc {i}"), GDOC, &dir)),
        );
    }
    srv.state.lock().unwrap().faults.export_delay = Some(Duration::from_millis(20));
    let backend = srv.backend("bounded");
    let (entries, errors) = list_all(&backend).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(entries.len(), 70);
    let counters = &srv.state.lock().unwrap().counters;
    assert_eq!(counters.export_calls, 60);
    assert!(
        (2..=4).contains(&counters.max_exports_in_flight),
        "{} exports at once",
        counters.max_exports_in_flight
    );
}

// ===== Reads =====

#[tokio::test]
async fn unchanged_document_is_readable_when_every_export_differs() {
    let srv = MockGdriveServer::start().await;
    let mut doc = mock_file("doc", "Report", GDOC, "root");
    insert_files(
        &srv,
        [doc.clone(), shortcut("alias", "Alias", "root", "doc", GDOC)],
    );
    srv.state.lock().unwrap().faults.varying_exports = true;
    start_token(&srv, "t0");
    let (backend, actor) = cached_backend(&srv, "cached", "root");
    let (listed, errors) = list_all(&backend).await;
    assert!(errors.is_empty(), "{errors:?}");
    for entry in &listed {
        // The bytes the listing measured are the bytes sent.
        let path = BackendPath::from_entry(entry);
        assert!(
            backend
                .refresh_source_entry(entry, &path)
                .await
                .unwrap()
                .is_none()
        );
        assert_matches(entry, &read(&backend, entry, None).await.unwrap());
    }
    assert_eq!(export_calls(&srv), 1);

    // A later process knows the measurement but not the bytes, and gets other ones.
    let later = reopened(&srv, "cached", &actor);
    let (relisted, _) = list_all(&later).await;
    assert_eq!(relisted, listed);
    for entry in &relisted {
        let path = BackendPath::from_entry(entry);
        let fresh = later
            .refresh_source_entry(entry, &path)
            .await
            .unwrap()
            .expect("the export has other bytes now");
        assert_eq!(fresh.nfc_path, entry.nfc_path);
        assert_eq!(fresh.node_id, entry.node_id);
        assert_eq!(fresh.mtime_ns, entry.mtime_ns);
        assert_ne!(fresh.size, entry.size);
        assert_matches(&fresh, &read(&later, &fresh, None).await.unwrap());
        // Retrying the attempt changes nothing.
        assert!(
            later
                .refresh_source_entry(&fresh, &path)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(export_calls(&srv), 2);

    // The next run compares the destination with what was transferred, not with the first
    // measurement: otherwise it would copy the unchanged document every time.
    let (next_run, _) = list_all(&reopened(&srv, "cached", &actor)).await;
    for (entry, before) in next_run.iter().zip(&relisted) {
        assert_ne!(entry.size, before.size);
        assert_matches(entry, &read(&later, entry, None).await.unwrap());
    }
    assert_eq!(export_calls(&srv), 2);

    // An edited document is transferred as it is now, with its own modification time.
    doc.modified_time = LATER.into();
    insert_files(&srv, [doc]);
    let third = reopened(&srv, "cached", &actor);
    let report = listed.iter().find(|e| e.nfc_path.as_str() == "Report.docx");
    let report = report.unwrap();
    let fresh = third
        .refresh_source_entry(report, &BackendPath::from_entry(report))
        .await
        .unwrap()
        .unwrap();
    assert!(fresh.mtime_ns > report.mtime_ns);
    assert_matches(&fresh, &read(&third, &fresh, None).await.unwrap());

    // Its change entry arrives later and keeps that measurement.
    let doc = srv.state.lock().unwrap().files["doc"].clone();
    push_change(&srv, "t0", "t1", vec![doc]);
    let exports = export_calls(&srv);
    let (after_edit, _) = list_all(&reopened(&srv, "cached", &actor)).await;
    assert_eq!(after_edit.last(), Some(&fresh));
    assert_eq!(export_calls(&srv), exports);

    // An entry read without a refresh never yields bytes it does not describe.
    let err = read(&reopened(&srv, "cached", &actor), report, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::SourceMutated);
    // Reading by path has no expectation to break.
    let source = reopened(&srv, "cached", &actor)
        .open_read(&rel("Report.docx"), None)
        .await
        .unwrap();
    assert!(!drain(source).await.unwrap().is_empty());
}

#[tokio::test]
async fn unchanged_document_with_varying_exports_copies_without_errors() {
    let srv = MockGdriveServer::start().await;
    insert_files(&srv, [mock_file("doc", "Report", GDOC, "root")]);
    srv.state.lock().unwrap().faults.varying_exports = true;
    start_token(&srv, "t0");
    let (backend, _actor) = cached_backend(&srv, "cached", "root");
    let tmp = tempfile::TempDir::new().unwrap();
    let local = Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap());
    let engine = TransferEngine::new(
        Arc::new(backend),
        local,
        Arc::new(StateActor::open_in_memory().unwrap()),
        BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    );
    for transferred in [1, 0] {
        let report = engine
            .run(
                &EngineConfig::new("exports", JobMode::Sync, "drive", "local"),
                Arc::new(SqliteSyncIndex::open_in_memory().unwrap()),
            )
            .await
            .unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.files_transferred, transferred);
    }
    let local = std::fs::read(tmp.path().join("Report.docx")).unwrap();
    assert!(local.starts_with(b"export "));
}

#[tokio::test]
async fn export_reads_return_the_requested_range() {
    let srv = MockGdriveServer::start().await;
    insert_files(&srv, [mock_file("doc", "Report", GDOC, "root")]);
    let backend = srv.backend("ranges");
    let entry = backend.stat(&rel("Report.docx")).await.unwrap().unwrap();
    for (offset, len, expected) in [(0, 8, "exported"), (2, 4, "port"), (8, 0, "")] {
        let range = Some(ByteRange { offset, len });
        assert_eq!(
            read(&backend, &entry, range).await.unwrap(),
            expected.as_bytes()
        );
        let by_path = backend.open_read(&rel("Report.docx"), range).await.unwrap();
        assert_eq!(drain(by_path).await.unwrap(), expected.as_bytes());
    }
    let past_end = Some(ByteRange { offset: 4, len: 5 });
    let err = read(&backend, &entry, past_end).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidGeometry);
}

#[tokio::test]
async fn hash_of_a_document_is_the_hash_of_its_export() {
    let srv = MockGdriveServer::start().await;
    insert_files(&srv, [mock_file("doc", "Report", GDOC, "root")]);
    let backend = srv.backend("hashes");
    let path = rel("Report.docx");
    let sha256 = backend
        .compute_hash(&path, HashKind::Sha256)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sha256.hex, hex::encode(Sha256::digest(b"exported")));
    let md5 = backend.compute_hash(&path, HashKind::Md5).await.unwrap();
    assert!(md5.is_none());
}

// ===== Whole syncs =====

async fn sync(
    src: Arc<dyn StorageBackend>,
    dst: Arc<dyn StorageBackend>,
) -> rship_core::engine::RunReport {
    TransferEngine::new(
        src,
        dst,
        Arc::new(StateActor::open_in_memory().unwrap()),
        BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    )
    .run(
        &EngineConfig::new("exports", JobMode::Sync, "src", "dst"),
        Arc::new(SqliteSyncIndex::open_in_memory().unwrap()),
    )
    .await
    .unwrap()
}

fn local(dir: &std::path::Path) -> Arc<dyn StorageBackend> {
    Arc::new(rship_backends::local::LocalBackend::new("local", dir).unwrap())
}

#[tokio::test]
async fn sync_keeps_documents_in_the_destination_without_an_error() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("doc", "Notes", GDOC, "root"),
            shortcut("alias", "Alias", "root", "doc", GDOC),
            mock_file("old", "old.txt", BIN, "root"),
        ],
    );
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::write(tmp.path().join("a.txt"), b"local").unwrap();
    for transferred in [1, 0] {
        let report = sync(local(tmp.path()), Arc::new(srv.backend("dst"))).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.files_transferred, transferred);
        assert!(is_live(&srv, "doc") && is_live(&srv, "alias"));
        assert!(!is_live(&srv, "old"), "ordinary files are still mirrored");
    }
}

#[tokio::test]
async fn unexportable_document_stops_neither_direction_of_a_sync() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("empty-doc", "Empty", GDOC, "root"),
            mock_file("txt", "remote.txt", BIN, "root"),
        ],
    );
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::write(tmp.path().join("local.txt"), b"local").unwrap();
    let up = sync(local(tmp.path()), Arc::new(srv.backend("dst"))).await;
    assert_eq!(up.files_transferred, 1);
    assert_eq!(up.errors.len(), 1, "{:?}", up.errors);
    assert!(up.errors[0].contains("Empty.docx"), "{:?}", up.errors);
    assert!(is_live(&srv, "txt"), "nothing is deleted in such a run");

    let down = sync(Arc::new(srv.backend("src")), local(tmp.path())).await;
    assert_eq!(down.files_transferred, 1);
    assert_eq!(down.errors.len(), 1, "{:?}", down.errors);
    assert!(tmp.path().join("remote.txt").exists());
}

#[tokio::test]
async fn document_measured_by_an_earlier_process_copies_once_when_exports_vary() {
    let srv = MockGdriveServer::start().await;
    insert_files(&srv, [mock_file("doc", "Report", GDOC, "root")]);
    srv.state.lock().unwrap().faults.varying_exports = true;
    start_token(&srv, "t0");
    let (first, actor) = cached_backend(&srv, "cached", "root");
    assert!(list_all(&first).await.1.is_empty());
    let tmp = tempfile::TempDir::new().unwrap();
    for transferred in [1, 0] {
        let src = Arc::new(reopened(&srv, "cached", &actor));
        let report = sync(src, local(tmp.path())).await;
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.files_transferred, transferred);
    }
}
