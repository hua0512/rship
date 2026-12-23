//! Regression tests for the December 2026 review of the Google Drive backend: listing
//! completeness, non-recursive directory deletes, change-feed batch ordering, feed
//! coverage, shortcut error handling, name encoding and exact-name lookups.

use futures::StreamExt;
use rship_backends::gdrive::{FOLDER_MIME, GdriveBackend, SHORTCUT_MIME, StaticBearerAuth};
use rship_core::ErrorKind;
use rship_core::backend::{BackendPath, ListOptions, StorageBackend, UploadInit};
use rship_core::buffer::BufferPool;
use rship_core::clock::SystemClock;
use rship_core::engine::{CancelFlag, EngineConfig, TransferEngine};
use rship_core::path::RelPath;
use rship_core::state::{
    DeltaInventoryStore, DstPrecondition, JobMode, MetadataCacheMode, ScopeLocker,
};
use rship_core::types::EntryKind;
use rship_state::{SqliteSyncIndex, StateActor};
use rship_transport::{HttpTransport, TransportConfig};
use std::collections::HashMap;
use std::sync::Arc;

use crate::mock_server::{MockChangeItem, MockChangePage, MockFile, MockGdriveServer};
use crate::workspace_exports::list_all;

pub(crate) fn mock_file(id: &str, name: &str, mime: &str, parent: &str) -> MockFile {
    MockFile {
        id: id.into(),
        name: name.into(),
        mime_type: mime.into(),
        parents: vec![parent.into()],
        modified_time: "2026-11-24T00:00:00.000Z".into(),
        data: if mime == FOLDER_MIME {
            vec![]
        } else {
            format!("data-{id}").into_bytes()
        },
        trashed: false,
        shortcut_target: None,
        app_properties: HashMap::new(),
    }
}

pub(crate) fn insert_files(srv: &MockGdriveServer, files: impl IntoIterator<Item = MockFile>) {
    let mut g = srv.state.lock().unwrap();
    for f in files {
        g.files.insert(f.id.clone(), f);
    }
}

/// Drain a listing into sorted `(path, kind)` pairs, or the first error.
pub(crate) async fn collect_listing(
    backend: &dyn StorageBackend,
    prefix: &str,
    options: &ListOptions,
) -> rship_core::Result<Vec<(String, EntryKind)>> {
    let prefix = RelPath::parse(prefix).unwrap();
    let mut stream = backend.list_with_options(&prefix, options).await?;
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        let e = item?;
        out.push((e.nfc_path.as_str().to_string(), e.kind));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

pub(crate) fn paths(listing: &[(String, EntryKind)]) -> Vec<&str> {
    listing.iter().map(|(p, _)| p.as_str()).collect()
}

pub(crate) const BIN: &str = "application/octet-stream";

#[tokio::test]
async fn catch_up_resolves_parents_across_inventory_batches_and_commits_one_token() {
    let srv = MockGdriveServer::start().await;
    let mut parent = mock_file("parent", "before", FOLDER_MIME, "root");
    insert_files(&srv, [parent.clone()]);
    srv.state.lock().unwrap().start_page_token = "before".into();
    let backend = GdriveBackend::new(
        srv.config("batched-changes")
            .with_metadata_cache(MetadataCacheMode::Full),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice", "tok")),
        None,
        None,
        None,
    );
    assert!(backend.bootstrap_inventory().await.unwrap().bootstrapped);
    let mut items = Vec::new();
    for i in 0..2_001 {
        let id = format!("file-{i}");
        items.push(MockChangeItem {
            file: Some(mock_file(&id, &id, BIN, "parent")),
            file_id: id,
            removed: false,
        });
    }
    parent.name = "after".into();
    items.push(MockChangeItem {
        file_id: parent.id.clone(),
        file: Some(parent),
        removed: false,
    });
    let mut token = "before".to_string();
    for (i, page) in items.chunks(1_000).enumerate() {
        let last = (i + 1) * 1_000 >= items.len();
        let next = format!("page-{}", i + 2);
        srv.state.lock().unwrap().changes_by_token.insert(
            token,
            MockChangePage {
                items: page.to_vec(),
                next_page_token: (!last).then(|| next.clone()),
                new_start_page_token: last.then(|| "after".into()),
            },
        );
        token = next;
    }
    let report = backend.sync_changes().await.unwrap();
    assert_eq!(report.new_start_page_token.as_deref(), Some("after"));
    assert_eq!(report.upserted_nodes, 2_002);
    let entries = backend
        .project_cached_entries(&RelPath::root(), true)
        .await
        .unwrap();
    assert_eq!(entries.len(), 2_002);
    assert!(
        entries
            .iter()
            .all(|e| e.nfc_path.as_str() == "after"
                || e.nfc_path.as_str().starts_with("after/file-"))
    );
}

// =========================================================================
// Finding 2: a folder moved out of a directory trashed in the same catch-up batch
// keeps its unchanged descendants, in both inventory stores.
// =========================================================================

async fn moved_folder_survives_eviction_of_old_parent(
    store: Option<(Arc<dyn DeltaInventoryStore>, Arc<dyn ScopeLocker>)>,
) {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("A", "A", FOLDER_MIME, "root"),
            mock_file("T", "T", FOLDER_MIME, "root"),
            mock_file("B", "B", FOLDER_MIME, "A"),
            mock_file("C", "C", FOLDER_MIME, "B"),
            mock_file("deep", "deep.bin", BIN, "C"),
            mock_file("leaf", "leaf.txt", BIN, "B"),
        ],
    );
    srv.state.lock().unwrap().start_page_token = "tok-1".into();

    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice", "tok"));
    let cfg = srv
        .config("gd-move-evict")
        .with_metadata_cache(MetadataCacheMode::Full);
    let (inv, locker) = match store {
        Some((inv, locker)) => (Some(inv), Some(locker)),
        None => (None, None),
    };
    let backend = GdriveBackend::new(cfg, transport, auth, inv, locker, None);
    let boot = backend.bootstrap_inventory().await.unwrap();
    assert!(boot.bootstrapped);

    // Between two runs: B moved from A to T, then A trashed. Only B and A have change
    // entries; B's descendants are unchanged and never appear in the feed.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.get_mut("B").unwrap().parents = vec!["T".into()];
        g.files.get_mut("A").unwrap().trashed = true;
        let b = g.files["B"].clone();
        let a = g.files["A"].clone();
        g.changes_by_token.insert(
            "tok-1".into(),
            MockChangePage {
                items: vec![
                    MockChangeItem {
                        file_id: "B".into(),
                        removed: false,
                        file: Some(b),
                    },
                    MockChangeItem {
                        file_id: "A".into(),
                        removed: false,
                        file: Some(a),
                    },
                ],
                next_page_token: None,
                new_start_page_token: Some("tok-2".into()),
            },
        );
    }
    let rep = backend.sync_changes().await.unwrap();
    assert_eq!(rep.new_start_page_token.as_deref(), Some("tok-2"));

    let mut projected: Vec<String> = backend
        .project_cached_entries(&RelPath::root(), true)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.nfc_path.as_str().to_string())
        .collect();
    projected.sort();
    assert_eq!(
        projected,
        vec!["T", "T/B", "T/B/C", "T/B/C/deep.bin", "T/B/leaf.txt"],
        "moved folder must keep its unchanged descendants"
    );

    let listed = collect_listing(&backend, "T", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(
        paths(&listed),
        vec!["T/B", "T/B/C", "T/B/C/deep.bin", "T/B/leaf.txt"]
    );
}

#[tokio::test]
async fn gdrive_catch_up_keeps_subtree_of_folder_moved_out_of_trashed_parent_sqlite() {
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    moved_folder_survives_eviction_of_old_parent(Some((actor.clone(), actor))).await;
}

#[tokio::test]
async fn gdrive_catch_up_keeps_subtree_of_folder_moved_out_of_trashed_parent_in_memory() {
    moved_folder_survives_eviction_of_old_parent(None).await;
}

// =========================================================================
// Finding 1: folder deletes are refused while a child remains, including children the
// listing hides (native Google Docs, shortcuts to them, broken shortcuts).
// =========================================================================

pub(crate) const GDOC: &str = "application/vnd.google-apps.document";

pub(crate) fn shortcut(
    id: &str,
    name: &str,
    parent: &str,
    target: &str,
    target_mime: &str,
) -> MockFile {
    let mut f = mock_file(id, name, SHORTCUT_MIME, parent);
    f.shortcut_target = Some((target.into(), target_mime.into()));
    f
}

fn dir_path(p: &str) -> BackendPath {
    BackendPath::from_rel(RelPath::parse(p).unwrap()).with_kind(Some(EntryKind::Directory))
}

pub(crate) fn is_live(srv: &MockGdriveServer, id: &str) -> bool {
    srv.state
        .lock()
        .unwrap()
        .files
        .get(id)
        .is_some_and(|f| !f.trashed)
}

#[tokio::test]
async fn gdrive_folder_delete_refuses_folders_whose_children_the_listing_hides() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("docs", "Docs", FOLDER_MIME, "root"),
            mock_file("plan", "Plan", GDOC, "docs"),
            mock_file("sc_doc_dir", "DocShortcut", FOLDER_MIME, "root"),
            shortcut("sc_doc", "Plan link", "sc_doc_dir", "plan", GDOC),
            mock_file("broken_dir", "Broken", FOLDER_MIME, "root"),
            shortcut("sc_gone", "gone link", "broken_dir", "missing-target", BIN),
            mock_file("trash_only", "TrashOnly", FOLDER_MIME, "root"),
            {
                let mut f = mock_file("old", "old.bin", BIN, "trash_only");
                f.trashed = true;
                f
            },
        ],
    );
    let backend = srv.configured(srv.config("gd-hidden-children").with_skip_gdocs(true));

    for (dir, hidden_child) in [
        ("Docs", "plan"),
        ("DocShortcut", "sc_doc"),
        ("Broken", "sc_gone"),
    ] {
        // The listing shows the folder as empty...
        let listed = collect_listing(&backend, dir, &ListOptions::recursive())
            .await
            .unwrap();
        assert!(listed.is_empty(), "{dir}: {listed:?}");
        // ...but deleting it is refused and nothing is trashed.
        for target in [
            dir_path(dir),
            BackendPath::from_rel(RelPath::parse(dir).unwrap()),
        ] {
            let err = backend.delete(&target).await.unwrap_err();
            assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty, "{dir}: {err}");
        }
        assert!(
            is_live(&srv, hidden_child),
            "{dir}: hidden child was trashed"
        );
    }
    assert!(is_live(&srv, "docs") && is_live(&srv, "sc_doc_dir") && is_live(&srv, "broken_dir"));

    // Items already in the trash are not children: the folder is deleted.
    backend.delete(&dir_path("TrashOnly")).await.unwrap();
    assert!(!is_live(&srv, "trash_only"));
}

/// `rship move gdrive:Projects /local --delete-empty-src-dirs` moves the files and keeps
/// every folder that still holds a native Google Doc.
#[tokio::test]
async fn gdrive_move_with_delete_empty_src_dirs_keeps_folders_holding_google_docs() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("projects", "Projects", FOLDER_MIME, "root"),
            mock_file("a", "a.txt", BIN, "projects"),
            mock_file("docs", "Docs", FOLDER_MIME, "projects"),
            mock_file("plan", "Plan", GDOC, "docs"),
            mock_file("notes", "notes.txt", BIN, "docs"),
            mock_file("empty", "Empty", FOLDER_MIME, "projects"),
        ],
    );
    let gdrive: Arc<dyn StorageBackend> =
        Arc::new(srv.configured(srv.config("gd-move").with_skip_gdocs(true)));
    let tmp = tempfile::TempDir::new().unwrap();
    let local: Arc<dyn StorageBackend> =
        Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap());
    let state = Arc::new(StateActor::open_in_memory().unwrap());
    let engine = TransferEngine::new(
        gdrive.clone(),
        local,
        state,
        BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    );
    let cfg = EngineConfig::new("job-move", JobMode::Move, "gd", "local")
        .with_prefixes(RelPath::parse("Projects").unwrap(), RelPath::root())
        .with_delete_empty_src_dirs(true);
    let idx = Arc::new(SqliteSyncIndex::open_in_memory().unwrap());
    let rep = engine.run(&cfg, idx).await.unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert!(tmp.path().join("a.txt").exists());
    assert!(tmp.path().join("Docs/notes.txt").exists());

    assert!(
        !is_live(&srv, "a") && !is_live(&srv, "notes"),
        "files moved"
    );
    assert!(!is_live(&srv, "empty"), "empty folder removed");
    assert!(is_live(&srv, "docs"), "folder holding a Google Doc kept");
    assert!(is_live(&srv, "plan"), "Google Doc kept");
    assert!(is_live(&srv, "projects"), "source root kept");
}

// =========================================================================
// Finding 6: Drive `name = '…'` queries are case-insensitive; lookups must only accept
// an exact name.
// =========================================================================

pub(crate) fn single_shot(
    path: &str,
    data: &'static [u8],
    precondition: DstPrecondition,
) -> UploadInit {
    UploadInit {
        op_id: format!("op-{path}"),
        dst_path: RelPath::parse(path).unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: data.len() as u64,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 4096,
        checksums: vec![],
        precondition,
        src_etag: None,
    }
}

pub(crate) fn body(data: &'static [u8]) -> rship_core::source::ByteStream {
    Box::pin(futures::stream::once(async move {
        Ok(bytes::Bytes::from_static(data))
    }))
}

#[tokio::test]
async fn replacing_a_shortcut_preserves_same_name_siblings_and_survives_copy_failure() {
    use rship_core::types::NodeId;

    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("source", "source", BIN, "root"),
            mock_file("other", "name", BIN, "root"),
            shortcut("selected", "name", "root", "source", BIN),
            shortcut("sibling", "name", "root", "source", BIN),
        ],
    );
    let backend = srv.backend("gd-duplicate");
    let mut init = single_shot("name", b"data-source", DstPrecondition::Any);
    let err = backend
        .put_single_shot(&init, body(b"data-source"))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Conflict);

    init.existing_node_id = Some(NodeId("selected".into()));
    srv.fault_injector().push(
        "files.copy",
        crate::common::InjectedFault::json_error(
            axum::http::StatusCode::FORBIDDEN,
            r#"{"error":{"code":403,"message":"Denied"}}"#.to_string(),
        ),
    );
    let source = BackendPath::new(
        "source",
        RelPath::parse("source").unwrap(),
        Some(NodeId("source".into())),
    );
    assert!(
        backend
            .server_side_copy(&backend.endpoint_identity(), &source, &init)
            .await
            .is_err()
    );
    assert!(is_live(&srv, "selected"));
    assert_eq!(srv.fault_injector().op_requests("files.copy"), 1);

    // Drive stored the file, but the reply failed integrity verification. The
    // old shortcut must remain until a replay verifies this exact file ID.
    init.pregenerated_id = Some(NodeId("replacement".into()));
    srv.state.lock().unwrap().faults.corrupt_upload_md5_once = true;
    let err = backend
        .put_single_shot(&init, body(b"data-source"))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Integrity);
    assert!(is_live(&srv, "selected"));
    assert!(is_live(&srv, "replacement"));

    backend
        .put_single_shot(&init, body(b"data-source"))
        .await
        .unwrap();
    assert!(!is_live(&srv, "selected"));
    assert!(is_live(&srv, "sibling"));
    assert_eq!(srv.state.lock().unwrap().files["other"].data, b"data-other");
    assert_eq!(
        srv.state.lock().unwrap().files["source"].data,
        b"data-source"
    );
}

#[tokio::test]
async fn gdrive_name_lookups_are_case_sensitive() {
    let srv = MockGdriveServer::start().await;
    let mut readme = mock_file("readme", "readme", BIN, "root");
    readme.data = b"lowercase readme".to_vec();
    insert_files(
        &srv,
        [
            mock_file("docs", "docs", FOLDER_MIME, "root"),
            mock_file("docs_a", "a.txt", BIN, "docs"),
            readme,
        ],
    );
    let backend = srv.backend("gd-case");

    // A differently-cased name is a different path.
    assert!(
        backend
            .stat(&BackendPath::from_rel(RelPath::parse("README").unwrap()))
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        backend
            .stat(&BackendPath::from_rel(
                RelPath::parse("Docs/a.txt").unwrap()
            ))
            .await
            .unwrap()
            .is_none()
    );

    // Uploading `Docs/a.txt` creates a new `Docs` folder instead of adopting `docs`.
    backend
        .put_single_shot(
            &single_shot("Docs/a.txt", b"upper", DstPrecondition::Absent),
            body(b"upper"),
        )
        .await
        .unwrap();
    // Overwriting `README` (non-`Absent` precondition) must not PATCH `readme`.
    backend
        .put_single_shot(
            &single_shot("README", b"UPPERCASE README", DstPrecondition::Any),
            body(b"UPPERCASE README"),
        )
        .await
        .unwrap();

    let g = srv.state.lock().unwrap();
    assert_eq!(g.files["readme"].data, b"lowercase readme");
    assert_eq!(g.files["readme"].name, "readme");
    assert_eq!(g.files["docs_a"].parents, vec!["docs".to_string()]);
    let upper_docs: Vec<&MockFile> = g
        .files
        .values()
        .filter(|f| f.name == "Docs" && f.mime_type == FOLDER_MIME)
        .collect();
    assert_eq!(upper_docs.len(), 1, "a separate `Docs` folder is created");
    let upper_id = upper_docs[0].id.clone();
    assert!(
        g.files.values().any(|f| f.name == "a.txt"
            && f.parents == vec![upper_id.clone()]
            && f.data == b"upper")
    );
    assert!(
        g.files
            .values()
            .any(|f| f.name == "README" && f.data == b"UPPERCASE README")
    );
}

// =========================================================================
// Finding 3: the change feed is chosen by where the root actually lives; a root no
// change log covers is never served from the cached inventory.
// =========================================================================

pub(crate) fn cached_backend(
    srv: &MockGdriveServer,
    name: &str,
    root: &str,
) -> (GdriveBackend, Arc<StateActor>) {
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice", "tok"));
    let cfg = srv
        .config(name)
        .with_root_folder_id(root)
        .with_metadata_cache(MetadataCacheMode::Full);
    let backend = GdriveBackend::new(
        cfg,
        transport,
        auth,
        Some(actor.clone()),
        Some(actor.clone()),
        None,
    );
    (backend, actor)
}

/// A folder shared with the user (its parent is in someone else's drive) is not covered
/// by the `restrictToMyDrive` user log: it is listed live every time, so a file added
/// remotely is seen, and no inventory or token is stored for it.
#[tokio::test]
async fn gdrive_shared_with_me_root_folder_is_listed_live_not_from_a_stale_snapshot() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("shared", "Shared", FOLDER_MIME, "someone_elses_folder"),
            mock_file("s1", "one.txt", BIN, "shared"),
        ],
    );
    srv.state
        .lock()
        .unwrap()
        .faults
        .forbidden_file_ids
        .insert("someone_elses_folder".into());
    let (backend, actor) = cached_backend(&srv, "gd-shared-root", "shared");

    let first = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(paths(&first), vec!["one.txt"]);

    // The owner adds a file; the user's restricted change log would never report it.
    insert_files(&srv, [mock_file("s2", "two.txt", BIN, "shared")]);
    let second = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(paths(&second), vec!["one.txt", "two.txt"]);

    {
        let g = srv.state.lock().unwrap();
        assert!(
            g.counters.change_params.is_empty(),
            "no change feed may be read for an uncovered root: {:?}",
            g.counters.change_params
        );
        assert_eq!(g.counters.start_page_token_calls, 0);
    }
    assert!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .is_none()
    );
}

/// A root folder inside a shared drive, configured without `shared_drive_id`, reads that
/// drive's own change log (`driveId`), with the start token from the same log.
#[tokio::test]
async fn gdrive_root_folder_in_shared_drive_uses_that_drives_change_log() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("proj", "Project", FOLDER_MIME, "0ATeamDrive"),
            mock_file("p1", "plan.txt", BIN, "proj"),
        ],
    );
    srv.state
        .lock()
        .unwrap()
        .shared_drive_ids
        .insert("0ATeamDrive".into());
    let (backend, _actor) = cached_backend(&srv, "gd-team-root", "proj");

    let first = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(paths(&first), vec!["plan.txt"]);
    // Second listing catches up through the change log.
    collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();

    let g = srv.state.lock().unwrap();
    assert!(
        g.counters
            .start_page_token_params
            .iter()
            .all(|p| p.get("driveId").map(String::as_str) == Some("0ATeamDrive")),
        "{:?}",
        g.counters.start_page_token_params
    );
    assert!(!g.counters.change_params.is_empty());
    for p in &g.counters.change_params {
        assert_eq!(p.get("driveId").map(String::as_str), Some("0ATeamDrive"));
        assert_eq!(
            p.get("includeItemsFromAllDrives").map(String::as_str),
            Some("true")
        );
        assert!(!p.contains_key("restrictToMyDrive"), "{p:?}");
    }
}

/// A custom root folder inside My Drive keeps the restricted user log.
#[tokio::test]
async fn gdrive_root_folder_in_my_drive_uses_restricted_user_log() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("outer", "Outer", FOLDER_MIME, "root"),
            mock_file("inner", "Inner", FOLDER_MIME, "outer"),
            mock_file("i1", "x.txt", BIN, "inner"),
        ],
    );
    let (backend, _actor) = cached_backend(&srv, "gd-mydrive-root", "inner");
    collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    let g = srv.state.lock().unwrap();
    assert!(!g.counters.change_params.is_empty());
    for p in &g.counters.change_params {
        assert_eq!(p.get("restrictToMyDrive").map(String::as_str), Some("true"));
        assert!(!p.contains_key("driveId"));
    }
}

/// An inventory an earlier version built for an uncovered root is discarded instead of
/// being trusted.
#[tokio::test]
async fn gdrive_stale_inventory_of_uncovered_root_is_discarded() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("shared", "Shared", FOLDER_MIME, "someone_elses_folder"),
            mock_file("s1", "live.txt", BIN, "shared"),
        ],
    );
    srv.state
        .lock()
        .unwrap()
        .faults
        .forbidden_file_ids
        .insert("someone_elses_folder".into());
    let (backend, actor) = cached_backend(&srv, "gd-stale-root", "shared");
    actor
        .apply_change_batch(
            &backend.scope(),
            rship_core::state::DeltaChangeBatch {
                upserts: vec![rship_core::state::DeltaNodeRecord {
                    file_id: "ghost".into(),
                    parent_id: Some("shared".into()),
                    raw_name: "ghost.txt".into(),
                    nfc_name: "ghost.txt".into(),
                    kind: EntryKind::File,
                    size: 1,
                    mtime_ns: 1,
                    md5: None,
                    trashed: false,
                    generation: 1,
                    updated_at: 1,
                }],
                new_start_page_token: Some("old-token".into()),
                validated_at: Some(i64::MAX / 2),
                updated_at: 1,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let listed = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(paths(&listed), vec!["live.txt"]);
    assert!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .is_none()
    );
}

// =========================================================================
// Finding 7: `changeType: "drive"` entries (no `fileId`) are handled explicitly.
// =========================================================================

async fn shared_drive_backend_with_inventory(
    srv: &MockGdriveServer,
) -> (GdriveBackend, Arc<StateActor>) {
    {
        let mut g = srv.state.lock().unwrap();
        g.shared_drive_ids.insert("0ASD".into());
        g.start_page_token = "sd-1".into();
        let f = mock_file("sd_a", "a.txt", BIN, "0ASD");
        g.files.insert(f.id.clone(), f);
    }
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice", "tok"));
    let backend = GdriveBackend::new(
        srv.config("gd-sd-feed")
            .with_shared_drive_id("0ASD")
            .with_metadata_cache(MetadataCacheMode::Full),
        transport,
        auth,
        Some(actor.clone()),
        Some(actor.clone()),
        None,
    );
    let boot = backend.bootstrap_inventory().await.unwrap();
    assert!(boot.bootstrapped);
    (backend, actor)
}

#[tokio::test]
async fn gdrive_drive_level_change_entries_do_not_break_catch_up() {
    let srv = MockGdriveServer::start().await;
    let (backend, actor) = shared_drive_backend_with_inventory(&srv).await;
    {
        let mut g = srv.state.lock().unwrap();
        let f = mock_file("sd_b", "b.txt", BIN, "0ASD");
        g.files.insert(f.id.clone(), f.clone());
        g.changes_by_token.insert(
            "sd-1".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "sd_b".into(),
                    removed: false,
                    file: Some(f),
                }],
                next_page_token: None,
                new_start_page_token: Some("sd-2".into()),
            },
        );
        // The shared drive was renamed: a drive-level entry without `fileId`.
        g.raw_changes_by_token.insert(
            "sd-1".into(),
            vec![serde_json::json!({
                "changeType": "drive",
                "driveId": "0ASD",
                "removed": false,
                "drive": { "id": "0ASD", "name": "Renamed team drive" }
            })],
        );
    }
    let rep = backend.sync_changes().await.unwrap();
    assert_eq!(rep.new_start_page_token.as_deref(), Some("sd-2"));
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("sd-2")
    );
    let listed = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(paths(&listed), vec!["a.txt", "b.txt"]);
}

/// Losing access to the shared drive that holds the root makes the snapshot unusable:
/// catch-up rebuilds instead of serving it, and the rebuild reports the missing drive.
#[tokio::test]
async fn gdrive_removed_shared_drive_change_forces_a_rebuild() {
    let srv = MockGdriveServer::start().await;
    let (backend, actor) = shared_drive_backend_with_inventory(&srv).await;
    {
        let mut g = srv.state.lock().unwrap();
        g.changes_by_token.insert(
            "sd-1".into(),
            MockChangePage {
                items: vec![],
                next_page_token: None,
                new_start_page_token: Some("sd-2".into()),
            },
        );
        g.raw_changes_by_token.insert(
            "sd-1".into(),
            vec![serde_json::json!({
                "changeType": "drive",
                "driveId": "0ASD",
                "removed": true
            })],
        );
        // The user is no longer a member: the drive's folders are inaccessible.
        g.faults.forbidden_file_ids.insert("0ASD".into());
        g.start_page_token = "sd-9".into();
    }
    // Catch-up does not apply the batch and advance the token; it rebuilds, and the
    // rebuild cannot list the drive any more.
    let err = backend.sync_changes().await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::PermissionDenied, "{err}");
    assert_ne!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("sd-2"),
        "the token must not advance past a drive removal"
    );
}

// =========================================================================
// Finding 4: only a broken shortcut target itself is skipped; a 403/404 anywhere below
// a successfully opened shortcut target makes the listing incomplete.
// =========================================================================

fn shortcut_tree(srv: &MockGdriveServer) {
    insert_files(
        srv,
        [
            mock_file("keep", "keep.txt", BIN, "root"),
            // `link` -> folder `T`, which lives outside this remote's root.
            shortcut("link", "link", "root", "T", FOLDER_MIME),
            mock_file("T", "Target", FOLDER_MIME, "elsewhere"),
            mock_file("t_ok", "ok.txt", BIN, "T"),
            mock_file("sub", "sub", FOLDER_MIME, "T"),
            mock_file("deep", "deep.txt", BIN, "sub"),
            // `dangling` -> folder the user cannot open.
            shortcut("dangling", "dangling", "root", "T2", FOLDER_MIME),
            mock_file("T2", "Gone", FOLDER_MIME, "elsewhere"),
            mock_file("t2_x", "x.txt", BIN, "T2"),
        ],
    );
    srv.state
        .lock()
        .unwrap()
        .faults
        .forbidden_file_ids
        .insert("T2".into());
}

fn forbid(srv: &MockGdriveServer, id: &str) {
    srv.state
        .lock()
        .unwrap()
        .faults
        .forbidden_file_ids
        .insert(id.into());
}

async fn assert_listing_incomplete(backend: &dyn StorageBackend, prefix: &str) {
    match collect_listing(backend, prefix, &ListOptions::recursive()).await {
        Err(e) => assert!(
            matches!(e.kind, ErrorKind::PermissionDenied | ErrorKind::NotFound),
            "{e}"
        ),
        Ok(listed) => panic!(
            "a folder below a shortcut target that cannot be listed must make `{prefix}` incomplete, got {listed:?}"
        ),
    }
}

#[tokio::test]
async fn gdrive_live_listing_reports_unlistable_folder_below_shortcut_target() {
    let srv = MockGdriveServer::start().await;
    shortcut_tree(&srv);
    let backend = srv.backend("gd-sc-live");

    // A dangling shortcut is one skipped entry; everything else is listed.
    let listed = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(
        paths(&listed),
        vec![
            "keep.txt",
            "link",
            "link/ok.txt",
            "link/sub",
            "link/sub/deep.txt"
        ]
    );

    // A folder below the opened target that cannot be listed is not skipped.
    forbid(&srv, "sub");
    assert_listing_incomplete(&backend, "").await;
    // Same when the listed prefix is the shortcut itself.
    assert_listing_incomplete(&backend, "link").await;
}

#[tokio::test]
async fn gdrive_cached_listing_reports_unlistable_folder_below_external_shortcut_target() {
    let srv = MockGdriveServer::start().await;
    shortcut_tree(&srv);
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice", "tok"));
    let backend = GdriveBackend::new(
        srv.config("gd-sc-cached")
            .with_metadata_cache(MetadataCacheMode::Full),
        transport,
        auth,
        Some(actor.clone()),
        Some(actor),
        None,
    );

    let listed = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(
        paths(&listed),
        vec![
            "keep.txt",
            "link",
            "link/ok.txt",
            "link/sub",
            "link/sub/deep.txt"
        ]
    );

    forbid(&srv, "sub");
    assert_listing_incomplete(&backend, "").await;
}

// =========================================================================
// Finding 5: Drive names a path segment cannot hold are listed under an encoded name
// that round-trips; a name no segment can represent is an error, never a silent skip.
// =========================================================================

fn odd_name_tree(srv: &MockGdriveServer) {
    insert_files(
        srv,
        [
            mock_file("inv", "Invoice 01/02/2024.pdf", BIN, "root"),
            mock_file("ab", "a/b", FOLDER_MIME, "root"),
            mock_file("abx", "x.txt", BIN, "ab"),
            mock_file("dot", ".", BIN, "root"),
            mock_file("dotdot", "..", FOLDER_MIME, "root"),
            mock_file("dd_in", "in.txt", BIN, "dotdot"),
            mock_file("bs", "back\\slash", BIN, "root"),
            mock_file("lit", "a／b", BIN, "root"),
        ],
    );
}

const ODD_LISTING: [&str; 8] = [
    "a‛／b",
    "a／b",
    "a／b/x.txt",
    "back＼slash",
    "Invoice 01／02／2024.pdf",
    "．",
    "．．",
    "．．/in.txt",
];

fn sorted(mut v: Vec<&str>) -> Vec<&str> {
    v.sort();
    v
}

#[tokio::test]
async fn gdrive_unrepresentable_names_are_listed_encoded_and_round_trip() {
    let srv = MockGdriveServer::start().await;
    odd_name_tree(&srv);
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice", "tok"));
    let live = srv.backend("gd-names-live");
    let cached = GdriveBackend::new(
        srv.config("gd-names-cached")
            .with_metadata_cache(MetadataCacheMode::Full),
        transport,
        auth,
        Some(actor.clone()),
        Some(actor),
        None,
    );

    for backend in [&live, &cached] {
        let listed = collect_listing(backend, "", &ListOptions::recursive())
            .await
            .unwrap();
        assert_eq!(paths(&listed), sorted(ODD_LISTING.to_vec()));
        // Encoded paths resolve to the right items.
        let st = backend
            .stat(&BackendPath::from_rel(
                RelPath::parse("a／b/x.txt").unwrap(),
            ))
            .await
            .unwrap()
            .expect("a／b/x.txt");
        assert_eq!(st.node_id.unwrap().0, "abx");
        let lit = backend
            .stat(&BackendPath::from_rel(RelPath::parse("a‛／b").unwrap()))
            .await
            .unwrap()
            .expect("a‛／b");
        assert_eq!(lit.node_id.unwrap().0, "lit");
        let sub = collect_listing(backend, "．．", &ListOptions::recursive())
            .await
            .unwrap();
        assert_eq!(paths(&sub), vec!["．．/in.txt"]);
    }

    // Drive -> local -> Drive keeps every name.
    let tmp = tempfile::TempDir::new().unwrap();
    let local: Arc<dyn StorageBackend> =
        Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap());
    let gdrive: Arc<dyn StorageBackend> = Arc::new(live);
    let run = |src: Arc<dyn StorageBackend>, dst: Arc<dyn StorageBackend>, dst_prefix: &str| {
        let dst_prefix = RelPath::parse(dst_prefix).unwrap();
        async move {
            let engine = TransferEngine::new(
                src,
                dst,
                Arc::new(StateActor::open_in_memory().unwrap()),
                BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
                SystemClock::shared(),
                CancelFlag::new(),
            );
            let cfg = EngineConfig::new("job-names", JobMode::Copy, "src", "dst")
                .with_prefixes(RelPath::root(), dst_prefix);
            engine
                .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
                .await
                .unwrap()
        }
    };
    let down = run(gdrive.clone(), local.clone(), "").await;
    assert!(down.errors.is_empty(), "{:?}", down.errors);
    assert_eq!(
        std::fs::read(tmp.path().join("Invoice 01／02／2024.pdf")).unwrap(),
        b"data-inv"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("a／b/x.txt")).unwrap(),
        b"data-abx"
    );
    assert_eq!(std::fs::read(tmp.path().join("．")).unwrap(), b"data-dot");
    assert_eq!(
        std::fs::read(tmp.path().join("a‛／b")).unwrap(),
        b"data-lit"
    );

    // Fresh destination folder on Drive: the uploads recreate the original Drive names.
    gdrive
        .mkdir(&RelPath::parse("back").unwrap())
        .await
        .unwrap();
    let up = run(local, gdrive.clone(), "back").await;
    assert!(up.errors.is_empty(), "{:?}", up.errors);
    let g = srv.state.lock().unwrap();
    let back_id = g
        .files
        .values()
        .find(|f| f.name == "back")
        .unwrap()
        .id
        .clone();
    let mut names: Vec<String> = g
        .files
        .values()
        .filter(|f| f.parents == vec![back_id.clone()])
        .map(|f| f.name.clone())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            ".",
            "..",
            "Invoice 01/02/2024.pdf",
            "a/b",
            "a／b",
            "back\\slash"
        ]
    );
}

#[tokio::test]
async fn gdrive_empty_name_is_reported_not_skipped() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("ok", "ok.txt", BIN, "root"),
            mock_file("noname", "", BIN, "root"),
        ],
    );
    let backend = srv.backend("gd-empty-name");
    let err = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::InvalidPath, "{err}");
}

// =========================================================================
// Finding 9: a cached listing walks the tree depth-first, so its pending work is one path
// of sibling folders rather than a whole level of the tree.
// =========================================================================

#[tokio::test]
async fn gdrive_cached_listing_walks_depth_first() {
    let srv = MockGdriveServer::start().await;
    let mut files = Vec::new();
    for i in 0..4 {
        let d = format!("d{i}");
        let sub = format!("d{i}-sub");
        files.push(mock_file(&d, &d, FOLDER_MIME, "root"));
        files.push(mock_file(&sub, "sub", FOLDER_MIME, &d));
        files.push(mock_file(&format!("d{i}-f"), "f.txt", BIN, &sub));
    }
    insert_files(&srv, files);
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let backend = GdriveBackend::new(
        srv.config("gd-dfs")
            .with_metadata_cache(MetadataCacheMode::Full),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice", "tok")),
        Some(actor.clone()),
        Some(actor),
        None,
    );
    assert!(backend.bootstrap_inventory().await.unwrap().bootstrapped);
    let lists_before = srv.state.lock().unwrap().counters.list_queries.len();

    let mut stream = backend
        .list_with_options(&RelPath::root(), &ListOptions::recursive())
        .await
        .unwrap();
    let mut order = Vec::new();
    while let Some(item) = stream.next().await {
        order.push(item.unwrap().nfc_path.as_str().to_string());
    }
    assert_eq!(
        srv.state.lock().unwrap().counters.list_queries.len(),
        lists_before,
        "listing served from the inventory"
    );
    assert_eq!(order.len(), 12, "{order:?}");
    let pos = |p: &str| order.iter().position(|o| o == p).unwrap();
    for i in 0..3 {
        assert!(
            pos(&format!("d{i}/sub/f.txt")) < pos(&format!("d{}/sub", i + 1)),
            "{order:?}"
        );
    }
}

/// Shared-with-me catch-up: the top level of items shared with the user has no parent the
/// change feed can report, so every catch-up re-reads it. It must keep only what changed,
/// not collect and rewrite every shared item each time.
#[tokio::test]
async fn gdrive_shared_with_me_catch_up_rewrites_only_changed_top_level_items() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("s1", "s1.txt", BIN, "owner_a"),
            mock_file("s2", "s2.txt", BIN, "owner_b"),
            mock_file("sh_dir", "sh_dir", FOLDER_MIME, "owner_c"),
            mock_file("sh_in", "inside.txt", BIN, "sh_dir"),
        ],
    );
    {
        let mut g = srv.state.lock().unwrap();
        for id in ["s1", "s2", "sh_dir"] {
            g.shared_with_me_times
                .insert(id.into(), "2026-11-24T00:00:00.000Z".into());
        }
        g.start_page_token = "tok-swm-0".into();
    }
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let mut cfg = srv.config("gd-swm-bounded");
    cfg.shared_with_me = true;
    cfg.use_changes_feed = true;
    let backend = GdriveBackend::new(
        cfg,
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice", "tok")),
        Some(actor.clone()),
        Some(actor),
        None,
    );
    assert!(backend.bootstrap_inventory().await.unwrap().bootstrapped);

    let quiet = backend.sync_changes().await.unwrap();
    assert_eq!(quiet.upserted_nodes, 0, "{quiet:?}");

    // A change that only the shared-with-me listing shows is still picked up.
    srv.state.lock().unwrap().files.get_mut("s2").unwrap().name = "renamed.txt".into();
    let one = backend.sync_changes().await.unwrap();
    assert_eq!(one.upserted_nodes, 1, "{one:?}");
    let listed = collect_listing(&backend, "", &ListOptions::recursive())
        .await
        .unwrap();
    assert_eq!(
        paths(&listed),
        vec!["renamed.txt", "s1.txt", "sh_dir", "sh_dir/inside.txt"]
    );
}

#[tokio::test]
async fn gdrive_requires_a_valid_file_size_in_stat_read_and_listing() {
    use futures::TryStreamExt;
    use serde_json::json;
    let srv = MockGdriveServer::start().await;
    let backend = srv.configured(srv.config("gd-size").with_skip_gdocs(true));
    let faults = srv.fault_injector();
    let path = BackendPath::new(
        "unknown",
        RelPath::parse("unknown").unwrap(),
        Some(rship_core::types::NodeId("f".into())),
    );
    let reply = |body: serde_json::Value| {
        crate::common::InjectedFault::json_error(axum::http::StatusCode::OK, body.to_string())
    };
    let mut file = json!({"id":"f","name":"unknown","mimeType":BIN,"parents":["root"]});
    for size in [
        None,
        Some(json!(null)),
        Some(json!("invalid")),
        Some(json!(-1)),
    ] {
        if let Some(size) = size {
            file["size"] = size;
        }
        faults.push("files.get", reply(file.clone()));
        assert_eq!(
            backend.stat(&path).await.unwrap_err().kind,
            ErrorKind::Protocol
        );
        faults.push("files.get", reply(file.clone()));
        assert!(
            matches!(backend.open_read(&path, None).await, Err(e) if e.kind == ErrorKind::Protocol)
        );
        faults.push("files.list", reply(json!({"files":[file]})));
        let listing = async {
            backend
                .list_stream(&RelPath::root(), true)
                .await?
                .try_collect::<Vec<_>>()
                .await
        }
        .await;
        assert_eq!(listing.unwrap_err().kind, ErrorKind::Protocol);
    }
    file["size"] = json!("0");
    faults.push("files.get", reply(file.clone()));
    assert_eq!(backend.stat(&path).await.unwrap().unwrap().size, 0);
    faults.push("files.get", reply(file));
    backend.open_read(&path, None).await.unwrap();

    let doc = json!({"id":"f","name":"unknown","mimeType":"application/vnd.google-apps.document"});
    faults.push("files.get", reply(doc));
    assert!(backend.stat(&path).await.unwrap().is_none());
}

#[tokio::test]
async fn parity_workspace_exports() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [mock_file(
            "doc",
            "Report",
            "application/vnd.google-apps.document",
            "root",
        )],
    );
    let b = srv.backend("exports");
    let listing = collect_listing(&b, "", &ListOptions::new()).await.unwrap();
    assert_eq!(paths(&listing), ["Report.docx"]);
    let path = BackendPath::from_rel(RelPath::parse("Report.docx").unwrap());
    let e = b.stat(&path).await.unwrap().unwrap();
    assert_eq!(e.size, 8);
    assert!(b.delete(&path).await.is_err());
    assert!(is_live(&srv, "doc"));
}

#[tokio::test]
async fn parity_workspace_sqlite_shortcuts_delta_and_safe_move() {
    let srv = MockGdriveServer::start().await;
    let mut doc = mock_file("doc", "Report", GDOC, "root");
    insert_files(
        &srv,
        [doc.clone(), shortcut("alias", "Alias", "root", "doc", GDOC)],
    );
    srv.state.lock().unwrap().start_page_token = "before".into();
    let (b, _actor) = cached_backend(&srv, "export-cache", "root");
    assert!(b.bootstrap_inventory().await.unwrap().bootstrapped);
    let (before, errors) = list_all(&b).await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(before.len(), 2);
    for e in before {
        assert_eq!(e.size, 8);
        let path = BackendPath::from_entry(&e);
        let source = b.open_read_entry(&e, &path, None).await.unwrap();
        let rship_core::source::DataSource::SequentialStream { mut stream, .. } = source else {
            panic!("expected export")
        };
        assert_eq!(stream.next().await.unwrap().unwrap().as_ref(), b"exported");
        assert!(b.delete(&path).await.is_err());
    }
    doc.name = "Updated".into();
    insert_files(&srv, [doc.clone()]);
    srv.state.lock().unwrap().changes_by_token.insert(
        "before".into(),
        MockChangePage {
            items: vec![MockChangeItem {
                file_id: "doc".into(),
                file: Some(doc),
                removed: false,
            }],
            next_page_token: None,
            new_start_page_token: Some("after".into()),
        },
    );
    b.sync_changes().await.unwrap();
    let entries = b
        .project_cached_entries(&RelPath::root(), true)
        .await
        .unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.nfc_path.as_str() == "Updated.docx" && e.size == 8)
    );
    for mode in [JobMode::Copy, JobMode::Sync, JobMode::Move] {
        let tmp = tempfile::TempDir::new().unwrap();
        let engine = TransferEngine::new(
            Arc::new(srv.backend("exports")),
            Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap()),
            Arc::new(StateActor::open_in_memory().unwrap()),
            BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
            SystemClock::shared(),
            CancelFlag::new(),
        );
        let report = engine
            .run(
                &EngineConfig::new("exports", mode, "drive", "local"),
                Arc::new(SqliteSyncIndex::open_in_memory().unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(
            report.errors.is_empty(),
            mode != JobMode::Move,
            "{report:?}"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("Updated.docx")).unwrap(),
            b"exported"
        );
        assert!(is_live(&srv, "doc") && is_live(&srv, "alias"));
    }
}
#[tokio::test]
async fn parity_workspace_override_collision_and_empty_response() {
    let srv = MockGdriveServer::start().await;
    insert_files(&srv, [mock_file("pdf-doc", "Report", GDOC, "root")]);
    let b = srv.configured(srv.config("formats").with_export_formats("pdf".into()));
    let path = BackendPath::from_rel(RelPath::parse("Report.pdf").unwrap());
    assert_eq!(b.stat(&path).await.unwrap().unwrap().size, 3);
    insert_files(&srv, [mock_file("pdf", "Report.pdf", BIN, "root")]);
    let entry = b.stat(&path).await.unwrap().unwrap();
    assert_eq!(entry.node_id.unwrap().0, "pdf");
    insert_files(&srv, [mock_file("empty-doc", "Empty", GDOC, "root")]);
    let (entries, errors) = list_all(&b).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].item_path().unwrap().as_str(), "Empty.pdf");
}

#[tokio::test]
async fn parity_workspace_default_mime_and_skip() {
    let srv = MockGdriveServer::start().await;
    let b = srv.backend("defaults");
    for (id, kind, ext, expected) in [
        ("sheet", "spreadsheet", "xlsx", "sheet"),
        ("slides", "presentation", "pptx", "slides"),
        ("drawing", "drawing", "svg", "drawing"),
    ] {
        insert_files(
            &srv,
            [mock_file(
                &format!("{id}-native"),
                id,
                &format!("application/vnd.google-apps.{kind}"),
                "root",
            )],
        );
        let path = BackendPath::from_rel(RelPath::parse(&format!("{id}.{ext}")).unwrap());
        let rship_core::source::DataSource::SequentialStream { mut stream, .. } =
            b.open_read(&path, None).await.unwrap()
        else {
            panic!("expected export")
        };
        assert_eq!(
            stream.next().await.unwrap().unwrap().as_ref(),
            expected.as_bytes()
        );
    }
    let skip = srv.configured(srv.config("skip").with_skip_gdocs(true));
    assert!(
        collect_listing(&skip, "", &ListOptions::recursive())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn stat_skips_unrelated_native_export() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("empty-doc", "Budget", GDOC, "root"),
            mock_file("bin", "Budget.xlsx", BIN, "root"),
        ],
    );
    let b = srv.backend("rereview");
    let res = b
        .stat(&BackendPath::from_rel(
            RelPath::parse("Budget.xlsx").unwrap(),
        ))
        .await;
    assert_eq!(res.unwrap().unwrap().node_id.unwrap().0, "bin");
    assert_eq!(srv.state.lock().unwrap().counters.export_calls, 0);
}

#[tokio::test]
async fn cached_export_shortcut_is_read_only_after_restart() {
    let srv = MockGdriveServer::start().await;
    insert_files(
        &srv,
        [
            mock_file("doc", "Secret", GDOC, "root"),
            shortcut("alias", "Alias", "root", "doc", GDOC),
        ],
    );
    srv.state.lock().unwrap().start_page_token = "before".into();
    let (b, actor) = cached_backend(&srv, "export-cache", "root");
    assert!(b.bootstrap_inventory().await.unwrap().bootstrapped);
    drop(b);
    let b = GdriveBackend::new(
        srv.config("export-cache")
            .with_root_folder_id("root")
            .with_metadata_cache(MetadataCacheMode::Full),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice", "tok")),
        Some(actor.clone()),
        Some(actor.clone()),
        None,
    );
    let entries = b
        .project_cached_entries(&RelPath::root(), true)
        .await
        .unwrap();
    let alias = entries
        .iter()
        .find(|e| e.nfc_path.as_str() == "Alias.docx")
        .unwrap();
    let mut init = single_shot(
        "Alias.docx",
        b"data-source",
        DstPrecondition::Existing {
            node_id: alias.node_id.clone(),
            etag: alias.etag.clone(),
            size: alias.size,
            mtime_ns: alias.mtime_ns,
        },
    );
    init.existing_node_id = alias.node_id.clone();
    let result = b.put_single_shot(&init, body(b"data-source")).await;
    assert!(is_live(&srv, "alias"));
    assert!(is_live(&srv, "doc"));
    assert_eq!(result.unwrap_err().kind, rship_core::ErrorKind::Conflict);
    assert_eq!(srv.state.lock().unwrap().counters.multipart_post, 0);
}
