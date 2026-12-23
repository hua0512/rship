use axum::body::Bytes;
use axum::http::StatusCode;
use futures::StreamExt;
use rship_backends::gdrive::{FOLDER_MIME, GdriveBackend, SHORTCUT_MIME, StaticBearerAuth};
use rship_core::backend::{BackendPath, ListOptions, StorageBackend, UploadInit};
use rship_core::path::RelPath;
use rship_core::source::ByteStream;
use rship_core::state::{DeltaInventoryStore, DstPrecondition, ScopeLocker};
use rship_core::types::{EntryKind, HashKind, NodeId};
use rship_state::StateActor;
use rship_transport::{HttpTransport, TransportConfig};
use serde_json::json;
use std::collections::HashMap;
use std::sync::Arc;

use crate::common::InjectedFault;

use crate::mock_server::{
    MockChangeItem, MockChangePage, MockFile, MockGdriveServer, MockListGate, read_gdrive_bytes,
};

// =========================================================================
// Test 2: SingleQuoteFolder & Backslash Escaping (`SingleQuoteFolder`)
// =========================================================================

#[tokio::test]
async fn gdrive_single_quote_and_backslash_folder_escaping() {
    let srv = MockGdriveServer::start().await;
    let backend = srv.backend("gd-quote");

    let dir = RelPath::parse("O'Reilly/Bob's_Folder").unwrap();
    backend.mkdir(&dir).await.unwrap();

    let file_path = RelPath::parse("O'Reilly/Bob's_Folder/it's_working.txt").unwrap();
    let payload = b"escaped single quotes work cleanly".to_vec();
    let init = UploadInit {
        op_id: "op-quote".into(),
        dst_path: file_path.clone(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: payload.len() as u64,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 4096,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    };
    let p_c = payload.clone();
    let body: ByteStream = Box::pin(futures::stream::once(async move { Ok(Bytes::from(p_c)) }));
    backend.put_single_shot(&init, body).await.unwrap();

    let st = backend
        .stat(&BackendPath::from_rel(file_path.clone()))
        .await
        .unwrap()
        .expect("file with single quotes must stat");
    assert_eq!(st.size, payload.len() as u64);
    assert_eq!(read_gdrive_bytes(&backend, &file_path).await, payload);

    // Verify queries actually sent escaped `\'` to Drive API.
    let g = srv.state.lock().unwrap();
    assert!(
        g.counters
            .list_queries
            .iter()
            .any(|q| q.contains(r"name = 'O\'Reilly'")),
        "expected escaped single-quote query in {:?}",
        g.counters.list_queries
    );
}

// =========================================================================
// Test 3: Shortcut Loop Detection + Workspace Docs + Trashed Filtering
// =========================================================================

#[tokio::test]
async fn gdrive_shortcut_loop_and_workspace_docs_and_trashed_filtering() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        // Folder `dirA` under `root`.
        g.files.insert(
            "dirA".into(),
            MockFile {
                id: "dirA".into(),
                name: "dirA".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        // Real binary file under `dirA`.
        g.files.insert(
            "real1".into(),
            MockFile {
                id: "real1".into(),
                name: "good.bin".into(),
                mime_type: "application/octet-stream".into(),
                parents: vec!["dirA".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"hello".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        // Cyclic shortcut inside `dirA` pointing back to `root`!
        g.files.insert(
            "sc_root".into(),
            MockFile {
                id: "sc_root".into(),
                name: "loop_to_root".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["dirA".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("root".into(), FOLDER_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        // Self-loop shortcut inside `dirA` pointing to `dirA`!
        g.files.insert(
            "sc_self".into(),
            MockFile {
                id: "sc_self".into(),
                name: "loop_to_self".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["dirA".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("dirA".into(), FOLDER_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        // Export-only Google Doc -> must be skipped!
        g.files.insert(
            "gdoc1".into(),
            MockFile {
                id: "gdoc1".into(),
                name: "MyDoc".into(),
                mime_type: "application/vnd.google-apps.document".into(),
                parents: vec!["dirA".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        // Trashed file -> must be filtered out!
        g.files.insert(
            "trashed1".into(),
            MockFile {
                id: "trashed1".into(),
                name: "deleted.bin".into(),
                mime_type: "application/octet-stream".into(),
                parents: vec!["dirA".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"trash".to_vec(),
                trashed: true,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let backend = srv.configured(srv.config("gd-loop").with_skip_gdocs(true));
    let mut stream = backend.list_stream(&RelPath::root(), true).await.unwrap();
    let mut paths = Vec::new();
    while let Some(item) = stream.next().await {
        paths.push(item.unwrap().nfc_path.as_str().to_string());
    }
    assert_eq!(paths, vec!["dirA", "dirA/good.bin"]);
}

// =========================================================================
// Test 8: `changes.list` Move-In Crawl, Move-Out Evict, Removed Null, Gate
// =========================================================================

#[tokio::test]
async fn gdrive_changes_list_handles_move_in_move_out_removed_and_incomplete_search() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        // Initial tracked tree under `root`:
        //   root/keep.txt
        //   root/dir_out/nested.txt
        //   root/gone.txt
        //   root/trash_dir/inside.txt
        // External tree outside `root` (parent = "other_root"):
        //   other_root/ext_dir/sub/deep.bin
        //   other_root/ext_dir/top.txt
        for f in [
            MockFile {
                id: "keep".into(),
                name: "keep.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"k".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
            MockFile {
                id: "dir_out".into(),
                name: "dir_out".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
            MockFile {
                id: "nested_out".into(),
                name: "nested.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["dir_out".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"bye".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
            MockFile {
                id: "gone".into(),
                name: "gone.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"g".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
            MockFile {
                id: "trash_dir".into(),
                name: "trash_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
            MockFile {
                id: "trash_child".into(),
                name: "inside.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["trash_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"t".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
            MockFile {
                id: "ext_dir".into(),
                name: "ext_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
            MockFile {
                id: "ext_sub".into(),
                name: "sub".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["ext_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
            MockFile {
                id: "ext_deep".into(),
                name: "deep.bin".into(),
                mime_type: "application/octet-stream".into(),
                parents: vec!["ext_sub".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"deep-moved-in".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        ] {
            g.files.insert(f.id.clone(), f);
        }
        g.start_page_token = "tok-100".into();
    }

    let state_actor = Arc::new(StateActor::open_in_memory().unwrap());
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice", "tok"));
    let backend = GdriveBackend::new(
        srv.config("gd-chg"),
        transport,
        auth,
        Some(state_actor.clone()),
        Some(state_actor.clone()),
        None,
    );

    // 1. Bootstrap initial inventory into SQLite `gdrive_nodes` + `change_tokens`.
    let boot = backend.bootstrap_inventory().await.unwrap();
    assert!(boot.bootstrapped);
    assert!(!boot.incomplete_search);
    assert_eq!(boot.new_start_page_token.as_deref(), Some("tok-100"));
    assert_eq!(boot.upserted_nodes, 6);

    // 2. Apply mutations on Drive and emit `changes.list` at `tok-100` -> `tok-101`:
    //    - `ext_dir` moved IN to `root` (ONLY `ext_dir` is in changes, NOT its children!)
    //    - `dir_out` moved OUT to `other_root`
    //    - `gone` permanently removed (`removed: true, file: null`)
    //    - `trash_dir` trashed (`trashed: true`)
    {
        let mut g = srv.state.lock().unwrap();
        g.files.get_mut("ext_dir").unwrap().parents = vec!["root".into()];
        let ext_dir_snapshot = g.files["ext_dir"].clone();

        g.files.get_mut("dir_out").unwrap().parents = vec!["other_root".into()];
        let dir_out_snapshot = g.files["dir_out"].clone();

        g.files.remove("gone");
        g.files.get_mut("trash_dir").unwrap().trashed = true;
        let trash_dir_snapshot = g.files["trash_dir"].clone();

        g.changes_by_token.insert(
            "tok-100".into(),
            MockChangePage {
                items: vec![
                    MockChangeItem {
                        file_id: "ext_dir".into(),
                        removed: false,
                        file: Some(ext_dir_snapshot),
                    },
                    MockChangeItem {
                        file_id: "dir_out".into(),
                        removed: false,
                        file: Some(dir_out_snapshot),
                    },
                    MockChangeItem {
                        file_id: "gone".into(),
                        removed: true,
                        file: None,
                    },
                    MockChangeItem {
                        file_id: "trash_dir".into(),
                        removed: false,
                        file: Some(trash_dir_snapshot),
                    },
                ],
                next_page_token: None,
                new_start_page_token: Some("tok-101".into()),
            },
        );
    }

    let rep = backend.sync_changes().await.unwrap();
    assert!(!rep.bootstrapped);
    assert!(!rep.incomplete_search);
    assert_eq!(rep.new_start_page_token.as_deref(), Some("tok-101"));
    assert!(rep.crawled_moved_in_dirs >= 2); // ext_dir + ext_sub
    assert_eq!(rep.evicted_subtrees, 2); // dir_out + trash_dir

    let projected = backend
        .project_cached_entries(&RelPath::root(), true)
        .await
        .unwrap();
    let mut paths: Vec<String> = projected
        .iter()
        .map(|e| e.nfc_path.as_str().to_string())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec!["ext_dir", "ext_dir/sub", "ext_dir/sub/deep.bin", "keep.txt"]
    );
    assert_eq!(
        state_actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-101")
    );

    // 3. Test `incompleteSearch: true` gate:
    //    - Must NOT advance `change_tokens` during `sync_changes`.
    //    - Must surface an error in `list_stream` so `TransferEngine` disables `sync --delete`.
    {
        let mut g = srv.state.lock().unwrap();
        let inc_dir = MockFile {
            id: "inc_dir".into(),
            name: "inc_dir".into(),
            mime_type: FOLDER_MIME.into(),
            parents: vec!["root".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("inc_dir".into(), inc_dir.clone());
        g.faults.incomplete_search_for_parent = Some("inc_dir".into());
        g.changes_by_token.insert(
            "tok-101".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "inc_dir".into(),
                    removed: false,
                    file: Some(inc_dir),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-102".into()),
            },
        );
    }

    let rep_inc = backend.sync_changes().await.unwrap();
    assert!(rep_inc.incomplete_search);
    assert!(rep_inc.new_start_page_token.is_none());
    // Token in SQLite MUST remain at `tok-101` (NOT `tok-102`)!
    assert_eq!(
        state_actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-101")
    );

    // `list_stream` must emit an error on `incompleteSearch: true`!
    let mut ls = backend.list_stream(&RelPath::root(), true).await.unwrap();
    let mut saw_err = false;
    while let Some(item) = ls.next().await {
        if item.is_err() {
            saw_err = true;
            break;
        }
    }
    assert!(
        saw_err,
        "list_stream must surface incompleteSearch as error"
    );
}

// =========================================================================
// Test 11: Shared Drive Queries Set `corpora=drive` & `driveId` Everywhere
// =========================================================================

#[tokio::test]
async fn gdrive_shared_drive_sets_corpora_and_drive_id_params() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "sd_file".into(),
            MockFile {
                id: "sd_file".into(),
                name: "shared.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["0ASharedDrive42".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"team".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "sd-tok-1".into();
        g.shared_drive_ids.insert("0ASharedDrive42".into());
        g.changes_by_token.insert(
            "sd-tok-1".into(),
            MockChangePage {
                items: vec![],
                next_page_token: None,
                new_start_page_token: Some("sd-tok-2".into()),
            },
        );
    }

    let mut cfg = srv.config("gd-shared");
    cfg.shared_drive_id = Some("0ASharedDrive42".into());
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new(
        "bot@proj.iam.gserviceaccount.com",
        "tok",
    ));
    let backend = GdriveBackend::new(cfg, transport, auth, None, None, None);

    let boot = backend.bootstrap_inventory().await.unwrap();
    assert_eq!(boot.upserted_nodes, 1);
    let sync = backend.sync_changes().await.unwrap();
    assert_eq!(sync.new_start_page_token.as_deref(), Some("sd-tok-2"));

    let g = srv.state.lock().unwrap();
    assert!(g.counters.list_params.iter().all(|p| {
        p.get("corpora").map(String::as_str) == Some("drive")
            && p.get("driveId").map(String::as_str) == Some("0ASharedDrive42")
            && p.get("supportsAllDrives").map(String::as_str) == Some("true")
            && p.get("includeItemsFromAllDrives").map(String::as_str) == Some("true")
    }));
    assert!(g.counters.change_params.iter().all(|p| {
        p.get("driveId").map(String::as_str) == Some("0ASharedDrive42")
            && p.get("supportsAllDrives").map(String::as_str) == Some("true")
            && p.get("includeItemsFromAllDrives").map(String::as_str) == Some("true")
    }));
}

// ---------------------------------------------------------------------------
// Test 12: `list_stream` with `use_changes_feed = true` uses delta `changes.list`
//          instead of re-crawling Drive folders, and respects `incompleteSearch`
// ---------------------------------------------------------------------------
#[tokio::test]
async fn gdrive_list_stream_with_changes_feed_uses_delta_not_full_recrawl() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "d_docs".into(),
            MockFile {
                id: "d_docs".into(),
                name: "docs".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "f_init".into(),
            MockFile {
                id: "f_init".into(),
                name: "readme.md".into(),
                mime_type: "text/markdown".into(),
                parents: vec!["d_docs".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"hello".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "feed-1".into();
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let cfg = srv
        .config("gd-feed")
        .with_metadata_cache(rship_core::state::MetadataCacheMode::Full);
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("user@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    // 1. Cold `list_stream` bootstraps the inventory via `files.list` and saves `startPageToken`.
    let first: Vec<_> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(first.len(), 2);
    let list_calls_after_boot = srv.state.lock().unwrap().counters.list_params.len();
    assert!(
        list_calls_after_boot >= 2,
        "expected bootstrap folder crawl"
    );

    // 2. Remote change adds `docs/notes.txt` via `changes.list` delta (feed-1 -> feed-2).
    {
        let mut g = srv.state.lock().unwrap();
        let added = MockFile {
            id: "f_notes".into(),
            name: "notes.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["d_docs".into()],
            modified_time: "2026-11-24T01:00:00.000Z".into(),
            data: b"delta-content".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("f_notes".into(), added.clone());
        g.changes_by_token.insert(
            "feed-1".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "f_notes".into(),
                    removed: false,
                    file: Some(added),
                }],
                next_page_token: None,
                new_start_page_token: Some("feed-2".into()),
            },
        );
    }

    // Warm `list_stream` MUST issue ZERO additional `files.list` calls, using only `changes.list`!
    let second: Vec<_> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    let list_calls_after_delta = srv.state.lock().unwrap().counters.list_params.len();
    assert_eq!(
        list_calls_after_delta, list_calls_after_boot,
        "warm incremental list_stream must not re-crawl files.list"
    );
    let mut paths: Vec<String> = second
        .iter()
        .map(|e| e.nfc_path.as_str().to_string())
        .collect();
    paths.sort();
    assert_eq!(paths, vec!["docs", "docs/notes.txt", "docs/readme.md"]);

    // Single-file prefix projection also works directly from cached inventory!
    {
        let mut g = srv.state.lock().unwrap();
        g.changes_by_token.insert(
            "feed-2".into(),
            MockChangePage {
                items: vec![],
                next_page_token: None,
                new_start_page_token: Some("feed-2".into()),
            },
        );
    }
    let single: Vec<_> = backend
        .list_stream(&RelPath::parse("docs/notes.txt").unwrap(), false)
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].nfc_path.as_str(), "docs/notes.txt");
    assert_eq!(single[0].size, 13);
}

// =========================================================================
// P0-1 & P0-4: Shortcut ID vs Target ID Isolation + Folder-Shortcut Traversal
// =========================================================================

#[tokio::test]
async fn gdrive_p0_shortcut_isolation_and_folder_shortcut_traversal() {
    let srv = MockGdriveServer::start().await;
    let target_bytes = b"external-target-must-remain-intact!".to_vec();
    let nested_bytes = b"nested-through-folder-shortcut".to_vec();
    {
        let mut g = srv.state.lock().unwrap();
        // External files outside `root` (in `other_root`).
        g.files.insert(
            "ext_file".into(),
            MockFile {
                id: "ext_file".into(),
                name: "real.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: target_bytes.clone(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "ext_dir".into(),
            MockFile {
                id: "ext_dir".into(),
                name: "real_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "ext_sub".into(),
            MockFile {
                id: "ext_sub".into(),
                name: "sub".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["ext_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "ext_nested".into(),
            MockFile {
                id: "ext_nested".into(),
                name: "nested.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["ext_sub".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: nested_bytes.clone(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );

        // Shortcuts inside `root`.
        g.files.insert(
            "sc_file".into(),
            MockFile {
                id: "sc_file".into(),
                name: "link.txt".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("ext_file".into(), "text/plain".into())),
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_dir".into(),
            MockFile {
                id: "sc_dir".into(),
                name: "link_dir".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("ext_dir".into(), FOLDER_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
    }

    let backend = srv.backend("gd-sc-iso");

    // 1. `stat` & `list_stream` report shortcut's OWN `node_id` (`sc_file` / `sc_dir`),
    //    while exposing target size & content!
    let listed: Vec<_> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
        .await;
    let sc_file_entry = listed
        .iter()
        .find(|e| e.nfc_path.as_str() == "link.txt")
        .unwrap();
    assert_eq!(
        sc_file_entry.node_id.as_ref().map(|n| n.as_str()),
        Some("sc_file")
    );
    assert_eq!(sc_file_entry.size, target_bytes.len() as u64);

    let sc_dir_entry = listed
        .iter()
        .find(|e| e.nfc_path.as_str() == "link_dir")
        .unwrap();
    assert_eq!(
        sc_dir_entry.node_id.as_ref().map(|n| n.as_str()),
        Some("sc_dir")
    );
    assert_eq!(sc_dir_entry.kind, EntryKind::Directory);

    // `stat(node_id)` on `sc_file` resolves target metadata while keeping `node_id == sc_file`.
    let st_by_id = backend
        .stat(&BackendPath::new(
            "link.txt",
            RelPath::parse("link.txt").unwrap(),
            Some(NodeId("sc_file".into())),
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        st_by_id.node_id.as_ref().map(|n| n.as_str()),
        Some("sc_file")
    );
    assert_eq!(st_by_id.size, target_bytes.len() as u64);

    // 2. Reading via `open_read_entry` and cold `GdriveRangeReader` with `sc_file` node_id
    //    reads `ext_file` bytes cleanly!
    let cold_backend = srv.backend("gd-sc-cold");
    let ds = cold_backend
        .open_read_entry(
            &st_by_id,
            &BackendPath::new(
                "link.txt",
                RelPath::parse("link.txt").unwrap(),
                Some(NodeId("sc_file".into())),
            ),
            None,
        )
        .await
        .unwrap();
    if let rship_core::source::DataSource::RemoteRangeReadable(r) = ds {
        let mut s = r
            .open_range(rship_core::types::ByteRange {
                offset: 0,
                len: r.total_len(),
            })
            .await
            .unwrap();
        let mut got = Vec::new();
        while let Some(c) = s.next().await {
            got.extend_from_slice(&c.unwrap());
        }
        assert_eq!(got, target_bytes);
    } else {
        panic!("expected RemoteRangeReadable");
    }

    // 3. P0-4: `resolve_rel_path` / `stat` / `open_read` / `compute_hash` through folder shortcut!
    let nested_rel = RelPath::parse("link_dir/sub/nested.txt").unwrap();
    let nested_st = backend
        .stat(&BackendPath::from_rel(nested_rel.clone()))
        .await
        .unwrap()
        .expect("path through folder shortcut must resolve");
    assert_eq!(nested_st.size, nested_bytes.len() as u64);
    assert_eq!(read_gdrive_bytes(&backend, &nested_rel).await, nested_bytes);
    assert!(
        backend
            .compute_hash(&BackendPath::from_rel(nested_rel), HashKind::Sha256)
            .await
            .unwrap()
            .is_some()
    );

    // 4. `server_side_copy` on shortcut `NodeId("sc_file")` copies `ext_file` target bytes!
    let copied = backend
        .server_side_copy(
            &backend.endpoint_identity(),
            &BackendPath::new(
                "link.txt",
                RelPath::parse("link.txt").unwrap(),
                Some(NodeId("sc_file".into())),
            ),
            &UploadInit {
                op_id: "op-copy-sc".into(),
                dst_path: RelPath::parse("copied_from_shortcut.txt").unwrap(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: target_bytes.len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: target_bytes.len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Absent,
                src_etag: None,
            },
        )
        .await
        .unwrap()
        .expect("server_side_copy from shortcut must copy target");
    assert_eq!(copied.size, target_bytes.len() as u64);

    // 5. `rename` on file & folder shortcut renames ONLY the shortcut; external targets untouched!
    let renamed_file_sc = backend
        .rename(
            &BackendPath::from_rel(RelPath::parse("link.txt").unwrap()),
            "link_renamed.txt",
        )
        .await
        .unwrap();
    assert_eq!(
        renamed_file_sc.node_id.as_ref().map(|n| n.as_str()),
        Some("sc_file")
    );
    assert_eq!(renamed_file_sc.kind, EntryKind::File);

    let renamed_dir_sc = backend
        .rename(
            &BackendPath::from_rel(RelPath::parse("link_dir").unwrap()),
            "link_dir_renamed",
        )
        .await
        .unwrap();
    assert_eq!(
        renamed_dir_sc.node_id.as_ref().map(|n| n.as_str()),
        Some("sc_dir")
    );
    assert_eq!(renamed_dir_sc.kind, EntryKind::Directory);
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(g.files["sc_file"].name, "link_renamed.txt");
        assert_eq!(g.files["ext_file"].name, "real.txt");
        assert_eq!(g.files["sc_dir"].name, "link_dir_renamed");
        assert_eq!(g.files["ext_dir"].name, "real_dir");
    }

    // 6. Overwriting a shortcut (`existing_node_id = Some("sc_file")`) replaces
    //    ONLY the shortcut with a new regular file; `ext_file` remains 100% intact!
    //    (See `gdrive_overwrite_shortcut_with_existing_node_id_none` for `existing_node_id = None`.)
    let replacement = b"regular-file-replacing-shortcut".to_vec();
    let rep_c = replacement.clone();
    let ow_entry = backend
        .put_single_shot(
            &UploadInit {
                op_id: "op-replace-sc".into(),
                dst_path: RelPath::parse("link_renamed.txt").unwrap(),
                existing_node_id: Some(NodeId("sc_file".into())),
                pregenerated_id: None,
                total_size: replacement.len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: replacement.len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Any,
                src_etag: None,
            },
            Box::pin(futures::stream::once(async move { Ok(Bytes::from(rep_c)) })),
        )
        .await
        .unwrap();
    assert_ne!(
        ow_entry.node_id.as_ref().map(|n| n.as_str()),
        Some("sc_file")
    );
    assert_ne!(
        ow_entry.node_id.as_ref().map(|n| n.as_str()),
        Some("ext_file")
    );
    assert_eq!(
        srv.state.lock().unwrap().files["ext_file"].data,
        target_bytes
    );

    // 7. `delete` on folder shortcut deletes ONLY the shortcut; `ext_dir` & `ext_nested` intact!
    backend
        .delete(&BackendPath::from_rel(
            RelPath::parse("link_dir_renamed").unwrap(),
        ))
        .await
        .unwrap();
    {
        let g = srv.state.lock().unwrap();
        assert!(g.files["sc_dir"].trashed);
        assert!(!g.files["ext_dir"].trashed);
        assert!(!g.files["ext_nested"].trashed);
    }
}

// =========================================================================
// P0-2, P0-3, P0-5, P0-7: Changes Feed Atomic Gate, 410/400 Reset,
//                         `restrictToMyDrive` + 403 Parent, and Shortcuts
// =========================================================================

#[tokio::test]
async fn gdrive_p0_changes_feed_atomic_gate_410_400_reset_403_parent_and_shortcuts() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "init_f".into(),
            MockFile {
                id: "init_f".into(),
                name: "init.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"init".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "tok-0".into();
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let mut cfg = srv.config("gd-p0-feed");
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    // Cold bootstrap.
    let boot = backend.bootstrap_inventory().await.unwrap();
    assert_eq!(boot.new_start_page_token.as_deref(), Some("tok-0"));

    // Prepare a moved-in directory `big_moved_in` with 2050 files (> INVENTORY_FLUSH_BATCH = 2000!)
    // AND a sibling `inc_sub` that triggers `incompleteSearch=true` during crawl!
    // Also call `ensure_dir_chain("big_moved_in")` beforehand to verify no premature `cache_node`!
    {
        let mut g = srv.state.lock().unwrap();
        let big_dir = MockFile {
            id: "big_moved_in".into(),
            name: "big_moved_in".into(),
            mime_type: FOLDER_MIME.into(),
            parents: vec!["root".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("big_moved_in".into(), big_dir.clone());
        for i in 0..2050 {
            let fid = format!("big_child_{i:04}");
            g.files.insert(
                fid.clone(),
                MockFile {
                    id: fid,
                    name: format!("f_{i:04}.bin"),
                    mime_type: "application/octet-stream".into(),
                    parents: vec!["big_moved_in".into()],
                    modified_time: "2026-11-24T00:00:00.000Z".into(),
                    data: vec![1, 2, 3],
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
        let inc_sub = MockFile {
            id: "inc_sub".into(),
            name: "inc_sub".into(),
            mime_type: FOLDER_MIME.into(),
            parents: vec!["big_moved_in".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("inc_sub".into(), inc_sub);
        g.files.insert(
            "inc_leaf".into(),
            MockFile {
                id: "inc_leaf".into(),
                name: "leaf.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["inc_sub".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"leaf".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.faults.incomplete_search_for_parent = Some("inc_sub".into());

        // Also include an unrelated change whose parent returns HTTP 403!
        g.faults.forbidden_file_ids.insert("403_parent".into());
        let unrelated_403_child = MockFile {
            id: "unrelated_403".into(),
            name: "secret.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["403_parent".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: b"secret".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.changes_by_token.insert(
            "tok-0".into(),
            MockChangePage {
                items: vec![
                    MockChangeItem {
                        file_id: "big_moved_in".into(),
                        removed: false,
                        file: Some(big_dir),
                    },
                    MockChangeItem {
                        file_id: "unrelated_403".into(),
                        removed: false,
                        file: Some(unrelated_403_child),
                    },
                ],
                next_page_token: None,
                new_start_page_token: Some("tok-1".into()),
            },
        );
    }

    // Calling `mkdir` (which runs `ensure_dir_chain`) on existing `big_moved_in` before
    // `sync_changes` MUST NOT prematurely persist `big_moved_in` into `gdrive_nodes`!
    backend
        .mkdir(&RelPath::parse("big_moved_in").unwrap())
        .await
        .unwrap();
    assert!(
        actor
            .get_node(&backend.scope(), "big_moved_in")
            .await
            .unwrap()
            .is_none(),
        "ensure_dir_chain must not prematurely cache directories into gdrive_nodes"
    );

    // Run 1: `incompleteSearch=true` -> MUST NOT flush `big_moved_in` mid-crawl or advance token!
    let rep_inc = backend.sync_changes().await.unwrap();
    assert!(rep_inc.incomplete_search);
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-0")
    );
    assert!(
        actor
            .get_node(&backend.scope(), "big_moved_in")
            .await
            .unwrap()
            .is_none(),
        "incomplete sync_changes must NOT flush moved-in dir into gdrive_nodes"
    );

    // Verify My Drive `changes.list` sent `restrictToMyDrive=true` and omitted `includeItemsFromAllDrives`.
    {
        let g = srv.state.lock().unwrap();
        let last_chg = g.counters.change_params.last().unwrap();
        assert_eq!(
            last_chg.get("restrictToMyDrive").map(String::as_str),
            Some("true")
        );
        assert!(!last_chg.contains_key("includeItemsFromAllDrives"));
    }

    // Clear `incompleteSearch` and retry `sync_changes` -> MUST crawl all 2050+ children and
    // tolerate the 403 unrelated parent without failing!
    srv.state
        .lock()
        .unwrap()
        .faults
        .incomplete_search_for_parent = None;
    let rep_ok = backend.sync_changes().await.unwrap();
    assert!(!rep_ok.incomplete_search);
    assert_eq!(rep_ok.new_start_page_token.as_deref(), Some("tok-1"));
    let projected = backend
        .project_cached_entries(&RelPath::root(), true)
        .await
        .unwrap();
    assert_eq!(projected.len(), 2054); // init.txt + big_moved_in + 2050 children + inc_sub + inc_leaf

    // P0-7: Add file & folder shortcuts in `changes.list` delta (tok-1 -> tok-2), verify
    // `use_changes_feed = true` `list_stream`, `project_cached_entries`, `with_max_depth(0)`,
    // and safe folder-shortcut removal (does not evict target!).
    {
        let mut g = srv.state.lock().unwrap();
        let real_folder = MockFile {
            id: "real_target_dir".into(),
            name: "real_target_dir".into(),
            mime_type: FOLDER_MIME.into(),
            parents: vec!["root".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        let real_inside = MockFile {
            id: "real_inside".into(),
            name: "inside.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["real_target_dir".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: b"target-dir-file".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        let sc_f = MockFile {
            id: "sc_feed_file".into(),
            name: "sc_init.txt".into(),
            mime_type: SHORTCUT_MIME.into(),
            parents: vec!["root".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: Some(("init_f".into(), "text/plain".into())),
            app_properties: HashMap::new(),
        };
        let sc_d = MockFile {
            id: "sc_feed_dir".into(),
            name: "sc_dir".into(),
            mime_type: SHORTCUT_MIME.into(),
            parents: vec!["root".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: Some(("real_target_dir".into(), FOLDER_MIME.into())),
            app_properties: HashMap::new(),
        };
        g.files
            .insert("real_target_dir".into(), real_folder.clone());
        g.files.insert("real_inside".into(), real_inside.clone());
        g.files.insert("sc_feed_file".into(), sc_f.clone());
        g.files.insert("sc_feed_dir".into(), sc_d.clone());
        g.changes_by_token.insert(
            "tok-1".into(),
            MockChangePage {
                items: vec![
                    MockChangeItem {
                        file_id: "real_target_dir".into(),
                        removed: false,
                        file: Some(real_folder),
                    },
                    MockChangeItem {
                        file_id: "real_inside".into(),
                        removed: false,
                        file: Some(real_inside),
                    },
                    MockChangeItem {
                        file_id: "sc_feed_file".into(),
                        removed: false,
                        file: Some(sc_f),
                    },
                    MockChangeItem {
                        file_id: "sc_feed_dir".into(),
                        removed: false,
                        file: Some(sc_d),
                    },
                ],
                next_page_token: None,
                new_start_page_token: Some("tok-2".into()),
            },
        );
        g.changes_by_token.insert(
            "tok-2".into(),
            MockChangePage {
                items: vec![],
                next_page_token: None,
                new_start_page_token: Some("tok-2".into()),
            },
        );
    }

    let entries: Vec<_> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
        .await;
    let sc_file_e = entries
        .iter()
        .find(|e| e.nfc_path.as_str() == "sc_init.txt")
        .expect("file shortcut must be visible in use_changes_feed=true");
    assert_eq!(
        sc_file_e.node_id.as_ref().map(|n| n.as_str()),
        Some("sc_feed_file")
    );
    assert_eq!(sc_file_e.size, 4);
    assert!(
        entries
            .iter()
            .any(|e| e.nfc_path.as_str() == "sc_dir/inside.txt"),
        "folder shortcut subtree must be visible in use_changes_feed=true"
    );

    // P1: `with_max_depth(0)` in `use_changes_feed=true` emits 0 entries!
    let d0: Vec<_> = backend
        .list_with_options(&RelPath::root(), &ListOptions::new().with_max_depth(0))
        .await
        .unwrap()
        .collect()
        .await;
    assert!(d0.is_empty());

    // Remove folder shortcut `sc_feed_dir` in tok-2 -> target `real_target_dir` must stay!
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("sc_feed_dir");
        g.changes_by_token.insert(
            "tok-2".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "sc_feed_dir".into(),
                    removed: true,
                    file: None,
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-3".into()),
            },
        );
        g.changes_by_token.insert(
            "tok-3".into(),
            MockChangePage {
                items: vec![],
                next_page_token: None,
                new_start_page_token: Some("tok-3".into()),
            },
        );
    }
    backend.sync_changes().await.unwrap();
    let after_sc_del = backend
        .project_cached_entries(&RelPath::root(), true)
        .await
        .unwrap();
    assert!(
        after_sc_del
            .iter()
            .any(|e| e.nfc_path.as_str() == "real_target_dir/inside.txt"),
        "deleting folder shortcut must NOT evict target directory from inventory"
    );

    // P0-3: HTTP 410 Gone AND HTTP 400 Bad Request on `changes.list` auto-reset & re-bootstrap!
    let faults = srv.fault_injector();
    srv.state.lock().unwrap().start_page_token = "tok-reboot-1".into();
    faults.push(
        "changes.list",
        InjectedFault::json_error(
            StatusCode::GONE,
            json!({ "error": { "code": 410, "message": "Token expired" } }).to_string(),
        ),
    );
    let rep_410 = backend.sync_changes().await.unwrap();
    assert!(rep_410.bootstrapped);
    assert_eq!(
        rep_410.new_start_page_token.as_deref(),
        Some("tok-reboot-1")
    );

    srv.state.lock().unwrap().start_page_token = "tok-reboot-2".into();
    faults.push(
        "changes.list",
        InjectedFault::json_error(
            StatusCode::BAD_REQUEST,
            json!({ "error": { "code": 400, "message": "Invalid pageToken" } }).to_string(),
        ),
    );
    let rep_400 = backend.sync_changes().await.unwrap();
    assert!(rep_400.bootstrapped);
    assert_eq!(
        rep_400.new_start_page_token.as_deref(),
        Some("tok-reboot-2")
    );
}

// =========================================================================
// P1: `drive.appfolder` (`spaces=appDataFolder`) & Non-Changes-Feed Eviction
// =========================================================================

#[tokio::test]
async fn gdrive_app_data_folder_params_and_non_changes_feed_cache_eviction() {
    let srv = MockGdriveServer::start().await;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));

    // 1. `drive.appfolder` scope wires `spaces=appDataFolder` & `space=appDataFolder`!
    let app_cfg = srv.config("gd-app").with_scope("drive.appfolder");
    assert!(app_cfg.is_app_data_folder());
    let app_backend =
        GdriveBackend::new(app_cfg, transport.clone(), auth.clone(), None, None, None);

    app_backend
        .mkdir(&RelPath::parse("app_cfg").unwrap())
        .await
        .unwrap();
    let _ = app_backend
        .list_stream(&RelPath::root(), false)
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    {
        let g = srv.state.lock().unwrap();
        assert!(
            g.counters
                .list_params
                .iter()
                .all(|p| p.get("spaces").map(String::as_str) == Some("appDataFolder")),
            "appDataFolder must pass spaces=appDataFolder on files.list"
        );
    }

    // 2. Non-changes-feed cache eviction on delete & stale ancestor recovery!
    let srv2 = MockGdriveServer::start().await;
    let backend2 = srv2.backend("gd-no-feed-evict");
    let data = b"hello".to_vec();
    backend2
        .put_single_shot(
            &UploadInit {
                op_id: "op-ev-1".into(),
                dst_path: RelPath::parse("parent_d/sub_d/file.txt").unwrap(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: data.len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: data.len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Absent,
                src_etag: None,
            },
            Box::pin(futures::stream::once(async move { Ok(Bytes::from(data)) })),
        )
        .await
        .unwrap();

    // Simulate external deletion of `parent_d` subtree on Drive (removing `parent_d` and
    // its descendants from the remote state). Next `stat("parent_d/sub_d/file.txt")` must
    // evict stale `dir_id_cache` entries and return `None`, and re-creating the path
    // must create fresh folders instead of reusing deleted folder IDs!
    let parent_entry = backend2
        .stat(&BackendPath::from_rel(RelPath::parse("parent_d").unwrap()))
        .await
        .unwrap()
        .unwrap();
    let old_parent_id = parent_entry.node_id.unwrap().0;
    {
        let mut g = srv2.state.lock().unwrap();
        let sub_ids: Vec<String> = g
            .files
            .values()
            .filter(|f| f.parents.contains(&old_parent_id))
            .map(|f| f.id.clone())
            .collect();
        g.files.retain(|_, f| {
            f.id != old_parent_id
                && !sub_ids.contains(&f.id)
                && !f.parents.iter().any(|p| sub_ids.contains(p))
        });
    }

    assert!(
        backend2
            .stat(&BackendPath::from_rel(
                RelPath::parse("parent_d/sub_d/file.txt").unwrap()
            ))
            .await
            .unwrap()
            .is_none(),
        "stale cached ancestor must self-heal to None when remote parent is deleted"
    );

    let data2 = b"recreated".to_vec();
    let d2_c = data2.clone();
    let recreated = backend2
        .put_single_shot(
            &UploadInit {
                op_id: "op-ev-2".into(),
                dst_path: RelPath::parse("parent_d/sub_d/file.txt").unwrap(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: data2.len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: data2.len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Absent,
                src_etag: None,
            },
            Box::pin(futures::stream::once(async move { Ok(Bytes::from(d2_c)) })),
        )
        .await
        .unwrap();
    assert_eq!(recreated.size, data2.len() as u64);
    assert_eq!(
        read_gdrive_bytes(
            &backend2,
            &RelPath::parse("parent_d/sub_d/file.txt").unwrap()
        )
        .await,
        data2
    );
}

// =========================================================================
// Iteration 2 Regression 1: External folder shortcut `max_depth(1)` in
// `use_changes_feed = true` must NOT cache external dirs into `gdrive_nodes`
// =========================================================================

#[tokio::test]
async fn gdrive_external_shortcut_max_depth_1_does_not_cache_dir_before_move_in() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "ext_root".into(),
            MockFile {
                id: "ext_root".into(),
                name: "ext_root".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "ext_sub".into(),
            MockFile {
                id: "ext_sub".into(),
                name: "ext_sub".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["ext_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "ext_hidden".into(),
            MockFile {
                id: "ext_hidden".into(),
                name: "hidden.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["ext_sub".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"must-not-be-lost".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "ext_link".into(),
            MockFile {
                id: "ext_link".into(),
                name: "ext_link".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("ext_root".into(), FOLDER_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "tok-ext-0".into();
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let mut cfg = srv.config("gd-ext-depth1");
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    // 1. List `ext_link` at `with_max_depth(1)` under `use_changes_feed = true`.
    let d1: Vec<String> = backend
        .list_with_options(
            &RelPath::parse("ext_link").unwrap(),
            &ListOptions::new().with_max_depth(1),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    assert_eq!(d1, vec!["ext_link/ext_sub"]);

    // `ext_sub` is external and must NOT be cached into `gdrive_nodes`!
    assert!(
        actor
            .get_node(&backend.scope(), "ext_sub")
            .await
            .unwrap()
            .is_none(),
        "external shortcut dir must not be cached into gdrive_nodes under use_changes_feed=true"
    );

    // 2. Move `ext_sub` into `root` via `changes.list`, run `sync_changes`, and verify
    //    `ext_sub/hidden.txt` is crawled and present!
    {
        let mut g = srv.state.lock().unwrap();
        let mut moved = g.files.get("ext_sub").unwrap().clone();
        moved.parents = vec!["root".into()];
        g.files.insert("ext_sub".into(), moved.clone());
        g.changes_by_token.insert(
            "tok-ext-0".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "ext_sub".into(),
                    removed: false,
                    file: Some(moved),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-ext-1".into()),
            },
        );
    }
    backend.sync_changes().await.unwrap();

    let mut listed: Vec<String> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    listed.sort();
    assert!(
        listed.contains(&"ext_sub/hidden.txt".to_string()),
        "moved-in ext_sub must be crawled with hidden.txt present, got: {listed:?}"
    );
}

// =========================================================================
// Iteration 2 Regression 2: 8 concurrent `open_range` calls on a cold
// `GdriveRangeReader` holding a shortcut `node_id`
// =========================================================================

#[tokio::test]
async fn gdrive_concurrent_cold_open_range_on_file_shortcut_succeeds() {
    use rship_core::source::DataSource;
    use rship_core::types::ByteRange;

    let srv = MockGdriveServer::start().await;
    let payload: Vec<u8> = (0..65_536).map(|i| (i % 251) as u8).collect();
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "ext_big".into(),
            MockFile {
                id: "ext_big".into(),
                name: "big_target.bin".into(),
                mime_type: "application/octet-stream".into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: payload.clone(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_big".into(),
            MockFile {
                id: "sc_big".into(),
                name: "big_link.bin".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("ext_big".into(), "application/octet-stream".into())),
                app_properties: HashMap::new(),
            },
        );
    }

    // Build entry without populating `shortcut_targets` on the reader's cold backend.
    let cold_backend = srv.backend("gd-cold-range");
    let synth_entry = rship_core::types::Entry {
        node_id: Some(NodeId("sc_big".into())),
        parent_id: Some(NodeId("root".into())),
        raw_path: None,
        nfc_path: RelPath::parse("big_link.bin").unwrap(),
        kind: EntryKind::File,
        size: payload.len() as u64,
        mtime_ns: 0,
        ctime_ns: None,
        etag: None,
        checksum: None,
    };
    let bp = BackendPath::new(
        "big_link.bin",
        RelPath::parse("big_link.bin").unwrap(),
        Some(NodeId("sc_big".into())),
    );
    let DataSource::RemoteRangeReadable(reader) = cold_backend
        .open_read_entry(&synth_entry, &bp, None)
        .await
        .unwrap()
    else {
        panic!("expected RemoteRangeReadable");
    };

    let mut handles = Vec::new();
    for i in 0..8usize {
        let r = reader.clone();
        handles.push(tokio::spawn(async move {
            let offset = (i * 8192) as u64;
            let mut s = r.open_range(ByteRange { offset, len: 8192 }).await?;
            let mut buf = Vec::new();
            while let Some(chunk) = s.next().await {
                buf.extend_from_slice(&chunk?);
            }
            Ok::<_, rship_core::Error>((i, buf))
        }));
    }

    for h in handles {
        let (idx, got) = h
            .await
            .unwrap()
            .expect("concurrent cold open_range must succeed");
        let start = idx * 8192;
        assert_eq!(got, payload[start..start + 8192]);
    }
}

// =========================================================================
// Iteration 2 Regression 3: Overwriting a shortcut with `existing_node_id = None`
// across single-shot, resumable, `server_side_copy`, and `DstPrecondition::Absent`
// =========================================================================

#[tokio::test]
async fn gdrive_overwrite_shortcut_with_existing_node_id_none() {
    use rship_core::backend::ChunkUpload;
    use rship_core::state::{OperationRecord, OperationState, SourceVersion};

    let srv = MockGdriveServer::start().await;
    let target_orig = b"ORIGINAL_TARGET_BYTES_MUST_STAY_INTACT".to_vec();
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "ext_t".into(),
            MockFile {
                id: "ext_t".into(),
                name: "target.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: target_orig.clone(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "copy_src".into(),
            MockFile {
                id: "copy_src".into(),
                name: "copy_src.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"COPIED_OVER_SHORTCUT".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        for (id, name) in [
            ("sc_ss", "link_ss.txt"),
            ("sc_res", "link_res.txt"),
            ("sc_cpy", "link_cpy.txt"),
            ("sc_abs", "link_abs.txt"),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: SHORTCUT_MIME.into(),
                    parents: vec!["root".into()],
                    modified_time: "2026-11-24T00:00:00.000Z".into(),
                    data: vec![],
                    trashed: false,
                    shortcut_target: Some(("ext_t".into(), "text/plain".into())),
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let backend = srv.backend("gd-ow-sc-none");

    // 1. `DstPrecondition::Absent` with `existing_node_id = None` MUST reject existing shortcut!
    let abs_payload = b"should-fail".to_vec();
    let abs_c = abs_payload.clone();
    let abs_err = backend
        .put_single_shot(
            &UploadInit {
                op_id: "op-sc-abs".into(),
                dst_path: RelPath::parse("link_abs.txt").unwrap(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: abs_payload.len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: abs_payload.len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Absent,
                src_etag: None,
            },
            Box::pin(futures::stream::once(async move { Ok(Bytes::from(abs_c)) })),
        )
        .await
        .unwrap_err();
    assert_eq!(abs_err.kind, rship_core::ErrorKind::AlreadyExists);
    assert!(!srv.state.lock().unwrap().files["sc_abs"].trashed);

    // 2. Single-shot overwrite with `existing_node_id = None` and `DstPrecondition::Any`.
    let ss_new = b"NEW_SINGLE_SHOT_BYTES".to_vec();
    let ss_c = ss_new.clone();
    let ss_rel = RelPath::parse("link_ss.txt").unwrap();
    let ss_entry = backend
        .put_single_shot(
            &UploadInit {
                op_id: "op-sc-ss".into(),
                dst_path: ss_rel.clone(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: ss_new.len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: ss_new.len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Any,
                src_etag: None,
            },
            Box::pin(futures::stream::once(async move { Ok(Bytes::from(ss_c)) })),
        )
        .await
        .unwrap();
    assert_ne!(ss_entry.node_id.as_ref().map(|n| n.as_str()), Some("sc_ss"));
    assert_eq!(read_gdrive_bytes(&backend, &ss_rel).await, ss_new);
    assert!(srv.state.lock().unwrap().files["sc_ss"].trashed);

    // 3. Resumable overwrite with `existing_node_id = None` and `DstPrecondition::Any`.
    let res_new = b"NEW_RESUMABLE_OVERWRITE_BYTES".to_vec();
    let res_rel = RelPath::parse("link_res.txt").unwrap();
    let res_init = UploadInit {
        op_id: "op-sc-res".into(),
        dst_path: res_rel.clone(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: res_new.len() as u64,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 256 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    };
    let short = backend
        .put_single_shot(
            &res_init,
            Box::pin(futures::stream::once(async {
                Ok(Bytes::from_static(b"x"))
            })),
        )
        .await
        .unwrap_err();
    assert_eq!(short.kind, rship_core::ErrorKind::SourceMutated);
    assert!(!srv.state.lock().unwrap().files["sc_res"].trashed);
    let opened = backend.begin_upload(&res_init).await.unwrap();
    assert!(!srv.state.lock().unwrap().files["sc_res"].trashed);
    let op = OperationRecord {
        op_id: res_init.op_id.clone(),
        session_key: "sk-res-sc".into(),
        job_id: "j-res-sc".into(),
        src_endpoint: "local://src".into(),
        dst_endpoint: backend.endpoint_identity(),
        src_raw_path: res_rel.as_str().into(),
        dst_raw_path: res_rel.as_str().into(),
        dst_nfc_path: res_rel.clone(),
        src_version: SourceVersion {
            node_id: None,
            size: res_new.len() as u64,
            mtime_ns: res_init.src_mtime_ns,
            ctime_ns: None,
            etag: None,
        },
        dst_precondition: DstPrecondition::Any,
        existing_dst_node_id: None,
        remote_op_id: opened.remote_op_id.clone(),
        backend_kind: "gdrive".into(),
        session_token: Some(opened.session_token.clone()),
        backend_meta: opened.backend_meta.clone(),
        planned_chunk_size: 256 * 1024,
        confirmed_offset: 0,
        state: OperationState::Active,
        created_at: 0,
        updated_at: 0,
        expires_at: None,
    };
    let res_c = res_new.clone();
    backend
        .upload_chunk(
            &op,
            ChunkUpload::new(
                1,
                0,
                res_new.len() as u64,
                res_new.len() as u64,
                Box::pin(futures::stream::once(async move { Ok(Bytes::from(res_c)) })),
            ),
        )
        .await
        .unwrap();
    let res_fin = backend.finish_upload(&op, &[]).await.unwrap();
    assert_ne!(res_fin.node_id.as_ref().map(|n| n.as_str()), Some("sc_res"));
    assert_eq!(read_gdrive_bytes(&backend, &res_rel).await, res_new);
    assert!(srv.state.lock().unwrap().files["sc_res"].trashed);

    let mut lookup = op.clone();
    lookup.remote_op_id = None;
    lookup.backend_meta.clear();
    srv.state.lock().unwrap().faults.empty_first_reconcile_page = true;
    assert!(matches!(
        backend.reconcile_operation(&lookup).await.unwrap(),
        rship_core::backend::ReconcileOutcome::Committed(_)
    ));
    srv.state
        .lock()
        .unwrap()
        .faults
        .incomplete_search_for_parent = Some("root".into());
    assert!(backend.reconcile_operation(&lookup).await.is_err());
    srv.state
        .lock()
        .unwrap()
        .faults
        .incomplete_search_for_parent = None;

    // 4. `server_side_copy` overwrite with `existing_node_id = None` and `DstPrecondition::Any`.
    let cpy_rel = RelPath::parse("link_cpy.txt").unwrap();
    let copied = backend
        .server_side_copy(
            &backend.endpoint_identity(),
            &BackendPath::new(
                "copy_src.txt",
                RelPath::parse("copy_src.txt").unwrap(),
                Some(NodeId("copy_src".into())),
            ),
            &UploadInit {
                op_id: "op-sc-cpy".into(),
                dst_path: cpy_rel.clone(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: b"COPIED_OVER_SHORTCUT".len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: b"COPIED_OVER_SHORTCUT".len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Any,
                src_etag: None,
            },
        )
        .await
        .unwrap()
        .expect("server_side_copy overwriting shortcut with existing_node_id=None must succeed");
    assert_ne!(copied.node_id.as_ref().map(|n| n.as_str()), Some("sc_cpy"));
    assert_eq!(
        read_gdrive_bytes(&backend, &cpy_rel).await,
        b"COPIED_OVER_SHORTCUT"
    );
    assert!(srv.state.lock().unwrap().files["sc_cpy"].trashed);

    // Shortcut target `ext_t` remained 100% intact across all overwrites!
    assert_eq!(srv.state.lock().unwrap().files["ext_t"].data, target_orig);
}

// =========================================================================
// Iteration 2 Regression 4: Chained folder shortcuts (`sc_1 -> sc_2 -> dir`)
// under `use_changes_feed = true`
// =========================================================================

#[tokio::test]
async fn gdrive_chained_folder_shortcuts_in_changes_feed_mode() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        // External chained folder target (`real_dir/sub/deep.txt`) + external `sc_2`.
        g.files.insert(
            "real_dir".into(),
            MockFile {
                id: "real_dir".into(),
                name: "real_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "real_sub".into(),
            MockFile {
                id: "real_sub".into(),
                name: "sub".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["real_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "deep_txt".into(),
            MockFile {
                id: "deep_txt".into(),
                name: "deep.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["real_sub".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"deep-chain-data".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_2".into(),
            MockFile {
                id: "sc_2".into(),
                name: "sc_2".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("real_dir".into(), FOLDER_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_1".into(),
            MockFile {
                id: "sc_1".into(),
                name: "chained_dir".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("sc_2".into(), SHORTCUT_MIME.into())),
                app_properties: HashMap::new(),
            },
        );

        // In-corpus chained folder shortcut (`local_sc_1 -> local_sc_2 -> local_dir/sub/local.txt`).
        g.files.insert(
            "local_dir".into(),
            MockFile {
                id: "local_dir".into(),
                name: "local_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "local_sub".into(),
            MockFile {
                id: "local_sub".into(),
                name: "sub".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["local_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "local_txt".into(),
            MockFile {
                id: "local_txt".into(),
                name: "local.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["local_sub".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"local-chain".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "local_sc_2".into(),
            MockFile {
                id: "local_sc_2".into(),
                name: "local_sc_2".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("local_dir".into(), FOLDER_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "local_sc_1".into(),
            MockFile {
                id: "local_sc_1".into(),
                name: "local_chained".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("local_sc_2".into(), SHORTCUT_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "tok-chain-0".into();
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor;
    let cfg = srv
        .config("gd-chain-feed")
        .with_metadata_cache(rship_core::state::MetadataCacheMode::Full);
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    let mut root_paths: Vec<String> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    root_paths.sort();
    assert!(
        root_paths.contains(&"chained_dir/sub/deep.txt".to_string()),
        "root list_stream must emit external chained_dir/sub/deep.txt, got: {root_paths:?}"
    );
    assert!(
        root_paths.contains(&"local_chained/sub/local.txt".to_string()),
        "root list_stream must emit local_chained/sub/local.txt, got: {root_paths:?}"
    );

    let sub_paths: Vec<String> = backend
        .list_stream(&RelPath::parse("chained_dir/sub").unwrap(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    assert_eq!(sub_paths, vec!["chained_dir/sub/deep.txt"]);

    let local_sub_paths: Vec<String> = backend
        .list_stream(&RelPath::parse("local_chained/sub").unwrap(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    assert_eq!(local_sub_paths, vec!["local_chained/sub/local.txt"]);

    let projected = backend
        .project_cached_entries(&RelPath::parse("local_chained/sub").unwrap(), true)
        .await
        .unwrap();
    assert_eq!(
        projected
            .iter()
            .map(|e| e.nfc_path.as_str())
            .collect::<Vec<_>>(),
        vec!["local_chained/sub/local.txt"]
    );
}

// =========================================================================
// Iteration 2 Regression 5: Multi-hop shortcut resolution in
// `server_side_copy_impl` from cached `StateActor` inventory + folder reject
// =========================================================================

#[tokio::test]
async fn gdrive_server_side_copy_on_cached_chained_shortcut_and_folder_rejection() {
    let srv = MockGdriveServer::start().await;
    let target_data = b"CHAIN_COPY_DATA_EXACT_CONTENT!".to_vec();
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "real_f".into(),
            MockFile {
                id: "real_f".into(),
                name: "real_f.bin".into(),
                mime_type: "application/octet-stream".into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: target_data.clone(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_f2".into(),
            MockFile {
                id: "sc_f2".into(),
                name: "sc_f2.bin".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("real_f".into(), "application/octet-stream".into())),
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_f1".into(),
            MockFile {
                id: "sc_f1".into(),
                name: "sc_f1.bin".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("sc_f2".into(), SHORTCUT_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "real_dir".into(),
            MockFile {
                id: "real_dir".into(),
                name: "real_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_d2".into(),
            MockFile {
                id: "sc_d2".into(),
                name: "sc_d2".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("real_dir".into(), FOLDER_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_d1".into(),
            MockFile {
                id: "sc_d1".into(),
                name: "sc_d1".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("sc_d2".into(), SHORTCUT_MIME.into())),
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "tok-copy-chain-0".into();
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor;
    let mut cfg = srv.config("gd-copy-chain");
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));

    // Backend 1 populates `StateActor` inventory (`sc_f1 -> "sc:c:sc_f2"`).
    let b1 = GdriveBackend::new(
        cfg.clone(),
        transport.clone(),
        auth.clone(),
        Some(inv.clone()),
        None,
        None,
    );
    let _ = b1
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;

    // Backend 2 has cold `shortcut_targets` sharing `StateActor` inventory!
    let b2 = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);
    let copied = b2
        .server_side_copy(
            &b2.endpoint_identity(),
            &BackendPath::new(
                "sc_f1.bin",
                RelPath::parse("sc_f1.bin").unwrap(),
                Some(NodeId("sc_f1".into())),
            ),
            &UploadInit {
                op_id: "op-chain-copy".into(),
                dst_path: RelPath::parse("copied_chain.bin").unwrap(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: target_data.len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: target_data.len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Absent,
                src_etag: None,
            },
        )
        .await
        .unwrap()
        .expect("server_side_copy on cached chained shortcut must copy real_f");
    assert_eq!(copied.size, target_data.len() as u64);
    assert_eq!(
        read_gdrive_bytes(&b2, &RelPath::parse("copied_chain.bin").unwrap()).await,
        target_data
    );

    // Chained folder shortcut copy MUST return Ok(None) (not 400 from mock)!
    let dir_copy = b2
        .server_side_copy(
            &b2.endpoint_identity(),
            &BackendPath::new(
                "sc_d1",
                RelPath::parse("sc_d1").unwrap(),
                Some(NodeId("sc_d1".into())),
            ),
            &UploadInit {
                op_id: "op-chain-dir-copy".into(),
                dst_path: RelPath::parse("should_not_copy").unwrap(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: 0,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: 256 * 1024,
                checksums: vec![],
                precondition: DstPrecondition::Absent,
                src_etag: None,
            },
        )
        .await
        .unwrap();
    assert!(dir_copy.is_none());
}

// =========================================================================
// Iteration 2 Regression 6: `shared_with_me = true` + `use_changes_feed = true`
// does NOT poison `actual_root_id` and retains incremental shared changes
// =========================================================================

#[tokio::test]
async fn gdrive_shared_with_me_changes_feed_no_root_poison_and_incremental_sync() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "s1".into(),
            MockFile {
                id: "s1".into(),
                name: "s1.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["owner_shared_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"shared-1".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.shared_with_me_times
            .insert("s1".into(), "2026-11-24T00:00:00.000Z".into());
        g.files.insert(
            "sh_dir".into(),
            MockFile {
                id: "sh_dir".into(),
                name: "sh_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["owner_shared_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.shared_with_me_times
            .insert("sh_dir".into(), "2026-11-24T00:00:00.000Z".into());
        g.files.insert(
            "sh_in".into(),
            MockFile {
                id: "sh_in".into(),
                name: "inside.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["sh_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"inside".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "tok-swm-0".into();
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor;
    let mut cfg = srv.config("gd-swm-feed");
    cfg.shared_with_me = true;
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    backend.bootstrap_inventory().await.unwrap();

    // Incremental `changes.list` adds:
    // - `s2.txt` from another owner (`parents = ["another_owner_dir"]`, with `sharedWithMeTime`)
    // - `s3.txt` (`parents = ["third_owner_dir"]`, sharedWithMe in `files.list`, simulating mock without `sharedWithMeTime` on `changes.list`)
    // - `sh_added.txt` inside already-cached `sh_dir`
    {
        let mut g = srv.state.lock().unwrap();
        let s2 = MockFile {
            id: "s2".into(),
            name: "s2.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["another_owner_dir".into()],
            modified_time: "2026-11-25T00:00:00.000Z".into(),
            data: b"shared-2".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        let s3 = MockFile {
            id: "s3".into(),
            name: "s3.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["third_owner_dir".into()],
            modified_time: "2026-11-25T00:00:00.000Z".into(),
            data: b"shared-3".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        let sh_added = MockFile {
            id: "sh_added".into(),
            name: "added.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["sh_dir".into()],
            modified_time: "2026-11-25T00:00:00.000Z".into(),
            data: b"added".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("s2".into(), s2.clone());
        g.shared_with_me_times
            .insert("s2".into(), "2026-11-25T00:00:00.000Z".into());
        g.files.insert("s3".into(), s3.clone());
        g.shared_with_me_times
            .insert("s3".into(), "2026-11-25T00:00:00.000Z".into());
        g.files.insert("sh_added".into(), sh_added.clone());
        g.changes_by_token.insert(
            "tok-swm-0".into(),
            MockChangePage {
                items: vec![
                    MockChangeItem {
                        file_id: "s2".into(),
                        removed: false,
                        file: Some(s2),
                    },
                    MockChangeItem {
                        file_id: "s3".into(),
                        removed: false,
                        file: Some(s3),
                    },
                    MockChangeItem {
                        file_id: "sh_added".into(),
                        removed: false,
                        file: Some(sh_added),
                    },
                ],
                next_page_token: None,
                new_start_page_token: Some("tok-swm-1".into()),
            },
        );
    }

    backend.sync_changes().await.unwrap();

    let mut paths: Vec<String> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    paths.sort();
    assert_eq!(
        paths,
        vec![
            "s1.txt",
            "s2.txt",
            "s3.txt",
            "sh_dir",
            "sh_dir/added.txt",
            "sh_dir/inside.txt",
        ]
    );
}

// =========================================================================
// Iteration 2 Regression 7: NFD `BackendPath::raw_path()` resolution in
// `stat`, `open_read`, `compute_hash`, `rename`, and `delete` with `node_id = None`
// =========================================================================

#[tokio::test]
async fn gdrive_nfd_raw_path_resolution_and_rename() {
    let srv = MockGdriveServer::start().await;
    let payload = b"nfd-folder-file-bytes".to_vec();
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "nfd_dir".into(),
            MockFile {
                id: "nfd_dir".into(),
                name: "cafe\u{301}".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "nfd_file".into(),
            MockFile {
                id: "nfd_file".into(),
                name: "old.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["nfd_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: payload.clone(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let backend = srv.backend("gd-nfd");
    let old_bp = BackendPath::new(
        "cafe\u{301}/old.txt",
        RelPath::parse("caf\u{e9}/old.txt").unwrap(),
        None,
    );

    let st = backend
        .stat(&old_bp)
        .await
        .unwrap()
        .expect("stat on NFD raw_path with node_id=None must succeed");
    assert_eq!(st.size, payload.len() as u64);
    assert_eq!(st.raw_path(), "cafe\u{301}/old.txt");

    let hash = backend
        .compute_hash(&old_bp, HashKind::Md5)
        .await
        .unwrap()
        .expect("compute_hash on NFD raw_path must succeed");
    assert!(!hash.hex.is_empty());

    let ds = backend
        .open_read_entry(
            &st,
            &BackendPath::new("cafe\u{301}/old.txt", st.nfc_path.clone(), None),
            None,
        )
        .await
        .unwrap();
    if let rship_core::source::DataSource::RemoteRangeReadable(r) = ds {
        let mut s = r
            .open_range(rship_core::types::ByteRange {
                offset: 0,
                len: r.total_len(),
            })
            .await
            .unwrap();
        let mut got = Vec::new();
        while let Some(c) = s.next().await {
            got.extend_from_slice(&c.unwrap());
        }
        assert_eq!(got, payload);
    } else {
        panic!("expected RemoteRangeReadable");
    }

    let renamed = backend.rename(&old_bp, "new.txt").await.unwrap();
    assert_eq!(renamed.nfc_path.as_str(), "caf\u{e9}/new.txt");
    assert_eq!(renamed.raw_path(), "cafe\u{301}/new.txt");

    let new_bp = BackendPath::new(
        "cafe\u{301}/new.txt",
        RelPath::parse("caf\u{e9}/new.txt").unwrap(),
        None,
    );
    assert!(backend.stat(&new_bp).await.unwrap().is_some());
    backend.delete(&new_bp).await.unwrap();
    assert!(backend.stat(&new_bp).await.unwrap().is_none());
}

// =========================================================================
// Iteration 2 Regression 8: Multi-page `sync_changes` prunes `moved_in_dirs`
// when a folder is moved in on page 1 and removed/trashed on page 2
// =========================================================================

#[tokio::test]
async fn gdrive_sync_changes_prunes_moved_in_then_removed_dir_across_pages() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-ephem-0".into();
        // Child still exists on server if crawled (simulating race), so only pruning prevents orphan!
        g.files.insert(
            "ephem_child".into(),
            MockFile {
                id: "ephem_child".into(),
                name: "orphan.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["ephem_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"should-never-appear".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        let ephem_dir = MockFile {
            id: "ephem_dir".into(),
            name: "ephem_dir".into(),
            mime_type: FOLDER_MIME.into(),
            parents: vec!["root".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.changes_by_token.insert(
            "tok-ephem-0".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "ephem_dir".into(),
                    removed: false,
                    file: Some(ephem_dir),
                }],
                next_page_token: Some("tok-ephem-p2".into()),
                new_start_page_token: None,
            },
        );
        g.changes_by_token.insert(
            "tok-ephem-p2".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "ephem_dir".into(),
                    removed: true,
                    file: None,
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-ephem-1".into()),
            },
        );
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let mut cfg = srv.config("gd-ephem");
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    backend.bootstrap_inventory().await.unwrap();
    backend.sync_changes().await.unwrap();

    assert!(
        actor
            .get_node(&backend.scope(), "ephem_dir")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        actor
            .get_node(&backend.scope(), "ephem_child")
            .await
            .unwrap()
            .is_none(),
        "ephem_child must NOT be left orphaned in gdrive_nodes when ephem_dir is removed on page 2"
    );
    assert!(
        actor
            .list_all_nodes(&backend.scope())
            .await
            .unwrap()
            .is_empty()
    );
}

// =========================================================================
// Extra Coverage 1: Mid-crawl HTTP 500 inside `sync_changes` on >2000-file
// moved-in subtree leaves DB completely untouched; next sync recovers all
// =========================================================================

#[tokio::test]
async fn gdrive_sync_changes_mid_crawl_500_on_large_subtree_leaves_db_untouched() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "init_f".into(),
            MockFile {
                id: "init_f".into(),
                name: "init.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"init".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        let mut big_dir = MockFile {
            id: "big_moved".into(),
            name: "big_moved".into(),
            mime_type: FOLDER_MIME.into(),
            parents: vec!["outside_dir".into()],
            modified_time: "2026-11-24T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("big_moved".into(), big_dir.clone());
        for i in 0..2050 {
            let fid = format!("big_f_{i:04}");
            g.files.insert(
                fid.clone(),
                MockFile {
                    id: fid,
                    name: format!("f_{i:04}.bin"),
                    mime_type: "application/octet-stream".into(),
                    parents: vec!["big_moved".into()],
                    modified_time: "2026-11-24T00:00:00.000Z".into(),
                    data: vec![7],
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
        g.files.insert(
            "sub_500".into(),
            MockFile {
                id: "sub_500".into(),
                name: "sub_500".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["big_moved".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sub_leaf".into(),
            MockFile {
                id: "sub_leaf".into(),
                name: "leaf.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["sub_500".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"leaf".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.faults.fail_500_for_parent = Some("sub_500".into());
        g.start_page_token = "tok-500-0".into();
        big_dir.parents = vec!["root".into()];
        g.files.insert("big_moved".into(), big_dir.clone());
        // Keep `big_moved` outside `root` until after bootstrap!
        g.files.get_mut("big_moved").unwrap().parents = vec!["outside_dir".into()];
        g.changes_by_token.insert(
            "tok-500-0".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "big_moved".into(),
                    removed: false,
                    file: Some(big_dir),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-500-1".into()),
            },
        );
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let mut cfg = srv.config("gd-500-crawl");
    cfg.use_changes_feed = true;
    cfg.max_retries = 1;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    backend.bootstrap_inventory().await.unwrap();
    // Move `big_moved` into `root` before `sync_changes`.
    srv.state
        .lock()
        .unwrap()
        .files
        .get_mut("big_moved")
        .unwrap()
        .parents = vec!["root".into()];

    // Mid-crawl 500 on `sub_500` after >2000 children crawled MUST return Err and leave DB untouched!
    let err = backend.sync_changes().await.unwrap_err();
    assert_eq!(err.kind, rship_core::ErrorKind::Network);
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-500-0")
    );
    let nodes_after_err = actor.list_all_nodes(&backend.scope()).await.unwrap();
    assert_eq!(nodes_after_err.len(), 1);
    assert_eq!(nodes_after_err[0].file_id, "init_f");

    // Clear 500 fault and retry -> recovers all 2050+ files atomically!
    srv.state.lock().unwrap().faults.fail_500_for_parent = None;
    let rep = backend.sync_changes().await.unwrap();
    assert_eq!(rep.new_start_page_token.as_deref(), Some("tok-500-1"));
    let projected = backend
        .project_cached_entries(&RelPath::root(), true)
        .await
        .unwrap();
    assert_eq!(projected.len(), 2054); // init.txt + big_moved + 2050 + sub_500 + sub_leaf
}

// =========================================================================
// Extra Coverage 2: `401` inside `is_under_root` (`get_file_by_id_tolerating_403`)
// triggers token refresh and succeeds when recoverable, or fails if unrecoverable
// =========================================================================

#[tokio::test]
async fn gdrive_is_under_root_401_triggers_token_refresh_and_fails_when_unrecoverable() {
    use rship_backends::gdrive::{InMemoryTokenStore, OAuth2AuthProvider, OAuthToken};
    use rship_core::clock::{Clock, VirtualClock};

    // Part A: Recoverable 401 during `is_under_root` parent probe triggers `force_refresh`!
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.valid_token = Some("tok-v1".into());
        g.faults.next_refreshed_token = Some("tok-v2".into());
        g.start_page_token = "tok-401-0".into();

        g.files.insert(
            "boot_f".into(),
            MockFile {
                id: "boot_f".into(),
                name: "boot.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"boot".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let mut cfg = srv.config("gd-401-iur");
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let clock: Arc<dyn Clock> = Arc::new(VirtualClock::new(1_700_000_000));
    let store = Arc::new(InMemoryTokenStore::new(Some(OAuthToken {
        access_token: "tok-v1".into(),
        refresh_token: Some("ref-tok".into()),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 1_700_003_600,
        scope: None,
    })));
    let auth = Arc::new(
        OAuth2AuthProvider::new(
            "alice@example.com",
            "cid",
            "csec",
            cfg.token_url.clone(),
            transport.clone(),
            store,
            clock,
        )
        .unwrap(),
    );
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let backend = GdriveBackend::new(cfg, transport.clone(), auth, Some(inv), None, None);

    // Bootstrap first so `actual_root_id` is already populated (`"root"`).
    backend.bootstrap_inventory().await.unwrap();

    // Now add an uncached parent `uncached_p` and a change for `child_u` under it.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "uncached_p".into(),
            MockFile {
                id: "uncached_p".into(),
                name: "uncached_p".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        let child_in_uncached = MockFile {
            id: "child_u".into(),
            name: "child_u.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["uncached_p".into()],
            modified_time: "2026-11-25T00:00:00.000Z".into(),
            data: b"ok".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("child_u".into(), child_in_uncached.clone());
        g.changes_by_token.insert(
            "tok-401-0".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "child_u".into(),
                    removed: false,
                    file: Some(child_in_uncached),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-401-1".into()),
            },
        );
    }

    // Inject 401 specifically on `files.get` (called inside `is_under_root` -> `get_file_by_id_tolerating_403` for `uncached_p`)!
    srv.fault_injector().push(
        "files.get",
        InjectedFault::json_error(
            StatusCode::UNAUTHORIZED,
            json!({ "error": { "code": 401, "message": "Invalid Credentials" } }).to_string(),
        ),
    );

    backend.sync_changes().await.unwrap();
    assert_eq!(srv.state.lock().unwrap().counters.token_refreshes, 1);
    assert!(
        actor
            .get_node(&backend.scope(), "child_u")
            .await
            .unwrap()
            .is_some(),
        "recoverable 401 inside is_under_root must refresh token and retain child_u"
    );

    // Part B: Unrecoverable 401 inside `is_under_root` MUST propagate error (never treated as 403 Forbidden!).
    let static_auth = Arc::new(StaticBearerAuth::new("alice@example.com", "static-tok"));
    let mut cfg_b = srv.config("gd-401-fail");
    cfg_b.use_changes_feed = true;
    let actor_b = Arc::new(StateActor::open_in_memory().unwrap());
    let inv_b: Arc<dyn DeltaInventoryStore> = actor_b.clone();
    let backend_b = GdriveBackend::new(cfg_b, transport, static_auth, Some(inv_b), None, None);
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.valid_token = None;
        g.files.remove("uncached_p");
    }
    backend_b.bootstrap_inventory().await.unwrap();
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "uncached_p2".into(),
            MockFile {
                id: "uncached_p2".into(),
                name: "uncached_p2".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        let child_u2 = MockFile {
            id: "child_u2".into(),
            name: "child_u2.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["uncached_p2".into()],
            modified_time: "2026-11-25T00:00:00.000Z".into(),
            data: b"fail".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("child_u2".into(), child_u2.clone());
        g.changes_by_token.insert(
            "tok-401-0".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "child_u2".into(),
                    removed: false,
                    file: Some(child_u2),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-401-2".into()),
            },
        );
    }
    srv.fault_injector().push(
        "files.get",
        InjectedFault::json_error(
            StatusCode::UNAUTHORIZED,
            json!({ "error": { "code": 401, "message": "Revoked" } }).to_string(),
        ),
    );
    let err_b = backend_b.sync_changes().await.unwrap_err();
    assert_eq!(err_b.kind, rship_core::ErrorKind::PermissionDenied);
}

// =========================================================================
// Iteration 3 Regression 1 (Challenger 2 Finding 1): `shared_with_me = true`
// + `use_changes_feed = true`: modifying/renaming an existing shared folder
// in the same `changes.list` batch as new/modified children must retain all
// children and cleanly evict them if the folder is later unshared.
// =========================================================================

#[tokio::test]
async fn gdrive_shared_with_me_changes_feed_folder_modified_with_children() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.forbidden_file_ids.insert("owner1".into());
        g.files.insert(
            "sh_dir".into(),
            MockFile {
                id: "sh_dir".into(),
                name: "sh_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["owner1".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.shared_with_me_times
            .insert("sh_dir".into(), "2026-11-24T00:00:00.000Z".into());
        g.files.insert(
            "sh_in".into(),
            MockFile {
                id: "sh_in".into(),
                name: "inside.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["sh_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"inside-v1".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "tok-swm-batch-0".into();
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let mut cfg = srv.config("gd-swm-batch");
    cfg.shared_with_me = true;
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    backend.bootstrap_inventory().await.unwrap();

    // Same `changes.list` batch renames `sh_dir` -> `sh_dir_v2`, adds `added.txt`,
    // and modifies existing `inside.txt`.
    {
        let mut g = srv.state.lock().unwrap();
        let sh_dir_v2 = MockFile {
            id: "sh_dir".into(),
            name: "sh_dir_v2".into(),
            mime_type: FOLDER_MIME.into(),
            parents: vec!["owner1".into()],
            modified_time: "2026-11-25T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        let sh_added = MockFile {
            id: "sh_added".into(),
            name: "added.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["sh_dir".into()],
            modified_time: "2026-11-25T00:00:00.000Z".into(),
            data: b"added".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        let sh_in_v2 = MockFile {
            id: "sh_in".into(),
            name: "inside.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["sh_dir".into()],
            modified_time: "2026-11-25T00:00:00.000Z".into(),
            data: b"inside-v2-updated".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("sh_dir".into(), sh_dir_v2.clone());
        g.files.insert("sh_added".into(), sh_added.clone());
        g.files.insert("sh_in".into(), sh_in_v2.clone());
        g.changes_by_token.insert(
            "tok-swm-batch-0".into(),
            MockChangePage {
                items: vec![
                    MockChangeItem {
                        file_id: "sh_dir".into(),
                        removed: false,
                        file: Some(sh_dir_v2),
                    },
                    MockChangeItem {
                        file_id: "sh_added".into(),
                        removed: false,
                        file: Some(sh_added),
                    },
                    MockChangeItem {
                        file_id: "sh_in".into(),
                        removed: false,
                        file: Some(sh_in_v2),
                    },
                ],
                next_page_token: None,
                new_start_page_token: Some("tok-swm-batch-1".into()),
            },
        );
    }

    backend.sync_changes().await.unwrap();

    let mut paths: Vec<String> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    paths.sort();
    assert_eq!(
        paths,
        vec!["sh_dir_v2", "sh_dir_v2/added.txt", "sh_dir_v2/inside.txt",]
    );

    // Subsequent batch unshares `sh_dir` -> `sh_dir_v2` and its children are evicted cleanly.
    {
        let mut g = srv.state.lock().unwrap();
        g.shared_with_me_times.remove("sh_dir");
        let sh_dir_unshared = g.files.get("sh_dir").unwrap().clone();
        g.changes_by_token.insert(
            "tok-swm-batch-1".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "sh_dir".into(),
                    removed: false,
                    file: Some(sh_dir_unshared),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-swm-batch-2".into()),
            },
        );
    }

    backend.sync_changes().await.unwrap();
    let after_unshare: Vec<String> = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    assert!(
        after_unshare.is_empty(),
        "expected empty after unshare, got {after_unshare:?}"
    );
}

// =========================================================================
// Iteration 3 Regression 2 (Challenger 2 Finding 2): `existing_node_id = Some(sc_id)`
// + `DstPrecondition::Absent` across `put_single_shot`, `begin_upload`, and
// `server_side_copy` must fail with `AlreadyExists` without trashing `sc_id`.
// =========================================================================

#[tokio::test]
async fn gdrive_existing_node_id_some_shortcut_with_absent_precondition_fails_atomically() {
    let srv = MockGdriveServer::start().await;
    let target_orig = b"ORIGINAL_TARGET_INTACT".to_vec();
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "ext_t".into(),
            MockFile {
                id: "ext_t".into(),
                name: "target.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: target_orig.clone(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "copy_src".into(),
            MockFile {
                id: "copy_src".into(),
                name: "copy_src.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["other_root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: b"COPY_SRC".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "sc_abs_some".into(),
            MockFile {
                id: "sc_abs_some".into(),
                name: "abs_some.txt".into(),
                mime_type: SHORTCUT_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: Some(("ext_t".into(), "text/plain".into())),
                app_properties: HashMap::new(),
            },
        );
    }

    let backend = srv.backend("gd-abs-some");
    let dst_rel = RelPath::parse("abs_some.txt").unwrap();
    let payload = b"should-not-overwrite".to_vec();
    let init = UploadInit {
        op_id: "op-abs-some".into(),
        dst_path: dst_rel.clone(),
        existing_node_id: Some(NodeId("sc_abs_some".into())),
        pregenerated_id: None,
        total_size: payload.len() as u64,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: payload.len() as u64,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };

    let ss_err = backend
        .put_single_shot(
            &init,
            Box::pin(futures::stream::once(
                async move { Ok(Bytes::from(payload)) },
            )),
        )
        .await
        .unwrap_err();
    assert_eq!(ss_err.kind, rship_core::ErrorKind::AlreadyExists);
    assert!(!srv.state.lock().unwrap().files["sc_abs_some"].trashed);

    let begin_err = backend.begin_upload(&init).await.unwrap_err();
    assert_eq!(begin_err.kind, rship_core::ErrorKind::AlreadyExists);
    assert!(!srv.state.lock().unwrap().files["sc_abs_some"].trashed);

    let copy_err = backend
        .server_side_copy(
            &backend.endpoint_identity(),
            &BackendPath::new(
                "copy_src.txt",
                RelPath::parse("copy_src.txt").unwrap(),
                Some(NodeId("copy_src".into())),
            ),
            &UploadInit {
                op_id: "op-abs-some-copy".into(),
                dst_path: dst_rel,
                existing_node_id: Some(NodeId("sc_abs_some".into())),
                pregenerated_id: None,
                total_size: b"COPY_SRC".len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: b"COPY_SRC".len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Absent,
                src_etag: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(copy_err.kind, rship_core::ErrorKind::AlreadyExists);
    assert!(!srv.state.lock().unwrap().files["sc_abs_some"].trashed);
    assert_eq!(srv.state.lock().unwrap().files["ext_t"].data, target_orig);
}

// =========================================================================
// Iteration 3 Regression 3 (Reviewer 2 Caveat 1): Prefix >8-hop shortcut
// chain in `stream_cached_entries` must return empty instead of a 0-byte entry.
// =========================================================================

#[tokio::test]
async fn gdrive_prefix_over_8_hop_shortcut_chain_returns_empty() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "deep_target".into(),
            MockFile {
                id: "deep_target".into(),
                name: "deep_target.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["store_dir".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![42u8; 128],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "store_dir".into(),
            MockFile {
                id: "store_dir".into(),
                name: "store_dir".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-24T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        // 9-hop shortcut chain: sc_0 (in root) -> sc_1 -> ... -> sc_8 -> deep_target
        for hop in 0..9 {
            let id = format!("sc_{hop}");
            let (parent, name) = if hop == 0 {
                ("root".to_string(), "deep_sc.txt".to_string())
            } else {
                ("store_dir".to_string(), format!("hop_{hop}.sc"))
            };
            let (tid, tmime) = if hop == 8 {
                ("deep_target".to_string(), "text/plain".to_string())
            } else {
                (format!("sc_{}", hop + 1), SHORTCUT_MIME.to_string())
            };
            g.files.insert(
                id,
                MockFile {
                    id: format!("sc_{hop}"),
                    name,
                    mime_type: SHORTCUT_MIME.into(),
                    parents: vec![parent],
                    modified_time: "2026-11-24T00:00:00.000Z".into(),
                    data: vec![],
                    trashed: false,
                    shortcut_target: Some((tid, tmime)),
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor;
    let mut cfg = srv.config("gd-9hop");
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    backend.bootstrap_inventory().await.unwrap();

    // An unresolvable prefix (shortcut chain over 8 hops) is `NotFound`, never a listing.
    match backend
        .list_stream(&RelPath::parse("deep_sc.txt").unwrap(), false)
        .await
    {
        Err(e) => assert_eq!(e.kind, rship_core::ErrorKind::NotFound, "{e}"),
        Ok(s) => {
            let entries: Vec<_> = s.collect().await;
            panic!("prefix listing of >8-hop shortcut chain must be NotFound, got {entries:?}");
        }
    }
}

#[tokio::test]
async fn gdrive_mkdir_heals_stale_changes_feed_inventory_on_deleted_and_trashed_parent() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.enforce_parent_exists = true;
        g.start_page_token = "tok-0".into();
        for (id, name) in [
            ("rec_deleted", "records"),
            ("rec_lag", "records_lag"),
            ("rec_trash", "records_trash"),
            ("rec_conc", "records_conc"),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: FOLDER_MIME.into(),
                    parents: vec!["root".into()],
                    modified_time: "2026-11-28T00:16:39.000Z".into(),
                    data: vec![],
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let make_backend = || {
        let mut cfg = srv.config("gd-stale-mkdir");
        cfg.use_changes_feed = true;
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
        GdriveBackend::new(cfg, transport, auth, Some(inv.clone()), None, None)
    };

    // Bootstrap persistent SQLite inventory (all 4 folders cached with token `tok-0`).
    let b0 = make_backend();
    b0.bootstrap_inventory().await.unwrap();
    assert!(
        actor
            .get_node(&b0.scope(), "rec_deleted")
            .await
            .unwrap()
            .is_some()
    );

    // Case A (exact production bug): `records` permanently deleted remotely with a
    // `changes.list` removal event; a brand-new process (cold L0, stale L1) runs `mkdir`.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("rec_deleted");
        g.changes_by_token.insert(
            "tok-0".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "rec_deleted".into(),
                    removed: true,
                    file: None,
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-1".into()),
            },
        );
    }

    let b1 = make_backend();
    b1.mkdir(&RelPath::parse("records/streamer/2026/12/02").unwrap())
        .await
        .expect("mkdir must heal deleted cached parent via sync_changes and recreate chain");
    assert_eq!(
        actor
            .get_change_token(&b1.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-1"),
        "healing via sync_changes must advance change_token atomically"
    );
    assert!(
        actor
            .get_node(&b1.scope(), "rec_deleted")
            .await
            .unwrap()
            .is_none(),
        "deleted folder ID must be evicted from persistent inventory"
    );
    let fresh_leaf = b1
        .stat(&BackendPath::from_rel(
            RelPath::parse("records/streamer/2026/12/02").unwrap(),
        ))
        .await
        .unwrap()
        .expect("recreated nested directory must exist remotely");
    assert_eq!(fresh_leaf.kind, EntryKind::Directory);

    // Case B (`changes.list` eventual-consistency lag): `records_lag` deleted on Drive
    // WITHOUT any change event in `changes_by_token`; fallback `files.get` probe must heal L1.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("rec_lag");
    }
    let b2 = make_backend();
    b2.mkdir(&RelPath::parse("records_lag/sub").unwrap())
        .await
        .expect("mkdir must heal deleted cached parent even when changes.list lags");
    assert!(
        actor
            .get_node(&b2.scope(), "rec_lag")
            .await
            .unwrap()
            .is_none(),
        "fallback files.get probe must evict confirmed-404 folder from persistent inventory"
    );
    assert!(
        b2.stat(&BackendPath::from_rel(
            RelPath::parse("records_lag/sub").unwrap()
        ))
        .await
        .unwrap()
        .is_some()
    );

    // Case C (externally trashed parent): `records_trash` is trashed on Drive without
    // a change event yet; `mkdir` detects trashed creation, heals L1, and recreates live dir.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.get_mut("rec_trash").unwrap().trashed = true;
    }
    let b3 = make_backend();
    b3.mkdir(&RelPath::parse("records_trash/live_sub").unwrap())
        .await
        .expect("mkdir must heal externally trashed cached parent");
    assert!(
        actor
            .get_node(&b3.scope(), "rec_trash")
            .await
            .unwrap()
            .is_none(),
        "trashed cached parent must be evicted from persistent inventory"
    );
    let live_sub = b3
        .stat(&BackendPath::from_rel(
            RelPath::parse("records_trash/live_sub").unwrap(),
        ))
        .await
        .unwrap()
        .expect("recreated child under live records_trash must be visible");
    assert_eq!(live_sub.kind, EntryKind::Directory);

    // Case D (concurrent `mkdir` stampede onto deleted cached parent):
    // 8 concurrent workers must coalesce healing and create exactly ONE new `records_conc`.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("rec_conc");
        g.changes_by_token.insert(
            "tok-1".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "rec_conc".into(),
                    removed: true,
                    file: None,
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-2".into()),
            },
        );
    }
    let b4 = Arc::new(make_backend());
    let target = RelPath::parse("records_conc/a/b").unwrap();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&b4);
        let t = target.clone();
        handles.push(tokio::spawn(async move { b.mkdir(&t).await }));
    }
    for h in handles {
        h.await.unwrap().expect("concurrent mkdir must succeed");
    }
    let live_conc_dirs: usize = {
        let g = srv.state.lock().unwrap();
        g.files
            .values()
            .filter(|f| {
                !f.trashed
                    && f.mime_type == FOLDER_MIME
                    && f.name == "records_conc"
                    && f.parents.iter().any(|p| p == "root")
            })
            .count()
    };
    assert_eq!(
        live_conc_dirs, 1,
        "concurrent mkdir healing must create exactly one replacement parent folder"
    );
}

#[tokio::test]
async fn gdrive_stat_and_uploads_heal_stale_changes_feed_inventory_without_corrupting_live_dirs() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.enforce_parent_exists = true;
        g.start_page_token = "tok-0".into();
        for (id, name, parent) in [
            ("stat_root", "records", "root"),
            ("stat_sub", "sub", "stat_root"),
            ("up_root", "up", "root"),
            ("up_leaf", "leaf", "up_root"),
            ("cp_root", "cp", "root"),
            ("cp_leaf", "leaf", "cp_root"),
            ("ss_root", "ss", "root"),
            ("ss_leaf", "leaf", "ss_root"),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: FOLDER_MIME.into(),
                    parents: vec![parent.into()],
                    modified_time: "2026-11-28T00:16:39.000Z".into(),
                    data: vec![],
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
        g.files.insert(
            "src_file".into(),
            MockFile {
                id: "src_file".into(),
                name: "src.bin".into(),
                mime_type: "application/octet-stream".into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-28T00:16:39.000Z".into(),
                data: b"copy-payload".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let make_backend = || {
        let mut cfg = srv.config("gd-stale-ops");
        cfg.use_changes_feed = true;
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
        GdriveBackend::new(cfg, transport, auth, Some(inv.clone()), None, None)
    };

    let b0 = make_backend();
    b0.bootstrap_inventory().await.unwrap();

    // 1. Missing leaf `stat` under a LIVE cached folder must NOT evict L1 or call `sync_changes`.
    let changes_before = srv.state.lock().unwrap().counters.change_params.len();
    assert!(
        b0.stat(&BackendPath::from_rel(
            RelPath::parse("records/sub/missing.txt").unwrap()
        ))
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(
        srv.state.lock().unwrap().counters.change_params.len(),
        changes_before,
        "missing leaf file must not trigger sync_changes"
    );
    assert!(
        actor
            .get_node(&b0.scope(), "stat_root")
            .await
            .unwrap()
            .is_some(),
        "live cached ancestor must remain in persistent inventory"
    );

    // 2. Deleted & recreated folder chain: `stat` with `use_changes_feed = true` must bypass
    // stale L1 on retry, locate the file in the new folder, and heal the dead IDs.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("stat_root");
        g.files.remove("stat_sub");
        g.files.insert(
            "stat_root_v2".into(),
            MockFile {
                id: "stat_root_v2".into(),
                name: "records".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-02T12:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "stat_sub_v2".into(),
            MockFile {
                id: "stat_sub_v2".into(),
                name: "sub".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["stat_root_v2".into()],
                modified_time: "2026-12-02T12:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "hello_v2".into(),
            MockFile {
                id: "hello_v2".into(),
                name: "hello.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["stat_sub_v2".into()],
                modified_time: "2026-12-02T12:00:00.000Z".into(),
                data: b"fresh".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }
    let b1 = make_backend();
    let found = b1
        .stat(&BackendPath::from_rel(
            RelPath::parse("records/sub/hello.txt").unwrap(),
        ))
        .await
        .unwrap()
        .expect("stat must bypass stale L1 inventory and find file in recreated folder");
    assert_eq!(
        found.node_id.as_ref().map(|n| n.0.as_str()),
        Some("hello_v2")
    );
    assert!(
        actor
            .get_node(&b1.scope(), "stat_root")
            .await
            .unwrap()
            .is_none(),
        "stale replaced ancestor must be evicted from persistent inventory"
    );

    // 3. `begin_upload` when the ENTIRE parent chain `up/leaf` is cached in L1 and deleted remotely.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("up_root");
        g.files.remove("up_leaf");
    }
    let b2 = make_backend();
    let init_resumable = UploadInit {
        op_id: "op-stale-resumable".into(),
        dst_path: RelPath::parse("up/leaf/big.bin").unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 4,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 256 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };
    let session = b2
        .begin_upload(&init_resumable)
        .await
        .expect("begin_upload must heal fully-cached deleted leaf parent transparently");
    assert!(!session.session_token.is_empty());
    assert!(
        actor
            .get_node(&b2.scope(), "up_root")
            .await
            .unwrap()
            .is_none()
    );

    // 4. `server_side_copy` when the ENTIRE parent chain `cp/leaf` is cached in L1 and deleted.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("cp_root");
        g.files.remove("cp_leaf");
    }
    let b3 = make_backend();
    let src_bp = BackendPath::from_rel(RelPath::parse("src.bin").unwrap())
        .with_node_id(Some(NodeId("src_file".into())));
    let init_copy = UploadInit {
        op_id: "op-stale-copy".into(),
        dst_path: RelPath::parse("cp/leaf/dst.bin").unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 12,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 12,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };
    let copied = b3
        .server_side_copy(&b3.endpoint_identity(), &src_bp, &init_copy)
        .await
        .expect("server_side_copy must heal fully-cached deleted leaf parent")
        .expect("copy must succeed server-side");
    assert_eq!(copied.size, 12);
    assert_eq!(
        read_gdrive_bytes(&b3, &RelPath::parse("cp/leaf/dst.bin").unwrap()).await,
        b"copy-payload"
    );

    // A 404 caused by a missing source (into a LIVE cached parent) must fail cleanly without
    // retrying `files.copy`.
    let copy_calls_before = srv.state.lock().unwrap().counters.copy_calls;
    let missing_src_bp = BackendPath::from_rel(RelPath::parse("gone.bin").unwrap())
        .with_node_id(Some(NodeId("src_file".into())));
    srv.state.lock().unwrap().files.remove("src_file");
    let init_copy_missing = UploadInit {
        op_id: "op-missing-src-copy".into(),
        dst_path: RelPath::parse("cp/leaf/dst2.bin").unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 12,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 12,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };
    let missing_res = b3
        .server_side_copy(&b3.endpoint_identity(), &missing_src_bp, &init_copy_missing)
        .await;
    assert!(
        missing_res
            .as_ref()
            .is_err_and(|e| e.kind == rship_core::ErrorKind::NotFound),
        "missing-source copy must return NotFound (got {missing_res:?})"
    );
    assert_eq!(
        srv.state.lock().unwrap().counters.copy_calls,
        copy_calls_before,
        "missing-source 404 must not issue a duplicate files.copy attempt"
    );

    // 5. `put_single_shot` when the ENTIRE parent chain `ss/leaf` is cached in L1 and deleted:
    // first call heals stale L1 & returns retryable Network error; retry recreates & succeeds!
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("ss_root");
        g.files.remove("ss_leaf");
    }
    let b4 = make_backend();
    let init_ss = UploadInit {
        op_id: "op-stale-ss".into(),
        dst_path: RelPath::parse("ss/leaf/small.txt").unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 5,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 5,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };
    let first_err = b4
        .put_single_shot(
            &init_ss,
            Box::pin(futures::stream::once(async {
                Ok(Bytes::from_static(b"hello"))
            })),
        )
        .await
        .expect_err("first single-shot against fully-cached deleted leaf must signal retry");
    assert_eq!(first_err.kind, rship_core::ErrorKind::Network);
    assert_eq!(first_err.retry, rship_core::RetryClass::Retryable);
    assert!(
        actor
            .get_node(&b4.scope(), "ss_root")
            .await
            .unwrap()
            .is_none(),
        "stale parent must be evicted before engine retries single-shot"
    );

    let uploaded = b4
        .put_single_shot(
            &init_ss,
            Box::pin(futures::stream::once(async {
                Ok(Bytes::from_static(b"hello"))
            })),
        )
        .await
        .expect("retry single-shot must recreate parent and succeed");
    assert_eq!(uploaded.size, 5);
    assert_eq!(
        read_gdrive_bytes(&b4, &RelPath::parse("ss/leaf/small.txt").unwrap()).await,
        b"hello"
    );
}

#[tokio::test]
async fn gdrive_multi_cli_disk_state_actors_serialize_healing_sync_and_mkdir() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.enforce_parent_exists = true;
        g.start_page_token = "tok-0".into();
        g.files.insert(
            "rec_old".into(),
            MockFile {
                id: "rec_old".into(),
                name: "records".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-11-28T00:16:39.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let state_dir = tempfile::tempdir().unwrap();
    let state_path = state_dir.path().to_path_buf();

    let open_cli_instance = || {
        let actor = Arc::new(StateActor::open(&state_path).unwrap());
        let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
        let locker: Arc<dyn ScopeLocker> = actor.clone();
        let mut cfg = srv.config("gd-multi-cli");
        cfg.use_changes_feed = true;
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
        let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), Some(locker), None);
        (actor, backend)
    };

    // Bootstrap persistent on-disk SQLite inventory via initial CLI process.
    {
        let (actor0, b0) = open_cli_instance();
        b0.bootstrap_inventory().await.unwrap();
        actor0.flush().await.unwrap();
    }

    // Scenario 1: `records` deleted remotely -> 6 separate disk-backed CLI instances hit
    // the stale SQLite row concurrently. Cross-process locks must coalesce `sync_changes()`
    // to 1 `changes.list` RPC and create ZERO duplicate folders on Drive.
    {
        let mut g = srv.state.lock().unwrap();
        g.files.remove("rec_old");
        g.changes_by_token.insert(
            "tok-0".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: "rec_old".into(),
                    removed: true,
                    file: None,
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-1".into()),
            },
        );
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(6));
    let mut handles = Vec::new();
    let cli_instances: Vec<_> = (0..6).map(|_| open_cli_instance()).collect();
    for (_actor, backend) in cli_instances {
        let b = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            b.wait().await;
            backend
                .mkdir(&RelPath::parse("records/streamer/2026/12/02").unwrap())
                .await
        }));
    }
    for h in handles {
        h.await
            .unwrap()
            .expect("concurrent multi-CLI mkdir after parent deletion must succeed");
    }

    {
        let g = srv.state.lock().unwrap();
        let tok0_calls = g
            .counters
            .change_params
            .iter()
            .filter(|p| p.get("pageToken").map(String::as_str) == Some("tok-0"))
            .count();
        assert_eq!(
            tok0_calls, 1,
            "6 concurrent CLI processes healing the same stale dir must coalesce to 1 changes.list(tok-0) call"
        );
        assert!(
            g.counters.change_params.len() < 6,
            "concurrent CLI waiters must coalesce onto the advanced cursor rather than issuing 6 separate changes.list calls (got {})",
            g.counters.change_params.len()
        );
        for name in ["records", "streamer", "2026", "12", "02"] {
            let count = g
                .files
                .values()
                .filter(|f| !f.trashed && f.mime_type == FOLDER_MIME && f.name == name)
                .count();
            assert_eq!(
                count, 1,
                "multi-CLI mkdir must create exactly one `{name}` folder (got {count})"
            );
        }
    }

    // Scenario 2: 6 concurrent CLI processes creating sibling streamer paths under a
    // brand-new shared ancestor `shared_root` must create exactly ONE `shared_root`.
    let mut handles2 = Vec::new();
    for idx in 0..6 {
        let (_actor, backend) = open_cli_instance();
        let path = if idx % 2 == 0 {
            RelPath::parse("shared_root/streamer_a/2026/12/03").unwrap()
        } else {
            RelPath::parse("shared_root/streamer_b/2026/12/03").unwrap()
        };
        handles2.push(tokio::spawn(async move { backend.mkdir(&path).await }));
    }
    for h in handles2 {
        h.await
            .unwrap()
            .expect("concurrent multi-CLI sibling mkdir must succeed");
    }
    {
        let g = srv.state.lock().unwrap();
        for name in ["shared_root", "streamer_a", "streamer_b"] {
            let count = g
                .files
                .values()
                .filter(|f| !f.trashed && f.mime_type == FOLDER_MIME && f.name == name)
                .count();
            assert_eq!(
                count, 1,
                "multi-CLI sibling mkdir must create exactly one `{name}` folder (got {count})"
            );
        }
    }

    // Scenario 3: 4 concurrent CLI processes running `sync_changes()` must serialize on
    // the cross-process `sync` lock so only 1 fetches `tok-1` and subsequent callers
    // observe the already-advanced `tok-2` (never rolling back `change_tokens`).
    {
        let mut g = srv.state.lock().unwrap();
        let added = MockFile {
            id: "sync_file_1".into(),
            name: "added.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["root".into()],
            modified_time: "2026-12-02T12:10:00.000Z".into(),
            data: b"ok".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert(added.id.clone(), added.clone());
        g.changes_by_token.insert(
            "tok-1".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: added.id.clone(),
                    removed: false,
                    file: Some(added),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-2".into()),
            },
        );
        g.counters.change_params.clear();
    }

    let mut handles3 = Vec::new();
    for _ in 0..4 {
        let (_actor, backend) = open_cli_instance();
        handles3.push(tokio::spawn(async move { backend.sync_changes().await }));
    }
    for h in handles3 {
        h.await
            .unwrap()
            .expect("concurrent multi-CLI sync_changes must succeed");
    }

    let (check_actor, check_backend) = open_cli_instance();
    assert_eq!(
        check_actor
            .get_change_token(&check_backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-2"),
        "change_token must advance to tok-2 without rollback"
    );
    {
        let g = srv.state.lock().unwrap();
        let tok1_calls = g
            .counters
            .change_params
            .iter()
            .filter(|p| p.get("pageToken").map(String::as_str) == Some("tok-1"))
            .count();
        assert_eq!(
            tok1_calls, 1,
            "cross-process sync lock must ensure only 1 CLI process fetches tok-1 (got {tok1_calls})"
        );
    }
}

#[tokio::test]
async fn gdrive_metadata_cache_auto_skips_cold_bootstrap_for_ls_and_bootstraps_only_on_prefer_full_sync()
 {
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        for (id, name, parent) in [
            ("dir_records", "records", "root"),
            ("dir_2026", "2026", "dir_records"),
            ("dir_archive", "archive", "root"),
            ("dir_huge", "huge_subtree", "dir_archive"),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: "application/vnd.google-apps.folder".into(),
                    parents: vec![parent.into()],
                    modified_time: "2026-12-02T10:00:00.000Z".into(),
                    data: vec![],
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
        g.files.insert(
            "clip_1".into(),
            MockFile {
                id: "clip_1".into(),
                name: "clip.mp4".into(),
                mime_type: "video/mp4".into(),
                parents: vec!["dir_2026".into()],
                modified_time: "2026-12-02T10:05:00.000Z".into(),
                data: b"video".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "old_bin".into(),
            MockFile {
                id: "old_bin".into(),
                name: "old.bin".into(),
                mime_type: "application/octet-stream".into(),
                parents: vec!["dir_huge".into()],
                modified_time: "2026-12-02T09:00:00.000Z".into(),
                data: b"archive".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.start_page_token = "tok-auto-1".into();
        g.changes_by_token.insert(
            "tok-auto-1".into(),
            MockChangePage {
                items: vec![],
                next_page_token: None,
                new_start_page_token: Some("tok-auto-2".into()),
            },
        );
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let cfg = srv
        .config("gd-auto")
        .with_metadata_cache(MetadataCacheMode::Auto);
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(
        cfg,
        transport.clone(),
        auth.clone(),
        Some(inv.clone()),
        None,
        None,
    );

    // 1. Cold narrow `ls` (`prefer_full_sync = false`) must NOT trigger `bootstrap_inventory`
    //    and must NEVER crawl unrelated `archive/huge_subtree`!
    let narrow: Vec<String> = backend
        .list_with_options(
            &RelPath::parse("records/2026").unwrap(),
            &ListOptions::shallow(),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    assert_eq!(narrow, vec!["records/2026/clip.mp4"]);
    assert_eq!(
        actor.get_change_token(&backend.scope()).await.unwrap(),
        None,
        "cold narrow ls under Auto must not bootstrap full inventory"
    );
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(g.counters.change_params.len(), 0);
        assert!(
            g.counters
                .list_queries
                .iter()
                .all(|q| !q.contains("'dir_archive' in parents")
                    && !q.contains("'dir_huge' in parents")),
            "narrow ls must never crawl unrelated archive subtree: {:?}",
            g.counters.list_queries
        );
    }

    // 2. Cold `prefer_full_sync = true` (e.g. `sync` / `bisync` / `check` / `dedupe`)
    //    bootstraps the full inventory and saves `change_token`.
    let mut full: Vec<String> = backend
        .list_with_options(
            &RelPath::root(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    full.sort();
    assert!(full.contains(&"records/2026/clip.mp4".to_string()));
    assert!(full.contains(&"archive/huge_subtree/old.bin".to_string()));
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-auto-1")
    );

    // 3. Once `change_token` exists, warm `ls` (`prefer_full_sync = false`) automatically uses
    //    fast O(Delta) `changes.list` with ZERO extra `files.list` calls!
    let files_list_before = srv.state.lock().unwrap().counters.list_queries.len();
    let warm: Vec<String> = backend
        .list_with_options(
            &RelPath::parse("records/2026").unwrap(),
            &ListOptions::shallow(),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    assert_eq!(warm, vec!["records/2026/clip.mp4"]);
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(
            g.counters.list_queries.len(),
            files_list_before,
            "warm Auto ls must reuse delta inventory without calling files.list"
        );
        assert_eq!(g.counters.change_params.len(), 1);
    }

    // 4. `MetadataCacheMode::Sparse` NEVER bootstraps even when `prefer_full_sync = true`.
    let sparse_actor = Arc::new(StateActor::open_in_memory().unwrap());
    let sparse_inv: Arc<dyn DeltaInventoryStore> = sparse_actor.clone();
    let sparse_cfg = srv
        .config("gd-sparse")
        .with_metadata_cache(MetadataCacheMode::Sparse);
    let sparse_backend = GdriveBackend::new(
        sparse_cfg,
        transport.clone(),
        auth.clone(),
        Some(sparse_inv),
        None,
        None,
    );
    let _sparse_entries: Vec<_> = sparse_backend
        .list_with_options(
            &RelPath::root(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .collect()
        .await;
    assert_eq!(
        sparse_actor
            .get_change_token(&sparse_backend.scope())
            .await
            .unwrap(),
        None,
        "Sparse mode must never bootstrap full inventory even with prefer_full_sync=true"
    );

    // 5. `MetadataCacheMode::Off` bypasses L0 in-memory dir cache on repeated stat lookups.
    let off_cfg = srv
        .config("gd-off")
        .with_metadata_cache(MetadataCacheMode::Off);
    let off_backend = GdriveBackend::new(off_cfg, transport, auth, None, None, None);
    let before_off = srv.state.lock().unwrap().counters.list_queries.len();
    assert!(
        off_backend
            .stat(&BackendPath::from_rel(
                RelPath::parse("records/2026").unwrap()
            ))
            .await
            .unwrap()
            .is_some()
    );
    let after_first_off = srv.state.lock().unwrap().counters.list_queries.len();
    assert!(
        off_backend
            .stat(&BackendPath::from_rel(
                RelPath::parse("records/2026").unwrap()
            ))
            .await
            .unwrap()
            .is_some()
    );
    let after_second_off = srv.state.lock().unwrap().counters.list_queries.len();
    assert!(
        after_first_off > before_off && after_second_off > after_first_off,
        "Off mode must perform fresh remote lookups instead of serving L0 cached directory IDs"
    );
}

#[tokio::test]
async fn phase3_shared_drive_distinct_root_folders_and_views_isolate_inventory_shards() {
    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-iso-0".into();
        g.shared_drive_ids.insert("drive-shared-1".into());
        for (id, name, parent, mime) in [
            ("sub_a", "team_a", "drive-shared-1", FOLDER_MIME),
            ("sub_b", "team_b", "drive-shared-1", FOLDER_MIME),
            ("file_a", "a.txt", "sub_a", "text/plain"),
            ("file_b", "b.txt", "sub_b", "text/plain"),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: mime.into(),
                    parents: vec![parent.into()],
                    modified_time: "2026-12-02T00:00:00.000Z".into(),
                    data: if mime == FOLDER_MIME {
                        vec![]
                    } else {
                        name.as_bytes().to_vec()
                    },
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let actor = Arc::new(StateActor::open(tmp.path()).unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));

    let make_sd_backend = |root_folder: &str| {
        let mut cfg = srv.config("gd-sd");
        cfg.shared_drive_id = Some("drive-shared-1".into());
        cfg.root_folder_id = root_folder.into();
        cfg.use_changes_feed = true;
        GdriveBackend::new(
            cfg,
            transport.clone(),
            auth.clone(),
            Some(inv.clone()),
            None,
            None,
        )
    };

    let ba = make_sd_backend("sub_a");
    let bb = make_sd_backend("sub_b");

    ba.bootstrap_inventory().await.unwrap();
    bb.bootstrap_inventory().await.unwrap();
    assert_eq!(actor.list_all_nodes(&ba.scope()).await.unwrap().len(), 1);
    assert_eq!(actor.list_all_nodes(&bb.scope()).await.unwrap().len(), 1);

    // Clear and rebuild `sub_a` -> `sub_b`'s inventory shard and token must stay 100% intact!
    actor.clear_inventory(&ba.scope()).await.unwrap();
    assert!(actor.list_all_nodes(&ba.scope()).await.unwrap().is_empty());
    let b_nodes = actor.list_all_nodes(&bb.scope()).await.unwrap();
    assert_eq!(b_nodes.len(), 1);
    assert_eq!(b_nodes[0].file_id, "file_b");
    assert_eq!(
        actor
            .get_change_token(&bb.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-iso-0")
    );
    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase3_auto_max_inventory_nodes_circuit_breaker_and_sync_changes_mem_cap() {
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-ov-0".into();
        for i in 0..30 {
            let fid = format!("ov_f_{i:02}");
            g.files.insert(
                fid.clone(),
                MockFile {
                    id: fid,
                    name: format!("file_{i:02}.bin"),
                    mime_type: "application/octet-stream".into(),
                    parents: vec!["root".into()],
                    modified_time: "2026-12-02T00:00:00.000Z".into(),
                    data: vec![1, 2],
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));

    // Part A: `Auto` with `max_inventory_nodes = 10` trips circuit breaker, aborts staging
    // generation, records `overflowed_at`, and falls back seamlessly to streaming!
    let auto_cfg = srv
        .config("gd-ov")
        .with_metadata_cache(MetadataCacheMode::Auto)
        .with_max_inventory_nodes(10);
    let auto_backend = GdriveBackend::new(
        auto_cfg,
        transport.clone(),
        auth.clone(),
        Some(inv.clone()),
        None,
        None,
    );

    let first_entries: Vec<rship_core::types::Entry> = auto_backend
        .list_with_options(
            &RelPath::root(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
        .await;
    assert_eq!(
        first_entries.len(),
        30,
        "overflow fallback must stream all 30 files cleanly"
    );
    assert!(
        actor
            .get_overflowed_at(&auto_backend.scope())
            .await
            .unwrap()
            .is_some(),
        "overflow circuit breaker must persist overflowed_at"
    );
    assert!(
        actor
            .list_all_nodes(&auto_backend.scope())
            .await
            .unwrap()
            .is_empty(),
        "aborted overflow staging generation must leave 0 active rows"
    );

    // Second `prefer_full_sync` call inside cooldown must NOT re-attempt bootstrap!
    let list_calls_before = srv.state.lock().unwrap().counters.list_queries.len();
    let second_entries: Vec<rship_core::types::Entry> = auto_backend
        .list_with_options(
            &RelPath::root(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
        .await;
    assert_eq!(second_entries.len(), 30);
    let list_calls_delta =
        srv.state.lock().unwrap().counters.list_queries.len() - list_calls_before;
    assert_eq!(
        list_calls_delta, 1,
        "second Auto run inside overflow cooldown must stream directly in 1 files.list without re-bootstrapping"
    );

    // Explicit `Full` mode overrides the Auto budget, commits all 30 nodes, and clears `overflowed_at`.
    let full_cfg = srv
        .config("gd-ov")
        .with_metadata_cache(MetadataCacheMode::Full)
        .with_max_inventory_nodes(10)
        .with_sync_changes_mem_cap(5);
    let full_backend = GdriveBackend::new(
        full_cfg,
        transport.clone(),
        auth.clone(),
        Some(inv.clone()),
        None,
        None,
    );
    let boot = full_backend.bootstrap_inventory().await.unwrap();
    assert!(!boot.overflowed);
    assert_eq!(boot.upserted_nodes, 30);
    assert_eq!(
        actor
            .get_overflowed_at(&full_backend.scope())
            .await
            .unwrap(),
        None
    );

    // Part B: `sync_changes_mem_cap = 5` with 20 incoming change events switches to bounded
    // shadow-generation rebuild instead of aggregating all changes in RAM!
    {
        let mut g = srv.state.lock().unwrap();
        let mut items = Vec::new();
        for i in 0..20 {
            let fid = format!("chg_f_{i:02}");
            let mf = MockFile {
                id: fid.clone(),
                name: format!("chg_{i:02}.bin"),
                mime_type: "application/octet-stream".into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-02T01:00:00.000Z".into(),
                data: vec![9],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            };
            g.files.insert(fid.clone(), mf.clone());
            items.push(MockChangeItem {
                file_id: fid,
                removed: false,
                file: Some(mf),
            });
        }
        g.start_page_token = "tok-ov-rebuilt".into();
        g.changes_by_token.insert(
            "tok-ov-0".into(),
            MockChangePage {
                items,
                next_page_token: None,
                new_start_page_token: Some("tok-ov-delta".into()),
            },
        );
    }

    let rep = full_backend.sync_changes().await.unwrap();
    assert!(
        rep.bootstrapped,
        "exceeding sync_changes_mem_cap must switch to streaming shadow-generation rebuild"
    );
    assert_eq!(rep.new_start_page_token.as_deref(), Some("tok-ov-rebuilt"));
    assert_eq!(
        actor
            .list_all_nodes(&full_backend.scope())
            .await
            .unwrap()
            .len(),
        50
    );
}

#[tokio::test]
async fn phase1_transfer_engine_cancels_contended_locked_list_with_options_immediately() {
    use rship_core::buffer::BufferPool;
    use rship_core::clock::SystemClock;
    use rship_core::engine::{CancelFlag, EngineConfig, TransferEngine};
    use rship_core::state::{DeltaChangeBatch, DeltaScope, JobMode};
    use rship_state::SqliteSyncIndex;

    let srv = MockGdriveServer::start().await;
    srv.state.lock().unwrap().start_page_token = "tok-cancel-0".into();

    let tmp = tempfile::TempDir::new().unwrap();
    let holder_actor = Arc::new(StateActor::open(tmp.path()).unwrap());
    let actor = Arc::new(StateActor::open(tmp.path()).unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let locker: Arc<dyn ScopeLocker> = actor.clone();
    let mut cfg = srv.config("gd-cancel").with_skip_gdocs(true);
    cfg.use_changes_feed = true;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let src: Arc<dyn StorageBackend> = Arc::new(GdriveBackend::new(
        cfg,
        transport,
        auth,
        Some(inv),
        Some(locker),
        None,
    ));

    // Seed a persisted change token so `list_with_options` enters `catch_up` and waits on the
    // cross-process `"sync"` lock held by an independent `StateActor` (`holder_actor`).
    let scope = DeltaScope::new("gd-cancel", "alice@example.com", "root", "root");
    holder_actor
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                new_start_page_token: Some("tok-cancel-0".into()),
                updated_at: 100,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let _held_lock = holder_actor
        .acquire_scope_lock(&scope, "sync")
        .await
        .unwrap()
        .expect("disk StateActor must return a held scope lock");

    let dst_dir = tempfile::TempDir::new().unwrap();
    let dst: Arc<dyn StorageBackend> =
        Arc::new(rship_backends::local::LocalBackend::new("dst-local", dst_dir.path()).unwrap());

    let cancel = CancelFlag::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        cancel_trigger.cancel();
    });

    let engine = TransferEngine::new(
        src,
        dst,
        actor.clone(),
        BufferPool::new(2 * 1024 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        cancel,
    );
    let idx = Arc::new(SqliteSyncIndex::open_in_memory().unwrap());
    let engine_cfg = EngineConfig::new("job-cancel-lock", JobMode::Sync, "gd-cancel:", "dst:");

    let started = std::time::Instant::now();
    let res = engine.run(&engine_cfg, idx).await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "cancellation during contended cross-process sync lock wait must complete immediately, took {:?}",
        started.elapsed()
    );
    match res {
        Err(e) => assert_eq!(e.kind, rship_core::ErrorKind::Cancelled),
        Ok(rep) => assert!(
            rep.cancelled,
            "sync interrupted by CancelFlag must report cancelled=true (got {rep:?})"
        ),
    }

    drop(_held_lock);
    holder_actor.shutdown().await.unwrap();
    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase3_p0_point_ops_validate_l1_cursor_before_trusting_renamed_cached_dir_and_stream_pins_gen()
 {
    use rship_core::clock::VirtualClock;
    use std::time::Duration;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-ren-0".into();
        for (id, name, parent, mime, data) in [
            ("rec_dir", "records", "root", FOLDER_MIME, b"".as_slice()),
            ("cur_old", "current", "rec_dir", FOLDER_MIME, b"".as_slice()),
            (
                "old_manifest",
                "manifest.json",
                "cur_old",
                "application/json",
                b"{\"v\":1}".as_slice(),
            ),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: mime.into(),
                    parents: vec![parent.into()],
                    modified_time: "2026-12-01T00:00:00.000Z".into(),
                    data: data.to_vec(),
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let tmp = tempfile::TempDir::new().unwrap();
    let actor = Arc::new(StateActor::open(tmp.path()).unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let make_backend = || {
        let mut cfg = srv.config("gd-p0-ren");
        cfg.use_changes_feed = true;
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
        GdriveBackend::new(
            cfg,
            transport,
            auth,
            Some(inv.clone()),
            Some(actor.clone()),
            Some(clock.clone()),
        )
    };

    // Process 1: warm persistent SQLite L1 inventory with `records/current -> cur_old`.
    let b0 = make_backend();
    b0.bootstrap_inventory().await.unwrap();

    // Advance virtual clock past `l1_validation_ttl` (60s) so Process 2 re-validates L1.
    clock.advance(Duration::from_secs(61));

    // External Drive UI mutation: rename `records/current` -> `records/2026-12-01` AND
    // create a fresh `records/current` (`cur_new`)!
    {
        let mut g = srv.state.lock().unwrap();
        let renamed_old = {
            let f = g.files.get_mut("cur_old").unwrap();
            f.name = "2026-12-01".into();
            f.clone()
        };
        let cur_new = MockFile {
            id: "cur_new".into(),
            name: "current".into(),
            mime_type: FOLDER_MIME.into(),
            parents: vec!["rec_dir".into()],
            modified_time: "2026-12-02T00:00:00.000Z".into(),
            data: vec![],
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert("cur_new".into(), cur_new.clone());
        g.changes_by_token.insert(
            "tok-ren-0".into(),
            MockChangePage {
                items: vec![
                    MockChangeItem {
                        file_id: "cur_old".into(),
                        removed: false,
                        file: Some(renamed_old),
                    },
                    MockChangeItem {
                        file_id: "cur_new".into(),
                        removed: false,
                        file: Some(cur_new),
                    },
                ],
                next_page_token: None,
                new_start_page_token: Some("tok-ren-1".into()),
            },
        );
    }

    // Process 2 (fresh cold L0, stale TTL on persisted L1): upload `records/current/manifest.json`
    // directly WITHOUT calling `list_with_options` first! Must lazily validate L1 cursor via
    // `changes.list`, discover the rename, and upload into `cur_new` — leaving
    // `records/2026-12-01/manifest.json` untouched!
    let b1 = make_backend();
    let payload = b"{\"v\":2}".to_vec();
    let uploaded = b1
        .put_single_shot(
            &UploadInit {
                op_id: "op-p0-ren".into(),
                dst_path: RelPath::parse("records/current/manifest.json").unwrap(),
                existing_node_id: None,
                pregenerated_id: None,
                total_size: payload.len() as u64,
                src_mtime_ns: 1_700_000_000_000_000_000,
                planned_chunk_size: payload.len() as u64,
                checksums: vec![],
                precondition: DstPrecondition::Absent,
                src_etag: None,
            },
            Box::pin(futures::stream::once(
                async move { Ok(Bytes::from(payload)) },
            )),
        )
        .await
        .expect("upload to newly recreated records/current must succeed");
    assert_eq!(
        uploaded.parent_id.as_ref().map(|p| p.0.as_str()),
        Some("cur_new"),
        "point upload MUST land in new `cur_new`, never silently in renamed archive `cur_old`"
    );

    // Archived file under `records/2026-12-01/manifest.json` MUST remain untouched!
    assert_eq!(
        read_gdrive_bytes(
            &b1,
            &RelPath::parse("records/2026-12-01/manifest.json").unwrap()
        )
        .await,
        b"{\"v\":1}"
    );
    assert_eq!(
        read_gdrive_bytes(
            &b1,
            &RelPath::parse("records/current/manifest.json").unwrap()
        )
        .await,
        b"{\"v\":2}"
    );

    // P1-1 torn-read check: clearing inventory before `stream_cached_entries` fails closed with StateStore error.
    actor.clear_inventory(&b1.scope()).await.unwrap();
    let torn_err = b1
        .stream_cached_entries(&RelPath::root(), &ListOptions::recursive())
        .await
        .err()
        .expect("stream_cached_entries must fail closed when active generation was cleared");
    assert_eq!(torn_err.kind, rship_core::ErrorKind::StateStore);

    actor.shutdown().await.unwrap();
}

// =========================================================================
// Phase 1 Review Fixes (1.11 a–h): Lease bootstrap, catch_up, listing matrix,
// point-op TTL & negative cache, non-rebuilding heal, CAS race, cancellation
// =========================================================================

#[tokio::test]
async fn phase1_a_concurrent_crawl_never_blocks_peer_listing_or_point_op() {
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    let gate = MockListGate::new(Some("dir_sub"), Some("tok-a"));
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-p1a-0".into();
        g.faults.list_gate = Some(gate.clone());
        g.files.insert(
            "dir_sub".into(),
            MockFile {
                id: "dir_sub".into(),
                name: "sub".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "f_sub".into(),
            MockFile {
                id: "f_sub".into(),
                name: "file.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["dir_sub".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: b"inside".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "f_top".into(),
            MockFile {
                id: "f_top".into(),
                name: "top.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: b"top".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let actor_a = Arc::new(StateActor::open(tmp.path()).unwrap());
    let actor_b = Arc::new(StateActor::open(tmp.path()).unwrap());
    let inv_a: Arc<dyn DeltaInventoryStore> = actor_a.clone();
    let inv_b: Arc<dyn DeltaInventoryStore> = actor_b.clone();
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();

    let cfg_a = srv
        .config("gd-p1a")
        .with_metadata_cache(MetadataCacheMode::Auto);
    let cfg_b = srv
        .config("gd-p1a")
        .with_metadata_cache(MetadataCacheMode::Auto);
    let backend_a = GdriveBackend::new(
        cfg_a,
        transport.clone(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok-a")),
        Some(inv_a),
        Some(actor_a.clone()),
        None,
    );
    let backend_b = GdriveBackend::new(
        cfg_b,
        transport,
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok-b")),
        Some(inv_b),
        Some(actor_b.clone()),
        None,
    );

    // A starts a cold `prefer_full_sync` root listing and blocks mid-crawl on `dir_sub`.
    let a_clone = backend_a.clone();
    let handle_a = tokio::spawn(async move {
        let entries: Vec<String> = a_clone
            .list_with_options(
                &RelPath::root(),
                &ListOptions::recursive().with_prefer_full_sync(true),
            )
            .await
            .unwrap()
            .map(|r| r.unwrap().nfc_path.as_str().to_string())
            .collect()
            .await;
        entries
    });
    gate.wait_until_hit().await;

    // While A is blocked mid-crawl, B's `prefer_full_sync` root listing MUST complete
    // promptly by streaming live (BootstrapBegin::Busy -> bootstrap_busy = true), zero waiting!
    let mut b_live: Vec<String> = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        backend_b
            .list_with_options(
                &RelPath::root(),
                &ListOptions::recursive().with_prefer_full_sync(true),
            )
            .await
            .expect("peer listing during active crawl must not fail with lock_busy")
            .map(|r| r.unwrap().nfc_path.as_str().to_string())
            .collect()
            .await
    })
    .await
    .expect("peer listing must not wait on the peer's crawl");
    b_live.sort();
    assert_eq!(b_live, vec!["sub", "sub/file.txt", "top.txt"]);

    // B's point operation (`stat`) also completes promptly without waiting on A.
    let stat_b = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        backend_b.stat(&BackendPath::from_rel(
            RelPath::parse("sub/file.txt").unwrap(),
        )),
    )
    .await
    .expect("peer point op must not wait on the peer's crawl")
    .expect("peer point op during active crawl must not fail with lock_busy")
    .expect("sub/file.txt must be found live");
    assert_eq!(stat_b.node_id.as_ref().map(|n| n.0.as_str()), Some("f_sub"));

    // Release gate -> A finishes crawl and commits snapshot.
    gate.release();
    let mut a_res = handle_a.await.unwrap();
    a_res.sort();
    assert_eq!(a_res, vec!["sub", "sub/file.txt", "top.txt"]);
    assert_eq!(
        actor_a
            .get_change_token(&backend_a.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-p1a-0")
    );

    // B's next listing serves from the committed snapshot after 1 catch-up (ZERO files.list!).
    let lists_before = srv.state.lock().unwrap().counters.list_queries.len();
    let changes_before = srv.state.lock().unwrap().counters.change_params.len();
    let mut b_cached: Vec<String> = backend_b
        .list_with_options(
            &RelPath::root(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    b_cached.sort();
    assert_eq!(b_cached, vec!["sub", "sub/file.txt", "top.txt"]);
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(
            g.counters.list_queries.len(),
            lists_before,
            "after A commits, B's listing must serve from snapshot with zero files.list calls"
        );
        assert_eq!(
            g.counters.change_params.len(),
            changes_before + 1,
            "B should issue 1 incremental changes.list catch-up before reading snapshot"
        );
    }

    actor_a.shutdown().await.unwrap();
    actor_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_b_ls_with_expired_token_streams_live_and_never_rebuilds() {
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-expired".into();
        for (id, name, parent, mime, data) in [
            ("dir_a", "dir_a", "root", FOLDER_MIME, b"".as_slice()),
            ("dir_b", "dir_b", "root", FOLDER_MIME, b"".as_slice()),
            ("fa", "a.txt", "dir_a", "text/plain", b"aaa".as_slice()),
            ("fb", "b.txt", "dir_b", "text/plain", b"bbb".as_slice()),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: mime.into(),
                    parents: vec![parent.into()],
                    modified_time: "2026-12-03T00:00:00.000Z".into(),
                    data: data.to_vec(),
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let cfg = srv
        .config("gd-p1b")
        .with_metadata_cache(MetadataCacheMode::Auto);
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    // Seed warm snapshot with token `tok-expired`.
    backend.bootstrap_inventory().await.unwrap();
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-expired")
    );

    // Expire token (410 Gone on `changes.list`), and construct fresh backend (cold L0).
    srv.fault_injector().push(
        "changes.list",
        InjectedFault::json_error(
            StatusCode::GONE,
            json!({ "error": { "code": 410, "message": "Token expired" } }).to_string(),
        ),
    );
    srv.state.lock().unwrap().start_page_token = "tok-new-unused".into();
    let list_before = srv.state.lock().unwrap().counters.list_queries.len();
    let spt_before = srv.state.lock().unwrap().counters.start_page_token_calls;

    let backend2 = GdriveBackend::new(
        srv.config("gd-p1b")
            .with_metadata_cache(MetadataCacheMode::Auto),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(actor.clone() as Arc<dyn DeltaInventoryStore>),
        Some(actor.clone() as Arc<dyn ScopeLocker>),
        None,
    );

    // `ls` (`prefer_full_sync = false`) on `dir_a` MUST stream live and NEVER rebuild!
    let entries: Vec<String> = backend2
        .list_with_options(&RelPath::parse("dir_a").unwrap(), &ListOptions::shallow())
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    assert_eq!(entries, vec!["dir_a/a.txt"]);

    {
        let g = srv.state.lock().unwrap();
        let new_queries = &g.counters.list_queries[list_before..];
        assert_eq!(
            new_queries.len(),
            2,
            "live shallow ls of dir_a must make exactly 2 files.list calls (find dir_a + list dir_a), got: {new_queries:?}"
        );
        assert!(
            new_queries
                .iter()
                .all(|q| !q.contains("'dir_b' in parents")),
            "ls with expired token must never crawl unrelated dir_b: {new_queries:?}"
        );
        assert_eq!(
            g.counters.start_page_token_calls, spt_before,
            "ls with expired token must never call getStartPageToken to rebuild"
        );
    }
    assert_eq!(
        actor
            .get_change_token(&backend2.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-expired"),
        "expired token must remain unchanged when ls streams live"
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_c_auto_prefix_depth_policy_deep_streams_live_shallow_bootstraps() {
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-p1c-0".into();
        for (id, name, parent, mime, data) in [
            ("d_a", "a", "root", FOLDER_MIME, b"".as_slice()),
            ("d_b", "b", "d_a", FOLDER_MIME, b"".as_slice()),
            ("d_c", "c", "d_b", FOLDER_MIME, b"".as_slice()),
            ("f_leaf", "leaf.txt", "d_c", "text/plain", b"hi".as_slice()),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: mime.into(),
                    parents: vec![parent.into()],
                    modified_time: "2026-12-03T00:00:00.000Z".into(),
                    data: data.to_vec(),
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));

    let backend_d3 = GdriveBackend::new(
        srv.config("gd-p1c-d3")
            .with_metadata_cache(MetadataCacheMode::Auto),
        transport.clone(),
        auth.clone(),
        Some(inv.clone()),
        None,
        None,
    );

    // 1. Depth 3 (`a/b/c`) + prefer_full_sync + no token -> live, ZERO change-feed calls!
    let d3_entries: Vec<String> = backend_d3
        .list_with_options(
            &RelPath::parse("a/b/c").unwrap(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    assert_eq!(d3_entries, vec!["a/b/c/leaf.txt"]);
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(
            g.counters.start_page_token_calls, 0,
            "depth-3 cold sync in Auto must make zero getStartPageToken calls"
        );
        assert_eq!(
            g.counters.change_params.len(),
            0,
            "depth-3 cold sync in Auto must make zero changes.list calls"
        );
    }
    assert_eq!(
        actor.get_change_token(&backend_d3.scope()).await.unwrap(),
        None
    );

    // 2. Depth 1 (`a`) + prefer_full_sync + no token -> bootstraps!
    let mut d1_entries: Vec<String> = backend_d3
        .list_with_options(
            &RelPath::parse("a").unwrap(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    d1_entries.sort();
    assert_eq!(d1_entries, vec!["a/b", "a/b/c", "a/b/c/leaf.txt"]);
    assert_eq!(srv.state.lock().unwrap().counters.start_page_token_calls, 1);
    assert_eq!(
        actor
            .get_change_token(&backend_d3.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-p1c-0")
    );

    // 3. Depth 0 (root) on fresh scope + prefer_full_sync + no token -> bootstraps!
    let backend_d0 = GdriveBackend::new(
        srv.config("gd-p1c-d0")
            .with_metadata_cache(MetadataCacheMode::Auto),
        transport,
        auth,
        Some(inv),
        None,
        None,
    );
    let mut d0_entries: Vec<String> = backend_d0
        .list_with_options(
            &RelPath::root(),
            &ListOptions::recursive().with_prefer_full_sync(true),
        )
        .await
        .unwrap()
        .map(|r| r.unwrap().nfc_path.as_str().to_string())
        .collect()
        .await;
    d0_entries.sort();
    assert_eq!(d0_entries, vec!["a", "a/b", "a/b/c", "a/b/c/leaf.txt"]);
    assert_eq!(srv.state.lock().unwrap().counters.start_page_token_calls, 2);
    assert_eq!(
        actor
            .get_change_token(&backend_d0.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-p1c-0")
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_d_point_op_stale_validated_at_oversized_backlog_backs_off_30s() {
    use rship_core::clock::VirtualClock;
    use rship_core::state::MetadataCacheMode;
    use std::time::Duration;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-p1d-0".into();
        g.files.insert(
            "rec_dir".into(),
            MockFile {
                id: "rec_dir".into(),
                name: "records".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "f_live".into(),
            MockFile {
                id: "f_live".into(),
                name: "live.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["rec_dir".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: b"live".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        // Build a 12-page change backlog (> MAX_POINT_OP_CHANGE_PAGES = 10).
        for p in 0..12usize {
            let cur = if p == 0 {
                "tok-p1d-0".to_string()
            } else {
                format!("tok-p1d-page-{p}")
            };
            let next = if p + 1 < 12 {
                Some(format!("tok-p1d-page-{}", p + 1))
            } else {
                None
            };
            let final_tok = if p + 1 == 12 {
                Some("tok-p1d-end".to_string())
            } else {
                None
            };
            g.changes_by_token.insert(
                cur,
                MockChangePage {
                    items: vec![],
                    next_page_token: next,
                    new_start_page_token: final_tok,
                },
            );
        }
    }

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let cfg = srv
        .config("gd-p1d")
        .with_metadata_cache(MetadataCacheMode::Auto);
    let backend = GdriveBackend::new(
        cfg,
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(inv),
        None,
        Some(clock.clone()),
    );
    backend.bootstrap_inventory().await.unwrap();

    // Advance past 60s TTL so `validated_at` is stale.
    clock.advance(Duration::from_secs(65));

    // First point op hits >10-page backlog -> returns live result and sets 30s negative cache.
    let first = backend
        .stat(&BackendPath::from_rel(
            RelPath::parse("records/live.txt").unwrap(),
        ))
        .await
        .unwrap()
        .expect("live fallback must find records/live.txt");
    assert_eq!(first.node_id.as_ref().map(|n| n.0.as_str()), Some("f_live"));
    let changes_after_first = srv.state.lock().unwrap().counters.change_params.len();
    assert!(
        (1..=10).contains(&changes_after_first),
        "point op must stop at MAX_POINT_OP_CHANGE_PAGES=10, got {changes_after_first}"
    );

    // Second point op within 30s MUST make ZERO `changes.list` calls!
    clock.advance(Duration::from_secs(10));
    let second = backend
        .stat(&BackendPath::from_rel(
            RelPath::parse("records/live.txt").unwrap(),
        ))
        .await
        .unwrap()
        .expect("second point op must still resolve live");
    assert_eq!(
        second.node_id.as_ref().map(|n| n.0.as_str()),
        Some("f_live")
    );
    assert_eq!(
        srv.state.lock().unwrap().counters.change_params.len(),
        changes_after_first,
        "second point op within 30s negative-cache window must make ZERO changes.list calls"
    );

    // After 30s backoff expires, next point op retries `changes.list` cleanly.
    srv.state.lock().unwrap().changes_by_token.insert(
        "tok-p1d-0".into(),
        MockChangePage {
            items: vec![],
            next_page_token: None,
            new_start_page_token: Some("tok-p1d-short".into()),
        },
    );
    clock.advance(Duration::from_secs(25));
    let third = backend
        .stat(&BackendPath::from_rel(
            RelPath::parse("records/live.txt").unwrap(),
        ))
        .await
        .unwrap()
        .expect("third point op must succeed");
    assert_eq!(third.node_id.as_ref().map(|n| n.0.as_str()), Some("f_live"));
    assert_eq!(
        srv.state.lock().unwrap().counters.change_params.len(),
        changes_after_first + 1
    );
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-p1d-short")
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_e_point_op_fresh_validated_at_makes_zero_changes_calls_and_takes_no_lock() {
    use rship_core::clock::VirtualClock;
    use rship_core::state::MetadataCacheMode;
    use std::time::Duration;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-p1e-0".into();
        g.files.insert(
            "rec_dir".into(),
            MockFile {
                id: "rec_dir".into(),
                name: "records".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "f_doc".into(),
            MockFile {
                id: "f_doc".into(),
                name: "doc.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["rec_dir".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: b"hello".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let actor_a = Arc::new(StateActor::open(tmp.path()).unwrap());
    let actor_b = Arc::new(StateActor::open(tmp.path()).unwrap());
    let lock_holder = Arc::new(StateActor::open(tmp.path()).unwrap());
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));

    let backend_a = GdriveBackend::new(
        srv.config("gd-p1e")
            .with_metadata_cache(MetadataCacheMode::Auto),
        transport.clone(),
        auth.clone(),
        Some(actor_a.clone() as Arc<dyn DeltaInventoryStore>),
        Some(actor_a.clone() as Arc<dyn ScopeLocker>),
        Some(clock.clone()),
    );
    backend_a.bootstrap_inventory().await.unwrap();

    // Hold the cross-process `"sync"` lock externally on a third StateActor.
    let _held_sync = lock_holder
        .acquire_scope_lock(&backend_a.scope(), "sync")
        .await
        .unwrap()
        .expect("disk actor must hold cross-process sync lock");

    // Advance 30s (within 60s l1_validation_ttl).
    clock.advance(Duration::from_secs(30));

    let lists_before = srv.state.lock().unwrap().counters.list_queries.len();
    let changes_before = srv.state.lock().unwrap().counters.change_params.len();

    // Fresh backend B (cold L0, independent StateActor): point op trusts fresh validated_at
    // with ZERO changes.list calls, ZERO lock waits, and L1 hit for `records`!
    let backend_b = GdriveBackend::new(
        srv.config("gd-p1e")
            .with_metadata_cache(MetadataCacheMode::Auto),
        transport,
        auth,
        Some(actor_b.clone() as Arc<dyn DeltaInventoryStore>),
        Some(actor_b.clone() as Arc<dyn ScopeLocker>),
        Some(clock),
    );
    let found = tokio::time::timeout(
        Duration::from_secs(10),
        backend_b.stat(&BackendPath::from_rel(
            RelPath::parse("records/doc.txt").unwrap(),
        )),
    )
    .await
    .expect("point op with fresh validated_at must not wait on the peer's sync lock")
    .unwrap()
    .expect("doc.txt must be found");
    assert_eq!(found.node_id.as_ref().map(|n| n.0.as_str()), Some("f_doc"));

    {
        let g = srv.state.lock().unwrap();
        assert_eq!(
            g.counters.change_params.len(),
            changes_before,
            "fresh validated_at must make ZERO changes.list calls"
        );
        let new_queries = &g.counters.list_queries[lists_before..];
        assert_eq!(
            new_queries.len(),
            1,
            "L1 must satisfy `records` so only leaf `doc.txt` is queried remotely, got: {new_queries:?}"
        );
        assert!(new_queries[0].contains("'rec_dir' in parents"));
    }

    drop(_held_sync);
    lock_holder.shutdown().await.unwrap();
    actor_a.shutdown().await.unwrap();
    actor_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_f_healing_with_expired_token_never_bootstraps() {
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.faults.enforce_parent_exists = true;
        g.start_page_token = "tok-heal-expired".into();
        for (id, name, parent, mime) in [
            ("rec_old", "records", "root", FOLDER_MIME),
            ("dir_archive", "archive", "root", FOLDER_MIME),
            (
                "f_huge",
                "huge.bin",
                "dir_archive",
                "application/octet-stream",
            ),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: mime.into(),
                    parents: vec![parent.into()],
                    modified_time: "2026-12-03T00:00:00.000Z".into(),
                    data: if mime == FOLDER_MIME {
                        vec![]
                    } else {
                        b"huge".to_vec()
                    },
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let cfg = srv
        .config("gd-p1f")
        .with_metadata_cache(MetadataCacheMode::Auto);
    let backend = GdriveBackend::new(
        cfg,
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(inv),
        None,
        None,
    );
    backend.bootstrap_inventory().await.unwrap();

    // Delete `rec_old` remotely and make `changes.list` return 410 Gone (expired token).
    srv.state.lock().unwrap().files.remove("rec_old");
    srv.state.lock().unwrap().start_page_token = "tok-must-not-rebuild".into();
    srv.fault_injector().push(
        "changes.list",
        InjectedFault::json_error(
            StatusCode::GONE,
            json!({ "error": { "code": 410, "message": "Token expired" } }).to_string(),
        ),
    );
    let spt_before = srv.state.lock().unwrap().counters.start_page_token_calls;
    let lists_before = srv.state.lock().unwrap().counters.list_queries.len();

    // `mkdir("records/sub")` hits 404 on cached `rec_old`, heals via Step 2 `files.get`
    // (NOT bootstrap!), and recreates `records/sub`.
    backend
        .mkdir(&RelPath::parse("records/sub").unwrap())
        .await
        .expect("healing with expired token must succeed via files.get fallback");

    {
        let g = srv.state.lock().unwrap();
        assert_eq!(
            g.counters.start_page_token_calls, spt_before,
            "healing path with expired token MUST NEVER call getStartPageToken / bootstrap"
        );
        let new_queries = &g.counters.list_queries[lists_before..];
        assert!(
            new_queries
                .iter()
                .all(|q| !q.contains("'dir_archive' in parents")),
            "healing path must never crawl unrelated archive subtree: {new_queries:?}"
        );
    }
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-heal-expired"),
        "healing path must not overwrite expired token with a rebuild"
    );
    assert!(
        actor
            .get_node(&backend.scope(), "rec_old")
            .await
            .unwrap()
            .is_none(),
        "stale deleted rec_old must be evicted from L1 by Step 2 files.get probe"
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_g_concurrent_catch_ups_race_cleanly_without_err_or_token_rewind() {
    use rship_core::clock::VirtualClock;
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    let gate_a = MockListGate::new(None, Some("tok-a"));
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-race-0".into();
        let f1 = MockFile {
            id: "f_race_1".into(),
            name: "r1.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["root".into()],
            modified_time: "2026-12-03T00:00:00.000Z".into(),
            data: b"1".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        let f2 = MockFile {
            id: "f_race_2".into(),
            name: "r2.txt".into(),
            mime_type: "text/plain".into(),
            parents: vec!["root".into()],
            modified_time: "2026-12-03T00:00:00.000Z".into(),
            data: b"2".to_vec(),
            trashed: false,
            shortcut_target: None,
            app_properties: HashMap::new(),
        };
        g.files.insert(f1.id.clone(), f1.clone());
        g.files.insert(f2.id.clone(), f2.clone());
        g.changes_by_token.insert(
            "tok-race-0".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: f1.id.clone(),
                    removed: false,
                    file: Some(f1),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-race-1".into()),
            },
        );
        g.changes_by_token.insert(
            "tok-race-1".into(),
            MockChangePage {
                items: vec![MockChangeItem {
                    file_id: f2.id.clone(),
                    removed: false,
                    file: Some(f2),
                }],
                next_page_token: None,
                new_start_page_token: Some("tok-race-2".into()),
            },
        );
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let vclock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let actor_a = Arc::new(StateActor::open(tmp.path()).unwrap());
    let actor_b = Arc::new(StateActor::open(tmp.path()).unwrap());
    let lock_holder = Arc::new(StateActor::open(tmp.path()).unwrap());
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();

    let backend_a = GdriveBackend::new(
        srv.config("gd-p1g")
            .with_metadata_cache(MetadataCacheMode::Auto),
        transport.clone(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok-a")),
        Some(actor_a.clone() as Arc<dyn DeltaInventoryStore>),
        Some(actor_a.clone() as Arc<dyn ScopeLocker>),
        Some(vclock.clone()),
    );
    let backend_b = GdriveBackend::new(
        srv.config("gd-p1g")
            .with_metadata_cache(MetadataCacheMode::Auto),
        transport,
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok-b")),
        Some(actor_b.clone() as Arc<dyn DeltaInventoryStore>),
        Some(actor_b.clone() as Arc<dyn ScopeLocker>),
        Some(vclock),
    );
    backend_a.bootstrap_inventory().await.unwrap();

    // Hold `"sync"` lock externally on `lock_holder` so BOTH A and B exhaust the 2s coalescing
    // budget (instantly via VirtualClock::new_instant_sleep) and race directly on token CAS!
    let _held = lock_holder
        .acquire_scope_lock(&backend_a.scope(), "sync")
        .await
        .unwrap()
        .expect("disk actor must hold cross-process sync lock");

    // Gate A's `changes.list` so A fetches `tok-race-0` and pauses before CAS commit, while B
    // runs ahead and commits `tok-race-1` -> `tok-race-2`!
    srv.state.lock().unwrap().faults.changes_gate = Some(gate_a.clone());

    let a_task = {
        let ba = backend_a.clone();
        tokio::spawn(async move { ba.sync_changes().await })
    };
    gate_a.wait_until_hit().await;

    // B catches up from `tok-race-0` -> `tok-race-1`, then `tok-race-1` -> `tok-race-2`.
    tokio::time::timeout(std::time::Duration::from_secs(10), backend_b.sync_changes())
        .await
        .expect("peer catch-up must not wait indefinitely on contended sync lock")
        .expect("backend B catch-up must succeed without Err");
    assert_eq!(
        actor_b
            .get_change_token(&backend_b.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-race-1")
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), backend_b.sync_changes())
        .await
        .expect("peer second catch-up must not wait indefinitely on contended sync lock")
        .expect("backend B second catch-up must succeed");
    assert_eq!(
        actor_b
            .get_change_token(&backend_b.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-race-2")
    );

    // Release A: A's stale CAS (expected `tok-race-0`) MUST NOT rewind to `tok-race-1`;
    // A retries from `tok-race-2` and succeeds with Ok!
    gate_a.release();
    a_task
        .await
        .unwrap()
        .expect("backend A racing catch-up must retry CAS cleanly and return Ok");

    assert_eq!(
        actor_a
            .get_change_token(&backend_a.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-race-2"),
        "token must never rewind after racing catch-ups"
    );
    assert!(
        actor_a
            .get_node(&backend_a.scope(), "f_race_1")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        actor_a
            .get_node(&backend_a.scope(), "f_race_2")
            .await
            .unwrap()
            .is_some()
    );

    drop(_held);
    lock_holder.shutdown().await.unwrap();
    actor_a.shutdown().await.unwrap();
    actor_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_h_dropped_bootstrap_leaves_active_snapshot_intact_and_reclaims_after_expiry() {
    use rship_core::clock::{Clock, VirtualClock};
    use rship_core::state::{BOOTSTRAP_LEASE_TTL_SECS, MetadataCacheMode};
    use std::time::Duration;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-v1".into();
        for (id, name, parent, mime, data) in [
            ("d_sub", "sub", "root", FOLDER_MIME, b"".as_slice()),
            ("f_v1", "v1.txt", "root", "text/plain", b"v1".as_slice()),
            ("f_in", "in.txt", "d_sub", "text/plain", b"in".as_slice()),
        ] {
            g.files.insert(
                id.into(),
                MockFile {
                    id: id.into(),
                    name: name.into(),
                    mime_type: mime.into(),
                    parents: vec![parent.into()],
                    modified_time: "2026-12-03T00:00:00.000Z".into(),
                    data: data.to_vec(),
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
        }
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let actor = Arc::new(StateActor::open(tmp.path()).unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let backend = GdriveBackend::new(
        srv.config("gd-p1h")
            .with_metadata_cache(MetadataCacheMode::Full),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(inv),
        Some(actor.clone()),
        Some(clock.clone()),
    );

    // 1. Commit valid active snapshot (gen 1, tok-v1).
    let rep1 = backend.bootstrap_inventory().await.unwrap();
    assert!(rep1.bootstrapped && !rep1.bootstrap_busy);
    assert_eq!(
        actor.get_active_generation(&backend.scope()).await.unwrap(),
        Some(1)
    );

    // 2. Add `v2.txt` remotely and gate `d_sub` so gen 2 flushes `root`'s staging rows
    //    into SQLite and then pauses mid-crawl.
    let gate = MockListGate::new(Some("d_sub"), None);
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-v2".into();
        g.faults.list_gate = Some(gate.clone());
        g.files.insert(
            "f_v2".into(),
            MockFile {
                id: "f_v2".into(),
                name: "v2.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-03T01:00:00.000Z".into(),
                data: b"v2".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let cancelled_handle = {
        let b = backend.clone();
        tokio::spawn(async move { b.bootstrap_inventory().await })
    };
    gate.wait_until_hit().await;

    // Drop/cancel the in-flight bootstrap mid-crawl!
    cancelled_handle.abort();
    let _ = cancelled_handle.await;

    // Active snapshot (gen 1) MUST remain 100% intact!
    assert_eq!(
        actor.get_active_generation(&backend.scope()).await.unwrap(),
        Some(1)
    );
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-v1")
    );
    assert!(
        actor
            .get_node(&backend.scope(), "f_v2")
            .await
            .unwrap()
            .is_none(),
        "dropped bootstrap must leave active gen 1 untouched"
    );

    // While gen 2's lease is still live, another bootstrap immediately sees bootstrap_busy = true.
    let busy_rep = tokio::time::timeout(Duration::from_secs(10), backend.bootstrap_inventory())
        .await
        .expect("contended bootstrap must not wait on the peer's lease")
        .unwrap();
    assert!(
        busy_rep.bootstrap_busy,
        "dropped bootstrap leaves an expiring lease until TTL elapses"
    );

    // 3. Advance VirtualClock past BOOTSTRAP_LEASE_TTL_SECS (121s), release gate, and verify
    //    the next bootstrap takes over (gen 3), commits cleanly, and reclaims gen 1 + dead gen 2!
    clock.advance(Duration::from_secs((BOOTSTRAP_LEASE_TTL_SECS + 1) as u64));
    gate.release();

    let rep3 = backend.bootstrap_inventory().await.unwrap();
    assert!(rep3.bootstrapped && !rep3.bootstrap_busy);
    assert_eq!(
        actor.get_active_generation(&backend.scope()).await.unwrap(),
        Some(3)
    );
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-v2")
    );
    assert!(
        actor
            .get_node(&backend.scope(), "f_v2")
            .await
            .unwrap()
            .is_some()
    );
    // Commit already pruned dead gens 1 and 2, so an explicit prune now finds 0 remaining rows.
    assert_eq!(
        actor
            .prune_inactive_generations(&backend.scope(), clock.now_unix_secs())
            .await
            .unwrap(),
        0,
        "commit_bootstrap must have reclaimed gen 1 and abandoned gen 2 rows after lease expiry"
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_mkdir_lock_timeout_names_gdrive_folder_creation_resource() {
    use rship_core::clock::VirtualClock;
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    let tmp = tempfile::TempDir::new().unwrap();
    let vclock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let holder = Arc::new(StateActor::open(tmp.path()).unwrap());
    let waiter = Arc::new(
        StateActor::open(tmp.path())
            .unwrap()
            .with_clock(vclock.clone()),
    );
    let backend = GdriveBackend::new(
        srv.config("gd-mkdir-lock")
            .with_metadata_cache(MetadataCacheMode::Auto),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(waiter.clone() as Arc<dyn DeltaInventoryStore>),
        Some(waiter.clone() as Arc<dyn ScopeLocker>),
        Some(vclock),
    );

    // The holder lists no documents, so its inventory scope differs, but not its folder lock.
    let other = srv.configured(srv.config("gd-mkdir-lock").with_skip_gdocs(true));
    let scope = rship_core::state::DeltaScope {
        principal: backend.scope().principal,
        ..other.scope()
    };
    assert_ne!(scope, backend.scope());
    let _held = holder
        .acquire_scope_lock(&scope, "mkdir:records/2026")
        .await
        .unwrap()
        .expect("holder must acquire cross-process mkdir prefix lock");

    let err = backend
        .mkdir(&RelPath::parse("records/2026").unwrap())
        .await
        .expect_err("contended mkdir prefix lock must time out with LockBusy");
    assert_eq!(err.kind, rship_core::ErrorKind::LockBusy);
    assert_eq!(
        err.message(),
        "timed out after 300s waiting for the Google Drive folder-creation lock for `records/2026` held by another rship process"
    );

    drop(_held);
    holder.shutdown().await.unwrap();
    waiter.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase2_sparse_mode_parallel_uploads_across_file_scope_lockers_create_single_folder() {
    use rship_core::state::MetadataCacheMode;
    use rship_state::FileScopeLocker;

    let srv = MockGdriveServer::start().await;
    // Pause the first backend's initial lookup of `records` inside `root` just long enough
    // for the second backend to start concurrently, ensuring genuine contention on mkdir!
    // Even without a gate, parallel `tokio::join!` with two independent `FileScopeLocker`s
    // exercises cross-process OS lock serialization; adding a 20ms artificial folder-list
    // delay on `MockListGate` would stall if we didn't release it, so we run a multi-round
    // parallel barrier across 2 distinct process lockers + gate on the 1st lookup of `root`
    // for `tok-a` while `tok-b` tries to create the exact same folder path concurrently!
    let gate_a = MockListGate::new(Some("root"), Some("tok-a"));
    srv.state.lock().unwrap().faults.list_gate = Some(gate_a.clone());

    let state_dir = tempfile::TempDir::new().unwrap();
    let locker_a: Arc<dyn ScopeLocker> = Arc::new(FileScopeLocker::new(state_dir.path()));
    let locker_b: Arc<dyn ScopeLocker> = Arc::new(FileScopeLocker::new(state_dir.path()));

    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let backend_a = GdriveBackend::new(
        srv.config("gd-sparse-mkdir")
            .with_metadata_cache(MetadataCacheMode::Sparse),
        transport.clone(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok-a")),
        None,
        Some(locker_a),
        None,
    );
    let backend_b = GdriveBackend::new(
        srv.config("gd-sparse-mkdir")
            .with_metadata_cache(MetadataCacheMode::Sparse),
        transport,
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok-b")),
        None,
        Some(locker_b),
        None,
    );

    let upload_one = |b: GdriveBackend,
                      op_id: &'static str,
                      path: &'static str,
                      body: &'static [u8]| async move {
        let init = UploadInit {
            op_id: op_id.into(),
            dst_path: RelPath::parse(path).unwrap(),
            existing_node_id: None,
            pregenerated_id: None,
            total_size: body.len() as u64,
            src_mtime_ns: 1_700_000_000_000_000_000,
            planned_chunk_size: 256 * 1024,
            checksums: vec![],
            precondition: DstPrecondition::Any,
            src_etag: None,
        };
        let stream: ByteStream = Box::pin(futures::stream::once(async move {
            Ok(Bytes::from_static(body))
        }));
        b.put_single_shot(&init, stream).await.unwrap()
    };

    // Start A's upload into brand-new `records/2026-12-03/a.bin` -> A acquires the cross-process
    // FileScopeLocker for `records` and hits `gate_a` on `files.list('root')`.
    let handle_a = tokio::spawn(upload_one(
        backend_a.clone(),
        "op-sparse-a",
        "records/2026-12-03/a.bin",
        b"payload-a",
    ));
    gate_a.wait_until_hit().await;

    // Now start B's upload into the EXACT SAME brand-new folder `records/2026-12-03/b.bin`
    // while A is mid-lookup/create. Because both Sparse backends share `<state_dir>/locks/`
    // via independent `FileScopeLocker`s, B serializes on `records`, sees A's newly created
    // folder once A releases the lock, and NEVER creates a duplicate folder!
    let handle_b = tokio::spawn(upload_one(
        backend_b.clone(),
        "op-sparse-b",
        "records/2026-12-03/b.bin",
        b"payload-b",
    ));

    // Give B a moment to contend on the OS lock, then release A's gate.
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    gate_a.release();

    let (entry_a, entry_b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        (handle_a.await.unwrap(), handle_b.await.unwrap())
    })
    .await
    .expect("parallel sparse uploads must complete promptly");

    assert_eq!(entry_a.nfc_path.as_str(), "records/2026-12-03/a.bin");
    assert_eq!(entry_b.nfc_path.as_str(), "records/2026-12-03/b.bin");

    // Verify zero duplicate folders created: exactly ONE `records` + ONE `2026-12-03` = 2!
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(
            g.counters.folder_creates, 2,
            "two parallel Sparse uploads into records/2026-12-03 must create exactly 2 folders total (no duplicates), got {}",
            g.counters.folder_creates
        );
        let rec_folders: Vec<_> = g
            .files
            .values()
            .filter(|f| f.mime_type == FOLDER_MIME && f.name == "records")
            .collect();
        let day_folders: Vec<_> = g
            .files
            .values()
            .filter(|f| f.mime_type == FOLDER_MIME && f.name == "2026-12-03")
            .collect();
        assert_eq!(
            rec_folders.len(),
            1,
            "must have exactly one `records` folder"
        );
        assert_eq!(
            day_folders.len(),
            1,
            "must have exactly one `2026-12-03` folder"
        );
    }

    // Verify FileScopeLocker created `<state_dir>/locks/` without touching SQLite!
    assert!(state_dir.path().join("locks").is_dir());
    assert!(!state_dir.path().join("journal.db").exists());
    assert!(!state_dir.path().join("inventory").exists());
}

#[tokio::test]
async fn phase3_r9_pinned_generation_lookups_and_prefix_walk_fail_closed() {
    use async_trait::async_trait;
    use rship_backends::gdrive::{GdriveConfig, InMemoryGdriveStore};
    use rship_core::state::{
        BootstrapBegin, BootstrapChunkResult, BootstrapSession, DeltaChangeBatch,
        DeltaCommitOutcome, DeltaNodeRecord, DeltaScope, InventoryLockGuard, MetadataCacheMode,
        ValidationState,
    };
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. Verify pinned-generation lookups on BOTH StateActor and InMemoryGdriveStore.
    let tmp = tempfile::TempDir::new().unwrap();
    let actor = Arc::new(rship_state::StateActor::open(tmp.path()).unwrap());
    let mem = Arc::new(InMemoryGdriveStore::new());
    let scope = DeltaScope::new("gd-r9", "alice@example.com", "root", "root");

    for (label, store) in [
        ("StateActor", actor.clone() as Arc<dyn DeltaInventoryStore>),
        (
            "InMemoryGdriveStore",
            mem.clone() as Arc<dyn DeltaInventoryStore>,
        ),
    ] {
        store
            .apply_change_batch(
                &scope,
                DeltaChangeBatch {
                    upserts: vec![
                        DeltaNodeRecord {
                            file_id: "dir-1".into(),
                            parent_id: Some("root".into()),
                            raw_name: "nested".into(),
                            nfc_name: "nested".into(),
                            kind: EntryKind::Directory,
                            size: 0,
                            mtime_ns: 1,
                            md5: None,
                            trashed: false,
                            generation: 1,
                            updated_at: 100,
                        },
                        DeltaNodeRecord {
                            file_id: "file-1".into(),
                            parent_id: Some("dir-1".into()),
                            raw_name: "data.bin".into(),
                            nfc_name: "data.bin".into(),
                            kind: EntryKind::File,
                            size: 42,
                            mtime_ns: 1,
                            md5: None,
                            trashed: false,
                            generation: 1,
                            updated_at: 100,
                        },
                    ],
                    new_start_page_token: Some("tok-1".into()),
                    validated_at: Some(100),
                    updated_at: 100,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let gen1 = store
            .get_active_generation(&scope)
            .await
            .unwrap()
            .expect("active generation must exist");

        let kids = store
            .find_children_by_name_at_generation(&scope, gen1, "root", "nested")
            .await
            .unwrap()
            .expect("pinned generation must match");
        assert_eq!(kids.len(), 1, "{label}");
        assert_eq!(
            store
                .get_node_at_generation(&scope, gen1, "file-1")
                .await
                .unwrap()
                .expect("pinned generation must match")
                .expect("file-1 must exist")
                .size,
            42,
            "{label}"
        );
        assert!(
            store
                .get_node_at_generation(&scope, gen1, "missing-id")
                .await
                .unwrap()
                .expect("pinned generation must match")
                .is_none(),
            "{label}"
        );
        let batch = store
            .get_nodes_batch_at_generation(&scope, gen1, &["file-1".into()])
            .await
            .unwrap()
            .expect("pinned generation must match");
        assert_eq!(batch.len(), 1, "{label}");

        // Wrong generation or deactivated snapshot MUST return `Ok(None)`.
        assert!(
            store
                .find_children_by_name_at_generation(&scope, gen1 + 1, "root", "nested")
                .await
                .unwrap()
                .is_none(),
            "{label}"
        );
        assert!(
            store
                .get_node_at_generation(&scope, gen1 + 1, "file-1")
                .await
                .unwrap()
                .is_none(),
            "{label}"
        );
        assert!(
            store
                .get_nodes_batch_at_generation(&scope, gen1 + 1, &["file-1".into()])
                .await
                .unwrap()
                .is_none(),
            "{label}"
        );

        store.mark_overflowed(&scope, 200).await.unwrap();
        assert!(
            store
                .find_children_by_name_at_generation(&scope, gen1, "root", "nested")
                .await
                .unwrap()
                .is_none(),
            "{label}: mark_overflowed must invalidate find_children_by_name_at_generation"
        );
        assert!(
            store
                .get_node_at_generation(&scope, gen1, "file-1")
                .await
                .unwrap()
                .is_none(),
            "{label}: mark_overflowed must invalidate get_node_at_generation"
        );
        assert!(
            store
                .get_nodes_batch_at_generation(&scope, gen1, &["file-1".into()])
                .await
                .unwrap()
                .is_none(),
            "{label}: mark_overflowed must invalidate get_nodes_batch_at_generation"
        );
    }

    // 2. Store wrapper that deactivates the snapshot right after `get_active_generation`
    //    returns `Some(gen)` (before `find_children_by_name_at_generation` runs):
    //    `stream_cached_entries` MUST return `Err(ErrorKind::StateStore)`, never `Ok(empty)`.
    struct DeactivateAfterPinStore {
        inner: Arc<dyn DeltaInventoryStore>,
        deactivated: AtomicBool,
    }

    #[async_trait]
    impl DeltaInventoryStore for DeactivateAfterPinStore {
        async fn get_change_token(&self, scope: &DeltaScope) -> rship_core::Result<Option<String>> {
            self.inner.get_change_token(scope).await
        }
        async fn apply_change_batch_cas(
            &self,
            scope: &DeltaScope,
            batch: DeltaChangeBatch,
        ) -> rship_core::Result<DeltaCommitOutcome> {
            self.inner.apply_change_batch_cas(scope, batch).await
        }
        async fn get_node(
            &self,
            scope: &DeltaScope,
            file_id: &str,
        ) -> rship_core::Result<Option<DeltaNodeRecord>> {
            self.inner.get_node(scope, file_id).await
        }
        async fn get_nodes_batch(
            &self,
            scope: &DeltaScope,
            file_ids: &[String],
        ) -> rship_core::Result<HashMap<String, DeltaNodeRecord>> {
            self.inner.get_nodes_batch(scope, file_ids).await
        }
        async fn list_children(
            &self,
            scope: &DeltaScope,
            parent_id: &str,
        ) -> rship_core::Result<Vec<DeltaNodeRecord>> {
            self.inner.list_children(scope, parent_id).await
        }
        async fn get_active_generation(
            &self,
            scope: &DeltaScope,
        ) -> rship_core::Result<Option<i64>> {
            let active_gen = self.inner.get_active_generation(scope).await?;
            if active_gen.is_some() && !self.deactivated.swap(true, Ordering::SeqCst) {
                // Deactivate the snapshot right between pinning and the prefix walk lookup!
                self.inner.mark_overflowed(scope, 500).await?;
            }
            Ok(active_gen)
        }
        async fn list_children_at_generation(
            &self,
            scope: &DeltaScope,
            generation: i64,
            parent_id: &str,
        ) -> rship_core::Result<Option<Vec<DeltaNodeRecord>>> {
            self.inner
                .list_children_at_generation(scope, generation, parent_id)
                .await
        }
        async fn find_children_by_name(
            &self,
            scope: &DeltaScope,
            parent_id: &str,
            name: &str,
        ) -> rship_core::Result<Vec<DeltaNodeRecord>> {
            self.inner
                .find_children_by_name(scope, parent_id, name)
                .await
        }
        async fn find_children_by_name_at_generation(
            &self,
            scope: &DeltaScope,
            generation: i64,
            parent_id: &str,
            name: &str,
        ) -> rship_core::Result<Option<Vec<DeltaNodeRecord>>> {
            self.inner
                .find_children_by_name_at_generation(scope, generation, parent_id, name)
                .await
        }
        async fn get_node_at_generation(
            &self,
            scope: &DeltaScope,
            generation: i64,
            file_id: &str,
        ) -> rship_core::Result<Option<Option<DeltaNodeRecord>>> {
            self.inner
                .get_node_at_generation(scope, generation, file_id)
                .await
        }
        async fn get_nodes_batch_at_generation(
            &self,
            scope: &DeltaScope,
            generation: i64,
            file_ids: &[String],
        ) -> rship_core::Result<Option<HashMap<String, DeltaNodeRecord>>> {
            self.inner
                .get_nodes_batch_at_generation(scope, generation, file_ids)
                .await
        }
        async fn list_all_nodes(
            &self,
            scope: &DeltaScope,
        ) -> rship_core::Result<Vec<DeltaNodeRecord>> {
            self.inner.list_all_nodes(scope).await
        }
        async fn clear_inventory(&self, scope: &DeltaScope) -> rship_core::Result<()> {
            self.inner.clear_inventory(scope).await
        }
        async fn begin_bootstrap(
            &self,
            scope: &DeltaScope,
            now_unix_secs: i64,
            owner: &str,
        ) -> rship_core::Result<BootstrapBegin> {
            self.inner
                .begin_bootstrap(scope, now_unix_secs, owner)
                .await
        }
        async fn heartbeat_bootstrap(
            &self,
            scope: &DeltaScope,
            generation: i64,
            now_unix_secs: i64,
        ) -> rship_core::Result<bool> {
            self.inner
                .heartbeat_bootstrap(scope, generation, now_unix_secs)
                .await
        }
        async fn write_bootstrap_chunk(
            &self,
            scope: &DeltaScope,
            generation: i64,
            nodes: Vec<DeltaNodeRecord>,
            now_unix_secs: i64,
        ) -> rship_core::Result<BootstrapChunkResult> {
            self.inner
                .write_bootstrap_chunk(scope, generation, nodes, now_unix_secs)
                .await
        }
        async fn commit_bootstrap(
            &self,
            scope: &DeltaScope,
            session: &BootstrapSession,
            start_page_token: Option<String>,
            now_unix_secs: i64,
        ) -> rship_core::Result<DeltaCommitOutcome> {
            self.inner
                .commit_bootstrap(scope, session, start_page_token, now_unix_secs)
                .await
        }
        async fn abort_bootstrap(
            &self,
            scope: &DeltaScope,
            generation: i64,
        ) -> rship_core::Result<()> {
            self.inner.abort_bootstrap(scope, generation).await
        }
        async fn prune_inactive_generations(
            &self,
            scope: &DeltaScope,
            now_unix_secs: i64,
        ) -> rship_core::Result<usize> {
            self.inner
                .prune_inactive_generations(scope, now_unix_secs)
                .await
        }
        async fn get_validation_state(
            &self,
            scope: &DeltaScope,
        ) -> rship_core::Result<Option<ValidationState>> {
            self.inner.get_validation_state(scope).await
        }
        async fn get_overflowed_at(&self, scope: &DeltaScope) -> rship_core::Result<Option<i64>> {
            self.inner.get_overflowed_at(scope).await
        }
        async fn mark_overflowed(
            &self,
            scope: &DeltaScope,
            now_unix_secs: i64,
        ) -> rship_core::Result<()> {
            self.inner.mark_overflowed(scope, now_unix_secs).await
        }
        async fn acquire_scope_lock(
            &self,
            scope: &DeltaScope,
            purpose: &str,
        ) -> rship_core::Result<Option<InventoryLockGuard>> {
            self.inner.acquire_scope_lock(scope, purpose).await
        }
        async fn try_acquire_scope_lock(
            &self,
            scope: &DeltaScope,
            purpose: &str,
        ) -> rship_core::Result<Option<InventoryLockGuard>> {
            self.inner.try_acquire_scope_lock(scope, purpose).await
        }
    }

    // Re-seed `actor` with a populated nested directory snapshot.
    actor
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                upserts: vec![
                    DeltaNodeRecord {
                        file_id: "dir-nested".into(),
                        parent_id: Some("root".into()),
                        raw_name: "nested".into(),
                        nfc_name: "nested".into(),
                        kind: EntryKind::Directory,
                        size: 0,
                        mtime_ns: 1,
                        md5: None,
                        trashed: false,
                        generation: 2,
                        updated_at: 300,
                    },
                    DeltaNodeRecord {
                        file_id: "file-inner".into(),
                        parent_id: Some("dir-nested".into()),
                        raw_name: "clip.mp4".into(),
                        nfc_name: "clip.mp4".into(),
                        kind: EntryKind::File,
                        size: 1024,
                        mtime_ns: 1,
                        md5: None,
                        trashed: false,
                        generation: 2,
                        updated_at: 300,
                    },
                ],
                new_start_page_token: Some("tok-2".into()),
                validated_at: Some(300),
                updated_at: 300,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let wrapped: Arc<dyn DeltaInventoryStore> = Arc::new(DeactivateAfterPinStore {
        inner: actor.clone(),
        deactivated: AtomicBool::new(false),
    });
    let mut cfg = GdriveConfig::new("gd-r9").with_metadata_cache(MetadataCacheMode::Auto);
    cfg.api_base_url = "http://127.0.0.1:9/drive/v3".into();
    cfg.upload_base_url = "http://127.0.0.1:9/upload/drive/v3".into();
    let backend = GdriveBackend::new(
        cfg,
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(wrapped),
        None,
        None,
    );

    let res = backend
        .stream_cached_entries(
            &RelPath::parse("nested").unwrap(),
            &ListOptions::recursive(),
        )
        .await;
    let err = match res {
        Ok(_) => panic!(
            "deactivating snapshot between pinning and prefix walk MUST return Err(StateStore), never Ok(empty)"
        ),
        Err(e) => e,
    };
    assert_eq!(err.kind, rship_core::ErrorKind::StateStore);

    actor.shutdown().await.unwrap();
}

/// Phase 5 (5.5 / R15): Cold `ls -R | head` — dropping a recursive root listing stream
/// (`prefer_full_sync = false`, cold `MetadataCacheMode::Auto` with no token) after `N`
/// entries makes zero `changes.list` / `changes.getStartPageToken` calls and persists no
/// change token or inventory nodes.
#[tokio::test]
async fn phase5_cold_recursive_root_ls_head_drop_makes_zero_changes_feed_calls_and_stores_no_token()
{
    use rship_core::state::MetadataCacheMode;
    use rship_core::types::Entry;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-head-never-used".into();
        for d in 0..4 {
            let dir_id = format!("dir_{d}");
            g.files.insert(
                dir_id.clone(),
                MockFile {
                    id: dir_id.clone(),
                    name: format!("folder_{d}"),
                    mime_type: "application/vnd.google-apps.folder".into(),
                    parents: vec!["root".into()],
                    modified_time: "2026-12-03T01:00:00.000Z".into(),
                    data: vec![],
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                },
            );
            for f in 0..10 {
                let fid = format!("file_{d}_{f}");
                g.files.insert(
                    fid.clone(),
                    MockFile {
                        id: fid,
                        name: format!("item_{f:02}.bin"),
                        mime_type: "application/octet-stream".into(),
                        parents: vec![dir_id.clone()],
                        modified_time: "2026-12-03T01:05:00.000Z".into(),
                        data: b"hello".to_vec(),
                        trashed: false,
                        shortcut_target: None,
                        app_properties: HashMap::new(),
                    },
                );
            }
        }
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let cfg = srv
        .config("gd-ls-head")
        .with_metadata_cache(MetadataCacheMode::Auto);
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@example.com", "tok"));
    let backend = GdriveBackend::new(cfg, transport, auth, Some(inv), None, None);

    // Cold recursive root listing (`prefer_full_sync = false`), dropped after 5 entries
    // (equivalent to `rship ls -R gdrive: | head -n 5`).
    let stream = backend
        .list_with_options(&RelPath::root(), &ListOptions::recursive())
        .await
        .unwrap();
    let head_entries: Vec<Entry> = stream.take(5).map(|r| r.unwrap()).collect().await;
    assert_eq!(head_entries.len(), 5, "expected 5 streamed head entries");

    assert_eq!(
        actor.get_change_token(&backend.scope()).await.unwrap(),
        None,
        "cold `ls -R | head` must not persist any change token"
    );
    assert!(
        actor
            .list_all_nodes(&backend.scope())
            .await
            .unwrap()
            .is_empty(),
        "cold `ls -R | head` must not populate delta_nodes"
    );
    {
        let g = srv.state.lock().unwrap();
        assert_eq!(
            g.counters.start_page_token_calls, 0,
            "cold `ls -R | head` must make zero changes.getStartPageToken calls"
        );
        assert!(
            g.counters.change_params.is_empty(),
            "cold `ls -R | head` must make zero changes.list calls: {:?}",
            g.counters.change_params
        );
    }

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn perf_gdrive_60s_ttl_catch_up_never_evicts_or_recrawls_newly_created_dirs() {
    use rship_core::clock::VirtualClock;
    use rship_core::state::MetadataCacheMode;
    use std::time::Duration;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-60s-0".into();
        g.files.insert(
            "existing_dir".into(),
            MockFile {
                id: "existing_dir".into(),
                name: "existing".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let backend = GdriveBackend::new(
        srv.config("gd-60s-self")
            .with_metadata_cache(MetadataCacheMode::Auto),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(inv),
        None,
        Some(clock.clone()),
    );

    // 1. Warm bootstrap at T=0, then create nested folder `2026/12/03` (written through to L1).
    backend.bootstrap_inventory().await.unwrap();
    backend
        .mkdir(&RelPath::parse("2026/12/03").unwrap())
        .await
        .unwrap();

    // 2. Echo our own newly created folders back via `changes.list`, just like real Google Drive.
    let created_dirs: Vec<MockFile> = {
        let mut g = srv.state.lock().unwrap();
        let dirs: Vec<MockFile> = g
            .files
            .values()
            .filter(|f| {
                f.mime_type == FOLDER_MIME && matches!(f.name.as_str(), "2026" | "12" | "03")
            })
            .cloned()
            .collect();
        assert_eq!(dirs.len(), 3, "expected 3 newly created folders");
        let items: Vec<MockChangeItem> = dirs
            .iter()
            .map(|f| MockChangeItem {
                file_id: f.id.clone(),
                removed: false,
                file: Some(f.clone()),
            })
            .collect();
        g.changes_by_token.insert(
            "tok-60s-0".into(),
            MockChangePage {
                items,
                next_page_token: None,
                new_start_page_token: Some("tok-60s-1".into()),
            },
        );
        dirs
    };

    let lists_before = srv.state.lock().unwrap().counters.list_queries.len();
    let changes_before = srv.state.lock().unwrap().counters.change_params.len();

    // 3. Advance past `l1_validation_ttl` (60s) and invoke mkdir on the same path:
    //    `catch_up` must advance the token with ZERO `crawl_moved_in_subtrees` `files.list`
    //    RPCs and ZERO L0 evictions of `2026/12/03`.
    clock.advance(Duration::from_secs(65));
    backend
        .mkdir(&RelPath::parse("2026/12/03").unwrap())
        .await
        .unwrap();

    {
        let g = srv.state.lock().unwrap();
        assert_eq!(
            g.counters.change_params.len() - changes_before,
            1,
            "expired 60s TTL must run one incremental changes.list catch-up"
        );
        let new_lists = &g.counters.list_queries[lists_before..];
        assert!(
            new_lists.is_empty(),
            "self-created folders echoed in changes.list must trigger ZERO recrawl or L0-eviction files.list RPCs, got: {new_lists:?} (dirs={:?})",
            created_dirs.iter().map(|d| &d.id).collect::<Vec<_>>()
        );
    }

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn perf_gdrive_cold_auto_overwrite_and_server_side_copy_avoid_extra_files_get() {
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.files.insert(
            "dir_work".into(),
            MockFile {
                id: "dir_work".into(),
                name: "work".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
        g.files.insert(
            "f_reg".into(),
            MockFile {
                id: "f_reg".into(),
                name: "a.txt".into(),
                mime_type: "text/plain".into(),
                parents: vec!["dir_work".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: b"original".to_vec(),
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    // Cold `Auto` (no change_token, never bootstrapped): listing streams live and populates
    // `known_regular_files`.
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let backend = GdriveBackend::new(
        srv.config("gd-cold-regular")
            .with_metadata_cache(MetadataCacheMode::Auto),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(inv),
        None,
        None,
    );

    let entries: Vec<rship_core::types::Entry> = backend
        .list_with_options(&RelPath::parse("work").unwrap(), &ListOptions::shallow())
        .await
        .unwrap()
        .map(|r| r.unwrap())
        .collect()
        .await;
    assert_eq!(entries.len(), 1);
    let file_entry = &entries[0];
    assert_eq!(
        file_entry.node_id.as_ref().map(|n| n.0.as_str()),
        Some("f_reg")
    );

    let gets_before = srv.fault_injector().op_requests("files.get");

    // 1. Overwrite `work/a.txt` passing `existing_node_id = Some("f_reg")`.
    let overwrite_init = UploadInit {
        op_id: "op-overwrite-cold".into(),
        dst_path: RelPath::parse("work/a.txt").unwrap(),
        existing_node_id: file_entry.node_id.clone(),
        pregenerated_id: None,
        total_size: 7,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 7,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    };
    let updated = backend
        .put_single_shot(
            &overwrite_init,
            Box::pin(futures::stream::once(async {
                Ok(Bytes::from_static(b"updated"))
            })),
        )
        .await
        .unwrap();
    assert_eq!(updated.size, 7);

    // 2. Same-corpus `server_side_copy` from `work/a.txt` (`node_id = Some("f_reg")`) to `work/b.txt`.
    let copy_init = UploadInit {
        op_id: "op-copy-cold".into(),
        dst_path: RelPath::parse("work/b.txt").unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: 7,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 7,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };
    let copied = backend
        .server_side_copy(
            &backend.endpoint_identity(),
            &BackendPath::from_entry(file_entry),
            &copy_init,
        )
        .await
        .unwrap()
        .expect("same-corpus server_side_copy must succeed");
    assert_eq!(copied.size, 7);

    assert_eq!(
        srv.fault_injector().op_requests("files.get") - gets_before,
        0,
        "overwrite and server_side_copy of a listed regular file in cold Auto must issue ZERO files.get probes"
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn perf_gdrive_changes_dedup_workspace_skip_and_stale_token_ls_skip() {
    use rship_core::state::MetadataCacheMode;

    let srv = MockGdriveServer::start().await;
    {
        let mut g = srv.state.lock().unwrap();
        g.start_page_token = "tok-dedup-0".into();
        g.files.insert(
            "dir_a".into(),
            MockFile {
                id: "dir_a".into(),
                name: "dir_a".into(),
                mime_type: FOLDER_MIME.into(),
                parents: vec!["root".into()],
                modified_time: "2026-12-03T00:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            },
        );
    }

    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let inv: Arc<dyn DeltaInventoryStore> = actor.clone();
    let backend = GdriveBackend::new(
        srv.config("gd-dedup")
            .with_skip_gdocs(true)
            .with_metadata_cache(MetadataCacheMode::Auto)
            .with_sync_changes_mem_cap(5),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(StaticBearerAuth::new("alice@example.com", "tok")),
        Some(inv),
        None,
        None,
    );
    backend.bootstrap_inventory().await.unwrap();

    // Part 1: 20 duplicate change events across 3 unique regular files + 10 Workspace doc edits
    // (30 raw items > mem_cap=5, but only 3 unique trackable IDs <= 5) -> must stay incremental!
    {
        let mut g = srv.state.lock().unwrap();
        let mut items = Vec::new();
        for round in 0..7 {
            for i in 0..3 {
                let fid = format!("dup_f_{i}");
                let mf = MockFile {
                    id: fid.clone(),
                    name: format!("file_{i}_r{round}.txt"),
                    mime_type: "text/plain".into(),
                    parents: vec!["dir_a".into()],
                    modified_time: "2026-12-03T01:00:00.000Z".into(),
                    data: b"hello".to_vec(),
                    trashed: false,
                    shortcut_target: None,
                    app_properties: HashMap::new(),
                };
                g.files.insert(fid.clone(), mf.clone());
                items.push(MockChangeItem {
                    file_id: fid,
                    removed: false,
                    file: Some(mf),
                });
            }
        }
        for w in 0..10 {
            let wid = format!("gdoc_{w}");
            let mf = MockFile {
                id: wid.clone(),
                name: format!("doc_{w}"),
                mime_type: "application/vnd.google-apps.document".into(),
                parents: vec!["dir_a".into()],
                modified_time: "2026-12-03T01:00:00.000Z".into(),
                data: vec![],
                trashed: false,
                shortcut_target: None,
                app_properties: HashMap::new(),
            };
            items.push(MockChangeItem {
                file_id: wid,
                removed: false,
                file: Some(mf),
            });
        }
        g.changes_by_token.insert(
            "tok-dedup-0".into(),
            MockChangePage {
                items,
                next_page_token: None,
                new_start_page_token: Some("tok-dedup-1".into()),
            },
        );
    }

    let rep = backend.sync_changes().await.unwrap();
    assert!(
        !rep.bootstrapped,
        "deduplicated unique changes (3) + skipped Workspace docs must stay incremental under mem_cap=5"
    );
    assert_eq!(rep.upserted_nodes, 3);
    assert_eq!(rep.new_start_page_token.as_deref(), Some("tok-dedup-1"));

    // Part 2: When `tok-dedup-1` expires (410) during `ls` (`allow_rebuild=false`), a second
    // `ls` on the same backend skips `changes.list` immediately (0 extra RPCs) while keeping
    // the persisted token untouched.
    srv.fault_injector().push(
        "changes.list",
        InjectedFault::json_error(
            StatusCode::GONE,
            json!({ "error": { "code": 410, "message": "Token expired" } }).to_string(),
        ),
    );
    let changes_before_first_ls = srv.state.lock().unwrap().counters.change_params.len();
    let _: Vec<_> = backend
        .list_with_options(&RelPath::parse("dir_a").unwrap(), &ListOptions::shallow())
        .await
        .unwrap()
        .collect()
        .await;
    let changes_after_first_ls = srv.state.lock().unwrap().counters.change_params.len();
    assert_eq!(changes_after_first_ls - changes_before_first_ls, 1);

    // Second `ls` sees `stale_catch_up_token == "tok-dedup-1"` and makes ZERO `changes.list` calls.
    let _: Vec<_> = backend
        .list_with_options(&RelPath::parse("dir_a").unwrap(), &ListOptions::shallow())
        .await
        .unwrap()
        .collect()
        .await;
    assert_eq!(
        srv.state.lock().unwrap().counters.change_params.len(),
        changes_after_first_ls,
        "repeat ls on same stale token must make ZERO changes.list calls"
    );
    assert_eq!(
        actor
            .get_change_token(&backend.scope())
            .await
            .unwrap()
            .as_deref(),
        Some("tok-dedup-1"),
        "persisted token must remain untouched by read-only ls"
    );

    actor.shutdown().await.unwrap();
}
