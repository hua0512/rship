//! Regression tests for the December 2026 review of the Dropbox backend: folder deletes
//! (single and batched) are non-recursive even when the listing hides children
//! (non-downloadable files), and missing paths are `NotFound`.

use crate::mock_server::{MockDropboxState, MockEntry, make_backend, spawn_mock_dropbox};
use futures::StreamExt;
use rship_core::ErrorKind;
use rship_core::backend::{BackendPath, StorageBackend};
use rship_core::path::RelPath;
use rship_core::types::EntryKind;
use std::sync::{Arc, Mutex};

fn insert(g: &mut MockDropboxState, path: &str, is_folder: bool) {
    let id = g.alloc_id("id:");
    g.entries.insert(
        MockDropboxState::key(path),
        MockEntry {
            id,
            path: path.into(),
            is_folder,
            data: if is_folder {
                vec![]
            } else {
                path.as_bytes().to_vec()
            },
            rev: "0100000000000001".into(),
            client_modified: "2026-11-25T02:00:00Z".into(),
        },
    );
}

fn exists(st: &Arc<Mutex<MockDropboxState>>, path: &str) -> bool {
    st.lock()
        .unwrap()
        .entries
        .contains_key(&MockDropboxState::key(path))
}

fn bp(p: &str) -> BackendPath {
    BackendPath::from_rel(RelPath::parse(p).unwrap())
}

#[tokio::test]
async fn dropbox_folder_delete_refuses_folder_holding_only_non_downloadable_files() {
    let (base_url, st) = spawn_mock_dropbox().await;
    {
        let mut g = st.lock().unwrap();
        insert(&mut g, "/Docs", true);
        insert(&mut g, "/Docs/Plan.gdoc", false);
        g.non_downloadable_paths
            .insert(MockDropboxState::key("/Docs/Plan.gdoc"));
        insert(&mut g, "/Batch", true);
        insert(&mut g, "/Batch/inner.txt", false);
        insert(&mut g, "/loose.txt", false);
    }
    let dbx = make_backend(&base_url);

    // The listing hides the non-downloadable file, so `Docs` looks empty...
    let mut ls = dbx
        .list_stream(&RelPath::parse("Docs").unwrap(), true)
        .await
        .unwrap();
    assert!(ls.next().await.is_none());
    // ...but deleting it is refused, with or without a directory kind hint.
    for target in [bp("Docs").with_kind(Some(EntryKind::Directory)), bp("Docs")] {
        let err = dbx.delete(&target).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty, "{err}");
    }
    assert!(exists(&st, "/Docs/Plan.gdoc"));

    // `delete_batch` keeps the same contract for folders in the batch and still
    // deletes the files.
    let failures = dbx
        .delete_batch(&[bp("Batch"), bp("loose.txt"), bp("Docs")])
        .await
        .unwrap();
    let failed: Vec<&str> = failures.iter().map(|(p, _)| p.nfc_path.as_str()).collect();
    assert_eq!(failed, vec!["Batch", "Docs"]);
    assert!(
        failures
            .iter()
            .all(|(_, e)| e.kind == ErrorKind::DirectoryNotEmpty)
    );
    assert!(exists(&st, "/Batch/inner.txt"));
    assert!(!exists(&st, "/loose.txt"));
}

/// Tests that run the transfer engine against a local directory.
#[cfg(feature = "local")]
mod with_local {
    use super::*;
    use rship_core::buffer::BufferPool;
    use rship_core::clock::SystemClock;
    use rship_core::engine::{CancelFlag, EngineConfig, TransferEngine};
    use rship_core::state::JobMode;
    use rship_state::{SqliteSyncIndex, StateActor};

    #[tokio::test]
    async fn dropbox_move_with_delete_empty_src_dirs_keeps_folder_holding_non_downloadable_file() {
        let (base_url, st) = spawn_mock_dropbox().await;
        {
            let mut g = st.lock().unwrap();
            insert(&mut g, "/Projects", true);
            insert(&mut g, "/Projects/a.txt", false);
            insert(&mut g, "/Projects/Docs", true);
            insert(&mut g, "/Projects/Docs/Plan.paper", false);
            g.non_downloadable_paths
                .insert(MockDropboxState::key("/Projects/Docs/Plan.paper"));
            insert(&mut g, "/Projects/Empty", true);
        }
        let dbx: Arc<dyn StorageBackend> = make_backend(&base_url);
        let tmp = tempfile::TempDir::new().unwrap();
        let local: Arc<dyn StorageBackend> =
            Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap());
        let engine = TransferEngine::new(
            dbx,
            local,
            Arc::new(StateActor::open_in_memory().unwrap()),
            BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
            SystemClock::shared(),
            CancelFlag::new(),
        );
        let cfg = EngineConfig::new("job-dbx-move", JobMode::Move, "dbx", "local")
            .with_prefixes(RelPath::parse("Projects").unwrap(), RelPath::root())
            .with_delete_empty_src_dirs(true);
        let rep = engine
            .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
            .await
            .unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert!(tmp.path().join("a.txt").exists());
        assert!(!exists(&st, "/Projects/a.txt"));
        assert!(!exists(&st, "/Projects/Empty"));
        assert!(
            exists(&st, "/Projects/Docs"),
            "folder holding a Paper doc kept"
        );
        assert!(exists(&st, "/Projects/Docs/Plan.paper"), "Paper doc kept");
    }
}
