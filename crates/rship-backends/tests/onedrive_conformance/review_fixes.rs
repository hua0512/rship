//! Regression tests for the December 2026 review of the OneDrive backend: folder
//! deletes are non-recursive even when the listing hides children (OneNote packages),
//! listings never present an unreachable subtree as complete, and Office files a
//! SharePoint library rewrites on upload are accepted only when the remote opts in.

use crate::mock_server::{MockGraphState, MockItem, start_mock_graph};
use bytes::Bytes;
use futures::StreamExt;
use rship_backends::onedrive::{OnedriveBackend, OnedriveConfig};
use rship_core::ErrorKind;
use rship_core::backend::{BackendPath, StorageBackend, UploadInit};
use rship_core::path::RelPath;
use rship_core::state::DstPrecondition;
use rship_core::types::EntryKind;
use rship_transport::oauth::StaticBearerAuth;
use rship_transport::{HttpTransport, TransportConfig};
use std::sync::{Arc, Mutex};

fn insert(g: &mut MockGraphState, id: &str, path: &str, is_folder: bool) {
    g.items_by_path.insert(
        path.into(),
        MockItem {
            id: id.into(),
            path: path.into(),
            is_folder,
            data: if is_folder {
                vec![]
            } else {
                format!("data-{id}").into_bytes()
            },
            last_modified: "2026-11-24T12:00:00Z".into(),
        },
    );
}

async fn backend(base_url: &str) -> Arc<OnedriveBackend> {
    backend_with(base_url, OnedriveConfig::new("od-review"))
}

fn backend_with(base_url: &str, mut cfg: OnedriveConfig) -> Arc<OnedriveBackend> {
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    cfg.api_base_url = format!("{base_url}/v1.0");
    let auth = Arc::new(StaticBearerAuth::new("alice@outlook.com", "tok-od"));
    Arc::new(OnedriveBackend::new(cfg, auth, transport).unwrap())
}

fn exists(st: &Arc<Mutex<MockGraphState>>, path: &str) -> bool {
    st.lock().unwrap().items_by_path.contains_key(path)
}

fn dir(p: &str) -> BackendPath {
    BackendPath::from_rel(RelPath::parse(p).unwrap()).with_kind(Some(EntryKind::Directory))
}

#[tokio::test]
async fn onedrive_folder_delete_refuses_folder_holding_only_a_onenote_package() {
    let (base_url, st) = start_mock_graph().await;
    {
        let mut g = st.lock().unwrap();
        insert(&mut g, "nb-dir", "Notes", true);
        insert(&mut g, "pkg", "Notes/Notebook", true);
        insert(&mut g, "sec", "Notes/Notebook/Section.one", false);
        g.package_paths.insert("Notes/Notebook".into());
    }
    let od = backend(&base_url).await;

    // The listing hides the package, so `Notes` looks empty...
    let mut ls = od
        .list_stream(&RelPath::parse("Notes").unwrap(), true)
        .await
        .unwrap();
    assert!(ls.next().await.is_none());

    // ...but deleting it is refused and nothing is removed.
    for target in [
        dir("Notes"),
        BackendPath::from_rel(RelPath::parse("Notes").unwrap()),
    ] {
        let err = od.delete(&target).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty, "{err}");
    }
    // The package itself has children too.
    let err = od.delete(&dir("Notes/Notebook")).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty, "{err}");
    assert!(exists(&st, "Notes/Notebook/Section.one"));

    // A listing whose prefix is the package is not an empty folder either.
    let err = match od
        .list_stream(&RelPath::parse("Notes/Notebook").unwrap(), true)
        .await
    {
        Err(e) => e,
        Ok(_) => panic!("listing a OneNote package must not succeed as an empty folder"),
    };
    assert_eq!(err.kind, ErrorKind::NotFound);
}

/// Graph may answer an empty page with an `@odata.nextLink`. The folder is not empty then.
#[tokio::test]
async fn onedrive_folder_delete_looks_past_an_empty_first_page() {
    let (base_url, st) = start_mock_graph().await;
    {
        let mut g = st.lock().unwrap();
        insert(&mut g, "d", "data", true);
        insert(&mut g, "x", "data/keep.txt", false);
        g.empty_first_list_page_once = true;
    }
    let err = backend(&base_url)
        .await
        .delete(&dir("data"))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty, "{err}");
    assert!(err.message().contains("keep.txt"), "{err}");
    assert!(exists(&st, "data/keep.txt"));
}

#[tokio::test]
async fn onedrive_listing_reports_subfolder_that_cannot_be_listed() {
    let (base_url, st) = start_mock_graph().await;
    {
        let mut g = st.lock().unwrap();
        insert(&mut g, "d", "data", true);
        insert(&mut g, "x", "data/keep.txt", false);
        insert(&mut g, "gone", "data/gone", true);
        insert(&mut g, "y", "data/gone/inner.txt", false);
        g.vanished_list_paths.insert("data/gone".into());
    }
    let od = backend(&base_url).await;
    let mut ls = od
        .list_stream(&RelPath::parse("data").unwrap(), true)
        .await
        .unwrap();
    let mut saw_err = false;
    while let Some(item) = ls.next().await {
        if item.is_err() {
            saw_err = true;
        }
    }
    assert!(
        saw_err,
        "a subfolder that cannot be listed must make the listing incomplete"
    );
}

// =========================================================================
// Office files a SharePoint document library rewrites on upload
// =========================================================================

fn sharepoint_library(st: &Arc<Mutex<MockGraphState>>, drive_type: Option<&str>) {
    let mut g = st.lock().unwrap();
    g.business_hashes_only = true;
    g.drive_type = drive_type.map(str::to_string);
    g.rewrite_office_uploads = true;
}

fn upload_init(op_id: &str, path: &str, total: u64) -> UploadInit {
    UploadInit {
        op_id: op_id.into(),
        dst_path: RelPath::parse(path).unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: total,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 320 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Any,
        src_etag: None,
    }
}

async fn put_small(od: &OnedriveBackend, op_id: &str, path: &str) -> rship_core::Result<()> {
    let data = Bytes::from_static(b"office document bytes");
    od.put_single_shot(
        &upload_init(op_id, path, data.len() as u64),
        Box::pin(futures::stream::once(async move { Ok(data) })),
    )
    .await
    .map(|_| ())
}

#[tokio::test]
async fn onedrive_rewritten_office_upload_is_never_accepted_on_a_personal_or_unknown_drive() {
    for drive_type in [Some("personal"), None] {
        let (base_url, st) = start_mock_graph().await;
        sharepoint_library(&st, drive_type);
        let od = backend_with(
            &base_url,
            OnedriveConfig::new("od-personal").with_accept_rewritten_office_uploads(true),
        );
        let err = put_small(&od, "op-personal-docx", "report.docx")
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Integrity, "{drive_type:?}: {err}");
    }
}

/// Tests that run the transfer engine against a local directory.
#[cfg(feature = "local")]
mod with_local {
    use super::*;
    use rship_core::bisync::{BisyncConfig, BisyncEngine};
    use rship_core::buffer::BufferPool;
    use rship_core::clock::SystemClock;
    use rship_core::engine::{CancelFlag, EngineConfig, TransferEngine};
    use rship_core::state::JobMode;
    use rship_state::{SqliteSyncIndex, StateActor};

    #[tokio::test]
    async fn onedrive_move_with_delete_empty_src_dirs_keeps_folder_holding_onenote_package() {
        let (base_url, st) = start_mock_graph().await;
        {
            let mut g = st.lock().unwrap();
            insert(&mut g, "p", "Projects", true);
            insert(&mut g, "a", "Projects/a.txt", false);
            insert(&mut g, "nb-dir", "Projects/Notes", true);
            insert(&mut g, "pkg", "Projects/Notes/Notebook", true);
            g.package_paths.insert("Projects/Notes/Notebook".into());
            insert(&mut g, "empty", "Projects/Empty", true);
        }
        let od: Arc<dyn StorageBackend> = backend(&base_url).await;
        let tmp = tempfile::TempDir::new().unwrap();
        let local: Arc<dyn StorageBackend> =
            Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap());
        let engine = TransferEngine::new(
            od,
            local,
            Arc::new(StateActor::open_in_memory().unwrap()),
            BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
            SystemClock::shared(),
            CancelFlag::new(),
        );
        let cfg = EngineConfig::new("job-od-move", JobMode::Move, "od", "local")
            .with_prefixes(RelPath::parse("Projects").unwrap(), RelPath::root())
            .with_delete_empty_src_dirs(true);
        let rep = engine
            .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
            .await
            .unwrap();
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert!(tmp.path().join("a.txt").exists());
        assert!(!exists(&st, "Projects/a.txt"));
        assert!(!exists(&st, "Projects/Empty"));
        assert!(
            exists(&st, "Projects/Notes"),
            "folder holding a package kept"
        );
        assert!(
            exists(&st, "Projects/Notes/Notebook"),
            "OneNote package kept"
        );
    }

    #[tokio::test]
    async fn onedrive_sync_keeps_an_extra_folder_holding_onenote_package_without_an_error() {
        let (base_url, st) = start_mock_graph().await;
        {
            let mut g = st.lock().unwrap();
            insert(&mut g, "old", "Old", true);
            insert(&mut g, "pkg", "Old/Notebook", true);
            g.package_paths.insert("Old/Notebook".into());
            insert(&mut g, "extra", "Extra", true);
            insert(&mut g, "b", "Extra/b.txt", false);
        }
        let (_tmp, local) = local_tree(&[("a.txt", b"alpha".to_vec())]);
        let rep = run_up(local, backend(&base_url).await, JobMode::Sync).await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert!(exists(&st, "a.txt"));
        assert!(!exists(&st, "Extra/b.txt"));
        assert!(exists(&st, "Old/Notebook"), "OneNote package kept");
    }

    /// Names that OneDrive cannot store are encoded since v0.1.3, so a file that an older
    /// version uploaded as `a：b.txt` is listed as `a:b.txt` afterwards. The first bisync
    /// after the upgrade sees a rename and must keep the content on both sides.
    #[tokio::test]
    async fn onedrive_bisync_keeps_files_whose_listed_name_changes_with_the_encoding() {
        // On Windows a plain `：` in a local name stands for `:`, so a real one is escaped.
        let saved_as = if cfg!(windows) {
            "a‛：b.txt"
        } else {
            "a：b.txt"
        };
        for edited_locally in [false, true] {
            let (base_url, st) = start_mock_graph().await;
            {
                let mut g = st.lock().unwrap();
                // Listed as `a：b.txt`, the name v0.1.2 showed for the plain `a：b.txt`.
                insert(&mut g, "od-a", "a‛：b.txt", false);
                for name in ["c.txt", "d.txt", "e.txt"] {
                    insert(&mut g, name, name, false);
                }
            }
            let (tmp, local) = local_tree(&[]);
            let state = Arc::new(StateActor::open_in_memory().unwrap());
            let od = backend(&base_url).await;
            let bisync = async |resync| {
                let engine = BisyncEngine::new(
                    local.clone(),
                    od.clone(),
                    state.clone(),
                    BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
                    SystemClock::shared(),
                    CancelFlag::new(),
                );
                let mut cfg = BisyncConfig::new("job-od-bisync", "local", "od");
                cfg.resync = resync;
                let index = Arc::new(SqliteSyncIndex::open_in_memory().unwrap());
                let rep = engine.run(&cfg, index).await.unwrap();
                assert!(rep.errors.is_empty(), "{:?}", rep.errors);
                assert!(!rep.implicit_resync, "the baseline is recorded");
            };
            bisync(true).await;
            assert!(tmp.path().join(saved_as).exists());

            {
                let mut g = st.lock().unwrap();
                let mut item = g.items_by_path.remove("a‛：b.txt").unwrap();
                item.path = "a：b.txt".into();
                g.items_by_path.insert(item.path.clone(), item);
            }
            let mut contents = vec![b"data-od-a".to_vec()];
            if edited_locally {
                contents.push(b"edited after the last run".to_vec());
                std::fs::write(tmp.path().join(saved_as), &contents[1]).unwrap();
            }
            bisync(false).await;

            let on_disk: Vec<Vec<u8>> = std::fs::read_dir(tmp.path())
                .unwrap()
                .map(|e| std::fs::read(e.unwrap().path()).unwrap())
                .collect();
            let g = st.lock().unwrap();
            let on_drive: Vec<&[u8]> = g.items_by_path.values().map(|i| &i.data[..]).collect();
            for content in &contents {
                assert!(on_disk.contains(content), "lost locally");
                assert!(on_drive.contains(&&content[..]), "lost on OneDrive");
            }
        }
    }

    const SP_METADATA: &[u8] = b"<sp:library-metadata/>";

    fn local_tree(files: &[(&str, Vec<u8>)]) -> (tempfile::TempDir, Arc<dyn StorageBackend>) {
        let tmp = tempfile::TempDir::new().unwrap();
        for (name, data) in files {
            std::fs::write(tmp.path().join(name), data).unwrap();
        }
        let local: Arc<dyn StorageBackend> =
            Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap());
        (tmp, local)
    }

    async fn copy_up(
        local: Arc<dyn StorageBackend>,
        od: Arc<OnedriveBackend>,
    ) -> rship_core::engine::RunReport {
        run_up(local, od, JobMode::Copy).await
    }

    async fn run_up(
        local: Arc<dyn StorageBackend>,
        od: Arc<OnedriveBackend>,
        mode: JobMode,
    ) -> rship_core::engine::RunReport {
        let engine = TransferEngine::new(
            local,
            od,
            Arc::new(StateActor::open_in_memory().unwrap()),
            BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
            SystemClock::shared(),
            CancelFlag::new(),
        );
        let cfg = EngineConfig::new("job-od-sp", mode, "local", "od")
            .with_prefixes(RelPath::root(), RelPath::root());
        engine
            .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
            .await
            .unwrap()
    }

    fn stored(st: &Arc<Mutex<MockGraphState>>, path: &str) -> Option<Vec<u8>> {
        st.lock()
            .unwrap()
            .items_by_path
            .get(path)
            .map(|i| i.data.clone())
    }

    fn with_metadata(data: &[u8]) -> Vec<u8> {
        [data, SP_METADATA].concat()
    }

    #[tokio::test]
    async fn onedrive_sharepoint_rewritten_office_upload_fails_with_a_hint_unless_opted_in() {
        let (base_url, st) = start_mock_graph().await;
        sharepoint_library(&st, Some("documentLibrary"));
        let docx = b"PK\x03\x04 word document".to_vec();
        let (_tmp, local) = local_tree(&[("report.docx", docx), ("notes.txt", b"plain".to_vec())]);
        let rep = copy_up(local, backend_with(&base_url, OnedriveConfig::new("od-sp"))).await;

        assert_eq!(stored(&st, "notes.txt").as_deref(), Some(&b"plain"[..]));
        assert_eq!(rep.error_details.len(), 1, "{:?}", rep.errors);
        let err = &rep.error_details[0];
        assert_eq!(err.path.as_deref(), Some("report.docx"));
        assert_eq!(err.kind, ErrorKind::Integrity);
        assert!(
            rep.errors[0].contains("accept_rewritten_office_uploads"),
            "{:?}",
            rep.errors
        );
    }

    #[tokio::test]
    async fn onedrive_sharepoint_rewritten_office_upload_is_accepted_when_opted_in() {
        let (base_url, st) = start_mock_graph().await;
        sharepoint_library(&st, Some("documentLibrary"));
        let docx = b"PK\x03\x04 word document".to_vec();
        // Larger than the single-shot limit below: uploaded through a three-fragment session.
        let pptx: Vec<u8> = (0..(700 * 1024 + 77)).map(|i| (i % 251) as u8).collect();
        let (_tmp, local) = local_tree(&[
            ("report.docx", docx.clone()),
            ("Deck.PPTX", pptx.clone()),
            ("notes.txt", b"plain".to_vec()),
        ]);
        let mut cfg = OnedriveConfig::new("od-sp")
            .with_accept_rewritten_office_uploads(true)
            .with_chunk_size(320 * 1024);
        cfg.single_shot_max_bytes = 64 * 1024;
        let od = backend_with(&base_url, cfg);
        let rep = copy_up(local, od.clone()).await;
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        assert_eq!(stored(&st, "report.docx"), Some(with_metadata(&docx)));
        assert_eq!(stored(&st, "Deck.PPTX"), Some(with_metadata(&pptx)));
        assert_eq!(stored(&st, "notes.txt").as_deref(), Some(&b"plain"[..]));
        assert_eq!(
            st.lock().unwrap().put_simple_calls,
            2,
            "Deck.PPTX goes through an upload session"
        );

        // Other file types stay strictly verified on the same remote.
        st.lock().unwrap().corrupt_upload_quickxor_once = true;
        let err = put_small(&od, "op-sp-txt", "other.txt").await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::Integrity, "{err}");
        assert!(
            !err.message().contains("accept_rewritten_office_uploads"),
            "{err}"
        );
    }
}
