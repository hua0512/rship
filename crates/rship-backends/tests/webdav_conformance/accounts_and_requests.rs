//! Accounts sharing one base URL, `COPY` on servers without it, credentials embedded in the
//! URL, and the number of requests a sync sends.

use crate::mock_server::{MockDavState, start_mock_dav};
use axum::body::Bytes;
use axum::http::StatusCode;
use futures::StreamExt;
use rship_backends::webdav::{WebdavAuth, WebdavBackend, WebdavConfig, WebdavVendor};
use rship_core::backend::{BackendPath, ListOptions, StorageBackend, UploadInit};
use rship_core::buffer::BufferPool;
use rship_core::clock::SystemClock;
use rship_core::engine::{CancelFlag, EngineConfig, RunReport, TransferEngine};
use rship_core::path::RelPath;
use rship_core::state::{DstPrecondition, JobMode};
use rship_state::{SqliteSyncIndex, StateActor};
use rship_transport::{HttpTransport, TransportConfig};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ROOT: &str = "/remote.php/dav/files/alice";

fn basic(user: &str) -> WebdavAuth {
    WebdavAuth::Basic {
        username: user.into(),
        password: "secret".into(),
    }
}

fn backend(remote: &str, url: String, auth: WebdavAuth) -> Arc<WebdavBackend> {
    let mut cfg = WebdavConfig::new(remote, url);
    cfg.auth = auth;
    cfg.max_retries = 3;
    cfg.base_retry_delay = Duration::from_millis(5);
    cfg.max_retry_delay = Duration::from_millis(20);
    Arc::new(
        WebdavBackend::new(cfg, HttpTransport::new(TransportConfig::default()).unwrap()).unwrap(),
    )
}

/// Run `mode` from `src:src_prefix` to `dst:dst_prefix`.
async fn run(
    mode: JobMode,
    (src, src_prefix): (Arc<dyn StorageBackend>, &str),
    (dst, dst_prefix): (Arc<dyn StorageBackend>, &str),
) -> RunReport {
    let engine = TransferEngine::new(
        src,
        dst,
        Arc::new(StateActor::open_in_memory().unwrap()),
        BufferPool::new(512 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    );
    let mut cfg = EngineConfig::new("job-dav", mode, "src", "dst");
    cfg.src_prefix = RelPath::parse(src_prefix).unwrap();
    cfg.dst_prefix = RelPath::parse(dst_prefix).unwrap();
    cfg.base_retry_delay = Duration::from_millis(5);
    cfg.max_retry_delay = Duration::from_millis(20);
    engine
        .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
        .await
        .unwrap()
}

fn seed(st: &Mutex<MockDavState>, files: &[(&str, &[u8])]) {
    let mut g = st.lock().unwrap();
    for (path, data) in files {
        let full = format!("{ROOT}/{path}");
        for (i, _) in full.match_indices('/').skip(1) {
            g.dirs.insert(full[..i].to_string());
        }
        g.files.insert(full, data.to_vec());
    }
}

fn count(st: &Mutex<MockDavState>, method: &str) -> usize {
    let g = st.lock().unwrap();
    g.requests_seen.iter().filter(|r| r.0 == method).count()
}

/// Updating files in directories the destination listing just returned must not create those
/// directories again: a `MKCOL` answered `405` plus the `PROPFIND` that explains it.
#[cfg(feature = "local")]
#[tokio::test]
async fn updating_files_in_listed_directories_sends_no_mkcol() {
    let (addr, st) = start_mock_dav().await;
    let tmp = tempfile::tempdir().unwrap();
    for d in 0..5 {
        let dir = tmp.path().join(format!("a/b{d}"));
        std::fs::create_dir_all(&dir).unwrap();
        for f in 0..4 {
            std::fs::write(dir.join(format!("f{f}")), b"new content").unwrap();
            seed(&st, &[(&format!("sync/a/b{d}/f{f}"), b"old")]);
        }
    }
    let src = Arc::new(rship_backends::local::LocalBackend::new("local", tmp.path()).unwrap());
    let dst = backend("dav", format!("http://{addr}{ROOT}"), basic("alice"));
    let rep = run(JobMode::Copy, (src, ""), (dst, "sync")).await;
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert_eq!(rep.files_transferred, 20);
    assert_eq!(count(&st, "MKCOL"), 0);
    // The root probe, 7 collections, and the attributes of each uploaded file.
    assert_eq!(count(&st, "PROPFIND"), 1 + 7 + 20);
}

/// A new file needs no look at the destination before its `COPY`.
#[tokio::test]
async fn copying_new_files_on_the_server_does_not_probe_the_destination_first() {
    let (addr, st) = start_mock_dav().await;
    for i in 0..20 {
        seed(&st, &[(&format!("in/f{i}"), b"data")]);
    }
    let dav = backend("dav", format!("http://{addr}{ROOT}"), basic("alice"));
    let rep = run(JobMode::Copy, (dav.clone(), "in"), (dav, "out")).await;
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert_eq!(rep.server_side_copies, 20);
    assert_eq!(count(&st, "COPY"), 20);
    // Listing `in` and the missing `out` (3), then one result check per file.
    assert_eq!(count(&st, "PROPFIND"), 3 + 20);
}

fn upload(dst: &str, size: u64, precondition: DstPrecondition) -> UploadInit {
    UploadInit {
        op_id: format!("op-{}", dst.replace('/', "-")),
        dst_path: RelPath::parse(dst).unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: size,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: size,
        checksums: vec![],
        precondition,
        src_etag: None,
    }
}

fn file(path: &str) -> BackendPath {
    BackendPath::from_rel(RelPath::parse(path).unwrap())
}

#[tokio::test]
async fn endpoint_identity_names_the_account() {
    let url = || "https://nas.example/home".to_string();
    let id = |remote: &str, auth| backend(remote, url(), auth).endpoint_identity();
    let bearer = || WebdavAuth::Bearer {
        token: "tok".into(),
    };

    // Two names for one account are one endpoint; two accounts are not.
    assert_eq!(id("a", basic("alice")), id("b", basic("alice")));
    assert_ne!(id("a", basic("alice")), id("a", basic("bob")));
    // A token names no user, so the remote name does.
    assert_eq!(id("a", bearer()), id("a", bearer()));
    assert_ne!(id("a", bearer()), id("b", bearer()));
    assert!(!id("a", bearer()).contains("tok"));
    // The same goes for a login header.
    let with_cookie = |remote: &str| {
        let cfg = WebdavConfig::new(remote, url())
            .with_headers(vec![("Cookie".into(), "session=s3cret".into())]);
        WebdavBackend::new(cfg, HttpTransport::new(TransportConfig::default()).unwrap())
            .unwrap()
            .endpoint_identity()
    };
    assert_ne!(with_cookie("a"), with_cookie("b"));
    assert!(!with_cookie("a").contains("s3cret"));
}

/// Two accounts at one URL may see different files, so `COPY` with the destination's login
/// could read the wrong one, and `move` would then delete the only good source.
#[tokio::test]
async fn moving_between_accounts_at_one_url_streams_the_file() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &[("docs/x", b"alice's file")]);
    let url = format!("http://{addr}{ROOT}");
    let alice = backend("alice", url.clone(), basic("alice"));
    let bob = backend("bob", url, basic("bob"));
    let rep = run(JobMode::Move, (alice, "docs"), (bob, "archive")).await;
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);

    assert_eq!(count(&st, "COPY"), 0);
    let g = st.lock().unwrap();
    assert_eq!(g.files[&format!("{ROOT}/archive/x")], b"alice's file");
    assert!(!g.files.contains_key(&format!("{ROOT}/docs/x")));
    // Each side used its own login.
    let login = |method: &str| {
        let r = g.requests_seen.iter().find(|r| r.0 == method).unwrap();
        r.2["authorization"].clone()
    };
    assert_ne!(login("GET"), login("PUT"));
}

#[tokio::test]
async fn a_server_without_copy_gets_streamed_files_and_is_asked_only_once() {
    for status in [StatusCode::METHOD_NOT_ALLOWED, StatusCode::NOT_IMPLEMENTED] {
        let (addr, st) = start_mock_dav().await;
        seed(&st, &[("in/a", b"data")]);
        st.lock().unwrap().scripted_responses.push_back((
            "COPY".into(),
            status,
            vec![],
            String::new(),
        ));
        let dav = backend("dav", format!("http://{addr}{ROOT}"), basic("alice"));
        for out in ["out1", "out2"] {
            let rep = run(JobMode::Copy, (dav.clone(), "in"), (dav.clone(), out)).await;
            assert!(rep.errors.is_empty(), "{status}: {:?}", rep.errors);
            assert_eq!(rep.server_side_copies, 0);
            let g = st.lock().unwrap();
            assert_eq!(g.files[&format!("{ROOT}/{out}/a")], b"data");
        }
        assert_eq!(count(&st, "COPY"), 1, "{status}");
    }
}

#[tokio::test]
async fn credentials_in_the_url_are_used_for_login_and_appear_nowhere_else() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &[("in/a", b"data")]);
    let mut cfg = WebdavConfig::new("dav", format!("http://alice:p%40ss@{addr}{ROOT}"));
    cfg.vendor = WebdavVendor::Nextcloud;
    cfg.chunked_upload_root = Some(format!(
        "http://alice:p%40ss@{addr}/remote.php/dav/uploads/alice"
    ));
    let shown = format!("{cfg:?}");
    assert!(!shown.contains("p%40ss"), "{shown}");
    let dav =
        WebdavBackend::new(cfg, HttpTransport::new(TransportConfig::default()).unwrap()).unwrap();
    let explicit = backend("other", format!("http://{addr}{ROOT}"), basic("alice"));
    assert_eq!(dav.endpoint_identity(), explicit.endpoint_identity());

    dav.server_side_copy(
        &dav.endpoint_identity(),
        &file("in/a"),
        &upload("out/a", 4, DstPrecondition::Any),
    )
    .await
    .unwrap()
    .expect("COPY result");
    let session = dav
        .begin_upload(&upload("out/big", 4, DstPrecondition::Any))
        .await
        .unwrap();
    assert!(!session.session_token.contains('@'));
    assert!(!session.backend_meta.contains("p%40ss"));

    let g = st.lock().unwrap();
    for (method, _, headers) in &g.requests_seen {
        // base64("alice:p@ss")
        assert_eq!(
            headers["authorization"], "Basic YWxpY2U6cEBzcw==",
            "{method}"
        );
        if let Some(dst) = headers.get("destination") {
            assert!(!dst.to_str().unwrap().contains('@'), "{method}: {dst:?}");
        }
    }
}

/// A directory another program removed after the listing is created again.
#[tokio::test]
async fn a_listed_directory_removed_before_the_write_is_recreated() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &[("in/a", b"data"), ("sync/d/old", b"old")]);
    st.lock().unwrap().enforce_parent_dir_on_put = true;
    let dav = backend("dav", format!("http://{addr}{ROOT}"), basic("alice"));
    let list = async || {
        let entries = dav
            .list_with_options(&RelPath::root(), &ListOptions::recursive())
            .await
            .unwrap();
        assert!(entries.all(|e| async move { e.is_ok() }).await);
    };
    let remove = || {
        let mut g = st.lock().unwrap();
        g.dirs.remove(&format!("{ROOT}/sync/d"));
        g.files.remove(&format!("{ROOT}/sync/d/old"));
    };
    let dir_exists = || st.lock().unwrap().dirs.contains(&format!("{ROOT}/sync/d"));

    // `PUT`: the engine has to send the body again, so the error is retryable.
    list().await;
    remove();
    let init = upload("sync/d/new", 4, DstPrecondition::Absent);
    let body = || {
        Box::pin(futures::stream::once(async {
            Ok(Bytes::from_static(b"data"))
        }))
    };
    let err = dav.put_single_shot(&init, body()).await.unwrap_err();
    assert!(err.is_retryable(), "{err:?}");
    dav.put_single_shot(&init, body()).await.unwrap();
    assert!(dir_exists());

    // `COPY` has no body and is repeated at once.
    remove();
    st.lock().unwrap().scripted_responses.push_back((
        "COPY".into(),
        StatusCode::CONFLICT,
        vec![],
        String::new(),
    ));
    dav.server_side_copy(
        &dav.endpoint_identity(),
        &file("in/a"),
        &upload("sync/d/copy", 4, DstPrecondition::Absent),
    )
    .await
    .unwrap()
    .expect("COPY result");
    assert_eq!(count(&st, "COPY"), 2);
    assert!(dir_exists());
}

/// Without the look before the `COPY`, `Overwrite: F` still protects a file created since.
#[tokio::test]
async fn copying_a_new_file_never_replaces_one_created_meanwhile() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &[("in/a", b"data"), ("out/a", b"someone else's")]);
    let dav = backend("dav", format!("http://{addr}{ROOT}"), basic("alice"));
    dav.server_side_copy(
        &dav.endpoint_identity(),
        &file("in/a"),
        &upload("out/a", 4, DstPrecondition::Absent),
    )
    .await
    .unwrap_err();
    let g = st.lock().unwrap();
    assert_eq!(g.files[&format!("{ROOT}/out/a")], b"someone else's");
}
