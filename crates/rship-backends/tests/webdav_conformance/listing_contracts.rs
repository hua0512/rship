//! C1 (missing root), C2 (non-recursive delete) and listing completeness: a WebDAV
//! listing that could not represent or reach something reports itself incomplete instead
//! of presenting a partial view as complete.

use crate::mock_server::{MockDavState, start_mock_dav};
use futures::StreamExt;
use rship_backends::webdav::{WebdavBackend, WebdavConfig, WebdavVendor};
use rship_core::backend::{BackendPath, StorageBackend};
use rship_core::buffer::BufferPool;
use rship_core::clock::SystemClock;
use rship_core::conformance::{
    assert_dir_delete_is_non_recursive, assert_missing_root_is_not_found,
};
use rship_core::engine::{CancelFlag, EngineConfig, TransferEngine};
use rship_core::path::RelPath;
use rship_core::state::JobMode;
use rship_core::types::EntryKind;
use rship_core::{Error, ErrorKind};
use rship_state::{SqliteSyncIndex, StateActor};
use rship_transport::{HttpTransport, TransportConfig};
use std::sync::{Arc, Mutex};

const ROOT: &str = "/remote.php/dav/files/alice";

fn backend_at(addr: &str, path: &str, transport: TransportConfig) -> WebdavBackend {
    let mut cfg = WebdavConfig::new("nc", format!("http://{addr}{path}"));
    cfg.vendor = WebdavVendor::Nextcloud;
    WebdavBackend::new(cfg, HttpTransport::new(transport).unwrap()).unwrap()
}

fn nc_backend(addr: &str) -> WebdavBackend {
    backend_at(addr, ROOT, TransportConfig::default())
}

async fn collect(backend: &WebdavBackend, prefix: &str) -> (Vec<String>, Vec<Error>) {
    let mut stream = backend
        .list_stream(&RelPath::parse(prefix).unwrap(), true)
        .await
        .expect("listing call");
    let mut paths = Vec::new();
    let mut errors = Vec::new();
    while let Some(item) = stream.next().await {
        match item {
            Ok(e) => paths.push(e.nfc_path.as_str().to_string()),
            Err(e) => errors.push(e),
        }
    }
    paths.sort();
    (paths, errors)
}

fn seed(st: &Arc<Mutex<MockDavState>>, dirs: &[&str], files: &[&str]) {
    let mut g = st.lock().unwrap();
    for d in dirs {
        g.dirs.insert(format!("{ROOT}/{d}"));
    }
    for f in files {
        g.files.insert(format!("{ROOT}/{f}"), f.as_bytes().to_vec());
    }
}

#[tokio::test]
async fn webdav_refused_self_blocks_listing_and_delete() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &["denied"], &["denied/keep"]);
    let backend = nc_backend(&addr);
    let dir = BackendPath::from_rel(RelPath::parse("denied").unwrap())
        .with_kind(Some(EntryKind::Directory));
    for status in [
        "<d:status>HTTP/1.1 403 Forbidden</d:status>",
        "<d:propstat><d:prop/><d:status>HTTP/1.1 423 Locked</d:status></d:propstat>",
        concat!(
            "<d:propstat><d:prop><d:getcontentlength>0</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>",
            "<d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 403 Forbidden</d:status></d:propstat>"
        ),
        // Without a status, only a value shows that the server returned the property: empty
        // elements are also how it names the ones it refused.
        "<d:propstat><d:prop><d:resourcetype/><d:getcontentlength/></d:prop></d:propstat>",
        "",
    ] {
        let reply = |properties: &str| {
            (
                "PROPFIND".into(),
                axum::http::StatusCode::MULTI_STATUS,
                vec![],
                format!(
                    r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{ROOT}/denied/</d:href>{properties}</d:response></d:multistatus>"#
                ),
            )
        };
        st.lock().unwrap().scripted_responses.extend([
            reply("<d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>"),
            reply(status), reply(status),
        ]);
        let (_, errors) = collect(&backend, "denied").await;
        let result = backend.delete(&dir).await;
        let g = st.lock().unwrap();
        assert!(!errors.is_empty(), "false empty listing for {status}");
        assert!(result.is_err());
        assert!(g.files.contains_key(&format!("{ROOT}/denied/keep")));
        assert!(!g.requests_seen.iter().any(|(m, _, _)| m == "DELETE"));
    }
}

#[tokio::test]
async fn webdav_file_length_must_be_known_even_for_empty_files() {
    let (addr, st) = start_mock_dav().await;
    let backend = nc_backend(&addr);
    let path = BackendPath::from_rel(RelPath::parse("f").unwrap());
    for len in ["", "invalid", "0"] {
        let xml = format!(
            r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>{ROOT}/f</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>{len}</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#
        );
        st.lock().unwrap().scripted_responses.push_back((
            "PROPFIND".into(),
            axum::http::StatusCode::MULTI_STATUS,
            vec![],
            xml,
        ));
        let result = backend.stat(&path).await;
        if len == "0" {
            assert_eq!(result.unwrap().unwrap().size, 0);
        } else {
            assert_eq!(result.unwrap_err().kind, ErrorKind::Protocol);
        }
    }
    let root = format!(
        r#"<d:response><d:href>{ROOT}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"#
    );
    let child = format!(
        r#"<d:response><d:href>{ROOT}/f</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"#
    );
    for extra in ["", child.as_str()] {
        st.lock().unwrap().scripted_responses.push_back((
            "PROPFIND".into(),
            axum::http::StatusCode::MULTI_STATUS,
            vec![],
            format!(r#"<d:multistatus xmlns:d="DAV:">{root}{extra}</d:multistatus>"#),
        ));
    }
    let (paths, errors) = collect(&backend, "").await;
    assert!(paths.is_empty());
    assert_eq!(errors[0].kind, ErrorKind::Protocol);
}

#[tokio::test]
async fn webdav_file_without_a_length_only_affects_itself() {
    let (addr, st) = start_mock_dav().await;
    seed(
        &st,
        &["in", "in/sub", "out"],
        &[
            "in/a.txt",
            "in/live.txt",
            "in/z.txt",
            "in/sub/deep.txt",
            "out/live.txt",
            "out/stale.txt",
        ],
    );
    st.lock()
        .unwrap()
        .omit_length
        .insert(format!("{ROOT}/in/live.txt"));
    let backend = Arc::new(nc_backend(&addr));
    let (paths, errors) = collect(&backend, "in").await;
    assert_eq!(paths, ["in/a.txt", "in/sub", "in/sub/deep.txt", "in/z.txt"]);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(errors[0].message().contains("in/live.txt"), "{errors:?}");

    // The rest of a sync goes ahead, and the incomplete listing deletes nothing.
    let engine = TransferEngine::new(
        backend.clone(),
        backend.clone(),
        Arc::new(StateActor::open_in_memory().unwrap()),
        BufferPool::new(512 * 1024, 256 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    );
    let mut cfg = EngineConfig::new("job-dav-length", JobMode::Sync, "nc:in", "nc:out");
    cfg.src_prefix = RelPath::parse("in").unwrap();
    cfg.dst_prefix = RelPath::parse("out").unwrap();
    let report = engine
        .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
        .await
        .unwrap();
    assert!(!report.errors.is_empty());
    let g = st.lock().unwrap();
    for file in ["a.txt", "z.txt", "sub/deep.txt", "live.txt", "stale.txt"] {
        assert!(
            g.files.contains_key(&format!("{ROOT}/out/{file}")),
            "{file}"
        );
    }
}

#[tokio::test]
async fn webdav_accepts_properties_without_a_status() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &["d", "d/sub"], &["d/f.txt", "d/sub/g.txt"]);
    st.lock().unwrap().omit_propstat_status = true;
    let backend = nc_backend(&addr);
    let (paths, errors) = collect(&backend, "d").await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(paths, ["d/f.txt", "d/sub", "d/sub/g.txt"]);
    let file = BackendPath::from_rel(RelPath::parse("d/f.txt").unwrap());
    assert_eq!(backend.stat(&file).await.unwrap().unwrap().size, 7);
    backend.delete(&file).await.unwrap();
    assert!(
        !st.lock()
            .unwrap()
            .files
            .contains_key(&format!("{ROOT}/d/f.txt"))
    );
}

#[tokio::test]
async fn webdav_unknown_resource_type_blocks_listing_and_stat() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &["denied"], &["denied/keep"]);
    let backend = nc_backend(&addr);
    let dir = RelPath::parse("denied").unwrap();
    let root = format!(
        r#"<d:response><d:href>{ROOT}/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"#
    );
    let reply = |responses: &str| {
        (
            "PROPFIND".into(),
            axum::http::StatusCode::MULTI_STATUS,
            vec![],
            format!(r#"<d:multistatus xmlns:d="DAV:">{responses}</d:multistatus>"#),
        )
    };
    for type_status in [
        "",
        "<d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 403 Forbidden</d:status></d:propstat>",
        "<d:propstat><d:prop><d:link><d:resourcetype/></d:link></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>",
    ] {
        let child = format!(
            r#"<d:response><d:href>{ROOT}/denied/</d:href><d:propstat><d:prop><d:getcontentlength>0</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>{type_status}</d:response>"#
        );
        st.lock().unwrap().scripted_responses.extend([
            reply(&root),
            reply(&format!("{root}{child}")),
            reply(&child),
            reply(&child),
        ]);
        let (paths, errors) = collect(&backend, "").await;
        assert!(paths.is_empty(), "unknown type emitted as {paths:?}");
        assert_eq!(errors[0].kind, ErrorKind::Protocol);
        assert_eq!(
            backend
                .stat(&BackendPath::from_rel(dir.clone()))
                .await
                .unwrap_err()
                .kind,
            ErrorKind::Protocol
        );
        assert!(
            backend.list_stream(&dir, true).await.is_err(),
            "unknown root type yielded a complete empty listing"
        );
    }
    let refused = format!(
        r#"<d:response><d:href>{ROOT}/denied/</d:href><d:propstat><d:prop><d:resourcetype/></d:prop><d:status>HTTP/1.1 403 Forbidden</d:status></d:propstat></d:response>"#
    );
    st.lock()
        .unwrap()
        .scripted_responses
        .push_back(reply(&refused));
    assert_eq!(
        backend
            .stat(&BackendPath::from_rel(dir))
            .await
            .unwrap_err()
            .kind,
        ErrorKind::PermissionDenied
    );
}

#[tokio::test]
async fn webdav_explicit_mkdir_recreates_removed_ancestors() {
    let (addr, st) = start_mock_dav().await;
    let backend = nc_backend(&addr);
    let a = RelPath::parse("parent/a").unwrap();
    let b = RelPath::parse("parent/b").unwrap();
    backend.mkdir(&a).await.unwrap();
    backend.mkdir(&b).await.unwrap();
    {
        let mut g = st.lock().unwrap();
        for dir in ["parent/a", "parent/b", "parent"] {
            assert!(g.dirs.remove(&format!("{ROOT}/{dir}")));
        }
        g.requests_seen.clear();
    }
    tokio::try_join!(backend.mkdir(&a), backend.mkdir(&b)).unwrap();
    {
        let g = st.lock().unwrap();
        for dir in ["parent", "parent/a", "parent/b"] {
            let target = format!("{ROOT}/{dir}");
            assert!(g.dirs.contains(&target), "mkdir did not restore {target}");
            // At most one attempt under the parent that is gone, and one after restoring it.
            let attempts = g
                .requests_seen
                .iter()
                .filter(|(method, path, _)| {
                    method == "MKCOL" && path.trim_end_matches('/') == target
                })
                .count();
            assert!((1..=2).contains(&attempts), "{attempts} MKCOL of {target}");
        }
    }
    assert!(st.lock().unwrap().dirs.remove(&format!("{ROOT}/parent/a")));
    backend.mkdir(&a).await.unwrap();
    assert!(
        st.lock()
            .unwrap()
            .dirs
            .contains(&format!("{ROOT}/parent/a"))
    );
    {
        let mut g = st.lock().unwrap();
        let target = format!("{ROOT}/parent/a");
        assert!(g.dirs.remove(&target));
        g.files.insert(target, b"keep".to_vec());
    }
    assert!(backend.mkdir(&a).await.is_err());
    assert_eq!(
        st.lock().unwrap().files[&format!("{ROOT}/parent/a")],
        b"keep"
    );
}

#[tokio::test]
async fn webdav_explicit_mkdir_does_not_probe_cached_ancestors() {
    let (addr, st) = start_mock_dav().await;
    let backend = nc_backend(&addr);
    let parent = RelPath::parse("a/b/c/d").unwrap();
    backend.mkdir(&parent).await.unwrap();
    let requests = |st: &Arc<Mutex<MockDavState>>| {
        let mut g = st.lock().unwrap();
        std::mem::take(&mut g.requests_seen)
            .into_iter()
            .map(|(method, path, _)| format!("{method} {}", &path[ROOT.len()..]))
            .collect::<Vec<_>>()
    };
    requests(&st);
    for i in 0..3 {
        backend
            .mkdir(&parent.join(&format!("dir{i}")).unwrap())
            .await
            .unwrap();
    }
    assert_eq!(
        requests(&st),
        [
            "MKCOL /a/b/c/d/dir0/",
            "MKCOL /a/b/c/d/dir1/",
            "MKCOL /a/b/c/d/dir2/"
        ]
    );
    // A directory made before is checked itself, not its ancestors.
    backend.mkdir(&parent).await.unwrap();
    assert_eq!(requests(&st), ["PROPFIND /a/b/c/d/"]);
}

#[tokio::test]
async fn webdav_independent_mkdir_requests_overlap() {
    let (addr, st) = start_mock_dav().await;
    st.lock().unwrap().mkdir_barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));
    let backend = nc_backend(&addr);
    let a = RelPath::parse("a").unwrap();
    let b = RelPath::parse("b").unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::try_join!(backend.mkdir(&a), backend.mkdir(&b))
    })
    .await
    .unwrap()
    .unwrap();
}

#[tokio::test]
async fn webdav_retry_delete_rechecks_children_without_etag() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &["race"], &[]);
    {
        let mut g = st.lock().unwrap();
        g.before_next_delete_create = Some(format!("{ROOT}/race/keep"));
        g.fail_after_concurrent_create = true;
        g.omit_etag = true;
    }
    let backend = nc_backend(&addr);
    let err = backend
        .delete(
            &BackendPath::from_rel(RelPath::parse("race").unwrap())
                .with_kind(Some(EntryKind::Directory)),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty);
    let g = st.lock().unwrap();
    assert!(g.files.contains_key(&format!("{ROOT}/race/keep")));
    assert_eq!(
        g.requests_seen
            .iter()
            .filter(|(m, _, _)| m == "DELETE")
            .count(),
        1
    );
}

#[tokio::test]
async fn webdav_meets_missing_root_and_non_recursive_delete_contracts() {
    let (addr, st) = start_mock_dav().await;
    let backend: Arc<dyn StorageBackend> = Arc::new(nc_backend(&addr));
    assert_missing_root_is_not_found(backend.clone()).await;
    assert_dir_delete_is_non_recursive(backend.clone(), SystemClock::shared()).await;

    // A file path whose target is now a non-empty collection is not deleted either.
    seed(&st, &["swapped"], &["swapped/keep.txt"]);
    let err = backend
        .delete(
            &BackendPath::from_rel(RelPath::parse("swapped").unwrap())
                .with_kind(Some(EntryKind::File)),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty, "{err:?}");
    assert!(
        st.lock()
            .unwrap()
            .files
            .contains_key(&format!("{ROOT}/swapped/keep.txt"))
    );

    // A remote whose URL has a typo is NotFound from the call, never an empty tree.
    let typo = backend_at(&addr, &format!("{ROOT}/photso"), TransportConfig::default());
    match typo.list_stream(&RelPath::root(), true).await {
        Err(e) => {
            assert_eq!(e.kind, ErrorKind::NotFound, "{e:?}");
            assert!(e.message().contains("photso"), "{e}");
        }
        Ok(_) => panic!("listing a missing WebDAV root must fail with NotFound"),
    }
}

#[tokio::test]
async fn webdav_listing_reports_vanished_and_refused_children_as_incomplete() {
    let (addr, st) = start_mock_dav().await;
    seed(
        &st,
        &["a", "a/ok", "a/gone", "a/secret"],
        &["a/x.txt", "a/ok/y.txt", "a/gone/z.txt", "a/locked.txt"],
    );
    {
        let mut g = st.lock().unwrap();
        // Listed by its parent, deleted before its own PROPFIND.
        g.vanish_on_depth1.insert(format!("{ROOT}/a/gone"));
        g.refused_children
            .insert(format!("{ROOT}/a/locked.txt"), 423);
        g.refused_children.insert(format!("{ROOT}/a/secret"), 403);
    }
    let backend = nc_backend(&addr);

    let (paths, errors) = collect(&backend, "a").await;
    assert_eq!(paths, ["a/gone", "a/ok", "a/ok/y.txt", "a/x.txt"]);
    let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("/a/gone/") && m.contains("vanished")),
        "{messages:#?}"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.contains("no properties") && m.contains("HTTP 4")),
        "{messages:#?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("1 more children")),
        "{messages:#?}"
    );

    // A collection whose only child the server refuses to describe is still not empty.
    seed(&st, &["b"], &["b/hidden.txt"]);
    st.lock()
        .unwrap()
        .refused_children
        .insert(format!("{ROOT}/b/hidden.txt"), 403);
    let err = backend
        .delete(
            &BackendPath::from_rel(RelPath::parse("b").unwrap())
                .with_kind(Some(EntryKind::Directory)),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty, "{err:?}");
    assert!(
        st.lock()
            .unwrap()
            .files
            .contains_key(&format!("{ROOT}/b/hidden.txt"))
    );

    // A Depth: 1 reply that leaves out the listed collection itself is not trusted.
    st.lock().unwrap().omit_self_in_depth1 = true;
    let (_, errors) = collect(&backend, "a/ok").await;
    assert!(
        errors.iter().any(|e| e
            .message()
            .contains("did not describe the collection itself")),
        "{errors:?}"
    );
}

#[tokio::test]
async fn webdav_rewritten_href_prefix_is_a_configuration_error_not_an_empty_listing() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &["photos"], &["photos/1.jpg", "photos/2.jpg"]);
    // A reverse proxy serves the share under `/remote.php/dav/files/alice` but the server
    // reports hrefs under its own prefix.
    st.lock().unwrap().href_prefix_rewrite = Some((ROOT.into(), "/dav/files/alice".into()));
    let backend = nc_backend(&addr);

    let err = match backend.list_stream(&RelPath::root(), true).await {
        Err(e) => e,
        Ok(_) => panic!("hrefs outside the base path must not list as an empty tree"),
    };
    assert_eq!(err.kind, ErrorKind::Config, "{err:?}");
    let msg = err.message();
    assert!(msg.contains("/dav/files/alice/"), "{msg}");
    assert!(msg.contains(ROOT), "{msg}");

    // Same when only the children are reported under another prefix (the listed
    // collection itself maps).
    let rewritten_children = format!("{ROOT}/photos/");
    st.lock().unwrap().href_prefix_rewrite = Some((rewritten_children, "/elsewhere/".into()));
    let (paths, errors) = collect(&backend, "photos").await;
    assert!(paths.is_empty(), "{paths:?}");
    let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("/elsewhere/") && m.contains("configured base path")),
        "{messages:#?}"
    );
    assert!(
        messages.iter().any(|m| m.contains("1 more hrefs")),
        "{messages:#?}"
    );
}

#[tokio::test]
async fn webdav_lists_a_huge_flat_directory_by_streaming_its_propfind() {
    let (addr, st) = start_mock_dav().await;
    {
        let mut g = st.lock().unwrap();
        g.dirs.insert(format!("{ROOT}/huge"));
        for i in 0..20_000 {
            g.files
                .insert(format!("{ROOT}/huge/file-{i:05}.bin"), Vec::new());
        }
    }
    // The buffered control-plane body cap (here 256 KiB) no longer applies to the listing:
    // its ~10 MB multistatus is parsed as it streams in.
    let backend = backend_at(
        &addr,
        ROOT,
        TransportConfig::default().with_max_control_response_bytes(256 * 1024),
    );
    let (paths, errors) = collect(&backend, "huge").await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(paths.len(), 20_000);
}

#[tokio::test]
async fn webdav_listing_survives_a_reset_propfind_body_without_duplicates() {
    let (addr, st) = start_mock_dav().await;
    {
        let mut g = st.lock().unwrap();
        g.dirs.insert(format!("{ROOT}/r"));
        for i in 0..300 {
            g.files
                .insert(format!("{ROOT}/r/f{i:03}.txt"), b"x".to_vec());
        }
        // The first Depth: 1 body is cut after ~100 responses; the retry streams it whole.
        g.propfind_reset_once = Some((format!("{ROOT}/r"), 60_000));
    }
    let backend = nc_backend(&addr);
    let (paths, errors) = collect(&backend, "r").await;
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(paths.len(), 300);
    let mut dedup = paths.clone();
    dedup.dedup();
    assert_eq!(dedup.len(), 300, "entries were emitted twice");
    let g = st.lock().unwrap();
    assert!(g.propfind_reset_once.is_none());
    let depth1 = g
        .requests_seen
        .iter()
        .filter(|(m, p, h)| {
            m == "PROPFIND" && p.ends_with("/r/") && h.get("depth").is_some_and(|d| d == "1")
        })
        .count();
    assert_eq!(depth1, 2, "the cut body must have been retried once");
}

#[tokio::test]
async fn webdav_delete_refuses_a_child_created_between_its_check_and_the_delete() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &["race"], &[]);
    st.lock().unwrap().before_next_delete_create = Some(format!("{ROOT}/race/new.txt"));
    let backend = nc_backend(&addr);

    let err = backend
        .delete(
            &BackendPath::from_rel(RelPath::parse("race").unwrap())
                .with_kind(Some(EntryKind::Directory)),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty, "{err:?}");
    let g = st.lock().unwrap();
    assert!(g.files.contains_key(&format!("{ROOT}/race/new.txt")));
    assert!(g.dirs.contains(&format!("{ROOT}/race")));
    // The DELETE was conditional on the collection's ETag.
    assert!(
        g.requests_seen
            .iter()
            .any(|(m, _, h)| m == "DELETE" && h.contains_key("if-match"))
    );
}

#[tokio::test]
async fn webdav_delete_works_on_a_server_whose_if_match_never_matches() {
    let (addr, st) = start_mock_dav().await;
    seed(&st, &["empty"], &["file.txt"]);
    st.lock().unwrap().if_match_always_fails = true;
    let backend = nc_backend(&addr);
    backend
        .delete(&BackendPath::from_rel(RelPath::parse("file.txt").unwrap()))
        .await
        .unwrap();
    backend
        .delete(&BackendPath::from_rel(RelPath::parse("empty").unwrap()))
        .await
        .unwrap();
    let g = st.lock().unwrap();
    assert!(!g.files.contains_key(&format!("{ROOT}/file.txt")));
    assert!(!g.dirs.contains(&format!("{ROOT}/empty")));
}
