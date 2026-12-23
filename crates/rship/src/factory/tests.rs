#[allow(unused_imports)]
use super::*;
#[allow(unused_imports)]
use rship_core::ErrorKind;

#[cfg(feature = "http")]
mod mock_http {
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    #[derive(Clone, Debug)]
    pub(super) struct RecordedReq {
        pub method: String,
        pub target: String,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
    }

    impl RecordedReq {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }

        pub fn path(&self) -> &str {
            self.target
                .split_once('?')
                .map(|(p, _)| p)
                .unwrap_or(&self.target)
        }

        pub fn query(&self) -> &str {
            self.target.split_once('?').map(|(_, q)| q).unwrap_or("")
        }
    }

    pub(super) struct MockServer {
        pub base_url: String,
        pub requests: Arc<Mutex<Vec<RecordedReq>>>,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    pub(super) async fn start<F>(handler: F) -> MockServer
    where
        F: Fn(&RecordedReq) -> (u16, Vec<(&'static str, String)>, Vec<u8>) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let requests_c = requests.clone();
        let handler = Arc::new(handler);
        let (tx, mut rx) = tokio::sync::oneshot::channel::<()>();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let reqs = requests_c.clone();
                        let h = handler.clone();
                        tokio::spawn(async move {
                            let (reader, mut writer) = stream.into_split();
                            let mut buf = BufReader::new(reader);
                            let mut req_line = String::new();
                            match buf.read_line(&mut req_line).await {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {}
                            }
                            let mut parts = req_line.trim_end_matches(['\r', '\n']).splitn(3, ' ');
                            let method = parts.next().unwrap_or("").to_string();
                            let target = parts.next().unwrap_or("").to_string();
                            let mut headers = Vec::new();
                            let mut content_len: usize = 0;
                            loop {
                                let mut hline = String::new();
                                if buf.read_line(&mut hline).await.unwrap_or(0) == 0 {
                                    break;
                                }
                                let trimmed = hline.trim_end_matches(['\r', '\n']);
                                if trimmed.is_empty() {
                                    break;
                                }
                                if let Some((k, v)) = trimmed.split_once(':') {
                                    let k = k.trim().to_string();
                                    let v = v.trim().to_string();
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.parse().unwrap_or(0);
                                    }
                                    headers.push((k, v));
                                }
                            }
                            let mut body = vec![0u8; content_len];
                            if content_len > 0 && buf.read_exact(&mut body).await.is_err() {
                                return;
                            }
                            let rec = RecordedReq {
                                method,
                                target,
                                headers,
                                body,
                            };
                            let (status, resp_headers, resp_body) = h(&rec);
                            reqs.lock().unwrap().push(rec);
                            let mut resp = format!(
                                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                                resp_body.len()
                            );
                            for (hk, hv) in resp_headers {
                                resp.push_str(&format!("{hk}: {hv}\r\n"));
                            }
                            resp.push_str("\r\n");
                            if writer.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                            if writer.write_all(&resp_body).await.is_err() {
                                return;
                            }
                            let _ = writer.flush().await;
                        });
                    }
                }
            }
        });

        MockServer {
            base_url: format!("http://{addr}"),
            requests,
            _shutdown: tx,
        }
    }
}

#[cfg(feature = "local")]
#[tokio::test]
async fn local_remote_config_wires_windows_safe_encoding_roundtrip_and_rejects_invalid() {
    use futures::StreamExt;
    use rship_core::backend::ListOptions;

    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("plain.txt"), b"hello-windows-safe").unwrap();

    let client = crate::RshipClient::builder()
        .ephemeral()
        .remote(
            "ws",
            crate::config::LocalRemoteConfig::new(&dst).with_encoding("windows_safe"),
        )
        .build()
        .unwrap();

    client
        .copy_file(src.join("plain.txt").as_path(), "ws:CON.txt")
        .run()
        .await
        .unwrap();
    client
        .copy_file(src.join("plain.txt").as_path(), "ws:a:b?.txt")
        .run()
        .await
        .unwrap();

    assert!(dst.join("^43ON.txt").exists());
    assert!(dst.join("a^3Ab^3F.txt").exists());

    let st = client.stat("ws:a:b?.txt").await.unwrap().unwrap();
    assert_eq!(st.size, 18);

    let entries: Vec<_> = client
        .list("ws:", &ListOptions::shallow())
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    let names: Vec<&str> = entries.iter().map(|e| e.nfc_path.as_str()).collect();
    assert!(names.contains(&"CON.txt"), "got {names:?}");
    assert!(names.contains(&"a:b?.txt"), "got {names:?}");

    let bad_cfg = AppConfig::new().with_remote(
        "bad_loc",
        crate::config::LocalRemoteConfig::new(&dst).with_encoding("bogus_encoding"),
    );
    let paths = AppPaths::new(tmp.path().join("c.toml"), tmp.path().join("s"));
    let ctx = ResolveContext::new(&bad_cfg, &paths);
    let err = resolve_backend("bad_loc:", &ctx)
        .err()
        .expect("invalid encoding must fail");
    assert_eq!(err.kind, ErrorKind::Config);
}

#[cfg(feature = "http")]
#[test]
fn static_bearer_auth_takes_principal_first_and_token_second() {
    use rship_transport::oauth::OAuthProvider;
    let auth = rship_transport::oauth::StaticBearerAuth::new("remote-principal", "secret-tok");
    assert_eq!(auth.principal(), "remote-principal");
    let dbg = format!("{auth:?}");
    assert!(dbg.contains("remote-principal"));
    assert!(!dbg.contains("secret-tok"));
}

#[cfg(feature = "gdrive")]
#[tokio::test]
async fn gdrive_factory_wires_trash_default_true_scope_aliases_filters_and_static_bearer() {
    use futures::StreamExt;
    use rship_core::backend::ListOptions;

    let srv = mock_http::start(|req| {
        if req.method == "GET" && req.path() == "/files" {
            let q = req.query();
            if q.contains("hello.txt") {
                let body = serde_json::to_vec(&serde_json::json!({
                    "files": [{
                        "id": "file-1",
                        "name": "hello.txt",
                        "mimeType": "text/plain",
                        "size": "5",
                        "parents": ["root"]
                    }]
                }))
                .unwrap();
                return (
                    200,
                    vec![("Content-Type", "application/json".to_string())],
                    body,
                );
            }
            return (
                200,
                vec![("Content-Type", "application/json".to_string())],
                br#"{"files":[]}"#.to_vec(),
            );
        }
        if req.method == "PATCH" && req.path() == "/files/file-1" {
            return (
                200,
                vec![("Content-Type", "application/json".to_string())],
                br#"{"id":"file-1","trashed":true}"#.to_vec(),
            );
        }
        if req.method == "DELETE" && req.path() == "/files/file-1" {
            return (204, vec![], vec![]);
        }
        (404, vec![], vec![])
    })
    .await;

    let client = crate::RshipClient::builder()
        .ephemeral()
        .allow_changes_feed(false)
        .remote(
            "gd_default",
            crate::config::GdriveRemoteConfig::new()
                .with_api_base_url(&srv.base_url)
                .with_access_token("secret-gd-token")
                .with_scope("readonly"),
        )
        .remote(
            "gd_perm",
            crate::config::GdriveRemoteConfig::new()
                .with_api_base_url(&srv.base_url)
                .with_access_token("secret-gd-token-2")
                .with_use_trash(false)
                .with_shared_with_me(true)
                .with_trashed_only(true),
        )
        .build()
        .unwrap();

    let (b_def, _) = client.resolve("gd_default:").unwrap();
    assert!(!b_def.endpoint_identity().contains("secret-gd-token"));

    // Default use_trash = None -> PATCH trashed=true, and StaticBearerAuth sends Bearer token.
    client.delete("gd_default:hello.txt").await.unwrap();
    {
        let reqs = srv.requests.lock().unwrap();
        assert!(reqs.iter().any(|r| {
            r.method == "PATCH"
                && r.path() == "/files/file-1"
                && r.header("authorization") == Some("Bearer secret-gd-token")
                && std::str::from_utf8(&r.body)
                    .unwrap_or("")
                    .contains("\"trashed\":true")
        }));
    }
    srv.requests.lock().unwrap().clear();

    // Explicit use_trash = false -> DELETE.
    client.delete("gd_perm:hello.txt").await.unwrap();
    {
        let reqs = srv.requests.lock().unwrap();
        assert!(
            reqs.iter()
                .any(|r| r.method == "DELETE" && r.path() == "/files/file-1")
        );
    }
    srv.requests.lock().unwrap().clear();

    // shared_with_me + trashed_only appear in Drive q= query.
    let _ = client
        .list("gd_perm:", &ListOptions::shallow())
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    {
        let reqs = srv.requests.lock().unwrap();
        let list_req = reqs.iter().find(|r| r.path() == "/files").unwrap();
        assert!(list_req.query().contains("sharedWithMe"));
        assert!(list_req.query().contains("trashed"));
    }

    // Verify resolve_gdrive_scope expands aliases cleanly in build_gdrive.
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("c.toml"), tmp.path().join("s"));
    let transport = rship_transport::HttpTransport::new(Default::default()).unwrap();
    let cfg = AppConfig::new();
    let ctx = ResolveContext::new(&cfg, &paths).with_transport(&transport);
    let gd_ro = crate::config::GdriveRemoteConfig::new()
        .with_scope("readonly")
        .with_access_token("t");
    let _ = build_gdrive(&ctx, "gd_ro", &gd_ro).unwrap();
    assert_eq!(
        rship_backends::gdrive::resolve_gdrive_scope("readonly"),
        "https://www.googleapis.com/auth/drive.readonly"
    );
}

#[cfg(feature = "onedrive")]
#[tokio::test]
async fn onedrive_factory_wires_region_drive_type_chunk_size_and_static_bearer() {
    let srv = mock_http::start(|req| {
        if req.method == "GET" && req.path() == "/me/drive" {
            return (
                200,
                vec![("Content-Type", "application/json".to_string())],
                br#"{"quota":{"total":100,"used":20,"remaining":80}}"#.to_vec(),
            );
        }
        (404, vec![], vec![])
    })
    .await;

    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("c.toml"), tmp.path().join("s"));
    let transport = rship_transport::HttpTransport::new(Default::default()).unwrap();
    let cfg = AppConfig::new();
    let ctx = ResolveContext::new(&cfg, &paths).with_transport(&transport);

    // Sovereign region = cn selects 21Vianet Graph endpoint & static bearer principal.
    let od_cn = crate::config::OnedriveRemoteConfig::new()
        .with_region("cn")
        .with_drive_type("business")
        .with_chunk_size(5 * 1024 * 1024)
        .with_access_token("od-secret-tok");
    let b_cn = build_onedrive(&ctx, "od_cn", &od_cn).unwrap();
    assert!(
        b_cn.endpoint_identity()
            .contains("microsoftgraph.chinacloudapi.cn")
    );
    assert!(!b_cn.endpoint_identity().contains("od-secret-tok"));
    assert_eq!(b_cn.capabilities().default_chunk_size, 5 * 1024 * 1024);
    assert!(b_cn.capabilities().hashes.is_empty());

    // Explicit api_base_url overrides region endpoint and sends StaticBearerAuth header.
    let client = crate::RshipClient::builder()
        .ephemeral()
        .remote(
            "od_override",
            crate::config::OnedriveRemoteConfig::new()
                .with_region("cn")
                .with_api_base_url(&srv.base_url)
                .with_access_token("od-wire-tok"),
        )
        .build()
        .unwrap();
    let quota = client.about("od_override:").await.unwrap().unwrap();
    assert_eq!(quota.total_bytes, Some(100));
    let reqs = srv.requests.lock().unwrap();
    assert_eq!(reqs[0].header("authorization"), Some("Bearer od-wire-tok"));

    // Invalid region / drive_type / chunk_size fail with ErrorKind::Config.
    assert_eq!(
        build_onedrive(
            &ctx,
            "bad",
            &crate::config::OnedriveRemoteConfig::new()
                .with_region("mars")
                .with_access_token("t"),
        )
        .err()
        .expect("invalid region must fail")
        .kind,
        ErrorKind::Config
    );
    assert_eq!(
        build_onedrive(
            &ctx,
            "bad",
            &crate::config::OnedriveRemoteConfig::new()
                .with_drive_type("invalid")
                .with_access_token("t"),
        )
        .err()
        .expect("invalid drive_type must fail")
        .kind,
        ErrorKind::Config
    );
    assert_eq!(
        build_onedrive(
            &ctx,
            "bad",
            &crate::config::OnedriveRemoteConfig::new()
                .with_drive_type("personal")
                .with_accept_rewritten_office_uploads(true)
                .with_access_token("t"),
        )
        .err()
        .expect("accepting rewritten uploads on a personal drive must fail")
        .kind,
        ErrorKind::Config
    );
    build_onedrive(
        &ctx,
        "sp",
        &crate::config::OnedriveRemoteConfig::new()
            .with_drive_type("documentLibrary")
            .with_accept_rewritten_office_uploads(true)
            .with_access_token("t"),
    )
    .expect("documentLibrary remote accepts the setting");
    assert_eq!(
        build_onedrive(
            &ctx,
            "bad",
            &crate::config::OnedriveRemoteConfig::new()
                .with_chunk_size(12345)
                .with_access_token("t"),
        )
        .err()
        .expect("invalid chunk_size must fail")
        .kind,
        ErrorKind::Config
    );
}

#[cfg(feature = "dropbox")]
#[tokio::test]
async fn dropbox_factory_wires_team_headers_shared_folders_and_static_bearer() {
    let srv = mock_http::start(|req| {
        if req.method == "POST" && req.path() == "/files/list_folder" {
            return (
                200,
                vec![("Content-Type", "application/json".to_string())],
                br#"{"entries":[],"cursor":"c","has_more":false}"#.to_vec(),
            );
        }
        (404, vec![], vec![])
    })
    .await;

    let client = crate::RshipClient::builder()
        .ephemeral()
        .remote(
            "dbx_team",
            crate::config::DropboxRemoteConfig::new()
                .with_api_base_url(&srv.base_url)
                .with_access_token("dbx-wire-tok")
                .with_root_namespace("12345")
                .with_impersonate("dbmid:user1")
                .with_shared_folders(true),
        )
        .build()
        .unwrap();

    let (b, _) = client.resolve("dbx_team:").unwrap();
    assert!(!b.endpoint_identity().contains("dbx-wire-tok"));

    use futures::StreamExt;
    let _ = client
        .list("dbx_team:", &rship_core::backend::ListOptions::shallow())
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    let reqs = srv.requests.lock().unwrap();
    let req = reqs
        .iter()
        .find(|r| r.path() == "/files/list_folder")
        .unwrap();
    assert_eq!(req.header("authorization"), Some("Bearer dbx-wire-tok"));
    assert!(
        req.header("dropbox-api-path-root")
            .is_some_and(|v| v.contains("12345"))
    );
    assert_eq!(req.header("dropbox-api-select-user"), Some("dbmid:user1"));
}

#[cfg(feature = "gcs")]
#[tokio::test]
async fn gcs_factory_wires_endpoint_user_project_scope_env_auth_and_static_bearer() {
    let srv = mock_http::start(|req| {
        if req.method == "GET" && req.path() == "/storage/v1/b/my-b/o/obj.txt" {
            let body = serde_json::to_vec(&serde_json::json!({
                "name": "obj.txt",
                "size": "4",
                "updated": "2026-01-01T00:00:00Z",
                "generation": "1"
            }))
            .unwrap();
            return (
                200,
                vec![("Content-Type", "application/json".to_string())],
                body,
            );
        }
        (404, vec![], vec![])
    })
    .await;

    let client = crate::RshipClient::builder()
        .ephemeral()
        .remote(
            "gcs_ep",
            crate::config::GcsRemoteConfig::new()
                .with_bucket("my-b")
                .with_endpoint(&srv.base_url)
                .with_user_project("pay-proj")
                .with_scope("read_only")
                .with_access_token("gcs-wire-tok"),
        )
        .build()
        .unwrap();

    let (b, _) = client.resolve("gcs_ep:").unwrap();
    assert!(!b.endpoint_identity().contains("gcs-wire-tok"));

    let st = client.stat("gcs_ep:obj.txt").await.unwrap().unwrap();
    assert_eq!(st.size, 4);
    {
        let reqs = srv.requests.lock().unwrap();
        let req = reqs
            .iter()
            .find(|r| r.path() == "/storage/v1/b/my-b/o/obj.txt")
            .unwrap();
        assert_eq!(req.header("authorization"), Some("Bearer gcs-wire-tok"));
        assert!(req.query().contains("userProject=pay-proj"));
    }

    // env_auth = true without explicit credentials fails with ErrorKind::Unsupported.
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("c.toml"), tmp.path().join("s"));
    let transport = rship_transport::HttpTransport::new(Default::default()).unwrap();
    let cfg = AppConfig::new();
    let ctx = ResolveContext::new(&cfg, &paths).with_transport(&transport);
    let env_only = crate::config::GcsRemoteConfig::new()
        .with_bucket("b")
        .with_env_auth(true);
    let err = build_gcs(&ctx, "gcs_env", &env_only, "b")
        .err()
        .expect("env_auth without explicit auth must fail");
    assert_eq!(err.kind, ErrorKind::Unsupported);
}

#[cfg(feature = "azureblob")]
#[test]
fn azureblob_factory_infers_container_account_and_endpoint_from_sas_url() {
    let azurite_cfg: RemoteConfig = crate::config::AzureblobRemoteConfig::new()
        .with_sas_url("http://127.0.0.1:10000/devstoreaccount1/mycont?sv=2023-11-03&sig=x")
        .into();
    let (unit, rel) = extract_remote_unit(
        "az_azurite",
        &azurite_cfg,
        RelPath::parse("dir/f.txt").unwrap(),
    )
    .unwrap();
    assert_eq!(unit.as_deref(), Some("mycont"));
    assert_eq!(rel.as_str(), "dir/f.txt");

    let vh_cfg: RemoteConfig = crate::config::AzureblobRemoteConfig::new()
        .with_sas_url("https://myacct.blob.core.windows.net/pubcont?sv=2023-11-03&sig=x")
        .into();
    let (unit2, rel2) = extract_remote_unit("az_vh", &vh_cfg, RelPath::root()).unwrap();
    assert_eq!(unit2.as_deref(), Some("pubcont"));
    assert!(rel2.is_root());

    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("c.toml"), tmp.path().join("s"));
    let transport = rship_transport::HttpTransport::new(Default::default()).unwrap();
    let app_cfg = AppConfig::new();
    let ctx = ResolveContext::new(&app_cfg, &paths).with_transport(&transport);
    let (b1, _) = build_remote_backend("az_azurite", &azurite_cfg, RelPath::root(), &ctx).unwrap();
    assert!(b1.endpoint_identity().contains("127.0.0.1:10000"));
    assert!(b1.endpoint_identity().contains("mycont"));
}

#[cfg(feature = "azureblob")]
#[test]
fn azureblob_extract_remote_unit_handles_whitespace_container_and_anonymous_sas_url() {
    let inline_sas = "http://127.0.0.1:10000/devstoreaccount1/mycont?sv=2023-11-03&sig=x";
    let none_cfg: RemoteConfig = crate::config::AzureblobRemoteConfig::new()
        .with_sas_url(inline_sas)
        .into();
    let ws_cfg: RemoteConfig = crate::config::AzureblobRemoteConfig::new()
        .with_container("   ")
        .with_sas_url(inline_sas)
        .into();

    for cfg in [&none_cfg, &ws_cfg] {
        let (u_root, r_root) = extract_remote_unit("az_inline", cfg, RelPath::root()).unwrap();
        assert_eq!(u_root.as_deref(), Some("mycont"));
        assert!(r_root.is_root());

        let (u_sub, r_sub) =
            extract_remote_unit("az_inline", cfg, RelPath::parse("sub/file.txt").unwrap()).unwrap();
        assert_eq!(u_sub.as_deref(), Some("mycont"));
        assert_eq!(r_sub.as_str(), "sub/file.txt");
    }

    // Anonymous mode must ignore sas_url in extract_remote_unit just like build_remote_backend.
    let anon_cfg: RemoteConfig = crate::config::AzureblobRemoteConfig::new()
        .with_anonymous(true)
        .with_sas_url(inline_sas)
        .into();
    let err = extract_remote_unit("az_anon", &anon_cfg, RelPath::root())
        .expect_err("anonymous azureblob without container must reject root target");
    assert_eq!(err.kind, ErrorKind::Config);

    // Repeated RshipClient::resolve calls with whitespace container must cache-hit cleanly.
    let client = crate::RshipClient::builder()
        .ephemeral()
        .remote(
            "az_ws",
            crate::config::AzureblobRemoteConfig::new()
                .with_container("  ")
                .with_sas_url(inline_sas),
        )
        .build()
        .unwrap();
    let (b1, r1) = client.resolve("az_ws:sub/file.txt").unwrap();
    let (b2, r2) = client.resolve("az_ws:sub/file.txt").unwrap();
    assert_eq!(r1.as_str(), "sub/file.txt");
    assert_eq!(r2.as_str(), "sub/file.txt");
    assert!(Arc::ptr_eq(&b1, &b2));
}

#[cfg(all(feature = "azureblob", feature = "keyring"))]
#[test]
fn azureblob_keyring_sas_url_infers_container_and_preserves_cached_rel_path() {
    // Headless CI runners (e.g. Linux without a Secret Service) have no usable
    // OS keyring store, so this end-to-end keyring test cannot run there.
    if keyring::Entry::store_status().is_err() {
        eprintln!("skipping: OS keyring store unavailable on this platform");
        return;
    }

    struct KeyringGuard(String);
    impl Drop for KeyringGuard {
        fn drop(&mut self) {
            crate::secrets::delete_secret_if_ref(&self.0);
        }
    }

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let slot = format!("test.m5a.az_sas.{}.{}", std::process::id(), nanos);
    let keyring_ref = format!("{}{}", crate::secrets::KEYRING_PREFIX, slot);
    let _guard = KeyringGuard(keyring_ref.clone());

    let stored_ref = crate::secrets::store_secret(
        &slot,
        "http://127.0.0.1:10000/devstoreaccount1/krcont?sv=2023-11-03&sig=abc",
    )
    .unwrap();
    assert_eq!(stored_ref, keyring_ref);

    let kr_none_cfg: RemoteConfig = crate::config::AzureblobRemoteConfig::new()
        .with_sas_url(&keyring_ref)
        .into();
    let kr_ws_cfg: RemoteConfig = crate::config::AzureblobRemoteConfig::new()
        .with_container("  ")
        .with_sas_url(&keyring_ref)
        .into();

    for cfg in [&kr_none_cfg, &kr_ws_cfg] {
        let (u_root, r_root) = extract_remote_unit("az_kr", cfg, RelPath::root()).unwrap();
        assert_eq!(u_root.as_deref(), Some("krcont"));
        assert!(r_root.is_root());

        let (u_sub, r_sub) =
            extract_remote_unit("az_kr", cfg, RelPath::parse("sub/file.txt").unwrap()).unwrap();
        assert_eq!(u_sub.as_deref(), Some("krcont"));
        assert_eq!(r_sub.as_str(), "sub/file.txt");
    }

    let client = crate::RshipClient::builder()
        .ephemeral()
        .remote(
            "az_kr",
            crate::config::AzureblobRemoteConfig::new().with_sas_url(&keyring_ref),
        )
        .build()
        .unwrap();

    let (b_root, r_root) = client.resolve("az_kr:").unwrap();
    assert!(r_root.is_root());
    assert!(b_root.endpoint_identity().contains("krcont"));

    let (b1, r1) = client.resolve("az_kr:sub/file.txt").unwrap();
    assert_eq!(r1.as_str(), "sub/file.txt");
    assert!(Arc::ptr_eq(&b_root, &b1));

    // Second call hits backend cache and must preserve `sub/file.txt`.
    let (b2, r2) = client.resolve("az_kr:sub/file.txt").unwrap();
    assert_eq!(r2.as_str(), "sub/file.txt");
    assert!(Arc::ptr_eq(&b1, &b2));

    let (b3, r3) = client.resolve("az_kr:other/nested.bin").unwrap();
    assert_eq!(r3.as_str(), "other/nested.bin");
    assert!(Arc::ptr_eq(&b_root, &b3));

    // Missing keyring slot must fail consistently instead of splitting path segments.
    let missing_cfg: RemoteConfig = crate::config::AzureblobRemoteConfig::new()
        .with_sas_url(format!(
            "{}missing.{}.{}",
            crate::secrets::KEYRING_PREFIX,
            std::process::id(),
            nanos
        ))
        .into();
    let err = extract_remote_unit(
        "az_missing",
        &missing_cfg,
        RelPath::parse("sub/file.txt").unwrap(),
    )
    .expect_err("missing keyring sas_url must fail");
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
}

#[cfg(feature = "webdav")]
#[tokio::test]
async fn webdav_factory_wires_headers_and_rejects_bare_bearer_token_command() {
    let srv = mock_http::start(|req| {
        if req.method == "PROPFIND" {
            let xml = format!(
                r#"<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>{}</d:href><d:propstat><d:prop><d:resourcetype/><d:getcontentlength>9</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>"#,
                req.path()
            );
            return (
                207,
                vec![("Content-Type", "application/xml".to_string())],
                xml.into_bytes(),
            );
        }
        (404, vec![], vec![])
    })
    .await;

    let client = crate::RshipClient::builder()
        .ephemeral()
        .remote(
            "dav",
            crate::config::WebdavRemoteConfig::new(format!("{}/dav/", srv.base_url))
                .with_bearer_token("dav-tok")
                .with_header("X-Custom-Header", "custom-val"),
        )
        .build()
        .unwrap();
    let _ = client.stat("dav:item.txt").await.unwrap();
    {
        let reqs = srv.requests.lock().unwrap();
        assert_eq!(reqs[0].header("x-custom-header"), Some("custom-val"));
        assert_eq!(reqs[0].header("authorization"), Some("Bearer dav-tok"));
    }

    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("c.toml"), tmp.path().join("s"));
    let transport = rship_transport::HttpTransport::new(Default::default()).unwrap();
    let cfg = AppConfig::new();
    let ctx = ResolveContext::new(&cfg, &paths).with_transport(&transport);
    let cmd_only = crate::config::WebdavRemoteConfig::new("https://dav.example.com")
        .with_bearer_token_command("/usr/bin/get-token");
    let err = build_webdav(&ctx, "dav_cmd", &cmd_only)
        .err()
        .expect("bare bearer_token_command must fail");
    assert_eq!(err.kind, ErrorKind::Config);
}

#[cfg(feature = "sftp")]
#[test]
fn sftp_factory_wires_key_pem_and_reports_missing_auth_options() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("c.toml"), tmp.path().join("s"));
    let cfg = AppConfig::new();
    let ctx = ResolveContext::new(&cfg, &paths);

    let pem_cfg = crate::config::SftpRemoteConfig::new("127.0.0.1", "alice")
        .with_key_pem(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
        )
        .with_known_hosts_path("/etc/ssh/ssh_known_hosts");
    let backend = build_sftp(&ctx, "sf_pem", &pem_cfg).unwrap();
    assert!(
        backend
            .endpoint_identity()
            .starts_with("sftp://alice@127.0.0.1")
    );

    let empty_cfg = crate::config::SftpRemoteConfig::new("127.0.0.1", "alice");
    let err = build_sftp(&ctx, "sf_empty", &empty_cfg)
        .err()
        .expect("missing sftp auth must fail");
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("key_pem"));
}

#[cfg(feature = "gdrive")]
#[test]
fn phase2_gdrive_metadata_cache_precedence_and_legacy_mapping() {
    use crate::config::GdriveRemoteConfig;
    use rship_backends::gdrive::InMemoryGdriveStore;

    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("c.toml"), tmp.path().join("s"));
    let transport = rship_transport::HttpTransport::new(Default::default()).unwrap();
    let inv: Arc<dyn DeltaInventoryStore> = Arc::new(InMemoryGdriveStore::new());

    let build_mode = |rcfg: &GdriveRemoteConfig,
                      allow_changes_feed: bool,
                      cli_override: Option<MetadataCacheMode>,
                      with_inv: bool| {
        let app_cfg = AppConfig::new();
        let ctx = ResolveContext::new(&app_cfg, &paths)
            .with_transport(&transport)
            .with_inventory(with_inv.then(|| inv.clone()))
            .with_allow_changes_feed(allow_changes_feed)
            .with_runtime_options(RuntimeOptions::new().with_metadata_cache(cli_override));
        build_gdrive(&ctx, "gd", rcfg)
            .unwrap()
            .config()
            .effective_metadata_cache()
    };

    let base = GdriveRemoteConfig::new().with_access_token("tok");

    // Legacy `use_changes_feed = true` -> Auto (NOT Full!); `false` -> Sparse.
    assert_eq!(
        build_mode(&base.clone().with_use_changes_feed(true), true, None, true),
        MetadataCacheMode::Auto
    );
    assert_eq!(
        build_mode(&base.clone().with_use_changes_feed(false), true, None, true),
        MetadataCacheMode::Sparse
    );

    // Default: Auto when state store/inventory available, else Sparse.
    assert_eq!(build_mode(&base, true, None, true), MetadataCacheMode::Auto);
    assert_eq!(
        build_mode(&base, true, None, false),
        MetadataCacheMode::Sparse
    );

    // Remote `metadata_cache` overrides legacy `use_changes_feed`.
    let full_over_legacy_false = base
        .clone()
        .with_use_changes_feed(false)
        .with_metadata_cache(MetadataCacheMode::Full);
    assert_eq!(
        build_mode(&full_over_legacy_false, true, None, true),
        MetadataCacheMode::Full
    );

    // Process override (`--metadata-cache` / `RSHIP_METADATA_CACHE`) overrides remote `metadata_cache`.
    assert_eq!(
        build_mode(
            &full_over_legacy_false,
            true,
            Some(MetadataCacheMode::Off),
            true
        ),
        MetadataCacheMode::Off
    );
    assert_eq!(
        build_mode(
            &base.clone().with_metadata_cache(MetadataCacheMode::Off),
            true,
            None,
            false
        ),
        MetadataCacheMode::Off
    );

    // `--no-changes-feed` (`allow_changes_feed = false`) ALWAYS forces `Sparse`.
    assert_eq!(
        build_mode(
            &full_over_legacy_false,
            false,
            Some(MetadataCacheMode::Full),
            true
        ),
        MetadataCacheMode::Sparse
    );
    assert_eq!(
        build_mode(
            &base.clone().with_metadata_cache(MetadataCacheMode::Off),
            false,
            None,
            true
        ),
        MetadataCacheMode::Sparse
    );

    // `target_needs_inventory_with_override` matches the same precedence.
    let app = AppConfig::new().with_remote("gd", full_over_legacy_false);
    let tp = TargetPath::parse("gd:sub").unwrap();
    assert!(target_needs_inventory_with_override(&tp, &app, true, None));
    assert!(!target_needs_inventory_with_override(
        &tp,
        &app,
        true,
        Some(MetadataCacheMode::Sparse)
    ));
    assert!(!target_needs_inventory_with_override(
        &tp,
        &app,
        false,
        Some(MetadataCacheMode::Full)
    ));
}

#[cfg(all(feature = "gdrive", feature = "crypt", feature = "sqlite"))]
#[tokio::test]
async fn phase2_crypt_wrapped_gdrive_settings_and_sparse_file_scope_locker() {
    use rship_backends::gdrive::GdriveBackend;
    use rship_core::state::{DeltaScope, delta_scope_lock_key};
    use rship_crypto::CryptoBackend;
    use std::time::Duration;

    let toml_src = r#"
[remotes.gd_raw]
type = "gdrive"
metadata_cache = "AUTO"
max_inventory_nodes = 12345
overflow_cooldown = "12h"
sync_changes_mem_cap = 2500
l1_validation_ttl = "0s"
access_token = "tok-crypt"

[remotes.vault]
type = "crypt"
remote = "gd_raw:encrypted"
password = "test-passphrase"

[remotes.gd_sparse]
type = "gdrive"
metadata_cache = "sparse"
access_token = "tok-sparse"

[remotes.gd_bad]
type = "gdrive"
max_inventory_nodes = 0
access_token = "tok-bad"
"#;
    let app_cfg: AppConfig = toml::from_str(toml_src).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");

    // 1. Crypt-wrapped Drive remote's settings reach the inner `GdriveConfig`.
    let client = crate::RshipClient::builder()
        .config(app_cfg.clone())
        .state_dir(&state_dir)
        .build()
        .unwrap();
    let (backend, _) = client.resolve("vault:").unwrap();
    let crypto = backend
        .as_any()
        .expect("CryptoBackend must support as_any")
        .downcast_ref::<CryptoBackend>()
        .expect("expected CryptoBackend");
    let inner_gd = crypto
        .inner_backend()
        .as_any()
        .expect("GdriveBackend must support as_any")
        .downcast_ref::<GdriveBackend>()
        .expect("expected inner GdriveBackend");
    let gd_cfg = inner_gd.config();
    assert_eq!(gd_cfg.effective_metadata_cache(), MetadataCacheMode::Auto);
    assert_eq!(gd_cfg.max_inventory_nodes, 12_345);
    assert_eq!(gd_cfg.overflow_cooldown_secs, 12 * 3600);
    assert_eq!(gd_cfg.sync_changes_mem_cap, 2_500);
    assert_eq!(gd_cfg.l1_validation_ttl, Duration::ZERO);

    // 2. Process-level `--metadata-cache=full` override reaches through `crypt` -> `gdrive`.
    let client_full = crate::RshipClient::builder()
        .config(app_cfg.clone())
        .state_dir(&state_dir)
        .runtime_options(RuntimeOptions::new().with_metadata_cache(Some(MetadataCacheMode::Full)))
        .build()
        .unwrap();
    let (backend_full, _) = client_full.resolve("vault:").unwrap();
    let crypto_full = backend_full
        .as_any()
        .unwrap()
        .downcast_ref::<CryptoBackend>()
        .unwrap();
    let inner_full = crypto_full
        .inner_backend()
        .as_any()
        .unwrap()
        .downcast_ref::<GdriveBackend>()
        .unwrap();
    assert_eq!(
        inner_full.config().effective_metadata_cache(),
        MetadataCacheMode::Full
    );

    // 3. Invalid config fails with ErrorKind::Config when building the remote.
    let err = client
        .resolve("gd_bad:")
        .err()
        .expect("max_inventory_nodes = 0 must fail resolve");
    assert_eq!(err.kind, ErrorKind::Config);

    // 4. Persistent `sparse` remote uses `FileScopeLocker` (cross-process OS lock, ZERO SQLite!).
    let sparse_state_dir = tmp.path().join("sparse-state");
    let sparse_client = crate::RshipClient::builder()
        .config(app_cfg)
        .state_dir(&sparse_state_dir)
        .build()
        .unwrap();
    let (sparse_backend, _) = sparse_client.resolve("gd_sparse:").unwrap();
    let sparse_gd = sparse_backend
        .as_any()
        .unwrap()
        .downcast_ref::<GdriveBackend>()
        .unwrap();
    assert_eq!(
        sparse_gd.config().effective_metadata_cache(),
        MetadataCacheMode::Sparse
    );
    assert!(!sparse_state_dir.join("journal.db").exists());
    assert!(!sparse_state_dir.join("locks").exists());

    let scope = DeltaScope::new("gd_sparse", "gd_sparse", "root", "root");
    let key = delta_scope_lock_key(&scope, "mkdir:records/2026");
    let guard = sparse_gd
        .scope_locker()
        .try_acquire(&key)
        .await
        .unwrap()
        .expect("sparse client FileScopeLocker must acquire lock");
    assert!(sparse_state_dir.join("locks").is_dir());
    assert!(!sparse_state_dir.join("journal.db").exists());

    // An independent FileScopeLocker on the same state_dir sees the lock as busy!
    let peer_locker = rship_state::FileScopeLocker::new(&sparse_state_dir);
    assert!(
        peer_locker.try_acquire(&key).await.unwrap().is_none(),
        "sparse RshipClient must hold a real cross-process FileScopeLocker lock"
    );
    drop(guard);

    client.shutdown().await.unwrap();
    client_full.shutdown().await.unwrap();
    sparse_client.shutdown().await.unwrap();
}

#[cfg(feature = "crypt")]
mod crypt_kdf {
    use super::super::{crypt_kdf_params, crypt_master_key};
    use crate::config::{CryptKdfConfig, CryptRemoteConfig};
    use rship_crypto::{Argon2idParams, MasterKey};

    const SALT_HEX: &str = "00112233445566778899aabbccddeeff";

    fn small_kdf(salt_hex: &str) -> CryptKdfConfig {
        CryptKdfConfig::argon2id(salt_hex, 64, 1, 1)
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn passphrase_vault_with_kdf_uses_recorded_salt_and_params() {
        let cfg = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_kdf(small_kdf(SALT_HEX));
        let got = crypt_master_key("vault", &cfg, no_env).unwrap();
        let salt: Vec<u8> = (0u8..16).map(|i| i * 0x11).collect();
        let small = Argon2idParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        };
        let want = MasterKey::from_passphrase_argon2id("pw", &salt, small).unwrap();
        assert_eq!(got.to_hex(), want.to_hex());

        let other = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_kdf(small_kdf("ffeeddccbbaa99887766554433221100"));
        assert_ne!(
            crypt_master_key("vault", &other, no_env).unwrap().to_hex(),
            got.to_hex(),
            "two vaults with the same passphrase must not share a key"
        );
        let legacy = CryptRemoteConfig::new("loc:").with_password("pw");
        assert_ne!(
            crypt_master_key("vault-legacy-cmp", &legacy, no_env)
                .unwrap()
                .to_hex(),
            got.to_hex()
        );
    }

    #[test]
    fn generated_kdf_has_random_salt_and_default_params() {
        let a = CryptKdfConfig::generate().unwrap();
        let b = CryptKdfConfig::generate().unwrap();
        assert_eq!(a.algorithm, "argon2id");
        assert_ne!(a.salt, b.salt);
        let (salt, params) = crypt_kdf_params("vault", &a).unwrap();
        assert_eq!(salt.len(), 16);
        assert_eq!(params, Argon2idParams::DEFAULT);
        assert_eq!(
            (a.memory_kib, a.iterations, a.parallelism),
            (32 * 1024, 3, 1)
        );

        let custom = CryptKdfConfig::generate_with(128 * 1024, 4, 1).unwrap();
        assert_eq!(
            crypt_kdf_params("vault", &custom).unwrap().1,
            Argon2idParams {
                memory_kib: 128 * 1024,
                iterations: 4,
                parallelism: 1,
            }
        );
        assert!(CryptKdfConfig::generate_with(Argon2idParams::MAX_MEMORY_KIB + 1, 3, 1).is_err());
        assert!(CryptKdfConfig::generate_with(32 * 1024, 0, 1).is_err());
    }

    #[test]
    fn short_or_conflicting_salts_are_errors_not_fallbacks() {
        let err = |cfg: &CryptRemoteConfig| {
            crypt_master_key("vault", cfg, no_env)
                .expect_err("must fail")
                .to_string()
        };
        let legacy_short = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_salt("abc");
        let msg = err(&legacy_short);
        assert!(
            msg.contains("3-byte `salt`") && msg.contains("delete the `salt` line"),
            "{msg}"
        );
        let legacy_empty = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_salt("");
        assert!(err(&legacy_empty).contains("0-byte `salt`"));

        let kdf_short = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_kdf(small_kdf("00112233445566778899aabbccddee"));
        assert!(err(&kdf_short).contains("15-byte `kdf.salt`"));
        let kdf_not_hex = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_kdf(small_kdf("zz112233445566778899aabbccddeeff"));
        assert!(err(&kdf_not_hex).contains("not valid hex"));

        let both = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_salt("legacy-salt-0001")
            .with_kdf(small_kdf(SALT_HEX));
        assert!(err(&both).contains("both `kdf` and the legacy `salt`"));

        let mut bad_alg = small_kdf(SALT_HEX);
        bad_alg.algorithm = "scrypt".into();
        let bad_alg = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_kdf(bad_alg);
        assert!(err(&bad_alg).contains("unsupported kdf algorithm"));

        let huge = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_kdf(CryptKdfConfig::argon2id(SALT_HEX, u32::MAX, 1, 1));
        assert!(err(&huge).contains("memory_kib"));
    }

    #[test]
    fn env_password_follows_the_same_kdf_rules() {
        let env = |var: &str| (var == "RSHIP_CRYPT_PASSWORD").then(|| "pw".to_string());
        let with_kdf = CryptRemoteConfig::new("loc:").with_kdf(small_kdf(SALT_HEX));
        let stored = CryptRemoteConfig::new("loc:")
            .with_password("pw")
            .with_kdf(small_kdf(SALT_HEX));
        assert_eq!(
            crypt_master_key("vault", &with_kdf, env).unwrap().to_hex(),
            crypt_master_key("vault", &stored, no_env).unwrap().to_hex()
        );
        let short = CryptRemoteConfig::new("loc:").with_salt("short");
        assert!(crypt_master_key("vault", &short, env).is_err());
        assert!(
            crypt_master_key("vault", &CryptRemoteConfig::new("loc:"), no_env)
                .expect_err("no passphrase")
                .to_string()
                .contains("RSHIP_CRYPT_PASSWORD")
        );
    }

    #[test]
    fn key_hex_ignores_kdf_fields() {
        let hex = "5a".repeat(32);
        let cfg = CryptRemoteConfig::new("loc:")
            .with_key_hex(hex.clone())
            .with_salt("x");
        assert_eq!(
            crypt_master_key("vault", &cfg, no_env).unwrap().to_hex(),
            hex
        );
    }

    #[test]
    fn kdf_record_round_trips_through_toml() {
        let toml_src = r#"
[remotes.vault]
type = "crypt"
remote = "loc:"
password = "pw"

[remotes.vault.kdf]
algorithm = "argon2id"
salt = "00112233445566778899aabbccddeeff"
memory_kib = 65536
iterations = 3
parallelism = 4
"#;
        let app: crate::config::AppConfig = toml::from_str(toml_src).unwrap();
        let Some(crate::config::RemoteConfig::Crypt(c)) = app.remotes.get("vault") else {
            panic!("expected crypt remote");
        };
        assert_eq!(c.kdf, Some(CryptKdfConfig::argon2id(SALT_HEX, 65536, 3, 4)));
        let encoded = toml::to_string_pretty(&app).unwrap();
        let again: crate::config::AppConfig = toml::from_str(&encoded).unwrap();
        let Some(crate::config::RemoteConfig::Crypt(c2)) = again.remotes.get("vault") else {
            panic!("expected crypt remote");
        };
        assert_eq!(c2.kdf, c.kdf);
    }
}

/// A vault written by rship 0.1.1 (fixture from `rship-crypto`) opens through a config
/// with a passphrase and no `kdf`, and the legacy notice fires once per remote.
#[cfg(all(feature = "crypt", feature = "local"))]
#[tokio::test]
async fn legacy_crypt_config_opens_rship_0_1_vault_and_notices_once() {
    use rship_core::backend::BackendPath;
    use rship_core::notice::{Notice, set_notice_hook};
    use rship_core::source::DataSource;
    use rship_core::types::ByteRange;
    use std::sync::{Arc, Mutex};

    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rship-crypto/tests/fixtures/legacy-v0.1/default-salt");
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("vault");
    copy_tree(&fixture, &root);

    let remote = "legacy_fixture_vault_notice";
    let toml_src = format!(
        "[remotes.fixture_root]\ntype = \"local\"\nroot = {:?}\n\n\
         [remotes.{remote}]\ntype = \"crypt\"\nremote = \"fixture_root:\"\n\
         password = \"rship-legacy-fixture-passphrase\"\n",
        root
    );
    let app_cfg: AppConfig = toml::from_str(&toml_src).unwrap();

    let seen: Arc<Mutex<Vec<Notice>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    set_notice_hook(Arc::new(move |n| seen_c.lock().unwrap().push(n.clone())));

    let client = crate::RshipClient::builder()
        .config(app_cfg)
        .state_dir(tmp.path().join("state"))
        .build()
        .unwrap();
    let (backend, _) = client.resolve(format!("{remote}:")).unwrap();
    let path = BackendPath::from_rel(RelPath::parse("docs/hello.bin").unwrap());
    let DataSource::RemoteRangeReadable(reader) = backend.open_read(&path, None).await.unwrap()
    else {
        panic!("expected RemoteRangeReadable");
    };
    let mut s = reader
        .open_range(ByteRange {
            offset: 0,
            len: 70_000,
        })
        .await
        .unwrap();
    let mut got = Vec::new();
    while let Some(c) = futures::StreamExt::next(&mut s).await {
        got.extend_from_slice(&c.unwrap());
    }
    let want: Vec<u8> = (0..70_000usize)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
        .collect();
    assert_eq!(got, want);

    // Re-resolving in the same process does not repeat the notice.
    let fresh = crate::RshipClient::builder()
        .config(toml::from_str::<AppConfig>(&toml_src).unwrap())
        .state_dir(tmp.path().join("state2"))
        .build()
        .unwrap();
    let _ = fresh.resolve(format!("{remote}:")).unwrap();
    rship_core::notice::clear_notice_hook();

    let ours: Vec<Notice> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|n| matches!(n, Notice::LegacyCryptKdf { remote: r, .. } if r == remote))
        .cloned()
        .collect();
    assert_eq!(
        ours,
        vec![Notice::LegacyCryptKdf {
            remote: remote.to_string(),
            shared_salt: true,
        }]
    );
    client.shutdown().await.unwrap();
    fresh.shutdown().await.unwrap();
}

#[cfg(all(feature = "crypt", feature = "local"))]
fn copy_tree(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
}
