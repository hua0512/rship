//! Server-side copies at or above `copy_cutoff`: how the source is authorized for each kind
//! of credential, which properties the copy keeps, and when the engine must stream instead.

use crate::common::InjectedFault;
use crate::mock_server::{
    MockAzureState, MockBlob, TEST_ACCOUNT, TEST_SAS_TOKEN, spawn_mock_azure,
};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use md5::{Digest as _, Md5};
use rship_backends::azureblob::{AzureAuth, AzureBlobBackend, AzureBlobConfig};
use rship_core::ErrorKind;
use rship_core::backend::{BackendPath, StorageBackend, UploadInit};
use rship_core::path::RelPath;
use rship_core::state::DstPrecondition;
use rship_core::types::EntryKind;
use rship_transport::{HttpTransport, TransportConfig};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DATA: &[u8] = b"hello-copy!";
const SRC_ETAG: &str = "\"0x8DCSOURCE\"";

fn auth(kind: &str, key_b64: &str) -> AzureAuth {
    match kind {
        "shared-key" => AzureAuth::shared_key(TEST_ACCOUNT, key_b64).unwrap(),
        "sas" => AzureAuth::sas_token(TEST_SAS_TOKEN).unwrap(),
        other => panic!("unknown credential {other}"),
    }
}

/// Copies of one byte or more count as large, with 4-byte blocks.
fn backend(base_url: &str, auth: AzureAuth) -> AzureBlobBackend {
    let mut cfg = AzureBlobConfig::new("azure-copy", TEST_ACCOUNT, "test-container")
        .with_max_retries(0)
        .with_retry_delays(Duration::from_millis(1), Duration::from_millis(2))
        .with_copy_cutoff(1);
    cfg.endpoint = Some(base_url.to_string());
    cfg.block_size = 4;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    AzureBlobBackend::new(cfg, auth, transport, None).unwrap()
}

/// A blob with every HTTP property set, user metadata and stale rship metadata.
fn rich_blob(name: &str) -> MockBlob {
    let strings = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    MockBlob {
        name: name.to_string(),
        data: DATA.to_vec(),
        etag: SRC_ETAG.to_string(),
        content_md5: Some(B64.encode(Md5::digest(DATA))),
        http_props: strings(&[
            ("content-type", "text/html; charset=utf-8"),
            ("content-encoding", "gzip"),
            ("content-language", "en-GB"),
            ("cache-control", "public, max-age=60"),
            ("content-disposition", "attachment; filename=\"a b.html\""),
        ]),
        metadata: strings(&[
            ("owner", "team-a"),
            ("reviewed", "yes"),
            ("mtime", "2001-01-01T00:00:00.000000000Z"),
            ("rship_mtime_ns", "1"),
            ("rship_op_id", "older-op"),
        ]),
        ..Default::default()
    }
}

fn init(dst: &str, op_id: &str) -> UploadInit {
    UploadInit {
        op_id: op_id.into(),
        dst_path: RelPath::parse(dst).unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: DATA.len() as u64,
        src_mtime_ns: 1_700_000_000_000_000_000,
        planned_chunk_size: 4,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: Some(SRC_ETAG.into()),
    }
}

fn src_path() -> BackendPath {
    BackendPath::from_rel(RelPath::parse("src").unwrap())
}

fn assert_kept_everything(state: &Arc<Mutex<MockAzureState>>, dst: &str, op_id: &str) {
    let g = state.lock().unwrap();
    let want = rich_blob("src");
    let got = &g.blobs[dst];
    assert_eq!(got.data, DATA);
    assert_eq!(got.http_props, want.http_props);
    assert_eq!(got.content_md5, want.content_md5);
    let mut metadata = got.metadata.clone();
    assert_eq!(metadata.remove("rship_op_id").as_deref(), Some(op_id));
    assert_eq!(
        metadata.remove("mtime").as_deref(),
        Some("2023-11-14T22:13:20.000000000Z")
    );
    assert_eq!(
        metadata.into_iter().collect::<Vec<_>>(),
        [
            ("owner".to_string(), "team-a".to_string()),
            ("reviewed".to_string(), "yes".to_string()),
        ]
    );
}

/// Put Block From URL cannot use the account key to read the source, so account-key copies
/// go through Copy Blob; a SAS covers the source of either call.
#[tokio::test]
async fn azureblob_large_copy_authorizes_the_source_and_keeps_its_properties() {
    for (kind, copy_calls, block_lists) in [("shared-key", 1, 0), ("sas", 0, 1)] {
        let (url, key, state) = spawn_mock_azure().await;
        let b = backend(&url, auth(kind, &key));
        state
            .lock()
            .unwrap()
            .blobs
            .insert("src".into(), rich_blob("src"));

        let entry = b
            .server_side_copy(
                &b.endpoint_identity(),
                &src_path(),
                &init("dst", "op-large"),
            )
            .await
            .unwrap_or_else(|e| panic!("{kind}: {e}"))
            .unwrap_or_else(|| panic!("{kind}: copy was not done on the server"));
        assert_eq!(entry.size, DATA.len() as u64, "{kind}");
        assert_eq!(
            entry.checksum.map(|c| c.hex),
            Some(hex::encode(Md5::digest(DATA))),
            "{kind}"
        );
        assert_kept_everything(&state, "dst", "op-large");
        let g = state.lock().unwrap();
        assert_eq!(g.copy_calls, copy_calls, "{kind}");
        assert_eq!(g.put_block_list_calls, block_lists, "{kind}");
    }
}

#[tokio::test]
async fn azureblob_large_rename_works_with_every_credential() {
    for kind in ["shared-key", "sas"] {
        let (url, key, state) = spawn_mock_azure().await;
        let b = backend(&url, auth(kind, &key));
        state
            .lock()
            .unwrap()
            .blobs
            .insert("src".into(), rich_blob("src"));
        let entry = b
            .rename(&src_path(), "renamed")
            .await
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
        assert_eq!(entry.nfc_path.as_str(), "renamed", "{kind}");
        let g = state.lock().unwrap();
        assert_eq!(g.blobs["renamed"].data, DATA, "{kind}");
        assert_eq!(g.blobs["renamed"].metadata["owner"], "team-a", "{kind}");
        assert!(!g.blobs.contains_key("src"), "{kind}");
    }
}

#[tokio::test]
async fn azureblob_large_copy_of_a_changed_source_is_source_mutated() {
    for kind in ["shared-key", "sas"] {
        let (url, key, state) = spawn_mock_azure().await;
        let b = backend(&url, auth(kind, &key));
        state
            .lock()
            .unwrap()
            .blobs
            .insert("src".into(), rich_blob("src"));
        let mut init = init("dst", "op-stale");
        init.src_etag = Some("\"0x8DCSTALE\"".into());
        let err = b
            .server_side_copy(&b.endpoint_identity(), &src_path(), &init)
            .await
            .expect_err(kind);
        assert_eq!(err.kind, ErrorKind::SourceMutated, "{kind}: {err}");
        assert!(!state.lock().unwrap().blobs.contains_key("dst"), "{kind}");
    }
}

/// The properties come from the source container, not from a blob of the same name in the
/// destination container.
#[tokio::test]
async fn azureblob_large_cross_container_copy_reads_properties_from_the_source() {
    for kind in ["shared-key", "sas"] {
        let (url, key, state) = spawn_mock_azure().await;
        let b = backend(&url, auth(kind, &key));
        {
            let mut g = state.lock().unwrap();
            g.other_blobs.insert("src".into(), rich_blob("src"));
            g.blobs.insert(
                "src".into(),
                MockBlob {
                    name: "src".into(),
                    data: b"unrelated".to_vec(),
                    etag: "\"0x8DCOTHER\"".into(),
                    ..Default::default()
                },
            );
        }
        b.server_side_copy(
            &format!("azureblob://{url}/other-container"),
            &src_path(),
            &init("dst", "op-cross"),
        )
        .await
        .unwrap_or_else(|e| panic!("{kind}: {e}"))
        .unwrap_or_else(|| panic!("{kind}: copy was not done on the server"));
        assert_kept_everything(&state, "dst", "op-cross");
    }
}

/// A SAS that cannot read the other container must make the engine stream, whether the
/// refusal comes from reading the source or from the first copied block.
#[tokio::test]
async fn azureblob_large_cross_container_sas_copy_streams_when_the_source_is_refused() {
    for refused_at in ["properties", "block"] {
        let (url, key, state) = spawn_mock_azure().await;
        let b = backend(&url, auth("sas", &key));
        {
            let mut g = state.lock().unwrap();
            g.other_blobs.insert("src".into(), rich_blob("src"));
            g.deny_other_container = refused_at == "properties";
            if refused_at == "block" {
                g.fault_injector.push_many(
                    "PutBlock",
                    std::iter::repeat_n(
                        InjectedFault::xml_error(
                            StatusCode::FORBIDDEN,
                            "CannotVerifyCopySource",
                            "refused",
                        ),
                        3,
                    ),
                );
            }
        }
        let copied = b
            .server_side_copy(
                &format!("azureblob://{url}/other-container"),
                &src_path(),
                &init("dst", "op-refused"),
            )
            .await
            .unwrap_or_else(|e| panic!("{refused_at}: {e}"));
        assert!(copied.is_none(), "{refused_at}");
        let g = state.lock().unwrap();
        assert!(!g.blobs.contains_key("dst"), "{refused_at}");
        assert_eq!(g.put_block_list_calls, 0, "{refused_at}");
    }
}

/// `HEAD` replies of a blob stored with `Content-Encoding: gzip` keep their length.
#[tokio::test]
async fn azureblob_stat_reads_a_blob_stored_with_gzip_encoding() {
    let (url, key, state) = spawn_mock_azure().await;
    let b = backend(&url, auth("shared-key", &key));
    state
        .lock()
        .unwrap()
        .blobs
        .insert("src".into(), rich_blob("src"));
    let entry = b.stat(&src_path()).await.unwrap().unwrap();
    assert_eq!(
        (entry.kind, entry.size),
        (EntryKind::File, DATA.len() as u64)
    );
}

/// A server that accepts the `HEAD` and never answers costs one control timeout.
#[tokio::test]
async fn azureblob_head_has_a_deadline() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            open.push(socket);
        }
    });
    let transport = HttpTransport::new(
        TransportConfig::default().with_control_timeout(Duration::from_millis(200)),
    )
    .unwrap();
    let mut cfg =
        AzureBlobConfig::new("azure-silent", TEST_ACCOUNT, "test-container").with_max_retries(0);
    cfg.endpoint = Some(url);
    let b = AzureBlobBackend::new(cfg, auth("sas", ""), transport, None).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(10), b.stat(&src_path()))
        .await
        .expect("the HEAD must time out");
    assert_eq!(reply.unwrap_err().kind, ErrorKind::Timeout);
    server.abort();
}
