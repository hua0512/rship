//! Regression tests for the 2026-12 object-store review: missing-container and
//! non-recursive delete contracts, strict `List Blobs` replies, ranged-read validation,
//! pinned reads of a changed blob and listed names that cannot be represented as paths.

use crate::common::InjectedFault;
use crate::mock_server::{MockAzureState, MockBlob, TEST_ACCOUNT, make_backend, spawn_mock_azure};
use axum::http::StatusCode;
use futures::StreamExt;
use rship_backends::azureblob::{
    AZURE_MIN_BLOCK_BYTES, AzureAuth, AzureBlobBackend, AzureBlobConfig,
};
use rship_core::ErrorKind;
use rship_core::backend::{BackendPath, StorageBackend};
use rship_core::clock::SystemClock;
use rship_core::conformance::{
    assert_dir_delete_is_non_recursive, assert_missing_bucket_is_not_found,
};
use rship_core::path::RelPath;
use rship_core::source::DataSource;
use rship_core::types::{ByteRange, Entry, EntryKind};
use rship_transport::{HttpTransport, TransportConfig};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn backend_for(
    base_url: &str,
    key_b64: &str,
    container: &str,
    max_retries: u32,
) -> Arc<AzureBlobBackend> {
    let mut cfg = AzureBlobConfig::new("azure-review", TEST_ACCOUNT, container)
        .with_max_retries(max_retries)
        .with_retry_delays(Duration::from_millis(1), Duration::from_millis(2));
    cfg.endpoint = Some(base_url.to_string());
    cfg.block_size = AZURE_MIN_BLOCK_BYTES;
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    Arc::new(
        AzureBlobBackend::new(
            cfg,
            AzureAuth::shared_key(TEST_ACCOUNT, key_b64).unwrap(),
            transport,
            Some(SystemClock::shared()),
        )
        .unwrap(),
    )
}

fn seed(state: &Arc<Mutex<MockAzureState>>, name: &str, data: &[u8]) {
    let mut g = state.lock().unwrap();
    let etag = g.alloc_etag();
    g.blobs.insert(
        name.to_string(),
        MockBlob {
            name: name.to_string(),
            data: data.to_vec(),
            etag,
            ..Default::default()
        },
    );
}

async fn collect(backend: &AzureBlobBackend, prefix: &str) -> rship_core::Result<Vec<Entry>> {
    let mut stream = backend
        .list_stream(&RelPath::parse(prefix).unwrap(), true)
        .await?;
    let mut out = Vec::new();
    while let Some(item) = stream.next().await {
        out.push(item?);
    }
    Ok(out)
}

#[tokio::test]
async fn azureblob_contract_missing_container_is_not_found_from_the_call() {
    let (base_url, key_b64, _state) = spawn_mock_azure().await;
    let missing = backend_for(&base_url, &key_b64, "no-such-container", 0);
    assert_missing_bucket_is_not_found(missing.clone() as Arc<dyn StorageBackend>).await;
    let err = missing
        .list_ordered_page(&RelPath::root(), None, None, 100)
        .await
        .expect_err("ordered listing of a missing container");
    assert_eq!(err.kind, ErrorKind::NotFound);

    // An empty prefix in an existing container is a valid, empty listing.
    let real = make_backend(
        &base_url,
        AzureAuth::shared_key(TEST_ACCOUNT, &key_b64).unwrap(),
    );
    assert!(collect(&real, "nothing/here").await.unwrap().is_empty());
}

#[tokio::test]
async fn azureblob_contract_dir_delete_is_non_recursive() {
    let (base_url, key_b64, state) = spawn_mock_azure().await;
    let b = make_backend(
        &base_url,
        AzureAuth::shared_key(TEST_ACCOUNT, &key_b64).unwrap(),
    );
    assert_dir_delete_is_non_recursive(b.clone() as Arc<dyn StorageBackend>, SystemClock::shared())
        .await;

    // A child the listing cannot represent still blocks the delete.
    b.mkdir(&RelPath::parse("hidden").unwrap()).await.unwrap();
    seed(&state, "hidden/../escape.txt", b"x");
    for kind in [Some(EntryKind::Directory), None] {
        let err = b
            .delete(&BackendPath::from_rel(RelPath::parse("hidden").unwrap()).with_kind(kind))
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::DirectoryNotEmpty);
        assert!(state.lock().unwrap().blobs.contains_key("hidden/"));
    }
}

#[tokio::test]
async fn azureblob_list_rejects_replies_that_are_not_a_listing() {
    let (base_url, key_b64, state) = spawn_mock_azure().await;
    for i in 0..5 {
        seed(&state, &format!("p/{i}.txt"), b"x");
    }
    let b = backend_for(&base_url, &key_b64, "test-container", 1);
    let faults = state.lock().unwrap().fault_injector();

    let bad_first_pages = [
        InjectedFault::json_error(StatusCode::OK, ""),
        InjectedFault::json_error(StatusCode::OK, "<html>captive portal</html>"),
        InjectedFault::ok_200_xml_error("InternalError", "try again"),
        InjectedFault::json_error(StatusCode::OK, "<EnumerationResults><Blobs>"),
    ];
    for fault in bad_first_pages {
        faults.clear_queues();
        faults.push_many("ListBlobs", std::iter::repeat_n(fault, 4));
        assert!(
            b.list_stream(&RelPath::root(), true).await.is_err(),
            "a 200 that is not a complete listing must not list as empty"
        );
        assert!(
            b.list_ordered_page(&RelPath::root(), None, None, 100)
                .await
                .is_err()
        );
    }

    // The mock pages two blobs at a time: the second page fails.
    for fault in [
        InjectedFault::xml_error(
            StatusCode::NOT_FOUND,
            "ContainerNotFound",
            "The specified container does not exist.",
        ),
        InjectedFault::ok_200_xml_error("InternalError", "try again"),
        InjectedFault::json_error(StatusCode::OK, ""),
    ] {
        faults.clear_queues();
        faults.push("ListBlobs", InjectedFault::slow_finalize(Duration::ZERO));
        faults.push_many("ListBlobs", std::iter::repeat_n(fault, 4));
        let mut stream = b.list_stream(&RelPath::root(), true).await.unwrap();
        let mut ok = 0;
        let mut saw_err = false;
        while let Some(item) = stream.next().await {
            match item {
                Ok(_) => ok += 1,
                Err(_) => saw_err = true,
            }
        }
        assert_eq!(ok, 2);
        assert!(
            saw_err,
            "a failed later page must not end the listing cleanly"
        );
    }
    faults.clear_queues();
    assert_eq!(collect(&b, "").await.unwrap().len(), 5);
}

async fn range_reader(
    b: &AzureBlobBackend,
    name: &str,
) -> Arc<dyn rship_core::source::RemoteRangeReadable> {
    let DataSource::RemoteRangeReadable(reader) = b
        .open_read(&BackendPath::from_rel(RelPath::parse(name).unwrap()), None)
        .await
        .unwrap()
    else {
        panic!("expected a range reader");
    };
    reader
}

#[tokio::test]
async fn azureblob_range_reader_rejects_a_206_for_another_range() {
    let (base_url, key_b64, state) = spawn_mock_azure().await;
    let data: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    seed(&state, "r.bin", &data);
    let b = make_backend(
        &base_url,
        AzureAuth::shared_key(TEST_ACCOUNT, &key_b64).unwrap(),
    );
    let reader = range_reader(&b, "r.bin").await;
    let range = ByteRange {
        offset: 100,
        len: 200,
    };

    state.lock().unwrap().shift_next_range_reply = true;
    let err = reader
        .open_range(range)
        .await
        .err()
        .expect("a 206 for another range must be rejected");
    assert_eq!(err.kind, ErrorKind::Protocol);

    let mut ok = reader.open_range(range).await.unwrap();
    let mut got = Vec::new();
    while let Some(c) = ok.next().await {
        got.extend_from_slice(&c.unwrap());
    }
    assert_eq!(got, data[100..300]);
}

#[tokio::test]
async fn azureblob_pinned_read_of_a_changed_or_deleted_blob_is_source_mutated() {
    let (base_url, key_b64, state) = spawn_mock_azure().await;
    seed(&state, "m.bin", &[7u8; 1024]);
    let b = make_backend(
        &base_url,
        AzureAuth::shared_key(TEST_ACCOUNT, &key_b64).unwrap(),
    );
    let reader = range_reader(&b, "m.bin").await;
    let range = ByteRange {
        offset: 0,
        len: 512,
    };

    seed(&state, "m.bin", &[8u8; 1024]);
    let err = reader.open_range(range).await.err().expect("etag changed");
    assert_eq!(err.kind, ErrorKind::SourceMutated, "{err}");

    state.lock().unwrap().blobs.remove("m.bin");
    let err = reader.open_range(range).await.err().expect("blob deleted");
    assert_eq!(err.kind, ErrorKind::SourceMutated, "{err}");
}

#[tokio::test]
async fn azureblob_unrepresentable_names_are_skipped_without_ending_the_listing() {
    let (base_url, key_b64, state) = spawn_mock_azure().await;
    seed(&state, "a/../escape.txt", b"x");
    seed(&state, "a/./self.txt", b"y");
    seed(&state, "a/ok.txt", b"z");
    seed(&state, "b.txt", b"b");
    let b = make_backend(
        &base_url,
        AzureAuth::shared_key(TEST_ACCOUNT, &key_b64).unwrap(),
    );
    let mut paths: Vec<String> = collect(&b, "")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.nfc_path.as_str().to_string())
        .collect();
    paths.sort();
    assert_eq!(paths, vec!["a/ok.txt", "b.txt"]);
}
