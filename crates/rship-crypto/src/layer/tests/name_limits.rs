//! Encrypted names grow by 32 bytes before base32, so a plaintext segment over 127 bytes
//! becomes a name over 255 characters, the per-name limit of file systems and of several
//! providers. Creating such a name must fail up front with a clear error.

use super::super::*;
use super::upload_test_blob_via_bounded_stream;
use crate::keys::MasterKey;
use rship_backends::local::LocalBackend;

fn local_crypto(dir: &std::path::Path) -> CryptoBackend {
    let inner = Arc::new(LocalBackend::new("local", dir).unwrap());
    let keys = MasterKey::from_bytes([0x11u8; 32]).derive_subkeys();
    CryptoBackend::new(inner, CryptoConfig::new("vault"), keys).unwrap()
}

#[tokio::test]
async fn overlong_encrypted_name_fails_with_a_clear_error_before_reaching_the_backend() {
    let tmp = tempfile::TempDir::new().unwrap();
    let crypto = local_crypto(tmp.path());
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).unwrap();

    let ok_name = "a".repeat(127);
    upload_test_blob_via_bounded_stream(&crypto, &ok_name, b"fits", &pool)
        .await
        .unwrap();
    let listed: Vec<_> = crypto
        .list_stream(&RelPath::root(), false)
        .await
        .unwrap()
        .collect()
        .await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].as_ref().unwrap().nfc_path.as_str(), ok_name);

    let long_name = "b".repeat(128);
    let err = upload_test_blob_via_bounded_stream(&crypto, &long_name, b"too long", &pool)
        .await
        .unwrap_err();
    assert_eq!(err.kind, rship_core::ErrorKind::InvalidPath, "{err}");
    assert!(err.to_string().contains("127 bytes"), "{err}");

    let err = crypto
        .mkdir(&RelPath::parse(&format!("{long_name}/x")).unwrap())
        .await
        .unwrap_err();
    assert_eq!(err.kind, rship_core::ErrorKind::InvalidPath, "{err}");

    let err = crypto
        .rename(
            &BackendPath::from_rel(RelPath::parse(&ok_name).unwrap()),
            &long_name,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, rship_core::ErrorKind::InvalidPath, "{err}");

    // Multi-byte names count bytes, not characters.
    let cjk = "名".repeat(43); // 129 bytes
    let err = upload_test_blob_via_bounded_stream(&crypto, &cjk, b"x", &pool)
        .await
        .unwrap_err();
    assert_eq!(err.kind, rship_core::ErrorKind::InvalidPath, "{err}");
}
