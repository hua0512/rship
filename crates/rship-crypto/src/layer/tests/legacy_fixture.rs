//! Vaults written by rship 0.1.x must keep opening.
//!
//! `tests/fixtures/legacy-v0.1` holds ciphertext produced by rship 0.1.1's `CryptoBackend`
//! with the 0.1 passphrase derivation (built-in salt, and a user salt), standard filename
//! encryption, and these exact payloads.

use super::super::*;
use crate::keys::MasterKey;
use rship_backends::local::LocalBackend;

pub(crate) const LEGACY_FIXTURE_PASSPHRASE: &str = "rship-legacy-fixture-passphrase";

pub(crate) fn legacy_fixture_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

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

async fn read_all(crypto: &CryptoBackend, name: &str) -> Vec<u8> {
    let path = BackendPath::from_rel(RelPath::parse(name).unwrap());
    let entry = crypto.stat(&path).await.unwrap().expect("fixture entry");
    let DataSource::RemoteRangeReadable(reader) = crypto.open_read(&path, None).await.unwrap()
    else {
        panic!("expected RemoteRangeReadable");
    };
    let mut s = reader
        .open_range(ByteRange {
            offset: 0,
            len: entry.size,
        })
        .await
        .unwrap();
    let mut out = Vec::new();
    while let Some(c) = s.next().await {
        out.extend_from_slice(&c.unwrap());
    }
    out
}

#[tokio::test]
async fn vaults_written_with_the_rship_0_1_derivation_still_decrypt() {
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy-v0.1");
    let tmp = tempfile::TempDir::new().unwrap();
    for (sub, salt, name, len, seed) in [
        ("default-salt", None, "docs/hello.bin", 70_000usize, 7u8),
        (
            "custom-salt",
            Some(&b"legacy-salt-0001"[..]),
            "notes.txt",
            1_000usize,
            11u8,
        ),
    ] {
        let root = tmp.path().join(sub);
        copy_tree(&fixtures.join(sub), &root);
        let local: Arc<dyn StorageBackend> = Arc::new(LocalBackend::new("local", &root).unwrap());
        let keys = MasterKey::from_passphrase_legacy(LEGACY_FIXTURE_PASSPHRASE, salt)
            .unwrap()
            .derive_subkeys();
        let crypto = CryptoBackend::new(local, CryptoConfig::new("legacy"), keys).unwrap();

        let listed: Vec<String> = crypto
            .list_stream(&RelPath::root(), true)
            .await
            .unwrap()
            .map(|e| e.unwrap().nfc_path.as_str().to_string())
            .collect()
            .await;
        assert!(listed.iter().any(|p| p == name), "{sub}: listed {listed:?}");
        assert_eq!(
            read_all(&crypto, name).await,
            legacy_fixture_payload(len, seed),
            "{sub}: decrypted payload mismatch"
        );
    }
}
