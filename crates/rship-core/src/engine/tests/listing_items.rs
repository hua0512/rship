//! Single listed items a backend treats specially: one it cannot list, one it can never
//! delete, and one whose listed size is only an estimate.

use super::super::*;
use crate::chaos::ChaosBackend;
use crate::clock::VirtualClock;
use crate::state::{JobMode, MemoryJournalStore, MemorySyncIndex};

const MTIME: i64 = 1_700_000_000_000_000_000;

/// The pipelined, indexed and streaming strategies.
fn backends() -> Vec<(&'static str, Arc<ChaosBackend>, Arc<ChaosBackend>)> {
    let unordered = |name: &str| ChaosBackend::parallel_s3_like(name, 64 * 1024);
    let ordered =
        |name: &str| Arc::new(unordered(name).with_caps(|c| c.supports_ordered_utf8_list = true));
    vec![
        (
            "pipelined",
            Arc::new(unordered("src")),
            Arc::new(unordered("dst")),
        ),
        (
            "indexed",
            Arc::new(ChaosBackend::sequential_gdrive_like("src", 64 * 1024)),
            Arc::new(unordered("dst")),
        ),
        ("streaming", ordered("src"), ordered("dst")),
    ]
}

async fn run(src: &Arc<ChaosBackend>, dst: &Arc<ChaosBackend>, cfg: &EngineConfig) -> RunReport {
    TransferEngine::new(
        src.clone(),
        dst.clone(),
        Arc::new(MemoryJournalStore::new()),
        BufferPool::new(512 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new_instant_sleep(1_700_000_500)),
        CancelFlag::new(),
    )
    .run(cfg, Arc::new(MemorySyncIndex::new()))
    .await
    .unwrap()
}

fn sync() -> EngineConfig {
    let mut cfg = EngineConfig::new("listing-items", JobMode::Sync, "src:", "dst:");
    cfg.max_delete_percent = None;
    cfg
}

/// One item that cannot be listed, on either side, fails only its own path: the other
/// files are transferred, its counterpart is left alone, and nothing is deleted.
#[tokio::test]
async fn an_unlistable_item_fails_only_its_own_path() {
    // An ordered listing has no item errors.
    for (strategy, src, dst) in backends().into_iter().take(2) {
        for broken_on_src in [true, false] {
            let ctx = format!("{strategy}, broken_on_src={broken_on_src}");
            for name in ["docs/broken", "docs/a", "z"] {
                src.insert_file(name, b"new".to_vec(), MTIME);
            }
            dst.insert_file("docs/broken", b"theirs".to_vec(), MTIME);
            dst.insert_file("orphan", b"old".to_vec(), MTIME);
            let side = if broken_on_src { &src } else { &dst };
            side.fail_listing_of("docs/broken");

            let report = run(&src, &dst, &sync()).await;
            assert!(!report.is_success(), "{ctx}");
            let failed: Vec<_> = report
                .error_details
                .iter()
                .map(|e| e.path.as_deref())
                .collect();
            assert_eq!(failed, [Some("docs/broken")], "{ctx}");
            assert_eq!(report.items_deleted, 0, "{ctx}");
            assert_eq!(
                dst.get_file_bytes("docs/broken").unwrap(),
                b"theirs",
                "{ctx}"
            );
            for name in ["docs/a", "z"] {
                assert_eq!(dst.get_file_bytes(name).unwrap(), b"new", "{ctx}: {name}");
            }
            assert!(dst.get_file_bytes("orphan").is_some(), "{ctx}");

            for store in [&src, &dst] {
                store.clear_unlistable();
                for name in ["docs/broken", "docs/a", "z", "orphan"] {
                    let path = BackendPath::from_rel(RelPath::parse(name).unwrap());
                    store.delete(&path).await.unwrap();
                }
            }
        }
    }
}

/// An unlistable item the filter excludes is not part of the run.
#[tokio::test]
async fn an_excluded_unlistable_item_is_ignored() {
    for (strategy, src, dst) in backends().into_iter().take(2) {
        for side in [&src, &dst] {
            side.insert_file("docs/broken", b"x".to_vec(), MTIME);
            side.fail_listing_of("docs/broken");
        }
        src.insert_file("a", b"new".to_vec(), MTIME);
        dst.insert_file("orphan", b"old".to_vec(), MTIME);
        let mut cfg = sync();
        cfg.filter = FilterSet::new(&[], &["docs/broken".to_string()]).unwrap();

        let report = run(&src, &dst, &cfg).await;
        assert!(report.is_success(), "{strategy}: {:?}", report.errors);
        assert!(dst.get_file_bytes("a").is_some(), "{strategy}");
        assert!(dst.get_file_bytes("orphan").is_none(), "{strategy}");
        assert!(dst.get_file_bytes("docs/broken").is_some(), "{strategy}");
    }
}

/// `sync` keeps a destination-only entry its backend can never delete, and the directory
/// that holds it.
#[tokio::test]
async fn sync_keeps_read_only_destination_entries() {
    for (strategy, src, dst) in backends() {
        src.insert_file("a", b"new".to_vec(), MTIME);
        for dir in ["docs", "old"] {
            dst.mkdir(&RelPath::parse(dir).unwrap()).await.unwrap();
        }
        dst.insert_file("docs/native", b"doc".to_vec(), MTIME);
        dst.insert_file("old/orphan", b"old".to_vec(), MTIME);
        dst.set_read_only("docs/native");

        let report = run(&src, &dst, &sync()).await;
        assert!(report.is_success(), "{strategy}: {:?}", report.errors);
        assert!(dst.get_file_bytes("docs/native").is_some(), "{strategy}");
        assert!(dst.get_file_bytes("old/orphan").is_none(), "{strategy}");
        assert_eq!(report.items_deleted, 2, "{strategy}: `old` and its file");
    }
}

/// The transfer uses the size read right before it, not the estimate in the listing.
#[tokio::test]
async fn a_transfer_refreshes_an_estimated_source_size() {
    for (strategy, src, dst) in backends().into_iter().take(2) {
        src.insert_file("export", vec![7; 5000], MTIME);
        src.list_with_size("export", 12);

        let report = run(&src, &dst, &sync()).await;
        assert!(report.is_success(), "{strategy}: {:?}", report.errors);
        assert_eq!(dst.get_file_bytes("export").unwrap(), vec![7; 5000]);
        assert_eq!(report.bytes_transferred, 5000, "{strategy}");
    }
}
