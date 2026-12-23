//! Stores that escape file names differently (S3 keeps a carriage return as its control
//! picture, GCS as is) list the same files in different orders. A sync between them must
//! still see every file on both sides.

use super::super::*;
use crate::chaos::ChaosBackend;
use crate::clock::VirtualClock;
use crate::state::{ConflictKind, JobMode, MemoryJournalStore, MemorySyncIndex};

const MTIME: i64 = 1_700_000_000_000_000_000;

fn plain(name: &str) -> Arc<ChaosBackend> {
    let store = ChaosBackend::parallel_s3_like(name, 64 * 1024);
    Arc::new(store.with_stored_names("plain-names", str::to_string))
}

fn escaping(name: &str) -> Arc<ChaosBackend> {
    let store = ChaosBackend::parallel_s3_like(name, 64 * 1024);
    Arc::new(store.with_stored_names("escaped-names", |raw| {
        raw.replace('␍', "‛␍")
            .replace('\r', "␍")
            .replace('＼', "\\")
    }))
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
    let mut cfg = EngineConfig::new("stored-names", JobMode::Sync, "src:", "dst:");
    cfg.max_delete_percent = None;
    cfg
}

/// `Icon\r` sorts before `Icon.png` in one store and after it in the other. The merge
/// used to pass it by on one side, delete it from the destination and report success.
#[tokio::test]
async fn sync_pairs_files_the_two_stores_list_in_different_orders() {
    let trees: [&[&str]; 2] = [
        &["Icon\r", "Icon.png", "Zed.txt"],
        &["Photos/Icon\r", "Photos/Icons/a.png", "Zed.txt"],
    ];
    for files in trees {
        for (src, dst) in [
            (plain("src"), escaping("dst")),
            (escaping("src"), plain("dst")),
        ] {
            for file in files {
                src.insert_file(file, b"same".to_vec(), MTIME);
            }
            dst.insert_file("Icon-orphan", b"old".to_vec(), MTIME);

            let first = run(&src, &dst, &sync()).await;
            assert!(first.is_success(), "{files:?}: {:?}", first.errors);
            assert_eq!(first.files_transferred, files.len() as u64, "{files:?}");
            assert_eq!(first.items_deleted, 1, "{files:?}: the orphan");

            let again = run(&src, &dst, &sync()).await;
            assert!(again.is_success(), "{files:?}: {:?}", again.errors);
            assert_eq!(again.files_transferred, 0, "{files:?}");
            assert_eq!(again.items_deleted, 0, "{files:?}");
            for file in files {
                assert!(dst.get_file_bytes(file).is_some(), "{file:?} is gone");
            }
        }
    }
}

/// More escaped names than the merge keeps in memory, next to names both stores agree on.
fn many_escaped_names() -> Vec<String> {
    let names = (0..300).map(|i| match i % 3 {
        0 => format!("logs＼f{i:03}.txt"),
        1 => format!("logs＼2026＼f{i:03}.txt"),
        _ => format!("logs.{i:03}.txt"),
    });
    names.collect()
}

/// Two stores of the same kind agree on the order, so no name needs a buffer. The merge
/// used to drop every name past its buffer as a conflict.
#[tokio::test]
async fn stores_of_one_kind_merge_any_number_of_escaped_names() {
    let (src, dst) = (escaping("src"), escaping("dst"));
    let names = many_escaped_names();
    for name in &names {
        src.insert_file(name, b"log".to_vec(), MTIME);
    }
    dst.insert_file("logs＼orphan", b"old".to_vec(), MTIME);

    let report = run(&src, &dst, &sync()).await;
    assert!(report.is_success(), "{:?}", report.errors);
    assert!(
        report.conflicts.is_empty(),
        "{:?}",
        report.conflicts.first()
    );
    assert_eq!(report.files_transferred, names.len() as u64);
    assert_eq!(report.items_deleted, 1);

    let again = run(&src, &dst, &sync()).await;
    assert_eq!(again.files_transferred, 0);
    assert_eq!(again.files_skipped, names.len() as u64);
}

/// Stores of different kinds need the buffer; when it is full the run compares both sides
/// through the index instead, once, and counts every file once.
#[tokio::test]
async fn a_full_name_buffer_falls_back_to_the_index() {
    for (src, dst) in [
        (plain("src"), escaping("dst")),
        (escaping("src"), plain("dst")),
    ] {
        let names = many_escaped_names();
        src.insert_file("a-first.txt", b"first".to_vec(), MTIME);
        for name in &names {
            src.insert_file(name, b"log".to_vec(), MTIME);
        }
        for name in names.iter().take(150) {
            dst.insert_file(name, b"log".to_vec(), MTIME);
        }
        dst.insert_file("logs＼orphan", b"old".to_vec(), MTIME);

        let report = run(&src, &dst, &sync()).await;
        assert!(report.is_success(), "{:?}", report.errors);
        assert!(
            report.conflicts.is_empty(),
            "{:?}",
            report.conflicts.first()
        );
        assert_eq!(report.files_transferred, 151);
        assert_eq!(report.files_skipped, 150);
        assert_eq!(report.items_deleted, 1);
        assert_eq!(dst.file_count(), 301);
        assert_eq!(dst.put_single_shot_calls(), 151, "no file is sent twice");

        let mut dry = sync();
        dry.dry_run = true;
        src.insert_file("a-second.txt", b"second".to_vec(), MTIME);
        let report = run(&src, &dst, &dry).await;
        assert!(report.is_success(), "{:?}", report.errors);
        assert_eq!(report.files_transferred, 1, "planned once");
        assert_eq!(report.files_skipped, 301);
    }
}

/// The source spells `K` with a Kelvin sign (U+212A), which sorts far behind it. The
/// destination's plain `K` was planned for deletion before the pair was found.
#[tokio::test]
async fn sync_keeps_a_file_whose_source_spelling_sorts_later() {
    let (src, dst) = (plain("src"), plain("dst"));
    src.insert_file("\u{212A}", b"same".to_vec(), MTIME);
    src.insert_file("Z", b"same".to_vec(), MTIME);
    for name in ["K", "Z", "orphan"] {
        dst.insert_file(name, b"same".to_vec(), MTIME);
    }

    let report = run(&src, &dst, &sync()).await;
    assert!(report.is_success(), "{:?}", report.errors);
    assert_eq!(report.items_deleted, 1, "only the orphan");
    assert!(dst.get_file_bytes("K").is_some());
    assert!(dst.get_file_bytes("orphan").is_none());
}

/// `move` between two names of one file: that path is a conflict and keeps both names. It
/// used to abort the run before any other file was moved.
#[tokio::test]
async fn move_skips_a_hard_linked_pair_and_moves_the_rest() {
    for ordered in [false, true] {
        let store = Arc::new(
            ChaosBackend::parallel_s3_like("disk", 64 * 1024)
                .with_caps(|c| c.supports_ordered_utf8_list = ordered),
        );
        for name in ["from/a", "from/linked", "from/z"] {
            store.insert_file(name, name.as_bytes().to_vec(), MTIME);
        }
        store.link_file("from/linked", "to/linked");

        let cfg = EngineConfig::new("hard-link", JobMode::Move, "disk:from", "disk:to")
            .with_prefixes(
                RelPath::parse("from").unwrap(),
                RelPath::parse("to").unwrap(),
            );
        let report = run(&store, &store, &cfg).await;
        assert!(
            report.errors.is_empty(),
            "ordered={ordered}: {:?}",
            report.errors
        );
        assert_eq!(report.conflicts.len(), 1, "ordered={ordered}");
        assert_eq!(report.conflicts[0].kind, ConflictKind::SameFile);
        assert_eq!(report.conflicts[0].nfc_path.as_str(), "linked");
        for name in ["from/linked", "to/linked"] {
            assert_eq!(store.get_file_bytes(name).unwrap(), b"from/linked");
        }
        for name in ["a", "z"] {
            assert!(store.get_file_bytes(&format!("from/{name}")).is_none());
            assert!(store.get_file_bytes(&format!("to/{name}")).is_some());
        }
    }
}
