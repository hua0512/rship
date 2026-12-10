//! `--max-delete` counts the same planned deletes on every planning path.

use super::super::*;
use crate::chaos::ChaosBackend;
use crate::clock::VirtualClock;
use crate::state::{JobMode, MemoryJournalStore, MemorySyncIndex};

const MTIME: i64 = 1_700_000_000_000_000_000;

/// A destination directory that something surviving lies under is never deleted, so it
/// does not count toward `--max-delete` either. On the streaming merge such a directory
/// can be known to survive before the merge yields it: a directory with an NFD name reads
/// ahead into its children, and a Unicode collision among them is reported (and protects
/// the directory) first. Only `z.txt` is planned for deletion, so `--max-delete 1` holds.
#[tokio::test]
async fn streaming_max_delete_does_not_count_a_directory_known_to_survive() {
    let ordered = |name: &str| {
        ChaosBackend::parallel_s3_like(name, 128 * 1024)
            .with_caps(|c| c.supports_ordered_utf8_list = true)
    };
    let src = ordered("src");
    src.insert_file("b.txt", b"b".to_vec(), MTIME);
    let dst = Arc::new(ordered("dst"));
    dst.insert_dir("cafe\u{0301}");
    dst.insert_file("cafe\u{0301}/a\u{0301}.txt", b"nfd".to_vec(), MTIME);
    dst.insert_file("cafe\u{0301}/\u{00e1}.txt", b"nfc".to_vec(), MTIME);
    dst.insert_file("z.txt", b"z".to_vec(), MTIME);
    let engine = TransferEngine::new(
        Arc::new(src),
        dst.clone(),
        Arc::new(MemoryJournalStore::new()),
        BufferPool::new(512 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new_instant_sleep(1_700_000_000)),
        CancelFlag::new(),
    );
    let cfg = EngineConfig::new("job-max-delete", JobMode::Sync, "src:", "dst:")
        .with_delete(true)
        .with_delete_mode(DeleteMode::After)
        .with_max_delete(Some(1));
    let rep = engine
        .run(&cfg, Arc::new(MemorySyncIndex::new()))
        .await
        .unwrap();

    assert!(!rep.conflicts.is_empty(), "the collision is reported");
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert_eq!(
        rep.deleted_items,
        [DeletedEntry::new("z.txt", EntryKind::File)]
    );
    assert!(dst.has_entry("café", EntryKind::Directory));
    assert!(dst.get_file_bytes("z.txt").is_none());
}
