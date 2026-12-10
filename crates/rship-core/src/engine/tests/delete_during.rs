//! `--delete-during` stops deleting once the transfer workers are gone.

use super::super::*;
use crate::chaos::{ChaosBackend, FaultSchedule};
use crate::clock::VirtualClock;
use crate::state::{JobMode, MemoryJournalStore, MemorySyncIndex};

const MTIME: i64 = 1_700_000_000_000_000_000;

/// Every transfer worker panics on its first upload, so the pool closes while the source
/// rows are still being fed. Before, the worker errors reached the report only after the
/// pass, so the `--delete-during` deletes ran anyway, with the directories of the source
/// rows never fed left unprotected. Now no delete runs once the pool has closed, and the
/// run ends with the worker error, as `--delete-after` does.
#[tokio::test]
async fn delete_during_deletes_nothing_once_the_transfer_workers_are_gone() {
    let src = Arc::new(ChaosBackend::parallel_s3_like("src", 64 * 1024));
    let dst = Arc::new(ChaosBackend::parallel_s3_like("dst", 64 * 1024));
    // Far more source files than the work queue holds (256).
    for i in 0..600 {
        src.insert_file(&format!("f/{i:04}.bin"), vec![i as u8; 64], MTIME);
    }
    for i in 0..5 {
        dst.insert_file(&format!("extra/{i}.bin"), vec![0xEE; 16], MTIME);
    }
    dst.set_faults(FaultSchedule {
        panic_on_upload: true,
        ..Default::default()
    });
    let engine = TransferEngine::new(
        src,
        dst.clone(),
        Arc::new(MemoryJournalStore::new()),
        BufferPool::new(256 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new_instant_sleep(1_700_000_100)),
        CancelFlag::new(),
    );
    let cfg = EngineConfig::new("job-delete-during-panic", JobMode::Sync, "src:", "dst:")
        .with_transfers(2)
        .with_delete(true)
        .with_delete_mode(DeleteMode::During)
        .with_allow_server_side_copy(false)
        .with_max_retries(0);
    let rep = engine
        .run(&cfg, Arc::new(MemorySyncIndex::new()))
        .await
        .unwrap();

    assert!(!rep.is_success());
    assert!(
        rep.errors
            .iter()
            .any(|e| e.contains("transfer workers exited before all planned transfers")),
        "{:?}",
        rep.errors
    );
    assert_eq!(rep.items_deleted, 0, "{:?}", rep.deleted_items);
    for i in 0..5 {
        assert!(
            dst.get_file_bytes(&format!("extra/{i}.bin")).is_some(),
            "extra/{i}.bin was deleted after the transfer workers exited"
        );
    }
}
