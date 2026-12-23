mod stored_names;

use super::*;
use crate::backend::{BackendPath, StorageBackend};
use crate::buffer::BufferPool;
use crate::chaos::{ChaosBackend, InMemoryJournal, InMemorySyncIndex};
use crate::clock::VirtualClock;
use crate::engine::CancelFlag;
use std::time::Duration;

async fn upsert_chaos(b: &ChaosBackend, path: &str, data: &[u8], mtime_ns: i64) {
    let rel = RelPath::parse(path).unwrap();
    b.delete(&BackendPath::from_rel(rel)).await.unwrap();
    b.insert_file(path, data.to_vec(), mtime_ns);
}

#[tokio::test]
async fn three_tree_bisync_propagates_both_directions_deletes_and_preserves_conflicts() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let side_a = Arc::new(ChaosBackend::sequential_gdrive_like("a", 256 * 1024));
    let side_b = Arc::new(ChaosBackend::sequential_gdrive_like("b", 256 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).unwrap();

    // Initial seed: `only_a.txt` on A, `only_b.txt` on B, `shared.txt` on A.
    side_a.insert_file("only_a.txt", b"from-a".to_vec(), 1_700_000_000_000_000_000);
    side_a.insert_file("shared.txt", b"v1".to_vec(), 1_700_000_000_000_000_000);
    side_b.insert_file("only_b.txt", b"from-b".to_vec(), 1_700_000_000_000_000_000);

    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        pool.clone(),
        clock.clone(),
        CancelFlag::new(),
    );

    // Round 1: initial convergence!
    let r1 = engine
        .run(
            &BisyncConfig::new("bs-1", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r1.errors.is_empty(), "{:?}", r1.errors);
    assert_eq!(r1.copied_a_to_b, 2);
    assert_eq!(r1.copied_b_to_a, 1);
    assert_eq!(side_b.get_file_bytes("only_a.txt").unwrap(), b"from-a");
    assert_eq!(side_a.get_file_bytes("only_b.txt").unwrap(), b"from-b");
    assert_eq!(side_b.get_file_bytes("shared.txt").unwrap(), b"v1");

    // Round 2:
    // - Delete `only_a.txt` on A -> must delete on B!
    // - Edit `only_b.txt` on B -> must propagate B -> A!
    // - Edit `shared.txt` concurrently on BOTH A ("v2-from-a") and B ("v2-from-b-longer")!
    clock.advance(Duration::from_secs(10));
    let t2 = clock.now_unix_nanos();
    side_a
        .delete(&BackendPath::from_rel(
            RelPath::parse("only_a.txt").unwrap(),
        ))
        .await
        .unwrap();
    upsert_chaos(&side_b, "only_b.txt", b"from-b-edited", t2).await;
    upsert_chaos(&side_a, "shared.txt", b"v2-from-a", t2).await;
    upsert_chaos(
        &side_b,
        "shared.txt",
        b"v2-from-b-longer",
        t2 + 1_000_000_000,
    )
    .await;

    let r2 = engine
        .run(
            &BisyncConfig::new("bs-2", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r2.errors.is_empty(), "{:?}", r2.errors);
    assert_eq!(r2.deleted_on_b, 1);
    assert_eq!(r2.conflicts_resolved, 1);

    assert!(side_b.get_file_bytes("only_a.txt").is_none());
    assert_eq!(
        side_a.get_file_bytes("only_b.txt").unwrap(),
        b"from-b-edited"
    );
    assert_eq!(side_a.get_file_bytes("shared.txt").unwrap(), b"v2-from-a");
    assert_eq!(side_b.get_file_bytes("shared.txt").unwrap(), b"v2-from-a");
    let conflict_name = format!("shared.conflict-{}.txt", clock.now_unix_secs());
    assert_eq!(
        side_a.get_file_bytes(&conflict_name).unwrap(),
        b"v2-from-b-longer"
    );
    assert_eq!(
        side_b.get_file_bytes(&conflict_name).unwrap(),
        b"v2-from-b-longer"
    );

    // Round 3: Modify-vs-Delete conflict under `ConflictStrategy::Abort` MUST preserve modified side!
    clock.advance(Duration::from_secs(10));
    let t3 = clock.now_unix_nanos();
    side_a
        .delete(&BackendPath::from_rel(
            RelPath::parse("only_b.txt").unwrap(),
        ))
        .await
        .unwrap();
    upsert_chaos(&side_b, "only_b.txt", b"important-edit-dont-lose", t3).await;

    let mut cfg3 = BisyncConfig::new("bs-3", "a", "b");
    cfg3.conflict_strategy = ConflictStrategy::Abort;
    let r3 = engine
        .run(&cfg3, Arc::new(InMemorySyncIndex::default()))
        .await
        .unwrap();
    assert_eq!(r3.conflicts.len(), 1);
    assert_eq!(r3.conflicts[0].kind, ConflictKind::ModifyDeleteConflict);
    assert_eq!(
        side_b.get_file_bytes("only_b.txt").unwrap(),
        b"important-edit-dont-lose"
    );

    // Round 4: `--resync` resets prior baselines and merges the union of A & B without
    // inferring deletions from stale baseline rows!
    clock.advance(Duration::from_secs(10));
    side_a
        .delete(&BackendPath::from_rel(
            RelPath::parse("shared.txt").unwrap(),
        ))
        .await
        .unwrap();
    let cfg4 = BisyncConfig::new("bs-4", "a", "b").with_resync(true);
    let r4 = engine
        .run(&cfg4, Arc::new(InMemorySyncIndex::default()))
        .await
        .unwrap();
    assert!(r4.errors.is_empty(), "{:?}", r4.errors);
    assert_eq!(r4.deleted_on_a, 0);
    assert_eq!(r4.deleted_on_b, 0);
    assert_eq!(side_a.get_file_bytes("shared.txt").unwrap(), b"v2-from-a");
    assert_eq!(
        side_a.get_file_bytes("only_b.txt").unwrap(),
        b"important-edit-dont-lose"
    );
}

#[tokio::test]
async fn bisync_multipart_large_file_keepboth_counters_and_baseline_pagination() {
    use crate::state::{JournalStore, compute_pair_key};

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    // `parallel_s3_like` has `single_shot_max_bytes = 16 KiB`, `part_size = 64 KiB`,
    // forcing multi-part uploads via `execute_transfer_task` for files > 16 KiB!
    let side_a = Arc::new(ChaosBackend::parallel_s3_like("a", 64 * 1024));
    let side_b = Arc::new(ChaosBackend::parallel_s3_like("b", 64 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(2 * 1024 * 1024, 64 * 1024).unwrap();

    let big_payload: Vec<u8> = (0..(192 * 1024 + 321))
        .map(|i| ((i * 29 + 7) % 251) as u8)
        .collect();
    side_a.insert_file("big.bin", big_payload.clone(), 1_700_000_000_000_000_000);
    for i in 0..4 {
        side_a.insert_file(
            &format!("small_{i}.txt"),
            format!("data-{i}").into_bytes(),
            1_700_000_000_000_000_000,
        );
    }

    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        pool.clone(),
        clock.clone(),
        CancelFlag::new(),
    );

    // Round 1: initial convergence exercises parallel multipart upload for `big.bin`.
    let r1 = engine
        .run(
            &BisyncConfig::new("bs-mp-1", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r1.errors.is_empty(), "{:?}", r1.errors);
    assert_eq!(r1.copied_a_to_b, 5);
    assert_eq!(side_b.get_file_bytes("big.bin").unwrap(), big_payload);
    assert!(
        side_b.upload_request_count() >= 4,
        "big.bin must be uploaded via multipart chunks (saw {} upload requests)",
        side_b.upload_request_count()
    );

    // Verify `next_baseline_page` cursor pagination over the 5 baselines in strict ascending order.
    let pair_key = compute_pair_key(&side_a.endpoint_identity(), &side_b.endpoint_identity());
    let mut after: Option<String> = None;
    let mut seen = Vec::new();
    loop {
        let page = journal
            .next_baseline_page(&pair_key, after.as_deref(), 2)
            .await
            .unwrap();
        if page.is_empty() {
            break;
        }
        after = Some(page.last().unwrap().nfc_path.as_str().to_string());
        seen.extend(page.into_iter().map(|b| b.nfc_path.as_str().to_string()));
    }
    assert_eq!(
        seen,
        vec![
            "big.bin",
            "small_0.txt",
            "small_1.txt",
            "small_2.txt",
            "small_3.txt"
        ]
    );

    // Round 2: trigger a `KeepBoth` conflict and check job counter parity (`files_done` / `bytes_done`).
    clock.advance(Duration::from_secs(10));
    let t2 = clock.now_unix_nanos();
    upsert_chaos(&side_a, "small_0.txt", b"edit-from-a", t2).await;
    upsert_chaos(
        &side_b,
        "small_0.txt",
        b"edit-from-b-longer",
        t2 + 1_000_000_000,
    )
    .await;

    let r2 = engine
        .run(
            &BisyncConfig::new("bs-mp-2", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r2.errors.is_empty(), "{:?}", r2.errors);
    assert_eq!(r2.conflicts_resolved, 1);
    let job2 = journal.get_job("bs-mp-2").await.unwrap().unwrap();
    // KeepBoth writes B's conflict copy on B, copies it to A, and copies A's winner to B = 2 cross-side copies + 1 local conflict copy.
    assert!(
        job2.files_done >= 2,
        "KeepBoth job.files_done must reflect resolved conflict transfers (got {})",
        job2.files_done
    );
    assert!(
        job2.bytes_done >= (b"edit-from-a".len() + b"edit-from-b-longer".len()) as u64,
        "KeepBoth job.bytes_done must include transferred bytes (got {})",
        job2.bytes_done
    );
}

#[tokio::test]
async fn rclone_bisync_filter_drift_empty_side_guard_modtime_precision_and_conflict_convergence() {
    use crate::error::ErrorKind;
    use crate::filter::FilterSet;

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    // Side A: 100ns precision (NTFS/APFS); Side B: 2s precision (FAT32/older WebDAV)
    let side_a = Arc::new(
        ChaosBackend::sequential_gdrive_like("prec-a", 256 * 1024)
            .with_caps(|c| c.mtime_granularity = Duration::from_nanos(100)),
    );
    let side_b = Arc::new(
        ChaosBackend::sequential_gdrive_like("prec-b", 256 * 1024)
            .with_caps(|c| c.mtime_granularity = Duration::from_secs(2)),
    );
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).unwrap();

    side_a.insert_file("doc.txt", b"hello-v1".to_vec(), 1_700_000_000_123_456_700);
    side_a.insert_file("keep.log", b"log-v1".to_vec(), 1_700_000_000_000_000_000);
    side_b.insert_file("other.txt", b"from-b".to_vec(), 1_700_000_000_000_000_000);

    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        pool.clone(),
        clock.clone(),
        CancelFlag::new(),
    );

    // 1. Initial sync with filter `--exclude *.log`
    let f1 = FilterSet::new(&[], &["*.log".into()]).unwrap();
    let r1 = engine
        .run(
            &BisyncConfig::new("g-1", "a", "b").with_filter(f1.clone()),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r1.is_success(), "{:?}", r1.errors);
    assert_eq!(r1.copied_a_to_b, 1); // doc.txt only (keep.log excluded)
    assert_eq!(r1.copied_b_to_a, 1); // other.txt
    assert!(side_b.get_file_bytes("keep.log").is_none());

    // 2. Cross-precision modtime convergence: truncate Side B's mtime to 2s boundary (+1.2s drift)
    // and run 2 more rounds -> MUST produce 0 transfers & 0 errors!
    upsert_chaos(&side_b, "doc.txt", b"hello-v1", 1_700_000_000_000_000_000).await;
    for round in 2..=3 {
        let r = engine
            .run(
                &BisyncConfig::new(format!("g-conv-{round}"), "a", "b").with_filter(f1.clone()),
                Arc::new(InMemorySyncIndex::default()),
            )
            .await
            .unwrap();
        assert!(r.is_success(), "round {round} errors: {:?}", r.errors);
        assert_eq!(r.copied_a_to_b, 0, "round {round} must not re-copy A->B");
        assert_eq!(r.copied_b_to_a, 0, "round {round} must not re-copy B->A");
        assert_eq!(r.deleted_on_a, 0);
        assert_eq!(r.deleted_on_b, 0);
    }

    // 3. Filter drift guard: changing filters WITHOUT `--resync` MUST fail PreconditionFailed
    // BEFORE mutating either side!
    let f2 = FilterSet::new(&[], &["*.tmp".into()]).unwrap();
    let err = engine
        .run(
            &BisyncConfig::new("g-drift", "a", "b").with_filter(f2.clone()),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::PreconditionFailed);
    assert!(
        err.message.contains("filter rules changed"),
        "unexpected error: {err}"
    );
    // Side B must remain completely untouched (`keep.log` was NOT copied).
    assert!(side_b.get_file_bytes("keep.log").is_none());

    // 4. Re-running with `--resync` adopts the new filter cleanly and converges `keep.log`!
    let r_resync = engine
        .run(
            &BisyncConfig::new("g-resync", "a", "b")
                .with_filter(f2.clone())
                .with_resync(true),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r_resync.is_success(), "{:?}", r_resync.errors);
    assert_eq!(side_b.get_file_bytes("keep.log").unwrap(), b"log-v1");

    // 5. Conflict-copy convergence: create a KeepBoth conflict, then run a subsequent bisync
    // round and confirm zero transfers and NO `.conflict.conflict` recursion!
    clock.advance(Duration::from_secs(30));
    let t_conf = clock.now_unix_nanos();
    upsert_chaos(&side_a, "doc.txt", b"hello-v2-a", t_conf).await;
    upsert_chaos(
        &side_b,
        "doc.txt",
        b"hello-v2-b-diff",
        t_conf + 5_000_000_000,
    )
    .await;
    let r_conf = engine
        .run(
            &BisyncConfig::new("g-conf-1", "a", "b").with_filter(f2.clone()),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r_conf.is_success(), "{:?}", r_conf.errors);
    assert_eq!(r_conf.conflicts_resolved, 1);

    let r_after_conf = engine
        .run(
            &BisyncConfig::new("g-conf-2", "a", "b").with_filter(f2.clone()),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r_after_conf.is_success(), "{:?}", r_after_conf.errors);
    assert_eq!(r_after_conf.copied_a_to_b, 0);
    assert_eq!(r_after_conf.copied_b_to_a, 0);
    assert_eq!(r_after_conf.conflicts_resolved, 0);

    // 6. Empty-side disaster guard: simulate Side A mount disappearing (all files gone on A).
    // Bisync MUST refuse and preserve ALL files on Side B!
    for name in [
        "doc.txt",
        "keep.log",
        "other.txt",
        &format!("doc.conflict-{}.txt", clock.now_unix_secs()),
    ] {
        side_a
            .delete(&BackendPath::from_rel(RelPath::parse(name).unwrap()))
            .await
            .unwrap();
    }
    assert_eq!(side_a.file_count(), 0);
    let b_before = side_b.file_count();
    assert!(b_before >= 4);

    let err_empty = engine
        .run(
            &BisyncConfig::new("g-empty", "a", "b").with_filter(f2.clone()),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap_err();
    assert_eq!(err_empty.kind, ErrorKind::PreconditionFailed);
    assert!(
        err_empty.message.contains("empty-side safety guard"),
        "unexpected error: {err_empty}"
    );
    assert_eq!(
        side_b.file_count(),
        b_before,
        "empty-side guard MUST protect every file on Side B"
    );

    // Explicit `--force-empty-side` allows intentional full wipe propagation when user overrides.
    let r_forced = engine
        .run(
            &BisyncConfig::new("g-force-empty", "a", "b")
                .with_filter(f2)
                .with_force_empty_side(true),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r_forced.is_success(), "{:?}", r_forced.errors);
    assert_eq!(side_b.file_count(), 0);
}

#[tokio::test]
async fn bisync_streaming_merge_ordered_s3_enforces_empty_side_guard_and_converges() {
    use crate::error::ErrorKind;

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let side_a = Arc::new(
        ChaosBackend::parallel_s3_like("s3-a", 64 * 1024)
            .with_caps(|c| c.supports_ordered_utf8_list = true),
    );
    let side_b = Arc::new(
        ChaosBackend::parallel_s3_like("s3-b", 64 * 1024)
            .with_caps(|c| c.supports_ordered_utf8_list = true),
    );
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 64 * 1024).unwrap();

    side_a.insert_file("alpha.txt", b"a1".to_vec(), 1_700_000_000_000_000_000);
    side_b.insert_file("beta.txt", b"b1".to_vec(), 1_700_000_000_000_000_000);

    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        pool.clone(),
        clock.clone(),
        CancelFlag::new(),
    );

    let r1 = engine
        .run(
            &BisyncConfig::new("s3-bs-1", "s3a", "s3b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r1.is_success(), "{:?}", r1.errors);
    assert_eq!(side_a.file_count(), 2);
    assert_eq!(side_b.file_count(), 2);

    // Wipe side B (simulating misconfigured empty bucket/prefix) AND add a brand-new file on A:
    // streaming merge MUST abort BEFORE copying `gamma.txt` into empty Side B OR deleting on A!
    side_a.insert_file("gamma.txt", b"new-a".to_vec(), 1_700_000_005_000_000_000);
    side_b
        .delete(&BackendPath::from_rel(RelPath::parse("alpha.txt").unwrap()))
        .await
        .unwrap();
    side_b
        .delete(&BackendPath::from_rel(RelPath::parse("beta.txt").unwrap()))
        .await
        .unwrap();
    assert_eq!(side_b.file_count(), 0);

    let err = engine
        .run(
            &BisyncConfig::new("s3-bs-empty", "s3a", "s3b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::PreconditionFailed);
    assert_eq!(
        side_a.file_count(),
        3,
        "streaming-merge empty-side guard must block all deletions on Side A"
    );
    assert_eq!(
        side_b.file_count(),
        0,
        "streaming-merge empty-side guard must abort BEFORE uploading new files to empty Side B"
    );
}

#[tokio::test]
async fn d3_interrupted_first_bisync_arms_empty_side_guard() {
    use crate::chaos::FaultSchedule;
    use crate::error::ErrorKind;
    use crate::state::{JournalStore, compute_pair_key};

    // Part A: Run 1 copies 3 files A->B and fails on file 4 (so end-of-run `bisync_state`
    // is never reached). Side A then disappears -> Run 2 MUST refuse to mass-delete Side B!
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let side_a = Arc::new(ChaosBackend::sequential_gdrive_like("d3-a", 256 * 1024));
    let side_b = Arc::new(ChaosBackend::sequential_gdrive_like("d3-b", 256 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).unwrap();

    for i in 0..4 {
        side_a.insert_file(
            &format!("file_{i}.txt"),
            format!("content-{i}").into_bytes(),
            1_700_000_000_000_000_000,
        );
    }
    let mut faults = FaultSchedule::default();
    faults.fail_put_paths.insert("file_3.txt".into());
    side_b.set_faults(faults);

    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        pool.clone(),
        clock.clone(),
        CancelFlag::new(),
    );

    let r1 = engine
        .run(
            &BisyncConfig::new("d3-bs-1", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(!r1.is_success(), "run 1 should fail on file_3.txt");
    assert_eq!(side_b.file_count(), 3, "run 1 copied 3 files before error");

    // Clear fault, then simulate Side A mount disappearing!
    side_b.set_faults(FaultSchedule::default());
    for i in 0..4 {
        side_a
            .delete(&BackendPath::from_rel(
                RelPath::parse(&format!("file_{i}.txt")).unwrap(),
            ))
            .await
            .unwrap();
    }
    assert_eq!(side_a.file_count(), 0);

    let err = engine
        .run(
            &BisyncConfig::new("d3-bs-2", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::PreconditionFailed);
    assert!(
        err.message.contains("empty-side safety guard"),
        "unexpected error: {err}"
    );
    assert_eq!(
        side_b.file_count(),
        3,
        "empty-side guard MUST protect Side B after interrupted first bisync run"
    );

    // Part B: Simulate upgraded v0.1.0 journal where `bisync_state` is `None` while
    // `sync_baseline` rows exist from an interrupted run -> guard MUST STILL refuse!
    let legacy_journal = Arc::new(InMemoryJournal::default());
    let pair_key = compute_pair_key(&side_a.endpoint_identity(), &side_b.endpoint_identity());
    for i in 0..3 {
        let b_entry = side_b
            .stat(&BackendPath::from_rel(
                RelPath::parse(&format!("file_{i}.txt")).unwrap(),
            ))
            .await
            .unwrap()
            .unwrap();
        let base = make_bisync_baseline(
            &pair_key,
            &b_entry,
            &b_entry,
            &(clock.clone() as Arc<dyn crate::clock::Clock>),
        );
        legacy_journal
            .commit_verified_transfer(None, Some(&base), "legacy-job", b_entry.size)
            .await
            .unwrap();
    }
    assert!(
        legacy_journal
            .get_bisync_state(&pair_key)
            .await
            .unwrap()
            .is_none()
    );

    let legacy_engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        legacy_journal,
        pool,
        clock,
        CancelFlag::new(),
    );
    let err_legacy = legacy_engine
        .run(
            &BisyncConfig::new("d3-bs-legacy", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap_err();
    assert_eq!(err_legacy.kind, ErrorKind::PreconditionFailed);
    assert!(
        err_legacy.message.contains("empty-side safety guard"),
        "unexpected legacy error: {err_legacy}"
    );
    assert_eq!(side_b.file_count(), 3);
}

#[tokio::test]
async fn d3_bisync_default_max_delete_percent_aborts_over_50_and_allows_override() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let side_a = Arc::new(ChaosBackend::sequential_gdrive_like("d3-pct-a", 256 * 1024));
    let side_b = Arc::new(ChaosBackend::sequential_gdrive_like("d3-pct-b", 256 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).unwrap();

    for i in 0..4 {
        side_a.insert_file(
            &format!("f{i}.txt"),
            format!("data-{i}").into_bytes(),
            1_700_000_000_000_000_000,
        );
    }

    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        pool.clone(),
        clock.clone(),
        CancelFlag::new(),
    );

    let r1 = engine
        .run(
            &BisyncConfig::new("d3-pct-1", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r1.is_success(), "{:?}", r1.errors);
    assert_eq!(side_b.file_count(), 4);

    // Delete 3 of 4 files (75% > default 50%) on Side A!
    for i in 0..3 {
        side_a
            .delete(&BackendPath::from_rel(
                RelPath::parse(&format!("f{i}.txt")).unwrap(),
            ))
            .await
            .unwrap();
    }

    // Default `BisyncConfig` (`max_delete_percent: Some(50.0)`) MUST abort deletions!
    let cfg_default = BisyncConfig::new("d3-pct-2", "a", "b");
    assert_eq!(cfg_default.max_delete_percent, Some(50.0));
    let r2 = engine
        .run(&cfg_default, Arc::new(InMemorySyncIndex::default()))
        .await
        .unwrap();
    assert!(
        !r2.is_success(),
        "default 50% max-delete guard must abort deleting 3 of 4 files"
    );
    assert_eq!(r2.deleted_on_b, 0);
    assert_eq!(side_b.file_count(), 4);

    // Explicit `max_delete_percent: None` overrides and permits the 75% delete!
    let r3 = engine
        .run(
            &BisyncConfig::new("d3-pct-3", "a", "b").with_max_delete_percent(None),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r3.is_success(), "{:?}", r3.errors);
    assert_eq!(r3.deleted_on_b, 3);
    assert_eq!(side_b.file_count(), 1);

    // Explicit `max_delete: Some(10)` overrides default `max_delete_percent: Some(50.0)`.
    for i in 1..4 {
        side_a.insert_file(
            &format!("g{i}.txt"),
            format!("g-{i}").into_bytes(),
            1_700_000_010_000_000_000,
        );
    }
    let r4 = engine
        .run(
            &BisyncConfig::new("d3-pct-4", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r4.is_success(), "{:?}", r4.errors);
    assert_eq!(side_b.file_count(), 4);

    for i in 1..4 {
        side_a
            .delete(&BackendPath::from_rel(
                RelPath::parse(&format!("g{i}.txt")).unwrap(),
            ))
            .await
            .unwrap();
    }
    let r5 = engine
        .run(
            &BisyncConfig::new("d3-pct-5", "a", "b").with_max_delete(Some(10)),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r5.is_success(), "{:?}", r5.errors);
    assert_eq!(r5.deleted_on_b, 3);
    assert_eq!(side_b.file_count(), 1);
}

#[tokio::test]
async fn d4_bisync_phase3_delete_restats_and_preserves_concurrently_modified_file() {
    use crate::backend::{
        ChunkAck, ChunkUpload, CompletedPart, EntryStream, ReconcileOutcome, UploadInit,
        UploadProgress, UploadSessionInit,
    };
    use crate::error::ErrorKind;
    use crate::source::{ByteStream, DataSource};
    use crate::state::OperationRecord;
    use crate::types::{ByteRange, Checksum, HashKind};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MutateAOnPutBackend {
        inner: Arc<ChaosBackend>,
        side_a: Arc<ChaosBackend>,
        mutate_time_ns: i64,
        fired: AtomicBool,
    }

    #[async_trait]
    impl StorageBackend for MutateAOnPutBackend {
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn kind(&self) -> &'static str {
            self.inner.kind()
        }
        fn endpoint_identity(&self) -> String {
            self.inner.endpoint_identity()
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        async fn stat(&self, path: &BackendPath) -> Result<Option<Entry>> {
            self.inner.stat(path).await
        }
        async fn list_stream(&self, prefix: &RelPath, recursive: bool) -> Result<EntryStream> {
            self.inner.list_stream(prefix, recursive).await
        }
        async fn mkdir(&self, path: &RelPath) -> Result<()> {
            self.inner.mkdir(path).await
        }
        async fn delete(&self, path: &BackendPath) -> Result<()> {
            self.inner.delete(path).await
        }
        async fn compute_hash(
            &self,
            path: &BackendPath,
            kind: HashKind,
        ) -> Result<Option<Checksum>> {
            self.inner.compute_hash(path, kind).await
        }
        async fn open_read(
            &self,
            path: &BackendPath,
            range: Option<ByteRange>,
        ) -> Result<DataSource> {
            self.inner.open_read(path, range).await
        }
        async fn put_single_shot(&self, init: &UploadInit, body: ByteStream) -> Result<Entry> {
            let res = self.inner.put_single_shot(init, body).await;
            if init.dst_path.as_str() == "trigger.txt" && !self.fired.swap(true, Ordering::SeqCst) {
                upsert_chaos(
                    &self.side_a,
                    "victim.txt",
                    b"concurrent-edit-during-phase2",
                    self.mutate_time_ns,
                )
                .await;
            }
            res
        }
        async fn begin_upload(&self, init: &UploadInit) -> Result<UploadSessionInit> {
            self.inner.begin_upload(init).await
        }
        async fn query_upload(&self, op: &OperationRecord) -> Result<UploadProgress> {
            self.inner.query_upload(op).await
        }
        async fn upload_chunk(&self, op: &OperationRecord, chunk: ChunkUpload) -> Result<ChunkAck> {
            self.inner.upload_chunk(op, chunk).await
        }
        async fn finish_upload(
            &self,
            op: &OperationRecord,
            parts: &[CompletedPart],
        ) -> Result<Entry> {
            self.inner.finish_upload(op, parts).await
        }
        async fn abort_upload(&self, op: &OperationRecord) -> Result<()> {
            self.inner.abort_upload(op).await
        }
        async fn reconcile_operation(&self, op: &OperationRecord) -> Result<ReconcileOutcome> {
            self.inner.reconcile_operation(op).await
        }
    }

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let side_a = Arc::new(ChaosBackend::sequential_gdrive_like("d4-del-a", 256 * 1024));
    let side_b_raw = Arc::new(ChaosBackend::sequential_gdrive_like("d4-del-b", 256 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).unwrap();

    let t1 = clock.now_unix_nanos();
    side_a.insert_file("trigger.txt", b"v1".to_vec(), t1);
    side_a.insert_file("victim.txt", b"original-v1".to_vec(), t1);
    side_a.insert_file("stay.txt", b"stay".to_vec(), t1);

    let init_engine = BisyncEngine::new(
        side_a.clone(),
        side_b_raw.clone(),
        journal.clone(),
        pool.clone(),
        clock.clone(),
        CancelFlag::new(),
    );
    let r1 = init_engine
        .run(
            &BisyncConfig::new("d4-del-1", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r1.is_success(), "{:?}", r1.errors);

    // Between runs: modify `trigger.txt` on A (so Phase 2 copies A->B) and delete `victim.txt`
    // on B (so Phase 3 plans DeleteOnA(victim.txt)). During Phase 2, `victim.txt` on A is edited!
    clock.advance(Duration::from_secs(10));
    let t2 = clock.now_unix_nanos();
    upsert_chaos(&side_a, "trigger.txt", b"v2-updated", t2).await;
    side_b_raw
        .delete(&BackendPath::from_rel(
            RelPath::parse("victim.txt").unwrap(),
        ))
        .await
        .unwrap();

    let side_b_hook = Arc::new(MutateAOnPutBackend {
        inner: side_b_raw.clone(),
        side_a: side_a.clone(),
        mutate_time_ns: t2 + 5_000_000_000,
        fired: AtomicBool::new(false),
    });
    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b_hook,
        journal.clone(),
        pool,
        clock,
        CancelFlag::new(),
    );
    let r2 = engine
        .run(
            &BisyncConfig::new("d4-del-2", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();

    assert_eq!(
        side_a.get_file_bytes("victim.txt").as_deref(),
        Some(b"concurrent-edit-during-phase2".as_slice()),
        "Phase 3 delete MUST re-stat and preserve concurrently modified file on Side A"
    );
    assert_eq!(r2.deleted_on_a, 0);
    assert!(
        r2.error_details
            .iter()
            .any(|e| e.kind == ErrorKind::PreconditionFailed),
        "expected PreconditionFailed diagnostic, got: {:?}",
        r2.error_details
    );
}

#[tokio::test]
async fn d4_bisync_phase2_overwrite_restats_when_no_conditional_write() {
    use crate::error::ErrorKind;
    use crate::state::{DiffRow, SyncDiffIndex};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MutateBOnFinalizeIndex {
        inner: InMemorySyncIndex,
        side_b: Arc<ChaosBackend>,
        mutate_time_ns: i64,
        fired: AtomicBool,
    }

    #[async_trait]
    impl SyncDiffIndex for MutateBOnFinalizeIndex {
        async fn insert_src_batch(&self, entries: Vec<Entry>) -> Result<()> {
            self.inner.insert_src_batch(entries).await
        }
        async fn insert_dst_batch(&self, entries: Vec<Entry>) -> Result<()> {
            self.inner.insert_dst_batch(entries).await
        }
        async fn finalize_and_detect_conflicts(
            &self,
            dst_case_sensitive: bool,
        ) -> Result<Vec<SyncConflict>> {
            let conflicts = self
                .inner
                .finalize_and_detect_conflicts(dst_case_sensitive)
                .await?;
            if !self.fired.swap(true, Ordering::SeqCst) {
                upsert_chaos(
                    &self.side_b,
                    "doc.txt",
                    b"concurrent-edit-on-b-must-not-be-clobbered",
                    self.mutate_time_ns,
                )
                .await;
            }
            Ok(conflicts)
        }
        async fn list_conflicts(&self) -> Result<Vec<SyncConflict>> {
            self.inner.list_conflicts().await
        }
        async fn next_src_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>> {
            self.inner.next_src_page(after_id, limit).await
        }
        async fn next_dst_only_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>> {
            self.inner.next_dst_only_page(after_id, limit).await
        }
    }

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    // `sequential_gdrive_like` has `supports_conditional_write = false`.
    let side_a = Arc::new(ChaosBackend::sequential_gdrive_like("d4-ow-a", 256 * 1024));
    let side_b = Arc::new(ChaosBackend::sequential_gdrive_like("d4-ow-b", 256 * 1024));
    assert!(!side_b.capabilities().supports_conditional_write);

    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).unwrap();

    let t1 = clock.now_unix_nanos();
    side_a.insert_file("doc.txt", b"v1".to_vec(), t1);

    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        pool,
        clock.clone(),
        CancelFlag::new(),
    );
    let r1 = engine
        .run(
            &BisyncConfig::new("d4-ow-1", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r1.is_success(), "{:?}", r1.errors);

    // Edit `doc.txt` on Side A so Phase 1 plans CopyAToB overwriting Side B's v1.
    // Right after Phase 1 observation, Side B is concurrently edited!
    clock.advance(Duration::from_secs(10));
    let t2 = clock.now_unix_nanos();
    upsert_chaos(&side_a, "doc.txt", b"edit-from-a", t2).await;

    let hook_index = Arc::new(MutateBOnFinalizeIndex {
        inner: InMemorySyncIndex::default(),
        side_b: side_b.clone(),
        mutate_time_ns: t2 + 5_000_000_000,
        fired: AtomicBool::new(false),
    });
    let r2 = engine
        .run(&BisyncConfig::new("d4-ow-2", "a", "b"), hook_index)
        .await
        .unwrap();

    assert_eq!(
        side_b.get_file_bytes("doc.txt").as_deref(),
        Some(b"concurrent-edit-on-b-must-not-be-clobbered".as_slice()),
        "Phase 2 overwrite MUST re-stat destination when backend lacks conditional writes"
    );
    assert_eq!(r2.copied_a_to_b, 0);
    assert!(
        r2.error_details
            .iter()
            .any(|e| e.kind == ErrorKind::PreconditionFailed),
        "expected PreconditionFailed diagnostic, got: {:?}",
        r2.error_details
    );
}

#[tokio::test]
async fn d12_bisync_early_error_marks_job_failed() {
    use crate::state::{DiffRow, JobStatus, JournalStore, SyncDiffIndex};
    use async_trait::async_trait;

    struct FailingFinalizeIndex(InMemorySyncIndex);

    #[async_trait]
    impl SyncDiffIndex for FailingFinalizeIndex {
        async fn insert_src_batch(&self, entries: Vec<Entry>) -> Result<()> {
            self.0.insert_src_batch(entries).await
        }
        async fn insert_dst_batch(&self, entries: Vec<Entry>) -> Result<()> {
            self.0.insert_dst_batch(entries).await
        }
        async fn finalize_and_detect_conflicts(
            &self,
            _dst_case_sensitive: bool,
        ) -> Result<Vec<SyncConflict>> {
            Err(Error::state_store("injected bisync finalize error"))
        }
        async fn list_conflicts(&self) -> Result<Vec<SyncConflict>> {
            self.0.list_conflicts().await
        }
        async fn next_src_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>> {
            self.0.next_src_page(after_id, limit).await
        }
        async fn next_dst_only_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>> {
            self.0.next_dst_only_page(after_id, limit).await
        }
    }

    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let side_a = Arc::new(ChaosBackend::sequential_gdrive_like("d12-bs-a", 256 * 1024));
    let side_b = Arc::new(ChaosBackend::sequential_gdrive_like("d12-bs-b", 256 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 256 * 1024).unwrap();
    side_a.insert_file("a.txt", b"a".to_vec(), 1_700_000_000_000_000_000);

    let engine = BisyncEngine::new(
        side_a,
        side_b,
        journal.clone(),
        pool,
        clock,
        CancelFlag::new(),
    );
    let err = engine
        .run(
            &BisyncConfig::new("d12-bs-job", "a", "b"),
            Arc::new(FailingFinalizeIndex(InMemorySyncIndex::default())),
        )
        .await
        .unwrap_err();
    assert!(err.message.contains("injected bisync finalize error"));

    let job = journal.get_job("d12-bs-job").await.unwrap().unwrap();
    assert_eq!(
        job.status,
        JobStatus::Failed,
        "bisync early error MUST transition job status from Running to Failed"
    );
}

/// One retry budget for the whole bisync run: every per-file transfer draws from the same
/// token bucket instead of a fresh 500-token bucket per file.
#[tokio::test]
async fn bisync_retry_quota_is_shared_across_all_files_in_a_run() {
    const FILES: usize = 25;
    let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let side_a = Arc::new(ChaosBackend::parallel_s3_like("a", 64 * 1024));
    let side_b = Arc::new(ChaosBackend::parallel_s3_like("b", 64 * 1024));
    let mut failing = std::collections::HashSet::new();
    for i in 0..FILES {
        let path = format!("f{i:02}.bin");
        side_a.insert_file(&path, vec![i as u8; 64], 1_700_000_000_000_000_000);
        failing.insert(path);
    }
    // Every upload to B fails with a retryable 503.
    side_b.set_faults(crate::chaos::FaultSchedule {
        fail_put_transient_paths: failing,
        ..Default::default()
    });
    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        Arc::new(InMemoryJournal::default()),
        BufferPool::new(1024 * 1024, 64 * 1024).unwrap(),
        clock,
        CancelFlag::new(),
    );
    let rep = engine
        .run(
            &BisyncConfig::new("bs-quota", "a", "b")
                .with_transfers(1)
                .with_resync(true),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(!rep.errors.is_empty());

    // Default quota: 500 tokens, 5 per retry, never refunded (nothing succeeds) => at most
    // 100 retries for the run. Per-file buckets would allow FILES * (1 + 5) attempts.
    let attempts = side_b.put_single_shot_calls() as usize;
    assert!(
        attempts <= FILES + 100,
        "retry quota must be shared across the run: {attempts} upload attempts for {FILES} files"
    );
}

/// A corrupt object left on side B after an integrity failure (its delete failed) has A's
/// size and mtime. Bisync must not treat the path as in sync, must not write a baseline
/// over it, and must re-copy it from A; the verified copy clears the integrity marker.
#[tokio::test]
async fn bisync_never_trusts_a_corrupt_object_flagged_by_an_integrity_marker() {
    use crate::chaos::FaultSchedule;
    use crate::state::{JournalStore, OperationState};

    let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    // A exposes no checksums (local-like), so only size and mtime can be compared.
    let side_a =
        Arc::new(ChaosBackend::parallel_s3_like("a", 64 * 1024).without_listing_checksums());
    let side_b = Arc::new(ChaosBackend::sequential_gdrive_like("b", 64 * 1024));
    let data: Vec<u8> = (0..8 * 1024).map(|i| (i * 7 % 251) as u8).collect();
    side_a.insert_file("doc.bin", data.clone(), 1_700_000_000_000_000_000);
    let mut faults = FaultSchedule {
        corrupt_commit_remaining: u32::MAX,
        corrupt_commit_reports_mismatch: true,
        ..Default::default()
    };
    faults.fail_delete_paths.insert("doc.bin".to_string());
    side_b.set_faults(faults.clone());

    let journal = Arc::new(InMemoryJournal::default());
    let engine = BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        BufferPool::new(1024 * 1024, 64 * 1024).unwrap(),
        clock,
        CancelFlag::new(),
    );
    let cfg = |job: &str| {
        BisyncConfig::new(job, "a", "b")
            .with_transfers(1)
            .with_resync(true)
    };
    let markers = |ops: Vec<crate::state::OperationRecord>| {
        ops.iter()
            .filter(|o| o.state == OperationState::IntegrityFailed)
            .count()
    };
    let pair_key = crate::engine::make_prefixed_pair_key(
        &side_a.endpoint_identity(),
        &RelPath::root(),
        &side_b.endpoint_identity(),
        &RelPath::root(),
    );
    let doc = RelPath::parse("doc.bin").unwrap();

    // Run 1: the copy to B fails verification and the corrupt object stays on B.
    let r1 = engine
        .run(&cfg("bs-marker-1"), Arc::new(InMemorySyncIndex::default()))
        .await
        .unwrap();
    assert!(!r1.errors.is_empty());
    let corrupt = side_b
        .get_file_bytes("doc.bin")
        .expect("corrupt object left on B");
    assert_ne!(corrupt, data);
    assert_eq!(markers(journal.list_active_operations().await.unwrap()), 1);

    // Run 2: B still corrupts. The path is not converged: no baseline, A untouched.
    let r2 = engine
        .run(&cfg("bs-marker-2"), Arc::new(InMemorySyncIndex::default()))
        .await
        .unwrap();
    assert!(
        !r2.errors.is_empty(),
        "the path must be re-copied, not converged"
    );
    assert!(
        journal
            .get_baseline(&pair_key, &doc)
            .await
            .unwrap()
            .is_none(),
        "no baseline may be written over the corrupt object"
    );
    assert_eq!(
        side_a.get_file_bytes("doc.bin").as_deref(),
        Some(data.as_slice())
    );
    assert_eq!(markers(journal.list_active_operations().await.unwrap()), 1);

    // Run 3: B is healthy. The file is re-copied from A and the marker is cleared.
    faults.corrupt_commit_remaining = 0;
    side_b.set_faults(faults);
    let r3 = engine
        .run(&cfg("bs-marker-3"), Arc::new(InMemorySyncIndex::default()))
        .await
        .unwrap();
    assert!(r3.is_success(), "{:?}", r3.errors);
    assert_eq!(r3.copied_a_to_b, 1, "must re-copy, not converge");
    assert_eq!(
        side_b.get_file_bytes("doc.bin").as_deref(),
        Some(data.as_slice())
    );
    assert_eq!(
        side_a.get_file_bytes("doc.bin").as_deref(),
        Some(data.as_slice())
    );
    assert_eq!(markers(journal.list_active_operations().await.unwrap()), 0);
    assert!(
        journal
            .get_baseline(&pair_key, &doc)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn phase3_r10_cancel_during_last_chunk_mkdir_records_paused_and_skips_bisync_state_update() {
    use crate::backend::{
        ChunkAck, ChunkUpload, CompletedPart, EntryStream, ReconcileOutcome, UploadInit,
        UploadProgress, UploadSessionInit,
    };
    use crate::source::{ByteStream, DataSource};
    use crate::state::{JobStatus, JournalStore, OperationRecord, compute_pair_key};
    use crate::types::{ByteRange, Checksum, HashKind};
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct CancelOnMkdirBackend {
        inner: Arc<ChaosBackend>,
        cancel: CancelFlag,
        trigger: Arc<AtomicBool>,
    }

    #[async_trait]
    impl StorageBackend for CancelOnMkdirBackend {
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn kind(&self) -> &'static str {
            self.inner.kind()
        }
        fn endpoint_identity(&self) -> String {
            self.inner.endpoint_identity()
        }
        fn capabilities(&self) -> crate::types::Capabilities {
            self.inner.capabilities()
        }
        async fn stat(&self, path: &BackendPath) -> crate::Result<Option<crate::types::Entry>> {
            self.inner.stat(path).await
        }
        async fn list_stream(
            &self,
            prefix: &RelPath,
            recursive: bool,
        ) -> crate::Result<EntryStream> {
            self.inner.list_stream(prefix, recursive).await
        }
        async fn list_with_options(
            &self,
            prefix: &RelPath,
            options: &crate::backend::ListOptions,
        ) -> crate::Result<EntryStream> {
            self.inner.list_with_options(prefix, options).await
        }
        async fn list_ordered_page(
            &self,
            prefix: &RelPath,
            start_after: Option<&str>,
            continuation: Option<&str>,
            max_keys: u32,
        ) -> crate::Result<crate::backend::OrderedListPage> {
            self.inner
                .list_ordered_page(prefix, start_after, continuation, max_keys)
                .await
        }
        async fn mkdir(&self, path: &RelPath) -> crate::Result<()> {
            if self.trigger.load(Ordering::Acquire) {
                self.cancel.cancel();
                futures::future::pending::<()>().await;
            }
            self.inner.mkdir(path).await
        }
        async fn delete(&self, path: &BackendPath) -> crate::Result<()> {
            self.inner.delete(path).await
        }
        async fn compute_hash(
            &self,
            path: &BackendPath,
            kind: HashKind,
        ) -> crate::Result<Option<Checksum>> {
            self.inner.compute_hash(path, kind).await
        }
        async fn open_read(
            &self,
            path: &BackendPath,
            range: Option<ByteRange>,
        ) -> crate::Result<DataSource> {
            self.inner.open_read(path, range).await
        }
        async fn put_single_shot(
            &self,
            init: &UploadInit,
            body: ByteStream,
        ) -> crate::Result<crate::types::Entry> {
            self.inner.put_single_shot(init, body).await
        }
        async fn begin_upload(&self, init: &UploadInit) -> crate::Result<UploadSessionInit> {
            self.inner.begin_upload(init).await
        }
        async fn query_upload(&self, op: &OperationRecord) -> crate::Result<UploadProgress> {
            self.inner.query_upload(op).await
        }
        async fn upload_chunk(
            &self,
            op: &OperationRecord,
            chunk: ChunkUpload,
        ) -> crate::Result<ChunkAck> {
            self.inner.upload_chunk(op, chunk).await
        }
        async fn finish_upload(
            &self,
            op: &OperationRecord,
            parts: &[CompletedPart],
        ) -> crate::Result<crate::types::Entry> {
            self.inner.finish_upload(op, parts).await
        }
        async fn abort_upload(&self, op: &OperationRecord) -> crate::Result<()> {
            self.inner.abort_upload(op).await
        }
        async fn reconcile_operation(
            &self,
            op: &OperationRecord,
        ) -> crate::Result<ReconcileOutcome> {
            self.inner.reconcile_operation(op).await
        }
    }

    // Use ordered UTF-8 case-sensitive backends so bisync exercises the streaming branch!
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let raw_a = Arc::new(
        ChaosBackend::parallel_s3_like("r10-a", 64 * 1024)
            .with_caps(|c| c.supports_ordered_utf8_list = true),
    );
    let raw_b = Arc::new(
        ChaosBackend::parallel_s3_like("r10-b", 64 * 1024)
            .with_caps(|c| c.supports_ordered_utf8_list = true),
    );
    raw_a.insert_file("seed.txt", b"hello".to_vec(), 1_700_000_000_000_000_000);
    let journal = Arc::new(InMemoryJournal::default());
    let pool = BufferPool::new(1024 * 1024, 64 * 1024).unwrap();
    let trigger = Arc::new(AtomicBool::new(false));
    let cancel = CancelFlag::new();

    let side_b: Arc<dyn StorageBackend> = Arc::new(CancelOnMkdirBackend {
        inner: raw_b.clone(),
        cancel: cancel.clone(),
        trigger: trigger.clone(),
    });
    let engine = BisyncEngine::new(
        raw_a.clone(),
        side_b,
        journal.clone(),
        pool,
        clock.clone(),
        cancel,
    );

    // Round 1: initial convergence persists bisync_state at t1.
    let r1 = engine
        .run(
            &BisyncConfig::new("bs-r10-1", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(r1.is_success(), "{:?}", r1.errors);
    let pair_key = compute_pair_key(&raw_a.endpoint_identity(), &raw_b.endpoint_identity());
    let state_before = journal
        .get_bisync_state(&pair_key)
        .await
        .unwrap()
        .expect("round 1 must persist bisync_state");
    assert_eq!(state_before.updated_at, 1_700_000_000);

    // Round 2: add a new directory on A so the last (only) chunk runs a mkdir batch on B;
    // cancel fires mid-mkdir!
    clock.advance(Duration::from_secs(60));
    raw_a
        .mkdir(&RelPath::parse("new_dir").unwrap())
        .await
        .unwrap();
    trigger.store(true, Ordering::Release);

    let r2 = engine
        .run(
            &BisyncConfig::new("bs-r10-2", "a", "b"),
            Arc::new(InMemorySyncIndex::default()),
        )
        .await
        .unwrap();
    assert!(
        r2.cancelled,
        "cancel during last-chunk mkdir batch must set report.cancelled = true"
    );
    let job2 = journal.get_job("bs-r10-2").await.unwrap().unwrap();
    assert_eq!(
        job2.status,
        JobStatus::Paused,
        "cancelled bisync run must be persisted as Paused, not Completed"
    );
    let state_after = journal
        .get_bisync_state(&pair_key)
        .await
        .unwrap()
        .expect("prior bisync_state must still exist");
    assert_eq!(
        state_after.updated_at, state_before.updated_at,
        "cancelled bisync run must NOT update bisync_state"
    );
}

// ---------------------------------------------------------------------------
// Review 2026-12: "unknown is not absent". A path whose state on a side is not known
// (the side failed to list, the entry fails an attribute filter, the entry collides with
// a twin) is never mutated on either side and keeps its baseline.
// ---------------------------------------------------------------------------

mod review {
    use super::*;
    use crate::backend::{
        ChunkAck, ChunkUpload, CompletedPart, EntryStream, OrderedListPage, ReconcileOutcome,
        UploadInit, UploadProgress, UploadSessionInit,
    };
    use crate::chaos::{FailingJournalStore, FailpointCoordinator, FaultSchedule};
    use crate::engine::{EngineConfig, TransferEngine, make_prefixed_pair_key};
    use crate::error::ErrorKind;
    use crate::filter::FilterOptions;
    use crate::source::{ByteStream, DataSource};
    use crate::state::{
        BaselineMode, DiffRow, JobMode, JournalStore, OperationRecord, SourceVersion, SyncDiffIndex,
    };
    use crate::types::{ByteRange, Checksum, HashKind};
    use async_trait::async_trait;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub(super) const T0: i64 = 1_700_000_000_000_000_000;

    pub(super) fn rel(p: &str) -> RelPath {
        RelPath::parse(p).unwrap()
    }

    pub(super) fn ordered(name: &str) -> Arc<ChaosBackend> {
        Arc::new(
            ChaosBackend::parallel_s3_like(name, 64 * 1024)
                .with_caps(|c| c.supports_ordered_utf8_list = true),
        )
    }

    pub(super) fn indexed(name: &str) -> Arc<ChaosBackend> {
        Arc::new(ChaosBackend::sequential_gdrive_like(name, 256 * 1024))
    }

    pub(super) fn engine(
        a: Arc<dyn StorageBackend>,
        b: Arc<dyn StorageBackend>,
        journal: Arc<dyn JournalStore>,
        clock: &Arc<VirtualClock>,
    ) -> BisyncEngine {
        BisyncEngine::new(
            a,
            b,
            journal,
            BufferPool::new(2 * 1024 * 1024, 64 * 1024).unwrap(),
            clock.clone(),
            CancelFlag::new(),
        )
    }

    pub(super) async fn run(engine: &BisyncEngine, cfg: &BisyncConfig) -> Result<BisyncReport> {
        engine
            .run(cfg, Arc::new(InMemorySyncIndex::default()))
            .await
    }

    pub(super) async fn run_ok(engine: &BisyncEngine, cfg: &BisyncConfig) -> BisyncReport {
        let r = run(engine, cfg).await.unwrap();
        assert!(r.is_success(), "{:?} {:?}", r.errors, r.conflicts);
        r
    }

    pub(super) fn root_pair_key(a: &dyn StorageBackend, b: &dyn StorageBackend) -> String {
        make_prefixed_pair_key(
            &a.endpoint_identity(),
            &RelPath::root(),
            &b.endpoint_identity(),
            &RelPath::root(),
        )
    }

    pub(super) async fn baseline_paths(journal: &dyn JournalStore, pair_key: &str) -> Vec<String> {
        let mut after: Option<String> = None;
        let mut out = Vec::new();
        loop {
            let page = journal
                .next_baseline_page(pair_key, after.as_deref(), 100)
                .await
                .unwrap();
            let Some(last) = page.last() else { break };
            after = Some(last.nfc_path.as_str().to_string());
            out.extend(page.into_iter().map(|b| b.nfc_path.as_str().to_string()));
        }
        out.sort();
        out
    }

    /// [`ChaosBackend`] wrapper with switchable misbehaviour.
    pub(super) struct TestSide {
        pub(super) inner: Arc<ChaosBackend>,
        /// `list_ordered_page` fails once the listing cursor reaches this key (a listing
        /// that dies at page N); `Some("")` fails the first page too.
        pub(super) fail_ordered_from: StdMutex<Option<(String, ErrorKind)>>,
        /// `stat` reports mtimes truncated to whole seconds, like S3 `HEAD` returning
        /// `Last-Modified` while the listing carries a fractional `LastModified`.
        pub(super) stat_whole_seconds: AtomicBool,
        /// Report `defers_durable_writes` (like `LocalBackend` in `--fsync=batch`).
        pub(super) defers: AtomicBool,
        pub(super) coordinator: StdMutex<Option<FailpointCoordinator>>,
    }

    impl TestSide {
        pub(super) fn new(inner: Arc<ChaosBackend>) -> Self {
            Self {
                inner,
                fail_ordered_from: StdMutex::new(None),
                stat_whole_seconds: AtomicBool::new(false),
                defers: AtomicBool::new(false),
                coordinator: StdMutex::new(None),
            }
        }

        fn hit(&self, label: &'static str) {
            if let Some(c) = self.coordinator.lock().unwrap().as_ref() {
                let _ = c.hit(label);
            }
        }
    }

    #[async_trait]
    impl StorageBackend for TestSide {
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn kind(&self) -> &'static str {
            self.inner.kind()
        }
        fn endpoint_identity(&self) -> String {
            self.inner.endpoint_identity()
        }
        fn capabilities(&self) -> Capabilities {
            self.inner.capabilities()
        }
        fn defers_durable_writes(&self) -> bool {
            self.defers.load(Ordering::SeqCst)
        }
        async fn flush_durable_writes(&self) -> Result<()> {
            if self.defers.load(Ordering::SeqCst) {
                self.hit("remote:flush_durable_writes");
            }
            Ok(())
        }
        async fn sync_durable_file(&self, _path: &BackendPath) -> Result<()> {
            self.hit("remote:sync_durable_file");
            Ok(())
        }
        async fn stat(&self, path: &BackendPath) -> Result<Option<Entry>> {
            let mut e = self.inner.stat(path).await?;
            if self.stat_whole_seconds.load(Ordering::SeqCst)
                && let Some(ref mut e) = e
            {
                e.mtime_ns -= e.mtime_ns.rem_euclid(1_000_000_000);
            }
            Ok(e)
        }
        async fn list_stream(&self, prefix: &RelPath, recursive: bool) -> Result<EntryStream> {
            self.inner.list_stream(prefix, recursive).await
        }
        async fn list_ordered_page(
            &self,
            prefix: &RelPath,
            start_after: Option<&str>,
            continuation: Option<&str>,
            max_keys: u32,
        ) -> Result<OrderedListPage> {
            if let Some((from, kind)) = self.fail_ordered_from.lock().unwrap().clone() {
                let cursor = continuation.or(start_after).unwrap_or("");
                if cursor >= from.as_str() {
                    return Err(Error::new(
                        kind,
                        crate::error::RetryClass::Permanent,
                        format!("injected ordered listing failure after `{cursor}`"),
                    ));
                }
            }
            self.inner
                .list_ordered_page(prefix, start_after, continuation, max_keys)
                .await
        }
        async fn mkdir(&self, path: &RelPath) -> Result<()> {
            self.inner.mkdir(path).await
        }
        async fn delete(&self, path: &BackendPath) -> Result<()> {
            self.inner.delete(path).await
        }
        async fn compute_hash(
            &self,
            path: &BackendPath,
            kind: HashKind,
        ) -> Result<Option<Checksum>> {
            self.inner.compute_hash(path, kind).await
        }
        async fn open_read(
            &self,
            path: &BackendPath,
            range: Option<ByteRange>,
        ) -> Result<DataSource> {
            self.inner.open_read(path, range).await
        }
        async fn put_single_shot(&self, init: &UploadInit, body: ByteStream) -> Result<Entry> {
            self.inner.put_single_shot(init, body).await
        }
        async fn begin_upload(&self, init: &UploadInit) -> Result<UploadSessionInit> {
            self.inner.begin_upload(init).await
        }
        async fn query_upload(&self, op: &OperationRecord) -> Result<UploadProgress> {
            self.inner.query_upload(op).await
        }
        async fn upload_chunk(&self, op: &OperationRecord, chunk: ChunkUpload) -> Result<ChunkAck> {
            self.inner.upload_chunk(op, chunk).await
        }
        async fn finish_upload(
            &self,
            op: &OperationRecord,
            parts: &[CompletedPart],
        ) -> Result<Entry> {
            self.inner.finish_upload(op, parts).await
        }
        async fn abort_upload(&self, op: &OperationRecord) -> Result<()> {
            self.inner.abort_upload(op).await
        }
        async fn reconcile_operation(&self, op: &OperationRecord) -> Result<ReconcileOutcome> {
            self.inner.reconcile_operation(op).await
        }
    }

    /// Index that runs `hook` once, right after Phase 1 observation finished.
    pub(super) struct AfterObserveIndex {
        pub(super) inner: InMemorySyncIndex,
        pub(super) hook: StdMutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl AfterObserveIndex {
        pub(super) fn new(hook: impl FnOnce() + Send + 'static) -> Self {
            Self {
                inner: InMemorySyncIndex::default(),
                hook: StdMutex::new(Some(Box::new(hook))),
            }
        }
    }

    #[async_trait]
    impl SyncDiffIndex for AfterObserveIndex {
        async fn insert_src_batch(&self, entries: Vec<Entry>) -> Result<()> {
            self.inner.insert_src_batch(entries).await
        }
        async fn insert_dst_batch(&self, entries: Vec<Entry>) -> Result<()> {
            self.inner.insert_dst_batch(entries).await
        }
        async fn finalize_and_detect_conflicts(&self, cs: bool) -> Result<Vec<SyncConflict>> {
            let out = self.inner.finalize_and_detect_conflicts(cs).await?;
            if let Some(hook) = self.hook.lock().unwrap().take() {
                hook();
            }
            Ok(out)
        }
        async fn list_conflicts(&self) -> Result<Vec<SyncConflict>> {
            self.inner.list_conflicts().await
        }
        async fn next_src_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>> {
            self.inner.next_src_page(after_id, limit).await
        }
        async fn next_dst_only_page(&self, after_id: i64, limit: usize) -> Result<Vec<DiffRow>> {
            self.inner.next_dst_only_page(after_id, limit).await
        }
    }

    // ----- Finding 1: a side that failed to list is never written to --------------------

    /// Side A's root vanishes (unmounted disk) while B gains new files: the run aborts
    /// before Phase 2 (no copy into A, no directory created, no baseline written), and a
    /// rerun keeps refusing instead of deleting B's copies of A's old files.
    #[tokio::test]
    async fn f1_vanished_root_aborts_before_any_mutation_on_either_side() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = indexed("f1-a");
        let side_b = indexed("f1-b");
        side_b.insert_dir("PB");
        let journal = Arc::new(InMemoryJournal::default());
        for i in 0..5 {
            side_a.insert_file(
                &format!("PA/old{i}.txt"),
                format!("old{i}").into_bytes(),
                T0,
            );
        }
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        let cfg =
            |job: &str| BisyncConfig::new(job, "PA", "PB").with_prefixes(rel("PA"), rel("PB"));
        run_ok(&engine, &cfg("f1-1")).await;
        assert_eq!(side_b.file_count(), 5);
        let pair_key = make_prefixed_pair_key(
            &side_a.endpoint_identity(),
            &rel("PA"),
            &side_b.endpoint_identity(),
            &rel("PB"),
        );
        let baselines_before = baseline_paths(journal.as_ref(), &pair_key).await;
        assert_eq!(baselines_before.len(), 5);

        for i in 0..5 {
            side_a
                .delete(&BackendPath::from_rel(rel(&format!("PA/old{i}.txt"))))
                .await
                .unwrap();
        }
        for i in 0..10 {
            side_b.insert_file(
                &format!("PB/new{i}.txt"),
                format!("new{i}").into_bytes(),
                T0,
            );
        }

        for job in ["f1-2", "f1-3"] {
            let err = run(&engine, &cfg(job)).await.unwrap_err();
            assert_eq!(err.kind, ErrorKind::NotFound, "{err}");
            assert!(
                err.message.contains("side A") && err.message.contains("does not exist"),
                "{err}"
            );
            assert_eq!(
                side_a.file_count(),
                0,
                "nothing may be copied into the vanished side"
            );
            assert!(!side_a.has_entry("PA", EntryKind::Directory));
            assert_eq!(
                side_b.file_count(),
                15,
                "the surviving side keeps every file"
            );
            assert_eq!(
                baseline_paths(journal.as_ref(), &pair_key).await,
                baselines_before
            );
        }
    }

    /// The first bisync into a root that does not exist fails before copying anything.
    #[tokio::test]
    async fn f1_first_run_into_a_missing_root_fails_before_copying() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = indexed("f1-first-a");
        let side_b = indexed("f1-first-b");
        side_a.insert_file("x.txt", b"x".to_vec(), T0);
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        let cfg =
            BisyncConfig::new("f1-first", "FA", "FB").with_prefixes(RelPath::root(), rel("FB"));
        let err = run(&engine, &cfg).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotFound, "{err}");
        assert!(err.message.contains("side B"), "{err}");
        assert_eq!(side_b.file_count(), 0);
        assert!(!side_b.has_entry("FB", EntryKind::Directory));
    }

    /// A listing that fails part-way is incomplete: no copy in either direction.
    #[tokio::test]
    async fn f1_partial_listing_error_aborts_before_phase_2() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = indexed("f1-part-a");
        let side_b = indexed("f1-part-b");
        for i in 0..4 {
            side_a.insert_file(&format!("k{i}.txt"), b"k".to_vec(), T0);
        }
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        run_ok(&engine, &BisyncConfig::new("f1-part-1", "a", "b")).await;

        side_a.insert_file("a_new.txt", b"a".to_vec(), T0);
        side_b.insert_file("b_new.txt", b"b".to_vec(), T0);
        side_b.set_faults(FaultSchedule {
            inject_list_error: true,
            ..Default::default()
        });
        let err = run(&engine, &BisyncConfig::new("f1-part-2", "a", "b"))
            .await
            .unwrap_err();
        assert!(err.message.contains("side B"), "{err}");
        assert!(side_b.get_file_bytes("a_new.txt").is_none());
        assert!(side_a.get_file_bytes("b_new.txt").is_none());
    }

    /// Streaming path: once side B's listing fails at page N, nothing yielded after the
    /// failure is acted on (it would look absent on B), so B's unobserved edits survive.
    #[tokio::test]
    async fn f1_streaming_listing_failure_mid_run_never_acts_on_later_items() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = ordered("f1-stream-a");
        let raw_b = ordered("f1-stream-b");
        let side_b = Arc::new(TestSide::new(raw_b.clone()));
        for i in 0..1500 {
            side_a.insert_file(&format!("f{i:04}.txt"), format!("v-{i}").into_bytes(), T0);
        }
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        run_ok(&engine, &BisyncConfig::new("f1-stream-1", "a", "b")).await;
        assert_eq!(raw_b.file_count(), 1500);

        let t1 = T0 + 60_000_000_000;
        upsert_chaos(&side_a, "f1200.txt", b"edited-on-a", t1).await;
        upsert_chaos(&raw_b, "f1200.txt", b"edited-on-b-unobserved", t1).await;
        side_a.insert_file("f1300_new.txt", b"new-on-a".to_vec(), t1);
        raw_b.insert_file("f1300_new.txt", b"new-on-b-unobserved".to_vec(), t1);
        *side_b.fail_ordered_from.lock().unwrap() =
            Some(("f0999.txt".to_string(), ErrorKind::Network));

        let res = run(&engine, &BisyncConfig::new("f1-stream-2", "a", "b")).await;
        assert!(
            res.is_err(),
            "an incomplete listing must fail the run: {res:?}"
        );
        assert_eq!(
            raw_b.get_file_bytes("f1200.txt").as_deref(),
            Some(b"edited-on-b-unobserved".as_slice())
        );
        assert_eq!(
            raw_b.get_file_bytes("f1300_new.txt").as_deref(),
            Some(b"new-on-b-unobserved".as_slice())
        );
        assert_eq!(side_a.file_count(), 1501);
    }

    /// Streaming path: a bucket that does not exist fails before the first mutation.
    #[tokio::test]
    async fn f1_streaming_missing_bucket_fails_before_copying() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = ordered("f1-bucket-a");
        let raw_b = ordered("f1-bucket-b");
        let side_b = Arc::new(TestSide::new(raw_b.clone()));
        *side_b.fail_ordered_from.lock().unwrap() = Some((String::new(), ErrorKind::NotFound));
        side_a.insert_file("x.txt", b"x".to_vec(), T0);
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        let err = run(&engine, &BisyncConfig::new("f1-bucket", "a", "b"))
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NotFound, "{err}");
        assert!(err.message.contains("side B"), "{err}");
        assert_eq!(raw_b.file_count(), 0);
    }

    // ----- Finding 2: one-way baselines are not a bisync merge base ---------------------

    /// One-way `copy` history, then local clean-ups, then the first bisync: the archived
    /// objects are copied back instead of deleted, and files unchanged on both sides since
    /// the copy are recognised as converged (no keep-both storm).
    async fn one_way_then_bisync(side_a: Arc<ChaosBackend>, side_b: Arc<ChaosBackend>) {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let journal = Arc::new(InMemoryJournal::default());
        for i in 0..6 {
            side_a.insert_file(&format!("p{i}.jpg"), format!("photo-{i}").into_bytes(), T0);
        }
        let copy = TransferEngine::new(
            side_a.clone(),
            side_b.clone(),
            journal.clone(),
            BufferPool::new(2 * 1024 * 1024, 64 * 1024).unwrap(),
            clock.clone(),
            CancelFlag::new(),
        );
        let mut ccfg = EngineConfig::new("f2-copy", JobMode::Copy, "a", "b");
        ccfg.baseline_mode = BaselineMode::All;
        let crep = copy
            .run(&ccfg, Arc::new(InMemorySyncIndex::default()))
            .await
            .unwrap();
        assert!(crep.is_success(), "{:?}", crep.errors);
        // Like S3, B's mtime is the upload time, not A's mtime.
        for i in 0..6 {
            upsert_chaos(
                &side_b,
                &format!("p{i}.jpg"),
                format!("photo-{i}").as_bytes(),
                T0 + 3_600_000_000_000,
            )
            .await;
        }
        let pair_key = root_pair_key(side_a.as_ref(), side_b.as_ref());
        assert_eq!(baseline_paths(journal.as_ref(), &pair_key).await.len(), 6);
        // Local clean-up of half the library.
        for i in 0..3 {
            side_a
                .delete(&BackendPath::from_rel(rel(&format!("p{i}.jpg"))))
                .await
                .unwrap();
        }

        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        let r = run_ok(&engine, &BisyncConfig::new("f2-bisync-1", "a", "b")).await;
        assert_eq!(
            r.deleted_on_b, 0,
            "one-way baselines may not authorise deletes"
        );
        assert_eq!(side_b.file_count(), 6);
        assert_eq!(r.copied_b_to_a, 3, "the archived objects are merged back");
        assert_eq!(side_a.file_count(), 6);
        assert_eq!(r.converged_skipped, 3, "{r:?}");
        assert!(r.conflicts.is_empty() && r.conflicts_resolved == 0, "{r:?}");

        // From now on the pair is a real bisync pair: a delete propagates.
        clock.advance(Duration::from_secs(10));
        run_ok(&engine, &BisyncConfig::new("f2-bisync-2", "a", "b")).await;
        side_a
            .delete(&BackendPath::from_rel(rel("p5.jpg")))
            .await
            .unwrap();
        let r3 = run_ok(&engine, &BisyncConfig::new("f2-bisync-3", "a", "b")).await;
        assert_eq!(r3.deleted_on_b, 1);
        assert!(side_b.get_file_bytes("p5.jpg").is_none());
    }

    #[tokio::test]
    async fn f2_first_bisync_after_one_way_copy_merges_instead_of_deleting_indexed() {
        one_way_then_bisync(
            Arc::new(
                ChaosBackend::sequential_gdrive_like("f2-ix-a", 256 * 1024)
                    .without_listing_checksums(),
            ),
            Arc::new(ChaosBackend::parallel_s3_like("f2-ix-b", 64 * 1024)),
        )
        .await;
    }

    #[tokio::test]
    async fn f2_first_bisync_after_one_way_copy_merges_instead_of_deleting_streaming() {
        one_way_then_bisync(
            Arc::new(
                ChaosBackend::parallel_s3_like("f2-st-a", 64 * 1024)
                    .with_caps(|c| c.supports_ordered_utf8_list = true)
                    .without_listing_checksums(),
            ),
            ordered("f2-st-b"),
        )
        .await;
    }

    /// An implicit resync that did not complete cleanly stays pending: the next run merges
    /// again instead of trusting rows that predate it, and only a clean run retires the
    /// leftover rows and arms the pair as a regular bisync pair.
    #[tokio::test]
    async fn f2_resync_stays_pending_until_it_completes_cleanly() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = indexed("f2-pend-a");
        let side_b = indexed("f2-pend-b");
        let journal = Arc::new(InMemoryJournal::default());
        for n in ["p0.jpg", "p1.jpg", "p2.jpg", "p3.jpg", "gone.jpg"] {
            side_a.insert_file(n, n.as_bytes().to_vec(), T0);
        }
        let copy = TransferEngine::new(
            side_a.clone(),
            side_b.clone(),
            journal.clone(),
            BufferPool::new(2 * 1024 * 1024, 64 * 1024).unwrap(),
            clock.clone(),
            CancelFlag::new(),
        );
        let mut ccfg = EngineConfig::new("f2-pend-copy", JobMode::Copy, "a", "b");
        ccfg.baseline_mode = BaselineMode::All;
        assert!(
            copy.run(&ccfg, Arc::new(InMemorySyncIndex::default()))
                .await
                .unwrap()
                .is_success()
        );
        // `gone.jpg` left both sides (its one-way row is stale); A cleaned up `p0.jpg`.
        for side in [&side_a, &side_b] {
            side.delete(&BackendPath::from_rel(rel("gone.jpg")))
                .await
                .unwrap();
        }
        side_a
            .delete(&BackendPath::from_rel(rel("p0.jpg")))
            .await
            .unwrap();
        let pair_key = root_pair_key(side_a.as_ref(), side_b.as_ref());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);

        // Run 1: copying `p0.jpg` back to A fails.
        side_a.set_faults(FaultSchedule {
            fail_put_paths: ["p0.jpg".to_string()].into_iter().collect(),
            ..Default::default()
        });
        let r1 = run(&engine, &BisyncConfig::new("f2-pend-1", "a", "b"))
            .await
            .unwrap();
        assert!(r1.implicit_resync && r1.has_errors(), "{r1:?}");
        let state = journal.get_bisync_state(&pair_key).await.unwrap().unwrap();
        assert!(is_resync_pending(&state.filter_hash), "{state:?}");
        assert!(
            baseline_paths(journal.as_ref(), &pair_key)
                .await
                .contains(&"gone.jpg".to_string())
        );
        assert_eq!(r1.deleted_on_b, 0);

        // Run 2: still a resync (not trusted yet), now clean.
        side_a.set_faults(FaultSchedule::default());
        let r2 = run_ok(&engine, &BisyncConfig::new("f2-pend-2", "a", "b")).await;
        assert!(r2.implicit_resync, "{r2:?}");
        assert_eq!(r2.deleted_on_b, 0);
        assert_eq!(
            side_a.get_file_bytes("p0.jpg").as_deref(),
            Some(b"p0.jpg".as_slice())
        );
        let state = journal.get_bisync_state(&pair_key).await.unwrap().unwrap();
        assert!(!is_resync_pending(&state.filter_hash), "{state:?}");
        assert!(
            !baseline_paths(journal.as_ref(), &pair_key)
                .await
                .contains(&"gone.jpg".to_string())
        );

        // Run 3: a regular bisync.
        let r3 = run_ok(&engine, &BisyncConfig::new("f2-pend-3", "a", "b")).await;
        assert!(!r3.implicit_resync, "{r3:?}");
    }

    // ----- Finding 3: streaming retire cursor walks in merge (slash) order --------------

    #[tokio::test]
    async fn f3_streaming_clean_runs_keep_baselines_of_prefix_named_files() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = ordered("f3-a");
        let side_b = ordered("f3-b");
        let names = [".env", ".env.local", "README", "README.md", "src/main.rs"];
        for n in names {
            side_a.insert_file(n, n.as_bytes().to_vec(), T0);
        }
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        let pair_key = root_pair_key(side_a.as_ref(), side_b.as_ref());
        run_ok(&engine, &BisyncConfig::new("f3-1", "a", "b")).await;
        let mut expected: Vec<String> = names.iter().map(|s| s.to_string()).collect();
        expected.sort();
        for job in ["f3-2", "f3-3"] {
            run_ok(&engine, &BisyncConfig::new(job, "a", "b")).await;
            assert_eq!(
                baseline_paths(journal.as_ref(), &pair_key).await,
                expected,
                "a clean run must not retire baselines ({job})"
            );
        }
        // A deletion on A now propagates instead of being resurrected from B.
        for n in [".env", "README"] {
            side_a.delete(&BackendPath::from_rel(rel(n))).await.unwrap();
        }
        let r = run_ok(&engine, &BisyncConfig::new("f3-4", "a", "b")).await;
        assert_eq!(r.deleted_on_b, 2, "{r:?}");
        assert_eq!(r.copied_b_to_a, 0, "{r:?}");
        assert!(side_a.get_file_bytes(".env").is_none());
        assert!(side_b.get_file_bytes(".env").is_none());
        assert!(side_b.get_file_bytes("README").is_none());
    }

    // ----- Finding 4: one-sided attribute filters leave the path alone ------------------

    async fn min_age_edit_keeps_both_sides(
        side_a: Arc<ChaosBackend>,
        side_b: Arc<ChaosBackend>,
        force: bool,
    ) {
        // Two days after the files were written.
        let clock = Arc::new(VirtualClock::new(1_700_000_000 + 2 * 86_400));
        let journal = Arc::new(InMemoryJournal::default());
        for i in 0..4 {
            side_a.insert_file(&format!("f{i}.txt"), format!("f{i}").into_bytes(), T0);
        }
        let filter = FilterOptions::new()
            .with_min_age_ns(3_600_000_000_000)
            .build()
            .unwrap();
        let cfg = |job: &str| {
            BisyncConfig::new(job, "a", "b")
                .with_filter(filter.clone())
                .with_force_empty_side(force)
        };
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        run_ok(&engine, &cfg("f4-1")).await;
        assert_eq!(side_b.file_count(), 4);
        let pair_key = root_pair_key(side_a.as_ref(), side_b.as_ref());
        let base_f1 = journal
            .get_baseline(&pair_key, &rel("f1.txt"))
            .await
            .unwrap();
        assert!(base_f1.is_some());

        let now = clock.now_unix_nanos();
        upsert_chaos(&side_a, "f1.txt", b"fresh edit on a", now).await;
        upsert_chaos(&side_b, "f2.txt", b"fresh edit on b", now).await;
        let r = run(&engine, &cfg("f4-2")).await.unwrap();
        assert!(!r.has_errors(), "{:?}", r.errors);
        assert_eq!(r.deleted_on_a + r.deleted_on_b, 0, "{r:?}");
        assert_eq!(
            side_b.get_file_bytes("f1.txt").as_deref(),
            Some(b"f1".as_slice())
        );
        assert_eq!(
            side_a.get_file_bytes("f1.txt").as_deref(),
            Some(b"fresh edit on a".as_slice())
        );
        assert_eq!(
            side_a.get_file_bytes("f2.txt").as_deref(),
            Some(b"f2".as_slice())
        );
        assert_eq!(
            side_b.get_file_bytes("f2.txt").as_deref(),
            Some(b"fresh edit on b".as_slice())
        );
        assert_eq!(
            journal
                .get_baseline(&pair_key, &rel("f1.txt"))
                .await
                .unwrap(),
            base_f1,
            "the baseline of a held path is untouched"
        );
    }

    #[tokio::test]
    async fn f4_one_sided_min_age_match_is_left_alone_indexed() {
        min_age_edit_keeps_both_sides(indexed("f4-ix-a"), indexed("f4-ix-b"), false).await;
    }

    #[tokio::test]
    async fn f4_one_sided_min_age_match_is_left_alone_streaming() {
        min_age_edit_keeps_both_sides(ordered("f4-st-a"), ordered("f4-st-b"), true).await;
    }

    // ----- Finding 5: creates are verified on targets without conditional create --------

    #[tokio::test]
    async fn f5_create_on_target_without_conditional_write_never_overwrites_unseen_object() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = indexed("f5-a");
        let side_b = indexed("f5-b");
        assert!(!side_b.capabilities().supports_conditional_write);
        for i in 0..4 {
            side_a.insert_file(&format!("k{i}.txt"), b"k".to_vec(), T0);
        }
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        run_ok(&engine, &BisyncConfig::new("f5-1", "a", "b")).await;

        side_a.insert_file("new.txt", b"from-a".to_vec(), T0 + 1);
        let b = side_b.clone();
        let index = Arc::new(AfterObserveIndex::new(move || {
            b.insert_file("new.txt", b"created-on-b-after-listing".to_vec(), T0 + 2);
        }));
        let r = engine
            .run(&BisyncConfig::new("f5-2", "a", "b"), index)
            .await
            .unwrap();
        assert_eq!(
            side_b.get_file_bytes("new.txt").as_deref(),
            Some(b"created-on-b-after-listing".as_slice())
        );
        assert_eq!(
            side_a.get_file_bytes("new.txt").as_deref(),
            Some(b"from-a".as_slice())
        );
        assert!(
            r.error_details
                .iter()
                .any(|e| e.kind == ErrorKind::PreconditionFailed),
            "{:?}",
            r.error_details
        );
    }

    // ----- Finding 6: a file baseline never authorises removing a directory -------------

    async fn file_replaced_by_folder(side_a: Arc<ChaosBackend>, side_b: Arc<ChaosBackend>) {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        side_a.insert_file("report", b"report-v1".to_vec(), T0);
        side_a.insert_file("archive", b"archive-v1".to_vec(), T0);
        for i in 0..4 {
            side_a.insert_file(&format!("k{i}.txt"), b"k".to_vec(), T0);
        }
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        run_ok(&engine, &BisyncConfig::new("f6-1", "a", "b")).await;
        let pair_key = root_pair_key(side_a.as_ref(), side_b.as_ref());

        // A replaces both files with folders; the user resolves the type flip by deleting
        // B's files.
        for n in ["report", "archive"] {
            side_a.delete(&BackendPath::from_rel(rel(n))).await.unwrap();
            side_b.delete(&BackendPath::from_rel(rel(n))).await.unwrap();
            side_a.mkdir(&rel(n)).await.unwrap();
        }
        side_a.insert_file("report/notes.txt", b"notes".to_vec(), T0 + 1);

        let r = run_ok(&engine, &BisyncConfig::new("f6-2", "a", "b")).await;
        assert_eq!(r.deleted_on_a, 0, "{r:?}");
        assert!(side_a.has_entry("report", EntryKind::Directory));
        assert!(side_a.has_entry("archive", EntryKind::Directory));
        assert_eq!(
            side_a.get_file_bytes("report/notes.txt").as_deref(),
            Some(b"notes".as_slice())
        );
        assert_eq!(
            side_b.get_file_bytes("report/notes.txt").as_deref(),
            Some(b"notes".as_slice())
        );
        assert!(side_b.has_entry("archive", EntryKind::Directory));
        // The file rows at the paths that are now folders are stale and retired.
        for n in ["report", "archive"] {
            assert!(
                journal
                    .get_baseline(&pair_key, &rel(n))
                    .await
                    .unwrap()
                    .is_none(),
                "stale file baseline at `{n}`"
            );
        }
        run_ok(&engine, &BisyncConfig::new("f6-3", "a", "b")).await;
        assert!(side_a.has_entry("archive", EntryKind::Directory));
    }

    #[tokio::test]
    async fn f6_file_baseline_never_authorises_deleting_a_directory_indexed() {
        file_replaced_by_folder(indexed("f6-ix-a"), indexed("f6-ix-b")).await;
    }

    #[tokio::test]
    async fn f6_file_baseline_never_authorises_deleting_a_directory_streaming() {
        file_replaced_by_folder(ordered("f6-st-a"), ordered("f6-st-b")).await;
    }

    // ----- Finding 7: a same-side collision blocks the path on both sides ---------------

    #[tokio::test]
    async fn f7_streaming_nfd_twin_blocks_the_peer_instead_of_deleting_it() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = ordered("f7-a");
        let side_b = ordered("f7-b");
        side_a.insert_file("caf\u{e9}.txt", b"nfc".to_vec(), T0);
        for i in 0..4 {
            side_a.insert_file(&format!("k{i}.txt"), b"k".to_vec(), T0);
        }
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        run_ok(&engine, &BisyncConfig::new("f7-1", "a", "b")).await;
        let pair_key = root_pair_key(side_a.as_ref(), side_b.as_ref());
        let base = journal
            .get_baseline(&pair_key, &rel("caf\u{e9}.txt"))
            .await
            .unwrap();
        assert!(base.is_some());

        side_a.insert_file("cafe\u{301}.txt", b"nfd twin".to_vec(), T0 + 1);
        let r = run(&engine, &BisyncConfig::new("f7-2", "a", "b"))
            .await
            .unwrap();
        assert!(!r.conflicts.is_empty(), "{r:?}");
        assert_eq!(r.deleted_on_b, 0, "{r:?}");
        assert_eq!(
            side_b.get_file_bytes("caf\u{e9}.txt").as_deref(),
            Some(b"nfc".as_slice())
        );
        assert_eq!(
            journal
                .get_baseline(&pair_key, &rel("caf\u{e9}.txt"))
                .await
                .unwrap(),
            base
        );
    }

    // ----- Finding 8: indexed path retires baselines of files deleted on both sides -----

    #[tokio::test]
    async fn f8_indexed_retires_baselines_deleted_on_both_sides_so_a_restore_is_kept() {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = indexed("f8-a");
        let side_b = indexed("f8-b");
        side_a.insert_file("dir/a.txt", b"a".to_vec(), T0);
        side_a.insert_file("dir/b.txt", b"b".to_vec(), T0);
        for i in 0..4 {
            side_a.insert_file(&format!("k{i}.txt"), b"k".to_vec(), T0);
        }
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        run_ok(&engine, &BisyncConfig::new("f8-1", "a", "b")).await;
        let pair_key = root_pair_key(side_a.as_ref(), side_b.as_ref());

        for side in [&side_a, &side_b] {
            for n in ["dir/a.txt", "dir/b.txt"] {
                side.delete(&BackendPath::from_rel(rel(n))).await.unwrap();
            }
        }
        run_ok(&engine, &BisyncConfig::new("f8-2", "a", "b")).await;
        let left = baseline_paths(journal.as_ref(), &pair_key).await;
        assert!(
            !left.iter().any(|p| p.starts_with("dir/")),
            "baselines of files deleted on both sides must be retired: {left:?}"
        );

        // Restored from a backup with mtimes preserved.
        side_a.insert_file("dir/a.txt", b"a".to_vec(), T0);
        let r = run_ok(&engine, &BisyncConfig::new("f8-3", "a", "b")).await;
        assert_eq!(r.deleted_on_a, 0, "{r:?}");
        assert_eq!(
            side_a.get_file_bytes("dir/a.txt").as_deref(),
            Some(b"a".as_slice())
        );
        assert_eq!(
            side_b.get_file_bytes("dir/a.txt").as_deref(),
            Some(b"a".as_slice())
        );
    }

    // ----- Finding 9: copies are durable before their baseline in every fsync mode ------

    async fn durable_copy_trace(defers: bool) -> Vec<&'static str> {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = indexed("f9-a");
        for i in 0..3 {
            side_a.insert_file(&format!("f{i}.txt"), format!("f{i}").into_bytes(), T0);
        }
        let raw_b = indexed("f9-b");
        let side_b = Arc::new(TestSide::new(raw_b.clone()));
        side_b.defers.store(defers, Ordering::SeqCst);
        let coordinator = FailpointCoordinator::new(None);
        raw_b.set_failpoints(Some(coordinator.clone()));
        *side_b.coordinator.lock().unwrap() = Some(coordinator.clone());
        let journal = Arc::new(FailingJournalStore::with_coordinator(
            Arc::new(InMemoryJournal::default()),
            coordinator.clone(),
        ));
        let engine = engine(side_a, side_b, journal, &clock);
        run_ok(
            &engine,
            &BisyncConfig::new("f9", "a", "b").with_transfers(1),
        )
        .await;
        assert_eq!(raw_b.file_count(), 3);
        coordinator.trace().into_iter().map(|(_, l)| l).collect()
    }

    #[tokio::test]
    async fn f9_copy_is_synced_and_committed_durably_when_not_batched() {
        let trace = durable_copy_trace(false).await;
        let durable: Vec<usize> = trace
            .iter()
            .enumerate()
            .filter(|(_, l)| **l == "journal:commit_verified_transfer_durable:before")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(durable.len(), 3, "{trace:#?}");
        assert!(
            !trace.contains(&"journal:commit_verified_transfer:before"),
            "no copy may be recorded by a non-durable commit: {trace:#?}"
        );
        for i in durable {
            let since_write = trace[..i]
                .iter()
                .rposition(|l| *l == "remote:put_single_shot:after")
                .expect("a write precedes each record");
            assert!(
                trace[since_write..i].contains(&"remote:sync_durable_file"),
                "the written file is synced before its record: {trace:#?}"
            );
        }
    }

    #[tokio::test]
    async fn f9_batch_mode_relies_on_the_fence_without_double_sync() {
        let trace = durable_copy_trace(true).await;
        assert!(!trace.contains(&"remote:sync_durable_file"), "{trace:#?}");
        assert!(trace.contains(&"remote:flush_durable_writes"), "{trace:#?}");
    }

    // ----- Finding 10: list-vs-stat version checks honour the mtime granularity ---------

    #[test]
    fn f10_live_version_match_tolerates_only_reporting_precision() {
        let listed = Entry {
            node_id: None,
            parent_id: None,
            raw_path: None,
            nfc_path: rel("x.bin"),
            kind: EntryKind::File,
            size: 10,
            mtime_ns: T0 + 789_000_000,
            ctime_ns: None,
            etag: Some("\"e1\"".into()),
            checksum: None,
        };
        let expected = SourceVersion::from_entry(&listed);
        let sec = Duration::from_secs(1);
        let stat = |f: &dyn Fn(&mut Entry)| {
            let mut e = listed.clone();
            f(&mut e);
            e
        };
        // Whole-second `HEAD` of the same object.
        assert!(live_version_matches(
            &expected,
            &stat(&|e| e.mtime_ns = T0),
            sec
        ));
        // A real change: other ETag, size, or a later second.
        assert!(!live_version_matches(
            &expected,
            &stat(&|e| {
                e.mtime_ns = T0;
                e.etag = Some("\"e2\"".into())
            }),
            sec
        ));
        assert!(!live_version_matches(
            &expected,
            &stat(&|e| e.size = 11),
            sec
        ));
        assert!(!live_version_matches(
            &expected,
            &stat(&|e| e.mtime_ns = T0 + 1_789_000_000),
            sec
        ));
        // A backend whose listing and stat agree keeps an exact comparison.
        assert!(!live_version_matches(
            &expected,
            &stat(&|e| e.mtime_ns = T0),
            Duration::from_nanos(1)
        ));
        assert!(live_version_matches(
            &expected,
            &listed,
            Duration::from_nanos(1)
        ));
        // Identity fields only count when both sides carry them.
        let with_node = |id: &str| stat(&|e| e.node_id = Some(crate::types::NodeId(id.into())));
        assert!(live_version_matches(&expected, &with_node("n-1"), sec));
        let expected_node = SourceVersion::from_entry(&with_node("n-1"));
        assert!(!live_version_matches(
            &expected_node,
            &with_node("n-2"),
            sec
        ));
    }

    #[tokio::test]
    async fn f10_fractional_listing_mtime_vs_whole_second_stat_does_not_block_deletes_or_overwrites()
     {
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let side_a = indexed("f10-a");
        let raw_b = Arc::new(
            ChaosBackend::parallel_s3_like("f10-b", 64 * 1024)
                .with_caps(|c| c.supports_conditional_write = false),
        );
        let side_b = Arc::new(TestSide::new(raw_b.clone()));
        side_b.stat_whole_seconds.store(true, Ordering::SeqCst);
        let frac = T0 + 789_000_000;
        for n in [
            "edit.txt", "gone.txt", "k0.txt", "k1.txt", "k2.txt", "k3.txt",
        ] {
            side_a.insert_file(n, n.as_bytes().to_vec(), frac);
        }
        let journal = Arc::new(InMemoryJournal::default());
        let engine = engine(side_a.clone(), side_b.clone(), journal.clone(), &clock);
        run_ok(&engine, &BisyncConfig::new("f10-1", "a", "b")).await;

        upsert_chaos(&side_a, "edit.txt", b"edited on a", frac + 5_000_000_000).await;
        side_a
            .delete(&BackendPath::from_rel(rel("gone.txt")))
            .await
            .unwrap();
        let r = run_ok(&engine, &BisyncConfig::new("f10-2", "a", "b")).await;
        assert_eq!(r.deleted_on_b, 1, "{r:?}");
        assert_eq!(r.copied_a_to_b, 1, "{r:?}");
        assert!(raw_b.get_file_bytes("gone.txt").is_none());
        assert_eq!(
            raw_b.get_file_bytes("edit.txt").as_deref(),
            Some(b"edited on a".as_slice())
        );
    }
}

/// Review 2026-12 finding 1: a bisync report names every copy, deletion and conflict
/// resolution, and a dry run names exactly what the real run then does.
#[tokio::test]
async fn r12_bisync_report_names_each_action_and_a_dry_run_matches_the_real_run() {
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let side_a = Arc::new(ChaosBackend::sequential_gdrive_like("r12-a", 256 * 1024));
    let side_b = Arc::new(ChaosBackend::sequential_gdrive_like("r12-b", 256 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    let t0 = 1_700_000_000_000_000_000;
    for f in ["only_a.txt", "shared.txt", "gone_b.txt", "edit_b.txt"] {
        side_a.insert_file(f, f.as_bytes().to_vec(), t0);
    }
    let engine = review::engine(side_a.clone(), side_b.clone(), journal, &clock);
    let r1 = review::run(&engine, &BisyncConfig::new("r12-bs-1", "a", "b"))
        .await
        .unwrap();
    assert!(r1.errors.is_empty(), "{:?}", r1.errors);
    assert_eq!(r1.actions_total, 4);

    clock.advance(Duration::from_secs(10));
    let t2 = clock.now_unix_nanos();
    let rm = |p: &str| BackendPath::from_rel(RelPath::parse(p).unwrap());
    side_a.delete(&rm("only_a.txt")).await.unwrap();
    side_b.delete(&rm("gone_b.txt")).await.unwrap();
    upsert_chaos(&side_b, "edit_b.txt", b"edited on b", t2).await;
    side_a.insert_file("new_a.txt", b"new".to_vec(), t2);
    upsert_chaos(&side_a, "shared.txt", b"a-side", t2).await;
    upsert_chaos(&side_b, "shared.txt", b"b-side-longer", t2 + 1_000_000_000).await;

    let records = |r: &BisyncReport| {
        let mut v: Vec<_> = r
            .actions
            .iter()
            .map(|a| (a.path.clone(), a.action, a.kind, a.detail.clone()))
            .collect();
        v.sort_by(|x, y| x.0.cmp(&y.0));
        v
    };
    let mut dry_cfg = BisyncConfig::new("r12-bs-dry", "a", "b");
    dry_cfg.dry_run = true;
    let dry = review::run(&engine, &dry_cfg).await.unwrap();
    assert!(dry.errors.is_empty(), "{:?}", dry.errors);
    assert!(
        side_b.get_file_bytes("only_a.txt").is_some(),
        "dry run deleted"
    );
    let conflict_copy = format!("shared.conflict-{}.txt", clock.now_unix_secs());
    let expected = vec![
        ("edit_b.txt".into(), BisyncActionKind::CopyBToA, None, None),
        (
            "gone_b.txt".into(),
            BisyncActionKind::DeleteOnA,
            Some(EntryKind::File),
            None,
        ),
        ("new_a.txt".into(), BisyncActionKind::CopyAToB, None, None),
        (
            "only_a.txt".into(),
            BisyncActionKind::DeleteOnB,
            Some(EntryKind::File),
            None,
        ),
        (
            "shared.txt".into(),
            BisyncActionKind::ConflictResolved,
            None,
            Some(format!(
                "keep-both: side B's version is kept as `{conflict_copy}` on both sides"
            )),
        ),
    ];
    assert_eq!(records(&dry), expected);
    assert_eq!(dry.actions_total, 5);
    assert!(!dry.actions_truncated);

    let real = review::run(&engine, &BisyncConfig::new("r12-bs-real", "a", "b"))
        .await
        .unwrap();
    assert!(real.errors.is_empty(), "{:?}", real.errors);
    assert_eq!(
        records(&real),
        expected,
        "the dry run named what the run did"
    );
    assert!(side_b.get_file_bytes("only_a.txt").is_none());
    assert_eq!(
        side_a.get_file_bytes(&conflict_copy).as_deref(),
        Some(b"b-side-longer".as_slice())
    );
}

/// A dry run reports the copies a conflict resolution makes exactly like the real run of
/// the same situation: keep-both counts its conflict copy to side A and the canonical copy
/// to side B, a revived file counts as a copy, and prefer-a / prefer-b count the winner.
#[tokio::test]
async fn r12_dry_run_counts_conflict_resolution_copies_like_the_real_run() {
    let counters = |r: &BisyncReport| {
        (
            r.copied_a_to_b,
            r.copied_b_to_a,
            r.deleted_on_a,
            r.deleted_on_b,
            r.conflicts_resolved,
            r.bytes_transferred,
            r.converged_skipped,
            r.actions_total,
        )
    };
    let cases = [
        (ConflictStrategy::KeepBoth, (2, 2, 0, 0, 3)),
        (ConflictStrategy::PreferA, (2, 0, 0, 1, 3)),
        (ConflictStrategy::PreferB, (0, 2, 1, 0, 3)),
    ];
    for streaming in [false, true] {
        for (strategy, (a_to_b, b_to_a, del_a, del_b, resolved)) in cases {
            let clock = Arc::new(VirtualClock::new(1_700_000_000));
            let (side_a, side_b) = if streaming {
                (review::ordered("dc-a"), review::ordered("dc-b"))
            } else {
                (review::indexed("dc-a"), review::indexed("dc-b"))
            };
            let t0 = review::T0;
            for i in 0..8 {
                side_a.insert_file(&format!("f{i}.txt"), vec![b'x'; 4], t0);
            }
            for f in ["shared.txt", "gone_a.txt", "gone_b.txt"] {
                side_a.insert_file(f, b"base".to_vec(), t0);
            }
            let journal = Arc::new(InMemoryJournal::default());
            let engine = review::engine(side_a.clone(), side_b.clone(), journal, &clock);
            review::run_ok(&engine, &BisyncConfig::new("dc-1", "a", "b")).await;

            clock.advance(Duration::from_secs(10));
            let t2 = clock.now_unix_nanos();
            // Edited on both sides; deleted on A but edited on B; the reverse.
            upsert_chaos(&side_a, "shared.txt", b"a-side", t2).await;
            upsert_chaos(&side_b, "shared.txt", b"b-side-longer", t2 + 1_000_000_000).await;
            let rm = |p: &str| BackendPath::from_rel(RelPath::parse(p).unwrap());
            side_a.delete(&rm("gone_a.txt")).await.unwrap();
            upsert_chaos(&side_b, "gone_a.txt", b"b-edit", t2).await;
            side_b.delete(&rm("gone_b.txt")).await.unwrap();
            upsert_chaos(&side_a, "gone_b.txt", b"a-edit-x", t2).await;

            let cfg = |job: &str, dry_run: bool| {
                BisyncConfig::new(job, "a", "b")
                    .with_conflict_strategy(strategy)
                    .with_dry_run(dry_run)
            };
            let dry = review::run(&engine, &cfg("dc-dry", true)).await.unwrap();
            assert!(dry.errors.is_empty(), "{:?}", dry.errors);
            let real = review::run(&engine, &cfg("dc-real", false)).await.unwrap();
            assert!(real.errors.is_empty(), "{:?}", real.errors);
            let what = format!("{strategy}, streaming {streaming}");
            assert_eq!(
                (
                    real.copied_a_to_b,
                    real.copied_b_to_a,
                    real.deleted_on_a,
                    real.deleted_on_b,
                    real.conflicts_resolved,
                ),
                (a_to_b, b_to_a, del_a, del_b, resolved),
                "{what}: the real run"
            );
            assert_eq!(
                counters(&dry),
                counters(&real),
                "{what}: the dry run reports what the real run does"
            );
        }
    }
}

/// Runs a bisync of two stores and returns its report.
async fn bisync_pair(
    side_a: &Arc<ChaosBackend>,
    side_b: &Arc<ChaosBackend>,
    journal: &Arc<InMemoryJournal>,
) -> BisyncReport {
    let mut cfg = BisyncConfig::new("pair", "a", "b");
    cfg.max_delete_percent = None;
    BisyncEngine::new(
        side_a.clone(),
        side_b.clone(),
        journal.clone(),
        BufferPool::new(1024 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new(1_700_000_000)),
        CancelFlag::new(),
    )
    .run(&cfg, Arc::new(InMemorySyncIndex::default()))
    .await
    .unwrap()
}

const PAIR_MTIME: i64 = 1_700_000_000_000_000_000;

async fn delete_file(store: &ChaosBackend, name: &str) {
    let path = BackendPath::from_rel(RelPath::parse(name).unwrap());
    store.delete(&path).await.unwrap();
}

/// Two stores that escape `Icon\r` differently list it in different places. Both still
/// converge, and deleting it on one side deletes it, and only it, on the other.
#[tokio::test]
async fn bisync_pairs_names_the_two_stores_file_differently() {
    let store = |name: &str| ChaosBackend::parallel_s3_like(name, 64 * 1024);
    let side_a = Arc::new(store("a").with_stored_names("plain-names", str::to_string));
    let side_b =
        Arc::new(store("b").with_stored_names("escaped-names", |raw| raw.replace('\r', "␍")));
    let journal = Arc::new(InMemoryJournal::default());
    for name in ["Icon\r", "Icon.png", "Zed.txt"] {
        side_a.insert_file(name, b"same".to_vec(), PAIR_MTIME);
        side_b.insert_file(name, b"same".to_vec(), PAIR_MTIME);
    }

    for _ in 0..2 {
        let report = bisync_pair(&side_a, &side_b, &journal).await;
        assert!(report.is_success(), "{:?}", report.errors);
        assert_eq!(report.converged_skipped, 3);
        assert_eq!((side_a.file_count(), side_b.file_count()), (3, 3));
    }

    delete_file(&side_a, "Icon\r").await;
    let report = bisync_pair(&side_a, &side_b, &journal).await;
    assert!(report.is_success(), "{:?}", report.errors);
    assert!(side_b.get_file_bytes("Icon\r").is_none());
    assert_eq!((side_a.file_count(), side_b.file_count()), (2, 2));
}

/// An item one side cannot list is left alone on both sides, and the run deletes nothing;
/// everything else is still copied.
#[tokio::test]
async fn bisync_holds_an_item_one_side_cannot_list() {
    let side_a = Arc::new(ChaosBackend::parallel_s3_like("a", 64 * 1024));
    let side_b = Arc::new(ChaosBackend::parallel_s3_like("b", 64 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    for name in ["doc", "gone", "kept"] {
        side_a.insert_file(name, b"same".to_vec(), PAIR_MTIME);
        side_b.insert_file(name, b"same".to_vec(), PAIR_MTIME);
    }
    let report = bisync_pair(&side_a, &side_b, &journal).await;
    assert!(report.is_success(), "{:?}", report.errors);

    side_b.fail_listing_of("doc");
    delete_file(&side_b, "gone").await;
    side_a.insert_file("new", b"new".to_vec(), PAIR_MTIME);
    let report = bisync_pair(&side_a, &side_b, &journal).await;
    assert!(!report.is_success());
    assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
    assert!(side_a.get_file_bytes("doc").is_some(), "not deleted");
    assert!(
        side_a.get_file_bytes("gone").is_some(),
        "no delete in this run"
    );
    assert!(side_b.get_file_bytes("new").is_some(), "still copied");

    side_b.clear_unlistable();
    let report = bisync_pair(&side_a, &side_b, &journal).await;
    assert!(report.is_success(), "{:?}", report.errors);
    assert!(side_a.get_file_bytes("gone").is_none());
    assert!(side_a.get_file_bytes("doc").is_some());
    assert!(side_b.get_file_bytes("doc").is_some());
}

/// Deleting the local copy of an entry the other side can never delete keeps that entry.
#[tokio::test]
async fn bisync_keeps_an_entry_the_other_side_cannot_delete() {
    let side_a = Arc::new(ChaosBackend::parallel_s3_like("a", 64 * 1024));
    let side_b = Arc::new(ChaosBackend::parallel_s3_like("b", 64 * 1024));
    let journal = Arc::new(InMemoryJournal::default());
    for name in ["native", "plain", "kept"] {
        side_b.insert_file(name, b"doc".to_vec(), PAIR_MTIME);
    }
    side_b.set_read_only("native");
    let report = bisync_pair(&side_a, &side_b, &journal).await;
    assert!(report.is_success(), "{:?}", report.errors);
    assert_eq!(side_a.file_count(), 3);

    for name in ["native", "plain"] {
        delete_file(&side_a, name).await;
    }
    for _ in 0..2 {
        let report = bisync_pair(&side_a, &side_b, &journal).await;
        assert!(report.is_success(), "{:?}", report.errors);
        assert!(side_b.get_file_bytes("native").is_some());
        assert!(side_b.get_file_bytes("plain").is_none());
    }
}
