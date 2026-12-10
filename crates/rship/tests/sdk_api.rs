//! End-to-end integration tests for the top-level `rship` Rust SDK facade crate.

#![cfg(feature = "local")]

use futures::StreamExt;
use rship::prelude::*;
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

#[tokio::test]
async fn ephemeral_client_copy_sync_move_and_push_events() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(src.join("nested")).unwrap();
    std::fs::create_dir_all(&dst).unwrap();

    std::fs::write(src.join("a.txt"), b"alpha").unwrap();
    std::fs::write(src.join("nested/b.bin"), vec![42u8; 64 * 1024]).unwrap();
    std::fs::write(src.join("ignored.tmp"), b"temp").unwrap();

    let client = RshipClient::ephemeral().unwrap();

    // 1. Sync with exclude filter + bounded ChannelEventSink push notifications.
    let (sink, mut rx) = ChannelEventSink::bounded(64);
    let rep = client
        .sync(src.as_path(), dst.as_path())
        .exclude("*.tmp")
        .event_sink(sink.clone())
        .run()
        .await
        .unwrap();

    assert!(rep.is_success());
    assert_eq!(rep.files_transferred, 2);
    assert_eq!(sink.dropped_events(), 0);
    assert!(dst.join("a.txt").exists());
    assert!(dst.join("nested/b.bin").exists());
    assert!(!dst.join("ignored.tmp").exists());

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(matches!(
        events.first(),
        Some(TransferEvent::JobStarted {
            seq: 1,
            mode: JobMode::Sync,
            ..
        })
    ));
    assert!(matches!(
        events.last(),
        Some(TransferEvent::JobFinished {
            files_transferred: 2,
            fatal_error: None,
            ..
        })
    ));
    // Verify strictly increasing per-job sequence numbers and uniform job_id.
    let mut prev_seq = 0;
    for ev in &events {
        assert_eq!(ev.job_id(), rep.job_id);
        assert!(ev.seq() > prev_seq, "event seq must strictly increase");
        prev_seq = ev.seq();
    }
    let completed_files = events
        .iter()
        .filter(|e| matches!(e, TransferEvent::FileCompleted { .. }))
        .count();
    assert_eq!(completed_files, 2);

    // 2. Serialize RunReport directly to JSON.
    let json = serde_json::to_value(&rep).unwrap();
    assert_eq!(json["files_transferred"], 2);

    // 3. Direct FS helpers accepting &Path / strings: stat, list, rename, delete.
    let listed: Vec<Entry> = client
        .list(dst.as_path(), &ListOptions::shallow())
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .collect::<Result<Vec<_>>>()
        .unwrap();
    assert!(listed.iter().any(|e| e.nfc_path.as_str() == "a.txt"));
    assert!(!listed.iter().any(|e| e.nfc_path.as_str() == "nested/b.bin"));

    let st = client
        .stat(dst.join("a.txt").as_path())
        .await
        .unwrap()
        .expect("a.txt must exist");
    assert_eq!(st.size, 5);

    client
        .rename(dst.join("a.txt").as_path(), "a_renamed.txt")
        .await
        .unwrap();
    assert!(dst.join("a_renamed.txt").exists());
    client
        .delete(dst.join("a_renamed.txt").as_path())
        .await
        .unwrap();
    assert!(!dst.join("a_renamed.txt").exists());
}

#[tokio::test]
async fn client_move_files_and_failover_backend_target_reuse() {
    let tmp = TempDir::new().unwrap();
    let rec = tmp.path().join("recordings");
    let out_a = tmp.path().join("archive_a");
    let out_b = tmp.path().join("archive_b");
    std::fs::create_dir_all(&rec).unwrap();
    std::fs::create_dir_all(&out_a).unwrap();
    std::fs::create_dir_all(&out_b).unwrap();

    std::fs::write(rec.join("seg1.jpg"), b"thumb").unwrap();
    std::fs::write(rec.join("seg1.mp4"), vec![7u8; 128 * 1024]).unwrap();
    std::fs::write(rec.join("seg1.xml"), b"<xml/>").unwrap();
    std::fs::write(rec.join("live.flv"), b"writing").unwrap();

    let client = RshipClient::builder()
        .ephemeral()
        .register_backend(
            "rec",
            rship::backends::local::LocalBackend::new("rec", &rec).unwrap(),
        )
        .remote("arch_a", RemoteConfig::local(out_a.clone()))
        .remote("arch_b", RemoteConfig::local(out_b.clone()))
        .build()
        .unwrap();

    // Pass leased FailoverPool backend directly via TransferTarget::backend without re-resolving!
    let pool = client.failover_pool(&["arch_a", "arch_b"]).unwrap();
    let lease = pool.acquire().unwrap();
    let dst_target = TransferTarget::backend(lease.backend(), RelPath::parse("2026").unwrap());

    let completed = Arc::new(Mutex::new(Vec::new()));
    let completed_c = completed.clone();
    let batch = client
        .move_files("rec:", dst_target, ["seg1.jpg", "seg1.mp4", "missing.bin"])
        .on_event(move |ev| {
            if let TransferEvent::FileCompleted { result, .. } = ev {
                completed_c.lock().unwrap().push(result.path);
            }
        })
        .run()
        .await
        .unwrap();

    assert!(batch.is_success());
    assert_eq!(batch.files_transferred, 2);
    assert_eq!(batch.sources_deleted, 2);
    assert!(out_a.join("2026/seg1.jpg").exists());
    assert!(out_a.join("2026/seg1.mp4").exists());
    assert!(!rec.join("seg1.jpg").exists());
    assert!(!rec.join("seg1.mp4").exists());
    assert!(rec.join("live.flv").exists());
    assert_eq!(completed.lock().unwrap().len(), 2);

    // Single-file moveto using leased backend directly.
    let single_dst = TransferTarget::backend(
        lease.backend(),
        RelPath::parse("2026/seg1_renamed.xml").unwrap(),
    );
    let single = client
        .move_file("rec:seg1.xml", single_dst)
        .run()
        .await
        .unwrap();
    assert!(single.is_success());
    assert_eq!(single.files_transferred, 1);
    assert_eq!(single.sources_deleted, 1);
    assert!(out_a.join("2026/seg1_renamed.xml").exists());
    assert!(!rec.join("seg1.xml").exists());
    assert!(rec.join("live.flv").exists());
}

#[tokio::test]
async fn client_failover_pool_bisync_events_and_backend_caching() {
    let tmp = TempDir::new().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("from_a.txt"), b"hello-a").unwrap();
    std::fs::write(b.join("from_b.txt"), b"hello-b").unwrap();

    let client = RshipClient::builder()
        .ephemeral()
        .remote("side_a", RemoteConfig::local(a.clone()))
        .remote("side_b", RemoteConfig::local(b.clone()))
        .build()
        .unwrap();

    // Backend cache returns the exact same Arc instance across resolutions until cleared.
    let (b1, _) = client.resolve("side_a:one").unwrap();
    let (b2, _) = client.resolve("side_a:two").unwrap();
    assert!(Arc::ptr_eq(&b1, &b2));
    client.clear_backend_cache();
    let (b3, _) = client.resolve("side_a:three").unwrap();
    assert!(!Arc::ptr_eq(&b1, &b3));

    // Standard traits on RelPath / TargetPath / ErrorKind / BackendKind.
    let rel: RelPath = "dir/file.txt".parse().unwrap();
    assert_eq!(rel.as_ref(), "dir/file.txt");
    let target: TargetPath = "side_a:dir/file.txt".parse().unwrap();
    assert_eq!(target.to_string(), "side_a:dir/file.txt");
    let err = Error::quota_exceeded("daily cap hit");
    assert!(err.is_quota_exceeded());
    assert!(err.is_permanent());
    assert!(!err.is_retryable());
    assert_eq!(err.kind().to_string(), "quota_exceeded");

    // FailoverPool built straight from client remotes returns cloned Arc<dyn StorageBackend>.
    let pool = client.failover_pool(&["side_a", "side_b"]).unwrap();
    assert_eq!(pool.len(), 2);
    let lease = pool.acquire().unwrap();
    assert_eq!(lease.backend().backend_kind(), BackendKind::Local);
    drop(lease);

    // Three-Tree bisync converges both sides and emits full sequenced events!
    let (sink, mut rx) = ChannelEventSink::bounded(64);
    let brep = client
        .bisync("side_a:", "side_b:")
        .resync(true)
        .event_sink(sink)
        .run()
        .await
        .unwrap();
    assert!(brep.is_success());
    assert!(a.join("from_b.txt").exists());
    assert!(b.join("from_a.txt").exists());

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(matches!(
        events.first(),
        Some(TransferEvent::JobStarted { seq: 1, .. })
    ));
    assert!(matches!(
        events.last(),
        Some(TransferEvent::JobFinished {
            files_transferred: 2,
            fatal_error: None,
            ..
        })
    ));
    let mut prev = 0;
    for ev in &events {
        assert!(ev.seq() > prev);
        prev = ev.seq();
    }
}

#[tokio::test]
async fn panicking_event_sink_is_isolated_and_single_file_errors_emit_job_finished() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("ok.txt"), b"safe-payload").unwrap();

    let client = RshipClient::ephemeral().unwrap();

    // 1. A panicking callback must NEVER crash workers or lose transfer results.
    let rep = client
        .copy(src.as_path(), dst.as_path())
        .on_event(|_ev| panic!("boom inside user callback"))
        .run()
        .await
        .unwrap();
    assert!(rep.is_success());
    assert_eq!(rep.files_transferred, 1);
    assert_eq!(std::fs::read(dst.join("ok.txt")).unwrap(), b"safe-payload");

    // 2. Single-file missing source returns NotFound AND still emits paired JobStarted + JobFinished!
    let (sink, mut rx) = ChannelEventSink::bounded(16);
    let err = client
        .copy_file(
            src.join("does_not_exist.bin").as_path(),
            dst.join("out.bin").as_path(),
        )
        .event_sink(sink)
        .run()
        .await
        .unwrap_err();
    assert!(err.is_not_found());

    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    assert!(matches!(
        events.first(),
        Some(TransferEvent::JobStarted { seq: 1, .. })
    ));
    assert!(matches!(
        events.last(),
        Some(TransferEvent::JobFinished {
            errors: 1,
            fatal_error: Some(_),
            ..
        })
    ));

    // 3. Bounded sink with capacity 1 drops excess events non-blockingly and tracks dropped count.
    let (tiny_sink, _tiny_rx) = ChannelEventSink::bounded(1);
    let _ = client
        .copy(src.as_path(), dst.as_path())
        .event_sink(tiny_sink.clone())
        .run()
        .await
        .unwrap();
    assert!(tiny_sink.dropped_events() >= 1);
}

#[tokio::test]
async fn memory_sync_index_detects_destination_and_cross_side_case_collisions() {
    let idx = MemorySyncIndex::new();
    idx.insert_src_batch(vec![
        Entry::file(RelPath::parse("Cross.txt").unwrap(), 10, 100),
        Entry::file(RelPath::parse("clean.txt").unwrap(), 5, 100),
    ])
    .await
    .unwrap();
    idx.insert_dst_batch(vec![
        Entry::file(RelPath::parse("DupDst.pdf").unwrap(), 1, 100),
        Entry::file(RelPath::parse("dupdst.pdf").unwrap(), 2, 100),
        Entry::file(RelPath::parse("cross.txt").unwrap(), 10, 100),
        Entry::file(RelPath::parse("clean.txt").unwrap(), 5, 100),
    ])
    .await
    .unwrap();

    let conflicts = idx.finalize_and_detect_conflicts(false).await.unwrap();
    let ci: Vec<&str> = conflicts
        .iter()
        .filter(|c| c.kind == rship::core::state::ConflictKind::CaseInsensitiveCollision)
        .map(|c| c.nfc_path.as_str())
        .collect();
    assert!(ci.contains(&"DupDst.pdf"));
    assert!(ci.contains(&"dupdst.pdf"));
    assert!(ci.contains(&"Cross.txt"));
    assert!(ci.contains(&"cross.txt"));
    assert!(!ci.contains(&"clean.txt"));
}

#[cfg(feature = "gdrive")]
#[tokio::test]
async fn ephemeral_rclone_conf_import_writes_zero_files_to_disk() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("ephemeral_state_must_not_exist");
    let raw_conf = r#"
[gd_mem]
type = drive
client_id = test-client.apps.googleusercontent.com
client_secret = test-secret
token = {"access_token":"ya29.mem","token_type":"Bearer","refresh_token":"1//mem","expiry":"2099-01-01T00:00:00Z"}
"#;

    let client = RshipClient::builder()
        .ephemeral()
        .state_dir(&state_dir)
        .rclone_conf_str(raw_conf)
        .build()
        .unwrap();

    assert!(client.config().remotes.contains_key("gd_mem"));
    // Zero files or directories may be created under state_dir in ephemeral mode!
    assert!(
        !state_dir.exists(),
        "ephemeral client must not create state_dir or write token sidecars"
    );
    // Backend resolves cleanly using in-memory token store!
    let (backend, _) = client.resolve("gd_mem:").unwrap();
    assert_eq!(backend.backend_kind(), BackendKind::Gdrive);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn persistent_client_flushes_shuts_down_and_rejects_post_shutdown_jobs() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("doc.txt"), b"persisted").unwrap();

    let client = RshipClient::builder()
        .state_dir(&state_dir)
        .build()
        .unwrap();

    // Persistent client is lazy: read-only local stat/resolve_any never opens journal.db.
    assert!(!state_dir.join("journal.db").exists());
    let resolved = client
        .resolve_any(src.join("doc.txt").as_path())
        .await
        .unwrap();
    assert!(resolved.single_file.is_some());
    assert!(!state_dir.join("journal.db").exists());

    let rep = client
        .copy(src.as_path(), dst.as_path())
        .run()
        .await
        .unwrap();
    assert!(rep.is_success());
    assert!(state_dir.join("journal.db").exists());

    client.flush().await.unwrap();
    client.shutdown().await.unwrap();
    // Idempotent second shutdown returns Ok.
    client.shutdown().await.unwrap();

    // Any new transfer submitted after shutdown is cleanly rejected as Cancelled.
    let err = client
        .copy(src.as_path(), dst.as_path())
        .run()
        .await
        .unwrap_err();
    assert!(err.is_cancelled());
}

#[test]
fn relpath_deserialize_validates_traversal_and_normalizes_nfc() {
    assert!(serde_json::from_str::<RelPath>("\"../etc/passwd\"").is_err());
    assert!(serde_json::from_str::<RelPath>("\"a/../b\"").is_err());
    assert!(serde_json::from_str::<RelPath>("\"bad\\u0000path\"").is_err());
    let nfc: RelPath = serde_json::from_str("\"dir/cafe\\u0301.txt\"").unwrap();
    assert_eq!(nfc.as_str(), "dir/caf\u{00e9}.txt");
}

#[test]
fn app_config_debug_redacts_inline_secrets_and_preserves_keyring_refs() {
    let cfg = AppConfig::new()
        .with_remote(
            "s3",
            S3RemoteConfig::new("aws")
                .with_credentials("AKIA_PUBLIC", "SUPER_SECRET_AWS_KEY")
                .with_session_token("keyring://rship/s3.session_token"),
        )
        .with_remote(
            "vault",
            CryptRemoteConfig::new("s3:bucket")
                .with_password("TOP_SECRET_PASSPHRASE")
                .with_key_hex("deadbeef".repeat(8)),
        );

    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("AKIA_PUBLIC"));
    assert!(dbg.contains("keyring://rship/s3.session_token"));
    assert!(dbg.contains("***REDACTED***"));
    assert!(!dbg.contains("SUPER_SECRET_AWS_KEY"));
    assert!(!dbg.contains("TOP_SECRET_PASSPHRASE"));
    assert!(!dbg.contains(&"deadbeef".repeat(8)));
}

#[tokio::test]
async fn sdk_fsync_mode_and_max_delete_percent_builders() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("keep.txt"), b"keep").unwrap();
    std::fs::write(dst.join("keep.txt"), b"keep").unwrap();
    for i in 0..4 {
        std::fs::write(dst.join(format!("extra_{i}.txt")), b"extra").unwrap();
    }

    let client = RshipClient::builder()
        .ephemeral()
        .fsync_mode(FsyncMode::Always)
        .build()
        .unwrap();
    assert_eq!(client.runtime_options().fsync_mode, FsyncMode::Always);

    // `max_delete_percent(50.0)` trips on 4/5 (80%) planned deletions without deleting anything!
    let rep = client
        .sync(src.as_path(), dst.as_path())
        .fsync_mode(FsyncMode::Batch)
        .max_delete_percent(50.0)
        .run()
        .await
        .unwrap();
    assert!(!rep.is_success(), "80% deletes must trip 50% ceiling");
    assert_eq!(rep.items_deleted, 0);
    assert!(dst.join("extra_0.txt").exists());

    // Without ceiling, deleting >50% emits `high_delete_warning`.
    let rep2 = client
        .sync(src.as_path(), dst.as_path())
        .fsync_mode(FsyncMode::Never)
        .run()
        .await
        .unwrap();
    assert!(rep2.is_success(), "{:?}", rep2.errors);
    assert_eq!(rep2.items_deleted, 4);
    assert!(
        rep2.high_delete_warning.is_some(),
        "deleting 4/5 files (80%) should populate high_delete_warning"
    );

    // BisyncBuilder wires both `fsync_mode` and `max_delete_percent`.
    let ba = tmp.path().join("ba");
    let bb = tmp.path().join("bb");
    std::fs::create_dir_all(&ba).unwrap();
    std::fs::create_dir_all(&bb).unwrap();
    std::fs::write(ba.join("one.txt"), b"1").unwrap();
    let brep = client
        .bisync(ba.as_path(), bb.as_path())
        .fsync_mode(FsyncMode::Always)
        .max_delete_percent(25.0)
        .run()
        .await
        .unwrap();
    assert!(brep.is_success(), "{:?}", brep.errors);
    assert_eq!(std::fs::read(bb.join("one.txt")).unwrap(), b"1");
}

#[cfg(all(feature = "local", feature = "sqlite"))]
#[tokio::test]
async fn sdk_fresh_client_run_maintenance_prunes_existing_journal_without_prior_transfer() {
    use rship::state::{ProcessLock, StateActor};
    use rship::{
        InventoryPruneReport, JobPrunePolicy, MaintenancePolicy, MaintenanceReport,
        OperationPrunePolicy,
    };
    use rship_core::state::{
        DstPrecondition, JobMode, JobRecord, JobStatus, JournalStore, OperationRecord,
        OperationState, SourceVersion, compute_session_key,
    };
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().unwrap();
    let missing_state = tmp.path().join("never_created_state");
    let cfg_path = tmp.path().join("config.toml");

    // 1. `run_maintenance` on a non-existent state_dir must be a pure no-op and never create it.
    let empty_client = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &missing_state))
        .build()
        .unwrap();
    let noop_rep: MaintenanceReport = empty_client
        .run_maintenance(&MaintenancePolicy {
            min_interval: Duration::ZERO,
            ..MaintenancePolicy::default()
        })
        .await
        .unwrap();
    assert!(!noop_rep.ran);
    assert!(
        !missing_state.exists(),
        "run_maintenance must never create a missing state_dir"
    );
    empty_client.shutdown().await.unwrap();

    // 2. Seed existing `journal.db`, an old unlocked `.lock` file, and an empty inventory shard,
    //    then call `run_maintenance` on a brand-new `RshipClient` BEFORE any transfer.
    let state_dir = tmp.path().join("state");
    let now = rship_core::time::now_unix_secs();
    {
        let actor = StateActor::open(&state_dir).unwrap();
        actor
            .upsert_job(&JobRecord {
                job_id: "fresh-old-job".into(),
                mode: JobMode::Copy,
                src_spec: "a".into(),
                dst_spec: "b".into(),
                status: JobStatus::Completed,
                files_total: 1,
                files_done: 1,
                bytes_total: 5,
                bytes_done: 5,
                created_at: now - 90 * 86_400,
                updated_at: now - 90 * 86_400,
                options_json: None,
                resume_cursor: None,
            })
            .await
            .unwrap();
        let rel = RelPath::parse("expired-fresh.bin").unwrap();
        actor
            .put_operation(&OperationRecord {
                op_id: "fresh-exp-op".into(),
                session_key: compute_session_key("local://a", "expired-fresh.bin", "gcs://b", &rel),
                job_id: "other".into(),
                src_endpoint: "local://a".into(),
                dst_endpoint: "gcs://b".into(),
                src_raw_path: "expired-fresh.bin".into(),
                dst_raw_path: "expired-fresh.bin".into(),
                dst_nfc_path: rel,
                src_version: SourceVersion {
                    node_id: None,
                    size: 100,
                    mtime_ns: 1,
                    ctime_ns: None,
                    etag: None,
                },
                dst_precondition: DstPrecondition::Absent,
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: "gcs".into(),
                session_token: Some("sess-old".into()),
                backend_meta: "{}".into(),
                planned_chunk_size: 64,
                confirmed_offset: 0,
                state: OperationState::Active,
                // Abandoned: untouched and locally expired for longer than 30 days.
                created_at: now - 40 * 86_400,
                updated_at: now - 40 * 86_400,
                expires_at: Some(now - 35 * 86_400),
            })
            .await
            .unwrap();
        actor.shutdown().await.unwrap();
    }

    let stale_lock = ProcessLock::try_acquire(&state_dir.join("locks"), "fresh-stale").unwrap();
    let stale_lock_path = stale_lock.path().to_path_buf();
    drop(stale_lock);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_lock_path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(48 * 3600))
        .unwrap();

    let fresh_client = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &state_dir))
        .build()
        .unwrap();
    let _type_check: InventoryPruneReport = InventoryPruneReport::default();
    let mrep = fresh_client
        .run_maintenance(&MaintenancePolicy {
            min_interval: Duration::ZERO,
            run_min_age: Duration::ZERO,
            lock_max_age: Duration::from_secs(24 * 3600),
            jobs: JobPrunePolicy {
                max_age: Duration::from_secs(30 * 86_400),
                keep_recent: 0,
                include_non_terminal: false,
                abandoned_after: None,
            },
            operations: OperationPrunePolicy::default(),
            prune_empty_inventories: true,
            empty_inventory_min_age: Duration::ZERO,
        })
        .await
        .unwrap();
    assert!(mrep.ran);
    assert_eq!(mrep.pruned_operations, 1);
    assert_eq!(mrep.pruned_jobs, 1);
    assert_eq!(mrep.swept_locks, 1);
    assert!(!stale_lock_path.exists());

    let actor = fresh_client.state_actor().unwrap().unwrap();
    assert!(actor.list_active_operations().await.unwrap().is_empty());
    assert!(actor.get_job("fresh-old-job").await.unwrap().is_none());
    fresh_client.shutdown().await.unwrap();
}

#[cfg(all(feature = "local", feature = "sqlite"))]
#[tokio::test]
async fn sdk_persistent_client_runs_throttled_maintenance_on_transfer_and_explicit_call() {
    use rship::state::{
        JobPrunePolicy, MaintenancePolicy, OperationPrunePolicy, ProcessLock, StateActor,
    };
    use rship_core::state::{
        DstPrecondition, JobMode, JobRecord, JobStatus, JournalStore, OperationRecord,
        OperationState, SourceVersion, compute_session_key,
    };
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("a.txt"), b"hello").unwrap();

    // Seed an unlocked stale `.lock` file (> 24h old — regular file so `set_modified` works
    // on both Unix and Windows), an unlocked `run-*` dir (swept on explicit `run_min_age: 0`),
    // plus an expired operation + old job before opening the client.
    let stale_run = state_dir.join("runs").join("run-sdk-crashed");
    std::fs::create_dir_all(&stale_run).unwrap();
    std::fs::write(stale_run.join("sync.db"), b"junk").unwrap();

    let stale_lock = ProcessLock::try_acquire(&state_dir.join("locks"), "sdk-stale-lock").unwrap();
    let stale_lock_path = stale_lock.path().to_path_buf();
    drop(stale_lock);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_lock_path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(48 * 3600))
        .unwrap();

    let now = rship_core::time::now_unix_secs();
    {
        let actor = StateActor::open(&state_dir).unwrap();
        actor
            .upsert_job(&JobRecord {
                job_id: "sdk-old-job".into(),
                mode: JobMode::Copy,
                src_spec: "a".into(),
                dst_spec: "b".into(),
                status: JobStatus::Completed,
                files_total: 1,
                files_done: 1,
                bytes_total: 5,
                bytes_done: 5,
                created_at: now - 90 * 86_400,
                updated_at: now - 90 * 86_400,
                options_json: None,
                resume_cursor: None,
            })
            .await
            .unwrap();
        let rel = RelPath::parse("expired.bin").unwrap();
        actor
            .put_operation(&OperationRecord {
                op_id: "sdk-exp-op".into(),
                session_key: compute_session_key("local://a", "expired.bin", "dropbox://b", &rel),
                job_id: "other".into(),
                src_endpoint: "local://a".into(),
                dst_endpoint: "dropbox://b".into(),
                src_raw_path: "expired.bin".into(),
                dst_raw_path: "expired.bin".into(),
                dst_nfc_path: rel,
                src_version: SourceVersion {
                    node_id: None,
                    size: 100,
                    mtime_ns: 1,
                    ctime_ns: None,
                    etag: None,
                },
                dst_precondition: DstPrecondition::Absent,
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: "dropbox".into(),
                session_token: Some("sess-old".into()),
                backend_meta: "/expired.bin".into(),
                planned_chunk_size: 64,
                confirmed_offset: 0,
                state: OperationState::Active,
                // Abandoned: untouched and locally expired for longer than 30 days.
                created_at: now - 40 * 86_400,
                updated_at: now - 40 * 86_400,
                expires_at: Some(now - 35 * 86_400),
            })
            .await
            .unwrap();
        actor.shutdown().await.unwrap();
    }

    let client = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &state_dir))
        .build()
        .unwrap();

    // First transfer triggers throttled maintenance automatically (sweeping expired op & stale lock).
    let rep = client
        .copy(src.as_path(), dst.as_path())
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert!(
        state_dir.join(".maintenance.lock").exists(),
        "throttled maintenance marker must be written after first pass"
    );
    assert!(
        !stale_lock_path.exists(),
        "stale >24h lock file must be swept during SDK transfer maintenance"
    );
    let actor = client.state_actor().unwrap().unwrap();
    assert!(
        actor.list_active_operations().await.unwrap().is_empty(),
        "expired Active operation must be cleaned during SDK transfer maintenance"
    );

    // Explicit `run_maintenance` with zero min_interval & keep_recent=0 prunes `sdk-old-job` and `stale_run`.
    let mrep = client
        .run_maintenance(&MaintenancePolicy {
            min_interval: Duration::ZERO,
            run_min_age: Duration::ZERO,
            lock_max_age: Duration::ZERO,
            jobs: JobPrunePolicy {
                max_age: Duration::from_secs(30 * 86_400),
                keep_recent: 0,
                include_non_terminal: false,
                abandoned_after: None,
            },
            operations: OperationPrunePolicy::default(),
            prune_empty_inventories: true,
            empty_inventory_min_age: Duration::ZERO,
        })
        .await
        .unwrap();
    assert!(mrep.ran);
    assert_eq!(mrep.pruned_jobs, 1);
    assert_eq!(mrep.swept_runs, 1);
    assert!(actor.get_job("sdk-old-job").await.unwrap().is_none());
    assert!(!stale_run.exists());

    client.shutdown().await.unwrap();
}

#[cfg(all(feature = "local", feature = "sqlite"))]
#[tokio::test]
async fn sdk_client_maintenance_honors_injected_virtual_clock() {
    use rship::MaintenancePolicy;
    use rship::state::StateActor;
    use rship_core::clock::VirtualClock;
    use rship_core::state::{
        DstPrecondition, JournalStore, OperationRecord, OperationState, SourceVersion,
        compute_session_key,
    };
    use std::sync::Arc;
    use std::time::Duration;

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");
    let vstart = 1_700_000_000i64;
    let vclock = Arc::new(VirtualClock::new(vstart));

    {
        let actor = StateActor::open(&state_dir).unwrap();
        let rel = RelPath::parse("virtual-live.bin").unwrap();
        actor
            .put_operation(&OperationRecord {
                op_id: "sdk-virtual-op".into(),
                session_key: compute_session_key("local://a", "virtual-live.bin", "gcs://b", &rel),
                job_id: "job-v".into(),
                src_endpoint: "local://a".into(),
                dst_endpoint: "gcs://b".into(),
                src_raw_path: "virtual-live.bin".into(),
                dst_raw_path: "virtual-live.bin".into(),
                dst_nfc_path: rel,
                src_version: SourceVersion {
                    node_id: None,
                    size: 100,
                    mtime_ns: 1,
                    ctime_ns: None,
                    etag: None,
                },
                dst_precondition: DstPrecondition::Absent,
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: "gcs".into(),
                session_token: Some("sess-v".into()),
                backend_meta: "{}".into(),
                planned_chunk_size: 64,
                confirmed_offset: 0,
                state: OperationState::Active,
                created_at: vstart - 10,
                updated_at: vstart - 10,
                expires_at: Some(vstart + 7 * 86_400),
            })
            .await
            .unwrap();
        actor.shutdown().await.unwrap();
    }

    let client = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &state_dir))
        .clock(vclock.clone())
        .build()
        .unwrap();

    // First pass at `vstart`: preserves virtual-future op even though real wall time is far ahead.
    let policy = MaintenancePolicy::default();
    let r1 = client.run_maintenance(&policy).await.unwrap();
    assert!(r1.ran);
    assert_eq!(r1.pruned_operations, 0);

    // Within virtual `min_interval` (+60s): throttled.
    vclock.advance(Duration::from_secs(60));
    let r2 = client.run_maintenance(&policy).await.unwrap();
    assert!(!r2.ran);

    // Eight virtual days later the session's local deadline has passed, but it is not
    // abandoned: a resume may still use it, so maintenance keeps it.
    vclock.advance(Duration::from_secs(8 * 86_400));
    client.maybe_run_maintenance().await;
    let actor = client.state_actor().unwrap().unwrap();
    assert_eq!(actor.list_active_operations().await.unwrap().len(), 1);

    // Advance the virtual clock until the row and its deadline are 30+ days old: abandoned.
    vclock.advance(Duration::from_secs(40 * 86_400));
    client.maybe_run_maintenance().await;
    assert!(
        actor.list_active_operations().await.unwrap().is_empty(),
        "advancing VirtualClock past abandonment must let maybe_run_maintenance prune the op"
    );

    client.shutdown().await.unwrap();
}

#[test]
fn phase4_r5f_and_process_slots_toml_roundtrip_for_all_http_remotes() {
    let raw = r#"
[remotes.gd]
type = "gdrive"
access_token = "t"
quota_group = "google-acct"
max_concurrent_processes = 2

[remotes.s3]
type = "s3"
provider = "aws"
bucket = "b"
quota_group = "aws-acct"
max_concurrent_processes = 4

[remotes.od]
type = "onedrive"
access_token = "t"
quota_group = "ms-acct"
max_concurrent_processes = 3

[remotes.dav]
type = "webdav"
url = "https://dav.example.com"
quota_group = "dav-acct"
max_concurrent_processes = 1

[remotes.dbx]
type = "dropbox"
access_token = "t"
quota_group = "dbx-acct"
max_concurrent_processes = 2

[remotes.gcs]
type = "gcs"
bucket = "b"
anonymous = true
quota_group = "gcp-acct"
max_concurrent_processes = 5

[remotes.az]
type = "azureblob"
account = "acct"
container = "c"
anonymous = true
quota_group = "az-acct"
max_concurrent_processes = 2
"#;
    let parsed: AppConfig = toml::from_str(raw).expect("all 7 HTTP remote configs must parse");
    let expected = [
        ("gd", "google-acct", 2usize),
        ("s3", "aws-acct", 4),
        ("od", "ms-acct", 3),
        ("dav", "dav-acct", 1),
        ("dbx", "dbx-acct", 2),
        ("gcs", "gcp-acct", 5),
        ("az", "az-acct", 2),
    ];
    for (name, qg, max_p) in expected {
        let rcfg = parsed.remotes.get(name).unwrap();
        assert_eq!(rcfg.effective_quota_group(name), qg);
        assert_eq!(rcfg.max_concurrent_processes(), Some(max_p));
        rcfg.validate_coordination(name).unwrap();
    }

    // Roundtrip through TOML preserves both keys.
    let reencoded = toml::to_string(&parsed).unwrap();
    let reparsed: AppConfig = toml::from_str(&reencoded).unwrap();
    for (name, qg, max_p) in expected {
        let rcfg = reparsed.remotes.get(name).unwrap();
        assert_eq!(rcfg.effective_quota_group(name), qg);
        assert_eq!(rcfg.max_concurrent_processes(), Some(max_p));
    }

    // Invalid values (`max_concurrent_processes = 0`, empty `quota_group`) fail validation.
    let bad_zero: RemoteConfig = GdriveRemoteConfig::new()
        .with_max_concurrent_processes(0)
        .into();
    assert_eq!(
        bad_zero.validate_coordination("gd").unwrap_err().kind,
        ErrorKind::Config
    );
    let bad_empty_qg: RemoteConfig = S3RemoteConfig::new("aws").with_quota_group("   ").into();
    assert_eq!(
        bad_empty_qg.validate_coordination("s3").unwrap_err().kind,
        ErrorKind::Config
    );
}

#[cfg(feature = "gdrive")]
#[tokio::test]
async fn phase4_rship_client_process_slots_n2_three_clients_and_unset_zero_fs_activity() {
    use rship::core::clock::VirtualClock;
    use rship::core::notice::Notice;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::Notify;

    struct ClearNoticeHookOnDrop;
    impl Drop for ClearNoticeHookOnDrop {
        fn drop(&mut self) {
            rship::core::notice::clear_notice_hook();
        }
    }

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");

    // 1. When `max_concurrent_processes` is UNSET, resolving an HTTP remote performs ZERO
    //    slot-lock filesystem activity (and zero `state_dir` activity when inventory isn't used).
    let absent_state = tmp.path().join("unset_state_never_created");
    let cfg_unset = AppConfig::new().with_remote(
        "gd_plain",
        GdriveRemoteConfig::new()
            .with_access_token("tok-plain")
            .with_metadata_cache(rship::MetadataCacheMode::Sparse),
    );
    let client_unset = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &absent_state))
        .config(cfg_unset)
        .build()
        .unwrap();
    let _ = client_unset.resolve_async("gd_plain:").await.unwrap();
    assert!(
        !absent_state.exists(),
        "unset max_concurrent_processes must perform ZERO filesystem activity"
    );

    // 2. `max_concurrent_processes = 0` fails fast with ErrorKind::Config and zero FS activity.
    let cfg_zero = AppConfig::new().with_remote(
        "gd_zero",
        GdriveRemoteConfig::new()
            .with_access_token("tok-z")
            .with_max_concurrent_processes(0),
    );
    let client_zero = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &absent_state))
        .config(cfg_zero)
        .build()
        .unwrap();
    let err_zero = client_zero
        .resolve_async("gd_zero:")
        .await
        .err()
        .expect("max_concurrent_processes=0 must fail");
    assert_eq!(err_zero.kind, ErrorKind::Config);
    assert!(!absent_state.exists());

    // 3. N = 2 with three independent RshipClients sharing `state_dir` and `quota_group`:
    //    Client 1 (aliases gd1 & gd2 -> holds ONE slot for the shared quota_group),
    //    Client 2 (alias gd2 -> takes the 2nd slot),
    //    Client 3 (alias gd3 -> waits, emits Notice::LockWait after 1.5s virtual time,
    //    and acquires immediately once Client 1 is dropped).
    let shared_state = tmp.path().join("shared_state");
    std::fs::create_dir_all(&shared_state).unwrap();

    let make_cfg = || {
        AppConfig::new()
            .with_remote(
                "gd1",
                GdriveRemoteConfig::new()
                    .with_access_token("tok-1")
                    .with_quota_group("shared-gd")
                    .with_max_concurrent_processes(2),
            )
            .with_remote(
                "gd2",
                GdriveRemoteConfig::new()
                    .with_access_token("tok-2")
                    .with_quota_group("shared-gd")
                    .with_max_concurrent_processes(2),
            )
            .with_remote(
                "gd3",
                GdriveRemoteConfig::new()
                    .with_access_token("tok-3")
                    .with_quota_group("shared-gd")
                    .with_max_concurrent_processes(2),
            )
    };

    let c1 = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &shared_state))
        .config(make_cfg())
        .build()
        .unwrap();
    let c2 = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &shared_state))
        .config(make_cfg())
        .build()
        .unwrap();
    let c3_clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let c3 = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &shared_state))
        .config(make_cfg())
        .clock(c3_clock)
        .build()
        .unwrap();

    // Client 1 resolves BOTH gd1 and gd2 in the same quota_group -> holds only ONE slot!
    let _ = c1.resolve_async("gd1:").await.unwrap();
    let _ = c1.resolve_async("gd2:").await.unwrap();

    // Client 2 acquires the 2nd slot cleanly.
    let _ = c2.resolve_async("gd2:").await.unwrap();

    // Sync `resolve` on Client 3 while all 2 slots are busy returns LockBusy (never blocks worker).
    let sync_err = c3
        .resolve("gd3:")
        .err()
        .expect("sync resolve must return LockBusy when all slots are held");
    assert_eq!(sync_err.kind, ErrorKind::LockBusy);

    // Async `resolve_async` on Client 3 waits, emits Notice::LockWait after 1.5s, and
    // acquires as soon as Client 1 is dropped!
    let captured: Arc<Mutex<Vec<Notice>>> = Arc::new(Mutex::new(Vec::new()));
    let noticed = Arc::new(Notify::new());
    let cap_c = Arc::clone(&captured);
    let not_c = Arc::clone(&noticed);
    rship::core::notice::set_notice_hook(Arc::new(move |n| {
        // Only this client's wait: `cargo test` runs the other slot tests in parallel.
        if matches!(n, Notice::LockWait { remote: Some(r), .. } if r == "gd3") {
            cap_c.lock().unwrap().push(n.clone());
            not_c.notify_waiters();
        }
    }));
    let _clear = ClearNoticeHookOnDrop;

    let c3_waiter = c3.clone();
    let mut waiter_handle = tokio::spawn(async move { c3_waiter.resolve_async("gd3:").await });

    tokio::time::timeout(Duration::from_secs(5), noticed.notified())
        .await
        .expect("3rd client must emit Notice::LockWait after 1.5s virtual wait");
    assert!(
        !waiter_handle.is_finished(),
        "3rd client must stay blocked until one of the first two clients is dropped"
    );
    {
        let notices = captured.lock().unwrap();
        assert_eq!(notices.len(), 1);
        assert!(matches!(
            &notices[0],
            Notice::LockWait {
                remote: Some(r),
                timeout,
                ..
            } if r == "gd3" && timeout.is_zero()
        ));
    }

    // Drop Client 1 -> slot is freed -> Client 3 finishes immediately.
    drop(c1);
    let (b3, _) = tokio::time::timeout(Duration::from_secs(5), &mut waiter_handle)
        .await
        .expect("3rd client must unblock after Client 1 is dropped")
        .unwrap()
        .unwrap();
    assert_eq!(b3.name(), "gd3");

    // 4. R5g verification: existing state_dir shares cooldowns across clients (no read-only
    //    exemption) and respects configured `quota_group`.
    let t2 = c2.transport().unwrap();
    let t3 = c3.transport().unwrap();
    let scope_gd2 =
        rship::transport::LimiterScope::control("gd2", "gd2").with_quota_group("shared-gd");
    let scope_gd3 =
        rship::transport::LimiterScope::control("gd3", "gd3").with_quota_group("shared-gd");
    let lim2 = t2.limiter_for(scope_gd2);
    lim2.record_throttle_with_retry_after(Some(Duration::from_secs(3)));
    t2.flush_shared_cooldown_writes().await;

    let cd_store = rship::transport::FileCooldownStore::new(&shared_state);
    assert!(
        cd_store.cooldown_file_path(&scope_gd3).is_file(),
        "shared cooldown file must be written when state_dir exists"
    );
    let _ = t3;
    drop(c2);
    drop(c3);
}

#[cfg(feature = "gdrive")]
fn phase6_slot_cfg() -> AppConfig {
    AppConfig::new()
        .with_remote(
            "gda",
            GdriveRemoteConfig::new()
                .with_access_token("tok-a")
                .with_metadata_cache(rship::MetadataCacheMode::Sparse)
                .with_quota_group("grp-a")
                .with_max_concurrent_processes(1),
        )
        .with_remote(
            "gdb",
            GdriveRemoteConfig::new()
                .with_access_token("tok-b")
                .with_metadata_cache(rship::MetadataCacheMode::Sparse)
                .with_quota_group("grp-b")
                .with_max_concurrent_processes(1),
        )
}

#[cfg(feature = "gdrive")]
fn phase6_slot_client(tmp: &TempDir) -> RshipClient {
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    RshipClient::builder()
        .paths(AppPaths::new(tmp.path().join("config.toml"), &state))
        .config(phase6_slot_cfg())
        .build()
        .unwrap()
}

/// A multi-remote job reserves its slots in sorted `quota_group` order before resolving
/// anything: while it waits for `grp-a` it holds no `grp-b` slot (so opposite-direction jobs
/// cannot deadlock), its `CancelFlag` ends the wait, and `shutdown()` aborts the wait instead
/// of hanging on the job guard.
#[cfg(feature = "gdrive")]
#[tokio::test]
async fn phase6_slot_reservation_is_ordered_cancellable_and_aborted_by_shutdown() {
    use std::time::Duration;
    let tmp = TempDir::new().unwrap();
    let holder = phase6_slot_client(&tmp);
    let _ = holder.resolve_async("gda:").await.unwrap(); // holds grp-a

    // `copy gdb: gda:` resolves gdb first, but must reserve grp-a (sorted first) before grp-b.
    let job_client = phase6_slot_client(&tmp);
    let flag = CancelFlag::new();
    let job = {
        let (c, flag) = (job_client.clone(), flag.clone());
        tokio::spawn(async move { c.copy("gdb:", "gda:").cancel_on(flag).run().await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!job.is_finished(), "the job must wait for grp-a");
    let other = phase6_slot_client(&tmp);
    other
        .resolve("gdb:")
        .expect("a job waiting for grp-a must not hold grp-b meanwhile");
    drop(other);

    flag.cancel();
    let err = tokio::time::timeout(Duration::from_secs(5), job)
        .await
        .expect("the CancelFlag must end the slot wait")
        .unwrap()
        .expect_err("a cancelled job must not run");
    assert_eq!(err.kind, ErrorKind::Cancelled);

    // shutdown() must abort a waiting job instead of waiting forever on its job guard.
    let job = {
        let c = job_client.clone();
        tokio::spawn(async move { c.copy("gdb:", "gda:").run().await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    tokio::time::timeout(Duration::from_secs(5), job_client.shutdown())
        .await
        .expect("shutdown must not hang while a job waits for a slot")
        .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(5), job)
        .await
        .unwrap()
        .unwrap()
        .expect_err("the waiting job must be cancelled by shutdown");
    assert_eq!(err.kind, ErrorKind::Cancelled);

    // The shut-down client holds nothing: grp-b is free, grp-a is free once the holder drops.
    let probe = phase6_slot_client(&tmp);
    probe.resolve("gdb:").expect("grp-b must be free");
    assert_eq!(
        probe.resolve("gda:").err().map(|e| e.kind),
        Some(ErrorKind::LockBusy)
    );
    drop(holder);
    probe
        .resolve("gda:")
        .expect("grp-a must be free after the holder drops");
}

/// A client that already holds a later-ordered group (`grp-b`) must not wait forever for an
/// earlier one (`grp-a`): that wait is bounded and fails with `LockBusy`.
#[cfg(feature = "gdrive")]
#[tokio::test]
async fn phase6_slot_wait_while_holding_a_later_group_is_bounded() {
    use rship::core::clock::VirtualClock;
    use std::time::Duration;
    let tmp = TempDir::new().unwrap();
    let holder = phase6_slot_client(&tmp);
    let _ = holder.resolve_async("gda:").await.unwrap();

    let state = tmp.path().join("state");
    let client = RshipClient::builder()
        .paths(AppPaths::new(tmp.path().join("config.toml"), &state))
        .config(phase6_slot_cfg())
        .clock(Arc::new(VirtualClock::new_instant_sleep(1_700_000_000)))
        .build()
        .unwrap();
    let _ = client.resolve_async("gdb:").await.unwrap(); // holds the later group
    let err = tokio::time::timeout(
        Duration::from_secs(60),
        client.reserve_process_slots(&["gda"], None),
    )
    .await
    .expect("an out-of-order wait must be bounded")
    .expect_err("grp-a stays busy");
    assert_eq!(err.kind, ErrorKind::LockBusy);
}

/// A sync resolve racing an in-flight async slot wait on the same client must never take the
/// slot out from under the waiter (which would then poll forever against its own client).
#[cfg(feature = "gdrive")]
#[tokio::test]
async fn phase6_sync_resolve_cannot_strand_an_async_slot_waiter_on_the_same_client() {
    use std::time::Duration;
    let tmp = TempDir::new().unwrap();
    let holder = phase6_slot_client(&tmp);
    let _ = holder.resolve_async("gda:").await.unwrap();

    let client = phase6_slot_client(&tmp);
    let waiter = {
        let c = client.clone();
        tokio::spawn(async move { c.resolve_async("gda:").await.map(|_| ()) })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(holder);
    // Either outcome is fine (LockBusy while the waiter is mid-acquisition, or Ok once it
    // holds the slot), but the waiter must finish.
    let _ = client.resolve("gda:");
    tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("the async waiter must not be stranded by a sync resolve")
        .unwrap()
        .unwrap();
}

/// Remotes sharing a `quota_group` must agree on `max_concurrent_processes`.
#[cfg(feature = "gdrive")]
#[tokio::test]
async fn phase6_quota_group_aliases_must_agree_on_max_concurrent_processes() {
    let tmp = TempDir::new().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&state).unwrap();
    for other in [
        GdriveRemoteConfig::new()
            .with_access_token("tok-y")
            .with_quota_group("grp-x")
            .with_max_concurrent_processes(3),
        GdriveRemoteConfig::new()
            .with_access_token("tok-y")
            .with_quota_group("grp-x"),
    ] {
        let cfg = AppConfig::new()
            .with_remote(
                "gdx",
                GdriveRemoteConfig::new()
                    .with_access_token("tok-x")
                    .with_quota_group("grp-x")
                    .with_max_concurrent_processes(2),
            )
            .with_remote("gdy", other);
        let client = RshipClient::builder()
            .paths(AppPaths::new(tmp.path().join("config.toml"), &state))
            .config(cfg)
            .build()
            .unwrap();
        let err = client
            .resolve_async("gdx:")
            .await
            .err()
            .expect("conflicting max_concurrent_processes in one quota group must fail");
        assert_eq!(err.kind, ErrorKind::Config);
        assert!(err.to_string().contains("gdy"), "{err}");
    }
}

/// `shutdown()` flushes cooldown windows queued by the last throttles, so peers see them
/// even when the process exits right after.
#[cfg(feature = "gdrive")]
#[tokio::test]
async fn phase6_shutdown_flushes_pending_shared_cooldown_writes() {
    use std::time::Duration;
    let tmp = TempDir::new().unwrap();
    let client = phase6_slot_client(&tmp);
    let transport = client.transport().unwrap();
    let scope = rship::transport::LimiterScope::control("gda", "gda").with_quota_group("grp-a");
    transport
        .limiter_for(scope.clone())
        .record_throttle_with_retry_after(Some(Duration::from_secs(5)));
    client.shutdown().await.unwrap();
    let store = rship::transport::FileCooldownStore::new(tmp.path().join("state"));
    assert!(
        store.cooldown_file_path(&scope).is_file(),
        "the throttle window must be on disk once shutdown() returns"
    );
}

#[cfg(feature = "gdrive")]
#[tokio::test]
async fn perf_resolve_with_pool_override_shares_remote_backend_instance() {
    let tmp = TempDir::new().unwrap();
    let cfg = AppConfig::new().with_remote(
        "gd-share",
        GdriveRemoteConfig::new().with_access_token("tok-share"),
    );
    let client = RshipClient::builder()
        .paths(AppPaths::new(
            tmp.path().join("config.toml"),
            tmp.path().join("state"),
        ))
        .config(cfg)
        .build()
        .unwrap();

    let pool = rship::core::buffer::BufferPool::with_default_slab(4 * 1024 * 1024).unwrap();
    let (b1, _) = client
        .resolve_with_options_async("gd-share:a", Some(pool.clone()), None)
        .await
        .unwrap();
    let (b2, _) = client
        .resolve_with_options_async("gd-share:b", Some(pool), None)
        .await
        .unwrap();
    assert!(
        Arc::ptr_eq(&b1, &b2),
        "same non-crypt remote resolved with pool_override must share one backend instance (L0 cache + locks)"
    );
    client.shutdown().await.unwrap();
}

#[cfg(feature = "crypt")]
#[tokio::test]
async fn perf_crypt_pool_override_shares_within_pool_isolates_across_pools_and_releases_weak() {
    let tmp = TempDir::new().unwrap();
    let vault = tmp.path().join("vault");
    std::fs::create_dir_all(&vault).unwrap();
    let cfg = AppConfig::new()
        .with_remote("loc", rship::LocalRemoteConfig::new(&vault))
        .with_remote(
            "enc",
            rship::CryptRemoteConfig::new("loc:").with_key_hex("5a".repeat(32)),
        );
    let client = RshipClient::builder()
        .paths(AppPaths::new(
            tmp.path().join("config.toml"),
            tmp.path().join("state"),
        ))
        .config(cfg)
        .build()
        .unwrap();

    let pool_a = rship::core::buffer::BufferPool::with_default_slab(4 * 1024 * 1024).unwrap();
    let pool_b = rship::core::buffer::BufferPool::with_default_slab(4 * 1024 * 1024).unwrap();
    let (c1, _) = client
        .resolve_with_options_async("enc:a", Some(pool_a.clone()), None)
        .await
        .unwrap();
    let (c2, _) = client
        .resolve_with_options_async("enc:b", Some(pool_a.clone()), None)
        .await
        .unwrap();
    assert!(
        Arc::ptr_eq(&c1, &c2),
        "same Crypt remote resolved with the same pool_override must share one backend instance"
    );

    let (c_other, _) = client
        .resolve_with_options_async("enc:c", Some(pool_b), None)
        .await
        .unwrap();
    assert!(
        !Arc::ptr_eq(&c1, &c_other),
        "distinct BufferPool overrides on Crypt must not alias one another"
    );

    // Dropping the caller's strong Arcs must allow the Weak cache entry (and its BufferPool) to drop.
    let weak_c1 = Arc::downgrade(&c1);
    drop(c1);
    drop(c2);
    drop(pool_a);
    assert!(
        weak_c1.upgrade().is_none(),
        "ephemeral_pool_backend_cache must not retain Crypt backends or BufferPools after callers drop them"
    );
    client.shutdown().await.unwrap();
}

/// Review 2026-12 finding 1: with `.ephemeral_index_dir(dir)`, maintenance must never sweep
/// or create lock files in `dir` itself (an embedder may pass the system temp dir).
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn r12_sdk_maintenance_never_sweeps_caller_supplied_index_dir() {
    use rship::MaintenancePolicy;
    use std::time::Duration;

    let tmp = TempDir::new().unwrap();
    let shared = tmp.path().join("shared-tmp");
    let foreign_run = shared.join("run-other-app");
    std::fs::create_dir_all(&foreign_run).unwrap();
    std::fs::write(foreign_run.join("data.bin"), b"other software").unwrap();
    let foreign_db = shared.join("sync-other-app.db");
    std::fs::write(&foreign_db, b"other software").unwrap();

    let client = RshipClient::builder()
        .ephemeral()
        .ephemeral_index_dir(&shared)
        .build()
        .unwrap();
    let _ = client
        .run_maintenance(&MaintenancePolicy {
            min_interval: Duration::ZERO,
            run_min_age: Duration::ZERO,
            ..MaintenancePolicy::default()
        })
        .await
        .unwrap();

    assert!(foreign_run.join("data.bin").exists());
    assert!(!foreign_run.join(".run.lock").exists());
    assert!(foreign_db.exists());
    assert!(!shared.join(".gc.lock").exists());
    client.shutdown().await.unwrap();
}

/// Review 2026-12 finding 4: a transfer holds its job's liveness lock from before its
/// maintenance pass until it ends, so maintenance never prunes the rows it resumes from, and a
/// second process cannot run the same job concurrently.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn r12_sdk_transfer_holds_its_job_lock_across_maintenance() {
    use rship::state::{JobLiveness, StateActor, probe_job};
    use rship_core::state::{
        DstPrecondition, JobMode, JobRecord, JobStatus, JournalStore, OperationRecord,
        OperationState, SourceVersion, compute_session_key,
    };

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.txt"), b"hello").unwrap();
    let now = rship_core::time::now_unix_secs();
    let old = now - 40 * 86_400;
    {
        let actor = StateActor::open(&state_dir).unwrap();
        actor
            .upsert_job(&JobRecord {
                job_id: "resume-me".into(),
                mode: JobMode::Copy,
                src_spec: "a".into(),
                dst_spec: "b".into(),
                status: JobStatus::Paused,
                files_total: 1,
                files_done: 0,
                bytes_total: 5,
                bytes_done: 0,
                created_at: old,
                updated_at: old,
                options_json: None,
                resume_cursor: None,
            })
            .await
            .unwrap();
        let rel = RelPath::parse("big.bin").unwrap();
        // Old enough that maintenance would treat it as abandoned if the job were not running.
        actor
            .put_operation(&OperationRecord {
                op_id: "op-resume-me".into(),
                session_key: compute_session_key("local://a", "big.bin", "gcs://b", &rel),
                job_id: "resume-me".into(),
                src_endpoint: "local://a".into(),
                dst_endpoint: "gcs://b".into(),
                src_raw_path: "big.bin".into(),
                dst_raw_path: "big.bin".into(),
                dst_nfc_path: rel,
                src_version: SourceVersion {
                    node_id: None,
                    size: 100,
                    mtime_ns: 1,
                    ctime_ns: None,
                    etag: None,
                },
                dst_precondition: DstPrecondition::Absent,
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: "gcs".into(),
                session_token: Some("sess".into()),
                backend_meta: "{}".into(),
                planned_chunk_size: 64,
                confirmed_offset: 32,
                state: OperationState::Active,
                created_at: old,
                updated_at: old,
                expires_at: Some(old),
            })
            .await
            .unwrap();
        actor.shutdown().await.unwrap();
    }

    let client = RshipClient::builder()
        .paths(AppPaths::new(&cfg_path, &state_dir))
        .build()
        .unwrap();

    // Another process running the job: this one must refuse to run it concurrently.
    let other = rship::JobLock::acquire(&state_dir, "resume-me")
        .await
        .unwrap();
    let err = client
        .copy(src.as_path(), dst.as_path())
        .job_id("resume-me")
        .run()
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::LockBusy, "{err}");
    drop(other);

    let rep = client
        .copy(src.as_path(), dst.as_path())
        .job_id("resume-me")
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert!(
        state_dir.join(".maintenance.lock").exists(),
        "maintenance ran"
    );
    let actor = client.state_actor().unwrap().unwrap();
    let ops: Vec<String> = actor
        .list_active_operations()
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.op_id)
        .collect();
    assert_eq!(
        ops,
        vec!["op-resume-me".to_string()],
        "maintenance must not prune the rows of the job that is running"
    );
    assert_eq!(probe_job(&state_dir, "resume-me"), JobLiveness::NotRunning);
    client.shutdown().await.unwrap();
}

/// The SDK takes the same per-pair process lock as `rship bisync`, so two processes never
/// bisync one pair at the same time.
#[cfg(all(feature = "local", feature = "sqlite"))]
#[tokio::test]
async fn sdk_bisync_takes_the_cli_pair_lock() {
    let tmp = TempDir::new().unwrap();
    let a = tmp.path().join("a");
    let b = tmp.path().join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("one.txt"), b"1").unwrap();
    let client = RshipClient::builder()
        .state_dir(tmp.path().join("state"))
        .build()
        .unwrap();
    let (ab, _) = client.resolve(a.to_str().unwrap()).unwrap();
    let (bb, _) = client.resolve(b.to_str().unwrap()).unwrap();
    let scope =
        rship::core::bisync::pair_lock_scope(&ab.endpoint_identity(), &bb.endpoint_identity());
    let held = rship::state::ProcessLock::try_acquire(&client.paths().locks_dir(), &scope).unwrap();

    let err = client
        .bisync(a.as_path(), b.as_path())
        .run()
        .await
        .expect_err("a held pair lock blocks a second bisync of the pair");
    assert_eq!(err.kind(), ErrorKind::LockBusy, "{err}");
    assert!(!b.join("one.txt").exists());

    drop(held);
    let rep = client.bisync(a.as_path(), b.as_path()).run().await.unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert!(b.join("one.txt").exists());
}

/// A persistent client keeps a run's scratch files (here a `--strict-source` snapshot) in the
/// job's run directory under the state dir, as the CLI does, not in a system temp dir.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn r12_sdk_strict_source_snapshot_goes_to_the_job_run_dir() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("a.txt"), b"snapshot me").unwrap();
    let state_dir = tmp.path().join("state");
    let client = RshipClient::builder()
        .state_dir(&state_dir)
        .build()
        .unwrap();

    let job_id = "strict-scratch";
    let snapshot_dir = client
        .paths()
        .ephemeral_dir()
        .join(format!("run-{job_id}"))
        .join("strict-source");
    let seen = Arc::new(AtomicBool::new(false));
    let (seen_c, snapshot_c) = (seen.clone(), snapshot_dir.clone());
    let rep = client
        .copy(src.as_path(), dst.as_path())
        .job_id(job_id)
        .strict_source(true)
        .on_event(move |ev| {
            if matches!(ev, TransferEvent::FileCompleted { .. }) && snapshot_c.is_dir() {
                seen_c.store(true, Ordering::SeqCst);
            }
        })
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert_eq!(std::fs::read(dst.join("a.txt")).unwrap(), b"snapshot me");
    assert!(
        seen.load(Ordering::SeqCst),
        "the snapshot was taken in {}",
        snapshot_dir.display()
    );
    assert!(
        !snapshot_dir.exists(),
        "the run dir is removed after the run"
    );
    client.shutdown().await.unwrap();
}

/// An ephemeral client reading `config_toml` from a `config.toml` in `tmp`.
fn client_with_config(tmp: &TempDir, config_toml: &str) -> RshipClient {
    let config_file = tmp.path().join("config.toml");
    std::fs::write(&config_file, config_toml).unwrap();
    RshipClient::builder()
        .ephemeral()
        .config_file(config_file)
        .build()
        .unwrap()
}

/// A source tree with one file under 1 KiB and one over it, and an empty destination.
fn small_and_big_files(tmp: &TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("small.txt"), b"small").unwrap();
    std::fs::write(src.join("big.bin"), vec![7u8; 4096]).unwrap();
    (src, dst)
}

/// A `[defaults]` setting applies to a builder that leaves the option unset.
#[tokio::test]
async fn sdk_config_defaults_apply_when_the_builder_is_silent() {
    let tmp = TempDir::new().unwrap();
    let (src, dst) = small_and_big_files(&tmp);
    let client = client_with_config(&tmp, "[defaults]\nmin_size = \"1K\"\n");

    let rep = client
        .copy(src.as_path(), dst.as_path())
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert!(dst.join("big.bin").exists());
    assert!(
        !dst.join("small.txt").exists(),
        "`[defaults] min_size` filters the small file out"
    );

    let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::write(a.join("small.txt"), b"small").unwrap();
    std::fs::write(a.join("big.bin"), vec![7u8; 4096]).unwrap();
    let rep = client.bisync(a.as_path(), b.as_path()).run().await.unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert!(b.join("big.bin").exists());
    assert!(!b.join("small.txt").exists(), "bisync applies it too");
}

/// An option set on the builder wins over the config, also when it is set to the built-in
/// default, and also over a cap the config sets.
#[cfg(unix)]
#[tokio::test]
async fn sdk_builder_options_win_over_config_defaults() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("target.txt"), b"target").unwrap();
    std::os::unix::fs::symlink("target.txt", src.join("link.txt")).unwrap();
    let client = client_with_config(&tmp, "[defaults]\ncopy_links = true\nmax_delete = \"0\"\n");

    // The config's `copy_links = true` follows the link when the builder is silent...
    let followed = tmp.path().join("followed");
    let rep = client
        .copy(src.as_path(), followed.as_path())
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert_eq!(std::fs::read(followed.join("link.txt")).unwrap(), b"target");

    // ...but not when the builder sets `copy_links(false)`, the built-in default.
    let skipped = tmp.path().join("skipped");
    let rep = client
        .copy(src.as_path(), skipped.as_path())
        .copy_links(false)
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert_eq!(rep.symlinks_skipped, 1);
    assert!(!skipped.join("link.txt").exists());

    // `max_delete_limits(None, None)` lifts the config's `max_delete = "0"`.
    std::fs::write(skipped.join("extra.txt"), b"extra").unwrap();
    let rep = client
        .sync(src.as_path(), skipped.as_path())
        .copy_links(false)
        .max_delete_limits(None, None)
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert_eq!(rep.items_deleted, 1);
    assert!(!skipped.join("extra.txt").exists());
}

/// The selected profile wins over `[defaults]`; an unknown profile is a config error.
#[tokio::test]
async fn sdk_profile_wins_over_config_defaults() {
    let tmp = TempDir::new().unwrap();
    let (src, dst) = small_and_big_files(&tmp);
    let client = client_with_config(
        &tmp,
        "[defaults]\nmin_size = \"1K\"\n\n[profiles.everything]\nmin_size = \"0\"\n",
    );

    let rep = client
        .copy(src.as_path(), dst.as_path())
        .profile("everything")
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
    assert!(dst.join("big.bin").exists());
    assert!(
        dst.join("small.txt").exists(),
        "the profile's `min_size` replaces the one in `[defaults]`"
    );

    let err = client
        .copy(src.as_path(), dst.as_path())
        .profile("missing")
        .prepare()
        .await
        .expect_err("an unknown profile fails");
    assert_eq!(err.kind(), ErrorKind::Config, "{err}");
    assert!(err.to_string().contains("missing"), "{err}");
}

/// `max_delete` from the config stops a sync that would delete more than it allows,
/// before deleting anything.
#[tokio::test]
async fn sdk_config_max_delete_stops_a_sync_that_exceeds_it() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("keep.txt"), b"keep").unwrap();
    std::fs::write(dst.join("keep.txt"), b"keep").unwrap();
    for i in 0..3 {
        std::fs::write(dst.join(format!("extra_{i}.txt")), b"extra").unwrap();
    }
    let client = client_with_config(&tmp, "[defaults]\nmax_delete = \"2\"\n");

    let rep = client
        .sync(src.as_path(), dst.as_path())
        .run()
        .await
        .unwrap();
    assert!(
        !rep.is_success(),
        "3 planned deletions exceed `max_delete = 2`"
    );
    assert_eq!(rep.items_deleted, 0);
    assert!(
        rep.errors.iter().any(|e| e.contains("max-delete=2")),
        "{:?}",
        rep.errors
    );
    for i in 0..3 {
        assert!(dst.join(format!("extra_{i}.txt")).exists());
    }
}

/// An invalid config value fails `prepare` and `run` with a config error naming the setting,
/// before either side is touched. A value the builder sets is not read from the config.
#[tokio::test]
async fn sdk_invalid_config_value_fails_prepare_and_run() {
    let tmp = TempDir::new().unwrap();
    let (src, dst) = small_and_big_files(&tmp);
    let client = client_with_config(
        &tmp,
        "[defaults]\nmax_delete = \"lots\"\nconflict_strategy = \"coin-flip\"\n",
    );

    let err = client
        .sync(src.as_path(), dst.as_path())
        .prepare()
        .await
        .expect_err("an invalid `max_delete` fails prepare");
    assert_eq!(err.kind(), ErrorKind::Config, "{err}");
    assert!(err.to_string().contains("`max_delete`"), "{err}");
    let err = client
        .sync(src.as_path(), dst.as_path())
        .run()
        .await
        .expect_err("an invalid `max_delete` fails run");
    assert_eq!(err.kind(), ErrorKind::Config, "{err}");
    assert!(std::fs::read_dir(&dst).unwrap().next().is_none());

    let err = client
        .bisync(src.as_path(), dst.as_path())
        .max_delete(10)
        .run()
        .await
        .expect_err("an invalid `conflict_strategy` fails a bisync");
    assert_eq!(err.kind(), ErrorKind::Config, "{err}");
    assert!(err.to_string().contains("`conflict_strategy`"), "{err}");
    assert!(std::fs::read_dir(&dst).unwrap().next().is_none());

    let rep = client
        .sync(src.as_path(), dst.as_path())
        .max_delete(10)
        .run()
        .await
        .unwrap();
    assert!(rep.is_success(), "{:?}", rep.errors);
}
