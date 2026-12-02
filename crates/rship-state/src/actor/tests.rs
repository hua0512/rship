use super::*;
use rship_core::state::{
    DstPrecondition, JobMode, JobStatus, OperationState, SourceVersion, compute_session_key,
};
use rship_core::types::{EntryKind, HashKind};
use tempfile::TempDir;

#[tokio::test]
async fn state_actor_persists_split_journal_and_baselines_atomically() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    assert!(dir.path().join("journal.db").exists());
    assert!(
        !dir.path().join("baselines").exists(),
        "baselines dir must be created lazily only when a baseline is written"
    );

    let job = JobRecord {
        job_id: "j1".into(),
        mode: JobMode::Sync,
        src_spec: "a".into(),
        dst_spec: "b".into(),
        status: JobStatus::Running,
        files_total: 1,
        files_done: 0,
        bytes_total: 1000,
        bytes_done: 0,
        created_at: 10,
        updated_at: 10,
        options_json: Some(r#"{"checksum":true}"#.into()),
        resume_cursor: None,
    };
    actor.upsert_job(&job).await.unwrap();
    let loaded_job = actor.get_job("j1").await.unwrap().unwrap();
    assert_eq!(
        loaded_job.options_json.as_deref(),
        Some(r#"{"checksum":true}"#)
    );

    let rel = RelPath::parse("dir/file.bin").unwrap();
    // Reading a non-existent pair returns None and creates zero baseline files.
    assert!(actor.get_baseline("pair1", &rel).await.unwrap().is_none());
    assert!(!dir.path().join("baselines").exists());

    let skey = compute_session_key("local://a", "dir/file.bin", "local://b", &rel);
    let op = OperationRecord {
        op_id: "op-1".into(),
        session_key: skey.clone(),
        job_id: "j1".into(),
        src_endpoint: "local://a".into(),
        dst_endpoint: "local://b".into(),
        src_raw_path: "dir/file.bin".into(),
        dst_raw_path: "dir/file.bin".into(),
        dst_nfc_path: rel.clone(),
        src_version: SourceVersion {
            node_id: None,
            size: 1000,
            mtime_ns: 100,
            ctime_ns: Some(100),
            etag: None,
        },
        dst_precondition: DstPrecondition::Absent,
        existing_dst_node_id: None,
        remote_op_id: None,
        backend_kind: "local".into(),
        session_token: Some("tok-1".into()),
        backend_meta: "{}".into(),
        planned_chunk_size: 256,
        confirmed_offset: 512,
        state: OperationState::Active,
        created_at: 10,
        updated_at: 11,
        expires_at: None,
    };
    actor.put_operation(&op).await.unwrap();
    actor
        .upsert_part(
            "op-1",
            &CompletedPart {
                part_number: 1,
                offset: 0,
                length: 256,
                etag: "\"e1\"".into(),
                checksum: None,
            },
        )
        .await
        .unwrap();
    actor.shutdown().await.unwrap();

    // Reopen from disk to prove cross-restart durability.
    let actor2 = StateActor::open(dir.path()).unwrap();
    let loaded = actor2.get_operation_by_key(&skey).await.unwrap().unwrap();
    assert_eq!(loaded.confirmed_offset, 512);
    assert_eq!(actor2.list_parts("op-1").await.unwrap().len(), 1);

    let base = BaselineRecord {
        pair_key: "pair1".into(),
        nfc_path: rel.clone(),
        kind: EntryKind::File,
        src_node_id: None,
        dst_node_id: None,
        size: 1000,
        src_mtime_ns: 100,
        dst_mtime_ns: 105,
        dst_etag: Some("\"deadbeef00112233445566778899aabb\"".into()),
        hash_kind: Some(HashKind::Md5),
        hash_hex: Some("deadbeef00112233445566778899aabb".into()),
        updated_at: 12,
    };
    actor2
        .commit_verified_transfer(Some("op-1"), Some(&base), "j1", 1000)
        .await
        .unwrap();

    assert!(dir.path().join("baselines").join("pair1.db").exists());
    assert!(actor2.get_operation_by_key(&skey).await.unwrap().is_none());
    assert!(actor2.list_parts("op-1").await.unwrap().is_empty());
    assert_eq!(
        actor2.get_baseline("pair1", &rel).await.unwrap().unwrap(),
        base
    );
    let j = actor2.get_job("j1").await.unwrap().unwrap();
    assert_eq!(j.files_done, 1);
    assert_eq!(j.bytes_done, 1000);

    // `delete_pair_baselines` unlinks the shard DB file in O(1).
    actor2.delete_pair_baselines("pair1").await.unwrap();
    assert!(!dir.path().join("baselines").join("pair1.db").exists());
    assert!(actor2.get_baseline("pair1", &rel).await.unwrap().is_none());
    actor2.shutdown().await.unwrap();
}

#[tokio::test]
async fn state_actor_applies_gdrive_change_batch_and_evicts_subtrees_atomically() {
    let actor = StateActor::open_in_memory().unwrap();
    let scope = DeltaScope::new("gd", "user@example.com", "root", "root");

    let make_node = |id: &str, parent: Option<&str>, name: &str, kind: EntryKind| DeltaNodeRecord {
        file_id: id.into(),
        parent_id: parent.map(str::to_string),
        raw_name: name.into(),
        nfc_name: name.into(),
        kind,
        size: 0,
        mtime_ns: 100,
        md5: None,
        trashed: false,
        generation: 1,
        updated_at: 10,
    };

    actor
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                expected_token: None,
                upserts: vec![
                    make_node("d1", Some("root"), "folder", EntryKind::Directory),
                    make_node("d2", Some("d1"), "sub", EntryKind::Directory),
                    make_node("f1", Some("d2"), "deep.bin", EntryKind::File),
                    make_node("keep", Some("root"), "keep.txt", EntryKind::File),
                ],
                remove_file_ids: vec![],
                evict_subtree_root_ids: vec![],
                new_start_page_token: Some("tok-100".into()),
                updated_at: 10,
            },
        )
        .await
        .unwrap();

    assert_eq!(
        actor.get_change_token(&scope).await.unwrap().as_deref(),
        Some("tok-100")
    );
    assert_eq!(actor.list_all_nodes(&scope).await.unwrap().len(), 4);

    actor
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                expected_token: Some("tok-100".into()),
                upserts: vec![],
                remove_file_ids: vec![],
                evict_subtree_root_ids: vec!["d1".into()],
                new_start_page_token: Some("tok-101".into()),
                updated_at: 11,
            },
        )
        .await
        .unwrap();

    assert_eq!(
        actor.get_change_token(&scope).await.unwrap().as_deref(),
        Some("tok-101")
    );
    let remaining = actor.list_all_nodes(&scope).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].file_id, "keep");
    actor.shutdown().await.unwrap();
}

#[test]
fn concurrent_state_actor_open_never_fails_with_busy() {
    let dir = TempDir::new().unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let p = dir.path().to_path_buf();
        let b = barrier.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            let actor = StateActor::open(&p).expect("concurrent StateActor::open");
            drop(actor);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}

#[tokio::test]
async fn state_actor_next_baseline_page_skips_missing_pair_and_paginates_in_order() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();

    // Unknown pair must return empty immediately without creating any baseline DB on disk.
    let empty = actor
        .next_baseline_page("nonexistent-pair", None, 10)
        .await
        .unwrap();
    assert!(empty.is_empty());
    assert!(!dir.path().join("baselines").exists());

    for name in ["c.txt", "a.txt", "e.txt", "b.txt", "d.txt"] {
        let base = BaselineRecord {
            pair_key: "pair-page".into(),
            nfc_path: RelPath::parse(name).unwrap(),
            kind: EntryKind::File,
            size: 42,
            src_mtime_ns: 100,
            dst_mtime_ns: 100,
            src_node_id: None,
            dst_node_id: None,
            dst_etag: None,
            hash_kind: None,
            hash_hex: None,
            updated_at: 1,
        };
        actor
            .commit_verified_transfer(None, Some(&base), "j-page", 42)
            .await
            .unwrap();
    }
    actor.flush().await.unwrap();

    let mut after: Option<String> = None;
    let mut names = Vec::new();
    loop {
        let page = actor
            .next_baseline_page("pair-page", after.as_deref(), 2)
            .await
            .unwrap();
        if page.is_empty() {
            break;
        }
        after = Some(page.last().unwrap().nfc_path.as_str().to_string());
        names.extend(page.into_iter().map(|r| r.nfc_path.as_str().to_string()));
    }
    assert_eq!(names, vec!["a.txt", "b.txt", "c.txt", "d.txt", "e.txt"]);
    actor.shutdown().await.unwrap();
}

#[test]
fn filter_options_serde_omits_inline_files_from_blob() {
    use rship_core::filter::FilterOptions;
    let opts = FilterOptions {
        files_from: Some((0..5_000).map(|i| format!("dir/file_{i:05}.bin")).collect()),
        files_from_path: Some("/var/tmp/manifest.txt".into()),
        ..Default::default()
    };
    let encoded = serde_json::to_string(&opts).unwrap();
    assert!(
        encoded.len() < 300,
        "FilterOptions JSON must omit inline files_from list (got {} bytes)",
        encoded.len()
    );
    let decoded: FilterOptions = serde_json::from_str(&encoded).unwrap();
    assert!(decoded.files_from.is_none());
    assert_eq!(
        decoded.files_from_path.as_deref(),
        Some("/var/tmp/manifest.txt")
    );
}

#[tokio::test]
async fn legacy_journal_db_without_bisync_state_upgrades_automatically() {
    let dir = TempDir::new().unwrap();
    let journal_path = dir.path().join("journal.db");
    {
        // Simulate a real pre-upgrade unversioned v0.1.0 `journal.db` (`user_version = 0`)
        // containing `jobs`, `operations`, `operation_parts`, and all indexes, but missing
        // the newly added `bisync_state`.
        let conn = Connection::open(&journal_path).unwrap();
        crate::schema::configure_journal_db(&conn).unwrap();
        conn.execute_batch("DROP TABLE bisync_state; PRAGMA user_version = 0;")
            .unwrap();
    }
    let actor = StateActor::open(dir.path()).unwrap();
    assert!(
        actor
            .get_bisync_state("legacy-pair")
            .await
            .unwrap()
            .is_none()
    );
    actor
        .upsert_bisync_state(&rship_core::state::BisyncPairState {
            pair_key: "legacy-pair".into(),
            filter_hash: "abc".into(),
            last_a_files: 3,
            last_b_files: 3,
            updated_at: 42,
        })
        .await
        .unwrap();
    let loaded = actor
        .get_bisync_state("legacy-pair")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.last_a_files, 3);
    actor.shutdown().await.unwrap();
}

#[test]
fn d11_state_actor_refuses_newer_journal_schema_version() {
    let dir = TempDir::new().unwrap();
    let journal_path = dir.path().join("journal.db");
    {
        let conn = Connection::open(&journal_path).unwrap();
        crate::schema::configure_journal_db(&conn).unwrap();
        conn.execute_batch("PRAGMA user_version = 999;").unwrap();
    }
    let err = match StateActor::open(dir.path()) {
        Ok(_) => panic!("StateActor::open must refuse journal.db with user_version = 999"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), rship_core::ErrorKind::StateStore);
    assert!(err.message().contains("999"));
}

#[tokio::test]
async fn d7_journal_db_uses_synchronous_full() {
    let dir = TempDir::new().unwrap();

    // Direct schema configuration sets `PRAGMA synchronous = FULL` (2).
    {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("PRAGMA synchronous = OFF;").unwrap();
        crate::schema::configure_journal_db(&conn).unwrap();
        let sync_mode: i64 = conn
            .query_row("PRAGMA synchronous;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            sync_mode, 2,
            "journal.db must use PRAGMA synchronous = FULL (2)"
        );
    }

    // Opening `StateActor` configures its live `journal.db` connection with `FULL` (2).
    let actor = StateActor::open(dir.path()).unwrap();
    assert_eq!(
        actor.journal_synchronous_mode().await.unwrap(),
        2,
        "StateActor journal.db connection must run with PRAGMA synchronous = FULL (2)"
    );
    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn d7_flush_truncates_journal_wal() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let job = JobRecord {
        job_id: "flush-job".into(),
        mode: JobMode::Copy,
        src_spec: "a".into(),
        dst_spec: "b".into(),
        status: JobStatus::Running,
        files_total: 1,
        files_done: 0,
        bytes_total: 128,
        bytes_done: 0,
        created_at: 1,
        updated_at: 1,
        options_json: None,
        resume_cursor: None,
    };
    actor.upsert_job(&job).await.unwrap();
    let base = BaselineRecord {
        pair_key: "flush-pair".into(),
        nfc_path: RelPath::parse("doc.txt").unwrap(),
        kind: EntryKind::File,
        src_node_id: None,
        dst_node_id: None,
        size: 128,
        src_mtime_ns: 10,
        dst_mtime_ns: 10,
        dst_etag: None,
        hash_kind: None,
        hash_hex: None,
        updated_at: 2,
    };
    actor
        .commit_verified_transfer(None, Some(&base), "flush-job", 128)
        .await
        .unwrap();

    let wal_path = dir.path().join("journal.db-wal");
    let baseline_wal_path = dir.path().join("baselines").join("flush-pair.db-wal");
    let wal_size_before = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert!(
        wal_size_before > 0,
        "expected non-empty journal.db-wal before flush (got {wal_size_before})"
    );
    let baseline_wal_before = std::fs::metadata(&baseline_wal_path)
        .map(|m| m.len())
        .unwrap_or(0);
    assert!(
        baseline_wal_before > 0,
        "expected non-empty baseline -wal before flush (got {baseline_wal_before})"
    );

    actor.flush().await.unwrap();

    let wal_size_after = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        wal_size_after, 0,
        "expected journal.db-wal to be truncated to 0 bytes after flush (got {wal_size_after})"
    );
    let baseline_wal_after = std::fs::metadata(&baseline_wal_path)
        .map(|m| m.len())
        .unwrap_or(0);
    assert_eq!(
        baseline_wal_after, 0,
        "expected baseline -wal to be truncated to 0 bytes after flush (got {baseline_wal_after})"
    );
    actor.shutdown().await.unwrap();
}

#[test]
fn d13_remove_sqlite_files_deletes_wal_and_shm_before_main_db() {
    let dir = TempDir::new().unwrap();

    // 1. If removing `-wal` fails (simulated by a non-empty directory), the main `.db` MUST still exist.
    {
        let db_path = dir.path().join("blocked_wal.db");
        let wal_path = dir.path().join("blocked_wal.db-wal");
        let shm_path = dir.path().join("blocked_wal.db-shm");
        std::fs::write(&db_path, b"main-db").unwrap();
        std::fs::write(&shm_path, b"shm").unwrap();
        std::fs::create_dir(&wal_path).unwrap();
        std::fs::write(wal_path.join("blocker"), b"x").unwrap();

        let res = remove_sqlite_files(&db_path);
        assert!(res.is_err(), "removing directory as -wal file must fail");
        assert!(
            db_path.exists(),
            "main .db must NOT be deleted before -wal is removed"
        );
    }

    // 2. If removing `-shm` fails, `-wal` was removed first and main `.db` MUST still exist.
    {
        let db_path = dir.path().join("blocked_shm.db");
        let wal_path = dir.path().join("blocked_shm.db-wal");
        let shm_path = dir.path().join("blocked_shm.db-shm");
        std::fs::write(&db_path, b"main-db").unwrap();
        std::fs::write(&wal_path, b"wal").unwrap();
        std::fs::create_dir(&shm_path).unwrap();
        std::fs::write(shm_path.join("blocker"), b"x").unwrap();

        let res = remove_sqlite_files(&db_path);
        assert!(res.is_err(), "removing directory as -shm file must fail");
        assert!(!wal_path.exists(), "-wal should be deleted before -shm");
        assert!(
            db_path.exists(),
            "main .db must NOT be deleted before -shm is removed"
        );
    }

    // 3. Normal case: deletes `-wal`, `-shm`, and main `.db` cleanly, and is idempotent.
    {
        let db_path = dir.path().join("clean.db");
        let wal_path = dir.path().join("clean.db-wal");
        let shm_path = dir.path().join("clean.db-shm");
        std::fs::write(&db_path, b"main-db").unwrap();
        std::fs::write(&wal_path, b"wal").unwrap();
        std::fs::write(&shm_path, b"shm").unwrap();

        remove_sqlite_files(&db_path).unwrap();
        assert!(!wal_path.exists());
        assert!(!shm_path.exists());
        assert!(!db_path.exists());

        // Calling again when already deleted succeeds cleanly.
        remove_sqlite_files(&db_path).unwrap();
    }
}

#[tokio::test]
async fn phase3_shadow_generation_mvcc_cas_isolation_and_chunked_prune() {
    use rship_core::state::DeltaCommitOutcome;

    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();

    // 1. Single-DeltaScope shard isolation: same (remote, principal, corpus) with different
    //    `root_id` or `view_flags` MUST create independent shard DB files!
    let scope_a = DeltaScope::new("gd-shared", "alice@example.com", "drive-1", "folder_a");
    let scope_b = DeltaScope::new("gd-shared", "alice@example.com", "drive-1", "folder_b");
    let scope_swm = DeltaScope::new("gd-shared", "alice@example.com", "drive-1", "folder_a")
        .with_view_flags("shared_with_me");

    let mk_node = |id: &str, parent: &str, name: &str, kind: EntryKind| DeltaNodeRecord {
        file_id: id.into(),
        parent_id: Some(parent.into()),
        raw_name: name.into(),
        nfc_name: name.into(),
        kind,
        size: if kind == EntryKind::Directory { 0 } else { 42 },
        mtime_ns: 1_700_000_000_000_000_000,
        md5: None,
        trashed: false,
        generation: 0,
        updated_at: 100,
    };

    // Bootstrap gen 1 for scope_a (with > 5000 nodes to exercise chunked 5000-row prune!)
    let s1 = actor.begin_bootstrap(&scope_a, 100).await.unwrap();
    assert_eq!(s1.generation, 1);
    assert_eq!(s1.expected_active_generation, 0);
    assert_eq!(s1.expected_token, None);

    let mut batch_nodes: Vec<DeltaNodeRecord> = (0..5_200)
        .map(|i| {
            mk_node(
                &format!("a_f_{i:05}"),
                "folder_a",
                &format!("f_{i:05}.bin"),
                EntryKind::File,
            )
        })
        .collect();
    // Duplicate directory row in same chunk verifies INSERT OR IGNORE deduplication!
    batch_nodes.push(mk_node("a_dir_1", "folder_a", "sub", EntryKind::Directory));
    batch_nodes.push(mk_node("a_dir_1", "folder_a", "sub", EntryKind::Directory));
    let chunk_res = actor
        .write_bootstrap_chunk(&scope_a, s1.generation, batch_nodes)
        .await
        .unwrap();
    assert_eq!(chunk_res.inserted, 5_201);
    assert_eq!(chunk_res.new_dir_ids, vec!["a_dir_1".to_string()]);

    // Before commit, active readers see 0 nodes (staging isolation!).
    assert!(actor.list_all_nodes(&scope_a).await.unwrap().is_empty());

    assert_eq!(
        actor
            .commit_bootstrap(&scope_a, &s1, Some("tok-1".into()), 101)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );
    assert_eq!(actor.list_all_nodes(&scope_a).await.unwrap().len(), 5_201);

    // Seed scope_b and scope_swm so all 3 scopes have independent shard DBs on disk.
    for (sc, fid, tok) in [
        (&scope_b, "b_file", "tok-b1"),
        (&scope_swm, "swm_file", "tok-s1"),
    ] {
        let sess = actor.begin_bootstrap(sc, 100).await.unwrap();
        actor
            .write_bootstrap_chunk(
                sc,
                sess.generation,
                vec![mk_node(fid, &sc.root_id, "x.txt", EntryKind::File)],
            )
            .await
            .unwrap();
        assert_eq!(
            actor
                .commit_bootstrap(sc, &sess, Some(tok.into()), 101)
                .await
                .unwrap(),
            DeltaCommitOutcome::Applied
        );
    }
    let shard_count = std::fs::read_dir(dir.path().join("inventory"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("db"))
        .count();
    assert_eq!(
        shard_count, 3,
        "distinct root_id and view_flags on same corpus MUST map to 3 independent shards"
    );

    // 2. Shadow Generation crash/abort + monotonic `last_allocated_gen` + CAS rejection:
    let s2 = actor.begin_bootstrap(&scope_a, 102).await.unwrap();
    assert_eq!(s2.generation, 2);
    actor
        .write_bootstrap_chunk(
            &scope_a,
            s2.generation,
            vec![mk_node(
                "staging_only",
                "folder_a",
                "tmp.txt",
                EntryKind::File,
            )],
        )
        .await
        .unwrap();
    // Active snapshot is completely untouched while gen 2 is staged or aborted!
    assert!(
        actor
            .get_node(&scope_a, "staging_only")
            .await
            .unwrap()
            .is_none()
    );
    actor
        .abort_bootstrap(&scope_a, s2.generation)
        .await
        .unwrap();
    assert_eq!(actor.list_all_nodes(&scope_a).await.unwrap().len(), 5_201);

    // Next bootstrap MUST get gen 3 (monotonic `last_allocated_gen`, never reuses aborted gen 2!).
    let s3 = actor.begin_bootstrap(&scope_a, 103).await.unwrap();
    assert_eq!(s3.generation, 3);
    assert_eq!(s3.expected_token.as_deref(), Some("tok-1"));
    actor
        .write_bootstrap_chunk(
            &scope_a,
            s3.generation,
            vec![mk_node(
                "raced_gen3",
                "folder_a",
                "raced.txt",
                EntryKind::File,
            )],
        )
        .await
        .unwrap();

    // Concurrent incremental writer advances token from `tok-1` -> `tok-2` before s3 commits.
    let cas_ok = actor
        .apply_change_batch_cas(
            &scope_a,
            DeltaChangeBatch {
                expected_token: Some("tok-1".into()),
                upserts: vec![mk_node("delta_new", "folder_a", "d.txt", EntryKind::File)],
                remove_file_ids: vec![],
                evict_subtree_root_ids: vec![],
                new_start_page_token: Some("tok-2".into()),
                updated_at: 104,
            },
        )
        .await
        .unwrap();
    assert_eq!(cas_ok, DeltaCommitOutcome::Applied);

    // Stale incremental writer with `expected_token = tok-1` MUST be rejected without rewinding!
    let cas_stale = actor
        .apply_change_batch_cas(
            &scope_a,
            DeltaChangeBatch {
                expected_token: Some("tok-1".into()),
                upserts: vec![mk_node(
                    "should_not_exist",
                    "folder_a",
                    "bad.txt",
                    EntryKind::File,
                )],
                remove_file_ids: vec![],
                evict_subtree_root_ids: vec![],
                new_start_page_token: Some("tok-rewind".into()),
                updated_at: 105,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        cas_stale,
        DeltaCommitOutcome::StaleToken {
            current_token: Some("tok-2".into())
        }
    );
    assert!(
        actor
            .get_node(&scope_a, "should_not_exist")
            .await
            .unwrap()
            .is_none()
    );

    // s3's bootstrap commit MUST ALSO see StaleToken and discard gen 3!
    let s3_commit = actor
        .commit_bootstrap(&scope_a, &s3, Some("tok-from-s3".into()), 106)
        .await
        .unwrap();
    assert_eq!(
        s3_commit,
        DeltaCommitOutcome::StaleToken {
            current_token: Some("tok-2".into())
        }
    );
    assert_eq!(
        actor.get_change_token(&scope_a).await.unwrap().as_deref(),
        Some("tok-2")
    );
    assert!(
        actor
            .get_node(&scope_a, "raced_gen3")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        actor
            .get_node(&scope_a, "delta_new")
            .await
            .unwrap()
            .is_some()
    );

    // 3. Overflow cooldown invalidates stale active snapshot + token while keeping monotonic
    //    `last_allocated_gen`; pinned generation reads detect invalidation (`None`); successful
    //    gen 4 commit clears overflowed_at + chunked prune > 5000 rows!
    assert_eq!(
        actor.get_active_generation(&scope_a).await.unwrap(),
        Some(1)
    );
    assert!(
        actor
            .list_children_at_generation(&scope_a, 1, "folder_a")
            .await
            .unwrap()
            .is_some()
    );

    actor
        .mark_overflowed(&scope_a, 1_700_000_500)
        .await
        .unwrap();
    assert_eq!(
        actor.get_overflowed_at(&scope_a).await.unwrap(),
        Some(1_700_000_500)
    );
    assert_eq!(
        actor.get_active_generation(&scope_a).await.unwrap(),
        None,
        "mark_overflowed must atomically deactivate stale active_generation"
    );
    assert_eq!(
        actor.get_change_token(&scope_a).await.unwrap(),
        None,
        "mark_overflowed must atomically clear stale token"
    );
    assert_eq!(
        actor
            .list_children_at_generation(&scope_a, 1, "folder_a")
            .await
            .unwrap(),
        None,
        "pinned generation read must return None once active_generation is invalidated"
    );

    let s4 = actor.begin_bootstrap(&scope_a, 107).await.unwrap();
    assert_eq!(s4.generation, 4);
    assert_eq!(s4.expected_active_generation, 0);
    assert_eq!(s4.expected_token, None);
    let mut v4_node = mk_node("fresh_v4", "folder_a", "caf\u{00e9}.txt", EntryKind::File);
    v4_node.raw_name = "cafe\u{0301}.txt".into();
    actor
        .write_bootstrap_chunk(&scope_a, s4.generation, vec![v4_node])
        .await
        .unwrap();
    assert_eq!(
        actor
            .commit_bootstrap(&scope_a, &s4, Some("tok-4".into()), 108)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );
    assert_eq!(
        actor.get_overflowed_at(&scope_a).await.unwrap(),
        None,
        "successful commit_bootstrap must clear overflowed_at"
    );
    let found_nfd = actor
        .find_children_by_name(&scope_a, "folder_a", "cafe\u{0301}.txt")
        .await
        .unwrap();
    assert_eq!(found_nfd.len(), 1);
    assert_eq!(found_nfd[0].file_id, "fresh_v4");
    let found_nfc = actor
        .find_children_by_name(&scope_a, "folder_a", "caf\u{00e9}.txt")
        .await
        .unwrap();
    assert_eq!(found_nfc.len(), 1);
    assert_eq!(found_nfc[0].file_id, "fresh_v4");

    let pruned = actor.prune_inactive_generations(&scope_a).await.unwrap();
    assert_eq!(
        pruned, 5_202,
        "chunked prune must reclaim all 5202 rows from inactive generation 1"
    );
    let after_a = actor.list_all_nodes(&scope_a).await.unwrap();
    assert_eq!(after_a.len(), 1);
    assert_eq!(after_a[0].file_id, "fresh_v4");

    // Scope B and Scope SWM MUST remain completely untouched!
    assert_eq!(actor.list_all_nodes(&scope_b).await.unwrap().len(), 1);
    assert_eq!(actor.list_all_nodes(&scope_swm).await.unwrap().len(), 1);

    // 4. Clearing scope_a deactivates snapshot atomically, preserves monotonic `last_allocated_gen`,
    //    and leaves a bare v2 scope_meta row (token=NULL, overflowed_at=NULL, 0 nodes)
    //    which `prune_inventories` MUST treat as empty and reclaim!
    actor.clear_inventory(&scope_a).await.unwrap();
    assert_eq!(
        actor
            .list_children_at_generation(&scope_a, 4, "folder_a")
            .await
            .unwrap(),
        None
    );
    let s5 = actor.begin_bootstrap(&scope_a, 109).await.unwrap();
    assert_eq!(
        s5.generation, 5,
        "clear_inventory must preserve monotonic last_allocated_gen"
    );
    actor
        .abort_bootstrap(&scope_a, s5.generation)
        .await
        .unwrap();
    let keep_remotes: std::collections::HashSet<String> =
        ["gd-shared".to_string()].into_iter().collect();
    let rep = actor
        .prune_inventories(
            Some(keep_remotes),
            None,
            std::time::Duration::ZERO,
            false,
            200,
        )
        .await
        .unwrap();
    assert_eq!(
        rep.removed_empty, 1,
        "cleared v2 shard with bare scope_meta row must be reclaimed as empty"
    );
    assert_eq!(actor.list_all_nodes(&scope_b).await.unwrap().len(), 1);
    assert_eq!(actor.list_all_nodes(&scope_swm).await.unwrap().len(), 1);

    actor.shutdown().await.unwrap();
}
