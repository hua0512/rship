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
                validated_at: None,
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
                validated_at: None,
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

/// A folder moved out of a directory that is evicted in the same batch keeps its
/// unchanged descendants: evictions walk the parent pointers the batch establishes.
#[tokio::test]
async fn state_actor_eviction_spares_nodes_reparented_in_the_same_batch() {
    let actor = StateActor::open_in_memory().unwrap();
    let scope = DeltaScope::new("gd", "user@example.com", "root", "root");
    let node = |id: &str, parent: &str, kind: EntryKind| DeltaNodeRecord {
        file_id: id.into(),
        parent_id: Some(parent.into()),
        raw_name: id.into(),
        nfc_name: id.into(),
        kind,
        size: 0,
        mtime_ns: 100,
        md5: None,
        trashed: false,
        generation: 1,
        updated_at: 10,
    };
    // root/A/B/{C/deep.bin, leaf.txt} and root/T.
    actor
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                upserts: vec![
                    node("A", "root", EntryKind::Directory),
                    node("T", "root", EntryKind::Directory),
                    node("B", "A", EntryKind::Directory),
                    node("C", "B", EntryKind::Directory),
                    node("deep", "C", EntryKind::File),
                    node("leaf", "B", EntryKind::File),
                ],
                new_start_page_token: Some("tok-1".into()),
                updated_at: 10,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // B moved from A to T, then A trashed: one catch-up batch.
    actor
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                expected_token: Some("tok-1".into()),
                upserts: vec![node("B", "T", EntryKind::Directory)],
                evict_subtree_root_ids: vec!["A".into()],
                new_start_page_token: Some("tok-2".into()),
                updated_at: 11,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    let mut ids: Vec<String> = actor
        .list_all_nodes(&scope)
        .await
        .unwrap()
        .into_iter()
        .map(|n| n.file_id)
        .collect();
    ids.sort();
    assert_eq!(ids, vec!["B", "C", "T", "deep", "leaf"]);
    let b = actor.get_node(&scope, "B").await.unwrap().unwrap();
    assert_eq!(b.parent_id.as_deref(), Some("T"));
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
    let BootstrapBegin::Started(s1) = actor
        .begin_bootstrap(&scope_a, 100, "test-owner")
        .await
        .unwrap()
    else {
        panic!("fresh scope must start bootstrap");
    };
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
        .write_bootstrap_chunk(&scope_a, s1.generation, batch_nodes, 100)
        .await
        .unwrap();
    assert!(chunk_res.lease_held);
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
        let BootstrapBegin::Started(sess) =
            actor.begin_bootstrap(sc, 100, "test-owner").await.unwrap()
        else {
            panic!("fresh scope must start bootstrap");
        };
        let chunk = actor
            .write_bootstrap_chunk(
                sc,
                sess.generation,
                vec![mk_node(fid, &sc.root_id, "x.txt", EntryKind::File)],
                100,
            )
            .await
            .unwrap();
        assert!(chunk.lease_held);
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
    let BootstrapBegin::Started(s2) = actor
        .begin_bootstrap(&scope_a, 102, "test-owner")
        .await
        .unwrap()
    else {
        panic!("released lease must start gen 2");
    };
    assert_eq!(s2.generation, 2);
    let c2 = actor
        .write_bootstrap_chunk(
            &scope_a,
            s2.generation,
            vec![mk_node(
                "staging_only",
                "folder_a",
                "tmp.txt",
                EntryKind::File,
            )],
            102,
        )
        .await
        .unwrap();
    assert!(c2.lease_held);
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
    let BootstrapBegin::Started(s3) = actor
        .begin_bootstrap(&scope_a, 103, "test-owner")
        .await
        .unwrap()
    else {
        panic!("aborted lease must start gen 3");
    };
    assert_eq!(s3.generation, 3);
    assert_eq!(s3.expected_token.as_deref(), Some("tok-1"));
    let c3 = actor
        .write_bootstrap_chunk(
            &scope_a,
            s3.generation,
            vec![mk_node(
                "raced_gen3",
                "folder_a",
                "raced.txt",
                EntryKind::File,
            )],
            103,
        )
        .await
        .unwrap();
    assert!(c3.lease_held);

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
                validated_at: None,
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
                validated_at: None,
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

    let BootstrapBegin::Started(s4) = actor
        .begin_bootstrap(&scope_a, 107, "test-owner")
        .await
        .unwrap()
    else {
        panic!("after s3 cas miss, lease must be free for gen 4");
    };
    assert_eq!(s4.generation, 4);
    assert_eq!(s4.expected_active_generation, 0);
    assert_eq!(s4.expected_token, None);
    let mut v4_node = mk_node("fresh_v4", "folder_a", "caf\u{00e9}.txt", EntryKind::File);
    v4_node.raw_name = "cafe\u{0301}.txt".into();
    let c4 = actor
        .write_bootstrap_chunk(&scope_a, s4.generation, vec![v4_node], 107)
        .await
        .unwrap();
    assert!(c4.lease_held);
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

    let pruned = actor
        .prune_inactive_generations(&scope_a, 108)
        .await
        .unwrap();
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
    //    and leaves a bare v3 scope_meta row (token=NULL, overflowed_at=NULL, no lease, 0 nodes)
    //    which `prune_inventories` MUST treat as empty and reclaim!
    actor.clear_inventory(&scope_a).await.unwrap();
    assert_eq!(
        actor
            .list_children_at_generation(&scope_a, 4, "folder_a")
            .await
            .unwrap(),
        None
    );
    let BootstrapBegin::Started(s5) = actor
        .begin_bootstrap(&scope_a, 109, "test-owner")
        .await
        .unwrap()
    else {
        panic!("lease must be free for gen 5");
    };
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
        "cleared v3 shard with bare scope_meta row must be reclaimed as empty"
    );
    assert_eq!(actor.list_all_nodes(&scope_b).await.unwrap().len(), 1);
    assert_eq!(actor.list_all_nodes(&scope_swm).await.unwrap().len(), 1);

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_bootstrap_lease_contention_takeover_and_heartbeat() {
    use rship_core::state::BOOTSTRAP_LEASE_TTL_SECS;

    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let scope = DeltaScope::new("gd-lease", "alice@example.com", "root", "root");

    let mk_node = |id: &str, name: &str| DeltaNodeRecord {
        file_id: id.into(),
        parent_id: Some("root".into()),
        raw_name: name.into(),
        nfc_name: name.into(),
        kind: EntryKind::File,
        size: 10,
        mtime_ns: 1,
        md5: None,
        trashed: false,
        generation: 0,
        updated_at: 1_000,
    };

    // 1. Owner A acquires bootstrap lease at t=1000.
    let BootstrapBegin::Started(s1) = actor
        .begin_bootstrap(&scope, 1_000, "hostA:10:aaa")
        .await
        .unwrap()
    else {
        panic!("initial begin_bootstrap must succeed");
    };
    assert_eq!(s1.generation, 1);

    // 2. While lease is live (including exact boundary now == heartbeat + TTL), Owner B sees Busy.
    assert_eq!(
        actor
            .begin_bootstrap(&scope, 1_050, "hostB:20:bbb")
            .await
            .unwrap(),
        BootstrapBegin::Busy {
            lease_generation: 1,
            lease_owner: Some("hostA:10:aaa".into()),
            heartbeat_at: 1_000,
        }
    );
    assert_eq!(
        actor
            .begin_bootstrap(&scope, 1_000 + BOOTSTRAP_LEASE_TTL_SECS, "hostB:20:bbb")
            .await
            .unwrap(),
        BootstrapBegin::Busy {
            lease_generation: 1,
            lease_owner: Some("hostA:10:aaa".into()),
            heartbeat_at: 1_000,
        }
    );

    // 3. Owner A refreshes heartbeat at t=1060 -> extends live window to 1060 + 120 = 1180.
    assert!(
        actor
            .heartbeat_bootstrap(&scope, s1.generation, 1_060)
            .await
            .unwrap()
    );
    assert_eq!(
        actor
            .begin_bootstrap(&scope, 1_060 + BOOTSTRAP_LEASE_TTL_SECS, "hostB:20:bbb")
            .await
            .unwrap(),
        BootstrapBegin::Busy {
            lease_generation: 1,
            lease_owner: Some("hostA:10:aaa".into()),
            heartbeat_at: 1_060,
        }
    );

    // 4. Once expired (heartbeat + 121), Owner B takes over cleanly with generation 2!
    let takeover_ts = 1_060 + BOOTSTRAP_LEASE_TTL_SECS + 1;
    let BootstrapBegin::Started(s2) = actor
        .begin_bootstrap(&scope, takeover_ts, "hostB:20:bbb")
        .await
        .unwrap()
    else {
        panic!("expired lease must allow takeover");
    };
    assert_eq!(s2.generation, 2);

    // 5. Old owner A's heartbeat returns false, chunk write reports lease_held=false, commit fails.
    assert!(
        !actor
            .heartbeat_bootstrap(&scope, s1.generation, takeover_ts + 1)
            .await
            .unwrap()
    );
    let lost_chunk = actor
        .write_bootstrap_chunk(
            &scope,
            s1.generation,
            vec![mk_node("stale_a", "a.txt")],
            takeover_ts + 1,
        )
        .await
        .unwrap();
    assert!(
        !lost_chunk.lease_held,
        "taken-over owner's write_bootstrap_chunk must report lease_held = false"
    );
    assert_eq!(lost_chunk.inserted, 0);

    let lost_commit = actor
        .commit_bootstrap(&scope, &s1, Some("tok-a".into()), takeover_ts + 2)
        .await
        .unwrap();
    assert!(
        matches!(lost_commit, DeltaCommitOutcome::StaleToken { .. }),
        "taken-over owner's commit_bootstrap must fail with StaleToken, got {lost_commit:?}"
    );

    // 6. Owner B still holds its lease, writes its chunk, and commits cleanly.
    let b_chunk = actor
        .write_bootstrap_chunk(
            &scope,
            s2.generation,
            vec![mk_node("live_b", "b.txt")],
            takeover_ts + 3,
        )
        .await
        .unwrap();
    assert!(b_chunk.lease_held);
    assert_eq!(b_chunk.inserted, 1);
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s2, Some("tok-b".into()), takeover_ts + 4)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );
    let nodes = actor.list_all_nodes(&scope).await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].file_id, "live_b");

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_prune_and_clear_keep_live_leased_generation_and_reclaim_expired() {
    use rship_core::state::BOOTSTRAP_LEASE_TTL_SECS;

    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let scope = DeltaScope::new("gd-prune-lease", "alice@example.com", "root", "root");

    let mk_node = |id: &str, name: &str| DeltaNodeRecord {
        file_id: id.into(),
        parent_id: Some("root".into()),
        raw_name: name.into(),
        nfc_name: name.into(),
        kind: EntryKind::File,
        size: 7,
        mtime_ns: 1,
        md5: None,
        trashed: false,
        generation: 0,
        updated_at: 100,
    };

    // Commit gen 1, then gen 2 (leaving gen 1 as inactive garbage).
    let BootstrapBegin::Started(s1) = actor.begin_bootstrap(&scope, 100, "o1").await.unwrap()
    else {
        panic!("start gen 1");
    };
    actor
        .write_bootstrap_chunk(&scope, s1.generation, vec![mk_node("g1", "1.txt")], 100)
        .await
        .unwrap();
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s1, Some("tok-1".into()), 101)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );

    let BootstrapBegin::Started(s2) = actor.begin_bootstrap(&scope, 102, "o2").await.unwrap()
    else {
        panic!("start gen 2");
    };
    actor
        .write_bootstrap_chunk(&scope, s2.generation, vec![mk_node("g2", "2.txt")], 102)
        .await
        .unwrap();
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s2, Some("tok-2".into()), 103)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );

    // Start gen 3 at t=200 and stage rows while lease is live.
    let BootstrapBegin::Started(s3) = actor.begin_bootstrap(&scope, 200, "o3").await.unwrap()
    else {
        panic!("start gen 3");
    };
    actor
        .write_bootstrap_chunk(
            &scope,
            s3.generation,
            vec![mk_node("g3_a", "3a.txt"), mk_node("g3_b", "3b.txt")],
            200,
        )
        .await
        .unwrap();

    // Prune at t=250 (within TTL of gen 3): MUST delete gen 1 (1 row) and KEEP gen 2 + gen 3!
    let pruned_live = actor.prune_inactive_generations(&scope, 250).await.unwrap();
    assert_eq!(
        pruned_live, 1,
        "prune must reclaim dead gen 1 while preserving active gen 2 and live leased gen 3"
    );

    // Verify gen 3 rows survived by committing gen 3 and reading active nodes!
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s3, Some("tok-3".into()), 251)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );
    let active_after_s3 = actor.list_all_nodes(&scope).await.unwrap();
    assert_eq!(
        active_after_s3.len(),
        2,
        "live leased gen 3 rows must survive concurrent prune_inactive_generations"
    );

    // Start gen 4 at t=500, stage 2 rows, and simulate a crash (never commit/abort).
    let BootstrapBegin::Started(s4) = actor.begin_bootstrap(&scope, 500, "o4").await.unwrap()
    else {
        panic!("start gen 4");
    };
    actor
        .write_bootstrap_chunk(
            &scope,
            s4.generation,
            vec![mk_node("g4_a", "4a.txt"), mk_node("g4_b", "4b.txt")],
            500,
        )
        .await
        .unwrap();

    // `clear_inventory` while gen 4 holds lease must deactivate active snapshot WITHOUT deleting gen 4!
    actor.clear_inventory(&scope).await.unwrap();
    assert!(actor.list_all_nodes(&scope).await.unwrap().is_empty());

    // While gen 4 is still live (t=550), prune deletes 0 rows (gen 2 was deleted by clear, gen 4 is live).
    assert_eq!(
        actor.prune_inactive_generations(&scope, 550).await.unwrap(),
        0,
        "gen 4 must remain protected by live lease even after clear_inventory"
    );

    // Once gen 4's lease expires (t = 500 + 121), prune reclaims gen 4's 2 staging rows!
    let pruned_expired = actor
        .prune_inactive_generations(&scope, 500 + BOOTSTRAP_LEASE_TTL_SECS + 1)
        .await
        .unwrap();
    assert_eq!(
        pruned_expired, 2,
        "expired lease generation rows must be reclaimed by prune_inactive_generations"
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_maintenance_preserves_live_lease_shard_and_reclaims_expired_empty_shard() {
    use crate::maintenance::prune_inventory_dir_standalone;
    use rship_core::state::BOOTSTRAP_LEASE_TTL_SECS;

    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let scope = DeltaScope::new("gd-maint-lease", "alice@example.com", "root", "root");

    // Acquire a bootstrap lease at t=1000 with 0 delta_nodes rows and no token/overflow.
    let BootstrapBegin::Started(_sess) = actor
        .begin_bootstrap(&scope, 1_000, "host:1:lease")
        .await
        .unwrap()
    else {
        panic!("fresh shard must acquire lease");
    };
    actor.flush().await.unwrap();

    // Dry-run while live (t=1050) must NOT classify shard as empty.
    let dry_live = actor
        .prune_inventories(None, None, Duration::ZERO, true, 1_050)
        .await
        .unwrap();
    assert_eq!(dry_live.scanned, 1);
    assert_eq!(
        dry_live.removed_empty, 0,
        "shard holding a live bootstrap lease is NOT empty even with 0 rows"
    );

    // Shut down the actor so no WAL handle causes `skipped_busy`, then run standalone prune:
    // - At t=1050 (lease live): MUST keep shard (removed_empty == 0, skipped_busy == 0).
    // - At t=1121 (lease expired): MUST reclaim shard as empty (removed_empty == 1).
    actor.shutdown().await.unwrap();

    let live_rep =
        prune_inventory_dir_standalone(dir.path(), None, None, Duration::ZERO, false, 1_050)
            .unwrap();
    assert_eq!(live_rep.scanned, 1);
    assert_eq!(live_rep.removed_empty, 0);
    assert_eq!(live_rep.skipped_busy, 0);

    let expired_rep = prune_inventory_dir_standalone(
        dir.path(),
        None,
        None,
        Duration::ZERO,
        false,
        1_000 + BOOTSTRAP_LEASE_TTL_SECS + 1,
    )
    .unwrap();
    assert_eq!(expired_rep.scanned, 1);
    assert_eq!(
        expired_rep.removed_empty, 1,
        "empty shard whose lease has expired must be reclaimed by maintenance"
    );
}

#[tokio::test]
async fn phase1_validated_at_updated_by_commit_and_batch_not_by_cas_miss() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let scope = DeltaScope::new("gd-val", "alice@example.com", "root", "root");

    assert_eq!(actor.get_validation_state(&scope).await.unwrap(), None);

    // 1. commit_bootstrap sets validated_at = now.
    let BootstrapBegin::Started(s1) = actor.begin_bootstrap(&scope, 500, "o1").await.unwrap()
    else {
        panic!("start gen 1");
    };
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s1, Some("tok-1".into()), 510)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );
    assert_eq!(
        actor.get_validation_state(&scope).await.unwrap(),
        Some(ValidationState {
            token: Some("tok-1".into()),
            validated_at: Some(510),
            active_generation: Some(1),
            overflowed_at: None,
        })
    );

    // 2. Empty batch with validated_at = Some(600) updates validated_at in the same tx.
    assert_eq!(
        actor
            .apply_change_batch_cas(
                &scope,
                DeltaChangeBatch {
                    expected_token: Some("tok-1".into()),
                    upserts: vec![],
                    remove_file_ids: vec![],
                    evict_subtree_root_ids: vec![],
                    new_start_page_token: Some("tok-1".into()),
                    validated_at: Some(600),
                    updated_at: 600,
                },
            )
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );
    assert_eq!(
        actor.get_validation_state(&scope).await.unwrap(),
        Some(ValidationState {
            token: Some("tok-1".into()),
            validated_at: Some(600),
            active_generation: Some(1),
            overflowed_at: None,
        })
    );

    // 3. Stale batch CAS miss MUST NOT change validated_at!
    assert_eq!(
        actor
            .apply_change_batch_cas(
                &scope,
                DeltaChangeBatch {
                    expected_token: Some("tok-stale".into()),
                    upserts: vec![],
                    remove_file_ids: vec![],
                    evict_subtree_root_ids: vec![],
                    new_start_page_token: Some("tok-bad".into()),
                    validated_at: Some(999),
                    updated_at: 999,
                },
            )
            .await
            .unwrap(),
        DeltaCommitOutcome::StaleToken {
            current_token: Some("tok-1".into()),
        }
    );
    assert_eq!(
        actor
            .get_validation_state(&scope)
            .await
            .unwrap()
            .and_then(|v| v.validated_at),
        Some(600),
        "CAS miss on apply_change_batch_cas must not alter validated_at"
    );

    // 4. Stale commit_bootstrap CAS miss MUST NOT change validated_at!
    let BootstrapBegin::Started(s2) = actor.begin_bootstrap(&scope, 610, "o2").await.unwrap()
    else {
        panic!("start gen 2");
    };
    assert_eq!(
        actor
            .apply_change_batch_cas(
                &scope,
                DeltaChangeBatch {
                    expected_token: Some("tok-1".into()),
                    upserts: vec![DeltaNodeRecord {
                        file_id: "f1".into(),
                        parent_id: Some("root".into()),
                        raw_name: "a.txt".into(),
                        nfc_name: "a.txt".into(),
                        kind: EntryKind::File,
                        size: 1,
                        mtime_ns: 1,
                        md5: None,
                        trashed: false,
                        generation: 1,
                        updated_at: 650,
                    }],
                    remove_file_ids: vec![],
                    evict_subtree_root_ids: vec![],
                    new_start_page_token: Some("tok-2".into()),
                    validated_at: Some(650),
                    updated_at: 650,
                },
            )
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s2, Some("tok-from-s2".into()), 700)
            .await
            .unwrap(),
        DeltaCommitOutcome::StaleToken {
            current_token: Some("tok-2".into()),
        }
    );
    assert_eq!(
        actor.get_validation_state(&scope).await.unwrap(),
        Some(ValidationState {
            token: Some("tok-2".into()),
            validated_at: Some(650),
            active_generation: Some(1),
            overflowed_at: None,
        }),
        "CAS miss on commit_bootstrap must preserve existing token and validated_at"
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_v2_inventory_shard_migrates_to_v3_preserving_rows_and_token() {
    let dir = TempDir::new().unwrap();
    let scope = DeltaScope::new("gd-v2-mig", "alice@example.com", "root", "root");
    let shard_key = delta::inventory_shard_key(&scope);
    let inv_dir = dir.path().join("inventory");
    std::fs::create_dir_all(&inv_dir).unwrap();
    let shard_path = inv_dir.join(format!("{shard_key}.db"));

    // Create an authentic v2 shard (without lease_* and validated_at columns).
    {
        let conn = Connection::open(&shard_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE scope_meta (
                 id                 INTEGER PRIMARY KEY CHECK (id = 1),
                 remote_name        TEXT NOT NULL,
                 scope_fingerprint  TEXT NOT NULL,
                 token              TEXT,
                 active_generation  INTEGER NOT NULL DEFAULT 0,
                 last_allocated_gen INTEGER NOT NULL DEFAULT 0,
                 overflowed_at      INTEGER,
                 updated_at         INTEGER NOT NULL
             );
             CREATE TABLE delta_nodes (
                 generation  INTEGER NOT NULL,
                 file_id     TEXT NOT NULL,
                 parent_id   TEXT,
                 nfc_name    TEXT NOT NULL,
                 raw_name    TEXT,
                 flags       INTEGER NOT NULL,
                 size        INTEGER NOT NULL DEFAULT 0,
                 mtime_ns    INTEGER NOT NULL DEFAULT 0,
                 etag        TEXT,
                 hash_blob   BLOB,
                 extra_meta  TEXT,
                 updated_at  INTEGER NOT NULL,
                 PRIMARY KEY (generation, file_id)
             );
             CREATE INDEX idx_delta_nodes_parent ON delta_nodes(generation, parent_id, nfc_name);
             PRAGMA user_version = 2;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO scope_meta (id, remote_name, scope_fingerprint, token, active_generation, last_allocated_gen, overflowed_at, updated_at)
             VALUES (1, 'gd-v2-mig', ?1, 'tok-v2-kept', 1, 1, NULL, 1700000000)",
            [&shard_key],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO delta_nodes (generation, file_id, parent_id, nfc_name, raw_name, flags, size, mtime_ns, etag, hash_blob, extra_meta, updated_at)
             VALUES (1, 'v2_file_1', 'root', 'kept.bin', NULL, 0, 1234, 42, NULL, NULL, NULL, 1700000000)",
            [],
        )
        .unwrap();
    }

    // Open through StateActor -> must migrate v2 -> v3 seamlessly, keeping rows and token!
    let actor = StateActor::open(dir.path()).unwrap();
    assert_eq!(
        actor.get_change_token(&scope).await.unwrap().as_deref(),
        Some("tok-v2-kept")
    );
    let nodes = actor.list_all_nodes(&scope).await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].file_id, "v2_file_1");
    assert_eq!(nodes[0].nfc_name, "kept.bin");
    assert_eq!(nodes[0].size, 1234);
    assert_eq!(
        actor.get_validation_state(&scope).await.unwrap(),
        Some(ValidationState {
            token: Some("tok-v2-kept".into()),
            validated_at: None,
            active_generation: Some(1),
            overflowed_at: None,
        })
    );

    // New v3 lease operations must work cleanly on the migrated shard.
    let BootstrapBegin::Started(sess) = actor
        .begin_bootstrap(&scope, 1_700_000_500, "mig-owner")
        .await
        .unwrap()
    else {
        panic!("migrated v2 shard must support begin_bootstrap");
    };
    assert_eq!(sess.generation, 2);
    assert_eq!(sess.expected_active_generation, 1);
    assert_eq!(sess.expected_token.as_deref(), Some("tok-v2-kept"));
    actor
        .abort_bootstrap(&scope, sess.generation)
        .await
        .unwrap();
    actor.shutdown().await.unwrap();

    // Confirm user_version was stamped to v3 on disk.
    let conn = Connection::open(&shard_path).unwrap();
    let ver: u32 = conn
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, crate::schema::INVENTORY_SCHEMA_VERSION);
}

#[tokio::test]
async fn phase1_try_acquire_scope_lock_non_blocking_across_actors_and_timeout_names_resource() {
    use rship_core::ErrorKind;
    use rship_core::clock::VirtualClock;

    let dir = TempDir::new().unwrap();
    let vclock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let actor_a = StateActor::open(dir.path()).unwrap();
    let actor_b = StateActor::open(dir.path())
        .unwrap()
        .with_clock(vclock.clone());
    let scope = DeltaScope::new("gd-lock", "alice@example.com", "root", "root");

    // 1. Non-blocking try_acquire succeeds on A, then immediately returns None for both
    //    same-actor (in-process tier) and second-actor (cross-process OS lock tier).
    let guard_a = actor_a
        .try_acquire_scope_lock(&scope, "mkdir:records/2026")
        .await
        .unwrap()
        .expect("uncontended try_acquire must succeed");
    assert!(
        tokio::time::timeout(
            Duration::from_secs(10),
            actor_a.try_acquire_scope_lock(&scope, "mkdir:records/2026"),
        )
        .await
        .expect("in-process try_acquire_scope_lock must not wait on held lock")
        .unwrap()
        .is_none(),
        "in-process contention must return Ok(None) immediately"
    );
    assert!(
        tokio::time::timeout(
            Duration::from_secs(10),
            actor_b.try_acquire_scope_lock(&scope, "mkdir:records/2026"),
        )
        .await
        .expect("cross-process try_acquire_scope_lock must not wait on held lock")
        .unwrap()
        .is_none(),
        "cross-process contention must return Ok(None) immediately"
    );

    // 2. Blocking acquire_scope_lock on B hits default 300s timeout (VirtualClock instant-sleep)
    //    and reports a clear resource-named LockBusy message.
    let start_ns = vclock.now_unix_nanos();
    let err = actor_b
        .acquire_scope_lock(&scope, "mkdir:records/2026")
        .await
        .err()
        .expect("contended acquire_scope_lock must time out");
    assert_eq!(err.kind, ErrorKind::LockBusy);
    assert_eq!(
        (vclock.now_unix_nanos() - start_ns) / 1_000_000,
        300_000,
        "DEFAULT_SCOPE_LOCK_TIMEOUT must be 300s"
    );
    assert!(
        err.message().contains("300s") && err.message().contains("records/2026"),
        "scope lock timeout must name the resource and 300s timeout: {}",
        err.message()
    );

    // 3. Releasing A makes try_acquire succeed on B immediately.
    drop(guard_a);
    let guard_b = actor_b
        .try_acquire_scope_lock(&scope, "mkdir:records/2026")
        .await
        .unwrap()
        .expect("released lock must be acquirable via try_acquire");
    drop(guard_b);

    actor_a.shutdown().await.unwrap();
    actor_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase1_expired_lease_cannot_be_revived_after_peer_prune() {
    use rship_core::state::BOOTSTRAP_LEASE_TTL_SECS;

    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let scope = DeltaScope::new("gd-lease-revive", "alice@example.com", "root", "root");

    let mk_node = |id: &str, name: &str| DeltaNodeRecord {
        file_id: id.into(),
        parent_id: Some("root".into()),
        raw_name: name.into(),
        nfc_name: name.into(),
        kind: EntryKind::File,
        size: 10,
        mtime_ns: 1,
        md5: None,
        trashed: false,
        generation: 0,
        updated_at: 100,
    };

    // Seed an active generation 1 with token `tok-v1` so we verify it remains intact.
    let BootstrapBegin::Started(s1) = actor.begin_bootstrap(&scope, 1_000, "b0").await.unwrap()
    else {
        panic!("initial begin must start");
    };
    let c1 = actor
        .write_bootstrap_chunk(
            &scope,
            s1.generation,
            vec![mk_node("active_f1", "v1.txt")],
            1_000,
        )
        .await
        .unwrap();
    assert!(c1.lease_held);
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s1, Some("tok-v1".into()), 1_001)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );

    // 1. Stalled builder B1 begins generation 2 at t0 and writes a staging chunk.
    let t0 = 2_000;
    let BootstrapBegin::Started(s2) = actor.begin_bootstrap(&scope, t0, "b1").await.unwrap() else {
        panic!("gen 2 begin must start");
    };
    assert_eq!(s2.generation, 2);
    let c2 = actor
        .write_bootstrap_chunk(
            &scope,
            s2.generation,
            vec![mk_node("staged_f2", "v2_part1.txt")],
            t0,
        )
        .await
        .unwrap();
    assert!(c2.lease_held);
    assert_eq!(c2.inserted, 1);

    // 2. At t0 + 121 (lease expired, nobody took over), a peer prunes; gen 2's rows are deleted.
    let t_prune = t0 + BOOTSTRAP_LEASE_TTL_SECS + 1;
    let pruned = actor
        .prune_inactive_generations(&scope, t_prune)
        .await
        .unwrap();
    assert_eq!(
        pruned, 1,
        "peer prune must reclaim expired gen 2 staging rows"
    );

    // 3. At t0 + 122, stale builder B1 wakes up: heartbeat, chunk write, and commit MUST all fail
    //    without reviving the expired lease or activating a torn generation.
    let t_wake = t0 + BOOTSTRAP_LEASE_TTL_SECS + 2;
    assert!(
        !actor
            .heartbeat_bootstrap(&scope, s2.generation, t_wake)
            .await
            .unwrap(),
        "expired lease must never be revived by heartbeat_bootstrap"
    );
    let late_chunk = actor
        .write_bootstrap_chunk(
            &scope,
            s2.generation,
            vec![mk_node("late_f2", "v2_part2.txt")],
            t_wake,
        )
        .await
        .unwrap();
    assert!(
        !late_chunk.lease_held,
        "expired lease must report lease_held = false on write_bootstrap_chunk"
    );
    assert_eq!(
        late_chunk.inserted, 0,
        "expired lease must not insert any rows on write_bootstrap_chunk"
    );
    let commit_res = actor
        .commit_bootstrap(&scope, &s2, Some("tok-v2".into()), t_wake)
        .await
        .unwrap();
    assert_eq!(
        commit_res,
        DeltaCommitOutcome::StaleToken {
            current_token: Some("tok-v1".into()),
        },
        "expired lease must fail commit_bootstrap with StaleToken instead of activating a torn snapshot"
    );

    // 4. Active generation, token, validation state, and active rows are completely unchanged.
    assert_eq!(
        actor.get_validation_state(&scope).await.unwrap(),
        Some(ValidationState {
            token: Some("tok-v1".into()),
            validated_at: Some(1_001),
            active_generation: Some(1),
            overflowed_at: None,
        })
    );
    let nodes = actor.list_all_nodes(&scope).await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].file_id, "active_f1");
    assert_eq!(
        actor
            .prune_inactive_generations(&scope, t_wake + 1)
            .await
            .unwrap(),
        0
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn perf_pinned_generation_left_join_distinguishes_empty_dir_from_invalidated_snapshot() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let scope = DeltaScope::new("gd-pin-lj", "alice@example.com", "root", "root");

    let mk_node = |id: &str, parent: &str, name: &str, kind: EntryKind| DeltaNodeRecord {
        file_id: id.into(),
        parent_id: Some(parent.into()),
        raw_name: name.into(),
        nfc_name: name.into(),
        kind,
        size: 0,
        mtime_ns: 1,
        md5: None,
        trashed: false,
        generation: 0,
        updated_at: 100,
    };

    let BootstrapBegin::Started(s1) = actor.begin_bootstrap(&scope, 1_000, "b1").await.unwrap()
    else {
        panic!("gen 1 start");
    };
    let _ = actor
        .write_bootstrap_chunk(
            &scope,
            s1.generation,
            vec![
                mk_node("empty_dir", "root", "empty", EntryKind::Directory),
                mk_node("f1", "root", "a.txt", EntryKind::File),
            ],
            1_000,
        )
        .await
        .unwrap();
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s1, Some("tok-1".into()), 1_001)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );

    // Active generation 1: empty directory returns Some(vec![]), missing child/node returns
    // Some(vec![]) / Some(None), existing entries return Some(non-empty).
    assert_eq!(
        actor
            .list_children_at_generation(&scope, 1, "empty_dir")
            .await
            .unwrap(),
        Some(Vec::new())
    );
    assert_eq!(
        actor
            .find_children_by_name_at_generation(&scope, 1, "empty_dir", "missing.txt")
            .await
            .unwrap(),
        Some(Vec::new())
    );
    assert_eq!(
        actor
            .get_node_at_generation(&scope, 1, "nonexistent")
            .await
            .unwrap(),
        Some(None)
    );
    assert_eq!(
        actor
            .list_children_at_generation(&scope, 1, "root")
            .await
            .unwrap()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        actor
            .get_node_at_generation(&scope, 1, "f1")
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .nfc_name,
        "a.txt"
    );

    // Wrong generation (including 0) or cleared snapshot fails closed with `Ok(None)`.
    assert_eq!(
        actor
            .list_children_at_generation(&scope, 0, "empty_dir")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        actor
            .list_children_at_generation(&scope, 99, "empty_dir")
            .await
            .unwrap(),
        None
    );
    actor.clear_inventory(&scope).await.unwrap();
    assert_eq!(
        actor
            .list_children_at_generation(&scope, 1, "empty_dir")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        actor
            .find_children_by_name_at_generation(&scope, 1, "root", "a.txt")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        actor.get_node_at_generation(&scope, 1, "f1").await.unwrap(),
        None
    );
    assert_eq!(
        actor
            .list_children_at_generation(&scope, 0, "empty_dir")
            .await
            .unwrap(),
        None
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn perf_prune_inactive_generations_reclaims_multi_chunk_high_gen_and_interleaves_reads() {
    use rship_core::state::BOOTSTRAP_LEASE_TTL_SECS;

    let dir = TempDir::new().unwrap();
    let actor = Arc::new(StateActor::open(dir.path()).unwrap());
    let scope = DeltaScope::new("gd-prune-chunk", "alice@example.com", "root", "root");

    let mk_node = |id: String, name: String| DeltaNodeRecord {
        file_id: id,
        parent_id: Some("root".into()),
        raw_name: name.clone(),
        nfc_name: name,
        kind: EntryKind::File,
        size: 10,
        mtime_ns: 1,
        md5: None,
        trashed: false,
        generation: 0,
        updated_at: 100,
    };

    // Active generation 1 with 50 rows.
    let BootstrapBegin::Started(s1) = actor.begin_bootstrap(&scope, 1_000, "b1").await.unwrap()
    else {
        panic!("gen 1");
    };
    let g1_nodes: Vec<_> = (0..50)
        .map(|i| mk_node(format!("g1_{i}"), format!("g1_{i}.bin")))
        .collect();
    let _ = actor
        .write_bootstrap_chunk(&scope, s1.generation, g1_nodes, 1_000)
        .await
        .unwrap();
    assert_eq!(
        actor
            .commit_bootstrap(&scope, &s1, Some("tok-1".into()), 1_001)
            .await
            .unwrap(),
        DeltaCommitOutcome::Applied
    );

    // Abandoned generation 2 (> active_gen) with 6,500 rows (> 5,000 CHUNKED_DELETE_LIMIT).
    let BootstrapBegin::Started(s2) = actor.begin_bootstrap(&scope, 2_000, "b2").await.unwrap()
    else {
        panic!("gen 2");
    };
    for batch_idx in 0..7 {
        let start = batch_idx * 1_000;
        let end = (start + 1_000).min(6_500);
        let chunk: Vec<_> = (start..end)
            .map(|i| mk_node(format!("g2_{i}"), format!("g2_{i}.bin")))
            .collect();
        let _ = actor
            .write_bootstrap_chunk(&scope, s2.generation, chunk, 2_000)
            .await
            .unwrap();
    }

    // Prune after gen 2's lease expires while concurrently querying active gen 1 rows.
    let t_prune = 2_000 + BOOTSTRAP_LEASE_TTL_SECS + 10;
    let prune_fut = actor.prune_inactive_generations(&scope, t_prune);
    let read_fut = async {
        for i in 0..20 {
            let rec = actor
                .get_node(&scope, &format!("g1_{i}"))
                .await
                .unwrap()
                .expect("active gen 1 row must stay readable during interleaved chunked prune");
            assert_eq!(rec.file_id, format!("g1_{i}"));
        }
    };
    let (pruned, ()) = tokio::join!(prune_fut, read_fut);
    assert_eq!(pruned.unwrap(), 6_500);
    assert_eq!(actor.list_all_nodes(&scope).await.unwrap().len(), 50);
    assert_eq!(
        actor
            .prune_inactive_generations(&scope, t_prune + 1)
            .await
            .unwrap(),
        0
    );

    actor.shutdown().await.unwrap();
}

fn r12_baseline(pair_key: &str, name: &str) -> BaselineRecord {
    BaselineRecord {
        pair_key: pair_key.into(),
        nfc_path: RelPath::parse(name).unwrap(),
        kind: EntryKind::File,
        size: 7,
        src_mtime_ns: 100,
        dst_mtime_ns: 100,
        src_node_id: None,
        dst_node_id: None,
        dst_etag: None,
        hash_kind: None,
        hash_hex: None,
        updated_at: 1,
    }
}

fn r12_op(op_id: &str, job_id: &str, state: OperationState) -> OperationRecord {
    let rel = RelPath::parse(&format!("{op_id}.bin")).unwrap();
    let raw_key = compute_session_key("local://a", op_id, "s3://b", &rel);
    let session_key = if state == OperationState::IntegrityFailed {
        rship_core::state::integrity_marker_key(&raw_key)
    } else {
        raw_key
    };
    OperationRecord {
        op_id: op_id.into(),
        session_key,
        job_id: job_id.into(),
        src_endpoint: "local://a".into(),
        dst_endpoint: "s3://b".into(),
        src_raw_path: format!("{op_id}.bin"),
        dst_raw_path: format!("{op_id}.bin"),
        dst_nfc_path: rel,
        src_version: SourceVersion {
            node_id: None,
            size: 10,
            mtime_ns: 1,
            ctime_ns: None,
            etag: None,
        },
        dst_precondition: DstPrecondition::Absent,
        existing_dst_node_id: None,
        remote_op_id: None,
        backend_kind: "s3".into(),
        session_token: Some("upload-1".into()),
        backend_meta: "{}".into(),
        planned_chunk_size: 8,
        confirmed_offset: 0,
        state,
        created_at: 1,
        updated_at: 1,
        expires_at: None,
    }
}

/// Review 2026-12 finding 3: a `StateActor` must see baseline shards and operation rows that
/// another process (here: a second actor over the same directory) created after it opened.
#[tokio::test]
async fn r12_actor_sees_baseline_shards_and_operations_created_by_a_peer_after_open() {
    let dir = TempDir::new().unwrap();
    let a = StateActor::open(dir.path()).unwrap();
    let b = StateActor::open(dir.path()).unwrap();
    let pair = rship_core::state::compute_pair_key("local://src", "local://dst");
    let rel = RelPath::parse("f.txt").unwrap();

    // `b` creates the pair's shard after `a` scanned `baselines/` at open.
    b.commit_verified_transfer(None, Some(&r12_baseline(&pair, "f.txt")), "job-b", 7)
        .await
        .unwrap();
    b.flush().await.unwrap();

    assert!(
        a.get_baseline(&pair, &rel).await.unwrap().is_some(),
        "a baseline written by another process must be visible"
    );
    assert_eq!(
        a.get_baselines_batch(&pair, std::slice::from_ref(&rel))
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        a.next_baseline_page(&pair, None, 10).await.unwrap().len(),
        1
    );

    // A delete issued through `a` must reach the shard instead of returning `Ok(())` untouched.
    a.delete_baseline(&pair, &rel).await.unwrap();
    assert!(
        b.get_baseline(&pair, &rel).await.unwrap().is_none(),
        "delete_baseline through a stale handle must still delete the row"
    );
    b.commit_verified_transfer(None, Some(&r12_baseline(&pair, "g.txt")), "job-b", 7)
        .await
        .unwrap();
    a.delete_baselines_batch(&pair, &[RelPath::parse("g.txt").unwrap()])
        .await
        .unwrap();
    assert!(
        b.next_baseline_page(&pair, None, 10)
            .await
            .unwrap()
            .is_empty()
    );

    // Operations and integrity markers written by a peer must be found by session key.
    let op = r12_op("op-peer", "job-b", OperationState::Active);
    let marker = r12_op("op-peer-marker", "job-b", OperationState::IntegrityFailed);
    b.put_operation(&op).await.unwrap();
    b.put_operation(&marker).await.unwrap();
    assert!(
        a.get_operation_by_key(&op.session_key)
            .await
            .unwrap()
            .is_some(),
        "an operation journaled by another process must not be reported missing"
    );
    assert!(
        a.get_operation_by_key(&marker.session_key)
            .await
            .unwrap()
            .is_some(),
        "an integrity marker journaled by another process must not be reported missing"
    );

    a.shutdown().await.unwrap();
    b.shutdown().await.unwrap();
}

/// Review 2026-12 finding 6: `commit_verified_transfer_durable` must commit the baseline half
/// with `synchronous = FULL` (shards run `NORMAL`, which does not fsync a WAL commit).
#[tokio::test]
async fn r12_durable_commit_makes_the_baseline_shard_commit_full_sync() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let pair = rship_core::state::compute_pair_key("local://x", "local://y");

    actor
        .commit_verified_transfer(None, Some(&r12_baseline(&pair, "plain.txt")), "j", 1)
        .await
        .unwrap();
    assert!(
        actor.durable_baseline_commits().await.is_empty(),
        "ordinary commits keep the shard's NORMAL durability"
    );

    actor
        .commit_verified_transfer_durable(None, Some(&r12_baseline(&pair, "moved.txt")), "j", 1)
        .await
        .unwrap();
    // `PRAGMA synchronous` 2 == FULL.
    assert_eq!(
        actor.durable_baseline_commits().await,
        vec![(pair.clone(), 2)]
    );
    assert!(
        actor
            .get_baseline(&pair, &RelPath::parse("moved.txt").unwrap())
            .await
            .unwrap()
            .is_some()
    );

    // The shard goes back to NORMAL for later ordinary commits.
    actor
        .commit_verified_transfer(None, Some(&r12_baseline(&pair, "later.txt")), "j", 1)
        .await
        .unwrap();
    assert_eq!(actor.durable_baseline_commits().await.len(), 1);
    actor.shutdown().await.unwrap();
}

/// The engine looks operations up two or three times per file around its intent and commit
/// writes, so with many transfers in flight reads are always queued among the writes. Ending a
/// group-commit batch at the first queued read made nearly every write its own `journal.db`
/// commit: one fsync per file whatever the concurrency. Queued among writes, reads must
/// instead wait for the batch's commit, and then see every write queued before them.
///
/// An in-memory store sends every read through the actor (on disk, journal point reads use
/// the read pool). The current-thread runtime runs the spawned callers in spawn order, so the
/// paused actor's mailbox holds exactly `W0 R0 W1 R1 ...`, where `Ri` reads `Wi`'s operation.
#[tokio::test]
async fn r12_reads_queued_among_writes_wait_for_the_batch_instead_of_ending_it() {
    const PAIRS: usize = 16;
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    let before = actor.write_batches().await;
    let release = actor.pause().await;

    let mut callers = Vec::new();
    for i in 0..PAIRS {
        let op = r12_op(&format!("op-{i}"), "job", OperationState::Active);
        let (writer, written) = (actor.clone(), op.clone());
        callers.push(tokio::spawn(async move {
            writer.put_operation(&written).await.unwrap();
            None
        }));
        let reader = actor.clone();
        callers.push(tokio::spawn(async move {
            let found = reader.get_operation_by_key(&op.session_key).await.unwrap();
            Some(found.map(|o| o.op_id))
        }));
    }
    // Every caller sends its command into the paused actor's mailbox, in spawn order.
    tokio::time::sleep(Duration::from_millis(50)).await;
    release.send(()).unwrap();

    for (n, caller) in callers.into_iter().enumerate() {
        if let Some(found) = caller.await.unwrap() {
            let i = n / 2;
            assert_eq!(
                found,
                Some(format!("op-{i}")),
                "a read must see the write queued before it"
            );
        }
    }
    assert_eq!(
        actor.write_batches().await - before,
        1,
        "the {PAIRS} writes must share one group commit"
    );
}

/// Many concurrent callers, each doing read -> write -> read -> write -> read the way a
/// transfer does, alongside callers that only read, all through the actor: every caller reads
/// back its own writes, and the writes still share group commits. (The exact batching rule is
/// checked deterministically above; this bound leaves room for a loaded machine.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_concurrent_callers_read_their_own_writes_and_share_group_commits() {
    const WRITERS: usize = 16;
    const READERS: usize = 16;
    const FILES: usize = 8;
    let actor = Arc::new(StateActor::open_in_memory().unwrap());
    // Stands in for the commit's fsync so commands queue up behind it as they do on disk.
    actor.set_commit_delay(Duration::from_millis(2)).await;
    let before = actor.write_batches().await;

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut readers = Vec::new();
    for c in 0..READERS {
        let (actor, done) = (actor.clone(), done.clone());
        readers.push(tokio::spawn(async move {
            let probe = r12_op(&format!("probe-{c}"), "job", OperationState::Active);
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let found = actor
                    .get_operation_by_key(&probe.session_key)
                    .await
                    .unwrap();
                assert!(found.is_none());
            }
        }));
    }
    let mut writers = Vec::new();
    for c in 0..WRITERS {
        let actor = actor.clone();
        writers.push(tokio::spawn(async move {
            for f in 0..FILES {
                let op = r12_op(&format!("op-{c}-{f}"), "job", OperationState::Active);
                let found = actor.get_operation_by_key(&op.session_key).await.unwrap();
                assert!(found.is_none());
                actor.put_operation(&op).await.unwrap();
                let found = actor.get_operation_by_key(&op.session_key).await.unwrap();
                assert_eq!(
                    found.map(|o| o.op_id),
                    Some(op.op_id.clone()),
                    "a caller must read back its own write"
                );
                actor.delete_operation(&op.op_id).await.unwrap();
                let found = actor.get_operation_by_key(&op.session_key).await.unwrap();
                assert!(found.is_none(), "a caller must see its own delete");
            }
        }));
    }
    for writer in writers {
        writer.await.unwrap();
    }
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    for reader in readers {
        reader.await.unwrap();
    }

    let writes = (WRITERS * FILES * 2) as u64;
    let batches = actor.write_batches().await - before;
    // About 16 writes per commit on an idle machine; ending batches at reads gave 4 or fewer.
    assert!(
        batches * 4 < writes,
        "{writes} writes took {batches} group-commit batches"
    );
}

/// On disk, journal point reads (`get_operation_by_key`, `get_job`, `list_parts`) are answered
/// from committed state by the read pool, so they never wait for a commit (and its fsync) in
/// progress: with the actor busy, a waiting read held its caller back long enough that
/// callers stopped meeting in the same group commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_journal_point_reads_do_not_wait_for_a_commit_in_progress() {
    let dir = TempDir::new().unwrap();
    let actor = Arc::new(StateActor::open(dir.path()).unwrap());
    let earlier = r12_op("earlier", "job", OperationState::Active);
    actor.put_operation(&earlier).await.unwrap();
    actor.set_commit_delay(Duration::from_millis(800)).await;

    let slow = r12_op("slow", "job", OperationState::Active);
    let writer = {
        let (actor, slow) = (actor.clone(), slow.clone());
        tokio::spawn(async move { actor.put_operation(&slow).await.unwrap() })
    };
    // Let the actor enter the slow commit.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!writer.is_finished());

    let started = std::time::Instant::now();
    let found = actor
        .get_operation_by_key(&earlier.session_key)
        .await
        .unwrap();
    assert_eq!(found.map(|o| o.op_id), Some(earlier.op_id.clone()));
    assert!(actor.get_job("job").await.unwrap().is_none());
    assert!(actor.list_parts(&earlier.op_id).await.unwrap().is_empty());
    let waited = started.elapsed();
    assert!(
        waited < Duration::from_millis(400),
        "journal reads waited {waited:?} for another caller's commit"
    );

    writer.await.unwrap();
    let found = actor.get_operation_by_key(&slow.session_key).await.unwrap();
    assert_eq!(found.map(|o| o.op_id), Some(slow.op_id.clone()));
    actor.shutdown().await.unwrap();
}
