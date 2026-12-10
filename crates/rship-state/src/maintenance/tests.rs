use super::inventory::{path_to_immutable_sqlite_uri, sqlite_companion_path};
use super::*;
use crate::actor::{StateActor, checkpoint_wal};
use crate::lock::ProcessLock;
use crate::sync_index::LazyRunDir;
use rship_core::backend::CompletedPart;
use rship_core::clock::VirtualClock;
use rship_core::path::RelPath;
use rship_core::state::{
    DeltaChangeBatch, DeltaInventoryStore, DeltaNodeRecord, DeltaScope, DstPrecondition, JobMode,
    JobRecord, JobStatus, JournalStore, OperationRecord, OperationState, SourceVersion,
    compute_session_key, integrity_marker_key,
};
use rship_core::time::now_unix_secs;
use rship_core::types::EntryKind;
use rusqlite::{Connection, OpenFlags};
use std::collections::HashSet;
use std::time::{Duration, SystemTime};
use tempfile::TempDir;

fn make_job(id: &str, status: JobStatus, updated_at: i64) -> JobRecord {
    JobRecord {
        job_id: id.into(),
        mode: JobMode::Sync,
        src_spec: "src".into(),
        dst_spec: "dst".into(),
        status,
        files_total: 1,
        files_done: 1,
        bytes_total: 100,
        bytes_done: 100,
        created_at: updated_at,
        updated_at,
        options_json: Some(r#"{"checksum":false}"#.into()),
        resume_cursor: None,
    }
}

fn make_op(
    op_id: &str,
    job_id: &str,
    backend_kind: &str,
    state: OperationState,
    session_token: Option<&str>,
    updated_at: i64,
    expires_at: Option<i64>,
) -> OperationRecord {
    let rel = RelPath::parse(&format!("{op_id}.bin")).unwrap();
    let raw_key = compute_session_key("local://src", op_id, &format!("{backend_kind}://dst"), &rel);
    let session_key = if state == OperationState::IntegrityFailed {
        integrity_marker_key(&raw_key)
    } else {
        raw_key
    };
    OperationRecord {
        op_id: op_id.into(),
        session_key,
        job_id: job_id.into(),
        src_endpoint: "local://src".into(),
        dst_endpoint: format!("{backend_kind}://dst"),
        src_raw_path: format!("{op_id}.bin"),
        dst_raw_path: format!("{op_id}.bin"),
        dst_nfc_path: rel,
        src_version: SourceVersion {
            node_id: None,
            size: 1024,
            mtime_ns: 100,
            ctime_ns: None,
            etag: None,
        },
        dst_precondition: DstPrecondition::Absent,
        existing_dst_node_id: None,
        remote_op_id: None,
        backend_kind: backend_kind.into(),
        session_token: session_token.map(str::to_string),
        backend_meta: "{}".into(),
        planned_chunk_size: 256,
        confirmed_offset: 0,
        state,
        created_at: updated_at,
        updated_at,
        expires_at,
    }
}

#[tokio::test]
async fn prune_jobs_respects_status_age_keep_recent_active_ops_and_dry_run() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let now = 2_000_000_000i64;
    let old = now - 40 * 86_400;
    let recent = now - 60;

    actor
        .upsert_job(&make_job("old-done-1", JobStatus::Completed, old))
        .await
        .unwrap();
    actor
        .upsert_job(&make_job(
            "old-conflicts",
            JobStatus::CompletedWithConflicts,
            old + 1,
        ))
        .await
        .unwrap();
    actor
        .upsert_job(&make_job("old-done-with-op", JobStatus::Completed, old + 2))
        .await
        .unwrap();
    actor
        .upsert_job(&make_job("old-failed", JobStatus::Failed, old + 3))
        .await
        .unwrap();
    actor
        .upsert_job(&make_job("old-paused", JobStatus::Paused, old + 4))
        .await
        .unwrap();
    actor
        .upsert_job(&make_job("live-running", JobStatus::Running, now - 10))
        .await
        .unwrap();
    actor
        .upsert_job(&make_job("recent-done-1", JobStatus::Completed, recent))
        .await
        .unwrap();
    actor
        .upsert_job(&make_job("recent-done-2", JobStatus::Completed, now))
        .await
        .unwrap();

    // Active operation referencing `old-done-with-op` must protect that job row.
    actor
        .put_operation(&make_op(
            "op-protect",
            "old-done-with-op",
            "s3",
            OperationState::Active,
            Some("upload-1"),
            old + 2,
            None,
        ))
        .await
        .unwrap();

    let policy = JobPrunePolicy {
        max_age: Duration::from_secs(30 * 86_400),
        keep_recent: 3,
        include_non_terminal: false,
        abandoned_after: None,
    };

    // Dry run previews exact count without modifying DB, and `ignore_op_ids` accounts
    // for jobs whose stale operations would be deleted in the same GC pass.
    assert_eq!(
        actor
            .prune_jobs_with_dry_run(&policy, now, true)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        actor
            .prune_jobs_preview(&policy, now, true, vec!["op-protect".into()])
            .await
            .unwrap(),
        3
    );
    assert_eq!(actor.list_jobs(100).await.unwrap().len(), 8);

    // Execute terminal-only prune: only `old-done-1` and `old-conflicts` are removed.
    assert_eq!(actor.prune_jobs(&policy, now).await.unwrap(), 2);
    assert!(actor.get_job("old-done-1").await.unwrap().is_none());
    assert!(actor.get_job("old-conflicts").await.unwrap().is_none());
    assert!(actor.get_job("old-done-with-op").await.unwrap().is_some());
    assert!(actor.get_job("old-failed").await.unwrap().is_some());
    assert!(actor.get_job("old-paused").await.unwrap().is_some());
    assert!(actor.get_job("live-running").await.unwrap().is_some());

    // Non-terminal prune with `max_age = 0s, keep_recent = 0` removes `old-failed`,
    // `old-paused`, `recent-done-1`, and `recent-done-2` (including `updated_at == now`),
    // while STILL protecting `live-running` (< 1h old) and `old-done-with-op`.
    let zero_policy = JobPrunePolicy {
        max_age: Duration::ZERO,
        keep_recent: 0,
        include_non_terminal: true,
        abandoned_after: None,
    };
    assert_eq!(actor.prune_jobs(&zero_policy, now).await.unwrap(), 4);
    assert!(actor.get_job("old-failed").await.unwrap().is_none());
    assert!(actor.get_job("old-paused").await.unwrap().is_none());
    assert!(actor.get_job("recent-done-1").await.unwrap().is_none());
    assert!(actor.get_job("recent-done-2").await.unwrap().is_none());
    assert!(actor.get_job("old-done-with-op").await.unwrap().is_some());
    assert!(
        actor.get_job("live-running").await.unwrap().is_some(),
        "live Running job younger than 1h must not be deleted even with max_age = 0s"
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn prune_expired_operations_is_provider_agnostic_and_preserves_safety_invariants() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let now = 2_000_000_000i64;
    let policy = OperationPrunePolicy {
        abandoned_after: Duration::from_secs(30 * 86_400),
        stale_intent_age: Duration::from_secs(24 * 3600),
    };

    // Abandoned: neither the row nor a job row was touched for 30+ days, and the local
    // deadline passed 30+ days ago as well.
    let expired_gcs = make_op(
        "op-gcs-exp",
        "j1",
        "gcs",
        OperationState::Active,
        Some("https://gcs/sess"),
        now - 40 * 86_400,
        Some(now - 33 * 86_400),
    );
    let expired_dropbox = make_op(
        "op-dbx-exp",
        "j1",
        "dropbox",
        OperationState::Active,
        Some("dbx-sess"),
        now - 31 * 86_400,
        Some(now - 30 * 86_400 - 1),
    );
    // Locally expired three days ago but not abandoned: a resume may still use it (the
    // backend decides whether it really expired).
    let expired_onedrive = make_op(
        "op-od-exp",
        "j1",
        "onedrive",
        OperationState::Active,
        Some("https://od/sess"),
        now - 3 * 86_400,
        Some(now - 4000),
    );
    let stale_intent_no_tok = make_op(
        "op-intent-stale",
        "j1",
        "s3",
        OperationState::Intent,
        None,
        now - 48 * 3600,
        None,
    );
    let stale_aborted = make_op(
        "op-aborted",
        "j1",
        "webdav",
        OperationState::Aborted,
        None,
        now - 48 * 3600,
        None,
    );

    let active_s3_no_expiry = make_op(
        "op-s3-live",
        "j1",
        "s3",
        OperationState::Active,
        Some("s3-mpu-1"),
        now - 30 * 86_400,
        None,
    );
    let active_local_no_expiry = make_op(
        "op-local-live",
        "j1",
        "local",
        OperationState::Active,
        Some("/tmp/part"),
        now - 30 * 86_400,
        None,
    );
    let active_within_grace = make_op(
        "op-gdrive-grace",
        "j1",
        "gdrive",
        OperationState::Active,
        Some("https://gd/sess"),
        now - 7 * 86_400,
        Some(now - 600),
    );
    let completing_even_if_expired = make_op(
        "op-completing-exp",
        "j1",
        "gdrive",
        OperationState::Completing,
        Some("https://gd/sess2"),
        now - 10 * 86_400,
        Some(now - 86_400),
    );
    let needs_reconcile = make_op(
        "op-reconcile",
        "j1",
        "s3",
        OperationState::NeedsReconciliation,
        Some("s3-mpu-2"),
        now - 30 * 86_400,
        None,
    );
    let integrity_marker = make_op(
        "op-integrity",
        "j1",
        "gdrive",
        OperationState::IntegrityFailed,
        None,
        now - 365 * 86_400,
        Some(now - 365 * 86_400),
    );
    let intent_with_token = make_op(
        "op-intent-tok",
        "j1",
        "s3",
        OperationState::Intent,
        Some("stray-tok"),
        now - 48 * 3600,
        None,
    );

    for op in [
        &expired_gcs,
        &expired_dropbox,
        &expired_onedrive,
        &stale_intent_no_tok,
        &stale_aborted,
        &active_s3_no_expiry,
        &active_local_no_expiry,
        &active_within_grace,
        &completing_even_if_expired,
        &needs_reconcile,
        &integrity_marker,
        &intent_with_token,
    ] {
        actor.put_operation(op).await.unwrap();
    }
    actor
        .upsert_part(
            &expired_gcs.op_id,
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

    let pruned = actor.prune_expired_operations(&policy, now).await.unwrap();
    assert_eq!(pruned, 4);

    assert!(
        actor
            .list_parts(&expired_gcs.op_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        actor
            .get_operation_by_key(&expired_gcs.session_key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        actor
            .get_operation_by_key(&expired_dropbox.session_key)
            .await
            .unwrap()
            .is_none()
    );

    let remaining: HashSet<String> = actor
        .list_active_operations()
        .await
        .unwrap()
        .into_iter()
        .map(|o| o.op_id)
        .collect();
    for kept in [
        "op-od-exp",
        "op-s3-live",
        "op-local-live",
        "op-gdrive-grace",
        "op-completing-exp",
        "op-reconcile",
        "op-integrity",
        "op-intent-tok",
    ] {
        assert!(
            remaining.contains(kept),
            "expected protected op `{kept}` to survive; remaining={remaining:?}"
        );
    }
    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn provider_agnostic_inventory_cleanup_handles_custom_provider_tables_and_orphans() {
    let dir = TempDir::new().unwrap();
    let inv_dir = dir.path().join("inventory");
    std::fs::create_dir_all(&inv_dir).unwrap();

    let actor = StateActor::open(dir.path()).unwrap();
    let now = 2_000_000_000i64;
    for (remote, ts) in [("gd_active", now), ("gd_removed", now)] {
        let scope = DeltaScope::new(remote, "u@example.com", "root", "root");
        actor
            .apply_change_batch(
                &scope,
                DeltaChangeBatch {
                    expected_token: None,
                    upserts: vec![DeltaNodeRecord {
                        file_id: "f1".into(),
                        parent_id: Some("root".into()),
                        raw_name: "doc.txt".into(),
                        nfc_name: "doc.txt".into(),
                        kind: EntryKind::File,
                        size: 12,
                        mtime_ns: 1,
                        md5: None,
                        trashed: false,
                        generation: 1,
                        updated_at: ts,
                    }],
                    remove_file_ids: vec![],
                    evict_subtree_root_ids: vec![],
                    new_start_page_token: Some("tok-1".into()),
                    validated_at: None,
                    updated_at: ts,
                },
            )
            .await
            .unwrap();
    }
    actor.flush().await.unwrap();

    let od_removed_path = inv_dir.join("custom_onedrive_removed.db");
    {
        let c = Connection::open(&od_removed_path).unwrap();
        c.execute_batch(
            "CREATE TABLE onedrive_items (remote_name TEXT NOT NULL, item_id TEXT PRIMARY KEY, updated_at INTEGER NOT NULL);
             INSERT INTO onedrive_items VALUES ('od_removed', 'item-1', 2000000000);",
        )
        .unwrap();
    }
    let dbx_idle_path = inv_dir.join("custom_dropbox_idle.db");
    {
        let c = Connection::open(&dbx_idle_path).unwrap();
        let old_ts = now - 100 * 86_400;
        c.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE dropbox_entries (remote_name TEXT NOT NULL, path_lower TEXT PRIMARY KEY, updated_at INTEGER NOT NULL);
             INSERT INTO dropbox_entries VALUES ('dbx_idle', '/a.txt', {old_ts});"
        ))
        .unwrap();
    }
    let old_mtime = SystemTime::now() - Duration::from_secs(100 * 86_400);
    {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&dbx_idle_path)
            .unwrap();
        f.set_modified(old_mtime).unwrap();
    }

    let empty_path = inv_dir.join("empty_shard.db");
    {
        let c = Connection::open(&empty_path).unwrap();
        c.execute_batch("CREATE TABLE custom_empty_cache (remote_name TEXT NOT NULL);")
            .unwrap();
    }
    {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(&empty_path)
            .unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(7200))
            .unwrap();
    }
    let junk_path = inv_dir.join("not_a_sqlite_file.db");
    std::fs::write(&junk_path, b"not-sqlite-header-bytes").unwrap();

    assert_eq!(
        delete_remote_inventories_in_dir(dir.path(), "od_removed").unwrap(),
        1
    );
    assert!(!od_removed_path.exists());

    // Dry run must NOT touch `dbx_idle_path` mtime so the subsequent real run still prunes it.
    let mtime_before_dry = std::fs::metadata(&dbx_idle_path)
        .unwrap()
        .modified()
        .unwrap();
    let active: HashSet<String> = ["gd_active".into(), "dbx_idle".into()]
        .into_iter()
        .collect();
    let dry = actor
        .prune_inventories(
            Some(active.clone()),
            Some(Duration::from_secs(90 * 86_400)),
            Duration::from_secs(60),
            true,
            now,
        )
        .await
        .unwrap();
    assert_eq!(dry.removed_orphans, 1);
    assert_eq!(dry.removed_idle, 1);
    assert_eq!(dry.removed_empty, 1);
    assert_eq!(dry.skipped_busy, 1);
    assert!(dbx_idle_path.exists());
    assert_eq!(
        std::fs::metadata(&dbx_idle_path)
            .unwrap()
            .modified()
            .unwrap(),
        mtime_before_dry,
        "dry-run inventory inspection must never mutate shard mtime"
    );

    let real = actor
        .prune_inventories(
            Some(active),
            Some(Duration::from_secs(90 * 86_400)),
            Duration::from_secs(60),
            false,
            now,
        )
        .await
        .unwrap();
    assert_eq!(real.removed_orphans, 1);
    assert_eq!(real.removed_idle, 1);
    assert_eq!(real.removed_empty, 1);
    assert_eq!(real.skipped_busy, 1);
    assert!(!dbx_idle_path.exists());
    assert!(!empty_path.exists());
    assert!(
        junk_path.exists(),
        "unreadable non-SQLite file must never be blindly deleted"
    );
    let active_scope = DeltaScope::new("gd_active", "u@example.com", "root", "root");
    assert_eq!(
        actor.list_all_nodes(&active_scope).await.unwrap().len(),
        1,
        "active remote inventory must remain intact"
    );
    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn concurrent_open_idle_wal_inventory_shard_is_skipped_not_unlinked() {
    let dir = TempDir::new().unwrap();
    let scope = DeltaScope::new("gd_shared", "p", "root", "root");

    // Actor 1 opens and keeps an idle WAL connection cached to `gd_shared`'s inventory shard.
    let holder = StateActor::open(dir.path()).unwrap();
    holder
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                expected_token: None,
                upserts: vec![DeltaNodeRecord {
                    file_id: "f1".into(),
                    parent_id: Some("root".into()),
                    raw_name: "a.txt".into(),
                    nfc_name: "a.txt".into(),
                    kind: EntryKind::File,
                    size: 5,
                    mtime_ns: 1,
                    md5: None,
                    trashed: false,
                    generation: 1,
                    updated_at: 100,
                }],
                remove_file_ids: vec![],
                evict_subtree_root_ids: vec![],
                new_start_page_token: Some("tok".into()),
                validated_at: None,
                updated_at: 100,
            },
        )
        .await
        .unwrap();

    // While `holder` keeps the WAL shard open (idle between transactions), a separate
    // `StateActor` or standalone delete must detect `WAL_DMS_LOCK` via `journal_mode=DELETE`
    // and skip the busy shard rather than unlinking it out from under `holder`.
    assert_eq!(
        delete_remote_inventories_in_dir(dir.path(), "gd_shared").unwrap(),
        0,
        "must skip inventory shard held open by an idle WAL connection"
    );
    let other = StateActor::open(dir.path()).unwrap();
    let rep = other
        .prune_inventories(Some(HashSet::new()), None, Duration::ZERO, false, 200)
        .await
        .unwrap();
    assert_eq!(rep.removed_orphans, 0);
    assert_eq!(rep.skipped_busy, 1);

    // Once `holder` shuts down and closes its connection, pruning removes the shard cleanly.
    holder.shutdown().await.unwrap();
    let rep2 = other
        .prune_inventories(Some(HashSet::new()), None, Duration::ZERO, false, 200)
        .await
        .unwrap();
    assert_eq!(rep2.removed_orphans, 1);
    assert_eq!(rep2.skipped_busy, 0);
    other.shutdown().await.unwrap();
}

#[tokio::test]
async fn clear_inventory_and_vacuum_journal_reclaim_freed_pages() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let now = 2_000_000_000i64;

    let big_opts = "x".repeat(2048);
    for i in 0..400 {
        let mut j = make_job(
            &format!("old-job-{i:04}"),
            JobStatus::Completed,
            now - 60 * 86_400,
        );
        j.options_json = Some(big_opts.clone());
        actor.upsert_job(&j).await.unwrap();
    }
    actor.flush().await.unwrap();
    let journal_path = dir.path().join("journal.db");
    let size_before = std::fs::metadata(&journal_path).unwrap().len();

    let pruned = actor
        .prune_jobs(
            &JobPrunePolicy {
                max_age: Duration::from_secs(30 * 86_400),
                keep_recent: 0,
                include_non_terminal: false,
                abandoned_after: None,
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(pruned, 400);
    assert!(actor.vacuum_journal(false).await.unwrap());
    let size_after = std::fs::metadata(&journal_path).unwrap().len();
    assert!(
        size_after < size_before / 2,
        "VACUUM must shrink fragmented journal.db ({size_before} -> {size_after})"
    );
    // Explicit `force = true` always runs VACUUM even when `freelist_count == 0`.
    assert!(actor.vacuum_journal(true).await.unwrap());

    let scope = DeltaScope::new("gd_big", "p", "root", "root");
    let nodes: Vec<DeltaNodeRecord> = (0..4000)
        .map(|i| DeltaNodeRecord {
            file_id: format!("file-id-{i:06}"),
            parent_id: Some("root".into()),
            raw_name: format!("long-filename-padding-to-grow-btree-{i:06}.bin"),
            nfc_name: format!("long-filename-padding-to-grow-btree-{i:06}.bin"),
            kind: EntryKind::File,
            size: 1024,
            mtime_ns: 1,
            md5: Some("d41d8cd98f00b204e9800998ecf8427e".into()),
            trashed: false,
            generation: 1,
            updated_at: now,
        })
        .collect();
    actor
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                expected_token: None,
                upserts: nodes,
                remove_file_ids: vec![],
                evict_subtree_root_ids: vec![],
                new_start_page_token: Some("tok-big".into()),
                validated_at: None,
                updated_at: now,
            },
        )
        .await
        .unwrap();
    actor.flush().await.unwrap();

    let inv_db = std::fs::read_dir(dir.path().join("inventory"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|e| e.to_str()) == Some("db"))
        .unwrap();
    let inv_before = std::fs::metadata(&inv_db).unwrap().len();
    actor.clear_inventory(&scope).await.unwrap();
    let inv_after = std::fs::metadata(&inv_db).unwrap().len();
    assert!(
        inv_after < inv_before / 2,
        "clear_inventory must reclaim space in-place ({inv_before} -> {inv_after})"
    );
    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn throttled_maintenance_sweeps_once_per_interval_heals_clock_jump_and_protects_sqlite_tmp() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();

    let runs_dir = dir.path().join("runs");
    let stale_run = runs_dir.join("run-crashed");
    std::fs::create_dir_all(&stale_run).unwrap();
    std::fs::write(stale_run.join("sync.db"), b"junk").unwrap();
    let sqlite_tmp = runs_dir.join("sqlite-tmp");
    std::fs::create_dir_all(&sqlite_tmp).unwrap();
    let crash_tmp = sqlite_tmp.join("etilqs_crashed_sort");
    std::fs::write(&crash_tmp, b"temp-sort-bytes").unwrap();
    // Backdate `crash_tmp` past the 24h safety floor so it is eligible when 0 runs are active.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&crash_tmp)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(48 * 3600))
        .unwrap();

    let locks_dir = dir.path().join("locks");
    let stale_lock = ProcessLock::try_acquire(&locks_dir, "old-scope").unwrap();
    let stale_lock_path = stale_lock.path().to_path_buf();
    drop(stale_lock);

    let now = now_unix_secs();
    actor
        .upsert_job(&make_job(
            "old-job",
            JobStatus::Completed,
            now - 60 * 86_400,
        ))
        .await
        .unwrap();
    actor
        .put_operation(&make_op(
            "exp-op",
            "other-job",
            "gcs",
            OperationState::Active,
            Some("https://gcs/u"),
            now - 40 * 86_400,
            Some(now - 35 * 86_400),
        ))
        .await
        .unwrap();

    // While an active `LazyRunDir` holds `.run.lock`, `sqlite-tmp` MUST NOT be swept.
    let active_run = LazyRunDir::new(runs_dir.clone(), "live-job");
    let _ = active_run.ensure_dir_async().await.unwrap();
    let policy_zero = MaintenancePolicy {
        min_interval: Duration::ZERO,
        lock_max_age: Duration::ZERO,
        run_min_age: Duration::ZERO,
        jobs: JobPrunePolicy {
            max_age: Duration::from_secs(30 * 86_400),
            keep_recent: 0,
            include_non_terminal: false,
            abandoned_after: None,
        },
        operations: OperationPrunePolicy::default(),
        prune_empty_inventories: true,
        empty_inventory_min_age: Duration::ZERO,
    };
    let r1 = run_throttled_maintenance(dir.path(), Some(&actor), &policy_zero)
        .await
        .unwrap();
    assert!(r1.ran);
    assert_eq!(r1.swept_runs, 1);
    assert_eq!(r1.swept_sqlite_tmp, 0);
    assert!(!stale_run.exists(), "stale run dir must be swept");
    assert!(
        crash_tmp.exists(),
        "sqlite-tmp file must NOT be swept while a live run holds .run.lock"
    );
    assert!(!stale_lock_path.exists(), "stale lock must be swept");
    assert_eq!(r1.pruned_jobs, 1);
    assert_eq!(r1.pruned_operations, 1);

    // Drop active run -> now >24h sqlite-tmp crash file is swept separately from `swept_runs`.
    drop(active_run);
    let r2 = run_throttled_maintenance(dir.path(), Some(&actor), &policy_zero)
        .await
        .unwrap();
    assert!(r2.ran);
    assert_eq!(r2.swept_runs, 0);
    assert_eq!(r2.swept_sqlite_tmp, 1);
    assert!(
        !crash_tmp.exists(),
        "orphaned >24h sqlite-tmp file must be swept once zero runs are active"
    );

    // With a 1-hour throttle interval, immediate subsequent call must be skipped.
    let policy_hourly = MaintenancePolicy::default();
    let r3 = run_throttled_maintenance(dir.path(), Some(&actor), &policy_hourly)
        .await
        .unwrap();
    assert!(!r3.ran, "second call inside min_interval must be throttled");

    // Simulate a backward wall-clock jump (future timestamp + future mtime on `.maintenance.lock`):
    // maintenance must run once and heal `.maintenance.lock` back to current time.
    let marker = dir.path().join(".maintenance.lock");
    let future_ts = now_unix_secs() + 86_400;
    std::fs::write(&marker, format!("{future_ts}\n")).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&marker)
        .unwrap()
        .set_modified(SystemTime::now() + Duration::from_secs(86_400))
        .unwrap();
    let r4 = run_throttled_maintenance(dir.path(), Some(&actor), &policy_hourly)
        .await
        .unwrap();
    assert!(
        r4.ran,
        "future timestamp from backward clock jump must self-heal"
    );
    let r5 = run_throttled_maintenance(dir.path(), Some(&actor), &policy_hourly)
        .await
        .unwrap();
    assert!(
        !r5.ran,
        "healed .maintenance.lock must resume throttling on subsequent call"
    );

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn in_memory_state_actor_supports_prune_inventories_parity() {
    let actor = StateActor::open_in_memory().unwrap();
    let scope = DeltaScope::new("mem_orphan", "p", "root", "root");
    actor
        .apply_change_batch(
            &scope,
            DeltaChangeBatch {
                expected_token: None,
                upserts: vec![DeltaNodeRecord {
                    file_id: "f1".into(),
                    parent_id: Some("root".into()),
                    raw_name: "x.txt".into(),
                    nfc_name: "x.txt".into(),
                    kind: EntryKind::File,
                    size: 1,
                    mtime_ns: 1,
                    md5: None,
                    trashed: false,
                    generation: 1,
                    updated_at: 10,
                }],
                remove_file_ids: vec![],
                evict_subtree_root_ids: vec![],
                new_start_page_token: Some("tok".into()),
                validated_at: None,
                updated_at: 10,
            },
        )
        .await
        .unwrap();

    let rep = actor
        .prune_inventories(Some(HashSet::new()), None, Duration::ZERO, false, 100)
        .await
        .unwrap();
    assert_eq!(rep.scanned, 1);
    assert_eq!(rep.removed_orphans, 1);
    assert!(actor.list_all_nodes(&scope).await.unwrap().is_empty());
    actor.shutdown().await.unwrap();
}

#[test]
fn immutable_uri_dry_run_handles_non_ascii_spaces_canonical_and_relative_paths() {
    let dir = TempDir::new().unwrap();
    let unicode_state = dir.path().join("测试_müller dir #1");
    let inv_dir = unicode_state.join("inventory");
    std::fs::create_dir_all(&inv_dir).unwrap();
    let db_path = inv_dir.join("shard #1 缓存.db");

    // Create a WAL-mode shard and cleanly close it so no `-wal`/`-shm` remains.
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE custom_nodes (remote_name TEXT, id TEXT, updated_at INTEGER);
         INSERT INTO custom_nodes VALUES ('keep_rem', '1', 100);",
    )
    .unwrap();
    let _ = checkpoint_wal(&conn);
    drop(conn);
    let _ = std::fs::remove_file(sqlite_companion_path(&db_path, "-wal"));
    let _ = std::fs::remove_file(sqlite_companion_path(&db_path, "-shm"));

    let old_mtime = SystemTime::now() - Duration::from_secs(60 * 86_400);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&db_path)
        .unwrap()
        .set_modified(old_mtime)
        .unwrap();
    let recorded_mtime = std::fs::metadata(&db_path).unwrap().modified().unwrap();

    // Both direct path and canonical path (which uses `\\?\C:\...` on Windows) must encode
    // cleanly into a valid `?immutable=1` URI and open via SQLite without creating sidecars.
    let canon_db = std::fs::canonicalize(&db_path).unwrap();
    for p in [&db_path, &canon_db] {
        let uri = path_to_immutable_sqlite_uri(p).expect("path must produce immutable URI");
        assert!(uri.ends_with("?immutable=1"), "unexpected uri: {uri}");
        let ro = Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .expect("SQLite must open percent-encoded UTF-8 immutable URI");
        let count: i64 = ro
            .query_row("SELECT COUNT(*) FROM custom_nodes", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        drop(ro);
    }

    // Dry-run idle prune must classify the shard without touching mtime or creating `-wal`/`-shm`.
    let rep = prune_inventory_dir(
        &inv_dir,
        None,
        Some(Duration::from_secs(30 * 86_400)),
        Duration::from_secs(60),
        true,
        now_unix_secs(),
        |_| {},
    )
    .unwrap();
    assert_eq!(rep.scanned, 1);
    assert_eq!(rep.removed_idle, 1);
    assert!(!sqlite_companion_path(&db_path, "-wal").exists());
    assert!(!sqlite_companion_path(&db_path, "-shm").exists());
    assert_eq!(
        std::fs::metadata(&db_path).unwrap().modified().unwrap(),
        recorded_mtime,
        "dry-run must preserve shard mtime on UTF-8 paths"
    );
}

#[tokio::test]
async fn throttled_maintenance_with_virtual_clock_preserves_virtual_future_ops_and_respects_interval()
 {
    let dir = TempDir::new().unwrap();
    let vstart = 1_700_000_000i64;
    let clock = VirtualClock::new(vstart);
    let actor = StateActor::open(dir.path()).unwrap();

    // Operation expires 7 days in the *virtual* future (long in the past relative to real wall time!).
    actor
        .put_operation(&make_op(
            "op-virtual-live",
            "job-virtual",
            "gcs",
            OperationState::Active,
            Some("sess-virtual"),
            vstart - 10,
            Some(vstart + 7 * 86_400),
        ))
        .await
        .unwrap();

    let policy = MaintenancePolicy {
        min_interval: Duration::from_secs(3600),
        ..MaintenancePolicy::default()
    };

    // Pass 1 at `vstart`: runs, stamps virtual timestamp, and MUST preserve the virtual-future op.
    let r1 = run_throttled_maintenance_with_clock(dir.path(), Some(&actor), &policy, &clock)
        .await
        .unwrap();
    assert!(r1.ran);
    assert_eq!(
        r1.pruned_operations, 0,
        "virtual-future Active op must NOT be pruned using real wall clock"
    );
    assert_eq!(actor.list_active_operations().await.unwrap().len(), 1);

    // Pass 2 at `vstart + 60s`: throttled by `.maintenance.lock` mtime & timestamp.
    clock.advance(Duration::from_secs(60));
    let r2 = run_throttled_maintenance_with_clock(dir.path(), Some(&actor), &policy, &clock)
        .await
        .unwrap();
    assert!(!r2.ran, "must stay throttled within virtual min_interval");

    // Pass 3 at `vstart + 40d`: past `min_interval`, and the session is abandoned (row and
    // local deadline both older than the 30-day `abandoned_after`).
    clock.advance(Duration::from_secs(40 * 86_400));
    let r3 = run_throttled_maintenance_with_clock(dir.path(), Some(&actor), &policy, &clock)
        .await
        .unwrap();
    assert!(r3.ran, "advancing VirtualClock past min_interval must run");
    assert_eq!(r3.pruned_operations, 1);
    assert!(actor.list_active_operations().await.unwrap().is_empty());

    actor.shutdown().await.unwrap();
}

#[tokio::test]
async fn phase3_r11_legacy_v1_shard_cleanup_auto_manual_dry_run_and_busy_lock() {
    let dir = TempDir::new().unwrap();
    let inv_dir = dir.path().join("inventory");
    std::fs::create_dir_all(&inv_dir).unwrap();

    // 1. Seed a populated active v3 shard (`scope_meta` + `delta_nodes`) that MUST survive.
    let actor = StateActor::open(dir.path()).unwrap();
    let now = 2_000_000_000i64;
    let active_scope = DeltaScope::new("gd_active", "u@example.com", "root", "root");
    actor
        .apply_change_batch(
            &active_scope,
            DeltaChangeBatch {
                expected_token: None,
                upserts: vec![DeltaNodeRecord {
                    file_id: "f-v3".into(),
                    parent_id: Some("root".into()),
                    raw_name: "keep.txt".into(),
                    nfc_name: "keep.txt".into(),
                    kind: EntryKind::File,
                    size: 128,
                    mtime_ns: 1,
                    md5: None,
                    trashed: false,
                    generation: 1,
                    updated_at: now,
                }],
                remove_file_ids: vec![],
                evict_subtree_root_ids: vec![],
                new_start_page_token: Some("tok-v3".into()),
                validated_at: Some(now),
                updated_at: now,
            },
        )
        .await
        .unwrap();
    actor.flush().await.unwrap();

    // 2. Create a populated legacy v1 shard (`gdrive_nodes` + `change_tokens`, NO `scope_meta`)
    //    belonging to the STILL-ACTIVE remote `gd_active` (with fresh mtime!).
    let legacy_path = inv_dir.join("legacy_v1_shard.db");
    {
        let c = Connection::open(&legacy_path).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE change_tokens (remote_name TEXT NOT NULL, token TEXT);
             CREATE TABLE gdrive_nodes (remote_name TEXT NOT NULL, file_id TEXT PRIMARY KEY);
             INSERT INTO change_tokens VALUES ('gd_active', 'old-tok-1');
             INSERT INTO gdrive_nodes VALUES ('gd_active', 'old-file-1');",
        )
        .unwrap();
    }
    let legacy_mtime_before = std::fs::metadata(&legacy_path).unwrap().modified().unwrap();

    // 3. Dry-run reports `removed_legacy == 1`, `total_removed() == 1`, and leaves file & mtime untouched.
    let active_set: HashSet<String> = ["gd_active".into()].into_iter().collect();
    let dry = prune_inventory_dir_standalone(
        dir.path(),
        Some(&active_set),
        None,
        Duration::from_secs(3600),
        true,
        now,
    )
    .unwrap();
    assert_eq!(dry.removed_legacy, 1);
    assert_eq!(dry.total_removed(), 1);
    assert!(dry.reclaimed_bytes > 0);
    assert!(legacy_path.exists(), "dry-run must not delete legacy shard");
    assert_eq!(
        std::fs::metadata(&legacy_path).unwrap().modified().unwrap(),
        legacy_mtime_before,
        "dry-run must not mutate legacy shard mtime"
    );

    // 4. Holding `<inventory_dir>/.gc.lock` skips legacy removal cleanly (`skipped_busy == 1`).
    let gc_lock = ProcessLock::try_acquire_file(&inv_dir.join(".gc.lock")).unwrap();
    let busy_gc = prune_inventory_dir_standalone(
        dir.path(),
        Some(&active_set),
        None,
        Duration::from_secs(3600),
        false,
        now,
    )
    .unwrap();
    assert_eq!(busy_gc.removed_legacy, 0);
    assert_eq!(busy_gc.skipped_busy, 1);
    assert!(legacy_path.exists());
    drop(gc_lock);

    // 5. Holding an open WAL connection to the legacy shard also skips it (`skipped_busy == 1`).
    let open_conn = Connection::open_with_flags(
        &legacy_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    // Execute one read so SQLite attaches the connection to WAL `-shm` (`WAL_DMS_LOCK`).
    let _: i64 = open_conn
        .query_row("SELECT COUNT(*) FROM gdrive_nodes", [], |r| r.get(0))
        .unwrap();
    let busy_wal = prune_inventory_dir_standalone(
        dir.path(),
        Some(&active_set),
        None,
        Duration::from_secs(3600),
        false,
        now,
    )
    .unwrap();
    assert_eq!(busy_wal.removed_legacy, 0);
    assert_eq!(busy_wal.skipped_busy, 1);
    assert!(legacy_path.exists());
    drop(open_conn);

    // 6. Automatic maintenance (even with default 1h `empty_inventory_min_age` and active remote)
    //    deletes the populated legacy v1 shard while keeping the active v3 shard intact!
    let clock = VirtualClock::new(now);
    let mrep = run_throttled_maintenance_with_clock(
        dir.path(),
        Some(&actor),
        &MaintenancePolicy::default(),
        &clock,
    )
    .await
    .unwrap();
    assert!(mrep.ran);
    assert_eq!(mrep.pruned_legacy_inventories, 1);
    assert!(
        !legacy_path.exists(),
        "automatic maintenance must delete legacy v1 shard"
    );
    assert_eq!(
        actor.list_all_nodes(&active_scope).await.unwrap().len(),
        1,
        "active v3 shard must remain intact"
    );

    actor.shutdown().await.unwrap();
}

/// Review 2026-12 finding 2: automatic maintenance must not prune a resumable upload row just
/// because its locally stamped `expires_at` passed. Backends such as OneDrive extend the
/// deadline server-side with every fragment, and only the backend can say at resume time
/// whether the session really expired.
#[tokio::test]
async fn r12_automatic_prune_keeps_resumable_session_with_stale_local_expiry() {
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let now = 2_000_000_000i64;

    // A job paused two hours ago; its OneDrive session was stamped with a deadline that has
    // passed locally (OneDrive extends it server-side with each fragment).
    actor
        .upsert_job(&make_job("paused-job", JobStatus::Paused, now - 2 * 3600))
        .await
        .unwrap();
    let paused_op = make_op(
        "op-paused-onedrive",
        "paused-job",
        "onedrive",
        OperationState::Active,
        Some("https://od/upload-session"),
        now - 2 * 3600,
        Some(now - 2 * 3600),
    );
    actor.put_operation(&paused_op).await.unwrap();

    let pruned = actor
        .prune_expired_operations(&OperationPrunePolicy::default(), now)
        .await
        .unwrap();
    assert_eq!(
        pruned, 0,
        "a resumable session must survive automatic pruning"
    );
    assert!(
        actor
            .get_operation_by_key(&paused_op.session_key)
            .await
            .unwrap()
            .is_some()
    );

    // A forward wall-clock jump of ten days makes every local deadline look expired; the row
    // must still survive because nothing says it was abandoned.
    let pruned_after_jump = actor
        .prune_expired_operations(&OperationPrunePolicy::default(), now + 10 * 86_400)
        .await
        .unwrap();
    assert_eq!(pruned_after_jump, 0);

    actor.shutdown().await.unwrap();
}

/// Review 2026-12 finding 4: neither automatic operation pruning nor job pruning may touch a
/// job whose liveness lock is held by a running process.
#[tokio::test]
async fn r12_pruning_never_touches_rows_of_a_running_job() {
    use crate::liveness::JobLock;
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let now = 2_000_000_000i64;

    actor
        .upsert_job(&make_job("job-live", JobStatus::Running, now - 60 * 86_400))
        .await
        .unwrap();
    actor
        .upsert_job(&make_job(
            "job-live-done",
            JobStatus::Completed,
            now - 60 * 86_400,
        ))
        .await
        .unwrap();
    actor
        .put_operation(&make_op(
            "op-live-abandoned",
            "job-live",
            "gcs",
            OperationState::Active,
            Some("sess"),
            now - 40 * 86_400,
            Some(now - 35 * 86_400),
        ))
        .await
        .unwrap();
    actor
        .put_operation(&make_op(
            "op-live-aborted",
            "job-live",
            "gcs",
            OperationState::Aborted,
            None,
            now - 2 * 86_400,
            None,
        ))
        .await
        .unwrap();

    let jobs_policy = JobPrunePolicy {
        max_age: Duration::from_secs(30 * 86_400),
        keep_recent: 0,
        include_non_terminal: true,
        abandoned_after: None,
    };
    let lock_live = JobLock::acquire(dir.path(), "job-live").await.unwrap();
    let lock_done = JobLock::acquire(dir.path(), "job-live-done").await.unwrap();

    assert_eq!(
        actor
            .prune_expired_operations(&OperationPrunePolicy::default(), now)
            .await
            .unwrap(),
        0
    );
    let preview = actor
        .prune_jobs_report(&jobs_policy, now, true, Vec::new())
        .await
        .unwrap();
    assert_eq!(preview.pruned, 0);
    assert_eq!(preview.skipped_running, vec!["job-live-done".to_string()]);
    let report = actor
        .prune_jobs_report(&jobs_policy, now, false, Vec::new())
        .await
        .unwrap();
    assert_eq!(report.pruned, 0);
    assert_eq!(report.skipped_running, vec!["job-live-done".to_string()]);
    assert_eq!(actor.list_active_operations().await.unwrap().len(), 2);
    assert!(actor.get_job("job-live-done").await.unwrap().is_some());

    drop(lock_live);
    drop(lock_done);
    assert_eq!(
        actor
            .prune_expired_operations(&OperationPrunePolicy::default(), now)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        actor.prune_jobs(&jobs_policy, now).await.unwrap(),
        2,
        "once no process runs them, both jobs go"
    );
    actor.shutdown().await.unwrap();
}

/// Review 2026-12 finding 5 (retention gaps): automatic job pruning also removes `failed`,
/// `paused` and interrupted `running` jobs once they are abandoned, never a running one.
#[tokio::test]
async fn r12_automatic_job_pruning_covers_abandoned_non_terminal_jobs() {
    use crate::liveness::JobLock;
    let dir = TempDir::new().unwrap();
    let actor = StateActor::open(dir.path()).unwrap();
    let now = 2_000_000_000i64;
    let ancient = now - 100 * 86_400;
    for (id, status, at) in [
        ("old-failed", JobStatus::Failed, ancient),
        ("old-paused", JobStatus::Paused, ancient),
        ("old-crashed", JobStatus::Running, ancient),
        ("old-running-live", JobStatus::Running, ancient),
        ("recent-failed", JobStatus::Failed, now - 10 * 86_400),
        ("old-done", JobStatus::Completed, now - 40 * 86_400),
    ] {
        actor.upsert_job(&make_job(id, status, at)).await.unwrap();
    }
    let _live = JobLock::acquire(dir.path(), "old-running-live")
        .await
        .unwrap();
    let policy = JobPrunePolicy {
        keep_recent: 0,
        ..JobPrunePolicy::default()
    };
    let report = actor
        .prune_jobs_report(&policy, now, false, Vec::new())
        .await
        .unwrap();
    assert_eq!(report.pruned, 4);
    assert_eq!(report.skipped_running, vec!["old-running-live".to_string()]);
    let left: HashSet<String> = actor
        .list_jobs(100)
        .await
        .unwrap()
        .into_iter()
        .map(|j| j.job_id)
        .collect();
    assert_eq!(
        left,
        HashSet::from(["old-running-live".to_string(), "recent-failed".to_string()])
    );
    actor.shutdown().await.unwrap();
}

fn r12_backdate_shard(path: &std::path::Path, age: Duration) {
    let when = SystemTime::now() - age;
    for suffix in ["", "-wal"] {
        let p = super::inventory::sqlite_companion_path(path, suffix);
        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&p) {
            f.set_modified(when).unwrap();
        }
    }
}

fn r12_baseline(pair_key: &str, name: &str) -> rship_core::state::BaselineRecord {
    rship_core::state::BaselineRecord {
        pair_key: pair_key.into(),
        nfc_path: RelPath::parse(name).unwrap(),
        kind: EntryKind::File,
        size: 3,
        src_mtime_ns: 1,
        dst_mtime_ns: 1,
        src_node_id: None,
        dst_node_id: None,
        dst_etag: None,
        hash_kind: None,
        hash_hex: None,
        updated_at: 1,
    }
}

/// Review 2026-12 finding 5: explicit baseline pruning selects shards by last use, skips pairs
/// in use by another process, removes the pair's `bisync_state`, and honours dry run.
#[tokio::test]
async fn r12_prune_baselines_by_last_use_skips_pairs_in_use_and_honours_dry_run() {
    use rship_core::state::{BisyncPairState, compute_pair_key};
    let dir = TempDir::new().unwrap();
    let now = now_unix_secs();
    let pair_old = compute_pair_key("local://a", "s3://backups/2026-01-01");
    let pair_recent = compute_pair_key("local://a", "s3://backups/2026-12-09");
    let pair_used = compute_pair_key("local://bisync-a", "local://bisync-b");
    let pair_orphan = compute_pair_key("local://never", "local://had-shard");
    let shard = |p: &str| dir.path().join("baselines").join(format!("{p}.db"));
    // Read `bisync_state` without an actor: actors take a pair lease on access.
    let has_bisync_state = |p: &str| -> bool {
        let conn = Connection::open_with_flags(
            dir.path().join("journal.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM bisync_state WHERE pair_key = ?1",
            [p],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
            == 1
    };

    {
        let writer = StateActor::open(dir.path()).unwrap();
        for pair in [&pair_old, &pair_recent, &pair_used] {
            writer
                .commit_verified_transfer(None, Some(&r12_baseline(pair, "f.txt")), "j", 3)
                .await
                .unwrap();
        }
        for pair in [&pair_old, &pair_orphan] {
            writer
                .upsert_bisync_state(&BisyncPairState {
                    pair_key: pair.clone(),
                    filter_hash: "h".into(),
                    last_a_files: 1,
                    last_b_files: 1,
                    updated_at: now - 100 * 86_400,
                })
                .await
                .unwrap();
        }
        writer.shutdown().await.unwrap();
    }
    assert_eq!(crate::maintenance::baseline_usage(dir.path()).shards, 3);

    // Another process is using `pair_used` (e.g. a long bisync that read its baseline).
    let user = StateActor::open(dir.path()).unwrap();
    assert!(
        user.get_baseline(&pair_used, &RelPath::parse("f.txt").unwrap())
            .await
            .unwrap()
            .is_some()
    );
    r12_backdate_shard(&shard(&pair_old), Duration::from_secs(60 * 86_400));
    r12_backdate_shard(&shard(&pair_used), Duration::from_secs(60 * 86_400));

    let gc = StateActor::open(dir.path()).unwrap();
    let dry = gc
        .prune_baselines(Duration::from_secs(30 * 86_400), now, true)
        .await
        .unwrap();
    assert_eq!(dry.scanned, 3);
    assert_eq!(
        dry.removed
            .iter()
            .map(|p| p.pair_key.clone())
            .collect::<Vec<_>>(),
        vec![pair_old.clone()]
    );
    assert!(dry.reclaimed_bytes > 0);
    assert_eq!(dry.skipped_in_use, 1);
    assert_eq!(dry.removed_orphan_bisync_states, 1);
    assert!(shard(&pair_old).exists(), "dry run must not delete");
    assert!(has_bisync_state(&pair_old));
    assert!(has_bisync_state(&pair_orphan));

    let real = gc
        .prune_baselines(Duration::from_secs(30 * 86_400), now, false)
        .await
        .unwrap();
    assert_eq!(real.removed.len(), 1);
    assert_eq!(real.skipped_in_use, 1);
    assert_eq!(real.removed_orphan_bisync_states, 1);
    assert!(real.errors.is_empty(), "{:?}", real.errors);
    assert!(!shard(&pair_old).exists());
    assert!(shard(&pair_used).exists());
    assert!(shard(&pair_recent).exists());
    assert!(!has_bisync_state(&pair_old));
    assert!(!has_bisync_state(&pair_orphan));

    // Once the user goes idle, its lease is released and the pair can be pruned.
    user.release_idle_baselines();
    user.flush().await.unwrap();
    let after_idle = gc
        .prune_baselines(Duration::from_secs(30 * 86_400), now, false)
        .await
        .unwrap();
    assert_eq!(after_idle.removed.len(), 1);
    assert!(!shard(&pair_used).exists());
    let usage = crate::maintenance::baseline_usage(dir.path());
    assert_eq!(usage.shards, 1);
    assert!(usage.bytes > 0);

    user.shutdown().await.unwrap();
    gc.shutdown().await.unwrap();
}
