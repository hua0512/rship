//! Dedicated single-scope v2 delta inventory actor thread (`rship-inventory-actor`),
//! compact bitpacked node encoding, Shadow Generation MVCC staging, and Token CAS commits.
//!
//! Isolating inventory shards onto their own worker thread guarantees that large
//! bootstraps, chunked old-generation sweeps, or cross-process SQLite `busy_timeout`
//! waits NEVER cause head-of-line blocking on `journal.db` or `baselines/*.db`.

use rship_core::state::{
    BootstrapChunkResult, BootstrapSession, DeltaChangeBatch, DeltaCommitOutcome, DeltaNodeRecord,
    DeltaScope,
};
use rship_core::types::{EntryKind, HashKind};
use rship_core::{Error, Result};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc as std_mpsc;
use std::time::Duration;
use tokio::sync::oneshot;

use super::{
    MAX_OPEN_SHARD_CONNS, ShardEntry, StorageMode, checkpoint_wal, evict_oldest_shard,
    shard_filename, shard_stem,
};
use crate::maintenance::{
    InventoryPruneAction, InventoryPruneReport, classify_inventory_shard,
    delete_remote_inventories_inner, delete_remote_rows_in_conn, inspect_inventory_conn_with_need,
    maybe_vacuum_conn, prune_inventory_dir,
};
use crate::schema::{
    FLAG_DELTA_TRASHED, STATE_DB_BUSY_TIMEOUT, configure_inventory_db, decode_entry_meta,
    encode_entry_meta,
};

/// Maximum rows deleted per transaction when reclaiming inactive Shadow Generations so
/// WAL growth and writer lock hold times stay bounded on 500K+ node shards.
const CHUNKED_DELETE_LIMIT: i64 = 5_000;

pub(super) enum InvCmd {
    GetChangeToken(DeltaScope, oneshot::Sender<Result<Option<String>>>),
    ApplyChangeBatchCas(
        DeltaScope,
        DeltaChangeBatch,
        oneshot::Sender<Result<DeltaCommitOutcome>>,
    ),
    GetNode(
        DeltaScope,
        String,
        oneshot::Sender<Result<Option<DeltaNodeRecord>>>,
    ),
    GetNodesBatch(
        DeltaScope,
        Vec<String>,
        oneshot::Sender<Result<HashMap<String, DeltaNodeRecord>>>,
    ),
    ListChildren(
        DeltaScope,
        String,
        oneshot::Sender<Result<Vec<DeltaNodeRecord>>>,
    ),
    GetActiveGeneration(DeltaScope, oneshot::Sender<Result<Option<i64>>>),
    ListChildrenAtGeneration(
        DeltaScope,
        i64,
        String,
        oneshot::Sender<Result<Option<Vec<DeltaNodeRecord>>>>,
    ),
    FindChildrenByName(
        DeltaScope,
        String,
        String,
        oneshot::Sender<Result<Vec<DeltaNodeRecord>>>,
    ),
    ListAllNodes(DeltaScope, oneshot::Sender<Result<Vec<DeltaNodeRecord>>>),
    ClearInventory(DeltaScope, oneshot::Sender<Result<()>>),
    BeginBootstrap(DeltaScope, i64, oneshot::Sender<Result<BootstrapSession>>),
    WriteBootstrapChunk(
        DeltaScope,
        i64,
        Vec<DeltaNodeRecord>,
        oneshot::Sender<Result<BootstrapChunkResult>>,
    ),
    CommitBootstrap {
        scope: DeltaScope,
        session: BootstrapSession,
        start_page_token: Option<String>,
        updated_at: i64,
        reply: oneshot::Sender<Result<DeltaCommitOutcome>>,
    },
    AbortBootstrap(DeltaScope, i64, oneshot::Sender<Result<()>>),
    PruneInactiveGenerations(DeltaScope, oneshot::Sender<Result<usize>>),
    GetOverflowedAt(DeltaScope, oneshot::Sender<Result<Option<i64>>>),
    MarkOverflowed(DeltaScope, i64, oneshot::Sender<Result<()>>),
    DeleteRemoteInventories {
        remote_name: String,
        reply: oneshot::Sender<Result<usize>>,
    },
    PruneInventories {
        active_remotes: Option<HashSet<String>>,
        max_idle_age: Option<Duration>,
        empty_min_age: Duration,
        dry_run: bool,
        now_unix_secs: i64,
        reply: oneshot::Sender<Result<InventoryPruneReport>>,
    },
    Flush(oneshot::Sender<Result<()>>),
    Shutdown(oneshot::Sender<Result<()>>),
}

pub(super) struct InventoryActorState {
    pub(super) storage: StorageMode,
    pub(super) inventories: HashMap<String, ShardEntry>,
    pub(super) tick: u64,
}

impl InventoryActorState {
    pub(super) fn new(storage: StorageMode) -> Self {
        Self {
            storage,
            inventories: HashMap::new(),
            tick: 0,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn inventory_path(&self, key: &str) -> Option<PathBuf> {
        match &self.storage {
            StorageMode::Disk(root) => Some(root.join("inventory").join(shard_filename(key))),
            StorageMode::Memory => None,
        }
    }

    fn get_inventory_conn_existing(
        &mut self,
        scope: &DeltaScope,
    ) -> Result<Option<&mut Connection>> {
        let key = inventory_shard_key(scope);
        if self.inventories.contains_key(&key) {
            let t = self.next_tick();
            let entry = self.inventories.get_mut(&key).unwrap();
            entry.last_used = t;
            return Ok(Some(&mut entry.conn));
        }
        let Some(path) = self.inventory_path(&key) else {
            return Ok(None);
        };
        if !path.exists() {
            return Ok(None);
        }
        self.open_inventory_conn_inner(scope, false)
    }

    fn open_inventory_conn(&mut self, scope: &DeltaScope) -> Result<&mut Connection> {
        self.open_inventory_conn_inner(scope, true)?
            .ok_or_else(|| Error::state_store("failed to open inventory shard"))
    }

    fn open_inventory_conn_inner(
        &mut self,
        scope: &DeltaScope,
        create: bool,
    ) -> Result<Option<&mut Connection>> {
        let key = inventory_shard_key(scope);
        if self.inventories.contains_key(&key) {
            let t = self.next_tick();
            let entry = self.inventories.get_mut(&key).unwrap();
            entry.last_used = t;
            return Ok(Some(&mut entry.conn));
        }

        if matches!(self.storage, StorageMode::Disk(_))
            && self.inventories.len() >= MAX_OPEN_SHARD_CONNS
        {
            evict_oldest_shard(&mut self.inventories);
        }

        let conn = match self.inventory_path(&key) {
            Some(path) => {
                if create && let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        Error::io(format!("create inventory dir `{}`", parent.display()), e)
                    })?;
                }
                // Coordinate briefly with `<inventory_dir>/.gc.lock` so a concurrent GC pass
                // cannot unlink this shard between opening it and establishing WAL `-shm` locks.
                let gc_guard = if let Some(parent) = path.parent()
                    && parent.is_dir()
                {
                    let gc_lock_path = parent.join(".gc.lock");
                    let mut acquired = None;
                    for attempt in 0..40u32 {
                        match crate::lock::ProcessLock::try_acquire_file(&gc_lock_path) {
                            Ok(lock) => {
                                acquired = Some(lock);
                                break;
                            }
                            Err(_) if attempt + 1 < 40 => {
                                std::thread::sleep(Duration::from_millis(25));
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    acquired
                } else {
                    None
                };
                if !create && !path.exists() {
                    drop(gc_guard);
                    return Ok(None);
                }
                let c = Connection::open(&path).map_err(|e| {
                    Error::state_store(format!("open inventory db `{}`: {e}", path.display()))
                })?;
                configure_inventory_db(&c)?;
                drop(gc_guard);
                c
            }
            None => {
                if !create {
                    return Ok(None);
                }
                let c = Connection::open_in_memory()
                    .map_err(|e| Error::state_store(format!("open mem inventory db: {e}")))?;
                configure_inventory_db(&c)?;
                c
            }
        };

        let t = self.next_tick();
        self.inventories
            .insert(key.clone(), ShardEntry { conn, last_used: t });
        Ok(Some(&mut self.inventories.get_mut(&key).unwrap().conn))
    }

    fn close_inventory_by_path(&mut self, target: &Path) {
        let Some(stem) = target.file_stem().and_then(|s| s.to_str()) else {
            return;
        };
        let keys_to_close: Vec<String> = self
            .inventories
            .keys()
            .filter(|k| shard_stem(k) == stem)
            .cloned()
            .collect();
        for key in keys_to_close {
            if let Some(entry) = self.inventories.remove(&key) {
                let _ = checkpoint_wal(&entry.conn);
            }
        }
    }

    fn checkpoint_all(&mut self) -> Result<()> {
        let mut first_err: Option<Error> = None;
        for shard in self.inventories.values() {
            if let Err(e) = checkpoint_wal(&shard.conn)
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

pub(super) fn inventory_shard_key(scope: &DeltaScope) -> String {
    let mut h = Sha256::new();
    h.update(b"v2\0");
    h.update(scope.remote_name.as_bytes());
    h.update([0u8]);
    h.update(scope.principal.as_bytes());
    h.update([0u8]);
    h.update(scope.corpus_id.as_bytes());
    h.update([0u8]);
    h.update(scope.root_id.as_bytes());
    h.update([0u8]);
    h.update(scope.view_flags.as_bytes());
    hex::encode(h.finalize())
}

pub(super) fn inventory_actor_loop(mut state: InventoryActorState, rx: std_mpsc::Receiver<InvCmd>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            InvCmd::GetChangeToken(scope, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => query_change_token(conn),
                    Ok(None) => Ok(None),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::ApplyChangeBatchCas(scope, batch, reply) => {
                let res = apply_change_batch_cas_impl(&mut state, &scope, batch);
                let _ = reply.send(res);
            }
            InvCmd::GetNode(scope, file_id, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => query_delta_node(conn, &file_id),
                    Ok(None) => Ok(None),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::GetNodesBatch(scope, file_ids, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => query_delta_nodes_batch(conn, &file_ids),
                    Ok(None) => Ok(HashMap::new()),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::ListChildren(scope, parent_id, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => query_delta_children(conn, &parent_id),
                    Ok(None) => Ok(Vec::new()),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::GetActiveGeneration(scope, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => query_active_generation(conn),
                    Ok(None) => Ok(None),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::ListChildrenAtGeneration(scope, generation, parent_id, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => {
                        query_delta_children_at_generation(conn, generation, &parent_id)
                    }
                    Ok(None) => Ok(None),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::FindChildrenByName(scope, parent_id, name, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => query_delta_children_by_name(conn, &parent_id, &name),
                    Ok(None) => Ok(Vec::new()),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::ListAllNodes(scope, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => query_all_delta_nodes(conn),
                    Ok(None) => Ok(Vec::new()),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::ClearInventory(scope, reply) => {
                let res = clear_inventory_impl(&mut state, &scope);
                let _ = reply.send(res);
            }
            InvCmd::BeginBootstrap(scope, updated_at, reply) => {
                let res = begin_bootstrap_impl(&mut state, &scope, updated_at);
                let _ = reply.send(res);
            }
            InvCmd::WriteBootstrapChunk(scope, generation, nodes, reply) => {
                let res = write_bootstrap_chunk_impl(&mut state, &scope, generation, &nodes);
                let _ = reply.send(res);
            }
            InvCmd::CommitBootstrap {
                scope,
                session,
                start_page_token,
                updated_at,
                reply,
            } => {
                let res = commit_bootstrap_impl(
                    &mut state,
                    &scope,
                    &session,
                    start_page_token,
                    updated_at,
                );
                let _ = reply.send(res);
            }
            InvCmd::AbortBootstrap(scope, generation, reply) => {
                let res = abort_bootstrap_impl(&mut state, &scope, generation);
                let _ = reply.send(res);
            }
            InvCmd::PruneInactiveGenerations(scope, reply) => {
                let res = prune_inactive_generations_impl(&mut state, &scope);
                let _ = reply.send(res);
            }
            InvCmd::GetOverflowedAt(scope, reply) => {
                let res = match state.get_inventory_conn_existing(&scope) {
                    Ok(Some(conn)) => query_overflowed_at(conn),
                    Ok(None) => Ok(None),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            InvCmd::MarkOverflowed(scope, now_unix_secs, reply) => {
                let res = mark_overflowed_impl(&mut state, &scope, now_unix_secs);
                let _ = reply.send(res);
            }
            InvCmd::DeleteRemoteInventories { remote_name, reply } => {
                let res = match state.storage.clone_disk_root() {
                    Some(root) => delete_remote_inventories_inner(
                        &root.join("inventory"),
                        &remote_name,
                        |p| state.close_inventory_by_path(p),
                    ),
                    None => delete_remote_inventories_in_memory(&mut state, &remote_name),
                };
                let _ = reply.send(res);
            }
            InvCmd::PruneInventories {
                active_remotes,
                max_idle_age,
                empty_min_age,
                dry_run,
                now_unix_secs,
                reply,
            } => {
                let res = match state.storage.clone_disk_root() {
                    Some(root) => prune_inventory_dir(
                        &root.join("inventory"),
                        active_remotes.as_ref(),
                        max_idle_age,
                        empty_min_age,
                        dry_run,
                        now_unix_secs,
                        |p| state.close_inventory_by_path(p),
                    ),
                    None => prune_inventories_in_memory(
                        &mut state,
                        active_remotes.as_ref(),
                        max_idle_age,
                        dry_run,
                        now_unix_secs,
                    ),
                };
                let _ = reply.send(res);
            }
            InvCmd::Flush(reply) => {
                let _ = reply.send(state.checkpoint_all());
            }
            InvCmd::Shutdown(reply) => {
                let _ = reply.send(state.checkpoint_all());
                return;
            }
        }
    }
    let _ = state.checkpoint_all();
}

struct EncodedDeltaNode<'a> {
    raw_name: Option<&'a str>,
    flags: i64,
    etag: Option<&'a str>,
    hash_blob: Option<Vec<u8>>,
    extra_meta: Option<&'a str>,
}

fn encode_delta_node<'a>(n: &'a DeltaNodeRecord) -> EncodedDeltaNode<'a> {
    let raw_name = (n.raw_name != n.nfc_name).then_some(n.raw_name.as_str());
    let (mut flags, etag, hash_blob, extra_meta) = if n.kind == EntryKind::Symlink {
        // Shortcut metadata payload (e.g. GDrive `shortcut:f:<target_id>`) lives in `extra_meta`.
        let (f, _, _) = encode_entry_meta(n.kind, None, None, None);
        (f, None, None, n.md5.as_deref())
    } else if let Some(ref md5) = n.md5 {
        let (f, et, blob) = encode_entry_meta(
            n.kind,
            Some(md5.as_str()),
            Some(HashKind::Md5),
            Some(md5.as_str()),
        );
        (f, et, blob, None)
    } else {
        let (f, _, _) = encode_entry_meta(n.kind, None, None, None);
        (f, None, None, None)
    };
    if n.trashed {
        flags |= FLAG_DELTA_TRASHED;
    }
    EncodedDeltaNode {
        raw_name,
        flags,
        etag,
        hash_blob,
        extra_meta,
    }
}

fn map_delta_node(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeltaNodeRecord> {
    let generation: i64 = row.get(0)?;
    let file_id: String = row.get(1)?;
    let parent_id: Option<String> = row.get(2)?;
    let nfc_name: String = row.get(3)?;
    let raw_name_opt: Option<String> = row.get(4)?;
    let flags: i64 = row.get(5)?;
    let size: i64 = row.get(6)?;
    let mtime_ns: i64 = row.get(7)?;
    let etag: Option<String> = row.get(8)?;
    let hash_blob: Option<Vec<u8>> = row.get(9)?;
    let extra_meta: Option<String> = row.get(10)?;
    let updated_at: i64 = row.get(11)?;

    let trashed = (flags & FLAG_DELTA_TRASHED) != 0;
    let (kind, decoded_etag, decoded_checksum) = decode_entry_meta(flags, etag, hash_blob);
    let md5 = if kind == EntryKind::Symlink {
        extra_meta
    } else {
        decoded_checksum.map(|c| c.hex).or(decoded_etag)
    };
    let raw_name = raw_name_opt.unwrap_or_else(|| nfc_name.clone());

    Ok(DeltaNodeRecord {
        file_id,
        parent_id,
        raw_name,
        nfc_name,
        kind,
        size: size.max(0) as u64,
        mtime_ns,
        md5,
        trashed,
        generation,
        updated_at,
    })
}

fn ensure_scope_meta_row(
    tx: &rusqlite::Transaction<'_>,
    scope: &DeltaScope,
    updated_at: i64,
) -> Result<(i64, i64, Option<String>)> {
    let fingerprint = inventory_shard_key(scope);
    tx.execute(
        "INSERT OR IGNORE INTO scope_meta (
            id, remote_name, scope_fingerprint, token, active_generation, last_allocated_gen, overflowed_at, updated_at
        ) VALUES (1, ?1, ?2, NULL, 0, 0, NULL, ?3)",
        params![scope.remote_name, fingerprint, updated_at],
    )
    .map_err(|e| Error::state_store(format!("ensure scope_meta row: {e}")))?;

    tx.query_row(
        "SELECT active_generation, last_allocated_gen, token FROM scope_meta WHERE id = 1",
        [],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        },
    )
    .map_err(|e| Error::state_store(format!("read scope_meta row: {e}")))
}

fn apply_change_batch_cas_impl(
    state: &mut InventoryActorState,
    scope: &DeltaScope,
    batch: DeltaChangeBatch,
) -> Result<DeltaCommitOutcome> {
    let conn = state.open_inventory_conn(scope)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin inventory tx: {e}")))?;

    let (mut active_gen, last_alloc, cur_token) =
        ensure_scope_meta_row(&tx, scope, batch.updated_at)?;

    if let Some(ref expected) = batch.expected_token
        && cur_token.as_deref() != Some(expected.as_str())
    {
        drop(tx);
        return Ok(DeltaCommitOutcome::StaleToken {
            current_token: cur_token,
        });
    }

    if active_gen == 0 {
        active_gen = last_alloc.saturating_add(1);
        tx.execute(
            "UPDATE scope_meta SET active_generation = ?1, last_allocated_gen = ?1, updated_at = ?2 WHERE id = 1",
            params![active_gen, batch.updated_at],
        )
        .map_err(|e| Error::state_store(format!("initialize active_generation: {e}")))?;
    }

    for root_id in &batch.evict_subtree_root_ids {
        tx.execute(
            "WITH RECURSIVE sub(fid) AS (
                VALUES (?2)
                UNION
                SELECT n.file_id FROM delta_nodes n
                JOIN sub s ON n.parent_id = s.fid
                WHERE n.generation = ?1
            )
            DELETE FROM delta_nodes
            WHERE generation = ?1 AND file_id IN (SELECT fid FROM sub)",
            params![active_gen, root_id],
        )
        .map_err(|e| Error::state_store(format!("evict delta subtree `{root_id}`: {e}")))?;
    }

    for fid in &batch.remove_file_ids {
        tx.execute(
            "DELETE FROM delta_nodes WHERE generation = ?1 AND file_id = ?2",
            params![active_gen, fid],
        )
        .map_err(|e| Error::state_store(format!("delete delta node `{fid}`: {e}")))?;
    }

    if !batch.upserts.is_empty() {
        let mut stmt = tx
            .prepare_cached(
                "INSERT INTO delta_nodes (
                    generation, file_id, parent_id, nfc_name, raw_name, flags,
                    size, mtime_ns, etag, hash_blob, extra_meta, updated_at
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
                ON CONFLICT(generation, file_id) DO UPDATE SET
                    parent_id = excluded.parent_id,
                    nfc_name = excluded.nfc_name,
                    raw_name = excluded.raw_name,
                    flags = excluded.flags,
                    size = excluded.size,
                    mtime_ns = excluded.mtime_ns,
                    etag = excluded.etag,
                    hash_blob = excluded.hash_blob,
                    extra_meta = excluded.extra_meta,
                    updated_at = excluded.updated_at",
            )
            .map_err(|e| Error::state_store(format!("prepare upsert delta node: {e}")))?;
        for n in &batch.upserts {
            let enc = encode_delta_node(n);
            stmt.execute(params![
                active_gen,
                n.file_id,
                n.parent_id.as_deref(),
                n.nfc_name,
                enc.raw_name,
                enc.flags,
                n.size as i64,
                n.mtime_ns,
                enc.etag,
                enc.hash_blob.as_deref(),
                enc.extra_meta,
                n.updated_at,
            ])
            .map_err(|e| Error::state_store(format!("upsert delta node: {e}")))?;
        }
    }

    if let Some(tok) = &batch.new_start_page_token {
        tx.execute(
            "UPDATE scope_meta SET token = ?1, overflowed_at = NULL, updated_at = ?2 WHERE id = 1",
            params![tok, batch.updated_at],
        )
        .map_err(|e| Error::state_store(format!("update scope_meta token: {e}")))?;
    } else if !batch.upserts.is_empty()
        || !batch.remove_file_ids.is_empty()
        || !batch.evict_subtree_root_ids.is_empty()
    {
        tx.execute(
            "UPDATE scope_meta SET updated_at = ?1 WHERE id = 1",
            params![batch.updated_at],
        )
        .map_err(|e| Error::state_store(format!("touch scope_meta updated_at: {e}")))?;
    }

    tx.commit()
        .map_err(|e| Error::state_store(format!("commit inventory tx: {e}")))?;
    Ok(DeltaCommitOutcome::Applied)
}

fn begin_bootstrap_impl(
    state: &mut InventoryActorState,
    scope: &DeltaScope,
    updated_at: i64,
) -> Result<BootstrapSession> {
    let conn = state.open_inventory_conn(scope)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin bootstrap tx: {e}")))?;
    let (active_gen, last_alloc, cur_token) = ensure_scope_meta_row(&tx, scope, updated_at)?;
    let my_gen = last_alloc.saturating_add(1);
    tx.execute(
        "UPDATE scope_meta SET last_allocated_gen = ?1, updated_at = ?2 WHERE id = 1",
        params![my_gen, updated_at],
    )
    .map_err(|e| Error::state_store(format!("allocate bootstrap generation: {e}")))?;
    tx.commit()
        .map_err(|e| Error::state_store(format!("commit begin bootstrap tx: {e}")))?;
    Ok(BootstrapSession {
        generation: my_gen,
        expected_active_generation: active_gen,
        expected_token: cur_token,
    })
}

fn write_bootstrap_chunk_impl(
    state: &mut InventoryActorState,
    scope: &DeltaScope,
    generation: i64,
    nodes: &[DeltaNodeRecord],
) -> Result<BootstrapChunkResult> {
    if nodes.is_empty() {
        return Ok(BootstrapChunkResult::default());
    }
    let conn = state.open_inventory_conn(scope)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin bootstrap chunk tx: {e}")))?;
    let mut inserted = 0usize;
    let mut new_dir_ids = Vec::new();
    {
        let mut stmt = tx
            .prepare_cached(
                "INSERT OR IGNORE INTO delta_nodes (
                    generation, file_id, parent_id, nfc_name, raw_name, flags,
                    size, mtime_ns, etag, hash_blob, extra_meta, updated_at
                ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            )
            .map_err(|e| Error::state_store(format!("prepare bootstrap insert: {e}")))?;
        for n in nodes {
            let enc = encode_delta_node(n);
            let changed = stmt
                .execute(params![
                    generation,
                    n.file_id,
                    n.parent_id.as_deref(),
                    n.nfc_name,
                    enc.raw_name,
                    enc.flags,
                    n.size as i64,
                    n.mtime_ns,
                    enc.etag,
                    enc.hash_blob.as_deref(),
                    enc.extra_meta,
                    n.updated_at,
                ])
                .map_err(|e| Error::state_store(format!("bootstrap insert node: {e}")))?;
            if changed > 0 {
                inserted += 1;
                if n.kind == EntryKind::Directory {
                    new_dir_ids.push(n.file_id.clone());
                }
            }
        }
    }
    tx.commit()
        .map_err(|e| Error::state_store(format!("commit bootstrap chunk tx: {e}")))?;
    Ok(BootstrapChunkResult {
        inserted,
        new_dir_ids,
    })
}

fn delete_generation_chunked(conn: &mut Connection, generation: i64) -> Result<usize> {
    let mut total = 0usize;
    loop {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| Error::state_store(format!("begin chunk delete gen tx: {e}")))?;
        let deleted = tx
            .execute(
                "DELETE FROM delta_nodes
                 WHERE rowid IN (
                     SELECT rowid FROM delta_nodes WHERE generation = ?1 LIMIT ?2
                 )",
                params![generation, CHUNKED_DELETE_LIMIT],
            )
            .map_err(|e| Error::state_store(format!("chunk delete gen {generation}: {e}")))?;
        tx.commit()
            .map_err(|e| Error::state_store(format!("commit chunk delete gen tx: {e}")))?;
        total += deleted;
        if deleted < CHUNKED_DELETE_LIMIT as usize {
            break;
        }
    }
    Ok(total)
}

fn commit_bootstrap_impl(
    state: &mut InventoryActorState,
    scope: &DeltaScope,
    session: &BootstrapSession,
    start_page_token: Option<String>,
    updated_at: i64,
) -> Result<DeltaCommitOutcome> {
    let conn = state.open_inventory_conn(scope)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin commit bootstrap tx: {e}")))?;
    let changed = tx
        .execute(
            "UPDATE scope_meta
             SET active_generation = ?1,
                 token = ?2,
                 overflowed_at = NULL,
                 updated_at = ?3
             WHERE id = 1
               AND active_generation = ?4
               AND token IS ?5",
            params![
                session.generation,
                start_page_token.as_deref(),
                updated_at,
                session.expected_active_generation,
                session.expected_token.as_deref(),
            ],
        )
        .map_err(|e| Error::state_store(format!("cas activate bootstrap generation: {e}")))?;

    if changed == 0 {
        let current_token = tx
            .query_row("SELECT token FROM scope_meta WHERE id = 1", [], |r| {
                r.get::<_, Option<String>>(0)
            })
            .optional()
            .map_err(|e| Error::state_store(format!("read current token after cas miss: {e}")))?
            .flatten();
        tx.commit()
            .map_err(|e| Error::state_store(format!("commit cas miss tx: {e}")))?;
        let _ = delete_generation_chunked(conn, session.generation);
        return Ok(DeltaCommitOutcome::StaleToken { current_token });
    }

    tx.commit()
        .map_err(|e| Error::state_store(format!("commit bootstrap activation tx: {e}")))?;
    Ok(DeltaCommitOutcome::Applied)
}

fn abort_bootstrap_impl(
    state: &mut InventoryActorState,
    scope: &DeltaScope,
    generation: i64,
) -> Result<()> {
    if let Some(conn) = state.get_inventory_conn_existing(scope)? {
        let active_gen = query_active_generation(conn)?;
        if active_gen != Some(generation) {
            let _ = delete_generation_chunked(conn, generation)?;
        }
    }
    Ok(())
}

fn prune_inactive_generations_impl(
    state: &mut InventoryActorState,
    scope: &DeltaScope,
) -> Result<usize> {
    let Some(conn) = state.get_inventory_conn_existing(scope)? else {
        return Ok(0);
    };
    let active_gen = query_active_generation(conn)?.unwrap_or(0);
    let mut total = 0usize;
    loop {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| Error::state_store(format!("begin prune inactive gen tx: {e}")))?;
        let deleted = tx
            .execute(
                "DELETE FROM delta_nodes
                 WHERE rowid IN (
                     SELECT rowid FROM delta_nodes WHERE generation != ?1 LIMIT ?2
                 )",
                params![active_gen, CHUNKED_DELETE_LIMIT],
            )
            .map_err(|e| Error::state_store(format!("prune inactive generations: {e}")))?;
        tx.commit()
            .map_err(|e| Error::state_store(format!("commit prune inactive gen tx: {e}")))?;
        total += deleted;
        if deleted < CHUNKED_DELETE_LIMIT as usize {
            break;
        }
    }
    if total > 0 {
        let _ = maybe_vacuum_conn(conn, 64, 0.50, false, STATE_DB_BUSY_TIMEOUT);
    }
    Ok(total)
}

fn clear_inventory_impl(state: &mut InventoryActorState, scope: &DeltaScope) -> Result<()> {
    if let Some(conn) = state.get_inventory_conn_existing(scope)? {
        // Step 1: Atomically deactivate the snapshot BEFORE deleting any rows so concurrent
        // readers or a mid-clear crash can never observe a partially-deleted active generation,
        // while preserving `remote_name` (for orphan ownership) and monotonic `last_allocated_gen`.
        {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| Error::state_store(format!("begin deactivate scope_meta tx: {e}")))?;
            tx.execute(
                "UPDATE scope_meta
                 SET active_generation = 0,
                     token = NULL,
                     overflowed_at = NULL
                 WHERE id = 1",
                [],
            )
            .map_err(|e| Error::state_store(format!("deactivate scope_meta: {e}")))?;
            tx.commit()
                .map_err(|e| Error::state_store(format!("commit deactivate scope_meta tx: {e}")))?;
        }
        loop {
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| Error::state_store(format!("begin clear inventory tx: {e}")))?;
            let deleted = tx
                .execute(
                    "DELETE FROM delta_nodes
                     WHERE rowid IN (SELECT rowid FROM delta_nodes LIMIT ?1)",
                    params![CHUNKED_DELETE_LIMIT],
                )
                .map_err(|e| Error::state_store(format!("clear delta nodes: {e}")))?;
            tx.commit()
                .map_err(|e| Error::state_store(format!("commit clear delta nodes tx: {e}")))?;
            if deleted < CHUNKED_DELETE_LIMIT as usize {
                break;
            }
        }
        let _ = maybe_vacuum_conn(conn, 64, 0.50, false, STATE_DB_BUSY_TIMEOUT);
    }
    Ok(())
}

fn mark_overflowed_impl(
    state: &mut InventoryActorState,
    scope: &DeltaScope,
    now_unix_secs: i64,
) -> Result<()> {
    let conn = state.open_inventory_conn(scope)?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| Error::state_store(format!("begin mark overflowed tx: {e}")))?;
    let _ = ensure_scope_meta_row(&tx, scope, now_unix_secs)?;
    // Atomically invalidate any stale snapshot/cursor while preserving monotonic `last_allocated_gen`.
    tx.execute(
        "UPDATE scope_meta
         SET overflowed_at = ?1,
             active_generation = 0,
             token = NULL,
             updated_at = ?1
         WHERE id = 1",
        params![now_unix_secs],
    )
    .map_err(|e| Error::state_store(format!("update overflowed_at: {e}")))?;
    tx.commit()
        .map_err(|e| Error::state_store(format!("commit mark overflowed tx: {e}")))?;
    Ok(())
}

fn query_active_generation(conn: &Connection) -> Result<Option<i64>> {
    let mut stmt = conn
        .prepare_cached("SELECT active_generation FROM scope_meta WHERE id = 1")
        .map_err(|e| Error::state_store(format!("prepare get active_generation: {e}")))?;
    let gen_opt: Option<i64> = stmt
        .query_row([], |r| r.get(0))
        .optional()
        .map_err(|e| Error::state_store(format!("get active_generation: {e}")))?;
    Ok(gen_opt.filter(|&g| g > 0))
}

fn query_change_token(conn: &Connection) -> Result<Option<String>> {
    let mut stmt = conn
        .prepare_cached("SELECT token FROM scope_meta WHERE id = 1")
        .map_err(|e| Error::state_store(format!("prepare get change token: {e}")))?;
    stmt.query_row([], |r| r.get::<_, Option<String>>(0))
        .optional()
        .map(Option::flatten)
        .map_err(|e| Error::state_store(format!("get change token: {e}")))
}

fn query_overflowed_at(conn: &Connection) -> Result<Option<i64>> {
    let mut stmt = conn
        .prepare_cached("SELECT overflowed_at FROM scope_meta WHERE id = 1")
        .map_err(|e| Error::state_store(format!("prepare get overflowed_at: {e}")))?;
    stmt.query_row([], |r| r.get::<_, Option<i64>>(0))
        .optional()
        .map(Option::flatten)
        .map_err(|e| Error::state_store(format!("get overflowed_at: {e}")))
}

const SELECT_DELTA_NODE_COLS: &str = "generation, file_id, parent_id, nfc_name, raw_name, flags, size, mtime_ns, etag, hash_blob, extra_meta, updated_at";

fn query_delta_node(conn: &Connection, file_id: &str) -> Result<Option<DeltaNodeRecord>> {
    let Some(gen_id) = query_active_generation(conn)? else {
        return Ok(None);
    };
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {SELECT_DELTA_NODE_COLS} FROM delta_nodes WHERE generation = ?1 AND file_id = ?2"
        ))
        .map_err(|e| Error::state_store(format!("prepare get delta node: {e}")))?;
    stmt.query_row(params![gen_id, file_id], map_delta_node)
        .optional()
        .map_err(|e| Error::state_store(format!("get delta node: {e}")))
}

fn query_delta_nodes_batch(
    conn: &Connection,
    file_ids: &[String],
) -> Result<HashMap<String, DeltaNodeRecord>> {
    if file_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let Some(gen_id) = query_active_generation(conn)? else {
        return Ok(HashMap::new());
    };
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {SELECT_DELTA_NODE_COLS} FROM delta_nodes
             WHERE generation = ?1 AND file_id = ?2 AND (flags & ?3) = 0"
        ))
        .map_err(|e| Error::state_store(format!("prepare get delta nodes batch: {e}")))?;
    let mut out = HashMap::with_capacity(file_ids.len());
    for fid in file_ids {
        if let Some(rec) = stmt
            .query_row(params![gen_id, fid, FLAG_DELTA_TRASHED], map_delta_node)
            .optional()
            .map_err(|e| Error::state_store(format!("get delta node batch row: {e}")))?
        {
            out.insert(fid.clone(), rec);
        }
    }
    Ok(out)
}

fn query_delta_children(conn: &Connection, parent_id: &str) -> Result<Vec<DeltaNodeRecord>> {
    let Some(gen_id) = query_active_generation(conn)? else {
        return Ok(Vec::new());
    };
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {SELECT_DELTA_NODE_COLS} FROM delta_nodes
             WHERE generation = ?1 AND parent_id = ?2 AND (flags & ?3) = 0"
        ))
        .map_err(|e| Error::state_store(format!("prepare list delta children: {e}")))?;
    let rows = stmt
        .query_map(
            params![gen_id, parent_id, FLAG_DELTA_TRASHED],
            map_delta_node,
        )
        .map_err(|e| Error::state_store(format!("query delta children: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| Error::state_store(format!("read delta child: {e}")))?);
    }
    Ok(out)
}

fn query_delta_children_at_generation(
    conn: &mut Connection,
    generation: i64,
    parent_id: &str,
) -> Result<Option<Vec<DeltaNodeRecord>>> {
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Deferred)
        .map_err(|e| Error::state_store(format!("begin pinned delta children tx: {e}")))?;
    let active_gen = query_active_generation(&tx)?;
    if active_gen != Some(generation) {
        return Ok(None);
    }
    let mut out = Vec::new();
    {
        let mut stmt = tx
            .prepare_cached(&format!(
                "SELECT {SELECT_DELTA_NODE_COLS} FROM delta_nodes
                 WHERE generation = ?1 AND parent_id = ?2 AND (flags & ?3) = 0"
            ))
            .map_err(|e| Error::state_store(format!("prepare pinned list delta children: {e}")))?;
        let rows = stmt
            .query_map(
                params![generation, parent_id, FLAG_DELTA_TRASHED],
                map_delta_node,
            )
            .map_err(|e| Error::state_store(format!("query pinned delta children: {e}")))?;
        for r in rows {
            out.push(r.map_err(|e| Error::state_store(format!("read pinned delta child: {e}")))?);
        }
    }
    Ok(Some(out))
}

fn query_delta_children_by_name(
    conn: &Connection,
    parent_id: &str,
    name: &str,
) -> Result<Vec<DeltaNodeRecord>> {
    let Some(gen_id) = query_active_generation(conn)? else {
        return Ok(Vec::new());
    };
    // Because every row's `nfc_name` is the NFC normalization of `raw_name`, any row with
    // `raw_name == name` MUST have `nfc_name == NFC(name)`. Querying `nfc_name IN (?4, ?5)`
    // satisfies the lookup strictly via the 3-column composite index
    // `idx_delta_nodes_parent(generation, parent_id, nfc_name)` in O(log N) instead of
    // scanning every sibling in the parent folder.
    let nfc_lookup = rship_core::path::nfc_normalize_cow(name);
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {SELECT_DELTA_NODE_COLS} FROM delta_nodes
             WHERE generation = ?1 AND parent_id = ?2 AND nfc_name IN (?3, ?4) AND (flags & ?5) = 0"
        ))
        .map_err(|e| Error::state_store(format!("prepare find delta child: {e}")))?;
    let rows = stmt
        .query_map(
            params![
                gen_id,
                parent_id,
                name,
                nfc_lookup.as_ref(),
                FLAG_DELTA_TRASHED
            ],
            map_delta_node,
        )
        .map_err(|e| Error::state_store(format!("query find delta child: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        let rec = r.map_err(|e| Error::state_store(format!("read delta child: {e}")))?;
        if rec.nfc_name == name || rec.raw_name == name {
            out.push(rec);
        }
    }
    Ok(out)
}

fn query_all_delta_nodes(conn: &Connection) -> Result<Vec<DeltaNodeRecord>> {
    let Some(gen_id) = query_active_generation(conn)? else {
        return Ok(Vec::new());
    };
    let mut stmt = conn
        .prepare_cached(&format!(
            "SELECT {SELECT_DELTA_NODE_COLS} FROM delta_nodes
             WHERE generation = ?1 AND (flags & ?2) = 0"
        ))
        .map_err(|e| Error::state_store(format!("prepare list all delta nodes: {e}")))?;
    let rows = stmt
        .query_map(params![gen_id, FLAG_DELTA_TRASHED], map_delta_node)
        .map_err(|e| Error::state_store(format!("query all delta nodes: {e}")))?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|e| Error::state_store(format!("read delta node: {e}")))?);
    }
    Ok(out)
}

fn delete_remote_inventories_in_memory(
    state: &mut InventoryActorState,
    remote_name: &str,
) -> Result<usize> {
    let mut removed = 0usize;
    let mut empty_keys = Vec::new();
    for (key, shard) in &mut state.inventories {
        let deleted = delete_remote_rows_in_conn(&shard.conn, remote_name)?;
        if deleted > 0 {
            removed += 1;
            let still_has_rows = inspect_inventory_conn_with_need(&shard.conn, false, false)?
                .is_some_and(|i| i.has_any_rows);
            if !still_has_rows {
                empty_keys.push(key.clone());
            }
        }
    }
    for k in empty_keys {
        state.inventories.remove(&k);
    }
    Ok(removed)
}

fn prune_inventories_in_memory(
    state: &mut InventoryActorState,
    active_remotes: Option<&HashSet<String>>,
    max_idle_age: Option<Duration>,
    dry_run: bool,
    now_unix_secs: i64,
) -> Result<InventoryPruneReport> {
    let mut report = InventoryPruneReport::default();
    let mut drop_keys = Vec::new();
    let need_remotes = active_remotes.is_some();
    let need_max_updated_at = max_idle_age.is_some();

    for (key, shard) in &mut state.inventories {
        report.scanned += 1;
        let Some(inspection) =
            inspect_inventory_conn_with_need(&shard.conn, need_remotes, need_max_updated_at)?
        else {
            continue;
        };
        let Some(action) = classify_inventory_shard(
            &inspection,
            None,
            active_remotes,
            max_idle_age,
            Duration::ZERO,
            now_unix_secs,
        ) else {
            continue;
        };

        match action {
            InventoryPruneAction::RemoveEmpty => {
                if !dry_run {
                    drop_keys.push(key.clone());
                }
                report.removed_empty += 1;
            }
            InventoryPruneAction::RemoveOrphan => {
                if !dry_run {
                    drop_keys.push(key.clone());
                }
                report.removed_orphans += 1;
            }
            InventoryPruneAction::RemoveIdle => {
                if !dry_run {
                    drop_keys.push(key.clone());
                }
                report.removed_idle += 1;
            }
            InventoryPruneAction::DeletePartialOrphans(orphans) => {
                if !dry_run {
                    for orphan in &orphans {
                        let _ = delete_remote_rows_in_conn(&shard.conn, orphan);
                    }
                }
                report.removed_orphans += 1;
            }
        }
    }

    for k in drop_keys {
        state.inventories.remove(&k);
    }
    Ok(report)
}
