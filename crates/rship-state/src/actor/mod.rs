//! Dedicated `std::thread` split-database SQLite `StateActor` with group-commit coalescing.
//!
//! Layout under `<state_dir>`:
//! - `journal.db`: tiny WAL-mode DB for `jobs`, active `operations`, and `operation_parts`.
//! - `baselines/<pair_key>.db`: lazily created per-pair `WITHOUT ROWID` DB storing compact
//!   binary `sync_baseline` rows (sorted by `nfc_path` on every group-commit batch, zero
//!   secondary indexes, O(1) unlink on `delete_pair_baselines`).
//! - `inventory/<scope>.db`: lazily created per-`(remote_name, corpus_id)` delta inventory DB.

mod baselines;
mod delta;
mod prune;
mod read_pool;
#[cfg(test)]
mod tests;
mod worker;

pub(crate) use prune::preview_prune_jobs;
pub(crate) use worker::{query_active_ops, query_job, query_jobs};

use async_trait::async_trait;
use rship_core::backend::CompletedPart;
use rship_core::clock::Clock;
use rship_core::path::RelPath;
use rship_core::state::{
    BaselineRecord, BisyncPairState, BootstrapBegin, BootstrapChunkResult, BootstrapSession,
    DeltaChangeBatch, DeltaCommitOutcome, DeltaInventoryStore, DeltaNodeRecord, DeltaScope,
    InProcessScopeLocker, InventoryLockGuard, JobRecord, JournalStore, OperationRecord,
    ScopeLocker, ValidationState, delta_scope_lock_key,
};
use rship_core::{Error, Result};
use rusqlite::Connection;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock, mpsc as std_mpsc};
use std::time::Duration;
use tokio::sync::oneshot;

use crate::liveness::PairLease;
use crate::maintenance::{
    BaselinePruneReport, InventoryPruneReport, JobPrunePolicy, JobPruneReport, OperationPrunePolicy,
};
use crate::private_fs::{create_private_dir_all, precreate_private_db_file};
use crate::schema::{configure_baseline_db, configure_journal_db};
use delta::{InvCmd, InventoryActorState, inventory_actor_loop};
use read_pool::JournalReadPool;

pub(super) const MAX_GROUP_COMMIT_BATCH: usize = 2048;
const ACTOR_CHANNEL_CAPACITY: usize = 4096;
const MAX_OPEN_SHARD_CONNS: usize = 8;

#[derive(Clone)]
enum ActorScopeLocker {
    Disk(crate::lock::FileScopeLocker),
    Memory(InProcessScopeLocker),
}

pub(super) enum Cmd {
    Write(Box<WriteCmd>, oneshot::Sender<Result<()>>),
    /// A plain read. It does not end a group-commit batch: queued behind a write, it is
    /// answered once that batch has committed (see `worker::actor_loop`).
    Read(ReadCmd),
    /// Takes the pair's baseline lease, so it stays a batch barrier like the commands below.
    GetBisyncState(String, oneshot::Sender<Result<Option<BisyncPairState>>>),
    Flush(oneshot::Sender<Result<()>>),
    PruneJobs {
        policy: JobPrunePolicy,
        now_unix_secs: i64,
        dry_run: bool,
        ignore_op_ids: Vec<String>,
        reply: oneshot::Sender<Result<JobPruneReport>>,
    },
    PruneExpiredOperations {
        policy: OperationPrunePolicy,
        now_unix_secs: i64,
        reply: oneshot::Sender<Result<usize>>,
    },
    PruneBaselines {
        older_than: Duration,
        now_unix_secs: i64,
        dry_run: bool,
        reply: oneshot::Sender<Result<BaselinePruneReport>>,
    },
    /// Close cached baseline shard connections and drop every pair lease (the client went
    /// idle). Fire-and-forget.
    ReleaseIdleBaselines,
    VacuumJournal {
        force: bool,
        reply: oneshot::Sender<Result<bool>>,
    },
    #[cfg(test)]
    JournalSynchronousMode(oneshot::Sender<Result<i64>>),
    #[cfg(test)]
    DurableBaselineCommits(oneshot::Sender<Vec<(String, i64)>>),
    /// Number of write batches executed so far (each is one `journal.db` commit at most).
    #[cfg(test)]
    WriteBatches(oneshot::Sender<u64>),
    /// Sleep this long in every write batch, standing in for a slow `fsync`.
    #[cfg(test)]
    SetCommitDelay(Duration, oneshot::Sender<()>),
    /// Acknowledge, then stop taking commands until `release` receives (or is dropped), so a
    /// test can queue an exact sequence of commands.
    #[cfg(test)]
    Pause {
        paused: oneshot::Sender<()>,
        release: std_mpsc::Receiver<()>,
    },
    Shutdown(oneshot::Sender<Result<()>>),
}

/// Read-only queries: they change no state other than opening (and leasing) a baseline
/// shard connection, which any later write to that pair would do as well.
pub(super) enum ReadCmd {
    GetJob(String, oneshot::Sender<Result<Option<JobRecord>>>),
    ListJobs(usize, oneshot::Sender<Result<Vec<JobRecord>>>),
    GetOpByKey(String, oneshot::Sender<Result<Option<OperationRecord>>>),
    ListActiveOps(oneshot::Sender<Result<Vec<OperationRecord>>>),
    ListParts(String, oneshot::Sender<Result<Vec<CompletedPart>>>),
    GetBaseline(
        String,
        RelPath,
        oneshot::Sender<Result<Option<BaselineRecord>>>,
    ),
    GetBaselinesBatch(
        String,
        Vec<RelPath>,
        oneshot::Sender<Result<HashMap<RelPath, BaselineRecord>>>,
    ),
    NextBaselinePage(
        String,
        Option<String>,
        usize,
        oneshot::Sender<Result<Vec<BaselineRecord>>>,
    ),
}

pub(super) enum WriteCmd {
    UpsertJob(Box<JobRecord>),
    PutOperation(Box<OperationRecord>),
    DeleteOperation(String),
    UpsertPart(String, CompletedPart),
    CommitVerifiedTransfer {
        op_id: Option<String>,
        baseline: Option<Box<BaselineRecord>>,
        job_id: String,
        bytes_transferred: u64,
        /// Make the baseline half durable (`synchronous = FULL` for its shard commit) before
        /// replying; the journal half is always `FULL`.
        durable: bool,
    },
    DeleteBaseline(String, RelPath),
    DeleteBaselinesBatch(String, Vec<RelPath>),
    DeletePairBaselines(String),
    UpsertBisyncState(Box<BisyncPairState>),
}

pub(super) enum StorageMode {
    Disk(PathBuf),
    Memory,
}

impl StorageMode {
    pub(super) fn clone_disk_root(&self) -> Option<PathBuf> {
        match self {
            Self::Disk(root) => Some(root.clone()),
            Self::Memory => None,
        }
    }
}

pub(super) struct ShardEntry {
    pub(super) conn: Connection,
    pub(super) last_used: u64,
}

pub(super) struct ActorState {
    pub(super) storage: StorageMode,
    pub(super) journal: Connection,
    pub(super) baselines: HashMap<String, ShardEntry>,
    /// Positive-only cache of shard stems known to exist. A miss is never authoritative on
    /// disk: other processes create shards in the same directory at any time.
    pub(super) known_baseline_pairs: Arc<RwLock<HashSet<String>>>,
    /// Shared leases (`locks/baselines/<stem>.lock`) on every pair used since the client last
    /// went idle; `rship gc --prune-baselines` skips leased pairs.
    pub(super) pair_leases: HashMap<String, PairLease>,
    pub(super) tick: u64,
    /// `(shard stem, PRAGMA synchronous)` observed at each durable baseline commit.
    #[cfg(test)]
    pub(super) durable_baseline_commits: Vec<(String, i64)>,
    #[cfg(test)]
    pub(super) write_batches: u64,
    #[cfg(test)]
    pub(super) commit_delay: Duration,
}

impl ActorState {
    pub(super) fn new(storage: StorageMode, journal: Connection) -> Self {
        Self {
            storage,
            journal,
            baselines: HashMap::new(),
            known_baseline_pairs: Arc::new(RwLock::new(HashSet::new())),
            pair_leases: HashMap::new(),
            tick: 0,
            #[cfg(test)]
            durable_baseline_commits: Vec::new(),
            #[cfg(test)]
            write_batches: 0,
            #[cfg(test)]
            commit_delay: Duration::ZERO,
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    pub(super) fn state_dir(&self) -> Option<&Path> {
        match &self.storage {
            StorageMode::Disk(root) => Some(root.as_path()),
            StorageMode::Memory => None,
        }
    }

    fn baseline_path(&self, pair_key: &str) -> Option<PathBuf> {
        self.state_dir()
            .map(|root| root.join("baselines").join(shard_filename(pair_key)))
    }

    /// Hold a shared lease on `pair_key` (see [`crate::liveness`]) so `rship gc
    /// --prune-baselines` leaves it alone while this process may still use it.
    pub(super) fn ensure_pair_lease(&mut self, pair_key: &str) {
        let Some(root) = self.state_dir() else {
            return;
        };
        let stem = shard_stem(pair_key);
        if self.pair_leases.contains_key(&stem) {
            return;
        }
        if let Some(lease) = crate::liveness::acquire_pair_lease(root, &stem) {
            self.pair_leases.insert(stem, lease);
        }
    }

    /// Close every cached shard connection and drop every pair lease.
    pub(super) fn release_idle_baselines(&mut self) {
        for (_, entry) in self.baselines.drain() {
            let _ = checkpoint_wal(&entry.conn);
        }
        self.pair_leases.clear();
    }

    pub(super) fn get_baseline_conn_existing(
        &mut self,
        pair_key: &str,
    ) -> Result<Option<&mut Connection>> {
        let path = self.baseline_path(pair_key);
        if self.baselines.contains_key(pair_key) {
            // Another process may have deleted the shard (`bisync --resync`, `rship gc
            // --prune-baselines`); never keep serving an unlinked file.
            if path.as_ref().is_some_and(|p| !p.exists()) {
                self.baselines.remove(pair_key);
                if let Ok(mut known) = self.known_baseline_pairs.write() {
                    known.remove(&shard_stem(pair_key));
                }
                return Ok(None);
            }
            self.ensure_pair_lease(pair_key);
            let t = self.next_tick();
            let entry = self.baselines.get_mut(pair_key).unwrap();
            entry.last_used = t;
            return Ok(Some(&mut entry.conn));
        }
        let Some(path) = path else {
            return Ok(None);
        };
        if !path.exists() {
            return Ok(None);
        }
        self.open_baseline_conn(pair_key).map(Some)
    }

    pub(super) fn open_baseline_conn(&mut self, pair_key: &str) -> Result<&mut Connection> {
        self.ensure_pair_lease(pair_key);
        if self.baselines.contains_key(pair_key) {
            let t = self.next_tick();
            let entry = self.baselines.get_mut(pair_key).unwrap();
            entry.last_used = t;
            return Ok(&mut entry.conn);
        }

        if matches!(self.storage, StorageMode::Disk(_))
            && self.baselines.len() >= MAX_OPEN_SHARD_CONNS
        {
            evict_oldest_shard(&mut self.baselines);
        }

        let conn = match self.baseline_path(pair_key) {
            Some(path) => {
                if let Some(parent) = path.parent() {
                    create_private_dir_all(parent).map_err(|e| {
                        Error::io(format!("create baselines dir `{}`", parent.display()), e)
                    })?;
                }
                touch_last_used(&path);
                precreate_private_db_file(&path);
                let c = Connection::open(&path).map_err(|e| {
                    Error::state_store(format!("open baseline db `{}`: {e}", path.display()))
                })?;
                configure_baseline_db(&c)?;
                c
            }
            None => {
                let c = Connection::open_in_memory()
                    .map_err(|e| Error::state_store(format!("open mem baseline db: {e}")))?;
                configure_baseline_db(&c)?;
                c
            }
        };

        let t = self.next_tick();
        self.baselines
            .insert(pair_key.to_string(), ShardEntry { conn, last_used: t });
        if let Ok(mut known) = self.known_baseline_pairs.write() {
            known.insert(shard_stem(pair_key));
        }
        Ok(&mut self.baselines.get_mut(pair_key).unwrap().conn)
    }

    pub(super) fn delete_baseline_shard(&mut self, pair_key: &str) -> Result<()> {
        // Close handle first (required on Windows before unlinking files).
        self.baselines.remove(pair_key);
        if let Some(path) = self.baseline_path(pair_key) {
            remove_sqlite_files(&path)?;
        }
        if let Ok(mut known) = self.known_baseline_pairs.write() {
            known.remove(&shard_stem(pair_key));
        }
        Ok(())
    }

    pub(super) fn checkpoint_all(&mut self) -> Result<()> {
        let mut first_err: Option<Error> = None;
        if let Err(e) = checkpoint_wal(&self.journal) {
            first_err = Some(e);
        }
        for shard in self.baselines.values() {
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

/// Record a use of an existing baseline shard in its mtime, which `rship gc
/// --prune-baselines --older-than` reads as the pair's last-use time (plain reads would not
/// otherwise change it). Best effort.
fn touch_last_used(path: &Path) {
    if let Ok(f) = std::fs::OpenOptions::new().write(true).open(path) {
        let _ = f.set_modified(std::time::SystemTime::now());
    }
}

pub(crate) fn checkpoint_wal(conn: &Connection) -> Result<()> {
    let busy: i64 = match conn.query_row("PRAGMA wal_checkpoint(PASSIVE);", [], |r| r.get(0)) {
        Ok(b) => b,
        Err(e) if crate::schema::is_sqlite_busy(&e) => return Ok(()),
        Err(e) => return Err(Error::state_store(format!("wal passive checkpoint: {e}"))),
    };
    if busy == 0 {
        let _ = conn.busy_timeout(std::time::Duration::from_millis(50));
        let truncate_res = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
            r.get::<_, i64>(0)
        });
        let _ = conn.busy_timeout(crate::schema::STATE_DB_BUSY_TIMEOUT);
        if let Err(e) = truncate_res
            && !crate::schema::is_sqlite_busy(&e)
        {
            return Err(Error::state_store(format!("wal truncate checkpoint: {e}")));
        }
    }
    Ok(())
}

fn evict_oldest_shard(map: &mut HashMap<String, ShardEntry>) {
    let oldest_key = map
        .iter()
        .min_by_key(|(_, entry)| entry.last_used)
        .map(|(k, _)| k.clone());
    if let Some(k) = oldest_key
        && let Some(entry) = map.remove(&k)
    {
        let _ = checkpoint_wal(&entry.conn);
    }
}

pub(crate) fn remove_sqlite_files_raw(
    db_path: &Path,
) -> std::result::Result<(), (PathBuf, std::io::Error)> {
    // Delete companion `-wal` and `-shm` files BEFORE the main `.db` file so a
    // partial failure or concurrent reopen can never replay an orphaned WAL onto
    // a newly created database at the same path.
    for suffix in ["-wal", "-shm", ""] {
        let p = if suffix.is_empty() {
            db_path.to_path_buf()
        } else {
            let mut os = db_path.as_os_str().to_os_string();
            os.push(suffix);
            PathBuf::from(os)
        };
        match std::fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err((p, e)),
        }
    }
    Ok(())
}

pub(crate) fn remove_sqlite_files(db_path: &Path) -> Result<()> {
    remove_sqlite_files_raw(db_path)
        .map_err(|(p, e)| Error::io(format!("remove sqlite file `{}`", p.display()), e))
}

pub(super) fn shard_stem(key: &str) -> String {
    crate::liveness::safe_file_stem(key)
}

fn shard_filename(key: &str) -> String {
    format!("{}.db", shard_stem(key))
}

#[derive(Clone)]
pub struct StateActor {
    tx: std_mpsc::SyncSender<Cmd>,
    inv_tx: std_mpsc::SyncSender<InvCmd>,
    /// Positive-only cache of baseline shard stems known to exist (see [`ActorState`]).
    known_baseline_pairs: Arc<RwLock<HashSet<String>>>,
    /// `<state_dir>/baselines` for on-disk stores; `None` in memory.
    baselines_dir: Option<PathBuf>,
    /// Read-only `journal.db` connections answering point reads on the calling task (on-disk
    /// stores only; see [`JournalReadPool`]).
    journal_reads: Option<Arc<JournalReadPool>>,
    scope_locker: ActorScopeLocker,
    join_handle: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>>,
    inv_join_handle: Arc<std::sync::Mutex<Option<std::thread::JoinHandle<()>>>>,
}

impl StateActor {
    /// Open (or initialize) the split SQLite state store under `state_dir`:
    /// `<state_dir>/journal.db`, `<state_dir>/baselines/<pair_key>.db`, and
    /// `<state_dir>/inventory/<scope>.db` (served on a dedicated worker thread so heavy
    /// inventory bootstraps never cause head-of-line blocking on `journal.db`).
    pub fn open(state_dir: &Path) -> Result<Self> {
        create_private_dir_all(state_dir)
            .map_err(|e| Error::io(format!("create state dir `{}`", state_dir.display()), e))?;
        let journal_path = state_dir.join("journal.db");
        precreate_private_db_file(&journal_path);
        let journal = Connection::open(&journal_path)
            .map_err(|e| Error::state_store(format!("open `{}`: {e}", journal_path.display())))?;
        configure_journal_db(&journal)?;
        let state = ActorState::new(StorageMode::Disk(state_dir.to_path_buf()), journal);
        let known_baseline_pairs = state.known_baseline_pairs.clone();

        let (tx, rx) = std_mpsc::sync_channel::<Cmd>(ACTOR_CHANNEL_CAPACITY);
        let handle = std::thread::Builder::new()
            .name("rship-state-actor".into())
            .spawn(move || worker::actor_loop(state, rx))
            .map_err(|e| Error::io("spawn state actor thread", e))?;

        let inv_state = InventoryActorState::new(StorageMode::Disk(state_dir.to_path_buf()));
        let (inv_tx, inv_rx) = std_mpsc::sync_channel::<InvCmd>(ACTOR_CHANNEL_CAPACITY);
        let inv_handle = std::thread::Builder::new()
            .name("rship-inventory-actor".into())
            .spawn(move || inventory_actor_loop(inv_state, inv_rx))
            .map_err(|e| Error::io("spawn inventory actor thread", e))?;

        Ok(Self {
            tx,
            inv_tx,
            known_baseline_pairs,
            baselines_dir: Some(state_dir.join("baselines")),
            journal_reads: Some(Arc::new(JournalReadPool::new(journal_path))),
            scope_locker: ActorScopeLocker::Disk(crate::lock::FileScopeLocker::new(state_dir)),
            join_handle: Arc::new(std::sync::Mutex::new(Some(handle))),
            inv_join_handle: Arc::new(std::sync::Mutex::new(Some(inv_handle))),
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        let journal = Connection::open_in_memory()
            .map_err(|e| Error::state_store(format!("open in-memory journal sqlite: {e}")))?;
        configure_journal_db(&journal)?;
        let state = ActorState::new(StorageMode::Memory, journal);
        let known_baseline_pairs = state.known_baseline_pairs.clone();

        let (tx, rx) = std_mpsc::sync_channel::<Cmd>(ACTOR_CHANNEL_CAPACITY);
        let handle = std::thread::Builder::new()
            .name("rship-state-actor-mem".into())
            .spawn(move || worker::actor_loop(state, rx))
            .map_err(|e| Error::io("spawn mem state actor thread", e))?;

        let inv_state = InventoryActorState::new(StorageMode::Memory);
        let (inv_tx, inv_rx) = std_mpsc::sync_channel::<InvCmd>(ACTOR_CHANNEL_CAPACITY);
        let inv_handle = std::thread::Builder::new()
            .name("rship-inventory-actor-mem".into())
            .spawn(move || inventory_actor_loop(inv_state, inv_rx))
            .map_err(|e| Error::io("spawn mem inventory actor thread", e))?;

        Ok(Self {
            tx,
            inv_tx,
            known_baseline_pairs,
            baselines_dir: None,
            journal_reads: None,
            scope_locker: ActorScopeLocker::Memory(InProcessScopeLocker::new()),
            join_handle: Arc::new(std::sync::Mutex::new(Some(handle))),
            inv_join_handle: Arc::new(std::sync::Mutex::new(Some(inv_handle))),
        })
    }

    /// Inject a custom [`Clock`] (e.g. `VirtualClock` in DST tests) used by async scope locks.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        if let ActorScopeLocker::Disk(locker) = self.scope_locker {
            self.scope_locker = ActorScopeLocker::Disk(locker.with_clock(clock));
        }
        self
    }

    /// Override the maximum wait duration for cross-process scope locks (default: 300s).
    pub fn with_scope_lock_timeout(mut self, timeout: Duration) -> Self {
        if let ActorScopeLocker::Disk(locker) = self.scope_locker {
            self.scope_locker = ActorScopeLocker::Disk(locker.with_timeout(timeout));
        }
        self
    }

    /// Whether `pair_key` has a baseline shard. The in-process cache only answers "yes": a
    /// miss falls through to the filesystem because other processes share the directory.
    fn has_baseline_shard(&self, pair_key: &str) -> bool {
        let stem = shard_stem(pair_key);
        if self
            .known_baseline_pairs
            .read()
            .map(|set| set.contains(&stem))
            .unwrap_or(false)
        {
            return true;
        }
        match &self.baselines_dir {
            // In-memory stores are private to this process, so the cache is authoritative.
            None => false,
            Some(dir) => {
                let exists = dir.join(format!("{stem}.db")).exists();
                if exists && let Ok(mut known) = self.known_baseline_pairs.write() {
                    known.insert(stem);
                }
                exists
            }
        }
    }

    /// Wait until all preceding queued writes have been committed to SQLite and
    /// checkpoint open WAL files (`PRAGMA wal_checkpoint(TRUNCATE)`).
    pub async fn flush(&self) -> Result<()> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::Flush(otx))
            .map_err(|_| Error::state_store("state actor stopped"))?;
        let state_res = orx
            .await
            .map_err(|_| Error::state_store("state actor dropped reply"))?;
        let (itx, irx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::Flush(itx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        let inv_res = irx
            .await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?;
        state_res.and(inv_res)
    }

    /// Prune old rows from `journal.db`'s `jobs` table according to `policy`.
    ///
    /// Never removes a job that still has rows in `operations` or whose liveness lock
    /// (`<state_dir>/locks/jobs/<job>.lock`) is held by a running process.
    pub async fn prune_jobs(&self, policy: &JobPrunePolicy, now_unix_secs: i64) -> Result<usize> {
        self.prune_jobs_with_dry_run(policy, now_unix_secs, false)
            .await
    }

    /// Same as [`Self::prune_jobs`], with optional `dry_run` preview (returns matching row
    /// count without deleting anything).
    pub async fn prune_jobs_with_dry_run(
        &self,
        policy: &JobPrunePolicy,
        now_unix_secs: i64,
        dry_run: bool,
    ) -> Result<usize> {
        self.prune_jobs_preview(policy, now_unix_secs, dry_run, Vec::new())
            .await
    }

    /// Same as [`Self::prune_jobs_with_dry_run`], additionally ignoring `ignore_op_ids`
    /// during `dry_run` preview (so `rship gc --dry-run` accurately accounts for jobs whose
    /// stale operations would be deleted in the same GC pass).
    pub async fn prune_jobs_preview(
        &self,
        policy: &JobPrunePolicy,
        now_unix_secs: i64,
        dry_run: bool,
        ignore_op_ids: Vec<String>,
    ) -> Result<usize> {
        Ok(self
            .prune_jobs_report(policy, now_unix_secs, dry_run, ignore_op_ids)
            .await?
            .pruned)
    }

    /// Same as [`Self::prune_jobs_preview`], also reporting the matching jobs that were kept
    /// because a process is running them.
    pub async fn prune_jobs_report(
        &self,
        policy: &JobPrunePolicy,
        now_unix_secs: i64,
        dry_run: bool,
        ignore_op_ids: Vec<String>,
    ) -> Result<JobPruneReport> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::PruneJobs {
                policy: *policy,
                now_unix_secs,
                dry_run,
                ignore_op_ids,
                reply: otx,
            })
            .map_err(|_| Error::state_store("state actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("state actor dropped reply"))?
    }

    /// Provider-agnostically prune dead rows from `journal.db`'s `operations` table: stale
    /// `Intent` rows without a remote session token, stale `Aborted`/`Expired`/`Verified` rows,
    /// and abandoned expiring `Active` sessions (see [`OperationPrunePolicy`]).
    ///
    /// Never removes rows of a running job, `IntegrityFailed`, `Completing`,
    /// `NeedsReconciliation`, or non-expiring `Active` rows (`expires_at IS NULL`), and never
    /// treats a locally stamped `expires_at` alone as proof that a session is gone.
    pub async fn prune_expired_operations(
        &self,
        policy: &OperationPrunePolicy,
        now_unix_secs: i64,
    ) -> Result<usize> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::PruneExpiredOperations {
                policy: *policy,
                now_unix_secs,
                reply: otx,
            })
            .map_err(|_| Error::state_store("state actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("state actor dropped reply"))?
    }

    /// Remove baseline shards (`<state_dir>/baselines/<pair>.db`) and their `bisync_state`
    /// rows whose last use is older than `older_than`, skipping pairs leased by a process
    /// that is using them. `dry_run` only reports. See [`BaselinePruneReport`].
    pub async fn prune_baselines(
        &self,
        older_than: Duration,
        now_unix_secs: i64,
        dry_run: bool,
    ) -> Result<BaselinePruneReport> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::PruneBaselines {
                older_than,
                now_unix_secs,
                dry_run,
                reply: otx,
            })
            .map_err(|_| Error::state_store("state actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("state actor dropped reply"))?
    }

    /// Close cached baseline shard connections and release this process's baseline pair
    /// leases. Call when no job is running on this actor (the SDK client does this when its
    /// last job finishes) so `rship gc --prune-baselines` may prune the pairs again.
    /// Non-blocking and best effort.
    pub fn release_idle_baselines(&self) {
        let _ = self.tx.try_send(Cmd::ReleaseIdleBaselines);
    }

    /// Run `VACUUM` + WAL truncate on `journal.db` when fragmented (`>= 30%` free pages and
    /// `>= 64` total pages), or unconditionally when `force` is `true` and free pages exist.
    pub async fn vacuum_journal(&self, force: bool) -> Result<bool> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::VacuumJournal { force, reply: otx })
            .map_err(|_| Error::state_store("state actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("state actor dropped reply"))?
    }

    /// Provider-agnostically close and remove any `<state_dir>/inventory/*.db` shard (or
    /// matching rows) owned by `remote_name`.
    pub async fn delete_remote_inventories(&self, remote_name: &str) -> Result<usize> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::DeleteRemoteInventories {
                remote_name: remote_name.to_string(),
                reply: otx,
            })
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    /// Provider-agnostically inspect and prune empty, orphaned, or idle
    /// `<state_dir>/inventory/*.db` shards.
    pub async fn prune_inventories(
        &self,
        active_remotes: Option<HashSet<String>>,
        max_idle_age: Option<Duration>,
        empty_min_age: Duration,
        dry_run: bool,
        now_unix_secs: i64,
    ) -> Result<InventoryPruneReport> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::PruneInventories {
                active_remotes,
                max_idle_age,
                empty_min_age,
                dry_run,
                now_unix_secs,
                reply: otx,
            })
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    #[cfg(test)]
    pub(crate) async fn durable_baseline_commits(&self) -> Vec<(String, i64)> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::DurableBaselineCommits(otx))
            .expect("state actor running");
        orx.await.expect("state actor reply")
    }

    #[cfg(test)]
    pub(crate) async fn write_batches(&self) -> u64 {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::WriteBatches(otx))
            .expect("state actor running");
        orx.await.expect("state actor reply")
    }

    /// Pause the actor (see [`Cmd::Pause`]); it resumes when the returned sender sends or
    /// is dropped.
    #[cfg(test)]
    pub(crate) async fn pause(&self) -> std_mpsc::Sender<()> {
        let (release_tx, release) = std_mpsc::channel();
        let (paused, paused_rx) = oneshot::channel();
        self.tx
            .send(Cmd::Pause { paused, release })
            .expect("state actor running");
        paused_rx.await.expect("state actor reply");
        release_tx
    }

    #[cfg(test)]
    pub(crate) async fn set_commit_delay(&self, delay: Duration) {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::SetCommitDelay(delay, otx))
            .expect("state actor running");
        orx.await.expect("state actor reply")
    }

    #[cfg(test)]
    pub(crate) async fn journal_synchronous_mode(&self) -> Result<i64> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::JournalSynchronousMode(otx))
            .map_err(|_| Error::state_store("state actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("state actor dropped reply"))?
    }

    /// Gracefully flush WAL checkpoints and join the background SQLite thread.
    pub async fn shutdown(&self) -> Result<()> {
        if let Some(reads) = &self.journal_reads {
            reads.close();
        }
        let (otx, orx) = oneshot::channel();
        let mut flush_res = Ok(());
        if self.tx.send(Cmd::Shutdown(otx)).is_ok()
            && let Ok(res) = orx.await
        {
            flush_res = res;
        }
        let (itx, irx) = oneshot::channel();
        if self.inv_tx.send(InvCmd::Shutdown(itx)).is_ok()
            && let Ok(res) = irx.await
            && flush_res.is_ok()
        {
            flush_res = res;
        }
        let handle = self
            .join_handle
            .lock()
            .expect("state actor join mutex poisoned")
            .take();
        if let Some(h) = handle {
            let join_res = tokio::task::spawn_blocking(move || h.join())
                .await
                .map_err(|e| Error::state_store(format!("join state actor task: {e}")))?;
            if let Err(payload) = join_res {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic payload".to_string()
                };
                return Err(Error::state_store(format!(
                    "state actor thread panicked: {msg}"
                )));
            }
        }
        let inv_handle = self
            .inv_join_handle
            .lock()
            .expect("inventory actor join mutex poisoned")
            .take();
        if let Some(h) = inv_handle {
            let join_res = tokio::task::spawn_blocking(move || h.join())
                .await
                .map_err(|e| Error::state_store(format!("join inventory actor task: {e}")))?;
            if let Err(payload) = join_res {
                let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                    (*s).to_string()
                } else if let Some(s) = payload.downcast_ref::<String>() {
                    s.clone()
                } else {
                    "unknown panic payload".to_string()
                };
                return Err(Error::state_store(format!(
                    "inventory actor thread panicked: {msg}"
                )));
            }
        }
        flush_res
    }

    /// Answer a point read of `journal.db` from the read pool, if it can. A pooled read
    /// completes without awaiting anything, so it spends a unit of Tokio's cooperative budget:
    /// a task doing nothing but reads still yields now and then.
    async fn pooled_read<T>(
        &self,
        read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Option<T> {
        let pool = self.journal_reads.as_ref()?;
        tokio::task::consume_budget().await;
        pool.try_read(read)
    }

    async fn send_read<T>(
        &self,
        read: impl FnOnce(oneshot::Sender<Result<T>>) -> ReadCmd,
    ) -> Result<T> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::Read(read(otx)))
            .map_err(|_| Error::state_store("state actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("state actor dropped reply"))?
    }

    async fn send_write(&self, w: WriteCmd) -> Result<()> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::Write(Box::new(w), otx))
            .map_err(|_| Error::state_store("state actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("state actor dropped reply"))?
    }
}

#[async_trait]
impl JournalStore for StateActor {
    async fn upsert_job(&self, job: &JobRecord) -> Result<()> {
        self.send_write(WriteCmd::UpsertJob(Box::new(job.clone())))
            .await
    }

    async fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>> {
        if let Some(job) = self.pooled_read(|c| worker::select_job(c, job_id)).await {
            return Ok(job);
        }
        self.send_read(|otx| ReadCmd::GetJob(job_id.to_string(), otx))
            .await
    }

    async fn list_jobs(&self, limit: usize) -> Result<Vec<JobRecord>> {
        self.send_read(|otx| ReadCmd::ListJobs(limit, otx)).await
    }

    async fn put_operation(&self, op: &OperationRecord) -> Result<()> {
        self.send_write(WriteCmd::PutOperation(Box::new(op.clone())))
            .await
    }

    async fn get_operation_by_key(&self, session_key: &str) -> Result<Option<OperationRecord>> {
        // Always ask the database: other processes journal operations (and integrity markers)
        // into the same `journal.db`, so no in-process index can answer "absent".
        if let Some(op) = self
            .pooled_read(|c| worker::select_op_by_key(c, session_key))
            .await
        {
            return Ok(op);
        }
        self.send_read(|otx| ReadCmd::GetOpByKey(session_key.to_string(), otx))
            .await
    }

    async fn list_active_operations(&self) -> Result<Vec<OperationRecord>> {
        self.send_read(ReadCmd::ListActiveOps).await
    }

    async fn delete_operation(&self, op_id: &str) -> Result<()> {
        self.send_write(WriteCmd::DeleteOperation(op_id.to_string()))
            .await
    }

    async fn upsert_part(&self, op_id: &str, part: &CompletedPart) -> Result<()> {
        self.send_write(WriteCmd::UpsertPart(op_id.to_string(), part.clone()))
            .await
    }

    async fn list_parts(&self, op_id: &str) -> Result<Vec<CompletedPart>> {
        if let Some(parts) = self.pooled_read(|c| worker::select_parts(c, op_id)).await {
            return Ok(parts);
        }
        self.send_read(|otx| ReadCmd::ListParts(op_id.to_string(), otx))
            .await
    }

    async fn commit_verified_transfer(
        &self,
        op_id: Option<&str>,
        baseline: Option<&BaselineRecord>,
        job_id: &str,
        bytes_transferred: u64,
    ) -> Result<()> {
        self.send_write(WriteCmd::CommitVerifiedTransfer {
            op_id: op_id.map(str::to_string),
            baseline: baseline.map(|b| Box::new(b.clone())),
            job_id: job_id.to_string(),
            bytes_transferred,
            durable: false,
        })
        .await
    }

    /// Commits the baseline half with `PRAGMA synchronous = FULL` (baseline shards normally
    /// run `NORMAL`, which does not fsync the WAL on commit), then the journal half (always
    /// `FULL`), and replies only after both are on disk.
    async fn commit_verified_transfer_durable(
        &self,
        op_id: Option<&str>,
        baseline: Option<&BaselineRecord>,
        job_id: &str,
        bytes_transferred: u64,
    ) -> Result<()> {
        self.send_write(WriteCmd::CommitVerifiedTransfer {
            op_id: op_id.map(str::to_string),
            baseline: baseline.map(|b| Box::new(b.clone())),
            job_id: job_id.to_string(),
            bytes_transferred,
            durable: true,
        })
        .await
    }

    async fn get_baseline(
        &self,
        pair_key: &str,
        nfc_path: &RelPath,
    ) -> Result<Option<BaselineRecord>> {
        if !self.has_baseline_shard(pair_key) {
            return Ok(None);
        }
        self.send_read(|otx| ReadCmd::GetBaseline(pair_key.to_string(), nfc_path.clone(), otx))
            .await
    }

    async fn get_baselines_batch(
        &self,
        pair_key: &str,
        nfc_paths: &[RelPath],
    ) -> Result<HashMap<RelPath, BaselineRecord>> {
        if nfc_paths.is_empty() || !self.has_baseline_shard(pair_key) {
            return Ok(HashMap::new());
        }
        self.send_read(|otx| {
            ReadCmd::GetBaselinesBatch(pair_key.to_string(), nfc_paths.to_vec(), otx)
        })
        .await
    }

    async fn delete_baseline(&self, pair_key: &str, nfc_path: &RelPath) -> Result<()> {
        if !self.has_baseline_shard(pair_key) {
            return Ok(());
        }
        self.send_write(WriteCmd::DeleteBaseline(
            pair_key.to_string(),
            nfc_path.clone(),
        ))
        .await
    }

    async fn delete_baselines_batch(&self, pair_key: &str, nfc_paths: &[RelPath]) -> Result<()> {
        if nfc_paths.is_empty() || !self.has_baseline_shard(pair_key) {
            return Ok(());
        }
        self.send_write(WriteCmd::DeleteBaselinesBatch(
            pair_key.to_string(),
            nfc_paths.to_vec(),
        ))
        .await
    }

    async fn delete_pair_baselines(&self, pair_key: &str) -> Result<()> {
        self.send_write(WriteCmd::DeletePairBaselines(pair_key.to_string()))
            .await
    }

    async fn next_baseline_page(
        &self,
        pair_key: &str,
        after_nfc_path: Option<&str>,
        limit: usize,
    ) -> Result<Vec<BaselineRecord>> {
        if limit == 0 || !self.has_baseline_shard(pair_key) {
            return Ok(Vec::new());
        }
        self.send_read(|otx| {
            ReadCmd::NextBaselinePage(
                pair_key.to_string(),
                after_nfc_path.map(str::to_string),
                limit,
                otx,
            )
        })
        .await
    }

    async fn get_bisync_state(&self, pair_key: &str) -> Result<Option<BisyncPairState>> {
        let (otx, orx) = oneshot::channel();
        self.tx
            .send(Cmd::GetBisyncState(pair_key.to_string(), otx))
            .map_err(|_| Error::state_store("state actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("state actor dropped reply"))?
    }

    async fn upsert_bisync_state(&self, state: &BisyncPairState) -> Result<()> {
        self.send_write(WriteCmd::UpsertBisyncState(Box::new(state.clone())))
            .await
    }
}

#[async_trait]
impl DeltaInventoryStore for StateActor {
    async fn get_change_token(&self, scope: &DeltaScope) -> Result<Option<String>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::GetChangeToken(scope.clone(), otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn apply_change_batch_cas(
        &self,
        scope: &DeltaScope,
        batch: DeltaChangeBatch,
    ) -> Result<DeltaCommitOutcome> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::ApplyChangeBatchCas(
                scope.clone(),
                Box::new(batch),
                otx,
            ))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn get_node(&self, scope: &DeltaScope, file_id: &str) -> Result<Option<DeltaNodeRecord>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::GetNode(scope.clone(), file_id.to_string(), otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn get_nodes_batch(
        &self,
        scope: &DeltaScope,
        file_ids: &[String],
    ) -> Result<HashMap<String, DeltaNodeRecord>> {
        if file_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::GetNodesBatch(scope.clone(), file_ids.to_vec(), otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn list_children(
        &self,
        scope: &DeltaScope,
        parent_id: &str,
    ) -> Result<Vec<DeltaNodeRecord>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::ListChildren(
                scope.clone(),
                parent_id.to_string(),
                otx,
            ))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn get_active_generation(&self, scope: &DeltaScope) -> Result<Option<i64>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::GetActiveGeneration(scope.clone(), otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn list_children_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        parent_id: &str,
    ) -> Result<Option<Vec<DeltaNodeRecord>>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::ListChildrenAtGeneration(
                scope.clone(),
                generation,
                parent_id.to_string(),
                otx,
            ))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn find_children_by_name(
        &self,
        scope: &DeltaScope,
        parent_id: &str,
        name: &str,
    ) -> Result<Vec<DeltaNodeRecord>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::FindChildrenByName(
                scope.clone(),
                parent_id.to_string(),
                name.to_string(),
                otx,
            ))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn find_children_by_name_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        parent_id: &str,
        name: &str,
    ) -> Result<Option<Vec<DeltaNodeRecord>>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::FindChildrenByNameAtGeneration(
                scope.clone(),
                generation,
                parent_id.to_string(),
                name.to_string(),
                otx,
            ))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn get_node_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        file_id: &str,
    ) -> Result<Option<Option<DeltaNodeRecord>>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::GetNodeAtGeneration(
                scope.clone(),
                generation,
                file_id.to_string(),
                otx,
            ))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn get_nodes_batch_at_generation(
        &self,
        scope: &DeltaScope,
        generation: i64,
        file_ids: &[String],
    ) -> Result<Option<HashMap<String, DeltaNodeRecord>>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::GetNodesBatchAtGeneration(
                scope.clone(),
                generation,
                file_ids.to_vec(),
                otx,
            ))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn list_all_nodes(&self, scope: &DeltaScope) -> Result<Vec<DeltaNodeRecord>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::ListAllNodes(scope.clone(), otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn clear_inventory(&self, scope: &DeltaScope) -> Result<()> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::ClearInventory(scope.clone(), otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn begin_bootstrap(
        &self,
        scope: &DeltaScope,
        now_unix_secs: i64,
        owner: &str,
    ) -> Result<BootstrapBegin> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::BeginBootstrap {
                scope: scope.clone(),
                now_unix_secs,
                owner: owner.to_string(),
                reply: otx,
            })
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn heartbeat_bootstrap(
        &self,
        scope: &DeltaScope,
        generation: i64,
        now_unix_secs: i64,
    ) -> Result<bool> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::HeartbeatBootstrap {
                scope: scope.clone(),
                generation,
                now_unix_secs,
                reply: otx,
            })
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn write_bootstrap_chunk(
        &self,
        scope: &DeltaScope,
        generation: i64,
        nodes: Vec<DeltaNodeRecord>,
        now_unix_secs: i64,
    ) -> Result<BootstrapChunkResult> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::WriteBootstrapChunk {
                scope: scope.clone(),
                generation,
                nodes,
                now_unix_secs,
                reply: otx,
            })
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn commit_bootstrap(
        &self,
        scope: &DeltaScope,
        session: &BootstrapSession,
        start_page_token: Option<String>,
        now_unix_secs: i64,
    ) -> Result<DeltaCommitOutcome> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::CommitBootstrap {
                scope: scope.clone(),
                session: session.clone(),
                start_page_token,
                now_unix_secs,
                reply: otx,
            })
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn abort_bootstrap(&self, scope: &DeltaScope, generation: i64) -> Result<()> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::AbortBootstrap(scope.clone(), generation, otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn prune_inactive_generations(
        &self,
        scope: &DeltaScope,
        now_unix_secs: i64,
    ) -> Result<usize> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::PruneInactiveGenerations(
                scope.clone(),
                now_unix_secs,
                otx,
            ))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn get_validation_state(&self, scope: &DeltaScope) -> Result<Option<ValidationState>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::GetValidationState(scope.clone(), otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn get_overflowed_at(&self, scope: &DeltaScope) -> Result<Option<i64>> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::GetOverflowedAt(scope.clone(), otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn mark_overflowed(&self, scope: &DeltaScope, now_unix_secs: i64) -> Result<()> {
        let (otx, orx) = oneshot::channel();
        self.inv_tx
            .send(InvCmd::MarkOverflowed(scope.clone(), now_unix_secs, otx))
            .map_err(|_| Error::state_store("inventory actor stopped"))?;
        orx.await
            .map_err(|_| Error::state_store("inventory actor dropped reply"))?
    }

    async fn acquire_scope_lock(
        &self,
        scope: &DeltaScope,
        purpose: &str,
    ) -> Result<Option<InventoryLockGuard>> {
        let lock_key = delta_scope_lock_key(scope, purpose);
        Ok(Some(ScopeLocker::acquire(self, &lock_key).await?))
    }

    async fn try_acquire_scope_lock(
        &self,
        scope: &DeltaScope,
        purpose: &str,
    ) -> Result<Option<InventoryLockGuard>> {
        let lock_key = delta_scope_lock_key(scope, purpose);
        ScopeLocker::try_acquire(self, &lock_key).await
    }
}

#[async_trait]
impl ScopeLocker for StateActor {
    async fn acquire(&self, key: &str) -> Result<InventoryLockGuard> {
        match &self.scope_locker {
            ActorScopeLocker::Disk(locker) => locker.acquire(key).await,
            ActorScopeLocker::Memory(locker) => locker.acquire(key).await,
        }
    }

    async fn try_acquire(&self, key: &str) -> Result<Option<InventoryLockGuard>> {
        match &self.scope_locker {
            ActorScopeLocker::Disk(locker) => locker.try_acquire(key).await,
            ActorScopeLocker::Memory(locker) => locker.try_acquire(key).await,
        }
    }
}
