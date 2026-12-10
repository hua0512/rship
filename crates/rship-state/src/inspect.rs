//! Read-only view of `<state_dir>/journal.db` for side-effect-free previews
//! (`rship gc --dry-run`).
//!
//! Opening a [`crate::StateActor`] is not read-only: it creates the state directory, may run
//! schema migrations, and checkpoints the WAL on shutdown. [`JournalInspector`] opens the
//! journal with `SQLITE_OPEN_READ_ONLY` (immutable when no `-wal`/`-shm` exists), so it never
//! writes to the database, its sidecars, or its mtime.

use rship_core::state::{JobRecord, OperationRecord};
use rship_core::{Error, Result};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::actor::{query_active_ops, query_job, query_jobs};
use crate::maintenance::{
    BaselinePruneReport, JobPrunePolicy, JobPruneReport, open_inventory_for_inspect,
    prune_baseline_dir,
};
use crate::schema::JOURNAL_SCHEMA_VERSION;

/// Read-only handle on an existing `journal.db` (see the module docs).
pub struct JournalInspector {
    conn: Connection,
    state_dir: PathBuf,
}

impl std::fmt::Debug for JournalInspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalInspector")
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

impl JournalInspector {
    /// Open `<state_dir>/journal.db` read-only. `Ok(None)` when it does not exist; an error
    /// when it cannot be opened or was written by a newer rship.
    pub fn open(state_dir: &Path) -> Result<Option<Self>> {
        let path = state_dir.join("journal.db");
        if !path.is_file() {
            return Ok(None);
        }
        let conn = open_inventory_for_inspect(&path, true).ok_or_else(|| {
            Error::state_store(format!(
                "open `{}` read-only (is another process holding it locked?)",
                path.display()
            ))
        })?;
        let _ = conn.busy_timeout(crate::schema::STATE_DB_BUSY_TIMEOUT);
        let version: i64 = conn
            .query_row("PRAGMA user_version;", [], |r| r.get(0))
            .map_err(|e| Error::state_store(format!("read journal.db schema version: {e}")))?;
        if version > i64::from(JOURNAL_SCHEMA_VERSION) {
            return Err(Error::state_store(format!(
                "journal.db schema version {version} is newer than this rship supports \
                 ({JOURNAL_SCHEMA_VERSION}); upgrade rship"
            )));
        }
        Ok(Some(Self {
            conn,
            state_dir: state_dir.to_path_buf(),
        }))
    }

    /// All rows of `operations`, newest first (same as
    /// [`rship_core::state::JournalStore::list_active_operations`]).
    pub fn list_operations(&self) -> Result<Vec<OperationRecord>> {
        query_active_ops(&self.conn)
    }

    /// The job row for `job_id`, if any.
    pub fn get_job(&self, job_id: &str) -> Result<Option<JobRecord>> {
        query_job(&self.conn, job_id)
    }

    /// Up to `limit` most recently updated jobs.
    pub fn list_jobs(&self, limit: usize) -> Result<Vec<JobRecord>> {
        query_jobs(&self.conn, limit)
    }

    /// What [`crate::StateActor::prune_jobs_report`] would remove, treating operations in
    /// `ignore_op_ids` as already deleted.
    pub fn preview_prune_jobs(
        &self,
        policy: &JobPrunePolicy,
        now_unix_secs: i64,
        ignore_op_ids: &[String],
    ) -> Result<JobPruneReport> {
        crate::actor::preview_prune_jobs(
            &self.conn,
            *policy,
            now_unix_secs,
            ignore_op_ids,
            Some(&self.state_dir),
        )
    }

    /// What [`crate::StateActor::prune_baselines`] would remove.
    pub fn preview_prune_baselines(
        &self,
        older_than: Duration,
        now_unix_secs: i64,
    ) -> Result<BaselinePruneReport> {
        prune_baseline_dir(
            &self.state_dir,
            Some(&self.conn),
            older_than,
            now_unix_secs,
            true,
            |_| {},
        )
    }
}
