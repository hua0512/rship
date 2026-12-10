//! Point reads of `journal.db` answered on the calling task from pooled read-only connections.
//!
//! The engine looks operations up two or three times per file. Sent through the actor, every
//! lookup costs a thread round trip, waits for whatever commit (and fsync) the actor is in,
//! and, when it lands among writes, holds the caller back long enough that callers stop
//! meeting in the same group commit. A WAL reader instead sees the latest committed state
//! without waiting for the writer, and it reads the database itself, so writes by other
//! processes are visible. Writes are acknowledged only after they commit, so a caller always
//! reads its own earlier writes.

use rusqlite::{Connection, OpenFlags};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Idle connections kept for reuse; more may be open while that many reads run at once.
const MAX_IDLE_READERS: usize = 16;

pub(super) struct JournalReadPool {
    path: PathBuf,
    idle: Mutex<Vec<Connection>>,
    /// Set by [`Self::close`], or after a connection failed to open: every read then goes
    /// through the actor.
    disabled: AtomicBool,
}

impl JournalReadPool {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            idle: Mutex::new(Vec::new()),
            disabled: AtomicBool::new(false),
        }
    }

    /// Run `read` on a pooled connection. `None` means "ask the actor": the pool is closed,
    /// no connection could be opened, or the read failed (for example `SQLITE_BUSY` while
    /// another process holds the database exclusively; pooled connections never wait for a
    /// lock, so the calling task never blocks on one). The actor then produces the answer, or
    /// the error, exactly as without the pool.
    pub(super) fn try_read<T>(
        &self,
        read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    ) -> Option<T> {
        if self.disabled.load(Ordering::Acquire) {
            return None;
        }
        let conn = match self.idle.lock().ok()?.pop() {
            Some(conn) => conn,
            None => match self.open() {
                Some(conn) => conn,
                None => {
                    self.disabled.store(true, Ordering::Release);
                    return None;
                }
            },
        };
        let res = read(&conn).ok()?;
        if !self.disabled.load(Ordering::Acquire)
            && let Ok(mut idle) = self.idle.lock()
            && idle.len() < MAX_IDLE_READERS
        {
            idle.push(conn);
        }
        Some(res)
    }

    fn open(&self) -> Option<Connection> {
        let conn = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        conn.busy_timeout(Duration::ZERO).ok()?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA cache_size = -512;")
            .ok()?;
        Some(conn)
    }

    /// Stop serving reads and close every idle connection (the actor is shutting down; on
    /// Windows open handles would keep `journal.db` from being removed).
    pub(super) fn close(&self) {
        self.disabled.store(true, Ordering::Release);
        if let Ok(mut idle) = self.idle.lock() {
            idle.clear();
        }
    }
}
