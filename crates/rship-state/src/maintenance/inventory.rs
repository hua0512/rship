//! Provider-agnostic `<state_dir>/inventory/*.db` inspection, classification,
//! race-free unlinking, and orphan/idle/empty pruning.

use rship_core::state::BOOTSTRAP_LEASE_TTL_SECS;
use rship_core::{Error, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::actor::remove_sqlite_files_raw;
use crate::lock::ProcessLock;
use crate::schema::is_sqlite_busy;

use super::InventoryPruneReport;
use super::throttle::maybe_vacuum_conn;

/// Provider-agnostic inspection result for one `<state_dir>/inventory/<hash>.db` shard.
#[derive(Debug, Default)]
pub(crate) struct ShardInspection {
    pub(crate) remotes: HashSet<String>,
    pub(crate) has_any_rows: bool,
    pub(crate) has_live_lease: bool,
    pub(crate) is_legacy_v1: bool,
    pub(crate) max_updated_at: Option<i64>,
}

/// Classification decision shared by both on-disk `prune_inventory_dir` and in-memory
/// `prune_inventories_in_memory` so priority rules stay strictly identical.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InventoryPruneAction {
    RemoveLegacy,
    RemoveEmpty,
    RemoveOrphan,
    RemoveIdle,
    DeletePartialOrphans(Vec<String>),
}

enum TargetRemoteProbe {
    Absent,
    SoleOwner,
    SharedOwner,
}

fn quote_sql_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn list_user_tables(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut tables = Vec::new();
    for r in rows {
        tables.push(r?);
    }
    Ok(tables)
}

fn table_column_flags(conn: &Connection, table: &str) -> rusqlite::Result<(bool, bool)> {
    let qt = quote_sql_ident(table);
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({qt});"))?;
    let mut rows = stmt.query([])?;
    let mut has_remote_name = false;
    let mut has_updated_at = false;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == "remote_name" {
            has_remote_name = true;
        } else if name == "updated_at" {
            has_updated_at = true;
        }
    }
    Ok((has_remote_name, has_updated_at))
}

pub(super) fn sqlite_companion_path(db_path: &Path, suffix: &str) -> PathBuf {
    if suffix.is_empty() {
        db_path.to_path_buf()
    } else {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        PathBuf::from(os)
    }
}

pub(super) fn sqlite_file_group_bytes(db_path: &Path) -> u64 {
    ["", "-wal", "-shm"]
        .into_iter()
        .map(|s| {
            std::fs::metadata(sqlite_companion_path(db_path, s))
                .map(|m| m.len())
                .unwrap_or(0)
        })
        .sum()
}

fn system_time_to_unix_secs(t: SystemTime) -> Option<i64> {
    t.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
}

pub(super) fn sqlite_file_group_mtime_secs(db_path: &Path) -> Option<i64> {
    let mut best: Option<i64> = None;
    for suffix in ["", "-wal"] {
        if let Ok(meta) = std::fs::metadata(sqlite_companion_path(db_path, suffix))
            && let Ok(modified) = meta.modified()
            && let Some(secs) = system_time_to_unix_secs(modified)
        {
            best = Some(match best {
                Some(prev) => prev.max(secs),
                None => secs,
            });
        }
    }
    best
}

/// Encode a filesystem path into a SQLite `file:...?immutable=1` URI when safe
/// (preventing SQLite from creating `-shm`/`-wal` sidecars or touching mtime during
/// `--dry-run` inspection when no `-wal` or `-shm` exists).
///
/// Resolves relative paths via `std::path::absolute`, strips non-UNC Windows verbatim drive
/// prefixes (`\\?\C:\...` -> `C:\...`), and percent-encodes non-ASCII UTF-8 bytes and URI
/// metacharacters so SQLite's URI parser reconstructs the exact UTF-8 path losslessly.
pub(super) fn path_to_immutable_sqlite_uri(path: &Path) -> Option<String> {
    let abs = std::path::absolute(path).ok()?;
    let raw = abs.to_str()?;
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\") {
        // Keep true UNC shares out of file:// URI encoding; strip verbatim drive prefix.
        if rest.starts_with("UNC\\") || rest.starts_with("unc\\") {
            return None;
        }
        rest
    } else if raw.starts_with(r"\\") {
        return None;
    } else {
        raw
    };
    let normalized = stripped.replace('\\', "/");
    let mut encoded = String::with_capacity(normalized.len() + 32);
    encoded.push_str("file:");
    if !normalized.starts_with('/') {
        // Windows drive-letter absolute path (`C:/...` -> `file:///C:/...`).
        encoded.push_str("///");
    } else {
        encoded.push_str("//");
    }
    for &byte in normalized.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b':' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                let _ = write!(encoded, "%{byte:02X}");
            }
        }
    }
    encoded.push_str("?immutable=1");
    Some(encoded)
}

/// Open an existing inventory DB strictly for inspection.
///
/// - When `dry_run` is `true`, **never** falls back to `SQLITE_OPEN_READ_WRITE` so dry-run
///   cannot recover/checkpoint a crashed WAL or bump `.db`'s `mtime` on disk.
/// - When no `-wal` or `-shm` companion exists, uses `?immutable=1` so SQLite does not
///   even create `-shm` sidecar files.
pub(crate) fn open_inventory_for_inspect(path: &Path, dry_run: bool) -> Option<Connection> {
    let has_wal = sqlite_companion_path(path, "-wal").exists();
    let has_shm = sqlite_companion_path(path, "-shm").exists();

    if !has_wal
        && !has_shm
        && let Some(uri) = path_to_immutable_sqlite_uri(path)
        && let Ok(conn) = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    {
        let _ = conn.busy_timeout(Duration::from_millis(50));
        let _ = conn.execute_batch("PRAGMA query_only = ON;");
        if list_user_tables(&conn).is_ok() {
            return Some(conn);
        }
    }

    let ro_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if let Ok(conn) = Connection::open_with_flags(path, ro_flags) {
        let _ = conn.busy_timeout(Duration::from_millis(50));
        let _ = conn.execute_batch("PRAGMA query_only = ON;");
        if list_user_tables(&conn).is_ok() {
            return Some(conn);
        }
    }

    if dry_run {
        return None;
    }

    let rw_flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, rw_flags).ok()?;
    let _ = conn.busy_timeout(Duration::from_millis(50));
    let _ = conn.execute_batch("PRAGMA query_only = ON;");
    list_user_tables(&conn).ok()?;
    Some(conn)
}

/// Collect distinct `remote_name` values from `table` using an ordered skip-scan loop
/// (`WHERE remote_name > ?1 ORDER BY remote_name ASC LIMIT 1`), which runs in `O(K log N)`
/// on tables whose primary key starts with `remote_name` instead of scanning every row.
fn collect_distinct_remotes_skip_scan(
    conn: &Connection,
    qt: &str,
    out: &mut HashSet<String>,
) -> rusqlite::Result<()> {
    let mut first_stmt = conn.prepare(&format!(
        "SELECT remote_name FROM {qt} WHERE remote_name IS NOT NULL ORDER BY remote_name ASC LIMIT 1"
    ))?;
    let mut current: Option<String> = first_stmt.query_row([], |r| r.get(0)).optional()?;
    let mut next_stmt = conn.prepare(&format!(
        "SELECT remote_name FROM {qt} WHERE remote_name > ?1 ORDER BY remote_name ASC LIMIT 1"
    ))?;
    while let Some(name) = current {
        if !name.is_empty() {
            out.insert(name.clone());
        }
        current = next_stmt.query_row([&name], |r| r.get(0)).optional()?;
    }
    Ok(())
}

fn scope_meta_has_lease_columns(conn: &Connection) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare("PRAGMA table_info(\"scope_meta\");")?;
    let mut rows = stmt.query([])?;
    let mut has_gen = false;
    let mut has_hb = false;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == "lease_generation" {
            has_gen = true;
        } else if name == "lease_heartbeat_at" {
            has_hb = true;
        }
    }
    Ok(has_gen && has_hb)
}

/// Inspect an already-open inventory connection requesting only the fields the caller needs.
///
/// - When `need_remotes == false && need_max_updated_at == false`: returns as soon as ANY
///   user table contains a single row (`O(1)` single-page read).
/// - A v3 shard whose `scope_meta` holds a live bootstrap lease
///   (`lease_heartbeat_at >= now_unix_secs - BOOTSTRAP_LEASE_TTL_SECS`) is never classified
///   as empty regardless of `delta_nodes` row count.
pub(crate) fn inspect_inventory_conn_with_need(
    conn: &Connection,
    need_remotes: bool,
    need_max_updated_at: bool,
    now_unix_secs: i64,
) -> Result<Option<ShardInspection>> {
    let tables = match list_user_tables(conn) {
        Ok(t) => t,
        Err(_) => return Ok(None),
    };
    let has_scope_meta = tables.iter().any(|t| t == "scope_meta");
    let has_legacy_v1_tables = tables
        .iter()
        .any(|t| t == "gdrive_nodes" || t == "change_tokens");
    if has_legacy_v1_tables && !has_scope_meta {
        return Ok(Some(ShardInspection {
            is_legacy_v1: true,
            ..ShardInspection::default()
        }));
    }
    let has_v2_meta_and_nodes = has_scope_meta && tables.iter().any(|t| t == "delta_nodes");
    let mut out = ShardInspection::default();
    for table in tables {
        let qt = quote_sql_ident(&table);
        let has_row = if has_v2_meta_and_nodes && table == "scope_meta" {
            // In v2/v3 single-scope shards, a bare `scope_meta` row with no token, no
            // overflow marker, no live bootstrap lease, and 0 `delta_nodes` rows
            // (e.g. aborted or expired first bootstrap) is logically empty so `RemoveEmpty`
            // can reclaim the shard.
            let live_lease = match scope_meta_has_lease_columns(conn) {
                Ok(true) => {
                    let lease_cutoff = now_unix_secs.saturating_sub(BOOTSTRAP_LEASE_TTL_SECS);
                    match conn
                        .query_row(
                            "SELECT 1 FROM scope_meta
                             WHERE lease_generation IS NOT NULL
                               AND lease_heartbeat_at IS NOT NULL
                               AND lease_heartbeat_at >= ?1
                             LIMIT 1",
                            [lease_cutoff],
                            |r| r.get::<_, i64>(0),
                        )
                        .optional()
                    {
                        Ok(v) => v.is_some(),
                        Err(_) => return Ok(None),
                    }
                }
                Ok(false) => false,
                Err(_) => return Ok(None),
            };
            if live_lease {
                out.has_live_lease = true;
            }
            let meta_has_state = if live_lease {
                true
            } else {
                match conn
                    .query_row(
                        "SELECT 1 FROM scope_meta WHERE token IS NOT NULL OR overflowed_at IS NOT NULL LIMIT 1",
                        [],
                        |r| r.get::<_, i64>(0),
                    )
                    .optional()
                {
                    Ok(v) => v.is_some(),
                    Err(_) => return Ok(None),
                }
            };
            let nodes_has_row = if meta_has_state {
                false
            } else {
                match conn
                    .query_row("SELECT 1 FROM delta_nodes LIMIT 1", [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .optional()
                {
                    Ok(v) => v.is_some(),
                    Err(_) => return Ok(None),
                }
            };
            meta_has_state || nodes_has_row
        } else {
            match conn
                .query_row(&format!("SELECT 1 FROM {qt} LIMIT 1"), [], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()
            {
                Ok(v) => v.is_some(),
                Err(_) => return Ok(None),
            }
        };
        if !has_row {
            continue;
        }
        out.has_any_rows = true;

        if !need_remotes && !need_max_updated_at {
            // Fast O(1) exit for empty-only checks (hourly automatic maintenance).
            return Ok(Some(out));
        }

        let (has_remote_name, has_updated_at) = match table_column_flags(conn, &table) {
            Ok(flags) => flags,
            Err(_) => return Ok(None),
        };
        if need_remotes
            && has_remote_name
            && collect_distinct_remotes_skip_scan(conn, &qt, &mut out.remotes).is_err()
        {
            return Ok(None);
        }
        // On v2/v3 single-scope shards, `scope_meta.updated_at` is atomically updated on
        // every write (bootstrap, change batch, overflow). Reading `MAX(updated_at)` from
        // the 1-row `scope_meta` table avoids a full table scan of `delta_nodes`.
        let skip_node_scan = has_v2_meta_and_nodes && table == "delta_nodes";
        if need_max_updated_at && has_updated_at && !skip_node_scan {
            let max_ts: Option<i64> = match conn
                .query_row(&format!("SELECT MAX(updated_at) FROM {qt}"), [], |r| {
                    r.get::<_, Option<i64>>(0)
                })
                .optional()
            {
                Ok(v) => v.flatten(),
                Err(_) => return Ok(None),
            };
            if let Some(ts) = max_ts {
                out.max_updated_at = Some(match out.max_updated_at {
                    Some(prev) => prev.max(ts),
                    None => ts,
                });
            }
        }
    }

    Ok(Some(out))
}

/// Decide the pruning action for an inspected inventory shard (shared by on-disk and in-memory
/// pruning). Priority order:
/// 1. Legacy v1 shard (`gdrive_nodes`/`change_tokens` tables with no `scope_meta`).
/// 2. Empty 0-row shard (subject to `empty_min_age` against `mtime_secs`).
/// 3. Fully orphaned shard (all discovered `remote_name`s absent from `active_remotes`).
/// 4. Idle shard (effective activity `max(mtime_secs, max_updated_at)` older than `max_idle_age`).
/// 5. Partially orphaned multi-remote shard (only remove orphaned remote rows).
pub(crate) fn classify_inventory_shard(
    inspection: &ShardInspection,
    mtime_secs: Option<i64>,
    active_remotes: Option<&HashSet<String>>,
    max_idle_age: Option<Duration>,
    empty_min_age: Duration,
    now_unix_secs: i64,
) -> Option<InventoryPruneAction> {
    if inspection.has_live_lease {
        return None;
    }
    if inspection.is_legacy_v1 {
        return Some(InventoryPruneAction::RemoveLegacy);
    }
    if !inspection.has_any_rows {
        let empty_min_secs = i64::try_from(empty_min_age.as_secs()).unwrap_or(i64::MAX);
        let too_fresh = !empty_min_age.is_zero()
            && mtime_secs.is_some_and(|m| m <= now_unix_secs && now_unix_secs - m < empty_min_secs);
        return if too_fresh {
            None
        } else {
            Some(InventoryPruneAction::RemoveEmpty)
        };
    }

    let is_idle = max_idle_age.is_some_and(|idle_dur| {
        let idle_secs = i64::try_from(idle_dur.as_secs()).unwrap_or(i64::MAX);
        let mtime_fresh =
            mtime_secs.is_some_and(|m| m <= now_unix_secs && now_unix_secs - m < idle_secs);
        if mtime_fresh {
            return false;
        }
        let effective_ts = match (mtime_secs, inspection.max_updated_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        effective_ts.is_some_and(|ts| now_unix_secs.saturating_sub(ts) >= idle_secs)
    });

    if let Some(configured) = active_remotes
        && !inspection.remotes.is_empty()
    {
        let orphans: Vec<String> = inspection
            .remotes
            .iter()
            .filter(|r| !configured.contains(*r))
            .cloned()
            .collect();
        if orphans.len() == inspection.remotes.len() {
            return Some(InventoryPruneAction::RemoveOrphan);
        }
        if is_idle {
            return Some(InventoryPruneAction::RemoveIdle);
        }
        if !orphans.is_empty() {
            return Some(InventoryPruneAction::DeletePartialOrphans(orphans));
        }
        return None;
    }

    if is_idle {
        Some(InventoryPruneAction::RemoveIdle)
    } else {
        None
    }
}

/// Fast `O(log N)` probe determining whether `remote_name` owns `path` exclusively, shares it
/// with another remote, or is absent — without scanning `updated_at` or enumerating rows.
fn probe_inventory_target_remote(path: &Path, remote_name: &str) -> Option<TargetRemoteProbe> {
    let conn = open_inventory_for_inspect(path, false)?;
    let tables = list_user_tables(&conn).ok()?;
    let mut saw_target = false;
    let mut saw_other = false;

    for table in tables {
        let (has_remote_name, _) = table_column_flags(&conn, &table).ok()?;
        if !has_remote_name {
            continue;
        }
        let qt = quote_sql_ident(&table);
        if !saw_target {
            let found: Option<i64> = conn
                .query_row(
                    &format!("SELECT 1 FROM {qt} WHERE remote_name = ?1 LIMIT 1"),
                    [remote_name],
                    |r| r.get(0),
                )
                .optional()
                .ok()?;
            if found.is_some() {
                saw_target = true;
            }
        }
        if !saw_other {
            let other: Option<i64> = conn
                .query_row(
                    &format!(
                        "SELECT 1 FROM {qt} WHERE remote_name IS NOT NULL AND remote_name != ?1 LIMIT 1"
                    ),
                    [remote_name],
                    |r| r.get(0),
                )
                .optional()
                .ok()?;
            if other.is_some() {
                saw_other = true;
            }
        }
        if saw_target && saw_other {
            return Some(TargetRemoteProbe::SharedOwner);
        }
    }

    Some(if !saw_target {
        TargetRemoteProbe::Absent
    } else if saw_other {
        TargetRemoteProbe::SharedOwner
    } else {
        TargetRemoteProbe::SoleOwner
    })
}

fn is_windows_sharing_busy(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    {
        err.kind() == std::io::ErrorKind::PermissionDenied
            || matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

/// Transition `db_path` out of WAL mode under zero-wait exclusive locking.
///
/// Executing `PRAGMA journal_mode = DELETE;` requires SQLite's exclusive `WAL_DMS_LOCK`,
/// so it fails immediately with `SQLITE_BUSY` whenever **any** other process holds an open
/// connection to `db_path` (even an idle connection between transactions) and atomically
/// checkpoints + removes `-wal` and `-shm` when uncontended.
fn detach_wal_if_uncontended(db_path: &Path) -> bool {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(db_path, flags) else {
        return false;
    };
    let _ = conn.busy_timeout(Duration::ZERO);
    if conn
        .execute_batch("PRAGMA locking_mode = EXCLUSIVE;")
        .is_err()
    {
        return false;
    }
    if conn.execute_batch("BEGIN EXCLUSIVE;").is_err() {
        return false;
    }
    let _ = conn.execute_batch("ROLLBACK;");
    let mode_res: rusqlite::Result<String> =
        conn.query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0));
    match mode_res {
        Ok(mode) => !mode.eq_ignore_ascii_case("wal"),
        Err(_) => false,
    }
}

/// Remove a SQLite inventory shard (`-wal`, `-shm`, `.db`) only when no other process holds
/// an open connection on it, coordinated with `<inventory_dir>/.gc.lock` (matching
/// `ActorState::open_inventory_conn`) to close Unix TOCTOU races.
///
/// Returns `Ok(true)` if removed, `Ok(false)` if busy/contended, and `Err` on real OS I/O
/// errors (such as read-only filesystems or hardware I/O failures).
pub(crate) fn remove_sqlite_files_if_unbusy(db_path: &Path) -> Result<bool> {
    let gc_lock = if let Some(parent) = db_path.parent()
        && parent.is_dir()
    {
        match ProcessLock::try_acquire_file(&parent.join(".gc.lock")) {
            Ok(lock) => Some(lock),
            Err(_) => return Ok(false),
        }
    } else {
        None
    };

    if !db_path.exists() {
        drop(gc_lock);
        return Ok(false);
    }

    if !detach_wal_if_uncontended(db_path) {
        drop(gc_lock);
        return Ok(false);
    }

    let res = match remove_sqlite_files_raw(db_path) {
        Ok(()) => Ok(true),
        Err((_, e)) if is_windows_sharing_busy(&e) => Ok(false),
        Err((p, e)) => Err(Error::io(
            format!("remove sqlite file `{}`", p.display()),
            e,
        )),
    };
    drop(gc_lock);
    res
}

/// Delete all rows belonging to `remote_name` from every table in `conn` carrying a
/// `remote_name` column (used for multi-remote shards and in-memory parity).
pub(crate) fn delete_remote_rows_in_conn(conn: &Connection, remote_name: &str) -> Result<usize> {
    let tables = list_user_tables(conn)
        .map_err(|e| Error::state_store(format!("list inventory tables: {e}")))?;
    let mut matching_tables = Vec::new();
    for table in tables {
        let (has_remote_name, _) = table_column_flags(conn, &table)
            .map_err(|e| Error::state_store(format!("inspect inventory table `{table}`: {e}")))?;
        if has_remote_name {
            matching_tables.push(table);
        }
    }
    if matching_tables.is_empty() {
        return Ok(0);
    }
    let mut total_deleted = 0usize;
    let mut deleted_scope_meta = false;
    for table in &matching_tables {
        let qt = quote_sql_ident(table);
        let n = conn
            .execute(
                &format!("DELETE FROM {qt} WHERE remote_name = ?1"),
                [remote_name],
            )
            .map_err(|e| {
                Error::state_store(format!("delete remote `{remote_name}` from `{table}`: {e}"))
            })?;
        if table == "scope_meta" && n > 0 {
            deleted_scope_meta = true;
        }
        total_deleted += n;
    }
    if deleted_scope_meta {
        // In v2 single-scope shards, `delta_nodes` omits `remote_name`; once `scope_meta`
        // for that remote is deleted, cascade-delete `delta_nodes` so no orphan rows remain.
        let _ = conn.execute("DELETE FROM delta_nodes", []);
    }
    Ok(total_deleted)
}

/// Delete all rows belonging to `remote_name` from every table in `db_path` that carries a
/// `remote_name` column (used only when a shard holds rows for multiple remotes).
pub(crate) fn delete_remote_rows_in_shard(db_path: &Path, remote_name: &str) -> Result<bool> {
    let shard_timeout = Duration::from_millis(200);
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let mut conn = match Connection::open_with_flags(db_path, flags) {
        Ok(c) => c,
        Err(e) if is_sqlite_busy(&e) => return Ok(false),
        Err(e) => {
            return Err(Error::state_store(format!(
                "open inventory shard `{}`: {e}",
                db_path.display()
            )));
        }
    };
    let _ = conn.busy_timeout(shard_timeout);
    let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(e) if is_sqlite_busy(&e) => return Ok(false),
        Err(e) => {
            return Err(Error::state_store(format!(
                "begin inventory remote-delete tx: {e}"
            )));
        }
    };
    let total_deleted = delete_remote_rows_in_conn(&tx, remote_name)?;
    tx.commit()
        .map_err(|e| Error::state_store(format!("commit inventory remote-delete tx: {e}")))?;
    if total_deleted > 0 {
        let _ = maybe_vacuum_conn(&conn, 64, 0.50, false, shard_timeout);
    }
    Ok(total_deleted > 0)
}

/// Remove every inventory shard (or matching rows) owned by `remote_name` under
/// `<state_dir>/inventory/` without requiring `StateActor` or `journal.db` to be opened.
///
/// Provider-agnostic: inspects every user table with a `remote_name` column in `O(log N)`.
pub fn delete_remote_inventories_in_dir(state_dir: &Path, remote_name: &str) -> Result<usize> {
    delete_remote_inventories_inner(&state_dir.join("inventory"), remote_name, |_| {})
}

pub(crate) fn delete_remote_inventories_inner(
    inventory_dir: &Path,
    remote_name: &str,
    mut before_remove: impl FnMut(&Path),
) -> Result<usize> {
    if !inventory_dir.is_dir() {
        return Ok(0);
    }
    let Ok(entries) = std::fs::read_dir(inventory_dir) else {
        return Ok(0);
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("db") {
            continue;
        }
        let Some(probe) = probe_inventory_target_remote(&path, remote_name) else {
            continue;
        };
        match probe {
            TargetRemoteProbe::Absent => continue,
            TargetRemoteProbe::SoleOwner => {
                before_remove(&path);
                if remove_sqlite_files_if_unbusy(&path)? {
                    removed += 1;
                }
            }
            TargetRemoteProbe::SharedOwner => {
                before_remove(&path);
                if delete_remote_rows_in_shard(&path, remote_name)? {
                    removed += 1;
                }
            }
        }
    }
    Ok(removed)
}

/// Standalone provider-agnostic inventory pruning under `<state_dir>/inventory/`
/// (usable without opening `StateActor`, e.g., for side-effect-free `--dry-run` previews).
pub fn prune_inventory_dir_standalone(
    state_dir: &Path,
    active_remotes: Option<&HashSet<String>>,
    max_idle_age: Option<Duration>,
    empty_min_age: Duration,
    dry_run: bool,
    now_unix_secs: i64,
) -> Result<InventoryPruneReport> {
    prune_inventory_dir(
        &state_dir.join("inventory"),
        active_remotes,
        max_idle_age,
        empty_min_age,
        dry_run,
        now_unix_secs,
        |_| {},
    )
}

/// Provider-agnostically inspect and prune `<inventory_dir>/*.db` shards.
pub(crate) fn prune_inventory_dir(
    inventory_dir: &Path,
    active_remotes: Option<&HashSet<String>>,
    max_idle_age: Option<Duration>,
    empty_min_age: Duration,
    dry_run: bool,
    now_unix_secs: i64,
    mut before_remove: impl FnMut(&Path),
) -> Result<InventoryPruneReport> {
    let mut report = InventoryPruneReport::default();
    if !inventory_dir.is_dir() {
        return Ok(report);
    }
    let Ok(entries) = std::fs::read_dir(inventory_dir) else {
        return Ok(report);
    };

    let idle_secs = max_idle_age.map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|e| e.to_str()) != Some("db") {
            continue;
        }
        report.scanned += 1;

        // Capture mtime and size BEFORE opening SQLite so inspection never skews them.
        let mtime_secs = sqlite_file_group_mtime_secs(&path);
        let group_bytes = sqlite_file_group_bytes(&path);

        // Only scan `MAX(updated_at)` when `max_idle_age` is requested AND `mtime_secs` is
        // already old enough to potentially be idle.
        let need_remotes = active_remotes.is_some();
        let mtime_is_fresh_for_idle = idle_secs.is_some_and(|idle| {
            mtime_secs.is_some_and(|m| m <= now_unix_secs && now_unix_secs - m < idle)
        });
        let need_max_updated_at = idle_secs.is_some() && !mtime_is_fresh_for_idle;

        let Some(conn) = open_inventory_for_inspect(&path, dry_run) else {
            report.skipped_busy += 1;
            continue;
        };
        let inspection_res = inspect_inventory_conn_with_need(
            &conn,
            need_remotes,
            need_max_updated_at,
            now_unix_secs,
        );
        drop(conn);

        let Some(inspection) = inspection_res? else {
            report.skipped_busy += 1;
            continue;
        };

        let Some(action) = classify_inventory_shard(
            &inspection,
            mtime_secs,
            active_remotes,
            max_idle_age,
            empty_min_age,
            now_unix_secs,
        ) else {
            continue;
        };

        match action {
            InventoryPruneAction::DeletePartialOrphans(orphans) => {
                if !dry_run {
                    before_remove(&path);
                    let mut any_deleted = false;
                    for orphan in &orphans {
                        if delete_remote_rows_in_shard(&path, orphan)? {
                            any_deleted = true;
                        }
                    }
                    if !any_deleted {
                        report.skipped_busy += 1;
                        continue;
                    }
                }
                report.removed_orphans += 1;
            }
            InventoryPruneAction::RemoveLegacy
            | InventoryPruneAction::RemoveEmpty
            | InventoryPruneAction::RemoveOrphan
            | InventoryPruneAction::RemoveIdle => {
                if !dry_run {
                    before_remove(&path);
                    if !remove_sqlite_files_if_unbusy(&path)? {
                        report.skipped_busy += 1;
                        continue;
                    }
                }
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(group_bytes);
                match action {
                    InventoryPruneAction::RemoveLegacy => report.removed_legacy += 1,
                    InventoryPruneAction::RemoveEmpty => report.removed_empty += 1,
                    InventoryPruneAction::RemoveOrphan => report.removed_orphans += 1,
                    InventoryPruneAction::RemoveIdle => report.removed_idle += 1,
                    InventoryPruneAction::DeletePartialOrphans(_) => unreachable!(),
                }
            }
        }
    }

    Ok(report)
}
