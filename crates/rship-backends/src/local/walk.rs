//! Parallel bounded-concurrency local directory walker with symlink-cycle detection,
//! directory pruning, depth limiting, and batched `EntryStream` delivery.

use super::fs_util::{
    decode_local_rel_path, ensure_no_symlink_escape, metadata_to_entry, path_to_slash_utf8,
    strip_root_prefix, to_os_path,
};
use super::{LocalBackend, PART_FILE_PREFIX};
use rship_core::backend::{DirPruner, EntryStream, ListOptions};
use rship_core::encoding::EncodingMode;
use rship_core::path::RelPath;
use rship_core::types::Entry;
use rship_core::{Error, Result};
use std::collections::VecDeque;
use std::fs::{DirEntry, FileType, Metadata};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use tokio::sync::mpsc;

const WALK_BATCH_SIZE: usize = 64;
const WALK_CHANNEL_CAP: usize = 16;

/// Entries sent to the consumer together, to keep channel traffic low.
type Batch = Vec<Result<Entry>>;

impl LocalBackend {
    pub(super) async fn list_with_options_impl(
        &self,
        prefix: &RelPath,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        let start = if prefix.is_root() {
            self.resolve_new(prefix)?
        } else {
            self.resolve_write_path(prefix, true).await?
        };
        let root = self.root.clone();
        let root_os = to_os_path(&root);
        let encoding = self.encoding;
        let effective_max_depth = options.effective_max_depth();
        let pruner = options.dir_pruner().cloned();
        let follow_symlinks = self.follow_symlinks;
        let start_is_root = start == root
            || strip_root_prefix(&start, &root).is_some_and(|r| r.as_os_str().is_empty());

        // D3-local: verify the local root exists before streaming. A missing/unmounted
        // root MUST fail with `ErrorKind::NotFound` rather than returning an empty tree.
        let start_check = start.clone();
        let root_check = root_os.clone();
        let start_is_dir = tokio::task::spawn_blocking(move || {
            stat_walk_start(&root_check, &start_check, follow_symlinks, start_is_root)
        })
        .await
        .map_err(|e| Error::protocol(format!("list_with_options stat join: {e}")))??;

        if !start_is_dir || effective_max_depth == Some(0) {
            return Ok(Box::pin(futures::stream::empty()));
        }

        let (tx, rx) = mpsc::channel::<Batch>(WALK_CHANNEL_CAP);

        tokio::task::spawn_blocking(move || {
            let walker = Walker {
                root_canon: std::fs::canonicalize(&root_os).ok(),
                start_canon: std::fs::canonicalize(&start).ok(),
                root,
                encoding,
                effective_max_depth,
                pruner,
                follow_symlinks,
                tx,
            };
            walker.walk(start);
        });

        Ok(flatten_batches(rx))
    }
}

/// Whether the walk's start is a directory. A missing start is `ErrorKind::NotFound`,
/// whether the root itself or only a sub-path of an existing root is missing.
fn stat_walk_start(
    root: &Path,
    start: &Path,
    follow_symlinks: bool,
    start_is_root: bool,
) -> Result<bool> {
    if !follow_symlinks && !start_is_root {
        ensure_no_symlink_escape(root, start)?;
    }
    let start_meta = if follow_symlinks || start_is_root {
        std::fs::metadata(start)
    } else {
        std::fs::symlink_metadata(start)
    };
    match start_meta {
        Ok(m) => Ok(m.is_dir()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if start_is_root {
                return Err(Error::not_found(format!(
                    "local root `{}` does not exist",
                    start.display()
                )));
            }
            // C1: a missing sub-path of an existing root is just as much an
            // error as a missing root (`sync nas:photso backup` must never look
            // like an empty source).
            match std::fs::metadata(root) {
                Err(re) if re.kind() == std::io::ErrorKind::NotFound => Err(Error::not_found(
                    format!("local root `{}` does not exist", root.display()),
                )),
                Err(re) => Err(Error::io(
                    format!("stat local root `{}`", root.display()),
                    re,
                )),
                Ok(_) => Err(Error::not_found(format!(
                    "local directory `{}` does not exist",
                    start.display()
                ))),
            }
        }
        Err(e) => Err(Error::io(format!("walk `{}`", start.display()), e)),
    }
}

/// Flatten the walker's batches into one entry stream.
fn flatten_batches(rx: mpsc::Receiver<Batch>) -> EntryStream {
    let stream = futures::stream::unfold(
        (rx, Batch::new().into_iter()),
        |(mut rx, mut cur)| async move {
            loop {
                if let Some(item) = cur.next() {
                    return Some((item, (rx, cur)));
                }
                let next_batch = rx.recv().await?;
                cur = next_batch.into_iter();
            }
        },
    );
    Box::pin(stream)
}

/// One directory still to scan.
struct DirJob {
    dir: PathBuf,
    depth: usize,
    /// Canonical targets of the directory symlinks followed to reach `dir`.
    symlink_targets: Arc<Vec<PathBuf>>,
}

/// Directories queued for the parallel workers.
struct WalkQueue {
    state: StdMutex<WalkShared>,
    wake: Condvar,
}

struct WalkShared {
    queue: VecDeque<DirJob>,
    /// Workers scanning a directory, which may still queue more.
    active: usize,
    cancelled: bool,
}

/// One local directory walk, run on blocking threads: it reports what it cannot read as
/// error items (never skipping it silently) and stops once the consumer is gone.
struct Walker {
    root: PathBuf,
    /// Canonical backend root and walk start, both checked for symlink cycles.
    root_canon: Option<PathBuf>,
    start_canon: Option<PathBuf>,
    encoding: EncodingMode,
    effective_max_depth: Option<usize>,
    pruner: Option<DirPruner>,
    follow_symlinks: bool,
    tx: mpsc::Sender<Batch>,
}

impl Walker {
    fn walk(&self, start: PathBuf) {
        // Lazily track canonicalized symlink directory targets only along branches
        // that actually traversed a directory symlink (zero `canonicalize` syscalls and
        // zero `Vec` clones for ordinary directories!).
        let empty_symlink_targets: Arc<Vec<PathBuf>> = Arc::new(Vec::new());

        // Fast single-thread scan first: flat or single-branch trees pay ZERO extra
        // OS thread-spawn overhead; as soon as >= 2 subdirectories queue up, fan out
        // across `max_workers` bounded scoped threads.
        let mut batch = Vec::with_capacity(WALK_BATCH_SIZE);
        let mut pending = Vec::new();
        let ok = self.scan_dir(
            DirJob {
                dir: start,
                depth: 0,
                symlink_targets: empty_symlink_targets,
            },
            &mut batch,
            &mut pending,
        );
        if !ok {
            return;
        }
        while pending.len() <= 1 {
            let Some(job) = pending.pop() else {
                let _ = self.flush(&mut batch);
                return;
            };
            if !self.scan_dir(job, &mut batch, &mut pending) {
                return;
            }
        }
        if !self.flush(&mut batch) {
            return;
        }
        self.walk_parallel(pending);
    }

    /// Fan-out bounded parallel directory walk across `2..=8` scoped OS threads.
    fn walk_parallel(&self, pending: Vec<DirJob>) {
        let max_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8);
        let bfs_threshold = max_workers * 4;
        let queue = WalkQueue {
            state: StdMutex::new(WalkShared {
                queue: pending.into(),
                active: 0,
                cancelled: false,
            }),
            wake: Condvar::new(),
        };
        std::thread::scope(|s| {
            for _ in 1..max_workers {
                s.spawn(|| self.work(&queue, bfs_threshold));
            }
            self.work(&queue, bfs_threshold);
        });
    }

    /// One parallel worker: scan queued directories until the walk finishes or stops.
    fn work(&self, queue: &WalkQueue, bfs_threshold: usize) {
        let mut local_batch = Vec::with_capacity(WALK_BATCH_SIZE);
        let mut local_subdirs = Vec::new();
        while let Some(job) = self.next_job(queue, bfs_threshold, &mut local_batch) {
            local_subdirs.clear();
            let keep_going = self.scan_dir(job, &mut local_batch, &mut local_subdirs);

            let mut st = crate::common::lock_unpoisoned(&queue.state);
            st.active -= 1;
            if !keep_going {
                st.cancelled = true;
                queue.wake.notify_all();
                return;
            }
            if !local_subdirs.is_empty() {
                st.queue.extend(local_subdirs.drain(..));
                queue.wake.notify_all();
            } else if st.active == 0 && st.queue.is_empty() {
                queue.wake.notify_all();
            }
        }
    }

    /// Take the next directory to scan (breadth-first while the queue is short,
    /// depth-first once it grows), waiting while other workers may still queue more.
    /// `None` once the walk stopped, or finished (after sending `local_batch`).
    fn next_job(
        &self,
        queue: &WalkQueue,
        bfs_threshold: usize,
        local_batch: &mut Batch,
    ) -> Option<DirJob> {
        let mut st = crate::common::lock_unpoisoned(&queue.state);
        loop {
            if st.cancelled || self.tx.is_closed() {
                st.cancelled = true;
                queue.wake.notify_all();
                return None;
            }
            let next = if st.queue.len() <= bfs_threshold {
                st.queue.pop_front()
            } else {
                st.queue.pop_back()
            };
            if let Some(j) = next {
                st.active += 1;
                return Some(j);
            }
            if st.active == 0 {
                queue.wake.notify_all();
                let _ = self.flush(local_batch);
                return None;
            }
            st = queue.wake.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Send the batch, if any, and start a new one; `false` once the consumer is gone.
    fn flush(&self, batch: &mut Batch) -> bool {
        if batch.is_empty() {
            return true;
        }
        let send = std::mem::replace(batch, Vec::with_capacity(WALK_BATCH_SIZE));
        self.tx.blocking_send(send).is_ok()
    }

    /// Add `item` to the batch, sending it once full; `false` once the consumer is gone.
    fn push(&self, item: Result<Entry>, batch: &mut Batch) -> bool {
        batch.push(item);
        batch.len() < WALK_BATCH_SIZE || self.flush(batch)
    }

    /// List the directory of `job` into `batch` and queue its subdirectories into
    /// `subdirs`. An unreadable directory or entry is sent as an error item. `false`
    /// once the consumer is gone (whatever `subdirs` holds then is dropped).
    fn scan_dir(&self, job: DirJob, batch: &mut Batch, subdirs: &mut Vec<DirJob>) -> bool {
        let rd = match std::fs::read_dir(&job.dir) {
            Ok(rd) => rd,
            Err(e) => {
                return self.push(
                    Err(Error::io(format!("walk `{}`", job.dir.display()), e)),
                    batch,
                );
            }
        };
        let child_depth = job.depth + 1;
        let can_descend = self
            .effective_max_depth
            .is_none_or(|limit| child_depth < limit);

        for dent_res in rd {
            if self.tx.is_closed() {
                return false;
            }
            let listed = match dent_res {
                Ok(dent) => self.visit(&job, &dent, child_depth, can_descend, subdirs),
                Err(e) => Err(Error::io(format!("walk `{}`", job.dir.display()), e)),
            };
            if let Some(item) = listed.transpose()
                && !self.push(item, batch)
            {
                return false;
            }
        }
        true
    }

    /// The entry the directory entry `dent` of `job` adds to the listing, queueing it into
    /// `subdirs` when it is a directory to scan too. `None` when it is not listed: an
    /// rship part file, a FIFO, socket or device, or a pruned directory.
    fn visit(
        &self,
        job: &DirJob,
        dent: &DirEntry,
        child_depth: usize,
        can_descend: bool,
        subdirs: &mut Vec<DirJob>,
    ) -> Result<Option<Entry>> {
        if let Some(name) = dent.file_name().to_str()
            && name.starts_with(PART_FILE_PREFIX)
        {
            return Ok(None);
        }
        let p = dent.path();
        let ft = dent
            .file_type()
            .map_err(|e| Error::io(format!("file_type `{}`", p.display()), e))?;
        // Skip Unix FIFOs, sockets, block/char devices cleanly.
        if !ft.is_file() && !ft.is_dir() && !ft.is_symlink() {
            return Ok(None);
        }
        let Some((meta, is_dir, cycle_checked_canon)) = self.entry_metadata(job, dent, &p, ft)?
        else {
            return Ok(None);
        };
        let (nfc_path, raw_override) = self.entry_paths(&p)?;

        if is_dir && self.pruner.as_ref().is_some_and(|pr| pr(&nfc_path)) {
            return Ok(None);
        }

        let entry = metadata_to_entry(&meta, raw_override, nfc_path);
        if is_dir && can_descend {
            let symlink_targets = if let Some(canon) = cycle_checked_canon {
                let mut next = (*job.symlink_targets).clone();
                next.push(canon);
                Arc::new(next)
            } else {
                job.symlink_targets.clone()
            };
            subdirs.push(DirJob {
                dir: p,
                depth: child_depth,
                symlink_targets,
            });
        }
        Ok(entry)
    }

    /// Metadata of the entry at `p`, whether it is walked as a directory, and the
    /// canonical target of a followed directory symlink. A symlink is followed only with
    /// `follow_symlinks`; `None` when it points at something other than a file or
    /// directory, and a directory symlink that leads back to an ancestor is an error.
    fn entry_metadata(
        &self,
        job: &DirJob,
        dent: &DirEntry,
        p: &Path,
        ft: FileType,
    ) -> Result<Option<(Metadata, bool, Option<PathBuf>)>> {
        if !(self.follow_symlinks && ft.is_symlink()) {
            let m = dent
                .metadata()
                .map_err(|e| Error::io(format!("metadata `{}`", p.display()), e))?;
            return Ok(Some((m, ft.is_dir(), None)));
        }
        let m = std::fs::metadata(p)
            .map_err(|e| Error::io(format!("follow symlink `{}`", p.display()), e))?;
        if !m.is_file() && !m.is_dir() {
            return Ok(None);
        }
        if !m.is_dir() {
            return Ok(Some((m, false, None)));
        }
        let canon = std::fs::canonicalize(p)
            .map_err(|e| Error::io(format!("canonicalize symlink `{}`", p.display()), e))?;
        if self.is_ancestor_cycle(job, &canon) {
            return Err(Error::invalid_path(format!(
                "symlink cycle detected at `{}` -> `{}`",
                p.display(),
                canon.display()
            )));
        }
        Ok(Some((m, true, Some(canon))))
    }

    /// The NFC path of the walked entry `p`, relative to the root, and its raw path when
    /// that differs (see [`rship_core::types::raw_path_override`]).
    fn entry_paths(&self, p: &Path) -> Result<(RelPath, Option<Box<str>>)> {
        let Some(rel_os) = strip_root_prefix(p, &self.root) else {
            return Err(Error::invalid_path(format!(
                "walked entry `{}` outside backend root `{}`",
                p.display(),
                self.root.display()
            )));
        };
        let Some(disk_rel) = path_to_slash_utf8(&rel_os) else {
            return Err(Error::invalid_path(format!(
                "non-UTF-8 path `{}`",
                p.display()
            )));
        };
        let decoded_raw = decode_local_rel_path(self.encoding, &disk_rel)?;
        let nfc_path = RelPath::parse(&decoded_raw)?;
        let raw_override = rship_core::types::raw_path_override(&nfc_path, &decoded_raw);
        Ok((nfc_path, raw_override))
    }

    /// Whether the directory symlink target `canon` is the root, the walk start, a
    /// symlink target already followed on this branch, or an ancestor of `job`.
    fn is_ancestor_cycle(&self, job: &DirJob, canon: &Path) -> bool {
        if job
            .symlink_targets
            .iter()
            .any(|t| t == canon || t.starts_with(canon))
        {
            return true;
        }
        if self
            .root_canon
            .as_ref()
            .is_some_and(|rc| rc.starts_with(canon))
        {
            return true;
        }
        if self
            .start_canon
            .as_ref()
            .is_some_and(|sc| sc.starts_with(canon))
        {
            return true;
        }
        for anc in job.dir.ancestors() {
            let Some(rel_anc) = strip_root_prefix(anc, &self.root) else {
                break;
            };
            if let Ok(anc_canon) = std::fs::canonicalize(to_os_path(anc))
                && anc_canon == canon
            {
                return true;
            }
            if rel_anc.as_os_str().is_empty() {
                break;
            }
        }
        false
    }
}
