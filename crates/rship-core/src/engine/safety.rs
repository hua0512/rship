//! Destination-safety decisions shared by every planning path (indexed, pipelined,
//! streaming-merge, single-file and file-list), so a safeguard added for one path cannot
//! be missing from another:
//!
//! - [`list_dst_root`]: a destination root that does not exist is an empty destination
//!   (`StorageBackend::list_stream` contract C1). A missing *source* root stays an
//!   observation error, so the run fails before any mutation.
//! - [`ProtectedDirs`]: every destination entry that survives the run protects its
//!   ancestor directories, so a destination-only directory is never planned for deletion
//!   while anything under it remains (paired entries, filtered or conflicted entries,
//!   subtrees pruned by a directory filter, failed or skipped deletes).
//! - [`admit_dst_entry`] / [`admit_source_entry`] / [`plan_dst_only`]: the per-entry
//!   decisions that feed it: path rules apply at listing, entry-attribute filters
//!   (`--min/max-size`, `--min/max-age`) after pairing.
//! - [`delete_dst_dir`] / [`remove_dir_tree`]: `delete` is never recursive (contract C2);
//!   a directory that turns out not to be empty is kept, and the one caller that must
//!   remove a whole subtree (`--force-type-replace`) removes the children explicitly.
//!   [`ProtectedDirs::mark_replaced`] hands such a subtree to that replacement: the delete
//!   phase never touches anything under it, and the replacement reports what it removed
//!   ([`RemovedTree`]).

use futures::StreamExt;
use std::collections::HashSet;
use std::sync::{Arc, Mutex as StdMutex};

use crate::backend::{BackendPath, DirPruner, EntryStream, ListOptions, StorageBackend};
use crate::error::{Error, ErrorKind, Result};
use crate::filter::FilterSet;
use crate::path::RelPath;
use crate::planner::{PlanOptions, PlannedAction, plan_dst_only_item};
use crate::progress::JobEventEmitter;
use crate::types::{Entry, EntryKind};

use super::{DeletedEntry, MAX_REPORT_DELETED, RunReport};

/// Upper bound on directories tracked by [`ProtectedDirs`] (a few MiB of paths).
const MAX_PROTECTED_DIRS: usize = 65_536;
/// Files removed per `delete_batch` call by [`remove_dir_tree`].
const REMOVE_TREE_CHUNK: usize = 1000;

/// What to do with one planned destination-only directory, decided right before it is
/// deleted (deepest first, after every file delete of the pass).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirDeleteDecision {
    /// A surviving entry lies under it: never delete.
    Keep,
    /// Nothing under it survives: delete it (a non-recursive delete).
    Delete,
    /// [`ProtectedDirs`] overflowed and can no longer tell: delete it only if a listing
    /// shows it empty (the non-recursive delete still guards hidden children).
    DeleteIfEmpty,
}

/// Bounded, ancestor-closed set of destination directories that hold at least one entry
/// surviving this run (excluded, conflicted, paired with a source entry, under a pruned
/// subtree, or whose delete failed or was skipped). Such a directory is never deleted.
///
/// Memory is bounded by [`MAX_PROTECTED_DIRS`]. Past it the set is dropped and
/// [`Self::dir_delete_decision`] falls back to [`DirDeleteDecision::DeleteIfEmpty`].
#[derive(Debug, Default)]
pub(crate) struct ProtectedDirs {
    dirs: HashSet<Box<str>>,
    overflowed: bool,
    /// Destination directories a `--force-type-replace` transfer replaces with a file (one
    /// path per replaced directory, not bounded by [`MAX_PROTECTED_DIRS`]: dropping one
    /// would let the delete phase act on a subtree the replacement already removed).
    replaced: HashSet<Box<str>>,
    /// Destination entries found to have a source counterpart (or a conflict) after a
    /// delete was planned for them. Past [`MAX_PROTECTED_DIRS`] every entry is kept.
    kept: HashSet<Box<str>>,
    keep_all: bool,
    /// Destination items that exist but could not be listed as an entry
    /// ([`Error::for_item`]).
    unlisted: HashSet<Box<str>>,
}

impl ProtectedDirs {
    /// Cancel a delete that may already be planned for `path`, and protect the directories
    /// above it.
    pub(crate) fn keep_entry(&mut self, path: &RelPath) {
        self.protect_ancestors(path);
        if self.keep_all {
            return;
        }
        if self.kept.len() >= MAX_PROTECTED_DIRS {
            self.kept = HashSet::new();
            self.keep_all = true;
            return;
        }
        self.kept.insert(path.as_str().into());
    }

    /// Whether a planned delete of `path` was cancelled ([`Self::keep_entry`]).
    pub(crate) fn is_kept(&self, path: &RelPath) -> bool {
        self.keep_all || self.kept.contains(path.as_str())
    }

    /// Leave `path` alone: the destination holds an item there that could not be listed.
    /// Returns `false` when too many are held already; the destination is then unknown.
    pub(crate) fn hold_unlisted(&mut self, path: &RelPath) -> bool {
        self.protect_ancestors(path);
        if self.unlisted.len() >= MAX_PROTECTED_DIRS {
            return false;
        }
        self.unlisted.insert(path.as_str().into());
        true
    }

    /// Whether the destination holds an item that could not be listed at `path` or above it.
    pub(crate) fn is_unlisted(&self, path: &RelPath) -> bool {
        if self.unlisted.is_empty() {
            return false;
        }
        let mut cur = path.as_str();
        loop {
            if self.unlisted.contains(cur) {
                return true;
            }
            match cur.rsplit_once('/') {
                Some((parent, _)) => cur = parent,
                None => return false,
            }
        }
    }

    /// Record that a transfer replaces the destination directory `dir` with a file. The
    /// replacement removes (and, with `--backup-dir`, archives) everything under it and
    /// reports it, so the delete phase leaves the whole subtree alone
    /// ([`Self::is_under_replaced`]).
    pub(crate) fn mark_replaced(&mut self, dir: &RelPath) {
        if !dir.is_root() {
            self.replaced.insert(dir.as_str().into());
        }
    }

    /// `true` when `path` lies under a directory marked by [`Self::mark_replaced`].
    pub(crate) fn is_under_replaced(&self, path: &RelPath) -> bool {
        if self.replaced.is_empty() {
            return false;
        }
        let mut cur = path.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if self.replaced.contains(parent) {
                return true;
            }
            cur = parent;
        }
        false
    }

    /// Record that `path` survives the run: protect every directory above it.
    pub(crate) fn protect_ancestors(&mut self, path: &RelPath) {
        self.protect_ancestors_str(path.as_str());
    }

    fn protect_ancestors_str(&mut self, path: &str) {
        if self.overflowed {
            return;
        }
        let mut cur = path;
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if self.dirs.contains(parent) {
                break;
            }
            if self.dirs.len() >= MAX_PROTECTED_DIRS {
                self.dirs = HashSet::new();
                self.overflowed = true;
                return;
            }
            self.dirs.insert(parent.into());
            cur = parent;
        }
    }

    /// `true` when `dir` must survive; after an overflow every directory is protected.
    #[cfg(test)]
    pub(crate) fn is_protected(&self, dir: &RelPath) -> bool {
        self.overflowed || self.dirs.contains(dir.as_str())
    }

    /// Decide whether a planned destination-only directory may be deleted.
    pub(crate) fn dir_delete_decision(&self, dir: &RelPath) -> DirDeleteDecision {
        if self.overflowed {
            DirDeleteDecision::DeleteIfEmpty
        } else if self.dirs.contains(dir.as_str()) {
            DirDeleteDecision::Keep
        } else {
            DirDeleteDecision::Delete
        }
    }

    /// Merge `other` into `self`.
    pub(crate) fn absorb(&mut self, other: ProtectedDirs) {
        self.replaced.extend(other.replaced);
        self.kept.extend(other.kept);
        self.keep_all |= other.keep_all;
        self.unlisted.extend(other.unlisted);
        if other.overflowed {
            self.dirs = HashSet::new();
            self.overflowed = true;
            return;
        }
        for dir in other.dirs {
            self.protect_dir_str(&dir);
        }
    }

    /// Protect `dir` itself and every directory above it.
    fn protect_dir_str(&mut self, dir: &str) {
        if self.overflowed || dir.is_empty() || self.dirs.contains(dir) {
            return;
        }
        if self.dirs.len() >= MAX_PROTECTED_DIRS {
            self.dirs = HashSet::new();
            self.overflowed = true;
            return;
        }
        self.dirs.insert(dir.into());
        self.protect_ancestors_str(dir);
    }
}

/// Collects the destination directories a listing's directory pruner skipped, so their
/// ancestors are never deleted (backends do not emit pruned directories at all).
#[derive(Clone, Default)]
pub(crate) struct PrunedDirSink(Arc<StdMutex<ProtectedDirs>>);

impl PrunedDirSink {
    /// A [`DirPruner`] equivalent to [`ListOptions::with_filter_pruning`]`(filter, prefix)`
    /// that records every directory it prunes (relative to `prefix`). `None` when the
    /// filter has no directory rules.
    pub(crate) fn pruner(&self, filter: &FilterSet, prefix: &RelPath) -> Option<DirPruner> {
        if !filter.has_dir_pruning() {
            return None;
        }
        let filter = filter.clone();
        let prefix_str = prefix.as_str().to_string();
        let sink = self.0.clone();
        Some(Arc::new(move |backend_dir: &RelPath| {
            let s = backend_dir.as_str();
            let rel = if prefix_str.is_empty() {
                s
            } else if s == prefix_str {
                return false;
            } else {
                match s
                    .strip_prefix(prefix_str.as_str())
                    .and_then(|r| r.strip_prefix('/'))
                {
                    Some(rest) => rest,
                    None => return false,
                }
            };
            let pruned = filter.should_prune_dir_str(rel);
            if pruned {
                sink.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .protect_ancestors_str(rel);
            }
            pruned
        }))
    }

    /// Recursive [`ListOptions`] for a destination listing under `prefix` that records
    /// what `filter` prunes.
    pub(crate) fn list_options(
        &self,
        filter: &FilterSet,
        prefix: &RelPath,
        prefer_full_sync: bool,
    ) -> ListOptions {
        ListOptions::recursive()
            .with_prefer_full_sync(prefer_full_sync)
            .with_shared_dir_pruner(self.pruner(filter, prefix))
    }

    /// Everything recorded so far.
    pub(crate) fn take(&self) -> ProtectedDirs {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

/// List the destination root for a sync (C1): a root that does not exist is an empty
/// destination, on every backend. Other errors are returned unchanged.
pub(crate) async fn list_dst_root(
    dst: &Arc<dyn StorageBackend>,
    prefix: &RelPath,
    options: &ListOptions,
) -> Result<EntryStream> {
    match dst.list_with_options(prefix, options).await {
        Err(e) if e.kind == ErrorKind::NotFound => Ok(Box::pin(futures::stream::empty())),
        other => other,
    }
}

/// Admit one listed destination entry (its path relative to the sync root) for planning.
/// Path rules apply at listing: an entry they exclude survives the run, so its ancestors
/// are protected. Entry-attribute rules apply after pairing ([`plan_dst_only`]).
pub(crate) fn admit_dst_entry(filter: &FilterSet, entry: &Entry, keep: &mut ProtectedDirs) -> bool {
    if filter.matches_entry_path(entry) {
        return true;
    }
    keep.protect_ancestors(&entry.nfc_path);
    false
}

/// Whether a listed destination entry that passed the path rules counts toward the observed
/// destination files `--max-delete-percent` and the high-delete notice compare planned
/// deletes with: a file the entry-attribute rules match too.
pub(crate) fn is_observed_dst_file(
    filter: &FilterSet,
    entry: &Entry,
    scan_started_ns: i64,
) -> bool {
    entry.kind == EntryKind::File && filter.matches_entry_attributes(entry, scan_started_ns)
}

/// Admit one source entry for planning after pairing it with its destination counterpart.
///
/// A destination entry that has a source counterpart is never deleted, so its ancestors
/// are protected. Returns `false` when the source entry fails an entry-attribute filter
/// (`--min-size`, `--max-size`, `--min-age`, `--max-age`) or the destination holds an item
/// at its path that could not be listed: it is then neither transferred nor does its
/// destination counterpart become deletable.
pub(crate) fn admit_source_entry(
    filter: &FilterSet,
    src: &Entry,
    dst: Option<&Entry>,
    scan_started_ns: i64,
    keep: &mut ProtectedDirs,
) -> bool {
    if let Some(d) = dst {
        keep.protect_ancestors(&d.nfc_path);
    }
    !keep.is_unlisted(&src.nfc_path) && filter.matches_entry_attributes(src, scan_started_ns)
}

/// Decide what happens to one destination-only entry. Returns the delete target, or
/// `None` when the entry survives (conflicted, excluded by the filter, or deletes are
/// gated off), in which case its ancestors are protected.
///
/// Directories are only *planned* here; whether one is actually deleted is decided by
/// [`ProtectedDirs::dir_delete_decision`] once every survivor is known.
pub(crate) fn plan_dst_only(
    dst: &Entry,
    filter: &FilterSet,
    scan_started_ns: i64,
    conflicted: bool,
    plan_opts: &PlanOptions,
    keep: &mut ProtectedDirs,
) -> Option<(BackendPath, EntryKind)> {
    if !conflicted
        && filter.matches_entry(dst, scan_started_ns)
        && let PlannedAction::Delete { dst, kind } = plan_dst_only_item(dst, plan_opts)
    {
        return Some((dst, kind));
    }
    keep.protect_ancestors(&dst.nfc_path);
    None
}

/// Outcome of [`delete_dst_dir`].
#[derive(Debug)]
pub(crate) enum DirDeleteOutcome {
    Deleted,
    /// It no longer existed (removed by someone else): nothing was deleted, not an error.
    AlreadyGone,
    /// Not empty (or not verifiably empty): kept, not an error.
    Kept,
    Failed(Error),
}

/// Delete one planned destination-only directory with a non-recursive delete (C2).
///
/// `DirectoryNotEmpty` means something under it survives (a hidden child, a file another
/// writer added): the directory is kept and that is not a run error.
pub(crate) async fn delete_dst_dir(
    dst: &Arc<dyn StorageBackend>,
    dir: &BackendPath,
    decision: DirDeleteDecision,
) -> DirDeleteOutcome {
    match decision {
        DirDeleteDecision::Keep => return DirDeleteOutcome::Kept,
        DirDeleteDecision::Delete => {}
        DirDeleteDecision::DeleteIfEmpty => match dst.list_stream(&dir.nfc_path, false).await {
            Ok(mut entries) => {
                if entries.next().await.is_some() {
                    return DirDeleteOutcome::Kept;
                }
            }
            Err(_) => return DirDeleteOutcome::Kept,
        },
    }
    match dst.delete_batch_detailed(std::slice::from_ref(dir)).await {
        Ok(mut outcome) => match outcome.failures.pop() {
            Some((_, e)) if e.is_directory_not_empty() => DirDeleteOutcome::Kept,
            Some((_, e)) => DirDeleteOutcome::Failed(e),
            None if !outcome.already_gone.is_empty() => DirDeleteOutcome::AlreadyGone,
            None => DirDeleteOutcome::Deleted,
        },
        Err(e) if e.is_directory_not_empty() => DirDeleteOutcome::Kept,
        Err(e) => DirDeleteOutcome::Failed(e),
    }
}

/// What a `--force-type-replace` replacement removed: every entry under the replaced
/// directory and the directory itself, each recorded when its delete succeeded (and, where
/// the backend can tell, only if it still existed). Paths are relative to the destination
/// root; at most [`MAX_REPORT_DELETED`] are kept, the counts stay exact.
pub(crate) struct RemovedTree {
    dst_prefix: RelPath,
    emitter: Option<JobEventEmitter>,
    files: u64,
    dirs: u64,
    items: Vec<DeletedEntry>,
    truncated: bool,
}

impl RemovedTree {
    pub(crate) fn new(dst_prefix: RelPath, emitter: Option<JobEventEmitter>) -> Self {
        Self {
            dst_prefix,
            emitter,
            files: 0,
            dirs: 0,
            items: Vec::new(),
            truncated: false,
        }
    }

    fn record(&mut self, full: &BackendPath, kind: EntryKind) {
        let rel = super::strip_rel_prefix(&full.nfc_path, &self.dst_prefix)
            .unwrap_or_else(|| full.nfc_path.clone());
        if kind == EntryKind::Directory {
            self.dirs += 1;
        } else {
            self.files += 1;
        }
        if let Some(em) = &self.emitter {
            em.emit_item_deleted(rel.as_str(), kind, false, None);
        }
        if self.items.len() < MAX_REPORT_DELETED {
            self.items.push(DeletedEntry::new(rel.as_str(), kind));
        } else {
            self.truncated = true;
        }
    }

    /// Add another replacement's removals to this one (the emitter is not needed: each
    /// entry was announced when it was recorded).
    pub(crate) fn absorb(&mut self, other: RemovedTree) {
        self.files += other.files;
        self.dirs += other.dirs;
        self.truncated |= other.truncated;
        for item in other.items {
            if self.items.len() < MAX_REPORT_DELETED {
                self.items.push(item);
            } else {
                self.truncated = true;
            }
        }
    }

    /// Count everything recorded into `report` (`items_deleted`, `files_deleted`,
    /// `dirs_deleted`, `deleted_items`).
    pub(crate) fn merge_into(self, report: &mut RunReport) {
        report.items_deleted += self.files + self.dirs;
        report.files_deleted += self.files;
        report.dirs_deleted += self.dirs;
        report.deleted_items_truncated |= self.truncated;
        for item in self.items {
            if report.deleted_items.len() < MAX_REPORT_DELETED {
                report.deleted_items.push(item);
            } else {
                report.deleted_items_truncated = true;
            }
        }
    }
}

/// Remove the directory `dir` and everything under it (`--force-type-replace` replacing a
/// directory with a file). `delete` is never recursive, so the children are listed and
/// deleted explicitly, files first, then directories deepest first, then `dir` itself.
/// A directory that does not exist is already removed. Each removal is recorded in
/// `removed`.
pub(crate) async fn remove_dir_tree(
    backend: &Arc<dyn StorageBackend>,
    dir: &BackendPath,
    mut removed: Option<&mut RemovedTree>,
) -> Result<()> {
    let mut entries = match backend
        .list_with_options(&dir.nfc_path, &ListOptions::recursive())
        .await
    {
        Ok(s) => s,
        Err(e) if e.kind == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut files: Vec<BackendPath> = Vec::new();
    let mut dirs: Vec<BackendPath> = Vec::new();
    while let Some(item) = entries.next().await {
        let entry = item?;
        if entry.nfc_path == dir.nfc_path {
            continue;
        }
        if entry.kind == EntryKind::Directory {
            dirs.push(BackendPath::from_entry(&entry));
        } else {
            files.push(BackendPath::from_entry(&entry).with_kind(Some(entry.kind)));
            if files.len() >= REMOVE_TREE_CHUNK {
                delete_all(backend, &std::mem::take(&mut files), removed.as_deref_mut()).await?;
            }
        }
    }
    drop(entries);
    delete_all(backend, &files, removed.as_deref_mut()).await?;
    dirs.sort_by_key(|d| std::cmp::Reverse(d.nfc_path.segments().count()));
    for d in dirs {
        delete_all(
            backend,
            &[d.with_kind(Some(EntryKind::Directory))],
            removed.as_deref_mut(),
        )
        .await?;
    }
    delete_all(
        backend,
        &[dir.clone().with_kind(Some(EntryKind::Directory))],
        removed,
    )
    .await
}

/// Delete `paths`, recording each one that was deleted (not already gone) in `removed`;
/// the first failure is returned after the rest of the batch ran.
async fn delete_all(
    backend: &Arc<dyn StorageBackend>,
    paths: &[BackendPath],
    removed: Option<&mut RemovedTree>,
) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let outcome = backend.delete_batch_detailed(paths).await?;
    if let Some(removed) = removed {
        let skip: HashSet<&str> = outcome
            .failures
            .iter()
            .map(|(p, _)| p.nfc_path.as_str())
            .chain(outcome.already_gone.iter().map(|p| p.nfc_path.as_str()))
            .collect();
        for p in paths {
            if !skip.contains(p.nfc_path.as_str()) {
                removed.record(p, p.kind.unwrap_or(EntryKind::File));
            }
        }
    }
    match outcome.failures.into_iter().next() {
        Some((path, err)) => Err(Error::new(
            err.kind,
            err.retry,
            format!("remove `{path}`: {}", err.message),
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chaos::ChaosBackend;

    fn rel(p: &str) -> RelPath {
        RelPath::parse(p).unwrap()
    }

    #[test]
    fn protected_dirs_are_ancestor_closed_and_fall_back_to_verified_deletes() {
        let mut keep = ProtectedDirs::default();
        keep.protect_ancestors(&rel("a/b/c/file.txt"));
        for dir in ["a", "a/b", "a/b/c"] {
            assert_eq!(keep.dir_delete_decision(&rel(dir)), DirDeleteDecision::Keep);
        }
        assert_eq!(
            keep.dir_delete_decision(&rel("a/b/c/file.txt")),
            DirDeleteDecision::Delete,
            "the survivor itself is not a protected directory"
        );
        assert_eq!(
            keep.dir_delete_decision(&rel("z")),
            DirDeleteDecision::Delete
        );

        let mut other = ProtectedDirs::default();
        other.protect_ancestors(&rel("x/y/f"));
        keep.absorb(other);
        assert!(keep.is_protected(&rel("x")) && keep.is_protected(&rel("x/y")));

        // Past the bound nothing is remembered: every directory counts as protected, and
        // only directories a listing proves empty are deleted.
        for i in 0..=MAX_PROTECTED_DIRS {
            keep.protect_ancestors(&rel(&format!("d{i}/f")));
        }
        assert!(keep.is_protected(&rel("never-seen")));
        assert_eq!(
            keep.dir_delete_decision(&rel("never-seen")),
            DirDeleteDecision::DeleteIfEmpty
        );
    }

    #[tokio::test]
    async fn verified_dir_delete_keeps_listed_and_hidden_children() {
        let backend = Arc::new(ChaosBackend::parallel_s3_like("dir-delete", 128 * 1024));
        let dst: Arc<dyn StorageBackend> = backend.clone();
        backend.insert_dir("listed");
        backend.insert_file("listed/f.txt", b"f".to_vec(), 1);
        backend.insert_dir("hidden");
        backend.insert_file("hidden/.rship.part.x", b"p".to_vec(), 1);
        backend.hide_from_listing("hidden/.rship.part.x");
        backend.insert_dir("empty");
        let dir = |p: &str| BackendPath::from_rel(rel(p)).with_kind(Some(EntryKind::Directory));

        for decision in [DirDeleteDecision::Delete, DirDeleteDecision::DeleteIfEmpty] {
            assert!(matches!(
                delete_dst_dir(&dst, &dir("listed"), decision).await,
                DirDeleteOutcome::Kept
            ));
            assert!(matches!(
                delete_dst_dir(&dst, &dir("hidden"), decision).await,
                DirDeleteOutcome::Kept
            ));
        }
        assert!(matches!(
            delete_dst_dir(&dst, &dir("empty"), DirDeleteDecision::Keep).await,
            DirDeleteOutcome::Kept
        ));
        assert!(matches!(
            delete_dst_dir(&dst, &dir("empty"), DirDeleteDecision::DeleteIfEmpty).await,
            DirDeleteOutcome::Deleted
        ));
        assert!(backend.has_entry("listed", EntryKind::Directory));
        assert!(backend.has_entry("hidden", EntryKind::Directory));
        assert!(!backend.has_entry("empty", EntryKind::Directory));
        assert_eq!(
            backend
                .delete_log()
                .iter()
                .filter(|p| *p == "listed")
                .count(),
            1,
            "only the unverified `Delete` reaches the backend for a listed non-empty dir"
        );
    }

    #[tokio::test]
    async fn remove_dir_tree_removes_children_explicitly_and_tolerates_missing_dirs() {
        let backend = Arc::new(ChaosBackend::parallel_s3_like("tree", 128 * 1024));
        let dst: Arc<dyn StorageBackend> = backend.clone();
        backend.insert_dir("t");
        backend.insert_dir("t/a");
        backend.insert_dir("t/a/b");
        backend.insert_file("t/a/b/f.txt", b"f".to_vec(), 1);
        backend.insert_file("t/g.txt", b"g".to_vec(), 1);
        backend.insert_file("keep.txt", b"k".to_vec(), 1);
        let t = BackendPath::from_rel(rel("t")).with_kind(Some(EntryKind::Directory));

        let mut removed = RemovedTree::new(RelPath::root(), None);
        remove_dir_tree(&dst, &t, Some(&mut removed)).await.unwrap();
        assert_eq!(backend.file_count(), 1);
        assert!(!backend.has_entry("t", EntryKind::Directory));
        assert!(!backend.has_entry("t/a/b", EntryKind::Directory));
        let names: Vec<_> = removed
            .items
            .iter()
            .map(|d| (d.path.as_str(), d.kind))
            .collect();
        assert_eq!(names.len(), 5, "{names:?}");
        assert_eq!(
            names[2..],
            [
                ("t/a/b", EntryKind::Directory),
                ("t/a", EntryKind::Directory),
                ("t", EntryKind::Directory)
            ],
            "files first, then directories deepest first, then the directory itself"
        );
        assert_eq!((removed.files, removed.dirs), (2, 3));
        let mut again = RemovedTree::new(RelPath::root(), None);
        remove_dir_tree(&dst, &t, Some(&mut again))
            .await
            .expect("a directory that no longer exists is already removed");
        assert_eq!(
            (again.files, again.dirs),
            (0, 0),
            "nothing was removed twice"
        );
    }
}
