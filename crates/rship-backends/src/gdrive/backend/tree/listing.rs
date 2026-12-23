//! Concurrent bounded-DFS Google Drive directory traversal, cycle-safe folder
//! shortcut tracking, and batched file shortcut resolution.

use futures::StreamExt;
use rship_core::backend::{DirPruner, EntryStream, ListOptions};
use rship_core::path::RelPath;
use rship_core::state::MetadataCacheMode;
use rship_core::types::{Entry, EntryKind, NodeId};
use rship_core::{Error, ErrorKind, Result};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::warn;

use crate::gdrive::changes::{join_raw_seg, shortcut_target_to_entry};
use crate::gdrive::names::drive_name_to_segment;
use crate::gdrive::query::{
    EXPORT_MIME, FOLDER_MIME, SHORTCUT_MIME, is_exportable_workspace_doc, parse_rfc3339_nanos,
};

use super::super::export::{export_tag, is_export_node};
use super::super::inventory::{CatchUpOutcome, CatchUpPolicy, MAX_POINT_OP_CHANGE_PAGES};
use super::super::{DriveFile, GdriveBackend};
use super::{ProbeFileOutcome, RemoteChildrenPage, ResolvedDriveNode};

/// Maximum prefix depth (`prefix.segments().count()`) eligible for cold full-drive
/// inventory bootstrap in [`MetadataCacheMode::Auto`] when
/// [`ListOptions::prefer_full_sync`] is `true`.
///
/// Cold deep-prefix syncs (depth > 1, e.g. `records/2026/12/02`) stream live without
/// crawling the entire remote drive root.
pub const AUTO_MIRROR_MAX_PREFIX_DEPTH: usize = 1;

/// Maximum concurrent `files.list` page RPCs during directory traversal.
const MAX_LIST_CONCURRENCY: usize = 8;

/// Maximum concurrent `files.get` RPCs when resolving uncached file shortcuts
/// within a single listing page.
pub(in crate::gdrive::backend) const MAX_SHORTCUT_RESOLVE_CONCURRENCY: usize = 8;

/// Bounded output channel capacity for `list_with_options_impl`.
const LIST_CHANNEL_CAPACITY: usize = 128;

/// Exports of documents one listing may have waiting or running (see `EXPORT_LANES`).
const MAX_PENDING_MEASUREMENTS: usize = 64;

/// Soft cap on the DFS pending-page stack. When exceeded on extremely wide
/// trees, listing concurrency temporarily throttles to 1 (strict DFS) so the
/// stack drains depth-first instead of expanding parallel wide frontiers.
const PENDING_STACK_SOFT_CAP: usize = 16_384;

/// Persistent singly-linked ancestor chain shared via `Arc` across siblings so
/// exact path-cycle detection costs `O(depth)` memory instead of cloning a
/// `HashSet` per queued directory.
#[derive(Debug)]
pub(in crate::gdrive::backend) struct AncestorNode {
    dir_id: Arc<str>,
    parent: Option<Arc<AncestorNode>>,
}

impl AncestorNode {
    pub(in crate::gdrive::backend) fn root(dir_id: impl Into<Arc<str>>) -> Arc<Self> {
        Arc::new(Self {
            dir_id: dir_id.into(),
            parent: None,
        })
    }

    pub(in crate::gdrive::backend) fn push(
        parent: &Arc<Self>,
        dir_id: impl Into<Arc<str>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            dir_id: dir_id.into(),
            parent: Some(Arc::clone(parent)),
        })
    }

    pub(in crate::gdrive::backend) fn contains(&self, target: &str) -> bool {
        let mut cur = Some(self);
        while let Some(node) = cur {
            if node.dir_id.as_ref() == target {
                return true;
            }
            cur = node.parent.as_deref();
        }
        false
    }
}

/// Ancestor-only directory cycle tracker.
///
/// Cycle detection checks ONLY the current root-to-node [`AncestorNode`] chain (plus
/// `"root"` <-> `actual_root_id` alias equivalence), so diamond folder shortcuts and
/// concurrent 8-way branches visiting the same shared directory from distinct parent
/// paths never block each other.
#[derive(Debug, Default)]
pub(in crate::gdrive::backend) struct BoundedDirTracker;

impl BoundedDirTracker {
    pub(in crate::gdrive::backend) fn new(_max_global: usize) -> Self {
        Self
    }

    /// Attempt to enter `target_id` from a directory whose ancestor chain is
    /// `ancestors`. Returns `false` if and only if entering would form a cycle
    /// back to an ancestor on the current traversal path.
    pub(in crate::gdrive::backend) fn try_enter(
        &mut self,
        ancestors: &AncestorNode,
        target_id: &str,
        actual_root_id: Option<&str>,
    ) -> bool {
        if ancestors.contains(target_id) {
            return false;
        }
        if let Some(actual) = actual_root_id
            && ((actual == target_id && ancestors.contains("root"))
                || (target_id == "root" && ancestors.contains(actual)))
        {
            return false;
        }
        true
    }
}

/// Depth limit and directory pruner of one Drive listing, shared by its live and cached
/// walks.
#[derive(Clone)]
pub(in crate::gdrive::backend) struct ListBounds {
    /// Segments in the listed prefix; child depths count from there.
    pub base_depth: usize,
    /// [`ListOptions::effective_max_depth`].
    pub max_depth: Option<usize>,
    pub pruner: Option<DirPruner>,
}

impl ListBounds {
    pub(in crate::gdrive::backend) fn new(prefix: &RelPath, options: &ListOptions) -> Self {
        Self {
            base_depth: prefix.segments().count(),
            max_depth: options.effective_max_depth(),
            pruner: options.dir_pruner().cloned(),
        }
    }

    /// `None` when the child at `nfc` lies past the depth limit (it is not listed);
    /// otherwise whether the walk may descend into it.
    fn admit(&self, nfc: &RelPath) -> Option<bool> {
        let rel_depth = nfc.segments().count().saturating_sub(self.base_depth);
        if self.max_depth.is_some_and(|limit| rel_depth > limit) {
            return None;
        }
        Some(self.max_depth.is_none_or(|limit| rel_depth < limit))
    }

    /// Whether the caller pruned the directory at `nfc`: it is neither listed nor walked.
    pub(in crate::gdrive::backend) fn prunes(&self, nfc: &RelPath) -> bool {
        self.pruner.as_ref().is_some_and(|p| p(nfc))
    }
}

/// Why a listing walk stops before its work runs out.
pub(in crate::gdrive::backend) enum Halt {
    /// The consumer dropped the stream, or the walk's last item was already sent.
    Stopped,
    /// A failure that leaves the listing incomplete; the walk sends it as its last item.
    Fatal(Error),
}

impl From<Error> for Halt {
    fn from(e: Error) -> Self {
        Self::Fatal(e)
    }
}

pub(in crate::gdrive::backend) type WalkResult<T = ()> = std::result::Result<T, Halt>;

/// Where a listing walk sends its items.
///
/// An exported document whose size is not known yet is measured on a task of its own, so
/// the walk goes on meanwhile. One that cannot be exported becomes an error about that item
/// alone ([`Error::for_item`]).
pub(in crate::gdrive::backend) struct ListingOut {
    pub tx: mpsc::Sender<Result<Entry>>,
    backend: GdriveBackend,
    measuring: JoinSet<()>,
}

impl ListingOut {
    pub(in crate::gdrive::backend) fn new(
        backend: &GdriveBackend,
        tx: mpsc::Sender<Result<Entry>>,
    ) -> Self {
        Self {
            tx,
            backend: backend.clone(),
            measuring: JoinSet::new(),
        }
    }

    /// Send one item; a dropped consumer stops the walk.
    pub(in crate::gdrive::backend) async fn item(&mut self, item: Result<Entry>) -> WalkResult {
        let entry = match item {
            Ok(entry) if export_tag(&entry).is_some_and(|tag| !tag.is_measured()) => entry,
            item => return self.tx.send(item).await.map_err(|_| Halt::Stopped),
        };
        while self.measuring.len() >= MAX_PENDING_MEASUREMENTS {
            self.join_measurement().await?;
        }
        let (backend, tx) = (self.backend.clone(), self.tx.clone());
        self.measuring.spawn(async move {
            let path = entry.nfc_path.clone();
            let item = backend.measure_entry(entry).await.map_err(|e| {
                if e.kind == ErrorKind::Cancelled {
                    e
                } else {
                    e.for_item(path)
                }
            });
            let _ = tx.send(item).await;
        });
        Ok(())
    }

    /// Wait for one measurement; `false` when none is left.
    async fn join_measurement(&mut self) -> WalkResult<bool> {
        let joined = tokio::select! {
            biased;
            _ = self.tx.closed() => return Err(Halt::Stopped),
            joined = self.measuring.join_next() => joined,
        };
        match joined {
            None => Ok(false),
            Some(Ok(())) => Ok(true),
            // Its item was never sent: the listing must not look complete.
            Some(Err(e)) => {
                Err(Error::protocol(format!("gdrive export measuring task failed: {e}")).into())
            }
        }
    }

    /// End the listing once every pending measurement was sent. A fatal error of the walk is
    /// sent as the last item instead.
    pub(in crate::gdrive::backend) async fn finish(mut self, mut end: WalkResult) {
        while end.is_ok() {
            match self.join_measurement().await {
                Ok(true) => {}
                Ok(false) => return,
                Err(halt) => end = Err(halt),
            }
        }
        self.measuring.shutdown().await;
        if let Err(Halt::Fatal(e)) = end {
            let _ = self.tx.send(Err(e)).await;
        }
    }
}

/// The names in one folder that ordinary items have, among those an exported document could
/// get. Such a document gives way: `Report.docx` is the ordinary file of that name, not the
/// export of the document `Report` beside it.
#[derive(Default)]
pub(in crate::gdrive::backend) struct TakenNames(HashSet<RelPath>);

impl TakenNames {
    pub(in crate::gdrive::backend) fn take(&mut self, backend: &GdriveBackend, path: &RelPath) {
        if path
            .file_name()
            .is_some_and(|name| backend.export_base(name).is_some())
        {
            self.0.insert(path.clone());
        }
    }

    /// Whether the exported document at `path` is left out for an ordinary item.
    pub(in crate::gdrive::backend) fn hides_export(&self, path: &RelPath) -> bool {
        let hidden = self.0.contains(path);
        if hidden {
            warn!(
                path = %path,
                "a Google document is not listed because another item already has the name of its export; rename one of them to list both"
            );
        }
        hidden
    }
}

/// What a remote folder's pages must remember until its last page: only then is it known
/// which exported documents give way to ordinary items.
#[derive(Default)]
pub(in crate::gdrive::backend) struct FolderExports {
    pub taken: TakenNames,
    held: Vec<(DriveFile, ChildSlot)>,
}

impl FolderExports {
    /// Keep an exported document (or a shortcut to one) for later; hand back anything else.
    pub(in crate::gdrive::backend) fn hold(
        &mut self,
        file: DriveFile,
        slot: ChildSlot,
    ) -> Option<(DriveFile, ChildSlot)> {
        if file.is_export() {
            self.held.push((file, slot));
            return None;
        }
        Some((file, slot))
    }

    /// The documents to list, after the folder's last page.
    pub(in crate::gdrive::backend) fn release(&mut self) -> Vec<(DriveFile, ChildSlot)> {
        let mut held = std::mem::take(&mut self.held);
        held.retain(|(_, slot)| !self.taken.hides_export(&slot.nfc));
        held
    }
}

/// A child a listing walk is about to list: its paths, and whether the walk may descend
/// into it.
pub(in crate::gdrive::backend) struct ChildSlot {
    pub raw: String,
    pub nfc: RelPath,
    pub can_descend: bool,
}

impl ChildSlot {
    /// Place a child from its computed `paths`. `None` when it is not listed: its name
    /// cannot be a path (sent as an error item, not skipped: the listing must not look
    /// complete), or it lies past the depth limit.
    pub(in crate::gdrive::backend) async fn place(
        paths: Result<(String, RelPath)>,
        bounds: &ListBounds,
        out: &mut ListingOut,
    ) -> WalkResult<Option<Self>> {
        let (raw, nfc) = match paths {
            Ok(p) => p,
            Err(e) => {
                out.item(Err(e)).await?;
                return Ok(None);
            }
        };
        Ok(bounds.admit(&nfc).map(|can_descend| Self {
            raw,
            nfc,
            can_descend,
        }))
    }
}

struct PendingDirPage {
    dir_id: String,
    dir_raw: String,
    dir_nfc: RelPath,
    ancestors: Arc<AncestorNode>,
    page_token: Option<String>,
    /// For the first page of a folder reached through a folder shortcut: the shortcut's
    /// own directory entry, emitted only once that page was fetched. A target that
    /// cannot be listed (403/404) is a broken shortcut: the shortcut is skipped as a
    /// single entry. Every other listing failure, including any folder below a
    /// successfully opened shortcut target, makes the listing incomplete.
    shortcut_entry: Option<Entry>,
    exports: FolderExports,
}

/// Raw and NFC paths of the child named `drive_name` (a Drive item name) of the directory
/// at `dir_raw`/`dir_nfc`. Names a path segment cannot hold are encoded (see
/// `gdrive::names`); a name no segment can represent (the empty name) is an error.
pub(in crate::gdrive::backend) fn child_paths(
    dir_raw: &str,
    dir_nfc: &RelPath,
    drive_name: &str,
    file_id: &str,
) -> Result<(String, RelPath)> {
    let Some(seg) = drive_name_to_segment(drive_name) else {
        return Err(Error::invalid_path(format!(
            "Google Drive item `{file_id}` in `{dir_nfc}` has an empty name, which cannot be represented as a path"
        )));
    };
    let nfc = dir_nfc.join(&seg)?;
    Ok((join_raw_seg(dir_raw, &seg), nfc))
}

/// `NotFound` for a listing prefix with a missing component (or one that resolves through
/// a broken, trashed or cyclic shortcut).
pub(in crate::gdrive::backend) fn missing_prefix_error(prefix: &RelPath) -> Error {
    Error::not_found(format!("gdrive path `{prefix}` does not exist"))
}

pub(in crate::gdrive::backend) struct PendingFileShortcut {
    pub shortcut_id: String,
    pub shortcut_parent_id: String,
    pub shortcut_mtime_ns: i64,
    pub target_id: String,
    pub child_raw: String,
    pub child_nfc: RelPath,
}

impl GdriveBackend {
    pub(in crate::gdrive::backend) async fn list_with_options_impl(
        &self,
        prefix: &RelPath,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        let base_depth = prefix.segments().count();
        let effective_max_depth = options.effective_max_depth();
        // A missing root is `NotFound` from the call itself, before any inventory work.
        self.ensure_root_exists().await?;

        let mode = self.inner.cfg.effective_metadata_cache();
        let mut fell_back_from_inventory = false;
        // `inventory_usable` is false when no change log covers the root: such a root is
        // always listed live instead of from a snapshot that would never see a change.
        if matches!(mode, MetadataCacheMode::Auto | MetadataCacheMode::Full)
            && self.inventory_usable().await?
        {
            let scope = self.scope();
            let vs = self.inner.inventory.get_validation_state(&scope).await?;
            let now_secs = self.inner.clock.now_unix_secs();
            let in_auto_cooldown = mode == MetadataCacheMode::Auto
                && self.is_overflowed_at_in_cooldown(
                    vs.as_ref().and_then(|s| s.overflowed_at),
                    now_secs,
                );
            if !in_auto_cooldown {
                let allow_rebuild = mode == MetadataCacheMode::Full
                    || (mode == MetadataCacheMode::Auto
                        && options.prefer_full_sync
                        && base_depth <= AUTO_MIRROR_MAX_PREFIX_DEPTH);
                let persisted_token = vs.and_then(|s| s.token);

                if let Some(token) = persisted_token {
                    if !allow_rebuild && self.is_token_marked_stale(&token) {
                        // Already observed this exact token exceeding catch-up bounds / expired
                        // while rebuild is disallowed: stream live immediately with 0 wasted RPCs.
                        fell_back_from_inventory = true;
                    } else {
                        match self
                            .catch_up(CatchUpPolicy {
                                allow_rebuild,
                                // Narrow/read-only listings (`!allow_rebuild`) bound catch-up page
                                // fetches so a large backlog falls back quickly to live traversal.
                                max_pages: (!allow_rebuild).then_some(MAX_POINT_OP_CHANGE_PAGES),
                            })
                            .await?
                        {
                            CatchUpOutcome::Fresh(report) | CatchUpOutcome::Rebuilt(report) => {
                                if report.incomplete_search {
                                    return Err(Error::protocol(
                                        "Google Drive returned incompleteSearch=true during incremental changes.list sync; blocking incomplete observation",
                                    ));
                                }
                                if !report.overflowed && !report.bootstrap_busy {
                                    return self.stream_cached_entries(prefix, options).await;
                                }
                                fell_back_from_inventory = true;
                            }
                            CatchUpOutcome::NeedsLive(_reason) => {
                                fell_back_from_inventory = true;
                            }
                        }
                    }
                } else if allow_rebuild {
                    let report = self.bootstrap_inventory().await?;
                    if report.incomplete_search {
                        return Err(Error::protocol(
                            "Google Drive returned incompleteSearch=true during inventory bootstrap; blocking incomplete observation",
                        ));
                    }
                    if !report.overflowed && !report.bootstrap_busy {
                        return self.stream_cached_entries(prefix, options).await;
                    }
                    fell_back_from_inventory = true;
                }
                // No token and `!allow_rebuild` -> stream live with zero change-feed calls.
            }
        }

        let Some(start_resolved) = self
            .resolve_rel_path_raw_opts(prefix, true, !fell_back_from_inventory)
            .await?
        else {
            // A missing prefix is `NotFound` from the call, never an empty listing: the
            // engine fails a sync whose source does not exist before any mutation.
            return Err(missing_prefix_error(prefix));
        };
        if start_resolved.effective_mime() != FOLDER_MIME {
            let entry = start_resolved.into_entry(self, prefix.as_str(), prefix.clone());
            return self.single_entry_listing(entry).await;
        }
        if effective_max_depth == Some(0) {
            return Ok(Box::pin(futures::stream::empty()));
        }

        let start_id = start_resolved.content_id().to_string();
        Ok(self.stream_remote_dir_from_id(
            start_id,
            prefix.as_str().to_string(),
            prefix.clone(),
            ListBounds {
                base_depth,
                max_depth: effective_max_depth,
                pruner: options.dir_pruner().cloned(),
            },
        ))
    }

    /// A listing of the single item `entry`.
    pub(in crate::gdrive::backend) async fn single_entry_listing(
        &self,
        entry: Entry,
    ) -> Result<EntryStream> {
        let entry = self.measure_entry(entry).await?;
        Ok(Box::pin(futures::stream::once(async move { Ok(entry) })))
    }

    /// Stream the folder `start_id`, listed at `start_raw`/`start_nfc`, live from Drive.
    pub(in crate::gdrive::backend) fn stream_remote_dir_from_id(
        &self,
        start_id: String,
        start_raw: String,
        start_nfc: RelPath,
        bounds: ListBounds,
    ) -> EntryStream {
        if bounds.max_depth == Some(0) {
            return Box::pin(futures::stream::empty());
        }

        let (tx, rx) = mpsc::channel::<Result<Entry>>(LIST_CHANNEL_CAPACITY);
        let root_id = self.inner.cfg.effective_root_id().to_string();
        let walk = LiveWalk {
            backend: self.clone(),
            bounds,
            tracker: BoundedDirTracker::new(0),
            actual_root_id: None,
            out: ListingOut::new(self, tx),
        };

        tokio::spawn(async move {
            let root_ancestors = AncestorNode::root(root_id.as_str());
            let start_ancestors = if start_id == root_id {
                root_ancestors
            } else {
                AncestorNode::push(&root_ancestors, start_id.as_str())
            };
            walk.run(PendingDirPage {
                dir_id: start_id,
                dir_raw: start_raw,
                dir_nfc: start_nfc,
                ancestors: start_ancestors,
                page_token: None,
                // The listed prefix itself is never skipped, even when it is a shortcut.
                shortcut_entry: None,
                exports: FolderExports::default(),
            })
            .await;
        });

        crate::common::rx_to_entry_stream(rx)
    }
}

type TreePageItem = (PendingDirPage, Result<RemoteChildrenPage>);

/// One live listing walk, run on its own task: a bounded depth-first traversal that keeps
/// up to `MAX_LIST_CONCURRENCY` page fetches in flight.
struct LiveWalk {
    backend: GdriveBackend,
    bounds: ListBounds,
    tracker: BoundedDirTracker,
    /// The real id behind the `"root"` alias, read before each page until known (it never
    /// changes after that).
    actual_root_id: Option<String>,
    out: ListingOut,
}

impl LiveWalk {
    async fn run(mut self, start: PendingDirPage) {
        let mut pending_stack = vec![start];
        let mut in_flight: JoinSet<TreePageItem> = JoinSet::new();
        let end = self.walk(&mut pending_stack, &mut in_flight).await;
        in_flight.abort_all();
        self.out.finish(end).await;
    }

    /// Fetch and list pages until the stack and the in-flight fetches run out.
    async fn walk(
        &mut self,
        pending_stack: &mut Vec<PendingDirPage>,
        in_flight: &mut JoinSet<TreePageItem>,
    ) -> WalkResult {
        loop {
            if self.out.tx.is_closed() {
                return Err(Halt::Stopped);
            }

            if in_flight.is_empty()
                && !pending_stack.is_empty()
                && self.out.tx.capacity() == 0
                && self.out.tx.reserve().await.is_err()
            {
                return Err(Halt::Stopped);
            }

            let target_concurrency = self.target_concurrency(pending_stack.len());
            while in_flight.len() < target_concurrency {
                let Some(work) = pending_stack.pop() else {
                    break;
                };
                let b = self.backend.clone();
                in_flight.spawn(async move {
                    let res = b
                        .list_children_remote_page(&work.dir_id, work.page_token.as_deref())
                        .await;
                    (work, res)
                });
            }

            if in_flight.is_empty() {
                return Ok(());
            }

            let joined = tokio::select! {
                biased;
                _ = self.out.tx.closed() => return Err(Halt::Stopped),
                next = in_flight.join_next() => match next {
                    Some(j) => j,
                    None => return Ok(()),
                }
            };
            let (work, page_res) =
                joined.map_err(|e| Error::protocol(format!("gdrive list task failed: {e}")))?;
            self.walk_page(work, page_res, pending_stack).await?;
        }
    }

    /// Page fetches to keep in flight: none while the consumer's channel is full, one at a
    /// time while it is half full or the stack is very deep (so it drains depth-first
    /// instead of expanding wide frontiers in parallel).
    fn target_concurrency(&self, pending_pages: usize) -> usize {
        if self.out.tx.capacity() == 0 {
            0
        } else if pending_pages >= PENDING_STACK_SOFT_CAP
            || self.out.tx.capacity() < LIST_CHANNEL_CAPACITY / 2
        {
            1
        } else {
            MAX_LIST_CONCURRENCY
        }
    }

    /// List one fetched page: emit its children, then push the folder's next page and the
    /// subfolders found on this one.
    async fn walk_page(
        &mut self,
        mut work: PendingDirPage,
        page_res: Result<RemoteChildrenPage>,
        pending_stack: &mut Vec<PendingDirPage>,
    ) -> WalkResult {
        let page = match page_res {
            Ok(p) => p,
            Err(e) => {
                if work.shortcut_entry.is_some()
                    && matches!(e.kind, ErrorKind::PermissionDenied | ErrorKind::NotFound)
                {
                    warn!(
                        dir_id = %work.dir_id,
                        path = %work.dir_nfc,
                        error = %e,
                        "skipping broken or inaccessible folder shortcut during listing"
                    );
                    return Ok(());
                }
                if e.is_not_found() {
                    self.backend
                        .heal_stale_dir_cache(std::slice::from_ref(&work.dir_id))
                        .await;
                }
                return Err(e.into());
            }
        };
        if page.incomplete_search {
            return Err(Error::protocol(
                "Google Drive returned incompleteSearch=true during listing; blocking incomplete observation",
            )
            .into());
        }
        if let Some(entry) = work.shortcut_entry.take() {
            self.out.item(Ok(entry)).await?;
        }
        self.learn_root_alias(&work.dir_id, &page.files);

        let mut file_shortcuts: Vec<PendingFileShortcut> = Vec::new();
        let mut discovered_subdirs: Vec<PendingDirPage> = Vec::new();
        for file in page.files {
            if self.out.tx.is_closed() {
                return Err(Halt::Stopped);
            }
            if (!self.backend.inner.cfg.trashed_only && file.trashed)
                || is_exportable_workspace_doc(&file.mime_type)
            {
                continue;
            }
            let paths = child_paths(&work.dir_raw, &work.dir_nfc, &file.name, &file.id);
            let Some(slot) = ChildSlot::place(paths, &self.bounds, &mut self.out).await? else {
                continue;
            };
            let Some((file, slot)) = work.exports.hold(file, slot) else {
                continue;
            };
            if file.mime_type == SHORTCUT_MIME {
                self.visit_shortcut(
                    &work,
                    file,
                    slot,
                    &mut file_shortcuts,
                    &mut discovered_subdirs,
                )
                .await?;
            } else {
                work.exports.taken.take(&self.backend, &slot.nfc);
                self.visit_item(&work, file, slot, &mut discovered_subdirs)
                    .await?;
            }
        }

        if self.out.tx.is_closed() {
            return Err(Halt::Stopped);
        }
        resolve_and_emit_file_shortcuts(
            &self.backend,
            file_shortcuts,
            &mut work.exports.taken,
            &mut self.out,
        )
        .await?;
        if page.next_page_token.is_none() {
            self.list_exports(&mut work).await?;
        }

        // Push the continuation page of the current directory BEFORE newly
        // discovered subdirectories so DFS finishes this page's subtrees
        // first, bounding pending stack memory to `O(depth * page_size)`.
        if let Some(next_tok) = page.next_page_token {
            pending_stack.push(PendingDirPage {
                dir_id: work.dir_id,
                dir_raw: work.dir_raw,
                dir_nfc: work.dir_nfc,
                ancestors: work.ancestors,
                page_token: Some(next_tok),
                shortcut_entry: None,
                exports: work.exports,
            });
        }
        pending_stack.extend(discovered_subdirs.into_iter().rev());
        Ok(())
    }

    /// List the exported documents of the folder `work`, whose other items are all listed.
    async fn list_exports(&mut self, work: &mut PendingDirPage) -> WalkResult {
        let mut shortcuts = Vec::new();
        for (file, slot) in work.exports.release() {
            if file.mime_type == SHORTCUT_MIME {
                self.visit_shortcut(work, file, slot, &mut shortcuts, &mut Vec::new())
                    .await?;
            } else {
                self.visit_item(work, file, slot, &mut Vec::new()).await?;
            }
        }
        resolve_and_emit_file_shortcuts(
            &self.backend,
            shortcuts,
            &mut work.exports.taken,
            &mut self.out,
        )
        .await
    }

    /// While the real id behind the `"root"` alias is unknown, learn it from the parent
    /// of a child listed under `"root"`.
    fn learn_root_alias(&mut self, dir_id: &str, files: &[DriveFile]) {
        let backend = &self.backend;
        if dir_id == "root"
            && !backend.inner.cfg.shared_with_me
            && backend.inner.cfg.effective_root_id() == "root"
            && backend.inner.actual_root_id.get().is_none()
            && let Some(raw_parent) = files.iter().find_map(|f| f.parents.first())
        {
            backend.record_root_alias_id(raw_parent);
        }
        if self.actual_root_id.is_none() {
            self.actual_root_id = backend.inner.actual_root_id.get().cloned();
        }
    }

    /// Whether the walk may enter `target_id` from `work` without forming a cycle.
    fn may_enter(&mut self, work: &PendingDirPage, target_id: &str) -> bool {
        self.tracker
            .try_enter(&work.ancestors, target_id, self.actual_root_id.as_deref())
    }

    /// List a shortcut with strict loop detection and ID separation: a folder shortcut is
    /// descended into, a shortcut to a shortcut is resolved now, and a file shortcut waits
    /// for the page's batched resolution.
    async fn visit_shortcut(
        &mut self,
        work: &PendingDirPage,
        file: DriveFile,
        slot: ChildSlot,
        file_shortcuts: &mut Vec<PendingFileShortcut>,
        discovered_subdirs: &mut Vec<PendingDirPage>,
    ) -> WalkResult {
        let Some(sd) = &file.shortcut_details else {
            return Ok(());
        };
        self.backend
            .record_shortcut_target(&file.id, &sd.target_id, &sd.target_mime_type);
        let shortcut_mtime = file
            .modified_time
            .as_deref()
            .map(parse_rfc3339_nanos)
            .unwrap_or(0);

        if sd.target_mime_type == FOLDER_MIME {
            if self.bounds.prunes(&slot.nfc) {
                return Ok(());
            }
            if !self.may_enter(work, &sd.target_id) {
                warn!(
                    shortcut_id = %file.id,
                    target_id = %sd.target_id,
                    path = %slot.nfc,
                    "detected cyclic Google Drive folder shortcut; breaking loop"
                );
                return Ok(());
            }
            let dir_entry = shortcut_target_to_entry(
                &file.id,
                Some(&work.dir_id),
                shortcut_mtime,
                true,
                None,
                &slot.raw,
                slot.nfc.clone(),
            );
            return self
                .descend_or_emit(
                    work,
                    slot,
                    sd.target_id.clone(),
                    dir_entry,
                    discovered_subdirs,
                )
                .await;
        }
        if sd.target_mime_type == SHORTCUT_MIME {
            let Some(resolved_target) = self.backend.resolve_shortcut_target(file.clone()).await?
            else {
                return Ok(());
            };
            let resolved_is_dir = resolved_target.mime_type == FOLDER_MIME;
            if resolved_is_dir
                && (self.bounds.prunes(&slot.nfc) || !self.may_enter(work, &resolved_target.id))
            {
                return Ok(());
            }
            let target_id = resolved_target.id.clone();
            let entry = ResolvedDriveNode {
                node: file,
                target: Some(resolved_target),
            }
            .into_entry(&self.backend, slot.raw.clone(), slot.nfc.clone());
            if resolved_is_dir {
                return self
                    .descend_or_emit(work, slot, target_id, entry, discovered_subdirs)
                    .await;
            }
            return self.out.item(Ok(entry)).await;
        }
        if !is_exportable_workspace_doc(&sd.target_mime_type) {
            file_shortcuts.push(PendingFileShortcut {
                shortcut_id: file.id,
                shortcut_parent_id: work.dir_id.clone(),
                shortcut_mtime_ns: shortcut_mtime,
                target_id: sd.target_id.clone(),
                child_raw: slot.raw,
                child_nfc: slot.nfc,
            });
        }
        Ok(())
    }

    /// Queue the folder `target_id`, reached through a folder shortcut whose directory
    /// `entry` is emitted with the folder's first page; past the depth limit, just emit
    /// the entry.
    async fn descend_or_emit(
        &mut self,
        work: &PendingDirPage,
        slot: ChildSlot,
        target_id: String,
        entry: Entry,
        discovered_subdirs: &mut Vec<PendingDirPage>,
    ) -> WalkResult {
        if !slot.can_descend {
            return self.out.item(Ok(entry)).await;
        }
        discovered_subdirs.push(PendingDirPage {
            ancestors: AncestorNode::push(&work.ancestors, target_id.as_str()),
            dir_id: target_id,
            dir_raw: slot.raw,
            dir_nfc: slot.nfc,
            page_token: None,
            shortcut_entry: Some(entry),
            exports: FolderExports::default(),
        });
        Ok(())
    }

    /// List a plain file or folder, and queue the folder unless pruned, past the depth
    /// limit, or already on the path.
    async fn visit_item(
        &mut self,
        work: &PendingDirPage,
        file: DriveFile,
        slot: ChildSlot,
        discovered_subdirs: &mut Vec<PendingDirPage>,
    ) -> WalkResult {
        let is_dir = file.mime_type == FOLDER_MIME;
        if is_dir {
            self.backend
                .insert_dir_cache(&work.dir_id, &file.name, &file.id);
            if self.bounds.prunes(&slot.nfc) {
                return Ok(());
            }
        } else if file.mime_type != EXPORT_MIME {
            self.backend.record_regular_file(&file.id);
        }
        let entry = self
            .backend
            .drive_file_to_entry(&file, slot.raw.clone(), slot.nfc.clone());
        let next_subdir = if slot.can_descend && is_dir && self.may_enter(work, &file.id) {
            Some(PendingDirPage {
                ancestors: AncestorNode::push(&work.ancestors, file.id.as_str()),
                dir_id: file.id,
                dir_raw: slot.raw,
                dir_nfc: slot.nfc,
                page_token: None,
                shortcut_entry: None,
                exports: FolderExports::default(),
            })
        } else {
            None
        };
        self.out.item(Ok(entry)).await?;
        discovered_subdirs.extend(next_subdir);
        Ok(())
    }
}

/// Resolve all file shortcuts discovered on a single listing page:
/// 1. Deduplicate repeated `target_id`s within the page.
/// 2. Batch-check local inventory cache via `get_nodes_batch` before issuing
///    any remote RPCs.
/// 3. Resolve remaining uncached targets concurrently with bounded
///    `buffer_unordered(MAX_SHORTCUT_RESOLVE_CONCURRENCY)`, tolerating 403/404 on
///    broken or inaccessible targets and following shortcut chains up to 8 hops.
///
/// A shortcut to an ordinary file takes its name from any exported document; one that turns
/// out to lead to such a document gives way itself, so it is emitted last.
pub(in crate::gdrive::backend) async fn resolve_and_emit_file_shortcuts(
    backend: &GdriveBackend,
    shortcuts: Vec<PendingFileShortcut>,
    taken: &mut TakenNames,
    out: &mut ListingOut,
) -> WalkResult {
    if shortcuts.is_empty() {
        return Ok(());
    }
    let mut exports: Vec<Entry> = Vec::new();
    let mut unique_ids: Vec<String> = Vec::new();
    let mut by_target: HashMap<String, Vec<PendingFileShortcut>> = HashMap::new();
    for sc in shortcuts {
        match by_target.entry(sc.target_id.clone()) {
            std::collections::hash_map::Entry::Occupied(mut occ) => {
                occ.get_mut().push(sc);
            }
            std::collections::hash_map::Entry::Vacant(vac) => {
                unique_ids.push(vac.key().clone());
                vac.insert(vec![sc]);
            }
        }
    }

    let scope = backend.scope();
    let can_read_inventory = backend.inner.cfg.effective_use_changes_feed()
        && !(backend.inner.cfg.effective_metadata_cache() == MetadataCacheMode::Auto
            && backend.is_in_overflow_cooldown(&scope).await)
        && backend
            .inner
            .inventory
            .get_change_token(&scope)
            .await
            .ok()
            .flatten()
            .is_some();
    let cached_nodes = if can_read_inventory {
        match backend
            .inner
            .inventory
            .get_nodes_batch(&scope, &unique_ids)
            .await
        {
            Ok(map) => map,
            Err(e) => {
                warn!(
                    error = %e,
                    "gdrive inventory batch lookup failed during shortcut resolution; falling back to remote"
                );
                HashMap::new()
            }
        }
    } else {
        HashMap::new()
    };

    let mut missing_ids: Vec<String> = Vec::new();
    for target_id in unique_ids {
        if let Some(node) = cached_nodes.get(&target_id)
            && node.kind != EntryKind::Symlink
        {
            if let Some(occurrences) = by_target.remove(&target_id)
                && (backend.inner.cfg.trashed_only || !node.trashed)
            {
                let is_folder = node.kind == EntryKind::Directory;
                for occ in occurrences {
                    let entry = shortcut_target_to_entry(
                        &occ.shortcut_id,
                        Some(&occ.shortcut_parent_id),
                        occ.shortcut_mtime_ns,
                        is_folder,
                        Some(node),
                        occ.child_raw,
                        occ.child_nfc,
                    );
                    if is_export_node(node) {
                        exports.push(entry);
                        continue;
                    }
                    taken.take(backend, &entry.nfc_path);
                    out.item(Ok(entry)).await?;
                }
            }
        } else {
            missing_ids.push(target_id);
        }
    }

    let mut fetches = futures::stream::iter(missing_ids.into_iter().map(|target_id| {
        let b = backend.clone();
        async move {
            let res = match b.get_file_by_id_tolerating_403(&target_id).await {
                Ok(ProbeFileOutcome::Found(f)) => {
                    let f = *f;
                    if f.mime_type == SHORTCUT_MIME {
                        b.resolve_shortcut_target(f).await
                    } else if (!b.inner.cfg.trashed_only && f.trashed)
                        || is_exportable_workspace_doc(&f.mime_type)
                    {
                        Ok(None)
                    } else {
                        Ok(Some(f))
                    }
                }
                Ok(ProbeFileOutcome::NotFound | ProbeFileOutcome::Forbidden) => {
                    warn!(
                        target_id = %target_id,
                        "skipping broken or inaccessible file shortcut target"
                    );
                    Ok(None)
                }
                Err(e) => Err(e),
            };
            (target_id, res)
        }
    }))
    .buffer_unordered(MAX_SHORTCUT_RESOLVE_CONCURRENCY);

    loop {
        let next = tokio::select! {
            biased;
            _ = out.tx.closed() => return Err(Halt::Stopped),
            item = fetches.next() => item,
        };
        let Some((target_id, res)) = next else {
            break;
        };
        match res? {
            Some(target) => {
                if let Some(occurrences) = by_target.remove(&target_id) {
                    let target_is_dir = target.mime_type == FOLDER_MIME;
                    let target_mtime = target
                        .modified_time
                        .as_deref()
                        .map(parse_rfc3339_nanos)
                        .unwrap_or(0);
                    let target_checksum = if target_is_dir {
                        None
                    } else {
                        target.best_checksum()
                    };
                    for occ in occurrences {
                        let entry = Entry {
                            node_id: Some(NodeId(occ.shortcut_id)),
                            parent_id: Some(NodeId(occ.shortcut_parent_id)),
                            raw_path: rship_core::types::raw_path_override(
                                &occ.child_nfc,
                                &occ.child_raw,
                            ),
                            nfc_path: occ.child_nfc,
                            kind: if target_is_dir {
                                EntryKind::Directory
                            } else {
                                EntryKind::File
                            },
                            size: if target_is_dir {
                                0
                            } else {
                                target.size.unwrap_or_default()
                            },
                            mtime_ns: if target_mtime != 0 {
                                target_mtime
                            } else {
                                occ.shortcut_mtime_ns
                            },
                            ctime_ns: None,
                            etag: if target_is_dir {
                                None
                            } else {
                                target.md5_checksum.clone()
                            },
                            checksum: target_checksum.clone(),
                        };
                        if target.mime_type == EXPORT_MIME {
                            exports.push(entry);
                            continue;
                        }
                        taken.take(backend, &entry.nfc_path);
                        out.item(Ok(entry)).await?;
                    }
                }
            }
            None => {
                by_target.remove(&target_id);
            }
        }
    }

    for entry in exports {
        if !taken.hides_export(&entry.nfc_path) {
            out.item(Ok(entry)).await?;
        }
    }
    Ok(())
}
