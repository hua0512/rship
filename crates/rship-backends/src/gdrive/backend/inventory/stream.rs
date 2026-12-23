//! Cached ID-graph projection and generation-pinned streaming traversal for Google Drive.
//!
//! A cached listing runs in two phases. [`GdriveBackend::stream_cached_entries`] first
//! resolves the listed prefix through the pinned inventory generation ([`PrefixResolver`]),
//! following shortcuts and handing over to a live listing where one leads outside the
//! inventory; then [`CachedWalk`] walks the folder it reached on its own task.

use rship_core::backend::{EntryStream, ListOptions};
use rship_core::path::RelPath;
use rship_core::state::{DeltaInventoryStore, DeltaNodeRecord, DeltaScope};
use rship_core::types::{Entry, EntryKind, NodeId};
use rship_core::{Error, ErrorKind, Result};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::warn;

use crate::gdrive::changes::{
    MAX_SHORTCUT_CHAIN_HOPS, ShortcutTargetKind, decode_shortcut_ref, delta_node_to_entry,
    join_raw_seg, project_graph_to_entries, shortcut_target_to_entry,
};
use crate::gdrive::query::{
    EXPORT_MIME, FOLDER_MIME, SHORTCUT_MIME, is_exportable_workspace_doc, parse_rfc3339_nanos,
};

use super::super::export::is_export_node;
use super::super::tree::listing::{
    AncestorNode, BoundedDirTracker, ChildSlot, FolderExports, Halt, ListBounds, ListingOut,
    PendingFileShortcut, TakenNames, WalkResult, child_paths, missing_prefix_error,
    resolve_and_emit_file_shortcuts,
};
use super::super::tree::{ProbeFileOutcome, ResolvedDriveNode};
use super::super::{DriveFile, GdriveBackend};
use crate::gdrive::names::{drive_name_to_segment, segment_to_drive_name};

/// Raw and NFC paths of the inventory node `node` below `dir_raw`/`dir_nfc`, with the
/// node's Drive names encoded as path segments (see `gdrive::names`).
fn node_child_paths(
    dir_raw: &str,
    dir_nfc: &RelPath,
    node: &DeltaNodeRecord,
) -> Result<(String, RelPath)> {
    let empty = || {
        Error::invalid_path(format!(
            "Google Drive item `{}` in `{dir_nfc}` has an empty name, which cannot be represented as a path",
            node.file_id
        ))
    };
    let raw_seg = drive_name_to_segment(&node.raw_name).ok_or_else(empty)?;
    let nfc_seg = drive_name_to_segment(&node.nfc_name).ok_or_else(empty)?;
    Ok((join_raw_seg(dir_raw, &raw_seg), dir_nfc.join(&nfc_seg)?))
}

/// The `StateStore` error of a lookup that found the pinned generation replaced or
/// cleared during `phase`.
fn torn_generation(phase: &str) -> Error {
    Error::state_store(format!(
        "Google Drive inventory generation changed or was cleared during {phase}; aborting to prevent torn observation"
    ))
}

/// The inventory generation a cached listing reads, pinned when the listing starts.
///
/// Every lookup is pinned to it. One that finds it replaced or cleared fails with
/// `ErrorKind::StateStore`, so a concurrent rebuild never yields a torn or truncated
/// listing.
struct PinnedGeneration {
    inventory: Arc<dyn DeltaInventoryStore>,
    scope: DeltaScope,
    generation: i64,
    /// The backend's `trashed_only` view: trashed items count as present only then.
    trashed_only: bool,
}

/// Sort inventory children into listing order: NFC name, then id.
fn sort_children(children: &mut [DeltaNodeRecord]) {
    children.sort_by(|a, b| a.nfc_name.cmp(&b.nfc_name).then(a.file_id.cmp(&b.file_id)));
}

/// Where a chain of shortcuts stored in the inventory leads.
enum ChainEnd {
    /// The scope root.
    Root,
    /// The inventory item `id`, which is not itself a shortcut.
    Cached { id: String, node: DeltaNodeRecord },
    /// The item `id` outside the inventory. `kind` is what the last shortcut on the chain
    /// recorded about it; `hops` holds every id visited on the way, the first shortcut's
    /// own included.
    External {
        id: String,
        kind: ShortcutTargetKind,
        hops: HashSet<String>,
    },
    /// A cycle, a trashed hop, or more than `MAX_SHORTCUT_CHAIN_HOPS` hops.
    Broken,
}

impl PinnedGeneration {
    /// All children of `parent_id`, in listing order.
    async fn children(&self, parent_id: &str) -> Result<Vec<DeltaNodeRecord>> {
        let mut children = self
            .inventory
            .list_children_at_generation(&self.scope, self.generation, parent_id)
            .await?
            .ok_or_else(|| torn_generation("listing"))?;
        sort_children(&mut children);
        Ok(children)
    }

    /// The child of `dir_id` named by the prefix segment `seg`: any item for the last
    /// segment, otherwise only a folder or a shortcut that may lead to one.
    async fn prefix_child(
        &self,
        dir_id: &str,
        seg: &str,
        is_last: bool,
    ) -> Result<Option<DeltaNodeRecord>> {
        // Inventory rows hold Drive names; path segments are their encodings.
        let Ok(drive_name) = segment_to_drive_name(seg) else {
            return Ok(None);
        };
        let name: &str = &drive_name;
        let mut kids = self
            .inventory
            .find_children_by_name_at_generation(&self.scope, self.generation, dir_id, name)
            .await?
            .ok_or_else(|| torn_generation("prefix resolution"))?;
        sort_children(&mut kids);
        // An exported document gives way to any ordinary item with its name.
        kids.sort_by_key(is_export_node);
        Ok(kids.into_iter().find(|k| {
            let is_dir_or_dir_sc = k.kind == EntryKind::Directory
                || decode_shortcut_ref(k).is_some_and(|(tk, _)| tk != ShortcutTargetKind::File);
            (is_last || is_dir_or_dir_sc) && (k.nfc_name == name || k.raw_name == name)
        }))
    }

    /// The node `file_id`, if the pinned generation holds it.
    async fn node(&self, file_id: &str, phase: &str) -> Result<Option<DeltaNodeRecord>> {
        self.inventory
            .get_node_at_generation(&self.scope, self.generation, file_id)
            .await?
            .ok_or_else(|| torn_generation(phase))
    }

    /// Whether the folder `dir_id` is the root or held by the pinned generation.
    async fn holds_folder(&self, dir_id: &str, phase: &str) -> Result<bool> {
        if dir_id == self.scope.root_id {
            return Ok(true);
        }
        Ok(self.node(dir_id, phase).await?.is_some())
    }

    /// The live nodes among `file_ids` that the pinned generation holds, in one query.
    async fn nodes(&self, file_ids: &[String]) -> Result<HashMap<String, DeltaNodeRecord>> {
        self.inventory
            .get_nodes_batch_at_generation(&self.scope, self.generation, file_ids)
            .await?
            .ok_or_else(|| torn_generation("shortcut target resolution"))
    }

    /// Follow the shortcut `shortcut_id`, whose stored target is `target_id` of `kind`,
    /// through any further shortcuts in the inventory. `first_hop` holds targets already
    /// fetched in one batch; when given, the first hop is looked up there only.
    async fn follow_shortcut_chain(
        &self,
        shortcut_id: &str,
        mut kind: ShortcutTargetKind,
        mut target_id: String,
        first_hop: Option<&HashMap<String, DeltaNodeRecord>>,
        phase: &str,
    ) -> Result<ChainEnd> {
        let mut hops = HashSet::new();
        hops.insert(shortcut_id.to_string());
        for hop in 0..MAX_SHORTCUT_CHAIN_HOPS {
            if !hops.insert(target_id.clone()) {
                return Ok(ChainEnd::Broken);
            }
            if target_id == self.scope.root_id {
                return Ok(ChainEnd::Root);
            }
            let node = match first_hop {
                Some(batch) if hop == 0 => batch.get(&target_id).cloned(),
                _ => self.node(&target_id, phase).await?,
            };
            let Some(node) = node else {
                return Ok(ChainEnd::External {
                    id: target_id,
                    kind,
                    hops,
                });
            };
            if !self.trashed_only && node.trashed {
                return Ok(ChainEnd::Broken);
            }
            if let Some((next_kind, next_target)) = decode_shortcut_ref(&node) {
                kind = next_kind;
                target_id = next_target.to_string();
                continue;
            }
            return Ok(ChainEnd::Cached {
                id: target_id,
                node,
            });
        }
        Ok(ChainEnd::Broken)
    }
}

/// How resolving a cached listing's prefix ended.
enum CachedPrefix {
    /// The prefix is the folder `dir_id` in the pinned generation: walk it from the
    /// inventory.
    Dir { dir_id: String, at: WalkDir },
    /// The prefix names a single item, or leads through a shortcut to a folder outside
    /// the inventory: this stream is the whole listing.
    Listed(EntryStream),
}

/// Resolves a cached listing's prefix one segment at a time, from the scope root.
struct PrefixResolver<'a> {
    backend: &'a GdriveBackend,
    pinned: &'a PinnedGeneration,
    prefix: &'a RelPath,
    bounds: &'a ListBounds,
    /// The folder reached so far, its paths, and the folders entered on the way.
    dir_id: String,
    raw: String,
    nfc: RelPath,
    ancestors: Arc<AncestorNode>,
}

impl PrefixResolver<'_> {
    async fn resolve(mut self) -> Result<CachedPrefix> {
        if !self.prefix.is_root() {
            let segs: Vec<&str> = self.prefix.segments().collect();
            for (idx, seg) in segs.iter().enumerate() {
                let rest = &segs[idx + 1..];
                let is_last = rest.is_empty();
                let Some(node) = self.pinned.prefix_child(&self.dir_id, seg, is_last).await? else {
                    return Err(self.missing());
                };
                match node {
                    node if is_last && node.kind == EntryKind::File => {
                        let (raw_path, nfc_path) = node_child_paths(&self.raw, &self.nfc, &node)?;
                        let entry = delta_node_to_entry(node, raw_path, nfc_path);
                        return Ok(CachedPrefix::Listed(
                            self.backend.single_entry_listing(entry).await?,
                        ));
                    }
                    node if node.kind == EntryKind::Symlink => {
                        if let Some(listing) = self.follow_shortcut(node, rest).await? {
                            return Ok(CachedPrefix::Listed(listing));
                        }
                    }
                    dir => {
                        self.step_onto(&dir)?;
                        self.enter(dir.file_id)?;
                    }
                }
            }
        }
        Ok(CachedPrefix::Dir {
            dir_id: self.dir_id,
            at: WalkDir {
                raw: self.raw,
                nfc: self.nfc,
                ancestors: self.ancestors,
            },
        })
    }

    fn missing(&self) -> Error {
        missing_prefix_error(self.prefix)
    }

    /// Extend the paths reached so far by the name of `node`.
    fn step_onto(&mut self, node: &DeltaNodeRecord) -> Result<()> {
        (self.raw, self.nfc) = node_child_paths(&self.raw, &self.nfc, node)?;
        Ok(())
    }

    /// Enter the folder `dir_id`. A folder already on the path is a cycle, which names
    /// nothing.
    fn enter(&mut self, dir_id: String) -> Result<()> {
        if self.ancestors.contains(&dir_id) {
            return Err(self.missing());
        }
        self.ancestors = AncestorNode::push(&self.ancestors, dir_id.as_str());
        self.dir_id = dir_id;
        Ok(())
    }

    /// Hand the paths reached so far to a final listing.
    fn take_paths(&mut self) -> (String, RelPath) {
        (
            std::mem::take(&mut self.raw),
            std::mem::replace(&mut self.nfc, RelPath::root()),
        )
    }

    /// Follow the shortcut `node` named by a prefix segment; `rest` holds the segments
    /// after it. Returns the whole listing when the prefix ends at the shortcut's target
    /// or the target lies outside the inventory; otherwise enters the target folder.
    async fn follow_shortcut(
        &mut self,
        node: DeltaNodeRecord,
        rest: &[&str],
    ) -> Result<Option<EntryStream>> {
        let Some((kind, target_id)) = decode_shortcut_ref(&node).map(|(k, t)| (k, t.to_string()))
        else {
            return Err(self.missing());
        };
        self.step_onto(&node)?;

        // Follow any in-corpus shortcut hops first before checking external targets.
        let (target_id, target) = match self
            .pinned
            .follow_shortcut_chain(
                &node.file_id,
                kind,
                target_id,
                None,
                "shortcut prefix resolution",
            )
            .await?
        {
            ChainEnd::Broken => return Err(self.missing()),
            ChainEnd::External { id, kind, .. } => {
                return self.follow_external_shortcut(node, kind, id, rest).await;
            }
            ChainEnd::Root => (self.pinned.scope.root_id.clone(), None),
            ChainEnd::Cached { id, node } => (id, Some(node)),
        };
        let is_folder = target
            .as_ref()
            .is_none_or(|t| t.kind == EntryKind::Directory);
        if rest.is_empty() && !is_folder {
            let (raw_path, nfc_path) = self.take_paths();
            let entry = shortcut_target_to_entry(
                &node.file_id,
                node.parent_id.as_deref(),
                node.mtime_ns,
                false,
                target.as_ref(),
                raw_path,
                nfc_path,
            );
            return Ok(Some(self.backend.single_entry_listing(entry).await?));
        }
        if !is_folder {
            return Err(self.missing());
        }
        self.enter(target_id)?;
        Ok(None)
    }

    /// Follow a prefix shortcut whose chain leaves the inventory at `target_id` (`kind`
    /// is what the last shortcut recorded about it), resolving it remotely. A folder that
    /// turns out to be in the inventory after all is entered; anything else is listed
    /// live from Drive.
    async fn follow_external_shortcut(
        &mut self,
        shortcut: DeltaNodeRecord,
        mut kind: ShortcutTargetKind,
        mut target_id: String,
        rest: &[&str],
    ) -> Result<Option<EntryStream>> {
        let is_last = rest.is_empty();
        let backend = self.backend;
        if kind == ShortcutTargetKind::ChainedShortcut || is_last {
            let ProbeFileOutcome::Found(f) =
                backend.get_file_by_id_tolerating_403(&target_id).await?
            else {
                return Err(self.missing());
            };
            let Some(target) = backend.resolve_shortcut_target(*f).await? else {
                return Err(self.missing());
            };
            if target.mime_type != FOLDER_MIME {
                if !is_last {
                    return Err(self.missing());
                }
                let (raw_path, nfc_path) = self.take_paths();
                let mut entry = backend.drive_file_to_entry(&target, raw_path, nfc_path);
                entry.node_id = Some(NodeId(shortcut.file_id));
                entry.parent_id = shortcut.parent_id.map(NodeId);
                return Ok(Some(self.backend.single_entry_listing(entry).await?));
            }
            kind = ShortcutTargetKind::Folder;
            target_id = target.id;
            if self
                .pinned
                .holds_folder(&target_id, "shortcut prefix resolution")
                .await?
            {
                self.enter(target_id)?;
                return Ok(None);
            }
        }

        if !is_last {
            if kind != ShortcutTargetKind::Folder {
                return Err(self.missing());
            }
            let Some(resolved) = backend
                .resolve_rel_path_from_id(&target_id, rest, true)
                .await?
            else {
                return Err(self.missing());
            };
            let prefix = self.prefix;
            if resolved.effective_mime() != FOLDER_MIME {
                let entry = resolved.into_entry(backend, prefix.as_str(), prefix.clone());
                return Ok(Some(self.backend.single_entry_listing(entry).await?));
            }
            return Ok(Some(backend.stream_remote_dir_from_id(
                resolved.content_id().to_string(),
                prefix.as_str().to_string(),
                prefix.clone(),
                self.bounds.clone(),
            )));
        }
        let (raw_path, nfc_path) = self.take_paths();
        Ok(Some(backend.stream_remote_dir_from_id(
            target_id,
            raw_path,
            nfc_path,
            self.bounds.clone(),
        )))
    }
}

/// Where the folder of a pending walk step is listed from.
enum QueueSource {
    /// The pinned inventory generation.
    Local { dir_id: String },
    /// Drive, one page at a time: a folder outside the inventory, reached through a
    /// folder shortcut.
    Remote {
        dir_id: String,
        page_token: Option<String>,
    },
}

/// A folder's place in a cached walk: its paths and the folders above it.
struct WalkDir {
    raw: String,
    nfc: RelPath,
    ancestors: Arc<AncestorNode>,
}

/// One pending step of a cached walk.
struct CachedQueueItem {
    source: QueueSource,
    dir: WalkDir,
    /// The directory entry of the folder shortcut this item was reached through,
    /// emitted once its first remote page was fetched. Only then may a 403/404
    /// be treated as a broken shortcut (skipped as one entry); any other failure
    /// makes the listing incomplete.
    shortcut_entry: Option<Entry>,
    /// Of a remote folder, carried from page to page.
    exports: FolderExports,
}

/// A folder shortcut found in an inventory folder, to descend into once the folder's
/// plain children were listed.
struct FolderShortcut {
    entry: Entry,
    raw: String,
    nfc: RelPath,
    target_id: String,
}

/// One inventory folder being listed by a cached walk.
struct CachedDir<'a> {
    id: &'a str,
    at: &'a WalkDir,
    /// Inventory records of the file and chained shortcut targets among the children,
    /// fetched in one query.
    shortcut_targets: HashMap<String, DeltaNodeRecord>,
    /// File shortcuts whose targets the inventory does not hold, resolved remotely in
    /// one batch after the plain children.
    file_shortcuts: Vec<PendingFileShortcut>,
    /// Folder shortcuts to descend into. Each entry is emitted when the target turns
    /// out to be in the inventory, or deferred to the target's first remote page.
    folder_shortcuts: Vec<FolderShortcut>,
    taken: TakenNames,
}

impl CachedDir<'_> {
    /// Whether `child` is an exported document, or a shortcut to one the inventory holds.
    fn leads_to_export(&self, child: &DeltaNodeRecord) -> bool {
        is_export_node(child)
            || matches!(
                decode_shortcut_ref(child),
                Some((ShortcutTargetKind::File, target))
                    if self.shortcut_targets.get(target).is_some_and(is_export_node)
            )
    }
}

/// The MIME type to remember for the inventory item a shortcut leads to.
fn cached_target_mime(target: &DeltaNodeRecord) -> &'static str {
    if target.kind == EntryKind::Directory {
        FOLDER_MIME
    } else if is_export_node(target) {
        EXPORT_MIME
    } else {
        "application/octet-stream"
    }
}

impl GdriveBackend {
    /// Project the cached `delta_nodes` ID graph into [`Entry`] items.
    pub async fn project_cached_entries(
        &self,
        prefix: &RelPath,
        recursive: bool,
    ) -> Result<Vec<Entry>> {
        let scope = self.scope();
        let nodes = self.inner.inventory.list_all_nodes(&scope).await?;
        Ok(project_graph_to_entries(
            &nodes,
            &scope.root_id,
            prefix,
            recursive,
        ))
    }

    /// Stream cached `gdrive_nodes` directory-by-directory over a bounded channel with
    /// O(single directory) peak RAM, inline directory-subtree pruning, and full
    /// file/folder shortcut resolution (in-corpus and external targets).
    pub async fn stream_cached_entries(
        &self,
        prefix: &RelPath,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        let scope = self.scope();
        let Some(generation) = self.inner.inventory.get_active_generation(&scope).await? else {
            return Err(Error::state_store(
                "Google Drive inventory snapshot was cleared or deactivated before listing",
            ));
        };
        let bounds = ListBounds::new(prefix, options);
        let pinned = PinnedGeneration {
            inventory: self.inner.inventory.clone(),
            scope,
            generation,
            trashed_only: self.inner.cfg.trashed_only,
        };
        let resolver = PrefixResolver {
            backend: self,
            pinned: &pinned,
            prefix,
            bounds: &bounds,
            dir_id: pinned.scope.root_id.clone(),
            raw: String::new(),
            nfc: RelPath::root(),
            ancestors: AncestorNode::root(pinned.scope.root_id.as_str()),
        };
        let start = match resolver.resolve().await? {
            CachedPrefix::Dir { dir_id, at } => CachedQueueItem {
                source: QueueSource::Local { dir_id },
                dir: at,
                shortcut_entry: None,
                exports: FolderExports::default(),
            },
            CachedPrefix::Listed(listing) => return Ok(listing),
        };

        if bounds.max_depth == Some(0) {
            return Ok(Box::pin(futures::stream::empty()));
        }
        if !prefix.is_root()
            && self
                .inner
                .inventory
                .get_active_generation(&pinned.scope)
                .await?
                != Some(generation)
        {
            return Err(Error::state_store(
                "Google Drive inventory generation changed during prefix resolution; aborting to prevent torn observation",
            ));
        }

        let (tx, rx) = mpsc::channel::<Result<Entry>>(256);
        let walk = CachedWalk {
            backend: self.clone(),
            actual_root_id: self.inner.actual_root_id.get().cloned(),
            pinned,
            bounds,
            tracker: BoundedDirTracker::new(0),
            out: ListingOut::new(self, tx),
        };
        tokio::spawn(walk.run(start));
        Ok(crate::common::rx_to_entry_stream(rx))
    }
}

/// One cached listing walk, run on its own task.
///
/// Depth-first like the live listing: a directory's subfolders are visited before its
/// next remote page, so the stack holds the pending siblings along one path
/// (`O(depth * directory width)`) rather than a whole level of the tree.
struct CachedWalk {
    backend: GdriveBackend,
    pinned: PinnedGeneration,
    bounds: ListBounds,
    actual_root_id: Option<String>,
    tracker: BoundedDirTracker,
    out: ListingOut,
}

impl CachedWalk {
    async fn run(mut self, start: CachedQueueItem) {
        let end = self.walk(start).await;
        self.out.finish(end).await;
    }

    async fn walk(&mut self, start: CachedQueueItem) -> WalkResult {
        let mut stack: Vec<CachedQueueItem> = vec![start];
        while let Some(item) = stack.pop() {
            if self.out.tx.is_closed() {
                return Err(Halt::Stopped);
            }
            let mut discovered: Vec<CachedQueueItem> = Vec::new();
            let continuation = self.walk_item(item, &mut discovered).await?;
            stack.extend(continuation);
            stack.extend(discovered.into_iter().rev());
        }
        Ok(())
    }

    /// List one pending step, queueing the folders found below it into `discovered`.
    /// Returns the step for the folder's next remote page, if any.
    async fn walk_item(
        &mut self,
        item: CachedQueueItem,
        discovered: &mut Vec<CachedQueueItem>,
    ) -> WalkResult<Option<CachedQueueItem>> {
        match item.source {
            QueueSource::Local { dir_id } => {
                self.walk_cached_dir(&dir_id, &item.dir, discovered).await?;
                Ok(None)
            }
            QueueSource::Remote { dir_id, page_token } => {
                self.walk_remote_page(
                    dir_id,
                    page_token,
                    item.dir,
                    item.shortcut_entry,
                    item.exports,
                    discovered,
                )
                .await
            }
        }
    }

    /// Whether the walk may enter `target_id` from `dir` without forming a cycle.
    fn may_enter(&mut self, dir: &WalkDir, target_id: &str) -> bool {
        self.tracker
            .try_enter(&dir.ancestors, target_id, self.actual_root_id.as_deref())
    }

    /// List one folder of the pinned generation: emit its children in name order and
    /// queue its subfolders, then resolve its file shortcuts, list its exported documents,
    /// and queue the targets of its folder shortcuts.
    async fn walk_cached_dir(
        &mut self,
        dir_id: &str,
        at: &WalkDir,
        discovered: &mut Vec<CachedQueueItem>,
    ) -> WalkResult {
        let children = self.pinned.children(dir_id).await?;
        let mut dir = CachedDir {
            id: dir_id,
            at,
            shortcut_targets: self.batch_shortcut_targets(&children).await?,
            file_shortcuts: Vec::new(),
            folder_shortcuts: Vec::new(),
            taken: TakenNames::default(),
        };

        // Exported documents come last: they give way to ordinary items.
        let (exports, ordinary): (Vec<_>, Vec<_>) =
            children.into_iter().partition(|c| dir.leads_to_export(c));
        for child in ordinary {
            if self.out.tx.is_closed() {
                return Err(Halt::Stopped);
            }
            let paths = node_child_paths(&at.raw, &at.nfc, &child);
            let Some(slot) = ChildSlot::place(paths, &self.bounds, &mut self.out).await? else {
                continue;
            };
            let Some((kind, target_id)) =
                decode_shortcut_ref(&child).map(|(k, t)| (k, t.to_string()))
            else {
                dir.taken.take(&self.backend, &slot.nfc);
                self.visit_cached_node(&dir, child, slot, discovered)
                    .await?;
                continue;
            };
            match kind {
                ShortcutTargetKind::Folder => {
                    self.visit_folder_shortcut(&mut dir, &child, target_id, slot)
                        .await?;
                }
                ShortcutTargetKind::File => {
                    self.visit_file_shortcut(&mut dir, child, target_id, slot)
                        .await?;
                }
                ShortcutTargetKind::ChainedShortcut => {
                    self.visit_chained_shortcut(&mut dir, &child, target_id, slot)
                        .await?;
                }
            }
        }

        let file_shortcuts = std::mem::take(&mut dir.file_shortcuts);
        resolve_and_emit_file_shortcuts(
            &self.backend,
            file_shortcuts,
            &mut dir.taken,
            &mut self.out,
        )
        .await?;
        for child in exports {
            let paths = node_child_paths(&at.raw, &at.nfc, &child);
            let Some(slot) = ChildSlot::place(paths, &self.bounds, &mut self.out).await? else {
                continue;
            };
            if dir.taken.hides_export(&slot.nfc) {
                continue;
            }
            match decode_shortcut_ref(&child).map(|(_, t)| t.to_string()) {
                Some(target_id) => {
                    self.visit_file_shortcut(&mut dir, child, target_id, slot)
                        .await?;
                }
                None => {
                    self.visit_cached_node(&dir, child, slot, discovered)
                        .await?;
                }
            }
        }
        self.queue_folder_shortcuts(at, dir.folder_shortcuts, discovered)
            .await
    }

    /// The inventory records of the file and chained shortcut targets among `children`,
    /// fetched in one query.
    async fn batch_shortcut_targets(
        &self,
        children: &[DeltaNodeRecord],
    ) -> Result<HashMap<String, DeltaNodeRecord>> {
        let mut lookup_ids: Vec<String> = Vec::new();
        for child in children {
            if let Some((tk, tid)) = decode_shortcut_ref(child)
                && tk != ShortcutTargetKind::Folder
            {
                lookup_ids.push(tid.to_string());
            }
        }
        if lookup_ids.is_empty() {
            return Ok(HashMap::new());
        }
        self.pinned.nodes(&lookup_ids).await
    }

    /// List a plain inventory file or folder, and queue the folder unless pruned, past
    /// the depth limit, or already on the path.
    async fn visit_cached_node(
        &mut self,
        dir: &CachedDir<'_>,
        child: DeltaNodeRecord,
        slot: ChildSlot,
        discovered: &mut Vec<CachedQueueItem>,
    ) -> WalkResult {
        let is_dir = child.kind == EntryKind::Directory;
        if is_dir {
            self.backend
                .insert_dir_cache(dir.id, &child.raw_name, &child.file_id);
            if self.bounds.prunes(&slot.nfc) {
                return Ok(());
            }
        } else if !is_export_node(&child) {
            self.backend.record_regular_file(&child.file_id);
        }
        let next_id = if is_dir && slot.can_descend && self.may_enter(dir.at, &child.file_id) {
            Some(child.file_id.clone())
        } else {
            None
        };
        let entry = delta_node_to_entry(child, &slot.raw, slot.nfc.clone());
        self.out.item(Ok(entry)).await?;
        if let Some(fid) = next_id {
            discovered.push(CachedQueueItem {
                dir: WalkDir {
                    raw: slot.raw,
                    nfc: slot.nfc,
                    ancestors: AncestorNode::push(&dir.at.ancestors, fid.as_str()),
                },
                source: QueueSource::Local { dir_id: fid },
                shortcut_entry: None,
                exports: FolderExports::default(),
            });
        }
        Ok(())
    }

    /// Defer the directory `entry` of a folder shortcut to `target_id` until the folder's
    /// plain children were listed; past the depth limit, emit it now.
    async fn descend_or_emit(
        &mut self,
        dir: &mut CachedDir<'_>,
        slot: ChildSlot,
        entry: Entry,
        target_id: String,
    ) -> WalkResult {
        if !slot.can_descend {
            return self.out.item(Ok(entry)).await;
        }
        dir.folder_shortcuts.push(FolderShortcut {
            entry,
            raw: slot.raw,
            nfc: slot.nfc,
            target_id,
        });
        Ok(())
    }

    /// List a folder shortcut stored in the inventory.
    async fn visit_folder_shortcut(
        &mut self,
        dir: &mut CachedDir<'_>,
        child: &DeltaNodeRecord,
        target_id: String,
        slot: ChildSlot,
    ) -> WalkResult {
        self.backend
            .record_shortcut_target(&child.file_id, &target_id, FOLDER_MIME);
        if self.bounds.prunes(&slot.nfc) {
            return Ok(());
        }
        if !self.may_enter(dir.at, &target_id) {
            warn!(
                shortcut_id = %child.file_id,
                target_id = %target_id,
                path = %slot.nfc,
                "detected cyclic Google Drive folder shortcut in inventory; breaking loop"
            );
            return Ok(());
        }
        let entry = shortcut_target_to_entry(
            &child.file_id,
            child.parent_id.as_deref(),
            child.mtime_ns,
            true,
            None,
            &slot.raw,
            slot.nfc.clone(),
        );
        self.descend_or_emit(dir, slot, entry, target_id).await
    }

    /// List a file shortcut stored in the inventory: from its target's record when the
    /// inventory holds the target, otherwise later, in the folder's remote batch.
    async fn visit_file_shortcut(
        &mut self,
        dir: &mut CachedDir<'_>,
        child: DeltaNodeRecord,
        target_id: String,
        slot: ChildSlot,
    ) -> WalkResult {
        let Some(target) = dir
            .shortcut_targets
            .get(&target_id)
            .filter(|t| t.kind != EntryKind::Symlink)
        else {
            dir.file_shortcuts.push(PendingFileShortcut {
                shortcut_id: child.file_id,
                shortcut_parent_id: dir.id.to_string(),
                shortcut_mtime_ns: child.mtime_ns,
                target_id,
                child_raw: slot.raw,
                child_nfc: slot.nfc,
            });
            return Ok(());
        };
        if !self.pinned.trashed_only && target.trashed {
            return Ok(());
        }
        let target_is_dir = target.kind == EntryKind::Directory;
        self.backend
            .record_shortcut_target(&child.file_id, &target_id, cached_target_mime(target));
        let entry = shortcut_target_to_entry(
            &child.file_id,
            child.parent_id.as_deref(),
            child.mtime_ns,
            target_is_dir,
            Some(target),
            slot.raw,
            slot.nfc,
        );
        if !is_export_node(target) {
            dir.taken.take(&self.backend, &entry.nfc_path);
        }
        self.out.item(Ok(entry)).await
    }

    /// List a shortcut to a shortcut stored in the inventory, by following the chain to
    /// its end. A broken chain lists nothing.
    async fn visit_chained_shortcut(
        &mut self,
        dir: &mut CachedDir<'_>,
        child: &DeltaNodeRecord,
        target_id: String,
        slot: ChildSlot,
    ) -> WalkResult {
        let end = self
            .pinned
            .follow_shortcut_chain(
                &child.file_id,
                ShortcutTargetKind::ChainedShortcut,
                target_id,
                Some(&dir.shortcut_targets),
                "chained shortcut resolution",
            )
            .await?;
        match end {
            ChainEnd::Broken => Ok(()),
            ChainEnd::Root => {
                let root_id = self.pinned.scope.root_id.clone();
                if self.bounds.prunes(&slot.nfc) || !self.may_enter(dir.at, &root_id) {
                    return Ok(());
                }
                let entry = shortcut_target_to_entry(
                    &child.file_id,
                    child.parent_id.as_deref(),
                    child.mtime_ns,
                    true,
                    None,
                    &slot.raw,
                    slot.nfc.clone(),
                );
                self.descend_or_emit(dir, slot, entry, root_id).await
            }
            ChainEnd::Cached { node: target, .. } => {
                let target_is_dir = target.kind == EntryKind::Directory;
                self.backend.record_shortcut_target(
                    &child.file_id,
                    &target.file_id,
                    cached_target_mime(&target),
                );
                if target_is_dir
                    && (self.bounds.prunes(&slot.nfc) || !self.may_enter(dir.at, &target.file_id))
                {
                    return Ok(());
                }
                let entry = shortcut_target_to_entry(
                    &child.file_id,
                    child.parent_id.as_deref(),
                    child.mtime_ns,
                    target_is_dir,
                    Some(&target),
                    &slot.raw,
                    slot.nfc.clone(),
                );
                if target_is_dir {
                    return self.descend_or_emit(dir, slot, entry, target.file_id).await;
                }
                self.out.item(Ok(entry)).await
            }
            ChainEnd::External { id, hops, .. } => {
                let Some(target) = self.probe_external_target(&id).await? else {
                    return Ok(());
                };
                if hops.contains(&target.id) {
                    return Ok(());
                }
                let target_is_dir = target.mime_type == FOLDER_MIME;
                if target_is_dir
                    && (self.bounds.prunes(&slot.nfc) || !self.may_enter(dir.at, &target.id))
                {
                    return Ok(());
                }
                let mut entry =
                    self.backend
                        .drive_file_to_entry(&target, &slot.raw, slot.nfc.clone());
                entry.node_id = Some(NodeId(child.file_id.clone()));
                entry.parent_id = child.parent_id.clone().map(NodeId);
                if target_is_dir {
                    return self.descend_or_emit(dir, slot, entry, target.id).await;
                }
                self.out.item(Ok(entry)).await
            }
        }
    }

    /// Fetch the item `id` outside the inventory that a shortcut chain leads to,
    /// following it if it is itself a shortcut. `None` when it is gone, inaccessible,
    /// trashed, or an export-only Workspace document.
    async fn probe_external_target(&self, id: &str) -> Result<Option<DriveFile>> {
        let backend = &self.backend;
        match backend.get_file_by_id_tolerating_403(id).await? {
            ProbeFileOutcome::Found(f) => {
                let f = *f;
                if f.mime_type == SHORTCUT_MIME {
                    backend.resolve_shortcut_target(f).await
                } else if (!backend.inner.cfg.trashed_only && f.trashed)
                    || is_exportable_workspace_doc(&f.mime_type)
                {
                    Ok(None)
                } else {
                    Ok(Some(f))
                }
            }
            ProbeFileOutcome::NotFound | ProbeFileOutcome::Forbidden => Ok(None),
        }
    }

    /// Queue the targets of the folder shortcuts found in an inventory folder: a target in
    /// the inventory is walked from it (and the shortcut's entry emitted now), any other
    /// from Drive (the entry waits for its first page).
    async fn queue_folder_shortcuts(
        &mut self,
        at: &WalkDir,
        folder_shortcuts: Vec<FolderShortcut>,
        discovered: &mut Vec<CachedQueueItem>,
    ) -> WalkResult {
        for sc in folder_shortcuts {
            let in_corpus = self
                .pinned
                .holds_folder(&sc.target_id, "folder shortcut resolution")
                .await?;
            let ancestors = AncestorNode::push(&at.ancestors, sc.target_id.as_str());
            let (source, shortcut_entry) = if in_corpus {
                self.out.item(Ok(sc.entry)).await?;
                (
                    QueueSource::Local {
                        dir_id: sc.target_id,
                    },
                    None,
                )
            } else {
                (
                    QueueSource::Remote {
                        dir_id: sc.target_id,
                        page_token: None,
                    },
                    Some(sc.entry),
                )
            };
            discovered.push(CachedQueueItem {
                source,
                dir: WalkDir {
                    raw: sc.raw,
                    nfc: sc.nfc,
                    ancestors,
                },
                shortcut_entry,
                exports: FolderExports::default(),
            });
        }
        Ok(())
    }

    /// List one page of a folder outside the inventory, reached through a folder shortcut.
    /// Returns the step for the folder's next page, if any.
    async fn walk_remote_page(
        &mut self,
        dir_id: String,
        page_token: Option<String>,
        at: WalkDir,
        shortcut_entry: Option<Entry>,
        mut exports: FolderExports,
        discovered: &mut Vec<CachedQueueItem>,
    ) -> WalkResult<Option<CachedQueueItem>> {
        let page = match self
            .backend
            .list_children_remote_page(&dir_id, page_token.as_deref())
            .await
        {
            Ok(p) => p,
            Err(e)
                if shortcut_entry.is_some()
                    && matches!(e.kind, ErrorKind::PermissionDenied | ErrorKind::NotFound) =>
            {
                warn!(
                    dir_id = %dir_id,
                    path = %at.nfc,
                    error = %e,
                    "skipping broken or inaccessible external folder shortcut in changes-feed mode"
                );
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        if page.incomplete_search {
            return Err(Error::protocol(
                "Google Drive returned incompleteSearch=true during shortcut target listing; blocking incomplete observation",
            )
            .into());
        }
        if let Some(entry) = shortcut_entry {
            self.out.item(Ok(entry)).await?;
        }

        let mut file_shortcuts: Vec<PendingFileShortcut> = Vec::new();
        for file in page.files {
            if (!self.backend.inner.cfg.trashed_only && file.trashed)
                || is_exportable_workspace_doc(&file.mime_type)
            {
                continue;
            }
            let paths = child_paths(&at.raw, &at.nfc, &file.name, &file.id);
            let Some(slot) = ChildSlot::place(paths, &self.bounds, &mut self.out).await? else {
                continue;
            };
            let Some((file, slot)) = exports.hold(file, slot) else {
                continue;
            };
            if file.mime_type == SHORTCUT_MIME {
                self.visit_remote_shortcut(
                    &dir_id,
                    &at,
                    file,
                    slot,
                    &mut file_shortcuts,
                    discovered,
                )
                .await?;
            } else {
                exports.taken.take(&self.backend, &slot.nfc);
                self.visit_remote_item(&at, file, slot, discovered).await?;
            }
        }

        resolve_and_emit_file_shortcuts(
            &self.backend,
            file_shortcuts,
            &mut exports.taken,
            &mut self.out,
        )
        .await?;
        if page.next_page_token.is_none() {
            let mut shortcuts = Vec::new();
            for (file, slot) in exports.release() {
                if file.mime_type == SHORTCUT_MIME {
                    self.visit_remote_shortcut(
                        &dir_id,
                        &at,
                        file,
                        slot,
                        &mut shortcuts,
                        discovered,
                    )
                    .await?;
                } else {
                    self.visit_remote_item(&at, file, slot, discovered).await?;
                }
            }
            resolve_and_emit_file_shortcuts(
                &self.backend,
                shortcuts,
                &mut exports.taken,
                &mut self.out,
            )
            .await?;
        }
        Ok(page.next_page_token.map(|next_tok| CachedQueueItem {
            source: QueueSource::Remote {
                dir_id,
                page_token: Some(next_tok),
            },
            dir: at,
            shortcut_entry: None,
            exports,
        }))
    }

    /// Queue the remote folder `target_id`, reached through the folder shortcut whose
    /// directory `entry` is emitted with the folder's first page; past the depth limit,
    /// emit the entry now.
    async fn descend_remote_or_emit(
        &mut self,
        at: &WalkDir,
        slot: ChildSlot,
        entry: Entry,
        target_id: String,
        discovered: &mut Vec<CachedQueueItem>,
    ) -> WalkResult {
        if !slot.can_descend {
            return self.out.item(Ok(entry)).await;
        }
        discovered.push(CachedQueueItem {
            dir: WalkDir {
                raw: slot.raw,
                nfc: slot.nfc,
                ancestors: AncestorNode::push(&at.ancestors, target_id.as_str()),
            },
            source: QueueSource::Remote {
                dir_id: target_id,
                page_token: None,
            },
            shortcut_entry: Some(entry),
            exports: FolderExports::default(),
        });
        Ok(())
    }

    /// List a shortcut on a remote page: a folder shortcut is descended into, a shortcut
    /// to a shortcut is resolved now, and a file shortcut waits for the page's batched
    /// resolution.
    async fn visit_remote_shortcut(
        &mut self,
        dir_id: &str,
        at: &WalkDir,
        file: DriveFile,
        slot: ChildSlot,
        file_shortcuts: &mut Vec<PendingFileShortcut>,
        discovered: &mut Vec<CachedQueueItem>,
    ) -> WalkResult {
        let Some(sd) = &file.shortcut_details else {
            return Ok(());
        };
        let sc_mtime = file
            .modified_time
            .as_deref()
            .map(parse_rfc3339_nanos)
            .unwrap_or(0);
        if sd.target_mime_type == FOLDER_MIME {
            if self.bounds.prunes(&slot.nfc) || !self.may_enter(at, &sd.target_id) {
                return Ok(());
            }
            let entry = shortcut_target_to_entry(
                &file.id,
                Some(dir_id),
                sc_mtime,
                true,
                None,
                &slot.raw,
                slot.nfc.clone(),
            );
            return self
                .descend_remote_or_emit(at, slot, entry, sd.target_id.clone(), discovered)
                .await;
        }
        if sd.target_mime_type == SHORTCUT_MIME {
            let Some(resolved_target) = self.backend.resolve_shortcut_target(file.clone()).await?
            else {
                return Ok(());
            };
            let resolved_is_dir = resolved_target.mime_type == FOLDER_MIME;
            if resolved_is_dir
                && (self.bounds.prunes(&slot.nfc) || !self.may_enter(at, &resolved_target.id))
            {
                return Ok(());
            }
            let target_id = resolved_target.id.clone();
            let entry = ResolvedDriveNode {
                node: file,
                target: Some(resolved_target),
            }
            .into_entry(&self.backend, &slot.raw, slot.nfc.clone());
            if resolved_is_dir {
                return self
                    .descend_remote_or_emit(at, slot, entry, target_id, discovered)
                    .await;
            }
            return self.out.item(Ok(entry)).await;
        }
        if !is_exportable_workspace_doc(&sd.target_mime_type) {
            file_shortcuts.push(PendingFileShortcut {
                shortcut_id: file.id,
                shortcut_parent_id: dir_id.to_string(),
                shortcut_mtime_ns: sc_mtime,
                target_id: sd.target_id.clone(),
                child_raw: slot.raw,
                child_nfc: slot.nfc,
            });
        }
        Ok(())
    }

    /// List a plain file or folder on a remote page, and queue the folder unless pruned,
    /// past the depth limit, or already on the path.
    async fn visit_remote_item(
        &mut self,
        at: &WalkDir,
        file: DriveFile,
        slot: ChildSlot,
        discovered: &mut Vec<CachedQueueItem>,
    ) -> WalkResult {
        let is_dir = file.mime_type == FOLDER_MIME;
        if is_dir && self.bounds.prunes(&slot.nfc) {
            return Ok(());
        }
        let descend = is_dir && slot.can_descend && self.may_enter(at, &file.id);
        let entry = self
            .backend
            .drive_file_to_entry(&file, &slot.raw, slot.nfc.clone());
        self.out.item(Ok(entry)).await?;
        if descend {
            discovered.push(CachedQueueItem {
                dir: WalkDir {
                    raw: slot.raw,
                    nfc: slot.nfc,
                    ancestors: AncestorNode::push(&at.ancestors, file.id.as_str()),
                },
                source: QueueSource::Remote {
                    dir_id: file.id,
                    page_token: None,
                },
                shortcut_entry: None,
                exports: FolderExports::default(),
            });
        }
        Ok(())
    }
}
