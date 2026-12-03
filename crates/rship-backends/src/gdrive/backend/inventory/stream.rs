//! Cached ID-graph projection and generation-pinned streaming traversal for Google Drive.

use rship_core::backend::{EntryStream, ListOptions};
use rship_core::path::RelPath;
use rship_core::state::DeltaNodeRecord;
use rship_core::types::{Entry, EntryKind, NodeId};
use rship_core::{Error, ErrorKind, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use tokio::sync::mpsc;
use tracing::warn;

use crate::gdrive::changes::{
    MAX_SHORTCUT_CHAIN_HOPS, ShortcutTargetKind, decode_shortcut_ref, delta_node_to_entry,
    join_raw_seg, project_graph_to_entries, shortcut_target_to_entry,
};
use crate::gdrive::query::{
    FOLDER_MIME, SHORTCUT_MIME, is_exportable_workspace_doc, parse_rfc3339_nanos,
};

use super::super::GdriveBackend;
use super::super::tree::listing::{
    AncestorNode, BoundedDirTracker, PendingFileShortcut, resolve_and_emit_file_shortcuts,
};
use super::super::tree::{ProbeFileOutcome, ResolvedDriveNode};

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
        let Some(pinned_gen) = self.inner.inventory.get_active_generation(&scope).await? else {
            return Err(Error::state_store(
                "Google Drive inventory snapshot was cleared or deactivated before listing",
            ));
        };
        let base_depth = prefix.segments().count();
        let effective_max_depth = options.effective_max_depth();

        let mut current_id = scope.root_id.clone();
        let mut raw_acc = String::new();
        let mut nfc_acc = RelPath::root();
        let mut start_from_shortcut = false;
        let mut start_ancestors = AncestorNode::root(scope.root_id.as_str());

        if !prefix.is_root() {
            let segs: Vec<&str> = prefix.segments().collect();
            for (idx, seg) in segs.iter().enumerate() {
                let is_last = idx + 1 == segs.len();
                let Some(mut kids) = self
                    .inner
                    .inventory
                    .find_children_by_name_at_generation(&scope, pinned_gen, &current_id, seg)
                    .await?
                else {
                    return Err(Error::state_store(
                        "Google Drive inventory generation changed or was cleared during prefix resolution; aborting to prevent torn observation",
                    ));
                };
                kids.sort_by(|a, b| a.nfc_name.cmp(&b.nfc_name).then(a.file_id.cmp(&b.file_id)));
                let next = kids.into_iter().find(|k| {
                    let is_dir_or_dir_sc = k.kind == EntryKind::Directory
                        || decode_shortcut_ref(k)
                            .is_some_and(|(tk, _)| tk != ShortcutTargetKind::File);
                    (is_last || is_dir_or_dir_sc) && (k.nfc_name == *seg || k.raw_name == *seg)
                });
                match next {
                    Some(node) if is_last && node.kind == EntryKind::File => {
                        let raw_path = join_raw_seg(&raw_acc, &node.raw_name);
                        let Ok(nfc_path) = nfc_acc.join(&node.nfc_name) else {
                            return Ok(Box::pin(futures::stream::empty()));
                        };
                        let entry = delta_node_to_entry(node, raw_path, nfc_path);
                        return Ok(Box::pin(futures::stream::once(async move { Ok(entry) })));
                    }
                    Some(node) if node.kind == EntryKind::Symlink => {
                        let Some((mut target_kind, mut target_id_owned)) =
                            decode_shortcut_ref(&node).map(|(tk, t)| (tk, t.to_string()))
                        else {
                            return Ok(Box::pin(futures::stream::empty()));
                        };
                        raw_acc = join_raw_seg(&raw_acc, &node.raw_name);
                        let Ok(joined) = nfc_acc.join(&node.nfc_name) else {
                            return Ok(Box::pin(futures::stream::empty()));
                        };
                        nfc_acc = joined;

                        // Follow any in-corpus shortcut hops first before checking external targets.
                        let mut hop_seen = HashSet::new();
                        hop_seen.insert(node.file_id.clone());
                        let mut resolved_local_target: Option<DeltaNodeRecord> = None;
                        let mut external_target = false;
                        let mut resolved_root = false;
                        for _ in 0..MAX_SHORTCUT_CHAIN_HOPS {
                            if !hop_seen.insert(target_id_owned.clone()) {
                                return Ok(Box::pin(futures::stream::empty()));
                            }
                            if target_id_owned == scope.root_id {
                                target_kind = ShortcutTargetKind::Folder;
                                resolved_root = true;
                                break;
                            }
                            let Some(target_node_opt) = self
                                .inner
                                .inventory
                                .get_node_at_generation(&scope, pinned_gen, &target_id_owned)
                                .await?
                            else {
                                return Err(Error::state_store(
                                    "Google Drive inventory generation changed or was cleared during shortcut prefix resolution; aborting to prevent torn observation",
                                ));
                            };
                            if let Some(t) = target_node_opt {
                                if !self.inner.cfg.trashed_only && t.trashed {
                                    return Ok(Box::pin(futures::stream::empty()));
                                }
                                if let Some((next_tk, next_t)) = decode_shortcut_ref(&t) {
                                    target_kind = next_tk;
                                    target_id_owned = next_t.to_string();
                                    continue;
                                }
                                target_kind = if t.kind == EntryKind::Directory {
                                    ShortcutTargetKind::Folder
                                } else {
                                    ShortcutTargetKind::File
                                };
                                resolved_local_target = Some(t);
                                break;
                            } else {
                                external_target = true;
                                break;
                            }
                        }

                        if !external_target && !resolved_root && resolved_local_target.is_none() {
                            return Ok(Box::pin(futures::stream::empty()));
                        }

                        if external_target {
                            // Target is outside local corpus: resolve remotely!
                            if target_kind == ShortcutTargetKind::ChainedShortcut || is_last {
                                let ProbeFileOutcome::Found(f) =
                                    self.get_file_by_id_tolerating_403(&target_id_owned).await?
                                else {
                                    return Ok(Box::pin(futures::stream::empty()));
                                };
                                let Some(target) = self.resolve_shortcut_target(*f).await? else {
                                    return Ok(Box::pin(futures::stream::empty()));
                                };
                                if target.mime_type != FOLDER_MIME {
                                    if !is_last {
                                        return Ok(Box::pin(futures::stream::empty()));
                                    }
                                    let mut entry =
                                        self.drive_file_to_entry(&target, raw_acc, nfc_acc);
                                    entry.node_id = Some(NodeId(node.file_id));
                                    entry.parent_id = node.parent_id.map(NodeId);
                                    return Ok(Box::pin(futures::stream::once(async move {
                                        Ok(entry)
                                    })));
                                }
                                target_kind = ShortcutTargetKind::Folder;
                                target_id_owned = target.id;
                                let in_corpus = if target_id_owned == scope.root_id {
                                    true
                                } else {
                                    let Some(node_opt) = self
                                        .inner
                                        .inventory
                                        .get_node_at_generation(
                                            &scope,
                                            pinned_gen,
                                            &target_id_owned,
                                        )
                                        .await?
                                    else {
                                        return Err(Error::state_store(
                                            "Google Drive inventory generation changed or was cleared during shortcut prefix resolution; aborting to prevent torn observation",
                                        ));
                                    };
                                    node_opt.is_some()
                                };
                                if in_corpus {
                                    if start_ancestors.contains(&target_id_owned) {
                                        return Ok(Box::pin(futures::stream::empty()));
                                    }
                                    start_ancestors = AncestorNode::push(
                                        &start_ancestors,
                                        target_id_owned.as_str(),
                                    );
                                    current_id = target_id_owned;
                                    start_from_shortcut = true;
                                    continue;
                                }
                            }

                            if !is_last {
                                if target_kind != ShortcutTargetKind::Folder {
                                    return Ok(Box::pin(futures::stream::empty()));
                                }
                                let Some(resolved) = self
                                    .resolve_rel_path_from_id(
                                        &target_id_owned,
                                        &segs[idx + 1..],
                                        true,
                                    )
                                    .await?
                                else {
                                    return Ok(Box::pin(futures::stream::empty()));
                                };
                                if resolved.effective_mime() != FOLDER_MIME {
                                    let entry =
                                        resolved.into_entry(self, prefix.as_str(), prefix.clone());
                                    return Ok(Box::pin(futures::stream::once(async move {
                                        Ok(entry)
                                    })));
                                }
                                return Ok(self.stream_remote_dir_from_id(
                                    resolved.content_id().to_string(),
                                    prefix.as_str().to_string(),
                                    prefix.clone(),
                                    base_depth,
                                    effective_max_depth,
                                    true,
                                    options.dir_pruner().cloned(),
                                ));
                            }
                            return Ok(self.stream_remote_dir_from_id(
                                target_id_owned,
                                raw_acc,
                                nfc_acc,
                                base_depth,
                                effective_max_depth,
                                true,
                                options.dir_pruner().cloned(),
                            ));
                        }

                        let is_folder = target_kind == ShortcutTargetKind::Folder;
                        if is_last && !is_folder {
                            let entry = shortcut_target_to_entry(
                                &node.file_id,
                                node.parent_id.as_deref(),
                                node.mtime_ns,
                                false,
                                resolved_local_target.as_ref(),
                                raw_acc,
                                nfc_acc,
                            );
                            return Ok(Box::pin(futures::stream::once(async move { Ok(entry) })));
                        }
                        if !is_folder || start_ancestors.contains(&target_id_owned) {
                            return Ok(Box::pin(futures::stream::empty()));
                        }
                        start_ancestors =
                            AncestorNode::push(&start_ancestors, target_id_owned.as_str());
                        current_id = target_id_owned;
                        start_from_shortcut = true;
                    }
                    Some(dir) => {
                        raw_acc = join_raw_seg(&raw_acc, &dir.raw_name);
                        if let Ok(joined) = nfc_acc.join(&dir.nfc_name) {
                            nfc_acc = joined;
                        }
                        if start_ancestors.contains(&dir.file_id) {
                            return Ok(Box::pin(futures::stream::empty()));
                        }
                        start_ancestors =
                            AncestorNode::push(&start_ancestors, dir.file_id.as_str());
                        current_id = dir.file_id;
                    }
                    None => {
                        return Ok(Box::pin(futures::stream::empty()));
                    }
                }
            }
        }

        if effective_max_depth == Some(0) {
            return Ok(Box::pin(futures::stream::empty()));
        }

        if !prefix.is_root()
            && self.inner.inventory.get_active_generation(&scope).await? != Some(pinned_gen)
        {
            return Err(Error::state_store(
                "Google Drive inventory generation changed during prefix resolution; aborting to prevent torn observation",
            ));
        }

        enum QueueSource {
            Local {
                dir_id: String,
            },
            Remote {
                dir_id: String,
                page_token: Option<String>,
            },
        }
        struct CachedQueueItem {
            source: QueueSource,
            dir_raw: String,
            dir_nfc: RelPath,
            ancestors: std::sync::Arc<AncestorNode>,
            from_shortcut: bool,
        }

        let (tx, rx) = mpsc::channel::<Result<Entry>>(256);
        let backend = self.clone();
        let inventory = self.inner.inventory.clone();
        let pruner = options.dir_pruner().cloned();
        let actual_root_id = self.inner.actual_root_id.get().cloned();

        tokio::spawn(async move {
            let mut tracker = BoundedDirTracker::new(0);
            let mut queue: VecDeque<CachedQueueItem> = VecDeque::new();
            queue.push_back(CachedQueueItem {
                source: QueueSource::Local { dir_id: current_id },
                dir_raw: raw_acc,
                dir_nfc: nfc_acc,
                ancestors: start_ancestors,
                from_shortcut: start_from_shortcut,
            });

            while let Some(item) = queue.pop_front() {
                if tx.is_closed() {
                    return;
                }
                match item.source {
                    QueueSource::Local { dir_id } => {
                        let mut children = match inventory
                            .list_children_at_generation(&scope, pinned_gen, &dir_id)
                            .await
                        {
                            Ok(Some(c)) => c,
                            Ok(None) => {
                                let _ = tx
                                    .send(Err(Error::state_store(
                                        "Google Drive inventory generation changed or was cleared during listing; aborting to prevent torn observation",
                                    )))
                                    .await;
                                return;
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e)).await;
                                return;
                            }
                        };
                        children.sort_by(|a, b| {
                            a.nfc_name.cmp(&b.nfc_name).then(a.file_id.cmp(&b.file_id))
                        });

                        let mut pending_file_shortcuts: Vec<PendingFileShortcut> = Vec::new();
                        let mut in_corpus_targets: HashMap<String, DeltaNodeRecord> =
                            HashMap::new();
                        let mut local_shortcut_ids: Vec<(
                            DeltaNodeRecord,
                            bool,
                            String,
                            RelPath,
                            String,
                        )> = Vec::new();

                        // Collect shortcut target IDs to batch-lookup in `inventory` in one query.
                        let mut lookup_ids: Vec<String> = Vec::new();
                        for child in &children {
                            if let Some((tk, tid)) = decode_shortcut_ref(child)
                                && tk != ShortcutTargetKind::Folder
                            {
                                lookup_ids.push(tid.to_string());
                            }
                        }
                        if !lookup_ids.is_empty() {
                            match inventory
                                .get_nodes_batch_at_generation(&scope, pinned_gen, &lookup_ids)
                                .await
                            {
                                Ok(Some(found)) => {
                                    in_corpus_targets = found;
                                }
                                Ok(None) => {
                                    let _ = tx
                                        .send(Err(Error::state_store(
                                            "Google Drive inventory generation changed or was cleared during shortcut target resolution; aborting to prevent torn observation",
                                        )))
                                        .await;
                                    return;
                                }
                                Err(e) => {
                                    let _ = tx.send(Err(e)).await;
                                    return;
                                }
                            }
                        }

                        for child in children {
                            if tx.is_closed() {
                                return;
                            }
                            let Ok(child_nfc) = item.dir_nfc.join(&child.nfc_name) else {
                                continue;
                            };
                            let rel_depth = child_nfc.segments().count().saturating_sub(base_depth);
                            if effective_max_depth.is_some_and(|limit| rel_depth > limit) {
                                continue;
                            }
                            let can_descend =
                                effective_max_depth.is_none_or(|limit| rel_depth < limit);
                            let child_raw = join_raw_seg(&item.dir_raw, &child.raw_name);

                            if let Some((tk, tid)) = decode_shortcut_ref(&child) {
                                let tid_owned = tid.to_string();
                                match tk {
                                    ShortcutTargetKind::Folder => {
                                        backend.record_shortcut_target(
                                            &child.file_id,
                                            &tid_owned,
                                            FOLDER_MIME,
                                        );
                                        if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                            continue;
                                        }
                                        if !tracker.try_enter(
                                            &item.ancestors,
                                            &tid_owned,
                                            actual_root_id.as_deref(),
                                        ) {
                                            warn!(
                                                shortcut_id = %child.file_id,
                                                target_id = %tid_owned,
                                                path = %child_nfc,
                                                "detected cyclic Google Drive folder shortcut in inventory; breaking loop"
                                            );
                                            continue;
                                        }
                                        let entry = shortcut_target_to_entry(
                                            &child.file_id,
                                            child.parent_id.as_deref(),
                                            child.mtime_ns,
                                            true,
                                            None,
                                            child_raw.clone(),
                                            child_nfc.clone(),
                                        );
                                        if tx.send(Ok(entry)).await.is_err() {
                                            return;
                                        }
                                        if can_descend {
                                            local_shortcut_ids.push((
                                                child, true, child_raw, child_nfc, tid_owned,
                                            ));
                                        }
                                    }
                                    ShortcutTargetKind::File => {
                                        if let Some(target_rec) = in_corpus_targets.get(&tid_owned)
                                            && target_rec.kind != EntryKind::Symlink
                                        {
                                            if !backend.inner.cfg.trashed_only && target_rec.trashed
                                            {
                                                continue;
                                            }
                                            backend.record_shortcut_target(
                                                &child.file_id,
                                                &tid_owned,
                                                if target_rec.kind == EntryKind::Directory {
                                                    FOLDER_MIME
                                                } else {
                                                    "application/octet-stream"
                                                },
                                            );
                                            let entry = shortcut_target_to_entry(
                                                &child.file_id,
                                                child.parent_id.as_deref(),
                                                child.mtime_ns,
                                                target_rec.kind == EntryKind::Directory,
                                                Some(target_rec),
                                                child_raw,
                                                child_nfc,
                                            );
                                            if tx.send(Ok(entry)).await.is_err() {
                                                return;
                                            }
                                        } else {
                                            pending_file_shortcuts.push(PendingFileShortcut {
                                                shortcut_id: child.file_id,
                                                shortcut_parent_id: dir_id.clone(),
                                                shortcut_mtime_ns: child.mtime_ns,
                                                target_id: tid_owned,
                                                child_raw,
                                                child_nfc,
                                            });
                                        }
                                    }
                                    ShortcutTargetKind::ChainedShortcut => {
                                        let mut hop_seen = HashSet::new();
                                        hop_seen.insert(child.file_id.clone());
                                        let mut cur_tid = tid_owned;
                                        let mut local_resolved: Option<DeltaNodeRecord> = None;
                                        let mut external_tid: Option<String> = None;
                                        let mut resolved_root = false;

                                        for hop in 0..8 {
                                            if !hop_seen.insert(cur_tid.clone()) {
                                                break;
                                            }
                                            if cur_tid == scope.root_id {
                                                resolved_root = true;
                                                break;
                                            }
                                            let next_rec = if hop == 0 {
                                                in_corpus_targets.get(&cur_tid).cloned()
                                            } else {
                                                match inventory
                                                    .get_node_at_generation(
                                                        &scope, pinned_gen, &cur_tid,
                                                    )
                                                    .await
                                                {
                                                    Ok(Some(opt)) => opt,
                                                    Ok(None) => {
                                                        let _ = tx
                                                            .send(Err(Error::state_store(
                                                                "Google Drive inventory generation changed or was cleared during chained shortcut resolution; aborting to prevent torn observation",
                                                            )))
                                                            .await;
                                                        return;
                                                    }
                                                    Err(e) => {
                                                        let _ = tx.send(Err(e)).await;
                                                        return;
                                                    }
                                                }
                                            };
                                            let Some(rec) = next_rec else {
                                                external_tid = Some(cur_tid);
                                                break;
                                            };
                                            if !backend.inner.cfg.trashed_only && rec.trashed {
                                                break;
                                            }
                                            if let Some((_, next_t)) = decode_shortcut_ref(&rec) {
                                                cur_tid = next_t.to_string();
                                                continue;
                                            }
                                            local_resolved = Some(rec);
                                            break;
                                        }

                                        if resolved_root {
                                            if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                                continue;
                                            }
                                            if !tracker.try_enter(
                                                &item.ancestors,
                                                &scope.root_id,
                                                actual_root_id.as_deref(),
                                            ) {
                                                continue;
                                            }
                                            let entry = shortcut_target_to_entry(
                                                &child.file_id,
                                                child.parent_id.as_deref(),
                                                child.mtime_ns,
                                                true,
                                                None,
                                                child_raw.clone(),
                                                child_nfc.clone(),
                                            );
                                            if tx.send(Ok(entry)).await.is_err() {
                                                return;
                                            }
                                            if can_descend {
                                                local_shortcut_ids.push((
                                                    child,
                                                    true,
                                                    child_raw,
                                                    child_nfc,
                                                    scope.root_id.clone(),
                                                ));
                                            }
                                        } else if let Some(target_rec) = local_resolved {
                                            let target_is_dir =
                                                target_rec.kind == EntryKind::Directory;
                                            backend.record_shortcut_target(
                                                &child.file_id,
                                                &target_rec.file_id,
                                                if target_is_dir {
                                                    FOLDER_MIME
                                                } else {
                                                    "application/octet-stream"
                                                },
                                            );
                                            if target_is_dir {
                                                if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                                    continue;
                                                }
                                                if !tracker.try_enter(
                                                    &item.ancestors,
                                                    &target_rec.file_id,
                                                    actual_root_id.as_deref(),
                                                ) {
                                                    continue;
                                                }
                                            }
                                            let entry = shortcut_target_to_entry(
                                                &child.file_id,
                                                child.parent_id.as_deref(),
                                                child.mtime_ns,
                                                target_is_dir,
                                                Some(&target_rec),
                                                child_raw.clone(),
                                                child_nfc.clone(),
                                            );
                                            if tx.send(Ok(entry)).await.is_err() {
                                                return;
                                            }
                                            if target_is_dir && can_descend {
                                                let tid_final = target_rec.file_id.clone();
                                                local_shortcut_ids.push((
                                                    child, true, child_raw, child_nfc, tid_final,
                                                ));
                                            }
                                        } else if let Some(ext_id) = external_tid {
                                            let resolved = match backend
                                                .get_file_by_id_tolerating_403(&ext_id)
                                                .await
                                            {
                                                Ok(ProbeFileOutcome::Found(f)) => {
                                                    let f = *f;
                                                    if f.mime_type == SHORTCUT_MIME {
                                                        backend.resolve_shortcut_target(f).await
                                                    } else if (!backend.inner.cfg.trashed_only
                                                        && f.trashed)
                                                        || is_exportable_workspace_doc(&f.mime_type)
                                                    {
                                                        Ok(None)
                                                    } else {
                                                        Ok(Some(f))
                                                    }
                                                }
                                                Ok(
                                                    ProbeFileOutcome::NotFound
                                                    | ProbeFileOutcome::Forbidden,
                                                ) => Ok(None),
                                                Err(e) => Err(e),
                                            };
                                            match resolved {
                                                Ok(Some(target)) => {
                                                    if hop_seen.contains(&target.id) {
                                                        continue;
                                                    }
                                                    let target_is_dir =
                                                        target.mime_type == FOLDER_MIME;
                                                    if target_is_dir {
                                                        if pruner
                                                            .as_ref()
                                                            .is_some_and(|p| p(&child_nfc))
                                                        {
                                                            continue;
                                                        }
                                                        if !tracker.try_enter(
                                                            &item.ancestors,
                                                            &target.id,
                                                            actual_root_id.as_deref(),
                                                        ) {
                                                            continue;
                                                        }
                                                    }
                                                    let mut entry = backend.drive_file_to_entry(
                                                        &target,
                                                        child_raw.clone(),
                                                        child_nfc.clone(),
                                                    );
                                                    entry.node_id =
                                                        Some(NodeId(child.file_id.clone()));
                                                    entry.parent_id =
                                                        child.parent_id.clone().map(NodeId);
                                                    if tx.send(Ok(entry)).await.is_err() {
                                                        return;
                                                    }
                                                    if target_is_dir && can_descend {
                                                        local_shortcut_ids.push((
                                                            child, true, child_raw, child_nfc,
                                                            target.id,
                                                        ));
                                                    }
                                                }
                                                Ok(None) => {}
                                                Err(e) => {
                                                    let _ = tx.send(Err(e)).await;
                                                    return;
                                                }
                                            }
                                        }
                                    }
                                }
                                continue;
                            }

                            let is_dir = child.kind == EntryKind::Directory;
                            if is_dir {
                                backend.insert_dir_cache(&dir_id, &child.raw_name, &child.file_id);
                                if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                    continue;
                                }
                            } else {
                                backend.record_regular_file(&child.file_id);
                            }
                            let next_id = if is_dir
                                && can_descend
                                && tracker.try_enter(
                                    &item.ancestors,
                                    &child.file_id,
                                    actual_root_id.as_deref(),
                                ) {
                                Some(child.file_id.clone())
                            } else {
                                None
                            };
                            let entry =
                                delta_node_to_entry(child, child_raw.clone(), child_nfc.clone());
                            if tx.send(Ok(entry)).await.is_err() {
                                return;
                            }
                            if let Some(fid) = next_id {
                                let next_anc = AncestorNode::push(&item.ancestors, fid.as_str());
                                queue.push_back(CachedQueueItem {
                                    source: QueueSource::Local { dir_id: fid },
                                    dir_raw: child_raw,
                                    dir_nfc: child_nfc,
                                    ancestors: next_anc,
                                    from_shortcut: item.from_shortcut,
                                });
                            }
                        }

                        if !pending_file_shortcuts.is_empty()
                            && !resolve_and_emit_file_shortcuts(
                                &backend,
                                pending_file_shortcuts,
                                &tx,
                            )
                            .await
                        {
                            return;
                        }

                        for (_sc, _is_folder, child_raw, child_nfc, tid_owned) in local_shortcut_ids
                        {
                            let in_corpus = if tid_owned == scope.root_id {
                                true
                            } else {
                                match inventory
                                    .get_node_at_generation(&scope, pinned_gen, &tid_owned)
                                    .await
                                {
                                    Ok(Some(opt)) => opt.is_some(),
                                    Ok(None) => {
                                        let _ = tx
                                            .send(Err(Error::state_store(
                                                "Google Drive inventory generation changed or was cleared during folder shortcut resolution; aborting to prevent torn observation",
                                            )))
                                            .await;
                                        return;
                                    }
                                    Err(e) => {
                                        let _ = tx.send(Err(e)).await;
                                        return;
                                    }
                                }
                            };
                            let next_anc = AncestorNode::push(&item.ancestors, tid_owned.as_str());
                            let source = if in_corpus {
                                QueueSource::Local { dir_id: tid_owned }
                            } else {
                                QueueSource::Remote {
                                    dir_id: tid_owned,
                                    page_token: None,
                                }
                            };
                            queue.push_back(CachedQueueItem {
                                source,
                                dir_raw: child_raw,
                                dir_nfc: child_nfc,
                                ancestors: next_anc,
                                from_shortcut: true,
                            });
                        }
                    }
                    QueueSource::Remote { dir_id, page_token } => {
                        let page = match backend
                            .list_children_remote_page(&dir_id, page_token.as_deref())
                            .await
                        {
                            Ok(p) => p,
                            Err(e)
                                if item.from_shortcut
                                    && matches!(
                                        e.kind,
                                        ErrorKind::PermissionDenied | ErrorKind::NotFound
                                    ) =>
                            {
                                warn!(
                                    dir_id = %dir_id,
                                    path = %item.dir_nfc,
                                    error = %e,
                                    "skipping inaccessible external folder shortcut target in changes-feed mode"
                                );
                                continue;
                            }
                            Err(e) => {
                                let _ = tx.send(Err(e)).await;
                                return;
                            }
                        };
                        if page.incomplete_search {
                            let _ = tx
                                .send(Err(Error::protocol(
                                    "Google Drive returned incompleteSearch=true during shortcut target listing; blocking incomplete observation",
                                )))
                                .await;
                            return;
                        }
                        let mut pending_file_shortcuts: Vec<PendingFileShortcut> = Vec::new();
                        for file in page.files {
                            if (!backend.inner.cfg.trashed_only && file.trashed)
                                || is_exportable_workspace_doc(&file.mime_type)
                            {
                                continue;
                            }
                            let Ok(child_nfc) = item.dir_nfc.join(&file.name) else {
                                continue;
                            };
                            let rel_depth = child_nfc.segments().count().saturating_sub(base_depth);
                            if effective_max_depth.is_some_and(|limit| rel_depth > limit) {
                                continue;
                            }
                            let can_descend =
                                effective_max_depth.is_none_or(|limit| rel_depth < limit);
                            let child_raw = join_raw_seg(&item.dir_raw, &file.name);

                            if file.mime_type == SHORTCUT_MIME {
                                let Some(sd) = &file.shortcut_details else {
                                    continue;
                                };
                                let sc_mtime = file
                                    .modified_time
                                    .as_deref()
                                    .map(parse_rfc3339_nanos)
                                    .unwrap_or(0);
                                if sd.target_mime_type == FOLDER_MIME {
                                    if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                        continue;
                                    }
                                    if !tracker.try_enter(
                                        &item.ancestors,
                                        &sd.target_id,
                                        actual_root_id.as_deref(),
                                    ) {
                                        continue;
                                    }
                                    let entry = shortcut_target_to_entry(
                                        &file.id,
                                        Some(&dir_id),
                                        sc_mtime,
                                        true,
                                        None,
                                        child_raw.clone(),
                                        child_nfc.clone(),
                                    );
                                    if tx.send(Ok(entry)).await.is_err() {
                                        return;
                                    }
                                    if can_descend {
                                        let next_anc = AncestorNode::push(
                                            &item.ancestors,
                                            sd.target_id.as_str(),
                                        );
                                        queue.push_back(CachedQueueItem {
                                            source: QueueSource::Remote {
                                                dir_id: sd.target_id.clone(),
                                                page_token: None,
                                            },
                                            dir_raw: child_raw,
                                            dir_nfc: child_nfc,
                                            ancestors: next_anc,
                                            from_shortcut: true,
                                        });
                                    }
                                } else if sd.target_mime_type == SHORTCUT_MIME {
                                    match backend.resolve_shortcut_target(file.clone()).await {
                                        Ok(Some(resolved_target)) => {
                                            let resolved_is_dir =
                                                resolved_target.mime_type == FOLDER_MIME;
                                            if resolved_is_dir {
                                                if pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                                    continue;
                                                }
                                                if !tracker.try_enter(
                                                    &item.ancestors,
                                                    &resolved_target.id,
                                                    actual_root_id.as_deref(),
                                                ) {
                                                    continue;
                                                }
                                            }
                                            let entry = ResolvedDriveNode {
                                                node: file,
                                                target: Some(resolved_target.clone()),
                                            }
                                            .into_entry(
                                                &backend,
                                                child_raw.clone(),
                                                child_nfc.clone(),
                                            );
                                            if tx.send(Ok(entry)).await.is_err() {
                                                return;
                                            }
                                            if resolved_is_dir && can_descend {
                                                let next_anc = AncestorNode::push(
                                                    &item.ancestors,
                                                    resolved_target.id.as_str(),
                                                );
                                                queue.push_back(CachedQueueItem {
                                                    source: QueueSource::Remote {
                                                        dir_id: resolved_target.id,
                                                        page_token: None,
                                                    },
                                                    dir_raw: child_raw,
                                                    dir_nfc: child_nfc,
                                                    ancestors: next_anc,
                                                    from_shortcut: true,
                                                });
                                            }
                                        }
                                        Ok(None) => {}
                                        Err(e) => {
                                            let _ = tx.send(Err(e)).await;
                                            return;
                                        }
                                    }
                                } else if !is_exportable_workspace_doc(&sd.target_mime_type) {
                                    pending_file_shortcuts.push(PendingFileShortcut {
                                        shortcut_id: file.id,
                                        shortcut_parent_id: dir_id.clone(),
                                        shortcut_mtime_ns: sc_mtime,
                                        target_id: sd.target_id.clone(),
                                        child_raw,
                                        child_nfc,
                                    });
                                }
                                continue;
                            }

                            let is_dir = file.mime_type == FOLDER_MIME;
                            if is_dir && pruner.as_ref().is_some_and(|p| p(&child_nfc)) {
                                continue;
                            }
                            let next_id = if is_dir
                                && can_descend
                                && tracker.try_enter(
                                    &item.ancestors,
                                    &file.id,
                                    actual_root_id.as_deref(),
                                ) {
                                Some(file.id.clone())
                            } else {
                                None
                            };
                            let entry = backend.drive_file_to_entry(
                                &file,
                                child_raw.clone(),
                                child_nfc.clone(),
                            );
                            if tx.send(Ok(entry)).await.is_err() {
                                return;
                            }
                            if let Some(fid) = next_id {
                                let next_anc = AncestorNode::push(&item.ancestors, fid.as_str());
                                queue.push_back(CachedQueueItem {
                                    source: QueueSource::Remote {
                                        dir_id: fid,
                                        page_token: None,
                                    },
                                    dir_raw: child_raw,
                                    dir_nfc: child_nfc,
                                    ancestors: next_anc,
                                    from_shortcut: true,
                                });
                            }
                        }

                        if !pending_file_shortcuts.is_empty()
                            && !resolve_and_emit_file_shortcuts(
                                &backend,
                                pending_file_shortcuts,
                                &tx,
                            )
                            .await
                        {
                            return;
                        }
                        if let Some(next_tok) = page.next_page_token {
                            queue.push_front(CachedQueueItem {
                                source: QueueSource::Remote {
                                    dir_id,
                                    page_token: Some(next_tok),
                                },
                                dir_raw: item.dir_raw,
                                dir_nfc: item.dir_nfc,
                                ancestors: item.ancestors,
                                from_shortcut: item.from_shortcut,
                            });
                        }
                    }
                }
            }
        });

        Ok(crate::common::rx_to_entry_stream(rx))
    }
}
