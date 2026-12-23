//! Microsoft Graph control-plane namespace operations: directory chain creation,
//! `stat`, streaming concurrent BFS directory listing, deletion, rename, metadata checksums,
//! async-monitored server-side copy (`POST /items/{id}/copy`), and drive quota.

use http::{Method, StatusCode};
use rship_core::backend::{BackendPath, EntryStream, ListOptions, StorageBackend, UploadInit};
use rship_core::path::RelPath;
use rship_core::state::ScopeLocker;
use rship_core::types::{Checksum, Entry, HashKind, StorageQuota};
use rship_core::{Error, ErrorKind, Result};
use rship_transport::parse_retry_after;
use serde::Deserialize;
use std::time::Duration;
use tokio::sync::mpsc;

use crate::common::http::{Idempotency, PolicyDecision, ReconcileAction, execute_with_policy};

use super::transfer::format_rfc3339_secs;
use super::{
    GraphItem, GraphOutcome, OnedriveBackend, decode_graph_name, decode_node_id, encode_node_id,
    graph_error_decision, same_drive,
};

#[derive(Debug, Deserialize)]
pub(super) struct GraphChildrenPage<T = GraphItem> {
    #[serde(default = "Vec::new")]
    pub(super) value: Vec<T>,
    #[serde(rename = "@odata.nextLink")]
    pub(super) next_link: Option<String>,
}

/// A child requested with `$select=id,name`. Graph then leaves out the size and the facets
/// that a [`GraphItem`] needs.
#[derive(Debug, Deserialize)]
struct ChildName {
    #[serde(default)]
    id: String,
    #[serde(default, deserialize_with = "decode_graph_name")]
    name: String,
}

impl OnedriveBackend {
    pub(super) async fn ensure_dir_chain(&self, rel: &RelPath) -> Result<(String, Option<String>)> {
        if rel.is_root() {
            let root_url = format!("{}/root", self.inner.drive_base);
            let (_, _, body) = self
                .graph_request("stat(root)", Method::GET, &root_url, None, false)
                .await?;
            let item: GraphItem = serde_json::from_slice(&body)
                .map_err(|e| Error::protocol(format!("decode root GraphItem: {e}")))?;
            return Ok((item.id, None));
        }

        // An existing nested folder normally needs one path lookup, regardless of depth.
        if rel.as_str().contains('/')
            && let Some((folder, did)) = self
                .stat_graph_item_with_drive(&BackendPath::from_rel(rel.clone()))
                .await?
            && folder.is_folder()
            && folder.remote_item.is_none()
        {
            return Ok((folder.id, did));
        }

        let mut cur_rel = RelPath::root();
        let mut last_id = String::new();
        let mut cur_drive_id: Option<String> = None;
        for seg in rel.segments() {
            let next_str = if cur_rel.is_root() {
                seg.to_string()
            } else {
                format!("{}/{}", cur_rel.as_str(), seg)
            };
            let next_rel = RelPath::parse(&next_str)?;
            let _guard = self.inner.mkdir_lock.acquire(&next_rel.fold_key()).await?;
            let existing_opt = if let Some(ref did) = cur_drive_id {
                self.find_child_in_drive_folder(Some(did.as_str()), &last_id, seg)
                    .await?
                    .map(|it| (it, Some(did.clone())))
            } else {
                self.stat_graph_item_with_drive(&BackendPath::from_rel(next_rel.clone()))
                    .await?
            };
            if let Some((existing, existing_did)) = existing_opt {
                if !existing.is_folder() {
                    return Err(Error::conflict(format!(
                        "cannot create OneDrive directory `{next_rel}`: a non-directory item exists at that path"
                    )));
                }
                if existing.remote_item.is_some() {
                    let (target_did, target_id) = existing.remote_target();
                    cur_drive_id = self.external_drive_id(target_did).await?.or(existing_did);
                    last_id = target_id.to_string();
                } else {
                    cur_drive_id = existing_did;
                    last_id = existing.id;
                }
                cur_rel = next_rel;
                continue;
            }
            let parent_children_url = if let Some(ref did) = cur_drive_id {
                self.drive_item_url(Some(did.as_str()), &last_id, "children")
            } else {
                self.item_path_url(&cur_rel, "children")
            };
            let payload = serde_json::json!({
                "name": crate::common::wire::Wire::OneDrive.encode(seg),
                "folder": {},
                "@microsoft.graph.conflictBehavior": "fail"
            });
            // A replay after a lost createFolder response gets 409 nameAlreadyExists: a
            // folder at that path is exactly the result we asked for.
            let folder_bp = BackendPath::from_rel(next_rel.clone());
            let cur_did_snap = cur_drive_id.clone();
            let cur_pid_snap = last_id.clone();
            let seg_snap = seg.to_string();
            match self
                .graph_commit(
                    "mkdir(createFolder)",
                    &parent_children_url,
                    &payload,
                    None,
                    |err| {
                        let folder_bp = folder_bp.clone();
                        let cur_did_snap = cur_did_snap.clone();
                        let cur_pid_snap = cur_pid_snap.clone();
                        let seg_snap = seg_snap.clone();
                        async move {
                            let found = if let Some(ref did) = cur_did_snap {
                                self.find_child_in_drive_folder(
                                    Some(did.as_str()),
                                    &cur_pid_snap,
                                    &seg_snap,
                                )
                                .await?
                            } else {
                                self.stat_graph_item(&folder_bp).await?
                            };
                            match found {
                                Some(it) if it.is_folder() => {
                                    Ok(ReconcileAction::Resolved(GraphOutcome::Item(Box::new(it))))
                                }
                                Some(_) => Ok(ReconcileAction::Fail(err)),
                                None => Ok(ReconcileAction::Retry(err)),
                            }
                        }
                    },
                )
                .await
            {
                Ok(GraphOutcome::Item(created)) => last_id = created.id,
                Ok(GraphOutcome::Response(_, _, body)) => {
                    let created: GraphItem = serde_json::from_slice(&body)
                        .map_err(|e| Error::protocol(format!("decode mkdir GraphItem: {e}")))?;
                    last_id = created.id;
                }
                Err(e)
                    if e.kind == ErrorKind::Conflict || e.kind == ErrorKind::PreconditionFailed =>
                {
                    let existing_opt = if let Some(ref did) = cur_drive_id {
                        self.find_child_in_drive_folder(Some(did.as_str()), &last_id, seg)
                            .await?
                    } else {
                        self.stat_graph_item(&BackendPath::from_rel(next_rel.clone()))
                            .await?
                    };
                    if let Some(existing) = existing_opt {
                        if !existing.is_folder() {
                            return Err(Error::conflict(format!(
                                "cannot create OneDrive directory `{next_rel}`: a non-directory item exists at that path"
                            )));
                        }
                        if existing.remote_item.is_some() {
                            let (target_did, target_id) = existing.remote_target();
                            cur_drive_id = self.external_drive_id(target_did).await?;
                            last_id = target_id.to_string();
                        } else {
                            last_id = existing.id;
                        }
                    } else {
                        return Err(e);
                    }
                }
                Err(e) => return Err(e),
            }
            cur_rel = next_rel;
        }
        Ok((last_id, cur_drive_id))
    }

    pub(super) async fn stat_impl(&self, path: &BackendPath) -> Result<Option<Entry>> {
        let Some((item, remote_drive_id)) = self.stat_graph_item_with_drive(path).await? else {
            return Ok(None);
        };
        Ok(Some(self.item_to_entry(
            &item,
            path.raw_path(),
            path.nfc_path.clone(),
            remote_drive_id.as_deref(),
        )))
    }

    pub(super) async fn list_with_options_impl(
        &self,
        prefix: &RelPath,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        let effective_max_depth = options.effective_max_depth();

        let start_dir = if prefix.is_root() {
            DirTask {
                raw_rel: String::new(),
                item_id: None,
                drive_id: None,
            }
        } else {
            let Some((item, item_remote_did)) = self
                .stat_graph_item_with_drive(&BackendPath::from_rel(prefix.clone()))
                .await?
            else {
                return Err(missing_prefix_error(prefix));
            };
            if item.is_package() {
                // OneNote packages are never listed; listing one as a directory would
                // present its hidden contents as an empty folder.
                return Err(Error::not_found(format!(
                    "OneDrive path `{prefix}` is a OneNote package, not a folder"
                )));
            }
            if !item.is_folder() {
                return Ok(Box::pin(futures::stream::empty()));
            }
            let (target_drive_id, target_id) = item.remote_target();
            let dir_drive_id = if item.remote_item.is_some() {
                self.external_drive_id(target_drive_id)
                    .await?
                    .or(item_remote_did)
            } else {
                item_remote_did.or(self.external_drive_id(target_drive_id).await?)
            };
            DirTask {
                raw_rel: prefix.as_str().to_string(),
                item_id: (!target_id.is_empty()).then(|| target_id.to_string()),
                drive_id: dir_drive_id,
            }
        };

        if effective_max_depth == Some(0) {
            return Ok(Box::pin(futures::stream::empty()));
        }
        // Fetch the first page before returning so a missing drive root or a folder that
        // vanished since the `stat` is `NotFound` from the call itself.
        let first_url = self.children_url(&start_dir);
        let Some(first_page) = self.fetch_children_page(&first_url).await? else {
            return Err(missing_prefix_error(prefix));
        };

        let (tx, rx) = mpsc::channel::<Result<Entry>>(LIST_CHANNEL_CAPACITY);
        let backend = self.clone();
        let base_depth = prefix.segments().count();
        let pruner = options.dir_pruner().cloned();

        tokio::spawn(async move {
            let ctx = ListCtx {
                base_depth,
                effective_max_depth,
                pruner,
            };
            // Page-granular DFS: a pending item is one page of one directory. A page's
            // continuation is pushed before its subdirectories, so the stack holds at
            // most one page of subdirectories per level of depth instead of a queue that
            // grows with the width of the whole tree.
            let mut stack: Vec<PendingPage> = Vec::new();
            match backend
                .emit_children_page(start_dir, first_page, &ctx, &tx)
                .await
            {
                Ok(Some(next)) => stack.extend(next),
                Ok(None) => return,
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            }

            let mut in_flight: tokio::task::JoinSet<(
                PendingPage,
                Result<Option<GraphChildrenPage>>,
            )> = tokio::task::JoinSet::new();
            loop {
                if tx.is_closed() {
                    in_flight.abort_all();
                    return;
                }
                let target = if tx.capacity() < LIST_CHANNEL_CAPACITY / 2 {
                    1
                } else {
                    MAX_LIST_CONCURRENCY
                };
                while in_flight.len() < target {
                    let Some(page) = stack.pop() else {
                        break;
                    };
                    let b = backend.clone();
                    in_flight.spawn(async move {
                        let res = b.fetch_children_page(&page.url).await;
                        (page, res)
                    });
                }
                let joined = tokio::select! {
                    biased;
                    _ = tx.closed() => {
                        in_flight.abort_all();
                        return;
                    }
                    next = in_flight.join_next() => match next {
                        Some(j) => j,
                        None => break,
                    }
                };
                let (page, res) = match joined {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = tx
                            .send(Err(Error::protocol(format!(
                                "OneDrive list task failed: {e}"
                            ))))
                            .await;
                        in_flight.abort_all();
                        return;
                    }
                };
                let body = match res {
                    Ok(Some(body)) => body,
                    // A folder that vanished after its parent listed it: the listing can
                    // no longer show that subtree, so it reports itself incomplete.
                    Ok(None) => {
                        let _ = tx
                            .send(Err(Error::not_found(format!(
                                "OneDrive folder `{}` disappeared while listing it",
                                page.dir.raw_rel
                            ))))
                            .await;
                        in_flight.abort_all();
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        in_flight.abort_all();
                        return;
                    }
                };
                match backend.emit_children_page(page.dir, body, &ctx, &tx).await {
                    Ok(Some(next)) => stack.extend(next),
                    Ok(None) => {
                        in_flight.abort_all();
                        return;
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        in_flight.abort_all();
                        return;
                    }
                }
            }
        });

        Ok(crate::common::rx_to_entry_stream(rx))
    }

    fn children_url(&self, dir: &DirTask) -> String {
        match &dir.item_id {
            Some(id) => format!(
                "{}?$top=999",
                self.drive_item_url(dir.drive_id.as_deref(), id, "children")
            ),
            None => format!("{}/root/children?$top=999", self.inner.drive_base),
        }
    }

    /// One `children` page, or `None` when the folder does not exist (404).
    async fn fetch_children_page<T: serde::de::DeserializeOwned>(
        &self,
        url: &str,
    ) -> Result<Option<GraphChildrenPage<T>>> {
        let (status, _, body) = self
            .graph_request("list(children)", Method::GET, url, None, true)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|e| Error::protocol(format!("decode children page: {e}")))
    }

    /// Emit one page of `dir`'s children. Returns the pages to visit next, in stack order
    /// (the continuation of `dir` first, then its subdirectories, last one on top), or
    /// `None` when the consumer went away.
    async fn emit_children_page(
        &self,
        dir: DirTask,
        page: GraphChildrenPage,
        ctx: &ListCtx,
        tx: &mpsc::Sender<Result<Entry>>,
    ) -> Result<Option<Vec<PendingPage>>> {
        let mut subdirs: Vec<PendingPage> = Vec::new();
        for item in page.value {
            // OneNote notebooks (`package` facet) are not listed: they cannot be read or
            // written as files. They still count as children for `delete`.
            if item.is_package() {
                continue;
            }
            let item_name = if !item.name.is_empty() {
                item.name.as_str()
            } else {
                item.effective().name.as_str()
            };
            let raw_rel = if dir.raw_rel.is_empty() {
                item_name.to_string()
            } else {
                format!("{}/{}", dir.raw_rel, item_name)
            };
            let parsed = if item_name.is_empty() {
                Err(Error::invalid_path("empty name"))
            } else {
                RelPath::parse(&raw_rel)
            };
            let nfc_rel = match parsed {
                Ok(p) if p.segments().count() == dir_depth(&dir.raw_rel) + 1 => p,
                Ok(_) | Err(_) => {
                    return Err(Error::invalid_path(format!(
                        "OneDrive item `{raw_rel}` (id `{}`) has a name that cannot be represented as a path; refusing to present the listing as complete",
                        item.id
                    )));
                }
            };
            let rel_depth = nfc_rel.segments().count().saturating_sub(ctx.base_depth);
            if ctx
                .effective_max_depth
                .is_some_and(|limit| rel_depth > limit)
            {
                continue;
            }
            let is_dir = item.is_folder();
            if is_dir && ctx.pruner.as_ref().is_some_and(|p| p(&nfc_rel)) {
                continue;
            }
            let (child_drive_id, child_item_id) = item.remote_target();
            let entry = self.item_to_entry(&item, &raw_rel, nfc_rel, dir.drive_id.as_deref());
            if tx.send(Ok(entry)).await.is_err() {
                return Ok(None);
            }
            if is_dir
                && ctx
                    .effective_max_depth
                    .is_none_or(|limit| rel_depth < limit)
            {
                let child_id = (!child_item_id.is_empty()).then(|| child_item_id.to_string());
                let next_drive_id = if item.remote_item.is_some() {
                    self.external_drive_id(child_drive_id)
                        .await?
                        .or_else(|| dir.drive_id.clone())
                } else {
                    dir.drive_id.clone()
                };
                let child = DirTask {
                    raw_rel,
                    item_id: child_id,
                    drive_id: next_drive_id,
                };
                subdirs.push(PendingPage {
                    url: self.children_url(&child),
                    dir: child,
                });
            }
        }
        let mut next = Vec::with_capacity(subdirs.len() + 1);
        if let Some(link) = page.next_link {
            next.push(PendingPage { url: link, dir });
        }
        next.extend(subdirs.into_iter().rev());
        Ok(Some(next))
    }

    pub(super) async fn mkdir_impl(&self, path: &RelPath) -> Result<()> {
        if path.is_root() {
            return Ok(());
        }
        let _ = self.ensure_dir_chain(path).await?;
        Ok(())
    }

    /// Delete one file or empty folder.
    ///
    /// Graph's `DELETE` on a folder removes everything inside it, so folders (and OneNote
    /// packages, which have children too) are only deleted after an unfiltered `children`
    /// request found nothing. A child created between that check and the delete is still
    /// removed; Graph has no conditional folder delete.
    pub(super) async fn delete_impl(&self, path: &BackendPath) -> Result<()> {
        if path.nfc_path.is_root() {
            return Ok(());
        }
        let Some((item, remote_drive_id)) = self.stat_graph_item_with_drive(path).await? else {
            // Idempotent delete.
            return Ok(());
        };
        let delete_url = match &path.node_id {
            Some(nid) => {
                let (drive_id, item_id) = decode_node_id(nid.as_str());
                self.drive_item_url(drive_id, item_id, "")
            }
            None if remote_drive_id.is_none() => self.raw_item_path_url(path.raw_path(), ""),
            // Found through a shared folder mounted in this drive.
            None => self.drive_item_url(remote_drive_id.as_deref(), &item.id, ""),
        };
        if item.is_package() || item.effective().folder.is_some() {
            let (target_drive_id, target_id) = if item.remote_item.is_some() {
                let (did, tid) = item.remote_target();
                (self.external_drive_id(did).await?.or(remote_drive_id), tid)
            } else {
                (remote_drive_id, item.id.as_str())
            };
            let probe = format!(
                "{}?$top=1&$select=id,name",
                self.drive_item_url(target_drive_id.as_deref(), target_id, "children")
            );
            // A page without children does not end the listing; only a missing link does.
            let mut next = Some(probe);
            while let Some(url) = next {
                let Some(page) = self.fetch_children_page::<ChildName>(&url).await? else {
                    break;
                };
                if let Some(child) = page.value.first() {
                    return Err(Error::directory_not_empty(format!(
                        "OneDrive folder `{}` is not empty (contains `{}`); refusing a recursive delete",
                        path.nfc_path,
                        if child.name.is_empty() {
                            child.id.as_str()
                        } else {
                            child.name.as_str()
                        }
                    )));
                }
                next = page.next_link;
            }
        }
        let _ = self
            .graph_request("delete", Method::DELETE, &delete_url, None, true)
            .await?;
        Ok(())
    }

    pub(super) async fn rename_impl(&self, path: &BackendPath, new_name: &str) -> Result<Entry> {
        if path.nfc_path.is_root() {
            return Err(Error::invalid_path("cannot rename OneDrive root"));
        }
        if new_name.is_empty()
            || new_name == "."
            || new_name == ".."
            || new_name.contains('/')
            || new_name.contains('\\')
        {
            return Err(Error::invalid_path(format!(
                "invalid OneDrive rename target `{new_name}`"
            )));
        }
        let Some((item, remote_drive_id)) = self.stat_graph_item_with_drive(path).await? else {
            return Err(Error::not_found(format!(
                "OneDrive item `{}` not found",
                path.nfc_path
            )));
        };
        let url = self.drive_item_url(remote_drive_id.as_deref(), &item.id, "");
        let payload =
            serde_json::json!({ "name": crate::common::wire::Wire::OneDrive.encode(new_name) });
        let (_, _, body) = self
            .graph_request("rename", Method::PATCH, &url, Some(&payload), false)
            .await?;
        let updated: GraphItem = serde_json::from_slice(&body)
            .map_err(|e| Error::protocol(format!("decode rename GraphItem: {e}")))?;
        let updated_drive_id = if updated.remote_item.is_some() {
            remote_drive_id
        } else {
            let cand = updated
                .parent_reference
                .as_ref()
                .and_then(|p| p.drive_id.as_deref());
            self.external_drive_id(cand).await?.or(remote_drive_id)
        };

        let raw = path.raw_path();
        let new_raw = match raw.rsplit_once('/') {
            Some((parent, _)) if !parent.is_empty() => format!("{parent}/{new_name}"),
            _ => new_name.to_string(),
        };
        let new_nfc = RelPath::parse(&new_raw)?;
        Ok(self.item_to_entry(&updated, new_raw, new_nfc, updated_drive_id.as_deref()))
    }

    pub(super) async fn compute_hash_impl(
        &self,
        path: &BackendPath,
        kind: HashKind,
    ) -> Result<Option<Checksum>> {
        let Some(item) = self.stat_graph_item(path).await? else {
            return Ok(None);
        };
        if item.is_package() {
            return Ok(None);
        }
        let Some(hashes) = item
            .effective()
            .file
            .as_ref()
            .and_then(|f| f.hashes.as_ref())
        else {
            return Ok(None);
        };
        let hex = match kind {
            HashKind::Sha256 => hashes.sha256_hex(),
            HashKind::Sha1 => hashes.sha1_hex(),
            _ => None,
        };
        Ok(hex.map(|hex| Checksum { kind, hex }))
    }

    pub(super) async fn resolve_drive_id(&self) -> Result<String> {
        if let Some(id) = self
            .inner
            .cfg
            .drive_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(id.to_string());
        }
        self.inner
            .resolved_drive_id
            .get_or_try_init(|| async {
                let (_, _, body) = self
                    .graph_request(
                        "drive.get",
                        Method::GET,
                        &self.inner.drive_base,
                        None,
                        false,
                    )
                    .await?;
                #[derive(Deserialize)]
                struct DriveIdResp {
                    id: Option<String>,
                }
                let parsed: DriveIdResp = serde_json::from_slice(&body)
                    .map_err(|e| Error::protocol(format!("decode drive JSON: {e}")))?;
                parsed
                    .id
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::protocol("OneDrive drive response missing `id`"))
            })
            .await
            .cloned()
    }

    pub(super) async fn patch_item_mtime(
        &self,
        item: GraphItem,
        src_mtime_ns: i64,
        context_label: &str,
        drive_id_hint: Option<&str>,
    ) -> Result<GraphItem> {
        if src_mtime_ns < 0 {
            return Ok(item);
        }
        let target_secs = src_mtime_ns.div_euclid(1_000_000_000);
        let current_secs = item
            .effective()
            .file_system_info
            .as_ref()
            .and_then(|fs| fs.last_modified_date_time.as_deref())
            .or(item.effective().last_modified_date_time.as_deref())
            .and_then(rship_core::time::parse_rfc3339_to_secs);
        if current_secs == Some(target_secs) {
            return Ok(item);
        }
        let (target_drive_id, target_id) = item.remote_target();
        let remote_drive_id = self
            .external_drive_id(target_drive_id.or(drive_id_hint))
            .await?;
        let patch_url = self.drive_item_url(remote_drive_id.as_deref(), target_id, "");
        let patch_body = serde_json::json!({
            "fileSystemInfo": {
                "lastModifiedDateTime": format_rfc3339_secs(src_mtime_ns),
            }
        });
        let (_, _, pbody) = self
            .graph_request(
                "PATCH(mtime)",
                Method::PATCH,
                &patch_url,
                Some(&patch_body),
                false,
            )
            .await?;
        match serde_json::from_slice::<GraphItem>(&pbody) {
            Ok(patched) => Ok(patched),
            Err(e) => {
                tracing::warn!(
                    context = context_label,
                    item_id = %item.id,
                    error = %e,
                    "OneDrive PATCH(mtime) returned unexpected JSON; retaining prior GraphItem"
                );
                Ok(item)
            }
        }
    }

    pub(super) fn can_server_side_copy_from_impl(&self, src_endpoint: &str) -> bool {
        src_endpoint == self.endpoint_identity()
    }

    pub(super) async fn server_side_copy_impl(
        &self,
        src_endpoint: &str,
        src_path: &BackendPath,
        init: &UploadInit,
    ) -> Result<Option<Entry>> {
        if !self.can_server_side_copy_from(src_endpoint) {
            return Ok(None);
        }
        // Graph `POST /items/{id}/copy` defaults to conflictBehavior=fail and cannot overwrite
        // an existing destination item in place; fall back cleanly when overwriting.
        if matches!(
            init.precondition,
            rship_core::state::DstPrecondition::Existing { .. }
        ) {
            return Ok(None);
        }
        let Some((src_drive_id, src_id)) = self.copy_source_ids(src_path).await? else {
            return Ok(None);
        };
        let dst_name = init
            .dst_path
            .file_name()
            .ok_or_else(|| Error::invalid_path("cannot server-side copy to root"))?;
        let parent_rel = init.dst_path.parent().unwrap_or_else(RelPath::root);
        let (parent_id, parent_drive_id) = self.ensure_dir_chain(&parent_rel).await?;
        let drive_id = match parent_drive_id {
            Some(ref did) => did.clone(),
            None => self.resolve_drive_id().await?,
        };

        let copy_url = self.drive_item_url(src_drive_id.as_deref(), &src_id, "copy");
        let payload = serde_json::json!({
            "parentReference": {
                "driveId": drive_id,
                "id": parent_id
            },
            "name": crate::common::wire::Wire::OneDrive.encode(dst_name)
        });

        // `items.copy` is not idempotent: a replay after a lost 202 gets 409
        // nameAlreadyExists. Reconcile requires a destination item that did not exist before
        // the copy (snapshot) with the source's size and a matching content hash.
        let dst_bp = BackendPath::from_rel(init.dst_path.clone());
        let dst_before = self.stat_graph_item(&dst_bp).await?.map(|it| it.id);
        let src_bp = BackendPath::new(
            src_path.raw_path(),
            src_path.nfc_path.clone(),
            encode_node_id(src_drive_id.as_deref(), &src_id),
        );
        let outcome = match self
            .graph_commit(
                "items.copy",
                &copy_url,
                &payload,
                Some(self.inner.transport.config().long_control_timeout),
                |err| {
                    let dst_bp = dst_bp.clone();
                    let src_bp = src_bp.clone();
                    let dst_before = dst_before.clone();
                    async move {
                        let Some(dst) = self.stat_graph_item(&dst_bp).await? else {
                            return Ok(ReconcileAction::Retry(err));
                        };
                        let fresh = !dst_before
                            .as_deref()
                            .is_some_and(|id| same_item(id, &dst.id));
                        let src = self.stat_graph_item(&src_bp).await?;
                        let same = src.as_ref().is_some_and(|src| {
                            fresh && compare_graph_items(src, &dst) == ItemMatch::Same
                        });
                        if same {
                            return Ok(ReconcileAction::Resolved(GraphOutcome::Item(Box::new(
                                dst,
                            ))));
                        }
                        if err.kind == ErrorKind::Conflict {
                            return Ok(ReconcileAction::Fail(err));
                        }
                        Ok(ReconcileAction::Retry(err))
                    }
                },
            )
            .await
        {
            Ok(v) => v,
            Err(e) if e.kind == ErrorKind::Conflict => return Ok(None),
            Err(e) => return Err(e),
        };

        let expected_id = match outcome {
            GraphOutcome::Item(item) => Some(item.id),
            GraphOutcome::Response(status, headers, _) => {
                if status == StatusCode::ACCEPTED
                    && let Some(monitor_url) = headers
                        .get(http::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                {
                    match self.monitor_copy(monitor_url).await? {
                        CopyMonitorEnd::Failed => return Ok(None),
                        CopyMonitorEnd::Unresolved => {
                            return Err(Error::timeout(
                                "OneDrive server-side copy monitor timed out",
                            ));
                        }
                        CopyMonitorEnd::Completed(id) => id,
                    }
                } else {
                    None
                }
            }
        };

        // A monitor's ID follows a renamed file. Check the requested path before
        // modifying the copy, and again before the caller can delete the source.
        let (item, item_drive) = match expected_id {
            Some(id) => {
                let found = self
                    .copy_destination(&dst_bp, parent_drive_id.as_deref())
                    .await?;
                if !same_item(&found.0.id, &id) {
                    return Err(unverified_copy());
                }
                found
            }
            None => {
                self.copied_item_without_id(&src_bp, &dst_bp, parent_drive_id.as_deref())
                    .await?
            }
        };
        if dst_before
            .as_deref()
            .is_some_and(|id| same_item(id, &item.id))
        {
            return Err(unverified_copy());
        }
        let copied_id = item.id.clone();
        self.patch_item_mtime(
            item,
            init.src_mtime_ns,
            "server_side_copy",
            item_drive.as_deref(),
        )
        .await?;
        let (confirmed, drive_id) = self
            .copy_destination(&dst_bp, parent_drive_id.as_deref())
            .await?;
        if !same_item(&confirmed.id, &copied_id) || !same_opt_drive(&drive_id, &item_drive) {
            return Err(Error::conflict("OneDrive copy destination was replaced"));
        }
        Ok(Some(self.item_to_entry(
            &confirmed,
            init.dst_path.as_str(),
            init.dst_path.clone(),
            drive_id.as_deref(),
        )))
    }

    /// The item at `dst` after a finished copy whose ID Graph did not report.
    ///
    /// Its hash must be the source's. Graph can report the hash of a new file late, so wait
    /// for it briefly. When none arrives, the same size has to do; the caller also requires
    /// an item that was not there before the copy.
    async fn copied_item_without_id(
        &self,
        src: &BackendPath,
        dst: &BackendPath,
        parent_drive: Option<&str>,
    ) -> Result<(GraphItem, Option<String>)> {
        const HASH_POLLS: u32 = 5;
        let Some(source) = self.stat_graph_item(src).await? else {
            return Err(unverified_copy());
        };
        let cfg = &self.inner.cfg;
        let mut delay = cfg.base_retry_delay;
        let mut polls = 0;
        loop {
            let found = self.copy_destination(dst, parent_drive).await?;
            match compare_graph_items(&source, &found.0) {
                ItemMatch::Same => return Ok(found),
                ItemMatch::Different => return Err(unverified_copy()),
                ItemMatch::Unknown if polls < HASH_POLLS && has_hash(&source) => {
                    polls += 1;
                    let wait = delay.min(cfg.max_retry_delay);
                    self.inner.control_limiter.sleep(wait).await;
                    delay *= 2;
                }
                ItemMatch::Unknown => {
                    tracing::warn!(
                        path = %dst.nfc_path,
                        "OneDrive reports no hash to compare for this server-side copy; verified by size only"
                    );
                    return Ok(found);
                }
            }
        }
    }

    async fn copy_destination(
        &self,
        path: &BackendPath,
        parent_drive: Option<&str>,
    ) -> Result<(GraphItem, Option<String>)> {
        let Some((item, drive_id)) = self.stat_graph_item_with_drive(path).await? else {
            return Err(Error::conflict(
                "OneDrive copy is absent at the destination path",
            ));
        };
        if item.id.is_empty()
            || item.is_folder()
            || item.is_package()
            || item.remote_item.is_some()
            || drive_id
                .as_deref()
                .is_some_and(|id| !parent_drive.is_some_and(|parent| same_drive(id, parent)))
        {
            return Err(Error::conflict("OneDrive copy destination changed"));
        }
        Ok((item, drive_id.or_else(|| parent_drive.map(str::to_owned))))
    }

    /// Drive id and item id of a server-side copy's source: from its node id, or by
    /// `stat`, following a shortcut to its target. `None` when the source cannot be copied
    /// server-side (a folder, a package, or gone).
    async fn copy_source_ids(
        &self,
        src_path: &BackendPath,
    ) -> Result<Option<(Option<String>, String)>> {
        if let Some(id) = &src_path.node_id {
            let (did, iid) = decode_node_id(id.as_str());
            return Ok(Some((did.map(str::to_string), iid.to_string())));
        }
        match self.stat_graph_item_with_drive(src_path).await? {
            Some((it, remote_did)) if !it.is_folder() && !it.is_package() => {
                if it.remote_item.is_some() {
                    let (did, tid) = it.remote_target();
                    Ok(Some((
                        self.external_drive_id(did).await?.or(remote_did),
                        tid.to_string(),
                    )))
                } else {
                    Ok(Some((remote_did, it.id)))
                }
            }
            _ => Ok(None),
        }
    }

    /// Poll the pre-authenticated monitor URL of an accepted `items.copy` until the copy
    /// completes, fails, or the long control timeout passes.
    async fn monitor_copy(&self, monitor_url: &str) -> Result<CopyMonitorEnd> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct MonitorResp {
            #[serde(default)]
            status: Option<String>,
            #[serde(default)]
            resource_id: Option<String>,
            #[serde(default)]
            id: Option<String>,
        }
        enum MonitorStep {
            Completed(Option<String>),
            TerminalFail,
            InProgress(Option<Duration>),
            Redirect,
            CheckDestination,
        }

        let policy_cfg = self.retry_policy_config(None);
        let deadline =
            tokio::time::Instant::now() + self.inner.transport.config().long_control_timeout;
        let mut poll_delay = Duration::from_millis(50);

        loop {
            let step: MonitorStep = execute_with_policy(
                &self.inner.transport,
                &self.inner.control_limiter,
                "GET(copy monitor)",
                &policy_cfg,
                Idempotency::Idempotent,
                || {
                    let monitor_url = monitor_url.to_string();
                    async move {
                        // Pre-authenticated copy monitor URL (no Bearer header required).
                        Ok(self.inner.transport.control_client().get(&monitor_url))
                    }
                },
                |resp| {
                    if resp.status == StatusCode::SEE_OTHER {
                        return PolicyDecision::Ok(MonitorStep::Redirect);
                    }
                    if resp.status.is_success() {
                        let header_ra = parse_retry_after(&resp.headers);
                        return match serde_json::from_slice::<MonitorResp>(&resp.body) {
                            Ok(m) => match m.status.as_deref() {
                                Some("completed") => PolicyDecision::Ok(MonitorStep::Completed(
                                    m.resource_id.or(m.id),
                                )),
                                Some("failed" | "deleteFailed" | "cancelled") => {
                                    PolicyDecision::Ok(MonitorStep::TerminalFail)
                                }
                                None if m.id.is_some() => {
                                    // reqwest auto-followed a 303 redirect to a DriveItem body.
                                    PolicyDecision::Ok(MonitorStep::Completed(m.id))
                                }
                                _ => PolicyDecision::Ok(MonitorStep::InProgress(header_ra)),
                            },
                            Err(e) => PolicyDecision::Fail(Error::protocol(format!(
                                "decode copy monitor JSON: {e}"
                            ))),
                        };
                    }
                    if resp.status == StatusCode::UNAUTHORIZED {
                        // If reqwest auto-followed a 303 redirect to an auth-protected Graph
                        // item URL, check whether the destination item is already present.
                        return PolicyDecision::Ok(MonitorStep::CheckDestination);
                    }
                    graph_error_decision(
                        "GET(copy monitor)",
                        resp.status,
                        &resp.headers,
                        &resp.body,
                        false,
                    )
                },
            )
            .await?;

            match step {
                MonitorStep::Completed(id) => {
                    return Ok(CopyMonitorEnd::Completed(id.filter(|id| !id.is_empty())));
                }
                MonitorStep::Redirect | MonitorStep::CheckDestination => {
                    return Ok(CopyMonitorEnd::Completed(None));
                }
                MonitorStep::TerminalFail => return Ok(CopyMonitorEnd::Failed),
                MonitorStep::InProgress(retry_after) => {
                    let now = tokio::time::Instant::now();
                    if now >= deadline {
                        return Ok(CopyMonitorEnd::Unresolved);
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    let wait = retry_after
                        .unwrap_or(poll_delay)
                        .min(self.inner.cfg.max_retry_delay)
                        .min(remaining);
                    if !wait.is_zero() {
                        self.inner.control_limiter.sleep(wait).await;
                    }
                    poll_delay = (poll_delay * 2).min(Duration::from_secs(2));
                }
            }
        }
    }

    pub(super) async fn about_impl(&self) -> Result<Option<StorageQuota>> {
        let (_, _, body) = self
            .graph_request(
                "drive.get",
                Method::GET,
                &self.inner.drive_base,
                None,
                false,
            )
            .await?;
        #[derive(Deserialize)]
        struct DriveResp {
            #[serde(default)]
            id: Option<String>,
            quota: Option<GraphQuota>,
        }
        #[derive(Deserialize)]
        struct GraphQuota {
            total: Option<i64>,
            used: Option<i64>,
            remaining: Option<i64>,
            deleted: Option<i64>,
        }
        let parsed: DriveResp = serde_json::from_slice(&body)
            .map_err(|e| Error::protocol(format!("decode drive quota JSON: {e}")))?;
        if let Some(id) = parsed
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let _ = self.inner.resolved_drive_id.set(id.to_string());
        }
        let Some(q) = parsed.quota else {
            return Ok(None);
        };
        Ok(Some(StorageQuota {
            total_bytes: q.total.and_then(|v| (v >= 0).then_some(v as u64)),
            used_bytes: q.used.map(|v| v.max(0) as u64),
            free_bytes: q.remaining.map(|v| v.max(0) as u64),
            trashed_bytes: q.deleted.map(|v| v.max(0) as u64),
        }))
    }
}

/// Maximum concurrent `children` page requests during a listing.
const MAX_LIST_CONCURRENCY: usize = 8;
/// Bounded output channel capacity for listings.
const LIST_CHANNEL_CAPACITY: usize = 256;

struct DirTask {
    raw_rel: String,
    item_id: Option<String>,
    drive_id: Option<String>,
}

/// One page of one directory still to be fetched.
struct PendingPage {
    url: String,
    dir: DirTask,
}

struct ListCtx {
    base_depth: usize,
    effective_max_depth: Option<usize>,
    pruner: Option<rship_core::backend::DirPruner>,
}

fn dir_depth(raw_rel: &str) -> usize {
    raw_rel.split('/').filter(|s| !s.is_empty()).count()
}

fn missing_prefix_error(prefix: &RelPath) -> Error {
    if prefix.is_root() {
        Error::not_found("OneDrive drive root does not exist")
    } else {
        Error::not_found(format!("OneDrive path `{prefix}` does not exist"))
    }
}

fn unverified_copy() -> Error {
    Error::conflict("OneDrive copy result could not be verified")
}

/// What Graph reports about the bytes of two items.
#[derive(Debug, PartialEq, Eq)]
enum ItemMatch {
    /// Files of the same size with a common hash, and no hash that differs.
    Same,
    Different,
    /// Files of the same size without a common hash.
    Unknown,
}

fn compare_graph_items(src: &GraphItem, dst: &GraphItem) -> ItemMatch {
    if src.is_folder() || dst.is_folder() || src.is_package() || dst.is_package() {
        return ItemMatch::Different;
    }
    if src.effective().size != dst.effective().size {
        return ItemMatch::Different;
    }
    let mut result = ItemMatch::Unknown;
    for (a, b) in item_hashes(src).into_iter().zip(item_hashes(dst)) {
        if let (Some(a), Some(b)) = (a, b) {
            if a != b {
                return ItemMatch::Different;
            }
            result = ItemMatch::Same;
        }
    }
    result
}

/// SHA-256, SHA-1 and QuickXorHash of an item, as far as Graph reports them.
fn item_hashes(item: &GraphItem) -> [Option<String>; 3] {
    match item
        .effective()
        .file
        .as_ref()
        .and_then(|f| f.hashes.as_ref())
    {
        Some(h) => [h.sha256_hex(), h.sha1_hex(), h.quickxor_hex()],
        None => [None, None, None],
    }
}

fn has_hash(item: &GraphItem) -> bool {
    item_hashes(item).iter().any(Option::is_some)
}

/// Graph does not keep the case of an item ID stable between endpoints.
fn same_item(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn same_opt_drive(a: &Option<String>, b: &Option<String>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => same_drive(a, b),
        (a, b) => a == b,
    }
}

/// How monitoring an accepted OneDrive `items.copy` ended.
enum CopyMonitorEnd {
    /// Resource ID from Graph, when available.
    Completed(Option<String>),
    /// Graph reported that the copy failed or was cancelled.
    Failed,
    /// No terminal monitor response before the deadline.
    Unresolved,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::onedrive::backend::{GraphFileFacet, GraphHashes};

    fn make_file_item(
        size: u64,
        sha256: Option<&str>,
        sha1: Option<&str>,
        qxh: Option<&str>,
    ) -> GraphItem {
        GraphItem {
            id: "id-1".into(),
            name: "f.bin".into(),
            size: Some(size),
            e_tag: None,
            last_modified_date_time: None,
            file_system_info: None,
            folder: None,
            file: Some(GraphFileFacet {
                hashes: Some(GraphHashes {
                    sha256_hash: sha256.map(str::to_string),
                    sha1_hash: sha1.map(str::to_string),
                    quick_xor_hash: qxh.map(str::to_string),
                }),
            }),
            package: None,
            remote_item: None,
            parent_reference: None,
            download_url: None,
        }
    }

    #[test]
    fn compare_graph_items_needs_a_common_hash_and_the_same_size() {
        let q1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let q2 = "SgAAAAAAAAAAAAAAAQAAAAAAAAA=";
        let src = make_file_item(10, None, None, Some(q1));
        let dst_same = make_file_item(10, None, None, Some(q1));
        let dst_diff = make_file_item(10, None, None, Some(q2));
        let dst_diff_size = make_file_item(11, None, None, Some(q1));
        assert_eq!(compare_graph_items(&src, &dst_same), ItemMatch::Same);
        assert_eq!(compare_graph_items(&src, &dst_diff), ItemMatch::Different);
        assert_eq!(
            compare_graph_items(&src, &dst_diff_size),
            ItemMatch::Different
        );
        let no_hash = make_file_item(10, None, None, None);
        assert_eq!(compare_graph_items(&src, &no_hash), ItemMatch::Unknown);
        // One hash in common decides, whatever else only one side reports.
        let sha = "ab".repeat(32);
        let both = make_file_item(10, Some(&sha), None, Some(q1));
        assert_eq!(compare_graph_items(&src, &both), ItemMatch::Same);
        let only_sha = make_file_item(10, Some(&sha), None, None);
        assert_eq!(compare_graph_items(&src, &only_sha), ItemMatch::Unknown);

        let mut folder = make_file_item(10, None, None, Some(q1));
        folder.folder = Some(serde_json::json!({}));
        assert_eq!(compare_graph_items(&src, &folder), ItemMatch::Different);
    }
}
