//! Google Drive metadata RPCs, path resolution, single-flight `mkdir`,
//! `stat`, `list_stream`, `delete`, and `compute_hash`.

pub(super) mod listing;
#[cfg(test)]
mod tests;

use http::{Method, StatusCode};
use rship_core::backend::{BackendPath, UploadInit};
use rship_core::path::RelPath;
use rship_core::state::{DeltaChangeBatch, DeltaScope, DstPrecondition};
use rship_core::types::{Checksum, Entry, EntryKind, HashKind, NodeId};
use rship_core::{Error, Result, RetryClass};
use std::collections::{HashMap, HashSet};
use tracing::warn;

use crate::common::http::{
    Idempotency, PolicyDecision, bearer_header_value, execute_with_auth_policy,
};
use crate::gdrive::error::classify_gdrive_error;
use crate::gdrive::names::segment_to_drive_name;
use crate::gdrive::query::{
    CHANGES_LIST_FIELDS, EXPORT_MIME, FILE_FIELDS, FILE_LIST_FIELDS, FOLDER_MIME, SHORTCUT_MIME,
    escape_query_literal, is_exportable_workspace_doc, parse_rfc3339_nanos,
};

use super::export::is_export_node;
use super::inventory::FeedCoverage;
use super::{
    ChangeListResponse, DriveFile, ExpectedNode, FileListResponse, GdriveBackend,
    GenerateIdsResponse, StartPageTokenResponse,
};

const MAX_SHORTCUT_HOPS: usize = 8;
const GENERATE_IDS_BATCH_SIZE: &str = "100";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ChildFilter {
    Any,
    DirOrFolderShortcut,
}

pub(super) enum UploadDestination {
    Create,
    Update(String),
    ReplaceShortcut(String),
}

pub(super) enum ChangesPageOutcome {
    Page(ChangeListResponse),
    TokenExpired,
}

pub(super) enum ProbeFileOutcome {
    Found(Box<DriveFile>),
    NotFound,
    Forbidden,
}

/// The folders one path resolution passed through: those taken from the directory cache
/// as `(segment index, id)`, and those looked up live as `(segment index, parent id,
/// segment, id)`. A fresh retry compares the two to heal only cache entries that went
/// stale.
#[derive(Default)]
struct AncestorTrace {
    cached: Vec<(usize, String)>,
    live: Vec<(usize, String, String, String)>,
}

#[derive(Debug, Clone)]
pub(in crate::gdrive::backend) struct EnsuredDir {
    pub id: String,
    pub cached_ancestors: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedDriveNode {
    pub node: DriveFile,
    pub target: Option<DriveFile>,
}

impl ResolvedDriveNode {
    pub(crate) fn own_id(&self) -> &str {
        &self.node.id
    }

    pub(crate) fn content_id(&self) -> &str {
        self.target.as_ref().map_or(&self.node.id, |t| &t.id)
    }

    pub(crate) fn effective_mime(&self) -> &str {
        self.target
            .as_ref()
            .map_or(&self.node.mime_type, |t| &t.mime_type)
    }

    pub(crate) fn into_entry(
        self,
        backend: &GdriveBackend,
        raw_path: impl AsRef<str>,
        nfc_path: RelPath,
    ) -> Entry {
        let Some(target) = self.target else {
            return backend.drive_file_to_entry(&self.node, raw_path, nfc_path);
        };
        let is_dir = target.mime_type == FOLDER_MIME;
        let kind = if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let mtime_ns = target
            .modified_time
            .as_deref()
            .or(self.node.modified_time.as_deref())
            .map(parse_rfc3339_nanos)
            .unwrap_or(0);
        let checksum = if is_dir { None } else { target.best_checksum() };
        Entry {
            node_id: Some(NodeId(self.node.id)),
            parent_id: self.node.parents.first().cloned().map(NodeId),
            raw_path: rship_core::types::raw_path_override(&nfc_path, raw_path.as_ref()),
            nfc_path,
            kind,
            size: if is_dir {
                0
            } else {
                target.size.unwrap_or_default()
            },
            mtime_ns,
            ctime_ns: None,
            etag: if is_dir {
                None
            } else {
                target.md5_checksum.clone()
            },
            checksum,
        }
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChildProbeResponse {
    #[serde(default)]
    next_page_token: Option<String>,
    #[serde(default)]
    incomplete_search: bool,
    #[serde(default)]
    files: Vec<ChildProbe>,
}

#[derive(Debug, serde::Deserialize)]
struct ChildProbe {
    #[serde(default)]
    name: String,
}

/// Whether a Drive item named `candidate` is the path segment `wanted`. Drive's
/// `name = '…'` query matches case-insensitively, while the backend is case-sensitive
/// (`readme` is not `README`), so every name query result is checked here. Names that
/// differ only in Unicode normalization (NFD vs NFC) are the same path segment.
pub(super) fn drive_name_matches(candidate: &str, wanted: &str) -> bool {
    candidate == wanted
        || rship_core::path::nfc_normalize_cow(candidate)
            == rship_core::path::nfc_normalize_cow(wanted)
}

pub(super) struct RemoteChildrenPage {
    pub files: Vec<DriveFile>,
    pub next_page_token: Option<String>,
    pub incomplete_search: bool,
}

impl GdriveBackend {
    pub(super) fn build_files_list_url(&self, q: &str, page_token: Option<&str>) -> Result<String> {
        let mut params: Vec<(&str, &str)> = vec![
            ("q", q),
            ("fields", FILE_LIST_FIELDS),
            ("pageSize", "1000"),
            ("supportsAllDrives", "true"),
        ];
        if self.inner.cfg.is_app_data_folder() {
            params.push(("spaces", "appDataFolder"));
        } else {
            params.push(("includeItemsFromAllDrives", "true"));
        }
        if let Some(drive_id) = &self.inner.cfg.shared_drive_id {
            params.push(("corpora", "drive"));
            params.push(("driveId", drive_id.as_str()));
        }
        if let Some(pt) = page_token {
            params.push(("pageToken", pt));
        }
        self.api_url(&["files"], &params)
    }

    pub(super) fn build_file_url(&self, file_id: &str) -> Result<String> {
        self.api_url(
            &["files", file_id],
            &[("fields", FILE_FIELDS), ("supportsAllDrives", "true")],
        )
    }

    pub(super) async fn get_file_by_id(&self, file_id: &str) -> Result<Option<DriveFile>> {
        let url = self.build_file_url(file_id)?;
        let (status, _, body) = self
            .control_request("files.get", Method::GET, url, None, false, true)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let mut file: DriveFile = serde_json::from_slice(&body)
            .map_err(|e| Error::protocol(format!("decode files.get JSON: {e}")))?;
        if file.mime_type == SHORTCUT_MIME
            && let Some(sd) = &file.shortcut_details
        {
            self.record_shortcut_target(&file.id, &sd.target_id, &sd.target_mime_type);
        }
        self.project_export(&mut file);
        Ok(Some(file))
    }

    pub(super) async fn get_file_by_id_tolerating_403(
        &self,
        file_id: &str,
    ) -> Result<ProbeFileOutcome> {
        let url = self.build_file_url(file_id)?;
        let cfg = self.retry_policy_config(false);
        let mut outcome = execute_with_auth_policy(
            &self.inner.transport,
            &self.inner.control_limiter,
            "files.get",
            &cfg,
            Idempotency::Idempotent,
            || {
                let url = url.clone();
                async move {
                    let token = self.inner.auth.access_token().await?;
                    let auth_hdr = bearer_header_value(&token)?;
                    let req = self
                        .inner
                        .transport
                        .control_client()
                        .get(&url)
                        .header(http::header::AUTHORIZATION, auth_hdr);
                    Ok((req, token))
                }
            },
            |rejected_token| async move {
                let _ = self.inner.auth.force_refresh(&rejected_token).await?;
                Ok(true)
            },
            |resp| {
                if resp.status == StatusCode::UNAUTHORIZED {
                    return PolicyDecision::AuthRefresh;
                }
                if resp.status == StatusCode::NOT_FOUND {
                    return PolicyDecision::Ok(ProbeFileOutcome::NotFound);
                }
                if resp.status.is_success() {
                    return match serde_json::from_slice::<DriveFile>(&resp.body) {
                        Ok(file) => PolicyDecision::Ok(ProbeFileOutcome::Found(Box::new(file))),
                        Err(e) => PolicyDecision::Fail(Error::protocol(format!(
                            "files.get: decode JSON: {e}"
                        ))),
                    };
                }
                let err = classify_gdrive_error(
                    "files.get",
                    resp.status,
                    &resp.headers,
                    &resp.body,
                    false,
                );
                if matches!(err.retry, RetryClass::Retryable | RetryClass::Throttled) {
                    PolicyDecision::Retry(err)
                } else if resp.status == StatusCode::FORBIDDEN {
                    PolicyDecision::Ok(ProbeFileOutcome::Forbidden)
                } else {
                    PolicyDecision::Fail(err)
                }
            },
        )
        .await?;
        if let ProbeFileOutcome::Found(file) = &mut outcome {
            self.project_export(file);
            if file.mime_type == SHORTCUT_MIME
                && let Some(sd) = &file.shortcut_details
            {
                self.record_shortcut_target(&file.id, &sd.target_id, &sd.target_mime_type);
            }
        }
        Ok(outcome)
    }

    pub(crate) async fn resolve_shortcut_target(
        &self,
        file: DriveFile,
    ) -> Result<Option<DriveFile>> {
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(file.id.clone());
        let mut cur = file;

        for _ in 0..MAX_SHORTCUT_HOPS {
            if cur.mime_type != SHORTCUT_MIME {
                if (!self.inner.cfg.trashed_only && cur.trashed)
                    || is_exportable_workspace_doc(&cur.mime_type)
                {
                    return Ok(None);
                }
                return Ok(Some(cur));
            }
            let Some(sd) = cur.shortcut_details.as_ref() else {
                return Ok(None);
            };
            self.record_shortcut_target(&cur.id, &sd.target_id, &sd.target_mime_type);
            if !visited.insert(sd.target_id.clone()) {
                warn!(
                    shortcut_id = %cur.id,
                    target_id = %sd.target_id,
                    "shortcut chain cycle detected; skipping"
                );
                return Ok(None);
            }
            match self.get_file_by_id_tolerating_403(&sd.target_id).await? {
                ProbeFileOutcome::Found(next) => cur = *next,
                ProbeFileOutcome::NotFound | ProbeFileOutcome::Forbidden => {
                    warn!(
                        shortcut_id = %cur.id,
                        target_id = %sd.target_id,
                        "skipping broken or inaccessible shortcut target"
                    );
                    return Ok(None);
                }
            }
        }
        warn!(
            shortcut_id = %cur.id,
            "shortcut chain exceeded max hops ({MAX_SHORTCUT_HOPS}); skipping"
        );
        Ok(None)
    }

    pub(super) fn list_query_for_parent(&self, parent_id: &str) -> String {
        let trashed_val = if self.inner.cfg.trashed_only {
            "true"
        } else {
            "false"
        };
        if self.inner.cfg.shared_with_me && parent_id == self.inner.cfg.effective_root_id() {
            format!("sharedWithMe = true and trashed = {trashed_val}")
        } else {
            format!(
                "'{}' in parents and trashed = {trashed_val}",
                escape_query_literal(parent_id)
            )
        }
    }

    pub(super) async fn list_children_remote_page(
        &self,
        parent_id: &str,
        page_token: Option<&str>,
    ) -> Result<RemoteChildrenPage> {
        let q = self.list_query_for_parent(parent_id);
        let url = self.build_files_list_url(&q, page_token)?;
        let (_, _, body) = self
            .control_request("files.list", Method::GET, url, None, false, false)
            .await?;
        let mut page: FileListResponse = serde_json::from_slice(&body)
            .map_err(|e| Error::protocol(format!("decode files.list JSON: {e}")))?;
        for f in &mut page.files {
            self.project_export(f);
        }
        let next_page_token = page.next_page_token.filter(|tok| !tok.is_empty());
        Ok(RemoteChildrenPage {
            files: page.files,
            next_page_token,
            incomplete_search: page.incomplete_search,
        })
    }

    async fn lookup_page(
        &self,
        context: &str,
        query: &str,
        page_token: Option<&str>,
    ) -> Result<FileListResponse> {
        let url = self.build_files_list_url(query, page_token)?;
        let (_, _, body) = self
            .control_request(context, Method::GET, url, None, false, false)
            .await?;
        let page: FileListResponse = serde_json::from_slice(&body)
            .map_err(|e| Error::protocol(format!("decode {context} JSON: {e}")))?;
        if page.incomplete_search {
            return Err(Error::protocol(format!(
                "{context}: incompleteSearch while resolving a Drive item"
            )));
        }
        if page_token.is_some() && page.next_page_token.as_deref() == page_token {
            return Err(Error::protocol(format!(
                "{context}: repeated Drive page token"
            )));
        }
        Ok(page)
    }

    pub(super) async fn find_child_in_parent(
        &self,
        parent_id: &str,
        name: &str,
        filter: ChildFilter,
    ) -> Result<Option<DriveFile>> {
        let trashed_val = if self.inner.cfg.trashed_only {
            "true"
        } else {
            "false"
        };
        let parent_clause =
            if self.inner.cfg.shared_with_me && parent_id == self.inner.cfg.effective_root_id() {
                "sharedWithMe = true".to_string()
            } else {
                format!("'{}' in parents", escape_query_literal(parent_id))
            };
        let mut q = format!(
            "{parent_clause} and {} and trashed = {trashed_val}",
            self.name_clause(name)
        );
        match filter {
            ChildFilter::Any => {}
            ChildFilter::DirOrFolderShortcut => {
                q.push_str(&format!(
                    " and (mimeType = '{FOLDER_MIME}' or mimeType = '{SHORTCUT_MIME}')"
                ));
            }
        }

        let mut page_token: Option<String> = None;
        let mut fallback_shortcut: Option<DriveFile> = None;
        let mut exports: Vec<DriveFile> = Vec::new();

        loop {
            let page = self
                .lookup_page("files.list(find)", &q, page_token.as_deref())
                .await?;
            for mut f in page.files {
                // Drive's `name = '…'` is case-insensitive; only an exact name is this path.
                self.project_export(&mut f);
                if !drive_name_matches(&f.name, name)
                    || (!self.inner.cfg.trashed_only && f.trashed)
                    || is_exportable_workspace_doc(&f.mime_type)
                {
                    continue;
                }
                if f.mime_type == SHORTCUT_MIME
                    && let Some(sd) = &f.shortcut_details
                {
                    self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
                }
                match filter {
                    // An export gives way to any ordinary item with its name.
                    ChildFilter::Any if f.is_export() => exports.push(f),
                    ChildFilter::Any => return Ok(Some(f)),
                    ChildFilter::DirOrFolderShortcut => {
                        if f.mime_type == FOLDER_MIME {
                            return Ok(Some(f));
                        }
                        if f.mime_type == SHORTCUT_MIME
                            && f.shortcut_details.as_ref().is_some_and(|sd| {
                                sd.target_mime_type == FOLDER_MIME
                                    || sd.target_mime_type == SHORTCUT_MIME
                            })
                            && fallback_shortcut.is_none()
                        {
                            fallback_shortcut = Some(f);
                        }
                    }
                }
            }

            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(tok) => page_token = Some(tok),
                None => break,
            }
        }

        if exports.len() > 1 {
            return Err(Error::conflict(format!(
                "several Google documents are exported as `{name}`"
            )));
        }
        Ok(exports.pop().or(fallback_shortcut))
    }

    /// The files and the shortcuts named `name` in a folder. A document exported under that
    /// name is among them only if no ordinary item has it.
    pub(super) async fn find_non_folder_children_in_parent(
        &self,
        parent_id: &str,
        name: &str,
    ) -> Result<(Vec<DriveFile>, Vec<DriveFile>)> {
        let trashed_val = if self.inner.cfg.trashed_only {
            "true"
        } else {
            "false"
        };
        let parent_clause =
            if self.inner.cfg.shared_with_me && parent_id == self.inner.cfg.effective_root_id() {
                "sharedWithMe = true".to_string()
            } else {
                format!("'{}' in parents", escape_query_literal(parent_id))
            };
        let q = format!(
            "{parent_clause} and {} and mimeType != '{FOLDER_MIME}' and trashed = {trashed_val}",
            self.name_clause(name)
        );
        let mut regular_files = Vec::new();
        let mut shortcuts = Vec::new();
        let mut page_token: Option<String> = None;

        loop {
            let page = self
                .lookup_page("files.list(find_non_dir)", &q, page_token.as_deref())
                .await?;
            for mut f in page.files {
                self.project_export(&mut f);
                if !drive_name_matches(&f.name, name)
                    || (!self.inner.cfg.trashed_only && f.trashed)
                    || f.mime_type == FOLDER_MIME
                    || is_exportable_workspace_doc(&f.mime_type)
                {
                    continue;
                }
                if f.mime_type == SHORTCUT_MIME {
                    if let Some(sd) = &f.shortcut_details {
                        self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
                    }
                    shortcuts.push(f);
                } else {
                    regular_files.push(f);
                }
            }

            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(tok) => page_token = Some(tok),
                None => break,
            }
        }
        if !regular_files
            .iter()
            .chain(&shortcuts)
            .all(DriveFile::is_export)
        {
            regular_files.retain(|f| !f.is_export());
            shortcuts.retain(|f| !f.is_export());
        }
        Ok((regular_files, shortcuts))
    }

    pub(super) async fn find_child_by_op_id(
        &self,
        parent_id: &str,
        op_id: &str,
    ) -> Result<Option<DriveFile>> {
        let q = format!(
            "'{}' in parents and appProperties has {{ key='rship_op_id' and value='{}' }} and trashed = false",
            escape_query_literal(parent_id),
            escape_query_literal(op_id)
        );
        let mut token = None;
        loop {
            let page = self
                .lookup_page("files.list(reconcile)", &q, token.as_deref())
                .await?;
            for f in page.files {
                if !f.trashed
                    && f.mime_type != FOLDER_MIME
                    && f.mime_type != SHORTCUT_MIME
                    && !is_exportable_workspace_doc(&f.mime_type)
                    && f.app_properties
                        .get("rship_op_id")
                        .is_some_and(|v| v == op_id)
                {
                    return Ok(Some(f));
                }
            }
            token = page.next_page_token.filter(|t| !t.is_empty());
            if token.is_none() {
                return Ok(None);
            }
        }
    }

    /// Pre-generate a globally unique Google Drive `fileId` via pooled `files.generateIds`
    /// (`count=100`) so creates (`mkdir`, single-shot multipart, resumable uploads, and
    /// `files.copy`) can reconcile lost responses without creating duplicate objects.
    pub async fn generate_file_id(&self) -> Result<String> {
        let space = if self.inner.cfg.is_app_data_folder() {
            "appDataFolder"
        } else {
            "drive"
        };
        let mut pool = self.inner.generated_id_pool.lock().await;
        if pool.0 == space
            && let Some(id) = pool.1.pop()
        {
            return Ok(id);
        }

        let url = self.api_url(
            &["files", "generateIds"],
            &[("count", GENERATE_IDS_BATCH_SIZE), ("space", space)],
        )?;
        let (_, _, body) = self
            .control_request("files.generateIds", Method::GET, url, None, false, false)
            .await?;
        let parsed: GenerateIdsResponse = serde_json::from_slice(&body)
            .map_err(|e| Error::protocol(format!("decode files.generateIds JSON: {e}")))?;
        let mut ids: Vec<String> = parsed.ids.into_iter().filter(|id| !id.is_empty()).collect();
        if ids.is_empty() {
            return Err(Error::protocol("files.generateIds returned empty ids list"));
        }
        ids.reverse();
        let first = ids.pop().expect("non-empty verified");
        pool.0 = space.to_string();
        pool.1 = ids;
        Ok(first)
    }

    pub(super) async fn get_start_page_token(&self) -> Result<String> {
        let mut params = vec![("supportsAllDrives", "true")];
        match self.feed_coverage().await? {
            // The token must come from the same change log `changes.list` reads.
            FeedCoverage::SharedDrive(drive_id) => params.push(("driveId", drive_id.as_str())),
            FeedCoverage::Uncovered(reason) => return Err(Self::uncovered_feed_error(reason)),
            FeedCoverage::MyDrive | FeedCoverage::AppData | FeedCoverage::SharedWithMe => {}
        }
        let url = self.api_url(&["changes", "startPageToken"], &params)?;
        let (_, _, body) = self
            .control_request(
                "changes.getStartPageToken",
                Method::GET,
                url,
                None,
                false,
                false,
            )
            .await?;
        let parsed: StartPageTokenResponse = serde_json::from_slice(&body)
            .map_err(|e| Error::protocol(format!("decode startPageToken JSON: {e}")))?;
        Ok(parsed.start_page_token)
    }

    pub(super) async fn fetch_changes_page(&self, page_token: &str) -> Result<ChangesPageOutcome> {
        let mut params = vec![
            ("pageToken", page_token),
            ("pageSize", "1000"),
            ("fields", CHANGES_LIST_FIELDS),
            ("supportsAllDrives", "true"),
            ("includeCorpusRemovals", "true"),
        ];
        match self.feed_coverage().await? {
            // A shared drive's items are only reliably reported by its own change log.
            FeedCoverage::SharedDrive(drive_id) => {
                params.push(("includeItemsFromAllDrives", "true"));
                params.push(("driveId", drive_id.as_str()));
            }
            FeedCoverage::AppData => params.push(("spaces", "appDataFolder")),
            FeedCoverage::SharedWithMe => params.push(("includeItemsFromAllDrives", "true")),
            // Only used when the root is My Drive or inside its hierarchy.
            FeedCoverage::MyDrive => params.push(("restrictToMyDrive", "true")),
            FeedCoverage::Uncovered(reason) => return Err(Self::uncovered_feed_error(reason)),
        }
        let url = self.api_url(&["changes"], &params)?;
        let cfg = self.retry_policy_config(false);

        execute_with_auth_policy(
            &self.inner.transport,
            &self.inner.control_limiter,
            "changes.list",
            &cfg,
            Idempotency::Idempotent,
            || {
                let url = url.clone();
                async move {
                    let token = self.inner.auth.access_token().await?;
                    let auth_hdr = bearer_header_value(&token)?;
                    let req = self
                        .inner
                        .transport
                        .control_client()
                        .get(&url)
                        .header(http::header::AUTHORIZATION, auth_hdr);
                    Ok((req, token))
                }
            },
            |rejected_token| async move {
                let _ = self.inner.auth.force_refresh(&rejected_token).await?;
                Ok(true)
            },
            |resp| {
                if resp.status == StatusCode::UNAUTHORIZED {
                    return PolicyDecision::AuthRefresh;
                }
                if resp.status == StatusCode::GONE || resp.status == StatusCode::BAD_REQUEST {
                    return PolicyDecision::Ok(ChangesPageOutcome::TokenExpired);
                }
                if resp.status.is_success() {
                    return match serde_json::from_slice::<ChangeListResponse>(&resp.body) {
                        Ok(page) => PolicyDecision::Ok(ChangesPageOutcome::Page(page)),
                        Err(e) => PolicyDecision::Fail(Error::protocol(format!(
                            "decode changes.list JSON: {e}"
                        ))),
                    };
                }
                let err = classify_gdrive_error(
                    "changes.list",
                    resp.status,
                    &resp.headers,
                    &resp.body,
                    false,
                );
                if matches!(err.retry, RetryClass::Retryable | RetryClass::Throttled) {
                    PolicyDecision::Retry(err)
                } else {
                    PolicyDecision::Fail(err)
                }
            },
        )
        .await
    }

    /// Look up a cached directory ID for `(parent_id, seg)` in L0 (`dir_id_cache`) first,
    /// then lazily validate and check L1 (`inventory`) ONLY on L0 miss (avoiding SQLite actor
    /// IPCs on L0 hits), skipping any IDs in `stale_ids`. Promotes L1 hits into L0.
    async fn lookup_cached_dir_segment(
        &self,
        scope: &DeltaScope,
        allow_l1: bool,
        use_l1_cached: &mut Option<bool>,
        parent_id: &str,
        seg: &str,
        stale_ids: &HashSet<String>,
    ) -> Result<Option<String>> {
        if let Some(dir_id) = self.lookup_dir_cache(parent_id, seg)
            && !stale_ids.contains(&dir_id)
        {
            return Ok(Some(dir_id));
        }
        if allow_l1 {
            let use_l1 = match *use_l1_cached {
                Some(v) => v,
                None => {
                    let ready = self.ensure_l1_ready_for_point_op(scope).await?;
                    *use_l1_cached = Some(ready);
                    ready
                }
            };
            if use_l1 {
                let cached = self
                    .inner
                    .inventory
                    .find_children_by_name(scope, parent_id, seg)
                    .await?;
                if let Some(dir) = cached
                    .into_iter()
                    .find(|n| n.kind == EntryKind::Directory && !stale_ids.contains(&n.file_id))
                {
                    self.insert_dir_cache(parent_id, seg, &dir.file_id);
                    return Ok(Some(dir.file_id));
                }
            }
        }
        Ok(None)
    }

    /// Resolve or create every segment of `dir_path`, automatically healing stale cached
    /// ancestors (both in-memory `dir_id_cache` and persistent `gdrive_nodes`) on `NotFound`
    /// or trashed-parent creation.
    pub(in crate::gdrive::backend) async fn ensure_dir_chain(
        &self,
        dir_path: &RelPath,
    ) -> Result<EnsuredDir> {
        let empty = HashSet::new();
        let mut stale_ancestors = None;
        match self
            .ensure_dir_chain_once(dir_path, &empty, &mut stale_ancestors)
            .await
        {
            Ok(ensured) => Ok(ensured),
            Err(err) => {
                let Some(ancestors) = stale_ancestors else {
                    return Err(err);
                };
                self.heal_stale_dir_cache(&ancestors).await;
                let stale_ids: HashSet<String> = ancestors.into_iter().collect();
                self.ensure_dir_chain_bypassing(dir_path, &stale_ids).await
            }
        }
    }

    /// Resolve or create `dir_path` while ignoring any cached directory IDs in `stale_ids`.
    pub(in crate::gdrive::backend) async fn ensure_dir_chain_bypassing(
        &self,
        dir_path: &RelPath,
        stale_ids: &HashSet<String>,
    ) -> Result<EnsuredDir> {
        let mut ignored = None;
        self.ensure_dir_chain_once(dir_path, stale_ids, &mut ignored)
            .await
    }

    async fn ensure_dir_chain_once(
        &self,
        dir_path: &RelPath,
        stale_ids: &HashSet<String>,
        stale_on_err: &mut Option<Vec<String>>,
    ) -> Result<EnsuredDir> {
        let mut parent_id = self.inner.cfg.effective_root_id().to_string();
        if dir_path.is_root() {
            return Ok(EnsuredDir {
                id: parent_id,
                cached_ancestors: Vec::new(),
            });
        }

        let scope = self.scope();
        // Inside `l1_validation_ttl` (or when no L1 snapshot has been observed), L0 hits run
        // with zero SQLite actor IPCs; only validate upfront if a previously observed L1
        // snapshot's TTL has expired so external renames are still picked up every 60s.
        let mut use_l1_cached: Option<bool> = if self.is_observed_l1_ttl_expired() {
            Some(self.ensure_l1_ready_for_point_op(&scope).await?)
        } else {
            None
        };
        let mut prefix = String::new();
        let mut cached_ancestors: Vec<String> = Vec::new();

        for seg in dir_path.segments() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            // Every lookup, cache key and create below uses the Drive name.
            let name = segment_to_drive_name(seg)?;
            let seg: &str = &name;

            // Level 0 fast path first, then lazily-validated Level 1 on L0 miss.
            if let Some(dir_id) = self
                .lookup_cached_dir_segment(
                    &scope,
                    true,
                    &mut use_l1_cached,
                    &parent_id,
                    seg,
                    stale_ids,
                )
                .await?
            {
                cached_ancestors.push(dir_id.clone());
                parent_id = dir_id;
                continue;
            }

            // Acquire the in-process per-prefix mutex FIRST and re-check L0 BEFORE taking the
            // OS cross-process `FileScopeLocker`, so N-1 intra-process workers racing on a cold
            // folder do not serially acquire and release OS file locks just to hit L0.
            let _local_guard = self.mkdir_lock_for(&prefix).lock_owned().await;
            if let Some(dir_id) = self.lookup_dir_cache(&parent_id, seg)
                && !stale_ids.contains(&dir_id)
            {
                cached_ancestors.push(dir_id.clone());
                parent_id = dir_id;
                continue;
            }
            // `_cross_guard` is declared after `_local_guard` so Rust drops the OS lock first,
            // letting woken intra-process waiters immediately observe the OS lock as free.
            let _cross_guard = self.acquire_mkdir_cross_lock(&prefix).await?;

            // Double-check L0 + L1 after winning both locks.
            if let Some(dir_id) = self
                .lookup_cached_dir_segment(
                    &scope,
                    true,
                    &mut use_l1_cached,
                    &parent_id,
                    seg,
                    stale_ids,
                )
                .await?
            {
                cached_ancestors.push(dir_id.clone());
                parent_id = dir_id;
                continue;
            }

            // Check remote before creating (also traversing folder shortcuts).
            let existing = match self
                .find_child_in_parent(&parent_id, seg, ChildFilter::DirOrFolderShortcut)
                .await
            {
                Ok(found) => found,
                Err(err) => {
                    if err.is_not_found() && !cached_ancestors.is_empty() {
                        *stale_on_err = Some(cached_ancestors);
                    }
                    return Err(err);
                }
            };
            if let Some(existing) = existing {
                if existing.mime_type == SHORTCUT_MIME {
                    if let Some(target) = self.resolve_shortcut_target(existing).await?
                        && target.mime_type == FOLDER_MIME
                    {
                        parent_id = target.id;
                        continue;
                    }
                } else {
                    self.insert_dir_cache(&parent_id, seg, &existing.id);
                    parent_id = existing.id;
                    continue;
                }
            }

            // Create folder remotely with pre-generated ID (write-QPS paced & D5 reconciled!).
            let folder_id = self.generate_file_id().await?;
            let url = self.api_url(
                &["files"],
                &[("fields", FILE_FIELDS), ("supportsAllDrives", "true")],
            )?;

            let meta = serde_json::json!({
                "id": folder_id,
                "name": seg,
                "mimeType": FOLDER_MIME,
                "parents": [parent_id],
            });
            let created = match self
                .control_create_with_id(
                    "files.create(folder)",
                    url,
                    &meta,
                    ExpectedNode {
                        id: &folder_id,
                        op_id: None,
                        folder: true,
                    },
                    false,
                    None,
                )
                .await
            {
                Ok(dir) => dir,
                Err(err) => {
                    if err.is_not_found() && !cached_ancestors.is_empty() {
                        *stale_on_err = Some(cached_ancestors);
                    }
                    return Err(err);
                }
            };

            // Creating a folder inside an externally-trashed cached parent succeeds on Drive
            // with `trashed: true`; clean up the stray folder and heal the cached parent!
            if !self.inner.cfg.trashed_only && created.trashed && !cached_ancestors.is_empty() {
                let _ = self.delete_node_by_id(&created.id, true).await;
                *stale_on_err = Some(cached_ancestors);
                return Err(Error::not_found(format!(
                    "gdrive cached parent folder `{parent_id}` is trashed"
                )));
            }

            self.insert_dir_cache(&parent_id, seg, &created.id);
            // Write newly created folder through to L1 when a change_token is active so a
            // mid-transfer `l1_validation_ttl` (60s) catch-up recognizes it as already known
            // instead of evicting it from L0 and re-crawling its subtree over HTTP.
            self.cache_node(&created, Some(&parent_id)).await;
            parent_id = created.id;
        }

        Ok(EnsuredDir {
            id: parent_id,
            cached_ancestors,
        })
    }

    /// Resolve a [`BackendPath`] using its raw (possibly NFD) segments first, falling
    /// back to NFC segments only when `raw_path` differs and did not match.
    pub(super) async fn resolve_backend_path(
        &self,
        path: &BackendPath,
        resolve_terminal_target: bool,
    ) -> Result<Option<ResolvedDriveNode>> {
        let raw = path.raw_path();
        if raw != path.nfc_path.as_str() {
            let raw_segs: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
            if raw_segs.is_empty() {
                return self
                    .resolve_rel_path_raw(&path.nfc_path, resolve_terminal_target)
                    .await;
            }
            let root_id = self.inner.cfg.effective_root_id().to_string();
            if let Some(found) = self
                .resolve_rel_path_from_id(&root_id, &raw_segs, resolve_terminal_target)
                .await?
            {
                return Ok(Some(found));
            }
        }
        self.resolve_rel_path_raw(&path.nfc_path, resolve_terminal_target)
            .await
    }

    /// Resolve a `RelPath` to its [`ResolvedDriveNode`], separating the node's own
    /// `id` from any shortcut `targetId` so callers choose whether to act on the
    /// shortcut itself (`delete`, `rename`) or its target (`open_read`, `stat`, `copy`).
    pub(super) async fn resolve_rel_path_raw(
        &self,
        rel: &RelPath,
        resolve_terminal_target: bool,
    ) -> Result<Option<ResolvedDriveNode>> {
        self.resolve_rel_path_raw_opts(rel, resolve_terminal_target, true)
            .await
    }

    pub(super) async fn resolve_rel_path_raw_opts(
        &self,
        rel: &RelPath,
        resolve_terminal_target: bool,
        allow_l1: bool,
    ) -> Result<Option<ResolvedDriveNode>> {
        let root_id = self.inner.cfg.effective_root_id().to_string();
        if rel.is_root() {
            return Ok(Some(ResolvedDriveNode {
                node: DriveFile {
                    id: root_id,
                    name: String::new(),
                    mime_type: FOLDER_MIME.to_string(),
                    size: None,
                    modified_time: None,
                    md5_checksum: None,
                    sha1_checksum: None,
                    sha256_checksum: None,
                    parents: vec![],
                    trashed: false,
                    shared_with_me_time: None,
                    shortcut_details: None,
                    app_properties: HashMap::new(),
                },
                target: None,
            }));
        }

        let segments: Vec<&str> = rel.segments().collect();
        self.resolve_rel_path_from_id_opts(&root_id, &segments, resolve_terminal_target, allow_l1)
            .await
    }

    pub(super) async fn resolve_rel_path_from_id(
        &self,
        start_id: &str,
        segments: &[&str],
        resolve_terminal_target: bool,
    ) -> Result<Option<ResolvedDriveNode>> {
        self.resolve_rel_path_from_id_opts(start_id, segments, resolve_terminal_target, true)
            .await
    }

    async fn resolve_rel_path_from_id_opts(
        &self,
        start_id: &str,
        segments: &[&str],
        resolve_terminal_target: bool,
        allow_l1: bool,
    ) -> Result<Option<ResolvedDriveNode>> {
        // Path segments are encoded Drive names (see `gdrive::names`); a segment that is
        // not a valid encoding names nothing on Drive.
        let mut names: Vec<std::borrow::Cow<'_, str>> = Vec::with_capacity(segments.len());
        for seg in segments {
            match segment_to_drive_name(seg) {
                Ok(name) => names.push(name),
                Err(_) => return Ok(None),
            }
        }
        let names: Vec<&str> = names.iter().map(|n| n.as_ref()).collect();
        let segments: &[&str] = &names;
        if segments.is_empty() {
            return match self.get_file_by_id(start_id).await? {
                Some(f) => Ok(Some(ResolvedDriveNode {
                    node: f,
                    target: None,
                })),
                None => Ok(None),
            };
        }

        let mut first_trace = AncestorTrace::default();
        let first_res = self
            .resolve_rel_path_once(
                start_id,
                segments,
                resolve_terminal_target,
                true,
                allow_l1,
                &mut first_trace,
            )
            .await;
        let cached_ancestors = first_trace.cached;
        let needs_fresh_retry = !cached_ancestors.is_empty()
            && match &first_res {
                Ok(None) => true,
                Err(e) => e.is_not_found(),
                Ok(Some(_)) => false,
            };
        if !needs_fresh_retry {
            return first_res;
        }

        // Retry bypassing both L0 and L1 caches, then heal only ancestors that actually
        // vanished or changed ID remotely (avoiding false eviction on missing leaf files).
        let mut fresh_trace = AncestorTrace::default();
        let fresh_res = self
            .resolve_rel_path_once(
                start_id,
                segments,
                resolve_terminal_target,
                false,
                false,
                &mut fresh_trace,
            )
            .await;
        let live_ancestors = fresh_trace.live;
        let fresh_authoritative = match &fresh_res {
            Ok(_) => true,
            Err(e) => e.is_not_found(),
        };
        if fresh_authoritative {
            let stale_ids: Vec<String> = cached_ancestors
                .iter()
                .filter(|(idx, old_id)| {
                    !live_ancestors
                        .iter()
                        .any(|(live_idx, _, _, live_id)| live_idx == idx && live_id == old_id)
                })
                .map(|(_, old_id)| old_id.clone())
                .collect();
            if !stale_ids.is_empty() {
                self.heal_stale_dir_cache(&stale_ids).await;
                for (_, parent_id, seg, live_id) in &live_ancestors {
                    self.insert_dir_cache(parent_id, seg, live_id);
                }
                if let Ok(Some(ref resolved)) = fresh_res
                    && resolved.target.is_none()
                    && resolved.node.mime_type == FOLDER_MIME
                    && let Some(last_seg) = segments.last()
                {
                    let leaf_parent = live_ancestors
                        .last()
                        .map_or(start_id, |(_, _, _, id)| id.as_str());
                    self.insert_dir_cache(leaf_parent, last_seg, &resolved.node.id);
                }
            }
        }
        fresh_res
    }

    async fn resolve_rel_path_once(
        &self,
        start_id: &str,
        segments: &[&str],
        resolve_terminal_target: bool,
        use_cache: bool,
        allow_l1: bool,
        trace: &mut AncestorTrace,
    ) -> Result<Option<ResolvedDriveNode>> {
        let scope = self.scope();
        let mut use_l1_cached: Option<bool> =
            if use_cache && allow_l1 && segments.len() > 1 && self.is_observed_l1_ttl_expired() {
                Some(self.ensure_l1_ready_for_point_op(&scope).await?)
            } else {
                None
            };
        let empty_stale = HashSet::new();
        let mut parent_id = start_id.to_string();
        let mut visited = HashSet::new();
        visited.insert(parent_id.clone());

        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            if !is_last
                && use_cache
                && let Ok(Some(cached_id)) = self
                    .lookup_cached_dir_segment(
                        &scope,
                        allow_l1,
                        &mut use_l1_cached,
                        &parent_id,
                        seg,
                        &empty_stale,
                    )
                    .await
            {
                if !visited.insert(cached_id.clone()) {
                    warn!(dir_id = %cached_id, seg = %seg, "directory shortcut cycle detected");
                    return Ok(None);
                }
                trace.cached.push((idx, cached_id.clone()));
                parent_id = cached_id;
                continue;
            }

            let filter = if !is_last {
                ChildFilter::DirOrFolderShortcut
            } else {
                ChildFilter::Any
            };
            let Some(found) = self.find_child_in_parent(&parent_id, seg, filter).await? else {
                return Ok(None);
            };

            if is_last {
                if found.mime_type == SHORTCUT_MIME {
                    if let Some(sd) = &found.shortcut_details {
                        self.record_shortcut_target(&found.id, &sd.target_id, &sd.target_mime_type);
                    }
                    if !resolve_terminal_target {
                        return Ok(Some(ResolvedDriveNode {
                            node: found,
                            target: None,
                        }));
                    }
                    let Some(target) = self.resolve_shortcut_target(found.clone()).await? else {
                        return Ok(None);
                    };
                    if visited.contains(&target.id) {
                        warn!(target_id = %target.id, seg = %seg, "shortcut loop detected during stat");
                        return Ok(None);
                    }
                    return Ok(Some(ResolvedDriveNode {
                        node: found,
                        target: Some(target),
                    }));
                }
                if found.mime_type == FOLDER_MIME {
                    self.insert_dir_cache(&parent_id, seg, &found.id);
                } else if !is_exportable_workspace_doc(&found.mime_type)
                    && found.mime_type != EXPORT_MIME
                {
                    self.record_regular_file(&found.id);
                }
                return Ok(Some(ResolvedDriveNode {
                    node: found,
                    target: None,
                }));
            }

            let next_dir_id = if found.mime_type == SHORTCUT_MIME {
                let Some(target) = self.resolve_shortcut_target(found).await? else {
                    return Ok(None);
                };
                if target.mime_type != FOLDER_MIME {
                    return Ok(None);
                }
                target.id
            } else if found.mime_type == FOLDER_MIME {
                self.insert_dir_cache(&parent_id, seg, &found.id);
                trace
                    .live
                    .push((idx, parent_id.clone(), (*seg).to_string(), found.id.clone()));
                found.id
            } else {
                return Ok(None);
            };

            if !visited.insert(next_dir_id.clone()) {
                warn!(dir_id = %next_dir_id, seg = %seg, "directory shortcut cycle detected");
                return Ok(None);
            }
            parent_id = next_dir_id;
        }

        Ok(None)
    }

    pub(super) async fn upload_destination(
        &self,
        init: &UploadInit,
        parent_id: &str,
        file_name: &str,
    ) -> Result<UploadDestination> {
        if let Some(existing) = &init.existing_node_id {
            if matches!(init.precondition, DstPrecondition::Absent)
                && init.pregenerated_id.as_ref() != init.existing_node_id.as_ref()
            {
                return Err(Error::already_exists(format!(
                    "gdrive destination `{}` already exists",
                    init.dst_path
                )));
            }

            let target = self.lookup_shortcut_target(&existing.0);
            if target
                .as_ref()
                .is_some_and(|(_, mime)| mime == EXPORT_MIME || is_exportable_workspace_doc(mime))
            {
                return Err(Error::conflict("Drive export shortcut is read-only"));
            }
            let known_shortcut = target.is_some();
            let mut is_shortcut = known_shortcut;
            if known_shortcut || !self.is_known_regular_file(&existing.0) {
                let scope = self.scope();
                let cached_rec =
                    if !known_shortcut && self.ensure_l1_ready_for_point_op(&scope).await? {
                        self.inner
                            .inventory
                            .get_node(&scope, &existing.0)
                            .await
                            .ok()
                            .flatten()
                    } else {
                        None
                    };
                // What is cached about a shortcut may not say that it leads to a native
                // document. Recheck the shortcut itself before creating a replacement.
                let cached_shortcut = known_shortcut
                    || cached_rec
                        .as_ref()
                        .is_some_and(|r| r.kind == EntryKind::Symlink);
                if let Some(rec) = cached_rec
                    && !cached_shortcut
                {
                    if is_export_node(&rec) {
                        return Err(Error::conflict("Drive export is read-only"));
                    }
                    if rec.kind == EntryKind::File {
                        self.record_regular_file(&existing.0);
                    }
                } else if let Some(f) = self.get_file_by_id(&existing.0).await? {
                    if cached_shortcut
                        && (f.trashed
                            || f.mime_type != SHORTCUT_MIME
                            || f.shortcut_details.is_none())
                    {
                        return Err(Error::conflict("Drive shortcut changed before replacement"));
                    }
                    self.protect_export_shortcut(&f).await?;
                    is_shortcut = f.mime_type == SHORTCUT_MIME;
                    if !is_shortcut
                        && f.mime_type != FOLDER_MIME
                        && !is_exportable_workspace_doc(&f.mime_type)
                    {
                        self.record_regular_file(&existing.0);
                    }
                } else if cached_shortcut {
                    return Err(Error::conflict(
                        "Drive shortcut disappeared before replacement",
                    ));
                }
            }
            return Ok(if is_shortcut {
                UploadDestination::ReplaceShortcut(existing.0.clone())
            } else {
                UploadDestination::Update(existing.0.clone())
            });
        }

        let (regular_files, shortcuts) = self
            .find_non_folder_children_in_parent(parent_id, file_name)
            .await?;
        for f in regular_files.iter().chain(&shortcuts) {
            self.protect_export_shortcut(f).await?;
        }
        if matches!(init.precondition, DstPrecondition::Absent) {
            let has_conflict = !shortcuts.is_empty()
                || regular_files
                    .iter()
                    .any(|f| init.pregenerated_id.as_ref().is_none_or(|p| p.0 != f.id));
            if has_conflict {
                return Err(Error::already_exists(format!(
                    "gdrive destination `{}` already exists",
                    init.dst_path
                )));
            }
            return Ok(UploadDestination::Create);
        }
        if regular_files.len() + shortcuts.len() > 1 {
            return Err(Error::conflict(format!(
                "multiple Google Drive items named `{file_name}` match the upload destination"
            )));
        }
        Ok(if let Some(sc) = shortcuts.into_iter().next() {
            UploadDestination::ReplaceShortcut(sc.id)
        } else if let Some(file) = regular_files.into_iter().next() {
            UploadDestination::Update(file.id)
        } else {
            UploadDestination::Create
        })
    }

    pub(super) async fn stat_impl(&self, path: &BackendPath) -> Result<Option<Entry>> {
        if let Some(nid) = &path.node_id {
            let ProbeFileOutcome::Found(f) =
                self.get_file_by_id_tolerating_403(nid.as_str()).await?
            else {
                return Ok(None);
            };
            let f = *f;
            if (!self.inner.cfg.trashed_only && f.trashed)
                || is_exportable_workspace_doc(&f.mime_type)
            {
                return Ok(None);
            }
            if f.mime_type == SHORTCUT_MIME {
                let Some(target) = self.resolve_shortcut_target(f.clone()).await? else {
                    return Ok(None);
                };
                let node = ResolvedDriveNode {
                    node: f,
                    target: Some(target),
                };
                let entry = node.into_entry(self, path.raw_path(), path.nfc_path.clone());
                return self.measure_entry(entry).await.map(Some);
            }
            let entry = self.drive_file_to_entry(&f, path.raw_path(), path.nfc_path.clone());
            return self.measure_entry(entry).await.map(Some);
        }

        let Some(resolved) = self.resolve_backend_path(path, true).await? else {
            return Ok(None);
        };
        let entry = resolved.into_entry(self, path.raw_path(), path.nfc_path.clone());
        self.measure_entry(entry).await.map(Some)
    }

    pub(super) async fn mkdir_impl(&self, path: &RelPath) -> Result<()> {
        let _ = self.ensure_dir_chain(path).await?;
        Ok(())
    }

    pub(super) async fn delete_node_by_id(&self, file_id: &str, is_folder: bool) -> Result<()> {
        let url = self.api_url(&["files", file_id], &[("supportsAllDrives", "true")])?;

        if self.inner.cfg.use_trash_on_delete {
            let body = serde_json::json!({ "trashed": true });
            let _ = self
                .control_request("files.trash", Method::PATCH, url, Some(&body), true, true)
                .await?;
        } else {
            let _ = self
                .control_request("files.delete", Method::DELETE, url, None, true, true)
                .await?;
        }

        // Evict deleted file/folder subtree from in-memory caches & active delta inventory.
        self.invalidate_dir_cache_for_id(file_id);
        let scope = self.scope();
        if self.inner.cfg.effective_use_changes_feed()
            && self
                .inner
                .inventory
                .get_change_token(&scope)
                .await
                .ok()
                .flatten()
                .is_some()
        {
            let batch = if is_folder {
                DeltaChangeBatch {
                    evict_subtree_root_ids: vec![file_id.to_string()],
                    updated_at: self.inner.clock.now_unix_secs(),
                    ..Default::default()
                }
            } else {
                DeltaChangeBatch {
                    remove_file_ids: vec![file_id.to_string()],
                    updated_at: self.inner.clock.now_unix_secs(),
                    ..Default::default()
                }
            };
            let _ = self.inner.inventory.apply_change_batch(&scope, batch).await;
        }
        Ok(())
    }

    /// Delete one file, shortcut or empty folder.
    ///
    /// Drive's folder trash and delete are recursive, so a folder is only removed after
    /// [`Self::ensure_folder_has_no_children`] found no child at all, including the ones
    /// listings hide (native documents that are not listed, broken shortcuts, names that
    /// cannot be represented). Items already in the trash do not count as children. A
    /// child created between the check and the delete is still removed with the folder;
    /// Drive offers no conditional folder delete.
    pub(super) async fn delete_impl(&self, path: &BackendPath) -> Result<()> {
        if path.nfc_path.is_root() && path.node_id.is_none() {
            return Err(Error::invalid_path(
                "refusing to delete the Google Drive remote root folder",
            ));
        }
        let target = if let Some(nid) = &path.node_id {
            self.get_file_by_id(nid.as_str()).await?
        } else {
            self.resolve_backend_path(path, false)
                .await?
                .map(|r| r.node)
        };
        let Some(file) = target else {
            // Idempotent delete (`delete_not_found_idempotent`).
            return Ok(());
        };

        self.protect_export_shortcut(&file).await?;
        let is_folder = file.mime_type == FOLDER_MIME;
        if is_folder {
            if file.id == self.inner.cfg.effective_root_id() {
                return Err(Error::invalid_path(
                    "refusing to delete the Google Drive remote root folder",
                ));
            }
            self.ensure_folder_has_no_children(&file.id, path).await?;
        }
        self.delete_node_by_id(&file.id, is_folder).await
    }

    /// Fail with [`rship_core::ErrorKind::DirectoryNotEmpty`] if the folder `folder_id` has
    /// any child in the current view (not trashed, or any trashed state under
    /// `trashed_only`). The query carries no MIME-type, name or shortcut filter, so it
    /// also sees the children listings hide.
    pub(super) async fn ensure_folder_has_no_children(
        &self,
        folder_id: &str,
        path: &BackendPath,
    ) -> Result<()> {
        let q = if self.inner.cfg.trashed_only {
            format!("'{}' in parents", escape_query_literal(folder_id))
        } else {
            format!(
                "'{}' in parents and trashed = false",
                escape_query_literal(folder_id)
            )
        };
        let mut page_token: Option<String> = None;
        loop {
            let url = self.build_children_probe_url(&q, page_token.as_deref())?;
            let (_, _, body) = self
                .control_request("files.list(children)", Method::GET, url, None, false, false)
                .await?;
            let page: ChildProbeResponse = serde_json::from_slice(&body)
                .map_err(|e| Error::protocol(format!("decode files.list(children) JSON: {e}")))?;
            if let Some(child) = page.files.first() {
                return Err(Error::directory_not_empty(format!(
                    "gdrive folder `{}` is not empty (contains `{}`); refusing a recursive delete",
                    path.nfc_path, child.name
                )));
            }
            if page.incomplete_search {
                return Err(Error::protocol(format!(
                    "Google Drive returned incompleteSearch=true while checking that folder `{}` is empty; refusing to delete it",
                    path.nfc_path
                )));
            }
            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(tok) => page_token = Some(tok),
                None => return Ok(()),
            }
        }
    }

    fn build_children_probe_url(&self, q: &str, page_token: Option<&str>) -> Result<String> {
        let mut params: Vec<(&str, &str)> = vec![
            ("q", q),
            ("fields", "nextPageToken,incompleteSearch,files(id,name)"),
            ("pageSize", "10"),
            ("supportsAllDrives", "true"),
        ];
        if self.inner.cfg.is_app_data_folder() {
            params.push(("spaces", "appDataFolder"));
        } else {
            params.push(("includeItemsFromAllDrives", "true"));
        }
        if let Some(drive_id) = &self.inner.cfg.shared_drive_id {
            params.push(("corpora", "drive"));
            params.push(("driveId", drive_id.as_str()));
        }
        if let Some(pt) = page_token {
            params.push(("pageToken", pt));
        }
        self.api_url(&["files"], &params)
    }

    /// Fail with `NotFound` (or `PermissionDenied`) when the configured root folder or
    /// Shared Drive does not exist, is not a folder, or is in the trash. My Drive
    /// (`root`), `appDataFolder` and the virtual `shared_with_me` root always exist and
    /// cost no request. Checked once per backend instance.
    pub(super) async fn ensure_root_exists(&self) -> Result<()> {
        let cfg = &self.inner.cfg;
        let root_id = cfg.effective_root_id();
        if cfg.shared_with_me || matches!(root_id, "root" | "appDataFolder") {
            return Ok(());
        }
        if self.inner.root_verified.get().is_some() {
            return Ok(());
        }
        match self.get_file_by_id_tolerating_403(root_id).await? {
            ProbeFileOutcome::Found(f) => {
                if f.mime_type != FOLDER_MIME {
                    return Err(Error::not_found(format!(
                        "gdrive remote root `{root_id}` is not a folder"
                    )));
                }
                if f.trashed && !cfg.trashed_only {
                    return Err(Error::not_found(format!(
                        "gdrive remote root folder `{root_id}` is in the trash"
                    )));
                }
                let _ = self.inner.root_verified.set(());
                Ok(())
            }
            ProbeFileOutcome::NotFound => Err(Error::not_found(format!(
                "gdrive remote root folder `{root_id}` does not exist"
            ))),
            ProbeFileOutcome::Forbidden => Err(Error::permission_denied(format!(
                "gdrive remote root folder `{root_id}` is not accessible"
            ))),
        }
    }

    pub(super) async fn compute_hash_impl(
        &self,
        path: &BackendPath,
        kind: HashKind,
    ) -> Result<Option<Checksum>> {
        if !matches!(kind, HashKind::Md5 | HashKind::Sha1 | HashKind::Sha256) {
            return Ok(None);
        }
        let target_file = if let Some(nid) = &path.node_id {
            let ProbeFileOutcome::Found(f) =
                self.get_file_by_id_tolerating_403(nid.as_str()).await?
            else {
                return Ok(None);
            };
            let f = *f;
            if (!self.inner.cfg.trashed_only && f.trashed)
                || is_exportable_workspace_doc(&f.mime_type)
            {
                return Ok(None);
            }
            if f.mime_type == SHORTCUT_MIME {
                let Some(t) = self.resolve_shortcut_target(f).await? else {
                    return Ok(None);
                };
                t
            } else {
                f
            }
        } else {
            let Some(resolved) = self.resolve_backend_path(path, true).await? else {
                return Ok(None);
            };
            resolved.target.unwrap_or(resolved.node)
        };

        if target_file.mime_type == FOLDER_MIME {
            return Ok(None);
        }
        if target_file.mime_type == EXPORT_MIME {
            let entry =
                self.drive_file_to_entry(&target_file, path.raw_path(), path.nfc_path.clone());
            let measured = self.measure_entry(entry).await?;
            return Ok(measured.checksum.filter(|c| c.kind == kind));
        }
        Ok(target_file.checksum_for(kind))
    }
}
