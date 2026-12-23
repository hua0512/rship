//! Azure Blob metadata, `ListBlobs` streaming/ordered listing, directory markers,
//! deletion, server-side `CopyBlob` polling, and rename operations.

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use rship_core::backend::{BackendPath, EntryStream, OrderedListPage, StorageBackend, UploadInit};
use rship_core::path::RelPath;
use rship_core::state::DstPrecondition;
use rship_core::types::{Checksum, Entry, EntryKind, HashKind};
use rship_core::{Error, ErrorKind, Result};
use std::collections::HashSet;
use std::time::Duration;
use tokio::sync::mpsc;

use crate::azureblob::auth::{AzureAuth, sas_is_resource_scoped};
use crate::azureblob::config::{
    append_rfc3986_query, azure_encode_blob_path, azure_encode_segment,
};
use crate::azureblob::xml::{ListedBlob, normalize_azure_etag};
use crate::common::objstore::SkippedListingKeys;

use super::{
    AzureBlobBackend, HDR_META_MTIME, HDR_META_MTIME_LEGACY, HDR_META_OP_ID, META_KEY_MTIME,
    META_KEY_MTIME_LEGACY, decode_md5_b64, format_azure_mtime, insert_write_precondition_header,
    is_hns_directory, parse_azure_mtime_ns,
};

fn copy_header<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::protocol(format!("Azure CopyBlob missing {name}")))
}

/// Put Block List header that stores each HTTP property of a blob. Properties the commit does
/// not carry are cleared, so a block copy sends all of them.
/// <https://learn.microsoft.com/rest/api/storageservices/put-block-list>
const BLOB_PROPERTY_HEADERS: [(&str, &str); 6] = [
    ("content-type", "x-ms-blob-content-type"),
    ("content-encoding", "x-ms-blob-content-encoding"),
    ("content-language", "x-ms-blob-content-language"),
    ("cache-control", "x-ms-blob-cache-control"),
    ("content-disposition", "x-ms-blob-content-disposition"),
    ("content-md5", "x-ms-blob-content-md5"),
];

/// Add the user metadata of a copy source to `headers`, which already hold the metadata rship
/// writes itself. A request that carries any metadata replaces all of the source's.
fn keep_user_metadata(source: &HeaderMap, headers: &mut HeaderMap) {
    for (name, value) in source {
        if name.as_str().starts_with("x-ms-meta-")
            && name != HDR_META_MTIME_LEGACY
            && !headers.contains_key(name)
        {
            headers.insert(name.clone(), value.clone());
        }
    }
}

fn copy_pending(headers: &HeaderMap) -> Result<bool> {
    let status = copy_header(headers, "x-ms-copy-status")?;
    if status.eq_ignore_ascii_case("pending") {
        return Ok(true);
    }
    if status.eq_ignore_ascii_case("success") {
        return Ok(false);
    }
    let detail = headers
        .get("x-ms-copy-status-description")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    Err(Error::protocol(format!(
        "Azure CopyBlob ended in status {status}: {detail}"
    )))
}

fn delete_blob_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        HeaderName::from_static("x-ms-delete-snapshots"),
        HeaderValue::from_static("include"),
    );
    h
}

/// Entry for a listed `BlobPrefix`. A name that cannot be represented as a path (`..`
/// segment, NUL) is counted in `skipped` and reported once per listing.
fn prefix_to_entry(rel_raw: &str, skipped: &SkippedListingKeys) -> Option<Entry> {
    let trimmed = rel_raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let decoded = crate::common::wire::Wire::Azure.decode(trimmed);
    let trimmed = decoded.as_str();
    let nfc_path = match RelPath::parse(trimmed) {
        Ok(p) => p,
        Err(e) => {
            skipped.record(rel_raw, &e);
            return None;
        }
    };
    Some(Entry {
        node_id: None,
        parent_id: None,
        raw_path: rship_core::types::raw_path_override(&nfc_path, trimmed),
        nfc_path,
        kind: EntryKind::Directory,
        size: 0,
        mtime_ns: 0,
        ctime_ns: None,
        etag: None,
        checksum: None,
    })
}

/// Entry for a listed blob. A name that cannot be represented as a path (`..` segment,
/// NUL) is counted in `skipped` and reported once per listing.
fn listed_blob_to_entry(
    rel_raw: &str,
    blob: &ListedBlob,
    skipped: &SkippedListingKeys,
) -> Option<Entry> {
    let is_dir = blob.is_directory();
    let trimmed = if is_dir {
        rel_raw.trim_end_matches('/')
    } else {
        rel_raw
    };
    if trimmed.is_empty() {
        return None;
    }
    let decoded = crate::common::wire::Wire::Azure.decode(trimmed);
    let trimmed = decoded.as_str();
    let nfc_path = match RelPath::parse(trimmed) {
        Ok(p) => p,
        Err(e) => {
            skipped.record(rel_raw, &e);
            return None;
        }
    };
    let mtime_ns = parse_azure_mtime_ns(
        blob.metadata.get(META_KEY_MTIME).map(String::as_str),
        blob.metadata.get(META_KEY_MTIME_LEGACY).map(String::as_str),
        blob.last_modified.as_deref(),
    );
    let checksum = if is_dir {
        None
    } else {
        blob.content_md5_b64.as_deref().and_then(decode_md5_b64)
    };
    Some(Entry {
        node_id: None,
        parent_id: None,
        raw_path: rship_core::types::raw_path_override(&nfc_path, trimmed),
        nfc_path,
        kind: if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
        size: if is_dir { 0 } else { blob.size },
        mtime_ns,
        ctime_ns: None,
        etag: blob.etag.clone(),
        checksum,
    })
}

impl AzureBlobBackend {
    fn list_prefix_for(&self, prefix: &RelPath) -> String {
        if prefix.is_root() {
            self.inner.cfg.normalized_prefix()
        } else {
            self.inner.cfg.dir_marker_key(prefix.as_str())
        }
    }

    fn list_blobs_url(
        &self,
        list_prefix: &str,
        delimiter: Option<&str>,
        marker: Option<&str>,
        max_results: Option<u32>,
    ) -> String {
        let max_str = max_results.map(|m| m.clamp(1, 5000).to_string());
        let mut params: Vec<(&str, &str)> = vec![
            ("restype", "container"),
            ("comp", "list"),
            ("include", "metadata"),
        ];
        if let Some(ref m) = max_str {
            params.push(("maxresults", m.as_str()));
        }
        if !list_prefix.is_empty() {
            params.push(("prefix", list_prefix));
        }
        if let Some(d) = delimiter {
            params.push(("delimiter", d));
        }
        if let Some(m) = marker {
            params.push(("marker", m));
        }
        append_rfc3986_query(&self.inner.cfg.container_url(), &params)
    }

    pub(super) async fn stat_impl(&self, path: &BackendPath) -> Result<Option<Entry>> {
        if path.nfc_path.is_root() {
            return Ok(Some(Entry {
                node_id: None,
                parent_id: None,
                raw_path: None,
                nfc_path: RelPath::root(),
                kind: EntryKind::Directory,
                size: 0,
                mtime_ns: 0,
                ctime_ns: None,
                etag: None,
                checksum: None,
            }));
        }
        let raw_rel = path.raw_path();
        let full_key = self.inner.cfg.full_key(raw_rel);
        if let Some(headers) = self.head_blob(&full_key).await? {
            return Ok(Some(self.headers_to_entry(raw_rel, &headers)?));
        }

        let dir_prefix = self.inner.cfg.dir_marker_key(raw_rel);
        if self.has_prefix(&dir_prefix).await? {
            return Ok(Some(Entry {
                node_id: None,
                parent_id: None,
                raw_path: path.raw_path.clone(),
                nfc_path: path.nfc_path.clone(),
                kind: EntryKind::Directory,
                size: 0,
                mtime_ns: 0,
                ctime_ns: None,
                etag: None,
                checksum: None,
            }));
        }
        Ok(None)
    }

    pub(super) async fn list_stream_impl(
        &self,
        prefix: &RelPath,
        recursive: bool,
    ) -> Result<EntryStream> {
        let list_prefix = self.list_prefix_for(prefix);
        let delimiter = (!recursive).then_some("/");
        // The first page is fetched before the stream is handed out, so a missing
        // container (or any first-page failure) is an error from the call itself.
        let first = self
            .list_blobs_page(&self.list_blobs_url(&list_prefix, delimiter, None, None))
            .await?;
        let this = self.clone();
        let (tx, rx) = mpsc::channel::<Result<Entry>>(256);

        tokio::spawn(async move {
            let skipped = SkippedListingKeys::default();
            let mut seen_dirs: HashSet<RelPath> = HashSet::new();
            let mut page = first;
            let mut last_marker: Option<String> = None;
            loop {
                let next_marker = page.next_marker.take().filter(|m| !m.is_empty());
                for pfx in page.prefixes {
                    if !list_prefix.is_empty() && pfx == list_prefix {
                        continue;
                    }
                    if let Some(rel_raw) = this.inner.cfg.strip_prefix(&pfx)
                        && let Some(entry) = prefix_to_entry(rel_raw, &skipped)
                    {
                        if !recursive && !seen_dirs.insert(entry.nfc_path.clone()) {
                            continue;
                        }
                        if tx.send(Ok(entry)).await.is_err() {
                            return;
                        }
                    }
                }

                for blob in page.blobs {
                    if !list_prefix.is_empty()
                        && (blob.name == list_prefix
                            || (blob.is_directory()
                                && blob.name.trim_end_matches('/')
                                    == list_prefix.trim_end_matches('/')))
                    {
                        continue;
                    }
                    let Some(rel_raw) = this.inner.cfg.strip_prefix(&blob.name) else {
                        continue;
                    };
                    if rel_raw.is_empty() {
                        continue;
                    }
                    let Some(entry) = listed_blob_to_entry(rel_raw, &blob, &skipped) else {
                        continue;
                    };
                    if !recursive
                        && entry.kind == EntryKind::Directory
                        && !seen_dirs.insert(entry.nfc_path.clone())
                    {
                        continue;
                    }
                    if tx.send(Ok(entry)).await.is_err() {
                        return;
                    }
                }

                let Some(marker) = next_marker else {
                    break;
                };
                if last_marker.as_deref() == Some(marker.as_str()) {
                    let _ = tx
                        .send(Err(Error::protocol(format!(
                            "Azure ListBlobs returned the same NextMarker `{marker}` twice"
                        ))))
                        .await;
                    return;
                }
                let url = this.list_blobs_url(&list_prefix, delimiter, Some(&marker), None);
                last_marker = Some(marker);
                // A later page that fails (including a 404 because the container was
                // deleted mid-listing) is an error item, never a silently complete tree.
                page = match this.list_blobs_page(&url).await {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = tx.send(Err(e)).await;
                        return;
                    }
                };
            }
            skipped.report("azureblob", &list_prefix);
        });

        Ok(crate::common::http::rx_to_entry_stream(rx))
    }

    pub(super) async fn list_ordered_page_impl(
        &self,
        prefix: &RelPath,
        start_after: Option<&str>,
        continuation: Option<&str>,
        max_keys: u32,
    ) -> Result<OrderedListPage> {
        if start_after.is_some() {
            return Err(Error::unsupported(
                "Azure Blob ListBlobs does not support arbitrary start_after keys",
            ));
        }
        let list_prefix = self.list_prefix_for(prefix);
        let mut cursor = continuation.map(str::to_string);
        let skipped = SkippedListingKeys::default();
        loop {
            let url = self.list_blobs_url(&list_prefix, None, cursor.as_deref(), Some(max_keys));
            // A missing container is `NotFound`, never an empty complete listing.
            let page = self.list_blobs_page(&url).await?;
            let mut entries = Vec::with_capacity(page.blobs.len());
            let mut last_wire_key = None;
            let mut seen_dirs: HashSet<RelPath> = HashSet::new();
            for blob in page.blobs {
                if !list_prefix.is_empty()
                    && (blob.name == list_prefix
                        || (blob.is_directory()
                            && blob.name.trim_end_matches('/')
                                == list_prefix.trim_end_matches('/')))
                {
                    continue;
                }
                let rel_raw = if list_prefix.is_empty() {
                    blob.name.as_str()
                } else {
                    let Some(rest) = blob.name.strip_prefix(&list_prefix) else {
                        continue;
                    };
                    rest
                };
                if rel_raw.is_empty() {
                    continue;
                }
                last_wire_key = Some(rel_raw.to_string());
                let Some(entry) = listed_blob_to_entry(rel_raw, &blob, &skipped) else {
                    continue;
                };
                if entry.kind == EntryKind::Directory && !seen_dirs.insert(entry.nfc_path.clone()) {
                    continue;
                }
                entries.push(entry);
            }
            let next_cursor = page.next_marker.filter(|m| !m.is_empty());
            if next_cursor.is_some() && next_cursor == cursor {
                return Err(Error::protocol(format!(
                    "Azure ListBlobs returned the same NextMarker `{}` twice",
                    next_cursor.unwrap_or_default()
                )));
            }
            if !entries.is_empty() || next_cursor.is_none() {
                skipped.report("azureblob", &list_prefix);
                return Ok(OrderedListPage {
                    entries,
                    is_truncated: next_cursor.is_some(),
                    next_cursor,
                    last_wire_key,
                    supports_start_after: false,
                });
            }
            cursor = next_cursor;
        }
    }

    pub(super) async fn mkdir_impl(&self, path: &RelPath) -> Result<()> {
        if path.is_root() {
            return Ok(());
        }
        let marker_key = self.inner.cfg.dir_marker_key(path.as_str());
        let url = self.inner.cfg.blob_url(&marker_key);
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-ms-blob-type"),
            HeaderValue::from_static("BlockBlob"),
        );
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-directory"),
        );
        headers.insert(http::header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        let result = self
            .control_request(
                "Azure mkdir marker",
                Method::PUT,
                &url,
                headers,
                Some(Bytes::new()),
                false,
            )
            .await;
        match result {
            Err(e) if matches!(e.kind, ErrorKind::Conflict | ErrorKind::PreconditionFailed) => {
                if self.head_blob(&marker_key).await?.is_some_and(|headers| {
                    headers
                        .get(http::header::CONTENT_LENGTH)
                        .is_some_and(|value| value == "0")
                }) {
                    Ok(())
                } else {
                    Err(e)
                }
            }
            other => other.map(|_| ()),
        }
    }

    /// Delete one blob; `Ok(false)` when it did not exist.
    async fn delete_blob_key(&self, context: &str, key: &str, etag: Option<&str>) -> Result<bool> {
        let url = self.inner.cfg.blob_url(key);
        let mut headers = delete_blob_headers();
        if let Some(etag) = etag {
            headers.insert(
                http::header::IF_MATCH,
                HeaderValue::from_str(etag)
                    .map_err(|e| Error::protocol(format!("Azure If-Match header: {e}")))?,
            );
        }
        let (status, _, _) = self
            .control_request(context, Method::DELETE, &url, headers, None, true)
            .await?;
        Ok(status != StatusCode::NOT_FOUND)
    }

    /// Remove the directory `raw_rel`, refusing with `DirectoryNotEmpty` while any blob other
    /// than its marker remains under the directory prefix. Directory delete is never
    /// recursive; blobs whose names cannot be listed as paths still count as children.
    ///
    /// `Ok(false)` when there was nothing to delete: a directory that only existed as the
    /// prefix of its blobs is gone with the last of them.
    async fn delete_empty_dir(&self, raw_rel: &str) -> Result<bool> {
        let marker = self.inner.cfg.dir_marker_key(raw_rel);
        let url = self.list_blobs_url(&marker, None, None, Some(2));
        let page = match self.list_blobs_page(&url).await {
            Ok(page) => page,
            // No container: there is nothing to delete.
            Err(e) if e.kind == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        if !page.prefixes.is_empty()
            || page.next_marker.is_some_and(|m| !m.is_empty())
            || page
                .blobs
                .iter()
                .any(|blob| blob.name != marker || blob.size != 0)
        {
            return Err(Error::directory_not_empty(format!(
                "Azure directory {raw_rel} is not empty"
            )));
        }
        let Some(blob) = page.blobs.first() else {
            return self.delete_hns_dir(marker.trim_end_matches('/')).await;
        };
        let etag = blob
            .etag
            .as_deref()
            .ok_or_else(|| Error::protocol("Azure directory marker lacks an ETag"))?;
        self.delete_blob_key("Azure delete dir marker", &marker, Some(etag))
            .await?;
        Ok(true)
    }

    /// Delete `key` when it is a directory of an account with a hierarchical namespace. Such
    /// a directory is an entry of its own, named without the trailing slash, so listing
    /// `"<key>/"` does not return it.
    ///
    /// Delete Blob is not recursive: the service answers `409 DirectoryIsNotEmpty` if a child
    /// was added since the caller found the directory empty.
    /// <https://learn.microsoft.com/azure/storage/blobs/data-lake-storage-known-issues>
    async fn delete_hns_dir(&self, key: &str) -> Result<bool> {
        let Some(headers) = self.head_blob(key).await? else {
            return Ok(false);
        };
        let empty = headers
            .get(http::header::CONTENT_LENGTH)
            .is_none_or(|len| len == "0");
        // A file of the same name is not this directory.
        if !is_hns_directory(&headers) || !empty {
            return Ok(false);
        }
        let etag = copy_header(&headers, "etag")?;
        self.delete_blob_key("Azure delete directory", key, Some(etag))
            .await?;
        Ok(true)
    }

    /// Delete one path; `Ok(false)` when it is a directory and nothing had to be deleted.
    pub(super) async fn delete_impl(&self, path: &BackendPath) -> Result<bool> {
        if path.nfc_path.is_root() {
            return Ok(true);
        }
        let raw_rel = path.raw_path();
        let full_key = self.inner.cfg.full_key(raw_rel);
        match path.kind {
            Some(EntryKind::Directory) => self.delete_empty_dir(raw_rel).await,
            Some(EntryKind::File) => {
                self.delete_blob_key("Azure delete blob", &full_key, None)
                    .await?;
                Ok(true)
            }
            _ => {
                if self
                    .delete_blob_key("Azure delete blob", &full_key, None)
                    .await?
                {
                    return Ok(true);
                }
                self.delete_empty_dir(raw_rel).await
            }
        }
    }

    pub(super) async fn compute_hash_impl(
        &self,
        path: &BackendPath,
        kind: HashKind,
    ) -> Result<Option<Checksum>> {
        if kind != HashKind::Md5 {
            return Ok(None);
        }
        let full_key = self.inner.cfg.full_key(path.raw_path());
        let Some(headers) = self.head_blob(&full_key).await? else {
            return Ok(None);
        };
        Ok(headers
            .get("content-md5")
            .and_then(|v| v.to_str().ok())
            .and_then(decode_md5_b64))
    }

    pub(super) fn can_server_side_copy_from_impl(&self, src_endpoint: &str) -> bool {
        let Some((src_container, _)) = self.parse_src_container_and_prefix(src_endpoint) else {
            return false;
        };
        !(src_container != self.inner.cfg.container
            && matches!(&self.inner.auth, AzureAuth::SasToken(sas) if sas_is_resource_scoped(sas)))
    }

    pub(super) async fn server_side_copy_impl(
        &self,
        src_endpoint: &str,
        src_path: &BackendPath,
        init: &UploadInit,
    ) -> Result<Option<Entry>> {
        self.server_side_copy_to_raw(src_endpoint, src_path, init, None)
            .await
    }

    async fn server_side_copy_to_raw(
        &self,
        src_endpoint: &str,
        src_path: &BackendPath,
        init: &UploadInit,
        dst_raw_override: Option<&str>,
    ) -> Result<Option<Entry>> {
        let Some((src_container, src_pfx)) = self.parse_src_container_and_prefix(src_endpoint)
        else {
            return Ok(None);
        };
        if src_container != self.inner.cfg.container
            && matches!(&self.inner.auth, AzureAuth::SasToken(sas) if sas_is_resource_scoped(sas))
        {
            return Ok(None);
        }
        let src_raw = crate::common::wire::Wire::Azure.encode(src_path.raw_path());
        let src_full_key = if src_pfx.is_empty() {
            src_raw.to_string()
        } else {
            format!("{src_pfx}/{src_raw}")
        };
        let raw_src_url = format!(
            "{}/{}/{}",
            self.inner.cfg.effective_endpoint(),
            azure_encode_segment(src_container),
            azure_encode_blob_path(&src_full_key)
        );
        let copy_source = self.inner.auth.apply_url(&raw_src_url);

        let dst_raw_rel = dst_raw_override.unwrap_or_else(|| init.dst_path.as_str());
        let dst_full_key = self.inner.cfg.full_key(dst_raw_rel);
        let dst_url = self.inner.cfg.blob_url(&dst_full_key);

        let mut headers = HeaderMap::new();
        let copy_source_val = if matches!(self.inner.auth, AzureAuth::SasToken(_)) {
            crate::common::http::sensitive_header_value(&copy_source, "x-ms-copy-source header")?
        } else {
            HeaderValue::from_str(&copy_source)
                .map_err(|e| Error::protocol(format!("x-ms-copy-source header: {e}")))?
        };
        headers.insert(HeaderName::from_static("x-ms-copy-source"), copy_source_val);
        headers.insert(
            HeaderName::from_static(HDR_META_MTIME),
            HeaderValue::from_str(&format_azure_mtime(init.src_mtime_ns))
                .map_err(|e| Error::protocol(format!("mtime header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static(HDR_META_OP_ID),
            HeaderValue::from_str(&init.op_id)
                .map_err(|e| Error::protocol(format!("op-id header: {e}")))?,
        );
        self.insert_access_tier_header(&mut headers)?;
        insert_write_precondition_header(&init.precondition, &mut headers)?;
        if let Some(ref src_etag) = init.src_etag
            && !src_etag.trim().is_empty()
        {
            headers.insert(
                HeaderName::from_static("x-ms-source-if-match"),
                HeaderValue::from_str(src_etag.trim())
                    .map_err(|e| Error::protocol(format!("x-ms-source-if-match header: {e}")))?,
            );
        }

        let is_sas = matches!(self.inner.auth, AzureAuth::SasToken(_));
        // The SAS may not cover another container: the engine then streams the blob.
        let source_refused = |e: &Error| {
            is_sas
                && src_container != self.inner.cfg.container
                && e.kind == ErrorKind::PermissionDenied
        };
        if init.total_size > 0 && init.total_size >= self.inner.cfg.copy_cutoff {
            // Put Block From URL reads the source with the credentials in its URL only: a SAS
            // works, the account key that signs the request does not. Copy Blob accepts both.
            // https://learn.microsoft.com/rest/api/storageservices/put-block-from-url
            let by_blocks = is_sas;
            if by_blocks && !headers.contains_key("x-ms-source-if-match") {
                return Ok(None);
            }
            let source = match self.head_blob_url(&raw_src_url).await {
                Ok(Some(source)) => source,
                Ok(None) => return Ok(None),
                Err(e) if source_refused(&e) => return Ok(None),
                Err(e) => return Err(e),
            };
            let current = copy_header(&source, "etag")?;
            match init.src_etag.as_deref().and_then(normalize_azure_etag) {
                Some(want) if want != current => {
                    return Err(Error::source_mutated(format!(
                        "Azure copy source `{src_full_key}` changed: expected ETag {want}, found {current}"
                    )));
                }
                Some(_) => {}
                // Copy the version whose metadata was just read.
                None => {
                    headers.insert("x-ms-source-if-match", source[http::header::ETAG].clone());
                }
            }
            keep_user_metadata(&source, &mut headers);
            if by_blocks {
                for (property, header) in BLOB_PROPERTY_HEADERS {
                    if let Some(value) = source.get(property) {
                        headers.insert(header, value.clone());
                    }
                }
                return self
                    .copy_blocks(init, dst_raw_rel, headers, source_refused)
                    .await;
            }
        }
        let op_id = init.op_id.clone();
        let commit_res = self
            .long_control_commit(
                "Azure CopyBlob",
                &dst_url,
                headers,
                Bytes::new(),
                true,
                |err| {
                    let dst_full_key = dst_full_key.clone();
                    let op_id = op_id.clone();
                    async move {
                        self.reconcile_commit_by_op_id(
                            &dst_full_key,
                            &op_id,
                            Some(init.total_size),
                            true,
                            err,
                        )
                        .await
                    }
                },
            )
            .await;
        let (status, resp_headers, _) = match commit_res {
            Ok(ok) => ok,
            Err(e) if source_refused(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }

        let copy_id = copy_header(&resp_headers, "x-ms-copy-id")?;
        let mut pending = copy_pending(&resp_headers)?;
        for poll in 1..=120u64 {
            if pending {
                self.inner
                    .control_limiter
                    .sleep(Duration::from_millis((50 * poll).min(2_000)))
                    .await;
            }
            let headers = self.head_blob(&dst_full_key).await?.ok_or_else(|| {
                Error::protocol("Azure CopyBlob destination disappeared while polling")
            })?;
            if copy_header(&headers, "x-ms-copy-id")? != copy_id {
                return Err(Error::conflict("Azure CopyBlob destination was replaced"));
            }
            pending = copy_pending(&headers)?;
            if !pending {
                let entry = self.headers_to_entry(dst_raw_rel, &headers)?;
                if entry.kind != EntryKind::File || entry.size != init.total_size {
                    return Err(Error::integrity(
                        "Azure CopyBlob result does not match the source",
                    ));
                }
                return Ok(Some(entry));
            }
        }
        let abort_url = append_rfc3986_query(&dst_url, &[("comp", "copy"), ("copyid", copy_id)]);
        let mut abort_headers = HeaderMap::new();
        abort_headers.insert(
            HeaderName::from_static("x-ms-copy-action"),
            HeaderValue::from_static("abort"),
        );
        let _ = self
            .control_request(
                "Azure AbortCopyBlob",
                Method::PUT,
                &abort_url,
                abort_headers,
                Some(Bytes::new()),
                true,
            )
            .await;
        Err(Error::network(
            "Azure CopyBlob timed out waiting for server-side copy completion",
        ))
    }

    pub(super) async fn rename_impl(&self, path: &BackendPath, new_name: &str) -> Result<Entry> {
        if path.nfc_path.is_root() {
            return Err(Error::invalid_path("cannot rename root directory"));
        }
        let src_raw_rel = path.raw_path();
        let dst_raw_rel = crate::common::objstore::rename_target(src_raw_rel, new_name)?;
        let new_rel = RelPath::parse(&dst_raw_rel)?;
        let Some(existing) = self.stat(path).await? else {
            return Err(Error::not_found(format!(
                "Azure blob `{}` not found",
                path.raw_path()
            )));
        };
        if existing.kind != EntryKind::File {
            return Err(Error::unsupported(format!(
                "Azure Blob does not support renaming directory `{}`",
                path.nfc_path
            )));
        }

        let src_full_key = self.inner.cfg.full_key(src_raw_rel);
        let dst_full_key = self.inner.cfg.full_key(&dst_raw_rel);
        if dst_full_key == src_full_key {
            return Ok(existing);
        }

        let etag = existing
            .etag
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .ok_or_else(|| Error::protocol("Azure rename source lacks an ETag"))?;
        let init = UploadInit {
            // Unique per rename so a reconcile can tell this copy from an earlier one.
            op_id: format!(
                "rename-{}-{}",
                existing.mtime_ns,
                self.inner.clock.now_unix_nanos()
            ),
            dst_path: new_rel,
            existing_node_id: None,
            pregenerated_id: None,
            total_size: existing.size,
            src_mtime_ns: existing.mtime_ns,
            planned_chunk_size: self.inner.cfg.block_size,
            checksums: existing.checksum.iter().cloned().collect(),
            precondition: DstPrecondition::Any,
            src_etag: existing.etag.clone(),
        };
        let ep = self.endpoint_identity();
        let entry = self
            .server_side_copy_to_raw(&ep, path, &init, Some(&dst_raw_rel))
            .await?
            .ok_or_else(|| Error::protocol("Azure rename server_side_copy failed"))?;
        self.delete_blob_key("Azure delete renamed source", &src_full_key, Some(etag))
            .await?;
        Ok(entry)
    }
}

impl AzureBlobBackend {
    /// Copy a blob with Put Block From URL and commit it with the `commit` headers. `Ok(None)`
    /// when the source is gone or `source_refused` says the credentials cannot read it.
    async fn copy_blocks(
        &self,
        init: &UploadInit,
        raw: &str,
        mut commit: HeaderMap,
        source_refused: impl Fn(&Error) -> bool,
    ) -> Result<Option<Entry>> {
        use crate::azureblob::config::{AZURE_MAX_BLOCK_BYTES, AZURE_MAX_BLOCKS};
        use futures::{StreamExt, TryStreamExt};
        let size = init.total_size;
        let width = self
            .inner
            .cfg
            .block_size
            .max(size.div_ceil(u64::from(AZURE_MAX_BLOCKS)));
        if width > AZURE_MAX_BLOCK_BYTES {
            return Err(Error::protocol("Azure copy exceeds block limits"));
        }
        let count = size.div_ceil(width) as u32;
        let key = self.inner.cfg.full_key(raw);
        let url = self.inner.cfg.blob_url(&key);
        let mut source = HeaderMap::new();
        for name in ["x-ms-copy-source", "x-ms-source-if-match"] {
            source.insert(
                name,
                commit
                    .remove(name)
                    .ok_or_else(|| Error::protocol("missing Azure copy identity"))?,
            );
        }
        let tag = format!(
            "copy:{}:{}:{width}",
            init.op_id,
            init.src_etag.as_deref().unwrap_or_default()
        );
        let ids: Vec<_> = (0..count)
            .map(|i| super::transfer::make_block_id_b64(&tag, i))
            .collect();
        // Re-stage the same versioned block IDs on retry. Only a complete ordered
        // list makes them visible. Never delete uncommitted blocks of another writer.
        let staged = futures::stream::iter(0..count)
            .map(|i| {
                let start = u64::from(i) * width;
                let end = (start + width).min(size) - 1;
                let block_url =
                    append_rfc3986_query(&url, &[("comp", "block"), ("blockid", &ids[i as usize])]);
                let mut headers = source.clone();
                async move {
                    headers.insert(
                        "x-ms-source-range",
                        HeaderValue::from_str(&format!("bytes={start}-{end}"))
                            .map_err(|_| Error::protocol("invalid Azure range"))?,
                    );
                    let (status, _, _) = self
                        .control_request(
                            "Azure Put Block From URL",
                            Method::PUT,
                            &block_url,
                            headers,
                            Some(Bytes::new()),
                            false,
                        )
                        .await?;
                    if status != StatusCode::CREATED {
                        return Err(Error::protocol("Azure block copy did not return Created"));
                    }
                    Ok::<_, Error>(())
                }
            })
            .buffer_unordered(self.inner.cfg.copy_concurrency.clamp(1, 32))
            .try_collect::<Vec<_>>()
            .await;
        match staged {
            Ok(_) => {}
            Err(e) if e.kind == ErrorKind::NotFound || source_refused(&e) => return Ok(None),
            Err(e) => return Err(e),
        }
        let body = crate::azureblob::xml::build_block_list_xml(
            &ids.iter().map(String::as_str).collect::<Vec<_>>(),
        );
        commit.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml"),
        );
        let commit_url = append_rfc3986_query(&url, &[("comp", "blocklist")]);
        let (_, ack, _) = self
            .long_control_commit(
                "Azure copy PutBlockList",
                &commit_url,
                commit,
                Bytes::from(body),
                false,
                |e| self.reconcile_commit_by_op_id(&key, &init.op_id, Some(size), false, e),
            )
            .await?;
        let head = self
            .head_blob(&key)
            .await?
            .ok_or_else(|| Error::conflict("Azure block copy disappeared"))?;
        if copy_header(&head, HDR_META_OP_ID)? != init.op_id
            || copy_header(&head, "etag")? != copy_header(&ack, "etag")?
        {
            return Err(Error::conflict("Azure block copy was replaced"));
        }
        let entry = self.headers_to_entry(raw, &head)?;
        if entry.kind != EntryKind::File || entry.size != size {
            return Err(Error::integrity("Azure block copy size mismatch"));
        }
        Ok(Some(entry))
    }
}
