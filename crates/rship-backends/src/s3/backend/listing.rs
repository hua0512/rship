//! S3 object listing (single-prefix & parallel prefix-split), stat, mkdir,
//! single/bulk delete (`DeleteObjects`), multipart upload listing, and checksum lookup.

use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use md5::Md5;
use rship_core::backend::{BackendPath, EntryStream, OrderedListPage};
use rship_core::path::RelPath;
use rship_core::types::{Checksum, Entry, EntryKind, HashKind};
use rship_core::{Error, ErrorKind, Result};
use sha2::Digest;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

use crate::common::http::{Idempotency, PolicyDecision, ReconcileAction};
use crate::common::objstore::SkippedListingKeys;
use crate::s3::error::{classify_s3_error, classify_s3_xml_error};
use crate::s3::xml::{
    DeleteObjectsBody, ListObjectsV2Page, ListedObject, S3ErrorXml, build_delete_objects_xml,
    is_xml10_safe, parse_delete_objects_response, parse_list_multipart_uploads,
};

use super::streams::{extract_checksum_of_kind_from_headers, parse_single_part_md5_from_etag};
use super::{MultipartUploadInfo, S3Backend, SignedRequest};

impl S3Backend {
    pub async fn list_multipart_uploads(&self) -> Result<Vec<MultipartUploadInfo>> {
        self.list_multipart_uploads_under(&RelPath::root()).await
    }

    pub async fn list_multipart_uploads_under(
        &self,
        sub_prefix: &RelPath,
    ) -> Result<Vec<MultipartUploadInfo>> {
        let mut all = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut upload_id_marker: Option<String> = None;
        let prefix = if sub_prefix.is_root() {
            self.bucket_prefix_with_slash().to_string()
        } else {
            format!(
                "{}/",
                self.full_key(sub_prefix.as_str()).trim_end_matches('/')
            )
        };

        loop {
            let mut query = vec![("uploads".to_string(), String::new())];
            if self.inner.cfg.list_url_encode {
                query.push(("encoding-type".to_string(), "url".to_string()));
            }
            if !prefix.is_empty() {
                query.push(("prefix".to_string(), prefix.clone()));
            }
            if let Some(ref km) = key_marker {
                query.push(("key-marker".to_string(), km.clone()));
            }
            if let Some(ref um) = upload_id_marker {
                query.push(("upload-id-marker".to_string(), um.clone()));
            }

            let (_, _, body) = self
                .control_signed_request(
                    "ListMultipartUploads",
                    SignedRequest {
                        method: Method::GET,
                        full_key: "",
                        query_pairs: &query,
                        extra_headers: HeaderMap::new(),
                        body: Bytes::new(),
                    },
                    false,
                    false,
                )
                .await?;
            let page = parse_list_multipart_uploads(&body)?;
            for u in page.uploads {
                all.push(MultipartUploadInfo {
                    key: u.key,
                    upload_id: u.upload_id,
                    initiated: u.initiated,
                });
            }
            if page.is_truncated {
                key_marker = page.next_key_marker;
                upload_id_marker = page.next_upload_id_marker;
                if key_marker.is_none() && upload_id_marker.is_none() {
                    break;
                }
            } else {
                break;
            }
        }
        Ok(all)
    }

    /// Abort an explicit `(key, upload_id)` multipart upload session (bucket GC).
    pub async fn abort_multipart_by_id(&self, full_key: &str, upload_id: &str) -> Result<()> {
        let query = vec![("uploadId".to_string(), upload_id.to_string())];
        let _ = self
            .control_signed_request(
                "AbortMultipartUpload",
                SignedRequest {
                    method: Method::DELETE,
                    full_key,
                    query_pairs: &query,
                    extra_headers: HeaderMap::new(),
                    body: Bytes::new(),
                },
                true,
                true,
            )
            .await?;
        Ok(())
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
        let key = self.full_key(raw_rel);

        // 1. Check exact object key first.
        if let Some(headers) = self.head_object_raw(&key).await? {
            let content_len = headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| Error::protocol("S3 HeadObject lacks a valid content length"))?;
            let kind = if raw_rel.ends_with('/') && content_len == 0 {
                EntryKind::Directory
            } else {
                EntryKind::File
            };
            let entry_raw = if kind == EntryKind::Directory {
                raw_rel.trim_end_matches('/')
            } else {
                raw_rel
            };
            return Ok(Some(self.headers_to_entry(
                &headers,
                entry_raw,
                path.nfc_path.clone(),
                kind,
            )));
        }

        // 2. Check explicit 0-byte directory marker `{key}/`.
        if !key.ends_with('/') {
            let dir_marker = format!("{key}/");
            if let Some(headers) = self.head_object_raw(&dir_marker).await? {
                let content_len = headers
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| Error::protocol("S3 HeadObject lacks a valid content length"))?;
                if content_len == 0 {
                    return Ok(Some(self.headers_to_entry(
                        &headers,
                        raw_rel,
                        path.nfc_path.clone(),
                        EntryKind::Directory,
                    )));
                }
            }

            // 3. Check implicit prefix directory (any child under `{key}/`).
            // Request `max_keys = 2` so a non-empty trailing-`/` object `{key}/` does not hide
            // an actual child `{key}/child` behind `max_keys = 1`, and require a non-self child.
            let page = self
                .list_v2_page(&dir_marker, None, None, None, Some(2))
                .await?;
            if page.objects.iter().any(|o| o.key != dir_marker) || !page.common_prefixes.is_empty()
            {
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
        }

        Ok(None)
    }

    pub(super) async fn list_stream_impl(
        &self,
        prefix: &RelPath,
        recursive: bool,
    ) -> Result<EntryStream> {
        let search_prefix = if prefix.is_root() {
            self.bucket_prefix_with_slash().to_string()
        } else {
            format!("{}/", self.full_key(prefix.as_str()))
        };
        let split_conc = self.inner.cfg.list_prefix_concurrency;
        let split = recursive && split_conc > 1;
        // Fetch the first page before returning the stream so a missing bucket
        // (`NoSuchBucket`) fails the call itself with `NotFound` (the missing-root contract).
        // A key prefix with no objects in an existing bucket is a valid, empty page.
        let delimiter = (!recursive || split).then_some("/");
        let first_page = self
            .list_v2_page(&search_prefix, delimiter, None, None, None)
            .await?;

        let (tx, rx) = mpsc::channel::<Result<Entry>>(256);
        let backend = self.clone();
        tokio::spawn(async move {
            let skipped = Arc::new(SkippedListingKeys::default());
            let res = if split {
                // Parallel lexicographical prefix-split listing (`s5cmd` / `s3sync` style):
                // probe 1st-level prefixes via `delimiter="/"` then fan out concurrently.
                list_prefix_split(
                    &backend,
                    &search_prefix,
                    split_conc,
                    first_page,
                    &tx,
                    &skipped,
                )
                .await
            } else {
                list_single_prefix(
                    &backend,
                    &search_prefix,
                    recursive,
                    true,
                    Some(first_page),
                    &tx,
                    &skipped,
                )
                .await
            };
            skipped.report("s3", &search_prefix);
            if let Err(e) = res {
                let _ = tx.send(Err(e)).await;
            }
        });

        Ok(crate::common::rx_to_entry_stream(rx))
    }

    /// Fetch one lexicographically ascending UTF-8 page relative to `prefix` (`delimiter = None`)
    /// for zero-disk streaming merge-join and Two-Gear range work-stealing.
    pub(super) async fn list_ordered_page_impl(
        &self,
        prefix: &RelPath,
        start_after: Option<&str>,
        continuation: Option<&str>,
        max_keys: u32,
    ) -> Result<OrderedListPage> {
        let search_prefix = if prefix.is_root() {
            self.bucket_prefix_with_slash().to_string()
        } else {
            format!("{}/", self.full_key(prefix.as_str()))
        };

        let prev_cursor = match continuation {
            Some(c) if let Some(tok) = c.strip_prefix("v2:") => ListCursor::V2(tok.to_string()),
            Some(c) if let Some(m) = c.strip_prefix("v1:") => ListCursor::V1(m.to_string()),
            Some(c) => ListCursor::V2(c.to_string()),
            None => ListCursor::Start,
        };
        let (ct, v1_marker) = prev_cursor.tokens();
        let full_start_after = if continuation.is_none() {
            start_after.map(|sa| format!("{search_prefix}{sa}"))
        } else {
            None
        };

        let page = self
            .list_v2_page_with_start_after(
                &search_prefix,
                None,
                ct,
                v1_marker,
                full_start_after.as_deref(),
                Some(max_keys.clamp(1, self.inner.cfg.list_chunk.clamp(1, 1000))),
            )
            .await?;

        let next = advance_list_cursor(&prev_cursor, &page)?;
        let (is_truncated, next_cursor, supports_start_after) = match next {
            Some(ListCursor::V2(tok)) => (true, Some(format!("v2:{tok}")), true),
            Some(ListCursor::V1(m)) => (true, Some(format!("v1:{m}")), false),
            Some(ListCursor::Start) => unreachable!(),
            None => (false, None, true),
        };

        let mut entries = Vec::with_capacity(page.objects.len());
        let mut last_wire_key: Option<String> = None;
        let mut last_dir: Option<String> = None;
        let mut dedupe = DirDedupe::Last(&mut last_dir);
        let skipped = SkippedListingKeys::default();
        let etag_is_md5 = self
            .listing_etag_is_md5(md5_etag_candidate(&page.objects))
            .await;

        for obj in page.objects {
            if obj.key == search_prefix {
                continue;
            }
            let rel_raw = if search_prefix.is_empty() {
                obj.key.clone()
            } else {
                let Some(rest) = obj.key.strip_prefix(&search_prefix) else {
                    continue;
                };
                rest.to_string()
            };
            if rel_raw.is_empty() {
                continue;
            }
            last_wire_key = Some(rel_raw.clone());

            if let Some(entry) =
                listed_object_to_entry(obj, &rel_raw, &mut dedupe, &skipped, etag_is_md5)
            {
                entries.push(entry);
            }
        }
        skipped.report("s3", &search_prefix);

        Ok(OrderedListPage {
            entries,
            is_truncated,
            next_cursor,
            last_wire_key,
            supports_start_after,
        })
    }

    pub(super) async fn mkdir_impl(&self, path: &RelPath) -> Result<()> {
        if path.is_root() || !self.inner.cfg.directory_markers {
            return Ok(());
        }
        let dir_key = format!("{}/", self.full_key(path.as_str()));
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-directory"),
        );
        self.apply_sse_headers(&mut headers)?;
        headers.insert(http::header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        let result = self
            .control_signed_request(
                "PutObject(dir_marker)",
                SignedRequest {
                    method: Method::PUT,
                    full_key: &dir_key,
                    query_pairs: &[],
                    extra_headers: headers,
                    body: Bytes::new(),
                },
                false,
                false,
            )
            .await;
        match result {
            Err(e) if e.kind == ErrorKind::PreconditionFailed => {
                if self
                    .head_object_raw(&dir_key)
                    .await?
                    .is_some_and(|headers| {
                        headers
                            .get(http::header::CONTENT_LENGTH)
                            .is_some_and(|value| value == "0")
                    })
                {
                    Ok(())
                } else {
                    Err(e)
                }
            }
            other => other.map(|_| ()),
        }
    }

    pub(super) async fn delete_impl(&self, path: &BackendPath) -> Result<()> {
        if path.nfc_path.is_root() {
            return Ok(());
        }
        let raw_rel = path.raw_path();
        let key = self.full_key(raw_rel);
        // An exact file key and its directory marker are independent objects.
        if path.kind == Some(EntryKind::File)
            || (path.kind.is_none() && self.head_object_raw(&key).await?.is_some())
        {
            return self
                .delete_object_key("DeleteObject", &key, HeaderMap::new())
                .await;
        }
        let dir_key = format!("{}/", key.trim_end_matches('/'));
        self.delete_empty_dir(path, &dir_key).await
    }

    async fn delete_object_key(
        &self,
        context: &str,
        key: &str,
        extra_headers: HeaderMap,
    ) -> Result<()> {
        let _ = self
            .control_signed_request(
                context,
                SignedRequest {
                    method: Method::DELETE,
                    full_key: key,
                    query_pairs: &[],
                    extra_headers,
                    body: Bytes::new(),
                },
                true,
                false,
            )
            .await?;
        Ok(())
    }

    /// Fail with `DirectoryNotEmpty` when any key other than the marker `dir_key`
    /// (`"<dir>/"`) exists under it. Raw keys count, including ones the listing cannot
    /// represent as paths, so `delete` is never recursive (contract C2).
    async fn delete_empty_dir(&self, path: &BackendPath, dir_key: &str) -> Result<()> {
        // `max-keys=2`: the marker sorts first, so a second key is a child when it exists.
        let page = match self.list_v2_page(dir_key, None, None, None, Some(2)).await {
            Ok(page) => page,
            // No bucket: there is nothing to delete.
            Err(e) if e.kind == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        if page.is_truncated
            || !page.common_prefixes.is_empty()
            || page.objects.iter().any(|o| o.key != dir_key || o.size != 0)
        {
            return Err(Error::directory_not_empty(format!(
                "S3 directory `{}` is not empty",
                path.nfc_path
            )));
        }
        let Some(marker) = page.objects.first() else {
            return Ok(());
        };
        if !self.inner.cfg.directory_markers {
            return Ok(());
        }
        let etag = marker
            .etag
            .as_deref()
            .filter(|e| !e.is_empty() && *e != "*")
            .ok_or_else(|| Error::protocol("S3 directory marker lacks an ETag"))?;
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::IF_MATCH,
            HeaderValue::from_str(etag)
                .map_err(|e| Error::protocol(format!("S3 marker If-Match header: {e}")))?,
        );
        self.delete_object_key("DeleteObject(dir_marker)", dir_key, headers)
            .await
    }

    pub(super) async fn delete_batch_impl(
        &self,
        paths: &[BackendPath],
    ) -> Result<Vec<(BackendPath, Error)>> {
        // Directories go through `delete` (which refuses non-empty ones) after every file
        // in the batch is gone, deepest first, so a batch holding a directory and its
        // contents still removes both.
        let mut dirs: Vec<&BackendPath> = Vec::new();
        let mut items: Vec<(String, BackendPath)> = Vec::with_capacity(paths.len());
        for bp in paths.iter().filter(|bp| !bp.nfc_path.is_root()) {
            if bp.kind == Some(EntryKind::Directory) {
                dirs.push(bp);
            } else {
                items.push((self.full_key(bp.raw_path()), bp.clone()));
            }
        }

        let mut failures = self.delete_file_keys(items).await?;
        dirs.sort_by_key(|d| std::cmp::Reverse(d.nfc_path.segments().count()));
        for dir in dirs {
            if let Err(err) = self.delete_impl(dir).await {
                failures.push((dir.clone(), err));
            }
        }
        Ok(failures)
    }

    /// `DeleteObjects` in chunks of 1,000 keys, retrying per-key transient errors.
    async fn delete_file_keys(
        &self,
        items: Vec<(String, BackendPath)>,
    ) -> Result<Vec<(BackendPath, Error)>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }

        let mut failures: Vec<(BackendPath, Error)> = Vec::new();
        let (xml_safe_items, unsafe_items): (Vec<_>, Vec<_>) =
            items.into_iter().partition(|(key, _)| is_xml10_safe(key));

        // Keys containing XML 1.0 illegal characters (e.g. ASCII control chars)
        // cannot appear in `<Delete>` XML without triggering `MalformedXML` for the
        // entire batch; isolate and delete them individually via `DELETE`.
        for (key, bp) in unsafe_items {
            if let Err(err) = self
                .control_signed_request(
                    "DeleteObject",
                    SignedRequest {
                        method: Method::DELETE,
                        full_key: &key,
                        query_pairs: &[],
                        extra_headers: HeaderMap::new(),
                        body: Bytes::new(),
                    },
                    true,
                    false,
                )
                .await
            {
                failures.push((bp, err));
            }
        }

        let query = vec![("delete".to_string(), String::new())];
        let max_retries = self.inner.cfg.max_retries;

        // S3 `DeleteObjects` accepts up to 1,000 keys per POST request.
        for chunk in xml_safe_items.chunks(1000) {
            let mut pending: Vec<(String, BackendPath)> = chunk.to_vec();
            let mut attempt = 0u32;

            while !pending.is_empty() {
                let key_refs: Vec<&str> = pending.iter().map(|(k, _)| k.as_str()).collect();
                let xml = build_delete_objects_xml(&key_refs);
                let md5_digest = Md5::digest(xml.as_bytes());
                let content_md5 = base64::engine::general_purpose::STANDARD.encode(md5_digest);

                let mut headers = HeaderMap::new();
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/xml"),
                );
                headers.insert(
                    HeaderName::from_static("content-md5"),
                    HeaderValue::from_str(&content_md5)
                        .map_err(|e| Error::protocol(format!("invalid Content-MD5 header: {e}")))?,
                );

                let (resp_status, resp_headers, batch_errors) = self
                    .control_signed_request_with_policy(
                        "DeleteObjects",
                        SignedRequest {
                            method: Method::POST,
                            full_key: "",
                            query_pairs: &query,
                            extra_headers: headers,
                            body: Bytes::from(xml),
                        },
                        false,
                        Idempotency::Idempotent,
                        |resp| {
                            if !resp.status.is_success() {
                                let err = classify_s3_error(
                                    "DeleteObjects",
                                    resp.status,
                                    &resp.headers,
                                    &resp.body,
                                    false,
                                );
                                return PolicyDecision::from_error(err);
                            }
                            match parse_delete_objects_response(&resp.body) {
                                Ok(DeleteObjectsBody::Result { errors }) => {
                                    PolicyDecision::Ok((resp.status, resp.headers, errors))
                                }
                                Ok(DeleteObjectsBody::TopLevelError(xml_err)) => {
                                    let mapped = classify_s3_xml_error(
                                        "DeleteObjects",
                                        resp.status,
                                        &resp.headers,
                                        &xml_err,
                                    );
                                    PolicyDecision::from_error(mapped)
                                }
                                Err(parse_err) => PolicyDecision::from_error(parse_err),
                            }
                        },
                        |err| async move { Ok(ReconcileAction::Fail(err)) },
                    )
                    .await?;

                if batch_errors.is_empty() {
                    break;
                }

                let by_key: HashMap<&str, &BackendPath> =
                    pending.iter().map(|(k, bp)| (k.as_str(), bp)).collect();
                let mut next_pending = Vec::new();
                let mut retry_after: Option<Duration> = None;

                for de in batch_errors {
                    let xml_err = S3ErrorXml {
                        code: de.code,
                        message: de.message,
                        request_id: None,
                    };
                    let err = classify_s3_xml_error(
                        "DeleteObjects",
                        resp_status,
                        &resp_headers,
                        &xml_err,
                    );
                    if let Some(&bp) = by_key.get(de.key.as_str()) {
                        if err.is_retryable() && attempt < max_retries {
                            if let Some(ra) = err.retry_after {
                                retry_after =
                                    Some(retry_after.map_or(ra, |cur: Duration| cur.max(ra)));
                            }
                            next_pending.push((de.key, bp.clone()));
                        } else {
                            failures.push((bp.clone(), err));
                        }
                    } else if let Ok(rel) = RelPath::parse(&de.key) {
                        failures.push((BackendPath::from_rel(rel), err));
                    }
                }

                if next_pending.is_empty() {
                    break;
                }
                let exp_ms = (self.inner.cfg.base_retry_delay.as_millis() as u64)
                    .saturating_mul(1u64 << attempt.min(10));
                let mut delay = Duration::from_millis(exp_ms).min(self.inner.cfg.max_retry_delay);
                if let Some(ra) = retry_after {
                    delay = delay.max(ra).min(self.inner.cfg.max_retry_delay);
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                pending = next_pending;
                attempt += 1;
            }
        }

        Ok(failures)
    }

    pub(super) async fn compute_hash_impl(
        &self,
        path: &BackendPath,
        kind: HashKind,
    ) -> Result<Option<Checksum>> {
        if path.nfc_path.is_root() {
            return Ok(None);
        }
        let key = self.full_key(path.raw_path());
        let Some(headers) = self.head_object_raw(&key).await? else {
            return Ok(None);
        };
        let etag = headers
            .get(http::header::ETAG)
            .and_then(|v| v.to_str().ok());
        Ok(extract_checksum_of_kind_from_headers(
            &headers,
            etag,
            kind,
            self.is_non_md5_sse(),
        ))
    }
}

enum ListCursor {
    Start,
    V2(String),
    V1(String),
}

impl ListCursor {
    fn tokens(&self) -> (Option<&str>, Option<&str>) {
        match self {
            Self::Start => (None, None),
            Self::V2(ct) => (Some(ct.as_str()), None),
            Self::V1(m) => (None, Some(m.as_str())),
        }
    }
}

/// Resolve the next pagination cursor for `ListObjectsV2` / legacy v1 fallback.
///
/// Crucially NEVER silently terminates on `IsTruncated = true` without a valid advancing
/// token/marker (preventing 1,000-key silent truncation & mass-delete hazards on legacy
/// Swift `swift3` / S3 gateways).
fn advance_list_cursor(
    prev: &ListCursor,
    page: &crate::s3::xml::ListObjectsV2Page,
) -> Result<Option<ListCursor>> {
    if !page.is_truncated {
        return Ok(None);
    }
    if let Some(ref ct) = page.next_continuation_token {
        if let ListCursor::V2(old) = prev
            && ct == old
        {
            return Err(Error::protocol(
                "S3 ListObjectsV2 returned IsTruncated=true with unchanged NextContinuationToken",
            ));
        }
        return Ok(Some(ListCursor::V2(ct.clone())));
    }
    // Legacy v1 fallback: use `<NextMarker>`, or the lexicographically greatest returned key/prefix.
    let candidate = page.next_marker.as_deref().or_else(|| {
        page.objects
            .last()
            .map(|o| o.key.as_str())
            .into_iter()
            .chain(page.common_prefixes.last().map(String::as_str))
            .max()
    });
    match candidate {
        Some(m) if !m.is_empty() => {
            if let ListCursor::V1(old) = prev
                && m <= old.as_str()
            {
                return Err(Error::protocol(format!(
                    "S3 ListObjects returned IsTruncated=true with non-advancing v1 marker `{m}` <= `{old}`"
                )));
            }
            Ok(Some(ListCursor::V1(m.to_string())))
        }
        _ => Err(Error::protocol(
            "S3 ListObjects returned IsTruncated=true without NextContinuationToken or NextMarker",
        )),
    }
}

async fn list_single_prefix(
    backend: &S3Backend,
    search_prefix: &str,
    recursive: bool,
    skip_exact_prefix: bool,
    mut first_page: Option<ListObjectsV2Page>,
    tx: &mpsc::Sender<Result<Entry>>,
    skipped: &SkippedListingKeys,
) -> Result<()> {
    let delimiter = if recursive { None } else { Some("/") };
    let mut cursor = ListCursor::Start;
    // In recursive mode (`delimiter=None`), S3 keys are unique & sorted so O(1) last-dir
    // tracking replaces an unbounded `HashSet` over millions of directory markers.
    let mut last_recursive_dir: Option<String> = None;
    let mut shallow_emitted_dirs: HashSet<String> = HashSet::new();

    loop {
        if tx.is_closed() {
            return Ok(());
        }
        let page = match first_page.take() {
            Some(page) => page,
            None => {
                let (ct, v1_marker) = cursor.tokens();
                backend
                    .list_v2_page(search_prefix, delimiter, ct, v1_marker, None)
                    .await?
            }
        };
        let next_cursor = advance_list_cursor(&cursor, &page)?;
        let etag_is_md5 = backend
            .listing_etag_is_md5(md5_etag_candidate(&page.objects))
            .await;

        for cp in page.common_prefixes {
            if tx.is_closed() {
                return Ok(());
            }
            if cp == search_prefix {
                continue;
            }
            let Some(rel) = backend.strip_bucket_prefix(&cp) else {
                continue;
            };
            let decoded = crate::common::wire::Wire::S3.decode(rel);
            let trimmed = decoded.trim_end_matches('/');
            if trimmed.is_empty() || !shallow_emitted_dirs.insert(trimmed.to_string()) {
                continue;
            }
            let nfc = match RelPath::parse(trimmed) {
                Ok(nfc) => nfc,
                Err(e) => {
                    skipped.record(&cp, &e);
                    continue;
                }
            };
            let entry = Entry {
                node_id: None,
                parent_id: None,
                raw_path: rship_core::types::raw_path_override(&nfc, trimmed),
                nfc_path: nfc,
                kind: EntryKind::Directory,
                size: 0,
                mtime_ns: 0,
                ctime_ns: None,
                etag: None,
                checksum: None,
            };
            if tx.send(Ok(entry)).await.is_err() {
                return Ok(());
            }
        }

        for obj in page.objects {
            if tx.is_closed() {
                return Ok(());
            }
            if skip_exact_prefix && obj.key == search_prefix {
                continue;
            }
            let Some(rel_raw) = backend.strip_bucket_prefix(&obj.key).map(str::to_string) else {
                continue;
            };
            if rel_raw.is_empty() {
                continue;
            }
            let mut dedupe = if recursive {
                DirDedupe::Last(&mut last_recursive_dir)
            } else {
                DirDedupe::Set(&mut shallow_emitted_dirs)
            };
            if let Some(entry) =
                listed_object_to_entry(obj, &rel_raw, &mut dedupe, skipped, etag_is_md5)
                && tx.send(Ok(entry)).await.is_err()
            {
                return Ok(());
            }
        }

        match next_cursor {
            Some(next) => cursor = next,
            None => break,
        }
    }
    Ok(())
}

enum DirDedupe<'a> {
    None,
    Last(&'a mut Option<String>),
    Set(&'a mut HashSet<String>),
}

impl DirDedupe<'_> {
    fn should_emit_dir(&mut self, trimmed: &str) -> bool {
        match self {
            Self::None => true,
            Self::Last(last) => {
                if last.as_deref() == Some(trimmed) {
                    false
                } else {
                    **last = Some(trimmed.to_string());
                    true
                }
            }
            Self::Set(set) => set.insert(trimmed.to_string()),
        }
    }
}

/// S3 `LastModified` as `stat` reports it.
///
/// `HeadObject` returns `Last-Modified` as an HTTP date (whole seconds) while listings of
/// MinIO, R2 or Ceph carry milliseconds, so listed times are truncated to the second: the
/// same object then has one mtime however it was observed (AWS lists `.000` anyway).
pub(super) fn s3_listed_mtime_ns(last_modified_ns: Option<i64>) -> i64 {
    last_modified_ns.map_or(0, |ns| ns.div_euclid(1_000_000_000) * 1_000_000_000)
}

/// First listed object whose ETag could be read as an MD5 (single-part, 32 hex digits):
/// the sample [`S3Backend::listing_etag_is_md5`] uses when it has to probe.
fn md5_etag_candidate(objects: &[ListedObject]) -> Option<&str> {
    objects
        .iter()
        .find(|o| {
            o.size > 0
                && o.etag
                    .as_deref()
                    .and_then(parse_single_part_md5_from_etag)
                    .is_some()
        })
        .map(|o| o.key.as_str())
}

/// Build the entry for one listed object, or `None` when it is skipped (a duplicate
/// directory marker, or a key that cannot be represented as a path, which `skipped`
/// records).
///
/// A single-part ETag is reported as the MD5 checksum only when `etag_is_md5` (see
/// [`S3Backend::listing_etag_is_md5`]): the listing itself cannot show SSE-KMS / SSE-C.
fn listed_object_to_entry(
    obj: ListedObject,
    rel_raw: &str,
    dedupe: &mut DirDedupe<'_>,
    skipped: &SkippedListingKeys,
    etag_is_md5: bool,
) -> Option<Entry> {
    let decoded = crate::common::wire::Wire::S3.decode(rel_raw);
    let rel_raw = decoded.as_str();
    // Only 0-byte objects ending with `/` are explicit S3 directory markers;
    // non-empty keys ending with `/` are genuine objects whose key ends in `/`.
    if rel_raw.ends_with('/') && obj.size == 0 {
        let trimmed = rel_raw.trim_end_matches('/');
        if trimmed.is_empty() || !dedupe.should_emit_dir(trimmed) {
            return None;
        }
        let nfc = match RelPath::parse(trimmed) {
            Ok(nfc) => nfc,
            Err(e) => {
                skipped.record(&obj.key, &e);
                return None;
            }
        };
        return Some(Entry {
            node_id: None,
            parent_id: None,
            raw_path: rship_core::types::raw_path_override(&nfc, trimmed),
            nfc_path: nfc,
            kind: EntryKind::Directory,
            size: 0,
            mtime_ns: s3_listed_mtime_ns(obj.last_modified_ns),
            ctime_ns: None,
            etag: obj.etag,
            checksum: None,
        });
    }

    let nfc = match RelPath::parse(rel_raw) {
        Ok(nfc) => nfc,
        Err(e) => {
            skipped.record(&obj.key, &e);
            return None;
        }
    };
    if nfc.is_root() {
        return None;
    }
    let raw_path = rship_core::types::raw_path_override(&nfc, rel_raw);
    let checksum = if etag_is_md5 {
        obj.etag
            .as_deref()
            .and_then(parse_single_part_md5_from_etag)
            .map(|hex| Checksum {
                kind: HashKind::Md5,
                hex,
            })
    } else {
        None
    };
    Some(Entry {
        node_id: None,
        parent_id: None,
        raw_path,
        nfc_path: nfc,
        kind: EntryKind::File,
        size: obj.size,
        mtime_ns: s3_listed_mtime_ns(obj.last_modified_ns),
        ctime_ns: None,
        etag: obj.etag,
        checksum,
    })
}

async fn list_prefix_split(
    backend: &S3Backend,
    search_prefix: &str,
    concurrency: usize,
    first_page: ListObjectsV2Page,
    tx: &mpsc::Sender<Result<Entry>>,
    skipped: &Arc<SkippedListingKeys>,
) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    let mut last_prefix = None;
    let join_error = |err| {
        Error::protocol(format!(
            "S3 sub-prefix listing task under `{search_prefix}` did not complete: {err}"
        ))
    };
    let mut cursor = ListCursor::Start;
    let mut first_page = Some(first_page);

    loop {
        if tx.is_closed() {
            return Ok(());
        }
        let page = match first_page.take() {
            Some(page) => page,
            None => {
                let (ct, v1_marker) = cursor.tokens();
                backend
                    .list_v2_page(search_prefix, Some("/"), ct, v1_marker, None)
                    .await?
            }
        };
        let next_cursor = advance_list_cursor(&cursor, &page)?;
        let etag_is_md5 = backend
            .listing_etag_is_md5(md5_etag_candidate(&page.objects))
            .await;

        for cp in page.common_prefixes {
            if cp == search_prefix || last_prefix.as_ref() == Some(&cp) {
                continue;
            }
            if tx.is_closed() {
                return Ok(());
            }
            if tasks.len() >= concurrency
                && let Some(joined) = tasks.join_next().await
            {
                joined.map_err(join_error)??;
            }
            last_prefix = Some(cp.clone());
            let b = backend.clone();
            let tx_c = tx.clone();
            let skipped_c = skipped.clone();
            tasks.spawn(async move {
                list_single_prefix(&b, &cp, true, false, None, &tx_c, &skipped_c).await
            });
        }
        for obj in page.objects {
            if tx.is_closed() {
                return Ok(());
            }
            if obj.key == search_prefix {
                continue;
            }
            let Some(rel_raw) = backend.strip_bucket_prefix(&obj.key).map(str::to_string) else {
                continue;
            };
            if rel_raw.is_empty() {
                continue;
            }
            if let Some(entry) =
                listed_object_to_entry(obj, &rel_raw, &mut DirDedupe::None, skipped, etag_is_md5)
                && tx.send(Ok(entry)).await.is_err()
            {
                return Ok(());
            }
        }

        match next_cursor {
            Some(next) => cursor = next,
            None => break,
        }
    }

    while let Some(joined) = tasks.join_next().await {
        joined.map_err(join_error)??;
    }
    Ok(())
}
