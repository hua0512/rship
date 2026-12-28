//! WebDAV RFC 4918 namespace operations: `PROPFIND` metadata and concurrent BFS listing,
//! reconciled `MKCOL`/`DELETE`/`COPY`/`MOVE`, and RFC 4331 storage quota (`about`).

use bytes::Bytes;
use futures::StreamExt;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use rship_core::backend::{
    BackendPath, DirPruner, EntryStream, ListOptions, StorageBackend, UploadInit,
};
use rship_core::path::RelPath;
use rship_core::state::{DstPrecondition, ScopeLocker};
use rship_core::types::{Entry, EntryKind, StorageQuota};
use rship_core::{Error, ErrorKind, Result};
use std::collections::{HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::mpsc;

use crate::common::http::{HttpResponse, PolicyDecision, ReconcileAction, StreamedResponse};
use crate::common::lock_unpoisoned;
use crate::webdav::xml::{DavPropItem, DavResponse, MultistatusParser, PROPFIND_QUOTA_BODY};

use super::{METHOD_COPY, METHOD_MOVE, WebdavBackend, dav_mutation_policy_decision};

struct BfsDir {
    raw_rel: String,
    nfc_rel: RelPath,
}

fn is_strict_descendant(parent: &RelPath, child: &RelPath) -> bool {
    if parent.is_root() {
        !child.is_root()
    } else {
        child
            .as_str()
            .strip_prefix(parent.as_str())
            .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// What a delete learned about its target from a `Depth: 1` `PROPFIND`.
struct DeleteProbe {
    has_children: bool,
    is_collection: bool,
    /// Strong ETag to send as `If-Match` (weak ETags never match `If-Match`).
    etag: Option<String>,
}

/// How a server-side `COPY` ended.
enum CopyOutcome {
    /// The server accepted it.
    Done,
    /// The response was lost, but the destination proves the copy landed.
    Reconciled(Entry),
    /// The server does not implement `COPY`.
    Unsupported,
}

enum DirOutcome {
    /// The collection was listed (or reported as unreadable); queue these subcollections.
    Continue(Vec<BfsDir>),
    /// The consumer dropped the stream, or an error ended the walk.
    Stop,
}

/// State shared by the listing tasks of one `list_with_options` call.
struct ListCtx {
    backend: WebdavBackend,
    tx: mpsc::Sender<Result<Entry>>,
    base_depth: usize,
    max_depth: Option<usize>,
    pruner: Option<DirPruner>,
}

/// Error a [`DirSink`] returns when the listing's consumer dropped the stream.
fn consumer_gone() -> Error {
    Error::cancelled("WebDAV listing consumer dropped the stream")
}

impl ListCtx {
    async fn list_dir(&self, dir: BfsDir) -> DirOutcome {
        let url = self.backend.dir_url_for_rel(&dir.raw_rel);
        let sink = DirSink {
            ctx: self,
            url: url.clone(),
            dir,
            state: StdMutex::new(SinkState::default()),
        };
        let res = self
            .backend
            .propfind_streaming(&url, "1", |streamed| sink.consume(streamed))
            .await;
        let send = |item| async { self.tx.send(item).await.is_ok() };
        match res {
            Ok(Some(())) => {
                DirOutcome::Continue(std::mem::take(&mut lock_unpoisoned(&sink.state).subdirs))
            }
            Ok(None) => {
                // Its parent listed it, so it existed: the listing is incomplete, not shorter.
                let err = Error::not_found(format!(
                    "WebDAV collection `{url}` vanished while it was being listed; the listing is incomplete"
                ));
                if send(Err(err)).await {
                    DirOutcome::Continue(Vec::new())
                } else {
                    DirOutcome::Stop
                }
            }
            Err(e) if e.kind() == ErrorKind::Cancelled && self.tx.is_closed() => DirOutcome::Stop,
            Err(e) => {
                let _ = send(Err(e)).await;
                DirOutcome::Stop
            }
        }
    }
}

/// Progress of one collection's listing, kept across the retries of its `PROPFIND`.
#[derive(Default)]
struct SinkState {
    /// Responses already processed (emitted) by an earlier attempt.
    emitted: u64,
    /// Digest of the hrefs of those responses, in order.
    emitted_digest: u64,
    /// Digest of the hrefs seen by the current attempt so far.
    attempt_digest: u64,
    /// The multistatus described the listed collection itself.
    self_seen: bool,
    /// Hrefs that did not map under the base path or lay outside the collection.
    unmapped: u64,
    /// Children whose properties the server refused.
    refused: u64,
    subdirs: Vec<BfsDir>,
}

fn chain_digest(prev: u64, response: &DavResponse) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    prev.hash(&mut h);
    response.item.href.hash(&mut h);
    response.is_ok().hash(&mut h);
    response.item.has_resource_type.hash(&mut h);
    response.item.is_collection.hash(&mut h);
    response.item.has_content_length.hash(&mut h);
    h.finish()
}

/// Turns one collection's streamed `Depth: 1` multistatus into listing items.
///
/// [`WebdavBackend::propfind_streaming`] re-runs [`Self::consume`] from the start of a
/// fresh response when the body fails in a retryable way. Responses an earlier attempt
/// already emitted are skipped by position, after checking that the new response repeats
/// them (same hrefs, type and property availability, compared by a running digest so memory stays
/// constant). If it does not, the listing of this collection fails instead of emitting
/// duplicates or gaps.
struct DirSink<'a> {
    ctx: &'a ListCtx,
    url: String,
    dir: BfsDir,
    state: StdMutex<SinkState>,
}

impl DirSink<'_> {
    async fn consume(&self, streamed: StreamedResponse) -> Result<()> {
        lock_unpoisoned(&self.state).attempt_digest = 0;
        let mut parser = MultistatusParser::new();
        let mut body = streamed.body;
        let mut index = 0u64;
        loop {
            // A body error (stall, reset) is returned as is: if retryable, the whole
            // request runs again and this attempt's responses are skipped by position.
            let done = match body.next().await {
                Some(chunk) => {
                    parser.feed(&chunk?)?;
                    false
                }
                None => {
                    parser.finish()?;
                    true
                }
            };
            while let Some(resp) = parser.next_response() {
                self.accept(index, resp).await?;
                index += 1;
            }
            if done {
                break;
            }
        }
        self.finish(index).await
    }

    async fn accept(&self, index: u64, resp: DavResponse) -> Result<()> {
        {
            let mut st = lock_unpoisoned(&self.state);
            st.attempt_digest = chain_digest(st.attempt_digest, &resp);
            if index < st.emitted {
                if index + 1 == st.emitted && st.attempt_digest != st.emitted_digest {
                    return Err(self.changed_on_retry());
                }
                return Ok(());
            }
        }
        self.process(resp).await?;
        let mut st = lock_unpoisoned(&self.state);
        st.emitted = index + 1;
        st.emitted_digest = st.attempt_digest;
        Ok(())
    }

    fn changed_on_retry(&self) -> Error {
        Error::protocol(format!(
            "WebDAV listing of `{}` changed while its PROPFIND was retried; the listing is incomplete",
            self.url
        ))
    }

    async fn send(&self, item: Result<Entry>) -> Result<()> {
        self.ctx.tx.send(item).await.map_err(|_| consumer_gone())
    }

    async fn process(&self, resp: DavResponse) -> Result<()> {
        let dir = &self.dir;
        let href = resp.item.href.as_str();
        let mapped = self.ctx.backend.href_to_rel(href);
        let (raw_rel, nfc_rel) = match mapped {
            Some((_, ref rel)) if *rel == dir.nfc_rel => {
                if !resp.is_ok() || !resp.item.has_resource_type || !resp.item.is_collection {
                    return Err(Error::protocol(format!(
                        "WebDAV did not confirm collection `{href}` (status {:?}); the listing is incomplete",
                        resp.failed_status
                    )));
                }
                lock_unpoisoned(&self.state).self_seen = true;
                return Ok(());
            }
            Some((raw, rel)) if is_strict_descendant(&dir.nfc_rel, &rel) => (raw, rel),
            other => {
                let first = {
                    let mut st = lock_unpoisoned(&self.state);
                    st.unmapped += 1;
                    st.unmapped == 1
                };
                if first {
                    let msg = if other.is_some() {
                        format!(
                            "WebDAV href `{href}` in the listing of `{}` lies outside that collection; the listing is incomplete",
                            self.url
                        )
                    } else {
                        format!(
                            "WebDAV href `{href}` in the listing of `{}` is not a path under the configured base path `{}`; \
                             a reverse proxy that rewrites the path prefix, or a remote URL whose case or Unicode spelling \
                             differs from the server's own, causes this. The listing is incomplete",
                            self.url,
                            self.ctx.backend.decoded_base_path()
                        )
                    };
                    self.send(Err(Error::protocol(msg))).await?;
                }
                return Ok(());
            }
        };
        if !resp.is_ok() {
            let first = {
                let mut st = lock_unpoisoned(&self.state);
                st.refused += 1;
                st.refused == 1
            };
            if first {
                let status = resp
                    .failed_status
                    .map_or_else(|| "no status".to_string(), |c| format!("HTTP {c}"));
                self.send(Err(Error::protocol(format!(
                    "WebDAV server returned no properties for `{href}` ({status}); the listing is incomplete"
                ))))
                .await?;
            }
            return Ok(());
        }
        let rel_depth = nfc_rel
            .segments()
            .count()
            .saturating_sub(self.ctx.base_depth);
        if self.ctx.max_depth.is_some_and(|limit| rel_depth > limit) {
            return Ok(());
        }
        let is_dir = resp.item.is_collection;
        if is_dir && self.ctx.pruner.as_ref().is_some_and(|p| p(&nfc_rel)) {
            return Ok(());
        }
        if is_dir {
            self.ctx.backend.note_listed_dir(&raw_rel, &nfc_rel);
        }
        let bp = BackendPath::new(&raw_rel, nfc_rel.clone(), None);
        self.send(dav_item_entry(&bp, resp.item)).await?;
        if is_dir && self.ctx.max_depth.is_none_or(|limit| rel_depth < limit) {
            lock_unpoisoned(&self.state)
                .subdirs
                .push(BfsDir { raw_rel, nfc_rel });
        }
        Ok(())
    }

    /// End of a complete multistatus document of `count` responses.
    async fn finish(&self, count: u64) -> Result<()> {
        let (self_seen, unmapped, refused) = {
            let st = lock_unpoisoned(&self.state);
            if count < st.emitted {
                return Err(self.changed_on_retry());
            }
            (st.self_seen, st.unmapped, st.refused)
        };
        if !self_seen {
            self.send(Err(Error::protocol(format!(
                "WebDAV PROPFIND of `{}` did not describe the collection itself (expected under the base path `{}`); \
                 the listing is incomplete",
                self.url,
                self.ctx.backend.decoded_base_path()
            ))))
            .await?;
        }
        if unmapped > 1 {
            self.send(Err(Error::protocol(format!(
                "{} more hrefs in the listing of `{}` could not be mapped into it",
                unmapped - 1,
                self.url
            ))))
            .await?;
        }
        if refused > 1 {
            self.send(Err(Error::protocol(format!(
                "the WebDAV server returned no properties for {} more children of `{}`",
                refused - 1,
                self.url
            ))))
            .await?;
        }
        Ok(())
    }
}

impl WebdavBackend {
    pub(super) async fn stat_impl(&self, path: &BackendPath) -> Result<Option<Entry>> {
        let raw_rel = path.raw_path();
        let is_dir = path.kind == Some(EntryKind::Directory)
            || path.nfc_path.is_root()
            || lock_unpoisoned(&self.inner.known_dirs).contains(path.nfc_path.as_str());
        let url = if is_dir {
            self.dir_url_for_rel(raw_rel)
        } else {
            self.url_for_rel(raw_rel)
        };
        self.propfind_one(&url)
            .await?
            .map(|item| dav_item_entry(path, item))
            .transpose()
    }

    /// List `prefix` breadth-first, up to 8 collections at a time.
    ///
    /// - A `Depth: 0` probe checks the start collection first: a missing root or prefix
    ///   component fails this call with `NotFound` (C1); a response that does not describe
    ///   the requested collection (a reverse proxy rewriting the path prefix, a base URL
    ///   spelled differently from the server's hrefs) is a configuration error naming the
    ///   href and the expected base. A start path that is not a collection lists as empty.
    /// - Each collection's `Depth: 1` multistatus is parsed as it streams in and its
    ///   entries are emitted response by response, so memory does not grow with the
    ///   directory's size.
    /// - Anything the server returned that the listing cannot represent becomes an `Err`
    ///   item (listing incomplete), never a silent skip: a collection that vanished after
    ///   its parent listed it, a multistatus that omits the collection itself, an href
    ///   that does not map under the base path or lies outside the listed collection, and
    ///   a child whose properties were refused (`403`, `423`, ...).
    pub(super) async fn list_with_options_impl(
        &self,
        prefix: &RelPath,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        if !self.probe_listing_root(prefix).await? {
            return Ok(Box::pin(futures::stream::empty()));
        }
        // The start collection exists, and so do its ancestors.
        let mut existing = Some(prefix.clone());
        while let Some(dir) = existing.filter(|d| !d.is_root()) {
            self.note_listed_dir(dir.as_str(), &dir);
            existing = dir.parent();
        }
        let effective_max_depth = options.effective_max_depth();
        if effective_max_depth == Some(0) {
            return Ok(Box::pin(futures::stream::empty()));
        }

        let (tx, rx) = mpsc::channel::<Result<Entry>>(256);
        let ctx = Arc::new(ListCtx {
            backend: self.clone(),
            tx,
            base_depth: prefix.segments().count(),
            max_depth: effective_max_depth,
            pruner: options.dir_pruner().cloned(),
        });
        let start_rel = prefix.clone();

        tokio::spawn(async move {
            const MAX_LIST_CONCURRENCY: usize = 8;

            let mut visited: HashSet<RelPath> = HashSet::new();
            visited.insert(start_rel.clone());

            let mut queue: VecDeque<BfsDir> = VecDeque::new();
            queue.push_back(BfsDir {
                raw_rel: start_rel.as_str().to_string(),
                nfc_rel: start_rel,
            });
            let mut in_flight: tokio::task::JoinSet<DirOutcome> = tokio::task::JoinSet::new();

            loop {
                if ctx.tx.is_closed() {
                    in_flight.abort_all();
                    return;
                }
                while in_flight.len() < MAX_LIST_CONCURRENCY {
                    let Some(dir) = queue.pop_front() else {
                        break;
                    };
                    let ctx = Arc::clone(&ctx);
                    in_flight.spawn(async move { ctx.list_dir(dir).await });
                }
                let Some(joined) = in_flight.join_next().await else {
                    break;
                };
                match joined {
                    Ok(DirOutcome::Continue(subdirs)) => {
                        for dir in subdirs {
                            if visited.insert(dir.nfc_rel.clone()) {
                                queue.push_back(dir);
                            }
                        }
                    }
                    Ok(DirOutcome::Stop) => {
                        in_flight.abort_all();
                        return;
                    }
                    Err(e) => {
                        let _ = ctx
                            .tx
                            .send(Err(Error::protocol(format!(
                                "WebDAV list task failed: {e}"
                            ))))
                            .await;
                        in_flight.abort_all();
                        return;
                    }
                }
            }
        });

        Ok(crate::common::rx_to_entry_stream(rx))
    }

    /// C1 probe of a listing's start collection (`Depth: 0`). `Ok(true)` when it is a
    /// collection, `Ok(false)` when it is a file; `NotFound` when it does not exist.
    async fn probe_listing_root(&self, prefix: &RelPath) -> Result<bool> {
        let url = self.dir_url_for_rel(prefix.as_str());
        let not_found = || {
            Error::not_found(if prefix.is_root() {
                format!("WebDAV root `{url}` does not exist")
            } else {
                format!("WebDAV collection `{url}` does not exist")
            })
        };
        let Some(responses) = self.propfind_responses(&url, "0").await? else {
            return Err(not_found());
        };
        let mut other_href = None;
        for resp in responses {
            match self.href_to_rel(&resp.item.href) {
                Some((_, rel)) if rel == *prefix => {
                    if resp.is_ok() {
                        require_resource_type(&resp.item)?;
                        return Ok(resp.item.is_collection);
                    }
                    return Err(match resp.failed_status {
                        Some(404 | 410) => not_found(),
                        Some(code @ (401 | 403)) => Error::permission_denied(format!(
                            "WebDAV server refused the properties of `{url}` (HTTP {code})"
                        )),
                        code => Error::protocol(format!(
                            "WebDAV server returned no properties for `{url}` (status {code:?})"
                        )),
                    });
                }
                _ => {
                    other_href.get_or_insert(resp.item.href);
                }
            }
        }
        Err(Error::config(match other_href {
            Some(href) => format!(
                "WebDAV PROPFIND of `{url}` answered for `{href}`, which is not that collection \
                 under the configured base path `{}`. A reverse proxy that rewrites the path \
                 prefix, or a remote URL whose case or Unicode spelling differs from the \
                 server's own, causes this; set the remote's `url` to the path the server reports",
                self.decoded_base_path()
            ),
            None => format!("WebDAV PROPFIND of `{url}` returned an empty multistatus"),
        }))
    }

    /// Create `path` and its ancestors, trusting the ones `known_dirs` says exist.
    pub(super) async fn mkdir_impl(&self, path: &RelPath) -> Result<()> {
        if path.is_root() || lock_unpoisoned(&self.inner.known_dirs).contains(path.as_str()) {
            return Ok(());
        }
        let mut acc = String::new();
        for seg in path.segments() {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            if lock_unpoisoned(&self.inner.known_dirs).contains(&acc) {
                continue;
            }
            let _guard = self.inner.mkdir_lock.acquire(&acc).await?;
            if lock_unpoisoned(&self.inner.known_dirs).contains(&acc) {
                // Another creator just confirmed this segment while we waited.
                continue;
            }
            let url = self.dir_url_for_rel(&acc);
            self.mkcol_reconciled("MKCOL", &url).await?;
            lock_unpoisoned(&self.inner.known_dirs).insert(acc.clone());
        }
        Ok(())
    }

    /// An explicit mkdir: `path` exists afterwards, even if it or an ancestor in
    /// `known_dirs` was removed outside this backend.
    ///
    /// Only `path` itself is checked up front. The server reports a missing ancestor by
    /// refusing the `MKCOL` (`409`, RFC 4918 9.3.1), and only then is the whole chain
    /// created again, so a directory below cached ancestors costs one request.
    pub(super) async fn mkdir_verified(&self, path: &RelPath) -> Result<()> {
        if lock_unpoisoned(&self.inner.known_dirs).contains(path.as_str()) {
            let _guard = self.inner.mkdir_lock.acquire(path.as_str()).await?;
            match self.probe_listing_root(path).await {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    self.forget_known_dirs(path);
                    return Err(Error::conflict(format!(
                        "WebDAV mkdir blocked by file `{path}`"
                    )));
                }
                Err(err) if err.kind == ErrorKind::NotFound => self.forget_known_dirs(path),
                Err(err) => return Err(err),
            }
        }
        match self.mkdir_impl(path).await {
            Err(err) if is_missing_parent(&err) => {
                self.evict_known_dir_chain(path);
                self.mkdir_impl(path).await
            }
            other => other,
        }
    }

    /// Delete one file or one empty collection, never recursively (C2).
    ///
    /// RFC 4918 `DELETE` of a collection removes everything below it, with no emptiness
    /// check. So every delete first runs a `Depth: 1` `PROPFIND` of the target, whatever
    /// `path.kind` says: two or more `<response>` elements mean the target has children,
    /// counted before any listing filter (refused, unmappable or hidden entries all count),
    /// and the delete fails with `DirectoryNotEmpty`.
    ///
    /// The `DELETE` then carries `If-Match` with the strong ETag that probe returned, so a
    /// target that changed in between (a child added to a collection whose ETag reflects
    /// its members, as on Nextcloud/ownCloud and Apache `mod_dav_fs`; a file replaced by a
    /// directory) fails with `412` and is probed again. Residual window: on a server whose
    /// collections have no ETag, or an ETag that ignores children, a child created between
    /// the probe and the `DELETE` (one round trip) is deleted with the collection.
    pub(super) async fn delete_impl(&self, path: &BackendPath) -> Result<()> {
        if path.nfc_path.is_root() {
            return Ok(());
        }
        let raw_rel = path.raw_path();
        // A server whose `If-Match` rejects the ETag its own PROPFIND reported would fail
        // every conditional delete: after a 412 on an unchanged ETag, go unconditional.
        let mut rejected_etag: Option<String> = None;
        let mut conditional = true;
        for _ in 0..4 {
            let Some(probe) = self.delete_probe(path).await? else {
                self.forget_known_dirs(&path.nfc_path);
                return Ok(());
            };
            let url = if probe.is_collection {
                self.dir_url_for_rel(raw_rel)
            } else {
                self.url_for_rel(raw_rel)
            };
            if probe.has_children {
                return Err(Error::directory_not_empty(format!(
                    "WebDAV collection `{url}` is not empty"
                )));
            }
            if rejected_etag.is_some() && rejected_etag == probe.etag {
                conditional = false;
            }
            let if_match = probe.etag.clone().filter(|_| conditional);
            match self
                .delete_reconciled_if_match("DELETE", &url, if_match.as_deref(), Some(path))
                .await
            {
                Ok(()) => {
                    self.forget_known_dirs(&path.nfc_path);
                    return Ok(());
                }
                Err(e)
                    if if_match.is_some()
                        && e.kind == ErrorKind::PreconditionFailed
                        && e.message().contains("HTTP 412") =>
                {
                    rejected_etag = probe.etag;
                }
                Err(e) => return Err(e),
            }
        }
        Err(Error::precondition_failed(format!(
            "WebDAV `{}` kept changing while it was being deleted",
            self.url_for_rel(raw_rel)
        )))
    }

    fn forget_known_dirs(&self, rel: &RelPath) {
        let mut dirs = lock_unpoisoned(&self.inner.known_dirs);
        let target = rel.as_str();
        let prefix = format!("{target}/");
        dirs.retain(|d| d != target && !d.starts_with(&prefix));
    }

    /// `Depth: 1` probe before a delete. `None` when the target does not exist.
    async fn delete_probe(&self, path: &BackendPath) -> Result<Option<DeleteProbe>> {
        let raw_rel = path.raw_path();
        let prefer_dir = path.kind == Some(EntryKind::Directory)
            || lock_unpoisoned(&self.inner.known_dirs).contains(path.nfc_path.as_str());
        let first_url = if prefer_dir {
            self.dir_url_for_rel(raw_rel)
        } else {
            self.url_for_rel(raw_rel)
        };
        let res = match self.delete_probe_at(&first_url, path).await {
            // Strict servers (nginx) answer `409` for a collection addressed without its
            // trailing slash.
            Err(e)
                if !prefer_dir
                    && e.kind == ErrorKind::PreconditionFailed
                    && e.message().contains("HTTP 409") =>
            {
                self.delete_probe_at(&self.dir_url_for_rel(raw_rel), path)
                    .await
            }
            other => other,
        }?;
        Ok(res)
    }

    async fn delete_probe_at(&self, url: &str, path: &BackendPath) -> Result<Option<DeleteProbe>> {
        let probe = self
            .propfind_streaming(url, "1", |streamed| async move {
                let mut parser = MultistatusParser::new();
                let mut body = streamed.body;
                let mut count = 0usize;
                let mut first: Option<DavResponse> = None;
                loop {
                    let done = match body.next().await {
                        Some(chunk) => {
                            parser.feed(&chunk?)?;
                            false
                        }
                        None => {
                            parser.finish()?;
                            true
                        }
                    };
                    while let Some(resp) = parser.next_response() {
                        count += 1;
                        first.get_or_insert(resp);
                    }
                    // A second response is a child: no need to read the rest.
                    if done || count >= 2 {
                        break;
                    }
                }
                Ok((count, first))
            })
            .await?;
        let Some((count, first)) = probe else {
            return Ok(None);
        };
        if count >= 2 {
            return Ok(Some(DeleteProbe {
                has_children: true,
                is_collection: true,
                etag: None,
            }));
        }
        let Some(only) = first else {
            return Err(Error::protocol(format!(
                "WebDAV PROPFIND of `{url}` returned an empty multistatus; refusing to delete what cannot be checked"
            )));
        };
        // The one response must describe the target itself: a multistatus that omitted
        // it and listed a single child would otherwise look empty.
        if self
            .href_to_rel(&only.item.href)
            .is_none_or(|(_, rel)| rel != path.nfc_path)
        {
            return Err(Error::protocol(format!(
                "WebDAV PROPFIND of `{url}` described `{}` instead of the target (base path `{}`); \
                 refusing to delete what cannot be checked",
                only.item.href,
                self.decoded_base_path()
            )));
        }
        if !only.is_ok() || !only.item.has_resource_type {
            return Err(Error::protocol(format!(
                "WebDAV PROPFIND of `{url}` did not confirm the resource type (status {:?}), refusing to delete",
                only.failed_status
            )));
        }
        if let Some(kind) = path.kind
            && (kind == EntryKind::Directory) != only.item.is_collection
        {
            return Err(Error::conflict(format!(
                "WebDAV resource type changed at `{url}`"
            )));
        }
        Ok(Some(DeleteProbe {
            has_children: false,
            is_collection: only.item.is_collection,
            etag: only
                .item
                .etag
                .filter(|e| !e.starts_with("W/") && !e.is_empty()),
        }))
    }

    pub(super) async fn reconcile_delete(
        &self,
        url: &str,
        path: &BackendPath,
        err: Error,
    ) -> Result<ReconcileAction<()>> {
        let Some(probe) = self.delete_probe_at(url, path).await? else {
            return Ok(ReconcileAction::Resolved(()));
        };
        if probe.has_children {
            return Ok(ReconcileAction::Fail(Error::directory_not_empty(format!(
                "WebDAV collection `{url}` is not empty"
            ))));
        }
        Ok(ReconcileAction::Retry(err))
    }

    pub(super) fn can_server_side_copy_from_impl(&self, src_endpoint: &str) -> bool {
        src_endpoint == self.inner.identity && !self.inner.copy_unsupported.load(Ordering::Relaxed)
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
        match self.copy_once(src_path, init).await {
            Err(err) if self.forget_missing_parent(&err, &init.dst_path) => {
                self.copy_once(src_path, init).await
            }
            other => other,
        }
    }

    /// One `COPY` of `src_path` to `init.dst_path`; `None` when the server has no `COPY`.
    async fn copy_once(&self, src_path: &BackendPath, init: &UploadInit) -> Result<Option<Entry>> {
        self.ensure_parent_dirs(&init.dst_path).await?;
        let src_rel = src_path.raw_path();
        let src_url = self.url_for_rel(src_rel);
        let dst_url = self.url_for_rel(init.dst_path.as_str());

        let overwrite = if matches!(init.precondition, DstPrecondition::Absent) {
            "F"
        } else {
            "T"
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("destination"),
            HeaderValue::from_str(&dst_url)
                .map_err(|e| Error::protocol(format!("invalid Destination header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("overwrite"),
            HeaderValue::from_static(overwrite),
        );

        let policy_cfg = self.control_retry_config(true);
        let dst_bp = BackendPath::from_rel(init.dst_path.clone());
        // Snapshot the destination BEFORE the COPY: reconcile must prove the destination
        // changed since then. With `Any`/`Absent` (e.g. `--backup-dir` archives), a stale
        // same-size file already sitting there is otherwise indistinguishable from our result,
        // and the engine would go on to overwrite or delete the only current copy.
        //
        // `Absent` needs no request: the planner saw nothing there, and `Overwrite: F` keeps
        // the server from replacing a file created since.
        let dst_before = if matches!(init.precondition, DstPrecondition::Absent) {
            None
        } else {
            self.propfind_one(&dst_url).await?.map(DavFingerprint::of)
        };
        let outcome = self
            .execute_reconcile_control(
                "COPY",
                &src_url,
                &policy_cfg,
                |active_src_url| {
                    self.build_control_request(
                        METHOD_COPY.clone(),
                        active_src_url,
                        &headers,
                        Bytes::new(),
                    )
                },
                |resp: HttpResponse| {
                    if matches!(
                        resp.status,
                        StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
                    ) {
                        return PolicyDecision::Ok(CopyOutcome::Unsupported);
                    }
                    dav_mutation_policy_decision("COPY", resp, false, |_| CopyOutcome::Done)
                },
                |err, active_src_url| {
                    let dst_bp = dst_bp.clone();
                    let precondition = init.precondition.clone();
                    let dst_before = dst_before.clone();
                    let dst_url = dst_url.clone();
                    async move {
                        let Some(dst_now) = self.propfind_one(&dst_url).await? else {
                            // Nothing at the destination: the COPY did not land.
                            return Ok(ReconcileAction::Retry(err));
                        };
                        if dst_now.is_collection {
                            return Ok(ReconcileAction::Fail(err));
                        }
                        let fingerprint = DavFingerprint::of(dst_now.clone());
                        if dst_before.as_ref() == Some(&fingerprint) {
                            // Unchanged since before the COPY (same ETag, mtime and size): the
                            // file there is the pre-existing one, not our result.
                            return Ok(ReconcileAction::Retry(err));
                        }
                        // The destination changed; it must also match the source. WebDAV servers
                        // assign a fresh ETag (and often mtime) to the copy, so the comparable
                        // evidence is the size.
                        let Some(src_now) = self.propfind_one(&active_src_url).await? else {
                            return Ok(ReconcileAction::Fail(err));
                        };
                        if !src_now.is_collection
                            && src_now.content_length == dst_now.content_length
                        {
                            return Ok(ReconcileAction::Resolved(CopyOutcome::Reconciled(
                                dav_item_entry(&dst_bp, dst_now)?,
                            )));
                        }
                        // Another writer replaced the destination concurrently.
                        match precondition {
                            // We were asked to replace whatever is there: COPY again.
                            DstPrecondition::Any => Ok(ReconcileAction::Retry(err)),
                            _ => Ok(ReconcileAction::Fail(err)),
                        }
                    }
                },
            )
            .await?;

        match outcome {
            CopyOutcome::Reconciled(entry) => return Ok(Some(entry)),
            CopyOutcome::Unsupported => {
                tracing::debug!(
                    remote = %self.inner.cfg.remote_name,
                    "WebDAV server has no COPY; files are streamed instead"
                );
                self.inner.copy_unsupported.store(true, Ordering::Relaxed);
                return Ok(None);
            }
            CopyOutcome::Done => {}
        }
        if let Some(entry) = self.stat(&dst_bp).await? {
            return Ok(Some(entry));
        }
        Ok(Some(Entry {
            node_id: None,
            parent_id: None,
            raw_path: None,
            nfc_path: init.dst_path.clone(),
            kind: EntryKind::File,
            size: init.total_size,
            mtime_ns: init.src_mtime_ns,
            ctime_ns: None,
            etag: None,
            checksum: None,
        }))
    }

    /// Depth-0 `PROPFIND` of `url`, or `None` when it does not exist.
    async fn propfind_one(&self, url: &str) -> Result<Option<DavPropItem>> {
        let Some(mut responses) = self.propfind_responses(url, "0").await? else {
            return Ok(None);
        };
        let Some(response) = responses.pop().filter(|_| responses.is_empty()) else {
            return Err(Error::protocol(format!(
                "WebDAV depth-0 PROPFIND of `{url}` did not describe exactly one resource"
            )));
        };
        if !response.is_ok() {
            return match response.failed_status {
                Some(404 | 410) if response.response_status_ok == Some(false) => Ok(None),
                Some(401 | 403) => Err(Error::permission_denied(format!(
                    "WebDAV refused properties of `{url}`"
                ))),
                status => Err(Error::protocol(format!(
                    "WebDAV returned no usable properties for `{url}` (status {status:?})"
                ))),
            };
        }
        require_entry_properties(response.item).map(Some)
    }

    pub(super) async fn rename_impl(&self, path: &BackendPath, new_name: &str) -> Result<Entry> {
        if new_name.is_empty()
            || new_name == "."
            || new_name == ".."
            || new_name.contains('/')
            || new_name.contains('\\')
        {
            return Err(Error::invalid_path(format!(
                "invalid rename target `{new_name}` (must be a single filename within the same directory)"
            )));
        }
        if path.nfc_path.is_root() {
            return Err(Error::invalid_path("cannot rename WebDAV root directory"));
        }

        let raw_src = path.raw_path();
        let raw_dst = match raw_src.rsplit_once('/') {
            Some((raw_parent, _)) if !raw_parent.is_empty() => format!("{raw_parent}/{new_name}"),
            _ => new_name.to_string(),
        };
        let new_rel = RelPath::parse(&raw_dst)?;
        let is_dir = path.kind == Some(EntryKind::Directory)
            || lock_unpoisoned(&self.inner.known_dirs).contains(path.nfc_path.as_str());
        let src_url = if is_dir {
            self.dir_url_for_rel(raw_src)
        } else {
            self.url_for_rel(raw_src)
        };
        let dst_url = if is_dir {
            self.dir_url_for_rel(&raw_dst)
        } else {
            self.url_for_rel(&raw_dst)
        };
        let dst_bp = BackendPath::new(&raw_dst, new_rel, None).with_kind(path.kind);

        if src_url == dst_url {
            return self.stat(path).await?.ok_or_else(|| {
                Error::not_found(format!("WebDAV object `{}` not found", path.nfc_path))
            });
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("destination"),
            HeaderValue::from_str(&dst_url)
                .map_err(|e| Error::protocol(format!("invalid Destination header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("overwrite"),
            HeaderValue::from_static("T"),
        );

        let policy_cfg = self.control_retry_config(false);
        let reconciled = self
            .execute_reconcile_control(
                "MOVE(rename)",
                &src_url,
                &policy_cfg,
                |active_src_url| {
                    self.build_control_request(
                        METHOD_MOVE.clone(),
                        active_src_url,
                        &headers,
                        Bytes::new(),
                    )
                },
                |resp: HttpResponse| {
                    dav_mutation_policy_decision("MOVE(rename)", resp, false, |_| None)
                },
                |err, _| {
                    let src_bp = path.clone();
                    let dst_bp = dst_bp.clone();
                    async move {
                        let src_entry = self.stat(&src_bp).await?;
                        let dst_entry = self.stat(&dst_bp).await?;
                        match (src_entry, dst_entry) {
                            (None, Some(dst)) => Ok(ReconcileAction::Resolved(Some(dst))),
                            (Some(_), None) => Ok(ReconcileAction::Retry(err)),
                            (Some(src), Some(dst))
                                if src.kind != dst.kind
                                    || (src.kind == EntryKind::File && src.size != dst.size) =>
                            {
                                Ok(ReconcileAction::Retry(err))
                            }
                            _ => Ok(ReconcileAction::Fail(err)),
                        }
                    }
                },
            )
            .await?;

        {
            let mut dirs = lock_unpoisoned(&self.inner.known_dirs);
            let target = path.nfc_path.as_str();
            let prefix = format!("{target}/");
            dirs.retain(|d| d != target && !d.starts_with(&prefix));
        }

        if let Some(entry) = reconciled {
            return Ok(entry);
        }
        self.stat(&dst_bp).await?.ok_or_else(|| {
            Error::not_found(format!(
                "WebDAV renamed destination `{}` not found after MOVE",
                dst_bp.nfc_path
            ))
        })
    }

    pub(super) async fn about_impl(&self) -> Result<Option<StorageQuota>> {
        let Some(items) = self
            .propfind(&self.dir_url_for_rel(""), "0", PROPFIND_QUOTA_BODY, true)
            .await?
        else {
            return Ok(None);
        };
        let Some(first) = items.into_iter().next() else {
            return Ok(None);
        };
        if first.quota_available_bytes.is_none() && first.quota_used_bytes.is_none() {
            return Ok(None);
        }
        let total = match (first.quota_used_bytes, first.quota_available_bytes) {
            (Some(u), Some(a)) => Some(u.saturating_add(a)),
            _ => None,
        };
        Ok(Some(StorageQuota {
            total_bytes: total,
            used_bytes: first.quota_used_bytes,
            free_bytes: first.quota_available_bytes,
            trashed_bytes: None,
        }))
    }
}

/// What a WebDAV server reports about a file that changes on every write.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DavFingerprint {
    etag: Option<String>,
    last_modified_ns: i64,
    size: u64,
    is_collection: bool,
}

impl DavFingerprint {
    fn of(item: DavPropItem) -> Self {
        Self {
            etag: item.etag,
            last_modified_ns: item.last_modified_ns,
            size: item.content_length,
            is_collection: item.is_collection,
        }
    }
}

/// Whether a request that creates `path` failed because its parent does not exist. RFC 4918
/// asks for `409`; some servers answer `404`.
fn is_missing_parent(err: &Error) -> bool {
    err.kind == ErrorKind::NotFound
        || (err.kind == ErrorKind::PreconditionFailed && err.message().contains("HTTP 409"))
}

fn require_resource_type(item: &DavPropItem) -> Result<()> {
    if !item.has_resource_type {
        return Err(Error::protocol(format!(
            "WebDAV resource `{}` has no successful resourcetype property",
            item.href
        )));
    }
    Ok(())
}

fn require_entry_properties(item: DavPropItem) -> Result<DavPropItem> {
    require_resource_type(&item)?;
    if !item.is_collection && !item.has_content_length {
        return Err(Error::protocol(format!(
            "WebDAV file `{}` has no valid getcontentlength",
            item.href
        )));
    }
    Ok(item)
}

fn dav_item_entry(path: &BackendPath, item: DavPropItem) -> Result<Entry> {
    let item = require_entry_properties(item)?;
    Ok(Entry {
        node_id: None,
        parent_id: None,
        raw_path: path.raw_path.clone(),
        nfc_path: path.nfc_path.clone(),
        kind: if item.is_collection {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
        size: if item.is_collection {
            0
        } else {
            item.content_length
        },
        mtime_ns: item.last_modified_ns,
        ctime_ns: None,
        etag: item.etag,
        checksum: None,
    })
}
