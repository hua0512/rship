//! Commits of closed upload sessions through one bounded queue per backend.
//!
//! Cancellation before dispatch drops that item. Once sent, the RPC runs to completion for
//! the remaining waiters. The queue never sends a batch again after an ambiguous failure:
//! each waiter first looks for its own file ([`DropboxBackend::commit_closed_session`]).
use super::transfer::{build_commit_info, uploaded_file_from_fields};
use super::{
    DbxOutcome, DropboxApiError, DropboxBackend, DropboxCall, DropboxInner, DropboxMeta,
    classify_api_error, classify_dropbox_error, classify_dropbox_rpc_response,
    unicode_eq_ignore_case,
};
use crate::common::http::{Idempotency, ReconcileAction};
use crate::common::lock_unpoisoned;
use crate::dropbox::config::DropboxConfig;
use http::{HeaderMap, StatusCode};
use rship_core::state::OperationRecord;
use rship_core::types::Entry;
use rship_core::{Error, ErrorKind, Result};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout_at};

const FINISH_BATCH: &str = "files/upload_session/finish_batch_v2";
const FINISH_BATCH_CONTEXT: &str = "Dropbox finish_batch_v2";

pub(super) struct Pending {
    arg: Value,
    reply: oneshot::Sender<CommitResult<DropboxMeta>>,
}

type CommitResult<T> = std::result::Result<T, CommitFailure>;

/// Why a queued commit did not return the committed file.
struct CommitFailure {
    error: Error,
    /// Dropbox may have committed the file all the same.
    unknown_outcome: bool,
}

impl CommitFailure {
    fn unknown(error: Error) -> Self {
        Self {
            error,
            unknown_outcome: true,
        }
    }

    fn rejected(error: Error) -> Self {
        Self {
            error,
            unknown_outcome: false,
        }
    }

    /// The same failure for another waiter of the batch.
    fn share(&self) -> Self {
        let mut error = Error::new(self.error.kind, self.error.retry, self.error.message());
        error.retry_after = self.error.retry_after;
        error.retries_exhausted = self.error.retries_exhausted;
        Self {
            error,
            unknown_outcome: self.unknown_outcome,
        }
    }
}

/// What tells this upload's file from any other file at its destination.
pub(super) struct ExpectedFile {
    pub(super) size: u64,
    /// `content_hash` of the uploaded bytes, when this process sent all of them.
    pub(super) content_hash: Option<String>,
    pub(super) client_modified: Option<String>,
    /// Revision at the destination before the commit. Proves a commit when the hash is unknown.
    pub(super) rev_before: Option<String>,
}

impl ExpectedFile {
    /// Whether Dropbox's reply to our own commit describes the bytes we sent.
    fn matches_reply(&self, meta: &DropboxMeta) -> bool {
        meta.size == Some(self.size)
            && meta.rev.is_some()
            && self
                .content_hash
                .as_ref()
                .is_none_or(|h| meta.content_hash.as_ref() == Some(h))
    }

    /// Whether a file found at the destination can only come from our commit.
    pub(super) fn is_proven_by(&self, meta: &DropboxMeta) -> bool {
        meta.tag == "file"
            && self.matches_reply(meta)
            && self
                .client_modified
                .as_ref()
                .is_none_or(|cm| meta.client_modified.as_ref() == Some(cm))
            && (self.content_hash.is_some() || meta.rev != self.rev_before)
    }
}

impl DropboxBackend {
    /// Commit a session that is closed and holds the whole file.
    ///
    /// The bytes are never sent again from here. A busy Dropbox or a lost reply repeats only
    /// the commit, and after a lost reply only when the destination does not show the file.
    pub(super) async fn commit_closed_session(
        &self,
        op: &OperationRecord,
        session_id: &str,
        api_path: &str,
        expected: &ExpectedFile,
    ) -> Result<Entry> {
        let arg = commit_arg(op, session_id, api_path, expected.size);
        let cfg = &self.inner.cfg;
        let limiter = &self.inner.control_limiter;
        let mut maybe_committed = false;
        let mut attempt = 0;
        loop {
            let CommitFailure {
                error,
                unknown_outcome,
            } = match self.enqueue(arg.clone()).await {
                Ok(meta) => return self.committed_entry(meta, api_path, expected).await,
                Err(failure) => failure,
            };
            maybe_committed |= unknown_outcome;
            if maybe_committed
                && let Some(meta) = self.get_meta(api_path).await?
                && expected.is_proven_by(&meta)
            {
                return self.committed_entry(meta, api_path, expected).await;
            }
            if !error.is_retryable() {
                return Err(error);
            }
            if attempt >= cfg.max_retries
                || !limiter.try_acquire_retry_quota(error.kind == ErrorKind::Timeout)
            {
                // The session keeps its bytes, so the next run only has to commit it.
                return Err(error.with_retries_exhausted());
            }
            attempt += 1;
            let delay = limiter.backoff_delay(
                attempt,
                cfg.base_retry_delay,
                cfg.max_retry_delay,
                error.retry_after,
            );
            limiter.sleep(delay).await;
        }
    }

    /// Accept `meta` as the file committed at `api_path`.
    ///
    /// Dropbox ignores case and reports existing folders with the casing they already have.
    /// A result for another path says nothing about ours, so it must not be an integrity
    /// error: the engine would delete whatever is at our path.
    async fn committed_entry(
        &self,
        meta: DropboxMeta,
        api_path: &str,
        expected: &ExpectedFile,
    ) -> Result<Entry> {
        let reported = meta.path_display.as_deref().unwrap_or(&meta.path_lower);
        let meta = if unicode_eq_ignore_case(reported, api_path) {
            meta
        } else {
            match self.get_meta(api_path).await? {
                Some(own) if expected.is_proven_by(&own) => own,
                _ => {
                    return Err(Error::protocol(format!(
                        "Dropbox answered the commit of `{api_path}` with the file `{reported}`"
                    )));
                }
            }
        };
        if !expected.matches_reply(&meta) {
            return Err(Error::integrity(
                "Dropbox batch size, revision or content hash mismatch",
            ));
        }
        self.entry_from_meta_checked(meta)?
            .ok_or_else(|| Error::protocol("Dropbox batch returned non-file metadata"))
    }

    /// Whether a session that answers `closed` still waits for its commit with all bytes.
    ///
    /// Dropbox answers `closed` for a committed session too. A commit past the end tells
    /// them apart and can never succeed: a waiting session answers `incorrect_offset`.
    pub(super) async fn closed_session_is_complete(
        &self,
        op: &OperationRecord,
        session_id: &str,
        api_path: &str,
    ) -> Result<bool> {
        let size = op.src_version.size;
        let past_end = commit_arg(op, session_id, api_path, size + 1);
        let (status, headers, body) = self
            .rpc_post(
                "Dropbox query closed upload_session",
                FINISH_BATCH,
                json!({"entries": [past_end]}),
            )
            .await?;
        match batch_results(status, &headers, &body, 1)?.remove(0) {
            BatchItem::Failed(e) if e.incorrect_offset().is_some() => {
                Ok(e.incorrect_offset() == Some(size))
            }
            BatchItem::Failed(e) if e.is_session_expired() => Ok(false),
            BatchItem::Failed(e) => Err(item_error(&e)),
            BatchItem::Committed(_) | BatchItem::Unreadable(_) => Err(Error::protocol(
                "unexpected Dropbox reply to a commit past the end of an upload session",
            )),
        }
    }

    async fn enqueue(&self, arg: Value) -> CommitResult<DropboxMeta> {
        let (reply, result) = oneshot::channel();
        // A queue that closes meanwhile drops `reply`, which `result` reports.
        let _ = self.commit_queue().send(Pending { arg, reply }).await;
        result.await.unwrap_or_else(|_| {
            Err(CommitFailure::unknown(Error::network(
                "Dropbox commit interrupted",
            )))
        })
    }

    /// The queue of the running worker. A worker ends with the runtime it was started on, so
    /// a later runtime starts a new one.
    fn commit_queue(&self) -> mpsc::Sender<Pending> {
        let mut queue = lock_unpoisoned(&self.inner.batch);
        match &*queue {
            Some(tx) if !tx.is_closed() => tx.clone(),
            _ => {
                let (tx, rx) = mpsc::channel(1000);
                tokio::spawn(worker(Arc::downgrade(&self.inner), rx));
                *queue = Some(tx.clone());
                tx
            }
        }
    }

    /// Send one batch, with the time budget of a single finish.
    async fn finish_batch(&self, batch: &[Pending]) -> CommitResult<Vec<BatchItem>> {
        let args: Vec<&Value> = batch.iter().map(|p| &p.arg).collect();
        let call = DropboxCall::rpc(FINISH_BATCH, &json!({"entries": args}))
            .map_err(CommitFailure::rejected)?;
        let ambiguous = AtomicBool::new(false);
        let (status, headers, body) = self
            .dropbox_request(
                FINISH_BATCH_CONTEXT,
                call,
                Some(self.inner.transport.config().long_control_timeout),
                Idempotency::NonIdempotent,
                |resp| {
                    classify_dropbox_rpc_response(FINISH_BATCH_CONTEXT, resp)
                        .map_ok(DbxOutcome::Response)
                },
                |err| {
                    ambiguous.store(true, Ordering::Relaxed);
                    async move { Ok(ReconcileAction::Fail(err)) }
                },
            )
            .await
            .and_then(DbxOutcome::into_response)
            .map_err(|mut error| {
                if !ambiguous.load(Ordering::Relaxed) {
                    return CommitFailure::rejected(error);
                }
                // Nothing was retried yet; that is up to the waiters.
                error.retries_exhausted = false;
                CommitFailure::unknown(error)
            })?;
        batch_results(status, &headers, &body, batch.len()).map_err(|error| {
            if status.is_success() {
                CommitFailure::unknown(error)
            } else {
                CommitFailure::rejected(error)
            }
        })
    }
}

fn commit_arg(op: &OperationRecord, session_id: &str, api_path: &str, offset: u64) -> Value {
    json!({
        "cursor": {"session_id": session_id, "offset": offset},
        "commit": build_commit_info(api_path.to_string(), op.src_version.mtime_ns, None),
    })
}

enum BatchItem {
    Committed(DropboxMeta),
    Failed(DropboxApiError),
    Unreadable(Error),
}

impl BatchItem {
    fn parse(item: Value) -> Self {
        let Value::Object(mut fields) = item else {
            return Self::Unreadable(Error::protocol("invalid Dropbox batch result"));
        };
        match fields.remove(".tag").as_ref().and_then(Value::as_str) {
            Some("success") => {
                // Dropbox puts the metadata next to `.tag`, as for every struct in a union.
                let meta = match fields.remove("success") {
                    Some(Value::Object(nested)) => nested,
                    _ => fields,
                };
                match uploaded_file_from_fields(meta) {
                    Ok(meta) => Self::Committed(meta),
                    Err(e) => Self::Unreadable(e),
                }
            }
            Some("failure") => {
                let error = fields.get("failure").unwrap_or(&Value::Null);
                Self::Failed(DropboxApiError::from_error_value(error, ""))
            }
            _ => Self::Unreadable(Error::protocol("unknown Dropbox batch result")),
        }
    }

    fn into_result(self) -> CommitResult<DropboxMeta> {
        match self {
            Self::Committed(meta) => Ok(meta),
            Self::Unreadable(e) => Err(CommitFailure::unknown(e)),
            // A session that is gone may have been committed by a request we gave up on.
            Self::Failed(e) => Err(CommitFailure {
                unknown_outcome: e.is_session_expired(),
                error: item_error(&e),
            }),
        }
    }
}

/// The error of one batch item, classified like the reply to an individual finish.
fn item_error(e: &DropboxApiError) -> Error {
    let detail = e.summary();
    if e.is_session_expired() || e.incorrect_offset().is_some() {
        return Error::session_expired(format!("{FINISH_BATCH_CONTEXT}: {detail}"));
    }
    classify_api_error(FINISH_BATCH_CONTEXT, e, detail, None)
        .unwrap_or_else(|| Error::protocol(format!("{FINISH_BATCH_CONTEXT}: {detail}")))
}

fn batch_results(
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
    expected: usize,
) -> Result<Vec<BatchItem>> {
    if !status.is_success() {
        return Err(classify_dropbox_error(
            FINISH_BATCH_CONTEXT,
            status,
            headers,
            body,
        ));
    }
    #[derive(serde::Deserialize)]
    struct Response {
        entries: Vec<Value>,
    }
    let reply: Response = serde_json::from_slice(body)
        .map_err(|e| Error::protocol(format!("parse {FINISH_BATCH_CONTEXT}: {e}")))?;
    if reply.entries.len() != expected {
        return Err(Error::protocol("Dropbox batch result count mismatch"));
    }
    Ok(reply.entries.into_iter().map(BatchItem::parse).collect())
}

/// How many commits share a request, and how long the first one waits for the others.
fn batch_window(cfg: &DropboxConfig) -> (usize, Duration) {
    let (size, wait_ms) = match cfg.batch_mode.as_str() {
        // Only sessions that an earlier run closed for a batch get here.
        "off" => return (1, Duration::ZERO),
        "async" => (100, 10_000),
        _ => (4, 500),
    };
    (
        match cfg.batch_size {
            0 => size,
            n => n.min(1000),
        },
        Duration::from_millis(match cfg.batch_timeout_ms {
            0 => wait_ms,
            ms => ms.min(60_000),
        }),
    )
}

async fn worker(inner: Weak<DropboxInner>, mut rx: mpsc::Receiver<Pending>) {
    while let Some(first) = rx.recv().await {
        let Some(inner) = inner.upgrade() else { break };
        let b = DropboxBackend { inner };
        let (size, wait) = batch_window(&b.inner.cfg);
        let deadline = Instant::now() + wait;
        let mut batch = vec![first];
        while batch.len() < size {
            let Ok(Some(item)) = timeout_at(deadline, rx.recv()).await else {
                break;
            };
            batch.push(item);
        }
        batch.retain(|p| !p.reply.is_closed());
        if batch.is_empty() {
            continue;
        }
        match b.finish_batch(&batch).await {
            Ok(items) => {
                let throttle = items.iter().find_map(|item| match item {
                    BatchItem::Failed(DropboxApiError::RateLimited { retry_after, .. }) => {
                        Some(*retry_after)
                    }
                    _ => None,
                });
                if let Some(retry_after) = throttle {
                    b.inner.control_limiter.record_throttle_with_cooldown(
                        retry_after,
                        rship_transport::DEFAULT_DATA_THROTTLE_COOLDOWN,
                    );
                }
                for (pending, item) in batch.into_iter().zip(items) {
                    let _ = pending.reply.send(item.into_result());
                }
            }
            Err(failure) => {
                for pending in batch {
                    let _ = pending.reply.send(Err(failure.share()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_metadata_is_read_next_to_the_tag_and_from_a_success_object() {
        let meta = json!({"name": "a.bin", "id": "id:1", "path_lower": "/a.bin", "path_display": "/A.bin", "rev": "r1", "size": 3});
        let mut flat = meta.clone();
        flat[".tag"] = "success".into();
        for item in [flat, json!({".tag": "success", "success": meta})] {
            let BatchItem::Committed(meta) = BatchItem::parse(item.clone()) else {
                panic!("not read as a committed file: {item}");
            };
            assert_eq!((meta.tag.as_str(), meta.size), ("file", Some(3)));
            assert_eq!(meta.path_display.as_deref(), Some("/A.bin"));
        }
    }

    #[test]
    fn unreadable_and_unknown_results_leave_the_outcome_open() {
        for item in [
            json!(null),
            json!({}),
            json!({".tag": "success"}),
            json!({".tag": "success", "name": "a.bin", "path_lower": "/a.bin"}),
            json!({".tag": "other"}),
            json!({".tag": "failure", "failure": {".tag": "lookup_failed", "lookup_failed": {".tag": "not_found"}}}),
        ] {
            let failure = BatchItem::parse(item.clone()).into_result().unwrap_err();
            assert!(failure.unknown_outcome, "{item}");
        }
        let refused = json!({".tag": "failure", "failure": {".tag": "path", "path": {".tag": "no_write_permission"}}});
        let failure = BatchItem::parse(refused).into_result().unwrap_err();
        assert!(!failure.unknown_outcome);
        assert!(failure.error.message().contains("path/no_write_permission"));
    }
}
