//! One bounded commit queue per backend. Cancellation before dispatch drops
//! that item. Once sent, the RPC runs to completion for the remaining waiters.
use super::{DropboxBackend, DropboxInner, DropboxMeta};
use rship_core::{Error, Result};
use serde_json::{Value, json};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, timeout, timeout_at};

pub(super) struct Pending {
    arg: Value,
    reply: oneshot::Sender<Result<DropboxMeta>>,
}

impl DropboxBackend {
    pub(super) async fn enqueue(&self, arg: Value) -> Result<DropboxMeta> {
        let sender = self
            .inner
            .batch
            .get_or_init(|| async {
                let (tx, rx) = mpsc::channel(1000);
                tokio::spawn(worker(Arc::downgrade(&self.inner), rx));
                tx
            })
            .await;
        let (reply, rx) = oneshot::channel();
        sender
            .send(Pending { arg, reply })
            .await
            .map_err(|_| Error::network("Dropbox commit queue closed"))?;
        rx.await
            .map_err(|_| Error::network("Dropbox commit interrupted"))?
    }

    async fn finish_batch(&self, batch: &[Pending]) -> Result<Vec<Value>> {
        let args = batch.iter().map(|p| &p.arg).collect::<Vec<_>>();
        let (status, headers, body) = self
            .rpc_post(
                "Dropbox finish_batch_v2",
                "files/upload_session/finish_batch_v2",
                json!({"entries":args}),
            )
            .await?;
        if !status.is_success() {
            return Err(super::classify_dropbox_error(
                "Dropbox finish_batch_v2",
                status,
                &headers,
                &body,
            ));
        }
        #[derive(serde::Deserialize)]
        struct Response {
            entries: Vec<Value>,
        }
        let result: Response = serde_json::from_slice(&body)
            .map_err(|_| Error::protocol("invalid Dropbox batch response"))?;
        if result.entries.len() != batch.len() {
            return Err(Error::protocol("Dropbox batch result count mismatch"));
        }
        Ok(result.entries)
    }
}

fn item_result(item: &Value) -> Result<DropboxMeta> {
    match item[".tag"].as_str() {
        Some("success") => super::transfer::uploaded_file_metadata(
            &serde_json::to_vec(&item["success"])
                .map_err(|_| Error::protocol("invalid Dropbox batch metadata"))?,
        ),
        Some("failure") => match item["failure"][".tag"].as_str() {
            Some("lookup_failed") => {
                Err(Error::session_expired("Dropbox batch session unavailable"))
            }
            Some("content_hash_mismatch") => {
                Err(Error::integrity("Dropbox batch content hash mismatch"))
            }
            Some("too_many_write_operations") => Err(Error::network("Dropbox write contention")),
            _ => Err(Error::conflict("Dropbox rejected this batch item")),
        },
        _ => Err(Error::protocol("unknown Dropbox batch result")),
    }
}

async fn worker(inner: Weak<DropboxInner>, mut rx: mpsc::Receiver<Pending>) {
    while let Some(first) = rx.recv().await {
        let Some(inner) = inner.upgrade() else { break };
        let b = DropboxBackend { inner };
        let cfg = &b.inner.cfg;
        let limit = match cfg.batch_size {
            0 if cfg.batch_mode == "async" => 100,
            0 => 4,
            n => n.min(1000),
        };
        let wait_ms = match cfg.batch_timeout_ms {
            0 if cfg.batch_mode == "async" => 10000,
            0 => 500,
            ms => ms.min(60000),
        };
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        let mut batch = vec![first];
        while batch.len() < limit {
            let Ok(Some(item)) = timeout_at(deadline, rx.recv()).await else {
                break;
            };
            batch.push(item);
        }
        batch.retain(|p| !p.reply.is_closed());
        if batch.is_empty() {
            continue;
        }
        let result = timeout(
            b.inner.transport.config().long_control_timeout,
            b.finish_batch(&batch),
        )
        .await
        .unwrap_or_else(|_| Err(Error::timeout("Dropbox batch timed out")));
        match result {
            Ok(entries) => {
                for (pending, item) in batch.into_iter().zip(entries) {
                    let _ = pending.reply.send(item_result(&item));
                }
            }
            Err(e) => {
                for pending in batch {
                    let _ = pending
                        .reply
                        .send(Err(Error::new(e.kind, e.retry, e.message.clone())));
                }
            }
        }
    }
}
