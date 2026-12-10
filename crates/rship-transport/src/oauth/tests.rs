use super::*;
use crate::TransportConfig;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Form, Json, Router};
use rship_core::clock::VirtualClock;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use tokio::net::TcpListener;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "rship-oauth-test-{prefix}-{}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_refresh_cfg(token_url: String) -> OAuth2RefreshConfig {
    OAuth2RefreshConfig {
        principal: "alice@example.com".into(),
        client_id: "cid".into(),
        client_secret: Some("csec".into()),
        token_url,
        refresh_scope: None,
        missing_refresh_hint: "re-run auth".into(),
        refresh_error_hint: None,
    }
}

#[tokio::test]
async fn oauth2_rotated_refresh_token_race_across_two_managers_sharing_file_store() {
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let active_rt = Arc::new(StdMutex::new("rt-0".to_string()));
    let rc = refresh_calls.clone();
    let rt_state = active_rt.clone();

    let app = Router::new().route(
        "/token",
        post(move |Form(params): Form<HashMap<String, String>>| {
            let rc = rc.clone();
            let rt_state = rt_state.clone();
            async move {
                let call_no = rc.fetch_add(1, Ordering::SeqCst) + 1;
                let sent_rt = params.get("refresh_token").cloned().unwrap_or_default();
                // Simulate IdP latency so concurrent refreshers overlap in flight.
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                let mut current = rt_state.lock().unwrap();
                if sent_rt != *current {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": "invalid_grant",
                            "error_description": format!("stale refresh_token `{sent_rt}`")
                        })),
                    );
                }
                let next_rt = format!("rt-{call_no}");
                *current = next_rt.clone();
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": format!("acc-{call_no}"),
                        "refresh_token": next_rt,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDirGuard::new("rotate");
    let tok_path = tmp.path().join("token.json");
    let seed_store = FileTokenStore::new(&tok_path);
    seed_store
        .save(&OAuthToken {
            access_token: "acc-0".into(),
            refresh_token: Some("rt-0".into()),
            token_type: "Bearer".into(),
            expires_at_unix_secs: 1_700_000_000, // expired at clock=1_700_001_000
            scope: None,
        })
        .unwrap();

    let clock: Arc<dyn Clock> = Arc::new(VirtualClock::new(1_700_001_000));
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let cfg = make_refresh_cfg(format!("http://{addr}/token"));

    let mgr1 = OAuth2TokenManager::new(
        cfg.clone(),
        transport.clone(),
        Arc::new(FileTokenStore::new(&tok_path)),
        clock.clone(),
    )
    .unwrap();
    let mgr2 = OAuth2TokenManager::new(
        cfg,
        transport,
        Arc::new(FileTokenStore::new(&tok_path)),
        clock,
    )
    .unwrap();

    let (r1, r2) = tokio::join!(mgr1.access_token(), mgr2.access_token());
    assert_eq!(r1.unwrap(), "acc-1");
    assert_eq!(r2.unwrap(), "acc-1");
    assert_eq!(
        refresh_calls.load(Ordering::SeqCst),
        1,
        "second manager must adopt refreshed token under file lock instead of reusing rotated refresh_token"
    );

    // Concurrent force_refresh(rejected="acc-1") across both managers must also
    // serialize via file lock and rotate rt-1 -> rt-2 with a single HTTP call.
    let (f1, f2) = tokio::join!(mgr1.force_refresh("acc-1"), mgr2.force_refresh("acc-1"));
    assert_eq!(f1.unwrap(), "acc-2");
    assert_eq!(f2.unwrap(), "acc-2");
    assert_eq!(
        refresh_calls.load(Ordering::SeqCst),
        2,
        "concurrent force_refresh across two managers must only hit token endpoint once"
    );

    // Persisted file holds the latest rotated refresh_token `rt-2`.
    let persisted = FileTokenStore::new(&tok_path).load().unwrap().unwrap();
    assert_eq!(persisted.access_token, "acc-2");
    assert_eq!(persisted.refresh_token.as_deref(), Some("rt-2"));
}

#[tokio::test]
async fn oauth2_short_lived_tokens_do_not_refresh_on_every_call() {
    for ttl in [30i64, 60i64] {
        let refresh_calls = Arc::new(AtomicUsize::new(0));
        let rc = refresh_calls.clone();

        let app = Router::new().route(
            "/token",
            post(move || {
                let rc = rc.clone();
                async move {
                    let n = rc.fetch_add(1, Ordering::SeqCst) + 1;
                    Json(serde_json::json!({
                        "access_token": format!("short-acc-{n}"),
                        "refresh_token": "rt-keep",
                        "token_type": "Bearer",
                        "expires_in": ttl,
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let tmp = TempDirGuard::new(&format!("short-ttl-{ttl}"));
        let tok_path = tmp.path().join("token.json");
        let file_store = Arc::new(FileTokenStore::new(&tok_path));
        file_store
            .save(&OAuthToken {
                access_token: "expired".into(),
                refresh_token: Some("rt-keep".into()),
                token_type: "Bearer".into(),
                expires_at_unix_secs: 1_699_999_000,
                scope: None,
            })
            .unwrap();

        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        let cfg = make_refresh_cfg(format!("http://{addr}/token"));
        let mgr = OAuth2TokenManager::new(
            cfg.clone(),
            transport.clone(),
            file_store.clone(),
            clock.clone(),
        )
        .unwrap();

        assert_eq!(mgr.access_token().await.unwrap(), "short-acc-1");
        assert_eq!(mgr.access_token().await.unwrap(), "short-acc-1");
        // Advance less than half TTL -> still valid, must NOT refresh again.
        clock.advance(std::time::Duration::from_secs((ttl / 2 - 1) as u64));
        assert_eq!(mgr.access_token().await.unwrap(), "short-acc-1");
        // A second manager loading the persisted file store must also honor
        // the persisted refresh_margin_secs and avoid refreshing prematurely.
        let mgr2 = OAuth2TokenManager::new(cfg, transport, file_store, clock.clone()).unwrap();
        assert_eq!(mgr2.access_token().await.unwrap(), "short-acc-1");
        assert_eq!(
            refresh_calls.load(Ordering::SeqCst),
            1,
            "expires_in={ttl}s must not refresh on every call"
        );

        // Advancing past half TTL triggers proactive refresh as expected.
        clock.advance(std::time::Duration::from_secs(2));
        assert_eq!(mgr.access_token().await.unwrap(), "short-acc-2");
        assert_eq!(refresh_calls.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn oauth2_token_store_io_and_locking_never_block_async_worker_thread() {
    use std::sync::mpsc;
    use std::thread::ThreadId;

    struct BlockingCheckLock {
        runtime_tid: ThreadId,
        unblock_rx: mpsc::Receiver<()>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Drop for BlockingCheckLock {
        fn drop(&mut self) {
            assert_ne!(
                std::thread::current().id(),
                self.runtime_tid,
                "refresh lock guard drop must run on spawn_blocking, not async worker thread"
            );
            // Block until sibling Tokio task unblocks drop — deadlocks if on runtime thread!
            self.unblock_rx.recv().unwrap();
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    struct BlockingCheckStore {
        runtime_tid: ThreadId,
        inner: StdMutex<Option<(OAuthToken, Option<i64>)>>,
        load_gate: StdMutex<Option<mpsc::Receiver<()>>>,
        lock_gate: StdMutex<Option<mpsc::Receiver<()>>>,
        save_gate: StdMutex<Option<mpsc::Receiver<()>>>,
        drop_gate: StdMutex<Option<mpsc::Receiver<()>>>,
        lock_dropped: Arc<std::sync::atomic::AtomicBool>,
        loads: AtomicUsize,
        saves: AtomicUsize,
        locks: AtomicUsize,
    }

    impl TokenStore for BlockingCheckStore {
        fn load(&self) -> Result<Option<OAuthToken>> {
            Ok(self.load_with_margin()?.map(|(t, _)| t))
        }

        fn save(&self, token: &OAuthToken) -> Result<()> {
            self.save_with_margin(token, None)
        }

        fn load_with_margin(&self) -> Result<Option<(OAuthToken, Option<i64>)>> {
            assert_ne!(
                std::thread::current().id(),
                self.runtime_tid,
                "store.load must run on spawn_blocking, not async worker thread"
            );
            self.loads.fetch_add(1, Ordering::SeqCst);
            if let Some(rx) = self.load_gate.lock().unwrap().take() {
                rx.recv().unwrap();
            }
            Ok(self.inner.lock().unwrap().clone())
        }

        fn save_with_margin(
            &self,
            token: &OAuthToken,
            refresh_margin_secs: Option<i64>,
        ) -> Result<()> {
            assert_ne!(
                std::thread::current().id(),
                self.runtime_tid,
                "store.save must run on spawn_blocking, not async worker thread"
            );
            self.saves.fetch_add(1, Ordering::SeqCst);
            if let Some(rx) = self.save_gate.lock().unwrap().take() {
                rx.recv().unwrap();
            }
            *self.inner.lock().unwrap() = Some((token.clone(), refresh_margin_secs));
            Ok(())
        }

        fn lock_refresh(&self) -> Result<Option<Box<dyn Send>>> {
            assert_ne!(
                std::thread::current().id(),
                self.runtime_tid,
                "store.lock_refresh must run on spawn_blocking, not async worker thread"
            );
            self.locks.fetch_add(1, Ordering::SeqCst);
            if let Some(rx) = self.lock_gate.lock().unwrap().take() {
                rx.recv().unwrap();
            }
            let drop_rx = self.drop_gate.lock().unwrap().take().unwrap();
            Ok(Some(Box::new(BlockingCheckLock {
                runtime_tid: self.runtime_tid,
                unblock_rx: drop_rx,
                dropped: Arc::clone(&self.lock_dropped),
            })))
        }
    }

    let app = Router::new().route(
        "/token",
        post(|| async {
            Json(serde_json::json!({
                "access_token": "nonblocking-fresh",
                "refresh_token": "rt-nb",
                "token_type": "Bearer",
                "expires_in": 3600,
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let (load_tx, load_rx) = mpsc::channel();
    let (lock_tx, lock_rx) = mpsc::channel();
    let (save_tx, save_rx) = mpsc::channel();
    let (drop_tx, drop_rx) = mpsc::channel();
    let lock_dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let store = Arc::new(BlockingCheckStore {
        runtime_tid: std::thread::current().id(),
        inner: StdMutex::new(Some((
            OAuthToken {
                access_token: "stale".into(),
                refresh_token: Some("rt-nb".into()),
                token_type: "Bearer".into(),
                expires_at_unix_secs: 1_699_999_000,
                scope: None,
            },
            None,
        ))),
        load_gate: StdMutex::new(Some(load_rx)),
        lock_gate: StdMutex::new(Some(lock_rx)),
        save_gate: StdMutex::new(Some(save_rx)),
        drop_gate: StdMutex::new(Some(drop_rx)),
        lock_dropped: Arc::clone(&lock_dropped),
        loads: AtomicUsize::new(0),
        saves: AtomicUsize::new(0),
        locks: AtomicUsize::new(0),
    });

    let clock: Arc<dyn Clock> = Arc::new(VirtualClock::new(1_700_000_000));
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        transport,
        store.clone(),
        clock,
    )
    .unwrap();

    // Spawn a sibling task on the SAME single-threaded runtime that unblocks
    // each blocking store phase only after yielding on the async runtime.
    let unblocker = tokio::spawn(async move {
        for tx in [load_tx, lock_tx, save_tx, drop_tx] {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            tx.send(()).unwrap();
        }
    });

    let tok = tokio::time::timeout(std::time::Duration::from_secs(5), mgr.access_token())
        .await
        .expect("must not deadlock single-threaded Tokio runtime")
        .unwrap();
    unblocker.await.unwrap();

    assert_eq!(tok, "nonblocking-fresh");
    assert!(store.loads.load(Ordering::SeqCst) >= 2);
    assert_eq!(store.locks.load(Ordering::SeqCst), 1);
    assert_eq!(store.saves.load(Ordering::SeqCst), 1);
    assert!(lock_dropped.load(Ordering::SeqCst));
}

/// Token store whose first `fail_saves` saves fail (e.g. disk full / read-only config dir).
struct FlakySaveStore {
    inner: InMemoryTokenStore,
    fail_saves: AtomicUsize,
}

impl TokenStore for FlakySaveStore {
    fn load(&self) -> Result<Option<OAuthToken>> {
        self.inner.load()
    }

    fn save(&self, token: &OAuthToken) -> Result<()> {
        self.save_with_margin(token, None)
    }

    fn load_with_margin(&self) -> Result<Option<(OAuthToken, Option<i64>)>> {
        self.inner.load_with_margin()
    }

    fn save_with_margin(&self, token: &OAuthToken, margin: Option<i64>) -> Result<()> {
        if self
            .fail_saves
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(Error::io(
                "persist OAuth token",
                std::io::Error::other("No space left on device"),
            ));
        }
        self.inner.save_with_margin(token, margin)
    }
}

#[tokio::test]
async fn oauth2_rotated_refresh_token_survives_a_failed_token_store_save() {
    // Microsoft-style IdP: every refresh rotates the refresh_token and invalidates the old one.
    let active_rt = Arc::new(StdMutex::new("rt-0".to_string()));
    let calls = Arc::new(AtomicUsize::new(0));
    let rt_state = active_rt.clone();
    let calls_c = calls.clone();
    let app = Router::new().route(
        "/token",
        post(move |Form(params): Form<HashMap<String, String>>| {
            let rt_state = rt_state.clone();
            let calls_c = calls_c.clone();
            async move {
                let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
                let sent = params.get("refresh_token").cloned().unwrap_or_default();
                let mut cur = rt_state.lock().unwrap();
                if sent != *cur {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "invalid_grant" })),
                    );
                }
                *cur = format!("rt-{n}");
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": format!("acc-{n}"),
                        "refresh_token": format!("rt-{n}"),
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let store = Arc::new(FlakySaveStore {
        inner: InMemoryTokenStore::new(Some(OAuthToken {
            access_token: "acc-0".into(),
            refresh_token: Some("rt-0".into()),
            token_type: "Bearer".into(),
            expires_at_unix_secs: 1_699_999_000,
            scope: None,
        })),
        fail_saves: AtomicUsize::new(1),
    });
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        store.clone(),
        clock.clone(),
    )
    .unwrap();

    // The refresh succeeds at the IdP (rt-0 is now dead) but persisting rt-1 fails: the new
    // token must still be served from memory.
    assert_eq!(mgr.access_token().await.unwrap(), "acc-1");

    // Next refresh must use the rotated rt-1 held in memory, not the stale rt-0 on disk.
    clock.advance(std::time::Duration::from_secs(7200));
    assert_eq!(mgr.access_token().await.unwrap(), "acc-2");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    let persisted = store.load().unwrap().unwrap();
    assert_eq!(persisted.refresh_token.as_deref(), Some("rt-2"));
}

#[tokio::test]
async fn oauth2_refresh_retries_429_and_503_with_retry_after_and_persists_rotated_token() {
    use axum::response::IntoResponse;

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let app = Router::new().route(
        "/token",
        post(move || {
            let calls_c = calls_c.clone();
            async move {
                let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
                match n {
                    1 => (
                        StatusCode::TOO_MANY_REQUESTS,
                        [(http::header::RETRY_AFTER, "0")],
                        "rate limited",
                    )
                        .into_response(),
                    2 => (
                        StatusCode::SERVICE_UNAVAILABLE,
                        [(http::header::RETRY_AFTER, "1")],
                        "upstream unavailable",
                    )
                        .into_response(),
                    _ => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "access_token": "acc-recovered",
                            "refresh_token": "rt-rotated",
                            "token_type": "Bearer",
                            "expires_in": 3600,
                        })),
                    )
                        .into_response(),
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let store = Arc::new(InMemoryTokenStore::new(Some(OAuthToken {
        access_token: "acc-old".into(),
        refresh_token: Some("rt-old".into()),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 1_699_999_000,
        scope: None,
    })));
    let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let start_nanos = clock.now_unix_nanos();
    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        HttpTransport::new_with_clock(TransportConfig::default(), clock.clone()).unwrap(),
        store.clone(),
        clock.clone(),
    )
    .unwrap();

    let tok = mgr.access_token().await.unwrap();
    assert_eq!(tok, "acc-recovered");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    // 1st 429 Retry-After: 0 applies non-zero jitter floor; 2nd 503 Retry-After: 1 adds 1s.
    let elapsed_ms = (clock.now_unix_nanos() - start_nanos) / 1_000_000;
    assert!(
        elapsed_ms >= 1_001,
        "expected >= 1s + nonzero floor virtual sleep, got {elapsed_ms}ms"
    );
    let saved = store.load().unwrap().unwrap();
    assert_eq!(saved.access_token, "acc-recovered");
    assert_eq!(saved.refresh_token.as_deref(), Some("rt-rotated"));
}

#[tokio::test]
async fn oauth2_refresh_retries_transient_transport_drop_and_succeeds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_c = accepts.clone();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let n = accepts_c.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                // Drop connection abruptly before sending any HTTP status/headers.
                drop(stream);
                continue;
            }
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"access_token":"acc-after-drop","refresh_token":"rt-2","token_type":"Bearer","expires_in":3600}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let store = Arc::new(InMemoryTokenStore::new(Some(OAuthToken {
        access_token: "acc-old".into(),
        refresh_token: Some("rt-1".into()),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 1_699_999_000,
        scope: None,
    })));
    let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        store,
        clock,
    )
    .unwrap();

    let tok = mgr.access_token().await.unwrap();
    assert_eq!(tok, "acc-after-drop");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn oauth2_refresh_caps_huge_retry_after_and_marks_retries_exhausted() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let app = Router::new().route(
        "/token",
        post(move || {
            let calls_c = calls_c.clone();
            async move {
                calls_c.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(http::header::RETRY_AFTER, "86400")],
                    "too many requests",
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let store = Arc::new(InMemoryTokenStore::new(Some(OAuthToken {
        access_token: "acc-old".into(),
        refresh_token: Some("rt-1".into()),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 1_699_999_000,
        scope: None,
    })));
    let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let start_nanos = clock.now_unix_nanos();
    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        store,
        clock.clone(),
    )
    .unwrap()
    .with_retry_config(2, Duration::from_millis(10), Duration::from_millis(50));

    let err = mgr.access_token().await.unwrap_err();
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(err.kind, ErrorKind::RateLimited);
    assert_eq!(err.retry_class(), RetryClass::Throttled);
    assert!(err.retries_exhausted());
    assert!(!err.is_retryable());
    let elapsed_ms = (clock.now_unix_nanos() - start_nanos) / 1_000_000;
    assert_eq!(
        elapsed_ms, 100,
        "2 retries with Retry-After: 86400 capped at 50ms must advance virtual clock by 100ms"
    );
}

#[tokio::test]
async fn oauth2_refresh_does_not_retry_permanent_400_invalid_grant() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let app = Router::new().route(
        "/token",
        post(move || {
            let calls_c = calls_c.clone();
            async move {
                calls_c.fetch_add(1, Ordering::SeqCst);
                (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "invalid_grant" })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let store = Arc::new(InMemoryTokenStore::new(Some(OAuthToken {
        access_token: "acc-old".into(),
        refresh_token: Some("rt-revoked".into()),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 1_699_999_000,
        scope: None,
    })));
    let clock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        store,
        clock,
    )
    .unwrap();

    let err = mgr.access_token().await.unwrap_err();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert_eq!(err.retry_class(), RetryClass::Permanent);
    assert!(!err.retries_exhausted());
}

#[tokio::test]
async fn pkce_start_omits_empty_and_whitespace_scope_but_keeps_non_empty_scope() {
    let base_cfg = |scope: &str| PkceConfig {
        auth_endpoint: "https://example.com/oauth2/authorize".into(),
        token_endpoint: "https://example.com/oauth2/token".into(),
        client_id: "cid".into(),
        client_secret: None,
        scope: scope.into(),
        callback_path: "/callback".into(),
        preferred_port: None,
        strict_port: false,
        extra_auth_params: Vec::new(),
        include_scope_in_token_exchange: false,
        success_title: "Done".into(),
    };

    for empty_scope in ["", "   \t "] {
        let sess = PkceSession::start(base_cfg(empty_scope)).await.unwrap();
        let parsed = url::Url::parse(&sess.auth_url).unwrap();
        assert!(
            parsed.query_pairs().all(|(k, _)| k != "scope"),
            "scope `{empty_scope:?}` must be omitted from {}",
            sess.auth_url
        );
    }

    let sess = PkceSession::start(base_cfg(" files.read files.write "))
        .await
        .unwrap();
    let parsed = url::Url::parse(&sess.auth_url).unwrap();
    let scopes: Vec<String> = parsed
        .query_pairs()
        .filter(|(k, _)| k == "scope")
        .map(|(_, v)| v.into_owned())
        .collect();
    assert_eq!(scopes, vec!["files.read files.write"]);
}

#[tokio::test]
async fn static_bearer_auth_preserves_principal_token_order_and_redacts_debug() {
    let auth = StaticBearerAuth::new("alice@example.com", "super-secret-bearer-token");
    assert_eq!(auth.principal(), "alice@example.com");
    assert_eq!(
        auth.access_token().await.unwrap(),
        "super-secret-bearer-token"
    );

    let dbg = format!("{auth:?}");
    assert!(dbg.contains("alice@example.com"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("super-secret-bearer-token"));

    let err = auth.force_refresh("old").await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::PermissionDenied);
    assert_eq!(err.retry_class(), RetryClass::Permanent);
}

#[tokio::test]
async fn phase1_oauth2_async_refresh_lock_cancels_on_drop_and_recovers_after_leader_crash() {
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = calls.clone();
    let app = Router::new().route(
        "/token",
        post(move || {
            let calls_c = calls_c.clone();
            async move {
                let n = calls_c.fetch_add(1, Ordering::SeqCst) + 1;
                Json(serde_json::json!({
                    "access_token": format!("acc-rotated-{n}"),
                    "refresh_token": format!("rt-rotated-{n}"),
                    "token_type": "Bearer",
                    "expires_in": 3600
                }))
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDirGuard::new("async-refresh");
    let token_path = tmp.path().join("oauth.json");
    let store_leader = Arc::new(FileTokenStore::new(&token_path));
    store_leader
        .save(&OAuthToken {
            access_token: "acc-expired".into(),
            refresh_token: Some("rt-initial".into()),
            token_type: "Bearer".into(),
            expires_at_unix_secs: 1_699_999_000,
            scope: None,
        })
        .unwrap();

    // Simulate a competing CLI process holding `<token_file>.lock`.
    let leader_lock = match store_leader.try_lock_refresh_once().unwrap() {
        TokenLockAttempt::Acquired(g) => g,
        other => panic!(
            "expected Acquired on fresh token lock, got {}",
            match other {
                TokenLockAttempt::NotNeeded => "NotNeeded",
                TokenLockAttempt::Busy => "Busy",
                TokenLockAttempt::TransientContention(_) => "TransientContention",
                TokenLockAttempt::Unsupported => "Unsupported",
                TokenLockAttempt::Acquired(_) => "Acquired",
            }
        ),
    };
    assert!(matches!(
        store_leader.try_lock_refresh_once().unwrap(),
        TokenLockAttempt::Busy
    ));

    let make_mgr = || {
        let store = Arc::new(FileTokenStore::new(&token_path));
        let clock = Arc::new(VirtualClock::new(1_700_000_000));
        OAuth2TokenManager::new(
            make_refresh_cfg(format!("http://{addr}/token")),
            HttpTransport::new(TransportConfig::default()).unwrap(),
            store,
            clock,
        )
        .unwrap()
    };

    // 1. A waiting OAuth2 manager must cancel cleanly on Future Drop without making HTTP calls.
    let cancelled_mgr = make_mgr();
    let timed_out =
        tokio::time::timeout(Duration::from_millis(45), cancelled_mgr.access_token()).await;
    assert!(
        timed_out.is_err(),
        "refresh wait must cancel promptly on future drop while lock is held"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 2. Simulate Leader crash/drop WITHOUT persisting a new token, then run 3 concurrent
    //    CLI managers sharing the token file: lock-then-reread ensures ONLY ONE refreshes and
    //    the remaining two adopt the rotated token with zero duplicate refresh requests!
    let m1 = Arc::new(make_mgr());
    let m2 = Arc::new(make_mgr());
    let m3 = Arc::new(make_mgr());
    let h1 = tokio::spawn({
        let m = m1.clone();
        async move { m.access_token().await }
    });
    let h2 = tokio::spawn({
        let m = m2.clone();
        async move { m.access_token().await }
    });
    let h3 = tokio::spawn({
        let m = m3.clone();
        async move { m.access_token().await }
    });

    tokio::time::sleep(Duration::from_millis(25)).await;
    drop(leader_lock);

    let t1 = h1.await.unwrap().unwrap();
    let t2 = h2.await.unwrap().unwrap();
    let t3 = h3.await.unwrap().unwrap();
    assert_eq!(t1, "acc-rotated-1");
    assert_eq!(t2, "acc-rotated-1");
    assert_eq!(t3, "acc-rotated-1");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "serialized lock-then-reread must refresh exactly once across competing CLI processes"
    );
    let persisted = store_leader.load().unwrap().unwrap();
    assert_eq!(persisted.refresh_token.as_deref(), Some("rt-rotated-1"));
}

#[tokio::test]
async fn phase1_oauth2_lock_virtual_clock_timeout_and_transient_contention_fail_fast() {
    struct ScriptedLockStore {
        always_transient: bool,
        attempts: Arc<AtomicUsize>,
    }

    impl TokenStore for ScriptedLockStore {
        fn load(&self) -> Result<Option<OAuthToken>> {
            Ok(Some(OAuthToken {
                access_token: "acc-expired".into(),
                refresh_token: Some("rt-1".into()),
                token_type: "Bearer".into(),
                expires_at_unix_secs: 1_699_999_000,
                scope: None,
            }))
        }

        fn save(&self, _token: &OAuthToken) -> Result<()> {
            Ok(())
        }

        fn try_lock_refresh_once(&self) -> Result<TokenLockAttempt> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            if self.always_transient {
                Ok(TokenLockAttempt::TransientContention(Error::io(
                    "open token lock",
                    std::io::Error::new(std::io::ErrorKind::PermissionDenied, "read-only"),
                )))
            } else {
                Ok(TokenLockAttempt::Busy)
            }
        }
    }

    // 1. Contended `Busy` hits deterministic 300s timeout under VirtualClock::new_instant_sleep.
    let busy_attempts = Arc::new(AtomicUsize::new(0));
    let vclock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let start_ns = vclock.now_unix_nanos();
    let mgr_busy = OAuth2TokenManager::new(
        make_refresh_cfg("http://127.0.0.1:9/token".into()),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(ScriptedLockStore {
            always_transient: false,
            attempts: busy_attempts.clone(),
        }),
        vclock.clone(),
    )
    .unwrap();
    let err = mgr_busy.access_token().await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::LockBusy);
    assert!(
        err.message().contains("300s") && err.message().contains("OAuth2 token refresh lock"),
        "timeout error must name the OAuth2 refresh lock and 300s timeout: {}",
        err.message()
    );
    assert_eq!(
        (vclock.now_unix_nanos() - start_ns) / 1_000_000,
        300_000,
        "Busy lock wait must advance VirtualClock to exact 300s timeout"
    );

    // 2. Persistent `TransientContention` (e.g. permanent read-only ACL on Windows) fails fast
    //    with real `ErrorKind::Io` after 16 probes instead of hanging for 60s as `LockBusy`.
    let perm_attempts = Arc::new(AtomicUsize::new(0));
    let vclock2 = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let start2_ns = vclock2.now_unix_nanos();
    let mgr_perm = OAuth2TokenManager::new(
        make_refresh_cfg("http://127.0.0.1:9/token".into()),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(ScriptedLockStore {
            always_transient: true,
            attempts: perm_attempts.clone(),
        }),
        vclock2.clone(),
    )
    .unwrap();
    let err2 = mgr_perm.access_token().await.unwrap_err();
    assert_eq!(err2.kind, ErrorKind::PermissionDenied);
    assert_eq!(perm_attempts.load(Ordering::SeqCst), 16);
    assert!(
        (vclock2.now_unix_nanos() - start2_ns) / 1_000_000 < 2_000,
        "permanent open PermissionDenied must fail fast (<2s virtual time), not wait 60s"
    );
}

#[tokio::test]
async fn phase3_r4_cancel_during_rotating_token_post_persists_rotated_token_and_holds_lock() {
    use tokio::sync::Notify;

    let post_count = Arc::new(AtomicUsize::new(0));
    let invalid_grants = Arc::new(AtomicUsize::new(0));
    let active_rt = Arc::new(StdMutex::new("rt-0".to_string()));
    let post_received = Arc::new(Notify::new());
    let release_response = Arc::new(Notify::new());
    let gate_first = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let pc = Arc::clone(&post_count);
    let ig = Arc::clone(&invalid_grants);
    let rt_state = Arc::clone(&active_rt);
    let pr = Arc::clone(&post_received);
    let rr = Arc::clone(&release_response);
    let gf = Arc::clone(&gate_first);

    let app = Router::new().route(
        "/token",
        post(move |Form(params): Form<HashMap<String, String>>| {
            let pc = Arc::clone(&pc);
            let ig = Arc::clone(&ig);
            let rt_state = Arc::clone(&rt_state);
            let pr = Arc::clone(&pr);
            let rr = Arc::clone(&rr);
            let gf = Arc::clone(&gf);
            async move {
                let call_no = pc.fetch_add(1, Ordering::SeqCst) + 1;
                let sent_rt = params.get("refresh_token").cloned().unwrap_or_default();
                let next_rt = {
                    let mut current = rt_state.lock().unwrap();
                    if sent_rt != *current {
                        ig.fetch_add(1, Ordering::SeqCst);
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(serde_json::json!({
                                "error": "invalid_grant",
                                "error_description": format!("replayed refresh_token `{sent_rt}`")
                            })),
                        );
                    }
                    let next = format!("rt-{call_no}");
                    *current = next.clone();
                    next
                };
                // Gate the first response AFTER rotating on the server, before writing the body.
                if gf.swap(false, Ordering::SeqCst) {
                    pr.notify_one();
                    rr.notified().await;
                }
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": format!("acc-{call_no}"),
                        "refresh_token": next_rt,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // A drain is idempotent and returns immediately when nothing is in flight. Checked on a
    // private registry: under `cargo test`, other tests' refreshes use the process-wide one.
    let idle = InflightRefreshRegistry::new();
    let idle_t0 = std::time::Instant::now();
    idle.drain(Duration::from_secs(5)).await;
    idle.drain(Duration::from_secs(5)).await;
    assert!(idle_t0.elapsed() < Duration::from_millis(100));

    let tmp = TempDirGuard::new("r4-cancel-rotate");
    let tok_path = tmp.path().join("token.json");
    let seed_store = FileTokenStore::new(&tok_path);
    seed_store
        .save(&OAuthToken {
            access_token: "acc-0".into(),
            refresh_token: Some("rt-0".into()),
            token_type: "Bearer".into(),
            expires_at_unix_secs: 1_700_000_000,
            scope: None,
        })
        .unwrap();

    let clock = Arc::new(VirtualClock::new(1_700_001_000));
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let cfg = make_refresh_cfg(format!("http://{addr}/token"));

    let mgr1 = OAuth2TokenManager::new(
        cfg.clone(),
        transport.clone(),
        Arc::new(FileTokenStore::new(&tok_path)),
        clock.clone(),
    )
    .unwrap();

    // Start refresh and cancel the caller future AFTER the server received POST & rotated rt-0 -> rt-1.
    {
        let mut fut = Box::pin(mgr1.access_token());
        tokio::select! {
            _ = &mut fut => panic!("response was gated; caller should not finish yet"),
            () = post_received.notified() => {
                // Dropping `fut` here simulates Ctrl-C / caller cancellation mid-POST!
            }
        }
    }

    // While the shielded task is still awaiting the response, `<token_file>.lock` MUST remain held.
    assert!(
        matches!(
            seed_store.try_lock_refresh_once().unwrap(),
            TokenLockAttempt::Busy
        ),
        "shielded refresh task must hold `<token_file>.lock` until rotated token is persisted"
    );

    // Release server response and wait for shielded task via `drain_inflight_refreshes`.
    release_response.notify_one();
    drain_inflight_refreshes(Duration::from_secs(5)).await;
    // Idempotent second drain after completion returns immediately.
    drain_inflight_refreshes(Duration::from_secs(5)).await;

    // Lock must now be released, and the rotated refresh token must be persisted on disk.
    assert!(
        matches!(
            seed_store.try_lock_refresh_once().unwrap(),
            TokenLockAttempt::Acquired(_)
        ),
        "`<token_file>.lock` must be released after shielded refresh completes"
    );
    let persisted = seed_store.load().unwrap().unwrap();
    assert_eq!(persisted.access_token, "acc-1");
    assert_eq!(persisted.refresh_token.as_deref(), Some("rt-1"));

    // A fresh manager adopts the persisted rotated token (0 extra POSTs) and can later
    // rotate `rt-1` -> `rt-2` with zero `invalid_grant`.
    let mgr2 = OAuth2TokenManager::new(
        cfg.clone(),
        transport.clone(),
        Arc::new(FileTokenStore::new(&tok_path)),
        clock.clone(),
    )
    .unwrap();
    assert_eq!(mgr2.access_token().await.unwrap(), "acc-1");
    assert_eq!(post_count.load(Ordering::SeqCst), 1);

    clock.advance(Duration::from_secs(4000));
    assert_eq!(mgr2.access_token().await.unwrap(), "acc-2");
    assert_eq!(post_count.load(Ordering::SeqCst), 2);
    assert_eq!(invalid_grants.load(Ordering::SeqCst), 0);
    assert_eq!(
        seed_store.load().unwrap().unwrap().refresh_token.as_deref(),
        Some("rt-2")
    );

    // Same-process `InMemoryTokenStore` also sees the rotated token after caller cancellation!
    gate_first.store(true, Ordering::SeqCst);
    let mem_store = Arc::new(InMemoryTokenStore::new(Some(OAuthToken {
        access_token: "acc-2".into(),
        refresh_token: Some("rt-2".into()),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 1_700_000_000,
        scope: None,
    })));
    let mgr_mem = OAuth2TokenManager::new(cfg, transport, mem_store.clone(), clock).unwrap();
    {
        let mut fut = Box::pin(mgr_mem.access_token());
        tokio::select! {
            _ = &mut fut => panic!("response was gated"),
            () = post_received.notified() => {}
        }
    }
    release_response.notify_one();
    drain_inflight_refreshes(Duration::from_secs(5)).await;
    assert_eq!(mgr_mem.access_token().await.unwrap(), "acc-3");
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        3,
        "later same-process caller on InMemoryTokenStore must reuse shielded refresh result"
    );
    assert_eq!(invalid_grants.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn phase3_r4_eight_managers_concurrent_refresh_rotating_mock_single_post() {
    let post_count = Arc::new(AtomicUsize::new(0));
    let invalid_grants = Arc::new(AtomicUsize::new(0));
    let active_rt = Arc::new(StdMutex::new("rt-init".to_string()));

    let pc = Arc::clone(&post_count);
    let ig = Arc::clone(&invalid_grants);
    let rt_state = Arc::clone(&active_rt);
    let app = Router::new().route(
        "/token",
        post(move |Form(params): Form<HashMap<String, String>>| {
            let pc = Arc::clone(&pc);
            let ig = Arc::clone(&ig);
            let rt_state = Arc::clone(&rt_state);
            async move {
                let call_no = pc.fetch_add(1, Ordering::SeqCst) + 1;
                let sent_rt = params.get("refresh_token").cloned().unwrap_or_default();
                tokio::time::sleep(Duration::from_millis(30)).await;
                let mut current = rt_state.lock().unwrap();
                if sent_rt != *current {
                    ig.fetch_add(1, Ordering::SeqCst);
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({
                            "error": "invalid_grant",
                            "error_description": format!("replayed refresh_token `{sent_rt}`")
                        })),
                    );
                }
                let next = format!("rt-rot-{call_no}");
                *current = next.clone();
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": format!("acc-rot-{call_no}"),
                        "refresh_token": next,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDirGuard::new("r4-eight-mgrs");
    let tok_path = tmp.path().join("token.json");
    let seed = FileTokenStore::new(&tok_path);
    seed.save(&OAuthToken {
        access_token: "acc-expired".into(),
        refresh_token: Some("rt-init".into()),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 1_700_000_000,
        scope: None,
    })
    .unwrap();

    let clock: Arc<dyn Clock> = Arc::new(VirtualClock::new(1_700_001_000));
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let cfg = make_refresh_cfg(format!("http://{addr}/token"));

    let mut handles = Vec::with_capacity(8);
    for _ in 0..8 {
        let mgr = OAuth2TokenManager::new(
            cfg.clone(),
            transport.clone(),
            Arc::new(FileTokenStore::new(&tok_path)),
            clock.clone(),
        )
        .unwrap();
        handles.push(tokio::spawn(async move { mgr.access_token().await }));
    }

    for h in handles {
        let tok = h.await.unwrap().unwrap();
        assert_eq!(tok, "acc-rot-1");
    }
    assert_eq!(
        post_count.load(Ordering::SeqCst),
        1,
        "8 concurrent managers must issue exactly one token POST"
    );
    assert_eq!(invalid_grants.load(Ordering::SeqCst), 0);
    assert_eq!(
        seed.load().unwrap().unwrap().refresh_token.as_deref(),
        Some("rt-rot-1")
    );
}

#[tokio::test]
async fn phase3_r12_oauth_lock_wait_emits_lock_wait_notice() {
    struct AlwaysBusyStore;

    impl TokenStore for AlwaysBusyStore {
        fn load(&self) -> Result<Option<OAuthToken>> {
            Ok(Some(OAuthToken {
                access_token: "acc-expired".into(),
                refresh_token: Some("rt-1".into()),
                token_type: "Bearer".into(),
                expires_at_unix_secs: 1_699_999_000,
                scope: None,
            }))
        }
        fn save(&self, _token: &OAuthToken) -> Result<()> {
            Ok(())
        }
        fn try_lock_refresh_once(&self) -> Result<TokenLockAttempt> {
            Ok(TokenLockAttempt::Busy)
        }
    }

    // A principal no other test uses, so the hook counts only this test's waits.
    const PRINCIPAL: &str = "r12-lock-wait@example.com";
    let _hook_lock = crate::NOTICE_HOOK_TEST_LOCK.lock().await;
    let captured: Arc<StdMutex<Vec<Notice>>> = Arc::new(StdMutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    rship_core::notice::set_notice_hook(Arc::new(move |n| {
        if matches!(n, Notice::LockWait { remote: Some(r), .. } if r == PRINCIPAL) {
            cap_c.lock().unwrap().push(n.clone());
        }
    }));

    let vclock = Arc::new(VirtualClock::new_instant_sleep(1_700_000_000));
    let mut cfg = make_refresh_cfg("http://127.0.0.1:9/token".into());
    cfg.principal = PRINCIPAL.into();
    let mgr = OAuth2TokenManager::new(
        cfg,
        HttpTransport::new(TransportConfig::default()).unwrap(),
        Arc::new(AlwaysBusyStore),
        vclock,
    )
    .unwrap();
    let err = mgr.access_token().await.unwrap_err();
    rship_core::notice::clear_notice_hook();

    assert_eq!(err.kind, ErrorKind::LockBusy);
    let notices = captured.lock().unwrap();
    assert_eq!(
        notices.len(),
        1,
        "OAuth lock wait >1.5s must emit exactly one LockWait notice"
    );
    match &notices[0] {
        Notice::LockWait {
            resource,
            remote,
            waited,
            timeout,
        } => {
            assert_eq!(resource, "oauth2_refresh");
            assert_eq!(remote.as_deref(), Some(PRINCIPAL));
            assert!(*waited >= Duration::from_millis(1500));
            assert_eq!(*timeout, Duration::from_secs(300));
        }
        other => panic!("unexpected notice: {other:?}"),
    }
}

#[tokio::test]
async fn phase3_r16_default_try_lock_refresh_once_returns_unsupported_and_manager_uses_spawn_blocking()
 {
    use std::thread::ThreadId;

    struct CustomBlockingOnlyStore {
        runtime_tid: ThreadId,
        lock_calls: AtomicUsize,
        inner: StdMutex<Option<OAuthToken>>,
    }

    impl TokenStore for CustomBlockingOnlyStore {
        fn load(&self) -> Result<Option<OAuthToken>> {
            Ok(self.inner.lock().unwrap().clone())
        }
        fn save(&self, token: &OAuthToken) -> Result<()> {
            *self.inner.lock().unwrap() = Some(token.clone());
            Ok(())
        }
        fn lock_refresh(&self) -> Result<Option<Box<dyn Send>>> {
            assert_ne!(
                std::thread::current().id(),
                self.runtime_tid,
                "fallback blocking lock_refresh must run inside spawn_blocking"
            );
            self.lock_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(Box::new(())))
        }
        // Intentionally uses the default `try_lock_refresh_once` implementation!
    }

    let store = Arc::new(CustomBlockingOnlyStore {
        runtime_tid: std::thread::current().id(),
        lock_calls: AtomicUsize::new(0),
        inner: StdMutex::new(Some(OAuthToken {
            access_token: "stale".into(),
            refresh_token: Some("rt-custom".into()),
            token_type: "Bearer".into(),
            expires_at_unix_secs: 1_699_999_000,
            scope: None,
        })),
    });

    // Default `try_lock_refresh_once` must NOT block or invoke `lock_refresh`.
    assert!(matches!(
        store.try_lock_refresh_once().unwrap(),
        TokenLockAttempt::Unsupported
    ));
    assert_eq!(store.lock_calls.load(Ordering::SeqCst), 0);

    let app = Router::new().route(
        "/token",
        post(|| async {
            Json(serde_json::json!({
                "access_token": "acc-custom-fresh",
                "refresh_token": "rt-custom-2",
                "token_type": "Bearer",
                "expires_in": 3600,
            }))
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        store.clone(),
        Arc::new(VirtualClock::new(1_700_000_000)),
    )
    .unwrap();
    let tok = mgr.access_token().await.unwrap();
    assert_eq!(tok, "acc-custom-fresh");
    assert_eq!(
        store.lock_calls.load(Ordering::SeqCst),
        1,
        "OAuth2TokenManager must fall back to lock_refresh inside spawn_blocking for Unsupported stores"
    );
}

#[test]
fn oauth_refresh_shared_cooldown_key_is_per_token_endpoint_and_principal() {
    let key = |url: &str, principal: &str| {
        let mut cfg = make_refresh_cfg(url.to_string());
        cfg.principal = principal.to_string();
        let scope = oauth_refresh_limiter_scope(&cfg).for_plane(crate::LimiterPlane::Control);
        crate::cooldown::cooldown_scope_hash(&scope)
    };
    let google_alice = key("https://oauth2.googleapis.com/token", "alice");
    // Same endpoint + principal -> same cross-process cooldown file.
    assert_eq!(
        google_alice,
        key("https://oauth2.googleapis.com/token", "alice")
    );
    // A 429 from one provider's token endpoint must not pause another provider's refreshes.
    assert_ne!(
        google_alice,
        key(
            "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            "alice"
        )
    );
    // ...nor another account's refreshes on the same endpoint.
    assert_ne!(
        google_alice,
        key("https://oauth2.googleapis.com/token", "bob")
    );
}

/// Repeated drains on one exit path share a single budget (a stuck refresh costs one
/// timeout, not one per drain call), announce the wait once, and a later busy period gets a
/// fresh budget.
#[tokio::test(start_paused = true)]
async fn phase6_repeated_refresh_drains_share_one_budget_and_announce_the_wait() {
    use rship_core::notice::{Notice, clear_notice_hook, set_notice_hook};
    let _hook_lock = crate::NOTICE_HOOK_TEST_LOCK.lock().await;
    let seen: Arc<StdMutex<Vec<Notice>>> = Arc::new(StdMutex::new(Vec::new()));
    let seen_c = Arc::clone(&seen);
    set_notice_hook(Arc::new(move |n| {
        if matches!(n, Notice::RefreshDrain { .. }) {
            seen_c.lock().unwrap().push(n.clone());
        }
    }));

    // A private registry: under `cargo test`, other tests' refreshes are in flight on the
    // process-wide one at the same time.
    let reg = InflightRefreshRegistry::new();
    let stuck = reg.enter();
    let t0 = tokio::time::Instant::now();
    reg.drain(Duration::from_secs(10)).await;
    reg.drain(Duration::from_secs(10)).await;
    reg.drain(Duration::from_secs(10)).await;
    assert_eq!(
        t0.elapsed(),
        Duration::from_secs(10),
        "three drains of a stuck refresh must share one 10s budget"
    );
    {
        let notices = seen.lock().unwrap();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert!(matches!(
            notices[0],
            Notice::RefreshDrain { timeout, .. } if timeout == Duration::from_secs(10)
        ));
    }
    drop(stuck);

    // A new refresh starts a new busy period with a fresh budget.
    let again = reg.enter();
    let t1 = tokio::time::Instant::now();
    reg.drain(Duration::from_secs(3)).await;
    assert_eq!(t1.elapsed(), Duration::from_secs(3));
    drop(again);
    clear_notice_hook();
}

// --- Review 2026-12: token persistence edge cases -------------------------------------

/// Mock token endpoint: accepts only `expected_rt`, answers with a fresh access token and
/// the given raw `refresh_token` JSON value (e.g. `""` or `null`), recording every
/// refresh token it was sent.
async fn spawn_token_endpoint(
    expected_rt: &'static str,
    returned_rt: serde_json::Value,
) -> (std::net::SocketAddr, Arc<StdMutex<Vec<String>>>) {
    let sent: Arc<StdMutex<Vec<String>>> = Arc::default();
    let sent_c = sent.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/token",
        post(move |Form(params): Form<HashMap<String, String>>| {
            let sent_c = sent_c.clone();
            let calls = calls.clone();
            let returned_rt = returned_rt.clone();
            async move {
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                let rt = params.get("refresh_token").cloned().unwrap_or_default();
                sent_c.lock().unwrap().push(rt.clone());
                if rt != expected_rt {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": "invalid_grant" })),
                    );
                }
                (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "access_token": format!("acc-{n}"),
                        "refresh_token": returned_rt,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, sent)
}

fn expired_token(access: &str, refresh: Option<&str>) -> OAuthToken {
    OAuthToken {
        access_token: access.into(),
        refresh_token: refresh.map(str::to_string),
        token_type: "Bearer".into(),
        expires_at_unix_secs: 1_699_999_000,
        scope: None,
    }
}

/// Finding 8a: a refresh response carrying `"refresh_token": ""` must keep the existing
/// refresh token instead of persisting the empty string (which would make the next
/// refresh fail permanently).
#[tokio::test]
async fn oauth2_empty_refresh_token_in_refresh_response_keeps_existing_token() {
    let (addr, sent) = spawn_token_endpoint("rt-0", serde_json::json!("")).await;
    let store = Arc::new(InMemoryTokenStore::new(Some(expired_token(
        "acc-0",
        Some("rt-0"),
    ))));
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        store.clone(),
        clock.clone(),
    )
    .unwrap();

    assert_eq!(mgr.access_token().await.unwrap(), "acc-1");
    let persisted = store.load().unwrap().unwrap();
    assert_eq!(persisted.refresh_token.as_deref(), Some("rt-0"));

    clock.advance(std::time::Duration::from_secs(7200));
    assert_eq!(mgr.access_token().await.unwrap(), "acc-2");
    assert_eq!(*sent.lock().unwrap(), vec!["rt-0", "rt-0"]);
}

/// Finding 8b: the re-read under the refresh lock must not let a persisted record without
/// a refresh token replace a usable one held in memory.
#[tokio::test]
async fn oauth2_disk_record_without_refresh_token_does_not_replace_memory() {
    let (addr, sent) = spawn_token_endpoint("rt-0", serde_json::Value::Null).await;
    let store = Arc::new(InMemoryTokenStore::new(Some(expired_token(
        "acc-0",
        Some("rt-0"),
    ))));
    let clock = Arc::new(VirtualClock::new(1_700_000_000));
    let mgr = OAuth2TokenManager::new(
        make_refresh_cfg(format!("http://{addr}/token")),
        HttpTransport::new(TransportConfig::default()).unwrap(),
        store.clone(),
        clock.clone(),
    )
    .unwrap();
    assert_eq!(mgr.access_token().await.unwrap(), "acc-1");

    // Something (an older rship, another tool, a manual edit) rewrites the record without
    // a refresh token. The in-memory refresh token is still the only usable credential.
    store
        .save(&expired_token("acc-1", None))
        .expect("overwrite token record");
    let refreshed = mgr.force_refresh("acc-1").await;
    assert_eq!(refreshed.unwrap(), "acc-2");
    assert_eq!(*sent.lock().unwrap(), vec!["rt-0", "rt-0"]);
    let persisted = store.load().unwrap().unwrap();
    assert_eq!(persisted.refresh_token.as_deref(), Some("rt-0"));
}

/// Finding 8d: temp files abandoned by a killed writer contain tokens; a later save sweeps
/// stale ones (and only stale ones belonging to this token file).
#[test]
fn file_token_store_sweeps_stale_temp_files_but_keeps_fresh_and_foreign_ones() {
    let tmp = TempDirGuard::new("sweep");
    let tok_path = tmp.path().join("token.json");
    let stale = tmp.path().join(".token.json.4242.7.tmp");
    let fresh = tmp.path().join(".token.json.4243.1.tmp");
    let foreign = tmp.path().join(".other.json.4242.7.tmp");
    for p in [&stale, &fresh, &foreign] {
        std::fs::write(
            p,
            br#"{"access_token":"leaked","refresh_token":"leaked-rt"}"#,
        )
        .unwrap();
    }
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 3600);
    for p in [&stale, &foreign] {
        std::fs::File::options()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }

    let store = FileTokenStore::new(&tok_path);
    store.save(&expired_token("acc", Some("rt"))).unwrap();

    assert!(
        !stale.exists(),
        "stale temp file with token material must be swept"
    );
    assert!(
        fresh.exists(),
        "a fresh temp file may belong to a live writer"
    );
    assert!(
        foreign.exists(),
        "temp files of other token files are not ours to sweep"
    );
    assert_eq!(
        store.load().unwrap().unwrap().refresh_token.as_deref(),
        Some("rt")
    );
}
