use super::*;
use axum::routing::get;
use axum::{Router, body::Body};
use http::header::{HeaderName, HeaderValue};
use tokio::net::TcpListener;

#[test]
fn parses_retry_after_delta_and_http_date() {
    let mut h = HeaderMap::new();
    h.insert(
        HeaderName::from_static("retry-after"),
        HeaderValue::from_static("12"),
    );
    assert_eq!(parse_retry_after(&h), Some(Duration::from_secs(12)));

    let future = rship_core::time::format_http_date(rship_core::time::now_unix_secs() + 30);
    h.insert(
        HeaderName::from_static("retry-after"),
        HeaderValue::from_str(&future).unwrap(),
    );
    let parsed = parse_retry_after(&h).unwrap();
    assert!(parsed.as_secs() >= 25 && parsed.as_secs() <= 35);

    h.insert(
        HeaderName::from_static("retry-after"),
        HeaderValue::from_static("Sun, 6 Nov 1994 08:49:37 +0000"),
    );
    assert_eq!(parse_retry_after(&h), Some(Duration::ZERO));
}

#[test]
fn parse_retry_after_handles_overflow_and_negative_headers() {
    let mut h = HeaderMap::new();
    h.insert(
        HeaderName::from_static("retry-after"),
        HeaderValue::from_static("99999999999999999999999"),
    );
    assert_eq!(parse_retry_after(&h), None);

    h.insert(
        HeaderName::from_static("retry-after"),
        HeaderValue::from_static("-5"),
    );
    assert_eq!(parse_retry_after(&h), None);

    h.insert(
        HeaderName::from_static("retry-after"),
        HeaderValue::from_static("0"),
    );
    assert_eq!(parse_retry_after(&h), Some(Duration::ZERO));
}

#[tokio::test]
async fn bounded_control_body_rejects_oversized_response() {
    let app = Router::new()
        .route("/small", get(|| async { r#"{"ok":true}"# }))
        .route("/huge", get(|| async { Body::from(vec![b'x'; 8192]) }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = TransportConfig {
        max_control_response_bytes: 1024,
        ..Default::default()
    };
    let transport = HttpTransport::new(cfg).unwrap();

    let ok_resp = transport
        .control_client()
        .get(format!("http://{addr}/small"))
        .send()
        .await
        .unwrap();
    let val: serde_json::Value = transport.read_control_json(ok_resp).await.unwrap();
    assert_eq!(val["ok"], true);

    let big_resp = transport
        .control_client()
        .get(format!("http://{addr}/huge"))
        .send()
        .await
        .unwrap();
    let err = transport.read_control_body(big_resp).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Protocol);
}

#[tokio::test]
async fn data_plane_uses_http1_only_by_default() {
    let cfg = TransportConfig::default();
    assert!(cfg.data_http1_only);
    let transport = HttpTransport::new(cfg).unwrap();

    let app = Router::new().route(
        "/ver",
        get(|req: axum::extract::Request| async move { format!("{:?}", req.version()) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let resp = transport
        .data_client()
        .get(format!("http://{addr}/ver"))
        .send()
        .await
        .unwrap();
    let body = resp.text().await.unwrap();
    assert_eq!(body, "HTTP/1.1");
}

#[test]
fn redact_url_credentials_scrubs_proxy_secrets() {
    let s = redact_url_credentials(
        "proxy error via socks5h://alice:super_secret_99@proxy.internal:1080/path",
    );
    assert!(!s.contains("alice"));
    assert!(!s.contains("super_secret_99"));
    assert!(s.contains("socks5h://***@proxy.internal:1080/path"));

    // Invalid proxy URL must also redact credentials from TransportConfig error,
    // including unencoded `#`, `?`, `/`, whitespace, quotes, `)`, and extra `@` in password!
    for bad_proxy in [
        "http://bob:topsecret@bad host:9999",
        "http://alice:sec#ret@proxy.corp:8080",
        "http://alice:sec?ret@proxy.corp:8080",
        "http://alice:sec/ret@proxy.corp:8080",
        "http://alice:my secret@proxy.corp:8080",
        "http://alice:P@ss#word@proxy.corp:8080",
        "http://alice:sec)ret@proxy.corp:8080",
        "http://alice:sec\"ret@proxy.corp:8080",
    ] {
        let err = validate_proxy_url(bad_proxy);
        if let Err(e) = err {
            let msg = e.to_string();
            assert!(!msg.contains("topsecret"), "leaked secret in error: {msg}");
            assert!(!msg.contains("bob"), "leaked user in error: {msg}");
            assert!(!msg.contains("alice"), "leaked user in error: {msg}");
            assert!(
                !msg.contains("sec"),
                "leaked password fragment in error: {msg}"
            );
            assert!(
                !msg.contains("word"),
                "leaked password suffix in error: {msg}"
            );
        }
        let scrubbed = redact_url_credentials(bad_proxy);
        assert!(!scrubbed.contains("alice"), "leaked user in `{scrubbed}`");
        assert!(!scrubbed.contains("sec"), "leaked pass in `{scrubbed}`");
        assert!(!scrubbed.contains("word"), "leaked suffix in `{scrubbed}`");
    }
    // Legitimate `@` inside object path (no authority credentials) must stay readable!
    let email_path = "https://storage.googleapis.com:443/b/bucket/o/alice@example.com?alt=media";
    assert_eq!(redact_url_credentials(email_path), email_path);
}

#[tokio::test]
async fn http_dump_redacts_secrets_in_headers_and_urls_and_executes_cleanly() {
    assert_eq!(HttpDumpMode::parse("headers"), Some(HttpDumpMode::Headers));
    assert_eq!(HttpDumpMode::parse("off"), Some(HttpDumpMode::None));
    assert_eq!(HttpDumpMode::parse("bogus"), None);

    let url = "https://user:pw@acct.blob.core.windows.net/c/f?sv=2022&sig=SUPER_SAS_SECRET;X-Amz-Signature=deadbeef&X-Amz-Security-Token=tok123&tempauth=OD_JWT_SECRET&upload_id=GDRIVE_SESS_99&%74oken=ENC_TOK&list-type=2#access_token=FRAG_TOK;state=ok";
    let safe = redact_url_for_dump(url);
    assert!(!safe.contains("pw"));
    assert!(!safe.contains("SUPER_SAS_SECRET"));
    assert!(!safe.contains("deadbeef"));
    assert!(!safe.contains("tok123"));
    assert!(!safe.contains("OD_JWT_SECRET"));
    assert!(!safe.contains("GDRIVE_SESS_99"));
    assert!(!safe.contains("ENC_TOK"));
    assert!(!safe.contains("FRAG_TOK"));
    assert!(safe.contains("list-type=2"));
    assert!(safe.contains("sig=***REDACTED***;X-Amz-Signature=***REDACTED***"));
    assert!(safe.contains("tempauth=***REDACTED***"));
    assert!(safe.contains("upload_id=***REDACTED***"));
    assert!(safe.contains("%74oken=***REDACTED***"));
    assert!(safe.contains("#access_token=***REDACTED***;state=ok"));

    let err_text = redact_urls_in_text(
        "error sending request for url (https://alice:pw#99@blob.example/x?sig=SAS_SECRET&sp=r): timeout",
    );
    assert!(!err_text.contains("alice"));
    assert!(!err_text.contains("pw#99"));
    assert!(!err_text.contains("SAS_SECRET"));
    assert!(err_text.contains("https://***@blob.example/x?sig=***REDACTED***&sp=r"));

    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=AKIA/2026, Signature=secret999"),
    );
    hdrs.insert(
        HeaderName::from_static("x-amz-security-token"),
        HeaderValue::from_static("IQoJb3JpZ2luX2VjSecret"),
    );
    hdrs.insert(
        HeaderName::from_static("x-amz-server-side-encryption-customer-key"),
        HeaderValue::from_static("RAW_SSEC_KEY_BASE64"),
    );
    hdrs.insert(
        HeaderName::from_static("x-goog-encryption-key"),
        HeaderValue::from_static("RAW_CSEK_KEY"),
    );
    hdrs.insert(
        HeaderName::from_static("x-goog-copy-source-encryption-key"),
        HeaderValue::from_static("RAW_COPY_CSEK_KEY"),
    );
    hdrs.insert(
        HeaderName::from_static("destination"),
        HeaderValue::from_static(
            "https://davuser:davpass@dav.example.com/remote.php/dav/files/u/a?token=DAV_TOK",
        ),
    );
    hdrs.insert(
        HeaderName::from_static("x-goog-upload-url"),
        HeaderValue::from_static("https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=RESUMABLE_CAP_SECRET"),
    );
    hdrs.insert(
        http::header::COOKIE,
        HeaderValue::from_static("session=topsecret"),
    );
    hdrs.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    hdrs.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_static("UNSIGNED-PAYLOAD"),
    );
    let formatted = format_redacted_headers(&hdrs);
    assert!(formatted.contains("authorization: AWS4-HMAC-SHA256 ***REDACTED***"));
    assert!(!formatted.contains("secret999"));
    assert!(!formatted.contains("IQoJb3JpZ2luX2VjSecret"));
    assert!(!formatted.contains("RAW_SSEC_KEY_BASE64"));
    assert!(!formatted.contains("RAW_CSEK_KEY"));
    assert!(!formatted.contains("RAW_COPY_CSEK_KEY"));
    assert!(!formatted.contains("davpass"));
    assert!(!formatted.contains("DAV_TOK"));
    assert!(!formatted.contains("RESUMABLE_CAP_SECRET"));
    assert!(!formatted.contains("topsecret"));
    assert!(formatted.contains(
        "destination: https://***@dav.example.com/remote.php/dav/files/u/a?token=***REDACTED***"
    ));
    assert!(formatted.contains("x-goog-upload-url: https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=***REDACTED***"));
    assert!(formatted.contains("content-type: application/json"));
    assert!(formatted.contains("x-amz-content-sha256: UNSIGNED-PAYLOAD"));

    // Exercise both control-plane and data-plane dump paths end-to-end.
    let app = Router::new().route("/ping", get(|| async { "pong" }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let transport =
        HttpTransport::new(TransportConfig::new().with_dump_mode(HttpDumpMode::Headers)).unwrap();
    let req1 = transport
        .control_client()
        .get(format!("http://{addr}/ping?sig=hide_me"))
        .header(http::header::AUTHORIZATION, "Bearer secret-tok");
    let r1 = transport
        .send_control_request("test-ctrl", req1)
        .await
        .unwrap();
    assert_eq!(r1.text().await.unwrap(), "pong");

    let req2 = transport.data_client().get(format!("http://{addr}/ping"));
    let r2 = transport
        .send_data_request("test-data", req2)
        .await
        .unwrap();
    assert_eq!(r2.text().await.unwrap(), "pong");
}

#[tokio::test]
async fn data_plane_does_not_transparently_decompress_gzip_payload() {
    // RFC 1952 gzip of "hello rship raw gzip data plane test payload - repeated repeated repeated 1234567890"
    const GZIP_WIRE_BYTES: &[u8] = &[
        0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0a, 0x6d, 0xc6, 0xdb, 0x09, 0x80,
        0x30, 0x0c, 0x05, 0xd0, 0x55, 0xee, 0x02, 0x82, 0xef, 0xc7, 0x38, 0x17, 0x1a, 0x6c, 0x21,
        0xd8, 0x90, 0x06, 0x44, 0xa7, 0x77, 0x01, 0xcf, 0xd7, 0xc9, 0xa2, 0x5a, 0xe1, 0x2d, 0x17,
        0x83, 0xf3, 0xc6, 0xf9, 0x16, 0x43, 0x62, 0x10, 0xa6, 0xbc, 0x04, 0x21, 0x2d, 0x60, 0x7c,
        0xb4, 0x32, 0xa1, 0x83, 0x8b, 0x09, 0x43, 0xd2, 0x4f, 0x86, 0x71, 0x9a, 0x97, 0x75, 0xdb,
        0x8f, 0xfe, 0x03, 0x7d, 0xb1, 0xa4, 0x75, 0x54, 0x00, 0x00, 0x00,
    ];

    let app = Router::new().route(
        "/gzip-object",
        get(|| async {
            let mut resp = axum::response::Response::new(Body::from(GZIP_WIRE_BYTES));
            resp.headers_mut().insert(
                http::header::CONTENT_ENCODING,
                HeaderValue::from_static("gzip"),
            );
            resp.headers_mut().insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&GZIP_WIRE_BYTES.len().to_string()).unwrap(),
            );
            resp
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let resp = transport
        .data_client()
        .get(format!("http://{addr}/gzip-object"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok()),
        Some("gzip"),
        "data plane must retain Content-Encoding: gzip header verbatim"
    );
    assert_eq!(
        resp.content_length(),
        Some(GZIP_WIRE_BYTES.len() as u64),
        "data plane must retain exact compressed Content-Length"
    );
    let wire = resp.bytes().await.unwrap();
    assert_eq!(
        wire.as_ref(),
        GZIP_WIRE_BYTES,
        "data plane must return raw compressed wire bytes without transparent decompression"
    );
}

#[tokio::test]
async fn send_long_control_request_overrides_short_control_timeout() {
    let app = Router::new().route(
        "/slow-rpc",
        get(|| async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            "slow-ok"
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    for dump_mode in [HttpDumpMode::None, HttpDumpMode::Headers] {
        let cfg = TransportConfig::new()
            .with_control_timeout(Duration::from_millis(60))
            .with_long_control_timeout(Duration::from_secs(2))
            .with_dump_mode(dump_mode);
        let transport = HttpTransport::new(cfg).unwrap();

        // Standard control request times out under control_timeout (60ms < 200ms).
        let req = transport
            .control_client()
            .get(format!("http://{addr}/slow-rpc"));
        let err = transport
            .send_control_request("slow-control-rpc", req)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Timeout);
        assert_eq!(err.retry, RetryClass::Retryable);

        // Long control request overrides timeout to long_control_timeout (2s > 200ms).
        let req_long = transport
            .control_client()
            .get(format!("http://{addr}/slow-rpc"));
        let ok = transport
            .send_long_control_request("slow-control-rpc-long", req_long)
            .await
            .unwrap();
        assert_eq!(ok.text().await.unwrap(), "slow-ok");

        // Explicit per-request timeout override also succeeds.
        let req_custom = transport
            .control_client()
            .get(format!("http://{addr}/slow-rpc"));
        let ok_custom = transport
            .send_control_request_with_timeout(
                "slow-control-rpc-custom",
                req_custom,
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(ok_custom.text().await.unwrap(), "slow-ok");
    }
}

#[test]
fn transport_plane_limiters_and_data_watchdog_finalize_config() {
    let cfg = TransportConfig::new().with_data_finalize_timeout(Duration::from_secs(420));
    let transport = HttpTransport::new(cfg).unwrap();

    assert_eq!(
        transport.data_watchdog().finalize_timeout(),
        Duration::from_secs(420)
    );

    let scope = LimiterScope::new("s3", "bucket");
    let ctrl = transport.control_limiter_for(scope.clone());
    let data = transport.data_limiter_for(scope.clone());
    let ctrl_cfg =
        transport.control_limiter_for_with_config(scope.clone(), RateLimiterConfig::default());
    let data_cfg = transport.data_limiter_for_with_config(scope, RateLimiterConfig::default());

    assert!(Arc::ptr_eq(&ctrl, &ctrl_cfg));
    assert!(Arc::ptr_eq(&data, &data_cfg));
    assert!(!Arc::ptr_eq(&ctrl, &data));
    data.record_throttle();
    assert!(data.snapshot().cubic_enabled);
    assert!(!ctrl.snapshot().cubic_enabled);
}

// --- Review 2026-12 regression tests -------------------------------------------------

/// Finding 1: a data-plane request has no wall-clock cap by default. A slow but healthy
/// single-shot PUT (e.g. generic WebDAV, which cannot chunk) must not be killed after a
/// fixed number of hours: only the stall and finalize timeouts bound it.
#[tokio::test(start_paused = true)]
async fn data_watchdog_has_no_wall_clock_cap_by_default() {
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    assert_eq!(transport.config().data_total_timeout, None);

    let wd = transport.data_watchdog();
    let handle = wd.handle();
    let res = wd
        .run(async move {
            // Trickle one byte every 10 s (well inside the 30 s stall timeout) for 7 h.
            let end = tokio::time::Instant::now() + Duration::from_secs(7 * 3600);
            while tokio::time::Instant::now() < end {
                tokio::time::sleep(Duration::from_secs(10)).await;
                handle.record_bytes(1);
            }
            Ok::<_, Error>(())
        })
        .await;
    assert!(res.is_ok(), "healthy 7 h upload must not time out: {res:?}");

    // The optional cap still works when configured explicitly.
    let capped = HttpTransport::new(
        TransportConfig::new().with_data_total_timeout(Some(Duration::from_secs(60))),
    )
    .unwrap();
    let wd = capped.data_watchdog();
    let handle = wd.handle();
    let err = wd
        .run(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                handle.record_bytes(1);
            }
            #[allow(unreachable_code)]
            Ok::<(), Error>(())
        })
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Timeout);
    assert!(err.message.contains("total timeout"), "{err}");
}

/// Finding 2: the fixed "long" timeouts never undercut the timeouts a user raised.
#[test]
fn long_and_finalize_timeouts_never_undercut_raised_control_and_stall_timeouts() {
    let transport = HttpTransport::new(
        TransportConfig::new()
            .with_control_timeout(Duration::from_secs(20 * 60))
            .with_data_stall_timeout(Duration::from_secs(10 * 60)),
    )
    .unwrap();
    assert_eq!(
        transport.config().long_control_timeout,
        Duration::from_secs(20 * 60),
        "long_control_timeout must be at least control_timeout"
    );
    assert_eq!(
        transport.config().data_finalize_timeout,
        Duration::from_secs(10 * 60),
        "data_finalize_timeout must be at least data_stall_timeout"
    );
    assert_eq!(
        transport.data_watchdog().finalize_timeout(),
        Duration::from_secs(10 * 60)
    );

    // Explicitly configured larger values are kept as-is.
    let transport = HttpTransport::new(
        TransportConfig::new()
            .with_long_control_timeout(Duration::from_secs(3600))
            .with_data_finalize_timeout(Duration::from_secs(1800)),
    )
    .unwrap();
    assert_eq!(
        transport.config().long_control_timeout,
        Duration::from_secs(3600)
    );
    assert_eq!(
        transport.config().data_finalize_timeout,
        Duration::from_secs(1800)
    );
}

/// Finding 2 (behavioural): with a raised control timeout, a "long" control request must
/// not get a shorter deadline than an ordinary one.
#[tokio::test]
async fn long_control_request_never_gets_less_time_than_an_ordinary_request() {
    let app = Router::new().route(
        "/slow-copy",
        get(|| async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            "copied"
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let transport = HttpTransport::new(
        TransportConfig::new()
            .with_control_timeout(Duration::from_secs(5))
            .with_long_control_timeout(Duration::from_millis(50)),
    )
    .unwrap();
    let req = transport
        .control_client()
        .get(format!("http://{addr}/slow-copy"));
    let resp = transport
        .send_long_control_request("CopyObject", req)
        .await
        .expect("long control request must get at least control_timeout");
    assert_eq!(resp.text().await.unwrap(), "copied");
}
/// Finding 5: in `--dump headers` mode the transport must execute a request on the client
/// that built it (e.g. a backend's no-redirect client), exactly like non-dump mode.
#[tokio::test]
async fn dump_mode_executes_on_the_client_that_built_the_request() {
    let app = Router::new()
        .route(
            "/moved",
            get(|| async {
                (
                    http::StatusCode::FOUND,
                    [(http::header::LOCATION, "/target")],
                )
            }),
        )
        .route("/target", get(|| async { "followed" }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    for dump_mode in [HttpDumpMode::None, HttpDumpMode::Headers] {
        let transport =
            HttpTransport::new(TransportConfig::new().with_dump_mode(dump_mode)).unwrap();
        let resp = transport
            .send_control_request("ctl", no_redirect.get(format!("http://{addr}/moved")))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            http::StatusCode::FOUND,
            "{dump_mode:?} control"
        );
        let resp = transport
            .send_data_request("data", no_redirect.get(format!("http://{addr}/moved")))
            .await
            .unwrap();
        assert_eq!(resp.status(), http::StatusCode::FOUND, "{dump_mode:?} data");
    }
}
#[derive(Clone, Default)]
struct SeenHeaders(Arc<std::sync::Mutex<Vec<HeaderMap>>>);

async fn spawn_header_recorder() -> (std::net::SocketAddr, SeenHeaders) {
    let seen = SeenHeaders::default();
    let app = Router::new()
        .route(
            "/landing",
            get(
                |axum::extract::State(seen): axum::extract::State<SeenHeaders>,
                 headers: HeaderMap| async move {
                    seen.0.lock().unwrap().push(headers);
                    "landed"
                },
            ),
        )
        .with_state(seen.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, seen)
}

/// Finding 7: a cross-origin redirect is still followed (providers legitimately redirect
/// downloads to pre-signed URLs on other hosts) but never forwards credential-bearing
/// headers, and never leaks the previous URL's query (e.g. an Azure SAS) via `Referer`.
#[tokio::test]
async fn cross_origin_redirect_is_followed_without_credential_headers_or_referer() {
    let (foreign, seen) = spawn_header_recorder().await;
    let origin_app = Router::new().route(
        "/start",
        get(move || async move {
            (
                http::StatusCode::FOUND,
                [(http::header::LOCATION, format!("http://{foreign}/landing"))],
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, origin_app).await;
    });

    let mut secret = HeaderValue::from_static("SESSION_TOKEN_SECRET");
    secret.set_sensitive(true);
    let mut sse_key = HeaderValue::from_static("SSE_C_KEY_SECRET");
    sse_key.set_sensitive(true);
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let start = format!("http://{origin}/start?sv=2024&sig=SAS_SECRET");
    for plane in ["control", "data"] {
        let client = if plane == "control" {
            transport.control_client()
        } else {
            transport.data_client()
        };
        let req = client
            .get(&start)
            .header(http::header::AUTHORIZATION, "Bearer AUTH_SECRET")
            .header("x-amz-security-token", secret.clone())
            .header("x-amz-server-side-encryption-customer-key", sse_key.clone())
            .header(http::header::RANGE, "bytes=0-9");
        let resp = if plane == "control" {
            transport.send_control_request("ctl", req).await.unwrap()
        } else {
            transport.send_data_request("data", req).await.unwrap()
        };
        assert_eq!(resp.status(), http::StatusCode::OK, "{plane}");
        assert_eq!(resp.text().await.unwrap(), "landed");
    }

    let seen = seen.0.lock().unwrap();
    assert_eq!(seen.len(), 2);
    for headers in seen.iter() {
        assert!(headers.get(http::header::AUTHORIZATION).is_none());
        assert!(headers.get("x-amz-security-token").is_none(), "{headers:?}");
        assert!(
            headers
                .get("x-amz-server-side-encryption-customer-key")
                .is_none(),
            "{headers:?}"
        );
        assert!(
            headers.get(http::header::REFERER).is_none(),
            "Referer leaks the previous URL's query: {headers:?}"
        );
        // Non-credential headers survive, so a redirected ranged GET still works.
        assert_eq!(headers.get(http::header::RANGE).unwrap(), "bytes=0-9");
    }
}

/// Finding 7: a streamed upload body cannot be replayed. A cross-origin redirect on it is
/// never followed: reqwest hands back a 307/308 as-is, and a 303 (which would turn into a
/// bodiless GET) fails with a protocol error. The other host is never contacted.
#[tokio::test]
async fn cross_origin_redirect_on_a_streamed_upload_never_reaches_the_target() {
    let (foreign, seen) = spawn_header_recorder().await;
    let origin_app = Router::new().route(
        "/upload/{code}",
        axum::routing::put(
            move |axum::extract::Path(code): axum::extract::Path<u16>| async move {
                (
                    http::StatusCode::from_u16(code).unwrap(),
                    [(http::header::LOCATION, format!("http://{foreign}/landing"))],
                )
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, origin_app).await;
    });

    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let streamed_put = |code: u16| {
        let body = futures::stream::iter(vec![Ok::<_, std::io::Error>(Bytes::from_static(
            b"payload",
        ))]);
        transport
            .data_client()
            .put(format!("http://{origin}/upload/{code}"))
            .header(http::header::CONTENT_LENGTH, "7")
            .header(http::header::AUTHORIZATION, "Bearer AUTH_SECRET")
            .body(reqwest::Body::wrap_stream(body))
    };

    let resp = transport
        .send_data_request("PUT", streamed_put(307))
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::TEMPORARY_REDIRECT);

    let err = transport
        .send_data_request("PUT", streamed_put(303))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Protocol, "{err}");
    assert!(err.message.contains("stream"), "{err}");

    assert!(seen.0.lock().unwrap().is_empty());
}
/// Finding 3: the control-body cap error says what was being read and how to raise it.
#[tokio::test]
async fn control_body_cap_error_names_the_response_and_the_setting_to_raise() {
    let app = Router::new()
        .route(
            "/dav/flat-dir/",
            get(|| async { Body::from(vec![b'x'; 8192]) }),
        )
        .route(
            "/dav/streamed-dir/",
            get(|| async {
                let chunks = (0..8).map(|_| Ok::<_, std::io::Error>(Bytes::from(vec![b'y'; 1024])));
                Body::from_stream(futures::stream::iter(chunks))
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let transport = HttpTransport::new(TransportConfig {
        max_control_response_bytes: 1024,
        ..Default::default()
    })
    .unwrap();
    for path in ["/dav/flat-dir/", "/dav/streamed-dir/"] {
        let resp = transport
            .control_client()
            .get(format!("http://{addr}{path}"))
            .send()
            .await
            .unwrap();
        let err = transport.read_control_body(resp).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::Protocol);
        assert!(err.message.contains(path), "error must name the URL: {err}");
        assert!(
            err.message.contains("max_control_response"),
            "error must say how to raise the limit: {err}"
        );
    }
}

/// Finding 3: a streamed control-plane body is bounded by the data-plane idle watchdog,
/// not by the control total deadline, and can carry its own byte cap.
#[tokio::test]
async fn streamed_control_body_is_bounded_by_idle_watchdog_not_control_deadline() {
    fn slow_body(gap_ms: u64) -> Body {
        let chunks = futures::stream::iter(0..6).then(move |_| async move {
            tokio::time::sleep(Duration::from_millis(gap_ms)).await;
            Ok::<_, std::io::Error>(Bytes::from(vec![b'z'; 1024]))
        });
        Body::from_stream(chunks)
    }
    let app = Router::new()
        .route("/listing", get(|| async { slow_body(80) }))
        .route("/stalls", get(|| async { slow_body(900) }))
        .route(
            "/slow-headers",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(600)).await;
                "late"
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // The whole body takes ~480 ms: longer than the 200 ms control timeout, but no gap
    // reaches the 400 ms idle timeout.
    let transport = HttpTransport::new(
        TransportConfig::new()
            .with_control_timeout(Duration::from_millis(200))
            .with_data_stall_timeout(Duration::from_millis(400))
            .with_max_control_response_bytes(1024),
    )
    .unwrap();
    let url = |p: &str| format!("http://{addr}{p}");

    let buffered = transport
        .send_control_request("list", transport.control_client().get(url("/listing")))
        .await
        .unwrap();
    assert!(transport.read_control_body(buffered).await.is_err());

    let resp = transport
        .send_control_request_streaming(
            "list",
            transport.control_client().get(url("/listing")),
            None,
        )
        .await
        .unwrap();
    let mut body = transport.control_body_stream("list", resp, None);
    let mut total = 0usize;
    while let Some(chunk) = body.next().await {
        total += chunk.unwrap().len();
    }
    assert_eq!(total, 6 * 1024);

    // Idle watchdog: a 900 ms gap trips the 400 ms stall timeout.
    let resp = transport
        .send_control_request_streaming(
            "list",
            transport.control_client().get(url("/stalls")),
            None,
        )
        .await
        .unwrap();
    let mut body = transport.control_body_stream("list", resp, None);
    let err = loop {
        match body.next().await {
            Some(Ok(_)) => continue,
            Some(Err(e)) => break e,
            None => panic!("stalled body must fail"),
        }
    };
    assert_eq!(err.kind, ErrorKind::Timeout);
    assert!(err.is_retryable());

    // Per-request byte cap on the stream.
    let resp = transport
        .send_control_request_streaming(
            "list",
            transport.control_client().get(url("/listing")),
            None,
        )
        .await
        .unwrap();
    let mut body = transport.control_body_stream("list", resp, Some(2048));
    let err = loop {
        match body.next().await {
            Some(Ok(_)) => continue,
            Some(Err(e)) => break e,
            None => panic!("capped body must fail"),
        }
    };
    assert_eq!(err.kind, ErrorKind::Protocol);
    assert!(err.message.contains("/listing"), "{err}");
    assert!(body.next().await.is_none());

    // Headers are still bounded (by `control_timeout` unless overridden).
    let err = transport
        .send_control_request_streaming(
            "list",
            transport.control_client().get(url("/slow-headers")),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.kind, ErrorKind::Timeout);
    let resp = transport
        .send_control_request_streaming(
            "list",
            transport.control_client().get(url("/slow-headers")),
            Some(Duration::from_secs(5)),
        )
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "late");

    // Per-request buffered cap override (with a long enough deadline for the slow body).
    let resp = transport
        .send_control_request_with_timeout(
            "list",
            transport.control_client().get(url("/listing")),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let body = transport
        .read_control_body_limited(resp, 64 * 1024)
        .await
        .unwrap();
    assert_eq!(body.len(), 6 * 1024);
}

/// Finding 7: credentials also travel in request bodies (an OAuth refresh form). A
/// cross-origin 307/308 would resend the body, so it is refused; a 303 turns the request
/// into a bodiless GET and is followed.
#[tokio::test]
async fn cross_origin_redirect_never_resends_a_request_body() {
    let (foreign, seen) = spawn_header_recorder().await;
    let origin_app = Router::new().route(
        "/token/{code}",
        axum::routing::post(
            move |axum::extract::Path(code): axum::extract::Path<u16>| async move {
                (
                    http::StatusCode::from_u16(code).unwrap(),
                    [(http::header::LOCATION, format!("http://{foreign}/landing"))],
                )
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, origin_app).await;
    });

    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", "RT_SECRET"),
    ];
    for code in [307u16, 308] {
        let req = transport
            .control_client()
            .post(format!("http://{origin}/token/{code}"))
            .form(&form);
        let err = transport
            .send_control_request("refresh", req)
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::Protocol, "{code}: {err}");
        assert!(err.message.contains("request body"), "{err}");
    }
    assert!(seen.0.lock().unwrap().is_empty());

    let req = transport
        .control_client()
        .post(format!("http://{origin}/token/303"))
        .form(&form);
    let resp = transport
        .send_control_request("refresh", req)
        .await
        .unwrap();
    assert_eq!(resp.text().await.unwrap(), "landed");
    let seen = seen.0.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].get(http::header::CONTENT_TYPE).is_none());
}
