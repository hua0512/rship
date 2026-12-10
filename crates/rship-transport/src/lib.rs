//! Split-plane HTTP transport, byte-progress stall watchdog, and per-scope
//! adaptive CUBIC rate limiting for `rship` cloud backends.
//!
//! Architectural invariants:
//! - **Control Plane**: multiplexed HTTP/2 client using `rustls-tls-native-roots`
//!   (+ optional `--ca-cert`), bounded response bodies, and explicit request timeout.
//! - **Data Plane**: defaults to `.http1_only()` so concurrent bulk uploads/downloads
//!   each use dedicated keep-alive TCP connections without TLS ALPN `h2` stream
//!   coalescing or unbounded `h2` receive-window slab bloat.
//! - **Stall Watchdog**: byte-progress idle deadline + separate connect & total
//!   deadlines catching stalled sources, blackholed TCP sockets, and hung responses.
//! - **Scoped Limiters**: isolated per `(remote, principal)` with AWS-SDK-style
//!   CUBIC send rate limiting, retry-quota token bucket, and write-QPS pacer.

#![forbid(unsafe_code)]

pub mod client;
pub mod cooldown;
pub mod limiter;
pub mod oauth;
pub mod slots;
pub mod watchdog;

#[cfg(all(test, unix))]
mod private_dirs_tests;

pub use client::{
    BodyStream, HttpDumpMode, HttpTransport, TransportConfig, format_redacted_headers,
    map_reqwest_error, parse_retry_after, read_bounded_body, read_bounded_body_with_deadlines,
    read_bounded_json, redact_url_credentials, redact_url_for_dump, redact_urls_in_text,
    validate_ca_cert_path, validate_proxy_url,
};
pub use cooldown::{
    COOLDOWN_CLOCK_SKEW_TOLERANCE_MS, DEFAULT_SHARED_COOLDOWN_MAX, FileCooldownStore,
    SharedCooldownStore, cooldown_scope_hash,
};
pub use limiter::{
    CubicConfig, DEFAULT_DATA_THROTTLE_COOLDOWN, LimiterPlane, LimiterRegistry, LimiterScope,
    MIN_SHARED_THROTTLE_COOLDOWN, RateLimiterConfig, RetryQuotaConfig, ScopedLimiter,
};
pub use slots::{
    OUT_OF_ORDER_SLOT_WAIT_TIMEOUT, ProcessSlotGuard, acquire_process_slot, process_slot_lock_path,
    try_acquire_process_slot_once,
};
pub use watchdog::{ProgressHandle, ProgressWatchdog, StallWatchdogStream, WatchedByteStream};

/// Serializes unit tests that install the process-global notice hook. `cargo test` runs a
/// binary's tests on parallel threads, where one test's `set_notice_hook` would replace
/// another's.
#[cfg(test)]
pub(crate) static NOTICE_HOOK_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
