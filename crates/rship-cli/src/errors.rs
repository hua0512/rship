//! Machine-readable error classification, distinct process exit codes, fatal `--json`
//! formatting, and `--json-progress` JSONL error event serialization for `rship-cli`.

use rship_core::{Error, ErrorCategory, ErrorKind, RetryClass};
use std::io::{self, Write};

/// Success.
pub const EXIT_OK: u8 = 0;

/// Construct a strongly-typed configuration/CLI-argument error (`EXIT_CONFIG = 7`).
pub fn config_err(msg: impl Into<String>) -> anyhow::Error {
    Error::config(msg).into()
}

/// Construct a strongly-typed user-cancellation error (`EXIT_CANCELLED = 130`).
pub fn cancelled_err(msg: impl Into<String>) -> anyhow::Error {
    Error::cancelled(msg).into()
}

/// Wrapper around a cancelled [`Error`] carrying the exact POSIX signal exit code
/// (`130` for `SIGINT`, `143` for `SIGTERM`).
#[derive(Debug)]
struct SignalCancelledError {
    exit_code: u8,
    source: Error,
}

impl std::fmt::Display for SignalCancelledError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.source.fmt(f)
    }
}

impl std::error::Error for SignalCancelledError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Construct a strongly-typed signal-cancellation error carrying the exact exit code
/// (`130` for `SIGINT`, `143` for `SIGTERM`).
pub fn signal_cancelled_err(msg: impl Into<String>, exit_code: u8) -> anyhow::Error {
    SignalCancelledError {
        exit_code,
        source: Error::cancelled(msg),
    }
    .into()
}

/// Marker error: stdout was closed by its reader (e.g. `rship ls -R | head -n 2`). `main`
/// ends the command quietly with exit code `0`.
#[derive(Debug)]
pub struct StdoutClosed;

impl std::fmt::Display for StdoutClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stdout closed by its reader")
    }
}

impl std::error::Error for StdoutClosed {}

/// Map a stdout write error: a broken pipe becomes [`StdoutClosed`], anything else stays
/// an I/O error.
pub fn stdout_write_err(err: io::Error) -> anyhow::Error {
    if err.kind() == io::ErrorKind::BrokenPipe {
        StdoutClosed.into()
    } else {
        anyhow::Error::new(err).context("write to stdout")
    }
}

/// Whether `err` (or any error in its chain) is [`StdoutClosed`].
pub fn is_stdout_closed(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<StdoutClosed>().is_some())
}

/// Whether `err` (or any error in its chain) is a signal cancellation (`130` / `143`).
pub fn is_signal_cancelled(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.downcast_ref::<SignalCancelledError>().is_some())
}

/// Construct a strongly-typed unsupported-feature error (`EXIT_CONFIG = 7`).
pub fn unsupported_err(msg: impl Into<String>) -> anyhow::Error {
    Error::unsupported(msg).into()
}
/// Unclassified / local I/O / permanent protocol error (or `rship check` differences).
pub const EXIT_ERROR: u8 = 1;
/// Unresolved sync/bisync conflicts (also `clap` CLI syntax/argument error).
pub const EXIT_CONFLICT: u8 = 2;
/// Missing source/destination file, directory, bucket, or object.
pub const EXIT_NOT_FOUND: u8 = 3;
/// Authentication, authorization, expired OAuth token, or permission failure.
pub const EXIT_AUTH: u8 = 4;
/// Transient network, timeout, session, source-mutation, or retryable failure.
pub const EXIT_TRANSIENT: u8 = 5;
/// Remote rate limit or throttling (HTTP 429 / 503).
pub const EXIT_RATE_LIMITED: u8 = 6;
/// Invalid configuration, CLI flag, proxy/CA setup, or unconfigured remote.
pub const EXIT_CONFIG: u8 = 7;
/// Storage quota or daily upload limit exhausted (e.g. Google Drive 750 GiB/day cap).
pub const EXIT_QUOTA_EXCEEDED: u8 = 8;
/// Exclusive destination advisory process lock is held by another `rship` process.
pub const EXIT_LOCK_BUSY: u8 = 9;
/// Interrupted / cancelled by signal (`SIGINT` / Ctrl-C).
pub const EXIT_CANCELLED: u8 = 130;
/// Terminated by `SIGTERM` (128 + 15).
#[cfg(unix)]
pub const EXIT_SIGTERM: u8 = 143;

/// Map a machine-readable [`ErrorCategory`] to its deterministic process exit code.
pub fn exit_code_for_category(category: ErrorCategory) -> u8 {
    match category {
        ErrorCategory::Config => EXIT_CONFIG,
        ErrorCategory::Auth => EXIT_AUTH,
        ErrorCategory::NotFound => EXIT_NOT_FOUND,
        ErrorCategory::QuotaExceeded => EXIT_QUOTA_EXCEEDED,
        ErrorCategory::RateLimited => EXIT_RATE_LIMITED,
        ErrorCategory::LockBusy => EXIT_LOCK_BUSY,
        ErrorCategory::Transient => EXIT_TRANSIENT,
        ErrorCategory::Conflict => EXIT_CONFLICT,
        ErrorCategory::Cancelled => EXIT_CANCELLED,
        ErrorCategory::Io | ErrorCategory::Other => EXIT_ERROR,
        _ => EXIT_ERROR,
    }
}

/// Structured classification of a fatal `anyhow::Error` surfaced to `main`.
#[derive(Debug, Clone)]
pub struct ClassifiedError {
    pub kind: ErrorKind,
    pub category: ErrorCategory,
    pub retry_class: RetryClass,
    pub retry_after_ms: Option<u64>,
    pub exit_code: u8,
    pub message: String,
    pub detail_message: String,
    pub causes: Vec<String>,
    pub hint: Option<&'static str>,
}

/// Classify an `anyhow::Error` by downcasting its causal chain (`rship_core::Error` first,
/// then `std::io::Error` / `toml::de::Error`) with a minimal fallback for unstructured errors.
pub fn classify_anyhow_error(err: &anyhow::Error) -> ClassifiedError {
    let chain: Vec<String> = err.chain().map(ToString::to_string).collect();
    let message = chain
        .first()
        .cloned()
        .unwrap_or_else(|| "unknown error".to_string());
    let causes = if chain.len() > 1 {
        chain[1..].to_vec()
    } else {
        Vec::new()
    };
    let full_msg = chain.join(" | ");
    let hint = crate::ui::infer_error_hint(&full_msg);

    for cause in err.chain() {
        if let Some(sig_err) = cause.downcast_ref::<SignalCancelledError>() {
            let core_err = &sig_err.source;
            let category = core_err.category();
            return ClassifiedError {
                kind: core_err.kind,
                category,
                retry_class: core_err.retry,
                retry_after_ms: None,
                exit_code: sig_err.exit_code,
                message,
                detail_message: core_err.to_string(),
                causes,
                hint,
            };
        }
        if let Some(core_err) = cause.downcast_ref::<Error>() {
            let category = core_err.category();
            let retry_after_ms = core_err
                .retry_after
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            return ClassifiedError {
                kind: core_err.kind,
                category,
                retry_class: core_err.retry,
                retry_after_ms,
                exit_code: exit_code_for_category(category),
                message,
                detail_message: core_err.to_string(),
                causes,
                hint,
            };
        }
    }

    for cause in err.chain() {
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            let mapped = Error::io("", io::Error::from(io_err.kind()));
            let category = mapped.category();
            return ClassifiedError {
                kind: mapped.kind,
                category,
                retry_class: mapped.retry,
                retry_after_ms: None,
                exit_code: exit_code_for_category(category),
                detail_message: io_err.to_string(),
                message,
                causes,
                hint,
            };
        }
        if cause.downcast_ref::<toml::de::Error>().is_some() {
            let category = ErrorCategory::Config;
            return ClassifiedError {
                kind: ErrorKind::Config,
                category,
                retry_class: RetryClass::Permanent,
                retry_after_ms: None,
                exit_code: exit_code_for_category(category),
                detail_message: cause.to_string(),
                message,
                causes,
                hint,
            };
        }
    }

    let lower = full_msg.to_ascii_lowercase();
    let (kind, retry_class) = if lower.contains("cancelled") || lower.contains("canceled") {
        (ErrorKind::Cancelled, RetryClass::Cancelled)
    } else if lower.contains("not configured")
        || lower.contains("invalid ")
        || lower.contains("unknown ")
        || lower.contains("missing ")
        || lower.contains("must be")
        || lower.contains("not enabled in this build")
    {
        (ErrorKind::Config, RetryClass::Permanent)
    } else if lower.contains("not found") || lower.contains("does not exist") {
        (ErrorKind::NotFound, RetryClass::Permanent)
    } else {
        (ErrorKind::Protocol, RetryClass::Permanent)
    };
    let category = ErrorCategory::from_kind_and_retry(kind, retry_class);

    ClassifiedError {
        kind,
        category,
        retry_class,
        retry_after_ms: None,
        exit_code: exit_code_for_category(category),
        detail_message: message.clone(),
        message,
        causes,
        hint,
    }
}

/// Format a fatal startup/runtime CLI error as a machine-readable JSON object for `stdout`
/// when `--json` is passed.
pub fn format_fatal_error_json(command: &str, classified: &ClassifiedError) -> serde_json::Value {
    let mut detail = serde_json::json!({
        "kind": classified.kind.as_str(),
        "category": classified.category.as_str(),
        "retry_class": classified.retry_class.as_str(),
        "message": classified.detail_message,
    });
    if let Some(ms) = classified.retry_after_ms {
        detail["retry_after_ms"] = serde_json::json!(ms);
    }

    let mut out = serde_json::json!({
        "ok": false,
        "fatal": true,
        "command": command,
        "exit_code": classified.exit_code,
        "error": classified.message,
        "error_category": classified.category.as_str(),
        "error_kind": classified.kind.as_str(),
        "retry_class": classified.retry_class.as_str(),
        "causes": classified.causes,
        "errors": [&classified.message],
        "error_details": [detail],
    });
    if let Some(ms) = classified.retry_after_ms {
        out["retry_after_ms"] = serde_json::json!(ms);
    }
    if let Some(hint) = classified.hint {
        out["hint"] = serde_json::json!(hint);
    }
    out
}

/// Format one structured newline-delimited JSON (`"event": "error"`) line for `stderr`
/// under `--json-progress`.
#[allow(clippy::too_many_arguments)]
pub fn format_error_jsonl(
    mode: &str,
    job_id: Option<&str>,
    path: Option<&str>,
    kind: ErrorKind,
    category: ErrorCategory,
    retry_class: RetryClass,
    retry_after_ms: Option<u64>,
    message: &str,
    fatal: bool,
) -> String {
    let ts_unix_ms = rship_core::time::now_unix_ms();
    serde_json::json!({
        "event": "error",
        "ts_unix_ms": ts_unix_ms,
        "mode": mode.to_ascii_lowercase(),
        "job_id": job_id,
        "path": path,
        "error": message,
        "error_kind": kind.as_str(),
        "error_category": category.as_str(),
        "retry_class": retry_class.as_str(),
        "retry_after_ms": retry_after_ms,
        "fatal": fatal,
    })
    .to_string()
}

/// Format a human-readable line describing a [`rship_core::notice::Notice`].
pub fn format_notice_message(notice: &rship_core::notice::Notice) -> String {
    match notice {
        rship_core::notice::Notice::LockWait {
            resource,
            remote,
            waited,
            timeout,
        } => {
            let waited_secs = waited.as_secs_f64();
            let target = match remote {
                Some(r) if !r.is_empty() => format!("`{resource}` on `{r}`"),
                _ => format!("`{resource}`"),
            };
            if timeout.is_zero() {
                format!(
                    "waiting for another rship process holding {target} ({waited_secs:.1}s elapsed)"
                )
            } else {
                format!(
                    "waiting for another rship process holding {target} ({waited_secs:.1}s elapsed, timeout {}s)",
                    timeout.as_secs()
                )
            }
        }
        rship_core::notice::Notice::RefreshDrain { timeout, .. } => format!(
            "finishing an in-flight OAuth token refresh before exit (up to {}s)",
            timeout.as_secs()
        ),
        rship_core::notice::Notice::LegacyCryptKdf {
            remote,
            shared_salt,
        } => {
            let salt = if *shared_salt {
                "a salt shared by every such vault"
            } else {
                "a user-chosen salt"
            };
            format!(
                "encrypted remote `{remote}` uses the legacy rship 0.1 key derivation ({salt}, \
                 19 MiB Argon2id), which makes its passphrase cheaper to attack offline. To migrate, \
                 create a new vault with `rship auth crypt <NEW> --target <NEW-LOCATION>` and copy \
                 the data across with `rship copy {remote}: <NEW>:`"
            )
        }
        rship_core::notice::Notice::PlaintextCredentials {
            remote,
            scheme,
            host,
        } => format!(
            "remote `{remote}` sends its {scheme} credentials to `{host}` over plain http://, \
             where anyone on the network path can read them; use an https:// URL"
        ),
        rship_core::notice::Notice::HighDeleteRatio {
            planned_file_deletes,
            observed_files,
            dry_run,
            ..
        } => rship_core::engine::high_delete_warning_message(
            *planned_file_deletes,
            *observed_files,
            *dry_run,
        ),
        other => format!("runtime notice: {other:?}"),
    }
}

/// Format one structured newline-delimited JSON (`"event": "notice"`) line for `stderr`
/// under `--json-progress`, matching the serialization style of [`format_error_jsonl`]
/// and [`crate::tui::format_progress_jsonl`].
pub fn format_notice_jsonl(notice: &rship_core::notice::Notice) -> String {
    let ts_unix_ms = rship_core::time::now_unix_ms();
    let message = format_notice_message(notice);
    match notice {
        rship_core::notice::Notice::LockWait {
            resource,
            remote,
            waited,
            timeout,
        } => {
            let waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX);
            let timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            serde_json::json!({
                "event": "notice",
                "ts_unix_ms": ts_unix_ms,
                "kind": "lock_wait",
                "resource": resource,
                "remote": remote,
                "waited_ms": waited_ms,
                "timeout_ms": timeout_ms,
                "message": message,
            })
            .to_string()
        }
        rship_core::notice::Notice::RefreshDrain { waited, timeout } => serde_json::json!({
            "event": "notice",
            "ts_unix_ms": ts_unix_ms,
            "kind": "refresh_drain",
            "waited_ms": u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
            "timeout_ms": u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            "message": message,
        })
        .to_string(),
        rship_core::notice::Notice::LegacyCryptKdf {
            remote,
            shared_salt,
        } => serde_json::json!({
            "event": "notice",
            "ts_unix_ms": ts_unix_ms,
            "kind": "legacy_crypt_kdf",
            "remote": remote,
            "shared_salt": shared_salt,
            "message": message,
        })
        .to_string(),
        rship_core::notice::Notice::PlaintextCredentials {
            remote,
            scheme,
            host,
        } => serde_json::json!({
            "event": "notice",
            "ts_unix_ms": ts_unix_ms,
            "kind": "plaintext_credentials",
            "remote": remote,
            "scheme": scheme,
            "host": host,
            "message": message,
        })
        .to_string(),
        rship_core::notice::Notice::HighDeleteRatio {
            job_id,
            planned_file_deletes,
            observed_files,
            dry_run,
        } => serde_json::json!({
            "event": "notice",
            "ts_unix_ms": ts_unix_ms,
            "kind": "high_delete",
            "job_id": job_id,
            "planned_file_deletes": planned_file_deletes,
            "observed_files": observed_files,
            "dry_run": dry_run,
            "message": message,
        })
        .to_string(),
        _ => serde_json::json!({
            "event": "notice",
            "ts_unix_ms": ts_unix_ms,
            "kind": "unknown",
            "message": message,
        })
        .to_string(),
    }
}

/// Atomically write one complete JSONL line to `stderr` under the global stderr lock so
/// concurrent progress ticks, notices, and real-time error events never interleave mid-line.
pub fn write_jsonl_stderr(line: &str) {
    // One `write(2)` per line: `stderr` is unbuffered, and separate writes for the line
    // and its newline can interleave with other processes sharing the same pipe.
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    let stderr = io::stderr();
    let mut guard = stderr.lock();
    let _ = guard.write_all(&buf);
    let _ = guard.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signal_and_stdout_closed_markers_survive_context_and_only_broken_pipe_is_quiet() {
        let sig = signal_cancelled_err("connection test interrupted by SIGINT", EXIT_CANCELLED)
            .context("wizard");
        assert!(is_signal_cancelled(&sig));
        assert!(!is_stdout_closed(&sig));

        let closed = stdout_write_err(io::Error::from(io::ErrorKind::BrokenPipe)).context("ls");
        assert!(is_stdout_closed(&closed));
        assert!(!is_signal_cancelled(&closed));

        // Any other stdout failure (e.g. a full disk) must still surface as an error.
        let full = stdout_write_err(io::Error::from(io::ErrorKind::StorageFull));
        assert!(!is_stdout_closed(&full));
    }

    #[test]
    fn refresh_drain_notice_formats_as_plain_line_and_jsonl() {
        let notice = rship_core::notice::Notice::RefreshDrain {
            waited: std::time::Duration::from_secs(1),
            timeout: std::time::Duration::from_secs(10),
        };
        let plain = format_notice_message(&notice);
        assert!(plain.contains("OAuth token refresh"), "{plain}");
        let line = format_notice_jsonl(&notice);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["event"], "notice");
        assert_eq!(v["kind"], "refresh_drain");
        assert_eq!(v["waited_ms"], 1000);
        assert_eq!(v["timeout_ms"], 10_000);
    }

    #[test]
    fn plaintext_credentials_notice_formats_as_plain_line_and_jsonl() {
        let notice = rship_core::notice::Notice::PlaintextCredentials {
            remote: "nas".to_string(),
            scheme: "Basic".to_string(),
            host: "nas.example".to_string(),
        };
        let plain = format_notice_message(&notice);
        assert!(
            plain.contains("`nas`") && plain.contains("Basic") && plain.contains("https://"),
            "{plain}"
        );
        let v: serde_json::Value = serde_json::from_str(&format_notice_jsonl(&notice)).unwrap();
        assert_eq!(v["event"], "notice");
        assert_eq!(v["kind"], "plaintext_credentials");
        assert_eq!(v["remote"], "nas");
        assert_eq!(v["scheme"], "Basic");
        assert_eq!(v["host"], "nas.example");
    }
    use std::time::Duration;

    #[test]
    fn classifies_all_core_error_categories_and_exit_codes() {
        let cases = [
            (
                Error::config("bad proxy"),
                ErrorCategory::Config,
                EXIT_CONFIG,
            ),
            (
                Error::permission_denied("401 revoked"),
                ErrorCategory::Auth,
                EXIT_AUTH,
            ),
            (
                Error::not_found("missing.mp4"),
                ErrorCategory::NotFound,
                EXIT_NOT_FOUND,
            ),
            (
                Error::quota_exceeded("750 GiB/day"),
                ErrorCategory::QuotaExceeded,
                EXIT_QUOTA_EXCEEDED,
            ),
            (
                Error::rate_limited("429", Some(Duration::from_secs(5))),
                ErrorCategory::RateLimited,
                EXIT_RATE_LIMITED,
            ),
            (
                Error::lock_busy("lock held"),
                ErrorCategory::LockBusy,
                EXIT_LOCK_BUSY,
            ),
            (
                Error::network("connection reset"),
                ErrorCategory::Transient,
                EXIT_TRANSIENT,
            ),
            (
                Error::timeout("stall"),
                ErrorCategory::Transient,
                EXIT_TRANSIENT,
            ),
            (
                Error::conflict("type flip"),
                ErrorCategory::Conflict,
                EXIT_CONFLICT,
            ),
            (
                Error::directory_not_empty("rmdir `photos`"),
                ErrorCategory::Conflict,
                EXIT_CONFLICT,
            ),
            (
                Error::cancelled("SIGINT"),
                ErrorCategory::Cancelled,
                EXIT_CANCELLED,
            ),
        ];

        for (core_err, expected_cat, expected_exit) in cases {
            let kind = core_err.kind;
            let wrapped = anyhow::Error::new(core_err).context("operation failed");
            let classified = classify_anyhow_error(&wrapped);
            assert_eq!(classified.kind, kind);
            assert_eq!(classified.category, expected_cat);
            assert_eq!(classified.exit_code, expected_exit);
            let json = format_fatal_error_json("moveto", &classified);
            assert_eq!(json["ok"], false);
            assert_eq!(json["fatal"], true);
            assert_eq!(json["error_category"], expected_cat.as_str());
            assert_eq!(json["exit_code"], expected_exit);
        }
    }

    #[test]
    fn phase3_r7_signal_cancelled_err_maps_sigint_130_and_sigterm_143() {
        let sigint = signal_cancelled_err("operation interrupted by SIGINT", EXIT_CANCELLED);
        let c_int = classify_anyhow_error(&sigint);
        assert_eq!(c_int.kind, ErrorKind::Cancelled);
        assert_eq!(c_int.category, ErrorCategory::Cancelled);
        assert_eq!(c_int.exit_code, 130);

        let sigterm = signal_cancelled_err("operation interrupted by SIGTERM", 143);
        let c_term = classify_anyhow_error(&sigterm);
        assert_eq!(c_term.kind, ErrorKind::Cancelled);
        assert_eq!(c_term.category, ErrorCategory::Cancelled);
        assert_eq!(c_term.exit_code, 143);
    }

    #[test]
    fn phase3_r12_notice_jsonl_shape_and_message_formatting() {
        let notice = rship_core::notice::Notice::LockWait {
            resource: "mkdir:2026-12-03".to_string(),
            remote: Some("gdrive".to_string()),
            waited: Duration::from_millis(1500),
            timeout: Duration::from_secs(300),
        };
        let line = format_notice_jsonl(&notice);
        assert!(
            !line.contains('\n'),
            "JSONL notice must be a single line: {line}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["event"], "notice");
        assert_eq!(parsed["kind"], "lock_wait");
        assert_eq!(parsed["resource"], "mkdir:2026-12-03");
        assert_eq!(parsed["remote"], "gdrive");
        assert_eq!(parsed["waited_ms"], 1500);
        assert_eq!(parsed["timeout_ms"], 300_000);
        assert!(parsed["ts_unix_ms"].as_i64().is_some());
        let msg = parsed["message"].as_str().unwrap();
        assert!(
            msg.starts_with("waiting for another rship process"),
            "unexpected notice message: {msg}"
        );
        assert!(msg.contains("mkdir:2026-12-03"));
        assert!(msg.contains("gdrive"));
    }
}
