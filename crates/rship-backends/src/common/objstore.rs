//! Ranged-read validation for HTTP backends, directory-marker bookkeeping and reporting of
//! unrepresentable object keys.

use http::{HeaderMap, StatusCode};
#[cfg(any(feature = "gcs", feature = "azureblob"))]
use rship_core::backend::{BackendPath, DeleteBatchOutcome};
use rship_core::{Error, Result};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(feature = "s3", feature = "gcs"))]
use std::time::Duration;

#[cfg(any(feature = "s3", feature = "gcs"))]
use super::BoundedSessionMap;
use super::lock_unpoisoned;

/// Directory-marker keys (`"<dir>/"`) that uploads need not write again: the marker is
/// stored, another object occupies the key, or the credentials may not write there.
///
/// Only uploads trust it. An explicit `mkdir` always asks the server, and an entry expires
/// so that a marker removed by someone else comes back.
#[cfg(any(feature = "s3", feature = "gcs"))]
#[derive(Debug)]
pub(crate) struct SettledMarkers(Mutex<BoundedSessionMap<String, ()>>);

#[cfg(any(feature = "s3", feature = "gcs"))]
impl SettledMarkers {
    const MAX_ENTRIES: usize = 16 * 1024;
    const TTL: Duration = Duration::from_secs(10 * 60);

    pub(crate) fn new() -> Self {
        Self(Mutex::new(BoundedSessionMap::new(
            Self::MAX_ENTRIES,
            Self::TTL,
        )))
    }

    pub(crate) fn contains(&self, marker_key: &String) -> bool {
        let mut map = lock_unpoisoned(&self.0);
        map.prune_expired();
        // `peek` does not extend the entry's life.
        map.peek(marker_key).is_some()
    }

    pub(crate) fn insert(&self, marker_key: String) {
        lock_unpoisoned(&self.0).insert(marker_key, ());
    }

    /// Record an upload's attempt to write a marker. The upload does not depend on it, so a
    /// failure is only logged. A permanent one would repeat for every file and is settled.
    pub(crate) fn record<T>(&self, marker_key: String, attempt: Result<T>) {
        if let Err(e) = attempt {
            tracing::warn!(key = %marker_key, error = %e, "could not write directory marker");
            if e.retry != rship_core::RetryClass::Permanent {
                return;
            }
        }
        self.insert(marker_key);
    }

    pub(crate) fn remove(&self, marker_key: &String) {
        lock_unpoisoned(&self.0).remove(marker_key);
    }
}

/// Compute a sibling key without changing the source key used for copy and delete.
/// Trailing separators belong to the file, interior separators to its raw parent.
#[cfg(any(feature = "gcs", feature = "azureblob"))]
pub(crate) fn rename_target(raw: &str, new_name: &str) -> Result<String> {
    let source = raw.trim_end_matches('/');
    if source.is_empty()
        || matches!(new_name, "" | "." | "..")
        || new_name.contains(['/', '\\', '\0'])
    {
        return Err(Error::invalid_path(
            "object rename requires a source and a single filename",
        ));
    }
    Ok(match source.rsplit_once('/') {
        Some((parent, _)) => format!("{parent}/{new_name}"),
        None => new_name.to_owned(),
    })
}

/// `StorageBackend::delete_batch_detailed` for a backend without a bulk delete: `delete`
/// answers `Ok(false)` for a path where nothing had to be deleted.
#[cfg(any(feature = "gcs", feature = "azureblob"))]
pub(crate) async fn delete_batch_detailed<F, Fut>(
    paths: &[BackendPath],
    delete: F,
) -> DeleteBatchOutcome
where
    F: Fn(BackendPath) -> Fut,
    Fut: Future<Output = Result<bool>>,
{
    use futures::StreamExt;
    let mut outcome = DeleteBatchOutcome::default();
    let mut results = futures::stream::iter(paths.to_vec())
        .map(|bp| {
            let deleted = delete(bp.clone());
            async move { (bp, deleted.await) }
        })
        .buffer_unordered(16);
    while let Some((bp, deleted)) = results.next().await {
        match deleted {
            Ok(true) => {}
            Ok(false) => outcome.already_gone.push(bp),
            Err(e) => outcome.failures.push((bp, e)),
        }
    }
    outcome
}

/// Check that a ranged `GET` reply carries exactly the bytes that were asked for.
///
/// A `206` must name the requested range in `Content-Range: bytes <start>-<end>/<total>`;
/// a cache or gateway that answers with another range (or none) is rejected, since ranged
/// reads have no other end-to-end check. `<total>` (when not `*`) must equal `total_len`:
/// a different total means the object changed size since it was observed. A `200` is only
/// valid when the whole object was requested.
pub fn check_range_reply(
    context: &str,
    status: StatusCode,
    headers: &HeaderMap,
    offset: u64,
    len: u64,
    total_len: u64,
) -> Result<()> {
    let end_inclusive = offset
        .checked_add(len)
        .and_then(|end| end.checked_sub(1))
        .ok_or_else(|| Error::invalid_geometry(format!("{context}: invalid read range")))?;
    if status == StatusCode::OK {
        if offset == 0 && len == total_len {
            return Ok(());
        }
        return Err(Error::protocol(format!(
            "{context}: server ignored Range bytes={offset}-{end_inclusive} and returned the whole object (HTTP 200)"
        )));
    }
    if status != StatusCode::PARTIAL_CONTENT {
        return Err(Error::protocol(format!(
            "{context}: unexpected HTTP {} for a ranged read",
            status.as_u16()
        )));
    }
    let raw = headers
        .get(http::header::CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| {
            Error::protocol(format!(
                "{context}: HTTP 206 without Content-Range for bytes={offset}-{end_inclusive}"
            ))
        })?;
    let Some((start, end, total)) = parse_content_range(raw) else {
        return Err(Error::protocol(format!(
            "{context}: unparseable Content-Range `{raw}` for bytes={offset}-{end_inclusive}"
        )));
    };
    if let Some(total) = total
        && total != total_len
    {
        return Err(Error::source_mutated(format!(
            "{context}: object size changed from {total_len} to {total} bytes (Content-Range `{raw}`)"
        )));
    }
    if start != offset || end != end_inclusive {
        return Err(Error::protocol(format!(
            "{context}: requested bytes={offset}-{end_inclusive} but the server returned Content-Range `{raw}`"
        )));
    }
    Ok(())
}

/// Parse `bytes <start>-<end>/<total|*>` (RFC 9110 §14.4) into `(start, end, total)`.
fn parse_content_range(raw: &str) -> Option<(u64, u64, Option<u64>)> {
    let (unit, rest) = raw.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.trim().split_once('-')?;
    let start: u64 = start.trim().parse().ok()?;
    let end: u64 = end.trim().parse().ok()?;
    if end < start {
        return None;
    }
    let total = match total.trim() {
        "*" => None,
        t => Some(t.parse::<u64>().ok()?),
    };
    Some((start, end, total))
}

/// Keys one listing skipped because they cannot be represented as a
/// [`rship_core::path::RelPath`] (a `.` or `..` segment, or a NUL byte).
///
/// Such a key is never transferred, compared or deleted. It cannot make a delete unsafe: no
/// other backend can hold a path that maps to it, and a directory delete on an object store
/// checks the raw keys under the directory, so the directory that holds it is never removed.
/// It must not vanish silently, though, so each listing reports the count once.
#[derive(Debug, Default)]
pub struct SkippedListingKeys {
    count: AtomicU64,
    first: Mutex<Option<String>>,
}

impl SkippedListingKeys {
    /// Record one skipped key.
    pub fn record(&self, key: &str, err: &Error) {
        tracing::debug!(key = %key, error = %err, "skipping listed object key that is not a valid path");
        if self.count.fetch_add(1, Ordering::Relaxed) == 0 {
            *lock_unpoisoned(&self.first) = Some(key.to_string());
        }
    }

    /// Number of keys skipped so far.
    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }

    /// Log one warning with the count when any key was skipped.
    pub fn report(&self, backend: &str, prefix: &str) {
        let count = self.count();
        if count == 0 {
            return;
        }
        let first = lock_unpoisoned(&self.first).clone().unwrap_or_default();
        tracing::warn!(
            backend,
            prefix = %prefix,
            skipped = count,
            first_key = %first,
            "{count} listed object key(s) contain a `.`/`..` segment or a NUL byte and cannot be represented as paths; they were skipped and are not transferred, compared or deleted"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn with_range(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            http::header::CONTENT_RANGE,
            HeaderValue::from_str(v).unwrap(),
        );
        h
    }

    #[test]
    fn range_reply_must_match_the_request() {
        let ok = with_range("bytes 10-19/100");
        check_range_reply("t", StatusCode::PARTIAL_CONTENT, &ok, 10, 10, 100).unwrap();
        check_range_reply(
            "t",
            StatusCode::PARTIAL_CONTENT,
            &with_range("bytes 10-19/*"),
            10,
            10,
            100,
        )
        .unwrap();

        let shifted = with_range("bytes 0-9/100");
        let e =
            check_range_reply("t", StatusCode::PARTIAL_CONTENT, &shifted, 10, 10, 100).unwrap_err();
        assert_eq!(e.kind, rship_core::ErrorKind::Protocol);

        let resized = with_range("bytes 10-19/120");
        let e =
            check_range_reply("t", StatusCode::PARTIAL_CONTENT, &resized, 10, 10, 100).unwrap_err();
        assert_eq!(e.kind, rship_core::ErrorKind::SourceMutated);

        let e = check_range_reply(
            "t",
            StatusCode::PARTIAL_CONTENT,
            &HeaderMap::new(),
            10,
            10,
            100,
        )
        .unwrap_err();
        assert_eq!(e.kind, rship_core::ErrorKind::Protocol);
        for bad in [
            "bytes10-19/100",
            "bytes 19-10/100",
            "items 10-19/100",
            "bytes 10-19",
            "bytes x-19/100",
        ] {
            assert!(
                check_range_reply(
                    "t",
                    StatusCode::PARTIAL_CONTENT,
                    &with_range(bad),
                    10,
                    10,
                    100
                )
                .is_err(),
                "{bad}"
            );
        }

        check_range_reply("t", StatusCode::OK, &HeaderMap::new(), 0, 100, 100).unwrap();
        check_range_reply(
            "t",
            StatusCode::PARTIAL_CONTENT,
            &with_range("Bytes 99-99/100"),
            99,
            1,
            100,
        )
        .unwrap();
        assert!(
            check_range_reply("t", StatusCode::PARTIAL_CONTENT, &ok, u64::MAX, 2, 100).is_err()
        );
        assert!(check_range_reply("t", StatusCode::OK, &HeaderMap::new(), 10, 10, 100).is_err());
    }

    #[test]
    fn skipped_keys_count_and_keep_the_first() {
        let s = SkippedListingKeys::default();
        s.report("s3", "");
        s.record("a/../b", &Error::invalid_path("x"));
        s.record("c/./d", &Error::invalid_path("y"));
        assert_eq!(s.count(), 2);
        assert_eq!(lock_unpoisoned(&s.first).as_deref(), Some("a/../b"));
        s.report("s3", "");
    }
}
