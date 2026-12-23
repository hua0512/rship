//! What listing one side of a run learned besides its entries.

use crate::error::Error;
use crate::filter::FilterSet;
use crate::path::RelPath;
use crate::types::Entry;

use super::super::{MAX_REPORT_ERRORS, ProtectedDirs, TransferErrorInfo, safety, strip_rel_prefix};

pub(in crate::engine) struct ObservedSide {
    /// Every item was listed: a path the listing did not report does not exist.
    pub(in crate::engine) complete: bool,
    /// Everything the listing may have missed is held in `keep`
    /// ([`ProtectedDirs::is_unlisted`]). Always `true` when `complete` is.
    pub(in crate::engine) known: bool,
    pub(in crate::engine) errs: Vec<TransferErrorInfo>,
    /// Files that pass the filter (`--max-delete-percent`, high-delete notice).
    pub(in crate::engine) files: u64,
    /// Directories that hold an entry the filter excluded or pruned, and the items the
    /// listing could not report.
    pub(in crate::engine) keep: ProtectedDirs,
}

impl Default for ObservedSide {
    fn default() -> Self {
        Self {
            complete: true,
            known: true,
            errs: Vec::new(),
            files: 0,
            keep: ProtectedDirs::default(),
        }
    }
}

impl ObservedSide {
    /// The listing stopped before its end, or an entry was lost.
    pub(in crate::engine) fn mark_unknown(&mut self) {
        self.complete = false;
        self.known = false;
    }

    /// The listing could not be started.
    pub(in crate::engine) fn list_failed(&mut self, backend_name: &str, err: &Error) {
        self.mark_unknown();
        self.errs.push(TransferErrorInfo::from_error_with_message(
            None,
            err,
            format!("list `{backend_name}` failed: {err}"),
        ));
    }

    /// Record an error the listing yielded.
    pub(in crate::engine) fn listing_error(
        &mut self,
        backend_name: &str,
        prefix: &RelPath,
        filter: &FilterSet,
        err: &Error,
    ) {
        let info = match item_listing_error(backend_name, prefix, filter, err) {
            ListingError::Excluded(path) => {
                self.keep.protect_ancestors(&path);
                return;
            }
            ListingError::Item(path, info) => {
                self.complete = false;
                if !self.keep.hold_unlisted(&path) {
                    self.known = false;
                }
                info
            }
            ListingError::Listing(info) => {
                self.mark_unknown();
                info
            }
        };
        if self.errs.len() < MAX_REPORT_ERRORS {
            self.errs.push(info);
        }
    }

    /// Record a failed write into the run's index.
    pub(in crate::engine) fn index_error(&mut self, err: &Error, what: &str) {
        self.mark_unknown();
        self.errs.push(TransferErrorInfo::from_error_with_message(
            None,
            err,
            format!("sync index {what} failed: {err}"),
        ));
    }

    /// Admit one listed destination entry (already relative to the sync root), counting
    /// the files that pass the filter.
    pub(in crate::engine) fn admit_dst(
        &mut self,
        filter: &FilterSet,
        scan_started_ns: i64,
        entry: &Entry,
    ) -> bool {
        if !safety::admit_dst_entry(filter, entry, &mut self.keep) {
            return false;
        }
        if safety::is_observed_dst_file(filter, entry, scan_started_ns) {
            self.files += 1;
        }
        true
    }
}

/// What an error yielded by a listing means for the run.
#[derive(Debug)]
pub enum ListingError {
    /// The listing is incomplete: anything may be missing from it.
    Listing(TransferErrorInfo),
    /// Only this item could not be listed ([`Error::for_item`]).
    Item(RelPath, TransferErrorInfo),
    /// Only this item could not be listed, and the filter excludes it.
    Excluded(RelPath),
}

/// Classify `err`, yielded by a listing of `prefix` for a run with `filter`. Paths are
/// relative to `prefix`.
pub fn item_listing_error(
    backend_name: &str,
    prefix: &RelPath,
    filter: &FilterSet,
    err: &Error,
) -> ListingError {
    let item = err
        .item_path()
        .and_then(|path| strip_rel_prefix(path, prefix))
        .filter(|path| !path.is_root());
    match item {
        Some(path) if !filter.matches_file(&path) => ListingError::Excluded(path),
        Some(path) => {
            let info = TransferErrorInfo::from_error_with_message(
                Some(path.as_str().to_string()),
                err,
                format!("cannot list `{path}` on `{backend_name}`: {err}"),
            );
            ListingError::Item(path, info)
        }
        None => ListingError::Listing(TransferErrorInfo::from_error_with_message(
            None,
            err,
            format!("observe `{backend_name}` error: {err}"),
        )),
    }
}
