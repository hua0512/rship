//! Native Google documents (Docs, Sheets, Slides, Drawings) listed as exported files.
//!
//! Drive reports neither a size nor a checksum for a native document. Recognizing one
//! ([`GdriveBackend::project_export`]) costs no request; its entry gets a size and a SHA-256
//! by exporting it once ([`GdriveBackend::measure_entry`]), and the inventory keeps that
//! measurement until the document's `modifiedTime` changes.
//!
//! Google may return other bytes each time it exports the same version of a document, so
//! the bytes measured are kept in memory (up to a limit) for the transfer, and
//! [`GdriveBackend::refresh_export`] updates an entry whose bytes are gone right before it
//! is transferred.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::sync::Mutex as StdMutex;

use super::tree::ProbeFileOutcome;
use super::{DriveFile, GdriveBackend};
use crate::common::lock_unpoisoned;
use crate::gdrive::changes::ExportTag;
use crate::gdrive::query::{
    EXPORT_MIME, SHORTCUT_MIME, is_exportable_workspace_doc, parse_rfc3339_nanos,
};
use bytes::Bytes;
use http::Method;
use rship_core::path::RelPath;
use rship_core::source::DataSource;
use rship_core::state::{DeltaChangeBatch, DeltaNodeRecord, DeltaScope};
use rship_core::types::{ByteRange, Checksum, Entry, HashKind};
use rship_core::{Error, ErrorKind, Result};
use sha2::{Digest, Sha256};

/// Documents exported at once. Google limits an export to 10 MB, held in memory.
const EXPORT_LANES: usize = 4;
const MAX_EXPORT_BYTES: usize = 10 * 1024 * 1024;
/// Exported bytes kept in memory for the transfers that follow a listing.
const MAX_HELD_EXPORT_BYTES: usize = 64 * 1024 * 1024;
const MAX_MEASURED_EXPORTS: usize = 65_536;

const FORMATS: &[(&str, &str, &str)] = &[
    (
        "docx",
        "document",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    (
        "xlsx",
        "spreadsheet",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
    (
        "pptx",
        "presentation",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ),
    ("svg", "drawing", "image/svg+xml"),
    (
        "pdf",
        "document spreadsheet presentation drawing",
        "application/pdf",
    ),
    ("txt", "document presentation", "text/plain"),
    ("md", "document", "text/markdown"),
    ("rtf", "document", "application/rtf"),
    ("epub", "document", "application/epub+zip"),
    ("odt", "document", "application/vnd.oasis.opendocument.text"),
    (
        "ods",
        "spreadsheet",
        "application/vnd.oasis.opendocument.spreadsheet",
    ),
    (
        "odp",
        "presentation",
        "application/vnd.oasis.opendocument.presentation",
    ),
    ("csv", "spreadsheet", "text/csv"),
    ("tsv", "spreadsheet", "text/tab-separated-values"),
    ("zip", "document spreadsheet", "application/zip"),
    ("png", "presentation drawing", "image/png"),
    ("jpg", "presentation drawing", "image/jpeg"),
    ("jpeg", "presentation drawing", "image/jpeg"),
    ("mp4", "vid", "video/mp4"),
];

pub(super) fn format_for(config: &str, mime: &str) -> Option<(&'static str, &'static str)> {
    let kind = mime.strip_prefix("application/vnd.google-apps.")?;
    config
        .split(',')
        .chain(["docx", "xlsx", "pptx", "svg"])
        .find_map(|s| {
            let ext = s.trim().trim_start_matches('.');
            FORMATS
                .iter()
                .find(|(e, k, _)| {
                    e.eq_ignore_ascii_case(ext) && k.split_ascii_whitespace().any(|v| v == kind)
                })
                .map(|&(e, _, m)| (e, m))
        })
}

/// The size and digest of one export of a document, and its bytes while they are kept.
#[derive(Clone)]
struct MeasuredExport {
    /// The document's `modifiedTime`, read before it was exported: an edit in between
    /// shows up as a newer document, never as an unchanged one.
    mtime_ns: i64,
    size: u64,
    sha256: String,
    bytes: Option<Bytes>,
}

/// The document and format an export was made from.
type ExportKey = (String, &'static str);

#[derive(Default)]
struct MeasuredExports {
    by_document: HashMap<ExportKey, MeasuredExport>,
    /// Keys whose bytes are kept, oldest first.
    held: VecDeque<ExportKey>,
    held_bytes: usize,
}

impl MeasuredExports {
    fn insert(&mut self, key: ExportKey, export: MeasuredExport) {
        if self.by_document.len() >= MAX_MEASURED_EXPORTS {
            *self = Self::default();
        }
        self.held.retain(|k| *k != key);
        self.held_bytes += export.bytes.as_ref().map_or(0, Bytes::len);
        self.held.push_back(key.clone());
        if let Some(old) = self.by_document.insert(key, export) {
            self.held_bytes -= old.bytes.map_or(0, |b| b.len());
        }
        while self.held_bytes > MAX_HELD_EXPORT_BYTES
            && let Some(oldest) = self.held.pop_front()
        {
            let dropped = self
                .by_document
                .get_mut(&oldest)
                .and_then(|e| e.bytes.take());
            self.held_bytes -= dropped.map_or(0, |b| b.len());
        }
    }
}

/// The exports one backend instance has made.
#[derive(Default)]
pub(super) struct ExportStore {
    measured: StdMutex<MeasuredExports>,
    /// An export holds the lane of its document, so a document listed at several paths is
    /// exported once.
    lanes: [tokio::sync::Mutex<()>; EXPORT_LANES],
    hasher: RandomState,
}

impl ExportStore {
    fn get(&self, key: &ExportKey) -> Option<MeasuredExport> {
        lock_unpoisoned(&self.measured)
            .by_document
            .get(key)
            .cloned()
    }

    fn insert(&self, key: ExportKey, export: MeasuredExport) {
        lock_unpoisoned(&self.measured).insert(key, export);
    }

    async fn lane(&self, doc_id: &str) -> tokio::sync::MutexGuard<'_, ()> {
        let lane = self.hasher.hash_one(doc_id) % EXPORT_LANES as u64;
        self.lanes[lane as usize].lock().await
    }
}

/// The tag of an entry that lists an exported document.
pub(super) fn export_tag(entry: &Entry) -> Option<ExportTag<'_>> {
    ExportTag::parse(entry.etag.as_deref()?)
}

/// Whether an inventory row holds a native document.
pub(super) fn is_export_node(node: &DeltaNodeRecord) -> bool {
    node.md5.as_deref().and_then(ExportTag::parse).is_some()
}

/// The digest and size stored in `row`, if it holds the export of `tag`'s document in the
/// same format, made when the document was last modified at `mtime_ns`.
fn stored_measurement<'a>(
    row: &'a DeltaNodeRecord,
    tag: &ExportTag<'_>,
    mtime_ns: i64,
) -> Option<(&'a str, u64)> {
    let stored = ExportTag::parse(row.md5.as_deref()?)?;
    (stored.is_measured()
        && stored.ext == tag.ext
        && stored.doc_id == tag.doc_id
        && mtime_ns != 0
        && row.mtime_ns == mtime_ns)
        .then_some((stored.sha256, row.size))
}

fn export_format(ext: &str) -> Result<(&'static str, &'static str)> {
    FORMATS
        .iter()
        .find(|(e, _, _)| *e == ext)
        .map(|&(e, _, mime)| (e, mime))
        .ok_or_else(|| Error::protocol(format!("unknown Google Drive export format `{ext}`")))
}

/// `entry` with the size, etag and checksum of `export`.
fn with_measurement(mut entry: Entry, sha256: &str, size: u64) -> Entry {
    let tag = export_tag(&entry).map(|tag| ExportTag { sha256, ..tag }.to_string());
    entry.etag = tag;
    entry.size = size;
    entry.checksum = Some(Checksum {
        kind: HashKind::Sha256,
        hex: sha256.to_string(),
    });
    entry
}

/// The extensions documents can get under `config`.
pub(super) fn configured_extensions(config: &str) -> Vec<&'static str> {
    ["document", "spreadsheet", "presentation", "drawing", "vid"]
        .into_iter()
        .filter_map(|kind| format_for(config, &format!("application/vnd.google-apps.{kind}")))
        .map(|(ext, _)| ext)
        .collect()
}

impl GdriveBackend {
    /// The document name behind the exported name `name`, if a document can have it.
    pub(super) fn export_base<'a>(&self, name: &'a str) -> Option<&'a str> {
        let (base, ext) = name.rsplit_once('.')?;
        (!self.inner.cfg.skip_gdocs && self.inner.export_extensions.contains(&ext)).then_some(base)
    }

    pub(super) fn name_clause(&self, name: &str) -> String {
        use crate::gdrive::query::escape_query_literal as esc;
        let exact = format!("name = '{}'", esc(name));
        if let Some(base) = self.export_base(name) {
            return format!("({exact} or name = '{}')", esc(base));
        }
        exact
    }

    fn export_extension(&self, f: &DriveFile) -> Option<&'static str> {
        if self.inner.cfg.skip_gdocs || (f.trashed && !self.inner.cfg.trashed_only) {
            return None;
        }
        let mime = if f.mime_type == SHORTCUT_MIME {
            &f.shortcut_details.as_ref()?.target_mime_type
        } else {
            &f.mime_type
        };
        format_for(&self.inner.cfg.export_formats, mime).map(|(ext, _)| ext)
    }

    /// Turn a native document, or a shortcut to one, into the file it is listed as: named
    /// with the extension of its format, and tagged as not measured yet. Anything else is
    /// left alone.
    pub(super) fn project_export(&self, f: &mut DriveFile) {
        let Some(ext) = self.export_extension(f) else {
            return;
        };
        f.name.push('.');
        f.name.push_str(ext);
        if f.mime_type == SHORTCUT_MIME {
            if let Some(sd) = &mut f.shortcut_details {
                sd.target_mime_type = EXPORT_MIME.into();
            }
            return;
        }
        f.mime_type = EXPORT_MIME.into();
        f.size = None;
        // Inventory rows already store typed shortcut references in the MD5 slot. Keep the
        // actual Drive ID as graph key so tombstones work without metadata.
        let tag = ExportTag {
            ext,
            doc_id: &f.id,
            sha256: "",
        };
        f.md5_checksum = Some(tag.to_string());
        f.sha1_checksum = None;
        f.sha256_checksum = None;
    }

    /// Give the document `f` the measurement stored in its inventory row, unless it was
    /// modified since.
    pub(super) fn reuse_measurement(&self, f: &mut DriveFile, row: Option<&DeltaNodeRecord>) {
        if f.mime_type != EXPORT_MIME {
            return;
        }
        let mtime_ns = f.modified_time.as_deref().map_or(0, parse_rfc3339_nanos);
        if let Some(tag) = f.md5_checksum.as_deref().and_then(ExportTag::parse)
            && let Some((sha256, size)) =
                row.and_then(|row| stored_measurement(row, &tag, mtime_ns))
        {
            f.md5_checksum = Some(ExportTag { sha256, ..tag }.to_string());
            f.size = Some(size);
        }
    }

    /// [`Self::reuse_measurement`] for every document among `files`, from the active
    /// inventory generation.
    pub(super) async fn reuse_measurements(
        &self,
        scope: &DeltaScope,
        files: &mut [DriveFile],
    ) -> Result<()> {
        let ids: Vec<String> = files
            .iter()
            .filter(|f| f.mime_type == EXPORT_MIME)
            .map(|f| f.id.clone())
            .collect();
        if ids.is_empty() {
            return Ok(());
        }
        let rows = self.inner.inventory.get_nodes_batch(scope, &ids).await?;
        for f in files {
            let row = rows.get(&f.id);
            self.reuse_measurement(f, row);
        }
        Ok(())
    }

    /// Give the entry of an exported document its size and checksum: known ones if the
    /// document was not modified since, otherwise those of a new export. Any other entry is
    /// returned unchanged, without a request.
    pub(super) async fn measure_entry(&self, entry: Entry) -> Result<Entry> {
        let Some(tag) = export_tag(&entry).filter(|tag| !tag.is_measured()) else {
            return Ok(entry);
        };
        let (ext, _) = export_format(tag.ext)?;
        let key = (tag.doc_id.to_string(), ext);
        let mtime_ns = entry.mtime_ns;
        let _lane = self.inner.exports.lane(tag.doc_id).await;
        if let Some(known) = self.inner.exports.get(&key)
            && mtime_ns != 0
            && known.mtime_ns == mtime_ns
        {
            return Ok(with_measurement(entry, &known.sha256, known.size));
        }
        let row = self.document_row(tag.doc_id).await;
        if let Some((sha256, size)) = row
            .as_ref()
            .and_then(|(_, row)| stored_measurement(row, &tag, mtime_ns))
        {
            return Ok(with_measurement(entry, sha256, size));
        }
        let export = self.export(key, mtime_ns, &entry.nfc_path).await?;
        self.store_measurement(&tag, &export).await;
        Ok(with_measurement(entry, &export.sha256, export.size))
    }

    /// Keep the measurement of `tag`'s document in its inventory row, if there is one. A
    /// later run then compares its destination with this export instead of making another,
    /// possibly different one.
    async fn store_measurement(&self, tag: &ExportTag<'_>, export: &MeasuredExport) {
        let Some((token, mut row)) = self.document_row(tag.doc_id).await else {
            return;
        };
        let same_format = row
            .md5
            .as_deref()
            .and_then(ExportTag::parse)
            .is_some_and(|stored| stored.ext == tag.ext);
        if !same_format || export.mtime_ns == 0 || row.mtime_ns > export.mtime_ns {
            return;
        }
        // An edit the change feed did not report yet: its entry will find this measurement.
        row.mtime_ns = export.mtime_ns;
        row.size = export.size;
        let sha256 = &export.sha256;
        row.md5 = Some(ExportTag { sha256, ..*tag }.to_string());
        // Dropped if a catch-up moved the inventory on in the meantime.
        let _ = self
            .inner
            .inventory
            .apply_change_batch_cas(
                &self.scope(),
                DeltaChangeBatch {
                    expected_token: Some(token),
                    upserts: vec![row],
                    updated_at: self.inner.clock.now_unix_secs(),
                    ..Default::default()
                },
            )
            .await;
    }

    /// The inventory row of a document and the change token it was read under. The inventory
    /// only saves an export: without a row, the document is exported again.
    async fn document_row(&self, doc_id: &str) -> Option<(String, DeltaNodeRecord)> {
        if !self.inner.cfg.effective_use_changes_feed() {
            return None;
        }
        let scope = self.scope();
        let inventory = &self.inner.inventory;
        let token = inventory.get_change_token(&scope).await.ok()??;
        let row = inventory.get_node(&scope, doc_id).await.ok()??;
        Some((token, row))
    }

    /// Export the document listed at `path` (the caller holds its lane) and remember the
    /// result. `mtime_ns` is its modification time as read before.
    async fn export(
        &self,
        key: ExportKey,
        mtime_ns: i64,
        path: &RelPath,
    ) -> Result<MeasuredExport> {
        let (ext, mime) = export_format(key.1)?;
        // The document exists, so a failure must never read as `NotFound`.
        let cannot_export = |why: &str| {
            Error::unsupported(format!(
                "Google cannot export the document `{path}` as {ext}: {why} (`skip_gdocs = true` leaves native documents out)"
            ))
        };
        let url = self.api_url(&["files", &key.0, "export"], &[("mimeType", mime)])?;
        let (status, headers, body) = self
            .control_request("files.export", Method::GET, url, None, false, false)
            .await
            .map_err(|e| {
                if matches!(e.kind, ErrorKind::NotFound | ErrorKind::PermissionDenied) {
                    cannot_export(e.message())
                } else {
                    e
                }
            })?;
        if status != http::StatusCode::OK || headers.contains_key("content-range") {
            return Err(cannot_export("the export is incomplete"));
        }
        if body.is_empty() || body.len() > MAX_EXPORT_BYTES {
            return Err(cannot_export(&format!(
                "the export has {} bytes, expected 1 to {MAX_EXPORT_BYTES}",
                body.len()
            )));
        }
        let export = MeasuredExport {
            mtime_ns,
            size: body.len() as u64,
            sha256: hex::encode(Sha256::digest(&body)),
            bytes: Some(body),
        };
        self.inner.exports.insert(key, export.clone());
        Ok(export)
    }

    /// The entry to transfer in place of `entry` when the bytes it was measured from are no
    /// longer at hand and the document's export has other ones now, or the document was
    /// edited. `None` when `entry` is accurate, and for every ordinary file.
    pub(super) async fn refresh_export(&self, entry: &Entry) -> Result<Option<Entry>> {
        let Some(tag) = export_tag(entry) else {
            return Ok(None);
        };
        let (ext, _) = export_format(tag.ext)?;
        let key = (tag.doc_id.to_string(), ext);
        let _lane = self.inner.exports.lane(tag.doc_id).await;
        let held = self.inner.exports.get(&key).filter(|known| {
            known.bytes.is_some()
                && (known.sha256 == tag.sha256
                    || (entry.mtime_ns != 0 && known.mtime_ns == entry.mtime_ns))
        });
        let export = match held {
            Some(held) if held.sha256 == tag.sha256 => return Ok(None),
            Some(held) => held,
            None => {
                let ProbeFileOutcome::Found(doc) =
                    self.get_file_by_id_tolerating_403(tag.doc_id).await?
                else {
                    return Err(Error::source_mutated(format!(
                        "the Google document `{}` is gone or no longer accessible",
                        entry.nfc_path
                    )));
                };
                if doc.mime_type != EXPORT_MIME {
                    return Err(Error::source_mutated(format!(
                        "`{}` is no longer a Google document that can be exported",
                        entry.nfc_path
                    )));
                }
                let mtime_ns = doc.modified_time.as_deref().map_or(0, parse_rfc3339_nanos);
                let export = self.export(key, mtime_ns, &entry.nfc_path).await?;
                self.store_measurement(&tag, &export).await;
                export
            }
        };
        if export.sha256 == tag.sha256 && export.mtime_ns == entry.mtime_ns {
            return Ok(None);
        }
        let mut fresh = with_measurement(entry.clone(), &export.sha256, export.size);
        if export.mtime_ns != 0 {
            fresh.mtime_ns = export.mtime_ns;
        }
        Ok(Some(fresh))
    }

    /// Read `range` of the exported document `entry` lists, exporting it again if its bytes
    /// are no longer at hand. Bytes other than the measured ones are an error.
    pub(super) async fn open_export(
        &self,
        entry: &Entry,
        tag: ExportTag<'_>,
        range: Option<ByteRange>,
    ) -> Result<DataSource> {
        let (ext, _) = export_format(tag.ext)?;
        let key = (tag.doc_id.to_string(), ext);
        let bytes = {
            let _lane = self.inner.exports.lane(tag.doc_id).await;
            match self.inner.exports.get(&key) {
                Some(MeasuredExport {
                    sha256,
                    bytes: Some(bytes),
                    ..
                }) if sha256 == tag.sha256 => bytes,
                _ => {
                    let export = self.export(key, entry.mtime_ns, &entry.nfc_path).await?;
                    match export.bytes {
                        Some(bytes) if export.sha256 == tag.sha256 => bytes,
                        _ => {
                            return Err(Error::source_mutated(format!(
                                "the export of the Google document `{}` changed since it was listed",
                                entry.nfc_path
                            )));
                        }
                    }
                }
            }
        };
        let total = bytes.len() as u64;
        let range = range.unwrap_or(ByteRange {
            offset: 0,
            len: total,
        });
        let bytes = match range.end_exclusive() {
            Some(end) if end <= total => bytes.slice(range.offset as usize..end as usize),
            _ => {
                return Err(Error::invalid_geometry(format!(
                    "range of {} bytes at {} exceeds the {total} bytes of the export of `{}`",
                    range.len, range.offset, entry.nfc_path
                )));
            }
        };
        Ok(DataSource::SequentialStream {
            total_len: Some(range.len),
            stream: Box::pin(futures::stream::once(async move { Ok(bytes) })),
        })
    }

    /// Fail unless the shortcut `f` may be replaced or removed: one that leads to a native
    /// document, directly or through further shortcuts, is read-only like the document.
    pub(super) async fn protect_export_shortcut(&self, f: &DriveFile) -> Result<()> {
        f.protect_export()?;
        if f.shortcut_details
            .as_ref()
            .is_some_and(|sd| sd.target_mime_type == SHORTCUT_MIME)
            && let Some(target) = self.resolve_shortcut_target(f.clone()).await?
        {
            target.protect_export()?;
        }
        Ok(())
    }
}

impl DriveFile {
    /// Whether this is a native document listed as an export, or a shortcut to one.
    pub(super) fn is_export(&self) -> bool {
        self.mime_type == EXPORT_MIME
            || self
                .shortcut_details
                .as_ref()
                .is_some_and(|sd| sd.target_mime_type == EXPORT_MIME)
    }

    pub(super) fn protect_export(&self) -> Result<()> {
        if self.is_export()
            || is_exportable_workspace_doc(&self.mime_type)
            || self
                .shortcut_details
                .as_ref()
                .is_some_and(|s| is_exportable_workspace_doc(&s.target_mime_type))
        {
            return Err(Error::conflict(
                "Drive exports are read-only, preserving native document or shortcut",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_formats_keep_defaults() {
        for (kind, ext) in [
            ("document", "docx"),
            ("spreadsheet", "xlsx"),
            ("presentation", "pptx"),
            ("drawing", "svg"),
        ] {
            let mime = format!("application/vnd.google-apps.{kind}");
            assert_eq!(format_for("", &mime).unwrap().0, ext);
            assert_eq!(
                format_for("csv,pdf", &mime).unwrap().0,
                if kind == "spreadsheet" { "csv" } else { "pdf" }
            );
        }
    }

    fn export_of(len: usize, sha256: &str) -> MeasuredExport {
        MeasuredExport {
            mtime_ns: 1,
            size: len as u64,
            sha256: sha256.into(),
            bytes: Some(Bytes::from(vec![0; len])),
        }
    }

    #[test]
    fn exported_bytes_are_kept_up_to_a_limit_and_measurements_beyond_it() {
        let mut exports = MeasuredExports::default();
        let key = |i: usize| (format!("doc-{i}"), "docx");
        for i in 0..10 {
            exports.insert(key(i), export_of(MAX_EXPORT_BYTES, "a"));
            assert!(exports.held_bytes <= MAX_HELD_EXPORT_BYTES);
        }
        let kept = |e: &MeasuredExports, i| e.by_document[&key(i)].bytes.is_some();
        assert!(!kept(&exports, 3) && kept(&exports, 4) && kept(&exports, 9));
        assert_eq!(exports.by_document[&key(0)].size, MAX_EXPORT_BYTES as u64);

        // A document exported again replaces its bytes and becomes the newest.
        exports.insert(key(4), export_of(1024, "b"));
        assert_eq!(exports.held_bytes, 5 * MAX_EXPORT_BYTES + 1024);
        exports.insert(key(10), export_of(MAX_EXPORT_BYTES, "a"));
        exports.insert(key(11), export_of(MAX_EXPORT_BYTES, "a"));
        assert!(!kept(&exports, 5) && kept(&exports, 6) && kept(&exports, 4));
        assert_eq!(exports.by_document[&key(4)].sha256, "b");
    }

    #[test]
    fn configured_extensions_are_those_documents_can_get() {
        assert_eq!(configured_extensions(""), ["docx", "xlsx", "pptx", "svg"]);
        assert_eq!(
            configured_extensions("csv, .PDF"),
            ["pdf", "csv", "pdf", "pdf"]
        );
    }
}
