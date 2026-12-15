//! Native documents have no byte size. Measure the selected representation before
//! publishing it and bind later reads to that exact digest, including after restart.
use super::{DriveFile, GdriveBackend};
use crate::gdrive::query::{SHORTCUT_MIME, is_exportable_workspace_doc};
use bytes::Bytes;
use http::Method;
use rship_core::{Error, Result};
use sha2::{Digest, Sha256};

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

impl GdriveBackend {
    pub(super) fn export_base<'a>(&self, name: &'a str) -> Option<&'a str> {
        let (base, ext) = name.rsplit_once('.')?;
        (!self.inner.cfg.skip_gdocs && FORMATS.iter().any(|(e, _, _)| *e == ext)).then_some(base)
    }

    pub(super) fn name_clause(&self, name: &str) -> String {
        use crate::gdrive::query::escape_query_literal as esc;
        let exact = format!("name = '{}'", esc(name));
        if let Some(base) = self.export_base(name) {
            return format!("({exact} or name = '{}')", esc(base));
        }
        exact
    }

    pub(super) async fn export_bytes(&self, id: &str, ext: &str) -> Result<Bytes> {
        let mime = FORMATS
            .iter()
            .find(|x| x.0 == ext)
            .ok_or_else(|| Error::protocol("unknown Drive export format"))?
            .2;
        let url = self.api_url(&["files", id, "export"], &[("mimeType", mime)])?;
        let (status, headers, body) = self
            .control_request("files.export", Method::GET, url, None, false, false)
            .await?;
        if status != http::StatusCode::OK
            || body.is_empty()
            || body.len() > 10 * 1024 * 1024
            || headers.contains_key("content-range")
        {
            return Err(Error::integrity(
                "Drive export is empty, partial or oversized",
            ));
        }
        Ok(body)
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

    pub(super) async fn project_export(&self, f: &mut DriveFile) -> Result<()> {
        self.project_candidate(f, None).await.map(|_| ())
    }

    pub(super) async fn project_candidate(
        &self,
        f: &mut DriveFile,
        wanted: Option<&str>,
    ) -> Result<bool> {
        let extension = self.export_extension(f);
        if let Some(ext) = extension {
            f.name.push('.');
            f.name.push_str(ext);
        }
        if wanted.is_some_and(|name| !super::tree::drive_name_matches(&f.name, name)) {
            return Ok(false);
        }
        let Some(ext) = extension else {
            return Ok(true);
        };
        if f.mime_type == SHORTCUT_MIME {
            if let Some(sd) = &mut f.shortcut_details {
                sd.target_mime_type = "rship/export".into();
            }
        } else {
            let body = self.export_bytes(&f.id, ext).await?;
            f.size = Some(body.len() as u64);
            // Delta nodes already store typed shortcut references in the legacy MD5 slot.
            // Keep the actual Drive ID as graph key so tombstones work without metadata.
            f.md5_checksum = Some(format!(
                "export:{ext}:{}:{}",
                f.id,
                hex::encode(Sha256::digest(&body))
            ));
            f.sha1_checksum = None;
            f.sha256_checksum = None;
            f.mime_type = "rship/export".into();
        }
        Ok(true)
    }
}
impl DriveFile {
    pub(super) fn protect_export(&self) -> Result<()> {
        if self.mime_type == "rship/export"
            || is_exportable_workspace_doc(&self.mime_type)
            || self.shortcut_details.as_ref().is_some_and(|s| {
                s.target_mime_type == "rship/export"
                    || is_exportable_workspace_doc(&s.target_mime_type)
            })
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
}
