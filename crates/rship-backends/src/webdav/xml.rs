//! RFC 4918 / RFC 4331 WebDAV XML `PROPFIND` multistatus parser.

use quick_xml::Reader;
use quick_xml::events::Event;
use rship_core::{Error, Result};

use crate::common::xml::{event_text, local_name};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DavPropItem {
    pub href: String,
    pub is_collection: bool,
    pub has_resource_type: bool,
    pub content_length: u64,
    /// False when no successful propstat supplied a valid length, including for collections.
    pub has_content_length: bool,
    pub last_modified_ns: i64,
    pub etag: Option<String>,
    pub quota_available_bytes: Option<u64>,
    pub quota_used_bytes: Option<u64>,
}

pub const PROPFIND_ALL_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:resourcetype/>
    <d:getcontentlength/>
    <d:getlastmodified/>
    <d:getetag/>
  </d:prop>
</d:propfind>"#;

pub const PROPFIND_QUOTA_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<d:propfind xmlns:d="DAV:">
  <d:prop>
    <d:quota-available-bytes/>
    <d:quota-used-bytes/>
  </d:prop>
</d:propfind>"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DavTag {
    Response,
    Href,
    Propstat,
    Prop,
    Status,
    Resourcetype,
    Collection,
    GetContentLength,
    GetLastModified,
    GetEtag,
    QuotaAvailableBytes,
    QuotaUsedBytes,
    Other,
}

impl DavTag {
    #[inline]
    fn from_name(name: &str) -> Self {
        if name.eq_ignore_ascii_case("response") {
            Self::Response
        } else if name.eq_ignore_ascii_case("href") {
            Self::Href
        } else if name.eq_ignore_ascii_case("propstat") {
            Self::Propstat
        } else if name.eq_ignore_ascii_case("prop") {
            Self::Prop
        } else if name.eq_ignore_ascii_case("status") {
            Self::Status
        } else if name.eq_ignore_ascii_case("resourcetype") {
            Self::Resourcetype
        } else if name.eq_ignore_ascii_case("collection") {
            Self::Collection
        } else if name.eq_ignore_ascii_case("getcontentlength") {
            Self::GetContentLength
        } else if name.eq_ignore_ascii_case("getlastmodified") {
            Self::GetLastModified
        } else if name.eq_ignore_ascii_case("getetag") {
            Self::GetEtag
        } else if name.eq_ignore_ascii_case("quota-available-bytes") {
            Self::QuotaAvailableBytes
        } else if name.eq_ignore_ascii_case("quota-used-bytes") {
            Self::QuotaUsedBytes
        } else {
            Self::Other
        }
    }
}

fn parse_http_status_code(raw: &str) -> Option<u16> {
    raw.split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
}

#[derive(Default)]
struct PropStatBuilder {
    status: String,
    is_collection: bool,
    has_resource_type: bool,
    len: String,
    lm: String,
    etag: String,
    quota_avail: String,
    quota_used: String,
}

impl PropStatBuilder {
    fn reset(&mut self) {
        self.status.clear();
        self.is_collection = false;
        self.has_resource_type = false;
        self.len.clear();
        self.lm.clear();
        self.etag.clear();
        self.quota_avail.clear();
        self.quota_used.clear();
    }

    fn text_target(&mut self, tag: DavTag, parent: Option<DavTag>) -> Option<&mut String> {
        match tag {
            DavTag::Status if parent == Some(DavTag::Propstat) => Some(&mut self.status),
            DavTag::GetContentLength => Some(&mut self.len),
            DavTag::GetLastModified => Some(&mut self.lm),
            DavTag::GetEtag => Some(&mut self.etag),
            DavTag::QuotaAvailableBytes => Some(&mut self.quota_avail),
            DavTag::QuotaUsedBytes => Some(&mut self.quota_used),
            _ => None,
        }
    }

    /// Whether the server returned the properties of this propstat.
    ///
    /// RFC 4918 requires a `<status>`, but some servers leave it out. The properties then
    /// count when at least one has a value. Empty elements alone prove nothing: a server
    /// also uses them to name the properties it refused, and reading a refused
    /// `<resourcetype/>` as "not a collection" could make a delete remove a whole tree.
    fn is_ok(&self) -> bool {
        match self.status.trim() {
            "" => {
                self.is_collection
                    || [
                        &self.len,
                        &self.lm,
                        &self.etag,
                        &self.quota_avail,
                        &self.quota_used,
                    ]
                    .iter()
                    .any(|value| !value.trim().is_empty())
            }
            status => parse_http_status_code(status).is_some_and(|code| (200..300).contains(&code)),
        }
    }

    /// Apply the properties if the server returned them (see [`Self::is_ok`]).
    fn apply_if_ok(&self, cur: &mut DavPropItem) -> bool {
        if !self.is_ok() {
            return false;
        }
        cur.has_resource_type |= self.has_resource_type;
        if self.is_collection {
            cur.is_collection = true;
        }
        if let Ok(len) = self.len.trim().parse::<u64>() {
            cur.content_length = len;
            cur.has_content_length = true;
        }
        if !self.lm.trim().is_empty()
            && let Some(ns) = parse_dav_timestamp_ns(self.lm.trim())
        {
            cur.last_modified_ns = ns;
        }
        if !self.etag.trim().is_empty() {
            cur.etag = Some(self.etag.trim().to_string());
        }
        if let Ok(v) = self.quota_avail.trim().parse::<u64>() {
            cur.quota_available_bytes = Some(v);
        }
        if let Ok(v) = self.quota_used.trim().parse::<u64>() {
            cur.quota_used_bytes = Some(v);
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DavResponseStatus {
    pub href: String,
    pub status_code: Option<u16>,
    pub status_line: String,
}

/// Parse an RFC 4918 `207 Multi-Status` XML response into per-`<response>` HTTP status
/// items (for `DELETE`/`COPY`/`MOVE` partial-failure inspection).
pub fn parse_multistatus_statuses(body: &[u8]) -> Result<Vec<DavResponseStatus>> {
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(false);

    let mut statuses = Vec::new();
    let mut stack: Vec<DavTag> = Vec::with_capacity(8);
    let mut saw_multistatus = false;

    let mut in_response = false;
    let mut in_propstat = false;
    let mut href = String::new();
    let mut direct_status = String::new();
    let mut propstat_status = String::new();
    let mut propstat_statuses: Vec<String> = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let lname = local_name(e.name());
                if lname.eq_ignore_ascii_case("multistatus") {
                    saw_multistatus = true;
                }
                let tag = DavTag::from_name(lname);
                match tag {
                    DavTag::Response => {
                        in_response = true;
                        in_propstat = false;
                        href.clear();
                        direct_status.clear();
                        propstat_statuses.clear();
                    }
                    DavTag::Propstat if in_response => {
                        in_propstat = true;
                        propstat_status.clear();
                    }
                    _ => {}
                }
                stack.push(tag);
            }
            Ok(Event::Empty(e)) => {
                if local_name(e.name()).eq_ignore_ascii_case("multistatus") {
                    saw_multistatus = true;
                }
            }
            Ok(ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_))) if in_response => {
                let Some(&top) = stack.last() else {
                    continue;
                };
                let parent = stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| stack.get(i).copied());
                let target = if !in_propstat
                    && top == DavTag::Href
                    && parent == Some(DavTag::Response)
                {
                    Some(&mut href)
                } else if !in_propstat && top == DavTag::Status && parent == Some(DavTag::Response)
                {
                    Some(&mut direct_status)
                } else if in_propstat && top == DavTag::Status && parent == Some(DavTag::Propstat) {
                    Some(&mut propstat_status)
                } else {
                    None
                };
                if let Some(dst) = target
                    && let Some(text) = event_text(&ev)?
                {
                    dst.push_str(&text);
                }
            }
            Ok(Event::End(_)) => {
                let popped = stack.pop();
                if popped == Some(DavTag::Propstat) && in_propstat {
                    in_propstat = false;
                    let s = propstat_status.trim();
                    if !s.is_empty() {
                        propstat_statuses.push(s.to_string());
                    }
                } else if popped == Some(DavTag::Response) && in_response {
                    in_response = false;
                    let href_trimmed = href.trim().to_string();
                    let direct = direct_status.trim();
                    if !direct.is_empty() {
                        statuses.push(DavResponseStatus {
                            href: href_trimmed,
                            status_code: parse_http_status_code(direct),
                            status_line: direct.to_string(),
                        });
                    } else if !propstat_statuses.is_empty() {
                        for ps_line in propstat_statuses.drain(..) {
                            statuses.push(DavResponseStatus {
                                href: href_trimmed.clone(),
                                status_code: parse_http_status_code(&ps_line),
                                status_line: ps_line,
                            });
                        }
                    } else if !href_trimmed.is_empty() {
                        statuses.push(DavResponseStatus {
                            href: href_trimmed,
                            status_code: None,
                            status_line: String::new(),
                        });
                    }
                }
            }
            Ok(Event::Eof) => {
                if !stack.is_empty() {
                    return Err(Error::protocol(
                        "parse WebDAV 207 Multi-Status XML: unexpected EOF with unclosed elements",
                    ));
                }
                if !saw_multistatus {
                    return Err(Error::protocol(
                        "parse WebDAV 207 Multi-Status XML: missing multistatus root element",
                    ));
                }
                break;
            }
            Err(e) => {
                return Err(Error::protocol(format!(
                    "parse WebDAV 207 Multi-Status XML: {e}"
                )));
            }
            _ => {}
        }
    }

    Ok(statuses)
}

/// Parse a WebDAV `207 Multi-Status` XML response into [`DavPropItem`] entries.
/// Only properties inside `2xx` `<propstat>` blocks are applied, and `<response>`
/// elements without any `2xx` status/propstat are omitted.
///
/// Use it where a response that was refused can only mean "not there" (a `Depth: 0`
/// probe). A listing must not drop refused responses: it uses [`MultistatusParser`].
pub fn parse_multistatus(body: &[u8]) -> Result<Vec<DavPropItem>> {
    Ok(parse_multistatus_responses(body)?
        .into_iter()
        .filter(DavResponse::is_ok)
        .map(|r| r.item)
        .collect())
}

/// Parse a whole `207 Multi-Status` body into one [`DavResponse`] per `<response>`,
/// refused ones included.
pub fn parse_multistatus_responses(body: &[u8]) -> Result<Vec<DavResponse>> {
    let mut parser = MultistatusParser::new();
    parser.feed(body)?;
    parser.finish()?;
    Ok(std::iter::from_fn(|| parser.next_response()).collect())
}

/// One `<response>` of a multistatus document, whether or not the server returned its
/// properties.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DavResponse {
    /// Properties from the `<propstat>` blocks the server returned successfully; `item.href`
    /// is the trimmed `<href>`.
    pub item: DavPropItem,
    /// Whether at least one `<propstat>` had a `2xx` status, or property values and no
    /// status.
    pub has_ok_propstat: bool,
    /// `Some(is_2xx)` when the response carried a response-level `<status>`.
    pub response_status_ok: Option<bool>,
    /// The first non-`2xx` status code seen (response-level, else from a `<propstat>`).
    pub failed_status: Option<u16>,
}

impl DavResponse {
    /// Whether the server returned this resource's properties: it has an href, no failing
    /// response-level status, and a `2xx` propstat or response status.
    pub fn is_ok(&self) -> bool {
        !self.item.href.is_empty()
            && self.response_status_ok != Some(false)
            && (self.has_ok_propstat || self.response_status_ok == Some(true))
    }
}

/// Longest stretch of a multistatus body the parser buffers while waiting for an element
/// to complete. Real elements are a few hundred bytes; this only bounds garbage.
const MAX_PENDING_XML_BYTES: usize = 1024 * 1024;

/// Incremental RFC 4918 multistatus parser: feed the body chunk by chunk and take each
/// `<response>` as soon as its closing tag arrived, so memory stays constant however
/// many responses the document holds (a PROPFIND of a directory with a million entries).
///
/// Only the unconsumed tail of the input (less than one XML event) is buffered between
/// chunks. Each [`Self::feed`] parses complete events from that buffer; an event cut by
/// the chunk boundary (or a text node that reaches the end of the data, which may end in
/// the middle of a UTF-8 sequence or an entity) waits for the next chunk.
#[derive(Default)]
pub struct MultistatusParser {
    pending: Vec<u8>,
    stack: Vec<DavTag>,
    saw_multistatus: bool,
    in_response: bool,
    in_propstat: bool,
    cur: DavResponse,
    response_status: String,
    ps: PropStatBuilder,
    ready: std::collections::VecDeque<DavResponse>,
}

impl MultistatusParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse the next body chunk. Completed responses are then available from
    /// [`Self::next_response`].
    pub fn feed(&mut self, chunk: &[u8]) -> Result<()> {
        self.pending.extend_from_slice(chunk);
        self.parse(false)
    }

    /// The body ended: parse the rest and check that the document was complete.
    pub fn finish(&mut self) -> Result<()> {
        self.parse(true)?;
        if !self.pending.iter().all(u8::is_ascii_whitespace) || !self.stack.is_empty() {
            return Err(Error::protocol(
                "parse WebDAV PROPFIND XML: unexpected EOF with unclosed elements",
            ));
        }
        if !self.saw_multistatus {
            return Err(Error::protocol(
                "parse WebDAV PROPFIND XML: missing multistatus root element",
            ));
        }
        Ok(())
    }

    /// The next `<response>` whose closing tag has been parsed, in document order.
    pub fn next_response(&mut self) -> Option<DavResponse> {
        self.ready.pop_front()
    }

    fn parse(&mut self, eof: bool) -> Result<()> {
        let pending = std::mem::take(&mut self.pending);
        let mut reader = Reader::from_reader(pending.as_slice());
        {
            let cfg = reader.config_mut();
            cfg.trim_text(false);
            // Each call starts a fresh reader on the unconsumed tail, so end tags may close
            // elements opened in an earlier call. `self.stack` checks the nesting instead.
            cfg.check_end_names = false;
            cfg.allow_unmatched_ends = true;
        }
        let mut consumed = 0usize;
        let outcome = loop {
            let ev = reader.read_event();
            let pos = usize::try_from(reader.buffer_position()).unwrap_or(usize::MAX);
            match ev {
                Ok(Event::Eof) => break Ok(()),
                Ok(Event::Text(_) | Event::GeneralRef(_)) if !eof && pos >= pending.len() => {
                    // May continue in the next chunk.
                    break Ok(());
                }
                Ok(ev) => {
                    if let Err(e) = self.handle(ev) {
                        break Err(e);
                    }
                    consumed = pos;
                }
                // Most likely an element cut by the chunk boundary: wait for more data.
                Err(_) if !eof => break Ok(()),
                Err(e) => break Err(Error::protocol(format!("parse WebDAV PROPFIND XML: {e}"))),
            }
        };
        self.pending = pending;
        self.pending.drain(..consumed.min(self.pending.len()));
        outcome?;
        if self.pending.len() > MAX_PENDING_XML_BYTES {
            return Err(Error::protocol(format!(
                "parse WebDAV PROPFIND XML: no complete element in {MAX_PENDING_XML_BYTES} bytes"
            )));
        }
        Ok(())
    }

    // Both empty and paired elements must describe the resource itself, not a value
    // embedded in another property (for example a nested lock or link target).
    fn record_resource_type(&mut self, tag: DavTag) {
        if !self.in_propstat {
            return;
        }
        match tag {
            DavTag::Resourcetype if self.stack.ends_with(&[DavTag::Propstat, DavTag::Prop]) => {
                self.ps.has_resource_type = true;
            }
            DavTag::Collection
                if self.stack.ends_with(&[
                    DavTag::Propstat,
                    DavTag::Prop,
                    DavTag::Resourcetype,
                ]) =>
            {
                self.ps.is_collection = true;
            }
            _ => {}
        }
    }

    fn handle(&mut self, ev: Event<'_>) -> Result<()> {
        match ev {
            Event::Start(e) => {
                let lname = local_name(e.name());
                if lname.eq_ignore_ascii_case("multistatus") {
                    self.saw_multistatus = true;
                }
                let tag = DavTag::from_name(lname);
                match tag {
                    DavTag::Response => {
                        self.in_response = true;
                        self.in_propstat = false;
                        self.cur = DavResponse::default();
                        self.response_status.clear();
                    }
                    DavTag::Propstat if self.in_response => {
                        self.in_propstat = true;
                        self.ps.reset();
                    }
                    _ => self.record_resource_type(tag),
                }
                self.stack.push(tag);
            }
            Event::Empty(e) => {
                let lname = local_name(e.name());
                if lname.eq_ignore_ascii_case("multistatus") {
                    self.saw_multistatus = true;
                } else {
                    self.record_resource_type(DavTag::from_name(lname));
                }
            }
            ev @ (Event::Text(_) | Event::CData(_) | Event::GeneralRef(_)) if self.in_response => {
                let Some(&top) = self.stack.last() else {
                    return Ok(());
                };
                if top == DavTag::Other {
                    return Ok(());
                }
                let parent = self
                    .stack
                    .len()
                    .checked_sub(2)
                    .and_then(|i| self.stack.get(i).copied());
                let target =
                    if !self.in_propstat && top == DavTag::Href && parent == Some(DavTag::Response)
                    {
                        Some(&mut self.cur.item.href)
                    } else if !self.in_propstat
                        && top == DavTag::Status
                        && parent == Some(DavTag::Response)
                    {
                        Some(&mut self.response_status)
                    } else if self.in_propstat {
                        self.ps.text_target(top, parent)
                    } else {
                        None
                    };
                if let Some(dst) = target
                    && let Some(text) = event_text(&ev)?
                {
                    dst.push_str(&text);
                }
            }
            Event::End(e) => {
                let popped = self.stack.pop();
                if popped.is_none_or(|tag| tag != DavTag::from_name(local_name(e.name()))) {
                    return Err(Error::protocol(format!(
                        "parse WebDAV PROPFIND XML: unexpected closing tag `{}`",
                        e.name().into_inner()
                    )));
                }
                if popped == Some(DavTag::Propstat) && self.in_propstat {
                    self.in_propstat = false;
                    if self.ps.apply_if_ok(&mut self.cur.item) {
                        self.cur.has_ok_propstat = true;
                    } else if self.cur.failed_status.is_none() {
                        self.cur.failed_status = parse_http_status_code(self.ps.status.trim());
                    }
                } else if popped == Some(DavTag::Response) && self.in_response {
                    self.in_response = false;
                    let trimmed = self.cur.item.href.trim();
                    if trimmed.len() != self.cur.item.href.len() {
                        self.cur.item.href = trimmed.to_string();
                    }
                    let status = self.response_status.trim();
                    if !status.is_empty() {
                        let code = parse_http_status_code(status);
                        let ok = code.is_some_and(|c| (200..300).contains(&c));
                        self.cur.response_status_ok = Some(ok);
                        if !ok {
                            self.cur.failed_status = code;
                        }
                    }
                    self.ready.push_back(std::mem::take(&mut self.cur));
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn parse_dav_timestamp_ns(raw: &str) -> Option<i64> {
    rship_core::time::parse_http_date_to_nanos(raw)
        .or_else(|| rship_core::time::parse_rfc3339_to_nanos(raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_dav_timestamps_accept_http_date_and_rfc3339() {
        let want = Some(784_111_777_000_000_000);
        assert_eq!(
            parse_dav_timestamp_ns("Sun, 06 Nov 1994 08:49:37 GMT"),
            want
        );
        assert_eq!(
            parse_dav_timestamp_ns("Sun, 06 Nov 1994 08:49:37 +0000"),
            want
        );
        assert_eq!(parse_dav_timestamp_ns("1994-11-06T08:49:37Z"), want);
        assert_eq!(
            parse_dav_timestamp_ns("1994-11-06T09:49:37.25+01:00"),
            Some(784_111_777_250_000_000)
        );
        assert_eq!(parse_dav_timestamp_ns("yesterday"), None);
    }

    #[test]
    fn parses_multistatus_files_dirs_and_quotas() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/dav/docs/</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype><d:collection/></d:resourcetype>
        <d:quota-available-bytes>900000</d:quota-available-bytes>
        <d:quota-used-bytes>100000</d:quota-used-bytes>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/docs/hello%20world.txt</d:href>
    <d:propstat>
      <d:prop>
        <d:resourcetype/>
        <d:getcontentlength>42</d:getcontentlength>
        <d:getlastmodified>Tue, 24 Nov 2026 12:00:00 GMT</d:getlastmodified>
        <d:getetag>"abc123"</d:getetag>
      </d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
    <d:propstat>
      <d:prop><d:quota-used-bytes/></d:prop>
      <d:status>HTTP/1.1 404 Not Found</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#;

        let items = parse_multistatus(xml).unwrap();
        assert_eq!(items.len(), 2);
        assert!(items[0].is_collection);
        assert_eq!(items[0].quota_available_bytes, Some(900_000));
        assert_eq!(items[0].quota_used_bytes, Some(100_000));

        assert!(!items[1].is_collection);
        assert_eq!(items[1].content_length, 42);
        assert_eq!(items[1].etag.as_deref(), Some("\"abc123\""));
        assert!(items[1].last_modified_ns > 0);
    }

    #[test]
    fn filters_non_2xx_propstat_and_response_without_emitting_phantom_zero_byte_files() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/dav/docs/missing.txt</d:href>
    <d:propstat>
      <d:prop><d:getcontentlength/><d:resourcetype/></d:prop>
      <d:status>HTTP/1.1 404 Not Found</d:status>
    </d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/docs/denied.txt</d:href>
    <d:status>HTTP/1.1 403 Forbidden</d:status>
  </d:response>
  <d:response>
    <d:href>/dav/docs/valid.txt</d:href>
    <d:propstat>
      <d:prop><d:getcontentlength>17</d:getcontentlength></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
    <d:propstat>
      <d:prop><d:quota-used-bytes/></d:prop>
      <d:status>HTTP/1.1 404 Not Found</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#;

        let items = parse_multistatus(xml).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].href, "/dav/docs/valid.txt");
        assert_eq!(items[0].content_length, 17);
    }

    #[test]
    fn a_propstat_without_a_status_counts_only_when_it_has_values() {
        let parse = |propstats: &str| {
            let xml = format!(
                r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/x</d:href>{propstats}</d:response></d:multistatus>"#
            );
            parse_multistatus_responses(xml.as_bytes())
                .unwrap()
                .remove(0)
        };
        let collection = parse(
            "<d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat>",
        );
        assert!(collection.is_ok() && collection.item.is_collection);

        // The second propstat names what the server does not have.
        let file = parse(
            "<d:propstat><d:prop><d:resourcetype/><d:getcontentlength>5</d:getcontentlength></d:prop></d:propstat>\
             <d:propstat><d:prop><d:getetag/></d:prop></d:propstat>",
        );
        assert!(file.is_ok() && file.item.has_resource_type && !file.item.is_collection);
        assert_eq!(file.item.content_length, 5);

        let refused = parse(
            "<d:propstat><d:prop><d:resourcetype/><d:getcontentlength> </d:getcontentlength></d:prop><d:status> </d:status></d:propstat>",
        );
        assert!(!refused.is_ok() && !refused.item.has_resource_type);
        // A status that cannot be read is not a missing one.
        let garbled = parse(
            "<d:propstat><d:prop><d:getcontentlength>5</d:getcontentlength></d:prop><d:status>OK</d:status></d:propstat>",
        );
        assert!(!garbled.is_ok() && !garbled.item.has_content_length);
    }

    #[test]
    fn parses_multistatus_mutation_statuses_for_delete_copy_move() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/dav/dir/ok.txt</d:href>
    <d:status>HTTP/1.1 200 OK</d:status>
  </d:response>
  <d:response>
    <d:href>/dav/dir/locked.txt</d:href>
    <d:status>HTTP/1.1 423 Locked</d:status>
  </d:response>
  <d:response>
    <d:href>/dav/dir/forbidden.txt</d:href>
    <d:propstat>
      <d:prop><d:resourcetype/></d:prop>
      <d:status>HTTP/1.1 403 Forbidden</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#;

        let statuses = parse_multistatus_statuses(xml).unwrap();
        assert_eq!(statuses.len(), 3);
        assert_eq!(statuses[0].href, "/dav/dir/ok.txt");
        assert_eq!(statuses[0].status_code, Some(200));
        assert_eq!(statuses[1].href, "/dav/dir/locked.txt");
        assert_eq!(statuses[1].status_code, Some(423));
        assert_eq!(statuses[2].href, "/dav/dir/forbidden.txt");
        assert_eq!(statuses[2].status_code, Some(403));
    }

    #[test]
    fn rejects_truncated_empty_and_non_multistatus_xml_while_accepting_self_closing_elements() {
        // Truncated 207 statuses: closed 200 followed by unclosed 403 at EOF.
        let truncated_207_inner = br#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response><d:href>/dav/ok.txt</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>
  <d:response><d:href>/dav/bad.txt</d:href><d:status>HTTP/1.1 403 Forbidden"#;
        let err = parse_multistatus_statuses(truncated_207_inner)
            .expect_err("truncated 207 response must fail");
        assert_eq!(err.kind, rship_core::ErrorKind::Protocol, "got: {err:?}");

        // Truncated between </d:response> and </d:multistatus>.
        let truncated_207_root = br#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response><d:href>/dav/ok.txt</d:href><d:status>HTTP/1.1 200 OK</d:status></d:response>"#;
        assert!(parse_multistatus_statuses(truncated_207_root).is_err());

        // Truncated PROPFIND response.
        let truncated_propfind = br#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/dav/real.txt</d:href>
    <d:propstat><d:prop><d:getcontentlength>9</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>
  <d:response>
    <d:href>/dav/cut.txt</d:href>"#;
        let err = parse_multistatus(truncated_propfind).expect_err("truncated PROPFIND must fail");
        assert_eq!(err.kind, rship_core::ErrorKind::Protocol, "got: {err:?}");

        let truncated_propfind_root = br#"<?xml version="1.0" encoding="utf-8"?>
<d:multistatus xmlns:d="DAV:">
  <d:response>
    <d:href>/dav/real.txt</d:href>
    <d:propstat><d:prop><d:getcontentlength>9</d:getcontentlength></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>
  </d:response>"#;
        assert!(parse_multistatus(truncated_propfind_root).is_err());

        // Empty / declaration-only / non-multistatus root must all error.
        for bad in [
            b"".as_slice(),
            b"<?xml version=\"1.0\" encoding=\"utf-8\"?>",
            b"<html><body>error</body></html>",
            b"<html/>",
        ] {
            assert!(
                parse_multistatus_statuses(bad).is_err(),
                "statuses should reject {:?}",
                String::from_utf8_lossy(bad)
            );
            assert!(
                parse_multistatus(bad).is_err(),
                "propfind should reject {:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Valid self-closing <d:multistatus/>, <d:response/>, and <d:resourcetype><d:collection/></d:resourcetype>.
        let self_closing_root =
            br#"<?xml version="1.0" encoding="utf-8"?><D:MultiStatus xmlns:D="DAV:"/>"#;
        assert!(
            parse_multistatus_statuses(self_closing_root)
                .unwrap()
                .is_empty()
        );
        assert!(parse_multistatus(self_closing_root).unwrap().is_empty());

        let empty_pair_root = br#"<d:multistatus xmlns:d="DAV:"></d:multistatus>"#;
        assert!(
            parse_multistatus_statuses(empty_pair_root)
                .unwrap()
                .is_empty()
        );
        assert!(parse_multistatus(empty_pair_root).unwrap().is_empty());

        let self_closing_resp = br#"<d:multistatus xmlns:d="DAV:">
  <d:response/>
  <d:response>
    <d:href>/dav/col/</d:href>
    <d:propstat>
      <d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop>
      <d:status>HTTP/1.1 200 OK</d:status>
    </d:propstat>
  </d:response>
</d:multistatus>"#;
        assert!(parse_multistatus_statuses(self_closing_resp).unwrap().len() == 1);
        let parsed = parse_multistatus(self_closing_resp).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].is_collection);
        assert_eq!(parsed[0].href, "/dav/col/");
    }

    const MIXED_DOC: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:" xmlns:oc="http://owncloud.org/ns">
  <D:response>
    <D:href>/dav/caf%C3%A9/</D:href>
    <D:propstat>
      <D:prop><D:resourcetype><D:collection/></D:resourcetype><oc:id>x&amp;y</oc:id></D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/caf%C3%A9/na&#xEF;ve &amp; done.txt</D:href>
    <D:propstat>
      <D:prop>
        <D:getcontentlength>1234567</D:getcontentlength>
        <D:getlastmodified>Tue, 24 Nov 2026 12:00:00 GMT</D:getlastmodified>
        <D:getetag><![CDATA["etag-ü"]]></D:getetag>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
    <D:propstat><D:prop><D:quota-used-bytes/></D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/caf%C3%A9/locked.txt</D:href>
    <D:propstat><D:prop><D:getcontentlength/></D:prop><D:status>HTTP/1.1 423 Locked</D:status></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/caf%C3%A9/forbidden/</D:href>
    <D:status>HTTP/1.1 403 Forbidden</D:status>
  </D:response>
</D:multistatus>
"#;

    #[test]
    fn incremental_parser_matches_whole_document_parse_at_every_chunk_size() {
        let whole = parse_multistatus_responses(MIXED_DOC.as_bytes()).unwrap();
        assert_eq!(whole.len(), 4);
        assert!(whole[0].is_ok() && whole[0].item.is_collection);
        assert!(whole[1].is_ok());
        assert_eq!(whole[1].item.href, "/dav/caf%C3%A9/naïve & done.txt");
        assert_eq!(whole[1].item.content_length, 1_234_567);
        assert_eq!(whole[1].item.etag.as_deref(), Some("\"etag-ü\""));
        // Refused responses are reported, with the status that refused them.
        assert!(!whole[2].is_ok());
        assert_eq!(whole[2].failed_status, Some(423));
        assert!(!whole[3].is_ok());
        assert_eq!(whole[3].failed_status, Some(403));
        // `parse_multistatus` keeps only the responses whose properties came back.
        assert_eq!(parse_multistatus(MIXED_DOC.as_bytes()).unwrap().len(), 2);

        let bytes = MIXED_DOC.as_bytes();
        for chunk in [1usize, 2, 3, 5, 7, 13, 64, 4096] {
            let mut parser = MultistatusParser::new();
            let mut got = Vec::new();
            for piece in bytes.chunks(chunk) {
                parser.feed(piece).unwrap();
                got.extend(std::iter::from_fn(|| parser.next_response()));
            }
            parser.finish().unwrap();
            got.extend(std::iter::from_fn(|| parser.next_response()));
            assert_eq!(got, whole, "chunk size {chunk}");
        }
    }

    #[test]
    fn incremental_parser_emits_each_response_before_the_document_ends() {
        let mut parser = MultistatusParser::new();
        let cut = MIXED_DOC
            .find("<D:response>\n    <D:href>/dav/caf%C3%A9/locked")
            .unwrap();
        parser.feed(&MIXED_DOC.as_bytes()[..cut]).unwrap();
        let early: Vec<_> = std::iter::from_fn(|| parser.next_response()).collect();
        assert_eq!(early.len(), 2, "the two complete responses are ready");
        // Only the unparsed tail is buffered.
        assert!(parser.pending.len() < 64, "{}", parser.pending.len());
        parser.feed(&MIXED_DOC.as_bytes()[cut..]).unwrap();
        parser.finish().unwrap();
        assert_eq!(std::iter::from_fn(|| parser.next_response()).count(), 2);
    }

    #[test]
    fn incremental_parser_rejects_truncated_and_mismatched_documents() {
        for cut in [10, 120, MIXED_DOC.len() - 20, MIXED_DOC.len() - 3] {
            let mut parser = MultistatusParser::new();
            parser.feed(&MIXED_DOC.as_bytes()[..cut]).unwrap();
            assert!(parser.finish().is_err(), "truncated at {cut}");
        }
        let mismatched = br#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/a</d:propstat></d:response></d:multistatus>"#;
        let mut parser = MultistatusParser::new();
        let res = parser.feed(mismatched).and_then(|()| parser.finish());
        assert!(res.is_err());
        let mut parser = MultistatusParser::new();
        let res = parser
            .feed(b"<html><body>gateway error")
            .and_then(|()| parser.finish());
        assert!(res.is_err());
    }
}
