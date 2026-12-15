//! Translate logical UTF-8 paths at provider boundaries, before URL escaping.
//! Separators (including empty components of raw object keys) are never folded.
#![allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wire {
    S3,
    Gcs,
    Azure,
    Dropbox,
    OneDrive,
    Sharepoint,
    Windows,
}
const Q: char = '‛';
const LEGACY: char = '␀';
impl Wire {
    pub(crate) fn ordered_path(self, path: &str) -> std::borrow::Cow<'_, str> {
        let needs = match self {
            Self::S3 => path.contains(['＼', Q]),
            Self::Gcs => path.contains(['\r', '\n', Q, '␍', '␊', LEGACY]),
            _ => {
                !path.is_ascii()
                    || path.ends_with('.')
                    || path.contains("./")
                    || path.bytes().any(|b| b.is_ascii_control())
            }
        };
        if needs {
            std::borrow::Cow::Owned(self.encode(path))
        } else {
            std::borrow::Cow::Borrowed(path)
        }
    }

    fn replacement(self, c: char, first: bool, last: bool) -> Option<char> {
        use Wire::*;
        let win = matches!(self, Windows | OneDrive | Sharepoint);
        match c {
            '\r' | '\n' if self == Gcs => char::from_u32(0x2400 + c as u32),
            '\x01'..='\x1f' if win || self == Azure => char::from_u32(0x2400 + c as u32),
            '\x7f' if win || matches!(self, Dropbox | Azure) => Some('␡'),
            ' ' if (last && matches!(self, OneDrive | Sharepoint | Dropbox | Windows))
                || (first && matches!(self, OneDrive | Sharepoint)) =>
            {
                Some('␠')
            }
            '.' if last && (win || self == Azure) => Some('．'),
            '~' if first && matches!(self, OneDrive | Sharepoint) => Some('～'),
            '<' | '>' | ':' | '"' | '|' | '?' | '*' if win => char::from_u32(0xfee0 + c as u32),
            '#' | '%' if self == Sharepoint => char::from_u32(0xfee0 + c as u32),
            _ => None,
        }
    }
    fn original(self, c: char, first: bool, last: bool) -> Option<char> {
        let raw = match c {
            '␡' => '\x7f',
            '␁'..='␠' => char::from_u32(c as u32 - 0x2400)?,
            '！'..='～' => char::from_u32(c as u32 - 0xfee0)?,
            _ => return None,
        };
        (self.replacement(raw, first, last) == Some(c)).then_some(raw)
    }
    pub(crate) fn encode(self, path: &str) -> String {
        self.map(path, false)
    }
    pub(crate) fn decode(self, path: &str) -> String {
        self.map(path, true)
    }
    // Older clients could store raw controls, unquoted U+201B and terminal
    // dots alongside their encoded counterparts. Preserve both spellings.
    // For ambiguous components an odd number of leading ␀ means raw wire
    // spelling. Literal leading ␀ characters are doubled in either spelling.
    fn map(self, path: &str, decode: bool) -> String {
        let legacy = !matches!(self, Self::S3 | Self::Windows)
            && (path.contains(LEGACY)
                || decode
                    && (path.contains(Q)
                        || path.split('/').any(|seg| {
                            seg.bytes().enumerate().any(|(i, byte)| {
                                byte.is_ascii()
                                    && self
                                        .replacement(byte as char, i == 0, i + 1 == seg.len())
                                        .is_some()
                            })
                        })));
        if !legacy {
            if decode && path.is_ascii() && self != Self::S3 {
                return path.to_owned();
            }
            return self.standard(path, decode);
        }
        let mut out = String::with_capacity(path.len());
        for (i, seg) in path.split('/').enumerate() {
            if i > 0 {
                out.push('/');
            }
            // The URL parser treats literal dot segments as navigation.
            // Never make them reachable through an escaped logical name.
            if matches!(seg, "." | "..") {
                out.push_str(seg);
                continue;
            }
            let tail = seg.trim_start_matches(LEGACY);
            let dot = matches!(tail, "." | "..");
            let count = (seg.len() - tail.len()) / LEGACY.len_utf8();
            let noncanonical = |s: &str| self.standard(&self.standard(s, true), false) != s;
            if decode {
                let plain = self.standard(tail, true);
                if self.standard(&plain, false) != tail {
                    let copies = if dot { count * 2 - 1 } else { count * 2 + 1 };
                    out.extend(std::iter::repeat_n(LEGACY, copies));
                    out.push_str(tail);
                } else {
                    let copies = if count > 0 && noncanonical(&plain) {
                        count * 2
                    } else {
                        count
                    };
                    out.extend(std::iter::repeat_n(LEGACY, copies));
                    out.push_str(&plain);
                }
            } else if count > 0 && noncanonical(tail) {
                let copies = if dot { count.div_ceil(2) } else { count / 2 };
                out.extend(std::iter::repeat_n(LEGACY, copies));
                if count % 2 == 1 {
                    out.push_str(tail);
                } else {
                    out.push_str(&self.standard(tail, false));
                }
            } else {
                out.extend(std::iter::repeat_n(LEGACY, count));
                out.push_str(&self.standard(tail, false));
            }
        }
        out
    }

    fn standard(self, path: &str, decode: bool) -> String {
        let mut out = String::with_capacity(path.len());
        for (index, seg) in path.split('/').enumerate() {
            if index != 0 {
                out.push('/')
            }
            if matches!(self, Wire::S3) && !seg.is_empty() {
                let codec = crate::common::names::NameCodec::Posix;

                let converted = if decode {
                    codec.name_to_segment(seg)
                } else {
                    codec.segment_to_name(seg)
                };
                out.push_str(converted.as_deref().unwrap_or(seg));
                continue;
            }
            if self == Wire::Windows && matches!(seg, "．" | "．．") {
                out.push_str(seg);
                continue;
            }
            let start = out.len();
            if !decode
                && self == Wire::Windows
                && rship_core::encoding::is_windows_reserved_name(seg)
            {
                out.push(Q);
            }
            let mut it = seg.chars().peekable();
            while let Some(c) = it.next() {
                let first = out.len() == start;
                let last = it.peek().is_none();
                if decode {
                    if c == Q
                        && let Some(&next) = it.peek()
                        && (next == Q
                            || self
                                .original(next, first, it.clone().nth(1).is_none())
                                .is_some()
                            || (self == Wire::Windows
                                && first
                                && rship_core::encoding::is_windows_reserved_name(
                                    &seg[Q.len_utf8()..].replace('．', ".").replace('␠', " "),
                                )))
                    {
                        out.push(next);
                        it.next();
                    } else {
                        out.push(self.original(c, first, last).unwrap_or(c))
                    }
                } else if let Some(mapped) = self.replacement(c, first, last) {
                    out.push(mapped)
                } else {
                    if (c == Q
                        && (self != Wire::Windows
                            || it.peek().is_some_and(|&n| {
                                n == Q
                                    || self.replacement(n, first, true).is_some()
                                    || self.original(n, first, true).is_some()
                            })
                            || first
                                && rship_core::encoding::is_windows_reserved_name(
                                    &seg[Q.len_utf8()..],
                                )))
                        || self.original(c, first, last).is_some()
                    {
                        out.push(Q)
                    }
                    out.push(c)
                }
            }
        }
        out
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_object_keys_never_alias_encoded_names() {
        for wire in [Wire::Azure, Wire::Gcs] {
            let mut seen = std::collections::HashSet::new();
            for key in [
                "x.",
                "x．",
                "x‛．",
                "␀x.",
                "␀x．",
                "␀␀x.",
                "a\rb",
                "a␍b",
                "␀a\rb",
                "‛",
                "‛‛",
                "‛‛‛",
                "dir./a//b.",
                "␀.",
                "␀..",
                "␀␀..",
                "␀．",
            ] {
                let decoded = wire.decode(key);
                assert!(seen.insert(decoded.clone()), "{wire:?} {key:?}");
                assert_eq!(wire.encode(&decoded), key);
                assert_eq!(wire.ordered_path(&decoded), key);
                assert_eq!(wire.decode(&wire.encode(key)), key);
            }
        }
    }

    #[test]
    fn legacy_drive_names_are_reversible_in_both_directions() {
        for wire in [Wire::Dropbox, Wire::OneDrive, Wire::Sharepoint] {
            for prefix in ["", "\u{2400}", "\u{2400}\u{2400}"] {
                for tail in ["a", "~a", "\u{ff5e}a", " a", "a ", "a.", "a\u{ff0e}", "z?"] {
                    for count in 0..=4 {
                        let name = format!(
                            "{prefix}{tail}{}z/dir/{prefix}{tail}",
                            Q.to_string().repeat(count)
                        );
                        assert_eq!(wire.encode(&wire.decode(&name)), name, "{wire:?}");
                        assert_eq!(wire.decode(&wire.encode(&name)), name, "{wire:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn wire_names_are_distinct_and_roundtrip() {
        use Wire::*;
        for codec in [Windows, Gcs, Azure, Dropbox, OneDrive, Sharepoint] {
            let mut seen = std::collections::HashSet::new();
            for name in [
                "a\r\n",
                "a␍␊",
                "a‛␍␊",
                "雪//é",
                "x.",
                "x．",
                " x ",
                "␠x␠",
                "~a",
                "～a",
                "q?:*<>|",
                "q？：＊＜＞｜",
                "‛",
                "‛‛",
                "trailing ",
                "a\u{7f}",
                "NUL.txt",
                "‛NUL.txt",
                "NUL.",
            ] {
                let key = codec.encode(name);
                assert!(seen.insert(key.clone()));
                assert_eq!(codec.decode(&key), name, "{codec:?}");
            }
        }
        assert_eq!(S3.decode(r"a\b/＼"), "a＼b/‛＼");
        assert_eq!(S3.encode("a＼b/‛＼"), r"a\b/＼");
        assert_eq!(Gcs.encode("a\nb\r"), "a␊b␍");
        assert_eq!(Azure.encode("x./a\n"), "x．/a␊");
        assert_eq!(OneDrive.encode("~a:b?/ c "), "～a：b？/␠c␠");
        assert_eq!(Sharepoint.encode("#%"), "＃％");
    }
}
