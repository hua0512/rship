//! Bijective mapping between native item names and rship path segments.
//!
//! A path segment cannot hold `/`, `\` or NUL, and cannot be `.` or `..`, but some
//! stores allow such names. Such items are represented under an encoded segment that
//! maps back to the exact native name, following rclone's convention:
//!
//! | Native name contains | Segment uses                            | Codec        |
//! |----------------------|-----------------------------------------|--------------|
//! | `\`                  | `＼` (U+FF3C FULLWIDTH REVERSE SOLIDUS) | both         |
//! | `/`                  | `／` (U+FF0F FULLWIDTH SOLIDUS)         | `AnyName`    |
//! | NUL                  | `␀` (U+2400 SYMBOL FOR NULL)            | `AnyName`    |
//! | name `.` / `..`      | `．` / `．．` (U+FF0E FULLWIDTH FULL STOP) | `AnyName` |
//!
//! [`NameCodec::AnyName`] is for stores whose names can hold any character (Google
//! Drive). [`NameCodec::Posix`] is for POSIX file systems and SFTP servers, whose names
//! can hold `\` but never `/` or NUL, and are never `.` or `..`; it only encodes `\`.
//!
//! A replacement character that is literally part of a native name is quoted with `‛`
//! (U+201B), so the native name `a＼b` is the segment `a‛＼b` and `a\b` is `a＼b`. The
//! quote itself is doubled only where it would otherwise be read as quoting. Names
//! without any of these characters map to themselves, without allocating.
//!
//! The encoding is injective and [`NameCodec::segment_to_name`] inverts it exactly. A
//! segment that is not the encoding of any name (for example `‛‛` alone, which would
//! decode to `‛`, whose encoding is `‛`) is rejected instead of being mapped to a name
//! that would come back under a different path.
//!
//! [`rship_core::encoding`] is a different codec: it maps path segments to names a
//! Windows file system accepts (escaping `<>:"|?*` and friends as `^XX`). It does not
//! fit here: applied to Drive it would rename every Drive item containing `:` or `?`
//! and turn any `^` in a local name into an error.

// Each backend uses one codec and its own path helper (Drive: single names; SFTP:
// segments to names; local: names to segments), so any build without all three leaves
// something here unused.
#![cfg_attr(
    not(all(
        feature = "gdrive",
        feature = "sftp",
        all(feature = "local", not(windows))
    )),
    allow(dead_code)
)]

use std::borrow::Cow;

pub(crate) const QUOTE: char = '\u{201B}';
pub(crate) const FULL_SOLIDUS: char = '\u{FF0F}';
pub(crate) const FULL_REVERSE_SOLIDUS: char = '\u{FF3C}';
pub(crate) const SYMBOL_NUL: char = '\u{2400}';
pub(crate) const FULL_STOP: char = '\u{FF0E}';

/// Which native names a codec maps to path segments; see the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameCodec {
    /// Names may hold any character, and may be `.` or `..` (Google Drive).
    AnyName,
    /// Names may hold `\` but never `/` or NUL, and are never `.` or `..` (POSIX file
    /// systems, SFTP servers).
    Posix,
}

impl NameCodec {
    /// Characters a path segment cannot contain, mapped to their stand-ins.
    fn replacement(self, c: char) -> Option<char> {
        match (self, c) {
            (_, '\\') => Some(FULL_REVERSE_SOLIDUS),
            (Self::AnyName, '/') => Some(FULL_SOLIDUS),
            (Self::AnyName, '\0') => Some(SYMBOL_NUL),
            _ => None,
        }
    }

    fn original(self, c: char) -> Option<char> {
        match (self, c) {
            (_, FULL_REVERSE_SOLIDUS) => Some('\\'),
            (Self::AnyName, FULL_SOLIDUS) => Some('/'),
            (Self::AnyName, SYMBOL_NUL) => Some('\0'),
            _ => None,
        }
    }

    fn is_stand_in(self, c: char) -> bool {
        self.original(c).is_some()
    }

    /// Whether the names `.` and `..` exist and are encoded as `．` and `．．`.
    fn encodes_dot_names(self) -> bool {
        self == Self::AnyName
    }

    /// Whether the encoding of `c` starts with a character a preceding quote would quote.
    fn encodes_to_quotable(self, c: char) -> bool {
        self.replacement(c).is_some() || self.is_stand_in(c) || c == QUOTE
    }

    /// Whether `s` (a name or a segment) can differ from its encoding or decoding.
    fn needs_coding(self, s: &str) -> bool {
        match self {
            Self::AnyName => {
                s.chars().any(|c| {
                    self.replacement(c).is_some()
                        || self.is_stand_in(c)
                        || c == QUOTE
                        || c == FULL_STOP
                }) || s == "."
                    || s == ".."
            }
            // `\` is the only ASCII byte that matters; `＼` and `‛` start with the lead
            // bytes 0xEF and 0xE2, so ASCII names are decided by one byte scan.
            Self::Posix => {
                s.bytes().any(|b| matches!(b, b'\\' | 0xEF | 0xE2))
                    && s.contains(['\\', FULL_REVERSE_SOLIDUS, QUOTE])
            }
        }
    }

    /// Path segment representing the native name `name`, or `None` for the empty name,
    /// which no segment can represent.
    pub(crate) fn name_to_segment(self, name: &str) -> Option<Cow<'_, str>> {
        if name.is_empty() {
            return None;
        }
        if !self.needs_coding(name) {
            return Some(Cow::Borrowed(name));
        }
        if self.encodes_dot_names() {
            match name {
                "." => return Some(Cow::Owned(FULL_STOP.to_string())),
                ".." => return Some(Cow::Owned([FULL_STOP, FULL_STOP].iter().collect())),
                _ => {}
            }
        }
        let chars: Vec<char> = name.chars().collect();
        let mut out = String::with_capacity(name.len() + 4);
        for (i, &c) in chars.iter().enumerate() {
            if let Some(r) = self.replacement(c) {
                out.push(r);
            } else if self.is_stand_in(c) {
                out.push(QUOTE);
                out.push(c);
            } else if c == QUOTE {
                if chars
                    .get(i + 1)
                    .copied()
                    .is_some_and(|next| self.encodes_to_quotable(next))
                {
                    out.push(QUOTE);
                }
                out.push(QUOTE);
            } else {
                out.push(c);
            }
        }
        // `．` and `．．` stand for `.` and `..`; a name that encodes to quotes followed by
        // one of them gets one more leading quote.
        if self.encodes_dot_names() && is_dot_stand_in_with_quotes(&out) {
            out.insert(0, QUOTE);
        }
        Some(Cow::Owned(out))
    }

    fn decode_unchecked(self, seg: &str) -> String {
        let mut body = seg;
        if self.encodes_dot_names() {
            if seg == "\u{FF0E}" {
                return ".".to_string();
            }
            if seg == "\u{FF0E}\u{FF0E}" {
                return "..".to_string();
            }
            if seg.starts_with(QUOTE) && is_dot_stand_in_with_quotes(seg) {
                body = &seg[QUOTE.len_utf8()..];
            }
        }
        let mut out = String::with_capacity(body.len());
        let mut chars = body.chars().peekable();
        while let Some(c) = chars.next() {
            if c == QUOTE {
                match chars.peek().copied() {
                    Some(next) if self.is_stand_in(next) || next == QUOTE => {
                        out.push(next);
                        chars.next();
                    }
                    _ => out.push(QUOTE),
                }
            } else if let Some(o) = self.original(c) {
                out.push(o);
            } else {
                out.push(c);
            }
        }
        out
    }

    /// Native name for the path segment `seg`, or `None` for a segment that is not the
    /// encoding of any name.
    pub(crate) fn segment_to_name(self, seg: &str) -> Option<Cow<'_, str>> {
        if !self.needs_coding(seg) {
            return Some(Cow::Borrowed(seg));
        }
        let name = self.decode_unchecked(seg);
        if self.name_to_segment(&name).as_deref() != Some(seg) {
            return None;
        }
        Some(Cow::Owned(name))
    }

    /// [`Self::name_to_segment`] for every name of a `/`-separated relative path of
    /// native names (so only for codecs whose names never contain `/`): borrowed when no
    /// name needs encoding, `None` when a name is empty.
    pub(crate) fn names_to_segments(self, path: &str) -> Option<Cow<'_, str>> {
        self.map_path(path, Self::name_to_segment)
    }

    /// [`Self::segment_to_name`] for every segment of a `/`-separated relative path:
    /// borrowed when no segment needs decoding, `None` when a segment is not the encoding
    /// of any name.
    pub(crate) fn segments_to_names(self, path: &str) -> Option<Cow<'_, str>> {
        self.map_path(path, Self::segment_to_name)
    }

    fn map_path<'a>(
        self,
        path: &'a str,
        map: impl Fn(Self, &str) -> Option<Cow<'_, str>>,
    ) -> Option<Cow<'a, str>> {
        if !self.needs_coding(path) {
            return Some(Cow::Borrowed(path));
        }
        let mut out = String::with_capacity(path.len() + 4);
        for (i, part) in path.split('/').enumerate() {
            if i > 0 {
                out.push('/');
            }
            out.push_str(&map(self, part)?);
        }
        Some(Cow::Owned(out))
    }
}

fn is_dot_stand_in_with_quotes(s: &str) -> bool {
    let rest = s.trim_start_matches(QUOTE);
    rest == "\u{FF0E}" || rest == "\u{FF0E}\u{FF0E}"
}

#[cfg(test)]
mod tests {
    use super::*;
    use rship_core::path::RelPath;

    const CODECS: [NameCodec; 2] = [NameCodec::AnyName, NameCodec::Posix];

    #[test]
    fn plain_names_are_unchanged_and_borrowed() {
        for codec in CODECS {
            for name in [
                "a.txt",
                "My File (1).pdf",
                "日本語",
                "a:b?c*",
                "x^y",
                ".hidden",
                "a.b.",
                "fullwidth ／ and ␀ and ．",
            ] {
                if codec == NameCodec::AnyName && name.starts_with("fullwidth") {
                    continue;
                }
                assert!(
                    matches!(codec.name_to_segment(name), Some(Cow::Borrowed(s)) if s == name),
                    "{codec:?} {name:?}"
                );
                assert!(
                    matches!(codec.segment_to_name(name), Some(Cow::Borrowed(s)) if s == name),
                    "{codec:?} {name:?}"
                );
            }
        }
    }

    #[test]
    fn any_name_encodes_unrepresentable_names() {
        let cases = [
            ("Invoice 01/02/2024.pdf", "Invoice 01／02／2024.pdf"),
            ("back\\slash", "back＼slash"),
            ("nul\0x", "nul␀x"),
            (".", "．"),
            ("..", "．．"),
            ("a／b", "a‛／b"),
            ("．", "‛．"),
            ("．．", "‛．．"),
            ("‛．", "‛‛．"),
            ("‛/", "‛‛／"),
            ("‛x", "‛x"),
            ("‛", "‛"),
            ("‛‛", "‛‛‛"),
        ];
        assert_cases(NameCodec::AnyName, &cases);
        assert_eq!(NameCodec::AnyName.name_to_segment(""), None);
    }

    #[test]
    fn posix_encodes_only_backslash() {
        let cases = [
            ("back\\slash.txt", "back＼slash.txt"),
            ("\\", "＼"),
            ("a＼b", "a‛＼b"),
            ("‛\\", "‛‛＼"),
            ("‛＼", "‛‛‛＼"),
            ("‛x", "‛x"),
            ("‛", "‛"),
            ("‛‛", "‛‛‛"),
            // Only `\` is encoded: the other stand-ins are ordinary characters here.
            ("a／b", "a／b"),
            ("．", "．"),
            ("nul␀", "nul␀"),
        ];
        assert_cases(NameCodec::Posix, &cases);
        assert_eq!(NameCodec::Posix.name_to_segment(""), None);
    }

    fn assert_cases(codec: NameCodec, cases: &[(&str, &str)]) {
        for &(name, seg) in cases {
            assert_eq!(
                codec.name_to_segment(name).as_deref(),
                Some(seg),
                "{codec:?} {name:?}"
            );
            assert_eq!(
                codec.segment_to_name(seg).as_deref(),
                Some(name),
                "{codec:?} {seg:?}"
            );
            assert!(
                RelPath::root().join(seg).is_ok(),
                "{seg:?} must be a valid segment"
            );
        }
    }

    #[test]
    fn non_canonical_segments_are_rejected() {
        for codec in CODECS {
            for seg in ["‛‛", "‛‛x", "a‛‛", "a\\b"] {
                assert_eq!(codec.segment_to_name(seg), None, "{codec:?} {seg:?}");
            }
        }
    }

    #[test]
    fn paths_map_name_by_name() {
        let codec = NameCodec::Posix;
        assert!(matches!(
            codec.names_to_segments("a/b/c.txt"),
            Some(Cow::Borrowed("a/b/c.txt"))
        ));
        assert_eq!(
            codec.names_to_segments("dir\\x/a＼b/f.txt").as_deref(),
            Some("dir＼x/a‛＼b/f.txt")
        );
        assert_eq!(
            codec.segments_to_names("dir＼x/a‛＼b/f.txt").as_deref(),
            Some("dir\\x/a＼b/f.txt")
        );
        assert_eq!(codec.segments_to_names("ok/‛‛/x"), None);
        assert_eq!(codec.names_to_segments("a//b\\c"), None);
    }

    /// Exhaustive over every name of up to 4 characters from an alphabet holding every
    /// special character: the encoding is a valid segment, injective, and inverted
    /// exactly; every decodable segment re-encodes to itself.
    #[test]
    fn encoding_is_a_bijection_on_small_alphabet() {
        for codec in CODECS {
            let alphabet: &[char] = match codec {
                NameCodec::AnyName => &[
                    'a',
                    '.',
                    '/',
                    '\\',
                    '\0',
                    QUOTE,
                    FULL_SOLIDUS,
                    FULL_STOP,
                    SYMBOL_NUL,
                ],
                // POSIX names never hold `/` or NUL and are never `.` or `..`.
                NameCodec::Posix => &[
                    'a',
                    '.',
                    '\\',
                    QUOTE,
                    FULL_REVERSE_SOLIDUS,
                    FULL_SOLIDUS,
                    FULL_STOP,
                ],
            };
            let mut names: Vec<String> = vec![String::new()];
            let mut frontier = names.clone();
            for _ in 0..4 {
                let mut next = Vec::new();
                for prefix in &frontier {
                    for &c in alphabet {
                        let mut s = prefix.clone();
                        s.push(c);
                        next.push(s);
                    }
                }
                names.extend(next.iter().cloned());
                frontier = next;
            }
            let mut seen = std::collections::HashMap::new();
            for name in &names {
                if codec == NameCodec::Posix && (name == "." || name == "..") {
                    continue;
                }
                let Some(seg) = codec.name_to_segment(name) else {
                    assert!(name.is_empty());
                    continue;
                };
                let seg = seg.into_owned();
                assert!(
                    RelPath::root().join(&seg).is_ok(),
                    "{codec:?}: {name:?} -> {seg:?} is not a valid segment"
                );
                assert_eq!(
                    codec.segment_to_name(&seg).as_deref(),
                    Some(name.as_str()),
                    "{codec:?}: {name:?} -> {seg:?}"
                );
                if let Some(other) = seen.insert(seg.clone(), name.clone()) {
                    panic!("{codec:?}: {other:?} and {name:?} both encode to {seg:?}");
                }
                // Any valid segment either decodes to a name encoding back to it, or is
                // rejected.
                if RelPath::root().join(name).is_ok()
                    && let Some(decoded) = codec.segment_to_name(name)
                {
                    assert_eq!(
                        codec.name_to_segment(&decoded).as_deref(),
                        Some(name.as_str()),
                        "{codec:?}: {name:?}"
                    );
                }
            }
        }
    }
}
