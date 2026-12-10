//! Bijective mapping between Google Drive item names and rship path segments.
//!
//! Drive allows any name, including ones a path segment cannot hold: `/`, `\` and NUL
//! characters, and the names `.` and `..`. Such items are represented under an encoded
//! segment that maps back to the exact Drive name, following rclone's Drive convention.
//! The codec is [`NameCodec::AnyName`]; `common::names` documents the mapping.
//!
//! A segment that is not the encoding of any Drive name (for example `‛‛` alone, which
//! would decode to `‛`, whose encoding is `‛`) is rejected instead of being mapped to a
//! name that would come back under a different path.

use rship_core::{Error, Result};
use std::borrow::Cow;

use crate::common::names::NameCodec;
#[cfg(test)]
use crate::common::names::{FULL_SOLIDUS, FULL_STOP, QUOTE, SYMBOL_NUL};

/// Path segment representing the Drive name `name`, or `None` for the empty name, which
/// no segment can represent.
pub(crate) fn drive_name_to_segment(name: &str) -> Option<Cow<'_, str>> {
    NameCodec::AnyName.name_to_segment(name)
}

/// Drive name for the path segment `seg`. Fails for a segment that is not the encoding
/// of any Drive name.
pub(crate) fn segment_to_drive_name(seg: &str) -> Result<Cow<'_, str>> {
    NameCodec::AnyName.segment_to_name(seg).ok_or_else(|| {
        Error::invalid_path(format!(
            "`{seg}` cannot be stored on Google Drive: `‛` before `‛`, `／`, `＼`, `␀` or `．` is reserved for encoding Drive names"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rship_core::path::RelPath;

    #[test]
    fn plain_names_are_unchanged() {
        for name in [
            "a.txt",
            "My File (1).pdf",
            "日本語",
            "a:b?c*",
            "x^y",
            ".hidden",
            "a.b.",
        ] {
            assert_eq!(drive_name_to_segment(name).as_deref(), Some(name));
            assert_eq!(segment_to_drive_name(name).unwrap(), name);
        }
    }

    #[test]
    fn unrepresentable_names_get_encoded_segments() {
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
        for (name, seg) in cases {
            assert_eq!(
                drive_name_to_segment(name).as_deref(),
                Some(seg),
                "{name:?}"
            );
            assert_eq!(segment_to_drive_name(seg).unwrap(), name, "{seg:?}");
            assert!(
                RelPath::root().join(seg).is_ok(),
                "{seg:?} must be a valid segment"
            );
        }
        assert_eq!(drive_name_to_segment(""), None);
    }

    #[test]
    fn non_canonical_segments_are_rejected() {
        for seg in ["‛‛", "‛‛x", "a‛‛"] {
            assert!(segment_to_drive_name(seg).is_err(), "{seg:?}");
        }
    }

    /// Exhaustive over every name of up to 4 characters from an alphabet holding every
    /// special character: the encoding is a valid segment, injective, and inverted
    /// exactly; every decodable segment re-encodes to itself.
    #[test]
    fn encoding_is_a_bijection_on_small_alphabet() {
        let alphabet = [
            'a',
            '.',
            '/',
            '\\',
            '\0',
            QUOTE,
            FULL_SOLIDUS,
            FULL_STOP,
            SYMBOL_NUL,
        ];
        let mut names: Vec<String> = vec![String::new()];
        let mut frontier = names.clone();
        for _ in 0..4 {
            let mut next = Vec::new();
            for prefix in &frontier {
                for c in alphabet {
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
            let Some(seg) = drive_name_to_segment(name) else {
                assert!(name.is_empty());
                continue;
            };
            let seg = seg.into_owned();
            assert!(
                RelPath::root().join(&seg).is_ok(),
                "{name:?} -> {seg:?} is not a valid segment"
            );
            assert_eq!(
                segment_to_drive_name(&seg).unwrap(),
                name.as_str(),
                "{name:?} -> {seg:?}"
            );
            if let Some(other) = seen.insert(seg.clone(), name.clone()) {
                panic!("{other:?} and {name:?} both encode to {seg:?}");
            }
            // Any valid segment either decodes to a name encoding back to it, or is
            // rejected.
            if RelPath::root().join(name).is_ok()
                && let Ok(decoded) = segment_to_drive_name(name)
            {
                assert_eq!(
                    drive_name_to_segment(&decoded).as_deref(),
                    Some(name.as_str())
                );
            }
        }
    }
}
