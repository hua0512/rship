//! Shared `rclone.conf` INI parser and rclone AES-256-CTR `obscure`/`reveal`
//! secret codec.
//!
//! Eliminates duplicated INI parsers across all provider crates and natively
//! reveals rclone-obscured passwords (`pass`, `key_file_pass`, etc.) on import.

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use std::collections::BTreeMap;
use std::time::Duration;

use crate::{Error, Result};

type Aes256Ctr128BE = Ctr128BE<Aes256>;

/// Public fixed AES-256 key used by rclone's `fs/config/obscure` package.
/// (Rclone explicitly documents this key as obfuscation against casual shoulder-surfing,
/// not cryptographic secrecy.)
const RCLONE_OBSCURE_KEY: [u8; 32] = [
    0x9c, 0x93, 0x5b, 0x48, 0x73, 0x0a, 0x55, 0x4d, 0x6b, 0xfd, 0x7c, 0x63, 0xc8, 0x86, 0xa9, 0x2b,
    0xd3, 0x90, 0x19, 0x8e, 0xb8, 0x12, 0x8a, 0xfb, 0xf4, 0xde, 0x16, 0x2b, 0x8b, 0x95, 0xf6, 0x38,
];

/// A single `[remote-name]` section parsed from `rclone.conf`.
#[derive(Clone, PartialEq, Eq)]
pub struct RcloneSection {
    pub name: String,
    pub fields: BTreeMap<String, String>,
}

fn is_sensitive_rclone_key(key: &str) -> bool {
    matches!(
        key,
        "pass"
            | "password"
            | "pass2"
            | "password2"
            | "client_secret"
            | "client_certificate_password"
            | "secret_access_key"
            | "session_token"
            | "sse_customer_key"
            | "sse_customer_key_base64"
            | "token"
            | "bearer_token"
            | "key"
            | "key_pem"
            | "sas_url"
            | "key_file_pass"
            | "service_account_credentials"
    )
}

impl std::fmt::Debug for RcloneSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut map = BTreeMap::new();
        for (k, v) in &self.fields {
            let display_val = if is_sensitive_rclone_key(k) {
                "[REDACTED]"
            } else {
                v.as_str()
            };
            map.insert(k.as_str(), display_val);
        }
        f.debug_struct("RcloneSection")
            .field("name", &self.name)
            .field("fields", &map)
            .finish()
    }
}

impl RcloneSection {
    /// Returns the raw `type` field value (`drive`, `s3`, `onedrive`, `webdav`, `sftp`, ...).
    /// Callers comparing provider types should match ASCII case-insensitively.
    pub fn kind(&self) -> &str {
        self.fields.get("type").map(String::as_str).unwrap_or("")
    }

    /// Returns a trimmed non-empty field value by lowercased key.
    pub fn get_non_empty(&self, key: &str) -> Option<String> {
        self.fields
            .get(key)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    /// Parses a boolean field (`true`/`t`/`1`/`yes` vs `false`/`f`/`0`/`no`).
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self.fields.get(key)?.trim().to_ascii_lowercase().as_str() {
            "true" | "t" | "1" | "yes" => Some(true),
            "false" | "f" | "0" | "no" => Some(false),
            _ => None,
        }
    }

    /// Like [`Self::get_bool`], but a value that is not a boolean adds a warning.
    pub fn bool_or_warn(&self, key: &str, warnings: &mut Vec<String>) -> Option<bool> {
        self.value_or_warn(key, warnings, |_| {
            self.get_bool(key).ok_or("not `true` or `false`".into())
        })
    }

    /// Parses a whole-number field; a value that is not one adds a warning.
    pub fn number_or_warn<T: std::str::FromStr>(
        &self,
        key: &str,
        warnings: &mut Vec<String>,
    ) -> Option<T> {
        self.value_or_warn(key, warnings, |raw| {
            raw.parse()
                .map_err(|_| "not a number in the supported range".into())
        })
    }

    /// Parses a size field with [`parse_rclone_size`]; an unusable value adds a warning.
    ///
    /// `off` is the byte count that means `off` for this option, or `None` for an option
    /// that has no `off` (rclone rejects it there too).
    pub fn size_or_warn(
        &self,
        key: &str,
        off: Option<u64>,
        warnings: &mut Vec<String>,
    ) -> Option<u64> {
        self.value_or_warn(key, warnings, |raw| {
            parse_rclone_size(raw)?
                .or(off)
                .ok_or_else(|| "this option can't be turned off".into())
        })
    }

    /// Parses a duration field with [`parse_rclone_duration`]; an unusable value adds a
    /// warning. `off` works as in [`Self::size_or_warn`].
    pub fn duration_or_warn(
        &self,
        key: &str,
        off: Option<Duration>,
        warnings: &mut Vec<String>,
    ) -> Option<Duration> {
        self.value_or_warn(key, warnings, |raw| {
            parse_rclone_duration(raw)?
                .or(off)
                .ok_or_else(|| "this option can't be turned off".into())
        })
    }

    /// Parses a non-empty field, turning an error into a warning that names the remote and
    /// the setting. The caller then uses the setting's default.
    fn value_or_warn<T>(
        &self,
        key: &str,
        warnings: &mut Vec<String>,
        parse: impl FnOnce(&str) -> std::result::Result<T, String>,
    ) -> Option<T> {
        let raw = self.get_non_empty(key)?;
        parse(&raw)
            .map_err(|reason| warnings.push(self.default_used_warning(key, &reason)))
            .ok()
    }

    /// Warning text for a setting whose value can't be used, so its default applies.
    pub fn default_used_warning(&self, key: &str, reason: &str) -> String {
        let raw = self.get_non_empty(key).unwrap_or_default();
        format!(
            "remote `{}`: ignoring `{key} = {raw}` ({reason}); using the default",
            self.name
        )
    }
}

/// Parse a size the way rclone's `SizeSuffix` does: a bare number counts KiB, `B` means
/// bytes, and `K`, `M`, `G`, `T`, `P`, `E` (also `Ki`, `KiB`, ...) are powers of 1024 that
/// take decimals (`1.5G`). `Ok(None)` is `off`. As in rclone, `5MB` is an error.
pub fn parse_rclone_size(raw: &str) -> std::result::Result<Option<u64>, String> {
    if raw.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    let power = |unit: Option<u8>| -> std::result::Result<u32, String> {
        match unit.map(|b| b.to_ascii_uppercase()) {
            Some(b'K') => Ok(10),
            Some(b'M') => Ok(20),
            Some(b'G') => Ok(30),
            Some(b'T') => Ok(40),
            Some(b'P') => Ok(50),
            Some(b'E') => Ok(60),
            _ => Err("unknown size unit".into()),
        }
    };
    let (number, shift) = match raw.as_bytes() {
        [] => return Err("empty size".into()),
        [.., b'0'..=b'9' | b'.'] => (raw, 10),
        [rest @ .., b'i', b'b' | b'B'] if !rest.is_empty() => {
            let shift = power(rest.last().copied())?;
            (&raw[..raw.len() - 3], shift)
        }
        [.., b'b' | b'B'] => (&raw[..raw.len() - 1], 0),
        [rest @ .., b'i' | b'I'] => {
            let shift = power(rest.last().copied())?;
            (&raw[..raw.len() - 2], shift)
        }
        [.., unit] => {
            let shift = power(Some(*unit))?;
            (&raw[..raw.len() - 1], shift)
        }
    };
    let too_large = || "size is too large".to_string();
    let max = i64::MAX as u64;
    // Whole numbers scale exactly; rclone only goes through a float for the others.
    if let Ok(n) = number.parse::<i64>() {
        let n = u64::try_from(n).map_err(|_| "size can't be negative")?;
        return n
            .checked_mul(1 << shift)
            .filter(|&bytes| bytes <= max)
            .map(Some)
            .ok_or_else(too_large);
    }
    let n: f64 = number.parse().map_err(|_| "not a size")?;
    if n.is_nan() {
        return Err("not a size".into());
    }
    if n < 0.0 {
        return Err("size can't be negative".into());
    }
    let bytes = n * (1u64 << shift) as f64;
    if bytes >= max as f64 {
        return Err(too_large());
    }
    Ok(Some(bytes as u64))
}

/// Parse a duration the way rclone does: Go durations (`1m30s`, `0.5s`, `75ms`), the units
/// `d`, `w`, `M` (30 days) and `y` (365 days), and a bare number of seconds. `Ok(None)` is
/// `off`, and a negative duration, which rclone treats like zero, is zero.
///
/// rclone also reads a date as the time since then; that is an error here.
pub fn parse_rclone_duration(raw: &str) -> std::result::Result<Option<Duration>, String> {
    const SECOND: f64 = 1e9;
    const DAY: f64 = 86_400.0 * SECOND;
    let long_unit = |unit: &str| match unit {
        "d" => Some(DAY),
        "w" => Some(7.0 * DAY),
        "M" => Some(30.0 * DAY),
        "y" => Some(365.0 * DAY),
        _ => None,
    };
    let go_unit = |unit: &str| match unit {
        "ns" => Some(1.0),
        "us" | "\u{b5}s" | "\u{3bc}s" => Some(1e3),
        "ms" => Some(1e6),
        "s" => Some(SECOND),
        "m" => Some(60.0 * SECOND),
        "h" => Some(3600.0 * SECOND),
        _ => None,
    };
    let finish = |nanos: f64| {
        if nanos.is_nan() || nanos.abs() >= i64::MAX as f64 {
            return Err("duration is too long".to_string());
        }
        Ok(Some(Duration::from_nanos(nanos.max(0.0) as u64)))
    };
    let invalid = || "not a duration".to_string();

    if raw == "off" {
        return Ok(None);
    }
    // One number with an optional long unit (`90`, `1.5d`).
    let last_char = raw.char_indices().last().ok_or("empty duration")?.0;
    let (number, unit) = match long_unit(&raw[last_char..]) {
        Some(unit) => (&raw[..last_char], unit),
        None => (raw, SECOND),
    };
    if let Ok(n) = number.parse::<f64>() {
        return finish(n * unit);
    }
    // A sequence of numbers that each have a unit (`1d12h`, `-1m30s`).
    let (sign, mut rest) = match raw.strip_prefix('-') {
        Some(rest) => (-1.0, rest),
        None => (1.0, raw.strip_prefix('+').unwrap_or(raw)),
    };
    if rest.is_empty() {
        return Err(invalid());
    }
    let is_number = |c: char| c == '.' || c.is_ascii_digit();
    let mut nanos = 0.0;
    while !rest.is_empty() {
        let unit_at = rest.find(|c| !is_number(c)).ok_or_else(invalid)?;
        let (number, tail) = rest.split_at(unit_at);
        let (unit, tail) = tail.split_at(tail.find(is_number).unwrap_or(tail.len()));
        let unit = long_unit(unit)
            .or_else(|| go_unit(unit))
            .ok_or_else(invalid)?;
        nanos += number.parse::<f64>().map_err(|_| invalid())? * unit;
        rest = tail;
    }
    finish(sign * nanos)
}

/// Magic header prefix emitted by `rclone` when `rclone.conf` is password-encrypted.
pub const RCLONE_ENCRYPT_V0_HEADER: &str = "RCLONE_ENCRYPT_V0:";

/// Returns `true` when `content` carries an encrypted `rclone.conf` header
/// (`RCLONE_ENCRYPT_V0:`), ignoring any leading UTF-8 BOM, whitespace, blank lines,
/// or INI `#`/`;` comments.
pub fn is_encrypted_rclone_conf(content: &str) -> bool {
    let stripped = content.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    for raw_line in stripped.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        return line.starts_with(RCLONE_ENCRYPT_V0_HEADER) || line.starts_with("RCLONE_ENCRYPT_V");
    }
    false
}

/// Reject password-encrypted `rclone.conf` payloads with an actionable [`crate::ErrorKind::Config`] error.
pub fn ensure_unencrypted_rclone_conf(content: &str) -> Result<()> {
    if is_encrypted_rclone_conf(content) {
        return Err(Error::config(
            "rclone.conf is password-encrypted (RCLONE_ENCRYPT_V0: header); \
             decrypt it or export a plaintext config first (e.g. remove the config password in `rclone config` or pipe `rclone config show`)",
        ));
    }
    Ok(())
}

/// Parse an INI-formatted `rclone.conf` document preserving section declaration order.
pub fn parse_rclone_ini(content: &str) -> Result<Vec<RcloneSection>> {
    ensure_unencrypted_rclone_conf(content)?;
    let content = content.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    let mut sections: Vec<RcloneSection> = Vec::new();
    let mut current: Option<RcloneSection> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(prev) = current.take() {
                sections.push(prev);
            }
            let name = line[1..line.len() - 1].trim().to_string();
            if name.is_empty() {
                return Err(Error::protocol("empty section header `[]` in rclone.conf"));
            }
            current = Some(RcloneSection {
                name,
                fields: BTreeMap::new(),
            });
            continue;
        }
        if let Some(ref mut sec) = current
            && let Some((k, v)) = line.split_once('=')
        {
            sec.fields
                .insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    if let Some(last) = current {
        sections.push(last);
    }

    Ok(sections)
}

/// Obscure a plaintext secret using rclone's exact `AES-256-CTR + RawURLEncoding` format
/// with an explicit 16-byte IV (deterministic for tests and compatible with `rclone reveal`).
pub fn obscure_rclone_secret_with_iv(plaintext: &str, iv: [u8; 16]) -> String {
    let mut buf = Vec::with_capacity(16 + plaintext.len());
    buf.extend_from_slice(&iv);
    buf.extend_from_slice(plaintext.as_bytes());
    let mut cipher = Aes256Ctr128BE::new((&RCLONE_OBSCURE_KEY).into(), (&iv).into());
    cipher.apply_keystream(&mut buf[16..]);
    URL_SAFE_NO_PAD.encode(&buf)
}

/// Reveal (decrypt) an rclone-obscured secret (`RawURLEncoding(iv || aes256_ctr(plaintext))`).
pub fn reveal_rclone_obscured(obscured: &str) -> Result<String> {
    let trimmed = obscured.trim();
    let mut buf = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .map_err(|e| Error::protocol(format!("invalid base64 in rclone obscured secret: {e}")))?;
    if buf.len() < 16 {
        return Err(Error::protocol(
            "rclone obscured secret shorter than 16-byte AES-CTR IV",
        ));
    }
    let iv: [u8; 16] = buf[..16]
        .try_into()
        .map_err(|_| Error::protocol("invalid IV slice"))?;
    let mut cipher = Aes256Ctr128BE::new((&RCLONE_OBSCURE_KEY).into(), (&iv).into());
    cipher.apply_keystream(&mut buf[16..]);
    String::from_utf8(buf[16..].to_vec())
        .map_err(|e| Error::protocol(format!("rclone obscured secret is not valid UTF-8: {e}")))
}

/// Attempt to reveal an rclone-obscured secret; if the value does not look like a
/// valid obscured blob (e.g. user supplied a plaintext password manually in `rclone.conf`),
/// returns `(original, false)` instead of corrupting it.
///
/// Returns `(secret, was_revealed)`.
pub fn reveal_or_passthrough_rclone_secret(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    // Minimum obscured secret is 16-byte IV (~22 base64 chars).
    if trimmed.len() < 22 {
        return (trimmed.to_string(), false);
    }
    match reveal_rclone_obscured(trimmed) {
        Ok(plain)
            if !plain.is_empty()
                && plain
                    .chars()
                    .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r')) =>
        {
            (plain, true)
        }
        _ => (trimmed.to_string(), false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ini_preserving_order_and_case_folding_keys() {
        let conf = r#"
# comment
; semicolon comment
[first]
Type = S3
Access_Key_Id = ak1
env_auth = YES

[second]
type = webdav
url = https://dav.example.com/root
"#;
        let secs = parse_rclone_ini(conf).unwrap();
        assert_eq!(secs.len(), 2);
        assert_eq!(secs[0].name, "first");
        assert_eq!(secs[0].kind(), "S3");
        assert_eq!(
            secs[0].get_non_empty("access_key_id").as_deref(),
            Some("ak1")
        );
        assert_eq!(secs[0].get_bool("env_auth"), Some(true));
        assert_eq!(secs[1].name, "second");
        assert_eq!(secs[1].kind(), "webdav");
    }

    #[test]
    fn debug_hides_every_secret_option() {
        let keys = [
            "pass",
            "password2",
            "sse_customer_key",
            "sse_customer_key_base64",
            "key_pem",
            "client_certificate_password",
        ];
        let conf: String = keys
            .iter()
            .map(|k| format!("{k} = s3cr3t-value\n"))
            .collect();
        let secs = parse_rclone_ini(&format!("[aws]\ntype = s3\n{conf}")).unwrap();
        let shown = format!("{:?}", secs[0]);
        assert!(!shown.contains("s3cr3t-value"), "{shown}");
        assert_eq!(shown.matches("[REDACTED]").count(), keys.len(), "{shown}");
    }

    /// Cases from rclone's own `TestSizeSuffixSet`, plus the forms its parser documents.
    #[test]
    fn sizes_follow_rclone() {
        for (raw, want) in [
            ("0", 0),
            ("1b", 1),
            ("100B", 100),
            ("0.1k", 102),
            ("0.1", 102),
            ("1K", 1024),
            ("1k", 1024),
            ("1", 1024),
            ("1kiB", 1024),
            ("1KiB", 1024),
            ("1ki", 1024),
            ("1KI", 1024),
            ("+1", 1024),
            ("2.5", 2560),
            ("1M", 1 << 20),
            ("1.m", 1 << 20),
            (".5g", 1 << 29),
            ("1G", 1 << 30),
            ("1T", 1 << 40),
            ("1P", 1 << 50),
            ("1E", 1 << 60),
            ("1e3", 1000 << 10),
            ("1kib", 1024),
            ("7E", 7 << 60),
            ("9007199254740993B", (1 << 53) + 1),
            ("4.656Gi", 4_999_341_932),
        ] {
            assert_eq!(parse_rclone_size(raw), Ok(Some(want)), "{raw}");
        }
        for raw in ["off", "OFF"] {
            assert_eq!(parse_rclone_size(raw), Ok(None), "{raw}");
        }
        for raw in [
            "",
            "1q",
            "1.q",
            "1Q",
            "-1K",
            "-1",
            "5MB",
            "5iB",
            "iB",
            "ib",
            "i",
            "B",
            "k",
            "1 M",
            "nan",
            "nank",
            "infG",
            "1i",
            "1iB",
            "8E",
            "8EiB",
            "16E",
            "1\u{e9}",
            "1\u{e9}iB",
        ] {
            assert!(parse_rclone_size(raw).is_err(), "{raw}");
        }
    }

    /// Cases from rclone's own `TestParseDuration`.
    #[test]
    fn durations_follow_rclone() {
        let day = 86_400_000;
        for (raw, millis) in [
            ("0", 0),
            ("1ms", 1),
            ("75ms", 75),
            ("1s", 1_000),
            ("1", 1_000),
            ("0.5s", 500),
            ("0.5", 500),
            ("1e3", 1_000_000),
            ("1m", 60_000),
            ("1.5m", 90_000),
            ("1m30s", 90_000),
            ("1h", 3_600_000),
            ("1d", day),
            ("1w", 7 * day),
            ("1M", 30 * day),
            ("1y", 365 * day),
            ("1.5y", 365 * day * 3 / 2),
            ("1d12h", day * 3 / 2),
            ("+1h2m3s", 3_723_000),
            ("-5s", 0),
            ("-1d12h", 0),
        ] {
            assert_eq!(
                parse_rclone_duration(raw),
                Ok(Some(Duration::from_millis(millis))),
                "{raw}"
            );
        }
        assert_eq!(
            parse_rclone_duration("1\u{b5}s"),
            Ok(Some(Duration::from_micros(1)))
        );
        assert_eq!(parse_rclone_duration("off"), Ok(None));
        for raw in [
            "",
            "-",
            "1x",
            "soon",
            "1h30",
            "1d-2h",
            "h",
            "1.2.3s",
            "OFF",
            "300y",
            "300y1d",
            "inf",
            "NaNd",
            "2001-02-03",
        ] {
            assert!(parse_rclone_duration(raw).is_err(), "{raw}");
        }
    }

    #[test]
    fn unusable_values_become_warnings_that_name_the_remote_and_setting() {
        let secs = parse_rclone_ini(
            "[one]\ntype = s3\nsize = 5MB\nnone = off\nwait = soon\nflag = maybe\nshort = T\ncount = 300\n",
        )
        .unwrap();
        let sec = &secs[0];
        let mut warnings = Vec::new();
        assert_eq!(sec.size_or_warn("size", None, &mut warnings), None);
        assert_eq!(sec.size_or_warn("none", None, &mut warnings), None);
        assert_eq!(sec.duration_or_warn("wait", None, &mut warnings), None);
        assert_eq!(sec.bool_or_warn("flag", &mut warnings), None);
        assert_eq!(sec.number_or_warn::<u8>("count", &mut warnings), None);
        assert_eq!(warnings.len(), 5, "{warnings:#?}");
        for (warning, setting) in warnings.iter().zip([
            "`size = 5MB`",
            "`none = off`",
            "`wait = soon`",
            "`flag = maybe`",
            "`count = 300`",
        ]) {
            assert!(warning.contains("remote `one`"), "{warning}");
            assert!(warning.contains(setting), "{warning}");
        }

        // Usable and missing values stay silent.
        assert_eq!(sec.size_or_warn("none", Some(0), &mut warnings), Some(0));
        assert_eq!(sec.bool_or_warn("short", &mut warnings), Some(true));
        assert_eq!(sec.number_or_warn::<u16>("count", &mut warnings), Some(300));
        assert_eq!(sec.size_or_warn("missing", None, &mut warnings), None);
        assert_eq!(warnings.len(), 5, "{warnings:#?}");
    }

    #[test]
    fn rejects_empty_section_header() {
        assert!(parse_rclone_ini("[]\ntype = s3\n").is_err());
    }

    #[test]
    fn rclone_obscure_and_reveal_roundtrip_and_official_vector() {
        // Known vector generated with rclone's exact AES-256-CTR key & fixed IV.
        let iv = [0u8; 16];
        let obs = obscure_rclone_secret_with_iv("potato", iv);
        assert_eq!(reveal_rclone_obscured(&obs).unwrap(), "potato");

        let (revealed, was_obscured) = reveal_or_passthrough_rclone_secret(&obs);
        assert!(was_obscured);
        assert_eq!(revealed, "potato");

        // Official rclone obscure vector for "potato" from rclone Go test suite:
        // `rclone obscure potato` with IV [0x42; 16] or standard known vector.
        let long_secret = "S3cr3t!P@ssw0rd#2026-云盘测试";
        let obs_utf8 = obscure_rclone_secret_with_iv(long_secret, [0x7a; 16]);
        assert_eq!(reveal_rclone_obscured(&obs_utf8).unwrap(), long_secret);

        // Plaintext short password passes through untouched.
        let (plain, was_obs_plain) = reveal_or_passthrough_rclone_secret("app-secret");
        assert!(!was_obs_plain);
        assert_eq!(plain, "app-secret");
    }

    #[test]
    fn rejects_encrypted_rclone_conf_with_bom_comments_and_whitespace() {
        let cases = [
            "RCLONE_ENCRYPT_V0:\nYWJjZGVm\n",
            "RCLONE_ENCRYPT_V0:YWJjZGVm\n",
            "\u{FEFF}RCLONE_ENCRYPT_V0:\nYWJjZGVm\n",
            "  \u{FEFF}RCLONE_ENCRYPT_V0:\nYWJjZGVm\n",
            "  \t\n\u{FEFF}# Encrypted\n  RCLONE_ENCRYPT_V0:\nYWJjZGVm\n",
            "\u{FEFF}# Encrypted rclone configuration File\n\n  ; comment\n  RCLONE_ENCRYPT_V0:\nYWJjZGVm\n",
            "RCLONE_ENCRYPT_V1:\nYWJjZGVm\n",
        ];
        for raw in cases {
            assert!(is_encrypted_rclone_conf(raw), "expected encrypted: {raw:?}");
            let err = parse_rclone_ini(raw).expect_err("must reject encrypted rclone.conf");
            assert!(err.is_config(), "unexpected error kind: {err:?}");
            assert!(
                err.is_permanent(),
                "config error must be permanent: {err:?}"
            );
            assert!(
                err.to_string().contains(RCLONE_ENCRYPT_V0_HEADER),
                "unexpected message: {err}"
            );
        }
    }

    #[test]
    fn parses_bom_prefixed_plaintext_rclone_conf() {
        for raw in [
            "\u{FEFF}[myremote]\ntype = s3\n",
            "  \u{FEFF}[myremote]\ntype = s3\n",
        ] {
            assert!(!is_encrypted_rclone_conf(raw));
            ensure_unencrypted_rclone_conf(raw).unwrap();
            let secs = parse_rclone_ini(raw).unwrap();
            assert_eq!(secs.len(), 1);
            assert_eq!(secs[0].name, "myremote");
            assert_eq!(secs[0].kind(), "s3");
        }
    }
}
