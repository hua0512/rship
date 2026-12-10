//! Parsers for the string-valued transfer settings of `[defaults]`, `[profiles.<name>]` and
//! the matching CLI flags, shared by `rship-cli` and the SDK builders so a value means the
//! same thing wherever it is written.
//!
//! Fsync modes, bandwidth limits and durations are parsed by `rship-core`
//! ([`FsyncMode`](rship_core::types::FsyncMode)'s `FromStr`,
//! [`BandwidthSchedule::parse`](rship_core::bandwidth::BandwidthSchedule::parse) and
//! [`parse_duration_nanos`](rship_core::filter::parse_duration_nanos)).

use rship_core::bisync::ConflictStrategy;
use rship_core::engine::DeleteMode;
use rship_core::state::BaselineMode;
use rship_core::{Error, Result};

/// Parse a byte size: a whole number with an optional binary unit (`512`, `256K`, `16MiB`,
/// `2G`, `1T`; `K`/`KB`/`KiB` all mean 1024 bytes, case-insensitive).
pub fn parse_byte_size(input: &str) -> Result<u64> {
    let s = input.trim();
    if s.is_empty() {
        return Err(Error::config("empty byte size"));
    }
    let split_idx = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let num_str = &s[..split_idx];
    let unit = s[split_idx..].trim().to_ascii_lowercase();
    let num: u64 = num_str
        .parse()
        .map_err(|_| Error::config(format!("invalid byte size `{input}`")))?;
    let mult: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        "t" | "tb" | "tib" => 1024 * 1024 * 1024 * 1024,
        _ => {
            return Err(Error::config(format!(
                "unknown size unit `{unit}` in `{input}`"
            )));
        }
    };
    num.checked_mul(mult)
        .ok_or_else(|| Error::config(format!("byte size `{input}` overflows u64")))
}

/// Parse a deletion cap (`max_delete`, `--max-delete`): an integer count of deletions
/// (`100`), a percentage of the observed files (`50%`, `12.5%`), or `off` / `unlimited` to
/// disable any cap. Returns `(count, percent)`, at most one of them set.
pub fn parse_max_delete(input: &str) -> Result<(Option<u64>, Option<f64>)> {
    let s = input.trim();
    if s.is_empty() {
        return Err(Error::config("--max-delete cannot be empty"));
    }
    if s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("unlimited") {
        return Ok((None, None));
    }
    if let Some(pct_str) = s.strip_suffix('%') {
        let pct: f64 = pct_str.trim().parse().map_err(|_| {
            Error::config(format!(
                "invalid --max-delete percentage `{input}` (expected e.g. `50%`)"
            ))
        })?;
        if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
            return Err(Error::config(format!(
                "invalid --max-delete percentage `{input}` (must be between 0% and 100%)"
            )));
        }
        Ok((None, Some(pct)))
    } else {
        let count: u64 = s.parse().map_err(|_| {
            Error::config(format!(
                "invalid --max-delete `{input}` (expected integer count like `100`, percentage like `50%`, or `off`)"
            ))
        })?;
        Ok((Some(count), None))
    }
}

/// Parse when `sync` deletes extraneous destination files (`delete_mode`,
/// `--delete-mode`): `after`, `during` or `before`.
pub fn parse_delete_mode(raw: &str) -> Result<DeleteMode> {
    DeleteMode::parse(raw).ok_or_else(|| {
        Error::config(format!(
            "invalid --delete-mode `{raw}` (expected: after, during, before)"
        ))
    })
}

/// Parse when verified transfers record baselines (`baseline`, `--baseline`): `auto`,
/// `all` or `none`.
pub fn parse_baseline_mode(raw: &str) -> Result<BaselineMode> {
    BaselineMode::parse(raw).ok_or_else(|| {
        Error::config(format!(
            "invalid --baseline `{raw}` (expected: auto, all, none)"
        ))
    })
}

/// Parse how `bisync` resolves concurrent edits (`conflict_strategy`,
/// `--conflict-strategy`): `keep-both`, `abort`, `prefer-a` or `prefer-b`.
pub fn parse_conflict_strategy(raw: &str) -> Result<ConflictStrategy> {
    ConflictStrategy::parse(raw).ok_or_else(|| {
        Error::config(format!(
            "invalid --conflict-strategy `{raw}` (expected: keep-both, abort, prefer-a, prefer-b)"
        ))
    })
}

/// Parse the value `raw` of config setting `key` (from `[defaults]` or a profile) with
/// `parse`. An invalid value is an [`ErrorKind::Config`](rship_core::ErrorKind::Config)
/// error that names the setting.
pub(crate) fn parse_setting<T>(
    key: &str,
    raw: &str,
    parse: impl FnOnce(&str) -> Result<T>,
) -> Result<T> {
    parse(raw).map_err(|e| Error::config(format!("config setting `{key}`: {}", e.message)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_human_byte_sizes() {
        assert_eq!(parse_byte_size("256K").unwrap(), 256 * 1024);
        assert_eq!(parse_byte_size("128M").unwrap(), 128 * 1024 * 1024);
        assert_eq!(parse_byte_size("16MiB").unwrap(), 16 * 1024 * 1024);
        assert_eq!(parse_byte_size("2G").unwrap(), 2 * 1024 * 1024 * 1024);
        assert!(parse_byte_size("12X").is_err());
    }

    #[test]
    fn parses_max_delete_count_and_percent() {
        assert_eq!(parse_max_delete("100").unwrap(), (Some(100), None));
        assert_eq!(parse_max_delete("0").unwrap(), (Some(0), None));
        assert_eq!(parse_max_delete("50%").unwrap(), (None, Some(50.0)));
        assert_eq!(parse_max_delete("12.5%").unwrap(), (None, Some(12.5)));
        assert_eq!(parse_max_delete("off").unwrap(), (None, None));
        assert_eq!(parse_max_delete("unlimited").unwrap(), (None, None));
        assert!(parse_max_delete("").is_err());
        assert!(parse_max_delete("-5%").is_err());
        assert!(parse_max_delete("101%").is_err());
        assert!(parse_max_delete("abc").is_err());
    }
}
