//! Transfer settings a backend can't use: which values they are and what replaces them.
//!
//! The same rules serve three callers. The `rclone.conf` import saves the replacement and
//! warns, a saved remote is corrected in memory when it is opened, and `rship auth` refuses
//! the value.

use std::fmt;

use super::RemoteConfig;

#[cfg(any(
    feature = "s3",
    feature = "gdrive",
    feature = "dropbox",
    feature = "azureblob"
))]
const KIB: u64 = 1024;
#[cfg(any(
    feature = "s3",
    feature = "gdrive",
    feature = "dropbox",
    feature = "azureblob"
))]
const MIB: u64 = 1024 * KIB;

/// One setting changed by [`RemoteConfig::fit_to_backend_limits`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdjustedSetting {
    /// Configuration key, e.g. `chunk_size`.
    pub key: &'static str,
    /// The value the backend can't use, formatted for display.
    pub given: String,
    /// What replaces it, formatted for display (`the default` when the setting is unset).
    pub used: String,
    /// The values the backend accepts, e.g. `must be between 1 and 1000`.
    pub rule: String,
}

impl fmt::Display for AdjustedSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "`{}` {}, not {}; using {}",
            self.key, self.rule, self.given, self.used
        )
    }
}

/// Whole MiB or KiB when exact, else bytes.
#[cfg(any(
    feature = "s3",
    feature = "gdrive",
    feature = "dropbox",
    feature = "azureblob"
))]
fn size(bytes: u64) -> String {
    match bytes {
        0 => "0".to_string(),
        b if b.is_multiple_of(MIB) => format!("{} MiB", b / MIB),
        b if b.is_multiple_of(KIB) => format!("{} KiB", b / KIB),
        b => format!("{b} bytes"),
    }
}

/// Replace `setting` by `fit(value)`, where `None` means the default, recording a change.
#[cfg(any(
    feature = "s3",
    feature = "gdrive",
    feature = "dropbox",
    feature = "azureblob"
))]
fn adjust<T: PartialEq + Clone>(
    changes: &mut Vec<AdjustedSetting>,
    key: &'static str,
    setting: &mut Option<T>,
    show: impl Fn(&T) -> String,
    rule: impl Into<String>,
    fit: impl FnOnce(&T) -> Option<T>,
) {
    let Some(given) = setting.as_ref() else {
        return;
    };
    let used = fit(given);
    if used.as_ref() == Some(given) {
        return;
    }
    changes.push(AdjustedSetting {
        key,
        given: show(given),
        used: used.as_ref().map_or("the default".to_string(), &show),
        rule: rule.into(),
    });
    *setting = used;
}

/// Adjust a chunk size to a multiple of `align` between `align` and `max`; 0 means the
/// default.
#[cfg(any(feature = "gdrive", feature = "dropbox"))]
fn adjust_aligned_chunk(
    changes: &mut Vec<AdjustedSetting>,
    setting: &mut Option<u64>,
    align: u64,
    max: Option<u64>,
) {
    let rule = match max {
        Some(max) => format!("must be a multiple of {} up to {}", size(align), size(max)),
        None => format!("must be a multiple of {}", size(align)),
    };
    adjust(
        changes,
        "chunk_size",
        setting,
        |&v| size(v),
        rule,
        |&v| {
            (v > 0).then(|| {
                let v = v.min(max.unwrap_or(u64::MAX));
                (v / align * align).max(align)
            })
        },
    );
}

impl RemoteConfig {
    /// Replace every transfer setting this remote's backend can't use by the nearest value
    /// it can, or by the default when there is none, and return what changed.
    ///
    /// Settings of providers that are not compiled in are left alone.
    pub fn fit_to_backend_limits(&mut self) -> Vec<AdjustedSetting> {
        #[allow(unused_mut)]
        let mut changes = Vec::new();
        match self {
            #[cfg(feature = "s3")]
            Self::S3(cfg) => fit_s3(cfg, &mut changes),
            #[cfg(feature = "gdrive")]
            Self::Gdrive(cfg) => adjust_aligned_chunk(
                &mut changes,
                &mut cfg.chunk_size,
                rship_backends::gdrive::config::GDRIVE_CHUNK_ALIGN_BYTES,
                None,
            ),
            #[cfg(feature = "dropbox")]
            Self::Dropbox(cfg) => fit_dropbox(cfg, &mut changes),
            #[cfg(feature = "azureblob")]
            Self::Azureblob(cfg) => fit_azureblob(cfg, &mut changes),
            _ => {}
        }
        changes
    }
}

#[cfg(feature = "s3")]
fn fit_s3(cfg: &mut super::S3RemoteConfig, changes: &mut Vec<AdjustedSetting>) {
    // An unknown provider fails when the remote is opened.
    let max_part = rship_backends::s3::S3Provider::parse(&cfg.provider)
        .unwrap_or_default()
        .profile()
        .max_part_bytes;
    let at_most = |max| format!("must be at most {}", size(max));
    adjust(
        changes,
        "chunk_size",
        &mut cfg.chunk_size,
        |&v| size(v),
        format!("must be more than 0 and at most {}", size(max_part)),
        |&v| (v > 0).then_some(v.min(max_part)),
    );
    for (key, setting) in [
        ("upload_cutoff", &mut cfg.upload_cutoff),
        ("copy_cutoff", &mut cfg.copy_cutoff),
    ] {
        adjust(
            changes,
            key,
            setting,
            |&v| size(v),
            at_most(max_part),
            |&v| Some(v.min(max_part)),
        );
    }
    adjust(
        changes,
        "list_version",
        &mut cfg.list_version,
        u8::to_string,
        "must be 1 or 2",
        |v| matches!(v, 1 | 2).then_some(*v),
    );
    adjust(
        changes,
        "list_chunk",
        &mut cfg.list_chunk,
        u32::to_string,
        "must be between 1 and 1000",
        |&v| (v > 0).then_some(v.min(1000)),
    );
}

#[cfg(feature = "dropbox")]
fn fit_dropbox(cfg: &mut super::DropboxRemoteConfig, changes: &mut Vec<AdjustedSetting>) {
    use rship_backends::dropbox::config::{DROPBOX_CHUNK_ALIGN_BYTES, MAX_DROPBOX_CHUNK_BYTES};

    adjust_aligned_chunk(
        changes,
        &mut cfg.chunk_size,
        DROPBOX_CHUNK_ALIGN_BYTES,
        Some(MAX_DROPBOX_CHUNK_BYTES),
    );
    adjust(
        changes,
        "batch_mode",
        &mut cfg.batch_mode,
        |v| format!("`{v}`"),
        "must be off, sync or async",
        |v| matches!(v.as_str(), "off" | "sync" | "async").then(|| v.clone()),
    );
    adjust(
        changes,
        "batch_size",
        &mut cfg.batch_size,
        usize::to_string,
        "must be at most 1000",
        |&v| Some(v.min(1000)),
    );
    adjust(
        changes,
        "batch_timeout_ms",
        &mut cfg.batch_timeout_ms,
        u64::to_string,
        "must be at most 60000",
        |&v| Some(v.min(60_000)),
    );
}

#[cfg(feature = "azureblob")]
fn fit_azureblob(cfg: &mut super::AzureblobRemoteConfig, changes: &mut Vec<AdjustedSetting>) {
    use rship_backends::azureblob::config::{AZURE_MAX_BLOCK_BYTES, AZURE_MIN_BLOCK_BYTES};

    adjust(
        changes,
        "chunk_size",
        &mut cfg.chunk_size,
        |&v| size(v),
        format!(
            "must be between {} and {}",
            size(AZURE_MIN_BLOCK_BYTES),
            size(AZURE_MAX_BLOCK_BYTES)
        ),
        |&v| (v > 0).then(|| v.clamp(AZURE_MIN_BLOCK_BYTES, AZURE_MAX_BLOCK_BYTES)),
    );
    adjust(
        changes,
        "copy_concurrency",
        &mut cfg.copy_concurrency,
        usize::to_string,
        "must be between 1 and 32",
        |&v| (v > 0).then_some(v.min(32)),
    );
}
