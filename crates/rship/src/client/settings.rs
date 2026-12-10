//! Fallbacks from the client's config for options a [`super::TransferBuilder`] or
//! [`super::BisyncBuilder`] leaves unset: the selected `[profiles.<name>]` layered over
//! `[defaults]`.
//!
//! Precedence for every option: an explicit builder call, then the profile, then
//! `[defaults]`, then the built-in default. A builder tracks which options were called, not
//! which differ from the built-in default, so an explicit call that sets the built-in value
//! still wins over the config.

use rship_core::Result;
use rship_core::filter::{FilterOptions, FilterSet};

use crate::config::{AppConfig, TransferOptions, TransferProfile, parse_setting};

/// The config settings one builder falls back to.
pub(super) struct ConfigDefaults {
    /// `[defaults]` with the selected profile over it; `None` when the builder ignores the
    /// config.
    layered: Option<TransferProfile>,
}

impl ConfigDefaults {
    /// `[defaults]` of `cfg` with `profile` layered over it, or no settings at all when
    /// `enabled` is false. An unknown profile name is a config error.
    pub(super) fn load(cfg: &AppConfig, profile: Option<&str>, enabled: bool) -> Result<Self> {
        let layered = if enabled {
            Some(cfg.resolve_profile(profile)?)
        } else {
            None
        };
        Ok(Self { layered })
    }

    fn options(&self) -> Option<&TransferOptions> {
        self.layered.as_deref()
    }

    /// The configured `transfers`.
    pub(super) fn transfers(&self) -> Option<usize> {
        self.layered.as_ref()?.transfers
    }

    /// The configured `part_concurrency`.
    pub(super) fn part_concurrency(&self) -> Option<usize> {
        self.layered.as_ref()?.part_concurrency
    }

    /// A configured non-string setting, such as `checksum` or `retries`.
    pub(super) fn value<T>(&self, get: impl FnOnce(&TransferOptions) -> Option<T>) -> Option<T> {
        self.options().and_then(get)
    }

    /// The string setting `key`, read by `get` and parsed with `parse`: `None` when it is
    /// not configured, an error naming `key` when its value is invalid.
    pub(super) fn parsed<T>(
        &self,
        key: &str,
        get: impl FnOnce(&TransferOptions) -> Option<&str>,
        parse: impl FnOnce(&str) -> Result<T>,
    ) -> Result<Option<T>> {
        match self.options().and_then(get) {
            Some(raw) => parse_setting(key, raw, parse).map(Some),
            None => Ok(None),
        }
    }
}

/// The value of an option: `explicit` when the builder set it, else `config()`.
///
/// `config` runs only when needed, so an invalid config value for an option the builder
/// sets is never parsed.
pub(super) fn explicit_or<T>(
    explicit: Option<T>,
    config: impl FnOnce() -> Result<Option<T>>,
) -> Result<Option<T>> {
    match explicit {
        Some(value) => Ok(Some(value)),
        None => config(),
    }
}

/// The filter a builder was given.
#[derive(Default)]
pub(super) struct FilterChoice {
    /// Patterns added with `include` / `exclude`, or the whole filter once
    /// [`Self::replace`] was called.
    options: FilterOptions,
    replaced: bool,
    compiled: Option<FilterSet>,
}

impl FilterChoice {
    /// Add an include pattern to the configured ones.
    pub(super) fn include(&mut self, pattern: String) {
        self.options.includes.push(pattern);
    }

    /// Add an exclude pattern to the configured ones.
    pub(super) fn exclude(&mut self, pattern: String) {
        self.options.excludes.push(pattern);
    }

    /// Use `opts` as the whole filter, instead of the configured filter settings.
    pub(super) fn replace(&mut self, opts: FilterOptions) {
        self.options = opts;
        self.replaced = true;
        self.compiled = None;
    }

    /// Use the compiled `filter`, ignoring every other filter option.
    pub(super) fn compiled(&mut self, filter: FilterSet) {
        self.compiled = Some(filter);
    }

    /// The filter to run with: the compiled one, the replacement options, or the configured
    /// filter settings (`include`, `exclude`, `exclude_from`, `filter_from` and the size and
    /// age bounds) with the added patterns appended.
    pub(super) fn resolve(self, config: &ConfigDefaults) -> Result<FilterSet> {
        if let Some(filter) = self.compiled {
            return Ok(filter);
        }
        if self.replaced {
            return FilterSet::from_options(&self.options);
        }
        let mut opts = match config.options() {
            Some(configured) => configured.filter_options()?,
            None => FilterOptions::default(),
        };
        for pattern in self.options.includes {
            if !opts.includes.contains(&pattern) {
                opts.includes.push(pattern);
            }
        }
        for pattern in self.options.excludes {
            if !opts.excludes.contains(&pattern) {
                opts.excludes.push(pattern);
            }
        }
        FilterSet::from_options(&opts)
    }
}
