//! Which Drive change log covers the configured root, and whether the cached inventory
//! may be used at all.
//!
//! The user change log with `restrictToMyDrive=true` only reports changes inside the My
//! Drive hierarchy: it "omits changes to files such as those in the Application Data
//! folder or shared files which have not been added to My Drive". Items in a shared
//! drive are only reliably reported by that drive's own log (`driveId`). A root that
//! neither log covers (a folder shared with the user that lives in someone else's
//! drive) would be bootstrapped once and then served from a snapshot that never sees a
//! change, so for such roots the inventory is not used at all.

use http::Method;
use rship_core::{Error, ErrorKind, Result};
use serde::Deserialize;
use std::collections::HashSet;
use tracing::warn;

use super::super::{GdriveBackend, MAX_ANCESTOR_HOPS};

/// Change log that covers the configured root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::gdrive::backend) enum FeedCoverage {
    /// The root is My Drive or inside it: user log with `restrictToMyDrive=true`.
    MyDrive,
    /// The root is a shared drive or inside one: that drive's log (`driveId`).
    SharedDrive(String),
    /// The hidden `appDataFolder` space (`spaces=appDataFolder`).
    AppData,
    /// The virtual `shared_with_me` root: user log including all drives.
    SharedWithMe,
    /// No change log reliably covers the root; listings and point operations never use
    /// the cached inventory.
    Uncovered(String),
}

const LOCATION_FIELDS: &str = "id,mimeType,parents,driveId";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ItemLocation {
    #[serde(default)]
    id: String,
    #[serde(default)]
    parents: Vec<String>,
    #[serde(default)]
    drive_id: Option<String>,
}

impl GdriveBackend {
    /// Change log covering the configured root, determined once per backend instance
    /// (`files.get` on the root and, for a custom root folder outside a shared drive, on
    /// its ancestors up to My Drive).
    pub(in crate::gdrive::backend) async fn feed_coverage(&self) -> Result<&FeedCoverage> {
        self.inner
            .feed_coverage
            .get_or_try_init(|| async {
                let coverage = self.determine_feed_coverage().await?;
                if let FeedCoverage::Uncovered(reason) = &coverage {
                    self.discard_uncovered_inventory(reason).await;
                }
                Ok(coverage)
            })
            .await
    }

    /// `true` when the persistent change-feed inventory may serve listings and point
    /// operations: the metadata cache mode uses it and a change log covers the root.
    pub(in crate::gdrive::backend) async fn inventory_usable(&self) -> Result<bool> {
        if !self.inner.cfg.effective_use_changes_feed() {
            return Ok(false);
        }
        Ok(!matches!(
            self.feed_coverage().await?,
            FeedCoverage::Uncovered(_)
        ))
    }

    async fn determine_feed_coverage(&self) -> Result<FeedCoverage> {
        let cfg = &self.inner.cfg;
        if cfg.is_app_data_folder() {
            return Ok(FeedCoverage::AppData);
        }
        if cfg.shared_with_me {
            return Ok(FeedCoverage::SharedWithMe);
        }
        let root_id = cfg.effective_root_id().to_string();
        if root_id == "root" && cfg.shared_drive_id.is_none() {
            return Ok(FeedCoverage::MyDrive);
        }
        let Some(root) = self.item_location(&root_id).await? else {
            return Ok(FeedCoverage::Uncovered(format!(
                "root folder `{root_id}` was not found"
            )));
        };
        if let Some(drive_id) = root.drive_id.filter(|d| !d.is_empty()) {
            if let Some(cfg_drive) = &cfg.shared_drive_id
                && cfg_drive != &drive_id
            {
                return Ok(FeedCoverage::Uncovered(format!(
                    "root folder `{root_id}` is in shared drive `{drive_id}`, not in the configured shared drive `{cfg_drive}`"
                )));
            }
            return Ok(FeedCoverage::SharedDrive(drive_id));
        }
        if let Some(cfg_drive) = &cfg.shared_drive_id {
            return Ok(FeedCoverage::Uncovered(format!(
                "root folder `{root_id}` is not in the configured shared drive `{cfg_drive}`"
            )));
        }

        // A custom root folder outside shared drives: covered by the restricted user
        // log only if its ancestry reaches the My Drive root.
        let my_drive_root = match self.item_location("root").await? {
            Some(r) if !r.id.is_empty() => r.id,
            _ => "root".to_string(),
        };
        let not_in_my_drive = || {
            FeedCoverage::Uncovered(format!(
                "root folder `{root_id}` is not in My Drive (for example a folder shared with you that was not moved into your drive)"
            ))
        };
        let mut cursor = root.parents.into_iter().next();
        let mut seen: HashSet<String> = HashSet::new();
        for _ in 0..MAX_ANCESTOR_HOPS {
            let Some(parent) = cursor else {
                return Ok(not_in_my_drive());
            };
            if parent == my_drive_root || parent == "root" {
                return Ok(FeedCoverage::MyDrive);
            }
            if !seen.insert(parent.clone()) {
                return Ok(not_in_my_drive());
            }
            match self.item_location(&parent).await {
                Ok(Some(p)) if p.drive_id.as_deref().is_none_or(str::is_empty) => {
                    cursor = p.parents.into_iter().next();
                }
                Ok(_) => return Ok(not_in_my_drive()),
                Err(e) if e.kind == ErrorKind::PermissionDenied => {
                    return Ok(not_in_my_drive());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(not_in_my_drive())
    }

    /// `files.get` with location fields, `None` on 404.
    async fn item_location(&self, file_id: &str) -> Result<Option<ItemLocation>> {
        let url = self.api_url(
            &["files", file_id],
            &[("fields", LOCATION_FIELDS), ("supportsAllDrives", "true")],
        )?;
        let (status, _, body) = self
            .control_request("files.get(location)", Method::GET, url, None, false, true)
            .await?;
        if status == http::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        serde_json::from_slice(&body)
            .map(Some)
            .map_err(|e| Error::protocol(format!("decode files.get(location) JSON: {e}")))
    }

    /// Drop a cached inventory left for a root no change log covers (built by an
    /// earlier version), so no point operation trusts it either.
    async fn discard_uncovered_inventory(&self, reason: &str) {
        if !self.inner.cfg.effective_use_changes_feed() {
            return;
        }
        let scope = self.scope();
        warn!(
            remote = %scope.remote_name,
            reason,
            "Google Drive change log does not cover this remote's root; listing it live instead of from the cached inventory"
        );
        if let Ok(Some(_)) = self.inner.inventory.get_change_token(&scope).await
            && let Err(e) = self.inner.inventory.clear_inventory(&scope).await
        {
            warn!(
                remote = %scope.remote_name,
                error = %e,
                "failed to clear the stale Google Drive inventory of an uncovered root"
            );
        }
    }

    /// Error for change-feed operations on a root no change log covers.
    pub(in crate::gdrive::backend) fn uncovered_feed_error(reason: &str) -> Error {
        Error::unsupported(format!(
            "the Google Drive change feed cannot track this remote's root: {reason}"
        ))
    }
}
