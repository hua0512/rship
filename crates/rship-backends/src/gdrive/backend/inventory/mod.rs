//! Google Drive incremental `changes.list` inventory sync, L1 point-op validation,
//! leased Shadow Generation bootstrap, and generation-pinned ID-graph streaming.

mod bootstrap;
mod catch_up;
mod coverage;
mod stream;

pub(super) use coverage::FeedCoverage;

use rship_core::Result;
use rship_core::path::RelPath;
use rship_core::state::{DeltaChangeBatch, DeltaNodeRecord, DeltaScope, MetadataCacheMode};
use rship_core::types::{Entry, EntryKind, NodeId};
use unicode_normalization::UnicodeNormalization;

use crate::common::delta::{
    DeltaCatchUpOutcome, PointOpCatchUpStatus, PointOpValidationConfig, ensure_l1_point_op_ready,
};
pub(super) use crate::common::delta::{
    DeltaCatchUpPolicy as CatchUpPolicy, DeltaNeedsLiveReason as NeedsLiveReason,
    MAX_POINT_OP_CHANGE_PAGES,
};
use crate::gdrive::changes::{ChangesSyncReport, encode_shortcut_ref};
use crate::gdrive::query::{
    FOLDER_MIME, SHORTCUT_MIME, is_exportable_workspace_doc, parse_rfc3339_nanos,
};

use super::{DriveFile, GdriveBackend};

pub(super) type CatchUpOutcome = DeltaCatchUpOutcome<ChangesSyncReport>;

const INVENTORY_FLUSH_BATCH: usize = 2_000;
const MAX_ANCESTRY_CACHE_ENTRIES: usize = 16_384;
const MAX_CRAWL_CONCURRENCY: usize = 8;

impl GdriveBackend {
    /// Record an observed or committed L1 `validated_at` timestamp (Unix seconds) so L0
    /// fast-path lookups know whether `l1_validation_ttl` has expired without hitting SQLite
    /// on every point operation.
    pub(super) fn note_l1_validated_at(&self, validated_at: Option<i64>) {
        self.inner.l1_validation.note_validated_at(validated_at);
    }

    /// Returns `true` when this backend instance previously observed an active L1 snapshot
    /// whose `l1_validation_ttl` has now expired (meaning point ops should run one bounded
    /// `ensure_l1_ready_for_point_op` refresh before trusting L0).
    pub(super) fn is_observed_l1_ttl_expired(&self) -> bool {
        self.inner.l1_validation.is_observed_ttl_expired(
            self.inner.cfg.effective_metadata_cache(),
            self.inner.cfg.l1_validation_ttl,
            self.inner.clock.as_ref(),
        )
    }

    /// Pure helper evaluating whether an `overflowed_at` timestamp is still inside
    /// `overflow_cooldown_secs` (avoids an extra `get_overflowed_at` actor IPC when
    /// `ValidationState` has already been fetched).
    pub(super) fn is_overflowed_at_in_cooldown(
        &self,
        overflowed_at: Option<i64>,
        now_secs: i64,
    ) -> bool {
        let Some(overflowed_at) = overflowed_at else {
            return false;
        };
        let cooldown = self.inner.cfg.overflow_cooldown_secs.max(0);
        now_secs >= overflowed_at && now_secs.saturating_sub(overflowed_at) < cooldown
    }

    /// Returns `true` when this scope previously overflowed `max_inventory_nodes`
    /// and is still inside its `overflow_cooldown_secs` window.
    pub(super) async fn is_in_overflow_cooldown(&self, scope: &DeltaScope) -> bool {
        let Ok(Some(overflowed_at)) = self.inner.inventory.get_overflowed_at(scope).await else {
            return false;
        };
        self.is_overflowed_at_in_cooldown(Some(overflowed_at), self.inner.clock.now_unix_secs())
    }

    /// Determine whether the persisted L1 SQLite inventory is fresh enough for a point
    /// operation (`stat`, `mkdir`, `delete`, single-file upload/read) to trust cached
    /// directory/shortcut records, delegating the 7-step state machine to
    /// [`crate::common::delta::ensure_l1_point_op_ready`].
    pub(super) async fn ensure_l1_ready_for_point_op(&self, scope: &DeltaScope) -> Result<bool> {
        if !self.inventory_usable().await? {
            return Ok(false);
        }
        let cfg = PointOpValidationConfig {
            mode: self.inner.cfg.effective_metadata_cache(),
            l1_validation_ttl: self.inner.cfg.l1_validation_ttl,
            overflow_cooldown_secs: self.inner.cfg.overflow_cooldown_secs,
        };
        ensure_l1_point_op_ready(
            cfg,
            scope,
            self.inner.inventory.as_ref(),
            self.inner.scope_locker.as_ref(),
            &self.inner.sync_lock,
            &self.inner.l1_validation,
            self.inner.clock.as_ref(),
            |policy, local_guard, cross_guard| async move {
                match self
                    .catch_up_with_locks(policy, local_guard, cross_guard)
                    .await?
                {
                    CatchUpOutcome::Fresh(report)
                        if !report.incomplete_search
                            && !report.overflowed
                            && !report.bootstrap_busy =>
                    {
                        Ok(PointOpCatchUpStatus::Fresh)
                    }
                    CatchUpOutcome::Fresh(_) => Ok(PointOpCatchUpStatus::Fallback(
                        "Drive changes.list returned incompleteSearch=true".to_string(),
                    )),
                    CatchUpOutcome::NeedsLive(reason) => Ok(PointOpCatchUpStatus::Fallback(
                        format!("needs live ({reason:?})"),
                    )),
                    CatchUpOutcome::Rebuilt(_) => Ok(PointOpCatchUpStatus::Fallback(
                        "unexpected rebuild on point op".to_string(),
                    )),
                }
            },
        )
        .await
    }

    /// Whether an item from a folder listing belongs in the inventory: not trashed (unless
    /// listing the trash), not an export-only Workspace doc, and not a shortcut to one.
    /// Records the target of every shortcut it admits.
    fn admit_listed_item(&self, f: &DriveFile) -> bool {
        if (!self.inner.cfg.trashed_only && f.trashed) || is_exportable_workspace_doc(&f.mime_type)
        {
            return false;
        }
        if f.mime_type == SHORTCUT_MIME {
            let Some(sd) = &f.shortcut_details else {
                return false;
            };
            if sd.target_mime_type != FOLDER_MIME
                && is_exportable_workspace_doc(&sd.target_mime_type)
            {
                return false;
            }
            self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
        }
        true
    }

    pub(super) fn drive_file_to_node(
        &self,
        f: &DriveFile,
        fallback_parent: Option<&str>,
    ) -> DeltaNodeRecord {
        let mtime_ns = f
            .modified_time
            .as_deref()
            .map(parse_rfc3339_nanos)
            .unwrap_or(0);
        let nfc_name: String = f.name.nfc().collect();
        let (kind, size, md5) = if f.mime_type == SHORTCUT_MIME {
            let encoded = f
                .shortcut_details
                .as_ref()
                .map(|sd| encode_shortcut_ref(&sd.target_mime_type, &sd.target_id));
            (EntryKind::Symlink, 0, encoded)
        } else if f.mime_type == FOLDER_MIME {
            (EntryKind::Directory, 0, f.md5_checksum.clone())
        } else {
            (
                EntryKind::File,
                f.size.unwrap_or_default(),
                f.md5_checksum.clone(),
            )
        };
        DeltaNodeRecord {
            file_id: f.id.clone(),
            parent_id: self.normalize_parent_id(f.parents.first().cloned(), fallback_parent),
            raw_name: f.name.clone(),
            nfc_name,
            kind,
            size,
            mtime_ns,
            md5,
            trashed: f.trashed,
            generation: 1,
            updated_at: self.inner.clock.now_unix_secs(),
        }
    }

    pub(super) fn drive_file_to_entry(
        &self,
        f: &DriveFile,
        raw_path: impl AsRef<str>,
        nfc_path: RelPath,
    ) -> Entry {
        let is_dir = f.mime_type == FOLDER_MIME
            || (f.mime_type == SHORTCUT_MIME
                && f.shortcut_details
                    .as_ref()
                    .is_some_and(|sd| sd.target_mime_type == FOLDER_MIME));
        let kind = if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let mtime_ns = f
            .modified_time
            .as_deref()
            .map(parse_rfc3339_nanos)
            .unwrap_or(0);
        let checksum = if is_dir { None } else { f.best_checksum() };
        Entry {
            node_id: Some(NodeId(f.id.clone())),
            parent_id: f.parents.first().cloned().map(NodeId),
            raw_path: rship_core::types::raw_path_override(&nfc_path, raw_path.as_ref()),
            nfc_path,
            kind,
            size: if is_dir {
                0
            } else {
                f.size.unwrap_or_default()
            },
            mtime_ns,
            ctime_ns: None,
            etag: if is_dir { None } else { f.md5_checksum.clone() },
            checksum,
        }
    }

    /// Persist a single Drive file/folder/shortcut metadata record into the local `inventory`
    /// cache when a delta-tracked inventory (`change_token`) is active for this scope.
    pub(super) async fn cache_node(&self, f: &DriveFile, fallback_parent: Option<&str>) {
        if (!self.inner.cfg.trashed_only && f.trashed) || is_exportable_workspace_doc(&f.mime_type)
        {
            return;
        }
        if f.mime_type != FOLDER_MIME
            && f.mime_type != SHORTCUT_MIME
            && f.mime_type != "rship/export"
        {
            self.record_regular_file(&f.id);
        }
        if !self.inner.cfg.effective_use_changes_feed() {
            return;
        }
        if f.mime_type == SHORTCUT_MIME
            && f.shortcut_details.as_ref().is_none_or(|sd| {
                sd.target_mime_type != FOLDER_MIME
                    && is_exportable_workspace_doc(&sd.target_mime_type)
            })
        {
            return;
        }
        let scope = self.scope();
        // Single `get_validation_state` IPC checks both overflow cooldown and active change token
        // (never write orphan nodes into persistent SQLite before a delta `change_token` exists).
        let Ok(Some(vs)) = self.inner.inventory.get_validation_state(&scope).await else {
            return;
        };
        let now_secs = self.inner.clock.now_unix_secs();
        if self.inner.cfg.effective_metadata_cache() == MetadataCacheMode::Auto
            && self.is_overflowed_at_in_cooldown(vs.overflowed_at, now_secs)
        {
            return;
        }
        if vs.token.is_none() || vs.active_generation.is_none() {
            return;
        }
        if fallback_parent.is_none()
            && !self.inner.cfg.shared_with_me
            && self.inner.cfg.effective_root_id() == "root"
            && self.inner.actual_root_id.get().is_none()
            && f.parents.first().is_some_and(|p| p != "root")
        {
            let _ = self.ensure_actual_root_id().await;
        }
        let rec = self.drive_file_to_node(f, fallback_parent);
        let _ = self
            .inner
            .inventory
            .apply_change_batch(
                &scope,
                DeltaChangeBatch {
                    expected_token: None,
                    upserts: vec![rec],
                    remove_file_ids: vec![],
                    evict_subtree_root_ids: vec![],
                    new_start_page_token: None,
                    validated_at: None,
                    updated_at: now_secs,
                },
            )
            .await;
    }
}
