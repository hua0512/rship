//! Full leased Shadow Generation bootstrap and moved-in subtree crawling for Google Drive.

use rship_core::state::{
    BOOTSTRAP_HEARTBEAT_INTERVAL_SECS, BootstrapBegin, DeltaCommitOutcome, DeltaNodeRecord,
    DeltaScope, MetadataCacheMode,
};
use rship_core::types::EntryKind;
use rship_core::{Error, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;
use tracing::{info, warn};

use crate::common::delta::make_bootstrap_lease_owner;
use crate::gdrive::changes::ChangesSyncReport;
use crate::gdrive::query::{FOLDER_MIME, SHORTCUT_MIME, is_exportable_workspace_doc};

use super::super::GdriveBackend;
use super::super::tree::RemoteChildrenPage;
use super::{INVENTORY_FLUSH_BATCH, MAX_CRAWL_CONCURRENCY};

pub(super) enum CrawlMovedInOutcome {
    Complete,
    ExceededCap,
}

enum BootstrapCrawlStop {
    Done,
    Overflowed,
    LeaseLost,
}

impl GdriveBackend {
    /// Crawl moved-in directories page-by-page concurrently (8-way BFS) WITHOUT writing to
    /// SQLite mid-crawl, so an incomplete or failed crawl never leaves partial nodes behind
    /// and even a massive flat directory never aggregates all pages in RAM before tripping
    /// `max_nodes_cap`.
    pub(super) async fn crawl_moved_in_subtrees(
        &self,
        seed_dirs: Vec<String>,
        max_nodes_cap: usize,
        upserts: &mut HashMap<String, DeltaNodeRecord>,
        seen_upserted_ids: &mut HashSet<String>,
        report: &mut ChangesSyncReport,
    ) -> Result<CrawlMovedInOutcome> {
        if seed_dirs.is_empty() {
            return Ok(CrawlMovedInOutcome::Complete);
        }

        let mut visited_dirs: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(String, Option<String>)> = VecDeque::new();
        for dir_id in seed_dirs {
            if visited_dirs.insert(dir_id.clone()) {
                queue.push_back((dir_id, None));
            }
        }

        type BfsPageItem = (String, bool, Result<RemoteChildrenPage>);
        let mut in_flight: tokio::task::JoinSet<BfsPageItem> = tokio::task::JoinSet::new();

        loop {
            while in_flight.len() < MAX_CRAWL_CONCURRENCY {
                let Some((dir_id, page_token)) = queue.pop_front() else {
                    break;
                };
                let is_first_page = page_token.is_none();
                let b = self.clone();
                in_flight.spawn(async move {
                    let res = b
                        .list_children_remote_page(&dir_id, page_token.as_deref())
                        .await;
                    (dir_id, is_first_page, res)
                });
            }
            let Some(joined) = in_flight.join_next().await else {
                break;
            };
            let (dir_id, is_first_page, res) = joined
                .map_err(|e| Error::protocol(format!("gdrive inventory crawl task failed: {e}")))?;
            let page = match res {
                Ok(v) => v,
                Err(e) => {
                    in_flight.abort_all();
                    return Err(e);
                }
            };
            if is_first_page {
                report.crawled_moved_in_dirs += 1;
            }
            if page.incomplete_search {
                report.incomplete_search = true;
            }
            if let Some(next_tok) = page.next_page_token {
                queue.push_front((dir_id.clone(), Some(next_tok)));
            }
            for f in page.files {
                if (!self.inner.cfg.trashed_only && f.trashed)
                    || is_exportable_workspace_doc(&f.mime_type)
                {
                    continue;
                }
                if f.mime_type == SHORTCUT_MIME {
                    let Some(sd) = &f.shortcut_details else {
                        continue;
                    };
                    if sd.target_mime_type != FOLDER_MIME
                        && is_exportable_workspace_doc(&sd.target_mime_type)
                    {
                        continue;
                    }
                    self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
                }
                let rec = self.drive_file_to_node(&f, Some(&dir_id));
                if rec.kind == EntryKind::Directory {
                    self.insert_dir_cache(&dir_id, &f.name, &f.id);
                    if visited_dirs.insert(rec.file_id.clone()) {
                        queue.push_back((rec.file_id.clone(), None));
                    }
                }
                seen_upserted_ids.insert(rec.file_id.clone());
                upserts.insert(rec.file_id.clone(), rec);

                if upserts.len() > max_nodes_cap || visited_dirs.len() > max_nodes_cap {
                    in_flight.abort_all();
                    return Ok(CrawlMovedInOutcome::ExceededCap);
                }
            }
        }
        Ok(CrawlMovedInOutcome::Complete)
    }

    /// Flush one staging batch into `session.generation`, refreshing the bootstrap lease
    /// heartbeat in the same transaction, and enqueue only directories newly inserted by
    /// SQLite `INSERT OR IGNORE` (zero unbounded in-RAM `visited_dirs` set).
    #[allow(clippy::too_many_arguments)]
    async fn flush_bootstrap_staging_batch(
        &self,
        scope: &DeltaScope,
        generation: i64,
        is_auto: bool,
        max_nodes: usize,
        pending_batch: &mut Vec<DeltaNodeRecord>,
        pending_has_dirs: &mut bool,
        total_inserted: &mut usize,
        last_heartbeat_secs: &mut i64,
        stack: &mut Vec<(String, Option<String>)>,
        report: &mut ChangesSyncReport,
    ) -> Result<Option<BootstrapCrawlStop>> {
        if pending_batch.is_empty() {
            *pending_has_dirs = false;
            return Ok(None);
        }
        let chunk = std::mem::take(pending_batch);
        *pending_has_dirs = false;
        let now = self.inner.clock.now_unix_secs();
        let res = self
            .inner
            .inventory
            .write_bootstrap_chunk(scope, generation, chunk, now)
            .await?;
        if !res.lease_held {
            return Ok(Some(BootstrapCrawlStop::LeaseLost));
        }
        *last_heartbeat_secs = now;
        *total_inserted = total_inserted.saturating_add(res.inserted);
        report.upserted_nodes = *total_inserted;
        if is_auto && *total_inserted > max_nodes {
            return Ok(Some(BootstrapCrawlStop::Overflowed));
        }
        let actual_root = self.inner.actual_root_id.get().map(String::as_str);
        for dir_id in res.new_dir_ids {
            if dir_id != scope.root_id && actual_root != Some(dir_id.as_str()) {
                stack.push((dir_id, None));
            }
        }
        Ok(None)
    }

    /// Perform a leased full-scope Shadow Generation bootstrap without holding any
    /// cross-process `"sync"` lock or in-process `sync_lock`.
    ///
    /// If another process/task currently holds a live bootstrap lease for this scope (or
    /// takes over the lease mid-crawl), returns `Ok(ChangesSyncReport { bootstrap_busy: true, .. })`
    /// without waiting so callers can stream live immediately.
    pub async fn bootstrap_inventory(&self) -> Result<ChangesSyncReport> {
        let scope = self.scope();
        let is_auto = self.inner.cfg.effective_metadata_cache() == MetadataCacheMode::Auto;
        if is_auto && self.is_in_overflow_cooldown(&scope).await {
            return Ok(ChangesSyncReport {
                bootstrapped: true,
                overflowed: true,
                ..Default::default()
            });
        }

        let start_token = self.get_start_page_token().await?;
        let owner = make_bootstrap_lease_owner(self.inner.clock.as_ref());
        let begin_now = self.inner.clock.now_unix_secs();
        let session = match self
            .inner
            .inventory
            .begin_bootstrap(&scope, begin_now, &owner)
            .await?
        {
            BootstrapBegin::Started(session) => session,
            BootstrapBegin::Busy {
                lease_generation,
                lease_owner,
                heartbeat_at,
            } => {
                info!(
                    remote = %scope.remote_name,
                    lease_generation,
                    ?lease_owner,
                    heartbeat_at,
                    "another rship process holds a live Google Drive bootstrap lease; streaming live"
                );
                return Ok(ChangesSyncReport {
                    bootstrapped: false,
                    bootstrap_busy: true,
                    ..Default::default()
                });
            }
        };

        let mut report = ChangesSyncReport {
            bootstrapped: true,
            ..Default::default()
        };
        let max_nodes = self.inner.cfg.max_inventory_nodes;
        let mut stack: Vec<(String, Option<String>)> = vec![(scope.root_id.clone(), None)];
        let mut pending_batch: Vec<DeltaNodeRecord> = Vec::with_capacity(INVENTORY_FLUSH_BATCH);
        let mut pending_has_dirs = false;
        let mut total_inserted = 0usize;
        let mut last_heartbeat_secs = begin_now;

        type DfsPageItem = (String, Result<RemoteChildrenPage>);
        let mut in_flight: tokio::task::JoinSet<DfsPageItem> = tokio::task::JoinSet::new();

        let crawl_res: Result<BootstrapCrawlStop> = async {
            loop {
                while in_flight.len() < MAX_CRAWL_CONCURRENCY {
                    let Some((dir_id, page_token)) = stack.pop() else {
                        break;
                    };
                    let b = self.clone();
                    in_flight.spawn(async move {
                        let res = b
                            .list_children_remote_page(&dir_id, page_token.as_deref())
                            .await;
                        (dir_id, res)
                    });
                }

                // Keep all crawl workers fed when newly discovered dirs are buffered in `pending_batch`.
                if in_flight.len() < MAX_CRAWL_CONCURRENCY && stack.is_empty() && pending_has_dirs {
                    if let Some(stop) = self
                        .flush_bootstrap_staging_batch(
                            &scope,
                            session.generation,
                            is_auto,
                            max_nodes,
                            &mut pending_batch,
                            &mut pending_has_dirs,
                            &mut total_inserted,
                            &mut last_heartbeat_secs,
                            &mut stack,
                            &mut report,
                        )
                        .await?
                    {
                        return Ok(stop);
                    }
                    if !stack.is_empty() {
                        continue;
                    }
                }

                if in_flight.is_empty() {
                    if !pending_batch.is_empty() {
                        if let Some(stop) = self
                            .flush_bootstrap_staging_batch(
                                &scope,
                                session.generation,
                                is_auto,
                                max_nodes,
                                &mut pending_batch,
                                &mut pending_has_dirs,
                                &mut total_inserted,
                                &mut last_heartbeat_secs,
                                &mut stack,
                                &mut report,
                            )
                            .await?
                        {
                            return Ok(stop);
                        }
                        if !stack.is_empty() {
                            continue;
                        }
                    }
                    break;
                }

                // Refresh lease heartbeat proactively if `BOOTSTRAP_HEARTBEAT_INTERVAL_SECS` elapsed.
                let hb_check_now = self.inner.clock.now_unix_secs();
                if hb_check_now.saturating_sub(last_heartbeat_secs)
                    >= BOOTSTRAP_HEARTBEAT_INTERVAL_SECS
                {
                    if !self
                        .inner
                        .inventory
                        .heartbeat_bootstrap(&scope, session.generation, hb_check_now)
                        .await?
                    {
                        return Ok(BootstrapCrawlStop::LeaseLost);
                    }
                    last_heartbeat_secs = hb_check_now;
                }

                let joined = if self.inner.clock.is_instant_sleep() {
                    in_flight.join_next().await
                } else {
                    let since = self
                        .inner
                        .clock
                        .now_unix_secs()
                        .saturating_sub(last_heartbeat_secs)
                        .max(0);
                    let wait_secs = (BOOTSTRAP_HEARTBEAT_INTERVAL_SECS - since).max(1) as u64;
                    tokio::select! {
                        next = in_flight.join_next() => next,
                        () = self.inner.clock.sleep(Duration::from_secs(wait_secs)) => {
                            let hb_now = self.inner.clock.now_unix_secs();
                            if !self
                                .inner
                                .inventory
                                .heartbeat_bootstrap(&scope, session.generation, hb_now)
                                .await?
                            {
                                return Ok(BootstrapCrawlStop::LeaseLost);
                            }
                            last_heartbeat_secs = hb_now;
                            continue;
                        }
                    }
                };
                let Some(joined) = joined else {
                    continue;
                };

                let (dir_id, res) = joined.map_err(|e| {
                    Error::protocol(format!("gdrive inventory bootstrap task failed: {e}"))
                })?;
                let page = res?;
                report.pages_processed += 1;
                if page.incomplete_search {
                    report.incomplete_search = true;
                }
                if let Some(next_tok) = page.next_page_token {
                    stack.push((dir_id.clone(), Some(next_tok)));
                }

                for f in page.files {
                    if (!self.inner.cfg.trashed_only && f.trashed)
                        || is_exportable_workspace_doc(&f.mime_type)
                    {
                        continue;
                    }
                    if f.mime_type == SHORTCUT_MIME {
                        let Some(sd) = &f.shortcut_details else {
                            continue;
                        };
                        if sd.target_mime_type != FOLDER_MIME
                            && is_exportable_workspace_doc(&sd.target_mime_type)
                        {
                            continue;
                        }
                        self.record_shortcut_target(&f.id, &sd.target_id, &sd.target_mime_type);
                    }
                    let rec = self.drive_file_to_node(&f, Some(&dir_id));
                    if rec.kind == EntryKind::Directory {
                        self.insert_dir_cache(&dir_id, &f.name, &f.id);
                        pending_has_dirs = true;
                    }
                    pending_batch.push(rec);

                    if pending_batch.len() >= INVENTORY_FLUSH_BATCH
                        && let Some(stop) = self
                            .flush_bootstrap_staging_batch(
                                &scope,
                                session.generation,
                                is_auto,
                                max_nodes,
                                &mut pending_batch,
                                &mut pending_has_dirs,
                                &mut total_inserted,
                                &mut last_heartbeat_secs,
                                &mut stack,
                                &mut report,
                            )
                            .await?
                    {
                        return Ok(stop);
                    }
                }
            }
            Ok(BootstrapCrawlStop::Done)
        }
        .await;

        let stop = match crawl_res {
            Ok(s) => s,
            Err(e) => {
                in_flight.abort_all();
                let _ = self
                    .inner
                    .inventory
                    .abort_bootstrap(&scope, session.generation)
                    .await;
                return Err(e);
            }
        };

        match stop {
            BootstrapCrawlStop::LeaseLost => {
                in_flight.abort_all();
                let _ = self
                    .inner
                    .inventory
                    .abort_bootstrap(&scope, session.generation)
                    .await;
                info!(
                    remote = %scope.remote_name,
                    generation = session.generation,
                    "Google Drive bootstrap lease was taken over mid-crawl; aborting quietly and streaming live"
                );
                return Ok(ChangesSyncReport {
                    bootstrapped: false,
                    bootstrap_busy: true,
                    ..Default::default()
                });
            }
            BootstrapCrawlStop::Overflowed => {
                in_flight.abort_all();
                let now = self.inner.clock.now_unix_secs();
                let _ = self
                    .inner
                    .inventory
                    .abort_bootstrap(&scope, session.generation)
                    .await;
                let _ = self.inner.inventory.mark_overflowed(&scope, now).await;
                let _ = self
                    .inner
                    .inventory
                    .prune_inactive_generations(&scope, now)
                    .await;
                warn!(
                    remote = %scope.remote_name,
                    max_inventory_nodes = max_nodes,
                    inserted = total_inserted,
                    "Google Drive inventory exceeded max_inventory_nodes in auto mode; invalidated snapshot, recorded overflow cooldown, and falling back to streaming traversal (narrow root_folder_id or set metadata_cache = \"full\" to override)"
                );
                report.overflowed = true;
                return Ok(report);
            }
            BootstrapCrawlStop::Done => {}
        }

        // Observation Completeness Gate: abort staging generation if Drive reported
        // `incompleteSearch=true` so any active generation remains clean and intact.
        if report.incomplete_search {
            let _ = self
                .inner
                .inventory
                .abort_bootstrap(&scope, session.generation)
                .await;
            return Ok(report);
        }

        let commit_now = self.inner.clock.now_unix_secs();
        match self
            .inner
            .inventory
            .commit_bootstrap(&scope, &session, Some(start_token.clone()), commit_now)
            .await?
        {
            DeltaCommitOutcome::Applied => {
                self.clear_stale_catch_up_token();
                self.note_l1_validated_at(Some(commit_now));
                report.new_start_page_token = Some(start_token);
                let _ = self
                    .inner
                    .inventory
                    .prune_inactive_generations(&scope, commit_now)
                    .await;
            }
            DeltaCommitOutcome::StaleToken { current_token } => {
                warn!(
                    remote = %scope.remote_name,
                    ?current_token,
                    generation = session.generation,
                    "concurrent inventory commit superseded shadow-generation bootstrap; discarded staging generation"
                );
                if current_token.is_none() {
                    report.bootstrapped = false;
                    report.bootstrap_busy = true;
                }
                report.new_start_page_token = current_token;
            }
        }

        Ok(report)
    }
}
