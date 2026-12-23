//! Full leased Shadow Generation bootstrap and moved-in subtree crawling for Google Drive.

use rship_core::state::{
    BOOTSTRAP_HEARTBEAT_INTERVAL_SECS, BootstrapBegin, BootstrapSession, DeltaCommitOutcome,
    DeltaNodeRecord, DeltaScope, MetadataCacheMode,
};
use rship_core::types::EntryKind;
use rship_core::{Error, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;
use tokio::task::{JoinError, JoinSet};
use tracing::{info, warn};

use crate::common::delta::make_bootstrap_lease_owner;
use crate::gdrive::changes::ChangesSyncReport;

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

type DfsPageItem = (String, Result<RemoteChildrenPage>);

/// One leased bootstrap crawl filling the shadow generation `generation`: a depth-first
/// traversal with up to `MAX_CRAWL_CONCURRENCY` page fetches in flight, writing staged
/// records in batches of `INVENTORY_FLUSH_BATCH`.
struct BootstrapCrawl<'a> {
    backend: &'a GdriveBackend,
    scope: &'a DeltaScope,
    generation: i64,
    /// `metadata_cache = "auto"`, where more than `max_nodes` records overflow the crawl.
    is_auto: bool,
    max_nodes: usize,
    /// Directories, and continuation pages, still to fetch.
    stack: Vec<(String, Option<String>)>,
    in_flight: JoinSet<DfsPageItem>,
    /// Records staged for the next `write_bootstrap_chunk`.
    pending_batch: Vec<DeltaNodeRecord>,
    /// Whether `pending_batch` holds directories; they are queued once written.
    pending_has_dirs: bool,
    total_inserted: usize,
    last_heartbeat_secs: i64,
    report: ChangesSyncReport,
}

/// What woke a bootstrap crawl waiting for its next page.
enum CrawlWake {
    Page(Option<std::result::Result<DfsPageItem, JoinError>>),
    HeartbeatDue,
}

impl BootstrapCrawl<'_> {
    async fn run(&mut self) -> Result<BootstrapCrawlStop> {
        loop {
            self.fill_in_flight();

            // Keep all crawl workers fed when newly discovered dirs are buffered in `pending_batch`.
            if self.in_flight.len() < MAX_CRAWL_CONCURRENCY
                && self.stack.is_empty()
                && self.pending_has_dirs
            {
                if let Some(stop) = self.flush().await? {
                    return Ok(stop);
                }
                if !self.stack.is_empty() {
                    continue;
                }
            }

            if self.in_flight.is_empty() {
                if !self.pending_batch.is_empty() {
                    if let Some(stop) = self.flush().await? {
                        return Ok(stop);
                    }
                    if !self.stack.is_empty() {
                        continue;
                    }
                }
                return Ok(BootstrapCrawlStop::Done);
            }

            // Refresh lease heartbeat proactively if `BOOTSTRAP_HEARTBEAT_INTERVAL_SECS` elapsed.
            let hb_check_now = self.backend.inner.clock.now_unix_secs();
            if hb_check_now.saturating_sub(self.last_heartbeat_secs)
                >= BOOTSTRAP_HEARTBEAT_INTERVAL_SECS
                && !self.heartbeat(hb_check_now).await?
            {
                return Ok(BootstrapCrawlStop::LeaseLost);
            }

            let joined = match self.wait_for_page().await {
                CrawlWake::Page(Some(joined)) => joined,
                CrawlWake::Page(None) => continue,
                CrawlWake::HeartbeatDue => {
                    let hb_now = self.backend.inner.clock.now_unix_secs();
                    if !self.heartbeat(hb_now).await? {
                        return Ok(BootstrapCrawlStop::LeaseLost);
                    }
                    continue;
                }
            };
            let (dir_id, res) = joined.map_err(|e| {
                Error::protocol(format!("gdrive inventory bootstrap task failed: {e}"))
            })?;
            if let Some(stop) = self.stage_page(dir_id, res?).await? {
                return Ok(stop);
            }
        }
    }

    /// Start page fetches from the top of the stack while fewer than
    /// `MAX_CRAWL_CONCURRENCY` are in flight.
    fn fill_in_flight(&mut self) {
        while self.in_flight.len() < MAX_CRAWL_CONCURRENCY {
            let Some((dir_id, page_token)) = self.stack.pop() else {
                break;
            };
            let b = self.backend.clone();
            self.in_flight.spawn(async move {
                let res = b
                    .list_children_remote_page(&dir_id, page_token.as_deref())
                    .await;
                (dir_id, res)
            });
        }
    }

    /// Wait for the next fetched page, or until the lease heartbeat is due (never with a
    /// simulated instant-sleep clock).
    async fn wait_for_page(&mut self) -> CrawlWake {
        let clock = self.backend.inner.clock.as_ref();
        if clock.is_instant_sleep() {
            return CrawlWake::Page(self.in_flight.join_next().await);
        }
        let since = clock
            .now_unix_secs()
            .saturating_sub(self.last_heartbeat_secs)
            .max(0);
        let wait_secs = (BOOTSTRAP_HEARTBEAT_INTERVAL_SECS - since).max(1) as u64;
        tokio::select! {
            next = self.in_flight.join_next() => CrawlWake::Page(next),
            () = clock.sleep(Duration::from_secs(wait_secs)) => CrawlWake::HeartbeatDue,
        }
    }

    /// Refresh the bootstrap lease; `false` when another process took it over.
    async fn heartbeat(&mut self, now: i64) -> Result<bool> {
        let held = self
            .backend
            .inner
            .inventory
            .heartbeat_bootstrap(self.scope, self.generation, now)
            .await?;
        if held {
            self.last_heartbeat_secs = now;
        }
        Ok(held)
    }

    /// Stage the inventory items of one fetched page (warming the directory and shortcut
    /// caches), queue the folder's next page, and write the staged batch whenever it is
    /// full.
    async fn stage_page(
        &mut self,
        dir_id: String,
        mut page: RemoteChildrenPage,
    ) -> Result<Option<BootstrapCrawlStop>> {
        self.report.pages_processed += 1;
        if page.incomplete_search {
            self.report.incomplete_search = true;
        }
        if let Some(next_tok) = page.next_page_token {
            self.stack.push((dir_id.clone(), Some(next_tok)));
        }
        // From the generation this crawl replaces, which stays active until it commits.
        self.backend
            .reuse_measurements(self.scope, &mut page.files)
            .await?;

        for f in page.files {
            if !self.backend.admit_listed_item(&f) {
                continue;
            }
            let rec = self.backend.drive_file_to_node(&f, Some(&dir_id));
            if rec.kind == EntryKind::Directory {
                self.backend.insert_dir_cache(&dir_id, &f.name, &f.id);
                self.pending_has_dirs = true;
            }
            self.pending_batch.push(rec);

            if self.pending_batch.len() >= INVENTORY_FLUSH_BATCH
                && let Some(stop) = self.flush().await?
            {
                return Ok(Some(stop));
            }
        }
        Ok(None)
    }

    /// Flush one staging batch into the shadow generation, refreshing the bootstrap lease
    /// heartbeat in the same transaction, and enqueue only directories newly inserted by
    /// SQLite `INSERT OR IGNORE` (zero unbounded in-RAM `visited_dirs` set).
    async fn flush(&mut self) -> Result<Option<BootstrapCrawlStop>> {
        if self.pending_batch.is_empty() {
            self.pending_has_dirs = false;
            return Ok(None);
        }
        let chunk = std::mem::take(&mut self.pending_batch);
        self.pending_has_dirs = false;
        let backend = self.backend;
        let now = backend.inner.clock.now_unix_secs();
        let res = backend
            .inner
            .inventory
            .write_bootstrap_chunk(self.scope, self.generation, chunk, now)
            .await?;
        if !res.lease_held {
            return Ok(Some(BootstrapCrawlStop::LeaseLost));
        }
        self.last_heartbeat_secs = now;
        self.total_inserted = self.total_inserted.saturating_add(res.inserted);
        self.report.upserted_nodes = self.total_inserted;
        if self.is_auto && self.total_inserted > self.max_nodes {
            return Ok(Some(BootstrapCrawlStop::Overflowed));
        }
        let actual_root = backend.inner.actual_root_id.get().map(String::as_str);
        for dir_id in res.new_dir_ids {
            if dir_id != self.scope.root_id && actual_root != Some(dir_id.as_str()) {
                self.stack.push((dir_id, None));
            }
        }
        Ok(None)
    }
}

impl GdriveBackend {
    /// Crawl moved-in directories page-by-page concurrently (8-way BFS) WITHOUT writing to
    /// SQLite mid-crawl, so an incomplete or failed crawl never leaves partial nodes behind
    /// and even a massive flat directory never aggregates all pages in RAM before tripping
    /// `max_nodes_cap`.
    pub(super) async fn crawl_moved_in_subtrees(
        &self,
        scope: &DeltaScope,
        seed_dirs: Vec<String>,
        max_nodes_cap: usize,
        upserts: &mut HashMap<String, DeltaNodeRecord>,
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
        let mut in_flight: JoinSet<BfsPageItem> = JoinSet::new();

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
            let mut page = match res {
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
            self.reuse_measurements(scope, &mut page.files).await?;
            for f in page.files {
                if !self.admit_listed_item(&f) {
                    continue;
                }
                let rec = self.drive_file_to_node(&f, Some(&dir_id));
                if rec.kind == EntryKind::Directory {
                    self.insert_dir_cache(&dir_id, &f.name, &f.id);
                    if visited_dirs.insert(rec.file_id.clone()) {
                        queue.push_back((rec.file_id.clone(), None));
                    }
                }
                upserts.insert(rec.file_id.clone(), rec);

                if upserts.len() > max_nodes_cap || visited_dirs.len() > max_nodes_cap {
                    in_flight.abort_all();
                    return Ok(CrawlMovedInOutcome::ExceededCap);
                }
            }
        }
        Ok(CrawlMovedInOutcome::Complete)
    }

    /// Perform a leased full-scope Shadow Generation bootstrap without holding any
    /// cross-process `"sync"` lock or in-process `sync_lock`.
    ///
    /// If another process/task currently holds a live bootstrap lease for this scope (or
    /// takes over the lease mid-crawl), returns `Ok(ChangesSyncReport { bootstrap_busy: true, .. })`
    /// without waiting so callers can stream live immediately.
    pub async fn bootstrap_inventory(&self) -> Result<ChangesSyncReport> {
        if let super::FeedCoverage::Uncovered(reason) = self.feed_coverage().await? {
            return Err(Self::uncovered_feed_error(reason));
        }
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

        let mut crawl = BootstrapCrawl {
            backend: self,
            scope: &scope,
            generation: session.generation,
            is_auto,
            max_nodes: self.inner.cfg.max_inventory_nodes,
            stack: vec![(scope.root_id.clone(), None)],
            in_flight: JoinSet::new(),
            pending_batch: Vec::with_capacity(INVENTORY_FLUSH_BATCH),
            pending_has_dirs: false,
            total_inserted: 0,
            last_heartbeat_secs: begin_now,
            report: ChangesSyncReport {
                bootstrapped: true,
                ..Default::default()
            },
        };
        let stop = match crawl.run().await {
            Ok(s) => s,
            Err(e) => {
                crawl.in_flight.abort_all();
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
                crawl.in_flight.abort_all();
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
                Ok(ChangesSyncReport {
                    bootstrapped: false,
                    bootstrap_busy: true,
                    ..Default::default()
                })
            }
            BootstrapCrawlStop::Overflowed => {
                crawl.in_flight.abort_all();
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
                    max_inventory_nodes = crawl.max_nodes,
                    inserted = crawl.total_inserted,
                    "Google Drive inventory exceeded max_inventory_nodes in auto mode; invalidated snapshot, recorded overflow cooldown, and falling back to streaming traversal (narrow root_folder_id or set metadata_cache = \"full\" to override)"
                );
                crawl.report.overflowed = true;
                Ok(crawl.report)
            }
            BootstrapCrawlStop::Done => {
                let report = std::mem::take(&mut crawl.report);
                self.commit_shadow_generation(&scope, &session, start_token, report)
                    .await
            }
        }
    }

    /// Activate a completely crawled shadow generation with `start_token` as its change
    /// cursor, unless Drive reported an incomplete search or a concurrent commit won.
    async fn commit_shadow_generation(
        &self,
        scope: &DeltaScope,
        session: &BootstrapSession,
        start_token: String,
        mut report: ChangesSyncReport,
    ) -> Result<ChangesSyncReport> {
        // Observation Completeness Gate: abort staging generation if Drive reported
        // `incompleteSearch=true` so any active generation remains clean and intact.
        if report.incomplete_search {
            let _ = self
                .inner
                .inventory
                .abort_bootstrap(scope, session.generation)
                .await;
            return Ok(report);
        }

        let commit_now = self.inner.clock.now_unix_secs();
        match self
            .inner
            .inventory
            .commit_bootstrap(scope, session, Some(start_token.clone()), commit_now)
            .await?
        {
            DeltaCommitOutcome::Applied => {
                self.clear_stale_catch_up_token();
                self.note_l1_validated_at(Some(commit_now));
                report.new_start_page_token = Some(start_token);
                let _ = self
                    .inner
                    .inventory
                    .prune_inactive_generations(scope, commit_now)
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
