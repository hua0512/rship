//! [`BisyncEngine`] coordinator: concurrent dual-side observation, keyset-paginated
//! O(changed files) planning, directory staging, and job lifecycle tracking.
//!
//! [`BisyncEngine::run`] reads as its phases: read the pair's history
//! ([`PairHistory`]), observe both sides and plan and execute copies chunk by chunk
//! (streaming merge or index), pause if cancelled, make copies durable, check the delete
//! limits, delete (Phase 3), retire stale baselines and record the pair state.
//!
//! "Unknown is not absent" (see the module docs of [`super`]) is enforced here:
//! - [`SideObservation`] / [`incomplete_side_error`]: a side that was not listed completely
//!   aborts the run before any mutation the listing would have to justify;
//! - [`attributes_admit`] and [`RunState::hold`]: a path whose entry fails an attribute
//!   filter on either side, or that collides with a same-side twin, is never planned;
//! - [`BaselineRetireCursor`] (streaming) and [`ListedPaths`] (indexed): a baseline row is
//!   retired only when neither listing reported its path.

use futures::StreamExt;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use tracing::warn;

use super::{
    BisyncAction, BisyncConfig, BisyncReport, BisyncWorkOutcome, ConflictStrategy,
    a_matches_baseline, b_matches_baseline, is_resync_pending, make_bisync_baseline,
    pair_state_filter_hash, plan_three_tree,
};
use crate::backend::{BackendPath, ListOptions, StorageBackend};
use crate::bandwidth::BandwidthLimiter;
use crate::buffer::BufferPool;
use crate::clock::Clock;
use crate::engine::diff::{
    DeleteSpillLog, DeleteTarget, DiffItem, StreamingMergeDiffSource, cmp_slash_key,
};
use crate::engine::{
    CancelFlag, DurabilityFence, FileTransferResult, MAX_REPORT_ERRORS, ProtectedDirs,
    TransferErrorInfo, check_overlapping_roots, make_prefixed_pair_key, strip_raw_prefix,
};
use crate::error::{Error, ErrorKind, Result, RetryClass};
use crate::filter::FilterSet;
use crate::path::RelPath;
use crate::progress::{EventSink, JobEventEmitter, JobEventGuard, TransferPhase, TransferProgress};
use crate::state::{
    BisyncPairState, ConflictKind, JobMode, JobRecord, JobStatus, JournalStore, OperationRecord,
    SourceVersion, SyncDiffIndex,
};
use crate::types::{Capabilities, Entry, EntryKind};

const DIFF_PAGE_SIZE: usize = 512;
const OBSERVE_BATCH_SIZE: usize = 2000;
/// Listed-path hashes the indexed path keeps for baseline retirement (128 MiB). Past it,
/// nothing is retired in that run.
const MAX_LISTED_TRACKED: usize = 16 * 1024 * 1024;
/// Paths kept out of baseline retirement (conflicts, out-of-order items, conflict copies).
/// Past it, nothing is retired in that run.
const MAX_KEEP_ROWS: usize = 1 << 20;

/// The deletes planned on one side: files, and directories by depth (deleted deepest
/// first). Both spill to disk past their RAM cap.
pub(super) struct SideDeleteLogs {
    pub(super) files: DeleteSpillLog,
    pub(super) dirs: BTreeMap<usize, DeleteSpillLog>,
    scratch_dir: Option<Arc<dyn crate::state::RunScratchDir>>,
}

impl SideDeleteLogs {
    fn new(scratch_dir: Option<Arc<dyn crate::state::RunScratchDir>>) -> Self {
        Self {
            files: DeleteSpillLog::new(scratch_dir.clone()),
            dirs: BTreeMap::new(),
            scratch_dir,
        }
    }

    /// Hand the logs to Phase 3, leaving empty ones in their place.
    fn take(&mut self) -> Self {
        let empty = Self::new(self.scratch_dir.clone());
        std::mem::replace(self, empty)
    }

    async fn push_entry(&mut self, e: Entry) -> Result<()> {
        let kind = e.kind;
        let expected_version =
            (kind != EntryKind::Directory).then(|| SourceVersion::from_entry(&e));
        let bp = BackendPath::from_entry(&e);
        let nfc = e.nfc_path;
        let target = DeleteTarget {
            nfc_path: nfc.clone(),
            backend_path: bp,
            kind,
            expected_version,
        };
        if kind == EntryKind::Directory {
            let depth = nfc.segments().count();
            self.dirs
                .entry(depth)
                .or_insert_with(|| DeleteSpillLog::new(self.scratch_dir.clone()))
                .push_async(target)
                .await
        } else {
            self.files.push_async(target).await
        }
    }
}

/// A path ordered like the streaming merge ([`cmp_slash_key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SlashKey(RelPath);

impl Ord for SlashKey {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_slash_key(self.0.as_str(), other.0.as_str())
    }
}

impl PartialOrd for SlashKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Baseline rows a clean run keeps although no listing reported their path at its merge
/// position: conflicted paths and items yielded out of merge order (late Unicode
/// contractions), and the keep-both conflict copies the run wrote itself.
#[derive(Default)]
struct KeepRows {
    paths: HashSet<RelPath>,
    overflowed: bool,
}

impl KeepRows {
    fn insert(&mut self, path: &RelPath) {
        if self.overflowed || self.paths.contains(path) {
            return;
        }
        if self.paths.len() >= MAX_KEEP_ROWS {
            self.paths = HashSet::new();
            self.overflowed = true;
            return;
        }
        self.paths.insert(path.clone());
    }

    /// After an overflow every row is kept.
    fn contains(&self, path: &RelPath) -> bool {
        self.overflowed || self.paths.contains(path)
    }
}

fn path_hash(path: &RelPath) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    path.as_str().hash(&mut h);
    h.finish()
}

/// Hashes of every non-directory path either listing reported (filtered or not), so the
/// indexed path can retire baseline rows of files gone from both sides (8 bytes per listed
/// path). A hash collision only keeps a stale row one more run.
#[derive(Default)]
struct ListedPaths {
    hashes: Vec<u64>,
    overflowed: bool,
}

impl ListedPaths {
    fn note(&mut self, path: &RelPath) {
        if self.overflowed {
            return;
        }
        if self.hashes.len() >= MAX_LISTED_TRACKED {
            self.hashes = Vec::new();
            self.overflowed = true;
            return;
        }
        self.hashes.push(path_hash(path));
    }

    fn merge(mut a: Self, b: Self) -> Self {
        if a.overflowed || b.overflowed {
            return Self {
                hashes: Vec::new(),
                overflowed: true,
            };
        }
        a.hashes.extend(b.hashes);
        a.hashes.sort_unstable();
        a.hashes.dedup();
        a
    }

    /// After an overflow every path counts as listed.
    fn contains(&self, path: &RelPath) -> bool {
        self.overflowed || self.hashes.binary_search(&path_hash(path)).is_ok()
    }
}

/// Walks the pair's `sync_baseline` rows alongside the streaming merge, in the merge's own
/// order ([`cmp_slash_key`]), and collects every row whose path neither listing reported
/// into a bounded [`DeleteSpillLog`]. Nothing is deleted here: the log is committed in
/// Phase 3 of a clean run only.
///
/// Rows are paged in `nfc_path` byte order, which differs from merge order when one name
/// extends another with a byte below `/` (`.env` / `.env.local`, `README` / `README.md`).
/// Before deciding at merge key `k`, rows are loaded until the last loaded key is at least
/// `k/` in byte order: every row not yet loaded then sorts after `k` in merge order. Rows
/// are kept in merge order, so memory stays at about one page plus the few loaded rows that
/// are prefixes of the current key.
struct BaselineRetireCursor<'a> {
    journal: &'a Arc<dyn JournalStore>,
    pair_key: &'a str,
    filter: &'a FilterSet,
    enabled: bool,
    rows: BTreeSet<SlashKey>,
    last_loaded: Option<String>,
    eof: bool,
    last_visited: Option<RelPath>,
}

impl<'a> BaselineRetireCursor<'a> {
    fn new(
        journal: &'a Arc<dyn JournalStore>,
        pair_key: &'a str,
        filter: &'a FilterSet,
        enabled: bool,
    ) -> Self {
        Self {
            journal,
            pair_key,
            filter,
            enabled,
            rows: BTreeSet::new(),
            last_loaded: None,
            eof: !enabled,
            last_visited: None,
        }
    }

    async fn load_page(&mut self) -> Result<()> {
        let page = self
            .journal
            .next_baseline_page(self.pair_key, self.last_loaded.as_deref(), DIFF_PAGE_SIZE)
            .await?;
        match page.last() {
            Some(last) => self.last_loaded = Some(last.nfc_path.as_str().to_string()),
            None => self.eof = true,
        }
        for row in page {
            if row.kind == EntryKind::File {
                self.rows.insert(SlashKey(row.nfc_path));
            }
        }
        Ok(())
    }

    /// Queue `path`'s row for retirement, unless the path is outside the filter's name
    /// scope (an excluded or pruned path is not this run's to judge).
    async fn retire(&self, path: RelPath, log: &mut DeleteSpillLog) -> Result<()> {
        if !in_name_scope(self.filter, &path) {
            return Ok(());
        }
        log.push_async(DeleteTarget {
            backend_path: BackendPath::from_rel(path.clone()),
            nfc_path: path,
            kind: EntryKind::File,
            expected_version: None,
        })
        .await
    }

    /// The merge reached `path` (on either side, filtered or not): every row before it is
    /// stale. The row at it is kept when `keeps_row` (something other than a directory is
    /// there, or the path is held); a file row at a path that is now a directory wherever
    /// it exists is stale too. A path behind the merge front (an out-of-order item) goes to
    /// `keep` instead.
    async fn visit(
        &mut self,
        path: &RelPath,
        keeps_row: bool,
        log: &mut DeleteSpillLog,
        keep: &mut KeepRows,
    ) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if let Some(last) = &self.last_visited {
            match cmp_slash_key(path.as_str(), last.as_str()) {
                Ordering::Less => {
                    keep.insert(path);
                    return Ok(());
                }
                Ordering::Equal => return Ok(()),
                Ordering::Greater => {}
            }
        }
        let bound = format!("{}/", path.as_str());
        while !self.eof
            && self
                .last_loaded
                .as_deref()
                .is_none_or(|last| last < bound.as_str())
        {
            self.load_page().await?;
        }
        while let Some(front) = self.rows.first() {
            match cmp_slash_key(front.0.as_str(), path.as_str()) {
                Ordering::Less => {
                    if let Some(stale) = self.rows.pop_first() {
                        self.retire(stale.0, log).await?;
                    }
                }
                Ordering::Equal => {
                    if let Some(row) = self.rows.pop_first()
                        && !keeps_row
                    {
                        self.retire(row.0, log).await?;
                    }
                    break;
                }
                Ordering::Greater => break,
            }
        }
        self.last_visited = Some(path.clone());
        Ok(())
    }

    /// The merge ended (both listings complete): every row not visited is stale.
    async fn finish(&mut self, log: &mut DeleteSpillLog) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        loop {
            while let Some(stale) = self.rows.pop_first() {
                self.retire(stale.0, log).await?;
            }
            if self.eof {
                return Ok(());
            }
            self.load_page().await?;
        }
    }
}

/// Whether `path`'s baseline row is this run's to judge: the file is inside the filter's
/// name scope (a row for an excluded path, or one under a pruned directory, is kept).
fn in_name_scope(filter: &FilterSet, path: &RelPath) -> bool {
    if !filter.matches_file(path) {
        return false;
    }
    let s = path.as_str();
    !s.match_indices('/')
        .any(|(i, _)| filter.should_prune_dir_str(&s[..i]))
}

/// What Phase 1 learned about one side (indexed path).
#[derive(Default)]
struct SideObservation {
    complete: bool,
    /// The listing reported that the side's root does not exist.
    root_missing: bool,
    /// Files passing the whole filter (name and attribute rules).
    files: u64,
    errors: Vec<TransferErrorInfo>,
    /// Ancestors of entries excluded by name rules.
    protected: ProtectedDirs,
    listed: ListedPaths,
}

/// The error a run aborts with when `side` was not listed completely. Anything that side
/// did not report is unknown, not absent, so no copy, conflict resolution, directory or
/// baseline may rely on it. A root that does not exist is an error too: bisync never
/// creates it.
fn incomplete_side_error(
    side: &str,
    spec: &str,
    root_missing: bool,
    first_error: Option<&TransferErrorInfo>,
    nothing_changed: bool,
) -> Error {
    let outcome = if nothing_changed {
        "nothing was changed on either side"
    } else {
        "nothing was changed after the listing failed"
    };
    if root_missing {
        return Error::not_found(format!(
            "bisync side {side} root `{spec}` does not exist; {outcome}. Create it (or correct the path) and run bisync again"
        ));
    }
    let (kind, retry, detail) = match first_error {
        Some(info) => (info.kind, info.retry_class, info.message.as_str()),
        None => (
            ErrorKind::Io,
            RetryClass::Permanent,
            "the listing ended early",
        ),
    };
    Error::new(
        kind,
        retry,
        format!(
            "bisync side {side} (`{spec}`) could not be listed completely, so files it did not report cannot be told apart from deleted ones; {outcome}: {detail}"
        ),
    )
}

/// Attribute rules (`--min/max-size`, `--min/max-age`) can pass on one side and fail on
/// the other. A path whose entry fails them on either side is held: it is neither
/// transferred, overwritten nor deleted on either side, and its baseline is untouched.
fn attributes_admit(filter: &FilterSet, a: Option<&Entry>, b: Option<&Entry>, now_ns: i64) -> bool {
    a.is_none_or(|e| filter.matches_entry_attributes(e, now_ns))
        && b.is_none_or(|e| filter.matches_entry_attributes(e, now_ns))
}

/// One side of the pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Side {
    A,
    B,
}

impl Side {
    pub(super) fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// How messages name the side.
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
}

/// What every phase of one run reads: its configuration, the pair and the run's shared
/// services, fixed once the pair's history is known.
pub(super) struct RunCtx<'a> {
    pub(super) cfg: &'a BisyncConfig,
    pub(super) pair_key: &'a str,
    /// The pair's baseline rows are not a merge base this run ([`PairHistory::resync`]).
    pub(super) resync: bool,
    /// Phases 1 and 2 run over one streaming merge of both listings instead of the index
    /// ([`can_stream_merge`]).
    pub(super) streaming: bool,
    pub(super) a_caps: Capabilities,
    pub(super) b_caps: Capabilities,
    pub(super) bwlimit: Option<&'a Arc<BandwidthLimiter>>,
    pub(super) emitter: &'a JobEventEmitter,
    /// When observation started: the reference time of the age filters.
    pub(super) scan_started_ns: i64,
}

impl RunCtx<'_> {
    pub(super) fn prefix(&self, side: Side) -> &RelPath {
        match side {
            Side::A => &self.cfg.a_prefix,
            Side::B => &self.cfg.b_prefix,
        }
    }

    pub(super) fn caps(&self, side: Side) -> &Capabilities {
        match side {
            Side::A => &self.a_caps,
            Side::B => &self.b_caps,
        }
    }

    fn spec(&self, side: Side) -> &str {
        match side {
            Side::A => &self.cfg.a_spec,
            Side::B => &self.cfg.b_spec,
        }
    }

    fn mkdir_concurrency(&self) -> usize {
        self.cfg.transfers.clamp(1, 8)
    }

    fn copy_concurrency(&self) -> usize {
        self.cfg.transfers.max(1)
    }

    pub(super) fn delete_concurrency(&self) -> usize {
        self.cfg.transfers.clamp(1, 16)
    }
}

/// What the journal records about the pair, read before anything else, and what that
/// makes of this run.
struct PairHistory {
    pair_key: String,
    /// The pair state the last bisync of the pair left.
    prev: Option<BisyncPairState>,
    /// No completed bisync is recorded for the pair ([`BisyncReport::implicit_resync`]).
    implicit_resync: bool,
    /// `--resync` or an implicit resync: the pair's baseline rows are not a merge base.
    resync: bool,
    /// The pair has baseline rows (not looked up under `--resync` or
    /// `--force-empty-side`).
    has_existing_baselines: bool,
    /// `filter_hash` of the pair state written before the run completes cleanly.
    interim_filter_hash: String,
}

impl PairHistory {
    /// The empty-side guard applies: both sides held files after the last run, or the
    /// pair has baselines.
    fn needs_empty_side_guard(&self, cfg: &BisyncConfig) -> bool {
        !cfg.resync
            && !cfg.force_empty_side
            && (self
                .prev
                .as_ref()
                .is_some_and(|prev| prev.last_a_files > 0 && prev.last_b_files > 0)
                || self.has_existing_baselines)
    }

    /// Empty-side disaster guard: one side observed no file while the other observed
    /// some, although both held files last time (or baselines exist). Such a side is more
    /// likely unmounted or unreachable than emptied, so the run stops before mirroring it.
    fn check_empty_side(&self, cfg: &BisyncConfig, obs_a: u64, obs_b: u64) -> Result<()> {
        if cfg.resync || cfg.force_empty_side {
            return Ok(());
        }
        let empty_side = if obs_a == 0 && obs_b > 0 {
            Some("side A")
        } else if obs_b == 0 && obs_a > 0 {
            Some("side B")
        } else {
            None
        };
        if let Some(side) = empty_side {
            if let Some(ref prev) = self.prev
                && prev.last_a_files > 0
                && prev.last_b_files > 0
            {
                return Err(Error::precondition_failed(format!(
                    "bisync empty-side safety guard: {side} unexpectedly observed 0 files (previously {} on A, {} on B); check mounts/credentials or pass --force-empty-side",
                    prev.last_a_files, prev.last_b_files
                )));
            }
            if self.has_existing_baselines {
                return Err(Error::precondition_failed(format!(
                    "bisync empty-side safety guard: {side} unexpectedly observed 0 files while prior sync baselines exist; check mounts/credentials or pass --force-empty-side or --resync"
                )));
            }
        }
        Ok(())
    }

    /// The pair state written while the run has not completed cleanly: under a resync its
    /// `filter_hash` keeps the `resync-pending:` mark ([`Self::interim_filter_hash`]).
    fn interim_state(&self, obs_a: u64, obs_b: u64, now_s: i64) -> BisyncPairState {
        BisyncPairState {
            pair_key: self.pair_key.clone(),
            filter_hash: self.interim_filter_hash.clone(),
            last_a_files: obs_a,
            last_b_files: obs_b,
            updated_at: now_s,
        }
    }
}

/// Whether Phases 1 and 2 can run over one zero-disk streaming merge of both listings:
/// both sides list in UTF-8 order and are case-sensitive, and no `--files-from` applies.
fn can_stream_merge(
    cfg: &BisyncConfig,
    pair: &PairHistory,
    a_caps: &Capabilities,
    b_caps: &Capabilities,
) -> bool {
    // When filters are active alongside the empty-side guard, use the full-observation
    // `SyncDiffIndex` path so we know exact post-filter file counts on both sides BEFORE
    // any Phase 2 mutation. For unfiltered ordered S3/GCS/Azure streams, Gear 1 Page 1
    // proves non-emptiness in O(1) RAM before item 0!
    a_caps.supports_ordered_utf8_list
        && b_caps.supports_ordered_utf8_list
        && a_caps.case_sensitive
        && b_caps.case_sensitive
        && cfg.filter.files_from_paths().is_none()
        && !(pair.needs_empty_side_guard(cfg) && !cfg.filter.is_empty())
}

/// Leftover journal operations of transfers between the two sides, by pair-relative path.
type ActiveOps = HashMap<RelPath, Vec<OperationRecord>>;

/// What a run learns and plans for one side.
struct SideState {
    /// Files observed on the side that pass the whole filter (name and attribute rules).
    observed_files: u64,
    /// Files this run created on the side.
    created_files: u64,
    /// Planned file deletes on the side, for `--max-delete-percent`.
    planned_file_deletes: u64,
    deletes: SideDeleteLogs,
    /// Directories something survives under, which Phase 3 never deletes.
    protected: ProtectedDirs,
}

impl SideState {
    fn new(scratch_dir: Option<Arc<dyn crate::state::RunScratchDir>>) -> Self {
        Self {
            observed_files: 0,
            created_files: 0,
            planned_file_deletes: 0,
            deletes: SideDeleteLogs::new(scratch_dir),
            protected: ProtectedDirs::default(),
        }
    }

    /// Count `e` if it is a file passing the whole filter (streaming path).
    fn count_observed(&mut self, e: &Entry, filter: &FilterSet, now_ns: i64) {
        if e.kind == EntryKind::File && filter.matches_entry(e, now_ns) {
            self.observed_files += 1;
        }
    }
}

/// What a run accumulates from Phase 1 until it ends. Every collection here is bounded
/// (the delete logs spill to disk, the path sets give up past their caps), so neither side
/// is ever held in memory as a whole.
struct RunState<'j> {
    job: &'j mut JobRecord,
    report: BisyncReport,
    a: SideState,
    b: SideState,
    /// Paths left alone this run (see [`RunState::hold`]) that the next chunk has not
    /// handled yet.
    held: Vec<RelPath>,
    /// Deletes planned on both sides, for `--max-delete`.
    planned_deletes: u64,
    keep_rows: KeepRows,
    /// Indexed path: every listed path, for [`BisyncEngine::retire_unlisted_baselines`].
    listed_paths: Option<ListedPaths>,
    /// Streaming path: baseline rows neither listing reported, retired in Phase 3 of a
    /// clean run only.
    deferred_retires: DeleteSpillLog,
    active_ops: ActiveOps,
}

impl<'j> RunState<'j> {
    fn new(
        job: &'j mut JobRecord,
        cfg: &BisyncConfig,
        implicit_resync: bool,
        active_ops: ActiveOps,
    ) -> Self {
        Self {
            job,
            report: BisyncReport {
                job_id: cfg.job_id.clone(),
                implicit_resync,
                ..Default::default()
            },
            a: SideState::new(cfg.scratch_dir.clone()),
            b: SideState::new(cfg.scratch_dir.clone()),
            held: Vec::new(),
            planned_deletes: 0,
            keep_rows: KeepRows::default(),
            listed_paths: None,
            deferred_retires: DeleteSpillLog::new(cfg.scratch_dir.clone()),
            active_ops,
        }
    }

    fn side_mut(&mut self, side: Side) -> &mut SideState {
        match side {
            Side::A => &mut self.a,
            Side::B => &mut self.b,
        }
    }

    /// Hold `path` for this run: it is neither copied, overwritten nor deleted on either
    /// side, its directories survive on both sides, and under a resync its baseline row is
    /// dropped by the next chunk.
    fn hold(&mut self, path: &RelPath) {
        self.a.protected.protect_ancestors(path);
        self.b.protected.protect_ancestors(path);
        self.held.push(path.clone());
    }

    /// Queue `e` for deletion on `side` in Phase 3. Past an explicit `--max-delete` only
    /// the count grows: the run trips the breaker before Phase 3 anyway.
    async fn plan_delete(&mut self, side: Side, e: Entry, max_delete: Option<u64>) -> Result<()> {
        self.planned_deletes += 1;
        let planned_deletes = self.planned_deletes;
        let side = self.side_mut(side);
        if e.kind != EntryKind::Directory {
            side.planned_file_deletes += 1;
        }
        if max_delete.is_none_or(|lim| planned_deletes <= lim) {
            side.deletes.push_entry(e).await?;
        }
        Ok(())
    }
}

/// The `--max-delete` circuit breaker (an explicit count, else a percentage of the files
/// observed), evaluated on the planned deletes. Returns why it trips.
fn delete_limit_breach(cfg: &BisyncConfig, run: &RunState<'_>) -> Option<String> {
    let planned_deletes = run.planned_deletes;
    let (observed_a_files, observed_b_files) = (run.a.observed_files, run.b.observed_files);
    let (planned_file_deletes_a, planned_file_deletes_b) =
        (run.a.planned_file_deletes, run.b.planned_file_deletes);
    if let Some(lim) = cfg.max_delete {
        (planned_deletes > lim).then(|| {
            format!(
                "bisync delete circuit breaker tripped: {planned_deletes} deletions exceed --max-delete={lim}"
            )
        })
    } else if let Some(pct) = cfg.max_delete_percent
        && !(cfg.force_empty_side && (observed_a_files == 0 || observed_b_files == 0))
    {
        let limit_for = |obs: u64| ((obs as f64) * pct / 100.0).floor() as u64;
        let total_file_deletes = planned_file_deletes_a.saturating_add(planned_file_deletes_b);
        let total_obs = observed_a_files.max(observed_b_files);
        if observed_a_files > 0 && planned_file_deletes_a > limit_for(observed_a_files) {
            let lim = limit_for(observed_a_files);
            Some(format!(
                "bisync delete circuit breaker tripped: planned {planned_file_deletes_a} file deletions on side A exceeds --max-delete={pct}% ({lim} of {observed_a_files} observed files)"
            ))
        } else if observed_b_files > 0 && planned_file_deletes_b > limit_for(observed_b_files) {
            let lim = limit_for(observed_b_files);
            Some(format!(
                "bisync delete circuit breaker tripped: planned {planned_file_deletes_b} file deletions on side B exceeds --max-delete={pct}% ({lim} of {observed_b_files} observed files)"
            ))
        } else if total_obs > 0 && total_file_deletes > limit_for(total_obs) {
            let lim = limit_for(total_obs);
            Some(format!(
                "bisync delete circuit breaker tripped: planned {total_file_deletes} file deletions exceeds --max-delete={pct}% ({lim} of {total_obs} observed files)"
            ))
        } else {
            None
        }
    } else {
        None
    }
}

/// Phase 1 of a streaming run: the merge of both ordered listings.
struct StreamingMerge<'a> {
    diff: StreamingMergeDiffSource,
    /// Collects the baseline rows neither listing reports into
    /// [`RunState::deferred_retires`].
    retire_cursor: BaselineRetireCursor<'a>,
    /// Both listings ended.
    hit_eof: bool,
}

impl StreamingMerge<'_> {
    /// Fill `chunk_pairs` with up to [`DIFF_PAGE_SIZE`] pairs to plan, holding or skipping
    /// the other items, until the merge ends or the run is cancelled.
    async fn fill_chunk(
        &mut self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        cancel: &CancelFlag,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<()> {
        while chunk_pairs.len() < DIFF_PAGE_SIZE {
            if cancel.is_cancelled() {
                run.report.cancelled = true;
                break;
            }
            let Some(item) = self.diff.next_item().await else {
                self.hit_eof = true;
                break;
            };
            self.admit(ctx, run, item, chunk_pairs).await?;
        }
        Ok(())
    }

    /// Route one merged item: out of the filter's name scope, held, or planned.
    async fn admit(
        &mut self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        item: DiffItem,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<()> {
        let filter = &ctx.cfg.filter;
        let now_ns = ctx.scan_started_ns;
        match item {
            DiffItem::Conflict(c) => {
                // Reported out of merge order; its entries (if any) follow as `Blocked`.
                run.keep_rows.insert(&c.nfc_path);
                run.hold(&c.nfc_path);
                ctx.emitter.emit_conflict(c.clone());
                run.report.push_conflict(c);
            }
            DiffItem::Blocked { src, dst } => {
                let Some(path) = src.as_ref().or(dst.as_ref()).map(|e| e.nfc_path.clone()) else {
                    return Ok(());
                };
                self.visit(run, &path, true).await?;
                if let Some(a) = &src {
                    run.a.count_observed(a, filter, now_ns);
                }
                if let Some(b) = &dst {
                    run.b.count_observed(b, filter, now_ns);
                }
                run.hold(&path);
            }
            DiffItem::SrcOnly(a) => {
                self.admit_one_sided(ctx, run, Side::A, a, chunk_pairs)
                    .await?
            }
            DiffItem::DstOnly(b) => {
                self.admit_one_sided(ctx, run, Side::B, b, chunk_pairs)
                    .await?
            }
            DiffItem::Both { src: a, dst: b } => {
                self.visit(
                    run,
                    &a.nfc_path,
                    a.kind != EntryKind::Directory || b.kind != EntryKind::Directory,
                )
                .await?;
                let a_in = filter.matches_entry_path(&a);
                let b_in = filter.matches_entry_path(&b);
                if !a_in && !b_in {
                    run.a.protected.protect_ancestors(&a.nfc_path);
                    run.b.protected.protect_ancestors(&b.nfc_path);
                    return Ok(());
                }
                if a_in {
                    run.a.count_observed(&a, filter, now_ns);
                }
                if b_in {
                    run.b.count_observed(&b, filter, now_ns);
                }
                if a_in && b_in && attributes_admit(filter, Some(&a), Some(&b), now_ns) {
                    chunk_pairs.push((Some(a), Some(b)));
                } else {
                    // A name or attribute rule matched one side only (e.g. a fresh edit
                    // under `--min-age`): leave both sides and the baseline alone rather
                    // than overwrite or delete either.
                    run.hold(&a.nfc_path);
                }
            }
        }
        Ok(())
    }

    /// An entry listed on `side` only.
    async fn admit_one_sided(
        &mut self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        side: Side,
        e: Entry,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<()> {
        let filter = &ctx.cfg.filter;
        self.visit(run, &e.nfc_path, e.kind != EntryKind::Directory)
            .await?;
        if !filter.matches_entry_path(&e) {
            run.side_mut(side).protected.protect_ancestors(&e.nfc_path);
            return Ok(());
        }
        run.side_mut(side)
            .count_observed(&e, filter, ctx.scan_started_ns);
        if attributes_admit(filter, Some(&e), None, ctx.scan_started_ns) {
            chunk_pairs.push(match side {
                Side::A => (Some(e), None),
                Side::B => (None, Some(e)),
            });
        } else {
            run.hold(&e.nfc_path);
        }
        Ok(())
    }

    async fn visit(
        &mut self,
        run: &mut RunState<'_>,
        path: &RelPath,
        keeps_row: bool,
    ) -> Result<()> {
        self.retire_cursor
            .visit(
                path,
                keeps_row,
                &mut run.deferred_retires,
                &mut run.keep_rows,
            )
            .await
    }
}

/// A planned action and the pair it was planned for.
struct PlannedAction {
    action: BisyncAction,
    nfc_path: RelPath,
    /// Both sides hold a file at the path (a no-op counts as converged).
    both_files: bool,
}

/// What one chunk queues for execution after planning.
#[derive(Default)]
struct ChunkWork {
    mkdirs_a: BTreeMap<usize, Vec<RelPath>>,
    mkdirs_b: BTreeMap<usize, Vec<RelPath>>,
    stale_baselines: Vec<RelPath>,
    /// Copies and conflict resolutions, executed concurrently.
    transfers: Vec<BisyncAction>,
}

impl ChunkWork {
    /// Directories are created shallowest first.
    fn queue_mkdir(&mut self, side: Side, rel: RelPath) {
        let mkdirs = match side {
            Side::A => &mut self.mkdirs_a,
            Side::B => &mut self.mkdirs_b,
        };
        mkdirs.entry(rel.segments().count()).or_default().push(rel);
    }
}

/// Sizes of the files `action` copies, for the job's and the progress display's totals:
/// one per copy, three for a keep-both of a path edited on both sides (B's version to the
/// conflict path on each side, then A's version over B's).
fn planned_transfer_sizes(
    action: &BisyncAction,
    strategy: ConflictStrategy,
) -> impl Iterator<Item = u64> {
    let sizes = match action {
        BisyncAction::CopyAToB { a, .. } => [Some(a.size), None, None],
        BisyncAction::CopyBToA { b, .. } => [Some(b.size), None, None],
        BisyncAction::Conflict {
            kind: ConflictKind::TypeFlipFileOverDir | ConflictKind::TypeFlipDirOverFile,
            ..
        } => [None; 3],
        BisyncAction::Conflict { a, b, .. } => match (strategy, a, b) {
            (ConflictStrategy::PreferA, Some(ae), _) => [Some(ae.size), None, None],
            (ConflictStrategy::PreferB, _, Some(be)) => [Some(be.size), None, None],
            (ConflictStrategy::KeepBoth, Some(ae), Some(be)) => {
                [Some(be.size), Some(be.size), Some(ae.size)]
            }
            (ConflictStrategy::KeepBoth, Some(e), None)
            | (ConflictStrategy::KeepBoth, None, Some(e)) => [Some(e.size), None, None],
            _ => [None; 3],
        },
        _ => [None; 3],
    };
    sizes.into_iter().flatten()
}

pub struct BisyncEngine {
    pub(super) side_a: Arc<dyn StorageBackend>,
    pub(super) side_b: Arc<dyn StorageBackend>,
    /// The caller's journal wrapped in a [`DurabilityFence`] over both sides.
    pub(super) journal: Arc<dyn JournalStore>,
    pub(super) fence: Arc<DurabilityFence>,
    pub(super) pool: BufferPool,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) cancel: CancelFlag,
    pub(super) progress: Option<Arc<TransferProgress>>,
    pub(super) events: Option<Arc<dyn EventSink>>,
}

impl BisyncEngine {
    pub fn new(
        side_a: Arc<dyn StorageBackend>,
        side_b: Arc<dyn StorageBackend>,
        journal: Arc<dyn JournalStore>,
        pool: BufferPool,
        clock: Arc<dyn Clock>,
        cancel: CancelFlag,
    ) -> Self {
        let fence =
            DurabilityFence::new(journal, vec![side_a.clone(), side_b.clone()], clock.clone());
        Self {
            side_a,
            side_b,
            journal: fence.clone(),
            fence,
            pool,
            clock,
            cancel,
            progress: None,
            events: None,
        }
    }

    pub fn with_progress(mut self, progress: Arc<TransferProgress>) -> Self {
        self.progress = Some(progress);
        self
    }

    pub fn with_event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.events = Some(sink);
        self
    }

    fn set_phase(&self, emitter: &JobEventEmitter, phase: TransferPhase) {
        if let Some(p) = &self.progress {
            p.set_phase(phase);
        }
        emitter.emit_phase(phase);
    }

    pub(super) fn backend(&self, side: Side) -> &Arc<dyn StorageBackend> {
        match side {
            Side::A => &self.side_a,
            Side::B => &self.side_b,
        }
    }

    /// Count and emit a per-item error, then hand it back for the report.
    pub(super) fn counted_error(
        &self,
        emitter: &JobEventEmitter,
        info: TransferErrorInfo,
    ) -> TransferErrorInfo {
        if let Some(p) = &self.progress {
            p.inc_errors();
        }
        emitter.emit_error(info.clone());
        info
    }

    pub async fn run(
        &self,
        cfg: &BisyncConfig,
        index: Arc<dyn SyncDiffIndex>,
    ) -> Result<BisyncReport> {
        // One retry budget for the whole run, shared by every per-file transfer.
        let mut run_cfg = cfg.clone();
        run_cfg.run_retry_quota = Some(Arc::new(crate::engine::TokenBucketRetryQuota::default()));
        let cfg = &run_cfg;
        check_overlapping_roots(
            &self.side_a.endpoint_identity(),
            &cfg.a_prefix,
            &self.side_b.endpoint_identity(),
            &cfg.b_prefix,
            &cfg.filter,
        )?;
        crate::engine::validate_max_delete_percent(cfg.max_delete_percent)?;
        let bwlimit = self.bandwidth_limiter(cfg)?;

        let (event_guard, emitter) =
            JobEventGuard::start(&cfg.job_id, JobMode::Sync, self.events.clone());

        let mut started_job: Option<JobRecord> = None;
        let run_res = self
            .run_phases(cfg, &index, bwlimit.as_ref(), &emitter, &mut started_job)
            .await;

        match run_res {
            Ok(report) => {
                event_guard.finish(
                    report.copied_a_to_b + report.copied_b_to_a,
                    report.converged_skipped,
                    report.bytes_transferred,
                    report.errors.len(),
                    report.conflicts.len(),
                    report.cancelled,
                );
                Ok(report)
            }
            Err(err) => {
                if let Some(mut job) = started_job
                    && job.status == JobStatus::Running
                {
                    let fail_status = if err.retry == crate::error::RetryClass::Cancelled
                        || self.cancel.is_cancelled()
                    {
                        JobStatus::Paused
                    } else {
                        JobStatus::Failed
                    };
                    let _ = self.finish_job(&mut job, fail_status, cfg.dry_run).await;
                }
                event_guard.finish_err(&err);
                Err(err)
            }
        }
    }

    /// The run's bandwidth limit: the time-of-day schedule, else the fixed rate.
    fn bandwidth_limiter(&self, cfg: &BisyncConfig) -> Result<Option<Arc<BandwidthLimiter>>> {
        if let Some(ref sched) = cfg.bwlimit_schedule {
            Ok(Some(BandwidthLimiter::from_schedule_with_clock(
                sched.clone(),
                self.clock.clone(),
            )?))
        } else {
            cfg.bwlimit_bytes_per_sec
                .map(|rate| BandwidthLimiter::new_with_clock(rate, self.clock.clone()))
                .transpose()
        }
    }

    /// The phases of a run, in order. `started_job` receives the job record once it is
    /// written, so [`Self::run`] can close the job when a phase fails.
    async fn run_phases(
        &self,
        cfg: &BisyncConfig,
        index: &Arc<dyn SyncDiffIndex>,
        bwlimit: Option<&Arc<BandwidthLimiter>>,
        emitter: &JobEventEmitter,
        started_job: &mut Option<JobRecord>,
    ) -> Result<BisyncReport> {
        let now_s = self.clock.now_unix_secs();
        let scan_started_ns = self.clock.now_unix_nanos();
        let pair = self.read_pair_history(cfg).await?;
        let job = started_job.insert(self.start_job(cfg, now_s).await?);

        let a_caps = self.side_a.capabilities();
        let b_caps = self.side_b.capabilities();
        let active_ops = self.load_active_ops_for_bisync(cfg).await?;
        let mut run = RunState::new(job, cfg, pair.implicit_resync, active_ops);
        let ctx = RunCtx {
            cfg,
            pair_key: &pair.pair_key,
            resync: pair.resync,
            streaming: can_stream_merge(cfg, &pair, &a_caps, &b_caps),
            a_caps,
            b_caps,
            bwlimit,
            emitter,
            scan_started_ns,
        };

        // Phases 1 and 2: observe both sides, then plan and execute copies, conflict
        // resolutions and directories chunk by chunk. Deletes are only queued.
        let allow_deletes = if ctx.streaming {
            self.reconcile_streaming(&ctx, &pair, &mut run).await?
        } else {
            self.reconcile_indexed(&ctx, &pair, &mut run, index).await?
        };

        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        if run.report.cancelled {
            return self.pause_cancelled_run(&ctx, &pair, run).await;
        }

        self.set_phase(emitter, TransferPhase::Finalizing);

        // Flush deferred local writes on both sides, then commit the baselines held
        // back behind that flush, BEFORE Phase-3 deletes (D2 batch durability).
        if !cfg.dry_run {
            self.fence.drain().await?;
        }

        let deletes_tripped = self.enforce_delete_limits(&ctx, &mut run);

        // Phase 3: Apply deletions & retire stale baseline rows ONLY if both sides were
        // observed completely and zero errors occurred on observations & copies!
        let deleted_files = if allow_deletes
            && !deletes_tripped
            && !run.report.has_errors()
            && !run.report.cancelled
        {
            self.apply_deletes(&ctx, &mut run).await?
        } else {
            if (!allow_deletes || run.report.has_errors()) && run.planned_deletes > 0 {
                warn!("skipping bisync deletions due to observation/transfer errors");
            }
            (0, 0)
        };

        self.finish_run(&ctx, &pair, run, deleted_files).await
    }

    /// Read what the journal records about the pair and decide what its baseline rows are
    /// worth to this run. Fails when the filter rules changed since the last bisync.
    async fn read_pair_history(&self, cfg: &BisyncConfig) -> Result<PairHistory> {
        let pair_key = make_prefixed_pair_key(
            &self.side_a.endpoint_identity(),
            &cfg.a_prefix,
            &self.side_b.endpoint_identity(),
            &cfg.b_prefix,
        );
        let prev = self.journal.get_bisync_state(&pair_key).await?;
        // Baseline rows are a three-way merge base only once a bisync of this pair has
        // completed (one-way `copy`/`sync` runs share the pair key and write rows they
        // never retire). Without one, or after a resync that did not complete, the run
        // is a union merge like `--resync`.
        let prev_resync_pending = prev
            .as_ref()
            .is_some_and(|prev| is_resync_pending(&prev.filter_hash));
        let implicit_resync = !cfg.resync && (prev.is_none() || prev_resync_pending);
        let resync = cfg.resync || implicit_resync;
        let has_existing_baselines = if cfg.resync || cfg.force_empty_side {
            false
        } else {
            !self
                .journal
                .next_baseline_page(&pair_key, None, 1)
                .await?
                .is_empty()
        };
        let cur_filter_hash = cfg.filter.fingerprint_sha256();
        if !resync
            && let Some(ref prev) = prev
            && prev.filter_hash != cur_filter_hash
        {
            return Err(Error::precondition_failed(
                "bisync filter rules changed since last sync; re-run with --resync to rebuild baseline safely",
            ));
        }
        // Pair state written before this run completes cleanly: a resync stays pending
        // until then, so an interrupted one is redone rather than trusted.
        let interim_filter_hash = pair_state_filter_hash(cur_filter_hash, resync);
        if implicit_resync {
            tracing::info!(
                pair_key = %pair_key,
                "no completed bisync recorded for this pair: merging both sides like --resync (no deletions)"
            );
        }
        Ok(PairHistory {
            pair_key,
            prev,
            implicit_resync,
            resync,
            has_existing_baselines,
            interim_filter_hash,
        })
    }

    /// Record the job as running (not in a dry run).
    async fn start_job(&self, cfg: &BisyncConfig, now_s: i64) -> Result<JobRecord> {
        let job = JobRecord {
            job_id: cfg.job_id.clone(),
            mode: JobMode::Sync,
            src_spec: cfg.a_spec.clone(),
            dst_spec: cfg.b_spec.clone(),
            status: JobStatus::Running,
            files_total: 0,
            files_done: 0,
            bytes_total: 0,
            bytes_done: 0,
            created_at: now_s,
            updated_at: now_s,
            options_json: None,
            resume_cursor: None,
        };
        if !cfg.dry_run {
            self.journal.upsert_job(&job).await?;
        }
        Ok(job)
    }

    /// Phases 1 and 2 over ordered listings (S3/GCS/Azure): one zero-disk streaming merge
    /// of both listings, planned and executed chunk by chunk as it goes. Returns whether
    /// Phase 3 may delete: the merge reached its end with both listings complete and
    /// nothing failed.
    async fn reconcile_streaming(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: &mut RunState<'_>,
    ) -> Result<bool> {
        let cfg = ctx.cfg;
        self.set_phase(ctx.emitter, TransferPhase::Observing);
        let mut merge = self.start_streaming_merge(ctx).await?;

        // No chunk is executed before the empty-side guard is cleared (see
        // `clear_streaming_empty_side_guard`).
        let mut guard_cleared = !pair.needs_empty_side_guard(cfg);
        let mut early_state_persisted = false;
        let mut mutated = false;
        let mut chunk_pairs: Vec<(Option<Entry>, Option<Entry>)> =
            Vec::with_capacity(DIFF_PAGE_SIZE);
        loop {
            if self.cancel.is_cancelled() {
                run.report.cancelled = true;
                break;
            }
            chunk_pairs.clear();
            merge
                .fill_chunk(ctx, run, &self.cancel, &mut chunk_pairs)
                .await?;
            if run.report.cancelled {
                break;
            }

            // Unknown is not absent: once a side's listing failed, every item yielded
            // since may stand for a path that side simply did not report.
            if !merge.diff.src_complete() || !merge.diff.dst_complete() {
                let err = self.incomplete_stream_error(ctx, &mut merge.diff, !mutated);
                return Err(self.fail_job(run.job, cfg.dry_run, err).await);
            }

            let has_work = !chunk_pairs.is_empty() || !run.held.is_empty();
            if !guard_cleared && has_work {
                if !self
                    .clear_streaming_empty_side_guard(ctx, pair, run, merge.hit_eof, mutated)
                    .await?
                {
                    // Cancelled while probing a side.
                    break;
                }
                guard_cleared = true;
            }

            if guard_cleared && has_work {
                let (obs_a, obs_b) = (run.a.observed_files, run.b.observed_files);
                if !early_state_persisted && !cfg.dry_run && pair.resync && (obs_a > 0 || obs_b > 0)
                {
                    // Persisted before the first mutation, so an interrupted first run
                    // still arms the empty-side guard and is resynced, not trusted.
                    self.journal
                        .upsert_bisync_state(&pair.interim_state(
                            obs_a,
                            obs_b,
                            self.clock.now_unix_secs(),
                        ))
                        .await?;
                    early_state_persisted = true;
                }
                mutated = true;
                self.process_bisync_chunk(ctx, run, &mut chunk_pairs)
                    .await?;
            }
            if merge.hit_eof || run.report.cancelled {
                break;
            }
        }

        if let Some(p) = &self.progress {
            p.set_totals_discovered(true);
        }
        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        // Only a merge that reached its end with both listings complete observed
        // both sides (the loop aborts on an incomplete listing).
        let complete = merge.hit_eof && !run.report.cancelled;
        run.report.a_observation_complete = complete;
        run.report.b_observation_complete = complete;
        if complete {
            if let Err(e) = pair.check_empty_side(cfg, run.a.observed_files, run.b.observed_files) {
                return Err(self.fail_job(run.job, cfg.dry_run, e).await);
            }
            if !run.report.has_errors() {
                merge
                    .retire_cursor
                    .finish(&mut run.deferred_retires)
                    .await?;
            }
        }
        Ok(complete && !run.report.has_errors())
    }

    /// Start the merge of both listings, pruned by the filter's name rules.
    async fn start_streaming_merge<'s>(&'s self, ctx: &RunCtx<'s>) -> Result<StreamingMerge<'s>> {
        let cfg = ctx.cfg;
        let dir_pruner = ListOptions::recursive()
            .with_filter_pruning(&cfg.filter, &RelPath::root())
            .dir_pruner()
            .cloned();
        // Never plan an entry at a path a same-side collision was reported for: the
        // colliding side yields nothing there, so its peer would look one-sided.
        let diff = StreamingMergeDiffSource::start(
            self.side_a.clone(),
            cfg.a_prefix.clone(),
            self.side_b.clone(),
            cfg.b_prefix.clone(),
            None,
            dir_pruner.clone(),
            dir_pruner,
            self.cancel.clone(),
        )
        .await?
        .with_conflict_blocking();
        if let Some(p) = &self.progress {
            p.set_totals_discovered(diff.totals_known_immediately());
        }
        Ok(StreamingMerge {
            diff,
            // Stale baseline rows (paths neither listing reports) are collected into
            // `deferred_retires` and deleted in Phase 3 of a clean run only.
            retire_cursor: BaselineRetireCursor::new(
                &self.journal,
                ctx.pair_key,
                &cfg.filter,
                !cfg.dry_run,
            ),
            hit_eof: false,
        })
    }

    /// Pre-mutation empty-side disaster guard of a streaming run (O(1) RAM). Do NOT
    /// execute any Phase 2 mutations (`process_bisync_chunk`) until either:
    /// - Both sides are proven to contain >= 1 post-filter `File`, OR
    /// - EOF/probe proves BOTH sides have 0 matching files (0 & 0 is allowed).
    ///
    /// If one side has 0 matching files and the other has >= 1 (even when filters
    /// exclude Page 1 files or Page 1 had >1,000 empty directory markers), abort cleanly
    /// with zero mutations! Returns `false` when the run was cancelled during a probe.
    async fn clear_streaming_empty_side_guard(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: &mut RunState<'_>,
        hit_eof: bool,
        mutated: bool,
    ) -> Result<bool> {
        let cfg = ctx.cfg;
        let (obs_a, obs_b) = (run.a.observed_files, run.b.observed_files);
        if obs_a > 0 && obs_b > 0 {
            return Ok(true);
        }
        let (files_a, files_b) = if hit_eof {
            (obs_a, obs_b)
        } else {
            // First chunk filled while at least one side has not yet yielded a matching
            // file (e.g. wiped side or >1,000 leading empty dir markers). Probe ONLY the
            // zero-file side(s) in O(1) RAM, short-circuiting on the first matching file
            // before executing any mutation!
            let mut found = [obs_a > 0, obs_b > 0];
            for (i, side) in [Side::A, Side::B].into_iter().enumerate() {
                if found[i] {
                    continue;
                }
                match backend_has_any_matching_file(
                    self.backend(side),
                    ctx.prefix(side),
                    &cfg.filter,
                    ctx.scan_started_ns,
                    &self.cancel,
                )
                .await
                {
                    Ok(has) => found[i] = has,
                    Err(e) if e.is_cancelled() || self.cancel.is_cancelled() => {
                        run.report.cancelled = true;
                        return Ok(false);
                    }
                    Err(e) => {
                        let info = TransferErrorInfo::from_error(None, &e);
                        ctx.emitter.emit_error(info.clone());
                        let err = incomplete_side_error(
                            side.label(),
                            ctx.spec(side),
                            e.kind == ErrorKind::NotFound,
                            Some(&info),
                            !mutated,
                        );
                        return Err(self.fail_job(run.job, cfg.dry_run, err).await);
                    }
                }
            }
            (u64::from(found[0]), u64::from(found[1]))
        };
        if let Err(e) = pair.check_empty_side(cfg, files_a, files_b) {
            return Err(self.fail_job(run.job, cfg.dry_run, e).await);
        }
        Ok(true)
    }

    /// The error for a streaming run whose listing turned out incomplete; the listing
    /// errors are reported as events.
    fn incomplete_stream_error(
        &self,
        ctx: &RunCtx<'_>,
        diff: &mut StreamingMergeDiffSource,
        nothing_changed: bool,
    ) -> Error {
        let (a_errors, b_errors) = diff.drain_errors_by_side();
        for info in a_errors.iter().chain(b_errors.iter()) {
            if let Some(p) = &self.progress {
                p.inc_errors();
            }
            ctx.emitter.emit_error(info.clone());
        }
        if !diff.src_complete() {
            incomplete_side_error(
                "A",
                &ctx.cfg.a_spec,
                diff.src_root_missing(),
                a_errors.first(),
                nothing_changed,
            )
        } else {
            incomplete_side_error(
                "B",
                &ctx.cfg.b_spec,
                diff.dst_root_missing(),
                b_errors.first(),
                nothing_changed,
            )
        }
    }

    /// Phases 1 and 2 over any listings: list both sides completely into `index`, then
    /// plan and execute the index page by page. Returns whether Phase 3 may delete:
    /// nothing failed. A run cancelled while listing returns with `report.cancelled` set.
    async fn reconcile_indexed(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: &mut RunState<'_>,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> Result<bool> {
        let cfg = ctx.cfg;
        // Phase 1: Concurrently observe both sides into adaptive hybrid SyncDiffIndex.
        self.set_phase(ctx.emitter, TransferPhase::Observing);
        let (obs_a, obs_b) = tokio::join!(
            self.observe(ctx, Side::A, index),
            self.observe(ctx, Side::B, index),
        );
        for info in obs_a.errors.iter().chain(obs_b.errors.iter()) {
            if let Some(p) = &self.progress {
                p.inc_errors();
            }
            ctx.emitter.emit_error(info.clone());
        }

        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
            return Ok(false);
        }

        // Unknown is not absent: a side that was not listed completely (a failed or
        // partial listing, a root that does not exist) aborts the run before Phase 2,
        // so nothing is copied, resolved, created or recorded on its account.
        for (obs, side) in [(&obs_a, Side::A), (&obs_b, Side::B)] {
            if !obs.complete {
                let err = incomplete_side_error(
                    side.label(),
                    ctx.spec(side),
                    obs.root_missing,
                    obs.errors.first(),
                    true,
                );
                return Err(self.fail_job(run.job, cfg.dry_run, err).await);
            }
        }
        run.a.protected = obs_a.protected;
        run.b.protected = obs_b.protected;
        run.a.observed_files = obs_a.files;
        run.b.observed_files = obs_b.files;
        run.report.a_observation_complete = true;
        run.report.b_observation_complete = true;
        run.listed_paths = Some(ListedPaths::merge(obs_a.listed, obs_b.listed));

        let (obs_a, obs_b) = (run.a.observed_files, run.b.observed_files);
        if let Err(e) = pair.check_empty_side(cfg, obs_a, obs_b) {
            return Err(self.fail_job(run.job, cfg.dry_run, e).await);
        }

        let blocked_paths = self.report_index_conflicts(ctx, run, index).await?;

        // Persist the pair state right after Phase 1 observation (before Phase 2
        // transfers start) so an interrupted first run never leaves the empty-side
        // guard unarmed on the next run, and an interrupted resync is redone.
        if !cfg.dry_run && pair.resync && (obs_a > 0 || obs_b > 0) {
            self.journal
                .upsert_bisync_state(&pair.interim_state(obs_a, obs_b, self.clock.now_unix_secs()))
                .await?;
        }

        self.reconcile_index_pages(ctx, run, index, &blocked_paths)
            .await?;
        Ok(!run.report.has_errors())
    }

    /// Finish the index and report the collisions it found (duplicate, NFC or case
    /// twins). Their paths are blocked: held on both sides, never planned.
    async fn report_index_conflicts(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> Result<HashSet<RelPath>> {
        let both_case_sensitive = ctx.a_caps.case_sensitive && ctx.b_caps.case_sensitive;
        let index_conflicts = index
            .finalize_and_detect_conflicts(both_case_sensitive)
            .await?;
        let blocked_paths: HashSet<RelPath> =
            index_conflicts.iter().map(|c| c.nfc_path.clone()).collect();
        for c in index_conflicts {
            ctx.emitter.emit_conflict(c.clone());
            run.report.push_conflict(c);
        }
        Ok(blocked_paths)
    }

    /// Phase 2 (indexed): Stream Pass A (every A entry with its B peer) and Pass B
    /// (entries on B only) in bounded 512-row chunks (O(chunk) RAM!). A blocked path, or
    /// one whose entry fails an attribute rule on either side, is held, not planned.
    async fn reconcile_index_pages(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        index: &Arc<dyn SyncDiffIndex>,
        blocked_paths: &HashSet<RelPath>,
    ) -> Result<()> {
        let mut chunk_pairs: Vec<(Option<Entry>, Option<Entry>)> =
            Vec::with_capacity(DIFF_PAGE_SIZE);
        for dst_only_pass in [false, true] {
            let mut after = 0i64;
            loop {
                if self.cancel.is_cancelled() {
                    run.report.cancelled = true;
                }
                if run.report.cancelled {
                    break;
                }
                let page = if dst_only_pass {
                    index.next_dst_only_page(after, DIFF_PAGE_SIZE).await?
                } else {
                    index.next_src_page(after, DIFF_PAGE_SIZE).await?
                };
                if page.is_empty() {
                    break;
                }
                chunk_pairs.clear();
                for row in page {
                    after = row.row_id;
                    let (a, b) = if dst_only_pass {
                        (None, row.dst)
                    } else {
                        match row.src {
                            Some(a) => (Some(a), row.dst),
                            None => continue,
                        }
                    };
                    let Some(path) = a.as_ref().or(b.as_ref()).map(|e| e.nfc_path.clone()) else {
                        continue;
                    };
                    if blocked_paths.contains(&path)
                        || !attributes_admit(
                            &ctx.cfg.filter,
                            a.as_ref(),
                            b.as_ref(),
                            ctx.scan_started_ns,
                        )
                    {
                        run.hold(&path);
                        continue;
                    }
                    chunk_pairs.push((a, b));
                }
                if !chunk_pairs.is_empty() || !run.held.is_empty() {
                    self.process_bisync_chunk(ctx, run, &mut chunk_pairs)
                        .await?;
                }
            }
        }
        Ok(())
    }

    /// Pause a cancelled run. Nothing is deleted.
    async fn pause_cancelled_run(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: RunState<'_>,
    ) -> Result<BisyncReport> {
        self.persist_pending_resync(ctx, pair, &run).await;
        run.job.bytes_done = run.report.bytes_transferred;
        self.finish_job(run.job, JobStatus::Paused, ctx.cfg.dry_run)
            .await?;
        Ok(run.report)
    }

    /// A resync that did not complete cleanly but created files records the pair state
    /// with them counted, still `resync-pending:` (best effort).
    async fn persist_pending_resync(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        run: &RunState<'_>,
    ) {
        let (created_a, created_b) = (run.a.created_files, run.b.created_files);
        if !ctx.cfg.dry_run && pair.resync && (created_a > 0 || created_b > 0) {
            let _ = self
                .journal
                .upsert_bisync_state(&pair.interim_state(
                    run.a.observed_files.saturating_add(created_a),
                    run.b.observed_files.saturating_add(created_b),
                    self.clock.now_unix_secs(),
                ))
                .await;
        }
    }

    /// Enforce `--max-delete` (explicit count or default percentage) circuit breaker
    /// BEFORE performing any deletion! A trip is reported as an error, which keeps Phase 3
    /// from running. Returns whether it tripped.
    fn enforce_delete_limits(&self, ctx: &RunCtx<'_>, run: &mut RunState<'_>) -> bool {
        let Some(msg) = delete_limit_breach(ctx.cfg, run) else {
            return false;
        };
        let err = Error::precondition_failed(msg.clone());
        let info = TransferErrorInfo::from_error_with_message(None, &err, msg);
        run.report.push_error(self.counted_error(ctx.emitter, info));
        true
    }

    /// Phase 3: delete what the run planned, side A then side B, then retire the baseline
    /// rows of files gone from both sides. Returns the files deleted on each side.
    async fn apply_deletes(&self, ctx: &RunCtx<'_>, run: &mut RunState<'_>) -> Result<(u64, u64)> {
        let (deleted_a, deleted_files_a) = self
            .execute_side_delete_logs(
                ctx,
                Side::A,
                run.a.deletes.take(),
                &run.a.protected,
                &mut run.report,
            )
            .await?;
        run.report.deleted_on_a += deleted_a;

        let mut deleted_files_b = 0;
        if !run.report.cancelled {
            let (deleted_b, del_files_b) = self
                .execute_side_delete_logs(
                    ctx,
                    Side::B,
                    run.b.deletes.take(),
                    &run.b.protected,
                    &mut run.report,
                )
                .await?;
            run.report.deleted_on_b += deleted_b;
            deleted_files_b = del_files_b;
        }

        if !ctx.cfg.dry_run && !run.report.cancelled && !run.report.has_errors() {
            self.retire_stale_baselines(ctx, run).await?;
        }
        Ok((deleted_files_a, deleted_files_b))
    }

    /// Retire the baseline rows of files gone from both sides (clean runs only): on the
    /// indexed path the rows no listing reported, on the streaming path the rows the merge
    /// collected.
    async fn retire_stale_baselines(&self, ctx: &RunCtx<'_>, run: &mut RunState<'_>) -> Result<()> {
        if let Some(listed) = &run.listed_paths {
            self.retire_unlisted_baselines(ctx.pair_key, listed, &run.keep_rows, &ctx.cfg.filter)
                .await
        } else if !run.deferred_retires.is_empty() {
            let log = std::mem::replace(&mut run.deferred_retires, DeleteSpillLog::new(None));
            self.retire_deferred_baselines(ctx.pair_key, log, &run.keep_rows, &mut run.report)
                .await
        } else {
            Ok(())
        }
    }

    /// Retire every baseline row of the pair whose path neither listing reported (a file
    /// deleted on both sides), within the filter's name scope. Indexed path, clean runs only.
    async fn retire_unlisted_baselines(
        &self,
        pair_key: &str,
        listed: &ListedPaths,
        keep: &KeepRows,
        filter: &FilterSet,
    ) -> Result<()> {
        if listed.overflowed || keep.overflowed {
            return Ok(());
        }
        let mut after: Option<String> = None;
        let mut stale: Vec<RelPath> = Vec::new();
        loop {
            if self.cancel.is_cancelled() {
                return Ok(());
            }
            let page = match self
                .journal
                .next_baseline_page(pair_key, after.as_deref(), DIFF_PAGE_SIZE)
                .await
            {
                Ok(page) => page,
                Err(e) if e.kind == ErrorKind::Unsupported => {
                    warn!("journal cannot page baselines; stale bisync baselines are kept");
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            let Some(last) = page.last() else {
                return Ok(());
            };
            after = Some(last.nfc_path.as_str().to_string());
            stale.clear();
            for row in page {
                if row.kind == EntryKind::File
                    && !listed.contains(&row.nfc_path)
                    && !keep.contains(&row.nfc_path)
                    && in_name_scope(filter, &row.nfc_path)
                {
                    stale.push(row.nfc_path);
                }
            }
            if !stale.is_empty() {
                self.journal
                    .delete_baselines_batch(pair_key, &stale)
                    .await?;
            }
        }
    }

    /// Retire the baseline rows a streaming run collected ([`BaselineRetireCursor`]),
    /// except the rows it keeps ([`KeepRows`]). Clean runs only.
    async fn retire_deferred_baselines(
        &self,
        pair_key: &str,
        log: DeleteSpillLog,
        keep: &KeepRows,
        report: &mut BisyncReport,
    ) -> Result<()> {
        let mut reader = log.into_reader_async().await?;
        let mut raw_chunk = Vec::with_capacity(DIFF_PAGE_SIZE);
        let mut keys = Vec::with_capacity(DIFF_PAGE_SIZE);
        while reader
            .next_chunk_async(DIFF_PAGE_SIZE, &mut raw_chunk)
            .await?
            > 0
        {
            if self.cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            keys.clear();
            for item in raw_chunk.drain(..) {
                if !keep.contains(&item.nfc_path) {
                    keys.push(item.nfc_path);
                }
            }
            if !keys.is_empty() {
                self.journal.delete_baselines_batch(pair_key, &keys).await?;
            }
        }
        Ok(())
    }

    /// Close the run: the job's final status and, for a clean run, the pair state that
    /// makes the pair's baselines a merge base for the next run.
    async fn finish_run(
        &self,
        ctx: &RunCtx<'_>,
        pair: &PairHistory,
        mut run: RunState<'_>,
        (deleted_files_a, deleted_files_b): (u64, u64),
    ) -> Result<BisyncReport> {
        let cfg = ctx.cfg;
        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        let status = if run.report.cancelled {
            JobStatus::Paused
        } else if run.report.has_errors() {
            JobStatus::Failed
        } else if run.report.has_conflicts() {
            JobStatus::CompletedWithConflicts
        } else {
            JobStatus::Completed
        };
        run.job.bytes_done = run.report.bytes_transferred;
        self.finish_job(run.job, status, cfg.dry_run).await?;
        let report = &run.report;
        if !cfg.dry_run
            && !report.cancelled
            && !report.has_errors()
            && report.a_observation_complete
            && report.b_observation_complete
        {
            // A clean run: every baseline row of the pair is now trustworthy (a resync
            // dropped or rewrote every row it did not confirm and retired the rest),
            // unless retirement had to be skipped past its memory bound.
            let retire_skipped =
                run.keep_rows.overflowed || run.listed_paths.as_ref().is_some_and(|l| l.overflowed);
            let final_a_files = run
                .a
                .observed_files
                .saturating_add(run.a.created_files)
                .saturating_sub(deleted_files_a);
            let final_b_files = run
                .b
                .observed_files
                .saturating_add(run.b.created_files)
                .saturating_sub(deleted_files_b);
            self.journal
                .upsert_bisync_state(&BisyncPairState {
                    pair_key: pair.pair_key.clone(),
                    filter_hash: pair_state_filter_hash(
                        cfg.filter.fingerprint_sha256(),
                        pair.resync && retire_skipped,
                    ),
                    last_a_files: final_a_files,
                    last_b_files: final_b_files,
                    updated_at: self.clock.now_unix_secs(),
                })
                .await?;
        } else {
            self.persist_pending_resync(ctx, pair, &run).await;
        }
        self.set_phase(ctx.emitter, TransferPhase::Completed);
        Ok(run.report)
    }

    /// Plan and immediately execute one bounded `<= 512`-item chunk of bisync pairs,
    /// keeping work queues strictly `O(chunk)` in RAM while buffering deletions into
    /// hybrid [`SideDeleteLogs`] until Phase 3 completeness + `--max-delete` checks pass.
    ///
    /// `run.held` lists paths left alone this run (see [`RunState::hold`]).
    async fn process_bisync_chunk(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let planned = self.plan_chunk(ctx, run, chunk_pairs).await?;
        let mut work = ChunkWork::default();
        for planned_action in planned {
            self.classify_planned_action(ctx, run, &mut work, planned_action)
                .await?;
        }

        if !work.stale_baselines.is_empty() && !cfg.dry_run {
            if ctx.streaming {
                for rel in work.stale_baselines {
                    run.deferred_retires
                        .push_async(DeleteTarget {
                            backend_path: BackendPath::from_rel(rel.clone()),
                            nfc_path: rel,
                            kind: EntryKind::File,
                            expected_version: None,
                        })
                        .await?;
                }
            } else {
                let _ = self
                    .journal
                    .delete_baselines_batch(ctx.pair_key, &work.stale_baselines)
                    .await;
            }
        }

        if !work.mkdirs_a.is_empty() || !work.mkdirs_b.is_empty() {
            self.set_phase(ctx.emitter, TransferPhase::CreatingDirs);
            self.execute_mkdirs_by_depth(ctx, Side::A, work.mkdirs_a, &mut run.report)
                .await?;
            if !run.report.cancelled {
                self.execute_mkdirs_by_depth(ctx, Side::B, work.mkdirs_b, &mut run.report)
                    .await?;
            }
        }

        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        if run.report.cancelled || work.transfers.is_empty() {
            return Ok(());
        }
        self.count_planned_transfers(cfg, run.job, &work.transfers);
        self.execute_chunk_transfers(ctx, run, work.transfers).await
    }

    /// Plan every pair of the chunk against its baseline row.
    ///
    /// Under `resync` the pair's baseline rows are not a merge base: a row is only used
    /// when both sides still match it (the file is unchanged on both since it was
    /// recorded), and every other row of the chunk's paths and held paths is dropped
    /// before anything is executed, so a row written before the resync can never be
    /// trusted later.
    async fn plan_chunk(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        chunk_pairs: &mut Vec<(Option<Entry>, Option<Entry>)>,
    ) -> Result<Vec<PlannedAction>> {
        let paths: Vec<RelPath> = chunk_pairs
            .iter()
            .filter_map(|(a, b)| a.as_ref().or(b.as_ref()).map(|e| e.nfc_path.clone()))
            .collect();
        let mut baselines = if paths.is_empty() {
            HashMap::new()
        } else {
            self.journal
                .get_baselines_batch(ctx.pair_key, &paths)
                .await?
        };
        let tol_ns = ctx
            .a_caps
            .effective_mtime_tolerance(&ctx.b_caps)
            .as_nanos()
            .min(i64::MAX as u128) as i64;

        let mut untrusted_rows: Vec<RelPath> = Vec::new();
        let mut planned = Vec::with_capacity(chunk_pairs.len());
        for (a_opt, b_opt) in chunk_pairs.drain(..) {
            let nfc_path = match (&a_opt, &b_opt) {
                (Some(a), _) => a.nfc_path.clone(),
                (None, Some(b)) => b.nfc_path.clone(),
                (None, None) => continue,
            };
            let mut base = baselines.remove(&nfc_path);
            if ctx.resync
                && let Some(o) = &base
            {
                let witnessed = matches!(
                    (&a_opt, &b_opt),
                    (Some(a), Some(b))
                        if a.kind == EntryKind::File
                            && b.kind == EntryKind::File
                            && a_matches_baseline(a, o, tol_ns)
                            && b_matches_baseline(b, o, tol_ns)
                );
                if !witnessed {
                    untrusted_rows.push(nfc_path.clone());
                    base = None;
                }
            }
            let both_files = a_opt.as_ref().is_some_and(|a| a.kind == EntryKind::File)
                && b_opt.as_ref().is_some_and(|b| b.kind == EntryKind::File);
            // Deletes are only queued here; Phase 3 decides whether they run.
            let action = plan_three_tree(
                a_opt.as_ref(),
                b_opt.as_ref(),
                base.as_ref(),
                &ctx.a_caps,
                &ctx.b_caps,
                true,
            );
            let action = self.force_copy_if_integrity_marked(
                action,
                a_opt.as_ref(),
                b_opt.as_ref(),
                &nfc_path,
                &run.active_ops,
            );
            planned.push(PlannedAction {
                action,
                nfc_path,
                both_files,
            });
        }
        if ctx.resync {
            untrusted_rows.append(&mut run.held);
        }
        run.held.clear();
        if !ctx.cfg.dry_run && !untrusted_rows.is_empty() {
            self.journal
                .delete_baselines_batch(ctx.pair_key, &untrusted_rows)
                .await?;
        }
        Ok(planned)
    }

    /// Act on a planned action right away (converged pairs, queued deletes) or queue it
    /// for this chunk's directory or transfer step.
    async fn classify_planned_action(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        work: &mut ChunkWork,
        planned: PlannedAction,
    ) -> Result<()> {
        let cfg = ctx.cfg;
        let PlannedAction {
            action,
            nfc_path,
            both_files,
        } = planned;
        match action {
            BisyncAction::Noop => {
                if both_files {
                    if !cfg.dry_run
                        && let Some(ops) = run.active_ops.remove(&nfc_path)
                    {
                        self.retire_bisync_ops(ops, false).await?;
                    }
                    run.report.converged_skipped += 1;
                    if let Some(p) = &self.progress {
                        p.add_planned_skip();
                    }
                }
            }
            BisyncAction::ConvergedUpdateBaseline { a, b } => {
                if !cfg.dry_run
                    && let Some(redo) = self
                        .distrust_unflushed_convergence(cfg, &a, &b, &mut run.active_ops)
                        .await?
                {
                    work.transfers.push(redo);
                    return Ok(());
                }
                run.report.converged_skipped += 1;
                if let Some(p) = &self.progress {
                    p.add_planned_skip();
                }
                if !cfg.dry_run {
                    let rec = make_bisync_baseline(ctx.pair_key, &a, &b, &self.clock);
                    let retire_op_id = match run.active_ops.remove(&a.nfc_path) {
                        Some(ops) => self.retire_bisync_ops(ops, true).await?,
                        None => None,
                    };
                    self.journal
                        .commit_verified_transfer(
                            retire_op_id.as_deref(),
                            Some(&rec),
                            &cfg.job_id,
                            0,
                        )
                        .await?;
                }
                ctx.emitter
                    .emit_file_completed(FileTransferResult::skipped(a.nfc_path.as_str(), false));
            }
            BisyncAction::RetireStaleBaseline(rel) => {
                if !cfg.dry_run {
                    work.stale_baselines.push(rel);
                }
            }
            BisyncAction::MkdirOnA(rel) => work.queue_mkdir(Side::A, rel),
            BisyncAction::MkdirOnB(rel) => work.queue_mkdir(Side::B, rel),
            BisyncAction::DeleteOnA(e) => run.plan_delete(Side::A, e, cfg.max_delete).await?,
            BisyncAction::DeleteOnB(e) => run.plan_delete(Side::B, e, cfg.max_delete).await?,
            other => work.transfers.push(other),
        }
        Ok(())
    }

    /// Add the copies of `transfers` to the job's and the progress display's totals.
    fn count_planned_transfers(
        &self,
        cfg: &BisyncConfig,
        job: &mut JobRecord,
        transfers: &[BisyncAction],
    ) {
        for size in transfers
            .iter()
            .flat_map(|action| planned_transfer_sizes(action, cfg.conflict_strategy))
        {
            job.files_total += 1;
            job.bytes_total = job.bytes_total.saturating_add(size);
            if let Some(p) = &self.progress {
                p.add_planned_file(size);
            }
        }
    }

    /// Execute the chunk's copies and conflict resolutions concurrently and fold each
    /// outcome into the run as it completes.
    async fn execute_chunk_transfers(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        transfers: Vec<BisyncAction>,
    ) -> Result<()> {
        self.set_phase(ctx.emitter, TransferPhase::Transferring);
        let track_reverse_ops = !ctx.cfg.dry_run && !run.active_ops.is_empty();
        let a_ep = track_reverse_ops.then(|| self.side_a.endpoint_identity());
        let b_ep = track_reverse_ops.then(|| self.side_b.endpoint_identity());
        let mut outcomes = futures::stream::iter(transfers)
            .map(|action| {
                let copy_meta = if track_reverse_ops {
                    match &action {
                        BisyncAction::CopyAToB { a, .. } => {
                            Some((a.nfc_path.clone(), b_ep.clone().unwrap_or_default()))
                        }
                        BisyncAction::CopyBToA { b, .. } => {
                            Some((b.nfc_path.clone(), a_ep.clone().unwrap_or_default()))
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                async move {
                    let res = self.execute_work_action(ctx, action).await;
                    (copy_meta, res)
                }
            })
            .buffer_unordered(ctx.copy_concurrency());

        while let Some((copy_meta, res)) = outcomes.next().await {
            self.apply_work_outcome(ctx, run, copy_meta, res?).await?;
        }
        if self.cancel.is_cancelled() {
            run.report.cancelled = true;
        }
        Ok(())
    }

    /// Fold one executed action into the run: counters and records, the operations the
    /// copy made obsolete, a keep-both copy's baseline kept out of retirement, and the
    /// delete a prefer-a / prefer-b resolution queues. `copy_meta` names a plain copy's
    /// path and the endpoint it wrote to.
    async fn apply_work_outcome(
        &self,
        ctx: &RunCtx<'_>,
        run: &mut RunState<'_>,
        copy_meta: Option<(RelPath, String)>,
        out: BisyncWorkOutcome,
    ) -> Result<()> {
        let report = &mut run.report;
        if out.cancelled {
            report.cancelled = true;
        }
        if !out.cancelled
            && out.errors.is_empty()
            && let Some((rel, committed_dst_ep)) = copy_meta
            && let Some(ops) = run.active_ops.remove(&rel)
        {
            let reverse_ops: Vec<_> = ops
                .into_iter()
                .filter(|op| op.dst_endpoint != committed_dst_ep)
                .collect();
            if !reverse_ops.is_empty() {
                self.retire_bisync_ops(reverse_ops, false).await?;
            }
        }
        report.copied_a_to_b += out.copied_a_to_b;
        report.copied_b_to_a += out.copied_b_to_a;
        run.a.created_files += out.created_on_a;
        run.b.created_files += out.created_on_b;
        run.job.files_done = run.job.files_done.saturating_add(out.files_done);
        report.bytes_transferred = report
            .bytes_transferred
            .saturating_add(out.bytes_transferred);
        report.conflicts_resolved += out.conflicts_resolved;
        for record in out.records {
            report.push_action(record);
        }
        if let Some(c) = out.conflict {
            report.push_conflict(c);
        }
        if let Some(copy) = &out.conflict_copy {
            // Neither listing reported it: keep its fresh baseline out of retirement.
            run.keep_rows.insert(copy);
        }
        for err in out.errors {
            report.push_error(err);
        }
        if let Some(da) = out.extra_delete_a {
            run.plan_delete(Side::A, da, ctx.cfg.max_delete).await?;
        }
        if let Some(db) = out.extra_delete_b {
            run.plan_delete(Side::B, db, ctx.cfg.max_delete).await?;
        }
        Ok(())
    }

    async fn load_active_ops_for_bisync(&self, cfg: &BisyncConfig) -> Result<ActiveOps> {
        if cfg.dry_run {
            return Ok(HashMap::new());
        }
        let ops = self.journal.list_active_operations().await?;
        if ops.is_empty() {
            return Ok(HashMap::new());
        }
        let a_ep = self.side_a.endpoint_identity();
        let b_ep = self.side_b.endpoint_identity();
        let mut map: ActiveOps = HashMap::new();
        for op in ops {
            let rel_opt = if op.src_endpoint == a_ep && op.dst_endpoint == b_ep {
                op.dst_nfc_path.strip_prefix(&cfg.b_prefix)
            } else if op.src_endpoint == b_ep && op.dst_endpoint == a_ep {
                op.dst_nfc_path.strip_prefix(&cfg.a_prefix)
            } else {
                None
            };
            if let Some(rel) = rel_opt
                && !rel.is_root()
            {
                map.entry(rel).or_default().push(op);
            }
        }
        Ok(map)
    }

    /// A path with an [`crate::state::OperationState::IntegrityFailed`] marker holds
    /// corrupt bytes on the marker's destination side. While that side still holds the
    /// recorded corrupt object, the path is never treated as in sync (no baseline over it)
    /// and the corrupt copy is never propagated: it is re-copied from the good side.
    fn force_copy_if_integrity_marked(
        &self,
        action: BisyncAction,
        a: Option<&Entry>,
        b: Option<&Entry>,
        nfc_path: &RelPath,
        active_ops: &ActiveOps,
    ) -> BisyncAction {
        let Some(marker) = active_ops.get(nfc_path).and_then(|ops| {
            ops.iter()
                .find(|o| o.state == crate::state::OperationState::IntegrityFailed)
        }) else {
            return action;
        };
        let (Some(a), Some(b)) = (a, b) else {
            return action;
        };
        if a.kind != EntryKind::File || b.kind != EntryKind::File {
            return action;
        }
        let corrupt_on_b = marker.dst_endpoint == self.side_b.endpoint_identity();
        let corrupt = if corrupt_on_b { b } else { a };
        if !crate::state::integrity_marker_matches(marker, corrupt) {
            // The corrupt object was replaced since (e.g. edited by the user): plan normally.
            return action;
        }
        tracing::warn!(path = %nfc_path, "bisync side holds bytes that failed checksum verification; re-copying from the other side");
        if corrupt_on_b {
            BisyncAction::CopyAToB {
                a: a.clone(),
                b_existing: Some(b.clone()),
            }
        } else {
            BisyncAction::CopyBToA {
                b: b.clone(),
                a_existing: Some(a.clone()),
            }
        }
    }

    /// Crash-recovery guard (see `TransferEngine::distrust_unflushed_skip`): sides that look
    /// converged by size and mtime are only trusted when no leftover `Completing` operation
    /// wrote one of them to a side that defers durability, or when a common content hash
    /// matches. Otherwise the leftover operations are dropped and the copy is redone in the
    /// direction the interrupted operation ran, overwriting the possibly unflushed file.
    async fn distrust_unflushed_convergence(
        &self,
        cfg: &BisyncConfig,
        a: &Entry,
        b: &Entry,
        active_ops: &mut ActiveOps,
    ) -> Result<Option<BisyncAction>> {
        if a.kind != EntryKind::File || b.kind != EntryKind::File {
            return Ok(None);
        }
        let b_ep = self.side_b.endpoint_identity();
        let Some(written_b) = active_ops.get(&a.nfc_path).and_then(|ops| {
            ops.iter()
                .rev()
                .find(|op| {
                    matches!(
                        op.state,
                        crate::state::OperationState::Completing
                            | crate::state::OperationState::NeedsReconciliation
                    )
                })
                .map(|op| op.dst_endpoint == b_ep)
        }) else {
            return Ok(None);
        };
        let written_side = if written_b {
            &self.side_b
        } else {
            &self.side_a
        };
        if !written_side.defers_durable_writes() {
            return Ok(None);
        }
        let a_bp = BackendPath::join_prefixed(
            &cfg.a_prefix,
            a.raw_path(),
            &a.nfc_path,
            a.node_id.clone(),
            Some(EntryKind::File),
        )?;
        let b_bp = BackendPath::join_prefixed(
            &cfg.b_prefix,
            b.raw_path(),
            &b.nfc_path,
            b.node_id.clone(),
            Some(EntryKind::File),
        )?;
        let a_caps = self.side_a.capabilities();
        let b_caps = self.side_b.capabilities();
        let content_matches = match a_caps.best_common_hash(&b_caps) {
            Some(kind) => {
                let (ha, hb) = tokio::join!(
                    self.side_a.compute_hash(&a_bp, kind),
                    self.side_b.compute_hash(&b_bp, kind)
                );
                matches!((ha, hb), (Ok(Some(x)), Ok(Some(y))) if x.hex.eq_ignore_ascii_case(&y.hex))
            }
            None => false,
        };
        if content_matches {
            return Ok(None);
        }
        tracing::warn!(
            path = %a.nfc_path,
            "bisync file written by an interrupted run is not verifiably intact; copying it again"
        );
        if let Some(ops) = active_ops.remove(&a.nfc_path) {
            self.retire_bisync_ops(ops, false).await?;
        }
        Ok(Some(if written_b {
            BisyncAction::CopyAToB {
                a: a.clone(),
                b_existing: Some(b.clone()),
            }
        } else {
            BisyncAction::CopyBToA {
                b: b.clone(),
                a_existing: Some(a.clone()),
            }
        }))
    }

    async fn retire_bisync_ops(
        &self,
        ops: Vec<OperationRecord>,
        keep_last_for_atomic_commit: bool,
    ) -> Result<Option<String>> {
        // Integrity markers are cleared only by a verified transfer of the path.
        let ops: Vec<_> = ops
            .into_iter()
            .filter(|o| o.state != crate::state::OperationState::IntegrityFailed)
            .collect();
        if ops.is_empty() {
            return Ok(None);
        }
        let b_ep = self.side_b.endpoint_identity();
        let mut atomic_id: Option<String> = None;
        for op in ops {
            if op.session_token.is_some()
                && !matches!(
                    op.state,
                    crate::state::OperationState::Completing
                        | crate::state::OperationState::NeedsReconciliation
                )
            {
                let dst_side = if op.dst_endpoint == b_ep {
                    &self.side_b
                } else {
                    &self.side_a
                };
                let _ = dst_side.abort_upload(&op).await;
            }
            if keep_last_for_atomic_commit {
                if let Some(prev) = atomic_id.replace(op.op_id) {
                    self.journal.delete_operation(&prev).await?;
                }
            } else {
                self.journal.delete_operation(&op.op_id).await?;
            }
        }
        Ok(atomic_id)
    }

    async fn execute_mkdirs_by_depth(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        mkdirs: BTreeMap<usize, Vec<RelPath>>,
        report: &mut BisyncReport,
    ) -> Result<()> {
        let backend = self.backend(side);
        let prefix = ctx.prefix(side);
        let side_label = side.label();
        for (_depth, dirs) in mkdirs {
            if self.cancel.is_cancelled() {
                report.cancelled = true;
                break;
            }
            if ctx.cfg.dry_run {
                report.dirs_created += dirs.len() as u64;
                continue;
            }
            let mut targets = Vec::with_capacity(dirs.len());
            for rel in dirs {
                targets.push(prefix.join_path(&rel));
            }
            let b = backend.clone();
            let cancel = self.cancel.clone();
            let mut stream = futures::stream::iter(targets)
                .map(move |target| {
                    let b = b.clone();
                    let c = cancel.clone();
                    async move {
                        if c.is_cancelled() {
                            return (target, None);
                        }
                        tokio::select! {
                            biased;
                            () = c.cancelled() => (target, None),
                            res = b.mkdir(&target) => (target, Some(res)),
                        }
                    }
                })
                .buffer_unordered(ctx.mkdir_concurrency());
            let cancelled = self.cancel.cancelled();
            tokio::pin!(cancelled);
            loop {
                let next_item = tokio::select! {
                    biased;
                    () = &mut cancelled => {
                        report.cancelled = true;
                        return Ok(());
                    }
                    item = stream.next() => item,
                };
                let Some((target, opt_res)) = next_item else {
                    break;
                };
                let Some(res) = opt_res else {
                    report.cancelled = true;
                    return Ok(());
                };
                if let Err(e) = res {
                    if e.kind == crate::ErrorKind::Cancelled || self.cancel.is_cancelled() {
                        report.cancelled = true;
                        return Ok(());
                    }
                    let msg = format!("mkdir {side_label} `{target}`: {e}");
                    let info = TransferErrorInfo::from_error_with_message(
                        Some(target.as_str().to_string()),
                        &e,
                        msg,
                    );
                    report.push_error(self.counted_error(ctx.emitter, info));
                } else {
                    report.dirs_created += 1;
                    if let Some(p) = &self.progress {
                        p.inc_dirs_created();
                    }
                }
            }
        }
        Ok(())
    }

    /// Phase 1 (indexed path): list one side completely into `index`.
    ///
    /// Entries excluded by name rules are dropped (they are out of scope on both sides
    /// alike). Entries that fail an attribute rule are still indexed, so their path is known
    /// to exist on this side and is held in Phase 2 instead of looking absent. Every listed
    /// path is recorded in [`SideObservation::listed`] for baseline retirement.
    async fn observe(
        &self,
        ctx: &RunCtx<'_>,
        side: Side,
        index: &Arc<dyn SyncDiffIndex>,
    ) -> SideObservation {
        let backend = self.backend(side);
        let prefix = ctx.prefix(side);
        let filter = &ctx.cfg.filter;
        let mut obs = SideObservation {
            complete: true,
            ..Default::default()
        };
        let list_opts = crate::backend::ListOptions::recursive()
            .with_prefer_full_sync(true)
            .with_filter_pruning(filter, prefix);
        let stream_res = tokio::select! {
            biased;
            () = self.cancel.cancelled() => {
                obs.complete = false;
                return obs;
            }
            res = backend.list_with_options(prefix, &list_opts) => res,
        };
        let mut stream = match stream_res {
            Ok(s) => s,
            Err(e) => {
                obs.complete = false;
                // C1: listing a root that does not exist fails with `NotFound`.
                obs.root_missing = e.kind == ErrorKind::NotFound;
                obs.errors.push(TransferErrorInfo::from_error_with_message(
                    None,
                    &e,
                    format!("bisync list `{}` failed: {e}", backend.name()),
                ));
                return obs;
            }
        };
        let mut listed_any = false;
        let mut batch = Vec::with_capacity(OBSERVE_BATCH_SIZE);
        let cancelled = self.cancel.cancelled();
        tokio::pin!(cancelled);
        loop {
            let item = tokio::select! {
                biased;
                () = &mut cancelled => {
                    obs.complete = false;
                    break;
                }
                next = stream.next() => match next {
                    Some(item) => item,
                    None => break,
                },
            };
            match item {
                Ok(mut entry) => {
                    listed_any = true;
                    if !prefix.is_root() {
                        let old_raw = entry.raw_path.take();
                        if let Some(rel) = entry.nfc_path.strip_prefix(prefix) {
                            entry.nfc_path = rel;
                        } else {
                            continue;
                        }
                        if let Some(raw_full) = old_raw
                            && let Some(raw_rel) = strip_raw_prefix(&raw_full, prefix.as_str())
                        {
                            entry.set_raw_path(&raw_rel);
                        }
                    }
                    if entry.nfc_path.is_root() {
                        continue;
                    }
                    // A file row at a path that is now a directory wherever it exists is
                    // stale, so only non-directories keep a row.
                    if entry.kind != EntryKind::Directory {
                        obs.listed.note(&entry.nfc_path);
                    }
                    if !filter.matches_entry_path(&entry) {
                        obs.protected.protect_ancestors(&entry.nfc_path);
                        continue;
                    }
                    if entry.kind == EntryKind::File
                        && filter.matches_entry_attributes(&entry, ctx.scan_started_ns)
                    {
                        obs.files += 1;
                    }
                    batch.push(entry);
                    if batch.len() >= OBSERVE_BATCH_SIZE {
                        let chunk =
                            std::mem::replace(&mut batch, Vec::with_capacity(OBSERVE_BATCH_SIZE));
                        let res = match side {
                            Side::A => index.insert_src_batch(chunk).await,
                            Side::B => index.insert_dst_batch(chunk).await,
                        };
                        if let Err(e) = res {
                            obs.errors.push(TransferErrorInfo::from_error_with_message(
                                None,
                                &e,
                                format!("bisync index insert failed: {e}"),
                            ));
                            obs.complete = false;
                            break;
                        }
                    }
                }
                Err(e) => {
                    if obs.complete && !listed_any && e.kind == ErrorKind::NotFound {
                        obs.root_missing = true;
                    }
                    obs.complete = false;
                    if obs.errors.len() < MAX_REPORT_ERRORS {
                        obs.errors.push(TransferErrorInfo::from_error_with_message(
                            None,
                            &e,
                            format!("bisync observe `{}` error: {e}", backend.name()),
                        ));
                    }
                }
            }
        }
        if !batch.is_empty() {
            let res = match side {
                Side::A => index.insert_src_batch(batch).await,
                Side::B => index.insert_dst_batch(batch).await,
            };
            if let Err(e) = res {
                obs.errors.push(TransferErrorInfo::from_error_with_message(
                    None,
                    &e,
                    format!("bisync index flush failed: {e}"),
                ));
                obs.complete = false;
            }
        }
        obs
    }

    /// Mark the job failed, then return `err` (or the journal's error if that failed).
    async fn fail_job(&self, job: &mut JobRecord, dry_run: bool, err: Error) -> Error {
        match self.finish_job(job, JobStatus::Failed, dry_run).await {
            Ok(()) => err,
            Err(journal_err) => journal_err,
        }
    }

    async fn finish_job(
        &self,
        job: &mut JobRecord,
        status: JobStatus,
        dry_run: bool,
    ) -> Result<()> {
        if !dry_run {
            job.status = status;
            job.updated_at = self.clock.now_unix_secs();
            self.journal.upsert_job(job).await?;
        }
        Ok(())
    }
}

/// O(1)-memory short-circuiting probe checking whether `backend` under `prefix` contains
/// at least one `EntryKind::File` matching `filter`. Returns `Ok(true)` as soon as the
/// first matching file is observed, `Ok(false)` only after a clean EOF, and the listing
/// error (or a cancellation error) otherwise, so a failed probe never reads as "empty".
async fn backend_has_any_matching_file(
    backend: &Arc<dyn StorageBackend>,
    prefix: &RelPath,
    filter: &FilterSet,
    now_ns: i64,
    cancel: &CancelFlag,
) -> Result<bool> {
    let cancelled_err = || Error::cancelled("bisync empty-side probe cancelled");
    if cancel.is_cancelled() {
        return Err(cancelled_err());
    }
    // Short-circuit 1-file probe: do NOT force a cold full-tree bootstrap (`prefer_full_sync = false`).
    let opts = ListOptions::recursive().with_filter_pruning(filter, prefix);
    let mut stream = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(cancelled_err()),
        res = backend.list_with_options(prefix, &opts) => res?,
    };
    let cancelled = cancel.cancelled();
    tokio::pin!(cancelled);
    loop {
        let item = tokio::select! {
            biased;
            () = &mut cancelled => return Err(cancelled_err()),
            next = stream.next() => next,
        };
        let Some(item) = item else {
            break;
        };
        let mut entry = item?;
        if !prefix.is_root() {
            let Some(stripped) = entry.nfc_path.strip_prefix(prefix) else {
                continue;
            };
            if stripped.is_root() {
                continue;
            }
            entry.nfc_path = stripped;
        }
        if entry.kind == EntryKind::File && filter.matches_entry(&entry, now_ns) {
            return Ok(true);
        }
    }
    Ok(false)
}
