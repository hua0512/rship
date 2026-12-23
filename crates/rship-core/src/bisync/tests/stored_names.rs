//! Two stores that escape names differently list the same files in different orders. Past
//! the merge's name buffer (64 names in tests) a bisync starts over through the index.

use super::review::{T0, baseline_paths, engine, rel, root_pair_key, run_ok};
use super::*;
use crate::state::JournalStore;
use std::collections::BTreeSet;

const T1: i64 = T0 + 3_600_000_000_000;

fn plain(name: &str) -> Arc<ChaosBackend> {
    let store = ChaosBackend::parallel_s3_like(name, 64 * 1024);
    Arc::new(store.with_stored_names("plain-names", str::to_string))
}

fn escaping(name: &str) -> Arc<ChaosBackend> {
    let store = ChaosBackend::parallel_s3_like(name, 64 * 1024);
    Arc::new(store.with_stored_names("escaped-names", |raw| raw.replace('＼', "\\")))
}

/// Two pages of names both stores order alike, which the merge handles before its buffer
/// fills up, and then more escaped names than the buffer holds.
fn names() -> Vec<String> {
    let early = (0..1100).map(|i| format!("a{i:04}.txt"));
    let late = (0..300).map(|i| match i % 3 {
        0 => format!("logs＼f{i:03}.txt"),
        1 => format!("logs＼2026＼f{i:03}.txt"),
        _ => format!("logs.{i:03}.txt"),
    });
    early.chain(late).collect()
}

struct Pair {
    a: Arc<ChaosBackend>,
    b: Arc<ChaosBackend>,
    journal: Arc<InMemoryJournal>,
    clock: Arc<VirtualClock>,
    runs: std::cell::Cell<u32>,
}

impl Pair {
    /// Both sides hold every name and one bisync completed.
    async fn synced(a: Arc<ChaosBackend>, b: Arc<ChaosBackend>) -> Self {
        for name in names() {
            a.insert_file(&name, b"same".to_vec(), T0);
            b.insert_file(&name, b"same".to_vec(), T0);
        }
        let pair = Self {
            a,
            b,
            journal: Arc::new(InMemoryJournal::default()),
            clock: Arc::new(VirtualClock::new_instant_sleep(1_700_000_500)),
            runs: Default::default(),
        };
        let first = pair.run(|_| {}).await;
        assert_eq!(first.converged_skipped, names().len() as u64, "{first:?}");
        pair
    }

    async fn run(&self, configure: impl FnOnce(&mut BisyncConfig)) -> BisyncReport {
        self.clock.advance(Duration::from_secs(60));
        self.runs.set(self.runs.get() + 1);
        let mut cfg = BisyncConfig::new(format!("names-{}", self.runs.get()), "a", "b");
        configure(&mut cfg);
        let journal: Arc<dyn JournalStore> = self.journal.clone();
        let engine = engine(self.a.clone(), self.b.clone(), journal, &self.clock);
        run_ok(&engine, &cfg).await
    }

    async fn delete(&self, side: &ChaosBackend, name: &str) {
        side.delete(&BackendPath::from_rel(rel(name)))
            .await
            .unwrap();
    }

    fn assert_equal_sides(&self) {
        let (a, b) = (self.a.all_files(), self.b.all_files());
        let (a_names, b_names): (BTreeSet<_>, BTreeSet<_>) =
            (a.keys().collect(), b.keys().collect());
        assert_eq!(
            a_names.symmetric_difference(&b_names).collect::<Vec<_>>(),
            Vec::<&&String>::new()
        );
        assert!(a == b, "the sides hold different contents");
    }
}

fn counts(r: &BisyncReport) -> [u64; 6] {
    [
        r.copied_a_to_b,
        r.copied_b_to_a,
        r.deleted_on_a,
        r.deleted_on_b,
        r.conflicts_resolved,
        r.converged_skipped,
    ]
}

/// Copies, edits, deletes and a conflict on both sides of the point where the buffer fills
/// up: everything happens once, and a dry run plans the same.
#[tokio::test]
async fn a_full_name_buffer_falls_back_to_the_index() {
    for (a, b) in [(plain("a"), escaping("b")), (escaping("a"), plain("b"))] {
        let pair = Pair::synced(a, b).await;
        let (a, b) = (&pair.a, &pair.b);
        a.insert_file("a0000-new.txt", b"new on a".to_vec(), T1);
        b.insert_file("a0001-new.txt", b"new on b".to_vec(), T1);
        a.insert_file("logs＼new.txt", b"late new on a".to_vec(), T1);
        upsert_chaos(a, "a0002.txt", b"edited on a", T1).await;
        upsert_chaos(b, "logs＼f003.txt", b"edited on b", T1).await;
        for name in ["a0003.txt", "logs＼f006.txt"] {
            pair.delete(a, name).await;
        }
        for name in ["a0004.txt", "logs＼2026＼f001.txt", "logs.002.txt"] {
            pair.delete(b, name).await;
        }
        // Edited on A, deleted on B, on both sides of the point where the merge stops.
        for name in ["a0005.txt", "logs＼f009.txt"] {
            upsert_chaos(a, name, b"kept edit", T1).await;
            pair.delete(b, name).await;
        }

        let before = (a.all_files(), b.all_files());
        let planned = pair.run(|cfg| cfg.dry_run = true).await;
        assert!(before == (a.all_files(), b.all_files()), "a dry run wrote");

        let done = pair.run(|_| {}).await;
        assert!(done.conflicts.is_empty(), "{:?}", done.conflicts.first());
        let unchanged = names().len() as u64 - 9;
        assert_eq!(counts(&done)[2..], [3, 2, 2, unchanged], "{done:?}");
        assert_eq!(counts(&planned), counts(&done));
        assert_eq!(planned.actions_total, done.actions_total);
        assert_eq!(a.get_file_bytes("a0005.txt").unwrap(), b"kept edit");
        assert!(a.get_file_bytes("a0004.txt").is_none());
        assert!(b.get_file_bytes("logs＼f006.txt").is_none());
        pair.assert_equal_sides();
        let pair_key = root_pair_key(a.as_ref(), b.as_ref());
        let rows = baseline_paths(pair.journal.as_ref(), &pair_key).await;
        assert_eq!(rows.len(), a.file_count());

        let again = pair.run(|_| {}).await;
        assert_eq!(counts(&again), [0, 0, 0, 0, 0, a.file_count() as u64]);
    }
}

/// A preferred side's delete resolves a conflict in Phase 3 only, so the abandoned merge has
/// not made it and must not count it.
#[tokio::test]
async fn a_conflict_resolved_by_a_delete_is_counted_once() {
    let pair = Pair::synced(plain("a"), escaping("b")).await;
    upsert_chaos(&pair.b, "a0005.txt", b"edited on b", T1).await;
    pair.delete(&pair.a, "a0005.txt").await;

    let report = pair
        .run(|cfg| cfg.conflict_strategy = ConflictStrategy::PreferA)
        .await;
    assert_eq!(report.conflicts_resolved, 1, "{report:?}");
    assert_eq!((report.deleted_on_a, report.deleted_on_b), (0, 1));
    pair.assert_equal_sides();
}

/// The second listing of a store may not show what the merge just copied there. That is not
/// a delete or an edit on that side.
#[tokio::test]
async fn a_listing_that_lags_behind_the_merge_loses_nothing() {
    let pair = Pair::synced(plain("a"), escaping("b")).await;
    let (a, b) = (&pair.a, &pair.b);
    a.insert_file("a0000-new.txt", b"new on a".to_vec(), T1);
    b.hide_from_listing("a0000-new.txt");
    upsert_chaos(a, "a0002.txt", b"edited on a", T1).await;
    b.list_with_size("a0002.txt", 4);

    let report = pair.run(|_| {}).await;
    assert_eq!(counts(&report)[..5], [2, 0, 0, 0, 0], "{report:?}");
    for side in [a, b] {
        assert_eq!(side.get_file_bytes("a0000-new.txt").unwrap(), b"new on a");
        assert_eq!(side.get_file_bytes("a0002.txt").unwrap(), b"edited on a");
    }
}

/// Files the abandoned merge created are not files the side held: they must not raise the
/// number of deletes `--max-delete-percent` allows.
#[tokio::test]
async fn copies_of_the_merge_do_not_weaken_the_delete_limit() {
    let pair = Pair::synced(plain("a"), escaping("b")).await;
    let held = names().len();
    for i in 0..held {
        let name = format!("a{:04}-more.txt", i % 1100);
        let name = if i < 1100 { name } else { format!("a-{i}.txt") };
        pair.b.insert_file(&name, b"more".to_vec(), T1);
    }
    for name in names().iter().take(held * 6 / 10) {
        pair.delete(&pair.b, name).await;
    }

    pair.clock.advance(Duration::from_secs(60));
    let journal: Arc<dyn JournalStore> = pair.journal.clone();
    let engine = engine(pair.a.clone(), pair.b.clone(), journal, &pair.clock);
    let report = super::review::run(&engine, &BisyncConfig::new("limit", "a", "b"))
        .await
        .unwrap();
    assert!(
        report.copied_b_to_a > 0,
        "the merge copied before it stopped"
    );
    assert!(report.has_errors(), "60% of side A may not be deleted");
    assert_eq!(report.deleted_on_a, 0);
    for name in names() {
        assert!(pair.a.get_file_bytes(&name).is_some(), "{name} is gone");
    }
}
