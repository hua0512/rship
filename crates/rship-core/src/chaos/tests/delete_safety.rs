//! Destination-deletion safety across every planning path (indexed, pipelined,
//! streaming-merge): missing roots (C1), non-recursive directory deletes (C2), surviving
//! descendants (finding 1), entry-attribute filters (finding 2) and streaming-merge
//! conflicts (finding 3).

use super::super::*;
use crate::buffer::BufferPool;
use crate::clock::VirtualClock;
use crate::engine::{BackupTarget, CancelFlag, EngineConfig, RunReport, TransferEngine};
use crate::error::ErrorKind;
use crate::filter::{FilterOptions, FilterSet};
use crate::path::RelPath;
use crate::state::JobMode;
use crate::types::EntryKind;
use std::sync::Arc;

const NOW_S: i64 = 1_700_000_500;
const OLD_NS: i64 = 1_700_000_000_000_000_000;

#[derive(Debug, Clone, Copy)]
enum Flavor {
    /// Duplicate-name source: full `SyncDiffIndex` observation.
    Indexed,
    /// Unordered source and case-sensitive destination: pipelined transfers.
    Pipelined,
    /// Ordered UTF-8 listings on both sides: zero-disk streaming merge-join.
    Streaming,
}

const ALL: [Flavor; 3] = [Flavor::Indexed, Flavor::Pipelined, Flavor::Streaming];
const DIRECTORY_FLAVORS: [Flavor; 2] = [Flavor::Indexed, Flavor::Pipelined];

fn backends(flavor: Flavor, tag: &str) -> (Arc<ChaosBackend>, Arc<ChaosBackend>) {
    let src_name = format!("src-{tag}-{flavor:?}");
    let dst_name = format!("dst-{tag}-{flavor:?}");
    match flavor {
        Flavor::Indexed => (
            Arc::new(ChaosBackend::sequential_gdrive_like(src_name, 256 * 1024)),
            Arc::new(ChaosBackend::parallel_s3_like(dst_name, 128 * 1024)),
        ),
        Flavor::Pipelined => (
            Arc::new(ChaosBackend::parallel_s3_like(src_name, 128 * 1024)),
            Arc::new(ChaosBackend::parallel_s3_like(dst_name, 128 * 1024)),
        ),
        Flavor::Streaming => (
            Arc::new(
                ChaosBackend::parallel_s3_like(src_name, 128 * 1024)
                    .with_caps(|c| c.supports_ordered_utf8_list = true),
            ),
            Arc::new(
                ChaosBackend::parallel_s3_like(dst_name, 128 * 1024)
                    .with_caps(|c| c.supports_ordered_utf8_list = true),
            ),
        ),
    }
}

fn engine(src: &Arc<ChaosBackend>, dst: &Arc<ChaosBackend>) -> TransferEngine {
    TransferEngine::new(
        src.clone(),
        dst.clone(),
        Arc::new(InMemoryJournal::default()),
        BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
        Arc::new(VirtualClock::new(NOW_S)),
        CancelFlag::new(),
    )
}

fn sync_cfg(job: &str) -> EngineConfig {
    let mut cfg = EngineConfig::new(job, JobMode::Sync, "src:", "dst:");
    cfg.delete = true;
    cfg.max_retries = 0;
    cfg
}

async fn run(src: &Arc<ChaosBackend>, dst: &Arc<ChaosBackend>, cfg: &EngineConfig) -> RunReport {
    engine(src, dst)
        .run(cfg, Arc::new(InMemorySyncIndex::default()))
        .await
        .unwrap()
}

/// Both sides hold `path` with identical bytes and mtime.
fn insert_same(src: &ChaosBackend, dst: &ChaosBackend, path: &str, data: &[u8]) {
    src.insert_file(path, data.to_vec(), OLD_NS);
    dst.insert_file(path, data.to_vec(), OLD_NS);
}

// ---------------------------------------------------------------------------------------
// C1: a missing root is NotFound; fatal on the source, empty on the destination.
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn c1_missing_source_root_never_wipes_destination() {
    for flavor in DIRECTORY_FLAVORS {
        let (src, dst) = backends(flavor, "c1-src");
        src.insert_dir("photos");
        src.insert_file("photos/a.jpg", b"a".to_vec(), OLD_NS);
        dst.insert_file("b1.txt", b"one".to_vec(), OLD_NS);
        dst.insert_file("b2.txt", b"two".to_vec(), OLD_NS);

        let mut cfg = sync_cfg("c1-src-typo");
        // `rship sync nas:photso backup`: a typo'd sub-path of an existing root.
        cfg.src_prefix = RelPath::parse("photso").unwrap();
        let rep = run(&src, &dst, &cfg).await;

        assert_eq!(rep.items_deleted, 0, "{flavor:?}: {rep:?}");
        assert!(
            dst.delete_log().is_empty(),
            "{flavor:?}: {:?}",
            dst.delete_log()
        );
        assert_eq!(dst.file_count(), 2, "{flavor:?}");
        assert!(
            rep.error_details
                .iter()
                .any(|e| e.kind == ErrorKind::NotFound),
            "{flavor:?}: a missing source root must be reported as NotFound: {:?}",
            rep.errors
        );
        assert!(!rep.src_observation_complete, "{flavor:?}");
    }
}

#[tokio::test]
async fn c1_missing_destination_root_is_an_empty_destination() {
    for flavor in DIRECTORY_FLAVORS {
        let (src, dst) = backends(flavor, "c1-dst");
        src.insert_file("a.txt", b"alpha".to_vec(), OLD_NS);
        src.insert_dir("sub");
        src.insert_file("sub/b.txt", b"beta".to_vec(), OLD_NS);

        let mut cfg = sync_cfg("c1-dst-new");
        cfg.dst_prefix = RelPath::parse("brand/new").unwrap();
        let rep = run(&src, &dst, &cfg).await;

        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        assert!(rep.dst_observation_complete, "{flavor:?}");
        assert_eq!(rep.files_transferred, 2, "{flavor:?}");
        assert_eq!(
            dst.get_file_bytes("brand/new/sub/b.txt").as_deref(),
            Some(b"beta".as_slice()),
            "{flavor:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Finding 1: a destination-only directory with a surviving descendant is never deleted.
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn f1a_destination_dir_holding_a_pruned_subtree_is_never_deleted() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "f1a");
        insert_same(&src, &dst, "other.txt", b"same");
        dst.insert_dir("2023");
        dst.insert_file("2023/a.jpg", b"gone".to_vec(), OLD_NS);
        dst.insert_dir("2023/keep");
        dst.insert_file("2023/keep/x.jpg", b"excluded-keep".to_vec(), OLD_NS);

        let mut cfg = sync_cfg("f1a-pruned");
        cfg.filter = FilterSet::new(&[], &["2023/keep/".to_string()]).unwrap();
        let rep = run(&src, &dst, &cfg).await;

        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        assert!(dst.get_file_bytes("2023/a.jpg").is_none(), "{flavor:?}");
        assert_eq!(
            dst.get_file_bytes("2023/keep/x.jpg").as_deref(),
            Some(b"excluded-keep".as_slice()),
            "{flavor:?}"
        );
        assert!(
            !dst.delete_log().iter().any(|p| p == "2023"),
            "{flavor:?}: `2023` holds a pruned subtree and must never be planned for deletion: {:?}",
            dst.delete_log()
        );
        assert!(dst.has_entry("2023", EntryKind::Directory), "{flavor:?}");
    }
}

#[tokio::test]
async fn f1b_destination_dir_whose_child_delete_failed_is_never_deleted() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "f1b");
        insert_same(&src, &dst, "keep.txt", b"same");
        dst.insert_dir("old");
        dst.insert_file("old/a.txt", b"stuck".to_vec(), OLD_NS);
        dst.insert_file("old/b.txt", b"gone".to_vec(), OLD_NS);
        dst.set_faults(FaultSchedule {
            fail_delete_paths: ["old/a.txt".to_string()].into_iter().collect(),
            ..Default::default()
        });

        let rep = run(&src, &dst, &sync_cfg("f1b-failed-child")).await;

        assert!(
            rep.error_details
                .iter()
                .any(|e| e.path.as_deref() == Some("old/a.txt")),
            "{flavor:?}: {:?}",
            rep.errors
        );
        assert_eq!(
            dst.get_file_bytes("old/a.txt").as_deref(),
            Some(b"stuck".as_slice())
        );
        assert!(
            !dst.delete_log().iter().any(|p| p == "old"),
            "{flavor:?}: `old` still holds a file and must not be deleted: {:?}",
            dst.delete_log()
        );
        assert!(dst.has_entry("old", EntryKind::Directory), "{flavor:?}");
    }
}

#[tokio::test]
async fn f1b_destination_dir_whose_child_backup_failed_is_never_deleted() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "f1b-bk");
        let bk = Arc::new(ChaosBackend::parallel_s3_like(
            format!("bk-f1b-{flavor:?}"),
            128 * 1024,
        ));
        insert_same(&src, &dst, "keep.txt", b"same");
        dst.insert_dir("old");
        dst.insert_file("old/a.txt", b"archive-fails".to_vec(), OLD_NS);
        bk.set_faults(FaultSchedule {
            fail_put_paths: ["archive/old/a.txt".to_string()].into_iter().collect(),
            ..Default::default()
        });

        let mut cfg = sync_cfg("f1b-backup-failed");
        cfg.backup_dir = Some(BackupTarget::new(
            bk.clone(),
            RelPath::parse("archive").unwrap(),
        ));
        let rep = run(&src, &dst, &cfg).await;

        assert!(
            !rep.errors.is_empty(),
            "{flavor:?}: backup failure is reported"
        );
        assert_eq!(
            dst.get_file_bytes("old/a.txt").as_deref(),
            Some(b"archive-fails".as_slice())
        );
        assert!(
            !dst.delete_log().iter().any(|p| p == "old"),
            "{flavor:?}: {:?}",
            dst.delete_log()
        );
        assert!(dst.has_entry("old", EntryKind::Directory), "{flavor:?}");
    }
}

#[tokio::test]
async fn f1c_flat_source_keeps_destination_dirs_that_hold_synced_files() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "f1c");
        // An S3-style source lists objects only; the destination materialised folders.
        insert_same(&src, &dst, "photos/a.jpg", b"aaa");
        insert_same(&src, &dst, "photos/2024/b.jpg", b"bbb");
        dst.insert_dir("photos");
        dst.insert_dir("photos/2024");
        dst.insert_dir("stale");

        let rep = run(&src, &dst, &sync_cfg("f1c-flat")).await;

        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        let log = dst.delete_log();
        assert!(
            !log.iter().any(|p| p == "photos" || p == "photos/2024"),
            "{flavor:?}: folders holding synced files must never be planned for deletion: {log:?}"
        );
        assert!(dst.has_entry("photos", EntryKind::Directory), "{flavor:?}");
        assert!(
            dst.has_entry("photos/2024", EntryKind::Directory),
            "{flavor:?}"
        );
        assert!(
            !dst.has_entry("stale", EntryKind::Directory),
            "{flavor:?}: an empty destination-only folder is still removed"
        );
        assert_eq!(dst.file_count(), 2, "{flavor:?}");
    }
}

// ---------------------------------------------------------------------------------------
// C2: `delete` on a directory is non-recursive; "not empty" means kept, not failed.
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn c2_destination_dir_with_hidden_child_is_kept_without_error() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "c2-hidden");
        insert_same(&src, &dst, "keep.txt", b"same");
        dst.insert_dir("d");
        dst.insert_file("d/x.txt", b"listed".to_vec(), OLD_NS);
        dst.insert_file("d/.rship.part.op1", b"staging".to_vec(), OLD_NS);
        dst.hide_from_listing("d/.rship.part.op1");

        let rep = run(&src, &dst, &sync_cfg("c2-hidden-child")).await;

        assert!(
            rep.errors.is_empty(),
            "{flavor:?}: a directory that is not empty is kept, not a run error: {:?}",
            rep.errors
        );
        assert!(dst.get_file_bytes("d/x.txt").is_none(), "{flavor:?}");
        assert_eq!(
            dst.get_file_bytes("d/.rship.part.op1").as_deref(),
            Some(b"staging".as_slice()),
            "{flavor:?}"
        );
        assert!(dst.has_entry("d", EntryKind::Directory), "{flavor:?}");
    }
}

#[tokio::test]
async fn c2_delete_empty_src_dirs_keeps_dir_with_hidden_child() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "c2-move");
        src.insert_dir("m");
        src.insert_file("m/a.txt", b"moved".to_vec(), OLD_NS);
        src.insert_file("m/.rship.part.op2", b"staging".to_vec(), OLD_NS);
        src.hide_from_listing("m/.rship.part.op2");
        src.insert_dir("e");
        src.insert_file("e/b.txt", b"moved-too".to_vec(), OLD_NS);

        let mut cfg = EngineConfig::new("c2-move", JobMode::Move, "src:", "dst:");
        cfg.delete_empty_src_dirs = true;
        let rep = run(&src, &dst, &cfg).await;

        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        assert_eq!(rep.sources_deleted, 2, "{flavor:?}");
        assert!(
            src.has_entry("m", EntryKind::Directory),
            "{flavor:?}: a source dir holding a hidden child is kept"
        );
        assert_eq!(
            src.get_file_bytes("m/.rship.part.op2").as_deref(),
            Some(b"staging".as_slice())
        );
        assert!(
            !src.has_entry("e", EntryKind::Directory),
            "{flavor:?}: an emptied source dir is removed"
        );
    }
}

#[tokio::test]
async fn c2_force_type_replace_removes_directory_children_explicitly() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "c2-ftr");
        src.insert_file("x", b"now-a-file".to_vec(), OLD_NS);
        dst.insert_dir("x");
        dst.insert_file("x/y.txt", b"child".to_vec(), OLD_NS);
        dst.insert_dir("x/sub");
        dst.insert_file("x/sub/z.txt", b"grandchild".to_vec(), OLD_NS);

        let mut cfg = EngineConfig::new("c2-ftr", JobMode::Copy, "src:", "dst:");
        cfg.force_type_replace = true;
        cfg.max_retries = 0;
        let rep = run(&src, &dst, &cfg).await;

        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        assert_eq!(
            dst.get_file_bytes("x").as_deref(),
            Some(b"now-a-file".as_slice()),
            "{flavor:?}"
        );
        assert!(dst.get_file_bytes("x/y.txt").is_none(), "{flavor:?}");
        assert!(dst.get_file_bytes("x/sub/z.txt").is_none(), "{flavor:?}");
        assert!(!dst.has_entry("x", EntryKind::Directory), "{flavor:?}");
        assert!(!dst.has_entry("x/sub", EntryKind::Directory), "{flavor:?}");
    }
}

/// Finding 6: with `--backup-dir`, every file under a destination directory that
/// `--force-type-replace` replaces with a file is archived before it is removed.
#[tokio::test]
async fn r12_force_type_replace_archives_the_replaced_directory_children() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "r12-ftr-bk");
        let bk = Arc::new(ChaosBackend::parallel_s3_like(
            format!("bk-ftr-{flavor:?}"),
            128 * 1024,
        ));
        src.insert_file("x", b"now-a-file".to_vec(), OLD_NS);
        dst.insert_dir("x");
        dst.insert_file("x/y.txt", b"child".to_vec(), OLD_NS);
        dst.insert_dir("x/sub");
        dst.insert_file("x/sub/z.txt", b"grandchild".to_vec(), OLD_NS);

        let mut cfg = EngineConfig::new("r12-ftr-bk", JobMode::Copy, "src:", "dst:");
        cfg.force_type_replace = true;
        cfg.max_retries = 0;
        cfg.backup_dir = Some(BackupTarget::new(
            bk.clone(),
            RelPath::parse("archive").unwrap(),
        ));
        let rep = run(&src, &dst, &cfg).await;

        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        assert_eq!(
            dst.get_file_bytes("x").as_deref(),
            Some(b"now-a-file".as_slice()),
            "{flavor:?}"
        );
        assert_eq!(
            bk.get_file_bytes("archive/x/y.txt").as_deref(),
            Some(b"child".as_slice()),
            "{flavor:?}: {:?}",
            bk.all_files().keys().collect::<Vec<_>>()
        );
        assert_eq!(
            bk.get_file_bytes("archive/x/sub/z.txt").as_deref(),
            Some(b"grandchild".as_slice()),
            "{flavor:?}"
        );
    }
}

/// Finding 6: if any child of the directory cannot be archived, the directory is not
/// replaced: nothing under it is deleted and the file transfer reports the failure.
#[tokio::test]
async fn r12_force_type_replace_keeps_the_directory_when_a_child_cannot_be_archived() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "r12-ftr-bkfail");
        let bk = Arc::new(ChaosBackend::parallel_s3_like(
            format!("bk-ftr-fail-{flavor:?}"),
            128 * 1024,
        ));
        bk.set_faults(FaultSchedule {
            fail_put_paths: ["archive/x/sub/z.txt".to_string()].into_iter().collect(),
            ..Default::default()
        });
        src.insert_file("x", b"now-a-file".to_vec(), OLD_NS);
        dst.insert_dir("x");
        dst.insert_file("x/y.txt", b"child".to_vec(), OLD_NS);
        dst.insert_dir("x/sub");
        dst.insert_file("x/sub/z.txt", b"grandchild".to_vec(), OLD_NS);

        let mut cfg = EngineConfig::new("r12-ftr-bkfail", JobMode::Copy, "src:", "dst:");
        cfg.force_type_replace = true;
        cfg.max_retries = 0;
        cfg.backup_dir = Some(BackupTarget::new(
            bk.clone(),
            RelPath::parse("archive").unwrap(),
        ));
        let rep = run(&src, &dst, &cfg).await;

        assert!(
            rep.errors.iter().any(|e| e.contains("x/sub/z.txt")),
            "{flavor:?}: {:?}",
            rep.errors
        );
        assert_eq!(
            dst.get_file_bytes("x/y.txt").as_deref(),
            Some(b"child".as_slice()),
            "{flavor:?}"
        );
        assert_eq!(
            dst.get_file_bytes("x/sub/z.txt").as_deref(),
            Some(b"grandchild".as_slice()),
            "{flavor:?}"
        );
        assert!(dst.has_entry("x", EntryKind::Directory), "{flavor:?}");
        assert!(
            dst.delete_log().is_empty(),
            "{flavor:?}: {:?}",
            dst.delete_log()
        );
    }
}

// ---------------------------------------------------------------------------------------
// Finding 2: a source entry that fails an entry-attribute filter is neither transferred
// nor does its destination counterpart become deletable.
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn f2_min_age_excluded_source_edit_never_deletes_destination_copy() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "f2-age");
        let two_days_ago_ns = (NOW_S - 2 * 86_400) * 1_000_000_000;
        // Edited a minute ago on the source: younger than `--min-age 1h`. The destination
        // still holds the previous version, old enough to pass the filter on its own.
        src.insert_file(
            "doc.txt",
            b"new edit".to_vec(),
            (NOW_S - 60) * 1_000_000_000,
        );
        dst.insert_file("doc.txt", b"previous".to_vec(), two_days_ago_ns);
        src.insert_file("settled.txt", b"same".to_vec(), two_days_ago_ns);
        dst.insert_file("settled.txt", b"same".to_vec(), two_days_ago_ns);

        let mut cfg = sync_cfg("f2-min-age");
        cfg.filter = FilterOptions::new()
            .with_min_age_ns(3_600 * 1_000_000_000)
            .build()
            .unwrap();
        let rep = run(&src, &dst, &cfg).await;

        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        assert_eq!(rep.items_deleted, 0, "{flavor:?}");
        assert_eq!(rep.files_transferred, 0, "{flavor:?}");
        assert_eq!(
            dst.get_file_bytes("doc.txt").as_deref(),
            Some(b"previous".as_slice()),
            "{flavor:?}: the destination copy of a filtered source file must survive"
        );
    }
}

#[tokio::test]
async fn f2_max_size_excluded_grown_source_never_deletes_destination_copy() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "f2-size");
        src.insert_dir("logs");
        dst.insert_dir("logs");
        src.insert_file("logs/app.log", vec![b'x'; 2048], OLD_NS);
        dst.insert_file("logs/app.log", vec![b'y'; 512], OLD_NS);

        let mut cfg = sync_cfg("f2-max-size");
        cfg.filter = FilterOptions::new().with_max_size(1024).build().unwrap();
        let rep = run(&src, &dst, &cfg).await;

        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        assert_eq!(rep.items_deleted, 0, "{flavor:?}");
        assert_eq!(
            dst.get_file_bytes("logs/app.log").as_deref(),
            Some(vec![b'y'; 512].as_slice()),
            "{flavor:?}"
        );
        assert!(dst.has_entry("logs", EntryKind::Directory), "{flavor:?}");
    }
}

// ---------------------------------------------------------------------------------------
// Finding 3: conflicted paths are never mutated or deleted on the streaming-merge path.
// ---------------------------------------------------------------------------------------

#[tokio::test]
async fn f3_source_nfc_collision_never_deletes_destination_entry() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "f3-src");
        src.insert_file("caf\u{00e9}.txt", b"nfc".to_vec(), OLD_NS);
        src.insert_file("cafe\u{0301}.txt", b"nfd".to_vec(), OLD_NS);
        dst.insert_file("caf\u{00e9}.txt", b"existing".to_vec(), OLD_NS);

        let rep = run(&src, &dst, &sync_cfg("f3-src-twins")).await;

        assert!(!rep.conflicts.is_empty(), "{flavor:?}: {rep:?}");
        assert_eq!(
            dst.get_file_bytes("caf\u{00e9}.txt").as_deref(),
            Some(b"existing".as_slice()),
            "{flavor:?}: a conflicted path is never deleted"
        );
        assert!(
            dst.delete_log().is_empty(),
            "{flavor:?}: {:?}",
            dst.delete_log()
        );
    }
}

#[tokio::test]
async fn f3_destination_nfc_collision_is_never_overwritten() {
    for flavor in ALL {
        let (src, dst) = backends(flavor, "f3-dst");
        src.insert_file("caf\u{00e9}.txt", b"incoming".to_vec(), OLD_NS);
        dst.insert_file("caf\u{00e9}.txt", b"nfc-twin".to_vec(), OLD_NS);
        dst.insert_file("cafe\u{0301}.txt", b"nfd-twin".to_vec(), OLD_NS);

        let rep = run(&src, &dst, &sync_cfg("f3-dst-twins")).await;

        assert!(!rep.conflicts.is_empty(), "{flavor:?}: {rep:?}");
        assert_eq!(rep.files_transferred, 0, "{flavor:?}: {rep:?}");
        assert_eq!(dst.put_single_shot_calls(), 0, "{flavor:?}");
        assert!(
            dst.delete_log().is_empty(),
            "{flavor:?}: {:?}",
            dst.delete_log()
        );
    }
}

// ---------------------------------------------------------------------------------------
// Review 2026-12, findings 1 and 2: the report names every deletion, counts files and
// directories apart, and warns about a high delete ratio in dry runs too.
// ---------------------------------------------------------------------------------------

fn deleted_names(rep: &RunReport) -> Vec<(String, EntryKind)> {
    rep.deleted_items
        .iter()
        .map(|d| (d.path.clone(), d.kind))
        .collect()
}

/// A dry run names the deletions a real run makes, files before directories and deeper
/// directories first, and neither names a delete that failed.
#[tokio::test]
async fn r12_deleted_items_name_every_deletion_in_dry_and_real_runs() {
    use EntryKind::{Directory, File};
    for flavor in ALL {
        let (src, dst) = backends(flavor, "r12-named");
        insert_same(&src, &dst, "keep.txt", b"same");
        dst.insert_file("stale.txt", b"x".to_vec(), OLD_NS);
        dst.insert_file("stuck.txt", b"y".to_vec(), OLD_NS);
        dst.insert_dir("old");
        dst.insert_dir("old/deep");
        dst.insert_file("old/deep/a.txt", b"a".to_vec(), OLD_NS);

        let mut cfg = sync_cfg("r12-named-dry");
        cfg.dry_run = true;
        let rep = run(&src, &dst, &cfg).await;
        assert!(rep.errors.is_empty(), "{flavor:?}: {:?}", rep.errors);
        assert!(dst.delete_log().is_empty(), "{flavor:?}");
        let names = deleted_names(&rep);
        let mut files: Vec<_> = names[..3].to_vec();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            files,
            [
                ("old/deep/a.txt".to_string(), File),
                ("stale.txt".to_string(), File),
                ("stuck.txt".to_string(), File),
            ],
            "{flavor:?}: {names:?}"
        );
        assert_eq!(
            names[3..],
            [
                ("old/deep".to_string(), Directory),
                ("old".to_string(), Directory)
            ],
            "{flavor:?}"
        );
        assert_eq!(
            (rep.items_deleted, rep.files_deleted, rep.dirs_deleted),
            (5, 3, 2),
            "{flavor:?}"
        );
        assert!(!rep.deleted_items_truncated);
        assert_eq!(
            rep.high_delete_warning.as_deref(),
            Some("sync would delete 3 of 4 observed destination files (75.0% > 50%)"),
            "{flavor:?}: a dry run warns about the deletions it plans"
        );

        dst.set_faults(FaultSchedule {
            fail_delete_paths: ["stuck.txt".to_string()].into_iter().collect(),
            ..Default::default()
        });
        let rep = run(&src, &dst, &sync_cfg("r12-named-real")).await;
        assert_eq!(rep.errors.len(), 1, "{flavor:?}: {:?}", rep.errors);
        let mut names = deleted_names(&rep);
        names.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            names,
            [
                ("old".to_string(), Directory),
                ("old/deep".to_string(), Directory),
                ("old/deep/a.txt".to_string(), File),
                ("stale.txt".to_string(), File),
            ],
            "{flavor:?}: the failed `stuck.txt` is not named"
        );
        assert_eq!(
            (rep.items_deleted, rep.files_deleted, rep.dirs_deleted),
            (4, 2, 2),
            "{flavor:?}"
        );
        assert_eq!(
            rep.high_delete_warning.as_deref(),
            Some("sync will delete 3 of 4 observed destination files (75.0% > 50%)"),
            "{flavor:?}: the warning comes before the deletions, so it counts planned ones"
        );
        assert!(dst.get_file_bytes("stuck.txt").is_some());
    }
}

/// `deleted_items` is capped like `file_results`; the counts stay exact.
#[tokio::test]
async fn r12_deleted_items_are_capped_and_flag_truncation() {
    let (src, dst) = backends(Flavor::Pipelined, "r12-cap");
    insert_same(&src, &dst, "keep.txt", b"same");
    let n = crate::engine::MAX_REPORT_DELETED + 5;
    for i in 0..n {
        dst.insert_file(&format!("gone/{i:05}.txt"), b"g".to_vec(), OLD_NS);
    }
    let mut cfg = sync_cfg("r12-cap");
    cfg.dry_run = true;
    let rep = run(&src, &dst, &cfg).await;
    assert_eq!(rep.files_deleted, n as u64);
    assert_eq!(rep.deleted_items.len(), crate::engine::MAX_REPORT_DELETED);
    assert!(rep.deleted_items_truncated);
}

/// A destination file that someone else removed between the listing and the delete phase
/// does not fail the run (`delete` is idempotent, and "nothing left" is what the plan
/// wanted), and the run does not report it as deleted: it is counted in
/// `deletes_already_gone`. With `--backup-dir` there is nothing to archive either.
#[tokio::test]
async fn r12_destination_file_removed_after_listing_is_already_gone_not_an_error() {
    use EntryKind::File;
    for flavor in ALL {
        for backup in [false, true] {
            let (src, dst) = backends(flavor, if backup { "r12-gone-bk" } else { "r12-gone" });
            insert_same(&src, &dst, "keep.txt", b"same");
            dst.insert_file("stale.txt", b"stale".to_vec(), OLD_NS);
            dst.insert_file("gone.txt", b"gone".to_vec(), OLD_NS);
            dst.remove_after_next_listing("gone.txt");
            let bk = Arc::new(ChaosBackend::parallel_s3_like(
                format!("bk-gone-{flavor:?}"),
                128 * 1024,
            ));
            let mut cfg = sync_cfg("r12-gone");
            if backup {
                cfg.backup_dir = Some(BackupTarget::new(
                    bk.clone(),
                    RelPath::parse("archive").unwrap(),
                ));
            }
            let rep = run(&src, &dst, &cfg).await;
            let tag = format!("{flavor:?}, backup {backup}");

            assert!(rep.is_success(), "{tag}: {:?}", rep.errors);
            assert_eq!(
                deleted_names(&rep),
                [("stale.txt".to_string(), File)],
                "{tag}: only what this run deleted is reported"
            );
            assert_eq!(
                (
                    rep.items_deleted,
                    rep.files_deleted,
                    rep.deletes_already_gone
                ),
                (1, 1, 1),
                "{tag}"
            );
            assert!(dst.get_file_bytes("stale.txt").is_none(), "{tag}");
            assert!(dst.get_file_bytes("keep.txt").is_some(), "{tag}");
            if backup {
                assert_eq!(
                    bk.all_files().keys().cloned().collect::<Vec<_>>(),
                    ["archive/stale.txt".to_string()],
                    "{tag}"
                );
            }
        }
    }
}

/// `--force-type-replace` of a destination directory that has children, with every
/// `--delete-mode` and with and without `--backup-dir`: the replacement removes (and
/// archives) the subtree, the delete phase never touches it, and every removed entry is
/// reported exactly once, the same in a dry run. That includes a child the filter
/// excludes: the delete phase never plans it, but the replacement removes it.
#[tokio::test]
async fn r12_force_type_replace_subtree_is_reported_once_in_every_delete_mode() {
    use crate::engine::DeleteMode;
    use EntryKind::{Directory, File};
    let expected = vec![
        ("d".to_string(), Directory),
        ("d/excluded.log".to_string(), File),
        ("d/inner.txt".to_string(), File),
        ("d/sub".to_string(), Directory),
        ("d/sub/j.txt".to_string(), File),
        ("stale.txt".to_string(), File),
    ];
    for flavor in ALL {
        for mode in [DeleteMode::After, DeleteMode::Before, DeleteMode::During] {
            for backup in [false, true] {
                for dry_run in [true, false] {
                    let tag = format!("{flavor:?}, {mode:?}, backup {backup}, dry {dry_run}");
                    let (src, dst) = backends(flavor, "r12-ftr-modes");
                    insert_same(&src, &dst, "keep.txt", b"same");
                    src.insert_file("d", b"now-a-file".to_vec(), OLD_NS);
                    dst.insert_dir("d");
                    dst.insert_file("d/inner.txt", b"i".to_vec(), OLD_NS);
                    dst.insert_dir("d/sub");
                    dst.insert_file("d/sub/j.txt", b"j".to_vec(), OLD_NS);
                    dst.insert_file("d/excluded.log", b"x".to_vec(), OLD_NS);
                    dst.insert_file("stale.txt", b"s".to_vec(), OLD_NS);
                    let bk = Arc::new(ChaosBackend::parallel_s3_like(
                        format!("bk-ftr-modes-{flavor:?}"),
                        128 * 1024,
                    ));
                    let mut cfg = sync_cfg("r12-ftr-modes");
                    cfg.force_type_replace = true;
                    cfg.delete_mode = mode;
                    cfg.dry_run = dry_run;
                    cfg.filter = FilterSet::new(&[], &["*.log".to_string()]).unwrap();
                    if backup {
                        cfg.backup_dir = Some(BackupTarget::new(
                            bk.clone(),
                            RelPath::parse("archive").unwrap(),
                        ));
                    }
                    let rep = run(&src, &dst, &cfg).await;

                    assert!(rep.is_success(), "{tag}: {:?}", rep.errors);
                    let mut names = deleted_names(&rep);
                    names.sort_by(|a, b| a.0.cmp(&b.0));
                    assert_eq!(names, expected, "{tag}");
                    assert_eq!(
                        (
                            rep.files_deleted,
                            rep.dirs_deleted,
                            rep.deletes_already_gone
                        ),
                        (4, 2, 0),
                        "{tag}"
                    );
                    if dry_run {
                        assert!(dst.delete_log().is_empty(), "{tag}");
                        continue;
                    }
                    assert_eq!(
                        dst.get_file_bytes("d").as_deref(),
                        Some(b"now-a-file".as_slice()),
                        "{tag}"
                    );
                    assert!(!dst.has_entry("d/sub", Directory), "{tag}");
                    if backup {
                        let mut archived: Vec<_> = bk.all_files().keys().cloned().collect();
                        archived.sort();
                        assert_eq!(
                            archived,
                            [
                                "archive/d/excluded.log".to_string(),
                                "archive/d/inner.txt".to_string(),
                                "archive/d/sub/j.txt".to_string(),
                                "archive/stale.txt".to_string(),
                            ],
                            "{tag}"
                        );
                    }
                }
            }
        }
    }
}
