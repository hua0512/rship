//! A dry run reports what it would do without claiming it was done.

use super::super::*;
use crate::chaos::ChaosBackend;
use crate::clock::VirtualClock;
use crate::filter::FilterOptions;
use crate::state::{JobMode, MemoryJournalStore, MemorySyncIndex};

const MTIME: i64 = 1_700_000_000_000_000_000;

#[derive(Clone, Copy, Debug)]
enum Path {
    /// Source allows duplicate names: observed into the index first.
    Indexed,
    /// Both sides list in order: streaming merge.
    Streaming,
}

/// A source holding `a.bin` (100 bytes), an empty destination, and an engine between them.
fn pair(path: Path) -> (Arc<ChaosBackend>, TransferEngine) {
    let (src, dst) = match path {
        Path::Indexed => (
            ChaosBackend::sequential_gdrive_like("src", 256 * 1024),
            ChaosBackend::sequential_gdrive_like("dst", 256 * 1024),
        ),
        Path::Streaming => (
            ChaosBackend::parallel_s3_like("src", 128 * 1024)
                .with_caps(|c| c.supports_ordered_utf8_list = true),
            ChaosBackend::parallel_s3_like("dst", 128 * 1024)
                .with_caps(|c| c.supports_ordered_utf8_list = true),
        ),
    };
    src.insert_file("a.bin", vec![7u8; 100], MTIME);
    let dst = Arc::new(dst);
    let engine = TransferEngine::new(
        Arc::new(src),
        dst.clone(),
        Arc::new(MemoryJournalStore::new()),
        BufferPool::new(512 * 1024, 64 * 1024).unwrap(),
        Arc::new(VirtualClock::new_instant_sleep(1_700_000_000)),
        CancelFlag::new(),
    );
    (dst, engine)
}

fn statuses(rep: &RunReport) -> Vec<FileTransferStatus> {
    rep.file_results.iter().map(|r| r.status).collect()
}

/// The file result of a file a dry run would transfer is `planned` on every planning path
/// (directory walk, `--files-from`, single file), while the counters still describe the
/// plan and nothing is written. A real run reports `transferred`.
#[tokio::test]
async fn dry_run_reports_planned_files_not_transferred_ones() {
    let a = RelPath::parse("a.bin").unwrap();
    for path in [Path::Indexed, Path::Streaming] {
        for mode in [JobMode::Copy, JobMode::Move] {
            let label = format!("{path:?} {mode:?}");
            let dry = EngineConfig::new("job-dry", mode, "src:", "dst:").with_dry_run(true);

            let (dst, engine) = pair(path);
            let rep = engine
                .run(&dry, Arc::new(MemorySyncIndex::new()))
                .await
                .unwrap();
            assert_eq!(
                (rep.files_transferred, rep.bytes_transferred),
                (1, 100),
                "{label}"
            );
            assert_eq!(statuses(&rep), [FileTransferStatus::Planned], "{label}");

            let files_from = dry.clone().with_filter(
                FilterOptions::new()
                    .with_files_from(["a.bin"])
                    .build()
                    .unwrap(),
            );
            let rep = engine
                .run(&files_from, Arc::new(MemorySyncIndex::new()))
                .await
                .unwrap();
            assert_eq!(rep.files_transferred, 1, "{label} --files-from");
            assert_eq!(
                statuses(&rep),
                [FileTransferStatus::Planned],
                "{label} --files-from"
            );

            let rep = engine
                .run_single_file(&dry, &BackendPath::from_rel(a.clone()), &a)
                .await
                .unwrap();
            assert_eq!(rep.files_transferred, 1, "{label} single file");
            assert_eq!(
                statuses(&rep),
                [FileTransferStatus::Planned],
                "{label} single file"
            );
            assert!(
                dst.get_file_bytes("a.bin").is_none(),
                "{label}: nothing written"
            );

            let real = EngineConfig::new("job-real", mode, "src:", "dst:");
            let rep = engine
                .run(&real, Arc::new(MemorySyncIndex::new()))
                .await
                .unwrap();
            assert!(rep.is_success(), "{label}: {:?}", rep.errors);
            assert_eq!(
                statuses(&rep),
                [FileTransferStatus::Transferred],
                "{label} real run"
            );
        }
    }

    for status in [
        FileTransferStatus::Transferred,
        FileTransferStatus::ServerSideCopied,
        FileTransferStatus::Skipped,
        FileTransferStatus::Failed,
        FileTransferStatus::Planned,
    ] {
        assert_eq!(FileTransferStatus::parse(status.as_str()), Some(status));
    }
    assert_eq!(FileTransferStatus::Planned.as_str(), "planned");
}
