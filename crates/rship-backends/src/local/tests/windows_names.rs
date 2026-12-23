//! Reserved Windows names (`aux.c`, `con`) that exist on disk without rship's `‛` prefix:
//! other programs create them through `\\?\` paths, and Windows 11 allows most of them.
//! The backends here map names as on Windows, whatever system runs the tests.

use super::super::fs_util::windows_file_path;
use super::super::*;
use futures::StreamExt;
use rship_core::ErrorKind;
use rship_core::buffer::BufferPool;
use rship_core::clock::SystemClock;
use rship_core::engine::{CancelFlag, EngineConfig, RunReport, TransferEngine};
use rship_core::state::JobMode;
use rship_state::{SqliteSyncIndex, StateActor};
use tempfile::TempDir;

/// `(on-disk path, content)` pairs of files whose names Windows reserves.
const PLAIN: [(&str, &str); 4] = [
    ("aux.c", "int main;"),
    ("NUL", "nothing"),
    ("con/com1.tar.gz", "archive"),
    ("dir/prn.é", "printer"),
];

fn write(root: &Path, rel: &str, content: &str) {
    let path = to_os_path(&root.join(rel));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// Every file under `root` as `(on-disk path, content)`, sorted.
fn tree(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(to_os_path(&dir)).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                dirs.push(path);
            } else {
                let rel = strip_root_prefix(&path, root).unwrap();
                out.push((
                    rel.to_str().unwrap().replace('\\', "/"),
                    std::fs::read_to_string(to_os_path(&path)).unwrap(),
                ));
            }
        }
    }
    out.sort();
    out
}

fn windows_backend(root: &Path) -> LocalBackend {
    LocalBackend::new("win", root)
        .unwrap()
        .with_windows_names()
        .with_chunking(4, 4)
}

async fn list(backend: &LocalBackend) -> (Vec<Entry>, Vec<Error>) {
    let mut listing = backend
        .list_stream(&RelPath::root(), true)
        .await
        .unwrap()
        .collect::<Vec<_>>()
        .await;
    listing.sort_by_key(|item| item.as_ref().ok().map(|e| e.nfc_path.clone()));
    let (ok, err): (Vec<_>, Vec<_>) = listing.into_iter().partition(|item| item.is_ok());
    (
        ok.into_iter().map(|item| item.unwrap()).collect(),
        err.into_iter().map(|item| item.unwrap_err()).collect(),
    )
}

async fn sync(src: LocalBackend, dst: LocalBackend, server_side_copy: bool) -> RunReport {
    let engine = TransferEngine::new(
        Arc::new(src),
        Arc::new(dst),
        Arc::new(StateActor::open_in_memory().unwrap()),
        BufferPool::new(512 * 1024, 64 * 1024).unwrap(),
        SystemClock::shared(),
        CancelFlag::new(),
    );
    let mut cfg = EngineConfig::new("j-win-names", JobMode::Sync, "src", "dst");
    cfg.allow_server_side_copy = server_side_copy;
    engine
        .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
        .await
        .unwrap()
}

#[tokio::test]
async fn reserved_names_on_disk_are_read_updated_and_deleted_in_place() {
    for server_side_copy in [false, true] {
        let tmp = TempDir::new().unwrap();
        let (src, dst) = (tmp.path().join("src"), tmp.path().join("dst"));
        for (rel, content) in PLAIN {
            write(&src, rel, content);
            write(&dst, rel, "out of date");
        }
        write(&dst, "lpt9/aux", "not in the source");

        // Each file answers under the name it is listed with.
        let backend = windows_backend(&src);
        let (entries, errors) = list(&backend).await;
        assert!(errors.is_empty(), "{errors:?}");
        for entry in entries.iter().filter(|e| e.kind == EntryKind::File) {
            let path = BackendPath::from_entry(entry);
            let stat = backend.stat(&path).await.unwrap();
            assert_eq!(stat.map(|e| e.size), Some(entry.size), "{path:?}");
            let hash = backend.compute_hash(&path, HashKind::Sha256).await;
            assert!(hash.unwrap().is_some(), "{path:?}");
        }

        // An update replaces the file, and one that is gone from the source is removed.
        let report = sync(backend, windows_backend(&dst), server_side_copy).await;
        assert!(report.is_success(), "{:?}", report.errors);
        assert_eq!(tree(&dst), tree(&src));

        // A new file still gets a name every Windows version can hold.
        write(&src, "lpt1.txt", "new");
        let report = sync(
            windows_backend(&src),
            windows_backend(&dst),
            server_side_copy,
        )
        .await;
        assert!(report.is_success(), "{:?}", report.errors);
        assert_eq!(report.files_transferred, 1);
        assert_eq!(
            std::fs::read_to_string(dst.join("‛lpt1.txt")).unwrap(),
            "new"
        );
    }
}

#[tokio::test]
async fn rename_reuses_a_reserved_name_on_disk() {
    let tmp = TempDir::new().unwrap();
    write(tmp.path(), "aux.c", "old");
    write(tmp.path(), "new.c", "new");
    let backend = windows_backend(tmp.path());
    let new = BackendPath::from_rel(RelPath::parse("new.c").unwrap());
    backend.rename(&new, "aux.c").await.unwrap();
    assert_eq!(tree(tmp.path()), [("aux.c".into(), "new".into())]);
}

/// rship 0.1.3 left such pairs behind when it updated a plain `aux.c`. Both files read as
/// `aux.c`, so neither may be read, overwritten or deleted. Everything else still syncs.
#[tokio::test]
async fn both_spellings_of_a_reserved_name_are_a_conflict_on_that_name_only() {
    let tmp = TempDir::new().unwrap();
    let (src, dst) = (tmp.path().join("src"), tmp.path().join("dst"));
    let pairs = [
        ("aux.c", "one"),
        ("nul/only", "three"),
        ("nul/x", "four"),
        ("‛aux.c", "two"),
        ("‛nul/x", "five"),
    ];
    for (rel, content) in pairs {
        write(&dst, rel, content);
    }
    let backend = windows_backend(&dst);
    let (entries, errors) = list(&backend).await;
    assert!(errors.is_empty(), "{errors:?}");
    let listed = |rel: &str| {
        entries
            .iter()
            .filter(|e| e.nfc_path.as_str() == rel)
            .count()
    };
    assert_eq!((listed("aux.c"), listed("nul/x")), (2, 2));
    for rel in ["aux.c", "nul/x", "nul/only"] {
        let path = BackendPath::from_rel(RelPath::parse(rel).unwrap());
        for result in [
            backend.stat(&path).await.map(|_| ()),
            backend.open_read(&path, None).await.map(|_| ()),
            backend.delete(&path).await,
        ] {
            let err = result.unwrap_err();
            assert_eq!(err.kind, ErrorKind::InvalidPath, "{err}");
            assert!(err.message().contains("holds both"), "{err}");
        }
    }

    // Whether or not the source has the name, both files stay as they are.
    for with_source in [false, true] {
        write(&src, "ok", "ok");
        if with_source {
            write(&src, "aux.c", "newer");
            write(&src, "nul/x", "newer");
        }
        let report = sync(windows_backend(&src), windows_backend(&dst), false).await;
        assert!(!report.is_success());
        let mut want: Vec<(String, String)> = pairs
            .iter()
            .chain([("ok", "ok")].iter())
            .map(|(rel, content)| ((*rel).into(), (*content).into()))
            .collect();
        want.sort();
        assert_eq!(tree(&dst), want, "{:?}", report.errors);
    }
}

#[test]
fn explicit_windows_file_names_accept_reserved_names() {
    for (name, logical) in [
        ("aux.c", "aux.c"),
        ("‛aux.c", "aux.c"),
        ("NUL", "NUL"),
        ("plain.txt", "plain.txt"),
    ] {
        assert_eq!(windows_file_path(name).unwrap().as_str(), logical);
    }
    for ambiguous in ["a.", "a ", "x‛"] {
        let path = windows_file_path(ambiguous);
        assert!(
            path.as_ref().is_err() || path.unwrap().as_str() == ambiguous,
            "{ambiguous}"
        );
    }
}
