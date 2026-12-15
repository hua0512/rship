//! What the CLI tells the user: dry-run listings, deletion reporting, skip and delete counts,
//! and read-only inspection commands.

use crate::rship_bin;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

struct Env {
    tmp: TempDir,
}

impl Env {
    fn new() -> Self {
        Self {
            tmp: TempDir::new().unwrap(),
        }
    }

    fn path(&self, rel: &str) -> std::path::PathBuf {
        self.tmp.path().join(rel)
    }

    fn rship_with_state(&self, state: &Path, args: &[&str]) -> Output {
        Command::new(rship_bin())
            .env("NO_COLOR", "1")
            .args([
                "--config",
                self.path("config.toml").to_str().unwrap(),
                "--state-dir",
                state.to_str().unwrap(),
            ])
            .args(args)
            .output()
            .unwrap()
    }

    fn rship(&self, args: &[&str]) -> Output {
        self.rship_with_state(&self.path("state"), args)
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn ok(out: &Output) {
    assert!(
        out.status.success(),
        "exit {:?}\n--- stdout\n{}\n--- stderr\n{}",
        out.status.code(),
        text(&out.stdout),
        text(&out.stderr)
    );
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("stdout is not JSON ({e}):\n{}", text(&out.stdout)))
}

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, body).unwrap();
}

/// Every file under `dir` with its length and mtime, sorted.
fn snapshot(dir: &Path) -> Vec<(String, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let meta = e.metadata().unwrap();
            let rel = e.path().strip_prefix(dir).unwrap().display().to_string();
            if meta.is_dir() {
                stack.push(e.path());
                out.push((format!("{rel}/"), 0, std::time::UNIX_EPOCH));
            } else {
                out.push((rel, meta.len(), meta.modified().unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// Finding 8: `rship status` only reads the journal. It never creates the state dir, and on
/// an existing one it leaves every file as it was (no `-wal`/`-shm`, no checkpoint, no
/// migration).
#[test]
fn r12_status_reads_the_journal_without_writing_the_state_dir() {
    let env = Env::new();
    let missing = env.path("missing-state");
    let out = env.rship_with_state(&missing, &["status", "--json"]);
    ok(&out);
    assert_eq!(json(&out)["jobs"], serde_json::json!([]));
    assert!(!missing.exists(), "status must not create the state dir");

    let src = env.path("src");
    write(&src, "a.txt", "a");
    ok(&env.rship(&[
        "copy",
        src.to_str().unwrap(),
        env.path("dst").to_str().unwrap(),
    ]));
    let state = env.path("state");
    let before = snapshot(&state);
    assert!(before.iter().any(|(p, ..)| p == "journal.db"));

    let out = env.rship(&["status", "--json"]);
    ok(&out);
    let v = json(&out);
    assert_eq!(v["jobs"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["jobs"][0]["status"], "completed", "{v}");
    let out = env.rship(&["status"]);
    ok(&out);
    assert!(text(&out.stdout).contains("Recent jobs (1)"));
    assert_eq!(snapshot(&state), before, "status changed the state dir");
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn move_preserves_source_bytes_when_size_and_time_match() {
    for mode in ["moveto", "move", "files-from"] {
        let env = Env::new();
        let src = env.path("src");
        let dst = env.path("dst");
        let a = src.join("file");
        let b = dst.join("file");
        write(&src, "file", "AAAA");
        write(&dst, "file", "BBBB");
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        for path in [&a, &b] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        }
        let manifest = env.path("manifest");
        let args = match mode {
            "moveto" => vec!["moveto", s(&a), s(&b), "--json"],
            "move" => vec!["move", s(&src), s(&dst), "--json"],
            _ => {
                std::fs::write(&manifest, "file\n").unwrap();
                vec![
                    "move",
                    s(&src),
                    s(&dst),
                    "--files-from",
                    s(&manifest),
                    "--json",
                ]
            }
        };
        let out = env.rship(&args);
        ok(&out);
        assert_eq!(std::fs::read(&b).unwrap(), b"AAAA", "{mode}");
        assert!(!a.exists());

        write(&src, "file", "AAAA");
        let same = env.rship(&args);
        ok(&same);
        let report = json(&same);
        assert_eq!(report["files_skipped"], 1, "{mode}");
        assert_eq!(report["files_transferred"], 0, "{mode}");
        assert_eq!(report["sources_deleted"], 1, "{mode}");
        assert_eq!(std::fs::read(&b).unwrap(), b"AAAA");
        assert!(!a.exists());
    }
}

#[test]
fn moveto_case_alias_never_deletes_the_only_copy() {
    check_moveto_alias("alpha", "ALPHA");
}

#[cfg(windows)]
#[test]
fn moveto_windows_uses_exact_physical_source_and_destination_names() {
    for suffix in ["\u{ff1f}", "\u{ff0e}", "\u{2420}"] {
        let env = Env::new();
        let src = env.path(&format!("a{suffix}"));
        let dst = env.path(&format!("b{suffix}"));
        let other_src = env.path(&format!("a\u{201b}{suffix}"));
        let other_dst = env.path(&format!("b\u{201b}{suffix}"));
        std::fs::write(&src, "requested").unwrap();
        std::fs::write(&other_src, "neighbor").unwrap();
        std::fs::write(&other_dst, "keep").unwrap();
        ok(&env.rship(&["moveto", s(&src), s(&dst), "--json"]));
        assert!(!src.exists());
        assert_eq!(std::fs::read(dst).unwrap(), b"requested");
        assert_eq!(std::fs::read(other_src).unwrap(), b"neighbor");
        assert_eq!(std::fs::read(other_dst).unwrap(), b"keep");
    }
}

#[cfg(windows)]
#[test]
fn moveto_windows_rejects_an_ambiguous_escape_before_writing() {
    let env = Env::new();
    let src = env.path("a\u{201b}\u{201b}z");
    let neighbor = env.path("a\u{201b}z");
    let dst = env.path("dst");
    std::fs::write(&src, "requested").unwrap();
    std::fs::write(&neighbor, "keep").unwrap();
    let out = env.rship(&["moveto", s(&src), s(&dst), "--json"]);
    assert!(!out.status.success());
    assert_eq!(std::fs::read(src).unwrap(), b"requested");
    assert_eq!(std::fs::read(neighbor).unwrap(), b"keep");
    assert!(!dst.exists());
}

#[cfg(windows)]
#[test]
fn moveto_windows_aliases_never_delete_the_only_copy() {
    for (from, to) in [("alpha", "alpha."), ("alpha", "alpha "), ("AΣ", "aσ")] {
        check_moveto_alias(from, to);
    }
}

fn check_moveto_alias(from: &str, to: &str) {
    for checksum in [false, true] {
        let env = Env::new();
        let src = env.path(from);
        let dst = env.path(to);
        std::fs::write(&src, "only copy").unwrap();
        let aliases = dst.exists();
        let mut args = vec!["moveto", s(&src), s(&dst), "--json"];
        if checksum {
            args.push("--checksum");
        }
        let out = env.rship(&args);
        if aliases {
            assert!(!out.status.success());
            assert!(
                json(&out)["error"]
                    .as_str()
                    .unwrap()
                    .contains("refer to the same")
            );
            assert_eq!(std::fs::read(&src).unwrap(), b"only copy");
        } else {
            ok(&out);
            assert!(!src.exists());
            assert_eq!(std::fs::read(&dst).unwrap(), b"only copy");
        }
    }
}

/// A destination that holds `same.txt` (unchanged), `stale.txt`, and 55 files under `old/`,
/// and a source that holds `same.txt` and a new `new.txt`.
fn stale_tree(env: &Env) -> (std::path::PathBuf, std::path::PathBuf) {
    let (src, dst) = (env.path("src"), env.path("dst"));
    write(&src, "same.txt", "same");
    ok(&env.rship(&["copy", s(&src), s(&dst)]));
    write(&src, "new.txt", "new");
    write(&dst, "stale.txt", "stale");
    for i in 0..55 {
        write(&dst, &format!("old/f{i:02}.txt"), "old");
    }
    (src, dst)
}

fn jsonl(b: &[u8]) -> Vec<serde_json::Value> {
    text(b)
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

/// Findings 1 and 2: a human dry run lists what it would transfer and delete (bounded, then
/// "… and N more"), counts files and dirs apart, warns about the delete ratio, and changes
/// nothing. `--json` names every planned deletion.
#[test]
fn r12_sync_dry_run_lists_planned_transfers_and_deletions_and_changes_nothing() {
    let env = Env::new();
    let (src, dst) = stale_tree(&env);
    let before = snapshot(&dst);

    let out = env.rship(&["sync", s(&src), s(&dst), "--dry-run"]);
    ok(&out);
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("1 transferred")
            && stdout.contains("1 skipped")
            && stdout.contains("56 files deleted")
            && stdout.contains("1 dir deleted"),
        "{stdout}"
    );
    assert!(
        stdout.contains("dry run: nothing was transferred or deleted; this run would:"),
        "{stdout}"
    );
    assert!(stdout.contains("transfer  new.txt"), "{stdout}");
    let delete_lines = stdout.lines().filter(|l| l.contains("delete    ")).count();
    assert_eq!(delete_lines, 50, "the listing is bounded: {stdout}");
    assert!(stdout.contains("… and 7 more to delete"), "{stdout}");
    assert!(
        text(&out.stderr).contains("sync would delete 56 of 57 observed destination files"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(snapshot(&dst), before, "a dry run changed the destination");

    let out = env.rship(&["sync", s(&src), s(&dst), "--dry-run", "--json"]);
    ok(&out);
    let v = json(&out);
    assert_eq!(v["dry_run"], true);
    assert_eq!(
        (&v["items_deleted"], &v["files_deleted"], &v["dirs_deleted"]),
        (&57.into(), &56.into(), &1.into()),
        "{v}"
    );
    let items = v["deleted_items"].as_array().unwrap();
    assert_eq!(items.len(), 57);
    assert_eq!(v["deleted_items_truncated"], false);
    assert!(items.contains(&serde_json::json!({"path": "stale.txt", "kind": "file"})));
    assert!(items.contains(&serde_json::json!({"path": "old/f00.txt", "kind": "file"})));
    assert_eq!(
        items.last().unwrap(),
        &serde_json::json!({"path": "old", "kind": "directory"}),
        "directories come after the files they held"
    );
    assert_eq!(snapshot(&dst), before);
}

/// Finding 1: a real run keeps its compact summary, and `--json` / `--json-progress` name
/// what it deleted. Finding 2: the high-delete notice comes before the first deletion.
#[test]
fn r12_real_sync_names_deletions_in_json_and_warns_before_deleting() {
    let env = Env::new();
    let (src, dst) = stale_tree(&env);
    let second = Env::new();
    let (src2, dst2) = stale_tree(&second);

    let out = env.rship(&["sync", s(&src), s(&dst), "--json-progress"]);
    ok(&out);
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("56 files deleted · 1 dir deleted"),
        "{stdout}"
    );
    assert!(!stdout.contains("dry run"), "{stdout}");
    let events = jsonl(&out.stderr);
    let notice = events
        .iter()
        .position(|e| e["event"] == "notice" && e["kind"] == "high_delete")
        .expect("a high_delete notice");
    assert_eq!(events[notice]["dry_run"], false);
    assert_eq!(events[notice]["planned_file_deletes"], 56);
    assert_eq!(events[notice]["observed_files"], 57);
    let deletes: Vec<_> = events
        .iter()
        .enumerate()
        .filter(|(_, e)| e["event"] == "delete")
        .collect();
    assert_eq!(deletes.len(), 57);
    assert!(
        notice < deletes[0].0,
        "the warning must come before the first deletion"
    );
    for (_, e) in &deletes {
        assert_eq!(e["dry_run"], false);
        assert_eq!(e["mode"], "sync");
        assert!(e["job_id"].is_string() && e["ts_unix_ms"].is_u64(), "{e}");
    }
    assert!(
        deletes
            .iter()
            .any(|(_, e)| e["path"] == "stale.txt" && e["kind"] == "file")
    );
    assert!(
        deletes
            .iter()
            .any(|(_, e)| e["path"] == "old" && e["kind"] == "directory")
    );
    assert!(!dst.join("old").exists());

    let out = second.rship(&["sync", s(&src2), s(&dst2), "--json"]);
    ok(&out);
    let v = json(&out);
    assert_eq!(v["dry_run"], false);
    assert_eq!(v["deleted_items"].as_array().unwrap().len(), 57, "{v}");
    assert_eq!(
        (&v["files_deleted"], &v["dirs_deleted"]),
        (&56.into(), &1.into())
    );
    assert!(
        v["high_delete_warning"]
            .as_str()
            .unwrap()
            .starts_with("sync will delete 56 of 57")
    );
}

/// Finding 2: symlinks that are not followed are counted apart from unchanged files, with a
/// hint.
#[cfg(unix)]
#[test]
fn r12_symlinks_are_counted_apart_from_unchanged_files() {
    let env = Env::new();
    let (src, dst) = (env.path("src"), env.path("dst"));
    write(&src, "a.txt", "a");
    std::os::unix::fs::symlink("a.txt", src.join("link.txt")).unwrap();

    let out = env.rship(&["copy", s(&src), s(&dst), "--json"]);
    ok(&out);
    let v = json(&out);
    assert_eq!(
        (&v["files_transferred"], &v["symlinks_skipped"]),
        (&1.into(), &1.into())
    );
    assert_eq!(
        v["files_skipped"], 0,
        "a symlink is not an unchanged file: {v}"
    );

    let out = env.rship(&["copy", s(&src), s(&dst)]);
    ok(&out);
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("1 skipped · 1 symlink not followed"),
        "{stdout}"
    );
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("1 symlink skipped") && stderr.contains("-L/--copy-links"),
        "{stderr}"
    );
    assert!(!dst.join("link.txt").exists());
}

/// Finding 1: `bisync --dry-run` lists the copies in each direction, the deletions on each
/// side and the conflict resolutions, and changes nothing.
#[test]
fn r12_bisync_dry_run_lists_every_action_and_changes_nothing() {
    let env = Env::new();
    let (a, b) = (env.path("a"), env.path("b"));
    for f in ["keep.txt", "gone.txt", "conf.txt"] {
        write(&a, f, f);
    }
    std::fs::create_dir_all(&b).unwrap();
    ok(&env.rship(&["bisync", s(&a), s(&b), "--resync"]));
    std::fs::remove_file(a.join("gone.txt")).unwrap();
    write(&a, "sub/new_a.txt", "new");
    write(&b, "new_b.txt", "new");
    write(&a, "conf.txt", "edited on a");
    write(&b, "conf.txt", "edited on b, longer");
    let (before_a, before_b) = (snapshot(&a), snapshot(&b));

    let out = env.rship(&["bisync", s(&a), s(&b), "--dry-run"]);
    ok(&out);
    let stdout = text(&out.stdout);
    assert!(
        stdout.contains("dry run: nothing was copied, deleted or resolved; this run would:"),
        "{stdout}"
    );
    for line in [
        "copy a→b     sub/new_a.txt",
        "copy b→a     new_b.txt",
        "delete on b  gone.txt",
        "conflict     conf.txt  (keep-both: side B's version is kept as `conf.conflict-",
    ] {
        assert!(stdout.contains(line), "missing `{line}`:\n{stdout}");
    }
    assert_eq!(
        (snapshot(&a), snapshot(&b)),
        (before_a.clone(), before_b.clone())
    );

    let out = env.rship(&["bisync", s(&a), s(&b), "--dry-run", "--json"]);
    ok(&out);
    let v = json(&out);
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["actions_truncated"], false);
    let actions = v["actions"].as_array().unwrap();
    assert_eq!(actions.len(), 4, "{v}");
    assert!(actions.contains(&serde_json::json!({
        "action": "delete_on_b", "path": "gone.txt", "kind": "file"
    })));
    assert!(
        actions.contains(&serde_json::json!({"action": "copy_a_to_b", "path": "sub/new_a.txt"}))
    );
    assert!(actions.contains(&serde_json::json!({"action": "copy_b_to_a", "path": "new_b.txt"})));
    assert!(actions.iter().any(|x| x["action"] == "conflict_resolved"
        && x["path"] == "conf.txt"
        && x["detail"].as_str().unwrap().starts_with("keep-both:")));
    assert_eq!((snapshot(&a), snapshot(&b)), (before_a, before_b));
}

/// Finding 1: `delete --dry-run` and `purge --dry-run` list what they would remove, and
/// `--json` names the paths in dry and real runs.
#[test]
fn r12_delete_and_purge_name_what_they_remove() {
    let env = Env::new();
    let t = env.path("t");
    write(&t, "a.txt", "a");
    write(&t, "sub/b.log", "b");
    let before = snapshot(&t);

    let out = env.rship(&["delete", s(&t), "--dry-run"]);
    ok(&out);
    let stdout = text(&out.stdout);
    assert!(stdout.contains("would delete 2 file(s)"), "{stdout}");
    assert!(
        stdout.contains("dry run: nothing was deleted; this run would:"),
        "{stdout}"
    );
    assert!(
        stdout.contains("delete    a.txt") && stdout.contains("delete    sub/b.log"),
        "{stdout}"
    );

    let out = env.rship(&["purge", s(&t), "--dry-run", "--json"]);
    ok(&out);
    let v = json(&out);
    assert_eq!(v["purged"], 3);
    let items = v["deleted_items"].as_array().unwrap();
    assert!(
        items.contains(&serde_json::json!({"path": "sub", "kind": "directory"})),
        "{v}"
    );
    assert!(
        items.contains(&serde_json::json!({"path": "sub/b.log", "kind": "file"})),
        "{v}"
    );
    let out = env.rship(&["purge", s(&t), "--dry-run"]);
    ok(&out);
    assert!(
        text(&out.stdout).contains("delete    sub/"),
        "{}",
        text(&out.stdout)
    );
    assert_eq!(snapshot(&t), before, "a dry run removed something");

    let out = env.rship(&["delete", s(&t), "--include", "*.log", "--json"]);
    ok(&out);
    let v = json(&out);
    assert_eq!(v["dry_run"], false);
    assert_eq!(
        v["deleted_items"],
        serde_json::json!([{"path": "sub/b.log", "kind": "file"}])
    );
    assert!(t.join("a.txt").exists() && !t.join("sub/b.log").exists());
}

/// `sync --force-type-replace` where a source file replaces a destination directory that
/// has children (files and a subdirectory), in every `--delete-mode`, with and without
/// `--backup-dir`: exit 0, the path is now the source file, the children are archived when
/// asked, and `--json` names each removed entry once, the same as the dry run.
#[test]
fn r12_force_type_replace_of_a_directory_with_children_succeeds_in_every_delete_mode() {
    let expected = serde_json::json!([
        {"path": "d", "kind": "directory"},
        {"path": "d/inner.txt", "kind": "file"},
        {"path": "d/sub", "kind": "directory"},
        {"path": "d/sub/j.txt", "kind": "file"},
    ]);
    let sorted = |v: &serde_json::Value| {
        let mut items = v["deleted_items"].as_array().unwrap().clone();
        items.sort_by_key(|i| i["path"].as_str().unwrap().to_string());
        serde_json::Value::Array(items)
    };
    for mode in ["after", "before", "during"] {
        for backup in [false, true] {
            let tag = format!("--delete-mode {mode}, backup {backup}");
            let env = Env::new();
            let (src, dst, bk) = (env.path("src"), env.path("dst"), env.path("bk"));
            write(&src, "d", "source file");
            write(&src, "keep.txt", "keep");
            write(&dst, "keep.txt", "keep");
            write(&dst, "d/inner.txt", "inner");
            write(&dst, "d/sub/j.txt", "j");
            let mut args = vec![
                "sync",
                s(&src),
                s(&dst),
                "--force-type-replace",
                "--delete-mode",
                mode,
                "--json",
            ];
            if backup {
                args.extend(["--backup-dir", s(&bk)]);
            }

            let mut dry_args = args.clone();
            dry_args.push("--dry-run");
            let out = env.rship(&dry_args);
            ok(&out);
            let dry = json(&out);
            assert_eq!(sorted(&dry), expected, "{tag}: dry run {dry}");
            assert!(
                dst.join("d/inner.txt").exists(),
                "{tag}: the dry run deleted"
            );

            let out = env.rship(&args);
            ok(&out);
            let v = json(&out);
            assert_eq!(v["errors"], serde_json::json!([]), "{tag}");
            assert_eq!(sorted(&v), expected, "{tag}: {v}");
            assert_eq!(
                (&v["files_deleted"], &v["dirs_deleted"]),
                (&2.into(), &2.into()),
                "{tag}"
            );
            assert_eq!(v["deletes_already_gone"], 0, "{tag}");
            assert_eq!(
                std::fs::read_to_string(dst.join("d")).unwrap(),
                "source file",
                "{tag}"
            );
            if backup {
                assert_eq!(
                    std::fs::read_to_string(bk.join("d/inner.txt")).unwrap(),
                    "inner"
                );
                assert_eq!(
                    std::fs::read_to_string(bk.join("d/sub/j.txt")).unwrap(),
                    "j"
                );
            } else {
                assert!(!bk.exists(), "{tag}");
            }
        }
    }
}
