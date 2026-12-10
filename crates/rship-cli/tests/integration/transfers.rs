use crate::rship_bin;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn cli_copy_sync_status_and_exclude_filters_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(src.join("keep")).unwrap();
    std::fs::create_dir_all(src.join("ignored_dir")).unwrap();
    std::fs::create_dir_all(&dst).unwrap();

    std::fs::write(src.join("keep/a.txt"), b"alpha").unwrap();
    std::fs::write(src.join("keep/skip.tmp"), b"temp").unwrap();
    std::fs::write(src.join("ignored_dir/b.txt"), b"secret").unwrap();
    std::fs::write(dst.join("extra.txt"), b"delete-me").unwrap();

    // 1. Copy with --exclude (must NOT delete extra.txt and must skip excluded paths).
    let out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "copy",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--exclude",
            "ignored_dir/",
            "--exclude",
            "*.tmp",
            "--max-buffer-mem",
            "2M",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "copy failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(dst.join("keep/a.txt")).unwrap(), b"alpha");
    assert!(!dst.join("keep/skip.tmp").exists());
    assert!(!dst.join("ignored_dir/b.txt").exists());
    assert!(dst.join("extra.txt").exists(), "copy must not delete");

    // 2. Sync with --max-delete 0 trips the circuit breaker and preserves extra.txt!
    let out_cb = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--exclude",
            "ignored_dir/",
            "--exclude",
            "*.tmp",
            "--max-delete",
            "0",
        ])
        .output()
        .unwrap();
    assert!(!out_cb.status.success());
    assert!(
        dst.join("extra.txt").exists(),
        "circuit breaker must protect extra.txt"
    );

    // 3. Normal sync deletes extra.txt cleanly.
    let out_sync = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--exclude",
            "ignored_dir/",
            "--exclude",
            "*.tmp",
        ])
        .output()
        .unwrap();
    assert!(
        out_sync.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&out_sync.stderr)
    );
    assert!(!dst.join("extra.txt").exists());

    // 4. Status command lists the completed jobs.
    let out_status = Command::new(rship_bin())
        .args(["--state-dir", state.to_str().unwrap(), "status", "--json"])
        .output()
        .unwrap();
    assert!(out_status.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out_status.stdout).unwrap();
    assert!(json["jobs"].as_array().unwrap().len() >= 3);
}

#[test]
fn cli_check_tree_and_adaptive_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(src.join("alpha/nested")).unwrap();
    std::fs::create_dir_all(&dst).unwrap();

    std::fs::write(src.join("alpha/nested/a.bin"), vec![0x41u8; 4096]).unwrap();
    std::fs::write(src.join("alpha/b.txt"), b"hello-world").unwrap();

    // 1. Copy with `--adaptive` Falcon dual-lane concurrency enabled.
    let copy_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "copy",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--adaptive",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        copy_out.status.success(),
        "adaptive copy failed: {}",
        String::from_utf8_lossy(&copy_out.stderr)
    );
    let copy_json: serde_json::Value = serde_json::from_slice(&copy_out.stdout).unwrap();
    assert_eq!(copy_json["files_transferred"], 2);
    assert!(copy_json["final_small_concurrency"].as_u64().unwrap() >= 1);
    assert!(copy_json["final_large_concurrency"].as_u64().unwrap() >= 1);

    // 2. `rship tree -s` renders the directory hierarchy with sizes.
    let tree_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "tree",
            dst.to_str().unwrap(),
            "-s",
        ])
        .output()
        .unwrap();
    assert!(
        tree_out.status.success(),
        "tree failed: {}",
        String::from_utf8_lossy(&tree_out.stderr)
    );
    let tree_txt = String::from_utf8_lossy(&tree_out.stdout);
    assert!(tree_txt.contains("alpha/"), "got: {tree_txt}");
    assert!(tree_txt.contains("nested/"), "got: {tree_txt}");
    assert!(tree_txt.contains("a.bin"), "got: {tree_txt}");
    assert!(
        tree_txt.contains("2 directories, 2 files"),
        "got: {tree_txt}"
    );

    // 3. `rship check` succeeds when both trees match bit-for-bit.
    let chk_ok = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "check",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        chk_ok.status.success(),
        "check expected clean match: {}",
        String::from_utf8_lossy(&chk_ok.stderr)
    );
    let chk_ok_json: serde_json::Value = serde_json::from_slice(&chk_ok.stdout).unwrap();
    assert_eq!(chk_ok_json["matched"], 2);
    assert_eq!(chk_ok_json["differences"], 0);

    // 4. Same-length single-byte tamper + extra dst file detected by `rship check`.
    std::fs::write(dst.join("alpha/b.txt"), b"hello-worlX").unwrap();
    std::fs::write(dst.join("extra.txt"), b"extra").unwrap();

    let chk_bad = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "check",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !chk_bad.status.success(),
        "check must fail on tamper + extra"
    );
    let chk_bad_json: serde_json::Value = serde_json::from_slice(&chk_bad.stdout).unwrap();
    assert_eq!(chk_bad_json["hash_mismatch"].as_array().unwrap().len(), 1);
    assert_eq!(chk_bad_json["missing_on_src"].as_array().unwrap().len(), 1);

    // 5. `--one-way --size-only` ignores same-length hash diff & extra dst files.
    let chk_ow = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "check",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--one-way",
            "--size-only",
        ])
        .output()
        .unwrap();
    assert!(chk_ow.status.success());
}

#[test]
fn cli_subprocess_kill_at_journal_boundary_and_resume_converges_bit_exact() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();

    // 4 × 512 KiB files paced at 128 KiB/s (~16 seconds total) so even on slow CI runners
    // we deterministically observe an active `.rship.part.*` staging file AND committed
    // SQLite WAL job + operation rows before hard-killing the subprocess.
    let mut expected = Vec::new();
    for i in 0..4u8 {
        let data: Vec<u8> = (0..(512 * 1024))
            .map(|k| ((k + usize::from(i) * 17) % 251) as u8)
            .collect();
        let name = format!("chunk_{i}.bin");
        std::fs::write(src.join(&name), &data).unwrap();
        expected.push((name, data));
    }

    let mut child = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "copy",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--transfers",
            "1",
            "--chunk-size",
            "256K",
            "--bwlimit",
            "128K",
        ])
        .spawn()
        .unwrap();

    // Deterministically poll for BOTH an active `.rship.part.*` staging file on disk
    // (with written bytes or a prior completed file) AND durable job + active operation
    // rows visible in SQLite WAL via `rship status --json` — zero fixed post-detect sleeps.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut saw_in_flight = false;
    while std::time::Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("copy subprocess exited prematurely ({status}) before kill boundary");
        }

        let mut has_part_file = false;
        let mut has_nonempty_part = false;
        let mut has_completed_file = false;
        if let Ok(entries) = std::fs::read_dir(&dst) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.contains(".rship.part.") {
                    has_part_file = true;
                    if entry.metadata().is_ok_and(|m| m.len() > 0) {
                        has_nonempty_part = true;
                    }
                } else if name.starts_with("chunk_") {
                    has_completed_file = true;
                }
            }
        }

        if has_part_file
            && (has_nonempty_part || has_completed_file)
            && state.join("journal.db").exists()
        {
            // Verify durable job + active operation rows are actually committed in SQLite WAL.
            let probe = Command::new(rship_bin())
                .args(["--state-dir", state.to_str().unwrap(), "status", "--json"])
                .output()
                .unwrap();
            if probe.status.success()
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&probe.stdout)
                && val["jobs"].as_array().is_some_and(|j| !j.is_empty())
                && val["active_operations"]
                    .as_array()
                    .is_some_and(|ops| !ops.is_empty())
            {
                saw_in_flight = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }

    // Hard-kill the subprocess (SIGKILL / TerminateProcess) mid-transfer!
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        saw_in_flight,
        "expected subprocess to reach durable WAL + staging boundary within 30s before kill"
    );

    // Inspect durable WAL journal via `rship status --json` to extract the interrupted job_id.
    let status_out = Command::new(rship_bin())
        .args(["--state-dir", state.to_str().unwrap(), "status", "--json"])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "status after kill failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let jobs = status_json["jobs"].as_array().unwrap();
    assert!(
        !jobs.is_empty(),
        "expected interrupted job recorded in SQLite WAL"
    );
    let job_id = jobs[0]["job_id"].as_str().unwrap().to_string();

    // Resume the killed job at full speed (`--bwlimit off` overrides persisted 128K pacing)
    // and verify 100% bit-exact convergence!
    let res_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state.to_str().unwrap(),
            "resume",
            &job_id,
            "--bwlimit",
            "off",
        ])
        .output()
        .unwrap();
    assert!(
        res_out.status.success(),
        "resume failed: {}",
        String::from_utf8_lossy(&res_out.stderr)
    );

    for (name, data) in &expected {
        assert_eq!(
            std::fs::read(dst.join(name)).unwrap(),
            *data,
            "file `{name}` diverged after kill + resume"
        );
    }

    // No `.rship.part.*` leftovers and no active operations remaining!
    let leftover_parts: Vec<_> = std::fs::read_dir(&dst)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".rship.part."))
        .collect();
    assert!(
        leftover_parts.is_empty(),
        "leftover part files: {leftover_parts:?}"
    );

    let post_status = Command::new(rship_bin())
        .args(["--state-dir", state.to_str().unwrap(), "status", "--json"])
        .output()
        .unwrap();
    let post_json: serde_json::Value = serde_json::from_slice(&post_status.stdout).unwrap();
    assert!(
        post_json["active_operations"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected all active operations retired after resume: {}",
        post_json["active_operations"]
    );
}

#[test]
fn cli_single_file_copyto_moveto_filters_resume_options_size_and_config_redaction() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");

    // 1. Config redaction by default vs `--show-secrets`.
    let s3_setup = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "auth",
            "s3",
            "prod-s3",
            "--provider",
            "aws",
            "--bucket",
            "bkt",
            "--access-key-id",
            "AKIA_VISIBLE",
            "--secret-access-key",
            "SUPER_SECRET_VALUE_999",
        ])
        .output()
        .unwrap();
    assert!(s3_setup.status.success());

    let show_redacted = Command::new(rship_bin())
        .args(["--config", cfg_path.to_str().unwrap(), "config", "show"])
        .output()
        .unwrap();
    assert!(show_redacted.status.success());
    let redacted_txt = String::from_utf8(show_redacted.stdout).unwrap();
    assert!(redacted_txt.contains("AKIA_VISIBLE"));
    assert!(redacted_txt.contains("***REDACTED***"));
    assert!(!redacted_txt.contains("SUPER_SECRET_VALUE_999"));

    let show_raw = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "config",
            "show",
            "--show-secrets",
        ])
        .output()
        .unwrap();
    assert!(show_raw.status.success());
    let raw_txt = String::from_utf8(show_raw.stdout).unwrap();
    assert!(raw_txt.contains("SUPER_SECRET_VALUE_999"));

    // 2. Single-file `copy`, `copyto`, and `moveto` (including rename & encrypted remote).
    let vault_raw = tmp.path().join("vault_raw");
    std::fs::create_dir_all(&vault_raw).unwrap();
    let crypt_setup = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "auth",
            "crypt",
            "vault",
            "--target",
            vault_raw.to_str().unwrap(),
            "--key-hex",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ])
        .output()
        .unwrap();
    assert!(crypt_setup.status.success());

    let one_file = tmp.path().join("report.txt");
    std::fs::write(&one_file, b"single-file-payload").unwrap();
    let dst_dir = tmp.path().join("single_dst");

    // Auto-detected local single-file copy -> directory.
    let cp_single = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "copy",
            one_file.to_str().unwrap(),
            dst_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cp_single.status.success(),
        "single-file copy failed: {}",
        String::from_utf8_lossy(&cp_single.stderr)
    );
    assert_eq!(
        std::fs::read(dst_dir.join("report.txt")).unwrap(),
        b"single-file-payload"
    );

    // `copyto` local file -> renamed file inside encrypted `vault:`.
    let copyto = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "copyto",
            one_file.to_str().unwrap(),
            "vault:docs/renamed.txt",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        copyto.status.success(),
        "copyto failed: {}",
        String::from_utf8_lossy(&copyto.stderr)
    );

    // Auto-detected remote single-file copy from `vault:docs/renamed.txt` -> local dir!
    let from_remote_dir = tmp.path().join("from_remote");
    let cp_remote = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "copy",
            "vault:docs/renamed.txt",
            from_remote_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cp_remote.status.success(),
        "remote single-file copy failed: {}",
        String::from_utf8_lossy(&cp_remote.stderr)
    );
    assert_eq!(
        std::fs::read(from_remote_dir.join("renamed.txt")).unwrap(),
        b"single-file-payload"
    );

    // `moveto` renames file and removes original source.
    let moved_dst = tmp.path().join("moved/final.txt");
    let moveto = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "moveto",
            one_file.to_str().unwrap(),
            moved_dst.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        moveto.status.success(),
        "moveto failed: {}",
        String::from_utf8_lossy(&moveto.stderr)
    );
    assert!(!one_file.exists(), "moveto must delete source after commit");
    assert_eq!(std::fs::read(&moved_dst).unwrap(), b"single-file-payload");

    // 3. Advanced filters (`--filter-from`, `--min-size`, `--max-size`, `--files-from`),
    //    `rship size --json`, concurrent `check --checkers 4`, and `resume` option persistence!
    let fsrc = tmp.path().join("filter_src");
    let fdst = tmp.path().join("filter_dst");
    std::fs::create_dir_all(fsrc.join("keep")).unwrap();
    std::fs::create_dir_all(fsrc.join("drop")).unwrap();
    std::fs::write(fsrc.join("keep/ok.txt"), vec![b'A'; 200]).unwrap();
    std::fs::write(fsrc.join("keep/tiny.txt"), vec![b'B'; 10]).unwrap();
    std::fs::write(fsrc.join("keep/huge.txt"), vec![b'C'; 2000]).unwrap();
    std::fs::write(fsrc.join("keep/ignored.log"), vec![b'D'; 200]).unwrap();
    std::fs::write(fsrc.join("drop/nope.txt"), vec![b'E'; 200]).unwrap();

    let rules_file = tmp.path().join("rules.txt");
    std::fs::write(
        &rules_file,
        "# sample filter rules\n- drop/\n+ *.txt\n- *\n",
    )
    .unwrap();

    let cp_filt = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "copy",
            fsrc.to_str().unwrap(),
            fdst.to_str().unwrap(),
            "--filter-from",
            rules_file.to_str().unwrap(),
            "--min-size",
            "100",
            "--max-size",
            "1000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cp_filt.status.success(),
        "filtered copy failed: {}",
        String::from_utf8_lossy(&cp_filt.stderr)
    );
    let cp_json: serde_json::Value = serde_json::from_slice(&cp_filt.stdout).unwrap();
    let job_id = cp_json["job_id"].as_str().unwrap().to_string();
    assert_eq!(cp_json["files_transferred"], 1);
    assert!(fdst.join("keep/ok.txt").exists());
    assert!(!fdst.join("keep/tiny.txt").exists());
    assert!(!fdst.join("keep/huge.txt").exists());
    assert!(!fdst.join("keep/ignored.log").exists());
    assert!(!fdst.join("drop/nope.txt").exists());

    // Delete `rules.txt`, add a second matching file & a non-matching file, then `rship resume <job_id>`:
    // persisted `options_json` MUST still enforce the exact original filters!
    std::fs::remove_file(&rules_file).unwrap();
    std::fs::write(fsrc.join("keep/ok2.txt"), vec![b'F'; 300]).unwrap();
    std::fs::write(fsrc.join("keep/blocked2.log"), vec![b'G'; 300]).unwrap();

    let resumed = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "resume",
            &job_id,
        ])
        .output()
        .unwrap();
    assert!(
        resumed.status.success(),
        "resume with persisted filters failed: {}",
        String::from_utf8_lossy(&resumed.stderr)
    );
    assert!(fdst.join("keep/ok2.txt").exists());
    assert!(
        !fdst.join("keep/blocked2.log").exists(),
        "resume must honor persisted --filter-from rules"
    );
    assert!(
        !fdst.join("keep/tiny.txt").exists(),
        "resume must honor persisted --min-size"
    );

    // `rship size --json` with `--files-from` + `rship check --checkers 4`.
    let files_list = tmp.path().join("files.txt");
    std::fs::write(&files_list, "keep/ok.txt\nkeep/ok2.txt\n").unwrap();
    let sz_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "size",
            fdst.to_str().unwrap(),
            "--files-from",
            files_list.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sz_out.status.success());
    let sz_json: serde_json::Value = serde_json::from_slice(&sz_out.stdout).unwrap();
    assert_eq!(sz_json["count"], 2);
    assert_eq!(sz_json["bytes"], 500);

    let chk_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "check",
            fsrc.to_str().unwrap(),
            fdst.to_str().unwrap(),
            "--files-from",
            files_list.to_str().unwrap(),
            "--checkers",
            "4",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        chk_out.status.success(),
        "concurrent check failed: {}",
        String::from_utf8_lossy(&chk_out.stderr)
    );
    let chk_json: serde_json::Value = serde_json::from_slice(&chk_out.stdout).unwrap();
    assert_eq!(chk_json["matched"], 2);
    assert_eq!(chk_json["differences"], 0);
}

#[test]
fn cli_fsync_modes_max_delete_percent_high_delete_warning_and_missing_root() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let state = tmp.path().join("state");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    std::fs::write(src.join("keep.txt"), b"keep").unwrap();

    // 1. `--fsync=always`, `--fsync=batch`, `--fsync=never` all succeed; invalid mode fails.
    for mode in ["always", "batch", "never"] {
        let out = Command::new(rship_bin())
            .args([
                "--config",
                cfg.to_str().unwrap(),
                "--state-dir",
                state.to_str().unwrap(),
                "copy",
                src.to_str().unwrap(),
                dst.to_str().unwrap(),
                "--fsync",
                mode,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "copy --fsync={mode} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let bad_fsync = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "copy",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--fsync",
            "bogus",
        ])
        .output()
        .unwrap();
    assert!(!bad_fsync.status.success());

    // 2. `--max-delete 50%` trips circuit breaker when >50% of dst files would be deleted.
    for i in 0..4 {
        std::fs::write(dst.join(format!("extra_{i}.txt")), b"extra").unwrap();
    }
    let blocked = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--max-delete",
            "50%",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    let blocked_json: serde_json::Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blocked_json["items_deleted"], 0);
    assert!(dst.join("extra_0.txt").exists());

    // 3. Without `--max-delete`, deleting >50% succeeds and prints `high_delete_warning`
    //    on stderr (human mode) and in `--json`.
    let warn_human = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(warn_human.status.success());
    let warn_stderr = String::from_utf8_lossy(&warn_human.stderr);
    assert!(
        warn_stderr.contains("50%") || warn_stderr.to_ascii_lowercase().contains("warning"),
        "expected high_delete_warning on stderr, got: {warn_stderr}"
    );

    let warn_json_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(warn_json_out.status.success());
    let warn_json: serde_json::Value = serde_json::from_slice(&warn_json_out.stdout).unwrap();
    assert_eq!(warn_json["items_deleted"], 4);
    assert!(
        warn_json["high_delete_warning"].is_string(),
        "expected high_delete_warning in JSON output: {warn_json}"
    );

    // 4. D3-local via CLI: syncing from a missing local root fails with exit code 3 (NotFound)
    //    and preserves every existing destination file!
    let missing_src = tmp.path().join("definitely_missing_mount");
    let missing_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            missing_src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        missing_out.status.code(),
        Some(3),
        "missing local root must exit with code 3 (NotFound); stdout={} stderr={}",
        String::from_utf8_lossy(&missing_out.stdout),
        String::from_utf8_lossy(&missing_out.stderr)
    );
    assert!(
        dst.join("keep.txt").exists(),
        "missing local source root must NEVER wipe destination"
    );
}

#[test]
fn cli_defaults_named_profiles_precedence_and_help_tiers_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let state = tmp.path().join("state");
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::create_dir_all(&dst).unwrap();

    std::fs::write(src.join("keep.txt"), b"hello").unwrap();
    std::fs::write(src.join("scratch.tmp"), b"ignored-by-default").unwrap();
    std::fs::write(src.join("debug.log"), b"ignored-by-profile").unwrap();
    std::fs::write(dst.join("extra.txt"), b"protected-by-max-delete").unwrap();

    std::fs::write(
        &cfg,
        r#"
[defaults]
transfers = 6
part_concurrency = 4
adaptive = true
max_buffer_mem = "2M"
exclude = ["*.tmp"]
proxy = "http://alice:topsecret@proxy.internal:8080"

[profiles.safe_backup]
max_delete = "0"
delete_mode = "before"
exclude = ["*.log"]
"#,
    )
    .unwrap();

    // 1. `[defaults]` applies to `copy` automatically: `adaptive = true` populates
    //    `final_small_concurrency`, `max_buffer_mem = "2M"` caps pool, and `*.tmp` is excluded.
    let copy_def = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "copy",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        copy_def.status.success(),
        "default copy failed: stdout={} stderr={}",
        String::from_utf8_lossy(&copy_def.stdout),
        String::from_utf8_lossy(&copy_def.stderr)
    );
    let copy_json: serde_json::Value = serde_json::from_slice(&copy_def.stdout).unwrap();
    assert_eq!(copy_json["files_transferred"], 2); // keep.txt + debug.log (scratch.tmp excluded)
    assert_eq!(copy_json["buffer_pool_cap_bytes"], 2 * 1024 * 1024);
    assert!(
        copy_json["final_small_concurrency"].is_number(),
        "defaults.adaptive=true must activate Falcon adaptive concurrency: {copy_json}"
    );
    assert!(dst.join("keep.txt").exists());
    assert!(dst.join("debug.log").exists());
    assert!(!dst.join("scratch.tmp").exists());

    // 2. Explicit `--no-adaptive` overrides `defaults.adaptive = true`.
    let no_adapt = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "copy",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--no-adaptive",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(no_adapt.status.success());
    let no_adapt_json: serde_json::Value = serde_json::from_slice(&no_adapt.stdout).unwrap();
    assert!(
        no_adapt_json["final_small_concurrency"].is_null(),
        "--no-adaptive must disable defaults.adaptive=true: {no_adapt_json}"
    );

    // 3. `-p safe_backup` layers profile excludes (`*.log`) onto defaults (`*.tmp`),
    //    applies consistently to `size`, and trips `max_delete = "0"` on `sync`.
    let size_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "-p",
            "safe_backup",
            "size",
            src.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(size_out.status.success());
    let size_json: serde_json::Value = serde_json::from_slice(&size_out.stdout).unwrap();
    assert_eq!(size_json["count"], 1); // only keep.txt survives *.tmp + *.log

    let sync_blocked = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            "-p",
            "safe_backup",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(sync_blocked.status.code(), Some(2));
    assert!(
        dst.join("extra.txt").exists(),
        "profile max_delete=0 must protect extra.txt"
    );

    // 4. Explicit CLI `--max-delete off --delete-mode after` overrides profile `max_delete = "0"`.
    let sync_override = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            "-p",
            "safe_backup",
            src.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--max-delete",
            "off",
            "--delete-mode",
            "after",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        sync_override.status.success(),
        "sync override failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sync_override.stdout),
        String::from_utf8_lossy(&sync_override.stderr)
    );
    assert!(!dst.join("extra.txt").exists());

    // 5. Unknown profile fails fast with exit code 7 (`config`) and lists available names.
    let bad_prof = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "--profile",
            "nonexistent",
            "size",
            src.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_prof.status.code(), Some(7));
    let bad_prof_text = String::from_utf8_lossy(&bad_prof.stdout);
    assert!(bad_prof_text.contains("safe_backup"));

    // 6. `config profiles` & `config profiles --json` inspect presets and scrub proxy secrets.
    let prof_list = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "config",
            "profiles",
        ])
        .output()
        .unwrap();
    assert!(prof_list.status.success());
    let prof_stdout = String::from_utf8_lossy(&prof_list.stdout);
    assert!(prof_stdout.contains("safe_backup"));
    assert!(prof_stdout.contains("***REDACTED***@proxy.internal:8080"));
    assert!(!prof_stdout.contains("topsecret"));

    let prof_json_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "config",
            "profiles",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(prof_json_out.status.success());
    let prof_json: serde_json::Value = serde_json::from_slice(&prof_json_out.stdout).unwrap();
    assert_eq!(prof_json["defaults"]["transfers"], 6);
    assert_eq!(prof_json["profiles"]["safe_backup"]["max_delete"], "0");
    assert!(!prof_json.to_string().contains("topsecret"));

    // 7. Short `-h` stays concise while `--help` exposes grouped advanced/network/backend options.
    let short_h = Command::new(rship_bin())
        .args(["copy", "-h"])
        .output()
        .unwrap();
    assert!(short_h.status.success());
    let short_txt = String::from_utf8_lossy(&short_h.stdout);
    assert!(short_txt.contains("--profile"));
    assert!(short_txt.contains("--delete-mode"));
    assert!(!short_txt.contains("--drive-stop-on-upload-limit"));

    let long_h = Command::new(rship_bin())
        .args(["copy", "--help"])
        .output()
        .unwrap();
    assert!(long_h.status.success());
    let long_txt = String::from_utf8_lossy(&long_h.stdout);
    assert!(long_txt.contains("Performance & Concurrency:"));
    assert!(long_txt.contains("Network & Rate Limits:"));
    assert!(long_txt.contains("Backend Overrides:"));
    assert!(long_txt.contains("--drive-stop-on-upload-limit"));
}

#[test]
fn cli_gc_dry_run_expired_ops_jobs_inventory_vacuum_config_rm_and_bisync_maintenance() {
    use rship_core::path::RelPath;
    use rship_core::state::{
        DeltaChangeBatch, DeltaInventoryStore, DeltaNodeRecord, DeltaScope, DstPrecondition,
        JobMode, JobRecord, JobStatus, JournalStore, OperationRecord, OperationState,
        SourceVersion, compute_session_key, integrity_marker_key,
    };
    use rship_core::types::EntryKind;
    use rship_state::{ProcessLock, StateActor};
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let state = tmp.path().join("state");
    let keep_dir = tmp.path().join("keep_local");
    let rm_dir = tmp.path().join("rm_local");
    std::fs::create_dir_all(&keep_dir).unwrap();
    std::fs::create_dir_all(&rm_dir).unwrap();

    // Configure two local remotes (testing provider-agnostic inventory cleanup on non-gdrive remotes too).
    std::fs::write(
        &cfg,
        format!(
            "[remotes.keep_rem]\ntype = \"local\"\nroot = {:?}\n\n[remotes.rm_rem]\ntype = \"local\"\nroot = {:?}\n",
            keep_dir.display().to_string(),
            rm_dir.display().to_string(),
        ),
    )
    .unwrap();

    let now = rship_core::time::now_unix_secs();
    let old = now - 60 * 86_400;

    // Seed journal jobs, operations (abandoned active, live active, integrity marker), and 3 inventory shards
    // (`keep_rem`, `rm_rem`, and `orphan_rem` not in config.toml).
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let actor = StateActor::open(&state).unwrap();
        actor
            .upsert_job(&JobRecord {
                job_id: "job-old-done".into(),
                mode: JobMode::Sync,
                src_spec: "a".into(),
                dst_spec: "b".into(),
                status: JobStatus::Completed,
                files_total: 1,
                files_done: 1,
                bytes_total: 10,
                bytes_done: 10,
                created_at: old,
                updated_at: old,
                options_json: None,
                resume_cursor: None,
            })
            .await
            .unwrap();
        actor
            .upsert_job(&JobRecord {
                job_id: "job-recent-done".into(),
                mode: JobMode::Sync,
                src_spec: "a".into(),
                dst_spec: "b".into(),
                status: JobStatus::Completed,
                files_total: 1,
                files_done: 1,
                bytes_total: 10,
                bytes_done: 10,
                created_at: now - 30,
                updated_at: now - 30,
                options_json: None,
                resume_cursor: None,
            })
            .await
            .unwrap();

        let mk_op = |id: &str, kind: &str, st: OperationState, upd: i64, exp: Option<i64>| {
            let rel = RelPath::parse(&format!("{id}.bin")).unwrap();
            let raw = compute_session_key("local://a", id, &format!("{kind}://b"), &rel);
            let skey = if st == OperationState::IntegrityFailed {
                integrity_marker_key(&raw)
            } else {
                raw
            };
            OperationRecord {
                op_id: id.into(),
                session_key: skey,
                job_id: "job-ops".into(),
                src_endpoint: "local://a".into(),
                dst_endpoint: format!("{kind}://b"),
                src_raw_path: format!("{id}.bin"),
                dst_raw_path: format!("{id}.bin"),
                dst_nfc_path: rel,
                src_version: SourceVersion {
                    node_id: None,
                    size: 512,
                    mtime_ns: 1,
                    ctime_ns: None,
                    etag: None,
                },
                dst_precondition: DstPrecondition::Absent,
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: kind.into(),
                session_token: Some(format!("tok-{id}")),
                backend_meta: "{}".into(),
                planned_chunk_size: 256,
                confirmed_offset: 0,
                state: st,
                created_at: upd,
                updated_at: upd,
                expires_at: exp,
            }
        };
        // Abandoned session (row and local deadline untouched for 30+ days): plain `gc`
        // removes it. A merely expired local deadline would not be enough.
        actor
            .put_operation(&mk_op(
                "op-expired-gcs",
                "gcs",
                OperationState::Active,
                now - 40 * 86_400,
                Some(now - 35 * 86_400),
            ))
            .await
            .unwrap();
        actor
            .put_operation(&mk_op(
                "op-live-s3",
                "s3",
                OperationState::Active,
                now - 60,
                None,
            ))
            .await
            .unwrap();
        actor
            .put_operation(&mk_op(
                "op-integrity-keep",
                "gcs",
                OperationState::IntegrityFailed,
                old,
                Some(old),
            ))
            .await
            .unwrap();

        for remote in ["keep_rem", "rm_rem", "orphan_rem"] {
            let scope = DeltaScope::new(remote, "p", "root", "root");
            actor
                .apply_change_batch(
                    &scope,
                    DeltaChangeBatch {
                        expected_token: None,
                        upserts: vec![DeltaNodeRecord {
                            file_id: "f1".into(),
                            parent_id: Some("root".into()),
                            raw_name: "a.txt".into(),
                            nfc_name: "a.txt".into(),
                            kind: EntryKind::File,
                            size: 10,
                            mtime_ns: 1,
                            md5: None,
                            trashed: false,
                            generation: 1,
                            updated_at: now,
                        }],
                        remove_file_ids: vec![],
                        evict_subtree_root_ids: vec![],
                        new_start_page_token: Some("tok".into()),
                        validated_at: None,
                        updated_at: now,
                    },
                )
                .await
                .unwrap();
        }
        actor.shutdown().await.unwrap();
    });

    let count_inv_dbs = || -> usize {
        std::fs::read_dir(state.join("inventory"))
            .unwrap()
            .flatten()
            .filter(|e| e.path().extension().and_then(|x| x.to_str()) == Some("db"))
            .count()
    };
    assert_eq!(count_inv_dbs(), 3);

    // 1. `rship config rm rm_rem` removes `rm_rem`'s inventory shard provider-agnostically.
    let rm_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "config",
            "rm",
            "rm_rem",
        ])
        .output()
        .unwrap();
    assert!(
        rm_out.status.success(),
        "config rm failed: {}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
    assert_eq!(
        count_inv_dbs(),
        2,
        "config rm must delete removed remote's inventory shard"
    );

    // 2. `rship gc --prune-inventory --older-than 30d --dry-run --json` previews without deleting
    //    and preserves the default 1,000-job history floor (`pruned_jobs == 0`).
    let dry_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--prune-inventory",
            "--older-than",
            "30d",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success());
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["cleaned_operations"], 1); // op-expired-gcs
    assert_eq!(dry_json["pruned_jobs"], 0); // `--prune-inventory` keeps the 1,000-job floor
    assert_eq!(dry_json["pruned_inventory_shards"], 1); // orphan_rem
    assert_eq!(
        count_inv_dbs(),
        2,
        "dry-run must not delete inventory shards"
    );

    // 3. Real `rship gc --prune-inventory --older-than 30d --vacuum --json` executes cleanly
    //    while keeping `job-old-done` under the default job-history floor.
    let gc_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--prune-inventory",
            "--older-than",
            "30d",
            "--vacuum",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        gc_out.status.success(),
        "gc failed: {}",
        String::from_utf8_lossy(&gc_out.stderr)
    );
    let gc_json: serde_json::Value = serde_json::from_slice(&gc_out.stdout).unwrap();
    assert_eq!(gc_json["ok"], true);
    assert_eq!(gc_json["cleaned_operations"], 1);
    assert_eq!(gc_json["pruned_jobs"], 0);
    assert_eq!(gc_json["pruned_inventory_shards"], 1);
    assert_eq!(
        count_inv_dbs(),
        1,
        "only keep_rem inventory shard must remain"
    );

    // 3b. Explicit `rship gc --older-than 30d --json` (without `--prune-inventory`) sets
    //     `keep_recent = 0` and prunes `job-old-done` while preserving `job-recent-done`.
    let gc_jobs = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--older-than",
            "30d",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(gc_jobs.status.success());
    let gc_jobs_json: serde_json::Value = serde_json::from_slice(&gc_jobs.stdout).unwrap();
    assert_eq!(gc_jobs_json["ok"], true);
    assert_eq!(gc_jobs_json["pruned_jobs"], 1);

    // Verify `op-live-s3` and `op-integrity-keep` survived, and `job-recent-done` survived.
    let st_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(st_out.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&st_out.stdout).unwrap();
    let op_ids: Vec<&str> = st_json["active_operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["op_id"].as_str())
        .collect();
    assert!(op_ids.contains(&"op-live-s3"));
    assert!(op_ids.contains(&"op-integrity-keep"));
    assert!(!op_ids.contains(&"op-expired-gcs"));
    let job_ids: Vec<&str> = st_json["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|j| j["job_id"].as_str())
        .collect();
    assert!(job_ids.contains(&"job-recent-done"));
    assert!(!job_ids.contains(&"job-old-done"));

    // 4. `rship bisync` also triggers throttled maintenance (sweeping stale locks).
    let stale_lock = ProcessLock::try_acquire(&state.join("locks"), "stale-bisync-lock").unwrap();
    let stale_lock_path = stale_lock.path().to_path_buf();
    drop(stale_lock);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stale_lock_path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(48 * 3600))
        .unwrap();

    let ba = tmp.path().join("bisync_a");
    let bb = tmp.path().join("bisync_b");
    std::fs::create_dir_all(&ba).unwrap();
    std::fs::create_dir_all(&bb).unwrap();
    std::fs::write(ba.join("hi.txt"), b"hi").unwrap();
    let bi_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "bisync",
            ba.to_str().unwrap(),
            bb.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        bi_out.status.success(),
        "bisync failed: {}",
        String::from_utf8_lossy(&bi_out.stderr)
    );
    assert!(
        !stale_lock_path.exists(),
        "bisync must trigger throttled maintenance and sweep >24h stale locks"
    );
}

#[test]
fn cli_gc_safety_invariants_dry_run_parity_wal_preservation_and_conflicts() {
    use rship_core::path::RelPath;
    use rship_core::state::{
        DeltaChangeBatch, DeltaInventoryStore, DeltaNodeRecord, DeltaScope, DstPrecondition,
        JobMode, JobRecord, JobStatus, JournalStore, OperationRecord, OperationState,
        SourceVersion, compute_session_key, integrity_marker_key,
    };
    use rship_core::types::EntryKind;
    use rship_state::{ProcessLock, StateActor};
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let state = tmp.path().join("state");
    let missing_state = tmp.path().join("never_created_state");
    let keep_dir = tmp.path().join("keep_local");
    std::fs::create_dir_all(&keep_dir).unwrap();
    std::fs::write(
        &cfg,
        format!(
            "[remotes.keep_rem]\ntype = \"local\"\nroot = {:?}\n",
            keep_dir.display().to_string(),
        ),
    )
    .unwrap();

    // 1. `--dry-run` on a non-existent state_dir must not create `state_dir` or `journal.db`.
    let dry_missing = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            missing_state.to_str().unwrap(),
            "gc",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_missing.status.success());
    let dry_missing_json: serde_json::Value = serde_json::from_slice(&dry_missing.stdout).unwrap();
    assert_eq!(dry_missing_json["ok"], true);
    assert_eq!(dry_missing_json["dry_run"], true);
    assert_eq!(dry_missing_json["cleaned_operations"], 0);
    assert!(
        !missing_state.exists(),
        "gc --dry-run must never create a non-existent state_dir"
    );

    // 2. `--remote-multipart` rejects conflicting flags `--all`, `--prune-inventory`, `--vacuum`.
    for bad_flag in ["--all", "--prune-inventory", "--vacuum"] {
        let out = Command::new(rship_bin())
            .args([
                "--config",
                cfg.to_str().unwrap(),
                "--state-dir",
                missing_state.to_str().unwrap(),
                "gc",
                "--remote-multipart",
                "r2:bucket",
                bad_flag,
            ])
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "gc --remote-multipart with {bad_flag} must be rejected by clap"
        );
    }

    // 3. Seed `Completing`, `NeedsReconciliation` (old & fresh), non-expiring `Active`,
    //    `IntegrityFailed`, and an expired `Active` op sharing `job_id == "job-linked-old"`.
    let now = rship_core::time::now_unix_secs();
    let old = now - 60 * 86_400;
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let actor = StateActor::open(&state).unwrap();
        actor
            .upsert_job(&JobRecord {
                job_id: "job-linked-old".into(),
                mode: JobMode::Sync,
                src_spec: "a".into(),
                dst_spec: "b".into(),
                status: JobStatus::Completed,
                files_total: 1,
                files_done: 1,
                bytes_total: 10,
                bytes_done: 10,
                created_at: old,
                updated_at: old,
                options_json: None,
                resume_cursor: None,
            })
            .await
            .unwrap();

        let mk_op =
            |id: &str, job_id: &str, kind: &str, st: OperationState, upd: i64, exp: Option<i64>| {
                let rel = RelPath::parse(&format!("{id}.bin")).unwrap();
                let raw = compute_session_key("local://a", id, &format!("{kind}://b"), &rel);
                let skey = if st == OperationState::IntegrityFailed {
                    integrity_marker_key(&raw)
                } else {
                    raw
                };
                OperationRecord {
                    op_id: id.into(),
                    session_key: skey,
                    job_id: job_id.into(),
                    src_endpoint: "local://a".into(),
                    dst_endpoint: format!("{kind}://b"),
                    src_raw_path: format!("{id}.bin"),
                    dst_raw_path: format!("{id}.bin"),
                    dst_nfc_path: rel,
                    src_version: SourceVersion {
                        node_id: None,
                        size: 512,
                        mtime_ns: 1,
                        ctime_ns: None,
                        etag: None,
                    },
                    dst_precondition: DstPrecondition::Absent,
                    existing_dst_node_id: None,
                    remote_op_id: None,
                    backend_kind: kind.into(),
                    session_token: Some(format!("tok-{id}")),
                    backend_meta: "{}".into(),
                    planned_chunk_size: 256,
                    confirmed_offset: 0,
                    state: st,
                    created_at: upd,
                    updated_at: upd,
                    expires_at: exp,
                }
            };

        for op in [
            mk_op(
                "op-completing-old",
                "job-other",
                "s3",
                OperationState::Completing,
                old,
                None,
            ),
            mk_op(
                "op-reconcile-old",
                "job-other",
                "s3",
                OperationState::NeedsReconciliation,
                old,
                None,
            ),
            mk_op(
                "op-reconcile-fresh",
                "job-other",
                "s3",
                OperationState::NeedsReconciliation,
                now - 10,
                None,
            ),
            mk_op(
                "op-nonexp-active-old",
                "job-other",
                "s3",
                OperationState::Active,
                old,
                None,
            ),
            mk_op(
                "op-integrity-keep",
                "job-other",
                "s3",
                OperationState::IntegrityFailed,
                old,
                None,
            ),
            mk_op(
                "op-expired-linked",
                "job-linked-old",
                "gcs",
                OperationState::Active,
                old,
                Some(now - 7200),
            ),
        ] {
            actor.put_operation(&op).await.unwrap();
        }

        let scope = DeltaScope::new("keep_rem", "p", "root", "root");
        actor
            .apply_change_batch(
                &scope,
                DeltaChangeBatch {
                    expected_token: None,
                    upserts: vec![DeltaNodeRecord {
                        file_id: "f1".into(),
                        parent_id: Some("root".into()),
                        raw_name: "a.txt".into(),
                        nfc_name: "a.txt".into(),
                        kind: EntryKind::File,
                        size: 10,
                        mtime_ns: 1,
                        md5: None,
                        trashed: false,
                        generation: 1,
                        updated_at: old,
                    }],
                    remove_file_ids: vec![],
                    evict_subtree_root_ids: vec![],
                    new_start_page_token: Some("tok".into()),
                    validated_at: None,
                    updated_at: old,
                },
            )
            .await
            .unwrap();
        actor.shutdown().await.unwrap();
    });

    // Backdate the `keep_rem` inventory shard so it qualifies as idle (>30d), and add an old lock.
    let inv_db = std::fs::read_dir(state.join("inventory"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|x| x.to_str()) == Some("db"))
        .unwrap();
    let old_sys = SystemTime::now() - Duration::from_secs(60 * 86_400);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&inv_db)
        .unwrap()
        .set_modified(old_sys)
        .unwrap();
    let lock = ProcessLock::try_acquire(&state.join("locks"), "preview-stale").unwrap();
    let lock_path = lock.path().to_path_buf();
    drop(lock);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&lock_path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(48 * 3600))
        .unwrap();

    // 4. `gc --prune-inventory --older-than 30d` without a `config.toml` MUST NOT wipe
    //    active shards as orphans (only idle check applies if `--older-than` matches).
    //    First check without `--older-than` and missing `--config`: must prune 0 shards!
    let missing_cfg = tmp.path().join("missing_config.toml");
    let no_cfg_gc = Command::new(rship_bin())
        .args([
            "--config",
            missing_cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--prune-inventory",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(no_cfg_gc.status.success());
    let no_cfg_json: serde_json::Value = serde_json::from_slice(&no_cfg_gc.stdout).unwrap();
    assert_eq!(
        no_cfg_json["pruned_inventory_shards"], 0,
        "missing config.toml must never treat existing shards as orphans"
    );

    // 5. `gc --older-than 0s --dry-run --json` (WITHOUT `--all`) MUST:
    //    - protect `Completing`, `NeedsReconciliation`, non-expiring `Active`, `IntegrityFailed`
    //    - count `op-expired-linked` (1) AND accurately preview `job-linked-old` (1) even though
    //      `op-expired-linked.job_id == "job-linked-old"`
    //    - preview `swept_locks == 1`
    let dry_ops = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--older-than",
            "0s",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_ops.status.success());
    let dry_ops_json: serde_json::Value = serde_json::from_slice(&dry_ops.stdout).unwrap();
    assert_eq!(dry_ops_json["cleaned_operations"], 1);
    assert_eq!(dry_ops_json["pruned_jobs"], 1);
    assert_eq!(dry_ops_json["swept_locks"], 1);
    assert!(lock_path.exists(), "dry-run must not delete stale lock");

    // 6. Real `gc --older-than 0s --json` matches the dry-run counts and keeps all protected ops!
    let real_ops = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--older-than",
            "0s",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(real_ops.status.success());
    let real_ops_json: serde_json::Value = serde_json::from_slice(&real_ops.stdout).unwrap();
    assert_eq!(real_ops_json["cleaned_operations"], 1);
    assert_eq!(real_ops_json["pruned_jobs"], 1);
    assert_eq!(real_ops_json["swept_locks"], 1);
    assert!(!lock_path.exists());

    let st1 = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    let st1_json: serde_json::Value = serde_json::from_slice(&st1.stdout).unwrap();
    let ops1: Vec<&str> = st1_json["active_operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["op_id"].as_str())
        .collect();
    assert!(ops1.contains(&"op-completing-old"));
    assert!(ops1.contains(&"op-reconcile-old"));
    assert!(ops1.contains(&"op-reconcile-fresh"));
    assert!(ops1.contains(&"op-nonexp-active-old"));
    assert!(ops1.contains(&"op-integrity-keep"));
    assert!(!ops1.contains(&"op-expired-linked"));

    // 7. `--dry-run` on idle shard must preserve its mtime so the immediately following real
    //    `gc --prune-inventory --older-than 30d` actually deletes it!
    let mtime_before = std::fs::metadata(&inv_db).unwrap().modified().unwrap();
    let dry_inv = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--prune-inventory",
            "--older-than",
            "30d",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_inv.status.success());
    let dry_inv_json: serde_json::Value = serde_json::from_slice(&dry_inv.stdout).unwrap();
    assert_eq!(dry_inv_json["pruned_inventory_shards"], 1);
    assert_eq!(
        std::fs::metadata(&inv_db).unwrap().modified().unwrap(),
        mtime_before,
        "dry-run must never mutate inventory shard mtime"
    );

    let real_inv = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--prune-inventory",
            "--older-than",
            "30d",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(real_inv.status.success());
    let real_inv_json: serde_json::Value = serde_json::from_slice(&real_inv.stdout).unwrap();
    assert_eq!(real_inv_json["pruned_inventory_shards"], 1);
    assert!(!inv_db.exists(), "idle inventory shard must be removed");

    // 8. `--all --older-than 30d` narrows `--all`: cleans the 60d-old protected ops
    //    while keeping `op-reconcile-fresh` (10s old) AND `op-integrity-keep` (never deleted).
    let gc_all_old = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--all",
            "--older-than",
            "30d",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        gc_all_old.status.success(),
        "gc --all --older-than 30d failed: {}",
        String::from_utf8_lossy(&gc_all_old.stderr)
    );
    let gc_all_json: serde_json::Value = serde_json::from_slice(&gc_all_old.stdout).unwrap();
    assert_eq!(gc_all_json["cleaned_operations"], 3); // completing-old, reconcile-old, nonexp-active-old

    let st2 = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    let st2_json: serde_json::Value = serde_json::from_slice(&st2.stdout).unwrap();
    let ops2: Vec<&str> = st2_json["active_operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["op_id"].as_str())
        .collect();
    assert!(ops2.contains(&"op-reconcile-fresh"));
    assert!(ops2.contains(&"op-integrity-keep"));
    assert_eq!(ops2.len(), 2);

    // 9. Fresh `Intent` protection (with live local `.rship.part.*`), `--older-than` filtering
    //    on `!all` dead ops, and abort-error retention for unsupported/disabled backends.
    let live_part = keep_dir.join(".rship.part.op-fresh-intent");
    std::fs::write(&live_part, b"in-flight-local-bytes").unwrap();
    rt.block_on(async {
        let actor = StateActor::open(&state).unwrap();
        let make_extra = |id: &str,
                          kind: &str,
                          dst_ep: &str,
                          st: OperationState,
                          upd: i64,
                          tok: Option<&str>| {
            let rel = RelPath::parse(&format!("{id}.bin")).unwrap();
            let skey = compute_session_key("local://a", id, dst_ep, &rel);
            OperationRecord {
                op_id: id.into(),
                session_key: skey,
                job_id: "job-extra".into(),
                src_endpoint: "local://a".into(),
                dst_endpoint: dst_ep.into(),
                src_raw_path: format!("{id}.bin"),
                dst_raw_path: format!("{id}.bin"),
                dst_nfc_path: rel,
                src_version: SourceVersion {
                    node_id: None,
                    size: 128,
                    mtime_ns: 1,
                    ctime_ns: None,
                    etag: None,
                },
                dst_precondition: DstPrecondition::Absent,
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: kind.into(),
                session_token: tok.map(str::to_string),
                backend_meta: "{}".into(),
                planned_chunk_size: 128,
                confirmed_offset: 0,
                state: st,
                created_at: upd,
                updated_at: upd,
                expires_at: None,
            }
        };
        let local_ep = format!("local://{}", keep_dir.display());
        actor
            .put_operation(&make_extra(
                "op-fresh-intent",
                "local",
                &local_ep,
                OperationState::Intent,
                now - 5,
                None,
            ))
            .await
            .unwrap();
        actor
            .put_operation(&make_extra(
                "op-old-intent",
                "gcs",
                "gcs://b",
                OperationState::Intent,
                now - 25 * 3600,
                None,
            ))
            .await
            .unwrap();
        actor
            .put_operation(&make_extra(
                "op-recent-aborted",
                "gcs",
                "gcs://b",
                OperationState::Aborted,
                now - 60,
                None,
            ))
            .await
            .unwrap();
        actor
            .put_operation(&make_extra(
                "op-unsupported-active",
                "nonexistent_backend",
                "nonexistent://b",
                OperationState::Active,
                old,
                Some("tok-unsupported"),
            ))
            .await
            .unwrap();
        actor.shutdown().await.unwrap();
    });

    // `gc --older-than 7d` (without `--all`) keeps `op-fresh-intent` (5s old), keeps its
    // live `.rship.part.op-fresh-intent` file, keeps `op-old-intent` (25h < 7d), AND keeps
    // `op-recent-aborted` (60s < 7d)!
    let gc_7d = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--older-than",
            "7d",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(gc_7d.status.success());
    let gc_7d_json: serde_json::Value = serde_json::from_slice(&gc_7d.stdout).unwrap();
    assert_eq!(gc_7d_json["cleaned_operations"], 0);
    assert!(
        live_part.exists(),
        "live local staging file for fresh Intent must NOT be unlinked by gc"
    );

    // `gc --older-than 0s` (without `--all`) cleans `op-old-intent` (>1h floor) and
    // `op-recent-aborted`, while STILL protecting 5s-old `op-fresh-intent` and `live_part`!
    let gc_0s = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--older-than",
            "0s",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(gc_0s.status.success());
    let gc_0s_json: serde_json::Value = serde_json::from_slice(&gc_0s.stdout).unwrap();
    assert_eq!(gc_0s_json["cleaned_operations"], 2); // op-old-intent + op-recent-aborted
    assert!(
        live_part.exists(),
        "gc --older-than 0s without --all must keep fresh Intent and its local staging file"
    );

    // `gc --all --older-than 30d` attempts to abort `op-unsupported-active`, fails because
    // the provider is unsupported/disabled, returns non-zero (`ok: false`), and RETAINS the row!
    let gc_unsup = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "gc",
            "--all",
            "--older-than",
            "30d",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !gc_unsup.status.success(),
        "gc --all must exit non-zero when an operation abort fails"
    );
    let gc_unsup_json: serde_json::Value = serde_json::from_slice(&gc_unsup.stdout).unwrap();
    assert_eq!(gc_unsup_json["ok"], false);
    assert_eq!(gc_unsup_json["cleaned_operations"], 0);
    assert!(
        !gc_unsup_json["errors"].as_array().unwrap().is_empty(),
        "abort failure must be reported in JSON errors"
    );

    let st3 = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    let st3_json: serde_json::Value = serde_json::from_slice(&st3.stdout).unwrap();
    let ops3: Vec<&str> = st3_json["active_operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["op_id"].as_str())
        .collect();
    assert!(ops3.contains(&"op-fresh-intent"));
    assert!(ops3.contains(&"op-unsupported-active"));
    assert!(ops3.contains(&"op-reconcile-fresh"));
    assert!(ops3.contains(&"op-integrity-keep"));
}

fn r12_snapshot(dir: &std::path::Path) -> Vec<(String, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let meta = e.metadata().unwrap();
            if meta.is_dir() {
                stack.push(e.path());
            } else {
                out.push((
                    e.path().strip_prefix(dir).unwrap().display().to_string(),
                    meta.len(),
                    meta.modified().unwrap(),
                ));
            }
        }
    }
    out.sort();
    out
}

/// Review 2026-12 findings 4 and 5 through the CLI: `rship gc --all` skips a job that another
/// process is running and says so, `rship status` shows a crashed `running` job as
/// interrupted, `--prune-baselines` removes unused baseline shards, and `--dry-run` is
/// strictly read-only.
#[test]
fn r12_cli_gc_and_status_respect_running_jobs_and_prune_baselines() {
    use rship_core::path::RelPath;
    use rship_core::state::{
        BaselineRecord, BisyncPairState, DstPrecondition, JobMode, JobRecord, JobStatus,
        JournalStore, OperationRecord, OperationState, SourceVersion, compute_pair_key,
        compute_session_key,
    };
    use rship_core::types::EntryKind;
    use rship_state::{JobLock, StateActor};
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let state = tmp.path().join("state");
    let now = rship_core::time::now_unix_secs();
    let old = now - 60 * 86_400;
    let pair_old = compute_pair_key("local://dump", "local://backups/2026-01-01");
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let actor = StateActor::open(&state).unwrap();
        for (id, status, at) in [
            ("job-live", JobStatus::Running, now - 10),
            ("job-crashed", JobStatus::Running, now - 10),
        ] {
            actor
                .upsert_job(&JobRecord {
                    job_id: id.into(),
                    mode: JobMode::Copy,
                    src_spec: "a".into(),
                    dst_spec: "b".into(),
                    status,
                    files_total: 1,
                    files_done: 0,
                    bytes_total: 10,
                    bytes_done: 0,
                    created_at: at,
                    updated_at: at,
                    options_json: None,
                    resume_cursor: None,
                })
                .await
                .unwrap();
        }
        let mk_op = |id: &str, job: &str, st: OperationState, upd: i64| {
            let rel = RelPath::parse(&format!("{id}.bin")).unwrap();
            OperationRecord {
                op_id: id.into(),
                session_key: compute_session_key("local://a", id, "gcs://b", &rel),
                job_id: job.into(),
                src_endpoint: "local://a".into(),
                dst_endpoint: "gcs://b".into(),
                src_raw_path: format!("{id}.bin"),
                dst_raw_path: format!("{id}.bin"),
                dst_nfc_path: rel,
                src_version: SourceVersion {
                    node_id: None,
                    size: 10,
                    mtime_ns: 1,
                    ctime_ns: None,
                    etag: None,
                },
                dst_precondition: DstPrecondition::Absent,
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: "gcs".into(),
                session_token: Some(format!("tok-{id}")),
                backend_meta: "{}".into(),
                planned_chunk_size: 8,
                confirmed_offset: 0,
                state: st,
                created_at: upd,
                updated_at: upd,
                expires_at: None,
            }
        };
        // `Completing` needs no remote abort, so `gc --all` would delete it if it could.
        actor
            .put_operation(&mk_op(
                "op-live",
                "job-live",
                OperationState::Completing,
                now - 10,
            ))
            .await
            .unwrap();
        actor
            .put_operation(&mk_op(
                "op-crashed",
                "job-crashed",
                OperationState::Verified,
                old,
            ))
            .await
            .unwrap();
        actor
            .commit_verified_transfer(
                None,
                Some(&BaselineRecord {
                    pair_key: pair_old.clone(),
                    nfc_path: RelPath::parse("dump.sql").unwrap(),
                    kind: EntryKind::File,
                    size: 1,
                    src_mtime_ns: 1,
                    dst_mtime_ns: 1,
                    src_node_id: None,
                    dst_node_id: None,
                    dst_etag: None,
                    hash_kind: None,
                    hash_hex: None,
                    updated_at: old,
                }),
                "job-old",
                1,
            )
            .await
            .unwrap();
        actor
            .upsert_bisync_state(&BisyncPairState {
                pair_key: pair_old.clone(),
                filter_hash: "h".into(),
                last_a_files: 1,
                last_b_files: 1,
                updated_at: old,
            })
            .await
            .unwrap();
        actor.shutdown().await.unwrap();
    });
    let shard = state.join("baselines").join(format!("{pair_old}.db"));
    for suffix in ["", "-wal"] {
        let mut p = shard.as_os_str().to_os_string();
        p.push(suffix);
        if let Ok(f) = std::fs::OpenOptions::new().write(true).open(&p) {
            f.set_modified(SystemTime::now() - Duration::from_secs(60 * 86_400))
                .unwrap();
        }
    }

    // This test process plays the process that is running `job-live`.
    let live = rt.block_on(JobLock::acquire(&state, "job-live")).unwrap();
    let run = |args: &[&str]| {
        let mut full = vec![
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
        ];
        full.extend_from_slice(args);
        Command::new(rship_bin()).args(&full).output().unwrap()
    };
    let json_of = |out: &std::process::Output| -> serde_json::Value {
        assert!(
            out.status.success(),
            "rship failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let st = json_of(&run(&["status", "--json"]));
    let job = |id: &str| {
        st["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["job_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(job("job-live")["status"], "running");
    assert_eq!(job("job-live")["running"], true);
    assert_eq!(job("job-crashed")["status"], "interrupted");
    assert_eq!(job("job-crashed")["running"], false);
    assert_eq!(st["baselines"]["shards"], 1);
    let text = run(&["status"]);
    assert!(String::from_utf8_lossy(&text.stdout).contains("interrupted"));

    let missing_age = run(&["gc", "--prune-baselines"]);
    assert!(
        !missing_age.status.success(),
        "--prune-baselines without --older-than must be rejected"
    );

    // Dry runs report what would happen and change nothing on disk.
    let before = r12_snapshot(&state);
    let dry_all = json_of(&run(&["gc", "--all", "--dry-run", "--json"]));
    assert_eq!(dry_all["cleaned_operations"], 1);
    assert_eq!(
        dry_all["skipped_running_jobs"],
        serde_json::json!(["job-live"])
    );
    assert_eq!(dry_all["skipped_running_operations"], 1);
    let dry_base = json_of(&run(&[
        "gc",
        "--prune-baselines",
        "--older-than",
        "30d",
        "--dry-run",
        "--json",
    ]));
    assert_eq!(dry_base["pruned_baselines"].as_array().unwrap().len(), 1);
    assert_eq!(
        dry_base["pruned_baselines"][0]["pair_key"],
        pair_old.as_str()
    );
    assert_eq!(dry_base["baseline_shards"], 1);
    assert_eq!(
        r12_snapshot(&state),
        before,
        "gc --dry-run must not create, modify or remove any file"
    );

    let gc_all = json_of(&run(&["gc", "--all", "--json"]));
    assert_eq!(gc_all["cleaned_operations"], 1);
    assert_eq!(
        gc_all["skipped_running_jobs"],
        serde_json::json!(["job-live"])
    );
    let text_gc = run(&["gc", "--all"]);
    assert!(
        String::from_utf8_lossy(&text_gc.stdout).contains("running job(s): job-live"),
        "{}",
        String::from_utf8_lossy(&text_gc.stdout)
    );
    let gc_base = json_of(&run(&[
        "gc",
        "--prune-baselines",
        "--older-than",
        "30d",
        "--json",
    ]));
    assert_eq!(gc_base["pruned_baselines"].as_array().unwrap().len(), 1);
    assert_eq!(gc_base["baseline_shards"], 0);
    assert!(!shard.exists());

    let st2 = json_of(&run(&["status", "--json"]));
    let ops: Vec<&str> = st2["active_operations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["op_id"].as_str())
        .collect();
    assert_eq!(
        ops,
        vec!["op-live"],
        "the running job's rows must survive gc --all"
    );

    // Once the job stops, `gc --all` may clean its rows too.
    drop(live);
    let gc_after = json_of(&run(&["gc", "--all", "--json"]));
    assert_eq!(gc_after["cleaned_operations"], 1);
    assert_eq!(gc_after["skipped_running_jobs"], serde_json::json!([]));
}

/// Coordinator decision on review 2026-12 finding 2: plain `rship gc` (no `--all`) removes an
/// `active` row only when it is abandoned (row, job row and local deadline older than 30 days,
/// or than an explicit `--older-than`), never just because its local `expires_at` passed.
#[test]
fn r12_cli_plain_gc_keeps_resumable_sessions_until_abandoned() {
    use rship_core::path::RelPath;
    use rship_core::state::{
        DstPrecondition, JobMode, JobRecord, JobStatus, JournalStore, OperationRecord,
        OperationState, SourceVersion, compute_session_key,
    };
    use rship_state::StateActor;

    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let state = tmp.path().join("state");
    let now = rship_core::time::now_unix_secs();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let actor = StateActor::open(&state).unwrap();
        actor
            .upsert_job(&JobRecord {
                job_id: "job-paused".into(),
                mode: JobMode::Copy,
                src_spec: "a".into(),
                dst_spec: "b".into(),
                status: JobStatus::Paused,
                files_total: 1,
                files_done: 0,
                bytes_total: 10,
                bytes_done: 0,
                created_at: now - 2 * 3600,
                updated_at: now - 2 * 3600,
                options_json: None,
                resume_cursor: None,
            })
            .await
            .unwrap();
        let mk = |id: &str, job: &str, upd: i64, exp: i64| {
            let rel = RelPath::parse(&format!("{id}.bin")).unwrap();
            OperationRecord {
                op_id: id.into(),
                session_key: compute_session_key("local://a", id, "gcs://b", &rel),
                job_id: job.into(),
                src_endpoint: "local://a".into(),
                dst_endpoint: "gcs://b".into(),
                src_raw_path: format!("{id}.bin"),
                dst_raw_path: format!("{id}.bin"),
                dst_nfc_path: rel,
                src_version: SourceVersion {
                    node_id: None,
                    size: 10,
                    mtime_ns: 1,
                    ctime_ns: None,
                    etag: None,
                },
                dst_precondition: DstPrecondition::Absent,
                existing_dst_node_id: None,
                remote_op_id: None,
                backend_kind: "gcs".into(),
                session_token: Some(format!("https://gcs/{id}")),
                backend_meta: "{}".into(),
                planned_chunk_size: 8,
                confirmed_offset: 4,
                state: OperationState::Active,
                created_at: upd,
                updated_at: upd,
                expires_at: Some(exp),
            }
        };
        for op in [
            // Paused two hours ago; its local deadline already passed.
            mk("op-paused", "job-paused", now - 2 * 3600, now - 2 * 3600),
            // Job row gone, locally expired two days ago, but touched only three days ago.
            mk("op-recent", "job-gone", now - 3 * 86_400, now - 2 * 86_400),
            // Abandoned: untouched, and expired, for more than 30 days.
            mk(
                "op-abandoned",
                "job-gone",
                now - 40 * 86_400,
                now - 35 * 86_400,
            ),
        ] {
            actor.put_operation(&op).await.unwrap();
        }
        actor.shutdown().await.unwrap();
    });

    let run = |args: &[&str]| -> serde_json::Value {
        let mut full = vec![
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
        ];
        full.extend_from_slice(args);
        let out = Command::new(rship_bin()).args(&full).output().unwrap();
        assert!(
            out.status.success(),
            "rship {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let remaining = || -> Vec<String> {
        let mut ids: Vec<String> = run(&["status", "--json"])["active_operations"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o["op_id"].as_str().map(str::to_string))
            .collect();
        ids.sort();
        ids
    };

    assert_eq!(run(&["gc", "--dry-run", "--json"])["cleaned_operations"], 1);
    assert_eq!(run(&["gc", "--json"])["cleaned_operations"], 1);
    assert_eq!(remaining(), vec!["op-paused", "op-recent"]);

    // An explicit `--older-than` replaces the 30-day window.
    assert_eq!(
        run(&["gc", "--older-than", "1d", "--json"])["cleaned_operations"],
        1
    );
    assert_eq!(remaining(), vec!["op-paused"]);
    assert_eq!(
        run(&["gc", "--older-than", "0s", "--json"])["cleaned_operations"],
        1
    );
    assert!(remaining().is_empty());
}

/// C1: `rship sync nas:photso backup` (a typo'd sub-path of an existing named local remote)
/// used to list as an empty source, delete everything in `backup`, and exit 0.
#[test]
fn cli_sync_from_missing_subpath_of_named_remote_fails_and_keeps_destination() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config.toml");
    let state = tmp.path().join("state");
    let nas = tmp.path().join("nas");
    let backup = tmp.path().join("backup");
    std::fs::create_dir_all(nas.join("photos")).unwrap();
    std::fs::create_dir_all(backup.join("2024")).unwrap();
    std::fs::write(nas.join("photos/a.jpg"), b"a").unwrap();
    std::fs::write(backup.join("a.jpg"), b"a").unwrap();
    std::fs::write(backup.join("2024/b.jpg"), b"b").unwrap();
    std::fs::write(
        &cfg,
        format!(
            "[remotes.nas]\ntype = \"local\"\nroot = {:?}\n",
            nas.display().to_string()
        ),
    )
    .unwrap();

    let out = Command::new(rship_bin())
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            "nas:photso",
            backup.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "a missing source sub-path must exit with NotFound; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(backup.join("a.jpg")).unwrap(), b"a");
    assert_eq!(std::fs::read(backup.join("2024/b.jpg")).unwrap(), b"b");
}

/// C2 / finding 1: a destination-only directory that still holds an excluded subtree is
/// kept (no `rmdir` error, exit 0) and nothing under the excluded subtree is touched.
#[test]
fn cli_sync_keeps_destination_dir_holding_excluded_subtree() {
    let tmp = TempDir::new().unwrap();
    let state = tmp.path().join("state");
    let fs = tmp.path().join("fs");
    let fd = tmp.path().join("fd");
    std::fs::create_dir_all(fs.join("2023/keep")).unwrap();
    std::fs::create_dir_all(fs.join("2024")).unwrap();
    std::fs::write(fs.join("2023/a.jpg"), b"a").unwrap();
    std::fs::write(fs.join("2023/keep/x.jpg"), b"x").unwrap();
    std::fs::write(fs.join("2024/b.jpg"), b"b").unwrap();

    let sync = |extra: &[&str]| {
        let mut args = vec![
            "--state-dir",
            state.to_str().unwrap(),
            "sync",
            fs.to_str().unwrap(),
            fd.to_str().unwrap(),
        ];
        args.extend_from_slice(extra);
        Command::new(rship_bin()).args(&args).output().unwrap()
    };
    let first = sync(&[]);
    assert!(
        first.status.success(),
        "initial sync failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(fd.join("2023/keep/x.jpg").exists());

    std::fs::remove_dir_all(fs.join("2023")).unwrap();
    let second = sync(&["--exclude", "2023/keep/"]);
    assert!(
        second.status.success(),
        "sync with an excluded destination subtree must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&second.stdout),
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        !fd.join("2023/a.jpg").exists(),
        "unexcluded files are deleted"
    );
    assert_eq!(
        std::fs::read(fd.join("2023/keep/x.jpg")).unwrap(),
        b"x",
        "the excluded subtree is never touched"
    );
    assert!(fd.join("2024/b.jpg").exists());
}

/// On Unix a `\` is an ordinary character of a file name, not a separator: `back\slash.txt`
/// is one file, distinct from `back/slash.txt`, and the names standing in for it in paths
/// (`＼`, quoted with `‛`) are ordinary names too.
#[cfg(unix)]
#[test]
fn cli_copy_keeps_unix_names_holding_a_backslash() {
    let tmp = TempDir::new().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    let state = tmp.path().join("state");
    std::fs::create_dir_all(src.join("special/back")).unwrap();
    std::fs::create_dir_all(&dst).unwrap();
    let files: [(&str, &[u8]); 5] = [
        ("special/back\\slash.txt", b"one name"),
        ("special/back/slash.txt", b"nested"),
        ("lit\u{FF3C}eral.txt", b"stand-in"),
        ("\u{201B}quote\u{201B}\u{FF3C}.txt", b"quotes"),
        ("\u{201B}\u{201B}.txt", b"two quotes"),
    ];
    for (path, data) in files {
        std::fs::write(src.join(path), data).unwrap();
    }

    let copy = || {
        Command::new(rship_bin())
            .args([
                "--state-dir",
                state.to_str().unwrap(),
                "copy",
                src.to_str().unwrap(),
                dst.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap()
    };
    let out = copy();
    assert!(
        out.status.success(),
        "copy failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["files_transferred"], 5, "{json}");
    assert_eq!(json["conflicts"], serde_json::json!([]), "{json}");
    for (path, data) in files {
        assert_eq!(std::fs::read(dst.join(path)).unwrap(), data, "{path}");
    }
    let mut special: Vec<String> = std::fs::read_dir(dst.join("special"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    special.sort();
    assert_eq!(special, ["back", "back\\slash.txt"]);

    let again = copy();
    assert!(again.status.success());
    let json: serde_json::Value = serde_json::from_slice(&again.stdout).unwrap();
    assert_eq!(json["files_transferred"], 0, "{json}");
}
