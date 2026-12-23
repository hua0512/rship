use crate::rship_bin;
use std::process::Command;
use tempfile::TempDir;

#[test]
fn cli_crypt_stream_oae2_bisync_and_bwlimit_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");

    // 1. Configure STREAM OAE2 `crypt` remote wrapping a local vault directory!
    let vault_dir = tmp.path().join("vault_raw");
    let plain_src = tmp.path().join("plain_src");
    let restored = tmp.path().join("restored");
    std::fs::create_dir_all(&vault_dir).unwrap();
    std::fs::create_dir_all(plain_src.join("docs")).unwrap();
    std::fs::create_dir_all(&restored).unwrap();
    let secret_payload: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
    std::fs::write(plain_src.join("docs/confidential.bin"), &secret_payload).unwrap();

    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let out_crypt = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "auth",
            "crypt",
            "vault",
            "--target",
            vault_dir.to_str().unwrap(),
            "--key-hex",
            key_hex,
        ])
        .output()
        .unwrap();
    assert!(
        out_crypt.status.success(),
        "auth crypt failed: {}",
        String::from_utf8_lossy(&out_crypt.stderr)
    );

    // Copy plaintext -> `vault:` with `--bwlimit 5M`
    let out_enc = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "copy",
            plain_src.to_str().unwrap(),
            "vault:",
            "--bwlimit",
            "5M",
        ])
        .output()
        .unwrap();
    assert!(
        out_enc.status.success(),
        "copy to crypt failed: {}",
        String::from_utf8_lossy(&out_enc.stderr)
    );
    // Raw directory MUST NOT contain plaintext filename!
    assert!(!vault_dir.join("docs/confidential.bin").exists());

    // `rship ls vault: -r` must list decrypted name & exact plaintext size (150000)!
    let out_ls = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "ls",
            "vault:",
            "-r",
        ])
        .output()
        .unwrap();
    assert!(out_ls.status.success());
    let ls_out = String::from_utf8_lossy(&out_ls.stdout);
    assert!(ls_out.contains("docs/confidential.bin"), "got: {ls_out}");
    assert!(ls_out.contains("150000"), "got: {ls_out}");

    // Copy `vault:` -> `restored` and verify bit-exact decryption!
    let out_dec = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "copy",
            "vault:",
            restored.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out_dec.status.success(),
        "copy from crypt failed: {}",
        String::from_utf8_lossy(&out_dec.stderr)
    );
    assert_eq!(
        std::fs::read(restored.join("docs/confidential.bin")).unwrap(),
        secret_payload
    );

    // 2. Three-Tree `rship bisync` end-to-end (bidirectional propagation + keep-both conflict)!
    let dir_a = tmp.path().join("side_a");
    let dir_b = tmp.path().join("side_b");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    std::fs::write(dir_a.join("notes.txt"), b"v1").unwrap();
    std::fs::write(dir_b.join("from_b.txt"), b"hello-b").unwrap();

    let bs1 = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "bisync",
            dir_a.to_str().unwrap(),
            dir_b.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        bs1.status.success(),
        "bisync 1 failed: {}",
        String::from_utf8_lossy(&bs1.stderr)
    );
    assert_eq!(std::fs::read(dir_b.join("notes.txt")).unwrap(), b"v1");
    assert_eq!(std::fs::read(dir_a.join("from_b.txt")).unwrap(), b"hello-b");

    // Concurrent edit on BOTH sides!
    std::thread::sleep(std::time::Duration::from_millis(50));
    std::fs::write(dir_a.join("notes.txt"), b"edit-on-a").unwrap();
    std::fs::write(dir_b.join("notes.txt"), b"edit-on-b-different").unwrap();

    let bs2 = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "bisync",
            dir_a.to_str().unwrap(),
            dir_b.to_str().unwrap(),
            "--conflict-strategy",
            "keep-both",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        bs2.status.success(),
        "bisync 2 failed: {}",
        String::from_utf8_lossy(&bs2.stderr)
    );
    let bs2_json: serde_json::Value = serde_json::from_slice(&bs2.stdout).unwrap();
    assert_eq!(bs2_json["conflicts_resolved"], 1);
    assert_eq!(
        std::fs::read(dir_a.join("notes.txt")).unwrap(),
        b"edit-on-a"
    );
    assert_eq!(
        std::fs::read(dir_b.join("notes.txt")).unwrap(),
        b"edit-on-a"
    );
    let conflict_files: Vec<_> = std::fs::read_dir(&dir_a)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".conflict-"))
        .collect();
    assert_eq!(conflict_files.len(), 1);
    assert_eq!(
        std::fs::read(conflict_files[0].path()).unwrap(),
        b"edit-on-b-different"
    );
}

#[test]
fn cli_move_delete_purge_mkdir_cat_rcat_auth_export_and_completions() {
    use std::io::Write;
    use std::process::Stdio;

    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");
    let vault_dir = tmp.path().join("vault_raw");
    std::fs::create_dir_all(&vault_dir).unwrap();

    // 1. Setup S3 + Crypt remotes and test universal `auth export` / `auth import`!
    let s3_setup = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "auth",
            "s3",
            "my-r2",
            "--provider",
            "r2",
            "--bucket",
            "prod-bkt",
            "--region",
            "auto",
            "--endpoint",
            "https://acct.r2.cloudflarestorage.com",
            "--access-key-id",
            "ak-demo",
            "--secret-access-key",
            "sk-demo",
        ])
        .output()
        .unwrap();
    assert!(s3_setup.status.success());

    let key_hex = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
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
            vault_dir.to_str().unwrap(),
            "--key-hex",
            key_hex,
        ])
        .output()
        .unwrap();
    assert!(crypt_setup.status.success());

    let exp_s3 = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "auth",
            "export",
            "my-r2",
        ])
        .output()
        .unwrap();
    assert!(exp_s3.status.success());
    let s3_bundle = String::from_utf8(exp_s3.stdout).unwrap().trim().to_string();
    assert!(s3_bundle.starts_with("rship-remote-v1:"));

    let exp_crypt = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "auth",
            "export",
            "vault",
        ])
        .output()
        .unwrap();
    assert!(exp_crypt.status.success());
    let crypt_bundle = String::from_utf8(exp_crypt.stdout)
        .unwrap()
        .trim()
        .to_string();
    assert!(crypt_bundle.starts_with("rship-remote-v1:"));

    let cfg2 = tmp.path().join("cfg2.toml");
    let state2 = tmp.path().join("state2");
    for (bundle, name) in [(&s3_bundle, "r2-copy"), (&crypt_bundle, "vault-copy")] {
        let imp = Command::new(rship_bin())
            .args([
                "--config",
                cfg2.to_str().unwrap(),
                "--state-dir",
                state2.to_str().unwrap(),
                "auth",
                "import",
                "--bundle",
                bundle,
                "--name",
                name,
            ])
            .output()
            .unwrap();
        assert!(
            imp.status.success(),
            "import `{name}` failed: {}",
            String::from_utf8_lossy(&imp.stderr)
        );
    }
    let cfg2_txt = std::fs::read_to_string(&cfg2).unwrap();
    assert!(cfg2_txt.contains("[remotes.r2-copy]"));
    assert!(cfg2_txt.contains("[remotes.vault-copy]"));

    // 2. `rship mkdir` + `rship rcat` (stdin -> encrypted `vault:`) + `rship cat --offset --count`!
    let mk = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "mkdir",
            "vault:pipes",
        ])
        .output()
        .unwrap();
    assert!(mk.status.success());

    let mut rcat_child = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "rcat",
            "vault:pipes/stream.txt",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    rcat_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"0123456789ABCDEF-secret-stream!")
        .unwrap();
    let rcat_out = rcat_child.wait_with_output().unwrap();
    assert!(
        rcat_out.status.success(),
        "rcat failed: {}",
        String::from_utf8_lossy(&rcat_out.stderr)
    );

    let cat_out = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "cat",
            "vault:pipes/stream.txt",
            "--offset",
            "10",
            "--count",
            "6",
        ])
        .output()
        .unwrap();
    assert!(
        cat_out.status.success(),
        "cat failed: {}",
        String::from_utf8_lossy(&cat_out.stderr)
    );
    assert_eq!(cat_out.stdout, b"ABCDEF");

    // 3. `rship move` with `--strict-source` and `--delete-empty-src-dirs`!
    let mv_src = tmp.path().join("mv_src");
    let mv_dst = tmp.path().join("mv_dst");
    std::fs::create_dir_all(mv_src.join("nested")).unwrap();
    std::fs::create_dir_all(&mv_dst).unwrap();
    std::fs::write(mv_src.join("nested/data.txt"), b"moved-payload").unwrap();

    let mv_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "move",
            mv_src.to_str().unwrap(),
            mv_dst.to_str().unwrap(),
            "--strict-source",
            "--delete-empty-src-dirs",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        mv_out.status.success(),
        "move failed: {}",
        String::from_utf8_lossy(&mv_out.stderr)
    );
    let mv_json: serde_json::Value = serde_json::from_slice(&mv_out.stdout).unwrap();
    assert_eq!(mv_json["files_transferred"], 1);
    assert_eq!(mv_json["sources_deleted"], 1);
    assert_eq!(
        std::fs::read(mv_dst.join("nested/data.txt")).unwrap(),
        b"moved-payload"
    );
    assert!(!mv_src.join("nested/data.txt").exists());
    assert!(
        !mv_src.join("nested").exists(),
        "empty source dir must be pruned"
    );

    // 4. `rship delete` (filtered) + `rship purge`!
    std::fs::write(mv_dst.join("nested/keep.log"), b"keep").unwrap();
    std::fs::write(mv_dst.join("nested/drop.tmp"), b"drop").unwrap();
    let del_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "delete",
            mv_dst.to_str().unwrap(),
            "--include",
            "*.tmp",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(del_out.status.success());
    assert!(!mv_dst.join("nested/drop.tmp").exists());
    assert!(mv_dst.join("nested/keep.log").exists());

    let purge_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "purge",
            mv_dst.join("nested").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(purge_out.status.success());
    assert!(!mv_dst.join("nested/keep.log").exists());

    // 5. `rship completions` generates valid shell completion scripts!
    for shell in ["bash", "powershell"] {
        let comp = Command::new(rship_bin())
            .args(["completions", shell])
            .output()
            .unwrap();
        assert!(comp.status.success());
        let script = String::from_utf8_lossy(&comp.stdout);
        assert!(
            script.contains("rship"),
            "completion for {shell} missing command name"
        );
    }
}

#[test]
fn cli_dogfood_regressions_single_file_ops_crypt_subprefix_and_bisync_resync() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");

    // 1. Configure a local remote + a `crypt` remote targeting a SUB-PREFIX (`local-raw:nested/vault`)!
    let raw_root = tmp.path().join("raw_root");
    std::fs::create_dir_all(&raw_root).unwrap();
    std::fs::write(
        &cfg_path,
        format!(
            "[remotes.local-raw]\ntype = \"local\"\nroot = {:?}\n",
            raw_root.to_string_lossy()
        ),
    )
    .unwrap();

    let auth_crypt = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "auth",
            "crypt",
            "subvault",
            "--target",
            "local-raw:nested/vault",
            "--key-hex",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ])
        .output()
        .unwrap();
    assert!(auth_crypt.status.success());

    let sample = tmp.path().join("hello world.txt");
    std::fs::write(&sample, b"123456789").unwrap();

    let cp_vault = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "copyto",
            sample.to_str().unwrap(),
            "subvault:docs/item.txt",
        ])
        .output()
        .unwrap();
    assert!(cp_vault.status.success());

    // Ciphertexts MUST live inside `raw_root/nested/vault/`, NOT encrypted at `raw_root`!
    assert!(
        raw_root.join("nested/vault").is_dir(),
        "expected plaintext sub-prefix `nested/vault` on inner backend"
    );
    let root_entries: Vec<_> = std::fs::read_dir(&raw_root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(root_entries, vec!["nested".to_string()]);

    // `ls subvault: -r` must display `docs/item.txt` (without `nested/vault/` prefix!).
    let ls_vault = Command::new(rship_bin())
        .args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "ls",
            "subvault:",
            "-r",
        ])
        .output()
        .unwrap();
    assert!(ls_vault.status.success());
    let ls_vault_txt = String::from_utf8_lossy(&ls_vault.stdout);
    assert!(
        ls_vault_txt.contains("docs/item.txt"),
        "got: {ls_vault_txt}"
    );
    assert!(
        !ls_vault_txt.contains("nested/vault"),
        "got: {ls_vault_txt}"
    );

    // 2. Single-file `ls`, `size`, `tree`, `hashsum` (crc32c & sha256), `check`, and `delete`!
    let ls_one = Command::new(rship_bin())
        .args(["ls", sample.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ls_one.status.success());
    assert!(String::from_utf8_lossy(&ls_one.stdout).contains("hello world.txt"));

    for target in [sample.to_str().unwrap(), "subvault:docs/item.txt"] {
        let sz = Command::new(rship_bin())
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "size",
                target,
                "--json",
            ])
            .output()
            .unwrap();
        assert!(sz.status.success());
        let sz_json: serde_json::Value = serde_json::from_slice(&sz.stdout).unwrap();
        assert_eq!(sz_json["count"], 1, "target={target}");
        assert_eq!(sz_json["bytes"], 9, "target={target}");
    }

    let tree_one = Command::new(rship_bin())
        .args(["tree", sample.to_str().unwrap(), "-s"])
        .output()
        .unwrap();
    assert!(tree_one.status.success());
    assert!(String::from_utf8_lossy(&tree_one.stdout).contains("0 directories, 1 files (9 B)"));

    let crc_one = Command::new(rship_bin())
        .args(["hashsum", "crc32c", sample.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(crc_one.status.success());
    assert_eq!(
        String::from_utf8_lossy(&crc_one.stdout).trim(),
        "e3069283  hello world.txt"
    );

    let sample_same = tmp.path().join("copy_same.txt");
    let sample_diff = tmp.path().join("copy_diff.txt");
    std::fs::write(&sample_same, b"123456789").unwrap();
    std::fs::write(&sample_diff, b"123456780").unwrap();

    let chk_same = Command::new(rship_bin())
        .args([
            "check",
            sample.to_str().unwrap(),
            sample_same.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(chk_same.status.success());
    let chk_same_json: serde_json::Value = serde_json::from_slice(&chk_same.stdout).unwrap();
    assert_eq!(chk_same_json["matched"], 1);
    assert_eq!(chk_same_json["differences"], 0);

    let chk_diff = Command::new(rship_bin())
        .args([
            "check",
            sample.to_str().unwrap(),
            sample_diff.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !chk_diff.status.success(),
        "mismatched single files must fail check"
    );
    let chk_diff_json: serde_json::Value = serde_json::from_slice(&chk_diff.stdout).unwrap();
    assert_eq!(chk_diff_json["differences"], 1);

    let del_single = Command::new(rship_bin())
        .args(["delete", sample_diff.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(del_single.status.success());
    assert!(
        !sample_diff.exists(),
        "single-file delete must remove target file"
    );

    // 3. `bisync --resync` merges union instead of deleting from stale baseline!
    let ba = tmp.path().join("bs_a");
    let bb = tmp.path().join("bs_b");
    std::fs::create_dir_all(&ba).unwrap();
    std::fs::create_dir_all(&bb).unwrap();
    std::fs::write(ba.join("keep.txt"), b"v1").unwrap();

    assert!(
        Command::new(rship_bin())
            .args([
                "--state-dir",
                state_dir.to_str().unwrap(),
                "bisync",
                ba.to_str().unwrap(),
                bb.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(bb.join("keep.txt").exists());

    // Delete `keep.txt` on Side A, then run `--resync`: must restore from Side B -> Side A!
    std::fs::remove_file(ba.join("keep.txt")).unwrap();
    let resync_out = Command::new(rship_bin())
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "bisync",
            ba.to_str().unwrap(),
            bb.to_str().unwrap(),
            "--resync",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(resync_out.status.success());
    let resync_json: serde_json::Value = serde_json::from_slice(&resync_out.stdout).unwrap();
    assert_eq!(resync_json["deleted_on_b"], 0);
    assert_eq!(resync_json["copied_b_to_a"], 1);
    assert_eq!(std::fs::read(ba.join("keep.txt")).unwrap(), b"v1");
}

#[cfg(unix)]
mod unix_signal_tests {
    use crate::rship_bin;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use tempfile::TempDir;

    fn wait_for_rcat_spool_dir(runs_dir: &Path, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(entries) = std::fs::read_dir(runs_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if name.to_string_lossy().starts_with("run-rcat-")
                        && entry.path().join("spool").is_dir()
                    {
                        return true;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    fn run_rcat_and_signal(sig: libc::c_int, expected_exit_code: i32, label: &str) {
        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let dst_file = tmp.path().join("out.bin");

        let mut child = Command::new(rship_bin())
            .args([
                "--state-dir",
                state_dir.to_str().unwrap(),
                "rcat",
                dst_file.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();

        // Keep stdin open and never write to it so `tokio::io::stdin()` stays blocked
        // in its `spawn_blocking` read thread.
        let _open_stdin = child.stdin.take().expect("piped stdin");

        // Wait until `rcat` has created `<state_dir>/runs/rcat-*/spool`, proving Tokio
        // and `run_cancellable`'s signal handlers are registered and `stdin.read` is live.
        if !wait_for_rcat_spool_dir(&state_dir.join("runs"), Duration::from_secs(5)) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{label}: rcat never reached stdin spool stage");
        }
        // Tiny yield so `SpoolSeekableSource::from_stream` enters its first `stdin.read().await`.
        std::thread::sleep(Duration::from_millis(30));

        let pid = child.id() as libc::pid_t;
        let sent_at = Instant::now();
        // SAFETY: sending a standard POSIX signal to our own live child process PID.
        let rc = unsafe { libc::kill(pid, sig) };
        assert_eq!(rc, 0, "{label}: libc::kill failed");

        let deadline = sent_at + Duration::from_secs(2);
        let status = loop {
            if let Some(st) = child.try_wait().unwrap() {
                break st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "{label}: `rship rcat` hung for >2s after signal (runtime drop blocked on stdin)"
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let elapsed = sent_at.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "{label}: exit took too long: {elapsed:?}"
        );
        assert_eq!(
            status.code(),
            Some(expected_exit_code),
            "{label}: expected exit code {expected_exit_code}, got status {status:?}"
        );
    }

    #[test]
    fn phase3_r7_rcat_exits_130_on_sigint_and_143_on_sigterm_within_2s() {
        run_rcat_and_signal(libc::SIGINT, 130, "SIGINT");
        run_rcat_and_signal(libc::SIGTERM, 143, "SIGTERM");
    }

    fn send(child: &std::process::Child, sig: libc::c_int) {
        // SAFETY: sending a standard POSIX signal to our own live child process PID.
        let rc = unsafe { libc::kill(child.id() as libc::pid_t, sig) };
        assert_eq!(rc, 0, "libc::kill failed");
    }

    fn wait_until(
        child: &mut std::process::Child,
        timeout: Duration,
        label: &str,
    ) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(st) = child.try_wait().unwrap() {
                return st;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{label}: still running {timeout:?} after the signal");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A signal sent at any point during startup (resolution, locking, journal setup) must
    /// end the run: either the handler is not installed yet (default disposition kills the
    /// process) or the process-lifetime listener handles it (exit 143). It is never lost.
    #[test]
    fn phase6_early_sigterm_never_leaves_a_copy_running() {
        use std::os::unix::process::ExitStatusExt;
        let tmp = TempDir::new().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("big.bin"), vec![7u8; 2 * 1024 * 1024]).unwrap();
        // Fine steps across process startup (where a signal used to fall between the
        // resolve-phase listener and the transfer's handler), then a few later points.
        let delays = (0..=80u64).step_by(2).chain([100, 125, 150]);
        for delay_ms in delays {
            let dst = tmp.path().join(format!("dst-{delay_ms}"));
            let state = tmp.path().join(format!("state-{delay_ms}"));
            let mut child = Command::new(rship_bin())
                .args([
                    "--state-dir",
                    state.to_str().unwrap(),
                    "copy",
                    src.to_str().unwrap(),
                    dst.to_str().unwrap(),
                    "--bwlimit",
                    "100k",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_millis(delay_ms));
            send(&child, libc::SIGTERM);
            let label = format!("SIGTERM after {delay_ms}ms");
            let status = wait_until(&mut child, Duration::from_secs(5), &label);
            assert!(
                status.code() == Some(143) || status.signal() == Some(libc::SIGTERM),
                "{label}: unexpected status {status:?}"
            );
        }
    }

    /// With stdout a pipe nobody reads, the command blocks writing. SIGINT must still end
    /// the process with 130: `cat` is cancellable directly, `ls -R` (blocked in a synchronous
    /// write) via the listener's acknowledgement grace period.
    #[test]
    fn phase6_sigint_exits_130_while_stdout_is_a_stalled_pipe() {
        let tmp = TempDir::new().unwrap();
        let big = tmp.path().join("big.bin");
        std::fs::write(&big, vec![1u8; 8 * 1024 * 1024]).unwrap();
        let tree = tmp.path().join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        for i in 0..4000 {
            std::fs::write(tree.join(format!("file-{i:05}.txt")), b"").unwrap();
        }
        let cases: [(&str, Vec<&str>); 2] = [
            ("cat", vec!["cat", big.to_str().unwrap()]),
            ("ls -R", vec!["ls", "--recursive", tree.to_str().unwrap()]),
        ];
        for (label, args) in cases {
            let state = tmp.path().join(format!("state-{}", label.replace(' ', "")));
            let mut child = Command::new(rship_bin())
                .args(["--state-dir", state.to_str().unwrap()])
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            // Keep the read end open but never read: the 64 KiB pipe buffer fills up.
            let _stalled = child.stdout.take();
            std::thread::sleep(Duration::from_millis(800));
            assert!(
                child.try_wait().unwrap().is_none(),
                "{label}: must be blocked on the stalled pipe"
            );
            let sent_at = Instant::now();
            send(&child, libc::SIGINT);
            let status = wait_until(&mut child, Duration::from_secs(5), label);
            assert_eq!(status.code(), Some(130), "{label}: {status:?}");
            assert!(
                sent_at.elapsed() < Duration::from_secs(4),
                "{label}: took {:?}",
                sent_at.elapsed()
            );
        }
    }

    /// `rship ls -R | head -n 2` and friends: a reader closing the pipe ends the command
    /// quietly with exit 0 instead of a broken-pipe panic or error.
    #[test]
    fn phase6_closed_stdout_pipe_exits_0_quietly() {
        use std::io::{BufRead, BufReader, Read};
        let tmp = TempDir::new().unwrap();
        let tree = tmp.path().join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        for i in 0..3000 {
            std::fs::write(tree.join(format!("file-{i:05}.txt")), b"x").unwrap();
        }
        let big = tmp.path().join("big.bin");
        std::fs::write(&big, vec![2u8; 8 * 1024 * 1024]).unwrap();
        let cases: [(&str, Vec<&str>); 3] = [
            ("ls -R", vec!["ls", "--recursive", tree.to_str().unwrap()]),
            ("hashsum", vec!["hashsum", "sha256", tree.to_str().unwrap()]),
            ("cat", vec!["cat", big.to_str().unwrap()]),
        ];
        for (label, args) in cases {
            let state = tmp.path().join(format!("state-{label}").replace(' ', ""));
            let mut child = Command::new(rship_bin())
                .args(["--state-dir", state.to_str().unwrap()])
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            {
                // Read a little, then close the pipe like `head -n 2` does.
                let mut reader = BufReader::new(child.stdout.take().unwrap());
                let mut line = String::new();
                if label == "cat" {
                    let mut buf = [0u8; 4096];
                    reader.read_exact(&mut buf).unwrap();
                } else {
                    reader.read_line(&mut line).unwrap();
                    reader.read_line(&mut line).unwrap();
                }
            }
            let status = wait_until(&mut child, Duration::from_secs(20), label);
            let mut stderr = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            assert_eq!(
                status.code(),
                Some(0),
                "{label}: {status:?}, stderr: {stderr}"
            );
            assert!(stderr.is_empty(), "{label}: unexpected stderr: {stderr}");
        }
    }
}

fn copy_tree(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), &to).unwrap();
        }
    }
}

/// `auth crypt` records a random salt for a new passphrase vault and tells the user to back
/// up the config entry; a vault written by rship 0.1.1 still opens through a legacy config
/// and the CLI prints the legacy-derivation warning once per run.
#[test]
fn cli_auth_crypt_records_kdf_and_legacy_vault_opens_with_one_warning() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");
    let run = |args: &[&str], stdin: Option<&[u8]>| {
        use std::io::Write as _;
        let mut child = Command::new(rship_bin())
            .args([
                "--config",
                cfg_path.to_str().unwrap(),
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--non-interactive",
            ])
            .args(args)
            .env_remove("RSHIP_CRYPT_PASSWORD")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipe = child.stdin.take().unwrap();
        if let Some(input) = stdin {
            pipe.write_all(input).unwrap();
        }
        drop(pipe);
        child.wait_with_output().unwrap()
    };

    // 1. New passphrase vault.
    let vault_dir = tmp.path().join("vault_raw");
    std::fs::create_dir_all(&vault_dir).unwrap();
    let out = run(
        &[
            "auth",
            "crypt",
            "vault",
            "--target",
            vault_dir.to_str().unwrap(),
            "--password",
            "fixture-pw",
        ],
        None,
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "auth crypt failed: {stderr}");
    assert!(
        stderr.contains("Back up the `[remotes.vault]` entry"),
        "{stderr}"
    );
    let saved = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(saved.contains("[remotes.vault.kdf]"), "{saved}");
    assert!(saved.contains("algorithm = \"argon2id\""), "{saved}");
    assert!(saved.contains("memory_kib = 32768"), "{saved}");
    assert!(saved.contains("iterations = 3"), "{saved}");
    assert!(saved.contains("parallelism = 1"), "{saved}");

    let out = run(&["rcat", "vault:note.txt"], Some(b"kdf-vault-payload"));
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(&["cat", "vault:note.txt"], None);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"kdf-vault-payload");
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("legacy"),
        "a vault with a kdf record must not warn"
    );

    // 2. Vault written by rship 0.1.1 (fixture), configured the 0.1 way.
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rship-crypto/tests/fixtures/legacy-v0.1/default-salt");
    let legacy_dir = tmp.path().join("legacy_raw");
    copy_tree(&fixture, &legacy_dir);
    let mut cfg_text = std::fs::read_to_string(&cfg_path).unwrap();
    cfg_text.push_str(&format!(
        "\n[remotes.oldvault]\ntype = \"crypt\"\nremote = {:?}\npassword = \"rship-legacy-fixture-passphrase\"\n",
        legacy_dir.to_str().unwrap()
    ));
    std::fs::write(&cfg_path, cfg_text).unwrap();

    let out = run(&["cat", "oldvault:docs/hello.bin"], None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    let want: Vec<u8> = (0..70_000usize)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(7))
        .collect();
    assert_eq!(out.stdout, want);
    assert_eq!(
        stderr.matches("legacy rship 0.1 key derivation").count(),
        1,
        "{stderr}"
    );

    // 3. A too-short legacy salt is an error, not a silent fallback.
    let mut cfg_text = std::fs::read_to_string(&cfg_path).unwrap();
    cfg_text.push_str("salt = \"short\"\n");
    std::fs::write(&cfg_path, cfg_text).unwrap();
    let out = run(&["cat", "oldvault:docs/hello.bin"], None);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(stderr.contains("delete the `salt` line"), "{stderr}");
}

/// Secret flags take their value from `RSHIP_AUTH_*` environment variables or from
/// `--<flag>-file` (stdin for `-`), and `--help` never prints an environment value.
#[test]
fn cli_auth_secrets_from_env_and_stdin_never_echo_in_help() {
    use std::io::Write as _;
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("config.toml");
    let state_dir = tmp.path().join("state");
    let vault_dir = tmp.path().join("vault_raw");
    std::fs::create_dir_all(&vault_dir).unwrap();
    let base = |cmd: &mut Command| {
        cmd.args([
            "--config",
            cfg_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--non-interactive",
        ])
        .env_remove("RSHIP_CRYPT_PASSWORD")
        .env_remove("RSHIP_AUTH_CRYPT_PASSWORD")
        .env_remove("RSHIP_AUTH_S3_SECRET_ACCESS_KEY");
    };

    let mut cmd = Command::new(rship_bin());
    base(&mut cmd);
    let out = cmd
        .args(["auth", "crypt", "envvault", "--target"])
        .arg(&vault_dir)
        .env("RSHIP_AUTH_CRYPT_PASSWORD", "env-secret-pw")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut cmd = Command::new(rship_bin());
    base(&mut cmd);
    let mut child = cmd
        .args([
            "auth",
            "crypt",
            "stdinvault",
            "--password-file",
            "-",
            "--target",
        ])
        .arg(&vault_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"stdin-secret-pw\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let mut cmd = Command::new(rship_bin());
    base(&mut cmd);
    let out = cmd
        .args([
            "auth",
            "s3",
            "s3env",
            "--provider",
            "minio",
            "--endpoint",
            "http://127.0.0.1:9",
            "--bucket",
            "b",
            "--access-key-id",
            "AKID",
        ])
        .env("RSHIP_AUTH_S3_SECRET_ACCESS_KEY", "env-s3-secret")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let saved: toml::Value = toml::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    let remotes = &saved["remotes"];
    assert_eq!(
        remotes["envvault"]["password"].as_str(),
        Some("env-secret-pw")
    );
    assert_eq!(
        remotes["stdinvault"]["password"].as_str(),
        Some("stdin-secret-pw")
    );
    assert_eq!(
        remotes["s3env"]["secret_access_key"].as_str(),
        Some("env-s3-secret")
    );

    for sub in ["crypt", "s3"] {
        let out = Command::new(rship_bin())
            .args(["auth", sub, "--help"])
            .env("RSHIP_AUTH_CRYPT_PASSWORD", "env-secret-pw")
            .env("RSHIP_AUTH_S3_SECRET_ACCESS_KEY", "env-s3-secret")
            .output()
            .unwrap();
        let help = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success());
        assert!(help.contains("RSHIP_AUTH_"), "{help}");
        assert!(
            !help.contains("env-secret-pw") && !help.contains("env-s3-secret"),
            "{help}"
        );
    }
}

/// `rship bisync` never acts on a side it could not list, and never treats an entry a
/// one-sided attribute filter dropped as deleted (review 2026-12, findings 1, 2 and 4).
#[test]
fn cli_bisync_unknown_side_state_is_not_absent() {
    use std::time::{Duration, SystemTime};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let bisync = |a: &std::path::Path, b: &std::path::Path, extra: &[&str]| {
        let mut args = vec![
            "--state-dir",
            state_dir.to_str().unwrap(),
            "bisync",
            a.to_str().unwrap(),
            b.to_str().unwrap(),
            "--json",
        ];
        args.extend_from_slice(extra);
        Command::new(rship_bin()).args(&args).output().unwrap()
    };
    let count = |dir: &std::path::Path, prefix: &str| {
        std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(prefix)
            })
            .count()
    };

    // A side whose root vanished (an unmounted disk) is never written to.
    let pa = tmp.path().join("PA");
    let pb = tmp.path().join("PB");
    std::fs::create_dir_all(&pa).unwrap();
    std::fs::create_dir_all(&pb).unwrap();
    for i in 0..5 {
        std::fs::write(pa.join(format!("old{i}.txt")), format!("old{i}")).unwrap();
    }
    let first = bisync(&pa, &pb, &[]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_json: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(
        first_json["implicit_resync"], true,
        "the first bisync of a pair is a union merge"
    );
    std::fs::rename(&pa, tmp.path().join("PA.real")).unwrap();
    for i in 0..10 {
        std::fs::write(pb.join(format!("new{i}.txt")), format!("new{i}")).unwrap();
    }
    for _ in 0..2 {
        let out = bisync(&pa, &pb, &[]);
        assert!(!out.status.success());
        // `--json` prints the fatal error as JSON on stdout.
        let printed = String::from_utf8_lossy(&out.stdout);
        assert!(
            printed.contains("side A") && printed.contains("does not exist"),
            "{printed}"
        );
        assert!(!pa.exists(), "the vanished root must not be recreated");
        assert_eq!(count(&pb, "old"), 5, "the surviving side keeps its files");
    }

    // The first bisync into a root that does not exist fails before copying.
    let fa = tmp.path().join("FA");
    std::fs::create_dir_all(&fa).unwrap();
    std::fs::write(fa.join("x"), b"x").unwrap();
    let missing = tmp.path().join("FB_missing");
    let out = bisync(&fa, &missing, &[]);
    assert!(!out.status.success());
    assert!(!missing.exists());

    // An edit too fresh for `--min-age` on one side leaves the other side's copy alone.
    let qa = tmp.path().join("QA");
    let qb = tmp.path().join("QB");
    std::fs::create_dir_all(&qa).unwrap();
    std::fs::create_dir_all(&qb).unwrap();
    let old = SystemTime::now() - Duration::from_secs(2 * 86_400);
    for i in 0..4 {
        let p = qa.join(format!("f{i}.txt"));
        std::fs::write(&p, format!("f{i}")).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(old)
            .unwrap();
    }
    let out = bisync(&qa, &qb, &["--min-age", "1h"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(qa.join("f1.txt"), b"fresh edit").unwrap();
    let out = bisync(&qa, &qb, &["--min-age", "1h"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read(qb.join("f1.txt")).unwrap(), b"f1");
    assert_eq!(std::fs::read(qa.join("f1.txt")).unwrap(), b"fresh edit");
}

/// `m:` looks like a Windows drive, so it is never a remote. Elsewhere that is a surprise:
/// the command used to report success after writing to a local folder named `m:backup`.
#[cfg(not(windows))]
#[test]
fn a_one_letter_remote_name_is_pointed_out() {
    let tmp = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(tmp.path().join("src")).unwrap();
    std::fs::write(tmp.path().join("src/a.txt"), "a").unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new(super::rship_bin())
            .current_dir(tmp.path())
            .args(["--config", "config.toml", "--state-dir", "state"])
            .args(args)
            .env_remove("RUST_LOG")
            .env_remove("RSHIP_LOG")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(out.status.success(), "{args:?}: {stderr}");
        stderr
            .matches("remote names need at least two characters")
            .count()
    };
    assert_eq!(run(&["sync", "src", "m:backup"]), 1);
    assert_eq!(run(&["ls", "m:backup"]), 1);
    assert_eq!(run(&["mkdir", "m:new"]), 1);
    assert_eq!(run(&["sync", "src", "./m:backup"]), 0);
    assert!(tmp.path().join("m:backup/a.txt").is_file());
}
