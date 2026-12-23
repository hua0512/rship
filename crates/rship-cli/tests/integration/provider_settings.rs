//! Provider settings through `rship auth`: values are checked before anything is saved, an
//! S3 provider switch brings its own defaults, and broken saved values don't stop a command.

use super::rship_bin;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

struct Home {
    tmp: TempDir,
}

impl Home {
    fn new() -> Self {
        Self {
            tmp: TempDir::new().unwrap(),
        }
    }

    fn config(&self) -> PathBuf {
        self.tmp.path().join("config.toml")
    }

    fn write_config(&self, raw: &str) {
        std::fs::write(self.config(), raw).unwrap();
    }

    fn run(&self, args: &str) -> Output {
        Command::new(rship_bin())
            .args(["--non-interactive", "--config"])
            .arg(self.config())
            .arg("--state-dir")
            .arg(self.tmp.path().join("state"))
            .args(args.split_ascii_whitespace())
            .env_remove("RUST_LOG")
            .env_remove("RSHIP_LOG")
            .output()
            .unwrap()
    }

    #[track_caller]
    fn ok(&self, args: &str) -> Output {
        let out = self.run(args);
        assert!(out.status.success(), "`{args}` failed: {}", stderr(&out));
        out
    }

    #[track_caller]
    fn remote(&self, name: &str) -> toml::Value {
        let raw = std::fs::read_to_string(self.config()).unwrap();
        let cfg: toml::Value = toml::from_str(&raw).unwrap();
        cfg["remotes"][name].clone()
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const S3_KEYS: &str = "--access-key-id test --secret-access-key test";

/// `(force_path_style, list_version, list_url_encode, list_chunk)` as saved.
fn s3_listing(remote: &toml::Value) -> (Option<bool>, Option<i64>, Option<bool>, Option<i64>) {
    (
        remote.get("force_path_style").and_then(|v| v.as_bool()),
        remote.get("list_version").and_then(|v| v.as_integer()),
        remote.get("list_url_encode").and_then(|v| v.as_bool()),
        remote.get("list_chunk").and_then(|v| v.as_integer()),
    )
}

#[test]
fn switching_the_s3_provider_applies_its_addressing_and_listing_defaults() {
    let home = Home::new();
    home.ok(&format!(
        "auth s3 store --provider ceph --endpoint https://ceph.example --list-chunk 37 {S3_KEYS}"
    ));
    assert_eq!(
        s3_listing(&home.remote("store")),
        (Some(true), Some(1), Some(false), Some(37))
    );

    home.ok("auth s3 store --provider aws");
    let aws = home.remote("store");
    assert_eq!(aws["provider"].as_str(), Some("aws"));
    assert_eq!(s3_listing(&aws), (Some(false), Some(2), Some(true), None));

    home.ok("auth s3 store --provider minio --endpoint http://localhost:9000");
    assert_eq!(
        s3_listing(&home.remote("store")),
        (Some(true), Some(2), Some(true), None)
    );

    // Flags of the same command win over the new provider's defaults.
    home.ok(
        "auth s3 store --provider aws --force-path-style true --list-version 1 --list-url-encode false --list-chunk 50",
    );
    assert_eq!(
        s3_listing(&home.remote("store")),
        (Some(true), Some(1), Some(false), Some(50))
    );

    // The same provider again, or no provider, keeps what is saved.
    home.ok("auth s3 store --provider aws --bucket one");
    home.ok("auth s3 store --bucket two");
    assert_eq!(
        s3_listing(&home.remote("store")),
        (Some(true), Some(1), Some(false), Some(50))
    );
}

/// `ceph` and `linode` are both saved as `generic`, so the name alone selects the defaults.
#[test]
fn switching_between_generic_s3_providers_applies_the_named_defaults() {
    let home = Home::new();
    home.ok(&format!(
        "auth s3 store --provider ceph --endpoint https://s3.example --list-chunk 37 {S3_KEYS}"
    ));
    home.ok("auth s3 store --provider linode");
    let remote = home.remote("store");
    assert_eq!(remote["provider"].as_str(), Some("generic"));
    assert_eq!(
        s3_listing(&remote),
        (Some(false), Some(2), Some(true), Some(37))
    );
}

#[test]
fn auth_rejects_unusable_values_before_saving() {
    let s3 = format!("auth s3 bad --provider aws {S3_KEYS}");
    let r2 = format!(
        "auth s3 bad --provider r2 --endpoint https://acct.r2.cloudflarestorage.com {S3_KEYS}"
    );
    let azure = "auth azureblob bad --account test --key c2VjcmV0";
    let dropbox = "auth dropbox bad --access-token test";
    let drive = "auth gdrive bad";
    for (command, flag, value) in [
        (s3.as_str(), "--list-version", "7"),
        (&s3, "--list-version", "0"),
        (&s3, "--list-chunk", "0"),
        (&s3, "--list-chunk", "5000"),
        (&s3, "--chunk-size", "0"),
        (&s3, "--upload-cutoff", "5368709121"),
        (&s3, "--copy-cutoff", "5368709121"),
        (&r2, "--upload-cutoff", "5368709120"),
        (dropbox, "--chunk-size", "0"),
        (dropbox, "--chunk-size", "1048576"),
        (dropbox, "--batch-mode", "foo"),
        (dropbox, "--batch-size", "1001"),
        (dropbox, "--batch-timeout-ms", "60001"),
        (azure, "--chunk-size", "0"),
        (azure, "--chunk-size", "4194304001"),
        (azure, "--copy-concurrency", "0"),
        (azure, "--copy-concurrency", "33"),
        (drive, "--chunk-size", "0"),
        (drive, "--chunk-size", "300000"),
        (drive, "--export-formats", "pdf,html"),
    ] {
        let home = Home::new();
        let out = home.run(&format!("{command} {flag} {value}"));
        let err = stderr(&out);
        assert_eq!(
            out.status.code(),
            Some(7),
            "{command} {flag} {value}: {err}"
        );
        assert!(err.contains(flag), "{flag} {value} is not named in: {err}");
        assert!(
            !home.config().exists(),
            "{command} {flag} {value} was saved"
        );
    }

    // The limits themselves are usable.
    let home = Home::new();
    home.ok(&format!(
        "{s3} --upload-cutoff 5368709120 --copy-cutoff 5368709120 --list-chunk 1000"
    ));
    home.ok(&format!(
        "{dropbox} --chunk-size 155189248 --batch-size 1000"
    ));
    home.ok(&format!(
        "{azure} --chunk-size 4194304000 --copy-concurrency 32"
    ));
}

/// v0.1.3 saved values like these; editing another setting must not fail because of them.
#[test]
fn editing_a_remote_repairs_its_unusable_saved_values() {
    let home = Home::new();
    home.write_config(
        r#"
[remotes.ceph]
type = "s3"
provider = "generic"
endpoint = "https://ceph.example"
access_key_id = "a"
secret_access_key = "b"
list_chunk = 5000
[remotes.dbx]
type = "dropbox"
access_token = "tok"
chunk_size = 1048576
[remotes.big]
type = "s3"
provider = "aws"
access_key_id = "a"
secret_access_key = "b"
upload_cutoff = 5368709120
"#,
    );
    let out = home.ok("auth s3 ceph --bucket data");
    assert!(stderr(&out).contains("list_chunk"), "{}", stderr(&out));
    assert_eq!(home.remote("ceph")["list_chunk"].as_integer(), Some(1000));
    assert_eq!(home.remote("ceph")["bucket"].as_str(), Some("data"));

    home.ok("auth dropbox dbx --root-path /backup");
    assert_eq!(home.remote("dbx")["chunk_size"].as_integer(), Some(4 << 20));

    // 5 GiB is fine on AWS but above R2's largest part.
    home.ok("auth s3 big --provider r2 --endpoint https://acct.r2.cloudflarestorage.com");
    assert_eq!(
        home.remote("big")["upload_cutoff"].as_integer(),
        Some((5 << 30) - (5 << 20))
    );
}

/// Serves an empty S3 listing to every request and passes on the request lines.
fn empty_bucket() -> (String, std::sync::mpsc::Receiver<String>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
                head.push(byte[0]);
            }
            let line = String::from_utf8_lossy(&head);
            let _ = tx.send(line.lines().next().unwrap_or_default().to_string());
            let body = "<?xml version=\"1.0\"?><ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (url, rx)
}

#[test]
fn a_saved_unusable_value_is_corrected_with_a_warning() {
    let (url, requests) = empty_bucket();
    let home = Home::new();
    home.write_config(&format!(
        r#"
[remotes.ceph]
type = "s3"
provider = "generic"
endpoint = "{url}"
region = "us-east-1"
access_key_id = "a"
secret_access_key = "b"
force_path_style = true
list_chunk = 5000
"#
    ));
    let out = home.ok("ls ceph:bkt");
    let err = stderr(&out);
    assert_eq!(err.matches("list_chunk").count(), 1, "{err}");
    assert!(err.contains("`ceph`") && err.contains("1000"), "{err}");
    let sent: Vec<String> = requests.try_iter().collect();
    // 1000 is what S3 lists by default, so it isn't sent.
    assert!(
        !sent.is_empty() && !sent.iter().any(|line| line.contains("max-keys")),
        "{sent:?}"
    );
    // The file is only read.
    assert_eq!(home.remote("ceph")["list_chunk"].as_integer(), Some(5000));
}

#[test]
fn import_reports_bad_values_and_keeps_the_other_remotes() {
    let home = Home::new();
    let conf = home.tmp.path().join("rclone.conf");
    std::fs::write(
        &conf,
        "[bad]\ntype = s3\nprovider = AWS\nenv_auth = true\nchunk_size = 5MB\n\
         [good]\ntype = s3\nprovider = AWS\nenv_auth = true\nchunk_size = 32768\n",
    )
    .unwrap();
    let out = home.ok(&format!("config import-rclone {}", conf.display()));
    let shown = format!("{}{}", stderr(&out), String::from_utf8_lossy(&out.stdout));
    assert!(
        shown.contains("`bad`") && shown.contains("chunk_size = 5MB"),
        "{shown}"
    );
    assert!(home.remote("bad").get("chunk_size").is_none());
    assert_eq!(
        home.remote("good")["chunk_size"].as_integer(),
        Some(32 << 20)
    );
}
