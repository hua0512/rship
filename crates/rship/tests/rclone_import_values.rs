//! How `rclone.conf` option values are read, and what happens to a value rship can't use:
//! it is reported and only that setting changes, on import and when a saved remote is loaded.
#![cfg(feature = "all-backends")]

use rship::config::{
    AppConfig, AppPaths, AzureblobRemoteConfig, DropboxRemoteConfig, GdriveRemoteConfig,
    OnedriveRemoteConfig, RemoteConfig, S3RemoteConfig, SftpRemoteConfig, WebdavRemoteConfig,
};
use rship::factory::{RcloneImportSummary, import_rclone_conf};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

struct Imported {
    app: AppConfig,
    summary: RcloneImportSummary,
}

macro_rules! remote_getter {
    ($name:ident, $variant:ident, $ty:ty) => {
        #[allow(dead_code)]
        fn $name(&self, remote: &str) -> &$ty {
            match self.app.remotes.get(remote) {
                Some(RemoteConfig::$variant(cfg)) => cfg,
                other => panic!("remote `{remote}` was not imported as expected: {other:?}"),
            }
        }
    };
}

impl Imported {
    remote_getter!(s3, S3, S3RemoteConfig);
    remote_getter!(gdrive, Gdrive, GdriveRemoteConfig);
    remote_getter!(dropbox, Dropbox, DropboxRemoteConfig);
    remote_getter!(azure, Azureblob, AzureblobRemoteConfig);
    remote_getter!(webdav, Webdav, WebdavRemoteConfig);
    remote_getter!(onedrive, Onedrive, OnedriveRemoteConfig);
    remote_getter!(sftp, Sftp, SftpRemoteConfig);

    /// The warnings that name both the remote and the setting.
    fn warnings_for(&self, remote: &str, key: &str) -> Vec<&str> {
        self.summary
            .warnings
            .iter()
            .map(String::as_str)
            .filter(|w| w.contains(&format!("`{remote}`")) && w.contains(key))
            .collect()
    }

    #[track_caller]
    fn assert_warned(&self, remote: &str, key: &str) {
        assert_eq!(
            self.warnings_for(remote, key).len(),
            1,
            "expected one warning about `{key}` of `{remote}`: {:#?}",
            self.summary.warnings
        );
    }

    #[track_caller]
    fn assert_silent(&self, remote: &str, key: &str) {
        assert!(
            self.warnings_for(remote, key).is_empty(),
            "unexpected warning about `{key}` of `{remote}`: {:#?}",
            self.summary.warnings
        );
    }
}

#[track_caller]
fn import(raw: &str) -> Imported {
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("config.toml"), tmp.path().join("state"));
    let mut app = AppConfig::new();
    let summary = import_rclone_conf(&mut app, raw, &paths, true, false)
        .expect("one bad value must not fail the import");
    Imported { app, summary }
}

#[test]
fn bare_sizes_are_kib_like_in_rclone() {
    let got = import(
        r#"
[aws1]
type = s3
provider = AWS
env_auth = true
chunk_size = 16384
upload_cutoff = 204800
copy_cutoff = 1048576
[drv]
type = drive
client_id = cid
chunk_size = 8192
upload_cutoff = 8192
[dbx]
type = dropbox
client_id = cid
chunk_size = 49152
[azb]
type = azureblob
account = acct
anonymous = true
chunk_size = 4096
copy_cutoff = 8192
[dav]
type = webdav
url = https://dav.example
vendor = nextcloud
nextcloud_chunk_size = 10240
[odr]
type = onedrive
client_id = cid
chunk_size = 10240
"#,
    );
    let s3 = got.s3("aws1");
    assert_eq!(s3.chunk_size, Some(16 * MIB));
    assert_eq!(s3.upload_cutoff, Some(200 * MIB));
    assert_eq!(s3.copy_cutoff, Some(GIB));
    assert_eq!(got.gdrive("drv").chunk_size, Some(8 * MIB));
    assert_eq!(got.gdrive("drv").upload_cutoff, Some(8 * MIB));
    assert_eq!(got.dropbox("dbx").chunk_size, Some(48 * MIB));
    assert_eq!(got.azure("azb").chunk_size, Some(4 * MIB));
    assert_eq!(got.azure("azb").copy_cutoff, Some(8 * MIB));
    assert_eq!(got.webdav("dav").nextcloud_chunk_size, Some(10 * MIB));
    assert_eq!(got.onedrive("odr").chunk_size, Some(10 * MIB));
    for (remote, key) in [
        ("aws1", "chunk_size"),
        ("drv", "chunk_size"),
        ("dbx", "chunk_size"),
        ("azb", "chunk_size"),
        ("dav", "nextcloud_chunk_size"),
        ("odr", "chunk_size"),
    ] {
        got.assert_silent(remote, key);
    }
}

#[test]
fn fractional_byte_and_off_values_are_accepted() {
    let got = import(
        r#"
[aws1]
type = s3
provider = AWS
env_auth = true
chunk_size = 1.5G
copy_cutoff = 4.656Gi
upload_cutoff = off
[drv]
type = drive
client_id = cid
upload_cutoff = OFF
[azb]
type = azureblob
account = acct
anonymous = true
copy_cutoff = off
chunk_size = 4194304B
[dav]
type = webdav
url = https://dav.example
vendor = nextcloud
nextcloud_chunk_size = off
[dbx]
type = dropbox
client_id = cid
batch_timeout = 1m30s
[dbx2]
type = dropbox
client_id = cid
batch_timeout = 0.5s
[dbx3]
type = dropbox
client_id = cid
batch_timeout = off
"#,
    );
    let s3 = got.s3("aws1");
    assert_eq!(s3.chunk_size, Some(3 * GIB / 2));
    assert_eq!(s3.copy_cutoff, Some(4_999_341_932));
    // `off` always uploads in chunks, which is a cutoff of zero here.
    assert_eq!(s3.upload_cutoff, Some(0));
    assert_eq!(got.gdrive("drv").upload_cutoff, Some(0));
    // `off` always copies block by block.
    assert_eq!(got.azure("azb").copy_cutoff, Some(0));
    assert_eq!(got.azure("azb").chunk_size, Some(4 * MIB));
    assert_eq!(got.webdav("dav").nextcloud_chunk_size, Some(0));
    assert_eq!(got.dropbox("dbx2").batch_timeout_ms, Some(500));
    // 90 s and no timeout are both over the longest wait rship supports.
    for remote in ["dbx", "dbx3"] {
        assert_eq!(got.dropbox(remote).batch_timeout_ms, Some(60_000));
        got.assert_warned(remote, "batch_timeout");
    }
    for (remote, key) in [
        ("aws1", "chunk_size"),
        ("aws1", "cutoff"),
        ("drv", "upload_cutoff"),
        ("azb", "copy_cutoff"),
        ("dav", "nextcloud_chunk_size"),
        ("dbx2", "batch_timeout"),
    ] {
        got.assert_silent(remote, key);
    }
}

#[test]
fn one_bad_value_only_resets_that_setting() {
    let got = import(
        r#"
[bad1]
type = s3
provider = AWS
env_auth = true
region = eu-west-1
chunk_size = 5MB
upload_cutoff = lots
copy_cutoff = off
list_version = 3
list_chunk = many
requester_pays = maybe
directory_markers = perhaps
list_url_encode = sometimes
[bad2]
type = drive
client_id = cid
chunk_size = -1
upload_cutoff = 1Q
skip_gdocs = maybe
token = {not json
[bad3]
type = dropbox
client_id = cid
chunk_size = off
batch_mode = turbo
batch_size = -4
batch_timeout = soon
[bad4]
type = azureblob
account = acct
anonymous = true
chunk_size = x
copy_cutoff = y
copy_concurrency = z
[bad5]
type = webdav
url = https://dav.example
vendor = nextcloud
nextcloud_chunk_size = big
[bad6]
type = onedrive
client_id = cid
chunk_size = 5MB
[bad7]
type = sftp
host = ssh.example
user = alice
port = 99999
copy_is_hardlink = maybe
disable_hashcheck = maybe
[bad8]
type = gcs
anonymous = true
directory_markers = maybe
[good]
type = s3
provider = AWS
env_auth = true
chunk_size = 32Mi
"#,
    );
    let s3 = got.s3("bad1");
    assert_eq!(s3.region.as_deref(), Some("eu-west-1"));
    assert_eq!(
        (s3.chunk_size, s3.upload_cutoff, s3.copy_cutoff),
        (None, None, None)
    );
    // AWS defaults, not the unusable values.
    assert_eq!((s3.list_version, s3.list_chunk), (Some(2), None));
    assert_eq!((s3.requester_pays, s3.list_url_encode), (None, Some(true)));
    let drive = got.gdrive("bad2");
    assert_eq!((drive.chunk_size, drive.upload_cutoff), (None, None));
    assert_eq!(drive.skip_gdocs, None);
    let dbx = got.dropbox("bad3");
    assert_eq!(dbx.chunk_size, None);
    assert_eq!(dbx.batch_mode.as_deref(), Some("sync"));
    assert_eq!((dbx.batch_size, dbx.batch_timeout_ms), (None, None));
    let azure = got.azure("bad4");
    assert_eq!(
        (azure.chunk_size, azure.copy_cutoff, azure.copy_concurrency),
        (None, None, None)
    );
    assert_eq!(got.webdav("bad5").nextcloud_chunk_size, None);
    assert_eq!(got.onedrive("bad6").chunk_size, None);
    assert_eq!(got.sftp("bad7").port, Some(22));
    assert_eq!(got.sftp("bad7").copy_is_hardlink, None);
    assert_eq!(got.s3("good").chunk_size, Some(32 * MIB));

    for (remote, key) in [
        ("bad1", "`chunk_size"),
        ("bad1", "`upload_cutoff"),
        ("bad1", "`copy_cutoff"),
        ("bad1", "`list_version"),
        ("bad1", "`list_chunk"),
        ("bad1", "`requester_pays"),
        ("bad1", "`directory_markers"),
        ("bad1", "`list_url_encode"),
        ("bad2", "`chunk_size"),
        ("bad2", "`upload_cutoff"),
        ("bad2", "`skip_gdocs"),
        ("bad2", "token"),
        ("bad3", "`chunk_size"),
        ("bad3", "`batch_mode"),
        ("bad3", "`batch_size"),
        ("bad3", "`batch_timeout"),
        ("bad4", "`chunk_size"),
        ("bad4", "`copy_cutoff"),
        ("bad4", "`copy_concurrency"),
        ("bad5", "`nextcloud_chunk_size"),
        ("bad6", "`chunk_size"),
        ("bad7", "`port"),
        ("bad7", "`copy_is_hardlink"),
        ("bad7", "`disable_hashcheck"),
        ("bad8", "`directory_markers"),
    ] {
        got.assert_warned(remote, key);
    }
}

#[test]
fn values_only_rclone_can_use_are_fitted_with_a_warning() {
    let got = import(
        r#"
[ceph]
type = s3
provider = Ceph
access_key_id = a
secret_access_key = b
list_chunk = 5000
[r2r]
type = s3
provider = Cloudflare
access_key_id = a
secret_access_key = b
endpoint = https://acct.r2.cloudflarestorage.com
upload_cutoff = 5Gi
[small]
type = dropbox
client_id = cid
chunk_size = 1M
[odd]
type = dropbox
client_id = cid
chunk_size = 150M
batch_size = 1001
[drv]
type = drive
client_id = cid
chunk_size = 100
[azb]
type = azureblob
account = acct
anonymous = true
chunk_size = 64
copy_concurrency = 512
[odr]
type = onedrive
client_id = cid
chunk_size = 250M
"#,
    );
    assert_eq!(got.s3("ceph").list_chunk, Some(1000));
    got.assert_warned("ceph", "`list_chunk`");
    assert_eq!(got.s3("r2r").upload_cutoff, Some(5 * GIB - 5 * MIB));
    got.assert_warned("r2r", "`upload_cutoff`");
    assert_eq!(got.dropbox("small").chunk_size, Some(4 * MIB));
    got.assert_warned("small", "`chunk_size`");
    assert_eq!(got.dropbox("odd").chunk_size, Some(148 * MIB));
    assert_eq!(got.dropbox("odd").batch_size, Some(1000));
    got.assert_warned("odd", "`batch_size`");
    assert_eq!(got.gdrive("drv").chunk_size, Some(256 * KIB));
    got.assert_warned("drv", "`chunk_size`");
    assert_eq!(got.azure("azb").chunk_size, Some(256 * KIB));
    assert_eq!(got.azure("azb").copy_concurrency, Some(32));
    got.assert_warned("azb", "`copy_concurrency`");
    // The largest multiple of 320 KiB up to 60 MiB.
    assert_eq!(got.onedrive("odr").chunk_size, Some(60 * MIB));
    got.assert_warned("odr", "`chunk_size");
}

#[test]
fn settings_that_change_behaviour_are_reported() {
    let got = import(
        r#"
[spo]
type = webdav
url = https://sharepoint.example
vendor = sharepoint-ntlm
[drv]
type = drive
client_id = cid
export_formats = html,pdf,link.html
[drv2]
type = drive
client_id = cid
export_formats = url
[drv3]
type = drive
client_id = cid
export_formats = docx,xlsx,pptx,svg
[azb]
type = azureblob
account = acct
anonymous = true
chunk_size = 8M
"#,
    );
    got.assert_warned("spo", "sharepoint-ntlm");
    assert_eq!(got.gdrive("drv").export_formats.as_deref(), Some("pdf"));
    got.assert_warned("drv", "html, link.html");
    assert_eq!(got.gdrive("drv2").export_formats, None);
    got.assert_warned("drv2", "`export_formats");
    assert_eq!(
        got.gdrive("drv3").export_formats.as_deref(),
        Some("docx,xlsx,pptx,svg")
    );
    got.assert_silent("drv3", "`export_formats");
    // Azure's chunk_size is mapped, so it is no longer listed as ignored.
    got.assert_silent("azb", "chunk_size");
}

#[test]
fn sftp_hashing_stays_off_without_a_usable_shell() {
    let got = import(
        r#"
[unix]
type = sftp
host = ssh.example
user = alice
shell_type = unix
[plain]
type = sftp
host = ssh.example
user = alice
[none]
type = sftp
host = ssh.example
user = alice
shell_type = none
[win]
type = sftp
host = ssh.example
user = alice
shell_type = powershell
[nas]
type = sftp
host = ssh.example
user = alice
path_override = @/volume1
"#,
    );
    for remote in ["unix", "plain"] {
        assert_eq!(got.sftp(remote).disable_hashcheck, Some(false), "{remote}");
        got.assert_silent(remote, "shell_type");
    }
    for (remote, key) in [
        ("none", "`shell_type"),
        ("win", "`shell_type"),
        ("nas", "`path_override"),
    ] {
        assert_eq!(got.sftp(remote).disable_hashcheck, Some(true), "{remote}");
        got.assert_warned(remote, key);
    }
}

/// The SDK reads `rclone.conf` while it builds a client.
#[test]
fn a_bad_value_does_not_fail_the_sdk_client() {
    rship::RshipClient::builder()
        .ephemeral()
        .rclone_conf_str(
            "[aws1]\ntype = s3\nprovider = AWS\nenv_auth = true\nchunk_size = 5MB\nlist_version = 3\n",
        )
        .build()
        .expect("the client uses the defaults");
}

/// v0.1.3 saved these from `rclone.conf` or `rship auth` and then failed every command.
#[test]
fn remotes_saved_with_unusable_values_still_load() {
    use rship_core::types::{Capabilities, ChunkAlignment};

    let raw = r#"
[remotes.ceph]
type = "s3"
provider = "generic"
bucket = "bkt"
endpoint = "http://127.0.0.1:9"
access_key_id = "a"
secret_access_key = "b"
list_version = 7
list_chunk = 5000
chunk_size = 0
[remotes.drv]
type = "gdrive"
access_token = "tok"
chunk_size = 8192
[remotes.dbx]
type = "dropbox"
access_token = "tok"
chunk_size = 1048576
batch_mode = "foo"
batch_size = 5000
[remotes.dbx0]
type = "dropbox"
access_token = "tok"
chunk_size = 0
[remotes.azb]
type = "azureblob"
account = "acct"
container = "box"
anonymous = true
chunk_size = 0
copy_concurrency = 0
"#;
    let cfg: AppConfig = toml::from_str(raw).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::new(tmp.path().join("config.toml"), tmp.path().join("state"));
    let transport = rship_transport::HttpTransport::new(Default::default()).unwrap();
    let ctx = rship::factory::ResolveContext::new(&cfg, &paths).with_transport(&transport);
    let caps = |remote: &str| -> Capabilities {
        let (backend, _) = rship::factory::build_remote_backend(
            remote,
            &cfg.remotes[remote],
            rship_core::path::RelPath::root(),
            &ctx,
        )
        .unwrap_or_else(|e| panic!("remote `{remote}` must load: {e}"));
        backend.capabilities()
    };
    for remote in ["ceph", "drv", "dbx", "dbx0", "azb"] {
        let caps = caps(remote);
        rship_core::chunking::plan_upload(200 * MIB, &caps, None)
            .unwrap_or_else(|e| panic!("remote `{remote}` must upload in chunks: {e}"));
        if let ChunkAlignment::MultipleOf { align_bytes, .. } = caps.chunk_alignment {
            assert!(
                caps.default_chunk_size.is_multiple_of(align_bytes),
                "{remote}: {}",
                caps.default_chunk_size
            );
        }
    }
    assert_eq!(caps("drv").default_chunk_size, 256 * KIB);
    assert_eq!(caps("dbx").default_chunk_size, 4 * MIB);
    assert_eq!(caps("dbx0").default_chunk_size, 48 * MIB);
}
