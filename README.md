<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-wordmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-wordmark-light.svg" />
    <img alt="rship" src="assets/logo-wordmark-dark.svg" width="260" />
  </picture>
</p>

<p align="center">
  <strong>Copy, sync and back up files across 8 cloud providers and local disks: resumable after a crash, with client-side encryption and a small memory footprint.</strong>
</p>

<p align="center">
  <a href="https://hua0512.github.io/rship/"><img src="https://img.shields.io/badge/docs-rship-FF7A3D?style=flat-square&logo=gitbook&logoColor=white" alt="Documentation" /></a>
  <a href="https://github.com/hua0512/rship/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/hua0512/rship/ci.yml?branch=main&style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/rust-1.100%2B-06B6D4?style=flat-square&logo=rust&logoColor=white" alt="Rust 1.100+" />
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-38BDF8?style=flat-square" alt="License" /></a>
</p>

<p align="center">
  <a href="https://hua0512.github.io/rship/"><strong>Explore the Docs »</strong></a><br />
  <a href="https://hua0512.github.io/rship/guide/getting-started">Quick Start</a> ·
  <a href="https://hua0512.github.io/rship/providers/">10 Backends</a> ·
  <a href="https://hua0512.github.io/rship/sdk/embedding">Rust SDK</a> ·
  <a href="https://hua0512.github.io/rship/benchmarks/">Benchmarks</a> ·
  <a href="https://hua0512.github.io/rship/privacy">Privacy Policy</a>
</p>

---

```text
$ rship copy ./photos gdrive:backups/photos --adaptive --bwlimit 20M

⠋ copy  ━━━━━━━━━━━━━━━━━━━──────  74.2%  13.6 GiB / 18.4 GiB  9.69 MiB/s ▃▅▆▇█▇  ETA 00:18
  3,124/4,218 files · 412 skip · buf 2.5M/16M (pk 4.0M) · Falcon S:6 L:4

  [L] photos/RAW_8842.dng                   ━━━━━━━━━━━━━───   84%   5.82 MiB/s
  [L] photos/archive_2026_backup.tar.zst    ━━━━━━━━━━──────   62%   3.45 MiB/s
  [S] photos/meta/exif_0412.json            ━━━━━━━━━━━━━━━━  100%  420.0 KiB/s
```

**`rship`** is a local-first cloud transfer and sync engine written in Rust, an alternative to `rclone` for small machines: it keeps memory low, resumes interrupted transfers from an on-disk journal, and checks what is already on the destination before it retries, so a retry does not leave duplicates.

## Why `rship`?

- **Low memory** — CI tests fail if peak RSS goes over 64 MiB in the gated workloads: a 1 GiB streamed copy, 16 concurrent transfers, 100,000- and 1,000,000-row sync diffs, and a warm local sync of 100,000 files. Lists that grow with the tree are capped and move to disk. Known exceptions: the first `bisync` of a 100,000-file pair measured up to 66 MiB, the hand-run Google Drive change catch-up test measured 64–66 MiB on a 16-core machine, `purge` holds its whole listing in memory, and a vault created with `--kdf-memory 64M` or more goes above 64 MiB when opened ([details](https://hua0512.github.io/rship/benchmarks/#where-the-64-mib-figure-holds)). On 4×64 MiB parallel Drive uploads, rship 0.1.0 used **6.8× less** memory than a 2022 build of `rclone` (`54.8 MiB` vs `374.5 MiB`).
- **Resumable after a crash** — After `Ctrl+C`, a dropped connection or `SIGKILL`, `rship resume` continues from the last checkpoint instead of starting over.
- **`rclone.conf` import** — Import remotes for all 8 cloud providers in one command, including obscured passwords.
- **Client-side encryption** — Wrap any backend in a seekable encrypted vault (`1,214 MiB/s` local throughput at `52.9 MiB` RSS in our benchmark) and read byte ranges without downloading the whole file. Contents and names are encrypted on your machine; the provider still sees sizes, folder structure and timestamps ([details](https://hua0512.github.io/rship/guide/encryption#what-the-storage-provider-can-see-and-do)).
- **Careful `sync` and two-way `bisync`** — A source path that does not exist (a typo, an unmounted disk) fails the run before anything changes, and a listing that fails or is incomplete turns off deletes for that run. An existing but empty source still means "delete everything" (with a warning), so set `--max-delete` in scheduled jobs. `bisync` keeps both copies on conflict by default.
- **Single binary** — Bundled SQLite, hardware-accelerated crypto and a terminal dashboard, plus a **Rust SDK** (`rship`) to embed transfers in your own application.

---

## Performance Highlights

Measured with **rship 0.1.0** (default `mimalloc` build, MD5-verified output). **The Google Drive comparisons are against `rclone v1.60.1-DEV`, a 2022 build**; the Windows 11 NVMe comparisons are against `rclone v1.76.0`. Current rclone releases may perform differently on Drive, and these figures have not been re-measured for later rship versions. Linux peaks are `wait4` `ru_maxrss`, Windows peaks `PeakWorkingSetSize`. See the [full benchmarks](https://hua0512.github.io/rship/benchmarks/) for setup and method.

| Workload | `rship 0.1.0` | `rclone` (GDrive rows: v1.60.1-DEV, 2022 · local rows: v1.76.0) | Highlight |
| :--- | :--- | :--- | :--- |
| **GDrive 128 MiB 4-Stream Download (1G)** | **Up to 77.1 MiB/s** · **31.6 MiB RAM** | 21.1 MiB/s · 55.6–59.6 MiB RAM | **Up to 3.66× faster · 1.8× less RAM** |
| **GDrive 4×64 MiB Parallel Upload (1G)** | **Up to 32.1 MiB/s** · **54.8 MiB RAM** | 28.9 MiB/s (`64M`) · 374.5 MiB RAM | **6.8× less RAM** |
| **GDrive 128 MiB Single Upload (1G)** | **Up to 27.6 MiB/s** · **29.4 MiB RAM** | 17.9–23.2 MiB/s · 75.8–132.5 MiB RAM | **Up to 1.54× faster · 2.6–4.5× less RAM** |
| **GDrive 64 MiB Crypt Up / Down (1G)** | **11.2–12.1 / 13.0–26.2 MiB/s** · **47.1 / 45.5 MiB** | 7.6–8.3 / 9.5–13.4 MiB/s · 147.9 / 70.8 MiB | **1.35–1.95× faster · up to 3.1× less RAM** |
| **GDrive Warm Sync (`changes.list`, 1G)** | **285–304 ms** · **31.1 MiB RAM** | 1,239–1,305 ms · 52.7 MiB RAM | **4.1–4.6× faster · 1.7× less RAM** |
| **1 GiB Local Copy (NVMe)** | **905 ms** (`1,131 MiB/s`) · **17.5 MiB RAM** | 1,323 ms (`774 MiB/s`) · 64.7 MiB RAM | **1.46× faster · 3.7× less RAM** |
| **1 GiB Local Crypt Write (OAE2)** | **844 ms** (`1,214 MiB/s`) · **52.9 MiB RAM** | 3,436 ms (`298 MiB/s`) · 79.7 MiB RAM | **4.07× faster · 1.5× less RAM** |
| **5,000-File Warm Sync** | **27.6 ms** · **26.3 MiB RAM** | 132.0 ms · 65.8 MiB RAM | **4.78× faster · 2.5× less RAM** |
| **5,000-File Warm Bisync (`--transfers 16`)** | **42.5 ms** · **25.3 MiB RAM** | 206.9 ms · 58.9 MiB RAM | **4.87× faster · 2.3× less RAM** |
| **5,000-File Read-Only `ls -r` (Lazy Zero-DB)** | **23.7 ms** · **15.5 MiB RAM** | 103.4 ms · 51.1 MiB RAM | **4.36× faster · 3.3× less RAM** |
| **1,000,000-Row Sync Diff (Release)** | **1.55 s** · **25.2 MiB RAM** | — | **`~39%` of 64 MiB (`16.6 MiB` with the system allocator)** |

<sub>`rship-cli` tunes `mimalloc` v3 at startup (`no_thp`, lazy arena commit, immediate cross-thread page reclaim, 20 ms arena purge) and bounds Tokio async workers (`2..=8`) to keep peak RSS low. Build with `--no-default-features --features all-backends` to use the platform system allocator instead.</sub>

---

## 10 Backends Built In

| Backend | Highlights |
| :--- | :--- |
| **Local FS** | OS-native fast copy, atomic saves, parallel cloud downloads |
| **Google Drive** | OAuth2 PKCE, Service Accounts & Shared Drives, fast incremental sync, `dedupe` |
| **S3-Compatible (12 Presets)** | AWS S3, Cloudflare R2, MinIO, OSS, Backblaze B2, Wasabi, DO Spaces, COS, Tigris, Scaleway, Hetzner |
| **Dropbox** | OAuth2 PKCE, crash-resumable sessions, native block hashes, server-side copy |
| **Google Cloud Storage** | Service Accounts, OAuth2 PKCE, anonymous public buckets, `rewrite` copy |
| **Azure Blob Storage** | SharedKey, SAS URLs, Azurite emulator, parallel block resume |
| **OneDrive & SharePoint** | Microsoft Graph OAuth2 PKCE, resumable sessions, async server-side copy |
| **WebDAV** | Nextcloud, OwnCloud, Alist, Synology NAS, InfiniCloud, generic WebDAV |
| **SSH / SFTP** | Built on `russh` + `russh-sftp`, pooled sessions, offset crash-resume |
| **Encrypted Vault (`crypt`)** | Hardware-accelerated `XChaCha20-Poly1305` + encrypted filenames over any backend |

---

## Quick Start

### 1. Install

```bash
# macOS / Linux
curl -fsSL https://hua0512.github.io/rship/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://hua0512.github.io/rship/install.ps1 | iex
```

The installers check the archive against `SHA256SUMS.txt` from the same release. That catches a corrupted or truncated download, but not a release whose files were replaced together. Releases after v0.1.1 also carry build-provenance attestations, which the installers verify when the GitHub CLI (`gh`) is installed and logged in; add `--require-attestation` (`sh -s -- --require-attestation`, or `RSHIP_REQUIRE_ATTESTATION=1` on Windows) to refuse an install without that check. v0.1.0 and v0.1.1 have no attestations. See the [installation guide](https://hua0512.github.io/rship/guide/getting-started#installation).

Or download a prebuilt archive directly from [GitHub Releases (Latest)](https://github.com/hua0512/rship/releases/latest) (includes `SHA256SUMS.txt`):

| Platform | Archive |
| :--- | :--- |
| **Linux (x86_64, glibc ≥ 2.28 / static musl)** | `rship-<VERSION>-x86_64-unknown-linux-gnu.tar.gz` / `x86_64-unknown-linux-musl.tar.gz` |
| **Linux (ARM64, glibc ≥ 2.28 / static musl)** | `rship-<VERSION>-aarch64-unknown-linux-gnu.tar.gz` / `aarch64-unknown-linux-musl.tar.gz` |
| **macOS (Apple Silicon / Intel)** | `rship-<VERSION>-aarch64-apple-darwin.tar.gz` / `x86_64-apple-darwin.tar.gz` |
| **Windows (x86_64)** | `rship-<VERSION>-x86_64-pc-windows-msvc.zip` |

Extract `rship` (or `rship.exe`) into a directory on your `PATH`, or see the [Installation Guide](https://hua0512.github.io/rship/guide/getting-started#installation) for manual release-download commands per OS.

### 2. Connect Your Clouds (or Import `rclone.conf`)

```bash
# Import existing rclone remotes in one shot (preview first with --dry-run)
rship config import-rclone

# Or connect a cloud directly. In a terminal, secrets you leave out are prompted for without echo.
rship auth gdrive gdrive --client-id <CLIENT_ID>
rship auth s3 r2 --provider r2 --bucket backups --region auto --endpoint <ENDPOINT> --access-key-id <KEY_ID>
rship auth crypt vault --target r2:encrypted-vault

# In scripts, pass secrets through the environment or a file, not as flag values
RSHIP_AUTH_S3_SECRET_ACCESS_KEY="$(pass show r2/secret)" rship auth s3 r2 --provider r2 \
  --bucket backups --region auto --endpoint <ENDPOINT> --access-key-id <KEY_ID>
pass show rship/vault | rship auth crypt vault --target r2:encrypted-vault --password-file -

# Optional: lock secrets into your OS Keyring (Windows / macOS / Linux)
rship auth keyring-migrate
```

A secret passed as a flag value (`--password ...`) ends up in your shell history and is visible to other users in `ps`. Every secret flag also reads `RSHIP_AUTH_<PROVIDER>_<FLAG>` and `--<flag>-file PATH` (`-` for stdin). A new passphrase vault records a random salt in `config.toml`: back up that entry, because the passphrase alone cannot open the vault ([encryption guide](https://hua0512.github.io/rship/guide/encryption)).

### 3. Transfer, Sync, Verify & Resume

```bash
# Fast copy with adaptive dual-lane concurrency and live TUI
rship copy ./photos gdrive:backups/photos --adaptive --bwlimit 20M

# Safe mirror sync with filter rules and delete cap
rship sync ./workspace r2:workspace --exclude '.git/' --max-delete 100

# Two-way sync that keeps both versions on conflict
rship bisync ./notes gdrive:notes

# Zero-bandwidth server-side copy inside the same cloud
rship copyto r2:backups/a.bin r2:backups/b.bin

# Stream stdin into an encrypted vault, or read any byte range back out
tar -cf - ./docs | rship rcat vault:backups/docs.tar
rship cat vault:backups/docs.tar --offset 0 --count 4096 | xxd

# Interrupted? Pick up right where you left off
rship status
rship resume <job-id>
```

### 4. Or Embed Directly in Rust

```rust
use rship::prelude::*;

let client = RshipClient::builder()
    .rclone_conf("/app/config/rclone.conf")
    .remote(
        "r2",
        S3RemoteConfig::new("r2")
            .with_bucket("backups")
            .with_endpoint("https://<account-id>.r2.cloudflarestorage.com")
            .with_credentials("AKIA...", "secret"),
    )
    .state_dir("/app/state")
    .build()?;

let report = client
    .move_files("/recordings", "gdrive:2026", ["clip.mp4"])
    .bwlimit(20 * 1024 * 1024)
    .run()
    .await?;

client.shutdown().await?;
```

---

## Documentation

- **[Public Documentation Site](https://hua0512.github.io/rship/)** — Guides, CLI reference, provider matrix, benchmarks, and SDK docs
- **[Rust SDK & Production Embedding](docs/EMBEDDING_RUST.md)** — Embedding `RshipClient`, `FailoverPool`, and headless `rclone` flag mapping
- **[Google Drive OAuth Setup](docs/GOOGLE_OAUTH_SETUP.md)** — 5-minute Desktop Client ID, Service Accounts, and verification checklist
- **[Architecture & Invariants](ARCHITECTURE.md)** — 7-crate workspace design, `BufferPool`, SQLite WAL journal, and split transport
- **[Adding a New Provider](docs/ADDING_A_PROVIDER.md)** — 4-step guide to adding a storage backend
- **[Privacy Policy](docs/PRIVACY_POLICY.md)** — Local-first, zero-telemetry disclosure

## License

Dual-licensed under **[MIT](LICENSE-MIT)** or **[Apache-2.0](LICENSE-APACHE)**.
