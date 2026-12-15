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

- **Low memory** — CI tests fail if peak RSS goes over 64 MiB in the gated workloads: a 1 GiB streamed copy, 16 concurrent transfers, 100,000- and 1,000,000-row sync diffs, and a warm local sync of 100,000 files (on Linux). Lists that grow with the tree are capped and move to disk. Known exceptions: the same warm sync measured 74–76 MiB on macOS (Apple silicon), the first `bisync` of a 100,000-file pair measured 63–64 MiB with no test holding it, the hand-run Google Drive change catch-up test measured 64–66 MiB on a 16-core machine, `purge` holds its whole listing in memory, and a vault created with `--kdf-memory 64M` or more goes above 64 MiB when opened ([details](https://hua0512.github.io/rship/benchmarks/#where-the-64-mib-figure-holds)). Uploading 1.3 GiB to Google Drive with 128M chunks and 4 transfers, rship 0.1.2 peaked at `34 MiB` and rclone v1.76.1 at `623 MiB`, at the same speed.
- **Resumable after a crash** — After `Ctrl+C`, a dropped connection or `SIGKILL`, `rship resume` continues from the last checkpoint instead of starting over.
- **`rclone.conf` import** — Import remotes for all 8 cloud providers in one command, including obscured passwords.
- **Client-side encryption** — Wrap any backend in a seekable encrypted vault and read byte ranges without downloading the whole file (in the local benchmark below, a 1 GiB file was written to a vault in 1.27 s and read back in 1.40 s, at 47 MiB peak RSS). Contents and names are encrypted on your machine; the provider still sees sizes, folder structure and timestamps ([details](https://hua0512.github.io/rship/guide/encryption#what-the-storage-provider-can-see-and-do)).
- **Careful `sync` and two-way `bisync`** — A source path that does not exist (a typo, an unmounted disk) fails the run before anything changes, and a listing that fails or is incomplete turns off deletes for that run. An existing but empty source still means "delete everything" (with a warning), so set `--max-delete` in scheduled jobs. `bisync` keeps both copies on conflict by default.
- **Single binary** — Bundled SQLite, hardware-accelerated crypto and a terminal dashboard, plus a **Rust SDK** (`rship`) to embed transfers in your own application.

---

## Performance Highlights

Measured on 2026-12-10 with **rship 0.1.2** and **rclone v1.76.1**: live Google Drive from a Debian 13 VPS (4 vCPU, 1 Gbps link), and local copies on ext4 on an NVMe SSD (16-core Linux, warm page cache). Each cell gives speed or time, then peak RSS. The Drive runs are done by hand, one to five per workload on one day; the local figures are medians of three runs. rship's peak RSS was lower in every row, and rclone was faster in three of the local rows. See the [full benchmarks](https://hua0512.github.io/rship/benchmarks/) for every workload, the rclone flags and the method.

| Workload | `rship 0.1.2` | `rclone v1.76.1` | Faster |
| :--- | :--- | :--- | :--- |
| Drive: 128 MiB upload | 17.6 MiB/s · 28 MiB | 13.3 MiB/s · 95 MiB (8M chunks) | rship, 1.3× |
| Drive: 128 MiB download | 44.2 MiB/s · 32 MiB | 20.8 MiB/s · 72 MiB (4 streams) | rship, 2.1× |
| Drive: 4 × 64 MiB upload, 4 transfers | 42.6 MiB/s · 39 MiB | 29.6 MiB/s · 172 MiB (8M chunks) | rship, 1.4× |
| Drive: 1.3 GiB upload, 128M chunks, 4 transfers | 51.0 MiB/s · 34 MiB | 51.1 MiB/s · 623 MiB | about even |
| Drive: 1.3 GiB download | 128.5 MiB/s · 47 MiB | 126.0 MiB/s · 72 MiB (4 streams) | about even |
| Drive: 64 MiB vault upload | 10.3 MiB/s · 56 MiB | 8.9 MiB/s · 139 MiB (64M chunks) | rship, 1.2× |
| Drive: warm sync, 300 files | 1.48 s · 25 MiB | 1.84 s · 72 MiB | rship, 1.2× |
| Local: 1 GiB copy | 1.31 s · 19 MiB | 1.88 s · 83 MiB | rship, 1.4× |
| Local: 1 GiB MD5 | 2.22 s · 14 MiB | 1.75 s · 68 MiB | **rclone, 1.3×** |
| Local: 1 GiB vault write | 1.27 s · 47 MiB | 5.44 s · 100 MiB | rship, 4.3× |
| Local: 1 GiB vault read | 1.40 s · 47 MiB | 0.56 s · 85 MiB | **rclone, 2.5×** |
| Local: 5,000 × 2 KiB copy, 16 transfers | 0.59 s · 31 MiB | 0.32 s · 80 MiB | **rclone, 1.8×** |
| Local: 5,000-file warm sync | 0.02 s · 23 MiB | 0.12 s · 80 MiB | rship |

rship flushes every copied file to disk by default (`--fsync batch`) and rclone does not; with `--fsync never`, rship copied the 5,000 small files in 0.21 s. Times under 0.1 s are too coarse for a ratio.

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

- **[rclone compatibility and regression tests](docs/RCLONE_PARITY.md)** — Provider defaults, migration notes, test coverage and limitations
- **[Public Documentation Site](https://hua0512.github.io/rship/)** — Guides, CLI reference, provider matrix, benchmarks, and SDK docs
- **[Rust SDK & Production Embedding](docs/EMBEDDING_RUST.md)** — Embedding `RshipClient`, `FailoverPool`, and headless `rclone` flag mapping
- **[Google Drive OAuth Setup](docs/GOOGLE_OAUTH_SETUP.md)** — 5-minute Desktop Client ID, Service Accounts, and verification checklist
- **[Architecture & Invariants](ARCHITECTURE.md)** — 7-crate workspace design, `BufferPool`, SQLite WAL journal, and split transport
- **[Adding a New Provider](docs/ADDING_A_PROVIDER.md)** — 4-step guide to adding a storage backend
- **[Privacy Policy](docs/PRIVACY_POLICY.md)** — Local-first, zero-telemetry disclosure

## License

Dual-licensed under **[MIT](LICENSE-MIT)** or **[Apache-2.0](LICENSE-APACHE)**.
