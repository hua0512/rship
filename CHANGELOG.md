# Changelog

All notable changes to `rship` are documented in this file.

## [Unreleased]

### Upgrade notes

- WebDAV remotes with a login are now identified by URL and account. State saved by earlier versions no longer matches them: unfinished uploads start again, and the first `sync` may transfer unchanged files once more.
- rship no longer refuses overlapping paths when two WebDAV remotes use one URL with different accounts, because each account may have its own files. If both accounts see the same files, do not `move` or `sync` between overlapping paths.

### Fixed

- WebDAV: copying or moving between two accounts at one URL, as on Synology or InfiniCLOUD, could copy the destination account's file of the same name, and `move` then deleted the source. Such files are now downloaded and uploaded.
- A server-side copy whose size differs from the source is an error on every backend, and `move` keeps the source.
- WebDAV: files are downloaded and uploaded when the server does not support `COPY`, instead of failing.
- WebDAV: a user name and password written into the remote's URL no longer appear in the state database, error messages or `Destination` headers. The warning about logins over plain `http://` now covers them.
- Nextcloud: a file sent in chunks (over 10 MiB by default) no longer fails with `404` when its destination folder does not exist yet.
- WebDAV: an upload into a directory that another program just removed creates it again instead of failing.

### Changed

- **Faster uploads of large files to Nextcloud.** rship sends 4 chunks of a file at once instead of one; `--part-concurrency` changes the number. Against a local Nextcloud 35, a 286 MiB file took 3.4 s instead of 7.6 s, and 4.5 s instead of 10.1 s with 50 ms of added latency. An interrupted upload sends only the chunks the server lacks, and a chunk that arrives corrupt is sent again alone. ownCloud still receives one chunk at a time.
- **SDK:** `StorageBackend` has a new method with a default, `default_part_concurrency`. Backends that wrap another should forward it.
- Updated `zbus` to 5.19.1, which fixes a security problem (RUSTSEC-2026-0724) in how the Linux keyring support reads D-Bus messages.
- WebDAV sends fewer requests: none to create directories that the listing already showed, and one less for each new file copied on the server.

## [0.1.4] - 2026-12-23

This release fixes bugs introduced in 0.1.3. Some of them could make `sync` delete good files, so upgrade from 0.1.3 before your next `sync`. The provider fixes were tested against mock servers that now follow the providers' documentation more closely, not against live accounts.

### Upgrade notes

- If you imported remotes from rclone with 0.1.3 and your `rclone.conf` has sizes without a suffix (`chunk_size = 8192`), import them again with `rship config import-rclone --overwrite`. 0.1.3 saved such sizes 1,024 times too small, which rship cannot detect afterwards.

### Changed

- **Faster MD5 and SHA-1.** The CLI now hashes with AWS-LC's assembly code: `hashsum md5` and `hashsum sha1`, local files compared by MD5 or SHA-1, the MD5 checks on S3, Google Drive, WebDAV, GCS and Azure Blob transfers, and the SHA-1 checks on WebDAV transfers. On x86-64, `hashsum` of a 1 GiB file takes 1.64 s instead of 2.22 s for MD5 and 0.74 s instead of 3.62 s for SHA-1.
- **SDK:** the new `aws-lc` feature of `rship` and `rship-backends` turns on the AWS-LC hashing. It is off by default, so the default local-only SDK stays pure Rust and needs no C compiler; without it MD5 and SHA-1 come from the RustCrypto `md-5` and `sha1` crates, replacing rship's own implementations.
- **SDK:** `StorageBackend` has new methods with defaults: `stores_directories`, `entry_is_read_only` and `refresh_source_entry`. A listing can report one item it cannot list with `Error::for_item`. `rclone_ini::parse_rclone_size` and `parse_rclone_duration` replace `RcloneSection::get_size` and `get_millis`, which were new in 0.1.3 and misread some values.
- Updated dependencies. `russh` 0.67 fixes two security problems of SSH clients (GHSA-2g9f-8rqf-xc75 and GHSA-m769-ww2m-fh88): how they treat a host key that changes when a connection renews its keys, and channels that the server opens.
- rship warns when a one-letter name such as `m:backup` is used like a remote. It is a local path, because `m:` could be a Windows drive, so remote names need at least two characters.

### Fixed

#### Sync, copy and move

- `sync` no longer deletes a file that still exists on the source because the two stores write or sort its name differently. This happened from GCS to S3 with names that contain a line break, such as the macOS file `Icon␍` beside `Icon.png`, and with a few Unicode characters such as the Kelvin sign.
- More than 65,536 names that two stores write differently, such as keys with backslashes, no longer make the remaining files conflicts, also in `bisync`.
- `move` reports a file that is hard-linked to its destination and goes on, instead of stopping the whole run.
- An item that cannot be listed, such as a Google document that is too large to export, no longer stops a command. `sync`, `copy`, `move` and `bisync` handle everything else, keep the item's counterpart on the other side and report an error. `ls`, `tree`, `size`, `hashsum`, `check`, `dedupe`, `delete` and `purge` do the same, and `purge` keeps the directories that hold such an item.
- `sync`, `copy` and `bisync` count and report only directories that were really created or deleted on stores that do not keep directories.
- A program that uses the SDK and starts other programs could get "another rship process already holds exclusive lock" for a lock that had just been released.

#### Google Drive

- A document that cannot be exported no longer hides its folder, which could make `sync` delete the folder's copies, or stops listings, uploads and the change feed. It is reported by name.
- `sync` into a folder with native documents keeps them without reporting a conflict on every run.
- A file such as `Report.docx` syncs again when a document `Report` is beside it. The export is left out with a warning.
- Uploading over a shortcut to a document is refused before anything is written, instead of leaving a duplicate.
- Unchanged documents are not exported again while the inventory is in use, at most four are exported at once, and they copy correctly when Google returns different bytes for each export.
- Exports read in several ranges contain the right bytes, and documents are no longer copied on the server as native documents.
- Two files with the same name no longer make lookups fail when the name ends in an export extension.
- Processes with different export settings, or running 0.1.2, share the folder-creation lock again.

#### S3, Google Cloud Storage and Azure Blob

- S3: listings keep leading and trailing spaces in page markers and continuation tokens. With version 1 listings, a page that ended on a name starting with a space skipped the keys after it, which `sync` could then delete.
- S3: directory markers work on providers without conditional requests, such as Backblaze B2, and marker writes that collide are retried.
- S3 and GCS: uploads write each parent directory marker once instead of on every upload, and no longer fail when a parent marker cannot be written.
- Azure: server-side copies and renames of 8 MiB or more work again with account keys. A copy from a container that the SAS does not cover is streamed instead of failing.
- Azure: large server-side copies keep HTTP properties, Content-MD5 and user metadata.
- Azure: empty directories on accounts with hierarchical namespace are deleted, never recursively.
- S3 and Azure: `stat` and other metadata checks work on objects stored with `Content-Encoding: gzip`.
- S3: files stored with `Content-Encoding: gzip` download as they are stored from the S3 endpoint of Google Cloud Storage, which unpacks them otherwise, and from Cloudflare R2.
- S3: metadata checks work again on text and other compressible files on Cloudflare R2, which leaves out the size of such a file when the client accepts gzip.

#### Dropbox and OneDrive

- Dropbox batch uploads, the default for remotes imported from rclone, no longer report files as failed after Dropbox stored them. Uploading into a folder whose name differs only in case no longer deletes the uploaded file.
- When Dropbox is busy or a reply is lost, rship repeats only the batch commit instead of uploading the file again. Errors name the reason, and a full account is reported as such.
- OneDrive: a folder is no longer deleted when Graph returns an empty first page of a longer listing, and deleting a folder that is not empty reports that again instead of a decoding error.
- OneDrive: server-side copies accept item and drive IDs that differ only in case, and wait briefly for a late hash before verifying the copy.

#### SFTP, WebDAV and local files

- SFTP: checksum commands work with OpenSSH servers, any login shell and many files at once. Their time limit grows with the file size. This was tested against a real OpenSSH server.
- SFTP: hard-link copies fall back to a normal copy when the server refuses the link, and recreate a parent directory that was removed.
- WebDAV: `mkdir` no longer sends a request for every known parent directory, and still recreates parents removed by other programs.
- WebDAV: property values that a server sends without a status are accepted.
- Windows: existing files with reserved names such as `aux.c` can be read, updated and deleted in place. Updating one no longer creates a second file. If both spellings exist, rship reports a conflict for that name and leaves both files alone. This was tested with the Windows name rules on Linux, not on Windows.

#### Configuration and rclone import

- `rship config import-rclone` reads sizes and durations as rclone does: a bare number is KiB, and decimals, `off` and `1m30s` work.
- One bad value no longer stops an import. rship names the remote and the setting, then uses the default.
- Values rship cannot use, such as `list_chunk = 5000` or a 1 MiB Dropbox `chunk_size`, are adjusted with a warning, also in remotes that 0.1.3 already saved. `rship auth` refuses such values before saving anything.
- The import warns about `sharepoint-ntlm`, unsupported Drive export formats, and SFTP `path_override` or `shell_type`. SFTP checksums stay off for those SFTP remotes.
- Changing the provider of an S3 remote with `rship auth s3` applies the new provider's addressing and listing defaults.
- The new Drive, Dropbox and GCS setting flags no longer start the full setup wizard.

### Security

- Debug output hides SSE-C keys and other secrets from `rclone.conf`.

## [0.1.3] - 2026-12-15

This release protects files during moves, renames and directory cleanup. It also expands the settings that rship can import from rclone. See the [provider compatibility guide](docs/RCLONE_PARITY.md) for supported settings and limits.

### Upgrade notes

- Google Drive inventory caches upgrade to schema v4 on first use. Older versions cannot open upgraded shards. If the current snapshot lists any zero-byte regular file, rship rebuilds the snapshot once because older versions also recorded unknown sizes as zero. Unless `skip_gdocs = true`, the first run also builds a new inventory with one full listing, because native documents are now part of it. The upgrade leaves remote files, the journal and sync baselines untouched.
- Google Drive can now list native documents as read-only exports. Set `skip_gdocs = true` to keep them out of transfers. Preview syncs with `--dry-run` before applying changes.
- New S3 and GCS configurations and rclone imports use virtual directories by default. Set `directory_markers = true` to persist empty directories. Existing native configurations without this setting keep marker support.
- Check a dry run if you have names containing trailing spaces or dots, fullwidth punctuation, or the escape characters U+201B and U+2400. SFTP preserves whitespace at both ends of a configured root. Check the root before syncing if you previously relied on trimming.

### Added

- S3 listing profiles, requester-pays support, Azure Blob block copies and Dropbox upload batching.
- Configurable Google Drive export formats, WebDAV chunk sizes and optional SFTP checksum commands and hard links. Checksum commands are off for new remotes and on for remotes imported from rclone. Hard links share file contents with the source.

### Fixed

- Windows resolves explicit local file names using the same mapping as directory listings and rejects ambiguous names before moving files. Dropbox and OneDrive keep distinct legacy spellings separate.
- Azure Blob and GCS use exact source keys when renaming nonempty objects ending in a slash. S3 finds children behind these objects even with `list_chunk = 1`.
- Google Drive protects export shortcuts after restarting with a cached inventory and skips unrelated document exports during path lookups.
- `move` and `moveto` check for local file aliases, including Windows paths with trailing dots or spaces, and check the source version again after the destination and journal are durable.
- Google Drive, OneDrive and Dropbox reject missing or malformed sizes for downloadable files. OneDrive also verifies that a server-side copy still occupies the requested path before and after setting its modification time.
- S3, Google Cloud Storage and Azure Blob preserve nonempty objects with trailing slashes during directory cleanup. Deleting a verified empty marker requires its ETag or generation.
- WebDAV rejects incomplete resource types in multi-status responses. Explicit `mkdir` calls recheck cached directories and recreate missing ancestors.

## [0.1.2] - 2026-12-10

This release fixes the findings of the December 2026 code review. Most changes make `sync`, `bisync` and the backends refuse to act on information they do not have. Read **Upgrade notes** first if you use encrypted vaults, `bisync`, Google Drive, or `rship gc`.

### Upgrade notes

- **New encrypted vaults need their config entry backed up.** `rship auth crypt` now gives every new passphrase vault a random salt and records it, with the Argon2id settings, under `[remotes.<name>.kdf]`. The passphrase alone no longer opens such a vault: back up that entry or run `rship auth export <name>`. Vaults created by rship 0.1.x keep opening as before and print a warning with migration steps each run; see the [encryption guide](https://hua0512.github.io/rship/guide/encryption#vaults-created-by-rship-01).
- **A legacy `salt` shorter than 8 bytes is now an error.** rship 0.1 silently ignored such salts; delete the `salt` line and the vault opens as before.
- **A source path that does not exist now fails the run** (exit code `3`) on every backend instead of being treated as an empty source. Create the directory first if a script relied on the old behaviour.
- **The first `bisync` of a pair merges instead of deleting.** A pair with no completed bisync on record (for example after months of one-way `copy`) is merged like `--resync`: nothing is deleted on either side. The output says so. Pairs that already completed a bisync are not affected.
- **Google Drive names:** items whose names contain `/`, `\` or NUL, or are `.` or `..`, used to be left out of listings and now appear under encoded names (`／`, `＼`, `␀`, `．`). Names that already contained one of those stand-in characters are now quoted with `‛`, so they get a new local name. Expect a one-time copy of such files (and, with `sync`, removal of the copy under the old name).
- **S3 on MinIO, R2 and Ceph:** listed modification times are now whole seconds. Files whose baseline was recorded with milliseconds may be transferred once more.
- **`rship gc` keeps resumable uploads longer.** Without `--all` it removes a resumable upload session only when it has been abandoned for 30 days (`--older-than` changes this), no longer as soon as a locally recorded expiry passes. Removed sessions are now always aborted on the provider.
- **Jobs started by rship 0.1.x hold no liveness lock.** While such a job is still running, `rship status` shows it as `interrupted` and `rship gc` cannot tell it is running: let it finish before running `rship gc --all`.
- **State directory permissions:** new state directories and databases are created owner-only on Unix (`0700`/`0600`). Existing ones keep their mode; run `chmod -R go-rwx` on your state directory to tighten them.
- **No more 6-hour limit per request.** A single upload or download request is no longer cut off after 6 hours. Set `--data-total-timeout 6h` (or `data_total_timeout = "6h"`) to keep a cap.
- **WebDAV behind a path-rewriting reverse proxy:** a base URL whose path the server answers under a different prefix, case or Unicode spelling is now a configuration error naming both paths, instead of a listing that silently skips entries. Use the URL the server reports.
- **`--json` consumers:** `files_skipped` now counts unchanged files only. Symlinks skipped because links are not followed are counted in the new `symlinks_skipped`. The `high_delete_warning` text now reads `sync will delete …` (or `would delete` in a dry run) instead of `sync deleted …`.
- **Installers:** from the next release, `install.sh` and `install.ps1` also verify the build-provenance attestation when the GitHub CLI is installed and logged in. v0.1.0 and v0.1.1 have no attestations; for them only the checksum is checked.
- **Unix file names holding `\` (local and SFTP):** a destination that earlier received `back\slash.txt` as the file `slash.txt` in a directory `back` gets the correctly named `back\slash.txt` on the next `sync`, which also removes the wrongly created `back/slash.txt` and, once empty, `back` (unless the source has a real `back/slash.txt`). Local and SFTP names that hold `＼` itself are now listed as `‛＼`, so copies of them on other backends are made once more under their correct name and `sync` removes the old ones.

### Added

- `rship gc --prune-baselines --older-than <DUR>` removes the per-pair baseline shards (and bisync state) not used for that long; pairs in use are kept. `rship gc` and `rship status` report how many baseline shards there are and their size. After pruning, the next `bisync` of that pair is a first-run merge.
- `rship status` shows a job whose process died as `interrupted`, with a resume hint. `--json` reports `status: "interrupted"` and a `running` field per job.
- `bisync --json` reports `implicit_resync` when a first run was merged like `--resync`.
- Every secret flag of `rship auth` (`--password`, `--client-secret`, `--secret-access-key`, `--session-token`, `--access-token`, `--bearer-token`, `--key`, `--sas-url`, `--key-passphrase`, `--key-hex`) also reads an environment variable `RSHIP_AUTH_<PROVIDER>_<FLAG>` (for example `RSHIP_AUTH_S3_SECRET_ACCESS_KEY`) and a `--<flag>-file PATH` option (`-` reads stdin). Without any of them, a terminal still prompts without echo. `rship auth import` reads the bundle from `RSHIP_AUTH_BUNDLE`.
- `rship auth crypt --kdf-memory <SIZE>` and `--kdf-iterations <N>` choose stronger key derivation for a new vault; `--legacy-kdf` re-attaches a vault created by rship 0.1.
- Transport settings, as flags and as `[defaults]` / `[profiles.<name>]` keys: `--long-control-timeout` / `long_control_timeout` (default `5m`), `--finalize-timeout` / `finalize_timeout` (default `5m`), `--data-total-timeout` / `data_total_timeout` (default off) and `--max-control-response` / `max_control_response` (default `16M`).
- OneDrive remote setting `accept_rewritten_office_uploads` for SharePoint and OneDrive for Business libraries that write metadata into Word, Excel and PowerPoint files on upload. Such uploads are accepted with a warning and their content counts as unverified; because the stored file differs, later syncs may upload them again. Not allowed with `drive_type = "personal"`.
- Installers: `--require-attestation` / `RSHIP_REQUIRE_ATTESTATION=1` fails unless build provenance is verified; `--no-attestation` / `RSHIP_NO_ATTESTATION=1` skips that check and keeps the checksum check.
- Dry runs list what they would do, marked as not performed:
  - `sync`, `copy` and `move --dry-run` list the planned transfers and deletions, 50 of each, then `… and N more`.
  - `bisync --dry-run` lists copies in each direction, deletes on each side and how each conflict would be resolved.
  - `delete --dry-run` and `purge --dry-run` list the paths they would remove.
- New `--json` fields, in dry and real runs (no field is renamed or removed):
  - `sync`, `copy` and `move`: `files_deleted`, `dirs_deleted`, `deleted_items` (each with `path` and `kind`), `deleted_items_truncated`, `deletes_already_gone`, `symlinks_skipped` and `dry_run`.
  - `bisync`: `dry_run`, `actions` (each with `action`, `path`, and `kind` or `detail` where they apply) and `actions_truncated`.
  - `delete` and `purge`: `deleted_items`, `deleted_items_truncated` and `dry_run`.
- `--json-progress` emits one `{"event":"delete",…}` line per deletion (real or, in a dry run, planned) and a `{"event":"notice","kind":"high_delete",…}` line before the first one.
- A CI test now holds a warm local `sync` of 100,000 files to 64 MiB peak RSS (`acceptance_warm_local_sync_100k_files_stays_under_64mib_rss`), alongside the existing memory tests.
- Releases (from the next tag) carry build-provenance attestations for every archive, `SHA256SUMS.txt` and the rendered Homebrew and Scoop manifests (`rship.rb`, `rship.json`).
- Rust SDK: `TransferBuilder::prepare` and `BisyncBuilder::prepare` resolve the targets and take the destination or pair lock without starting the run; the returned `PreparedTransfer` / `PreparedBisync` starts it with `run()`.
- Rust SDK: `TransferBuilder::buffer_pool`, `job_specs`, `source_entry`, `job_options_json`, `resume_cursor` and `destination_lock` (the CLI's advisory destination lock, off by default), and `RshipClient::transfer` / `transfer_file` for a mode chosen at run time.
- Rust SDK: `BisyncBuilder::buffer_pool`, `job_specs`, `pair_lock` (on by default) and `max_delete_limits`, which can also remove the default 50% delete cap.
- Rust SDK: `TransferBuilder` / `BisyncBuilder` `profile`, `use_config_defaults` and `copy_links`, and `TransferBuilder::max_delete_limits`; `rship::config::parse_byte_size`, `parse_max_delete`, `parse_delete_mode`, `parse_baseline_mode` and `parse_conflict_strategy`, the parsers the CLI uses for these settings.

### Changed

- **One-way `sync`, `copy` and `move`:**
  - Listing a path that does not exist is an error on every backend: a typo in a source path (`rship sync nas:photso backup`), a missing bucket or container, or a missing SFTP or WebDAV directory fails the run before anything is changed. A missing destination is still created.
  - A listing that could not reach or represent everything reports itself incomplete, and the run then deletes nothing. This now covers WebDAV entries outside the base path or with refused properties, SFTP and WebDAV directories that vanish during the walk, a Google Drive folder below a shortcut that answers 403 or 404, a failed S3 sub-prefix listing, and a non-listing body returned with HTTP 200 by S3, Azure Blob or GCS.
  - Directory deletes are never recursive on any backend. A destination directory that still holds something (an excluded subtree, a file the listing hides such as native Google Docs, a file whose delete failed) is kept, without failing the run. `--delete-empty-src-dirs` follows the same rule.
  - `--min-size`, `--max-size`, `--min-age` and `--max-age` no longer make the destination copy of a filtered-out source file deletable: a file that exists on the source but fails a size or age rule is left alone on both sides.
  - Names that differ only in Unicode normalization (NFC/NFD twins) block both sides on every planning path.
  - `--force-type-replace` checks the source again and removes the replaced directory's contents explicitly before replacing it. The replacement owns the whole subtree: the delete phase leaves it alone, each removed entry is reported once, and the run completes in every `--delete-mode`. With `--backup-dir`, the directory's files are archived first; if one cannot be archived, that transfer fails and the directory is kept.
  - A planned deletion whose target is already gone (someone else removed it after the listing) is not an error and is not counted as deleted by the run; the summary shows `N already gone` and `--json` counts it in `deletes_already_gone`. rship can tell with `--backup-dir` or on a destination that reports it (local, and `crypt` over local); elsewhere, without `--backup-dir`, such a file is still counted as deleted.
  - The summary counts files and directories deleted apart (`2 files deleted · 1 dir deleted`) and symlinks that were not followed apart from unchanged files (`1 symlink not followed`), with a hint to pass `-L`/`--copy-links`.
  - The high-delete warning (`sync will delete 4 of 4 observed destination files (100.0% > 50%)`) is printed before the first delete instead of after the run, and also in dry runs (`would delete`). The policy is unchanged: `sync` still goes ahead unless `--max-delete` stops it.
  - `move` to a local destination with `--fsync batch`: a file left over from an interrupted run is trusted only if a content hash both sides compute matches; otherwise it is sent again.
  - A dry run reports each file it would transfer with the status `planned` instead of `transferred`, in `--json` (`files[].status`) and in progress events (`FileTransferStatus::Planned` for SDK users).
- **`bisync`:**
  - If either side cannot be listed completely, including a missing root, bisync stops before changing anything on either side and does not create the missing directory, also on a first run. The error names the side.
  - An interrupted `--resync` (explicit or implicit) is redone on the next run. An explicit `--resync` no longer discards all baselines of the pair first.
  - A path that matches a size or age filter on only one side is left alone on both sides.
  - Creating a file on a side that cannot do conditional writes first checks the target again; if something appeared there since the listing, that file fails with a precondition error and is resolved as a conflict on the next run.
  - A directory is deleted only when its baseline is a directory, and never recursively.
  - Every copied file is made durable before its baseline is recorded, in every `--fsync` mode.
  - Deletes are no longer refused as "modified concurrently" on S3-compatible providers whose listings report sub-second timestamps.
- **State and maintenance:** each running job holds a liveness lock. `rship gc`, including `--all`, skips jobs another process is running and lists them. Automatic maintenance removes a paused or interrupted job's resumable upload session only once it is abandoned (30 days), and prunes failed, paused and interrupted job records after 90 days. `rship gc --dry-run` no longer creates or changes any file.
- **`rship status`** only reads the journal. It no longer creates the state directory, migrates the schema or checkpoints the journal; with no state directory it lists no jobs.
- **Transport:** `--control-timeout` and `--stall-timeout` now also raise the slow-operation and finalize timeouts, which are never shorter than them.
- **Google Drive:** a root inside a shared drive uses that drive's change log, whether or not `shared_drive_id` is set. A root no change log covers (a folder shared with you from someone else's drive, or a folder outside the configured shared drive) never uses the cached inventory, and an inventory an earlier version built for it is cleared with a warning. Name lookups are case-sensitive.
- **WebDAV:** listings are streamed, so a large directory is no longer limited by the 16 MiB response cap. On Nextcloud the chunk size grows so an upload fits in 10,000 chunks; files over about 976 GiB are refused before the upload starts.
- **SFTP:** staging and backup files are named `.rship.part.<op_id>` and `.rship.bak.<op_id>`. Directories are read incrementally, and `io_timeout` applies to each request instead of the whole directory.
- **Local:** `--fsync batch` flushes every filesystem the run wrote to under the destination, and deletes and renames are made durable too.
- **S3, GCS and Azure Blob:** keys that cannot be represented as paths are skipped with one warning and a count per listing, instead of silently.
- **Rust SDK:** `TransferBuilder` and `BisyncBuilder` apply every `[defaults]` setting they have an option for, with the profile chosen by `profile(name)` over it, to the options the caller leaves unset, as the `DefaultsConfig` docs said they did; before, they read only `transfers`, `part_concurrency`, a few switches and `include` / `exclude`. The client-wide settings (`max_buffer_mem`, `proxy`, `ca_cert`, the timeouts, `max_control_response`, `tpslimit`, `low_level_retries`) are now documented as CLI-only.
- `rship purge` deletes the directories of one depth eight at a time (deepest first), not one after another. Each directory delete still fails if anything remains inside. On Google Drive this shortens a purge of a deep tree several times over.
- Benchmarks: re-measured with rship 0.1.2 against rclone v1.76.1, on live Google Drive (same OAuth client and account) and on local Linux. These figures replace the rship 0.1.0 comparisons on the benchmark page, in the README and in the guides.

### Fixed

- `--max-buffer-mem` now bounds cached and in-use buffers together; before, the total could reach about twice the setting.
- A warm `sync` of a large tree no longer goes over 64 MiB: the in-memory destination snapshot is capped at 28,672 entries and moved to disk in batches. On 100,000 local files, peak RSS fell from 76–80 MiB to 48–54 MiB.
- A low `--bwlimit` with many streams no longer makes healthy uploads fail as "stalled".
- S3 on AWS: multipart uploads were re-uploaded on every sync because the recorded time never matched the listing. rship now asks for the stored time (one extra HEAD after a multipart upload or a slow PUT).
- S3 buckets with default SSE-KMS encryption: listed ETags are no longer treated as MD5 checksums (one `GetBucketEncryption` per run; the `s3:GetEncryptionConfiguration` permission is optional).
- Scaleway uploads are planned within its 1,000-part limit.
- S3, GCS and Azure Blob ranged reads check `Content-Range`; a GCS upload whose session is gone only adopts an object carrying this operation's id and size.
- AWS credentials from the metadata service stay in use during brief outages of that service, and metadata requests no longer go through `--proxy`.
- Google Drive: a folder moved out of a parent that was trashed in the same change batch keeps its contents in the cache (before, `sync` could delete the destination copies of its files). Shared-drive change entries no longer stop every catch-up. A local `Docs/` no longer matches a remote `docs/`.
- Folder deletes on Google Drive, OneDrive and Dropbox check for children first, including ones their listings hide (native Google Docs, OneNote notebooks, Dropbox Paper files).
- SFTP: files with names longer than about 205 bytes can be uploaded again. An overwrite interrupted on a server without `posix-rename@openssh.com` is recovered, and a leftover backup is reported instead of ignored. New host keys are appended to `known_hosts` in place under a lock, so concurrent writers no longer lose lines.
- OAuth: an empty refresh token in a response no longer replaces a valid one; the token directory is synced after a token is saved; leftover temporary token files are removed.
- `bisync --dry-run` counts the copies a conflict resolution would make (`a→b` / `b→a` in the summary, `copied_a_to_b` / `copied_b_to_a` in `--json`), as the real run does; before, they were reported as 0.
- Local backend: a written file whose modification time cannot be set now produces a warning; uploads under a directory whose name is not valid UTF-8 resume correctly.
- Local backend on Unix and SFTP: a `\` in a file name is part of the name, no longer a path separator. `back\slash.txt` used to be copied as `back/slash.txt`, and next to a real `back/slash.txt` it was reported as a `UnicodeNfcCollision` conflict. As on Google Drive, such a name appears in paths with `＼` for `\` (and `‛＼` for a literal `＼`), which is also the spelling `--include`, `--exclude` and other path filters match.
- A destination listing that fails part-way (other than a destination folder that does not exist yet) now fails the run without transferring files whose destination state it never saw. Before, `copy`, `move` and `sync` treated the files the listing missed as absent and transferred them all again, overwriting what was there (deletes were already skipped).
- `sync --delete-during` no longer deletes anything once every transfer worker has stopped; the run ends with the worker error, as with `--delete-after`. Before, the deletes still ran, and folders holding files not yet handed to the workers were not protected.
- Downloads into a local folder no longer grow in memory with `--part-concurrency`: each file writer reuses four 256 KiB buffers, so its writer thread no longer frees, and then keeps, memory the network side allocated. A 2.5 GiB download at 8 parts peaked at about 150 MiB before.
- Reading a large file out of a vault into a local folder stays under 64 MiB on a busy or small machine (it reached 120 MiB on one core), for the same reason.
- Windows: the `rship` executable is linked with an 8 MiB main-thread stack, as Linux and macOS provide. With Windows' default of 1 MiB, unoptimized builds overflowed the stack on every command.

### Security

- Redirects: `https` to `http` is refused; a redirect to another origin is followed without credential headers and without `Referer`; a request body is never sent again to another origin.
- Encrypted vaults: per-vault random salt and recorded Argon2id parameters (default 32 MiB, 3 passes, 1 lane). A retried chunk whose source changed fails instead of being encrypted again under the same nonce. Names longer than 127 bytes are refused up front on local, SFTP, WebDAV and OneDrive vaults instead of failing later. Fewer copies of key material are left in memory.
- `rship config show` and `config list` mask credentials embedded in URLs (`https://user:pass@host`).
- Plaintext spool files (`rcat` input, `--strict-source` snapshots) are created `0600`.
- More directories are created owner-only (`0700`) on Unix from the moment they are made: process slot locks (`locks/slots`), shared cooldowns, OAuth token directories, the S3 upload spool (`runs/s3-spool`) and source spool directories. An existing token directory is no longer re-chmod-ed.
- Without a configured scratch directory, `--strict-source` snapshots and spilled delete logs go to a new, uniquely named owner-only temporary directory per run, removed when the run ends, instead of fixed names under the shared temporary directory that another local user could create first.
- WebDAV prints a notice when Basic or Bearer credentials are sent over plain `http://` (loopback addresses excepted).
- Local backend: the check that stops writes from following a symlink out of the destination now re-validates cached directories by identity.
- Release pipeline: workflows run with least privilege and actions pinned to commit SHAs; Docker base images are pinned by digest; `install.sh` runs nothing if its download is cut off.

### Breaking changes for Rust SDK users

- `rship_transport::DEFAULT_DATA_TOTAL_TIMEOUT` is removed; `TransportConfig::data_total_timeout` defaults to `None`. `long_control_timeout` is never shorter than `control_timeout`, and `data_finalize_timeout` never shorter than `data_stall_timeout`.
- `OperationPrunePolicy::expiry_grace` is replaced by `abandoned_after` (default 30 days).
- `JobPrunePolicy` has a new public field `abandoned_after: Option<Duration>` (default 90 days); struct literals must set it or use `..Default::default()`.
- `MasterKey::from_passphrase` is deprecated: use `from_passphrase_argon2id` (with `generate_salt()` and `Argon2idParams`) for new vaults or `from_passphrase_legacy` for rship 0.1 vaults. It now rejects salts shorter than 8 bytes.
- A `CryptRemoteConfig` without a `kdf` record is a legacy vault. Code that creates a new vault should call `.with_kdf(CryptKdfConfig::generate()?)` and persist the resulting config.
- `DiffItem::Blocked` is a new variant of an exhaustive enum: `match` statements on `DiffItem` need an arm for it.
- New variants of `#[non_exhaustive]` enums, which compile unchanged but can now occur: `ErrorKind::DirectoryNotEmpty` (deleting a non-empty directory), `ChunkAlignment::MultipleOfMaxParts`, `Notice::LegacyCryptKdf`, `Notice::PlaintextCredentials`, `Notice::HighDeleteRatio` (sent before the first delete of a run that would delete more than half of the observed destination files) and `TransferEvent::ItemDeleted` (one per deleted or, in a dry run, planned delete).
- `Capabilities` has a new public field `io_profile: IoProfile` that says how the engine may treat a backend (`local_filesystem`, `local_seekable_reads`, `local_disk_backed`, `encrypts_content`). The engine now reads it instead of checking backend names. Struct literals of `Capabilities` must set it or use `..Default::default()`; a third-party backend that stores files on a local disk should set the matching flags.
- `RunReport::files_skipped` counts unchanged files only; the new `symlinks_skipped` counts symlinks that were not followed. `RunReport` also gains `files_deleted`, `dirs_deleted`, `deleted_items: Vec<DeletedEntry>` (capped at `MAX_REPORT_DELETED`) and `deleted_items_truncated`.
- `BisyncReport` gains `actions: Vec<BisyncActionRecord>` (each with a `BisyncActionKind`, at most 10,000), `actions_truncated` and `actions_total`; a dry run records the actions the real run would perform.
- Without an embedder-configured scratch directory, the engine puts `--strict-source` snapshots and spilled delete logs in a private, uniquely named temporary directory per run.
- `RshipClient` transfers and bisync runs put those files in the job's run directory instead, like the CLI: `<state_dir>/runs/run-<job>/` (or `<ephemeral_index_dir>/rship-runs/run-<job>/`), the directory their spilled sync index already uses. Ephemeral clients without an index directory still use a private temporary directory.
- `StorageBackend` contract for third-party backends: listing a missing root (or a missing bucket or container) must fail from the call with `ErrorKind::NotFound`; `delete` on a directory must fail with `ErrorKind::DirectoryNotEmpty` while anything is inside, including entries the listing hides; anything a listing cannot read or represent must be an `Err` item, never skipped. The conformance checks `assert_missing_root_is_not_found`, `assert_missing_bucket_is_not_found` and `assert_dir_delete_is_non_recursive` test this. See [`docs/ADDING_A_PROVIDER.md`](docs/ADDING_A_PROVIDER.md).
- New optional `StorageBackend::delete_batch_detailed`, returning a `DeleteBatchOutcome` with the failures and the paths that were already gone. The default calls `delete_batch` and reports nothing as gone; the local backend and crypt override it. `RunReport` gains `deletes_already_gone`.
- `ClientBuilder::ephemeral_index_dir(dir)` now spills into `dir/rship-runs/`, and maintenance only sweeps that subdirectory, never `dir` itself.
- `RshipClient::bisync` takes the same per-pair lock as the CLI and fails with `ErrorKind::LockBusy` while it is held. A bisync whose listing fails now returns `Err` instead of `Ok` with errors in the report.
- New: `RshipClient::acquire_job_lock`, `rship::JobLock`, `CryptKdfConfig::generate` / `generate_with`, `StateActor::prune_baselines`, `rship_state::JournalInspector`, `DeletedEntry`, `MAX_REPORT_DELETED`, `IoProfile`, `BisyncActionKind`, `BisyncActionRecord`, `DeleteBatchOutcome`, and `rship_core::private_fs` (`create_private_dir_all`, `create_private_dir`, `PrivateTempDir`, `PrivateTempScratch`) for creating owner-only directories.
- An embedded transfer or bisync may now behave differently when the client's config file has `[defaults]`: settings such as `max_delete`, `bwlimit`, `fsync`, `chunk_size`, `delete_mode`, `backup_dir`, `no_lock` (`no_lock = false` turns `destination_lock` on), the size and age filters and `conflict_strategy` now apply to every option the builder leaves unset, and an invalid value fails `prepare` / `run` with `ErrorKind::Config`. An option set on the builder, or on `ClientBuilder` for `copy_links` and `fsync_mode`, still wins; `use_config_defaults(false)` restores the old behaviour for the settings the builders used to ignore.

### Known limitations

- The cloud-provider fixes above are verified against mock servers only, not against the live services.
- Folder deletes on Google Drive, OneDrive, Dropbox and WebDAV check for children and then delete, because those APIs have no non-recursive delete. Something created in the folder between the two requests is deleted with it. On WebDAV servers whose collection ETags change when a member is added (for example Nextcloud and Apache `mod_dav_fs`) the delete is conditional, so such a change makes it fail and check again instead.
- Resuming an encrypted upload from another process relies on the source file's version stamp (inode, size, modification and change time) to detect changes. On filesystems with coarse timestamps a change within the same tick can go unnoticed.
- Ciphertext is not bound to its path: a storage provider can swap two files of the same vault without detection. See [what the storage provider can see and do](https://hua0512.github.io/rship/guide/encryption#what-the-storage-provider-can-see-and-do).
- Jobs started by rship 0.1.x hold no liveness lock (see Upgrade notes).
- Peak memory stays under 64 MiB in the workloads the memory tests cover, not in every workload. The warm-sync figure is a Linux measurement: on macOS (Apple silicon) the same 100,000-file warm `sync` measured 74–76 MiB in CI. The first `bisync` of a 100,000-file pair measured up to 66 MiB; `rship purge` holds its whole listing in memory; and the Google Drive change catch-up memory test, run by hand, depends on the machine: 57.75 MiB when first recorded on a smaller machine, 67–68 MiB with v0.1.1 and 64–66 MiB with this release on a 16-core machine (release build, `mimalloc`). Peak memory also depends on path length, `--max-buffer-mem`, the number of runtime threads and SQLite caches.
- Opening a passphrase vault derives its key with 32 MiB of memory by default (peak 46 MiB measured on a 200 MB vault copy). A vault created with `--kdf-memory 64M` or more takes rship's peak memory above 64 MiB.
- Copying many small files to a physical disk is limited by journal flushes: with the default `--fsync batch`, each copied file is recorded in the journal, and journal commits are fully synchronous. Concurrent transfers share commits, so a higher `--transfers` helps. A cold `copy` of 10,000 one-byte files, local to local on ext4 on an NVMe SSD, release build, took about 3.5 s and about 5,100 journal fsyncs at `--transfers 4`, about 1.1 s and about 1,300 fsyncs at `--transfers 16`, and about 0.5–0.6 s with `--fsync never` (the same as v0.1.1 in the same session). The benchmark figures were measured on an NVMe SSD (local) and with local files on a RAM-backed `tmpfs` (Google Drive), so neither predicts a cold small-file copy to a slower disk.
- The release workflow, attestation verification in the installers and the `install.ps1` changes have not run yet; the next tagged release is their first run.
- Windows and macOS builds of these changes were only cross-linted, and only for the crates without C dependencies; CI is their first full build and test on those platforms.
- A backslash in a file name is kept exactly only between Unix local directories, SFTP and Google Drive. On S3, GCS, Azure Blob and WebDAV such a name is stored with `＼` (U+FF3C) in place of the backslash and comes back as a backslash on a Unix local directory. An SFTP server running on Windows treats the backslash as a path separator.

## [0.1.1] - 2026-12-03

> This 0.1.1 release supersedes the artifacts first published under the `v0.1.1` tag on 2026-12-02, consolidating the provider-agnostic caching/coordination stack, review fixes, and hot-path performance optimizations into `v0.1.1`. Legacy v1 `inventory/*.db` shards are upgraded or pruned automatically.

### Added
- **Provider-Agnostic State Maintenance & Enhanced `rship gc` (`rship-state`, `rship-backends`, `rship`, `rship-cli`)**:
  - Upgraded `journal.db` to schema v2 (`idx_jobs_updated_created`, automatic migration from v0.1.0) with safe covering-index `jobs` pruning and provider-agnostic expired `operations` pruning.
  - Added cross-process throttled background state maintenance (`.maintenance.lock` via zero-sleep `ProcessLock::try_acquire_file_once` with injectable `VirtualClock` support and backward clock-jump self-healing) wired into both SDK (`RshipClient`) and CLI transfer/`bisync` runs.
  - Added provider-agnostic `inventory/*.db` inspection, `WAL_DMS_LOCK`-safe shard unlinking, immutable UTF-8 dry-run URI reads, and remote-removal/overwrite cleanup.
  - Extended `rship gc` with `--prune-inventory`, `--older-than`, `--vacuum`, `--dry-run`, and `--all`.
- **Layered Metadata Cache Modes & Google Drive Tuning (`rship-core`, `rship-backends`, `rship`, `rship-cli`)**:
  - Added `MetadataCacheMode` (`auto`, `sparse`, `full`, `off`) configurable per remote (`metadata_cache`), via global CLI flag `--metadata-cache`, environment variable `RSHIP_METADATA_CACHE`, and SDK `RuntimeOptions`, with full propagation through wrapper remotes (`crypt -> gdrive`).
  - Added Google Drive remote tuning keys: `max_inventory_nodes` (default `500_000`), `overflow_cooldown` (default `"7d"`), `sync_changes_mem_cap` (default `20_000`), and `l1_validation_ttl` (default `"60s"`).
  - Replaced the fixed-clear directory map with a true `O(1)` 16,384-entry `IndexedDirLru` backed by `by_parent` and `by_folder` adjacency indexes for `O(affected_subtree)` cascading invalidation, plus shared provider-agnostic `rship_core::state::L1ValidationTracker`, `rship_backends::common::BoundedIdSet`, and `rship_backends::common::delta` orchestration primitives.
- **Dedicated Inventory Actor, Schema v3 Leases & Decoupled `ScopeLocker` (`rship-core`, `rship-state`, `rship-backends`)**:
  - Isolated per-scope `inventory/*.db` operations onto a dedicated `rship-inventory-actor` OS thread so bootstraps and index-range chunked old-generation deletions (`5,000` rows/tx, interleaved with reads/writes via `PendingPrune`) never cause head-of-line blocking on `journal.db`, `baselines/*.db`, or concurrent inventory readers.
  - Upgraded inventory shards to schema v3 (`scope_meta` lease columns `lease_generation`, `lease_owner`, `lease_heartbeat_at`, plus `validated_at`, with chained `v1 -> v2 -> v3` migrations) implementing leased Shadow Generation MVCC + Token CAS without long-held file locks.
  - Added automatic detection and cleanup of legacy v1 inventory shards (`gdrive_nodes` / `change_tokens` without `scope_meta`) in throttled maintenance (`MaintenanceReport::pruned_legacy_inventories`) and `rship gc --prune-inventory` (`InventoryPruneReport::removed_legacy`), while protecting shards holding live bootstrap leases from empty-shard pruning.
  - Added `ScopeLocker` (`rship-core`) with `FileScopeLocker` (`rship-state`, byte-identical `<state_dir>/locks/<sha256(key)>.lock` layout, lazy directory creation) and `InProcessScopeLocker` (`rship-core`), routing all Google Drive `mkdir:<prefix>` and `"sync"` coalescing locks independently of `metadata_cache`.
- **Cross-Process 429 Cooldowns, `quota_group` & Opt-in Process Slots (`rship-transport`, `rship-backends`, `rship`)**:
  - Added `FileCooldownStore` (`<state_dir>/cooldowns/<hash>.json`, v2 hash `sha256("rship-cooldown-v2\0" + quota_group + "\0" + plane)[..24]`) wired across both Control Plane and Data Plane paths on all 7 HTTP backends (`gdrive`, `s3`, `gcs`, `azureblob`, `dropbox`, `onedrive`, `webdav`) with fire-and-forget `spawn_blocking` writes, per-scope write locking, clock-skew validation, a `1s` cross-process broadcast floor decoupled from local pause on headerless throttles, and separated local-vs-peer jitter/CUBIC semantics.
  - Added `quota_group` and opt-in `max_concurrent_processes` (`>= 1`; `<state_dir>/locks/slots/<sha256(quota_group)>.<i>.lock`; zero filesystem activity when unset) across all 7 HTTP remote configs and wrapper remotes (`crypt`), with ordered upfront reservation via `RshipClient::reserve_process_slots(remotes, cancel)`.
- **Advisory Wait Notice Hook & Structured JSONL Notices (`rship-core`, `rship-state`, `rship-transport`, `rship-cli`)**:
  - Added process-global `rship_core::notice::{Notice, set_notice_hook, emit_notice}` emitting `Notice::LockWait` once after `1.5s` of waiting on scope locks, OAuth2 refresh locks, or process slots, and `Notice::RefreshDrain` when exit waits more than `1s` for an in-flight OAuth token refresh.
  - Wired CLI notices to emit a single warning line on `stderr` (printed above the live display while `--tui` / `--progress` is active) or a synchronized `"event": "notice"` JSONL line on `stderr` under `--json-progress`.

### Changed
- **`use_changes_feed = true` now maps to `metadata_cache = "auto"`**: legacy `use_changes_feed = true` no longer triggers an unconditional upfront full-drive mirror on cold listings (`false` maps to `sparse`; set `metadata_cache = "full"` to force upfront mirror builds). Explicit `metadata_cache` overrides `use_changes_feed`, and `--no-changes-feed` always forces `sparse`.
- **`copy` and `move` no longer build the Google Drive full-drive mirror**: `ListOptions::prefer_full_sync` is now set only by `sync`, `bisync`, `check`, and `dedupe`, and cold `auto` bootstrap only runs at prefix depth `<= 1` (`AUTO_MIRROR_MAX_PREFIX_DEPTH`). Cold `ls`, `ls -R | head`, `tree`, `copy`, `move`, and deep-prefix `sync` stream live with zero change-feed RPCs.
- **Bounded `300s` cross-process lock timeouts**: Google Drive `mkdir:<prefix>` scope locks and OAuth2 `<token_file>.lock` waits now poll asynchronously with `5..=50ms` bounded jitter (immediately cancellable on Future drop) and time out after `300s` with `ErrorKind::LockBusy` (exit code `9`) instead of blocking indefinitely in the OS kernel.
- **Read-only commands now participate in cross-process cooldowns**: removed `read_only_state` from `TransportConfig` / `FileCooldownStore`; read-only commands (`ls`, `check`, `cat`) now read and write `<state_dir>/cooldowns/*.json` whenever `state_dir` already exists on disk (while performing zero writes when `state_dir` is absent).
- **Unified `130` / `143` signal cancellation exit codes**: a single process-lifetime CLI listener catches `SIGINT` (exit `130`) and Unix `SIGTERM` (exit `143`) with clean journal WAL flush, `StateActor` shutdown, shared `10s` OAuth refresh drain budget, `500ms` runtime shutdown timeout, `2s` unacknowledged-command grace exit, and immediate exit on a second signal.
- **TTL-based L0-first point-op L1 validation**: Google Drive point operations (`stat`, `mkdir`, `delete`, single-file ops) consult L0 first via lock-free `L1ValidationTracker` (zero SQLite IPCs, locks, or RPCs while inside `l1_validation_ttl`, default `60s`), write newly created folders through to L1, never wait on locks or trigger bootstraps, and back off on busy (`2s`) or failure/backlog > 10 pages (`30s`).
- **Tuned default `sync_changes_mem_cap` to `20_000`**: lowered from `50_000` after isolated-subprocess release RSS measurement showed `106.21 MiB` at `50_000` vs. `57.75 MiB <= 64 MiB` at `20_000`.
- **One CUBIC cut per contiguous cooldown period**: a shared deadline within `1s` of a process's own throttle or broadcast deadline is treated as the same storm (no second cut, no jitter); a peer deadline counts as a new wave only after a `2.5s` quiet gap.
- **`max_concurrent_processes` must agree within a `quota_group`**: remotes sharing a group with different (or set vs unset) values now fail with `ErrorKind::Config` naming both remotes.
- **Hot-path performance & modularization (`rship-transport`, `rship-state`, `rship-backends`, `rship-core`, `rship`, `rship-cli`)**:
  - Decoupled local worker pause from the `1s` cross-process broadcast floor on headerless `429`/`503` responses (eliminating whole-plane 1s local stalls), added a single-lock/single-clock `acquire_send_permit` fast path, and credited non-idempotent `503` reconcile wait duration against retry delay to avoid double-sleeping `Retry-After`.
  - Replaced full-scan inactive-generation deletes with index-range chunked deletes interleaved in `rship-inventory-actor` (deferring SQLite `VACUUM` to periodic maintenance and explicit `clear_inventory`/`rship gc --vacuum`), rewrote pinned-generation lookups as single-statement `LEFT JOIN`s with static SQL, merged `overflowed_at` into `ValidationState`, and eliminated extra blocking hops and busy-retry sleeps in `ProcessLock` and maintenance locking.
  - Short-circuited regular-file shortcut probes via bounded `BoundedIdSet`, warmed L0 during cached Drive streaming, acquired in-process `mkdir` locks before cross-process file locks, deduplicated and filtered export-only Workspace docs before `sync_changes_mem_cap`, and added in-process stale-token negative caching + page caps on `!allow_rebuild` listings.
  - Pinned `CancelFlag::cancelled()` outside tight async `select!` loops, enforced exhaustive `RemoteConfig::retains_buffer_pool()` so non-pool-retaining backends share `RshipClient`'s strong `backend_cache` across `pool_override` (with `Weak` per-pool caching for `crypt`), buffered CLI `cat` stdout via a 256 KiB `BufWriter`, and split `gdrive/backend/inventory` and `rship/src/client` into focused submodules.
- **Documentation & Website**:
  - Rewrote Chinese documentation and localized interactive widgets; widened layout and normalized typography scale on large screens.
- **Dependencies & CI**:
  - Updated Rust workspace dependencies (`http` 1.6, `jiff` 1.1, `windows-sys` 0.101), website dependencies, and GitHub Actions workflows.

### Fixed
- **Google Drive Stale Directory Cache Self-Healing & Multi-Process Coordination (`rship-core`, `rship-state`, `rship-backends`)**:
  - Automatically healed stale cached or trashed Google Drive directory IDs on `mkdir`, path resolution, single-shot/resumable uploads, and server-side copies by advancing the `changes.list` inventory (or falling back to targeted `files.get` validation) instead of leaving `delta_nodes` poisoned with deleted folder IDs or blindly evicting live directories.
  - Replaced long-held `"sync"` file locks during `bootstrap_inventory` with SQLite leases (`120s` TTL, `30s` heartbeat, liveness verified on heartbeat, chunk write, and commit) so concurrent processes immediately stream live instead of waiting or timing out.
  - Routed all Google Drive scope locks through `ScopeLocker` so persistent `sparse`/`off` remotes still exclude concurrent folder creation across processes without opening SQLite.
  - Pinned `active_generation` across prefix walks, child listings, and shortcut lookups in `stream_cached_entries`, failing closed with `Err(ErrorKind::StateStore)` instead of returning an empty/torn stream if the active generation swaps or clears mid-listing.
- **OAuth2 Rotating Refresh Token Safety & Scoped Cooldowns (`rship-transport`)**:
  - Executed HTTP token refresh + atomic `0600` persistence in a shielded background task holding `<token_file>.lock` until persisted, sharing one `10s` drain budget on CLI exit and `RshipClient::shutdown()`, preventing `invalid_grant` races under cancellation.
  - Derived OAuth2 token-endpoint cooldown quota groups from `(token_url, principal)` so one provider's `429` does not stall refreshes for unrelated providers/accounts.
- **Process Slots, Cooldown Pacing & CLI Ergonomics (`rship-transport`, `rship`, `rship-cli`)**:
  - Fixed cross-process deadlocks when opposite-direction commands share `max_concurrent_processes` remotes (ordered reservation + `300s` out-of-order timeout), made SDK slot waits cancellable via `CancelFlag` and `shutdown()`, and preserved `quota_group`/`max_concurrent_processes` when re-running S3, WebDAV, or Azure Blob auth wizards.
  - Eliminated duplicate CUBIC cuts on own throttles, prevented queued paced permits from firing inside newly opened cooldown windows, capped accumulated post-window burst tokens to one, retried skipped/failed cooldown broadcasts, flushed pending writes on `shutdown()`, and recorded `503` cooldowns before reconcile probes.
  - Fixed `rship ls -R | head` panicking with exit `101` on broken pipe (now exits cleanly with `0`), fixed lost signals across startup/stalled-stdout/wizard flows, synchronized `--json-progress` lines to single `write(2)` calls, and stopped `RshipClient::{stat, delete}` from falling back on `Cancelled`/`LockBusy`/`Config`.
- **Resumable Session Expiration & Abort Propagation (`rship-backends`)**:
  - Stamped 7-day resumable session `expires_at` via injectable `Clock` in the GCS and Dropbox backends.
  - Propagated real `abort_upload` errors across SFTP, WebDAV, and Local backends instead of swallowing failures.
- **Security**:
  - Bumped `curve25519-dalek` to `5.1.0` to resolve `RUSTSEC-2026-0620`.

### Breaking
- **`DeltaInventoryStore` & `GdriveBackend` Rust API**:
  - Updated `DeltaInventoryStore` for schema v3 leases and generation-pinned reads (`begin_bootstrap` takes `(scope, now_unix_secs, owner)` and returns `BootstrapBegin`; added `heartbeat_bootstrap`; `write_bootstrap_chunk` takes `now_unix_secs` and returns `BootstrapChunkResult`; `commit_bootstrap` takes `now_unix_secs`; added `get_validation_state` including `overflowed_at`, `get_active_generation`, and `*_at_generation` lookups).
  - `GdriveBackend::new` now takes `scope_locker: Option<Arc<dyn ScopeLocker>>` and `clock: Option<Arc<dyn Clock>>`.
  - Removed `TransportConfig::read_only_state` and `FileCooldownStore::with_read_only_state`.
  - Synchronous `RshipClient::resolve` / `resolve_file` return `Err(ErrorKind::LockBusy)` immediately when all `max_concurrent_processes` slots for a remote's `quota_group` are busy (use `resolve_async` to wait cancellably).
  - `SharedCooldownStore::record_backoff_until_ms` now returns `bool` (`false` when a deadline that should have been persisted was not), and `rship_transport::acquire_process_slot` takes an optional bounded `timeout`.
- **Behavioural changes for existing configs & scripts**:
  - `use_changes_feed = true` now maps to `metadata_cache = "auto"` rather than unconditionally bootstrapping on cold listings; `copy` and `move` no longer trigger upfront mirror builds in `auto` mode. Set `metadata_cache = "full"` to force upfront builds.
  - Lock waits on Google Drive `mkdir` and OAuth2 token refresh now fail with exit code `9` (`LockBusy`) after `300s` instead of blocking indefinitely.
  - Read-only commands now update `<state_dir>/cooldowns/*.json` on throttles when `state_dir` exists.
  - Legacy v1 `inventory/*.db` shards (`gdrive_nodes` / `change_tokens`) are superseded by v3 `delta_nodes` shards and pruned automatically by maintenance / `rship gc --prune-inventory`.
  - Remotes that share a `quota_group` but set different `max_concurrent_processes` values now fail with a configuration error.

## [0.1.0] - 2026-11-27

> This 0.1.0 build supersedes the artifacts first published under the `v0.1.0` tag on 2026-11-26, which were built from a commit that had not passed CI. Persisted state from that build (`journal.db`, baselines) is upgraded automatically.

### Added
- **Ergonomic Rust SDK Facade (`rship`) & Hardened Public API Contracts**:
  - Top-level `rship` SDK crate (`#![warn(missing_docs)]`, lean `default = ["local"]` feature graph, zero `anyhow` in library API) providing `RshipClient`, `ClientBuilder`, `TransferBuilder`, `BisyncBuilder`, `TransferTarget` (strings, `Path`, `TargetPath`, or pre-resolved `FailoverPool` backends), cached remote backend reuse, pure in-memory ephemeral `rclone.conf` loading (zero disk writes), active-job-tracked graceful `shutdown()`, and shared `config`/`secrets`/`factory` layers consumed directly by `rship-cli`.
  - SemVer-hardened `#[non_exhaustive]` contracts, standard trait impls (`FromStr`, `TryFrom`, `AsRef`, `Display`, `Serialize`/`Deserialize`), semantic `Error` predicates, typed `FileTransferResult.error_kind` & `RunReport.error_details`, panic-isolated sequenced push `TransferEvent`/`EventSink` + bounded `ChannelEventSink` across transfers and `bisync`, SQLite-free `MemoryJournalStore` & `MemorySyncIndex` with source/destination case-insensitive collision detection, and instant cancellation during retry backoff.
- **Low-Memory Streaming Core Engine (`rship-core`, `rship-state`)**:
  - 4 KiB-unit byte-semaphore `BufferPool` with zero-copy `Bytes::from_owner(PooledSlice)`, zero-extra-copy `SeekableSource::read_into_slice`, and anti-deadlock guarantees (`<= 64 MiB` RSS under 16 concurrent transfers and 1,000,000-row sync diffs at 30.14 MiB RSS).
  - Fail-fast `JoinSet` parallel multipart transfers, concurrent `src`/`dst` observation, depth-grouped concurrent `mkdir`, SQLite WAL group-commit `StateActor` (`synchronous = FULL` on `journal.db`) (prepared statement cache, batch-coalesced `UPDATE jobs`, `ActiveOpIndex`, `wal_autocheckpoint = 2048`, flush WAL checkpoint, v2 `jobs.options_json` migration), single-write SSC journal transitions, dual-side `sync_baseline`, ephemeral `PRAGMA mmap_size = 0` `SqliteSyncIndex`, and cross-platform advisory `ProcessLock`.
  - Falcon dual-lane (`<= 1 MiB` vs `> 1 MiB`) adaptive concurrency (`--adaptive`), `--bwlimit`, `--strict-source` snapshot isolation, Three-Tree `bisync`, full filtering (`--include`/`--exclude`/`--exclude-from`/`--filter-from`/`--files-from` with `--no-traverse` direct-stat/`--min-size`/`--max-size`/`--min-age`/`--max-age`), `TransferPhase` lifecycle tracking, bounded per-file `RunReport::file_results` attribution, `TransferEngine::run_file_list`, and `FailoverPool` multi-account quota failover.
- **Split-Plane Transport (`rship-transport`)**:
  - HTTP/2 Control Plane + `.http1_only()` Data Plane, `rustls-tls-native-roots`, `--ca-cert`, `--proxy` (HTTP/HTTPS/SOCKS5) with automatic URL credential redaction, configurable connect/stall/control timeouts, byte-progress stall watchdog, multi-process atomic `FileTokenStore` + shared OAuth2 PKCE/refresh engine, and per-(remote, principal) proactive `--tpslimit` + CUBIC rate limiter + retry quota + write-QPS buckets.
- **10 Unified Feature-Gated Backends (`rship-backends`, `rship-crypto` — All Crash-Resumable & Conformance-Verified)**:
  - `rship-backends::local`: OS-native local fast copy (`CopyFileExW` / `copy_file_range` / `fclonefileat`, single-syscall `read_exact` + Windows in-handle `SetFileInformationByHandle(FileRenameInfo)` atomic staging, `verified_dirs` symlink-escape cache, TOCTOU freshness checks), `UploadTopology::ParallelParts` multi-stream cloud downloads & 4-part parallel OAE2 writes (`32 MiB` parts with CRC32C power-loss verification manifest + single durable `sync_all()` on `finish_upload`), OSDI-2014 crash-atomic staging & rename, bijective Windows escaping, symlink-escape protection, native disk quota `about`.
  - `rship-backends::gdrive`: OAuth2 PKCE loopback, Service Account JWT + Shared Drives + DwD, `multipart/related`, `128 MiB` `308` resumable uploads, `PATCH` overwrite without duplicates, 8-way concurrent BFS + `dir_id_cache` + `changes.list` ID-graph incremental sync, `files.copy` server-side copy, `about` quota, and in-place rename for `dedupe`.
  - `rship-backends::s3`: 12 provider presets (**AWS S3**, **Cloudflare R2**, **MinIO**, **Alibaba OSS**, **Backblaze B2**, **Wasabi**, **DigitalOcean Spaces**, **Tencent COS**, **Tigris**, **Scaleway**, **Hetzner**, and generic S3); SigV4 with single-pass SHA-256 + table-based CRC64NVME/CRC32C (`4 MiB` fast path + async disk spool), paginated `ListParts` resume, `200 OK` XML `<Error>` detection, `CopyObject`/`UploadPartCopy`, 1,000-key `DeleteObjects`, prefix-split listing, and live S3 E2E smoke suite.
  - `rship-backends::dropbox`: Dropbox API v2, OAuth2 PKCE, 4 MiB-aligned `upload_session` crash-resume (`incorrect_offset` recovery), native `dropbox_content_hash`, `files/copy_v2` server-side copy, `delete_batch`, `about` quota, `rclone.conf` import, and corner-case conformance suite.
  - `rship-backends::gcs`: Google Cloud Storage JSON API v1, Service Account RS256 JWT + OAuth2 PKCE + anonymous public buckets, 256 KiB-aligned resumable uploads (`308` recovery), `rewrite` server-side copy, MD5/CRC32C hashes, `rclone.conf` import, and conformance suite.
  - `rship-backends::azureblob`: Azure Blob Storage REST API, SharedKey HMAC-SHA256 + SAS + Azurite, parallel `Put Block` / `Get Block List` / `Put Block List` crash-resume, `x-ms-copy-source` server-side copy, Content-MD5, `rclone.conf` import, and conformance suite.
  - `rship-backends::webdav`: Nextcloud, OwnCloud, Alist, Synology NAS, InfiniCloud, generic WebDAV; Nextcloud Chunked Upload v2 crash-resume, `COPY` server-side copy, `PROPFIND` quota `about`.
  - `rship-backends::onedrive`: Microsoft OneDrive Personal/Business & SharePoint Graph API v1.0; OAuth2 PKCE, strict `320 KiB` resumable upload sessions (`nextExpectedRanges`), async `copy` monitor polling, `about` quota.
  - `rship-backends::sftp`: `russh` + `russh-sftp` transport, bounded lazy SSH/SFTP connection pool with automatic broken-session eviction, `.rship.part.*` offset crash-resume, `posix-rename@openssh.com`, `statvfs@openssh.com` quota `about`.
  - `rship-crypto`: `#![forbid(unsafe_code)]` hardware-accelerated (`aws-lc-rs` AVX2/NEON + `HChaCha20`) STREAM OAE2 seekable 64 KiB `XChaCha20-Poly1305` in-place AEAD overlay with Argon2id/HKDF/`zeroize` and SIV base32 filenames (up to 864 MiB/s local 4-part throughput).
- **Top-Tier Modular CLI & Security (`rship-cli`)**:
  - Semantic ANSI terminal UI (`ui.rs`) honoring `NO_COLOR`/`CLICOLOR_FORCE`/`IsTerminal`, styled clap help, quota progress bars, status badges, causal error chains with hints, and colorized multi-task live terminal TUI dashboard (`--tui`).
  - Trait-based `ProviderAdapter` registry (with self-contained per-provider auth & `PortableBundle` export/import) + OS Keyring (`keyring://rship/...`) integration + `0600` atomic config saves + redacted `config show`.
  - Full command suite: `ls`, `tree`, `size`, `about`, streaming `check` & `hashsum`, `copy`, `copyto`, `sync`, `move`, `moveto`, `bisync`, `dedupe`, `delete`, `purge`, `mkdir`, `cat`, `rcat`, `status`, `resume`, `gc`, `auth`, `config`, `completions`.

### Defaults & API Contracts
- **`StorageBackend` trait expansion (`rship-core`)**: Added default methods `prepare_operation_id`, `flush_durable_writes`, and `sync_durable_file` to support pre-generated remote operation IDs and batch/per-file durability hooks.
- **Local durability mode (`FsyncMode` & `--fsync`)**: Added `FsyncMode::{Always, Batch, Never}` (default: `Batch`) across `rship-core`, `rship` (`resolve_with_fsync` / `resolve_file_with_fsync`), `LocalBackend`, and CLI transfer/bisync commands (`--fsync=always|batch|never`). Normal local writes now batch-flush before baseline/job commits and deletion passes, while source deletions in `move` and `bisync` unconditionally flush the destination file and parent directory first.
- **`bisync` default delete safety cap**: `BisyncConfig::max_delete_percent` now defaults to `Some(50.0)` (`--max-delete 50%`). Explicit `max_delete` takes precedence when set; pass `None` to disable percentage gating.
- **S3 upload checksum default**: `S3Config::send_upload_checksum` now defaults to `true`, sending provider-supported `CRC64NVME` / `CRC32C` upload checksums and verifying streaming upload/download checksums without disk spooling.
- **S3 single-request `CopyObject` cutoff**: Lowered `DEFAULT_MAX_SINGLE_COPY_BYTES` to `512 MiB` (larger server-side copies automatically switch to multipart `UploadPartCopy`).
- **Missing local root error**: `LocalBackend::list_with_options` (and `list_stream`) now returns `ErrorKind::NotFound` when the local root directory does not exist instead of yielding an empty listing, preventing unmounted disks from triggering mass sync/bisync deletions.
- **Single retry layer contract**: Added `Error::retries_exhausted: bool` (plus `retries_exhausted()` / `with_retries_exhausted()`) on `rship_core::Error` so exhausted lower-layer backend retries are not retried again by outer engine loops.
- **Transport timeout & limiter isolation types (`rship-transport`)**: Added `LimiterPlane::{Control, Data}` on `LimiterScope` and extended `TransportConfig` with `long_control_timeout` (`300 s` default) and `data_finalize_timeout` (`300 s` default).

### Durability & Data-Loss Fixes
- **Stale reconciliation version check (D1)**: Verify `existing.src_version == current_src_ver` before accepting a stale `Completing` / `NeedsReconciliation` journal entry as completing the current transfer, ensuring post-crash source edits upload the new version instead of skipping or deleting the modified source in `move`.
- **Configurable local durability & mandatory move sync (D2)**: Implement `--fsync=always|batch|never` (`batch` default) with OS-specific batch flushing (`syncfs(2)` on Linux with per-file/dir fallback, `FlushFileBuffers` on Windows, per-file/dir `fsync` on macOS/other Unix) before baseline/job commits and deletions, plus unconditional `sync_durable_file` (`sync_all` + POSIX parent-dir fsync) before any source deletion in `move` or `bisync`.
- **Bisync empty-side & mass-delete protection (D3)**: Persist `bisync_state` early (right after Phase 1 observation / before Phase 2 transfers) and check existing pair baselines so interrupted first runs arm the empty-side guard; enforce default `--max-delete 50%` on `bisync` while emitting `RunReport::high_delete_warning` above 50% on `sync` without aborting; reject missing local roots with `ErrorKind::NotFound`.
- **Precondition & live-version verification (D4)**: Enforce `DstPrecondition` (`Absent` / `Existing { size, mtime_ns }`) immediately before atomic rename in `LocalBackend::{put_single_shot, server_side_copy, finish_upload}`; re-stat and verify observed `SourceVersion` before `bisync` Phase-3 deletes and Phase-2 overwrites on backends lacking native conditional writes.
- **Google Drive pre-generated IDs (D5)**: Pre-generate globally unique file/folder IDs via `files.generateIds` and persist `remote_op_id` via `prepare_operation_id` before single-shot uploads, `files.copy`, and folder creation (`mkdir`) so crash recovery reconciles deterministically without duplicates (mock-verified).
- **Atomic SQLite group-commit rollback (D6)**: Roll back the entire `journal.db` group-commit transaction and propagate the error to every touched batch write if `UPDATE jobs` counter preparation/execution or `COMMIT` fails.
- **Full journal durability & WAL truncation (D7)**: Switch `journal.db` to `PRAGMA synchronous = FULL` and run `PRAGMA wal_checkpoint(PASSIVE)` + `PRAGMA wal_checkpoint(TRUNCATE)` on both `Flush` and `Shutdown` (keeping ephemeral spilled `SqliteSyncIndex` at `synchronous = OFF`).
- **Cross-platform racily-clean guard (D8)**: Raise `LocalBackend::capabilities().mtime_granularity` to `10 ms` across platforms to guard against coarse kernel timestamp ticks.
- **Race-free `ProcessLock` sweeping & scope docs (D9, D10)**: Unlink stale `.lock` files only while holding the exclusive lock in `sweep_stale_locks`, verify live file identity (`dev`/`ino` on Unix; `creation_time` + probe-lock contention on Windows) in `ProcessLock::try_acquire_file`, and explicitly document overlapping-prefix lock scopes (e.g. `a` vs. `a/b`) as unsupported.
- **SQLite schema versioning & ordered migrations (D11)**: Track `PRAGMA user_version` across `journal.db`, baseline shards, and inventory shards with ordered `BEGIN IMMEDIATE` migrations, unversioned pre-release DBs treated as version 1, and explicit refusal to open newer schema versions.
- **Clean job finalization on early errors (D12)**: Mark jobs `Failed` and cleanly drain/join aborted workers when early producer, observation, or bisync errors occur instead of leaving stale `Running` records.
- **Safe SQLite shard deletion ordering (D13)**: Remove companion `-wal` and `-shm` files before the main `.db` file so orphaned WALs can never replay onto recreated shards.
- **Tight `BufferPool` crypto slab release (C2)**: Reset drained `Bytes` slices to `Bytes::new()` before awaiting or polling the next upstream chunk in `rship-crypto` (`CryptoRangeReader`, `open_full_decrypt_stream`, `StreamEncryptor`), preventing deadlocks under 1-slab and 2-slab `BufferPool` caps.

### Correctness & Transport Fixes
- **Exact wire-byte Data Plane (C1)**: Explicitly disable transparent HTTP response decompression (`.no_gzip().no_brotli().no_deflate().no_zstd()`) on the Data Plane client so `Content-Length`, `Content-Encoding`, range offsets, and checksums remain exact.
- **Zero-spool streaming checksums & post-commit check (C3)**: Add on-the-fly streaming upload and download checksum verification (`StreamingHashStream`, `VerifyingDownloadStream`) for **S3** (`CRC64NVME` / `CRC32C` / `MD5` / `SHA-256`), **GCS** (`CRC32C` / `MD5`), **Azure Blob** (`MD5`), **Dropbox** (`dropbox_content_hash`), **Google Drive** (`MD5`), and **OneDrive** (`SHA-256`, with a pure-Rust FIPS 180-4 fallback for isolated `--features onedrive`), plus engine-level post-commit `verify_committed_checksum` before retiring operations, writing baselines, or deleting moved sources.
- **Unified HTTP retry policy across all 7 cloud providers (C4–C6, C8)**: Introduce shared `rship_backends::common::http::execute_with_policy*` and migrate **S3** (live-S3 + mock-verified), **Google Drive**, **Azure Blob**, **GCS**, **Dropbox**, **OneDrive**, and **WebDAV** (all mock-verified):
  - Single retry layer via `Error::retries_exhausted`, full-jitter exponential backoff, `Retry-After` capped by `max_delay`, shared `RetryQuota` (`TokenBucketRetryQuota`), and `set_sensitive(true)` on bearer/auth headers (C8).
  - Fix HTTP 5xx classification on GCS and Azure Blob; reconcile non-idempotent mutations on ambiguous failures (`S3` `CopyObject` HTTP `412` / `CompleteMultipartUpload`, `GDrive` pre-generated IDs, `WebDAV` `MOVE`/`COPY`/`MKCOL`/`DELETE`).
  - Add post-body-EOF `data_finalize_timeout` (`300 s`) with `SizedEofStream` exact-length HTTP/1.1 `Content-Length` EOF signaling (including 0-byte uploads) and per-request `long_control_timeout` (`300 s`) for slow server-side operations (`S3` `CopyObject`/`CompleteMultipartUpload`, `GCS` `rewriteTo`, `Azure` `PutBlockList`/`CopyBlob`, `Dropbox` `copy_v2`/`upload_session/finish`, `GDrive` `files.copy`, `OneDrive` `items.copy`, `WebDAV` `COPY` / Nextcloud `.file` `MOVE`).
  - Isolate Control Plane and Data Plane limiters via `LimiterPlane` and coalesce concurrent throttles to at most one multiplicative CUBIC cut per `0.5 s` window.
- **Cross-process file-locked OAuth refresh (C7)**: Serialize token refreshes across processes via `FileTokenStore::lock_refresh` (offloaded off async threads) with TTL-clamped proactive refresh margins.

### Performance & Scalability
- **Windowed Falcon adaptive concurrency & unblocked dispatch (P1–P4)**: Move Falcon to windowed live-byte throughput control, prevent permanent errors from cutting concurrency, add non-blocking per-lane `FalconRouter` dispatch so a saturated large-file lane never head-of-line blocks an idle small-file lane, and bound multipart part concurrency without deadlocking at concurrency `1`.
- **Concurrent `move` skip verification (P5)**: Execute planned `move` skip durability syncs, source freshness checks, and source deletions concurrently.
- **Isolated `SqliteSyncIndex` writers & async spill I/O (P6, P12)**: Isolate `src` and `dst` spilled SQLite writers (`src_raw.db` / `dst_raw.db`) and keep blocking filesystem, lock, `LazyRunDir`, `DeleteSpillLog`, and `SpoolSeekableSource` cleanup I/O off async executor threads.
- **Accurate memory documentation & RSS gates (P7, P11)**: Document exact `BufferPool`-bounded vs. off-pool allocations and intentionally in-memory structures (`MemorySyncIndex`, conflict sets, `--files-from` manifests) in [`ARCHITECTURE.md`](ARCHITECTURE.md), backed by isolated-subprocess Peak RSS gates.
- **Pipelined unordered transfers (P8)**: Stream source entries directly into transfer workers against a bounded destination snapshot (`<= 65,536` entries, transparently spilling to `SqliteSyncIndex` on larger trees) for non-ordered case-sensitive backends without duplicate names.
- **Fast cancellation (P9)**: Abort in-flight single-shot and chunk uploads promptly on `CancelFlag` while preserving resumable journal state.
- **Incremental Google Drive traversal (P10)**: Stream `files.list` pages incrementally with bounded traversal state (`AncestorNode` + FIFO-bounded `BoundedDirTracker` + DFS stack soft cap) and up to 8-way parallel shortcut resolution (mock-verified).
- **Pre-`main` `mimalloc` v3 low-RSS tuning (P13)**: Apply `mimalloc` v3 low-RSS defaults (`arena_eager_commit=0`, `purge_decommits=1`, `purge_delay=10ms`, `arena_purge_mult=2`, `page_reclaim_on_free=1`, `allow_thp=0`) in OS pre-`main` constructors (`.init_array.00101`, `__DATA,__mod_init_func`, `.CRT$XCU`) via `mi_option_set_default` before `std::rt::lang_start` while preserving `MIMALLOC_*` env overrides.

### Testing, Security & Tooling
- **CI, Release Gate & Nightly Verification**: Gate `release.yml` on the full `ci.yml` workflow (`workflow_call`), enable `--no-fail-fast` and `cargo-nextest` CI retries with JUnit output, add `cargo-deny` audit + `cargo-hack` depth-2 feature powerset check, add `cfg(windows)` verbatim path tests, and add `nightly.yml` (`cargo-llvm-cov` coverage, 1M-row RSS + `scale_bench` JSON metrics, 64-seed DST stress sweep, and Miri on scalar CRC & `BufferPool`).
- **Shared Mock `FaultInjector`, Failpoint Crash Sweep & Real Seeded Multi-Thread DST (B.2, B.3, B.6, B.9, B.10)**: Add a shared HTTP mock `FaultInjector` (`FaultInjector::seeded`, `CommitThenError`, `CommitThenReset`, `SlowFinalize`, `Ok200XmlError`, `MidBodyReset`) across all 7 HTTP cloud conformance suites; add `FailingJournalStore` + `FailpointCoordinator` and a crash-at-every-step `k` sweep verifying bit-exact recovery with `<= 1` chunk re-sent across parallel multipart, sequential resumable, and single-shot transfers (which also caught and fixed live-session preservation on `NotCommitted` and stale-op retirement on converged skips/bisync); route all engine/heartbeat/bandwidth sleeps through `Clock::sleep` and add seeded `FaultSchedule::random` multi-seed + multi-thread runtime DST sweeps (`RSHIP_DST_SEEDS` / `RSHIP_DST_SEED`); de-flake CLI kill-and-resume polling and GDrive mtime tests.
- **GiB Peak-RSS Gate, SIMD CRC & Property Tests (B.4, B.7, B.8)**: Add isolated-subprocess GiB streaming Peak-RSS gate (`acceptance_gib_streaming_transfer_isolated_subprocess_peak_rss`: 1 GiB across `16 × 64 MiB` concurrent files, `<= 64 MiB` ceiling, ~30 MiB observed); add bit-by-bit reference, length `0..=512`, alignment `0..=63`, and streaming-split tests for SIMD CRC32C/CRC64-NVME; add `proptest` suites for `rship-core` (`RelPath`/NFC, `chunking`, `diff`/`SafeWatermarkTracker`, `FilterSet`) and deterministic seeded property tests for `rship-crypto` (size bijection, OAE2 streaming/range tamper rejection, SIV filenames, plus strict header reserved-flag and canonical base32 trailing-padding validation).
- **Developer Tooling & Fuzzing**: Add [`justfile`](justfile), [`rust-toolchain.toml`](rust-toolchain.toml) (MSRV `1.100.0`), [`.config/nextest.toml`](.config/nextest.toml), [`deny.toml`](deny.toml), [`.github/dependabot.yml`](.github/dependabot.yml), [`CONTRIBUTING.md`](CONTRIBUTING.md), and standalone [`fuzz/`](fuzz/) workspace with 5 `cargo-fuzz` targets (`s3_xml`, `azure_xml`, `webdav_xml`, `rclone_ini`, `crypt_decrypt`).

### Verification-Pass Hardening
- **Integrity errors are never reconciled into success**: new `ErrorKind::Integrity` / `RetryClass::Integrity` for every checksum mismatch. Mismatches are never retried in place, never count as throttle signals, and never pass through reconcile; the transfer is retried from scratch (at most twice), a corrupt object we created is deleted, and one that cannot be removed gets a persisted `integrity_failed` journal marker that forces re-transfer and blocks skips, baselines, bisync convergence, and `move` source deletes until a verified transfer clears it (`rship jobs cleanup` never removes markers).
- **Chunked and ranged reads verified end to end**: sequential sessions keep a running SHA-256/CRC-32C and hold back the final bytes until it matches the source's full-object checksum; parallel multipart combines per-part CRC-32C (new public `rship_core::crc32c` with `crc32c_combine`). GCS resumable uploads stream CRC32C and send `x-goog-hash` on the final request; OneDrive verifies with streaming QuickXorHash; Nextcloud/ownCloud WebDAV use `X-Hash` / `OC-Checksum`. See the per-provider matrix in `ARCHITECTURE.md`; SFTP and generic WebDAV remain length-checked only.
- **`--fsync=batch` durability fence**: baseline rows, operation retirements, and terminal job states are committed only after a destination flush that covers their data (`DurabilityFence`, `StorageBackend::defers_durable_writes`), draining every 1,024 records or 2 s and on cancel/error paths. A failed flush fails the job and drops that batch's records. `move` now fsyncs the destination, commits the record durably (`JournalStore::commit_verified_transfer_durable`), then verifies and deletes the source. After a crash, leftover files are hash-verified or re-copied before they are trusted.
- **Local durability**: directory fsync errors and `syncfs` `EIO` propagate (only filesystems that cannot fsync directories are tolerated); failed batches keep their pending paths; newly created intermediate directories are fsynced on durable commits; Windows racily-clean window is `20 ms`; writes over NFD-named destinations reuse the on-disk spelling.
- **`crypt:` forwards every backend hook** (`sync_durable_file`, `flush_durable_writes`, `defers_durable_writes`, `prepare_operation_id`, `retry_quota`) so `move` to crypt-over-local is durable and GDrive pre-generated IDs work under crypt; crypt single-shot overwrites on local and reconcile of single-shot crypt ops are fixed.
- **Delete safety**: a panicking or dead transfer worker now fails the run and marks source observation incomplete on the indexed, pipelined, and streaming-merge paths, so `--delete-after` never deletes files the listing had not reached. `--files-from` with a missing source root is an error.
- **Non-idempotent provider commits reconciled, not blindly retried**: Azure `PutBlockList`/`CopyBlob` and GCS `rewriteTo` (op-id metadata + size), Dropbox `copy_v2`/`move_v2`/`upload_session/finish`, OneDrive `items.copy`/`createFolder`. WebDAV `COPY` reconcile now requires the destination to change from a pre-COPY snapshot. A `429` is resent without reconciling. Azure block-list uploads report the real whole-blob MD5 (previously the MD5 of the request XML).
- **Reconcile requires proof, never size alone**: OneDrive, Dropbox, WebDAV, SFTP, and local upload reconcile accept an object only when its size, the mtime we set, and a changed version identity (eTag, `rev`, ETag, `dev`+`ino`) prove it is the operation's result; otherwise the file is transferred again. A same-size older file left at the destination can no longer be accepted after an expired session or crash, which could have let `move` delete the only good source. GCS `308` responses without `Range` and OneDrive `202` responses without `nextExpectedRanges` now mean "nothing persisted" / "re-query", not "chunk stored".
- **S3 multipart checksum contract**: sessions record their part checksum algorithm; `finish_upload` fills missing COMPOSITE part checksums from `ListParts`; the S3 mock enforces AWS's Create/UploadPart/Complete checksum rules.
- **One retry budget**: engine and backend retries share one bucket per destination `(remote, principal)` (`StorageBackend::retry_quota()`), shared across whole `sync`/`bisync` runs, with a single `30 s` backoff and `Retry-After` cap (`DEFAULT_MAX_RETRY_DELAY`). `ReconcileAction::Retry` carries the original error so source chains survive.
- **Bounded response bodies**: data-plane response bodies are read with idle and total deadlines (`HttpTransport::read_data_body`), so a server that sends headers and then stalls can no longer hang a transfer.
- **OAuth**: a refreshed token is kept in memory even if persisting it fails, so rotated refresh tokens are not lost.
- **Memory**: pipelined listings bound non-ASCII/NFD names through the spilling sync index; planned `move` skips run on a bounded background executor instead of stalling listing.
- **Reproducible simulation**: seedable retry jitter (`EngineConfig::with_retry_jitter_seed`), retry and limiter sleeps routed through the injected clock, DST and the crash-at-every-step sweep extended to `move`, `sync` with baselines and deletes, multi-file runs, the pipelined and streaming-merge paths, and the SQLite `StateActor` journal. nextest no longer retries DST/chaos/crash-sweep tests.
- **Dependencies & CI**: replaced the unmaintained `chrono` with `jiff` (RUSTSEC-2026-0543) behind a golden-tested `rship_core::time` module (`AzureAuth::sign_headers` now takes `jiff::Timestamp`); CI and release build on stable while the MSRV job pins `1.100.0`; nightly fuzz smoke for all 5 fuzz targets; the first `--json-progress` tick is delayed one interval so it cannot race a fatal error.
- **API cleanups**: removed the inert `EngineConfig`/`BisyncConfig` `fsync_mode` (set `FsyncMode` on the local backend); `RunScratchDir::ensure_subdir` is async; new `DstPrecondition::may_exist`.
