# Storage compatibility with rclone v1.76.1

Reference revision `90b51bb9bccc1df9ab0edb9524b30345315ab00b`. This is a behavioral comparison of nine backends. Tests exercise rship against a local filesystem, an SSH/SFTP server and HTTP fixtures. The Go integration suites and live provider accounts are outside this run.

## Configuring a remote

Use `rship config import-rclone --dry-run` before importing. In native TOML and the SDK, sizes are bytes. In provider setup commands, replace underscores with hyphens, for example `--directory-markers true`, `--export-formats pdf,docx`, or `--copy-is-hardlink true`. The Rust remote config builders use `with_*` methods. The import reads `rclone.conf` values the way rclone does:

- Sizes follow rclone's `SizeSuffix`. A bare number is KiB, `B` is bytes, and `K` to `E` (also `Ki` or `KiB`) take decimals, so `8192`, `8M` and `0.0078125G` are the same size. `5MB` is an error in rclone too. `off` works where rclone allows it.
- Durations follow rclone's parser, for example `75ms`, `0.5s`, `1m30s`, `1d12h` or a bare number of seconds. Dates are not accepted. Dropbox's `batch_timeout` maps to native `batch_timeout_ms`.
- A value that can't be read never stops the import. It is reported with the remote and setting name, and that setting uses its default.
- A value rclone accepts but rship can't use, such as `list_chunk = 5000` or a 1 MiB Dropbox chunk, is changed to the nearest usable value with a warning.

A saved remote that holds an unusable value is corrected the same way, in memory, each time it is opened. `rship auth` refuses such values before saving anything.

| Backend | Configuration and implementation | Differences and operational checks |
| --- | --- | --- |
| Local | Use a path. Windows maps reserved names, controls, forbidden punctuation and terminal spaces and dots. POSIX backslashes use the path-segment codec. | A local path needs no INI credentials. rclone local filesystem tuning switches are outside the importer. Direct Windows paths use the same name decoding as directory walks, retain OS alias checks, and reject a leaf that cannot round-trip to its exact physical spelling. The explicit WindowsSafe escape mode remains available. |
| S3 | `provider`, region, endpoint, static/session credentials, env/profile, storage class, SSE AES256/KMS, `disable_checksum`, `force_path_style`, `list_version`, `list_url_encode`, `list_chunk`, `requester_pays`, `directory_markers`, `chunk_size`, `upload_cutoff`, `copy_cutoff` | Requester pays signs the billing header. `chunk_size` is a minimum: parts are at least 16 MiB, 64 MiB for files from 1 GiB and 128 MiB from 32 GiB. Page size is 1–1000. Changing the provider with `rship auth s3` resets addressing and listing settings to the new provider's defaults. Supply the actual endpoint for custom stores. Review warnings for ACL, SSE-C import, SigV2, historical versions and unsupported switches. |
| Google Cloud Storage | OAuth/service account, anonymous/env, endpoint, project, `user_project`, scope, storage class and `directory_markers` | Generation guards cover marker replacement. CR and LF use control pictures. Bucket creation, ACL management and object-version browsing are outside this mapping. |
| Azure Blob | Account/key, SAS, supported identity options, endpoint, container, tier, `chunk_size`, `copy_cutoff`, `copy_concurrency` | `chunk_size` is a minimum, with the same tiers as S3. Ranged same-account copies start at 8 MiB by default and need SAS credentials, because Put Block From URL has to read the source by its URL. With an account key, larger copies use Copy Blob. The source must have an ETag. Four requests run concurrently by default, capped at 32. When a SAS cannot read the source container, the copy is streamed instead. |
| Google Drive | OAuth/service account, impersonation, root, team drive, trash, shared and trashed views, upload limit, `chunk_size`, `upload_cutoff`, `export_formats` (legacy `formats`), `skip_gdocs` | Chunks are multiples of 256 KiB. Export formats rship lacks, such as `html` or `link.html`, are dropped on import with a warning. Changing the export view changes the SQLite scope. Native document import, arbitrary conversions and dynamic discovery of account-specific MIME types are outside the format table. |
| OneDrive | OAuth, scope, drive ID/type, region and `chunk_size` with 320 KiB alignment, up to 60 MiB | Microsoft Graph names encode Windows punctuation, controls, leading spaces and tilde, trailing dots and spaces. Copy monitor identity checks and opt-in acceptance of rewritten Office files remain in effect. |
| Dropbox | OAuth, namespace, impersonation, shared folders, `chunk_size`, `batch_mode`, `batch_size`, `batch_timeout` | Chunks are multiples of 4 MiB up to 148 MiB. Native default off, INI default sync. Zero selects 4 items and 500 ms for sync, 100 items and 10 s for async. Both wait for per-item confirmation before Journal completion. Maximum 1,000 items and 60 s collection time. No Paper conversion. |
| WebDAV | URL, user/password, bearer token, headers, vendor and `nextcloud_chunk_size` (zero disables chunked uploads) | Nextcloud/ownCloud v2, Alist/OpenList, Synology, InfiniCLOUD, generic and SharePoint NTLM name encoding. The latter does not implement NTLM authentication, and the import warns about it. Imported bearer commands stay inert. Refused or missing children prevent unsafe deletes. |
| SFTP | Host, port, user, password or key, known hosts, `disable_hashcheck`, `copy_is_hardlink` | Native hash exec defaults off. INI defaults to probing unless disabled, or unless `path_override` or a `shell_type` other than `unix` is set. Only fixed POSIX checksum commands run. Hard links require explicit opt-in and share data with the original. No user-supplied shell command runs. |

### S3 profiles

The importer resolves the original label before selecting a capability profile. `parity_s3_provider_listing_profiles` checks all 58 labels against a snapshot of `backend/s3/provider/*.yaml`. Explicit list settings take precedence. Dotted buckets and IP endpoints retain safe path addressing.

| List API | Path style | URL encoding | Provider labels |
| --- | --- | --- | --- |
| v1 | yes | off | ArvanCloud, Ceph, ChinaMobile, IBMCOS, Magalu, Other, SeaweedFS |
| v1 | no | off | HuaweiOBS, Netease |
| v1 | no | on | TencentCOS, US3 |
| v2 | yes | off | BizflyCloud, FileLu, IONOS, Liara, Qiniu, ZeroServices |
| v2 | no | off | DigitalOcean, Dreamhost, Selectel, Servercore |
| v2 | yes | on | Autonomys, Cloudflare, Exaba, Fastly, FlashBlade, HCP, IDrive, Infomaniak, Mega, Minio, Neon, Outscale, Rclone, Scality, SpectraLogic, Zadara |
| v2 | no | on | Alibaba, AWS, Cellar, Cubbit, GCS, Hetzner, ImpossibleCloud, Intercolo, Leviia, Linode, LyveCloud, OVHcloud, Petabox, Rabata, RackCorp, RelAix, Scaleway, Storj, Synology, Wasabi, Zata |

AWS, R2, MinIO, OSS, B2, Wasabi, DigitalOcean, COS, Tigris, Scaleway and Hetzner have named capability profiles. Other labels use the generic profile for multipart limits and checksum capabilities. The table describes listing and addressing only. Region-specific endpoints, compliance requirements and provider-specific checksum support require verification on the target store.

### Directory and filename migration

S3 and GCS constructors and imported remotes default to virtual directories. Previously serialized native configurations missing `directory_markers` keep marker handling enabled. Set it explicitly when hand-writing a configuration. With the option off, mkdir issues no marker write and directory cleanup leaves existing marker objects alone. With it on, mkdir and uploads also write markers for the ancestors, with a conditional request where the provider supports one. An upload does not fail when an ancestor marker cannot be written. A nonempty trailing-slash object retains file semantics. Cleanup verifies that a directory is empty and matches the inspected marker version.

Path translation happens before URL encoding. Replacement characters are quoted with U+201B where needed. For example, a GCS line feed becomes `␊` and a literal `␊` becomes `‛␊`. Drive supports literal slash, backslash, dot names and NUL through the segment codec. Azure, GCS, Dropbox, OneDrive and SharePoint use a leading U+2400 (␀) to distinguish legacy wire spellings from encoded keys when the two would collide. For example, an existing Azure object named `x.` lists as `␀x.` alongside the projected `x.` for `x．`. Literal prefix characters are doubled in ambiguous names. For example, Dropbox and OneDrive preserve distinct existing names containing one or two U+201B characters before an ordinary letter. See `parity_legacy_terminal_dot_cannot_delete_encoded_neighbor`. Raw object keys stay attached to entries for subsequent operations and pagination uses service ordering. Use entry-derived paths to address keys with extra separators. Normalized paths alone cannot distinguish every raw spelling. The public path API is UTF-8. Arbitrary invalid byte sequences and user-defined rclone `encoding` masks are outside this API. Check a dry run before syncing old trees containing literal replacement characters.

### Transfer safeguards

- Azure and GCS keep trailing slashes on nonempty source keys for copy and delete. Renaming `x/` to `y` targets the sibling `y` and preserves `x/y`. S3 directory probes can request two keys even with `list_chunk=1`. Ordinary listings and ordered pages still honor the configured limit.
- Drive checks projected names before requesting export bytes for a path lookup. When a cached shortcut lacks target MIME information, replacement rechecks the live shortcut before uploading.
- Drive tries configured formats in order, followed by docx, xlsx, pptx and svg. The table in `gdrive/backend/export.rs` also covers PDF, selected text and OpenDocument formats, images and archives. Unsupported native types are skipped. A projected file has a measured length and SHA-256. The measurement is kept in the inventory until the document's `modifiedTime` changes, and a transfer sends exactly the measured export or measures it again first. Empty, partial or oversized (over 10 MiB) exports are reported for that item alone. An ordinary item with the same name wins; two documents with the same exported name are ambiguous. Overwriting, deleting or renaming an export is refused. Move may finish the destination copy and report a conflict while retaining the source.
- Dropbox closes the session before batching. A bounded worker distributes results in request order. Cancellation before dispatch removes the waiter. Lost replies require matching metadata and content hash. A resumed upload lacking its prefix hash uses individual completion.
- SFTP hashes use stdin redirection with an octal-encoded path. An unavailable command yields no hash. The time limit for one file is `io_timeout` plus one second per MiB. `SftpBackend::move_remote` renames within the same root to a vacant path. The transfer engine retains its journaled copy and source recheck before deletion. When the server refuses a hard link for any reason, the contents are copied as usual.
- Azure uses deterministic block IDs derived from operation, version and width. Each range carries a source condition. Only the complete ordered block list is committed. A lost commit reply is reconciled by operation ID and size, then the destination ETag is checked. A retry can restage blocks. No other writer's uncommitted blocks are cleared.

## Test crosswalk

The first column uses the subtest names in `fstest/fstests/fstests.go`. Start in `crates/rship-core/src/conformance.rs` for the shared contract. Follow the matching suite under `crates/rship-backends/tests` for mock requests and injected failures. SDK and CLI coverage is in `crates/rship/tests/e2e_provider_audit` and `crates/rship-cli/tests`.

| Upstream families | rship checks | Boundary |
| --- | --- | --- |
| FsName, FsRoot, FsRootCannotChangeHost, FsIsFile, FsNewObject, FsNewObjectNotFound | `assert_missing_root_is_not_found`, `assert_missing_bucket_is_not_found`, backend stat and endpoint tests | Path resolution and error kinds replace Go object wrappers. |
| FsMkdir, FsMkdirRmdirSubdir, FsRmdirEmpty, FsRmdirFull, ObjectRemove | `test_mkdir_nested_and_idempotent`, `assert_dir_delete_is_non_recursive`, `test_delete_not_found_idempotent` | Tests run the real marker contract with markers enabled and separately check virtual mkdir. |
| FsListEmpty, FsListDirNotFound, FsListR, FsListRSubdir, FsListLevel2, FsListRootedSubdir | `test_list_not_found_and_empty`, `test_early_list_drop_no_leak`, pagination, cursor loop and incomplete-list tests | Ordered merge uses physical cursors. Incomplete listings suppress dangerous operations. |
| FsEncoding, FsNewObjectCaseInsensitive, FsRootCollapse | `test_special_filenames_roundtrip`, `wire_names_are_distinct_and_roundtrip`, raw-key and Unicode collision tests | Includes CR/LF where supported, fullwidth literals, spaces, trailing dots, tilde, Unicode and repeated separators. Windows SFTP fixture inherits host filename restrictions. |
| FsPutFiles, FsPutZeroLength, FsPutError, FsPutShortEOF, ObjectUpdate | `test_put_zero_length`, `test_overwrite_shorter_and_longer`, `test_put_short_eof_preserves_existing`, `test_put_stream_error_preserves_existing` | Both shorter and longer replacements must be readable. |
| FsPutStream, FsPutChunked, FsPutRetry, FsOpenChunkWriter | `test_chunked_short_eof_aborts_cleanly`, interrupted transfers and lost-response tests | The upload API takes a planned length. Unknown-size puts, random writer handles and arbitrary metadata mutation have no direct shared contract. |
| ObjectSize, ObjectModTime, FsPrecision, ObjectOpen, ObjectOpenSeek, ObjectOpenRange, ObjectPartialRead, ObjectHashes | `test_open_range_and_partial_read`, `test_boundary_range_and_extreme_timestamps`, checksum and range-fault tests | Sequential representations use streamed reads. Hash availability is capability-specific. |
| FsCopy, FsCopyChunked, FsMove, FsDirMove, FsPurge | Backend copy, rename, guarded delete and CLI journal recovery suites | Tree operations use engine jobs. Server-side directory moves are backend-specific. |
| FsChangeNotify, FsShutdown | Drive bootstrap, delta, shortcut and token tests, SQLite actor shutdown and cancellation | No universal push-notification API. |
| FsDirectory, FsMkdirMetadata, ObjectMetadata, PublicLink, Bucket, SetTier, ObjectAbout, FsCommand | Per-provider metadata, tier, quota and configuration tests where available | No generic permissions editor, public link management, bucket lifecycle commands or arbitrary backend commands. |

### Backend-specific comparisons

The upstream names below identify examples reviewed in each backend's `*_test.go` files. The Rust tests check the relevant operation or failure mode. They do not execute the upstream tests.

| Backend and reference | Reproducible Rust coverage |
| --- | --- |
| Local, TestCloneInRootThroughSymlinkBlocked and OS-specific filename tests | `tier2_local_symlink_escape_rejection_and_ancestor_loop_above_root`, `moveto_windows_aliases_never_delete_the_only_copy`, WindowsSafe round trips |
| S3, TestSignHTTP, TestLoadProviderByListedName, encoded listing cases | `parity_s3_provider_listing_profiles`, `parity_legacy_list_pagination_and_backslash`, `s3_dir_cleanup_preserves_a_replaced_marker`, SigV4, KMS and multipart checksums |
| GCS, TestIntegration and TestIntegration2 | `parity_implicit_directory_is_virtual` and `parity_upload_creates_enabled_parent_markers` on both GCS and S3, `gcs_raw_keys_roundtrip_across_stat_rename_delete`, `gcs_rename_preserves_a_replaced_source_generation`, generation checks and 308 resume |
| Azure, TestBlockIDCreator, TestCopySASTimingConstants, TestValidateAccessTier | `parity_azure_block_copy` covers an uneven final range, stale ETag and reset after commit. `azureblob_rename_requires_copy_proof_and_unchanged_source` covers replacement. SAS expiry on live Azure remains unverified. |
| Drive, TestInternalParseExtensions, TestInternalFindExportFormat, TestShortcutLoop | `ordered_formats_keep_defaults`, `parity_workspace_exports`, `parity_workspace_default_mime_and_skip`, `parity_workspace_override_collision_and_empty_response`, `parity_workspace_sqlite_shortcuts_delta_and_safe_move` |
| OneDrive, TestTenantAPIEndpoint, TestCheckUploadCutoff and job polling | `imports_region_drive_type_chunk_size_and_warns_missing_client_id_with_token`, `items_copy_lost_response_then_409_reconciles`, `onedrive_server_side_copy_survives_slow_monitor_and_handles_delete_failed` |
| Dropbox, TestUploadChunkedEarlyEOF, cancellation and session failures | `parity_batch_independent_results_and_timeout` covers concurrent item isolation, corrupt metadata, replay after reset and cancellation. `upload_session_finish_lost_response_then_lookup_failed_reconciles` covers individual recovery. |
| WebDAV, TestHeaders, TestChunkedUploadRetriesOnlyFailedChunk and reserved characters | `parity_zero_nextcloud_chunk_size_disables_sessions`, `nextcloud_chunked_v2_resumes_across_crash_and_server_side_copies_zero_bandwidth`, `webdav_listing_reports_vanished_and_refused_children_as_incomplete` |
| SFTP, TestShellEscapeUnix, TestRemotePathEncodesRemoteNames | `parity_sftp_remote_rename`, `parity_ssh_hash_and_hardlink_are_capability_gated`, `sftp_passes_full_conformance_and_resumes_across_restarted_connection`. Windows remote shells and unusual chroot layouts need separate testing. |

Use `parity_import_options_and_legacy_marker_defaults` for the SDK import and TOML round trip, `crates/rship/tests/rclone_import_values.rs` for value parsing, limits and warnings, and `crates/rship-cli/tests/integration/provider_settings.rs` for the checks in `rship auth`. `parity_provider_flags_persist_in_native_config` invokes the CLI with temporary credentials and verifies saved options. Drive uses offline guide mode for CLI argument parsing. Run the following sequentially from the repository root.

```sh
cargo test --workspace --locked --no-fail-fast parity_
cargo test --workspace --locked --no-fail-fast
cargo test --workspace --locked --test acceptance_benchmarks -- --ignored --nocapture --test-threads=1
cargo test --workspace --locked --test scale_bench -- --ignored --nocapture --test-threads=1
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
git diff --check
```
