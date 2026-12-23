# Adding a New Storage Provider to `rship`

`rship` keeps its workspace at **7 crates** (`rship`, `rship-core`, `rship-state`, `rship-transport`, `rship-crypto`, `rship-backends`, `rship-cli`) while shipping **10 built-in backends**: 8 cloud providers (`gdrive`, `s3` with 12 presets, `dropbox`, `gcs`, `azureblob`, `onedrive`, `webdav`, `sftp`), the local filesystem (`local`) and the `crypt` encryption overlay. Adding another storage provider does **not** require creating a new crate — add a feature-gated module inside `crates/rship-backends/src/<name>/`, wire its config/factory once in `crates/rship`, and register a thin `ProviderAdapter` in `crates/rship-cli`.

---

## Core Invariants Every Provider Must Uphold

1. **Bounded memory (stream, never collect)**: rship's measured workloads stay under 64 MiB RSS; a backend must not be the thing that breaks that.
   - Never collect a full directory listing or arbitrarily large file payload into RAM.
   - Stream directory entries through a bounded `tokio::sync::mpsc::channel(256)` (`EntryStream`).
   - Stream uploads from `ByteStream` directly into the transport (`reqwest::Body::wrap_stream` on `transport.data_client()` or chunked socket writes), preserving `Bytes::from_owner(PooledSlice)` backpressure. (Small bounded fast paths like S3's `<= 4 MiB` strict-SigV4 buffer are fine when capped.)
   - Implement `open_read` returning `DataSource::RemoteRangeReadable` so cloud-to-cloud relays transfer directly between providers without local disk spill or RAM buffering.
2. **Listing and delete contracts (the engine's delete safety depends on these)**:
   - **A missing root is an error, not an empty listing.** `list_stream` and `list_with_options` must return `Err` with `ErrorKind::NotFound` from the call itself (not a stream whose first item is an error) when the configured root or any component of `prefix` is missing on a backend with real directories, or when the bucket or container is missing on an object store. An existing empty directory, or a key prefix with no objects in an existing bucket, lists as empty. If you only learn this from the first page, fetch it before returning the stream. The engine relies on this to tell "nothing there" from "wrong path": `NotFound` on a source fails the run before anything changes, and on a destination it means "empty, create it".
   - **Never skip what you could not list.** A page that failed, a sub-directory that vanished during the walk, an entry outside the root, a name that is not a valid path segment, an HTTP 200 whose body is not the listing you asked for: each must be an `Err` item in the stream. Any `Err` item marks the listing incomplete and the engine then deletes nothing in that run. Either map names a path cannot hold to an encoding that round-trips (Google Drive does), or, when the entry can have no counterpart on the other side (an object key that is not a valid path), count it and warn once with `common::objstore::SkippedListingKeys`.
   - **`delete` on a directory is never recursive.** It must fail with `ErrorKind::DirectoryNotEmpty` while the directory has any child, including children your own listing hides (staging files, trashed or hidden items, keys under a marker's prefix), whether or not `path.kind` says `Directory`. If the provider's folder delete is recursive, check for children first and use a conditional request where the API offers one; document the remaining window. The engine treats `DirectoryNotEmpty` as "kept", not as a run error.
   - **Optionally say what was already gone.** `delete_batch_detailed` returns a `DeleteBatchOutcome` with the failures and the paths that did not exist when the delete ran. The default calls `delete_batch` and reports nothing as gone; override it if your backend learns whether each path existed (the local backend does), so a run does not count a file someone else removed as deleted by it.
   - **Ranged reads must check what came back.** Object stores validate `Content-Range` with `common::objstore::check_range_reply`.
3. **Cross-Restart Crash-Resumable Uploads**:
   - Declare exact geometry in `Capabilities` (`UploadTopology::Sequential` or `UploadTopology::ParallelParts`, `ChunkAlignment`, `single_shot_max_bytes`, `default_chunk_size`). If the provider caps the number of parts, use `ChunkAlignment::MultipleOfMaxParts { align_bytes, max_chunk_bytes, max_parts }` so the planner grows the chunk size to fit and refuses a file that cannot fit before uploading anything.
   - Set `io_profile` in `Capabilities`. A network backend uses `IoProfile::NETWORK` (every flag `false`, also the default); the `local` backend uses `IoProfile::LOCAL_FILESYSTEM`. The engine decides hash order, part concurrency, journaling of single-shot writes and server-side-copy handling from these flags (`local_filesystem`, `local_seekable_reads`, `local_disk_backed`, `encrypts_content`), never from the backend's name. A wrapper sets its own profile: `crypt` clears `local_filesystem` and `local_seekable_reads`, keeps `local_disk_backed` from its inner backend and sets `encrypts_content`.
   - Implement `begin_upload` → `query_upload` → `upload_chunk` → `finish_upload` → `abort_upload` → `reconcile_operation`.
   - `query_upload` must inspect live remote progress (`SequentialOffset(n)` or `CompletedParts(parts)`) so resuming after `SIGKILL` retransmits at most one uncheckpointed chunk/part.
   - Never corrupt or overwrite an existing destination object when an upload stream hits early EOF or mid-stream error.
4. **Shared Reusable Infrastructure**:
   - Reuse `rship-transport::HttpTransport` (HTTP/2 Control Plane + `.http1_only()` Data Plane + `--proxy` + `--ca-cert` + `ProgressWatchdog` + CUBIC `ScopedLimiter`) for all HTTP/REST providers.
   - Reuse **`rship_transport::oauth`** (`PkceSession`, `OAuth2TokenManager`, `FileTokenStore`, `OAuthProvider`) for any OAuth2 cloud provider — zero duplicated PKCE loopback or single-flight `401` refresh logic.
   - Reuse **`rship_backends::common`** (`rx_to_entry_stream`, `BoundedIdSet`, `BoundedSessionMap`, `StrictBodyStream`, `ExactDownloadStream`, `common::delta`, `common::http`, `common::crc`, `common::google_sa`, and `common::xml`) to avoid protocol boilerplate.
   - Reuse **`rship_core::rclone_ini`** (`parse_rclone_ini`, `reveal_or_passthrough_rclone_secret`) for `rclone.conf` import with automatic AES-256-CTR obscured password decryption.
   - Reuse **`rship_core::state`** (`DeltaInventoryStore`, `ValidationState`, `L1ValidationTracker`, `ScopeLocker`) paired with **`rship_backends::common::delta`** (`ensure_l1_point_op_ready`, `try_acquire_sync_lock_bounded`, `make_bootstrap_lease_owner`) if your provider supports incremental delta change feeds (e.g. Google Drive `changes.list`, OneDrive `/delta`, Dropbox `list_folder/continue`).
   - Keep heavy protocol-specific dependencies optional under your feature in `crates/rship-backends/Cargo.toml` so minimal builds stay tiny and fast.
5. **Performance, Caching & Cross-Process Coordination Constraints**:
   - **Decouple local pause from the 1s cross-process throttle broadcast**: Route control-plane retries through `common::http::execute_with_policy*` and data-plane throttles through `ScopedLimiter::record_throttle_with_cooldown(retry_after, DEFAULT_DATA_THROTTLE_COOLDOWN)`. Never pass the `1s` cross-process broadcast floor as `local_pause` on headerless `429`/`503` responses (only explicit `Retry-After` pauses sibling in-process workers), and credit reconcile wait time against retry delay so non-idempotent `503` retries never double-sleep `Retry-After`.
   - **L0-first point ops, bounded in-memory sets, and single-IPC L1 checks**: If your provider caches metadata, consult L0 before touching L1, track `l1_validation_ttl` and negative backoff through `rship_core::state::L1ValidationTracker` (zero SQLite IPCs on hot L0 hits inside TTL), warm L0 during cached/live listings, write newly created folders through to L1, and only evict L0 entries on delta events when node identity actually changed. Keep every in-process lookup/negative-cache set bounded (`BoundedIdSet` / `BoundedSessionMap`), deduplicate and filter non-syncable delta items before counting toward `sync_changes_mem_cap`, and cap `!allow_rebuild` read-only catch-ups with both `max_pages` and an in-process stale-cursor negative cache without clearing persisted cursors.
   - **Zero hot-path blocking & proper lock ordering**: Never invoke SQLite `VACUUM` inline on hot write/prune paths (leave compaction to periodic maintenance and `rship gc --vacuum`), use indexed range-chunked pruning interleaved with actor reads, and whenever cross-process locking is needed (`ScopeLocker`), always acquire the in-process mutex and re-check L0 *before* taking the OS file lock.
   - **Explicit SDK `BufferPool` retention**: Declare `RemoteConfig::retains_buffer_pool()` (exhaustive match, compile-time enforced) so non-pool-retaining backends share `RshipClient`'s strong `backend_cache` across `pool_override` (sharing L0 caches and in-process locks across `src`, `dst`, and `--backup-dir`), while pool-retaining overlays (like `crypt`) use the `Weak` per-pool cache.
   - **Zero-allocation cancellation in hot loops**: Pin `CancelFlag::cancelled()` outside tight `tokio::select!` loops instead of recreating `Notify` waiters per iteration.

---

## 4-Step Recipe to Add Provider `foo`

### Step 1: Add Module `crates/rship-backends/src/foo/`
No new crate or workspace member is needed. Add your module inside `rship-backends`:

```text
crates/rship-backends/
├── Cargo.toml                  # Add feature `foo = [...]` (+ optional deps) and `[[test]]`
├── src/
│   ├── lib.rs                  # Add `#[cfg(feature = "foo")] pub mod foo;`
│   └── foo/
│       ├── mod.rs              # Re-export FooBackend, FooConfig, parse_rclone_foo_conf
│       ├── config.rs           # Typed config, defaults, chunk alignment constants
│       ├── auth.rs             # Optional thin wrapper over `rship_transport::oauth`
│       ├── backend.rs          # `impl StorageBackend for FooBackend` (or `backend/` dir)
│       └── rclone_import.rs    # Optional `rclone.conf` parser using `rship_core::rclone_ini`
└── tests/
    └── foo_conformance.rs      # `required-features = ["foo"]`
```

### Step 2: Implement `rship_core::backend::StorageBackend` & Run Conformance
Mandatory methods:
- Identity: `name`, `kind`, `endpoint_identity`, `capabilities`
- Namespace: `stat`, `list_stream`, `mkdir`, `delete`, `compute_hash`, `open_read`
- Uploads: `put_single_shot`, `begin_upload`, `query_upload`, `upload_chunk`, `finish_upload`, `abort_upload`, `reconcile_operation`

Optional high-value overrides (defaults work automatically):
- `delete_batch` (native bulk-delete API like S3 `DeleteObjects`)
- `can_server_side_copy_from` & `server_side_copy` (zero-bandwidth same-cloud copy/move)
- `about` (storage quota inquiry for `rship about`)
- `rename` (zero-bandwidth in-place rename for `rship dedupe --mode rename`)

In `crates/rship-backends/tests/foo_conformance.rs`, spin up an in-process mock/wire server and call:

```rust
rship_core::conformance::run_backend_conformance(Arc::new(backend), clock).await;
```

This call checks the common invariants (`0`-byte uploads, short EOF and stream errors preserving existing objects, shorter and longer overwrites, nested idempotent `mkdir`, idempotent `delete`, partial `Range` reads, special filenames, early stream drop without leaks, and more).

The listing and delete contracts above are separate checks, so call them too:

```rust
use rship_core::conformance::{
    assert_dir_delete_is_non_recursive, assert_missing_bucket_is_not_found,
    assert_missing_root_is_not_found,
};

// Backends with real directories, on a fresh, empty backend whose root exists:
assert_missing_root_is_not_found(backend.clone()).await;
// Object stores instead, on a backend configured for a bucket that does not exist:
assert_missing_bucket_is_not_found(missing_bucket_backend).await;
// Every backend:
assert_dir_delete_is_non_recursive(backend.clone(), clock.clone()).await;
```

`assert_dir_delete_is_non_recursive` cannot know what your listing hides, so add a test of your own that puts a hidden child (a staging file, a trashed item, whatever applies) in a directory and asserts that `delete` fails with `DirectoryNotEmpty`. Add 1–2 more provider-specific tests (chunk alignment, crash-resume across restarts, rate-limit `429`, server-side copy).

Fast isolated test loop while developing:
```bash
cargo test -p rship-backends --no-default-features --features foo
```

### Step 3: Wire Type, Config & Factory Once in `rship-core` & `crates/rship` (Shared by SDK & CLI)
Because `rship-cli`'s `CliRuntime` wraps `RshipClient` directly, wiring your provider once in `rship-core` and `crates/rship` unlocks both embedded Rust SDK consumers and `rship-cli` simultaneously:

1. **`crates/rship-core/src/types.rs`**: Add `BackendKind::Foo` variant plus its `as_str()` and `parse()` arms.
2. **`crates/rship/Cargo.toml`**: Add feature `foo = ["rship-backends/foo", "http"]` (omit `"http"` for non-HTTP protocols like SFTP) and include `"foo"` in `all-backends`.
3. **`crates/rship/src/config.rs`**: Add `#[must_use] #[non_exhaustive] pub struct FooRemoteConfig` with `::new(...)` / fluent `with_*` builders, redacted `Debug`, `RemoteConfig::Foo(Box<FooRemoteConfig>)`, `RemoteConfig::foo(...)`, `From<FooRemoteConfig> for RemoteConfig`, and wire `kind()`, `retains_buffer_pool()` (compile-time exhaustive match governing `RshipClient` `backend_cache` sharing), and `visit_secrets` / `visit_secrets_mut` (the single source of truth powering redaction, inline-secret counting, keyring migration, and cleanup).
4. **`crates/rship/src/lib.rs` & `prelude.rs`**: Re-export `FooRemoteConfig`.
5. **`crates/rship/src/factory/`**: Add `build_foo` to `backends.rs`, and in `mod.rs` wire `RemoteConfig::Foo` in `build_remote_backend`, `target_needs_transport` (if non-HTTP), and `import_rclone_conf` / `import_rclone_conf_in_memory` if supporting `rclone.conf`.

### Step 4: Register CLI Auth & Secret Lifecycle in `rship-cli`
1. **`crates/rship-cli/Cargo.toml`**: Add feature `backend-foo = ["rship/foo", "rship-backends/foo"]` and include it in `all-backends`.
2. **`crates/rship-cli/src/cli.rs`**: Add `FooAuthArgs` (`#[derive(Debug, Args)]`) and `AuthAction::Foo(FooAuthArgs)`. Give every secret flag an `env = "RSHIP_AUTH_FOO_<FLAG>"` with `hide_env_values = true` and a sibling `--<flag>-file <PATH>` option (`conflicts_with` the flag), then list them in `impl SecretSources for FooAuthArgs` in `providers/secret_sources.rs`. Prompt for a missing secret with `PromptWizard::prompt_secret` (no echo) rather than requiring the flag.
3. **`crates/rship-cli/src/ops/config_ops.rs`**: Add display summary, provider description, ordering, and alias handling for `RemoteConfig::Foo`.
4. **`crates/rship-cli/src/providers/foo.rs`** + **`providers/mod.rs`**: Implement [`ProviderAdapter`](../crates/rship-cli/src/providers/mod.rs) (`kind`, `rclone_type`, optional `cleanup_secrets` for sidecar token files, `abort_gc_operation` via shared `abort_gc_for_remotes`, `export_bundle`, `import_bundle`) and `pub fn handle_auth(args: FooAuthArgs, ...)` (reusing `providers::oauth` helpers for OAuth2 PKCE providers), then register `&foo::FooAdapter` in `registered_providers()` and forward `AuthAction::Foo(args)` in `dispatch_provider_auth`.
   - Secret redaction, keyring migration, and keyring cleanup work **automatically** via `RemoteConfig::visit_secrets*`.
   - Backend instantiation and lazy transport/SQLite lifecycle route **automatically** through `CliRuntime` → `RshipClient`.
   - Once registered, `copy`, `copyto`, `sync`, `move`, `moveto`, `bisync`, `check`, `hashsum`, `dedupe`, `cat`, `rcat`, `about`, `size`, `tree`, `delete`, `purge`, `gc`, `config test|rm|show|import-rclone`, `auth export|import|keyring-migrate`, and `crypt` overlay remotes all work **automatically**.

Verify full workspace, minimal SDK, and isolated CLI feature builds:
```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p rship --no-default-features --features foo
cargo clippy -p rship-cli --no-default-features --features backend-local,backend-foo -- -D warnings
cargo test --workspace
```
