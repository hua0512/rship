//! Cached backend instantiation and sync/async target resolution for [`RshipClient`].

use rship_core::backend::{BackendPath, StorageBackend};
use rship_core::buffer::BufferPool;
use rship_core::path::{RelPath, TargetPath};
use rship_core::state::{DeltaInventoryStore, ScopeLocker};
use rship_core::types::{EntryKind, FsyncMode};
use rship_core::{Error, Result};
use std::sync::{Arc, Weak};

use crate::factory::{
    build_remote_backend, extract_remote_unit, resolve_file_target_path, resolve_target_path,
    target_needs_inventory_with_override, target_needs_transport,
};

use super::{BackendCacheKey, ResolvedTarget, RshipClient, TransferTarget};

impl RshipClient {
    fn resolve_cached_remote(
        &self,
        remote: &str,
        path: RelPath,
        pool_override: Option<BufferPool>,
        copy_links_override: Option<bool>,
        fsync_mode_override: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        if let Some(custom) = self.inner.custom_backends.get(remote) {
            return Ok((custom.clone(), path));
        }
        self.try_ensure_process_slots_sync(remote)?;
        self.resolve_cached_remote_unlocked(
            remote,
            path,
            pool_override,
            copy_links_override,
            fsync_mode_override,
        )
    }

    async fn resolve_cached_remote_async(
        &self,
        remote: &str,
        path: RelPath,
        pool_override: Option<BufferPool>,
        copy_links_override: Option<bool>,
        fsync_mode_override: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        if let Some(custom) = self.inner.custom_backends.get(remote) {
            return Ok((custom.clone(), path));
        }
        self.ensure_process_slots_async(remote).await?;
        self.resolve_cached_remote_unlocked(
            remote,
            path,
            pool_override,
            copy_links_override,
            fsync_mode_override,
        )
    }

    fn resolve_cached_remote_unlocked(
        &self,
        remote: &str,
        path: RelPath,
        pool_override: Option<BufferPool>,
        copy_links_override: Option<bool>,
        fsync_mode_override: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        if let Some(custom) = self.inner.custom_backends.get(remote) {
            return Ok((custom.clone(), path));
        }
        let Some(rcfg) = self.inner.app_cfg.remotes.get(remote) else {
            return Err(Error::config(format!(
                "remote `{remote}` is not configured"
            )));
        };
        let copy_links = copy_links_override.unwrap_or(self.inner.runtime_options.copy_links);
        let fsync_mode = fsync_mode_override.unwrap_or(self.inner.runtime_options.fsync_mode);
        // Only remotes declaring `retains_buffer_pool() == true` (currently `Crypt`) capture
        // `ctx.buffer_pool`; all other remotes ignore `pool_override` and safely share the strong
        // `backend_cache` (so CLI `src`, `dst`, and `--backup-dir` targeting the same remote
        // share L0 dir caches and in-process locks). Pool-retaining overlays with an explicit
        // `pool_override` share via a `Weak` cache keyed by `(key, pool.identity_key())` so
        // same-job endpoints still share state without retaining ephemeral `BufferPool`s across jobs.
        let pool_cache_id = if rcfg.retains_buffer_pool() {
            pool_override.as_ref().map(BufferPool::identity_key)
        } else {
            None
        };
        let (unit, rel) = extract_remote_unit(remote, rcfg, path.clone())?;
        let key = BackendCacheKey {
            remote: remote.to_string(),
            unit,
            copy_links,
            fsync_mode,
        };
        if let Some(pool_id) = pool_cache_id {
            if let Ok(cache) = self.inner.ephemeral_pool_backend_cache.read()
                && let Some(cached) = cache.get(&(key.clone(), pool_id)).and_then(Weak::upgrade)
            {
                return Ok((cached, rel));
            }
        } else if let Ok(cache) = self.inner.backend_cache.read()
            && let Some(cached) = cache.get(&key)
        {
            return Ok((cached.clone(), rel));
        }
        let target = TargetPath::Remote {
            remote: remote.to_string(),
            path: path.clone(),
        };
        let need_transport = target_needs_transport(&target, &self.inner.app_cfg);
        let need_inventory = target_needs_inventory_with_override(
            &target,
            &self.inner.app_cfg,
            self.inner.allow_changes_feed,
            self.inner.runtime_options.metadata_cache,
        );
        #[cfg(feature = "http")]
        let transport_guard = if need_transport {
            Some(self.transport()?)
        } else {
            None
        };
        #[cfg(not(feature = "http"))]
        let _ = need_transport;
        let inventory: Option<Arc<dyn DeltaInventoryStore>>;
        let scope_locker: Option<Arc<dyn ScopeLocker>>;
        #[cfg(feature = "sqlite")]
        if need_inventory {
            if let Some(actor) = self.state_actor()? {
                inventory = Some(actor.clone());
                scope_locker = Some(actor);
            } else {
                inventory = None;
                scope_locker = Some(self.inner.ephemeral_scope_locker.clone());
            }
        } else {
            inventory = None;
            scope_locker = Some(self.scope_locker_without_inventory()?);
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = need_inventory;
            inventory = None;
            scope_locker = Some(self.scope_locker_without_inventory()?);
        }
        let ctx = self.resolve_ctx_with(
            #[cfg(feature = "http")]
            transport_guard.as_ref(),
            inventory,
            scope_locker,
            pool_override,
            copy_links,
            fsync_mode,
        );
        let (built, built_rel) = build_remote_backend(remote, rcfg, path, &ctx)?;
        if let Some(pool_id) = pool_cache_id {
            if let Ok(mut cache) = self.inner.ephemeral_pool_backend_cache.write() {
                if cache.len() >= 64 {
                    cache.retain(|_, weak| weak.strong_count() > 0);
                }
                let entry_key = (key, pool_id);
                if let Some(existing) = cache.get(&entry_key).and_then(Weak::upgrade) {
                    return Ok((existing, built_rel));
                }
                cache.insert(entry_key, Arc::downgrade(&built));
            }
        } else if let Ok(mut cache) = self.inner.backend_cache.write() {
            let shared = cache.entry(key).or_insert_with(|| built.clone());
            return Ok((shared.clone(), built_rel));
        }
        Ok((built, built_rel))
    }

    /// Resolve a target (string spec, [`std::path::Path`], [`TargetPath`], or pre-resolved backend)
    /// to its shared [`StorageBackend`] handle and backend-relative [`RelPath`] prefix.
    pub fn resolve(
        &self,
        target: impl Into<TransferTarget>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target(&target.into(), None, None, None)
    }

    /// Resolve a target with optional per-call [`BufferPool`] and `copy_links` overrides.
    pub fn resolve_with_options(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target(&target.into(), pool_override, copy_links, None)
    }

    /// Resolve a target with optional per-call [`BufferPool`], `copy_links`, and [`FsyncMode`] overrides.
    pub fn resolve_with_fsync(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target(&target.into(), pool_override, copy_links, fsync_mode)
    }

    /// Asynchronously resolve a target (string spec, [`std::path::Path`], [`TargetPath`], or pre-resolved
    /// backend) to its shared [`StorageBackend`] handle and backend-relative [`RelPath`] prefix.
    ///
    /// When the target remote configures `max_concurrent_processes`, waits cancellably for an
    /// available cross-process slot (emitting [`rship_core::notice::Notice::LockWait`] after 1.5s)
    /// and holds the slot until this client is dropped or shut down.
    pub async fn resolve_async(
        &self,
        target: impl Into<TransferTarget>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target_async(&target.into(), None, None, None)
            .await
    }

    /// Asynchronously resolve a target with optional per-call [`BufferPool`] and `copy_links`
    /// overrides, waiting cancellably for any configured `max_concurrent_processes` slot.
    pub async fn resolve_with_options_async(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target_async(&target.into(), pool_override, copy_links, None)
            .await
    }

    /// Asynchronously resolve a target with optional per-call [`BufferPool`], `copy_links`,
    /// and [`FsyncMode`] overrides, waiting cancellably for any configured
    /// `max_concurrent_processes` slot.
    pub async fn resolve_with_fsync_async(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_target_async(&target.into(), pool_override, copy_links, fsync_mode)
            .await
    }

    pub(super) async fn resolve_target_async(
        &self,
        target: &TransferTarget,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match target {
            TransferTarget::Backend { backend, path } => Ok((backend.clone(), path.clone())),
            TransferTarget::Spec(spec) => {
                let parsed = TargetPath::parse(spec)?;
                self.resolve_parsed_async(&parsed, pool_override, copy_links, fsync_mode)
                    .await
            }
            TransferTarget::Parsed(parsed) => {
                self.resolve_parsed_async(parsed, pool_override, copy_links, fsync_mode)
                    .await
            }
        }
    }

    async fn resolve_parsed_async(
        &self,
        parsed: &TargetPath,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match parsed {
            TargetPath::Local(_) => {
                self.resolve_parsed(parsed, pool_override, copy_links, fsync_mode)
            }
            TargetPath::Remote { remote, path } => {
                self.resolve_cached_remote_async(
                    remote,
                    path.clone(),
                    pool_override,
                    copy_links,
                    fsync_mode,
                )
                .await
            }
        }
    }

    pub(super) fn resolve_target(
        &self,
        target: &TransferTarget,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match target {
            TransferTarget::Backend { backend, path } => Ok((backend.clone(), path.clone())),
            TransferTarget::Spec(spec) => {
                let parsed = TargetPath::parse(spec)?;
                self.resolve_parsed(&parsed, pool_override, copy_links, fsync_mode)
            }
            TransferTarget::Parsed(parsed) => {
                self.resolve_parsed(parsed, pool_override, copy_links, fsync_mode)
            }
        }
    }

    fn resolve_parsed(
        &self,
        parsed: &TargetPath,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match parsed {
            TargetPath::Local(_) => {
                let eff_copy_links = copy_links.unwrap_or(self.inner.runtime_options.copy_links);
                let eff_fsync_mode = fsync_mode.unwrap_or(self.inner.runtime_options.fsync_mode);
                let ctx = self.resolve_ctx_with(
                    #[cfg(feature = "http")]
                    None,
                    None,
                    None,
                    pool_override,
                    eff_copy_links,
                    eff_fsync_mode,
                );
                resolve_target_path(parsed, &ctx)
            }
            TargetPath::Remote { remote, path } => self.resolve_cached_remote(
                remote,
                path.clone(),
                pool_override,
                copy_links,
                fsync_mode,
            ),
        }
    }

    /// Resolve an explicit single-file target specification.
    pub fn resolve_file(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target(&target.into(), create_local_parent, None, None, None)
    }

    /// Resolve an explicit single-file target with optional per-call [`BufferPool`] and `copy_links` overrides.
    pub fn resolve_file_with_options(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target(
            &target.into(),
            create_local_parent,
            pool_override,
            copy_links,
            None,
        )
    }

    /// Resolve an explicit single-file target with optional per-call [`BufferPool`], `copy_links`,
    /// and [`FsyncMode`] overrides.
    pub fn resolve_file_with_fsync(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target(
            &target.into(),
            create_local_parent,
            pool_override,
            copy_links,
            fsync_mode,
        )
    }

    /// Asynchronously resolve an explicit single-file target specification, waiting
    /// cancellably for any configured `max_concurrent_processes` slot.
    pub async fn resolve_file_async(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target_async(&target.into(), create_local_parent, None, None, None)
            .await
    }

    /// Asynchronously resolve an explicit single-file target with optional per-call
    /// [`BufferPool`], `copy_links`, and [`FsyncMode`] overrides, waiting cancellably
    /// for any configured `max_concurrent_processes` slot.
    pub async fn resolve_file_with_fsync_async(
        &self,
        target: impl Into<TransferTarget>,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        self.resolve_file_target_async(
            &target.into(),
            create_local_parent,
            pool_override,
            copy_links,
            fsync_mode,
        )
        .await
    }

    pub(super) async fn resolve_file_target_async(
        &self,
        target: &TransferTarget,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match target {
            TransferTarget::Backend { backend, path } => {
                if path.is_root() {
                    return Err(Error::invalid_path(format!(
                        "file target `{}:` must specify a file path, not backend root",
                        backend.name()
                    )));
                }
                Ok((backend.clone(), path.clone()))
            }
            TransferTarget::Spec(spec) => {
                let parsed = TargetPath::parse(spec)?;
                self.resolve_file_parsed_async(
                    &parsed,
                    create_local_parent,
                    pool_override,
                    copy_links,
                    fsync_mode,
                )
                .await
            }
            TransferTarget::Parsed(parsed) => {
                self.resolve_file_parsed_async(
                    parsed,
                    create_local_parent,
                    pool_override,
                    copy_links,
                    fsync_mode,
                )
                .await
            }
        }
    }

    async fn resolve_file_parsed_async(
        &self,
        parsed: &TargetPath,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match parsed {
            TargetPath::Local(_) => self.resolve_file_parsed(
                parsed,
                create_local_parent,
                pool_override,
                copy_links,
                fsync_mode,
            ),
            TargetPath::Remote { remote, path } => {
                let (backend, rel) = self
                    .resolve_cached_remote_async(
                        remote,
                        path.clone(),
                        pool_override,
                        copy_links,
                        fsync_mode,
                    )
                    .await?;
                if rel.is_root() {
                    return Err(Error::invalid_path(format!(
                        "file target `{parsed}` must specify a file path, not remote root"
                    )));
                }
                Ok((backend, rel))
            }
        }
    }

    pub(super) fn resolve_file_target(
        &self,
        target: &TransferTarget,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match target {
            TransferTarget::Backend { backend, path } => {
                if path.is_root() {
                    return Err(Error::invalid_path(format!(
                        "file target `{}:` must specify a file path, not backend root",
                        backend.name()
                    )));
                }
                Ok((backend.clone(), path.clone()))
            }
            TransferTarget::Spec(spec) => {
                let parsed = TargetPath::parse(spec)?;
                self.resolve_file_parsed(
                    &parsed,
                    create_local_parent,
                    pool_override,
                    copy_links,
                    fsync_mode,
                )
            }
            TransferTarget::Parsed(parsed) => self.resolve_file_parsed(
                parsed,
                create_local_parent,
                pool_override,
                copy_links,
                fsync_mode,
            ),
        }
    }

    fn resolve_file_parsed(
        &self,
        parsed: &TargetPath,
        create_local_parent: bool,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
        fsync_mode: Option<FsyncMode>,
    ) -> Result<(Arc<dyn StorageBackend>, RelPath)> {
        match parsed {
            TargetPath::Local(_) => {
                let eff_copy_links = copy_links.unwrap_or(self.inner.runtime_options.copy_links);
                let eff_fsync_mode = fsync_mode.unwrap_or(self.inner.runtime_options.fsync_mode);
                let ctx = self.resolve_ctx_with(
                    #[cfg(feature = "http")]
                    None,
                    None,
                    None,
                    pool_override,
                    eff_copy_links,
                    eff_fsync_mode,
                );
                resolve_file_target_path(parsed, &ctx, create_local_parent)
            }
            TargetPath::Remote { remote, path } => {
                let (backend, rel) = self.resolve_cached_remote(
                    remote,
                    path.clone(),
                    pool_override,
                    copy_links,
                    fsync_mode,
                )?;
                if rel.is_root() {
                    return Err(Error::invalid_path(format!(
                        "file target `{parsed}` must specify a file path, not remote root"
                    )));
                }
                Ok((backend, rel))
            }
        }
    }

    /// Resolve a target that may be either a directory/prefix OR an individual file
    /// (local path or `remote:path/to/file`).
    pub async fn resolve_any(&self, target: impl Into<TransferTarget>) -> Result<ResolvedTarget> {
        self.resolve_any_with_options(target, None, None).await
    }

    /// Resolve a directory-or-file target with optional per-call [`BufferPool`] and `copy_links` overrides.
    pub async fn resolve_any_with_options(
        &self,
        target: impl Into<TransferTarget>,
        pool_override: Option<BufferPool>,
        copy_links: Option<bool>,
    ) -> Result<ResolvedTarget> {
        let target = target.into();
        let local_path = match &target {
            TransferTarget::Spec(spec) => match TargetPath::parse(spec) {
                Ok(TargetPath::Local(p)) => Some(p),
                _ => None,
            },
            TransferTarget::Parsed(TargetPath::Local(p)) => Some(p.clone()),
            _ => None,
        };
        if let Some(ref p) = local_path
            && std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_dir())
        {
            let (backend, rel) = self
                .resolve_file_target_async(&target, false, pool_override, copy_links, None)
                .await?;
            let single_file = backend.stat(&BackendPath::from_rel(rel.clone())).await?;
            return Ok(ResolvedTarget {
                backend,
                prefix: rel,
                single_file,
            });
        }

        let (backend, prefix) = self
            .resolve_target_async(&target, pool_override, copy_links, None)
            .await?;
        if !prefix.is_root()
            && let Some(entry) = backend.stat(&BackendPath::from_rel(prefix.clone())).await?
            && entry.kind == EntryKind::File
        {
            return Ok(ResolvedTarget {
                backend,
                prefix,
                single_file: Some(entry),
            });
        }

        Ok(ResolvedTarget {
            backend,
            prefix,
            single_file: None,
        })
    }

    /// Probe connectivity for a bucketless S3/GCS/Azure remote (`remote:` with no default
    /// bucket/container), returning `Ok(Some(endpoint_identity))` when a service-level probe
    /// succeeded or `Ok(None)` when the remote should be tested via normal directory listing.
    pub async fn probe_bucketless_remote(&self, remote: &str) -> Result<Option<String>> {
        let Some(rcfg) = self.inner.app_cfg.remotes.get(remote) else {
            return Err(Error::config(format!(
                "remote `{remote}` is not configured"
            )));
        };
        self.ensure_process_slots_async(remote).await?;
        let target = TargetPath::Remote {
            remote: remote.to_string(),
            path: RelPath::root(),
        };
        let need_transport = target_needs_transport(&target, &self.inner.app_cfg);
        #[cfg(feature = "http")]
        let transport_guard = if need_transport {
            Some(self.transport()?)
        } else {
            None
        };
        #[cfg(not(feature = "http"))]
        let _ = need_transport;
        let ctx = self.resolve_ctx_with(
            #[cfg(feature = "http")]
            transport_guard.as_ref(),
            None,
            None,
            None,
            self.inner.runtime_options.copy_links,
            self.inner.runtime_options.fsync_mode,
        );
        crate::factory::probe_bucketless_remote(remote, rcfg, &ctx).await
    }
}
