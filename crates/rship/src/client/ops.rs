//! High-level transfer builder entrypoints and point filesystem operations on [`RshipClient`].

use rship_core::backend::{BackendPath, EntryStream, ListOptions};
use rship_core::failover::FailoverPool;
use rship_core::source::DataSource;
use rship_core::state::JobMode;
use rship_core::types::{ByteRange, Entry, StorageQuota};
use rship_core::{ErrorKind, Result};

use super::transfer::TransferShape;
use super::{BisyncBuilder, RshipClient, TransferBuilder, TransferTarget};

impl RshipClient {
    /// Build a multi-account [`FailoverPool`] from named configured or registered remotes
    /// (e.g. `&["gdrive2", "gdrive3", "gdrive4"]`), sharing this client's cached backend instances.
    pub fn failover_pool(&self, remote_names: &[&str]) -> Result<FailoverPool> {
        let mut accounts = Vec::with_capacity(remote_names.len());
        for &name in remote_names {
            let spec = if name.contains(':') {
                name.to_string()
            } else {
                format!("{name}:")
            };
            let (backend, _) = self.resolve(spec)?;
            accounts.push((name.to_string(), backend));
        }
        FailoverPool::with_clock(accounts, self.inner.clock.clone())
    }

    /// Start building a `copy` transfer (copies new/changed files without deleting destination extras).
    pub fn copy(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Copy,
            src.into(),
            dst.into(),
            TransferShape::Directory,
        )
    }

    /// Start building a one-way `sync` transfer (mirrors `src` to `dst`, deleting destination extras).
    pub fn sync(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Sync,
            src.into(),
            dst.into(),
            TransferShape::Directory,
        )
    }

    /// Start building a verified `move` transfer (deletes each source file only after verified commit).
    pub fn move_path(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Move,
            src.into(),
            dst.into(),
            TransferShape::Directory,
        )
    }

    /// Start building an exact single-file `copy_file` (`copyto`) transfer.
    pub fn copy_file(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Copy,
            src.into(),
            dst.into(),
            TransferShape::SingleFile,
        )
    }

    /// Start building an exact single-file `move_file` (`moveto`) transfer.
    pub fn move_file(
        &self,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            JobMode::Move,
            src.into(),
            dst.into(),
            TransferShape::SingleFile,
        )
    }

    /// Start building a directory transfer whose mode is chosen at run time (the same as
    /// [`Self::copy`], [`Self::sync`] or [`Self::move_path`] for that `mode`).
    pub fn transfer(
        &self,
        mode: JobMode,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(self, mode, src.into(), dst.into(), TransferShape::Directory)
    }

    /// Start building a single-file transfer whose mode is chosen at run time (the same as
    /// [`Self::copy_file`] or [`Self::move_file`] for [`JobMode::Copy`] and
    /// [`JobMode::Move`]).
    pub fn transfer_file(
        &self,
        mode: JobMode,
        src: impl Into<TransferTarget>,
        dst: impl Into<TransferTarget>,
    ) -> TransferBuilder<'_> {
        TransferBuilder::new(
            self,
            mode,
            src.into(),
            dst.into(),
            TransferShape::SingleFile,
        )
    }

    /// Start building a direct-stat batch `copy_files` transfer over an explicit list of relative
    /// file paths (skips full directory listing and requires no sync diff index).
    pub fn copy_files<I, S>(
        &self,
        src_dir: impl Into<TransferTarget>,
        dst_dir: impl Into<TransferTarget>,
        files: I,
    ) -> TransferBuilder<'_>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let raw_files: Vec<String> = files.into_iter().map(Into::into).collect();
        TransferBuilder::new(
            self,
            JobMode::Copy,
            src_dir.into(),
            dst_dir.into(),
            TransferShape::FileList(raw_files),
        )
    }

    /// Start building a verified direct-stat batch `move_files` transfer over an explicit list of
    /// relative file paths (skips full directory listing and leaves unlisted sibling files untouched).
    pub fn move_files<I, S>(
        &self,
        src_dir: impl Into<TransferTarget>,
        dst_dir: impl Into<TransferTarget>,
        files: I,
    ) -> TransferBuilder<'_>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let raw_files: Vec<String> = files.into_iter().map(Into::into).collect();
        TransferBuilder::new(
            self,
            JobMode::Move,
            src_dir.into(),
            dst_dir.into(),
            TransferShape::FileList(raw_files),
        )
    }

    /// Start building a Three-Tree bidirectional sync (`bisync`) job.
    pub fn bisync(
        &self,
        side_a: impl Into<TransferTarget>,
        side_b: impl Into<TransferTarget>,
    ) -> BisyncBuilder<'_> {
        BisyncBuilder::new(self, side_a.into(), side_b.into())
    }

    /// Query metadata for a single local or remote path.
    pub async fn stat(&self, target: impl Into<TransferTarget>) -> Result<Option<Entry>> {
        let target = target.into();
        let (backend, rel) = match self
            .resolve_file_target_async(&target, false, None, None, None)
            .await
        {
            Ok(pair) => pair,
            Err(e)
                if !matches!(
                    e.kind,
                    ErrorKind::Cancelled | ErrorKind::LockBusy | ErrorKind::Config
                ) =>
            {
                self.resolve_target_async(&target, None, None, None).await?
            }
            Err(e) => return Err(e),
        };
        backend.stat(&BackendPath::from_rel(rel)).await
    }

    /// Stream entries under `target` using extensible [`ListOptions`].
    pub async fn list(
        &self,
        target: impl Into<TransferTarget>,
        options: &ListOptions,
    ) -> Result<EntryStream> {
        let (backend, prefix) = self.resolve_async(target).await?;
        backend.list_with_options(&prefix, options).await
    }

    /// Ensure directory path `target` exists (idempotent).
    pub async fn mkdir(&self, target: impl Into<TransferTarget>) -> Result<()> {
        let (backend, rel) = self.resolve_async(target).await?;
        backend.mkdir(&rel).await
    }

    /// Delete a single file or empty directory at `target`.
    pub async fn delete(&self, target: impl Into<TransferTarget>) -> Result<()> {
        let target = target.into();
        let (backend, rel) = match self
            .resolve_file_target_async(&target, false, None, None, None)
            .await
        {
            Ok(pair) => pair,
            Err(e)
                if !matches!(
                    e.kind,
                    ErrorKind::Cancelled | ErrorKind::LockBusy | ErrorKind::Config
                ) =>
            {
                self.resolve_target_async(&target, None, None, None).await?
            }
            Err(e) => return Err(e),
        };
        backend.delete(&BackendPath::from_rel(rel)).await
    }

    /// Perform a zero-data-transfer server-side rename within the same parent directory.
    pub async fn rename(&self, target: impl Into<TransferTarget>, new_name: &str) -> Result<Entry> {
        let (backend, rel) = self.resolve_file_async(target, false).await?;
        backend.rename(&BackendPath::from_rel(rel), new_name).await
    }

    /// Query storage capacity and quota information for `target` (if supported by the backend).
    pub async fn about(&self, target: impl Into<TransferTarget>) -> Result<Option<StorageQuota>> {
        let (backend, _) = self.resolve_async(target).await?;
        backend.about().await
    }

    /// Open a local or remote file for streaming or seekable range reads.
    pub async fn open_read(
        &self,
        target: impl Into<TransferTarget>,
        range: Option<ByteRange>,
    ) -> Result<DataSource> {
        let (backend, rel) = self.resolve_file_async(target, false).await?;
        backend.open_read(&BackendPath::from_rel(rel), range).await
    }
}
