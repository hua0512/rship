//! Cross-process `max_concurrent_processes` slot reservation and cancellation for [`RshipClient`].

#[cfg(feature = "http")]
use rship_core::Error;
use rship_core::Result;
#[cfg(feature = "http")]
use std::sync::Arc;
#[cfg(feature = "http")]
use std::sync::atomic::Ordering;

use super::RshipClient;

impl RshipClient {
    pub(super) async fn ensure_process_slots_async(&self, remote: &str) -> Result<()> {
        self.reserve_process_slots(&[remote], None).await
    }

    /// Reserve the cross-process `max_concurrent_processes` slots needed by every remote in
    /// `remotes`, before resolving any of them.
    ///
    /// Commands that use several remotes must call this once with all of them. Slots are
    /// acquired in sorted `quota_group` order, so concurrent processes needing several
    /// groups (e.g. `copy a: b:` racing `copy b: a:`) cannot deadlock. A wait is unbounded
    /// unless this client already holds a slot in a later-ordered group; that wait is
    /// bounded by [`rship_transport::OUT_OF_ORDER_SLOT_WAIT_TIMEOUT`] and fails with
    /// `ErrorKind::LockBusy`.
    ///
    /// Waits end with `ErrorKind::Cancelled` when `cancel` fires or [`Self::shutdown`]
    /// starts, and can also be cancelled by dropping the future. Slots stay held (at most one
    /// per `quota_group`) until the client is dropped or shut down. Remotes without
    /// `max_concurrent_processes`, custom backends and ephemeral clients need no slots.
    #[cfg_attr(not(feature = "http"), allow(rustdoc::broken_intra_doc_links))]
    pub async fn reserve_process_slots(
        &self,
        remotes: &[&str],
        cancel: Option<&rship_core::engine::CancelFlag>,
    ) -> Result<()> {
        #[cfg(feature = "http")]
        {
            let mut reqs: Vec<(String, String, usize)> = Vec::new();
            for remote in remotes {
                if self.inner.custom_backends.contains_key(*remote) {
                    continue;
                }
                for req in
                    crate::factory::collect_process_slot_requirements(&self.inner.app_cfg, remote)?
                {
                    if !reqs.iter().any(|(_, qg, _)| *qg == req.1) {
                        reqs.push(req);
                    }
                }
            }
            if self.inner.ephemeral {
                return Ok(());
            }
            reqs.sort_by(|a, b| a.1.cmp(&b.1));
            for (rname, quota_group, max_slots) in reqs {
                self.acquire_one_process_slot(&rname, &quota_group, max_slots, cancel)
                    .await?;
            }
        }
        #[cfg(not(feature = "http"))]
        let _ = (remotes, cancel);
        Ok(())
    }

    #[cfg(feature = "http")]
    fn holds_process_slot(&self, quota_group: &str) -> bool {
        self.inner
            .process_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(quota_group)
    }

    #[cfg(feature = "http")]
    fn process_slot_acquirer(&self, quota_group: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.inner
            .process_slot_acquirers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(quota_group.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    #[cfg(feature = "http")]
    async fn acquire_one_process_slot(
        &self,
        rname: &str,
        quota_group: &str,
        max_slots: usize,
        cancel: Option<&rship_core::engine::CancelFlag>,
    ) -> Result<()> {
        if self.holds_process_slot(quota_group) {
            return Ok(());
        }
        let acquirer = self.process_slot_acquirer(quota_group);
        let _acquiring = self
            .wait_unless_cancelled(async { Ok(acquirer.lock_owned().await) }, cancel)
            .await?;
        if self.holds_process_slot(quota_group) {
            return Ok(());
        }
        // Lock ordering: waiting indefinitely while holding a later-ordered group could
        // deadlock against a process acquiring the same groups in the opposite order.
        let holds_later_group = self
            .inner
            .process_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .any(|held| held.as_str() > quota_group);
        let timeout = holds_later_group.then_some(rship_transport::OUT_OF_ORDER_SLOT_WAIT_TIMEOUT);
        let guard = self
            .wait_unless_cancelled(
                rship_transport::acquire_process_slot(
                    &self.inner.paths.state_dir,
                    quota_group,
                    rname,
                    max_slots,
                    self.inner.clock.as_ref(),
                    timeout,
                ),
                cancel,
            )
            .await?;
        if self.inner.shutting_down.load(Ordering::Acquire) {
            // Shutdown started while the slot was being taken: never hold it past shutdown.
            drop(guard);
            return Err(Error::cancelled("rship client is shutting down"));
        }
        self.inner
            .process_slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(quota_group.to_string())
            .or_insert(guard);
        Ok(())
    }

    /// Run a process-slot wait, ending it with `ErrorKind::Cancelled` when `cancel` fires or
    /// [`Self::shutdown`] starts.
    #[cfg(feature = "http")]
    async fn wait_unless_cancelled<T>(
        &self,
        wait: impl std::future::Future<Output = Result<T>>,
        cancel: Option<&rship_core::engine::CancelFlag>,
    ) -> Result<T> {
        let shutdown = self.inner.shutdown_started.notified();
        tokio::pin!(shutdown);
        shutdown.as_mut().enable();
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(Error::cancelled("rship client is shutting down"));
        }
        let cancelled = async move {
            match cancel {
                Some(flag) => flag.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            res = wait => res,
            () = &mut shutdown => Err(Error::cancelled("rship client is shutting down")),
            () = cancelled => Err(Error::cancelled("cancelled while waiting for a process slot")),
        }
    }

    pub(super) fn try_ensure_process_slots_sync(&self, remote: &str) -> Result<()> {
        #[cfg(feature = "http")]
        {
            let reqs =
                crate::factory::collect_process_slot_requirements(&self.inner.app_cfg, remote)?;
            if reqs.is_empty() || self.inner.ephemeral {
                return Ok(());
            }
            for (rname, quota_group, max_slots) in reqs {
                if self.holds_process_slot(&quota_group) {
                    continue;
                }
                if self.inner.shutting_down.load(Ordering::Acquire) {
                    return Err(Error::cancelled("rship client is shutting down"));
                }
                // An async acquisition for this group is in progress on this client: taking
                // the slot here could leave that waiter polling forever against it.
                let acquirer = self.process_slot_acquirer(&quota_group);
                let Ok(_acquiring) = acquirer.try_lock() else {
                    return Err(Error::lock_busy(format!(
                        "a process slot for remote `{rname}` (quota group `{quota_group}`) is already being acquired by this client; use async resolution (`resolve_async`) to wait"
                    )));
                };
                if self.holds_process_slot(&quota_group) {
                    continue;
                }
                let Some(guard) = rship_transport::try_acquire_process_slot_once(
                    &self.inner.paths.state_dir,
                    &quota_group,
                    max_slots,
                )?
                else {
                    return Err(Error::lock_busy(format!(
                        "all {max_slots} process slots for remote `{rname}` (quota group `{quota_group}`) are currently busy; use async resolution (`resolve_async`) to wait"
                    )));
                };
                self.inner
                    .process_slots
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entry(quota_group)
                    .or_insert(guard);
            }
        }
        #[cfg(not(feature = "http"))]
        let _ = remote;
        Ok(())
    }
}
