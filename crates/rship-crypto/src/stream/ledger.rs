//! Nonce-reuse guard for retried upload chunks.
//!
//! A resumable upload session fixes its nonce prefix in `begin_upload`, so block `i` of the
//! object is always sealed under the same `(data_key, nonce)`. When the engine retries a
//! chunk it re-reads the source range; if the file changed in place meanwhile, re-encrypting
//! would put a second, different ciphertext under that nonce on the wire, which leaks the XOR
//! of both plaintexts and the block's Poly1305 key.
//!
//! [`NonceLedger`] remembers the Poly1305 tag of the first encryption of every block of one
//! session. Under a fixed key and nonce, equal tags mean equal ciphertexts (except with
//! probability about `2^-100`), so a re-encryption whose tag differs carries different
//! plaintext: the encryptor discards that ciphertext before emitting it and fails the
//! operation as source-mutated.
//!
//! Memory is bounded: past [`NonceLedger::DEFAULT_BLOCK_CAP`] entries the ledger forgets the
//! lowest acknowledged blocks, and re-encrypting a forgotten block fails closed with a
//! session-expired error, which makes the engine start a new session with a fresh nonce.

use rship_core::{Error, Result};
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Mutex;

use crate::stream::TAG_LEN;

#[derive(Clone, Copy)]
struct Seal {
    tag: [u8; TAG_LEN],
    acked: bool,
}

#[derive(Default)]
struct LedgerState {
    seals: BTreeMap<u64, Seal>,
    /// Sorted, disjoint ranges of block indices whose tags were dropped.
    forgotten: Vec<Range<u64>>,
}

impl LedgerState {
    fn is_forgotten(&self, idx: u64) -> bool {
        let pos = self.forgotten.partition_point(|r| r.end <= idx);
        self.forgotten.get(pos).is_some_and(|r| r.contains(&idx))
    }

    fn forget(&mut self, idx: u64) {
        let pos = self.forgotten.partition_point(|r| r.end < idx);
        if let Some(r) = self.forgotten.get_mut(pos)
            && r.start <= idx + 1
            && idx <= r.end
        {
            r.start = r.start.min(idx);
            r.end = r.end.max(idx + 1);
            if let Some(next) = self.forgotten.get(pos + 1).cloned()
                && next.start <= self.forgotten[pos].end
            {
                self.forgotten[pos].end = self.forgotten[pos].end.max(next.end);
                self.forgotten.remove(pos + 1);
            }
            return;
        }
        self.forgotten.insert(pos, idx..idx + 1);
    }
}

/// Per-session record of the tag each block was first sealed with (see module docs).
pub(crate) struct NonceLedger {
    block_cap: usize,
    state: Mutex<LedgerState>,
}

impl NonceLedger {
    /// Blocks whose tags are kept before acknowledged ones are dropped (1 GiB of plaintext,
    /// a few hundred KiB of memory).
    pub(crate) const DEFAULT_BLOCK_CAP: usize = 16 * 1024;

    pub(crate) fn new(block_cap: usize) -> Self {
        Self {
            block_cap: block_cap.max(1),
            state: Mutex::new(LedgerState::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, LedgerState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Record the tag of block `idx`, or check it against the tag recorded by an earlier
    /// attempt. Must be called before the block's ciphertext leaves the encryptor.
    pub(crate) fn check_or_record(&self, idx: u64, tag: &[u8]) -> Result<()> {
        let tag: [u8; TAG_LEN] = tag
            .try_into()
            .map_err(|_| Error::protocol("AEAD tag has unexpected length"))?;
        let mut st = self.lock();
        if let Some(prev) = st.seals.get(&idx) {
            if prev.tag == tag {
                return Ok(());
            }
            return Err(Error::source_mutated(format!(
                "source changed between upload attempts: encrypted block {idx} would differ from \
                 the copy already sent under the same nonce, so it was not sent"
            )));
        }
        if st.is_forgotten(idx) {
            return Err(Error::session_expired(format!(
                "cannot re-check encrypted block {idx} of this upload session; restarting the \
                 upload with a fresh nonce"
            )));
        }
        st.seals.insert(idx, Seal { tag, acked: false });
        Ok(())
    }

    /// Mark `blocks` as accepted by the provider, then trim the ledger to its cap by dropping
    /// the lowest acknowledged blocks (blocks still in flight are always kept).
    pub(crate) fn ack(&self, blocks: Range<u64>) {
        let mut st = self.lock();
        for (_, seal) in st.seals.range_mut(blocks) {
            seal.acked = true;
        }
        if st.seals.len() <= self.block_cap {
            return;
        }
        let target = self.block_cap - self.block_cap / 4;
        let excess = st.seals.len() - target;
        let victims: Vec<u64> = st
            .seals
            .iter()
            .filter(|(_, s)| s.acked)
            .map(|(idx, _)| *idx)
            .take(excess)
            .collect();
        for idx in victims {
            st.seals.remove(&idx);
            st.forget(idx);
        }
    }

    #[cfg(test)]
    pub(crate) fn tracked_blocks(&self) -> usize {
        self.lock().seals.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_tag_passes_different_tag_fails_as_source_mutated() {
        let l = NonceLedger::new(8);
        l.check_or_record(3, &[1; 16]).unwrap();
        l.check_or_record(3, &[1; 16]).unwrap();
        let err = l.check_or_record(3, &[2; 16]).unwrap_err();
        assert!(err.is_source_mutated(), "{err}");
        l.check_or_record(4, &[2; 16]).unwrap();
    }

    #[test]
    fn cap_drops_only_acknowledged_blocks_and_forgotten_blocks_fail_closed() {
        let l = NonceLedger::new(8);
        for i in 0..8 {
            l.check_or_record(i, &[i as u8; 16]).unwrap();
        }
        l.ack(0..4);
        // In-flight blocks beyond the cap are never dropped.
        for i in 8..12 {
            l.check_or_record(i, &[i as u8; 16]).unwrap();
        }
        l.ack(8..8);
        assert_eq!(l.tracked_blocks(), 8, "dropped the 4 acknowledged blocks");
        for i in 0..4 {
            let err = l.check_or_record(i, &[i as u8; 16]).unwrap_err();
            assert_eq!(err.retry, rship_core::RetryClass::SessionExpired, "{err}");
        }
        for i in 4..12 {
            l.check_or_record(i, &[i as u8; 16]).unwrap();
        }
    }

    #[test]
    fn forgotten_ranges_merge() {
        let mut st = LedgerState::default();
        for i in [5, 3, 4, 10, 6, 11, 0] {
            st.forget(i);
        }
        assert_eq!(st.forgotten, vec![0..1, 3..7, 10..12]);
        for i in [0, 3, 4, 5, 6, 10, 11] {
            assert!(st.is_forgotten(i), "{i}");
        }
        for i in [1, 2, 7, 9, 12] {
            assert!(!st.is_forgotten(i), "{i}");
        }
        st.forget(1);
        st.forget(2);
        assert_eq!(st.forgotten, vec![0..7, 10..12]);
    }
}
