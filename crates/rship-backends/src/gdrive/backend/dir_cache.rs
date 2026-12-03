//! Bounded `O(1)` in-memory LRU directory cache with lightweight adjacency indexes
//! for `O(affected_subtree)` cascading invalidation.

use std::collections::{HashMap, HashSet, VecDeque};

/// Default L0 in-process directory cache capacity.
pub(super) const L0_DIR_CACHE_CAPACITY: usize = 16_384;

struct LruSlot {
    parent_id: String,
    name: String,
    folder_id: String,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Bounded `(parent_id, name) -> folder_id` LRU cache maintaining `parent_id -> slots`
/// and `folder_id -> slots` adjacency indexes so invalidating a folder ID cascades to
/// its cached descendants without linearly scanning the full 16,384-entry map.
pub(super) struct IndexedDirLru {
    cap: usize,
    slots: Vec<Option<LruSlot>>,
    free: Vec<usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
    by_key: HashMap<(String, String), usize>,
    by_parent: HashMap<String, HashSet<usize>>,
    by_folder: HashMap<String, HashSet<usize>>,
}

impl IndexedDirLru {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            slots: Vec::new(),
            free: Vec::new(),
            head: None,
            tail: None,
            by_key: HashMap::new(),
            by_parent: HashMap::new(),
            by_folder: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_key.len()
    }

    pub(super) fn get(&mut self, parent_id: &str, name: &str) -> Option<String> {
        let idx = *self
            .by_key
            .get(&(parent_id.to_string(), name.to_string()))?;
        self.move_to_head(idx);
        self.slots[idx].as_ref().map(|s| s.folder_id.clone())
    }

    pub(super) fn insert(&mut self, parent_id: &str, name: &str, folder_id: &str) {
        let key = (parent_id.to_string(), name.to_string());
        if let Some(&idx) = self.by_key.get(&key) {
            let old_folder = self.slots[idx]
                .as_ref()
                .expect("indexed slot must be occupied")
                .folder_id
                .clone();
            if old_folder != folder_id {
                self.remove_from_folder_index(&old_folder, idx);
                self.by_folder
                    .entry(folder_id.to_string())
                    .or_default()
                    .insert(idx);
                if let Some(slot) = self.slots[idx].as_mut() {
                    slot.folder_id = folder_id.to_string();
                }
            }
            self.move_to_head(idx);
            return;
        }

        if self.by_key.len() >= self.cap
            && let Some(evict_idx) = self.tail
        {
            self.remove_slot(evict_idx);
        }

        let slot = LruSlot {
            parent_id: parent_id.to_string(),
            name: name.to_string(),
            folder_id: folder_id.to_string(),
            prev: None,
            next: None,
        };
        let idx = if let Some(reused) = self.free.pop() {
            self.slots[reused] = Some(slot);
            reused
        } else {
            let next_idx = self.slots.len();
            self.slots.push(Some(slot));
            next_idx
        };

        self.by_key.insert(key, idx);
        self.by_parent
            .entry(parent_id.to_string())
            .or_default()
            .insert(idx);
        self.by_folder
            .entry(folder_id.to_string())
            .or_default()
            .insert(idx);
        self.push_head(idx);
    }

    /// Evict every cached entry whose `parent_id` or `folder_id` belongs to the
    /// descendant subtree rooted at `file_id` (inclusive).
    pub(super) fn invalidate_subtree(&mut self, file_id: &str) {
        let mut to_evict_ids: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<String> = VecDeque::new();
        queue.push_back(file_id.to_string());

        while let Some(cur) = queue.pop_front() {
            if !to_evict_ids.insert(cur.clone()) {
                continue;
            }
            if let Some(child_slots) = self.by_parent.get(&cur) {
                for &slot_idx in child_slots {
                    if let Some(slot) = self.slots[slot_idx].as_ref()
                        && !to_evict_ids.contains(&slot.folder_id)
                    {
                        queue.push_back(slot.folder_id.clone());
                    }
                }
            }
        }

        let mut slots_to_remove: HashSet<usize> = HashSet::new();
        for id in &to_evict_ids {
            if let Some(indices) = self.by_parent.get(id) {
                slots_to_remove.extend(indices.iter().copied());
            }
            if let Some(indices) = self.by_folder.get(id) {
                slots_to_remove.extend(indices.iter().copied());
            }
        }
        for idx in slots_to_remove {
            self.remove_slot(idx);
        }
    }

    fn push_head(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(slot) = self.slots[idx].as_mut() {
            slot.prev = None;
            slot.next = old_head;
        }
        if let Some(h) = old_head
            && let Some(h_slot) = self.slots[h].as_mut()
        {
            h_slot.prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn unlink(&mut self, idx: usize) {
        let (prev, next) = match self.slots[idx].as_mut() {
            Some(slot) => {
                let p = slot.prev.take();
                let n = slot.next.take();
                (p, n)
            }
            None => return,
        };
        if let Some(p) = prev {
            if let Some(p_slot) = self.slots[p].as_mut() {
                p_slot.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            if let Some(n_slot) = self.slots[n].as_mut() {
                n_slot.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn move_to_head(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_head(idx);
    }

    fn remove_from_parent_index(&mut self, parent_id: &str, idx: usize) {
        if let Some(set) = self.by_parent.get_mut(parent_id) {
            set.remove(&idx);
            if set.is_empty() {
                self.by_parent.remove(parent_id);
            }
        }
    }

    fn remove_from_folder_index(&mut self, folder_id: &str, idx: usize) {
        if let Some(set) = self.by_folder.get_mut(folder_id) {
            set.remove(&idx);
            if set.is_empty() {
                self.by_folder.remove(folder_id);
            }
        }
    }

    fn remove_slot(&mut self, idx: usize) {
        self.unlink(idx);
        let Some(slot) = self.slots[idx].take() else {
            return;
        };
        self.by_key.remove(&(slot.parent_id.clone(), slot.name));
        self.remove_from_parent_index(&slot.parent_id, idx);
        self.remove_from_folder_index(&slot.folder_id, idx);
        self.free.push(idx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_least_recently_used_without_flushing_hot_entries() {
        let mut lru = IndexedDirLru::new(3);
        lru.insert("root", "a", "id-a");
        lru.insert("root", "b", "id-b");
        lru.insert("root", "c", "id-c");
        assert_eq!(lru.len(), 3);

        // Touch `a` so `b` becomes the LRU victim.
        assert_eq!(lru.get("root", "a").as_deref(), Some("id-a"));

        lru.insert("root", "d", "id-d");
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.get("root", "b"), None, "LRU entry `b` must be evicted");
        assert_eq!(lru.get("root", "a").as_deref(), Some("id-a"));
        assert_eq!(lru.get("root", "c").as_deref(), Some("id-c"));
        assert_eq!(lru.get("root", "d").as_deref(), Some("id-d"));
    }

    #[test]
    fn overwrite_updates_folder_index_and_promotes_to_mru() {
        let mut lru = IndexedDirLru::new(2);
        lru.insert("root", "a", "id-a-old");
        lru.insert("root", "b", "id-b");

        // Overwrite `a` with a new ID — promotes `a` so `b` is now LRU.
        lru.insert("root", "a", "id-a-new");
        assert_eq!(lru.len(), 2);
        assert_eq!(lru.get("root", "a").as_deref(), Some("id-a-new"));

        // Invalidating the old ID must NOT touch the overwritten `a -> id-a-new` entry.
        lru.invalidate_subtree("id-a-old");
        assert_eq!(lru.get("root", "a").as_deref(), Some("id-a-new"));

        // Inserting `c` evicts `b`, keeping `a`.
        lru.insert("root", "c", "id-c");
        assert_eq!(lru.get("root", "b"), None);
        assert_eq!(lru.get("root", "a").as_deref(), Some("id-a-new"));
    }

    #[test]
    fn invalidate_subtree_cascades_descendants_and_handles_cycles_without_touching_siblings() {
        let mut lru = IndexedDirLru::new(16);
        lru.insert("root", "records", "id-rec");
        lru.insert("id-rec", "2026", "id-2026");
        lru.insert("id-2026", "12", "id-12");
        // Synthetic cycle edge (e.g. shortcut loop) to verify BFS terminates cleanly.
        lru.insert("id-12", "loop", "id-rec");
        // Unrelated live sibling subtree must remain intact.
        lru.insert("root", "photos", "id-photos");
        lru.insert("id-photos", "2026", "id-photos-2026");

        lru.invalidate_subtree("id-rec");
        assert_eq!(lru.get("root", "records"), None);
        assert_eq!(lru.get("id-rec", "2026"), None);
        assert_eq!(lru.get("id-2026", "12"), None);
        assert_eq!(lru.get("id-12", "loop"), None);
        assert_eq!(lru.get("root", "photos").as_deref(), Some("id-photos"));
        assert_eq!(
            lru.get("id-photos", "2026").as_deref(),
            Some("id-photos-2026")
        );
        assert_eq!(lru.len(), 2);
    }

    struct RefDirLru {
        cap: usize,
        tick: u64,
        map: HashMap<(String, String), (String, u64)>,
        order: std::collections::BTreeMap<u64, (String, String)>,
        by_parent: HashMap<String, HashSet<(String, String)>>,
        by_folder: HashMap<String, HashSet<(String, String)>>,
    }

    impl RefDirLru {
        fn new(cap: usize) -> Self {
            Self {
                cap: cap.max(1),
                tick: 0,
                map: HashMap::new(),
                order: std::collections::BTreeMap::new(),
                by_parent: HashMap::new(),
                by_folder: HashMap::new(),
            }
        }

        fn len(&self) -> usize {
            self.map.len()
        }

        fn remove_key(&mut self, key: &(String, String)) {
            if let Some((folder_id, old_tick)) = self.map.remove(key) {
                self.order.remove(&old_tick);
                if let Some(set) = self.by_parent.get_mut(&key.0) {
                    set.remove(key);
                    if set.is_empty() {
                        self.by_parent.remove(&key.0);
                    }
                }
                if let Some(set) = self.by_folder.get_mut(&folder_id) {
                    set.remove(key);
                    if set.is_empty() {
                        self.by_folder.remove(&folder_id);
                    }
                }
            }
        }

        fn get(&mut self, parent_id: &str, name: &str) -> Option<String> {
            let key = (parent_id.to_string(), name.to_string());
            let (folder_id, old_tick) = self.map.get(&key)?.clone();
            self.order.remove(&old_tick);
            self.tick += 1;
            let t = self.tick;
            self.map.insert(key.clone(), (folder_id.clone(), t));
            self.order.insert(t, key);
            Some(folder_id)
        }

        fn insert(&mut self, parent_id: &str, name: &str, folder_id: &str) {
            let key = (parent_id.to_string(), name.to_string());
            if self.map.contains_key(&key) {
                self.remove_key(&key);
            } else if self.map.len() >= self.cap
                && let Some((_, oldest_key)) = self.order.pop_first()
            {
                self.remove_key(&oldest_key);
            }
            self.tick += 1;
            let t = self.tick;
            self.map.insert(key.clone(), (folder_id.to_string(), t));
            self.order.insert(t, key.clone());
            self.by_parent
                .entry(parent_id.to_string())
                .or_default()
                .insert(key.clone());
            self.by_folder
                .entry(folder_id.to_string())
                .or_default()
                .insert(key);
        }

        fn invalidate_subtree(&mut self, file_id: &str) {
            let mut to_evict: HashSet<String> = HashSet::new();
            let mut q: VecDeque<String> = VecDeque::new();
            q.push_back(file_id.to_string());
            while let Some(cur) = q.pop_front() {
                if !to_evict.insert(cur.clone()) {
                    continue;
                }
                if let Some(keys) = self.by_parent.get(&cur) {
                    for key in keys {
                        if let Some((child_folder, _)) = self.map.get(key)
                            && !to_evict.contains(child_folder)
                        {
                            q.push_back(child_folder.clone());
                        }
                    }
                }
            }
            let mut keys_to_remove: Vec<(String, String)> = Vec::new();
            for id in &to_evict {
                if let Some(keys) = self.by_parent.get(id) {
                    keys_to_remove.extend(keys.iter().cloned());
                }
                if let Some(keys) = self.by_folder.get(id) {
                    keys_to_remove.extend(keys.iter().cloned());
                }
            }
            for key in keys_to_remove {
                self.remove_key(&key);
            }
        }
    }

    fn assert_lru_internal_invariants(lru: &IndexedDirLru, model: &RefDirLru) {
        let occupied = lru.slots.iter().filter(|s| s.is_some()).count();
        assert_eq!(occupied, lru.by_key.len(), "occupied slots != by_key.len()");
        assert_eq!(lru.len(), model.len(), "sut len != model len");
        assert!(occupied <= lru.cap, "occupied exceeded cap");
        assert_eq!(
            occupied + lru.free.len(),
            lru.slots.len(),
            "occupied + free != slots.len()"
        );

        let mut free_seen = HashSet::with_capacity(lru.free.len());
        for &idx in &lru.free {
            assert!(free_seen.insert(idx), "duplicate free slot index {idx}");
            assert!(lru.slots[idx].is_none(), "free slot {idx} is occupied");
        }

        // Walk doubly-linked list head -> tail and check exact MRU..=LRU order against model.
        let mut forward: Vec<(String, String, String)> = Vec::with_capacity(occupied);
        let mut cur = lru.head;
        let mut prev: Option<usize> = None;
        let mut visited = HashSet::with_capacity(occupied);
        while let Some(idx) = cur {
            assert!(visited.insert(idx), "cycle in LRU doubly-linked list");
            let slot = lru.slots[idx]
                .as_ref()
                .expect("linked-list node must be occupied");
            assert_eq!(slot.prev, prev, "broken prev pointer at slot {idx}");
            assert_eq!(
                lru.by_key.get(&(slot.parent_id.clone(), slot.name.clone())),
                Some(&idx),
                "by_key mismatch at slot {idx}"
            );
            forward.push((
                slot.parent_id.clone(),
                slot.name.clone(),
                slot.folder_id.clone(),
            ));
            prev = Some(idx);
            cur = slot.next;
        }
        assert_eq!(prev, lru.tail, "tail pointer mismatch");
        assert_eq!(forward.len(), occupied, "list walk missed occupied slots");

        let expected_order: Vec<(String, String, String)> = model
            .order
            .values()
            .rev()
            .map(|k| {
                let (fid, _) = &model.map[k];
                (k.0.clone(), k.1.clone(), fid.clone())
            })
            .collect();
        assert_eq!(
            forward, expected_order,
            "MRU->LRU order diverged from model"
        );

        // Rebuild adjacency indexes from occupied slots and compare exact equality.
        let mut expected_parent: HashMap<String, HashSet<usize>> = HashMap::new();
        let mut expected_folder: HashMap<String, HashSet<usize>> = HashMap::new();
        for (idx, slot) in lru.slots.iter().enumerate() {
            if let Some(s) = slot {
                expected_parent
                    .entry(s.parent_id.clone())
                    .or_default()
                    .insert(idx);
                expected_folder
                    .entry(s.folder_id.clone())
                    .or_default()
                    .insert(idx);
            }
        }
        assert_eq!(lru.by_parent, expected_parent, "by_parent index drifted");
        assert_eq!(lru.by_folder, expected_folder, "by_folder index drifted");
    }

    #[test]
    fn phase5_indexed_dir_lru_16384_capacity_100k_ops_model_check_and_cleanup() {
        const TOTAL_OPS: usize = 120_000;
        let mut lru = IndexedDirLru::new(L0_DIR_CACHE_CAPACITY);
        let mut model = RefDirLru::new(L0_DIR_CACHE_CAPACITY);

        let mut rng: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_u64 = || -> u64 {
            rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        // Pre-allocate parent/name/folder pools wide enough to overflow 16,384 by >5x while
        // still producing deep subtrees, overwrites, hot-key hits, and occasional cycles.
        let num_parents = 4_096usize;
        let num_names = 16usize;
        let parents: Vec<String> = (0..num_parents).map(|i| format!("d{i}")).collect();
        let names: Vec<String> = (0..num_names).map(|i| format!("sub_{i}")).collect();

        let mut reached_full = false;
        let mut inserts_after_full = 0usize;

        for step in 0..TOTAL_OPS {
            let roll = next_u64() % 100;
            if roll < 70 {
                // Insert (new key or overwrite of existing key).
                let p_idx = (next_u64() as usize) % num_parents;
                let n_idx = (next_u64() as usize) % num_names;
                // Bias folder IDs into the parent ID space so multi-level subtrees & cycles form.
                let f_id = if next_u64().is_multiple_of(5) {
                    parents[(next_u64() as usize) % num_parents].clone()
                } else {
                    format!("f{}", (next_u64() as usize) % (L0_DIR_CACHE_CAPACITY * 4))
                };

                let before = lru.len();
                lru.insert(&parents[p_idx], &names[n_idx], &f_id);
                model.insert(&parents[p_idx], &names[n_idx], &f_id);
                let after = lru.len();

                // Strict no-flush-cliff invariant: an insert NEVER drops cache size abruptly.
                assert!(
                    after >= before && after <= before + 1 && after <= L0_DIR_CACHE_CAPACITY,
                    "flush cliff or cap violation on insert at step {step}: before={before}, after={after}"
                );
                if after == L0_DIR_CACHE_CAPACITY {
                    reached_full = true;
                    if before == L0_DIR_CACHE_CAPACITY {
                        inserts_after_full += 1;
                    }
                }
                assert_eq!(
                    after,
                    model.len(),
                    "len mismatch after insert at step {step}"
                );
            } else if roll < 98 {
                // Get (mix of hits and misses).
                let p_idx = (next_u64() as usize) % num_parents;
                let n_idx = (next_u64() as usize) % num_names;
                let got = lru.get(&parents[p_idx], &names[n_idx]);
                let exp = model.get(&parents[p_idx], &names[n_idx]);
                assert_eq!(got, exp, "get mismatch at step {step}");
            } else {
                // Cascading subtree invalidation.
                let target = if next_u64().is_multiple_of(2) {
                    parents[(next_u64() as usize) % num_parents].clone()
                } else {
                    format!("f{}", (next_u64() as usize) % (L0_DIR_CACHE_CAPACITY * 4))
                };
                lru.invalidate_subtree(&target);
                model.invalidate_subtree(&target);
                assert_eq!(
                    lru.len(),
                    model.len(),
                    "len mismatch after invalidate_subtree({target}) at step {step}"
                );
            }

            if (step + 1) % 20_000 == 0 {
                assert_lru_internal_invariants(&lru, &model);
            }
        }

        assert!(
            reached_full && inserts_after_full > 10_000,
            "stress test must saturate 16,384 cap and churn heavily after full (reached_full={reached_full}, inserts_after_full={inserts_after_full})"
        );
        assert_lru_internal_invariants(&lru, &model);

        // Drain everything via subtree invalidations and verify every internal index & free list.
        let remaining_parents: Vec<String> = lru.by_parent.keys().cloned().collect();
        for pid in remaining_parents {
            lru.invalidate_subtree(&pid);
            model.invalidate_subtree(&pid);
        }
        assert_eq!(lru.len(), 0);
        assert_eq!(model.len(), 0);
        assert!(
            lru.by_key.is_empty(),
            "by_key must be empty after full drain"
        );
        assert!(
            lru.by_parent.is_empty(),
            "by_parent must be empty after full drain"
        );
        assert!(
            lru.by_folder.is_empty(),
            "by_folder must be empty after full drain"
        );
        assert!(lru.head.is_none() && lru.tail.is_none());
        assert!(
            lru.slots.iter().all(Option::is_none),
            "every slot must be None after full drain"
        );
        assert_eq!(
            lru.free.len(),
            lru.slots.len(),
            "every allocated slot must be back in free list"
        );
        assert_lru_internal_invariants(&lru, &model);

        // Re-inserting after full drain reuses free slots without growing `slots.len()`.
        let slots_before_reuse = lru.slots.len();
        for i in 0..64 {
            let name = format!("reuse_{i}");
            let fid = format!("rf_{i}");
            lru.insert("root", &name, &fid);
            model.insert("root", &name, &fid);
        }
        assert_eq!(lru.slots.len(), slots_before_reuse);
        assert_lru_internal_invariants(&lru, &model);
    }
}
