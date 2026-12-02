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
}
