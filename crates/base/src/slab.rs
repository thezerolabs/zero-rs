//! A table of values with stable keys that are never confused after reuse.

/// A key into a [`Slab`]: a slot number and the slot's generation.
///
/// A key stops matching once its value is removed, even if the slot is used
/// again, so a late message for a closed connection cannot reach the
/// connection that took its place.
pub type Key = u64;

fn make(index: u32, generation: u32) -> Key {
    ((generation as u64) << 32) | index as u64
}

/// The slot number in `key`. A table that can hold only a small number for
/// a value, such as a poll's token, can hold this and get the key back with
/// [`Slab::key_at`].
pub fn slot(key: Key) -> u32 {
    key as u32
}

enum Entry<T> {
    Full {
        generation: u32,
        value: T,
    },
    Free {
        generation: u32,
        next: u32,
    },
    /// A slot whose generation reached the end of what a key can count. It
    /// is never handed out again, so a key from before cannot name a later
    /// value.
    Retired,
}

const NONE: u32 = u32::MAX;

/// A bounded table of values addressed by [`Key`].
pub struct Slab<T> {
    entries: Vec<Entry<T>>,
    free: u32,
    len: usize,
    /// Slots that are retired. They count against the limit, so no slot
    /// number passes it.
    retired: usize,
    limit: usize,
}

impl<T> Slab<T> {
    /// A table that holds at most `limit` values.
    pub fn new(limit: usize) -> Slab<T> {
        Slab {
            entries: Vec::new(),
            free: NONE,
            len: 0,
            retired: 0,
            limit: limit.min(NONE as usize - 1),
        }
    }

    /// The number of values held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the table is at its limit. A slot that has been used as often
    /// as its generation can count is retired for good, and counts here as
    /// if it held a value.
    pub fn is_full(&self) -> bool {
        self.len + self.retired >= self.limit
    }

    /// Stores a value and returns its key, or hands the value back if the
    /// table is full.
    pub fn insert(&mut self, value: T) -> Result<Key, T> {
        if self.is_full() {
            return Err(value);
        }
        let key = self.next_key();
        self.put(key, value);
        Ok(key)
    }

    /// Stores the value `make_value` builds from the key it will get. Returns
    /// `None`, without calling `make_value`, if the table is full.
    pub fn insert_with(&mut self, make_value: impl FnOnce(Key) -> T) -> Option<Key> {
        if self.is_full() {
            return None;
        }
        let key = self.next_key();
        let value = make_value(key);
        self.put(key, value);
        Some(key)
    }

    /// The key the next insert will get, or `None` if the table is full. A
    /// value that has to know its key, and whose making can fail, can be
    /// made with it before it is stored.
    pub fn vacant_key(&self) -> Option<Key> {
        (!self.is_full()).then(|| self.next_key())
    }

    /// The key the next insert will get.
    fn next_key(&self) -> Key {
        if self.free != NONE {
            match &self.entries[self.free as usize] {
                Entry::Free { generation, .. } => make(self.free, *generation),
                Entry::Full { .. } | Entry::Retired => {
                    unreachable!("free list points at a slot that is not free")
                }
            }
        } else {
            make(self.entries.len() as u32, 0)
        }
    }

    fn put(&mut self, key: Key, value: T) {
        let index = key as u32;
        let generation = (key >> 32) as u32;
        self.len += 1;
        if (index as usize) < self.entries.len() {
            if let Entry::Free { next, .. } = self.entries[index as usize] {
                self.free = next;
            }
            self.entries[index as usize] = Entry::Full { generation, value };
        } else {
            self.entries.push(Entry::Full { generation, value });
        }
    }

    /// The value for `key`, if it is still there.
    pub fn get(&self, key: Key) -> Option<&T> {
        match self.entries.get(key as u32 as usize) {
            Some(Entry::Full { generation, value }) if *generation == (key >> 32) as u32 => {
                Some(value)
            }
            _ => None,
        }
    }

    /// The value for `key`, if it is still there.
    pub fn get_mut(&mut self, key: Key) -> Option<&mut T> {
        match self.entries.get_mut(key as u32 as usize) {
            Some(Entry::Full { generation, value }) if *generation == (key >> 32) as u32 => {
                Some(value)
            }
            _ => None,
        }
    }

    /// The key of the value in slot `slot`, if the slot holds one.
    pub fn key_at(&self, slot: u32) -> Option<Key> {
        match self.entries.get(slot as usize) {
            Some(Entry::Full { generation, .. }) => Some(make(slot, *generation)),
            _ => None,
        }
    }

    /// Whether `key` still names a value.
    pub fn contains(&self, key: Key) -> bool {
        self.get(key).is_some()
    }

    /// Removes and returns the value for `key`.
    pub fn remove(&mut self, key: Key) -> Option<T> {
        let index = key as u32;
        match self.entries.get(index as usize) {
            Some(Entry::Full { generation, .. }) if *generation == (key >> 32) as u32 => {}
            _ => return None,
        }
        let generation = (key >> 32) as u32;
        let emptied = match generation.checked_add(1) {
            Some(generation) => {
                let free = Entry::Free {
                    generation,
                    next: self.free,
                };
                self.free = index;
                free
            }
            None => {
                self.retired += 1;
                Entry::Retired
            }
        };
        let old = std::mem::replace(&mut self.entries[index as usize], emptied);
        self.len -= 1;
        match old {
            Entry::Full { value, .. } => Some(value),
            Entry::Free { .. } | Entry::Retired => unreachable!("checked above"),
        }
    }

    /// The keys of every value held, in slot order.
    pub fn keys(&self) -> Vec<Key> {
        self.iter().map(|(k, _)| k).collect()
    }

    /// Every key and value, in slot order.
    pub fn iter(&self) -> impl Iterator<Item = (Key, &T)> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| match e {
                Entry::Full { generation, value } => Some((make(i as u32, *generation), value)),
                Entry::Free { .. } | Entry::Retired => None,
            })
    }

    /// Every key and value, in slot order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (Key, &mut T)> {
        self.entries
            .iter_mut()
            .enumerate()
            .filter_map(|(i, e)| match e {
                Entry::Full { generation, value } => Some((make(i as u32, *generation), value)),
                Entry::Free { .. } | Entry::Retired => None,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_do_not_survive_removal() {
        let mut slab = Slab::new(2);
        let a = slab.insert("a").unwrap();
        let b = slab.insert("b").unwrap();
        assert_eq!(slab.insert("c"), Err("c"));
        assert!(slab.is_full());
        assert_eq!(slab.get(a), Some(&"a"));
        assert_eq!(slab.remove(a), Some("a"));
        assert_eq!(slab.remove(a), None);
        assert_eq!(slab.get(a), None);
        let c = slab.insert("c").unwrap();
        assert_ne!(a, c, "a reused slot gets a new key");
        assert_eq!(a as u32, c as u32, "the slot is reused");
        assert_eq!(slab.get(a), None);
        assert_eq!(slab.get(c), Some(&"c"));
        assert_eq!(slab.len(), 2);
        assert_eq!(slab.keys(), vec![c, b]);
        *slab.get_mut(b).unwrap() = "B";
        assert_eq!(
            slab.iter().map(|(_, v)| *v).collect::<Vec<_>>(),
            vec!["c", "B"]
        );
    }

    #[test]
    fn a_slot_number_leads_to_the_key_its_slot_holds_now() {
        let mut slab = Slab::new(2);
        let promised = slab.vacant_key().unwrap();
        let a = slab.insert("a").unwrap();
        assert_eq!(a, promised);
        assert_eq!(slab.key_at(slot(a)), Some(a));
        assert_eq!(slab.key_at(slot(a) + 1), None, "a slot never used");
        slab.remove(a);
        assert_eq!(slab.key_at(slot(a)), None, "a slot emptied");
        let promised = slab.vacant_key().unwrap();
        let b = slab.insert("b").unwrap();
        assert_eq!(b, promised);
        assert_eq!(slot(b), slot(a));
        assert_eq!(slab.key_at(slot(a)), Some(b), "the new value's key");
        slab.insert("c").unwrap();
        assert_eq!(slab.vacant_key(), None, "full");
    }

    #[test]
    fn insert_with_sees_its_own_key() {
        let mut slab = Slab::new(8);
        let k = slab.insert_with(|k| k).unwrap();
        assert_eq!(slab.get(k), Some(&k));
        slab.remove(k);
        let k2 = slab.insert_with(|k| k).unwrap();
        assert_eq!(slab.get(k2), Some(&k2));
        assert_ne!(k, k2);
    }

    #[test]
    fn a_slot_used_as_often_as_a_generation_can_count_is_never_handed_out_again() {
        let mut slab = Slab::new(2);
        let old = slab.insert("old").unwrap();
        slab.remove(old);
        // Make the slot look as if it had been used 2^32 - 1 times.
        match &mut slab.entries[slot(old) as usize] {
            Entry::Free { generation, .. } => *generation = u32::MAX,
            _ => unreachable!("the slot was just emptied"),
        }
        let last = slab.insert("last").unwrap();
        assert_eq!(slot(last), slot(old));
        assert_eq!((last >> 32) as u32, u32::MAX);
        assert_eq!(slab.remove(last), Some("last"));
        assert_eq!(slab.get(last), None);
        let next = slab.insert("next").unwrap();
        assert_ne!(
            slot(next),
            slot(old),
            "a slot at the end of its counting is retired"
        );
        assert_eq!(
            slab.get(old),
            None,
            "a key that is 2^32 uses old must not name the value that took the slot"
        );
        assert_eq!(slab.get(next), Some(&"next"));
        assert_eq!(slab.len(), 1);
        assert!(slab.is_full(), "a retired slot counts against the limit");
        assert_eq!(slab.insert("more"), Err("more"));
        assert_eq!(slab.keys(), vec![next]);
        assert_eq!(slab.key_at(slot(old)), None);
        assert_eq!(slab.remove(old), None);
    }

    #[test]
    fn a_retired_slot_leaves_the_free_list_and_the_counts_right() {
        let mut slab = Slab::new(4);
        let keys: Vec<Key> = (0..3).map(|i| slab.insert(i).unwrap()).collect();
        // Slot 1 is about to end its generations; slots 0 and 2 are freed first,
        // so the free list holds other slots when it is retired.
        match &mut slab.entries[slot(keys[1]) as usize] {
            Entry::Full { generation, .. } => *generation = u32::MAX,
            _ => unreachable!(),
        }
        let doomed = slab.key_at(slot(keys[1])).unwrap();
        slab.remove(keys[0]);
        slab.remove(keys[2]);
        assert_eq!(slab.remove(doomed), Some(1));
        assert_eq!(slab.len(), 0);
        assert!(!slab.is_full());
        // Three slots are free or retired in a table of four: the retired one
        // is never handed out, so three inserts fill what is left.
        let mut slots = Vec::new();
        for i in 0..3 {
            slots.push(slot(slab.insert(i).unwrap()));
        }
        slots.sort_unstable();
        assert_eq!(slots, vec![0, 2, 3]);
        assert!(slab.is_full());
        assert_eq!(slab.len(), 3);
        assert_eq!(slab.insert(9), Err(9));
        assert_eq!(slab.vacant_key(), None);
        assert_eq!(slab.keys().len(), 3);
        assert_eq!(slab.get(doomed), None);
    }
}
