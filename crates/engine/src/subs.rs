//! Who is subscribed to which key.

#[cfg(test)]
use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap};
use std::hash::{BuildHasher, Hash};

use bytes::Bytes;
use zr_core::{Lsn, PartitionRule};

/// Sentinel for an absent slot or bucket index.
const NONE: u32 = u32::MAX;

/// Slot count above which a sparse [`Many`] table compacts its backing vectors.
const COMPACT_FLOOR: usize = 64;

/// A single subscriber entry in [`Many::slots`].
///
/// When `token` is `Some`, `prev` and `next` form an intrusive doubly-linked
/// list in subscription (FIFO) order. When `token` is `None`, `next` links the
/// slot into the free list.
struct Slot<T> {
    token: Option<T>,
    caller: Option<Bytes>,
    gate: Lsn,
    hash: u64,
    prev: u32,
    next: u32,
}

/// Compact O(1) ordered subscriber set for a key with two or more subscribers.
///
/// Stores each token once in a contiguous slot vector and indexes it from a
/// power-of-two open-addressing bucket table (load factor at most 0.5) using
/// backward-shift deletion so tombstones never accumulate.
struct Many<T> {
    slots: Vec<Slot<T>>,
    buckets: Vec<u32>,
    head: u32,
    tail: u32,
    free_head: u32,
    len: u32,
}

#[cfg(test)]
#[derive(Default)]
struct CompareStats {
    eq: Cell<u64>,
    probes: Cell<u64>,
}

#[cfg(test)]
impl CompareStats {
    fn reset(&self) {
        self.eq.set(0);
        self.probes.set(0);
    }

    #[inline]
    fn eq(&self) {
        self.eq.set(self.eq.get() + 1);
    }

    #[inline]
    fn probe(&self) {
        self.probes.set(self.probes.get() + 1);
    }
}

/// Inserts `slot_idx` (whose token hashed to `hash`) into an open-addressing
/// bucket array that is guaranteed to have at least one [`NONE`] entry.
#[inline]
fn insert_bucket(buckets: &mut [u32], slot_idx: u32, hash: u64) {
    let mask = buckets.len() - 1;
    let mut pos = (hash as usize) & mask;
    while buckets[pos] != NONE {
        pos = (pos + 1) & mask;
    }
    buckets[pos] = slot_idx;
}

impl<T: Eq> Many<T> {
    #[allow(clippy::too_many_arguments)]
    fn from_two(
        t1: T,
        g1: Lsn,
        c1: Option<Bytes>,
        h1: u64,
        t2: T,
        g2: Lsn,
        c2: Option<Bytes>,
        h2: u64,
    ) -> Many<T> {
        let slots = vec![
            Slot {
                token: Some(t1),
                caller: c1,
                gate: g1,
                hash: h1,
                prev: NONE,
                next: 1,
            },
            Slot {
                token: Some(t2),
                caller: c2,
                gate: g2,
                hash: h2,
                prev: 0,
                next: NONE,
            },
        ];
        let mut buckets = vec![NONE; 4];
        insert_bucket(&mut buckets, 0, h1);
        insert_bucket(&mut buckets, 1, h2);
        Many {
            slots,
            buckets,
            head: 0,
            tail: 1,
            free_head: NONE,
            len: 2,
        }
    }

    #[inline]
    fn find_bucket(
        &self,
        token: &T,
        hash: u64,
        #[cfg(test)] stats: &CompareStats,
    ) -> Result<usize, usize> {
        let mask = self.buckets.len() - 1;
        let mut pos = (hash as usize) & mask;
        loop {
            let idx = self.buckets[pos];
            #[cfg(test)]
            stats.probe();
            if idx == NONE {
                return Err(pos);
            }
            let slot = &self.slots[idx as usize];
            if slot.hash == hash {
                #[cfg(test)]
                stats.eq();
                if slot.token.as_ref() == Some(token) {
                    return Ok(pos);
                }
            }
            pos = (pos + 1) & mask;
        }
    }

    fn grow_buckets(&mut self) {
        let new_cap = (self.buckets.len() * 2).max(4);
        let mut buckets = vec![NONE; new_cap];
        let mut cur = self.head;
        while cur != NONE {
            let slot = &self.slots[cur as usize];
            insert_bucket(&mut buckets, cur, slot.hash);
            cur = slot.next;
        }
        self.buckets = buckets;
    }

    fn insert(
        &mut self,
        token: T,
        gate: Lsn,
        caller: Option<Bytes>,
        hash: u64,
        #[cfg(test)] stats: &CompareStats,
    ) -> bool {
        #[cfg(test)]
        let found = self.find_bucket(&token, hash, stats);
        #[cfg(not(test))]
        let found = self.find_bucket(&token, hash);
        let Err(empty_pos) = found else {
            return false;
        };
        let slot_idx = if self.free_head != NONE {
            let idx = self.free_head;
            self.free_head = self.slots[idx as usize].next;
            self.slots[idx as usize] = Slot {
                token: Some(token),
                caller,
                gate,
                hash,
                prev: self.tail,
                next: NONE,
            };
            idx
        } else {
            let idx = u32::try_from(self.slots.len()).expect("subscriber index overflow");
            assert!(idx < NONE, "subscriber index overflow");
            self.slots.push(Slot {
                token: Some(token),
                caller,
                gate,
                hash,
                prev: self.tail,
                next: NONE,
            });
            idx
        };
        if self.tail != NONE {
            self.slots[self.tail as usize].next = slot_idx;
        } else {
            self.head = slot_idx;
        }
        self.tail = slot_idx;
        self.len += 1;

        if (self.len as usize) * 2 > self.buckets.len() {
            self.grow_buckets();
        } else {
            self.buckets[empty_pos] = slot_idx;
        }
        true
    }

    /// Removes the bucket at `pos` via backward-shift deletion so probe chains
    /// stay contiguous without tombstones.
    fn remove_bucket_pos(&mut self, pos: usize) {
        let mask = self.buckets.len() - 1;
        let mut hole = pos;
        let mut cur = (hole + 1) & mask;
        loop {
            let candidate = self.buckets[cur];
            if candidate == NONE {
                self.buckets[hole] = NONE;
                break;
            }
            let home = (self.slots[candidate as usize].hash as usize) & mask;
            let dist_cur = cur.wrapping_sub(home) & mask;
            let dist_hole = hole.wrapping_sub(home) & mask;
            if dist_hole < dist_cur {
                self.buckets[hole] = candidate;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
    }

    fn unlink_slot(&mut self, idx: u32) -> Option<(T, Lsn)> {
        let prev = self.slots[idx as usize].prev;
        let next = self.slots[idx as usize].next;
        if prev != NONE {
            self.slots[prev as usize].next = next;
        } else {
            self.head = next;
        }
        if next != NONE {
            self.slots[next as usize].prev = prev;
        } else {
            self.tail = prev;
        }
        let slot = &mut self.slots[idx as usize];
        let token = slot.token.take();
        let gate = slot.gate;
        slot.caller = None;
        slot.prev = NONE;
        slot.next = self.free_head;
        self.free_head = idx;
        self.len -= 1;
        token.map(|t| (t, gate))
    }

    fn maybe_compact(&mut self) {
        if self.len >= 2
            && self.slots.len() > COMPACT_FLOOR
            && (self.len as usize) * 4 < self.slots.len()
        {
            self.compact();
        }
    }

    fn remove(&mut self, token: &T, hash: u64, #[cfg(test)] stats: &CompareStats) -> bool {
        #[cfg(test)]
        let found = self.find_bucket(token, hash, stats);
        #[cfg(not(test))]
        let found = self.find_bucket(token, hash);
        let Ok(pos) = found else {
            return false;
        };
        let idx = self.buckets[pos];
        self.remove_bucket_pos(pos);
        let _ = self.unlink_slot(idx);
        self.maybe_compact();
        true
    }

    /// Removes every entry whose recorded caller equals `Some(caller)` in FIFO
    /// subscription order and appends `(key, token, gate)` to `out`.
    fn remove_by_caller(
        &mut self,
        key: &[u8],
        caller: &[u8],
        out: &mut Vec<(Bytes, T, Lsn)>,
    ) -> usize {
        let mut removed = 0usize;
        let mut cached_key: Option<Bytes> = None;
        let mask = self.buckets.len() - 1;
        let mut cur = self.head;
        while cur != NONE {
            let slot = &self.slots[cur as usize];
            let next = slot.next;
            let matches = slot.caller.as_deref() == Some(caller);
            let hash = slot.hash;
            if matches {
                let mut pos = (hash as usize) & mask;
                while self.buckets[pos] != cur && self.buckets[pos] != NONE {
                    pos = (pos + 1) & mask;
                }
                if self.buckets[pos] == cur {
                    self.remove_bucket_pos(pos);
                }
                if let Some((token, gate)) = self.unlink_slot(cur) {
                    let shared = cached_key
                        .get_or_insert_with(|| Bytes::copy_from_slice(key))
                        .clone();
                    out.push((shared, token, gate));
                    removed += 1;
                }
            }
            cur = next;
        }
        if removed > 0 {
            self.maybe_compact();
        }
        removed
    }

    fn compact(&mut self) {
        let len = self.len as usize;
        let mut new_slots = Vec::with_capacity(len);
        let new_cap = (len * 2).next_power_of_two().max(4);
        let mut new_buckets = vec![NONE; new_cap];
        let mut cur = self.head;
        let mut i = 0u32;
        while cur != NONE {
            let slot = &mut self.slots[cur as usize];
            let next = slot.next;
            let token = slot.token.take();
            let caller = slot.caller.take();
            let gate = slot.gate;
            let hash = slot.hash;
            new_slots.push(Slot {
                token,
                caller,
                gate,
                hash,
                prev: if i == 0 { NONE } else { i - 1 },
                next: if i + 1 == self.len { NONE } else { i + 1 },
            });
            insert_bucket(&mut new_buckets, i, hash);
            i += 1;
            cur = next;
        }
        self.slots = new_slots;
        self.buckets = new_buckets;
        self.head = if self.len == 0 { NONE } else { 0 };
        self.tail = if self.len == 0 { NONE } else { self.len - 1 };
        self.free_head = NONE;
    }

    fn take_only(mut self) -> Option<(T, Lsn, Option<Bytes>)> {
        debug_assert_eq!(self.len, 1);
        let slot = self.slots.get_mut(self.head as usize)?;
        let token = slot.token.take()?;
        Some((token, slot.gate, slot.caller.take()))
    }

    fn drain_into(mut self, key: &Bytes, out: &mut Vec<(Bytes, T, Lsn)>) {
        let mut cur = self.head;
        while cur != NONE {
            let slot = &mut self.slots[cur as usize];
            let next = slot.next;
            if let Some(token) = slot.token.take() {
                out.push((key.clone(), token, slot.gate));
            }
            cur = next;
        }
    }
}

/// Inline storage for a single subscriber; promotes to an indexed [`Many`]
/// table once a second subscriber joins the same key.
enum Entries<T> {
    Empty,
    One(T, Lsn, Option<Bytes>),
    Many(Box<Many<T>>),
}

/// The subscribers of one key.
pub(crate) struct Sub<T> {
    entries: Entries<T>,
}

impl<T> Sub<T> {
    pub(crate) fn len(&self) -> usize {
        match &self.entries {
            Entries::Empty => 0,
            Entries::One(_, _, _) => 1,
            Entries::Many(many) => many.len as usize,
        }
    }

    /// Iterates `(token, gate)` in subscription order.
    pub(crate) fn iter(&self) -> SubIter<'_, T> {
        let inner = match &self.entries {
            Entries::Empty => SubIterInner::Done,
            Entries::One(token, gate, _) => SubIterInner::One(Some((token, *gate))),
            Entries::Many(many) => SubIterInner::Many {
                slots: &many.slots,
                cur: many.head,
            },
        };
        SubIter(inner)
    }
}

/// Iterator over the subscribers of one key in subscription order.
pub(crate) struct SubIter<'a, T>(SubIterInner<'a, T>);

enum SubIterInner<'a, T> {
    Done,
    One(Option<(&'a T, Lsn)>),
    Many { slots: &'a [Slot<T>], cur: u32 },
}

impl<'a, T> Iterator for SubIter<'a, T> {
    type Item = (&'a T, Lsn);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            SubIterInner::Done => None,
            SubIterInner::One(item) => item.take(),
            SubIterInner::Many { slots, cur } => {
                if *cur == NONE {
                    return None;
                }
                let slot = &slots[*cur as usize];
                *cur = slot.next;
                slot.token.as_ref().map(|t| (t, slot.gate))
            }
        }
    }
}

/// Subscriptions by routing key.
pub(crate) struct Subs<T> {
    rule: PartitionRule,
    by_key: HashMap<Bytes, Sub<T>>,
    /// Secondary placement-key index populated only when `rule` is not
    /// [`PartitionRule::WholeKey`].
    by_placement: HashMap<Bytes, BTreeSet<Bytes>>,
    hasher: RandomState,
    count: usize,
    #[cfg(test)]
    stats: CompareStats,
}

impl<T: Clone + Eq + Hash> Subs<T> {
    #[cfg(test)]
    pub(crate) fn new() -> Subs<T> {
        Subs::with_rule(PartitionRule::WholeKey)
    }

    pub(crate) fn with_rule(rule: PartitionRule) -> Subs<T> {
        Subs {
            rule,
            by_key: HashMap::new(),
            by_placement: HashMap::new(),
            hasher: RandomState::new(),
            count: 0,
            #[cfg(test)]
            stats: CompareStats::default(),
        }
    }

    fn index_key(&mut self, key: &Bytes) {
        if self.rule != PartitionRule::WholeKey
            && let Ok(pk) = self.rule.placement_key(key)
        {
            self.by_placement
                .entry(Bytes::copy_from_slice(pk))
                .or_default()
                .insert(key.clone());
        }
    }

    fn unindex_key(&mut self, key: &[u8]) {
        if self.rule != PartitionRule::WholeKey
            && let Ok(pk) = self.rule.placement_key(key)
            && let Some(keys) = self.by_placement.get_mut(pk)
        {
            keys.remove(key);
            if keys.is_empty() {
                self.by_placement.remove(pk);
            }
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.count
    }

    pub(crate) fn key_len(&self, key: &[u8]) -> usize {
        if self.count == 0 {
            return 0;
        }
        self.by_key.get(key).map_or(0, Sub::len)
    }

    pub(crate) fn get(&self, key: &[u8]) -> Option<(&Bytes, &Sub<T>)> {
        if self.count == 0 {
            return None;
        }
        self.by_key.get_key_value(key)
    }

    pub(crate) fn contains(&self, key: &[u8], token: &T) -> bool {
        if self.count == 0 {
            return false;
        }
        let Some(sub) = self.by_key.get(key) else {
            return false;
        };
        match &sub.entries {
            Entries::Empty => false,
            Entries::One(existing, _, _) => {
                #[cfg(test)]
                self.stats.eq();
                existing == token
            }
            Entries::Many(many) => {
                let hash = self.hasher.hash_one(token);
                #[cfg(test)]
                let found = many.find_bucket(token, hash, &self.stats);
                #[cfg(not(test))]
                let found = many.find_bucket(token, hash);
                found.is_ok()
            }
        }
    }

    /// Adds an anonymous subscriber in amortized O(1) time. Returns false if
    /// it was subscribed already.
    #[cfg(test)]
    pub(crate) fn add(&mut self, key: &[u8], token: T, gate: Lsn) -> bool {
        self.add_with_caller(key, token, gate, None)
    }

    /// Adds a subscriber (with optional authenticated caller bytes) in
    /// amortized O(1) time. Returns false if it was subscribed already.
    pub(crate) fn add_with_caller(
        &mut self,
        key: &[u8],
        token: T,
        gate: Lsn,
        caller: Option<Bytes>,
    ) -> bool {
        let Some(sub) = self.by_key.get_mut(key) else {
            let key_bytes = Bytes::copy_from_slice(key);
            self.by_key.insert(
                key_bytes.clone(),
                Sub {
                    entries: Entries::One(token, gate, caller),
                },
            );
            self.index_key(&key_bytes);
            self.count += 1;
            return true;
        };
        match &mut sub.entries {
            Entries::Empty => {
                sub.entries = Entries::One(token, gate, caller);
                let key_bytes = Bytes::copy_from_slice(key);
                self.index_key(&key_bytes);
                self.count += 1;
                true
            }
            Entries::One(existing, _, _) => {
                #[cfg(test)]
                self.stats.eq();
                if *existing == token {
                    return false;
                }
                let h1 = self.hasher.hash_one(&*existing);
                let h2 = self.hasher.hash_one(&token);
                let Entries::One(t1, g1, c1) = std::mem::replace(&mut sub.entries, Entries::Empty)
                else {
                    return false;
                };
                sub.entries = Entries::Many(Box::new(Many::from_two(
                    t1, g1, c1, h1, token, gate, caller, h2,
                )));
                self.count += 1;
                true
            }
            Entries::Many(many) => {
                let hash = self.hasher.hash_one(&token);
                #[cfg(test)]
                let added = many.insert(token, gate, caller, hash, &self.stats);
                #[cfg(not(test))]
                let added = many.insert(token, gate, caller, hash);
                if added {
                    self.count += 1;
                }
                added
            }
        }
    }

    /// Removes a subscriber in amortized O(1) time. Returns whether it was
    /// subscribed.
    pub(crate) fn remove(&mut self, key: &[u8], token: &T) -> bool {
        if self.count == 0 {
            return false;
        }
        let Some(sub) = self.by_key.get_mut(key) else {
            return false;
        };
        match &mut sub.entries {
            Entries::Empty => return false,
            Entries::One(existing, _, _) => {
                #[cfg(test)]
                self.stats.eq();
                if existing != token {
                    return false;
                }
                self.count -= 1;
                self.by_key.remove(key);
                self.unindex_key(key);
                return true;
            }
            Entries::Many(many) => {
                let hash = self.hasher.hash_one(token);
                #[cfg(test)]
                let removed = many.remove(token, hash, &self.stats);
                #[cfg(not(test))]
                let removed = many.remove(token, hash);
                if !removed {
                    return false;
                }
                if many.len == 1 {
                    let Entries::Many(boxed) = std::mem::replace(&mut sub.entries, Entries::Empty)
                    else {
                        return false;
                    };
                    if let Some((only_token, only_gate, only_caller)) = boxed.take_only() {
                        sub.entries = Entries::One(only_token, only_gate, only_caller);
                    } else {
                        self.by_key.remove(key);
                        self.unindex_key(key);
                    }
                }
            }
        }
        self.count -= 1;
        true
    }

    /// Removes subscribers of `key` matching `caller` (or every subscriber of
    /// `key` when `caller` is `None`), appending `(key, token, gate)` in FIFO
    /// subscription order. Returns `true` if `key` became empty and was removed
    /// from `by_key`.
    fn remove_from_key(
        &mut self,
        key: &[u8],
        caller: Option<&[u8]>,
        out: &mut Vec<(Bytes, T, Lsn)>,
    ) -> bool {
        let Some(want) = caller else {
            let Some((key_bytes, sub)) = self.by_key.remove_entry(key) else {
                return false;
            };
            match sub.entries {
                Entries::Empty => {}
                Entries::One(token, gate, _) => {
                    self.count -= 1;
                    out.push((key_bytes, token, gate));
                }
                Entries::Many(many) => {
                    self.count -= many.len as usize;
                    many.drain_into(&key_bytes, out);
                }
            }
            return true;
        };
        let Some(sub) = self.by_key.get_mut(key) else {
            return false;
        };
        match &mut sub.entries {
            Entries::Empty => {
                self.by_key.remove(key);
                true
            }
            Entries::One(_, _, existing_caller) => {
                if existing_caller.as_deref() != Some(want) {
                    return false;
                }
                let Some((key_bytes, removed_sub)) = self.by_key.remove_entry(key) else {
                    return false;
                };
                if let Entries::One(token, gate, _) = removed_sub.entries {
                    self.count -= 1;
                    out.push((key_bytes, token, gate));
                }
                true
            }
            Entries::Many(many) => {
                let removed = many.remove_by_caller(key, want, out);
                if removed == 0 {
                    return false;
                }
                self.count -= removed;
                if many.len == 0 {
                    self.by_key.remove(key);
                    return true;
                }
                if many.len == 1 {
                    let Entries::Many(boxed) = std::mem::replace(&mut sub.entries, Entries::Empty)
                    else {
                        return false;
                    };
                    if let Some((only_token, only_gate, only_caller)) = boxed.take_only() {
                        sub.entries = Entries::One(only_token, only_gate, only_caller);
                    } else {
                        self.by_key.remove(key);
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Removes every subscriber under `placement_key` matching `caller` (or
    /// every subscriber under `placement_key` when `caller` is `None`).
    ///
    /// Anonymous subscribers (`caller == None`) are never matched when `caller`
    /// is `Some(_)`, even for an empty byte slice. Returns removed entries
    /// ordered deterministically by topic key and FIFO subscription order.
    pub(crate) fn remove_matching(
        &mut self,
        placement_key: &[u8],
        caller: Option<&[u8]>,
    ) -> Vec<(Bytes, T, Lsn)> {
        let mut out = Vec::new();
        if self.count == 0 {
            return out;
        }
        if self.rule == PartitionRule::WholeKey {
            let _ = self.remove_from_key(placement_key, caller, &mut out);
            return out;
        }
        if caller.is_none() {
            if let Some(keys) = self.by_placement.remove(placement_key) {
                for key in keys {
                    let _ = self.remove_from_key(&key, None, &mut out);
                }
            }
            return out;
        }
        let Some(keys) = self.by_placement.get(placement_key) else {
            return out;
        };
        let keys: Vec<Bytes> = keys.iter().cloned().collect();
        for key in keys {
            if self.remove_from_key(&key, caller, &mut out) {
                self.unindex_key(&key);
            }
        }
        out
    }

    /// Removes everyone and returns them, each with its key and gate. They
    /// come by key, and within a key in the order they subscribed. The order
    /// owes nothing to the map's hasher, so the same calls always give the
    /// same notices in the same order.
    pub(crate) fn drain(&mut self) -> Vec<(Bytes, T, Lsn)> {
        let total = self.count;
        self.count = 0;
        self.by_placement.clear();
        let mut entries: Vec<(Bytes, Sub<T>)> = self.by_key.drain().collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let mut all = Vec::with_capacity(total);
        for (key, sub) in entries {
            match sub.entries {
                Entries::Empty => {}
                Entries::One(token, gate, _) => all.push((key, token, gate)),
                Entries::Many(many) => many.drain_into(&key, &mut all),
            }
        }
        all
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everyone_is_drained_by_key_then_in_the_order_they_came() {
        let mut s: Subs<u32> = Subs::new();
        for (i, key) in [&b"m"[..], b"c", b"x", b"a", b"c", b"q"]
            .into_iter()
            .enumerate()
        {
            assert!(s.add(key, i as u32, Lsn(i as u64)));
        }
        let drained: Vec<(Vec<u8>, u32)> = s
            .drain()
            .into_iter()
            .map(|(key, token, _)| (key.to_vec(), token))
            .collect();
        let expected: Vec<(Vec<u8>, u32)> = [
            (&b"a"[..], 3),
            (b"c", 1),
            (b"c", 4),
            (b"m", 0),
            (b"q", 5),
            (b"x", 2),
        ]
        .into_iter()
        .map(|(key, token)| (key.to_vec(), token))
        .collect();
        assert_eq!(drained, expected);
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn add_remove_and_count() {
        let mut s: Subs<u32> = Subs::new();
        assert!(s.add(b"a", 1, Lsn(5)));
        assert!(s.add(b"a", 2, Lsn(6)));
        assert!(
            !s.add(b"a", 1, Lsn(7)),
            "subscribing twice is one subscription"
        );
        assert!(s.add(b"b", 1, Lsn(8)));
        assert_eq!(s.len(), 3);
        assert_eq!(s.key_len(b"a"), 2);
        assert!(s.contains(b"a", &1));
        assert!(s.contains(b"a", &2));
        assert!(!s.contains(b"a", &3));
        let tokens: Vec<(u32, Lsn)> = s
            .get(b"a")
            .unwrap()
            .1
            .iter()
            .map(|(t, g)| (*t, g))
            .collect();
        assert_eq!(tokens, vec![(1, Lsn(5)), (2, Lsn(6))]);
        assert!(s.remove(b"a", &1));
        assert!(matches!(
            s.get(b"a").unwrap().1.entries,
            Entries::One(2, _, _)
        ));
        assert!(!s.remove(b"a", &1));
        assert!(!s.remove(b"zz", &1));
        assert!(s.remove(b"a", &2));
        assert!(
            s.get(b"a").is_none(),
            "a key with no subscribers is forgotten"
        );
        assert_eq!(s.key_len(b"a"), 0);
        let rest = s.drain();
        assert_eq!(rest, vec![(Bytes::from_static(b"b"), 1, Lsn(8))]);
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn fifo_order_survives_removals_and_compaction() {
        let mut s: Subs<u32> = Subs::new();
        let mut expected = Vec::new();
        for i in 0..500u32 {
            assert!(s.add(b"k", i, Lsn(u64::from(i))));
            expected.push(i);
        }
        // Remove 90% in a scrambled pattern to trigger backward-shift deletion and compaction.
        for i in 0..500u32 {
            if i % 10 != 3 {
                assert!(s.remove(b"k", &i), "missing {i}");
                expected.retain(|&x| x != i);
            }
        }
        assert_eq!(s.len(), expected.len());
        let seen: Vec<u32> = s.get(b"k").unwrap().1.iter().map(|(t, _)| *t).collect();
        assert_eq!(seen, expected);
        // Verify all remaining tokens are still findable and removable, and new ones append in order.
        for i in 1000..1020u32 {
            assert!(s.add(b"k", i, Lsn(u64::from(i))));
            expected.push(i);
        }
        let drained: Vec<u32> = s.drain().into_iter().map(|(_, t, _)| t).collect();
        assert_eq!(drained, expected);
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn hundred_thousand_subscribers_keep_constant_compares() {
        const N: u32 = 100_000;
        const WINDOW: u32 = 1_000;
        let mut s: Subs<u32> = Subs::new();

        // First subscriber add and duplicate check.
        s.stats.reset();
        assert!(s.add(b"hot", 0, Lsn(0)));
        let first_add_eq = s.stats.eq.get();
        s.stats.reset();
        assert!(!s.add(b"hot", 0, Lsn(0)));
        let first_dup_eq = s.stats.eq.get();

        // Fill up to N - 1, measuring mean bucket probes across the first window once in Many.
        let mut first_win_probes = 0u64;
        for i in 1..N - 1 {
            s.stats.reset();
            assert!(s.add(b"hot", i, Lsn(u64::from(i))));
            if (2..2 + WINDOW).contains(&i) {
                first_win_probes += s.stats.probes.get();
            }
        }

        // Last window mean probes (for N - 1 - WINDOW .. N - 1) and the exact last subscriber.
        s.stats.reset();
        assert!(s.add(b"hot", N - 1, Lsn(u64::from(N - 1))));
        let last_add_eq = s.stats.eq.get();
        s.stats.reset();
        assert!(!s.add(b"hot", N - 1, Lsn(u64::from(N - 1))));
        let last_dup_eq = s.stats.eq.get();

        assert!(
            last_add_eq <= first_add_eq.saturating_mul(2),
            "last add eq compares {last_add_eq} vs first {first_add_eq}"
        );
        assert!(
            last_dup_eq <= first_dup_eq.saturating_mul(2),
            "last dup eq compares {last_dup_eq} vs first {first_dup_eq}"
        );

        // Remove the last subscriber at N = 100,000 vs removing the single subscriber on a 1-item key.
        let mut single: Subs<u32> = Subs::new();
        single.add(b"solo", 0, Lsn(0));
        single.stats.reset();
        assert!(single.remove(b"solo", &0));
        let first_remove_eq = single.stats.eq.get();

        s.stats.reset();
        assert!(s.remove(b"hot", &(N - 1)));
        let last_remove_eq = s.stats.eq.get();
        assert!(
            last_remove_eq <= first_remove_eq.saturating_mul(2),
            "last remove eq compares {last_remove_eq} vs first {first_remove_eq}"
        );

        // Also check amortized bucket probes stay O(1) across 1,000 removals at the top end.
        s.stats.reset();
        for i in (N - 1 - WINDOW..N - 1).rev() {
            assert!(s.remove(b"hot", &i));
        }
        let last_win_remove_probes = s.stats.probes.get();
        assert!(
            last_win_remove_probes <= first_win_probes.saturating_mul(2),
            "last window probes {last_win_remove_probes} vs first window {first_win_probes}"
        );
    }

    #[test]
    fn remove_matching_separates_callers_from_anonymous_and_preserves_order() {
        let mut s: Subs<u32> = Subs::new();
        assert!(s.add(b"room", 1, Lsn(1))); // anonymous (None)
        assert!(s.add_with_caller(b"room", 2, Lsn(2), Some(Bytes::from_static(b""))));
        assert!(s.add_with_caller(b"room", 3, Lsn(3), Some(Bytes::from_static(b"alice"))));
        assert!(s.add_with_caller(b"room", 4, Lsn(4), Some(Bytes::from_static(b"bob"))));
        assert!(s.add_with_caller(b"room", 5, Lsn(5), Some(Bytes::from_static(b"alice"))));
        assert_eq!(s.len(), 5);

        // Empty caller slice matches ONLY explicit empty caller, never anonymous `None`.
        let empty = s.remove_matching(b"room", Some(b""));
        assert_eq!(empty, vec![(Bytes::from_static(b"room"), 2, Lsn(2))]);
        assert!(s.contains(b"room", &1));
        assert_eq!(s.len(), 4);

        // Removing alice returns her two subscriptions in FIFO order.
        let alice = s.remove_matching(b"room", Some(b"alice"));
        assert_eq!(
            alice,
            vec![
                (Bytes::from_static(b"room"), 3, Lsn(3)),
                (Bytes::from_static(b"room"), 5, Lsn(5)),
            ]
        );
        assert_eq!(s.len(), 2);

        // Removing bob demotes Many -> One with anonymous token 1 preserved.
        let bob = s.remove_matching(b"room", Some(b"bob"));
        assert_eq!(bob, vec![(Bytes::from_static(b"room"), 4, Lsn(4))]);
        assert_eq!(s.len(), 1);
        assert!(s.contains(b"room", &1));
        assert!(s.remove_matching(b"room", Some(b"")).is_empty());

        // Ending all removes the remaining anonymous subscription.
        let rest = s.remove_matching(b"room", None);
        assert_eq!(rest, vec![(Bytes::from_static(b"room"), 1, Lsn(1))]);
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn remove_matching_under_prefix_rule_spans_topics_deterministically() {
        let rule = PartitionRule::prefix(0x1F, 2).unwrap();
        let mut s: Subs<u32> = Subs::with_rule(rule);
        assert!(s.add_with_caller(
            b"acme\x1Fr1\x1Fpresence",
            10,
            Lsn(1),
            Some(Bytes::from_static(b"alice")),
        ));
        assert!(s.add_with_caller(
            b"acme\x1Fr1\x1Fmsgs",
            11,
            Lsn(2),
            Some(Bytes::from_static(b"alice")),
        ));
        assert!(s.add_with_caller(
            b"acme\x1Fr1\x1Fmsgs",
            12,
            Lsn(3),
            Some(Bytes::from_static(b"bob")),
        ));
        assert!(s.add_with_caller(
            b"acme\x1Fr2\x1Fmsgs",
            13,
            Lsn(4),
            Some(Bytes::from_static(b"alice")),
        ));

        let alice_r1 = s.remove_matching(b"acme\x1Fr1", Some(b"alice"));
        assert_eq!(
            alice_r1,
            vec![
                (Bytes::from_static(b"acme\x1Fr1\x1Fmsgs"), 11, Lsn(2)),
                (Bytes::from_static(b"acme\x1Fr1\x1Fpresence"), 10, Lsn(1)),
            ]
        );
        assert_eq!(s.len(), 2);
        assert!(s.contains(b"acme\x1Fr1\x1Fmsgs", &12));
        assert!(s.contains(b"acme\x1Fr2\x1Fmsgs", &13));

        let all_r1 = s.remove_matching(b"acme\x1Fr1", None);
        assert_eq!(
            all_r1,
            vec![(Bytes::from_static(b"acme\x1Fr1\x1Fmsgs"), 12, Lsn(3))]
        );
        assert_eq!(s.len(), 1);
        assert!(s.contains(b"acme\x1Fr2\x1Fmsgs", &13));
    }
}
