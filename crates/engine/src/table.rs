//! The engine's table: what the engine holds in memory of a partition's
//! tables, private to the partition thread.
//!
//! It holds every write the engine made above R, the position of the newest
//! version it received (pinned: the store cannot give them back yet), and
//! records loaded or written at or below R (clean: they may be evicted).
//!
//! - **Memory is reserved at start and touched there.** Keys and values live
//!   in one ring of bytes, written at its head. The clock's hand is the
//!   ring's tail: it passes a dead block, evicts a clean entry not read since
//!   it last passed, and moves to the head a clean entry read since (while
//!   the turn's copy budget lasts) and a pinned one. Entry slots, the hash
//!   index, the list of pinned ranges, the ring of operands and the queue of
//!   pinned writes are sized at start, so nothing is allocated after.
//! - **Room for one record at every limit is kept free** before every run of
//!   `decide`: bytes, entry slots, operand slots, queue slots and range
//!   slots. `apply` takes only from it and never evicts.
//! - **A hash index** over every entry, and **an ordered index** (a treap in
//!   the entries' slots) for each table read by range, with a mark on each
//!   entry that the gap to the next entry is known to hold no key.
//! - **The rule that makes loaded data right:** a load from a version at X is
//!   installed only if nothing is resident for its key and X is at or above
//!   R. Every write above R is this engine's own, still pinned and resident.

use std::cell::{Cell, RefCell};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::ops::Bound;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};

use zr_base::{Entropy, OsEntropy};
use zr_core::{
    App, KeyRange, Lsn, NotLoaded, ReadSet, StateRead, StateWrite, TableId, TableKind, TableSpec,
    counter_lanes, limits, siphash13,
};

use crate::load::Residency;
use crate::part::{Breach, check_names};

const NONE: u32 = u32::MAX;

const PINNED: u8 = 1;
/// The gap to the next entry of the table is known to hold no key; on the
/// last entry, the gap to the end.
const GAP: u8 = 2;
/// Known to hold no record.
const ABSENT: u8 = 4;
/// A counter that is not resident, holding only operands added above R.
const PARTIAL: u8 = 8;

/// A block's header in the ring: the entry's slot and the block's length.
const HEADER: usize = 8;
const ALIGN: usize = 8;
const SKIP: u32 = u32::MAX;
const DEAD: u32 = u32::MAX - 1;

/// The largest block one entry takes.
const MAX_BLOCK: usize = (HEADER + limits::KEY_BYTES + limits::VALUE_BYTES).next_multiple_of(ALIGN);

/// The ring held free for one record at every limit at once: its keys and
/// values, a header and an alignment for each entry, and one block more so
/// that the hand can always move the block it finds.
pub(crate) const RECORD_ROOM: usize =
    limits::RECORD_BYTES + limits::RECORD_ENTRIES * (HEADER + ALIGN) + MAX_BLOCK;

/// Blocks the hand looks at for each entry a record took.
pub(crate) const EVICT_LOOK: usize = 256;

/// Bytes the hand may copy in one call, beyond the first block.
const COPY_BUDGET: usize = 256 << 10;

/// Bytes of the table for each entry slot.
const BYTES_A_SLOT: usize = 256;

/// Bytes of an entry slot outside the ring: the entry, two index slots, the
/// free list and the mark.
const SLOT_COST: usize = std::mem::size_of::<Entry>() + 8 + 4 + 1;

/// Bytes of `pin_bytes` for each slot of the ring of operands and of the
/// queue of pinned writes.
const PIN_BYTES_A_SLOT: usize = 512;

/// The sizes the table is given at start.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sizes {
    /// The table's bytes: entry slots and the ring.
    pub bytes: usize,
    /// The most bytes of pinned entries.
    pub pin_bytes: usize,
    /// Slots of the list of pinned ranges.
    pub range_slots: usize,
}

/// What the table knows of a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Look<T> {
    Known(T),
    Unknown,
}

#[derive(Clone, Copy)]
struct Entry {
    at: u32,
    len: u32,
    vlen: u32,
    hash: u32,
    left: u32,
    right: u32,
    /// A partial counter's operands, oldest first, and the newest.
    ops: u32,
    ops_last: u32,
    /// The position of the last write, while pinned.
    lsn: u64,
    klen: u16,
    table: u16,
    flags: u8,
}

const EMPTY: Entry = Entry {
    at: 0,
    len: 0,
    vlen: 0,
    hash: 0,
    left: NONE,
    right: NONE,
    ops: NONE,
    ops_last: NONE,
    lsn: 0,
    klen: 0,
    table: u16::MAX,
    flags: 0,
};

#[derive(Clone, Copy)]
struct Op {
    entry: u32,
    next: u32,
    lsn: u64,
    lanes: [i128; limits::COUNTER_LANES],
}

struct PinnedRange {
    kind: usize,
    from: Vec<u8>,
    to: Vec<u8>,
    lsn: u64,
}

struct Kind {
    id: TableId,
    lanes: usize,
    ordered: bool,
    root: u32,
    /// The gap before the first entry is known to hold no key.
    head: bool,
    /// Pinned ranges listed for it.
    ranges: usize,
}

/// A fixed ring of slots, filled at its back and emptied at its front.
struct Fifo<T> {
    slots: Vec<T>,
    front: usize,
    len: usize,
}

impl<T: Copy> Fifo<T> {
    fn new(n: usize, fill: T) -> Fifo<T> {
        Fifo {
            slots: vec![fill; n],
            front: 0,
            len: 0,
        }
    }

    fn room(&self) -> usize {
        self.slots.len() - self.len
    }

    fn push(&mut self, value: T) -> usize {
        assert!(
            self.len < self.slots.len(),
            "the room for a record was not kept"
        );
        let at = (self.front + self.len) % self.slots.len();
        self.slots[at] = value;
        self.len += 1;
        at
    }

    fn front(&self) -> Option<T> {
        (self.len > 0).then(|| self.slots[self.front])
    }

    fn pop(&mut self) {
        self.front = (self.front + 1) % self.slots.len();
        self.len -= 1;
    }

    fn clear(&mut self) {
        self.front = 0;
        self.len = 0;
    }
}

/// The engine's table.
pub(crate) struct Table {
    kinds: Vec<Kind>,
    ring: Vec<u8>,
    head: usize,
    tail: usize,
    used: usize,
    entries: Vec<Entry>,
    clock: Vec<Cell<bool>>,
    free: Vec<u32>,
    index: Vec<u32>,
    mask: usize,
    ops: Fifo<Op>,
    pins: Fifo<(u32, u64)>,
    ranges: Vec<PinnedRange>,
    ranges_front: usize,
    ranges_len: usize,
    pinned_bytes: usize,
    pin_bytes: usize,
    r: Lsn,
    key: Vec<u8>,
    /// The tags the edge reads, set as an entry is made and cleared as one
    /// goes.
    tags: Option<Arc<Residency>>,
    /// Entries evicted, for the stats.
    pub(crate) evicted: u64,
    /// Bytes the hand moved, for the stats.
    pub(crate) moved: u64,
}

fn round(n: usize) -> usize {
    (HEADER + n).next_multiple_of(ALIGN)
}

impl Table {
    /// How many entry slots a table of `bytes` allocates.
    pub(crate) fn entry_slots(bytes: usize) -> usize {
        (bytes / BYTES_A_SLOT).max(4 * limits::RECORD_ENTRIES)
    }

    pub(crate) fn new(specs: &[TableSpec], sizes: Sizes) -> Table {
        let mut kinds: Vec<Kind> = specs
            .iter()
            .map(|spec| Kind {
                id: spec.id,
                lanes: spec.lanes(),
                ordered: !spec.point_only && spec.kind == TableKind::Records,
                root: NONE,
                head: false,
                ranges: 0,
            })
            .collect();
        kinds.sort_by_key(|k| k.id);
        let n = Table::entry_slots(sizes.bytes);
        let ring = sizes
            .bytes
            .saturating_sub(n * SLOT_COST)
            .max(4 * RECORD_ROOM)
            .next_multiple_of(ALIGN);
        assert!(
            ring < u32::MAX as usize,
            "the engine's table is larger than 4 GiB"
        );
        let slots = (2 * n).next_power_of_two();
        let pin_slots = (sizes.pin_bytes / PIN_BYTES_A_SLOT).max(2 * limits::RECORD_ENTRIES);
        let range_slots = sizes.range_slots.max(2 * limits::RECORD_RANGE_DELETIONS);
        let ranges = (0..range_slots)
            .map(|_| PinnedRange {
                kind: 0,
                from: vec![1; limits::KEY_BYTES],
                to: vec![1; limits::KEY_BYTES],
                lsn: 0,
            })
            .collect();
        let mut table = Table {
            kinds,
            ring: vec![0; ring],
            head: 0,
            tail: 0,
            used: 0,
            entries: vec![EMPTY; n],
            clock: (0..n).map(|_| Cell::new(false)).collect(),
            free: (0..n as u32).rev().collect(),
            index: vec![NONE; slots],
            mask: slots - 1,
            ops: Fifo::new(
                pin_slots,
                Op {
                    entry: NONE,
                    next: NONE,
                    lsn: 0,
                    lanes: [0; limits::COUNTER_LANES],
                },
            ),
            // Every add pushes a pin as well as an operand: one record's more
            // slots here, so that adds alone meet the ring of operands first,
            // and the refusal names it.
            pins: Fifo::new(pin_slots + limits::RECORD_ENTRIES, (NONE, 0)),
            ranges,
            ranges_front: 0,
            ranges_len: 0,
            pinned_bytes: 0,
            pin_bytes: sizes.pin_bytes.max(2 * limits::RECORD_BYTES),
            r: Lsn::ZERO,
            key: vec![1; limits::KEY_BYTES],
            tags: None,
            evicted: 0,
            moved: 0,
        };
        // A zeroed allocation is mapped lazily, and its pages would fault on
        // the partition thread at the first command: each page of the ring
        // is written here. The other buffers were filled with ones, so their
        // pages are written already; they start empty.
        for page in table.ring.chunks_mut(4096) {
            page[0] = 1;
        }
        for r in &mut table.ranges {
            r.from.clear();
            r.to.clear();
        }
        table.key.clear();
        table
    }

    /// The position of the newest version taken.
    pub(crate) fn r(&self) -> Lsn {
        self.r
    }

    /// Its entry slots.
    pub(crate) fn slots(&self) -> usize {
        self.entries.len()
    }

    /// Entries resident, partial counters included.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len() - self.free.len()
    }

    #[cfg(test)]
    pub(crate) fn pinned_bytes(&self) -> usize {
        self.pinned_bytes
    }

    fn kind(&self, table: TableId) -> usize {
        match self.kinds.binary_search_by_key(&table, |k| k.id) {
            Ok(at) => at,
            Err(_) => panic!("table {table} is not declared"),
        }
    }

    /// The table's lanes: 0 for a table of records.
    pub(crate) fn lanes(&self, table: TableId) -> usize {
        self.kinds[self.kind(table)].lanes
    }

    /// Whether the table is read by range.
    pub(crate) fn ordered(&self, table: TableId) -> bool {
        self.kinds[self.kind(table)].ordered
    }

    // ---- room

    /// Ring bytes that any sequence of blocks can take now, a block lost
    /// where the ring wraps counted.
    fn ring_room(&self) -> usize {
        let cap = self.ring.len();
        if self.used == 0 {
            cap - MAX_BLOCK
        } else if self.head >= self.tail {
            (cap - self.used).saturating_sub(MAX_BLOCK)
        } else {
            self.tail - self.head
        }
    }

    /// What is short of the room one record needs, if anything: the bound
    /// to name in a refusal.
    pub(crate) fn short(&self) -> Option<&'static str> {
        if self.pinned_bytes + limits::RECORD_BYTES > self.pin_bytes
            || self.pins.room() < limits::RECORD_ENTRIES
        {
            return Some("pin_bytes");
        }
        if self.ops.room() < limits::RECORD_ENTRIES {
            return Some("the ring of operands");
        }
        if self.ranges.len() - self.ranges_len < limits::RECORD_RANGE_DELETIONS {
            return Some("the list of pinned ranges");
        }
        if self.ring_room() < RECORD_ROOM || self.free.len() < limits::RECORD_ENTRIES {
            return Some("state_table_bytes");
        }
        None
    }

    /// Whether a load of `bytes` may take room beyond the record's.
    fn spare(&self, bytes: usize) -> bool {
        self.ring_room() >= RECORD_ROOM + round(bytes) && self.free.len() > limits::RECORD_ENTRIES
    }

    fn roomy(&self) -> bool {
        self.ring_room() >= 2 * RECORD_ROOM && self.free.len() >= 2 * limits::RECORD_ENTRIES
    }

    /// Moves the hand until the room for one record and as much again for
    /// loads is free, looking at most [`EVICT_LOOK`] blocks for each of
    /// `entries`. Returns whether the room for one record is free.
    pub(crate) fn make_room(&mut self, entries: usize) -> bool {
        let mut looks = EVICT_LOOK * entries.max(1);
        let mut copied = 0;
        while looks > 0 && !self.roomy() {
            looks -= 1;
            if !self.hand(&mut copied) {
                break;
            }
        }
        self.short().is_none()
    }

    // ---- the ring

    /// Takes `n` bytes, rounded already, at the head.
    fn take(&mut self, n: usize) -> Option<usize> {
        let cap = self.ring.len();
        if self.used == 0 {
            self.head = 0;
            self.tail = 0;
        }
        if self.used + n > cap {
            return None;
        }
        if self.head >= self.tail {
            if cap - self.head < n {
                if self.tail < n {
                    return None;
                }
                let rest = cap - self.head;
                if rest >= HEADER {
                    self.put_header(self.head, SKIP, rest as u32);
                }
                self.used += rest;
                self.head = 0;
            }
        } else if self.tail - self.head < n {
            return None;
        }
        let at = self.head;
        self.head += n;
        if self.head == cap {
            self.head = 0;
        }
        self.used += n;
        Some(at)
    }

    fn put_header(&mut self, at: usize, id: u32, len: u32) {
        self.ring[at..at + 4].copy_from_slice(&id.to_le_bytes());
        self.ring[at + 4..at + 8].copy_from_slice(&len.to_le_bytes());
    }

    fn header(&self, at: usize) -> (u32, usize) {
        let word = |i: usize| {
            u32::from_le_bytes([
                self.ring[i],
                self.ring[i + 1],
                self.ring[i + 2],
                self.ring[i + 3],
            ])
        };
        (word(at), word(at + 4) as usize)
    }

    fn pass(&mut self, len: usize) {
        self.used -= len;
        self.tail += len;
        if self.tail == self.ring.len() {
            self.tail = 0;
        }
    }

    /// Moves the hand over one block. Returns false when it cannot move:
    /// the ring is empty, or a pinned entry is at the tail and the copy
    /// budget is spent.
    fn hand(&mut self, copied: &mut usize) -> bool {
        if self.used == 0 {
            return false;
        }
        let cap = self.ring.len();
        if cap - self.tail < HEADER {
            self.used -= cap - self.tail;
            self.tail = 0;
            return true;
        }
        let (id, len) = self.header(self.tail);
        if id == SKIP {
            self.used -= len;
            self.tail = 0;
            return true;
        }
        if id == DEAD {
            self.pass(len);
            return true;
        }
        let i = id as usize;
        let pinned = self.entries[i].flags & PINNED != 0;
        let budget = *copied == 0 || *copied + len <= COPY_BUDGET;
        if !pinned && !(budget && self.clock[i].get()) {
            self.forget(id);
            self.pass(len);
            self.evicted += 1;
            return true;
        }
        if !budget {
            return false;
        }
        let from = self.tail;
        self.pass(len);
        let Some(to) = self.take(len) else {
            // Not while the room for a record is kept; the hand then stops.
            self.tail = from;
            self.used += len;
            return false;
        };
        self.ring.copy_within(from..from + len, to);
        self.entries[i].at = to as u32;
        self.clock[i].set(false);
        *copied += len;
        self.moved += len as u64;
        true
    }

    // ---- entries

    fn key(&self, id: u32) -> &[u8] {
        let e = &self.entries[id as usize];
        let at = e.at as usize + HEADER;
        &self.ring[at..at + e.klen as usize]
    }

    fn value(&self, id: u32) -> &[u8] {
        let e = &self.entries[id as usize];
        let at = e.at as usize + HEADER + e.klen as usize;
        &self.ring[at..at + e.vlen as usize]
    }

    fn hash(kind: usize, key: &[u8]) -> u32 {
        entry_hash(kind, key)
    }

    /// Gives the table the tags it keeps for the edge.
    pub(crate) fn tag(&mut self, tags: Arc<Residency>) {
        self.tags = Some(tags);
    }

    /// Empties the table, keeping its room, for an engine built again at
    /// `r`: it starts cold, as a new primary's does, and allocates nothing.
    pub(crate) fn clear(&mut self, r: Lsn) {
        for kind in &mut self.kinds {
            kind.root = NONE;
            kind.head = false;
            kind.ranges = 0;
        }
        self.head = 0;
        self.tail = 0;
        self.used = 0;
        self.entries.fill(EMPTY);
        for c in &self.clock {
            c.set(false);
        }
        self.free.clear();
        self.free.extend((0..self.entries.len() as u32).rev());
        self.index.fill(NONE);
        self.ops.clear();
        self.pins.clear();
        self.ranges_front = 0;
        self.ranges_len = 0;
        self.pinned_bytes = 0;
        self.r = r;
        if let Some(tags) = &self.tags {
            tags.clear();
        }
    }

    fn find(&self, kind: usize, key: &[u8]) -> Option<u32> {
        let h = Table::hash(kind, key);
        let mut slot = h as usize & self.mask;
        loop {
            let id = self.index[slot];
            if id == NONE {
                return None;
            }
            let e = &self.entries[id as usize];
            if e.hash == h && e.table as usize == kind && self.key(id) == key {
                return Some(id);
            }
            slot = (slot + 1) & self.mask;
        }
    }

    fn index_insert(&mut self, id: u32) {
        let mut slot = self.entries[id as usize].hash as usize & self.mask;
        while self.index[slot] != NONE {
            slot = (slot + 1) & self.mask;
        }
        self.index[slot] = id;
    }

    fn index_remove(&mut self, id: u32) {
        let mut slot = self.entries[id as usize].hash as usize & self.mask;
        while self.index[slot] != id {
            slot = (slot + 1) & self.mask;
        }
        // Shift back the entries after it that probed past it.
        let mut hole = slot;
        let mut next = (hole + 1) & self.mask;
        loop {
            let other = self.index[next];
            if other == NONE {
                break;
            }
            let home = self.entries[other as usize].hash as usize & self.mask;
            if next.wrapping_sub(home) & self.mask >= next.wrapping_sub(hole) & self.mask {
                self.index[hole] = other;
                hole = next;
            }
            next = (next + 1) & self.mask;
        }
        self.index[hole] = NONE;
    }

    /// A new entry for `key` with room for a value of `vlen` bytes.
    fn new_entry(&mut self, kind: usize, key: &[u8], vlen: usize, flags: u8) -> u32 {
        let id = self.free.pop().expect("the room for a record was not kept");
        let len = round(key.len() + vlen);
        let at = self.take(len).expect("the room for a record was not kept");
        self.put_header(at, id, len as u32);
        self.ring[at + HEADER..at + HEADER + key.len()].copy_from_slice(key);
        self.entries[id as usize] = Entry {
            at: at as u32,
            len: len as u32,
            vlen: vlen as u32,
            hash: Table::hash(kind, key),
            klen: key.len() as u16,
            table: kind as u16,
            flags,
            ..EMPTY
        };
        self.clock[id as usize].set(false);
        self.index_insert(id);
        if self.kinds[kind].ordered {
            self.order_insert(kind, id);
        } else {
            self.list_insert(kind, id);
        }
        if let Some(tags) = &self.tags {
            tags.slot(self.entries[id as usize].hash)
                .store(1, Ordering::Relaxed);
        }
        id
    }

    /// Gives the entry room for a value of `vlen` bytes, moving it to the
    /// head if its block is too small.
    fn resize(&mut self, id: u32, vlen: usize) {
        let e = self.entries[id as usize];
        let klen = e.klen as usize;
        let len = round(klen + vlen);
        if len <= e.len as usize {
            self.entries[id as usize].vlen = vlen as u32;
            return;
        }
        let at = self.take(len).expect("the room for a record was not kept");
        self.put_header(at, id, len as u32);
        let from = e.at as usize + HEADER;
        self.ring.copy_within(from..from + klen, at + HEADER);
        self.put_header(e.at as usize, DEAD, e.len);
        if e.flags & PINNED != 0 {
            self.pinned_bytes = self.pinned_bytes - e.len as usize + len;
        }
        let entry = &mut self.entries[id as usize];
        entry.at = at as u32;
        entry.len = len as u32;
        entry.vlen = vlen as u32;
    }

    fn value_mut(&mut self, id: u32) -> &mut [u8] {
        let e = &self.entries[id as usize];
        let at = e.at as usize + HEADER + e.klen as usize;
        &mut self.ring[at..at + e.vlen as usize]
    }

    fn set_value(&mut self, id: u32, value: &[u8]) {
        self.resize(id, value.len());
        self.value_mut(id).copy_from_slice(value);
    }

    fn set_lanes(&mut self, id: u32, lanes: &[i128]) {
        self.resize(id, lanes.len() * 16);
        for (chunk, lane) in self
            .value_mut(id)
            .as_chunks_mut::<16>()
            .0
            .iter_mut()
            .zip(lanes)
        {
            chunk.copy_from_slice(&lane.to_le_bytes());
        }
    }

    /// Takes an entry out of the table: its block dies, its slot is free.
    fn remove(&mut self, id: u32) {
        let e = self.entries[id as usize];
        let kind = e.table as usize;
        if self.kinds[kind].ordered {
            self.order_remove(kind, id);
        } else {
            self.list_remove(kind, id);
        }
        self.detach_ops(id);
        self.index_remove(id);
        if e.flags & PINNED != 0 {
            self.pinned_bytes -= e.len as usize;
        }
        self.put_header(e.at as usize, DEAD, e.len);
        if let Some(tags) = &self.tags {
            tags.slot(e.hash).store(0, Ordering::Relaxed);
        }
        self.entries[id as usize] = EMPTY;
        self.free.push(id);
    }

    /// Evicts an entry: what was known of the gap before it is forgotten.
    fn forget(&mut self, id: u32) {
        let kind = self.entries[id as usize].table as usize;
        if self.kinds[kind].ordered {
            match self.before(kind, id) {
                Some(prev) => self.entries[prev as usize].flags &= !GAP,
                None => self.kinds[kind].head = false,
            }
        }
        self.remove(id);
    }

    fn pin(&mut self, id: u32, lsn: Lsn) {
        let e = &mut self.entries[id as usize];
        if e.flags & PINNED == 0 {
            e.flags |= PINNED;
            self.pinned_bytes += e.len as usize;
        }
        e.lsn = lsn.0;
        self.pins.push((id, lsn.0));
        self.clock[id as usize].set(true);
    }

    // ---- the resident list: a doubly-linked list for unordered tables

    fn list_insert(&mut self, kind: usize, id: u32) {
        let head = self.kinds[kind].root;
        self.entries[id as usize].left = NONE;
        self.entries[id as usize].right = head;
        if head != NONE {
            self.entries[head as usize].left = id;
        }
        self.kinds[kind].root = id;
    }

    fn list_remove(&mut self, kind: usize, id: u32) {
        let prev = self.entries[id as usize].left;
        let next = self.entries[id as usize].right;
        if prev != NONE {
            self.entries[prev as usize].right = next;
        } else {
            self.kinds[kind].root = next;
        }
        if next != NONE {
            self.entries[next as usize].left = prev;
        }
        self.entries[id as usize].left = NONE;
        self.entries[id as usize].right = NONE;
    }

    // ---- the ordered index: a treap for each table read by range

    fn split(&mut self, node: u32, key: &[u8], equal_left: bool) -> (u32, u32) {
        if node == NONE {
            return (NONE, NONE);
        }
        let left_side = if equal_left {
            self.key(node) <= key
        } else {
            self.key(node) < key
        };
        if left_side {
            let (l, r) = self.split(self.entries[node as usize].right, key, equal_left);
            self.entries[node as usize].right = l;
            (node, r)
        } else {
            let (l, r) = self.split(self.entries[node as usize].left, key, equal_left);
            self.entries[node as usize].left = r;
            (l, node)
        }
    }

    fn merge(&mut self, a: u32, b: u32) -> u32 {
        if a == NONE {
            return b;
        }
        if b == NONE {
            return a;
        }
        if self.entries[a as usize].hash >= self.entries[b as usize].hash {
            let r = self.merge(self.entries[a as usize].right, b);
            self.entries[a as usize].right = r;
            a
        } else {
            let l = self.merge(a, self.entries[b as usize].left);
            self.entries[b as usize].left = l;
            b
        }
    }

    /// The entry's key, copied into the table's key buffer and taken out.
    fn take_key(&mut self, id: u32) -> Vec<u8> {
        let mut key = std::mem::take(&mut self.key);
        key.clear();
        let e = &self.entries[id as usize];
        let at = e.at as usize + HEADER;
        key.extend_from_slice(&self.ring[at..at + e.klen as usize]);
        key
    }

    fn order_insert(&mut self, kind: usize, id: u32) {
        let key = self.take_key(id);
        let (l, r) = self.split(self.kinds[kind].root, &key, false);
        self.key = key;
        let left = self.merge(l, id);
        self.kinds[kind].root = self.merge(left, r);
    }

    fn order_remove(&mut self, kind: usize, id: u32) {
        let key = self.take_key(id);
        let (l, rest) = self.split(self.kinds[kind].root, &key, false);
        let (mid, r) = self.split(rest, &key, true);
        self.key = key;
        debug_assert_eq!(mid, id);
        self.entries[id as usize].left = NONE;
        self.entries[id as usize].right = NONE;
        self.kinds[kind].root = self.merge(l, r);
    }

    /// The first entry of the table inside `from`'s bound.
    fn first_from(&self, kind: usize, from: Bound<&[u8]>) -> Option<u32> {
        let mut node = self.kinds[kind].root;
        let mut best = None;
        while node != NONE {
            if above_start(self.key(node), from) {
                best = Some(node);
                node = self.entries[node as usize].left;
            } else {
                node = self.entries[node as usize].right;
            }
        }
        best
    }

    /// The last entry of the table inside `to`'s bound.
    fn last_to(&self, kind: usize, to: Bound<&[u8]>) -> Option<u32> {
        let mut node = self.kinds[kind].root;
        let mut best = None;
        while node != NONE {
            if below_end(self.key(node), to) {
                best = Some(node);
                node = self.entries[node as usize].right;
            } else {
                node = self.entries[node as usize].left;
            }
        }
        best
    }

    fn after(&self, kind: usize, id: u32) -> Option<u32> {
        self.first_from(kind, Bound::Excluded(self.key(id)))
    }

    fn before(&self, kind: usize, id: u32) -> Option<u32> {
        self.last_to(kind, Bound::Excluded(self.key(id)))
    }

    /// Whether the gap between two neighbours (`None` for an end) is known
    /// to hold no key.
    fn gap_known(&self, kind: usize, a: Option<u32>, b: Option<u32>) -> bool {
        let marked = match a {
            Some(a) => self.entries[a as usize].flags & GAP != 0,
            None => self.kinds[kind].head,
        };
        marked || self.range_covers(kind, a.map(|a| self.key(a)), b.map(|b| self.key(b)))
    }

    fn listed(&self) -> impl Iterator<Item = &PinnedRange> {
        (0..self.ranges_len).map(|i| &self.ranges[(self.ranges_front + i) % self.ranges.len()])
    }

    /// Whether a pinned range holds every key strictly between `a` and `b`.
    fn range_covers(&self, kind: usize, a: Option<&[u8]>, b: Option<&[u8]>) -> bool {
        let Some(b) = b else {
            return false;
        };
        self.kinds[kind].ranges > 0
            && self.listed().any(|r| {
                r.kind == kind
                    && b <= r.to.as_slice()
                    && match a {
                        Some(a) => r.from.as_slice() <= a,
                        None => r.from.is_empty(),
                    }
            })
    }

    /// The position of the newest pinned range that holds `key`.
    fn pinned_range(&self, kind: usize, key: &[u8]) -> Option<u64> {
        if self.kinds[kind].ranges == 0 {
            return None;
        }
        self.listed()
            .filter(|r| r.kind == kind && r.from.as_slice() <= key && key < r.to.as_slice())
            .map(|r| r.lsn)
            .max()
    }

    // ---- reads, for `decide` and `query`

    /// The record under `key`, if the table knows it.
    pub(crate) fn get(&self, table: TableId, key: &[u8]) -> Look<Option<&[u8]>> {
        let kind = self.kind(table);
        match self.find(kind, key) {
            Some(id) => {
                let flags = self.entries[id as usize].flags;
                if flags & PARTIAL != 0 {
                    return Look::Unknown;
                }
                self.clock[id as usize].set(true);
                if flags & ABSENT != 0 {
                    Look::Known(None)
                } else {
                    Look::Known(Some(self.value(id)))
                }
            }
            None if self.pinned_range(kind, key).is_some() => Look::Known(None),
            None => Look::Unknown,
        }
    }

    /// The counter under `key`, if the table knows it whole: whether it is
    /// present, its lanes written into `lanes`.
    pub(crate) fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Look<bool> {
        let kind = self.kind(table);
        lanes.fill(0);
        match self.find(kind, key) {
            Some(id) => {
                let e = &self.entries[id as usize];
                if e.flags & PARTIAL != 0 {
                    return Look::Unknown;
                }
                self.clock[id as usize].set(true);
                if e.flags & ABSENT != 0 {
                    Look::Known(false)
                } else {
                    counter_lanes(self.value(id), lanes);
                    Look::Known(true)
                }
            }
            None if self.pinned_range(kind, key).is_some() => Look::Known(false),
            None => Look::Unknown,
        }
    }

    /// Every `(TableId, key)` currently known whole in this table, for the
    /// simulator's oracle.
    pub(crate) fn resident_keys(&self) -> Vec<(TableId, Vec<u8>)> {
        let mut out = Vec::new();
        for (idx, e) in self.entries.iter().enumerate() {
            if e.table != u16::MAX && (e.flags & PARTIAL) == 0 {
                let table = self.kinds[e.table as usize].id;
                out.push((table, self.key(idx as u32).to_vec()));
            }
        }
        out
    }

    /// For a counter that is not whole, read from a version at `x` at or
    /// above R: adds into `lanes` the operands held above `x`, and returns
    /// whether the base at `x` is to be read as absent (a pinned range above
    /// `x` holds the key).
    pub(crate) fn fold_above(
        &self,
        table: TableId,
        key: &[u8],
        x: Lsn,
        lanes: &mut [i128],
    ) -> bool {
        let kind = self.kind(table);
        // An operand still held was written after the newest range deletion
        // that holds the key, which took every one before it: at its
        // position too, when the same record deleted the range and then
        // added.
        let cut = self.pinned_range(kind, key).unwrap_or(0);
        if let Some(id) = self.find(kind, key) {
            let mut op = self.entries[id as usize].ops;
            while op != NONE {
                let o = &self.ops.slots[op as usize];
                if o.lsn > x.0 && o.lsn >= cut {
                    for (l, a) in lanes.iter_mut().zip(&o.lanes) {
                        *l = l.wrapping_add(*a);
                    }
                }
                op = o.next;
            }
        }
        cut > x.0
    }

    /// Whether a counter that is not whole has operands that count above
    /// `x`: it is then present, whatever its base.
    pub(crate) fn added_above(&self, table: TableId, key: &[u8], x: Lsn) -> bool {
        let kind = self.kind(table);
        let cut = self.pinned_range(kind, key).unwrap_or(0);
        let Some(id) = self.find(kind, key) else {
            return false;
        };
        let mut op = self.entries[id as usize].ops;
        while op != NONE {
            let o = &self.ops.slots[op as usize];
            if o.lsn > x.0 && o.lsn >= cut {
                return true;
            }
            op = o.next;
        }
        false
    }

    /// Visits the records of `range`, at most `limit`, if the table knows
    /// every key the read passes. `Known(true)` when the range was read to
    /// its end.
    pub(crate) fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Look<bool> {
        let kind = self.kind(table);
        assert!(
            self.kinds[kind].ordered,
            "table {table} is read by key only: it has no range read"
        );
        let mut left = limit.min(limits::RANGE_RECORDS);
        let reverse = range.is_reverse();
        // The first entry the read meets, and its neighbour on the side the
        // read comes from.
        let (mut cur, mut prev) = if reverse {
            let cur = self.last_to(kind, range.end());
            let prev = match cur {
                Some(c) => self.after(kind, c),
                None => self.first_from(kind, Bound::Unbounded),
            };
            (cur, prev)
        } else {
            let cur = self.first_from(kind, range.start());
            let prev = match cur {
                Some(c) => self.before(kind, c),
                None => self.last_to(kind, Bound::Unbounded),
            };
            (cur, prev)
        };
        let edge = if reverse { range.end() } else { range.start() };
        let exact = matches!((edge, cur), (Bound::Included(k), Some(c)) if self.key(c) == k);
        if !exact && !self.gap_between(kind, reverse, prev, cur) {
            return Look::Unknown;
        }
        loop {
            let Some(c) = cur else {
                return Look::Known(true);
            };
            let inside = if reverse {
                above_start(self.key(c), range.start())
            } else {
                below_end(self.key(c), range.end())
            };
            if !inside {
                return Look::Known(true);
            }
            if self.entries[c as usize].flags & ABSENT == 0 {
                if left == 0 {
                    return Look::Known(false);
                }
                left -= 1;
                self.clock[c as usize].set(true);
                visit(self.key(c), self.value(c));
            }
            prev = Some(c);
            cur = if reverse {
                self.before(kind, c)
            } else {
                self.after(kind, c)
            };
            if !self.gap_between(kind, reverse, prev, cur) {
                return Look::Unknown;
            }
        }
    }

    /// Whether the gap between `near`, the entry a read comes from, and
    /// `far`, the next it meets, is known.
    fn gap_between(&self, kind: usize, reverse: bool, near: Option<u32>, far: Option<u32>) -> bool {
        if reverse {
            self.gap_known(kind, far, near)
        } else {
            self.gap_known(kind, near, far)
        }
    }

    /// Whether `key` has an entry, a partial counter included.
    pub(crate) fn resident(&self, table: TableId, key: &[u8]) -> bool {
        self.find(self.kind(table), key).is_some()
    }

    /// Whether a read of `key` would be answered: a record, a whole
    /// counter, or a key known to hold nothing. Marks nothing read.
    pub(crate) fn knows(&self, table: TableId, key: &[u8]) -> bool {
        let kind = self.kind(table);
        match self.find(kind, key) {
            Some(id) => self.entries[id as usize].flags & PARTIAL == 0,
            None => self.pinned_range(kind, key).is_some(),
        }
    }

    // ---- writes, by `apply` at position `lsn`: they take only the room
    // kept for one record

    /// The entry for `key`, made resident as absent if it was not.
    fn entry_for(&mut self, kind: usize, key: &[u8], vlen: usize) -> u32 {
        match self.find(kind, key) {
            Some(id) => id,
            None => {
                let id = self.new_entry(kind, key, vlen, ABSENT);
                self.inherit_gap(kind, id);
                id
            }
        }
    }

    /// A new entry inside a gap known to hold no key keeps both its gaps
    /// known.
    fn inherit_gap(&mut self, kind: usize, id: u32) {
        if !self.kinds[kind].ordered {
            return;
        }
        let known = match self.before(kind, id) {
            Some(prev) => self.entries[prev as usize].flags & GAP != 0,
            None => self.kinds[kind].head,
        };
        if known {
            self.entries[id as usize].flags |= GAP;
        }
    }

    pub(crate) fn put(&mut self, table: TableId, key: &[u8], value: &[u8], lsn: Lsn) {
        let kind = self.kind(table);
        let id = self.entry_for(kind, key, value.len());
        self.detach_ops(id);
        self.entries[id as usize].flags &= !(ABSENT | PARTIAL);
        self.set_value(id, value);
        self.pin(id, lsn);
    }

    pub(crate) fn delete(&mut self, table: TableId, key: &[u8], lsn: Lsn) {
        let kind = self.kind(table);
        let id = self.entry_for(kind, key, 0);
        self.detach_ops(id);
        let e = &mut self.entries[id as usize];
        e.flags = (e.flags & !PARTIAL) | ABSENT;
        e.vlen = 0;
        self.pin(id, lsn);
    }

    /// Deletes `from..to`: what is resident in it goes, and the range is
    /// listed with its position until R passes it. A table with no ordered
    /// index is swept over its resident list.
    pub(crate) fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8], lsn: Lsn) {
        let kind = self.kind(table);
        if from >= to {
            return;
        }
        if self.kinds[kind].ordered {
            // The gap across the range is known only if the gaps at both
            // its ends were.
            let mut last_gap = None;
            while let Some(id) = self.first_from(kind, Bound::Included(from)) {
                if self.key(id) >= to {
                    break;
                }
                last_gap = Some(self.entries[id as usize].flags & GAP != 0);
                self.remove(id);
            }
            if last_gap == Some(false) {
                match self.last_to(kind, Bound::Excluded(from)) {
                    Some(prev) => self.entries[prev as usize].flags &= !GAP,
                    None => self.kinds[kind].head = false,
                }
            }
        } else {
            let mut cur = self.kinds[kind].root;
            while cur != NONE {
                let next = self.entries[cur as usize].right;
                let k = self.key(cur);
                if from <= k && k < to {
                    self.remove(cur);
                }
                cur = next;
            }
        }
        assert!(
            self.ranges_len < self.ranges.len(),
            "the room for a record was not kept"
        );
        let at = (self.ranges_front + self.ranges_len) % self.ranges.len();
        let r = &mut self.ranges[at];
        r.kind = kind;
        r.from.clear();
        r.from.extend_from_slice(from);
        r.to.clear();
        r.to.extend_from_slice(to);
        r.lsn = lsn.0;
        self.ranges_len += 1;
        self.kinds[kind].ranges += 1;
    }

    pub(crate) fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128], lsn: Lsn) {
        let kind = self.kind(table);
        let width = self.kinds[kind].lanes;
        assert!(
            lanes.len() <= width,
            "table {table} has {width} lanes; {} were added",
            lanes.len()
        );
        match self.find(kind, key) {
            Some(id) if self.entries[id as usize].flags & PARTIAL == 0 => {
                // Whole: added in place.
                let mut sum = [0i128; limits::COUNTER_LANES];
                if self.entries[id as usize].flags & ABSENT == 0 {
                    counter_lanes(self.value(id), &mut sum[..width]);
                }
                for (s, a) in sum.iter_mut().zip(lanes) {
                    *s = s.wrapping_add(*a);
                }
                self.entries[id as usize].flags &= !ABSENT;
                self.set_lanes(id, &sum[..width]);
                self.pin(id, lsn);
            }
            found => {
                // Not whole: an operand, and no load asked for.
                let id = match found {
                    Some(id) => id,
                    None => self.new_entry(kind, key, 0, PARTIAL),
                };
                let mut op = Op {
                    entry: id,
                    next: NONE,
                    lsn: lsn.0,
                    lanes: [0; limits::COUNTER_LANES],
                };
                op.lanes[..lanes.len()].copy_from_slice(lanes);
                let at = self.ops.push(op) as u32;
                let e = self.entries[id as usize];
                if e.ops == NONE {
                    self.entries[id as usize].ops = at;
                } else {
                    self.ops.slots[e.ops_last as usize].next = at;
                }
                self.entries[id as usize].ops_last = at;
                self.pin(id, lsn);
            }
        }
    }

    fn detach_ops(&mut self, id: u32) {
        let mut op = self.entries[id as usize].ops;
        while op != NONE {
            let o = &mut self.ops.slots[op as usize];
            o.entry = NONE;
            op = o.next;
        }
        self.entries[id as usize].ops = NONE;
        self.entries[id as usize].ops_last = NONE;
    }

    // ---- loads, installed only by the rule

    /// Installs the record under `key` as a version at `x` holds it. Returns
    /// false when `x` is below R, so the load must be asked again; true
    /// otherwise, installed or not (resident already, or no room beyond the
    /// record's).
    pub(crate) fn install(
        &mut self,
        table: TableId,
        key: &[u8],
        value: Option<&[u8]>,
        x: Lsn,
    ) -> bool {
        if x < self.r {
            return false;
        }
        let kind = self.kind(table);
        if self.kinds[kind].lanes > 0 {
            self.install_counter(kind, key, value, x);
        } else {
            self.install_record(kind, key, value, x);
        }
        true
    }

    fn install_record(
        &mut self,
        kind: usize,
        key: &[u8],
        value: Option<&[u8]>,
        x: Lsn,
    ) -> Option<u32> {
        if let Some(id) = self.find(kind, key) {
            return Some(id);
        }
        let value = match self.pinned_range(kind, key) {
            Some(at) if at > x.0 => None,
            _ => value,
        };
        let vlen = value.map_or(0, <[u8]>::len);
        if !self.spare(key.len() + vlen) {
            return None;
        }
        let id = self.new_entry(kind, key, vlen, if value.is_none() { ABSENT } else { 0 });
        if let Some(v) = value {
            self.value_mut(id).copy_from_slice(v);
        }
        self.inherit_gap(kind, id);
        Some(id)
    }

    fn install_counter(&mut self, kind: usize, key: &[u8], base: Option<&[u8]>, x: Lsn) {
        let found = self.find(kind, key);
        if found.is_some_and(|id| self.entries[id as usize].flags & PARTIAL == 0) {
            return;
        }
        let width = self.kinds[kind].lanes;
        if !self.spare(key.len() + width * 16) {
            return;
        }
        let table = self.kinds[kind].id;
        let mut sum = [0i128; limits::COUNTER_LANES];
        let cut = self.fold_above(table, key, x, &mut sum[..width]);
        let mut present = self.added_above(table, key, x);
        if let Some(base) = base.filter(|_| !cut) {
            let mut lanes = [0i128; limits::COUNTER_LANES];
            counter_lanes(base, &mut lanes[..width]);
            for (s, l) in sum.iter_mut().zip(&lanes) {
                *s = s.wrapping_add(*l);
            }
            present = true;
        }
        let id = match found {
            Some(id) => {
                self.detach_ops(id);
                id
            }
            None => self.new_entry(kind, key, 0, 0),
        };
        let e = &mut self.entries[id as usize];
        e.flags &= !PARTIAL;
        if present {
            e.flags &= !ABSENT;
            self.set_lanes(id, &sum[..width]);
        } else {
            e.flags |= ABSENT;
            e.vlen = 0;
        }
    }

    /// Installs what a loader read of a range from a version at `x`: the
    /// entry at `low` (a record or absent; `None` for the table's start),
    /// the records after it in key order, and the entry at `high` (`None`
    /// for the table's end). Both bounds are entries, so every gap from
    /// `low` to `high` lies between two entries, and each is then known.
    /// Returns false when `x` is below R.
    pub(crate) fn install_range<'k>(
        &mut self,
        table: TableId,
        low: Option<(&'k [u8], Option<&'k [u8]>)>,
        records: impl Iterator<Item = (&'k [u8], &'k [u8])>,
        high: Option<(&'k [u8], Option<&'k [u8]>)>,
        x: Lsn,
    ) -> bool {
        if x < self.r {
            return false;
        }
        let kind = self.kind(table);
        assert!(self.kinds[kind].ordered, "table {table} has no range read");
        let first = match low {
            Some((k, v)) => match self.install_record(kind, k, v, x) {
                Some(id) => Some(id),
                None => return true,
            },
            None => None,
        };
        let mut last = first;
        for (k, v) in records {
            match self.install_record(kind, k, Some(v), x) {
                Some(id) => last = Some(id),
                None => {
                    // No room for it: no gap is marked past what fit.
                    self.mark_gaps(kind, low.is_none(), first, last, false);
                    return true;
                }
            }
        }
        let to_end = match high {
            Some((k, v)) => match self.install_record(kind, k, v, x) {
                Some(id) => {
                    last = Some(id);
                    false
                }
                None => {
                    self.mark_gaps(kind, low.is_none(), first, last, false);
                    return true;
                }
            },
            None => true,
        };
        self.mark_gaps(kind, low.is_none(), first, last, to_end);
        true
    }

    /// Marks known every gap between two entries from `first` (the table's
    /// start when `from_start`) to `last` (the table's end when `to_end`).
    fn mark_gaps(
        &mut self,
        kind: usize,
        from_start: bool,
        first: Option<u32>,
        last: Option<u32>,
        to_end: bool,
    ) {
        if !to_end && last.is_none() {
            return;
        }
        let mut cur = if from_start {
            self.kinds[kind].head = true;
            self.first_from(kind, Bound::Unbounded)
        } else {
            first
        };
        while let Some(c) = cur {
            if !to_end && Some(c) == last {
                return;
            }
            self.entries[c as usize].flags |= GAP;
            cur = self.after(kind, c);
        }
    }

    // ---- R

    /// Takes a newer version's position: writes at or below it are clean,
    /// operands and pinned ranges at or below it leave.
    pub(crate) fn advance(&mut self, r: Lsn) {
        if r <= self.r {
            return;
        }
        self.r = r;
        while let Some(o) = self.ops.front().filter(|o| o.lsn <= r.0) {
            if o.entry != NONE {
                let e = &mut self.entries[o.entry as usize];
                e.ops = o.next;
                if o.next == NONE {
                    e.ops_last = NONE;
                    if e.flags & PARTIAL != 0 {
                        // Every version from R on holds what it held.
                        self.remove(o.entry);
                    }
                }
            }
            self.ops.pop();
        }
        while let Some((id, lsn)) = self.pins.front().filter(|p| p.1 <= r.0) {
            let e = &mut self.entries[id as usize];
            if e.flags & PINNED != 0 && e.lsn == lsn && e.ops == NONE {
                e.flags &= !PINNED;
                self.pinned_bytes -= e.len as usize;
            }
            self.pins.pop();
        }
        while self.ranges_len > 0 && self.ranges[self.ranges_front].lsn <= r.0 {
            let kind = self.ranges[self.ranges_front].kind;
            self.kinds[kind].ranges -= 1;
            self.ranges_front = (self.ranges_front + 1) % self.ranges.len();
            self.ranges_len -= 1;
        }
    }
}

/// The hash of a key of the table at `kind` in the sorted tables: the hash
/// index's, the ordered index's priority and the residency tags'. It is
/// keyed with a secret of the process ([`table_seed`]), so that nobody who
/// chooses keys can make them share slots of the index or line them up as
/// one path down the ordered index (D611). Nothing outside the process
/// depends on its values.
pub(crate) fn entry_hash(kind: usize, key: &[u8]) -> u32 {
    let h = siphash13(table_seed(), key) ^ (kind as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (h ^ (h >> 32)) as u32
}

/// The key of [`entry_hash`]: 128 bits drawn from the operating system the
/// first time a table hashes a key, the same for every table of the process.
fn table_seed() -> &'static [u8; 16] {
    static SEED: OnceLock<[u8; 16]> = OnceLock::new();
    SEED.get_or_init(|| {
        let mut seed = [0u8; 16];
        if OsEntropy.fill_bytes(&mut seed).is_err() {
            // The keys of the standard library's hashers come from the same
            // source, with fallbacks of their own.
            let state = RandomState::new();
            seed[..8].copy_from_slice(&state.hash_one(0u8).to_le_bytes());
            seed[8..].copy_from_slice(&state.hash_one(1u8).to_le_bytes());
        }
        seed
    })
}

/// The most misses one run records; later misses are found by the next run.
pub(crate) const MISSES_MAX: usize = 256;

/// What a run missed: the keys and ranges to load, with each range's limit
/// in the order the ranges were named.
pub(crate) struct Misses {
    pub(crate) set: ReadSet,
    pub(crate) limits: Vec<usize>,
}

/// A set with room for `keys` keys of the longest length, reserved at
/// start so that naming them on the partition thread allocates nothing.
pub(crate) fn reserved(keys: usize) -> ReadSet {
    let mut set = ReadSet::new();
    let longest = [0xFF; limits::KEY_BYTES];
    for _ in 0..keys {
        set.key(TableId(0), &longest);
    }
    set.clear();
    set
}

impl Misses {
    pub(crate) fn new() -> Misses {
        Misses {
            set: reserved(2 * MISSES_MAX),
            limits: Vec::with_capacity(MISSES_MAX),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.set.clear();
        self.limits.clear();
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    fn key(&mut self, table: TableId, key: &[u8]) {
        if self.set.len() < MISSES_MAX {
            self.set.key(table, key);
        }
    }

    fn range(&mut self, table: TableId, range: KeyRange<'_>, limit: usize) {
        if self.set.len() < MISSES_MAX {
            self.set.range(table, range);
            self.limits.push(limit);
        }
    }
}

/// The reader `decide` and `query` are given: the engine's table, with a
/// recorder of what it cannot answer.
pub(crate) struct Reads<'a> {
    pub(crate) table: &'a Table,
    pub(crate) misses: &'a RefCell<Misses>,
    /// The keys `apply` names ahead, gathered after a run.
    pub(crate) named: &'a RefCell<ReadSet>,
}

impl Reads<'_> {
    /// Whether the run missed.
    pub(crate) fn missed(&self) -> bool {
        !self.misses.borrow().is_empty()
    }

    /// Whether a record the facts name for `apply` is not known to the
    /// table; each one that is not is recorded as a miss of the run, so the
    /// run waits for it, and `apply` never reads a record it cannot answer.
    /// Nothing is evicted between this check and `apply`: the hand works
    /// only before a run. What the facts name is first counted against the
    /// limits of one record, and a breach returned, with nothing recorded.
    pub(crate) fn named_missing<A: App>(&self, app: &A, facts: &[A::Fact]) -> Result<bool, Breach> {
        let mut named = self.named.borrow_mut();
        if let Some(breach) = check_names(app, facts, &mut named) {
            return Err(breach);
        }
        let mut missing = false;
        for (table, key) in named.keys() {
            if matches!(self.table.get(table, key), Look::Unknown) {
                self.misses.borrow_mut().key(table, key);
                missing = true;
            }
        }
        Ok(missing)
    }
}

impl StateRead for Reads<'_> {
    fn get(&self, table: TableId, key: &[u8]) -> Result<Option<&[u8]>, NotLoaded> {
        match self.table.get(table, key) {
            Look::Known(value) => Ok(value),
            Look::Unknown => {
                self.misses.borrow_mut().key(table, key);
                Err(NotLoaded)
            }
        }
    }

    fn count(&self, table: TableId, key: &[u8], lanes: &mut [i128]) -> Result<bool, NotLoaded> {
        assert!(
            self.table.lanes(table) > 0,
            "count on table {table}, a table of records"
        );
        match self.table.count(table, key, lanes) {
            Look::Known(present) => Ok(present),
            Look::Unknown => {
                self.misses.borrow_mut().key(table, key);
                Err(NotLoaded)
            }
        }
    }

    fn range(
        &self,
        table: TableId,
        range: KeyRange<'_>,
        limit: usize,
        visit: &mut dyn FnMut(&[u8], &[u8]),
    ) -> Result<bool, NotLoaded> {
        match self.table.range(table, range, limit, visit) {
            Look::Known(done) => Ok(done),
            Look::Unknown => {
                self.misses.borrow_mut().range(table, range, limit);
                Err(NotLoaded)
            }
        }
    }

    fn want(&self, table: TableId, key: &[u8]) {
        if !self.table.resident(table, key) {
            self.misses.borrow_mut().key(table, key);
        }
    }
}

/// The writer `apply` is given on the primary: the engine's table, at the
/// record's position.
pub(crate) struct Writes<'a> {
    pub(crate) table: &'a mut Table,
    pub(crate) lsn: Lsn,
    /// Writes made, for the hand's work before the next run.
    pub(crate) count: usize,
}

impl StateWrite for Writes<'_> {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        self.count += 1;
        self.table.put(table, key, value, self.lsn);
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        self.count += 1;
        self.table.delete(table, key, self.lsn);
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        self.count += 1;
        self.table.delete_range(table, from, to, self.lsn);
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        self.count += 1;
        self.table.add(table, key, lanes, self.lsn);
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        match self.table.get(table, key) {
            Look::Known(value) => value,
            Look::Unknown => panic!(
                "apply read a record of table {table} through named that its fact did not name \
                 in apply_reads"
            ),
        }
    }

    fn boundary(&mut self) {}
}

/// A write held in the overlay; its bytes are in [`Overlay`]'s buffer, as
/// (start, length).
#[derive(Clone, Copy)]
enum HeldWrite {
    Put {
        table: TableId,
        key: (u32, u32),
        value: (u32, u32),
    },
    Delete {
        table: TableId,
        key: (u32, u32),
    },
    Range {
        table: TableId,
        from: (u32, u32),
        to: (u32, u32),
    },
    Add {
        table: TableId,
        key: (u32, u32),
        lanes: [i128; limits::COUNTER_LANES],
        n: u8,
        /// The counter's lanes after the add, when what it held before was
        /// known; a start of `NONE` otherwise.
        sum: (u32, u32),
    },
}

/// The writes of one record, held aside until its `apply` returns with no
/// limit broken, inside the window after a breach. Its room is one
/// record's at every limit, reserved and written at start, so holding a
/// record allocates nothing; the counter of the record's writes takes no
/// write past a limit, so the room is never overrun.
pub(crate) struct Overlay {
    writes: Vec<HeldWrite>,
    bytes: Vec<u8>,
}

impl Overlay {
    pub(crate) fn new() -> Overlay {
        // The keys and values of one record; the ends of its range
        // deletions; a counter's lanes after each add.
        let bytes = limits::RECORD_BYTES
            + 2 * limits::RECORD_RANGE_DELETIONS * limits::KEY_BYTES
            + limits::RECORD_ENTRIES * 16 * limits::COUNTER_LANES;
        let writes = limits::RECORD_ENTRIES + limits::RECORD_RANGE_DELETIONS;
        let none = HeldWrite::Delete {
            table: TableId(0),
            key: (0, 0),
        };
        let mut overlay = Overlay {
            writes: vec![none; writes],
            bytes: vec![1; bytes],
        };
        overlay.clear();
        overlay
    }

    pub(crate) fn clear(&mut self) {
        self.writes.clear();
        self.bytes.clear();
    }

    fn keep(&mut self, bytes: &[u8]) -> (u32, u32) {
        let at = self.bytes.len() as u32;
        self.bytes.extend_from_slice(bytes);
        (at, bytes.len() as u32)
    }

    fn slice(&self, (at, len): (u32, u32)) -> &[u8] {
        &self.bytes[at as usize..(at + len) as usize]
    }

    /// What the record's own writes say of `key`, the latest first: `None`
    /// when it wrote nothing that covers it. A scan back over the writes:
    /// one record's at most, inside the window only.
    fn look(&self, table: TableId, key: &[u8]) -> Option<Look<Option<&[u8]>>> {
        for w in self.writes.iter().rev() {
            match *w {
                HeldWrite::Put {
                    table: t,
                    key: k,
                    value,
                } if t == table && self.slice(k) == key => {
                    return Some(Look::Known(Some(self.slice(value))));
                }
                HeldWrite::Delete { table: t, key: k } if t == table && self.slice(k) == key => {
                    return Some(Look::Known(None));
                }
                HeldWrite::Range { table: t, from, to }
                    if t == table && self.slice(from) <= key && key < self.slice(to) =>
                {
                    return Some(Look::Known(None));
                }
                HeldWrite::Add {
                    table: t,
                    key: k,
                    sum,
                    ..
                } if t == table && self.slice(k) == key => {
                    return Some(if sum.0 == NONE {
                        Look::Unknown
                    } else {
                        Look::Known(Some(self.slice(sum)))
                    });
                }
                _ => {}
            }
        }
        None
    }

    /// Writes what it holds into the engine's table, in the order `apply`
    /// made it, and empties.
    pub(crate) fn release(&mut self, writes: &mut Writes<'_>) {
        for w in &self.writes {
            match *w {
                HeldWrite::Put { table, key, value } => {
                    writes.put(table, self.slice(key), self.slice(value));
                }
                HeldWrite::Delete { table, key } => writes.delete(table, self.slice(key)),
                HeldWrite::Range { table, from, to } => {
                    writes.delete_range(table, self.slice(from), self.slice(to));
                }
                HeldWrite::Add {
                    table,
                    key,
                    lanes,
                    n,
                    ..
                } => writes.add(table, self.slice(key), &lanes[..n as usize]),
            }
        }
        self.clear();
    }
}

/// The writer `apply` is given on the primary inside the window: the
/// record's writes go to the overlay, and what it reads through `named`
/// sees them first, then the engine's table.
pub(crate) struct Holding<'a> {
    pub(crate) overlay: &'a mut Overlay,
    pub(crate) table: &'a Table,
}

impl Holding<'_> {
    fn look(&self, table: TableId, key: &[u8]) -> Look<Option<&[u8]>> {
        match self.overlay.look(table, key) {
            Some(look) => look,
            None => self.table.get(table, key),
        }
    }
}

impl StateWrite for Holding<'_> {
    fn put(&mut self, table: TableId, key: &[u8], value: &[u8]) {
        let key = self.overlay.keep(key);
        let value = self.overlay.keep(value);
        self.overlay
            .writes
            .push(HeldWrite::Put { table, key, value });
    }

    fn delete(&mut self, table: TableId, key: &[u8]) {
        let key = self.overlay.keep(key);
        self.overlay.writes.push(HeldWrite::Delete { table, key });
    }

    fn delete_range(&mut self, table: TableId, from: &[u8], to: &[u8]) {
        if from >= to {
            return;
        }
        let from = self.overlay.keep(from);
        let to = self.overlay.keep(to);
        self.overlay
            .writes
            .push(HeldWrite::Range { table, from, to });
    }

    fn add(&mut self, table: TableId, key: &[u8], lanes: &[i128]) {
        let width = self.table.lanes(table);
        assert!(
            lanes.len() <= width,
            "table {table} has {width} lanes; {} were added",
            lanes.len()
        );
        let mut sum = [0i128; limits::COUNTER_LANES];
        let known = match self.look(table, key) {
            Look::Known(value) => {
                if let Some(value) = value {
                    counter_lanes(value, &mut sum[..width]);
                }
                true
            }
            Look::Unknown => false,
        };
        let sum = if known {
            for (s, a) in sum.iter_mut().zip(lanes) {
                *s = s.wrapping_add(*a);
            }
            let at = self.overlay.bytes.len() as u32;
            for lane in &sum[..width] {
                self.overlay.bytes.extend_from_slice(&lane.to_le_bytes());
            }
            (at, (width * 16) as u32)
        } else {
            (NONE, 0)
        };
        let mut held = [0i128; limits::COUNTER_LANES];
        held[..lanes.len()].copy_from_slice(lanes);
        let key = self.overlay.keep(key);
        self.overlay.writes.push(HeldWrite::Add {
            table,
            key,
            lanes: held,
            n: lanes.len() as u8,
            sum,
        });
    }

    fn named(&self, table: TableId, key: &[u8]) -> Option<&[u8]> {
        match self.look(table, key) {
            Look::Known(value) => value,
            Look::Unknown => panic!(
                "apply read a record of table {table} through named that its fact did not name \
                 in apply_reads"
            ),
        }
    }

    fn boundary(&mut self) {}
}

fn below_end(key: &[u8], end: Bound<&[u8]>) -> bool {
    match end {
        Bound::Included(e) => key <= e,
        Bound::Excluded(e) => key < e,
        Bound::Unbounded => true,
    }
}

fn above_start(key: &[u8], start: Bound<&[u8]>) -> bool {
    match start {
        Bound::Included(s) => key >= s,
        Bound::Excluded(s) => key > s,
        Bound::Unbounded => true,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use zr_base::Rng;

    use super::*;

    const T1: TableId = TableId(1);
    const T2: TableId = TableId(2);
    const T3: TableId = TableId(3);

    fn specs() -> Vec<TableSpec> {
        vec![
            TableSpec::records(T1, "ordered"),
            TableSpec::records(T2, "points").point_only(),
            TableSpec::counters(T3, "counts", 2),
        ]
    }

    fn small() -> Sizes {
        Sizes {
            bytes: 0,
            pin_bytes: 0,
            range_slots: 0,
        }
    }

    /// The store's state at one position.
    #[derive(Clone, Default)]
    struct Model {
        records: BTreeMap<(u16, Vec<u8>), Vec<u8>>,
        counts: BTreeMap<Vec<u8>, [i128; 2]>,
    }

    fn key(rng: &mut Rng) -> Vec<u8> {
        let mut k = vec![b'a' + rng.below(12) as u8];
        if rng.chance(1, 4) {
            k.push(b'a' + rng.below(3) as u8);
        }
        k
    }

    fn bound(rng: &mut Rng) -> Bound<Vec<u8>> {
        match rng.below(3) {
            0 => Bound::Unbounded,
            1 => Bound::Included(key(rng)),
            _ => Bound::Excluded(key(rng)),
        }
    }

    fn as_ref(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
        match b {
            Bound::Included(k) => Bound::Included(k.as_slice()),
            Bound::Excluded(k) => Bound::Excluded(k.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        }
    }

    fn lanes_bytes(l: &[i128; 2]) -> Vec<u8> {
        l.iter().flat_map(|x| x.to_le_bytes()).collect()
    }

    /// Writes one record into the table and into the model.
    fn record(rng: &mut Rng, t: &mut Table, m: &mut Model, lsn: Lsn) {
        for _ in 0..rng.range(1, 3) {
            let table = [T1, T2, T3][rng.below(3) as usize];
            let k = key(rng);
            match rng.below(4) {
                0 if table == T3 => {
                    let add = [rng.below(9) as i128 - 4, rng.below(3) as i128];
                    t.add(T3, &k, &add, lsn);
                    let c = m.counts.entry(k).or_insert([0, 0]);
                    c[0] = c[0].wrapping_add(add[0]);
                    c[1] = c[1].wrapping_add(add[1]);
                }
                0 | 1 if table != T3 => {
                    let mut v = vec![0u8; rng.below(40) as usize];
                    rng.fill(&mut v);
                    t.put(table, &k, &v, lsn);
                    m.records.insert((table.0, k), v);
                }
                2 => {
                    t.delete(table, &k, lsn);
                    if table == T3 {
                        m.counts.remove(&k);
                    } else {
                        m.records.remove(&(table.0, k));
                    }
                }
                _ => {
                    let to = key(rng);
                    t.delete_range(table, &k, &to, lsn);
                    if table == T3 {
                        m.counts.retain(|key, _| !(k <= *key && *key < to));
                    } else {
                        m.records
                            .retain(|(id, key), _| *id != table.0 || !(k <= *key && *key < to));
                    }
                }
            }
        }
    }

    fn check_reads(rng: &mut Rng, t: &Table, m: &Model) {
        for _ in 0..4 {
            let k = key(rng);
            for table in [T1, T2] {
                if let Look::Known(v) = t.get(table, &k) {
                    assert_eq!(
                        v,
                        m.records.get(&(table.0, k.clone())).map(Vec::as_slice),
                        "get {table} {k:?}"
                    );
                }
            }
            let mut lanes = [0i128; 2];
            if let Look::Known(present) = t.count(T3, &k, &mut lanes) {
                let want = m.counts.get(&k);
                assert_eq!(present, want.is_some(), "count {k:?}");
                assert_eq!(lanes, want.copied().unwrap_or([0, 0]), "count {k:?}");
            }
        }
        let (start, end) = (bound(rng), bound(rng));
        let mut range = KeyRange::new(as_ref(&start), as_ref(&end));
        if rng.chance(1, 2) {
            range = range.rev();
        }
        let limit = rng.range(1, 6) as usize;
        let mut seen = Vec::new();
        if let Look::Known(all) = t.range(T1, range, limit, &mut |k, v| {
            seen.push((k.to_vec(), v.to_vec()));
        }) {
            let mut want: Vec<(Vec<u8>, Vec<u8>)> = m
                .records
                .iter()
                .filter(|((id, k), _)| *id == T1.0 && range.contains(k))
                .map(|((_, k), v)| (k.clone(), v.clone()))
                .collect();
            if range.is_reverse() {
                want.reverse();
            }
            let more = want.len() > limit;
            want.truncate(limit);
            assert_eq!(
                seen,
                want,
                "range {start:?}..{end:?} rev {}",
                range.is_reverse()
            );
            assert_eq!(all, !more, "range {start:?}..{end:?} read to its end");
        }
    }

    /// A loader's read of `T1` at `x`: the bounds as entries and the records
    /// between them.
    fn load_range(rng: &mut Rng, t: &mut Table, m: &Model, x: Lsn) -> bool {
        let lo = rng.chance(2, 3).then(|| key(rng));
        let hi = rng.chance(2, 3).then(|| key(rng));
        if let (Some(a), Some(b)) = (&lo, &hi)
            && a >= b
        {
            return true;
        }
        let at = |k: &Vec<u8>| m.records.get(&(T1.0, k.clone())).cloned();
        let lo_v = lo.as_ref().map(at);
        let hi_v = hi.as_ref().map(at);
        let mut between: Vec<(Vec<u8>, Vec<u8>)> = m
            .records
            .iter()
            .filter(|((id, k), _)| {
                *id == T1.0
                    && lo.as_ref().is_none_or(|a| k > a)
                    && hi.as_ref().is_none_or(|b| k < b)
            })
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect();
        // A read stopped at a limit ends at its last record.
        let mut high = hi.clone().map(|k| (k, hi_v.clone().flatten()));
        if between.len() > 2 && rng.chance(1, 3) {
            let cut = rng.below(between.len() as u64) as usize;
            let (k, v) = between[cut].clone();
            between.truncate(cut);
            high = Some((k, Some(v)));
        }
        let low = lo.clone().map(|k| (k, lo_v.clone().flatten()));
        t.install_range(
            T1,
            low.as_ref().map(|(k, v)| (k.as_slice(), v.as_deref())),
            between.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
            high.as_ref().map(|(k, v)| (k.as_slice(), v.as_deref())),
            x,
        )
    }

    /// `engine_table_matches_reference` (2.6): random reads, writes, loads
    /// at random positions, evictions and range deletions beside the store's
    /// state at each position. Every answer the table knows equals the
    /// state at the engine's position.
    #[test]
    fn engine_table_matches_reference() {
        for seed in 0..40 {
            let mut rng = Rng::new(seed);
            let mut t = Table::new(&specs(), small());
            let mut history = vec![Model::default()];
            for _ in 0..3_000 {
                let p = Lsn(history.len() as u64 - 1);
                let x = Lsn(rng.range(t.r().0.saturating_sub(2), p.0));
                match rng.below(100) {
                    0..30 => {
                        let mut m = history.last().cloned().unwrap_or_default();
                        if !t.make_room(1) {
                            // The engine waits for its standby's version
                            // when what is pinned above R leaves no room.
                            t.advance(p);
                        }
                        assert!(t.make_room(1), "room for one record: {:?}", t.short());
                        record(&mut rng, &mut t, &mut m, p.next());
                        history.push(m);
                    }
                    30..38 => t.advance(Lsn(rng.range(t.r().0, p.0))),
                    38..48 => {
                        let mut copied = 0;
                        for _ in 0..rng.below(24) {
                            t.hand(&mut copied);
                        }
                    }
                    48..63 => {
                        let table = [T1, T2, T3][rng.below(3) as usize];
                        let k = key(&mut rng);
                        let m = &history[x.0 as usize];
                        let installed = if table == T3 {
                            let base = m.counts.get(&k).map(lanes_bytes);
                            t.install(table, &k, base.as_deref(), x)
                        } else {
                            let v = m.records.get(&(table.0, k.clone()));
                            t.install(table, &k, v.map(Vec::as_slice), x)
                        };
                        assert_eq!(installed, x >= t.r());
                    }
                    63..73 => {
                        let m = history[x.0 as usize].clone();
                        let installed = load_range(&mut rng, &mut t, &m, x);
                        assert!(installed || x < t.r());
                    }
                    _ => {}
                }
                check_reads(&mut rng, &t, history.last().expect("a position"));
            }
        }
    }

    #[test]
    fn the_room_for_a_record_is_kept_and_named() {
        let mut t = Table::new(&specs(), small());
        assert_eq!(t.short(), None);
        // Pinned writes up to pin_bytes leave no room for one more record.
        let value = vec![7u8; 1 << 20];
        let mut lsn = Lsn::ZERO;
        while t.short().is_none() {
            lsn = lsn.next();
            t.put(T2, &lsn.0.to_le_bytes(), &value, lsn);
            assert!(t.make_room(1) || t.short().is_some());
        }
        assert_eq!(t.short(), Some("pin_bytes"));
        // Once R passes them they are clean, and the room is whole again.
        t.advance(lsn);
        assert_eq!(t.pinned_bytes(), 0);
        assert!(t.make_room(1));
        assert_eq!(t.short(), None);
    }

    #[test]
    fn eviction_clears_the_gap_before() {
        let mut t = Table::new(&specs(), small());
        let lsn = Lsn(1);
        assert!(t.install_range(
            T1,
            None,
            [(&b"b"[..], &b"1"[..]), (b"c", b"2"), (b"d", b"3")].into_iter(),
            None,
            Lsn::ZERO,
        ));
        let mut n = 0;
        let all = t.range(T1, KeyRange::all(), 10, &mut |_, _| n += 1);
        assert_eq!((all, n), (Look::Known(true), 3));
        // Evict everything: no range is known after.
        t.advance(lsn);
        let mut copied = 0;
        while t.hand(&mut copied) {
            copied = 0;
            if t.len() == 0 {
                break;
            }
        }
        assert_eq!(t.len(), 0);
        assert_eq!(
            t.range(T1, KeyRange::all(), 10, &mut |_, _| {}),
            Look::Unknown
        );
    }

    /// Fills the table with what loads bring at R, small entries of `T2`
    /// under the keys from `n` on, until a load finds no room beyond the
    /// record's. Returns the key after the last.
    fn fill(t: &mut Table, mut n: u32) -> u32 {
        loop {
            let before = t.len();
            assert!(t.install(T2, &n.to_be_bytes(), Some(b"v"), t.r()));
            if t.len() == before {
                return n;
            }
            n += 1;
        }
    }

    /// `eviction_keeps_pace_with_intake` (8.2, DX28202): a turn of 256
    /// commands of three new writes each into a full table, whose entries
    /// were nearly all read since the hand last passed: none is refused for
    /// want of eviction. It fails with revision 1's cap of 64 blocks a call,
    /// which evicts two entries a command here, fewer than each takes.
    #[test]
    fn eviction_keeps_pace_with_intake() {
        let mut t = Table::new(&specs(), small());
        let n = fill(&mut t, 0);
        assert!(n as usize > 2 * limits::RECORD_ENTRIES, "{n} entries");
        // Every entry but one in 32 was read since the loads brought them.
        for i in 0..n {
            if i % 32 != 0 {
                assert!(matches!(t.get(T2, &i.to_be_bytes()), Look::Known(Some(_))));
            }
        }
        let mut lsn = t.r();
        let mut writes = 1;
        for command in 0..256u32 {
            assert!(
                t.make_room(writes),
                "command {command} refused: {:?}",
                t.short()
            );
            lsn = lsn.next();
            for w in 0..3u32 {
                let key = ((1u32 << 31) | (command * 3 + w)).to_be_bytes();
                t.put(T2, &key, b"new", lsn);
            }
            writes = 3;
        }
        assert!(t.evicted >= 3 * 256, "{} evicted", t.evicted);
    }

    /// `apply_never_evicts` (8.2, DX28220): the table kept full with every
    /// entry marked; a record at every limit of [core 9] is applied with no
    /// eviction inside it; the next command is refused before `decide` if,
    /// and only if, the room cannot be made again.
    #[test]
    fn apply_never_evicts() {
        // Room to pin two records at every limit, and not three.
        let sizes = Sizes {
            pin_bytes: 3 * limits::RECORD_BYTES,
            ..small()
        };
        let mut t = Table::new(&specs(), sizes);
        let mut n = fill(&mut t, 0);
        let mark_all = |t: &Table, n: u32| {
            for i in 0..n {
                let _ = t.get(T2, &i.to_be_bytes());
            }
        };
        mark_all(&t, n);
        // One record at every limit: its entries, its bytes, its range
        // deletions, and adds to counters not resident.
        let record = |t: &mut Table, lsn: Lsn, tag: u8| {
            let ranges = limits::RECORD_RANGE_DELETIONS;
            let adds = 64;
            let deletes = 32;
            let puts = limits::RECORD_ENTRIES - adds - deletes;
            let key_len = 8;
            let value_len = limits::RECORD_BYTES / puts - key_len;
            let value = vec![tag; value_len];
            for i in 0..puts as u32 {
                let mut key = [tag; 8];
                key[4..].copy_from_slice(&i.to_be_bytes());
                t.put(T1, &key, &value, lsn);
            }
            for i in 0..deletes as u32 {
                let mut key = [tag; 8];
                key[0] = b'd';
                key[4..].copy_from_slice(&i.to_be_bytes());
                t.delete(T2, &key, lsn);
            }
            for i in 0..adds as u32 {
                t.add(T3, &[tag, i as u8], &[1, 2], lsn);
            }
            for i in 0..ranges as u8 {
                t.delete_range(T1, &[b'r', tag, i, 0], &[b'r', tag, i, 9], lsn);
            }
        };
        // The check before each command: whether the room is there, and
        // what is short when it is not. Returns the commands refused before
        // one is let through, at most `tries`.
        let next_command = |t: &mut Table, tries: usize| -> Option<usize> {
            for refused in 0..tries {
                let room = t.make_room(limits::RECORD_ENTRIES);
                assert_eq!(room, t.short().is_none(), "the check says what is there");
                if room {
                    return Some(refused);
                }
            }
            None
        };
        assert_eq!(next_command(&mut t, 1), Some(0), "{:?}", t.short());
        // Loads take what the hand made beyond the record's room, so that
        // the record has that room and no more.
        n = fill(&mut t, n);
        mark_all(&t, n);
        assert_eq!(t.short(), None);
        assert_eq!(t.free.len(), limits::RECORD_ENTRIES);
        let evicted = t.evicted;
        record(&mut t, Lsn(1), 1);
        assert_eq!(t.evicted, evicted, "the record's writes evicted");
        assert_eq!(t.free.len(), 0, "the record took the room kept for it");
        // The room is made again from the entries not pinned, marked or
        // not: the hand clears a mark as it passes, and copies the record's
        // pinned blocks forward a budget a call. While it cannot, the
        // command is refused, naming the table.
        mark_all(&t, n);
        assert!(
            next_command(&mut t, 256).is_some(),
            "the room is made again: {:?}",
            t.short()
        );
        let evicted = t.evicted;
        record(&mut t, Lsn(2), 2);
        assert_eq!(t.evicted, evicted, "the record's writes evicted");
        // Two records pinned at every limit leave pin_bytes no room for a
        // third: the room cannot be made, and every command is refused.
        assert_eq!(next_command(&mut t, 4), None);
        assert_eq!(t.short(), Some("pin_bytes"));
        // Once R passes them, it can.
        t.advance(Lsn(2));
        assert!(next_command(&mut t, 256).is_some(), "{:?}", t.short());
    }

    /// The five operations of path 1 on the engine's table alone, at its
    /// size by default, with 4,096 keys of each table resident as there: a
    /// read, a counter's count, a put, an add and a put of another table at
    /// each position, R moved on every thousand, as the standby's versions
    /// move it, and the hand asked for room before each. Beside it, each
    /// call alone. Reported by the timing turn (path 1's parts); here it is
    /// only printed.
    #[test]
    fn the_five_operations_on_the_table_alone() {
        use std::hint::black_box;
        use std::time::Instant;

        const ITEMS: TableId = TableId(1);
        const TAGS: TableId = TableId(2);
        const COUNTS: TableId = TableId(3);
        let specs = [
            TableSpec::records(ITEMS, "items"),
            TableSpec::records(TAGS, "tags").point_only(),
            TableSpec::counters(COUNTS, "counts", 1),
        ];
        let sizes = Sizes {
            bytes: 256 << 20,
            pin_bytes: 128 << 20,
            range_slots: 1024,
        };
        let mut t = Table::new(&specs, sizes);
        let name = |what: &str, i: usize| format!("{what}-{i:08}").into_bytes();
        let keys: Vec<[Vec<u8>; 3]> = (0..4096)
            .map(|i| [name("item", i), name("count", i), name("tag", i)])
            .collect();
        for [item, counter, tag] in &keys {
            assert!(t.install(ITEMS, item, None, Lsn::ZERO));
            assert!(t.install(COUNTS, counter, None, Lsn::ZERO));
            assert!(t.install(TAGS, tag, None, Lsn::ZERO));
        }
        let ops = if cfg!(debug_assertions) {
            20_000
        } else {
            4_000_000
        };
        let mut lsn = 0u64;
        // One command's five calls at the next position.
        let mut five = |t: &mut Table, i: usize, room: bool| {
            let [item, counter, tag] = &keys[i % keys.len()];
            lsn += 1;
            if lsn.is_multiple_of(1000) {
                t.advance(Lsn(lsn - 1));
            }
            if room {
                assert!(t.make_room(3));
            }
            let n = match t.get(ITEMS, item) {
                Look::Known(v) => v.map_or(0, |v| v.len() as u64),
                Look::Unknown => panic!("resident"),
            };
            let mut lanes = [0i128; 1];
            assert!(matches!(
                t.count(COUNTS, counter, &mut lanes),
                Look::Known(_)
            ));
            t.put(ITEMS, item, &(n + 1).to_le_bytes(), Lsn(lsn));
            t.add(COUNTS, counter, &[1], Lsn(lsn));
            t.put(TAGS, tag, &n.to_le_bytes(), Lsn(lsn));
        };
        for i in 0..2 * keys.len() {
            five(&mut t, i, true);
        }
        let start = Instant::now();
        for i in 0..ops {
            five(&mut t, i, true);
        }
        let whole = start.elapsed().as_nanos() as f64 / ops as f64;
        let start = Instant::now();
        for i in 0..ops {
            five(&mut t, i, false);
        }
        let no_room = start.elapsed().as_nanos() as f64 / ops as f64;
        // Each call alone, over the same keys in the same order.
        let each = |f: &mut dyn FnMut(usize)| {
            let start = Instant::now();
            for i in 0..ops {
                f(i);
            }
            start.elapsed().as_nanos() as f64 / ops as f64
        };
        let get = each(&mut |i| {
            black_box(t.get(ITEMS, &keys[i % keys.len()][0]));
        });
        let count = each(&mut |i| {
            let mut lanes = [0i128; 1];
            black_box(t.count(COUNTS, &keys[i % keys.len()][1], &mut lanes));
        });
        let mut at = lsn;
        let mut put = |table: TableId, which: usize| {
            let t = &mut t;
            each(&mut |i| {
                at += 1;
                if at.is_multiple_of(1000) {
                    t.advance(Lsn(at - 1));
                }
                t.put(
                    table,
                    &keys[i % keys.len()][which],
                    &at.to_le_bytes(),
                    Lsn(at),
                );
            })
        };
        let put_item = put(ITEMS, 0);
        let put_tag = put(TAGS, 2);
        let add = each(&mut |i| {
            at += 1;
            if at.is_multiple_of(1000) {
                t.advance(Lsn(at - 1));
            }
            t.add(COUNTS, &keys[i % keys.len()][1], &[1], Lsn(at));
        });
        println!(
            "timing: the five operations on the engine's table alone, {} keys of each table, \
             {ops} commands: {whole:.0} ns a command with the hand asked for room before each, \
             {no_room:.0} ns without; each call alone: a read {get:.0} ns, a count {count:.0} \
             ns, a put of an item {put_item:.0} ns, of a tag {put_tag:.0} ns, an add {add:.0} \
             ns",
            keys.len()
        );
    }

    /// A store call through the trait object `decide` is given, against the
    /// same call on the type itself, for a key the table holds: what the
    /// object adds. Reported by the timing turn (T: at most 2 ns); here it
    /// is only printed.
    #[test]
    fn a_store_call_through_the_trait_object() {
        use std::hint::black_box;
        use std::time::{Duration, Instant};

        let sizes = Sizes {
            bytes: 16 << 20,
            pin_bytes: 4 << 20,
            range_slots: 1024,
        };
        let mut t = Table::new(&specs(), sizes);
        let keys: Vec<[u8; 8]> = (0..1024u64).map(u64::to_be_bytes).collect();
        for k in &keys {
            t.put(T2, k, b"value", Lsn(1));
        }
        let (misses, named) = (RefCell::new(Misses::new()), RefCell::new(ReadSet::new()));
        let reads = Reads {
            table: &t,
            misses: &misses,
            named: &named,
        };
        // The two arms alternate in short blocks on one pinned thread, so a
        // change of clock or of neighbour weighs on both alike.
        let pinned = zr_io::thread::pin_to_core(1);
        let (block, blocks): (usize, usize) = if cfg!(debug_assertions) {
            (10_000, 10)
        } else {
            (50_000, 400)
        };
        let direct = |reads: &Reads<'_>| {
            let start = Instant::now();
            let mut found = 0usize;
            for i in 0..block {
                let got = StateRead::get(black_box(reads), T2, black_box(&keys[i & 1023]));
                found += usize::from(matches!(got, Ok(Some(_))));
            }
            assert_eq!(found, block, "every key is held");
            start.elapsed()
        };
        let through = |reads: &dyn StateRead| {
            let start = Instant::now();
            let mut found = 0usize;
            for i in 0..block {
                let got = black_box(reads).get(T2, black_box(&keys[i & 1023]));
                found += usize::from(matches!(got, Ok(Some(_))));
            }
            assert_eq!(found, block, "every key is held");
            start.elapsed()
        };
        let per_call = |d: Duration| d.as_nanos() as f64 / block as f64;
        // The median block of each arm: a block a preemption or a clock
        // change slowed weighs on neither.
        let median = |mut v: Vec<f64>| {
            v.sort_by(f64::total_cmp);
            (v[(v.len() - 1) / 2] + v[v.len() / 2]) / 2.0
        };
        let mut added = Vec::new();
        for round in 0..8 {
            let (mut on_type, mut on_object) = (Vec::new(), Vec::new());
            for b in 0..blocks {
                if (b + round) % 2 == 0 {
                    on_type.push(per_call(direct(&reads)));
                    on_object.push(per_call(through(black_box(&reads))));
                } else {
                    on_object.push(per_call(through(black_box(&reads))));
                    on_type.push(per_call(direct(&reads)));
                }
            }
            let (on_type, on_object) = (median(on_type), median(on_object));
            println!(
                "timing: store call, round {round}: {on_type:.2} ns on the type, \
                 {on_object:.2} ns through the object, at the median of {blocks} blocks of \
                 {block}, pinned {pinned}"
            );
            added.push(on_object - on_type);
        }
        added.sort_by(f64::total_cmp);
        println!(
            "timing: a store call through the trait object adds {:.2} ns at the median of 8 \
             rounds ({:.2} to {:.2})",
            median(added.clone()),
            added[0],
            added[7]
        );
    }

    // ---- keys chosen against the hash

    /// The hash of a key of 0.3.1, which takes no secret: anyone can choose
    /// keys against it.
    fn public_hash(kind: usize, key: &[u8]) -> u32 {
        let h = zr_core::hash64(key) ^ (kind as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (h ^ (h >> 32)) as u32
    }

    /// The longest path down the ordered index of `table`, counted in
    /// entries, walked without recursion.
    fn height(t: &Table, table: TableId) -> usize {
        let mut most = 0;
        let mut stack = vec![(t.kinds[t.kind(table)].root, 1)];
        while let Some((node, depth)) = stack.pop() {
            if node == NONE {
                continue;
            }
            most = most.max(depth);
            let e = &t.entries[node as usize];
            stack.push((e.left, depth + 1));
            stack.push((e.right, depth + 1));
        }
        most
    }

    /// The longest run of taken slots in the hash index.
    fn longest_run(t: &Table) -> usize {
        let (mut most, mut run) = (0, 0);
        // Twice round, for a run that wraps past the end.
        for i in 0..2 * t.index.len() {
            if t.index[i % t.index.len()] == NONE {
                run = 0;
            } else {
                run += 1;
                most = most.max(run);
            }
        }
        most.min(t.index.len())
    }

    /// Writes `keys` into `table` of `t`, each a record of its own.
    fn put_all(t: &mut Table, table: TableId, keys: &[Vec<u8>]) {
        for (i, key) in keys.iter().enumerate() {
            let lsn = Lsn(i as u64 + 1);
            t.put(table, key, b"v", lsn);
            t.advance(lsn);
        }
    }

    /// On the stack of a partition's thread.
    fn on_partition_stack<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(f)
            .expect("a thread")
            .join()
            .expect("no overflow")
    }

    fn log2(n: usize) -> usize {
        n.ilog2() as usize + 1
    }

    /// Keys in ascending order whose priorities under the public hash
    /// descend: in 0.3.1 they made the ordered index one path as long as
    /// their number, walked by recursion at every insert past its end. Now
    /// the ordered index stays as shallow as for any keys.
    #[test]
    fn keys_chosen_against_the_public_hash_keep_the_ordered_index_shallow() {
        const N: usize = 4_096;
        let band = (1u64 << 32) / N as u64;
        let mut keys = Vec::with_capacity(N);
        let mut nonce = 0u32;
        for i in 0..N as u64 {
            // Key `i` falls in the `i`-th band from the top.
            let top = (1u64 << 32) - i * band;
            loop {
                nonce = nonce.wrapping_add(1);
                let mut key = vec![b'a'];
                key.extend_from_slice(&(i as u32).to_be_bytes());
                key.extend_from_slice(&nonce.to_le_bytes());
                let h = u64::from(public_hash(0, &key));
                if h < top && h >= top - band {
                    keys.push(key);
                    break;
                }
            }
        }
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        assert!(
            keys.windows(2)
                .all(|w| public_hash(0, &w[0]) > public_hash(0, &w[1])),
            "the keys line up under the public hash"
        );
        let height = on_partition_stack(move || {
            let mut t = Table::new(&specs(), small());
            put_all(&mut t, T1, &keys);
            assert_eq!(t.len(), N);
            height(&t, T1)
        });
        assert!(height <= 4 * log2(N), "{height} levels for {N} keys");
    }

    /// 100,000 keys of one table read by range, in ascending order, whose
    /// priorities under the public hash descend with their order in 1,024
    /// steps, written on the stack of a partition's thread: in 0.3.1 the
    /// ordered index was at least as deep as the steps. Now there is no
    /// overflow, and it stays within a small multiple of log2(n).
    #[test]
    fn a_hundred_thousand_keys_chosen_against_the_public_hash_keep_the_ordered_index_shallow() {
        const N: usize = 100_000;
        const STEPS: u64 = 1_024;
        let band = (1u64 << 32) / STEPS;
        let per = N.div_ceil(STEPS as usize);
        let mut keys = Vec::with_capacity(N);
        let mut key = [b'a', 0, 0, 0, 0, 0, 0, 0, 0];
        for step in 0..STEPS {
            // The keys of step `s` fall in the `s`-th band from the top.
            key[1..5].copy_from_slice(&(step as u32).to_be_bytes());
            let top = (1u64 << 32) - step * band;
            let mut found = 0;
            let mut nonce = 0u32;
            while found < per && keys.len() < N {
                key[5..].copy_from_slice(&nonce.to_be_bytes());
                let h = u64::from(public_hash(0, &key));
                if h < top && h >= top - band {
                    keys.push(key.to_vec());
                    found += 1;
                }
                nonce += 1;
            }
        }
        assert_eq!(keys.len(), N);
        assert!(keys.windows(2).all(|w| w[0] < w[1]));
        let steps: Vec<(u32, u32)> = keys
            .chunks(per)
            .map(|c| {
                let hashes = c.iter().map(|k| public_hash(0, k));
                (hashes.clone().min().unwrap(), hashes.max().unwrap())
            })
            .collect();
        assert!(
            steps.windows(2).all(|w| w[1].1 < w[0].0),
            "the keys line up under the public hash"
        );
        let height = on_partition_stack(move || {
            let sizes = Sizes {
                bytes: 64 << 20,
                pin_bytes: 0,
                range_slots: 0,
            };
            let mut t = Table::new(&specs(), sizes);
            put_all(&mut t, T1, &keys);
            assert_eq!(t.len(), N);
            for key in keys.iter().step_by(997) {
                assert_eq!(t.get(T1, key), Look::Known(Some(&b"v"[..])));
            }
            height(&t, T1)
        });
        assert!(height <= 4 * log2(N), "{height} levels for {N} keys");
    }

    /// Keys whose slots in the hash index were all at its start under the
    /// public hash: in 0.3.1 they made one run as long as their number, which
    /// every miss and insert homed in it walked. Now they spread.
    #[test]
    fn keys_chosen_against_the_public_hash_spread_over_the_hash_index() {
        const N: usize = 2_000;
        let mut t = Table::new(&specs(), small());
        let mask = t.mask;
        let kind = t.kind(T2);
        let keys: Vec<Vec<u8>> = (0u64..)
            .map(|i| i.to_le_bytes().to_vec())
            .filter(|key| public_hash(kind, key) as usize & mask < 64)
            .take(N)
            .collect();
        put_all(&mut t, T2, &keys);
        assert_eq!(t.len(), N);
        let run = longest_run(&t);
        assert!(
            run < 64,
            "a run of {run} slots for {N} keys in {}",
            mask + 1
        );
        for key in &keys {
            assert_eq!(t.get(T2, key), Look::Known(Some(&b"v"[..])));
        }
    }

    #[test]
    fn unordered_delete_range_is_proportional_to_resident_entries_not_table_slots() {
        let sizes = Sizes {
            bytes: 256 << 20,
            pin_bytes: 0,
            range_slots: 64,
        };
        let mut t = Table::new(&specs(), sizes);
        assert!(
            t.entries.len() >= 1 << 20,
            "expected default 1M+ entry slots"
        );

        // Fill the ordered table with thousands of resident entries so slot scans would be costly.
        for i in 0..8_000u32 {
            let k = format!("other/{i:05}");
            t.put(T1, k.as_bytes(), b"keep", Lsn(1));
        }

        // Populate a few entries in both unordered tables (`point_only` records and `counters`).
        for i in 0..32u32 {
            let k = format!("k/{i:03}");
            t.put(T2, k.as_bytes(), b"val", Lsn(2));
            t.add(T3, k.as_bytes(), &[i64::from(i).into(), 1], Lsn(2));
        }

        let start = std::time::Instant::now();
        for band in 0..8u32 {
            let from = format!("k/{:03}", band * 2);
            let to = format!("k/{:03}", band * 2 + 1);
            t.delete_range(T2, from.as_bytes(), to.as_bytes(), Lsn(3));
            t.delete_range(T3, from.as_bytes(), to.as_bytes(), Lsn(3));
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(50),
            "16 unordered delete_range calls took {elapsed:?}"
        );

        let kind_t3 = t.kind(T3);
        let mut lanes = [0i128; 2];
        for i in 0..32u32 {
            let k = format!("k/{i:03}");
            let deleted = i < 16 && i % 2 == 0;
            if deleted {
                assert_eq!(t.get(T2, k.as_bytes()), Look::Known(None));
                assert_eq!(t.count(T3, k.as_bytes(), &mut lanes), Look::Known(false));
                assert!(t.find(kind_t3, k.as_bytes()).is_none());
            } else {
                assert_eq!(t.get(T2, k.as_bytes()), Look::Known(Some(&b"val"[..])));
                assert!(t.find(kind_t3, k.as_bytes()).is_some());
            }
        }
        assert_eq!(t.get(T1, b"other/04000"), Look::Known(Some(&b"keep"[..])));
    }
}
