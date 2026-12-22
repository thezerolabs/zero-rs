//! The block cache: shared by the node's stores, in shards, in two halves with a clock each.
//!
//! **The pinned half** holds filter parts and index blocks, of every level. A new file's parts
//! enter it at the file's install, from the buffers its writer built them in, marked as asked
//! ([`BlockCache::install`]). Its clock evicts only when a part must enter and the half is
//! full, and then the parts not asked since its hand last passed.
//!
//! **The data half** holds data blocks, and its clock never takes a filter part or an index
//! block. While the data half is full and the pinned half has room the parts do not use, data
//! blocks borrow that room; borrowed blocks are the first to go when a part must enter, oldest
//! first, before the pinned clock takes any part.
//!
//! **Its size** is a limit it is given, half for each, re-sized up or down at each install
//! ([`BlockCache::follow`]). The size it asks for is [`default_limit`]: the larger of 1 GiB and
//! twice the filter and index bytes the live files' footers declare, so that every part fits
//! the pinned half. When the limit is lower, [`BlockCache::filters_not_pinned`] says so, with
//! the bytes pinned and not and the lookups that read a part.
//!
//! **Stores.** A node's stores share the cache, and the ids of their files repeat: each store
//! counts its boundaries from 1, so two partitions that flush at the same boundary write files
//! of the same id. Each store therefore holds a handle of its own ([`BlockCache::for_store`]),
//! which the cache gives an identity no other handle of it has had, and a block is held under
//! the identity of the handle that entered it, its file and its place. A handle finds only the
//! blocks entered through it; the size, the halves and the clocks are the cache's, shared by
//! every handle.
//!
//! **Shards and one clock.** Each shard holds the blocks whose (store, file, place) hash to it,
//! under its own lock, with a queue for each clock. Every record in a queue carries a number taken
//! from one counter when it was queued, so a shard's queue is in that order, and the front of
//! each shard's queue is published. A clock's hand is at the oldest published front of all the
//! shards: the clocks are the node's, not a shard's, and a part asked in one shard is kept
//! while another shard holds a part not asked.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use zr_base::CachePadded;

use crate::footer::Footer;
use crate::format::FileId;

/// The least size the cache asks for: 1 GiB.
pub const DEFAULT_LEAST: u64 = 1 << 30;

thread_local! {
    static FORBID_STORE_LOCKS: Cell<u32> = const { Cell::new(0) };
    static STORE_LOCK_ACQUISITIONS: Cell<u64> = const { Cell::new(0) };
}

/// RAII thread-local guard asserting that the current thread acquires zero
/// `zero-rs-state` cache or metadata `Mutex`es while held.
#[doc(hidden)]
pub struct NoStoreLockGuard {
    _priv: (),
}

impl Drop for NoStoreLockGuard {
    fn drop(&mut self) {
        FORBID_STORE_LOCKS.with(|depth| {
            depth.set(depth.get().saturating_sub(1));
        });
    }
}

/// Enters a thread-local scope that panics if any `BlockCache` shard `Mutex` or
/// `RunMetaCache` `Mutex` is acquired on the current thread.
#[doc(hidden)]
pub fn forbid_store_locks() -> NoStoreLockGuard {
    FORBID_STORE_LOCKS.with(|depth| {
        depth.set(depth.get().saturating_add(1));
    });
    NoStoreLockGuard { _priv: () }
}

/// Returns the cumulative number of `BlockCache` shard and `RunMetaCache`
/// `Mutex` acquisitions performed on the current thread.
#[doc(hidden)]
pub fn store_lock_acquisitions() -> u64 {
    STORE_LOCK_ACQUISITIONS.with(Cell::get)
}

#[inline]
pub(crate) fn note_store_lock_acquisition() {
    STORE_LOCK_ACQUISITIONS.with(|n| n.set(n.get().saturating_add(1)));
    FORBID_STORE_LOCKS.with(|depth| {
        assert_eq!(
            depth.get(),
            0,
            "partition direct read acquired a state-store Mutex inside a lock-free scope"
        );
    });
}

/// The size the cache asks for, given the filter and index bytes the live files' footers
/// declare: the larger of 1 GiB and twice those bytes, so that they fit the pinned half.
pub fn default_limit(declared: u64) -> u64 {
    DEFAULT_LEAST.max(declared.saturating_mul(2))
}

/// The filter and index bytes `footers` declare: what [`default_limit`] is given.
pub fn declared_by<'a>(footers: impl IntoIterator<Item = &'a Footer>) -> u64 {
    footers
        .into_iter()
        .map(|f| f.filter_bytes() + f.index_bytes())
        .sum()
}

/// Which half of the cache a block belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// A filter part or an index block: the pinned half.
    Part,
    /// A data block, a large entry's or a block of range deletions: the data half.
    Data,
}

/// The cache's counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    /// The limit it was given.
    pub limit: u64,
    /// The bytes of filter parts and index blocks held.
    pub part_bytes: u64,
    /// The bytes of data blocks held in the data half.
    pub data_bytes: u64,
    /// The bytes of data blocks held in room the parts do not use.
    pub borrowed_bytes: u64,
    /// Asks for a part that found it.
    pub part_hits: u64,
    /// Asks for a part that did not: lookups that read a filter part or an index block.
    pub part_reads: u64,
    /// Asks for a data block that found it.
    pub data_hits: u64,
    /// Asks for a data block that did not.
    pub data_reads: u64,
    /// Parts the pinned clock evicted.
    pub parts_evicted: u64,
    /// Data blocks evicted, borrowed ones among them.
    pub data_evicted: u64,
    /// Blocks not admitted: larger than their half, or no room could be made.
    pub refused: u64,
}

/// What `filters_not_pinned` reports: the pinned half cannot hold the parts the footers
/// declare.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotPinned {
    /// The bytes of the parts held.
    pub pinned: u64,
    /// The bytes the footers declare that are not held.
    pub not_pinned: u64,
    /// Lookups that read a filter part or an index block.
    pub part_reads: u64,
}

/// Where a block is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Home {
    Part,
    Data,
    /// A data block in the pinned half's unused room.
    Borrowed,
}

/// The clocks. Borrowed data blocks are in the data clock's queue and in their own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Clock {
    /// Parts, second chance.
    Parts = 0,
    /// Data blocks, borrowed ones among them, second chance.
    Data = 1,
    /// Borrowed data blocks, oldest first.
    Borrowed = 2,
}

const CLOCKS: [Clock; 3] = [Clock::Parts, Clock::Data, Clock::Borrowed];

impl Home {
    fn clocks(self) -> &'static [Clock] {
        match self {
            Home::Part => &[Clock::Parts],
            Home::Data => &[Clock::Data],
            Home::Borrowed => &[Clock::Data, Clock::Borrowed],
        }
    }
}

/// A block's key: the identity of the store's handle that entered it, its file and its place.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    store: u64,
    file: u64,
    slot: u32,
}

impl Key {
    /// The key's hash: the finalizer of SplitMix64 over the store, the file and the place.
    fn mix(&self) -> u64 {
        let mut z = self.file
            ^ u64::from(self.slot).wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ self.store.wrapping_mul(0xd6e8_feb8_6659_fd93);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// A key with its hash, which the map's hasher takes as it is.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Hashed(Key, u64);

impl Hashed {
    fn new(store: u64, file: u64, slot: u32) -> Hashed {
        let key = Key { store, file, slot };
        Hashed(key, key.mix())
    }
}

impl std::hash::Hash for Hashed {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.1);
    }
}

/// The hasher of the shards' maps: the hash a key already carries.
#[derive(Default)]
struct KeyHasher(u64);

impl Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
        }
    }

    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

#[derive(Clone, Copy, Default)]
struct BuildKeyHasher;

impl BuildHasher for BuildKeyHasher {
    type Hasher = KeyHasher;

    fn build_hasher(&self) -> KeyHasher {
        KeyHasher(0)
    }
}

/// A file's key: the identity of the store's handle and its file id.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileKey {
    store: u64,
    file: u64,
}

impl FileKey {
    fn mix(&self) -> u64 {
        let mut z = self.file ^ self.store.wrapping_mul(0xd6e8_feb8_6659_fd93);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// A file key with its hash, which the shard's `by_file` map takes as it is.
#[derive(Clone, Copy, PartialEq, Eq)]
struct HashedFile(FileKey, u64);

impl HashedFile {
    fn new(store: u64, file: u64) -> HashedFile {
        let key = FileKey { store, file };
        HashedFile(key, key.mix())
    }
}

impl std::hash::Hash for HashedFile {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.1);
    }
}

struct Entry {
    key: Key,
    bytes: Arc<[u8]>,
    home: Home,
    /// Index of this entry's slot inside `Shard::by_file[&(store, file)]`.
    /// Fits in existing alignment padding after `home` before `asked`.
    file_pos: u32,
    asked: Arc<AtomicBool>,
}

struct Slot {
    generation: u32,
    entry: Option<Entry>,
}

/// A record in a clock's queue: the slot, its generation when queued, and the number queued
/// at.
#[derive(Clone, Copy)]
struct Record {
    index: u32,
    generation: u32,
    tick: u64,
}

/// A clock's queue in one shard, in the order of its records' numbers. Records of entries gone
/// since they were queued are skipped when they reach the front, and dropped together when
/// they are half the queue.
#[derive(Default)]
struct Ring {
    queue: VecDeque<Record>,
    stale: usize,
}

#[derive(Default, Clone, Copy)]
struct ShardStats {
    part_hits: u64,
    part_reads: u64,
    data_hits: u64,
    data_reads: u64,
    parts_evicted: u64,
    data_evicted: u64,
    refused: u64,
}

#[derive(Default)]
struct Shard {
    map: HashMap<Hashed, u32, BuildKeyHasher>,
    by_file: HashMap<HashedFile, Vec<u32>, BuildKeyHasher>,
    slots: Vec<Slot>,
    free: Vec<u32>,
    rings: [Ring; 3],
    stats: ShardStats,
}

/// What a step of a clock's hand did.
enum Step {
    /// It evicted this entry.
    Evicted(Entry),
    /// It passed a record asked since, which lost its mark and was queued again.
    Passed,
    /// It dropped a record of an entry gone, or found the queue empty.
    Skipped,
}

impl Shard {
    fn lookup(&mut self, key: Hashed) -> Option<&mut Entry> {
        let &index = self.map.get(&key)?;
        self.slots[index as usize].entry.as_mut()
    }

    fn is_live(&self, r: Record) -> bool {
        let slot = &self.slots[r.index as usize];
        slot.generation == r.generation && slot.entry.is_some()
    }

    /// The number of the front record of `clock`'s queue, or `u64::MAX` when empty.
    fn front(&self, clock: Clock) -> u64 {
        self.rings[clock as usize]
            .queue
            .front()
            .map_or(u64::MAX, |r| r.tick)
    }

    fn insert(&mut self, key: Hashed, bytes: Arc<[u8]>, home: Home, ticks: &AtomicU64) {
        let index = match self.free.pop() {
            Some(i) => i,
            None => {
                self.slots.push(Slot {
                    generation: 0,
                    entry: None,
                });
                (self.slots.len() - 1) as u32
            }
        };
        let file_key = HashedFile::new(key.0.store, key.0.file);
        let list = self.by_file.entry(file_key).or_default();
        let file_pos = u32::try_from(list.len()).expect("shard holds fewer than 2^32 entries");
        list.push(index);
        let slot = &mut self.slots[index as usize];
        slot.entry = Some(Entry {
            key: key.0,
            bytes,
            home,
            file_pos,
            asked: Arc::new(AtomicBool::new(true)),
        });
        let generation = slot.generation;
        self.map.insert(key, index);
        for &clock in home.clocks() {
            let tick = ticks.fetch_add(1, Ordering::Relaxed);
            self.rings[clock as usize].queue.push_back(Record {
                index,
                generation,
                tick,
            });
        }
    }

    /// Removes the entry at `index`, whose record in `from` was just taken off its queue; its
    /// records in the other queues go stale.
    fn remove_at(&mut self, index: u32, from: Option<Clock>) -> Entry {
        let slot = &mut self.slots[index as usize];
        let entry = slot.entry.take().expect("a live entry");
        slot.generation = slot.generation.wrapping_add(1);
        self.free.push(index);
        self.map.remove(&Hashed(entry.key, entry.key.mix()));
        let file_key = HashedFile::new(entry.key.store, entry.key.file);
        if let Some(list) = self.by_file.get_mut(&file_key) {
            let pos = entry.file_pos as usize;
            list.swap_remove(pos);
            if let Some(&moved) = list.get(pos) {
                if let Some(moved_entry) = self.slots[moved as usize].entry.as_mut() {
                    moved_entry.file_pos = entry.file_pos;
                }
            } else if list.is_empty() {
                self.by_file.remove(&file_key);
            }
        }
        for &clock in entry.home.clocks() {
            if Some(clock) != from {
                self.note_stale(clock);
            }
        }
        entry
    }

    /// Detaches every entry belonging to `file_key` in this shard across all homes,
    /// appending removed entries to `out` so their `Arc<[u8]>` buffers can be dropped
    /// after releasing the shard lock.
    fn forget_file(&mut self, file_key: HashedFile, out: &mut Vec<Entry>) {
        let Some(indices) = self.by_file.remove(&file_key) else {
            return;
        };
        for index in indices {
            let slot = &mut self.slots[index as usize];
            let Some(entry) = slot.entry.take() else {
                continue;
            };
            slot.generation = slot.generation.wrapping_add(1);
            self.free.push(index);
            self.map.remove(&Hashed(entry.key, entry.key.mix()));
            for &clock in entry.home.clocks() {
                self.note_stale(clock);
            }
            out.push(entry);
        }
    }

    fn note_stale(&mut self, clock: Clock) {
        let slots = &self.slots;
        let ring = &mut self.rings[clock as usize];
        ring.stale += 1;
        if ring.stale > 64 && ring.stale * 2 > ring.queue.len() {
            ring.queue.retain(|r| {
                let s = &slots[r.index as usize];
                s.generation == r.generation && s.entry.is_some()
            });
            ring.stale = 0;
        }
    }

    /// One step of `clock`'s hand at this shard's front record. A record asked since the hand
    /// last passed loses its mark and is queued again with the number `ticks` gives; one not
    /// asked, or any record when `force`, is evicted. The borrowed queue evicts its front.
    fn step(&mut self, clock: Clock, force: bool, ticks: &AtomicU64) -> Step {
        let Some(r) = self.rings[clock as usize].queue.pop_front() else {
            return Step::Skipped;
        };
        if !self.is_live(r) {
            let ring = &mut self.rings[clock as usize];
            ring.stale = ring.stale.saturating_sub(1);
            return Step::Skipped;
        }
        let entry = self.slots[r.index as usize]
            .entry
            .as_mut()
            .expect("a live entry");
        if clock != Clock::Borrowed && !force && entry.asked.swap(false, Ordering::Relaxed) {
            let tick = ticks.fetch_add(1, Ordering::Relaxed);
            self.rings[clock as usize]
                .queue
                .push_back(Record { tick, ..r });
            return Step::Passed;
        }
        Step::Evicted(self.remove_at(r.index, Some(clock)))
    }
}

/// A shard and the fronts of its queues, published for the clocks' hands.
struct Part {
    shard: Mutex<Shard>,
    fronts: CachePadded<[AtomicU64; 3]>,
    direct_stats: CachePadded<[AtomicU64; 2]>,
}

/// The block cache. See the module's documentation.
///
/// A value is one store's handle on the cache: [`BlockCache::new`] makes a cache and its first
/// handle, and [`BlockCache::for_store`] another handle on the same cache, for another store.
/// The blocks a handle enters, asks for, holds and removes are those of its own identity; its
/// size, counts and clocks are the cache's.
pub struct BlockCache {
    shards: Arc<Shards>,
    /// The identity the blocks of this handle are held under.
    store: u64,
}

/// The cache that the handles share.
struct Shards {
    parts: Box<[Part]>,
    limit: AtomicU64,
    /// Bytes held in the pinned half: parts and borrowed data blocks.
    pinned: AtomicU64,
    /// Bytes of borrowed data blocks, part of `pinned`.
    borrowed: AtomicU64,
    /// Bytes held in the data half.
    data: AtomicU64,
    /// Live entries of each clock, across the shards.
    live: [AtomicU64; 3],
    /// The counter records are numbered from.
    ticks: AtomicU64,
    declared: AtomicU64,
    /// The identity the next handle is given: never one given before.
    stores: AtomicU64,
}

impl std::fmt::Debug for BlockCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlockCache")
            .field("store", &self.store)
            .field("shards", &self.shards.parts.len())
            .field("stats", &self.stats())
            .finish()
    }
}

impl BlockCache {
    /// A cache of `limit` bytes in `shards` shards, at least one, and its first handle.
    pub fn new(limit: u64, shards: usize) -> BlockCache {
        let shards = Shards::new(limit, shards);
        let store = shards.stores.fetch_add(1, Ordering::Relaxed);
        BlockCache {
            shards: Arc::new(shards),
            store,
        }
    }

    /// Another handle on this cache, for another store: the same shards, size and clocks, under
    /// an identity no handle of this cache has had. It finds none of the blocks entered through
    /// other handles, whatever their files' ids, and they find none of its own.
    pub fn for_store(&self) -> BlockCache {
        BlockCache {
            shards: self.shards.clone(),
            store: self.shards.stores.fetch_add(1, Ordering::Relaxed),
        }
    }

    fn key(&self, file: FileId, slot: u32) -> Hashed {
        Hashed::new(self.store, file.get(), slot)
    }

    /// The limit it was given.
    pub fn limit(&self) -> u64 {
        self.shards.limit()
    }

    /// The filter and index bytes the live files' footers declare, as last followed.
    pub fn declared(&self) -> u64 {
        self.shards.declared.load(Ordering::Relaxed)
    }

    /// Follows the footers at an install or at start: records the bytes they declare and
    /// re-sizes to the size set, or to [`default_limit`] of those bytes when none is, never past
    /// what the memory account gives the cache. Returns the limit.
    pub fn follow(&self, declared: u64, set: Option<u64>, account: u64) -> u64 {
        self.shards.declared.store(declared, Ordering::Relaxed);
        let limit = set.unwrap_or_else(|| default_limit(declared)).min(account);
        self.resize(limit);
        limit
    }

    /// Re-sizes the cache, up or down, to `limit`, evicting down to it at once: borrowed
    /// blocks first, then parts by the pinned clock, and data blocks by theirs.
    pub fn resize(&self, limit: u64) {
        self.shards.resize(limit);
    }

    /// The block at `slot` of `file`, if held for this handle's store, marked as asked. A part
    /// asked and not held is counted as a lookup that reads a part.
    pub fn get(&self, class: Class, file: FileId, slot: u32) -> Option<Arc<[u8]>> {
        self.shards.get(class, self.key(file, slot))
    }

    /// Copies the cached block bytes for `(class, file, slot)` into `out` if present
    /// and `out.len()` matches the cached block length, marking it as asked.
    pub(crate) fn copy_into(&self, class: Class, file: FileId, slot: u32, out: &mut [u8]) -> bool {
        self.shards.copy_into(class, self.key(file, slot), out)
    }

    /// Whether the block at `slot` of `file` is held for this handle's store, without marking it
    /// or counting an ask.
    pub fn holds(&self, file: FileId, slot: u32) -> bool {
        let key = self.key(file, slot);
        self.shards.lock(self.shards.at(key)).map.contains_key(&key)
    }

    /// Captures a weak handle to the cached block bytes and shared `asked` clock flag for
    /// `(file, slot)` so published [`crate::disk::DiskVersion`] snapshots can probe resident
    /// filter parts without acquiring any shard [`Mutex`].
    pub(crate) fn weak_entry(
        &self,
        file: FileId,
        slot: u32,
    ) -> Option<(Weak<[u8]>, Arc<AtomicBool>)> {
        let key = self.key(file, slot);
        let mut shard = self.shards.lock(self.shards.at(key));
        let entry = shard.lookup(key)?;
        Some((Arc::downgrade(&entry.bytes), Arc::clone(&entry.asked)))
    }

    /// Records a lock-free direct-read filter-part hit or miss without taking any shard lock.
    #[inline]
    pub(crate) fn note_direct_part_probe(&self, file: FileId, slot: u32, hit: bool) {
        let key = self.key(file, slot);
        let at = self.shards.at(key);
        let idx = usize::from(!hit);
        self.shards.parts[at].direct_stats[idx].fetch_add(1, Ordering::Relaxed);
    }

    /// Enters a new file's filter parts and index blocks, from its writer's buffers, marked as
    /// asked, for this handle's store. Returns how many were admitted.
    pub fn install(
        &self,
        file: FileId,
        parts: impl IntoIterator<Item = (u32, Arc<[u8]>)>,
    ) -> usize {
        parts
            .into_iter()
            .filter(|(slot, bytes)| self.insert(Class::Part, file, *slot, bytes.clone()))
            .count()
    }

    /// Admits the block at `slot` of `file`, read on a miss, marked as asked, for this handle's
    /// store. False when it could not be: larger than its half, or no room could be made.
    pub fn insert(&self, class: Class, file: FileId, slot: u32, bytes: Arc<[u8]>) -> bool {
        self.shards.insert(class, self.key(file, slot), bytes)
    }

    /// Removes this handle's store's blocks at `slots` of `file`: a file no list names any more.
    pub fn remove(&self, file: FileId, slots: Range<u32>) {
        for slot in slots {
            self.shards.remove(self.key(file, slot));
        }
    }

    /// Removes all blocks (filter parts, index blocks, and data blocks) belonging to
    /// `file` for this handle's store across all cache shards.
    pub fn forget_file(&self, file: FileId) {
        self.forget_files(std::slice::from_ref(&file));
    }

    /// Removes all blocks (filter parts, index blocks, and data blocks) belonging to
    /// every file in `files` for this handle's store, acquiring each shard lock once.
    pub fn forget_files(&self, files: &[FileId]) {
        if files.is_empty() {
            return;
        }
        self.shards.forget_files(self.store, files);
    }

    /// The cache's counts, summed over its shards and every handle's blocks.
    pub fn stats(&self) -> CacheStats {
        self.shards.stats()
    }

    /// Whether the pinned half cannot hold the parts the footers declare, and if so the bytes
    /// pinned and not, and the lookups that read a part.
    pub fn filters_not_pinned(&self) -> Option<NotPinned> {
        let declared = self.declared();
        if declared <= self.shards.pinned_cap() {
            return None;
        }
        let stats = self.stats();
        Some(NotPinned {
            pinned: stats.part_bytes,
            not_pinned: declared.saturating_sub(stats.part_bytes),
            part_reads: stats.part_reads,
        })
    }
}

impl Shards {
    fn new(limit: u64, shards: usize) -> Shards {
        Shards {
            parts: (0..shards.max(1))
                .map(|_| Part {
                    shard: Mutex::new(Shard::default()),
                    fronts: CachePadded([
                        AtomicU64::new(u64::MAX),
                        AtomicU64::new(u64::MAX),
                        AtomicU64::new(u64::MAX),
                    ]),
                    direct_stats: CachePadded([AtomicU64::new(0), AtomicU64::new(0)]),
                })
                .collect(),
            limit: AtomicU64::new(limit),
            pinned: AtomicU64::new(0),
            borrowed: AtomicU64::new(0),
            data: AtomicU64::new(0),
            live: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            ticks: AtomicU64::new(0),
            declared: AtomicU64::new(0),
            stores: AtomicU64::new(0),
        }
    }

    fn pinned_cap(&self) -> u64 {
        self.limit.load(Ordering::Relaxed) / 2
    }

    fn data_cap(&self) -> u64 {
        let limit = self.limit.load(Ordering::Relaxed);
        limit - limit / 2
    }

    fn at(&self, key: Hashed) -> usize {
        // Bits 16 to 47 of the hash choose the shard; the map inside it reads the low bits and
        // the top seven.
        let n = self.parts.len() as u64;
        ((((key.1 >> 16) & 0xffff_ffff) * n) >> 32) as usize
    }

    fn lock(&self, at: usize) -> MutexGuard<'_, Shard> {
        note_store_lock_acquisition();
        self.parts[at]
            .shard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// Publishes the fronts of a shard's queues, under its lock.
    fn publish(&self, at: usize, shard: &Shard) {
        for clock in CLOCKS {
            self.parts[at].fronts[clock as usize].store(shard.front(clock), Ordering::Release);
        }
    }

    fn limit(&self) -> u64 {
        self.limit.load(Ordering::Relaxed)
    }

    fn resize(&self, limit: u64) {
        self.limit.store(limit, Ordering::Relaxed);
        while self.pinned.load(Ordering::Relaxed) > self.pinned_cap() {
            if !self.evict(Clock::Borrowed) && !self.evict(Clock::Parts) {
                break;
            }
        }
        while self.data.load(Ordering::Relaxed) > self.data_cap() {
            if !self.evict(Clock::Data) {
                break;
            }
        }
    }

    fn get(&self, class: Class, key: Hashed) -> Option<Arc<[u8]>> {
        let mut shard = self.lock(self.at(key));
        let found = shard.lookup(key).map(|e| {
            e.asked.store(true, Ordering::Relaxed);
            e.bytes.clone()
        });
        let s = &mut shard.stats;
        match (class, found.is_some()) {
            (Class::Part, true) => s.part_hits += 1,
            (Class::Part, false) => s.part_reads += 1,
            (Class::Data, true) => s.data_hits += 1,
            (Class::Data, false) => s.data_reads += 1,
        }
        found
    }

    fn copy_into(&self, class: Class, key: Hashed, out: &mut [u8]) -> bool {
        let mut shard = self.lock(self.at(key));
        let hit = shard.lookup(key).is_some_and(|e| {
            if e.bytes.len() == out.len() {
                e.asked.store(true, Ordering::Relaxed);
                out.copy_from_slice(&e.bytes);
                true
            } else {
                false
            }
        });
        let s = &mut shard.stats;
        match (class, hit) {
            (Class::Part, true) => s.part_hits += 1,
            (Class::Part, false) => s.part_reads += 1,
            (Class::Data, true) => s.data_hits += 1,
            (Class::Data, false) => s.data_reads += 1,
        }
        hit
    }

    fn insert(&self, class: Class, key: Hashed, bytes: Arc<[u8]>) -> bool {
        let at = self.at(key);
        if let Some(e) = self.lock(at).lookup(key) {
            e.asked.store(true, Ordering::Relaxed);
            return true;
        }
        let size = bytes.len() as u64;
        let home = match class {
            Class::Part => self.reserve_part(size),
            Class::Data => self.reserve_data(size),
        };
        let mut shard = self.lock(at);
        let Some(home) = home else {
            shard.stats.refused += 1;
            return false;
        };
        if let Some(e) = shard.lookup(key) {
            // Another thread admitted it meanwhile.
            e.asked.store(true, Ordering::Relaxed);
            drop(shard);
            self.release(home, size);
            return true;
        }
        shard.insert(key, bytes, home, &self.ticks);
        for &clock in home.clocks() {
            self.live[clock as usize].fetch_add(1, Ordering::Relaxed);
        }
        self.publish(at, &shard);
        true
    }

    fn remove(&self, key: Hashed) {
        let at = self.at(key);
        let mut shard = self.lock(at);
        let Some(&index) = shard.map.get(&key) else {
            return;
        };
        let entry = shard.remove_at(index, None);
        self.publish(at, &shard);
        self.forget(entry.home, entry.bytes.len() as u64);
    }

    fn forget_files(&self, store: u64, files: &[FileId]) {
        let mut dropped = Vec::new();
        for at in 0..self.parts.len() {
            let mut shard = self.lock(at);
            let mut delta_pinned = 0u64;
            let mut delta_borrowed = 0u64;
            let mut delta_data = 0u64;
            let mut delta_live = [0u64; 3];
            let mut any = false;
            for &file in files {
                let fk = HashedFile::new(store, file.get());
                let start = dropped.len();
                shard.forget_file(fk, &mut dropped);
                if dropped.len() > start {
                    any = true;
                    for entry in &dropped[start..] {
                        let size = entry.bytes.len() as u64;
                        match entry.home {
                            Home::Part => delta_pinned += size,
                            Home::Data => delta_data += size,
                            Home::Borrowed => {
                                delta_borrowed += size;
                                delta_pinned += size;
                            }
                        }
                        for &clock in entry.home.clocks() {
                            delta_live[clock as usize] += 1;
                        }
                    }
                }
            }
            if any {
                if delta_pinned > 0 {
                    self.pinned.fetch_sub(delta_pinned, Ordering::Relaxed);
                }
                if delta_borrowed > 0 {
                    self.borrowed.fetch_sub(delta_borrowed, Ordering::Relaxed);
                }
                if delta_data > 0 {
                    self.data.fetch_sub(delta_data, Ordering::Relaxed);
                }
                for clock in CLOCKS {
                    let d = delta_live[clock as usize];
                    if d > 0 {
                        self.live[clock as usize].fetch_sub(d, Ordering::Relaxed);
                    }
                }
                self.publish(at, &shard);
            }
            drop(shard);
            dropped.clear();
        }
    }

    /// Reserves room in the pinned half, making it from borrowed data blocks first, then from
    /// the parts not asked since the hand last passed.
    fn reserve_part(&self, size: u64) -> Option<Home> {
        if size > self.pinned_cap() {
            return None;
        }
        loop {
            if try_add(&self.pinned, size, self.pinned_cap()) {
                return Some(Home::Part);
            }
            if !self.evict(Clock::Borrowed) && !self.evict(Clock::Parts) {
                return None;
            }
        }
    }

    /// Reserves room for a data block: in the data half, or in the pinned half's unused room,
    /// or by the data clock.
    fn reserve_data(&self, size: u64) -> Option<Home> {
        if size > self.data_cap() {
            return None;
        }
        loop {
            if try_add(&self.data, size, self.data_cap()) {
                return Some(Home::Data);
            }
            if try_add(&self.pinned, size, self.pinned_cap()) {
                self.borrowed.fetch_add(size, Ordering::Relaxed);
                return Some(Home::Borrowed);
            }
            if !self.evict(Clock::Data) {
                return None;
            }
        }
    }

    /// Gives back room reserved or held.
    fn release(&self, home: Home, size: u64) {
        match home {
            Home::Part => {
                self.pinned.fetch_sub(size, Ordering::Relaxed);
            }
            Home::Data => {
                self.data.fetch_sub(size, Ordering::Relaxed);
            }
            Home::Borrowed => {
                self.borrowed.fetch_sub(size, Ordering::Relaxed);
                self.pinned.fetch_sub(size, Ordering::Relaxed);
            }
        }
    }

    /// Counts out a block that was held.
    fn forget(&self, home: Home, size: u64) {
        self.release(home, size);
        for &clock in home.clocks() {
            self.live[clock as usize].fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Evicts one block by `clock`. Its hand is at the oldest front the shards publish; a
    /// record asked since the hand last passed is queued again, so each is passed at most twice
    /// before one is evicted. Past that many steps, which only threads asking meanwhile can
    /// cause, the front is evicted asked or not. False when the clock holds nothing.
    fn evict(&self, clock: Clock) -> bool {
        let live = &self.live[clock as usize];
        let most = 2 * live.load(Ordering::Relaxed) + 2 * self.parts.len() as u64 + 16;
        let mut passed = 0;
        loop {
            if live.load(Ordering::Relaxed) == 0 {
                return false;
            }
            let mut oldest = (u64::MAX, 0);
            for (at, part) in self.parts.iter().enumerate() {
                let tick = part.fronts[clock as usize].load(Ordering::Acquire);
                if tick < oldest.0 {
                    oldest = (tick, at);
                }
            }
            if oldest.0 == u64::MAX {
                return false;
            }
            let at = oldest.1;
            let mut shard = self.lock(at);
            let step = shard.step(clock, passed >= most, &self.ticks);
            self.publish(at, &shard);
            match step {
                Step::Evicted(entry) => {
                    match entry.home {
                        Home::Part => shard.stats.parts_evicted += 1,
                        Home::Data | Home::Borrowed => shard.stats.data_evicted += 1,
                    }
                    // Counted out under the lock, so that the live counts and the fronts
                    // agree whenever a shard is let go.
                    self.forget(entry.home, entry.bytes.len() as u64);
                    return true;
                }
                Step::Passed => passed += 1,
                Step::Skipped => {}
            }
        }
    }

    fn stats(&self) -> CacheStats {
        let borrowed = self.borrowed.load(Ordering::Relaxed);
        let mut out = CacheStats {
            limit: self.limit(),
            part_bytes: self.pinned.load(Ordering::Relaxed).saturating_sub(borrowed),
            data_bytes: self.data.load(Ordering::Relaxed),
            borrowed_bytes: borrowed,
            ..CacheStats::default()
        };
        for at in 0..self.parts.len() {
            let s = self.lock(at).stats;
            let dh = self.parts[at].direct_stats[0].load(Ordering::Relaxed);
            let dr = self.parts[at].direct_stats[1].load(Ordering::Relaxed);
            out.part_hits += s.part_hits + dh;
            out.part_reads += s.part_reads + dr;
            out.data_hits += s.data_hits;
            out.data_reads += s.data_reads;
            out.parts_evicted += s.parts_evicted;
            out.data_evicted += s.data_evicted;
            out.refused += s.refused;
        }
        out
    }
}

/// Adds `size` to `counter` if the sum stays within `cap`.
fn try_add(counter: &AtomicU64, size: u64, cap: u64) -> bool {
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
            used.checked_add(size).filter(|&sum| sum <= cap)
        })
        .is_ok()
}
