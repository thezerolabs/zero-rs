//! Bounded two-share block cache and bounded open-file handle cache for sorted runs.
//!
//! # Two-share block cache
//!
//! Cached blocks are partitioned into two strictly separated least-recently-used
//! (LRU) lists inside each deterministic shard, keyed by `(run_id, start_unit)`:
//!
//! * **Metadata share** (`top`, `filter`, and `index` blocks): capped at
//!   `cache_meta_share` percent of `cache_bytes` (75% by default). Metadata
//!   evictions only ever occur when inserting another metadata block.
//! * **Data share** (`data` blocks): guaranteed the remaining share
//!   (`cache_bytes - meta_limit`) and permitted to borrow unused space left free
//!   by the metadata share (`cache_bytes - meta_used`). Inserting a data block
//!   only ever evicts data blocks — a full scan of data blocks can **never**
//!   evict a top, filter, or index block. When metadata later grows toward
//!   `meta_limit`, it reclaims borrowed slack by evicting LRU data blocks first.
//!
//! Cache hits return cloned `Arc` handles to already-validated block buffers
//! with zero byte copying and zero re-validation. Oversized single blocks that
//! exceed their available share bound bypass the cache without evicting resident
//! entries or exceeding `cache_bytes`. Setting `cache_bytes = 0` disables block
//! caching with zero mutex acquisitions.
//!
//! Sequential once-only merge reads and integrity-check reads bypass this cache
//! completely so background compaction and verification never pollute hot point
//! lookup or scan blocks.
//!
//! # Bounded open-file handles
//!
//! Sorted-run file handles (`zr_io::File` is `Send`, not `Sync`) are wrapped in
//! per-file mutexes inside `Arc<RunFile>` and kept in an LRU pool bounded by
//! `open_files` (512 by default), keyed strictly by monotonic `run_id`. A run
//! promoted to a lower level via a manifest-only move retains both its cached
//! blocks and its open handle automatically. Before opening a file on a cache
//! miss, the pool evicts and closes the least-recently-used idle handle outside
//! the pool lock so a single thread never momentarily exceeds `open_files` live
//! handles. Active `Arc<RunFile>` handles already borrowed by concurrent readers
//! remain valid until their read finishes and they drop, so no read or scan ever
//! fails because the handle pool is full. Setting `open_files = 0` disables idle
//! handle retention while still serving reads on demand.
//!
//! # Determinism and lock ordering
//!
//! Shard selection and internal hash maps use a fixed deterministic mixer rather
//! than randomized process state, so single-threaded simulations produce
//! identical eviction orders and disk reads across runs. Every mutex in this
//! module is a strict leaf lock: no cache or handle lock is ever held while
//! acquiring another lock, opening or closing files, performing disk I/O, or
//! dropping evicted block buffers.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_io::File;

use super::block::{DataBlock, FilterBlock, IndexBlock, TopIndexBlock};

/// Default total block cache budget in bytes (`256 MiB`).
pub const DEFAULT_CACHE_BYTES: u64 = 256 << 20;

/// Default percentage of `cache_bytes` reserved for metadata blocks
/// (top index, filter, and index blocks): `75%` (three quarters).
pub const DEFAULT_CACHE_META_SHARE: u8 = 75;

/// Default maximum number of cached open sorted-run file handles.
pub const DEFAULT_OPEN_FILES: usize = 512;

/// Maximum number of block cache shards (must be a power of two).
const MAX_SHARDS: usize = 16;

/// Minimum bytes in the smaller nonzero share per shard before adding shards.
///
/// Small caches stay unsharded (`1` shard) so tight byte budgets never suffer
/// cross-shard skew or fail to fit a block that fits inside the global budget.
const MIN_SHARE_BYTES_PER_SHARD: u64 = 1 << 20;

/// Sentinel slot index marking the end of an intrusive doubly-linked list.
const NONE: u32 = u32::MAX;

/// Computes the exact metadata share byte limit for `(cache_bytes, share_pct)`.
#[inline]
fn meta_share_limit(cache_bytes: u64, cache_meta_share: u8) -> u64 {
    let pct = u128::from(cache_meta_share.min(100));
    ((u128::from(cache_bytes) * pct) / 100) as u64
}

/// Deterministic 64-bit mixing function (SplitMix64 finalizer).
#[inline]
fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[derive(Clone, Copy, Default)]
struct FixedBuildHasher;

struct FixedHasher(u64);

impl BuildHasher for FixedBuildHasher {
    type Hasher = FixedHasher;

    #[inline]
    fn build_hasher(&self) -> FixedHasher {
        FixedHasher(0x517c_c1b7_2722_0a95)
    }
}

impl Hasher for FixedHasher {
    #[inline]
    fn finish(&self) -> u64 {
        mix64(self.0)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ u64::from(b);
        }
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = mix64(self.0 ^ u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = mix64(self.0 ^ i);
    }
}

/// Key uniquely identifying one immutable block across the view's lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct BlockKey {
    run: u64,
    unit: u32,
}

impl BlockKey {
    #[inline]
    fn new(run: u64, unit: u32) -> Self {
        Self { run, unit }
    }

    #[inline]
    fn shard(self, mask: usize) -> usize {
        let h = mix64(self.run ^ u64::from(self.unit).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        ((h >> 32) as usize) & mask
    }
}

struct LruNode<K, V> {
    key: K,
    value: V,
    bytes: u64,
    prev: u32,
    next: u32,
}

/// O(1) intrusive slab doubly-linked LRU table with deterministic hashing.
struct LruList<K, V> {
    map: HashMap<K, u32, FixedBuildHasher>,
    slots: Vec<Option<LruNode<K, V>>>,
    free: Vec<u32>,
    /// Most-recently-used slot index, or [`NONE`] when empty.
    head: u32,
    /// Least-recently-used slot index, or [`NONE`] when empty.
    tail: u32,
    used_bytes: u64,
}

impl<K: Copy + Eq + Hash, V> LruList<K, V> {
    fn new() -> Self {
        Self {
            map: HashMap::with_hasher(FixedBuildHasher),
            slots: Vec::new(),
            free: Vec::new(),
            head: NONE,
            tail: NONE,
            used_bytes: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.map.len()
    }

    #[inline]
    fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    fn peek(&self, key: &K) -> Option<&V> {
        let &idx = self.map.get(key)?;
        self.slots
            .get(idx as usize)
            .and_then(Option::as_ref)
            .map(|node| &node.value)
    }

    fn get_cloned(&mut self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        let &idx = self.map.get(key)?;
        self.touch(idx);
        self.slots
            .get(idx as usize)
            .and_then(Option::as_ref)
            .map(|node| node.value.clone())
    }

    /// Inserts a fresh `(key, value)` entry at the front (MRU) of the list.
    ///
    /// Callers must ensure `key` is not already present; inserting a duplicate
    /// key would overwrite its map index and orphan the earlier slot.
    fn insert_new(&mut self, key: K, value: V, bytes: u64) -> Result<(), V> {
        debug_assert!(
            !self.map.contains_key(&key),
            "LruList::insert_new called with duplicate key"
        );
        let node = LruNode {
            key,
            value,
            bytes,
            prev: NONE,
            next: NONE,
        };
        let idx = if let Some(slot_idx) = self.free.pop() {
            if let Some(slot) = self.slots.get_mut(slot_idx as usize) {
                *slot = Some(node);
                slot_idx
            } else {
                return Err(node.value);
            }
        } else {
            let Ok(slot_idx) = u32::try_from(self.slots.len()) else {
                return Err(node.value);
            };
            if slot_idx == NONE {
                return Err(node.value);
            }
            self.slots.push(Some(node));
            slot_idx
        };
        self.map.insert(key, idx);
        self.push_front(idx);
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        Ok(())
    }

    fn pop_lru(&mut self) -> Option<(K, V, u64)> {
        let idx = self.tail;
        if idx == NONE {
            return None;
        }
        self.remove_slot(idx)
    }

    fn remove(&mut self, key: &K) -> Option<(V, u64)> {
        let &idx = self.map.get(key)?;
        let (_, value, bytes) = self.remove_slot(idx)?;
        if self.map.is_empty() {
            self.slots.clear();
            self.free.clear();
        }
        Some((value, bytes))
    }

    /// Removes every entry matching `pred` in deterministic MRU-to-LRU order,
    /// appending dropped values to `dropped` so the caller can free them outside
    /// the mutex. Returns total bytes reclaimed.
    fn remove_matching(&mut self, mut pred: impl FnMut(K) -> bool, dropped: &mut Vec<V>) -> u64 {
        let mut freed = 0u64;
        let mut cur = self.head;
        while cur != NONE {
            let (next, matched) = match self.slots.get(cur as usize).and_then(Option::as_ref) {
                Some(node) => (node.next, pred(node.key)),
                None => break,
            };
            if matched && let Some((_, value, bytes)) = self.remove_slot(cur) {
                dropped.push(value);
                freed = freed.saturating_add(bytes);
            }
            cur = next;
        }
        if self.map.is_empty() {
            self.slots.clear();
            self.free.clear();
        }
        freed
    }

    fn remove_slot(&mut self, idx: u32) -> Option<(K, V, u64)> {
        self.unlink(idx);
        let node = self.slots.get_mut(idx as usize)?.take()?;
        self.map.remove(&node.key);
        self.used_bytes = self.used_bytes.saturating_sub(node.bytes);
        self.free.push(idx);
        Some((node.key, node.value, node.bytes))
    }

    fn touch(&mut self, idx: u32) {
        if self.head == idx {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn unlink(&mut self, idx: u32) {
        let (prev, next) = match self.slots.get_mut(idx as usize).and_then(Option::as_mut) {
            Some(node) => {
                let pair = (node.prev, node.next);
                node.prev = NONE;
                node.next = NONE;
                pair
            }
            None => return,
        };
        if prev != NONE {
            if let Some(p) = self.slots.get_mut(prev as usize).and_then(Option::as_mut) {
                p.next = next;
            }
        } else {
            self.head = next;
        }
        if next != NONE {
            if let Some(n) = self.slots.get_mut(next as usize).and_then(Option::as_mut) {
                n.prev = prev;
            }
        } else {
            self.tail = prev;
        }
    }

    fn push_front(&mut self, idx: u32) {
        let old_head = self.head;
        if let Some(node) = self.slots.get_mut(idx as usize).and_then(Option::as_mut) {
            node.prev = NONE;
            node.next = old_head;
        } else {
            return;
        }
        if old_head != NONE {
            if let Some(h) = self
                .slots
                .get_mut(old_head as usize)
                .and_then(Option::as_mut)
            {
                h.prev = idx;
            }
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }
}

/// Validated metadata block stored exclusively in the metadata cache share.
#[derive(Clone)]
enum MetaBlock {
    Top(Arc<TopIndexBlock>),
    Filter(Arc<FilterBlock>),
    Index(Arc<IndexBlock>),
}

impl MetaBlock {
    #[inline]
    fn byte_len(&self) -> u64 {
        match self {
            Self::Top(b) => b.as_bytes().len() as u64,
            Self::Filter(b) => b.as_bytes().len() as u64,
            Self::Index(b) => b.as_bytes().len() as u64,
        }
    }

    #[inline]
    fn same_kind(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (Self::Top(_), Self::Top(_))
                | (Self::Filter(_), Self::Filter(_))
                | (Self::Index(_), Self::Index(_))
        )
    }
}

#[derive(Default)]
struct CacheCounters {
    /// Sum of exact cached block bytes across all shards. Every shard subtracts
    /// evicted bytes before adding newly admitted bytes, so this value never
    /// exceeds `capacity` in any concurrent interleaving.
    total_bytes: AtomicU64,
    peak_bytes: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    meta_evictions: AtomicU64,
    data_evictions: AtomicU64,
    bypasses: AtomicU64,
}

struct CacheShard {
    capacity: u64,
    meta_limit: u64,
    meta: LruList<BlockKey, MetaBlock>,
    data: LruList<BlockKey, Arc<DataBlock>>,
}

impl CacheShard {
    fn new(capacity: u64, meta_limit: u64) -> Self {
        Self {
            capacity,
            meta_limit: meta_limit.min(capacity),
            meta: LruList::new(),
            data: LruList::new(),
        }
    }

    fn insert_meta(
        &mut self,
        key: BlockKey,
        block: MetaBlock,
        counters: &CacheCounters,
        dropped_meta: &mut Vec<MetaBlock>,
        dropped_data: &mut Vec<Arc<DataBlock>>,
    ) -> MetaBlock {
        if let Some(existing) = self.meta.get_cloned(&key) {
            if existing.same_kind(&block) {
                dropped_meta.push(block);
                return existing;
            }
            if let Some((old, old_bytes)) = self.meta.remove(&key) {
                counters.total_bytes.fetch_sub(old_bytes, Ordering::AcqRel);
                dropped_meta.push(old);
            }
        }
        let size = block.byte_len();
        if size == 0 || size > self.meta_limit {
            counters.bypasses.fetch_add(1, Ordering::Relaxed);
            return block;
        }
        let mut meta_freed = 0u64;
        let mut meta_evicted = 0u64;
        while self.meta.used_bytes().saturating_add(size) > self.meta_limit {
            let Some((_, old, bytes)) = self.meta.pop_lru() else {
                break;
            };
            meta_freed = meta_freed.saturating_add(bytes);
            meta_evicted = meta_evicted.saturating_add(1);
            dropped_meta.push(old);
        }
        // Reclaim unused metadata slack borrowed by data blocks if needed.
        let mut data_freed = 0u64;
        let mut data_evicted = 0u64;
        let target_meta = self.meta.used_bytes().saturating_add(size);
        while target_meta.saturating_add(self.data.used_bytes()) > self.capacity {
            let Some((_, old, bytes)) = self.data.pop_lru() else {
                break;
            };
            data_freed = data_freed.saturating_add(bytes);
            data_evicted = data_evicted.saturating_add(1);
            dropped_data.push(old);
        }
        let total_freed = meta_freed.saturating_add(data_freed);
        if total_freed > 0 {
            counters
                .total_bytes
                .fetch_sub(total_freed, Ordering::AcqRel);
        }
        if meta_evicted > 0 {
            counters
                .meta_evictions
                .fetch_add(meta_evicted, Ordering::Relaxed);
        }
        if data_evicted > 0 {
            counters
                .data_evictions
                .fetch_add(data_evicted, Ordering::Relaxed);
        }
        if self.meta.used_bytes().saturating_add(size) <= self.meta_limit
            && self
                .meta
                .used_bytes()
                .saturating_add(size)
                .saturating_add(self.data.used_bytes())
                <= self.capacity
        {
            match self.meta.insert_new(key, block.clone(), size) {
                Ok(()) => {
                    let prev = counters.total_bytes.fetch_add(size, Ordering::AcqRel);
                    counters
                        .peak_bytes
                        .fetch_max(prev.saturating_add(size), Ordering::Relaxed);
                }
                Err(rejected) => {
                    counters.bypasses.fetch_add(1, Ordering::Relaxed);
                    dropped_meta.push(rejected);
                }
            }
        }
        block
    }

    fn insert_data(
        &mut self,
        key: BlockKey,
        block: Arc<DataBlock>,
        counters: &CacheCounters,
        dropped_data: &mut Vec<Arc<DataBlock>>,
    ) -> Arc<DataBlock> {
        if let Some(existing) = self.data.get_cloned(&key) {
            dropped_data.push(block);
            return existing;
        }
        let size = block.as_bytes().len() as u64;
        // Data blocks may borrow unused metadata space, but never evict metadata.
        let data_allowed = self.capacity.saturating_sub(self.meta.used_bytes());
        if size == 0 || size > data_allowed {
            counters.bypasses.fetch_add(1, Ordering::Relaxed);
            return block;
        }
        let mut data_freed = 0u64;
        let mut data_evicted = 0u64;
        while self.data.used_bytes().saturating_add(size) > data_allowed {
            let Some((_, old, bytes)) = self.data.pop_lru() else {
                break;
            };
            data_freed = data_freed.saturating_add(bytes);
            data_evicted = data_evicted.saturating_add(1);
            dropped_data.push(old);
        }
        if data_freed > 0 {
            counters.total_bytes.fetch_sub(data_freed, Ordering::AcqRel);
        }
        if data_evicted > 0 {
            counters
                .data_evictions
                .fetch_add(data_evicted, Ordering::Relaxed);
        }
        if self.data.used_bytes().saturating_add(size) <= data_allowed {
            match self.data.insert_new(key, Arc::clone(&block), size) {
                Ok(()) => {
                    let prev = counters.total_bytes.fetch_add(size, Ordering::AcqRel);
                    counters
                        .peak_bytes
                        .fetch_max(prev.saturating_add(size), Ordering::Relaxed);
                }
                Err(rejected) => {
                    counters.bypasses.fetch_add(1, Ordering::Relaxed);
                    dropped_data.push(rejected);
                }
            }
        }
        block
    }

    fn evict_run(
        &mut self,
        run: u64,
        counters: &CacheCounters,
        dropped_meta: &mut Vec<MetaBlock>,
        dropped_data: &mut Vec<Arc<DataBlock>>,
    ) {
        let freed_meta = self.meta.remove_matching(|k| k.run == run, dropped_meta);
        let freed_data = self.data.remove_matching(|k| k.run == run, dropped_data);
        let freed = freed_meta.saturating_add(freed_data);
        if freed > 0 {
            counters.total_bytes.fetch_sub(freed, Ordering::AcqRel);
        }
    }
}

fn choose_shard_count(capacity: u64, meta_limit: u64) -> usize {
    if capacity == 0 {
        return 0;
    }
    let data_dedicated = capacity.saturating_sub(meta_limit);
    let ref_bytes = match (meta_limit > 0, data_dedicated > 0) {
        (true, true) => meta_limit.min(data_dedicated),
        (true, false) => meta_limit,
        (false, true) => data_dedicated,
        (false, false) => return 0,
    };
    let raw = (ref_bytes / MIN_SHARE_BYTES_PER_SHARD).clamp(1, MAX_SHARDS as u64) as usize;
    1usize << raw.ilog2()
}

/// Sharded two-share LRU cache storing validated sorted-run blocks.
struct BlockCache {
    shards: Vec<Mutex<CacheShard>>,
    shard_mask: usize,
    counters: CacheCounters,
}

impl BlockCache {
    fn new(capacity: u64, cache_meta_share: u8) -> Self {
        let meta_limit = meta_share_limit(capacity, cache_meta_share);
        let num_shards = choose_shard_count(capacity, meta_limit);
        Self::with_shards(capacity, meta_limit, num_shards)
    }

    fn with_shards(capacity: u64, meta_limit: u64, num_shards: usize) -> Self {
        let meta_limit = meta_limit.min(capacity);
        if capacity == 0 || num_shards == 0 {
            return Self {
                shards: Vec::new(),
                shard_mask: 0,
                counters: CacheCounters::default(),
            };
        }
        let n = (1usize << num_shards.min(MAX_SHARDS).ilog2()) as u64;
        let base_cap = capacity / n;
        let rem_cap = capacity % n;
        let base_meta = meta_limit / n;
        let rem_meta = meta_limit % n;
        let mut shards = Vec::with_capacity(n as usize);
        for i in 0..n {
            let cap_i = base_cap + u64::from(i < rem_cap);
            let meta_i = base_meta + u64::from(i < rem_meta);
            shards.push(Mutex::new(CacheShard::new(cap_i, meta_i)));
        }
        let shard_mask = shards.len() - 1;
        Self {
            shards,
            shard_mask,
            counters: CacheCounters::default(),
        }
    }

    #[inline]
    fn shard_for(&self, key: BlockKey) -> Option<&Mutex<CacheShard>> {
        if self.shards.is_empty() {
            return None;
        }
        self.shards.get(key.shard(self.shard_mask))
    }

    #[inline]
    fn lock_shard(shard: &Mutex<CacheShard>) -> MutexGuard<'_, CacheShard> {
        shard
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn get_meta(&self, key: BlockKey) -> Option<MetaBlock> {
        let Some(shard) = self.shard_for(key) else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let found = Self::lock_shard(shard).meta.get_cloned(&key);
        if found.is_some() {
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    fn insert_meta(&self, key: BlockKey, block: MetaBlock) -> MetaBlock {
        let Some(shard) = self.shard_for(key) else {
            self.counters.bypasses.fetch_add(1, Ordering::Relaxed);
            return block;
        };
        let mut dropped_meta = Vec::new();
        let mut dropped_data = Vec::new();
        let result = {
            let mut guard = Self::lock_shard(shard);
            guard.insert_meta(
                key,
                block,
                &self.counters,
                &mut dropped_meta,
                &mut dropped_data,
            )
        };
        // Free evicted buffers after releasing the shard lock.
        drop(dropped_meta);
        drop(dropped_data);
        result
    }

    fn get_data(&self, key: BlockKey) -> Option<Arc<DataBlock>> {
        let Some(shard) = self.shard_for(key) else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let found = Self::lock_shard(shard).data.get_cloned(&key);
        if found.is_some() {
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
        } else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
        }
        found
    }

    fn insert_data(&self, key: BlockKey, block: Arc<DataBlock>) -> Arc<DataBlock> {
        let Some(shard) = self.shard_for(key) else {
            self.counters.bypasses.fetch_add(1, Ordering::Relaxed);
            return block;
        };
        let mut dropped_data = Vec::new();
        let result = {
            let mut guard = Self::lock_shard(shard);
            guard.insert_data(key, block, &self.counters, &mut dropped_data)
        };
        drop(dropped_data);
        result
    }

    fn evict_run(&self, run: u64) {
        if self.shards.is_empty() {
            return;
        }
        let mut dropped_meta = Vec::new();
        let mut dropped_data = Vec::new();
        for shard in &self.shards {
            let mut guard = Self::lock_shard(shard);
            guard.evict_run(run, &self.counters, &mut dropped_meta, &mut dropped_data);
            drop(guard);
            dropped_meta.clear();
            dropped_data.clear();
        }
    }

    /// Returns `(meta_bytes, data_bytes)` summed across shards. Because each
    /// shard independently maintains `meta_i <= meta_limit_i` and
    /// `meta_i + data_i <= cap_i`, the summed pair always satisfies
    /// `meta <= meta_limit` and `meta + data <= capacity`.
    fn used_bytes_split(&self) -> (u64, u64) {
        let mut meta = 0u64;
        let mut data = 0u64;
        for shard in &self.shards {
            let guard = Self::lock_shard(shard);
            meta = meta.saturating_add(guard.meta.used_bytes());
            data = data.saturating_add(guard.data.used_bytes());
        }
        (meta, data)
    }
}

/// Shared handle to one opened sorted-run file (`zr_io::File` is `Send`, not `Sync`).
pub(crate) struct RunFile {
    file: Mutex<Box<dyn File>>,
}

impl RunFile {
    fn new(file: Box<dyn File>) -> Self {
        Self {
            file: Mutex::new(file),
        }
    }

    /// Runs `f` against the underlying file under this file's per-run mutex.
    pub(crate) fn with_file<T>(&self, f: impl FnOnce(&dyn File) -> T) -> T {
        let guard = self
            .file
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&**guard)
    }
}

/// Bounded LRU pool of open sorted-run file handles keyed by monotonic `run_id`.
struct OpenFileCache {
    limit: usize,
    inner: Mutex<LruList<u64, Arc<RunFile>>>,
    evictions: AtomicU64,
}

impl OpenFileCache {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            inner: Mutex::new(LruList::new()),
            evictions: AtomicU64::new(0),
        }
    }

    #[inline]
    fn lock(&self) -> MutexGuard<'_, LruList<u64, Arc<RunFile>>> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn get_or_open<E>(
        &self,
        run: u64,
        open: impl FnOnce() -> Result<Box<dyn File>, E>,
    ) -> Result<Arc<RunFile>, E> {
        if self.limit == 0 {
            return Ok(Arc::new(RunFile::new(open()?)));
        }
        let evicted_before = {
            let mut guard = self.lock();
            if let Some(existing) = guard.get_cloned(&run) {
                return Ok(existing);
            }
            // Evict one LRU handle before opening so a single thread never
            // momentarily exceeds `limit` live open file descriptors.
            if guard.len() >= self.limit {
                let old = guard.pop_lru().map(|(_, v, _)| v);
                if old.is_some() {
                    self.evictions.fetch_add(1, Ordering::Relaxed);
                }
                old
            } else {
                None
            }
        };
        drop(evicted_before);

        let file = open()?;
        let handle = Arc::new(RunFile::new(file));

        let (chosen, dropped_after) = {
            let mut guard = self.lock();
            if let Some(existing) = guard.get_cloned(&run) {
                (existing, Some(handle))
            } else {
                let evicted = if guard.len() >= self.limit {
                    let old = guard.pop_lru().map(|(_, v, _)| v);
                    if old.is_some() {
                        self.evictions.fetch_add(1, Ordering::Relaxed);
                    }
                    old
                } else {
                    None
                };
                match guard.insert_new(run, Arc::clone(&handle), 1) {
                    Ok(()) => (handle, evicted),
                    Err(extra) => {
                        drop(guard);
                        drop(evicted);
                        drop(extra);
                        return Ok(handle);
                    }
                }
            }
        };
        drop(dropped_after);
        Ok(chosen)
    }

    fn remove_if_same(&self, run: u64, target: &Arc<RunFile>) {
        if self.limit == 0 {
            return;
        }
        let dropped = {
            let mut guard = self.lock();
            if guard
                .peek(&run)
                .is_some_and(|existing| Arc::ptr_eq(existing, target))
            {
                guard.remove(&run).map(|(v, _)| v)
            } else {
                None
            }
        };
        drop(dropped);
    }

    fn evict_run(&self, run: u64) {
        if self.limit == 0 {
            return;
        }
        let dropped = {
            let mut guard = self.lock();
            guard.remove(&run).map(|(v, _)| v)
        };
        drop(dropped);
    }

    fn clear(&self) {
        if self.limit == 0 {
            return;
        }
        let old = {
            let mut guard = self.lock();
            std::mem::replace(&mut *guard, LruList::new())
        };
        drop(old);
    }

    fn len(&self) -> u64 {
        if self.limit == 0 {
            return 0;
        }
        self.lock().len() as u64
    }
}

/// Snapshot of block cache, filter, and open-file handle statistics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CacheStats {
    pub cache_bytes: u64,
    pub cache_meta_bytes: u64,
    pub cache_data_bytes: u64,
    pub peak_cache_bytes: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub cache_meta_evictions: u64,
    pub cache_data_evictions: u64,
    pub cache_bypasses: u64,
    pub filter_rejects: u64,
    pub multi_read_lookups: u64,
    pub open_files: u64,
    pub open_file_evictions: u64,
}

/// Shared block cache, open-file handle cache, and read counters for one view.
pub(crate) struct RunCaches {
    blocks: BlockCache,
    files: OpenFileCache,
    filter_rejects: AtomicU64,
    multi_read_lookups: AtomicU64,
}

impl RunCaches {
    /// Creates a new shared cache set bounded by `cache_bytes`,
    /// `cache_meta_share` (`0..=100`), and `open_files`.
    pub(crate) fn new(cache_bytes: u64, cache_meta_share: u8, open_files: usize) -> Self {
        Self {
            blocks: BlockCache::new(cache_bytes, cache_meta_share),
            files: OpenFileCache::new(open_files),
            filter_rejects: AtomicU64::new(0),
            multi_read_lookups: AtomicU64::new(0),
        }
    }

    #[inline]
    pub(crate) fn get_top(&self, run: u64, unit: u32) -> Option<Arc<TopIndexBlock>> {
        match self.blocks.get_meta(BlockKey::new(run, unit))? {
            MetaBlock::Top(b) => Some(b),
            MetaBlock::Filter(_) | MetaBlock::Index(_) => None,
        }
    }

    #[inline]
    pub(crate) fn insert_top(
        &self,
        run: u64,
        unit: u32,
        block: Arc<TopIndexBlock>,
    ) -> Arc<TopIndexBlock> {
        match self
            .blocks
            .insert_meta(BlockKey::new(run, unit), MetaBlock::Top(Arc::clone(&block)))
        {
            MetaBlock::Top(b) => b,
            MetaBlock::Filter(_) | MetaBlock::Index(_) => block,
        }
    }

    #[inline]
    pub(crate) fn get_filter(&self, run: u64, unit: u32) -> Option<Arc<FilterBlock>> {
        match self.blocks.get_meta(BlockKey::new(run, unit))? {
            MetaBlock::Filter(b) => Some(b),
            MetaBlock::Top(_) | MetaBlock::Index(_) => None,
        }
    }

    #[inline]
    pub(crate) fn insert_filter(
        &self,
        run: u64,
        unit: u32,
        block: Arc<FilterBlock>,
    ) -> Arc<FilterBlock> {
        match self.blocks.insert_meta(
            BlockKey::new(run, unit),
            MetaBlock::Filter(Arc::clone(&block)),
        ) {
            MetaBlock::Filter(b) => b,
            MetaBlock::Top(_) | MetaBlock::Index(_) => block,
        }
    }

    #[inline]
    pub(crate) fn get_index(&self, run: u64, unit: u32) -> Option<Arc<IndexBlock>> {
        match self.blocks.get_meta(BlockKey::new(run, unit))? {
            MetaBlock::Index(b) => Some(b),
            MetaBlock::Top(_) | MetaBlock::Filter(_) => None,
        }
    }

    #[inline]
    pub(crate) fn insert_index(
        &self,
        run: u64,
        unit: u32,
        block: Arc<IndexBlock>,
    ) -> Arc<IndexBlock> {
        match self.blocks.insert_meta(
            BlockKey::new(run, unit),
            MetaBlock::Index(Arc::clone(&block)),
        ) {
            MetaBlock::Index(b) => b,
            MetaBlock::Top(_) | MetaBlock::Filter(_) => block,
        }
    }

    #[inline]
    pub(crate) fn get_data(&self, run: u64, unit: u32) -> Option<Arc<DataBlock>> {
        self.blocks.get_data(BlockKey::new(run, unit))
    }

    #[inline]
    pub(crate) fn insert_data(&self, run: u64, unit: u32, block: Arc<DataBlock>) -> Arc<DataBlock> {
        self.blocks.insert_data(BlockKey::new(run, unit), block)
    }

    #[inline]
    pub(crate) fn get_or_open_file<E>(
        &self,
        run: u64,
        open: impl FnOnce() -> Result<Box<dyn File>, E>,
    ) -> Result<Arc<RunFile>, E> {
        self.files.get_or_open(run, open)
    }

    #[inline]
    pub(crate) fn remove_file_if_same(&self, run: u64, target: &Arc<RunFile>) {
        self.files.remove_if_same(run, target);
    }

    /// Removes the open handle and every cached block belonging to retired `run`.
    pub(crate) fn evict_run(&self, run: u64) {
        self.files.evict_run(run);
        self.blocks.evict_run(run);
    }

    /// Drops all idle pooled open file handles outside the pool mutex without
    /// discarding cached blocks or counting capacity evictions.
    ///
    /// Called when [`super::runs::RunBack`] drops so closing a store releases
    /// pooled file descriptors immediately while letting any outliving reader
    /// continue serving warm blocks and reopening files on demand.
    pub(crate) fn clear_files(&self) {
        self.files.clear();
    }

    #[inline]
    pub(crate) fn record_filter_reject(&self) {
        self.filter_rejects.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn record_multi_read_lookup(&self) {
        self.multi_read_lookups.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn stats(&self) -> CacheStats {
        let (meta_bytes, data_bytes) = self.blocks.used_bytes_split();
        let cache_bytes = meta_bytes.saturating_add(data_bytes);
        let c = &self.blocks.counters;
        CacheStats {
            cache_bytes,
            cache_meta_bytes: meta_bytes,
            cache_data_bytes: data_bytes,
            peak_cache_bytes: c.peak_bytes.load(Ordering::Relaxed),
            cache_hits: c.hits.load(Ordering::Relaxed),
            cache_misses: c.misses.load(Ordering::Relaxed),
            cache_meta_evictions: c.meta_evictions.load(Ordering::Relaxed),
            cache_data_evictions: c.data_evictions.load(Ordering::Relaxed),
            cache_bypasses: c.bypasses.load(Ordering::Relaxed),
            filter_rejects: self.filter_rejects.load(Ordering::Relaxed),
            multi_read_lookups: self.multi_read_lookups.load(Ordering::Relaxed),
            open_files: self.files.len(),
            open_file_evictions: self.files.evictions.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::AtomicUsize;

    use zr_io::{IoBuf, SimClock, SimDisk};

    use super::*;
    use crate::dview::block::{DataBlockBuilder, IndexBlockBuilder, TopEntry};
    use crate::dview::filter::BloomFilter;

    const UNIT: usize = 4096;

    fn make_data_block(run: u64, unit: u32, units: usize) -> Arc<DataBlock> {
        let mut builder = DataBlockBuilder::new(UNIT, UNIT);
        let val_len = units.saturating_sub(1) * UNIT + 64;
        let key = format!("k/{run:04}/{unit:04}").into_bytes();
        let val = vec![(unit & 0xff) as u8; val_len];
        builder.push(&key, Some(&val)).expect("push data");
        let mut raw = Vec::new();
        let written = builder.finish(run, unit, &mut raw).expect("finish data");
        assert_eq!(usize::from(written), units);
        Arc::new(DataBlock::decode(raw, run, unit, UNIT).expect("decode data"))
    }

    fn make_index_block(run: u64, unit: u32) -> Arc<IndexBlock> {
        let mut builder = IndexBlockBuilder::new(UNIT, UNIT);
        builder.push(b"a", 1, 1).expect("push index");
        let mut raw = Vec::new();
        let written = builder.finish(run, unit, &mut raw).expect("finish index");
        assert_eq!(written, 1);
        Arc::new(IndexBlock::decode(raw, run, unit, UNIT).expect("decode index"))
    }

    fn make_filter_block(run: u64, unit: u32) -> Arc<FilterBlock> {
        let filter = BloomFilter::build(&[b"alpha", b"beta"], &[1u8; 16], 10).expect("filter");
        let mut raw = Vec::new();
        let written = FilterBlock::encode(&filter, run, unit, UNIT, &mut raw).expect("encode");
        assert_eq!(written, 1);
        Arc::new(FilterBlock::decode(raw, run, unit, UNIT).expect("decode filter"))
    }

    fn make_top_block(run: u64, unit: u32) -> Arc<TopIndexBlock> {
        let entries = [TopEntry {
            first_key: b"a",
            index_unit: 3,
            index_units: 1,
            filter_unit: 2,
            filter_units: 1,
        }];
        let mut raw = Vec::new();
        let written =
            TopIndexBlock::encode(&entries, b"z", run, unit, UNIT, &mut raw).expect("encode top");
        assert_eq!(written, 1);
        Arc::new(TopIndexBlock::decode(raw, run, unit, UNIT).expect("decode top"))
    }

    struct TrackedFile {
        inner: Box<dyn File>,
        live: Arc<AtomicUsize>,
    }

    impl Drop for TrackedFile {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl File for TrackedFile {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read_at(offset, buf)
        }
        fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
            self.inner.write_at(offset, buf)
        }
        fn sync(&mut self) -> io::Result<()> {
            self.inner.sync()
        }
        fn len(&self) -> io::Result<u64> {
            self.inner.len()
        }
        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.inner.set_len(len)
        }
        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
            self.inner.begin_write_sync(offset, buf)
        }
        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            self.inner.poll_write_sync()
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    #[test]
    fn two_share_policy_protects_meta_borrows_slack_and_reclaims() {
        // 4 blocks total (16 KiB), 75% meta share = 3 blocks (12 KiB), 1 dedicated data block (4 KiB).
        let caches = RunCaches::new(4 * UNIT as u64, 75, 4);

        // Insert 1 index block (4 KiB meta); 12 KiB remains available for data via slack borrowing.
        let idx1 = make_index_block(1, 10);
        let _ = caches.insert_index(1, 10, Arc::clone(&idx1));

        // Stream 12 data blocks: data borrows 2 meta-share slots (3 total data = 12 KiB), never evicting idx1.
        for u in 1..=12u32 {
            let db = make_data_block(1, u, 1);
            let _ = caches.insert_data(1, u, db);
            let st = caches.stats();
            assert!(st.cache_bytes <= 4 * UNIT as u64, "{st:?}");
            assert_eq!(st.cache_meta_bytes, UNIT as u64, "{st:?}");
            assert_eq!(st.cache_meta_evictions, 0, "{st:?}");
        }
        assert_eq!(caches.stats().cache_data_bytes, 3 * UNIT as u64);
        assert!(caches.get_index(1, 10).is_some());

        // Adding filter and top blocks reclaims borrowed data slack down to the 1 dedicated data block.
        let _ = caches.insert_filter(1, 11, make_filter_block(1, 11));
        let _ = caches.insert_top(1, 12, make_top_block(1, 12));
        let st = caches.stats();
        assert_eq!(st.cache_meta_bytes, 3 * UNIT as u64);
        assert_eq!(st.cache_data_bytes, UNIT as u64);
        assert_eq!(st.cache_bytes, 4 * UNIT as u64);
        assert_eq!(st.cache_meta_evictions, 0);

        // A 4th metadata block evicts LRU metadata (idx1), leaving the dedicated data block intact.
        let _ = caches.insert_index(2, 10, make_index_block(2, 10));
        let st = caches.stats();
        assert_eq!(st.cache_meta_bytes, 3 * UNIT as u64);
        assert_eq!(st.cache_data_bytes, UNIT as u64);
        assert_eq!(st.cache_meta_evictions, 1);
        assert!(caches.get_index(1, 10).is_none());
        assert!(caches.get_filter(1, 11).is_some());
        assert!(caches.get_top(1, 12).is_some());
        assert!(caches.get_index(2, 10).is_some());
    }

    #[test]
    fn zero_capacity_oversized_blocks_and_duplicate_inserts_preserve_bounds() {
        let disabled = RunCaches::new(0, 75, 4);
        assert!(disabled.get_data(1, 1).is_none());
        let _ = disabled.insert_data(1, 1, make_data_block(1, 1, 1));
        let st = disabled.stats();
        assert_eq!(st.cache_bytes, 0);
        assert_eq!(st.peak_cache_bytes, 0);
        assert_eq!(st.cache_misses, 1);
        assert_eq!(st.cache_bypasses, 1);

        // 16 KiB cache, 75% meta = 12 KiB.
        let caches = RunCaches::new(4 * UNIT as u64, 75, 4);
        let first = make_index_block(1, 10);
        let a = caches.insert_index(1, 10, Arc::clone(&first));
        let b = caches.insert_index(1, 10, make_index_block(1, 10));
        assert!(Arc::ptr_eq(&a, &b), "duplicate insert must reuse entry");
        assert_eq!(caches.stats().cache_meta_bytes, UNIT as u64);

        // Fill meta to 12 KiB (leaving 4 KiB for data), then insert an 8 KiB data block.
        let _ = caches.insert_filter(1, 11, make_filter_block(1, 11));
        let _ = caches.insert_top(1, 12, make_top_block(1, 12));
        let resident_data = make_data_block(1, 1, 1);
        let _ = caches.insert_data(1, 1, resident_data);
        let big = make_data_block(1, 2, 2);
        let _ = caches.insert_data(1, 2, big);
        let st = caches.stats();
        assert_eq!(st.cache_bytes, 4 * UNIT as u64);
        assert_eq!(st.peak_cache_bytes, 4 * UNIT as u64);
        assert_eq!(st.cache_bypasses, 1);
        // Oversized data block bypassed without evicting the resident smaller data block.
        assert!(caches.get_data(1, 1).is_some());
        assert!(caches.get_data(1, 2).is_none());

        // Meta share 0% rejects metadata blocks cleanly while letting data use full budget.
        let data_only = RunCaches::new(2 * UNIT as u64, 0, 2);
        let _ = data_only.insert_index(1, 10, make_index_block(1, 10));
        assert_eq!(data_only.stats().cache_meta_bytes, 0);
        assert_eq!(data_only.stats().cache_bypasses, 1);
        let _ = data_only.insert_data(1, 1, make_data_block(1, 1, 2));
        assert_eq!(data_only.stats().cache_data_bytes, 2 * UNIT as u64);
    }

    #[test]
    fn sharded_budget_distribution_and_evict_run_are_exact() {
        // Test multi-shard exact byte split on a non-multiple capacity across 8 shards.
        let cap = 8 * (4 * UNIT as u64) + 5;
        let meta = meta_share_limit(cap, 75);
        let cache = BlockCache::with_shards(cap, meta, 8);
        assert_eq!(cache.shards.len(), 8);
        let (sum_cap, sum_meta) = cache.shards.iter().fold((0u64, 0u64), |(c, m), s| {
            let g = BlockCache::lock_shard(s);
            assert!(g.meta_limit <= g.capacity);
            (c + g.capacity, m + g.meta_limit)
        });
        assert_eq!(sum_cap, cap);
        assert_eq!(sum_meta, meta);

        for run in 1..=4u64 {
            for u in 1..=16u32 {
                let _ = cache.insert_data(BlockKey::new(run, u), make_data_block(run, u, 1));
                let _ = cache.insert_meta(
                    BlockKey::new(run, 100 + u),
                    MetaBlock::Index(make_index_block(run, 100 + u)),
                );
                let total = cache.counters.total_bytes.load(Ordering::Acquire);
                assert!(total <= cap, "total {total} > cap {cap}");
            }
        }
        assert!(cache.counters.peak_bytes.load(Ordering::Relaxed) <= cap);
        for run in 1..=4u64 {
            cache.evict_run(run);
        }
        assert_eq!(cache.used_bytes_split(), (0, 0));
        assert_eq!(cache.counters.total_bytes.load(Ordering::Acquire), 0);
    }

    #[test]
    fn open_file_cache_evicts_before_open_and_keeps_borrowed_handles_alive() {
        let disk = SimDisk::new(7, SimClock::new(0));
        let dir = disk.dir("handles");
        for r in 1..=6u64 {
            let mut f = dir.create(&format!("r{r}")).expect("create");
            f.write_at(0, &[r as u8; 16]).expect("write");
            f.sync().expect("sync");
        }
        dir.sync().expect("dir sync");

        let live = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let open_tracked = |r: u64| -> io::Result<Box<dyn File>> {
            let inner = dir.open(&format!("r{r}"))?;
            let now = live.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(now, Ordering::SeqCst);
            Ok(Box::new(TrackedFile {
                inner,
                live: Arc::clone(&live),
            }))
        };

        let pool = OpenFileCache::new(2);
        for r in 1..=6u64 {
            let h = pool.get_or_open(r, || open_tracked(r)).expect("open");
            let mut buf = [0u8; 4];
            let n = h.with_file(|f| f.read_at(0, &mut buf)).expect("read");
            assert_eq!(n, 4);
            assert_eq!(buf, [r as u8; 4]);
            drop(h);
            assert!(pool.len() <= 2);
        }
        assert_eq!(
            peak.load(Ordering::SeqCst),
            2,
            "single-threaded pool must never spike past open_files"
        );
        assert_eq!(live.load(Ordering::SeqCst), 2);
        assert_eq!(pool.evictions.load(Ordering::Relaxed), 4);

        // Borrow run 5 while evicting it from the pool: borrowed handle stays readable.
        let borrowed = pool.get_or_open(5, || open_tracked(5)).expect("hit 5");
        let _ = pool.get_or_open(1, || open_tracked(1)).expect("open 1");
        let _ = pool.get_or_open(2, || open_tracked(2)).expect("open 2");
        assert_eq!(pool.len(), 2);
        let mut buf = [0u8; 4];
        assert_eq!(borrowed.with_file(|f| f.read_at(0, &mut buf)).unwrap(), 4);
        assert_eq!(buf, [5u8; 4]);
        drop(borrowed);
        assert_eq!(live.load(Ordering::SeqCst), 2);

        // Zero limit closes immediately on drop.
        let uncached = OpenFileCache::new(0);
        let before = live.load(Ordering::SeqCst);
        let h = uncached.get_or_open(1, || open_tracked(1)).expect("open");
        assert_eq!(uncached.len(), 0);
        assert_eq!(live.load(Ordering::SeqCst), before + 1);
        drop(h);
        assert_eq!(live.load(Ordering::SeqCst), before);
    }
}
