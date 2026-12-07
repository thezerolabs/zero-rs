//! A single-threaded bounded pool of fixed-size byte blocks and the FIFO block
//! chains built over it.
//!
//! Each edge thread owns one [`BlockPool`], so acquiring and releasing blocks
//! takes no locks and no atomics: the free list is an intrusive LIFO stack of
//! 32-bit block indices stored beside one contiguous byte slab. Cold starts
//! touch blocks from index zero upward; returned blocks go back to the head of
//! the stack so the next borrower reuses the most recently touched block.

use std::fmt;
use std::io;

/// The size of one fixed-size buffer block, in bytes: 16 KiB.
pub const BLOCK_SIZE: usize = 16 * 1024;

/// Sentinel index for the end of a free list or block chain.
const NONE: u32 = u32::MAX;

/// The largest number of blocks one [`BlockPool`] can hold.
pub const MAX_BLOCKS: usize = (NONE - 1) as usize;

/// Marker placed in [`Meta::read`] and [`Meta::write`] while a block sits on
/// the free list, catching double release without extra state.
const FREE_MARK: u16 = u16::MAX;

const _: () = assert!(BLOCK_SIZE > 0);
const _: () = assert!(BLOCK_SIZE < FREE_MARK as usize);
const _: () = assert!(BLOCK_SIZE.is_power_of_two());

/// The handle of one block borrowed from a [`BlockPool`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlockId(u32);

impl BlockId {
    /// An empty handle representing no borrowed block.
    pub const NONE: BlockId = BlockId(NONE);

    /// Whether this handle carries no block.
    pub const fn is_none(self) -> bool {
        self.0 == NONE
    }

    /// Whether this handle refers to a borrowed block.
    pub const fn is_some(self) -> bool {
        self.0 != NONE
    }
}

/// Per-block cursor and intrusive link word (8 bytes per 16 KiB block).
#[derive(Copy, Clone, Debug)]
struct Meta {
    read: u16,
    write: u16,
    next: u32,
}

/// A bounded pool of [`BLOCK_SIZE`]-byte blocks backed by one contiguous slab.
///
/// The pool is owned by one thread (typically an edge event loop). All
/// operations run in constant time without heap allocation after creation.
/// A disabled pool (`capacity() == 0`) allocates nothing.
pub struct BlockPool {
    storage: Box<[u8]>,
    meta: Box<[Meta]>,
    free_head: u32,
    in_use: usize,
    capacity: usize,
    peak: usize,
}

impl BlockPool {
    /// A disabled pool with zero blocks and zero heap allocation.
    pub fn disabled() -> BlockPool {
        BlockPool {
            storage: Box::default(),
            meta: Box::default(),
            free_head: NONE,
            in_use: 0,
            capacity: 0,
            peak: 0,
        }
    }

    /// Allocates a pool bounded to `total_bytes`, rounded down to whole
    /// [`BLOCK_SIZE`] blocks. Fewer than [`BLOCK_SIZE`] bytes yields a
    /// disabled pool.
    ///
    /// # Panics
    ///
    /// Panics if `total_bytes / BLOCK_SIZE` exceeds [`MAX_BLOCKS`].
    pub fn new(total_bytes: usize) -> BlockPool {
        Self::with_blocks(total_bytes / BLOCK_SIZE)
    }

    /// Allocates a pool holding exactly `blocks` blocks of [`BLOCK_SIZE`]
    /// bytes. Zero yields a disabled pool.
    ///
    /// # Panics
    ///
    /// Panics if `blocks` exceeds [`MAX_BLOCKS`] or if `blocks * BLOCK_SIZE`
    /// overflows `usize`.
    pub fn with_blocks(blocks: usize) -> BlockPool {
        if blocks == 0 {
            return BlockPool::disabled();
        }
        assert!(
            blocks <= MAX_BLOCKS,
            "buffer pool block count {blocks} exceeds limit {MAX_BLOCKS}"
        );
        let bytes = blocks
            .checked_mul(BLOCK_SIZE)
            .expect("buffer pool byte capacity overflow");
        let storage = vec![0u8; bytes].into_boxed_slice();
        let mut meta = Vec::with_capacity(blocks);
        for i in 0..blocks {
            let next = if i + 1 < blocks { (i + 1) as u32 } else { NONE };
            meta.push(Meta {
                read: FREE_MARK,
                write: FREE_MARK,
                next,
            });
        }
        BlockPool {
            storage,
            meta: meta.into_boxed_slice(),
            free_head: 0,
            in_use: 0,
            capacity: blocks,
            peak: 0,
        }
    }

    /// Whether the pool holds at least one block.
    pub fn is_enabled(&self) -> bool {
        self.capacity > 0
    }

    /// Total number of blocks in the pool.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Total byte capacity of the pool (`capacity() * BLOCK_SIZE`).
    pub fn capacity_bytes(&self) -> usize {
        self.capacity * BLOCK_SIZE
    }

    /// Number of blocks currently borrowed.
    pub fn in_use(&self) -> usize {
        self.in_use
    }

    /// Bytes belonging to blocks currently borrowed (`in_use() * BLOCK_SIZE`).
    pub fn in_use_bytes(&self) -> usize {
        self.in_use * BLOCK_SIZE
    }

    /// Number of blocks currently free.
    pub fn free(&self) -> usize {
        self.capacity - self.in_use
    }

    /// Whether at least one block can be borrowed right now.
    pub fn has_free(&self) -> bool {
        self.free_head != NONE
    }

    /// Highest number of blocks borrowed at the same time since creation.
    pub fn peak(&self) -> usize {
        self.peak
    }

    /// Start address and byte length of the backing slab, if enabled.
    pub fn storage_region(&self) -> Option<(usize, usize)> {
        (!self.storage.is_empty()).then_some((self.storage.as_ptr() as usize, self.storage.len()))
    }

    /// Borrows one block from the top of the LIFO free list, or `None` when
    /// every block is in use.
    pub fn acquire(&mut self) -> Option<BlockId> {
        let idx = self.free_head;
        if idx == NONE {
            return None;
        }
        let meta = &mut self.meta[idx as usize];
        debug_assert_eq!(meta.read, FREE_MARK, "free list holds an in-use block");
        self.free_head = meta.next;
        meta.read = 0;
        meta.write = 0;
        meta.next = NONE;
        self.in_use += 1;
        if self.in_use > self.peak {
            self.peak = self.in_use;
        }
        Some(BlockId(idx))
    }

    /// Returns a previously borrowed block to the top of the LIFO free list.
    pub fn release(&mut self, id: BlockId) {
        let idx = id.0 as usize;
        if id.is_none() || idx >= self.capacity {
            debug_assert!(false, "invalid pool block handle: {id:?}");
            return;
        }
        let meta = &mut self.meta[idx];
        if meta.read == FREE_MARK {
            debug_assert!(false, "double release of pool block: {id:?}");
            return;
        }
        meta.read = FREE_MARK;
        meta.write = FREE_MARK;
        meta.next = self.free_head;
        self.free_head = id.0;
        self.in_use -= 1;
    }

    /// The full [`BLOCK_SIZE`]-byte backing slice of a borrowed block.
    pub fn block(&self, id: BlockId) -> &[u8] {
        let idx = id.0 as usize;
        debug_assert!(idx < self.capacity && self.meta[idx].read != FREE_MARK);
        let start = idx * BLOCK_SIZE;
        &self.storage[start..start + BLOCK_SIZE]
    }

    /// The full mutable [`BLOCK_SIZE`]-byte backing slice of a borrowed block.
    pub fn block_mut(&mut self, id: BlockId) -> &mut [u8] {
        let idx = id.0 as usize;
        debug_assert!(idx < self.capacity && self.meta[idx].read != FREE_MARK);
        let start = idx * BLOCK_SIZE;
        &mut self.storage[start..start + BLOCK_SIZE]
    }
}

impl Default for BlockPool {
    fn default() -> BlockPool {
        BlockPool::disabled()
    }
}

impl fmt::Debug for BlockPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockPool")
            .field("capacity", &self.capacity)
            .field("in_use", &self.in_use)
            .field("peak", &self.peak)
            .finish_non_exhaustive()
    }
}

/// An intrusive FIFO queue of non-empty blocks borrowed from a [`BlockPool`].
///
/// An empty chain holds zero blocks and uses 16 bytes inline. Every linked
/// block carries at least one unread byte (`read < write <= BLOCK_SIZE`), and
/// each block is returned to the pool as soon as its last byte is consumed.
#[derive(Debug)]
pub(crate) struct BlockChain {
    head: u32,
    tail: u32,
    len: usize,
}

impl BlockChain {
    /// An empty chain holding no blocks.
    pub(crate) const fn new() -> BlockChain {
        BlockChain {
            head: NONE,
            tail: NONE,
            len: 0,
        }
    }

    /// Total unread bytes currently stored in the chain.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Whether the chain holds zero bytes (and therefore zero blocks).
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Remaining writable bytes at the end of the tail block, or zero if the
    /// chain is empty or its tail block is full.
    pub(crate) fn tail_room(&self, pool: &BlockPool) -> usize {
        if self.tail == NONE {
            return 0;
        }
        BLOCK_SIZE - pool.meta[self.tail as usize].write as usize
    }

    /// Writable tail slice in the last block, if the chain has one with room.
    pub(crate) fn tail_spare<'a>(&self, pool: &'a mut BlockPool) -> Option<&'a mut [u8]> {
        if self.tail == NONE {
            return None;
        }
        let idx = self.tail as usize;
        let write = pool.meta[idx].write as usize;
        if write >= BLOCK_SIZE {
            return None;
        }
        let start = idx * BLOCK_SIZE;
        Some(&mut pool.storage[start + write..start + BLOCK_SIZE])
    }

    /// Commits `n` bytes written at the start of the slice returned by
    /// [`tail_spare`](BlockChain::tail_spare).
    pub(crate) fn commit_tail(&mut self, n: usize, pool: &mut BlockPool) {
        if n == 0 {
            return;
        }
        debug_assert_ne!(self.tail, NONE);
        let meta = &mut pool.meta[self.tail as usize];
        debug_assert!(meta.write as usize + n <= BLOCK_SIZE);
        meta.write += n as u16;
        self.len += n;
    }

    /// Appends a freshly acquired block holding `len` written bytes (`1..=BLOCK_SIZE`).
    pub(crate) fn push_block(&mut self, id: BlockId, len: usize, pool: &mut BlockPool) {
        debug_assert!(id.is_some());
        debug_assert!((1..=BLOCK_SIZE).contains(&len));
        let idx = id.0;
        let meta = &mut pool.meta[idx as usize];
        meta.read = 0;
        meta.write = len as u16;
        meta.next = NONE;
        if self.tail == NONE {
            self.head = idx;
            self.tail = idx;
        } else {
            pool.meta[self.tail as usize].next = idx;
            self.tail = idx;
        }
        self.len += len;
    }

    /// Appends as many bytes of `data` as fit into existing tail space plus
    /// newly borrowed blocks. Returns how many bytes were copied.
    pub(crate) fn push_from(&mut self, mut data: &[u8], pool: &mut BlockPool) -> usize {
        let mut pushed = 0;
        if !data.is_empty()
            && let Some(spare) = self.tail_spare(pool)
        {
            let n = data.len().min(spare.len());
            spare[..n].copy_from_slice(&data[..n]);
            self.commit_tail(n, pool);
            data = &data[n..];
            pushed += n;
        }
        while !data.is_empty() {
            let Some(block) = pool.acquire() else {
                break;
            };
            let n = data.len().min(BLOCK_SIZE);
            pool.block_mut(block)[..n].copy_from_slice(&data[..n]);
            self.push_block(block, n, pool);
            data = &data[n..];
            pushed += n;
        }
        pushed
    }

    /// Contiguous unread bytes at the front of the chain. Empty iff the chain
    /// is empty.
    pub(crate) fn front<'a>(&self, pool: &'a BlockPool) -> &'a [u8] {
        if self.head == NONE {
            return &[];
        }
        let idx = self.head as usize;
        let meta = pool.meta[idx];
        let start = idx * BLOCK_SIZE;
        &pool.storage[start + meta.read as usize..start + meta.write as usize]
    }

    /// Fills `iov` with slices for the leading unread blocks of the chain in
    /// FIFO order and returns how many entries were written.
    pub(crate) fn gather<'a>(&self, pool: &'a BlockPool, iov: &mut [io::IoSlice<'a>]) -> usize {
        let mut count = 0;
        let mut cur = self.head;
        while cur != NONE && count < iov.len() {
            let idx = cur as usize;
            let meta = pool.meta[idx];
            let start = idx * BLOCK_SIZE;
            iov[count] = io::IoSlice::new(
                &pool.storage[start + meta.read as usize..start + meta.write as usize],
            );
            count += 1;
            cur = meta.next;
        }
        count
    }

    /// Consumes `n` bytes from the front, returning every emptied block to
    /// `pool` immediately.
    pub(crate) fn consume(&mut self, mut n: usize, pool: &mut BlockPool) {
        n = n.min(self.len);
        self.len -= n;
        while n > 0 {
            let idx = self.head;
            let meta = &mut pool.meta[idx as usize];
            let avail = (meta.write - meta.read) as usize;
            if n < avail {
                meta.read += n as u16;
                break;
            }
            n -= avail;
            let next = meta.next;
            self.head = next;
            if next == NONE {
                self.tail = NONE;
            }
            pool.release(BlockId(idx));
        }
    }

    /// Copies bytes from the front of the chain into `dst`, releasing every
    /// emptied block to `pool`. Returns how many bytes were copied.
    pub(crate) fn pop_into(&mut self, mut dst: &mut [u8], pool: &mut BlockPool) -> usize {
        let mut moved = 0;
        while !dst.is_empty() && self.head != NONE {
            let front = self.front(pool);
            let n = front.len().min(dst.len());
            dst[..n].copy_from_slice(&front[..n]);
            self.consume(n, pool);
            dst = &mut dst[n..];
            moved += n;
        }
        moved
    }

    /// Drops all queued bytes and returns every held block to `pool`.
    pub(crate) fn clear(&mut self, pool: &mut BlockPool) {
        let mut cur = self.head;
        self.head = NONE;
        self.tail = NONE;
        self.len = 0;
        while cur != NONE {
            let next = pool.meta[cur as usize].next;
            pool.release(BlockId(cur));
            cur = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_base::Rng;

    #[test]
    fn disabled_and_undersized_pools_allocate_nothing() {
        for pool in [
            BlockPool::disabled(),
            BlockPool::default(),
            BlockPool::new(0),
            BlockPool::new(BLOCK_SIZE - 1),
            BlockPool::with_blocks(0),
        ] {
            assert!(!pool.is_enabled());
            assert_eq!(pool.capacity(), 0);
            assert_eq!(pool.capacity_bytes(), 0);
            assert_eq!(pool.in_use(), 0);
            assert_eq!(pool.free(), 0);
            assert!(!pool.has_free());
            assert_eq!(pool.storage_region(), None);
        }
        let mut pool = BlockPool::disabled();
        assert_eq!(pool.acquire(), None);
    }

    #[test]
    fn pool_rounds_down_to_whole_blocks_and_bounds_checkouts() {
        let mut pool = BlockPool::new(3 * BLOCK_SIZE + BLOCK_SIZE - 1);
        assert!(pool.is_enabled());
        assert_eq!(pool.capacity(), 3);
        assert_eq!(pool.capacity_bytes(), 3 * BLOCK_SIZE);
        assert_eq!(pool.in_use(), 0);
        assert_eq!(pool.free(), 3);
        assert!(pool.storage_region().is_some());

        let a = pool.acquire().unwrap();
        let b = pool.acquire().unwrap();
        let c = pool.acquire().unwrap();
        assert_eq!(a, BlockId(0));
        assert_eq!(b, BlockId(1));
        assert_eq!(c, BlockId(2));
        assert_eq!(pool.acquire(), None);
        assert!(!pool.has_free());
        assert_eq!(pool.in_use(), 3);
        assert_eq!(pool.in_use_bytes(), 3 * BLOCK_SIZE);
        assert_eq!(pool.peak(), 3);

        // Returning blocks reuses them in LIFO order for cache warmth.
        pool.release(a);
        pool.release(c);
        assert_eq!(pool.free(), 2);
        assert_eq!(pool.acquire(), Some(c));
        assert_eq!(pool.acquire(), Some(a));
        assert_eq!(pool.acquire(), None);

        pool.release(a);
        pool.release(b);
        pool.release(c);
        assert_eq!(pool.in_use(), 0);
        assert_eq!(pool.free(), 3);
        assert_eq!(pool.peak(), 3);
    }

    #[test]
    fn chain_reuses_blocks_and_returns_every_block_when_drained() {
        let mut pool = BlockPool::with_blocks(2);
        let mut chain = BlockChain::new();
        assert!(chain.is_empty());
        assert_eq!(chain.front(&pool), &[]);
        assert_eq!(chain.tail_room(&pool), 0);

        let payload: Vec<u8> = (0..(3 * BLOCK_SIZE)).map(|i| (i % 251) as u8).collect();
        // Pool holds 2 blocks, so a 3-block write stops strictly at 2 * BLOCK_SIZE.
        let pushed = chain.push_from(&payload, &mut pool);
        assert_eq!(pushed, 2 * BLOCK_SIZE);
        assert_eq!(pool.in_use(), 2);
        assert!(!pool.has_free());

        // Consuming one full block frees it immediately while the second remains.
        let mut first = vec![0u8; BLOCK_SIZE];
        assert_eq!(chain.pop_into(&mut first, &mut pool), BLOCK_SIZE);
        assert_eq!(first, &payload[..BLOCK_SIZE]);
        assert_eq!(pool.in_use(), 1);
        assert_eq!(pool.free(), 1);

        // The remaining third block now fits.
        assert_eq!(chain.push_from(&payload[pushed..], &mut pool), BLOCK_SIZE);
        assert_eq!(pool.in_use(), 2);

        let mut rest = vec![0u8; 2 * BLOCK_SIZE];
        assert_eq!(chain.pop_into(&mut rest, &mut pool), 2 * BLOCK_SIZE);
        assert_eq!(rest, &payload[BLOCK_SIZE..]);
        assert!(chain.is_empty());
        assert_eq!(pool.in_use(), 0);
        assert_eq!(pool.peak(), 2);
    }

    #[test]
    fn direct_tail_and_block_reads_preserve_order_and_clear_releases_all() {
        let mut pool = BlockPool::with_blocks(2);
        let mut chain = BlockChain::new();
        let b = pool.acquire().unwrap();
        pool.block_mut(b)[..5].copy_from_slice(b"hello");
        chain.push_block(b, 5, &mut pool);
        assert_eq!(chain.tail_room(&pool), BLOCK_SIZE - 5);

        let spare = chain.tail_spare(&mut pool).unwrap();
        spare[..6].copy_from_slice(b" world");
        chain.commit_tail(6, &mut pool);
        assert_eq!(chain.len(), 11);
        assert_eq!(chain.front(&pool), b"hello world");
        assert_eq!(pool.in_use(), 1);

        let extra = vec![0x5a; BLOCK_SIZE];
        assert_eq!(chain.push_from(&extra, &mut pool), BLOCK_SIZE);
        assert_eq!(pool.in_use(), 2);
        chain.clear(&mut pool);
        assert!(chain.is_empty());
        assert_eq!(pool.in_use(), 0);
    }

    #[test]
    fn random_chain_operations_match_vec_model_under_tiny_pools() {
        for blocks in [1, 2, 3, 8] {
            let mut rng = Rng::new(0x14b0 + blocks as u64);
            let mut pool = BlockPool::with_blocks(blocks);
            let mut chain = BlockChain::new();
            let mut model = Vec::new();
            for _ in 0..1_000 {
                assert!(pool.in_use() <= blocks);
                assert_eq!(chain.is_empty(), pool.in_use() == 0);
                match rng.below(3) {
                    0 => {
                        let len = rng.below((BLOCK_SIZE * 2) as u64) as usize;
                        let mut data = vec![0u8; len];
                        rng.fill(&mut data);
                        let n = chain.push_from(&data, &mut pool);
                        model.extend_from_slice(&data[..n]);
                        if n < len {
                            assert!(!pool.has_free());
                            assert_eq!(chain.tail_room(&pool), 0);
                        }
                    }
                    1 => {
                        let len = rng.below((BLOCK_SIZE * 2) as u64) as usize;
                        let mut out = vec![0u8; len];
                        let n = chain.pop_into(&mut out, &mut pool);
                        assert_eq!(&out[..n], &model[..n]);
                        model.drain(..n);
                    }
                    _ => {
                        let front = chain.front(&pool);
                        if front.is_empty() {
                            assert!(model.is_empty());
                        } else {
                            let take = (rng.below(front.len() as u64) as usize) + 1;
                            assert_eq!(&front[..take], &model[..take]);
                            chain.consume(take, &mut pool);
                            model.drain(..take);
                        }
                    }
                }
                assert_eq!(chain.len(), model.len());
            }
            chain.clear(&mut pool);
            assert_eq!(pool.in_use(), 0);
            assert!(pool.peak() <= blocks);
        }
    }

    #[test]
    fn block_chain_is_compact() {
        assert_eq!(std::mem::size_of::<BlockChain>(), 16);
        assert_eq!(std::mem::size_of::<BlockId>(), 4);
        assert_eq!(std::mem::size_of::<Meta>(), 8);
    }
}
