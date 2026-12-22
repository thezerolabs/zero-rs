//! The block cache: its two halves, their clocks, and its size.
//!
//! A file here has data blocks, filter parts over its keys and index blocks, at their places, as
//! a run file has them. A lookup goes through the cache as a store's does: the key's filter part,
//! then, when the part says the key may be there, the index block and the data block. Each block
//! not held is read from the file and entered, as a store reads one on a miss; the cache counts
//! the parts and index blocks it did not hold, which are the lookups' reads of them.

use std::sync::Arc;
use std::thread;

use zero_rs_state::block::{self, BlockKind};
use zero_rs_state::cache::{self, BlockCache, Class, NotPinned};
use zero_rs_state::filter::{self, FilterPart};
use zero_rs_state::footer::{Counts, Footer};
use zero_rs_state::format::{FileId, Parity};
use zero_rs_state::index::{DirEntry, PartEntry};

const BS: usize = 4096;
const BLOCK: u64 = BS as u64;
const SHARDS: usize = 16;
/// Keys a file holds: the even numbers below `2 * KEYS`; the odd ones are absent.
const KEYS: u64 = 8_000;
const DATA: u32 = 16;
const PARTS: u32 = 8;
const INDEX: u32 = 2;
/// The blocks of a file the pinned half holds.
const PINNED: u64 = (PARTS + INDEX) as u64;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next()) * u128::from(n)) >> 64) as u64
    }
}

fn id(f: u32) -> FileId {
    FileId::new(u64::from(f) + 1, 1, 0).unwrap()
}

fn key(f: u32, i: u64) -> [u8; 12] {
    let mut k = [0u8; 12];
    k[..4].copy_from_slice(&f.to_be_bytes());
    k[4..].copy_from_slice(&i.to_be_bytes());
    k
}

/// A file's blocks, as its writer built them.
struct File {
    f: u32,
    id: FileId,
    parts: Vec<Arc<[u8]>>,
    index: Vec<Arc<[u8]>>,
}

impl File {
    fn build(f: u32) -> File {
        File::build_as(f, id(f))
    }

    /// File `f`'s keys under the id `id`, as another store's file of the same id holds its own.
    fn build_as(f: u32, id: FileId) -> File {
        let per = 2 * KEYS / u64::from(PARTS);
        let parts = (0..PARTS)
            .map(|p| {
                let hashes: Vec<u64> = (u64::from(p) * per..(u64::from(p) + 1) * per)
                    .filter(|i| i.is_multiple_of(2))
                    .map(|i| filter::key_hash(&key(f, i)))
                    .collect();
                let mut b = vec![0u8; BS];
                filter::write_part(&mut b, id, DATA + p, 0, 10, &hashes).unwrap();
                Arc::from(b)
            })
            .collect();
        let index = (0..INDEX)
            .map(|j| {
                let mut b = vec![0u8; BS];
                block::seal(&mut b, id, DATA + PARTS + j, BlockKind::Index, 0);
                Arc::from(b)
            })
            .collect();
        File {
            f,
            id,
            parts,
            index,
        }
    }

    /// Its filter parts and index blocks, at their places.
    fn pinned(&self) -> Vec<(u32, Arc<[u8]>)> {
        let parts = self
            .parts
            .iter()
            .enumerate()
            .map(|(p, b)| (DATA + p as u32, b.clone()));
        let index = self
            .index
            .iter()
            .enumerate()
            .map(|(j, b)| (DATA + PARTS + j as u32, b.clone()));
        parts.chain(index).collect()
    }

    fn slots(&self) -> std::ops::Range<u32> {
        DATA..DATA + PARTS + INDEX
    }

    fn install(&self, cache: &BlockCache) {
        assert_eq!(cache.install(self.id, self.pinned()), PINNED as usize);
    }

    fn holds_all(&self, cache: &BlockCache) -> bool {
        self.slots().all(|s| cache.holds(self.id, s))
    }

    fn holds_none(&self, cache: &BlockCache) -> bool {
        self.slots().all(|s| !cache.holds(self.id, s))
    }

    /// The block at `slot`, from the cache or read from the file and entered.
    fn block(&self, cache: &BlockCache, class: Class, slot: u32) -> Arc<[u8]> {
        if let Some(b) = cache.get(class, self.id, slot) {
            return b;
        }
        let b: Arc<[u8]> = if slot < DATA {
            Arc::from(vec![slot as u8; BS])
        } else if slot < DATA + PARTS {
            self.parts[(slot - DATA) as usize].clone()
        } else {
            self.index[(slot - DATA - PARTS) as usize].clone()
        };
        cache.insert(class, self.id, slot, b.clone());
        b
    }

    /// Looks up key `i`: its filter part, then its index block and data block if the part says
    /// it may be here. Returns whether the part said so.
    fn lookup(&self, cache: &BlockCache, i: u64) -> bool {
        let per = 2 * KEYS / u64::from(PARTS);
        let part = self.block(cache, Class::Part, DATA + (i / per) as u32);
        let hash = filter::key_hash(&key(self.f, i));
        if !FilterPart::body(&part).unwrap().may_contain(hash) {
            return false;
        }
        let index = DATA + PARTS + (i * u64::from(INDEX) / (2 * KEYS)) as u32;
        self.block(cache, Class::Part, index);
        self.block(
            cache,
            Class::Data,
            (i * u64::from(DATA) / (2 * KEYS)) as u32,
        );
        true
    }
}

fn part_reads(cache: &BlockCache) -> u64 {
    cache.stats().part_reads
}

#[test]
fn a_new_files_parts_are_in_memory_before_its_first_lookup() {
    // At the default size, where every part fits, and with the pinned half full at five files'
    // parts, where each install must evict.
    for limit in [cache::DEFAULT_LEAST, 2 * 5 * PINNED * BLOCK] {
        let cache = BlockCache::new(limit, SHARDS);
        let mut rng = Rng(limit);
        let mut positives = 0;
        for f in 0..30 {
            let file = File::build(f);
            file.install(&cache);
            assert!(
                file.holds_all(&cache),
                "file {f} is in memory at its install"
            );
            let before = part_reads(&cache);
            for n in 0..400 {
                let i = 2 * rng.below(KEYS) + (n % 2);
                let said = file.lookup(&cache, i);
                assert!(said || i % 2 == 1, "a present key is never refused");
                positives += u64::from(said && i % 2 == 1);
            }
            assert_eq!(
                part_reads(&cache),
                before,
                "file {f}'s first lookups read no filter part and no index block"
            );
        }
        assert!(
            positives < 30 * 200 / 20,
            "{positives} absent keys passed the filters"
        );
        let stats = cache.stats();
        assert_eq!(stats.part_reads, 0);
        assert!(stats.part_bytes <= limit / 2);
    }
}

#[test]
fn data_blocks_never_displace_filter_parts() {
    // The pinned half at fifty blocks, holding forty, then fifty: a scan of ten times the cache
    // leaves every part in place.
    for held in [4u32, 5] {
        let limit = 2 * 50 * BLOCK;
        let cache = BlockCache::new(limit, SHARDS);
        let files: Vec<File> = (0..held).map(File::build).collect();
        for file in &files {
            file.install(&cache);
        }
        let scanned = File::build(99);
        for round in 0..10u32 {
            for slot in 0..(limit / BLOCK) as u32 {
                let slot = slot + round * 1000;
                if cache.get(Class::Data, scanned.id, slot).is_none() {
                    cache.insert(Class::Data, scanned.id, slot, Arc::from(vec![0u8; BS]));
                }
            }
        }
        for file in &files {
            assert!(file.holds_all(&cache), "file {} keeps its parts", file.f);
        }
        let stats = cache.stats();
        assert_eq!(stats.parts_evicted, 0);
        assert_eq!(stats.part_bytes, u64::from(held) * PINNED * BLOCK);
        assert_eq!(stats.data_bytes, limit / 2);
        assert_eq!(
            stats.borrowed_bytes,
            limit / 2 - stats.part_bytes,
            "data blocks fill the room the parts leave, and no more"
        );
        assert!(stats.data_evicted > 0);
        // The files' lookups still read no part.
        let mut rng = Rng(7);
        for file in &files {
            for _ in 0..200 {
                file.lookup(&cache, rng.below(2 * KEYS));
            }
        }
        assert_eq!(part_reads(&cache), 0);
    }
}

#[test]
fn the_pinned_half_keeps_what_is_asked() {
    // Thirty files, the pinned half at a third of their parts. Keys are asked from the newest
    // ten only, present and absent alike.
    let files: Vec<File> = (0..30).map(File::build).collect();
    let limit = 2 * 10 * PINNED * BLOCK;
    let cache = BlockCache::new(limit, SHARDS);
    let mut rng = Rng(11);
    for file in &files {
        file.install(&cache);
        // The window moves as files arrive: each lookup asks the newest ten installed.
        let installed = file.f as usize + 1;
        for _ in 0..50 {
            let i = rng.below(2 * KEYS);
            for asked in &files[installed.saturating_sub(10)..installed] {
                asked.lookup(&cache, i);
            }
        }
    }
    let newest = &files[20..];
    let lookups = |rng: &mut Rng, n: usize| {
        for _ in 0..n {
            let i = rng.below(2 * KEYS);
            for file in newest {
                file.lookup(&cache, i);
            }
        }
    };
    lookups(&mut rng, 2_000);
    let before = cache.stats();
    lookups(&mut rng, 5_000);
    let after = cache.stats();
    assert_eq!(
        after.part_reads, before.part_reads,
        "keys from the newest third read nothing after warm-up"
    );
    assert_eq!(after.parts_evicted, before.parts_evicted);
    for file in newest {
        assert!(file.holds_all(&cache), "file {} is held", file.f);
    }
    for file in &files[..20] {
        assert!(
            file.holds_none(&cache),
            "file {} is never asked and is evicted",
            file.f
        );
    }
    assert_eq!(after.part_bytes, limit / 2);
}

#[test]
fn data_blocks_borrow_the_pinned_halfs_free_room_and_leave_first() {
    // A cache set above what its parts need: the pinned half at a hundred blocks holds forty.
    let limit = 2 * 100 * BLOCK;
    let cache = BlockCache::new(limit, SHARDS);
    let files: Vec<File> = (0..11).map(File::build).collect();
    for file in &files[..4] {
        file.install(&cache);
    }
    let scanned = File::build(99);
    for slot in 0..160 {
        assert!(cache.insert(Class::Data, scanned.id, slot, Arc::from(vec![1u8; BS])));
    }
    let stats = cache.stats();
    assert_eq!(stats.data_bytes, 100 * BLOCK);
    assert_eq!(
        stats.borrowed_bytes,
        60 * BLOCK,
        "sixty data blocks borrow the free room"
    );
    assert_eq!(stats.part_bytes, 40 * BLOCK);
    assert_eq!(
        stats.data_evicted, 0,
        "nothing is evicted while room is borrowed"
    );
    for slot in 0..160 {
        assert!(cache.get(Class::Data, scanned.id, slot).is_some());
    }

    // Three files' parts enter: thirty borrowed blocks leave, and no part.
    for file in &files[4..7] {
        file.install(&cache);
    }
    let stats = cache.stats();
    assert_eq!(stats.part_bytes, 70 * BLOCK);
    assert_eq!(stats.borrowed_bytes, 30 * BLOCK);
    assert_eq!(stats.parts_evicted, 0);
    assert_eq!(stats.data_evicted, 30);
    assert_eq!(stats.data_bytes, 100 * BLOCK, "the data half's blocks stay");

    // Four more: the thirty borrowed left go first, then ten parts by the clock.
    for file in &files[7..11] {
        file.install(&cache);
    }
    let stats = cache.stats();
    assert_eq!(stats.borrowed_bytes, 0);
    assert_eq!(stats.part_bytes, 100 * BLOCK);
    assert_eq!(stats.data_evicted, 60);
    assert_eq!(stats.parts_evicted, 10);
    for file in &files[7..11] {
        assert!(file.holds_all(&cache), "the newest file {} is held", file.f);
    }

    // A full pinned half lends nothing: new data blocks take the data half's clock.
    for slot in 1_000..1_100 {
        cache.insert(Class::Data, scanned.id, slot, Arc::from(vec![2u8; BS]));
    }
    let stats = cache.stats();
    assert_eq!(stats.borrowed_bytes, 0);
    assert_eq!(stats.part_bytes, 100 * BLOCK);
    assert_eq!(stats.parts_evicted, 10);
}

/// A footer that declares `parts` filter parts and `index` index blocks of 16 KiB.
fn footer(n: u32, parts: usize, index: usize) -> Footer {
    let part = PartEntry {
        table: 0,
        bits: 10,
        keys: 1,
        first_block: 0,
        last_block: 0,
        slot: 0,
        crc: 0,
        first_key: vec![0, 0],
        last_key: vec![0, 0],
    };
    let dir = DirEntry {
        slot: 0,
        crc: 0,
        entries: 1,
        last_key: vec![0, 0],
    };
    Footer {
        id: id(n),
        level: 1,
        last: true,
        block_size: 16 * 1024,
        parity: Parity::OneInSixteen,
        first_position: 1,
        last_position: 1,
        counts: Counts::default(),
        data_blocks: 1,
        range_crcs: Vec::new(),
        first_key: vec![0, 0],
        last_key: vec![0, 0],
        inputs: Vec::new(),
        tables: Vec::new(),
        parts: vec![part; parts],
        index: vec![dir; index],
    }
}

#[test]
fn the_cache_follows_the_footers() {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    let cache = BlockCache::new(cache::DEFAULT_LEAST, SHARDS);
    let account = 1536 * MIB;
    let mut live: Vec<Footer> = Vec::new();

    // At start, few files: the least size, every part held.
    for n in 0..3 {
        live.push(footer(n, 4096, 2048)); // 96 MiB each
    }
    let declared = cache::declared_by(&live);
    assert_eq!(declared, 3 * 96 * MIB);
    assert_eq!(cache.follow(declared, None, account), GIB);
    assert_eq!(cache.filters_not_pinned(), None);

    // Installs add files: the default follows to twice their bytes.
    for n in 3..7 {
        live.push(footer(n, 4096, 2048));
        let declared = cache::declared_by(&live);
        let limit = cache.follow(declared, None, account);
        assert_eq!(limit, cache::default_limit(declared).min(account));
        assert_eq!(cache.limit(), limit);
    }
    assert_eq!(
        cache.limit(),
        1344 * MIB,
        "7 files of 96 MiB: twice 672 MiB"
    );
    assert_eq!(cache.filters_not_pinned(), None);

    // One more and the account is short: the cache stops at it, and health says so.
    live.push(footer(7, 8192, 4096)); // 192 MiB
    let declared = cache::declared_by(&live);
    assert_eq!(declared, 864 * MIB);
    assert_eq!(
        cache.follow(declared, None, account),
        account,
        "never past the account"
    );
    let small = File::build(1);
    small.install(&cache);
    assert!(cache.get(Class::Part, id(500), 3).is_none());
    assert_eq!(
        cache.filters_not_pinned(),
        Some(NotPinned {
            pinned: PINNED * BLOCK,
            not_pinned: declared - PINNED * BLOCK,
            part_reads: 1,
        })
    );

    // A merge removes files: the size comes down, and the parts fit again.
    live.drain(..2);
    let declared = cache::declared_by(&live);
    assert_eq!(declared, 672 * MIB);
    assert_eq!(cache.follow(declared, None, account), 2 * declared);
    assert_eq!(cache.filters_not_pinned(), None);

    // A size set by the operator is kept, above the default or below it, within the account.
    assert_eq!(
        cache.follow(declared, Some(1440 * MIB), account),
        1440 * MIB
    );
    assert_eq!(cache.filters_not_pinned(), None);
    assert_eq!(cache.follow(declared, Some(4 * GIB), account), account);
    assert_eq!(cache.follow(declared, Some(256 * MIB), account), 256 * MIB);
    assert!(cache.filters_not_pinned().is_some());
}

#[test]
fn a_smaller_size_evicts_down_to_it_at_once() {
    let cache = BlockCache::new(2 * 40 * PINNED * BLOCK, SHARDS);
    let files: Vec<File> = (0..20).map(File::build).collect();
    for file in &files {
        file.install(&cache);
    }
    let scanned = File::build(99);
    for slot in 0..2_000 {
        cache.insert(Class::Data, scanned.id, slot, Arc::from(vec![0u8; BS]));
    }
    let stats = cache.stats();
    assert_eq!(stats.part_bytes, 20 * PINNED * BLOCK);
    assert_eq!(stats.borrowed_bytes, 20 * PINNED * BLOCK);
    cache.resize(2 * 10 * PINNED * BLOCK);
    let stats = cache.stats();
    assert_eq!(stats.borrowed_bytes, 0, "borrowed blocks go first");
    assert_eq!(stats.part_bytes, 10 * PINNED * BLOCK);
    assert_eq!(stats.data_bytes, 10 * PINNED * BLOCK);
    let held = files.iter().filter(|f| f.holds_all(&cache)).count();
    assert!(held >= 5, "{held} files whole");
}

#[test]
fn a_file_no_list_names_leaves_the_cache() {
    let cache = BlockCache::new(cache::DEFAULT_LEAST, SHARDS);
    let file = File::build(3);
    file.install(&cache);
    cache.insert(Class::Data, file.id, 0, Arc::from(vec![0u8; BS]));
    assert_eq!(cache.stats().part_bytes, PINNED * BLOCK);
    cache.remove(file.id, 0..DATA + PARTS + INDEX);
    assert!(file.holds_none(&cache));
    assert!(!cache.holds(file.id, 0));
    let stats = cache.stats();
    assert_eq!(
        (stats.part_bytes, stats.data_bytes, stats.borrowed_bytes),
        (0, 0, 0)
    );
    // Asking again reads it, and it enters again.
    assert!(file.lookup(&cache, 0));
    assert_eq!(cache.stats().part_reads, 2);
}

#[test]
fn two_stores_with_equal_file_ids_do_not_see_each_others_blocks() {
    // Two stores on one cache, each with a file of the same id and keys of its own, as two
    // partitions that flush at the same boundary have.
    let first = BlockCache::new(cache::DEFAULT_LEAST, SHARDS);
    let second = first.for_store();
    let mine = File::build(1);
    let theirs = File::build_as(2, mine.id);
    assert_eq!(mine.id, theirs.id);
    mine.install(&first);
    theirs.install(&second);
    // Each store's parts and index blocks are held, the two files' side by side.
    assert_eq!(first.stats().part_bytes, 2 * PINNED * BLOCK);
    for (slot, bytes) in mine.pinned() {
        assert_eq!(first.get(Class::Part, mine.id, slot).unwrap(), bytes);
    }
    for (slot, bytes) in theirs.pinned() {
        assert_eq!(second.get(Class::Part, theirs.id, slot).unwrap(), bytes);
    }
    // A data block one store enters is not the other's.
    assert!(first.insert(Class::Data, mine.id, 0, Arc::from(vec![1u8; BS])));
    assert!(second.get(Class::Data, theirs.id, 0).is_none());
    assert!(second.insert(Class::Data, theirs.id, 0, Arc::from(vec![2u8; BS])));
    assert_eq!(first.get(Class::Data, mine.id, 0).unwrap()[0], 1);
    assert_eq!(second.get(Class::Data, theirs.id, 0).unwrap()[0], 2);
    // Every key of each file is found through its own store's parts, without a read.
    let reads = part_reads(&first);
    for i in (0..2 * KEYS).step_by(2) {
        assert!(mine.lookup(&first, i), "key {i} of the first store");
        assert!(theirs.lookup(&second, i), "key {i} of the second store");
    }
    assert_eq!(part_reads(&first), reads);
    // A third store finds none of them, and removing one store's blocks leaves the other's.
    let third = second.for_store();
    assert!(mine.holds_none(&third) && !third.holds(mine.id, 0));
    second.remove(theirs.id, 0..DATA + PARTS + INDEX);
    assert!(theirs.holds_none(&second) && !second.holds(theirs.id, 0));
    assert!(mine.holds_all(&first) && first.holds(mine.id, 0));
}

#[test]
fn a_block_larger_than_its_half_is_refused() {
    let cache = BlockCache::new(2 * BLOCK, 1);
    assert!(!cache.insert(Class::Part, id(1), 0, Arc::from(vec![0u8; 2 * BS])));
    assert!(!cache.insert(Class::Data, id(1), 1, Arc::from(vec![0u8; 2 * BS])));
    assert!(cache.insert(Class::Part, id(1), 2, Arc::from(vec![0u8; BS])));
    assert!(cache.insert(Class::Data, id(1), 3, Arc::from(vec![0u8; BS])));
    let stats = cache.stats();
    assert_eq!(stats.refused, 2);
    assert_eq!((stats.part_bytes, stats.data_bytes), (BLOCK, BLOCK));
}

#[test]
fn the_halves_keep_their_limits_under_threads() {
    let limit = 2 * 64 * PINNED * BLOCK;
    let cache = Arc::new(BlockCache::new(limit, SHARDS));
    let files: Arc<Vec<File>> = Arc::new((0..96).map(File::build).collect());
    let threads: Vec<_> = (0..8u64)
        .map(|t| {
            let cache = cache.clone();
            let files = files.clone();
            thread::spawn(move || {
                let mut rng = Rng(t);
                for step in 0..4_000u32 {
                    let file = &files[rng.below(files.len() as u64) as usize];
                    match step % 50 {
                        0 => {
                            cache.install(file.id, file.pinned());
                        }
                        1 => cache.remove(file.id, 0..DATA + PARTS + INDEX),
                        _ => {
                            file.lookup(&cache, rng.below(2 * KEYS));
                        }
                    }
                    let s = cache.stats();
                    assert!(s.part_bytes + s.borrowed_bytes <= limit / 2);
                    assert!(s.data_bytes <= limit / 2);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    // At rest, the counts are the blocks held.
    let held: u64 = files
        .iter()
        .map(|f| {
            (0..DATA + PARTS + INDEX)
                .filter(|&s| cache.holds(f.id, s))
                .count() as u64
        })
        .sum();
    let s = cache.stats();
    assert_eq!(held * BLOCK, s.part_bytes + s.data_bytes + s.borrowed_bytes);
    assert!(s.part_hits > 0 && s.data_hits > 0);
}

#[test]
fn forget_files_reclaims_all_homes_and_locks_each_shard_once() {
    let cache = BlockCache::new(2 * 80 * BLOCK, SHARDS);
    let other = cache.for_store();
    let f1 = File::build(1);
    let f2 = File::build(2);
    let f_keep = File::build(3);
    f1.install(&cache);
    f2.install(&cache);
    f_keep.install(&other);

    // Fill data half and borrow into pinned half across f1, f2, and f_keep
    // using slots disjoint from the pinned parts/index range.
    for slot in 100..140u32 {
        assert!(cache.insert(Class::Data, f1.id, slot, Arc::from(vec![1u8; BS])));
        assert!(cache.insert(Class::Data, f2.id, slot, Arc::from(vec![2u8; BS])));
        assert!(other.insert(Class::Data, f_keep.id, slot, Arc::from(vec![3u8; BS])));
    }
    let before_stats = cache.stats();
    assert!(before_stats.part_bytes > 0);
    assert!(before_stats.data_bytes > 0);
    assert!(before_stats.borrowed_bytes > 0);

    let locks_before = cache::store_lock_acquisitions();
    cache.forget_files(&[f1.id, f2.id]);
    let locks_after = cache::store_lock_acquisitions();
    assert_eq!(
        locks_after - locks_before,
        SHARDS as u64,
        "forget_files must acquire each shard lock exactly once across the batch"
    );

    assert!(f1.holds_none(&cache));
    assert!(f2.holds_none(&cache));
    for slot in 100..140u32 {
        assert!(!cache.holds(f1.id, slot));
        assert!(!cache.holds(f2.id, slot));
        assert!(other.holds(f_keep.id, slot));
    }
    assert!(f_keep.holds_all(&other));

    let after_stats = cache.stats();
    assert_eq!(after_stats.part_bytes, PINNED * BLOCK);
    assert_eq!(
        after_stats.data_bytes + after_stats.borrowed_bytes,
        40 * BLOCK
    );

    // Single-file helper removes all remaining blocks for `f_keep` on `other`.
    other.forget_file(f_keep.id);
    let final_stats = cache.stats();
    assert_eq!(
        (
            final_stats.part_bytes,
            final_stats.data_bytes,
            final_stats.borrowed_bytes
        ),
        (0, 0, 0)
    );
}
