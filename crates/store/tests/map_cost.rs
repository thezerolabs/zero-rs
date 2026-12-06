//! What a put costs in the map both view stores keep, a
//! `BTreeMap<Vec<u8>, Vec<u8>>`, and in other layouts of the same entries,
//! so that the way the views hold their entries is chosen by figures.
//!
//! Each test fills one map with the entries of the benchmark's view load: a
//! key of 32 bytes and a value of 200, the keys at random or in order. It
//! puts them in batches of 1,024, as a follower commits them, each batch
//! made before its clock starts and dropped after it stops. Before each size
//! it reports, the last batches are put in windows of a twentieth of the size
//! each, one window for each way of putting that the test compares, and each
//! window is timed and its allocations counted on its own. A put of the
//! plain map is timed three ways: with key and value copied out of the batch,
//! as the views put them today; moved out of it; and copied from a batch
//! sorted by key, whose sorting is timed apart. Its lookups of keys it holds
//! are timed too.
//!
//! The tests assert nothing about time. They print one line of figures for
//! each window (run with `--nocapture`). With `ZR_TIMING` set they report at
//! a million and at ten million entries; `ZR_MAP_COST_ENTRIES` sets another
//! largest size, reported with a tenth of it; otherwise they use a few
//! thousand entries and check that each layout holds what a plain map holds.
//! `ZR_MAP_COST_ROUND` turns the order of the windows, so that rounds of a
//! measurement can take each window in each place.
//!
//! The allocator counts the measuring thread's own allocations alone, but its
//! counter is one for the whole process, and a test running beside a
//! measurement would slow it, so every test here takes one lock first.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::hint::black_box;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zr_base::alloc::Counting;
use zr_base::rng::Rng;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The bytes of a key and of a value in the view load of the benchmark.
const KEY: usize = 32;
const VALUE: usize = 200;
/// The most puts a follower commits at once.
const BATCH: usize = 1024;
/// The bytes of a key kept in a tree's node by the layouts that keep one.
const HEAD: usize = 16;

/// The order of the keys of a load.
#[derive(Clone, Copy, Debug)]
enum Order {
    Random,
    InOrder,
}

/// The splitmix64 mix: a one-to-one map of 64 bits that spreads them well.
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The key of index `index`, as the benchmark's view load makes it: at
/// random, each eight bytes from a mix of the index; in order, the index
/// big-endian, then zeros.
fn key(order: Order, index: u64) -> [u8; KEY] {
    let mut key = [0; KEY];
    match order {
        Order::Random => {
            let mut x = index;
            for bytes in key.as_chunks_mut::<8>().0 {
                x = mix(x);
                *bytes = x.to_be_bytes();
            }
        }
        Order::InOrder => key[..8].copy_from_slice(&index.to_be_bytes()),
    }
    key
}

fn value(index: u64) -> Vec<u8> {
    vec![index as u8; VALUE]
}

/// The first bytes of `key`, then zeros.
fn head(key: &[u8]) -> [u8; HEAD] {
    let mut head = [0; HEAD];
    let n = key.len().min(HEAD);
    head[..n].copy_from_slice(&key[..n]);
    head
}

/// A map of the entries of a view, in one layout.
trait Layout: Default {
    /// Puts a copy of `key` and `value`, as a view's commit puts an entry of
    /// the batch it is given.
    fn put(&mut self, key: &[u8], value: &[u8]);
    /// Puts `key` and `value` themselves. Only the plain map takes them
    /// without a copy.
    fn put_owned(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.put(&key, &value);
    }
    /// The length of the value of `key`, if the layout can look a key up
    /// without making a key of its own for it.
    fn get(&self, key: &[u8]) -> Option<usize>;
    /// Every entry, in the layout's order.
    fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>)>;
}

/// The map the views keep today.
#[derive(Default)]
struct Plain(BTreeMap<Vec<u8>, Vec<u8>>);

impl Layout for Plain {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.0.insert(key.to_vec(), value.to_vec());
    }

    fn put_owned(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.0.insert(key, value);
    }

    fn get(&self, key: &[u8]) -> Option<usize> {
        self.0.get(key).map(Vec::len)
    }

    fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect()
    }
}

/// A key with its first [`HEAD`] bytes kept in the tree's node beside the
/// pointer to the whole key, so that comparing two keys reads other memory
/// only when their heads are equal. Ordering by the head and then by the
/// whole key is ordering by the bytes: two heads that differ differ where
/// the keys first differ, or where the shorter key ends and the longer one
/// has a byte above zero.
#[derive(PartialEq, Eq)]
struct HeadKey {
    head: [u8; HEAD],
    key: Box<[u8]>,
}

impl HeadKey {
    fn new(key: &[u8]) -> HeadKey {
        HeadKey {
            head: head(key),
            key: key.into(),
        }
    }
}

impl Ord for HeadKey {
    fn cmp(&self, other: &HeadKey) -> Ordering {
        self.head
            .cmp(&other.head)
            .then_with(|| self.key.cmp(&other.key))
    }
}

impl PartialOrd for HeadKey {
    fn partial_cmp(&self, other: &HeadKey) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Default)]
struct Head(BTreeMap<HeadKey, Vec<u8>>);

impl Layout for Head {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.0.insert(HeadKey::new(key), value.to_vec());
    }

    fn get(&self, _: &[u8]) -> Option<usize> {
        None
    }

    fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0
            .iter()
            .map(|(key, value)| (key.key.to_vec(), value.clone()))
            .collect()
    }
}

/// A key and its value in one allocation, ordered by the key.
struct Joined {
    key_len: usize,
    bytes: Box<[u8]>,
}

impl Joined {
    fn new(key: &[u8], value: &[u8]) -> Joined {
        let mut bytes = Vec::with_capacity(key.len() + value.len());
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(value);
        Joined {
            key_len: key.len(),
            bytes: bytes.into_boxed_slice(),
        }
    }

    fn key(&self) -> &[u8] {
        &self.bytes[..self.key_len]
    }

    fn value(&self) -> &[u8] {
        &self.bytes[self.key_len..]
    }
}

impl Borrow<[u8]> for Joined {
    fn borrow(&self) -> &[u8] {
        self.key()
    }
}

impl PartialEq for Joined {
    fn eq(&self, other: &Joined) -> bool {
        self.key() == other.key()
    }
}

impl Eq for Joined {}

impl Ord for Joined {
    fn cmp(&self, other: &Joined) -> Ordering {
        self.key().cmp(other.key())
    }
}

impl PartialOrd for Joined {
    fn partial_cmp(&self, other: &Joined) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Default)]
struct OneAllocation(BTreeSet<Joined>);

impl Layout for OneAllocation {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.0.replace(Joined::new(key, value));
    }

    fn get(&self, key: &[u8]) -> Option<usize> {
        self.0.get(key).map(|entry| entry.value().len())
    }

    fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0
            .iter()
            .map(|entry| (entry.key().to_vec(), entry.value().to_vec()))
            .collect()
    }
}

/// The two before together: the head of the key in the node, and the key
/// and value in one allocation.
struct HeadJoined {
    head: [u8; HEAD],
    entry: Joined,
}

impl PartialEq for HeadJoined {
    fn eq(&self, other: &HeadJoined) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for HeadJoined {}

impl Ord for HeadJoined {
    fn cmp(&self, other: &HeadJoined) -> Ordering {
        self.head
            .cmp(&other.head)
            .then_with(|| self.entry.key().cmp(other.entry.key()))
    }
}

impl PartialOrd for HeadJoined {
    fn partial_cmp(&self, other: &HeadJoined) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Default)]
struct HeadOneAllocation(BTreeSet<HeadJoined>);

impl Layout for HeadOneAllocation {
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.0.replace(HeadJoined {
            head: head(key),
            entry: Joined::new(key, value),
        });
    }

    fn get(&self, _: &[u8]) -> Option<usize> {
        None
    }

    fn entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0
            .iter()
            .map(|entry| (entry.entry.key().to_vec(), entry.entry.value().to_vec()))
            .collect()
    }
}

/// How the puts of a window are made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// Key and value copied out of the batch, as the views put them today.
    Copied,
    /// Key and value moved out of the batch.
    Moved,
    /// Key and value copied out of a batch sorted by key first.
    Sorted,
}

/// The sizes to report at, smallest first.
fn sizes() -> Vec<u64> {
    if std::env::var_os("ZR_TIMING").is_some() {
        return vec![1_000_000, 10_000_000];
    }
    match std::env::var("ZR_MAP_COST_ENTRIES")
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
    {
        Some(largest) => vec![largest / 10, largest],
        None => vec![4 * BATCH as u64, 20 * BATCH as u64],
    }
}

fn round() -> usize {
    std::env::var("ZR_MAP_COST_ROUND")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(0)
}

/// The batch of the `count` entries from index `from`.
fn batch(order: Order, from: u64, count: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    (from..from + count as u64)
        .map(|index| (key(order, index).to_vec(), value(index)))
        .collect()
}

/// What a window measured.
#[derive(Default)]
struct Window {
    puts: u64,
    took: Duration,
    allocations: u64,
    sorting: Duration,
}

/// Puts `batches` batches of entries from index `*next` into `map`, the
/// way `way` says, and measures them.
fn put<M: Layout>(map: &mut M, order: Order, next: &mut u64, batches: u64, way: Way) -> Window {
    let mut window = Window::default();
    for _ in 0..batches {
        let mut batch = batch(order, *next, BATCH);
        *next += BATCH as u64;
        if way == Way::Sorted {
            let start = Instant::now();
            // A stable sort, so that of two puts of one key the later still
            // wins.
            batch.sort_by(|(a, _), (b, _)| a.cmp(b));
            window.sorting += start.elapsed();
        }
        ALLOCATOR.start_here();
        let start = Instant::now();
        match way {
            Way::Copied | Way::Sorted => {
                for (key, value) in &batch {
                    map.put(key, value);
                }
            }
            Way::Moved => {
                for (key, value) in batch.drain(..) {
                    map.put_owned(key, value);
                }
            }
        }
        window.took += start.elapsed();
        window.allocations += ALLOCATOR.stop();
        window.puts += BATCH as u64;
        drop(batch);
    }
    window
}

/// Looks up `count` keys the map holds, among the first `held`: at random
/// for keys at random, and the last `count` in order for keys in order, as
/// a put of each walks the tree. Returns the time of one lookup, or none if
/// the layout cannot look a key up.
fn lookups<M: Layout>(map: &M, order: Order, held: u64, count: u64) -> Option<Duration> {
    let mut draw = Rng::new(held);
    let keys: Vec<[u8; KEY]> = (0..count)
        .map(|i| match order {
            Order::Random => key(order, draw.below(held)),
            Order::InOrder => key(order, held - count + i),
        })
        .collect();
    let start = Instant::now();
    let mut found = 0usize;
    for key in &keys {
        found += map.get(key)?;
    }
    let took = start.elapsed();
    assert_eq!(found, keys.len() * VALUE);
    black_box(found);
    Some(took / count as u32)
}

/// Fills a map of layout `M` up to each size of [`sizes`], putting the last
/// batches before each size in one window for each of `ways`, and prints
/// what each window measured; with `with_lookups`, also the time of a
/// lookup. Checks each window's allocations for each put against `expected`,
/// the range for each of `ways` in turn: a put allocates what the layout
/// does for one entry, and a node of the tree now and then.
fn measure<M: Layout>(
    layout: &str,
    order: Order,
    ways: &[Way],
    expected: &[std::ops::Range<f64>],
    with_lookups: bool,
) {
    let _serial = serial();
    let sizes = sizes();
    let expected: Vec<(Way, std::ops::Range<f64>)> =
        ways.iter().copied().zip(expected.iter().cloned()).collect();
    let turn = round() % ways.len();
    let ways: Vec<Way> = ways[turn..].iter().chain(&ways[..turn]).copied().collect();
    let mut map = M::default();
    let mut next = 0u64;
    let started = Instant::now();
    for &size in &sizes {
        let batches = (size / 20).div_ceil(BATCH as u64).max(1);
        let windows_from = size.saturating_sub(ways.len() as u64 * batches * BATCH as u64);
        assert!(next <= windows_from, "the sizes {sizes:?} are too close");
        // Up to the windows, as the views put entries today.
        let before = (windows_from - next) / BATCH as u64;
        put(&mut map, order, &mut next, before, Way::Copied);
        if next < windows_from {
            let rest = (windows_from - next) as usize;
            for (key, value) in batch(order, next, rest) {
                map.put(&key, &value);
            }
            next = windows_from;
        }
        for &way in &ways {
            let window = put(&mut map, order, &mut next, batches, way);
            let puts = window.puts as f64;
            println!(
                "map_cost layout={layout} order={order:?} size={size} way={way:?} puts={} \
                 us_per_put={:.4} allocations_per_put={:.4} sort_us_per_put={:.4} held={next}",
                window.puts,
                window.took.as_secs_f64() * 1e6 / puts,
                window.allocations as f64 / puts,
                window.sorting.as_secs_f64() * 1e6 / puts,
            );
            let each = window.allocations as f64 / puts;
            let range = &expected
                .iter()
                .find(|(expected, _)| *expected == way)
                .expect("a range for each way")
                .1;
            assert!(
                range.contains(&each),
                "a put of layout {layout}, {way:?}, made {each} allocations, not within {range:?}"
            );
        }
        if with_lookups && let Some(each) = lookups(&map, order, next, batches * BATCH as u64) {
            println!(
                "map_cost layout={layout} order={order:?} size={size} way=Lookup lookups={} \
                 us_per_lookup={:.4} held={next}",
                batches * BATCH as u64,
                each.as_secs_f64() * 1e6,
            );
        }
    }
    println!(
        "map_cost layout={layout} order={order:?} took_s={:.1}",
        started.elapsed().as_secs_f64()
    );
    if next <= 100_000 {
        let mut plain = Plain::default();
        for index in 0..next {
            plain.put(&key(order, index), &value(index));
        }
        assert!(
            map.entries() == plain.entries(),
            "the layout {layout} holds other entries than a plain map"
        );
    } else {
        // Freeing millions of entries one at a time takes seconds, and the
        // process of a measured run ends with its one test.
        std::mem::forget(map);
    }
}

/// The ways the plain map's puts are timed, and the allocations of each.
const PLAIN: [Way; 3] = [Way::Copied, Way::Moved, Way::Sorted];
const PLAIN_ALLOCATIONS: [std::ops::Range<f64>; 3] = [2.0..2.5, 0.0..0.5, 2.0..2.5];

#[test]
fn a_put_in_the_plain_map_copied_moved_and_from_a_sorted_batch_with_keys_at_random() {
    measure::<Plain>("plain", Order::Random, &PLAIN, &PLAIN_ALLOCATIONS, true);
}

#[test]
fn a_put_in_the_plain_map_copied_moved_and_from_a_sorted_batch_with_keys_in_order() {
    measure::<Plain>("plain", Order::InOrder, &PLAIN, &PLAIN_ALLOCATIONS, true);
}

#[test]
fn a_put_with_the_head_of_the_key_in_the_node_with_keys_at_random() {
    measure::<Head>("head", Order::Random, &[Way::Copied], &[2.0..2.5], false);
}

#[test]
fn a_put_with_the_head_of_the_key_in_the_node_with_keys_in_order() {
    measure::<Head>("head", Order::InOrder, &[Way::Copied], &[2.0..2.5], false);
}

#[test]
fn a_put_of_key_and_value_in_one_allocation_with_keys_at_random() {
    measure::<OneAllocation>("joined", Order::Random, &[Way::Copied], &[1.0..1.5], true);
}

#[test]
fn a_put_of_key_and_value_in_one_allocation_with_keys_in_order() {
    measure::<OneAllocation>("joined", Order::InOrder, &[Way::Copied], &[1.0..1.5], true);
}

/// The ways the layout with both changes is timed, and the allocations of
/// each.
const BOTH: [Way; 2] = [Way::Copied, Way::Sorted];
const BOTH_ALLOCATIONS: [std::ops::Range<f64>; 2] = [1.0..1.5, 1.0..1.5];

#[test]
fn a_put_with_the_head_in_the_node_and_one_allocation_with_keys_at_random() {
    measure::<HeadOneAllocation>(
        "head_joined",
        Order::Random,
        &BOTH,
        &BOTH_ALLOCATIONS,
        false,
    );
}

#[test]
fn a_put_with_the_head_in_the_node_and_one_allocation_with_keys_in_order() {
    measure::<HeadOneAllocation>(
        "head_joined",
        Order::InOrder,
        &BOTH,
        &BOTH_ALLOCATIONS,
        false,
    );
}

#[test]
fn each_layout_orders_keys_as_their_bytes_do() {
    // It would slow a measurement running beside it.
    let _serial = serial();
    // Keys shorter than the head, keys that end in zeros, keys whose heads
    // are equal, and keys that differ only past the head.
    let mut keys: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"a".to_vec(),
        b"a\0".to_vec(),
        b"a\0\0".to_vec(),
        b"a\x01".to_vec(),
        b"b".to_vec(),
        vec![0; HEAD],
        vec![0; HEAD + 1],
        vec![0xff; HEAD],
        vec![0xff; HEAD + 3],
    ];
    let tails: [&[u8]; 6] = [b"", b"\0", b"\0\0", b"\x01", b"z", b"za"];
    for tail in tails {
        let mut key = b"0123456789abcdef".to_vec();
        key.extend_from_slice(tail);
        keys.push(key);
        let mut short = b"0123456789abcde".to_vec();
        short.extend_from_slice(tail);
        keys.push(short);
    }
    let mut expected = keys.clone();
    expected.sort();
    expected.dedup();

    let mut layouts: Vec<Vec<Vec<u8>>> = Vec::new();
    // Put in an order of their own, twice, so that a second put of a key
    // replaces the first.
    let mut plain = Plain::default();
    let mut head = Head::default();
    let mut joined = OneAllocation::default();
    let mut both = HeadOneAllocation::default();
    for pass in 0..2u8 {
        for key in keys.iter().rev() {
            let value = [pass; 3];
            plain.put(key, &value);
            head.put(key, &value);
            joined.put(key, &value);
            both.put(key, &value);
        }
    }
    for entries in [
        plain.entries(),
        head.entries(),
        joined.entries(),
        both.entries(),
    ] {
        assert!(entries.iter().all(|(_, value)| value == &[1; 3]));
        layouts.push(entries.into_iter().map(|(key, _)| key).collect());
    }
    for (layout, held) in layouts.iter().enumerate() {
        assert_eq!(held, &expected, "layout {layout}");
    }
    for key in &expected {
        assert_eq!(joined.get(key), Some(3));
        assert_eq!(plain.get(key), Some(3));
    }
    assert_eq!(joined.get(b"absent"), None);
}
