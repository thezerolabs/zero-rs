//! What reading a store's tables through a view costs on a thread other
//! than the store's: run in release, on a quiet machine.
//!
//! ```text
//! cargo run --release -p zero-rs-state --example read_timing -- [rounds] [records]
//! ```
//!
//! The store holds `records` records (100,000 by default), each a key of 16
//! bytes and a value of 100, in memory, and publishes each version to its
//! readers through [`TablesVersion`], as the runtime's follower does. Each
//! round measures, in a turned order, on a reader thread:
//!
//! - `get`: a view taken, one record read at a random key, and the view
//!   taken at the step before let go (path 4). Views overlap, as they do
//!   under load, so a view of the newest version shares its hold;
//! - `get alone`: the same, each view let go at once: a lone reader, whose
//!   hold is kept between its views while the version does not move;
//! - `get+writes`: as `get`, while the store's thread writes a record and
//!   publishes its version about every 50 µs;
//! - `get alone+writes`: as `get alone`, while the store writes and
//!   publishes: the lone reader makes about one hold for each version
//!   published, not one for each view;
//! - `scan`: as `get`, with 1,000 records read in order from a random key
//!   in one page (path 5);
//! - `scan+writes`: the same while the store writes and publishes;
//! - `estimate`: a view taken and the size of the whole table estimated,
//!   which walks every record of the range (O(n) while the store keeps no
//!   counts by key);
//! - `splits`: the same, the whole table cut into 8 parts, which walks the
//!   range twice;
//! - `write`: the store's own step, on its thread: one record written at a
//!   random key, a version published every 64 writes. Each publish leaves
//!   the newest version with the readers, so the next writes copy the
//!   nodes they change and count the bytes they stop sharing.
//!
//! Each line gives the arm, the round, and the p50, p99 and p99.9 of a step
//! in nanoseconds, each step timed alone, then the holds the arm made and
//! the versions the readers were given meanwhile.

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_state::{MemStore, Page, Reader, ReaderSettings, Readers, TablesVersion};
use zr_base::Rng;
use zr_core::{KeyRange, Lsn, StateStore, TableId, TableKind, TableSpec};
use zr_io::{Clock, SystemClock};

const ITEMS: TableId = TableId(1);
const GETS: usize = 1_000_000;
const SCANS: usize = 20_000;
const SCANNED: usize = 1_000;
const SIZES: usize = 200;
const PARTS: usize = 8;
const WRITES: usize = 200_000;
const EVERY: usize = 64;

fn key(n: usize) -> Vec<u8> {
    format!("key-{n:012}").into_bytes()
}

/// The store, its readers, and what the store's thread needs to publish.
struct Node {
    store: MemStore,
    readers: Arc<Readers>,
    kinds: Arc<[(TableId, TableKind)]>,
    clock: SystemClock,
    at: Lsn,
    published: u64,
}

impl Node {
    fn publish(&mut self) {
        let version = self.store.publish().expect("the store changed");
        let read = Arc::new(TablesVersion::new(version, self.kinds.clone()));
        // A version refused, while a reader copies the one before, is
        // passed over: the next is published in its place.
        if self.readers.publish(read, self.clock.now()).is_ok() {
            self.published += 1;
        }
        self.readers.housekeep(self.clock.now());
    }

    /// Writes one record and publishes its version about every 50 µs until
    /// `stop`.
    fn write_until(&mut self, records: usize, stop: &AtomicBool) {
        let mut rng = Rng::new(self.at.0);
        let value = [7u8; 100];
        while !stop.load(Ordering::Relaxed) {
            self.at = Lsn(self.at.0 + 1);
            let write = self.store.record(self.at).expect("each record is newer");
            write.put(ITEMS, &key(rng.below(records as u64) as usize), &value);
            self.publish();
            thread::sleep(Duration::from_micros(50));
        }
    }
}

/// The p50, p99 and p99.9 of `nanos`.
fn quantiles(nanos: &mut [u32]) -> [u32; 3] {
    nanos.sort_unstable();
    let at = |q: f64| nanos[((nanos.len() - 1) as f64 * q) as usize];
    [at(0.5), at(0.99), at(0.999)]
}

fn gets(reader: &Reader, records: usize, seed: u64, overlap: bool) -> [u32; 3] {
    let mut rng = Rng::new(seed);
    let mut nanos = Vec::with_capacity(GETS);
    let mut out = Vec::with_capacity(128);
    let mut before = None;
    for _ in 0..GETS {
        let key = key(rng.below(records as u64) as usize);
        let start = Instant::now();
        let view = reader.view().expect("a version is published");
        let found = view.get(ITEMS, &key, &mut out).expect("the view lives");
        if overlap {
            before = Some(view);
        } else {
            drop(view);
        }
        nanos.push(start.elapsed().as_nanos() as u32);
        assert!(black_box(found));
    }
    drop(before);
    quantiles(&mut nanos)
}

fn scans(reader: &Reader, records: usize, seed: u64) -> [u32; 3] {
    let mut rng = Rng::new(seed);
    let mut nanos = Vec::with_capacity(SCANS);
    let mut page = Page::new(SCANNED, 1 << 20);
    let mut before = None;
    for _ in 0..SCANS {
        let from = key(rng.below((records - SCANNED) as u64) as usize);
        let start = Instant::now();
        let view = reader.view().expect("a version is published");
        view.scan(ITEMS, KeyRange::starting_at(&from), None, &mut page)
            .expect("the view lives");
        before = Some(view);
        nanos.push(start.elapsed().as_nanos() as u32);
        assert_eq!(black_box(page.len()), SCANNED);
    }
    drop(before);
    quantiles(&mut nanos)
}

/// The store's step: one record written, and a version published every
/// [`EVERY`] writes, the publish not timed.
fn writes(node: &mut Node, records: usize, seed: u64) -> [u32; 3] {
    let mut rng = Rng::new(seed);
    let mut nanos = Vec::with_capacity(WRITES);
    let value = [7u8; 100];
    for step in 0..WRITES {
        let key = key(rng.below(records as u64) as usize);
        node.at = Lsn(node.at.0 + 1);
        let start = Instant::now();
        {
            let write = node.store.record(node.at).expect("each record is newer");
            write.put(ITEMS, &key, &value);
        }
        nanos.push(start.elapsed().as_nanos() as u32);
        if step % EVERY == EVERY - 1 {
            node.publish();
        }
    }
    quantiles(&mut nanos)
}

/// The whole table's size estimated, or cut into [`PARTS`] parts, through a
/// view taken at each step.
fn sizes(reader: &Reader, records: usize, splits: bool) -> [u32; 3] {
    let mut nanos = Vec::with_capacity(SIZES);
    let mut cuts = Vec::with_capacity(PARTS);
    for _ in 0..SIZES {
        let start = Instant::now();
        let view = reader.view().expect("a version is published");
        if splits {
            view.splits(ITEMS, KeyRange::all(), PARTS, &mut cuts)
                .expect("the view lives");
        } else {
            let estimate = view
                .estimate(ITEMS, KeyRange::all())
                .expect("the view lives");
            cuts.clear();
            assert_eq!(black_box(estimate.rows), records as u64);
        }
        drop(view);
        nanos.push(start.elapsed().as_nanos() as u32);
        assert!(black_box(cuts.len()) < PARTS);
    }
    quantiles(&mut nanos)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let rounds: usize = args.next().map_or(8, |n| n.parse().expect("rounds"));
    let records: usize = args.next().map_or(100_000, |n| n.parse().expect("records"));
    assert!(records > SCANNED, "more than {SCANNED} records");
    let tables = [TableSpec::records(ITEMS, "items")];
    let clock = SystemClock::new();
    let readers = Arc::new(Readers::new(
        ReaderSettings::default(),
        Arc::new(clock.clone()),
    ));
    let mut node = Node {
        store: MemStore::new(&tables),
        readers: readers.clone(),
        kinds: TablesVersion::kinds(&tables),
        clock,
        at: Lsn::ZERO,
        published: 0,
    };
    let value = [7u8; 100];
    for first in (0..records).step_by(1_000) {
        node.at = Lsn(node.at.0 + 1);
        let write = node.store.record(node.at).expect("each record is newer");
        for n in first..records.min(first + 1_000) {
            write.put(ITEMS, &key(n), &value);
        }
    }
    node.publish();
    let reader = readers.reader();
    let arms = [
        "get",
        "get alone",
        "get+writes",
        "get alone+writes",
        "scan",
        "scan+writes",
        "estimate",
        "splits",
        "write",
    ];
    for round in 0..rounds {
        for turn in 0..arms.len() {
            let arm = arms[(round + turn) % arms.len()];
            let seed = (round * arms.len() + turn) as u64;
            let stop = AtomicBool::new(false);
            let (made, published) = (readers.stats().made, node.published);
            let figures = if arm == "write" {
                writes(&mut node, records, seed)
            } else {
                thread::scope(|scope| {
                    let measured = scope.spawn(|| {
                        let figures = match arm {
                            "estimate" | "splits" => sizes(&reader, records, arm == "splits"),
                            _ if arm.starts_with("get") => {
                                gets(&reader, records, seed, !arm.starts_with("get alone"))
                            }
                            _ => scans(&reader, records, seed),
                        };
                        stop.store(true, Ordering::Relaxed);
                        figures
                    });
                    if arm.ends_with("writes") {
                        node.write_until(records, &stop);
                    }
                    measured.join().expect("the reader thread")
                })
            };
            let [p50, p99, p999] = figures;
            println!(
                "read-timing round {} {arm:<16} p50 {p50:8} ns  p99 {p99:8} ns  p99.9 {p999:8} ns  \
                 holds made {}  versions {}",
                round + 1,
                readers.stats().made - made,
                node.published - published
            );
        }
    }
    let stats = readers.stats();
    println!(
        "read-timing stats: holds handed back {}, refused {}, stalls {}, revoked by time {}, \
         by the budget {}, held bytes {}",
        stats.handed_back,
        stats.refused_full,
        stats.stalls,
        stats.revoked_time,
        stats.revoked_budget,
        stats.held_bytes
    );
}
