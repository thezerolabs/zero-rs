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
//!   every view makes a hold and whose every hold is handed back;
//! - `get+writes`: as `get`, while the store's thread writes a record and
//!   publishes its version about every 50 µs;
//! - `scan`: as `get`, with 1,000 records read in order from a random key
//!   in one page (path 5);
//! - `scan+writes`: the same while the store writes and publishes.
//!
//! Each line gives the arm, the round, and the p50, p99 and p99.9 of a step
//! in nanoseconds, each step timed alone.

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
}

impl Node {
    fn publish(&mut self) {
        let version = self.store.publish().expect("the store changed");
        let read = Arc::new(TablesVersion::new(version, self.kinds.clone()));
        // A refused publish is given again with the next version.
        let _ = self.readers.publish(read, self.clock.now());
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
    let arms = ["get", "get alone", "get+writes", "scan", "scan+writes"];
    for round in 0..rounds {
        for turn in 0..arms.len() {
            let arm = arms[(round + turn) % arms.len()];
            let seed = (round * arms.len() + turn) as u64;
            let stop = AtomicBool::new(false);
            let figures = thread::scope(|scope| {
                let measured = scope.spawn(|| {
                    let figures = if arm.starts_with("get") {
                        gets(&reader, records, seed, arm != "get alone")
                    } else {
                        scans(&reader, records, seed)
                    };
                    stop.store(true, Ordering::Relaxed);
                    figures
                });
                if arm.ends_with("writes") {
                    node.write_until(records, &stop);
                }
                measured.join().expect("the reader thread")
            });
            let [p50, p99, p999] = figures;
            println!(
                "read-timing round {} {arm:<12} p50 {p50:8} ns  p99 {p99:8} ns  p99.9 {p999:8} ns",
                round + 1
            );
        }
    }
    let stats = readers.stats();
    println!(
        "read-timing stats: holds handed back {}, refused {}, stalls {}, revoked by time {}",
        stats.handed_back, stats.refused_full, stats.stalls, stats.revoked_time
    );
}
