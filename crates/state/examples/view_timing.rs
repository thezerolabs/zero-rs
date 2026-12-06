//! What taking a view costs, in nanoseconds: run in release, on a quiet
//! machine.
//!
//! ```text
//! cargo run --release -p zero-rs-state --example view_timing -- [rounds]
//! ```
//!
//! Each round measures, in a turned order:
//!
//! - `take`: a view of the newest version taken while it has not moved, the
//!   views kept, on one thread (a count compared and a reference copied);
//! - `take+drop`: the same, each view let go at once;
//! - `take+drop x4`: the same on four threads sharing one reader;
//! - `new hold`: a version published, then a view of it taken and let go,
//!   less a version published alone: a slot claimed and set up, then the
//!   version handed back;
//! - `call`: one call through a view to a version that does nothing: the
//!   call's entry, the read lock and its leaving.
//!
//! Each line gives the arm, the round and the nanoseconds a step.

use std::hint::black_box;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Instant;

use zero_rs_state::{Estimate, Page, ReadError, Reader, ReaderSettings, Readers, Snapshot};
use zr_core::{KeyRange, Lsn, TableId};
use zr_io::{Clock, SystemClock};

/// A version that holds nothing.
struct Empty(Lsn);

impl Snapshot for Empty {
    fn position(&self) -> Lsn {
        self.0
    }

    fn kept(&self, _older: Lsn) -> u64 {
        0
    }

    fn get(&self, _table: TableId, _key: &[u8], _out: &mut Vec<u8>) -> Result<bool, ReadError> {
        Ok(false)
    }

    fn count(&self, _table: TableId, _key: &[u8], _lanes: &mut [i128]) -> Result<bool, ReadError> {
        Ok(false)
    }

    fn scan(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _after: Option<&[u8]>,
        _page: &mut Page,
    ) -> Result<bool, ReadError> {
        Ok(true)
    }

    fn splits(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _parts: usize,
        _out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        Ok(())
    }

    fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        Ok(Estimate::default())
    }
}

const STEPS: u64 = 2_000_000;

fn per_step(start: Instant, steps: u64) -> f64 {
    start.elapsed().as_nanos() as f64 / steps as f64
}

fn take(reader: &Reader) -> f64 {
    let mut views = Vec::with_capacity(STEPS as usize);
    let start = Instant::now();
    for _ in 0..STEPS {
        views.push(black_box(reader.view().unwrap()));
    }
    let took = per_step(start, STEPS);
    drop(views);
    took
}

fn take_drop(reader: &Reader) -> f64 {
    let start = Instant::now();
    for _ in 0..STEPS {
        drop(black_box(reader.view().unwrap()));
    }
    per_step(start, STEPS)
}

fn take_drop_threads(reader: &Reader, threads: usize) -> f64 {
    let barrier = Arc::new(Barrier::new(threads));
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let reader = reader.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                // One view kept, so the hold is never revoked by its last
                // view going.
                let _kept = reader.view().unwrap();
                barrier.wait();
                take_drop(&reader)
            })
        })
        .collect();
    let mut sum = 0.0;
    for worker in workers {
        sum += worker.join().unwrap();
    }
    sum / threads as f64
}

fn new_hold(
    readers: &Readers,
    reader: &Reader,
    versions: &[Arc<dyn Snapshot>],
    clock: &SystemClock,
) -> f64 {
    let start = Instant::now();
    for version in versions {
        assert!(readers.publish(version.clone(), clock.now()).is_ok());
    }
    let alone = per_step(start, versions.len() as u64);
    let start = Instant::now();
    for version in versions {
        assert!(readers.publish(version.clone(), clock.now()).is_ok());
        drop(black_box(reader.view().unwrap()));
    }
    per_step(start, versions.len() as u64) - alone
}

fn call(reader: &Reader) -> f64 {
    let view = reader.view().unwrap();
    let mut out = Vec::new();
    let start = Instant::now();
    for _ in 0..STEPS {
        black_box(view.get(TableId(1), black_box(b"key"), &mut out).unwrap());
    }
    per_step(start, STEPS)
}

fn main() {
    let rounds: usize = std::env::args()
        .nth(1)
        .map_or(8, |rounds| rounds.parse().expect("rounds"));
    let clock = SystemClock::new();
    let readers = Readers::new(ReaderSettings::default(), Arc::new(clock.clone()));
    let reader = readers.reader();
    let versions: Vec<Arc<dyn Snapshot>> = (1..=100_000)
        .map(|position| Arc::new(Empty(Lsn(position))) as Arc<dyn Snapshot>)
        .collect();
    assert!(
        readers
            .publish(Arc::new(Empty(Lsn(0))), clock.now())
            .is_ok()
    );
    let arms = ["take", "take+drop", "take+drop x4", "new hold", "call"];
    for round in 0..rounds {
        for turn in 0..arms.len() {
            let arm = arms[(round + turn) % arms.len()];
            // Each arm starts on a hold that some view keeps.
            let kept = reader.view().unwrap();
            let nanos = match arm {
                "take" => take(&reader),
                "take+drop" => take_drop(&reader),
                "take+drop x4" => take_drop_threads(&reader, 4),
                "new hold" => new_hold(&readers, &reader, &versions, &clock),
                _ => call(&reader),
            };
            drop(kept);
            println!("view-timing round {} {arm:<13} {nanos:8.1} ns", round + 1);
        }
    }
    let stats = readers.stats();
    println!(
        "view-timing stats: holds made and handed back {}, refused {}, stalls {}",
        stats.handed_back, stats.refused_full, stats.stalls
    );
}
