//! What readers scanning a partition's tables cost the commands that write
//! them: run in release, on a quiet machine.
//!
//! ```text
//! cargo run --release -p zero-rs-runtime --example reader_load -- [rounds] [readers]
//! ```
//!
//! A runtime of one partition, its log in memory, holds 20,000 items of 100
//! bytes in the tables of the test application `Shelf`. Each round
//! measures, in a turned order, one caller sending 100,000 puts one at a
//! time, each timed from its send to its acceptance:
//!
//! - `alone`: no reader;
//! - `readers`: `readers` threads (8 by default), each scanning the whole
//!   table of items over and over in pages of 256 records, a view of the
//!   newest version taken for each scan.
//!
//! Each line gives the arm, the round, the p50, p99 and p99.9 of a command
//! in nanoseconds, and the scans the readers ended.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

use zero_rs_runtime::{Outcome, Runtime};
use zr_core::KeyRange;
use zr_state::{Page, ReadError, Reader};
use zr_testkit::shelf::{Command, ITEMS, Shelf};

const ITEMS_HELD: u64 = 20_000;
const COMMANDS: usize = 100_000;

fn item(n: u64) -> Vec<u8> {
    format!("item-{n:08}").into_bytes()
}

fn put(n: u64) -> (Vec<u8>, Command) {
    let item = item(n % ITEMS_HELD);
    let value = vec![(n % 251) as u8; 100];
    (item.clone(), Command::Put { item, value })
}

/// Scans the whole table of items until `stop`, and counts the scans that
/// read it to its end.
fn scan_until(reader: &Reader, stop: &AtomicBool, scans: &AtomicU64) {
    let mut page = Page::new(256, 1 << 20);
    let mut after: Vec<u8> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        let view = reader.view().expect("a version is published");
        let mut first = true;
        loop {
            let from = (!first).then_some(after.as_slice());
            match view.scan(ITEMS, KeyRange::all(), from, &mut page) {
                Ok(true) => {
                    scans.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                Ok(false) => {
                    after.clear();
                    after.extend_from_slice(page.last_key().expect("a page not last is not empty"));
                    first = false;
                }
                // Revoked between two pages: the next scan takes a new view.
                Err(ReadError::Expired(_)) => break,
                Err(e) => panic!("a scan failed: {e:?}"),
            }
        }
    }
}

fn quantiles(nanos: &mut [u64]) -> [u64; 3] {
    nanos.sort_unstable();
    let at = |q: f64| nanos[((nanos.len() - 1) as f64 * q) as usize];
    [at(0.5), at(0.99), at(0.999)]
}

fn commands(runtime: &Runtime<Shelf>, first: u64) -> [u64; 3] {
    let handle = runtime.handle();
    let mut nanos = Vec::with_capacity(COMMANDS);
    for n in 0..COMMANDS as u64 {
        let (key, command) = put(first + n);
        let start = Instant::now();
        let outcome = handle.command(key, command).wait();
        nanos.push(start.elapsed().as_nanos() as u64);
        assert!(
            matches!(outcome, Outcome::Accepted { .. }),
            "a put was not accepted: {outcome:?}"
        );
    }
    quantiles(&mut nanos)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let rounds: usize = args.next().map_or(8, |n| n.parse().expect("rounds"));
    let readers: usize = args.next().map_or(8, |n| n.parse().expect("readers"));
    let runtime = Runtime::builder(Shelf::new())
        .partitions(1)
        .memory()
        .start()
        .expect("the runtime starts");
    let handle = runtime.handle();
    for first in (0..ITEMS_HELD).step_by(1_000) {
        let calls: Vec<_> = (first..first + 1_000)
            .map(|n| {
                let (key, command) = put(n);
                handle.command(key, command)
            })
            .collect();
        for call in calls {
            assert!(matches!(call.wait(), Outcome::Accepted { .. }));
        }
    }
    let reader = handle
        .reader(0)
        .expect("an application with tables has readers");
    let arms = ["alone", "readers"];
    let mut sent = ITEMS_HELD;
    for round in 0..rounds {
        for turn in 0..arms.len() {
            let arm = arms[(round + turn) % arms.len()];
            let stop = AtomicBool::new(false);
            let scans = AtomicU64::new(0);
            let figures = thread::scope(|scope| {
                if arm == "readers" {
                    for _ in 0..readers {
                        let reader = reader.clone();
                        let (stop, scans) = (&stop, &scans);
                        scope.spawn(move || scan_until(&reader, stop, scans));
                    }
                }
                let figures = commands(&runtime, sent);
                stop.store(true, Ordering::Relaxed);
                figures
            });
            sent += COMMANDS as u64;
            let [p50, p99, p999] = figures;
            println!(
                "reader-load round {} {arm:<8} p50 {p50:8} ns  p99 {p99:8} ns  p99.9 {p999:8} ns  scans {}",
                round + 1,
                scans.load(Ordering::Relaxed)
            );
            let stats = reader.stats();
            println!(
                "reader-load stats: revoked by time {}, by the budget {}, held bytes {}",
                stats.revoked_time, stats.revoked_budget, stats.held_bytes
            );
        }
    }
    runtime.shutdown();
}
