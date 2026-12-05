//! The scrub's cost to the latency of commands, for the numbers: a log of
//! sealed segments on disk, read back by the scrub while a closed loop of
//! commands, one at a time, waits for each to be durable. The figures are
//! printed, with no bound on them: a timing turn compares runs with the
//! scrub reading, with it off, and of a build without it.
//!
//! The settings come from the environment: `ZR_SCRUB_COST_RATE` (the
//! scrub's bytes a second, 0 for off; 32 MiB by default),
//! `ZR_SCRUB_COST_SECONDS` (the loop's, 1), `ZR_SCRUB_COST_MIB` (the log
//! written before the loop, 8) and `ZR_SCRUB_COST_DIRECT` (1, the default,
//! to write the log past the page cache where the directory can, so that
//! the scrub reads from the device). `ZR_SCRUB_COST_INTERVAL_MS` (10) is
//! the scrub's interval, and the loop begins no sooner than that long after
//! the runtime started: the scrub's first pass, over an empty log, ends at
//! once, so with an interval longer than the writing of the log the loop
//! begins with the second, the first to read the log, from the device. The
//! defaults are small, so that a gate runs it quickly.
//!
//! One test in its own file, so that no other test runs beside it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_runtime::{DirStorage, Handle, Outcome, Runtime, RuntimeConfig};
use zr_io::{Dir, StdDir, StdOptions};
use zr_testkit::ledger::{Command, Ledger};

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(default)
}

/// The scrub reads at `rate`, and begins a pass `interval` after the one
/// before began.
fn scrub(cfg: &mut RuntimeConfig, rate: u64, interval: Duration) {
    cfg.scrub_rate = rate;
    cfg.scrub_interval = interval;
}

/// The bytes the scrub of partition 0's log has read.
fn scrubbed(handle: &Handle<Ledger>) -> u64 {
    handle.stats_snapshot(0).unwrap().scrub_bytes
}

fn accepted(outcome: Outcome<Ledger>) {
    match outcome {
        Outcome::Accepted { .. } => {}
        other => panic!("expected the command to be accepted, got {other:?}"),
    }
}

#[test]
fn the_latency_of_commands_while_the_scrub_reads_the_log_is_measured() {
    let rate = number("ZR_SCRUB_COST_RATE", 32 << 20);
    let seconds = number("ZR_SCRUB_COST_SECONDS", 1);
    let mib = number("ZR_SCRUB_COST_MIB", 8);
    let direct = number("ZR_SCRUB_COST_DIRECT", 1) == 1;
    let interval = Duration::from_millis(number("ZR_SCRUB_COST_INTERVAL_MS", 10));
    let root = std::env::temp_dir().join(format!("zr-runtime-scrub-cost-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let opts = StdOptions {
        direct_io: direct,
        ..StdOptions::default()
    };
    let dir = StdDir::open(&root, opts).unwrap();
    let started = Instant::now();
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(dir.clone() as Arc<dyn Dir>).segment_size(4 << 20))
        .configure(|cfg| {
            // No snapshots, so that nothing of the log is released.
            cfg.snapshot_every = 0;
            scrub(cfg, rate, interval);
        })
        .start()
        .unwrap();
    let handle = runtime.handle();
    // The log: commands of 4,000 bytes of padding, 64 at a time.
    let fill = Instant::now();
    let mut sent = 0;
    while sent < (mib << 20) / 4096 {
        let calls: Vec<_> = (0..64)
            .map(|i| handle.command(format!("pad-{i}"), Command::Pad(4000)))
            .collect();
        for call in calls {
            accepted(call.wait());
        }
        sent += 64;
    }
    let filled = fill.elapsed();
    let late = started.elapsed() > interval;
    std::thread::sleep(interval.saturating_sub(started.elapsed()));
    let before = scrubbed(&handle);
    // The loop: one command at a time, each durable before the next.
    let mut latencies: Vec<u64> = Vec::with_capacity(1 << 20);
    let start = Instant::now();
    let end = start + Duration::from_secs(seconds);
    let mut n = 0u64;
    while Instant::now() < end {
        let sent = Instant::now();
        accepted(
            handle
                .command(format!("account-{}", n % 64), Command::Deposit(1))
                .wait(),
        );
        latencies.push(sent.elapsed().as_nanos() as u64);
        n += 1;
    }
    let took = start.elapsed();
    let read = scrubbed(&handle) - before;
    assert!(n > 0);
    latencies.sort_unstable();
    let at =
        |q: f64| latencies[((latencies.len() - 1) as f64 * q).round() as usize] as f64 / 1000.0;
    println!(
        "scrub cost: rate {rate}, direct writes {direct}, interval {interval:?}: \
         {mib} MiB written in {filled:?}, outlasting the interval {late}; \
         {n} commands in {took:?}, {:.0} a second; p50 {:.1} us, p99 {:.1} us, \
         p99.9 {:.1} us, max {:.1} us; the scrub read {read} bytes in the loop",
        n as f64 / took.as_secs_f64(),
        at(0.5),
        at(0.99),
        at(0.999),
        at(1.0),
    );
    runtime.shutdown();
    drop(dir);
    let _ = std::fs::remove_dir_all(&root);
}
