//! The figures of an application with tables through the runtime, one
//! partition, its log in memory: path 1 with the store's five operations
//! beside an application with no table, path 2a, path 1 within a minute of
//! a breach of a record's limits beside path 1 before it, and the rebuild
//! after the breach. Each is printed; with `ZR_TABLES_TIMING` set in a
//! release build each runs long enough to be read, in eight rounds whose
//! arms take turns, else briefly, so that the code is kept working.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use zero_rs_runtime::{Call, DirStorage, Handle, Origin, Outcome, Runtime};
use zr_base::SmallBytes;
use zr_core::{App, RefusalCode, limits};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{self, Ledger};
use zr_testkit::shelf::{Command, Shelf};

fn long() -> bool {
    std::env::var_os("ZR_TABLES_TIMING").is_some() && !cfg!(debug_assertions)
}

/// How long a rate is taken for, and how long latencies are.
fn span() -> Duration {
    if long() {
        Duration::from_secs(1)
    } else {
        Duration::from_millis(20)
    }
}

/// Eight rounds when long, unless `ZR_TABLES_ROUNDS` names another number.
fn rounds() -> usize {
    let asked = std::env::var("ZR_TABLES_ROUNDS")
        .ok()
        .and_then(|n| n.parse().ok());
    match asked {
        Some(n) if n > 0 => n,
        _ if long() => 8,
        _ => 1,
    }
}

/// Commands on their way at once for a rate.
const DEPTH: usize = 256;
/// The keys of path 1, resident after a first pass.
const KEYS: u64 = 4096;

fn key(what: &str, i: u64) -> Vec<u8> {
    format!("{what}-{i:08}").into_bytes()
}

fn five(i: u64) -> (Vec<u8>, Command) {
    let i = i % KEYS;
    let five = Command::Five {
        item: key("item", i),
        counter: key("count", i),
        tag: key("tag", i),
    };
    (key("item", i), five)
}

fn deposit(i: u64) -> (Vec<u8>, ledger::Command) {
    (key("account", i % KEYS), ledger::Command::Deposit(1))
}

fn bump(i: u64) -> (Vec<u8>, Command) {
    (
        key("item", i),
        Command::Bump {
            item: key("item", i),
        },
    )
}

fn accepted<A: App>(outcome: Outcome<A>) {
    match outcome {
        Outcome::Accepted { .. } => {}
        Outcome::Refused(r) => panic!("refused: {r:?}"),
        _ => panic!("neither accepted nor refused"),
    }
}

/// Sends the commands `make` makes for `from..to`, `DEPTH` on their way,
/// and returns how many were decided a second.
fn count<A: App>(
    handle: &Handle<A>,
    from: u64,
    to: u64,
    make: impl Fn(u64) -> (Vec<u8>, A::Command),
) -> f64 {
    let mut calls: VecDeque<Call<Outcome<A>>> = VecDeque::with_capacity(DEPTH);
    let start = Instant::now();
    for i in from..to {
        if calls.len() == DEPTH {
            accepted(calls.pop_front().expect("one is on its way").wait());
        }
        let (key, command) = make(i);
        calls.push_back(handle.command(key, command));
    }
    for call in calls {
        accepted(call.wait());
    }
    (to - from) as f64 / start.elapsed().as_secs_f64()
}

/// Commands decided a second for `span`, `DEPTH` on their way.
fn rate<A: App>(handle: &Handle<A>, make: impl Fn(u64) -> (Vec<u8>, A::Command)) -> f64 {
    let mut calls: VecDeque<Call<Outcome<A>>> = VecDeque::with_capacity(DEPTH);
    let start = Instant::now();
    let mut sent = 0u64;
    while start.elapsed() < span() || sent == 0 {
        for _ in 0..DEPTH {
            if calls.len() == DEPTH {
                accepted(calls.pop_front().expect("one is on its way").wait());
            }
            let (key, command) = make(sent);
            calls.push_back(handle.command(key, command));
            sent += 1;
        }
    }
    for call in calls {
        accepted(call.wait());
    }
    sent as f64 / start.elapsed().as_secs_f64()
}

/// The latencies in nanoseconds, sorted, of the commands `make` makes for
/// `from..`, sent one at a time for `span` or until `to`.
fn one_at_a_time<A: App>(
    handle: &Handle<A>,
    from: u64,
    to: u64,
    make: impl Fn(u64) -> (Vec<u8>, A::Command),
) -> Vec<u64> {
    let start = Instant::now();
    let mut took = Vec::new();
    for i in from..to {
        let (key, command) = make(i);
        let sent = Instant::now();
        accepted(handle.command(key, command).wait());
        took.push(sent.elapsed().as_nanos() as u64);
        if start.elapsed() >= span() {
            break;
        }
    }
    took.sort_unstable();
    took
}

/// The latency at `p`, in microseconds.
fn at(sorted: &[u64], p: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * p) as usize] as f64 / 1000.0
}

fn percentiles(sorted: &[u64]) -> [f64; 3] {
    [at(sorted, 0.5), at(sorted, 0.99), at(sorted, 0.999)]
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    (values[(n - 1) / 2] + values[n / 2]) / 2.0
}

fn range(values: &[f64]) -> (f64, f64) {
    let low = values.iter().copied().fold(f64::INFINITY, f64::min);
    let high = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    (low, high)
}

fn shelf() -> Runtime<Shelf> {
    Runtime::builder(Shelf::new())
        .partitions(1)
        .memory()
        .start()
        .expect("the runtime starts")
}

/// Path 1 with the store's five operations on data the engine holds, beside
/// an application with no table, in the same rounds, the arms taking turns.
#[test]
fn path_1_with_the_stores_five_operations() {
    let plain = Runtime::builder(Ledger)
        .partitions(1)
        .memory()
        .start()
        .expect("the runtime starts");
    let tables = shelf();
    let (p, t) = (plain.handle(), tables.handle());
    count(&p, 0, KEYS, deposit);
    count(&t, 0, KEYS, five);
    let mut figures: [Vec<f64>; 8] = Default::default();
    for round in 0..rounds() {
        let mut arms = [false, true];
        arms.rotate_left(round % 2);
        for with_tables in arms {
            let (decided, lat) = if with_tables {
                (rate(&t, five), one_at_a_time(&t, 0, u64::MAX, five))
            } else {
                (rate(&p, deposit), one_at_a_time(&p, 0, u64::MAX, deposit))
            };
            let [p50, p99, p999] = percentiles(&lat);
            let what = if with_tables {
                "five store operations"
            } else {
                "no table"
            };
            println!(
                "timing: path 1, {what}, round {round}: {decided:.0} decided a second with \
                 {DEPTH} on their way; one at a time p50 {p50:.2} µs, p99 {p99:.2} µs, p99.9 \
                 {p999:.2} µs over {}",
                lat.len()
            );
            let first = if with_tables { 4 } else { 0 };
            for (i, x) in [decided, p50, p99, p999].into_iter().enumerate() {
                figures[first + i].push(x);
            }
        }
    }
    let [
        mut r0,
        mut a0,
        mut b0,
        mut c0,
        mut r1,
        mut a1,
        mut b1,
        mut c1,
    ] = figures;
    let added: Vec<[f64; 3]> = (0..a0.len())
        .map(|i| [a1[i] - a0[i], b1[i] - b0[i], c1[i] - c0[i]])
        .collect();
    let column = |n: usize| added.iter().map(|a| a[n]).collect::<Vec<f64>>();
    let (mut d50, mut d99, mut d999) = (column(0), column(1), column(2));
    println!(
        "timing: path 1, no table: {:.0} decided a second ({:.0} to {:.0}); p50 {:.2}, p99 \
         {:.2}, p99.9 {:.2} µs",
        median(&mut r0),
        range(&r0).0,
        range(&r0).1,
        median(&mut a0),
        median(&mut b0),
        median(&mut c0)
    );
    println!(
        "timing: path 1, five store operations: {:.0} decided a second ({:.0} to {:.0}); p50 \
         {:.2}, p99 {:.2}, p99.9 {:.2} µs",
        median(&mut r1),
        range(&r1).0,
        range(&r1).1,
        median(&mut a1),
        median(&mut b1),
        median(&mut c1)
    );
    println!(
        "timing: path 1, the store adds at the median of the rounds: p50 {:.2} µs ({:.2} to \
         {:.2}), p99 {:.2} µs ({:.2} to {:.2}), p99.9 {:.2} µs ({:.2} to {:.2})",
        median(&mut d50),
        range(&d50).0,
        range(&d50).1,
        median(&mut d99),
        range(&d99).0,
        range(&d99).1,
        median(&mut d999),
        range(&d999).0,
        range(&d999).1
    );
    plain.shutdown();
    tables.shutdown();
}

/// Storage on a disk in memory that is kept from one runtime to the next.
fn kept() -> SimDisk {
    let disk = SimDisk::new(3, SimClock::new(0));
    disk.set_faults(Faults {
        sync_fail: (0, 1),
        write_fail: (0, 1),
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn on(disk: &SimDisk) -> Runtime<Shelf> {
    Runtime::builder(Shelf::new())
        .partitions(1)
        .storage(DirStorage::new(disk.dir("data")))
        .start()
        .expect("the runtime starts")
}

/// Path 2a: a key in the store's tables and not in the engine's. Items are
/// put, and the runtime started again, so that its engine starts with an
/// empty table at the head; each item is then bumped once, its read
/// answered from the store's tables, and once more, held.
#[test]
fn path_2a_a_key_in_the_stores_tables_only() {
    let items: u64 = if long() { 262_144 } else { 4096 };
    let disk = kept();
    {
        let runtime = on(&disk);
        let put = |i: u64| {
            let put = Command::Put {
                item: key("item", i),
                value: i.to_le_bytes().to_vec(),
            };
            (key("item", i), put)
        };
        count(&runtime.handle(), 0, items, put);
        runtime.shutdown();
    }
    let mut figures: [Vec<f64>; 4] = Default::default();
    for round in 0..rounds() {
        let runtime = on(&disk);
        let handle = runtime.handle();
        let sample = items / 8;
        let cold = one_at_a_time(&handle, 0, sample, bump);
        let n = cold.len() as u64;
        let warm = one_at_a_time(&handle, 0, n, bump);
        let cold_rate = count(&handle, sample, items, bump);
        let warm_rate = count(&handle, sample, items, bump);
        let s = handle.stats(0).wait().expect("the partition answers");
        let mean = |lat: &[u64]| lat.iter().sum::<u64>() as f64 / lat.len() as f64 / 1000.0;
        let by_rate = 1e6 / cold_rate - 1e6 / warm_rate;
        let [c50, c99, _] = percentiles(&cold);
        let [w50, w99, _] = percentiles(&warm);
        println!(
            "timing: path 2a, round {round}: one at a time, {n} from the store's tables p50 \
             {c50:.2} µs p99 {c99:.2} µs, held p50 {w50:.2} µs p99 {w99:.2} µs; {cold_rate:.0} \
             against {warm_rate:.0} decided a second, {by_rate:.3} µs a command more; {} direct \
             reads, {} loads",
            s.direct_reads, s.loads
        );
        assert!(s.direct_reads >= items - sample, "{s:?}");
        figures[0].push(mean(&cold) - mean(&warm));
        figures[1].push(c50 - w50);
        figures[2].push(c99 - w99);
        figures[3].push(by_rate);
        runtime.shutdown();
    }
    let [mut mean, mut p50, mut p99, mut by_rate] = figures;
    println!(
        "timing: path 2a adds at the median of the rounds: {:.3} µs a command by the rate \
         ({:.3} to {:.3}); one at a time {:.3} µs on the mean, {:.3} µs at p50, {:.3} µs at p99",
        median(&mut by_rate),
        range(&by_rate).0,
        range(&by_rate).1,
        median(&mut mean),
        median(&mut p50),
        median(&mut p99)
    );
}

/// Path 1 within a minute of a breach of a record's limits, while every
/// record's `apply` writes aside until it returns, beside path 1 on a
/// runtime with no breach; and the time from the breaking command to the
/// first command decided after it, while the engine is built again from its
/// standby. Each arm has a runtime of its own, the same commands before it
/// is timed, and the arms take turns at going first.
#[test]
fn path_1_within_a_minute_of_a_breach() {
    let mut figures: [Vec<f64>; 2] = Default::default();
    for round in 0..rounds() {
        let mut arms = [false, true];
        arms.rotate_left(round % 2);
        let (mut outside, mut within, mut rebuild, mut refused) = (0.0, 0.0, 0.0, 0);
        // When the breaking command was answered, and the first refusal
        // after it: when, and why.
        let (mut broke, mut first) = (0.0, None);
        for breach in arms {
            let runtime = shelf();
            let handle = runtime.handle();
            count(&handle, 0, KEYS, five);
            let start = Instant::now();
            if breach {
                let breaking = Command::Put {
                    item: b"big".to_vec(),
                    value: vec![7; limits::VALUE_BYTES + 1],
                };
                let from = Origin {
                    key: SmallBytes::from(&b"big"[..]),
                    principal: SmallBytes::new(),
                    tenant: SmallBytes::from(&b"tenant"[..]),
                };
                match handle.command_from(from, None, breaking).wait() {
                    Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::TooLarge, "{r:?}"),
                    _ => panic!("the breaking record is refused"),
                }
                broke = start.elapsed().as_secs_f64() * 1e3;
                loop {
                    let (key, command) = five(0);
                    match handle.command(key, command).wait() {
                        Outcome::Accepted { .. } => break,
                        Outcome::Refused(r) => {
                            refused += 1;
                            if first.is_none() {
                                let ms = start.elapsed().as_secs_f64() * 1e3;
                                first = Some(format!("{ms:.2} ms, {:?}: {}", r.code, r.detail));
                            }
                        }
                        _ => panic!("neither accepted nor refused"),
                    }
                }
                rebuild = start.elapsed().as_secs_f64() * 1e3;
            }
            count(&handle, 0, KEYS, five);
            let decided = rate(&handle, five);
            let s = handle.stats(0).wait().expect("the partition answers");
            if breach {
                assert_eq!((s.limit_breaches, s.limit_rebuilds), (1, 1), "{s:?}");
                assert!(s.window_nanos > 0, "{s:?}");
                assert!(start.elapsed() < Duration::from_secs(60));
                within = decided;
            } else {
                assert_eq!((s.limit_breaches, s.window_nanos), (0, 0), "{s:?}");
                outside = decided;
            }
            runtime.shutdown();
        }
        let ratio = within / outside;
        println!(
            "timing: path 1 and a breach, round {round}: {outside:.0} decided a second with no \
             breach, {within:.0} within the minute after one ({:.1}%); {rebuild:.2} ms from the \
             breaking command to the first decided after it, {refused} refused meanwhile; the \
             breaking command answered at {broke:.2} ms, the first refusal at {}",
            ratio * 100.0,
            first.as_deref().unwrap_or("none")
        );
        figures[0].push(ratio);
        figures[1].push(rebuild);
    }
    let [mut ratio, mut rebuild] = figures;
    println!(
        "timing: path 1 within a minute of a breach runs at {:.1}% of path 1 with no breach at \
         the median of the rounds ({:.1}% to {:.1}%); a rebuild after a breach, start to first \
         decided command: {:.2} ms ({:.2} to {:.2})",
        median(&mut ratio) * 100.0,
        range(&ratio).0 * 100.0,
        range(&ratio).1 * 100.0,
        median(&mut rebuild),
        range(&rebuild).0,
        range(&rebuild).1
    );
}
