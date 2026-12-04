//! The store's paths timed on one thread, the engine driven alone as a
//! partition thread drives it, with a standby following the log and
//! publishing a version every thousand records, as a runtime's follower
//! does every 2 ms at 500,000 records a second:
//!
//! - path 1, a command whose data is resident, until decided: an
//!   application with no tables beside the store's five operations, and
//!   the five operations inside the window after a breach beside outside
//!   it; then one command at a time, each one's own time, with and
//!   without the five operations, for what the store adds at p99 and
//!   p99.9. Only the engine's own calls are timed, so that neither the
//!   standby's work nor a sending thread bounds what is read;
//! - path 3, the standby's apply of records of three writes into the
//!   tables of the store in memory.
//!
//! Printed; with `ZR_TABLES_TIMING` set in a release build they run long
//! enough to be read, in eight rounds (`ZR_TABLES_ROUNDS` sets another
//! number), else briefly, so that the code is kept working.

use std::sync::Arc;
use std::time::{Duration, Instant};

use zr_core::{App, Log, LogReader, Lsn, StateVersion, Timestamp, limits};
use zr_testkit::MemLog;
use zr_testkit::ledger::{self, Ledger};
use zr_testkit::shelf::{Command, Shelf};

use zero_rs_engine::{Caller, Core, Engine, EngineConfig, Outcome};

/// Commands on their way, as the benchmark's 256.
const DEPTH: u64 = 256;

/// The keys path 1 cycles through, resident after the warm-up.
const KEYS: u64 = 4096;

fn long() -> bool {
    std::env::var_os("ZR_TABLES_TIMING").is_some() && !cfg!(debug_assertions)
}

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

/// The engine time each arm of path 1 runs for.
fn span() -> Duration {
    if long() {
        Duration::from_secs(1)
    } else {
        Duration::from_millis(20)
    }
}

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

/// An engine on a log in memory, driven on this thread, and its standby.
struct Alone<A: App> {
    e: Engine<A, u64>,
    log: MemLog,
    reader: Box<dyn LogReader>,
    /// The next position the standby reads.
    from: Lsn,
    standby: Core<A>,
    /// The standby's newest version, which loads read; `None` for an
    /// application with no tables.
    newest: Option<Arc<dyn StateVersion>>,
    unpublished: usize,
    token: u64,
    on_way: u64,
    epoch: Instant,
    /// The time spent in the engine's own calls.
    spent: Duration,
    decided: u64,
    refused: u64,
    loads: u64,
}

impl<A: App> Alone<A> {
    fn new(app: A) -> Self {
        let log = MemLog::new();
        let cfg = EngineConfig::default();
        let app = Arc::new(app);
        let e: Engine<A, u64> = Engine::open(
            Arc::clone(&app),
            (),
            Box::new(log.reopen()),
            None,
            cfg.clone(),
        )
        .expect("the engine opens");
        let reader = log.reopen().reader().expect("the log reads");
        let newest = e.tables_version();
        Alone {
            e,
            log,
            reader,
            from: Lsn(1),
            standby: Core::new(app, 0, cfg.idem_entries, cfg.idem_bytes),
            newest,
            unpublished: 0,
            token: 0,
            on_way: 0,
            epoch: Instant::now(),
            spent: Duration::ZERO,
            decided: 0,
            refused: 0,
            loads: 0,
        }
    }

    /// One turn of the partition thread: as many commands sent as keep
    /// `DEPTH` on their way, a tick, the outcomes taken. Only this is
    /// timed; the standby and the loads follow, as other threads' work.
    fn turn(&mut self, make: &impl Fn(u64) -> (Vec<u8>, A::Command)) {
        let batch: Vec<_> = (self.token..self.token + DEPTH - self.on_way)
            .map(make)
            .collect();
        let mut keys = Vec::with_capacity(batch.len());
        let start = Instant::now();
        self.e
            .set_time(Timestamp(self.epoch.elapsed().as_nanos() as u64));
        for (key, command) in batch {
            self.e
                .command(self.token, &Caller::key(&key), None, command);
            keys.push(key);
            self.token += 1;
            self.on_way += 1;
        }
        self.e.tick();
        while let Some((_, outcome)) = self.e.next_outcome() {
            if !outcome.is_answer() {
                continue;
            }
            self.on_way -= 1;
            match outcome {
                Outcome::Accepted { .. } => self.decided += 1,
                _ => self.refused += 1,
            }
        }
        self.spent += start.elapsed();
        drop(keys);
        self.follow();
    }

    /// The standby follows the log, publishing every thousand records; a
    /// copy is given when the engine wants one; the loads asked are run
    /// against the newest version.
    fn follow(&mut self) {
        if self.newest.is_none() {
            return;
        }
        let Alone {
            reader,
            standby,
            unpublished,
            from,
            ..
        } = self;
        *from = reader
            .read(*from, 4096, &mut |lsn, payload| {
                standby
                    .apply_record(lsn, payload)
                    .expect("the standby applies it");
                *unpublished += 1;
                Ok(())
            })
            .expect("the log reads");
        if self.unpublished >= 1000
            && let Some(version) = self.standby.publish_tables()
        {
            self.unpublished = 0;
            self.newest = Some(Arc::clone(&version));
            let _ = self.e.take_version(version);
            let _ = self.e.retired();
        }
        if let Some(at) = self.e.wants_state()
            && self.standby.applied() >= at
        {
            assert_eq!(
                self.standby.applied(),
                at,
                "the log holds nothing past the breach"
            );
            let copy = self
                .standby
                .duplicate()
                .expect("the standby copies")
                .expect("a copy of an application with tables");
            self.e.rebuild(copy).expect("the engine takes the copy");
            self.newest = self.standby.tables_version();
            self.unpublished = 0;
        }
        let newest = Arc::clone(self.newest.as_ref().expect("tables"));
        while let Some(mut job) = self.e.next_load() {
            job.run(&*newest);
            self.e.loaded(job);
            self.loads += 1;
        }
    }

    /// Turns until every command sent is answered and the engine has
    /// any copy it asked for.
    fn settle(&mut self) {
        for _ in 0..100_000 {
            if self.on_way == 0 && self.e.wants_state().is_none() {
                return;
            }
            self.e
                .set_time(Timestamp(self.epoch.elapsed().as_nanos() as u64));
            self.e.tick();
            while let Some((_, outcome)) = self.e.next_outcome() {
                if outcome.is_answer() {
                    self.on_way -= 1;
                }
            }
            self.follow();
        }
        panic!("the engine never answered: {:?}", self.e.stats());
    }

    /// Commands decided a second of the engine's own time, over `span()`.
    fn rate(&mut self, make: &impl Fn(u64) -> (Vec<u8>, A::Command)) -> f64 {
        let (spent, decided, refused) = (self.spent, self.decided, self.refused);
        while self.spent - spent < span() {
            self.turn(make);
        }
        assert_eq!(self.refused, refused, "nothing is refused while timed");
        (self.decided - decided) as f64 / (self.spent - spent).as_secs_f64()
    }

    /// Times `n` commands one at a time, each from its send until its
    /// answer comes out, the standby following between them as another
    /// thread would, untimed. Returns the nanoseconds of each, sorted.
    fn one_at_a_time(&mut self, make: &impl Fn(u64) -> (Vec<u8>, A::Command), n: u64) -> Vec<u64> {
        assert_eq!(self.on_way, 0, "nothing else is on its way");
        let mut took = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let (key, command) = make(self.token);
            let token = self.token;
            self.token += 1;
            let start = Instant::now();
            self.e
                .set_time(Timestamp(self.epoch.elapsed().as_nanos() as u64));
            self.e.command(token, &Caller::key(&key), None, command);
            let mut answered = false;
            for _ in 0..1000 {
                self.e.tick();
                while let Some((t, outcome)) = self.e.next_outcome() {
                    if t == token && outcome.is_answer() {
                        assert!(
                            matches!(outcome, Outcome::Accepted { .. }),
                            "a command one at a time is accepted"
                        );
                        answered = true;
                    }
                }
                if answered {
                    break;
                }
            }
            took.push(start.elapsed().as_nanos() as u64);
            assert!(answered, "a command one at a time is answered");
            self.follow();
        }
        took.sort_unstable();
        took
    }

    /// Every key of the `KEYS` decided once, so that each is resident.
    fn warm(&mut self, make: &impl Fn(u64) -> (Vec<u8>, A::Command)) {
        let to = self.token + KEYS;
        while self.token < to {
            self.turn(make);
        }
        self.settle();
    }
}

fn median(rates: &mut [f64]) -> (f64, f64, f64) {
    rates.sort_by(f64::total_cmp);
    (rates[rates.len() / 2], rates[0], rates[rates.len() - 1])
}

/// The time at quantile `q` of sorted nanoseconds, in microseconds.
fn at(sorted: &[u64], q: f64) -> f64 {
    sorted[((sorted.len() - 1) as f64 * q).round() as usize] as f64 / 1000.0
}

#[test]
fn path_1_the_engine_alone_with_the_stores_five_operations() {
    let rounds = rounds();
    let (mut plain, mut fives, mut within) = (Vec::new(), Vec::new(), Vec::new());
    let mut ratios = Vec::new();
    // What the store adds one at a time, at p50, p99 and p99.9.
    let mut added: [Vec<f64>; 3] = Default::default();
    for round in 0..rounds {
        // Each arm has an engine of its own, and the arms take turns at
        // going first.
        let ledger = || {
            let mut alone = Alone::new(Ledger);
            alone.warm(&deposit);
            alone.warm(&deposit);
            alone.rate(&deposit)
        };
        let shelf = |breach: bool| {
            let mut alone = Alone::new(Shelf::new());
            alone.warm(&five);
            if breach {
                // A put too large for the record breaks a limit: the engine
                // is built again from the standby's copy, its table cold,
                // and the window is open for a minute.
                let command = Command::Put {
                    item: b"too-large".to_vec(),
                    value: vec![0; limits::VALUE_BYTES + 1],
                };
                let token = alone.token;
                alone
                    .e
                    .command(token, &Caller::key(b"too-large".as_slice()), None, command);
                alone.token += 1;
                alone.on_way += 1;
                alone.settle();
                let stats = alone.e.stats();
                assert_eq!((stats.limit_breaches, stats.limit_rebuilds), (1, 1));
            }
            alone.warm(&five);
            let decided = alone.rate(&five);
            if breach {
                assert!(alone.e.stats().window_nanos > 0, "timed inside the window");
                assert!(alone.loads > 0);
            } else {
                assert_eq!(alone.e.stats().window_nanos, 0, "timed outside the window");
            }
            decided
        };
        let (mut a, mut b, mut c) = (0.0, 0.0, 0.0);
        let mut arms = [0, 1, 2];
        arms.rotate_left(round % 3);
        for arm in arms {
            match arm {
                0 => a = ledger(),
                1 => b = shelf(false),
                _ => c = shelf(true),
            }
        }
        println!(
            "timing: path 1 alone, round {round}: no table {a:.0}/s, five operations \
             {b:.0}/s, inside the window {c:.0}/s"
        );
        plain.push(a);
        fives.push(b);
        within.push(c);
        ratios.push(c / b);
        // One at a time, each command's own time: what the store adds at
        // each quantile, an engine of its own for each arm.
        let n = if long() { 200_000 } else { 2_000 };
        let ledger_one = || {
            let mut alone = Alone::new(Ledger);
            alone.warm(&deposit);
            alone.warm(&deposit);
            alone.one_at_a_time(&deposit, n)
        };
        let five_one = || {
            let mut alone = Alone::new(Shelf::new());
            alone.warm(&five);
            alone.one_at_a_time(&five, n)
        };
        let (p, f) = if round % 2 == 0 {
            let p = ledger_one();
            (p, five_one())
        } else {
            let f = five_one();
            (ledger_one(), f)
        };
        println!(
            "timing: path 1 alone one at a time, round {round}, over {n} each: no table p50 \
             {:.2}, p99 {:.2}, p99.9 {:.2} us; five operations p50 {:.2}, p99 {:.2}, p99.9 \
             {:.2} us",
            at(&p, 0.5),
            at(&p, 0.99),
            at(&p, 0.999),
            at(&f, 0.5),
            at(&f, 0.99),
            at(&f, 0.999)
        );
        for (q, adds) in [0.5, 0.99, 0.999].into_iter().zip(added.iter_mut()) {
            adds.push(at(&f, q) - at(&p, q));
        }
    }
    let (a, a_lo, a_hi) = median(&mut plain);
    let (b, b_lo, b_hi) = median(&mut fives);
    let (c, c_lo, c_hi) = median(&mut within);
    let (r, r_lo, r_hi) = median(&mut ratios);
    println!(
        "timing: path 1, the engine alone, one thread, {DEPTH} on their way, median of \
         {rounds} rounds: no table {a:.0} decided a second ({a_lo:.0} to {a_hi:.0}), \
         {:.0} ns a command; the store's five operations {b:.0} ({b_lo:.0} to {b_hi:.0}), \
         {:.0} ns a command, the store adding {:.0} ns; inside the window {c:.0} \
         ({c_lo:.0} to {c_hi:.0}), {r:.3} of outside it ({r_lo:.3} to {r_hi:.3})",
        1e9 / a,
        1e9 / b,
        1e9 / b - 1e9 / a,
    );
    let [p50, p99, p999] = added.map(|mut adds| median(&mut adds));
    println!(
        "timing: path 1, the engine alone one at a time, the store adds at the median of \
         {rounds} rounds: p50 {:.2} us ({:.2} to {:.2}), p99 {:.2} us ({:.2} to {:.2}), \
         p99.9 {:.2} us ({:.2} to {:.2})",
        p50.0, p50.1, p50.2, p99.0, p99.1, p99.2, p999.0, p999.1, p999.2
    );
}

/// Writes `n` records, each of the store's five operations on one of
/// `items` items picked at random, so each a record of three writes, and
/// returns them with their positions.
fn records(n: u64, items: u64) -> Vec<(Lsn, Vec<u8>)> {
    let mut alone = Alone::new(Shelf::new());
    let mut records = Vec::with_capacity(n as usize);
    let mut reader = alone.log.reopen().reader().expect("the log reads");
    let mut from = Lsn(1);
    let mut rng = zr_base::Rng::new(5);
    let picks: Vec<u64> = (0..n).map(|_| rng.below(items)).collect();
    // Past `n`, the last turn's commands pick again from the start.
    let make = |token: u64| {
        let i = picks[(token % n) as usize];
        let five = Command::Five {
            item: key("item", i),
            counter: key("count", i),
            tag: key("tag", i),
        };
        (key("item", i), five)
    };
    while alone.token < n {
        alone.turn(&make);
    }
    alone.settle();
    assert_eq!(alone.refused, 0);
    loop {
        let next = reader
            .read(from, 4096, &mut |lsn, payload| {
                records.push((lsn, payload.to_vec()));
                Ok(())
            })
            .expect("the log reads");
        if next == from {
            break;
        }
        from = next;
    }
    assert!(records.len() as u64 >= n);
    records.truncate(n as usize);
    records
}

#[test]
fn path_3_records_of_three_writes_a_second() {
    let rounds = rounds();
    let n = if long() { 1_000_000 } else { 20_000 };
    let records = records(n, n / 4);
    let cfg = EngineConfig::default();
    let mut rates = Vec::new();
    for round in 0..rounds {
        let mut core = Core::new(Arc::new(Shelf::new()), 0, cfg.idem_entries, cfg.idem_bytes);
        let start = Instant::now();
        for (i, (lsn, payload)) in records.iter().enumerate() {
            core.apply_record(*lsn, payload)
                .expect("the record applies");
            if i % 1000 == 999 {
                core.publish_tables();
            }
        }
        core.publish_tables();
        let took = start.elapsed().as_secs_f64();
        let rate = n as f64 / took;
        println!(
            "timing: path 3, round {round}: {rate:.0} records a second, {:.0} ns a record, \
             {:.0} ns a write",
            took * 1e9 / n as f64,
            took * 1e9 / (3 * n) as f64
        );
        rates.push(rate);
    }
    let (m, lo, hi) = median(&mut rates);
    println!(
        "timing: path 3: {m:.0} records of three writes a second at the median of {rounds} \
         rounds ({lo:.0} to {hi:.0}), one thread"
    );
}
