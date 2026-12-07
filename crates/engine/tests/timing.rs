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

use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Log, LogReader, Lsn,
    PartitionId, QueryCtx, ReadSet, StateStore, StateVersion, TableSpec, Timestamp, limits,
};
use zr_state::MemStore;
use zr_testkit::MemLog;
use zr_testkit::ledger::{self, Ledger};
use zr_testkit::shelf::{Answer, COUNTS, Command, Fact, ITEMS, Query, Shelf, TAGS};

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
    /// Versions the standby handed the engine.
    versions: u64,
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
            versions: 0,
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
            self.versions += 1;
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

    /// Times `n` commands one at a time as [`Alone::one_at_a_time`] does,
    /// the standby following after every `every` commands, and tags each:
    /// whether the standby handed the engine a version just before it,
    /// and what the engine evicted, moved and loaded while it ran.
    fn one_at_a_time_tagged(
        &mut self,
        make: &impl Fn(u64) -> (Vec<u8>, A::Command),
        n: u64,
        every: u64,
    ) -> Vec<Sample> {
        assert_eq!(self.on_way, 0, "nothing else is on its way");
        let mut samples = Vec::with_capacity(n as usize);
        let mut versions = self.versions;
        for i in 0..n {
            let (key, command) = make(self.token);
            let token = self.token;
            self.token += 1;
            let before = self.e.stats();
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
            let took = start.elapsed().as_nanos() as u64;
            assert!(answered, "a command one at a time is answered");
            let after = self.e.stats();
            samples.push(Sample {
                nanos: took,
                version: self.versions != versions,
                evicted: after.evicted - before.evicted,
                loads: after.loads - before.loads,
                misses: after.misses - before.misses,
            });
            versions = self.versions;
            if i % every == every - 1 {
                self.follow();
            }
        }
        samples
    }

    /// Every key of the `KEYS` decided once, so that each is resident.
    fn warm(&mut self, make: &impl Fn(u64) -> (Vec<u8>, A::Command)) {
        let to = self.token + KEYS;
        while self.token < to {
            self.turn(make);
        }
        self.settle();
    }

    /// The engine opened again on its log, as at a restart: its state
    /// replayed and its table cold; the standby and the log go on.
    fn reopen(self, app: A) -> Self {
        let Alone {
            e,
            log,
            reader,
            from,
            standby,
            unpublished,
            token,
            epoch,
            ..
        } = self;
        drop(e);
        let e: Engine<A, u64> = Engine::open(
            Arc::new(app),
            (),
            Box::new(log.reopen()),
            None,
            EngineConfig::default(),
        )
        .expect("the engine opens again");
        let newest = e.tables_version();
        Alone {
            e,
            log,
            reader,
            from,
            standby,
            newest,
            unpublished,
            token,
            on_way: 0,
            epoch,
            spent: Duration::ZERO,
            decided: 0,
            refused: 0,
            loads: 0,
            versions: 0,
        }
    }

    /// One pass of `n` commands from `make`, kept `DEPTH` on their way:
    /// the nanoseconds a command of the engine's own calls.
    fn pass(&mut self, make: &impl Fn(u64) -> (Vec<u8>, A::Command), n: u64) -> f64 {
        let (spent, decided) = (self.spent, self.decided);
        let to = self.token + n;
        while self.token < to {
            self.turn(make);
        }
        self.settle();
        (self.spent - spent).as_nanos() as f64 / (self.decided - decided) as f64
    }
}

/// One command timed alone, and what came with it.
struct Sample {
    nanos: u64,
    /// The standby handed the engine a version just before it.
    version: bool,
    /// Entries the engine evicted while it ran.
    evicted: u64,
    /// Loads the engine asked or took while it ran.
    loads: u64,
    /// Runs that missed while it ran.
    misses: u64,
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

/// The engine alone deciding `make`'s commands of the shelf, resident:
/// commands a second.
fn shelf_rate(make: &impl Fn(u64) -> (Vec<u8>, Command)) -> f64 {
    let mut alone = Alone::new(Shelf::new());
    alone.warm(make);
    alone.rate(make)
}

/// Path 1's parts: the engine alone deciding commands of the shelf that
/// do part of the five operations, beside the ledger's deposit, which
/// touches no table: a blind write (put), a counter added blind (add), a
/// read and a write (bump), and the five. Each command's nanoseconds at the
/// median of the rounds, the arms taking turns at going first. Printed.
#[test]
fn path_1_parts() {
    let rounds = rounds();
    let put = |i: u64| {
        let i = i % KEYS;
        let put = Command::Put {
            item: key("item", i),
            value: i.to_le_bytes().to_vec(),
        };
        (key("item", i), put)
    };
    let add = |i: u64| {
        let i = i % KEYS;
        let add = Command::Add {
            counter: key("count", i),
            n: 1,
        };
        (key("count", i), add)
    };
    let bump = |i: u64| {
        let i = i % KEYS;
        let bump = Command::Bump {
            item: key("item", i),
        };
        (key("item", i), bump)
    };
    let mut arms: [Vec<f64>; 5] = Default::default();
    for round in 0..rounds {
        let mut order = [0, 1, 2, 3, 4];
        order.rotate_left(round % 5);
        for arm in order {
            let rate = match arm {
                0 => {
                    let mut alone = Alone::new(Ledger);
                    alone.warm(&deposit);
                    alone.warm(&deposit);
                    alone.rate(&deposit)
                }
                1 => shelf_rate(&put),
                2 => shelf_rate(&add),
                3 => shelf_rate(&bump),
                _ => shelf_rate(&five),
            };
            arms[arm].push(1e9 / rate);
        }
    }
    let [ledger, put, add, bump, five] = arms.map(|mut v| median(&mut v));
    println!(
        "timing: path 1's parts, the engine alone, ns a command at the median of {rounds} \
         rounds (low to high): the ledger's deposit, no table, {:.0} ({:.0} to {:.0}); the \
         shelf's put, a blind write, {:.0} ({:.0} to {:.0}); its add, a counter added blind, \
         {:.0} ({:.0} to {:.0}); its bump, a read and a write, {:.0} ({:.0} to {:.0}); the five \
         operations {:.0} ({:.0} to {:.0})",
        ledger.0,
        ledger.1,
        ledger.2,
        put.0,
        put.1,
        put.2,
        add.0,
        add.1,
        add.2,
        bump.0,
        bump.1,
        bump.2,
        five.0,
        five.1,
        five.2
    );
}

/// The shelf, with the five operations' two reads, or their three writes,
/// left out: `decide` makes the same three facts, with the same
/// allocations, and the record is the same length; only the store's calls
/// differ. With `standby` false the standby, which applies as a replay,
/// writes nothing, so that its work on the same thread leaves the caches
/// as the engine left them. Path 1's parts by difference.
struct Split {
    shelf: Shelf,
    reads: bool,
    writes: bool,
    standby: bool,
}

impl App for Split {
    type Command = Command;
    type Query = Query;
    type Fact = Fact;
    type Reply = u64;
    type Answer = Answer;
    type Rejection = String;
    type State = u64;

    fn init(&self, partition: PartitionId) -> u64 {
        self.shelf.init(partition)
    }

    fn decide(
        &self,
        state: &u64,
        command: &Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Fact>,
    ) -> Result<u64, String> {
        match command {
            Command::Five { item, counter, tag } if !self.reads => {
                let n = 0u64;
                facts.push(Fact::Item(
                    item.clone(),
                    n.wrapping_add(1).to_le_bytes().to_vec(),
                ));
                facts.push(Fact::Added(counter.clone(), 1));
                facts.push(Fact::Tag(tag.clone(), n.to_le_bytes().to_vec()));
                Ok(n)
            }
            _ => self.shelf.decide(state, command, ctx, facts),
        }
    }

    fn apply(&self, state: &mut u64, fact: &Fact, ctx: &mut ApplyCtx<'_>) {
        if self.writes && (self.standby || !ctx.replay) {
            self.shelf.apply(state, fact, ctx);
        } else {
            *state += 1;
        }
    }

    fn query(&self, state: &u64, query: &Query, ctx: &QueryCtx<'_>) -> Answer {
        self.shelf.query(state, query, ctx)
    }

    fn encode_fact(&self, fact: &Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.shelf.encode_fact(fact, ctx, out);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Fact>, CodecError> {
        self.shelf.decode_fact(bytes, ctx)
    }

    fn encode_reply(&self, reply: &u64, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.shelf.encode_reply(reply, ctx, out);
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        self.shelf.decode_reply(bytes, ctx)
    }

    fn tables(&self) -> &[TableSpec] {
        self.shelf.tables()
    }

    fn prefetch(&self, command: &Command, key: &[u8], reads: &mut ReadSet) {
        if self.reads {
            self.shelf.prefetch(command, key, reads);
        }
    }

    fn prefetch_query(&self, query: &Query, key: &[u8], reads: &mut ReadSet) {
        self.shelf.prefetch_query(query, key, reads);
    }

    fn apply_reads(&self, fact: &Fact, reads: &mut ReadSet) {
        self.shelf.apply_reads(fact, reads);
    }
}

/// Path 1's parts by difference: the five operations' command decided by
/// the engine alone with its two reads and three writes left out, with the
/// reads alone, with the writes alone, and whole, and whole with the
/// standby writing nothing; beside the ledger's deposit, with no table. The
/// same facts, allocations and record in the arms of the shelf: what is
/// between them is the store's calls, and what the standby's own writes,
/// run on the same thread between the engine's turns, leave the engine to
/// fetch again. Each command's nanoseconds at the median of the rounds, the
/// arms taking turns at going first. Printed.
#[test]
fn path_1_split() {
    let rounds = rounds();
    let split = |reads: bool, writes: bool, standby: bool| {
        let mut alone = Alone::new(Split {
            shelf: Shelf::new(),
            reads,
            writes,
            standby,
        });
        alone.warm(&five);
        alone.warm(&five);
        alone.rate(&five)
    };
    let mut arms: [Vec<f64>; 6] = Default::default();
    for round in 0..rounds {
        let mut order = [0, 1, 2, 3, 4, 5];
        order.rotate_left(round % 6);
        for arm in order {
            let rate = match arm {
                0 => {
                    let mut alone = Alone::new(Ledger);
                    alone.warm(&deposit);
                    alone.warm(&deposit);
                    alone.rate(&deposit)
                }
                1 => split(false, false, true),
                2 => split(true, false, true),
                3 => split(false, true, true),
                4 => split(true, true, true),
                _ => split(true, true, false),
            };
            arms[arm].push(1e9 / rate);
        }
    }
    let [ledger, none, reads, writes, both, quiet] = arms.map(|mut v| median(&mut v));
    println!(
        "timing: path 1 split, the engine alone, ns a command at the median of {rounds} rounds \
         (low to high): the ledger's deposit, no table, {:.0} ({:.0} to {:.0}); the five \
         operations' facts with no read and no write {:.0} ({:.0} to {:.0}); with the two \
         reads {:.0} ({:.0} to {:.0}); with the three writes {:.0} ({:.0} to {:.0}); with both \
         {:.0} ({:.0} to {:.0}); with both and the standby writing nothing {:.0} ({:.0} to \
         {:.0}); so the facts and the record over the deposit {:.0}, the reads {:.0}, the writes \
         {:.0} (with the reads {:.0}; with the reads and the standby writing nothing {:.0}), the \
         standby's writes on the same thread {:.0}",
        ledger.0,
        ledger.1,
        ledger.2,
        none.0,
        none.1,
        none.2,
        reads.0,
        reads.1,
        reads.2,
        writes.0,
        writes.1,
        writes.2,
        both.0,
        both.1,
        both.2,
        quiet.0,
        quiet.1,
        quiet.2,
        none.0 - ledger.0,
        reads.0 - none.0,
        writes.0 - none.0,
        both.0 - reads.0,
        quiet.0 - reads.0,
        both.0 - quiet.0
    );
}

/// Path 1's tail: the five operations one at a time, each tagged with
/// whether the standby handed the engine a version just before it, and
/// with what the engine evicted, loaded and missed while it ran; what
/// share of all, of the slowest 1% and of the slowest 0.1% carry each tag.
/// Then the same with the standby following after every 64 commands in
/// place of every one: the ledger's arm has no tables, so its standby
/// never runs between its commands. Then after every one again with the
/// standby writing nothing ([`Split`]), so that its work leaves the caches
/// as the engine left them. Printed.
#[test]
fn path_1_tail() {
    let n = if long() { 200_000 } else { 2_000 };
    for every in [1, 64] {
        tail(Alone::new(Shelf::new()), n, every, "");
    }
    let quiet = Split {
        shelf: Shelf::new(),
        reads: true,
        writes: true,
        standby: false,
    };
    tail(Alone::new(quiet), n, 1, ", writing nothing");
}

/// One line of [`path_1_tail`].
fn tail<A: App<Command = Command>>(mut alone: Alone<A>, n: u64, every: u64, standby: &str) {
    alone.warm(&five);
    let mut samples = alone.one_at_a_time_tagged(&five, n, every);
    samples.sort_by_key(|s| s.nanos);
    let len = samples.len();
    let q = |f: f64| samples[((len - 1) as f64 * f).round() as usize].nanos as f64 / 1000.0;
    let share = |from: usize| {
        let top = &samples[from..];
        let pct = |n: usize| 100.0 * n as f64 / top.len() as f64;
        format!(
            "{} of them, {:.1}% after a version, {:.1}% evicting, {:.1}% with a load, \
             {:.1}% missing",
            top.len(),
            pct(top.iter().filter(|s| s.version).count()),
            pct(top.iter().filter(|s| s.evicted > 0).count()),
            pct(top.iter().filter(|s| s.loads > 0).count()),
            pct(top.iter().filter(|s| s.misses > 0).count())
        )
    };
    println!(
        "timing: path 1's tail, the five operations one at a time, the standby following \
         after every {every}{standby}: p50 {:.2} us, p99 {:.2} us, p99.9 {:.2} us; all: {}; \
         the slowest 1%: {}; the slowest 0.1%: {}",
        q(0.5),
        q(0.99),
        q(0.999),
        share(0),
        share(len - len / 100),
        share(len - len / 1000)
    );
}

/// Path 3's parts: the records of path 3 applied through the standby's
/// copy, beside the same writes straight into a store in memory, published
/// every thousand records and never: the difference is the copy's own
/// work, reading the record, decoding its facts, the application's apply
/// and the checks. Printed.
#[test]
fn path_3_parts() {
    let n = if long() { 1_000_000 } else { 20_000 };
    let items = n / 4;
    let records = records(n, items);
    let cfg = EngineConfig::default();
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
    let through = start.elapsed().as_nanos() as f64 / n as f64;
    drop(core);
    // The same writes: records() picks the items so, one command a record.
    let mut rng = zr_base::Rng::new(5);
    let picks: Vec<usize> = (0..n).map(|_| rng.below(items) as usize).collect();
    let names: Vec<[Vec<u8>; 3]> = (0..items)
        .map(|i| [key("item", i), key("count", i), key("tag", i)])
        .collect();
    let alone = |every: usize| {
        let mut store = MemStore::new(Shelf::new().tables());
        let mut numbers = vec![0u64; items as usize];
        let start = Instant::now();
        for (i, &p) in picks.iter().enumerate() {
            let [item, counter, tag] = &names[p];
            let k = numbers[p];
            numbers[p] += 1;
            let w = store.record(Lsn(i as u64 + 1)).expect("a new position");
            w.put(ITEMS, item, &(k + 1).to_le_bytes());
            w.add(COUNTS, counter, &[1]);
            w.put(TAGS, tag, &k.to_le_bytes());
            if every > 0 && i % every == every - 1 {
                store.publish();
            }
        }
        store.publish();
        start.elapsed().as_nanos() as f64 / n as f64
    };
    let published = alone(1000);
    let never = alone(0);
    println!(
        "timing: path 3's parts, {n} records of three writes on {items} items each table: \
         through the standby's copy {through:.0} ns a record; the same writes straight into a \
         store in memory {published:.0} ns, never published {never:.0} ns; the copy's own work \
         {:.0} ns a record",
        through - published
    );
}

/// Path 2a's parts: items put, the engine opened again on its log so that
/// its table is cold and every item is in the store's tables only, as the
/// runtime's path 2a does at a restart; each item bumped once, in the order
/// of its key as there, its read answered from the version directly, then
/// once more, held. The nanoseconds a command of the engine's own calls of
/// each pass; the engine's counts of misses and direct reads; beside it, the
/// version's own read of each item, in the same order and at random.
#[test]
fn path_2a_parts() {
    let items: u64 = if long() { 262_144 } else { 4096 };
    let put = |i: u64| {
        let put = Command::Put {
            item: key("item", i),
            value: i.to_le_bytes().to_vec(),
        };
        (key("item", i), put)
    };
    let mut alone = Alone::new(Shelf::new());
    while alone.token < items {
        alone.turn(&put);
    }
    alone.settle();
    let mut alone = alone.reopen(Shelf::new());
    // The engine takes the version it opened with at the start of a turn,
    // and a command runs when it is sent: one turn with no command first,
    // so that every miss of the pass is read from that version.
    alone
        .e
        .set_time(Timestamp(alone.epoch.elapsed().as_nanos() as u64));
    alone.e.tick();
    while let Some((_, outcome)) = alone.e.next_outcome() {
        assert!(!outcome.is_answer(), "no command was sent");
    }
    let base = alone.token;
    let bump = move |t: u64| {
        let i = (t - base) % items;
        let bump = Command::Bump {
            item: key("item", i),
        };
        (key("item", i), bump)
    };
    let before = alone.e.stats();
    let cold = alone.pass(&bump, items);
    let after = alone.e.stats();
    let held = alone.pass(&bump, items);
    let last = alone.e.stats();
    // Each item missed once in the first pass and was read from the
    // version at once; none missed when held.
    let (misses, direct) = (
        after.misses - before.misses,
        after.direct_reads - before.direct_reads,
    );
    assert_eq!((misses, direct), (items, items), "each item read directly");
    assert_eq!(last.misses, after.misses, "nothing missed when held");
    assert_eq!(alone.refused, 0, "nothing refused");
    let version = alone.e.tables_version().expect("tables");
    let names: Vec<Vec<u8>> = (0..items).map(|i| key("item", i)).collect();
    let mut rng = zr_base::Rng::new(13);
    let order: Vec<usize> = (0..items).map(|_| rng.below(items) as usize).collect();
    let read = |at: &mut dyn Iterator<Item = usize>| {
        let start = Instant::now();
        let mut found = 0;
        for i in at {
            found += usize::from(matches!(
                version.get_in_memory(ITEMS, &names[i]),
                Ok(Some(_))
            ));
        }
        let took = start.elapsed().as_nanos() as f64;
        assert_eq!(found, items as usize);
        took / items as f64
    };
    let in_order = read(&mut (0..items as usize));
    let at_random = read(&mut order.iter().copied());
    println!(
        "timing: path 2a's parts, {items} items in the store's tables only, the engine alone: \
         a bump read from the version {cold:.0} ns a command, held {held:.0} ns, {:.0} ns more; \
         {misses} misses and {direct} direct reads in the first pass; the version's own read of \
         each item in the order of the keys {in_order:.0} ns, at random {at_random:.0} ns",
        cold - held
    );
}
