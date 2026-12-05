//! What a command allocates in the engine alone, and what its record
//! allocates in the standby's copy as it follows the log: the shelf's
//! commands that do part of the store's five operations and the five,
//! beside the ledger's deposit, which touches no table.
//!
//! The allocator counts for the whole process, so this binary holds a
//! single test.

use std::sync::Arc;
use std::time::Instant;

use zr_base::alloc::Counting;
use zr_core::{App, Log, LogReader, Lsn, StateVersion, Timestamp};
use zr_testkit::MemLog;
use zr_testkit::ledger::{self, Ledger};
use zr_testkit::shelf::{Command, Shelf};

use zero_rs_engine::{Caller, Core, Engine, EngineConfig, Outcome};

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// Commands on their way.
const DEPTH: u64 = 256;

/// The keys the commands cycle through.
const KEYS: u64 = 4096;

fn key(what: &str, i: u64) -> Vec<u8> {
    format!("{what}-{i:08}").into_bytes()
}

/// An engine on a log in memory and its standby, driven on this thread.
/// Allocations are counted apart in the engine's own calls and in the
/// standby's apply and publish.
struct Driver<A: App> {
    e: Engine<A, u64>,
    _log: MemLog,
    reader: Box<dyn LogReader>,
    from: Lsn,
    standby: Core<A>,
    newest: Option<Arc<dyn StateVersion>>,
    unpublished: usize,
    token: u64,
    on_way: u64,
    epoch: Instant,
    counting: bool,
    engine_allocs: u64,
    standby_allocs: u64,
    decided: u64,
    applied: u64,
}

impl<A: App> Driver<A> {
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
        Driver {
            e,
            _log: log,
            reader,
            from: Lsn(1),
            standby: Core::new(app, 0, cfg.idem_entries, cfg.idem_bytes),
            newest,
            unpublished: 0,
            token: 0,
            on_way: 0,
            epoch: Instant::now(),
            counting: false,
            engine_allocs: 0,
            standby_allocs: 0,
            decided: 0,
            applied: 0,
        }
    }

    fn start(&self) {
        if self.counting {
            ALLOCATOR.start();
        }
    }

    fn stop(&self) -> u64 {
        if self.counting { ALLOCATOR.stop() } else { 0 }
    }

    /// One turn: commands sent to keep `DEPTH` on their way, a tick, the
    /// outcomes taken; then the standby follows.
    fn turn(&mut self, make: &impl Fn(u64) -> (Vec<u8>, A::Command)) {
        let batch: Vec<_> = (self.token..self.token + DEPTH - self.on_way)
            .map(make)
            .collect();
        let mut keys = Vec::with_capacity(batch.len());
        self.start();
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
            if outcome.is_answer() {
                self.on_way -= 1;
                assert!(matches!(outcome, Outcome::Accepted { .. }), "accepted");
                self.decided += 1;
            }
        }
        self.engine_allocs += self.stop();
        drop(keys);
        self.follow();
    }

    /// The standby follows the log, publishing every thousand records; the
    /// loads asked are run against the newest version.
    fn follow(&mut self) {
        let Driver {
            reader,
            standby,
            unpublished,
            from,
            applied,
            counting,
            ..
        } = self;
        let mut allocs = 0;
        *from = reader
            .read(*from, 4096, &mut |lsn, payload| {
                if *counting {
                    ALLOCATOR.start();
                }
                standby
                    .apply_record(lsn, payload)
                    .expect("the standby applies it");
                if *counting {
                    allocs += ALLOCATOR.stop();
                }
                *unpublished += 1;
                *applied += 1;
                Ok(())
            })
            .expect("the log reads");
        if self.newest.is_none() {
            self.standby_allocs += allocs;
            return;
        }
        if self.unpublished >= 1000 {
            self.start();
            let version = self.standby.publish_tables();
            allocs += self.stop();
            if let Some(version) = version {
                self.unpublished = 0;
                self.newest = Some(Arc::clone(&version));
                let _ = self.e.take_version(version);
                let _ = self.e.retired();
            }
        }
        self.standby_allocs += allocs;
        assert!(self.e.wants_state().is_none(), "no limit is broken");
        let newest = Arc::clone(self.newest.as_ref().expect("tables"));
        while let Some(mut job) = self.e.next_load() {
            job.run(&*newest);
            self.e.loaded(job);
        }
    }

    /// Turns until every command sent is answered.
    fn settle(&mut self) {
        for _ in 0..100_000 {
            if self.on_way == 0 {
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
}

/// Allocations a command in the engine's own calls, and a record in the
/// standby's apply and publish, over `n` commands after every key was
/// decided twice.
fn count<A: App>(app: A, make: &impl Fn(u64) -> (Vec<u8>, A::Command), n: u64) -> (f64, f64) {
    let mut d = Driver::new(app);
    while d.token < 2 * KEYS {
        d.turn(make);
    }
    d.settle();
    d.counting = true;
    let (decided, applied) = (d.decided, d.applied);
    let to = d.token + n;
    while d.token < to {
        d.turn(make);
    }
    d.counting = false;
    let (decided, applied) = (d.decided - decided, d.applied - applied);
    d.settle();
    (
        d.engine_allocs as f64 / decided as f64,
        d.standby_allocs as f64 / applied as f64,
    )
}

#[test]
fn what_a_command_and_its_record_allocate() {
    let n = if cfg!(debug_assertions) {
        20_000
    } else {
        200_000
    };
    let deposit = |i: u64| (key("account", i % KEYS), ledger::Command::Deposit(1));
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
    let five = |i: u64| {
        let i = i % KEYS;
        let five = Command::Five {
            item: key("item", i),
            counter: key("count", i),
            tag: key("tag", i),
        };
        (key("item", i), five)
    };
    let arms = [
        ("the ledger's deposit", count(Ledger, &deposit, n)),
        ("the shelf's put", count(Shelf::new(), &put, n)),
        ("its add", count(Shelf::new(), &add, n)),
        ("its bump", count(Shelf::new(), &bump, n)),
        ("the five operations", count(Shelf::new(), &five, n)),
    ];
    let line: Vec<String> = arms
        .iter()
        .map(|(name, (command, record))| {
            format!("{name} {command:.3} a command, {record:.3} a record")
        })
        .collect();
    println!(
        "allocations, the engine alone over {n} commands of {KEYS} keys resident, and its \
         standby: {}",
        line.join("; ")
    );
}
