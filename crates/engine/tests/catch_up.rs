//! Subscriptions that resume from a position: the engine and a catch-up
//! follower driven by hand in one thread, the way a partition and its
//! follower thread drive them, so that every interleaving a test makes is
//! the same on every run.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use zr_base::Rng;
use zr_core::{Log, LogError, LogReader, Lsn, Mark, Place, Position, RefusalCode};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

use zero_rs_engine::{
    CATCH_UP_BATCH, Caller, CatchUp, CatchUpFollower, CaughtUp, Delivery, Durability, Engine,
    EngineConfig, MAX_PASSES, Outcome, SPLICE_MAX,
};

type Out = Outcome<Ledger>;
type E = Engine<Ledger, u64, ()>;

/// Tokens from here on are commands; below, subscribers.
const COMMANDS: u64 = 1 << 32;

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn refused(outcome: &Out, code: RefusalCode) -> bool {
    outcome.refusal().is_some_and(|r| r.code == code)
}

/// What a reader hands out for a record whose checksum passed but which
/// cannot be decoded: no version of a record starts with this byte.
const GARBLED: [u8; 12] = [0xee; 12];

/// A log reader that counts its reads, over a log that can be made to read
/// as damaged.
struct Counting {
    inner: Box<dyn LogReader>,
    reads: Arc<AtomicUsize>,
    /// Where the log is damaged, if not 0. A read takes each record before
    /// the damage whole and fails at it, as a log's own reader does at a
    /// batch that fails its checksum.
    damaged: Arc<AtomicU64>,
    /// Whether a read fails at `damaged` with an I/O error instead, as a
    /// disk that fails to read does.
    io: Arc<AtomicBool>,
    /// The position of a record handed out as [`GARBLED`], if not 0.
    garbled: Arc<AtomicU64>,
}

impl LogReader for Counting {
    fn last(&self) -> Lsn {
        self.inner.last()
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let damaged = Lsn(self.damaged.load(Ordering::Relaxed));
        let garbled = Lsn(self.garbled.load(Ordering::Relaxed));
        let io = self.io.load(Ordering::Relaxed);
        let damage = || {
            if io {
                LogError::Io(std::io::Error::other("the disk failed a read"))
            } else {
                LogError::Corrupt {
                    lsn: damaged,
                    detail: "batch header fails its checksum".into(),
                }
            }
        };
        let mut met = false;
        let read = self.inner.read(from, max, &mut |lsn, payload| {
            if damaged != Lsn::ZERO && lsn >= damaged {
                met = true;
                return Err(damage());
            }
            if lsn == garbled {
                return visit(lsn, &GARBLED);
            }
            visit(lsn, payload)
        });
        if met { Err(damage()) } else { read }
    }

    fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
        self.inner.release_before(lsn)
    }
}

/// An engine, a catch-up follower, and the subscribers they serve.
struct Rig {
    log: MemLog,
    e: E,
    f: CatchUpFollower<u64>,
    /// Parts handed out by the engine and not yet taken by the follower.
    handed: Vec<CatchUp<u64>>,
    /// Reports of the follower not yet taken by the engine.
    reports: Vec<(u64, Lsn, CaughtUp)>,
    /// Everything each subscriber got, in the order it got it.
    got: BTreeMap<u64, Vec<Out>>,
    /// Every record written: its position, key and amount.
    records: Vec<(Lsn, Vec<u8>, u64)>,
    /// Deposits not yet answered.
    asked: HashMap<u64, (Vec<u8>, u64)>,
    next: u64,
    /// Subscribers with no room for the follower's items.
    full: HashSet<u64>,
    /// Subscribers that have gone.
    gone: HashSet<u64>,
    reads: Arc<AtomicUsize>,
    /// Where the log reads as damaged, if not 0.
    damaged: Arc<AtomicU64>,
    /// Whether the log fails to read there with an I/O error instead.
    io: Arc<AtomicBool>,
    /// The position of a record that reads whole and cannot be decoded, if
    /// not 0.
    garbled: Arc<AtomicU64>,
}

impl Rig {
    fn new(cfg: EngineConfig) -> Rig {
        let log = MemLog::new();
        Rig::open(log, cfg)
    }

    fn open(log: MemLog, cfg: EngineConfig) -> Rig {
        let e: E = Engine::open(Arc::new(Ledger), (), Box::new(log.reopen()), None, cfg).unwrap();
        let reads = Arc::new(AtomicUsize::new(0));
        let damaged = Arc::new(AtomicU64::new(0));
        let io = Arc::new(AtomicBool::new(false));
        let garbled = Arc::new(AtomicU64::new(0));
        let readers: Vec<Box<dyn LogReader>> = (0..2)
            .map(|_| {
                Box::new(Counting {
                    inner: e.reader().unwrap(),
                    reads: reads.clone(),
                    damaged: damaged.clone(),
                    io: io.clone(),
                    garbled: garbled.clone(),
                }) as Box<dyn LogReader>
            })
            .collect();
        Rig {
            log,
            e,
            f: CatchUpFollower::new(readers),
            handed: Vec::new(),
            reports: Vec::new(),
            got: BTreeMap::new(),
            records: Vec::new(),
            asked: HashMap::new(),
            next: COMMANDS,
            full: HashSet::new(),
            gone: HashSet::new(),
            reads,
            damaged,
            io,
            garbled,
        }
    }

    fn deposit(&mut self, key: &[u8], amount: u64) {
        let token = self.next;
        self.next += 1;
        self.asked.insert(token, (key.to_vec(), amount));
        self.e
            .command(token, &Caller::key(key), None, Command::Deposit(amount));
    }

    /// Writes `n` deposits to `key`, one at a time, each made durable.
    fn write(&mut self, key: &[u8], n: u64) {
        for _ in 0..n {
            self.deposit(key, 1);
            self.partition();
        }
        self.drain_partition();
    }

    /// One turn of the partition: takes the follower's reports, moves the
    /// engine along, hands out what it releases, and only then the parts of
    /// catch-ups.
    fn partition(&mut self) {
        for (id, through, how) in std::mem::take(&mut self.reports) {
            self.e.caught_up(id, through, how);
        }
        self.e.tick();
        self.release();
        while let Some(part) = self.e.take_catch_up() {
            self.handed.push(part);
        }
    }

    fn release(&mut self) {
        while let Some((token, outcome)) = self.e.next_outcome() {
            if token >= COMMANDS {
                let (key, amount) = self.asked.remove(&token).unwrap();
                match outcome {
                    Outcome::Accepted { position, .. } => {
                        self.records.push((position.lsn, key, amount))
                    }
                    other => assert!(
                        refused(&other, RefusalCode::Overloaded),
                        "a deposit was not accepted: {other:?}"
                    ),
                }
                continue;
            }
            self.got.entry(token).or_default().push(outcome);
        }
    }

    /// Turns of the partition until the engine is idle.
    fn drain_partition(&mut self) {
        for _ in 0..10_000 {
            self.partition();
            if self.e.is_idle() {
                return;
            }
        }
        panic!("the engine never became idle");
    }

    /// One turn of the follower thread.
    fn follower(&mut self) -> bool {
        for part in self.handed.drain(..) {
            self.f.add(part);
        }
        let Rig {
            f, got, full, gone, ..
        } = self;
        let progress = f.step(&Ledger, &mut |token, key, place, body| {
            if gone.contains(token) {
                return Delivery::Gone;
            }
            if full.contains(token) {
                return Delivery::Full;
            }
            got.entry(*token).or_default().push(Outcome::Push {
                key: key.clone(),
                place,
                body: body.clone(),
            });
            Delivery::Taken
        });
        while let Some(done) = self.f.take_done() {
            self.reports.push(done);
        }
        progress
    }

    /// Turns of the follower until it reports on a part.
    fn follow_until_report(&mut self) {
        for _ in 0..1000 {
            self.follower();
            if !self.reports.is_empty() {
                return;
            }
        }
        panic!("the follower never reported");
    }

    /// Turns of both until nothing is left to do.
    fn settle(&mut self) {
        for _ in 0..100_000 {
            self.partition();
            self.follower();
            if self.e.is_idle()
                && self.handed.is_empty()
                && self.reports.is_empty()
                && self.f.is_empty()
            {
                self.partition();
                return;
            }
        }
        panic!("the catch-ups never settled");
    }

    fn got(&self, token: u64) -> &[Out] {
        self.got.get(&token).map_or(&[], |got| &got[..])
    }

    /// The positions and amounts of the records written to `key` after
    /// `after`.
    fn written(&self, key: &[u8], after: Lsn) -> Vec<(Lsn, u64)> {
        let mut written: Vec<(Lsn, u64)> = self
            .records
            .iter()
            .filter(|(lsn, k, _)| k == key && *lsn > after)
            .map(|(lsn, _, amount)| (*lsn, *amount))
            .collect();
        written.sort();
        written
    }

    /// Checks that `token` got its `Subscribed` for `after` and then exactly
    /// one item for each record written to `key` after `after`, in order,
    /// and that what it got adds up to the balance.
    fn check_resumed(&self, token: u64, key: &[u8], after: Lsn) {
        let got = self.got(token);
        assert_eq!(
            got.first(),
            Some(&Outcome::Subscribed {
                mark: Mark::whole(pos(after.0))
            }),
            "subscriber {token} is told first that it is subscribed"
        );
        let mut items = Vec::new();
        for outcome in &got[1..] {
            match outcome {
                Outcome::Push {
                    key: k,
                    place,
                    body,
                } => {
                    assert_eq!(&k[..], key, "subscriber {token} gets only its key");
                    items.push((place.lsn(), body.clone()));
                }
                other => panic!("subscriber {token} got {other:?} where items were due"),
            }
        }
        for pair in items.windows(2) {
            assert!(
                pair[0].0 < pair[1].0,
                "subscriber {token} gets its items in order, once each: {:?} then {:?}",
                pair[0].0,
                pair[1].0
            );
        }
        let written = self.written(key, after);
        let positions: Vec<Lsn> = items.iter().map(|(lsn, _)| *lsn).collect();
        let expected: Vec<Lsn> = written.iter().map(|(lsn, _)| *lsn).collect();
        assert_eq!(
            positions.len(),
            expected.len(),
            "subscriber {token} after {after} gets one item for each record"
        );
        assert_eq!(positions, expected, "subscriber {token} misses nothing");
        for ((_, body), (_, amount)) in items.iter().zip(&written) {
            assert_eq!(&body[..], format!("deposited {amount}").as_bytes());
        }
        let before: u64 = self
            .records
            .iter()
            .filter(|(lsn, k, _)| k == key && *lsn <= after)
            .map(|(_, _, amount)| amount)
            .sum();
        let pushed: u64 = written.iter().map(|(_, amount)| amount).sum();
        assert_eq!(
            before + pushed,
            self.e.state().balance(key),
            "what subscriber {token} got adds up to the state"
        );
    }
}

fn subscribed(after: u64) -> Out {
    Outcome::Subscribed {
        mark: Mark::whole(pos(after)),
    }
}

fn lagged(key: &'static [u8], lsn: u64) -> Out {
    Outcome::Lagged {
        key: Bytes::from_static(key),
        position: pos(lsn),
    }
}

/// Whether `outcome` ends the subscription to `key` at damage in the log,
/// met at `lsn`.
fn ended_by_damage(outcome: &Out, key: &[u8], lsn: u64) -> bool {
    matches!(
        outcome,
        Outcome::Ended { key: k, refusal }
            if &k[..] == key
                && refusal.code == RefusalCode::Damaged
                && refusal.boundary == Some(Lsn(lsn))
    )
}

// ---- the contract

#[test]
fn subscribers_that_resume_get_every_item_after_their_position_once_and_in_order() {
    let mut rng = Rng::new(0x0301_5eed);
    let mut rig = Rig::new(EngineConfig::default());
    let keys: Vec<Vec<u8>> = (0..10)
        .map(|k| format!("account-{k}").into_bytes())
        .collect();
    // Who subscribes, when, to which key and from where.
    let mut subscribers: Vec<(u64, Vec<u8>, Lsn)> = Vec::new();
    let mut token = 1;
    for i in 0..50_000u64 {
        if i == 30_000 || i == 42_000 {
            let tail = rig.e.assigned();
            let middle = Lsn(25_000);
            for (k, key) in keys.iter().enumerate() {
                let from = match k % 4 {
                    // From the first position, and from the one after it.
                    0 => Lsn(0),
                    1 => Lsn(1),
                    2 => middle,
                    _ => tail,
                };
                for after in [from, Lsn(rng.below(tail.0 + 1))] {
                    rig.e.subscribe_after(token, key, pos(after.0));
                    subscribers.push((token, key.clone(), after));
                    token += 1;
                }
            }
        }
        let key = &keys[rng.below(keys.len() as u64) as usize];
        rig.deposit(key, rng.range(1, 1000));
        // Now and then a write takes a while.
        if rng.chance(1, 40) {
            rig.log.hold(true);
        } else if rng.chance(1, 4) {
            rig.log.hold(false);
        }
        rig.partition();
        // The follower runs at a pace of its own, and subscribers now and
        // then have no room.
        for _ in 0..rng.below(4) {
            rig.follower();
        }
        if !subscribers.is_empty() && rng.chance(1, 10) {
            let (who, _, _) = &subscribers[rng.below(subscribers.len() as u64) as usize];
            rig.full.insert(*who);
        } else if rng.chance(1, 2) {
            rig.full.clear();
        }
    }
    rig.log.hold(false);
    rig.full.clear();
    rig.settle();

    assert_eq!(rig.records.len(), 50_000, "every deposit was accepted");
    for (token, key, after) in &subscribers {
        rig.check_resumed(*token, key, *after);
    }
    let stats = rig.e.stats();
    assert_eq!(stats.lagged, 0, "nobody fell behind");
    assert_eq!(
        stats.subscriptions,
        subscribers.len(),
        "every catch-up is now an ordinary subscription"
    );
}

#[test]
fn a_resume_from_the_first_position_reads_the_whole_history() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 5);
    rig.write(b"b", 3);
    rig.write(b"a", 2);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.settle();
    rig.write(b"a", 1);
    rig.settle();
    rig.check_resumed(1, b"a", Lsn(0));
    assert_eq!(rig.got(1).len(), 1 + 8);
}

#[test]
fn a_resume_from_the_last_position_is_an_ordinary_subscription() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 3);
    rig.e.subscribe_after(1, b"a", pos(3));
    rig.partition();
    assert!(rig.handed.is_empty(), "there is no history to read");
    rig.write(b"a", 2);
    rig.settle();
    rig.check_resumed(1, b"a", Lsn(3));
    assert_eq!(rig.got(1).len(), 3);
}

#[test]
fn a_position_the_partition_has_not_reached_is_refused() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 3);
    rig.e.subscribe_after(1, b"a", pos(4));
    rig.settle();
    assert_eq!(rig.got(1).len(), 1);
    assert!(refused(&rig.got(1)[0], RefusalCode::BadMessage));
    assert_eq!(rig.e.stats().subscriptions, 0);
}

#[test]
fn a_subscriber_that_already_has_the_key_is_refused_a_second_resume() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 3);
    rig.e.subscribe(1, b"a");
    rig.e.subscribe_after(1, b"a", pos(1));
    rig.e.subscribe_after(2, b"a", pos(1));
    rig.e.subscribe_after(2, b"a", pos(0));
    rig.settle();
    // A refusal waits for nothing, so it comes out first.
    assert_eq!(rig.got(1).len(), 2);
    assert!(refused(&rig.got(1)[0], RefusalCode::BadMessage));
    assert_eq!(rig.got(1)[1], subscribed(3));
    assert!(refused(&rig.got(2)[0], RefusalCode::BadMessage));
    assert_eq!(rig.got(2)[1], subscribed(1));
    assert_eq!(rig.got(2).len(), 2 + 2, "the first goes on");
    assert_eq!(rig.e.stats().subscriptions, 2);
}

#[test]
fn the_subscribed_comes_out_before_the_history_is_handed_out() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 3);
    // A write in flight: the subscription waits for it to be durable.
    rig.log.hold(true);
    rig.deposit(b"a", 7);
    rig.partition();
    rig.e.subscribe_after(1, b"a", pos(1));
    for _ in 0..10 {
        rig.partition();
        rig.follower();
    }
    assert!(rig.got(1).is_empty(), "nothing reaches the subscriber yet");
    assert!(rig.handed.is_empty() && rig.f.is_empty());
    rig.log.hold(false);
    rig.partition();
    assert_eq!(rig.got(1), &[subscribed(1)][..]);
    assert_eq!(rig.handed.len(), 1, "the history goes out after it");
    rig.settle();
    rig.check_resumed(1, b"a", Lsn(1));
}

#[test]
fn under_relaxed_durability_the_history_is_read_only_once_it_is_durable() {
    let mut rig = Rig::new(EngineConfig {
        durability: Durability::Relaxed,
        ..EngineConfig::default()
    });
    rig.write(b"a", 3);
    rig.log.hold(true);
    rig.deposit(b"a", 7);
    rig.partition();
    rig.e.subscribe_after(1, b"a", pos(1));
    for _ in 0..10 {
        rig.partition();
        rig.follower();
    }
    assert_eq!(
        rig.got(1),
        &[
            subscribed(1),
            Outcome::Push {
                key: Bytes::from_static(b"a"),
                place: Place::index(pos(2), 0),
                body: Bytes::from_static(b"deposited 1"),
            },
            Outcome::Push {
                key: Bytes::from_static(b"a"),
                place: Place::index(pos(3), 0),
                body: Bytes::from_static(b"deposited 1"),
            },
        ][..],
        "the record in flight is not read"
    );
    rig.log.hold(false);
    rig.settle();
    rig.check_resumed(1, b"a", Lsn(1));
}

#[test]
fn catch_ups_that_need_the_same_records_share_one_read() {
    let mut rig = Rig::new(EngineConfig::default());
    for k in 0..10u8 {
        rig.write(&[b'k', k], 100);
    }
    let before = rig.reads.load(Ordering::Relaxed);
    for k in 0..10u8 {
        rig.e.subscribe_after(u64::from(k) + 1, &[b'k', k], pos(0));
    }
    rig.settle();
    for k in 0..10u8 {
        rig.check_resumed(u64::from(k) + 1, &[b'k', k], Lsn(0));
    }
    let reads = rig.reads.load(Ordering::Relaxed) - before;
    let batches = 1000_usize.div_ceil(CATCH_UP_BATCH);
    assert!(
        reads <= batches + 2,
        "ten catch-ups over the same records read them {reads} times in all"
    );
}

#[test]
fn a_subscriber_with_no_room_holds_up_only_its_own_catch_up() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 600);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.e.subscribe_after(2, b"a", pos(0));
    rig.full.insert(1);
    for _ in 0..50 {
        rig.partition();
        rig.follower();
    }
    rig.write(b"a", 3);
    for _ in 0..50 {
        rig.partition();
        rig.follower();
    }
    rig.check_resumed(2, b"a", Lsn(0));
    assert_eq!(rig.got(1), &[subscribed(0)][..]);
    rig.full.clear();
    rig.settle();
    rig.check_resumed(1, b"a", Lsn(0));
}

// ---- items published while the history is read

#[test]
fn items_published_during_the_catch_up_follow_the_history() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 10);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.partition();
    assert_eq!(rig.handed.len(), 1);
    // Written before the follower has read a thing.
    rig.write(b"a", 5);
    rig.write(b"b", 5);
    rig.settle();
    rig.write(b"a", 2);
    rig.settle();
    rig.check_resumed(1, b"a", Lsn(0));
    assert_eq!(rig.got(1).len(), 1 + 17);
}

#[test]
fn many_items_published_during_the_catch_up_are_handed_over_in_passes() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 10);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.partition();
    // More than are joined at once, for the first part and the next.
    rig.write(b"a", SPLICE_MAX as u64 + 6);
    rig.follow_until_report();
    rig.partition();
    assert_eq!(rig.handed.len(), 1, "a second part");
    rig.write(b"a", SPLICE_MAX as u64 + 6);
    rig.follow_until_report();
    rig.partition();
    assert_eq!(rig.handed.len(), 1, "a third part");
    // Few enough this time: the rest are joined on.
    rig.write(b"a", 3);
    rig.settle();
    rig.write(b"a", 2);
    rig.settle();
    rig.check_resumed(1, b"a", Lsn(0));
    assert_eq!(rig.e.stats().lagged, 0);
    assert_eq!(rig.e.stats().subscriptions, 1);
}

#[test]
fn a_catch_up_that_never_gets_close_enough_lags_after_the_last_pass() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 10);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.partition();
    let mut parts = 0;
    while !rig.handed.is_empty() {
        parts += 1;
        rig.write(b"a", SPLICE_MAX as u64 + 1);
        rig.follow_until_report();
        rig.partition();
    }
    assert_eq!(parts, MAX_PASSES + 1, "the history, then the passes");
    rig.settle();
    let got = rig.got(1);
    let Some(Outcome::Lagged { position, .. }) = got.last() else {
        panic!("the subscriber lagged: {:?}", got.last());
    };
    // Everything up to where it lagged, and nothing after.
    let items = &got[1..got.len() - 1];
    assert_eq!(items.len() as u64, position.lsn.0);
    for (at, item) in items.iter().enumerate() {
        let Outcome::Push { place, .. } = item else {
            panic!("{item:?}");
        };
        assert_eq!(place.lsn(), Lsn(at as u64 + 1));
    }
    assert!(position.lsn < rig.e.assigned());
    let count = got.len();
    assert_eq!(rig.e.stats().lagged, 1);
    assert_eq!(rig.e.stats().subscriptions, 0, "nothing is left behind");
    rig.write(b"a", 3);
    rig.settle();
    assert_eq!(rig.got(1).len(), count, "and nothing comes after");
}

#[test]
fn more_items_than_can_be_parked_end_the_catch_up_with_lagged() {
    let mut rig = Rig::new(EngineConfig {
        max_parked: 8,
        ..EngineConfig::default()
    });
    rig.write(b"a", 10);
    rig.e.subscribe_after(1, b"a", pos(4));
    rig.partition();
    assert_eq!(rig.handed.len(), 1);
    // The follower hands over the history and reports, but before the
    // engine has heard, more is published than can be parked.
    rig.follow_until_report();
    for _ in 0..9 {
        rig.deposit(b"a", 1);
    }
    rig.settle();
    let got = rig.got(1);
    assert_eq!(got.len(), 1 + 6 + 1);
    assert_eq!(
        got.last(),
        Some(&lagged(b"a", 10)),
        "lagged after the history"
    );
    assert_eq!(rig.e.stats().subscriptions, 0);

    // Before its `Subscribed` is out, it lags at once.
    rig.log.hold(true);
    rig.deposit(b"a", 1);
    rig.partition();
    rig.e.subscribe_after(2, b"a", pos(4));
    assert_eq!(rig.e.stats().subscriptions, 1);
    for _ in 0..9 {
        rig.deposit(b"a", 1);
        rig.partition();
    }
    assert_eq!(rig.e.stats().subscriptions, 0);
    rig.log.hold(false);
    rig.settle();
    assert_eq!(rig.got(2), &[subscribed(4), lagged(b"a", 4)][..]);
}

#[test]
fn the_bound_on_parked_bytes_holds_over_all_catch_ups() {
    let mut rig = Rig::new(EngineConfig {
        max_parked_bytes: 1024,
        ..EngineConfig::default()
    });
    rig.write(b"a", 4);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.e.subscribe_after(2, b"a", pos(0));
    rig.partition();
    for _ in 0..20 {
        rig.deposit(b"a", 1);
        rig.partition();
    }
    rig.settle();
    let lagged = [1, 2]
        .iter()
        .filter(|&&t| matches!(rig.got(t).last(), Some(Outcome::Lagged { .. })))
        .count();
    assert!(lagged >= 1, "one of them, at least, could not park more");
    assert_eq!(rig.e.stats().lagged, lagged as u64);
}

// ---- released positions

#[test]
fn a_position_the_log_has_released_ends_the_subscription_at_once_with_lagged() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 100);
    rig.log.reopen().release_before(Lsn(50)).unwrap();
    assert_eq!(rig.log.reopen().first(), Lsn(50));
    rig.e.subscribe_after(1, b"a", pos(10));
    rig.partition();
    assert!(rig.handed.is_empty(), "nothing is read");
    assert_eq!(rig.got(1), &[subscribed(10), lagged(b"a", 50)][..]);
    assert_eq!(rig.e.stats().subscriptions, 0, "nothing is left behind");
    assert_eq!(rig.e.stats().lagged, 1);

    // The last position released but one is still caught up from.
    rig.e.subscribe_after(2, b"a", pos(49));
    rig.settle();
    rig.check_resumed(2, b"a", Lsn(49));
}

#[test]
fn a_resume_from_a_released_position_cut_short_by_a_stop_gets_its_refusal_and_nothing_else() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 100);
    rig.log.reopen().release_before(Lsn(50)).unwrap();
    // A command on its way to the log: what is decided after it waits for
    // it to be durable.
    rig.log.hold(true);
    rig.e
        .command(7, &Caller::key(b"a"), None, Command::Deposit(1));
    rig.partition();
    rig.e.subscribe_after(1, b"a", pos(10));
    rig.e.halt("stopped by the test");
    rig.partition();
    // The subscription was never in place: its subscriber is refused, and
    // told nothing else.
    let got = rig.got(1);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(refused(&got[0], RefusalCode::Stopped), "{got:?}");
    assert!(refused(&rig.got(7)[0], RefusalCode::Stopped));
    assert_eq!(rig.e.stats().subscriptions, 0);
}

#[test]
fn a_history_released_while_it_is_read_ends_with_lagged() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 1000);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.partition();
    rig.follower();
    rig.follower();
    let read = rig.got(1).len() as u64 - 1;
    assert!(read > 0 && read < 1000, "{read} items so far");
    rig.log.reopen().release_before(Lsn(800)).unwrap();
    rig.settle();
    let got = rig.got(1);
    assert_eq!(got.last(), Some(&lagged(b"a", 800)));
    assert_eq!(rig.e.stats().subscriptions, 0, "nothing is left behind");
}

#[test]
fn a_catch_up_over_a_damaged_log_hands_out_every_item_before_the_damage_then_ends_there() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 40);
    rig.damaged.store(17, Ordering::Relaxed);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.settle();
    let got = rig.got(1);
    assert!(got.len() >= 2, "{got:?}");
    assert_eq!(got[0], subscribed(0));
    // Nothing after the last record before the damage was handed out, and
    // the subscription ends with the damage, not with `Lagged`: its history
    // was not released.
    assert!(ended_by_damage(&got[got.len() - 1], b"a", 17), "{got:?}");
    assert_eq!(rig.e.stats().lagged, 0);
    assert_eq!(rig.e.stats().catch_up_damaged, 1);
    let items: Vec<Lsn> = got[1..got.len() - 1]
        .iter()
        .map(|outcome| match outcome {
            Outcome::Push { place, .. } => place.lsn(),
            other => panic!("an item was due, not {other:?}"),
        })
        .collect();
    let before: Vec<Lsn> = rig
        .written(b"a", Lsn(0))
        .into_iter()
        .map(|(lsn, _)| lsn)
        .filter(|lsn| *lsn < Lsn(17))
        .collect();
    assert_eq!(before.len(), 16);
    assert_eq!(items, before, "every record before the damage, once each");
    assert_eq!(rig.e.stats().subscriptions, 0, "nothing is left behind");
}

#[test]
fn a_resume_from_before_damage_in_the_log_ends_with_the_same_damage_each_time() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 40);
    rig.damaged.store(17, Ordering::Relaxed);
    // Resumed after the last item before the damage, again and again: each
    // time the subscription is in place, and then ends with the damage.
    for token in 1..=3 {
        rig.e.subscribe_after(token, b"a", pos(16));
        rig.settle();
        let got = rig.got(token);
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0], subscribed(16));
        assert!(ended_by_damage(&got[1], b"a", 17), "{got:?}");
    }
    // From further back, the items before the damage come first.
    rig.e.subscribe_after(4, b"a", pos(10));
    rig.settle();
    let got = rig.got(4);
    assert_eq!(got.len(), 8, "{got:?}");
    assert_eq!(got[0], subscribed(10));
    let items: Vec<Lsn> = got[1..7]
        .iter()
        .map(|outcome| match outcome {
            Outcome::Push { place, .. } => place.lsn(),
            other => panic!("an item was due, not {other:?}"),
        })
        .collect();
    assert_eq!(items, (11..17).map(Lsn).collect::<Vec<_>>());
    assert!(ended_by_damage(&got[7], b"a", 17), "{got:?}");
    assert_eq!(rig.e.stats().lagged, 0, "none of them was told it lagged");
    assert_eq!(rig.e.stats().catch_up_damaged, 4);
    assert_eq!(rig.e.stats().subscriptions, 0, "nothing is left behind");
}

/// The positions of the items in `got`, which are all items.
fn items_of(got: &[Out]) -> Vec<Lsn> {
    got.iter()
        .map(|outcome| match outcome {
            Outcome::Push { place, .. } => place.lsn(),
            other => panic!("an item was due, not {other:?}"),
        })
        .collect()
}

#[test]
fn a_resume_over_a_record_that_cannot_be_decoded_ends_there_as_damaged_each_time() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 40);
    // Its checksum passed: reading it again gives the same bytes, which
    // still cannot be decoded. The subscriber is not told that it lagged,
    // which would have it resume into the same record for ever.
    rig.garbled.store(17, Ordering::Relaxed);
    for token in 1..=2 {
        // From well before the record, the items before it come first.
        rig.e.subscribe_after(token, b"a", pos(10));
        rig.settle();
        let got = rig.got(token);
        assert_eq!(got.len(), 8, "{got:?}");
        assert_eq!(got[0], subscribed(10));
        assert_eq!(items_of(&got[1..7]), (11..17).map(Lsn).collect::<Vec<_>>());
        assert!(ended_by_damage(&got[7], b"a", 17), "{got:?}");
    }
    // Resumed after the last item before it, it ends there at once.
    rig.e.subscribe_after(3, b"a", pos(16));
    rig.settle();
    let got = rig.got(3);
    assert_eq!(got.len(), 2, "{got:?}");
    assert_eq!(got[0], subscribed(16));
    assert!(ended_by_damage(&got[1], b"a", 17), "{got:?}");
    assert_eq!(rig.e.stats().lagged, 0, "none of them was told it lagged");
    assert_eq!(rig.e.stats().catch_up_damaged, 3);
    assert_eq!(rig.e.stats().subscriptions, 0, "nothing is left behind");
    let damage = rig.f.take_damage();
    assert_eq!(
        damage.as_ref().map(|(at, _)| *at),
        Some(Lsn(17)),
        "{damage:?}"
    );
}

#[test]
fn a_resume_over_a_log_that_fails_a_read_with_an_io_error_still_lags() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 40);
    // A disk that fails a read may read the next time.
    rig.damaged.store(17, Ordering::Relaxed);
    rig.io.store(true, Ordering::Relaxed);
    rig.e.subscribe_after(1, b"a", pos(10));
    rig.settle();
    let got = rig.got(1);
    assert_eq!(got.len(), 8, "{got:?}");
    assert_eq!(got[0], subscribed(10));
    assert_eq!(items_of(&got[1..7]), (11..17).map(Lsn).collect::<Vec<_>>());
    assert_eq!(got[7], lagged(b"a", 16));
    assert_eq!(rig.e.stats().lagged, 1);
    assert_eq!(rig.e.stats().catch_up_damaged, 0);
    assert_eq!(rig.f.take_damage(), None);
}

// ---- endings

#[test]
fn a_subscriber_that_goes_stops_its_catch_up() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 2000);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.partition();
    rig.follower();
    rig.follower();
    let before = rig.got(1).len();
    assert!(before > 1);
    assert!(rig.e.drop_subscription(&1, b"a"));
    assert_eq!(rig.e.stats().subscriptions, 1, "until the follower stops");
    rig.follower();
    assert_eq!(rig.got(1).len(), before, "the follower hands out no more");
    assert!(rig.f.is_empty());
    assert_eq!(rig.reports.len(), 1);
    assert_eq!(rig.reports[0].2, CaughtUp::Stopped);
    rig.settle();
    assert_eq!(rig.got(1).len(), before, "and nobody says anything");
    assert_eq!(rig.e.stats().subscriptions, 0);
    rig.write(b"a", 3);
    assert_eq!(rig.got(1).len(), before);

    // One that goes before its follower has a part of it ends at once.
    rig.e.subscribe_after(2, b"a", pos(0));
    assert!(rig.e.drop_subscription(&2, b"a"));
    assert_eq!(rig.e.stats().subscriptions, 0);
    rig.settle();
    assert_eq!(rig.got(2), &[subscribed(0)][..]);
    assert!(rig.f.is_empty());
}

#[test]
fn a_subscriber_the_follower_finds_gone_is_let_go() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 1000);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.partition();
    rig.gone.insert(1);
    rig.settle();
    assert_eq!(rig.got(1), &[subscribed(0)][..]);
    assert_eq!(rig.e.stats().subscriptions, 0);
}

#[test]
fn an_unsubscribe_during_the_catch_up_is_answered_after_the_last_item() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 2000);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.partition();
    rig.follower();
    rig.follower();
    rig.e.unsubscribe(1, b"a");
    rig.partition();
    assert!(
        !matches!(rig.got(1).last(), Some(Outcome::Unsubscribed)),
        "not before the follower has stopped"
    );
    assert!(!rig.e.is_idle() || rig.e.stats().waiting > 0);
    rig.settle();
    let got = rig.got(1);
    assert_eq!(got.last(), Some(&Outcome::Unsubscribed));
    assert!(got.len() > 2, "items came before it");
    assert!(
        got[1..got.len() - 1]
            .iter()
            .all(|o| matches!(o, Outcome::Push { .. }))
    );
    assert_eq!(rig.e.stats().subscriptions, 0);
    assert_eq!(rig.e.stats().waiting, 0);
}

#[test]
fn an_unsubscribe_before_the_catch_up_starts_is_answered_at_once() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 20);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.e.unsubscribe(1, b"a");
    rig.settle();
    assert_eq!(rig.got(1), &[subscribed(0), Outcome::Unsubscribed][..]);
    assert_eq!(rig.e.stats().subscriptions, 0);
}

#[test]
fn a_partition_that_stops_ends_its_catch_ups() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 2000);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.e.subscribe_after(2, b"a", pos(0));
    rig.partition();
    rig.follower();
    rig.e.unsubscribe(2, b"a");
    rig.e.halt("stopped by the test");
    rig.partition();
    rig.follower();
    assert!(rig.f.is_empty(), "the follower stops too");
    rig.settle();
    let got = rig.got(1);
    assert!(matches!(
        got.last(),
        Some(Outcome::Ended { refusal, .. }) if refusal.code == RefusalCode::Stopped
    ));
    assert_eq!(rig.got(2).last(), Some(&Outcome::Unsubscribed));
    assert_eq!(rig.e.stats().subscriptions, 0);
}

#[test]
fn ending_every_subscription_ends_the_catch_ups_too() {
    let mut rig = Rig::new(EngineConfig::default());
    rig.write(b"a", 2000);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.partition();
    rig.follower();
    rig.e.end_subscriptions(zr_core::Refusal::new(
        RefusalCode::ShuttingDown,
        "the test is over",
    ));
    rig.settle();
    let got = rig.got(1);
    assert!(matches!(
        got.last(),
        Some(Outcome::Ended { refusal, .. }) if refusal.code == RefusalCode::ShuttingDown
    ));
    assert_eq!(rig.e.stats().subscriptions, 0);
}

// ---- bounds

#[test]
fn over_the_bound_on_catch_ups_a_resume_is_refused_as_overloaded() {
    let mut rig = Rig::new(EngineConfig {
        max_catching_up: 2,
        ..EngineConfig::default()
    });
    rig.write(b"a", 10);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.e.subscribe_after(2, b"a", pos(0));
    rig.e.subscribe_after(3, b"a", pos(0));
    // An ordinary subscription is not a catch-up.
    rig.e.subscribe_after(4, b"a", pos(10));
    rig.settle();
    assert!(refused(&rig.got(3)[0], RefusalCode::Overloaded));
    assert_eq!(rig.got(4)[0], subscribed(10));
    rig.check_resumed(1, b"a", Lsn(0));
    rig.check_resumed(2, b"a", Lsn(0));
    // Once they have caught up there is room again.
    rig.got.remove(&3);
    rig.e.subscribe_after(3, b"a", pos(0));
    rig.settle();
    rig.check_resumed(3, b"a", Lsn(0));
}

#[test]
fn catch_ups_count_against_the_bound_on_subscriptions() {
    let mut rig = Rig::new(EngineConfig {
        max_subscriptions: 2,
        ..EngineConfig::default()
    });
    rig.write(b"a", 10);
    rig.e.subscribe_after(1, b"a", pos(0));
    rig.e.subscribe(2, b"a");
    rig.e.subscribe_after(3, b"a", pos(0));
    rig.e.subscribe(4, b"b");
    rig.settle();
    assert!(refused(&rig.got(3)[0], RefusalCode::Overloaded));
    assert!(refused(&rig.got(4)[0], RefusalCode::Overloaded));
    assert_eq!(rig.e.stats().subscriptions, 2);
}

#[test]
fn a_restarted_partition_catches_up_from_what_it_wrote_before() {
    let log = MemLog::new();
    let mut rig = Rig::open(log.reopen(), EngineConfig::default());
    rig.write(b"a", 30);
    let records = rig.records.clone();
    drop(rig);
    let mut rig = Rig::open(log, EngineConfig::default());
    rig.records = records;
    rig.e.subscribe_after(1, b"a", pos(12));
    rig.settle();
    rig.write(b"a", 2);
    rig.settle();
    rig.check_resumed(1, b"a", Lsn(12));
}
