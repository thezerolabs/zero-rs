//! The engine's two points: what its log's appends completed (the settled
//! point) and what the log has made durable (the durable point), and what
//! each answer waits for and promises when it is released.
//!
//! Most tests run on a log of two points held in memory, whose appends
//! complete when the test lets them and whose durable point moves only when
//! the test moves it, as the log of a replication group does once its
//! appends complete in the memory of enough replicas.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use bytes::Bytes;
use zr_cluster::{
    Boot, Config, DiskDone, DiskOp, Feed, Found, OpenReader, Output, ReadPoint, Replica, Role,
    replicated as replicated_log,
};
use zr_core::{
    Hooks, IdemKey, Log, LogError, LogReader, Lsn, Position, Promise, Records, Refusal,
    RefusalCode, Release,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Answer, Balance, Command, Fact, Ledger, Query};
use zr_wal::SuperblockState;
use zr_wal::batch::{batch_records, check_batch, decode_batch_header};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};

type Out = Outcome<Ledger>;
type E = Engine<Ledger, u64>;

// ---- a log with two points

#[derive(Default)]
struct Points {
    /// The records whose appends completed, the first at position 1.
    records: Vec<Vec<u8>>,
    /// The batch in flight.
    flying: Option<Vec<Vec<u8>>>,
    /// While on, the batch in flight does not complete.
    hold: bool,
    durable: u64,
    appends: u64,
}

/// A log whose appends complete at the next poll unless held, and whose
/// durable point moves only by [`TwoPoints::make_durable`]. It may be moved
/// past the appends completed, as a durable point read before the
/// completion is collected can be.
#[derive(Clone, Default)]
struct TwoPoints(Arc<Mutex<Points>>);

impl TwoPoints {
    fn lock(&self) -> MutexGuard<'_, Points> {
        self.0.lock().unwrap()
    }

    fn hold(&self, on: bool) {
        self.lock().hold = on;
    }

    fn make_durable(&self, lsn: u64) {
        let mut p = self.lock();
        p.durable = p.durable.max(lsn);
    }

    /// The appends begun.
    fn appends(&self) -> u64 {
        self.lock().appends
    }
}

/// What a replay or a read calls with each record.
type Visit<'a> = dyn FnMut(Lsn, &[u8]) -> Result<(), LogError> + 'a;

fn read_to(p: &Points, from: Lsn, max: usize, visit: &mut Visit<'_>) -> Result<Lsn, LogError> {
    let upto = p.durable.min(p.records.len() as u64);
    let mut at = from.0.max(1);
    let mut seen = 0;
    while at <= upto && seen < max {
        visit(Lsn(at), &p.records[(at - 1) as usize])?;
        at += 1;
        seen += 1;
    }
    Ok(Lsn(at))
}

impl Log for TwoPoints {
    fn last(&self) -> Lsn {
        Lsn(self.lock().records.len() as u64)
    }

    fn durable(&self) -> Lsn {
        Lsn(self.lock().durable)
    }

    fn first(&self) -> Lsn {
        Lsn(1)
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        let mut p = self.lock();
        if p.flying.is_some() {
            return Err(LogError::Busy);
        }
        p.flying = Some(records.iter().map(<[u8]>::to_vec).collect());
        p.appends += 1;
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let mut p = self.lock();
        if p.hold {
            return None;
        }
        let batch = p.flying.take()?;
        p.records.extend(batch);
        Some(Ok(Lsn(p.records.len() as u64)))
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        read_to(&self.lock(), from, usize::MAX, visit).map(|_| ())
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(self.clone()))
    }
}

impl LogReader for TwoPoints {
    fn last(&self) -> Lsn {
        let p = self.lock();
        Lsn(p.durable.min(p.records.len() as u64))
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        read_to(&self.lock(), from, max, visit)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

// ---- helpers

fn open_with(log: &TwoPoints, cfg: EngineConfig) -> E {
    Engine::open(Arc::new(Ledger), (), Box::new(log.clone()), None, cfg).unwrap()
}

fn open(log: &TwoPoints) -> E {
    open_with(log, EngineConfig::default())
}

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn accepted(lsn: u64, balance: u64) -> Out {
    Outcome::Accepted {
        position: pos(lsn),
        reply: Balance(balance),
        duplicate: false,
    }
}

fn durable(through: u64) -> Release {
    Release {
        promise: Promise::Durable,
        durable_through: Lsn(through),
    }
}

/// Everything that may come out now, with what each release promised.
fn released<H: Hooks<Ledger>>(e: &mut Engine<Ledger, u64, H>) -> Vec<(u64, Out, Release)> {
    let mut out = Vec::new();
    while let Some(o) = e.next_released() {
        out.push(o);
    }
    out
}

/// Ticks until nothing more happens.
fn run<H: Hooks<Ledger>>(e: &mut Engine<Ledger, u64, H>) {
    for _ in 0..100 {
        if !e.tick() {
            return;
        }
    }
    panic!("the engine never stopped making progress");
}

fn deposit(e: &mut E, token: u64, key: &[u8], amount: u64) {
    e.command(token, &Caller::key(key), None, Command::Deposit(amount));
}

fn refused(outcome: &Out, code: RefusalCode) -> bool {
    outcome.refusal().is_some_and(|r| r.code == code)
}

// ---- the two points

#[test]
fn the_engine_reports_the_settled_and_durable_points_apart() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    run(&mut e);
    assert_eq!(e.settled(), Lsn(1), "the append completed");
    assert_eq!(e.durable(), Lsn::ZERO, "the log has made nothing durable");
    assert_eq!(e.stats().durable, Lsn::ZERO);
    assert!(
        !e.is_idle(),
        "an engine with records completed but not durable is not idle"
    );

    log.make_durable(1);
    assert!(e.tick(), "the durable point moving is progress");
    assert_eq!((e.settled(), e.durable()), (Lsn(1), Lsn(1)));
    assert_eq!(e.stats().durable, Lsn(1));
    assert!(!e.is_idle(), "the answer is ready and not yet taken");
    assert_eq!(released(&mut e), vec![(1, accepted(1, 5), durable(1))]);
    assert!(e.is_idle());

    // On a log of one point the two are the same number.
    let mem = MemLog::new();
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(mem.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    deposit(&mut e, 1, b"a", 5);
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(1), Lsn(1)));
    assert_eq!(released(&mut e), vec![(1, accepted(1, 5), durable(1))]);
}

#[test]
fn a_durable_answer_waits_for_the_durable_point_when_the_memory_point_is_past_it() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    e.command_with(
        2,
        &Caller::key(b"b"),
        None,
        Command::Deposit(7),
        Promise::Durable,
    );
    run(&mut e);
    assert_eq!(e.settled(), Lsn(2));
    assert!(
        released(&mut e).is_empty(),
        "the memory point releases no Durable answer"
    );

    log.make_durable(1);
    run(&mut e);
    assert_eq!(released(&mut e), vec![(1, accepted(1, 5), durable(1))]);
    log.make_durable(2);
    run(&mut e);
    assert_eq!(released(&mut e), vec![(2, accepted(2, 7), durable(2))]);
}

#[test]
fn at_a_step_down_a_durable_answer_that_only_memory_holds_is_refused_not_released() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    run(&mut e);
    log.make_durable(1);
    run(&mut e);
    assert_eq!(released(&mut e).len(), 1);

    deposit(&mut e, 2, b"a", 7);
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(2), Lsn(1)));
    assert!(released(&mut e).is_empty());
    e.step_down(Some(2));
    let out = released(&mut e);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, 2);
    assert!(
        out[0]
            .1
            .refusal()
            .is_some_and(|r| r.code == RefusalCode::NotLeader && r.leader == Some(2)),
        "{out:?}"
    );
    assert_eq!(out[0].2, durable(1), "a refusal promises nothing more");
}

#[test]
fn at_a_halt_a_durable_answer_that_only_memory_holds_is_refused_not_released() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(1), Lsn::ZERO));
    assert!(released(&mut e).is_empty());
    e.halt("stopped by the test");
    let out = released(&mut e);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, 1);
    assert!(refused(&out[0].1, RefusalCode::Stopped), "{out:?}");
    assert_eq!(out[0].2.promise, Promise::Durable);
}

#[derive(Default)]
struct Audit {
    seen: Vec<Lsn>,
}

impl Hooks<Ledger> for Audit {
    const AFTER_COMMIT: bool = true;

    fn after_commit(&mut self, lsn: Lsn, _key: &[u8], _facts: &[Fact]) {
        self.seen.push(lsn);
    }
}

#[test]
fn no_after_commit_hook_runs_above_the_durable_point() {
    let log = TwoPoints::default();
    let mut e: Engine<Ledger, u64, Audit> = Engine::open(
        Arc::new(Ledger),
        Audit::default(),
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.command(1, &Caller::key(b"a"), None, Command::Deposit(5));
    e.command_with(
        2,
        &Caller::key(b"b"),
        None,
        Command::Deposit(7),
        Promise::Replicated,
    );
    run(&mut e);
    assert_eq!(e.settled(), Lsn(2));
    assert!(
        e.hooks().seen.is_empty(),
        "no hook runs for a record memory alone holds: {:?}",
        e.hooks().seen
    );

    log.make_durable(1);
    run(&mut e);
    assert_eq!(e.hooks().seen, vec![Lsn(1)]);
    log.make_durable(2);
    run(&mut e);
    assert_eq!(e.hooks().seen, vec![Lsn(1), Lsn(2)]);
}

#[test]
fn a_default_query_is_released_only_at_the_durable_point() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    run(&mut e);
    let a = Caller::key(b"a");
    e.query(2, &a, None, Query::Balance);
    e.query_with(3, &a, None, Query::Balance, Promise::Durable);
    assert!(
        released(&mut e).is_empty(),
        "a default query reads the state at the last position given, which only memory holds"
    );

    log.make_durable(1);
    run(&mut e);
    let answer = |token| {
        (
            token,
            Outcome::Answer {
                position: pos(1),
                answer: Answer(5),
            },
            durable(1),
        )
    };
    assert_eq!(
        released(&mut e),
        vec![(1, accepted(1, 5), durable(1)), answer(2), answer(3)]
    );
}

#[test]
fn a_default_subscribers_pushes_notices_and_catch_up_wait_for_the_durable_point() {
    let log = TwoPoints::default();
    let mut e = open_with(
        &log,
        EngineConfig {
            max_pushes: 1,
            ..EngineConfig::default()
        },
    );
    e.subscribe(50, b"a");
    e.subscribe(51, b"a");
    assert_eq!(released(&mut e).len(), 2);

    // One push has room and one subscriber is told it lagged; then a
    // subscriber catches up from the start.
    deposit(&mut e, 1, b"a", 5);
    e.subscribe_after(52, b"a", pos(0));
    run(&mut e);
    assert_eq!(e.settled(), Lsn(1));
    assert!(
        released(&mut e).is_empty(),
        "no item for a default subscriber leaves before the durable point"
    );

    log.make_durable(1);
    run(&mut e);
    let out = released(&mut e);
    assert_eq!(out.len(), 4, "{out:?}");
    assert_eq!(out[0], (1, accepted(1, 5), durable(1)));
    assert!(
        matches!(&out[1], (50, Outcome::Push { place, .. }, r) if place.position() == pos(1) && *r == durable(1)),
        "{out:?}"
    );
    assert!(
        matches!(&out[2], (51, Outcome::Lagged { .. }, r) if *r == durable(1)),
        "{out:?}"
    );
    assert!(
        matches!(&out[3], (52, Outcome::Subscribed { mark }, r) if mark.position() == pos(0) && *r == durable(1)),
        "{out:?}"
    );
}

#[test]
fn a_held_refusal_and_a_rejection_wait_for_the_durable_point_whatever_the_promise() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    run(&mut e);
    let a = Caller::key(b"a");
    for (token, promise) in [(2, Promise::Durable), (3, Promise::Replicated)] {
        e.command_with(token, &a, None, Command::Withdraw(100), promise);
    }
    for (token, promise) in [(4, Promise::Durable), (5, Promise::Replicated)] {
        // A position the partition has not reached.
        e.query_with(token, &a, Some(Lsn(9)), Query::Balance, promise);
    }
    run(&mut e);
    assert!(
        released(&mut e).is_empty(),
        "they rest on a state only memory holds"
    );

    log.make_durable(1);
    run(&mut e);
    let out = released(&mut e);
    let tokens: Vec<u64> = out.iter().map(|o| o.0).collect();
    assert_eq!(tokens, vec![1, 2, 3, 4, 5], "{out:?}");
    for (token, outcome, release) in &out[1..] {
        match token {
            2 | 3 => assert!(matches!(outcome, Outcome::Rejected(_)), "{outcome:?}"),
            _ => assert_eq!(
                outcome.refusal(),
                Some(&Refusal::no_such_position()),
                "{outcome:?}"
            ),
        }
        assert_eq!(*release, durable(1), "{token}");
    }
}

// ---- the replicated log

/// Batches kept in memory, by first position, as one replica's store.
type Batches = Arc<Mutex<BTreeMap<u64, Bytes>>>;

/// Reads the batches of a store as far as they are written.
struct StoreReader(Batches);

impl LogReader for StoreReader {
    fn last(&self) -> Lsn {
        let batches = self.0.lock().unwrap();
        batches
            .values()
            .next_back()
            .and_then(|b| decode_batch_header(b).ok())
            .map_or(Lsn::ZERO, |h| h.last())
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let batches = self.0.lock().unwrap().clone();
        let mut at = from;
        let mut count = 0;
        while count < max {
            let Some((&first, bytes)) = batches.range(..=at.0).next_back() else {
                break;
            };
            let h = check_batch(bytes).map_err(|e| LogError::Corrupt {
                lsn: Lsn(first),
                detail: e.to_string(),
            })?;
            if h.last() < at {
                break;
            }
            for (k, record) in batch_records(bytes).enumerate() {
                let lsn = Lsn(first + k as u64);
                if lsn < at {
                    continue;
                }
                if count == max {
                    return Ok(at);
                }
                visit(lsn, record)?;
                at = lsn.next();
                count += 1;
            }
        }
        Ok(at)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

/// One replica that is a group on its own, its store in memory, driven by
/// hand: its writes are carried out only when the test steps it.
struct Alone {
    replica: Replica,
    batches: Batches,
    pending: VecDeque<DiskOp>,
    now: u64,
    point: ReadPoint,
}

impl Alone {
    fn new() -> Alone {
        let superblock = SuperblockState {
            cluster_id: 9,
            ..SuperblockState::default()
        };
        let boot = Boot {
            superblock: Some(superblock),
            area: None,
            batches: Vec::<Found>::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let replica = Replica::new(Config::new(9, 0, 0, 1, 5), boot, 0, &mut out).unwrap();
        let mut g = Alone {
            replica,
            batches: Arc::default(),
            pending: VecDeque::new(),
            now: 0,
            point: ReadPoint::new(),
        };
        g.carry_out(out);
        g
    }

    fn open(&self) -> OpenReader {
        let batches = self.batches.clone();
        Arc::new(move || Ok(Box::new(StoreReader(batches.clone())) as Box<dyn LogReader>))
    }

    fn carry_out(&mut self, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Disk(op) => self.pending.push_back(op),
                Output::Send { .. } => panic!("a replica alone sends to no one"),
                _ => {}
            }
        }
    }

    fn disk(&mut self, op: DiskOp) -> DiskDone {
        let mut batches = self.batches.lock().unwrap();
        match op {
            DiskOp::Append { first, frame } | DiskOp::Replace { first, frame } => {
                batches.insert(first, frame);
                DiskDone::Done
            }
            DiskOp::Truncate { after } => {
                let _ = batches.split_off(&(after + 1));
                DiskDone::Done
            }
            DiskOp::Remove { first, last } => {
                batches.retain(|at, _| !(first..=last).contains(at));
                DiskDone::Done
            }
            DiskOp::Read { first } => DiskDone::Read(batches.get(&first).cloned()),
            DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _) => DiskDone::Done,
            DiskOp::Release { upto } => {
                *batches = batches.split_off(&(upto + 1));
                DiskDone::Done
            }
            DiskOp::SnapRead { .. } => DiskDone::Chunk {
                total: 0,
                bytes: Bytes::new(),
            },
            // A replica alone follows no log, so it is never given a batch
            // to write over one it cannot read, nor a snapshot of a peer.
            DiskOp::Overwrite { .. } | DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => {
                DiskDone::Refused
            }
        }
    }

    /// Carries out the writes asked for so far, lets a millisecond pass,
    /// and moves the read point to where the replica says.
    fn step(&mut self) {
        for _ in 0..self.pending.len() {
            let Some(op) = self.pending.pop_front() else {
                break;
            };
            let done = self.disk(op);
            let mut out = Vec::new();
            self.replica.disk_done(self.now, done, &mut out);
            self.carry_out(out);
        }
        self.now += 1_000_000;
        let mut out = Vec::new();
        self.replica.tick(self.now, &mut out);
        self.carry_out(out);
        self.point.set_first(self.replica.base().next());
        self.point.set(self.replica.readable());
    }

    /// Steps until the replica is the primary with its whole log committed
    /// and readable.
    fn ready(&mut self) {
        for _ in 0..100 {
            let head = self.replica.head();
            if self.replica.role() == Role::Primary
                && self.replica.commit() == head
                && self.replica.readable() == head
            {
                return;
            }
            self.step();
        }
        panic!("the replica never became a primary ready for an engine");
    }

    /// Appends `payloads` through `log` and gives the batch to the replica,
    /// whose write of it waits for the next step. Returns its last position.
    fn append(&mut self, log: &mut dyn Log, feed: &Feed, payloads: &[&[u8]]) -> Lsn {
        let mut records = Records::new();
        for p in payloads {
            records.push(p);
        }
        log.begin_append(&records).unwrap();
        let mut out = Vec::new();
        assert!(feed.submit(&mut self.replica, &mut out, &mut |_, _| {}));
        self.carry_out(out);
        self.replica.head()
    }
}

/// What a replay returned, and the records it gave.
type Replayed = (Result<(), LogError>, Vec<(Lsn, Vec<u8>)>);

fn replayed(log: &mut dyn Log, from: Lsn) -> Replayed {
    let mut seen = Vec::new();
    let result = log.replay(from, &mut |lsn, payload| {
        seen.push((lsn, payload.to_vec()));
        Ok(())
    });
    (result, seen)
}

#[test]
fn replay_reads_only_to_the_durable_point() {
    let mut g = Alone::new();
    g.ready();
    let start = g.replica.head();
    let (mut log, feed) = replicated_log(start, g.point.clone(), g.open(), 1 << 20);
    assert_eq!((log.last(), log.durable()), (start, start));

    // A batch the group commits.
    let first = g.append(&mut log, &feed, &[b"one"]);
    g.step();
    assert_eq!(g.replica.commit(), first);
    assert!(feed.settle(&g.replica));
    assert!(matches!(log.poll_append(), Some(Ok(lsn)) if lsn == first));
    assert_eq!((log.last(), log.durable()), (first, first));

    // A batch completed at a point past the commit point, as an append that
    // settles at the memory point is, while the replica's write of it waits.
    let second = g.append(&mut log, &feed, &[b"two", b"three"]);
    assert!(g.replica.commit() < second);
    assert!(feed.settle_at(&g.replica, second));
    assert!(matches!(log.poll_append(), Some(Ok(lsn)) if lsn == second));
    assert_eq!(log.last(), second);

    // Replay reads what is durable and stops there, without calling the
    // rest damaged.
    let (result, seen) = replayed(&mut log, start.next());
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(seen, vec![(first, b"one".to_vec())]);
    assert_eq!(
        log.durable(),
        first,
        "the group has not committed the batch"
    );

    // Once the group commits it, the durable point follows at the next
    // settle, with nothing in flight.
    g.step();
    assert_eq!(g.replica.commit(), second);
    assert!(!feed.settle(&g.replica));
    assert_eq!(log.durable(), second);
    let (result, seen) = replayed(&mut log, start.next());
    assert!(result.is_ok(), "{result:?}");
    let lsns: Vec<Lsn> = seen.iter().map(|(lsn, _)| *lsn).collect();
    assert_eq!(lsns, vec![first, Lsn(first.0 + 1), second]);
}

// ---- answers at the memory point

fn replicated(through: u64) -> Release {
    Release {
        promise: Promise::Replicated,
        durable_through: Lsn(through),
    }
}

fn answer(lsn: u64, balance: u64) -> Out {
    Outcome::Answer {
        position: pos(lsn),
        answer: Answer(balance),
    }
}

#[test]
fn a_replicated_answer_is_released_at_the_memory_point_and_says_replicated() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    let a = Caller::key(b"a");
    e.command_with(1, &a, None, Command::Deposit(5), Promise::Replicated);
    assert!(
        released(&mut e).is_empty(),
        "nothing is released before its append completes"
    );
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(1), Lsn::ZERO));
    assert_eq!(released(&mut e), vec![(1, accepted(1, 5), replicated(0))]);

    // A read at the memory point, and a subscription made there, are
    // answered there too, and so is what is pushed to it.
    e.query_with(2, &a, None, Query::Balance, Promise::Replicated);
    e.subscribe_with(3, b"a", Promise::Replicated);
    assert_eq!(
        released(&mut e),
        vec![
            (2, answer(1, 5), replicated(0)),
            (
                3,
                Outcome::Subscribed {
                    mark: zr_core::Mark::whole(pos(1))
                },
                replicated(0)
            ),
        ]
    );
    e.command_with(4, &a, None, Command::Deposit(7), Promise::Replicated);
    run(&mut e);
    let out = released(&mut e);
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!(out[0], (4, accepted(2, 12), replicated(0)));
    assert!(
        matches!(&out[1], (3, Outcome::Push { place, .. }, r) if place.position() == pos(2) && *r == replicated(0)),
        "{out:?}"
    );
}

#[test]
fn an_answer_released_by_the_durable_point_first_says_durable() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    let a = Caller::key(b"a");
    log.hold(true);
    e.command_with(1, &a, None, Command::Deposit(5), Promise::Replicated);
    run(&mut e);
    assert_eq!(log.appends(), 1);
    assert_eq!(e.settled(), Lsn::ZERO, "the append has not completed");
    assert!(released(&mut e).is_empty());

    // The durable point passes the completion the engine has not collected.
    log.make_durable(1);
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn::ZERO, Lsn(1)));
    assert_eq!(released(&mut e), vec![(1, accepted(1, 5), durable(1))]);
    log.hold(false);
    run(&mut e);
    assert_eq!(e.settled(), Lsn(1));
    assert!(e.is_idle());

    // Both points reached in the same advance.
    e.command_with(2, &a, None, Command::Deposit(7), Promise::Replicated);
    assert!(e.tick(), "the append begins");
    log.make_durable(2);
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(2), Lsn(2)));
    assert_eq!(released(&mut e), vec![(2, accepted(2, 12), durable(2))]);
}

#[test]
fn a_repeat_is_answered_under_its_own_promise() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    let a = Caller::key(b"a");
    let idem = Some(IdemKey(7));
    let repeat = || Outcome::Accepted {
        position: pos(1),
        reply: Balance(5),
        duplicate: true,
    };
    e.command(1, &a, idem, Command::Deposit(5));
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(1), Lsn::ZERO));
    assert!(released(&mut e).is_empty());

    // The first command's record is held in memory: a repeat that asks for
    // no more is answered at once, and one that asks for durable waits.
    e.command_with(2, &a, idem, Command::Deposit(5), Promise::Replicated);
    e.command_with(3, &a, idem, Command::Deposit(5), Promise::Durable);
    assert_eq!(released(&mut e), vec![(2, repeat(), replicated(0))]);

    log.make_durable(1);
    run(&mut e);
    assert_eq!(
        released(&mut e),
        vec![(1, accepted(1, 5), durable(1)), (3, repeat(), durable(1))]
    );

    // Once the record is durable, a repeat is durable whatever it asked.
    e.command_with(4, &a, idem, Command::Deposit(5), Promise::Replicated);
    e.command(5, &a, idem, Command::Deposit(5));
    assert_eq!(
        released(&mut e),
        vec![(4, repeat(), durable(1)), (5, repeat(), durable(1))]
    );
    assert_eq!(e.assigned(), Lsn(1), "no repeat wrote a record");
}

#[test]
fn with_the_mode_off_a_request_for_replicated_is_answered_durably() {
    // A log of one point: its appends complete once they are durable.
    let mem = MemLog::new();
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(mem.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let a = Caller::key(b"a");
    e.subscribe_with(1, b"a", Promise::Replicated);
    e.command_with(
        2,
        &a,
        Some(IdemKey(3)),
        Command::Deposit(5),
        Promise::Replicated,
    );
    e.query_with(3, &a, None, Query::Balance, Promise::Replicated);
    e.subscribe_after_with(4, b"a", pos(0), Promise::Replicated);
    run(&mut e);
    e.command_with(
        5,
        &a,
        Some(IdemKey(3)),
        Command::Deposit(5),
        Promise::Replicated,
    );
    let out = released(&mut e);
    let tokens: Vec<u64> = out.iter().map(|o| o.0).collect();
    assert_eq!(tokens, vec![5, 1, 2, 1, 3, 4], "{out:?}");
    for (token, _, release) in &out {
        assert_eq!(*release, durable(1), "{token}");
    }
}

#[test]
fn at_a_stop_a_replicated_answer_the_memory_point_covered_is_released_as_replicated() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    e.command_with(
        1,
        &Caller::key(b"a"),
        None,
        Command::Deposit(5),
        Promise::Durable,
    );
    e.command_with(
        2,
        &Caller::key(b"b"),
        None,
        Command::Deposit(7),
        Promise::Replicated,
    );
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(2), Lsn::ZERO));

    // One more, whose append has not completed when the engine steps down.
    log.hold(true);
    e.command_with(
        3,
        &Caller::key(b"c"),
        None,
        Command::Deposit(9),
        Promise::Replicated,
    );
    assert!(e.tick());
    assert_eq!(log.appends(), 2);
    e.step_down(Some(1));

    let out = released(&mut e);
    let tokens: Vec<u64> = out.iter().map(|o| o.0).collect();
    assert_eq!(tokens, vec![1, 2, 3], "{out:?}");
    assert!(refused(&out[0].1, RefusalCode::NotLeader), "{out:?}");
    assert_eq!(out[0].2, durable(0));
    assert_eq!(out[1].1, accepted(2, 7));
    assert_eq!(out[1].2, replicated(0), "held in memory, it says so");
    assert!(refused(&out[2].1, RefusalCode::NotLeader), "{out:?}");
    assert_eq!(out[2].2, durable(0));
}

#[test]
fn end_subscriptions_holds_each_notice_at_its_subscriptions_point() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    e.subscribe_with(1, b"a", Promise::Durable);
    e.subscribe_with(2, b"a", Promise::Replicated);
    assert_eq!(released(&mut e).len(), 2);
    e.command_with(
        3,
        &Caller::key(b"b"),
        None,
        Command::Deposit(5),
        Promise::Replicated,
    );
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(1), Lsn::ZERO));

    e.end_subscriptions(Refusal::new(RefusalCode::Stopped, "the partition moves"));
    let out = released(&mut e);
    let tokens: Vec<u64> = out.iter().map(|o| o.0).collect();
    assert_eq!(
        tokens,
        vec![3, 2],
        "the notice of the subscription made at the memory point is released there: {out:?}"
    );
    assert!(
        matches!(&out[1], (2, Outcome::Ended { refusal, .. }, r) if refusal.code == RefusalCode::Stopped && *r == replicated(0)),
        "{out:?}"
    );

    log.make_durable(1);
    run(&mut e);
    let out = released(&mut e);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(
        matches!(&out[0], (1, Outcome::Ended { .. }, r) if *r == durable(1)),
        "{out:?}"
    );
    assert!(e.is_idle());
}

// ---- the three queues

#[test]
fn the_engine_appends_the_next_batch_once_the_memory_point_covers_the_last() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    run(&mut e);
    assert_eq!(
        (e.settled(), e.durable(), log.appends()),
        (Lsn(1), Lsn::ZERO, 1)
    );

    // The next batch goes once the last has completed, durable or not.
    log.hold(true);
    deposit(&mut e, 2, b"a", 7);
    assert!(e.tick());
    assert_eq!(log.appends(), 2);
    // One append at a time.
    deposit(&mut e, 3, b"a", 1);
    run(&mut e);
    assert_eq!(log.appends(), 2);
    log.hold(false);
    run(&mut e);
    assert_eq!(
        (log.appends(), e.settled(), e.durable()),
        (3, Lsn(3), Lsn::ZERO)
    );
    assert!(released(&mut e).is_empty());

    log.make_durable(3);
    run(&mut e);
    assert_eq!(
        released(&mut e),
        vec![
            (1, accepted(1, 5), durable(3)),
            (2, accepted(2, 12), durable(3)),
            (3, accepted(3, 13), durable(3)),
        ]
    );
}

#[test]
fn a_replicated_answer_is_not_held_behind_an_earlier_durable_one() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    let a = Caller::key(b"a");
    deposit(&mut e, 1, b"a", 5);
    e.command_with(
        2,
        &Caller::key(b"b"),
        None,
        Command::Deposit(7),
        Promise::Replicated,
    );
    e.query(3, &a, None, Query::Balance);
    e.query_with(4, &a, None, Query::Balance, Promise::Replicated);
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(2), Lsn::ZERO));
    assert_eq!(
        released(&mut e),
        vec![
            (2, accepted(2, 7), replicated(0)),
            (4, answer(2, 5), replicated(0)),
        ]
    );

    log.make_durable(2);
    run(&mut e);
    assert_eq!(
        released(&mut e),
        vec![
            (1, accepted(1, 5), durable(2)),
            (3, answer(2, 5), durable(2)),
        ]
    );
}

/// What a test compares of an outcome for a subscriber.
fn item(outcome: &Out) -> (u64, Vec<u8>) {
    match outcome {
        Outcome::Push { place, body, .. } => (place.lsn().0, body.to_vec()),
        Outcome::Unsubscribed => (0, b"unsubscribed".to_vec()),
        other => panic!("not an item for a subscriber: {other:?}"),
    }
}

#[test]
fn a_subscribers_items_stay_in_one_queue_and_in_order() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    e.subscribe_with(10, b"a", Promise::Replicated);
    e.subscribe(11, b"a");
    assert_eq!(released(&mut e).len(), 2);

    // Items for both, from requests made with either promise.
    let a = Caller::key(b"a");
    e.command(1, &a, None, Command::Deposit(1));
    e.command_with(2, &a, None, Command::Deposit(2), Promise::Replicated);
    e.signal(3, b"a", Bytes::from_static(b"hello"));
    e.unsubscribe(10, b"a");
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(2), Lsn::ZERO));
    let mut out = released(&mut e);
    for (token, outcome, release) in &out {
        assert!(
            ![1, 3, 11].contains(token),
            "released before the durable point: {token} {outcome:?}"
        );
        assert_eq!(*release, replicated(0), "{token}");
    }

    log.make_durable(2);
    run(&mut e);
    let later = released(&mut e);
    for (token, outcome, release) in &later {
        assert_eq!(*release, durable(2), "{token} {outcome:?}");
    }
    out.extend(later);
    let of = |token: u64| -> Vec<(u64, Vec<u8>)> {
        out.iter()
            .filter(|o| o.0 == token)
            .map(|o| item(&o.1))
            .collect()
    };
    let pushes = vec![
        (1, b"deposited 1".to_vec()),
        (2, b"deposited 2".to_vec()),
        (2, b"hello".to_vec()),
    ];
    let mut then_unsubscribed = pushes.clone();
    then_unsubscribed.push((0, b"unsubscribed".to_vec()));
    assert_eq!(of(10), then_unsubscribed);
    assert_eq!(of(11), pushes);
}

#[test]
fn the_settled_queue_releases_at_the_higher_of_settled_and_durable() {
    let log = TwoPoints::default();
    let mut e = open(&log);
    let a = Caller::key(b"a");
    e.command_with(1, &a, None, Command::Deposit(5), Promise::Replicated);
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(1), Lsn::ZERO));
    assert_eq!(released(&mut e), vec![(1, accepted(1, 5), replicated(0))]);

    // The next append has not completed, and the durable point passes it.
    log.hold(true);
    e.command_with(2, &a, None, Command::Deposit(7), Promise::Replicated);
    e.command(3, &a, None, Command::Deposit(1));
    e.query_with(4, &a, None, Query::Balance, Promise::Replicated);
    run(&mut e);
    assert_eq!(e.settled(), Lsn(1));
    assert!(released(&mut e).is_empty());
    log.make_durable(3);
    run(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(1), Lsn(3)));
    assert_eq!(
        released(&mut e),
        vec![
            (2, accepted(2, 12), durable(3)),
            (3, accepted(3, 13), durable(3)),
            (4, answer(3, 13), durable(3)),
        ]
    );
    log.hold(false);
    run(&mut e);
    assert_eq!(e.settled(), Lsn(3));
    assert!(e.is_idle());
}
