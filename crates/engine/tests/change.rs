//! A change of the members of a partition's replication group goes into the
//! log as a group record, alone in a batch of its own and in its place among
//! the records. What was decided before it is written first, without
//! waiting for more commands; what is decided after it waits until it is
//! durable; and each of those batches is in flight with its own last
//! position. A change that is refused leaves the partition, the engine and
//! the log as they were.
//!
//! The log here is a double that takes a group record as the log of a
//! replication group's member does, shows every append it was asked to
//! begin, and ends each one when and how the test says.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::record::{GROUP_BODY_MAX, GROUP_RECORD_MAX, RecordView, put_group_record};
use zr_core::{
    App, CodecCtx, Committed, DecodeOutcome, Hooks, Log, LogError, LogReader, Lsn, PartitionId,
    Position, Records, Refusal, RefusalCode, Sink, SinkError, Timestamp,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Answer, Balance, Command, Fact, Ledger, Query, State};

use zero_rs_engine::{Caller, Engine, EngineConfig, Follower, Outcome, POISONED, SinkFollower};

type Out = Outcome<Ledger>;
type E<H = ()> = Engine<Ledger, u64, H>;

/// The time an engine of these tests is first given.
const START: u64 = 1_000_000_000;

// ---- the log

/// What one append was asked to hold.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Wrote {
    /// The records of a batch, begun with `begin_append`.
    Batch(Vec<Vec<u8>>),
    /// One group record alone, begun with `begin_change`.
    Change(Vec<u8>),
}

/// A way for the log to fail.
#[derive(Clone, Copy, Debug)]
enum Fail {
    /// Its replica is no longer the primary: it learned of view 9, whose
    /// primary is replica 2.
    SteppedDown,
    /// The disk failed.
    Io,
}

impl Fail {
    fn error(self) -> LogError {
        match self {
            Fail::SteppedDown => LogError::SteppedDown {
                view: 9,
                leader: Some(2),
            },
            Fail::Io => LogError::Io(std::io::Error::other("the disk is gone")),
        }
    }
}

struct Inner {
    /// The position before the first record of the log.
    base: u64,
    /// The durable records, in order.
    records: Vec<Vec<u8>>,
    /// Every append begun, in order.
    wrote: Vec<Wrote>,
    /// The records of the append in flight.
    flying: Option<Vec<Vec<u8>>>,
    /// Whether an append stays in flight until the test ends it.
    hold: bool,
    /// Whether the append in flight has ended.
    ended: bool,
    /// How the next group record fails as its append begins.
    fail_change: Option<Fail>,
    /// How the append in flight ends, if not well.
    fail_end: Option<Fail>,
    /// The most bytes of a batch, as `Records::framed_len` counts them.
    max_batch: usize,
    /// Whether the log says that its appends wait for a shared full flush.
    shares: bool,
}

/// The log of a member of a replication group, as far as an engine can
/// tell: it takes a group record, alone, as an append of its own. Every
/// handle is on the same log.
#[derive(Clone)]
struct GroupLog(Arc<Mutex<Inner>>);

impl GroupLog {
    /// An empty log.
    fn new() -> GroupLog {
        GroupLog::after(0)
    }

    /// An empty log whose first record will be at `base + 1`.
    fn after(base: u64) -> GroupLog {
        GroupLog(Arc::new(Mutex::new(Inner {
            base,
            records: Vec::new(),
            wrote: Vec::new(),
            flying: None,
            hold: false,
            ended: false,
            fail_change: None,
            fail_end: None,
            max_batch: 1 << 30,
            shares: false,
        })))
    }

    /// The log, taking batches of at most `max` bytes.
    fn with_max_batch(self, max: usize) -> GroupLog {
        self.lock().max_batch = max;
        self
    }

    /// The log, saying that its appends wait for a shared full flush.
    fn sharing_full_flushes(self) -> GroupLog {
        self.lock().shares = true;
        self
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap()
    }

    /// While on, an append stays in flight until [`GroupLog::land`].
    fn hold(&self, on: bool) {
        self.lock().hold = on;
    }

    /// Ends the append in flight: the next `poll_append` gives its outcome.
    fn land(&self) {
        let mut inner = self.lock();
        assert!(inner.flying.is_some(), "no append is in flight");
        inner.ended = true;
    }

    /// Makes the next group record fail as its append begins.
    fn fail_change(&self, fail: Fail) {
        self.lock().fail_change = Some(fail);
    }

    /// Makes the append in flight fail when it ends.
    fn fail_end(&self, fail: Fail) {
        self.lock().fail_end = Some(fail);
    }

    /// Every append begun so far, in order.
    fn wrote(&self) -> Vec<Wrote> {
        self.lock().wrote.clone()
    }

    /// The durable records, in order.
    fn records(&self) -> Vec<Vec<u8>> {
        self.lock().records.clone()
    }

    /// Puts a record at the end of the log, as an earlier run left it.
    fn put(&self, record: &[u8]) {
        self.lock().records.push(record.to_vec());
    }

    /// Begins an append. A batch holds no group record, and a group record
    /// goes with nothing else: the engine is held to both.
    fn begin(&self, wrote: Wrote) -> Result<(), LogError> {
        let mut inner = self.lock();
        if inner.flying.is_some() {
            return Err(LogError::Busy);
        }
        let records = match &wrote {
            Wrote::Batch(records) => {
                assert!(!records.is_empty(), "an append of no records");
                for record in records {
                    let view = RecordView::parse(record).expect("a record of the engine's");
                    assert!(view.body.is_none(), "a group record in a batch of others");
                }
                records.clone()
            }
            Wrote::Change(record) => {
                let view = RecordView::parse(record).expect("a record of the engine's");
                assert!(view.body.is_some(), "not a group record");
                vec![record.clone()]
            }
        };
        let framed: usize = records.iter().map(|record| record.len() + 4).sum();
        assert!(
            framed <= inner.max_batch,
            "an append of {framed} bytes on a log that takes {}",
            inner.max_batch
        );
        inner.wrote.push(wrote);
        inner.flying = Some(records);
        inner.ended = !inner.hold;
        Ok(())
    }
}

impl Log for GroupLog {
    fn last(&self) -> Lsn {
        let inner = self.lock();
        Lsn(inner.base + inner.records.len() as u64)
    }

    fn first(&self) -> Lsn {
        Lsn(self.lock().base + 1)
    }

    fn max_batch(&self) -> usize {
        self.lock().max_batch
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.begin(Wrote::Batch(records.iter().map(<[u8]>::to_vec).collect()))
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        let fail = self.lock().fail_change.take();
        match fail {
            Some(fail) => Err(fail.error()),
            None => self.begin(Wrote::Change(record.to_vec())),
        }
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let mut inner = self.lock();
        if !inner.ended {
            return None;
        }
        let flying = inner.flying.take()?;
        inner.ended = false;
        if let Some(fail) = inner.fail_end.take() {
            return Some(Err(fail.error()));
        }
        inner.records.extend(flying);
        Some(Ok(Lsn(inner.base + inner.records.len() as u64)))
    }

    fn shares_full_flushes(&self) -> bool {
        self.lock().shares
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        let base = self.lock().base;
        for (index, record) in self.records().iter().enumerate() {
            let lsn = Lsn(base + 1 + index as u64);
            if lsn >= from {
                visit(lsn, record)?;
            }
        }
        Ok(())
    }

    fn release_before(&mut self, _: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(Reader(self.clone())))
    }
}

/// A reader of a [`GroupLog`].
struct Reader(GroupLog);

impl LogReader for Reader {
    fn last(&self) -> Lsn {
        Log::last(&self.0)
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let base = self.0.lock().base;
        let skip = from.0.saturating_sub(base + 1) as usize;
        let mut next = from;
        for record in self.0.records().iter().skip(skip).take(max) {
            visit(next, record)?;
            next = next.next();
        }
        Ok(next)
    }

    fn release_before(&mut self, _: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

// ---- what the tests share

/// An engine on `log`, given the time `START`.
fn open(log: &GroupLog) -> E {
    open_with(log, ())
}

/// An engine with these hooks on `log`, given the time `START`.
fn open_with<H: Hooks<Ledger>>(log: &GroupLog, hooks: H) -> E<H> {
    let mut e = Engine::open(
        Arc::new(Ledger),
        hooks,
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.set_time(Timestamp(START));
    e
}

/// Offers a deposit to the one account of these tests.
fn deposit<H: Hooks<Ledger>>(e: &mut E<H>, token: u64, amount: u64) {
    e.command(token, &Caller::key(b"a"), None, Command::Deposit(amount));
}

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

/// The outcome of a deposit whose record is at `lsn` and left `balance`.
fn accepted(lsn: u64, balance: u64) -> Out {
    Outcome::Accepted {
        position: pos(lsn),
        reply: Balance(balance),
        duplicate: false,
    }
}

/// Whether an outcome is a refusal that says the replica is not the primary
/// and names `leader`.
fn not_leader(outcome: &Out, leader: Option<u16>) -> bool {
    outcome
        .refusal()
        .is_some_and(|r| r.code == RefusalCode::NotLeader && r.leader == leader)
}

fn drain<H: Hooks<Ledger>>(e: &mut E<H>) -> Vec<(u64, Out)> {
    let mut out = Vec::new();
    while let Some(outcome) = e.next_outcome() {
        out.push(outcome);
    }
    out
}

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle<H: Hooks<Ledger>>(e: &mut E<H>) -> Vec<(u64, Out)> {
    let mut out = drain(e);
    for _ in 0..100 {
        e.tick();
        out.extend(drain(e));
        if e.is_idle() {
            return out;
        }
    }
    panic!("the engine never became idle");
}

/// Ends the append in flight and has the engine collect it.
fn land<H: Hooks<Ledger>>(log: &GroupLog, e: &mut E<H>) {
    log.land();
    assert!(e.tick(), "an append ended and the engine had nothing to do");
}

fn snapshot<H: Hooks<Ledger>>(e: &E<H>) -> Vec<u8> {
    let mut bytes = Vec::new();
    assert!(e.core().snapshot(&mut bytes));
    bytes
}

/// The body of a change, of `len` bytes. The engine does not read it.
fn body(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 249) as u8 + 1).collect()
}

/// The group record of a change with this body, made at the time `at`.
fn group_record(at: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    put_group_record(&mut out, Timestamp(at), body).unwrap();
    out
}

/// The amount of the deposit a record holds.
fn amount(record: &[u8]) -> u64 {
    let view = RecordView::parse(record).unwrap();
    assert_eq!(view.key, b"a");
    assert!(view.body.is_none());
    let facts: Vec<&[u8]> = view.facts().collect();
    assert_eq!(facts.len(), 1);
    let cctx = CodecCtx::new(
        0,
        view.key,
        Position {
            partition: 0,
            lsn: Lsn::ZERO,
        },
    );
    match Ledger.decode_fact(facts[0], &cctx).unwrap() {
        DecodeOutcome::Value(Fact::Deposited(amount)) => amount,
        other => panic!("not a deposit: {other:?}"),
    }
}

/// The amounts of the deposits of a batch, in order.
fn deposits(wrote: &Wrote) -> Vec<u64> {
    match wrote {
        Wrote::Batch(records) => records.iter().map(Vec::as_slice).map(amount).collect(),
        Wrote::Change(_) => panic!("a group record where a batch was expected"),
    }
}

/// Asks for a change that is to be refused, checks that nothing of the
/// partition, of the engine or of the log changed, and returns the refusal.
fn refused<H: Hooks<Ledger>>(e: &mut E<H>, log: &GroupLog, body: &[u8]) -> Refusal {
    let all = |e: &E<H>| {
        (
            snapshot(e),
            e.assigned(),
            e.durable(),
            e.is_idle(),
            e.is_appending(),
            e.stats().records,
            log.wrote(),
        )
    };
    let before = all(e);
    let refusal = e.change(body).expect_err("the change is refused");
    assert_eq!(all(e), before, "a refused change changed something");
    refusal
}

// ---- the order of the batches

#[test]
fn the_batch_set_aside_goes_first_then_the_record_alone_then_what_was_decided_after_it() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    // One append is in flight, and two commands are in the batch being
    // built behind it.
    deposit(&mut e, 1, 1);
    assert!(e.tick());
    deposit(&mut e, 2, 2);
    deposit(&mut e, 3, 3);
    e.tick();
    assert_eq!(e.assigned(), Lsn(3));

    // The change takes the next position, and what is decided after it the
    // positions above.
    e.set_time(Timestamp(START + 7));
    assert_eq!(e.change(b"members"), Ok(Lsn(4)));
    assert_eq!(e.assigned(), Lsn(4));
    deposit(&mut e, 4, 4);
    deposit(&mut e, 5, 5);
    e.tick();
    assert_eq!(e.assigned(), Lsn(6));
    // Nothing else begins while the first append is in flight.
    assert_eq!(log.wrote().len(), 1);
    assert!(drain(&mut e).is_empty());

    // It lands. The batch that was being built when the change came goes.
    land(&log, &mut e);
    assert_eq!(e.durable(), Lsn(1));
    assert_eq!(drain(&mut e), [(1, accepted(1, 1))]);
    assert_eq!(log.wrote().len(), 2);
    assert_eq!(deposits(&log.wrote()[1]), [2, 3]);

    // That one lands at its own last position, which is not the last one
    // given out. Its outcomes come out, and the group record goes alone.
    land(&log, &mut e);
    assert!(!e.is_stopped(), "{:?}", e.stop_reason());
    assert_eq!(e.durable(), Lsn(3));
    assert_eq!(drain(&mut e), [(2, accepted(2, 3)), (3, accepted(3, 6))]);
    assert_eq!(log.wrote().len(), 3);
    assert_eq!(
        log.wrote()[2],
        Wrote::Change(group_record(START + 7, b"members"))
    );

    // The record lands at its position. Only now does what was decided
    // after it go, and nothing of that has come out.
    land(&log, &mut e);
    assert!(!e.is_stopped(), "{:?}", e.stop_reason());
    assert_eq!(e.durable(), Lsn(4));
    assert!(drain(&mut e).is_empty());
    assert_eq!(log.wrote().len(), 4);
    assert_eq!(deposits(&log.wrote()[3]), [4, 5]);

    land(&log, &mut e);
    assert_eq!(e.durable(), Lsn(6));
    assert_eq!(drain(&mut e), [(4, accepted(5, 10)), (5, accepted(6, 15))]);
    assert!(e.is_idle());
    assert_eq!(log.wrote().len(), 4);
    assert_eq!((e.stats().batches, e.stats().records), (4, 6));

    // In the log the record is at its position among the others.
    let records = log.records();
    assert_eq!(records.len(), 6);
    assert_eq!(records[3], group_record(START + 7, b"members"));
    let others: Vec<u64> = [0, 1, 2, 4, 5]
        .iter()
        .map(|i| amount(&records[*i]))
        .collect();
    assert_eq!(others, [1, 2, 3, 4, 5]);
}

#[test]
fn a_change_on_an_idle_engine_is_written_alone_at_the_next_tick() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    assert!(e.is_idle());
    assert_eq!(e.change(b"m"), Ok(Lsn(1)));
    assert!(!e.is_idle(), "the record is to be written");
    assert!(!e.is_appending());
    assert!(log.wrote().is_empty(), "nothing is written before the tick");

    assert!(e.tick());
    assert!(e.is_appending());
    assert_eq!(log.wrote(), [Wrote::Change(group_record(START, b"m"))]);
    assert_eq!(e.durable(), Lsn(0));

    land(&log, &mut e);
    assert!(e.is_idle());
    assert_eq!((e.assigned(), e.durable()), (Lsn(1), Lsn(1)));
    assert_eq!((e.stats().batches, e.stats().records), (1, 1));
    // No batch was begun for the nothing there was before it and after it.
    assert!(!e.tick());
    assert_eq!(log.wrote().len(), 1);
    assert_eq!(log.records(), [group_record(START, b"m")]);
}

#[test]
fn a_read_asked_after_a_change_waits_until_the_record_is_durable() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    assert_eq!(e.change(b"m"), Ok(Lsn(1)));
    e.query(7, &Caller::key(b"a"), None, Query::Balance);
    assert!(e.tick());
    assert!(drain(&mut e).is_empty(), "the record is not durable");

    land(&log, &mut e);
    assert_eq!(
        drain(&mut e),
        [(
            7,
            Outcome::Answer {
                position: pos(1),
                answer: Answer(0)
            }
        )]
    );
    assert!(e.is_idle());
}

#[test]
fn the_batch_set_aside_goes_at_once_and_waits_for_no_more_commands() {
    // How long every append takes. The longest wait for more commands is a
    // sixteenth of it.
    const TOOK: u64 = 4_000_000;
    let log = GroupLog::new().sharing_full_flushes();
    log.hold(true);
    let mut e = open(&log);
    // Two appends of `TOOK` each, the second of three records.
    deposit(&mut e, 1, 1);
    assert!(e.tick(), "nothing waits before an append has been timed");
    for token in 2..=4 {
        deposit(&mut e, token, 1);
    }
    e.set_time(Timestamp(START + TOOK));
    land(&log, &mut e);
    assert!(e.is_appending() && !e.is_gathering());
    e.set_time(Timestamp(START + 2 * TOOK));
    land(&log, &mut e);
    assert_eq!(drain(&mut e).len(), 4);
    assert!(e.is_idle());

    // One command more waits for others, as it is fewer than the last
    // append carried.
    deposit(&mut e, 5, 1);
    assert!(!e.tick(), "nothing to do but wait");
    assert!(e.is_gathering() && !e.is_appending());
    assert_eq!(log.wrote().len(), 2);

    // A change ends the wait: at the same moment the batch goes.
    assert_eq!(e.change(b"m"), Ok(Lsn(6)));
    assert!(e.tick());
    assert!(e.is_appending() && !e.is_gathering());
    assert_eq!(log.wrote().len(), 3);
    assert_eq!(deposits(&log.wrote()[2]), [1]);

    // And the record goes when that batch has landed, with no wait either.
    e.set_time(Timestamp(START + 3 * TOOK));
    land(&log, &mut e);
    assert!(e.is_appending() && !e.is_gathering());
    assert_eq!(
        log.wrote()[3],
        Wrote::Change(group_record(START + 2 * TOOK, b"m"))
    );
    e.set_time(Timestamp(START + 4 * TOOK));
    land(&log, &mut e);
    assert_eq!(drain(&mut e), [(5, accepted(5, 5))]);
    assert!(e.is_idle());
    assert_eq!(e.durable(), Lsn(6));
    // The one wait there was did not run out.
    assert_eq!((e.stats().gathers, e.stats().gather_timeouts), (1, 0));
}

// ---- refusals

#[test]
fn a_second_change_is_refused_until_the_first_is_durable_and_changes_nothing() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    deposit(&mut e, 1, 1);
    assert!(e.tick());
    deposit(&mut e, 2, 2);
    assert_eq!(e.change(b"one"), Ok(Lsn(3)));

    // While the append before it is in flight, while the batch set aside
    // is, and while the record itself is.
    for flying in [Lsn(1), Lsn(2), Lsn(3)] {
        let refusal = refused(&mut e, &log, b"two");
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(
            refusal.retry_after_ms,
            EngineConfig::default().retry_after_ms
        );
        assert_eq!(
            refusal.detail,
            "an earlier change of the group's members is on its way to the log"
        );
        land(&log, &mut e);
        assert_eq!(e.durable(), flying);
    }

    // Once it is durable the next one is taken.
    assert_eq!(e.change(b"two"), Ok(Lsn(4)));
    assert!(e.tick());
    land(&log, &mut e);
    assert_eq!(
        log.wrote()[2..],
        [
            Wrote::Change(group_record(START, b"one")),
            Wrote::Change(group_record(START, b"two"))
        ]
    );
    assert_eq!(drain(&mut e).len(), 2);
    assert!(e.is_idle());
}

#[test]
fn a_body_that_is_empty_or_too_long_is_refused_and_changes_nothing() {
    let log = GroupLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, 1);
    settle(&mut e);
    for len in [0, GROUP_BODY_MAX + 1, 70_000] {
        let refusal = refused(&mut e, &log, &body(len));
        assert_eq!(refusal.code, RefusalCode::BadMessage);
        assert_eq!(
            refusal.detail,
            format!("a group record with a body of {len} bytes, where it has from 1 to 6036")
        );
        assert!(!e.tick());
    }
    // The shortest and the longest are taken.
    assert_eq!(e.change(&body(1)), Ok(Lsn(2)));
    settle(&mut e);
    assert_eq!(e.change(&body(GROUP_BODY_MAX)), Ok(Lsn(3)));
    settle(&mut e);
    assert_eq!(e.durable(), Lsn(3));
    assert_eq!(log.records()[1], group_record(START, &body(1)));
    assert_eq!(log.records()[2], group_record(START, &body(GROUP_BODY_MAX)));
}

#[test]
fn an_engine_that_has_stopped_or_stepped_down_refuses_a_change() {
    let log = GroupLog::new();
    let mut e = open(&log);
    e.halt("for the test");
    let refusal = refused(&mut e, &log, b"m");
    assert_eq!(
        (refusal.code, refusal.detail.as_str()),
        (RefusalCode::Stopped, "for the test")
    );

    let log = GroupLog::new();
    let mut e = open(&log);
    e.step_down(Some(4));
    let refusal = refused(&mut e, &log, b"m");
    assert_eq!(
        (refusal.code, refusal.leader),
        (RefusalCode::NotLeader, Some(4))
    );
    assert!(log.wrote().is_empty());
}

/// Hooks that panic when they are given the first durable record.
struct Sour;

impl Hooks<Ledger> for Sour {
    const AFTER_COMMIT: bool = true;

    fn after_commit(&mut self, _lsn: Lsn, _key: &[u8], _facts: &[Fact]) {
        panic!("the hook has had enough");
    }
}

#[test]
fn a_change_is_the_first_thing_asked_of_an_engine_whose_hook_panicked_and_is_refused_by_name() {
    let log = GroupLog::new();
    let mut e = open_with(&log, Sour);
    deposit(&mut e, 1, 1);
    // The hook panics on the tick that finds the record durable, and the
    // panic reaches the driver.
    let panicked = catch_unwind(AssertUnwindSafe(|| {
        settle(&mut e);
    }));
    assert!(panicked.is_err(), "the hook was to panic");
    assert!(e.is_poisoned());
    assert!(!e.is_stopped(), "nothing has been asked of it since");

    let wrote = log.wrote();
    let assigned = e.assigned();
    let refusal = e.change(b"m").expect_err("the change is refused");
    assert_eq!(
        (refusal.code, refusal.detail.as_str()),
        (RefusalCode::Stopped, POISONED)
    );
    assert!(e.is_stopped());
    assert_eq!(e.assigned(), assigned);
    assert!(!e.tick());
    assert_eq!(log.wrote(), wrote, "nothing of the change reached the log");
}

/// The snapshot `bytes`, as if taken at `lsn`.
fn moved_to(mut bytes: Vec<u8>, lsn: u64) -> Vec<u8> {
    bytes[12..20].copy_from_slice(&lsn.to_le_bytes());
    let end = bytes.len() - 4;
    let crc = zr_base::crc32c(&bytes[..end]);
    bytes[end..].copy_from_slice(&crc.to_le_bytes());
    bytes
}

#[test]
fn no_group_record_takes_the_last_position_there_is() {
    // A log that ends one short of the last position there is, and the
    // snapshot of an empty partition that got that far.
    let short = moved_to(snapshot(&open(&GroupLog::new())), u64::MAX - 1);
    let log = GroupLog::after(u64::MAX - 1);
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.clone()),
        Some((Lsn(u64::MAX - 1), &short)),
        EngineConfig::default(),
    )
    .unwrap();
    assert_eq!(e.assigned(), Lsn(u64::MAX - 1));

    let refusal = refused(&mut e, &log, b"m");
    assert_eq!(
        (refusal.code, refusal.detail.as_str()),
        (
            RefusalCode::Internal,
            "the log has no position left for another record"
        )
    );
    assert!(e.is_idle() && !e.tick());
    assert!(log.wrote().is_empty());
}

#[test]
fn a_log_whose_batch_is_6052_bytes_takes_the_longest_change_and_one_of_6051_does_not() {
    let longest = body(GROUP_BODY_MAX);
    assert_eq!(GROUP_RECORD_MAX + 4, 6_052);

    let log = GroupLog::new().with_max_batch(6_052);
    let mut e = open(&log);
    assert_eq!(e.change(&longest), Ok(Lsn(1)));
    settle(&mut e);
    assert_eq!(e.durable(), Lsn(1));
    let wrote = log.wrote();
    let [Wrote::Change(record)] = &wrote[..] else {
        panic!("not one group record: {wrote:?}");
    };
    assert_eq!(record.len(), 6_048);
    let mut batch = Records::new();
    batch.push(record);
    assert_eq!(batch.framed_len(), 6_052);

    let log = GroupLog::new().with_max_batch(6_051);
    let mut e = open(&log);
    let refusal = refused(&mut e, &log, &longest);
    assert_eq!(refusal.code, RefusalCode::TooLarge);
    assert_eq!(
        refusal.detail,
        "the record would be 6052 bytes and the most is 6051"
    );
    assert!(e.is_idle() && !e.tick());
    // With one byte less it fits.
    assert_eq!(e.change(&body(GROUP_BODY_MAX - 1)), Ok(Lsn(1)));
    settle(&mut e);
    assert_eq!(e.durable(), Lsn(1));
}

// ---- the log fails, or the replica steps down

#[test]
fn a_log_whose_replica_stepped_down_before_the_record_began_steps_the_engine_down() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    deposit(&mut e, 1, 1);
    assert!(e.tick());
    assert_eq!(e.change(b"m"), Ok(Lsn(2)));
    deposit(&mut e, 2, 2);

    // The append in flight lands, and the log refuses the record.
    log.fail_change(Fail::SteppedDown);
    land(&log, &mut e);
    assert!(e.is_stopped());
    let out = drain(&mut e);
    assert_eq!(out.len(), 2, "{out:?}");
    // What was durable stands. What was decided after the record is
    // answered with where the primary is.
    assert!(out.contains(&(1, accepted(1, 1))), "{out:?}");
    assert!(
        out.iter()
            .any(|(token, o)| *token == 2 && not_leader(o, Some(2))),
        "{out:?}"
    );
    assert!(e.is_idle());
    assert_eq!(e.durable(), Lsn(1));
    assert_eq!(log.wrote().len(), 1, "the record never reached the log");

    // The change is gone with the stop: nothing more is asked of the log,
    // and a later change is answered as every message is.
    assert!(!e.tick());
    let refusal = refused(&mut e, &log, b"m");
    assert_eq!(
        (refusal.code, refusal.leader),
        (RefusalCode::NotLeader, Some(2))
    );
}

#[test]
fn a_log_whose_replica_steps_down_while_the_record_flies_steps_the_engine_down() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    assert_eq!(e.change(b"m"), Ok(Lsn(1)));
    deposit(&mut e, 1, 1);
    assert!(e.tick());
    assert_eq!(log.wrote(), [Wrote::Change(group_record(START, b"m"))]);

    log.fail_end(Fail::SteppedDown);
    land(&log, &mut e);
    assert!(e.is_stopped());
    let out = drain(&mut e);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].0 == 1 && not_leader(&out[0].1, Some(2)), "{out:?}");
    assert!(e.is_idle());
    assert_eq!(e.durable(), Lsn(0));

    // The batch decided after the record is never begun.
    assert!(!e.tick());
    assert_eq!(log.wrote().len(), 1);
    assert!(log.records().is_empty());
    let refusal = refused(&mut e, &log, b"m");
    assert_eq!(
        (refusal.code, refusal.leader),
        (RefusalCode::NotLeader, Some(2))
    );
}

#[test]
fn an_engine_stepped_down_by_its_driver_while_the_record_flies_drops_the_change() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    assert_eq!(e.change(b"m"), Ok(Lsn(1)));
    deposit(&mut e, 1, 1);
    assert!(e.tick());
    assert!(e.is_appending());

    e.step_down(Some(3));
    assert!(!e.is_appending());
    let out = drain(&mut e);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(out[0].0 == 1 && not_leader(&out[0].1, Some(3)), "{out:?}");
    assert!(e.is_idle());

    // The append the engine gave up ends. The engine does not look, and
    // begins nothing more.
    log.land();
    assert!(!e.tick());
    assert_eq!(log.wrote().len(), 1);
    let refusal = refused(&mut e, &log, b"m");
    assert_eq!(
        (refusal.code, refusal.leader),
        (RefusalCode::NotLeader, Some(3))
    );
}

#[test]
fn an_engine_stepped_down_while_the_batch_set_aside_flies_never_writes_the_record() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    deposit(&mut e, 1, 1);
    assert!(e.tick());
    deposit(&mut e, 2, 2);
    assert_eq!(e.change(b"m"), Ok(Lsn(3)));
    land(&log, &mut e);
    assert_eq!(log.wrote().len(), 2);
    assert_eq!(deposits(&log.wrote()[1]), [2]);

    e.step_down(None);
    let out = drain(&mut e);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(out.contains(&(1, accepted(1, 1))), "{out:?}");
    assert!(
        out.iter()
            .any(|(token, o)| *token == 2 && not_leader(o, None)),
        "{out:?}"
    );
    assert!(e.is_idle());
    log.land();
    assert!(!e.tick());
    assert_eq!(log.wrote().len(), 2, "the record never reached the log");
}

#[test]
fn a_write_of_the_record_that_fails_stops_the_engine() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open(&log);
    assert_eq!(e.change(b"m"), Ok(Lsn(1)));
    deposit(&mut e, 1, 1);
    assert!(e.tick());

    log.fail_end(Fail::Io);
    land(&log, &mut e);
    assert!(e.is_stopped());
    assert!(
        e.stop_reason()
            .is_some_and(|why| why.contains("the disk is gone")),
        "{:?}",
        e.stop_reason()
    );
    let out = drain(&mut e);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(
        out[0]
            .1
            .refusal()
            .is_some_and(|r| r.code == RefusalCode::Stopped),
        "{out:?}"
    );
    assert!(e.is_idle());
    let refusal = refused(&mut e, &log, b"m");
    assert_eq!(refusal.code, RefusalCode::Stopped);
}

#[test]
fn a_log_that_takes_no_group_record_stops_the_engine_when_the_record_is_to_be_written() {
    let log = MemLog::new();
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    deposit(&mut e, 1, 1);
    assert_eq!(settle(&mut e), [(1, accepted(1, 1))]);

    // The engine cannot tell before it asks the log.
    assert_eq!(e.change(b"m"), Ok(Lsn(2)));
    deposit(&mut e, 2, 2);
    assert!(e.tick());
    assert!(e.is_stopped());
    assert!(
        e.stop_reason()
            .is_some_and(|why| why.contains("this log takes no change of a group's members")),
        "{:?}",
        e.stop_reason()
    );
    let out = drain(&mut e);
    assert_eq!(out.len(), 1, "{out:?}");
    assert!(
        out[0]
            .1
            .refusal()
            .is_some_and(|r| r.code == RefusalCode::Stopped),
        "{out:?}"
    );
    // Nothing of the change or after it is in the log.
    assert_eq!(log.payloads().len(), 1);
    assert_eq!(amount(&log.payloads()[0]), 1);

    // The log itself refused and is not stopped: it takes the next batch.
    let mut handle = log.reopen();
    match handle.begin_change(&group_record(START, b"m")) {
        Err(LogError::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::Unsupported),
        other => panic!("the log answered {other:?}"),
    }
    let mut batch = Records::new();
    batch.push(&log.payloads()[0]);
    handle.begin_append(&batch).unwrap();
    assert!(matches!(handle.poll_append(), Some(Ok(Lsn(2)))));
    assert_eq!(log.payloads().len(), 2);
}

// ---- those who read the record

#[test]
fn a_partition_opened_on_a_log_that_holds_a_group_record_replays_it_and_changes_no_state() {
    let log = GroupLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, 5);
    settle(&mut e);
    e.set_time(Timestamp(START + 9));
    assert_eq!(e.change(&body(GROUP_BODY_MAX)), Ok(Lsn(2)));
    settle(&mut e);
    deposit(&mut e, 2, 6);
    settle(&mut e);
    assert_eq!(e.durable(), Lsn(3));
    assert_eq!(log.records().len(), 3);

    // Opened again, the partition is the same byte for byte, at the same
    // position, and goes on from there.
    let mut again: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    assert_eq!((again.assigned(), again.durable()), (Lsn(3), Lsn(3)));
    assert_eq!(snapshot(&again), snapshot(&e));
    assert_eq!(again.state().accounts.get(&b"a"[..]), Some(&11));
    deposit(&mut again, 3, 1);
    assert_eq!(settle(&mut again), [(3, accepted(4, 12))]);

    // The record alone moves the position and the time, and nothing else.
    let only = GroupLog::new();
    only.put(&group_record(START + 9, b"m"));
    let alone: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(only.clone()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    assert_eq!(alone.assigned(), Lsn(1));
    assert_eq!(alone.now(), Timestamp(START + 9));
    assert_eq!(*alone.state(), State::default());
}

/// Hooks that keep what they are given after each commit.
#[derive(Default)]
struct Audit {
    seen: Vec<(Lsn, Vec<u8>, Vec<Fact>)>,
}

impl Hooks<Ledger> for Audit {
    const AFTER_COMMIT: bool = true;

    fn after_commit(&mut self, lsn: Lsn, key: &[u8], facts: &[Fact]) {
        self.seen.push((lsn, key.to_vec(), facts.to_vec()));
    }
}

#[test]
fn the_hook_after_a_commit_is_given_the_group_record_in_its_place_with_no_key_and_no_facts() {
    let log = GroupLog::new();
    log.hold(true);
    let mut e = open_with(&log, Audit::default());
    deposit(&mut e, 1, 1);
    assert_eq!(e.change(b"m"), Ok(Lsn(2)));
    deposit(&mut e, 2, 2);
    assert!(e.tick());
    assert!(e.hooks().seen.is_empty());

    // What the hook is given in all: the deposit, the group record, and the
    // deposit decided after it.
    let all = [
        (Lsn(1), b"a".to_vec(), vec![Fact::Deposited(1)]),
        (Lsn(2), Vec::new(), Vec::new()),
        (Lsn(3), b"a".to_vec(), vec![Fact::Deposited(2)]),
    ];
    land(&log, &mut e);
    assert_eq!(e.hooks().seen, all[..1]);
    // Only once the record is durable, as for any other.
    land(&log, &mut e);
    assert_eq!(e.hooks().seen, all[..2]);
    land(&log, &mut e);
    assert_eq!(e.hooks().seen, all);
}

/// What a sink was delivered: each record's position, time and key, and how
/// many facts it had.
type Seen = Vec<(Lsn, Timestamp, Vec<u8>, usize)>;

/// A sink that keeps what it is delivered, and says it had got to `from`.
struct Collect {
    from: Lsn,
    seen: Arc<Mutex<Seen>>,
}

impl Sink for Collect {
    fn name(&self) -> &str {
        "collect"
    }

    fn position(&mut self, partition: PartitionId) -> Result<Lsn, SinkError> {
        assert_eq!(partition, 0);
        Ok(self.from)
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut seen = self.seen.lock().unwrap();
        for c in batch {
            assert_eq!(c.partition, 0);
            seen.push((c.lsn, c.at, c.key.to_vec(), c.facts.len()));
        }
        Ok(())
    }
}

/// What the follower of a sink that had got to `from` delivers from the
/// engine's log, and where the follower stands then.
fn delivered(e: &E, from: u64) -> (Seen, Lsn) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Collect {
        from: Lsn(from),
        seen: seen.clone(),
    };
    let mut follower = SinkFollower::new(0, Box::new(sink), e.reader().unwrap());
    while follower.step().unwrap() {}
    let seen = seen.lock().unwrap().clone();
    (seen, follower.settled())
}

#[test]
fn a_sink_is_delivered_the_group_record_at_its_position_with_its_time_no_key_and_no_facts() {
    let log = GroupLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, 1);
    settle(&mut e);
    e.set_time(Timestamp(START + 5));
    assert_eq!(e.change(b"members"), Ok(Lsn(2)));
    settle(&mut e);
    e.set_time(Timestamp(START + 8));
    deposit(&mut e, 2, 2);
    settle(&mut e);
    assert_eq!(e.durable(), Lsn(3));

    // Every position, in order, the record's among them.
    let first = (Lsn(1), Timestamp(START), b"a".to_vec(), 1);
    let record = (Lsn(2), Timestamp(START + 5), Vec::new(), 0);
    let last = (Lsn(3), Timestamp(START + 8), b"a".to_vec(), 1);
    assert_eq!(
        delivered(&e, 0),
        (vec![first, record.clone(), last.clone()], Lsn(3))
    );
    // A sink that had got to the position before the record is delivered
    // the record first.
    assert_eq!(delivered(&e, 1), (vec![record, last.clone()], Lsn(3)));
    assert_eq!(delivered(&e, 2), (vec![last], Lsn(3)));

    // And one whose log ends with the record is delivered it, and stands
    // at its position.
    let log = GroupLog::new();
    let mut e = open(&log);
    assert_eq!(e.change(b"members"), Ok(Lsn(1)));
    settle(&mut e);
    assert_eq!(
        delivered(&e, 0),
        (vec![(Lsn(1), Timestamp(START), Vec::new(), 0)], Lsn(1))
    );
}
