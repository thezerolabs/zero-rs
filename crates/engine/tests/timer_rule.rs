//! Where a due timer's record goes, and the least a log must take in one
//! append for every timer to be written.
//!
//! Due timers are written first into each new batch, right after the batch
//! before it goes to the log, so no command holds a due timer back beyond
//! the append in flight; the due timers ahead of it can, by one append for
//! each new batch they fill (the tests of `record_limit.rs`). A group record
//! goes to the log alone in a batch of its own, and the timers due when the
//! change comes lead the first batch begun after it: a timer that fires
//! while a change of members is pending has its record after the group
//! record. A change fires the timers due when it comes as a tick does, one
//! whose record is too large bare, and so runs the application: a panic of
//! it there leaves a poisoned engine and nothing of the change in the log.
//!
//! A timer can always be written as a record with no facts and no key, 28
//! bytes with its frame, so a log that takes fewer in one append is refused
//! at open, with the reason.
//!
//! The log here is a double that takes a group record as the log of a
//! replication group's member does, shows every append it was asked to
//! begin, and ends each one when the test says.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, MutexGuard};

use zr_core::record::{RecordView, RecordWriter};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Hooks, Log, LogError, LogReader,
    Lsn, PartitionId, Position, QueryCtx, Records, Timer, Timestamp,
};

use zero_rs_engine::{Caller, Engine, EngineConfig, EngineError, Outcome, POISONED};

/// The time an engine of these tests is first given.
const START: u64 = 1_000;

/// The command that sets the timers: one due at `START + 10` that leads to a
/// deposit of 4, and one due at `START + 30` that leads to a deposit of 5,
/// both under the key `t`.
const ARM: u64 = 1_000_001;
/// The command that sets one timer, due at `START + 10` under the key `t`,
/// that the application cannot handle: it panics in `on_timer`.
const ARM_BAD: u64 = 1_000_002;
/// The command that sets two timers due at `START + 10` whose records are
/// too large for a log that takes 1,024 bytes at once: one under the key
/// `t` that leads to [`BIG`], and one under [`HUGE_KEY`] that leads to a
/// deposit of 4.
const ARM_HUGE: u64 = 1_000_003;
/// A command whose fact [`Clock`] encodes as 2,000 bytes.
const BIG: u64 = 1_000_004;
/// A routing key too long for any record of a log that takes 1,024 bytes at
/// once.
const HUGE_KEY: [u8; 2000] = [b'k'; 2000];

// ---- the application

/// An application that adds up the deposits it is sent and sets timers for
/// [`ARM`], [`ARM_BAD`] and [`ARM_HUGE`].
struct Clock;

impl App for Clock {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = ();
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        state: &u64,
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, ()> {
        facts.push(*command);
        Ok(state + command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, ctx: &mut ApplyCtx<'_>) {
        // Each timer as its id, when it is due, its key, and what it leads
        // to in `on_timer`.
        let timers: &[(u64, u64, &[u8], u8)] = match *fact {
            ARM => &[(1, START + 10, b"t", 4), (2, START + 30, b"t", 5)],
            ARM_BAD => &[(3, START + 10, b"t", 0)],
            ARM_HUGE => &[(4, START + 10, b"t", 9), (5, START + 10, &HUGE_KEY, 4)],
            _ => {
                *state += fact;
                return;
            }
        };
        for &(id, due, key, leads_to) in timers {
            ctx.timers
                .set(Timer::new(id, Timestamp(due), key.to_vec(), vec![leads_to]));
        }
    }

    fn query(&self, _state: &u64, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn on_timer(&self, _state: &u64, timer: &Timer) -> Option<u64> {
        assert!(timer.payload[0] != 0, "a timer that cannot be handled");
        Some(match timer.payload[0] {
            9 => BIG,
            leads_to => u64::from(leads_to),
        })
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        if *fact == BIG {
            out.resize(out.len() + 2000, 0);
        } else {
            out.extend_from_slice(&fact.to_le_bytes());
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map(DecodeOutcome::Value)
            .map_err(|_| CodecError::new("not eight bytes"))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        self.decode_fact(bytes, ctx)
    }
}

// ---- the log

/// What one append was asked to hold.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Wrote {
    /// The records of a batch, begun with `begin_append`.
    Batch(Vec<Vec<u8>>),
    /// One group record alone, begun with `begin_change`.
    Change(Vec<u8>),
}

struct Inner {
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
    /// The most bytes of a batch, as `Records::framed_len` counts them.
    max_batch: usize,
}

/// The log of a member of a replication group, as far as an engine can
/// tell: it takes a group record, alone, as an append of its own. Every
/// handle is on the same log.
#[derive(Clone)]
struct GroupLog(Arc<Mutex<Inner>>);

impl GroupLog {
    fn new() -> GroupLog {
        GroupLog(Arc::new(Mutex::new(Inner {
            records: Vec::new(),
            wrote: Vec::new(),
            flying: None,
            hold: false,
            ended: false,
            max_batch: 1 << 30,
        })))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap()
    }

    /// Makes the log take at most `max` bytes in one append from the next
    /// engine opened on it.
    fn set_max_batch(&self, max: usize) {
        self.lock().max_batch = max;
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

    /// Every append begun so far, in order.
    fn wrote(&self) -> Vec<Wrote> {
        self.lock().wrote.clone()
    }

    /// The durable records, in order.
    fn records(&self) -> Vec<Vec<u8>> {
        self.lock().records.clone()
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
        Lsn(self.lock().records.len() as u64)
    }

    fn first(&self) -> Lsn {
        Lsn(1)
    }

    fn max_batch(&self) -> usize {
        self.lock().max_batch
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        self.begin(Wrote::Batch(records.iter().map(<[u8]>::to_vec).collect()))
    }

    fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
        self.begin(Wrote::Change(record.to_vec()))
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let mut inner = self.lock();
        if !inner.ended {
            return None;
        }
        let flying = inner.flying.take()?;
        inner.ended = false;
        inner.records.extend(flying);
        Some(Ok(Lsn(inner.records.len() as u64)))
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        for (index, record) in self.records().iter().enumerate() {
            let lsn = Lsn(1 + index as u64);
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
        let skip = from.0.saturating_sub(1) as usize;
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

type E = Engine<Clock, u64, ()>;

fn open(log: &GroupLog) -> Result<E, EngineError> {
    let mut e = Engine::open(
        Arc::new(Clock),
        (),
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )?;
    e.set_time(Timestamp(START));
    Ok(e)
}

fn drain(e: &mut E) -> Vec<(u64, Outcome<Clock>)> {
    std::iter::from_fn(|| e.next_outcome()).collect()
}

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle(e: &mut E) -> Vec<(u64, Outcome<Clock>)> {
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

fn accepted(lsn: u64, reply: u64) -> Outcome<Clock> {
    Outcome::Accepted {
        position: Position {
            partition: 0,
            lsn: Lsn(lsn),
        },
        reply,
        duplicate: false,
    }
}

/// What a record is, in a word: `group`, `timer <id>: <facts>`, or the
/// facts of a command.
fn what(record: &[u8]) -> String {
    let view = RecordView::parse(record).expect("the record reads back");
    if view.body.is_some() {
        return "group".into();
    }
    let facts: Vec<u64> = view
        .facts()
        .map(|f| u64::from_le_bytes(f.try_into().unwrap()))
        .collect();
    match view.timer {
        Some(id) => format!("timer {id}: {facts:?}"),
        None => format!("{facts:?}"),
    }
}

fn whats(records: &[Vec<u8>]) -> Vec<String> {
    records.iter().map(|r| what(r)).collect()
}

/// What each append held, in a word for each record.
fn appends(log: &GroupLog) -> Vec<Vec<String>> {
    log.wrote()
        .iter()
        .map(|wrote| match wrote {
            Wrote::Batch(records) => whats(records),
            Wrote::Change(record) => vec![what(record)],
        })
        .collect()
}

/// An engine on a new log whose timers of [`ARM`] are set, at `START`.
fn armed(log: &GroupLog) -> E {
    let mut e = open(log).unwrap();
    e.command(1, &Caller::key(b"t"), None, ARM);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, ARM))]);
    e
}

// ---- the tests

/// The timer due when the change comes leads the batch begun after the
/// group record, ahead of the command decided after the change; the timer
/// that falls due while the change is pending goes into the same batch. The
/// group record's batch holds it alone.
#[test]
fn a_timer_that_fires_while_a_change_is_pending_has_its_record_after_the_group_record() {
    let log = GroupLog::new();
    let mut e = armed(&log);
    log.hold(true);

    e.set_time(Timestamp(START + 20));
    e.command(2, &Caller::key(b"a"), None, 1);
    assert_eq!(e.change(b"members"), Ok(Lsn(3)));
    e.command(3, &Caller::key(b"a"), None, 2);
    e.tick();
    // The timer that falls due while the change is pending.
    e.set_time(Timestamp(START + 40));
    e.tick();
    for _ in 0..3 {
        log.land();
        e.tick();
    }
    let out = settle(&mut e);
    assert_eq!(out, vec![(2, accepted(2, 1)), (3, accepted(5, 7))]);

    assert_eq!(
        appends(&log),
        [
            vec![format!("[{ARM}]")],
            vec!["[1]".to_string()],
            vec!["group".to_string()],
            vec![
                "timer 1: [4]".to_string(),
                "[2]".to_string(),
                "timer 2: [5]".to_string()
            ],
        ]
    );
    assert_eq!(e.stats().timers_fired, 2);
    assert_eq!(*e.state(), 1 + 4 + 2 + 5);

    let again = open(&log).unwrap();
    assert_eq!(again.assigned(), Lsn(6));
    assert_eq!(*again.state(), 12);
    assert_eq!(again.next_timer(), None);
}

/// A timer due when the change comes is fired by the change itself, so the
/// application runs inside it: if it panics there, the engine is poisoned,
/// as when it panics inside a tick.
#[test]
fn an_application_that_panics_in_a_timer_fired_by_a_change_poisons_the_engine() {
    let log = GroupLog::new();
    let mut e = open(&log).unwrap();
    e.command(1, &Caller::key(b"t"), None, ARM_BAD);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, ARM_BAD))]);

    e.set_time(Timestamp(START + 20));
    let changed = catch_unwind(AssertUnwindSafe(|| e.change(b"members")));
    assert!(changed.is_err(), "the timer's panic came out of the change");
    assert!(e.is_poisoned());
    e.command(2, &Caller::key(b"a"), None, 1);
    let (token, outcome) = e.next_outcome().expect("the command is refused at once");
    assert_eq!(token, 2);
    let refusal = outcome.refusal().expect("the command is refused");
    assert!(refusal.detail.contains(POISONED), "{refusal:?}");
}

/// What an unwind out of a change leaves behind: a poisoned engine. The group
/// record had its position, and the command decided before the change was
/// set aside to go first; neither ever goes to the log. The next call stops
/// the engine and refuses what it held, and a later change is refused as the
/// engine has stopped. The log, opened again, holds what it held before the
/// change, and the timer is still due.
#[test]
fn an_unwind_out_of_a_change_leaves_a_poisoned_engine_and_nothing_of_the_change_in_the_log() {
    let log = GroupLog::new();
    let mut e = open(&log).unwrap();
    e.command(1, &Caller::key(b"t"), None, ARM_BAD);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, ARM_BAD))]);
    let wrote = log.wrote();

    e.set_time(Timestamp(START + 20));
    e.command(2, &Caller::key(b"a"), None, 7);
    let changed = catch_unwind(AssertUnwindSafe(|| e.change(b"members")));
    assert!(changed.is_err(), "the timer's panic came out of the change");
    assert!(e.is_poisoned());
    assert_eq!(e.assigned(), Lsn(3), "the group record had its position");

    // The next call stops the engine: the command set aside is refused, and
    // nothing more goes to the log.
    assert!(!e.tick());
    let out = drain(&mut e);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, 2);
    let refusal = out[0]
        .1
        .refusal()
        .expect("the command set aside is refused");
    assert!(refusal.detail.contains(POISONED), "{refusal:?}");
    assert!(e.is_stopped());
    let again = e
        .change(b"members")
        .expect_err("a stopped engine takes no change");
    assert!(again.detail.contains(POISONED), "{again:?}");
    assert_eq!(log.wrote(), wrote, "nothing of the change went to the log");

    let reopened = open(&log).unwrap();
    assert_eq!(reopened.assigned(), Lsn(1));
    assert_eq!(*reopened.state(), 0);
    assert_eq!(reopened.next_timer(), Some(Timestamp(START + 10)));
}

/// One record as the after-commit hook is shown it: its position, its key
/// and its number of facts.
type Shown = (u64, Vec<u8>, usize);

/// What the after-commit hook is shown, record by record.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<Shown>>>);

impl Hooks<Clock> for Seen {
    const AFTER_COMMIT: bool = true;

    fn after_commit(&mut self, lsn: Lsn, key: &[u8], facts: &[u64]) {
        self.0
            .lock()
            .unwrap()
            .push((lsn.0, key.to_vec(), facts.len()));
    }
}

/// A change fires the timers due when it comes, as a tick does, and one
/// whose record is too large is written bare there too: under its key, or
/// without it if the key alone is too large. The after-commit hook is shown
/// each record with the key it was written with.
#[test]
fn a_change_writes_a_too_large_timer_bare_and_the_hook_is_shown_the_key_it_was_written_with() {
    /// Ticks until the engine has nothing left to do, dropping what comes
    /// out.
    fn idle(e: &mut Engine<Clock, u64, Seen>) {
        for _ in 0..100 {
            e.tick();
            while e.next_outcome().is_some() {}
            if e.is_idle() {
                return;
            }
        }
        panic!("the engine never became idle");
    }

    let log = GroupLog::new();
    log.set_max_batch(1_024);
    let seen = Seen::default();
    let mut e: Engine<Clock, u64, Seen> = Engine::open(
        Arc::new(Clock),
        seen.clone(),
        Box::new(log.clone()),
        None,
        EngineConfig::default(),
    )
    .expect("a log of 1,024 bytes opens");
    e.set_time(Timestamp(START));
    e.command(1, &Caller::key(b"t"), None, ARM_HUGE);
    idle(&mut e);

    e.set_time(Timestamp(START + 20));
    assert_eq!(e.change(b"members"), Ok(Lsn(2)));
    let stats = e.stats();
    assert_eq!(
        (stats.timers_fired, stats.timers_dropped),
        (2, 2),
        "both timers were fired by the change"
    );
    assert_eq!(e.assigned(), Lsn(4));
    idle(&mut e);

    assert_eq!(
        appends(&log),
        [
            vec![format!("[{ARM_HUGE}]")],
            vec!["group".to_string()],
            vec!["timer 4: []".to_string(), "timer 5: []".to_string()],
        ]
    );
    let keys: Vec<Vec<u8>> = log
        .records()
        .iter()
        .map(|r| RecordView::parse(r).unwrap().key.to_vec())
        .collect();
    assert_eq!(keys[2..], [b"t".to_vec(), Vec::new()]);
    let shown: Vec<Shown> = seen
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|(lsn, _, _)| *lsn != 2)
        .cloned()
        .collect();
    assert_eq!(
        shown,
        [
            (1, b"t".to_vec(), 1),
            (3, b"t".to_vec(), 0),
            (4, Vec::new(), 0)
        ]
    );
}

/// The record of a timer with no facts and no key, with its frame.
fn bare_timer() -> usize {
    let mut record = Vec::new();
    RecordWriter::begin(&mut record, Timestamp(0), None, Some(0), b"", b"").finish();
    record.len() + 4
}

#[test]
fn a_log_that_takes_less_than_a_timers_record_with_no_facts_and_no_key_is_refused_at_open() {
    assert_eq!(bare_timer(), 28);
    let log = GroupLog::new();
    log.set_max_batch(27);
    let why = match open(&log) {
        Ok(_) => panic!("a log of 27 bytes was opened"),
        Err(e @ EngineError::LogTooSmall { takes, needs, .. }) => {
            assert_eq!((takes, needs), (27, 28));
            e.to_string()
        }
        Err(other) => panic!("refused for another reason: {other}"),
    };
    assert!(why.contains("27") && why.contains("28"), "{why}");
}

/// On a log that takes exactly that record in one append, a due timer is
/// written as it, and is counted as dropped.
#[test]
fn on_a_log_that_takes_just_a_timers_record_with_no_facts_and_no_key_every_timer_is_written() {
    let log = GroupLog::new();
    drop(armed(&log));
    log.set_max_batch(28);
    let mut e = open(&log).expect("a log of 28 bytes opens");
    e.set_time(Timestamp(START + 40));
    assert_eq!(settle(&mut e), vec![]);
    let stats = e.stats();
    assert_eq!((stats.timers_fired, stats.timers_dropped), (2, 2));
    assert_eq!(e.next_timer(), None);

    let records = log.records();
    assert_eq!(records.len(), 3);
    for (record, id) in records[1..].iter().zip([1, 2]) {
        assert_eq!(record.len() + 4, 28);
        let view = RecordView::parse(record).unwrap();
        assert_eq!(view.timer, Some(id));
        assert_eq!(view.key, b"");
        assert_eq!(view.fact_count(), 0);
    }
}
