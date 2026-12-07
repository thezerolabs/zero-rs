//! What a panic of the application leaves behind in an engine, driven by
//! hand as a partition thread drives it: who answers the request that was
//! being decided, and how many answers it gets.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use bytes::Bytes;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Lsn, PartitionId, QueryCtx,
    RefusalCode,
};
use zr_testkit::MemLog;

use zero_rs_engine::{Caller, Durability, Engine, EngineConfig, Outcome};

/// The command [`Touchy`] cannot decide.
const UNDECIDED: u64 = 13;
/// The command whose fact [`Touchy`] cannot publish.
const UNPUBLISHED: u64 = 19;
/// The command [`Touchy`] turns down.
const UNWANTED: u64 = 0;

/// An application that adds up what it is sent, and fails where its
/// commands tell it to.
struct Touchy;

impl App for Touchy {
    type Command = u64;
    type Query = u64;
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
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
        assert!(*command != UNDECIDED, "thirteen cannot be decided");
        if *command == UNWANTED {
            return Err(());
        }
        facts.push(*command);
        Ok(state + command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        *state += fact;
    }

    fn query(&self, state: &u64, query: &u64, _ctx: &QueryCtx<'_>) -> u64 {
        state + query
    }

    fn publish(&self, key: &[u8], fact: &u64, out: &mut zr_core::Publish<'_>) {
        assert!(*fact != UNPUBLISHED, "nineteen cannot be published");
        out.push(key, &fact.to_le_bytes());
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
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

type Out = Outcome<Touchy>;
type E = Engine<Touchy, u64>;

fn open(log: &MemLog, durability: Durability) -> E {
    let cfg = EngineConfig {
        durability,
        ..EngineConfig::default()
    };
    Engine::open(Arc::new(Touchy), (), Box::new(log.reopen()), None, cfg).unwrap()
}

fn drain(e: &mut E) -> Vec<(u64, Out)> {
    let mut out = Vec::new();
    while let Some(o) = e.next_outcome() {
        out.push(o);
    }
    out
}

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle(e: &mut E) -> Vec<(u64, Out)> {
    let mut out = drain(e);
    for _ in 0..1000 {
        e.tick();
        out.extend(drain(e));
        if e.is_idle() {
            return out;
        }
    }
    panic!("the engine never became idle");
}

/// Runs `f`, in which the application must panic, as a driver that guards
/// its calls into the engine does, and returns what the panic said.
fn panic_of(f: impl FnOnce()) -> String {
    let payload = catch_unwind(AssertUnwindSafe(f)).expect_err("the application was to panic");
    match payload.downcast_ref::<&str>() {
        Some(text) => (*text).to_string(),
        None => payload
            .downcast_ref::<String>()
            .cloned()
            .unwrap_or_default(),
    }
}

/// The answers among `out` for `token`.
fn answers(out: &[(u64, Out)], token: u64) -> Vec<&Out> {
    out.iter()
        .filter(|(t, o)| *t == token && o.is_answer())
        .map(|(_, o)| o)
        .collect()
}

fn refused(outcome: &Out, code: RefusalCode) -> bool {
    outcome.refusal().is_some_and(|r| r.code == code)
}

#[test]
fn a_request_whose_decision_panics_was_never_taken() {
    let log = MemLog::new();
    let mut e = open(&log, Durability::Strict);
    let before = e.taken();
    let said = panic_of(|| e.command(1, &Caller::key(b"a"), None, UNDECIDED));
    assert_eq!(said, "thirteen cannot be decided");
    assert_eq!(
        e.taken(),
        before,
        "the engine held nothing for the request when the application panicked"
    );
    e.halt("the application panicked");
    // The token went with the panic: the answer is the driver's to give.
    assert!(answers(&drain(&mut e), 1).is_empty());
}

#[test]
fn a_request_whose_publishing_panics_was_taken_and_gets_its_one_answer_from_the_engine() {
    let log = MemLog::new();
    let mut e = open(&log, Durability::Strict);
    // A subscriber, so that what is decided for the key is published.
    e.subscribe(9, b"a");
    assert_eq!(settle(&mut e).len(), 1);

    let before = e.taken();
    let said = panic_of(|| e.command(1, &Caller::key(b"a"), None, UNPUBLISHED));
    assert_eq!(said, "nineteen cannot be published");
    assert_eq!(
        e.taken(),
        before + 1,
        "the engine held the answer before the application panicked"
    );
    // Nothing has come out for it: its record is not durable. The driver
    // halts the engine before it asks it for anything, so that the reason
    // callers are told is the driver's. Asked first, the engine would have
    // stopped itself.
    assert!(e.is_poisoned());
    assert!(!e.is_stopped());

    e.halt("the application panicked");
    let out = drain(&mut e);
    let given = answers(&out, 1);
    assert_eq!(given.len(), 1, "{out:?}");
    // The record reached no log, and the caller is told what every caller
    // of an engine that stops is told.
    assert!(refused(given[0], RefusalCode::Stopped), "{out:?}");
    let ended = out
        .iter()
        .filter(|(t, o)| *t == 9 && matches!(o, Outcome::Ended { .. }))
        .count();
    assert_eq!(ended, 1, "{out:?}");
    assert!(drain(&mut e).is_empty());
}

#[test]
fn a_relaxed_engine_keeps_the_one_answer_it_held_when_publishing_panics() {
    let log = MemLog::new();
    let mut e = open(&log, Durability::Relaxed);
    e.subscribe(9, b"a");
    assert_eq!(settle(&mut e).len(), 1);

    let before = e.taken();
    panic_of(|| e.command(1, &Caller::key(b"a"), None, UNPUBLISHED));
    assert_eq!(e.taken(), before + 1);
    e.halt("the application panicked");
    let out = drain(&mut e);
    // A relaxed engine lets an answer go before its record is durable, and
    // a caller can be told of something that is then lost. The answer that
    // was free to go when the application panicked stays what it was, and
    // it is the only one.
    assert_eq!(answers(&out, 1).len(), 1, "{out:?}");
    assert!(
        matches!(answers(&out, 1)[0], Outcome::Accepted { .. }),
        "{out:?}"
    );
}

/// Checks that the engine has taken exactly one request more than `taken`
/// says, and counts it.
fn one_more(e: &E, taken: &mut u64, what: &str) {
    *taken += 1;
    assert_eq!(e.taken(), *taken, "{what}");
}

#[test]
fn every_request_counts_as_taken_once_the_engine_holds_its_answer() {
    let log = MemLog::new();
    let mut e = open(&log, Durability::Strict);
    let a = Caller::key(b"a");
    let mut taken = e.taken();

    e.command(1, &a, None, 5);
    one_more(&e, &mut taken, "a command that is accepted");
    e.command(2, &a, None, UNWANTED);
    one_more(&e, &mut taken, "a command that is rejected");
    e.query(3, &a, None, 1);
    one_more(&e, &mut taken, "a query");
    e.query(4, &a, Some(Lsn(99)), 1);
    one_more(&e, &mut taken, "a query that is refused");
    e.signal(5, b"a", Bytes::from_static(b"hi"));
    one_more(&e, &mut taken, "a signal");
    e.subscribe(6, b"a");
    one_more(&e, &mut taken, "a subscribe");
    e.unsubscribe(6, b"a");
    one_more(&e, &mut taken, "an unsubscribe");
    assert_eq!(settle(&mut e).len(), 7);

    // A subscription that resumes from the log, and an unsubscribe that
    // waits until its follower has stopped.
    e.subscribe_after(
        7,
        b"a",
        zr_core::Position {
            partition: 0,
            lsn: Lsn(0),
        },
    );
    one_more(&e, &mut taken, "a subscribe that resumes from the log");
    assert_eq!(settle(&mut e).len(), 1);
    assert!(e.take_catch_up().is_some());
    e.unsubscribe(7, b"a");
    one_more(&e, &mut taken, "an unsubscribe that waits for a follower");
    assert!(drain(&mut e).is_empty(), "it is answered later");

    // What gets no answer is not counted.
    e.drop_subscription(&8, b"a");
    assert_eq!(e.taken(), taken);

    e.halt("stopped by the test");
    assert_eq!(answers(&drain(&mut e), 7).len(), 1);
    e.command(9, &a, None, 5);
    one_more(&e, &mut taken, "a command that a stopped engine refuses");
}
