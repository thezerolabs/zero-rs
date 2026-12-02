//! A record the log cannot read back is refused, and nothing of it is stored.
//!
//! One longer than the log's format can hold is refused `TooLarge`, in a
//! debug build as in a release build: writing it neither panics nor cuts a
//! length short. The test of it holds about 512 MiB at once, the fact and the
//! record it would go in.
//!
//! One whose fact the application encoded by taking away bytes the record
//! held before the fact is refused `Internal`, whether the encoder leaves the
//! record shorter than it found it or writes more in their place.

use std::sync::Arc;

use zr_core::{
    App, ApplyCtx, CodecError, DecideCtx, IdemKey, Lsn, PartitionId, Position, QueryCtx,
    RefusalCode,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Balance, Command, Ledger};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};

/// A command whose fact [`Cutter`] encodes by cutting six bytes off the
/// record it is written into, so that the record ends before the fact began.
const CUT: u64 = 1_000_001;
/// A command whose fact [`Cutter`] encodes by clearing the record and writing
/// more bytes than it held.
const CLEARED: u64 = 1_000_002;
/// A command that [`Cutter`] records as two facts, a good one and then one
/// encoded as [`CUT`]'s is.
const SECOND_CUT: u64 = 1_000_003;

/// An application that adds up what it is sent, and encodes some facts as an
/// encoder must not: by taking away bytes that were in `out` before it.
struct Cutter;

impl App for Cutter {
    type Command = u64;
    type Query = ();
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
        if *command == SECOND_CUT {
            facts.push(5);
            facts.push(CUT);
        } else {
            facts.push(*command);
        }
        Ok(state + facts.iter().sum::<u64>())
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        *state += fact;
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn encode_fact(&self, fact: &u64, out: &mut Vec<u8>) {
        match *fact {
            CUT => out.truncate(out.len() - 6),
            CLEARED => {
                out.clear();
                out.extend_from_slice(&[0xAB; 64]);
            }
            _ => out.extend_from_slice(&fact.to_le_bytes()),
        }
    }

    fn decode_fact(&self, bytes: &[u8]) -> Result<u64, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| CodecError::new("not eight bytes"))
    }

    fn encode_reply(&self, reply: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(&self, bytes: &[u8]) -> Result<u64, CodecError> {
        self.decode_fact(bytes)
    }
}

type Cut = Engine<Cutter, u64, ()>;

fn open(log: &MemLog) -> Cut {
    Engine::open(
        Arc::new(Cutter),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .expect("the log reads to its end")
}

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle(e: &mut Cut) -> Vec<(u64, Outcome<Cutter>)> {
    let mut out = Vec::new();
    for _ in 0..1000 {
        e.tick();
        out.extend(std::iter::from_fn(|| e.next_outcome()));
        if e.is_idle() {
            break;
        }
    }
    out
}

fn accepted(lsn: u64, reply: u64) -> Outcome<Cutter> {
    Outcome::Accepted {
        position: Position {
            partition: 0,
            lsn: Lsn(lsn),
        },
        reply,
        duplicate: false,
    }
}

/// Takes the outcome the engine gives at once for `token`, and checks that
/// it is a refusal `Internal`.
fn refused_internal(e: &mut Cut, token: u64) {
    let (to, outcome) = e.next_outcome().expect("the command is answered at once");
    assert_eq!(to, token);
    let refusal = outcome.refusal().expect("the command is refused");
    assert_eq!(refusal.code, RefusalCode::Internal, "{refusal:?}");
}

/// Sends `bad` after a good command and checks that it is refused `Internal`
/// with nothing of it stored or applied, that its idempotency key is not used
/// up, that a good command after it commits, and that the log then reads to
/// its end.
fn refused_with_nothing_stored(bad: u64) {
    let log = MemLog::new();
    let mut e = open(&log);
    e.command(1, &Caller::key(b"a"), Some(IdemKey(1)), 3);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 3))]);
    let (payloads, appends) = (log.payloads(), log.appends());

    e.command(2, &Caller::key(b"a"), Some(IdemKey(2)), bad);
    refused_internal(&mut e, 2);
    assert_eq!(settle(&mut e), vec![]);
    assert_eq!(
        log.payloads(),
        payloads,
        "nothing of the command is in the log"
    );
    assert_eq!(log.appends(), appends);
    assert_eq!(e.assigned(), Lsn(1), "no position was given to it");
    assert_eq!(e.core().applied(), Lsn(1), "nothing of it was applied");
    assert_eq!(*e.state(), 3);

    e.command(3, &Caller::key(b"a"), Some(IdemKey(2)), 4);
    assert_eq!(settle(&mut e), vec![(3, accepted(2, 7))]);

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(2));
    assert_eq!(again.core().applied(), Lsn(2));
    assert_eq!(*again.state(), 7);
}

#[test]
fn a_fact_encoder_that_cuts_its_record_short_gets_internal_and_nothing_is_stored() {
    refused_with_nothing_stored(CUT);
}

#[test]
fn a_fact_encoder_that_clears_its_record_and_writes_more_than_it_held_gets_internal() {
    refused_with_nothing_stored(CLEARED);
}

#[test]
fn a_record_whose_second_fact_cuts_it_short_gets_internal_and_its_first_fact_is_not_applied() {
    refused_with_nothing_stored(SECOND_CUT);
}

/// Each command of a batch is encoded and checked on its own, and added to
/// the batch only once it is whole, so a command refused in the middle of a
/// batch leaves the others as they would be without it.
#[test]
fn a_command_refused_in_the_middle_of_a_batch_leaves_the_commands_around_it_committed() {
    let log = MemLog::new();
    let mut e = open(&log);
    let appends = log.appends();
    e.command(1, &Caller::key(b"a"), None, 3);
    e.command(2, &Caller::key(b"b"), None, CUT);
    e.command(3, &Caller::key(b"a"), None, 4);
    refused_internal(&mut e, 2);
    assert_eq!(
        settle(&mut e),
        vec![(1, accepted(1, 3)), (3, accepted(2, 7))]
    );
    assert_eq!(log.appends(), appends + 1, "the three were in one batch");
    assert_eq!(log.payloads().len(), 2);

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(2));
    assert_eq!(*again.state(), 7);
}

#[test]
fn a_command_whose_fact_is_longer_than_any_record_is_refused_too_large() {
    let log = MemLog::new();
    let mut e: Engine<Ledger, u64, ()> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    // The fact encodes to 2^28 bytes, so its length does not fit in the four
    // bytes the record has for it, and the record is longer than any.
    e.command(
        1,
        &Caller::key(b"a"),
        Some(IdemKey(4)),
        Command::Pad((1 << 28) - 1),
    );
    let (token, outcome) = e.next_outcome().expect("the command is answered at once");
    assert_eq!(token, 1);
    let refusal = outcome.refusal().expect("the command is refused");
    assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
    assert!(e.next_outcome().is_none());
    assert_eq!(e.assigned(), Lsn(0), "nothing was recorded");
    assert!(e.is_idle());

    // The key was not used up, and the engine carries on.
    e.command(2, &Caller::key(b"a"), Some(IdemKey(4)), Command::Deposit(5));
    let mut out = Vec::new();
    for _ in 0..1000 {
        e.tick();
        out.extend(std::iter::from_fn(|| e.next_outcome()));
        if e.is_idle() {
            break;
        }
    }
    assert_eq!(
        out,
        vec![(
            2,
            Outcome::Accepted {
                position: Position {
                    partition: 0,
                    lsn: Lsn(1),
                },
                reply: Balance(5),
                duplicate: false,
            }
        )]
    );
}
