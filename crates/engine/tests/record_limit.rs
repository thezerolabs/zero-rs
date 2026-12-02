//! A record the log cannot read back is refused, and nothing of it is stored.
//!
//! One longer than the log's format can hold is refused `TooLarge`, in a
//! debug build as in a release build: writing it neither panics nor cuts a
//! length short. The test of it holds about 512 MiB at once, the fact and the
//! record it would go in.
//!
//! One whose fact the application encoded by taking away bytes the record
//! held before the fact is refused `Internal`, whether the encoder leaves the
//! record shorter than it found it or writes more in their place. A timer
//! that leads to such a record, or to one too large, is recorded as fired
//! with nothing else, under its key unless the key alone is too large. When
//! that record does not fit beside what the batch being built holds, the
//! timer keeps its key and fires on a later tick.

use std::sync::Arc;

use zr_core::record::RecordView;
use zr_core::{
    App, ApplyCtx, CodecError, DecideCtx, IdemKey, Lsn, PartitionId, Position, QueryCtx,
    RefusalCode, Timer, Timestamp,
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
/// A command whose fact [`Cutter`] applies by setting two timers under the
/// routing key `t`: the first, due at 100, leads to [`CUT`], and the second,
/// due at 200, to a deposit of 4.
const ARM: u64 = 1_000_004;
/// A command whose fact [`Cutter`] applies by setting two timers under
/// [`LONG_KEY`], due at 100 and 200, each leading to [`CUT`].
const LONG: u64 = 1_000_005;
/// A command whose fact [`Cutter`] applies by setting two timers whose
/// records are too large for a log that takes [`SMALL`] bytes at once: the
/// first, under the key `t` and due at 100, leads to [`BIG`], and the
/// second, under [`HUGE_KEY`] and due at 200, to a deposit of 4.
const HUGE: u64 = 1_000_006;
/// A command whose fact [`Cutter`] encodes as 2,000 bytes.
const BIG: u64 = 1_000_007;

/// The most framed bytes the log takes in one append, in the tests that
/// fill a batch. The engine counts a batch as full from half of it.
const SMALL: usize = 1024;
/// A routing key that makes a timer's record with no fact 729 framed bytes.
const LONG_KEY: [u8; 700] = [b'k'; 700];
/// A routing key too long for any record of a log that takes [`SMALL`]
/// bytes at once.
const HUGE_KEY: [u8; 2000] = [b'k'; 2000];
/// A routing key that makes a command's record 433 framed bytes: less than
/// the half of [`SMALL`] at which the batch counts as full, but too large to
/// go beside a record under [`LONG_KEY`] in one append.
const WIDE: [u8; 400] = [b'c'; 400];

/// An application that adds up what it is sent, sets timers for some
/// commands, and encodes some facts as an encoder must not: by taking away
/// bytes that were in `out` before it.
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

    fn apply(&self, state: &mut u64, fact: &u64, ctx: &mut ApplyCtx<'_>) {
        // Each timer as its id, when it is due, its key, and what it leads
        // to in `on_timer`.
        let timers: &[(u64, u64, &[u8], u8)] = match *fact {
            ARM => &[(1, 100, b"t", 1), (2, 200, b"t", 2)],
            LONG => &[(3, 100, &LONG_KEY, 1), (4, 200, &LONG_KEY, 1)],
            HUGE => &[(5, 100, b"t", 3), (6, 200, &HUGE_KEY, 2)],
            _ => {
                *state += fact;
                return;
            }
        };
        for &(id, due, key, leads_to) in timers {
            ctx.timers.set(Timer {
                id,
                due: Timestamp(due),
                key: key.to_vec(),
                payload: vec![leads_to],
            });
        }
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn on_timer(&self, _state: &u64, timer: &Timer) -> Option<u64> {
        Some(match timer.payload[..] {
            [1] => CUT,
            [3] => BIG,
            _ => 4,
        })
    }

    fn encode_fact(&self, fact: &u64, out: &mut Vec<u8>) {
        match *fact {
            CUT => out.truncate(out.len() - 6),
            BIG => out.resize(out.len() + 2000, 0),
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
/// batch leaves the others as they would be without it. Its refusal waits
/// for the record of the command before it, as an answer would, so the three
/// outcomes come in the order of their commands.
#[test]
fn a_command_refused_in_the_middle_of_a_batch_leaves_the_commands_around_it_committed() {
    let log = MemLog::new();
    let mut e = open(&log);
    let appends = log.appends();
    e.command(1, &Caller::key(b"a"), None, 3);
    e.command(2, &Caller::key(b"b"), None, CUT);
    e.command(3, &Caller::key(b"a"), None, 4);
    let out = settle(&mut e);
    assert_eq!(out.len(), 3, "{out:?}");
    assert_eq!(out[0], (1, accepted(1, 3)));
    assert_eq!(out[1].0, 2);
    let refusal = out[1].1.refusal().expect("the second command is refused");
    assert_eq!(refusal.code, RefusalCode::Internal, "{refusal:?}");
    assert_eq!(out[2], (3, accepted(2, 7)));
    assert_eq!(log.appends(), appends + 1, "the three were in one batch");
    assert_eq!(log.payloads().len(), 2);

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(2));
    assert_eq!(*again.state(), 7);
}

/// What a timer leads to is refused for good when a fact of it was encoded
/// by taking away bytes, so the timer is recorded as fired with nothing
/// else, as one whose record could never fit is, and the timers due after it
/// fire on the same tick.
#[test]
fn a_timer_whose_fact_cuts_its_record_fires_bare_and_the_next_fires_on_the_same_tick() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, ARM);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, ARM))]);
    assert_eq!(e.next_timer(), Some(Timestamp(100)));

    e.set_time(Timestamp(300));
    e.tick();
    let stats = e.stats();
    assert_eq!(stats.timers_fired, 2, "both timers fired on one tick");
    assert_eq!(stats.timers_dropped, 1, "the first was dropped");
    assert_eq!(e.assigned(), Lsn(3));
    assert_eq!(e.next_timer(), None);
    assert_eq!(*e.state(), 4, "only the second timer's fact was applied");
    assert_eq!(settle(&mut e), vec![]);

    let payloads = log.payloads();
    assert_eq!(payloads.len(), 3);
    let bare = RecordView::parse(&payloads[1]).expect("the bare record reads back");
    assert_eq!(bare.timer, Some(1));
    assert_eq!(bare.key, b"t");
    assert_eq!(bare.fact_count(), 0);
    let next = RecordView::parse(&payloads[2]).expect("the next record reads back");
    assert_eq!(next.timer, Some(2));
    assert_eq!(next.facts().collect::<Vec<_>>(), [&4u64.to_le_bytes()[..]]);

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(3));
    assert_eq!(*again.state(), 4);
    assert_eq!(again.next_timer(), None, "neither timer fires again");
    assert_eq!(again.core().applied(), Lsn(3));
}

/// A timer whose record can never be written is recorded with nothing else
/// under its key. When that record does not fit beside what the batch being
/// built holds, the timer waits for a later tick rather than lose its key.
#[test]
fn a_timer_whose_bare_record_meets_a_full_batch_keeps_its_key_and_fires_on_a_later_tick() {
    let log = MemLog::with_max_batch(SMALL);
    let mut e = open(&log);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, LONG);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, LONG))]);

    e.set_time(Timestamp(150));
    e.command(2, &Caller::key(&WIDE), None, 3);
    e.tick();
    let stats = e.stats();
    assert_eq!(stats.timers_fired, 0, "its record did not fit in the batch");
    assert_eq!(stats.timers_dropped, 0);
    assert_eq!(e.assigned(), Lsn(2));
    assert_eq!(e.next_timer(), Some(Timestamp(100)), "it is still due");

    assert_eq!(settle(&mut e), vec![(2, accepted(2, 3))]);
    let stats = e.stats();
    assert_eq!(stats.timers_fired, 1);
    assert_eq!(stats.timers_dropped, 1);
    assert_eq!(e.assigned(), Lsn(3));
    assert_eq!(e.next_timer(), Some(Timestamp(200)));

    let payloads = log.payloads();
    assert_eq!(payloads.len(), 3);
    let (command, timer) = (payloads[1].len() + 4, payloads[2].len() + 4);
    assert!(command < SMALL / 2, "the batch had room to try the timer");
    assert!(command + timer > SMALL, "but not for its record");
    let bare = RecordView::parse(&payloads[2]).expect("the bare record reads back");
    assert_eq!(bare.timer, Some(3));
    assert_eq!(bare.key, &LONG_KEY[..], "it kept its key");
    assert_eq!(bare.fact_count(), 0);

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(3));
    assert_eq!(*again.state(), 3);
    assert_eq!(again.next_timer(), Some(Timestamp(200)));
}

/// A timer is counted as dropped once, when its record with nothing else is
/// written, however many ticks it waits for room first.
#[test]
fn each_dropped_timer_is_counted_once_however_many_ticks_it_waits_for_room() {
    let log = MemLog::with_max_batch(SMALL);
    let mut e = open(&log);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, LONG);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, LONG))]);

    // Both timers are due. Before each is tried, a command fills the batch
    // so far that the timer's record waits for the next tick.
    e.set_time(Timestamp(300));
    let mut counts = Vec::new();
    for token in [2, 3] {
        e.command(token, &Caller::key(&WIDE), None, 3);
        for _ in 0..2 {
            e.tick();
            let stats = e.stats();
            counts.push((stats.timers_fired, stats.timers_dropped));
        }
    }
    assert_eq!(counts, [(0, 0), (1, 1), (1, 1), (2, 2)]);
    assert_eq!(
        settle(&mut e),
        vec![(2, accepted(2, 3)), (3, accepted(4, 6))]
    );
    for _ in 0..3 {
        e.tick();
    }
    let stats = e.stats();
    assert_eq!((stats.timers_fired, stats.timers_dropped), (2, 2));
    assert_eq!(e.assigned(), Lsn(5));
    assert_eq!(e.next_timer(), None);
}

/// A timer whose record is too large is recorded with nothing else under its
/// key, and one whose key alone is too large is recorded without it.
#[test]
fn a_too_large_timer_fires_bare_and_without_its_key_if_the_key_alone_is_too_large() {
    let log = MemLog::with_max_batch(SMALL);
    let mut e = open(&log);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, HUGE);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, HUGE))]);

    e.set_time(Timestamp(300));
    e.tick();
    let stats = e.stats();
    assert_eq!(stats.timers_fired, 2, "both timers fired on one tick");
    assert_eq!(stats.timers_dropped, 2);
    assert_eq!(e.assigned(), Lsn(3));
    assert_eq!(e.next_timer(), None);
    assert_eq!(*e.state(), 0, "nothing either led to was applied");
    assert_eq!(settle(&mut e), vec![]);

    let payloads = log.payloads();
    assert_eq!(payloads.len(), 3);
    for (payload, timer, key) in [(&payloads[1], 5, &b"t"[..]), (&payloads[2], 6, &b""[..])] {
        let bare = RecordView::parse(payload).expect("the bare record reads back");
        assert_eq!(bare.timer, Some(timer));
        assert_eq!(bare.key, key);
        assert_eq!(bare.fact_count(), 0);
    }

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(3));
    assert_eq!(again.next_timer(), None);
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
