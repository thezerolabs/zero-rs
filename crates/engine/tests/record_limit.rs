//! A record the log cannot read back is refused, and nothing of it is stored.
//!
//! One longer than the log's format can hold is refused `TooLarge`, in a
//! debug build as in a release build: writing it neither panics nor cuts a
//! length short. The test of it holds about 512 MiB at once, the fact and the
//! buffer it is encoded into: a fact too large for the log is never copied
//! into the record.
//!
//! Each fact is encoded into a buffer of its own, emptied first, so an
//! encoder that cuts or clears the buffer it is handed takes away nothing of
//! the record: its record is stored whole, and the log reads to its end. One
//! that panics leaves a poisoned engine and nothing of its record. A
//! timer that leads to a record too large is recorded as fired with nothing
//! else, under its key unless the key alone is too large. When that record
//! does not fit beside what the batch being built holds, the timer keeps its
//! key and leads the next batch, begun as soon as the batch being built goes
//! to the log: no command holds it back beyond the append in flight. The due
//! timers ahead of it can, by one append for each new batch they fill: of a
//! run of due timers none of whose records fits beside another's, the k-th
//! waits k appends if one was in flight when they fell due, k - 1 if none
//! was. The timers fired before and after a batch goes on one tick share one
//! burst, and a timer waits while the batch being built is held back for more
//! commands. The after-commit hook is shown the key the record was written
//! with.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use zr_core::record::RecordView;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Hooks, IdemKey, Lsn,
    PartitionId, Position, QueryCtx, RefusalCode, Timer, Timestamp,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Balance, Command, Ledger};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome, POISONED};

/// A command whose fact [`Cutter`] encodes by cutting six bytes off the
/// buffer it is handed, as many as there are, before it writes the fact.
const CUT: u64 = 1_000_001;
/// A command whose fact [`Cutter`] encodes by clearing the buffer it is
/// handed before it writes the fact.
const CLEARED: u64 = 1_000_002;
/// A command that [`Cutter`] records as two facts, a good one and then one
/// encoded as [`CUT`]'s is.
const SECOND_CUT: u64 = 1_000_003;
/// A command whose fact [`Cutter`] applies by setting two timers under the
/// routing key `t`: the first, due at 100, leads to [`CUT`], and the second,
/// due at 200, to a deposit of 4.
const ARM: u64 = 1_000_004;
/// A command whose fact [`Cutter`] applies by setting two timers under
/// [`LONG_KEY`], due at 100 and 200, each leading to [`BIG`].
const LONG: u64 = 1_000_005;
/// A command whose fact [`Cutter`] applies by setting two timers whose
/// records are too large for a log that takes [`SMALL`] bytes at once: the
/// first, under the key `t` and due at 100, leads to [`BIG`], and the
/// second, under [`HUGE_KEY`] and due at 200, to a deposit of 4.
const HUGE: u64 = 1_000_006;
/// A command whose fact [`Cutter`] encodes as 2,000 bytes.
const BIG: u64 = 1_000_007;
/// A command whose fact [`Cutter`] applies by setting three timers under
/// [`LONG_KEY`], due at 100, 200 and 250, each leading to [`BIG`].
const LONG3: u64 = 1_000_008;
/// A command whose fact [`Cutter`] encodes as if the buffer held the record
/// before it: it reads the byte before its own, and panics when there is
/// none.
const PANICS: u64 = 1_000_009;
/// A command whose fact [`Cutter`] applies by setting six timers under the
/// key `t`, all due at 100, each leading to a deposit of 4.
const SIX: u64 = 1_000_010;
/// A command whose fact [`Cutter`] applies by setting one timer under
/// [`LONG_KEY`], due at 5,000, that leads to [`BIG`].
const LATE: u64 = 1_000_011;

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
/// commands, and encodes some facts by cutting or clearing the buffer it is
/// handed first.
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
            LONG => &[(3, 100, &LONG_KEY, 3), (4, 200, &LONG_KEY, 3)],
            HUGE => &[(5, 100, b"t", 3), (6, 200, &HUGE_KEY, 2)],
            LONG3 => &[
                (7, 100, &LONG_KEY, 3),
                (8, 200, &LONG_KEY, 3),
                (9, 250, &LONG_KEY, 3),
            ],
            SIX => &[
                (10, 100, b"t", 2),
                (11, 100, b"t", 2),
                (12, 100, b"t", 2),
                (13, 100, b"t", 2),
                (14, 100, b"t", 2),
                (15, 100, b"t", 2),
            ],
            LATE => &[(16, 5_000, &LONG_KEY, 3)],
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

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match *fact {
            CUT => {
                out.truncate(out.len().saturating_sub(6));
                out.extend_from_slice(&fact.to_le_bytes());
            }
            BIG => out.resize(out.len() + 2000, 0),
            PANICS => {
                let before = *out.last().expect("a byte before the fact");
                out.push(before);
            }
            CLEARED => {
                out.clear();
                out.extend_from_slice(&fact.to_le_bytes());
            }
            _ => out.extend_from_slice(&fact.to_le_bytes()),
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

type Cut = Engine<Cutter, u64, ()>;

fn open(log: &MemLog) -> Cut {
    open_with(log, EngineConfig::default())
}

fn open_with(log: &MemLog, cfg: EngineConfig) -> Cut {
    Engine::open(Arc::new(Cutter), (), Box::new(log.reopen()), None, cfg)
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

/// Sends `cutting` after a good command and checks that it is accepted,
/// that its record holds its key and each of its facts as eight bytes, that
/// a good command after it commits, and that the log then reads to its end.
fn stored_whole(cutting: u64) {
    let log = MemLog::new();
    let mut e = open(&log);
    e.command(1, &Caller::key(b"a"), Some(IdemKey(1)), 3);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 3))]);

    let facts: &[u64] = if cutting == SECOND_CUT {
        &[5, CUT]
    } else {
        &[cutting]
    };
    let sum: u64 = facts.iter().sum();
    e.command(2, &Caller::key(b"a"), Some(IdemKey(2)), cutting);
    assert_eq!(settle(&mut e), vec![(2, accepted(2, 3 + sum))]);
    let payloads = log.payloads();
    assert_eq!(payloads.len(), 2);
    let record = RecordView::parse(&payloads[1]).expect("the record reads back");
    assert_eq!(record.key, b"a");
    assert_eq!(record.idem, Some(IdemKey(2)));
    let written: Vec<[u8; 8]> = facts.iter().map(|f| f.to_le_bytes()).collect();
    assert_eq!(
        record.facts().collect::<Vec<_>>(),
        written.iter().map(|f| &f[..]).collect::<Vec<_>>()
    );

    e.command(3, &Caller::key(b"a"), Some(IdemKey(3)), 4);
    assert_eq!(settle(&mut e), vec![(3, accepted(3, 7 + sum))]);

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(3));
    assert_eq!(again.core().applied(), Lsn(3));
    assert_eq!(*again.state(), 7 + sum);
}

#[test]
fn a_fact_encoder_that_cuts_the_buffer_it_is_handed_is_stored_whole() {
    stored_whole(CUT);
}

#[test]
fn a_fact_encoder_that_clears_the_buffer_it_is_handed_is_stored_whole() {
    stored_whole(CLEARED);
}

#[test]
fn a_record_whose_second_fact_encoder_cuts_its_buffer_is_stored_whole() {
    stored_whole(SECOND_CUT);
}

/// Each command of a batch is encoded and checked on its own, and added to
/// the batch only once it fits, so a command refused in the middle of a
/// batch leaves the others as they would be without it. Its refusal waits
/// for the record of the command before it, as an answer would, so the three
/// outcomes come in the order of their commands.
#[test]
fn a_command_refused_in_the_middle_of_a_batch_leaves_the_commands_around_it_committed() {
    let log = MemLog::with_max_batch(SMALL);
    let mut e = open(&log);
    let appends = log.appends();
    e.command(1, &Caller::key(b"a"), None, 3);
    e.command(2, &Caller::key(b"b"), None, BIG);
    e.command(3, &Caller::key(b"a"), None, 4);
    let out = settle(&mut e);
    assert_eq!(out.len(), 3, "{out:?}");
    assert_eq!(out[0], (1, accepted(1, 3)));
    assert_eq!(out[1].0, 2);
    let refusal = out[1].1.refusal().expect("the second command is refused");
    assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
    assert_eq!(out[2], (3, accepted(2, 7)));
    assert_eq!(log.appends(), appends + 1, "the three were in one batch");
    assert_eq!(log.payloads().len(), 2);

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(2));
    assert_eq!(*again.state(), 7);
}

/// What a timer leads to is stored whole when a fact of it is encoded by
/// cutting the buffer the encoder is handed, and the timers due after it
/// fire on the same tick.
#[test]
fn a_timer_whose_fact_encoder_cuts_its_buffer_fires_with_its_fact_and_the_next_on_the_same_tick() {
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
    assert_eq!(stats.timers_dropped, 0, "neither was dropped");
    assert_eq!(e.assigned(), Lsn(3));
    assert_eq!(e.next_timer(), None);
    assert_eq!(*e.state(), CUT + 4, "both timers' facts were applied");
    assert_eq!(settle(&mut e), vec![]);

    let payloads = log.payloads();
    assert_eq!(payloads.len(), 3);
    let first = RecordView::parse(&payloads[1]).expect("the first record reads back");
    assert_eq!(first.timer, Some(1));
    assert_eq!(first.key, b"t");
    assert_eq!(first.facts().collect::<Vec<_>>(), [&CUT.to_le_bytes()[..]]);
    let next = RecordView::parse(&payloads[2]).expect("the next record reads back");
    assert_eq!(next.timer, Some(2));
    assert_eq!(next.facts().collect::<Vec<_>>(), [&4u64.to_le_bytes()[..]]);

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(3));
    assert_eq!(*again.state(), CUT + 4);
    assert_eq!(again.next_timer(), None, "neither timer fires again");
    assert_eq!(again.core().applied(), Lsn(3));
}

/// A timer whose record can never be written is recorded with nothing else
/// under its key. When that record does not fit beside what the batch being
/// built holds, the timer keeps its key and leads the next batch, begun on
/// the same tick as soon as the batch being built goes to the log.
#[test]
fn a_timer_whose_bare_record_meets_a_full_batch_keeps_its_key_and_leads_the_next_batch() {
    let log = MemLog::with_max_batch(SMALL);
    let mut e = open(&log);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, LONG);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, LONG))]);
    let appends = log.appends();

    e.set_time(Timestamp(150));
    e.command(2, &Caller::key(&WIDE), None, 3);
    e.tick();
    let stats = e.stats();
    assert_eq!(
        stats.timers_fired, 1,
        "it fired on the tick its record did not fit beside the command"
    );
    assert_eq!(stats.timers_dropped, 1);
    assert_eq!(e.assigned(), Lsn(3));
    assert_eq!(e.next_timer(), Some(Timestamp(200)));

    assert_eq!(settle(&mut e), vec![(2, accepted(2, 3))]);
    let stats = e.stats();
    assert_eq!(stats.timers_fired, 1);
    assert_eq!(stats.timers_dropped, 1);
    assert_eq!(e.assigned(), Lsn(3));
    assert_eq!(e.next_timer(), Some(Timestamp(200)));
    assert_eq!(
        log.appends(),
        appends + 2,
        "the command's batch, then the timer's"
    );

    let payloads = log.payloads();
    assert_eq!(payloads.len(), 3);
    let (command, timer) = (payloads[1].len() + 4, payloads[2].len() + 4);
    assert_eq!((command, timer), (433, 729));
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

/// A log that takes 1,024 bytes at once, two due
/// timers whose bare records are 729 bytes, and a command of 433 bytes
/// offered before every tick, with no append in flight when the timers fall
/// due. The first timer leads the batch begun after the command's, and the
/// second the batch after the first's: so each waits for one append at most,
/// and is counted as dropped once. A command offered while a timer's record
/// fills the batch is refused as overloaded, as any command is while the
/// batch is full.
#[test]
fn each_dropped_timer_is_counted_once_and_waits_for_one_append_at_most() {
    let log = MemLog::with_max_batch(SMALL);
    let mut e = open(&log);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, LONG);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, LONG))]);

    // Both timers are due.
    e.set_time(Timestamp(300));
    let mut counts = Vec::new();
    let mut out = Vec::new();
    for token in 2..8 {
        e.command(token, &Caller::key(&WIDE), None, 3);
        e.tick();
        out.extend(std::iter::from_fn(|| e.next_outcome()));
        let stats = e.stats();
        counts.push((stats.timers_fired, stats.timers_dropped));
    }
    assert_eq!(counts, [(1, 1), (2, 2), (2, 2), (2, 2), (2, 2), (2, 2)]);
    out.extend(settle(&mut e));
    assert_eq!(out.len(), 6, "{out:?}");
    assert_eq!(out[0], (2, accepted(2, 3)));
    for (token, outcome) in &out[1..3] {
        let refusal = outcome.refusal().expect("refused while the batch is full");
        assert_eq!(
            refusal.code,
            RefusalCode::Overloaded,
            "{token}: {refusal:?}"
        );
    }
    assert_eq!(
        out[3..],
        [
            (5, accepted(5, 6)),
            (6, accepted(6, 9)),
            (7, accepted(7, 12))
        ]
    );

    let payloads = log.payloads();
    let timers: Vec<Option<u64>> = payloads
        .iter()
        .map(|p| RecordView::parse(p).unwrap().timer)
        .collect();
    assert_eq!(timers, [None, None, Some(3), Some(4), None, None, None]);
    for _ in 0..3 {
        e.tick();
    }
    let stats = e.stats();
    assert_eq!((stats.timers_fired, stats.timers_dropped), (2, 2));
    assert_eq!(e.assigned(), Lsn(7));
    assert_eq!(e.next_timer(), None);
}

/// After a tick: the appends ended since the timers fell due, the timers
/// fired, and the records the log holds.
type Step = (u64, u64, usize);

/// What a run of three due timers waits for, when none of their records fits
/// beside another's: on a log that takes 1,024 bytes at once, each leads to a
/// record too large and is written as its bare record of 729 bytes, under
/// its key. With `in_flight`, they fall due while an append of one command is
/// in flight and the batch being built is full of two more; without, while
/// one command waits in the batch being built and nothing is in flight.
///
/// Returns, for each tick from the one at which they fell due, how many
/// appends had ended since, how many of the timers had fired and how many
/// records the log held; then which timer each record of the log is, in
/// order. Each tick but the first ends the append in flight.
fn due_behind_due_timers(in_flight: bool) -> (Vec<Step>, Vec<Option<u64>>) {
    let log = MemLog::with_max_batch(SMALL);
    let mut e = open(&log);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, LONG3);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, LONG3))]);

    log.hold(true);
    e.command(2, &Caller::key(&WIDE), None, 3);
    let commands = if in_flight {
        // The first command's batch goes to the log and stays in flight;
        // two more fill the batch being built.
        e.tick();
        e.command(3, &Caller::key(&WIDE), None, 3);
        e.command(4, &Caller::key(&WIDE), None, 3);
        3
    } else {
        1
    };
    let ended = log.appends();
    let mut out = Vec::new();
    let mut steps = Vec::new();
    e.set_time(Timestamp(300));
    for step in 0..6 {
        log.hold(step == 0);
        e.tick();
        log.hold(true);
        out.extend(std::iter::from_fn(|| e.next_outcome()));
        let stats = e.stats();
        steps.push((
            log.appends() - ended,
            stats.timers_fired,
            log.payloads().len(),
        ));
    }
    log.hold(false);
    out.extend(settle(&mut e));
    let answered: Vec<_> = (2..2 + commands)
        .map(|token| (token, accepted(token, 3 * (token - 1))))
        .collect();
    assert_eq!(out, answered);
    let stats = e.stats();
    assert_eq!((stats.timers_fired, stats.timers_dropped), (3, 3));
    assert_eq!(e.next_timer(), None);
    let timers = log
        .payloads()
        .iter()
        .map(|p| RecordView::parse(p).unwrap().timer)
        .collect();
    (steps, timers)
}

/// Three due timers fall due while an append is in flight and the batch
/// being built is full of commands. The commands go first, as the next
/// append; the first timer leads the batch begun after them, and each of the
/// others the batch after the one before it, for its record does not fit
/// beside that one's. So the k-th waits k appends: one for the append in
/// flight and one for each batch the timers ahead of it fill.
#[test]
fn with_an_append_in_flight_the_kth_due_timer_waits_k_appends_when_the_ones_ahead_fill_their_batches()
 {
    let (steps, timers) = due_behind_due_timers(true);
    assert_eq!(
        steps,
        [
            // The append of command 2 is in flight; commands 3 and 4 fill
            // the batch being built.
            (0, 0, 1),
            // Command 2's append ends: commands 3 and 4 go, and timer 7
            // leads the batch after them.
            (1, 1, 2),
            // Theirs ends: timer 7 goes, and timer 8 leads the next.
            (2, 2, 4),
            // Timer 7's ends: timer 8 goes, and timer 9 leads the next.
            (3, 3, 5),
            (4, 3, 6),
            (5, 3, 7),
        ]
    );
    assert_eq!(timers, [None, None, None, None, Some(7), Some(8), Some(9)]);
}

/// The same three timers fall due while one command waits in the batch being
/// built and nothing is in flight. The command's batch goes at once, and the
/// first timer leads the batch begun after it; each of the others leads the
/// batch after the one before it. So the k-th waits k - 1 appends.
#[test]
fn with_no_append_in_flight_the_kth_due_timer_waits_k_minus_one_appends_when_the_ones_ahead_fill_their_batches()
 {
    let (steps, timers) = due_behind_due_timers(false);
    assert_eq!(
        steps,
        [
            // Command 2's batch goes, and timer 7 leads the batch after it.
            (0, 1, 1),
            // Command 2's append ends: timer 7 goes, and timer 8 leads the
            // next.
            (1, 2, 2),
            // Timer 7's ends: timer 8 goes, and timer 9 leads the next.
            (2, 3, 3),
            (3, 3, 4),
            (4, 3, 5),
            (4, 3, 5),
        ]
    );
    assert_eq!(timers, [None, None, Some(7), Some(8), Some(9)]);
}

/// A fact encoder that panics, here one written as if the buffer held the
/// record before its fact, unwinds out of `command` and leaves a poisoned
/// engine. Nothing of the record it was encoding has a position or goes to
/// the log: the next call stops the engine and refuses the command waiting
/// in the batch being built, and the log holds what it held.
#[test]
fn a_fact_encoder_that_panics_leaves_a_poisoned_engine_and_nothing_of_its_record() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.command(1, &Caller::key(b"a"), None, 3);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 3))]);

    e.command(2, &Caller::key(b"a"), None, 4);
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        e.command(3, &Caller::key(b"a"), None, PANICS);
    }));
    assert!(
        unwound.is_err(),
        "the encoder's panic came out of the command"
    );
    assert!(e.is_poisoned());
    assert_eq!(
        e.assigned(),
        Lsn(2),
        "the record being encoded has no position"
    );

    assert!(!e.tick());
    let out: Vec<_> = std::iter::from_fn(|| e.next_outcome()).collect();
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].0, 2);
    let refusal = out[0].1.refusal().expect("the command waiting is refused");
    assert!(refusal.detail.contains(POISONED), "{refusal:?}");
    assert!(e.is_stopped());
    assert_eq!(log.payloads().len(), 1, "nothing more went to the log");

    let again = open(&log);
    assert_eq!(again.assigned(), Lsn(1));
    assert_eq!(*again.state(), 3);
}

/// The due timers fired on one tick are `timer_burst` at most: those that
/// fit beside the command of the batch being built and those that lead the
/// batch begun after it share one burst, and the rest fire on the next tick.
#[test]
fn the_timers_fired_before_and_after_a_batch_goes_share_one_burst() {
    let log = MemLog::with_max_batch(SMALL);
    let cfg = EngineConfig {
        timer_burst: 4,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, SIX);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, SIX))]);

    // Six timers fall due while a command waits in the batch being built.
    // Some of them fit beside it, but fewer than four: the command's record
    // is 433 bytes, and the batch counts as full from 512.
    log.hold(true);
    e.command(2, &Caller::key(&WIDE), None, 3);
    e.set_time(Timestamp(300));
    e.tick();
    assert_eq!(e.stats().timers_fired, 4, "one burst on one tick");
    assert_eq!(e.assigned(), Lsn(6));

    // The command's batch ends: it held the command and the timers that fit
    // beside it. The other two timers fire now.
    log.hold(false);
    e.tick();
    let beside = log.payloads().len() - 2;
    assert!(
        (1..4).contains(&beside),
        "{beside} timers went beside the command"
    );
    assert_eq!(e.stats().timers_fired, 6);
    assert_eq!(settle(&mut e), vec![(2, accepted(2, 3))]);

    let timers: Vec<Option<u64>> = log
        .payloads()
        .iter()
        .map(|p| RecordView::parse(p).unwrap().timer)
        .collect();
    assert_eq!(
        timers,
        [
            None,
            None,
            Some(10),
            Some(11),
            Some(12),
            Some(13),
            Some(14),
            Some(15)
        ]
    );
    let stats = e.stats();
    assert_eq!((stats.timers_fired, stats.timers_dropped), (6, 0));
    assert_eq!(*e.state(), 3 + 6 * 4);
}

/// A due timer whose record does not fit beside the batch being built waits
/// while that batch is held back for more commands, as a log whose appends
/// wait for a shared full flush asks (D419), and leads the batch begun after
/// it when the wait runs out.
#[test]
fn a_due_timer_with_no_room_beside_a_batch_held_back_for_more_commands_leads_the_next_batch() {
    let log = MemLog::with_max_batch(SMALL);
    log.share_full_flushes(true);
    let mut e = open(&log);
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, LATE);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, LATE))]);

    // An append of three records that takes 1,600 ns: a batch that holds
    // fewer may then wait a sixteenth of that, 100 ns, for more.
    e.set_time(Timestamp(20));
    log.hold(true);
    for token in 2..5 {
        e.command(token, &Caller::key(b"a"), None, 3);
    }
    e.tick();
    e.set_time(Timestamp(1_620));
    log.hold(false);
    e.tick();
    let mut out: Vec<_> = std::iter::from_fn(|| e.next_outcome()).collect();
    assert_eq!(
        out,
        [
            (2, accepted(2, 3)),
            (3, accepted(3, 6)),
            (4, accepted(4, 9))
        ]
    );

    // The timer falls due while one command waits in the batch being built.
    // Its record, 729 bytes, does not fit beside the command's, and the
    // batch is held back.
    e.set_time(Timestamp(5_000));
    e.command(5, &Caller::key(&WIDE), None, 3);
    let appends = log.appends();
    e.tick();
    e.set_time(Timestamp(5_099));
    e.tick();
    assert_eq!(e.stats().timers_fired, 0, "the timer waits for the batch");
    assert_eq!(log.appends(), appends, "the batch is held back");
    assert_eq!(e.assigned(), Lsn(5));

    // The wait runs out: the batch goes, and the timer leads the next.
    e.set_time(Timestamp(5_100));
    e.tick();
    let stats = e.stats();
    assert_eq!((stats.timers_fired, stats.timers_dropped), (1, 1));
    assert_eq!((stats.gathers, stats.gather_timeouts), (1, 1));
    assert_eq!(e.assigned(), Lsn(6));
    out.extend(settle(&mut e));
    assert_eq!(out[3..], [(5, accepted(5, 12))]);
    let timers: Vec<Option<u64>> = log
        .payloads()
        .iter()
        .map(|p| RecordView::parse(p).unwrap().timer)
        .collect();
    assert_eq!(timers, [None, None, None, None, None, Some(16)]);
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

/// One record as the after-commit hook is shown it: its position, its key
/// and its number of facts.
type Shown = (u64, Vec<u8>, usize);

/// What the after-commit hook is shown, record by record.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<Shown>>>);

impl Hooks<Cutter> for Seen {
    const AFTER_COMMIT: bool = true;

    fn after_commit(&mut self, lsn: Lsn, key: &[u8], facts: &[u64]) {
        self.0
            .lock()
            .unwrap()
            .push((lsn.0, key.to_vec(), facts.len()));
    }
}

/// A timer whose key alone is too large is recorded without it, and the
/// after-commit hook is shown the record as it is written: with no key, as
/// a follower and a replay see it.
#[test]
fn the_after_commit_hook_is_shown_the_key_a_timers_bare_record_was_written_with() {
    let log = MemLog::with_max_batch(SMALL);
    let seen = Seen::default();
    let mut e: Engine<Cutter, u64, Seen> = Engine::open(
        Arc::new(Cutter),
        seen.clone(),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    e.set_time(Timestamp(10));
    e.command(1, &Caller::key(b"t"), None, HUGE);
    e.set_time(Timestamp(300));
    for _ in 0..100 {
        e.tick();
        while e.next_outcome().is_some() {}
        if e.is_idle() {
            break;
        }
    }
    assert_eq!(e.stats().timers_dropped, 2);

    let keys: Vec<Vec<u8>> = log
        .payloads()
        .iter()
        .map(|p| RecordView::parse(p).unwrap().key.to_vec())
        .collect();
    assert_eq!(keys, [b"t".to_vec(), b"t".to_vec(), Vec::new()]);
    assert_eq!(
        *seen.0.lock().unwrap(),
        [
            (1, b"t".to_vec(), 1),
            (2, b"t".to_vec(), 0),
            (3, Vec::new(), 0)
        ]
    );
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
