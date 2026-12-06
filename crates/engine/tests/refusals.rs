//! The refusals that rest on the state: how often a driver that keeps to the
//! engine's rules meets them, and which requests they fall on.
//!
//! A refusal that rests on nothing in the state (a full queue, a stopped
//! engine) comes out at once. Two rest on records that may not be durable
//! yet: a command the application accepted whose record is too large or
//! does not fit in the batch, and a read after a position the partition has
//! not reached. These tests count them under the driving of the runtime's
//! partition thread, which offers a request only when `can_accept` says
//! there is room, with a log that stalls and resumes.

use std::collections::HashMap;
use std::sync::Arc;

use zr_base::Rng;
use zr_core::{Lsn, Refusal, RefusalCode};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger, Query};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};

type E = Engine<Ledger, u64, ()>;

/// The most the log takes in one append, and so the most a record or a
/// batch may be. The engine closes a batch to new commands at half of it.
const HARD: usize = 8 * 1024;
const SOFT: usize = HARD / 2;
/// More than a record adds to its padding: its header, key and fact tag.
const OVERHEAD: usize = 64;

/// What came out of the engine over a run.
#[derive(Debug, Default)]
struct Seen {
    sent: u64,
    /// Turns on which the driver found no room and offered nothing.
    no_room: u64,
    accepted: u64,
    answered: u64,
    /// Commands refused after the application accepted them, each with its
    /// code and the bytes of its padding.
    after_deciding: Vec<(RefusalCode, usize)>,
    /// Queries refused for their position.
    for_the_position: u64,
    /// Anything else.
    other: Vec<String>,
}

/// Drives the engine for `steps` turns as the runtime's partition thread
/// does. On each turn the log may stall or resume, a request is offered if
/// the engine has room, the engine is ticked and what it releases is taken.
/// Three requests in four are commands that pad their record with up to
/// `max_pad` bytes; the fourth is a query after a position the driver was
/// given in an earlier answer.
fn drive(seed: u64, steps: u64, max_pad: u64) -> Seen {
    let log = MemLog::with_max_batch(HARD);
    let cfg = EngineConfig {
        max_waiting: 512,
        ..EngineConfig::default()
    };
    let mut e: E = Engine::open(Arc::new(Ledger), (), Box::new(log.reopen()), None, cfg).unwrap();
    let mut rng = Rng::new(seed);
    let mut seen = Seen::default();
    let mut given = vec![Lsn(0)];
    let mut pads = HashMap::new();
    let mut stalled = false;
    let keys: [&[u8]; 3] = [b"a", b"b", b"c"];
    for token in 1..=steps {
        if rng.below(16) == 0 {
            stalled = !stalled;
            log.hold(stalled);
        }
        if e.can_accept() {
            seen.sent += 1;
            let caller = Caller::key(keys[rng.below(3) as usize]);
            if rng.below(4) == 0 {
                let after = given[rng.below(given.len() as u64) as usize];
                e.query(token, &caller, Some(after), Query::Balance);
            } else {
                let pad = rng.below(max_pad + 1) as usize;
                pads.insert(token, pad);
                e.command(token, &caller, None, Command::Pad(pad));
            }
        } else {
            seen.no_room += 1;
        }
        e.tick();
        take(&mut e, &mut seen, &pads, &mut given);
    }
    log.hold(false);
    for _ in 0..1_000 {
        e.tick();
        take(&mut e, &mut seen, &pads, &mut given);
        if e.is_idle() {
            return seen;
        }
    }
    panic!("the engine never became idle");
}

fn drain(e: &mut E) -> Vec<(u64, Outcome<Ledger>)> {
    let mut out = Vec::new();
    while let Some(o) = e.next_outcome() {
        out.push(o);
    }
    out
}

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle(e: &mut E) -> Vec<(u64, Outcome<Ledger>)> {
    let mut out = drain(e);
    for _ in 0..1_000 {
        e.tick();
        out.extend(drain(e));
        if e.is_idle() {
            return out;
        }
    }
    panic!("the engine never became idle");
}

fn take(e: &mut E, seen: &mut Seen, pads: &HashMap<u64, usize>, given: &mut Vec<Lsn>) {
    while let Some((token, outcome)) = e.next_outcome() {
        match outcome {
            Outcome::Accepted { position, .. } => {
                seen.accepted += 1;
                given.push(position.lsn);
            }
            Outcome::Answer { .. } => seen.answered += 1,
            Outcome::Refused(refusal) if pads.contains_key(&token) => {
                seen.after_deciding.push((refusal.code, pads[&token]));
            }
            Outcome::Refused(refusal) if refusal.code == RefusalCode::BadMessage => {
                seen.for_the_position += 1;
            }
            other => seen.other.push(format!("{token}: {other:?}")),
        }
    }
}

#[test]
fn a_driver_that_keeps_to_the_rules_meets_no_refusal_that_rests_on_the_state() {
    // Records of up to an eighth of what the log takes.
    let seen = drive(0x5119_0001, 20_000, (HARD / 8) as u64);
    println!(
        "ordinary records: {} sent, {} turns without room, {} accepted, {} answered, \
         {} refused after the application accepted them, {} refused for their position",
        seen.sent,
        seen.no_room,
        seen.accepted,
        seen.answered,
        seen.after_deciding.len(),
        seen.for_the_position
    );
    assert!(seen.other.is_empty(), "{:?}", seen.other);
    assert!(seen.after_deciding.is_empty(), "{:?}", seen.after_deciding);
    assert_eq!(seen.for_the_position, 0);
    assert_eq!(seen.accepted + seen.answered, seen.sent);
    // The driver met a full engine often: the counts are not for want of
    // load.
    assert!(seen.no_room > 1_000, "{seen:?}");
}

#[test]
fn only_a_record_over_half_of_what_the_log_takes_is_refused_after_it_was_decided() {
    // Records of any size up to past what the log takes.
    let seen = drive(0x5119_0002, 4_000, (HARD + HARD / 8) as u64);
    let too_large = seen
        .after_deciding
        .iter()
        .filter(|(code, _)| *code == RefusalCode::TooLarge)
        .count();
    let no_room = seen
        .after_deciding
        .iter()
        .filter(|(code, _)| *code == RefusalCode::Overloaded)
        .count();
    println!(
        "records of any size: {} sent, {} accepted, {too_large} refused too large and {no_room} \
         for want of room in the batch after the application accepted them",
        seen.sent, seen.accepted
    );
    assert!(seen.other.is_empty(), "{:?}", seen.other);
    assert_eq!(seen.for_the_position, 0);
    assert!(too_large > 0 && no_room > 0, "{seen:?}");
    for (code, pad) in &seen.after_deciding {
        match code {
            // It can never be written.
            RefusalCode::TooLarge => assert!(pad + OVERHEAD > HARD, "{pad}"),
            // It would fit on its own, but not after what the batch held,
            // which was under half of what the log takes when it was
            // offered.
            RefusalCode::Overloaded => assert!(pad + OVERHEAD > HARD - SOFT, "{pad}"),
            other => panic!("refused {other:?} with {pad} bytes of padding"),
        }
    }
}

fn refused(outcome: &Outcome<Ledger>, code: RefusalCode) -> bool {
    matches!(outcome, Outcome::Refused(refusal) if refusal.code == code)
}

#[test]
fn a_refusal_that_rests_on_records_not_yet_durable_waits_for_them() {
    // The log takes 1,000 framed bytes in one append; the engine takes no
    // new command into a batch past 500.
    let log = MemLog::with_max_batch(1_000);
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let a = Caller::key(b"a");
    e.command(1, &a, None, Command::Deposit(5));
    assert_eq!(settle(&mut e).len(), 1);

    // A deposit the partition has taken and the log has not made durable.
    log.hold(true);
    e.command(2, &a, None, Command::Deposit(5));
    e.tick();
    // Accepted by the application, and then too large to be written.
    e.command(3, &a, None, Command::Pad(2_000));
    // Accepted, and then with no room after what the batch already holds.
    e.command(4, &a, None, Command::Pad(300));
    assert!(e.can_accept());
    e.command(5, &a, None, Command::Pad(800));
    // After a position past the last one taken, the fourth.
    e.query(6, &a, Some(Lsn(4)), Query::Balance);
    e.subscribe_after(
        7,
        b"a",
        zr_core::Position {
            partition: 0,
            lsn: Lsn(4),
        },
    );
    let early = drain(&mut e);
    assert!(
        early.is_empty(),
        "nothing that rests on the deposit comes out before it is durable: {early:?}"
    );

    log.hold(false);
    let out = settle(&mut e);
    let tokens: Vec<u64> = out.iter().map(|(token, _)| *token).collect();
    assert_eq!(tokens, [2, 3, 4, 5, 6, 7], "{out:?}");
    assert!(matches!(out[0].1, Outcome::Accepted { .. }), "{out:?}");
    assert!(refused(&out[1].1, RefusalCode::TooLarge), "{out:?}");
    assert!(matches!(out[2].1, Outcome::Accepted { .. }), "{out:?}");
    assert!(refused(&out[3].1, RefusalCode::Overloaded), "{out:?}");
    for (token, outcome) in &out[4..] {
        assert!(
            matches!(outcome, Outcome::Refused(refusal) if *refusal == Refusal::no_such_position()),
            "{token}: {outcome:?}"
        );
    }
    assert_eq!(e.assigned(), Lsn(3));
}

#[test]
fn a_refusal_that_rests_on_records_a_failed_append_loses_is_told_only_that_the_partition_stopped() {
    let log = MemLog::with_max_batch(1_000);
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let a = Caller::key(b"a");
    e.command(1, &a, None, Command::Deposit(5));
    assert_eq!(settle(&mut e).len(), 1);

    // The same requests as above, on a deposit whose append then fails.
    log.fail_next_appends(1);
    log.hold(true);
    e.command(2, &a, None, Command::Deposit(5));
    e.tick();
    e.command(3, &a, None, Command::Pad(2_000));
    e.command(4, &a, None, Command::Pad(300));
    e.command(5, &a, None, Command::Pad(800));
    e.query(6, &a, Some(Lsn(4)), Query::Balance);
    e.subscribe_after(
        7,
        b"a",
        zr_core::Position {
            partition: 0,
            lsn: Lsn(4),
        },
    );
    let mut out = drain(&mut e);
    log.hold(false);
    e.tick();
    assert!(e.is_stopped());
    out.extend(drain(&mut e));

    // What they rested on is lost, so each is told what the deposit is
    // told, and nothing of what the application or the partition had come
    // to.
    let tokens: Vec<u64> = out.iter().map(|(token, _)| *token).collect();
    assert_eq!(tokens, [2, 3, 4, 5, 6, 7], "{out:?}");
    let stopped = out[0].1.refusal().expect("the deposit is refused").clone();
    assert_eq!(stopped.code, RefusalCode::Stopped, "{out:?}");
    for (token, outcome) in &out[1..] {
        assert_eq!(*outcome, Outcome::Refused(stopped.clone()), "{token}");
    }
}

#[test]
fn a_refusal_that_rests_on_durable_records_alone_waits_for_nothing() {
    let log = MemLog::with_max_batch(1_000);
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let a = Caller::key(b"a");
    e.command(1, &a, None, Command::Deposit(5));
    assert_eq!(settle(&mut e).len(), 1);

    // Every record is durable, and the log stalls: the refusals still come
    // out without a sync.
    log.hold(true);
    e.command(2, &a, None, Command::Pad(2_000));
    e.query(3, &a, Some(Lsn(2)), Query::Balance);
    e.subscribe_after(
        4,
        b"a",
        zr_core::Position {
            partition: 0,
            lsn: Lsn(2),
        },
    );
    let out = drain(&mut e);
    let tokens: Vec<u64> = out.iter().map(|(token, _)| *token).collect();
    assert_eq!(tokens, [2, 3, 4], "{out:?}");
    assert!(refused(&out[0].1, RefusalCode::TooLarge), "{out:?}");
    assert!(refused(&out[1].1, RefusalCode::BadMessage), "{out:?}");
    assert!(refused(&out[2].1, RefusalCode::BadMessage), "{out:?}");
    assert!(e.is_idle());
}
