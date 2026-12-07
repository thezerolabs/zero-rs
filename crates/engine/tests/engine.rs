//! The engine on an in-memory log that can hold an append in flight and
//! fail one on demand, so that every claim about what is released when can
//! be checked exactly.

use std::sync::Arc;

use bytes::Bytes;
use zr_base::Rng;
use zr_core::record::{RecordWriter, put_var};
use zr_core::{
    App, CodecCtx, Hooks, IdemKey, Log, LogError, LogReader, Lsn, Position, Records, Refusal,
    RefusalCode, Timestamp, hash64,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Answer, Balance, Command, Fact, Ledger, Query, Rejection};

use zero_rs_engine::{Caller, Core, Durability, Engine, EngineConfig, EngineError, Outcome};

type Out = Outcome<Ledger>;
type E<H = ()> = Engine<Ledger, u64, H>;

fn open(log: &MemLog) -> E {
    open_with(log, EngineConfig::default())
}

fn open_with(log: &MemLog, cfg: EngineConfig) -> E {
    Engine::open(Arc::new(Ledger), (), Box::new(log.reopen()), None, cfg).unwrap()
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

fn duplicate(lsn: u64, balance: u64) -> Out {
    Outcome::Accepted {
        position: pos(lsn),
        reply: Balance(balance),
        duplicate: true,
    }
}

fn push(key: &'static [u8], lsn: u64, body: &'static [u8]) -> Out {
    Outcome::Push {
        key: Bytes::from_static(key),
        place: zr_core::Place::index(pos(lsn), 0),
        body: Bytes::from_static(body),
    }
}

fn signal_push(key: &'static [u8], lsn: u64, body: &'static [u8]) -> Out {
    Outcome::Push {
        key: Bytes::from_static(key),
        place: zr_core::Place::whole(pos(lsn)),
        body: Bytes::from_static(body),
    }
}

fn drain<H: Hooks<Ledger>>(e: &mut E<H>) -> Vec<(u64, Out)> {
    let mut out = Vec::new();
    while let Some(o) = e.next_outcome() {
        out.push(o);
    }
    out
}

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle<H: Hooks<Ledger>>(e: &mut E<H>) -> Vec<(u64, Out)> {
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

fn deposit<H: Hooks<Ledger>>(e: &mut E<H>, token: u64, key: &[u8], amount: u64) {
    e.command(token, &Caller::key(key), None, Command::Deposit(amount));
}

fn snapshot<H: Hooks<Ledger>>(e: &E<H>) -> Vec<u8> {
    let mut bytes = Vec::new();
    assert!(e.core().snapshot(&mut bytes));
    bytes
}

fn refused(outcome: &Out, code: RefusalCode) -> bool {
    outcome.refusal().is_some_and(|r| r.code == code)
}

// ---- rule 1: nothing is acknowledged before it is durable

#[test]
fn a_reply_waits_for_its_record_to_be_durable() {
    let log = MemLog::new();
    let mut e = open(&log);
    log.hold(true);
    deposit(&mut e, 1, b"a", 5);
    assert!(
        drain(&mut e).is_empty(),
        "nothing is released when it is decided"
    );
    assert_eq!(e.state().balance(b"a"), 5, "but the state already has it");
    assert_eq!((e.assigned(), e.durable()), (Lsn(1), Lsn(0)));
    for _ in 0..10 {
        e.tick();
        assert!(
            drain(&mut e).is_empty(),
            "nothing is released while the append is in flight"
        );
    }
    assert_eq!(log.reopen().last(), Lsn(0));

    log.hold(false);
    assert!(e.tick());
    assert_eq!(drain(&mut e), vec![(1, accepted(1, 5))]);
    assert_eq!(e.durable(), Lsn(1));
    assert_eq!(log.reopen().last(), Lsn(1));
    assert!(e.is_idle());
}

#[test]
fn everything_that_could_reveal_an_undurable_fact_waits_with_it() {
    let log = MemLog::new();
    let mut e = open(&log);
    log.hold(true);
    deposit(&mut e, 1, b"a", 5);
    e.tick();

    let a = Caller::key(b"a");
    e.query(2, &a, None, Query::Balance);
    e.command(3, &a, None, Command::Withdraw(100));
    e.command(4, &a, None, Command::Touch);
    e.subscribe(5, b"a");
    e.signal(6, b"a", Bytes::from_static(b"hi"));
    e.unsubscribe(5, b"a");
    e.query(7, &Caller::key(b"other"), None, Query::Total);
    for _ in 0..5 {
        e.tick();
        assert!(drain(&mut e).is_empty());
    }

    log.hold(false);
    e.tick();
    assert_eq!(
        drain(&mut e),
        vec![
            (1, accepted(1, 5)),
            (
                2,
                Outcome::Answer {
                    position: pos(1),
                    answer: Answer(5)
                }
            ),
            (
                3,
                Outcome::Rejected(Rejection::Insufficient {
                    balance: 5,
                    wanted: 100
                })
            ),
            (4, accepted(1, 5)),
            (
                5,
                Outcome::Subscribed {
                    mark: zr_core::Mark::whole(pos(1))
                }
            ),
            (5, signal_push(b"a", 1, b"hi")),
            (6, Outcome::Signalled),
            (5, Outcome::Unsubscribed),
            (
                7,
                Outcome::Answer {
                    position: pos(1),
                    answer: Answer(5)
                }
            ),
        ]
    );
}

#[test]
fn what_rests_only_on_durable_state_comes_out_at_once() {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 5))]);

    let a = Caller::key(b"a");
    e.query(2, &a, None, Query::Balance);
    e.command(3, &a, None, Command::Withdraw(6));
    e.command(4, &a, None, Command::Touch);
    assert_eq!(
        drain(&mut e),
        vec![
            (
                2,
                Outcome::Answer {
                    position: pos(1),
                    answer: Answer(5)
                }
            ),
            (
                3,
                Outcome::Rejected(Rejection::Insufficient {
                    balance: 5,
                    wanted: 6
                })
            ),
            (4, accepted(1, 5)),
        ],
        "no tick and no disk were needed"
    );
    assert_eq!(log.appends(), 1);
}

#[test]
fn records_decided_during_a_sync_go_out_together_in_the_next_batch() {
    let log = MemLog::new();
    let mut e = open(&log);
    log.hold(true);
    deposit(&mut e, 1, b"a", 1);
    e.tick();
    for token in 2..=11 {
        deposit(&mut e, token, b"a", 1);
        e.tick();
    }
    assert_eq!(log.appends(), 0);

    log.hold(false);
    e.tick();
    assert_eq!(
        drain(&mut e),
        vec![(1, accepted(1, 1))],
        "only the first batch is durable"
    );
    assert_eq!(log.appends(), 1);
    e.tick();
    let rest = drain(&mut e);
    assert_eq!(rest.len(), 10);
    assert_eq!(rest[9], (11, accepted(11, 11)));
    assert_eq!(log.appends(), 2, "ten records, one append");
    assert_eq!(e.stats().batches, 2);
    assert_eq!(e.stats().records, 11);
}

#[test]
fn relaxed_durability_releases_at_once_and_still_writes() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        durability: Durability::Relaxed,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg);
    log.hold(true);
    deposit(&mut e, 1, b"a", 5);
    assert_eq!(drain(&mut e), vec![(1, accepted(1, 5))]);
    log.hold(false);
    settle(&mut e);
    assert_eq!(log.reopen().last(), Lsn(1));
}

// ---- rule 2: a failed append stops the partition

#[test]
fn a_failed_append_stops_the_partition_and_nothing_decided_on_it_is_released() {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 5))]);
    e.subscribe(50, b"a");
    e.subscribe(51, b"b");
    assert_eq!(drain(&mut e).len(), 2);

    log.fail_next_appends(1);
    log.hold(true);
    let a = Caller::key(b"a");
    deposit(&mut e, 2, b"a", 7);
    e.tick();
    deposit(&mut e, 3, b"a", 1);
    e.query(4, &a, None, Query::Balance);
    e.command(5, &a, None, Command::Withdraw(1000));
    e.subscribe(52, b"a");
    assert!(drain(&mut e).is_empty());
    log.hold(false);
    e.tick();

    assert!(e.is_stopped());
    let out = drain(&mut e);
    let tokens: Vec<u64> = out.iter().map(|(t, _)| *t).collect();
    // The pushes for the two deposits are dropped, not sent. Every request
    // is answered once, and every subscriber is told once.
    let mut sorted = tokens.clone();
    sorted.sort();
    assert_eq!(sorted, vec![2, 3, 4, 5, 50, 51, 52]);
    for (token, outcome) in &out {
        match token {
            // A subscription that was in place is ended with a notice.
            50 | 51 => {
                let key: &[u8] = if *token == 50 { b"a" } else { b"b" };
                assert!(
                    matches!(outcome, Outcome::Ended { key: k, refusal }
                        if k == key && refusal.code == RefusalCode::Stopped),
                    "token {token} got {outcome:?}"
                );
                assert!(!outcome.is_answer() && outcome.is_final());
            }
            // Every request, the subscribe that was still waiting included,
            // gets its one answer.
            _ => {
                assert!(
                    refused(outcome, RefusalCode::Stopped),
                    "token {token} got {outcome:?}"
                );
                assert!(outcome.is_answer());
            }
        }
    }
    assert_eq!(
        &tokens[..5],
        &[2, 3, 4, 5, 52],
        "requests are answered in order"
    );

    // From here on everything is refused, and the log is left alone.
    let appends = log.appends();
    deposit(&mut e, 6, b"a", 1);
    e.query(7, &a, None, Query::Balance);
    e.signal(8, b"a", Bytes::new());
    e.subscribe(9, b"a");
    e.unsubscribe(10, b"a");
    assert!(!e.tick());
    let out = drain(&mut e);
    assert_eq!(out.len(), 5);
    assert!(out.iter().all(|(_, o)| refused(o, RefusalCode::Stopped)));
    assert!(
        e.can_accept(),
        "a stopped engine keeps taking messages so that it can refuse them"
    );
    assert_eq!(log.appends(), appends);
    assert_eq!(
        log.reopen().last(),
        Lsn(1),
        "the failed batch is not in the log"
    );

    // A restart finds what was acknowledged and nothing else.
    let mut again = open(&log);
    assert_eq!(again.state().balance(b"a"), 5);
    deposit(&mut again, 1, b"a", 1);
    assert_eq!(settle(&mut again), vec![(1, accepted(2, 6))]);
}

#[test]
fn outcomes_that_were_already_durable_survive_a_stop() {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    e.tick();
    e.tick();
    // Durable, but not collected yet.
    assert_eq!(e.durable(), Lsn(1));
    log.fail_next_appends(1);
    deposit(&mut e, 2, b"a", 5);
    e.tick();
    e.tick();
    assert!(e.is_stopped());
    let out = drain(&mut e);
    assert_eq!(out[0], (1, accepted(1, 5)));
    assert!(refused(&out[1].1, RefusalCode::Stopped));
    assert_eq!(out.len(), 2);
}

#[test]
fn every_request_gets_exactly_one_answer_whatever_happens() {
    // Subscribe, unsubscribe and lag, all before anything is durable, and
    // then the append fails. Each request is answered once; a subscription
    // nobody was told about gets no notice.
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_pushes: 1,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg);
    e.subscribe(90, b"z");
    assert_eq!(drain(&mut e).len(), 1);

    log.fail_next_appends(1);
    log.hold(true);
    deposit(&mut e, 1, b"a", 1);
    e.tick();
    e.subscribe(10, b"a"); // waiting, then unsubscribed
    e.unsubscribe(10, b"a");
    e.subscribe(11, b"a"); // waiting
    e.subscribe(12, b"a"); // waiting, then lagged
    deposit(&mut e, 2, b"a", 1); // one push fits; the other subscriber lags
    e.subscribe(90, b"z"); // in place already, asked for again
    log.hold(false);
    e.tick();
    assert!(e.is_stopped());

    let out = drain(&mut e);
    let answers = |token: u64| {
        out.iter()
            .filter(|(t, o)| *t == token && o.is_answer())
            .count()
    };
    let notices = |token: u64| {
        out.iter()
            .filter(|(t, o)| *t == token && !o.is_answer())
            .count()
    };
    assert_eq!(answers(1), 1);
    assert_eq!(answers(2), 1);
    assert_eq!(answers(10), 2, "the subscribe and the unsubscribe: {out:?}");
    assert_eq!(answers(11), 1);
    assert_eq!(answers(12), 1);
    assert_eq!(answers(90), 1, "the second subscribe");
    assert_eq!(notices(10), 0);
    assert_eq!(notices(11), 0, "it was never told it was subscribed");
    assert_eq!(
        notices(90),
        1,
        "the subscription that was in place is ended"
    );
    // The one that lagged before anything was durable is told that it is
    // over, although its `Subscribed` became a refusal. A notice for a
    // subscription that was never confirmed is harmless and is not counted
    // as an answer.
    assert_eq!(notices(12), 1);
    assert!(
        out.iter()
            .any(|(t, o)| *t == 12 && matches!(o, Outcome::Ended { .. }))
    );
    assert!(
        out.iter()
            .all(|(_, o)| !matches!(o, Outcome::Push { .. } | Outcome::Subscribed { .. }))
    );
    assert!(
        out.iter()
            .filter(|(_, o)| o.is_answer())
            .all(|(_, o)| refused(o, RefusalCode::Stopped))
    );
}

// ---- rule 3: idempotency

#[test]
fn a_repeated_command_is_not_decided_twice() {
    let log = MemLog::new();
    let mut e = open(&log);
    let a = Caller::key(b"a");
    let key = Some(IdemKey(77));

    // Repeated before the first is durable.
    log.hold(true);
    e.command(1, &a, key, Command::Deposit(5));
    e.command(2, &a, key, Command::Deposit(5));
    e.tick();
    assert!(
        drain(&mut e).is_empty(),
        "the repeat waits for the original"
    );
    log.hold(false);
    assert_eq!(
        settle(&mut e),
        vec![(1, accepted(1, 5)), (2, duplicate(1, 5))]
    );
    assert_eq!(e.state().balance(b"a"), 5);

    // Repeated after it is durable, with a different body: the stored reply
    // wins and nothing is decided.
    e.command(3, &a, key, Command::Deposit(900));
    assert_eq!(drain(&mut e), vec![(3, duplicate(1, 5))]);
    assert_eq!(e.state().balance(b"a"), 5);
    assert_eq!(log.reopen().last(), Lsn(1));
    assert_eq!(e.stats().duplicates, 2);

    // The same key for another account is another command.
    e.command(4, &Caller::key(b"b"), key, Command::Deposit(3));
    assert_eq!(settle(&mut e), vec![(4, accepted(2, 3))]);

    // Repeated after a restart.
    let mut e = open(&log);
    e.command(5, &a, key, Command::Deposit(5));
    e.command(6, &Caller::key(b"b"), key, Command::Deposit(3));
    assert_eq!(
        drain(&mut e),
        vec![(5, duplicate(1, 5)), (6, duplicate(2, 3))]
    );
    assert_eq!(e.state().total(), 8);

    // Repeated after a restart from a snapshot that covers it.
    let bytes = snapshot(&e);
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        Some((Lsn(2), &bytes)),
        EngineConfig::default(),
    )
    .unwrap();
    e.command(7, &a, key, Command::Deposit(5));
    assert_eq!(drain(&mut e), vec![(7, duplicate(1, 5))]);
    assert_eq!(e.state().total(), 8);
}

#[test]
fn routing_keys_that_share_a_hash_still_scope_their_commands_apart() {
    // Two routing keys that differ but have the same 64-bit hash.
    let one = 0xc9d5_0fcf_987e_dbc1u64.to_le_bytes();
    let two = 0x6849_f0ea_c080_7b28u64.to_le_bytes();
    assert_ne!(one, two);
    assert_eq!(hash64(&one), hash64(&two));
    let log = MemLog::new();
    let mut e = open(&log);
    let key = Some(IdemKey(7));
    e.command(1, &Caller::key(&one), key, Command::Deposit(5));
    e.command(2, &Caller::key(&two), key, Command::Deposit(3));
    assert_eq!(
        settle(&mut e),
        vec![(1, accepted(1, 5)), (2, accepted(2, 3))],
        "the second is another command, not a repeat of the first"
    );
    // Each is remembered with its own reply, so the repeat of each is
    // answered from memory, and neither ever gets the other's reply. A
    // replay of the log and a snapshot remember the same.
    e.command(3, &Caller::key(&two), key, Command::Deposit(3));
    e.command(4, &Caller::key(&one), key, Command::Deposit(5));
    assert_eq!(
        settle(&mut e),
        vec![(3, duplicate(2, 3)), (4, duplicate(1, 5))]
    );
    let mut e = open(&log);
    e.command(5, &Caller::key(&one), key, Command::Deposit(5));
    e.command(6, &Caller::key(&two), key, Command::Deposit(3));
    assert_eq!(
        drain(&mut e),
        vec![(5, duplicate(1, 5)), (6, duplicate(2, 3))]
    );
    let bytes = snapshot(&e);
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        Some((Lsn(2), &bytes)),
        EngineConfig::default(),
    )
    .unwrap();
    e.command(7, &Caller::key(&one), key, Command::Deposit(5));
    e.command(8, &Caller::key(&two), key, Command::Deposit(3));
    assert_eq!(
        settle(&mut e),
        vec![(7, duplicate(1, 5)), (8, duplicate(2, 3))]
    );
    assert_eq!(e.state().total(), 8);
}

#[test]
fn a_command_with_a_key_and_no_facts_is_remembered_too() {
    let log = MemLog::new();
    let mut e = open(&log);
    let a = Caller::key(b"a");
    deposit(&mut e, 1, b"a", 4);
    e.command(2, &a, Some(IdemKey(1)), Command::Touch);
    assert_eq!(
        settle(&mut e),
        vec![(1, accepted(1, 4)), (2, accepted(2, 4))]
    );
    deposit(&mut e, 3, b"a", 4);
    e.command(4, &a, Some(IdemKey(1)), Command::Touch);
    // The repeat rests on a durable record, so it does not wait for the
    // command before it (D161).
    assert_eq!(
        settle(&mut e),
        vec![(4, duplicate(2, 4)), (3, accepted(3, 8))],
        "the repeat gets the reply of the first time, not the balance of now"
    );
}

#[test]
fn a_rejected_command_writes_nothing_and_is_decided_again() {
    let log = MemLog::new();
    let mut e = open(&log);
    let a = Caller::key(b"a");
    let key = Some(IdemKey(9));
    e.command(1, &a, key, Command::Withdraw(5));
    assert_eq!(
        drain(&mut e),
        vec![(
            1,
            Outcome::Rejected(Rejection::Insufficient {
                balance: 0,
                wanted: 5
            })
        )]
    );
    assert_eq!(e.assigned(), Lsn(0));
    deposit(&mut e, 2, b"a", 10);
    e.command(3, &a, key, Command::Withdraw(5));
    assert_eq!(
        settle(&mut e),
        vec![(2, accepted(1, 10)), (3, accepted(2, 5))]
    );
}

#[test]
fn a_command_with_no_facts_and_no_key_writes_no_record() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.command(1, &Caller::key(b"a"), None, Command::Touch);
    assert_eq!(drain(&mut e), vec![(1, accepted(0, 0))]);
    assert!(e.is_idle());
    assert!(!e.tick());
    assert_eq!(log.appends(), 0);
}

#[test]
fn the_idempotency_table_is_bounded_and_forgets_the_oldest() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        idem_entries: 3,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg.clone());
    let a = Caller::key(b"a");
    for i in 1..=5u64 {
        e.command(i, &a, Some(IdemKey(i as u128)), Command::Deposit(1));
    }
    settle(&mut e);
    assert_eq!(e.stats().remembered, 3);
    e.command(10, &a, Some(IdemKey(5)), Command::Deposit(1));
    e.command(11, &a, Some(IdemKey(1)), Command::Deposit(1));
    assert_eq!(
        settle(&mut e),
        vec![(10, duplicate(5, 5)), (11, accepted(6, 6))]
    );

    // A restart remembers exactly the same commands: 4, 5 and 1.
    let before = snapshot(&e);
    drop(e);
    let mut again = open_with(&log, cfg);
    assert_eq!(snapshot(&again), before);
    again.command(1, &a, Some(IdemKey(5)), Command::Deposit(1));
    again.command(2, &a, Some(IdemKey(1)), Command::Deposit(1));
    again.command(3, &a, Some(IdemKey(3)), Command::Deposit(1));
    assert_eq!(
        settle(&mut again),
        vec![
            (1, duplicate(5, 5)),
            (2, duplicate(6, 6)),
            (3, accepted(7, 7))
        ]
    );
}

#[test]
fn a_second_writer_on_the_same_log_is_noticed() {
    // Two engines on one log break the rule of one writer per partition.
    // The one that finds the log somewhere it did not put it stops.
    let log = MemLog::new();
    let mut one = open(&log);
    let mut two = open(&log);
    deposit(&mut one, 1, b"a", 1);
    assert_eq!(settle(&mut one), vec![(1, accepted(1, 1))]);
    deposit(&mut two, 2, b"a", 1);
    let out = settle(&mut two);
    assert!(refused(&out[0].1, RefusalCode::Stopped), "{out:?}");
    assert!(two.is_stopped());
}

// ---- bounds

#[test]
fn a_full_engine_says_so_and_refuses() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_waiting: 3,
        retry_after_ms: 7,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg);
    log.hold(true);
    for token in 1..=3 {
        assert!(e.can_accept());
        deposit(&mut e, token, b"a", 1);
    }
    assert!(!e.can_accept());
    deposit(&mut e, 4, b"a", 1);
    e.query(5, &Caller::key(b"a"), None, Query::Balance);
    assert_eq!(
        e.state().balance(b"a"),
        3,
        "the refused command was not decided"
    );
    e.tick();
    log.hold(false);
    let out = settle(&mut e);
    assert_eq!(out.len(), 5);
    // The refusals rest on nothing that is not durable, so they come out
    // ahead of the commands that wait for the disk (D158).
    assert_eq!(out[0], (4, Outcome::Refused(Refusal::overloaded(7))));
    assert_eq!(out[1], (5, Outcome::Refused(Refusal::overloaded(7))));
    assert!(e.can_accept());
    assert_eq!(e.stats().refused, 2);
}

#[test]
fn a_refusal_and_the_repeat_of_a_durable_command_do_not_wait_for_the_disk() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_waiting: 2,
        retry_after_ms: 7,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg);
    let key = Some(IdemKey(9));
    e.command(1, &Caller::key(b"a"), key, Command::Deposit(5));
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 5))]);
    // The next command waits for a sync that does not come yet.
    log.hold(true);
    deposit(&mut e, 2, b"a", 1);
    e.tick();
    // A repeat of the first, durable command, and a command refused for
    // want of room: neither reveals anything that is not durable.
    e.command(3, &Caller::key(b"a"), key, Command::Deposit(5));
    deposit(&mut e, 4, b"a", 1);
    assert_eq!(
        drain(&mut e),
        vec![
            (3, duplicate(1, 5)),
            (4, Outcome::Refused(Refusal::overloaded(7)))
        ]
    );
    log.hold(false);
    assert_eq!(settle(&mut e), vec![(2, accepted(2, 6))]);
}

#[test]
fn the_repeat_of_a_command_not_yet_durable_waits_for_it() {
    let log = MemLog::new();
    let mut e = open(&log);
    let key = Some(IdemKey(9));
    log.hold(true);
    e.command(1, &Caller::key(b"a"), key, Command::Deposit(5));
    e.tick();
    e.command(2, &Caller::key(b"a"), key, Command::Deposit(5));
    assert!(
        drain(&mut e).is_empty(),
        "the repeat would reveal a fact that is not durable"
    );
    log.hold(false);
    assert_eq!(
        settle(&mut e),
        vec![(1, accepted(1, 5)), (2, duplicate(1, 5))]
    );
}

#[test]
fn a_subscription_that_is_cut_gets_none_of_what_was_held_for_it() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.subscribe(1, b"a");
    e.subscribe(2, b"a");
    assert_eq!(settle(&mut e).len(), 2);
    log.hold(true);
    deposit(&mut e, 3, b"a", 5);
    e.tick();
    assert!(e.cut_subscription(&1, b"a"));
    assert!(!e.cut_subscription(&1, b"a"), "it is cut already");
    log.hold(false);
    let out = settle(&mut e);
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!(out[0], (3, accepted(1, 5)));
    assert_eq!(out[1].0, 2, "the other subscriber still gets its item");
    assert!(matches!(out[1].1, Outcome::Push { .. }));
}

#[test]
fn a_batch_never_exceeds_what_the_log_takes() {
    // The log takes 1000 framed bytes in one append. Each record here is a
    // little over 100.
    let log = MemLog::with_max_batch(1000);
    let mut e = open(&log);
    log.hold(true);
    let mut sent = 0;
    let mut refused_some = false;
    for token in 1..=40 {
        if !e.can_accept() {
            refused_some = true;
            e.tick();
            log.hold(false);
            e.tick();
            log.hold(true);
            continue;
        }
        e.command(token, &Caller::key(b"a"), None, Command::Pad(100));
        sent += 1;
    }
    log.hold(false);
    let out = settle(&mut e);
    assert!(refused_some, "the engine reported a full batch");
    assert_eq!(out.len(), sent);
    assert!(
        out.iter()
            .all(|(_, o)| matches!(o, Outcome::Accepted { .. })),
        "{out:?}"
    );
    assert_eq!(e.state().padded, 100 * sent as u64);
    assert!(
        log.appends() >= 4,
        "it took several appends, none over the limit"
    );
}

#[test]
fn a_record_that_can_never_fit_is_refused_and_changes_nothing() {
    let log = MemLog::with_max_batch(1000);
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    settle(&mut e);
    let before = snapshot(&e);

    e.command(2, &Caller::key(b"a"), Some(IdemKey(4)), Command::Pad(2000));
    let out = drain(&mut e);
    assert!(refused(&out[0].1, RefusalCode::TooLarge), "{out:?}");
    assert_eq!(snapshot(&e), before, "not a byte of the partition changed");
    assert_eq!(e.assigned(), Lsn(1));
    assert!(e.is_idle());

    // The key was not used up, and the engine carries on.
    e.command(3, &Caller::key(b"a"), Some(IdemKey(4)), Command::Pad(10));
    assert_eq!(settle(&mut e), vec![(3, accepted(2, 5))]);
}

/// A log that ends one short of the last position there is, as a log can
/// only after 2^64 - 2 records, or with damage that passes its checks. It
/// holds no record and takes none.
struct AtTheEnd;

impl Log for AtTheEnd {
    fn last(&self) -> Lsn {
        Lsn(u64::MAX - 1)
    }

    fn first(&self) -> Lsn {
        Lsn(u64::MAX)
    }

    fn begin_append(&mut self, _: &Records) -> Result<(), LogError> {
        Err(LogError::Stopped)
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        None
    }

    fn replay(
        &mut self,
        _: Lsn,
        _: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        Ok(())
    }

    fn release_before(&mut self, _: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Err(LogError::Stopped)
    }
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
fn no_partition_reaches_the_last_position_there_is() {
    // From a snapshot found by fuzzing: that of an empty partition, said to
    // have been taken at the last position there is, 2^64 - 1. It restored,
    // and the partition then ran its position past the end.
    let empty = snapshot(&open(&MemLog::new()));
    let last = moved_to(empty.clone(), u64::MAX);
    assert!(matches!(
        Core::restore(Arc::new(Ledger), 0, 0, 0, Lsn(u64::MAX), &last),
        Err(EngineError::Snapshot(_))
    ));

    // One short of it, a partition takes no record there.
    let short = moved_to(empty, u64::MAX - 1);
    let mut core = Core::restore(Arc::new(Ledger), 0, 0, 0, Lsn(u64::MAX - 1), &short).unwrap();
    let mut record = Vec::new();
    let mut writer = RecordWriter::begin(&mut record, Timestamp(1), None, None, b"a", b"");
    let cctx = CodecCtx::new(
        0,
        b"a",
        Position {
            partition: 0,
            lsn: Lsn(u64::MAX),
        },
    );
    writer.fact(|out| Ledger.encode_fact(&Fact::Deposited(5), &cctx, out));
    writer.finish();
    assert!(matches!(
        core.apply_record(Lsn(u64::MAX), &record),
        Err(EngineError::Record { .. })
    ));
    assert_eq!(core.applied(), Lsn(u64::MAX - 1));

    // Nor does an engine on a log that ends there decide a command, however
    // many it is given.
    let mut e: E = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(AtTheEnd),
        Some((Lsn(u64::MAX - 1), &short)),
        EngineConfig::default(),
    )
    .unwrap();
    let before = snapshot(&e);
    deposit(&mut e, 1, b"a", 5);
    deposit(&mut e, 2, b"a", 5);
    let out = settle(&mut e);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(
        out.iter().all(|(_, o)| refused(o, RefusalCode::Internal)),
        "{out:?}"
    );
    assert_eq!(snapshot(&e), before, "not a byte of the partition changed");
    assert_eq!(e.assigned(), Lsn(u64::MAX - 1));
}

/// A snapshot of an empty partition at `lsn` that remembers `commands`, each
/// an idempotency key, a routing key, a position and a reply.
fn remembering(lsn: u64, commands: &[(u128, &[u8], u64, &[u8])]) -> Vec<u8> {
    let empty = snapshot(&open(&MemLog::new()));
    // It ends with no command, no timer and the checksum.
    let end = empty.len() - 6;
    assert_eq!(empty[end..end + 2], [0, 0]);
    let mut bytes = moved_to(empty, lsn)[..end].to_vec();
    put_var(&mut bytes, commands.len() as u64);
    for (idem, key, at, reply) in commands {
        bytes.extend_from_slice(&idem.to_le_bytes());
        put_var(&mut bytes, key.len() as u64);
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(&at.to_le_bytes());
        put_var(&mut bytes, reply.len() as u64);
        bytes.extend_from_slice(reply);
    }
    put_var(&mut bytes, 0);
    let crc = zr_base::crc32c(&bytes);
    bytes.extend_from_slice(&crc.to_le_bytes());
    bytes
}

#[test]
fn a_snapshot_that_remembers_a_command_twice_gives_one_that_restores() {
    // From a snapshot found by fuzzing, which remembered one command twice
    // at the same position. The partition restored from it listed the
    // command twice and counted it once, so its own snapshot did not
    // restore.
    let twice = remembering(
        6,
        &[
            (1, b"alice", 1, b"100"),
            (0, b"alice", 0, b""),
            (0, b"alice", 0, b""),
        ],
    );
    let core = Core::restore(Arc::new(Ledger), 0, 7, 200, Lsn(6), &twice).unwrap();
    assert_eq!(core.remembered(), 2);
    let mut bytes = Vec::new();
    assert!(core.snapshot(&mut bytes));
    assert_eq!(
        bytes,
        remembering(6, &[(1, b"alice", 1, b"100"), (0, b"alice", 0, b"")])
    );
    let again = Core::restore(Arc::new(Ledger), 0, 7, 200, Lsn(6), &bytes).unwrap();
    assert_eq!(again.remembered(), 2);
}

#[test]
fn a_position_the_partition_has_not_reached_is_refused() {
    let log = MemLog::new();
    let mut e = open(&log);
    deposit(&mut e, 1, b"a", 5);
    let a = Caller::key(b"a");
    e.query(2, &a, Some(Lsn(1)), Query::Balance);
    e.query(3, &a, Some(Lsn(2)), Query::Balance);
    // The refusal tells how far the partition has gone, the deposit
    // counted, so it waits for the deposit to be durable as the answer does.
    let early = drain(&mut e);
    assert!(early.is_empty(), "{early:?}");
    let out = settle(&mut e);
    assert_eq!(out.len(), 3, "{out:?}");
    assert_eq!(out[0], (1, accepted(1, 5)));
    assert_eq!(
        out[1],
        (
            2,
            Outcome::Answer {
                position: pos(1),
                answer: Answer(5)
            }
        )
    );
    assert_eq!(out[2].0, 3);
    assert!(refused(&out[2].1, RefusalCode::BadMessage));
    assert_eq!(out[2].1, Outcome::Refused(Refusal::no_such_position()));
}

// ---- timers

fn remind(e: &mut E, token: u64, key: &[u8], id: u64, after: u64, note: &[u8]) {
    e.command(
        token,
        &Caller::key(key),
        None,
        Command::Remind {
            id,
            after,
            note: note.to_vec(),
        },
    );
}

#[test]
fn a_timer_fires_once_when_due_and_not_again_after_a_restart() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.set_time(Timestamp(1_000));
    remind(&mut e, 1, b"a", 7, 500, b"tea");
    settle(&mut e);
    assert_eq!(e.next_timer(), Some(Timestamp(1_500)));
    assert_eq!(e.stats().timers, 1);

    e.set_time(Timestamp(1_499));
    assert!(!e.tick(), "not due yet");
    e.set_time(Timestamp(1_500));
    settle(&mut e);
    assert_eq!(e.state().reminded, 1);
    assert_eq!(e.state().last_note, b"tea");
    assert_eq!(e.next_timer(), None);
    assert_eq!(e.assigned(), Lsn(2), "the firing is a record");
    assert_eq!(e.stats().timers_fired, 1);

    let mut again = open(&log);
    again.set_time(Timestamp(10_000));
    settle(&mut again);
    assert_eq!(again.state().reminded, 1);
    assert_eq!(again.assigned(), Lsn(2));
    assert_eq!(snapshot(&again), snapshot(&e));
}

#[test]
fn a_timer_set_before_a_restart_fires_after_it() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.set_time(Timestamp(1_000));
    remind(&mut e, 1, b"a", 7, 500, b"tea");
    remind(&mut e, 2, b"b", 8, 100, b"milk");
    e.command(3, &Caller::key(b"b"), None, Command::Forget { id: 8 });
    settle(&mut e);
    drop(e);

    let mut e = open(&log);
    assert_eq!(e.stats().timers, 1, "the cancelled one is gone");
    assert_eq!(
        e.now(),
        Timestamp(1_000),
        "time picks up where the log left it"
    );
    e.set_time(Timestamp(5_000));
    settle(&mut e);
    assert_eq!(e.state().reminded, 1);
    assert_eq!(e.state().last_note, b"tea");
}

#[test]
fn a_timer_that_leads_to_nothing_still_does_not_fire_again() {
    for note in [&b"drop"[..], b"reject"] {
        let log = MemLog::new();
        let mut e = open(&log);
        e.set_time(Timestamp(1_000));
        remind(&mut e, 1, b"a", 7, 500, note);
        settle(&mut e);
        e.set_time(Timestamp(2_000));
        settle(&mut e);
        assert_eq!(e.state().reminded, 0);
        assert_eq!(e.stats().timers, 0);
        assert_eq!(e.assigned(), Lsn(2), "a record says the timer fired");
        assert_eq!(e.stats().timers_fired, 1);

        let mut again = open(&log);
        again.set_time(Timestamp(9_000));
        settle(&mut again);
        assert_eq!(again.assigned(), Lsn(2), "nothing fired a second time");
        assert_eq!(again.stats().timers, 0);
    }
}

#[test]
fn a_timer_may_set_itself_again() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.set_time(Timestamp(1_000));
    remind(&mut e, 1, b"a", 7, 500, b"again");
    settle(&mut e);
    e.set_time(Timestamp(1_500));
    settle(&mut e);
    assert_eq!(e.state().reminded, 1);
    assert_eq!(e.next_timer(), Some(Timestamp(1_001_500)));
    e.set_time(Timestamp(1_001_500));
    settle(&mut e);
    assert_eq!(e.state().reminded, 2);
    assert_eq!(e.state().last_note, b"once more");
    assert_eq!(e.next_timer(), None);
}

#[test]
fn time_never_goes_backwards() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.set_time(Timestamp(5_000));
    e.set_time(Timestamp(100));
    assert_eq!(e.now(), Timestamp(5_000));
    remind(&mut e, 1, b"a", 7, 10, b"tea");
    settle(&mut e);
    assert_eq!(e.next_timer(), Some(Timestamp(5_010)));
}

#[test]
fn many_due_timers_fire_a_burst_at_a_time() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        timer_burst: 4,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg);
    for id in 0..10 {
        remind(&mut e, id, b"a", id, 1, b"tea");
    }
    settle(&mut e);
    e.set_time(Timestamp(100));
    e.tick();
    assert_eq!(e.stats().timers_fired, 4);
    settle(&mut e);
    assert_eq!(e.state().reminded, 10);
}

// ---- publish and subscribe

#[test]
fn a_subscriber_gets_what_is_published_for_its_key_once_it_is_durable() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.subscribe(100, b"a");
    e.subscribe(101, b"a");
    e.subscribe(102, b"b");
    assert_eq!(drain(&mut e).len(), 3);
    assert_eq!(e.stats().subscriptions, 3);

    log.hold(true);
    deposit(&mut e, 1, b"a", 5);
    e.command(2, &Caller::key(b"a"), None, Command::Withdraw(2));
    e.command(3, &Caller::key(b"a"), None, Command::Pad(3));
    e.tick();
    assert!(
        drain(&mut e).is_empty(),
        "nothing is pushed before it is durable"
    );
    log.hold(false);
    assert_eq!(
        settle(&mut e),
        vec![
            (1, accepted(1, 5)),
            (100, push(b"a", 1, b"deposited 5")),
            (101, push(b"a", 1, b"deposited 5")),
            (2, accepted(2, 3)),
            (100, push(b"a", 2, b"withdrew 2")),
            (101, push(b"a", 2, b"withdrew 2")),
            (3, accepted(3, 3)),
        ],
        "padding publishes nothing, and the subscriber of another key hears nothing"
    );

    e.unsubscribe(100, b"a");
    e.signal(4, b"a", Bytes::from_static(b"ping"));
    assert_eq!(
        drain(&mut e),
        vec![
            (100, Outcome::Unsubscribed),
            (101, signal_push(b"a", 3, b"ping")),
            (4, Outcome::Signalled)
        ]
    );
    assert_eq!(e.assigned(), Lsn(3), "a signal is never written");
    e.unsubscribe(100, b"a");
    assert_eq!(
        drain(&mut e),
        vec![(100, Outcome::Unsubscribed)],
        "ending twice is harmless"
    );
    assert!(e.drop_subscription(&101, b"a"));
    assert!(!e.drop_subscription(&101, b"a"));
    assert_eq!(e.stats().subscriptions, 1);
}

#[test]
fn a_subscriber_never_gets_an_item_from_before_it_subscribed() {
    let log = MemLog::new();
    let mut e = open(&log);
    log.hold(true);
    deposit(&mut e, 1, b"a", 5);
    e.tick();
    e.subscribe(100, b"a");
    deposit(&mut e, 2, b"a", 1);
    log.hold(false);
    assert_eq!(
        settle(&mut e),
        vec![
            (1, accepted(1, 5)),
            (
                100,
                Outcome::Subscribed {
                    mark: zr_core::Mark::whole(pos(1))
                }
            ),
            (2, accepted(2, 6)),
            (100, push(b"a", 2, b"deposited 1")),
        ]
    );
}

#[test]
fn a_timer_publishes_like_any_other_record() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.set_time(Timestamp(1_000));
    remind(&mut e, 1, b"a", 7, 5, b"tea");
    e.subscribe(100, b"a");
    settle(&mut e);
    e.set_time(Timestamp(2_000));
    assert_eq!(settle(&mut e), vec![(100, push(b"a", 2, b"reminded tea"))]);
}

#[test]
fn a_subscriber_there_is_no_room_for_is_told_once_and_removed() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_pushes: 2,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg);
    e.subscribe(100, b"a");
    drain(&mut e);
    log.hold(true);
    for token in 1..=4 {
        deposit(&mut e, token, b"a", 1);
    }
    e.tick();
    log.hold(false);
    let out = settle(&mut e);
    let pushes = out
        .iter()
        .filter(|(t, o)| *t == 100 && matches!(o, Outcome::Push { .. }))
        .count();
    assert_eq!(pushes, 2);
    let lagged: Vec<&Out> = out
        .iter()
        .filter(|(_, o)| matches!(o, Outcome::Lagged { .. }))
        .map(|(_, o)| o)
        .collect();
    assert_eq!(
        lagged,
        vec![&Outcome::Lagged {
            key: Bytes::from_static(b"a"),
            position: pos(3)
        }]
    );
    assert_eq!(
        out.iter()
            .filter(|(_, o)| matches!(o, Outcome::Accepted { .. }))
            .count(),
        4
    );
    assert_eq!(e.stats().subscriptions, 0);
    assert_eq!(e.stats().lagged, 1);
}

#[test]
fn subscriptions_are_bounded() {
    let log = MemLog::new();
    let cfg = EngineConfig {
        max_subscriptions: 2,
        ..EngineConfig::default()
    };
    let mut e = open_with(&log, cfg);
    e.subscribe(1, b"a");
    e.subscribe(2, b"a");
    e.subscribe(2, b"a");
    e.subscribe(3, b"a");
    let out = drain(&mut e);
    assert_eq!(out.len(), 4);
    // The refusal waits for nothing, so it comes out first (D158).
    assert_eq!(out[0].0, 3);
    assert!(refused(&out[0].1, RefusalCode::Overloaded));
    assert!(
        matches!(out[3].1, Outcome::Subscribed { .. }),
        "subscribing again is the same subscription"
    );
    assert_eq!(e.stats().subscriptions, 2);
}

// ---- hooks

#[derive(Default)]
struct Audit {
    seen: Vec<(Lsn, Vec<u8>, Vec<Fact>)>,
}

impl Hooks<Ledger> for Audit {
    const AFTER_COMMIT: bool = true;

    fn before_decide(
        &mut self,
        command: &Command,
        _ctx: &zr_core::DecideCtx<'_>,
    ) -> Result<Option<Command>, Rejection> {
        match command {
            Command::Deposit(13) => Err(Rejection::Refused("unlucky".into())),
            Command::Deposit(7) => Ok(Some(Command::Deposit(70))),
            _ => Ok(None),
        }
    }

    fn after_commit(&mut self, lsn: Lsn, key: &[u8], facts: &[Fact]) {
        self.seen.push((lsn, key.to_vec(), facts.to_vec()));
    }
}

#[test]
fn hooks_run_before_a_decision_and_after_a_record_is_durable() {
    let log = MemLog::new();
    let mut e: E<Audit> = Engine::open(
        Arc::new(Ledger),
        Audit::default(),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    log.hold(true);
    deposit(&mut e, 1, b"a", 13);
    deposit(&mut e, 2, b"a", 7);
    deposit(&mut e, 3, b"b", 1);
    e.tick();
    assert!(e.hooks().seen.is_empty(), "nothing is durable yet");
    log.hold(false);
    assert_eq!(
        settle(&mut e),
        vec![
            (1, Outcome::Rejected(Rejection::Refused("unlucky".into()))),
            (2, accepted(1, 70)),
            (3, accepted(2, 1)),
        ]
    );
    assert_eq!(
        e.hooks().seen,
        vec![
            (Lsn(1), b"a".to_vec(), vec![Fact::Deposited(70)]),
            (Lsn(2), b"b".to_vec(), vec![Fact::Deposited(1)]),
        ]
    );
}

// ---- recovery

/// A long random run with every kind of message, appends held and released
/// at random, and time moving.
fn random_run(e: &mut E, log: &MemLog, rng: &mut Rng, steps: u32) {
    let accounts: [&[u8]; 5] = [b"ann", b"bob", b"cy", b"dee", b"eve"];
    let notes: [&[u8]; 4] = [b"tea", b"drop", b"reject", b"again"];
    let mut now = e.now().0.max(1_000);
    for step in 0..steps {
        let key = accounts[rng.below(5) as usize];
        let caller = Caller::key(key);
        let idem = rng.chance(1, 3).then(|| IdemKey(rng.below(40) as u128));
        match rng.below(10) {
            0..=3 => e.command(
                step as u64,
                &caller,
                idem,
                Command::Deposit(rng.range(1, 50)),
            ),
            4..=5 => e.command(
                step as u64,
                &caller,
                idem,
                Command::Withdraw(rng.range(1, 60)),
            ),
            6 => e.command(step as u64, &caller, idem, Command::Touch),
            7 => {
                let note = notes[rng.below(4) as usize].to_vec();
                let command = Command::Remind {
                    id: rng.below(12),
                    after: rng.range(1, 5_000),
                    note,
                };
                e.command(step as u64, &caller, idem, command);
            }
            8 => e.command(
                step as u64,
                &caller,
                idem,
                Command::Forget { id: rng.below(12) },
            ),
            _ => e.query(step as u64, &caller, None, Query::Total),
        }
        if rng.chance(1, 4) {
            now += rng.range(1, 2_000);
            e.set_time(Timestamp(now));
        }
        if rng.chance(1, 5) {
            log.hold(rng.chance(1, 2));
        }
        if rng.chance(2, 3) {
            e.tick();
        }
        drain(e);
    }
    log.hold(false);
    settle(e);
}

#[test]
fn a_partition_replayed_from_its_log_is_the_partition_that_wrote_it() {
    for seed in 0..40 {
        let log = MemLog::new();
        let cfg = EngineConfig {
            idem_entries: 16,
            ..EngineConfig::default()
        };
        let mut e = open_with(&log, cfg.clone());
        let mut rng = Rng::new(seed);
        random_run(&mut e, &log, &mut rng, 400);
        let live = snapshot(&e);
        let middle = e.assigned();

        // From nothing.
        let replayed = open_with(&log, cfg.clone());
        assert_eq!(
            snapshot(&replayed),
            live,
            "seed {seed}: replay from the start"
        );
        assert_eq!(replayed.state(), e.state(), "seed {seed}");

        // From a snapshot and the records after it.
        random_run(&mut e, &log, &mut rng, 400);
        let from_snapshot: E = Engine::open(
            Arc::new(Ledger),
            (),
            Box::new(log.reopen()),
            Some((middle, &live)),
            cfg.clone(),
        )
        .unwrap();
        assert_eq!(
            snapshot(&from_snapshot),
            snapshot(&e),
            "seed {seed}: snapshot and tail"
        );
        assert_eq!(
            snapshot(&open_with(&log, cfg)),
            snapshot(&e),
            "seed {seed}: full replay"
        );
        assert!(
            e.stats().timers_fired > 0 && e.stats().duplicates > 0,
            "seed {seed}: the run was not trivial"
        );
    }
}

#[test]
fn a_snapshot_that_does_not_belong_to_the_log_is_refused() {
    let log = MemLog::new();
    let mut e = open(&log);
    for token in 1..=5 {
        deposit(&mut e, token, b"a", 1);
    }
    settle(&mut e);
    let bytes = snapshot(&e);
    let open_from = |log: &MemLog, at: u64, bytes: &[u8]| -> Result<E, _> {
        Engine::open(
            Arc::new(Ledger),
            (),
            Box::new(log.reopen()),
            Some((Lsn(at), bytes)),
            EngineConfig::default(),
        )
    };
    assert!(open_from(&log, 5, &bytes).is_ok());
    assert!(
        open_from(&log, 4, &bytes).is_err(),
        "stored under the wrong position"
    );
    let mut damaged = bytes.clone();
    damaged[20] ^= 1;
    assert!(open_from(&log, 5, &damaged).is_err(), "damaged");
    assert!(
        open_from(&log, 5, &bytes[..bytes.len() - 1]).is_err(),
        "cut short"
    );
    assert!(
        open_from(&MemLog::new(), 5, &bytes).is_err(),
        "ahead of the log"
    );

    // A log that has lost the records after the snapshot cannot be used
    // either, and neither can one that has lost its beginning with no
    // snapshot to start from.
    let mut handle = log.reopen();
    handle.release_before(Lsn(4)).unwrap();
    assert!(open_from(&log, 5, &bytes).is_ok());
    let none: Result<E, _> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    );
    assert!(
        none.is_err(),
        "the log starts at 4 and there is no snapshot"
    );
}

// ---- found by the simulator

#[test]
fn subscribers_of_many_keys_are_told_of_a_stop_in_key_order() {
    let run = || {
        let log = MemLog::new();
        let mut e = open(&log);
        let keys: Vec<Vec<u8>> = (0..16)
            .map(|i| format!("key-{:02}", (i * 7) % 16).into_bytes())
            .collect();
        for (token, key) in keys.iter().enumerate() {
            e.subscribe(token as u64, key);
        }
        settle(&mut e);
        e.halt("stopped by the test");
        drain(&mut e)
            .into_iter()
            .filter_map(|(token, outcome)| match outcome {
                Outcome::Ended { key, .. } => Some((key, token)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    let first = run();
    assert_eq!(first.len(), 16);
    assert!(
        first.windows(2).all(|w| w[0].0 < w[1].0),
        "not in key order: {first:?}"
    );
    for _ in 0..4 {
        assert_eq!(run(), first);
    }
}

#[test]
fn a_notice_that_a_subscription_ended_stays_a_notice_when_the_engine_stops() {
    let log = MemLog::new();
    let mut e = open(&log);
    e.subscribe(1, b"alice");
    settle(&mut e);
    // A command that is not yet durable holds the notice back, and then the
    // engine stops.
    deposit(&mut e, 2, b"bob", 5);
    e.end_subscriptions(Refusal::new(RefusalCode::ShuttingDown, "shutting down"));
    e.halt("stopped by the test");
    let out = drain(&mut e);
    let to_subscriber: Vec<&Out> = out
        .iter()
        .filter(|(t, _)| *t == 1)
        .map(|(_, o)| o)
        .collect();
    assert!(
        matches!(to_subscriber[..], [Outcome::Ended { refusal, .. }] if refusal.code == RefusalCode::Stopped),
        "{to_subscriber:?}"
    );
    let to_command: Vec<&Out> = out
        .iter()
        .filter(|(t, _)| *t == 2)
        .map(|(_, o)| o)
        .collect();
    assert!(
        matches!(to_command[..], [o] if refused(o, RefusalCode::Stopped)),
        "{to_command:?}"
    );
}
