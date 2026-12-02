//! An idempotency key is remembered for the tenant and the principal of the
//! caller who sent it, beside the routing key. Records and snapshots written
//! before that still load, and a command rebuilt from them answers a retry
//! from any caller.

use std::sync::Arc;

use zr_core::record::put_var;
use zr_core::{IdemKey, Log, Lsn, Position, Records, Timestamp};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Balance, Command, Ledger};

use zero_rs_engine::{Caller, Engine, EngineConfig, Outcome};

type Out = Outcome<Ledger>;
type E = Engine<Ledger, u64>;

/// The idempotency key of the commands here.
const IDEM: IdemKey = IdemKey(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);

/// The time the engines here are given.
const NOW: u64 = 0x100;

/// The record of a deposit of 5 into `acct` with idempotency key [`IDEM`]
/// at [`NOW`], as every release so far has written it: version 1, laid out
/// by hand.
const DEPOSIT_V1: &[u8] = &[
    0x01, // version 1
    0x01, // flags: an idempotency key
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // the time
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, // the idempotency key,
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, // low byte first
    0x04, b'a', b'c', b'c', b't', // the routing key
    0x01, b'5', // the reply: the balance after
    0x81, 0x80, 0x80, 0x00, // one fact
    0x89, 0x80, 0x80, 0x00, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, // the fact: deposited 5
];

fn open_with(log: &MemLog, snapshot: Option<(Lsn, &[u8])>, cfg: EngineConfig) -> E {
    let mut e = Engine::open(Arc::new(Ledger), (), Box::new(log.reopen()), snapshot, cfg).unwrap();
    e.set_time(Timestamp(NOW));
    e
}

fn open(log: &MemLog, snapshot: Option<(Lsn, &[u8])>) -> E {
    open_with(log, snapshot, EngineConfig::default())
}

/// A log that holds `records`, each as it is given.
fn log_of(records: &[&[u8]]) -> MemLog {
    let log = MemLog::new();
    let mut writer = log.reopen();
    let mut batch = Records::new();
    for record in records {
        batch.push(record);
    }
    writer.begin_append(&batch).unwrap();
    assert_eq!(
        writer.poll_append().map(|done| done.unwrap()),
        Some(Lsn(records.len() as u64))
    );
    log
}

/// A snapshot of version 2, as every release so far has written it, laid
/// out by hand: of partition 0 taken at `lsn`, with the time `at`, the
/// ledger's `accounts`, the commands it `remembers` (each an idempotency
/// key, a routing key, the position of its record and its reply), and no
/// timer.
fn snapshot_v2(
    lsn: u64,
    at: u64,
    accounts: &[(&[u8], u64)],
    remembers: &[(u128, &[u8], u64, &[u8])],
) -> Vec<u8> {
    let mut out = b"ZRSNAP\0\x02".to_vec();
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&lsn.to_le_bytes());
    out.extend_from_slice(&at.to_le_bytes());
    let mut app = Vec::new();
    app.extend_from_slice(&(accounts.len() as u64).to_le_bytes());
    for (account, balance) in accounts {
        app.extend_from_slice(&(account.len() as u64).to_le_bytes());
        app.extend_from_slice(account);
        app.extend_from_slice(&balance.to_le_bytes());
    }
    // No reminder has come due, nothing is padded, and there is no note.
    app.extend_from_slice(&[0; 16]);
    out.extend_from_slice(&(app.len() as u64).to_le_bytes());
    out.extend_from_slice(&app);
    put_var(&mut out, remembers.len() as u64);
    for (idem, key, at, reply) in remembers {
        out.extend_from_slice(&idem.to_le_bytes());
        put_var(&mut out, key.len() as u64);
        out.extend_from_slice(key);
        out.extend_from_slice(&at.to_le_bytes());
        put_var(&mut out, reply.len() as u64);
        out.extend_from_slice(reply);
    }
    put_var(&mut out, 0);
    let crc = zr_base::crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

fn snapshot(e: &E) -> Vec<u8> {
    let mut bytes = Vec::new();
    assert!(e.core().snapshot(&mut bytes));
    bytes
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

/// Ticks until the engine has nothing left to do, and returns what came out.
fn settle(e: &mut E) -> Vec<(u64, Out)> {
    let mut out = Vec::new();
    for _ in 0..1000 {
        while let Some(o) = e.next_outcome() {
            out.push(o);
        }
        if e.is_idle() {
            return out;
        }
        e.tick();
    }
    panic!("the engine never became idle");
}

/// A caller of `acct`, with a principal and a tenant.
fn caller<'a>(principal: &'a [u8], tenant: &'a [u8]) -> Caller<'a> {
    Caller {
        key: b"acct",
        principal,
        tenant,
    }
}

/// Callers of every kind: two principals of one tenant, the same principal
/// in no tenant, a tenant with no principal, and no one.
const CALLERS: [(&[u8], &[u8]); 5] = [
    (b"alice", b"t1"),
    (b"bob", b"t1"),
    (b"alice", b""),
    (b"", b"t2"),
    (b"", b""),
];

/// Sends the deposit of 5 with [`IDEM`] from every one of [`CALLERS`], and
/// checks that each is answered with the reply of the record at position
/// 1, and nothing is decided.
fn every_caller_is_answered_from_the_first_record(e: &mut E, log: &MemLog) {
    for (token, (principal, tenant)) in CALLERS.iter().enumerate() {
        e.command(
            token as u64,
            &caller(principal, tenant),
            Some(IDEM),
            Command::Deposit(5),
        );
    }
    let out = settle(e);
    assert_eq!(
        out,
        (0..CALLERS.len() as u64)
            .map(|token| (token, duplicate(1, 5)))
            .collect::<Vec<_>>()
    );
    assert_eq!(e.state().balance(b"acct"), 5);
    assert_eq!(log.payloads().len(), 1, "nothing more was recorded");
}

#[test]
fn a_table_rebuilt_from_a_log_written_before_scopes_answers_a_retry_from_any_caller() {
    let log = log_of(&[DEPOSIT_V1]);

    // Replayed from the log.
    let mut e = open(&log, None);
    every_caller_is_answered_from_the_first_record(&mut e, &log);

    // Restored from a snapshot of version 2 taken at the record, which a
    // snapshot of the partition restored gives again byte for byte.
    let before = snapshot_v2(1, NOW, &[(b"acct", 5)], &[(IDEM.0, b"acct", 1, b"5")]);
    let mut e = open(&log, Some((Lsn(1), &before)));
    assert_eq!(snapshot(&e), before);
    every_caller_is_answered_from_the_first_record(&mut e, &log);
    assert_eq!(snapshot(&e), before);
}

/// Alice and Bob of the tenant `t1`, and a caller with neither.
const ALICE: (&[u8], &[u8]) = (b"alice", b"t1");
const BOB: (&[u8], &[u8]) = (b"bob", b"t1");
const NOBODY: (&[u8], &[u8]) = (b"", b"");

/// Sends a deposit of `amount` with [`IDEM`] from `who`, and returns what
/// came out once the engine settled.
fn deposit(
    e: &mut E,
    token: u64,
    (principal, tenant): (&[u8], &[u8]),
    amount: u64,
) -> Vec<(u64, Out)> {
    e.command(
        token,
        &caller(principal, tenant),
        Some(IDEM),
        Command::Deposit(amount),
    );
    settle(e)
}

/// Sends each first command of
/// [`two_callers_who_send_one_key_on_one_routing_key_are_each_decided_with_their_own_reply`]
/// again, and checks that each is answered with its own caller's reply.
fn each_retry_is_answered_with_its_own_reply(e: &mut E) {
    assert_eq!(deposit(e, 4, ALICE, 5), vec![(4, duplicate(1, 5))]);
    assert_eq!(deposit(e, 5, BOB, 7), vec![(5, duplicate(2, 12))]);
    assert_eq!(deposit(e, 6, NOBODY, 1), vec![(6, duplicate(3, 13))]);
    assert_eq!(e.state().balance(b"acct"), 13);
}

#[test]
fn two_callers_who_send_one_key_on_one_routing_key_are_each_decided_with_their_own_reply() {
    let log = MemLog::new();
    let mut e = open(&log, None);
    assert_eq!(deposit(&mut e, 1, ALICE, 5), vec![(1, accepted(1, 5))]);
    assert_eq!(deposit(&mut e, 2, BOB, 7), vec![(2, accepted(2, 12))]);
    assert_eq!(deposit(&mut e, 3, NOBODY, 1), vec![(3, accepted(3, 13))]);
    each_retry_is_answered_with_its_own_reply(&mut e);
    let taken = snapshot(&e);

    // Rebuilt from the log.
    let mut e = open(&log, None);
    each_retry_is_answered_with_its_own_reply(&mut e);

    // Restored from a snapshot.
    let mut e = open(&log, Some((Lsn(3), &taken)));
    each_retry_is_answered_with_its_own_reply(&mut e);
    assert_eq!(log.payloads().len(), 3, "nothing more was recorded");
}

#[test]
fn a_keyed_command_written_without_scopes_is_recorded_and_snapshotted_byte_for_byte_as_before() {
    let log = MemLog::new();
    let mut e = open_with(&log, None, EngineConfig::default());
    e.command(1, &caller(b"alice", b"t1"), Some(IDEM), Command::Deposit(5));
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 5))]);
    assert_eq!(log.payloads(), vec![DEPOSIT_V1.to_vec()]);
    assert_eq!(
        snapshot(&e),
        snapshot_v2(1, NOW, &[(b"acct", 5)], &[(IDEM.0, b"acct", 1, b"5")])
    );
}
