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

/// The settings with scopes turned off.
fn unscoped() -> EngineConfig {
    EngineConfig {
        idem_scope: false,
        ..EngineConfig::default()
    }
}

#[test]
fn a_keyed_command_written_without_scopes_is_recorded_and_snapshotted_byte_for_byte_as_before() {
    let log = MemLog::new();
    let mut e = open_with(&log, None, unscoped());
    e.command(1, &caller(b"alice", b"t1"), Some(IDEM), Command::Deposit(5));
    assert_eq!(settle(&mut e), vec![(1, accepted(1, 5))]);
    assert_eq!(log.payloads(), vec![DEPOSIT_V1.to_vec()]);
    let before = snapshot_v2(1, NOW, &[(b"acct", 5)], &[(IDEM.0, b"acct", 1, b"5")]);
    assert_eq!(snapshot(&e), before);
    // And what it remembers answers any caller, as before.
    every_caller_is_answered_from_the_first_record(&mut e, &log);
    assert_eq!(snapshot(&e), before);
}

/// The record of the deposit of [`DEPOSIT_V1`] sent by Alice of the tenant
/// `t1`, with scopes on: version 2, laid out by hand.
const DEPOSIT_V2: &[u8] = &[
    0x02, // version 2
    0x01, // flags: an idempotency key
    0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // the time
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, // the idempotency key,
    0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, // low byte first
    0x08, // the scope, of eight bytes:
    0x02, b't', b'1', // the tenant after its length,
    b'a', b'l', b'i', b'c', b'e', // then the principal
    0x04, b'a', b'c', b'c', b't', // the routing key
    0x01, b'5', // the reply: the balance after
    0x81, 0x80, 0x80, 0x00, // one fact
    0x89, 0x80, 0x80, 0x00, 0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, // the fact: deposited 5
];

/// A command a snapshot of version 3 remembers: its idempotency key, the
/// scope it answers or `None` for any caller, its routing key, its position
/// and its reply.
type Remembered<'a> = (u128, Option<&'a [u8]>, &'a [u8], u64, &'a [u8]);

/// A snapshot of version 3, laid out by hand as [`snapshot_v2`] lays out
/// one of version 2, with each command it `remembers` given the scope it
/// answers, or `None` for any caller.
fn snapshot_v3(
    lsn: u64,
    at: u64,
    accounts: &[(&[u8], u64)],
    remembers: &[Remembered<'_>],
) -> Vec<u8> {
    // The same bytes as version 2 up to the commands remembered.
    let head = snapshot_v2(lsn, at, accounts, &[]);
    let mut out = head[..head.len() - 4 - 2].to_vec();
    out[7] = 0x03;
    put_var(&mut out, remembers.len() as u64);
    for (idem, scope, key, at, reply) in remembers {
        out.extend_from_slice(&idem.to_le_bytes());
        match scope {
            None => out.push(0),
            Some(scope) => {
                out.push(1);
                put_var(&mut out, scope.len() as u64);
                out.extend_from_slice(scope);
            }
        }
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

#[test]
fn a_keyed_command_is_recorded_with_its_callers_scope_and_snapshotted_with_it() {
    let log = MemLog::new();
    let mut e = open(&log, None);
    assert_eq!(deposit(&mut e, 1, ALICE, 5), vec![(1, accepted(1, 5))]);
    assert_eq!(log.payloads(), vec![DEPOSIT_V2.to_vec()]);
    // A caller with neither a tenant nor a principal has the scope of one
    // zero byte, the length of no tenant.
    assert_eq!(deposit(&mut e, 2, NOBODY, 1), vec![(2, accepted(2, 6))]);
    let nobody = &log.payloads()[1];
    assert_eq!(nobody[..2], [0x02, 0x01]);
    assert_eq!(nobody[2 + 8 + 16..2 + 8 + 16 + 2], [0x01, 0x00]);
    let taken = snapshot_v3(
        2,
        NOW,
        &[(b"acct", 6)],
        &[
            (IDEM.0, Some(b"\x02t1alice"), b"acct", 1, b"5"),
            (IDEM.0, Some(b"\x00"), b"acct", 2, b"6"),
        ],
    );
    assert_eq!(snapshot(&e), taken);
    // A snapshot of version 3 restores, and is given again byte for byte.
    drop(e);
    let mut e = open(&log, Some((Lsn(2), &taken)));
    assert_eq!(snapshot(&e), taken);
    assert_eq!(deposit(&mut e, 3, ALICE, 5), vec![(3, duplicate(1, 5))]);
    assert_eq!(deposit(&mut e, 4, NOBODY, 1), vec![(4, duplicate(2, 6))]);
    assert_eq!(deposit(&mut e, 5, BOB, 7), vec![(5, accepted(3, 13))]);
}

#[test]
fn a_snapshot_of_the_third_version_that_remembers_a_command_of_an_unknown_kind_is_refused() {
    let log = log_of(&[DEPOSIT_V1]);
    let remembers = [(IDEM.0, None, &b"acct"[..], 1, &b"5"[..])];
    let sound = snapshot_v3(1, NOW, &[(b"acct", 5)], &remembers);
    // Every command in it is a legacy one, which a partition writes in
    // version 2, but it restores, and answers any caller.
    let mut e = open(&log, Some((Lsn(1), &sound)));
    every_caller_is_answered_from_the_first_record(&mut e, &log);
    // The kind byte is right after the idempotency key, and before the
    // routing key, the position, the reply, the count of no timer and the
    // checksum.
    let kind = sound.len() - (5 + 8 + 2 + 1 + 4) - 1;
    assert_eq!(sound[kind - 16..kind], IDEM.0.to_le_bytes());
    for unknown in [2u8, 0x80, 0xff] {
        let mut bad = sound.clone();
        bad[kind] = unknown;
        let body = bad.len() - 4;
        let crc = zr_base::crc32c(&bad[..body]);
        bad[body..].copy_from_slice(&crc.to_le_bytes());
        let opened = Engine::open(
            Arc::new(Ledger),
            (),
            Box::new(log.reopen()),
            Some((Lsn(1), &bad)),
            EngineConfig::default(),
        );
        let Err(error) = opened.map(|_: E| ()) else {
            panic!("a command of kind {unknown} restores");
        };
        let error = error.to_string();
        assert!(error.contains("unknown kind"), "{error}");
    }
}

/// The records of a log that partitions wrote before and after scopes,
/// each a deposit into `acct` but the last: by the key [`IDEM`] before
/// scopes, then by Alice and by Bob, by another key before scopes, by a
/// caller with neither tenant nor principal into `other`, and a deposit
/// without a key.
fn mixed_records() -> Vec<Vec<u8>> {
    let keyed = |idem: u128, scope: Option<&[u8]>, key: &[u8], reply: &[u8], amount: u64| {
        let mut out = Vec::new();
        let idem = Some(IdemKey(idem));
        let at = Timestamp(NOW);
        let mut writer = match scope {
            None => zr_core::record::RecordWriter::begin(&mut out, at, idem, None, key, reply),
            Some(scope) => zr_core::record::RecordWriter::begin_scoped(
                &mut out,
                at,
                idem.map(|k| (k, scope)),
                None,
                key,
                reply,
            ),
        };
        writer.fact(|out| {
            out.push(1);
            out.extend_from_slice(&amount.to_le_bytes());
        });
        writer.finish();
        out
    };
    let mut bare = Vec::new();
    let mut writer =
        zr_core::record::RecordWriter::begin(&mut bare, Timestamp(NOW), None, None, b"acct", b"");
    writer.fact(|out| {
        out.push(1);
        out.extend_from_slice(&4u64.to_le_bytes());
    });
    writer.finish();
    let records = vec![
        keyed(IDEM.0, None, b"acct", b"5", 5),
        keyed(IDEM.0, Some(b"\x02t1alice"), b"acct", b"12", 7),
        keyed(IDEM.0, Some(b"\x02t1bob"), b"acct", b"13", 1),
        keyed(2, None, b"acct", b"15", 2),
        keyed(2, Some(b"\x00"), b"other", b"3", 3),
        bare,
    ];
    assert_eq!(records[0], DEPOSIT_V1);
    records
}

/// What each of a set of callers is told when it sends each of two keys
/// with each of two routing keys, in order: a deposit of 100 each time.
fn probe(e: &mut E) -> Vec<(u64, Out)> {
    let callers: [(&[u8], &[u8]); 4] = [ALICE, BOB, (b"carol", b"t1"), NOBODY];
    let mut out = Vec::new();
    let mut token = 0;
    for (principal, tenant) in callers {
        for idem in [IDEM, IdemKey(2)] {
            for key in [&b"acct"[..], b"other"] {
                token += 1;
                let caller = Caller {
                    key,
                    principal,
                    tenant,
                };
                e.command(token, &caller, Some(idem), Command::Deposit(100));
                out.extend(settle(e));
            }
        }
    }
    out
}

#[test]
fn a_snapshot_and_a_replay_of_the_same_log_hold_the_same_table() {
    let records = mixed_records();
    let all: Vec<&[u8]> = records.iter().map(|r| &r[..]).collect();

    // Replayed whole.
    let mut replayed = open(&log_of(&all), None);
    let taken = snapshot(&replayed);
    assert_eq!(taken[..8], *b"ZRSNAP\0\x03");

    // Restored from that snapshot, and from one taken half way and
    // replayed from there.
    let mut restored = open(&log_of(&all), Some((Lsn(6), &taken)));
    assert_eq!(snapshot(&restored), taken);
    let half = snapshot(&open(&log_of(&all[..3]), None));
    let mut halfway = open(&log_of(&all), Some((Lsn(3), &half)));
    assert_eq!(snapshot(&halfway), taken);

    // Each answers every caller alike.
    let told = probe(&mut replayed);
    assert_eq!(probe(&mut restored), told);
    assert_eq!(probe(&mut halfway), told);
    assert_eq!(snapshot(&restored), snapshot(&replayed));
    assert_eq!(snapshot(&halfway), snapshot(&replayed));

    // Alice and Bob are told their own replies; Carol and the caller with
    // no one's scope the reply of the command recorded before scopes, which
    // answers any caller; and only the caller with no one's scope is told
    // the reply of the command it sent into `other`.
    let told: Vec<Out> = told.into_iter().map(|(_, out)| out).collect();
    assert_eq!(told[0], duplicate(2, 12));
    assert_eq!(told[4], duplicate(3, 13));
    assert_eq!(told[8], duplicate(1, 5));
    assert_eq!(told[12], duplicate(1, 5));
    for (caller, at) in [(0, 2), (4, 6), (8, 10), (12, 14)] {
        assert_eq!(told[at], duplicate(4, 15), "caller {caller}");
    }
    assert_eq!(told[15], duplicate(5, 3));
    let decided = |out: &Out| {
        matches!(
            out,
            Outcome::Accepted {
                duplicate: false,
                ..
            }
        )
    };
    for at in [1, 3, 5, 7, 9, 11, 13] {
        assert!(decided(&told[at]), "{at}: {:?}", told[at]);
    }
}

#[test]
fn a_scope_longer_than_the_bound_is_refused_before_it_is_decided() {
    let bounded = EngineConfig {
        idem_scope_bytes: 8,
        ..EngineConfig::default()
    };
    let log = MemLog::new();
    let mut e = open_with(&log, None, bounded.clone());
    // Eight bytes, the tenant's length, `t1` and `alice`, are taken.
    assert_eq!(deposit(&mut e, 1, ALICE, 5), vec![(1, accepted(1, 5))]);
    // Nine are not, and nothing of the command is decided or recorded.
    let before = e.stats();
    let out = deposit(&mut e, 2, (b"alice2", b"t1"), 7);
    match &out[..] {
        [(2, Outcome::Refused(refusal))] => {
            assert_eq!(
                refusal.code,
                zr_core::RefusalCode::BadMessage,
                "{refusal:?}"
            );
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    let after = e.stats();
    assert_eq!(
        (after.commands, after.refused, after.accepted, after.records),
        (
            before.commands + 1,
            before.refused + 1,
            before.accepted,
            before.records
        )
    );
    assert_eq!(e.state().balance(b"acct"), 5);
    assert_eq!(log.payloads().len(), 1);
    // A command without a key is remembered for no scope, and is decided.
    let long = caller(b"alice2", b"t1");
    e.command(3, &long, None, Command::Deposit(7));
    assert_eq!(settle(&mut e), vec![(3, accepted(2, 12))]);
    // With scopes off nothing is remembered for a scope, and the bound does
    // not hold.
    drop(e);
    let mut e = open_with(
        &log,
        None,
        EngineConfig {
            idem_scope: false,
            ..bounded
        },
    );
    assert_eq!(
        deposit(&mut e, 4, (b"alice2", b"t1"), 7),
        vec![(4, accepted(3, 19))]
    );
    assert_eq!(log.payloads()[2][0], 1, "a record of version 1");
}

#[test]
fn the_longest_tenant_and_principal_a_token_carries_are_taken_as_a_scope_by_default() {
    // A token carries a tenant and a principal of up to 255 bytes each. Their
    // scope is the tenant's length in two bytes and the 510 bytes after it.
    let tenant = [b't'; 255];
    let principal = [b'p'; 255];
    let log = MemLog::new();
    let mut e = open(&log, None);
    let longest = (&principal[..], &tenant[..]);
    assert_eq!(deposit(&mut e, 1, longest, 5), vec![(1, accepted(1, 5))]);
    assert_eq!(deposit(&mut e, 2, longest, 5), vec![(2, duplicate(1, 5))]);
    // The record holds the whole scope of 512 bytes after the key.
    let record = &log.payloads()[0];
    assert_eq!(record[..2], [0x02, 0x01]);
    assert_eq!(record[26..30], [0x80, 0x04, 0xff, 0x01]);
    assert_eq!(record[30..285], tenant);
    assert_eq!(record[285..540], principal);
    // One byte more is refused, and nothing of it is recorded.
    let principal = [b'p'; 256];
    match &deposit(&mut e, 3, (&principal[..], &tenant[..]), 5)[..] {
        [(3, Outcome::Refused(refusal))] => {
            assert_eq!(
                refusal.code,
                zr_core::RefusalCode::BadMessage,
                "{refusal:?}"
            );
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(log.payloads().len(), 1);
    assert_eq!(e.state().balance(b"acct"), 5);
}
