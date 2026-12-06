//! Incarnation boundary list in applied state and partition snapshots.

#![forbid(unsafe_code)]

use std::sync::Arc;

use zero_rs_engine::{Caller, Core, Engine, EngineConfig};
use zr_base::crc32c;
use zr_core::{Lsn, Timestamp};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Command, Ledger};

fn seal_crc(bytes: &mut [u8]) {
    let end = bytes.len() - 4;
    let crc = crc32c(&bytes[..end]);
    bytes[end..].copy_from_slice(&crc.to_le_bytes());
}

fn run_engine(e: &mut Engine<Ledger, u64>) {
    for _ in 0..100 {
        if !e.tick() {
            return;
        }
    }
    panic!("the engine never stopped making progress");
}

fn core_at(records: u64) -> (MemLog, Core<Ledger>) {
    let log = MemLog::new();
    let mut e: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    for i in 1..=records {
        e.command(i, &Caller::key(b"a"), None, Command::Deposit(1));
    }
    run_engine(&mut e);
    assert_eq!(e.durable(), Lsn(records));
    let core = e.core().duplicate().unwrap().unwrap();
    (log, core)
}

#[test]
fn incarnation_list_round_trips_through_version_5_snapshot_and_duplicate() {
    let cfg = EngineConfig::default();
    let (log, mut core) = core_at(5);
    assert_eq!(core.incarnation(), 0);
    assert!(core.incarnations().is_empty());
    assert_eq!(core.boundary_of(0), None);
    assert!(core.boundaries_since(None).is_empty());

    // Empty incarnation list stays version 2 when there are no scopes or system entries.
    let mut v2 = Vec::new();
    assert!(core.snapshot(&mut v2));
    assert_eq!(&v2[..8], b"ZRSNAP\0\x02");

    core.record_incarnation(0, Lsn(2), 1_000).unwrap();
    core.record_incarnation(1, Lsn(4), 2_500).unwrap();
    assert_eq!(core.incarnation(), 2);
    assert_eq!(
        core.incarnations(),
        &[(0, Lsn(2), 1_000), (1, Lsn(4), 2_500)]
    );
    assert_eq!(core.boundary_of(0), Some(Lsn(2)));
    assert_eq!(core.boundary_of(1), Some(Lsn(4)));
    assert_eq!(core.boundary_of(2), None);
    assert_eq!(core.boundaries_since(None), vec![(0, Lsn(2)), (1, Lsn(4))]);
    assert_eq!(core.boundaries_since(Some(0)), vec![(1, Lsn(4))]);
    assert!(core.boundaries_since(Some(1)).is_empty());
    assert!(core.boundaries_since(Some(u32::MAX)).is_empty());

    let mut snap = Vec::new();
    assert!(core.snapshot(&mut snap));
    assert_eq!(&snap[..8], b"ZRSNAP\0\x05");

    let restored = Core::restore(
        Arc::new(Ledger),
        0,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(5),
        &snap,
    )
    .unwrap();
    assert_eq!(restored.incarnation(), 2);
    assert_eq!(restored.incarnations(), core.incarnations());

    let dup = restored.duplicate().unwrap().unwrap();
    assert_eq!(dup.incarnations(), core.incarnations());

    // Opening an engine from the version-5 snapshot keeps the list.
    let reopened: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        Some((Lsn(5), &snap)),
        cfg,
    )
    .unwrap();
    assert_eq!(reopened.core().incarnation(), 2);
    assert_eq!(reopened.core().incarnations(), core.incarnations());
}

#[test]
fn version_5_snapshot_preserves_system_entries_alongside_incarnations() {
    let cfg = EngineConfig::default();
    let log = MemLog::new();
    let mut e: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        cfg.clone(),
    )
    .unwrap();
    e.system(1, &[(b"k", Timestamp(u64::MAX))]).unwrap();
    e.command(1, &Caller::key(b"a"), None, Command::Deposit(3));
    run_engine(&mut e);

    let mut v4 = Vec::new();
    assert!(e.core().snapshot(&mut v4));
    assert_eq!(&v4[..8], b"ZRSNAP\0\x04");

    let mut core = e.core().duplicate().unwrap().unwrap();
    core.record_incarnation(0, Lsn(1), 4_200).unwrap();
    let mut v5 = Vec::new();
    assert!(core.snapshot(&mut v5));
    assert_eq!(&v5[..8], b"ZRSNAP\0\x05");

    let restored = Core::restore(
        Arc::new(Ledger),
        0,
        cfg.idem_entries,
        cfg.idem_bytes,
        Lsn(2),
        &v5,
    )
    .unwrap();
    assert!(!restored.system().is_empty());
    assert_eq!(restored.incarnations(), &[(0, Lsn(1), 4_200)]);
}

#[test]
fn record_incarnation_rejects_invalid_entries_and_accepts_zero_boundary() {
    let cfg = EngineConfig::default();
    let mut empty = Core::new(Arc::new(Ledger), 0, cfg.idem_entries, cfg.idem_bytes);
    empty.record_incarnation(0, Lsn::ZERO, 10).unwrap();
    assert_eq!(empty.incarnation(), 1);
    assert_eq!(empty.incarnations(), &[(0, Lsn::ZERO, 10)]);

    // Wrong number (gap or repeat).
    assert!(empty.record_incarnation(0, Lsn::ZERO, 20).is_err());
    assert!(empty.record_incarnation(2, Lsn::ZERO, 20).is_err());

    let (_, mut core) = core_at(4);
    assert!(core.record_incarnation(0, Lsn(5), 100).is_err());
    core.record_incarnation(0, Lsn(2), 100).unwrap();
    // Boundary must rise strictly.
    assert!(core.record_incarnation(1, Lsn(2), 200).is_err());
    assert!(core.record_incarnation(1, Lsn(1), 200).is_err());
    assert!(core.record_incarnation(1, Lsn(5), 200).is_err());
    core.record_incarnation(1, Lsn(4), 200).unwrap();
    assert_eq!(core.incarnation(), 2);
}

#[test]
fn corrupt_version_5_snapshots_are_refused() {
    let cfg = EngineConfig::default();
    let (_, mut core) = core_at(5);
    core.record_incarnation(0, Lsn(2), 1_000).unwrap();
    core.record_incarnation(1, Lsn(4), 2_000).unwrap();
    let mut good = Vec::new();
    assert!(core.snapshot(&mut good));
    let end = good.len() - 4;
    let entries_start = end - 40;
    assert_eq!(good[entries_start - 1], 2);

    let restore = |bytes: &[u8]| {
        Core::restore(
            Arc::new(Ledger),
            0,
            cfg.idem_entries,
            cfg.idem_bytes,
            Lsn(5),
            bytes,
        )
        .err()
        .expect("corrupt snapshot must be refused")
        .to_string()
    };

    // Empty incarnation list in version 5.
    let mut empty_list = good[..entries_start - 1].to_vec();
    empty_list.push(0);
    empty_list.extend_from_slice(&[0u8; 4]);
    seal_crc(&mut empty_list);
    assert!(restore(&empty_list).contains("holds no incarnation"));

    // Non-dense incarnation number.
    let mut bad_num = good.clone();
    bad_num[entries_start + 20..entries_start + 24].copy_from_slice(&2u32.to_le_bytes());
    seal_crc(&mut bad_num);
    assert!(restore(&bad_num).contains("start at zero and rise by one"));

    // Non-strict boundary ordering.
    let mut bad_order = good.clone();
    bad_order[entries_start + 24..entries_start + 32].copy_from_slice(&2u64.to_le_bytes());
    seal_crc(&mut bad_order);
    assert!(restore(&bad_order).contains("boundaries out of order"));

    // Boundary past snapshot position.
    let mut past = good.clone();
    past[entries_start + 24..entries_start + 32].copy_from_slice(&6u64.to_le_bytes());
    seal_crc(&mut past);
    assert!(restore(&past).contains("past the snapshot position"));

    // Truncated incarnation entry.
    let mut short = good[..end - 1].to_vec();
    short.extend_from_slice(&[0u8; 4]);
    seal_crc(&mut short);
    assert!(restore(&short).contains("ends early"));

    // Inflated entry count fails length check without allocating.
    let mut huge = good[..entries_start - 1].to_vec();
    huge.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x10]);
    huge.extend_from_slice(&[0u8; 4]);
    seal_crc(&mut huge);
    assert!(restore(&huge).contains("ends early"));
}
