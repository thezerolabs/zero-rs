//! Incarnation boundary list in applied state and partition snapshots.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, MutexGuard};

use zero_rs_engine::{
    Caller, Core, Durability, Engine, EngineConfig, EngineError, Follower, Outcome,
    Replica as Standby,
};
use zr_base::crc32c;
use zr_core::record::{IncarnationBody, put_incarnation_record};
use zr_core::{
    Log, LogError, LogReader, Lsn, Position, Promise, Records, RefusalCode, Release, SnapshotStore,
    StoreError, Timestamp,
};
use zr_testkit::MemLog;
use zr_testkit::ledger::{Answer, Command, Ledger, Query};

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
    // Count above u32::MAX is rejected explicitly before capacity checks.
    let mut huge = good[..entries_start - 1].to_vec();
    huge.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x10]);
    huge.extend_from_slice(&[0u8; 4]);
    seal_crc(&mut huge);
    assert!(restore(&huge).contains("fit in u32"));

    // Count within u32::MAX exceeding remaining bytes is rejected as truncated.
    let mut inflated = good[..entries_start - 1].to_vec();
    inflated.extend_from_slice(&[0x80, 0x80, 0x04]);
    inflated.extend_from_slice(&[0u8; 4]);
    seal_crc(&mut inflated);
    assert!(restore(&inflated).contains("ends early"));
}

#[derive(Default)]
struct Points {
    records: Vec<Vec<u8>>,
    flying: Option<Vec<Vec<u8>>>,
    durable: u64,
}

#[derive(Clone, Default)]
struct TwoPoints(Arc<Mutex<Points>>);

impl TwoPoints {
    fn lock(&self) -> MutexGuard<'_, Points> {
        self.0.lock().unwrap()
    }

    fn make_durable(&self, lsn: u64) {
        let mut p = self.lock();
        p.durable = p.durable.max(lsn);
    }
}

type Visit<'a> = dyn FnMut(Lsn, &[u8]) -> Result<(), LogError> + 'a;

fn read_to(p: &Points, from: Lsn, max: usize, visit: &mut Visit<'_>) -> Result<Lsn, LogError> {
    let upto = p.durable.min(p.records.len() as u64);
    let mut at = from.0.max(1);
    let mut seen = 0;
    while at <= upto && seen < max {
        visit(Lsn(at), &p.records[(at - 1) as usize])?;
        at += 1;
        seen += 1;
    }
    Ok(Lsn(at))
}

impl Log for TwoPoints {
    fn last(&self) -> Lsn {
        Lsn(self.lock().records.len() as u64)
    }

    fn durable(&self) -> Lsn {
        Lsn(self.lock().durable)
    }

    fn first(&self) -> Lsn {
        Lsn(1)
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        let mut p = self.lock();
        if p.flying.is_some() {
            return Err(LogError::Busy);
        }
        p.flying = Some(records.iter().map(<[u8]>::to_vec).collect());
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let mut p = self.lock();
        let batch = p.flying.take()?;
        p.records.extend(batch);
        Some(Ok(Lsn(p.records.len() as u64)))
    }

    fn replay(
        &mut self,
        from: Lsn,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        read_to(&self.lock(), from, usize::MAX, visit).map(|_| ())
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(self.clone()))
    }
}

impl LogReader for TwoPoints {
    fn last(&self) -> Lsn {
        let p = self.lock();
        Lsn(p.durable.min(p.records.len() as u64))
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        read_to(&self.lock(), from, max, visit)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

fn pos(lsn: u64) -> Position {
    Position {
        partition: 0,
        lsn: Lsn(lsn),
    }
}

fn released(e: &mut Engine<Ledger, u64>) -> Vec<(u64, Outcome<Ledger>, Release)> {
    let mut out = Vec::new();
    while let Some(item) = e.next_released() {
        out.push(item);
    }
    out
}

fn engine_with_incarnations(
    records: u64,
    closed: &[(u32, u64, u64)],
) -> (TwoPoints, Engine<Ledger, u64>) {
    let cfg = EngineConfig::default();
    let log = TwoPoints::default();
    let mut e: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.clone()),
        None,
        cfg.clone(),
    )
    .unwrap();
    for i in 1..=records {
        e.command(i, &Caller::key(b"a"), None, Command::Deposit(1));
    }
    run_engine(&mut e);
    log.make_durable(records);
    run_engine(&mut e);
    let _ = released(&mut e);
    let mut core = e.core().duplicate().unwrap().unwrap();
    for &(ended, boundary, decided_at) in closed {
        core.record_incarnation(ended, Lsn(boundary), decided_at)
            .unwrap();
    }
    let reopened = Engine::from_core(core, (), Box::new(log.clone()), cfg).unwrap();
    (log, reopened)
}

#[test]
fn a_position_of_an_earlier_incarnation_above_its_boundary_is_refused_with_the_boundary() {
    let (_log, mut e) = engine_with_incarnations(5, &[(0, 2, 1_000)]);
    assert_eq!(e.incarnation(), 1);
    let a = Caller::key(b"a");

    // Above H_0 = 2 in incarnation 0 -> refused PositionLost, never answered.
    e.query_with_incarnation(
        1,
        &a,
        Some(Lsn(3)),
        Some(0),
        Query::Balance,
        Promise::Durable,
    );
    e.query_with_incarnation(
        2,
        &a,
        Some(Lsn(99)),
        Some(0),
        Query::Balance,
        Promise::Durable,
    );
    e.subscribe_after_with_incarnation(3, b"a", pos(3), Some(0), Promise::Replicated);
    // At or below H_0 = 2 in incarnation 0 -> served.
    e.query_with_incarnation(
        4,
        &a,
        Some(Lsn(2)),
        Some(0),
        Query::Balance,
        Promise::Durable,
    );
    e.subscribe_after_with_incarnation(5, b"a", pos(2), Some(0), Promise::Durable);
    // Absent incarnation means the current incarnation (1), where 5 is valid.
    e.query_with_incarnation(6, &a, Some(Lsn(5)), None, Query::Balance, Promise::Durable);
    // Incarnation without after is a bad message.
    e.query_with_incarnation(7, &a, None, Some(0), Query::Balance, Promise::Durable);

    let out = released(&mut e);
    for token in [1u64, 2, 3] {
        let (_, outcome, _) = out.iter().find(|(t, _, _)| *t == token).unwrap();
        let refusal = outcome.refusal().expect("expected PositionLost refusal");
        assert_eq!(refusal.code, RefusalCode::PositionLost);
        assert_eq!(refusal.incarnation, Some(0));
        assert_eq!(refusal.boundary, Some(Lsn(2)));
    }
    assert!(out.iter().any(|(t, o, _)| {
        *t == 4
            && matches!(
                o,
                Outcome::Answer {
                    position,
                    answer: Answer(5),
                } if *position == pos(5)
            )
    }));
    assert!(
        out.iter()
            .any(|(t, o, _)| *t == 5 && matches!(o, Outcome::Subscribed { .. }))
    );
    assert!(out.iter().any(|(t, o, _)| {
        *t == 6
            && matches!(
                o,
                Outcome::Answer {
                    answer: Answer(5),
                    ..
                }
            )
    }));
    assert!(out.iter().any(|(t, o, _)| {
        *t == 7
            && o.refusal()
                .is_some_and(|r| r.code == RefusalCode::BadMessage)
    }));
}

#[test]
fn wait_durable_answers_lost_above_the_boundary_and_durable_at_or_below_it() {
    let (log, mut e) = engine_with_incarnations(5, &[(0, 2, 1_000), (1, 4, 2_000)]);
    let a = Caller::key(b"a");

    // Closed incarnations answer immediately: lost above boundary, durable at/below.
    e.wait_durable(1, 0, Lsn(3));
    e.wait_durable(2, 0, Lsn(2));
    e.wait_durable(3, 1, Lsn(5));
    e.wait_durable(4, 1, Lsn(4));
    e.wait_durable(5, 2, Lsn(5));
    let out = released(&mut e);
    assert_eq!(out.len(), 5);
    assert_eq!(out[0].1.refusal().unwrap().code, RefusalCode::PositionLost);
    assert_eq!(out[0].1.refusal().unwrap().incarnation, Some(0));
    assert_eq!(out[0].1.refusal().unwrap().boundary, Some(Lsn(2)));
    assert_eq!(
        out[1].1,
        Outcome::Durable {
            incarnation: 0,
            position: pos(2),
        }
    );
    assert_eq!(out[2].1.refusal().unwrap().code, RefusalCode::PositionLost);
    assert_eq!(out[2].1.refusal().unwrap().incarnation, Some(1));
    assert_eq!(out[2].1.refusal().unwrap().boundary, Some(Lsn(4)));
    assert_eq!(
        out[3].1,
        Outcome::Durable {
            incarnation: 1,
            position: pos(4),
        }
    );
    assert_eq!(
        out[4].1,
        Outcome::Durable {
            incarnation: 2,
            position: pos(5),
        }
    );

    // Current incarnation above durable waits at its own gate even behind a
    // higher-gate durable command.
    e.command_with(10, &a, None, Command::Deposit(1), Promise::Replicated);
    e.command_with(11, &a, None, Command::Deposit(1), Promise::Durable);
    run_engine(&mut e);
    assert_eq!((e.settled(), e.durable()), (Lsn(7), Lsn(5)));
    let early = released(&mut e);
    assert_eq!(early.len(), 1);
    assert_eq!(early[0].0, 10);
    assert_eq!(early[0].2.promise, Promise::Replicated);

    e.wait_durable(12, 2, Lsn(6));
    e.wait_durable(13, 2, Lsn(8)); // not assigned -> held BadMessage
    assert!(released(&mut e).is_empty());

    // Making LSN 6 durable releases wait_durable(12) ahead of durable command(11) at 7.
    log.make_durable(6);
    run_engine(&mut e);
    let at_6 = released(&mut e);
    assert_eq!(
        at_6,
        vec![(
            12,
            Outcome::Durable {
                incarnation: 2,
                position: pos(6),
            },
            Release {
                promise: Promise::Durable,
                durable_through: Lsn(6),
            },
        )]
    );

    // A waiter still pending when the primary steps down is refused NotLeader.
    e.wait_durable(14, 2, Lsn(7));
    e.step_down(Some(1));
    let at_stop = released(&mut e);
    for token in [11u64, 13, 14] {
        let (_, outcome, _) = at_stop.iter().find(|(t, _, _)| *t == token).unwrap();
        assert_eq!(outcome.refusal().unwrap().code, RefusalCode::NotLeader);
    }
}

#[test]
fn boundaries_lists_each_incarnation_after_the_one_asked_and_survives_a_snapshot() {
    let cfg = EngineConfig::default();
    let (log, mut e) = engine_with_incarnations(5, &[(0, 2, 1_000), (1, 4, 2_000)]);

    e.boundaries(1, None);
    e.boundaries(2, Some(0));
    e.boundaries(3, Some(1));
    e.boundaries(4, Some(9));
    let out = released(&mut e);
    assert_eq!(
        out[0].1,
        Outcome::Boundaries(vec![(0, Lsn(2)), (1, Lsn(4))])
    );
    assert_eq!(out[1].1, Outcome::Boundaries(vec![(1, Lsn(4))]));
    assert_eq!(out[2].1, Outcome::Boundaries(Vec::new()));
    assert_eq!(out[3].1, Outcome::Boundaries(Vec::new()));

    let mut snap = Vec::new();
    assert!(e.core().snapshot(&mut snap));
    let mut restored: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log),
        Some((Lsn(5), &snap)),
        cfg,
    )
    .unwrap();
    restored.boundaries(10, None);
    restored.boundaries(11, Some(0));
    let after_snap = released(&mut restored);
    assert_eq!(
        after_snap[0].1,
        Outcome::Boundaries(vec![(0, Lsn(2)), (1, Lsn(4))])
    );
    assert_eq!(after_snap[1].1, Outcome::Boundaries(vec![(1, Lsn(4))]));
}

#[test]
fn a_position_of_an_incarnation_not_yet_applied_is_refused_as_not_caught_up() {
    let (_log, mut e) = engine_with_incarnations(5, &[(0, 2, 1_000)]);
    let a = Caller::key(b"a");

    e.query_with_incarnation(
        1,
        &a,
        Some(Lsn(1)),
        Some(2),
        Query::Balance,
        Promise::Durable,
    );
    e.subscribe_after_with_incarnation(2, b"a", pos(1), Some(2), Promise::Replicated);
    e.wait_durable(3, 2, Lsn(1));

    let out = released(&mut e);
    assert_eq!(out.len(), 3);
    for (_, outcome, _) in out {
        let refusal = outcome.refusal().expect("expected NotCaughtUp refusal");
        assert_eq!(refusal.code, RefusalCode::NotCaughtUp);
        assert_eq!(refusal.incarnation, Some(1));
        assert_eq!(refusal.boundary, None);
        assert!(refusal.retry_after_ms > 0);
    }
}

#[test]
fn a_position_lost_refusal_names_the_positions_own_incarnation_and_its_boundary() {
    let (_log, mut e) = engine_with_incarnations(6, &[(0, 2, 1_000), (1, 5, 2_000)]);
    assert_eq!(e.incarnation(), 2);
    let a = Caller::key(b"a");

    // Position (0, 3) is below H_1 = 5, but above its own incarnation's H_0 = 2.
    e.query_with_incarnation(
        1,
        &a,
        Some(Lsn(3)),
        Some(0),
        Query::Balance,
        Promise::Durable,
    );
    e.subscribe_after_with_incarnation(2, b"a", pos(3), Some(0), Promise::Replicated);
    e.wait_durable(3, 0, Lsn(3));
    // Position (1, 3) is at or below H_1 = 5, so it is kept.
    e.query_with_incarnation(
        4,
        &a,
        Some(Lsn(3)),
        Some(1),
        Query::Balance,
        Promise::Durable,
    );

    let out = released(&mut e);
    for token in [1u64, 2, 3] {
        let (_, outcome, _) = out.iter().find(|(t, _, _)| *t == token).unwrap();
        let refusal = outcome.refusal().expect("expected PositionLost refusal");
        assert_eq!(refusal.code, RefusalCode::PositionLost);
        assert_eq!(refusal.incarnation, Some(0));
        assert_eq!(refusal.boundary, Some(Lsn(2)));
    }
    assert!(out.iter().any(|(t, o, _)| {
        *t == 4
            && matches!(
                o,
                Outcome::Answer {
                    answer: Answer(6),
                    ..
                }
            )
    }));
}

#[test]
fn wait_durable_does_not_block_relaxed_commands_and_releases_out_of_order_gates() {
    let cfg = EngineConfig {
        durability: Durability::Relaxed,
        ..EngineConfig::default()
    };
    let log = TwoPoints::default();
    let mut e: Engine<Ledger, u64> =
        Engine::open(Arc::new(Ledger), (), Box::new(log.clone()), None, cfg).unwrap();
    let a = Caller::key(b"a");

    for i in 1..=4u64 {
        e.command(i, &a, None, Command::Deposit(1));
    }
    run_engine(&mut e);
    assert_eq!(released(&mut e).len(), 4);

    // Queue wait_durable gates out of order, including two sharing gate Lsn(2).
    e.wait_durable(100, 0, Lsn(4));
    e.wait_durable(101, 0, Lsn(2));
    e.wait_durable(102, 0, Lsn(3));
    e.wait_durable(103, 0, Lsn(2));
    assert!(!e.is_idle());
    assert_eq!(e.held(), 4);
    assert!(released(&mut e).is_empty());

    // A later Durability::Relaxed command must not be head-of-line blocked.
    e.command(200, &a, None, Command::Deposit(1));
    run_engine(&mut e);
    let fast = released(&mut e);
    assert_eq!(fast.len(), 1);
    assert_eq!(fast[0].0, 200);
    assert!(matches!(fast[0].1, Outcome::Accepted { .. }));
    assert_eq!(e.held(), 4);

    // Advancing durable to 2 releases both gate-2 waiters in FIFO order.
    log.make_durable(2);
    run_engine(&mut e);
    let at_2: Vec<u64> = released(&mut e).into_iter().map(|(t, _, _)| t).collect();
    assert_eq!(at_2, vec![101, 103]);

    // Advancing durable to 3 releases gate 3 ahead of gate 4.
    log.make_durable(3);
    run_engine(&mut e);
    let at_3: Vec<u64> = released(&mut e).into_iter().map(|(t, _, _)| t).collect();
    assert_eq!(at_3, vec![102]);

    // Stopping refuses the still-undurable gate-4 waiter and drains held count.
    e.step_down(Some(1));
    let at_stop = released(&mut e);
    assert_eq!(at_stop.len(), 1);
    assert_eq!(at_stop[0].0, 100);
    assert_eq!(at_stop[0].1.refusal().unwrap().code, RefusalCode::NotLeader);
    assert_eq!(e.held(), 0);
}

type SavedSnapshot = (Lsn, Vec<u8>);

#[derive(Clone, Default)]
struct MemSnaps(Arc<Mutex<Option<SavedSnapshot>>>);

impl MemSnaps {
    fn replace(&self, lsn: Lsn, bytes: Vec<u8>) {
        *self.0.lock().unwrap() = Some((lsn, bytes));
    }
}

impl SnapshotStore for MemSnaps {
    fn save(&mut self, lsn: Lsn, bytes: &[u8]) -> Result<(), StoreError> {
        *self.0.lock().unwrap() = Some((lsn, bytes.to_vec()));
        Ok(())
    }

    fn latest(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, StoreError> {
        Ok(self.0.lock().unwrap().clone())
    }
}

fn append_incarnation_record(log: &MemLog, at: Timestamp, body: IncarnationBody) -> Lsn {
    let mut raw = Vec::new();
    put_incarnation_record(&mut raw, at, body).unwrap();
    let mut recs = Records::new();
    recs.push(&raw);
    let mut handle = log.reopen();
    handle.begin_append(&recs).unwrap();
    handle.poll_append().unwrap().unwrap()
}

#[test]
fn an_opt_in_subscriber_resuming_above_the_boundary_is_refused_with_the_boundary() {
    let (log, core_before) = core_at(3);
    let last_at = core_before.at();
    // Place a real incarnation-1 record at LSN 4 closing incarnation 0 at boundary 3.
    let inc_lsn = append_incarnation_record(
        &log,
        last_at,
        IncarnationBody {
            incarnation: 1,
            boundary: Lsn(3),
            hash: 0x1234_5678_9abc_def0,
            decided_at: 9_000,
        },
    );
    assert_eq!(inc_lsn, Lsn(4));

    let mut e: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    assert_eq!(e.incarnation(), 1);
    assert_eq!(e.core().applied(), Lsn(4));
    assert_eq!(e.core().at(), last_at);
    assert_eq!(e.core().incarnations(), &[(0, Lsn(3), 9_000)]);

    // Opt-in subscriber resuming past incarnation 0's boundary (3) is refused PositionLost(0, 3).
    e.subscribe_after_with_incarnation(1, b"a", pos(4), Some(0), Promise::Replicated);
    e.subscribe_after_with_incarnation(2, b"a", pos(7), Some(0), Promise::Replicated);
    // Resuming at or below the kept boundary (0, 3), or in the new incarnation (1, 4), succeeds.
    e.subscribe_after_with_incarnation(3, b"a", pos(3), Some(0), Promise::Replicated);
    e.subscribe_after_with_incarnation(4, b"a", pos(4), Some(1), Promise::Replicated);
    run_engine(&mut e);

    let out = released(&mut e);
    for token in [1u64, 2] {
        let (_, outcome, _) = out.iter().find(|(t, _, _)| *t == token).unwrap();
        let refusal = outcome.refusal().expect("expected PositionLost refusal");
        assert_eq!(refusal.code, RefusalCode::PositionLost);
        assert_eq!(refusal.incarnation, Some(0));
        assert_eq!(refusal.boundary, Some(Lsn(3)));
    }
    for token in [3u64, 4] {
        let (_, outcome, _) = out.iter().find(|(t, _, _)| *t == token).unwrap();
        assert!(
            outcome.refusal().is_none(),
            "token {token} should be accepted, got {outcome:?}"
        );
    }
}

#[test]
fn a_snapshot_or_checkpoint_above_the_boundary_is_discarded_reported_and_seeded_again() {
    // Returning standby saved a snapshot at (inc=0, lsn=5).
    let (stale_log, stale_core) = core_at(5);
    let snaps = MemSnaps::default();
    let mut standby = Standby::new(
        stale_core,
        stale_log.reader().unwrap(),
        Box::new(snaps.clone()),
        0,
    );
    assert_eq!(standby.core().incarnation(), 0);
    assert_eq!(standby.core().applied(), Lsn(5));
    assert_eq!(standby.discarded_snapshots(), 0);

    // Chosen cluster log closed incarnation 0 at boundary 3 and opened incarnation 1 at LSN 4.
    let chosen_boundaries = [(0u32, Lsn(3), 12_000u64)];
    let refusal = standby
        .discard_if_past_boundary(&chosen_boundaries)
        .expect("stale snapshot past boundary 3 must be discarded");
    assert_eq!(refusal.code, RefusalCode::PositionLost);
    assert_eq!(refusal.incarnation, Some(0));
    assert_eq!(refusal.boundary, Some(Lsn(3)));
    assert_eq!(standby.discarded_snapshots(), 1);
    assert_eq!(standby.core().applied(), Lsn::ZERO);
    assert_eq!(standby.newest(), Lsn::ZERO);

    // Seed again from the chosen leader's version-5 snapshot at (inc=1, lsn=4).
    let (leader_log, leader_base) = core_at(3);
    append_incarnation_record(
        &leader_log,
        leader_base.at(),
        IncarnationBody {
            incarnation: 1,
            boundary: Lsn(3),
            hash: 0xaaaa,
            decided_at: 12_000,
        },
    );
    let leader: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(leader_log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let mut leader_snap = Vec::new();
    assert!(leader.core().snapshot(&mut leader_snap));
    snaps.replace(Lsn(4), leader_snap);
    standby.rebuild().unwrap();
    assert_eq!(standby.core().incarnation(), 1);
    assert_eq!(standby.core().applied(), Lsn(4));
    assert_eq!(standby.core().incarnations(), &chosen_boundaries);
    assert!(
        standby
            .discard_if_past_boundary(&chosen_boundaries)
            .is_none()
    );
    assert_eq!(standby.discarded_snapshots(), 1);

    // A snapshot carrying a divergent abandoned boundary is also discarded and reported.
    let redecided = [(0u32, Lsn(2), 15_000u64)];
    let abandoned = standby
        .discard_if_past_boundary(&redecided)
        .expect("snapshot holding abandoned boundary must be discarded");
    assert_eq!(abandoned.code, RefusalCode::PositionLost);
    assert_eq!(abandoned.incarnation, Some(0));
    assert_eq!(abandoned.boundary, Some(Lsn(2)));
    assert_eq!(standby.discarded_snapshots(), 2);
    assert_eq!(standby.core().applied(), Lsn::ZERO);
}

#[test]
fn a_sink_cursor_or_backup_above_the_boundary_is_refused_and_reported() {
    let (log, base) = core_at(2);
    // Incarnation 1 at LSN 3 closes incarnation 0 at boundary 2.
    append_incarnation_record(
        &log,
        base.at(),
        IncarnationBody {
            incarnation: 1,
            boundary: Lsn(2),
            hash: 0x1111,
            decided_at: 1_000,
        },
    );
    // Deposit at LSN 4 under incarnation 1.
    let mut mid: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    mid.command(1, &Caller::key(b"a"), None, Command::Deposit(5));
    run_engine(&mut mid);
    assert_eq!(mid.durable(), Lsn(4));
    let mid_at = mid.core().at();
    drop(mid);

    // Incarnation 2 at LSN 5 closes incarnation 1 at boundary 4.
    append_incarnation_record(
        &log,
        mid_at,
        IncarnationBody {
            incarnation: 2,
            boundary: Lsn(4),
            hash: 0x2222,
            decided_at: 2_000,
        },
    );
    let e: Engine<Ledger, u64> = Engine::open(
        Arc::new(Ledger),
        (),
        Box::new(log.reopen()),
        None,
        EngineConfig::default(),
    )
    .unwrap();
    let core = e.core();
    assert_eq!(core.incarnation(), 2);
    assert_eq!(
        core.incarnations(),
        &[(0, Lsn(2), 1_000), (1, Lsn(4), 2_000)]
    );

    // Kept cursor/backup positions pass.
    assert!(core.check_reader_position(0, Lsn(2), 250).is_ok());
    assert!(core.check_reader_position(1, Lsn(4), 250).is_ok());
    assert!(core.check_reader_position(2, Lsn(5), 250).is_ok());

    // Sink cursor or backup above incarnation 0's boundary (2) is refused naming (0, 2).
    let r0 = core.check_reader_position(0, Lsn(3), 250).unwrap_err();
    assert_eq!(r0.code, RefusalCode::PositionLost);
    assert_eq!(r0.incarnation, Some(0));
    assert_eq!(r0.boundary, Some(Lsn(2)));

    // Sink cursor or backup above incarnation 1's boundary (4) is refused naming (1, 4).
    let r1 = core.check_reader_position(1, Lsn(5), 250).unwrap_err();
    assert_eq!(r1.code, RefusalCode::PositionLost);
    assert_eq!(r1.incarnation, Some(1));
    assert_eq!(r1.boundary, Some(Lsn(4)));

    // Future incarnation cursor is refused NotCaughtUp naming current incarnation 2.
    let r3 = core.check_reader_position(3, Lsn(1), 250).unwrap_err();
    assert_eq!(r3.code, RefusalCode::NotCaughtUp);
    assert_eq!(r3.incarnation, Some(2));
    assert_eq!(r3.retry_after_ms, 250);
}

#[test]
fn the_standby_halts_on_an_incarnation_entry_that_is_not_one_above_the_last_it_applied() {
    let cases = [
        // Gap: jumps from incarnation 0 straight to 2.
        (
            "gap",
            false,
            IncarnationBody {
                incarnation: 2,
                boundary: Lsn(2),
                hash: 0x10,
                decided_at: 1_000,
            },
        ),
        // Duplicate: repeats incarnation 1 after incarnation 1 was already applied.
        (
            "duplicate",
            true,
            IncarnationBody {
                incarnation: 1,
                boundary: Lsn(3),
                hash: 0x20,
                decided_at: 2_000,
            },
        ),
        // Wrong boundary: claims boundary 1 when placed at LSN 3 (after LSN 2).
        (
            "wrong_boundary",
            false,
            IncarnationBody {
                incarnation: 1,
                boundary: Lsn(1),
                hash: 0x30,
                decided_at: 3_000,
            },
        ),
    ];

    for (label, seed_inc1, bad_body) in cases {
        let (log, _) = core_at(2);
        if seed_inc1 {
            append_incarnation_record(
                &log,
                Timestamp(0),
                IncarnationBody {
                    incarnation: 1,
                    boundary: Lsn(2),
                    hash: 0x01,
                    decided_at: 500,
                },
            );
        }
        append_incarnation_record(&log, Timestamp(0), bad_body);

        let empty = Core::new(Arc::new(Ledger), 0, 128, 4096);
        let mut standby = Standby::new(
            empty,
            log.reader().unwrap(),
            Box::new(MemSnaps::default()),
            0,
        );
        let res = standby.step();
        assert!(
            matches!(res, Err(EngineError::Record { .. })),
            "{label}: expected Record error, got {res:?}"
        );
        assert!(
            standby.is_poisoned(),
            "{label}: standby core must be poisoned"
        );
        assert!(
            matches!(standby.step(), Err(EngineError::Poisoned)),
            "{label}: subsequent step must stay halted"
        );
        assert!(
            matches!(standby.save(), Err(EngineError::Poisoned)),
            "{label}: subsequent save must stay refused"
        );
    }
}
