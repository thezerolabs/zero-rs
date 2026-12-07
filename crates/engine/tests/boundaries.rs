//! Incarnation boundary list in applied state and partition snapshots.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex, MutexGuard};

use zero_rs_engine::{Caller, Core, Durability, Engine, EngineConfig, Outcome};
use zr_base::crc32c;
use zr_core::{
    Log, LogError, LogReader, Lsn, Position, Promise, Records, RefusalCode, Release, Timestamp,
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
