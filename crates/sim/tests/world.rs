//! The world itself: that it runs the engine on the simulated disk, and that
//! its parts behave as their documentation says.

mod common;

use common::*;
use zero_rs_sim::SimSnapshots;
use zr_core::SnapshotStore;

#[test]
fn a_command_is_acknowledged_once_it_is_durable_and_survives_a_crash() {
    let mut world = world(SimConfig {
        seed: 1,
        ..SimConfig::default()
    });
    let token = world.command(b"alice", None, Command::Deposit(5));

    // Nothing comes out before time passes: the append is in flight.
    assert_eq!(world.engine().held(), 1);
    let outcomes = world.settle();
    match answer(&world, &outcomes, token) {
        Outcome::Accepted {
            position,
            reply,
            duplicate: false,
        } => {
            assert_eq!(position.lsn, Lsn(1));
            assert_eq!(*reply, Balance(5));
        }
        other => fail(&world, format!("unexpected outcome {other:?}")),
    }
    assert_eq!(world.unanswered(), 0);

    let (recovery, checked) = crash(&mut world);
    assert_eq!(
        (recovery.first, recovery.last, recovery.lost),
        (Lsn(1), Lsn(1), 0)
    );
    assert_eq!(recovery.snapshot, None);
    assert_eq!(
        (checked.records, checked.acknowledged, checked.replays),
        (1, 1, 1)
    );
    assert_eq!(world.engine().state().balance(b"alice"), 5);
}

#[test]
fn the_snapshot_store_keeps_the_rules_of_a_snapshot_store() {
    let store = SimSnapshots::new();
    zr_testkit::stores::check_snapshot_store(&mut || Box::new(store.clone()));
}

#[test]
fn the_snapshot_store_falls_back_to_the_snapshot_before() {
    let mut store = SimSnapshots::new();
    store.save(Lsn(5), b"five").unwrap();
    store.save(Lsn(9), b"nine").unwrap();
    store.save(Lsn(12), b"twelve").unwrap();
    assert_eq!(
        store
            .intact()
            .iter()
            .map(|(lsn, _)| lsn.0)
            .collect::<Vec<_>>(),
        vec![9, 12]
    );

    // A damaged snapshot is not given out, and the one before it is.
    assert_eq!(store.damage_newest(), Some(Lsn(12)));
    assert_eq!(store.latest().unwrap(), Some((Lsn(9), b"nine".to_vec())));

    // A save that fails leaves nothing behind.
    store.fail_next_saves(1);
    assert!(store.save(Lsn(20), b"twenty").is_err());
    assert_eq!(store.latest().unwrap(), Some((Lsn(9), b"nine".to_vec())));
    assert_eq!((store.saved(), store.failed()), (3, 1));

    assert_eq!(store.lose_newest(), Some(Lsn(9)));
    assert_eq!(store.latest().unwrap(), None);
}

#[test]
fn a_world_that_cannot_recover_is_down_until_it_can() {
    let mut world = world(SimConfig {
        seed: 3,
        ..SimConfig::default()
    });
    world.command(b"alice", None, Command::Deposit(5));
    world.settle();

    // The next sync fails, and opening the log needs one.
    world.fail_next_syncs(1);
    let failed = world.restart();
    match failed {
        Err(e) if e.is_io() => {}
        other => fail(&world, format!("expected an I/O error, got {other:?}")),
    }
    assert!(!world.is_up());
    assert!(matches!(world.check(), Err(SimError::Down)));
    assert!(world.advance(1_000).is_empty());

    let (recovery, _) = restart(&mut world);
    assert_eq!(recovery.last, Lsn(1));
    assert_eq!(world.engine().state().balance(b"alice"), 5);
    assert_eq!(world.stats().failed_recoveries, 1);
}
