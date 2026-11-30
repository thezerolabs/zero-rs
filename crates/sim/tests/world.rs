//! The world itself: that it runs the engine on the simulated disk, and that
//! its parts behave as their documentation says.

mod common;

use common::*;
use zr_store::FileSnapshotStore;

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

#[test]
fn the_snapshots_are_files_of_the_real_store_on_the_disk() {
    let mut world = world(SimConfig {
        seed: 4,
        snapshot_every: 3,
        ..SimConfig::default()
    });
    for amount in 1..=10 {
        world.command(b"alice", None, Command::Deposit(amount));
        world.settle();
    }
    let newest = world.replica().map_or(Lsn(0), |r| r.newest());
    assert!(newest >= Lsn(6), "the newest snapshot is at {newest}");
    let name = FileSnapshotStore::file_name(newest);
    let names = world.disk().durable_names(SNAP_DIR);
    assert!(
        names.contains(&name),
        "the snapshot directory holds {names:?}"
    );
    let (recovery, _) = crash(&mut world);
    assert_eq!(recovery.snapshot, Some(newest));
}

#[test]
fn a_newest_snapshot_that_is_lost_or_damaged_is_passed_over_for_the_one_before() {
    for lose in [false, true] {
        let mut world = world(SimConfig {
            seed: 5,
            snapshot_every: 3,
            ..SimConfig::default()
        });
        for amount in 1..=10 {
            world.command(b"alice", None, Command::Deposit(amount));
            world.settle();
        }
        let held = intact(&world);
        let [.., (older, _), (newest, _)] = &held[..] else {
            fail(&world, format!("{} snapshots are held", held.len()));
        };
        let (older, newest) = (*older, *newest);
        let gone = if lose {
            world.snapshots().lose_newest()
        } else {
            world.snapshots().damage_newest()
        };
        assert_eq!(gone, Some(newest));
        assert_eq!(intact(&world).last().map(|(lsn, _)| *lsn), Some(older));
        let (recovery, checked) = restart(&mut world);
        assert_eq!(recovery.snapshot, Some(older));
        assert!(checked.snapshots >= 1, "{checked:?}");
        assert_eq!(world.engine().state().balance(b"alice"), 55);
        // A damaged file is removed once the store has fallen back past it.
        let name = FileSnapshotStore::file_name(newest);
        assert!(!world.disk().durable_names(SNAP_DIR).contains(&name));
    }
}

#[test]
fn a_failed_save_stops_the_store_until_the_next_recovery() {
    let mut world = world(SimConfig {
        seed: 6,
        snapshot_every: 2,
        ..SimConfig::default()
    });
    let deposits = |world: &mut World<Ledger>, n: usize| {
        for _ in 0..n {
            world.command(b"alice", None, Command::Deposit(1));
            world.settle();
        }
    };
    deposits(&mut world, 4);
    let saved = world.snapshots().saved();
    assert!(saved >= 1, "no snapshot was saved");
    let errors = world.stats().replica_errors;

    world.snapshots().fail_next_saves(1);
    deposits(&mut world, 6);
    assert_eq!(world.snapshots().failed(), 1);
    assert_eq!(
        world.snapshots().saved(),
        saved,
        "a save was taken by a stopped store"
    );
    // The save that failed, and those refused after it.
    assert!(world.stats().replica_errors >= errors + 2);
    // The replica carries on following the log all the same.
    let applied = world.replica().map(|r| r.core().applied());
    assert_eq!(applied, Some(world.engine().durable()));
    let newest = world.replica().map_or(Lsn(0), |r| r.newest());

    let (recovery, _) = restart(&mut world);
    assert_eq!(recovery.snapshot, Some(newest));
    deposits(&mut world, 4);
    assert!(world.snapshots().saved() > saved);
    assert!(world.replica().is_some_and(|r| r.newest() > newest));
    assert_eq!(world.snapshots().failed(), 1);
}
