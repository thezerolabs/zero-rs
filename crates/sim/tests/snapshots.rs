//! Snapshots under crashes. A replica saves a snapshot every few records
//! and lets the log go of what the snapshot before the newest one covers.
//! A recovery then starts from a snapshot and the records after it, and has
//! to reach the same state as the whole history would. If the newest
//! snapshot is gone, the one before it and the log still do.

mod common;

use common::*;
use zr_engine::EngineError;

const SEEDS: u64 = 60;

/// Small segments and a snapshot every eight records, with the log
/// released as far as the replica allows.
fn cfg(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        segment_size: 4096,
        snapshot_every: 8,
        release: true,
        ..SimConfig::default()
    }
}

/// One step of mixed load. Nothing is waited for.
fn busy(world: &mut World<Ledger>, load: &mut Load, rng: &mut Rng) {
    for _ in 0..rng.below(4) {
        load.one(world, rng);
    }
    let outcomes = world.advance(rng.range(10_000, 150_000));
    load.seen(outcomes);
}

/// The first position the log still holds.
#[track_caller]
fn first_held(world: &mut World<Ledger>) -> Lsn {
    let records = world.records();
    let records = ok(world, records);
    records.first().map_or(Lsn(u64::MAX), |(lsn, _)| *lsn)
}

/// Runs load until two snapshots are held and the log no longer starts at
/// its first record.
#[track_caller]
fn until_released(world: &mut World<Ledger>, load: &mut Load, rng: &mut Rng) {
    let mut steps = 0;
    while intact(world).len() < 2 || first_held(world) == Lsn(1) {
        steps += 1;
        if steps > 5_000 {
            fail(world, "the log was never released");
        }
        busy(world, load, rng);
    }
}

fn lines(report: &Report, ending: &str) -> u64 {
    report
        .transcript
        .iter()
        .filter(|line| line.ends_with(ending))
        .count() as u64
}

#[test]
fn recovery_from_a_snapshot_and_the_log_after_it_passes_however_the_crashes_fall() {
    let runs = each(seeds(6_000, SEEDS), |seed| {
        // On even seeds a crash loses every write that was not synced.
        let faults = if seed % 2 == 0 {
            Faults {
                crash_keep: (0, 1),
                ..Faults::default()
            }
        } else {
            Faults::default()
        };
        let mut world = world(SimConfig {
            faults,
            ..cfg(seed)
        });
        let mut load = Load::new(Mix::all());
        // Crashes and restarts at random moments, saves that fail, and now
        // and then a newest snapshot that is lost or damaged at a recovery.
        let plan = Plan {
            crash: (1, 15),
            restart: (1, 40),
            fail_save: (1, 30),
            lose_snapshot: (1, 6),
            damage_snapshot: (1, 6),
            ..Plan::calm(250)
        };
        let report = passed(drive(&mut world, &plan, &mut load));
        if report.last.replays != 1 {
            fail(&world, "the last check did not compare the state");
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        let stats = &report.stats;
        [
            stats.recoveries,
            stats.from_snapshot,
            load.short_logs,
            stats.releases,
            stats.mid_append,
            report.checked.snapshots,
            world.snapshots().saved(),
            world.snapshots().failed(),
            lines(&report, "is lost") + lines(&report, "is damaged"),
            looked_up,
        ]
    });
    let [
        recoveries,
        from_snapshot,
        short_logs,
        releases,
        mid_append,
        compared,
        saved,
        failed,
        gone,
        looked_up,
    ] = total(&runs);
    println!(
        "{recoveries} recoveries: {from_snapshot} from a snapshot, {short_logs} with a log that no longer starts at its first record, {mid_append} with records not yet durable, {gone} with the newest snapshot lost or damaged; {saved} snapshots saved, {failed} saves failed, {releases} releases, {compared} snapshots compared with the history, {looked_up} acknowledged commands looked up"
    );
    if one_seed() {
        return;
    }
    assert!(
        from_snapshot >= 5 * SEEDS,
        "only {from_snapshot} recoveries started from a snapshot"
    );
    assert!(
        short_logs >= 5 * SEEDS,
        "only {short_logs} recoveries found the log released"
    );
    assert!(
        mid_append >= SEEDS,
        "only {mid_append} recoveries came with records not yet durable"
    );
    assert!(
        gone >= SEEDS,
        "only {gone} newest snapshots were lost or damaged"
    );
    assert!(failed >= SEEDS, "only {failed} saves failed");
    assert!(
        compared >= 10 * SEEDS,
        "only {compared} snapshots were compared with the history"
    );
}

#[test]
fn when_the_newest_snapshot_is_gone_recovery_starts_from_the_one_before() {
    let runs = each(seeds(6_100, SEEDS), |seed| {
        let mut world = world(cfg(seed));
        let mut rng = Rng::new(seed);
        let mut load = Load::new(Mix::all());
        until_released(&mut world, &mut load, &mut rng);
        // A crash or two on the way, so that the snapshots held were not
        // all taken by one replica.
        if seed % 3 == 0 {
            crash(&mut world);
            load.forget_unanswered();
            until_released(&mut world, &mut load, &mut rng);
        }
        for _ in 0..rng.range(0, 25) {
            busy(&mut world, &mut load, &mut rng);
        }

        // The newest two. An older one that a crash brought back may be
        // there too.
        let held = intact(&world);
        let [.., (older, _), (newest, _)] = &held[..] else {
            fail(&world, format!("{} snapshots are held", held.len()));
        };
        let (older, newest) = (*older, *newest);
        let first = first_held(&mut world);
        if first > older.next() {
            fail(
                &world,
                format!("the log starts at {first} and the older snapshot is at {older}"),
            );
        }

        // The newest goes missing on even seeds and no longer reads back on
        // odd ones. Then the machine crashes, or the process restarts.
        let gone = if seed % 2 == 0 {
            world.snapshots().lose_newest()
        } else {
            world.snapshots().damage_newest()
        };
        if gone != Some(newest) {
            fail(
                &world,
                format!("the snapshot that went was {gone:?}, not the one at {newest}"),
            );
        }
        world.note(format!(
            "the snapshot at {newest} is gone, the one at {older} is left"
        ));
        let crashed = seed % 4 < 2;
        let (recovery, checked) = if crashed {
            crash(&mut world)
        } else {
            restart(&mut world)
        };
        load.forget_unanswered();
        if recovery.snapshot != Some(older) {
            fail(
                &world,
                format!(
                    "the recovery started from {:?}, not from the snapshot at {older}",
                    recovery.snapshot
                ),
            );
        }
        // The newest snapshot was taken from durable records, so the log
        // still reaches at least that far.
        if recovery.first > older.next() || recovery.last < newest {
            fail(
                &world,
                format!("the log holds {} to {}", recovery.first, recovery.last),
            );
        }
        if checked.replays != 1 || checked.snapshots < 1 {
            fail(
                &world,
                format!("the check after the recovery looked at too little: {checked:?}"),
            );
        }

        // It goes on from there: more load, more snapshots, another crash.
        let saved = world.snapshots().saved();
        let mut steps = 0;
        while world.snapshots().saved() < saved + 2 {
            steps += 1;
            if steps > 5_000 {
                fail(&world, "no snapshot was saved after the recovery");
            }
            busy(&mut world, &mut load, &mut rng);
        }
        let (after, _) = crash(&mut world);
        load.forget_unanswered();
        if !after.snapshot.is_some_and(|at| at > newest) {
            fail(
                &world,
                format!("the last recovery started from {:?}", after.snapshot),
            );
        }
        let outcomes = world.settle();
        load.seen(outcomes);
        check(&mut world);
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        [
            newest.0 - older.0,
            recovery.last.0 - older.0,
            u64::from(recovery.first > Lsn(1)),
            looked_up,
        ]
    });
    let [between, replayed, short, looked_up] = total(&runs);
    println!(
        "{between} records lay between the two snapshots, {replayed} were applied to the older one, {short} logs no longer started at their first record, {looked_up} acknowledged commands looked up"
    );
    if one_seed() {
        return;
    }
    assert!(
        replayed >= between && between >= 8 * SEEDS,
        "the snapshots were too close: {between} records"
    );
    assert_eq!(short, SEEDS, "every log had been released");
}

#[test]
fn a_released_log_does_not_open_without_a_snapshot() {
    // The log no longer has its first records. If both snapshots are gone
    // too, the state cannot be rebuilt, and the engine has to say so and
    // not start from what is left.
    each(seeds(6_200, SEEDS), |seed| {
        let mut world = world(cfg(seed));
        let mut rng = Rng::new(seed);
        let mut load = Load::new(Mix::all());
        until_released(&mut world, &mut load, &mut rng);
        let first = first_held(&mut world);
        world.snapshots().lose_newest();
        world.snapshots().lose_newest();
        world.note("both snapshots are gone");
        let recovery = if seed % 2 == 0 {
            world.crash()
        } else {
            world.restart()
        };
        match recovery {
            Err(SimError::Engine(EngineError::Gap { expected, found })) => {
                if expected != Lsn(1) || found < first {
                    fail(
                        &world,
                        format!(
                            "the gap reported is from {expected} to {found}, and the log starts at {first}"
                        ),
                    );
                }
            }
            Err(other) => fail(
                &world,
                format!("the missing records were reported as something else: {other}"),
            ),
            Ok(recovery) => fail(
                &world,
                format!(
                    "the engine opened with no snapshot on a log that holds {} to {}",
                    recovery.first, recovery.last
                ),
            ),
        }
        if world.is_up() {
            fail(&world, "the world is up after a recovery that failed");
        }
    });
}
