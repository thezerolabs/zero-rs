//! Calls that fail besides the writes and syncs of files, and a disk that
//! fills up: the sync of a directory, and the creation, renaming, removal
//! and resizing of a file. The log makes these calls when it prepares its
//! next segment, lets go of old ones and opens, and the snapshot store
//! makes them at every save. Whichever of them fails, no rule breaks: the
//! engine goes on or stops, and what it acknowledged is there after any
//! crash.
//!
//! `ZR_SIM_SEED` runs one seed alone, and `ZR_SIM_SEEDS` sets how many seeds the
//! chance test runs (the nightly runs thousands; issue #230).

mod common;

use common::*;

const SEEDS: u64 = 160;
const STEPS: u64 = 300;

/// Small segments, frequent snapshots and a log released behind them, so
/// that the log keeps making and removing segments and the store keeps
/// saving.
///
/// The log is not released on the seeds whose directory syncs fail
/// ([`failing`]). A release that ends in a failed directory sync leaves
/// the removal of each segment in doubt on its own, and so does a snapshot
/// whose name such a sync left in doubt and on which the log was released
/// after the process started again: a crash can then leave a hole among
/// the segments, or the log starting after the newest snapshot that is
/// left, and the next start is refused (DX16020).
fn cfg(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        segment_size: [4096, 8192][(seed / 4 % 2) as usize],
        snapshot_every: [6, 25][(seed / 8 % 2) as usize],
        release: matches!(seed % 4, 1 | 2),
        ..SimConfig::default()
    }
}

/// What fails on the disk of a seed: one kind of failure in three seeds of
/// four, so that a seed that breaks a rule says which kind did it, and all
/// of them together in the fourth. Renames and resizes are the rarest of
/// the calls, and fail the more often for it.
fn failing(seed: u64) -> Faults {
    let (dirs, files, full) = match seed % 4 {
        0 => (true, false, false),
        1 => (false, true, false),
        2 => (false, false, true),
        _ => (true, true, true),
    };
    let when = |on: bool, chance: (u64, u64)| if on { chance } else { (0, 1) };
    Faults {
        dir_sync_fail: when(dirs, (1, 25)),
        create_fail: when(files, (1, 30)),
        rename_fail: when(files, (1, 12)),
        remove_fail: when(files, (1, 30)),
        set_len_fail: when(files, (1, 12)),
        full: when(full, (1, 150)),
        ..Faults::default()
    }
}

/// The requests of one step, with padding that fills a small segment fast.
fn requests(world: &mut World<Ledger>, load: &mut Load, rng: &mut Rng) {
    for _ in 0..rng.below(4) {
        load.one(world, rng);
    }
    if rng.chance(1, 3) {
        let account = ACCOUNTS[rng.below(ACCOUNTS.len() as u64) as usize];
        let len = rng.range(400, 1_500) as usize;
        load.ask(world, |w| w.command(account, None, Command::Pad(len)));
    }
}

/// `steps` steps of requests and time.
fn work(world: &mut World<Ledger>, load: &mut Load, rng: &mut Rng, steps: u64) {
    for _ in 0..steps {
        requests(world, load, rng);
        let outcomes = world.advance(rng.range(10_000, 200_000));
        load.seen(outcomes);
    }
    let outcomes = world.settle();
    load.seen(outcomes);
}

/// Crashes the machine, or restarts the process, until the world is up, as
/// the driver does: a failure still waiting to strike can strike while the
/// log is opened. Then checks.
#[track_caller]
fn recovered(world: &mut World<Ledger>, load: &mut Load, crash: bool) {
    let mut tries = 0;
    loop {
        let recovery = if crash {
            world.crash()
        } else {
            world.restart()
        };
        match recovery {
            Ok(_) => break,
            Err(e) if e.is_io() && tries < 8 => tries += 1,
            Err(e) => fail(world, format!("the world did not recover: {e}")),
        }
    }
    load.forget_unanswered();
    check(world);
}

#[test]
fn calls_that_fail_by_chance_and_disks_that_fill_up_break_no_rule() {
    let all = soak_seeds(12_000, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        // The world starts on a sound disk. The faults begin with the load.
        let mut world = world(cfg(seed));
        world.disk().set_faults(failing(seed));
        let mut load = Load::new(Mix::all());
        let plan = Plan {
            steps: STEPS,
            ..Plan::default()
        };
        let report = drive(&mut world, &plan, &mut load).map_err(failed)?;
        if report.last.replays != 1 {
            fail(&world, "the last check did not compare the state");
        }
        if report
            .transcript
            .iter()
            .any(|line| line.ends_with("settle gave up"))
        {
            fail(&world, "the world did not settle");
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        let (stats, disk) = (&report.stats, &report.disk);
        Ok([
            disk.failed_dir_syncs,
            disk.failed_creates,
            disk.failed_renames,
            disk.failed_removes,
            disk.failed_set_lens,
            disk.no_room,
            stats.stops,
            stats.crashes,
            stats.recoveries,
            stats.failed_recoveries,
            stats.replica_errors,
            world.snapshots().saved(),
            report.checked.acknowledged,
            looked_up,
        ])
    });
    let runs = all_passed(runs);
    let [
        dir_syncs,
        creates,
        renames,
        removes,
        set_lens,
        no_room,
        stops,
        crashes,
        recoveries,
        failed_recoveries,
        replica_errors,
        saved,
        acknowledged,
        looked_up,
    ] = total(&runs);
    println!("{count} seeds of {STEPS} steps:");
    println!(
        "  failed: {dir_syncs} directory syncs, {creates} creations, {renames} renames, {removes} removals, {set_lens} resizes; {no_room} calls found the disk full"
    );
    println!(
        "  {stops} stops, {crashes} crashes, {recoveries} recoveries and {failed_recoveries} more that failed and were tried again, {replica_errors} failed steps of the replica, {saved} snapshots saved"
    );
    println!(
        "  checked: {acknowledged} acknowledged commands against the history, {looked_up} looked up in the log"
    );
    if one_seed() {
        return;
    }
    // Every kind of failure is on in half of the seeds. A run in which none
    // struck would pass too.
    for (what, n) in [
        ("failed directory syncs", dir_syncs),
        ("failed creations", creates),
        ("failed renames", renames),
        ("failed removals", removes),
        ("failed resizes", set_lens),
        ("calls that found the disk full", no_room),
        ("stops", stops),
        ("failed recoveries", failed_recoveries),
    ] {
        assert!(n >= count / 4, "only {n} {what} in {count} seeds");
    }
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}

#[test]
fn the_same_seed_fails_the_same_calls_and_gives_the_same_run() {
    each(seeds(12_000, 12), |seed| {
        let one = || {
            let mut world = world(cfg(seed));
            world.disk().set_faults(failing(seed));
            let mut load = Load::new(Mix::all());
            let plan = Plan {
                steps: STEPS,
                ..Plan::default()
            };
            passed(drive(&mut world, &plan, &mut load))
        };
        let (first, again) = (one(), one());
        assert_eq!(
            first.transcript, again.transcript,
            "seed {seed}: two runs differ"
        );
        assert_eq!(first.state, again.state, "seed {seed}: the states differ");
        assert_eq!(
            first.disk, again.disk,
            "seed {seed}: the disks counted differently"
        );
    });
}

#[test]
fn a_segment_made_while_directory_syncs_fail_holds_what_was_acknowledged_in_it() {
    // The sync that makes the name of a new segment durable fails once, or
    // twice in a row, while the log fills segment after segment. Then the
    // machine crashes. Whether the log made the segment again or stopped,
    // every command it acknowledged is in it afterwards.
    let all = seeds(12_300, 60);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = world(SimConfig {
            seed,
            segment_size: 4096,
            ..SimConfig::default()
        });
        let mut rng = Rng::new(seed ^ 0xd1);
        let mut load = Load::new(Mix::plain());
        for round in 0..5 {
            world.disk().fail_next_dir_syncs_in(LOG_DIR, 1 + round % 2);
            work(&mut world, &mut load, &mut rng, 40);
            world.disk().fail_next_dir_syncs_in(LOG_DIR, 0);
            recovered(&mut world, &mut load, true);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        [
            world.disk().stats_in(LOG_DIR).failed_dir_syncs,
            world.stats().stops,
            world.engine().durable().0,
            looked_up,
        ]
    });
    let [struck, stops, records, looked_up] = total(&runs);
    println!(
        "{count} seeds: {struck} directory syncs of the log failed, {stops} stops, {records} records in the end, {looked_up} acknowledged commands looked up"
    );
    if one_seed() {
        return;
    }
    assert!(struck >= 5 * count, "only {struck} directory syncs failed");
    assert!(stops >= count, "only {stops} stops");
    assert!(
        looked_up >= 20 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}

#[test]
fn a_full_disk_loses_nothing_and_the_engine_goes_on_once_there_is_room() {
    let all = seeds(12_400, 60);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = world(cfg(seed));
        let mut rng = Rng::new(seed ^ 0xf011);
        let mut load = Load::new(Mix::all());
        let (mut started_full, mut refused_full) = (0, 0);
        for round in 0..4 {
            // Room for a segment or two and a snapshot or two, or for less.
            world.disk().set_room(Some(rng.range(0, 20_000)));
            work(&mut world, &mut load, &mut rng, 60);
            // The process starts again while the disk is still full, or the
            // machine does. It comes up, or it says why it cannot.
            let recovery = if round % 2 == 0 {
                world.restart()
            } else {
                world.crash()
            };
            match recovery {
                Ok(_) => {
                    started_full += 1;
                    load.forget_unanswered();
                    check(&mut world);
                }
                Err(e) if e.is_io() => refused_full += 1,
                Err(e) => fail(&world, format!("the world did not recover: {e}")),
            }
            // Room is made, and the engine takes commands again.
            world.disk().set_room(None);
            recovered(&mut world, &mut load, false);
            let token = load.ask(&mut world, |w| {
                w.command(b"alice", None, Command::Deposit(1))
            });
            let outcomes = world.settle();
            let outcomes = load.seen(outcomes);
            accepted(&world, &outcomes, token);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        [
            world.disk().stats().no_room,
            world.stats().stops,
            started_full,
            refused_full,
            looked_up,
        ]
    });
    let [no_room, stops, started_full, refused_full, looked_up] = total(&runs);
    println!(
        "{count} seeds: {no_room} calls found the disk full, {stops} stops, {started_full} starts on a full disk and {refused_full} that failed, {looked_up} acknowledged commands looked up"
    );
    if one_seed() {
        return;
    }
    assert!(no_room >= count, "only {no_room} calls found the disk full");
    assert!(stops >= count, "only {stops} stops");
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}

#[test]
fn swallowing_failed_dir_sync_breaks_durability_while_propagating_passes() {
    let run_seed = |seed: u64, swallow: bool| -> Result<(), String> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut world = world(SimConfig {
                seed,
                segment_size: 4096,
                ..SimConfig::default()
            });
            world.disk().set_swallow_failed_dir_sync(swallow);
            let mut rng = Rng::new(seed ^ 0xd1);
            let mut load = Load::new(Mix::plain());
            for round in 0..5 {
                world.disk().fail_next_dir_syncs_in(LOG_DIR, 1 + round % 2);
                work(&mut world, &mut load, &mut rng, 40);
                world.disk().fail_next_dir_syncs_in(LOG_DIR, 0);
                recovered(&mut world, &mut load, true);
            }
            let _ = load.acknowledged_are_in_the_log(&mut world);
        }))
        .map_err(|_| format!("seed {seed} failed (swallow={swallow})"))
    };

    let seed_set = seeds(12_300, 60);
    let swallowed_failures = each(seed_set.clone(), |seed| run_seed(seed, true).is_err())
        .into_iter()
        .filter(|&failed| failed)
        .count();
    let normal_failures = each(seed_set, |seed| run_seed(seed, false).is_err())
        .into_iter()
        .filter(|&failed| failed)
        .count();
    assert!(
        swallowed_failures >= 1,
        "expected swallowing failed dir syncs to violate durability on >= 1 seed"
    );
    assert_eq!(
        normal_failures, 0,
        "expected propagating failed dir syncs to pass every seed"
    );
}
