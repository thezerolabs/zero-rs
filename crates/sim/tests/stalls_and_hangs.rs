//! A disk that takes its time, and one that never answers.
//!
//! A synchronous call that stalls returns with the clock seconds later:
//! timers are late, and everything that was on its way has ended. No rule
//! breaks for it. A write-and-sync that hangs never completes: the log
//! that began it answers nothing more, and nothing it had not reported
//! durable is acknowledged. The machine is started again, and what was
//! acknowledged is there.
//!
//! `ZR_SIM_SEED` runs one seed alone.

mod common;

use common::*;

const SEEDS: u64 = 120;
const STEPS: u64 = 300;

/// The configuration of a seed: segments of every size, with and without
/// snapshots, the log released or not.
fn cfg(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        segment_size: [4096, 8192, 65_536][(seed / 4 % 3) as usize],
        snapshot_every: [0, 6, 25][(seed / 12 % 3) as usize],
        release: !(seed / 36).is_multiple_of(3),
        ..SimConfig::default()
    }
}

/// Calls that stall for a millisecond to two seconds, and one
/// write-and-sync in sixty that hangs.
fn slow(faults: Faults, stall: bool, hang: bool) -> Faults {
    Faults {
        stall: if stall { (1, 20) } else { (0, 1) },
        stall_for: (1_000_000, 2_000_000_000),
        hang: if hang { (1, 60) } else { (0, 1) },
        ..faults
    }
}

/// Runs the seeds with the disk slow in the ways asked for, and returns
/// how many calls stalled, how many write-and-syncs hung, the crashes and
/// the acknowledged commands that were looked up in the log.
fn soak(base: u64, stall: bool, hang: bool) -> (u64, [u64; 4]) {
    let all = seeds(base, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = world(cfg(seed));
        world
            .disk()
            .set_faults(slow(world.disk().faults(), stall, hang));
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
        let disk = &report.disk;
        Ok([disk.stalls, disk.hung_write_syncs, disk.crashes, looked_up])
    });
    (count, total(&all_passed(runs)))
}

#[test]
fn calls_that_stall_for_seconds_break_no_rule() {
    let (count, [stalls, hung, crashes, looked_up]) = soak(15_000, true, false);
    println!(
        "{count} seeds of {STEPS} steps: {stalls} calls stalled, {crashes} crashes, {looked_up} acknowledged commands looked up in the log"
    );
    if one_seed() {
        return;
    }
    assert_eq!(hung, 0);
    assert!(
        stalls >= 20 * count,
        "only {stalls} calls stalled in {count} seeds"
    );
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}

#[test]
fn a_write_and_sync_that_hangs_breaks_no_rule_and_ends_when_the_machine_starts_again() {
    let (count, [stalls, hung, crashes, looked_up]) = soak(16_000, false, true);
    println!(
        "{count} seeds of {STEPS} steps: {hung} write-and-syncs hung, {crashes} crashes, {looked_up} acknowledged commands looked up in the log"
    );
    if one_seed() {
        return;
    }
    assert_eq!(stalls, 0);
    assert!(
        hung >= 2 * count,
        "only {hung} write-and-syncs hung in {count} seeds"
    );
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}

#[test]
fn the_same_seed_gives_the_same_run_on_a_disk_that_stalls_and_hangs() {
    each(seeds(15_000, 12), |seed| {
        let one = || {
            let mut world = world(cfg(seed));
            world
                .disk()
                .set_faults(slow(world.disk().faults(), true, true));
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
