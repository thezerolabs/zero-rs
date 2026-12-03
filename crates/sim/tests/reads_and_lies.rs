//! Reads that fail, and a disk that changes what it holds.
//!
//! A read that fails changes nothing, and whoever reads has to say so and
//! not take the failure for the end of what there is: no rule breaks, and
//! a start that could not read is tried again.
//!
//! A disk that damages what it reported durable cannot leave every rule
//! standing on one node. What is asked is that the damage is reported: a
//! log that will not open, an engine that will not start, or a read that
//! is refused. A check that meets a record the log refuses to read, on a
//! disk that has damaged what it held, ends there, with damage reported
//! and no rule broken. On a disk that says it damaged nothing, the same
//! record is one that was lost.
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

#[test]
fn reads_that_fail_by_chance_break_no_rule_and_a_start_that_could_not_read_is_tried_again() {
    let all = seeds(14_000, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = world(cfg(seed));
        world.disk().set_faults(Faults {
            read_fail: (1, 40),
            ..world.disk().faults()
        });
        let mut load = Load::new(Mix::all());
        let plan = Plan {
            steps: STEPS,
            ..Plan::default()
        };
        let report = drive(&mut world, &plan, &mut load).map_err(failed)?;
        if report.last.replays != 1 {
            fail(&world, "the last check did not compare the state");
        }
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        let (stats, disk) = (&report.stats, &report.disk);
        Ok([
            disk.failed_reads,
            stats.recoveries,
            stats.failed_recoveries,
            report.checked.acknowledged,
            looked_up,
        ])
    });
    let runs = all_passed(runs);
    let [
        failed_reads,
        recoveries,
        failed_recoveries,
        acknowledged,
        looked_up,
    ] = total(&runs);
    println!("{count} seeds of {STEPS} steps:");
    println!(
        "  {failed_reads} reads failed, {recoveries} recoveries and {failed_recoveries} more that failed and were tried again"
    );
    println!(
        "  checked: {acknowledged} acknowledged commands against the history, {looked_up} looked up in the log"
    );
    if one_seed() {
        return;
    }
    assert!(
        failed_reads >= 5 * count,
        "only {failed_reads} reads failed in {count} seeds"
    );
    assert!(
        failed_recoveries >= count,
        "only {failed_recoveries} recoveries failed in {count} seeds"
    );
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}

#[test]
fn reads_cut_short_by_chance_break_no_rule_and_every_acknowledged_command_is_found() {
    let all = seeds(17_000, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = world(cfg(seed));
        world.disk().set_faults(Faults {
            short_read: (1, 3),
            ..world.disk().faults()
        });
        let mut load = Load::new(Mix::all());
        let plan = Plan {
            steps: STEPS,
            ..Plan::default()
        };
        let report = drive(&mut world, &plan, &mut load).map_err(failed)?;
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        Ok([
            report.disk.short_reads,
            report.stats.recoveries,
            report.checked.acknowledged,
            looked_up,
        ])
    });
    let runs = all_passed(runs);
    let [short_reads, recoveries, acknowledged, looked_up] = total(&runs);
    println!("{count} seeds of {STEPS} steps:");
    println!("  {short_reads} reads cut short, {recoveries} recoveries");
    println!(
        "  checked: {acknowledged} acknowledged commands against the history, {looked_up} looked up in the log"
    );
    if one_seed() {
        return;
    }
    assert!(
        short_reads >= 20 * count,
        "only {short_reads} reads were cut short in {count} seeds"
    );
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}

/// A world that has written a log of some length and settled, the
/// directory of its log, and the name of the log's first segment.
fn settled_world(seed: u64) -> (World<Ledger>, String, String) {
    let mut world = world(SimConfig {
        seed,
        ..SimConfig::default()
    });
    let mut load = Load::new(Mix::plain());
    passed(drive(&mut world, &Plan::calm(80), &mut load));
    let log = world.log_dir().to_string();
    let first = world
        .disk()
        .dir(&log)
        .list()
        .unwrap()
        .into_iter()
        .filter(|name| name.ends_with(".seg"))
        .min()
        .expect("the log has a segment");
    (world, log, first)
}

#[test]
fn a_record_the_log_refuses_to_read_ends_the_check_as_damage_reported_on_a_disk_that_damaged_it() {
    let (mut world, log, first) = settled_world(5);
    let held = world.records().unwrap().len();
    assert!(held > 20, "the log holds only {held} records");

    // One bit of the log's first batches flips under a read, as on a disk
    // whose data decays.
    let disk = world.disk().clone();
    disk.set_faults(Faults {
        rot: (1, 1),
        ..disk.faults()
    });
    let mut buf = [0u8; 64];
    let segment = disk.dir(&log).open(&first).unwrap();
    assert_eq!(segment.read_at(200, &mut buf).unwrap(), 64);
    disk.set_faults(Faults {
        rot: (0, 1),
        ..disk.faults()
    });
    assert_eq!(disk.stats().rotted_bits, 1);
    assert_eq!(disk.stats().damage(), 1);

    for _ in 0..2 {
        let error = world
            .check()
            .expect_err("the log holds a record it cannot read");
        assert!(matches!(error, SimError::Unreadable(_)), "{error}");
        assert!(error.is_damage());
        assert!(error.violations().is_empty(), "{error}");
    }
}

#[test]
fn a_record_the_log_refuses_to_read_is_a_record_lost_on_a_disk_that_says_it_damaged_nothing() {
    let (mut world, log, first) = settled_world(5);
    // The same flip, made by hand: the disk counts no damage of its own.
    assert!(world.disk().corrupt(&log, &first, 230, 0x10));
    assert_eq!(world.disk().stats().damage(), 0);
    let error = world
        .check()
        .expect_err("the log holds a record it cannot read");
    assert!(error.breaks(Rule::Lost), "{error}");
    assert!(!error.is_damage());
}
