//! The shapes a crash takes besides losing or tearing what was not synced.
//!
//! A crash of the process alone leaves everything that was written in the
//! cache, where the next start reads it, and makes none of it durable: the
//! machine can still lose it later. A directory that was made and never
//! synced into the one above it goes at a crash, with the log in it.
//!
//! A sector that a torn write covered in part can be left as noise. A log
//! that pads its batches to the sector, as one that writes past the cache
//! does, never writes part of a sector, so no crash costs it anything it
//! had: it keeps every rule, and no recovery is refused.
//!
//! `ZR_SIM_SEED` runs one seed alone.

mod common;

use std::sync::Arc;

use common::*;
use zr_core::{Log, Records};
use zr_io::{Dir, SimClock, SimDisk};
use zr_wal::{Wal, WalConfig};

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
fn crashes_of_the_process_alone_break_no_rule_and_what_they_left_can_still_be_lost() {
    let all = seeds(13_000, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut world = world(cfg(seed));
        // Half of the crashes leave the cache as it was. They come often,
        // so that a crash of the machine follows one of the process before
        // much else has been synced.
        world.disk().set_faults(Faults {
            crash_keep_cache: (1, 2),
            ..world.disk().faults()
        });
        let mut load = Load::new(Mix::all());
        let plan = Plan {
            steps: STEPS,
            crash: (1, 12),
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
            disk.crashes,
            disk.process_crashes,
            stats.recoveries,
            stats.mid_append,
            stats.lost,
            stats.kept,
            report.checked.acknowledged,
            looked_up,
        ])
    });
    let runs = all_passed(runs);
    let [
        crashes,
        of_the_process,
        recoveries,
        mid_append,
        lost,
        kept,
        acknowledged,
        looked_up,
    ] = total(&runs);
    println!("{count} seeds of {STEPS} steps:");
    println!(
        "  {crashes} crashes, {of_the_process} of them of the process alone, {recoveries} recoveries, {mid_append} with records not yet durable ({lost} records lost, {kept} kept)"
    );
    println!(
        "  checked: {acknowledged} acknowledged commands against the history, {looked_up} looked up in the log"
    );
    if one_seed() {
        return;
    }
    let of_the_machine = crashes - of_the_process;
    assert!(
        of_the_process >= 5 * count && of_the_machine >= 5 * count,
        "{of_the_process} crashes of the process and {of_the_machine} of the machine in {count} seeds"
    );
    assert!(
        lost >= count && kept >= count,
        "only {lost} records lost and {kept} kept"
    );
    assert!(
        looked_up >= 10 * count,
        "only {looked_up} acknowledged commands were looked up"
    );
}

#[test]
fn the_same_seed_gives_the_same_run_when_crashes_are_of_the_process_by_chance() {
    each(seeds(13_000, 12), |seed| {
        let one = || {
            let mut world = world(cfg(seed));
            world.disk().set_faults(Faults {
                crash_keep_cache: (1, 2),
                ..world.disk().faults()
            });
            let mut load = Load::new(Mix::all());
            let plan = Plan {
                steps: STEPS,
                crash: (1, 12),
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
fn a_log_padded_to_the_sector_loses_nothing_it_had_when_torn_sectors_are_left_as_noise() {
    let all = seeds(21_000, 300);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        // Padded to the sector, or to the block, from the first open.
        let mut world = world(SimConfig {
            direct_align: [512, 4096][(seed % 2) as usize],
            ..cfg(seed)
        });
        world.disk().set_faults(Faults {
            crash_scramble: (1, 2),
            ..world.disk().faults()
        });
        let mut load = Load::new(Mix::all());
        let plan = Plan {
            steps: STEPS,
            ..Plan::default()
        };
        // A recovery that is refused for damage ends the run, and fails it.
        let report = drive(&mut world, &plan, &mut load).map_err(failed)?;
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        let (stats, disk) = (&report.stats, &report.disk);
        Ok([
            disk.crashes,
            stats.mid_append,
            disk.scrambled_sectors,
            disk.rewritten_sectors,
            report.checked.acknowledged,
            looked_up,
        ])
    });
    let runs = all_passed(runs);
    let [
        crashes,
        mid_append,
        scrambled,
        rewritten,
        acknowledged,
        looked_up,
    ] = total(&runs);
    println!("{count} seeds of {STEPS} steps, the log padded to 512 or to 4096 bytes:");
    println!(
        "  {crashes} crashes, {mid_append} with records not yet durable, {scrambled} sectors left as noise, {rewritten} durable sectors put at risk by an append"
    );
    println!(
        "  checked: {acknowledged} acknowledged commands against the history, {looked_up} looked up in the log"
    );
    if one_seed() {
        return;
    }
    assert_eq!(
        rewritten, 0,
        "a padded log wrote into a sector that held durable data"
    );
    assert!(
        mid_append >= count,
        "only {mid_append} crashes with records not yet durable"
    );
}

/// The log of a partition as a server lays it out: in a directory of its
/// own, in the directory of the partition, in the data directory.
fn log_in_new_directories(root: &Arc<dyn Dir>) -> (Arc<dyn Dir>, Wal) {
    let partition = root.subdir("p0000").unwrap();
    let log = partition.subdir("log").unwrap();
    let wal = Wal::open(log, WalConfig { segment_size: 4096 }).unwrap();
    (partition, wal)
}

#[test]
fn a_log_in_a_new_directory_goes_with_it_at_a_crash_unless_the_directories_above_were_synced() {
    for synced in [false, true] {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(1, clock.clone());
        disk.set_faults(Faults {
            crash_lose_dir: (1, 1),
            ..Faults::default()
        });
        let root = disk.dir("data");
        let (partition, mut wal) = log_in_new_directories(&root);
        if synced {
            // What makes the two new directories durable: a sync of each
            // directory a new one was made in.
            partition.sync().unwrap();
            root.sync().unwrap();
        }
        let mut records = Records::new();
        records.push(b"acknowledged");
        wal.begin_append(&records).unwrap();
        let durable = loop {
            if let Some(result) = wal.poll_append() {
                break result.unwrap();
            }
            clock.advance(25_000);
        };
        assert_eq!(durable, Lsn(1));
        drop(wal);

        disk.crash();
        assert_eq!(disk.is_dir("data/p0000/log"), synced);
        assert_eq!(disk.stats().lost_dirs, if synced { 0 } else { 2 });
        let (_, wal) = log_in_new_directories(&root);
        // The log did everything a log can do, and reported the record
        // durable. It is there only if whoever made the directories synced
        // the ones above them.
        assert_eq!(wal.last(), if synced { Lsn(1) } else { Lsn::ZERO });
    }
}
