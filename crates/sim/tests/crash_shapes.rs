//! The shapes a crash takes besides losing or tearing what was not synced.
//!
//! A crash of the process alone leaves everything that was written in the
//! cache, where the next start reads it, and makes none of it durable: the
//! machine can still lose it later. A directory that was made and never
//! synced into the one above it goes at a crash, with the log in it.
//!
//! A sector that a torn write covered in part can be left as noise. A log
//! pads its batches to its write unit, a sector or more, so it never
//! writes part of a sector and no crash costs it anything it had: it keeps
//! every rule, and no recovery is refused. That holds too for a log written
//! before logs padded, once a build that pads has started on it.
//!
//! `ZR_SIM_SEED` runs one seed alone.

mod common;

use std::sync::Arc;

use common::*;
use zr_core::{Log, LogError, Records};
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
            write_unit: [512, 4096][(seed % 2) as usize],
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

/// A log written without padding, as builds before every log padded wrote
/// one where its files took no direct writes, goes on padded from the first
/// start of a build that pads: its last segment takes no more batches, and
/// the next opens a new one (D402), as the first append to a log of 0.2.0
/// does (D294). From then on no append puts a durable sector at risk, and a
/// crash that leaves torn sectors as noise costs it nothing it had.
#[test]
fn a_log_written_unpadded_goes_on_padded_and_loses_nothing_when_torn_sectors_are_noise() {
    let all = seeds(23_000, SEEDS);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        // Written as logs were before: a write unit of 1, no padding, and no
        // sector scrambling while the unpadded log is produced.
        let mut world = world(SimConfig {
            write_unit: 1,
            ..cfg(seed)
        });
        world.disk().set_faults(Faults {
            crash_scramble: (0, 1),
            ..world.disk().faults()
        });
        let mut load = Load::new(Mix::all());
        let before = Plan {
            steps: STEPS / 3,
            ..Plan::default()
        };
        drive(&mut world, &before, &mut load).map_err(failed)?;
        let unpadded = world.disk().stats().rewritten_sectors;
        // The next start is of a build that pads to the disk's unit. A
        // failure injected while it opens the log is met as the driver meets
        // one: the process starts again.
        world.disk().set_write_unit(4096);
        let mut tries = 0;
        loop {
            match world.restart() {
                Ok(_) => break,
                Err(e) if e.is_io() && tries < 8 => tries += 1,
                Err(e) => fail(&world, format!("the padding build did not start: {e}")),
            }
        }
        check(&mut world);
        let started = world.disk().stats().rewritten_sectors;
        world.disk().set_faults(Faults {
            crash_scramble: (1, 2),
            ..world.disk().faults()
        });
        let after = Plan {
            steps: STEPS,
            ..Plan::default()
        };
        let report = drive(&mut world, &after, &mut load).map_err(failed)?;
        if let Err(e) = load.one_answer_each() {
            fail(&world, e);
        }
        let looked_up = load.acknowledged_are_in_the_log(&mut world);
        Ok([
            unpadded,
            report.disk.rewritten_sectors - started,
            report.disk.crashes,
            report.disk.scrambled_sectors,
            report.checked.acknowledged,
            looked_up,
        ])
    });
    let runs = all_passed(runs);
    let [
        unpadded,
        rewritten,
        crashes,
        scrambled,
        acknowledged,
        looked_up,
    ] = total(&runs);
    println!("{count} seeds, a log written without padding and then padded to 4096 bytes:");
    println!(
        "  before: {unpadded} durable sectors put at risk by an append; after: {rewritten}, with {crashes} crashes and {scrambled} sectors left as noise"
    );
    println!(
        "  checked: {acknowledged} acknowledged commands against the history, {looked_up} looked up in the log"
    );
    if one_seed() {
        return;
    }
    assert!(
        unpadded > 0,
        "the log without padding wrote into no sector it held"
    );
    assert_eq!(
        rewritten, 0,
        "a log padded after it was written without padding wrote into a sector that held durable data"
    );
}

/// The log of a partition as a server lays it out: in a directory of its
/// own, in the directory of the partition, in the data directory.
fn log_in_new_directories(root: &Arc<dyn Dir>) -> (Arc<dyn Dir>, Wal) {
    let partition = root.subdir("p0000").unwrap();
    let log = partition.subdir("log").unwrap();
    let wal = Wal::open(
        log,
        WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        },
    )
    .unwrap();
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

/// The name of segment `seq` of a log.
fn segment(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// Whether a file of the log's directory above segment `last` holds bytes.
fn prepared_above(disk: &SimDisk, last: u64) -> bool {
    (last + 1..=last + 3).any(|seq| {
        disk.read_file("wal", &segment(seq))
            .is_some_and(|bytes| !bytes.is_empty())
    })
}

/// Makes the next call of one kind in the log's directory fail, or none.
fn fail_one(disk: &SimDisk, rng: &mut Rng) {
    match rng.below(6) {
        0 => disk.fail_next_set_lens_in("wal", 1),
        1 => disk.fail_next_syncs_in("wal", 1),
        2 => disk.fail_next_removes_in("wal", 1),
        3 => disk.fail_next_dir_syncs_in("wal", 1),
        4 => disk.fail_next_creates_in("wal", 1),
        _ => {}
    }
}

/// Takes back a failure that no call met.
fn fail_none(disk: &SimDisk) {
    disk.fail_next_set_lens_in("wal", 0);
    disk.fail_next_syncs_in("wal", 0);
    disk.fail_next_removes_in("wal", 0);
    disk.fail_next_dir_syncs_in("wal", 0);
    disk.fail_next_creates_in("wal", 0);
}

#[test]
fn a_crash_across_the_removal_of_blank_segments_leaves_no_log_that_ends_early_without_a_report() {
    // A log whose last written segment has one prepared segment after it,
    // or two, as a crash that took the first write of the one after the
    // last leaves them. The open removes them; a call fails as it does, and
    // the machine crashes, with the process started again in between or
    // not. On a third of the seeds the segment written last then loses its
    // file, when a prepared one is above it to show that it was there.
    let all = seeds(23_000, 600);
    let count = all.len() as u64;
    let runs = each(all, |seed| {
        let mut rng = Rng::new(seed ^ 0x6b1a_5e03_c2d7_9f41);
        let clock = SimClock::new(0);
        let disk = SimDisk::new(seed, clock.clone());
        let dir = disk.dir("wal");
        let cfg = WalConfig {
            segment_size: 4096,
            ..WalConfig::default()
        };
        let mut wal = Wal::open(dir.clone(), cfg.clone()).unwrap();
        let acknowledged = 10 + rng.below(20);
        for n in 1..=acknowledged {
            let mut records = Records::new();
            records.push(&[n as u8; 700]);
            wal.begin_append(&records).unwrap();
            loop {
                if let Some(result) = wal.poll_append() {
                    result.unwrap();
                    break;
                }
                clock.advance(25_000);
            }
        }
        // Nothing was released: the segments are 1 to the one written last.
        let last = wal.segments() as u64;
        drop(wal);
        assert!(dir.exists(&segment(last + 1)).unwrap(), "seed {seed}");
        if rng.chance(1, 2) {
            let mut file = dir.create(&segment(last + 2)).unwrap();
            file.set_len(4096).unwrap();
            file.sync().unwrap();
            dir.sync().unwrap();
        }
        let mut failed_opens = 0;
        fail_one(&disk, &mut rng);
        failed_opens += u64::from(Wal::open(dir.clone(), cfg.clone()).is_err());
        fail_none(&disk);
        if rng.chance(1, 2) {
            disk.crash_process();
            fail_one(&disk, &mut rng);
            failed_opens += u64::from(Wal::open(dir.clone(), cfg.clone()).is_err());
            fail_none(&disk);
        }
        disk.crash();
        let leftovers = u64::from((last + 1..=last + 3).any(|seq| {
            disk.read_file("wal", &segment(seq))
                .is_some_and(|b| b.is_empty())
        }));
        let lost = rng.chance(1, 3) && prepared_above(&disk, last);
        if lost {
            dir.remove(&segment(last)).unwrap();
            dir.sync().unwrap();
        }
        // Opens that end the log early without a report, refusals of a log
        // that lost nothing, reports of the segment that was lost, and logs
        // that opened whole.
        let (mut early, mut refused, mut reported, mut whole) = (0, 0, 0, 0);
        match Wal::open(dir.clone(), cfg.clone()) {
            Ok(wal) if wal.last().0 < acknowledged => {
                println!(
                    "seed {seed}: the log opened and ends at {:?}, with {acknowledged} records acknowledged",
                    wal.last()
                );
                early += 1;
            }
            Ok(wal) => {
                assert!(!lost, "seed {seed}");
                let mut reader = wal.reader().unwrap();
                let mut at = wal.first();
                while at.0 <= acknowledged {
                    let next = reader
                        .read(at, 8, &mut |lsn, payload| {
                            assert_eq!(payload, &[lsn.0 as u8; 700][..], "seed {seed}");
                            Ok(())
                        })
                        .unwrap();
                    assert!(next > at, "seed {seed}: nothing read at {at:?}");
                    at = next;
                }
                whole += 1;
            }
            Err(LogError::Corrupt { .. }) if lost => reported += 1,
            Err(e) => {
                println!("seed {seed}: a log that lost nothing was refused: {e:?}");
                refused += 1;
            }
        }
        [early, refused, reported, whole, leftovers, failed_opens]
    });
    let [early, refused, reported, whole, leftovers, failed_opens] = total(&runs);
    println!("{count} seeds, a crash across the removal of the segments without a header:");
    println!(
        "  {early} opens ended the log early without a report, {refused} refused a log that lost nothing; {reported} reported the segment written last missing, {whole} opened whole"
    );
    println!(
        "  {failed_opens} opens failed on the call that failed, {leftovers} crashes left an emptied segment behind"
    );
    assert_eq!(early, 0, "opens ended the log early without a report");
    assert_eq!(refused, 0, "logs that lost nothing were refused");
    if one_seed() {
        return;
    }
    assert!(
        reported >= count / 10 && whole >= count / 2,
        "only {reported} reported and {whole} whole"
    );
    assert!(
        leftovers > 0 && failed_opens >= count / 10,
        "only {leftovers} crashes left an emptied segment and {failed_opens} opens failed"
    );
}
