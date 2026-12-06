//! A crash after a release whose removal of a segment failed.
//!
//! A release removes the segments it lets go of one after another and syncs
//! the directory once, after the last it removed, a removal that failed
//! included. Each removal is in doubt until that sync, and when the sync
//! fails as well, each stays in doubt on its own: a crash may keep a later
//! one and forget an earlier one. Whatever it keeps, the log opens, it holds
//! every acknowledged record from its first on, and it starts no later than
//! it was asked to.

use std::collections::BTreeSet;

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

/// Small segments: four of the records below fill one.
const SMALL: u64 = 4096;

const SECRET: u64 = 0x5e0c_29b4_d71a_8f63;

const DIR: &str = "wal";

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir(DIR),
        WalConfig {
            segment_size: SMALL,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

/// The record at `position`.
fn record(position: u64) -> Vec<u8> {
    vec![(position % 251) as u8; 900]
}

/// Appends the record after the `count` there are, in a batch of its own.
fn append_next(wal: &mut Wal, clock: &SimClock, count: &mut u64) {
    let payload = record(*count + 1);
    let mut records = Records::new();
    records.push(&payload);
    wal.begin_append(&records).unwrap();
    loop {
        if let Some(result) = wal.poll_append() {
            result.unwrap();
            break;
        }
        clock.advance(25_000);
    }
    *count += 1;
}

/// The segments whose files are in the directory, of any length.
fn files(disk: &SimDisk) -> BTreeSet<u64> {
    disk.dir(DIR)
        .list()
        .unwrap()
        .iter()
        .filter_map(|n| n.strip_suffix(".seg")?.parse().ok())
        .collect()
}

/// Opens the log after a crash and checks that it opens, starts no later
/// than `asked` and holds each of the `acknowledged` records from its first
/// on.
fn whole(disk: &SimDisk, acknowledged: u64, asked: Lsn) -> Result<(), String> {
    let wal = open(disk).map_err(|e| format!("the log does not open: {e:?}"))?;
    if wal.first() > asked {
        return Err(format!(
            "the log starts at {:?}, and was asked to keep everything from {asked:?}",
            wal.first()
        ));
    }
    if wal.last().0 < acknowledged {
        return Err(format!(
            "the log ends at {:?}, with {acknowledged} records acknowledged",
            wal.last()
        ));
    }
    let mut reader: Box<dyn LogReader> = wal.reader().map_err(|e| format!("{e:?}"))?;
    let mut at = wal.first();
    while at.0 <= acknowledged {
        let mut read = Vec::new();
        let next = reader
            .read(at, 4, &mut |lsn, payload| {
                read.push((lsn, payload.to_vec()));
                Ok(())
            })
            .map_err(|e| format!("reading from {at:?}: {e:?}"))?;
        if next <= at {
            return Err(format!("nothing read at {at:?}"));
        }
        if read.iter().any(|(lsn, payload)| *payload != record(lsn.0)) {
            return Err(format!("a record from {at:?} on is not the one appended"));
        }
        at = next;
    }
    Ok(())
}

#[test]
fn a_crash_after_a_failed_removal_leaves_a_whole_log_whatever_it_keeps_of_the_removals_before() {
    let mut broken = Vec::new();
    // Seeds where a removal failed after the release had removed others.
    let mut after_others = 0;
    // Seeds where the crash brought a segment back below one that stayed
    // gone: an earlier removal forgotten and a later one kept.
    let mut kept_out_of_order = 0;
    for seed in 0..400 {
        let (disk, clock) = sim(seed);
        let mut wal = open(&disk).unwrap();
        let mut count = 0;
        while count < 30 {
            append_next(&mut wal, &clock, &mut count);
        }
        assert!(
            wal.segments() >= 7,
            "seed {seed}: {} segments",
            wal.segments()
        );
        let asked = Lsn(count - 5);
        let before = files(&disk);
        let segments = wal.segments();
        // Each removal fails by a chance of one in three, and on every other
        // seed the sync of the directory after them fails too.
        let faults = disk.faults();
        disk.set_faults(Faults {
            remove_fail: (1, 3),
            ..faults.clone()
        });
        if seed % 2 == 1 {
            disk.fail_next_dir_syncs_in(DIR, 1);
        }
        let released = wal.release_before(asked);
        disk.set_faults(faults);
        disk.fail_next_dir_syncs_in(DIR, 0);
        if released.is_ok() {
            // No removal failed on this seed.
            continue;
        }
        // The removal that failed took its segment out of the log, so a
        // removal before it was made if more than one segment is out.
        if wal.segments() + 1 < segments {
            after_others += 1;
        }
        // The process goes on for a while on a third of the seeds, and stops
        // at once on the others.
        if seed % 3 == 0 {
            for _ in 0..3 {
                append_next(&mut wal, &clock, &mut count);
            }
        }
        drop(wal);
        disk.crash();
        let after = files(&disk);
        let gone: Vec<u64> = before.difference(&after).copied().collect();
        if after.iter().any(|s| gone.iter().any(|g| s < g)) {
            kept_out_of_order += 1;
        }
        if let Err(why) = whole(&disk, count, asked) {
            broken.push((seed, why));
        }
    }
    println!(
        "{after_others} seeds failed a removal after others were made; \
         {kept_out_of_order} crashes kept a later removal and forgot an earlier one"
    );
    assert!(after_others > 0);
    assert!(kept_out_of_order > 0);
    assert!(
        broken.is_empty(),
        "{} of 400 seeds, the first: {:?}",
        broken.len(),
        broken.first()
    );
}
