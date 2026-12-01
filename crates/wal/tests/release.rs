//! Releasing the log when the calls it makes fail.
//!
//! A release removes whole segments, oldest first. Whether a removal is on
//! disk is known only after the directory was synced, and a sync of the
//! directory can fail: each removal it covered is then kept or forgotten on
//! its own, and no later sync says which. Whatever fails and whatever crash
//! follows, the log opens afterwards, it holds every acknowledged record
//! from its first on, and it starts no later than it was asked to.

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

/// Small segments: four of the records below fill one.
const SMALL: u64 = 4096;

const SECRET: u64 = 0x3d1f_86a2_c07b_e954;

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
        },
        LogSecret::new(SECRET),
    )
}

/// The record at `position`.
fn record(position: u64) -> Vec<u8> {
    vec![(position % 251) as u8; 900]
}

/// Appends the record after the `count` there are, in a batch of its own.
fn append_next(wal: &mut Wal, clock: &SimClock, count: &mut u64) -> Result<Lsn, LogError> {
    let payload = record(*count + 1);
    let mut records = Records::new();
    records.push(&payload);
    wal.begin_append(&records)?;
    let lsn = loop {
        if let Some(result) = wal.poll_append() {
            break result?;
        }
        clock.advance(25_000);
    };
    *count += 1;
    Ok(lsn)
}

/// A log of `records` records in at least five segments.
fn filled(disk: &SimDisk, clock: &SimClock, records: u64) -> (Wal, u64) {
    let mut wal = open(disk).unwrap();
    let mut count = 0;
    while count < records {
        append_next(&mut wal, clock, &mut count).unwrap();
    }
    assert!(wal.segments() >= 5, "{} segments", wal.segments());
    (wal, count)
}

/// Opens the log and checks what holds after any crash: it opens, it starts
/// no later than `asked`, the position a release was last asked for, and
/// every one of the `acknowledged` records from its first on is there.
fn whole(disk: &SimDisk, acknowledged: u64, asked: Lsn) -> Result<Wal, String> {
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
        for (lsn, payload) in read {
            if payload != record(lsn.0) {
                return Err(format!("the record at {lsn:?} is not the one appended"));
            }
        }
        at = next;
    }
    Ok(wal)
}

#[test]
fn a_crash_after_a_release_whose_directory_sync_failed_leaves_a_log_that_opens() {
    let mut broken = Vec::new();
    for seed in 0..300 {
        let (disk, clock) = sim(seed);
        let (mut wal, mut count) = filled(&disk, &clock, 22);
        // Several segments go in one call, and the sync of the directory
        // that follows them fails.
        let asked = Lsn(count - 5);
        disk.fail_next_dir_syncs_in(DIR, 1);
        assert!(wal.release_before(asked).is_err(), "seed {seed}");
        // The log goes on.
        for _ in 0..3 {
            append_next(&mut wal, &clock, &mut count).unwrap();
        }
        drop(wal);
        disk.crash();
        if let Err(why) = whole(&disk, count, asked) {
            broken.push((seed, why));
        }
    }
    assert!(
        broken.is_empty(),
        "{} of 300 seeds, the first: {:?}",
        broken.len(),
        broken.first()
    );
}

#[test]
fn a_release_after_the_process_stopped_on_a_failed_directory_sync_leaves_a_log_that_opens() {
    let mut broken = Vec::new();
    for seed in 0..300 {
        let (disk, clock) = sim(seed);
        let (mut wal, mut count) = filled(&disk, &clock, 22);
        // One segment goes, and the sync of the directory that follows it
        // fails.
        disk.fail_next_dir_syncs_in(DIR, 1);
        let mut asked = Lsn(1);
        loop {
            asked = Lsn(asked.0 + 1);
            assert!(asked.0 < count, "seed {seed}: nothing was released");
            if wal.release_before(asked).is_err() {
                break;
            }
        }
        // The process stops and another starts. The machine stays up, so
        // the new process sees the directory as the old one left it, and
        // nothing tells it that a sync failed.
        drop(wal);
        disk.crash_process();
        let mut wal = match open(&disk) {
            Ok(wal) => wal,
            Err(e) => {
                broken.push((seed, format!("after the process stopped: {e:?}")));
                continue;
            }
        };
        // It releases more, and every call it makes succeeds.
        asked = Lsn(count - 5);
        wal.release_before(asked).unwrap();
        for _ in 0..3 {
            append_next(&mut wal, &clock, &mut count).unwrap();
        }
        drop(wal);
        disk.crash();
        if let Err(why) = whole(&disk, count, asked) {
            broken.push((seed, why));
        }
    }
    assert!(
        broken.is_empty(),
        "{} of 300 seeds, the first: {:?}",
        broken.len(),
        broken.first()
    );
}
