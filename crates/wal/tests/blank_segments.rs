//! Segments without a header above the last one that has one.
//!
//! A segment is prepared before it is written: its file is made, filled with
//! zeros and synced, and its name is synced into the directory. So a
//! segment with nothing in it above the last written one is one prepared
//! and never written, or one whose first write a crash took. The open
//! removes them. A written segment whose file is gone below one of them is
//! not one of these: the open reports it, and does not end the log before
//! it.

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

/// Small segments: four of the records below fill one.
const SMALL: u64 = 4096;

const SECRET: u64 = 0x2b7e_1516_28ae_d2a6;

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

/// The name of segment `seq` in the directory.
fn name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// The record at `position`.
fn record(position: u64) -> Vec<u8> {
    vec![(position % 251) as u8; 900]
}

/// A log of `records` records, each in a batch of its own, in at least five
/// segments, and the segment it writes now. The segment after that one is
/// prepared.
fn filled(disk: &SimDisk, clock: &SimClock, records: u64) -> (Wal, u64) {
    let mut wal = open(disk).unwrap();
    for count in 0..records {
        let payload = record(count + 1);
        let mut batch = Records::new();
        batch.push(&payload);
        wal.begin_append(&batch).unwrap();
        loop {
            if let Some(result) = wal.poll_append() {
                result.unwrap();
                break;
            }
            clock.advance(25_000);
        }
    }
    let active = wal.segments() as u64;
    assert!(active >= 5, "{active} segments");
    assert!(disk.dir(DIR).exists(&name(active + 1)).unwrap());
    (wal, active)
}

/// Checks that every record of the log, from its first to the one at
/// `last`, can be read and is the one that was appended there.
fn holds(wal: &Wal, last: u64) {
    let mut reader: Box<dyn LogReader> = wal.reader().unwrap();
    let mut at = wal.first();
    while at.0 <= last {
        let mut read = Vec::new();
        let next = reader
            .read(at, 4, &mut |lsn, payload| {
                read.push((lsn, payload.to_vec()));
                Ok(())
            })
            .unwrap();
        assert!(next > at, "nothing read at {at:?}");
        for (lsn, payload) in read {
            assert_eq!(payload, record(lsn.0), "the record at {lsn:?}");
        }
        at = next;
    }
}

#[test]
fn a_written_segment_whose_file_is_gone_below_a_prepared_one_is_reported() {
    let (disk, clock) = sim(1);
    let (wal, active) = filled(&disk, &clock, 22);
    assert_eq!(wal.last(), Lsn(22));
    drop(wal);
    // The segment written last loses its file, durably, and the one
    // prepared after it is there: a written segment, a missing one, and a
    // prepared one.
    let dir = disk.dir(DIR);
    dir.remove(&name(active)).unwrap();
    dir.sync().unwrap();
    match open(&disk) {
        Err(LogError::Corrupt { detail, .. }) => {
            assert_eq!(
                detail,
                format!(
                    "segment {active} is missing below segment {}, which is prepared and holds \
                     no record: either a written segment was lost, or a build before this one \
                     was stopped while it removed prepared segments",
                    active + 1
                )
            );
        }
        Ok(wal) => panic!(
            "the log opened and ends at {:?}, where 22 records were acknowledged",
            wal.last()
        ),
        Err(e) => panic!("{e:?}"),
    }
}

#[test]
fn a_file_without_a_byte_above_a_missing_segment_is_what_a_removal_left_and_goes() {
    // What a crash leaves when the open removed two segments that were
    // prepared and never written, each emptied first: the removal of the
    // lower kept, that of the higher forgotten.
    let (disk, clock) = sim(1);
    let (wal, active) = filled(&disk, &clock, 22);
    drop(wal);
    let dir = disk.dir(DIR);
    let mut file = dir.create(&name(active + 2)).unwrap();
    file.sync().unwrap();
    dir.sync().unwrap();
    dir.remove(&name(active + 1)).unwrap();
    dir.sync().unwrap();
    let wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(22));
    holds(&wal, 22);
    assert!(!dir.exists(&name(active + 2)).unwrap());
}
