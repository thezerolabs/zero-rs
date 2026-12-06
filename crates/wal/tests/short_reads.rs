//! A log on a disk whose reads come back short now and then.
//!
//! A read may return fewer bytes than the file holds where it reads: a
//! signal came, or the file system answered in parts. Such a read is not
//! the end of the file. The log opens to the record it ended at, and every
//! record from its first on reads back as it was appended.

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

/// Small segments: a few of the records below fill one.
const SMALL: u64 = 4096;

const SECRET: u64 = 0x6a0e_19c4_d3b2_7f58;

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

/// The record at `position`, of a length that varies with it.
fn record(position: u64) -> Vec<u8> {
    vec![(position % 251) as u8; 100 + (position * 337 % 1500) as usize]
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

/// Checks that every record of the log, from its first to the one at
/// `last`, can be read and is the one that was appended there.
fn holds(wal: &Wal, last: u64) -> Result<(), String> {
    let mut reader: Box<dyn LogReader> = wal.reader().map_err(|e| format!("{e:?}"))?;
    let mut at = wal.first();
    while at.0 <= last {
        let mut read = Vec::new();
        let next = reader
            .read(at, 3, &mut |lsn, payload| {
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
    Ok(())
}

#[test]
fn a_log_opened_while_reads_come_back_short_ends_where_it_ended_and_reads_every_record() {
    let mut cut = 0;
    for seed in 0..60 {
        let (disk, clock) = sim(seed);
        let mut wal = open(&disk).unwrap();
        let mut count = 0;
        while count < 30 + seed % 20 {
            append_next(&mut wal, &clock, &mut count).unwrap();
        }
        let last = wal.last();
        assert_eq!(last, Lsn(count));
        drop(wal);
        disk.set_faults(Faults {
            short_read: (1, 2),
            ..disk.faults()
        });
        for round in 0..3 {
            let wal = open(&disk).unwrap_or_else(|e| {
                panic!("seed {seed}, opening {round}: the log does not open: {e:?}")
            });
            assert_eq!(wal.last(), last, "seed {seed}, opening {round}");
            if let Err(e) = holds(&wal, last.0) {
                panic!("seed {seed}, opening {round}: {e}");
            }
        }
        cut += disk.stats().short_reads;
    }
    assert!(cut > 300, "only {cut} reads were cut short");
}
