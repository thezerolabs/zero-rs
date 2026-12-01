//! The sector that holds a segment's header, in a log that pads its batches
//! to the sector.
//!
//! A drive writes whole sectors. A write that covers a sector in part can,
//! when a crash tears it, leave the whole sector as neither what it was nor
//! what it was to be, and with it whatever else the sector held. A log that
//! pads its batches never writes into a sector that holds something
//! durable, and that goes for the open as well: when it writes the end of
//! the last segment again and wipes what follows, no write of it starts or
//! ends inside the sector of the header.

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 16384;

const SECRET: u64 = 0x1b7e_44d9_a3c6_05f2;

const DIR: &str = "wal";

/// A disk whose files take direct writes aligned to 512 or 4096 bytes, so
/// that the log pads its batches, and on which a crash can leave a sector
/// that a torn write covered in part as noise.
fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(seed, clock.clone());
    disk.set_direct_align([512, 4096][(seed % 2) as usize]);
    disk.set_faults(Faults {
        crash_scramble: (1, 2),
        ..Faults::default()
    });
    (disk, clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir(DIR),
        WalConfig {
            segment_size: SEGMENT,
        },
        LogSecret::new(SECRET),
    )
}

/// The record at `position`.
fn record(position: u64) -> Vec<u8> {
    vec![(position % 251) as u8; 700]
}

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

/// Opens the log and checks that it holds the `count` records appended.
fn whole(disk: &SimDisk, count: u64) -> Result<Wal, String> {
    let wal = open(disk).map_err(|e| format!("the log does not open: {e:?}"))?;
    if wal.last() != Lsn(count) {
        return Err(format!(
            "the log ends at {:?}, with {count} records appended",
            wal.last()
        ));
    }
    let mut reader: Box<dyn LogReader> = wal.reader().map_err(|e| format!("{e:?}"))?;
    let mut at = Lsn(1);
    while at.0 <= count {
        let mut read = Vec::new();
        let next = reader
            .read(at, 4, &mut |lsn, payload| {
                read.push((lsn, payload.to_vec()));
                Ok(())
            })
            .map_err(|e| format!("reading from {at:?}: {e:?}"))?;
        for (lsn, payload) in read {
            if payload != record(lsn.0) {
                return Err(format!("the record at {lsn:?} is not the one appended"));
            }
        }
        at = next;
    }
    Ok(wal)
}

/// A log of `records` records is opened by a process that did not close
/// it, the sync that ends the open fails, and the machine crashes: what the
/// open wrote is on disk in part, torn as a crash tears it. The log must
/// open afterwards and hold what it held.
fn torn_at_the_open(records: u64) -> Vec<(u64, String)> {
    let mut broken = Vec::new();
    for seed in 0..300 {
        let (disk, clock) = sim(seed);
        let mut wal = open(&disk).unwrap();
        let mut count = 0;
        while count < records {
            append_next(&mut wal, &clock, &mut count);
        }
        drop(wal);
        disk.fail_next_syncs_in(DIR, 1);
        assert!(open(&disk).is_err(), "seed {seed}: no sync failed");
        disk.crash();
        match whole(&disk, count) {
            Ok(mut wal) => {
                // And it goes on.
                append_next(&mut wal, &clock, &mut count);
                drop(wal);
                disk.crash();
                if let Err(why) = whole(&disk, count) {
                    broken.push((seed, format!("after one more record: {why}")));
                }
            }
            Err(why) => broken.push((seed, why)),
        }
    }
    broken
}

#[test]
fn an_open_torn_while_it_wipes_a_padded_log_that_holds_no_record_leaves_the_header_whole() {
    let broken = torn_at_the_open(0);
    assert!(
        broken.is_empty(),
        "{} of 300 seeds, the first: {:?}",
        broken.len(),
        broken.first()
    );
}
