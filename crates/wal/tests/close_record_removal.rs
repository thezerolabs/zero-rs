//! The record of a close in order, when its removal does not reach the disk.
//!
//! The first append after a close in order removes the record and syncs the
//! directory before its batch. If that sync fails, the append fails and the
//! log stops, and the removal may never reach the disk, while the process
//! after it, on a machine that stayed up, finds no record, trusts nothing,
//! and appends. A power failure later can bring the
//! record back. Should the first batch appended after the close be torn, the
//! sector of its header lost and the rest written, the log ends exactly where
//! the record says, and an open that trusted the record would leave what the
//! torn batch wrote after the tail. That open must wipe it, or report it.

use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 16384;

const SECRET: u64 = 0x5be0_cd19_137e_2179;

const DIR: &str = "wal";

/// What a drive writes whole.
const SECTOR: u64 = 512;

/// More than a batch header takes, in every format.
const HEADER: u64 = 64;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir(DIR),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

fn name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().expect("eight bytes"))
}

/// Appends one record in a batch of its own.
fn append(wal: &mut Wal, clock: &SimClock, payload: &[u8]) -> Lsn {
    let mut records = Records::new();
    records.push(payload);
    wal.begin_append(&records).unwrap();
    loop {
        if let Some(result) = wal.poll_append() {
            return result.unwrap();
        }
        clock.advance(25_000);
    }
}

/// Every record of the log, from its first.
fn read_all(wal: &Wal) -> Vec<Vec<u8>> {
    let mut reader: Box<dyn LogReader> = wal.reader().unwrap();
    let mut out = Vec::new();
    let mut at = wal.first();
    while at <= wal.last() {
        let next = reader
            .read(at, 3, &mut |_, payload| {
                out.push(payload.to_vec());
                Ok(())
            })
            .unwrap();
        assert!(next > at, "nothing read at {at:?}");
        at = next;
    }
    out
}

/// A log of three records closed in order, and a first append after it
/// whose directory sync failed and whose removal of the record the disk
/// forgot.
/// The disk, its clock, the records and the record of the close.
fn record_left_on_the_disk() -> (SimDisk, SimClock, Vec<Vec<u8>>, Vec<u8>) {
    for seed in 0..64 {
        let (disk, clock) = sim(seed);
        let mut wal = open(&disk).unwrap();
        let mut model = Vec::new();
        for n in 1..=3u8 {
            let payload = vec![n; 300];
            assert_eq!(append(&mut wal, &clock, &payload), Lsn(n as u64));
            model.push(payload);
        }
        wal.close().unwrap();
        drop(wal);
        let closed = disk
            .read_file(DIR, "closed")
            .expect("the close left a record");
        // The open writes nothing, and leaves the record to the first
        // append.
        let mut wal = open(&disk).unwrap();
        assert!(disk.dir(DIR).exists("closed").unwrap());
        disk.fail_next_dir_syncs_in(DIR, 1);
        let mut records = Records::new();
        records.push(b"refused");
        assert!(
            wal.begin_append(&records).is_err(),
            "the append whose directory sync failed went on"
        );
        assert!(wal.is_stopped());
        drop(wal);
        assert!(
            !disk.dir(DIR).exists("closed").unwrap(),
            "the append did not remove the record"
        );
        if disk.durable_names(DIR).iter().any(|n| n == "closed") {
            return (disk, clock, model, closed);
        }
    }
    panic!("in 64 seeds, the disk never forgot the removal of the record");
}

#[test]
fn a_close_record_that_comes_back_after_a_failed_directory_sync_does_not_spare_a_torn_batch_at_its_tail()
 {
    let (disk, clock, model, closed) = record_left_on_the_disk();
    let tail = u64_at(&closed, 16);
    assert_eq!(u64_at(&closed, 8), 1);
    assert_eq!(u64_at(&closed, 24), 3);

    // The process stopped and the machine stayed up: its cache has no
    // record, so the next open trusts nothing, and the log goes on.
    disk.crash_process();
    let mut wal = open(&disk).unwrap();
    assert_eq!(read_all(&wal), model);
    assert_eq!(append(&mut wal, &clock, &[0xa5; 1500]), Lsn(4));
    drop(wal);

    // The first batch after the close as a crash in its write leaves it:
    // the sectors its header is in lost, as zeros, and the rest of it
    // written.
    let lost = (tail + HEADER).next_multiple_of(SECTOR);
    let before = disk.read_file(DIR, &name(1)).unwrap();
    for at in tail..lost {
        let byte = before[at as usize];
        if byte != 0 {
            assert!(disk.corrupt(DIR, &name(1), at, byte));
        }
    }
    let torn = disk.read_file(DIR, &name(1)).unwrap();
    assert!(torn[tail as usize..lost as usize].iter().all(|b| *b == 0));
    assert!(
        torn[lost as usize..].iter().any(|b| *b != 0),
        "nothing of the batch is left after the sectors of its header"
    );

    // A power failure, and the record of the close is back.
    disk.crash();
    assert!(
        disk.dir(DIR).exists("closed").unwrap(),
        "the record did not come back"
    );
    match open(&disk) {
        Err(LogError::Corrupt { .. }) => {}
        Err(e) => panic!("{e:?}"),
        Ok(mut wal) => {
            // The torn batch is the end of the log, and what it wrote
            // after the tail is gone.
            assert_eq!(wal.last(), Lsn(3));
            assert_eq!(read_all(&wal), model);
            let segment = disk.read_file(DIR, &name(1)).unwrap();
            assert!(
                segment[tail as usize..].iter().all(|b| *b == 0),
                "what the torn batch wrote after the tail of the close is still there"
            );
            assert!(!disk.dir(DIR).exists("closed").unwrap());
            let mut model = model;
            assert_eq!(append(&mut wal, &clock, b"after"), Lsn(4));
            model.push(b"after".to_vec());
            drop(wal);
            disk.crash();
            let wal = open(&disk).unwrap();
            assert_eq!(read_all(&wal), model);
        }
    }
}
