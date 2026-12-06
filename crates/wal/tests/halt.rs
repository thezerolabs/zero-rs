//! A log halted from another thread than its writer's begins nothing more on
//! the disk: no append and no record of a close. What it had begun goes on
//! to its end.

use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

const SEGMENT: u64 = 16384;

const SECRET: u64 = 0x6a09_e667_f3bc_c908;

const DIR: &str = "wal";

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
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

fn one(payload: &[u8]) -> Records {
    let mut records = Records::new();
    records.push(payload);
    records
}

/// Waits for the append in flight.
fn finish(wal: &mut Wal, clock: &SimClock) -> Result<Lsn, LogError> {
    loop {
        if let Some(result) = wal.poll_append() {
            return result;
        }
        clock.advance(25_000);
    }
}

/// Every file of the log, with what it holds.
fn files(disk: &SimDisk) -> Vec<(String, Vec<u8>)> {
    let dir = disk.dir(DIR);
    let mut names = dir.list().unwrap();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let file = dir.open(&name).unwrap();
            let mut bytes = vec![0; file.len().unwrap() as usize];
            let read = file.read_at(0, &mut bytes).unwrap();
            bytes.truncate(read);
            (name, bytes)
        })
        .collect()
}

#[test]
fn a_log_halted_from_another_thread_ends_what_it_began_and_begins_nothing_more() {
    let (disk, clock) = sim(7);
    let mut wal = open(&disk).unwrap();
    wal.begin_append(&one(b"one")).unwrap();
    assert_eq!(finish(&mut wal, &clock).unwrap(), Lsn(1));

    wal.begin_append(&one(b"two")).unwrap();
    let halt = wal.halt_handle().expect("a log of files can be halted");
    std::thread::spawn(move || halt.halt()).join().unwrap();
    // The append begun before the halt goes on to its end.
    assert_eq!(finish(&mut wal, &clock).unwrap(), Lsn(2));
    let before = files(&disk);

    assert!(
        matches!(wal.begin_append(&one(b"three")), Err(LogError::Stopped)),
        "a halted log took an append"
    );
    assert!(
        matches!(wal.close(), Err(LogError::Stopped)),
        "a halted log recorded a close"
    );
    drop(wal);
    assert!(files(&disk) == before, "a halted log changed its files");

    let wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(2));
}
