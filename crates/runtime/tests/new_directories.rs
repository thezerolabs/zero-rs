//! The directories a storage makes are there after a crash.
//!
//! A new directory is on the disk only once the directory it was made in
//! has been synced. Until then a crash of the machine can take it, and all
//! that is in it with it, however well the files inside were synced. The
//! disk here loses every such directory at every crash.

use zero_rs_runtime::{DirStorage, Storage};
use zr_core::{Lsn, PartitionId, Records};
use zr_io::{Faults, SimClock, SimDisk};

/// The seeds every case here is run over.
const SEEDS: std::ops::Range<u32> = 0..64;

/// A disk that loses, at a crash, every directory made in one that was not
/// synced since.
fn disk(seed: u32) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(u64::from(seed), clock.clone());
    disk.set_faults(Faults {
        crash_lose_dir: (1, 1),
        ..Faults::default()
    });
    (disk, clock)
}

/// The storage in the directory `data` of `disk`, with segments small
/// enough that a log is made in no time.
fn storage(disk: &SimDisk) -> DirStorage {
    DirStorage::new(disk.dir("data")).segment_size(16 << 10)
}

fn partition(seed: u32, partition: PartitionId) -> String {
    format!("seed {seed}, partition {partition}")
}

#[test]
fn the_directories_of_a_partition_that_was_opened_are_there_after_a_crash() {
    for seed in SEEDS {
        let (disk, _) = disk(seed);
        let mut storage = storage(&disk);
        storage.check_partitions(4).unwrap();
        // The crash comes when some of the partitions have been opened and
        // the others not yet.
        let opened: PartitionId = 1 + seed % 4;
        for p in 0..opened {
            drop(storage.log(p).unwrap());
            drop(storage.snapshots(p).unwrap());
        }
        drop(storage);
        disk.crash();
        for p in 0..opened {
            for dir in ["", "/log", "/snap"] {
                assert!(
                    disk.is_dir(&format!("data/p{p:04}{dir}")),
                    "{}: p{p:04}{dir} went at the crash",
                    partition(seed, p)
                );
            }
        }
        assert_eq!(disk.stats().lost_dirs, 0, "seed {seed}");
    }
}

#[test]
fn a_record_that_a_new_partition_reported_durable_is_there_after_a_crash() {
    for seed in SEEDS {
        let (disk, clock) = disk(seed);
        let mut opened = storage(&disk);
        opened.check_partitions(2).unwrap();
        let p: PartitionId = seed % 2;
        let mut log = opened.log(p).unwrap();
        let mut records = Records::new();
        records.push(b"acknowledged");
        log.begin_append(&records).unwrap();
        let durable = loop {
            if let Some(result) = log.poll_append() {
                break result.unwrap();
            }
            clock.advance(25_000);
        };
        assert_eq!(durable, Lsn(1));
        drop(log);
        drop(opened);
        disk.crash();

        let mut again = storage(&disk);
        again.check_partitions(2).unwrap();
        let log = again.log(p).unwrap();
        assert_eq!(log.last(), Lsn(1), "{}", partition(seed, p));
    }
}

#[test]
fn the_directories_of_a_replica_are_there_after_a_crash() {
    for seed in SEEDS {
        let (disk, _) = disk(seed);
        let mut storage = storage(&disk);
        storage.check_partitions(2).unwrap();
        let p: PartitionId = seed % 2;
        let dirs = storage.replica(p).unwrap();
        assert!(dirs.snapshots.is_some());
        drop(dirs);
        drop(storage);
        disk.crash();
        for dir in [
            "",
            "/replica",
            "/replica/batches",
            "/replica/meta",
            "/replica/snap",
        ] {
            assert!(
                disk.is_dir(&format!("data/p{p:04}{dir}")),
                "{}: p{p:04}{dir} went at the crash",
                partition(seed, p)
            );
        }
        assert_eq!(disk.stats().lost_dirs, 0, "seed {seed}");
    }
}

#[test]
fn a_partition_directory_asked_for_by_itself_is_there_after_a_crash() {
    for seed in SEEDS {
        let (disk, _) = disk(seed);
        let storage = storage(&disk);
        let p: PartitionId = seed % 7;
        drop(storage.partition_dir(p).unwrap());
        disk.crash();
        assert!(
            disk.is_dir(&format!("data/p{p:04}")),
            "{}",
            partition(seed, p)
        );
    }
}
