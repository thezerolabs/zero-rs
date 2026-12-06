//! A failed sync of the directory of a replica's log, in the store that
//! keeps that log in a file per batch, followed by the death of the
//! process alone.
//!
//! A failed sync of a directory settles each change to it made since its
//! last sync there and then: kept, and so durable, or forgotten. No later
//! sync changes that. If the process alone then dies, the machine's cache
//! still shows every change, forgotten or not, and the start that follows
//! reads it. Whatever that start reports must be durable: a crash of the
//! machine after it must leave a start that finds the same.
//!
//! A start may make the last batch's name again, but the name of a batch
//! appended below batches still on the disk is not the last. A log holds
//! batches above the one appended when a replica writes a batch into a log
//! whose later batches are still there.
//!
//! `ZR_SIM_SEEDS` sets how many seeds the test runs.

use bytes::Bytes;
use zero_rs_store::batches::{BATCH_AT, BatchStore, BootStats, batch_file};
use zr_cluster::{Boot, DiskDone, DiskOp};
use zr_core::{Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};
use zr_wal::batch::check_batch;
use zr_wal::encode_batch;

const LOG: &str = "log";
const META: &str = "meta";
/// The seeds the test runs unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS: u64 = 48;
/// The batch appended last, below the batches above it.
const BELOW: u64 = 15;
/// The highest batch on the disk.
const TOP: u64 = 20;

fn seeds() -> u64 {
    std::env::var("ZR_SIM_SEEDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(SEEDS)
}

/// The batches at 1 to `count`, each holding one record of `size` bytes,
/// each chained to the one before it.
fn frames(count: u64, size: usize) -> Vec<Bytes> {
    let mut parent = 0;
    (1..=count)
        .map(|first| {
            let mut records = Records::new();
            records.push(&vec![first as u8; size]);
            let mut out = Vec::new();
            parent = encode_batch(&mut out, Lsn(first), 1, parent, &records);
            Bytes::from(out)
        })
        .collect()
}

fn start(disk: &SimDisk) -> std::io::Result<(BatchStore, Boot, BootStats)> {
    BatchStore::boot(disk.dir(LOG), disk.dir(META))
}

fn firsts(boot: &Boot) -> Vec<(u64, bool)> {
    boot.batches.iter().map(|b| (b.first, b.intact)).collect()
}

#[test]
fn a_start_after_a_failed_directory_sync_reports_a_batch_appended_below_others_only_once_its_name_is_durable()
 {
    let frames = frames(TOP, 100);
    let frame = |first: u64| frames[(first - 1) as usize].clone();
    let mut forgotten = 0;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let disk = SimDisk::new(seed, SimClock::new(0));
        BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        let (mut store, _, _) = start(&disk).unwrap();
        for first in (1..=TOP).filter(|first| *first != BELOW) {
            let op = DiskOp::Append {
                first,
                frame: frame(first),
            };
            assert_eq!(store.run(op), DiskDone::Done, "seed {seed}: batch {first}");
        }
        // Every sync of the log's directory the append makes fails, however
        // many it makes; none after it does.
        disk.fail_next_dir_syncs_in(LOG, 8);
        let done = store.run(DiskOp::Append {
            first: BELOW,
            frame: frame(BELOW),
        });
        disk.fail_next_dir_syncs_in(LOG, 0);
        drop(store);
        assert_eq!(
            done,
            DiskDone::Failed,
            "seed {seed}: the append did not report its failed directory sync"
        );
        let lost = !disk.durable_names(LOG).contains(&batch_file(BELOW));
        forgotten += u64::from(lost);

        disk.crash_process();
        let after_death = match start(&disk) {
            Ok((_, found, _)) => found,
            Err(e) => {
                wrong.push(format!(
                    "seed {seed}: the start after the death of the process failed: {e}"
                ));
                continue;
            }
        };
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            crash_scramble: (1, 2),
            ..Faults::default()
        });
        disk.crash();
        disk.set_faults(Faults::default());
        match start(&disk) {
            Ok((_, after_crash, _)) if after_crash.batches == after_death.batches => {}
            Ok((_, after_crash, _)) => wrong.push(format!(
                "seed {seed} (name {}): the start after the death of the process reported \
                 {:?} as (first, intact), the start after a crash of the machine {:?}",
                if lost { "forgotten" } else { "kept" },
                firsts(&after_death),
                firsts(&after_crash)
            )),
            Err(e) => wrong.push(format!(
                "seed {seed}: the start after the crash failed: {e}"
            )),
        }
    }
    let seeds = seeds();
    assert!(
        forgotten > 0,
        "no seed of {seeds} forgot the name of batch {BELOW}: the case was never met"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} forgot the name of batch {BELOW}, and on {} a start \
         reported what a crash of the machine then took away:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

fn lose_crash(disk: &SimDisk) {
    disk.set_faults(Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        crash_scramble: (1, 2),
        ..Faults::default()
    });
    disk.crash();
    disk.set_faults(Faults::default());
}

fn setup_replace(seed: u64, frames: &[Bytes]) -> (SimDisk, Vec<u8>) {
    let disk = SimDisk::new(seed, SimClock::new(0));
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
    let (mut store, _, _) = start(&disk).unwrap();
    for (idx, f) in frames.iter().enumerate() {
        let first = (idx + 1) as u64;
        assert_eq!(
            store.run(DiskOp::Append {
                first,
                frame: f.clone(),
            }),
            DiskDone::Done,
            "seed {seed}: batch {first}"
        );
    }
    drop(store);
    assert!(disk.corrupt(LOG, &batch_file(BELOW), BATCH_AT + 60, 0x01));
    let old_bytes = disk.read_file(LOG, &batch_file(BELOW)).unwrap();
    let (mut store, _, _) = start(&disk).unwrap();
    disk.fail_next_dir_syncs_in(LOG, 8);
    let done = store.run(DiskOp::Replace {
        first: BELOW,
        frame: frames[(BELOW - 1) as usize].clone(),
    });
    disk.fail_next_dir_syncs_in(LOG, 0);
    drop(store);
    assert_eq!(done, DiskDone::Failed, "seed {seed}: replace did not fail");
    (disk, old_bytes)
}

#[test]
fn a_start_after_a_failed_directory_sync_reports_a_replaced_batch_only_once_its_name_is_durable() {
    let frames = frames(TOP, 100);
    let mut forgotten = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let (guard_disk, old_bytes) = setup_replace(1000 + seed, &frames);
        lose_crash(&guard_disk);
        let reverted = guard_disk.read_file(LOG, &batch_file(BELOW)).as_deref() == Some(&old_bytes);
        forgotten += u64::from(reverted);

        let (disk, _) = setup_replace(1000 + seed, &frames);
        disk.crash_process();
        let after_death = match start(&disk) {
            Ok((_, found, _)) => found,
            Err(e) => {
                wrong.push(format!("seed {seed}: cache start failed: {e}"));
                continue;
            }
        };
        lose_crash(&disk);
        match start(&disk) {
            Ok((_, after_crash, _)) if after_crash.batches == after_death.batches => {}
            Ok((_, after_crash, _)) => wrong.push(format!(
                "seed {seed} (reverted {reverted}): cache start {:?}, crash start {:?}",
                firsts(&after_death),
                firsts(&after_crash)
            )),
            Err(e) => wrong.push(format!("seed {seed}: crash start failed: {e}")),
        }
    }
    let seeds = seeds();
    assert!(
        forgotten > 0,
        "no seed of {seeds} reverted batch {BELOW} on a crash straight after replace"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} reverted batch {BELOW}, and {} disagreed across crash:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

fn setup_overwrite(seed: u64, frames: &[Bytes], replacement: &Bytes) -> (SimDisk, Vec<u8>) {
    let disk = SimDisk::new(seed, SimClock::new(0));
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
    let (mut store, _, _) = start(&disk).unwrap();
    for (idx, f) in frames.iter().enumerate() {
        let first = (idx + 1) as u64;
        assert_eq!(
            store.run(DiskOp::Append {
                first,
                frame: f.clone(),
            }),
            DiskDone::Done,
            "seed {seed}: batch {first}"
        );
    }
    drop(store);
    assert!(disk.corrupt(LOG, &batch_file(BELOW), 10, 0x01));
    assert!(disk.corrupt(LOG, &batch_file(BELOW), BATCH_AT + 10, 0x01));
    let old_bytes = disk.read_file(LOG, &batch_file(BELOW)).unwrap();
    let (mut store, _, _) = start(&disk).unwrap();
    disk.fail_next_dir_syncs_in(LOG, 8);
    let done = store.run(DiskOp::Overwrite {
        first: BELOW,
        frame: replacement.clone(),
    });
    disk.fail_next_dir_syncs_in(LOG, 0);
    drop(store);
    assert_eq!(
        done,
        DiskDone::Failed,
        "seed {seed}: overwrite did not fail"
    );
    (disk, old_bytes)
}

#[test]
fn a_start_after_a_failed_directory_sync_reports_an_overwritten_batch_only_once_its_name_is_durable()
 {
    let frames = frames(TOP, 100);
    let parent = check_batch(&frames[(BELOW - 2) as usize]).unwrap().hash();
    let mut records = Records::new();
    records.push(&[0xeeu8; 100]);
    let mut out = Vec::new();
    encode_batch(&mut out, Lsn(BELOW), 2, parent, &records);
    let replacement = Bytes::from(out);
    let mut forgotten = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let (guard_disk, old_bytes) = setup_overwrite(2000 + seed, &frames, &replacement);
        lose_crash(&guard_disk);
        let reverted = guard_disk.read_file(LOG, &batch_file(BELOW)).as_deref() == Some(&old_bytes);
        forgotten += u64::from(reverted);

        let (disk, _) = setup_overwrite(2000 + seed, &frames, &replacement);
        disk.crash_process();
        let after_death = match start(&disk) {
            Ok((_, found, _)) => found,
            Err(e) => {
                wrong.push(format!("seed {seed}: cache start failed: {e}"));
                continue;
            }
        };
        lose_crash(&disk);
        match start(&disk) {
            Ok((_, after_crash, _)) if after_crash.batches == after_death.batches => {}
            Ok((_, after_crash, _)) => wrong.push(format!(
                "seed {seed} (reverted {reverted}): cache start {:?}, crash start {:?}",
                firsts(&after_death),
                firsts(&after_crash)
            )),
            Err(e) => wrong.push(format!("seed {seed}: crash start failed: {e}")),
        }
    }
    let seeds = seeds();
    assert!(
        forgotten > 0,
        "no seed of {seeds} reverted batch {BELOW} on a crash straight after overwrite"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} reverted batch {BELOW}, and {} disagreed across crash:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}
