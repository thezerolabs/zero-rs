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
use zr_base::crc::crc32c_append;
use zr_base::crc32c;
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

const MARK: &str = "doubt.mark";

fn mark_sector_whole(sector: &[u8]) -> bool {
    if sector.len() != 512 || &sector[0..8] != b"zr-doubt" {
        return false;
    }
    let crc = u32::from_le_bytes(sector[12..16].try_into().unwrap());
    crc == crc32c_append(crc32c(&sector[..12]), &sector[16..512])
}

#[test]
fn a_rotted_bit_in_copy_a_of_the_doubt_mark_does_not_hide_a_replaced_batch() {
    let frames = frames(TOP, 100);
    let mut forgotten = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let (guard_disk, old_bytes) = setup_replace(3000 + seed, &frames);
        lose_crash(&guard_disk);
        let reverted = guard_disk.read_file(LOG, &batch_file(BELOW)).as_deref() == Some(&old_bytes);
        forgotten += u64::from(reverted);

        let (disk, _) = setup_replace(3000 + seed, &frames);
        disk.crash_process();
        assert!(
            disk.corrupt(LOG, MARK, 20, 0x01),
            "seed {seed}: corrupt mark"
        );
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
        "no seed of {seeds} reverted batch {BELOW} on replace"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} reverted batch {BELOW}, and {} disagreed after copy-A rot:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

#[test]
fn a_torn_clear_of_copy_a_does_not_hide_an_entry_kept_in_the_doubt_mark() {
    const OTHER: u64 = 10;
    let frames = frames(TOP, 100);
    let count = seeds().max(256);
    let mut torn_and_reverted = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..count {
        let (guard_disk, old_bytes) = setup_replace(4000 + seed, &frames);
        lose_crash(&guard_disk);
        let reverted = guard_disk.read_file(LOG, &batch_file(BELOW)).as_deref() == Some(&old_bytes);

        let (disk, _) = setup_replace(4000 + seed, &frames);
        disk.crash_process();
        disk.set_room(Some(0));
        let (mut store, found, stats) = start(&disk).expect("full-disk start succeeds");
        assert!(
            !found.batches[(BELOW - 1) as usize].intact && stats.uncopied >= 1,
            "seed {seed}: batch {BELOW} was not kept marked on a full disk"
        );
        disk.set_room(None);
        assert!(disk.corrupt(LOG, &batch_file(OTHER), BATCH_AT + 60, 0x01));
        disk.fail_write_of(LOG, MARK, 0, 1);
        let done = store.run(DiskOp::Replace {
            first: OTHER,
            frame: frames[(OTHER - 1) as usize].clone(),
        });
        assert_eq!(done, DiskDone::Done, "seed {seed}: W3 failure is ignored");
        drop(store);
        let copy_a_torn = disk
            .read_file(LOG, MARK)
            .is_some_and(|b| b.len() >= 512 && !mark_sector_whole(&b[..512]));
        if reverted && copy_a_torn {
            torn_and_reverted += 1;
        }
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
                "seed {seed} (reverted {reverted}, torn {copy_a_torn}): cache {:?}, crash {:?}",
                firsts(&after_death),
                firsts(&after_crash)
            )),
            Err(e) => wrong.push(format!("seed {seed}: crash start failed: {e}")),
        }
    }
    assert!(
        torn_and_reverted > 0,
        "no seed of {count} both reverted batch {BELOW} and tore copy A during clear"
    );
    assert!(
        wrong.is_empty(),
        "of {count} seeds ({torn_and_reverted} reverted with copy A torn), {} disagreed:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

#[test]
fn a_failed_read_of_the_doubt_mark_fails_the_start() {
    let frames = frames(TOP, 100);
    for truncate_to_copy_a in [false, true] {
        let (disk, _) = setup_replace(5000 + u64::from(truncate_to_copy_a), &frames);
        disk.crash_process();
        if truncate_to_copy_a {
            let mut f = disk.dir(LOG).open(MARK).unwrap();
            f.set_len(512).unwrap();
        }
        disk.fail_read_of(LOG, MARK, 0);
        let err = start(&disk);
        assert!(
            err.is_err(),
            "truncate_to_copy_a={truncate_to_copy_a}: failed read of doubt mark must fail start"
        );
    }
}

#[test]
fn a_short_doubt_mark_is_not_an_error_and_keeps_copy_a() {
    let frames = frames(TOP, 100);
    // 0-byte mark: no error, counted as unread.
    let (disk, _) = setup_replace(5100, &frames);
    disk.crash_process();
    {
        let mut f = disk.dir(LOG).open(MARK).unwrap();
        f.set_len(0).unwrap();
    }
    let (_, _, stats) = start(&disk).expect("0-byte doubt mark must not fail start");
    assert_eq!(stats.marks_unread, 1);

    // 512-byte mark (copy A only): no error, copy A's entry is honoured.
    let (disk, _) = setup_replace(5101, &frames);
    disk.crash_process();
    {
        let mut f = disk.dir(LOG).open(MARK).unwrap();
        f.set_len(512).unwrap();
    }
    let (_, after_death, stats) = start(&disk).expect("512-byte doubt mark must not fail start");
    assert_eq!(stats.marks_unread, 0);
    assert!(stats.in_doubt >= 1);
    lose_crash(&disk);
    let (_, after_crash, _) = start(&disk).unwrap();
    assert_eq!(after_crash.batches, after_death.batches);
}

#[test]
fn a_rotted_bit_in_copy_b_of_the_doubt_mark_does_not_hide_a_replaced_batch() {
    let frames = frames(TOP, 100);
    let mut forgotten = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let (guard_disk, old_bytes) = setup_replace(3500 + seed, &frames);
        lose_crash(&guard_disk);
        let reverted = guard_disk.read_file(LOG, &batch_file(BELOW)).as_deref() == Some(&old_bytes);
        forgotten += u64::from(reverted);

        let (disk, _) = setup_replace(3500 + seed, &frames);
        disk.crash_process();
        assert!(
            disk.corrupt(LOG, MARK, 4096 + 20, 0x01),
            "seed {seed}: corrupt copy B"
        );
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
        "no seed of {seeds} reverted batch {BELOW} on replace"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} reverted batch {BELOW}, and {} disagreed after copy-B rot:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

#[test]
fn a_tail_append_whose_directory_sync_and_doubt_mark_both_fail_is_not_reported_on_a_full_disk() {
    let all = frames(11, 100);
    let f11 = all[10].clone();
    let mut forgotten = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let disk = SimDisk::new(6000 + seed, SimClock::new(0));
        BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        // First start of an empty log: no spare and no doubt.mark exist.
        let (mut store, _, _) = start(&disk).unwrap();
        for (idx, f) in all[..10].iter().enumerate() {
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
        disk.set_room(Some(BATCH_AT + f11.len() as u64));
        disk.fail_next_dir_syncs_in(LOG, 8);
        let done = store.run(DiskOp::Append {
            first: 11,
            frame: f11.clone(),
        });
        disk.fail_next_dir_syncs_in(LOG, 0);
        drop(store);
        assert_eq!(done, DiskDone::Failed, "seed {seed}: append 11 must fail");
        let lost = !disk.durable_names(LOG).contains(&batch_file(11));
        forgotten += u64::from(lost);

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
                "seed {seed} (forgotten {lost}): cache {:?}, crash {:?}",
                firsts(&after_death),
                firsts(&after_crash)
            )),
            Err(e) => wrong.push(format!("seed {seed}: crash start failed: {e}")),
        }
    }
    let seeds = seeds();
    assert!(
        forgotten > 0,
        "no seed of {seeds} forgot batch 11's name on a failed directory sync"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} forgot batch 11, and {} disagreed across crash:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}
