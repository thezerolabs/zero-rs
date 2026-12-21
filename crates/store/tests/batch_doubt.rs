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
        let (after_death, stats_a) = match start(&disk) {
            Ok((_, found, stats)) => (found, stats),
            Err(e) => {
                wrong.push(format!(
                    "seed {seed}: the start after the death of the process failed: {e}"
                ));
                continue;
            }
        };
        if lost {
            assert!(
                stats_a.in_doubt >= 1,
                "seed {seed}: forgotten batch {BELOW} was not copied via the doubt mark"
            );
        }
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

#[derive(Clone)]
struct Lies {
    disk: SimDisk,
    lost: (u64, u64),
    astray: (u64, u64),
    k: u64,
    syncs: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Lies {
    fn sync(&self, file: &mut dyn zr_io::File) -> std::io::Result<()> {
        if self
            .syncs
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            != self.k
        {
            return file.sync();
        }
        let kept = self.disk.faults();
        self.disk.set_faults(Faults {
            lost_write: self.lost,
            misdirected_write: self.astray,
            crash_scramble: (1, 2),
            ..kept.clone()
        });
        let out = file.sync();
        self.disk.set_faults(kept);
        out
    }
}

struct LiesOnce {
    dir: std::sync::Arc<dyn zr_io::Dir>,
    lies: Lies,
}

struct LyingFile {
    file: Box<dyn zr_io::File>,
    lies: Lies,
}

impl LiesOnce {
    fn wrap(&self, file: Box<dyn zr_io::File>) -> Box<dyn zr_io::File> {
        Box::new(LyingFile {
            file,
            lies: self.lies.clone(),
        })
    }
}

impl zr_io::Dir for LiesOnce {
    fn list(&self) -> std::io::Result<Vec<String>> {
        self.dir.list()
    }
    fn write_unit(&self) -> usize {
        self.dir.write_unit()
    }
    fn exists(&self, name: &str) -> std::io::Result<bool> {
        self.dir.exists(name)
    }
    fn open(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
        Ok(self.wrap(self.dir.open(name)?))
    }
    fn create(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
        Ok(self.wrap(self.dir.create(name)?))
    }
    fn remove(&self, name: &str) -> std::io::Result<()> {
        self.dir.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.dir.rename(from, to)
    }
    fn sync(&self) -> std::io::Result<()> {
        self.dir.sync()
    }
    fn subdir(&self, name: &str) -> std::io::Result<std::sync::Arc<dyn zr_io::Dir>> {
        self.dir.subdir(name)
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
        self.dir.begin_prepare(name, len)
    }
    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.dir.lock(name)
    }
    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.dir.lock_anywhere(name)
    }
}

impl zr_io::File for LyingFile {
    fn len(&self) -> std::io::Result<u64> {
        self.file.len()
    }
    fn write_unit(&self) -> usize {
        self.file.write_unit()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.file.write_at(offset, data)
    }
    fn sync(&mut self) -> std::io::Result<()> {
        self.lies.sync(&mut *self.file)
    }
    fn set_len(&mut self, len: u64) -> std::io::Result<()> {
        self.file.set_len(len)
    }
    fn begin_write_sync(&mut self, offset: u64, buf: zr_io::IoBuf) -> std::io::Result<()> {
        self.file.begin_write_sync(offset, buf)
    }
    fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, std::io::Result<()>)> {
        self.file.poll_write_sync()
    }
}

#[test]
fn a_lying_sync_while_copying_a_headerless_last_batch_never_revives_a_stale_spare() {
    let all = frames(2, 900);
    let parent = check_batch(&all[0]).unwrap().hash();
    let mut alt_records = Records::new();
    alt_records.push(&[0xabu8; 900]);
    let mut alt_out = Vec::new();
    encode_batch(&mut alt_out, Lsn(2), 2, parent, &alt_records);
    assert_eq!(
        alt_out.len(),
        all[1].len(),
        "stale spare has same frame length"
    );

    let lies = [("lost", ((1, 1), (0, 1))), ("astray", ((0, 1), (1, 1)))];
    let build = |seed: u64| {
        let disk = SimDisk::new(seed, SimClock::new(0));
        BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        let (mut store, _, _) = start(&disk).unwrap();
        for (idx, f) in all.iter().enumerate() {
            assert_eq!(
                store.run(DiskOp::Append {
                    first: (idx + 1) as u64,
                    frame: f.clone(),
                }),
                DiskDone::Done
            );
        }
        drop(store);
        // Destroy both header copies of batch 2 (the last batch) so no header
        // is known.
        assert!(disk.corrupt(LOG, &batch_file(2), 10, 0x01));
        assert!(disk.corrupt(LOG, &batch_file(2), BATCH_AT + 10, 0x01));
        // Plant a whole, synced copy of another version of batch 2 in
        // spare.part with the exact same length.
        let log = disk.dir(LOG);
        let mut spare = log.create("spare.part").unwrap();
        let mut sector0 = [0u8; 512];
        sector0[..48].copy_from_slice(&alt_out[..48]);
        spare.set_len(512 + alt_out.len() as u64).unwrap();
        spare.write_at(0, &sector0).unwrap();
        spare.write_at(BATCH_AT, &alt_out).unwrap();
        spare.sync().unwrap();
        drop(spare);
        log.sync().unwrap();
        disk
    };

    for (how, (lost, astray)) in lies {
        for seed in 0..16u64 {
            let probe = build(7000 + seed);
            let syncs = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let wrapped = std::sync::Arc::new(LiesOnce {
                dir: probe.dir(LOG),
                lies: Lies {
                    disk: probe.clone(),
                    lost,
                    astray,
                    k: u64::MAX,
                    syncs: syncs.clone(),
                },
            });
            drop(BatchStore::boot(wrapped, probe.dir(META)).unwrap());
            let total = syncs.load(std::sync::atomic::Ordering::Relaxed);
            assert!(total >= 1);
            for k in 0..total {
                let disk = build(7000 + seed);
                let count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                let wrapped = std::sync::Arc::new(LiesOnce {
                    dir: disk.dir(LOG),
                    lies: Lies {
                        disk: disk.clone(),
                        lost,
                        astray,
                        k,
                        syncs: count,
                    },
                });
                let (store, first_boot, _) = BatchStore::boot(wrapped, disk.dir(META)).unwrap();
                assert_eq!(first_boot.batches[1].header, None);
                assert!(!first_boot.batches[1].intact);
                drop(store);
                lose_crash(&disk);
                let (_, second_boot, _) = start(&disk).unwrap();
                assert_eq!(second_boot.batches.len(), 2, "{how}, seed {seed}, sync {k}");
                let b2 = &second_boot.batches[1];
                assert!(
                    !b2.intact && b2.header.is_none(),
                    "{how}, seed {seed}, sync {k}: stale spare revived as intact={} header={:?}",
                    b2.intact,
                    b2.header
                );
            }
        }
    }
}

#[test]
fn a_failed_snap_install_directory_sync_marks_the_snapshot_in_doubt() {
    use zero_rs_store::FileSnapshotStore;
    use zr_core::SnapshotStore;

    const SNAP: &str = "snap";
    const SNAP_LSN: u64 = 40;
    let payload: Vec<u8> = (0..2000u32).map(|k| k.wrapping_mul(13) as u8).collect();
    let source = SimDisk::new(5000, SimClock::new(0));
    let mut src_snaps = FileSnapshotStore::open(source.dir(SNAP), 2).unwrap();
    src_snaps.save(Lsn(SNAP_LSN), &payload).unwrap();
    drop(src_snaps);
    let snap_name = FileSnapshotStore::file_name(Lsn(SNAP_LSN));
    let raw = source.read_file(SNAP, &snap_name).unwrap();
    let raw_len = raw.len() as u64;

    let mut forgotten = 0u64;
    for seed in 0..seeds() {
        let disk = SimDisk::new(5100 + seed, SimClock::new(0));
        BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        let (mut store, _, _) = start(&disk).unwrap();
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        for (k, chunk) in raw.chunks(500).enumerate() {
            let done = store.run(DiskOp::SnapWrite {
                offset: k as u64 * 500,
                bytes: Bytes::copy_from_slice(chunk),
            });
            assert_eq!(done, DiskDone::Done, "seed {seed}: snap write {k}");
        }
        disk.fail_next_dir_syncs_in(SNAP, 8);
        let done = store.run(DiskOp::SnapInstall {
            lsn: SNAP_LSN,
            len: raw_len,
        });
        disk.fail_next_dir_syncs_in(SNAP, 0);
        drop(store);
        assert_eq!(done, DiskDone::Failed, "seed {seed}: install must fail");
        let lost = !disk.durable_names(SNAP).contains(&snap_name);
        forgotten += u64::from(lost);

        disk.crash_process();
        let mut snaps = FileSnapshotStore::open(disk.dir(SNAP), 2).unwrap();
        assert_eq!(
            snaps.in_doubt(),
            vec![Lsn(SNAP_LSN)],
            "seed {seed}: installed snapshot must be marked in doubt"
        );
        assert!(
            snaps.held().is_empty(),
            "seed {seed}: in-doubt snapshot must not be held before rewrite"
        );
        assert_eq!(
            snaps.latest().unwrap(),
            Some((Lsn(SNAP_LSN), payload.clone())),
            "seed {seed}: latest must rewrite and return the in-doubt snapshot"
        );
        drop(snaps);

        lose_crash(&disk);
        let mut after_crash = FileSnapshotStore::open(disk.dir(SNAP), 2).unwrap();
        assert_eq!(
            after_crash.held(),
            vec![Lsn(SNAP_LSN)],
            "seed {seed}: snapshot must survive crash after latest rewrite"
        );
        assert!(
            after_crash.in_doubt().is_empty(),
            "seed {seed}: mark must be cleared after latest rewrite"
        );
        assert_eq!(
            after_crash.latest().unwrap(),
            Some((Lsn(SNAP_LSN), payload.clone())),
            "seed {seed}: snapshot bytes must match after crash"
        );
    }
    assert!(
        forgotten > 0,
        "no seed forgot the installed snapshot rename before rewrite"
    );
}

#[test]
fn a_boot_sync_failure_after_copy_into_spare_keeps_the_last_batch_durable() {
    const COUNT: u64 = 5;
    let all = frames(COUNT, 100);
    let expected: Vec<(u64, bool)> = (1..=COUNT).map(|f| (f, true)).collect();
    let mut discarded = 0u64;
    for seed in 0..seeds() {
        let disk = SimDisk::new(5600 + seed, SimClock::new(0));
        BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        let (mut store, _, _) = start(&disk).unwrap();
        for (idx, f) in all.iter().enumerate() {
            assert_eq!(
                store.run(DiskOp::Append {
                    first: (idx + 1) as u64,
                    frame: f.clone(),
                }),
                DiskDone::Done,
                "seed {seed}: batch {}",
                idx + 1
            );
        }
        drop(store);

        // Fail Boot #1's directory sync after `copy_into_spare` renames the tail.
        disk.fail_next_dir_syncs_in(LOG, 1);
        let boot1 = start(&disk);
        disk.fail_next_dir_syncs_in(LOG, 0);
        assert!(boot1.is_err(), "seed {seed}: boot #1 must fail on dir sync");
        discarded += u64::from(disk.stats_in(LOG).lost_dirs > 0);

        disk.crash_process();
        let (store2, after_death, stats2) = start(&disk).expect("boot #2 succeeds");
        drop(store2);
        assert_eq!(firsts(&after_death), expected, "seed {seed}: boot #2");
        assert!(
            stats2.in_doubt >= 1,
            "seed {seed}: boot #2 must recopy the tail batch marked by boot #1"
        );

        lose_crash(&disk);
        let (_, after_crash, _) = start(&disk).expect("boot after crash succeeds");
        assert_eq!(
            after_crash.batches, after_death.batches,
            "seed {seed}: tail batch must survive crash after boot #2"
        );
    }
    assert!(
        discarded > 0,
        "no seed discarded directory ops during boot #1's failed dir sync"
    );
}
