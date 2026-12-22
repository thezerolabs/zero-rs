//! Contract and fault tests for the temporary-part batch file layout, doubt
//! mark format, single directory-sync retry, agreement rules, mid-log gap
//! appends, and lying-sync sweeps.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use zero_rs_store::batches::{BATCH_AT, BatchStore, BootStats, batch_file};
use zero_rs_store::segments::{SegmentStore, Shape};
use zr_base::crc::crc32c_append;
use zr_base::crc32c;
use zr_cluster::{Boot, DiskDone, DiskOp};
use zr_core::{Lsn, Records};
use zr_io::{Dir, DirLock, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_wal::batch::{BATCH_HEADER, check_batch};
use zr_wal::{LogSecret, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, SuperblockState, encode_batch};

const LOG: &str = "log";
const META: &str = "meta";
const PARK: &str = "log/park";
const MARK: &str = "doubt.mark";
const SECTOR: usize = 512;
const COPY_B: u64 = 4096;
const MARK_LEN: usize = 4096 + SECTOR;
const SPARE_MARK: [u8; SECTOR] = [0xff; SECTOR];
const SECRET: LogSecret = LogSecret::new(0x5ec2_e75e_c2e7_0011);

fn part_file(first: u64) -> String {
    format!("{first:020}.part")
}

fn legacy_file(first: u64) -> String {
    format!("{first:020}.batch")
}

fn formatted(seed: u64) -> SimDisk {
    let disk = SimDisk::new(seed, SimClock::new(0));
    BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
    disk
}

fn start(disk: &SimDisk) -> io::Result<(BatchStore, Boot, BootStats)> {
    BatchStore::boot(disk.dir(LOG), disk.dir(META))
}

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

fn frame_with_view(first: u64, view: u64, parent: u64, payload: &[u8]) -> Bytes {
    let mut records = Records::new();
    records.push(payload);
    let mut out = Vec::new();
    encode_batch(&mut out, Lsn(first), view, parent, &records);
    Bytes::from(out)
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

fn encode_mark(firsts: &[u64]) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    sector[0..8].copy_from_slice(b"zr-doubt");
    sector[8..10].copy_from_slice(&1u16.to_le_bytes());
    sector[10..12].copy_from_slice(&(firsts.len() as u16).to_le_bytes());
    for (i, &first) in firsts.iter().enumerate() {
        let at = 16 + i * 8;
        sector[at..at + 8].copy_from_slice(&first.to_le_bytes());
    }
    let crc = crc32c_append(crc32c(&sector[..12]), &sector[16..SECTOR]);
    sector[12..16].copy_from_slice(&crc.to_le_bytes());
    sector
}

fn write_mark_copies(dir: &dyn Dir, a: &[u8; SECTOR], b: &[u8; SECTOR]) {
    let mut file = if dir.exists(MARK).unwrap() {
        dir.open(MARK).unwrap()
    } else {
        dir.create(MARK).unwrap()
    };
    file.write_at(0, a).unwrap();
    file.write_at(COPY_B, b).unwrap();
}

#[derive(Clone)]
struct Lies {
    disk: SimDisk,
    lost: (u64, u64),
    astray: (u64, u64),
    k: u64,
    syncs: Arc<AtomicU64>,
}

impl Lies {
    fn sync(&self, file: &mut dyn File) -> io::Result<()> {
        if self.syncs.fetch_add(1, Ordering::Relaxed) != self.k {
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
    dir: Arc<dyn Dir>,
    lies: Lies,
}

struct LyingFile {
    file: Box<dyn File>,
    lies: Lies,
}

impl Dir for LiesOnce {
    fn list(&self) -> io::Result<Vec<String>> {
        self.dir.list()
    }
    fn write_unit(&self) -> usize {
        self.dir.write_unit()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.dir.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(LyingFile {
            file: self.dir.open(name)?,
            lies: self.lies.clone(),
        }))
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(Box::new(LyingFile {
            file: self.dir.create(name)?,
            lies: self.lies.clone(),
        }))
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.dir.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.dir.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        self.dir.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.dir.subdir(name)
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.dir.begin_prepare(name, len)
    }
    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.dir.lock(name)
    }
    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.dir.lock_anywhere(name)
    }
}

impl File for LyingFile {
    fn len(&self) -> io::Result<u64> {
        self.file.len()
    }
    fn write_unit(&self) -> usize {
        self.file.write_unit()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.file.write_at(offset, data)
    }
    fn sync(&mut self) -> io::Result<()> {
        self.lies.sync(&mut *self.file)
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }
    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.file.begin_write_sync(offset, buf)
    }
    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.file.poll_write_sync()
    }
}

#[test]
fn a_legacy_batch_file_in_log_or_park_is_refused_without_writing_anything() {
    // BatchStore log directory with damaged superblock: refusal happens before
    // superblock open/remake and leaves every file byte for byte unchanged.
    let disk = formatted(101);
    for name in [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME] {
        let mut sb = disk.dir(META).open(name).unwrap();
        sb.write_at(100, &[0xa5; 8]).unwrap();
        sb.sync().unwrap();
    }
    let old_name = legacy_file(1);
    let payload = b"legacy-bytes".to_vec();
    {
        let log = disk.dir(LOG);
        let mut f = log.create(&old_name).unwrap();
        f.write_at(0, &payload).unwrap();
        f.sync().unwrap();
        log.sync().unwrap();
    }
    let meta_before: Vec<_> = [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME]
        .map(|n| disk.read_file(META, n))
        .to_vec();
    let stats_before = disk.stats();
    let err = match start(&disk) {
        Ok(_) => panic!("boot must refuse legacy .batch file"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    let msg = err.to_string();
    assert!(msg.contains(&old_name), "{msg}");
    assert!(
        msg.contains("one replica at a time") && msg.contains("never for more than f at once"),
        "{msg}"
    );
    assert_eq!(disk.read_file(LOG, &old_name), Some(payload.clone()));
    assert_eq!(disk.dir(LOG).list().unwrap(), vec![old_name.clone()]);
    assert_eq!(
        [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME]
            .map(|n| disk.read_file(META, n))
            .to_vec(),
        meta_before
    );
    assert_eq!(disk.stats().writes, stats_before.writes);
    assert_eq!(disk.stats().syncs, stats_before.syncs);

    // SegmentStore park directory holding a legacy .batch file is also refused
    // before writing anything.
    let disk = SimDisk::new(102, SimClock::new(0));
    SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
    {
        let park = disk.dir(LOG).subdir("park").unwrap();
        let mut f = park.create(&old_name).unwrap();
        f.write_at(0, &payload).unwrap();
        f.sync().unwrap();
        park.sync().unwrap();
        disk.dir(LOG).sync().unwrap();
    }
    let stats_before = disk.stats();
    let shape = Shape::new(4096, 16, SECRET, 9).unwrap();
    let err = match SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape) {
        Ok(_) => panic!("segment boot must refuse legacy .batch file in park"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);
    assert!(err.to_string().contains(&old_name));
    assert_eq!(disk.read_file(PARK, &old_name), Some(payload));
    assert_eq!(disk.stats().writes, stats_before.writes);
    assert_eq!(disk.stats().syncs, stats_before.syncs);
}

#[test]
fn orphan_parts_are_dropped_everywhere_repair_parts_keep_old_frame_and_remade_part_is_untouched() {
    let all = frames(5, 200);
    let disk = formatted(103);
    let (mut store, _, _) = start(&disk).unwrap();
    for first in [1u64, 3, 4] {
        assert_eq!(
            store.run(DiskOp::Append {
                first,
                frame: all[(first - 1) as usize].clone(),
            }),
            DiskDone::Done
        );
    }
    drop(store);
    let old_3 = disk.read_file(LOG, &batch_file(3)).unwrap();
    let log = disk.dir(LOG);
    // Orphan .part in the middle (gap at 2) and at the end (5).
    for orphan in [2u64, 5] {
        let mut p = log.create(&part_file(orphan)).unwrap();
        p.write_at(BATCH_AT, &all[(orphan - 1) as usize][..40])
            .unwrap();
        p.sync().unwrap();
    }
    // Repair .part beside existing .frame at 3.
    {
        let mut p = log.create(&part_file(3)).unwrap();
        p.write_at(0, b"partial-repair").unwrap();
        p.sync().unwrap();
    }
    // remade.part is neither removed nor refused.
    {
        let mut r = log.create("remade.part").unwrap();
        r.write_at(0, b"keep").unwrap();
        r.sync().unwrap();
    }
    log.sync().unwrap();

    let (_, found, stats) = start(&disk).unwrap();
    let got: Vec<(u64, bool)> = found.batches.iter().map(|b| (b.first, b.intact)).collect();
    assert_eq!(got, vec![(1, true), (3, true), (4, true)]);
    assert_eq!(stats.dropped, 2);
    assert_eq!(stats.faulty, 0);
    assert_eq!(stats.recorded, 0);
    assert_eq!(disk.read_file(LOG, &batch_file(3)), Some(old_3));
    assert!(disk.dir(LOG).exists("remade.part").unwrap());
    for at in [2u64, 3, 5] {
        assert!(!disk.dir(LOG).exists(&part_file(at)).unwrap());
    }
}

#[test]
fn a_torn_gap_append_below_later_batches_is_dropped_while_durable_neighbors_stay_whole() {
    let all = frames(6, 1200);
    let ways = [
        Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            crash_scramble: (1, 2),
            ..Faults::default()
        },
        Faults {
            crash_keep: (1, 1),
            crash_scramble: (1, 2),
            ..Faults::default()
        },
        Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            crash_scramble: (1, 2),
            ..Faults::default()
        },
        Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            crash_tear_block: (1, 1),
            crash_scramble: (1, 2),
            ..Faults::default()
        },
    ];
    let mut dropped_mid = 0u64;
    let mut kept_mid = 0u64;
    for (w, faults) in ways.iter().enumerate() {
        for seed in 0..24u64 {
            for steps in 0..=2u64 {
                let disk = formatted(2000 + w as u64 * 100 + seed * 3 + steps);
                let (mut store, _, _) = start(&disk).unwrap();
                for (i, f) in all.iter().enumerate() {
                    assert_eq!(
                        store.run(DiskOp::Append {
                            first: (i + 1) as u64,
                            frame: f.clone(),
                        }),
                        DiskDone::Done
                    );
                }
                // Create a mid-log gap at position 3 below batches 4..=6.
                assert_eq!(
                    store.run(DiskOp::Remove { first: 3, last: 3 }),
                    DiskDone::Done
                );
                let mut pending = store.begin(DiskOp::Append {
                    first: 3,
                    frame: all[2].clone(),
                });
                let mut done = false;
                for _ in 0..steps {
                    if let Some(d) = store.step(&mut pending) {
                        assert_eq!(d, DiskDone::Done);
                        done = true;
                    }
                }
                drop(pending);
                drop(store);
                disk.set_faults(faults.clone());
                disk.crash();
                disk.set_faults(Faults::default());

                let (_, found, stats) = start(&disk).unwrap();
                assert_eq!(stats.faulty, 0, "way {w} seed {seed} steps {steps}");
                let got: Vec<u64> = found.batches.iter().map(|b| b.first).collect();
                assert!(found.batches.iter().all(|b| b.intact));
                if done {
                    assert_eq!(got, vec![1, 2, 3, 4, 5, 6]);
                } else if got == vec![1, 2, 3, 4, 5, 6] {
                    kept_mid += 1;
                } else {
                    assert_eq!(got, vec![1, 2, 4, 5, 6]);
                    dropped_mid += stats.dropped;
                }
            }
        }
    }
    assert!(
        dropped_mid > 0,
        "no torn mid-log gap append part was dropped"
    );
    assert!(kept_mid > 0, "no synced mid-log gap append survived rename");
}

#[test]
fn a_frame_with_zero_record_is_never_dropped_anywhere_and_stays_unmodified() {
    let all = frames(4, 120);
    let disk = formatted(104);
    let log = disk.dir(LOG);
    // Batch 1 intact with zero record, batch 2 damaged with zero record (middle),
    // batch 4 damaged with zero record (last).
    let raw_1 = [&[0u8; SECTOR][..], &all[0][..]].concat();
    let raw_2 = [&[0u8; SECTOR][..], &all[1][..all[1].len() - 5]].concat();
    let raw_4 = [&[0u8; SECTOR][..], &all[3][..all[3].len() - 5]].concat();
    for (first, raw) in [(1u64, &raw_1), (2, &raw_2), (4, &raw_4)] {
        let mut f = log.create(&batch_file(first)).unwrap();
        f.write_at(0, raw).unwrap();
        f.sync().unwrap();
    }
    log.sync().unwrap();

    let (_, found, stats) = start(&disk).unwrap();
    let summary: Vec<(u64, bool, bool)> = found
        .batches
        .iter()
        .map(|b| (b.first, b.intact, b.header.is_some()))
        .collect();
    assert_eq!(
        summary,
        vec![(1, true, true), (2, false, true), (4, false, true)]
    );
    assert_eq!(stats.dropped, 0);
    assert_eq!(stats.recorded, 0);
    assert_eq!(stats.faulty, 2);
    assert_eq!(disk.read_file(LOG, &batch_file(1)), Some(raw_1));
    assert_eq!(disk.read_file(LOG, &batch_file(2)), Some(raw_2));
}

#[test]
fn agreement_rule_and_spare_mark_precedence() {
    let all = frames(3, 150);
    let parent1 = check_batch(&all[0]).unwrap().hash();
    let alt_2 = frame_with_view(2, 5, parent1, &[0x99u8; 150]);
    let alt_2_header = check_batch(&alt_2).unwrap();

    let disk = formatted(105);
    let log = disk.dir(LOG);
    // Batch 1: SPARE_MARK at sector 0 over a completely valid frame -> faulty,
    // header unknown.
    {
        let mut f = log.create(&batch_file(1)).unwrap();
        f.write_at(0, &SPARE_MARK).unwrap();
        f.write_at(BATCH_AT, &all[0]).unwrap();
        f.sync().unwrap();
    }
    // Batch 2: sector 0 holds alt_2's valid header while byte 512 holds all[1]'s
    // valid frame -> faulty, header is the record's (alt_2).
    {
        let mut rec = [0u8; SECTOR];
        rec[..BATCH_HEADER].copy_from_slice(&alt_2[..BATCH_HEADER]);
        let mut f = log.create(&batch_file(2)).unwrap();
        f.write_at(0, &rec).unwrap();
        f.write_at(BATCH_AT, &all[1]).unwrap();
        f.sync().unwrap();
    }
    log.sync().unwrap();

    let (_, found, stats) = start(&disk).unwrap();
    assert_eq!(stats.faulty, 2);
    assert_eq!(
        (
            found.batches[0].first,
            found.batches[0].intact,
            found.batches[0].header
        ),
        (1, false, None)
    );
    assert_eq!(
        (
            found.batches[1].first,
            found.batches[1].intact,
            found.batches[1].header
        ),
        (2, false, Some(alt_2_header))
    );
}

#[test]
fn failed_directory_sync_retries_once_for_writes_and_never_for_truncate_remove_or_release() {
    let all = frames(5, 100);
    let parent1 = check_batch(&all[0]).unwrap().hash();
    let alt_2 = frame_with_view(2, 3, parent1, &[0x77u8; 100]);

    // 1 failed dir sync succeeds via retry for Append, Replace, Overwrite;
    // 2 failed dir syncs fail and stop the store leaving entry in doubt.mark.
    for kind in 0..3u8 {
        let disk = formatted(300 + u64::from(kind));
        let (mut store, _, _) = start(&disk).unwrap();
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: all[0].clone(),
            }),
            DiskDone::Done
        );
        if kind > 0 {
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 2,
                    frame: all[1].clone(),
                }),
                DiskDone::Done
            );
            drop(store);
            assert!(disk.corrupt(LOG, &batch_file(2), 10, 0x01));
            assert!(disk.corrupt(LOG, &batch_file(2), BATCH_AT + 10, 0x01));
            store = start(&disk).unwrap().0;
        }
        let op = match kind {
            0 => DiskOp::Append {
                first: 2,
                frame: all[1].clone(),
            },
            1 => DiskOp::Replace {
                first: 2,
                frame: all[1].clone(),
            },
            _ => DiskOp::Overwrite {
                first: 2,
                frame: alt_2.clone(),
            },
        };
        disk.fail_next_dir_syncs_in(LOG, 1);
        assert_eq!(store.run(op.clone()), DiskDone::Done, "kind {kind}");
        assert_eq!(store.stats().retried, 1, "kind {kind}");
        assert!(!store.stopped());
        // Mark is cleared in cache.
        let mark_bytes = disk.read_file(LOG, MARK).unwrap();
        assert_eq!(mark_bytes.len(), MARK_LEN);
        assert_eq!(&mark_bytes[10..12], &0u16.to_le_bytes());
        assert_eq!(
            &mark_bytes[COPY_B as usize + 10..COPY_B as usize + 12],
            &0u16.to_le_bytes()
        );
        drop(store);
        lose_crash(&disk);
        let (_, found, _) = start(&disk).unwrap();
        assert_eq!(found.batches.len(), 2);
        assert!(found.batches[1].intact);

        // Two consecutive directory sync failures stop the store with retried == 1.
        let disk = formatted(310 + u64::from(kind));
        let (mut store, _, _) = start(&disk).unwrap();
        assert_eq!(
            store.run(DiskOp::Append {
                first: 1,
                frame: all[0].clone(),
            }),
            DiskDone::Done
        );
        if kind > 0 {
            assert_eq!(
                store.run(DiskOp::Append {
                    first: 2,
                    frame: all[1].clone(),
                }),
                DiskDone::Done
            );
        }
        disk.fail_next_dir_syncs_in(LOG, 2);
        assert_eq!(store.run(op), DiskDone::Failed, "kind {kind} double fail");
        assert_eq!(store.stats().retried, 1, "kind {kind} double fail");
        assert!(store.stopped());
        let mark_bytes = disk.read_file(LOG, MARK).unwrap();
        assert_eq!(&mark_bytes[10..12], &1u16.to_le_bytes());
    }

    // Truncate, Remove, Release stop on the first failed directory sync.
    for op in [
        DiskOp::Truncate { after: 3 },
        DiskOp::Remove { first: 2, last: 2 },
        DiskOp::Release { upto: 2 },
    ] {
        let disk = formatted(320);
        let (mut store, _, _) = start(&disk).unwrap();
        for (i, f) in all.iter().enumerate() {
            assert_eq!(
                store.run(DiskOp::Append {
                    first: (i + 1) as u64,
                    frame: f.clone(),
                }),
                DiskDone::Done
            );
        }
        disk.fail_next_dir_syncs_in(LOG, 1);
        assert_eq!(store.run(op), DiskDone::Failed);
        assert_eq!(store.stats().retried, 0);
        assert!(store.stopped());
    }
}

#[test]
fn full_disk_keeps_marked_batch_faulty_until_room_returns_and_highest_batch_rules_hold() {
    let all = frames(6, 200);
    let disk = formatted(401);
    let (mut store, _, _) = start(&disk).unwrap();
    for (i, f) in all[..4].iter().enumerate() {
        assert_eq!(
            store.run(DiskOp::Append {
                first: (i + 1) as u64,
                frame: f.clone(),
            }),
            DiskDone::Done
        );
    }
    // Tail appends never create doubt.mark.
    assert!(!disk.dir(LOG).exists(MARK).unwrap());

    // Remove of the highest batch (4) does not lower highest: re-appending 4
    // creates and writes doubt.mark.
    assert_eq!(
        store.run(DiskOp::Remove { first: 4, last: 4 }),
        DiskDone::Done
    );
    assert_eq!(
        store.run(DiskOp::Append {
            first: 4,
            frame: all[3].clone(),
        }),
        DiskDone::Done
    );
    assert!(disk.dir(LOG).exists(MARK).unwrap());

    // Truncate lowers highest after its dir sync succeeds: remove doubt.mark
    // and check tail append at 3 writes no mark.
    assert_eq!(store.run(DiskOp::Truncate { after: 2 }), DiskDone::Done);
    disk.dir(LOG).remove(MARK).unwrap();
    assert_eq!(
        store.run(DiskOp::Append {
            first: 3,
            frame: all[2].clone(),
        }),
        DiskDone::Done
    );
    assert!(!disk.dir(LOG).exists(MARK).unwrap());
    assert_eq!(
        store.run(DiskOp::Append {
            first: 4,
            frame: all[3].clone(),
        }),
        DiskDone::Done
    );

    // Replace batch 2 with dir syncs failing -> full-disk cache start reports
    // 2 faulty and keeps it marked; once room returns it is copied and cleared.
    drop(store);
    assert!(disk.corrupt(LOG, &batch_file(2), BATCH_AT + 60, 0x01));
    let (mut store, _, _) = start(&disk).unwrap();
    disk.fail_next_dir_syncs_in(LOG, 8);
    assert_eq!(
        store.run(DiskOp::Replace {
            first: 2,
            frame: all[1].clone(),
        }),
        DiskDone::Failed
    );
    disk.fail_next_dir_syncs_in(LOG, 0);
    drop(store);

    disk.crash_process();
    disk.set_room(Some(0));
    let (store, found, stats) = start(&disk).unwrap();
    assert!(!found.batches[1].intact);
    assert_eq!(stats.faulty, 1);
    assert!(stats.uncopied >= 1);
    assert_eq!(stats.in_doubt, 0);
    drop(store);

    disk.set_room(None);
    disk.crash_process();
    let (_, after_room, stats) = start(&disk).unwrap();
    assert!(after_room.batches[1].intact);
    assert_eq!(stats.in_doubt, 1);
    assert_eq!(stats.faulty, 0);
    lose_crash(&disk);
    let (_, after_crash, _) = start(&disk).unwrap();
    assert_eq!(after_crash.batches, after_room.batches);
}

#[test]
fn two_copy_doubt_mark_validation_healing_full_set_and_union_over_62() {
    let all = frames(125, 64);
    let disk = formatted(501);
    let (mut store, _, _) = start(&disk).unwrap();
    for (i, f) in all[..124].iter().enumerate() {
        assert_eq!(
            store.run(DiskOp::Append {
                first: (i + 1) as u64,
                frame: f.clone(),
            }),
            DiskDone::Done
        );
    }
    drop(store);

    // Union of 62 entries in copy A + 62 disjoint entries in copy B = 124.
    let left: Vec<u64> = (1..=62).collect();
    let right: Vec<u64> = (63..=124).collect();
    let sec_a = encode_mark(&left);
    let sec_b = encode_mark(&right);
    write_mark_copies(&*disk.dir(LOG), &sec_a, &sec_b);
    let before = disk.read_file(LOG, MARK).unwrap();

    // On a full disk (> 62 remain uncopied): boot fails with StorageFull and
    // leaves doubt.mark unchanged.
    disk.set_room(Some(0));
    let err = match start(&disk) {
        Ok(_) => panic!("start must fail with StorageFull when > 62 remain"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), io::ErrorKind::StorageFull);
    assert_eq!(disk.read_file(LOG, MARK), Some(before));

    // With room: boot copies all 124 entries and clears both copies.
    disk.set_room(None);
    let (_, found, stats) = start(&disk).unwrap();
    assert_eq!(found.batches.len(), 124);
    assert_eq!(stats.in_doubt, 124);
    assert_eq!(stats.marks_unread, 0);

    // Full 62-entry set: W1 refuses Replace before rename; W2 on tail append
    // empties and syncs batch 125 before stopping.
    let disk = formatted(502);
    let (mut store, _, _) = start(&disk).unwrap();
    for (i, f) in all[..65].iter().enumerate() {
        assert_eq!(
            store.run(DiskOp::Append {
                first: (i + 1) as u64,
                frame: f.clone(),
            }),
            DiskDone::Done
        );
    }
    drop(store);
    write_mark_copies(&*disk.dir(LOG), &sec_a, &sec_a);
    disk.set_room(Some(0));
    let (mut store, _, _) = start(&disk).unwrap();
    disk.set_room(None);
    let old_64 = disk.read_file(LOG, &batch_file(64)).unwrap();
    assert_eq!(
        store.run(DiskOp::Replace {
            first: 64,
            frame: all[63].clone(),
        }),
        DiskDone::Failed
    );
    assert_eq!(disk.read_file(LOG, &batch_file(64)), Some(old_64));
    drop(store);

    // Full 62-entry set at W2 on tail append 66: remove the leftover 64.part
    // first so zero room truly leaves all 62 entries uncopied at start; W2
    // then fails with a full set and empties and syncs 66.frame.
    disk.dir(LOG).remove(&part_file(64)).unwrap();
    disk.set_room(Some(0));
    let (mut store, _, stats) = start(&disk).unwrap();
    assert_eq!(stats.in_doubt, 0);
    assert!(stats.uncopied >= 62);
    disk.set_room(None);
    disk.fail_next_dir_syncs_in(LOG, 8);
    assert_eq!(
        store.run(DiskOp::Append {
            first: 66,
            frame: all[65].clone(),
        }),
        DiskDone::Failed
    );
    disk.fail_next_dir_syncs_in(LOG, 0);
    drop(store);
    assert_eq!(disk.read_file(LOG, &batch_file(66)), Some(Vec::new()));

    // Bad copy A (wrong magic, wrong version, bad CRC, non-zero tail, duplicate,
    // unsorted, count > 62) falls back to valid copy B and heals via W4.
    let good = encode_mark(&[3]);
    let mut bad_cases = Vec::new();
    let mut m = good;
    m[0] ^= 1;
    bad_cases.push(m);
    let mut v = good;
    v[8..10].copy_from_slice(&2u16.to_le_bytes());
    let crc = crc32c_append(crc32c(&v[..12]), &v[16..SECTOR]);
    v[12..16].copy_from_slice(&crc.to_le_bytes());
    bad_cases.push(v);
    let mut c = good;
    c[12] ^= 1;
    bad_cases.push(c);
    let mut pad = good;
    pad[500] = 1;
    let crc = crc32c_append(crc32c(&pad[..12]), &pad[16..SECTOR]);
    pad[12..16].copy_from_slice(&crc.to_le_bytes());
    bad_cases.push(pad);
    let mut dup = encode_mark(&[3, 4]);
    dup[24..32].copy_from_slice(&3u64.to_le_bytes());
    let crc = crc32c_append(crc32c(&dup[..12]), &dup[16..SECTOR]);
    dup[12..16].copy_from_slice(&crc.to_le_bytes());
    bad_cases.push(dup);
    let mut rev = encode_mark(&[3, 4]);
    rev[16..24].copy_from_slice(&4u64.to_le_bytes());
    rev[24..32].copy_from_slice(&3u64.to_le_bytes());
    let crc = crc32c_append(crc32c(&rev[..12]), &rev[16..SECTOR]);
    rev[12..16].copy_from_slice(&crc.to_le_bytes());
    bad_cases.push(rev);
    let mut over = good;
    over[10..12].copy_from_slice(&63u16.to_le_bytes());
    let crc = crc32c_append(crc32c(&over[..12]), &over[16..SECTOR]);
    over[12..16].copy_from_slice(&crc.to_le_bytes());
    bad_cases.push(over);

    for (idx, bad) in bad_cases.iter().enumerate() {
        let disk = formatted(520 + idx as u64);
        let (mut store, _, _) = start(&disk).unwrap();
        for (i, f) in all[..4].iter().enumerate() {
            assert_eq!(
                store.run(DiskOp::Append {
                    first: (i + 1) as u64,
                    frame: f.clone(),
                }),
                DiskDone::Done
            );
        }
        drop(store);
        write_mark_copies(&*disk.dir(LOG), bad, &good);
        let (_, _, stats) = start(&disk).unwrap();
        assert_eq!(stats.marks_unread, 0, "case {idx}");
        assert_eq!(stats.in_doubt, 1, "case {idx}");
        // W4 healed both copies to 4,608 bytes holding empty set.
        let healed = disk.read_file(LOG, MARK).unwrap();
        assert_eq!(healed.len(), MARK_LEN, "case {idx}");
        let empty = encode_mark(&[]);
        assert_eq!(&healed[..SECTOR], &empty, "case {idx}");
        assert_eq!(&healed[COPY_B as usize..MARK_LEN], &empty, "case {idx}");

        // Both copies bad -> counted in marks_unread, empty set, healed.
        write_mark_copies(&*disk.dir(LOG), bad, bad);
        let (_, _, stats) = start(&disk).unwrap();
        assert_eq!(stats.marks_unread, 1, "both bad case {idx}");
        assert_eq!(stats.in_doubt, 0, "both bad case {idx}");
    }
}

#[test]
fn lie_sweeps_over_append_replace_overwrite_and_marked_copy_never_drop_a_batch() {
    let all = frames(4, 900);
    let parent1 = check_batch(&all[0]).unwrap().hash();
    let alt_2 = frame_with_view(2, 4, parent1, &[0x55u8; 900]);
    let lies = [("lost", ((1, 1), (0, 1))), ("astray", ((0, 1), (1, 1)))];

    // Append, Replace, Overwrite: even a sync losing both writes keeps length
    // 512 + F (faulty, never empty/dropped).
    for (how, (lost, astray)) in lies {
        for kind in 0..3u8 {
            for seed in 0..4u64 {
                let disk = formatted(600 + u64::from(kind) * 10 + seed);
                let (mut store, _, _) = start(&disk).unwrap();
                assert_eq!(
                    store.run(DiskOp::Append {
                        first: 1,
                        frame: all[0].clone(),
                    }),
                    DiskDone::Done
                );
                if kind > 0 {
                    assert_eq!(
                        store.run(DiskOp::Append {
                            first: 2,
                            frame: all[1].clone(),
                        }),
                        DiskDone::Done
                    );
                }
                drop(store);
                let syncs = Arc::new(AtomicU64::new(0));
                let wrapped = Arc::new(LiesOnce {
                    dir: disk.dir(LOG),
                    lies: Lies {
                        disk: disk.clone(),
                        lost,
                        astray,
                        k: u64::MAX,
                        syncs: syncs.clone(),
                    },
                });
                let (mut store, _, _) = BatchStore::boot(wrapped, disk.dir(META)).unwrap();
                let base_syncs = syncs.load(Ordering::Relaxed);
                let op = match kind {
                    0 => DiskOp::Append {
                        first: 2,
                        frame: all[1].clone(),
                    },
                    1 => DiskOp::Replace {
                        first: 2,
                        frame: all[1].clone(),
                    },
                    _ => DiskOp::Overwrite {
                        first: 2,
                        frame: alt_2.clone(),
                    },
                };
                assert_eq!(store.run(op.clone()), DiskDone::Done);
                let op_syncs = syncs.load(Ordering::Relaxed) - base_syncs;
                assert_eq!(op_syncs, 1, "each write makes exactly 1 file sync");

                let disk = formatted(600 + u64::from(kind) * 10 + seed);
                let (mut store, _, _) = start(&disk).unwrap();
                assert_eq!(
                    store.run(DiskOp::Append {
                        first: 1,
                        frame: all[0].clone(),
                    }),
                    DiskDone::Done
                );
                if kind > 0 {
                    assert_eq!(
                        store.run(DiskOp::Append {
                            first: 2,
                            frame: all[1].clone(),
                        }),
                        DiskDone::Done
                    );
                }
                drop(store);
                let count = Arc::new(AtomicU64::new(0));
                let wrapped = Arc::new(LiesOnce {
                    dir: disk.dir(LOG),
                    lies: Lies {
                        disk: disk.clone(),
                        lost,
                        astray,
                        k: base_syncs,
                        syncs: count,
                    },
                });
                let (mut store, _, _) = BatchStore::boot(wrapped, disk.dir(META)).unwrap();
                assert_eq!(store.run(op), DiskDone::Done);
                drop(store);
                lose_crash(&disk);
                let (_, found, stats) = start(&disk).unwrap();
                let got: Vec<u64> = found.batches.iter().map(|b| b.first).collect();
                assert_eq!(got, vec![1, 2], "{how} kind {kind} seed {seed}");
                assert_eq!(stats.dropped, 0, "{how} kind {kind} seed {seed}");
                assert_eq!(stats.empty, 0, "{how} kind {kind} seed {seed}");
            }
        }
    }

    // Start's marked copy (non-last batch 2) and spare copy (last batch 4)
    // keep known headers known across every lying sync, including when only
    // sector 0 or only the frame header was intact.
    let h2 = check_batch(&all[1]).unwrap();
    for (how, (lost, astray)) in lies {
        for corrupt_where in [0u8, 1, 2] {
            for k in 0..5u64 {
                let disk = formatted(700 + u64::from(corrupt_where) * 10 + k);
                let (mut store, _, _) = start(&disk).unwrap();
                for (i, f) in all.iter().enumerate() {
                    assert_eq!(
                        store.run(DiskOp::Append {
                            first: (i + 1) as u64,
                            frame: f.clone(),
                        }),
                        DiskDone::Done
                    );
                }
                drop(store);
                match corrupt_where {
                    0 => {}                                                               // intact
                    1 => assert!(disk.corrupt(LOG, &batch_file(2), 10, 0x01)), // frame header only
                    _ => assert!(disk.corrupt(LOG, &batch_file(2), BATCH_AT + 10, 0x01)), // record only
                }
                let sec = encode_mark(&[2]);
                write_mark_copies(&*disk.dir(LOG), &sec, &sec);
                let count = Arc::new(AtomicU64::new(0));
                let wrapped = Arc::new(LiesOnce {
                    dir: disk.dir(LOG),
                    lies: Lies {
                        disk: disk.clone(),
                        lost,
                        astray,
                        k,
                        syncs: count,
                    },
                });
                drop(BatchStore::boot(wrapped, disk.dir(META)).unwrap());
                lose_crash(&disk);
                let (_, found, stats) = start(&disk).unwrap();
                assert_eq!(found.batches.len(), 4, "{how} cw={corrupt_where} k={k}");
                assert_eq!(
                    found.batches[1].header,
                    Some(h2),
                    "{how} cw={corrupt_where} k={k}: known header lost"
                );
                assert_eq!(stats.dropped, 0);
            }
        }
    }
}

#[test]
fn empty_park_removes_its_doubt_mark_at_boot_and_after_last_removal() {
    let all = frames(4, 100);
    let shape = Shape::new(4096, 16, SECRET, 9).unwrap();
    let disk = SimDisk::new(801, SimClock::new(0));
    SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
    drop(SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape).unwrap());
    // Park holding only doubt.mark is cleaned up at boot.
    let sec = encode_mark(&[99]);
    write_mark_copies(&*disk.dir(PARK), &sec, &sec);
    disk.dir(PARK).sync().unwrap();
    let (mut store, found, stats) =
        SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape).unwrap();
    assert!(found.batches.is_empty());
    assert_eq!(stats.in_doubt, 0);
    assert!(!disk.dir(PARK).exists(MARK).unwrap());

    // Create a parked entry, touch doubt.mark via a park append, then release
    // the entire log -> doubt.mark is removed when the last parked entry goes.
    for (i, f) in all[..3].iter().enumerate() {
        assert_eq!(
            store.run(DiskOp::Append {
                first: (i + 1) as u64,
                frame: f.clone(),
            }),
            DiskDone::Done
        );
    }
    assert_eq!(
        store.run(DiskOp::Remove { first: 2, last: 2 }),
        DiskDone::Done
    );
    assert_eq!(
        store.run(DiskOp::Append {
            first: 4,
            frame: all[3].clone(),
        }),
        DiskDone::Done
    );
    assert!(disk.dir(PARK).exists(MARK).unwrap());
    let sb = SuperblockState {
        cluster_id: 9,
        view: 1,
        voted_view: 1,
        commit_lsn: Lsn(4),
        commit_chain_hash: check_batch(&all[3]).unwrap().hash(),
        base: Lsn(4),
        base_chain_hash: check_batch(&all[3]).unwrap().hash(),
        ..SuperblockState::default()
    };
    assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
    assert_eq!(store.run(DiskOp::Release { upto: 4 }), DiskDone::Done);
    assert!(!disk.dir(PARK).exists(MARK).unwrap());
}

struct SparseSpyState {
    target_name: String,
    target_subdir: Option<String>,
    fake_len: u64,
    replaced: std::sync::atomic::AtomicBool,
    max_read_end: AtomicU64,
}

struct SparseSpyDir {
    inner: Arc<dyn Dir>,
    subdir_name: Option<String>,
    state: Arc<SparseSpyState>,
}

impl SparseSpyDir {
    fn targets(&self, name: &str) -> bool {
        self.subdir_name == self.state.target_subdir
            && name == self.state.target_name
            && !self.state.replaced.load(Ordering::Relaxed)
    }
}

impl Dir for SparseSpyDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn list_subdirs(&self) -> io::Result<Vec<String>> {
        self.inner.list_subdirs()
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let file = self.inner.open(name)?;
        if self.targets(name) {
            Ok(Box::new(SparseSpyFile {
                inner: file,
                state: Arc::clone(&self.state),
            }))
        } else {
            Ok(file)
        }
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.create(name)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        let res = self.inner.rename(from, to);
        if res.is_ok() && self.targets(to) {
            self.state.replaced.store(true, Ordering::Relaxed);
        }
        res
    }
    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(Arc::new(SparseSpyDir {
            inner: self.inner.subdir(name)?,
            subdir_name: Some(name.to_string()),
            state: Arc::clone(&self.state),
        }))
    }
    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self.inner.open_subdir(name)?.map(|d| {
            Arc::new(SparseSpyDir {
                inner: d,
                subdir_name: Some(name.to_string()),
                state: Arc::clone(&self.state),
            }) as Arc<dyn Dir>
        }))
    }
    fn remove_empty_subdir(&self, name: &str) -> io::Result<()> {
        self.inner.remove_empty_subdir(name)
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }
    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }
    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

struct SparseSpyFile {
    inner: Box<dyn File>,
    state: Arc<SparseSpyState>,
}

impl File for SparseSpyFile {
    fn len(&self) -> io::Result<u64> {
        Ok(self.state.fake_len)
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let end = offset.saturating_add(buf.len() as u64);
        self.state.max_read_end.fetch_max(end, Ordering::Relaxed);
        assert!(
            end <= SECTOR as u64,
            "attempted to read past persist record sector: offset={offset} len={}",
            buf.len()
        );
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, buf)
    }
    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }
    fn begin_write_sync_from(
        &mut self,
        offset: u64,
        buf: IoBuf,
        from: usize,
        pad: usize,
    ) -> io::Result<()> {
        self.inner.begin_write_sync_from(offset, buf, from, pad)
    }
    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }
}

#[test]
fn oversized_one_tib_batch_frame_never_reads_past_sector_and_clamps_spare() {
    use zero_rs_store::batches::BatchReader;
    use zr_core::{LogError, LogReader};

    let max_batch_bytes = 64 * 1024;
    let max_file_bytes = BATCH_AT + max_batch_bytes as u64;
    let disk = formatted(47901);
    let sample = frames(1, 32).pop().unwrap();
    let mut sector = [0u8; SECTOR];
    sector[..BATCH_HEADER].copy_from_slice(&sample[..BATCH_HEADER]);

    let target = batch_file(1);
    {
        let mut f = disk.dir(LOG).create(&target).unwrap();
        f.write_at(0, &sector).unwrap();
        f.sync().unwrap();
    }
    // Pre-existing oversized spare.part must be shrunk down to <= max_file_bytes.
    {
        let mut sp = disk.dir(LOG).create("spare.part").unwrap();
        sp.set_len(2 * 1024 * 1024).unwrap();
        sp.sync().unwrap();
    }
    disk.dir(LOG).sync().unwrap();

    let spy_state = Arc::new(SparseSpyState {
        target_name: target.clone(),
        target_subdir: None,
        fake_len: 1u64 << 40,
        replaced: std::sync::atomic::AtomicBool::new(false),
        max_read_end: AtomicU64::new(0),
    });
    let spy_log: Arc<dyn Dir> = Arc::new(SparseSpyDir {
        inner: disk.dir(LOG),
        subdir_name: None,
        state: Arc::clone(&spy_state),
    });
    let (_store, boot, _) =
        BatchStore::boot_with_max_batch_bytes(spy_log, disk.dir(META), max_batch_bytes).unwrap();
    assert_eq!(boot.batches.len(), 1);
    assert_eq!(boot.batches[0].first, 1);
    assert!(!boot.batches[0].intact);
    assert!(boot.batches[0].header.is_some());
    assert!(spy_state.max_read_end.load(Ordering::Relaxed) <= SECTOR as u64);
    let spare_len = disk.dir(LOG).open("spare.part").unwrap().len().unwrap();
    assert!(
        spare_len <= max_file_bytes,
        "spare.part not clamped: {spare_len} > {max_file_bytes}"
    );

    // Standalone reader rejects a 1 TiB file before allocating or reading past SECTOR.
    let reader_state = Arc::new(SparseSpyState {
        target_name: target,
        target_subdir: None,
        fake_len: 1u64 << 40,
        replaced: std::sync::atomic::AtomicBool::new(false),
        max_read_end: AtomicU64::new(0),
    });
    let reader_dir: Arc<dyn Dir> = Arc::new(SparseSpyDir {
        inner: disk.dir(LOG),
        subdir_name: None,
        state: Arc::clone(&reader_state),
    });
    let mut reader = BatchReader::new_with_max_batch_bytes(reader_dir, max_batch_bytes);
    let err = reader
        .read(Lsn(1), 1, &mut |_, _| Ok(()))
        .expect_err("reader must reject oversized batch file");
    assert!(matches!(err, LogError::Corrupt { .. }), "{err:?}");
    assert_eq!(reader_state.max_read_end.load(Ordering::Relaxed), 0);

    // Empty log with an oversized spare.part removes it.
    let empty_disk = formatted(47902);
    {
        let mut sp = empty_disk.dir(LOG).create("spare.part").unwrap();
        sp.set_len(2 * 1024 * 1024).unwrap();
        sp.sync().unwrap();
    }
    empty_disk.dir(LOG).sync().unwrap();
    let _ = BatchStore::boot_with_max_batch_bytes(
        empty_disk.dir(LOG),
        empty_disk.dir(META),
        max_batch_bytes,
    )
    .unwrap();
    assert!(!empty_disk.dir(LOG).exists("spare.part").unwrap());
}

#[test]
fn oversized_one_tib_parked_frame_never_reads_past_sector() {
    use zero_rs_store::segments::SegmentConfig;
    use zr_core::{LogError, LogReader};

    let max_batch_bytes = 64 * 1024;
    let disk = SimDisk::new(47903, SimClock::new(0));
    let shape = Shape::new(4096, 16, SECRET, 9).unwrap();
    SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();

    let sample = frames(1, 32).pop().unwrap();
    let mut sector = [0u8; SECTOR];
    sector[..BATCH_HEADER].copy_from_slice(&sample[..BATCH_HEADER]);
    let target = batch_file(1);
    let park_dir = disk.dir(LOG).subdir("park").unwrap();
    {
        let mut f = park_dir.create(&target).unwrap();
        f.write_at(0, &sector).unwrap();
        f.sync().unwrap();
    }
    park_dir.sync().unwrap();
    disk.dir(LOG).sync().unwrap();

    let spy_state = Arc::new(SparseSpyState {
        target_name: target,
        target_subdir: Some("park".to_string()),
        fake_len: 1u64 << 40,
        replaced: std::sync::atomic::AtomicBool::new(false),
        max_read_end: AtomicU64::new(0),
    });
    let spy_log: Arc<dyn Dir> = Arc::new(SparseSpyDir {
        inner: disk.dir(LOG),
        subdir_name: None,
        state: Arc::clone(&spy_state),
    });
    let (mut store, boot, _) = SegmentStore::boot_with_max_batch_bytes(
        spy_log,
        disk.dir(META),
        shape,
        SegmentConfig::default(),
        max_batch_bytes,
    )
    .unwrap();
    assert_eq!(boot.batches.len(), 1);
    assert_eq!(boot.batches[0].first, 1);
    assert!(!boot.batches[0].intact);
    assert!(boot.batches[0].header.is_some());
    assert!(spy_state.max_read_end.load(Ordering::Relaxed) <= SECTOR as u64);

    assert_eq!(
        store.run(DiskOp::Read { first: 1 }),
        DiskDone::Read(Some(Bytes::new()))
    );
    let mut reader = store.reader();
    let err = reader
        .read(Lsn(1), 1, &mut |_, _| Ok(()))
        .expect_err("segment reader must reject oversized parked file");
    assert!(matches!(err, LogError::Corrupt { .. }), "{err:?}");
    assert!(spy_state.max_read_end.load(Ordering::Relaxed) <= SECTOR as u64);
}
