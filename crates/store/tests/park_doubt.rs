//! Directory-sync doubt tests for the segment store's park directory.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each test runs.

use bytes::Bytes;
use zero_rs_store::batches::{BootStats, batch_file, batch_of};
use zero_rs_store::segments::{SegmentConfig, SegmentStore, Shape, segment_file, segment_of};
use zr_cluster::{Boot, DiskDone, DiskOp};
use zr_core::{Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};
use zr_wal::batch::check_batch;
use zr_wal::segments::{ItemKind, Layout, scan_segment};
use zr_wal::{LogSecret, SuperblockState, encode_batch};

const LOG: &str = "log";
const META: &str = "meta";
const PARK: &str = "log/park";
const SECRET: LogSecret = LogSecret::new(0x5ec2_e75e_c2e7_0009);
const SEEDS: u64 = 48;

fn seeds() -> u64 {
    std::env::var("ZR_SIM_SEEDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(SEEDS)
}

fn shape() -> Shape {
    Shape::new(4096, 16, SECRET, 9).unwrap()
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

fn start(disk: &SimDisk) -> std::io::Result<(SegmentStore, Boot, BootStats)> {
    SegmentStore::boot(disk.dir(LOG), disk.dir(META), shape())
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

fn firsts(boot: &Boot) -> Vec<(u64, bool)> {
    boot.batches.iter().map(|b| (b.first, b.intact)).collect()
}

#[test]
fn a_tail_write_to_the_park_whose_directory_sync_fails_is_copied_before_being_reported() {
    let all = frames(6, 100);
    let mut forgotten = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let disk = SimDisk::new(8000 + seed, SimClock::new(0));
        SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        let (mut store, _, _) = start(&disk).unwrap();
        for (idx, f) in all[..5].iter().enumerate() {
            assert_eq!(
                store.run(DiskOp::Append {
                    first: (idx + 1) as u64,
                    frame: f.clone(),
                }),
                DiskDone::Done
            );
        }
        assert_eq!(
            store.run(DiskOp::Remove { first: 2, last: 2 }),
            DiskDone::Done
        );
        disk.fail_next_dir_syncs_in(PARK, 8);
        let done = store.run(DiskOp::Append {
            first: 6,
            frame: all[5].clone(),
        });
        disk.fail_next_dir_syncs_in(PARK, 0);
        drop(store);
        assert_eq!(done, DiskDone::Failed, "seed {seed}: park append must fail");
        let lost = !disk.durable_names(PARK).contains(&batch_file(6));
        forgotten += u64::from(lost);

        disk.crash_process();
        let (after_death, stats_a) = match start(&disk) {
            Ok((_, found, stats)) => (found, stats),
            Err(e) => {
                wrong.push(format!("seed {seed}: cache start failed: {e}"));
                continue;
            }
        };
        if lost && stats_a.in_doubt == 0 {
            wrong.push(format!(
                "seed {seed}: forgotten park tail batch was not copied (in_doubt=0)"
            ));
        }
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
        "no seed of {seeds} forgot the park's tail batch name"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} forgot batch 6 in the park, and {} failed:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

#[test]
fn a_release_relabel_of_the_parks_last_entry_whose_directory_sync_fails_is_made_durable_at_start() {
    let all = frames(4, 100);
    let mut forgotten = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let disk = SimDisk::new(8500 + seed, SimClock::new(0));
        SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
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
        // Plant a headerless batch at 5 as the park's last entry (unknown end).
        let park = disk.dir(PARK);
        let mut f = park.create(&batch_file(5)).unwrap();
        f.write_at(0, &[0xff; 512]).unwrap();
        f.sync().unwrap();
        drop(f);
        park.sync().unwrap();

        let (mut store, _, _) = start(&disk).unwrap();
        let sb = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(6),
            commit_chain_hash: 0x6,
            base: Lsn(6),
            base_chain_hash: 0x6,
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
        disk.fail_next_dir_syncs_in(PARK, 8);
        let done = store.run(DiskOp::Release { upto: 6 });
        disk.fail_next_dir_syncs_in(PARK, 0);
        drop(store);
        assert_eq!(
            done,
            DiskDone::Failed,
            "seed {seed}: park relabel must fail on dir sync error"
        );
        let lost = !disk.durable_names(PARK).contains(&batch_file(7));
        forgotten += u64::from(lost);

        disk.crash_process();
        let (after_death, stats_a) = match start(&disk) {
            Ok((_, found, stats)) => (found, stats),
            Err(e) => {
                wrong.push(format!("seed {seed}: cache start failed: {e}"));
                continue;
            }
        };
        if lost {
            if stats_a.in_doubt == 0 {
                wrong.push(format!(
                    "seed {seed}: relabelled park batch 7 was not copied (in_doubt=0)"
                ));
            }
            if !disk.durable_names(PARK).contains(&batch_file(7)) {
                wrong.push(format!(
                    "seed {seed}: relabelled park batch 7 was not durable after cache start"
                ));
            }
        }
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
        "no seed of {seeds} forgot the relabelled park entry name"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} forgot relabelled batch 7, and {} failed:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

#[test]
fn a_failed_bulk_park_directory_sync_during_remove_leaves_the_segments_unchanged() {
    let all = frames(6, 100);
    let expected: Vec<(u64, bool)> = (1..=6).map(|f| (f, true)).collect();
    for seed in 0..seeds() {
        let disk = SimDisk::new(9000 + seed, SimClock::new(0));
        SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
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
        disk.fail_next_dir_syncs_in(PARK, 8);
        let done = store.run(DiskOp::Remove { first: 2, last: 2 });
        disk.fail_next_dir_syncs_in(PARK, 0);
        drop(store);
        assert_eq!(done, DiskDone::Failed, "seed {seed}: remove must fail");
        assert!(disk.stats_in(PARK).failed_dir_syncs >= 1);

        disk.crash_process();
        let (_, after_death, _) = start(&disk).unwrap();
        assert_eq!(firsts(&after_death), expected, "seed {seed}: cache start");
        assert!(
            disk.dir(PARK)
                .list()
                .unwrap()
                .iter()
                .all(|n| batch_of(n).is_none() && !n.ends_with(".part")),
            "seed {seed}: park holds leftover entries after cache start"
        );
        lose_crash(&disk);
        let (_, after_crash, _) = start(&disk).unwrap();
        assert_eq!(after_crash.batches, after_death.batches, "seed {seed}");
    }
}

fn start_with(
    disk: &SimDisk,
    s: Shape,
    cfg: SegmentConfig,
) -> std::io::Result<(SegmentStore, Boot, BootStats)> {
    SegmentStore::boot_with_config(disk.dir(LOG), disk.dir(META), s, cfg)
}

fn frame_items_in_seg(disk: &SimDisk, s: Shape, seq: u64) -> Vec<(u64, u32)> {
    let Some(bytes) = disk.read_file(LOG, &segment_file(seq)) else {
        return Vec::new();
    };
    let layout = Layout::new(s.unit() as u32, SECRET).unwrap();
    let scan = scan_segment(
        layout,
        s.segment_units(),
        seq,
        bytes.len() as u64,
        0,
        |at, buf| {
            let start = at as usize;
            let end = start
                .checked_add(buf.len())
                .filter(|&e| e <= bytes.len())
                .ok_or(())?;
            buf.copy_from_slice(&bytes[start..end]);
            Ok::<(), ()>(())
        },
    )
    .unwrap();
    scan.items
        .into_iter()
        .filter_map(|it| match it.kind {
            ItemKind::Frame { header, .. } => Some((header.first.0, it.at)),
            _ => None,
        })
        .collect()
}

fn run_bulk_park_tail_case(seed_base: u64, total: u64) {
    let s = Shape::new(4096, 300, SECRET, 9).unwrap();
    let all = frames(total, 100);
    let mut forgotten = 0u64;
    let mut wrong = Vec::new();
    for seed in 0..seeds() {
        let disk = SimDisk::new(seed_base + seed, SimClock::new(0));
        SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        let (mut store, _, _) = start_with(&disk, s, SegmentConfig::default()).unwrap();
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
        let last_unit = frame_items_in_seg(&disk, s, 1)
            .into_iter()
            .find(|&(first, _)| first == total)
            .expect("last batch present in segment 1")
            .1;
        disk.fail_next_dir_syncs_in(PARK, 8);
        let done = store.run(DiskOp::Remove { first: 2, last: 2 });
        disk.fail_next_dir_syncs_in(PARK, 0);
        drop(store);
        assert_eq!(done, DiskDone::Failed, "seed {seed}: remove must fail");
        assert!(disk.stats_in(PARK).failed_dir_syncs >= 1);
        let lost = !disk.durable_names(PARK).contains(&batch_file(total));
        forgotten += u64::from(lost);

        // Corrupt the last batch in segment 1 so recovery relies on the park copy.
        let byte_off = u64::from(last_unit) * s.unit() as u64 + 80;
        assert!(
            disk.corrupt(LOG, &segment_file(1), byte_off, 0x01),
            "seed {seed}: corrupt segment tail"
        );

        disk.crash_process();
        let (after_death, stats_a) = match start_with(&disk, s, SegmentConfig::default()) {
            Ok((_, found, stats)) => (found, stats),
            Err(e) => {
                wrong.push(format!("seed {seed}: cache start failed: {e}"));
                continue;
            }
        };
        if lost && stats_a.in_doubt == 0 {
            wrong.push(format!(
                "seed {seed}: forgotten bulk-parked batch {total} was not copied (in_doubt=0)"
            ));
        }
        lose_crash(&disk);
        match start_with(&disk, s, SegmentConfig::default()) {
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
        "no seed of {seeds} forgot bulk-parked batch {total}"
    );
    assert!(
        wrong.is_empty(),
        "of {seeds} seeds, {forgotten} forgot bulk-parked batch {total}, and {} failed:\n  {}",
        wrong.len(),
        wrong.join("\n  ")
    );
}

#[test]
fn a_failed_bulk_park_tail_sync_preserves_the_last_batch_under_and_over_mark_cap() {
    run_bulk_park_tail_case(9100, 6);
    run_bulk_park_tail_case(9200, 70);
}

#[test]
fn a_failed_begin_rename_dir_sync_cleans_up_the_target_before_restart() {
    let s = shape();
    let cfg = SegmentConfig {
        reuse_segments: 1,
        ..SegmentConfig::default()
    };
    let all = frames(40, 3000);
    for seed in 0..seeds() {
        let disk = SimDisk::new(9300 + seed, SimClock::new(0));
        SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        let (mut store, _, _) = start_with(&disk, s, cfg).unwrap();
        let mut committed = Vec::new();
        let mut idx = 0usize;
        while idx < all.len() && frame_items_in_seg(&disk, s, 2).is_empty() {
            let first = (idx + 1) as u64;
            assert_eq!(
                store.run(DiskOp::Append {
                    first,
                    frame: all[idx].clone(),
                }),
                DiskDone::Done
            );
            committed.push(first);
            idx += 1;
        }
        let release_upto = frame_items_in_seg(&disk, s, 1).last().unwrap().0;
        let release_hash = check_batch(&all[(release_upto - 1) as usize])
            .unwrap()
            .hash();
        let sb = SuperblockState {
            cluster_id: 9,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(release_upto),
            commit_chain_hash: release_hash,
            base: Lsn(release_upto),
            base_chain_hash: release_hash,
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
        assert_eq!(
            store.run(DiskOp::Release { upto: release_upto }),
            DiskDone::Done
        );
        assert!(
            disk.dir(LOG)
                .list()
                .unwrap()
                .iter()
                .any(|n| n.ends_with(".rpool")),
            "seed {seed}: release must leave a pooled segment"
        );
        disk.fail_next_dir_syncs_in(LOG, 8);
        let mut failed = false;
        while idx < all.len() {
            let first = (idx + 1) as u64;
            match store.run(DiskOp::Append {
                first,
                frame: all[idx].clone(),
            }) {
                DiskDone::Done => {
                    committed.push(first);
                    idx += 1;
                }
                DiskDone::Failed => {
                    failed = true;
                    break;
                }
                other => panic!("seed {seed}: unexpected append outcome {other:?}"),
            }
        }
        disk.fail_next_dir_syncs_in(LOG, 0);
        drop(store);
        assert!(
            failed,
            "seed {seed}: rolling onto .rpool must fail on dir sync"
        );
        assert!(disk.stats_in(LOG).failed_dir_syncs >= 1);

        disk.crash_process();
        let (mut store2, after_death, _) = start_with(&disk, s, cfg).unwrap();
        let expected: Vec<u64> = committed
            .iter()
            .copied()
            .filter(|&f| f > release_upto)
            .collect();
        let got_death: Vec<u64> = after_death.batches.iter().map(|b| b.first).collect();
        for &f in &expected {
            assert!(
                got_death.contains(&f),
                "seed {seed}: cache start missing committed batch {f}"
            );
        }
        let mut next_first = got_death.last().copied().unwrap_or(release_upto) + 1;
        while (next_first as usize) <= all.len() {
            assert_eq!(
                store2.run(DiskOp::Append {
                    first: next_first,
                    frame: all[(next_first - 1) as usize].clone(),
                }),
                DiskDone::Done
            );
            next_first += 1;
        }
        drop(store2);

        lose_crash(&disk);
        let (_, after_crash, _) = start_with(&disk, s, cfg).unwrap();
        let got_crash = firsts(&after_crash);
        for f in expected {
            assert!(
                got_crash.contains(&(f, true)),
                "seed {seed}: committed batch {f} missing or damaged after crash: {got_crash:?}"
            );
        }
    }
}

#[test]
fn a_resurrected_trailing_empty_segment_across_a_gap_is_swept_at_start() {
    let s = shape();
    let all = frames(30, 3500);
    let mut resurrected = 0u64;
    for seed in 0..seeds() {
        let disk = SimDisk::new(9400 + seed, SimClock::new(0));
        SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        let (mut store, _, _) = start(&disk).unwrap();
        let mut idx = 0usize;
        while idx < all.len() && frame_items_in_seg(&disk, s, 3).is_empty() {
            let first = (idx + 1) as u64;
            assert_eq!(
                store.run(DiskOp::Append {
                    first,
                    frame: all[idx].clone(),
                }),
                DiskDone::Done
            );
            idx += 1;
        }
        let end_of_seg1 = frame_items_in_seg(&disk, s, 1).last().unwrap().0;
        let end_of_seg2 = frame_items_in_seg(&disk, s, 2).last().unwrap().0;
        let top_seq = disk
            .dir(LOG)
            .list()
            .unwrap()
            .into_iter()
            .filter_map(|n| segment_of(&n))
            .max()
            .unwrap();
        assert!(top_seq >= 3, "seed {seed}: expected at least 3 segments");

        disk.fail_next_dir_syncs_in(LOG, 8);
        let done = store.run(DiskOp::Truncate { after: end_of_seg2 });
        disk.fail_next_dir_syncs_in(LOG, 0);
        drop(store);
        assert_eq!(done, DiskDone::Failed, "seed {seed}: truncate must fail");
        let lost = disk.durable_names(LOG).contains(&segment_file(top_seq));

        disk.crash_process();
        let (mut store2, _, _) = start(&disk).unwrap();
        assert_eq!(
            store2.run(DiskOp::Truncate { after: end_of_seg1 }),
            DiskDone::Done
        );
        drop(store2);

        lose_crash(&disk);
        if lost {
            assert_eq!(
                disk.read_file(LOG, &segment_file(top_seq)).as_deref(),
                Some(&[][..]),
                "seed {seed}: top segment should resurrect empty across the gap"
            );
            assert!(
                !disk.dir(LOG).exists(&segment_file(2)).unwrap(),
                "seed {seed}: segment 2 should be durably absent before boot"
            );
            resurrected += 1;
        }

        let (_, after_crash, _) = start(&disk).expect("boot sweeps resurrected trailing segment");
        assert_eq!(
            firsts(&after_crash),
            (1..=end_of_seg1).map(|f| (f, true)).collect::<Vec<_>>(),
            "seed {seed}"
        );
        assert!(
            !disk.dir(LOG).exists(&segment_file(top_seq)).unwrap(),
            "seed {seed}: swept trailing segment must be removed"
        );
    }
    assert!(
        resurrected > 0,
        "no seed resurrected a trailing 0-byte segment across a sequence gap"
    );
}

#[test]
fn an_empty_doomed_park_directory_is_recreated_before_syncing_log_at_start() {
    let all = frames(6, 100);
    let mut park_lost = 0u64;
    for seed in 0..seeds() {
        let guard = SimDisk::new(9500 + seed, SimClock::new(0));
        SegmentStore::format(&*guard.dir(LOG), guard.dir(META), 9, 0).unwrap();
        guard.wipe(LOG);
        guard.set_faults(Faults {
            crash_lose_dir: (1, 1),
            ..Faults::default()
        });
        guard.fail_next_dir_syncs_in(LOG, 1);
        let guard_res = start(&guard);
        guard.fail_next_dir_syncs_in(LOG, 0);
        guard.set_faults(Faults::default());
        assert!(guard_res.is_err(), "seed {seed}: guard boot must fail");
        lose_crash(&guard);
        park_lost += u64::from(guard.dir(LOG).open_subdir("park").unwrap().is_none());

        let disk = SimDisk::new(9500 + seed, SimClock::new(0));
        SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        disk.wipe(LOG);
        disk.set_faults(Faults {
            crash_lose_dir: (1, 1),
            ..Faults::default()
        });
        disk.fail_next_dir_syncs_in(LOG, 1);
        let boot1 = start(&disk);
        disk.fail_next_dir_syncs_in(LOG, 0);
        disk.set_faults(Faults::default());
        assert!(boot1.is_err(), "seed {seed}: boot #1 must fail");

        disk.crash_process();
        let (mut store, _, _) = start(&disk).expect("boot #2 recreates park and syncs log");
        for (idx, f) in all[..5].iter().enumerate() {
            assert_eq!(
                store.run(DiskOp::Append {
                    first: (idx + 1) as u64,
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
                first: 6,
                frame: all[5].clone(),
            }),
            DiskDone::Done
        );
        drop(store);

        lose_crash(&disk);
        assert!(
            disk.dir(LOG).open_subdir("park").unwrap().is_some(),
            "seed {seed}: park directory must survive crash"
        );
        let (_, after_crash, _) = start(&disk).expect("boot after crash succeeds");
        let expected: Vec<(u64, bool)> = [1, 3, 4, 5, 6].into_iter().map(|f| (f, true)).collect();
        assert_eq!(firsts(&after_crash), expected, "seed {seed}");
    }
    assert!(
        park_lost > 0,
        "no seed doomed log/park on the failed boot dir sync"
    );
}

#[test]
fn single_parked_batch_write_retries_once_on_failed_dir_sync_and_counts_retried() {
    let all = frames(6, 100);
    let disk = SimDisk::new(9600, SimClock::new(0));
    SegmentStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
    let (mut store, _, _) = start(&disk).unwrap();
    for (idx, f) in all[..5].iter().enumerate() {
        assert_eq!(
            store.run(DiskOp::Append {
                first: (idx + 1) as u64,
                frame: f.clone(),
            }),
            DiskDone::Done
        );
    }
    assert_eq!(
        store.run(DiskOp::Remove { first: 2, last: 2 }),
        DiskDone::Done
    );
    assert_eq!(store.stats().retried, 0);
    disk.fail_next_dir_syncs_in(PARK, 1);
    let done = store.run(DiskOp::Append {
        first: 6,
        frame: all[5].clone(),
    });
    assert_eq!(done, DiskDone::Done);
    assert_eq!(store.stats().retried, 1);
    assert!(disk.stats_in(PARK).failed_dir_syncs >= 1);
    drop(store);

    disk.crash_process();
    let (_, after_death, _) = start(&disk).unwrap();
    let expected: Vec<(u64, bool)> = [1, 3, 4, 5, 6].into_iter().map(|f| (f, true)).collect();
    assert_eq!(firsts(&after_death), expected);
    lose_crash(&disk);
    let (_, after_crash, _) = start(&disk).unwrap();
    assert_eq!(firsts(&after_crash), expected);
}
