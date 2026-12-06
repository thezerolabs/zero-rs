//! Directory-sync doubt tests for the segment store's park directory.
//!
//! `ZR_SIM_SEEDS` sets how many seeds each test runs.

use bytes::Bytes;
use zero_rs_store::batches::{BootStats, batch_file, batch_of};
use zero_rs_store::segments::{SegmentStore, Shape};
use zr_cluster::{Boot, DiskDone, DiskOp};
use zr_core::{Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};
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
