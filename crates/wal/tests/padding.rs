//! Batches padded to the alignment of direct writes: each append starts on
//! it, so no write touches a sector that holds a batch already written, and
//! a crash that scrambles a sector a write covered only in part can never
//! reach an acknowledged record (D401).

use zr_base::Rng;
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk};

use zero_rs_wal::{Wal, WalConfig};

const SEGMENT: u64 = 4096;

/// A disk whose files take direct writes aligned to `align` and report it
/// as their write unit too, which is what the log pads to: 1 for none.
fn sim(seed: u64, align: usize) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(seed, clock.clone());
    disk.set_direct_align(align);
    disk.set_write_unit(align);
    (disk, clock)
}

fn open(disk: &SimDisk, segment_size: u64) -> Result<Wal, LogError> {
    Wal::open(
        disk.dir("wal"),
        WalConfig {
            segment_size,
            ..WalConfig::default()
        },
    )
}

fn batch(payloads: &[Vec<u8>]) -> Records {
    let mut r = Records::new();
    for p in payloads {
        r.push(p);
    }
    r
}

/// Appends and waits for the outcome, letting simulated time pass.
fn append(wal: &mut Wal, clock: &SimClock, payloads: &[Vec<u8>]) -> Result<Lsn, LogError> {
    wal.begin_append(&batch(payloads))?;
    loop {
        if let Some(result) = wal.poll_append() {
            return result;
        }
        clock.advance(25_000);
    }
}

fn random_batch(rng: &mut Rng) -> Vec<Vec<u8>> {
    let n = rng.range(1, 6) as usize;
    (0..n)
        .map(|_| {
            let mut p = vec![0u8; rng.below(400) as usize];
            rng.fill(&mut p);
            p
        })
        .collect()
}

/// Checks that the log holds exactly `model`, from its first held record on.
fn assert_holds(wal: &mut Wal, model: &[Vec<u8>]) {
    assert_eq!(wal.last(), Lsn(model.len() as u64));
    let first = wal.first();
    let mut got = Vec::new();
    wal.replay(first, &mut |lsn, p| {
        got.push((lsn, p.to_vec()));
        Ok(())
    })
    .unwrap();
    assert_eq!(got.len() as u64, model.len() as u64 + 1 - first.0);
    for (lsn, payload) in got {
        assert_eq!(payload, model[lsn.0 as usize - 1], "record {lsn}");
    }
}

/// Where the next batch would have gone, as a close in order records it.
fn closed_tail(disk: &SimDisk) -> u64 {
    let closed = disk.read_file("wal", "closed").expect("closed in order");
    u64::from_le_bytes(closed[16..24].try_into().unwrap())
}

#[test]
fn every_append_of_a_padded_log_starts_on_the_alignment() {
    let (disk, clock) = sim(1, 512);
    let mut wal = open(&disk, SEGMENT).unwrap();
    let mut rng = Rng::new(3);
    let mut model = Vec::new();
    for _ in 0..300 {
        let b = random_batch(&mut rng);
        append(&mut wal, &clock, &b).unwrap();
        model.extend(b);
    }
    assert!(wal.segments() > 10, "the test must cross segments");
    assert_holds(&mut wal, &model);
    assert_eq!(disk.stats().rewritten_sectors, 0);
    wal.close().unwrap();
    assert_eq!(closed_tail(&disk) % 512, 0);
    drop(wal);
    let mut wal = open(&disk, SEGMENT).unwrap();
    assert_holds(&mut wal, &model);
}

#[test]
fn a_log_that_does_not_pad_writes_again_into_sectors_of_batches_already_written() {
    let (disk, clock) = sim(1, 1);
    let mut wal = open(&disk, SEGMENT).unwrap();
    for i in 0..20u8 {
        append(&mut wal, &clock, &[vec![i; 50]]).unwrap();
    }
    assert!(disk.stats().rewritten_sectors >= 19);
}

#[test]
fn padding_costs_less_than_one_alignment_per_batch() {
    let batches = 200;
    let tail = |align| {
        let (disk, clock) = sim(2, align);
        let mut wal = open(&disk, 1 << 20).unwrap();
        let mut rng = Rng::new(9);
        for _ in 0..batches {
            append(&mut wal, &clock, &random_batch(&mut rng)).unwrap();
        }
        assert_eq!(wal.segments(), 1, "the comparison needs one segment");
        wal.close().unwrap();
        closed_tail(&disk)
    };
    let plain = tail(1);
    for align in [512, 4096] {
        let padded = tail(align);
        assert_eq!(padded % align as u64, 0);
        assert!(padded >= plain);
        assert!(
            padded - plain < batches * align as u64,
            "{align}: {padded} against {plain}"
        );
    }
}

#[test]
fn a_log_written_without_padding_starts_a_segment_for_its_first_padded_batch() {
    let (disk, clock) = sim(4, 1);
    let mut wal = open(&disk, SEGMENT).unwrap();
    let mut model = Vec::new();
    for i in 0..3u8 {
        let b = vec![vec![i; 70]];
        append(&mut wal, &clock, &b).unwrap();
        model.extend(b);
    }
    drop(wal);
    disk.set_direct_align(512);
    let mut wal = open(&disk, SEGMENT).unwrap();
    assert_eq!(wal.segments(), 1);
    let before = disk.stats().rewritten_sectors;
    for i in 3..30u8 {
        let b = vec![vec![i; 70]];
        append(&mut wal, &clock, &b).unwrap();
        model.extend(b);
        if i == 3 {
            assert_eq!(wal.segments(), 2, "the first padded batch opens segment 2");
        }
    }
    assert_eq!(disk.stats().rewritten_sectors, before);
    assert_holds(&mut wal, &model);
    drop(wal);
    let mut wal = open(&disk, SEGMENT).unwrap();
    assert_holds(&mut wal, &model);
}

#[test]
fn a_padded_segment_left_with_only_its_header_gets_it_again_with_its_first_batch() {
    let mut found = 0;
    for seed in 0..64 {
        let (disk, clock) = sim(seed, 512);
        let wal = open(&disk, SEGMENT).unwrap();
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        });
        // The segment's first write, four sectors long: the crash keeps
        // some of them and loses the others.
        let mut wal = wal;
        wal.begin_append(&batch(&[vec![1u8; 1500]])).unwrap();
        disk.crash();
        drop(wal);
        disk.set_faults(Faults::default());
        let mut wal = open(&disk, SEGMENT).unwrap();
        let first = disk.read_file("wal", "0000000001.seg").unwrap();
        if wal.last() != Lsn::ZERO || first[0] == 0 {
            continue;
        }
        found += 1;
        let before = disk.stats().rewritten_sectors;
        let mut model = Vec::new();
        for i in 0..10u8 {
            let b = vec![vec![i; 100]];
            append(&mut wal, &clock, &b).unwrap();
            model.extend(b);
            if i == 0 {
                assert_eq!(wal.segments(), 1, "the first batch goes into segment 1");
            }
        }
        assert_eq!(disk.stats().rewritten_sectors, before, "seed {seed}");
        drop(wal);
        let mut wal = open(&disk, SEGMENT).unwrap();
        assert_holds(&mut wal, &model);
    }
    assert!(found > 0, "no crash left a segment with only its header");
}

/// Six rounds of appends and crashes on a padded log, with every fault
/// `faults` turns on, checking after each crash that every acknowledged
/// record is there and nothing else but the batch that was in doubt.
fn crash_run(seed: u64, align: usize, faults: Faults) {
    let (disk, clock) = sim(seed, align);
    let mut rng = Rng::new(seed ^ 0x9e37_79b9);
    let mut model: Vec<Vec<u8>> = Vec::new();
    let mut in_doubt: Vec<Vec<u8>> = Vec::new();
    for _round in 0..6 {
        disk.set_faults(Faults::default());
        let mut wal =
            open(&disk, SEGMENT).unwrap_or_else(|e| panic!("seed {seed}: open failed: {e}"));
        let last = wal.last().0 as usize;
        assert!(
            last == model.len() || last == model.len() + in_doubt.len(),
            "seed {seed}: {last} records after a crash, {} acknowledged, {} in doubt",
            model.len(),
            in_doubt.len()
        );
        if last > model.len() {
            model.append(&mut in_doubt);
        }
        in_doubt.clear();
        assert_holds(&mut wal, &model);
        if rng.chance(1, 3) {
            let keep = Lsn(rng.below(model.len() as u64 + 2));
            wal.release_before(keep).unwrap();
            assert_holds(&mut wal, &model);
        }
        disk.set_faults(faults.clone());
        let steps = rng.range(1, 40);
        let mut crashed = false;
        for _ in 0..steps {
            let b = random_batch(&mut rng);
            if wal.begin_append(&batch(&b)).is_err() {
                assert!(wal.is_stopped());
                in_doubt = b;
                break;
            }
            if rng.chance(1, 10) {
                // Power goes while the batch is on its way.
                clock.advance(rng.below(300_000));
                in_doubt = b;
                disk.crash();
                crashed = true;
                break;
            }
            let result = loop {
                if let Some(r) = wal.poll_append() {
                    break r;
                }
                clock.advance(25_000);
            };
            match result {
                Ok(last) => {
                    model.extend(b);
                    assert_eq!(last, Lsn(model.len() as u64));
                }
                Err(_) => {
                    assert!(wal.is_stopped());
                    in_doubt = b;
                    break;
                }
            }
            if rng.chance(1, 25) {
                disk.crash();
                crashed = true;
                break;
            }
        }
        if !crashed && rng.chance(1, 2) {
            disk.crash();
        }
    }
    assert_eq!(disk.stats().rewritten_sectors, 0, "seed {seed}");
}

#[test]
fn acknowledged_records_survive_crashes_that_scramble_sectors_torn_writes_covered_in_part() {
    for seed in 0..400 {
        let faults = Faults {
            crash_scramble: (1, 1),
            ..Faults::default()
        };
        crash_run(seed, 512, faults);
    }
}

#[test]
fn acknowledged_records_of_a_padded_log_survive_failing_writes_and_syncs() {
    for seed in 0..400 {
        let faults = Faults {
            sync_fail: (1, 30),
            write_fail: (1, 30),
            crash_scramble: (1, 2),
            ..Faults::default()
        };
        crash_run(1_000 + seed, 4096, faults);
    }
}
