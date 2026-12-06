//! The log pads every batch to its files' write unit, on every path, and
//! not only where they report an alignment for direct writes: no append goes
//! into a unit that holds an acknowledged batch, so a crash that tears what
//! an append was writing, sector by sector or in whole blocks, never reaches
//! an acknowledged record (D501).

use zr_base::Rng;
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{Faults, SimClock, SimDisk, UnsupportedWriteUnit};

use zero_rs_wal::{Wal, WalConfig};

const SEGMENT: u64 = 64 * 1024;

/// A disk whose files report no alignment for direct writes and the write
/// unit `unit`, or the disk's own (4 KiB) if `None`.
fn sim(seed: u64, unit: Option<usize>) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(seed, clock.clone());
    if let Some(unit) = unit {
        disk.set_write_unit(unit);
    }
    (disk, clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open(
        disk.dir("wal"),
        WalConfig {
            segment_size: SEGMENT,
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

/// Whether the log holds exactly `model`, from its first held record on.
fn holds(wal: &mut Wal, model: &[Vec<u8>]) -> Result<(), String> {
    if wal.last() != Lsn(model.len() as u64) {
        return Err(format!("{} records, {} written", wal.last(), model.len()));
    }
    let first = wal.first();
    let mut got = Vec::new();
    wal.replay(first, &mut |lsn, p| {
        got.push((lsn, p.to_vec()));
        Ok(())
    })
    .map_err(|e| format!("replay failed: {e}"))?;
    if got.len() as u64 != model.len() as u64 + 1 - first.0 {
        return Err(format!("{} records replayed from {first}", got.len()));
    }
    for (lsn, payload) in got {
        if payload != model[lsn.0 as usize - 1] {
            return Err(format!("record {lsn} differs"));
        }
    }
    Ok(())
}

/// Where the next batch would have gone, as a close in order records it.
fn closed_tail(disk: &SimDisk) -> u64 {
    let closed = disk.read_file("wal", "closed").expect("closed in order");
    u64::from_le_bytes(closed[16..24].try_into().unwrap())
}

#[test]
fn every_append_starts_on_the_write_unit_where_files_report_no_direct_alignment() {
    let (disk, clock) = sim(1, None);
    let probe = disk.dir("probe").create("f").unwrap();
    assert_eq!((probe.direct_align(), probe.write_unit()), (1, 4096));
    let mut wal = open(&disk).unwrap();
    let mut rng = Rng::new(3);
    let mut model = Vec::new();
    for _ in 0..300 {
        let b = random_batch(&mut rng);
        append(&mut wal, &clock, &b).unwrap();
        model.extend(b);
    }
    assert!(wal.segments() > 10, "the test must cross segments");
    holds(&mut wal, &model).unwrap();
    assert_eq!(disk.stats().rewritten_sectors, 0);
    wal.close().unwrap();
    assert_eq!(closed_tail(&disk) % 4096, 0);
    drop(wal);
    let mut wal = open(&disk).unwrap();
    holds(&mut wal, &model).unwrap();
}

#[test]
fn a_unit_no_batch_header_can_pad_to_fails_the_open_by_name() {
    let open = |disk: &SimDisk, at: &str| {
        Wal::open(
            disk.dir(at),
            WalConfig {
                segment_size: 1 << 20,
                ..WalConfig::default()
            },
        )
    };
    let (disk, clock) = sim(2, Some(1 << 16));
    let mut wal = open(&disk, "wal").unwrap();
    for i in 0..20u8 {
        append(&mut wal, &clock, &[vec![i; 300]]).unwrap();
    }
    assert_eq!(disk.stats().rewritten_sectors, 0);
    wal.close().unwrap();
    assert_eq!(closed_tail(&disk) % (1 << 16), 0);
    drop(wal);
    disk.set_write_unit(1 << 17);
    for at in ["wal", "new"] {
        let refused = open(&disk, at)
            .err()
            .unwrap_or_else(|| panic!("{at}: a log opened on a unit of 128 KiB"));
        let LogError::Io(e) = &refused else {
            panic!("{at}: {refused}");
        };
        assert_eq!(
            UnsupportedWriteUnit::of(e).map(|u| u.unit()),
            Some(1 << 17),
            "{at}: {e}"
        );
    }
}

/// A log written without padding, as 0.2.0 wrote one and as the paths
/// without direct writes did before every path padded, takes no more
/// batches into its last segment: the next batch opens a new segment
/// (D402), so nothing goes into a unit that holds an acknowledged batch.
#[test]
fn a_log_written_without_padding_takes_no_more_batches_into_its_last_segment() {
    for close in [false, true] {
        let (disk, clock) = sim(4, Some(1));
        let mut wal = open(&disk).unwrap();
        let mut model = Vec::new();
        for i in 0..10u8 {
            let b = vec![vec![i; 333]];
            append(&mut wal, &clock, &b).unwrap();
            model.extend(b);
        }
        let segments = wal.segments();
        if close {
            wal.close().unwrap();
            assert_ne!(closed_tail(&disk) % 4096, 0, "the batches end off the unit");
        }
        drop(wal);
        disk.set_write_unit(4096);
        let mut wal = open(&disk).unwrap();
        holds(&mut wal, &model).unwrap();
        let before = disk.stats().rewritten_sectors;
        for i in 0..5u8 {
            let b = vec![vec![100 + i; 333]];
            append(&mut wal, &clock, &b).unwrap();
            model.extend(b);
        }
        assert_eq!(wal.segments(), segments + 1, "close {close}");
        assert_eq!(disk.stats().rewritten_sectors, before, "close {close}");
        wal.close().unwrap();
        assert_eq!(closed_tail(&disk) % 4096, 0, "close {close}");
        drop(wal);
        let mut wal = open(&disk).unwrap();
        holds(&mut wal, &model).unwrap();
    }
}

/// The name of segment `seq`.
fn segment(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// Leaves `range` of segment `seq` as noise, as a disk that writes in
/// blocks can leave a block it was writing when the power went.
fn noise(disk: &SimDisk, seq: u64, range: std::ops::Range<u64>) {
    let mut rng = Rng::new(range.start ^ seq);
    for at in range {
        assert!(disk.corrupt("wal", &segment(seq), at, rng.below(255) as u8 + 1));
    }
}

/// Appends a batch of one record of `len` bytes for each of `lens`, and
/// returns what the log holds.
fn appended(wal: &mut Wal, clock: &SimClock, lens: &[usize]) -> Vec<Vec<u8>> {
    let mut model = Vec::new();
    for (i, len) in lens.iter().enumerate() {
        let b = vec![vec![i as u8 + 1; *len]];
        append(wal, clock, &b).unwrap();
        model.extend(b);
    }
    model
}

/// That the log on `disk` opens with `model`, takes another batch, and
/// opens with that too.
fn goes_on(disk: &SimDisk, clock: &SimClock, mut model: Vec<Vec<u8>>, what: &str) {
    let mut wal = open(disk).unwrap_or_else(|e| panic!("{what}: the open failed: {e}"));
    holds(&mut wal, &model).unwrap_or_else(|e| panic!("{what}: {e}"));
    let b = vec![vec![0xee; 900]];
    append(&mut wal, clock, &b).unwrap();
    model.extend(b);
    drop(wal);
    disk.crash();
    let mut wal = open(disk).unwrap_or_else(|e| panic!("{what}: the open after failed: {e}"));
    holds(&mut wal, &model).unwrap_or_else(|e| panic!("{what}: after: {e}"));
}

/// A batch whose write a crash cut short can leave each unit it was going
/// into as noise, on a disk that writes in blocks (D510). Where the first
/// unit of a batch after a whole one is noise, the log ends before it,
/// whether the rest of the batch reached the disk or not.
#[test]
fn a_unit_left_as_noise_where_the_next_batch_starts_is_the_torn_end_of_the_log() {
    for units in [1, 2] {
        let (disk, clock) = sim(10 + units, None);
        let mut wal = open(&disk).unwrap();
        // Three batches of one unit each, the first after the segment's
        // header: the fourth starts at 12 KiB.
        let model = appended(&mut wal, &clock, &[700, 700, 700]);
        append(&mut wal, &clock, &[vec![9u8; 4096 * units as usize - 200]]).unwrap();
        drop(wal);
        let bytes = disk.read_file("wal", &segment(1)).unwrap();
        assert_eq!(&bytes[3 * 4096..3 * 4096 + 4], b"ZRB3");
        noise(&disk, 1, 3 * 4096..4 * 4096);
        disk.crash();
        goes_on(&disk, &clock, model, &format!("a batch of {units} units"));
    }
}

/// The same where the batch is the first of its segment: its first unit
/// holds the segment's header too, and the two were one write.
#[test]
fn a_first_unit_of_the_newest_segment_left_as_noise_is_a_segment_never_written() {
    let (disk, clock) = sim(12, None);
    let mut wal = open(&disk).unwrap();
    // Sixteen batches of one unit each fill a segment of 64 KiB.
    let model = appended(&mut wal, &clock, &[700; 16]);
    assert_eq!(wal.segments(), 1);
    append(&mut wal, &clock, &[vec![9u8; 900]]).unwrap();
    assert_eq!(wal.segments(), 2);
    drop(wal);
    let bytes = disk.read_file("wal", &segment(2)).unwrap();
    assert_eq!(&bytes[64..68], b"ZRB3");
    noise(&disk, 2, 0..4096);
    disk.crash();
    goes_on(&disk, &clock, model, "the newest segment");
}

/// On a unit larger than the blocks a disk writes, as a page of 16 KiB
/// over blocks of 4 KiB, a crash can leave a block that holds nothing but a
/// batch's padding as noise, the batch's header and body whole: the batch
/// is whole, and is the last of the log; the open writes its padding as
/// zeros (D512).
#[test]
fn padding_a_torn_write_left_as_noise_leaves_the_batch_whole() {
    let (disk, clock) = sim(14, Some(16 * 1024));
    let mut wal = open(&disk).unwrap();
    // Two batches of one unit each, the first after the segment's header:
    // the third starts at 32 KiB, and its last block is padding.
    let model = appended(&mut wal, &clock, &[700, 700, 900]);
    drop(wal);
    let bytes = disk.read_file("wal", &segment(1)).unwrap();
    assert_eq!(&bytes[8 * 4096..8 * 4096 + 4], b"ZRB3");
    assert!(bytes[9 * 4096..12 * 4096].iter().all(|b| *b == 0));
    noise(&disk, 1, 11 * 4096..12 * 4096);
    disk.crash();
    goes_on(&disk, &clock, model, "noise in the padding");
    let bytes = disk.read_file("wal", &segment(1)).unwrap();
    assert!(bytes[9 * 4096..12 * 4096].iter().all(|b| *b == 0));
}

/// A bit of the last batch's padding can rot, after a crash or after a
/// close in order, while its header and body pass their checksums: the
/// batch is whole and acknowledged, and is kept. The open writes its
/// padding as zeros, after a close in order too, where it writes nothing
/// else, so that the batch is one like any other once one follows it
/// (D512).
#[test]
fn a_bit_flipped_in_the_last_batchs_padding_costs_no_record() {
    for close in [false, true] {
        let what = if close {
            "after a close"
        } else {
            "after a crash"
        };
        let (disk, clock) = sim(15, None);
        let mut wal = open(&disk).unwrap();
        // Three batches of one unit each, the first after the segment's
        // header: the last ends at 12 KiB.
        let model = appended(&mut wal, &clock, &[700, 700, 700]);
        if close {
            wal.close().unwrap();
        }
        drop(wal);
        let bytes = disk.read_file("wal", &segment(1)).unwrap();
        assert_eq!(&bytes[2 * 4096..2 * 4096 + 4], b"ZRB3", "{what}");
        let at = 3 * 4096 - 100;
        assert!(bytes[at..3 * 4096].iter().all(|b| *b == 0), "{what}");
        assert!(disk.corrupt("wal", &segment(1), at as u64, 0x08));
        disk.crash();
        goes_on(&disk, &clock, model, what);
        let bytes = disk.read_file("wal", &segment(1)).unwrap();
        assert!(bytes[at..3 * 4096].iter().all(|b| *b == 0), "{what}");
    }
}

/// Noise is told from damage: a header damaged in its magic alone, padding
/// or a unit of noise that a whole batch follows, and noise after a close
/// in order, when nothing was being written, are reported as they were.
#[test]
fn damage_that_a_torn_write_does_not_explain_is_reported_as_before() {
    let corrupt = |what: &str, harm: &dyn Fn(&SimDisk)| {
        let (disk, clock) = sim(13, None);
        let mut wal = open(&disk).unwrap();
        appended(&mut wal, &clock, &[700; 19]);
        assert_eq!(wal.segments(), 2);
        if what == "after a close" {
            wal.close().unwrap();
        }
        drop(wal);
        // Segment 2 holds three batches, at 64, 4 KiB and 8 KiB.
        let bytes = disk.read_file("wal", &segment(2)).unwrap();
        for at in [64, 4096, 8192] {
            assert_eq!(&bytes[at..at + 4], b"ZRB3", "{what}: at {at}");
        }
        harm(&disk);
        disk.crash();
        match open(&disk) {
            Err(LogError::Corrupt { .. }) => {}
            Err(e) => panic!("{what}: {e}"),
            Ok(wal) => panic!("{what}: the log opened, ending at {}", wal.last()),
        }
    };
    corrupt("a bit of the last batch's magic", &|disk| {
        assert!(disk.corrupt("wal", &segment(2), 8192, 0x04));
    });
    corrupt("a bit of the newest segment's magic", &|disk| {
        assert!(disk.corrupt("wal", &segment(2), 1, 0x10));
    });
    corrupt("a byte of padding before a whole batch", &|disk| {
        assert!(disk.corrupt("wal", &segment(2), 4096 + 900, 0x01));
    });
    corrupt("noise before a whole batch", &|disk| {
        noise(disk, 2, 4096..2 * 4096);
    });
    corrupt(
        "noise over the header of a segment with a batch after",
        &|disk| {
            noise(disk, 2, 0..4096);
        },
    );
    corrupt("after a close", &|disk| {
        noise(disk, 2, 3 * 4096..4 * 4096);
    });
}

/// Six rounds of appends and crashes with every fault `faults` turns on,
/// on a disk whose files report `unit` or the disk's own. After each crash
/// every acknowledged record must be there, and nothing else but the batch
/// that was in doubt; the first that is not is the error.
fn crash_run(seed: u64, unit: Option<usize>, faults: Faults) -> Result<(), String> {
    let (disk, clock) = sim(seed, unit);
    let mut rng = Rng::new(seed ^ 0x9e37_79b9);
    let mut model: Vec<Vec<u8>> = Vec::new();
    let mut in_doubt: Vec<Vec<u8>> = Vec::new();
    for round in 0..6 {
        disk.set_faults(Faults::default());
        let mut wal = open(&disk).map_err(|e| format!("round {round}: open failed: {e}"))?;
        let last = wal.last().0 as usize;
        if last != model.len() && last != model.len() + in_doubt.len() {
            return Err(format!(
                "round {round}: {last} records after a crash, {} acknowledged, {} in doubt",
                model.len(),
                in_doubt.len()
            ));
        }
        if last > model.len() {
            model.append(&mut in_doubt);
        }
        in_doubt.clear();
        holds(&mut wal, &model).map_err(|e| format!("round {round}: {e}"))?;
        if rng.chance(1, 3) {
            let keep = Lsn(rng.below(model.len() as u64 + 2));
            wal.release_before(keep).unwrap();
            holds(&mut wal, &model).map_err(|e| format!("round {round}: {e}"))?;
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
    Ok(())
}

/// The seeds of `seeds` whose run lost an acknowledged record or could
/// not open the log, with what went wrong.
fn failures(
    seeds: std::ops::Range<u64>,
    unit: Option<usize>,
    faults: &Faults,
) -> Vec<(u64, String)> {
    seeds
        .filter_map(|seed| {
            crash_run(seed, unit, faults.clone())
                .err()
                .map(|e| (seed, e))
        })
        .collect()
}

#[test]
fn acknowledged_records_survive_crashes_that_scramble_sectors_on_the_default_unit() {
    let faults = Faults {
        crash_scramble: (1, 2),
        ..Faults::default()
    };
    let failed = failures(0..400, None, &faults);
    assert!(
        failed.is_empty(),
        "{} seeds failed: {failed:?}",
        failed.len()
    );
}

#[test]
fn acknowledged_records_survive_crashes_that_tear_whole_blocks_on_the_default_unit() {
    let faults = Faults {
        crash_tear_block: (1, 1),
        ..Faults::default()
    };
    let failed = failures(0..400, None, &faults);
    assert!(
        failed.is_empty(),
        "{} seeds failed: {failed:?}",
        failed.len()
    );
}

/// The same on a unit of 16 KiB, the page of Apple Silicon, over blocks of
/// 4 KiB: a crash can leave any block of a batch as noise, its header's,
/// its body's or its padding's.
#[test]
fn acknowledged_records_survive_crashes_that_tear_whole_blocks_on_a_unit_of_16_kib() {
    let faults = Faults {
        crash_tear_block: (1, 1),
        ..Faults::default()
    };
    let failed = failures(0..400, Some(16 * 1024), &faults);
    assert!(
        failed.is_empty(),
        "{} seeds failed: {failed:?}",
        failed.len()
    );
}

/// What the unit must be is what a write may rewrite, not what a file
/// reports: a log told 512 by a disk that tears blocks of 4 KiB writes
/// into blocks of acknowledged batches, and loses them. The test above
/// is the same run on the right unit.
#[test]
fn a_unit_smaller_than_the_blocks_the_disk_tears_loses_acknowledged_records() {
    let faults = Faults {
        crash_tear_block: (1, 1),
        ..Faults::default()
    };
    let failed = failures(0..400, Some(512), &faults);
    println!("{} seeds of 400 failed: {failed:?}", failed.len());
    assert!(
        failed.len() >= 10,
        "only {} seeds failed: {failed:?}",
        failed.len()
    );
}
