//! The log on a simulated disk: ordinary use, crashes at every kind of
//! moment, failed writes and syncs, and damage.

use std::collections::HashSet;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zr_base::Rng;
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{Dir, Faults, File, Pending, Ready, SimClock, SimDisk, StdDir, StdOptions, SyncMode};

use zero_rs_wal::{Wal, WalConfig};

/// Three units of the simulated disk's write unit, 4 KiB, to which each
/// batch is padded: three of the records of [`fill`] fill a segment.
const SEGMENT: u64 = 3 * 4096;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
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

fn replay(wal: &mut Wal, from: Lsn) -> Result<Vec<(Lsn, Vec<u8>)>, LogError> {
    let mut out = Vec::new();
    wal.replay(from, &mut |lsn, p| {
        out.push((lsn, p.to_vec()));
        Ok(())
    })?;
    Ok(out)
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
    let got = replay(wal, first).unwrap();
    assert_eq!(got.len() as u64, model.len() as u64 + 1 - first.0);
    for (lsn, payload) in got {
        assert_eq!(payload, model[lsn.0 as usize - 1], "record {lsn}");
    }
}

#[test]
fn appends_replays_and_rolls_segments() {
    let (disk, clock) = sim(1);
    let mut wal = open(&disk).unwrap();
    assert_eq!((wal.last(), wal.first()), (Lsn::ZERO, Lsn(1)));
    assert!(replay(&mut wal, Lsn(1)).unwrap().is_empty());

    let mut rng = Rng::new(7);
    let mut model = Vec::new();
    for _ in 0..200 {
        let b = random_batch(&mut rng);
        let last = append(&mut wal, &clock, &b).unwrap();
        model.extend(b);
        assert_eq!(last, Lsn(model.len() as u64));
    }
    assert!(
        wal.segments() > 10,
        "the test must cross segments: {}",
        wal.segments()
    );
    assert_holds(&mut wal, &model);

    // From the middle, and from just past the end.
    let mid = Lsn(model.len() as u64 / 2);
    let tail = replay(&mut wal, mid).unwrap();
    assert_eq!(tail.first().unwrap().0, mid);
    assert_eq!(tail.len() as u64, model.len() as u64 - mid.0 + 1);
    let end = wal.last();
    assert!(replay(&mut wal, end.next()).unwrap().is_empty());
    assert!(matches!(
        replay(&mut wal, Lsn(end.0 + 2)),
        Err(LogError::OutOfRange(_))
    ));

    // A clean restart finds the same log.
    drop(wal);
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
    let b = random_batch(&mut rng);
    append(&mut wal, &clock, &b).unwrap();
    model.extend(b);
    assert_holds(&mut wal, &model);
}

#[test]
fn only_one_append_at_a_time_and_an_empty_one_is_free() {
    let (disk, clock) = sim(2);
    let mut wal = open(&disk).unwrap();
    wal.begin_append(&batch(&[b"a".to_vec()])).unwrap();
    assert!(matches!(
        wal.begin_append(&batch(&[b"b".to_vec()])),
        Err(LogError::Busy)
    ));
    assert!(
        wal.poll_append().is_none(),
        "not durable before the disk says so"
    );
    clock.advance(1_000_000);
    assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(1));
    assert!(wal.poll_append().is_none());

    let syncs = disk.stats().syncs;
    wal.begin_append(&Records::new()).unwrap();
    assert_eq!(wal.poll_append().unwrap().unwrap(), Lsn(1));
    assert_eq!(
        disk.stats().syncs,
        syncs,
        "nothing to write, nothing to sync"
    );

    let too_big = vec![0u8; wal.max_batch()];
    assert!(matches!(
        wal.begin_append(&batch(&[too_big])),
        Err(LogError::Io(_))
    ));
    assert!(
        !wal.is_stopped(),
        "turning a batch down does not stop the log"
    );
    let fits = vec![7u8; wal.max_batch() - 4];
    assert_eq!(
        append(&mut wal, &clock, std::slice::from_ref(&fits)).unwrap(),
        Lsn(2)
    );
    assert_eq!(replay(&mut wal, Lsn(2)).unwrap(), vec![(Lsn(2), fits)]);
}

#[test]
fn a_reader_follows_the_writer_and_never_runs_ahead() {
    let (disk, clock) = sim(3);
    let mut wal = open(&disk).unwrap();
    let mut reader = wal.reader().unwrap();
    let mut rng = Rng::new(3);
    let mut model: Vec<Vec<u8>> = Vec::new();
    let mut seen = Lsn(1);
    let mut got: Vec<Vec<u8>> = Vec::new();
    for round in 0..300 {
        let b = random_batch(&mut rng);
        wal.begin_append(&batch(&b)).unwrap();
        // While the batch is in flight the reader must not see it.
        let before = reader.last();
        assert_eq!(before, Lsn(model.len() as u64));
        let next = reader
            .read(seen, 3, &mut |lsn, p| {
                assert!(lsn <= before);
                got.push(p.to_vec());
                Ok(())
            })
            .unwrap();
        assert!(next.0 - seen.0 <= 3);
        seen = next;
        loop {
            if let Some(r) = wal.poll_append() {
                r.unwrap();
                break;
            }
            clock.advance(25_000);
        }
        model.extend(b);
        if round % 7 == 0 {
            seen = reader
                .read(seen, usize::MAX, &mut |_, p| {
                    got.push(p.to_vec());
                    Ok(())
                })
                .unwrap();
            assert_eq!(seen, Lsn(model.len() as u64 + 1));
        }
    }
    while seen.0 <= model.len() as u64 {
        seen = reader
            .read(seen, 5, &mut |_, p| {
                got.push(p.to_vec());
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(got, model);
    assert_eq!(
        reader
            .read(seen, 10, &mut |_, _| panic!("nothing left"))
            .unwrap(),
        seen
    );

    // A visitor's error comes back, and reading can go on afterwards.
    let mut fresh = wal.reader().unwrap();
    let err = fresh
        .read(Lsn(1), 10, &mut |_, _| Err(LogError::Busy))
        .unwrap_err();
    assert!(matches!(err, LogError::Busy));
    let mut n = 0;
    fresh
        .read(Lsn(1), 10, &mut |_, _| {
            n += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(n, 10);
}

#[test]
fn released_segments_go_and_the_rest_stays_readable() {
    let (disk, clock) = sim(4);
    let mut wal = open(&disk).unwrap();
    let mut rng = Rng::new(4);
    let mut model = Vec::new();
    for _ in 0..150 {
        let b = random_batch(&mut rng);
        append(&mut wal, &clock, &b).unwrap();
        model.extend(b);
    }
    let segments = wal.segments();
    let keep_from = Lsn(model.len() as u64 / 2);
    wal.release_before(keep_from).unwrap();
    assert!(wal.segments() < segments);
    assert!(
        wal.first() > Lsn(1) && wal.first() <= keep_from,
        "never more than asked"
    );
    assert!(matches!(
        replay(&mut wal, Lsn(1)),
        Err(LogError::OutOfRange(_))
    ));
    assert_holds(&mut wal, &model);

    // A reader can release too, and a reader left behind is told so.
    let mut behind = wal.reader().unwrap();
    let mut reader = wal.reader().unwrap();
    let first = wal.first();
    reader
        .release_before(Lsn(model.len() as u64 * 3 / 4))
        .unwrap();
    assert!(wal.first() > first);
    assert!(matches!(
        behind.read(first, 1, &mut |_, _| Ok(())),
        Err(LogError::OutOfRange(_))
    ));

    // Releasing everything still keeps the segment being written.
    wal.release_before(Lsn(u64::MAX)).unwrap();
    assert!(wal.segments() >= 1);
    assert_holds(&mut wal, &model);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
    let b = random_batch(&mut rng);
    append(&mut wal, &clock, &b).unwrap();
    model.extend(b);
    assert_holds(&mut wal, &model);
}

/// The heart of it: whatever the moment of the crash, every acknowledged
/// record is there afterwards, byte for byte, and a batch that was not
/// acknowledged is there whole or not at all.
fn crash_run(seed: u64, faults: Option<Faults>) {
    let (disk, clock) = sim(seed);
    let mut rng = Rng::new(seed ^ 0x9e37_79b9);
    let mut model: Vec<Vec<u8>> = Vec::new();
    let mut in_doubt: Vec<Vec<u8>> = Vec::new();
    for _round in 0..6 {
        disk.set_faults(Faults::default());
        let mut wal = open(&disk).unwrap_or_else(|e| panic!("seed {seed}: open failed: {e}"));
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
        if let Some(f) = &faults {
            disk.set_faults(f.clone());
        }

        let steps = rng.range(1, 40);
        let mut crashed = false;
        for _ in 0..steps {
            let b = random_batch(&mut rng);
            match wal.begin_append(&batch(&b)) {
                Ok(()) => {}
                Err(_) => {
                    // The log has stopped; whether the batch got anywhere
                    // is unknown.
                    assert!(wal.is_stopped());
                    in_doubt = b;
                    break;
                }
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
                    assert!(matches!(
                        wal.begin_append(&batch(&[vec![1]])),
                        Err(LogError::Stopped)
                    ));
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
}

#[test]
fn acknowledged_records_survive_any_crash() {
    for seed in 0..400 {
        crash_run(seed, None);
    }
}

#[test]
fn acknowledged_records_survive_failing_writes_and_syncs() {
    for seed in 0..400 {
        let faults = Faults {
            sync_fail: (1, 30),
            write_fail: (1, 30),
            ..Faults::default()
        };
        crash_run(1_000 + seed, Some(faults));
    }
}

#[test]
fn a_failed_sync_stops_the_log_and_is_never_retried() {
    for seed in 0..50 {
        let (disk, clock) = sim(seed);
        let mut wal = open(&disk).unwrap();
        let mut model = Vec::new();
        for i in 0..5u8 {
            append(&mut wal, &clock, &[vec![i; 100]]).unwrap();
            model.push(vec![i; 100]);
        }
        disk.fail_next_syncs(1);
        let doubt = vec![vec![9u8; 100]];
        assert!(matches!(
            append(&mut wal, &clock, &doubt),
            Err(LogError::Io(_))
        ));
        assert!(wal.is_stopped());
        assert_eq!(wal.last(), Lsn(5), "a failed batch is not counted");
        let stats = disk.stats();
        for _ in 0..3 {
            assert!(matches!(
                wal.begin_append(&batch(&doubt)),
                Err(LogError::Stopped)
            ));
            assert!(wal.poll_append().is_none());
        }
        assert_eq!(
            disk.stats(),
            stats,
            "a stopped log touches the disk no more"
        );
        // What was durable can still be read.
        assert_eq!(replay(&mut wal, Lsn(1)).unwrap().len(), 5);

        disk.crash();
        let mut wal = open(&disk).unwrap();
        if wal.last() == Lsn(6) {
            model.push(doubt[0].clone());
        }
        assert_holds(&mut wal, &model);
    }
}

#[test]
fn a_batch_left_in_doubt_is_made_durable_before_anything_follows_it() {
    // The sync of a batch fails and the process restarts, but the machine
    // does not: the batch reads back whole from the cache although the disk
    // may not have it. If the log builds on it, it must first make it so.
    let mut carried_on = 0;
    for seed in 0..200 {
        let (disk, clock) = sim(300 + seed);
        let mut wal = open(&disk).unwrap();
        let mut model = Vec::new();
        // Sometimes the batch in doubt is the first of its segment, so that
        // the segment's header is in doubt with it.
        let fill = if seed % 2 == 0 { 3 } else { 1 };
        for i in 0..fill {
            let record = vec![i as u8 + 1; 1200];
            append(&mut wal, &clock, std::slice::from_ref(&record)).unwrap();
            model.push(record);
        }
        // When the batch opens a new segment, the segment after that is
        // prepared first, and its sync fails as well.
        disk.fail_next_syncs(if fill == 3 { 2 } else { 1 });
        let doubt = vec![0xd0u8; 1200];
        assert!(append(&mut wal, &clock, std::slice::from_ref(&doubt)).is_err());
        assert_eq!(disk.stats().failed_syncs, if fill == 3 { 2 } else { 1 });
        drop(wal);

        let mut wal = open(&disk).unwrap();
        if wal.last().0 as usize > model.len() {
            model.push(doubt);
            carried_on += 1;
        }
        for i in 0..6u8 {
            let record = vec![0xa0 + i; 900];
            append(&mut wal, &clock, std::slice::from_ref(&record)).unwrap();
            model.push(record);
        }
        disk.crash();
        let mut wal = open(&disk).unwrap();
        assert_holds(&mut wal, &model);
    }
    assert_eq!(
        carried_on, 200,
        "without a crash the batch is still in the cache"
    );
}

#[test]
fn a_segment_that_could_not_be_prepared_is_prepared_again_when_needed() {
    let (disk, clock) = sim(40);
    let mut wal = open(&disk).unwrap();
    let mut model = Vec::new();
    // Three records fill a segment; the fourth moves on to the next one,
    // and the one after that fails to be prepared.
    for i in 0..3u8 {
        append(&mut wal, &clock, &[vec![i + 1; 1200]]).unwrap();
        model.push(vec![i + 1; 1200]);
    }
    disk.fail_next_syncs(1);
    wal.begin_append(&batch(&[vec![4u8; 1200]])).unwrap();
    assert_eq!(
        disk.stats().failed_syncs,
        1,
        "the preparation failed, not the batch"
    );
    clock.advance(1_000_000);
    wal.poll_append().unwrap().unwrap();
    model.push(vec![4u8; 1200]);
    for i in 4..12u8 {
        append(&mut wal, &clock, &[vec![i + 1; 1200]]).unwrap();
        model.push(vec![i + 1; 1200]);
    }
    assert!(!wal.is_stopped());
    assert_holds(&mut wal, &model);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
}

#[test]
fn a_failed_write_stops_the_log() {
    for seed in 0..50 {
        let (disk, clock) = sim(100 + seed);
        let mut wal = open(&disk).unwrap();
        let mut model = Vec::new();
        for i in 0..5u8 {
            append(&mut wal, &clock, &[vec![i; 700]]).unwrap();
            model.push(vec![i; 700]);
        }
        disk.fail_next_writes(1);
        // Two records that fill the unit the batch starts on, 4 KiB, with
        // its header and their lengths: the batch has no padding, so every
        // part of its write but the whole lacks some of the batch.
        let doubt = vec![vec![9u8; 2020], vec![8u8; 2020]];
        assert!(append(&mut wal, &clock, &doubt).is_err());
        assert!(wal.is_stopped());
        assert!(matches!(
            wal.begin_append(&batch(&doubt)),
            Err(LogError::Stopped)
        ));
        disk.crash();
        let mut wal = open(&disk).unwrap();
        assert_eq!(
            wal.last(),
            Lsn(5),
            "part of a batch is never taken for the batch"
        );
        assert_holds(&mut wal, &model);
    }
}

/// Builds a log of a few segments and returns what it holds.
fn build(disk: &SimDisk, clock: &SimClock, batches: usize) -> Vec<Vec<u8>> {
    let mut wal = open(disk).unwrap();
    let mut rng = Rng::new(77);
    let mut model = Vec::new();
    for _ in 0..batches {
        let b = random_batch(&mut rng);
        append(&mut wal, clock, &b).unwrap();
        model.extend(b);
    }
    drop(wal);
    disk.dir("wal").sync().unwrap();
    model
}

fn segment_names(disk: &SimDisk) -> Vec<String> {
    let mut names: Vec<String> = disk
        .dir("wal")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| {
            disk.read_file("wal", n)
                .is_some_and(|c| c[..64].iter().any(|b| *b != 0))
        })
        .collect();
    names.sort();
    names
}

#[test]
fn damage_is_reported_and_never_skipped() {
    // In the header of a segment.
    let (disk, clock) = sim(20);
    build(&disk, &clock, 60);
    let names = segment_names(&disk);
    assert!(names.len() >= 3);
    assert!(disk.corrupt("wal", &names[1], 20, 0x10));
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));

    // In a batch of an old segment: found when it is read.
    let (disk, clock) = sim(21);
    let model = build(&disk, &clock, 60);
    let names = segment_names(&disk);
    assert!(disk.corrupt("wal", &names[0], 64 + 48 + 5, 0x01));
    let mut wal = open(&disk).unwrap();
    assert_eq!(
        wal.last(),
        Lsn(model.len() as u64),
        "the end of the log is intact"
    );
    assert!(matches!(
        replay(&mut wal, Lsn(1)),
        Err(LogError::Corrupt { .. })
    ));
    let mut reader = wal.reader().unwrap();
    assert!(matches!(
        reader.read(Lsn(1), usize::MAX, &mut |_, _| Ok(())),
        Err(LogError::Corrupt { .. })
    ));

    // A segment that has gone missing.
    let (disk, clock) = sim(22);
    build(&disk, &clock, 60);
    let names = segment_names(&disk);
    disk.dir("wal").remove(&names[1]).unwrap();
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
}

#[test]
fn damage_in_the_last_segment_is_not_mistaken_for_a_torn_tail() {
    // Flip every byte of the last segment in turn. Opening must either
    // report the damage, or (only when the damage is in the body of the very
    // last batch, which nothing can tell from a torn write) drop that batch
    // and nothing else. It must never drop anything quietly otherwise.
    let (base, clock) = sim(30);
    let model = build(&base, &clock, 9);
    let names = segment_names(&base);
    let last = names.last().unwrap().clone();
    let content = base.read_file("wal", &last).unwrap();
    let data_end = content.iter().rposition(|b| *b != 0).unwrap() + 1;
    assert!(
        data_end > 200,
        "the last segment must hold batches: {data_end}"
    );

    // The records the log holds once the last batch is gone.
    let mut shorter = None;
    let mut reported = 0;
    let mut dropped = 0;
    for offset in 0..data_end {
        let (disk, clock) = sim(30);
        build(&disk, &clock, 9);
        assert!(disk.corrupt("wal", &last, offset as u64, 0xff));
        match open(&disk) {
            Err(LogError::Corrupt { .. }) => reported += 1,
            Err(e) => panic!("byte {offset}: unexpected error {e}"),
            Ok(mut wal) => {
                let got = wal.last().0 as usize;
                assert!(got < model.len(), "byte {offset}: damage went unnoticed");
                let expect = *shorter.get_or_insert(got);
                assert_eq!(
                    got, expect,
                    "byte {offset}: more than the last batch was dropped"
                );
                assert_holds(&mut wal, &model[..got]);
                dropped += 1;
            }
        }
    }
    assert!(
        reported > 0 && dropped > 0,
        "reported {reported}, dropped {dropped}"
    );
    let last_batch = model.len() - shorter.unwrap();
    assert!(
        (1..=5).contains(&last_batch),
        "exactly one batch: {last_batch} records"
    );
}

#[test]
fn a_torn_first_write_of_a_segment_is_handled() {
    // Crash at every step of a log that is all first writes: one batch per
    // segment.
    for seed in 0..200 {
        let (disk, clock) = sim(500 + seed);
        let mut rng = Rng::new(seed);
        let mut model: Vec<Vec<u8>> = Vec::new();
        let mut doubt: Option<Vec<u8>> = None;
        for _ in 0..4 {
            let mut wal = open(&disk).unwrap();
            if wal.last().0 as usize > model.len() {
                model.push(doubt.take().unwrap());
            }
            doubt = None;
            assert_holds(&mut wal, &model);
            for _ in 0..rng.range(1, 6) {
                let record = vec![rng.below(250) as u8 + 1; 3000];
                wal.begin_append(&batch(std::slice::from_ref(&record)))
                    .unwrap();
                if rng.chance(1, 3) {
                    doubt = Some(record);
                    break;
                }
                clock.advance(1_000_000);
                wal.poll_append().unwrap().unwrap();
                model.push(record);
            }
            disk.crash();
        }
    }
}

#[test]
fn the_log_says_its_appends_wait_for_a_shared_full_flush_when_its_directory_does() {
    let (disk, _clock) = sim(1);
    assert!(!open(&disk).unwrap().shares_full_flushes());
    let (disk, _clock) = sim(2);
    disk.set_shared_full_flush(true);
    assert!(open(&disk).unwrap().shares_full_flushes());
}

#[test]
fn a_wait_ends_once_the_append_is_durable() {
    let root = std::env::temp_dir().join(format!("zr-wal-wait-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let opts = StdOptions {
        sync: SyncMode::Os,
        uring: true,
        ..StdOptions::default()
    };
    let dir: Arc<dyn Dir> = StdDir::open(&root, opts).unwrap();
    let cfg = WalConfig {
        segment_size: 64 * 1024,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(dir, cfg).unwrap();
    for i in 0..3u8 {
        wal.begin_append(&batch(&[vec![i; 100]])).unwrap();
        let start = std::time::Instant::now();
        let result = loop {
            wal.wait_append(std::time::Duration::from_secs(10));
            if let Some(result) = wal.poll_append() {
                break result;
            }
            assert!(start.elapsed() < std::time::Duration::from_secs(10));
        };
        assert_eq!(result.unwrap(), Lsn(u64::from(i) + 1));
        // Nothing but the log can wake this thread, so a wait that only
        // slept would have taken its ten seconds.
        let waited = start.elapsed();
        assert!(
            waited < std::time::Duration::from_secs(5),
            "waited {waited:?}"
        );
    }
    drop(wal);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn works_on_a_real_directory() {
    let root = std::env::temp_dir().join(format!("zr-wal-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let opts = StdOptions {
        sync: SyncMode::Os,
        uring: true,
        ..StdOptions::default()
    };
    let dir: Arc<dyn Dir> = StdDir::open(&root, opts).unwrap();
    let cfg = WalConfig {
        segment_size: 64 * 1024,
        ..WalConfig::default()
    };
    let mut wal = Wal::open(dir.clone(), cfg.clone()).unwrap();
    let mut rng = Rng::new(5);
    let mut model = Vec::new();
    let wait = |wal: &mut Wal| loop {
        if let Some(r) = wal.poll_append() {
            return r;
        }
        std::thread::yield_now();
    };
    for _ in 0..400 {
        let b = random_batch(&mut rng);
        wal.begin_append(&batch(&b)).unwrap();
        wait(&mut wal).unwrap();
        model.extend(b);
    }
    assert!(wal.segments() > 3);
    assert_holds(&mut wal, &model);

    // Followed from another thread while the writer carries on.
    let mut reader = wal.reader().unwrap();
    let total = model.len() as u64 + 200;
    let follower = std::thread::spawn(move || {
        let mut next = Lsn(1);
        let mut bytes = 0usize;
        while next.0 <= total {
            next = reader
                .read(next, 64, &mut |_, p| {
                    bytes += p.len();
                    Ok(())
                })
                .unwrap();
            std::thread::yield_now();
        }
        bytes
    });
    for i in 0..200u32 {
        let record = i.to_le_bytes().repeat(20);
        wal.begin_append(&batch(std::slice::from_ref(&record)))
            .unwrap();
        wait(&mut wal).unwrap();
        model.push(record);
    }
    let bytes = follower.join().unwrap();
    assert_eq!(bytes, model.iter().map(|r| r.len()).sum::<usize>());

    drop(wal);
    let mut wal = Wal::open(dir, cfg).unwrap();
    assert_holds(&mut wal, &model);
    drop(wal);
    std::fs::remove_dir_all(&root).unwrap();
}

// ---- a batch header across a sector boundary

const FIRST_SEGMENT: &str = "0000000001.seg";

/// Writes two or three batches, the second of which has its header start on
/// the last byte of the first sector: 64 bytes of segment header, 48 of
/// batch header and 4 of length leave 395 bytes for a record that ends the
/// first batch at offset 511. The log is written unpadded, as logs were
/// before their batches were padded to the write unit (D502), which is the
/// layout these tests damage; such a log is still read.
fn across_a_boundary(disk: &SimDisk, clock: &SimClock, third: bool) {
    disk.set_write_unit(1);
    let mut wal = open(disk).unwrap();
    append(&mut wal, clock, &[vec![7u8; 395]]).unwrap();
    append(&mut wal, clock, &[b"second".to_vec()]).unwrap();
    if third {
        assert_eq!(
            append(&mut wal, clock, &[b"third".to_vec()]).unwrap(),
            Lsn(3)
        );
    }
    drop(wal);
    assert_eq!(
        &disk.read_file("wal", FIRST_SEGMENT).unwrap()[511..515],
        b"ZRB3"
    );
}

/// Sets bytes of the first segment to zero, as a sector a write never
/// reached would be.
fn zero(disk: &SimDisk, range: std::ops::Range<u64>) {
    let content = disk.read_file("wal", FIRST_SEGMENT).unwrap();
    for at in range {
        let byte = content[at as usize];
        if byte != 0 {
            assert!(disk.corrupt("wal", FIRST_SEGMENT, at, byte));
        }
    }
}

#[test]
fn damage_that_zeroes_the_first_part_of_a_header_in_the_middle_is_reported() {
    let (disk, clock) = sim(7);
    across_a_boundary(&disk, &clock, true);
    zero(&disk, 511..512);
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
}

#[test]
fn damage_that_zeroes_the_length_of_a_header_in_the_middle_is_reported() {
    let (disk, clock) = sim(7);
    across_a_boundary(&disk, &clock, true);
    // The second sector's part of the header holds the body length.
    zero(&disk, 512..559);
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
}

#[test]
fn a_last_header_torn_at_a_sector_boundary_is_cut_off_either_way() {
    // The first sector of the write was not written, or the second was.
    for unwritten in [511..512, 512..569] {
        let (disk, clock) = sim(7);
        across_a_boundary(&disk, &clock, false);
        zero(&disk, unwritten.clone());
        let mut wal = open(&disk).unwrap_or_else(|e| panic!("{unwritten:?}: {e:?}"));
        assert_eq!(wal.last(), Lsn(1), "{unwritten:?}");
        assert_eq!(
            replay(&mut wal, Lsn(1)).unwrap(),
            vec![(Lsn(1), vec![7u8; 395])]
        );
        assert_eq!(
            append(&mut wal, &clock, &[b"again".to_vec()]).unwrap(),
            Lsn(2)
        );
    }
}

/// Three batches in the first segment, the second starting at offset 512,
/// the start of the second sector, and the third at 1148. The log is
/// written unpadded, as in [`across_a_boundary`].
fn three_batches(disk: &SimDisk, clock: &SimClock) {
    disk.set_write_unit(1);
    let mut wal = open(disk).unwrap();
    append(&mut wal, clock, &[vec![7u8; 396]]).unwrap();
    append(&mut wal, clock, &[vec![8u8; 584]]).unwrap();
    assert_eq!(
        append(&mut wal, clock, &[b"third".to_vec()]).unwrap(),
        Lsn(3)
    );
    drop(wal);
    let content = disk.read_file("wal", FIRST_SEGMENT).unwrap();
    assert_eq!(&content[512..516], b"ZRB3");
    assert_eq!(&content[1148..1152], b"ZRB3");
}

#[test]
fn a_lost_sector_in_the_middle_of_the_log_is_reported_and_not_taken_for_its_end() {
    let (disk, clock) = sim(7);
    three_batches(&disk, &clock);
    // The header of the second batch and the start of its body.
    zero(&disk, 512..1024);
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
    // Nothing was cut off or wiped: the third batch is still there.
    assert_eq!(
        &disk.read_file("wal", FIRST_SEGMENT).unwrap()[1148..1152],
        b"ZRB3"
    );
}

#[test]
fn a_lost_first_sector_of_the_last_segment_is_reported_and_the_segment_kept() {
    let (disk, clock) = sim(7);
    three_batches(&disk, &clock);
    // The segment header and the whole first batch.
    zero(&disk, 0..512);
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
    // The segment was not removed, and its other batches are still there.
    let content = disk
        .read_file("wal", FIRST_SEGMENT)
        .expect("the segment was removed");
    assert_eq!(&content[512..516], b"ZRB3");
    assert_eq!(&content[1148..1152], b"ZRB3");
}

#[test]
fn a_last_batch_lost_whole_is_still_the_end_of_the_log() {
    let (disk, clock) = sim(7);
    three_batches(&disk, &clock);
    // The third batch is all that the third sector holds, as when its write
    // never reached the disk.
    zero(&disk, 1148..1536);
    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(2));
    assert_eq!(
        append(&mut wal, &clock, &[b"again".to_vec()]).unwrap(),
        Lsn(3)
    );
}

/// Every name in the log's directory, segments or not.
fn all_names(disk: &SimDisk) -> Vec<String> {
    let mut names = disk.dir("wal").list().unwrap();
    names.sort();
    names
}

fn closed_is_durable(disk: &SimDisk) -> bool {
    disk.durable_names("wal").iter().any(|n| n == "closed")
}

/// Fills `n` records of 1,200 bytes: three fill a segment.
fn fill(wal: &mut Wal, clock: &SimClock, model: &mut Vec<Vec<u8>>, n: usize) {
    for _ in 0..n {
        let record = vec![model.len() as u8 + 1; 1200];
        let last = append(wal, clock, std::slice::from_ref(&record)).unwrap();
        model.push(record);
        assert_eq!(last, Lsn(model.len() as u64));
    }
}

#[test]
fn a_log_closed_in_order_opens_without_writing_or_syncing_and_its_first_append_removes_the_close_record()
 {
    let (disk, clock) = sim(60);
    let mut wal = open(&disk).unwrap();
    let mut model = Vec::new();
    // Segment 2 holds the last two records, and segment 3 is prepared.
    fill(&mut wal, &clock, &mut model, 5);
    wal.close().unwrap();
    drop(wal);
    let names = all_names(&disk);

    let before = disk.stats_in("wal");
    let mut wal = open(&disk).unwrap();
    let after = disk.stats_in("wal");
    assert_eq!(
        (after.writes, after.syncs),
        (before.writes, before.syncs),
        "the open after a close in order wrote or synced a file"
    );
    assert_eq!(
        all_names(&disk),
        names,
        "the segment prepared before the close, or the record of the close, was not kept as it \
         was"
    );
    assert_holds(&mut wal, &model);

    // The log goes on as before, onto the segment that was kept, and the
    // record of the close is gone.
    fill(&mut wal, &clock, &mut model, 1);
    assert!(!closed_is_durable(&disk) && !all_names(&disk).iter().any(|n| n == "closed"));
    fill(&mut wal, &clock, &mut model, 6);
    assert_holds(&mut wal, &model);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
}

#[test]
fn an_empty_log_closed_in_order_opens_without_writing_or_syncing() {
    let (disk, clock) = sim(66);
    let mut wal = open(&disk).unwrap();
    wal.close().unwrap();
    drop(wal);
    let names = all_names(&disk);
    let before = disk.stats_in("wal");
    let mut wal = open(&disk).unwrap();
    let after = disk.stats_in("wal");
    assert_eq!(
        (after.writes, after.syncs),
        (before.writes, before.syncs),
        "the open of an empty log closed in order wrote or synced a file"
    );
    assert_eq!(all_names(&disk), names);
    assert_eq!((wal.last(), wal.first()), (Lsn::ZERO, Lsn(1)));
    let mut model = Vec::new();
    fill(&mut wal, &clock, &mut model, 7);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
}

#[test]
fn a_close_is_durable_and_its_record_is_gone_before_anything_is_appended() {
    let (disk, clock) = sim(61);
    let mut wal = open(&disk).unwrap();
    let mut model = Vec::new();
    fill(&mut wal, &clock, &mut model, 4);
    wal.close().unwrap();
    assert!(closed_is_durable(&disk), "the close was not made durable");
    assert!(matches!(
        wal.begin_append(&batch(&[b"late".to_vec()])),
        Err(LogError::Stopped)
    ));
    drop(wal);

    let mut wal = open(&disk).unwrap();
    fill(&mut wal, &clock, &mut model, 1);
    assert!(
        !closed_is_durable(&disk),
        "the record of the close outlived the first append"
    );
    fill(&mut wal, &clock, &mut model, 1);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
}

#[test]
fn a_close_is_refused_while_an_append_is_in_flight_and_once_the_log_stopped() {
    let (disk, clock) = sim(62);
    let mut wal = open(&disk).unwrap();
    let mut model = Vec::new();
    fill(&mut wal, &clock, &mut model, 2);
    wal.begin_append(&batch(&[b"flying".to_vec()])).unwrap();
    assert!(matches!(wal.close(), Err(LogError::Busy)));
    let last = loop {
        if let Some(result) = wal.poll_append() {
            break result.unwrap();
        }
        clock.advance(25_000);
    };
    assert_eq!(last, Lsn(3));
    wal.close().unwrap();
    assert!(matches!(wal.close(), Err(LogError::Stopped)));

    let mut wal = open(&disk).unwrap();
    disk.fail_next_writes(1);
    assert!(append(&mut wal, &clock, &[b"lost".to_vec()]).is_err());
    assert!(wal.is_stopped());
    assert!(matches!(wal.close(), Err(LogError::Stopped)));
    drop(wal);
    assert!(
        !closed_is_durable(&disk) && !all_names(&disk).iter().any(|n| n == "closed"),
        "a log that stopped recorded a close"
    );
}

#[test]
fn a_record_of_a_close_that_does_not_describe_the_log_is_not_trusted() {
    for damage in ["stale", "flipped", "short"] {
        let (disk, clock) = sim(63);
        let mut wal = open(&disk).unwrap();
        let mut model = Vec::new();
        fill(&mut wal, &clock, &mut model, 4);
        wal.close().unwrap();
        drop(wal);
        let stale = disk
            .read_file("wal", "closed")
            .expect("the close left a record");

        let mut wal = open(&disk).unwrap();
        fill(&mut wal, &clock, &mut model, 1);
        wal.close().unwrap();
        drop(wal);
        let dir = disk.dir("wal");
        match damage {
            // The record of the earlier close, where the log was shorter.
            "stale" => {
                let mut file = dir.open("closed").unwrap();
                file.write_at(0, &stale).unwrap();
                file.sync().unwrap();
            }
            "flipped" => assert!(disk.corrupt("wal", "closed", 20, 0x01)),
            _ => {
                let mut file = dir.open("closed").unwrap();
                file.set_len(30).unwrap();
                file.sync().unwrap();
            }
        }

        let before = disk.stats_in("wal");
        let mut wal = open(&disk).unwrap();
        let after = disk.stats_in("wal");
        assert!(
            after.syncs > before.syncs + 1,
            "{damage}: the open trusted a record that does not describe the log"
        );
        assert!(!all_names(&disk).iter().any(|n| n == "closed"), "{damage}");
        assert_holds(&mut wal, &model);
        fill(&mut wal, &clock, &mut model, 4);
        disk.crash();
        let mut wal = open(&disk).unwrap();
        assert_holds(&mut wal, &model);
    }
}

/// The record a close in order leaves, of the fields given.
fn closed_record(seq: u64, tail: u64, last: u64, spare: u64) -> Vec<u8> {
    let mut b = b"ZRWALC\0\x01".to_vec();
    for field in [seq, tail, last, spare] {
        b.extend_from_slice(&field.to_le_bytes());
    }
    let crc = zr_base::crc32c(&b);
    b.extend_from_slice(&crc.to_le_bytes());
    b
}

/// Writes `bytes` as a new file of the log's directory, durably.
fn put(disk: &SimDisk, name: &str, bytes: &[u8]) {
    let dir = disk.dir("wal");
    let mut file = dir.create(name).unwrap();
    file.write_at(0, bytes).unwrap();
    file.sync().unwrap();
    dir.sync().unwrap();
}

#[test]
fn a_record_of_a_close_naming_the_last_segment_there_is_is_not_trusted() {
    // Found by fuzzing, from an input of 104 bytes: a directory that holds a
    // prepared segment 2 and a record of a close whose fields, its sound
    // checksum aside, are all u64::MAX. Asking whether segment 2 was the
    // one prepared after the last added one to the sequence number named,
    // which overflowed.
    let (disk, clock) = sim(64);
    put(&disk, "0000000002.seg", &[0; SEGMENT as usize]);
    put(
        &disk,
        "closed",
        &closed_record(u64::MAX, u64::MAX, u64::MAX, u64::MAX),
    );
    let mut wal = open(&disk).unwrap();
    assert!(!all_names(&disk).iter().any(|n| n == "closed"));
    let mut model = Vec::new();
    assert_holds(&mut wal, &model);
    fill(&mut wal, &clock, &mut model, 3);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
}

#[test]
fn a_record_of_a_close_naming_the_last_position_there_is_is_not_trusted() {
    // The record of a real close, but for the position of the last record:
    // the last there is, which has no position after it to compare with the
    // end of the log.
    let (disk, clock) = sim(65);
    let mut wal = open(&disk).unwrap();
    let mut model = Vec::new();
    fill(&mut wal, &clock, &mut model, 3);
    wal.close().unwrap();
    drop(wal);
    let record = disk.read_file("wal", "closed").unwrap();
    let field = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().unwrap());
    let forged = closed_record(field(8), field(16), u64::MAX, field(32));
    disk.dir("wal").remove("closed").unwrap();
    put(&disk, "closed", &forged);
    let mut wal = open(&disk).unwrap();
    assert!(!all_names(&disk).iter().any(|n| n == "closed"));
    assert_holds(&mut wal, &model);
    fill(&mut wal, &clock, &mut model, 3);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
}

/// Rounds that end in a close in order, a close and then a crash, a crash
/// while a batch is on its way, or a drop without a close, in any mix and
/// with or without failing writes and syncs.
fn close_or_crash_run(seed: u64, faults: Option<Faults>) {
    let (disk, clock) = sim(seed);
    let mut rng = Rng::new(seed ^ 0x5bd1_e995);
    let mut model: Vec<Vec<u8>> = Vec::new();
    let mut in_doubt: Vec<Vec<u8>> = Vec::new();
    for round in 0..8 {
        disk.set_faults(Faults::default());
        let mut wal = open(&disk).unwrap_or_else(|e| panic!("seed {seed}: open failed: {e}"));
        let last = wal.last().0 as usize;
        assert!(
            last == model.len() || last == model.len() + in_doubt.len(),
            "seed {seed} round {round}: {last} records, {} acknowledged, {} in doubt",
            model.len(),
            in_doubt.len()
        );
        if last > model.len() {
            model.append(&mut in_doubt);
        }
        in_doubt.clear();
        assert_holds(&mut wal, &model);
        if rng.chance(1, 4) {
            let keep = Lsn(rng.below(model.len() as u64 + 2));
            wal.release_before(keep).unwrap();
        }
        if let Some(f) = &faults {
            disk.set_faults(f.clone());
        }
        let mut stopped = false;
        for _ in 0..rng.below(30) {
            let b = random_batch(&mut rng);
            match append(&mut wal, &clock, &b) {
                Ok(last) => {
                    model.extend(b);
                    assert_eq!(last, Lsn(model.len() as u64), "seed {seed}");
                }
                Err(_) => {
                    assert!(wal.is_stopped(), "seed {seed}");
                    in_doubt = b;
                    stopped = true;
                    break;
                }
            }
        }
        match rng.below(4) {
            0 => {
                let closed = wal.close();
                assert!(
                    stopped == closed.is_err() || faults.is_some(),
                    "seed {seed}: {closed:?}"
                );
            }
            1 => {
                let _ = wal.close();
                disk.crash();
            }
            2 => {
                if !stopped {
                    // Power goes while a batch is on its way. A batch the log
                    // turned down may have reached the disk in part too.
                    let b = random_batch(&mut rng);
                    let _ = wal.begin_append(&batch(&b));
                    clock.advance(rng.below(300_000));
                    in_doubt = b;
                }
                disk.crash();
            }
            _ => {}
        }
        drop(wal);
    }
}

#[test]
fn acknowledged_records_survive_any_mix_of_closes_and_crashes() {
    for seed in 0..300 {
        close_or_crash_run(5_000 + seed, None);
    }
}

#[test]
fn acknowledged_records_survive_closes_and_crashes_with_failing_writes_and_syncs() {
    for seed in 0..300 {
        let faults = Faults {
            sync_fail: (1, 30),
            write_fail: (1, 30),
            ..Faults::default()
        };
        close_or_crash_run(6_000 + seed, Some(faults));
    }
}

/// A directory whose preparation of some files waits until they are let go,
/// or fails, as that of a slow or failing disk does.
struct SlowDir {
    inner: Arc<dyn Dir>,
    /// Names whose preparation waits.
    held: HeldNames,
    /// How many preparations are still to fail.
    failing: Arc<Mutex<u32>>,
}

struct Held {
    dir: Arc<dyn Dir>,
    name: String,
    len: u64,
    held: HeldNames,
    started: Option<Box<dyn Pending>>,
}

impl Pending for Held {
    fn poll(&mut self) -> Option<io::Result<()>> {
        if self.started.is_none() {
            if self.held.lock().unwrap().contains(&self.name) {
                return None;
            }
            self.started = Some(self.dir.begin_prepare(&self.name, self.len));
        }
        self.started.as_mut()?.poll()
    }

    fn wait(&mut self, timeout: Duration) {
        if let Some(started) = &mut self.started {
            started.wait(timeout);
        }
    }
}

impl Dir for SlowDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.open(name)
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.inner.create(name)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }
    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        let mut failing = self.failing.lock().unwrap();
        if *failing > 0 {
            *failing -= 1;
            return Box::new(Ready(Some(Err(io::Error::other(
                "the disk could not prepare the file",
            )))));
        }
        Box::new(Held {
            dir: self.inner.clone(),
            name: name.to_string(),
            len,
            held: self.held.clone(),
            started: None,
        })
    }

    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
}

/// Names whose preparation waits, shared with a [`SlowDir`].
type HeldNames = Arc<Mutex<HashSet<String>>>;

/// Opens the log in a [`SlowDir`] whose preparation of `held` waits.
fn open_slow(disk: &SimDisk, held: &[&str]) -> (Wal, HeldNames, Arc<Mutex<u32>>) {
    let held = Arc::new(Mutex::new(held.iter().map(|n| n.to_string()).collect()));
    let failing = Arc::new(Mutex::new(0));
    let dir = SlowDir {
        inner: disk.dir("wal"),
        held: held.clone(),
        failing: failing.clone(),
    };
    let wal = Wal::open(
        Arc::new(dir),
        WalConfig {
            segment_size: SEGMENT,
            ..WalConfig::default()
        },
    )
    .unwrap();
    (wal, held, failing)
}

#[test]
fn a_roll_waits_for_the_next_segment_without_holding_the_thread() {
    let (disk, clock) = sim(64);
    // The preparation of segment 2, begun at the open, waits.
    let (mut wal, held, _) = open_slow(&disk, &["0000000002.seg"]);
    let mut model = Vec::new();
    fill(&mut wal, &clock, &mut model, 3);

    // Lets the segment go after a while whatever happens, so that a log
    // that waits for it on the caller's thread is seen to, and does not
    // wait for ever.
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let watchdog = {
        let held = held.clone();
        std::thread::spawn(move || {
            let _ = release_rx.recv_timeout(Duration::from_secs(30));
            held.lock().unwrap().clear();
        })
    };
    let start = Instant::now();
    wal.begin_append(&batch(&[vec![4u8; 1200]])).unwrap();
    let took = start.elapsed();
    assert!(
        took < Duration::from_secs(10),
        "the roll held the caller's thread for {took:?} while the next segment was prepared"
    );
    for _ in 0..20 {
        assert!(
            wal.poll_append().is_none(),
            "the batch was done before its segment was ready"
        );
        wal.wait_append(Duration::from_millis(1));
        clock.advance(25_000);
    }
    held.lock().unwrap().clear();
    let _ = release_tx.send(());
    let last = loop {
        if let Some(result) = wal.poll_append() {
            break result.unwrap();
        }
        wal.wait_append(Duration::from_millis(1));
        clock.advance(25_000);
    };
    model.push(vec![4u8; 1200]);
    assert_eq!(last, Lsn(4));
    assert_eq!(wal.segments(), 2);
    assert_holds(&mut wal, &model);
    fill(&mut wal, &clock, &mut model, 5);
    assert_holds(&mut wal, &model);
    disk.crash();
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
    watchdog.join().unwrap();
}

#[test]
fn a_segment_that_cannot_be_prepared_twice_stops_the_log() {
    let (disk, clock) = sim(65);
    let (mut wal, _, failing) = open_slow(&disk, &[]);
    let mut model = Vec::new();
    // The fourth record moves on to segment 2, prepared at the open, and the
    // preparation of segment 3 fails then.
    fill(&mut wal, &clock, &mut model, 3);
    *failing.lock().unwrap() = 2;
    fill(&mut wal, &clock, &mut model, 3);
    assert!(!wal.is_stopped());
    // The seventh needs segment 3: it is tried once more, fails again, and
    // that is reported.
    let result = wal.begin_append(&batch(&[vec![7u8; 1200]])).and_then(|()| {
        loop {
            if let Some(result) = wal.poll_append() {
                break result.map(|_| ());
            }
            clock.advance(25_000);
        }
    });
    assert!(
        matches!(result, Err(LogError::Io(_))),
        "a segment that could not be prepared twice was not reported: {result:?}"
    );
    assert!(wal.is_stopped());
    assert_eq!(*failing.lock().unwrap(), 0);
    drop(wal);
    let mut wal = open(&disk).unwrap();
    assert_holds(&mut wal, &model);
}

/// The position and the text of the damage `result` reports.
fn corrupt_at<T: std::fmt::Debug>(result: Result<T, LogError>) -> (Lsn, String) {
    match result {
        Err(LogError::Corrupt { lsn, detail }) => (lsn, detail),
        other => panic!("expected damage, got {other:?}"),
    }
}

#[test]
fn no_record_of_a_batch_whose_body_is_damaged_is_handed_out() {
    // Batches of three records each, over more than three segments.
    let (disk, clock) = sim(23);
    let mut wal = open(&disk).unwrap();
    let payload = |lsn: u64| format!("{lsn:0100}").into_bytes();
    let mut lsn = 0;
    for _ in 0..100 {
        let three: Vec<Vec<u8>> = (lsn + 1..=lsn + 3).map(payload).collect();
        lsn = append(&mut wal, &clock, &three).unwrap().0;
    }
    drop(wal);
    disk.dir("wal").sync().unwrap();
    let names = segment_names(&disk);
    assert!(names.len() >= 3, "{names:?}");
    // The second batch of the first segment, records 4 to 6: a bit flipped
    // in the body, inside its second record.
    let bytes = disk.read_file("wal", &names[0]).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let first = 64;
    assert_eq!(&bytes[first..first + 4], b"ZRB3");
    assert_eq!(u32_at(first + 4), 3);
    let second = first + 48 + u32_at(first + 32) as usize + (u32_at(first + 40) >> 16) as usize;
    assert_eq!(&bytes[second..second + 4], b"ZRB3");
    assert_eq!((u32_at(second + 4), u64_le(&bytes, second + 8)), (3, 4));
    assert!(disk.corrupt("wal", &names[0], (second + 48 + 110) as u64, 0x01));

    let mut wal = open(&disk).unwrap();
    assert_eq!(wal.last(), Lsn(300), "the end of the log is intact");
    let damage = (Lsn(4), "batch body fails its checksum".to_string());
    let before: Vec<(Lsn, Vec<u8>)> = (1..=3).map(|n| (Lsn(n), payload(n))).collect();
    let mut got = Vec::new();
    let replayed = wal.replay(Lsn(1), &mut |lsn, p| {
        got.push((lsn, p.to_vec()));
        Ok(())
    });
    assert_eq!(got, before);
    assert_eq!(corrupt_at(replayed), damage);
    let mut reader = wal.reader().unwrap();
    for from in 1..=6 {
        let mut got = Vec::new();
        let read = reader.read(Lsn(from), usize::MAX, &mut |lsn, p| {
            got.push((lsn, p.to_vec()));
            Ok(())
        });
        // Every record before the batch, and none of it.
        let want: Vec<(Lsn, Vec<u8>)> = before
            .iter()
            .filter(|(lsn, _)| lsn.0 >= from)
            .cloned()
            .collect();
        assert_eq!(got, want, "read from {from}");
        assert_eq!(corrupt_at(read), damage, "read from {from}");
    }
}

fn u64_le(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
