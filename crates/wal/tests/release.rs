//! Releasing the log when the calls it makes fail.
//!
//! A release removes whole segments, oldest first. Whether a removal is on
//! disk is known only after the directory was synced, and a sync of the
//! directory can fail: each removal it covered is then kept or forgotten on
//! its own, and no later sync says which. Whatever fails and whatever crash
//! follows, the log opens afterwards, it holds every acknowledged record
//! from its first on, and it starts no later than it was asked to.
//!
//! The log does it by emptying a segment, and syncing its file, before it
//! removes it: a segment whose removal is forgotten comes back empty, and
//! the open takes files without a byte below the log's segments for what a
//! release left behind.

use zr_base::Rng;
use zr_core::{Log, LogError, LogReader, Lsn, Records};
use zr_io::{SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

/// Small segments: four of the records below fill one, each in a batch
/// padded to a write unit of the simulated disk, 4 KiB.
const SMALL: u64 = 4 * 4096;

const SECRET: u64 = 0x3d1f_86a2_c07b_e954;

const DIR: &str = "wal";

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open(disk: &SimDisk) -> Result<Wal, LogError> {
    Wal::open_with_secret(
        disk.dir(DIR),
        WalConfig {
            segment_size: SMALL,
            ..WalConfig::default()
        },
        LogSecret::new(SECRET),
    )
}

/// The name of segment `seq` in the directory.
fn name(seq: u64) -> String {
    format!("{seq:010}.seg")
}

/// The record at `position`.
fn record(position: u64) -> Vec<u8> {
    vec![(position % 251) as u8; 900]
}

/// Appends the record after the `count` there are, in a batch of its own.
fn append_next(wal: &mut Wal, clock: &SimClock, count: &mut u64) -> Result<Lsn, LogError> {
    let payload = record(*count + 1);
    let mut records = Records::new();
    records.push(&payload);
    wal.begin_append(&records)?;
    let lsn = loop {
        if let Some(result) = wal.poll_append() {
            break result?;
        }
        clock.advance(25_000);
    };
    *count += 1;
    Ok(lsn)
}

/// A log of `records` records in at least five segments.
fn filled(disk: &SimDisk, clock: &SimClock, records: u64) -> (Wal, u64) {
    let mut wal = open(disk).unwrap();
    let mut count = 0;
    while count < records {
        append_next(&mut wal, clock, &mut count).unwrap();
    }
    assert!(wal.segments() >= 5, "{} segments", wal.segments());
    (wal, count)
}

/// Checks that every record of the log, from its first to the one at
/// `last`, can be read and is the one that was appended there.
fn holds(wal: &Wal, last: u64) -> Result<(), String> {
    let mut reader: Box<dyn LogReader> = wal.reader().map_err(|e| format!("{e:?}"))?;
    let mut at = wal.first();
    while at.0 <= last {
        let mut read = Vec::new();
        let next = reader
            .read(at, 4, &mut |lsn, payload| {
                read.push((lsn, payload.to_vec()));
                Ok(())
            })
            .map_err(|e| format!("reading from {at:?}: {e:?}"))?;
        if next <= at {
            return Err(format!("nothing read at {at:?}"));
        }
        for (lsn, payload) in read {
            if payload != record(lsn.0) {
                return Err(format!("the record at {lsn:?} is not the one appended"));
            }
        }
        at = next;
    }
    Ok(())
}

/// Opens the log and checks what holds after any crash: it opens, it starts
/// no later than `asked`, the position a release was last asked for, and
/// every one of the `acknowledged` records from its first on is there.
fn whole(disk: &SimDisk, acknowledged: u64, asked: Lsn) -> Result<Wal, String> {
    let wal = open(disk).map_err(|e| format!("the log does not open: {e:?}"))?;
    if wal.first() > asked {
        return Err(format!(
            "the log starts at {:?}, and was asked to keep everything from {asked:?}",
            wal.first()
        ));
    }
    if wal.last().0 < acknowledged {
        return Err(format!(
            "the log ends at {:?}, with {acknowledged} records acknowledged",
            wal.last()
        ));
    }
    holds(&wal, acknowledged)?;
    Ok(wal)
}

/// Empties the file of segment `seq` behind the log's back, durably.
fn empty(disk: &SimDisk, seq: u64) {
    let mut file = disk.dir(DIR).open(&name(seq)).unwrap();
    file.set_len(0).unwrap();
    file.sync().unwrap();
}

#[test]
fn a_crash_after_a_release_whose_directory_sync_failed_leaves_a_log_that_opens() {
    let mut broken = Vec::new();
    for seed in 0..300 {
        let (disk, clock) = sim(seed);
        let (mut wal, mut count) = filled(&disk, &clock, 22);
        // Several segments go in one call, and the sync of the directory
        // that follows them fails.
        let asked = Lsn(count - 5);
        disk.fail_next_dir_syncs_in(DIR, 1);
        assert!(wal.release_before(asked).is_err(), "seed {seed}");
        // The log goes on.
        for _ in 0..3 {
            append_next(&mut wal, &clock, &mut count).unwrap();
        }
        drop(wal);
        disk.crash();
        if let Err(why) = whole(&disk, count, asked) {
            broken.push((seed, why));
        }
    }
    assert!(
        broken.is_empty(),
        "{} of 300 seeds, the first: {:?}",
        broken.len(),
        broken.first()
    );
}

#[test]
fn a_release_after_the_process_stopped_on_a_failed_directory_sync_leaves_a_log_that_opens() {
    let mut broken = Vec::new();
    for seed in 0..300 {
        let (disk, clock) = sim(seed);
        let (mut wal, mut count) = filled(&disk, &clock, 22);
        // One segment goes, and the sync of the directory that follows it
        // fails.
        disk.fail_next_dir_syncs_in(DIR, 1);
        let mut asked = Lsn(1);
        loop {
            asked = Lsn(asked.0 + 1);
            assert!(asked.0 < count, "seed {seed}: nothing was released");
            if wal.release_before(asked).is_err() {
                break;
            }
        }
        // The process stops and another starts. The machine stays up, so
        // the new process sees the directory as the old one left it, and
        // nothing tells it that a sync failed.
        drop(wal);
        disk.crash_process();
        let mut wal = match open(&disk) {
            Ok(wal) => wal,
            Err(e) => {
                broken.push((seed, format!("after the process stopped: {e:?}")));
                continue;
            }
        };
        // It releases more, and every call it makes succeeds.
        asked = Lsn(count - 5);
        wal.release_before(asked).unwrap();
        for _ in 0..3 {
            append_next(&mut wal, &clock, &mut count).unwrap();
        }
        drop(wal);
        disk.crash();
        if let Err(why) = whole(&disk, count, asked) {
            broken.push((seed, why));
        }
    }
    assert!(
        broken.is_empty(),
        "{} of 300 seeds, the first: {:?}",
        broken.len(),
        broken.first()
    );
}

#[test]
fn a_release_stops_when_the_sync_of_an_emptied_segment_fails_and_makes_no_call_after_it() {
    let mut broken = Vec::new();
    for seed in 0..200 {
        let (disk, clock) = sim(seed);
        let (mut wal, mut count) = filled(&disk, &clock, 22);
        let asked = Lsn(count - 5);
        let segments = wal.segments();
        disk.fail_next_syncs_in(DIR, 1);
        assert!(wal.release_before(asked).is_err(), "seed {seed}");
        // The segment whose sync failed is out of the log and its file is
        // still there. The segments after it were to go as well, and stay.
        assert_eq!(wal.segments(), segments - 1, "seed {seed}");
        assert!(disk.dir(DIR).exists(&name(1)).unwrap(), "seed {seed}");
        // Asked again, the log makes no call: the sync that failed is not
        // tried again, and no other segment is touched.
        let calls = disk.stats_in(DIR);
        assert!(wal.release_before(asked).is_err(), "seed {seed}");
        assert_eq!(disk.stats_in(DIR), calls, "seed {seed}");
        assert_eq!(wal.segments(), segments - 1, "seed {seed}");
        holds(&wal, count).unwrap();
        // The log goes on.
        for _ in 0..3 {
            append_next(&mut wal, &clock, &mut count).unwrap();
        }
        drop(wal);
        if seed % 2 == 0 {
            // The machine stays up, and the next process releases what the
            // first could not: the open has emptied the segment again.
            disk.crash_process();
            let mut wal = match whole(&disk, count, asked) {
                Ok(wal) => wal,
                Err(why) => {
                    broken.push((seed, why));
                    continue;
                }
            };
            assert!(!disk.dir(DIR).exists(&name(1)).unwrap(), "seed {seed}");
            wal.release_before(asked).unwrap();
            assert!(wal.segments() < segments - 1, "seed {seed}");
            for _ in 0..2 {
                append_next(&mut wal, &clock, &mut count).unwrap();
            }
        }
        disk.crash();
        if let Err(why) = whole(&disk, count, asked) {
            broken.push((seed, why));
        }
    }
    assert!(
        broken.is_empty(),
        "{} of 200 seeds, the first: {:?}",
        broken.len(),
        broken.first()
    );
}

#[test]
fn a_segment_that_cannot_be_emptied_stays_whole_and_in_the_log() {
    let (disk, clock) = sim(1);
    let (mut wal, count) = filled(&disk, &clock, 22);
    let asked = Lsn(count - 5);
    let segments = wal.segments();
    disk.fail_next_set_lens_in(DIR, 1);
    assert!(wal.release_before(asked).is_err());
    assert_eq!(wal.segments(), segments);
    assert_eq!(wal.first(), Lsn(1));
    holds(&wal, count).unwrap();
    // Nothing is in doubt, so the next release does what this one could
    // not.
    wal.release_before(asked).unwrap();
    assert!(wal.segments() < segments);
    assert!(wal.first() > Lsn(1) && wal.first() <= asked);
    holds(&wal, count).unwrap();
    drop(wal);
    disk.crash();
    whole(&disk, count, asked).unwrap();
}

#[test]
fn an_emptied_segment_that_cannot_be_removed_is_removed_by_the_next_open() {
    let (disk, clock) = sim(1);
    let (mut wal, count) = filled(&disk, &clock, 22);
    let asked = Lsn(count - 5);
    let segments = wal.segments();
    disk.fail_next_removes_in(DIR, 1);
    assert!(wal.release_before(asked).is_err());
    // Out of the log, empty, and still in the directory.
    assert_eq!(wal.segments(), segments - 1);
    assert_eq!(disk.read_file(DIR, &name(1)), Some(Vec::new()));
    // The release goes on from the segment after it.
    wal.release_before(asked).unwrap();
    assert!(wal.segments() < segments - 1);
    holds(&wal, count).unwrap();
    drop(wal);
    disk.crash();
    let wal = whole(&disk, count, asked).unwrap();
    assert!(!disk.dir(DIR).exists(&name(1)).unwrap());
    drop(wal);
}

#[test]
fn a_file_without_a_byte_below_the_segments_of_a_log_is_taken_for_a_released_segment() {
    // What the rule gives up: a first segment that lost every byte, by
    // whatever means, is not reported. The log starts after it.
    let (disk, clock) = sim(1);
    let (wal, count) = filled(&disk, &clock, 22);
    drop(wal);
    empty(&disk, 1);
    let wal = open(&disk).unwrap();
    assert!(wal.first() > Lsn(1));
    holds(&wal, count).unwrap();
    assert!(!disk.dir(DIR).exists(&name(1)).unwrap());
}

#[test]
fn a_log_whose_first_segment_lost_every_byte_says_where_it_starts_and_reads_nothing_below() {
    // What keeps the rule from hiding a loss: the log says where it starts,
    // and whoever recovers from it compares that with what its snapshot
    // covers. Segment 1 held the records 1 to 4.
    let (disk, clock) = sim(1);
    let (wal, count) = filled(&disk, &clock, 22);
    assert_eq!(wal.first(), Lsn(1));
    drop(wal);
    empty(&disk, 1);
    let wal = open(&disk).unwrap();
    assert_eq!(wal.first(), Lsn(5));
    assert_eq!(wal.last(), Lsn(count));
    let mut reader: Box<dyn LogReader> = wal.reader().unwrap();
    for below in 1..5 {
        let read = reader.read(Lsn(below), 1, &mut |_, _| Ok(()));
        assert!(
            matches!(read, Err(LogError::OutOfRange(_))),
            "at {below}: {read:?}"
        );
    }
    drop(reader);
    drop(wal);
    // The next open, which finds no such file, says the same.
    let wal = open(&disk).unwrap();
    assert_eq!(wal.first(), Lsn(5));
    holds(&wal, count).unwrap();
}

#[test]
fn a_file_without_a_byte_between_segments_that_hold_records_is_reported() {
    let (disk, clock) = sim(1);
    let (wal, _) = filled(&disk, &clock, 22);
    drop(wal);
    empty(&disk, 2);
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
}

#[test]
fn a_hole_between_segments_that_hold_records_is_reported_as_before() {
    let (disk, clock) = sim(1);
    let (wal, _) = filled(&disk, &clock, 22);
    drop(wal);
    disk.dir(DIR).remove(&name(2)).unwrap();
    disk.dir(DIR).sync().unwrap();
    assert!(matches!(open(&disk), Err(LogError::Corrupt { .. })));
}

#[test]
fn a_log_that_has_stopped_releases_nothing_and_makes_no_call() {
    let (disk, clock) = sim(1);
    let (mut wal, mut count) = filled(&disk, &clock, 22);
    let asked = Lsn(count - 5);
    let segments = wal.segments();
    // An append fails, and the log stops.
    disk.fail_next_syncs_in(DIR, 1);
    assert!(append_next(&mut wal, &clock, &mut count).is_err());
    // A release writes and syncs files of the log, and nothing of a log
    // that has stopped is written or synced before it is opened again.
    let calls = disk.stats_in(DIR);
    assert!(wal.release_before(asked).is_err());
    assert_eq!(disk.stats_in(DIR), calls);
    assert_eq!(wal.segments(), segments);
    assert_eq!(wal.first(), Lsn(1));
    drop(wal);
    disk.crash();
    // Opened again, it releases as it was asked.
    let mut wal = whole(&disk, count, Lsn(1)).unwrap();
    wal.release_before(asked).unwrap();
    assert!(wal.segments() < segments);
    assert!(wal.first() > Lsn(1) && wal.first() <= asked);
    holds(&wal, count).unwrap();
}

#[test]
fn a_reader_says_where_the_log_starts_as_the_log_does_before_and_after_releases() {
    let (disk, clock) = sim(3);
    let (mut wal, count) = filled(&disk, &clock, 22);
    let mut reader = wal.reader().unwrap();
    assert_eq!(wal.first(), Lsn(1));
    assert_eq!(reader.first(), Some(Lsn(1)));
    // Released by the reader: every reader says so at once, as the log does.
    reader.release_before(Lsn(count / 2)).unwrap();
    let first = wal.first();
    assert!(first > Lsn(1) && first <= Lsn(count / 2), "{first:?}");
    assert_eq!(reader.first(), Some(first));
    assert_eq!(wal.reader().unwrap().first(), Some(first));
    // Released by the log itself.
    wal.release_before(Lsn(count - 1)).unwrap();
    assert!(wal.first() > first);
    assert_eq!(reader.first(), Some(wal.first()));
}

#[test]
fn a_reader_in_a_segment_that_is_released_under_it_never_reports_damage() {
    for seed in 0..40 {
        let (disk, clock) = sim(seed);
        let (mut wal, count) = filled(&disk, &clock, 22);
        let mut reader = wal.reader().unwrap();
        let follower = std::thread::spawn(move || {
            let mut at = Lsn(1);
            while at.0 <= count {
                match reader.read(at, 1, &mut |_, _| Ok(())) {
                    Ok(next) => at = next,
                    Err(e) => return Some(e),
                }
            }
            None
        });
        wal.release_before(Lsn(count - 5)).unwrap();
        match follower.join().unwrap() {
            None | Some(LogError::OutOfRange(_)) => {}
            Some(e) => panic!("seed {seed}: {e:?}"),
        }
    }
}

#[test]
fn releases_whose_calls_fail_and_crashes_of_both_kinds_leave_a_log_that_opens() {
    let mut broken = Vec::new();
    let mut failed = 0;
    'seeds: for seed in 0..400 {
        let (disk, clock) = sim(seed);
        let mut rng = Rng::new(seed ^ 0x51ab_07c3);
        let mut wal = open(&disk).unwrap();
        let mut count = 0;
        // The highest position a release was asked for.
        let mut asked = Lsn(1);
        for step in 0..80 {
            match rng.below(10) {
                0..=5 => {
                    append_next(&mut wal, &clock, &mut count).unwrap();
                }
                6..=8 if count > 0 => {
                    let lsn = Lsn(1 + rng.below(count));
                    if lsn > asked {
                        asked = lsn;
                    }
                    match rng.below(6) {
                        0 => disk.fail_next_dir_syncs_in(DIR, 1),
                        1 => disk.fail_next_syncs_in(DIR, 1),
                        2 => disk.fail_next_set_lens_in(DIR, 1),
                        3 => disk.fail_next_removes_in(DIR, 1),
                        _ => {}
                    }
                    if wal.release_before(lsn).is_err() {
                        failed += 1;
                    }
                    // A failure the release did not meet fails no later
                    // call.
                    disk.fail_next_dir_syncs_in(DIR, 0);
                    disk.fail_next_syncs_in(DIR, 0);
                    disk.fail_next_set_lens_in(DIR, 0);
                    disk.fail_next_removes_in(DIR, 0);
                    let seen = if wal.first() > asked {
                        Err(format!(
                            "the log starts at {:?}, and was asked to keep everything from {asked:?}",
                            wal.first()
                        ))
                    } else {
                        holds(&wal, count)
                    };
                    if let Err(why) = seen {
                        broken.push((seed, format!("step {step}: {why}")));
                        continue 'seeds;
                    }
                }
                _ => {
                    drop(wal);
                    if rng.chance(1, 2) {
                        disk.crash_process();
                    } else {
                        disk.crash();
                    }
                    wal = match whole(&disk, count, asked) {
                        Ok(wal) => wal,
                        Err(why) => {
                            broken.push((seed, format!("step {step}: {why}")));
                            continue 'seeds;
                        }
                    };
                }
            }
        }
    }
    assert!(
        failed > 400,
        "only {failed} releases met a call that failed"
    );
    assert!(
        broken.is_empty(),
        "{} of 400 seeds, the first: {:?}",
        broken.len(),
        broken.first()
    );
}
