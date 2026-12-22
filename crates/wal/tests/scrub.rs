//! The scrub: a log read back on another thread, segment by sealed segment,
//! against its checksums and its chain, a bounded step at a time, without
//! touching the writer.
//!
//! The tests find batches in the segment files by the format the crate
//! documents, and damage them there.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use zr_base::crc32c;
use zr_core::{Log, LogError, Lsn, Records, Scrub, ScrubDamage, ScrubStep};
use zr_io::{Dir, File, IoBuf, Pending, SimClock, SimDisk};

use zero_rs_wal::{Wal, WalConfig};

/// The bytes of a segment's header, before its first batch.
const SEG_HEADER: u64 = 64;
/// The bytes of a batch header of the format the log writes.
const FRAME_HEADER: u64 = 48;
/// The most a segment reader reads ahead.
const READ_AHEAD: u64 = 256 << 10;

fn sim(seed: u64) -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    (SimDisk::new(seed, clock.clone()), clock)
}

fn open_in(dir: Arc<dyn Dir>, segment_size: u64) -> Result<Wal, LogError> {
    Wal::open(
        dir,
        WalConfig {
            segment_size,
            ..WalConfig::default()
        },
    )
}

fn append(wal: &mut Wal, clock: &SimClock, payloads: &[Vec<u8>]) -> Lsn {
    let mut r = Records::new();
    for p in payloads {
        r.push(p);
    }
    wal.begin_append(&r).expect("an append begins");
    loop {
        if let Some(result) = wal.poll_append() {
            return result.expect("an append is durable");
        }
        clock.advance(25_000);
    }
}

/// Appends batches of `records` records of `size` bytes until the log has
/// at least `segments` segments.
fn fill(wal: &mut Wal, clock: &SimClock, segments: usize, records: usize, size: usize) {
    let mut n = 0u64;
    while wal.segments() < segments {
        let payloads: Vec<Vec<u8>> = (0..records)
            .map(|i| {
                n += 1;
                let mut p = vec![(n % 251) as u8; size];
                p[..8].copy_from_slice(&(n ^ i as u64).to_le_bytes());
                p
            })
            .collect();
        append(wal, clock, &payloads);
    }
}

/// The segment files of the log, oldest first.
fn segment_names(disk: &SimDisk) -> Vec<String> {
    let mut names: Vec<String> = disk
        .dir("wal")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .collect();
    names.sort();
    names
}

fn read_file(disk: &SimDisk, name: &str, at: u64, len: usize) -> Vec<u8> {
    let file = disk.dir("wal").open(name).unwrap();
    let mut buf = vec![0u8; len];
    assert_eq!(file.read_at(at, &mut buf).unwrap(), len);
    buf
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// Steps `scrub` until it ends a pass, at most `max` steps, and gathers what
/// it found.
fn pass(scrub: &mut dyn Scrub, max_bytes: u64, max: usize) -> (ScrubStep, Vec<ScrubDamage>) {
    let mut total = ScrubStep::default();
    let mut damage = Vec::new();
    for _ in 0..max {
        let step = scrub.step(max_bytes);
        total.checked += step.checked;
        total.skipped += step.skipped;
        damage.extend(step.damage);
        if step.passed {
            total.passed = true;
            return (total, damage);
        }
    }
    panic!("no pass ended in {max} steps: {total:?} {damage:?}");
}

#[test]
fn a_bit_flipped_in_a_sealed_segment_is_found_with_its_segment_its_offset_and_both_checksums() {
    let (disk, clock) = sim(1);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 4, 4, 100);
    let names = segment_names(&disk);
    let damaged = &names[1];
    // The first batch of the second segment: its header, then its body.
    let header = read_file(&disk, damaged, SEG_HEADER, FRAME_HEADER as usize);
    let body_len = u32_at(&header, 32) as usize;
    let stored = u32_at(&header, 36);
    let at = SEG_HEADER + FRAME_HEADER + 10;
    assert!(disk.corrupt("wal", damaged, at, 0x04));
    let body = read_file(&disk, damaged, SEG_HEADER + FRAME_HEADER, body_len);
    let found = crc32c(&body);
    assert_ne!(found, stored);

    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (total, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [ScrubDamage {
            unit: damaged.clone(),
            offset: SEG_HEADER,
            why: "batch body fails its checksum".to_string(),
            expected: format!("{stored:08x}"),
            found: format!("{found:08x}"),
        }],
        "{total:?}"
    );
    assert_eq!(total.skipped, 0);
    // Found once: the next pass does not read the segment again, and finds
    // nothing new.
    let (_, again) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(again, []);
    // The scrub changed nothing: the damage is still there for a reader.
    let body = read_file(&disk, damaged, SEG_HEADER + FRAME_HEADER, body_len);
    assert_eq!(crc32c(&body), found);
}

#[test]
fn a_bit_flipped_in_the_padding_of_a_batch_in_a_sealed_segment_is_found_as_damage() {
    let (disk, clock) = sim(2);
    disk.set_write_unit(4096);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 4, 4, 100);
    let names = segment_names(&disk);
    let damaged = &names[1];
    // The first batch of the second segment, padded to the write unit: to
    // the end of the segment.
    let header = read_file(&disk, damaged, SEG_HEADER, FRAME_HEADER as usize);
    let padding = SEG_HEADER + FRAME_HEADER + u64::from(u32_at(&header, 32));
    assert!(padding < 4000, "{padding}");
    let len = (4096 - padding) as usize;
    assert_eq!(read_file(&disk, damaged, padding, len), vec![0u8; len]);
    assert!(disk.corrupt("wal", damaged, 4000, 0x10));

    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (total, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [ScrubDamage {
            unit: damaged.clone(),
            offset: SEG_HEADER,
            why: "batch padding is not zero".to_string(),
            expected: String::new(),
            found: String::new(),
        }],
        "{total:?}"
    );
    assert_eq!(total.skipped, 0);
}

#[test]
fn a_log_that_is_whole_passes_its_scrub_with_no_damage_again_and_again() {
    let (disk, clock) = sim(2);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 6, 3, 200);
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (first, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, []);
    assert_eq!(first.skipped, 0);
    // Every sealed segment holds batches, and each was read.
    let sealed = wal.segments() as u64 - 1;
    assert!(first.checked > sealed * (FRAME_HEADER + 200), "{first:?}");
    // More is appended between passes, and the next pass reads it too.
    fill(&mut wal, &clock, 8, 3, 200);
    let (second, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, []);
    assert!(second.checked > first.checked, "{first:?} {second:?}");
}

#[test]
fn a_bit_flipped_in_the_segment_being_written_is_not_read_by_the_scrub() {
    let (disk, clock) = sim(3);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 3, 2, 100);
    // The segment being written; a prepared one may follow it.
    let names = segment_names(&disk);
    let last = &names[wal.segments() - 1];
    assert!(disk.corrupt("wal", last, SEG_HEADER + FRAME_HEADER + 1, 0x01));
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, []);
}

#[test]
fn a_batch_that_does_not_continue_the_chain_is_found_with_the_hashes_it_names() {
    let (disk, clock) = sim(4);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 4, 4, 100);
    let names = segment_names(&disk);
    let damaged = &names[0];
    // A sealed segment's first batch names a parent its anchor does not
    // give. The header keeps its seal only under the log's secret, which
    // the test does not have: so the parent is left, and the anchor in the
    // segment's header is changed with the header's checksum made good.
    let mut head = read_file(&disk, damaged, 0, SEG_HEADER as usize);
    let anchor = u64::from_le_bytes(head[40..48].try_into().unwrap());
    head[40] ^= 0x10;
    let crc = crc32c(&head[..60]);
    head[60..64].copy_from_slice(&crc.to_le_bytes());
    let mut file = disk.dir("wal").open(damaged).unwrap();
    file.write_at(0, &head).unwrap();
    file.sync().unwrap();
    drop(file);
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage.len(), 1, "{damage:?}");
    let d = &damage[0];
    assert_eq!(d.unit, *damaged);
    assert_eq!(d.offset, SEG_HEADER);
    assert!(d.why.contains("does not continue the chain"), "{d:?}");
    assert_eq!(d.expected, format!("{:016x}", anchor ^ 0x10));
    assert_eq!(d.found, format!("{anchor:016x}"));
}

#[test]
fn a_segment_released_while_the_scrub_reads_it_is_skipped_and_is_not_damage() {
    let (disk, clock) = sim(5);
    let mut wal = open_in(disk.dir("wal"), 1 << 20).unwrap();
    // Batches of 64 KiB, so that a segment is more than one read ahead.
    fill(&mut wal, &clock, 4, 16, 4000);
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let first = scrub.step(1);
    assert!(!first.passed && first.damage.is_none(), "{first:?}");
    assert!(first.checked < READ_AHEAD, "{first:?}");
    // The scrub is part of the way into the first segment, and every
    // segment but the last is released under it.
    let before = wal.segments();
    wal.release_before(wal.last()).unwrap();
    assert_eq!(wal.segments(), 1, "{before} segments before");
    let (rest, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, [], "{rest:?}");
    assert!(rest.skipped >= 1, "{rest:?}");
    // The next pass has nothing sealed to read and ends at once.
    let (next, damage) = pass(&mut *scrub, 1 << 20, 10);
    assert_eq!(damage, []);
    assert_eq!(next.skipped, 0);
}

#[test]
fn segments_released_between_passes_are_passed_over_without_a_report() {
    let (disk, clock) = sim(6);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 12, 3, 200);
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, []);
    // Half the segments go, and more are written.
    let names = segment_names(&disk);
    let keep = &names[wal.segments() / 2];
    let first = read_file(&disk, keep, 16, 8);
    wal.release_before(Lsn(u64::from_le_bytes(first.try_into().unwrap())))
        .unwrap();
    fill(&mut wal, &clock, 10, 3, 200);
    let (total, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(damage, [], "{total:?}");
    assert_eq!(total.skipped, 0, "{total:?}");
}

#[test]
fn a_log_with_nothing_sealed_ends_each_pass_at_once_having_read_nothing() {
    let (disk, clock) = sim(7);
    let mut wal = open_in(disk.dir("wal"), 1 << 20).unwrap();
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let step = scrub.step(1 << 20);
    assert!(step.passed, "{step:?}");
    assert_eq!(step.damage, None);
    append(&mut wal, &clock, &[vec![1u8; 10]]);
    let (total, damage) = pass(&mut *scrub, 1 << 20, 10);
    assert_eq!(damage, []);
    assert!(total.checked <= SEG_HEADER, "{total:?}");
}

/// A directory whose files count the bytes read from them.
struct Counting {
    inner: Arc<dyn Dir>,
    read: Arc<AtomicU64>,
}

impl Counting {
    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(CountingFile {
            inner,
            read: self.read.clone(),
        })
    }
}

impl Dir for Counting {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.create(name)?))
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
        Ok(Arc::new(Counting {
            inner: self.inner.subdir(name)?,
            read: self.read.clone(),
        }))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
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

struct CountingFile {
    inner: Box<dyn File>,
    read: Arc<AtomicU64>,
}

impl File for CountingFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read_at(offset, buf)?;
        self.read.fetch_add(n as u64, Ordering::SeqCst);
        Ok(n)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

#[test]
fn a_step_reads_and_checks_at_most_its_bytes_and_one_batch_more() {
    const STEP: u64 = 100 << 10;
    let (disk, clock) = sim(8);
    // Unpadded, so that a batch is its header and its records: the bound
    // below counts no padding.
    disk.set_write_unit(1);
    let read = Arc::new(AtomicU64::new(0));
    let dir: Arc<dyn Dir> = Arc::new(Counting {
        inner: disk.dir("wal"),
        read: read.clone(),
    });
    let mut wal = open_in(dir, 1 << 20).unwrap();
    // Batches of about 48 KiB, and some of a few bytes.
    let mut biggest = 0u64;
    let mut n = 0u64;
    while wal.segments() < 5 {
        n += 1;
        let records = if n.is_multiple_of(3) { 1 } else { 12 };
        let payloads: Vec<Vec<u8>> = (0..records).map(|_| vec![n as u8; 4000]).collect();
        biggest = biggest.max(FRAME_HEADER + records as u64 * 4016);
        append(&mut wal, &clock, &payloads);
    }
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let mut steps = 0;
    let mut checked = 0;
    loop {
        read.store(0, Ordering::SeqCst);
        let step = scrub.step(STEP);
        let bytes = read.load(Ordering::SeqCst);
        assert_eq!(step.damage, None);
        // The bytes it checked: up to the bound, the batch that took it
        // there, and the headers of the segment it began and of the one
        // after.
        assert!(
            step.checked <= STEP + biggest + 2 * SEG_HEADER,
            "{step:?} {biggest}"
        );
        // The bytes it read: what it checked, one read ahead more, and, in
        // a step that ends one segment and begins the next, the zeros the
        // first one's last read ahead took after its last batch.
        assert!(
            bytes <= step.checked + 2 * READ_AHEAD + 2 * SEG_HEADER,
            "{bytes} read for {step:?}"
        );
        checked += step.checked;
        steps += 1;
        if step.passed {
            break;
        }
        assert!(steps < 1_000);
    }
    // About four sealed segments of 1 MiB, in steps of 100 KiB or a little
    // more.
    assert!(checked > 3 << 20, "{checked}");
    assert!(
        steps >= checked / (STEP + biggest + 2 * SEG_HEADER),
        "{steps} steps for {checked} bytes"
    );
}

#[test]
fn a_scrub_on_another_thread_while_the_log_is_written_sealed_and_released_finds_no_damage() {
    let (disk, clock) = sim(12);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 3, 3, 200);
    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let stop = Arc::new(AtomicBool::new(false));
    let scrubbing = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut total = ScrubStep::default();
            let mut passes = 0u64;
            let mut damage = Vec::new();
            // Small steps, so that the scrub and the writer cross often; and
            // at least one pass that ends after the writing does.
            let mut last = false;
            loop {
                let step = scrub.step(512);
                total.checked += step.checked;
                total.skipped += step.skipped;
                passes += u64::from(step.passed);
                damage.extend(step.damage);
                if step.passed && last {
                    return (passes, total, damage);
                }
                last |= stop.load(Ordering::Acquire);
            }
        })
    };
    // Batches written, segments sealed and the oldest released, over and
    // over, while the scrub reads.
    for round in 0..600u64 {
        let payloads: Vec<Vec<u8>> = (0..3u8).map(|i| vec![(round as u8) ^ i; 300]).collect();
        append(&mut wal, &clock, &payloads);
        if round % 25 == 24 {
            let keep = Lsn(wal.last().0.saturating_sub(20));
            wal.release_before(keep).unwrap();
        }
    }
    stop.store(true, Ordering::Release);
    let (passes, total, damage) = scrubbing.join().unwrap();
    assert_eq!(damage, [], "{passes} passes, {total:?}");
    assert!(passes >= 2, "{passes} passes, {total:?}");
    assert!(total.checked > 0, "{total:?}");
}

#[test]
fn missing_middle_segment_reports_missing_and_still_scrubs_segment_below_hole() {
    let (disk, clock) = sim(21);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 5, 4, 100);
    let names = segment_names(&disk);
    let below = &names[0];
    let missing = &names[1];
    let seg2_first_lsn = Lsn(u64::from_le_bytes(
        read_file(&disk, missing, 16, 8).try_into().unwrap(),
    ));

    // Corrupt the segment below the hole and delete the middle segment.
    let header = read_file(&disk, below, SEG_HEADER, FRAME_HEADER as usize);
    let stored = u32_at(&header, 36);
    let body_len = u32_at(&header, 32) as usize;
    assert!(disk.corrupt("wal", below, SEG_HEADER + FRAME_HEADER + 5, 0x20));
    let found = crc32c(&read_file(
        &disk,
        below,
        SEG_HEADER + FRAME_HEADER,
        body_len,
    ));
    assert_ne!(found, stored);
    disk.dir("wal").remove(missing).unwrap();
    disk.dir("wal").sync().unwrap();

    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [
            ScrubDamage {
                unit: missing.clone(),
                offset: 0,
                why: "segment missing".to_string(),
                expected: String::new(),
                found: String::new(),
            },
            ScrubDamage {
                unit: below.clone(),
                offset: SEG_HEADER,
                why: "batch body fails its checksum".to_string(),
                expected: format!("{stored:08x}"),
                found: format!("{found:08x}"),
            },
        ]
    );

    // Subsequent pass remembers both the missing segment and the damaged one.
    let (_, again) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(again, []);

    // Releasing segment 1 advances `first_seq` to the missing segment; the
    // remembered missing segment is still not re-reported on the next pass.
    wal.release_before(seg2_first_lsn).unwrap();
    let (_, after_release) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(after_release, []);
}

#[test]
fn missing_oldest_unreleased_segment_reports_damage_while_released_segment_is_skipped() {
    let (disk, clock) = sim(22);
    let mut wal = open_in(disk.dir("wal"), 4096).unwrap();
    fill(&mut wal, &clock, 5, 4, 100);
    let names = segment_names(&disk);
    let first = &names[0];
    let second = &names[1];
    let seg2_first_lsn = Lsn(u64::from_le_bytes(
        read_file(&disk, second, 16, 8).try_into().unwrap(),
    ));

    // Delete the oldest unreleased segment without calling `release_before`.
    disk.dir("wal").remove(first).unwrap();
    disk.dir("wal").sync().unwrap();

    let mut scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (_, damage) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(
        damage,
        [ScrubDamage {
            unit: first.clone(),
            offset: 0,
            why: "segment missing".to_string(),
            expected: String::new(),
            found: String::new(),
        }]
    );

    // Re-running before release does not re-report the remembered segment.
    let (_, again) = pass(&mut *scrub, 1 << 20, 1_000);
    assert_eq!(again, []);

    // Once released, a fresh scrubber starts from `first_seq` and skips it cleanly.
    wal.release_before(seg2_first_lsn).unwrap();
    let mut fresh_scrub = wal.scrubber().expect("a log in segments has a scrubber");
    let (total, after_release) = pass(&mut *fresh_scrub, 1 << 20, 1_000);
    assert_eq!(after_release, []);
    assert_eq!(total.skipped, 0);
}
