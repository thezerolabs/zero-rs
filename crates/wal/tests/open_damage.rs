//! The open that keeps damage it finds inside the segment before the last,
//! with the position a snapshot must reach to cover it, rather than refuse;
//! and what it still refuses, as the other open does.

use std::io;
use std::sync::Arc;

use zr_base::crc32c;
use zr_core::{Log, LogError, LogReader, Lsn, Records, Scrub};
use zr_io::{Dir, Faults, File, IoBuf, Pending, SimClock, SimDisk};

use zero_rs_wal::{LogSecret, Wal, WalConfig};

/// The bytes of a segment's header, before its first batch.
const SEG_HEADER: u64 = 64;
/// Small segments, so that a few dozen batches fill several.
const SEGMENT: u64 = 4096;
/// The log's directory on the simulated disk.
const WAL: &str = "wal";

fn sim() -> (SimDisk, SimClock) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(11, clock.clone());
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    // Unpadded, so that batches of the same records are of the same length.
    disk.set_write_unit(1);
    (disk, clock)
}

fn cfg() -> WalConfig {
    WalConfig {
        segment_size: SEGMENT,
        ..WalConfig::default()
    }
}

fn keeping(dir: Arc<dyn Dir>) -> Result<Wal, LogError> {
    Wal::open_deferring(dir, cfg(), LogSecret::PUBLIC)
}

fn kept(disk: &SimDisk) -> Wal {
    match keeping(disk.dir(WAL)) {
        Ok(wal) => wal,
        Err(e) => panic!("the open refused: {e:?}"),
    }
}

/// Appends one batch of `records` records of 40 bytes each, numbered on
/// from `n`.
fn append(wal: &mut Wal, clock: &SimClock, records: usize, n: &mut u64) {
    let mut r = Records::new();
    for _ in 0..records {
        *n += 1;
        let mut p = vec![0x5a; 40];
        p[..8].copy_from_slice(&n.to_le_bytes());
        r.push(&p);
    }
    wal.begin_append(&r).expect("an append begins");
    loop {
        if let Some(result) = wal.poll_append() {
            result.expect("an append is durable");
            return;
        }
        clock.advance(25_000);
    }
}

/// Writes a log of three segments that hold records, in batches of
/// `per_batch` records, and closes it in order or, if not `close`, leaves
/// it as a stop would: unclosed.
fn written(disk: &SimDisk, clock: &SimClock, per_batch: usize, close: bool) {
    let mut wal = Wal::open(disk.dir(WAL), cfg()).unwrap();
    let mut n = 0;
    while wal.segments() < 3 {
        append(&mut wal, clock, per_batch, &mut n);
    }
    if close {
        wal.close().unwrap();
    }
}

/// The segments that have a header, oldest first, each with the first
/// position its header names. One prepared ahead has none yet.
fn headed(disk: &SimDisk) -> Vec<(String, u64)> {
    let mut names: Vec<String> = disk
        .dir(WAL)
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .collect();
    names.sort();
    names
        .into_iter()
        .filter_map(|name| {
            let bytes = disk.read_file(WAL, &name)?;
            let head = bytes.get(..SEG_HEADER as usize)?;
            head.iter().any(|b| *b != 0).then(|| {
                let first = u64::from_le_bytes(head[16..24].try_into().unwrap());
                (name, first)
            })
        })
        .collect()
}

/// The segment before the last, with its first position, and the first
/// position of the last.
fn before_last(disk: &SimDisk) -> (String, u64, u64) {
    let segments = headed(disk);
    assert!(segments.len() >= 3, "{segments:?}");
    let (prev, prev_first) = segments[segments.len() - 2].clone();
    (prev, prev_first, segments[segments.len() - 1].1)
}

fn write(disk: &SimDisk, name: &str, at: u64, bytes: &[u8]) {
    let mut file = disk.dir(WAL).open(name).unwrap();
    file.write_at(at, bytes).unwrap();
    file.sync().unwrap();
}

/// Rewrites the header of segment `name` as `change` makes it, with its
/// checksum made good again.
fn rewrite_header(disk: &SimDisk, name: &str, change: impl FnOnce(&mut [u8])) {
    let bytes = disk.read_file(WAL, name).unwrap();
    let mut head = bytes[..SEG_HEADER as usize].to_vec();
    change(&mut head);
    let n = head.len();
    let crc = crc32c(&head[..n - 4]);
    head[n - 4..].copy_from_slice(&crc.to_le_bytes());
    write(disk, name, 0, &head);
}

/// The error the open that keeps nothing gives.
fn refusal(disk: &SimDisk) -> (Lsn, String) {
    match Wal::open(disk.dir(WAL), cfg()) {
        Err(LogError::Corrupt { lsn, detail }) => (lsn, detail),
        Err(other) => panic!("expected damage, got {other:?}"),
        Ok(_) => panic!("the damaged log opened"),
    }
}

/// Asserts that both opens refuse the log with the same error, and returns
/// its words.
fn refused_by_both(disk: &SimDisk) -> String {
    let (lsn, detail) = refusal(disk);
    match keeping(disk.dir(WAL)) {
        Err(LogError::Corrupt {
            lsn: at,
            detail: why,
        }) => assert_eq!((at, why), (lsn, detail.clone())),
        Err(other) => panic!("refused with another error: {other:?}"),
        Ok(wal) => panic!(
            "the open kept what it is to refuse: {:?}",
            wal.damage_at_open()
        ),
    }
    detail
}

/// Every file of the log's directory, by name, with its bytes.
fn files(disk: &SimDisk) -> Vec<(String, Vec<u8>)> {
    let mut names = disk.dir(WAL).list().unwrap();
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let bytes = disk.read_file(WAL, &name).unwrap();
            (name, bytes)
        })
        .collect()
}

/// Reads with a reader from position 1 on, and returns the positions read
/// and the error that ended the reading.
fn read_from_the_start(wal: &Wal) -> (Vec<u64>, LogError) {
    let mut reader: Box<dyn LogReader> = wal.reader().unwrap();
    let mut seen = Vec::new();
    let mut at = Lsn(1);
    loop {
        match reader.read(at, usize::MAX, &mut |lsn, _| {
            seen.push(lsn.0);
            Ok(())
        }) {
            Ok(next) if next == at => panic!("read to {at:?}, past the damage, with no error"),
            Ok(next) => at = next,
            Err(e) => return (seen, e),
        }
    }
}

#[test]
fn a_batch_header_damaged_in_the_segment_before_the_last_is_kept_with_the_position_a_snapshot_must_reach()
 {
    let (disk, clock) = sim();
    written(&disk, &clock, 1, true);
    let (prev, prev_first, last_first) = before_last(&disk);
    assert!(disk.corrupt(WAL, &prev, SEG_HEADER + 9, 0x01));
    let (lsn, detail) = refusal(&disk);
    let mut wal = kept(&disk);
    let damage = wal.damage_at_open().expect("the damage is kept");
    assert_eq!(damage.damage().unit, prev);
    assert_eq!(damage.damage().offset, SEG_HEADER);
    assert_eq!(damage.damage().why, "batch header fails its checksum");
    assert_eq!(damage.damage().expected, "");
    assert_eq!(damage.damage().found, "");
    // The last position before the last segment, exactly.
    assert_eq!(damage.covered_by(), Lsn(last_first - 1));
    assert!(damage.covered(Lsn(last_first - 1)));
    assert!(damage.covered(Lsn(last_first + 5)));
    assert!(!damage.covered(Lsn(last_first - 2)));
    assert!(!damage.covered(Lsn::ZERO));
    match damage.error() {
        LogError::Corrupt {
            lsn: at,
            detail: why,
        } => assert_eq!((at, why), (lsn, detail)),
        other => panic!("{other:?}"),
    }
    // A start from a snapshot that covers it reads the last segment only.
    let mut replayed = Vec::new();
    wal.replay(Lsn(last_first), &mut |lsn, _| {
        replayed.push(lsn.0);
        Ok(())
    })
    .unwrap();
    assert_eq!(replayed.first(), Some(&last_first));
    // A reader that reaches into the damaged segment meets the damage, and
    // reads nothing of it or past it.
    let (seen, error) = read_from_the_start(&wal);
    assert_eq!(seen, (1..prev_first).collect::<Vec<_>>());
    assert!(
        matches!(&error, LogError::Corrupt { lsn, detail } if *lsn == Lsn(prev_first) && detail.contains("batch header fails its checksum")),
        "{error:?}"
    );
    // A replay from below it fails as well.
    let replayed_from_below = wal.replay(Lsn(prev_first), &mut |_, _| Ok(()));
    assert!(matches!(replayed_from_below, Err(LogError::Corrupt { .. })));
    // The log goes on taking appends, and the next open keeps it again.
    let mut n = 1_000;
    append(&mut wal, &clock, 1, &mut n);
    drop(wal);
    assert_eq!(kept(&disk).damage_at_open(), Some(damage));
}

#[test]
fn a_batch_out_of_its_place_in_the_segment_before_the_last_is_kept() {
    let (disk, clock) = sim();
    written(&disk, &clock, 1, true);
    let (prev, prev_first, last_first) = before_last(&disk);
    // The second batch, whole and sound, put where the first was: a batch
    // header that passes its check, at the wrong position.
    let bytes = disk.read_file(WAL, &prev).unwrap();
    let len = batch_len(&disk, &prev) as usize;
    let second = SEG_HEADER as usize + len;
    write(&disk, &prev, SEG_HEADER, &bytes[second..second + len]);
    let (lsn, detail) = refusal(&disk);
    let wal = kept(&disk);
    let damage = wal.damage_at_open().expect("the damage is kept");
    assert_eq!(damage.damage().unit, prev);
    assert_eq!(damage.damage().offset, SEG_HEADER);
    assert_eq!(damage.damage().why, detail);
    assert_eq!(damage.damage().expected, format!("{prev_first:016x}"));
    assert_eq!(damage.damage().found, format!("{:016x}", prev_first + 1));
    assert_eq!(damage.covered_by(), Lsn(last_first - 1));
    match damage.error() {
        LogError::Corrupt {
            lsn: at,
            detail: why,
        } => assert_eq!((at, why), (lsn, detail)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_whole_log_opened_so_keeps_nothing() {
    let (disk, clock) = sim();
    written(&disk, &clock, 1, true);
    assert_eq!(kept(&disk).damage_at_open(), None);
}

#[test]
fn the_scrub_of_a_log_opened_so_does_not_report_the_kept_damage_again() {
    let (disk, clock) = sim();
    written(&disk, &clock, 1, true);
    let (prev, ..) = before_last(&disk);
    assert!(disk.corrupt(WAL, &prev, SEG_HEADER + 9, 0x01));
    let wal = kept(&disk);
    assert!(wal.damage_at_open().is_some());
    let mut scrub: Box<dyn Scrub> = wal.scrubber().expect("a scrubber");
    let mut checked = 0;
    for pass in 0..3 {
        let mut steps = 0;
        loop {
            let step = scrub.step(1 << 20);
            assert_eq!(step.damage, None, "pass {pass}");
            checked += step.checked;
            if step.passed {
                break;
            }
            steps += 1;
            assert!(steps < 1_000, "a pass that does not end");
        }
    }
    // It read the sealed segment before the damaged one.
    assert!(checked > 3 * SEG_HEADER, "{checked}");
}

/// The length of each batch of segment `name`, whose batches are all of one
/// record of the same length: where its second batch starts, from its
/// first.
fn batch_len(disk: &SimDisk, name: &str) -> u64 {
    let bytes = disk.read_file(WAL, name).unwrap();
    let first = SEG_HEADER as usize;
    let magic = bytes[first..first + 4].to_vec();
    let second = (first + 1..bytes.len() - 4)
        .find(|at| bytes[*at..*at + 4] == magic[..])
        .expect("a second batch");
    (second - first) as u64
}

#[test]
fn opened_so_it_writes_what_the_other_open_writes_on_the_same_log_without_the_damage() {
    let (disk, clock) = sim();
    // Unclosed, with noise where the batch after the last would go, as a
    // crash in the middle of its write leaves: the open makes it zeros.
    written(&disk, &clock, 1, false);
    let segments = headed(&disk);
    let len = batch_len(&disk, &segments[0].0);
    let (last, _) = segments[segments.len() - 1].clone();
    let torn = SEG_HEADER + len;
    write(&disk, &last, torn, &[0xa5; 16]);
    let (other, _) = sim();
    for (name, bytes) in files(&disk) {
        let mut file = other.dir(WAL).create(&name).unwrap();
        file.write_at(0, &bytes).unwrap();
        file.sync().unwrap();
    }
    other.dir(WAL).sync().unwrap();
    let (prev, ..) = before_last(&disk);
    assert!(disk.corrupt(WAL, &prev, SEG_HEADER + 9, 0x01));
    // The open that keeps nothing refuses it, writing nothing.
    let before = files(&disk);
    let refused = refusal(&disk);
    assert!(files(&disk) == before, "the refusing open wrote");
    let wal = kept(&disk);
    assert!(wal.damage_at_open().is_some());
    drop(wal);
    let tail = disk.read_file(WAL, &last).unwrap();
    assert_eq!(
        &tail[torn as usize..torn as usize + 16],
        &[0; 16],
        "the open left the noise"
    );
    drop(Wal::open(other.dir(WAL), cfg()).unwrap());
    let (with, without) = (files(&disk), files(&other));
    let names = |f: &[(String, Vec<u8>)]| f.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    assert_eq!(names(&with), names(&without));
    for ((name, a), (_, b)) in with.iter().zip(&without) {
        assert_eq!(a.len(), b.len(), "{name}");
        let differ: Vec<usize> = (0..a.len()).filter(|i| a[*i] != b[*i]).collect();
        if *name == prev {
            assert_eq!(differ, vec![SEG_HEADER as usize + 9], "{name}");
        } else {
            assert!(differ.is_empty(), "{name} differs at {differ:?}");
        }
    }
    // After it, the open that keeps nothing refuses as it did, and writes
    // nothing more.
    assert_eq!(refusal(&disk), refused);
    assert!(files(&disk) == with, "the refusing open wrote");
}

#[test]
fn a_segment_before_the_last_that_runs_past_where_the_last_starts_is_still_refused() {
    let (disk, clock) = sim();
    // Two records a batch, so that a batch runs over the moved start.
    written(&disk, &clock, 2, true);
    let segments = headed(&disk);
    let (last, last_first) = segments[segments.len() - 1].clone();
    rewrite_header(&disk, &last, |h| {
        h[16..24].copy_from_slice(&(last_first - 1).to_le_bytes())
    });
    let detail = refused_by_both(&disk);
    assert!(detail.contains("runs past position"), "{detail}");
}

#[test]
fn a_last_segment_that_does_not_continue_the_chain_of_the_one_before_is_still_refused() {
    let (disk, clock) = sim();
    written(&disk, &clock, 1, true);
    let segments = headed(&disk);
    let (last, _) = segments[segments.len() - 1].clone();
    rewrite_header(&disk, &last, |h| h[40] ^= 0x01);
    let detail = refused_by_both(&disk);
    assert!(
        detail.contains("does not continue the chain of segment"),
        "{detail}"
    );
}

#[test]
fn a_damaged_header_of_the_segment_before_the_last_is_still_refused() {
    let (disk, clock) = sim();
    written(&disk, &clock, 1, true);
    let (prev, ..) = before_last(&disk);
    assert!(disk.corrupt(WAL, &prev, 20, 0x01));
    let detail = refused_by_both(&disk);
    assert!(detail.contains("has a damaged header"), "{detail}");
}

#[test]
fn an_error_of_the_disk_reading_the_segment_before_the_last_is_still_refused() {
    let (disk, clock) = sim();
    written(&disk, &clock, 1, true);
    let (prev, ..) = before_last(&disk);
    let failing = |disk: &SimDisk| -> Arc<dyn Dir> {
        Arc::new(FailingDir {
            inner: disk.dir(WAL),
            name: prev.clone(),
        })
    };
    match Wal::open(failing(&disk), cfg()) {
        Err(LogError::Io(_)) => {}
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("opened"),
    }
    match keeping(failing(&disk)) {
        Err(LogError::Io(_)) => {}
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("opened"),
    }
    // The same log opens where the disk reads it.
    assert_eq!(kept(&disk).damage_at_open(), None);
}

/// A directory whose file `name` fails every read past its header.
struct FailingDir {
    inner: Arc<dyn Dir>,
    name: String,
}

impl Dir for FailingDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        let inner = self.inner.open(name)?;
        Ok(Box::new(FailingFile {
            inner,
            failing: name == self.name,
        }))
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

struct FailingFile {
    inner: Box<dyn File>,
    failing: bool,
}

impl File for FailingFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if self.failing && offset >= SEG_HEADER {
            return Err(io::Error::other("the disk failed the read"));
        }
        self.inner.read_at(offset, buf)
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
