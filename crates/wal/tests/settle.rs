//! An open after a crash writes the end of the last segment again: the last
//! batch, and zeros after it to the end of the segment (D133). A write of
//! that which fails part way, after any number of its bytes, leaves a log
//! the next open reads as it did, with every acknowledged record, a crash
//! in between or not (D506). So does one after a crash that left the unit
//! the torn batch was going into as noise (D507).

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zr_base::Rng;
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{Dir, Faults, File, IoBuf, Pending, SimClock, SimDisk};

use zero_rs_wal::{Wal, WalConfig};

const SEGMENT: u64 = 64 * 1024;
/// A batch of one record this long fills a unit of 4 KiB, its header and
/// padding included, and its body crosses the first sector of the unit.
const RECORD: usize = 1200;

/// Which write the files of a [`CutDir`] fail, and how many of its bytes
/// land first.
#[derive(Default)]
struct Plan {
    /// Writes made so far.
    made: usize,
    /// The write that fails, counted from 0, and the bytes of it that land.
    cut: Option<(usize, usize)>,
}

/// A directory whose files fail one write of all they are given, after
/// some first part of it has landed, as a disk does whose write fails part
/// way.
struct CutDir {
    inner: Arc<dyn Dir>,
    plan: Arc<Mutex<Plan>>,
}

struct CutFile {
    inner: Box<dyn File>,
    plan: Arc<Mutex<Plan>>,
}

impl File for CutFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        let mut plan = self.plan.lock().unwrap();
        let this = plan.made;
        plan.made += 1;
        match plan.cut {
            Some((write, take)) if write == this => {
                let take = take.min(data.len());
                if take > 0 {
                    self.inner.write_at(offset, &data[..take])?;
                }
                Err(io::Error::other("the write failed part way"))
            }
            _ => self.inner.write_at(offset, data),
        }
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
    fn wait_write_sync(&mut self, timeout: Duration) {
        self.inner.wait_write_sync(timeout)
    }
    fn direct_align(&self) -> usize {
        self.inner.direct_align()
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
    fn direct_mem_align(&self) -> usize {
        self.inner.direct_mem_align()
    }
}

impl CutDir {
    fn wrap(&self, file: io::Result<Box<dyn File>>) -> io::Result<Box<dyn File>> {
        Ok(Box::new(CutFile {
            inner: file?,
            plan: self.plan.clone(),
        }))
    }
}

impl Dir for CutDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }
    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.wrap(self.inner.open(name))
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.wrap(self.inner.create(name))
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
}

fn config() -> WalConfig {
    WalConfig {
        segment_size: SEGMENT,
    }
}

fn append(wal: &mut Wal, clock: &SimClock, payload: &[u8]) -> Lsn {
    let mut records = Records::new();
    records.push(payload);
    wal.begin_append(&records).unwrap();
    loop {
        if let Some(result) = wal.poll_append() {
            return result.unwrap();
        }
        clock.advance(25_000);
    }
}

/// Whether the log holds exactly `model`.
fn holds(wal: &mut Wal, model: &[Vec<u8>]) -> Result<(), String> {
    if wal.last() != Lsn(model.len() as u64) {
        return Err(format!(
            "{} records, {} acknowledged",
            wal.last(),
            model.len()
        ));
    }
    let first = wal.first();
    let mut got = Vec::new();
    wal.replay(first, &mut |_, p| {
        got.push(p.to_vec());
        Ok(())
    })
    .map_err(|e| format!("the replay failed: {e}"))?;
    if got != model {
        return Err(format!("{} records replayed, not those written", got.len()));
    }
    Ok(())
}

/// A log whose last batch, after `whole` acknowledged ones, was torn by a
/// crash as a disk tears a write sector by sector: the sector that holds
/// its header reached the disk and the rest of it did not. With `noise`,
/// as a disk that writes in blocks can tear one instead: the unit it was
/// going into is left as noise from end to end. With `whole` a multiple
/// of 16, the batches of a segment of 64 KiB, the torn batch is the first
/// of its segment, which holds nothing else but its header, and that is
/// in the same unit.
fn torn_log(whole: usize, noise: bool) -> (SimDisk, Vec<Vec<u8>>) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(whole as u64, clock.clone());
    let mut wal = Wal::open(disk.dir("wal"), config()).unwrap();
    let mut model = Vec::new();
    for i in 0..=whole {
        let payload = vec![i as u8 + 1; RECORD];
        append(&mut wal, &clock, &payload);
        model.push(payload);
    }
    drop(wal);
    let torn = model.pop().unwrap();
    // The torn batch is the last in the last segment there is.
    let last = disk
        .dir("wal")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .filter(|n| {
            disk.read_file("wal", n)
                .is_some_and(|b| b.iter().any(|x| *x != 0))
        })
        .max()
        .unwrap();
    let bytes = disk.read_file("wal", &last).unwrap();
    let at = bytes
        .windows(RECORD)
        .rposition(|w| w == torn.as_slice())
        .unwrap();
    assert_eq!(
        at < 4096,
        whole.is_multiple_of(16),
        "where the torn batch is"
    );
    let unit = at - at % 4096;
    if noise {
        let mut rng = Rng::new(whole as u64);
        for i in unit..unit + 4096 {
            assert!(disk.corrupt("wal", &last, i as u64, rng.below(255) as u8 + 1));
        }
    } else {
        // From the second sector of its unit on, as if not written.
        for i in (unit + 512..at + RECORD).filter(|i| bytes[*i] != 0) {
            assert!(disk.corrupt("wal", &last, i as u64, bytes[i]));
        }
    }
    disk.crash();
    (disk, model)
}

/// Opens the log on `disk` through a [`CutDir`] that fails the write
/// `cut` names, if any, and says how many writes the open made.
fn open_cut(disk: &SimDisk, cut: Option<(usize, usize)>) -> (Result<Wal, LogError>, usize) {
    let plan = Arc::new(Mutex::new(Plan { made: 0, cut }));
    let dir = CutDir {
        inner: disk.dir("wal"),
        plan: plan.clone(),
    };
    let wal = Wal::open(Arc::new(dir), config());
    let made = plan.lock().unwrap().made;
    (wal, made)
}

/// How many bytes of a write of up to `len` land before it fails: every
/// count to well past where a batch header after a segment's header ends,
/// a spread of the rest, and all. A write shorter than a count lands whole
/// and fails.
fn takes(len: usize) -> impl Iterator<Item = usize> {
    (0..=len).filter(move |t| *t <= 160 || t % 2039 == 0 || *t == len)
}

#[test]
fn a_write_at_open_that_fails_part_way_leaves_a_log_the_next_open_reads() {
    let faults = Faults {
        crash_scramble: (1, 2),
        ..Faults::default()
    };
    let mut failed = Vec::new();
    let mut cases = 0;
    // A torn first batch of a segment, and a torn batch after a whole one,
    // each torn sector by sector and left as noise.
    for (whole, noise) in [(16, false), (17, false), (16, true), (17, true)] {
        let (disk, model) = torn_log(whole, noise);
        let (wal, writes) = open_cut(&disk, None);
        let mut wal =
            wal.unwrap_or_else(|e| panic!("{whole} whole, noise {noise}: the open failed: {e}"));
        holds(&mut wal, &model).unwrap();
        assert!(
            writes > 0,
            "{whole} whole, noise {noise}: the open made no write"
        );
        for write in 0..writes {
            for take in takes(SEGMENT as usize) {
                for crash in [false, true] {
                    cases += 1;
                    let (disk, _) = torn_log(whole, noise);
                    disk.set_faults(faults.clone());
                    let _ = open_cut(&disk, Some((write, take)));
                    if crash {
                        disk.crash();
                    }
                    disk.set_faults(Faults::default());
                    let (wal, _) = open_cut(&disk, None);
                    let result = match wal {
                        Ok(mut wal) => holds(&mut wal, &model),
                        Err(e) => Err(format!("the open failed: {e}")),
                    };
                    if let Err(e) = result {
                        failed.push(format!(
                            "{whole} whole, noise {noise}, write {write}, {take} bytes, crash {crash}: {e}"
                        ));
                    }
                }
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} of {cases} failed, the first: {:?}",
        failed.len(),
        &failed[..failed.len().min(8)]
    );
}
