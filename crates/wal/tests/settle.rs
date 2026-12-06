//! An open after a crash writes the end of the last segment again: the last
//! batch, and zeros after it to the end of the segment (D133). A write of
//! that which fails part way, after any number of its bytes, leaves a log
//! the next open reads as it did, with every acknowledged record, a crash
//! in between or not (D509). So does one after a crash that left the unit
//! the torn batch was going into as noise (D510). A crash while it writes
//! the last batch again, which leaves a block of that write as noise, loses
//! no acknowledged record: the open kept a copy first (D511). In a log of
//! format 1, whose batches are not padded, a crash that leaves a block of
//! that write as noise can leave a log the next open refuses, but never one
//! it cuts short quietly. On a unit of several blocks, noise that a crash
//! leaves in the other blocks of the unit of a torn header is no damage;
//! after a close in order, the same bytes are.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zr_base::{Rng, crc32c};
use zr_core::{Log, LogError, Lsn, Records};
use zr_io::{Dir, Faults, File, IoBuf, Pending, SimClock, SimDisk};

use zero_rs_wal::{Wal, WalConfig};

const SEGMENT: u64 = 64 * 1024;
/// A batch of one record this long fills a unit of 4 KiB, its header and
/// padding included, and its body crosses the first sector of the unit.
const RECORD: usize = 1200;
/// What a disk that writes in blocks can leave as noise when a crash
/// interrupts a write, as the simulated disk does.
const BLOCK: u64 = 4096;

/// Which write the files of a [`CutDir`] fail, and how many of its bytes
/// land first.
#[derive(Default)]
struct Plan {
    /// Writes made so far.
    made: usize,
    /// The write that fails, counted from 0, and the bytes of it that land.
    cut: Option<(usize, usize)>,
    /// A file and an offset in it: the first write to the file that covers
    /// the offset, but for those `noise_after` lets through, leaves the
    /// block that holds it as noise, durable, and nothing else of itself
    /// unless `noise_and_rest` says so, and fails, as a crash in the middle
    /// of the write leaves it on a disk that writes in blocks.
    noise: Option<(String, u64)>,
    /// How many writes that cover the offset of `noise` go through before
    /// the one that leaves its block as noise.
    noise_after: usize,
    /// Whether the rest of that write lands, as a crash can keep the other
    /// blocks of a write it leaves one block of as noise.
    noise_and_rest: bool,
    /// A call that fails once an open has written its copy of the end of
    /// the log, struck through the disk, which settles what the call was
    /// to make durable as it settles it for a failed call.
    fail: Option<(Fail, SimDisk)>,
    /// Whether the copy's file was synced.
    copy_synced: bool,
}

/// Which call fails once an open has written its copy of the end of the
/// log, in a file whose name starts with [`COPY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fail {
    /// The sync of the copy's file.
    CopySync,
    /// The sync of the directory, after that of the copy's file.
    DirSync,
}

/// How the name of the file of an open's copy starts.
const COPY: &str = "settle";

/// A directory whose files fail one write of all they are given, after
/// some first part of it has landed, as a disk does whose write fails part
/// way.
struct CutDir {
    inner: Arc<dyn Dir>,
    plan: Arc<Mutex<Plan>>,
}

struct CutFile {
    name: String,
    inner: Box<dyn File>,
    plan: Arc<Mutex<Plan>>,
}

impl CutFile {
    /// Leaves the block that holds `at` as noise, durable, and fails.
    fn leave_noise(&mut self, at: u64) -> io::Result<()> {
        let block = at - at % BLOCK;
        let mut bytes = vec![0u8; BLOCK as usize];
        let mut got = 0;
        while got < bytes.len() {
            let n = self.inner.read_at(block + got as u64, &mut bytes[got..])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        let mut rng = Rng::new(at);
        for b in &mut bytes[..got] {
            *b ^= rng.below(255) as u8 + 1;
        }
        self.inner.write_at(block, &bytes[..got])?;
        self.inner.sync()?;
        Err(io::Error::other(
            "a crash left a block of the write as noise",
        ))
    }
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
        let covers = plan.noise.as_ref().is_some_and(|(name, at)| {
            *name == self.name && (offset..offset + data.len() as u64).contains(at)
        });
        let hit = covers && plan.noise_after == 0;
        if covers && !hit {
            plan.noise_after -= 1;
        }
        if let Some((_, at)) = plan.noise.take_if(|_| hit) {
            let rest = plan.noise_and_rest;
            drop(plan);
            if rest {
                self.inner.write_at(offset, data)?;
            }
            return self.leave_noise(at);
        }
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
        let mut guard = self.plan.lock().unwrap();
        let plan = &mut *guard;
        if self.name.starts_with(COPY) {
            match &plan.fail {
                Some((Fail::CopySync, disk)) => {
                    disk.fail_next_syncs_in("wal", 1);
                    plan.fail = None;
                }
                Some((Fail::DirSync, _)) => plan.copy_synced = true,
                None => {}
            }
        }
        drop(guard);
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
    fn wrap(&self, name: &str, file: io::Result<Box<dyn File>>) -> io::Result<Box<dyn File>> {
        Ok(Box::new(CutFile {
            name: name.to_string(),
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
        self.wrap(name, self.inner.open(name))
    }
    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.wrap(name, self.inner.create(name))
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.inner.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        let mut plan = self.plan.lock().unwrap();
        let aimed = plan.copy_synced && matches!(plan.fail, Some((Fail::DirSync, _)));
        if let Some((_, disk)) = plan.fail.take_if(|_| aimed) {
            disk.fail_next_dir_syncs_in("wal", 1);
        }
        drop(plan);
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

fn config() -> WalConfig {
    WalConfig {
        segment_size: SEGMENT,
        ..WalConfig::default()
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
    let (last, bytes) = last_segment(&disk);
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

/// The name and the bytes of the last segment that holds anything.
fn last_segment(disk: &SimDisk) -> (String, Vec<u8>) {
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
    (last, bytes)
}

/// Opens the log on `disk` through a [`CutDir`] that fails the write
/// `cut` names, if any, and says how many writes the open made.
fn open_cut(disk: &SimDisk, cut: Option<(usize, usize)>) -> (Result<Wal, LogError>, usize) {
    let plan = Arc::new(Mutex::new(Plan {
        made: 0,
        cut,
        noise: None,
        ..Plan::default()
    }));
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

/// An open after a crash writes the last batch again where it is, so that
/// its sync covers the batch whatever the cache showed (D133). A crash in
/// the middle of that write can leave a block of it as noise on a disk that
/// writes in blocks, though every byte written is one that was there. The
/// batch was acknowledged: the next open puts back the copy the open kept
/// of what it was writing, holds the batch, and leaves no copy (D511). So
/// does an open after a crash that left the same block as noise while the
/// open before it put the copy back.
#[test]
fn a_block_of_the_last_batch_left_as_noise_while_an_open_writes_it_again_is_never_cut_off() {
    // What is left as noise; how many batches, each of one record of how
    // many bytes; the write unit; and the block left as noise, counted from
    // the block that holds the start of the last record.
    let cases = [
        ("the unit of the last batch's header", 18, RECORD, 4096, 0),
        (
            "the first unit of a segment whose one batch is the last",
            17,
            RECORD,
            4096,
            0,
        ),
        ("a block of nothing but padding", 6, RECORD, 16384, 2),
        ("a block of nothing but body", 3, 10_000, 4096, 1),
    ];
    let mut failed = Vec::new();
    for (what, count, len, unit, blocks) in cases {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(count as u64, clock.clone());
        disk.set_write_unit(unit);
        let mut wal = Wal::open(disk.dir("wal"), config()).unwrap();
        let mut model = Vec::new();
        for i in 0..count {
            let payload = vec![i as u8 + 1; len];
            append(&mut wal, &clock, &payload);
            model.push(payload);
        }
        // A crash after the last was acknowledged, with no close in order:
        // the next open writes the last batch again.
        drop(wal);
        disk.crash();
        let (name, bytes) = last_segment(&disk);
        let at = bytes
            .windows(len)
            .rposition(|w| w == model[count - 1].as_slice())
            .unwrap() as u64;
        let noise = at + blocks * BLOCK;
        let block = noise - noise % BLOCK;
        // Past the header, a block of nothing but the record, or of nothing
        // but the padding of the batch's unit.
        let end = at + len as u64;
        let unit_end = at - at % unit as u64 + unit as u64;
        let own = blocks == 0
            || (block >= at && block + BLOCK <= end)
            || (block >= end
                && block + BLOCK <= unit_end
                && bytes[block as usize..(block + BLOCK) as usize]
                    .iter()
                    .all(|b| *b == 0));
        assert!(
            own,
            "{what}: the block at {block} is not one the batch holds"
        );
        // The open that writes the batch again, and the one after it, which
        // puts back the copy: each is stopped by a crash that leaves the
        // block as noise.
        for which in ["writes the batch again", "puts back the copy"] {
            let plan = Arc::new(Mutex::new(Plan {
                made: 0,
                cut: None,
                noise: Some((name.clone(), noise)),
                ..Plan::default()
            }));
            let dir = CutDir {
                inner: disk.dir("wal"),
                plan: plan.clone(),
            };
            assert!(
                Wal::open(Arc::new(dir), config()).is_err(),
                "{what}: the open that {which} went on"
            );
            assert!(
                plan.lock().unwrap().noise.is_none(),
                "{what}: the open that {which} did not write the block at {block}"
            );
            disk.crash();
        }
        match Wal::open(disk.dir("wal"), config()) {
            Ok(mut wal) => {
                if let Err(e) = holds(&mut wal, &model) {
                    failed.push(format!("{what}: the open took a log of {e}"));
                }
                if disk.dir("wal").exists("settle").unwrap() {
                    failed.push(format!("{what}: the open left its copy"));
                }
            }
            Err(e) => failed.push(format!("{what}: the open failed: {e}")),
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// A copy that an open kept of the end of the log goes back only onto the
/// segment it was made of. Beside a segment of that name with another
/// header, or with none of that name, the open refuses and writes nothing,
/// and the copy stays (D511).
#[test]
fn a_copy_of_the_end_of_the_log_left_beside_another_segment_is_refused() {
    // The open stops at its first write after the copy, which it leaves.
    let left = || {
        for write in 0..8 {
            let (disk, model) = torn_log(17, false);
            let (wal, _) = open_cut(&disk, Some((write, 0)));
            assert!(wal.is_err());
            if disk
                .read_file("wal", "settle")
                .is_some_and(|b| !b.is_empty())
            {
                return (disk, model);
            }
        }
        panic!("no open left a copy");
    };

    // Beside the segment it was made of, it goes back, and goes.
    let (disk, model) = left();
    let mut wal = Wal::open(disk.dir("wal"), config()).unwrap();
    holds(&mut wal, &model).unwrap();
    assert!(!disk.dir("wal").exists("settle").unwrap());

    for change in ["another header", "no segment"] {
        let (disk, _) = left();
        let (name, _) = last_segment(&disk);
        match change {
            "another header" => assert!(disk.corrupt("wal", &name, 20, 0x01)),
            _ => disk.dir("wal").remove(&name).unwrap(),
        }
        let before: Vec<_> = ["settle", name.as_str()]
            .iter()
            .map(|n| disk.read_file("wal", n))
            .collect();
        match Wal::open(disk.dir("wal"), config()) {
            Err(LogError::Corrupt { detail, .. }) => assert!(
                detail.contains("does not belong to the segment of that name"),
                "{change}: {detail}"
            ),
            Err(e) => panic!("{change}: {e}"),
            Ok(wal) => panic!("{change}: the log opened, ending at {:?}", wal.last()),
        }
        let after: Vec<_> = ["settle", name.as_str()]
            .iter()
            .map(|n| disk.read_file("wal", n))
            .collect();
        assert_eq!(before, after, "{change}: the refusal changed the files");
    }
}

/// A log of `count` batches of one record of `len` bytes each, on the disk
/// of `seed`, every one acknowledged, and a crash with no close in order
/// after them: the next open writes the last batch again. Returns the
/// records, the name of the last segment, and where in it the last record
/// starts.
fn crashed_log(seed: u64, count: usize, len: usize) -> (SimDisk, Vec<Vec<u8>>, String, u64) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(seed, clock.clone());
    let mut wal = Wal::open(disk.dir("wal"), config()).unwrap();
    let mut model = Vec::new();
    for i in 0..count {
        let payload = vec![i as u8 + 1; len];
        append(&mut wal, &clock, &payload);
        model.push(payload);
    }
    drop(wal);
    disk.crash();
    let (name, at) = disk
        .dir("wal")
        .list()
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".seg"))
        .filter_map(|n| {
            let bytes = disk.read_file("wal", &n)?;
            let at = bytes
                .windows(len)
                .rposition(|w| w == model[count - 1].as_slice())?;
            Some((n, at as u64))
        })
        .max()
        .unwrap();
    (disk, model, name, at)
}

/// Opens the log on `disk` through a [`CutDir`] that follows `plan`, and
/// hands the plan back, as the open left it.
fn open_planned(disk: &SimDisk, plan: Plan) -> (Result<Wal, LogError>, Arc<Mutex<Plan>>) {
    open_planned_with(disk, plan, config())
}

/// [`open_planned`], with the configuration `cfg`.
fn open_planned_with(
    disk: &SimDisk,
    plan: Plan,
    cfg: WalConfig,
) -> (Result<Wal, LogError>, Arc<Mutex<Plan>>) {
    let plan = Arc::new(Mutex::new(plan));
    let dir = CutDir {
        inner: disk.dir("wal"),
        plan: plan.clone(),
    };
    (Wal::open(Arc::new(dir), cfg), plan)
}

/// Whether the log on `disk` opens holding exactly `model`, with no file of
/// an open's copy left in its directory.
fn opens_holding(disk: &SimDisk, model: &[Vec<u8>]) -> Result<(), String> {
    opens_holding_with(disk, model, config())
}

/// [`opens_holding`], with the configuration `cfg`.
fn opens_holding_with(disk: &SimDisk, model: &[Vec<u8>], cfg: WalConfig) -> Result<(), String> {
    let mut wal = Wal::open(disk.dir("wal"), cfg).map_err(|e| format!("the open failed: {e}"))?;
    holds(&mut wal, model).map_err(|e| format!("the open took a log of {e}"))?;
    let names = disk.dir("wal").list().unwrap();
    if names.iter().any(|n| n.starts_with(COPY)) {
        return Err(format!("the open left {names:?}"));
    }
    Ok(())
}

/// An open keeps a copy of the end of the log before it writes it again
/// (D511). Where the sync of the copy's file fails, or that of the directory
/// after it, the copy can be whole in the cache and not on the disk. The
/// next open in the same life of the machine writes nothing over what the
/// copy holds before the copy is durable: a crash that leaves a block of
/// that write as noise loses no acknowledged record.
#[test]
fn an_open_writes_over_the_end_of_the_log_only_once_its_copy_is_durable() {
    // What a failed sync was to make durable is lost.
    let lose = Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    };
    let mut failed = Vec::new();
    let mut struck = [0; 2];
    for (k, fail) in [Fail::CopySync, Fail::DirSync].into_iter().enumerate() {
        for seed in 0..16 {
            let (disk, model, name, at) = crashed_log(seed, 18, RECORD);
            disk.set_faults(lose.clone());
            let (wal, plan) = open_planned(
                &disk,
                Plan {
                    fail: Some((fail, disk.clone())),
                    ..Plan::default()
                },
            );
            disk.set_faults(Faults::default());
            assert!(wal.is_err(), "{fail:?}, seed {seed}: the open went on");
            assert!(
                plan.lock().unwrap().fail.is_none(),
                "{fail:?}, seed {seed}: the open made no such call"
            );
            // A failed directory sync can keep the copy's name all the same:
            // then nothing is in doubt.
            if disk.durable_names("wal").iter().any(|n| n == COPY) {
                continue;
            }
            struck[k] += 1;
            // The next open, the machine still up, stopped by a crash that
            // leaves a block of its write over the last batch as noise.
            let (wal, plan) = open_planned(
                &disk,
                Plan {
                    noise: Some((name.clone(), at)),
                    ..Plan::default()
                },
            );
            assert!(wal.is_err(), "{fail:?}, seed {seed}: the next open went on");
            assert!(
                plan.lock().unwrap().noise.is_none(),
                "{fail:?}, seed {seed}: the next open did not write the last batch"
            );
            disk.crash();
            if let Err(e) = opens_holding(&disk, &model) {
                failed.push(format!("{fail:?}, seed {seed}: {e}"));
            }
        }
    }
    assert!(
        struck.iter().all(|n| *n > 0),
        "no seed left the copy in doubt: {struck:?}"
    );
    assert!(failed.is_empty(), "{failed:?}");
}

/// What a torn batch left where its header goes, in
/// [`a_block_of_the_zeros_after_a_torn_batch_left_as_noise_never_makes_the_next_open_refuse`].
#[derive(Clone, Copy, Debug)]
enum Slot {
    /// Its header, whole, over a body torn after its first sector.
    Whole,
    /// A header a write stopped inside of: its last byte zero, and nothing
    /// after it.
    StoppedInside,
    /// Such a header on the disk, and zeros in the cache: an open wrote
    /// them, and the sync of that write failed.
    ZerosInTheCacheAlone,
}

/// An open after a crash that tore the last batch writes zeros after the
/// end of the log (D133). Where the torn batch left its header, whole or
/// one a write stopped inside of, the next open takes the batch as torn only
/// if zeros follow what it left (D132), and the open makes the header zeros
/// last (D509). A crash that leaves a block of the open's zeros as noise
/// then leaves a log the next open must not refuse, since it lost nothing:
/// no zeros go past what the torn batch left until its header is zeros, and
/// durable so, whatever the cache shows.
#[test]
fn a_block_of_the_zeros_after_a_torn_batch_left_as_noise_never_makes_the_next_open_refuse() {
    let lose = Faults {
        crash_keep: (0, 1),
        crash_tear: (0, 1),
        ..Faults::default()
    };
    let mut failed = Vec::new();
    let mut cases = 0;
    // The torn batch is the first of its segment, its header in the unit
    // of the segment's header, or the second, its header at the start of
    // a unit.
    for whole in [16, 17] {
        for slot in [Slot::Whole, Slot::StoppedInside, Slot::ZerosInTheCacheAlone] {
            let header = (whole % 16) as u64 * BLOCK;
            let header = header.max(64);
            // Every block after the unit that holds the torn header.
            for block in (header / BLOCK + 1..SEGMENT / BLOCK).map(|b| b * BLOCK) {
                cases += 1;
                let what = format!("{whole} whole, {slot:?}, a block at {block}");
                let (disk, model) = torn_log(whole, false);
                let (name, bytes) = last_segment(&disk);
                assert_eq!(
                    &bytes[header as usize..header as usize + 3],
                    b"ZRB",
                    "{what}"
                );
                if !matches!(slot, Slot::Whole) {
                    // Its last byte and the rest of its sector zeros.
                    let sector_end = (header / 512 + 1) * 512;
                    for i in (header + 47..sector_end).filter(|i| bytes[*i as usize] != 0) {
                        assert!(disk.corrupt("wal", &name, i, bytes[i as usize]));
                    }
                }
                if matches!(slot, Slot::ZerosInTheCacheAlone) {
                    let mut file = disk.dir("wal").open(&name).unwrap();
                    file.write_at(header, &[0u8; 48]).unwrap();
                    disk.set_faults(lose.clone());
                    disk.fail_next_syncs_in("wal", 1);
                    assert!(file.sync().is_err(), "{what}");
                    disk.set_faults(Faults::default());
                }
                let (wal, plan) = open_planned(
                    &disk,
                    Plan {
                        noise: Some((name.clone(), block)),
                        ..Plan::default()
                    },
                );
                if wal.is_ok() || plan.lock().unwrap().noise.is_some() {
                    failed.push(format!("{what}: the open did not write the block"));
                    continue;
                }
                disk.crash();
                if let Err(e) = opens_holding(&disk, &model) {
                    failed.push(format!("{what}: {e}"));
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

/// A record that a batch of one record of it takes three units of 4 KiB,
/// its header and padding included.
const LONG: usize = 10_000;

/// Sets `range` of the file `name` to zeros, on the medium as well as in the
/// cache.
fn zero(disk: &SimDisk, name: &str, range: std::ops::Range<u64>) {
    let bytes = disk.read_file("wal", name).unwrap();
    for i in range.filter(|i| bytes[*i as usize] != 0) {
        assert!(disk.corrupt("wal", name, i, bytes[i as usize]));
    }
}

/// Leaves `range` of the file `name` as noise, on the medium as well as in
/// the cache.
fn scramble(disk: &SimDisk, name: &str, range: std::ops::Range<u64>, seed: u64) {
    let mut rng = Rng::new(seed);
    for i in range {
        assert!(disk.corrupt("wal", name, i, rng.below(255) as u8 + 1));
    }
}

/// How the last batch of [`torn_long_log`] was torn.
#[derive(Clone, Copy, Debug)]
enum Long {
    /// Its header whole, and all of it written but a sector of the unit
    /// after the header's: its body fails its checksum, and what it left
    /// reaches two units past the header's.
    SectorLost,
    /// The unit of its header left as noise, the units after it written.
    HeaderUnitAsNoise,
}

/// A log of two acknowledged batches of one record of [`LONG`] bytes, and a
/// third torn by a crash as `how` says. Returns the disk and the records
/// acknowledged.
fn torn_long_log(how: Long) -> (SimDisk, Vec<Vec<u8>>) {
    let (disk, mut model, name, at) = crashed_log(3, 3, LONG);
    model.pop();
    // The header starts the unit the record starts in, and the record ends
    // two units past it.
    let unit = at - at % BLOCK;
    let bytes = disk.read_file("wal", &name).unwrap();
    assert_eq!(&bytes[unit as usize..unit as usize + 3], b"ZRB");
    let end = at + LONG as u64;
    assert!(end > unit + 2 * BLOCK && end <= unit + 3 * BLOCK);
    match how {
        Long::SectorLost => zero(&disk, &name, unit + BLOCK..unit + BLOCK + 512),
        Long::HeaderUnitAsNoise => scramble(&disk, &name, unit..unit + BLOCK, 3),
    }
    (disk, model)
}

/// An open after a crash that tore the last batch past the unit of its
/// header writes zeros over what the batch left, as far as where zeros had
/// to start after it, before the header steps of D509, and syncs them. A
/// write of the open that fails part way, after any number of its bytes,
/// then never leaves a header a write stopped inside of with the rest of
/// the torn batch still after it, which the next open would refuse (D132):
/// the next open reads the log as it was, with every acknowledged record, a
/// crash in between or not.
#[test]
fn a_write_at_open_that_fails_part_way_after_a_long_torn_batch_leaves_a_log_the_next_open_reads() {
    let faults = Faults {
        crash_scramble: (1, 2),
        ..Faults::default()
    };
    let mut failed = Vec::new();
    let mut cases = 0;
    for how in [Long::SectorLost, Long::HeaderUnitAsNoise] {
        let (disk, model) = torn_long_log(how);
        let (wal, writes) = open_cut(&disk, None);
        let mut wal = wal.unwrap_or_else(|e| panic!("{how:?}: the open failed: {e}"));
        holds(&mut wal, &model).unwrap();
        assert!(writes > 0, "{how:?}: the open made no write");
        for write in 0..writes {
            for take in takes(SEGMENT as usize) {
                for crash in [false, true] {
                    cases += 1;
                    let (disk, _) = torn_long_log(how);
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
                            "{how:?}, write {write}, {take} bytes, crash {crash}: {e}"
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

/// Segment 1 of a log of format 1, as zero-rs 0.2 wrote one, of [`SEGMENT`]
/// bytes, holding a batch of one record for each of `records`, from
/// position 1 on, one after the other with no padding. Returns its bytes
/// and where each batch starts.
fn old_segment(records: &[Vec<u8>]) -> (Vec<u8>, Vec<u64>) {
    let mut b = vec![0u8; SEGMENT as usize];
    b[0..8].copy_from_slice(b"ZRWAL\0\0\x01");
    b[8..16].copy_from_slice(&1u64.to_le_bytes());
    b[16..24].copy_from_slice(&1u64.to_le_bytes());
    b[24..32].copy_from_slice(&SEGMENT.to_le_bytes());
    let crc = crc32c(&b[..60]);
    b[60..64].copy_from_slice(&crc.to_le_bytes());
    let mut at = 64;
    let mut starts = Vec::new();
    for (i, record) in records.iter().enumerate() {
        let mut body = (record.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(record);
        let h = &mut b[at..at + 32];
        h[0..4].copy_from_slice(b"ZRB1");
        h[4..8].copy_from_slice(&1u32.to_le_bytes());
        h[8..16].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        h[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
        h[20..24].copy_from_slice(&crc32c(&body).to_le_bytes());
        let crc = crc32c(&h[..28]);
        h[28..32].copy_from_slice(&crc.to_le_bytes());
        b[at + 32..at + 32 + body.len()].copy_from_slice(&body);
        starts.push(at as u64);
        at += 32 + body.len();
    }
    (b, starts)
}

/// In a log of format 1, as zero-rs 0.2 wrote one, batches are not padded,
/// and where zeros had to start after a torn batch need not be on a unit.
/// The first write of the open after the crash reaches from the start of
/// the unit of the last whole batch to the end of the unit where those
/// zeros start, the torn batch's header kept, and a crash in the middle of
/// it can leave any block of it as noise. Where that is the block where the
/// zeros start, the next open refuses the log ("batch body fails its
/// checksum"), though it lost nothing; so it does where it is the block of
/// the torn header, since noise there is the end of the log only in a log
/// whose batches end on the unit (D510). It never cuts the log short
/// quietly, and every other block costs nothing: the copy the open kept
/// puts back what was acknowledged (D511), and the rest of the torn batch
/// is cut off.
#[test]
fn a_block_left_as_noise_while_an_open_settles_a_log_of_format_1_is_refused_or_costs_nothing() {
    // A whole batch, and a torn one whose header starts a sector, whole,
    // with a sector of its body lost and where zeros had to start after it
    // in the middle of the block two blocks past the header's.
    let records = [vec![1u8; 5020], vec![2u8; 10_000]];
    let model = records[..1].to_vec();
    let name = "0000000001.seg";
    let mut failed = Vec::new();
    for block in 0..SEGMENT / BLOCK {
        let (mut bytes, starts) = old_segment(&records);
        let header = starts[1];
        let zeros_from = header + 32 + 4 + 10_000;
        assert_eq!((header, zeros_from), (5120, 15_156));
        bytes[2 * BLOCK as usize..2 * BLOCK as usize + 512].fill(0);
        let disk = SimDisk::new(block, SimClock::new(0));
        let dir = disk.dir("wal");
        let mut file = dir.create(name).unwrap();
        file.write_at(0, &bytes).unwrap();
        file.sync().unwrap();
        drop(file);
        dir.sync().unwrap();
        // The open after the crash that tore the batch, stopped by a crash
        // that leaves the block as noise.
        let (wal, plan) = open_planned(
            &disk,
            Plan {
                noise: Some((name.to_string(), block * BLOCK)),
                ..Plan::default()
            },
        );
        if wal.is_ok() || plan.lock().unwrap().noise.is_some() {
            failed.push(format!("block {block}: the open did not write it"));
            continue;
        }
        disk.crash();
        let refused = [header / BLOCK, zeros_from / BLOCK].contains(&block);
        match (refused, Wal::open(disk.dir("wal"), config())) {
            (false, Ok(mut wal)) => {
                if let Err(e) = holds(&mut wal, &model) {
                    failed.push(format!("block {block}: the open took a log of {e}"));
                }
            }
            (true, Err(LogError::Corrupt { detail, .. })) => {
                let why = "batch body fails its checksum";
                if block == zeros_from / BLOCK && !detail.contains(why) {
                    failed.push(format!("block {block}: refused for {detail}"));
                }
            }
            (true, Ok(wal)) => failed.push(format!(
                "block {block}: the log opened, ending at {:?}",
                wal.last()
            )),
            (_, Err(e)) => failed.push(format!("block {block}: the open failed: {e}")),
        }
    }
    assert!(failed.is_empty(), "{failed:?}");
}

/// A log of [`torn_on_unit`].
#[derive(Clone, Copy, Debug)]
struct OnUnit {
    /// The write unit its files report.
    unit: u64,
    /// The size of its segments.
    segment: u64,
    /// The batches acknowledged before the torn one.
    whole: usize,
    /// The length of the one record of each batch.
    len: usize,
    /// The units each batch takes, its padding included.
    units: u64,
}

impl OnUnit {
    fn config(self) -> WalConfig {
        WalConfig {
            segment_size: self.segment,
            ..WalConfig::default()
        }
    }
}

/// Batches of one record of [`RECORD`] bytes, each a unit of 16 KiB, and the
/// third torn, its header two units into the first segment.
const ON_16K: OnUnit = OnUnit {
    unit: 16 * 1024,
    segment: SEGMENT,
    whole: 2,
    len: RECORD,
    units: 1,
};

/// A log of `on.whole` acknowledged batches of one record of `on.len` bytes
/// on a disk whose files report the write unit `on.unit`, each padded to
/// it, and one more, torn by a crash after the first sector of its header,
/// its header left as `slot` says. Returns the disk, the records
/// acknowledged, the name of the segment, and where the torn header is.
fn torn_on_unit(on: OnUnit, slot: Slot) -> (SimDisk, Vec<Vec<u8>>, String, u64) {
    let clock = SimClock::new(0);
    let disk = SimDisk::new(on.unit, clock.clone());
    disk.set_write_unit(on.unit as usize);
    let mut wal = Wal::open(disk.dir("wal"), on.config()).unwrap();
    let mut model = Vec::new();
    for i in 0..=on.whole {
        let payload = vec![i as u8 + 1; on.len];
        append(&mut wal, &clock, &payload);
        model.push(payload);
    }
    drop(wal);
    disk.crash();
    model.pop();
    let (name, bytes) = last_segment(&disk);
    // The last batch header of the segment: each batch starts on the unit,
    // but its first, after the segment's header.
    let header = (0..bytes.len() as u64)
        .step_by(on.unit as usize)
        .map(|at| at.max(64))
        .filter(|at| bytes[*at as usize..].starts_with(b"ZRB"))
        .max()
        .unwrap();
    let sector_end = (header / 512 + 1) * 512;
    let mut file = disk.dir("wal").open(&name).unwrap();
    file.write_at(sector_end, &vec![0u8; (on.segment - sector_end) as usize])
        .unwrap();
    if !matches!(slot, Slot::Whole) {
        file.write_at(header + 47, &vec![0u8; (sector_end - header - 47) as usize])
            .unwrap();
    }
    file.sync().unwrap();
    if matches!(slot, Slot::ZerosInTheCacheAlone) {
        file.write_at(header, &[0u8; 48]).unwrap();
        disk.set_faults(Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        });
        disk.fail_next_syncs_in("wal", 1);
        assert!(file.sync().is_err());
        disk.set_faults(Faults::default());
    }
    (disk, model, name, header)
}

/// On the log `on` describes, whose torn header is at `header`: for every
/// slot, every block of the units the torn batch reaches, and the first
/// write of the open over the block or one after it, the open after the
/// crash that tore the batch, stopped by a crash that leaves that block as
/// noise, with nothing else of the write or with the rest of it. Checks
/// that the next open holds every acknowledged record. Returns the cases
/// that failed, and for each case, what it is and the bytes of the segment
/// it left before the next open.
fn noise_in_the_units_of_a_torn_batch(
    on: OnUnit,
    header: u64,
) -> (Vec<String>, Vec<(String, Vec<u8>)>) {
    let mut failed = Vec::new();
    let mut left = Vec::new();
    let first_unit = header - header % on.unit;
    for slot in [Slot::Whole, Slot::StoppedInside, Slot::ZerosInTheCacheAlone] {
        for block in 0..on.units * on.unit / BLOCK {
            // The first write over the block, or one after it.
            for after in 0..3 {
                for rest in [false, true] {
                    let what =
                        format!("{on:?}, {slot:?}, block {block}, write {after}, rest {rest}");
                    let (disk, model, name, at) = torn_on_unit(on, slot);
                    assert_eq!(at, header, "{what}: where the torn header is");
                    let (wal, plan) = open_planned_with(
                        &disk,
                        Plan {
                            noise: Some((name.clone(), first_unit + block * BLOCK)),
                            noise_after: after,
                            noise_and_rest: rest,
                            ..Plan::default()
                        },
                        on.config(),
                    );
                    if plan.lock().unwrap().noise.is_some() {
                        // The open made fewer writes over the block.
                        assert!(
                            after > 0 && wal.is_ok(),
                            "{what}: the open did not write it"
                        );
                        continue;
                    }
                    assert!(wal.is_err(), "{what}: the open went on");
                    disk.crash();
                    left.push((what.clone(), disk.read_file("wal", &name).unwrap()));
                    if let Err(e) = opens_holding_with(&disk, &model, on.config()) {
                        failed.push(format!("{what}: {e}"));
                    }
                }
            }
        }
    }
    (failed, left)
}

/// On a unit of several blocks, as a page of 16 KiB over blocks of 4 KiB,
/// each write of the open over the unit of a torn header covers all of it:
/// the zeros after the header, and the header steps of D509. A crash in the
/// middle of one can leave any block of the unit as noise, and the others
/// as they were or as the write made them, while the block of the header
/// holds a header a write stopped inside of, left by the torn write or by
/// the step before. Nothing but the torn batch lies in that unit, in a log
/// whose batches end on it, so the next open takes the batch as torn, and
/// refuses nothing: the log lost nothing.
#[test]
fn a_block_of_the_unit_of_a_torn_header_left_as_noise_never_makes_the_next_open_refuse() {
    let (failed, left) = noise_in_the_units_of_a_torn_batch(ON_16K, 2 * ON_16K.unit);
    assert!(
        failed.is_empty(),
        "{} of {} failed, the first: {:?}",
        failed.len(),
        left.len(),
        &failed[..failed.len().min(8)]
    );
    assert_eq!(left.len(), 48, "the cases that ran");
}

/// As [`a_block_of_the_unit_of_a_torn_header_left_as_noise_never_makes_the_next_open_refuse`],
/// where the torn batch is the first of its segment: its header follows the
/// segment's in the first block of the unit, and the open's writes over
/// that unit carry the segment's header too. The acknowledged records are
/// all in the segment before.
#[test]
fn noise_in_the_unit_of_a_torn_first_batch_of_a_segment_never_makes_the_next_open_refuse() {
    let on = OnUnit { whole: 4, ..ON_16K };
    let (failed, left) = noise_in_the_units_of_a_torn_batch(on, 64);
    assert!(
        failed.is_empty(),
        "{} of {} failed, the first: {:?}",
        failed.len(),
        left.len(),
        &failed[..failed.len().min(8)]
    );
    assert!(left.len() >= 48, "{} cases ran", left.len());
}

/// As [`a_block_of_the_unit_of_a_torn_header_left_as_noise_never_makes_the_next_open_refuse`],
/// where each batch takes two units, on a unit of 16 KiB and on one of 64
/// KiB: a block of either unit of the torn batch left as noise, in the
/// middle of any write of the open over it, never makes the next open
/// refuse.
#[test]
fn noise_in_the_units_of_a_torn_batch_longer_than_a_unit_never_makes_the_next_open_refuse() {
    let mut failed = Vec::new();
    for on in [
        OnUnit {
            segment: 8 * ON_16K.unit,
            len: 20_000,
            units: 2,
            ..ON_16K
        },
        OnUnit {
            unit: 64 * 1024,
            segment: 8 * 64 * 1024,
            whole: 2,
            len: 70_000,
            units: 2,
        },
    ] {
        let (f, left) = noise_in_the_units_of_a_torn_batch(on, 2 * on.units * on.unit);
        // Every block of the two units, at least in the first write over it.
        let blocks = (2 * on.unit / BLOCK) as usize;
        assert!(left.len() >= 3 * blocks, "{on:?}: {} cases ran", left.len());
        failed.extend(f);
    }
    assert!(
        failed.is_empty(),
        "{} failed, the first: {:?}",
        failed.len(),
        &failed[..failed.len().min(8)]
    );
}

/// The cases of
/// [`a_block_of_the_unit_of_a_torn_header_left_as_noise_never_makes_the_next_open_refuse`]
/// that only the rule for a unit of several blocks takes as torn after a
/// crash leave a header whose last byte is zero, as one a write stopped
/// inside of, and noise after it in another block of its unit. A close in
/// order says no write was in flight, so the same bytes after one are
/// damage, and the open reports them where the torn header is.
#[test]
fn noise_in_the_unit_of_a_header_whose_last_byte_is_zero_is_reported_after_a_close_in_order() {
    let on = ON_16K;
    let header = 2 * on.unit;
    let (failed, left) = noise_in_the_units_of_a_torn_batch(on, header);
    assert!(failed.is_empty(), "after a crash: {failed:?}");
    let (h, end) = (header as usize, (header + on.unit) as usize);
    let stopped: Vec<_> = left
        .into_iter()
        .filter(|(_, b)| {
            b[h..].starts_with(b"ZRB") && b[h + 47] == 0 && b[h + 48..end].iter().any(|x| *x != 0)
        })
        .collect();
    assert_eq!(stopped.len(), 18, "the cases only that rule takes");
    let mut wrong = Vec::new();
    for (what, bytes) in &stopped {
        // The acknowledged batches, closed in order, and then the segment
        // holding the bytes the case left.
        let clock = SimClock::new(0);
        let disk = SimDisk::new(on.unit, clock.clone());
        disk.set_write_unit(on.unit as usize);
        let mut wal = Wal::open(disk.dir("wal"), on.config()).unwrap();
        for i in 0..on.whole {
            let payload = vec![i as u8 + 1; on.len];
            append(&mut wal, &clock, &payload);
        }
        wal.close().unwrap();
        drop(wal);
        let (name, _) = last_segment(&disk);
        let mut file = disk.dir("wal").open(&name).unwrap();
        file.write_at(0, bytes).unwrap();
        file.sync().unwrap();
        drop(file);
        match Wal::open(disk.dir("wal"), on.config()) {
            Err(LogError::Corrupt { lsn, .. }) if lsn == Lsn(on.whole as u64 + 1) => {}
            Ok(wal) => wrong.push(format!("{what}: the log opened, ending at {}", wal.last())),
            Err(e) => wrong.push(format!("{what}: the open failed: {e}")),
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of {} after a close in order: {:?}",
        wrong.len(),
        stopped.len(),
        &wrong[..wrong.len().min(8)]
    );
}

/// The records of the third batch of [`rotted_on_unit`]: for one unit, one
/// record of [`RECORD`] bytes of `fill`; for two, 1,012 empty records, the
/// 4,048 bytes of the first block after the header as zeros, and then one
/// of 20,000 bytes of `fill`, which reaches into the second unit.
fn rotted_records(units: u64, fill: u8) -> Records {
    let mut records = Records::new();
    if units == 2 {
        for _ in 0..1012 {
            records.push(&[]);
        }
        records.push(&vec![fill; 20_000]);
    } else {
        records.push(&vec![fill; RECORD]);
    }
    records
}

/// A log on a disk whose files report a unit of 16 KiB, in segments of 8
/// units, of two acknowledged batches of one record each and a third,
/// acknowledged too, that takes `units` units ([`rotted_records`]), after a
/// crash that lost nothing; then the last byte of the third batch's header,
/// the top byte of its checksum, rots to zero. The first fill whose header
/// did not end in zero already is taken. Returns the disk.
fn rotted_on_unit(on: OnUnit, units: u64) -> SimDisk {
    let header = 2 * on.unit as usize;
    for fill in 1..=255u8 {
        let clock = SimClock::new(0);
        let disk = SimDisk::new(u64::from(fill), clock.clone());
        disk.set_write_unit(on.unit as usize);
        let mut wal = Wal::open(disk.dir("wal"), on.config()).unwrap();
        for i in 0..on.whole {
            append(&mut wal, &clock, &vec![i as u8 + 1; on.len]);
        }
        wal.begin_append(&rotted_records(units, fill)).unwrap();
        let last = loop {
            if let Some(result) = wal.poll_append() {
                break result.unwrap();
            }
            clock.advance(25_000);
        };
        let first = on.whole as u64 + 1;
        let count = if units == 2 { 1013 } else { 1 };
        assert_eq!(last, Lsn(first + count - 1), "{units} units");
        drop(wal);
        disk.crash();
        let (name, bytes) = last_segment(&disk);
        assert!(bytes[header..].starts_with(b"ZRB"), "{units} units");
        let next = header + (units * on.unit) as usize;
        assert!(
            bytes[next..].iter().all(|b| *b == 0),
            "{units} units: the third batch is the last"
        );
        if units == 2 {
            assert!(
                bytes[header + 48..header + BLOCK as usize]
                    .iter()
                    .all(|b| *b == 0)
            );
            assert!(
                bytes[header + on.unit as usize..next]
                    .iter()
                    .any(|b| *b != 0)
            );
        }
        if bytes[header + 47] == 0 {
            continue;
        }
        let mut file = disk.dir("wal").open(&name).unwrap();
        file.write_at(header as u64 + 47, &[0]).unwrap();
        file.sync().unwrap();
        return disk;
    }
    panic!("every header ended in zero");
}

/// What the rule for a unit of several blocks must still report after a
/// crash: the last batch, acknowledged, whose header's last byte rotted to
/// zero, with its body after the header in the header's block, on a batch
/// of one unit; and with the rest of that block zeros, as 1,012 empty
/// records leave it, and its body in the unit after, on a batch of two.
/// Neither is what a write that stopped inside the header leaves, whose
/// zeros run to the end of its block and on from the end of its unit, and
/// the open reports each where the batch is.
#[test]
fn a_header_whose_last_byte_rotted_to_zero_with_a_body_after_it_is_reported_on_a_unit_of_several_blocks()
 {
    let on = OnUnit {
        segment: 8 * ON_16K.unit,
        ..ON_16K
    };
    let mut wrong = Vec::new();
    for units in [1, 2] {
        let disk = rotted_on_unit(on, units);
        let at = Lsn(on.whole as u64 + 1);
        match Wal::open(disk.dir("wal"), on.config()) {
            Err(LogError::Corrupt { lsn, .. }) if lsn == at => {}
            Ok(wal) => wrong.push(format!(
                "{units} units: the log opened, ending at {}",
                wal.last()
            )),
            Err(e) => wrong.push(format!("{units} units: the open failed: {e}")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}
