//! The store that keeps one replica's log and superblock, for the
//! replicated cluster (DX0516).
//!
//! The log is a file per batch, named by the batch's first position. The
//! batch itself starts at byte 512. The sector before it holds the persist
//! record: a copy of the batch's header, written only once the batch is
//! durable. At start the record tells an append that never completed, which
//! is dropped, from a batch that completed and was damaged since, which is
//! faulty and never dropped.
//!
//! The store carries out [`DiskOp`]s in phases: [`BatchStore::begin`]
//! makes the first writes, and each [`BatchStore::step`] the next syncs
//! and writes, until the operation is done. A runtime runs every phase at
//! once ([`BatchStore::run`]); the simulator spreads them over time, so
//! that a crash can fall between any two. A write or a sync that fails is
//! never retried: the store reports it and stops, and opening it again
//! reads back what the files really hold.
//!
//! A batch is never written over in place unless the replica asks for it:
//! [`DiskOp::Replace`] writes a damaged batch again with the bytes of the
//! one that was there, in its own file, so a write torn by a crash harms no
//! other batch, and the persist record of the file still tells the batch as
//! one that completed (DX0549).

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use zr_cluster::{Boot, DiskDone, DiskOp, Found, OpenReader};
use zr_core::{LogError, LogReader, Lsn};
use zr_io::{Dir, File};
use zr_wal::batch::{BATCH_HEADER, BatchHeader, batch_records, check_batch, decode_batch_header};
use zr_wal::{SUPERBLOCK_NAME, Superblock, SuperblockState};

/// Where a batch starts in its file. The sector before it holds the
/// persist record.
pub const BATCH_AT: u64 = 512;

const SECTOR: usize = 512;

/// The name of the file of the batch that starts at `first`.
pub fn batch_file(first: u64) -> String {
    format!("{first:020}.batch")
}

/// The first position of the batch whose file is `name`, if it is the file
/// of a batch.
pub fn batch_of(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".batch")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// What the persist record of a file holds.
#[derive(Debug, PartialEq, Eq)]
enum Record {
    /// Zeros: it was never written.
    Zero,
    /// The header of the batch the file is for.
    Whole(BatchHeader),
    /// Something else: written and damaged since.
    Damaged,
}

fn record_of(bytes: &[u8], first: u64) -> Record {
    let sector = &bytes[..bytes.len().min(SECTOR)];
    if sector.iter().all(|b| *b == 0) {
        return Record::Zero;
    }
    if sector.len() == SECTOR
        && sector[BATCH_HEADER..].iter().all(|b| *b == 0)
        && let Ok(h) = decode_batch_header(&sector[..BATCH_HEADER])
        && h.first.0 == first
    {
        return Record::Whole(h);
    }
    Record::Damaged
}

/// The sector that records `frame` as complete: its header, then zeros.
fn record_for(frame: &[u8]) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    let n = frame.len().min(BATCH_HEADER);
    sector[..n].copy_from_slice(&frame[..n]);
    sector
}

/// A change in which batches a store holds durable, by chain hash, for
/// whoever checks what a group holds, as the simulator does (DX0546). A
/// store keeps them only once [`BatchStore::track_held`] is called. Damage
/// done to a batch after it was made durable does not undo that it was: the
/// store reports what its writes made durable, not what its disk shows
/// since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// The batch that starts at `first`, with chain hash `hash`, is
    /// durable: its write, its persist record and its name are synced.
    Durable {
        /// Where the batch starts.
        first: u64,
        /// Its chain hash.
        hash: u64,
    },
    /// The batch that starts at `first` is being written over with the one
    /// with chain hash `hash`: whatever else it held there is gone.
    Writing {
        /// Where the batch starts.
        first: u64,
        /// The chain hash of what is written.
        hash: u64,
    },
    /// The batches that start after `after` are being removed.
    Above {
        /// The last position kept.
        after: u64,
    },
}

/// The chain hash of the batch in `frame`, if it has a header.
fn hash_of(frame: &[u8]) -> Option<(u64, u64)> {
    decode_batch_header(frame)
        .ok()
        .map(|h| (h.first.0, h.hash()))
}

fn read_all(file: &dyn File) -> io::Result<Vec<u8>> {
    let len = file.len()? as usize;
    let mut bytes = vec![0u8; len];
    let mut got = 0;
    while got < len {
        let n = file.read_at(got as u64, &mut bytes[got..])?;
        if n == 0 {
            bytes.truncate(got);
            break;
        }
        got += n;
    }
    Ok(bytes)
}

fn log_io(e: LogError) -> io::Error {
    match e {
        LogError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

/// What a start found and did, for the report of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootStats {
    /// Batches found faulty.
    pub faulty: u64,
    /// Appends that never completed, dropped.
    pub dropped: u64,
    /// Persist records written for batches that lacked a whole one.
    pub recorded: u64,
    /// Superblocks whose two copies were both damaged, made again.
    pub remade: u64,
    /// Superblocks that could not be trusted.
    pub untrusted: u64,
}

/// What a store did while it ran, for the report of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreStats {
    /// Batches appended.
    pub appended: u64,
    /// Faulty batches written over.
    pub replaced: u64,
    /// Batch files removed by truncation.
    pub removed: u64,
    /// Batches read.
    pub read: u64,
    /// Superblocks written.
    pub superblocks: u64,
    /// Operations that failed, after which the store stopped.
    pub failed: u64,
}

enum Job {
    /// An append (`new`) or a replace: the batch is in the cache, and the
    /// record follows once it is durable.
    Write {
        frame: Bytes,
        file: Box<dyn File>,
        new: bool,
    },
    Truncate {
        left: Vec<String>,
    },
    Read {
        first: u64,
    },
    Superblock(SuperblockState),
    /// An operation that failed as it started: reported at its time.
    Failed,
}

/// An operation under way, from [`BatchStore::begin`] to the
/// [`BatchStore::step`] that reports it done.
pub struct Pending {
    job: Job,
    phase: u32,
}

/// One replica's store, while the replica runs.
pub struct BatchStore {
    log: Arc<dyn Dir>,
    superblock: Superblock,
    stopped: bool,
    stats: StoreStats,
    held: Vec<Held>,
    tracked: bool,
}

impl BatchStore {
    /// Formats the superblock of a new replica: view 0 of the cluster and
    /// partition given, written once so that both copies are whole
    /// (DX0509). `log` is the directory of its batches and `meta` that of
    /// its superblock.
    pub fn format(
        log: &dyn Dir,
        meta: Arc<dyn Dir>,
        cluster_id: u64,
        partition: u32,
    ) -> io::Result<()> {
        let mut superblock = Superblock::open(meta).map_err(log_io)?;
        let state = SuperblockState {
            cluster_id,
            partition,
            ..SuperblockState::default()
        };
        superblock.write(&state).map_err(log_io)?;
        log.sync()
    }

    /// Whether `meta` holds a superblock: whether a replica was ever
    /// formatted there.
    pub fn formatted(meta: &dyn Dir) -> io::Result<bool> {
        meta.exists(SUPERBLOCK_NAME)
    }

    /// Opens the store as a replica starts, and says what it
    /// found. Everything it reports is durable when this returns: a replica
    /// that started after its process died, with the machine still up, may
    /// find writes that were never synced, and acts on them.
    pub fn boot(
        log: Arc<dyn Dir>,
        meta: Arc<dyn Dir>,
    ) -> io::Result<(BatchStore, Boot, BootStats)> {
        let mut stats = BootStats::default();
        let superblock = match Superblock::open(meta.clone()) {
            Ok(sb) => sb,
            Err(LogError::Io(e)) => return Err(e),
            Err(_) => {
                // Neither copy is whole: nothing in it can be used, and a
                // new one lets the replica write the view it recovers.
                stats.remade += 1;
                meta.remove(SUPERBLOCK_NAME)?;
                meta.sync()?;
                Superblock::open(meta.clone()).map_err(log_io)?
            }
        };
        let trusted = !superblock.damaged_copy() && superblock.generation() > 0;
        if !trusted {
            stats.untrusted += 1;
        }

        let mut names: Vec<(u64, String)> = log
            .list()?
            .into_iter()
            .filter_map(|name| batch_of(&name).map(|first| (first, name)))
            .collect();
        names.sort_unstable();
        let mut batches = Vec::with_capacity(names.len());
        let mut held = Vec::new();
        let last = names.len().checked_sub(1);
        for (i, (first, name)) in names.iter().enumerate() {
            let mut file = log.open(name)?;
            let bytes = read_all(&*file)?;
            let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]);
            let record = record_of(&bytes, *first);
            match check_batch(frame) {
                Ok(h) if h.first.0 == *first => {
                    if record != Record::Whole(h) {
                        file.write_at(0, &record_for(frame))?;
                        stats.recorded += 1;
                    }
                    held.push(Held::Durable {
                        first: *first,
                        hash: h.hash(),
                    });
                    batches.push(Found {
                        first: *first,
                        header: Some(h),
                        intact: true,
                    });
                }
                _ => {
                    let header = match record {
                        Record::Zero if Some(i) == last => {
                            // An append that never completed: never reported,
                            // so never acknowledged.
                            drop(file);
                            log.remove(name)?;
                            stats.dropped += 1;
                            continue;
                        }
                        Record::Whole(h) => Some(h),
                        Record::Zero | Record::Damaged => decode_batch_header(frame)
                            .ok()
                            .filter(|h| h.first.0 == *first),
                    };
                    stats.faulty += 1;
                    batches.push(Found {
                        first: *first,
                        header,
                        intact: false,
                    });
                }
            }
            file.sync()?;
        }
        log.sync()?;
        let boot = Boot {
            superblock: trusted.then(|| *superblock.state()),
            batches,
        };
        let store = BatchStore {
            log,
            superblock,
            stopped: false,
            stats: StoreStats::default(),
            held,
            tracked: false,
        };
        Ok((store, boot, stats))
    }

    /// Starts an operation: its first writes reach the cache. A store that
    /// has stopped fails it at its first step.
    pub fn begin(&mut self, op: DiskOp) -> Pending {
        if !self.tracked {
            self.held.clear();
        }
        let job = if self.stopped {
            Job::Failed
        } else {
            self.job(op).unwrap_or(Job::Failed)
        };
        Pending { job, phase: 0 }
    }

    /// Takes the next phase of `pending`. Returns its report once it is
    /// done. After a report of [`DiskDone::Failed`] the store has stopped.
    pub fn step(&mut self, pending: &mut Pending) -> Option<DiskDone> {
        pending.phase += 1;
        let done = match self.phase(&mut pending.job, pending.phase) {
            Ok(None) => return None,
            Ok(Some(done)) => done,
            Err(_) => DiskDone::Failed,
        };
        if done == DiskDone::Failed && !self.stopped {
            self.stats.failed += 1;
            self.stopped = true;
        }
        Some(done)
    }

    /// Carries out `op` from start to end.
    pub fn run(&mut self, op: DiskOp) -> DiskDone {
        let mut pending = self.begin(op);
        loop {
            if let Some(done) = self.step(&mut pending) {
                return done;
            }
        }
    }

    /// Whether the store has stopped after a failure.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// What the store has done.
    pub fn stats(&self) -> &StoreStats {
        &self.stats
    }

    /// Keeps every change in which batches the store holds durable, from
    /// its start, until [`BatchStore::take_held`] takes them. Without it
    /// the store keeps only those of the operation under way, so that a
    /// store nobody asks holds nothing that grows.
    pub fn track_held(&mut self) {
        self.tracked = true;
    }

    /// The changes in which batches it holds durable since this was last
    /// called.
    pub fn take_held(&mut self) -> Vec<Held> {
        std::mem::take(&mut self.held)
    }

    fn job(&mut self, op: DiskOp) -> io::Result<Job> {
        Ok(match op {
            DiskOp::Append { first, frame } => {
                let mut file = self.log.create(&batch_file(first))?;
                file.write_at(BATCH_AT, &frame)?;
                Job::Write {
                    frame,
                    file,
                    new: true,
                }
            }
            DiskOp::Replace { first, frame } => {
                if let Some((_, hash)) = hash_of(&frame) {
                    self.held.push(Held::Writing { first, hash });
                }
                let mut file = self.log.open(&batch_file(first))?;
                file.write_at(BATCH_AT, &frame)?;
                file.set_len(BATCH_AT + frame.len() as u64)?;
                Job::Write {
                    frame,
                    file,
                    new: false,
                }
            }
            DiskOp::Truncate { after } => {
                self.held.push(Held::Above { after });
                let mut left: Vec<(u64, String)> = self
                    .log
                    .list()?
                    .into_iter()
                    .filter_map(|name| batch_of(&name).map(|first| (first, name)))
                    .filter(|(first, _)| *first > after)
                    .collect();
                // Removed from the highest down, so that whatever a crash
                // keeps, the log has no gap.
                left.sort_unstable_by(|a, b| b.cmp(a));
                Job::Truncate {
                    left: left.into_iter().map(|(_, name)| name).collect(),
                }
            }
            DiskOp::Read { first } => Job::Read { first },
            DiskOp::Superblock(state) => Job::Superblock(state),
        })
    }

    /// One phase of the work under way. Returns the report once it is done.
    fn phase(&mut self, job: &mut Job, phase: u32) -> io::Result<Option<DiskDone>> {
        match job {
            Job::Failed => Ok(Some(DiskDone::Failed)),
            Job::Write { frame, file, new } => {
                if phase == 1 {
                    file.sync()?;
                    file.write_at(0, &record_for(frame))?;
                    return Ok(None);
                }
                file.sync()?;
                if *new {
                    self.log.sync()?;
                    self.stats.appended += 1;
                } else {
                    self.stats.replaced += 1;
                }
                if let Some((first, hash)) = hash_of(frame) {
                    self.held.push(Held::Durable { first, hash });
                }
                Ok(Some(DiskDone::Done))
            }
            Job::Truncate { left } => {
                let Some(name) = left.first().cloned() else {
                    return Ok(Some(DiskDone::Done));
                };
                self.log.remove(&name)?;
                self.log.sync()?;
                left.remove(0);
                self.stats.removed += 1;
                Ok(if left.is_empty() {
                    Some(DiskDone::Done)
                } else {
                    None
                })
            }
            Job::Read { first } => {
                self.stats.read += 1;
                let bytes = match self.log.open(&batch_file(*first)) {
                    Ok(file) => {
                        let bytes = read_all(&*file)?;
                        let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]);
                        Some(Bytes::copy_from_slice(frame))
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e),
                };
                Ok(Some(DiskDone::Read(bytes)))
            }
            Job::Superblock(state) => {
                let state = *state;
                self.superblock.write(&state).map_err(log_io)?;
                self.stats.superblocks += 1;
                Ok(Some(DiskDone::Done))
            }
        }
    }
}

/// A reader of the log a [`BatchStore`] keeps, read as it is on disk now.
///
/// It has no end of its own, and reads whatever the files hold, so it is
/// only of use behind the replica's read point
/// ([`Bounded`](zr_cluster::Bounded)), which keeps it to batches that are
/// committed, whole and written, and so no longer change. A batch it finds
/// damaged is reported as [`LogError::Corrupt`].
pub struct BatchReader {
    log: Arc<dyn Dir>,
    /// The first and last positions of the batch read last.
    seen: Option<(u64, u64)>,
}

impl BatchReader {
    /// A reader of the batches in `log`.
    pub fn new(log: Arc<dyn Dir>) -> BatchReader {
        BatchReader { log, seen: None }
    }

    /// Opens readers of the batches in `log`.
    pub fn opener(log: Arc<dyn Dir>) -> OpenReader {
        Arc::new(move || Ok(Box::new(BatchReader::new(log.clone())) as Box<dyn LogReader>))
    }

    /// The batch that holds `lsn`: its first position and its frame.
    fn batch(&mut self, lsn: u64) -> io::Result<Option<(u64, Vec<u8>)>> {
        let first = match self.seen {
            Some((first, last)) if first <= lsn && lsn <= last => first,
            Some((_, last)) if lsn == last + 1 => lsn,
            _ => {
                let found = self
                    .log
                    .list()?
                    .iter()
                    .filter_map(|name| batch_of(name))
                    .filter(|&first| first <= lsn)
                    .max();
                let Some(first) = found else {
                    return Ok(None);
                };
                first
            }
        };
        let file = match self.log.open(&batch_file(first)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let bytes = read_all(&*file)?;
        let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]).to_vec();
        Ok(Some((first, frame)))
    }
}

impl LogReader for BatchReader {
    /// No end of its own: the read point is the end.
    fn last(&self) -> Lsn {
        Lsn(u64::MAX - 1)
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let mut at = from;
        let mut left = max;
        while left > 0 {
            let Some((first, frame)) = self.batch(at.0)? else {
                break;
            };
            let header = check_batch(&frame).map_err(|e| LogError::Corrupt {
                lsn: Lsn(first),
                detail: e.to_string(),
            })?;
            if header.first.0 != first || header.last() < at {
                break;
            }
            self.seen = Some((first, header.last().0));
            for (j, record) in batch_records(&frame).enumerate() {
                let lsn = Lsn(first + j as u64);
                if lsn < at {
                    continue;
                }
                if left == 0 {
                    break;
                }
                visit(lsn, record)?;
                at = lsn.next();
                left -= 1;
            }
        }
        Ok(at)
    }

    /// The store keeps every batch until its replica removes it.
    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{Lsn, Records};
    use zr_io::{Faults, SimClock, SimDisk};
    use zr_wal::encode_batch;

    const LOG: &str = "log";
    const META: &str = "meta";

    fn frame(first: u64, parent: u64, payload: &[u8]) -> (Bytes, u64) {
        let mut records = Records::new();
        records.push(payload);
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(first), 1, parent, &records);
        (Bytes::from(out), hash)
    }

    fn formatted(seed: u64) -> SimDisk {
        let disk = SimDisk::new(seed, SimClock::new(0));
        BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap();
        disk
    }

    fn boot(disk: &SimDisk) -> (BatchStore, Boot, BootStats) {
        BatchStore::boot(disk.dir(LOG), disk.dir(META)).unwrap()
    }

    /// Appends batches of one record each at 1, 2, ... and returns their
    /// frames.
    fn append(store: &mut BatchStore, count: u64, payload: &[u8]) -> Vec<Bytes> {
        let mut parent = 0;
        let mut frames = Vec::new();
        for first in 1..=count {
            let (f, h) = frame(first, parent, payload);
            parent = h;
            let op = DiskOp::Append {
                first,
                frame: f.clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
            frames.push(f);
        }
        frames
    }

    #[test]
    fn what_a_store_ran_whole_survives_a_crash_and_reads_back() {
        let disk = formatted(1);
        assert!(BatchStore::formatted(&*disk.dir(META)).unwrap());
        let (mut store, boot_found, _) = boot(&disk);
        assert!(boot_found.batches.is_empty());
        let frames = append(&mut store, 3, b"payload");
        assert_eq!(
            store.run(DiskOp::Read { first: 2 }),
            DiskDone::Read(Some(frames[1].clone()))
        );
        assert_eq!(store.run(DiskOp::Read { first: 9 }), DiskDone::Read(None));
        assert_eq!(store.stats().appended, 3);
        drop(store);
        disk.crash();
        let (_, found, stats) = boot(&disk);
        assert_eq!(found.batches.len(), 3);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats, BootStats::default());
    }

    #[test]
    fn a_disk_never_formatted_is_told_from_one_that_was() {
        let disk = SimDisk::new(2, SimClock::new(0));
        assert!(!BatchStore::formatted(&*disk.dir(META)).unwrap());
    }

    #[test]
    fn a_damaged_batch_written_again_is_whole_and_its_neighbours_are_untouched() {
        let disk = formatted(3);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 3, &[5u8; 700]);
        drop(store);
        assert!(disk.corrupt(LOG, &batch_file(2), BATCH_AT + 600, 0x10));
        let before = [
            disk.read_file(LOG, &batch_file(1)),
            disk.read_file(LOG, &batch_file(3)),
        ];
        let (mut store, found, stats) = boot(&disk);
        assert_eq!(stats.faulty, 1);
        assert!(!found.batches[1].intact);
        let op = DiskOp::Replace {
            first: 2,
            frame: frames[1].clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, stats) = boot(&disk);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats.faulty, 0);
        let after = [
            disk.read_file(LOG, &batch_file(1)),
            disk.read_file(LOG, &batch_file(3)),
        ];
        assert_eq!(before, after);
    }

    #[test]
    fn a_repair_torn_or_scrambled_by_a_crash_harms_no_other_batch_and_is_never_dropped() {
        for seed in 0..64 {
            let disk = formatted(100 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 3, &[6u8; 1500]);
            drop(store);
            // The last batch is damaged, and its repair is cut short by a
            // crash that tears every write it had not synced, scrambling
            // what it can.
            assert!(disk.corrupt(LOG, &batch_file(3), BATCH_AT + 900, 0x01));
            let before = [
                disk.read_file(LOG, &batch_file(1)),
                disk.read_file(LOG, &batch_file(2)),
            ];
            let (mut store, _, _) = boot(&disk);
            disk.set_faults(Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                crash_scramble: (1, 1),
                ..Faults::default()
            });
            let mut pending = store.begin(DiskOp::Replace {
                first: 3,
                frame: frames[2].clone(),
            });
            if seed % 2 == 1 {
                // Or later: the batch is synced and its record is being
                // written.
                assert_eq!(store.step(&mut pending), None);
            }
            drop(pending);
            drop(store);
            disk.crash();
            let (_, found, stats) = boot(&disk);
            assert_eq!(found.batches.len(), 3, "seed {seed}: a batch was dropped");
            assert!(found.batches[..2].iter().all(|b| b.intact));
            assert_eq!(found.batches[2].first, 3);
            assert_eq!(stats.dropped, 0);
            let after = [
                disk.read_file(LOG, &batch_file(1)),
                disk.read_file(LOG, &batch_file(2)),
            ];
            assert_eq!(before, after, "seed {seed}: a neighbour changed");
        }
    }

    #[test]
    fn a_failed_write_stops_the_store_and_what_follows_fails() {
        let disk = formatted(4);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 1, b"one");
        disk.fail_next_writes_in(LOG, 1);
        let (f, _) = frame(2, 0, b"two");
        assert_eq!(
            store.run(DiskOp::Append { first: 2, frame: f }),
            DiskDone::Failed
        );
        assert!(store.stopped());
        assert_eq!(store.run(DiskOp::Read { first: 1 }), DiskDone::Failed);
        assert_eq!(store.stats().failed, 1);
    }

    #[test]
    fn a_store_nobody_asks_keeps_no_record_of_what_it_holds() {
        let disk = formatted(5);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 50, b"x");
        assert!(store.take_held().len() <= 2);
        drop(store);

        let (mut store, _, _) = boot(&disk);
        store.track_held();
        let (f, _) = frame(51, 0, b"y");
        assert_eq!(
            store.run(DiskOp::Append {
                first: 51,
                frame: f
            }),
            DiskDone::Done
        );
        // The fifty found at the start, then the one written.
        assert_eq!(store.take_held().len(), 51);
    }
}
