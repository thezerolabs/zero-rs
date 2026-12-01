//! The store that keeps one replica's log and superblock on its simulated
//! disk (DX0516).
//!
//! The log is a file per batch, named by the batch's first position. The
//! batch itself starts at byte 512. The sector before it holds the persist
//! record: a copy of the batch's header, written only once the batch is
//! durable. At start the record tells an append that never completed, which
//! is dropped, from a batch that completed and was damaged since, which is
//! faulty and never dropped.
//!
//! Operations run one after another in the order given, each in phases
//! that take time, so that a crash can fall between any two of them.

use std::collections::VecDeque;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use zr_base::Rng;
use zr_cluster::{Boot, DiskDone, DiskOp, Found};
use zr_core::{LogError, Nanos};
use zr_io::{Dir, File, SimDisk};
use zr_wal::batch::{BATCH_HEADER, BatchHeader, check_batch, decode_batch_header};
use zr_wal::{SUPERBLOCK_NAME, Superblock, SuperblockState};

/// The directory of a replica's log on its disk: one file per batch.
pub const CLUSTER_LOG_DIR: &str = "log";
/// The directory of a replica's superblock on its disk.
pub const CLUSTER_META_DIR: &str = "meta";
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

/// A change in which batches a store holds durable, by chain hash, for the
/// checks of a group that serves an application (DX0544). Damage done to a
/// batch after it was made durable does not undo that it was: the store
/// reports what its writes made durable, not what its disk shows since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Held {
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

struct Work {
    job: Job,
    phase: u32,
    due: Nanos,
}

/// One replica's store, while the replica runs.
pub struct ReplicaStore {
    log: Arc<dyn Dir>,
    superblock: Superblock,
    rng: Rng,
    latency: (Nanos, Nanos),
    queue: VecDeque<DiskOp>,
    work: Option<Work>,
    stopped: bool,
    stats: StoreStats,
    held: Vec<Held>,
}

impl ReplicaStore {
    /// Formats the superblock of a new replica on `disk`: view 0 of the
    /// cluster and partition given, written once so that both copies are
    /// whole (DX0509).
    pub fn format(disk: &SimDisk, cluster_id: u64, partition: u32) -> io::Result<()> {
        let mut superblock = Superblock::open(disk.dir(CLUSTER_META_DIR)).map_err(log_io)?;
        let state = SuperblockState {
            cluster_id,
            partition,
            ..SuperblockState::default()
        };
        superblock.write(&state).map_err(log_io)?;
        disk.dir(CLUSTER_LOG_DIR).sync()
    }

    /// Opens the store on `disk` as a replica starts, and says what it
    /// found. Everything it reports is durable when this returns: a replica
    /// that started after its process died, with the machine still up, may
    /// find writes that were never synced, and acts on them.
    pub fn boot(
        disk: &SimDisk,
        seed: u64,
        latency: (Nanos, Nanos),
    ) -> io::Result<(ReplicaStore, Boot, BootStats)> {
        let mut stats = BootStats::default();
        let meta = disk.dir(CLUSTER_META_DIR);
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

        let log = disk.dir(CLUSTER_LOG_DIR);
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
        let store = ReplicaStore {
            log,
            superblock,
            rng: Rng::new(seed),
            latency,
            queue: VecDeque::new(),
            work: None,
            stopped: false,
            stats: StoreStats::default(),
            held,
        };
        Ok((store, boot, stats))
    }

    /// Takes an operation at time `now`. It starts at once if nothing else
    /// is under way.
    pub fn give(&mut self, op: DiskOp, now: Nanos) {
        if self.stopped {
            return;
        }
        self.queue.push_back(op);
        if self.work.is_none() {
            self.start_next(now);
        }
    }

    /// When the operation under way takes its next step, if one is.
    pub fn due(&self) -> Option<Nanos> {
        self.work.as_ref().map(|w| w.due)
    }

    /// Whether the store has stopped after a failure.
    pub fn stopped(&self) -> bool {
        self.stopped
    }

    /// What the store has done.
    pub fn stats(&self) -> &StoreStats {
        &self.stats
    }

    /// The changes in which batches it holds durable since this was last
    /// called.
    pub(crate) fn take_held(&mut self) -> Vec<Held> {
        std::mem::take(&mut self.held)
    }

    /// Takes the next step of the operation under way, which is due at or
    /// before `now`. Returns its report if it is done; the next operation
    /// then starts at once.
    pub fn advance(&mut self, now: Nanos) -> Option<DiskDone> {
        let mut work = self.work.take()?;
        work.phase += 1;
        let done = match self.step(&mut work) {
            Ok(None) => {
                work.due = now + self.delay();
                self.work = Some(work);
                return None;
            }
            Ok(Some(done)) => done,
            Err(_) => DiskDone::Failed,
        };
        if done == DiskDone::Failed {
            self.stats.failed += 1;
            self.stopped = true;
            self.queue.clear();
        } else {
            self.start_next(now);
        }
        Some(done)
    }

    fn delay(&mut self) -> Nanos {
        let (lo, hi) = self.latency;
        let lo = lo.max(1);
        self.rng.range(lo, hi.max(lo))
    }

    /// Starts the next operation: its first writes reach the cache now.
    fn start_next(&mut self, now: Nanos) {
        let Some(op) = self.queue.pop_front() else {
            return;
        };
        let job = match self.begin(op) {
            Ok(job) => job,
            Err(_) => Job::Failed,
        };
        let due = now + self.delay();
        self.work = Some(Work { job, phase: 0, due });
    }

    fn begin(&mut self, op: DiskOp) -> io::Result<Job> {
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
    fn step(&mut self, work: &mut Work) -> io::Result<Option<DiskDone>> {
        match &mut work.job {
            Job::Failed => Ok(Some(DiskDone::Failed)),
            Job::Write { frame, file, new } => {
                if work.phase == 1 {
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

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{Lsn, Records};
    use zr_io::SimClock;
    use zr_wal::encode_batch;

    fn frame(first: u64, parent: u64, payloads: &[&[u8]]) -> (Bytes, u64) {
        let mut records = Records::new();
        for p in payloads {
            records.push(p);
        }
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(first), 1, parent, &records);
        (Bytes::from(out), hash)
    }

    fn disk() -> SimDisk {
        let disk = SimDisk::new(3, SimClock::new(0));
        ReplicaStore::format(&disk, 9, 0).unwrap();
        disk
    }

    /// Runs every operation given to completion and returns the reports.
    fn finish(store: &mut ReplicaStore) -> Vec<DiskDone> {
        let mut now = 0;
        let mut done = Vec::new();
        while let Some(due) = store.due() {
            now = now.max(due);
            if let Some(d) = store.advance(now) {
                done.push(d);
            }
        }
        done
    }

    #[test]
    fn a_completed_append_survives_a_crash_and_reads_back() {
        let disk = disk();
        let (mut store, boot, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert!(boot.batches.is_empty());
        assert!(
            boot.superblock.is_some(),
            "a formatted superblock is trusted"
        );
        let (a, ha) = frame(1, 0, &[b"one", b"two"]);
        let (b, _) = frame(3, ha, &[b"three"]);
        store.give(
            DiskOp::Append {
                first: 1,
                frame: a.clone(),
            },
            0,
        );
        store.give(DiskOp::Append { first: 3, frame: b }, 0);
        store.give(DiskOp::Read { first: 1 }, 0);
        let done = finish(&mut store);
        assert_eq!(
            done,
            vec![DiskDone::Done, DiskDone::Done, DiskDone::Read(Some(a))]
        );
        drop(store);
        disk.crash();
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert_eq!(boot.batches.len(), 2);
        assert!(boot.batches.iter().all(|b| b.intact));
        assert_eq!(stats, BootStats::default());
    }

    #[test]
    fn an_append_that_never_completed_is_dropped_and_a_damaged_batch_is_faulty() {
        let disk = disk();
        let (mut store, _, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        let (a, ha) = frame(1, 0, &[&[7u8; 900]]);
        store.give(DiskOp::Append { first: 1, frame: a }, 0);
        finish(&mut store);
        drop(store);
        // The next append, as a crash left it: its file is there with part
        // of the batch, and its record was never written.
        let (b, _) = frame(2, ha, &[&[8u8; 900]]);
        let log = disk.dir(CLUSTER_LOG_DIR);
        let mut file = log.create(&batch_file(2)).unwrap();
        file.write_at(BATCH_AT, &b[..700]).unwrap();
        file.sync().unwrap();
        log.sync().unwrap();
        drop(file);
        // Damage to the body of the batch that completed.
        assert!(disk.corrupt(CLUSTER_LOG_DIR, &batch_file(1), 600, 0x04));
        disk.crash();
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert_eq!(boot.batches.len(), 1);
        let found = &boot.batches[0];
        assert_eq!((found.first, found.intact), (1, false));
        assert_eq!(found.header.map(|h| h.first), Some(Lsn(1)));
        assert_eq!((stats.faulty, stats.dropped), (1, 1));
        assert!(!disk.durable_names(CLUSTER_LOG_DIR).contains(&batch_file(2)));
    }

    #[test]
    fn a_batch_whose_record_was_never_written_gets_one_at_start() {
        let disk = disk();
        let (mut store, _, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        let (a, _) = frame(1, 0, &[b"one"]);
        store.give(DiskOp::Append { first: 1, frame: a }, 0);
        // The process dies after the first phase, with the machine up: the
        // cache holds the whole batch and no record.
        drop(store);
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert_eq!(boot.batches.len(), 1);
        assert!(boot.batches[0].intact);
        assert_eq!(stats.recorded, 1);
        // What the start reported is durable.
        disk.crash();
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert!(boot.batches[0].intact);
        assert_eq!(stats.recorded, 0);
    }

    #[test]
    fn truncation_removes_from_the_top_and_a_failed_write_stops_the_store() {
        let disk = disk();
        let (mut store, _, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        let mut parent = 0;
        for first in 1..=4 {
            let (f, h) = frame(first, parent, &[b"x"]);
            parent = h;
            store.give(DiskOp::Append { first, frame: f }, 0);
        }
        store.give(DiskOp::Truncate { after: 2 }, 0);
        let done = finish(&mut store);
        assert_eq!(done.len(), 5);
        let mut names = disk.durable_names(CLUSTER_LOG_DIR);
        names.sort();
        assert_eq!(names, vec![batch_file(1), batch_file(2)]);

        disk.fail_next_writes_in(CLUSTER_META_DIR, 1);
        store.give(DiskOp::Superblock(SuperblockState::default()), 0);
        store.give(DiskOp::Read { first: 1 }, 0);
        assert_eq!(finish(&mut store), vec![DiskDone::Failed]);
        assert!(store.stopped());
    }

    #[test]
    fn a_superblock_with_both_copies_damaged_is_made_again_and_not_trusted() {
        let disk = disk();
        assert!(disk.corrupt(CLUSTER_META_DIR, SUPERBLOCK_NAME, 20, 0x01));
        assert!(disk.corrupt(CLUSTER_META_DIR, SUPERBLOCK_NAME, 520, 0x01));
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert!(boot.superblock.is_none());
        assert_eq!(stats.remade, 1);
    }
}
