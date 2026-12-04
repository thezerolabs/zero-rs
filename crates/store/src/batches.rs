//! The store that keeps one replica's log and superblock, for the
//! replicated cluster (D317).
//!
//! The log is a file per batch, named by the batch's first position. The
//! batch itself starts at byte 512. The sector before it holds the persist
//! record: a copy of the batch's header, written only once the batch is
//! durable. At start the record tells an append that never completed, which
//! is dropped, from a batch that completed and was damaged since, which is
//! faulty and never dropped. A removal or a truncation writes the mark of a
//! removal over the record, and zeros over the header of the frame, and
//! syncs the file before its name goes: a start takes out a marked file
//! wherever it lies. A file whose record is zeros that a start keeps as a
//! faulty batch, because a file not marked follows it, the start marks as
//! kept, so that every later start keeps it too. A start reports only what
//! it has made durable, but for one case it does not cover yet
//! ([`BatchStore::boot`]).
//!
//! The store carries out [`DiskOp`]s in phases: [`BatchStore::begin`]
//! makes the first writes, and each [`BatchStore::step`] the next syncs
//! and writes, until the operation is done. A runtime runs every phase at
//! once ([`BatchStore::run`]); the simulator spreads them over time, so
//! that a crash can fall between any two. A write or a sync that fails is
//! never retried: the store reports it and stops, and opening it again
//! reads back what the files really hold.
//!
//! The log is released from its front: once the superblock that names the
//! last position released is durable, the store removes the files of the
//! batches up to there. A start removes any such file a crash left behind,
//! and never reports it.
//!
//! The store also reads and writes the replica's snapshots, which its
//! standby keeps with a [`FileSnapshotStore`] in
//! a directory of their own: chunks of a snapshot read for a peer, and a
//! snapshot received from a peer, written to [`RECEIVED_SNAPSHOT`] and
//! checked whole before it takes its place among the others.
//!
//! A batch is never written over in place unless the replica asks for it:
//! [`DiskOp::Replace`] writes a damaged batch again with the bytes of the
//! one that was there, in its own file, so a write torn by a crash harms no
//! other batch, and the persist record of the file still tells the batch as
//! one that completed (D350). [`DiskOp::Overwrite`] writes a batch over one
//! that cannot be read, in that batch's file, and only where the file is
//! the place of exactly that batch: the next file, if there is one, is
//! named by the position after its last. The steps are a replace's, so
//! the record, which a batch that completed left other than zeros, stays
//! so from the first write to the last: a crash in between leaves a batch
//! at that position, the old one or the new one, whole or faulty, and
//! never an append to drop.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use zr_cluster::{Boot, DiskDone, DiskOp, Found, OpenReader};
use zr_core::{LogError, LogReader, Lsn};
use zr_io::{Dir, File};
use zr_wal::batch::{BATCH_HEADER, BatchHeader, batch_records, check_batch, decode_batch_header};
use zr_wal::{SUPERBLOCK_NAME, Superblock, SuperblockState};

use crate::snapshot::HEADER as SNAPSHOT_HEADER;
use crate::{DEFAULT_MAX_SNAPSHOT_BYTES, FileSnapshotStore};

/// Where a batch starts in its file. The sector before it holds the
/// persist record.
pub const BATCH_AT: u64 = 512;

/// The file in the snapshot directory that a snapshot received from a peer
/// is written to, until it is checked and installed.
pub const RECEIVED_SNAPSHOT: &str = "received.part";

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
    /// The mark of a removal or a truncation: the batch is gone, whatever
    /// else the file still holds.
    Removed,
    /// The mark a start writes over the record of zeros of a file it keeps
    /// as a faulty batch: the file holds the place of a batch, wherever it
    /// lies.
    Kept,
    /// Something else: written and damaged since.
    Damaged,
}

/// What a removal or a truncation writes at the start of the record, before
/// the first position of the batch it takes out. No batch's header starts so.
const REMOVED: [u8; 4] = *b"ZRRM";

/// What a start writes at the start of the record of zeros of a file it
/// keeps as a faulty batch, before the first position of that batch. No
/// batch's header starts so.
const KEPT: [u8; 4] = *b"ZRKP";

fn record_of(bytes: &[u8], first: u64) -> Record {
    let sector = &bytes[..bytes.len().min(SECTOR)];
    if sector.iter().all(|b| *b == 0) {
        return Record::Zero;
    }
    if *sector == removed_record(first) {
        return Record::Removed;
    }
    if *sector == kept_record(first) {
        return Record::Kept;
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

/// The sector that marks the batch that starts at `first` as removed: the
/// mark, the position, then zeros.
fn removed_record(first: u64) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    sector[..4].copy_from_slice(&REMOVED);
    sector[4..12].copy_from_slice(&first.to_le_bytes());
    sector
}

/// The sector that marks the file of the batch that starts at `first` as
/// kept by a start: the mark, the position, then zeros.
fn kept_record(first: u64) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    sector[..4].copy_from_slice(&KEPT);
    sector[4..12].copy_from_slice(&first.to_le_bytes());
    sector
}

/// What a removal or a truncation writes at the start of the file of the
/// batch that starts at `first`, in one write: the mark over the persist
/// record, then zeros over the header of the frame. A mark damaged since is
/// a damaged record over a frame without a header, which a start finds
/// faulty and without a header: never the batch whole, nor a header that
/// says what it was.
fn removal_bytes(first: u64) -> [u8; SECTOR + BATCH_HEADER] {
    let mut bytes = [0u8; SECTOR + BATCH_HEADER];
    bytes[..SECTOR].copy_from_slice(&removed_record(first));
    bytes
}

/// A change in which batches a store holds durable, by chain hash, for
/// whoever checks what a group holds, as the simulator does (D347). A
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
    /// The batches that start at a position from `first` to `last` are
    /// being removed.
    Within {
        /// The first position of the range.
        first: u64,
        /// The last position of the range.
        last: u64,
    },
    /// The batches that end at or before `upto` are being removed: the log
    /// was released up to there, behind a snapshot.
    Below {
        /// The last position released.
        upto: u64,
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

/// The error for an operation the store cannot carry out as asked.
fn refuse(why: impl ToString) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.to_string())
}

/// What a start found and did, for the report of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BootStats {
    /// Batches found faulty.
    pub faulty: u64,
    /// Appends that never completed, and files of batches a removal or a
    /// truncation marked, dropped.
    pub dropped: u64,
    /// Persist records written for batches that lacked a whole one: the
    /// header of a batch found whole, or the mark of a file kept as a
    /// faulty batch.
    pub recorded: u64,
    /// Superblocks whose two copies were both damaged, made again.
    pub remade: u64,
    /// Files of batches released before a crash, removed.
    pub leftovers: u64,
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
    /// Batches that could not be read, written over with another.
    pub overwritten: u64,
    /// Batches that were to be written over one that could not be read and
    /// did not take its place: nothing was written.
    pub unfit: u64,
    /// Batch files removed by a truncation or a removal.
    pub removed: u64,
    /// Batch files removed as the log was released.
    pub released: u64,
    /// Chunks of snapshots read for peers.
    pub chunks_read: u64,
    /// Chunks of snapshots received from peers written.
    pub chunks_written: u64,
    /// Snapshots received from peers installed.
    pub installed: u64,
    /// Snapshots received from peers that failed their checks.
    pub refused: u64,
    /// Batches read.
    pub read: u64,
    /// Superblocks written.
    pub superblocks: u64,
    /// Operations that failed, after which the store stopped.
    pub failed: u64,
}

/// What a write of a batch is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wrote {
    /// A batch in a new file.
    Appended,
    /// A damaged batch, again.
    Replaced,
    /// Another batch over one that could not be read.
    Overwritten,
}

enum Job {
    /// An append, a replace or an overwrite: the batch is in the cache,
    /// and the record follows once it is durable.
    Write {
        frame: Bytes,
        file: Box<dyn File>,
        wrote: Wrote,
    },
    /// A batch that does not take the place of the one it was to be
    /// written over: nothing is written.
    Unfit,
    /// The files of the batches after a position, the highest first.
    Truncate {
        names: Vec<String>,
    },
    /// The files of the batches that start in a range, the highest first.
    Remove {
        names: Vec<String>,
    },
    Read {
        first: u64,
    },
    Superblock(SuperblockState),
    /// The files of released batches: removed in one phase, and the
    /// directory synced in the next.
    Release {
        names: Vec<String>,
    },
    SnapRead {
        lsn: u64,
        offset: u64,
        len: usize,
    },
    SnapWrite {
        offset: u64,
        bytes: Bytes,
    },
    SnapInstall {
        lsn: u64,
        len: u64,
    },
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
    /// The directory of the replica's snapshots, if it keeps any.
    snapshots: Option<Arc<dyn Dir>>,
    /// The file of the snapshot last read for a peer, checked whole when
    /// it was opened and kept open: a transfer then outlives the pruning
    /// of its snapshot, since a file removed stays readable through a
    /// handle opened before (D372).
    sending: Option<(u64, Box<dyn File>)>,
    superblock: Superblock,
    stopped: bool,
    stats: StoreStats,
    held: Vec<Held>,
    tracked: bool,
}

impl BatchStore {
    /// Formats the superblock of a new replica: view 0 of the cluster and
    /// partition given, written once so that both copies are whole
    /// (D310). `log` is the directory of its batches and `meta` that of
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

    /// Opens the store as a replica starts, and says what it found.
    ///
    /// A start reports only what it has made durable, so that two starts
    /// in a row find the same log, or the first fails. A file it takes out
    /// as marked by a removal or a truncation it marks again and syncs
    /// before the name goes, and the directory is synced once after every
    /// name that goes. A file whose record is zeros that it keeps as a
    /// faulty batch it marks as kept and syncs, and every later start keeps
    /// such a file wherever it lies. If any of its calls fails, the start
    /// fails and reports nothing. A replica that started after its process
    /// died, with the machine still up, may find writes that were never
    /// synced, and acts on them.
    ///
    /// One case is not covered yet. An append whose file sync failed stops
    /// the store, and what that sync covered may be lost, which only a
    /// crash of the machine shows; a later sync that succeeds says nothing
    /// of it. A start on the cache may find that batch whole and report it,
    /// and after such a crash a later start finds its file empty or torn,
    /// the last, and takes it out as an append that never completed. A
    /// start that writes the last batch it reports again, and syncs it,
    /// before it reports, closes this case.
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
        // Batches released before a crash cut the removal of their files
        // short: the superblock that released them is durable.
        let base = if trusted {
            superblock.state().base.0
        } else {
            0
        };
        let kept = names.partition_point(|(first, _)| *first <= base);
        for (_, name) in names.drain(..kept) {
            log.remove(&name)?;
            stats.leftovers += 1;
        }
        let mut batches = Vec::with_capacity(names.len());
        let mut held = Vec::new();
        // The files are taken from the highest down, so that each is known
        // for marked or not before any below it: the last file that is not
        // marked, the only one a start takes out as an append that never
        // completed, is then known when it is reached, whatever marked files
        // lie above it.
        let mut above = false;
        for (first, name) in names.iter().rev() {
            let mut file = log.open(name)?;
            let bytes = read_all(&*file)?;
            let record = record_of(&bytes, *first);
            if record == Record::Removed {
                // A batch a removal or a truncation marked, whose name a
                // crash brought back after a sync of the directory failed,
                // wherever it lies. It is finished: the replica asked for it.
                // The mark the cache shows may never have reached the disk:
                // it is written again and synced before the name goes, so
                // that a crash that forgets this removal too brings back a
                // marked file, never the batch.
                file.write_at(0, &removal_bytes(*first))?;
                file.sync()?;
                drop(file);
                log.remove(name)?;
                stats.dropped += 1;
                continue;
            }
            // A file found empty is not marked: it is an append that never
            // completed, which goes where it is the last file not marked,
            // and below that, where later appends followed on, holds the
            // place of its batch.
            let last = !above;
            above = true;
            let frame = bytes.get(BATCH_AT as usize..).unwrap_or(&[]);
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
                        Record::Zero if last => {
                            // An append that never completed: never reported,
                            // so never acknowledged. Except where a start
                            // reported it whole from the cache after a failed
                            // sync lost it, the case this start does not
                            // cover yet (the doc of `boot`).
                            drop(file);
                            log.remove(name)?;
                            stats.dropped += 1;
                            continue;
                        }
                        Record::Whole(h) => Some(h),
                        Record::Zero => {
                            // Kept, below the last file not marked: marked
                            // so, and synced below, so that every later start
                            // keeps it too, wherever it then lies.
                            file.write_at(0, &kept_record(*first))?;
                            stats.recorded += 1;
                            decode_batch_header(frame)
                                .ok()
                                .filter(|h| h.first.0 == *first)
                        }
                        // A marked one was taken out above.
                        Record::Kept | Record::Damaged | Record::Removed => {
                            decode_batch_header(frame)
                                .ok()
                                .filter(|h| h.first.0 == *first)
                        }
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
        // Once, for every name that went.
        log.sync()?;
        batches.reverse();
        held.reverse();
        let boot = Boot {
            superblock: trusted.then(|| *superblock.state()),
            batches,
            repairs: true,
        };
        let store = BatchStore {
            log,
            snapshots: None,
            sending: None,
            superblock,
            stopped: false,
            stats: StoreStats::default(),
            held,
            tracked: false,
        };
        Ok((store, boot, stats))
    }

    /// Keeps the replica's snapshots in `dir`, where its standby saves
    /// them, so that the store can read them for peers and install one
    /// received from a peer. A snapshot left half received by a crash is
    /// removed. Without it the store has no snapshot to read and refuses
    /// one received.
    pub fn keep_snapshots(&mut self, dir: Arc<dyn Dir>) -> io::Result<()> {
        if dir.exists(RECEIVED_SNAPSHOT)? {
            dir.remove(RECEIVED_SNAPSHOT)?;
            dir.sync()?;
        }
        self.snapshots = Some(dir);
        Ok(())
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
                    wrote: Wrote::Appended,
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
                    wrote: Wrote::Replaced,
                }
            }
            DiskOp::Overwrite { first, frame } => {
                if !self.takes_the_place(first, &frame)? {
                    self.stats.unfit += 1;
                    return Ok(Job::Unfit);
                }
                if let Some((_, hash)) = hash_of(&frame) {
                    self.held.push(Held::Writing { first, hash });
                }
                let mut file = self.log.open(&batch_file(first))?;
                file.write_at(BATCH_AT, &frame)?;
                file.set_len(BATCH_AT + frame.len() as u64)?;
                Job::Write {
                    frame,
                    file,
                    wrote: Wrote::Overwritten,
                }
            }
            DiskOp::Truncate { after } => {
                self.held.push(Held::Above { after });
                let mut names: Vec<(u64, String)> = self
                    .log
                    .list()?
                    .into_iter()
                    .filter_map(|name| batch_of(&name).map(|first| (first, name)))
                    .filter(|(first, _)| *first > after)
                    .collect();
                // Marked from the highest down, so that whatever a crash
                // keeps, the log has no gap (`remove_phase`).
                names.sort_unstable_by(|a, b| b.cmp(a));
                Job::Truncate {
                    names: names.into_iter().map(|(_, name)| name).collect(),
                }
            }
            DiskOp::Remove { first, last } => {
                self.held.push(Held::Within { first, last });
                // By the names of the files, not by what a start reported:
                // each batch that starts in the range goes, whether or not
                // its header told where it starts.
                let mut names: Vec<(u64, String)> = self
                    .log
                    .list()?
                    .into_iter()
                    .filter_map(|name| batch_of(&name).map(|at| (at, name)))
                    .filter(|(at, _)| (first..=last).contains(at))
                    .collect();
                names.sort_unstable_by(|a, b| b.cmp(a));
                Job::Remove {
                    names: names.into_iter().map(|(_, name)| name).collect(),
                }
            }
            DiskOp::Read { first } => Job::Read { first },
            DiskOp::Superblock(state) => Job::Superblock(state),
            DiskOp::Release { upto } => {
                self.held.push(Held::Below { upto });
                let mut names: Vec<(u64, String)> = self
                    .log
                    .list()?
                    .into_iter()
                    .filter_map(|name| batch_of(&name).map(|first| (first, name)))
                    .filter(|(first, _)| *first <= upto)
                    .collect();
                names.sort_unstable();
                Job::Release {
                    names: names.into_iter().map(|(_, name)| name).collect(),
                }
            }
            DiskOp::SnapRead { lsn, offset, len } => Job::SnapRead { lsn, offset, len },
            DiskOp::SnapWrite { offset, bytes } => Job::SnapWrite { offset, bytes },
            DiskOp::SnapInstall { lsn, len } => Job::SnapInstall { lsn, len },
        })
    }

    /// Whether the batch in `frame` takes exactly the place of the batch
    /// whose file is named by `first`: the next file, if there is one, is
    /// named by the position after the batch's last. A file named by a
    /// position inside the batch, or one that leaves positions between,
    /// shows that the batch which was written there held other positions.
    /// It is an error, as for any operation the store cannot carry out, if
    /// no file is named by `first` or the batch does not start there:
    /// nothing then shows what the batch there is.
    fn takes_the_place(&self, first: u64, frame: &[u8]) -> io::Result<bool> {
        let header = decode_batch_header(frame).map_err(refuse)?;
        if header.first.0 != first {
            return Err(refuse(
                "a batch that does not start where it is to be written",
            ));
        }
        let mut found = false;
        let mut next = None;
        for at in self.log.list()?.iter().filter_map(|name| batch_of(name)) {
            if at == first {
                found = true;
            } else if at > first && next.is_none_or(|n| at < n) {
                next = Some(at);
            }
        }
        if !found {
            return Err(refuse("a batch to write over one the store does not hold"));
        }
        Ok(next.is_none_or(|n| n == header.last().0 + 1))
    }

    /// One phase of a removal or a truncation of the files of `names`, the
    /// highest first. Each of the first phases marks one file: its record
    /// is written over with the mark of a removal, and the header of its
    /// frame with zeros, in one write, and the file is synced. The phase
    /// after the last mark removes every name and syncs the directory once:
    /// a file and one sync each, and one sync of the directory.
    ///
    /// A file is marked only once the mark of every file above it is
    /// durable, and no name goes before every mark is: whatever a crash
    /// keeps, the files durably marked are the highest of `names`, and
    /// those a start takes out, wherever their names were left. A crash
    /// that forgets a removal, after a sync of the directory that failed,
    /// brings back a marked file, never the batch. So a truncation cut
    /// short at any point leaves the log as it was or shorter by the
    /// highest of its batches, without a gap, and a removal leaves each of
    /// its batches as it was or not at all. One exception: where the sync
    /// of a mark fails and a crash tears its write, the zeros may reach the
    /// header without the mark reaching the record, and that file is then
    /// found faulty, with the header its record holds or none.
    fn remove_phase(&mut self, names: &[String], phase: u32) -> io::Result<Option<DiskDone>> {
        if let Some(name) = names.get(phase as usize - 1) {
            let first = batch_of(name).ok_or_else(|| refuse("a file that holds no batch"))?;
            let mut file = self.log.open(name)?;
            file.write_at(0, &removal_bytes(first))?;
            file.sync()?;
            return Ok(None);
        }
        if !names.is_empty() {
            for name in names {
                self.log.remove(name)?;
                self.stats.removed += 1;
            }
            self.log.sync()?;
        }
        Ok(Some(DiskDone::Done))
    }

    /// One phase of the work under way. Returns the report once it is done.
    fn phase(&mut self, job: &mut Job, phase: u32) -> io::Result<Option<DiskDone>> {
        match job {
            Job::Failed => Ok(Some(DiskDone::Failed)),
            Job::Unfit => Ok(Some(DiskDone::Refused)),
            Job::Write { frame, file, wrote } => {
                if phase == 1 {
                    file.sync()?;
                    file.write_at(0, &record_for(frame))?;
                    return Ok(None);
                }
                file.sync()?;
                match *wrote {
                    Wrote::Appended => {
                        self.log.sync()?;
                        self.stats.appended += 1;
                    }
                    Wrote::Replaced => self.stats.replaced += 1,
                    Wrote::Overwritten => self.stats.overwritten += 1,
                }
                if let Some((first, hash)) = hash_of(frame) {
                    self.held.push(Held::Durable { first, hash });
                }
                Ok(Some(DiskDone::Done))
            }
            Job::Truncate { names } | Job::Remove { names } => self.remove_phase(names, phase),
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
            Job::Release { names } => {
                if phase == 1 {
                    // Lowest first. Removals a crash undoes are leftovers
                    // the next start removes: the superblock says where
                    // the log starts.
                    for name in names.iter() {
                        match self.log.remove(name) {
                            Ok(()) => self.stats.released += 1,
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e),
                        }
                    }
                    return Ok(None);
                }
                self.log.sync()?;
                Ok(Some(DiskDone::Done))
            }
            Job::SnapRead { lsn, offset, len } => {
                let none = DiskDone::Chunk {
                    total: 0,
                    bytes: Bytes::new(),
                };
                let Some(dir) = &self.snapshots else {
                    return Ok(Some(none));
                };
                if self.sending.as_ref().is_none_or(|(at, _)| *at != *lsn) {
                    self.sending = None;
                    let file = match dir.open(&FileSnapshotStore::file_name(Lsn(*lsn))) {
                        Ok(file) => file,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Some(none)),
                        Err(e) => return Err(e),
                    };
                    // A damaged snapshot is not sent: the peer would find
                    // it damaged and ask for it again, and again.
                    let total = file.len()?;
                    if !crate::snapshot::check_file(&*file, *lsn, total)? {
                        return Ok(Some(none));
                    }
                    self.sending = Some((*lsn, file));
                }
                let Some((_, file)) = &self.sending else {
                    return Ok(Some(none));
                };
                let total = file.len()?;
                let n = total.saturating_sub(*offset).min(*len as u64) as usize;
                let mut bytes = vec![0u8; n];
                if !crate::util::read_full(&**file, *offset, &mut bytes)? {
                    return Ok(Some(none));
                }
                self.stats.chunks_read += 1;
                Ok(Some(DiskDone::Chunk {
                    total,
                    bytes: Bytes::from(bytes),
                }))
            }
            Job::SnapWrite { offset, bytes } => {
                let Some(dir) = &self.snapshots else {
                    return Ok(Some(DiskDone::Refused));
                };
                let end = offset.checked_add(bytes.len() as u64);
                if end.is_none_or(|end| end > DEFAULT_MAX_SNAPSHOT_BYTES + SNAPSHOT_HEADER as u64) {
                    // Larger than a snapshot the store would read.
                    self.stats.refused += 1;
                    return Ok(Some(DiskDone::Refused));
                }
                let there = dir.exists(RECEIVED_SNAPSHOT)?;
                if there && *offset == 0 {
                    dir.remove(RECEIVED_SNAPSHOT)?;
                }
                let mut file = if there && *offset > 0 {
                    dir.open(RECEIVED_SNAPSHOT)?
                } else {
                    dir.create(RECEIVED_SNAPSHOT)?
                };
                file.write_at(*offset, bytes)?;
                self.stats.chunks_written += 1;
                Ok(Some(DiskDone::Done))
            }
            Job::SnapInstall { lsn, len } => {
                let Some(dir) = self.snapshots.clone() else {
                    return Ok(Some(DiskDone::Refused));
                };
                if phase == 1 {
                    let mut file = match dir.open(RECEIVED_SNAPSHOT) {
                        Ok(file) => file,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            self.stats.refused += 1;
                            return Ok(Some(DiskDone::Refused));
                        }
                        Err(e) => return Err(e),
                    };
                    file.sync()?;
                    if file.len()? != *len || !crate::snapshot::check_file(&*file, *lsn, *len)? {
                        drop(file);
                        dir.remove(RECEIVED_SNAPSHOT)?;
                        self.stats.refused += 1;
                        return Ok(Some(DiskDone::Refused));
                    }
                    return Ok(None);
                }
                dir.rename(RECEIVED_SNAPSHOT, &FileSnapshotStore::file_name(Lsn(*lsn)))?;
                dir.sync()?;
                self.stats.installed += 1;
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
        batch(first, parent, &[payload])
    }

    /// A batch of one record for each payload.
    fn batch(first: u64, parent: u64, payloads: &[&[u8]]) -> (Bytes, u64) {
        let mut records = Records::new();
        for payload in payloads {
            records.push(payload);
        }
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(first), 1, parent, &records);
        (Bytes::from(out), hash)
    }

    /// Destroys the header of the batch that starts at `first` and the
    /// persist record of its file: nothing on the disk says what the batch
    /// is.
    fn lose_header(disk: &SimDisk, first: u64) {
        assert!(disk.corrupt(LOG, &batch_file(first), 10, 0x01));
        assert!(disk.corrupt(LOG, &batch_file(first), BATCH_AT + 10, 0x01));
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
    fn the_store_says_it_can_repair_a_log_in_the_middle() {
        let (_, found, _) = boot(&formatted(2));
        assert!(found.repairs);
    }

    /// The first position of each batch a start reported.
    fn firsts(found: &Boot) -> Vec<u64> {
        found.batches.iter().map(|b| b.first).collect()
    }

    #[test]
    fn a_removal_takes_out_each_batch_that_starts_in_its_range_and_no_other_for_good() {
        let disk = formatted(40);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 4, b"kept");
        // 5 holds positions 5 and 6; 7, 8 and 9 one each.
        let mut parent = check_batch(&frames[3]).unwrap().hash();
        for (first, payloads) in [
            (5, &[&b"five"[..], &b"six"[..]][..]),
            (7, &[&b"seven"[..]][..]),
            (8, &[&b"eight"[..]][..]),
            (9, &[&b"nine"[..]][..]),
        ] {
            let (f, h) = batch(first, parent, payloads);
            parent = h;
            let op = DiskOp::Append { first, frame: f };
            assert_eq!(store.run(op), DiskDone::Done);
        }
        // 7 and 8 lose their headers: the start reports each as faulty,
        // and a store that tells a batch only by its header would report
        // them as one.
        drop(store);
        lose_header(&disk, 7);
        lose_header(&disk, 8);
        let (mut store, found, _) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3, 4, 5, 7, 8, 9]);
        // The range starts inside 5, which starts before it and stays.
        assert_eq!(
            store.run(DiskOp::Remove { first: 6, last: 8 }),
            DiskDone::Done
        );
        assert_eq!(store.stats().removed, 2);
        drop(store);
        disk.crash();
        let (mut store, found, _) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3, 4, 5, 9], "durable once done");
        assert!(found.batches.iter().all(|b| b.intact));
        // Again, and over a range where nothing starts: nothing changes.
        assert_eq!(
            store.run(DiskOp::Remove { first: 6, last: 8 }),
            DiskDone::Done
        );
        assert_eq!(
            store.run(DiskOp::Remove {
                first: 10,
                last: 20
            }),
            DiskDone::Done
        );
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3, 4, 5, 9]);
        assert!(found.batches.iter().all(|b| b.intact));
    }

    /// Whether the names the log's directory shows differ from those a
    /// crash of the machine now would leave.
    fn in_doubt(disk: &SimDisk) -> bool {
        let mut shown = disk.dir(LOG).list().unwrap();
        let mut kept = disk.durable_names(LOG);
        shown.sort_unstable();
        kept.sort_unstable();
        shown != kept
    }

    #[test]
    fn a_batch_whose_removal_a_failed_directory_sync_left_in_doubt_never_comes_back_once_a_start_passed()
     {
        let mut doubted = 0;
        for seed in 0..32 {
            let disk = formatted(700 + seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 6, b"removed");
            // The removal takes 5 first, and the sync of the directory
            // after it fails: the store stops.
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert_eq!(
                store.run(DiskOp::Remove { first: 4, last: 5 }),
                DiskDone::Failed
            );
            drop(store);
            doubted += u32::from(in_doubt(&disk));
            // The process starts again on the machine's cache, and the
            // replica acts on what its start shows; then the machine
            // crashes.
            disk.crash_process();
            let (store, found, _) = boot(&disk);
            let shown = firsts(&found);
            drop(store);
            disk.crash();
            let (_, found, _) = boot(&disk);
            let again = firsts(&found);
            assert!(
                again.iter().all(|first| shown.contains(first)),
                "seed {seed}: a start found {shown:?}, and the next {again:?}"
            );
            assert!(found.batches.iter().all(|b| b.intact), "seed {seed}");
        }
        assert!(doubted > 0, "no failed sync left a removal in doubt");
    }

    #[test]
    fn an_empty_file_in_the_middle_of_the_log_is_a_batch_without_a_header_and_only_the_last_is_taken_out()
     {
        let disk = formatted(41);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 5, b"kept");
        drop(store);
        // Files of batches 3 and 5 found empty, as an append that failed at
        // the sync of its file leaves one once a crash shows that sync's
        // writes lost: the last, or one in the middle where the starts in
        // between kept the machine's cache, found the batch whole there and
        // appends followed. The last goes. The one in the middle holds the
        // place of a batch that the batches after it follow on: taken out,
        // it would leave a gap the replica cuts its log at, where it can
        // fetch the batch instead.
        for first in [3, 5] {
            let mut file = disk.dir(LOG).open(&batch_file(first)).unwrap();
            file.set_len(0).unwrap();
            file.sync().unwrap();
        }
        let (store, found, stats) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3, 4]);
        let third = &found.batches[2];
        assert!(!third.intact && third.header.is_none(), "{third:?}");
        assert_eq!((stats.dropped, stats.faulty), (1, 1));
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(
            firsts(&found),
            [1, 2, 3, 4],
            "the start took out the last for good"
        );
    }

    /// The record a removal writes over that of the batch at `first`
    /// before it takes the name: `ZRRM`, the position, then zeros.
    fn removal_mark(first: u64) -> [u8; SECTOR] {
        let mut sector = [0u8; SECTOR];
        sector[..4].copy_from_slice(b"ZRRM");
        sector[4..12].copy_from_slice(&first.to_le_bytes());
        sector
    }

    #[test]
    fn a_start_takes_out_a_file_a_removal_marked_wherever_it_lies() {
        let disk = formatted(42);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 5, b"kept");
        drop(store);
        // What a removal leaves where a crash brought the names of 2 and 4
        // back: the mark, synced, before the batch.
        for first in [2, 4] {
            let mut file = disk.dir(LOG).open(&batch_file(first)).unwrap();
            file.write_at(0, &removal_mark(first)).unwrap();
            file.sync().unwrap();
        }
        let (store, found, stats) = boot(&disk);
        assert_eq!(firsts(&found), [1, 3, 5]);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats.dropped, 2);
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(firsts(&found), [1, 3, 5], "the names are gone for good");
    }

    #[test]
    fn a_batch_whose_truncation_a_failed_directory_sync_left_in_doubt_never_comes_back_once_a_start_passed()
     {
        let mut doubted = 0;
        for seed in 0..32 {
            let disk = formatted(800 + seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 6, b"truncated");
            // A change of view truncates the last batch, and the sync of the
            // directory after its file goes fails: the store stops.
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Truncate { after: 5 }), DiskDone::Failed);
            drop(store);
            doubted += u32::from(in_doubt(&disk));
            // The process starts again on the machine's cache, and the
            // replica acts on what its start shows: the view can commit
            // another batch at 6 on the other replicas. Then the machine
            // crashes.
            disk.crash_process();
            let (store, found, _) = boot(&disk);
            let shown = firsts(&found);
            drop(store);
            disk.crash();
            let (_, found, _) = boot(&disk);
            let again = firsts(&found);
            assert!(
                again.iter().all(|first| shown.contains(first)),
                "seed {seed}: a start found {shown:?}, and the next {again:?}"
            );
            assert!(found.batches.iter().all(|b| b.intact), "seed {seed}");
        }
        assert!(doubted > 0, "no failed sync left a truncation in doubt");
    }

    /// How a step of an operation is made to fail, if one is.
    #[derive(Clone, Copy, Debug)]
    enum Fails {
        Nothing,
        Write,
        Sync,
        Remove,
        DirSync,
    }

    #[test]
    fn a_truncation_or_a_removal_syncs_each_file_once_and_the_directory_once() {
        let disk = formatted(48);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 8, b"cut");
        for op in [
            DiskOp::Truncate { after: 5 },
            DiskOp::Remove { first: 2, last: 4 },
        ] {
            let what = format!("{op:?}");
            let before = disk.stats_in(LOG);
            assert_eq!(store.run(op), DiskDone::Done, "{what}");
            let after = disk.stats_in(LOG);
            assert_eq!(
                (
                    after.syncs - before.syncs,
                    after.dir_syncs - before.dir_syncs
                ),
                (3, 1),
                "{what}: the syncs of the files, and of the directory"
            );
        }
    }

    #[test]
    fn a_truncation_cut_short_at_any_step_leaves_a_log_without_a_gap_that_every_later_start_reports_the_same()
     {
        let mut doubted = 0;
        for seed in 0..16 {
            // Before its first step and after each of its four: the marks of
            // 5, 4 and 3, each written and synced in a step of its own, then
            // the removal of the three names and one sync of the directory.
            // At each step, by the failure of each call it makes; and the
            // start after it may fail at the sync of its own directory.
            for step in 0..=4 {
                for fails in [
                    Fails::Nothing,
                    Fails::Write,
                    Fails::Sync,
                    Fails::Remove,
                    Fails::DirSync,
                ] {
                    let makes = match fails {
                        Fails::Nothing => true,
                        Fails::Write | Fails::Sync => (1..=3).contains(&step),
                        Fails::Remove | Fails::DirSync => step == 4,
                    };
                    if !makes {
                        continue;
                    }
                    for start_fails in [false, true] {
                        let case = format!(
                            "seed {seed}, step {step}, {fails:?}, a start that fails first: {start_fails}"
                        );
                        let disk = formatted(900 + seed);
                        let (mut store, _, _) = boot(&disk);
                        append(&mut store, 5, b"truncated");
                        let mut pending = store.begin(DiskOp::Truncate { after: 2 });
                        for _ in 1..step {
                            assert_eq!(store.step(&mut pending), None, "{case}");
                        }
                        let failed = step > 0 && !matches!(fails, Fails::Nothing);
                        if step > 0 {
                            match fails {
                                Fails::Nothing => {}
                                Fails::Write => disk.fail_next_writes_in(LOG, 1),
                                Fails::Sync => disk.fail_next_syncs_in(LOG, 1),
                                Fails::Remove => disk.fail_next_removes_in(LOG, 1),
                                Fails::DirSync => disk.fail_next_dir_syncs_in(LOG, 1),
                            }
                            let done = store.step(&mut pending);
                            disk.fail_next_writes_in(LOG, 0);
                            disk.fail_next_syncs_in(LOG, 0);
                            disk.fail_next_removes_in(LOG, 0);
                            disk.fail_next_dir_syncs_in(LOG, 0);
                            let expected = if failed {
                                Some(DiskDone::Failed)
                            } else if step == 4 {
                                Some(DiskDone::Done)
                            } else {
                                None
                            };
                            assert_eq!(done, expected, "{case}");
                        }
                        drop(store);
                        doubted += u32::from(in_doubt(&disk));
                        // A step that failed stops the store, and the process
                        // starts again on the machine's cache; otherwise the
                        // machine crashes there.
                        if failed {
                            disk.crash_process();
                        } else {
                            disk.crash();
                        }
                        if start_fails {
                            disk.fail_next_dir_syncs_in(LOG, 1);
                            assert!(
                                BatchStore::boot(disk.dir(LOG), disk.dir(META)).is_err(),
                                "{case}: a start whose sync of the directory fails reports nothing"
                            );
                            disk.fail_next_dir_syncs_in(LOG, 0);
                            disk.crash_process();
                        }
                        let (store, found, _) = boot(&disk);
                        let shown = firsts(&found);
                        assert!(
                            (2..=5).contains(&shown.len())
                                && shown.iter().copied().eq(1..=shown.len() as u64),
                            "{case}: a start found {shown:?}"
                        );
                        if !failed {
                            // A crash after the marks of the highest files
                            // were synced: those files go, and only they.
                            assert_eq!(
                                shown.len() as u64,
                                5 - step.min(3),
                                "{case}: a start found {shown:?}"
                            );
                        }
                        assert!(found.batches.iter().all(|b| b.intact), "{case}");
                        drop(store);
                        disk.crash();
                        let (_, found, _) = boot(&disk);
                        assert_eq!(firsts(&found), shown, "{case}: the next start");
                        assert!(found.batches.iter().all(|b| b.intact), "{case}");
                    }
                }
            }
        }
        assert!(doubted > 0, "no failed sync left a truncation in doubt");
    }

    #[test]
    fn a_batch_appended_where_a_truncation_left_a_name_in_doubt_is_the_one_every_later_start_reports()
     {
        let mut doubted = 0;
        for seed in 0..32 {
            let disk = formatted(1200 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 6, b"truncated");
            // A change of view truncates the last batch, and the sync of the
            // directory after its file goes fails: the store stops.
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Truncate { after: 5 }), DiskDone::Failed);
            disk.fail_next_dir_syncs_in(LOG, 0);
            drop(store);
            doubted += u32::from(in_doubt(&disk));
            // The process starts again on the machine's cache, and the
            // replica appends the batch the new view committed at 6, whose
            // sync of the directory succeeds. Then the machine crashes.
            disk.crash_process();
            let (mut store, found, _) = boot(&disk);
            assert_eq!(firsts(&found), [1, 2, 3, 4, 5], "seed {seed}");
            let parent = check_batch(&frames[4]).unwrap().hash();
            let (again, hash) = frame(6, parent, b"of the new view");
            let op = DiskOp::Append {
                first: 6,
                frame: again,
            };
            assert_eq!(store.run(op), DiskDone::Done, "seed {seed}");
            drop(store);
            for _ in 0..2 {
                disk.crash();
                let (store, found, _) = boot(&disk);
                assert_eq!(firsts(&found), [1, 2, 3, 4, 5, 6], "seed {seed}");
                let sixth = &found.batches[5];
                assert!(
                    sixth.intact && sixth.header.is_some_and(|h| h.hash() == hash),
                    "seed {seed}: {sixth:?}"
                );
                drop(store);
            }
        }
        assert!(doubted > 0, "no failed sync left a truncation in doubt");
    }

    #[test]
    fn a_mark_damaged_in_any_bit_never_lets_a_start_report_the_batch_it_marked() {
        for bit in 0..SECTOR as u64 * 8 {
            let disk = formatted(1000 + bit);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 2, b"marked");
            // A truncation marks the file of batch 2 and syncs the mark, and
            // the removal of its name fails: the store stops, and the marked
            // file stays. Then one bit of the mark rots.
            disk.fail_next_removes_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Truncate { after: 1 }), DiskDone::Failed);
            drop(store);
            disk.fail_next_removes_in(LOG, 0);
            assert!(disk.corrupt(LOG, &batch_file(2), bit / 8, 1 << (bit % 8)));
            // No start finds the batch whole, or a header that says what it
            // was: a mark damaged is a damaged record over a frame without a
            // header.
            for _ in 0..2 {
                disk.crash();
                let (store, found, _) = boot(&disk);
                assert!(
                    found
                        .batches
                        .iter()
                        .all(|b| b.first != 2 || (!b.intact && b.header.is_none())),
                    "bit {bit}: a start found {:?}",
                    found.batches
                );
                drop(store);
            }
        }
    }

    /// Appends batches 1 to 6, and truncates the last: the write of its
    /// mark reaches the cache, and the sync of its file fails, which leaves
    /// the mark kept, lost or torn, as only a crash of the machine shows.
    fn truncated_with_a_failed_sync(seed: u64) -> SimDisk {
        let disk = formatted(seed);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 6, b"truncated");
        disk.fail_next_syncs_in(LOG, 1);
        assert_eq!(store.run(DiskOp::Truncate { after: 5 }), DiskDone::Failed);
        disk.fail_next_syncs_in(LOG, 0);
        disk
    }

    #[test]
    fn a_start_takes_out_a_marked_file_only_once_its_mark_is_durable() {
        let (mut lost, mut doubted, mut both) = (0, 0, 0);
        for seed in 0..64 {
            // Whether the failed sync lost the mark: the same run, with the
            // machine crashed right after it.
            let probe = truncated_with_a_failed_sync(1100 + seed);
            probe.crash();
            let record = probe
                .read_file(LOG, &batch_file(6))
                .expect("never unlinked");
            let was_lost = record.get(..SECTOR) != Some(&removal_mark(6)[..]);
            // The process starts again on the machine's cache, which shows
            // the mark. That start takes the file out, and the sync of the
            // directory after it fails: the start fails and reports nothing.
            let disk = truncated_with_a_failed_sync(1100 + seed);
            disk.crash_process();
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert!(
                BatchStore::boot(disk.dir(LOG), disk.dir(META)).is_err(),
                "seed {seed}: a start whose sync of the directory fails reports nothing"
            );
            disk.fail_next_dir_syncs_in(LOG, 0);
            let forgot = in_doubt(&disk);
            // The next start, on the cache, does not find the batch, and the
            // replica acts on that. Then the machine crashes.
            disk.crash_process();
            let (store, found, _) = boot(&disk);
            let shown = firsts(&found);
            drop(store);
            disk.crash();
            let (_, found, _) = boot(&disk);
            let again = firsts(&found);
            assert!(
                again.iter().all(|first| shown.contains(first)),
                "seed {seed}: a start found {shown:?}, and the next {again:?}"
            );
            assert!(found.batches.iter().all(|b| b.intact), "seed {seed}");
            lost += u32::from(was_lost);
            doubted += u32::from(forgot);
            both += u32::from(was_lost && forgot);
        }
        assert!(
            both > 0,
            "no seed both lost the mark and left the start's removal in doubt \
             (lost {lost}, in doubt {doubted})"
        );
    }

    #[test]
    fn an_empty_file_with_only_marked_files_after_it_is_an_append_that_never_completed() {
        let disk = formatted(44);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 5, b"kept");
        drop(store);
        // File 4 found empty, and file 5 marked by a truncation whose name a
        // crash brought back. The start classifies every file before it
        // tells which is the last: the last one not marked is 4, empty, an
        // append that never completed, and both go. Two starts in a row
        // report the same.
        let mut file = disk.dir(LOG).open(&batch_file(4)).unwrap();
        file.set_len(0).unwrap();
        file.sync().unwrap();
        let mut file = disk.dir(LOG).open(&batch_file(5)).unwrap();
        file.write_at(0, &removal_mark(5)).unwrap();
        file.sync().unwrap();
        drop(file);
        let (store, found, stats) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3]);
        assert_eq!(stats.dropped, 2);
        drop(store);
        disk.crash();
        let (_, again, _) = boot(&disk);
        assert_eq!(again.batches, found.batches, "the next start");
    }

    /// Leaves the file of batch `first` empty, durably, as an append that
    /// failed at the sync of its file leaves it once a crash shows that
    /// sync's writes lost.
    fn empty(disk: &SimDisk, first: u64) {
        let mut file = disk.dir(LOG).open(&batch_file(first)).unwrap();
        file.set_len(0).unwrap();
        file.sync().unwrap();
    }

    #[test]
    fn an_empty_file_a_start_keeps_is_kept_by_the_next_start_where_it_is_the_last() {
        // Files 4 and 5 found empty: 4 holds the place of a batch, and 5,
        // the last, is an append that never completed. The next start finds
        // 4 the last; it keeps it all the same.
        let disk = formatted(45);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 5, b"kept");
        drop(store);
        empty(&disk, 4);
        empty(&disk, 5);
        let (store, found, _) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3, 4]);
        assert!(!found.batches[3].intact && found.batches[3].header.is_none());
        drop(store);
        disk.crash();
        let (_, again, _) = boot(&disk);
        assert_eq!(again.batches, found.batches, "the next start");
    }

    #[test]
    fn a_torn_file_without_a_record_a_start_keeps_is_kept_by_the_next_start_where_it_is_the_last() {
        // As above, with file 4's record zeros and its frame torn, its
        // header whole: a batch whose header the start reads from its frame.
        let disk = formatted(46);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 5, b"kept");
        drop(store);
        let len = disk.read_file(LOG, &batch_file(4)).unwrap().len() as u64;
        let mut file = disk.dir(LOG).open(&batch_file(4)).unwrap();
        file.write_at(0, &[0u8; SECTOR]).unwrap();
        file.set_len(len - 4).unwrap();
        file.sync().unwrap();
        drop(file);
        empty(&disk, 5);
        let (store, found, _) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3, 4]);
        let fourth = &found.batches[3];
        assert!(!fourth.intact && fourth.header.is_some(), "{fourth:?}");
        drop(store);
        disk.crash();
        let (_, again, _) = boot(&disk);
        assert_eq!(again.batches, found.batches, "the next start");
    }

    #[test]
    fn an_empty_file_a_start_keeps_stays_once_a_truncation_after_it_completes() {
        // File 3 found empty with whole batches after it, then a truncation
        // after 3 that completes: 3 is the last, and stays.
        let disk = formatted(47);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 5, b"kept");
        drop(store);
        empty(&disk, 3);
        let (mut store, found, _) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3, 4, 5]);
        assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, again, _) = boot(&disk);
        assert_eq!(again.batches, found.batches[..3].to_vec(), "the next start");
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
    fn a_batch_is_written_over_one_that_cannot_be_read_only_where_it_takes_exactly_its_place() {
        let disk = formatted(40);
        let (mut store, _, _) = boot(&disk);
        // Batches at 1 and 2, one of three records at 3, and one at 6.
        let frames = append(&mut store, 2, b"before");
        let parent = check_batch(&frames[1]).unwrap().hash();
        let (three, hash) = batch(3, parent, &[b"a", b"b", b"c"]);
        let (after, _) = frame(6, hash, b"after");
        for (first, frame) in [(3, three), (6, after)] {
            let op = DiskOp::Append { first, frame };
            assert_eq!(store.run(op), DiskDone::Done);
        }
        drop(store);
        lose_header(&disk, 3);
        let names = [1, 2, 3, 6].map(batch_file);
        let files = || names.clone().map(|name| disk.read_file(LOG, &name));
        let before = files();
        let (mut store, found, stats) = boot(&disk);
        assert_eq!(stats.faulty, 1);
        let lost = &found.batches[2];
        assert_eq!((lost.first, lost.header, lost.intact), (3, None, false));
        // Not a batch that ends before the next one starts, nor one that
        // reaches into it: the files show that the batch there held other
        // positions.
        let (short, _) = frame(3, parent, b"short");
        let (long, _) = batch(3, parent, &[b"a", b"b", b"c", b"d"]);
        for frame in [short, long] {
            let op = DiskOp::Overwrite { first: 3, frame };
            assert_eq!(store.run(op), DiskDone::Refused);
        }
        assert_eq!(store.stats().unfit, 2);
        assert!(!store.stopped(), "the store goes on");
        assert_eq!(before, files(), "a batch that was refused changed a file");
        // Another batch of the same three positions takes its place.
        let (same, same_hash) = batch(3, parent, &[b"x", b"y", b"z"]);
        let op = DiskOp::Overwrite {
            first: 3,
            frame: same.clone(),
        };
        assert_eq!(store.run(op), DiskDone::Done);
        assert_eq!(store.stats().overwritten, 1);
        assert_eq!(store.stats().replaced, 0);
        assert_eq!(
            store.run(DiskOp::Read { first: 3 }),
            DiskDone::Read(Some(same))
        );
        drop(store);
        disk.crash();
        let (_, found, stats) = boot(&disk);
        assert_eq!(found.batches.len(), 4);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(found.batches[2].header.map(|h| h.hash()), Some(same_hash));
        assert_eq!(stats.faulty, 0);
        let now = files();
        for k in [0, 1, 3] {
            assert_eq!(before[k], now[k], "the file of another batch changed");
        }
    }

    #[test]
    fn a_batch_to_be_written_over_one_fails_where_nothing_shows_what_the_batch_there_is() {
        // No batch starts at the position, or the batch to write starts
        // elsewhere than it is said to: nothing shows that the batch there
        // is another one, and nothing can be written. The store fails, as
        // for any operation it cannot carry out, and what it holds is as it
        // was.
        for elsewhere in [false, true] {
            let disk = formatted(42 + u64::from(elsewhere));
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 3, b"batch");
            drop(store);
            lose_header(&disk, 3);
            let names = [1, 2, 3].map(batch_file);
            let files = || names.clone().map(|name| disk.read_file(LOG, &name));
            let before = files();
            let (mut store, _, _) = boot(&disk);
            let parent = check_batch(&frames[2]).unwrap().hash();
            let (other, _) = frame(4, parent, b"other");
            let first = if elsewhere { 3 } else { 4 };
            let op = DiskOp::Overwrite {
                first,
                frame: other,
            };
            assert_eq!(store.run(op), DiskDone::Failed);
            assert!(store.stopped());
            assert_eq!(store.stats().unfit, 0);
            assert_eq!(before, files());
        }
    }

    #[test]
    fn the_last_batch_of_a_log_that_cannot_be_read_is_written_over_with_a_longer_or_a_shorter_one()
    {
        let disk = formatted(41);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 3, &[7u8; 900]);
        drop(store);
        let parent = check_batch(&frames[1]).unwrap().hash();
        let (long, _) = batch(3, parent, &[&[8u8; 2000], &[9u8; 2000]]);
        let (short, _) = frame(3, parent, b"short");
        for (round, frame) in [long, short].into_iter().enumerate() {
            lose_header(&disk, 3);
            let (mut store, found, _) = boot(&disk);
            assert_eq!(found.batches.len(), 3, "round {round}: it is found");
            assert_eq!(found.batches[2].header, None);
            let op = DiskOp::Overwrite {
                first: 3,
                frame: frame.clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
            assert_eq!(
                store.run(DiskOp::Read { first: 3 }),
                DiskDone::Read(Some(frame.clone()))
            );
            drop(store);
            disk.crash();
            let (_, found, stats) = boot(&disk);
            assert!(found.batches.iter().all(|b| b.intact), "round {round}");
            assert_eq!(found.batches[2].header, check_batch(&frame).ok());
            assert_eq!(stats, BootStats::default());
        }
    }

    #[test]
    fn a_crash_while_a_batch_is_written_over_one_that_cannot_be_read_leaves_a_batch_at_its_position()
     {
        for seed in 0..96 {
            let disk = formatted(200 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 3, &[6u8; 1500]);
            drop(store);
            // The batch that cannot be read is the last of the log, or the
            // one before it.
            let at = 2 + seed % 2;
            let others = [1, 5 - at].map(batch_file);
            lose_header(&disk, at);
            let before = others.clone().map(|name| disk.read_file(LOG, &name));
            let (mut store, found, _) = boot(&disk);
            assert_eq!(found.batches.len(), 3);
            assert_eq!(found.batches[at as usize - 1].header, None);
            // A crash tears every write that was not synced, and scrambles
            // what it can, or leaves whole blocks as noise.
            let blocks = seed / 6 % 2 == 1;
            let mut faults = Faults {
                crash_keep: (0, 1),
                crash_tear: (1, 1),
                ..Faults::default()
            };
            if blocks {
                faults.crash_tear_block = (1, 1);
            } else {
                faults.crash_scramble = (1, 1);
            }
            disk.set_faults(faults);
            let parent = check_batch(&frames[at as usize - 2]).unwrap().hash();
            let (new, new_hash) = frame(at, parent, &[3u8; 2600]);
            let mut pending = store.begin(DiskOp::Overwrite {
                first: at,
                frame: new,
            });
            // It comes while the batch is written, or once the batch is
            // synced and its record is being written, or after the end.
            let steps = seed / 2 % 3;
            let mut done = None;
            for _ in 0..steps {
                done = store.step(&mut pending);
            }
            assert_eq!(done, (steps == 2).then_some(DiskDone::Done));
            drop(pending);
            drop(store);
            disk.crash();
            let (_, found, stats) = boot(&disk);
            assert_eq!(found.batches.len(), 3, "seed {seed}: a batch was dropped");
            assert_eq!(stats.dropped, 0, "seed {seed}");
            let there = &found.batches[at as usize - 1];
            assert_eq!(there.first, at);
            if steps == 2 || (steps == 1 && !blocks) {
                // The batch was synced before the crash. Only a write torn
                // in blocks reaches it after that: its record shares a
                // block with the start of the batch.
                assert!(there.intact, "seed {seed}");
                assert_eq!(there.header.map(|h| h.hash()), Some(new_hash));
            }
            let others_whole = found.batches.iter().filter(|b| b.first != at);
            assert!(others_whole.clone().all(|b| b.intact), "seed {seed}");
            let after = others.clone().map(|name| disk.read_file(LOG, &name));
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

    const SNAP: &str = "snap";

    /// Saves a snapshot at `lsn` in the snapshot directory of `disk`, as a
    /// standby does, and returns the bytes of its file.
    fn saved(disk: &SimDisk, lsn: u64, payload: &[u8]) -> Vec<u8> {
        use zr_core::SnapshotStore;
        let mut snapshots = FileSnapshotStore::new(disk.dir(SNAP)).unwrap();
        snapshots.save(Lsn(lsn), payload).unwrap();
        disk.read_file(SNAP, &FileSnapshotStore::file_name(Lsn(lsn)))
            .unwrap()
    }

    fn none() -> DiskDone {
        DiskDone::Chunk {
            total: 0,
            bytes: Bytes::new(),
        }
    }

    #[test]
    fn a_release_cut_short_by_a_crash_leaves_files_the_next_start_removes() {
        let mut leftovers = 0;
        for seed in 0..32 {
            let disk = formatted(200 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 6, b"released");
            let hash = |k: usize| check_batch(&frames[k]).unwrap().hash();
            let state = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: hash(5),
                base: Lsn(3),
                base_chain_hash: hash(2),
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            // The files go, and the machine crashes before the directory
            // is synced: some of them may come back.
            let mut pending = store.begin(DiskOp::Release { upto: 3 });
            assert_eq!(store.step(&mut pending), None);
            assert_eq!(store.stats().released, 3);
            drop(pending);
            drop(store);
            disk.crash();
            let (_, found, stats) = boot(&disk);
            assert_eq!(found.superblock.map(|s| s.base), Some(Lsn(3)));
            let firsts: Vec<u64> = found.batches.iter().map(|b| b.first).collect();
            assert_eq!(firsts, vec![4, 5, 6], "seed {seed}");
            assert!(found.batches.iter().all(|b| b.intact));
            leftovers += stats.leftovers;
            // They are gone for good.
            disk.crash();
            let (_, found, stats) = boot(&disk);
            assert_eq!(found.batches.len(), 3);
            assert_eq!(stats.leftovers, 0, "seed {seed}");
        }
        assert!(leftovers > 0, "no crash brought a removed file back");
    }

    #[test]
    fn a_snapshot_is_read_for_a_peer_from_a_file_kept_open_even_once_pruned() {
        let disk = formatted(6);
        let payload: Vec<u8> = (0..3000u32).map(|k| (k * 7) as u8).collect();
        let file = saved(&disk, 10, &payload);
        let (mut store, _, _) = boot(&disk);
        let read = |store: &mut BatchStore, lsn: u64, offset: u64| {
            store.run(DiskOp::SnapRead {
                lsn,
                offset,
                len: 1000,
            })
        };
        // Without the directory of its snapshots, it has none to give.
        assert_eq!(read(&mut store, 10, 0), none());
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        let mut got = Vec::new();
        let DiskDone::Chunk { total, bytes } = read(&mut store, 10, 0) else {
            panic!("a chunk");
        };
        assert_eq!(total, file.len() as u64);
        got.extend_from_slice(&bytes);
        // Two newer snapshots, and the one being sent is pruned.
        saved(&disk, 20, b"newer");
        saved(&disk, 30, b"newest");
        assert!(
            disk.read_file(SNAP, &FileSnapshotStore::file_name(Lsn(10)))
                .is_none()
        );
        while got.len() < file.len() {
            let DiskDone::Chunk { total, bytes } = read(&mut store, 10, got.len() as u64) else {
                panic!("a chunk");
            };
            assert_eq!(total, file.len() as u64);
            assert!(!bytes.is_empty());
            got.extend_from_slice(&bytes);
        }
        assert_eq!(got, file);
        assert_eq!(store.stats().chunks_read, 4);
        // Once it reads another, the pruned one is gone.
        assert_eq!(read(&mut store, 99, 0), none());
        assert_eq!(read(&mut store, 10, 0), none());
        // A damaged snapshot is not sent at all.
        let name = FileSnapshotStore::file_name(Lsn(30));
        assert!(disk.corrupt(SNAP, &name, 34, 0x01));
        assert_eq!(read(&mut store, 30, 0), none());
        assert_eq!(store.stats().chunks_read, 4);
    }

    #[test]
    fn a_snapshot_received_from_a_peer_is_installed_only_whole_and_as_named() {
        let source = formatted(7);
        let payload: Vec<u8> = (0..2000u32).map(|k| (k * 13) as u8).collect();
        let file = saved(&source, 40, &payload);
        let len = file.len() as u64;
        let disk = formatted(8);
        let (mut store, _, _) = boot(&disk);
        let one = DiskOp::SnapWrite {
            offset: 0,
            bytes: Bytes::from_static(b"x"),
        };
        // Without the directory of its snapshots, it refuses what it is
        // sent.
        assert_eq!(store.run(one), DiskDone::Refused);
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        let write = |store: &mut BatchStore, bytes: &[u8]| {
            for (k, chunk) in bytes.chunks(300).enumerate() {
                let op = DiskOp::SnapWrite {
                    offset: k as u64 * 300,
                    bytes: Bytes::copy_from_slice(chunk),
                };
                assert_eq!(store.run(op), DiskDone::Done);
            }
        };
        let install = |store: &mut BatchStore, lsn: u64, len: u64| {
            store.run(DiskOp::SnapInstall { lsn, len })
        };
        // Damaged on its way: the whole fails its check, and goes.
        let mut damaged = file.clone();
        damaged[1000] ^= 0x04;
        write(&mut store, &damaged);
        assert_eq!(install(&mut store, 40, len), DiskDone::Refused);
        assert!(!disk.dir(SNAP).exists(RECEIVED_SNAPSHOT).unwrap());
        // Whole, but not the snapshot named, or not all of it.
        write(&mut store, &file);
        assert_eq!(install(&mut store, 41, len), DiskDone::Refused);
        write(&mut store, &file);
        assert_eq!(install(&mut store, 40, len - 1), DiskDone::Refused);
        // Nothing was received at all.
        assert_eq!(install(&mut store, 40, len), DiskDone::Refused);
        // Larger than any snapshot the store would read.
        let far = DiskOp::SnapWrite {
            offset: DEFAULT_MAX_SNAPSHOT_BYTES + SNAPSHOT_HEADER as u64,
            bytes: Bytes::from_static(b"x"),
        };
        assert_eq!(store.run(far), DiskDone::Refused);
        assert_eq!(store.stats().refused, 5);
        // Whole and as named: it takes its place among the snapshots, and
        // outlives a crash.
        write(&mut store, &file);
        assert_eq!(install(&mut store, 40, len), DiskDone::Done);
        assert_eq!(store.stats().installed, 1);
        drop(store);
        disk.crash();
        {
            use zr_core::SnapshotStore;
            let mut snapshots = FileSnapshotStore::new(disk.dir(SNAP)).unwrap();
            assert_eq!(snapshots.latest().unwrap(), Some((Lsn(40), payload)));
        }
        // What a transfer cut short leaves behind goes at the next start.
        let (mut store, _, _) = boot(&disk);
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        write(&mut store, &file[..600]);
        drop(store);
        assert!(disk.dir(SNAP).exists(RECEIVED_SNAPSHOT).unwrap());
        let (mut store, _, _) = boot(&disk);
        store.keep_snapshots(disk.dir(SNAP)).unwrap();
        assert!(!disk.dir(SNAP).exists(RECEIVED_SNAPSHOT).unwrap());
    }
}
