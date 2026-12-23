//! The store that keeps one replica's log and superblock, for the
//! replicated cluster (D317).
//!
//! The log is a file per batch, named `<first:020>.frame` by the batch's
//! first position. The batch itself starts at byte 512, after a sector that
//! holds a copy of its header. Each append, replace or overwrite writes the
//! header copy and the frame to `<first:020>.part` after setting its length,
//! syncs the part, renames it to `<first:020>.frame`, and syncs the
//! directory. No data is written to a `.frame` file after its rename: only a
//! cut or a removal empties it before taking its name.
//!
//! At start, `<first:020>.batch` names from earlier development builds are
//! refused before anything is written. Every `<first:020>.part` is removed
//! (counted as dropped when no `.frame` of the same first exists), leftovers
//! at or below the trusted base are removed, and every empty `.frame` is
//! removed before reading. Every remaining `.frame` is reported intact or
//! faulty, never dropped, with no data written into it.
//!
//! The store carries out [`DiskOp`]s in phases: [`BatchStore::begin`]
//! makes the first writes, and each [`BatchStore::step`] the next syncs
//! and writes, until the operation is done. A runtime runs every phase at
//! once ([`BatchStore::run`]); the simulator spreads them over time, so
//! that a crash can fall between any two.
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
//! [`DiskOp::Replace`] writes a damaged batch again into a fresh `.part` and
//! renames it over the `.frame` once synced, so the old file stands whole
//! until replaced atomically. [`DiskOp::Overwrite`] does the same over a
//! batch that cannot be read, and only where the file is the place of
//! exactly that batch: the next file, if there is one, is named by the
//! position after its last.

use std::io;
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use std::collections::BTreeMap;
use zr_cluster::{Boot, DiskDone, DiskOp, FoundIncarnation, OpenReader};
use zr_core::{LogError, LogReader, Lsn};
use zr_io::{Dir, File};
use zr_wal::batch::{
    BATCH_HEADER, BatchMark, batch_header_hash_for, batch_records, check_replica_batch_mark,
    decode_replica_batch_header_mark,
};
use zr_wal::{StoreKind, Superblock, SuperblockState};

use crate::snapshot::HEADER as SNAPSHOT_HEADER;
use crate::{DEFAULT_MAX_SNAPSHOT_BYTES, FileSnapshotStore};

use files::{BatchEntry, BatchFiles, FileJob};
use mark::MarkPolicy;

pub(crate) mod files;
pub(crate) mod mark;

/// Where a batch starts in its file. The sector before it holds the
/// persist record.
pub const BATCH_AT: u64 = 512;

/// Default maximum batch frame size in bytes (1 MiB) accepted by
/// [`BatchStore`], [`BatchReader`], and [`SegmentStore`](crate::segments::SegmentStore)'s park.
pub const DEFAULT_MAX_BATCH_BYTES: usize = 1 << 20;

/// Maximum on-disk byte length of a batch file carrying a frame up to
/// `max_batch_bytes` bytes after the persist record sector.
pub(crate) fn max_batch_file_bytes(max_batch_bytes: usize) -> u64 {
    BATCH_AT.saturating_add(max_batch_bytes as u64)
}

/// The file in the snapshot directory that a snapshot received from a peer
/// is written to, until it is checked and installed.
pub const RECEIVED_SNAPSHOT: &str = "received.part";

/// The size of a file's persist record.
pub(crate) const SECTOR: usize = 512;

/// The file a start copies the file of the log's last batch into before it
/// renames the copy over that file. The start then makes it again, of
/// zeros, as long as the largest file of a batch any start has found, so
/// that the next start's copy takes no more room on the disk than the file
/// it replaces. No batch's file has its name.
const SPARE: &str = "spare.part";

/// The sector written at offset 0 of a copy when no header is known for the
/// batch.
pub(crate) const SPARE_MARK: [u8; SECTOR] = [0xff; SECTOR];

/// Parses a 20-digit decimal position followed by `suffix`.
fn numbered(name: &str, suffix: &str) -> Option<u64> {
    let digits = name.strip_suffix(suffix)?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The name of the file of the batch that starts at `first`.
pub fn batch_file(first: u64) -> String {
    format!("{first:020}.frame")
}

/// The first position of the batch whose file is `name`, if it is the file
/// of a batch.
pub fn batch_of(name: &str) -> Option<u64> {
    numbered(name, ".frame")
}

/// The temporary name a batch at `first` is written to before it is synced
/// and renamed to [`batch_file`].
pub(crate) fn part_file(first: u64) -> String {
    format!("{first:020}.part")
}

/// The first position of a temporary batch file, if `name` is one.
pub(crate) fn part_of(name: &str) -> Option<u64> {
    numbered(name, ".part")
}

/// The file name of the directory-sync doubt mark inside a batch or park directory.
pub const DOUBT_MARK: &str = mark::MARK;

/// The first position of an earlier-layout batch file, if `name` is one.
pub fn legacy_batch_of(name: &str) -> Option<u64> {
    numbered(name, ".batch")
}

/// Lists `dir` and refuses it without writing anything if it holds any
/// `<20 digits>.batch` file from an earlier development layout.
pub(crate) fn list_without_legacy(dir: &dyn Dir) -> io::Result<Vec<String>> {
    let mut names = dir.list()?;
    names.sort_unstable();
    if let Some(name) = names.iter().find(|n| legacy_batch_of(n).is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "the log holds {name}, a batch in the layout of an earlier build, which this \
                 version does not read; move the replica's directory away and start the replica \
                 on an empty one, without forming a new group, so that it recovers from its \
                 peers; do this for one replica at a time, and never for more than f at once"
            ),
        ));
    }
    Ok(names)
}

/// Refuses a directory that holds any `<20 digits>.batch` file from an
/// earlier development layout without writing anything.
pub(crate) fn refuse_legacy(dir: &dyn Dir) -> io::Result<()> {
    list_without_legacy(dir)?;
    Ok(())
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
    /// The batches that end at or before `upto` are being removed: the log
    /// was released up to there, behind a snapshot.
    Below {
        /// The last position released.
        upto: u64,
    },
    /// The batches that start at a position from `first` to `last` are
    /// being removed, each whole.
    Between {
        /// The first position of the range.
        first: u64,
        /// The last position of the range.
        last: u64,
    },
}

/// Outcome of [`read_bounded`]: either all bytes read, or the file's length
/// exceeded `max_bytes` before any buffer was allocated.
pub(crate) enum ReadFile {
    Bytes(Vec<u8>),
    TooLong(u64),
}

/// Reads all bytes of `file` only if its length is at most `max_bytes`,
/// checking `file.len()` before allocating.
pub(crate) fn read_bounded(file: &dyn File, max_bytes: u64) -> io::Result<ReadFile> {
    let len = file.len()?;
    if len > max_bytes {
        return Ok(ReadFile::TooLong(len));
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "file length exceeds usize"))?;
    let mut bytes = vec![0u8; len_usize];
    let mut got = 0;
    while got < len_usize {
        let n = file.read_at(got as u64, &mut bytes[got..])?;
        if n == 0 {
            bytes.truncate(got);
            break;
        }
        got += n;
    }
    Ok(ReadFile::Bytes(bytes))
}

fn log_io(e: LogError) -> io::Error {
    match e {
        LogError::Io(e) => e,
        other => io::Error::other(other.to_string()),
    }
}

/// What a start found and did, for the report of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BootStats {
    /// Batches found faulty.
    pub faulty: u64,
    /// Appends that never completed, dropped.
    pub dropped: u64,
    /// Persist records written for batches that lacked a whole one.
    pub recorded: u64,
    /// Superblocks whose two copies were both damaged, made again.
    pub remade: u64,
    /// Files of batches released before a crash, removed.
    pub leftovers: u64,
    /// Superblocks that could not be trusted: damaged, or, on segments,
    /// marked as recovering by the start beside a log whose last batch it
    /// cannot show to be one batch.
    pub untrusted: u64,
    /// Files of batches found empty, removed: a cut empties each file
    /// before it removes it, so one found empty is a file whose removal a
    /// crash undid, or an append's whose first write never reached the
    /// disk.
    pub empty: u64,
    /// Starts that could not copy the file of the log's last batch (or a
    /// marked batch) for want of room, the disk full or a quota used up.
    pub uncopied: u64,
    /// Marked batches whose names a start made durable again by copying them.
    pub in_doubt: u64,
    /// Starts that found a doubt mark with no whole copy and read it as empty.
    pub marks_unread: u64,
}

/// What a store did while it ran, for the report of a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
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
    /// Batch files removed by truncation.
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
    /// Writes retried once after a sync of the directory failed.
    pub retried: u64,
}

enum Job {
    /// Work on the files of batches.
    Files(FileJob),
    Superblock,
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
    /// What the operation is, for the error that stops the store.
    what: &'static str,
}

/// What `op` is, as [`BatchStore::failure`] names it.
fn what_of(op: &DiskOp) -> &'static str {
    match op {
        DiskOp::Append { .. } => "the append of a batch to the log",
        DiskOp::Replace { .. } => "the write of a batch over a damaged one",
        DiskOp::Overwrite { .. } => "the write of a batch over one that cannot be read",
        DiskOp::Truncate { .. } => "the cut of the log",
        DiskOp::Remove { .. } => "the removal of batches from the log",
        DiskOp::Read { .. } => "a read of a batch",
        DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _) => "a write of the superblock",
        DiskOp::Release { .. } => "the release of the log",
        DiskOp::SnapRead { .. } => "a read of a snapshot",
        DiskOp::SnapWrite { .. } => "a write of a snapshot received",
        DiskOp::SnapInstall { .. } => "the install of a snapshot received",
    }
}

/// One replica's store, while the replica runs.
pub struct BatchStore {
    files: BatchFiles,
    /// The directory of the replica's snapshots, if it keeps any.
    snapshots: Option<Arc<dyn Dir>>,
    /// The file of the snapshot last read for a peer, checked whole when
    /// it was opened and kept open: a transfer then outlives the pruning
    /// of its snapshot, since a file removed stays readable through a
    /// handle opened before (D372).
    sending: Option<(u64, Box<dyn File>)>,
    superblock: Superblock,
    stopped: bool,
    /// What stopped the store: the operation that failed and its error.
    failure: Option<String>,
    stats: StoreStats,
    held: Vec<Held>,
    boot_incarnations: Vec<FoundIncarnation>,
    tracked: bool,
}

impl BatchStore {
    /// Formats the superblock of a new replica: view 0 of the cluster and
    /// partition given, written once so that both copies are whole
    /// (D310). `log` is the directory of its batches and `meta` that of
    /// its superblock.
    ///
    /// A directory that holds a batch is refused, with nothing changed: a
    /// new replica's log is empty, and a start would take those files for
    /// it. They are removed by whoever knows they are not wanted.
    pub fn format(
        log: &dyn Dir,
        meta: Arc<dyn Dir>,
        cluster_id: u64,
        partition: u32,
    ) -> io::Result<()> {
        if log
            .list()?
            .iter()
            .any(|name| batch_of(name).is_some() || legacy_batch_of(name).is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a new replica's log directory holds batches: remove them if the log they hold is not wanted, then format again",
            ));
        }
        let state = SuperblockState {
            cluster_id,
            partition,
            ..SuperblockState::default()
        };
        Superblock::format(meta, &state, StoreKind::BatchFiles).map_err(log_io)?;
        log.sync()
    }

    /// Whether `meta` holds a superblock: whether a replica was ever
    /// formatted there.
    pub fn formatted(meta: &dyn Dir) -> io::Result<bool> {
        Superblock::formatted(meta).map_err(log_io)
    }

    /// Opens the store as a replica starts, and says what it
    /// found. Everything it reports is durable when this returns: a replica
    /// that started after its process died, with the machine still up, may
    /// find writes that were never synced, and acts on them.
    ///
    /// A sync of the directory that fails settles there and then which of
    /// the changes to its names since the last one that succeeded a crash
    /// of the machine keeps. No later sync changes that, and the cache
    /// still shows every change. On a single-batch append, replace, or
    /// overwrite, the first failed directory sync records `doubt.mark` and
    /// rewrites, syncs, and renames a fresh `.part` file once (counted in
    /// `stats().retried`, D835); on any second failure, or on a cut, removal,
    /// or release, the store stops, so the
    /// only names in doubt are that of the file it made last, which holds
    /// the log's last batch, and those of the files the cut under way
    /// removed. A cut empties each of its files, and syncs it, before it
    /// removes any, so a file it removed that a crash brings back is
    /// empty, whatever batch is left last and whatever the superblock
    /// says. A start settles them all with its own sync of the directory:
    /// it copies the last file under another name and renames the copy
    /// over it, it removes every file of a batch it finds empty, wherever
    /// it lies, and it makes a file under the name after the last batch
    /// and removes it. The names a release removed are not made again: a
    /// start removes any that comes back, below the base its superblock
    /// names.
    ///
    /// The copy is written as an append writes a batch, a step at a time,
    /// each synced, so that no one write the disk loses or misdirects at a
    /// sync takes the batch away: first the file's length, with a first
    /// sector that is no persist record; then the record; then the batch.
    /// A record lost leaves a first sector that reads as damaged, and a
    /// batch that checks, whose record the next start writes again; a
    /// batch lost leaves a whole record, and a batch reported faulty.
    ///
    /// The copy is made in a spare file that a start leaves as long as the
    /// largest file of a batch it found, so that it takes no more room on
    /// the disk than the file it replaces, and a start on a full disk
    /// makes it. The spare is no longer than the largest batch a replica
    /// accepts, its `max_batch_bytes` with the header, and the sector of
    /// its persist record: 1 MiB and 512 bytes by default. It is room
    /// held back: on a disk that is nearly full, appends find it full about
    /// one batch sooner. On a file system that writes every change to new
    /// blocks (copy on write), or that compresses what it writes, the
    /// spare's zeros may hold no room, and the copy can still need room.
    /// When the disk has no room for it, full or over a quota, the start
    /// leaves the last file as it is, its name as the write that made it
    /// left it, and counts it ([`BootStats::uncopied`]).
    pub fn boot(
        log: Arc<dyn Dir>,
        meta: Arc<dyn Dir>,
    ) -> io::Result<(BatchStore, Boot, BootStats)> {
        Self::boot_with_max_batch_bytes(log, meta, DEFAULT_MAX_BATCH_BYTES)
    }

    /// Opens the store with an explicit upper bound `max_batch_bytes` on the
    /// length of any batch frame read into memory or reserved in `spare.part`.
    pub fn boot_with_max_batch_bytes(
        log: Arc<dyn Dir>,
        meta: Arc<dyn Dir>,
        max_batch_bytes: usize,
    ) -> io::Result<(BatchStore, Boot, BootStats)> {
        let listed = list_without_legacy(&*log)?;
        let mut stats = BootStats::default();
        let mut superblock = match Superblock::open_with_area(meta.clone()) {
            Ok(sb) => sb,
            Err(LogError::Io(e)) => return Err(e),
            Err(_) => {
                // Neither copy is whole: nothing in it can be used, and a
                // new one lets the replica write the view it recovers.
                stats.remade += 1;
                Superblock::remake(meta.clone()).map_err(log_io)?
            }
        };
        superblock.set_store(StoreKind::BatchFiles);
        let trusted = superblock.trusted();
        if !trusted {
            stats.untrusted += 1;
        }
        // The base the superblock names, if it can be trusted: the files of
        // batches at or below it are leftovers of a release.
        let base = if trusted {
            superblock.state().base.0
        } else {
            0
        };
        let mut files = BatchFiles::new(
            log,
            MarkPolicy::BelowHighest,
            max_batch_file_bytes(max_batch_bytes),
        );
        let (batches, held, boot_incarnations) = files.boot(listed, base, &mut stats)?;
        let area = trusted
            .then(|| superblock.area())
            .filter(|a| !a.is_empty())
            .map(Arc::from);
        let boot = Boot {
            superblock: trusted.then(|| *superblock.state()),
            area,
            batches,
            repairs: true,
        };
        let store = BatchStore {
            files,
            snapshots: None,
            sending: None,
            superblock,
            stopped: false,
            failure: None,
            stats: StoreStats::default(),
            held,
            boot_incarnations,
            tracked: false,
        };
        Ok((store, boot, stats))
    }

    /// Incarnation-marked batches found at boot above the superblock base,
    /// ready to pass directly to [`zr_cluster::Replica::new_with_incarnations`].
    pub fn boot_incarnations(&self) -> &[FoundIncarnation] {
        &self.boot_incarnations
    }

    /// Scans the batch directory read-only for every incarnation-marked batch
    /// starting above the superblock base.
    pub fn scan_incarnations(&self) -> io::Result<Vec<FoundIncarnation>> {
        let base = if self.superblock.trusted() {
            self.superblock.state().base.0
        } else {
            0
        };
        self.files.scan_incarnations(base)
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
        let what = what_of(&op);
        let job = if self.stopped {
            Job::Failed
        } else {
            match self.job(op) {
                Ok(job) => job,
                Err(e) => {
                    self.failed_with(what, &e);
                    Job::Failed
                }
            }
        };
        Pending {
            job,
            phase: 0,
            what,
        }
    }

    /// Takes the next phase of `pending`. Returns its report once it is
    /// done. After a report of [`DiskDone::Failed`] the store has stopped.
    pub fn step(&mut self, pending: &mut Pending) -> Option<DiskDone> {
        pending.phase += 1;
        let done = match self.phase(&mut pending.job, pending.phase) {
            Ok(None) => return None,
            Ok(Some(done)) => done,
            Err(e) => {
                self.failed_with(pending.what, &e);
                DiskDone::Failed
            }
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

    /// Why the store stopped, once it has: the operation that failed and
    /// the error it met, as text for an operator.
    pub fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// Keeps the first failure, for [`BatchStore::failure`].
    fn failed_with(&mut self, what: &str, e: &io::Error) {
        if self.failure.is_none() {
            self.failure = Some(format!("{what} failed: {e}"));
        }
    }

    /// What the store has done.
    pub fn stats(&self) -> &StoreStats {
        &self.stats
    }

    /// The generation of the superblock state held durable.
    pub fn superblock_generation(&self) -> u64 {
        self.superblock.generation()
    }

    /// The superblock state held durable.
    pub fn superblock_state(&self) -> &SuperblockState {
        self.superblock.state()
    }

    /// Explicitly persisted `ZRWV` wire-protocol version bounds in the
    /// superblock, or `None` when none has been written yet.
    pub fn stored_wire_versions(&self) -> Option<zr_wal::SuperblockWireVersions> {
        self.superblock.stored_wire_versions()
    }

    /// Stages updated wire-protocol version bounds for the next superblock
    /// write.
    pub fn set_wire_versions(
        &mut self,
        versions: zr_wal::SuperblockWireVersions,
    ) -> Result<(), LogError> {
        self.superblock.set_wire_versions(versions)
    }

    /// Keeps every change in which batches the store holds durable, from
    /// its start, until [`BatchStore::take_held`] takes them. Without it
    /// the store keeps only those of the operation under way, so that a
    /// store nobody asks holds nothing that grows.
    pub fn track_held(&mut self) {
        self.tracked = true;
    }

    /// Opens a [`BatchReader`] sharing this store's in-memory batch index so
    /// reads, seeks, anchors, and `held_bytes` never list the log directory.
    pub fn reader(&self) -> BatchReader {
        BatchReader {
            log: self.files.dir(),
            index: Some(self.files.index()),
            max_file_bytes: self.files.max_file_bytes(),
            seen: None,
        }
    }

    /// Opens a [`BatchReader`] reading from `log` while sharing this store's
    /// in-memory batch index.
    pub fn reader_with_dir(&self, log: Arc<dyn Dir>) -> BatchReader {
        BatchReader {
            log,
            index: Some(self.files.index()),
            max_file_bytes: self.files.max_file_bytes(),
            seen: None,
        }
    }

    /// Returns an [`OpenReader`] factory producing readers backed by this
    /// store's in-memory batch index.
    pub fn opener(&self) -> OpenReader {
        let log = self.files.dir();
        let index = self.files.index();
        let max_file_bytes = self.files.max_file_bytes();
        Arc::new(move || {
            Ok(Box::new(BatchReader {
                log: log.clone(),
                index: Some(Arc::clone(&index)),
                max_file_bytes,
                seen: None,
            }) as Box<dyn LogReader>)
        })
    }

    /// Returns an [`OpenReader`] factory reading from `log` while sharing this
    /// store's in-memory batch index.
    pub fn opener_with_dir(&self, log: Arc<dyn Dir>) -> OpenReader {
        let index = self.files.index();
        let max_file_bytes = self.files.max_file_bytes();
        Arc::new(move || {
            Ok(Box::new(BatchReader {
                log: log.clone(),
                index: Some(Arc::clone(&index)),
                max_file_bytes,
                seen: None,
            }) as Box<dyn LogReader>)
        })
    }

    /// The changes in which batches it holds durable since this was last
    /// called.
    pub fn take_held(&mut self) -> Vec<Held> {
        std::mem::take(&mut self.held)
    }

    fn job(&mut self, op: DiskOp) -> io::Result<Job> {
        let files = &self.files;
        let held = &mut self.held;
        Ok(Job::Files(match op {
            DiskOp::Append { first, frame } => files.append(first, frame)?,
            DiskOp::Replace { first, frame } => files.replace(first, frame, held)?,
            DiskOp::Overwrite { first, frame } => {
                files.overwrite(first, frame, held, &mut self.stats)?
            }
            DiskOp::Truncate { after } => files.truncate(after, held)?,
            DiskOp::Remove { first, last } => files.remove(first, last, held)?,
            DiskOp::Read { first } => FileJob::Read { first },
            DiskOp::Release { upto } => files.release(upto, held)?,
            DiskOp::Superblock(state) => {
                self.superblock.begin_write(&state, None).map_err(log_io)?;
                return Ok(Job::Superblock);
            }
            DiskOp::SuperblockWithArea(state, area) => {
                self.superblock
                    .begin_write(&state, Some(&area))
                    .map_err(log_io)?;
                return Ok(Job::Superblock);
            }
            DiskOp::SnapRead { lsn, offset, len } => return Ok(Job::SnapRead { lsn, offset, len }),
            DiskOp::SnapWrite { offset, bytes } => return Ok(Job::SnapWrite { offset, bytes }),
            DiskOp::SnapInstall { lsn, len } => return Ok(Job::SnapInstall { lsn, len }),
        }))
    }

    /// One phase of the work under way. Returns the report once it is done.
    fn phase(&mut self, job: &mut Job, phase: u32) -> io::Result<Option<DiskDone>> {
        match job {
            Job::Failed => Ok(Some(DiskDone::Failed)),
            Job::Files(job) => self
                .files
                .phase(job, phase, &mut self.held, &mut self.stats),
            Job::Superblock => match self.superblock.write_step().map_err(log_io)? {
                None => Ok(None),
                Some(_) => {
                    self.stats.superblocks += 1;
                    Ok(Some(DiskDone::Done))
                }
            },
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
                        Err(_) => return Ok(Some(none)),
                    };
                    // A damaged or unreadable snapshot is not sent: the peer
                    // would find it damaged and ask for it again, and again.
                    let Ok(total) = file.len() else {
                        return Ok(Some(none));
                    };
                    if !matches!(crate::snapshot::check_file(&*file, *lsn, total), Ok(true)) {
                        return Ok(Some(none));
                    }
                    self.sending = Some((*lsn, file));
                }
                let Some((_, file)) = &self.sending else {
                    return Ok(Some(none));
                };
                let Ok(total) = file.len() else {
                    self.sending = None;
                    return Ok(Some(none));
                };
                let n = total.saturating_sub(*offset).min(*len as u64) as usize;
                let mut bytes = vec![0u8; n];
                if !matches!(
                    crate::util::read_full(&**file, *offset, &mut bytes),
                    Ok(true)
                ) {
                    self.sending = None;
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
                let snap_lsn = Lsn(*lsn);
                let mark_name = FileSnapshotStore::mark_name(snap_lsn);
                if !dir.exists(&mark_name)? {
                    drop(dir.create(&mark_name)?);
                }
                dir.rename(RECEIVED_SNAPSHOT, &FileSnapshotStore::file_name(snap_lsn))?;
                for companion in [
                    "pending_erasures.bin",
                    "pending_erasures.bin.staged",
                    "pending_erasures.bin.tmp",
                ] {
                    if dir.exists(companion)? {
                        dir.remove(companion)?;
                    }
                }
                dir.sync()?;
                if dir.exists(&mark_name)? {
                    dir.remove(&mark_name)?;
                    dir.sync()?;
                }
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
    /// Shared index maintained by [`BatchStore`]; `None` for standalone offline
    /// readers, which fall back to listing the directory.
    index: Option<Arc<RwLock<BTreeMap<u64, BatchEntry>>>>,
    /// Maximum batch file size (including persist record sector) read into memory.
    max_file_bytes: u64,
    /// The first and last positions of the batch read last.
    seen: Option<(u64, u64)>,
}

impl BatchReader {
    /// A reader of the batches in `log`.
    pub fn new(log: Arc<dyn Dir>) -> BatchReader {
        Self::new_with_max_batch_bytes(log, DEFAULT_MAX_BATCH_BYTES)
    }

    /// A reader of the batches in `log` rejecting files larger than
    /// `BATCH_AT + max_batch_bytes` before allocating.
    pub fn new_with_max_batch_bytes(log: Arc<dyn Dir>, max_batch_bytes: usize) -> BatchReader {
        BatchReader {
            log,
            index: None,
            max_file_bytes: max_batch_file_bytes(max_batch_bytes),
            seen: None,
        }
    }

    /// Opens readers of the batches in `log`.
    pub fn opener(log: Arc<dyn Dir>) -> OpenReader {
        Self::opener_with_max_batch_bytes(log, DEFAULT_MAX_BATCH_BYTES)
    }

    /// Opens readers of the batches in `log` rejecting files larger than
    /// `BATCH_AT + max_batch_bytes` before allocating.
    pub fn opener_with_max_batch_bytes(log: Arc<dyn Dir>, max_batch_bytes: usize) -> OpenReader {
        Arc::new(move || {
            Ok(Box::new(BatchReader::new_with_max_batch_bytes(
                log.clone(),
                max_batch_bytes,
            )) as Box<dyn LogReader>)
        })
    }

    /// The batch that holds `lsn`: its first position and its frame.
    fn batch(&mut self, lsn: u64) -> Result<Option<(u64, Vec<u8>)>, LogError> {
        let first = if let Some(index) = &self.index {
            let idx = index.read().unwrap_or_else(|e| e.into_inner());
            let Some((&first, entry)) = idx.range(..=lsn).next_back() else {
                return Ok(None);
            };
            if entry.last.is_some_and(|last| last < lsn) {
                return Ok(None);
            }
            first
        } else {
            match self.seen {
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
            }
        };
        let file = match self.log.open(&batch_file(first)) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(LogError::Corrupt {
                    lsn: Lsn(first),
                    detail: format!("failed to open batch file: {e}"),
                });
            }
        };
        let bytes = match read_bounded(&*file, self.max_file_bytes) {
            Ok(ReadFile::Bytes(bytes)) => bytes,
            Ok(ReadFile::TooLong(len)) => {
                return Err(LogError::Corrupt {
                    lsn: Lsn(first),
                    detail: format!(
                        "batch file length {len} exceeds maximum {}",
                        self.max_file_bytes
                    ),
                });
            }
            Err(e) => {
                return Err(LogError::Corrupt {
                    lsn: Lsn(first),
                    detail: format!("failed to read batch file: {e}"),
                });
            }
        };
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
            let (header, _) = check_replica_batch_mark(&frame).map_err(|e| LogError::Corrupt {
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

    fn held_bytes(&self, from: Lsn) -> Option<u64> {
        if from == Lsn(u64::MAX) {
            return Some(0);
        }
        if let Some(index) = &self.index {
            let idx = index.read().unwrap_or_else(|e| e.into_inner());
            let start_first = idx.range(..=from.0).next_back().map(|(&first, _)| first);
            let range_start = start_first.unwrap_or(from.0);
            let mut total = 0u64;
            for (&first, entry) in idx.range(range_start..) {
                if Some(first) == start_first && entry.last.is_some_and(|last| last < from.0) {
                    continue;
                }
                total = total.saturating_add(entry.len);
            }
            return Some(total);
        }
        let names = self.log.list().ok()?;
        let mut firsts: Vec<u64> = names.iter().filter_map(|name| batch_of(name)).collect();
        firsts.sort_unstable();
        if firsts.is_empty() {
            return Some(0);
        }
        let start = firsts
            .partition_point(|&first| first <= from.0)
            .saturating_sub(1);
        let mut total = 0u64;
        for (offset, &first) in firsts[start..].iter().enumerate() {
            let file = match self.log.open(&batch_file(first)) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            let len = file.len().ok()?;
            // When `from` falls past the start of the only remaining file,
            // exclude it if its header shows every record ends before `from`.
            if offset == 0 && start + 1 == firsts.len() && from.0 > first {
                let mut head = [0u8; BATCH_HEADER];
                if file.read_at(BATCH_AT, &mut head).ok() == Some(BATCH_HEADER)
                    && let Ok((header, _)) = decode_replica_batch_header_mark(&head)
                    && header.last() < from
                {
                    return Some(0);
                }
            }
            total = total.saturating_add(len);
        }
        Some(total)
    }

    fn anchor(&mut self, at: Lsn) -> Result<Option<zr_core::LogAnchor>, LogError> {
        if at == Lsn::ZERO {
            return Ok(None);
        }
        let saved = self.seen;
        self.seen = None;
        let fetched = self.batch(at.0);
        self.seen = saved;
        let Some((first, frame)) = fetched? else {
            return Ok(None);
        };
        let (header, mark) = check_replica_batch_mark(&frame).map_err(|e| LogError::Corrupt {
            lsn: Lsn(first),
            detail: e.to_string(),
        })?;
        if header.first.0 != first || header.count == 0 || at < header.first || at > header.last() {
            return Ok(None);
        }
        Ok(Some(zr_core::LogAnchor {
            first: header.first,
            count: header.count,
            chain_hash: batch_header_hash_for(&header, mark),
        }))
    }
}

/// Inspects a single `<first:020>.frame` file strictly read-only in bounded
/// memory.
///
/// Returns `Ok(Ok(header))` when the persist record sector and format-2 batch
/// frame are both intact, agree on `header`, start at `first`, pass their
/// checksums, and contain exact length-prefixed record framing.
pub fn inspect_batch_file(
    file: &dyn File,
    first: u64,
) -> io::Result<Result<zr_wal::BatchHeader, (u64, String)>> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut counted = 0u64;
    Ok(verify_one_batch_file(file, first, &mut buf, &mut counted)?.map(|(h, _)| h))
}

/// Checks `doubt.mark` in `dir` strictly read-only, prefixing any reported
/// path with `prefix` (e.g. `""` or `"park/"`).
///
/// A two-copy empty mark of exact length [`mark::MARK_LEN`] is a normal clean
/// resting state left after a completed replace, overwrite, or parked rename.
/// Any unreadable, damaged, short, oversized, divergent, or non-empty mark is
/// recorded as a finding.
pub(crate) fn verify_doubt_mark(
    dir: &dyn Dir,
    prefix: &str,
    report: &mut crate::util::ReplicaLogReport,
) -> io::Result<()> {
    use crate::util::StoreFinding;

    let label = format!("{prefix}{}", mark::MARK);
    let file = match dir.open(mark::MARK) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            report.findings.push(StoreFinding::new(
                label,
                0,
                format!("failed to open doubt mark: {e}"),
            ));
            return Ok(());
        }
    };
    let len = match file.len() {
        Ok(len) => len,
        Err(e) => {
            report.findings.push(StoreFinding::new(
                label,
                0,
                format!("failed to stat doubt mark: {e}"),
            ));
            return Ok(());
        }
    };
    drop(file);
    report.bytes_checked = report
        .bytes_checked
        .saturating_add(len.min(mark::MARK_LEN as u64));

    let read = match mark::read_mark(dir) {
        Ok(read) => read,
        Err(e) => {
            report.findings.push(StoreFinding::new(
                label,
                0,
                format!("failed to read doubt mark: {e}"),
            ));
            return Ok(());
        }
    };
    if !read.existed {
        return Ok(());
    }
    if read.unread {
        report.findings.push(StoreFinding::new(
            label,
            0,
            "doubt mark has no readable copy",
        ));
        return Ok(());
    }
    if len > mark::MARK_LEN as u64 {
        report.findings.push(StoreFinding::new(
            &label,
            mark::MARK_LEN as u64,
            format!("doubt mark is {len} bytes, expected {}", mark::MARK_LEN),
        ));
    }
    if read.needs_rewrite {
        report.findings.push(StoreFinding::new(
            &label,
            0,
            "doubt mark has a damaged, short, or divergent copy",
        ));
    }
    if !read.set.is_empty() {
        let positions = read
            .set
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        report.findings.push(StoreFinding::new(
            label,
            0,
            format!(
                "doubt mark records {} batch(es) with unsynced directory entry: [{positions}]",
                read.set.len()
            ),
        ));
    }
    Ok(())
}

/// Verifies every `<first:020>.frame` file in `dir` strictly read-only in
/// bounded memory.
///
/// Checks each file's 512-byte persist record, format-2 batch header, exact
/// length, streamed body CRC-32C and record framing, position/chain continuity,
/// and (when `superblock` is provided and not recovering) that the commit point
/// and its chain hash are reached. Flags legacy layout-1 `<first:020>.batch`
/// files, leftover `<first:020>.part` staging files, and damaged, divergent,
/// unreadable, or non-empty `doubt.mark` files. Ignores the normal preallocated
/// `spare.part` and a clean two-copy empty `doubt.mark`.
pub fn verify_batches(
    dir: &dyn Dir,
    superblock: Option<&SuperblockState>,
) -> io::Result<crate::util::ReplicaLogReport> {
    use crate::util::{ReplicaLogReport, StoreFinding};

    let mut report = ReplicaLogReport::default();
    let mut entries = dir.list()?;
    entries.sort_unstable();
    for name in &entries {
        if legacy_batch_of(name).is_some() {
            report.findings.push(StoreFinding::new(
                name,
                0,
                "legacy layout-1 batch file is unsupported (expected .frame)",
            ));
        } else if part_of(name).is_some() {
            report.findings.push(StoreFinding::new(
                name,
                0,
                "leftover temporary batch staging file",
            ));
        } else if name == mark::MARK {
            verify_doubt_mark(dir, "", &mut report)?;
        }
    }
    let mut names: Vec<(u64, String)> = entries
        .into_iter()
        .filter_map(|name| batch_of(&name).map(|first| (first, name)))
        .collect();
    names.sort_unstable();

    if let Some(sb) = superblock
        && !sb.recovering
        && sb.commit_lsn < sb.base
    {
        report.findings.push(StoreFinding::new(
            "superblock",
            0,
            format!(
                "superblock commit position {} is below base {}",
                sb.commit_lsn.0, sb.base.0
            ),
        ));
    }

    let mut buf = vec![0u8; 64 * 1024];
    let mut expected_next = superblock.and_then(|sb| sb.base.0.checked_add(1));
    let mut expected_parent = superblock.map(|sb| sb.base_chain_hash);
    let mut commit_matched = superblock.is_some_and(|sb| sb.recovering || sb.commit_lsn == sb.base);
    let commit_target = superblock
        .filter(|sb| !sb.recovering && sb.commit_lsn > sb.base)
        .map(|sb| (sb.commit_lsn.0, sb.commit_chain_hash));

    for (first, name) in names {
        if let Some(sb) = superblock
            && first <= sb.base.0
        {
            report.findings.push(StoreFinding::new(
                name,
                0,
                format!(
                    "leftover released batch file at {first} at or below superblock base {}",
                    sb.base.0
                ),
            ));
            continue;
        }
        let file = match dir.open(&name) {
            Ok(file) => file,
            Err(e) => {
                report.files_checked += 1;
                report.findings.push(StoreFinding::new(
                    name,
                    0,
                    format!("failed to open batch file: {e}"),
                ));
                expected_next = None;
                expected_parent = None;
                continue;
            }
        };
        report.files_checked += 1;
        let checked =
            match verify_one_batch_file(&*file, first, &mut buf, &mut report.bytes_checked) {
                Ok(checked) => checked,
                Err(e) => Err((0, format!("failed to read batch file: {e}"))),
            };
        match checked {
            Ok((h, mark)) => {
                if let Some(want_first) = expected_next
                    && h.first.0 != want_first
                {
                    report.findings.push(StoreFinding::new(
                        &name,
                        BATCH_AT,
                        format!("batch starts at {}, expected {want_first}", h.first.0),
                    ));
                }
                if let Some(want_parent) = expected_parent
                    && h.parent != want_parent
                {
                    report.findings.push(StoreFinding::new(
                        &name,
                        BATCH_AT,
                        format!(
                            "batch at {} breaks chain (expected {:016x}, found {:016x})",
                            h.first.0, want_parent, h.parent
                        ),
                    ));
                }
                let Some(batch_last) = h
                    .count
                    .checked_sub(1)
                    .and_then(|d| h.first.0.checked_add(u64::from(d)))
                else {
                    report.findings.push(StoreFinding::new(
                        &name,
                        BATCH_AT,
                        "batch position overflows",
                    ));
                    expected_next = None;
                    expected_parent = None;
                    continue;
                };
                let hash = batch_header_hash_for(&h, mark);
                if let Some((c_lsn, c_hash)) = commit_target
                    && batch_last == c_lsn
                {
                    commit_matched = true;
                    if hash != c_hash {
                        report.findings.push(StoreFinding::new(
                            &name,
                            BATCH_AT,
                            format!(
                                "chain hash at commit position {c_lsn} is {hash:016x}, superblock says {c_hash:016x}"
                            ),
                        ));
                    }
                }
                if report.first_lsn.is_none() {
                    report.first_lsn = Some(h.first);
                }
                report.last_lsn = Some(Lsn(batch_last));
                report.batches_checked += 1;
                report.records_checked += u64::from(h.count);
                expected_next = batch_last.checked_add(1);
                expected_parent = Some(hash);
            }
            Err((offset, detail)) => {
                report
                    .findings
                    .push(StoreFinding::new(name, offset, detail));
                expected_next = None;
                expected_parent = None;
            }
        }
    }

    if let Some((c_lsn, _)) = commit_target
        && !commit_matched
    {
        report.findings.push(StoreFinding::new(
            batch_file(c_lsn),
            0,
            format!(
                "replica log does not reach superblock commit position {c_lsn} (last found: {})",
                report.last_lsn.map_or(0, |l| l.0)
            ),
        ));
    }

    Ok(report)
}

pub(crate) fn verify_one_batch_file(
    file: &dyn File,
    first: u64,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<Result<(zr_wal::BatchHeader, BatchMark), (u64, String)>> {
    let len = match file.len() {
        Ok(len) => len,
        Err(e) => return Ok(Err((0, format!("failed to stat batch file: {e}")))),
    };
    if len == 0 {
        return Ok(Err((0, "empty leftover batch file".to_string())));
    }
    if len < BATCH_AT + BATCH_HEADER as u64 {
        return Ok(Err((0, format!("batch file is truncated ({len} bytes)"))));
    }
    let mut sector = [0u8; SECTOR];
    match crate::util::read_full(file, 0, &mut sector) {
        Ok(true) => {}
        Ok(false) => {
            return Ok(Err((
                0,
                "batch file ended inside persist record".to_string(),
            )));
        }
        Err(e) => return Ok(Err((0, format!("failed to read persist record: {e}")))),
    }
    *bytes_checked += SECTOR as u64;
    let (persist, persist_mark) = match files::record_of(&sector, first) {
        files::Record::Whole(h, mark) => (h, mark),
        files::Record::Zero => {
            return Ok(Err((
                0,
                "persist record is zero (incomplete or unpersisted append)".to_string(),
            )));
        }
        files::Record::Damaged => {
            return Ok(Err((0, "persist record sector is damaged".to_string())));
        }
    };
    let mut frame_hdr = [0u8; BATCH_HEADER];
    match crate::util::read_full(file, BATCH_AT, &mut frame_hdr) {
        Ok(true) => {}
        Ok(false) => {
            return Ok(Err((
                BATCH_AT,
                "batch file ended inside batch header".to_string(),
            )));
        }
        Err(e) => {
            return Ok(Err((BATCH_AT, format!("failed to read batch header: {e}"))));
        }
    }
    *bytes_checked += BATCH_HEADER as u64;
    let (h, mark) = match decode_replica_batch_header_mark(&frame_hdr) {
        Ok(pair) => pair,
        Err(e) => return Ok(Err((BATCH_AT, format!("batch header is damaged: {e}")))),
    };
    if h.first.0 != first {
        return Ok(Err((
            BATCH_AT,
            format!(
                "batch header names position {}, filename says {first}",
                h.first.0
            ),
        )));
    }
    if h != persist || mark != persist_mark {
        return Ok(Err((
            0,
            "persist record header does not match batch frame header".to_string(),
        )));
    }
    let body_at = BATCH_AT + BATCH_HEADER as u64;
    let expected_len = body_at + u64::from(h.body_len);
    if len != expected_len {
        return Ok(Err((
            body_at,
            format!("batch file is {len} bytes, expected {expected_len}"),
        )));
    }
    // Stream body in fixed chunks checking CRC-32C and exact record framing.
    let mut crc = 0u32;
    let mut at = body_at;
    let mut rem_records = h.count;
    let mut len_bytes = [0u8; 4];
    let mut len_have = 0usize;
    let mut payload_left = 0u64;
    let mut bad_frame = false;
    while at < expected_len {
        let want = (expected_len - at).min(buf.len() as u64) as usize;
        match crate::util::read_full(file, at, &mut buf[..want]) {
            Ok(true) => {}
            Ok(false) => {
                return Ok(Err((
                    at,
                    format!("batch file ended unexpectedly at offset {at}"),
                )));
            }
            Err(e) => {
                return Ok(Err((
                    at,
                    format!("failed to read batch body at offset {at}: {e}"),
                )));
            }
        }
        crc = zr_base::crc::crc32c_append(crc, &buf[..want]);
        *bytes_checked += want as u64;
        let mut slice = &buf[..want];
        while !slice.is_empty() && !bad_frame {
            if payload_left > 0 {
                let take = (slice.len() as u64).min(payload_left) as usize;
                payload_left -= take as u64;
                slice = &slice[take..];
                continue;
            }
            if rem_records == 0 {
                bad_frame = true;
                break;
            }
            let take = (4 - len_have).min(slice.len());
            len_bytes[len_have..len_have + take].copy_from_slice(&slice[..take]);
            len_have += take;
            slice = &slice[take..];
            if len_have == 4 {
                payload_left = u64::from(u32::from_le_bytes(len_bytes));
                len_have = 0;
                rem_records -= 1;
            }
        }
        at += want as u64;
    }
    if crc != h.body_crc {
        return Ok(Err((
            body_at,
            format!(
                "batch body fails its checksum (expected {:08x}, found {crc:08x})",
                h.body_crc
            ),
        )));
    }
    if bad_frame || rem_records != 0 || len_have != 0 || payload_left != 0 {
        return Ok(Err((
            body_at,
            "batch body is not valid framed records".to_string(),
        )));
    }
    Ok(Ok((h, mark)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zr_core::{Lsn, Records};
    use zr_io::{Faults, IoBuf, SimClock, SimDisk};
    use zr_wal::batch::{BATCH_HEADER, check_batch};
    use zr_wal::{SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, encode_batch};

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

    /// Corrupts both superblock files so the next start finds no whole copy
    /// and cannot trust the superblock.
    fn damage_superblock(disk: &SimDisk) {
        for name in [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME] {
            let mut sb = disk.dir(META).open(name).unwrap();
            sb.write_at(100, &[0xa5; 8]).unwrap();
            sb.sync().unwrap();
        }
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
    fn a_format_refuses_a_directory_that_holds_batches_and_changes_nothing() {
        let disk = formatted(4);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 3, b"kept");
        drop(store);
        // The superblock is lost and the batches are not. A format makes a
        // new replica, whose log is empty: over these files it would make
        // them its log.
        let meta = disk.dir(META);
        meta.remove(SUPERBLOCK_NAME).unwrap();
        meta.sync().unwrap();
        assert!(BatchStore::formatted(&*disk.dir(META)).unwrap());
        meta.remove(SUPERBLOCK_TWIN_NAME).unwrap();
        meta.sync().unwrap();
        let before = disk.dir(LOG).list().unwrap();
        assert!(!before.is_empty());
        let refused = BatchStore::format(&*disk.dir(LOG), disk.dir(META), 9, 0).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        // It says what to do.
        let said = refused.to_string();
        assert!(
            said.contains("remove them") && said.contains("format again"),
            "{said}"
        );
        assert_eq!(disk.dir(LOG).list().unwrap(), before);
        assert!(!BatchStore::formatted(&*disk.dir(META)).unwrap());
    }

    /// The first position of each batch a start reported.
    fn firsts(found: &Boot) -> Vec<u64> {
        found.batches.iter().map(|b| b.first).collect()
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
    fn a_batch_whose_name_a_failed_directory_sync_left_in_doubt_is_kept_once_a_start_reported_it() {
        let mut doubted = 0;
        for seed in 0..32 {
            let disk = formatted(500 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 3, b"kept");
            let parent = check_batch(&frames[2]).unwrap().hash();
            let (four, hash) = frame(4, parent, b"in doubt");
            disk.fail_next_dir_syncs_in(LOG, 2);
            let op = DiskOp::Append {
                first: 4,
                frame: four,
            };
            assert_eq!(store.run(op), DiskDone::Failed);
            assert_eq!(store.stats().retried, 1);
            disk.fail_next_dir_syncs_in(LOG, 0);
            drop(store);
            doubted += u32::from(in_doubt(&disk));
            // The process starts again on the machine's cache, which shows
            // the batch: the start reports it, and the replica appends
            // after it.
            disk.crash_process();
            let (mut store, found, _) = boot(&disk);
            assert_eq!(firsts(&found), [1, 2, 3, 4], "seed {seed}");
            let (five, _) = frame(5, hash, b"after");
            let op = DiskOp::Append {
                first: 5,
                frame: five,
            };
            assert_eq!(store.run(op), DiskDone::Done);
            drop(store);
            disk.crash();
            let (_, found, _) = boot(&disk);
            assert_eq!(firsts(&found), [1, 2, 3, 4, 5], "seed {seed}");
        }
        assert!(doubted > 0, "no failed sync left a name in doubt");
    }

    #[test]
    fn a_batch_whose_removal_a_failed_directory_sync_left_in_doubt_never_comes_back_once_a_start_passed()
     {
        let mut doubted = 0;
        // The seeds in which a start found a file the cut had emptied.
        let mut emptied = 0;
        for seed in 0..32 {
            let disk = formatted(600 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 5, b"cut");
            // A cut empties the files of the two batches after 3, removes
            // both, and the one sync of the directory after the removals
            // fails.
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Failed);
            drop(store);
            doubted += u32::from(in_doubt(&disk));
            disk.crash_process();
            let (mut store, found, after_cut) = boot(&disk);
            assert_eq!(firsts(&found), [1, 2, 3], "seed {seed}");
            // The replica cuts again, and the batch after the cut is a
            // longer one this time: it holds the position of the batch
            // whose removal was in doubt.
            assert_eq!(store.run(DiskOp::Truncate { after: 3 }), DiskDone::Done);
            let parent = check_batch(&frames[2]).unwrap().hash();
            let mut records = Records::new();
            records.push(b"four");
            records.push(b"five");
            let mut long = Vec::new();
            encode_batch(&mut long, Lsn(4), 2, parent, &records);
            let op = DiskOp::Append {
                first: 4,
                frame: Bytes::from(long),
            };
            assert_eq!(store.run(op), DiskDone::Done);
            drop(store);
            disk.crash();
            let (_, found, after_crash) = boot(&disk);
            assert_eq!(firsts(&found), [1, 2, 3, 4], "seed {seed}");
            emptied += u32::from(after_cut.empty + after_crash.empty > 0);
        }
        assert!(doubted > 0, "no failed sync left a removal in doubt");
        assert!(
            emptied > 0,
            "no start found a file the cut emptied, in {doubted} seeds in doubt"
        );
    }

    #[test]
    fn a_release_left_in_doubt_by_a_failed_directory_sync_leaves_a_log_the_replica_starts_from_beside_an_untrusted_superblock()
     {
        use zr_cluster::{Config, Replica, Role};
        let mut gaps = 0;
        for seed in 0..32 {
            let disk = formatted(700 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 6, b"released");
            let hash = |k: usize| check_batch(&frames[k]).unwrap().hash();
            let state = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(6),
                commit_chain_hash: hash(5),
                base: Lsn(4),
                base_chain_hash: hash(3),
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            // The files go and the sync of the directory fails: which of
            // the removals a crash of the machine keeps is settled then.
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Release { upto: 4 }), DiskDone::Failed);
            drop(store);
            // The process starts again on the machine's cache, which shows
            // none of them.
            disk.crash_process();
            let (store, found, _) = boot(&disk);
            assert_eq!(firsts(&found), [5, 6], "seed {seed}");
            drop(store);
            // The machine crashes, and the next start finds a copy of the
            // superblock damaged: it names no base.
            disk.crash();
            let back: Vec<u64> = (1..=4)
                .filter(|&first| disk.dir(LOG).exists(&batch_file(first)).unwrap())
                .collect();
            let gap = back.windows(2).any(|w| w[1] > w[0] + 1)
                || back.last().is_some_and(|&last| last < 4);
            gaps += u32::from(gap);
            damage_superblock(&disk);
            let (_, found, _) = boot(&disk);
            assert!(found.superblock.is_none(), "seed {seed}");
            let reported = firsts(&found);
            // The replica starts from what the store reports, whatever
            // came back below the base: it recovers, and its log holds
            // every batch after the base, each of which it acknowledged.
            let mut out = Vec::new();
            let replica = Replica::new(Config::new(9, 0, 1, 3, seed), found, 0, &mut out)
                .unwrap_or_else(|e| {
                    panic!("seed {seed}: {back:?} came back, {reported:?} reported: {e:?}")
                });
            assert_eq!(replica.role(), Role::Recovering, "seed {seed}");
            assert!(replica.base() <= Lsn(4), "seed {seed}: {reported:?}");
            assert_eq!(replica.head(), Lsn(6), "seed {seed}: {reported:?}");
            assert_eq!(replica.hash_at(Lsn(5)), Some(hash(4)), "seed {seed}");
            assert_eq!(replica.hash_at(Lsn(6)), Some(hash(5)), "seed {seed}");
        }
        assert!(gaps > 0, "no crash left a gap among the files released");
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

    /// Makes the disk lie about one sync of a file: the `k`-th, counted
    /// from 0, of those made through the handles of one [`LiesOnce`].
    #[derive(Clone)]
    struct Lies {
        disk: SimDisk,
        /// The chances of a lost and of a misdirected write at that sync.
        lost: (u64, u64),
        astray: (u64, u64),
        k: u64,
        syncs: Arc<AtomicU64>,
    }

    impl Lies {
        fn sync(&self, file: &mut dyn File) -> io::Result<()> {
            if self.syncs.fetch_add(1, Ordering::Relaxed) != self.k {
                return file.sync();
            }
            let kept = self.disk.faults();
            self.disk.set_faults(Faults {
                lost_write: self.lost,
                misdirected_write: self.astray,
                ..kept.clone()
            });
            let out = file.sync();
            self.disk.set_faults(kept);
            out
        }
    }

    /// A directory of the simulated disk whose files' syncs go through
    /// [`Lies`].
    struct LiesOnce {
        dir: Arc<dyn Dir>,
        lies: Lies,
    }

    /// A file of a [`LiesOnce`].
    struct LyingFile {
        file: Box<dyn File>,
        lies: Lies,
    }

    impl LiesOnce {
        fn wrap(&self, file: Box<dyn File>) -> Box<dyn File> {
            Box::new(LyingFile {
                file,
                lies: self.lies.clone(),
            })
        }
    }

    impl Dir for LiesOnce {
        fn list(&self) -> io::Result<Vec<String>> {
            self.dir.list()
        }

        fn write_unit(&self) -> usize {
            self.dir.write_unit()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.dir.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(self.wrap(self.dir.open(name)?))
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(self.wrap(self.dir.create(name)?))
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.dir.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.dir.rename(from, to)
        }

        fn sync(&self) -> io::Result<()> {
            self.dir.sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            self.dir.subdir(name)
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.dir.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.dir.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.dir.lock_anywhere(name)
        }
    }

    impl File for LyingFile {
        fn len(&self) -> io::Result<u64> {
            self.file.len()
        }

        fn write_unit(&self) -> usize {
            self.file.write_unit()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.file.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.file.write_at(offset, data)
        }

        fn sync(&mut self) -> io::Result<()> {
            self.lies.sync(&mut *self.file)
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.file.set_len(len)
        }

        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
            self.file.begin_write_sync(offset, buf)
        }

        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            self.file.poll_write_sync()
        }
    }

    /// Starts the store on `disk` with its `k`-th sync of a file in the
    /// log lying as `lost` and `astray` say, crashes the machine, and
    /// starts it again. Returns how many syncs of files the first start
    /// made, what the second found, and whether the crash left the file of
    /// the batch at `last` other than it was before the first.
    fn lied_to(
        disk: &SimDisk,
        last: u64,
        (lost, astray): ((u64, u64), (u64, u64)),
        k: u64,
    ) -> (u64, Boot, BootStats, bool) {
        let before = disk.read_file(LOG, &batch_file(last));
        let syncs = Arc::new(AtomicU64::new(0));
        let log = LiesOnce {
            dir: disk.dir(LOG),
            lies: Lies {
                disk: disk.clone(),
                lost,
                astray,
                k,
                syncs: syncs.clone(),
            },
        };
        let (store, _, _) = BatchStore::boot(Arc::new(log), disk.dir(META)).unwrap();
        drop(store);
        disk.crash();
        let changed = disk.read_file(LOG, &batch_file(last)) != before;
        let (_, found, stats) = boot(disk);
        (syncs.load(Ordering::Relaxed), found, stats, changed)
    }

    #[test]
    fn a_start_loses_no_batch_to_one_write_of_its_own_that_the_disk_lies_about() {
        let lies = [
            ("lost", ((1, 1), (0, 1))),
            ("misdirected", ((0, 1), (1, 1))),
        ];
        let mut changed = [0u32; 2];
        for (l, (how, lie)) in lies.into_iter().enumerate() {
            // A first start of the log, and a start after another.
            for again in [false, true] {
                for seed in 0..8 {
                    let fresh = || {
                        let disk = formatted(900 + seed);
                        let (mut store, _, _) = boot(&disk);
                        append(&mut store, 3, &[7u8; 900]);
                        drop(store);
                        if again {
                            drop(boot(&disk));
                        }
                        disk
                    };
                    let (syncs, ..) = lied_to(&fresh(), 3, lie, u64::MAX);
                    assert!(syncs > 0);
                    for k in 0..syncs {
                        let told = format!("{how}, again {again}, seed {seed}, sync {k}");
                        let (_, found, stats, change) = lied_to(&fresh(), 3, lie, k);
                        changed[l] += u32::from(change);
                        assert_eq!(firsts(&found), [1, 2, 3], "{told}");
                        assert!(found.batches[..2].iter().all(|b| b.intact), "{told}");
                        assert_eq!(stats.dropped, 0, "{told}");
                    }
                }
            }
        }
        assert!(
            changed.iter().all(|&c| c > 0),
            "no lie changed the last batch's file: {changed:?}"
        );
    }

    #[test]
    fn a_start_loses_no_damaged_last_batch_to_one_write_of_its_own_that_the_disk_lies_about() {
        let lies = [
            ("lost", ((1, 1), (0, 1))),
            ("misdirected", ((0, 1), (1, 1))),
        ];
        // How often a lie changed the last batch's file while preserving its
        // known header across the two-sync copy.
        let mut changed = [0u32; 2];
        for (l, (how, lie)) in lies.into_iter().enumerate() {
            // A first start of the log, and a start after another; with a
            // first batch as long as the last, or longer.
            for again in [false, true] {
                for longer in [false, true] {
                    for seed in 0..8 {
                        let fresh = || {
                            let disk = formatted(1360 + seed);
                            let (mut store, _, _) = boot(&disk);
                            let first: &[u8] = if longer { &[7u8; 3000] } else { &[7u8; 900] };
                            let mut frames = append(&mut store, 1, first);
                            for at in 2..=3 {
                                let parent = check_batch(&frames[frames.len() - 1]).unwrap().hash();
                                let (f, _) = frame(at, parent, &[7u8; 900]);
                                let op = DiskOp::Append {
                                    first: at,
                                    frame: f.clone(),
                                };
                                assert_eq!(store.run(op), DiskDone::Done);
                                frames.push(f);
                            }
                            let h3 = check_batch(&frames[2]).unwrap();
                            drop(store);
                            // The last batch's record is whole, and its
                            // frame damaged past its header.
                            let at = BATCH_AT + BATCH_HEADER as u64 + 100;
                            assert!(disk.corrupt(LOG, &batch_file(3), at, 0x10));
                            if again {
                                drop(boot(&disk));
                            }
                            (disk, h3)
                        };
                        let (probe, _) = fresh();
                        let (syncs, ..) = lied_to(&probe, 3, lie, u64::MAX);
                        assert!(syncs > 0);
                        for k in 0..syncs {
                            let told = format!(
                                "{how}, again {again}, longer {longer}, seed {seed}, sync {k}"
                            );
                            let (disk, h3) = fresh();
                            let (_, found, stats, did_change) = lied_to(&disk, 3, lie, k);
                            assert_eq!(firsts(&found), [1, 2, 3], "{told}");
                            assert!(found.batches[..2].iter().all(|b| b.intact), "{told}");
                            assert!(!found.batches[2].intact, "{told}");
                            assert_eq!(found.batches[2].header, Some(h3), "{told}");
                            assert_eq!(stats.dropped, 0, "{told}");
                            changed[l] += u32::from(did_change);
                        }
                    }
                }
            }
        }
        assert!(
            changed.iter().all(|&c| c > 0),
            "no lie changed the damaged last batch's file: {changed:?}"
        );
    }

    #[test]
    fn a_cut_left_in_doubt_is_settled_by_the_next_start_even_when_the_last_batch_kept_lost_its_header()
     {
        let mut doubted = 0;
        for seed in 0..32 {
            let disk = formatted(1000 + seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 5, b"cut");
            // The batch the cut keeps last has lost its record and its
            // header: a start cannot tell where it ends.
            assert!(disk.corrupt(LOG, &batch_file(4), 8, 0x10));
            assert!(disk.corrupt(LOG, &batch_file(4), BATCH_AT + 8, 0x10));
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Truncate { after: 4 }), DiskDone::Failed);
            drop(store);
            // The process starts again on the machine's cache, which shows
            // the batch after the cut removed.
            disk.crash_process();
            let (store, first, _) = boot(&disk);
            let last = first.batches.last();
            assert!(
                last.is_some_and(|b| b.first == 4 && b.header.is_none()),
                "seed {seed}: {:?}",
                firsts(&first)
            );
            doubted += u32::from(disk.durable_names(LOG).contains(&batch_file(5)));
            drop(store);
            // What the start reported is what every later start reports.
            disk.crash();
            let (_, second, _) = boot(&disk);
            assert_eq!(firsts(&second), firsts(&first), "seed {seed}");
        }
        assert!(doubted > 0, "no failed sync left the cut in doubt");
    }

    #[test]
    fn a_cut_left_in_doubt_is_settled_by_the_next_start_beside_a_superblock_it_cannot_trust() {
        let mut doubted = 0;
        for seed in 0..32 {
            let disk = formatted(1100 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = append(&mut store, 3, b"released");
            let hash = |k: usize| check_batch(&frames[k]).unwrap().hash();
            let state = SuperblockState {
                cluster_id: 9,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(2),
                commit_chain_hash: hash(1),
                base: Lsn(2),
                base_chain_hash: hash(1),
                ..SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
            assert_eq!(store.run(DiskOp::Release { upto: 2 }), DiskDone::Done);
            disk.fail_next_dir_syncs_in(LOG, 1);
            assert_eq!(store.run(DiskOp::Truncate { after: 2 }), DiskDone::Failed);
            drop(store);
            // Both copies of the superblock are damaged: the start knows no base.
            damage_superblock(&disk);
            disk.crash_process();
            let (store, found, stats) = boot(&disk);
            assert_eq!(stats.untrusted, 1, "seed {seed}");
            assert!(
                found.batches.is_empty(),
                "seed {seed}: {:?}",
                firsts(&found)
            );
            doubted += u32::from(disk.durable_names(LOG).contains(&batch_file(3)));
            drop(store);
            disk.crash();
            let (_, found, _) = boot(&disk);
            assert!(
                found.batches.is_empty(),
                "seed {seed}: {:?}",
                firsts(&found)
            );
        }
        assert!(doubted > 0, "no failed sync left the cut in doubt");
    }

    #[test]
    fn a_cut_cut_short_by_a_crash_at_any_step_leaves_a_log_without_a_gap_or_an_empty_file() {
        let cut = |seed: u64| {
            let disk = formatted(1200 + seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 6, b"cut");
            let pending = store.begin(DiskOp::Truncate { after: 2 });
            (disk, store, pending)
        };
        for machine in [false, true] {
            for seed in 0..16 {
                // The steps of the whole cut, counted on a disk of its own.
                let (_, mut store, mut pending) = cut(seed);
                let mut steps = 0;
                while store.step(&mut pending).is_none() {
                    steps += 1;
                }
                for stop in 0..=steps {
                    let told = format!("machine {machine}, seed {seed}, step {stop}");
                    let (disk, mut store, mut pending) = cut(seed);
                    for _ in 0..stop {
                        assert_eq!(store.step(&mut pending), None, "{told}");
                    }
                    drop(pending);
                    drop(store);
                    if machine {
                        disk.crash();
                    } else {
                        disk.crash_process();
                    }
                    let (_, found, _) = boot(&disk);
                    let got = firsts(&found);
                    assert!(got.len() >= 2, "{told}: {got:?}");
                    assert!(
                        got.iter().copied().eq(1..=got.len() as u64),
                        "{told}: {got:?}"
                    );
                    assert!(found.batches.iter().all(|b| b.intact), "{told}");
                    let log = disk.dir(LOG);
                    for name in log.list().unwrap() {
                        if batch_of(&name).is_some() {
                            let len = log.open(&name).unwrap().len().unwrap();
                            assert!(len > 0, "{told}: {name} is empty");
                        }
                    }
                }
            }
        }
    }

    /// A start takes out the file of every batch it finds empty, wherever
    /// it lies in the log, and counts it: at the front, as a run left one
    /// where an append's sync failed, the machine kept its cache, and a
    /// crash of the machine later showed the batch lost and its name
    /// durable, with a batch appended after it; in the middle; at the end;
    /// and every file of the log. Such a file holds no batch: the start
    /// reports the batches around it as they are, and the next start, after
    /// a crash of the machine, finds it gone.
    #[test]
    fn a_start_takes_out_every_empty_file_of_a_batch_wherever_it_lies() {
        // The batches written, those whose files are then found empty, and
        // those a start reports.
        let shapes: [(u64, &[u64], &[u64]); 5] = [
            (2, &[1], &[2]),
            (4, &[2, 3], &[1, 4]),
            (3, &[3], &[1, 2]),
            (5, &[1, 3, 5], &[2, 4]),
            (2, &[1, 2], &[]),
        ];
        for (seed, (count, emptied, left)) in (1400..).zip(shapes) {
            let told = format!("{count} batches, {emptied:?} empty");
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, count, b"empty");
            drop(store);
            let log = disk.dir(LOG);
            for first in emptied {
                let mut file = log.open(&batch_file(*first)).unwrap();
                file.set_len(0).unwrap();
                file.sync().unwrap();
            }
            disk.crash();
            let (_, found, stats) = boot(&disk);
            assert_eq!(stats.empty, emptied.len() as u64, "{told}");
            assert_eq!(firsts(&found), left, "{told}");
            assert!(found.batches.iter().all(|b| b.intact), "{told}");
            disk.crash();
            let log = disk.dir(LOG);
            for first in emptied {
                assert!(!log.exists(&batch_file(*first)).unwrap(), "{told}: {first}");
            }
            let (_, found, stats) = boot(&disk);
            assert_eq!(stats.empty, 0, "{told}");
            assert_eq!(firsts(&found), left, "{told}");
        }
    }

    #[test]
    fn a_start_on_a_disk_with_no_room_left_reports_every_batch() {
        let disk = formatted(1300);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 3, &[3u8; 2000]);
        drop(store);
        disk.set_room(Some(0));
        let (_, found, stats) = BatchStore::boot(disk.dir(LOG), disk.dir(META))
            .unwrap_or_else(|e| panic!("a start on a full disk failed: {e}"));
        assert_eq!(firsts(&found), [1, 2, 3]);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats.dropped, 0);
    }

    /// Every write of the superblock makes an empty file, its mark (D516).
    /// A start whose superblock directory refuses one is refused, naming
    /// the superblock, rather than go on and stop at the first write of it;
    /// once the directory takes files again, the next start goes on.
    #[test]
    fn a_start_whose_superblock_directory_refuses_an_empty_file_is_refused_naming_the_superblock() {
        let disk = formatted(1321);
        let (mut store, _, _) = boot(&disk);
        let state = SuperblockState {
            cluster_id: 9,
            view: 2,
            voted_view: 2,
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        drop(store);
        disk.fail_next_creates_in(META, 1_000);
        match BatchStore::boot(disk.dir(LOG), disk.dir(META)) {
            Err(e) => assert!(e.to_string().contains("superblock"), "{e}"),
            Ok(_) => panic!("a start went on in a directory that refuses an empty file"),
        }
        disk.fail_next_creates_in(META, 0);
        let (mut store, found, _) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
        let next = SuperblockState {
            view: 3,
            voted_view: 3,
            ..state
        };
        assert_eq!(store.run(DiskOp::Superblock(next)), DiskDone::Done);
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(found.superblock, Some(next));
    }

    /// A store that stops says why: the operation that failed and the error
    /// it met, the first one, which a failure after it does not replace.
    #[test]
    fn a_store_that_stops_says_which_operation_failed_and_how() {
        let disk = formatted(1322);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 2, b"kept");
        assert_eq!(store.failure(), None);
        let parent = check_batch(&frames[1]).unwrap().hash();
        let (three, _) = frame(3, parent, b"refused");
        disk.fail_next_creates_in(LOG, 1);
        let op = DiskOp::Append {
            first: 3,
            frame: three,
        };
        assert_eq!(store.run(op), DiskDone::Failed);
        let why = store.failure().expect("why the store stopped").to_string();
        assert!(why.contains("the append of a batch"), "{why}");
        assert!(why.contains("simulated create failure"), "{why}");
        let state = SuperblockState {
            cluster_id: 9,
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Failed);
        assert_eq!(store.failure(), Some(why.as_str()));
        drop(store);

        let (mut store, _, _) = boot(&disk);
        disk.fail_next_creates_in(META, 1);
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Failed);
        let why = store.failure().expect("why the store stopped");
        assert!(why.contains("a write of the superblock"), "{why}");
        assert!(why.contains("simulated create failure"), "{why}");
    }

    /// A superblock write whose sync failed leaves a copy the disk may not
    /// hold. A start on a full disk cannot make the superblock anew, and is
    /// refused, naming it, rather than give out that copy (D516); once
    /// there is room, the next start makes it anew and goes on from it.
    #[test]
    fn a_start_on_a_full_disk_after_a_superblock_sync_failed_is_refused_until_there_is_room() {
        let disk = formatted(1320);
        let (mut store, _, _) = boot(&disk);
        let state = SuperblockState {
            cluster_id: 9,
            view: 2,
            voted_view: 2,
            ..SuperblockState::default()
        };
        disk.fail_next_syncs_in(META, 1);
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Failed);
        drop(store);
        disk.set_room(Some(0));
        match BatchStore::boot(disk.dir(LOG), disk.dir(META)) {
            Err(e) => {
                assert_eq!(e.kind(), io::ErrorKind::StorageFull, "{e}");
                assert!(e.to_string().contains("superblock"), "{e}");
            }
            Ok(_) => panic!("a start on a full disk gave out a superblock it may not hold"),
        }
        disk.set_room(None);
        let (_, found, _) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
    }

    #[test]
    fn a_start_after_a_start_copies_the_last_batch_on_a_full_disk_and_a_first_start_skips_it() {
        let disk = formatted(1310);
        drop(boot(&disk));
        // A start of a log that holds no batch leaves its directory empty.
        assert_eq!(disk.dir(LOG).list().unwrap(), Vec::<String>::new());
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 3, &[3u8; 2000]);
        drop(store);
        // The first start of the log with batches in it makes the spare.
        let (_, _, stats) = boot(&disk);
        assert_eq!(stats.uncopied, 0);
        let longest = disk.read_file(LOG, &batch_file(3)).unwrap().len();
        assert_eq!(disk.read_file(LOG, SPARE).unwrap().len(), longest);
        disk.set_room(Some(0));
        for _ in 0..2 {
            let (_, found, stats) = boot(&disk);
            assert_eq!(firsts(&found), [1, 2, 3]);
            assert!(found.batches.iter().all(|b| b.intact));
            assert_eq!(stats.uncopied, 0);
            assert_eq!(disk.read_file(LOG, SPARE).unwrap().len(), longest);
        }

        // A first start on a full disk has no spare to copy into.
        let disk = formatted(1311);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 3, &[3u8; 2000]);
        drop(store);
        disk.set_room(Some(0));
        let (_, found, stats) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3]);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats.uncopied, 1);
        // Nor once room is made again does any batch go.
        disk.set_room(None);
        drop(boot(&disk));
        disk.crash();
        let (_, found, stats) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3]);
        assert_eq!(stats.uncopied, 0);
    }

    #[test]
    fn a_start_on_a_full_disk_skips_the_copy_of_a_last_batch_longer_than_its_spare() {
        let disk = formatted(1320);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 3, &[3u8; 500]);
        drop(store);
        // The spare is made as long as the files of these batches.
        drop(boot(&disk));
        let (mut store, _, _) = boot(&disk);
        let parent = check_batch(&frames[2]).unwrap().hash();
        let (four, _) = frame(4, parent, &[4u8; 5000]);
        let op = DiskOp::Append {
            first: 4,
            frame: four,
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        disk.set_room(Some(0));
        let (_, found, stats) = boot(&disk);
        assert_eq!(firsts(&found), [1, 2, 3, 4]);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats.uncopied, 1);
    }

    /// A directory of the simulated disk on a volume whose quota is used
    /// up where the disk is full: its calls fail as a full quota fails
    /// them, not as a full disk does.
    struct Quota(Arc<dyn Dir>);

    /// A file of a [`Quota`].
    struct QuotaFile(Box<dyn File>);

    fn over_quota(e: io::Error) -> io::Error {
        if e.kind() == io::ErrorKind::StorageFull {
            io::Error::new(io::ErrorKind::QuotaExceeded, "simulated full quota")
        } else {
            e
        }
    }

    impl Dir for Quota {
        fn list(&self) -> io::Result<Vec<String>> {
            self.0.list()
        }

        fn write_unit(&self) -> usize {
            self.0.write_unit()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.0.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            let file = self.0.open(name).map_err(over_quota)?;
            Ok(Box::new(QuotaFile(file)))
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            let file = self.0.create(name).map_err(over_quota)?;
            Ok(Box::new(QuotaFile(file)))
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.0.remove(name).map_err(over_quota)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.0.rename(from, to).map_err(over_quota)
        }

        fn sync(&self) -> io::Result<()> {
            self.0.sync().map_err(over_quota)
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            self.0.subdir(name)
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.0.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.0.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.0.lock_anywhere(name)
        }
    }

    impl File for QuotaFile {
        fn len(&self) -> io::Result<u64> {
            self.0.len()
        }

        fn write_unit(&self) -> usize {
            self.0.write_unit()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.0.write_at(offset, data).map_err(over_quota)
        }

        fn sync(&mut self) -> io::Result<()> {
            self.0.sync().map_err(over_quota)
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.0.set_len(len).map_err(over_quota)
        }

        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
            self.0.begin_write_sync(offset, buf).map_err(over_quota)
        }

        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            self.0.poll_write_sync()
        }
    }

    #[test]
    fn a_start_on_a_volume_whose_quota_is_used_up_reports_every_batch() {
        let disk = formatted(1340);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 3, &[3u8; 2000]);
        drop(store);
        // A first start has no spare: the copy needs room the quota does
        // not give.
        disk.set_room(Some(0));
        let log = Arc::new(Quota(disk.dir(LOG)));
        let (_, found, stats) = BatchStore::boot(log, disk.dir(META))
            .unwrap_or_else(|e| panic!("a start on a full quota failed: {e}"));
        assert_eq!(firsts(&found), [1, 2, 3]);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats.dropped, 0);
        assert_eq!(stats.uncopied, 1);
    }

    #[test]
    fn a_start_on_a_volume_whose_quota_is_used_up_makes_the_spare_as_long_as_the_quota_lets_it() {
        let disk = formatted(1341);
        let (mut store, _, _) = boot(&disk);
        let frames = append(&mut store, 3, &[3u8; 500]);
        drop(store);
        // The spare is made as long as the files of these batches.
        drop(boot(&disk));
        // A longer batch, and after it one as long as the first three.
        let (mut store, _, _) = boot(&disk);
        let parent = check_batch(&frames[2]).unwrap().hash();
        let (four, hash) = frame(4, parent, &[4u8; 5000]);
        let op = DiskOp::Append {
            first: 4,
            frame: four,
        };
        assert_eq!(store.run(op), DiskDone::Done);
        let (five, _) = frame(5, hash, &[5u8; 500]);
        let op = DiskOp::Append {
            first: 5,
            frame: five,
        };
        assert_eq!(store.run(op), DiskDone::Done);
        drop(store);
        let longest = disk.read_file(LOG, &batch_file(4)).unwrap().len();
        // The last batch's copy fits in the spare; the spare made again
        // after it, as long as the longest batch, does not fit.
        disk.set_room(Some(0));
        let log = Arc::new(Quota(disk.dir(LOG)));
        let (_, found, stats) = BatchStore::boot(log, disk.dir(META))
            .unwrap_or_else(|e| panic!("a start on a full quota failed: {e}"));
        assert_eq!(firsts(&found), [1, 2, 3, 4, 5]);
        assert!(found.batches.iter().all(|b| b.intact));
        assert_eq!(stats.uncopied, 0);
        let spare = disk.read_file(LOG, SPARE).map_or(0, |bytes| bytes.len());
        assert!(
            spare < longest,
            "the spare is {spare} bytes, as long as the longest batch's file"
        );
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
            let (mut store, _, _) = boot(&disk);
            let before = files();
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
            // The unsynced doubt mark created for the overwrite may lose its
            // bytes or keep the pre-clear entry across a machine crash; every
            // other boot counter is zero.
            assert!(stats.in_doubt <= 1 && stats.marks_unread <= 1);
            assert_eq!(
                BootStats {
                    in_doubt: 0,
                    marks_unread: 0,
                    ..stats
                },
                BootStats::default()
            );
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
            if steps == 2 {
                assert!(there.intact, "seed {seed}");
                assert_eq!(there.header.map(|h| h.hash()), Some(new_hash));
            } else if there.intact {
                // Step 1's rename over the old file survived the crash: it
                // holds the new batch whole, even under block tears.
                assert_eq!(there.header.map(|h| h.hash()), Some(new_hash));
            } else {
                // The rename did not survive: the old unreadable batch stands.
                assert_eq!(there.header, None, "seed {seed}");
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

    /// Appends batches of `sizes` records each, the first at 1, and returns
    /// where each starts.
    fn append_sized(store: &mut BatchStore, sizes: &[u64]) -> Vec<u64> {
        let mut parent = 0;
        let mut first = 1;
        let mut firsts = Vec::new();
        for size in sizes {
            let payloads: Vec<&[u8]> = (0..*size).map(|_| &b"removed"[..]).collect();
            let (frame, hash) = batch(first, parent, &payloads);
            assert_eq!(store.run(DiskOp::Append { first, frame }), DiskDone::Done);
            firsts.push(first);
            parent = hash;
            first += size;
        }
        firsts
    }

    /// A removal and what it leaves: the records of each batch, the
    /// batches whose headers are lost, the range, and the batches left.
    type Removal = (&'static [u64], &'static [u64], (u64, u64), &'static [u64]);

    /// A removal takes every batch that starts in its range, each whole:
    /// one that holds positions after the range's last, and one without a
    /// header, whose end the store cannot see. A batch that starts before
    /// the range and reaches into it stays, as does every other. Once it is
    /// answered it is durable: a start after a crash of the machine finds
    /// the batches left as they were, and no file to take out.
    #[test]
    fn a_removal_takes_every_batch_that_starts_in_its_range_whole_and_no_other() {
        let shapes: [Removal; 6] = [
            (&[1, 3, 3, 1, 1], &[], (3, 6), &[1, 2, 8, 9]),
            (&[1, 1, 1, 1, 1, 1], &[4], (4, 5), &[1, 2, 3, 6]),
            (&[1, 1, 1, 1, 1], &[], (4, 9), &[1, 2, 3]),
            (&[2, 2, 2], &[], (1, 4), &[5]),
            (&[1, 1, 1], &[], (1, 3), &[]),
            (&[1, 1, 1], &[], (2, 2), &[1, 3]),
        ];
        for (seed, (sizes, lost, (first, last), left)) in (1500..).zip(shapes) {
            let told = format!("{sizes:?}, {lost:?} lost, {first}..={last}");
            let disk = formatted(seed);
            let (mut store, _, _) = boot(&disk);
            let all = append_sized(&mut store, sizes);
            drop(store);
            for at in lost {
                lose_header(&disk, *at);
            }
            disk.crash_process();
            let (mut store, found, _) = boot(&disk);
            assert_eq!(firsts(&found), all, "{told}");
            let before = disk.stats_in(LOG);
            let op = DiskOp::Remove { first, last };
            assert_eq!(store.run(op), DiskDone::Done, "{told}");
            // A sync of each file, and one of the directory.
            let after = disk.stats_in(LOG);
            assert_eq!(
                (
                    after.syncs - before.syncs,
                    after.dir_syncs - before.dir_syncs
                ),
                ((all.len() - left.len()) as u64, 1),
                "{told}"
            );
            drop(store);
            disk.crash();
            let (_, found, stats) = boot(&disk);
            assert_eq!(firsts(&found), left, "{told}");
            assert!(found.batches.iter().all(|b| b.intact), "{told}");
            let taken = (stats.empty, stats.leftovers, stats.dropped);
            assert_eq!(taken, (0, 0, 0), "{told}");
        }
    }

    /// A removal of a range where no batch starts, inside a batch or after
    /// the last, is answered at once: nothing is written or synced, and
    /// every batch stays.
    #[test]
    fn a_removal_where_no_batch_starts_writes_and_syncs_nothing() {
        let disk = formatted(1510);
        let (mut store, _, _) = boot(&disk);
        let all = append_sized(&mut store, &[1, 3, 3]);
        let names = || {
            let mut names = disk.dir(LOG).list().unwrap();
            names.sort_unstable();
            names
        };
        for (first, last) in [(3, 4), (6, 7), (8, 20)] {
            let told = format!("{first}..={last}");
            let before = disk.stats_in(LOG);
            let kept = names();
            let op = DiskOp::Remove { first, last };
            assert_eq!(store.run(op), DiskDone::Done, "{told}");
            let after = disk.stats_in(LOG);
            assert_eq!(
                (after.writes, after.syncs, after.dir_syncs),
                (before.writes, before.syncs, before.dir_syncs),
                "{told}"
            );
            assert_eq!(names(), kept, "{told}");
        }
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert_eq!(firsts(&found), all);
    }

    /// A store that keeps what it holds tells a removal's range as soon as
    /// the removal begins, before any file changes, and nothing more.
    #[test]
    fn a_removal_tells_its_range_among_what_the_store_holds_before_any_file_changes() {
        let disk = formatted(1511);
        let (mut store, _, _) = boot(&disk);
        append(&mut store, 5, b"held");
        store.track_held();
        let _ = store.take_held();
        let mut pending = store.begin(DiskOp::Remove { first: 2, last: 3 });
        assert_eq!(store.take_held(), [Held::Between { first: 2, last: 3 }]);
        while store.step(&mut pending).is_none() {}
        assert!(store.take_held().is_empty());
    }

    /// A removal cut short by a crash at any step, of the process or of
    /// the machine, leaves the batches of its range from the highest down,
    /// each whole: it empties their files from the lowest up, each synced
    /// before the next, and a start takes out each file it emptied. The
    /// batches outside the range are untouched, and the next start, after a
    /// crash of the machine, finds the same.
    #[test]
    fn a_removal_cut_short_by_a_crash_at_any_step_leaves_the_batches_of_its_range_from_the_highest_down()
     {
        let removal = |seed: u64| {
            let disk = formatted(1520 + seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 8, b"removed");
            let pending = store.begin(DiskOp::Remove { first: 3, last: 6 });
            (disk, store, pending)
        };
        for machine in [false, true] {
            for seed in 0..16 {
                // The steps of the whole removal, counted on a disk of its
                // own: one for each file emptied, before the last.
                let (_, mut store, mut pending) = removal(seed);
                let mut steps = 0;
                while store.step(&mut pending).is_none() {
                    steps += 1;
                }
                assert_eq!(steps, 4, "seed {seed}");
                for stop in 0..=steps {
                    let told = format!("machine {machine}, seed {seed}, step {stop}");
                    let (disk, mut store, mut pending) = removal(seed);
                    for _ in 0..stop {
                        assert_eq!(store.step(&mut pending), None, "{told}");
                    }
                    drop(pending);
                    drop(store);
                    if machine {
                        disk.crash();
                    } else {
                        disk.crash_process();
                    }
                    let left: Vec<u64> = [1, 2]
                        .into_iter()
                        .chain(3 + stop..=6)
                        .chain([7, 8])
                        .collect();
                    let (_, found, stats) = boot(&disk);
                    assert_eq!(firsts(&found), left, "{told}");
                    assert!(found.batches.iter().all(|b| b.intact), "{told}");
                    assert_eq!(stats.empty, stop, "{told}");
                    disk.crash();
                    let (_, found, stats) = boot(&disk);
                    assert_eq!(firsts(&found), left, "{told}");
                    assert_eq!(stats.empty, 0, "{told}");
                }
            }
        }
    }

    /// A removal whose one sync of the directory fails leaves the names of
    /// its files in doubt, but none of its batches comes back: a crash that
    /// undoes the removal of a name brings back an empty file, which a
    /// start takes out.
    #[test]
    fn a_removal_whose_directory_sync_fails_never_brings_a_batch_back_once_a_start_passed() {
        let mut doubted = 0;
        // The seeds in which a start found a file the removal emptied.
        let mut emptied = 0;
        for seed in 0..32 {
            let disk = formatted(1540 + seed);
            let (mut store, _, _) = boot(&disk);
            append(&mut store, 6, b"removed");
            disk.fail_next_dir_syncs_in(LOG, 1);
            let syncs = disk.stats_in(LOG).dir_syncs;
            let op = DiskOp::Remove { first: 2, last: 4 };
            assert_eq!(store.run(op), DiskDone::Failed, "seed {seed}");
            assert_eq!(disk.stats_in(LOG).dir_syncs, syncs + 1, "seed {seed}");
            drop(store);
            doubted += u32::from(in_doubt(&disk));
            disk.crash_process();
            let (_, found, after_removal) = boot(&disk);
            assert_eq!(firsts(&found), [1, 5, 6], "seed {seed}");
            assert!(found.batches.iter().all(|b| b.intact), "seed {seed}");
            disk.crash();
            let (_, found, after_crash) = boot(&disk);
            assert_eq!(firsts(&found), [1, 5, 6], "seed {seed}");
            emptied += u32::from(after_removal.empty + after_crash.empty > 0);
        }
        assert!(doubted > 0, "no failed sync left a removal in doubt");
        assert!(
            emptied > 0,
            "no start found a file the removal emptied, in {doubted} seeds in doubt"
        );
    }

    /// A start tells the replica that the store can remove a range of
    /// batches, append before later ones, and tell where no batch starts
    /// from where it cannot tell: on a log that holds no batch, and on one
    /// that holds some.
    #[test]
    fn a_start_tells_the_replica_that_the_store_repairs_a_log_in_the_middle() {
        let disk = formatted(1580);
        let (mut store, found, _) = boot(&disk);
        assert!(found.repairs);
        append(&mut store, 2, b"repairs");
        drop(store);
        disk.crash();
        let (_, found, _) = boot(&disk);
        assert!(found.repairs);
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

    /// Appends `count` batches of two records each, at 1, 3, 5, ..., with
    /// records of `size` bytes, and returns their frames.
    fn pairs(store: &mut BatchStore, count: u64, size: usize) -> Vec<Bytes> {
        let mut parent = 0;
        let mut frames = Vec::new();
        for k in 0..count {
            let (a, b) = (vec![k as u8 + 1; size], vec![k as u8 + 101; size]);
            let (f, h) = batch(2 * k + 1, parent, &[&a, &b]);
            parent = h;
            let op = DiskOp::Append {
                first: 2 * k + 1,
                frame: f.clone(),
            };
            assert_eq!(store.run(op), DiskDone::Done);
            frames.push(f);
        }
        frames
    }

    #[test]
    fn a_crash_in_a_write_to_the_last_file_loses_no_batch_reported_done_and_leaves_the_last_at_its_own_first_position()
     {
        // Batches of two records at 1, 3 and 5. The write is an append of a
        // new last batch at 7, a batch written over the last one after its
        // header was lost, or the last batch written again after its body
        // was damaged. A crash comes while the batch is written, once it is
        // synced and its record is being written, or after the end, and
        // tears every write that was not synced, scrambling what it can or
        // leaving whole blocks as noise.
        for seed in 0..180 {
            let disk = formatted(300 + seed);
            let (mut store, _, _) = boot(&disk);
            let frames = pairs(&mut store, 3, 700);
            drop(store);
            let (kind, steps, blocks) = (seed % 3, seed / 3 % 3, seed / 9 % 2 == 1);
            let parent = check_batch(&frames[1]).unwrap().hash();
            let (op, new) = match kind {
                0 => {
                    let after = check_batch(&frames[2]).unwrap().hash();
                    let (new, _) = batch(7, after, &[&[4u8; 900], &[5u8; 900]]);
                    let op = DiskOp::Append {
                        first: 7,
                        frame: new.clone(),
                    };
                    (op, new)
                }
                1 => {
                    lose_header(&disk, 5);
                    // Longer than the batch it takes the place of: nothing
                    // follows it.
                    let (new, _) = batch(5, parent, &[&[6u8; 1200], &[7u8; 1200], &[8u8; 1200]]);
                    let op = DiskOp::Overwrite {
                        first: 5,
                        frame: new.clone(),
                    };
                    (op, new)
                }
                _ => {
                    assert!(disk.corrupt(LOG, &batch_file(5), BATCH_AT + 900, 0x01));
                    let op = DiskOp::Replace {
                        first: 5,
                        frame: frames[2].clone(),
                    };
                    (op, frames[2].clone())
                }
            };
            let before = [1, 3].map(|first| disk.read_file(LOG, &batch_file(first)));
            let (mut store, found, _) = boot(&disk);
            assert_eq!(firsts(&found), [1, 3, 5], "seed {seed}");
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
            let mut pending = store.begin(op);
            let mut done = None;
            for _ in 0..steps {
                done = store.step(&mut pending);
            }
            assert_eq!(done, (steps == 2).then_some(DiskDone::Done), "seed {seed}");
            drop(pending);
            drop(store);
            disk.crash();
            let (_, found, stats) = boot(&disk);
            // Every batch reported done is there, each at its own first
            // position, and the last of them is the last batch reported. An
            // append cut short after its batch reached the disk may be found
            // too, never reported done and never acknowledged: it is then
            // the last, at its own first position.
            let got = firsts(&found);
            let done_firsts: &[u64] = if kind == 0 && steps == 2 {
                &[1, 3, 5, 7]
            } else {
                &[1, 3, 5]
            };
            let cut_short = kind == 0 && got == [1, 3, 5, 7];
            assert!(
                got == done_firsts || cut_short,
                "seed {seed}: a batch reported done is missing, or one is not at its own first position: {got:?}"
            );
            if kind != 0 {
                assert_eq!(stats.dropped, 0, "seed {seed}");
            }
            let last = found.batches.last().unwrap();
            let written = kind != 0 || last.first == 7;
            if steps == 2 || (kind == 0 && last.first == 7) {
                assert!(last.intact, "seed {seed}");
                assert_eq!(last.header, check_batch(&new).ok(), "seed {seed}");
            } else if written && last.intact {
                // Step 1's atomic rename survived: the new batch is whole,
                // even under block tears.
                assert_eq!(last.header, check_batch(&new).ok(), "seed {seed}");
            }
            let others = found.batches.iter().filter(|b| b.first < 5);
            assert!(others.clone().all(|b| b.intact), "seed {seed}");
            if kind == 0 {
                assert!(found.batches[2].intact, "seed {seed}");
            }
            let after = [1, 3].map(|first| disk.read_file(LOG, &batch_file(first)));
            assert_eq!(before, after, "seed {seed}: a neighbour changed");
        }
    }

    #[test]
    fn a_start_reports_each_of_the_last_batches_that_lost_their_headers_by_itself_at_its_own_first_position()
     {
        // Batches of two records at 1, 3, 5, 7 and 9; nothing on the disk
        // says what the last one, two or three of them are. None is
        // dropped, and none is taken into the batch before it.
        let all = [1u64, 3, 5, 7, 9];
        for lost in 1..=3 {
            let disk = formatted(400 + lost as u64);
            let (mut store, _, _) = boot(&disk);
            let frames = pairs(&mut store, 5, 300);
            drop(store);
            for &first in &all[5 - lost..] {
                lose_header(&disk, first);
            }
            for start in 0..2 {
                // And again: a start changes nothing that the next one
                // reports otherwise.
                let (_, found, stats) = boot(&disk);
                assert_eq!(
                    firsts(&found),
                    all,
                    "{lost} lost, start {start}: a batch is missing or merged into another"
                );
                for (k, b) in found.batches.iter().enumerate() {
                    if k < 5 - lost {
                        assert!(b.intact, "{lost} lost: the batch at {}", b.first);
                        assert_eq!(b.header, check_batch(&frames[k]).ok());
                    } else {
                        let what = (b.header, b.intact);
                        assert_eq!(what, (None, false), "{lost} lost: the batch at {}", b.first);
                    }
                }
                assert_eq!(stats.faulty, lost as u64, "{lost} lost, start {start}");
                assert_eq!(stats.dropped, 0, "{lost} lost, start {start}");
            }
        }
    }

    #[test]
    fn a_store_that_lost_the_first_name_but_holds_a_whole_twin_stays_formatted_and_trusted() {
        let disk = formatted(1325);
        let (mut store, _, _) = boot(&disk);
        let state = SuperblockState {
            cluster_id: 9,
            view: 4,
            voted_view: 5,
            ..SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(state)), DiskDone::Done);
        drop(store);

        // Single-copy corruption stays trusted and repairs the damaged copy.
        assert!(disk.corrupt(META, SUPERBLOCK_NAME, 100, 0x01));
        assert!(BatchStore::formatted(&*disk.dir(META)).unwrap());
        let (store, found, stats) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
        assert_eq!(stats.untrusted, 0);
        drop(store);

        // Removing the first name alone keeps the store formatted and trusted.
        let meta = disk.dir(META);
        meta.remove(SUPERBLOCK_NAME).unwrap();
        meta.sync().unwrap();
        assert!(BatchStore::formatted(&*meta).unwrap());
        let (store, found, stats) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
        assert_eq!(stats.untrusted, 0);
        drop(store);
        assert!(meta.exists(SUPERBLOCK_NAME).unwrap());

        // Losing the twin next still trusts the recreated first file.
        meta.remove(SUPERBLOCK_TWIN_NAME).unwrap();
        meta.sync().unwrap();
        let (_, found, stats) = boot(&disk);
        assert_eq!(found.superblock, Some(state));
        assert_eq!(stats.untrusted, 0);
    }

    #[test]
    fn a_superblock_write_runs_one_call_per_phase() {
        let disk = formatted(1326);
        let (mut store, _, _) = boot(&disk);
        let vote = SuperblockState {
            cluster_id: 9,
            view: 2,
            voted_view: 2,
            ..SuperblockState::default()
        };
        let before = disk.stats_in(META);
        let mut pending = store.begin(DiskOp::Superblock(vote));
        let mut phases = 0;
        let mut saw_unsynced = false;
        loop {
            phases += 1;
            let done = store.step(&mut pending);
            let s = disk.stats_in(META);
            if s.writes - before.writes > s.syncs - before.syncs {
                saw_unsynced = true;
            }
            if let Some(done) = done {
                assert_eq!(done, DiskDone::Done);
                break;
            }
        }
        assert_eq!(phases, 6);
        assert!(saw_unsynced);

        let commit = SuperblockState {
            commit_lsn: Lsn(7),
            commit_chain_hash: 0x77,
            ..vote
        };
        let mut pending = store.begin(DiskOp::Superblock(commit));
        let mut phases = 0;
        loop {
            phases += 1;
            if let Some(done) = store.step(&mut pending) {
                assert_eq!(done, DiskDone::Done);
                break;
            }
        }
        assert_eq!(phases, 7);
    }

    #[test]
    fn batch_reader_held_bytes_matches_batch_file_lengths() {
        let disk = formatted(912);
        let (mut store, _, _) = boot(&disk);
        let reader = BatchReader::new(disk.dir(LOG));
        assert_eq!(reader.held_bytes(Lsn(1)), Some(0));
        assert_eq!(reader.held_bytes(Lsn(u64::MAX)), Some(0));

        // Append three batches of two records each: [1..=2], [3..=4], [5..=6].
        let _ = pairs(&mut store, 3, 256);
        let l1 = disk.read_file(LOG, &batch_file(1)).unwrap().len() as u64;
        let l3 = disk.read_file(LOG, &batch_file(3)).unwrap().len() as u64;
        let l5 = disk.read_file(LOG, &batch_file(5)).unwrap().len() as u64;

        assert_eq!(reader.held_bytes(Lsn(1)), Some(l1 + l3 + l5));
        assert_eq!(reader.held_bytes(Lsn(2)), Some(l1 + l3 + l5));
        assert_eq!(reader.held_bytes(Lsn(3)), Some(l3 + l5));
        assert_eq!(reader.held_bytes(Lsn(4)), Some(l3 + l5));
        assert_eq!(reader.held_bytes(Lsn(5)), Some(l5));
        assert_eq!(reader.held_bytes(Lsn(6)), Some(l5));
        assert_eq!(reader.held_bytes(Lsn(7)), Some(0));
        assert_eq!(reader.held_bytes(Lsn(u64::MAX)), Some(0));

        // Releasing through 2 removes batch 1.
        assert_eq!(store.run(DiskOp::Release { upto: 2 }), DiskDone::Done);
        assert_eq!(reader.held_bytes(Lsn(1)), Some(l3 + l5));
        assert_eq!(reader.held_bytes(Lsn(3)), Some(l3 + l5));
        assert_eq!(reader.held_bytes(Lsn(5)), Some(l5));
        assert_eq!(reader.held_bytes(Lsn(7)), Some(0));
    }
}
