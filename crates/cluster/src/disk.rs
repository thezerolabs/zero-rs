//! What a replica asks of the store that keeps its log and superblock, and
//! what the store tells it.
//!
//! The store carries out operations one after another, in the order they
//! were given, and reports each in that order (D308). An operation that
//! completes is durable: a write is synced before it is reported. A write or
//! sync that fails is never retried; the store reports the failure and the
//! replica stops.
//!
//! The store also keeps the replica's snapshots, which its standby saves:
//! it reads them in chunks for a peer that needs one, and writes one that
//! arrives from a peer in chunks, then checks it and installs it as the
//! newest.

use std::fmt;

use bytes::Bytes;
use zr_wal::SuperblockState;
use zr_wal::batch::BatchHeader;

/// One operation for the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskOp {
    /// Append the batch, which starts at `first`, after the last batch of
    /// the log.
    Append {
        /// The batch's first position.
        first: u64,
        /// The batch, as the log stores it.
        frame: Bytes,
    },
    /// Write the batch over the damaged batch that starts at the same
    /// position. The batch is the one that was there: same positions, same
    /// chain hash.
    Replace {
        /// The batch's first position.
        first: u64,
        /// The batch, as the log stores it.
        frame: Bytes,
    },
    /// Write the batch over the batch that starts at the same position,
    /// which cannot be read, if it may be that batch: it takes its place
    /// and no more. No other batch starts inside its positions, and the
    /// batch that follows, if one does, starts right after its last
    /// position, or after a batch without a header that is left of the
    /// place where the store can tell one.
    ///
    /// The store answers [`DiskDone::Refused`], and writes nothing, only
    /// where what it holds shows that the batch there is another one: it
    /// held other positions, or lies where this batch could not have been
    /// written. Where it cannot tell, because no batch starts there or it
    /// does not know where the batch lies, it fails as for any operation
    /// it cannot carry out. What could not be read is never removed to
    /// make room: until the batch is durable a start finds a batch at that
    /// position, the old one or the new one, whole or not (D316).
    Overwrite {
        /// The batch's first position.
        first: u64,
        /// The batch, as the log stores it.
        frame: Bytes,
    },
    /// Remove every batch after position `after`, which ends a batch or
    /// is 0.
    Truncate {
        /// The last position kept.
        after: u64,
    },
    /// Remove every batch that starts at a position from `first` to
    /// `last`, each one the store holds there, whether it reported it as a
    /// batch of its own or not, and nothing else: a batch that starts
    /// before `first` stays, even where it holds positions of the range.
    /// Nothing there, it completes.
    ///
    /// Until it completes, a start finds each of those batches whole or
    /// not at all, never another batch at its position. Once a start has
    /// not found one, no later start does.
    Remove {
        /// The first position of the range.
        first: u64,
        /// The last position of the range.
        last: u64,
    },
    /// Read the batch that starts at `first`, as it is on disk.
    Read {
        /// The batch's first position.
        first: u64,
    },
    /// Write the superblock.
    Superblock(SuperblockState),
    /// Remove every batch that ends at or before `upto`, which ends a
    /// batch: the log was released there, and the superblock that says so
    /// is durable.
    Release {
        /// The last position released.
        upto: u64,
    },
    /// Read `len` bytes at `offset` of the file of the snapshot taken at
    /// `lsn`, as it is on disk.
    SnapRead {
        /// The snapshot's position.
        lsn: u64,
        /// Where the bytes start in the file.
        offset: u64,
        /// How many bytes, at most.
        len: usize,
    },
    /// Write a chunk of a snapshot that a peer sends into the file it is
    /// received in. A chunk at offset 0 starts the file again.
    SnapWrite {
        /// Where the chunk starts in the file.
        offset: u64,
        /// The chunk.
        bytes: Bytes,
    },
    /// Make the snapshot received durable, check it, and keep it as the
    /// snapshot taken at `lsn`.
    SnapInstall {
        /// The position the snapshot was taken at.
        lsn: u64,
        /// The length of its file.
        len: u64,
    },
}

/// How an operation ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskDone {
    /// It completed. For a write, the data is durable.
    Done,
    /// A read completed: the bytes found, damaged or not, or `None` if
    /// there was nothing to read.
    Read(Option<Bytes>),
    /// A read of a snapshot completed: the bytes found, and the length of
    /// the snapshot's file, 0 if there is no such snapshot.
    Chunk {
        /// The length of the file.
        total: u64,
        /// The bytes read.
        bytes: Bytes,
    },
    /// A snapshot received failed its checks, or there is nowhere to keep
    /// it: nothing was installed. Or the batch that a batch was to be
    /// written over is shown to be another one: nothing was written. It is
    /// not a failure of the store, which goes on.
    Refused,
    /// A write or a sync failed. The store has stopped.
    Failed,
}

/// One batch the store found when it started.
///
/// What a store that can start a replica ([`Boot::repairs`]) finds keeps
/// three rules. A replica whose log is not whole offers it in a view change
/// as one that ends no earlier than the first position of the last batch it
/// acknowledged, and that holds only on these rules: a store that breaks
/// them can lose a batch that a quorum committed.
///
/// 1. Every batch whose Append, Replace or Overwrite the store reported
///    [`DiskDone::Done`], that no Truncate, Remove or Release has taken out
///    since, and that ends after the base of the superblock reported, is
///    found at every start, intact or faulty. The store drops a batch only
///    when its write was never reported done, and tells that from what it
///    wrote before it reported it, never from damage: a batch that cannot
///    be read is found faulty, not dropped.
/// 2. The last batch is found by itself, at its own first position, whether
///    or not its header can be read. It is never merged into the batch
///    before it, as it would be if a run without headers at the end of the
///    log were found as one batch: that would put the end of the log the
///    replica offers below a batch it acknowledged. Batches before the last
///    may be found as runs.
/// 3. A start that cannot keep 1 and 2 reports no superblock, or fails. A
///    replica that does not trust its start takes no part in a view change
///    until it has followed a primary.
///
/// What a store cannot see is beyond these rules: a write the disk lost or
/// put in another place, read back as zeros where the store keeps what
/// tells it that a write completed, makes a batch reported done look like an
/// append that never completed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The batch's first position.
    pub first: u64,
    /// Its header, when the store could read one: from the batch itself, or
    /// from a copy the store keeps of it.
    pub header: Option<BatchHeader>,
    /// Whether the whole batch passed its checks. A batch that did not is
    /// faulty: it was written and completed, and was damaged since. The
    /// store has already dropped an append that never completed.
    pub intact: bool,
}

/// What the store found when it started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Boot {
    /// The superblock, if it can be trusted: both copies whole, and written
    /// at least once (D310). `None` if it is missing, damaged or was never
    /// written. One marked as recovering says only where the log starts.
    pub superblock: Option<SuperblockState>,
    /// Every batch of the log, in order of position.
    pub batches: Vec<Found>,
    /// Whether the store can repair a log in the middle, as a replica must
    /// whose log shows a write lost or put in another place, and as one
    /// that lost its log does while it follows its peers again: take out
    /// the batches over a range of positions, write a batch before batches
    /// that follow it, and tell a position where no batch starts from one
    /// it cannot tell of. A replica does not start on a store that cannot.
    ///
    /// A store that can finds its batches by the rules on [`Found`]: every
    /// batch it reported written is found, faulty if it cannot be read, and
    /// the last batch is found by itself, at its own first position, never
    /// merged into a run without headers before it.
    pub repairs: bool,
}

/// Why a replica could not start from what its store found.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BootError(pub &'static str);

impl fmt::Display for BootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for BootError {}
