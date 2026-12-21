//! What a replica asks of the store that keeps its log and superblock, and
//! what the store tells it.
//!
//! The store carries out operations one after another, in the order they
//! were given, and reports each in that order (D308). An operation that
//! completes is durable: a write is synced before it is reported. A failed
//! write or sync is never re-synced in place; apart from the single-batch
//! fresh-file directory-sync rewrite recorded under `doubt.mark` (D835),
//! the store reports the failure and the replica stops.
//!
//! The store also keeps the replica's snapshots, which its standby saves:
//! it reads them in chunks for a peer that needs one, and writes one that
//! arrives from a peer in chunks, then checks it and installs it as the
//! newest.

use std::fmt;
use std::sync::Arc;

use bytes::Bytes;
use zr_core::record::IncarnationBody;
use zr_wal::SuperblockState;
use zr_wal::batch::BatchHeader;

/// One operation for the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskOp {
    /// Append the batch, which starts at `first`, at a position where no
    /// batch starts: after the last batch of the log, or, on a replica that
    /// has not anchored, before batches still on disk once whatever started
    /// inside its positions was removed.
    Append {
        /// The batch's first position.
        first: u64,
        /// The batch, as the log stores it.
        frame: Bytes,
    },
    /// Write the batch over the damaged batch that starts at the same
    /// position. The batch is the one that was there: same positions, same
    /// chain hash. Where a store reported a run of batches without headers
    /// as one batch, the replica writes the run's parts in order of
    /// position, starting at the batch the store reported, so that each
    /// write leaves what follows starting at the next position.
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
    /// `last`, each whole, even where it holds positions after `last`, and
    /// no batch that starts elsewhere. A batch without a header, whose end
    /// the store cannot see, goes too if it starts there. It is durable once
    /// answered. Where no batch starts there, the store answers
    /// [`DiskDone::Done`] with no write and no sync. Until it is answered, a
    /// start finds each of its batches as it was or not at all.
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
    /// Write the superblock, preserving any group area already stored.
    Superblock(SuperblockState),
    /// Write the superblock together with a new canonical [`crate::GroupArea`]
    /// payload as a two-copy durable pair.
    SuperblockWithArea(SuperblockState, Arc<[u8]>),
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

impl DiskOp {
    /// Returns the superblock state carried by a superblock write operation,
    /// whether or not it updates the group area.
    #[inline]
    pub fn superblock_state(&self) -> Option<&SuperblockState> {
        match self {
            DiskOp::Superblock(s) | DiskOp::SuperblockWithArea(s, _) => Some(s),
            _ => None,
        }
    }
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
/// What a store finds when it starts a replica keeps three rules. A replica
/// whose log is not whole offers it in a view change as one that ends no
/// earlier than the first position of the last batch it acknowledged, and
/// that holds only on these rules: a store that breaks them can lose a batch
/// that a quorum committed.
///
/// 1. Every batch whose Append, Replace or Overwrite the store reported
///    [`DiskDone::Done`], that ends after the base of the superblock
///    reported, and that no Truncate or Release given since covers, is
///    found at every start, intact or faulty. A Truncate or Release given
///    and not yet reported done may have taken out some of the batches it
///    covers and not others; those it took out are not found. Beyond that
///    the store drops a batch only when its write was never reported done,
///    and tells that from what it wrote before it reported it, never from
///    damage: a batch that cannot be read is found faulty, not dropped.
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
    /// Whether the batch header carries flag bit 0 (membership-change group entry).
    pub marked: bool,
}

/// Startup scan record for an on-disk batch carrying flag bit 1
/// (`BATCH_FLAG_INCARNATION`), passed alongside [`Boot`] to
/// [`crate::Replica::new_with_incarnations`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FoundIncarnation {
    /// First (and only) position of the incarnation-entry batch (`H_i + 1`).
    pub first: u64,
    /// Decoded 28-byte incarnation body when the batch on disk was intact and
    /// passed record validation; `None` when faulty or unreadable.
    pub body: Option<IncarnationBody>,
}

/// What the store found when it started.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Boot {
    /// The superblock, if it can be trusted: a whole copy above generation 0.
    /// `None` if it is missing, damaged or was never written. One marked as
    /// recovering says only where the log starts.
    pub superblock: Option<SuperblockState>,
    /// The opaque group area carried by the trusted superblock copy, or `None`
    /// when the superblock is absent/untrusted or has length `0`.
    pub area: Option<Arc<[u8]>>,
    /// Every batch of the log, in order of position.
    pub batches: Vec<Found>,
    /// Whether the store can remove a range of batches, append before later
    /// ones, and tell where no batch starts from where it cannot tell.
    pub repairs: bool,
}

/// Identifies a peer snapshot advertised or streamed during catch-up.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SnapId {
    /// Log position where the snapshot was taken.
    pub lsn: u64,
    /// Total byte length of the snapshot stream.
    pub total: u64,
    /// Batch boundary position at or before `lsn` where log replay rebases.
    pub base: u64,
    /// Chain hash at `base`.
    pub base_hash: u64,
}

/// Non-FIFO streaming snapshot operation emitted when
/// [`crate::Replica::set_streaming_snapshots`] is enabled.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapOp {
    /// Read up to `len` bytes at `offset` from the sealed snapshot at `lsn`.
    Read {
        /// Identifier matching the subsequent [`SnapDone::Read`].
        req_id: u64,
        /// Peer that requested the chunk.
        to: u16,
        /// Snapshot position requested.
        lsn: u64,
        /// Byte offset inside the snapshot stream.
        offset: u64,
        /// Maximum number of bytes to read.
        len: usize,
        /// Whether `to` is not currently a voting member.
        non_member: bool,
    },
    /// Stage one received chunk at `offset` into the incoming snapshot store.
    Write {
        /// Identifier matching the subsequent [`SnapDone::Written`].
        req_id: u64,
        /// Snapshot identity carried by the incoming stream.
        id: SnapId,
        /// Byte offset of `bytes` inside the snapshot stream.
        offset: u64,
        /// Chunk payload.
        bytes: Bytes,
    },
    /// Verify and atomically install the staged snapshot identified by `id`.
    Install {
        /// Identifier matching the subsequent [`SnapDone::Installed`].
        req_id: u64,
        /// Snapshot identity to install.
        id: SnapId,
    },
    /// Cancel any active incoming snapshot receive and discard its staging metadata.
    CancelReceive,
}

/// Outcome of staging one chunk via [`SnapOp::Write`].
#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SnapWriteOutcome {
    /// Request the next chunk starting at `next_offset`, which may jump forward
    /// over already-held runs or rewind after a verification failure.
    NeedOffset {
        /// Next stream byte offset required.
        next_offset: u64,
        /// Bytes skipped in this step because matching verified runs were already held.
        skipped_bytes: u64,
    },
    /// All bytes and files of the snapshot are staged and verified for install.
    ReadyToInstall,
    /// Transient refusal (such as disk room or storage full); staging state is kept.
    Refused,
    /// Fatal non-retryable storage failure.
    Failed,
}

/// Outcome of installing a staged snapshot via [`SnapOp::Install`].
#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SnapInstallOutcome {
    /// Snapshot was durably installed and local state reloaded at `id.lsn`.
    Done,
    /// Verification failed on a single file; re-fetch starting at `next_offset`.
    Rewind {
        /// Stream byte offset to re-request.
        next_offset: u64,
    },
    /// Transient refusal (such as disk room or storage full).
    Refused,
    /// Fatal non-retryable storage failure.
    Failed,
}

/// Completion report for a [`SnapOp`] submitted to [`crate::Replica::snap_done`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapDone {
    /// Completion of [`SnapOp::Read`].
    Read {
        /// Matching request identifier.
        req_id: u64,
        /// Total stream byte length, or `0` if unavailable.
        total: u64,
        /// Bytes read (empty if past EOF or unavailable).
        bytes: Bytes,
    },
    /// Completion of [`SnapOp::Write`].
    Written {
        /// Matching request identifier.
        req_id: u64,
        /// Snapshot identity that was written.
        id: SnapId,
        /// Outcome of staging the chunk.
        outcome: SnapWriteOutcome,
    },
    /// Completion of [`SnapOp::Install`].
    Installed {
        /// Matching request identifier.
        req_id: u64,
        /// Snapshot identity that was installed.
        id: SnapId,
        /// Outcome of installing the snapshot.
        outcome: SnapInstallOutcome,
    },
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
