//! What a replica asks of the store that keeps its log and superblock, and
//! what the store tells it.
//!
//! The store carries out operations one after another, in the order they
//! were given, and reports each in that order (DX0507). An operation that
//! completes is durable: a write is synced before it is reported. A write or
//! sync that fails is never retried; the store reports the failure and the
//! replica stops.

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
    /// Remove every batch after position `after`, which ends a batch or
    /// is 0.
    Truncate {
        /// The last position kept.
        after: u64,
    },
    /// Read the batch that starts at `first`, as it is on disk.
    Read {
        /// The batch's first position.
        first: u64,
    },
    /// Write the superblock.
    Superblock(SuperblockState),
}

/// How an operation ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiskDone {
    /// It completed. For a write, the data is durable.
    Done,
    /// A read completed: the bytes found, damaged or not, or `None` if
    /// there was nothing to read.
    Read(Option<Bytes>),
    /// A write or a sync failed. The store has stopped.
    Failed,
}

/// One batch the store found when it started.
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
    /// at least once (DX0509). `None` if it is missing, damaged or was never
    /// written.
    pub superblock: Option<SuperblockState>,
    /// Every batch of the log, in order of position.
    pub batches: Vec<Found>,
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
