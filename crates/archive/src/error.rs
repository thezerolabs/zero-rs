//! Error types returned by archive operations.

use std::fmt;
use std::io;

use zr_core::Lsn;

use crate::format::{Digest, hex_digest};

/// Errors produced by archive opening, appending, verification, second-copy
/// operations, repair, and restore.
#[derive(Debug)]
#[non_exhaustive]
pub enum ArchiveError {
    /// Invalid configuration or mismatch against an existing manifest.
    Config(String),
    /// An underlying storage I/O failure other than out-of-space.
    Io(io::Error),
    /// The underlying storage reported [`io::ErrorKind::StorageFull`].
    StorageFull(io::Error),
    /// The archive has latched stopped after an earlier write, sync, rename,
    /// or remove failure; no further mutations are accepted without reopening.
    Stopped(String),
    /// Corrupt, truncated, malformed, or out-of-bounds segment or manifest data.
    Corrupt(String),
    /// Appended record or gap position is not the strictly contiguous next [`Lsn`].
    OutOfOrder {
        /// Expected next position.
        expected: Lsn,
        /// Supplied position.
        found: Lsn,
    },
    /// No closed segment starts at the requested [`Lsn`].
    NotFound(Lsn),
    /// A local segment eviction was refused.
    EvictionForbidden {
        /// First position of the segment whose eviction was refused.
        first_lsn: Lsn,
        /// Short explanation of why eviction was refused.
        reason: &'static str,
    },
    /// A [`SecondCopy`](crate::SecondCopy) backend returned an error.
    SecondCopy(String),
    /// A segment's SHA-256 digest did not match the expected value.
    DigestMismatch {
        /// First position of the mismatched segment.
        first_lsn: Lsn,
        /// Digest recorded in the manifest or supplied by the caller.
        expected: Digest,
        /// Digest computed from the bytes read.
        actual: Digest,
    },
    /// A candidate repair segment failed validation or chain-link checks.
    RepairRejected(String),
}

impl ArchiveError {
    /// Classifies an [`io::Error`], surfacing [`io::ErrorKind::StorageFull`]
    /// distinctly as [`ArchiveError::StorageFull`].
    pub fn from_io(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::StorageFull {
            ArchiveError::StorageFull(err)
        } else {
            ArchiveError::Io(err)
        }
    }

    /// Returns `true` if this error represents an out-of-space I/O failure.
    pub fn is_storage_full(&self) -> bool {
        matches!(self, ArchiveError::StorageFull(_))
    }

    /// Returns `true` if this error indicates the archive is latched stopped.
    pub fn is_stopped(&self) -> bool {
        matches!(self, ArchiveError::Stopped(_))
    }
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArchiveError::Config(msg) => write!(f, "archive configuration error: {msg}"),
            ArchiveError::Io(err) => write!(f, "archive I/O error: {err}"),
            ArchiveError::StorageFull(err) => write!(f, "archive storage full: {err}"),
            ArchiveError::Stopped(reason) => write!(f, "archive stopped: {reason}"),
            ArchiveError::Corrupt(msg) => write!(f, "archive corrupt: {msg}"),
            ArchiveError::OutOfOrder { expected, found } => {
                write!(
                    f,
                    "archive position out of order: expected {expected}, found {found}"
                )
            }
            ArchiveError::NotFound(lsn) => write!(f, "archive segment not found at LSN {lsn}"),
            ArchiveError::EvictionForbidden { first_lsn, reason } => {
                write!(
                    f,
                    "cannot evict local segment starting at LSN {first_lsn}: {reason}"
                )
            }
            ArchiveError::SecondCopy(msg) => write!(f, "second copy error: {msg}"),
            ArchiveError::DigestMismatch {
                first_lsn,
                expected,
                actual,
            } => write!(
                f,
                "segment digest mismatch at LSN {first_lsn}: expected {}, got {}",
                hex_digest(expected),
                hex_digest(actual)
            ),
            ArchiveError::RepairRejected(msg) => write!(f, "archive repair rejected: {msg}"),
        }
    }
}

impl std::error::Error for ArchiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ArchiveError::Io(err) | ArchiveError::StorageFull(err) => Some(err),
            _ => None,
        }
    }
}
