//! What can go wrong in the engine itself, as opposed to what it refuses.

use std::fmt;

use zr_core::{CodecError, LogError, Lsn, StoreError};

/// What [`EngineError::Poisoned`] says, and what an engine that was poisoned
/// gives as the reason it stopped.
pub const POISONED: &str =
    "the application panicked in an earlier call, and what it left behind cannot be trusted";

/// An error that stops an engine from starting, or a follower from
/// following.
#[derive(Debug)]
#[non_exhaustive]
pub enum EngineError {
    /// The log failed.
    Log(LogError),
    /// A record in the log could not be decoded.
    Record {
        /// Where the record is.
        lsn: Lsn,
        /// What was wrong with it.
        error: CodecError,
    },
    /// A snapshot could not be used.
    Snapshot(String),
    /// The records do not continue where the state ends.
    Gap {
        /// The position that was needed next.
        expected: Lsn,
        /// The position that was offered, or the first one the log holds.
        found: Lsn,
    },
    /// A snapshot or view store failed.
    Store(StoreError),
    /// A sink failed. Sinks are retried.
    Sink(String),
    /// The application panicked in an earlier call, and what it left behind
    /// cannot be trusted: a state that holds half of a record, for one.
    /// Nothing more is applied to it, saved of it or copied from it.
    Poisoned,
    /// The log takes fewer bytes in one append than the engine needs, so a
    /// record it must be able to write could never be written. Trying again
    /// does not help: the log has to be opened with a larger limit.
    LogTooSmall {
        /// The most bytes the log takes in one append, with each record's
        /// frame of four bytes.
        takes: usize,
        /// The bytes the engine needs it to take.
        needs: usize,
        /// The record that needs them.
        record: &'static str,
    },
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EngineError::Log(e) => write!(f, "{e}"),
            EngineError::Record { lsn, error } => write!(f, "record {lsn} cannot be read: {error}"),
            EngineError::Snapshot(why) => write!(f, "snapshot cannot be used: {why}"),
            EngineError::Gap { expected, found } => {
                write!(
                    f,
                    "record {expected} is needed next, but {found} is what there is"
                )
            }
            EngineError::Store(e) => write!(f, "{e}"),
            EngineError::Sink(why) => write!(f, "sink failed: {why}"),
            EngineError::Poisoned => f.write_str(POISONED),
            EngineError::LogTooSmall {
                takes,
                needs,
                record,
            } => write!(
                f,
                "the log takes at most {takes} bytes in one append, and {record} takes {needs} \
                 with its frame"
            ),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<LogError> for EngineError {
    fn from(e: LogError) -> EngineError {
        EngineError::Log(e)
    }
}

impl From<StoreError> for EngineError {
    fn from(e: StoreError) -> EngineError {
        EngineError::Store(e)
    }
}
