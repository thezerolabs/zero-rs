//! What can go wrong in the engine itself, as opposed to what it refuses.

use std::fmt;

use zr_core::{CodecError, LogError, Lsn, StoreError};

/// An error that stops an engine from starting, or a follower from
/// following.
#[derive(Debug)]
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
