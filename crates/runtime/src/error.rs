//! Why a runtime could not start.

use std::fmt;

use zr_core::{LogError, PartitionId, StoreError};
use zr_engine::EngineError;

/// Why a runtime could not start.
#[derive(Debug)]
pub enum RuntimeError {
    /// A setting makes no sense.
    Config(String),
    /// The storage could not be opened, or belongs to a different setup.
    Storage(StoreError),
    /// A partition's log could not be opened.
    Log {
        /// The partition.
        partition: PartitionId,
        /// What the log said.
        error: LogError,
    },
    /// A partition could not be rebuilt from its snapshot and log.
    Partition {
        /// The partition.
        partition: PartitionId,
        /// What went wrong.
        error: EngineError,
    },
    /// A thread could not be started.
    Thread(std::io::Error),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeError::Config(why) => write!(f, "bad configuration: {why}"),
            RuntimeError::Storage(e) => write!(f, "storage: {e}"),
            RuntimeError::Log { partition, error } => {
                write!(
                    f,
                    "the log of partition {partition} cannot be opened: {error}"
                )
            }
            RuntimeError::Partition { partition, error } => {
                write!(f, "partition {partition} cannot be opened: {error}")
            }
            RuntimeError::Thread(e) => write!(f, "a thread could not be started: {e}"),
        }
    }
}

impl std::error::Error for RuntimeError {}

impl From<StoreError> for RuntimeError {
    fn from(e: StoreError) -> RuntimeError {
        RuntimeError::Storage(e)
    }
}
