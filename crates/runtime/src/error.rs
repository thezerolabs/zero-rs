//! Why a runtime could not start.

use std::fmt;

use zr_core::{LogError, Lsn, PartitionId, StoreError};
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
    /// A view or sink has got less far than the first record its
    /// partition's log still holds. The records it needs next are gone, so
    /// it could never catch up. A view or sink can only start from where the
    /// log still reaches back to.
    Behind {
        /// The partition.
        partition: PartitionId,
        /// `"view"` or `"sink"`.
        kind: &'static str,
        /// The name of the view or sink.
        name: String,
        /// The last position it has.
        at: Lsn,
        /// The first position the log still holds.
        first: Lsn,
    },
    /// The links name another cluster than the group's: their settings give
    /// a cluster other than 0 that is not the group's
    /// [`GroupConfig::cluster_id`](crate::GroupConfig::cluster_id), so their
    /// hello would say a cluster the group is not of.
    Cluster {
        /// The group's cluster.
        group: u64,
        /// The cluster the links name.
        links: u64,
    },
    /// A thread could not be started.
    Thread(std::io::Error),
    /// A partition's thread could not be pinned to the processor the
    /// settings give it: the processor is not one the process may run on,
    /// the system refused the pin, or the system cannot pin at all and the
    /// profile needs it.
    Pin {
        /// The partition.
        partition: PartitionId,
        /// The processor it was to be pinned to.
        core: usize,
        /// Why it could not be.
        reason: String,
    },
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
            RuntimeError::Behind {
                partition,
                kind,
                name,
                at,
                first,
            } => write!(
                f,
                "the {kind} {name} of partition {partition} is at position {at}, but its log \
                 now starts at position {first}, so it can never catch up"
            ),
            RuntimeError::Cluster { group, links } => write!(
                f,
                "the links name cluster {links}, but the group is of cluster {group}"
            ),
            RuntimeError::Thread(e) => write!(f, "a thread could not be started: {e}"),
            RuntimeError::Pin {
                partition,
                core,
                reason,
            } => write!(
                f,
                "partition {partition} cannot be pinned to processor {core}: {reason}"
            ),
        }
    }
}

impl std::error::Error for RuntimeError {}

impl RuntimeError {
    /// Why the thread of `partition` could not be started: [`Pin`] if its
    /// pin failed, [`Thread`] otherwise.
    ///
    /// [`Pin`]: RuntimeError::Pin
    /// [`Thread`]: RuntimeError::Thread
    pub(crate) fn starting(partition: PartitionId, error: std::io::Error) -> RuntimeError {
        match zr_io::thread::pin_error(&error) {
            Some(pin) => RuntimeError::Pin {
                partition,
                core: pin.core,
                reason: pin.reason.clone(),
            },
            None => RuntimeError::Thread(error),
        }
    }
}

impl From<StoreError> for RuntimeError {
    fn from(e: StoreError) -> RuntimeError {
        RuntimeError::Storage(e)
    }
}
