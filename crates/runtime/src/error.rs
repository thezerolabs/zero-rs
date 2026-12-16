//! Why a runtime could not start.

use std::fmt;

use zr_core::{LogError, Lsn, PartitionId, StoreError};
use zr_engine::EngineError;

/// Why a runtime could not start.
#[derive(Debug)]
#[non_exhaustive]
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
    /// The storage is held by another runtime, in this process or another,
    /// or by a thread a runtime left running at its shutdown that has not
    /// ended yet ([`Runtime::shutdown`](crate::Runtime::shutdown)). It is
    /// let go once the last of that runtime's threads has ended; until
    /// then, nothing else may write it.
    StorageInUse(String),
    /// The storage's directory is on a file system whose locks may not keep
    /// out a runtime on another machine: one of a network, or one in user
    /// space. A runtime takes no storage it cannot hold alone, unless the
    /// storage was allowed on it
    /// ([`DirStorage::allow_not_local`](crate::DirStorage::allow_not_local())).
    StorageNotLocal(String),
}

/// The kind of a [`RuntimeError`], as a number that names it in every
/// version, for a program that reports why a start failed, or acts on it,
/// by a number rather than by matching the error.
///
/// These are the codes of the start's errors, and are numbered apart from
/// [`RefusalCode`](zr_core::RefusalCode): a refusal is sent to clients,
/// and its code is a byte on the wire; a start's error stays in the
/// process that started. [`REGISTRY`](RuntimeErrorCode::REGISTRY) lists
/// every code once, in the order of their numbers; a new kind of error
/// takes the next number, and a number once given names that kind for
/// good.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RuntimeErrorCode {
    /// [`RuntimeError::Config`].
    Config = 1,
    /// [`RuntimeError::Storage`].
    Storage = 2,
    /// [`RuntimeError::Log`].
    Log = 3,
    /// [`RuntimeError::Partition`].
    Partition = 4,
    /// [`RuntimeError::Behind`].
    Behind = 5,
    /// [`RuntimeError::Thread`].
    Thread = 6,
    /// [`RuntimeError::Pin`].
    Pin = 7,
    /// [`RuntimeError::StorageInUse`].
    StorageInUse = 8,
    /// [`RuntimeError::StorageNotLocal`].
    StorageNotLocal = 9,
    /// [`RuntimeError::Cluster`].
    Cluster = 10,
}

/// One row of [`RuntimeErrorCode::REGISTRY`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RuntimeErrorRow {
    /// The code's number.
    pub number: u16,
    /// The code.
    pub code: RuntimeErrorCode,
    /// Its name.
    pub name: &'static str,
    /// The version of zero-rs that gave it.
    pub since: &'static str,
}

impl RuntimeErrorRow {
    const fn code(number: u16, code: RuntimeErrorCode, name: &'static str) -> RuntimeErrorRow {
        RuntimeErrorRow {
            number,
            code,
            name,
            since: "0.3.0",
        }
    }
}

impl RuntimeErrorCode {
    /// The registry of the codes.
    pub const REGISTRY: &'static [RuntimeErrorRow] = &[
        RuntimeErrorRow::code(1, RuntimeErrorCode::Config, "Config"),
        RuntimeErrorRow::code(2, RuntimeErrorCode::Storage, "Storage"),
        RuntimeErrorRow::code(3, RuntimeErrorCode::Log, "Log"),
        RuntimeErrorRow::code(4, RuntimeErrorCode::Partition, "Partition"),
        RuntimeErrorRow::code(5, RuntimeErrorCode::Behind, "Behind"),
        RuntimeErrorRow::code(6, RuntimeErrorCode::Thread, "Thread"),
        RuntimeErrorRow::code(7, RuntimeErrorCode::Pin, "Pin"),
        RuntimeErrorRow::code(8, RuntimeErrorCode::StorageInUse, "StorageInUse"),
        RuntimeErrorRow::code(9, RuntimeErrorCode::StorageNotLocal, "StorageNotLocal"),
        RuntimeErrorRow::code(10, RuntimeErrorCode::Cluster, "Cluster"),
    ];

    /// The code a number names, if it names one.
    pub fn from_u16(number: u16) -> Option<RuntimeErrorCode> {
        RuntimeErrorCode::REGISTRY
            .iter()
            .find(|row| row.number == number)
            .map(|row| row.code)
    }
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
            RuntimeError::StorageInUse(why) => write!(f, "the storage is in use: {why}"),
            RuntimeError::StorageNotLocal(why) => write!(f, "the storage is not local: {why}"),
        }
    }
}

impl std::error::Error for RuntimeError {}

impl RuntimeError {
    /// The code of the error's kind.
    pub fn code(&self) -> RuntimeErrorCode {
        match self {
            RuntimeError::Config(_) => RuntimeErrorCode::Config,
            RuntimeError::Storage(_) => RuntimeErrorCode::Storage,
            RuntimeError::StorageInUse(_) => RuntimeErrorCode::StorageInUse,
            RuntimeError::StorageNotLocal(_) => RuntimeErrorCode::StorageNotLocal,
            RuntimeError::Log { .. } => RuntimeErrorCode::Log,
            RuntimeError::Partition { .. } => RuntimeErrorCode::Partition,
            RuntimeError::Behind { .. } => RuntimeErrorCode::Behind,
            RuntimeError::Cluster { .. } => RuntimeErrorCode::Cluster,
            RuntimeError::Thread(_) => RuntimeErrorCode::Thread,
            RuntimeError::Pin { .. } => RuntimeErrorCode::Pin,
        }
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    /// One error of each kind, in the order of their codes.
    fn one_of_each() -> Vec<RuntimeError> {
        vec![
            RuntimeError::Config(String::new()),
            RuntimeError::Storage(StoreError::NotFound),
            RuntimeError::Log {
                partition: 0,
                error: LogError::Stopped,
            },
            RuntimeError::Partition {
                partition: 0,
                error: EngineError::Snapshot(String::new()),
            },
            RuntimeError::Behind {
                partition: 0,
                kind: "view",
                name: String::new(),
                at: Lsn(1),
                first: Lsn(2),
            },
            RuntimeError::Thread(std::io::Error::other("no thread")),
            RuntimeError::Pin {
                partition: 0,
                core: 0,
                reason: String::new(),
            },
            RuntimeError::StorageInUse(String::new()),
            RuntimeError::StorageNotLocal(String::new()),
            RuntimeError::Cluster { group: 1, links: 2 },
        ]
    }

    /// Every code there is, by name, in the order of their numbers from 1:
    /// a new kind of error takes the next number, at the end, and a number
    /// once given names that kind for good.
    #[test]
    fn the_registry_of_start_error_codes_lists_every_code_once_in_order() {
        let rows = RuntimeErrorCode::REGISTRY;
        let names: Vec<&str> = rows.iter().map(|row| row.name).collect();
        assert_eq!(
            names,
            [
                "Config",
                "Storage",
                "Log",
                "Partition",
                "Behind",
                "Thread",
                "Pin",
                "StorageInUse",
                "StorageNotLocal",
                "Cluster",
            ]
        );
        for (at, row) in rows.iter().enumerate() {
            assert_eq!(usize::from(row.number), at + 1, "{}", row.name);
            assert_eq!(row.code as u16, row.number, "{}", row.name);
            assert_eq!(format!("{:?}", row.code), row.name);
            assert_eq!(RuntimeErrorCode::from_u16(row.number), Some(row.code));
            assert!(!row.since.is_empty(), "{}", row.name);
        }
        assert_eq!(RuntimeErrorCode::from_u16(0), None);
        let past = u16::try_from(rows.len() + 1).unwrap();
        assert_eq!(RuntimeErrorCode::from_u16(past), None);
    }

    /// Each kind of error has a code of its own, named as the kind is.
    #[test]
    fn each_kind_of_start_error_has_a_code_of_its_own() {
        for error in one_of_each() {
            let kind = format!("{error:?}");
            let code = format!("{:?}", error.code());
            assert!(
                kind.starts_with(&format!("{code}(")) || kind.starts_with(&format!("{code} {{")),
                "{kind} has the code {code}"
            );
        }
        let codes: Vec<RuntimeErrorCode> = one_of_each().iter().map(RuntimeError::code).collect();
        let registry: Vec<RuntimeErrorCode> = RuntimeErrorCode::REGISTRY
            .iter()
            .map(|row| row.code)
            .collect();
        assert_eq!(codes, registry);
    }
}
