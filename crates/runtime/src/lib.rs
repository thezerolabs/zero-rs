//! The runtime: one thread per partition, and everything around them.
//!
//! A [`Runtime`] opens the partitions of an application, gives each its own
//! thread and its own log, and runs the followers that take snapshots, feed
//! views and deliver to sinks. It is what an embedding program starts, and
//! what the server is built on.
//!
//! ```
//! # use zr_testkit::ledger::{Command, Ledger, Query};
//! use zero_rs_runtime::{Outcome, Runtime};
//!
//! let runtime = Runtime::builder(Ledger::default()).memory().start().unwrap();
//! let handle = runtime.handle();
//!
//! let outcome = handle.command("alice", Command::Deposit(5)).wait();
//! assert!(matches!(outcome, Outcome::Accepted { .. }));
//!
//! let outcome = handle.query("alice", Query::Balance).wait();
//! assert!(matches!(outcome, Outcome::Answer { .. }));
//! runtime.shutdown();
//! ```
//!
//! # Threads
//!
//! * One thread per partition. It owns the partition's engine and is the
//!   only writer of its log. It never blocks: requests reach it through a
//!   bounded queue, and when the queue is full the sender is refused.
//! * Follower threads. They read the log behind the partitions and do the
//!   work that may take time: snapshots, views, sinks, and the history of a
//!   subscriber that resumes from a position
//!   ([`Handle::subscribe_after`]).
//! * Blob workers, when a blob store is configured: four by default, so
//!   that a large blob being stored does not hold up the others.
//!
//! Callers are either threads of the embedding program, which use a
//! [`Handle`], or threads that own connections, which use an [`EdgePort`].
//!
//! # What a caller can rely on
//!
//! * Every request gets exactly one answer, whatever happens: an outcome
//!   from the engine, or a refusal that says why not.
//! * An answer to a command is given only after its facts are durable.
//! * A partition whose log fails stops and stays stopped. Its requests are
//!   refused from then on, and [`Runtime::health`] says so.
//! * Nothing queues without bound. A slow subscriber is cut off and told so
//!   rather than held for.
//! * A subscriber that resumes after a position gets everything published
//!   for its key since, then the live items, with no gap and nothing twice;
//!   or, if the log no longer holds what it missed, it is told it lagged.
//! * A partition's counters are read without asking it
//!   ([`Handle::stats_snapshot`]), so a full queue, a full engine or a
//!   stopped partition does not keep anyone from reading them.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod blob;
mod catchup;
mod config;
mod edge;
mod error;
mod follow;
mod partition;
mod request;
mod runtime;
mod shared;
mod slot;
mod stats;
mod storage;
mod stream;

pub use config::RuntimeConfig;
pub use edge::{EdgeEvent, EdgePort, Notify, Origin};
pub use error::RuntimeError;
pub use runtime::{Builder, Handle, Health, Runtime, View};
pub use shared::Sleeps;
pub use slot::Call;
pub use stats::PartitionStats;
pub use storage::{DirStorage, Storage};
pub use stream::{Next, Subscription, TimedOut};
pub use zr_base::SmallBytes;
pub use zr_engine::{Durability, EngineConfig, EngineStats, MissingBlob, Outcome};
