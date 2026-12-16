//! Building blocks shared by the zero-rs crates: bounded queues, a checksum,
//! the chain hash of the log, a seeded random number generator, a latency
//! histogram, a slab, a byte string that holds short values inline, a cell
//! where one thread or task waits for a signal, and a counting allocator for
//! tests and benchmarks.
//!
//! Nothing here does I/O or reads a clock. This crate and `zero-rs-io` are the
//! only ones in the workspace that contain `unsafe` code.

#![warn(missing_docs)]

pub mod alloc;
pub mod chain;
pub mod crc;
pub mod decrypt;
pub mod drr;
pub mod entropy;
pub mod hist;
pub mod hlc;
pub mod id;
#[cfg(all(test, loom))]
mod model;
pub mod mpsc;
pub mod pad;
pub mod rng;
pub mod slab;
pub mod small_bytes;
pub mod spsc;
mod sync;
pub mod wait_cell;
pub mod wipe;

pub use chain::batch_chain_hash;
pub use crc::crc32c;
pub use decrypt::{DecryptOutcome, NoopDecryptor, PayloadDecryptor};
pub use drr::{
    DrrConfig, DrrPushError, DrrScheduler, DrrTableFull, NamespaceTagged, TaggedCommand,
    tagged_channel,
};
pub use entropy::{Entropy, EntropyError, OsEntropy, SimRng};
pub use hist::{AtomicHistogram, Histogram, Latency};
pub use hlc::{HlcClock, HlcDriftError, HlcTimestamp};
pub use id::{IdParseError, KeyScopeId, NamespaceId, NodeId};
pub use pad::CachePadded;
pub use rng::Rng;
pub use slab::Slab;
pub use small_bytes::SmallBytes;
pub use wait_cell::{WaitCell, Waiter};
