//! The contract an application writes against: deciders, facts, views,
//! positions and the storage interfaces.
//!
//! Nothing in this crate does I/O or reads a clock. Time, identity and
//! randomness are always passed in, which is what lets the simulator run the
//! same code as production.

#![forbid(unsafe_code)]

mod app;
mod error;
mod ids;
mod log;
pub mod placement;
pub mod record;
mod scrub;
mod store;

pub use app::{App, ApplyCtx, DecideCtx, Hooks, QueryCtx, Timer, TimerOps};
pub use error::{CodecError, LogError, Refusal, RefusalCode, RefusalRow, SinkError, StoreError};
pub use ids::{IdemKey, Lsn, Nanos, PartitionId, Position, Timestamp, hash64, partition_of};
pub use log::{Log, LogHalt, LogReader, Promise, Records, Release};
pub use placement::NodeId;
pub use scrub::{Scrub, ScrubDamage, ScrubStep};
pub use store::{
    BlobPin, BlobRef, BlobStore, BlobWriteId, Committed, Projection, Sink, SnapshotStore,
    TenantUse, ViewBatch, ViewRead, ViewReader, ViewStore,
};
