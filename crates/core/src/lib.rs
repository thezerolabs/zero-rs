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
pub mod mark;
pub mod placement;
pub mod record;
mod scrub;
mod state;
mod store;

pub use app::{
    Admit, App, ApplyCtx, CodecCtx, DecideCtx, DecodeOutcome, Hooks, Publish, PublishBuf,
    PublishIter, PublishWriter, QueryCtx, SnapshotCtx, SubscriptionEnd, Timer, TimerChange,
    TimerOps, TimerPlan,
};
pub use error::{
    CodecError, LogError, Refusal, RefusalCode, RefusalRoute, RefusalRow, SinkError, StoreError,
};
#[allow(deprecated)]
pub use ids::partition_of;
pub use ids::{
    IdemDeriver, IdemDomain, IdemKey, Incarnation, Lsn, Nanos, PartitionId, PartitionRule,
    Partitioner, PlacementKeyError, Position, RoutingHash, RoutingSeed, Timestamp, hash64,
    route_partition, siphash13, siphash24_128,
};
pub use log::{Log, LogAnchor, LogHalt, LogReader, LogReaderFactory, Promise, Records, Release};
pub use mark::{Fact, Follow, Mark, Next, Place, Run, RunKind};
pub use placement::NodeId;
pub use scrub::{OpenCut, OpenDamage, Scrub, ScrubDamage, ScrubStep};
pub use state::{
    FILTER_BITS_DEFAULT, FILTER_BITS_MAX, KERNEL_TABLES, KeyRange, NotLoaded, ReadSet, StateRead,
    StateWrite, TableId, TableKind, TableSpec, TablesRefused, check_tables, decode_tables,
    encode_tables, limits,
};
pub use store::{
    BlobPin, BlobRef, BlobStat, BlobStore, BlobWriteId, Committed, EraseKeyStore, KeyDestroyReason,
    Projection, Sink, SinkEvent, SinkMode, SnapshotStore, StateStore, StateVersion, Submitted,
    TenantUse, ViewBatch, ViewRead, ViewReader, ViewStore, counter_add, counter_lanes,
};
