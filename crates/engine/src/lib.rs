//! The engine: everything one partition does, as a state machine.
//!
//! An [`Engine`] owns the state of one partition and its log. Commands,
//! queries, signals and subscriptions go in; outcomes come out, each tagged
//! with the token the caller supplied. The engine never reads a clock, never
//! blocks and starts no thread: it is given the time, and it is polled. The
//! runtime drives it on a pinned core, and the simulator drives the very
//! same code against a simulated disk.
//!
//! # What it guarantees
//!
//! * **Nothing is acknowledged before it is durable.** A command's facts are
//!   applied to the state as soon as it is decided, so the next command sees
//!   them, but its reply is held until the log reports the record synced.
//!   The same holds for everything that could reveal an undurable fact: a
//!   rejection, a query answer, a repeated command's stored reply, an item
//!   pushed to a subscriber.
//! * **A failed write or sync stops the partition.** Every outcome still
//!   waiting is refused with `Stopped`, which tells the caller the outcome
//!   is unknown, and all later input is refused. Nothing is retried.
//! * **A repeated command is not decided twice.** A command that carries an
//!   idempotency key the partition remembers gets the reply stored with the
//!   original, including after a restart.
//! * **Everything is bounded.** [`Engine::can_accept`] says when the engine
//!   has room; a caller that ignores it is refused with `Overloaded`.
//!
//! Group commit needs no timer. While one batch is being synced, the records
//! decided meanwhile collect into the next, which goes out the moment the
//! first is durable. Under light load a batch is one record; under heavy
//! load batches grow to whatever arrives during one sync.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod catchup;
mod engine;
pub mod erasure;
mod error;
mod follow;
mod gather;
mod idem;
pub mod idem_ttl;
mod load;
mod member;
mod observer;
mod park;
mod part;
mod pins;
mod subs;
mod system;
mod table;
mod timers;

pub use catchup::{
    CATCH_UP_BATCH, CatchUp, CatchUpFollower, CaughtUp, Delivery, MAX_PASSES, SPLICE_MAX,
};
pub use engine::{
    Caller, Durability, Engine, EngineConfig, EngineStats, LineRun, MAX_FLOOR_MEMO, Outcome,
    RunHistory,
};
pub use erasure::{
    DEFAULT_SPILL_THRESHOLD_BYTES, PENDING_ERASURES_FILE, PendingErasures,
    validate_pending_erasures_file,
};
pub use error::{EngineError, POISONED};
pub use follow::{
    Follower, Replica, SharedView, SinkFollower, SinkLead, ViewFollower, view_checkpoint, view_get,
    view_scan,
};
#[doc(hidden)]
pub use idem::IdemStoreFactory;
pub use idem_ttl::{
    CountingBloomFilter, DEFAULT_IDEM_RAM_CAPACITY, DEFAULT_IDEM_TTL_MS, EngineTtlIdem,
    IDEM_EXP_PREFIX, IDEM_KEY_PREFIX, IDEM_TABLE_ID, IdemHit, TtlIdemConfig, TtlIdemStats,
    TtlIdempotencyStore, derive_idem_key_32, idem_table_spec, timestamp_to_ms,
};
#[doc(hidden)]
pub use load::{LoadJob, Residency};
pub use member::{Member, MemberStats};
#[doc(hidden)]
pub use observer::AppFactDecryptor;
pub use observer::{
    BoundedObserverTap, CatchUpBatch, CatchUpError, CausalCommand, CommandMeta, CommittedDelta,
    DecryptOutcome, NoopDecryptor, ObserverCatchUp, ObserverEvent, ObserverReceiver,
    ObserverSender, ObserverTapStats, PayloadDecryptor, StateCatchUpReader, WalObserver,
    catch_up_all, observer_channel,
};
pub use part::Core;
pub use pins::{
    BlobPinFollower, BlobPins, MissingBlob, RECENT_MISSING, SharedBlobStore, WantOutcome, Wanted,
};
pub use system::{SYSTEM_ENTRIES_MAX, SystemApplied, SystemTable};
#[doc(hidden)]
pub use timers::TimerStoreFactory;
pub use zr_state::{
    DEFAULT_MAX_PREFETCH_ENTRIES, DEFAULT_PREFETCH_WINDOW_MS, DEFAULT_TIMER_BUDGET_US,
    DiskTimerWheel, DrainReport, TIMER_TABLE_ID, TimerBudgetConfig, TimerRecord, TimerWheelConfig,
    timer_table_spec,
};
pub use zr_wal::{CausalEnvelope, EnvelopeDecodeError};
