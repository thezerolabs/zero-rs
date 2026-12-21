//! # zero-rs
//!
//! A fast core engine to build applications and platforms on.
//!
//! An application says what its commands, facts, state and queries are by
//! implementing [`App`]. zero-rs does the rest: it routes each command to the
//! partition that owns its key, decides it there against the current state,
//! writes the facts it produced to a log, and answers only once they are
//! durable. Reads are answered from memory. Subscribers get every fact for
//! their key, in order. Views, snapshots and sinks follow the log on other
//! threads, so the partition never waits for them.
//!
//! It is an embedded library first:
//!
//! ```
//! use zero_rs::prelude::*;
//! # use zr_testkit::{Ledger, ledger::{Command, Query}};
//!
//! let runtime = Runtime::builder(Ledger).memory().start()?;
//! let handle = runtime.handle();
//! match handle.command("alice", Command::Deposit(5)).wait() {
//!     Outcome::Accepted { reply, .. } => assert_eq!(reply.0, 5),
//!     other => panic!("{other:?}"),
//! }
//! match handle.query("alice", Query::Balance).wait() {
//!     Outcome::Answer { answer, .. } => assert_eq!(answer.0, 5),
//!     other => panic!("{other:?}"),
//! }
//! runtime.shutdown();
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! With the `server` feature the same runtime is served over the network:
//! HTTP/1.1, HTTPS, the native protocol, MQTT and SMTP, all of them turned
//! into the same gateway messages and passed through the same checks.
//!
//! # Features
//!
//! | Feature | What it adds |
//! |---|---|
//! | `server` | [`server`]: listeners and protocols over the runtime |
//! | `client` | [`client`]: the blocking client for the native protocol |
//! | `jmap` | [`jmap`]: JMAP over HTTP |
//! | `auth`, `tenancy` | checks for the gateway |
//! | `seal` | facts sealed at rest |
//! | `sinks` | sinks that deliver the log downstream |
//! | `sim` | [`sim`]: the deterministic simulator |
//! | `testkit` | a sample application and test helpers |
//! | `full` | all of the above |
//!
//! None is on by default: the embedded engine needs none of them.
//!
//! # Crates
//!
//! Each module of this crate is one crate of the workspace, re-exported
//! whole. Depend on those directly to keep a build small.
//!
// A module that a feature leaves out is linked to the table of features, so
// the docs build with any set of features.
#![cfg_attr(not(feature = "server"), doc = "[`server`]: #features")]
#![cfg_attr(not(feature = "client"), doc = "[`client`]: #features")]
#![cfg_attr(not(feature = "jmap"), doc = "[`jmap`]: #features")]
#![cfg_attr(not(feature = "sim"), doc = "[`sim`]: #features")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub use zr_core::*;
pub use zr_runtime::{
    Behind, Builder, Call, DirStorage, Durability, EngineConfig, EngineStats, Estimate, Expired,
    ExpiredReason, Handle, Health, Next, Outcome, Page, ReadError, Reader, ReaderSettings,
    ReaderStats, ReaderView, Runtime, RuntimeConfig, RuntimeError, Storage, Subscription, TimedOut,
    View,
};

/// The embedded runtime: partitions on their own threads, the handle that
/// talks to them, and the edge ports a server uses.
pub mod runtime {
    pub use zr_runtime::*;
}

/// The partition engine: deciding, batching, durability and followers, with
/// no threads and no I/O of its own.
pub mod engine {
    pub use zr_engine::*;
}

/// Files, clocks and threads, with simulated stand-ins for tests.
pub mod io {
    pub use zr_io::*;
}

/// The write-ahead log.
pub mod wal {
    pub use zr_wal::*;
}

/// Snapshot and view stores.
pub mod store {
    pub use zr_store::*;
}

/// Content-addressed blob stores.
pub mod blob {
    pub use zr_blob::*;
}

/// Building blocks: queues, histograms, checksums, a slab and a seeded
/// random number generator.
pub mod base {
    pub use zr_base::*;
}

/// The partition state store and off-thread readers.
///
/// ```
/// # use std::time::Duration;
/// # use zr_testkit::shelf::{Command, ITEMS, Shelf};
/// use zero_rs::{
///     KeyRange, Outcome, Page, ReadError, Reader, ReaderView, Runtime,
/// };
///
/// let runtime = Runtime::builder(Shelf::new()).memory().start()?;
/// let handle = runtime.handle();
/// let reader: Reader = handle.reader(0).expect("application declares tables");
/// let initial: ReaderView = reader.view()?;
/// drop(initial);
/// let at = match handle
///     .command(
///         "k",
///         Command::Put {
///             item: b"a".to_vec(),
///             value: b"1".to_vec(),
///         },
///     )
///     .wait()
/// {
///     Outcome::Accepted { position, .. } => position.lsn,
///     other => panic!("{other:?}"),
/// };
/// let view: ReaderView = reader.wait(at, Duration::from_secs(5))?;
/// let mut out = Vec::new();
/// match view.get(ITEMS, b"a", &mut out) {
///     Ok(found) => assert!(found && out == b"1"),
///     Err(ReadError::Expired(_)) => panic!("view expired unexpectedly"),
///     Err(err) => return Err(err.into()),
/// }
/// let mut page = Page::new(16, 4096);
/// let done = view.scan(ITEMS, KeyRange::all(), None, &mut page)?;
/// assert!(done && page.len() == 1);
/// drop(view);
/// runtime.shutdown();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub mod state {
    pub use zr_state::*;
}

/// Segment archives for long-term log retention.
pub mod archive {
    pub use zr_archive::*;
}

/// Consensus, membership, placement, and peer-protocol framing.
pub mod cluster {
    pub use zr_cluster::*;
}

/// Zero-copy byte buffers re-exported from [`::bytes`].
pub use bytes;

/// Server mode.
#[cfg(feature = "server")]
pub mod server {
    pub use zr_server::*;
}

/// Gateway messages, replies, checks and the carrier interface every protocol
/// implements.
#[cfg(feature = "server")]
pub mod gateway {
    pub use zr_gateway::*;
}

/// TCP and TLS links.
#[cfg(feature = "server")]
pub mod transport {
    pub use zr_transport::*;
}

/// HTTP: the binding interface, and the HTTP/1.1 carrier and web handler.
#[cfg(feature = "server")]
pub mod http {
    pub use zr_http::*;

    /// The HTTP/1.1 carrier.
    pub mod h1 {
        pub use zr_h1::*;
    }

    /// The HTTP/2 carrier.
    pub mod h2 {
        pub use zr_h2::*;
    }

    /// The HTTP/3 carrier, with QPACK.
    pub mod h3 {
        pub use zr_h3::*;
    }

    /// The handler that turns HTTP requests into gateway messages, and the
    /// plain binding.
    pub mod web {
        pub use zr_web::*;
    }
}

/// The native protocol.
#[cfg(feature = "server")]
pub mod wire {
    pub use zr_wire::*;
}

/// MQTT 3.1.1.
#[cfg(feature = "server")]
pub mod mqtt {
    pub use zr_mqtt::*;
}

/// SMTP.
#[cfg(feature = "server")]
pub mod smtp {
    pub use zr_smtp::*;
}

/// The blocking client for the native protocol.
#[cfg(feature = "client")]
pub mod client {
    pub use zr_client::*;
}

/// JMAP over HTTP.
#[cfg(feature = "jmap")]
pub mod jmap {
    pub use zr_jmap::*;
}

/// Credential checks for the gateway.
#[cfg(feature = "auth")]
pub mod auth {
    pub use zr_auth::*;
}

/// Tenant checks for the gateway.
#[cfg(feature = "tenancy")]
pub mod tenancy {
    pub use zr_tenancy::*;
}

/// Facts sealed at rest.
#[cfg(feature = "seal")]
pub mod seal {
    pub use zr_seal::*;
}

/// Sinks that deliver the log downstream.
#[cfg(feature = "sinks")]
pub mod sinks {
    pub use zr_sinks::*;
}

/// The deterministic simulator.
#[cfg(feature = "sim")]
pub mod sim {
    pub use zr_sim::*;
}

/// A sample application and helpers for tests.
#[cfg(feature = "testkit")]
pub mod testkit {
    pub use zr_testkit::*;
}

/// What most programs need, in one `use`.
pub mod prelude {
    pub use zr_core::{
        App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, PartitionId,
        Position, Publish, QueryCtx, Refusal, RefusalCode, SnapshotCtx, Timestamp,
    };
    pub use zr_runtime::{Call, Handle, Outcome, Runtime, Subscription};

    #[cfg(feature = "server")]
    pub use zr_server::{Protocol, Server, ServerConfig, TlsSettings};

    #[cfg(feature = "client")]
    pub use zr_client::Client;
}
