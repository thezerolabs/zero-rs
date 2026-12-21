//! Server mode: the embedded runtime behind network listeners.
//!
//! A server owns a set of edge threads. Each runs one event loop over its
//! own connections: it reads their sockets, lets the protocol's carrier turn
//! what arrives into gateway messages, passes them through the gateway's
//! limits and checks, decodes them and queues them for the partition that
//! owns their key. What the partitions answer comes back to the same edge
//! thread, is encoded there and written out. A partition core never touches
//! a socket, and no edge thread ever waits for a partition.
//!
//! What a listener speaks is set per listener:
//!
//! - [`Protocol::Http`]: HTTP/1.1 over plain TCP, and HTTP/2 for a client
//!   that starts with the HTTP/2 preface.
//! - [`Protocol::Https`]: HTTP/2 or HTTP/1.1 over TLS, as ALPN chooses, and
//!   the native protocol for ALPN `zr1`.
//! - [`Protocol::Http3`]: HTTP/3 over QUIC, on UDP. On Linux every edge
//!   thread serves it, elsewhere the first. HTTP/1.1 and HTTP/2 responses
//!   then advertise it with `alt-svc`.
//! - [`Protocol::Native`]: the native protocol over plain TCP.
//! - [`Protocol::Mqtt`].
//! - [`Protocol::Smtp`]: SMTP over plain TCP. Where the server has a
//!   certificate it offers STARTTLS, and over the TLS that follows, AUTH as
//!   SMTPS does.
//! - [`Protocol::Smtps`]: SMTP over TLS from the first byte, with AUTH. The
//!   password of PLAIN, or the bearer token of OAUTHBEARER or XOAUTH2, is
//!   the credential of the mail sent after it.
//!
//! Every HTTP request goes through the same bindings: `GET /healthz`, any
//! bindings the product adds with [`ServerBuilder::binding`], such as JMAP,
//! and the plain binding (`POST /c/{name}`, `GET /q/{name}`, `GET /sub`,
//! `GET /ws` and the rest).
//!
//! `GET /metrics` gives the counters of every partition and every edge in the
//! Prometheus text format, on the listeners named in
//! [`ServerConfig::metrics_listeners`] and nowhere else; there are none by
//! default. It reads what the partitions and the edges last published, so
//! it answers at once even while a partition's queue is full.
//! [`Server::edge_stats`] gives the edges' figures to the program itself.
//!
//! The runtimes of a replication group talk to each other over links of
//! their own, which each runtime is given when it starts. A group across
//! hosts runs them as [`TlsLinks`], over TLS on which every connection
//! proves both ends; [`PeerTls`] is what each node needs for that: its
//! certificate from the group's own authority, which names its replica.
//! The runtime's `TcpLinks` carry the same messages over plain TCP, neither
//! encrypted nor authenticated, and are the choice for a network the group
//! trusts, such as one host or a private network that nothing else reaches.
//!
//! ```no_run
//! use zr_runtime::Runtime;
//! use zero_rs_server::{Protocol, Server};
//! # use zr_testkit::Ledger;
//!
//! let runtime = Runtime::builder(Ledger).dir("data").start()?;
//! let server = Server::builder(&runtime)
//!     .listen(Protocol::Http, "127.0.0.1:8080".parse()?)
//!     .listen(Protocol::Native, "127.0.0.1:7070".parse()?)
//!     .start()?;
//! // ...
//! server.shutdown();
//! runtime.shutdown();
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod admin;
mod backend;
mod config;
mod conn;
mod dock;
mod door;
mod edge;
mod error;
#[cfg(test)]
mod faulty;
mod health;
pub mod ingress_shed;
mod listen;
mod metrics;
mod open_files;
mod peer;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[doc(hidden)]
pub mod rdma_seal;
mod resident;
mod revokes;
mod server;
mod share;
mod stats;
mod steer;
mod udp;

pub use config::{
    AdminToken, EdgeFailure, Listener, Protocol, ServerConfig, TcpKeepalive, TlsSettings,
};
pub use dock::ResidentStats;
#[doc(hidden)]
pub use edge::edge_turn;
pub use error::ServerError;
pub use health::ServerHealth;
pub use ingress_shed::{
    EdgeIngressShedder, OVERLOADED_DETAIL, OVERLOADED_JSON_BODY, format_overloaded_http_response,
    format_overloaded_ws_close, overloaded_http_response, overloaded_refusal,
    write_overloaded_http_response, write_overloaded_ws_close,
};
pub use peer::{PeerTls, TlsLinks};
pub use revokes::{PRIMARY_WAIT, on_primary};
pub use server::{Applied, ChangeError, Server, ServerBuilder};
pub use stats::{EdgeIoOffloadStats, EdgeStats, ProtocolStats};
pub use zr_base::{Histogram, Latency};
pub use zr_gateway::{
    ChangeRefusal, Changed, Check, CheckCtx, Checks, Ends, Limits, Lineup, Refused, Slot, Verdict,
};
pub use zr_runtime::{
    BlobSummary, DEFAULT_LOG_QUEUE_CAPACITY, EventKind, EventLevel, EventSink, EventSinkHandle,
    LogEventSink, LogFormat, NoopEventSink, OperationalEvent, REDACTED, REFUSAL_RATE_LIMIT_PER_SEC,
    current_timestamp_ns, format_rfc3339_utc_micros, redact_bearer_principal, redact_blob_kind,
    redact_secret,
};
#[cfg(feature = "latency-breakdown")]
pub use zr_runtime::{
    BreakdownHistogram, LatencyBreakdown, RequestStamps, STEP_COUNT, STEP_NAMES, StepLatency,
};
pub use zr_transport::{ClientAuth, Crls, PeerUidRule, ShmWakeMode};
