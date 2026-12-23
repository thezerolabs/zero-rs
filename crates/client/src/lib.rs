//! A Rust client for the zero-rs native protocol.
//!
//! A [`Client`] is one blocking TCP connection to a server, plain or under
//! TLS. It sends commands, queries, signals and blobs, subscribes to keys,
//! and hands back the server's replies and pushes. The protocol itself, its
//! frames and its rules, comes from `zero-rs-wire`; the client only moves the
//! bytes.
//!
//! ```no_run
//! use zero_rs_client::{Client, Reply};
//!
//! fn main() -> std::io::Result<()> {
//!     let mut client = Client::connect("127.0.0.1:7000")?;
//!     match client.command("deposit", "account-7", "100")? {
//!         Reply::Accepted { position, body } => println!("done at {position:?}: {body:?}"),
//!         Reply::Rejected { body } => println!("turned down: {body:?}"),
//!         Reply::Refused(refusal) => println!("refused: {refusal}"),
//!         other => println!("unexpected: {other:?}"),
//!     }
//!     Ok(())
//! }
//! ```
//!
//! # TLS
//!
//! [`Client::connect`] speaks to a server's plain listener, where everything
//! travels in clear, credentials included. [`Client::connect_tls`] speaks to
//! a server's TLS listener, the one that also serves HTTPS, and asks it for
//! the native protocol by ALPN, as `zr1`. The server has to present a
//! certificate that chains to one of the roots the caller trusts and is
//! valid for the name the caller gives. Nothing is sent to a server that
//! does not, and there is no way to connect without those checks. Everything
//! else about a client is the same on both.
//!
//! TLS is the cargo feature `tls`, which is on by default. A build without
//! it, with `default-features = false`, has no TLS library among its
//! dependencies and no `connect_tls`, and its `zr-ctl` asks plain listeners
//! only. The TLS library is rustls, re-exported as `zero_rs_client::rustls`,
//! with the process-wide crypto provider when the application has installed
//! one and `aws-lc-rs`'s otherwise.
//!
//! # Cargo features
//!
//! - `tls` (default): enables TLS connections (`Client::connect_tls`,
//!   `AffineClient::connect_tls`, `GroupClient::with_tls`, and `zr-ctl --tls`)
//!   backed by `rustls`.
//! - `dir` (optional, off by default): enables offline data-directory
//!   subcommands in `zr-ctl` (`verify`, `backup`, `restore`, and
//!   `drop-prepared-above-gap`).
//! - `archive` (optional, off by default): enables WORM archive subcommands in
//!   `zr-ctl` (`archive verify`, `archive head`, `archive compare`, and
//!   `archive restore`).
//!
//! # One request at a time
//!
//! [`Client::call`] sends one message and waits for its final reply. The
//! methods named after what they send, such as [`Client::command`] and
//! [`Client::query`], are built on it. A reply is returned as it came: a
//! server that refuses a request answers with [`Reply::Refused`], which is an
//! `Ok` here (except `PositionLost` and exhausted `NotCaughtUp` on a
//! position-bearing request, and any refusal of `wait_durable*` or
//! `boundaries*`, which return a non-fatal [`io::ErrorKind::Other`] carrying
//! [`ClientError`] while leaving the connection open).
//!
//! # Many requests at once
//!
//! [`Client::send`] queues a message and returns its request id without
//! waiting for the reply, and [`Client::recv`] returns replies as they
//! arrive, which may be in any order. With
//! [`set_autoflush(false)`](Client::set_autoflush), requests are gathered and
//! go out together on [`Client::flush`], or when a call has to wait for the
//! server.
//!
//! A server answers only so many requests at a time and stops reading while
//! its replies are not taken. A client that sends a great many requests
//! without receiving in between is therefore held back in the end:
//! [`Client::send`] and [`Client::flush`] then fail with
//! [`io::ErrorKind::WouldBlock`], and go on once some replies have been
//! received.
//!
//! # Batches and pipelines
//!
//! [`Client::send_batch`] queues many messages to go to the server together,
//! in one frame, and [`Client::command_batch`] sends many commands that way
//! and waits for the reply to each. The server answers every message on its
//! own, as if it had come alone, and once it has had a batch it may gather
//! its answers into batches too, which the client takes apart. Fewer frames
//! each way is less work for both sides. A server from before batches does
//! not know them, and closes a connection that sends one (D256).
//!
//! [`Client::pipeline`] keeps many requests in flight at once, up to a
//! limit: it waits for an answer only when the limit is reached (D266).
//!
//! # Subscriptions
//!
//! [`Client::subscribe`] returns the request id of the subscription. Pushes
//! carry that id and arrive through [`Client::recv`], mixed with the replies
//! to other requests. While a call such as [`Client::command`] waits for its
//! own reply, everything else that arrives is kept, in order, for later
//! calls of [`Client::recv`].
//!
//! [`Client::subscribe_after`] subscribes from after a mark, such as that of
//! the last push a client got before its connection was lost. The pushes it
//! missed come first, read from the server's log, then the live ones, with
//! none left out and none twice. A mark names a push's record, the place of
//! its fact in the record, and the run that answered the subscription. A
//! [`Position`] names a whole record. If the server cannot show that its log
//! is the one the mark was made in, it answers `Subscribed` and then at once
//! `Lagged`. A `Lagged` with no push since the last `Subscribed` means: read
//! the state, and subscribe after its position. A [`Follow`] keeps a mark and
//! gives that answer.
//!
//! # Keeping the connection open
//!
//! A server closes a connection it has heard nothing from for some time. While
//! a call is waiting for the server, the client sends a ping on its own
//! whenever it has sent nothing else for a while: see
//! [`Client::set_keepalive`], within a third of the idle timeout the
//! server's hello gives. A client that is not
//! being called sends nothing, so a program that leaves a client unused for
//! long should call [`Client::keep_alive`] now and then.
//!
//! The pings also tell the client whether the server is still there. A
//! network can fail without a word: no socket is closed, and nothing more
//! comes. Once a ping has fallen due, the client waits
//! [`set_pong_wait`](Client::set_pong_wait) for anything at all from the
//! server, and if nothing comes it takes the server to be gone. A call
//! waiting then fails with [`ClientError::OutcomeUnknown`]: what it sent
//! may or may not have been carried out.
//!
//! # Connecting again
//!
//! A client connects again when its connection is lost only if
//! [`Client::set_reconnect`] has turned that on, before the first request.
//! It then sends again what is safe to send twice: queries, commands with
//! an idempotency key, and subscribes. It makes its subscriptions again from
//! after the mark of the last push each had, so none is missed and none is
//! had twice, even if the connection was lost between two pushes of one
//! record. Each subscription made again is answered by a second
//! `Subscribed`, which the client hands out. At a server that does not
//! number pushes, a subscription is made again from after the record before
//! its last push's, so the rest of that record comes again from its start:
//! some pushes twice, none missed. Signals are not in the server's log, so
//! those sent while the connection was down are not had.
//! A request that is not safe to send twice is reported on its own, with
//! [`ClientError::OutcomeUnknown`] carrying its id, and the client goes on.
//! Only when the connection cannot be made again in the time given is it
//! over, and what it left then comes before the error, as on a client that
//! does not connect again (see [Errors](#errors)).
//!
//! # Limits
//!
//! Everything the client holds has a limit: requests waiting to be sent
//! ([`ClientConfig::max_output`]), replies and pushes waiting to be received,
//! by their number and by their bytes ([`Client::set_max_queued`] and
//! [`Client::set_max_queued_bytes`]), and bytes read ahead of the caller
//! ([`Client::set_max_read_ahead`]).
//!
//! The client tells the server the largest frame it takes
//! ([`ClientConfig::limits`]). A command the server carried out whose
//! reply is longer is answered with [`Reply::Withheld`]: the command's
//! position and the length of the reply, which is not sent. Sending the
//! command again with the same idempotency key gets the same answer.
//!
//! # Errors
//!
//! | What happened | [`io::ErrorKind`] | The connection afterwards |
//! |---|---|---|
//! | The server said it is closing (`GOAWAY`) | `ConnectionAborted` | over |
//! | The server closed without a word | `ConnectionAborted` | over |
//! | Nothing came from the server for the wait after a ping fell due | `ConnectionAborted` | over |
//! | The connection was lost and could not be made again in the time given | `ConnectionAborted` | over |
//! | The connection was made again, and a request on the one lost may have been carried out | `ConnectionAborted` | made again |
//! | The connection ended inside a frame | `UnexpectedEof` | over |
//! | The server sent something that is not the protocol | `InvalidData` | over |
//! | TLS failed, or the server's certificate, name or protocol was not accepted | `InvalidData` | over, or never made |
//! | The request is too large to send | `InvalidInput` | as before |
//! | A read or write timeout passed | `TimedOut` | as before |
//! | Replies have to be received first | `WouldBlock` | as before |
//! | Position lost, server not caught up, or `wait_durable*` / `boundaries*` refused | `Other` | as before |
//!
//! An error of one of the first seven kinds, for a request too large to send,
//! or of kind `Other` above carries a [`ClientError`], which
//! [`io::Error::get_ref`] gives access to (check [`ClientError::is_fatal`] to
//! distinguish connection-ending errors from single-request errors). One from TLS carries the `rustls::Error` the same way when it comes
//! from connecting. Once a connection is over, every call returns the error
//! that ended it, except that [`Client::recv`] and [`Pipeline::recv`] first
//! hand out what had already arrived, every reply and push in the order it
//! came, and only then the error, whether or not the client connects again.
//!
//! A client that connects again does so instead of the connection being
//! over when it is lost: when the server closes it, ends it inside a frame,
//! or says it is closing other than because of the client or what it sent,
//! when it is silent, and on an error from the operating system. See
//! [`Client::set_reconnect`].
//!
//! Sending can be over while receiving is not: after [`Client::finish`], or
//! when the server no longer takes what is sent. Calls that send then fail
//! with [`io::ErrorKind::BrokenPipe`] or with the operating system's own
//! error, and [`Client::recv`] goes on returning what the server sent until
//! that ends as well. Any other error comes from the operating system and
//! ends the connection.
//!
//! A read timeout limits a whole call that waits for the server, whatever
//! the call is waiting on, and a write timeout limits how long sending may
//! make no progress: see [`Client::set_read_timeout`] and
//! [`Client::set_write_timeout`]. Under TLS, sending is seen to progress one
//! TLS record at a time, which is up to 16 KiB.
//!
//! # Partition-affine connections
//!
//! When a server is started with `attach_to_partitions` enabled, a client may
//! hand a native TCP or TLS connection directly to one partition's thread by
//! calling [`Client::attach`] before its first request. Commands and queries
//! targeting that partition then execute without crossing between an edge
//! thread and the partition thread.
//!
//! [`AffineClient`] manages this automatically for a single server address: it
//! keeps one ordinary connection and lazily opens one attached connection for
//! each partition a key maps to, routing keys with the partition count, hash
//! seed, and partition rule announced in the server's hello (or via
//! [`AffineClient::set_key_rewrite`] when server checks rewrite keys). Call
//! [`AffineClient::warm`] to open and attach every partition connection up
//! front before timing or steady-state traffic.
//!
//! Use [`AffineClient`] when talking to a server that has `attach_to_partitions`
//! enabled (and `tell_routing` enabled on seeded listeners so the client learns
//! the routing seed). Each [`AffineClient`] holds up to one connection per
//! active partition in addition to its ordinary connection, so size the
//! server's `max_attached` and `max_connections` limits accordingly. Against a
//! server that does not advertise the capability, [`AffineClient`] falls back
//! transparently to its single ordinary connection and opens no extra sockets.
//! Requests larger than an attached connection's limits (such as frames over
//! 64 KiB) and all blob operations are routed transparently over the ordinary
//! connection.
//!
//! # Asking a server how it is
//!
//! The `zr-ctl` binary of this crate asks a server's HTTP listener for its
//! health and its counters, and with `--tls` an HTTPS listener, whose
//! certificate it checks as a client does. [`ctl`] holds what it does.

#![cfg_attr(not(feature = "tls"), doc = "")]
#![cfg_attr(not(feature = "tls"), doc = "[`Client::connect_tls`]: #tls")]
#![forbid(unsafe_code)]

mod affine;
pub mod ctl;
mod group;
mod inbox;
#[doc(hidden)]
pub mod move_state;
mod promise;
mod replay;
mod stream;
#[cfg(feature = "tls")]
mod tls;

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::hash::BuildHasher as _;
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::ops::ControlFlow;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
#[cfg(unix)]
use zr_io::shm::{
    ReadStatus, ShmError, ShmLinkWake, ShmRawClientConfig, ShmReceiver, ShmSender, connect_shm_raw,
};
use zr_wire::{ClientCodec, ClientError as WireError, ClientEvent as WireEvent};

use crate::inbox::Inbox;
use crate::promise::PromiseState;
use crate::replay::Replay;
use crate::stream::Stream;

pub use affine::{AffineClient, AffinePipeline, DEFAULT_ATTACH_BACKOFF, MAX_ATTACH_BACKOFF};
pub use group::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_EXCEPTION_CACHE_MAX_ENTRIES, DEFAULT_EXCEPTION_CACHE_TTL,
    GroupClient,
};
#[doc(hidden)]
pub use group::{apply_refusal_to_routes, decode_refusal_route_entry};
pub use promise::{ClientError, ClientEvent, OutboundExt, PromisedReply};

/// The TLS library the client is built on, for its root store and its
/// certificate and error types.
#[cfg(feature = "tls")]
pub use rustls;
#[cfg(feature = "tls")]
pub use tls::TlsSessionCache;

pub use zr_core::placement::MAX_HOPS;
pub use zr_core::{
    BlobRef, Fact, Follow, IdemKey, Incarnation, Lsn, Mark, Next, PartitionId, PartitionRule,
    Partitioner, Place, PlacementKeyError, Position, Promise, Refusal, RefusalCode, RefusalRoute,
    Run, RunKind,
};
pub use zr_gateway::message::Promised;
pub use zr_gateway::{After, Kind, Message, Outbound, Reply, RequestId};
#[cfg(unix)]
pub use zr_io::shm::{PeerUidRule, ShmWakeMode};
pub use zr_wire::frame::Attached;
pub use zr_wire::{ClientConfig, FrameLimits};

/// How many replies and pushes may wait to be received, unless
/// [`Client::set_max_queued`] says otherwise.
pub const DEFAULT_MAX_QUEUED: usize = 1024;

/// How many bytes may be read ahead of the caller, unless
/// [`Client::set_max_read_ahead`] says otherwise.
pub const DEFAULT_MAX_READ_AHEAD: usize = 4 * 1024 * 1024;

/// How long the client lets pass without sending anything before it sends a
/// ping, unless [`Client::set_keepalive`] says otherwise.
pub const DEFAULT_KEEPALIVE: Duration = Duration::from_secs(20);

/// The shortest interval between keepalive pings. A shorter one is taken to
/// be this.
const MIN_KEEPALIVE: Duration = Duration::from_millis(1);

/// How long a server whose hello does not say lets a connection go without
/// a frame from the client before it closes it: the native protocol's 60
/// seconds.
const SERVER_IDLE: Duration = Duration::from_secs(60);

/// The keepalive interval a client uses: `set`, held to a third of the idle
/// timeout the server's hello gave in milliseconds, or of [`SERVER_IDLE`]
/// where it gave none, so that a ping comes before the server's timeout
/// even when it is sent at twice the interval. Never less than
/// [`MIN_KEEPALIVE`]. With none set, none.
fn keepalive_within(set: Option<Duration>, idle_ms: Option<u64>) -> Option<Duration> {
    let idle = idle_ms.map_or(SERVER_IDLE, Duration::from_millis);
    set.map(|every| every.min(idle / 3).max(MIN_KEEPALIVE))
}

/// How long a new client waits for the server to answer its hello, when
/// nothing gives it a shorter time.
pub const HELLO_WAIT: Duration = Duration::from_secs(10);

/// How long the client waits for anything from the server once a ping has
/// fallen due, unless [`Client::set_pong_wait`] says otherwise.
pub const DEFAULT_PONG_WAIT: Duration = Duration::from_secs(10);

/// How many bytes of replies and pushes may wait to be received, unless
/// [`Client::set_max_queued_bytes`] says otherwise.
pub const DEFAULT_MAX_QUEUED_BYTES: usize = 16 << 20;

/// How many bytes of the requests in flight a client that connects again
/// keeps, to send them again. Past that, requests wait until replies have
/// been received.
const MAX_KEPT: usize = 16 << 20;

/// What a request in flight counts for against [`MAX_KEPT`], beyond the
/// message kept to send it again.
const KEPT_ENTRY: usize = 64;

/// The pause after the first attempt to connect again that fails. It
/// doubles after each one, up to [`MAX_REDIAL_PAUSE`].
const FIRST_REDIAL_PAUSE: Duration = Duration::from_millis(20);

/// The longest pause between attempts to connect again.
const MAX_REDIAL_PAUSE: Duration = Duration::from_secs(1);

/// Monotonic counter mixed into each client's backoff RNG seed so simultaneous
/// clients started in the same instant never pick identical jitter sequences.
static CLIENT_BACKOFF_SEQ: AtomicU64 = AtomicU64::new(1);

/// Per-client SplitMix64 generator used to apply full jitter `[0, pause]` to
/// reconnect backoff delays.
#[derive(Clone, Debug)]
struct BackoffRng {
    state: u64,
}

impl BackoffRng {
    fn from_os() -> BackoffRng {
        let seq = CLIENT_BACKOFF_SEQ.fetch_add(1, Ordering::Relaxed);
        // `RandomState::new()` draws OS entropy in std on Unix, matching
        // `group.rs`. Mixing in `seq` and `SystemTime` guarantees distinct
        // seeds even across concurrent client creation.
        let os_a = RandomState::new().hash_one(seq);
        let os_b = RandomState::new().hash_one(SystemTime::now());
        let seed = mix64(os_a ^ os_b.rotate_left(17) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        BackoffRng { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        mix64(self.state)
    }

    /// Returns a uniformly jittered duration in `[0, cap]` (full jitter).
    fn jitter(&mut self, cap: Duration) -> Duration {
        let nanos = cap.as_nanos();
        if nanos == 0 {
            return Duration::ZERO;
        }
        let span = u64::try_from(nanos).unwrap_or(u64::MAX);
        let pick = if span == u64::MAX {
            self.next_u64()
        } else {
            self.next_u64() % (span + 1)
        };
        Duration::from_nanos(pick)
    }
}

fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The size of the read buffer when nothing is being read ahead.
const READ_BUF: usize = 64 * 1024;

/// How long a write may wait for the server before the client looks at what
/// the server has sent in the meantime. It is short because a server that
/// has stopped taking requests is, as a rule, waiting for its replies to be
/// taken.
const STALL_TICK: Duration = Duration::from_millis(5);

/// Why the connection can no longer be used, or no longer be written to,
/// kept so that later calls can say so again.
#[derive(Clone, Debug)]
enum Failure {
    /// The protocol's own reason.
    Wire(ClientError),
    /// An error from the operating system, or one of the client's own, by
    /// kind and text.
    Other(io::ErrorKind, String),
}

impl Failure {
    fn from_io(error: &io::Error) -> Failure {
        Failure::Other(error.kind(), error.to_string())
    }

    fn to_error(&self) -> io::Error {
        match self {
            Failure::Wire(error) => wire_error(error.clone()),
            Failure::Other(kind, text) => io::Error::new(*kind, text.clone()),
        }
    }
}

/// How the server's side of the connection ended.
#[derive(Clone, Debug)]
enum ReadEnd {
    /// The server ended its side.
    Eof,
    /// Reading failed.
    Failed(Failure),
}

/// Underlying transport stream used by [`Client`]: TCP (plain or TLS) or, on
/// Unix, a local shared-memory ring pair.
enum ClientStream {
    Tcp(Stream),
    #[cfg(unix)]
    Shm(Box<ShmStream>),
}

impl ClientStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            ClientStream::Tcp(stream) => stream.read(buf),
            #[cfg(unix)]
            ClientStream::Shm(shm) => shm.read(buf),
        }
    }

    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            ClientStream::Tcp(stream) => stream.write(data),
            #[cfg(unix)]
            ClientStream::Shm(shm) => shm.write(data),
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        match self {
            ClientStream::Tcp(stream) => stream.finish(),
            #[cfg(unix)]
            ClientStream::Shm(shm) => shm.finish(),
        }
    }

    fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        match self {
            ClientStream::Tcp(stream) => stream.set_nonblocking(nonblocking),
            #[cfg(unix)]
            ClientStream::Shm(shm) => {
                shm.nonblocking = nonblocking;
                Ok(())
            }
        }
    }

    fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            ClientStream::Tcp(stream) => stream.socket().set_nodelay(nodelay),
            #[cfg(unix)]
            ClientStream::Shm(_) => Ok(()),
        }
    }

    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            ClientStream::Tcp(stream) => stream.socket().set_read_timeout(timeout),
            #[cfg(unix)]
            ClientStream::Shm(shm) => {
                shm.read_timeout = timeout;
                Ok(())
            }
        }
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            ClientStream::Tcp(stream) => stream.socket().set_write_timeout(timeout),
            #[cfg(unix)]
            ClientStream::Shm(shm) => {
                shm.write_timeout = timeout;
                Ok(())
            }
        }
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            ClientStream::Tcp(stream) => stream.socket().peer_addr(),
            #[cfg(unix)]
            ClientStream::Shm(_) => Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "shared-memory connection has no IP peer address",
            )),
        }
    }

    #[cfg(unix)]
    fn poll_fd(&self) -> Option<BorrowedFd<'_>> {
        match self {
            ClientStream::Tcp(stream) => stream.poll_fd(),
            ClientStream::Shm(_) => None,
        }
    }

    fn has_buffered_plaintext(&self) -> bool {
        match self {
            ClientStream::Tcp(stream) => stream.has_buffered_plaintext(),
            #[cfg(unix)]
            ClientStream::Shm(shm) => shm.rx_pos < shm.rx_buf.len(),
        }
    }
}

/// Blocking byte-stream wrapper over a client-side shared-memory ring pair.
#[cfg(unix)]
struct ShmStream {
    tx: ShmSender,
    rx: ShmReceiver,
    wake: Option<ShmLinkWake>,
    /// Staging buffer for one inbound ring frame; unread slice is `rx_buf[rx_pos..]`.
    rx_buf: Vec<u8>,
    rx_pos: usize,
    /// Cumulative inbound bytes drained since the last outbound write; once it
    /// reaches a quarter of `rx.capacity()`, notify the server wake pipe so
    /// large multi-ring replies resume immediately.
    rx_credit_bytes: usize,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    nonblocking: bool,
    tx_closed: bool,
}

#[cfg(unix)]
impl Drop for ShmStream {
    fn drop(&mut self) {
        if !self.tx_closed {
            self.tx.close();
            self.tx_closed = true;
            if let Some(wake) = &self.wake {
                let _ = wake.notify();
            }
        }
    }
}

#[cfg(unix)]
impl ShmStream {
    /// Maximum consecutive zero-byte frames skipped per `read` call before
    /// treating the peer as misbehaving.
    const MAX_EMPTY_FRAMES: usize = 64;

    fn new(tx: ShmSender, rx: ShmReceiver, wake: Option<ShmLinkWake>) -> ShmStream {
        ShmStream {
            tx,
            rx,
            wake,
            rx_buf: Vec::new(),
            rx_pos: 0,
            rx_credit_bytes: 0,
            read_timeout: None,
            write_timeout: None,
            nonblocking: false,
            tx_closed: false,
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        if !self.tx_closed {
            self.tx.close();
            self.tx_closed = true;
            if let Some(wake) = &self.wake {
                let _ = wake.notify();
            }
        }
        Ok(())
    }

    fn take_staged(&mut self, dst: &mut [u8]) -> usize {
        let avail = self.rx_buf.len() - self.rx_pos;
        let take = dst.len().min(avail);
        dst[..take].copy_from_slice(&self.rx_buf[self.rx_pos..self.rx_pos + take]);
        self.rx_pos += take;
        if self.rx_pos == self.rx_buf.len() {
            self.rx_buf.clear();
            self.rx_pos = 0;
        }
        take
    }

    fn note_drained(&mut self, n: usize) {
        if self.wake.is_none() {
            return;
        }
        self.rx_credit_bytes = self.rx_credit_bytes.saturating_add(n);
        let threshold = (self.rx.capacity() / 4).max(1);
        if self.rx_credit_bytes >= threshold {
            self.rx_credit_bytes = 0;
            if let Some(wake) = &self.wake {
                let _ = wake.notify();
            }
        }
    }

    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.rx_pos < self.rx_buf.len() {
            return Ok(self.take_staged(dst));
        }
        let deadline = if self.nonblocking {
            None
        } else {
            self.read_timeout
                .and_then(|limit| Instant::now().checked_add(limit))
        };
        let mut empty_frames = 0usize;
        let mut spins = 0u32;
        loop {
            self.rx_pos = 0;
            match self.rx.try_read(&mut self.rx_buf) {
                Ok(ReadStatus::Frame) => {
                    let len = self.rx_buf.len();
                    if len == 0 {
                        empty_frames += 1;
                        if empty_frames >= Self::MAX_EMPTY_FRAMES {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "peer sent too many consecutive empty shared-memory frames",
                            ));
                        }
                        continue;
                    }
                    self.note_drained(len);
                    return Ok(self.take_staged(dst));
                }
                Ok(ReadStatus::Closed) => return Ok(0),
                Err(err) => return Err(shm_to_io(err)),
                Ok(ReadStatus::Empty) => {}
            }
            if self.nonblocking {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "shared-memory ring is empty",
                ));
            }
            if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                return Err(timed_out("timed out waiting for the server"));
            }
            if let Some(wake) = &self.wake {
                // Drain before re-checking the ring to avoid missing a wake
                // published concurrently with the initial empty check above.
                let _ = wake.drain();
                self.rx_pos = 0;
                match self.rx.try_read(&mut self.rx_buf) {
                    Ok(ReadStatus::Frame) => {
                        let len = self.rx_buf.len();
                        if len == 0 {
                            empty_frames += 1;
                            if empty_frames >= Self::MAX_EMPTY_FRAMES {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "peer sent too many consecutive empty shared-memory frames",
                                ));
                            }
                            continue;
                        }
                        self.note_drained(len);
                        return Ok(self.take_staged(dst));
                    }
                    Ok(ReadStatus::Closed) => return Ok(0),
                    Err(err) => return Err(shm_to_io(err)),
                    Ok(ReadStatus::Empty) => {}
                }
                let wait = match deadline {
                    Some(dl) => dl.saturating_duration_since(Instant::now()),
                    None => SOCKET_WAIT_MOST,
                };
                if wait.is_zero() {
                    return Err(timed_out("timed out waiting for the server"));
                }
                match wake.wait(wait) {
                    Ok(_) => continue,
                    Err(err) if err.kind() == io::ErrorKind::BrokenPipe => {
                        // Peer closed its wake write end; drain any final frame
                        // already published before reporting clean EOF.
                        loop {
                            self.rx_pos = 0;
                            match self.rx.try_read(&mut self.rx_buf) {
                                Ok(ReadStatus::Frame) if self.rx_buf.is_empty() => {
                                    empty_frames += 1;
                                    if empty_frames >= Self::MAX_EMPTY_FRAMES {
                                        return Err(io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "peer sent too many consecutive empty shared-memory frames",
                                        ));
                                    }
                                }
                                Ok(ReadStatus::Frame) => return Ok(self.take_staged(dst)),
                                Ok(ReadStatus::Closed | ReadStatus::Empty) => return Ok(0),
                                Err(e) => return Err(shm_to_io(e)),
                            }
                        }
                    }
                    Err(err) => return Err(err),
                }
            } else {
                spins = spins.saturating_add(1);
                if spins <= 1024 {
                    std::hint::spin_loop();
                } else {
                    thread::yield_now();
                }
            }
        }
    }

    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if self.tx_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "shared-memory ring is closed",
            ));
        }
        let max_frame = self.tx.max_frame();
        let deadline = if self.nonblocking {
            None
        } else {
            self.write_timeout
                .and_then(|limit| Instant::now().checked_add(limit))
        };
        let mut written = 0usize;
        let mut spins = 0u32;
        while written < data.len() {
            let chunk = (data.len() - written).min(max_frame);
            match self.tx.try_write(&data[written..written + chunk]) {
                Ok(true) => {
                    written += chunk;
                    self.rx_credit_bytes = 0;
                    spins = 0;
                }
                Ok(false) => {
                    if written > 0 {
                        break;
                    }
                    if (spins == 0 || spins > 64)
                        && let Some(wake) = &self.wake
                        && let Err(err) = wake.notify()
                        && err.kind() == io::ErrorKind::BrokenPipe
                    {
                        return Err(err);
                    }
                    if self.nonblocking {
                        return Err(io::Error::new(
                            io::ErrorKind::WouldBlock,
                            "shared-memory outbound ring is full",
                        ));
                    }
                    let wait_cap = match deadline {
                        Some(dl) => {
                            let rem = dl.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                return Err(timed_out("timed out sending to the server"));
                            }
                            rem.min(Duration::from_micros(50))
                        }
                        None => Duration::from_micros(50),
                    };
                    spins = spins.saturating_add(1);
                    if spins <= 64 {
                        std::hint::spin_loop();
                    } else {
                        thread::sleep(wait_cap);
                    }
                }
                Err(err) => {
                    if written > 0 {
                        break;
                    }
                    return Err(shm_to_io(err));
                }
            }
        }
        if written > 0
            && let Some(wake) = &self.wake
        {
            let _ = wake.notify();
        }
        Ok(written)
    }
}

#[cfg(unix)]
fn shm_to_io(err: ShmError) -> io::Error {
    match err {
        ShmError::Io(io_err) => io_err,
        ShmError::Permissions(why) => io::Error::new(io::ErrorKind::PermissionDenied, why),
        ShmError::Protocol(why) => io::Error::new(io::ErrorKind::InvalidData, why),
        ShmError::FrameTooLarge { .. } => {
            io::Error::new(io::ErrorKind::InvalidInput, err.to_string())
        }
        ShmError::Closed => io::Error::new(io::ErrorKind::BrokenPipe, err.to_string()),
    }
}

/// Where the connection was made, to make it again.
enum Dial {
    /// A plain connection to this address.
    Plain(SocketAddr),
    /// A connection under TLS to this address, with the name the server's
    /// certificate is checked against and the TLS settings.
    #[cfg(feature = "tls")]
    Tls {
        addr: SocketAddr,
        name: rustls::pki_types::ServerName<'static>,
        settings: Arc<tls::Settings>,
    },
    /// A local Unix-socket shared-memory connection.
    #[cfg(unix)]
    Shm {
        path: PathBuf,
        wake: ShmWakeMode,
        peer_uid: PeerUidRule,
    },
}

/// Maximum retries on `NotCaughtUp` for a blocking call when no read timeout
/// cuts the wait short earlier.
const MAX_NOT_CAUGHT_UP_RETRIES: usize = 8;

/// A subscription in place, kept to make it again.
struct Sub {
    message: Box<Message>,
    /// Tracks the mark of the last push it had, or where it began, and the
    /// run that answered it.
    follow: Follow,
    /// Last incarnation reported for this subscription's mark, sent back in
    /// `after_incarnation` when reconnecting on a promise-capable connection.
    incarnation: Option<u32>,
}

/// What a client that connects again keeps of what is in flight.
struct Again {
    /// How long after the connection was lost the client goes on trying to
    /// make it again.
    within: Duration,
    /// The requests in flight, each with its message if it may be sent
    /// again.
    open: BTreeMap<RequestId, Option<Box<Message>>>,
    /// The subscriptions in place.
    subs: BTreeMap<RequestId, Sub>,
    /// The subscriptions with an unsubscribe in flight.
    ending: BTreeSet<RequestId>,
    /// The subscriptions made again whose `Subscribed` has not come.
    resuming: BTreeSet<RequestId>,
    /// What `open` and `ending` count for against [`MAX_KEPT`].
    bytes: usize,
    /// When the connection was lost, until an answer comes on a new one.
    since: Option<Instant>,
    /// Why it was lost.
    why: Arc<str>,
    /// What is still to be sent again on a new connection, in order.
    backlog: VecDeque<RequestId>,
    /// Per-client RNG for full-jitter reconnect backoff.
    rng: BackoffRng,
    /// Current exponential backoff ceiling, reset after a successful adopt.
    pause: Duration,
    /// Whether to wait a jittered `[0, FIRST_REDIAL_PAUSE]` delay before the
    /// first redial attempt following a `GOAWAY`.
    initial_delay_pending: bool,
}

impl Again {
    fn new(within: Duration) -> Again {
        Again {
            within,
            open: BTreeMap::new(),
            subs: BTreeMap::new(),
            ending: BTreeSet::new(),
            resuming: BTreeSet::new(),
            bytes: 0,
            since: None,
            why: Arc::from(""),
            backlog: VecDeque::new(),
            rng: BackoffRng::from_os(),
            pause: FIRST_REDIAL_PAUSE,
            initial_delay_pending: false,
        }
    }

    /// What a request in flight counts for against [`MAX_KEPT`], with the
    /// message if it is kept to be sent again.
    fn cost(kept: Option<&Message>) -> usize {
        KEPT_ENTRY
            + kept.map_or(0, |message| {
                let mark = usize::from(message.after.as_ref().is_some_and(After::is_mark))
                    * std::mem::size_of::<Mark>();
                std::mem::size_of::<Message>()
                    + mark
                    + message.name.len()
                    + message.key.len()
                    + message.payload.len()
                    + message.credential.len()
            })
    }

    /// Whether `n` more requests can be kept.
    fn has_room(&self, n: usize) -> bool {
        self.bytes.saturating_add(n.saturating_mul(KEPT_ENTRY)) <= MAX_KEPT
    }

    /// Notes a request that has been queued, under the id it was given. A
    /// query, a command with an idempotency key and a subscribe are kept to
    /// be sent again, as far as there is room; a subscribe always is.
    fn sent(&mut self, message: Message) {
        let request = message.request;
        if message.kind == Kind::Unsubscribe {
            if self.ending.insert(request) {
                self.bytes += KEPT_ENTRY;
            }
            return;
        }
        let full = Again::cost(Some(&message));
        let keep = message.kind == Kind::Subscribe
            || (native_safe_to_repeat(&message) && self.bytes + full <= MAX_KEPT);
        let kept = keep.then(|| Box::new(message));
        self.bytes += Again::cost(kept.as_deref());
        if let Some(old) = self.open.insert(request, kept) {
            self.bytes = self.bytes.saturating_sub(Again::cost(old.as_deref()));
        }
    }

    /// Notes a request that has been queued and may not be sent again.
    fn sent_blind(&mut self, request: RequestId) {
        self.bytes += KEPT_ENTRY;
        if let Some(old) = self.open.insert(request, None) {
            self.bytes = self.bytes.saturating_sub(Again::cost(old.as_deref()));
        }
    }

    /// Notes what came from the server for a request, and returns whether
    /// it is for the caller. The `Subscribed` that answers a subscription
    /// made again is for the caller too: it carries the mark resumed after.
    fn note(&mut self, outbound: &Outbound) -> bool {
        // An answer has come on the connection made again.
        self.since = None;
        let request = outbound.request;
        match &outbound.reply {
            Reply::Subscribed { mark } => {
                let inc = outbound.promised.map(|p| p.incarnation);
                if self.resuming.remove(&request) {
                    if let Some(sub) = self.subs.get_mut(&request) {
                        sub.follow.subscribed(*mark);
                        if inc.is_some() {
                            sub.incarnation = inc;
                        }
                    }
                    return true;
                }
                if let Some(kept) = self.open.remove(&request) {
                    self.bytes = self.bytes.saturating_sub(Again::cost(kept.as_deref()));
                    if let Some(message) = kept {
                        let mut follow = match message.after_mark() {
                            Some(asked) => Follow::from_mark(asked),
                            None => Follow::new(),
                        };
                        follow.subscribed(*mark);
                        let incarnation = inc.or(message.after_incarnation);
                        self.subs.insert(
                            request,
                            Sub {
                                message,
                                follow,
                                incarnation,
                            },
                        );
                    }
                }
            }
            Reply::Push { place, .. } => {
                if let Some(sub) = self.subs.get_mut(&request) {
                    sub.follow.push(*place);
                    if let Some(promised) = outbound.promised {
                        sub.incarnation = Some(promised.incarnation);
                    }
                }
            }
            _ => self.forget(request),
        }
        true
    }

    /// Forgets a request that has had its final answer.
    fn forget(&mut self, request: RequestId) {
        if let Some(kept) = self.open.remove(&request) {
            self.bytes = self.bytes.saturating_sub(Again::cost(kept.as_deref()));
        }
        if self.ending.remove(&request) {
            self.bytes = self.bytes.saturating_sub(KEPT_ENTRY);
        }
        self.subs.remove(&request);
        self.resuming.remove(&request);
    }
}

/// A blocking connection to a zero-rs server over TCP, plain or under TLS.
///
/// See the [crate documentation](crate) for how the calls fit together and
/// what the errors mean.
pub struct Client {
    stream: ClientStream,
    codec: ClientCodec,
    /// What arrived while a call was waiting for something else.
    inbox: Inbox,
    autoflush: bool,
    /// Bytes from the server that have not been decoded yet, from `rpos` to
    /// `rlen`.
    rbuf: Vec<u8>,
    rpos: usize,
    rlen: usize,
    max_read_ahead: usize,
    /// The server's side has ended. This is reported once everything read
    /// before it has been taken.
    read_end: Option<ReadEnd>,
    /// Nothing more can be sent, and why.
    write_end: Option<Failure>,
    /// The connection is over, and why.
    failed: Option<Failure>,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    keepalive: Option<Duration>,
    /// What the socket's own read timeout is set to at the moment.
    socket_read_timeout: Option<Duration>,
    /// When the client last sent something.
    last_sent: Instant,
    /// When something last came from the server.
    last_heard: Instant,
    /// How long the client waits for anything from the server once a ping
    /// has fallen due. `None` takes the server to be there however long it
    /// is silent.
    pong_wait: Option<Duration>,
    /// When a ping fell due, if nothing has come from the server since.
    ping_due: Option<Instant>,
    /// A ping to show that the client is there has been queued: once it has
    /// been sent, a ping has fallen due.
    ping_queued: bool,
    last_request: RequestId,
    pings: u64,
    /// Where the connection was made, if that is known.
    dial: Option<Dial>,
    config: ClientConfig,
    credential: Bytes,
    /// What is kept to connect again, when the client does.
    again: Option<Box<Again>>,
    /// The connection was lost and has not been made again yet.
    down: bool,
    /// This side of the connection was ended on purpose.
    finished: bool,
    /// The body of the ping a call waits for the answer to.
    awaiting_pong: Option<[u8; 8]>,
    /// What came on a connection that was lost, and the client's own word
    /// for the requests on it that may not be sent again, to hand out
    /// before anything else. It counts against the limits of the inbox.
    replay: Replay,
    /// The requests the client has said, in `replay`, it may not send
    /// again.
    lost: BTreeSet<RequestId>,
    /// Kept `Replicated` answers and incarnation-change loss tracking.
    promises: PromiseState,
    /// Partition this client attached to, so reconnected sockets send `ATTACH`
    /// and wait for `ATTACHED` before re-sending requests or resuming
    /// subscriptions.
    attach_to: Option<PartitionId>,
    /// Fleet identity pinned from the server's hello or [`Client::with_cluster`],
    /// verified on every reconnect.
    pinned_cluster: Option<u64>,
}

impl fmt::Debug for Client {
    /// Shows where the connection goes and how much it holds, not the bytes
    /// themselves.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("peer", &self.stream.peer_addr().ok())
            .field("attached", &self.codec.attached_partition())
            .field("last_request", &self.last_request)
            .field("unsent", &self.codec.output().len())
            .field("waiting", &self.inbox.len())
            .field("over", &self.failed)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// Connects to a server and sends the protocol's opening bytes.
    pub fn connect(addr: impl ToSocketAddrs) -> io::Result<Client> {
        Client::from_stream(TcpStream::connect(addr)?, ClientConfig::default())
    }

    /// Connects to a server and sends the protocol's opening bytes, giving
    /// up with [`io::ErrorKind::TimedOut`] if connecting and the server's
    /// answer to the hello together take longer than `timeout`.
    pub fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<Client> {
        // A timeout too long for the clock to count to has no deadline.
        let deadline = Instant::now().checked_add(timeout);
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        let hello_wait = deadline.map_or(timeout, left_until);
        Client::plain(stream, ClientConfig::default(), hello_wait)
    }

    /// Makes a client of a connection that is already open: sends the
    /// protocol's opening bytes, the preface and the client's hello
    /// ([`ClientHello`](zr_wire::frame::ClientHello)), and waits for the
    /// server's answer, its own hello or, from a server of protocol version
    /// 1, the hello's echo. The answer says which version the two speak
    /// ([`version`](Client::version)) and which limits the server keeps,
    /// and the client from then on sends nothing those limits refuse.
    ///
    /// Waiting for the answer gives up with [`io::ErrorKind::TimedOut`]
    /// after ten seconds, or, for a client made by
    /// [`connect_timeout`](Client::connect_timeout), once what is left of
    /// that timeout has passed.
    ///
    /// The frame limits in `config` are the most the client sends or takes;
    /// the server's own, once it has said them, can only lower what it
    /// sends. The client takes charge of the stream's settings: it turns
    /// `TCP_NODELAY` on and sets the stream's timeouts as it needs them.
    pub fn from_stream(stream: TcpStream, config: ClientConfig) -> io::Result<Client> {
        Client::plain(stream, config, HELLO_WAIT)
    }

    /// Makes a client of a plain connection that is already open, waiting
    /// for the answer to its hello for `hello_wait` at the most.
    pub(crate) fn plain(
        stream: TcpStream,
        config: ClientConfig,
        hello_wait: Duration,
    ) -> io::Result<Client> {
        let dial = stream.peer_addr().ok().map(Dial::Plain);
        Client::over(
            ClientStream::Tcp(Stream::Plain(stream)),
            config,
            hello_wait,
            dial,
        )
    }

    /// Connects to a local server over a Unix-domain shared-memory socket
    /// (`ZRSHMHS1`) and completes the native protocol hello handshake.
    ///
    /// Uses default [`ClientConfig`], hardened split-pipe wakeups
    /// ([`ShmWakeMode::Enabled`]), and [`PeerUidRule::SameAsOwner`].
    #[cfg(unix)]
    pub fn connect_shm(path: impl AsRef<Path>) -> io::Result<Client> {
        Client::connect_shm_configured(
            path,
            ClientConfig::default(),
            ShmWakeMode::Enabled,
            PeerUidRule::SameAsOwner,
            HELLO_WAIT,
        )
    }

    /// Connects to a local server over shared memory with explicit native
    /// protocol [`ClientConfig`].
    #[cfg(unix)]
    pub fn connect_shm_with(path: impl AsRef<Path>, config: ClientConfig) -> io::Result<Client> {
        Client::connect_shm_configured(
            path,
            config,
            ShmWakeMode::Enabled,
            PeerUidRule::SameAsOwner,
            HELLO_WAIT,
        )
    }

    /// Connects to a local server over shared memory, giving up with
    /// [`io::ErrorKind::TimedOut`] if the handshake and protocol hello
    /// together take longer than `timeout`.
    #[cfg(unix)]
    pub fn connect_shm_timeout(path: impl AsRef<Path>, timeout: Duration) -> io::Result<Client> {
        Client::connect_shm_configured(
            path,
            ClientConfig::default(),
            ShmWakeMode::Enabled,
            PeerUidRule::SameAsOwner,
            timeout,
        )
    }

    /// Connects to a local server over shared memory with explicit protocol
    /// settings, wakeup mode, peer UID policy, and handshake/hello timeout.
    #[cfg(unix)]
    pub fn connect_shm_configured(
        path: impl AsRef<Path>,
        config: ClientConfig,
        wake: ShmWakeMode,
        peer_uid: PeerUidRule,
        timeout: Duration,
    ) -> io::Result<Client> {
        let path = path.as_ref();
        let deadline = Instant::now().checked_add(timeout);
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(timed_out("timed out during shared-memory handshake"));
        }
        let sock = UnixStream::connect(path)?;
        let hs_wait = match deadline {
            Some(dl) => {
                if Instant::now() >= dl {
                    return Err(timed_out("timed out during shared-memory handshake"));
                }
                Some(left_until(dl).min(SOCKET_WAIT_MOST))
            }
            None => None,
        };
        sock.set_read_timeout(hs_wait)?;
        sock.set_write_timeout(hs_wait)?;
        let raw_cfg = ShmRawClientConfig {
            wake,
            peer_uid,
            ..ShmRawClientConfig::default()
        };
        let raw = connect_shm_raw(&sock, &raw_cfg).map_err(|err| {
            let io_err = shm_to_io(err);
            if deadline.is_some() && is_timeout(&io_err) {
                timed_out("timed out during shared-memory handshake")
            } else {
                io_err
            }
        })?;
        drop(sock);
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(timed_out("timed out during shared-memory handshake"));
        }
        let (tx, rx) = raw.mapping.split();
        let stream = ClientStream::Shm(Box::new(ShmStream::new(tx, rx, raw.wake)));
        let hello_wait = deadline.map_or(timeout, left_until);
        let dial = Some(Dial::Shm {
            path: path.to_path_buf(),
            wake,
            peer_uid,
        });
        Client::over(stream, config, hello_wait, dial)
    }

    /// Connects to a server over TLS and sends the protocol's opening bytes.
    ///
    /// The server has to present a certificate that chains to one of `roots`
    /// and is valid for `server_name`, a DNS name or an IP address, and has
    /// to agree to the native protocol, which the client asks for by ALPN as
    /// `zr1`. If it does not, the connection is given up before anything
    /// else is sent, and the error, of the kind
    /// [`io::ErrorKind::InvalidData`], carries the [`rustls::Error`] that
    /// says why. There is no way to connect without these checks.
    ///
    /// The handshake waits for the server as long as it takes:
    /// [`connect_tls_timeout`](Client::connect_tls_timeout) sets a limit.
    ///
    /// ```no_run
    /// use zero_rs_client::rustls::RootCertStore;
    /// use zero_rs_client::rustls::pki_types::CertificateDer;
    /// use zero_rs_client::rustls::pki_types::pem::PemObject;
    /// use zero_rs_client::{Client, Reply};
    ///
    /// fn main() -> std::io::Result<()> {
    ///     let mut roots = RootCertStore::empty();
    ///     for cert in CertificateDer::pem_file_iter("ca.pem").map_err(std::io::Error::other)? {
    ///         roots
    ///             .add(cert.map_err(std::io::Error::other)?)
    ///             .map_err(std::io::Error::other)?;
    ///     }
    ///     let mut client = Client::connect_tls("ledger.example:8443", "ledger.example", roots)?;
    ///     client.set_credential("a token nobody on the way can read");
    ///     if let Reply::Answer { body, .. } = client.query("balance", "account-7", "")? {
    ///         println!("{body:?}");
    ///     }
    ///     Ok(())
    /// }
    /// ```
    #[cfg(feature = "tls")]
    pub fn connect_tls(
        addr: impl ToSocketAddrs,
        server_name: &str,
        roots: rustls::RootCertStore,
    ) -> io::Result<Client> {
        let name = tls::server_name(server_name)?;
        let settings = tls::settings(roots, zr_wire::ALPN)?;
        let stream = TcpStream::connect(addr)?;
        Client::over_tls(stream, name, settings, ClientConfig::default(), None)
    }

    /// Connects to a server over TLS as
    /// [`connect_tls`](Client::connect_tls) does, giving up with
    /// [`io::ErrorKind::TimedOut`] if the connection and its handshake
    /// together take longer than `timeout`.
    #[cfg(feature = "tls")]
    pub fn connect_tls_timeout(
        addr: &SocketAddr,
        server_name: &str,
        roots: rustls::RootCertStore,
        timeout: Duration,
    ) -> io::Result<Client> {
        let name = tls::server_name(server_name)?;
        let settings = tls::settings(roots, zr_wire::ALPN)?;
        let deadline = Instant::now().checked_add(timeout);
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        let config = ClientConfig::default();
        Client::over_tls(stream, name, settings, config, deadline)
    }

    /// Makes a client of a connection that is already open, by running the
    /// TLS handshake on it as [`connect_tls`](Client::connect_tls) does and
    /// then sending the protocol's opening bytes, as
    /// [`from_stream`](Client::from_stream) does.
    ///
    /// The handshake gives up with [`io::ErrorKind::TimedOut`] after
    /// `handshake_timeout`, and waits as long as it takes if there is none.
    #[cfg(feature = "tls")]
    pub fn from_stream_tls(
        stream: TcpStream,
        server_name: &str,
        roots: rustls::RootCertStore,
        config: ClientConfig,
        handshake_timeout: Option<Duration>,
    ) -> io::Result<Client> {
        let name = tls::server_name(server_name)?;
        let settings = tls::settings(roots, zr_wire::ALPN)?;
        let deadline = handshake_timeout.and_then(|timeout| Instant::now().checked_add(timeout));
        Client::over_tls(stream, name, settings, config, deadline)
    }

    /// Connects to a server over TLS as [`connect_tls`](Client::connect_tls)
    /// does, sharing `cache` across connections so reconnects resume via
    /// 256-bit PSK + `X25519` without offering `X25519MLKEM768` (automatically
    /// falling back to a full `X25519MLKEM768` handshake if the server rejects
    /// the ticket).
    #[cfg(feature = "tls")]
    pub fn connect_tls_with_cache(
        addr: impl ToSocketAddrs,
        server_name: &str,
        roots: rustls::RootCertStore,
        cache: &TlsSessionCache,
    ) -> io::Result<Client> {
        let name = tls::server_name(server_name)?;
        let settings = tls::settings_with_cache(roots, zr_wire::ALPN, cache.clone())?;
        let stream = TcpStream::connect(addr)?;
        Client::over_tls(stream, name, settings, ClientConfig::default(), None)
    }

    /// Connects to a server over TLS with `timeout` and shared [`TlsSessionCache`],
    /// as [`connect_tls_timeout`](Client::connect_tls_timeout) and
    /// [`connect_tls_with_cache`](Client::connect_tls_with_cache) do.
    #[cfg(feature = "tls")]
    pub fn connect_tls_timeout_with_cache(
        addr: &SocketAddr,
        server_name: &str,
        roots: rustls::RootCertStore,
        cache: &TlsSessionCache,
        timeout: Duration,
    ) -> io::Result<Client> {
        let name = tls::server_name(server_name)?;
        let settings = tls::settings_with_cache(roots, zr_wire::ALPN, cache.clone())?;
        let deadline = Instant::now().checked_add(timeout);
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        Client::over_tls(stream, name, settings, ClientConfig::default(), deadline)
    }

    /// Returns this client's [`TlsSessionCache`] when connected over TLS, so
    /// subsequent [`Client::connect_tls_with_cache`] calls can resume its
    /// cached 256-bit PSK tickets.
    #[cfg(feature = "tls")]
    pub fn tls_session_cache(&self) -> Option<TlsSessionCache> {
        match &self.dial {
            Some(Dial::Tls { settings, .. }) => settings.cache(),
            _ => None,
        }
    }

    /// Returns `Some(true)` if this TLS connection resumed a cached session,
    /// `Some(false)` if it performed a full handshake, or `None` on plain TCP
    /// and shared-memory connections.
    #[cfg(feature = "tls")]
    pub fn tls_resumed(&self) -> Option<bool> {
        match &self.stream {
            ClientStream::Tcp(s) => s.tls_resumed(),
            #[cfg(unix)]
            ClientStream::Shm(_) => None,
        }
    }

    /// Returns the TLS key-exchange [`rustls::NamedGroup`] negotiated by the
    /// current connection's handshake (for example `X25519MLKEM768` on initial
    /// hybrid PQ handshakes or `X25519` on PSK-DHE resumptions), or `None` on
    /// non-TLS connections.
    #[cfg(feature = "tls")]
    pub fn tls_negotiated_kx_group(&self) -> Option<rustls::NamedGroup> {
        match &self.stream {
            ClientStream::Tcp(s) => s.tls_negotiated_kx_group(),
            #[cfg(unix)]
            ClientStream::Shm(_) => None,
        }
    }

    /// Runs the TLS handshake on `stream`, until `deadline` at the latest,
    /// and makes a client of the result.
    #[cfg(feature = "tls")]
    pub(crate) fn over_tls(
        stream: TcpStream,
        name: rustls::pki_types::ServerName<'static>,
        settings: Arc<tls::Settings>,
        config: ClientConfig,
        deadline: Option<Instant>,
    ) -> io::Result<Client> {
        let peer_addr = stream.peer_addr().ok();
        let dial = peer_addr.map(|addr| Dial::Tls {
            addr,
            name: name.clone(),
            settings: Arc::clone(&settings),
        });
        let stream =
            tls::TlsStream::connect_with_fallback(stream, peer_addr, name, settings, deadline)?;
        // What is left of the time the handshake had is what the hello has.
        let hello_wait = deadline.map_or(HELLO_WAIT, left_until);
        Client::over(
            ClientStream::Tcp(Stream::Tls(Box::new(stream))),
            config,
            hello_wait,
            dial,
        )
    }

    /// Makes a client of a stream, sends the protocol's opening bytes and
    /// waits, for `hello_wait` at the most, for the server's answer to the
    /// hello. `dial` says how to make the connection again.
    fn over(
        mut stream: ClientStream,
        config: ClientConfig,
        hello_wait: Duration,
        dial: Option<Dial>,
    ) -> io::Result<Client> {
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(None)?;
        stream.set_write_timeout(Some(STALL_TICK))?;
        let mut client = Client {
            stream,
            codec: ClientCodec::asking(
                config.clone(),
                zr_wire::frame::CAP_PROMISE | zr_wire::frame::CAP_AFFINE,
            ),
            inbox: Inbox::new(DEFAULT_MAX_QUEUED),
            autoflush: true,
            rbuf: vec![0; READ_BUF],
            rpos: 0,
            rlen: 0,
            max_read_ahead: DEFAULT_MAX_READ_AHEAD,
            read_end: None,
            write_end: None,
            failed: None,
            read_timeout: None,
            write_timeout: None,
            keepalive: Some(DEFAULT_KEEPALIVE),
            socket_read_timeout: None,
            last_sent: Instant::now(),
            last_heard: Instant::now(),
            pong_wait: Some(DEFAULT_PONG_WAIT),
            ping_due: None,
            ping_queued: false,
            last_request: 0,
            pings: 0,
            dial,
            config,
            credential: Bytes::new(),
            again: None,
            down: false,
            finished: false,
            awaiting_pong: None,
            replay: Replay::default(),
            lost: BTreeSet::new(),
            promises: PromiseState::default(),
            attach_to: None,
            pinned_cluster: None,
        };
        client.inbox.set_max_bytes(DEFAULT_MAX_QUEUED_BYTES);
        client.codec.hello().map_err(wire_error)?;
        // A server gives a new connection only a short time to say what it
        // speaks.
        client.flush()?;
        client.read_timeout = Some(hello_wait);
        let answered = client.hello_answer();
        client.read_timeout = None;
        answered?;
        client.pinned_cluster = client.cluster_id();
        Ok(client)
    }

    /// Reads until the server has answered the hello. What comes before the
    /// answer, which a server does not send, is kept for `recv`.
    fn hello_answer(&mut self) -> io::Result<()> {
        let started = Instant::now();
        while self.codec.awaiting_hello() {
            // The answer may come in the same bytes as what follows it, which
            // is for the calls that follow: an error there is kept for them
            // to report, as it would be had it come later.
            let event = match self.next_event() {
                Ok(event) => event,
                Err(_) if !self.codec.awaiting_hello() => return Ok(()),
                Err(error) => return Err(error),
            };
            match event {
                Some(WireEvent::GoAway { code, detail }) => {
                    let error = self.wire_failure(ClientError::GoneAway { code, detail });
                    if self.codec.awaiting_hello() {
                        return Err(error);
                    }
                }
                Some(WireEvent::Outbound(outbound)) => {
                    if self.inbox.is_full() {
                        return Err(self.queue_full());
                    }
                    self.inbox.push(outbound);
                }
                Some(_) => {}
                // The answer itself is no event: it may have been taken
                // just now.
                None if self.codec.awaiting_hello() => self.fill(started)?,
                None => {}
            }
        }
        Ok(())
    }

    /// The keepalive interval in use: the one set, held under the idle
    /// timeout of the server ([`keepalive_within`]).
    fn keepalive(&self) -> Option<Duration> {
        let idle_ms = self
            .codec
            .server_hello()
            .and_then(|hello| hello.idle_timeout_ms);
        keepalive_within(self.keepalive, idle_ms)
    }

    /// The protocol version this client and its server both speak: the
    /// lower of their two. A server of protocol version 1, which does not
    /// answer the hello with its own, speaks 1.
    pub fn version(&self) -> u8 {
        self.codec.version()
    }

    /// The server's hello frame when the connection completed protocol version
    /// 2+ negotiation.
    pub(crate) fn server_hello(&self) -> Option<&zr_wire::frame::ServerHello> {
        self.codec.server_hello()
    }

    /// The non-zero fleet `cluster_id` announced in the server's hello, or
    /// `None` on standalone, unformatted, or protocol version 1 servers.
    pub fn cluster_id(&self) -> Option<u64> {
        self.codec.server_hello().and_then(|h| h.cluster_id)
    }

    /// Verifies that the connected server belongs to `cluster_id` and pins
    /// that fleet identity across reconnects.
    ///
    /// Fails with [`io::ErrorKind::InvalidInput`] if `cluster_id == 0`, or
    /// [`io::ErrorKind::PermissionDenied`] if the server's hello advertised a
    /// different `cluster_id` (or none).
    pub fn with_cluster(mut self, cluster_id: u64) -> io::Result<Client> {
        if cluster_id == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cluster_id pin must be non-zero",
            ));
        }
        let actual = self.cluster_id();
        if actual != Some(cluster_id) {
            return Err(cluster_mismatch_error(
                self.peer_addr().ok(),
                cluster_id,
                actual,
            ));
        }
        self.pinned_cluster = Some(cluster_id);
        Ok(self)
    }

    /// Whether both sides negotiated partition-affine attachment (`CAP_AFFINE`)
    /// on the active connection.
    pub fn supports_affine(&self) -> bool {
        self.codec.reads_affine()
    }

    /// The partition this connection is currently attached to, if [`attach`](Client::attach)
    /// succeeded on the active connection.
    pub fn attached_partition(&self) -> Option<PartitionId> {
        self.codec.attached_partition()
    }

    /// The active outbound frame limits enforced on this connection, tightened
    /// by the server's hello and (once attached) by the server's `ATTACHED`
    /// answer.
    pub fn limits(&self) -> &FrameLimits {
        self.codec.limits()
    }

    /// Sends an `ATTACH` frame requesting that the server hand this connection
    /// directly to `partition`'s serving thread, and waits for `ATTACHED` for
    /// at most [`HELLO_WAIT`] (or the client's shorter read timeout).
    ///
    /// Must be called after a hello that negotiated `CAP_AFFINE` and before the
    /// first request on the connection.
    ///
    /// Both an accepted attachment (`attached.is_ok()`) and a server refusal
    /// (`attached.refusal.is_some()`) return `Ok(attached)`. When accepted, the
    /// connection adopts the tightened attached frame limits (at most 64 KiB
    /// frames, no blob frames) and remembers `partition` so that any subsequent
    /// reconnect completes `HELLO` and `ATTACH`/`ATTACHED` before re-sending
    /// requests or resuming subscriptions. When refused, the connection remains
    /// an ordinary edge connection with its hello limits.
    ///
    /// Returns an `Err` of kind [`io::ErrorKind::InvalidInput`] (without ending
    /// the connection) if the server did not advertise `CAP_AFFINE`, a request
    /// has already been queued, or `attach` was already called on this
    /// connection. Returns a connection or timeout error if the transport fails
    /// or `ATTACHED` does not arrive in time.
    pub fn attach(&mut self, partition: PartitionId) -> io::Result<Attached> {
        let wait = self.read_timeout.map_or(HELLO_WAIT, |t| t.min(HELLO_WAIT));
        self.attach_within(partition, wait)
    }

    /// Sends `ATTACH(partition)` and waits for `ATTACHED` for at most `wait`.
    fn attach_within(&mut self, partition: PartitionId, wait: Duration) -> io::Result<Attached> {
        if let Some(failure) = self.failed.as_ref().or(self.write_end.as_ref()) {
            return Err(failure.to_error());
        }
        if self.down {
            self.redial(self.deadline(Instant::now()))?;
        }
        self.codec
            .attach(partition)
            .map_err(|error| self.wire_failure(error))?;
        let started = Instant::now();
        let prev_read = self.read_timeout;
        self.read_timeout = Some(wait);
        let answered = self.attach_answer(started);
        self.read_timeout = prev_read;
        if let Err(error) = answered {
            // Once ATTACH was queued, the wire protocol forbids sending any
            // other frame until ATTACHED arrives; do not leave a half-attached
            // connection usable on timeout or I/O failure.
            if self.codec.awaiting_attach() && self.failed.is_none() {
                self.failed = Some(Failure::from_io(&error));
            }
            return Err(error);
        }
        let Some(&attached) = self.codec.attached() else {
            let error = io::Error::new(
                io::ErrorKind::InvalidData,
                "attach completed without an ATTACHED answer",
            );
            self.failed = Some(Failure::from_io(&error));
            return Err(error);
        };
        if attached.is_ok() {
            self.attach_to = Some(partition);
        }
        Ok(attached)
    }

    /// Flushes a queued `ATTACH` frame and reads until `ATTACHED` has been
    /// decoded (or the connection errors or times out).
    fn attach_answer(&mut self, started: Instant) -> io::Result<()> {
        while self.codec.awaiting_attach() {
            if !self.codec.output().is_empty() {
                if let Some(failure) = &self.write_end {
                    return Err(failure.to_error());
                }
                let _ = self.send_queued(Some(started))?;
            }
            let event = match self.next_event() {
                Ok(event) => event,
                Err(_) if !self.codec.awaiting_attach() => return Ok(()),
                Err(error) => return Err(error),
            };
            match event {
                Some(WireEvent::GoAway { code, detail }) => {
                    let error = self.wire_failure(ClientError::GoneAway { code, detail });
                    if self.codec.awaiting_attach() {
                        return Err(error);
                    }
                }
                Some(WireEvent::Outbound(outbound)) => {
                    if self.inbox.is_full() {
                        return Err(self.queue_full());
                    }
                    self.inbox.push(outbound);
                }
                Some(_) => {}
                None if self.codec.awaiting_attach() && self.codec.output().is_empty() => {
                    self.fill(started)?;
                }
                None => {}
            }
        }
        Ok(())
    }

    /// Chooses whether each request is sent as soon as it is queued, which
    /// is how a client starts out, or whether requests are gathered until
    /// [`flush`](Client::flush) is called, a call has to wait for the
    /// server, or the output buffer is full.
    pub fn set_autoflush(&mut self, on: bool) {
        self.autoflush = on;
    }

    /// Sets the credential, such as a bearer token, that every message from
    /// now on carries, unless the message brings its own, and that every
    /// blob request carries. An empty credential stamps nothing.
    pub fn set_credential(&mut self, credential: impl Into<Bytes>) {
        self.credential = credential.into();
        self.codec.set_credential(self.credential.clone());
    }

    /// Sets how long a call may wait for the server before it fails with
    /// [`io::ErrorKind::TimedOut`]. `None`, which is how a client starts
    /// out, waits for as long as it takes. Zero is not allowed.
    ///
    /// The limit is on a whole call that waits, such as
    /// [`recv`](Client::recv) or [`command`](Client::command), not on each
    /// read it makes. A call that times out leaves the connection as it
    /// was. A request it sent is still with the server, and its reply, when
    /// it comes, is returned by [`recv`](Client::recv): see
    /// [`last_request`](Client::last_request).
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = nonzero(timeout)?;
        Ok(())
    }

    /// Sets how long sending may go without the server taking anything
    /// before it fails with [`io::ErrorKind::TimedOut`]. `None`, which is
    /// how a client starts out, waits for as long as it takes. Zero is not
    /// allowed. Under TLS the server counts as taking something when it has
    /// taken a whole TLS record, which is up to 16 KiB.
    ///
    /// A flush that times out leaves the connection as it was: what was not
    /// sent stays queued, and the next flush goes on from there. In a call
    /// that waits for the server, such as [`recv`](Client::recv), the time
    /// starts again whenever the server sends something, and the read
    /// timeout limits the call as a whole.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        let timeout = nonzero(timeout)?;
        let tick = timeout.map_or(STALL_TICK, |limit| limit.min(STALL_TICK));
        self.stream.set_write_timeout(Some(tick))?;
        self.write_timeout = timeout;
        Ok(())
    }

    /// Sets how long the client lets pass without sending anything before
    /// it sends a ping to show the server it is still there. `None` sends no
    /// pings. Zero is not allowed, and less than a millisecond is taken to
    /// be a millisecond. A client starts out with [`DEFAULT_KEEPALIVE`].
    ///
    /// Pings are sent only while a call is waiting for the server, at the
    /// latest after twice the interval, and by
    /// [`keep_alive`](Client::keep_alive). When the interval is longer than
    /// the wait set by [`set_pong_wait`](Client::set_pong_wait), a call
    /// that starts on a connection that has been quiet both ways for the
    /// interval also sends one behind its request. Without pings there is
    /// no telling that the server has gone.
    ///
    /// The interval in use is held to a third of the idle timeout the
    /// server's hello gives, or of 60 seconds, a server's default, where it
    /// gives none, so that a ping sent as late as twice the interval still
    /// comes before the server closes the connection: 20 seconds at most
    /// for a server that does not say. It is never less than a millisecond.
    pub fn set_keepalive(&mut self, interval: Option<Duration>) -> io::Result<()> {
        self.keepalive = nonzero(interval)?.map(|interval| interval.max(MIN_KEEPALIVE));
        Ok(())
    }

    /// Sets how many replies and pushes may wait to be received. A client
    /// starts out with [`DEFAULT_MAX_QUEUED`]. The limit is never taken to
    /// be less than 1.
    ///
    /// The queue fills while a call waits for its own reply and other
    /// replies and pushes arrive first. When it is full, such a call fails
    /// with [`io::ErrorKind::WouldBlock`] and nothing is lost: what has not
    /// been taken stays on the connection until [`recv`](Client::recv) has
    /// made room.
    pub fn set_max_queued(&mut self, max: usize) {
        self.inbox.set_max(max);
    }

    /// Sets how many bytes of replies and pushes may wait to be received,
    /// as [`set_max_queued`](Client::set_max_queued) sets how many of them.
    /// A client starts out with [`DEFAULT_MAX_QUEUED_BYTES`]. The queue is
    /// full when either limit is reached.
    ///
    /// A reply or push counts for the bytes of its body, its topic or the
    /// text of its refusal, and 64 bytes more for itself. An empty queue
    /// takes one, however large, so a single reply larger than the limit
    /// can still be waited for.
    pub fn set_max_queued_bytes(&mut self, max: usize) {
        self.inbox.set_max_bytes(max);
    }

    /// Sets how long the client waits for the server once a ping has fallen
    /// due before it takes the server to be gone. `None` never does. Zero is
    /// not allowed. A client starts out with [`DEFAULT_PONG_WAIT`].
    ///
    /// A ping falls due when the client has sent nothing for the keepalive
    /// interval ([`set_keepalive`](Client::set_keepalive)), whether or not
    /// it could send one. If nothing at all comes from the server for this
    /// long after that, not the answer to the ping nor anything else, the
    /// server is taken to be gone, as when a network fails without a word
    /// and no socket is ever closed. A call waiting for the server then
    /// fails with [`ClientError::OutcomeUnknown`], of the kind
    /// [`io::ErrorKind::ConnectionAborted`], and the connection is over,
    /// unless [`set_reconnect`](Client::set_reconnect) has the client
    /// connect again. Without a keepalive interval no ping falls due.
    ///
    /// A server that holds as many requests as it takes at once still
    /// answers a ping, unless a request it has not taken is ahead of it: a
    /// client that keeps to the server's limit on requests in flight hears
    /// from it while it works on them. One that sends more than that is not
    /// answered until the server has answered enough of them to read on,
    /// and the wait should then be longer than the longest such request
    /// takes.
    pub fn set_pong_wait(&mut self, wait: Option<Duration>) -> io::Result<()> {
        self.pong_wait = nonzero(wait)?;
        if self.pong_wait.is_none() {
            self.ping_due = None;
        }
        Ok(())
    }

    /// Sets whether, and for how long, the client connects again when its
    /// connection is lost. `None`, which is how a client starts out, does
    /// not: the connection is then over, as the
    /// [crate documentation](crate#errors) says. Zero is not allowed.
    ///
    /// With `Some(within)`, a connection that is lost is made again, to the
    /// same address and, under TLS, with the same name and roots, for up to
    /// `within` from when it was lost. A connection is lost when the server
    /// closes it, says it is closing with a `GOAWAY` that does not refuse
    /// the client itself or what it sent, fails with an error from the
    /// operating system, or is silent for the wait after a ping fell due
    /// ([`set_pong_wait`](Client::set_pong_wait)). What was in flight on it:
    ///
    /// - A query, a command with an idempotency key and a subscribe are
    ///   sent again, under the same request id, and answered as they would
    ///   have been. A command with a key is carried out once, however often
    ///   it is sent. What is sent again carries the credential set at the
    ///   time it is sent again ([`set_credential`](Client::set_credential)),
    ///   not the one it first went with, so a credential renewed in the
    ///   meantime is the one the server sees.
    /// - A subscription in place is made again from after the mark of the
    ///   last push the client had, as [`subscribe_after`](Client::subscribe_after)
    ///   makes one. No push is missed and none is had twice, even within one
    ///   record.
    ///   - The server's second `Subscribed` is handed out, under the same
    ///     request id. It carries the mark the client resumed after, the
    ///     place of the last push it had, not the partition's position at the
    ///     reconnect. The pushes it missed come after it. A caller that keeps
    ///     its own [`Follow`] folds it in; one that ignores `Subscribed` is
    ///     not affected.
    ///   - If the server answers `Lagged` with no push since that `Subscribed`,
    ///     read the state.
    ///   - At a server that does not number pushes, the rest of the last push's
    ///     record comes again from its start.
    ///   - Signals are the exception: they are not in the log, so those sent
    ///     while the connection was down are not had at all.
    /// - An unsubscribe is answered `Unsubscribed` by the client itself:
    ///   the subscription is not made again. If its subscribe was in flight
    ///   too, that `Unsubscribed` is the one reply for the id, with no
    ///   `Subscribed` before it.
    /// - Anything else, a command without a key, a signal or a blob, may or
    ///   may not have been carried out and is not sent again. The call that
    ///   waits for it, or [`recv`](Client::recv) in its place, fails with
    ///   [`ClientError::OutcomeUnknown`] carrying its request id, of the
    ///   kind [`io::ErrorKind::ConnectionAborted`], and the client goes on.
    ///   So does a request that was queued and not yet sent.
    ///
    /// The connection is made again by the next call that needs it, or by
    /// [`keep_alive`](Client::keep_alive), and the call waits while it is.
    /// Each attempt has what is left of the time, and at most ten seconds,
    /// to connect, finish a TLS handshake and be answered; an attempt that
    /// fails for any reason, a certificate that is not accepted among them,
    /// is followed by another after a pause. A call with a read timeout
    /// gives up when that passes, with [`io::ErrorKind::TimedOut`], and the
    /// next call goes on trying. Once `within` has passed since the
    /// connection was lost with no answer on a new one, the call fails with
    /// [`ClientError::OutcomeUnknown`] with no request id, whose text says
    /// what the last attempt met, and the connection is over.
    ///
    /// What came on a connection that is lost is handed out in one order,
    /// whether the connection is made again or is over: every reply and
    /// push read from it, in the order it came, then the client's word for
    /// each request on it that may not be sent again, before anything read
    /// later. Once the connection is over, its error comes after all of
    /// that, from [`recv`](Client::recv) and [`Pipeline::recv`], and again
    /// on every call after it, as on a client that does not connect again.
    /// So it is too when the loss is one the client does not try to make
    /// good, such as a `GOAWAY` that refuses the client. A call that meets
    /// the end while it sends, or while it waits for its own reply, fails
    /// with the error at once, and what was kept, its own reply among it if
    /// that came, is still handed out by `recv` before the error comes
    /// again.
    ///
    /// The messages kept to be sent again count against a limit of 16 MiB.
    /// Past it, a query or a keyed command is kept as one that may not be
    /// sent again, and once even that has no room, sending fails with
    /// [`io::ErrorKind::WouldBlock`] until replies have been received. What
    /// a lost connection leaves to be handed out, the replies read from it
    /// and the client's word for each request it took, counts against the
    /// limits of [`set_max_queued`](Client::set_max_queued) and
    /// [`set_max_queued_bytes`](Client::set_max_queued_bytes) with what is
    /// waiting already: while the two together are at either limit,
    /// sending fails with [`io::ErrorKind::WouldBlock`] until some of it
    /// has been received.
    ///
    /// Connecting again is turned on before the first request is queued, or
    /// not at all, and only for a client that knows where it connected to:
    /// otherwise this fails with [`io::ErrorKind::InvalidInput`]. Turning it
    /// off is always allowed. A connection that is lost while it is off is
    /// over, with the error that ended it.
    pub fn set_reconnect(&mut self, within: Option<Duration>) -> io::Result<()> {
        let Some(within) = nonzero(within)? else {
            if self.down && self.failed.is_none() {
                let why = self
                    .again
                    .as_ref()
                    .map_or_else(String::new, |a| a.why.to_string());
                self.failed = Some(Failure::Wire(ClientError::OutcomeUnknown {
                    request: None,
                    why: format!("the connection was lost ({why}) and is not to be made again"),
                }));
            }
            self.again = None;
            return Ok(());
        };
        if self.last_request != 0 && self.again.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connecting again is turned on before the first request is queued",
            ));
        }
        if self.dial.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the address the connection was made to is not known",
            ));
        }
        match self.again.as_deref_mut() {
            Some(again) => again.within = within,
            None => self.again = Some(Box::new(Again::new(within))),
        }
        Ok(())
    }

    /// Keeps a connection that is not being used alive, and finds out
    /// whether the server is still there, without waiting for the server.
    /// A program that leaves a client unused for long calls it now and
    /// then, more often than the keepalive interval.
    ///
    /// It takes what the server has sent, keeping replies and pushes for
    /// [`recv`](Client::recv) as far as there is room, and sends a ping
    /// once the keepalive interval has passed with nothing sent. Once a ping
    /// has fallen due and nothing has come for the wait set by
    /// [`set_pong_wait`](Client::set_pong_wait), it fails with
    /// [`ClientError::OutcomeUnknown`], as a waiting call would.
    ///
    /// A client that connects again ([`set_reconnect`](Client::set_reconnect))
    /// makes a connection it has lost again here, and waits while it does.
    ///
    /// Returns whether a ping went out in this call. None does while
    /// something has been sent within the keepalive interval, while
    /// keepalive is off, or once this side of the connection has been ended.
    pub fn keep_alive(&mut self) -> io::Result<bool> {
        self.keep_alive_with(None)
    }

    /// Like [`Client::keep_alive`], enforcing a shared decode queue budget
    /// when `extra` carries `(items, bytes)` already queued elsewhere.
    pub(crate) fn keep_alive_with(&mut self, extra: Option<(usize, usize)>) -> io::Result<bool> {
        if let Some(failure) = &self.failed {
            return Err(failure.to_error());
        }
        let started = Instant::now();
        loop {
            if self.down {
                self.redial(self.deadline(started))?;
                if let Err(error) = self.send_queued(None) {
                    self.recover(error)?;
                    continue;
                }
            }
            match self.look_after_with(extra) {
                Ok(pinged) => return Ok(pinged),
                Err(error) => self.recover(error)?,
            }
        }
    }

    /// What [`keep_alive`](Client::keep_alive) does on a connection that
    /// is up. Returns whether a ping went out.
    fn look_after_with(&mut self, extra: Option<(usize, usize)>) -> io::Result<bool> {
        let overdue = self.pong_overdue();
        let room = self.read_ahead()?;
        self.take_arrived_with(extra)?;
        if self.rpos == self.rlen
            && self.codec.pending() == 0
            && let Some(error) = self.read_ended()
        {
            return Err(error);
        }
        if overdue && room && self.ping_due.is_some() {
            return Err(self.silent());
        }
        let quiet = |every: Duration| self.last_sent.elapsed() >= every;
        if self.write_end.is_none() && self.keepalive().is_some_and(quiet) {
            self.queue_ping()?;
            // A ping queued earlier, behind a request, goes out here too.
            // When the queue had no room for one, none goes out.
            let pinging = self.ping_queued;
            let sent = self.send_queued(None)?;
            return Ok(pinging && sent);
        }
        Ok(false)
    }

    /// Sets how many bytes the client may read ahead of the caller. A client
    /// starts out with [`DEFAULT_MAX_READ_AHEAD`]. The limit is never taken
    /// to be less than 64 KiB.
    ///
    /// The client reads ahead only while it cannot send because the server
    /// has stopped reading, which a server does while its replies are not
    /// taken. Taking them lets both sides go on.
    pub fn set_max_read_ahead(&mut self, max: usize) {
        self.max_read_ahead = max.max(READ_BUF);
    }

    /// Whether both sides negotiated promise framing (`CAP_PROMISE`) on the
    /// active connection.
    pub fn supports_promises(&self) -> bool {
        self.codec.capabilities() & zr_wire::frame::CAP_PROMISE != 0
    }

    /// Number of `Replicated` command replies and opt-in memory-point query
    /// answers currently kept waiting for durability confirmation.
    pub fn kept_answers(&self) -> usize {
        self.promises.kept_len()
    }

    /// Returns the next pending [`ClientEvent`] (such as [`ClientEvent::Lost`]),
    /// if any.
    pub fn poll_event(&mut self) -> Option<ClientEvent> {
        self.promises.poll_event()
    }

    /// Drains and returns all pending [`ClientEvent`] notices in order.
    pub fn take_events(&mut self) -> Vec<ClientEvent> {
        self.promises.take_events()
    }

    /// Queues a message with an explicit requested [`Promise`] (for commands)
    /// or read point (for queries and subscriptions), returning its request id.
    pub fn send_with(&mut self, mut message: Message, promise: Promise) -> io::Result<RequestId> {
        message.promise = Some(promise);
        self.send(message)
    }

    /// Queues a message and returns the request id it was given.
    ///
    /// The client chooses the id, whatever the message came with. The one
    /// exception is an unsubscribe, which keeps its id because that names
    /// the subscription to end. With autoflush on, the message is sent at
    /// once.
    ///
    /// An error means the message was not sent and will not be: either it
    /// was not queued, or the connection is over. If the message was queued
    /// but could not be sent just now, because a write timeout passed or
    /// replies have to be received first, the id is returned all the same
    /// and the message goes out with the next flush.
    pub fn send(&mut self, message: Message) -> io::Result<RequestId> {
        self.make_room()?;
        self.room_to_keep(1)?;
        let sample_key = (self.supports_promises()
            && self.promises.wants_sample_key(message.kind, &message.key))
        .then(|| message.key.clone());
        let kept = self.again.is_some().then(|| message.clone());
        let request = match self.codec.request(message) {
            Ok(request) => request,
            Err(error) => return Err(self.wire_failure(error)),
        };
        if let Some(key) = sample_key {
            self.promises.insert_sample_key(request, key);
        }
        if let (Some(again), Some(mut kept)) = (self.again.as_deref_mut(), kept) {
            kept.request = request;
            again.sent(kept);
        }
        self.queued(request)
    }

    /// Queues messages to go to the server together, in one frame, and
    /// gives each, in place, the request id it was given. With autoflush on,
    /// they are sent at once.
    ///
    /// The ids are chosen as [`send`](Client::send) chooses them, in order.
    /// The server answers each message on its own, as if it had come alone,
    /// and a message it refuses does not hold up the others. The credential
    /// from [`set_credential`](Client::set_credential) goes once with the
    /// batch, for the messages that bring none of their own.
    ///
    /// A batch holds 1 to 4096 messages unless the frame limits say
    /// otherwise, and goes whole or not at all: if it is empty or too large,
    /// nothing is queued and the error, of the kind
    /// [`io::ErrorKind::InvalidInput`], says why. Otherwise the errors are
    /// those of [`send`](Client::send).
    pub fn send_batch(&mut self, messages: &mut [Message]) -> io::Result<()> {
        self.make_room()?;
        self.room_to_keep(messages.len())?;
        let kept_after = (self.again.is_some() && !self.codec.reads_marks())
            .then(|| messages.iter().map(|m| m.after.clone()).collect::<Vec<_>>());
        if let Err(error) = self.codec.request_batch(messages) {
            return Err(self.wire_failure(error));
        }
        if self.supports_promises() {
            for message in messages.iter() {
                if self.promises.wants_sample_key(message.kind, &message.key) {
                    self.promises
                        .insert_sample_key(message.request, message.key.clone());
                }
            }
        }
        if let Some(again) = self.again.as_deref_mut() {
            for (idx, message) in messages.iter().enumerate() {
                let mut kept = message.clone();
                if let Some(orig) = &kept_after {
                    kept.after = orig[idx].clone();
                }
                again.sent(kept);
            }
        }
        let last = messages.last().map_or(self.last_request, |m| m.request);
        self.queued(last).map(|_| ())
    }

    /// Sends requests from now on without waiting for each answer, with at
    /// most `max_in_flight` of them unanswered at a time, and never less
    /// than one. See [`Pipeline`].
    pub fn pipeline(&mut self, max_in_flight: usize) -> Pipeline<'_> {
        let before = self.inbox.len();
        Pipeline {
            client: self,
            max: max_in_flight.max(1),
            open: HashMap::new(),
            in_flight: 0,
            counted: HashMap::new(),
            before,
        }
    }

    /// Sends everything that is queued.
    ///
    /// When the server has stopped reading because its replies are not being
    /// taken, the client reads them ahead, up to
    /// [`set_max_read_ahead`](Client::set_max_read_ahead). Past that, the
    /// flush fails with [`io::ErrorKind::WouldBlock`]: receive some replies,
    /// then flush again.
    pub fn flush(&mut self) -> io::Result<()> {
        let started = Instant::now();
        loop {
            if self.down {
                self.redial(self.deadline(started))?;
            }
            match self.send_queued(None) {
                Ok(_) => return Ok(()),
                Err(error) => self.recover(error)?,
            }
        }
    }

    /// Returns the next reply or push, waiting for it if none has arrived.
    ///
    /// What arrived while an earlier call was waiting for something else is
    /// returned first, in the order it arrived. Anything queued is sent
    /// before the wait begins.
    ///
    /// A client that connects again
    /// ([`set_reconnect`](Client::set_reconnect)) reports here, in the place
    /// of its reply, a request that was in flight on a connection it lost
    /// and may not be sent again: an error of the kind
    /// [`io::ErrorKind::ConnectionAborted`] that carries
    /// [`ClientError::OutcomeUnknown`] with the request's id. The client
    /// goes on.
    pub fn recv(&mut self) -> io::Result<Outbound> {
        self.recv_with_extra(None)
    }

    /// Like [`Client::recv`], enforcing a shared decode queue budget when
    /// `extra` carries `(items, bytes)` already queued elsewhere.
    pub(crate) fn recv_with_extra(
        &mut self,
        extra: Option<(usize, usize)>,
    ) -> io::Result<Outbound> {
        let outbound = self.take_next_inner(true, extra)?;
        self.delivered_with(outbound, extra)
    }

    /// Attempts to return the next already-arrived or non-blockingly readable
    /// reply or push without waiting for the server.
    ///
    /// Returns `Ok(None)` when no complete message is immediately available.
    /// Queued requests are not flushed by this call.
    pub fn try_recv(&mut self) -> io::Result<Option<Outbound>> {
        self.try_recv_nonblocking_with(None)
    }

    /// The next reply or push, as [`recv`](Client::recv) returns it but
    /// with the client's own word for a request it may not send again left
    /// as it is.
    fn take_next(&mut self) -> io::Result<Outbound> {
        self.take_next_inner(true, None)
    }

    fn take_next_inner(
        &mut self,
        allow_redial: bool,
        extra: Option<(usize, usize)>,
    ) -> io::Result<Outbound> {
        if let Some(outbound) = self.inbox.pop() {
            return Ok(outbound);
        }
        let received = self.wait_inner(Instant::now(), allow_redial, extra, |event| match event {
            WireEvent::Outbound(outbound) => ControlFlow::Break(outbound),
            other => ControlFlow::Continue(other),
        });
        let error = match received {
            Ok(outbound) => return Ok(outbound),
            Err(error) => error,
        };
        // If sending failed during the wait, what the server had sent before
        // that was kept, in the order it came: by a client that does not
        // connect again here, and by one that does with what it hands out
        // first. Either way it comes first, and a later call brings the news
        // of the failure, once what was kept has all been taken. A client
        // that makes the failure good never gets here with it: its wait
        // hands out what was kept and goes on.
        if let Some(outbound) = self.inbox.pop() {
            return Ok(outbound);
        }
        while let Some(event) = self.replay.pop() {
            if let WireEvent::Outbound(outbound) = event {
                return Ok(outbound);
            }
            // The answer to a ping nobody is waiting for.
        }
        Err(error)
    }

    /// Sends one message and waits for the final reply to it.
    ///
    /// Replies to other requests and pushes that arrive in the meantime are
    /// kept for [`recv`](Client::recv). For a subscribe, whose final reply
    /// comes only when the subscription ends, the first reply is returned
    /// instead: `Subscribed` or a refusal.
    ///
    /// If the call fails with a timeout or because replies have to be
    /// received first, a request it sent is still with the server.
    /// [`last_request`](Client::last_request) says which request that was,
    /// and its reply is returned by [`recv`](Client::recv) when it comes.
    ///
    /// A `NotCaughtUp` refusal on a request that is safe to repeat is retried
    /// after the server's retry hint; `PositionLost`, or `NotCaughtUp` once
    /// retries or the read timeout are exhausted, is returned as an
    /// [`io::Error`] carrying [`ClientError::PositionLost`] or
    /// [`ClientError::NotCaughtUp`].
    pub fn call(&mut self, message: Message) -> io::Result<Reply> {
        self.call_outbound(message).map(|outbound| outbound.reply)
    }

    /// Sends one message and waits for its reply and promise metadata,
    /// enforcing a shared decode queue budget when `extra` is `Some`.
    pub(crate) fn call_promised_with(
        &mut self,
        message: Message,
        extra: Option<(usize, usize)>,
    ) -> io::Result<PromisedReply> {
        self.call_outbound_with(message, extra)
            .map(PromisedReply::from)
    }

    /// Whether the connection has been quiet long enough that an idle close
    /// race with the server is plausible (at least a quarter of the server's
    /// advertised idle timeout).
    pub(crate) fn near_idle(&self) -> bool {
        let idle = self
            .codec
            .server_hello()
            .and_then(|hello| hello.idle_timeout_ms)
            .map_or(SERVER_IDLE, Duration::from_millis);
        let threshold = (idle / 4).max(Duration::from_millis(1));
        self.last_sent.elapsed() >= threshold
    }

    /// Sends one message with an explicit requested [`Promise`] (for commands)
    /// or read point (for queries and subscriptions) and waits for its reply,
    /// returning both the reply and its promise wrapper metadata.
    pub fn call_with(
        &mut self,
        mut message: Message,
        promise: Promise,
    ) -> io::Result<PromisedReply> {
        message.promise = Some(promise);
        self.call_outbound(message).map(PromisedReply::from)
    }

    /// Sends a query after `after` in `incarnation` at the read point `promise`
    /// and waits for its answer and promise metadata.
    pub fn query_after_in(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
        after: Position,
        incarnation: u32,
        promise: Promise,
    ) -> io::Result<PromisedReply> {
        let mut msg = Message::query(0, name, key, payload).with_after(after);
        msg.after_incarnation = Some(incarnation);
        self.call_with(msg, promise)
    }

    /// Subscribes to `key` after `after` in `incarnation` at the read point
    /// `promise` and waits for its first reply (`Subscribed` or refusal).
    pub fn subscribe_after_in(
        &mut self,
        key: impl Into<Bytes>,
        after: impl Into<Mark>,
        incarnation: u32,
        promise: Promise,
    ) -> io::Result<(RequestId, PromisedReply)> {
        let mark: Mark = after.into();
        let after = if mark.fact().is_whole() && mark.run.is_none() {
            After::Position(mark.position())
        } else {
            After::Mark(Box::new(mark))
        };
        let mut msg = Message::subscribe(0, key).with_after(after);
        msg.after_incarnation = Some(incarnation);
        msg.promise = Some(promise);
        let outbound = self.call_outbound(msg)?;
        Ok((outbound.request, PromisedReply::from(outbound)))
    }

    /// Waits until `lsn` in `incarnation` is durable on partition 0. For other
    /// partitions on a multi-partition server, use [`Client::wait_durable_on`].
    pub fn wait_durable(&mut self, incarnation: Incarnation, lsn: Lsn) -> io::Result<()> {
        self.wait_durable_on(Bytes::new(), 0, incarnation, lsn)
            .map(|_| ())
    }

    /// Waits until `lsn` in `incarnation` is durable on `partition`, carrying
    /// `key` for gateway partition routing checks.
    ///
    /// Swapping `partition` and `incarnation` fails to compile:
    ///
    /// ```compile_fail,E0308
    /// use zero_rs_client::{Client, Incarnation, Lsn, PartitionId};
    ///
    /// fn swapped(client: &mut Client, partition: PartitionId, incarnation: Incarnation, lsn: Lsn) {
    ///     let _ = client.wait_durable_on("k", incarnation, partition, lsn);
    /// }
    /// ```
    pub fn wait_durable_on(
        &mut self,
        key: impl Into<Bytes>,
        partition: PartitionId,
        incarnation: Incarnation,
        lsn: Lsn,
    ) -> io::Result<Position> {
        let mut msg = Message::new(Kind::WaitDurable, 0).with_after(Position { partition, lsn });
        msg.key = key.into();
        msg.after_incarnation = Some(incarnation.get());
        let outbound = self.call_outbound(msg)?;
        match outbound.reply {
            Reply::Durable { position, .. } => Ok(position),
            Reply::Refused(r) => Err(wire_error(ClientError::Refused(r))),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected reply to wait_durable",
            )),
        }
    }

    /// Returns each closed `(incarnation, boundary)` strictly after `since`
    /// (or all closed incarnations when `since` is `None`) on partition 0. For
    /// other partitions on a multi-partition server, use
    /// [`Client::boundaries_on`].
    pub fn boundaries(&mut self, since: Option<u32>) -> io::Result<Vec<(u32, Lsn)>> {
        self.boundaries_on(Bytes::new(), 0, since)
    }

    /// Returns each closed `(incarnation, boundary)` strictly after `since`
    /// on `partition`, carrying `key` for gateway partition routing checks.
    pub fn boundaries_on(
        &mut self,
        key: impl Into<Bytes>,
        partition: PartitionId,
        since: Option<u32>,
    ) -> io::Result<Vec<(u32, Lsn)>> {
        let mut msg = Message::new(Kind::Boundaries, 0).with_after(Position {
            partition,
            lsn: Lsn::ZERO,
        });
        msg.key = key.into();
        msg.after_incarnation = since;
        let outbound = self.call_outbound(msg)?;
        match outbound.reply {
            Reply::Boundaries { boundaries } => {
                self.promises.apply_boundaries(partition, &boundaries);
                if self.promises.has_pending_boundaries() {
                    self.resolve_boundaries();
                }
                Ok(boundaries)
            }
            Reply::Refused(r) => Err(wire_error(ClientError::Refused(r))),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected reply to boundaries",
            )),
        }
    }

    /// Sends one message and waits for its matching outbound reply, retrying
    /// `NotCaughtUp` after the server's hint and turning `PositionLost` (and
    /// exhausted `NotCaughtUp`) into [`ClientError`] values inside `io::Error`.
    pub(crate) fn call_outbound(&mut self, message: Message) -> io::Result<Outbound> {
        self.call_outbound_with(message, None)
    }

    /// Like [`Client::call_outbound`], enforcing a shared decode queue budget
    /// when `extra` carries `(items, bytes)` already queued elsewhere.
    pub(crate) fn call_outbound_with(
        &mut self,
        mut message: Message,
        extra: Option<(usize, usize)>,
    ) -> io::Result<Outbound> {
        let started = Instant::now();
        let first = message.kind == Kind::Subscribe;
        let retryable = self.supports_promises()
            && native_safe_to_repeat(&message)
            && (message.after_incarnation.is_some() || message.kind == Kind::WaitDurable);
        let mut attempts = 0usize;
        loop {
            self.room_to_wait_with(extra)?;
            let saved = retryable.then(|| message.clone());
            let request = self.send(message)?;
            let outbound = self.outbound_to_from_with(started, request, first, extra)?;
            match &outbound.reply {
                Reply::Refused(r) if r.code == RefusalCode::PositionLost => {
                    if let (Some(incarnation), Some(boundary)) = (r.incarnation, r.boundary) {
                        return Err(wire_error(ClientError::PositionLost {
                            incarnation,
                            boundary,
                        }));
                    }
                    return Ok(outbound);
                }
                Reply::Refused(r) if r.code == RefusalCode::NotCaughtUp => {
                    let incarnation = r.incarnation.unwrap_or(0);
                    let hint = Duration::from_millis(u64::from(r.retry_after_ms));
                    let can_retry = retryable && attempts < MAX_NOT_CAUGHT_UP_RETRIES;
                    let sleep_for = match self.deadline(started) {
                        Some(deadline) => {
                            let left = deadline.saturating_duration_since(Instant::now());
                            if left.is_zero() || hint >= left {
                                None
                            } else {
                                Some(hint)
                            }
                        }
                        None => Some(hint),
                    };
                    if can_retry
                        && let Some(wait) = sleep_for
                        && let Some(again_msg) = saved
                    {
                        if !wait.is_zero() {
                            thread::sleep(wait);
                        }
                        attempts += 1;
                        message = again_msg;
                        continue;
                    }
                    return Err(wire_error(ClientError::NotCaughtUp {
                        incarnation,
                        retry_after_ms: r.retry_after_ms,
                    }));
                }
                _ => return Ok(outbound),
            }
        }
    }

    /// Sends a command and waits for its reply: `Accepted`, `Rejected` or a
    /// refusal.
    pub fn command(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::command(0, name, key, payload))
    }

    /// Sends a command that is safe to repeat and waits for its reply. A
    /// server that has already carried out a command with the same `idem`
    /// answers as it did then instead of carrying it out again.
    pub fn command_idem(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
        idem: IdemKey,
    ) -> io::Result<Reply> {
        self.call(Message::command(0, name, key, payload).with_idem(idem))
    }

    /// Sends commands together, in one frame, and waits for the reply to
    /// each, unless it learns that the outcome of one cannot be known: it
    /// then returns [`ClientError::OutcomeUnknown`] for that command at
    /// once, and the replies to the others come through
    /// [`recv`](Client::recv).
    ///
    /// Otherwise each reply is `Accepted`, `Withheld`, `Rejected` or a
    /// refusal, and the
    /// replies are returned in the order of the commands, whatever order
    /// they came in.
    ///
    /// Replies to other requests and pushes that arrive in the meantime are
    /// kept for [`recv`](Client::recv). If the call fails while it waits, the
    /// replies it has already had are kept there too, and the rest come
    /// through `recv` when they arrive. The commands are sent as
    /// [`send_batch`](Client::send_batch) sends them.
    pub fn command_batch(&mut self, commands: &[BatchCmd<'_>]) -> io::Result<Vec<Reply>> {
        self.command_batch_outbound_with(commands, None)
            .map(|v| v.into_iter().map(|o| o.reply).collect())
    }

    pub(crate) fn command_batch_outbound_with(
        &mut self,
        commands: &[BatchCmd<'_>],
        extra: Option<(usize, usize)>,
    ) -> io::Result<Vec<Outbound>> {
        self.room_to_wait_with(extra)?;
        let mut messages: Vec<Message> = commands.iter().map(BatchCmd::message).collect();
        self.send_batch(&mut messages)?;
        // Commands are given ids one after another.
        let first = messages.first().map_or(0, |m| m.request);
        let mut collected: Vec<Option<Outbound>> = vec![None; messages.len()];
        let mut left = collected.len();
        while left > 0 {
            let slot = |request: RequestId| {
                let at = request.wrapping_sub(first) as usize;
                (at < collected.len() && collected[at].is_none()).then_some(at)
            };
            let waited = self.wait_inner(Instant::now(), true, extra, |event| match event {
                WireEvent::Outbound(outbound)
                    if outbound.reply.is_final() && slot(outbound.request).is_some() =>
                {
                    ControlFlow::Break(outbound)
                }
                other => ControlFlow::Continue(other),
            });
            let checked = waited.and_then(|outbound| self.check_outcome_unknown(outbound));
            match checked {
                Ok(outbound) => {
                    let at = outbound.request.wrapping_sub(first) as usize;
                    collected[at] = Some(outbound);
                    left -= 1;
                }
                Err(error) => {
                    for outbound in collected.into_iter().flatten() {
                        self.inbox.push(outbound);
                    }
                    return Err(error);
                }
            }
        }
        if self.promises.has_pending_boundaries() {
            self.resolve_boundaries_with(extra);
        }
        Ok(collected.into_iter().flatten().collect())
    }

    /// Sends a query and waits for its reply: `Answer` or a refusal.
    pub fn query(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::query(0, name, key, payload))
    }

    /// Sends a signal and waits for its reply: `Signalled` or a refusal.
    pub fn signal(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::signal(0, name, key, payload))
    }

    /// Subscribes to a key and waits for the server to say whether the
    /// subscription is in place: `Subscribed` or a refusal.
    ///
    /// The request id that is returned names the subscription. Its pushes
    /// carry it and arrive through [`recv`](Client::recv), and
    /// [`unsubscribe`](Client::unsubscribe) takes it to end the
    /// subscription. A server may also end a subscription itself, with
    /// `Lagged`, when the client does not keep up.
    pub fn subscribe(&mut self, key: impl Into<Bytes>) -> io::Result<(RequestId, Reply)> {
        self.room_to_wait()?;
        let request = self.send(Message::subscribe(0, key))?;
        let reply = self.reply_to(request, true)?;
        Ok((request, reply))
    }

    /// Subscribes to a key from after `after`, a [`Mark`] or [`Position`] of
    /// the key's partition that an earlier reply or push gave, and waits for
    /// the server to say whether the subscription is in place: `Subscribed` or
    /// a refusal.
    ///
    /// The pushes that follow are first those published for the key after
    /// `after`, which the server reads from its log, then the live ones,
    /// each once and in order. If the server's log no longer holds what came
    /// after `after`, or cannot show that its log matches the mark's run, the
    /// subscription ends at once with `Lagged`: read the state again and
    /// subscribe from its position. Otherwise it is like
    /// [`subscribe`](Client::subscribe).
    pub fn subscribe_after(
        &mut self,
        key: impl Into<Bytes>,
        after: impl Into<Mark>,
    ) -> io::Result<(RequestId, Reply)> {
        self.room_to_wait()?;
        let mark: Mark = after.into();
        let after = if mark.fact().is_whole() && mark.run.is_none() {
            After::Position(mark.position())
        } else {
            After::Mark(Box::new(mark))
        };
        let request = self.send(Message::subscribe(0, key).with_after(after))?;
        let reply = self.reply_to(request, true)?;
        Ok((request, reply))
    }

    /// Ends the subscription that `request` names, which was made for `key`,
    /// and waits for the reply: `Unsubscribed` or a refusal.
    ///
    /// Pushes that arrive before the reply are kept for
    /// [`recv`](Client::recv).
    pub fn unsubscribe(&mut self, request: RequestId, key: impl Into<Bytes>) -> io::Result<Reply> {
        self.call(Message::unsubscribe(request, key))
    }

    /// Stores a blob and waits for the reply: `BlobStored`, which carries the
    /// blob's name, or a refusal.
    pub fn store_blob(&mut self, bytes: &[u8]) -> io::Result<Reply> {
        self.room_to_wait()?;
        self.make_room()?;
        self.room_to_keep(1)?;
        let request = match self.codec.store_blob(bytes) {
            Ok(request) => request,
            Err(error) => return Err(self.wire_failure(error)),
        };
        if let Some(again) = self.again.as_deref_mut() {
            again.sent_blind(request);
        }
        let request = self.queued(request)?;
        self.reply_to(request, false)
    }

    /// Asks for a stored blob and waits for the reply: `Blob`, which carries
    /// its content, or a refusal.
    pub fn load_blob(&mut self, blob: &BlobRef) -> io::Result<Reply> {
        self.room_to_wait()?;
        self.make_room()?;
        self.room_to_keep(1)?;
        let request = match self.codec.load_blob(blob) {
            Ok(request) => request,
            Err(error) => return Err(self.wire_failure(error)),
        };
        if let Some(again) = self.again.as_deref_mut() {
            again.sent_blind(request);
        }
        let request = self.queued(request)?;
        self.reply_to(request, false)
    }

    /// Sends a ping and waits for the server's answer. Returns how long the
    /// answer took.
    ///
    /// A ping tells the server that the client is still there, and tells the
    /// caller that the server is.
    pub fn ping(&mut self) -> io::Result<Duration> {
        self.room_to_wait()?;
        self.make_room()?;
        self.pings = self.pings.wrapping_add(1);
        let body = self.pings.to_le_bytes();
        if let Err(error) = self.codec.ping(&body) {
            return Err(self.wire_failure(error));
        }
        let started = Instant::now();
        // A connection made again is sent the ping again.
        self.awaiting_pong = Some(body);
        let answered = self.wait(|event| match event {
            WireEvent::Pong(answer) if answer[..] == body => ControlFlow::Break(()),
            other => ControlFlow::Continue(other),
        });
        self.awaiting_pong = None;
        answered?;
        Ok(started.elapsed())
    }

    /// Sends everything that is queued and then ends this side of the
    /// connection, which tells the server that no more requests will come.
    ///
    /// The server answers the requests it still holds and then ends its own
    /// side. [`recv`](Client::recv) returns those answers, and after the
    /// last of them an error of the kind
    /// [`io::ErrorKind::ConnectionAborted`]. Nothing can be sent any more.
    ///
    /// If what is queued cannot be sent, the error says why and this side
    /// is not ended.
    ///
    /// On a plain connection the socket's sending side is shut down. Under
    /// TLS this side ends with a TLS close and the socket stays as it is,
    /// until the server, which closes it when it has answered, or dropping
    /// the client closes it.
    pub fn finish(&mut self) -> io::Result<()> {
        self.flush()?;
        if self.write_end.is_some() {
            return Ok(());
        }
        // The end of the connection that follows is not a loss.
        self.finished = true;
        self.write_end = Some(Failure::Other(
            io::ErrorKind::BrokenPipe,
            "this side of the connection has been finished".into(),
        ));
        match self.stream.finish() {
            // The server has closed the connection already, so there is
            // nothing left to end. The next `recv` says how it ended.
            Err(error) if error.kind() == io::ErrorKind::NotConnected => Ok(()),
            other => other,
        }
    }

    /// How many replies and pushes have arrived and wait for
    /// [`recv`](Client::recv).
    pub fn waiting(&self) -> usize {
        self.inbox.len() + self.replay.items()
    }

    /// How many bytes of requests are queued and have not been sent yet.
    pub fn unsent(&self) -> usize {
        self.codec.output().len()
    }

    /// The id given to the request queued most recently, or 0 if there has
    /// been none. An unsubscribe counts with the id it was sent with.
    pub fn last_request(&self) -> RequestId {
        self.last_request
    }

    /// The address of the server.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.stream.peer_addr()
    }

    /// Sets the next request id assigned by this connection's codec.
    pub(crate) fn set_next_request(&mut self, request: RequestId) {
        self.codec.set_next_request(request);
    }

    /// Returns the next request id this connection's codec will assign.
    pub(crate) fn next_request(&self) -> RequestId {
        self.codec.next_request()
    }

    /// Whether the connection has failed or can no longer be written to.
    pub(crate) fn is_over(&self) -> bool {
        self.failed.is_some() || self.write_end.is_some()
    }

    /// Whether reconnect is enabled on this connection.
    pub(crate) fn has_reconnect(&self) -> bool {
        self.again.is_some()
    }

    /// Whether the connection is currently lost and awaiting redial.
    pub(crate) fn is_down(&self) -> bool {
        self.down
    }

    /// Whether this connection has no waiting replies, no unsent bytes, and no
    /// in-flight requests or active subscriptions tracked for reconnect.
    pub(crate) fn is_idle_clean(&self) -> bool {
        self.waiting() == 0
            && self.unsent() == 0
            && self.again.as_deref().is_none_or(|a| {
                a.open.is_empty()
                    && a.subs.is_empty()
                    && a.ending.is_empty()
                    && a.backlog.is_empty()
            })
    }

    /// Whether `failure` represents an idle connection closure by the server
    /// (rather than an authentication, protocol, or client-refused error).
    fn is_idle_failure(failure: &Failure) -> bool {
        matches!(
            failure,
            Failure::Wire(ClientError::GoneAway {
                code: RefusalCode::ShuttingDown,
                detail,
            }) if detail.contains("idle")
        )
    }

    /// Whether `error` discovered while probing an otherwise-healthy quiet
    /// connection represents an idle server closure (idle `GOAWAY`, clean EOF,
    /// or reset) rather than a non-idle fatal error.
    fn is_idle_probe_error(error: &io::Error) -> bool {
        match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<ClientError>())
        {
            Some(ClientError::GoneAway {
                code: RefusalCode::ShuttingDown,
                detail,
            }) => detail.contains("idle"),
            Some(ClientError::Closed) => true,
            Some(_) => false,
            None => matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ),
        }
    }

    /// Total `(items, bytes)` currently queued in this connection's inbox and
    /// reconnect replay buffer.
    pub(crate) fn queued_totals(&self) -> (usize, usize) {
        (
            self.inbox.len().saturating_add(self.replay.items()),
            self.inbox.bytes().saturating_add(self.replay.bytes()),
        )
    }

    /// Borrowed socket descriptor for readiness waiting via `poll(2)`, when
    /// this connection has an active, readable OS socket.
    #[cfg(unix)]
    pub(crate) fn poll_fd(&self) -> Option<BorrowedFd<'_>> {
        if self.down || self.failed.is_some() || self.read_end.is_some() {
            return None;
        }
        self.stream.poll_fd()
    }

    /// Whether unread replies, raw bytes, pending batch entries, or buffered
    /// TLS/stream plaintext are already present on this connection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn has_buffered_input(&self) -> bool {
        self.inbox.len() > 0
            || self.replay.items() > 0
            || self.rpos < self.rlen
            || self.codec.pending() > 0
            || self.stream.has_buffered_plaintext()
    }

    /// Remaining duration until this connection's next keepalive or pong-wait
    /// timer expires, if any timer is active.
    #[cfg(unix)]
    pub(crate) fn next_timer_wait(&self, now: Instant) -> Option<Duration> {
        if self.down || self.failed.is_some() {
            return Some(Duration::ZERO);
        }
        let can_ping = !self.codec.awaiting_attach() && !self.codec.awaiting_hello();
        let mut wait: Option<Duration> = None;
        if can_ping
            && self.write_end.is_none()
            && !self.codec.output_is_full()
            && let Some(every) = self.keepalive()
        {
            let rem = (self.last_sent + every).saturating_duration_since(now);
            wait = Some(rem);
        }
        if let (Some(due), Some(pong_wait)) = (self.ping_due, self.pong_wait) {
            let rem = (due + pong_wait).saturating_duration_since(now);
            wait = Some(wait.map_or(rem, |w| w.min(rem)));
        }
        wait
    }

    /// Services due keepalive and pong-wait timers on this connection without
    /// blocking for a reply, respecting a shared decode budget when `extra` is
    /// provided.
    #[cfg(unix)]
    pub(crate) fn service_timers(
        &mut self,
        started: Instant,
        extra: Option<(usize, usize)>,
    ) -> io::Result<()> {
        if let Some(failure) = &self.failed {
            return Err(failure.to_error());
        }
        if self.down {
            return Ok(());
        }
        if let Err(error) = self.service_timers_inner(started, extra) {
            self.recover(error)?;
        }
        Ok(())
    }

    #[cfg(unix)]
    fn service_timers_inner(
        &mut self,
        started: Instant,
        extra: Option<(usize, usize)>,
    ) -> io::Result<()> {
        let overdue = self.pong_overdue();
        let room = if self.can_queue_more(extra) {
            let r = self.read_ahead()?;
            self.take_arrived_with(extra)?;
            r
        } else {
            false
        };
        if self.rpos == self.rlen
            && self.codec.pending() == 0
            && let Some(error) = self.read_ended()
        {
            return Err(error);
        }
        if overdue && room && self.ping_due.is_some() {
            return Err(self.silent());
        }
        let can_ping = !self.codec.awaiting_attach() && !self.codec.awaiting_hello();
        let quiet = |every: Duration| self.last_sent.elapsed() >= every;
        if can_ping && self.write_end.is_none() && self.keepalive().is_some_and(quiet) {
            self.keepalive_ping(started)?;
            if self.rpos < self.rlen && self.can_queue_more(extra) {
                self.take_arrived_with(extra)?;
            }
        }
        Ok(())
    }

    /// Checks without blocking whether an idle connection has already been
    /// closed by the server (`GOAWAY` or EOF) before writing a new request.
    ///
    /// Performs zero syscalls when the connection was active within half the
    /// server's advertised idle timeout. Returns `true` only when the
    /// connection was closed for idleness and cannot reconnect on its own (so
    /// [`AffineClient`] can forget and recreate it without masking non-idle
    /// fatal errors). When reconnect is enabled and a reconnectable close is
    /// observed, transitions the connection to `down` so the next call redials
    /// and re-attaches before sending.
    pub(crate) fn probe_idle_closed(&mut self) -> bool {
        self.probe_idle_closed_with(None)
    }

    pub(crate) fn probe_idle_closed_with(&mut self, extra: Option<(usize, usize)>) -> bool {
        if let Some(failure) = self.failed.as_ref().or(self.write_end.as_ref()) {
            return self.again.is_none() && Client::is_idle_failure(failure);
        }
        if self.down {
            return false;
        }
        let idle = self
            .codec
            .server_hello()
            .and_then(|hello| hello.idle_timeout_ms)
            .map_or(SERVER_IDLE, Duration::from_millis);
        let threshold = (idle / 2).max(Duration::from_millis(1));
        if self.last_sent.elapsed() < threshold {
            return false;
        }
        let read_res = self
            .read_ahead()
            .and_then(|_| self.take_arrived_with(extra));
        if let Err(error) = read_res {
            if self.again.is_some() {
                let _ = self.recover(error);
                return false;
            }
            return Client::is_idle_probe_error(&error);
        }
        if self.rpos == self.rlen
            && self.codec.pending() == 0
            && let Some(error) = self.read_ended()
        {
            if self.again.is_some() {
                let _ = self.recover(error);
                return false;
            }
            return Client::is_idle_probe_error(&error);
        }
        false
    }

    /// Pops one already-decoded outbound message from the local inbox or
    /// replay queue without performing any socket I/O.
    pub(crate) fn pop_buffered_with(
        &mut self,
        extra: Option<(usize, usize)>,
    ) -> io::Result<Option<Outbound>> {
        if let Some(outbound) = self.inbox.pop() {
            return self.delivered_with(outbound, extra).map(Some);
        }
        while let Some(event) = self.replay.pop() {
            if let WireEvent::Outbound(outbound) = event {
                return self.delivered_with(outbound, extra).map(Some);
            }
        }
        Ok(None)
    }

    /// If this connection is currently down awaiting reconnect, redials it
    /// (and re-attaches if attached) using `deadline` rather than a short poll
    /// slice, then flushes its re-queued backlog.
    pub(crate) fn redial_if_down(
        &mut self,
        deadline: Option<Instant>,
        started: Instant,
    ) -> io::Result<()> {
        if !self.down {
            return Ok(());
        }
        self.redial(deadline)?;
        match self.send_queued(Some(started)) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(()),
            Err(error) => self.recover(error),
        }
    }

    /// Attempts to return one already-arrived or non-blockingly readable
    /// outbound message without waiting for the server, enforcing a shared
    /// decode queue budget when `extra` carries `(items, bytes)` already
    /// queued elsewhere.
    pub(crate) fn try_recv_nonblocking_with(
        &mut self,
        extra: Option<(usize, usize)>,
    ) -> io::Result<Option<Outbound>> {
        if let Some(outbound) = self.pop_buffered_with(extra)? {
            return Ok(Some(outbound));
        }
        if let Some(failure) = &self.failed {
            return Err(failure.to_error());
        }
        if self.down || !self.can_queue_more(extra) {
            return Ok(None);
        }
        let read_res = self
            .read_ahead()
            .and_then(|_| self.take_arrived_with(extra));
        if let Err(error) = read_res {
            let recovered = self.recover(error);
            if let Some(outbound) = self.pop_buffered_with(extra)? {
                return Ok(Some(outbound));
            }
            recovered?;
            return Ok(None);
        }
        if let Some(outbound) = self.pop_buffered_with(extra)? {
            return Ok(Some(outbound));
        }
        if self.rpos == self.rlen
            && self.codec.pending() == 0
            && let Some(error) = self.read_ended()
        {
            let recovered = self.recover(error);
            if let Some(outbound) = self.pop_buffered_with(extra)? {
                return Ok(Some(outbound));
            }
            recovered?;
            return Ok(None);
        }
        Ok(None)
    }

    /// Waits for the next outbound message for at most `timeout` (clamped by
    /// any shorter read timeout already configured on this client), without
    /// driving a short-slice reconnect and restoring the caller's read timeout
    /// before [`delivered`](Client::delivered) so boundary resolution is never
    /// starved by a short polling slice.
    #[cfg_attr(unix, allow(dead_code))]
    pub(crate) fn recv_within_with(
        &mut self,
        timeout: Duration,
        extra: Option<(usize, usize)>,
    ) -> io::Result<Outbound> {
        let prev = self.read_timeout;
        let bound = prev.map_or(timeout, |limit| limit.min(timeout));
        self.read_timeout = Some(bound.max(Duration::from_millis(1)));
        let taken = self.take_next_inner(false, extra);
        self.read_timeout = prev;
        let outbound = taken?;
        self.delivered_with(outbound, extra)
    }

    /// Checks that requests can still be sent, and sends what is queued if
    /// the output buffer has no room for more.
    fn make_room(&mut self) -> io::Result<()> {
        if let Some(failure) = self.failed.as_ref().or(self.write_end.as_ref()) {
            return Err(failure.to_error());
        }
        // What a lost connection left to be handed out counts against the
        // limits of the queue, so that a caller that only sends, across any
        // number of losses, is told to receive it first.
        if self.replay.items() > 0 {
            let items = self.inbox.len() + self.replay.items();
            let bytes = self.inbox.bytes() + self.replay.bytes();
            if items >= self.inbox.max() || bytes >= self.inbox.max_bytes() {
                return Err(receive_first(format!(
                    "{items} replies and pushes of {bytes} bytes, among them what a lost \
                     connection left, are waiting to be received and the most allowed is {} of \
                     {} bytes",
                    self.inbox.max(),
                    self.inbox.max_bytes()
                )));
            }
        }
        if self.down {
            self.redial(self.deadline(Instant::now()))?;
        }
        // What is sent again on a connection made again goes first, in the
        // order of its ids: a subscribe has to come after every request with
        // a lower id.
        let resending = self
            .again
            .as_deref()
            .is_some_and(|again| !again.backlog.is_empty());
        if resending || self.codec.output_is_full() {
            self.flush()?;
        }
        Ok(())
    }

    /// Checks that `n` more requests can be kept to be sent again, for a
    /// client that connects again.
    fn room_to_keep(&self, n: usize) -> io::Result<()> {
        match self.again.as_deref() {
            Some(again) if !again.has_room(n) => Err(receive_first(format!(
                "requests of {} bytes are kept to be sent again on a new connection and the \
                 most allowed is {} bytes",
                again.bytes, MAX_KEPT
            ))),
            _ => Ok(()),
        }
    }

    /// Notes a request that has just been queued, and sends it if autoflush
    /// is on.
    fn queued(&mut self, request: RequestId) -> io::Result<RequestId> {
        self.last_request = request;
        self.ping_if_quiet();
        if self.autoflush
            && let Err(error) = self.flush()
            && (self.failed.is_some() || self.write_end.is_some())
        {
            return Err(error);
        }
        // The request is queued all the same. It could not be sent
        // just now, and the next flush says so if that is still
        // true.
        Ok(request)
    }

    /// Whether one more decoded outbound message may be queued without
    /// exceeding `max_queued` or `max_queued_bytes` across this connection's
    /// inbox plus optional `extra` `(items, bytes)` queued elsewhere.
    ///
    /// Always returns `true` when the global count is `0` so a single
    /// oversized reply never deadlocks.
    pub(crate) fn can_queue_more(&self, extra: Option<(usize, usize)>) -> bool {
        let (extra_items, extra_bytes) = extra.unwrap_or((0, 0));
        let total_items = extra_items.saturating_add(self.inbox.len());
        let total_bytes = extra_bytes.saturating_add(self.inbox.bytes());
        if total_items == 0 {
            return true;
        }
        total_items < self.inbox.max() && total_bytes < self.inbox.max_bytes()
    }

    /// Variant of [`can_queue_more`](Client::can_queue_more) that also counts
    /// this connection's reconnect `replay` buffer when `extra` is supplied,
    /// ensuring `take_arrived_with` never decodes past the shared budget while
    /// salvaged items await delivery.
    fn can_queue_more_with_replay(&self, extra: Option<(usize, usize)>) -> bool {
        if extra.is_none() {
            return self.can_queue_more(None);
        }
        let (extra_items, extra_bytes) = extra.unwrap_or((0, 0));
        let total_items = extra_items
            .saturating_add(self.inbox.len())
            .saturating_add(self.replay.items());
        let total_bytes = extra_bytes
            .saturating_add(self.inbox.bytes())
            .saturating_add(self.replay.bytes());
        if total_items == 0 {
            return true;
        }
        total_items < self.inbox.max() && total_bytes < self.inbox.max_bytes()
    }

    /// Checks that a call may wait for its reply. While it waits, what
    /// arrives for others has to go to the queue.
    pub(crate) fn room_to_wait(&self) -> io::Result<()> {
        self.room_to_wait_with(None)
    }

    pub(crate) fn room_to_wait_with(&self, extra: Option<(usize, usize)>) -> io::Result<()> {
        if !self.can_queue_more(extra) {
            return Err(self.queue_full_with(extra));
        }
        Ok(())
    }

    /// The error for a queue that has no room.
    fn queue_full(&self) -> io::Error {
        self.queue_full_with(None)
    }

    fn queue_full_with(&self, extra: Option<(usize, usize)>) -> io::Error {
        let (extra_items, extra_bytes) = extra.unwrap_or((0, 0));
        let total_items = extra_items.saturating_add(self.inbox.len());
        let total_bytes = extra_bytes.saturating_add(self.inbox.bytes());
        if total_items >= self.inbox.max() {
            return receive_first(format!(
                "{total_items} replies and pushes are waiting to be received and the most allowed is {}",
                self.inbox.max()
            ));
        }
        receive_first(format!(
            "replies and pushes of {total_bytes} bytes are waiting to be received and the most allowed \
             is {} bytes",
            self.inbox.max_bytes()
        ))
    }

    /// Waits for a reply to `request`: the first one if `first`, otherwise
    /// the final one.
    fn reply_to(&mut self, request: RequestId, first: bool) -> io::Result<Reply> {
        self.outbound_to_from_with(Instant::now(), request, first, None)
            .map(|outbound| outbound.reply)
    }

    /// Waits for an outbound message answering `request`, measuring any read
    /// timeout from `started`.
    fn outbound_to_from_with(
        &mut self,
        started: Instant,
        request: RequestId,
        first: bool,
        extra: Option<(usize, usize)>,
    ) -> io::Result<Outbound> {
        let outbound = self.wait_inner(started, true, extra, |event| match event {
            WireEvent::Outbound(outbound)
                if outbound.request == request && (first || outbound.reply.is_final()) =>
            {
                ControlFlow::Break(outbound)
            }
            other => ControlFlow::Continue(other),
        })?;
        self.delivered_with(outbound, extra)
    }

    /// Takes events from the server until `pick` breaks with what the caller
    /// is waiting for. Replies and pushes that `pick` passes on are queued
    /// for `recv`.
    ///
    /// What a lost connection left is looked at first, then what has been
    /// read. A connection that is over returns its error only once nothing
    /// it left is waiting, so that every reply kept comes before the error,
    /// in the order it came, whether or not the client connects again. A
    /// failure met during the wait is returned at once, with what it left
    /// still waiting: [`take_next`](Client::take_next) hands that out first.
    fn wait<T>(
        &mut self,
        pick: impl FnMut(WireEvent) -> ControlFlow<T, WireEvent>,
    ) -> io::Result<T> {
        self.wait_inner(Instant::now(), true, None, pick)
    }

    fn wait_inner<T>(
        &mut self,
        started: Instant,
        allow_redial: bool,
        extra: Option<(usize, usize)>,
        mut pick: impl FnMut(WireEvent) -> ControlFlow<T, WireEvent>,
    ) -> io::Result<T> {
        if let Some(failure) = &self.failed
            && self.replay.is_empty()
        {
            return Err(failure.to_error());
        }
        loop {
            // What has been read already comes first.
            loop {
                if self.replay.is_empty() && !self.can_queue_more(extra) {
                    return Err(self.queue_full_with(extra));
                }
                let event = match self.next_event() {
                    Ok(Some(event)) => event,
                    Ok(None) => break,
                    Err(error) => {
                        self.recover(error)?;
                        continue;
                    }
                };
                if let WireEvent::GoAway { code, detail } = event {
                    let error = self.wire_failure(ClientError::GoneAway { code, detail });
                    self.recover(error)?;
                    continue;
                }
                match pick(event) {
                    ControlFlow::Break(wanted) => return Ok(wanted),
                    ControlFlow::Continue(WireEvent::Outbound(outbound)) => {
                        self.inbox.push(outbound);
                    }
                    // The answer to a ping nobody is waiting for.
                    ControlFlow::Continue(_) => {}
                }
            }
            if let Some(failure) = &self.failed {
                return Err(failure.to_error());
            }
            if self.down {
                if !allow_redial {
                    return Err(timed_out("connection awaiting reconnect"));
                }
                self.redial(self.deadline(started))?;
                continue;
            }
            self.top_up();
            if self.write_end.is_none() && !self.codec.output().is_empty() {
                // What was asked has to be on its way before there is an
                // answer to wait for. If the server will not take it but
                // has sent something, that is looked at first: it may be
                // what is waited for, and taking it lets the server go on.
                if let Err(error) = self.send_queued(Some(started)) {
                    self.recover(error)?;
                }
                continue;
            }
            if let Err(error) = self.fill(started) {
                self.recover(error)?;
            }
        }
    }

    /// The next event: what is kept from a connection that was lost, or
    /// else one decoded from the bytes already read, if they hold one. A
    /// batch of replies is handed out one at a time, so the rest of one may
    /// be waiting in the codec when the bytes have all been used.
    fn next_event(&mut self) -> io::Result<Option<WireEvent>> {
        if let Some(event) = self.replay.pop() {
            return Ok(Some(event));
        }
        if self.down {
            return Ok(None);
        }
        self.decode_read()
    }

    /// The next event decoded from the bytes already read, if they hold
    /// one, as [`next_event`](Client::next_event) has it after what is kept.
    fn decode_read(&mut self) -> io::Result<Option<WireEvent>> {
        while self.rpos < self.rlen || self.codec.pending() > 0 {
            let mut input = &self.rbuf[self.rpos..self.rlen];
            let result = self.codec.receive(&mut input);
            self.rpos = self.rlen - input.len();
            match result {
                Ok(Some(event)) => {
                    if self.noted(&event) {
                        return Ok(Some(event));
                    }
                }
                Ok(None) => {}
                Err(error) => return Err(self.wire_failure(error)),
            }
        }
        Ok(None)
    }

    /// Notes, for a client that connects again and for promise tracking, what
    /// has come for a request, and returns whether the event is for the caller.
    fn noted(&mut self, event: &WireEvent) -> bool {
        if let WireEvent::Outbound(outbound) = event {
            self.promises.observe(outbound);
        }
        match (event, self.again.as_deref_mut()) {
            (WireEvent::Outbound(outbound), Some(again)) => again.note(outbound),
            _ => true,
        }
    }

    /// The end of a call that waits for the server and started at
    /// `started`, if it has a read timeout the clock can count to.
    fn deadline(&self, started: Instant) -> Option<Instant> {
        self.read_timeout
            .and_then(|limit| started.checked_add(limit))
    }

    /// Translates the reconnect sentinel for a non-idempotent request into
    /// [`ClientError::OutcomeUnknown`] without triggering nested boundary fetches.
    fn check_outcome_unknown(&mut self, outbound: Outbound) -> io::Result<Outbound> {
        if let Reply::Refused(refusal) = &outbound.reply
            && refusal.code == RefusalCode::Unknown
            && self.lost.remove(&outbound.request)
        {
            return Err(wire_error(ClientError::OutcomeUnknown {
                request: Some(outbound.request),
                why: refusal.detail.clone(),
            }));
        }
        Ok(outbound)
    }

    /// Turns the client's own word for a request it may not send again
    /// into the error the caller gets for it, and resolves any incarnation
    /// boundaries needed to report lost kept answers.
    fn delivered(&mut self, outbound: Outbound) -> io::Result<Outbound> {
        self.delivered_with(outbound, None)
    }

    fn delivered_with(
        &mut self,
        outbound: Outbound,
        extra: Option<(usize, usize)>,
    ) -> io::Result<Outbound> {
        let outbound = self.check_outcome_unknown(outbound)?;
        if self.promises.has_pending_boundaries() {
            self.resolve_boundaries_with(extra);
        }
        Ok(outbound)
    }

    /// Sends one `boundaries` request per partition whose observed incarnation
    /// advanced past a kept `Replicated` answer and records `ClientEvent::Lost`
    /// for each entry strictly above its incarnation's boundary.
    ///
    /// Never fails `delivered`: the already-received `Outbound` is always
    /// handed back to the caller (keeping `Pipeline` in-flight counts and
    /// `command_batch` slots exact). Any partition whose fetch failed, was
    /// refused, or left unresolved older entries is deferred until the loop
    /// ends and re-queued for the next delivery, while any fatal connection
    /// failure stays recorded in `self.failed` / `self.write_end` for the next
    /// call.
    fn resolve_boundaries(&mut self) {
        self.resolve_boundaries_with(None);
    }

    fn resolve_boundaries_with(&mut self, extra: Option<(usize, usize)>) {
        if self.promises.resolving
            || self.write_end.is_some()
            || self.finished
            || self.failed.is_some()
            || !self.supports_promises()
        {
            return;
        }
        self.promises.resolving = true;
        let saved_last = self.last_request;
        let mut deferred = Vec::new();
        while let Some((partition, since, key)) = self.promises.next_pending_fetch() {
            if !self.can_queue_more(extra) {
                deferred.push(partition);
                break;
            }
            let mut msg = Message::new(Kind::Boundaries, 0).with_after(Position {
                partition,
                lsn: Lsn::ZERO,
            });
            msg.key = key;
            msg.after_incarnation = since;
            let Ok(request) = self.send(msg) else {
                deferred.push(partition);
                break;
            };
            let Ok(answer) = self.wait_inner(Instant::now(), true, extra, |event| match event {
                WireEvent::Outbound(out) if out.request == request && out.reply.is_final() => {
                    ControlFlow::Break(out)
                }
                other => ControlFlow::Continue(other),
            }) else {
                deferred.push(partition);
                break;
            };
            match answer.reply {
                Reply::Boundaries { boundaries } => {
                    self.promises.apply_boundaries(partition, &boundaries);
                    if self.promises.take_pending(partition) {
                        deferred.push(partition);
                    }
                }
                _ => {
                    self.promises.take_pending(partition);
                    deferred.push(partition);
                }
            }
        }
        for partition in deferred {
            self.promises.requeue_boundary(partition);
        }
        self.last_request = saved_last;
        self.promises.resolving = false;
    }

    /// Decides what becomes of a connection that a call found failed with
    /// `error`. A client that connects again gives up a connection that was
    /// lost, rather than one that refused it or what it sent, and the call
    /// goes on. Otherwise the error is the call's.
    fn recover(&mut self, error: io::Error) -> io::Result<()> {
        let ended = self.failed.is_some() || self.write_end.is_some();
        if !ended
            || self.down
            || self.finished
            || self.again.is_none()
            || self.dial.is_none()
            || !reconnectable(&error)
        {
            return Err(error);
        }
        let is_goaway = matches!(
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<ClientError>()),
            Some(ClientError::GoneAway { .. })
        );
        let why = match error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<ClientError>())
        {
            Some(ClientError::OutcomeUnknown { why, .. }) => why.clone(),
            _ => error.to_string(),
        };
        self.lose(why);
        if is_goaway && let Some(again) = self.again.as_deref_mut() {
            again.initial_delay_pending = true;
        }
        Ok(())
    }

    /// Gives up a connection that was lost. What the server sent on it is
    /// handed out first. A request on it that may not be sent again gets the
    /// client's own word, a refusal with the code `Unknown` that the caller
    /// gets as [`ClientError::OutcomeUnknown`], and an unsubscribe gets
    /// `Unsubscribed`. The rest is sent again once the connection has been
    /// made again.
    fn lose(&mut self, why: String) {
        self.salvage();
        let why: Arc<str> = Arc::from(why);
        if let Some(again) = self.again.as_deref_mut() {
            let blind: Vec<RequestId> = again
                .open
                .iter()
                .filter(|(_, kept)| kept.is_none())
                .map(|(request, _)| *request)
                .collect();
            for request in blind {
                again.forget(request);
                self.lost.insert(request);
                self.replay.push_lost(request, Arc::clone(&why));
            }
            // A subscribe and its unsubscribe both in flight end here too:
            // the subscribe is forgotten with the subscription, and the one
            // reply for the id is this `Unsubscribed`.
            let ending: Vec<RequestId> = again.ending.iter().copied().collect();
            for request in ending {
                again.forget(request);
                let reply = Reply::Unsubscribed;
                self.replay
                    .push_event(WireEvent::Outbound(Outbound::new(request, reply)));
            }
            again.backlog.clear();
            if again.since.is_none() {
                again.since = Some(Instant::now());
                again.why = why;
                again.pause = FIRST_REDIAL_PAUSE;
            }
        }
        self.promises.clear_in_flight_keys();
        self.down = true;
        self.failed = None;
        self.write_end = None;
        self.read_end = None;
        self.ping_due = None;
        self.ping_queued = false;
    }

    /// Keeps the replies, pushes and pongs that had been read from a
    /// connection that was lost and not yet decoded.
    fn salvage(&mut self) {
        while self.rpos < self.rlen || self.codec.pending() > 0 {
            let mut input = &self.rbuf[self.rpos..self.rlen];
            let result = self.codec.receive(&mut input);
            self.rpos = self.rlen - input.len();
            match result {
                Ok(Some(event @ (WireEvent::Outbound(_) | WireEvent::Pong(_)))) => {
                    if self.noted(&event) {
                        self.replay.push_event(event);
                    }
                }
                Ok(Some(WireEvent::GoAway { .. })) | Err(_) => break,
                Ok(None) => {}
            }
        }
        self.rpos = 0;
        self.rlen = 0;
    }

    /// Makes a connection that was lost again, trying until the time given
    /// to [`set_reconnect`](Client::set_reconnect) has passed since it was
    /// lost, or until `deadline`, the end of the call, if that comes first.
    fn redial(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        if let Some(failure) = &self.failed {
            return Err(failure.to_error());
        }
        let Some(again) = self.again.as_deref_mut() else {
            let error = ClientError::OutcomeUnknown {
                request: None,
                why: "the connection was lost".into(),
            };
            return Err(self.wire_failure(error));
        };
        let within = again.within;
        // A time too long for the clock to count to is never given up at.
        let give_up = again.since.unwrap_or_else(Instant::now).checked_add(within);
        let why = again.why.clone();
        let initial_delay = std::mem::take(&mut again.initial_delay_pending)
            .then(|| again.rng.jitter(FIRST_REDIAL_PAUSE));
        let mut last = String::new();
        if let Some(delay) = initial_delay {
            let end = match (deadline, give_up) {
                (Some(deadline), Some(give_up)) => Some(deadline.min(give_up)),
                (deadline, give_up) => deadline.or(give_up),
            };
            let sleep_for = match end {
                Some(end) => delay.min(end.saturating_duration_since(Instant::now())),
                None => delay,
            };
            if !sleep_for.is_zero() {
                thread::sleep(sleep_for);
            }
        }
        loop {
            let now = Instant::now();
            if give_up.is_some_and(|give_up| now >= give_up) {
                let error = ClientError::OutcomeUnknown {
                    request: None,
                    why: format!(
                        "the connection was lost ({why}) and could not be made again within \
                         {within:?}{last}"
                    ),
                };
                return Err(self.wire_failure(error));
            }
            if deadline.is_some_and(|deadline| now >= deadline) {
                return Err(timed_out("timed out waiting for the server"));
            }
            let end = match (deadline, give_up) {
                (Some(deadline), Some(give_up)) => Some(deadline.min(give_up)),
                (deadline, give_up) => deadline.or(give_up),
            };
            match self.dial_again(end.map_or(Duration::MAX, |end| end - now)) {
                // A server that answered the hello and closed at once is
                // tried again, as one that did not answer is.
                Ok(fresh) => match &fresh.failed {
                    Some(failure) => last = format!(": {}", failure.to_error()),
                    None => {
                        self.adopt(fresh);
                        return Ok(());
                    }
                },
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    self.again = None;
                    return Err(error);
                }
                Err(error) => last = format!(": {error}"),
            }
            let wait = if let Some(again) = self.again.as_deref_mut() {
                let cap = again.pause;
                again.pause = cap.saturating_mul(2).min(MAX_REDIAL_PAUSE);
                again.rng.jitter(cap)
            } else {
                FIRST_REDIAL_PAUSE
            };
            let left = end.map_or(wait, |end| end.saturating_duration_since(Instant::now()));
            let sleep_for = wait.min(left);
            if !sleep_for.is_zero() {
                thread::sleep(sleep_for);
            }
        }
    }

    /// Makes a new connection to where this one was made. Connecting, the
    /// handshake under TLS, the answer to the hello and, for an attached
    /// client, the `ATTACH` / `ATTACHED` exchange together have `left`, and at
    /// most [`HELLO_WAIT`]: one deadline, fixed before connecting.
    fn dial_again(&self, left: Duration) -> io::Result<Client> {
        let budget = left.min(HELLO_WAIT).max(Duration::from_millis(1));
        let deadline = Instant::now() + budget;
        let config = self.config.clone();
        let mut fresh = match &self.dial {
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "the address the connection was made to is not known",
                ));
            }
            Some(Dial::Plain(addr)) => {
                let stream = TcpStream::connect_timeout(addr, budget)?;
                Client::plain(stream, config, left_until(deadline))?
            }
            #[cfg(feature = "tls")]
            Some(Dial::Tls {
                addr,
                name,
                settings,
            }) => {
                let stream = TcpStream::connect_timeout(addr, budget)?;
                let (name, settings) = (name.clone(), Arc::clone(settings));
                Client::over_tls(stream, name, settings, config, Some(deadline))?
            }
            #[cfg(unix)]
            Some(Dial::Shm {
                path,
                wake,
                peer_uid,
            }) => Client::connect_shm_configured(
                path,
                config,
                *wake,
                *peer_uid,
                left_until(deadline),
            )?,
        };
        if let Some(expected) = self.pinned_cluster
            && fresh.cluster_id() != Some(expected)
        {
            return Err(cluster_mismatch_error(
                fresh.peer_addr().ok(),
                expected,
                fresh.cluster_id(),
            ));
        }
        if fresh.failed.is_none()
            && let Some(partition) = self.attach_to
            && fresh.supports_affine()
        {
            // A refused ATTACH is not an error: the connection remains an
            // ordinary one and still carries every kept request because
            // attached limits are no larger than hello limits.
            let _ = fresh.attach_within(partition, left_until(deadline))?;
        }
        Ok(fresh)
    }

    /// Takes over the connection of `fresh`, made to replace the one that
    /// was lost, and queues what is to be sent again on it.
    fn adopt(&mut self, fresh: Client) {
        let Client {
            stream,
            mut codec,
            mut inbox,
            rbuf,
            rpos,
            rlen,
            read_end,
            write_end,
            failed,
            socket_read_timeout,
            ..
        } = fresh;
        // The requests go on with the ids after those already given.
        codec.set_credential(self.credential.clone());
        codec.set_next_request(self.codec.next_request());
        self.stream = stream;
        self.codec = codec;
        self.rbuf = rbuf;
        self.rpos = rpos;
        self.rlen = rlen;
        self.read_end = read_end;
        self.write_end = write_end;
        self.failed = failed;
        self.socket_read_timeout = socket_read_timeout;
        let tick = self
            .write_timeout
            .map_or(STALL_TICK, |limit| limit.min(STALL_TICK));
        // Should the socket not take it, writes wait the tick the new
        // client set, which is never shorter.
        let _ = self.stream.set_write_timeout(Some(tick));
        while let Some(outbound) = inbox.pop() {
            self.promises.observe(&outbound);
            self.replay.push_event(WireEvent::Outbound(outbound));
        }
        self.down = false;
        self.ping_due = None;
        self.ping_queued = false;
        self.last_sent = Instant::now();
        self.last_heard = self.last_sent;
        if let Some(body) = self.awaiting_pong {
            // A new codec has room for a ping, so this does not fail.
            let _ = self.codec.ping(&body);
        }
        if let Some(again) = self.again.as_deref_mut() {
            again.pause = FIRST_REDIAL_PAUSE;
            again.initial_delay_pending = false;
            let mut backlog: Vec<RequestId> = again
                .open
                .iter()
                .filter(|(_, kept)| kept.is_some())
                .map(|(request, _)| *request)
                .collect();
            for request in again.subs.keys() {
                backlog.push(*request);
                again.resuming.insert(*request);
            }
            backlog.sort_unstable();
            // With nothing to send again, nothing on the new connection
            // waits for an answer.
            if backlog.is_empty() {
                again.since = None;
            }
            again.backlog = backlog.into();
        }
    }

    /// Queues what is to be sent again on a connection made again, as far
    /// as there is room in the output. A request that cannot be sent on the
    /// new connection, such as one over its limits, gets the client's own
    /// word, as one that may not be sent again does.
    fn top_up(&mut self) {
        let Some(again) = self.again.as_deref_mut() else {
            return;
        };
        while !self.codec.output_is_full() {
            let Some(request) = again.backlog.pop_front() else {
                break;
            };
            let message = match (again.open.get(&request), again.subs.get(&request)) {
                (Some(Some(message)), _) => Message::clone(message),
                (_, Some(sub)) => {
                    let mut message = Message::clone(&sub.message);
                    if let Some(mark) = sub.follow.mark() {
                        message = message.with_after(mark);
                        message.after_incarnation = sub.incarnation;
                    }
                    message
                }
                // Answered in the meantime.
                _ => continue,
            };
            match self.codec.request_with_id(message) {
                Ok(_) => {}
                Err(WireError::Request(error)) => {
                    again.forget(request);
                    self.lost.insert(request);
                    let why = format!("it could not be sent on the new connection: {error}");
                    self.replay.push_lost(request, Arc::from(why));
                }
                // The new connection is over too, and says so to the call.
                Err(_) => {
                    again.backlog.push_front(request);
                    break;
                }
            }
        }
    }

    /// Waits until there are bytes from the server to decode. `started` is
    /// when the call that is waiting began.
    fn fill(&mut self, started: Instant) -> io::Result<()> {
        // A ping is followed by a read before there can be another, however
        // short the interval.
        let mut may_ping = true;
        loop {
            if self.rpos < self.rlen {
                return Ok(());
            }
            if let Some(error) = self.read_ended() {
                return Err(error);
            }
            self.rpos = 0;
            self.rlen = 0;
            if self.rbuf.len() > READ_BUF {
                // The buffer grew to read ahead. That is over.
                self.rbuf.truncate(READ_BUF);
                self.rbuf.shrink_to_fit();
            }
            let quiet = |every: Duration| self.last_sent.elapsed() >= every;
            let can_ping = !self.codec.awaiting_attach() && !self.codec.awaiting_hello();
            if may_ping
                && can_ping
                && self.write_end.is_none()
                && self.keepalive().is_some_and(quiet)
            {
                self.keepalive_ping(started)?;
                may_ping = false;
                continue;
            }
            may_ping = true;
            let mut wait = can_ping.then(|| self.keepalive()).flatten();
            // Whether the server has been silent for too long is decided by
            // a read that begins once the wait for it has passed.
            let overdue = self.pong_overdue();
            if let Some(left) = self.pong_left() {
                let left = left.max(Duration::from_millis(1));
                wait = Some(wait.map_or(left, |tick| tick.min(left)));
            }
            if let Some(limit) = self.read_timeout {
                let spent = started.elapsed();
                if spent >= limit {
                    return Err(timed_out("timed out waiting for the server"));
                }
                // Right at the start the whole timeout is asked for, so that
                // the usual case asks for the same value every time and the
                // socket's setting can stay as it is.
                let left = if spent < Duration::from_millis(1) {
                    limit
                } else {
                    limit - spent
                };
                wait = Some(wait.map_or(left, |tick| tick.min(left)));
            }
            self.set_socket_read_timeout(wait)?;
            match self.stream.read(&mut self.rbuf) {
                Ok(0) => self.read_end = Some(ReadEnd::Eof),
                Ok(n) => {
                    self.rlen = n;
                    self.heard();
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => {
                    if overdue {
                        return Err(self.silent());
                    }
                    // Any other timeout is looked into at the top of the
                    // loop.
                }
                Err(error) => {
                    self.failed = Some(Failure::from_io(&error));
                    return Err(error);
                }
            }
        }
    }

    /// The error for the end of what the server sent, once the bytes read
    /// before it have been taken, if it has ended: the connection is then
    /// over.
    fn read_ended(&mut self) -> Option<io::Error> {
        match self.read_end.clone()? {
            ReadEnd::Eof => {
                let error = self.codec.end_of_stream();
                Some(self.wire_failure(error))
            }
            ReadEnd::Failed(failure) => {
                let error = failure.to_error();
                self.failed = Some(failure);
                Some(error)
            }
        }
    }

    /// Notes that something has come from the server, which shows that it
    /// is there.
    fn heard(&mut self) {
        self.last_heard = Instant::now();
        self.ping_due = None;
    }

    /// Whether a ping fell due and the wait for the server after it has
    /// passed.
    fn pong_overdue(&self) -> bool {
        match (self.ping_due, self.pong_wait) {
            (Some(due), Some(wait)) => due.elapsed() >= wait,
            _ => false,
        }
    }

    /// How much is left of the wait for the server after a ping fell due,
    /// if one did.
    fn pong_left(&self) -> Option<Duration> {
        let (due, wait) = (self.ping_due?, self.pong_wait?);
        Some(wait.saturating_sub(due.elapsed()))
    }

    /// The server has been silent for too long after a ping fell due: the
    /// connection is over, and what was in flight on it may or may not have
    /// been carried out.
    fn silent(&mut self) -> io::Error {
        let wait = self.pong_wait.unwrap_or_default();
        self.wire_failure(ClientError::OutcomeUnknown {
            request: None,
            why: format!("nothing came from the server for {wait:?} after a ping fell due"),
        })
    }

    /// Shows the server that the client is still there, when nothing else
    /// has been sent for a while. `started` is when the call that is waiting
    /// began.
    fn keepalive_ping(&mut self, started: Instant) -> io::Result<()> {
        self.queue_ping()?;
        // If the server will not take it but has sent something, that comes
        // first.
        self.send_queued(Some(started)).map(|_| ())
    }

    /// Queues a ping with an empty body, one whose answer nobody waits for,
    /// unless one is queued already or there is no room for it. It goes
    /// behind whatever else is queued: a server answers a ping at once,
    /// where a request may take long. Once it has been sent, a ping has
    /// fallen due.
    fn queue_ping(&mut self) -> io::Result<()> {
        if self.ping_queued || self.codec.output_is_full() {
            return Ok(());
        }
        if let Err(error) = self.codec.ping(&[]) {
            return Err(self.wire_failure(error));
        }
        self.ping_queued = true;
        Ok(())
    }

    /// Queues a ping behind a request that has just been queued, if nothing
    /// has gone either way for the keepalive interval: a connection that has
    /// been quiet that long may have gone without a word, and the call
    /// should find that out within the wait for the server, not only once it
    /// has waited the interval again. That is worth a ping only when the
    /// interval is the longer of the two.
    fn ping_if_quiet(&mut self) {
        let Some(every) = self.keepalive() else {
            return;
        };
        if self.pong_wait.is_none_or(|wait| wait >= every)
            || self.ping_due.is_some()
            || self.write_end.is_some()
            || self.last_sent.elapsed() < every
            || self.last_heard.elapsed() < every
        {
            return;
        }
        // A ping that cannot be queued now is sent later by the wait, as
        // ever.
        if !self.ping_queued && !self.codec.output_is_full() && self.codec.ping(&[]).is_ok() {
            self.ping_queued = true;
        }
    }

    /// Decodes what has been read into the queue for `recv`, as far as there
    /// is room in it across this connection and optional `extra`
    /// `(items, bytes)` queued elsewhere.
    fn take_arrived_with(&mut self, extra: Option<(usize, usize)>) -> io::Result<()> {
        while self.can_queue_more_with_replay(extra) {
            match self.next_event()? {
                Some(WireEvent::Outbound(outbound)) => self.inbox.push(outbound),
                Some(WireEvent::GoAway { code, detail }) => {
                    return Err(self.wire_failure(ClientError::GoneAway { code, detail }));
                }
                // The answer to a ping nobody is waiting for.
                Some(_) => {}
                None => break,
            }
        }
        Ok(())
    }

    /// Sends what is queued and returns whether all of it went out.
    ///
    /// While the server takes nothing, what it has sent is read ahead. For a
    /// call that is waiting for the server, `waiting` says since when: the
    /// function then returns `false` as soon as reading ahead brings
    /// anything in, so that the call can look at it, and gives up when the
    /// read timeout has passed. Without `waiting`, it goes on until
    /// everything is sent or there is no room to read ahead.
    fn send_queued(&mut self, waiting: Option<Instant>) -> io::Result<bool> {
        if let Some(failure) = &self.failed {
            return Err(failure.to_error());
        }
        // A connection that was lost takes nothing until it is made again.
        if self.down {
            return Ok(false);
        }
        self.top_up();
        if self.codec.output().is_empty() {
            return Ok(true);
        }
        if let Some(failure) = &self.write_end {
            return Err(failure.to_error());
        }
        let mut stalled: Option<Instant> = None;
        while !self.codec.output().is_empty() {
            match self.stream.write(self.codec.output()) {
                Ok(0) => {
                    let cause = Failure::Other(
                        io::ErrorKind::WriteZero,
                        "the connection took no bytes".into(),
                    );
                    return Err(self.writes_over(cause));
                }
                Ok(n) => {
                    self.codec.advance(n);
                    stalled = None;
                    self.last_sent = Instant::now();
                    self.top_up();
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => {
                    let since = *stalled.get_or_insert_with(Instant::now);
                    // A ping falls due as it would had the client been able
                    // to send one.
                    let quiet = |every: Duration| self.last_sent.elapsed() >= every;
                    if self.pong_wait.is_some() && self.keepalive().is_some_and(quiet) {
                        self.ping_due.get_or_insert_with(Instant::now);
                    }
                    let overdue = self.pong_overdue();
                    // A server that takes no more is, as a rule, waiting
                    // for its replies to be taken.
                    let room = self.read_ahead()?;
                    if self.read_end.is_some() {
                        let cause = Failure::Other(
                            io::ErrorKind::BrokenPipe,
                            "the server ended the connection before it took everything sent".into(),
                        );
                        return Err(self.writes_over(cause));
                    }
                    // Only a client that could read and found nothing can
                    // tell that the server is silent.
                    if overdue && room && self.ping_due.is_some() {
                        return Err(self.silent());
                    }
                    if let Some(started) = waiting {
                        if self.rpos < self.rlen {
                            return Ok(false);
                        }
                        if self
                            .read_timeout
                            .is_some_and(|limit| started.elapsed() >= limit)
                        {
                            return Err(timed_out("timed out waiting for the server"));
                        }
                    }
                    if !room {
                        return Err(receive_first(format!(
                            "the server is not taking requests, and {} bytes of what it sent \
                             are waiting to be received",
                            self.rlen - self.rpos
                        )));
                    }
                    if self
                        .write_timeout
                        .is_some_and(|limit| since.elapsed() >= limit)
                    {
                        return Err(timed_out("timed out sending to the server"));
                    }
                }
                Err(error) => return Err(self.writes_over(Failure::from_io(&error))),
            }
        }
        self.last_sent = Instant::now();
        if self.ping_queued {
            self.ping_queued = false;
            if self.pong_wait.is_some() {
                self.ping_due.get_or_insert_with(Instant::now);
            }
        }
        Ok(true)
    }

    /// Reads what the server has already sent, without waiting for more, so
    /// that a server which has stopped reading until its replies are taken
    /// can go on. Returns whether there was room for all of it.
    fn read_ahead(&mut self) -> io::Result<bool> {
        if self.read_end.is_some() {
            return Ok(true);
        }
        if !self.read_room() {
            return Ok(false);
        }
        // The socket does not wait while this reads; it waits again for the
        // reads that do.
        self.stream.set_nonblocking(true)?;
        let room = self.read_what_is_there();
        self.stream.set_nonblocking(false)?;
        Ok(room)
    }

    /// The reading for [`Client::read_ahead`], on a socket that does not
    /// wait.
    fn read_what_is_there(&mut self) -> bool {
        loop {
            if self.read_end.is_some() {
                return true;
            }
            if !self.read_room() {
                return false;
            }
            match self.stream.read(&mut self.rbuf[self.rlen..]) {
                Ok(0) => self.read_end = Some(ReadEnd::Eof),
                Ok(n) => {
                    self.rlen += n;
                    self.heard();
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_timeout(&error) => return true,
                Err(error) => self.read_end = Some(ReadEnd::Failed(Failure::from_io(&error))),
            }
        }
    }

    /// Makes room behind the bytes already read, by moving them to the front
    /// or by growing the buffer as far as it may grow. Returns whether there
    /// is room.
    fn read_room(&mut self) -> bool {
        if self.rpos == self.rlen {
            self.rpos = 0;
            self.rlen = 0;
        }
        if self.rlen < self.rbuf.len() {
            return true;
        }
        if self.rpos > 0 {
            self.rbuf.copy_within(self.rpos..self.rlen, 0);
            self.rlen -= self.rpos;
            self.rpos = 0;
            return true;
        }
        if self.rbuf.len() >= self.max_read_ahead {
            return false;
        }
        let grown = self.rbuf.len().saturating_mul(2).min(self.max_read_ahead);
        self.rbuf.resize(grown, 0);
        true
    }

    /// Sets the socket's read timeout, unless it is already set to that.
    /// It is never more than [`SOCKET_WAIT_MOST`].
    fn set_socket_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        let timeout = timeout.map(|timeout| timeout.min(SOCKET_WAIT_MOST));
        if self.socket_read_timeout != timeout {
            self.stream.set_read_timeout(timeout)?;
            self.socket_read_timeout = timeout;
        }
        Ok(())
    }

    /// Nothing more can be sent. A server says why before it closes a
    /// connection, so this looks through what the server has sent for the
    /// reason, keeps the replies it finds on the way, and returns the error
    /// to report.
    ///
    /// A client that connects again keeps them with what it hands out
    /// first, behind what is kept already. If it makes the loss good, the
    /// call that goes on after it sees each of them, in the order they
    /// came, as it would have had they been read while it waited. If not,
    /// a call that sends, or that waits for one reply in particular,
    /// returns the error at once; [`recv`](Client::recv) and
    /// [`Pipeline::recv`] hand them out first, in the order they came,
    /// behind what was waiting already, and only then the error. A client
    /// that does not connect again keeps them for [`recv`](Client::recv),
    /// as far as there is room.
    fn writes_over(&mut self, cause: Failure) -> io::Error {
        self.write_end = Some(cause.clone());
        if self.read_ahead().is_err() {
            return cause.to_error();
        }
        let again = self.again.is_some();
        while again || !self.inbox.is_full() {
            let event = match again {
                // What is kept already stays ahead of these.
                true => self.decode_read(),
                false => self.next_event(),
            };
            match event {
                Ok(Some(WireEvent::GoAway { code, detail })) => {
                    return self.wire_failure(ClientError::GoneAway { code, detail });
                }
                Ok(Some(event)) if again => self.replay.push_event(event),
                Ok(Some(WireEvent::Outbound(outbound))) => self.inbox.push(outbound),
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(error) => return error,
            }
        }
        cause.to_error()
    }

    /// Turns a protocol error into the error to return, and remembers it if
    /// it ends the connection.
    fn wire_failure(&mut self, error: impl Into<ClientError>) -> io::Error {
        let error = error.into();
        if error.is_fatal() {
            self.failed = Some(Failure::Wire(error.clone()));
        }
        wire_error(error)
    }
}

/// A command for [`Client::command_batch`].
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BatchCmd<'a> {
    /// The command's name.
    pub name: &'a [u8],
    /// The key the command is for, which decides where it runs.
    pub key: &'a [u8],
    /// What the command carries.
    pub payload: &'a [u8],
    /// The key that makes the command safe to repeat, if it has one: see
    /// [`Client::command_idem`].
    pub idem: Option<IdemKey>,
}

impl<'a> BatchCmd<'a> {
    /// A command with a name, a key and a payload.
    pub fn new<N, K, P>(name: &'a N, key: &'a K, payload: &'a P) -> BatchCmd<'a>
    where
        N: AsRef<[u8]> + ?Sized,
        K: AsRef<[u8]> + ?Sized,
        P: AsRef<[u8]> + ?Sized,
    {
        BatchCmd {
            name: name.as_ref(),
            key: key.as_ref(),
            payload: payload.as_ref(),
            idem: None,
        }
    }

    /// The same command, made safe to repeat with `idem`.
    pub fn with_idem(self, idem: IdemKey) -> BatchCmd<'a> {
        BatchCmd {
            idem: Some(idem),
            ..self
        }
    }

    /// The message that carries the command.
    fn message(&self) -> Message {
        let message = Message::command(
            0,
            Bytes::copy_from_slice(self.name),
            Bytes::copy_from_slice(self.key),
            Bytes::copy_from_slice(self.payload),
        );
        match self.idem {
            Some(idem) => message.with_idem(idem),
            None => message,
        }
    }
}

/// Requests in flight on a [`Client`], at most a set number at a time,
/// made by [`Client::pipeline`].
///
/// A request counts as in flight from when it is queued until its answer
/// arrives: its final reply, or for a subscribe the first. An answer that
/// was read while a write failed, on a connection that is not made again,
/// counts once it is received. When as many as allowed are in flight,
/// [`send`](Pipeline::send) and [`send_batch`](Pipeline::send_batch) first
/// wait for answers. What arrives while they wait is kept, in order, for
/// [`recv`](Pipeline::recv), up to the client's limit on what may wait to
/// be received: past that they fail with [`io::ErrorKind::WouldBlock`], as
/// a call does, and go on once some replies have been received.
///
/// With connecting again on ([`Client::set_reconnect`]), they can fail with
/// [`io::ErrorKind::WouldBlock`] while fewer than
/// [`max_in_flight`](Pipeline::max_in_flight) requests are in flight as
/// well: after a lost connection, while what it left to be handed out and
/// what was waiting already are together at the limit of
/// [`Client::set_max_queued`] or [`Client::set_max_queued_bytes`]. Nothing
/// is sent, and what waits is kept: call [`recv`](Pipeline::recv) to take
/// some of it, then send again.
///
/// ```no_run
/// use zero_rs_client::{Client, Message};
///
/// fn main() -> std::io::Result<()> {
///     let mut client = Client::connect("127.0.0.1:7000")?;
///     let mut pipeline = client.pipeline(64);
///     for n in 0..1000 {
///         let mut batch: Vec<Message> = (0..16)
///             .map(|i| Message::command(0, "deposit", format!("account-{}", n * 16 + i), "1"))
///             .collect();
///         pipeline.send_batch(&mut batch)?;
///     }
///     // What is unanswered, and what has come and not been taken.
///     while pipeline.in_flight() + pipeline.waiting() > 0 {
///         let reply = pipeline.recv()?;
///         println!("{}: {:?}", reply.request, reply.reply);
///     }
///     Ok(())
/// }
/// ```
#[derive(Debug)]
pub struct Pipeline<'a> {
    client: &'a mut Client,
    max: usize,
    /// The ids of the requests sent through the pipeline that have not been
    /// answered, each with how many such requests carry it: a subscribe and
    /// the unsubscribe that ends it share one.
    open: HashMap<RequestId, usize>,
    /// How many requests sent through the pipeline have not been answered.
    in_flight: usize,
    /// The answers in the client's queue that were counted when they
    /// arrived, while the pipeline waited for room, by id, each with how
    /// many of them carry it. The rest are counted as they are received.
    counted: HashMap<RequestId, usize>,
    /// How many of the replies and pushes at the front of the client's
    /// queue were there before the pipeline was made. They came before any
    /// of its requests were sent, so they answer none of them, whatever
    /// their ids.
    before: usize,
}

impl Pipeline<'_> {
    /// The most requests that may be in flight at once.
    pub fn max_in_flight(&self) -> usize {
        self.max
    }

    /// How many requests sent through the pipeline have not been answered.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// How many replies and pushes have arrived and wait for
    /// [`recv`](Pipeline::recv), as [`Client::waiting`] says.
    pub fn waiting(&self) -> usize {
        self.client.waiting()
    }

    /// Queues a message, as [`Client::send`] does, once there is room for it
    /// under the limit, and returns its request id.
    pub fn send(&mut self, message: Message) -> io::Result<RequestId> {
        self.make_room(1)?;
        let request = self.client.send(message)?;
        self.opened(request);
        Ok(request)
    }

    /// Queues messages to go together in one frame, as
    /// [`Client::send_batch`] does, once there is room for all of them under
    /// the limit. A batch larger than the limit waits until nothing is in
    /// flight.
    pub fn send_batch(&mut self, messages: &mut [Message]) -> io::Result<()> {
        self.make_room(messages.len())?;
        self.client.send_batch(messages)?;
        for message in messages.iter() {
            self.opened(message.request);
        }
        Ok(())
    }

    /// Returns the next reply or push, waiting for it if none has arrived,
    /// as [`Client::recv`] does.
    pub fn recv(&mut self) -> io::Result<Outbound> {
        // An answer that waits in the queue is counted as it is taken from
        // there, unless it was counted when it arrived or came before the
        // pipeline. A write that fails on a connection that is not made
        // again puts what it read there uncounted (DX11908).
        if let Some(outbound) = self.client.inbox.pop() {
            if self.before > 0 {
                self.before -= 1;
            } else if answers(&outbound.reply) && !self.uncount(outbound.request) {
                self.answered(outbound.request);
            }
            return self.client.delivered(outbound);
        }
        // A request the client may not send again is answered too, by the
        // client's own word.
        let outbound = self.client.take_next()?;
        if answers(&outbound.reply) {
            self.answered(outbound.request);
        }
        self.client.delivered(outbound)
    }

    /// Waits until `n` more requests fit under the limit, keeping what
    /// arrives for `recv`.
    fn make_room(&mut self, n: usize) -> io::Result<()> {
        let most = self.max.saturating_sub(n);
        self.count_queued_in_inbox();
        while self.in_flight > most {
            let open = &self.open;
            let outbound = self.client.wait(|event| match event {
                WireEvent::Outbound(outbound)
                    if answers(&outbound.reply) && open.contains_key(&outbound.request) =>
                {
                    ControlFlow::Break(outbound)
                }
                other => ControlFlow::Continue(other),
            })?;
            // The answer is counted now, and goes to the queue for `recv`
            // with what came before it. There is room: a wait stops before
            // the queue is full.
            self.answered(outbound.request);
            *self.counted.entry(outbound.request).or_insert(0) += 1;
            self.client.inbox.push(outbound);
        }
        Ok(())
    }

    /// Accounts for any open pipeline answers already moved into `client.inbox`
    /// by an earlier nested wait (such as incarnation boundary resolution).
    fn count_queued_in_inbox(&mut self) {
        if self.in_flight == 0 {
            return;
        }
        let mut seen: HashMap<RequestId, usize> = HashMap::new();
        for outbound in self.client.inbox.iter_from(self.before) {
            if answers(&outbound.reply)
                && (self.open.contains_key(&outbound.request)
                    || self.counted.contains_key(&outbound.request))
            {
                *seen.entry(outbound.request).or_insert(0) += 1;
            }
        }
        for (request, total_in_inbox) in seen {
            let already = self.counted.get(&request).copied().unwrap_or(0);
            if total_in_inbox > already {
                let open_left = self.open.get(&request).copied().unwrap_or(0);
                let newly = (total_in_inbox - already).min(open_left);
                for _ in 0..newly {
                    self.answered(request);
                }
                if newly > 0 {
                    *self.counted.entry(request).or_insert(0) += newly;
                }
            }
        }
    }

    /// Counts a request that has been sent.
    fn opened(&mut self, request: RequestId) {
        *self.open.entry(request).or_insert(0) += 1;
        self.in_flight += 1;
    }

    /// Takes back one answer under `request` that was counted when it
    /// arrived, and says whether there was one.
    fn uncount(&mut self, request: RequestId) -> bool {
        let Some(count) = self.counted.get_mut(&request) else {
            return false;
        };
        *count -= 1;
        if *count == 0 {
            self.counted.remove(&request);
        }
        true
    }

    /// Counts the answer to a request, if one sent through the pipeline is
    /// waiting for it.
    fn answered(&mut self, request: RequestId) {
        if let Some(count) = self.open.get_mut(&request) {
            *count -= 1;
            if *count == 0 {
                self.open.remove(&request);
            }
            self.in_flight -= 1;
        }
    }
}

/// Whether a request sent over the native wire protocol is safe to repeat:
/// unlike carrier-side gateway bindings, the native wire format encodes only
/// [`Message::idem`] and never sends [`Message::idem_input`], so a `Command`
/// carrying only `idem_input` has no deduplication key on the server.
pub(crate) fn native_safe_to_repeat(message: &Message) -> bool {
    match message.kind {
        Kind::Command => message.idem.is_some(),
        _ => message.safe_to_repeat(),
    }
}

/// Whether a reply answers the request it carries the id of, which is then
/// no longer in flight: a final reply, or the first reply to a subscribe.
fn answers(reply: &Reply) -> bool {
    reply.is_final() || matches!(reply, Reply::Subscribed { .. })
}

/// The `io::Error` for a protocol or typed server error, which it carries inside.
pub(crate) fn wire_error(error: impl Into<ClientError>) -> io::Error {
    let error = error.into();
    let kind = match &error {
        ClientError::Request(_) => io::ErrorKind::InvalidInput,
        ClientError::OutputFull { .. } => io::ErrorKind::WouldBlock,
        ClientError::Protocol(_) => io::ErrorKind::InvalidData,
        ClientError::GoneAway { .. } | ClientError::Closed | ClientError::OutcomeUnknown { .. } => {
            io::ErrorKind::ConnectionAborted
        }
        ClientError::Truncated => io::ErrorKind::UnexpectedEof,
        ClientError::PositionLost { .. }
        | ClientError::NotCaughtUp { .. }
        | ClientError::Refused(_) => io::ErrorKind::Other,
    };
    io::Error::new(kind, error)
}

/// Formats a [`io::ErrorKind::PermissionDenied`] error for a `ServerHello`
/// `cluster_id` mismatch against a pinned fleet identity.
pub(crate) fn cluster_mismatch_error(
    addr: Option<SocketAddr>,
    expected: u64,
    actual: Option<u64>,
) -> io::Error {
    let actual_text = actual.map_or_else(|| "none".to_string(), |id| id.to_string());
    let where_text = addr.map_or_else(|| "server".to_string(), |a| format!("server at {a}"));
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{where_text} reported cluster_id {actual_text}, expected pinned cluster_id {expected}"
        ),
    )
}

/// Whether a connection that ended with `error` was lost, and may be made
/// again: not when the server broke the protocol, refused the client or
/// what it sent, or TLS failed, and not for a limit the caller set.
fn reconnectable(error: &io::Error) -> bool {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
    {
        Some(
            ClientError::Closed
            | ClientError::Truncated
            | ClientError::OutcomeUnknown { request: None, .. },
        ) => true,
        Some(ClientError::GoneAway { code, .. }) => !matches!(
            code,
            RefusalCode::BadMessage
                | RefusalCode::TooLarge
                | RefusalCode::Unauthorized
                | RefusalCode::Forbidden
                | RefusalCode::Unsupported
        ),
        Some(_) => false,
        None => !matches!(
            error.kind(),
            io::ErrorKind::InvalidData
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::TimedOut
                | io::ErrorKind::WouldBlock
        ),
    }
}

/// The error for a timeout that the caller set.
fn timed_out(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, what)
}

/// The error for a call that cannot go on until replies have been received.
fn receive_first(what: String) -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, what)
}

/// Whether a socket call gave up because its timeout passed. Which of the
/// two kinds that is depends on the platform.
fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Refuses a timeout of zero, which the operating system does not take.
fn nonzero(timeout: Option<Duration>) -> io::Result<Option<Duration>> {
    match timeout {
        Some(timeout) if timeout.is_zero() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a timeout of zero is not allowed; `None` means no timeout",
        )),
        other => Ok(other),
    }
}

/// What is left until `deadline`, and never less than a millisecond, since a
/// socket does not take a timeout of zero.
/// The longest one read on the socket is told to wait. Some systems refuse
/// a longer one, and a read that times out has the client look at its own
/// limits again, so a longer wait is made of several.
const SOCKET_WAIT_MOST: Duration = Duration::from_secs(24 * 60 * 60);

fn left_until(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(1))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;

    use zr_wire::frame::{self, ServerHello};

    use super::*;

    /// A client, and the server's end of its connection, which has taken
    /// the client's opening bytes and answered its hello.
    fn pair() -> (Client, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        // The client waits for the answer while it connects.
        let answer = thread::spawn(move || {
            // The preface, then the hello in a frame of its own.
            let mut opening = [0u8; zr_wire::PREFACE.len() + 5 + frame::CLIENT_HELLO_LEN];
            server.read_exact(&mut opening).unwrap();
            let mut out = Vec::new();
            frame::put_server_hello(&mut out, &ServerHello::new()).unwrap();
            server.write_all(&out).unwrap();
            server
        });
        let client = Client::from_stream(stream, ClientConfig::default()).unwrap();
        (client, answer.join().unwrap())
    }

    /// Times too long for the clock to count to are taken as none: a
    /// connect timeout, a read timeout and the time to connect again in.
    /// The client connects, connects again once its connection is lost, and
    /// nothing panics.
    #[test]
    fn times_too_long_to_count_are_taken_as_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = thread::spawn(move || {
            let mut kept = Vec::new();
            for _ in 0..2 {
                let (mut server, _) = listener.accept().unwrap();
                let mut opening = [0u8; zr_wire::PREFACE.len() + 5 + frame::CLIENT_HELLO_LEN];
                server.read_exact(&mut opening).unwrap();
                let mut out = Vec::new();
                frame::put_server_hello(&mut out, &ServerHello::new()).unwrap();
                server.write_all(&out).unwrap();
                kept.push(server);
            }
            kept
        });
        let tried = thread::spawn(move || -> io::Result<()> {
            let mut client = Client::connect_timeout(&addr, Duration::MAX)?;
            client.set_read_timeout(Some(Duration::MAX))?;
            client.set_reconnect(Some(Duration::MAX))?;
            client.lose("the test let the connection go".to_string());
            client.keep_alive()?;
            assert!(!client.down, "the client did not connect again");
            Ok(())
        })
        .join();
        assert!(
            tried.is_ok(),
            "the client panicked on a time too long to count"
        );
        tried.unwrap().unwrap();
        drop(serving.join().unwrap());
    }

    /// A handshake timeout too long for the clock to count to is taken as
    /// none: the handshake waits as long as it takes, here until the server
    /// closes the connection, and nothing panics.
    #[cfg(feature = "tls")]
    #[test]
    fn a_handshake_timeout_too_long_to_count_is_taken_as_none() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        drop(server);
        let tried = thread::spawn(move || {
            Client::from_stream_tls(
                stream,
                "localhost",
                rustls::RootCertStore::empty(),
                ClientConfig::default(),
                Some(Duration::MAX),
            )
            .map(|_| ())
        })
        .join();
        assert!(
            tried.is_ok(),
            "the client panicked on a handshake timeout too long to count"
        );
        assert!(
            tried.is_ok_and(|outcome| outcome.is_err()),
            "a handshake with a server that had closed succeeded"
        );
    }

    /// The interval set is held to a third of the server's idle timeout,
    /// taken to be 60 seconds where the hello does not give it.
    #[test]
    fn the_keepalive_is_held_to_a_third_of_the_servers_idle_timeout() {
        let s = Duration::from_secs;
        let ms = Duration::from_millis;
        assert_eq!(keepalive_within(Some(DEFAULT_KEEPALIVE), None), Some(s(20)));
        assert_eq!(keepalive_within(Some(s(25)), None), Some(s(20)));
        assert_eq!(keepalive_within(Some(s(5)), None), Some(s(5)));
        assert_eq!(
            keepalive_within(Some(DEFAULT_KEEPALIVE), Some(150)),
            Some(ms(50))
        );
        assert_eq!(keepalive_within(Some(s(20)), Some(600_000)), Some(s(20)));
        assert_eq!(keepalive_within(Some(ms(10)), Some(150)), Some(ms(10)));
        assert_eq!(keepalive_within(Some(s(20)), Some(0)), Some(MIN_KEEPALIVE));
        assert_eq!(keepalive_within(None, Some(150)), None);
        assert_eq!(keepalive_within(None, None), None);
    }

    #[test]
    fn reading_ahead_takes_what_is_there_without_waiting_for_more() {
        let (mut client, mut server) = pair();
        client
            .set_socket_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let started = Instant::now();
        for _ in 0..100 {
            assert!(client.read_ahead().unwrap());
        }
        let spent = started.elapsed();
        assert!(
            spent < Duration::from_secs(5),
            "reading ahead of nothing 100 times took {spent:?}"
        );

        server.write_all(b"pong").unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while client.rlen - client.rpos < 4 {
            assert!(Instant::now() < deadline, "the bytes never came");
            assert!(client.read_ahead().unwrap());
        }
        assert_eq!(&client.rbuf[client.rpos..client.rlen], b"pong");

        // The socket waits again for the calls that do wait.
        client
            .set_socket_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let started = Instant::now();
        let mut buf = [0u8; 16];
        let error = client.stream.read(&mut buf).unwrap_err();
        assert!(is_timeout(&error), "{error}");
        assert!(started.elapsed() >= Duration::from_millis(15));
    }

    #[test]
    fn backoff_rng_stays_within_cap_and_differs_across_clients() {
        let mut rngs: Vec<BackoffRng> = (0..16).map(|_| BackoffRng::from_os()).collect();
        let caps = [Duration::ZERO, FIRST_REDIAL_PAUSE, MAX_REDIAL_PAUSE];
        for cap in caps {
            let mut seen = BTreeSet::new();
            for rng in &mut rngs {
                for _ in 0..8 {
                    let wait = rng.jitter(cap);
                    assert!(wait <= cap, "jitter {wait:?} exceeded cap {cap:?}");
                }
                seen.insert(rng.jitter(cap));
            }
            if cap > Duration::ZERO {
                assert!(
                    seen.len() > 1,
                    "expected distinct jitter samples across clients for cap {cap:?}"
                );
            }
        }
    }

    #[test]
    fn recv_within_with_and_try_recv_nonblocking_with_respect_shared_budget() {
        let (mut client, mut server) = pair();
        client.set_max_queued(4);
        let mut wire = Vec::new();
        for req in 1..=3u64 {
            let out = Outbound::new(
                req,
                Reply::Answer {
                    position: Position {
                        partition: 0,
                        lsn: Lsn(req),
                    },
                    body: Bytes::from_static(b"ok"),
                },
            );
            let mut body = Vec::new();
            zr_gateway::codec::encode_outbound(&out, &mut body);
            let len = u32::try_from(1 + body.len()).unwrap();
            wire.extend_from_slice(&len.to_le_bytes());
            wire.push(frame::OUTBOUND);
            wire.extend_from_slice(&body);
        }
        server.write_all(&wire).unwrap();
        server.flush().unwrap();

        // Wait until all 3 replies arrive in the socket buffer.
        let deadline = Instant::now() + Duration::from_secs(5);
        while client.rlen < wire.len() {
            assert!(Instant::now() < deadline, "mock replies never arrived");
            assert!(client.read_ahead().unwrap());
        }
        assert!(client.has_buffered_input());

        // With 2 items already queued on sibling connections, decoding stops at
        // 2 more (4 total): 1 returned and 1 left in `inbox`, leaving reply 3
        // unread in `rbuf`.
        let first = client
            .try_recv_nonblocking_with(Some((2, 0)))
            .unwrap()
            .expect("first reply");
        assert_eq!(first.request, 1);
        assert_eq!(client.waiting(), 1);
        assert!(client.rpos < client.rlen);
        assert!(client.has_buffered_input());

        let second = client.pop_buffered_with(Some((2, 0))).unwrap().unwrap();
        assert_eq!(second.request, 2);
        assert_eq!(client.waiting(), 0);
        assert!(client.has_buffered_input());

        // Even with 3 items queued elsewhere, `recv_within_with` returns the
        // remaining reply directly without pushing past the shared budget.
        let third = client
            .recv_within_with(Duration::from_secs(1), Some((3, 0)))
            .unwrap();
        assert_eq!(third.request, 3);
        assert_eq!(client.waiting(), 0);
        assert!(!client.has_buffered_input());
    }
}
