//! An edge thread: its own event loop, its own connections, its own edge
//! port to the partitions and its own gateway.
//!
//! One loop does everything for the connections it holds: it reads their
//! sockets, drives their carriers, hands what they submit to the gateway,
//! delivers what the partitions answer and writes what is to be sent. It
//! sleeps in the operating system's poll, and a partition with something
//! for it wakes it through the poll's waker.
//!
//! HTTP/3 is served by every edge where each has UDP sockets of its own,
//! and otherwise by the first: for each HTTP/3 listener an edge holds a UDP
//! socket and the QUIC endpoint of every connection made through it. An
//! edge that reads a datagram of another edge's connection passes it on
//! (see [`Steer`]).

use std::any::Any;
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::fd::RawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use mio::net::{TcpListener, UdpSocket};
use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token, Waker};
use quinn_udp::{EcnCodepoint, RecvMeta, UdpSockRef, UdpSocketState};
use zr_base::Slab;
use zr_base::slab::slot;
use zr_core::{App, Nanos, PartitionId, Refusal, RefusalCode};
use zr_gateway::carrier::AttachedLimits;
use zr_gateway::{
    Budget, Carrier, Charge, Checks, ConnEvent, ConnGate, ConnInfo, ConnState, Connection, Gateway,
    Outbound, Read as StreamRead, Reply, RequestId, StreamError, StreamId, StreamKind, Taken,
    Transport, VerifiedName,
};
use zr_h1::H1Carrier;
use zr_h2::H2Carrier;
use zr_h3::H3Carrier;
use zr_h3::error::{H3_EXCESSIVE_LOAD, H3_NO_ERROR};
use zr_io::{Clock, SystemClock};
use zr_mqtt::MqttCarrier;
#[cfg(feature = "latency-breakdown")]
use zr_runtime::{AtomicLatencyBreakdown, RequestStamps, stamp_now};
use zr_runtime::{EdgePort, EventKind, EventLevel, Profile};
use zr_smtp::SmtpCarrier;
use zr_transport::pki_types::CertificateDer;
use zr_transport::shm::{
    ShmHandshake, ShmLink, ShmRawServerConfig, ShmServerHandshake, ShmWakeMode,
};
use zr_transport::{BlockPool, ByteLink, ClientCerts, QuicEndpoint, QuicHandle, TcpLink, TlsLink};
use zr_web::{GatewayHandler, WebTally};
use zr_wire::WireCarrier;

use crate::backend::{Delivery, EdgeBackend, delivery};
use crate::config::{EdgeFailure, Protocol};
use crate::conn::{Choice, Conn, Flush, Held, Phase, READ_BUDGET, READ_CHUNK, Upgrade};
use crate::dock::{DockedConn, PlaceGuard, ResidentBlock, ReturnQueue, ReturnTicket};
use crate::door::{Full, Source, Sources};
use crate::server::{Change, Shared};
use crate::share::{FrameAllowance, Sharing};
use crate::stats::{EdgeBlock, EdgeCounts, EdgeIoOffloadStats, Label, Mark};
use crate::steer::{Arrival, Steer};
use crate::udp::{Reads, Turn};

/// The poll token of the waker.
pub(crate) const WAKER: Token = Token(usize::MAX);

/// Why a connection whose client's certificate a reload no longer trusts
/// is closed, as an HTTP/3 peer is told.
const UNTRUSTED: &[u8] = b"the client's certificate is no longer trusted";
/// The most the loop sleeps without a reason to wake.
const MAX_WAIT: Duration = Duration::from_millis(100);
/// How many times one connection is served in a row before others get a
/// turn.
const ROUNDS: usize = 4;
/// How many outcomes are delivered before the sockets get a turn.
const OUTCOME_BURST: usize = 4096;
/// How many connections are taken from one listener before the rest of the
/// loop gets a turn. A listener with more stays marked, and is gone back to
/// in the next turn (DX11105).
const ACCEPT_BURST: usize = 64;
/// How many connections are taken from one listener when shutdown begins,
/// to be told that the server is shutting down. It is several times what
/// the system queues for a listener, so it takes every connection that
/// waited at that moment (DX11105).
const DRAIN_BURST: usize = 1024;
/// How many datagrams are read from one UDP socket before the rest of the
/// loop gets a turn.
const DATAGRAM_BURST: usize = 1024;

/// How many messages one read of a UDP socket may take, where the system
/// reads several in one call. A message is one datagram, or several of the
/// same size from one sender that the system put together.
const RX_SLOTS: usize = if quinn_udp::BATCH_SIZE < 8 {
    quinn_udp::BATCH_SIZE
} else {
    8
};
/// The most connections an edge's table holds, whatever the configuration
/// says. A TCP connection's poll token is its slot number, so this keeps
/// every such token below 2^31: whole on a 32-bit target, and clear of the
/// waker's and the listeners' tokens at the top.
const MOST_SLOTS: usize = (1 << 31) - 1;

/// How long a wake-mode shared-memory connection waits before retrying an
/// outbound flush when the peer's `s2c` ring is full (1 ms).
const SHM_TX_RETRY_NS: Nanos = 1_000_000;

/// The poll token of listener `i`.
pub(crate) fn listener_token(i: usize) -> Token {
    Token(usize::MAX - 1 - i)
}

/// The poll token of the optional Unix-domain shared-memory listener.
pub(crate) fn shm_listener_token(listeners: usize) -> Token {
    Token(usize::MAX - 1 - listeners)
}

/// The poll token of the optional `io_uring` multishot receive ring.
pub(crate) fn uring_recv_token(listeners: usize) -> Token {
    Token(usize::MAX - 2 - listeners)
}

/// Clears `INTERNAL_TAG_BIT` from a connection key so it is always a valid
/// caller tag for [`zr_io::uring_buf_ring::UringRecvRing::arm_recv_multishot`].
fn conn_uring_tag(id: u64) -> u64 {
    id & !zr_io::uring_buf_ring::INTERNAL_TAG_BIT
}

/// The poll token of the TCP connection `id`: its slot in the edge's table.
fn conn_token(id: u64) -> Token {
    Token(slot(id) as usize)
}

/// The TCP connection whose poll token is `token`, if there is one.
fn token_conn<T>(conns: &Slab<T>, token: Token) -> Option<u64> {
    u32::try_from(token.0).ok().and_then(|at| conns.key_at(at))
}

/// How many connections the edge's table may hold.
fn table_limit(max_connections: usize) -> usize {
    max_connections.min(MOST_SLOTS)
}

/// What an edge thread is started with. Everything here can cross threads.
pub(crate) struct EdgeParts<A: App> {
    /// The edge's place among the edges.
    pub(crate) index: usize,
    pub(crate) poll: Poll,
    pub(crate) port: EdgePort<A>,
    pub(crate) checks: Checks,
    /// The TCP listeners, by their place in the configuration. The places
    /// of UDP listeners are empty.
    pub(crate) listeners: Vec<Option<(Protocol, TcpListener)>>,
    /// Optional Unix-domain socket listener for local shared-memory native
    /// (`zr1`) connections.
    pub(crate) shm_listener: Option<UnixListener>,
    /// The HTTP/3 listeners this edge serves.
    pub(crate) quic: Vec<QuicSide>,
    /// How datagrams are passed between edges, where every edge serves
    /// HTTP/3.
    pub(crate) steer: Option<Steer>,
    pub(crate) shared: Arc<Shared>,
    /// Per-edge queue where partition residents return accounting tickets when
    /// lent attached connections close.
    pub(crate) returns: Arc<ReturnQueue>,
    /// Whole-pool charge held against `shared.budget` for this edge's
    /// [`BlockPool`], released automatically when the edge ends.
    pub(crate) pool_charge: Charge,
    /// What the runtime's memory settings ask of the memory the edge takes
    /// for itself as it starts.
    pub(crate) memory: EdgeMemory,
}

/// The runtime's settings for memory that bear on an edge's own: whether it
/// is offered huge pages and touched when the edge starts, as the runtime's
/// is at the end of its start.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct EdgeMemory {
    /// [`RuntimeConfig::prefault`](zr_runtime::RuntimeConfig::prefault).
    pub(crate) prefault: bool,
    /// [`RuntimeConfig::huge_pages`](zr_runtime::RuntimeConfig::huge_pages).
    pub(crate) huge_pages: bool,
}

impl EdgeMemory {
    /// Where either setting is on, finds the regions of the process's
    /// private memory that hold the calling thread's stack and each of
    /// `addresses`, then offers huge pages to them where `huge_pages` is on
    /// and touches them where `prefault` is. Each region is taken whole, not
    /// only the part an address points into: for a buffer from the
    /// allocator, the allocator's region or the heap that holds it, with
    /// whatever else is in it; for the stack, all of the thread's stack.
    /// What a region holds is not changed, and a refusal of the system is
    /// passed over: the runtime has named the setting in its health at its
    /// start.
    fn settle(self, addresses: &[usize]) {
        if !self.prefault && !self.huge_pages {
            return;
        }
        let Ok(regions) = zr_io::mem::private_regions() else {
            return;
        };
        let here = 0u8;
        let stack = std::hint::black_box(&here) as *const u8 as usize;
        let mut held: Vec<zr_io::mem::Region> = Vec::new();
        for address in std::iter::once(stack).chain(addresses.iter().copied()) {
            if let Some(region) = regions.iter().find(|region| region.contains(address))
                && !held.contains(region)
            {
                held.push(*region);
            }
        }
        if self.huge_pages {
            let _ = zr_io::mem::offer_huge_pages(&held);
        }
        if self.prefault {
            let _ = zr_io::mem::populate(&held);
        }
    }
}

/// HTTP/3 on one UDP socket: the socket, the QUIC endpoint that holds every
/// connection made through it, and which connection each handle is.
pub(crate) struct QuicSide {
    /// The listener's place in the configuration, which gives its token.
    index: usize,
    socket: UdpSocket,
    /// What the system can do with the socket: read several messages in
    /// one call, send several datagrams in one, and tell the address and
    /// congestion bits of each.
    udp: UdpSocketState,
    endpoint: QuicEndpoint,
    readable: bool,
    /// Whether the socket takes datagrams. Once it refuses one, nothing more
    /// is asked of the endpoint until the socket can take more.
    writable: bool,
    /// The datagrams the socket refused, sent first when it can take more.
    /// They come from one transmit at most, so they are few.
    unsent: VecDeque<Unsent>,
    /// The connection id of each handle.
    ids: HashMap<u64, u64>,
    /// How the reads of the socket have gone.
    reads: Reads,
}

/// A datagram the socket refused.
struct Unsent {
    peer: SocketAddr,
    local_ip: Option<IpAddr>,
    ecn: Option<u8>,
    data: Vec<u8>,
}

impl QuicSide {
    /// A socket registered with the edge's poll under the listener's token,
    /// what the system can do with it, and its endpoint.
    pub(crate) fn new(
        index: usize,
        socket: UdpSocket,
        udp: UdpSocketState,
        endpoint: QuicEndpoint,
    ) -> QuicSide {
        QuicSide {
            index,
            socket,
            udp,
            endpoint,
            readable: true,
            writable: true,
            unsent: VecDeque::new(),
            ids: HashMap::new(),
            reads: Reads::default(),
        }
    }

    /// Sends `data` in one call: one datagram, or several of
    /// `segment_size` bytes, the last possibly shorter, that the system
    /// splits.
    fn send(
        &self,
        peer: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<u8>,
        data: &[u8],
        segment_size: Option<usize>,
    ) -> io::Result<()> {
        let transmit = quinn_udp::Transmit {
            destination: peer,
            ecn: ecn.and_then(EcnCodepoint::from_bits),
            contents: data,
            segment_size,
            src_ip: local_ip,
        };
        self.udp.try_send(UdpSockRef::from(&self.socket), &transmit)
    }
}

/// A connection in the edge's table.
enum Entry {
    Tcp(Conn),
    Quic(QConn),
    Shm(Box<ShmConn>),
}

/// Lifecycle phase of a shared-memory native (`zr1`) connection.
enum ShmPhase {
    /// Non-blocking Unix-socket `ZRSHMHS1` handshake in progress.
    Handshake {
        handshake: ShmServerHandshake,
        registered: bool,
        wants_write: bool,
    },
    /// Established shared-memory link running the unchanged native `WireCarrier`.
    Running {
        link: Box<ShmLink>,
        carrier: Box<WireCarrier>,
        /// Whether `link.rx_wake_fd()` is registered in the edge's `Poll`.
        wake_registered: bool,
        /// Whether this connection is polled every turn (no-wake busy-poll mode).
        spinning: bool,
    },
}

/// One shared-memory native (`zr1`) connection in the edge's table.
struct ShmConn {
    phase: ShmPhase,
    state: ConnState,
    share: Budget,
    /// Shared-memory mapping bytes (`2 * shm_ring_bytes + 4096`) held directly
    /// against `self.shared.budget` for the lifetime of this connection.
    #[allow(dead_code)]
    mapping_charge: Charge,
    /// Events buffered while `ShmHeld` suppresses reads in write-only turns.
    held: VecDeque<ConnEvent>,
    /// Whether `counts.opened(Label::Zr1)` was recorded.
    counted: bool,
    closing: bool,
    /// Handshake deadline before promotion, or linger/shutdown hard deadline.
    hard_deadline: Option<Nanos>,
    /// Next carrier timeout (`WireCarrier::next_timeout()`).
    carrier_due: Option<Nanos>,
    /// Retry deadline when the outbound `s2c` ring is full in wake mode.
    tx_retry: Option<Nanos>,
    /// Deadline currently filed in `Edge::timers`.
    filed: Option<Nanos>,
    queued: bool,
    write_queued: bool,
    /// Whether a carrier write was cut short by a turn plaintext allowance and
    /// needs a synthetic `Writable` event once budget is renewed.
    budget_writable: bool,
    /// Whether a carrier read was suppressed during a write-only hand-out pass
    /// and needs a synthetic `Readable` event on the next take-in turn.
    budget_readable: bool,
    /// Whether the inbound wake pipe reported peer hangup (`EPOLLHUP`/`EV_EOF`).
    wake_peer_closed: bool,
}

/// A shared-memory connection as its carrier sees it during a budgeted or
/// write-only turn: enforces `allow_read` and optional turn plaintext
/// `write_budget`, buffering non-`Writable` events for the next take-in turn.
struct ShmHeld<'a> {
    link: &'a mut ShmLink,
    events: &'a mut VecDeque<ConnEvent>,
    allow_read: bool,
    write_budget: Option<&'a mut usize>,
    plaintext_written: usize,
    budget_write_blocked: bool,
    budget_read_blocked: bool,
}

impl Connection for ShmHeld<'_> {
    fn info(&self) -> &ConnInfo {
        self.link.info()
    }

    fn is_multi_stream(&self) -> bool {
        self.link.is_multi_stream()
    }

    fn in_early_data(&self) -> bool {
        self.link.in_early_data()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        if self.allow_read {
            return self.events.pop_front().or_else(|| self.link.poll_event());
        }
        if let Some(pos) = self
            .events
            .iter()
            .position(|ev| matches!(ev, ConnEvent::Writable { .. }))
        {
            let ev = self.events.remove(pos);
            if self
                .events
                .iter()
                .any(|rest| !matches!(rest, ConnEvent::Writable { .. }))
            {
                self.budget_read_blocked = true;
            }
            return ev;
        }
        if !self.events.is_empty() {
            self.budget_read_blocked = true;
        }
        while let Some(ev) = self.link.poll_event() {
            if matches!(ev, ConnEvent::Writable { .. }) {
                return Some(ev);
            }
            self.events.push_back(ev);
            self.budget_read_blocked = true;
        }
        None
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.link.open(kind)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<StreamRead, StreamError> {
        if !self.allow_read {
            self.budget_read_blocked = true;
            return Ok(StreamRead::Blocked);
        }
        self.link.read(stream, buf)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        let cap = match self.write_budget.as_deref() {
            Some(&avail) if !data.is_empty() && avail == 0 => {
                // Validate stream state (Closed, Unknown, Finished) without
                // queueing bytes into the link.
                let _ = self.link.write(stream, &[])?;
                self.budget_write_blocked = true;
                return Ok(0);
            }
            Some(&avail) => data.len().min(avail),
            None => data.len(),
        };
        let offered = &data[..cap];
        let result = self.link.write(stream, offered);
        if let Ok(n) = result {
            self.plaintext_written = self.plaintext_written.saturating_add(n);
            if let Some(remaining) = self.write_budget.as_deref_mut() {
                *remaining = remaining.saturating_sub(n);
                if cap < data.len() && n == cap {
                    self.budget_write_blocked = true;
                }
            }
        }
        result
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.link.finish(stream)
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.link.reset(stream, code)
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.link.stop(stream, code)
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.link.close(code, reason)
    }
}

impl ShmConn {
    fn running_is_over(
        hard_deadline: Option<Nanos>,
        closing: bool,
        link: &ShmLink,
        carrier: &WireCarrier,
        now: Nanos,
    ) -> bool {
        hard_deadline.is_some_and(|at| now >= at)
            || link.is_faulted()
            || (link.wants_shutdown() && (carrier.is_done() || closing))
            || (closing && !link.has_output() && link.tx_ring_closed())
    }

    fn is_over(&self, now: Nanos) -> bool {
        match &self.phase {
            ShmPhase::Handshake { .. } => self.hard_deadline.is_some_and(|at| now >= at),
            ShmPhase::Running { link, carrier, .. } => {
                Self::running_is_over(self.hard_deadline, self.closing, link, carrier, now)
            }
        }
    }

    fn due(&self) -> Option<Nanos> {
        self.carrier_due
            .into_iter()
            .chain(self.hard_deadline)
            .chain(self.tx_retry)
            .min()
    }
}

/// One HTTP/3 connection: its carrier and what the gateway keeps for it.
/// The connection itself is in its endpoint.
struct QConn {
    side: usize,
    handle: QuicHandle,
    carrier: Box<dyn Carrier>,
    state: ConnState,
    /// Its share of the server's memory budget.
    share: Budget,
    /// Whether it has been counted among the connections of its address.
    /// It is once its handshake is through, which proves the address.
    counted: bool,
    /// What it is counted under there, where there is a limit.
    source: Option<Source>,
    closing: bool,
    /// When it is removed regardless, once shutdown has asked it to close.
    hard_deadline: Option<Nanos>,
    /// The deadline filed in the edge's timers.
    filed: Option<Nanos>,
    queued: bool,
}

/// The most idle per-connection latency queues kept in the edge's pool.
const KEEP_SPARE_QUEUES: usize = 64;
/// The largest per-connection latency queue kept in the edge's pool.
const KEEP_QUEUE_CAPACITY: usize = 64;

/// A finished request whose answer bytes have been handed to a TCP link and
/// wait to be accepted by the kernel socket.
#[derive(Copy, Clone)]
enum Wait {
    /// Bytes may still sit in `conn.link`.
    InLink(Nanos),
    /// All bytes have moved into `conn.out`; done once `ConnWrites::written`
    /// reaches `target`.
    InOut { target: u64, started: Nanos },
}

impl Wait {
    fn started(self) -> Nanos {
        match self {
            Wait::InLink(started) | Wait::InOut { started, .. } => started,
        }
    }
}

struct ConnWrites {
    written: u64,
    queue: VecDeque<Wait>,
}

/// Deferred TCP request latency stamps kept on the edge thread so `Conn`
/// does not grow.
#[derive(Default)]
struct PendingWrites {
    one: Option<(u64, Wait)>,
    more: HashMap<u64, ConnWrites>,
    spare: Vec<VecDeque<Wait>>,
}

/// Where a serving thread records request latency samples: either an edge
/// thread's [`EdgeBlock`] or a partition resident's [`ResidentBlock`].
#[derive(Copy, Clone)]
enum LatencyTarget<'a> {
    Edge(&'a EdgeBlock),
    Resident(&'a ResidentBlock),
    Disabled,
}

impl LatencyTarget<'_> {
    fn record_latency(self, nanos: u64) {
        match self {
            LatencyTarget::Edge(block) => block.record_latency(nanos),
            LatencyTarget::Resident(block) => block.record_latency(nanos),
            LatencyTarget::Disabled => {}
        }
    }
}

fn latency_target<'a>(
    resident_partition: Option<PartitionId>,
    index: usize,
    shared: &'a Shared,
) -> LatencyTarget<'a> {
    if !shared.config.latency_histograms {
        return LatencyTarget::Disabled;
    }
    match resident_partition {
        Some(partition) => LatencyTarget::Resident(&shared.resident_stats[partition as usize]),
        None => LatencyTarget::Edge(&shared.edge_stats[index]),
    }
}

impl PendingWrites {
    fn has(&self, id: u64) -> bool {
        self.one.is_some_and(|(k, _)| k == id) || self.more.contains_key(&id)
    }

    fn recycle(&mut self, mut queue: VecDeque<Wait>) {
        queue.clear();
        if self.spare.len() < KEEP_SPARE_QUEUES && queue.capacity() <= KEEP_QUEUE_CAPACITY {
            self.spare.push(queue);
        }
    }

    fn promote_one(&mut self) {
        if let Some((id, wait)) = self.one.take() {
            let mut queue = self.spare.pop().unwrap_or_default();
            queue.push_back(wait);
            self.more.insert(id, ConnWrites { written: 0, queue });
        }
    }

    fn push_in_link(&mut self, id: u64, finished: &mut Vec<Nanos>) {
        if finished.is_empty() {
            return;
        }
        if self.more.is_empty() && self.one.is_none() && finished.len() == 1 {
            if let Some(started) = finished.pop() {
                self.one = Some((id, Wait::InLink(started)));
            }
            return;
        }
        self.promote_one();
        let entry = self.more.entry(id).or_insert_with(|| ConnWrites {
            written: 0,
            queue: self.spare.pop().unwrap_or_default(),
        });
        for started in finished.drain(..) {
            entry.queue.push_back(Wait::InLink(started));
        }
    }

    fn record_all(&mut self, id: u64, done: Nanos, block: LatencyTarget<'_>) {
        if let Some((k, wait)) = self.one
            && k == id
        {
            self.one = None;
            block.record_latency(done.saturating_sub(wait.started()));
            return;
        }
        if let Some(mut cw) = self.more.remove(&id) {
            while let Some(wait) = cw.queue.pop_front() {
                block.record_latency(done.saturating_sub(wait.started()));
            }
            self.recycle(cw.queue);
        }
    }

    fn advance(
        &mut self,
        id: u64,
        written: usize,
        link_empty: bool,
        out_remaining: usize,
        clock: &SystemClock,
        block: LatencyTarget<'_>,
    ) {
        if !self.has(id) {
            return;
        }
        self.promote_one();
        let mut done: Option<Nanos> = None;
        let remove = if let Some(cw) = self.more.get_mut(&id) {
            cw.written = cw.written.saturating_add(written as u64);
            while let Some(&Wait::InOut { target, started }) = cw.queue.front() {
                if target > cw.written {
                    break;
                }
                cw.queue.pop_front();
                if !matches!(block, LatencyTarget::Disabled) {
                    let at = *done.get_or_insert_with(|| clock.now());
                    block.record_latency(at.saturating_sub(started));
                }
            }
            if link_empty {
                let target = cw.written.saturating_add(out_remaining as u64);
                for wait in &mut cw.queue {
                    if let Wait::InLink(started) = *wait {
                        *wait = Wait::InOut { target, started };
                    }
                }
            }
            cw.queue.is_empty()
        } else {
            false
        };
        if remove && let Some(cw) = self.more.remove(&id) {
            self.recycle(cw.queue);
        }
    }

    fn drop_conn(&mut self, id: u64) {
        if let Some((k, _)) = self.one
            && k == id
        {
            self.one = None;
            return;
        }
        if let Some(cw) = self.more.remove(&id) {
            self.recycle(cw.queue);
        }
    }

    fn record_flush(
        &mut self,
        id: u64,
        flush: Flush,
        state: FlushState,
        finished: &mut Vec<Nanos>,
        clock: &SystemClock,
        block: LatencyTarget<'_>,
    ) {
        if flush.failed || state.write_failed {
            finished.clear();
            self.drop_conn(id);
        } else if state.flushed {
            if !finished.is_empty() || self.has(id) {
                if matches!(block, LatencyTarget::Disabled) {
                    finished.clear();
                    self.drop_conn(id);
                } else {
                    let done = clock.now();
                    self.record_all(id, done, block);
                    for started in finished.drain(..) {
                        block.record_latency(done.saturating_sub(started));
                    }
                }
            }
        } else {
            self.push_in_link(id, finished);
            self.advance(
                id,
                flush.written,
                state.link_empty,
                state.out_remaining,
                clock,
                block,
            );
        }
    }
}

/// Snapshot of post-flush link emptiness passed to [`PendingWrites::record_flush`].
#[derive(Copy, Clone)]
struct FlushState {
    flushed: bool,
    link_empty: bool,
    out_remaining: usize,
    write_failed: bool,
}

#[cfg(feature = "latency-breakdown")]
fn breakdown_target(
    resident_partition: Option<PartitionId>,
    index: usize,
    shared: &Shared,
) -> &AtomicLatencyBreakdown {
    match resident_partition {
        Some(partition) => &shared.resident_breakdown[partition as usize],
        None => &shared.edge_breakdown[index],
    }
}

#[cfg(feature = "latency-breakdown")]
#[derive(Copy, Clone)]
enum WaitStamp {
    InLink(RequestStamps),
    InOut { target: u64, stamps: RequestStamps },
}

#[cfg(feature = "latency-breakdown")]
impl WaitStamp {
    fn into_stamps(self) -> RequestStamps {
        match self {
            WaitStamp::InLink(stamps) | WaitStamp::InOut { stamps, .. } => stamps,
        }
    }
}

#[cfg(feature = "latency-breakdown")]
struct ConnStamps {
    written: u64,
    queue: VecDeque<WaitStamp>,
}

#[cfg(feature = "latency-breakdown")]
#[derive(Default)]
struct PendingStamps {
    one: Option<(u64, WaitStamp)>,
    more: HashMap<u64, ConnStamps>,
    spare: Vec<VecDeque<WaitStamp>>,
}

#[cfg(feature = "latency-breakdown")]
impl PendingStamps {
    fn has(&self, id: u64) -> bool {
        self.one.is_some_and(|(k, _)| k == id) || self.more.contains_key(&id)
    }

    fn recycle(&mut self, mut queue: VecDeque<WaitStamp>) {
        queue.clear();
        if self.spare.len() < KEEP_SPARE_QUEUES && queue.capacity() <= KEEP_QUEUE_CAPACITY {
            self.spare.push(queue);
        }
    }

    fn promote_one(&mut self) {
        if let Some((id, wait)) = self.one.take() {
            let mut queue = self.spare.pop().unwrap_or_default();
            queue.push_back(wait);
            self.more.insert(id, ConnStamps { written: 0, queue });
        }
    }

    fn push_in_link(&mut self, id: u64, stamps: RequestStamps) {
        if self.more.is_empty() && self.one.is_none() {
            self.one = Some((id, WaitStamp::InLink(stamps)));
            return;
        }
        self.promote_one();
        let entry = self.more.entry(id).or_insert_with(|| ConnStamps {
            written: 0,
            queue: self.spare.pop().unwrap_or_default(),
        });
        entry.queue.push_back(WaitStamp::InLink(stamps));
    }

    fn record_all(&mut self, id: u64, done: Nanos, target: &AtomicLatencyBreakdown) {
        if let Some((k, wait)) = self.one
            && k == id
        {
            self.one = None;
            let mut stamps = wait.into_stamps();
            stamps.write = done;
            target.record(stamps);
            return;
        }
        if let Some(mut cs) = self.more.remove(&id) {
            while let Some(wait) = cs.queue.pop_front() {
                let mut stamps = wait.into_stamps();
                stamps.write = done;
                target.record(stamps);
            }
            self.recycle(cs.queue);
        }
    }

    fn advance(
        &mut self,
        id: u64,
        written: usize,
        link_empty: bool,
        out_remaining: usize,
        target: &AtomicLatencyBreakdown,
    ) {
        if !self.has(id) {
            return;
        }
        self.promote_one();
        let mut done: Option<Nanos> = None;
        let remove = if let Some(cs) = self.more.get_mut(&id) {
            cs.written = cs.written.saturating_add(written as u64);
            while let Some(&WaitStamp::InOut {
                target: needed,
                mut stamps,
            }) = cs.queue.front()
            {
                if needed > cs.written {
                    break;
                }
                cs.queue.pop_front();
                stamps.write = *done.get_or_insert_with(stamp_now);
                target.record(stamps);
            }
            if link_empty {
                let needed = cs.written.saturating_add(out_remaining as u64);
                for wait in &mut cs.queue {
                    if let WaitStamp::InLink(stamps) = *wait {
                        *wait = WaitStamp::InOut {
                            target: needed,
                            stamps,
                        };
                    }
                }
            }
            cs.queue.is_empty()
        } else {
            false
        };
        if remove && let Some(cs) = self.more.remove(&id) {
            self.recycle(cs.queue);
        }
    }

    fn drop_conn(&mut self, id: u64) {
        if let Some((k, _)) = self.one
            && k == id
        {
            self.one = None;
            return;
        }
        if let Some(cs) = self.more.remove(&id) {
            self.recycle(cs.queue);
        }
    }

    fn record_flush(
        &mut self,
        id: u64,
        flush: Flush,
        state: FlushState,
        target: &AtomicLatencyBreakdown,
    ) {
        if flush.failed || state.write_failed {
            self.drop_conn(id);
        } else if state.flushed {
            if self.has(id) {
                let done = stamp_now();
                self.record_all(id, done, target);
            }
        } else {
            self.advance(
                id,
                flush.written,
                state.link_empty,
                state.out_remaining,
                target,
            );
        }
    }
}

fn take_sniff_started(list: &mut Vec<(u64, Nanos)>, id: u64) -> Option<Nanos> {
    let pos = list.iter().position(|&(k, _)| k == id)?;
    Some(list.swap_remove(pos).1)
}

/// An edge thread's loop, or (when `resident_partition` is `Some`) the
/// network driver owned by a partition thread's [`ServerResident`].
///
/// [`ServerResident`]: crate::resident::ServerResident
pub(crate) struct Edge<A: App> {
    poll: Poll,
    listeners: Vec<Option<(Protocol, TcpListener)>>,
    shm_listener: Option<UnixListener>,
    shm_accepting: bool,
    /// Shared-memory connections running in no-wake busy-poll mode.
    shm_spin: Vec<u64>,
    gateway: Gateway<EdgeBackend<A>>,
    app: Arc<A>,
    /// Every connection the edge holds, TCP and HTTP/3. A connection's key
    /// is its id, and a TCP connection's slot number is its poll token.
    conns: Slab<Entry>,
    /// The HTTP/3 sockets and endpoints.
    quic: Vec<QuicSide>,
    steer: Option<Steer>,
    /// HTTP/3 connections to drive before datagrams are sent.
    qready: Vec<u64>,
    /// Whether a UDP socket may hold more datagrams than were read.
    quic_more: bool,
    /// Working space for datagrams to send.
    tx: Vec<u8>,
    /// Working space for messages read from UDP sockets: `RX_SLOTS` slots
    /// of `READ_CHUNK` bytes, where the edge serves HTTP/3.
    rx: Vec<u8>,
    /// What the system tells of each message read into `rx`.
    metas: [RecvMeta; RX_SLOTS],
    /// Deadlines, by time, then connection.
    timers: BTreeSet<(Nanos, u64)>,
    /// Connections to serve before the loop sleeps again (FIFO order).
    ready: VecDeque<u64>,
    /// Connections with pending outbound deliveries or budget-deferred writes
    /// to flush during a budgeted hand-out step (unused when unbudgeted).
    write_ready: VecDeque<u64>,
    /// Single already-polled outcome deferred to the next budgeted hand-out
    /// turn so `max_encoded_bytes`, `max_connections`, and the single oversize
    /// reply rule never drop or re-encode an outcome.
    deferred_outcome: Option<(u64, Delivery, usize)>,
    /// Per-request monotonic timestamps held alongside `deferred_outcome`.
    #[cfg(feature = "latency-breakdown")]
    deferred_outcome_stamps: Option<RequestStamps>,
    /// Reusable scratch list of distinct connections delivered outcomes in one
    /// budgeted hand-out turn (avoids per-turn allocation).
    delivered_conns: Vec<u64>,
    /// Reusable scratch list holding skipped connections during a budgeted
    /// queue scan so their original FIFO order is restored at the front.
    deferred_queue: Vec<u64>,
    /// Cumulative calls to `Gateway::closed` for connections dropped on this edge.
    gateway_closed_total: u64,
    /// Cumulative subscriptions dropped by `Gateway::closed` on this edge.
    subscriptions_dropped_total: u64,
    /// Per-edge fixed-size block buffer pool (empty when `buffer_pool == 0`).
    pool: BlockPool,
    /// Whole-pool charge held against the server's memory budget.
    _pool_charge: Charge,
    /// Per-edge cap on unpooled TCP/TLS link buffer bytes (`ServerConfig::link_cap`).
    link_cap: usize,
    /// Total bytes currently tracked across all TCP links on this edge (pooled
    /// and unpooled).
    link_bytes: usize,
    /// Total bytes currently tracked across unpooled TCP/TLS links on this edge.
    unpooled_link_bytes: usize,
    /// FIFO queue of TCP connection ids waiting for a pool block or link room to resume reading.
    pool_read_waiters: VecDeque<u64>,
    /// FIFO queue of TCP connection ids waiting for a pool block or link room to resume writing or flushing.
    pool_write_waiters: VecDeque<u64>,
    shared: Arc<Shared>,
    buf: Vec<u8>,
    reply_buf: Vec<u8>,
    /// The time shutdown gives up waiting, once it has begun.
    draining: Option<Nanos>,
    /// While shutting down, the connections not yet asked to close.
    to_close: Vec<u64>,
    /// Whether the edge port may hold more outcomes than were delivered.
    more_outcomes: bool,
    /// When accepting may be tried again after the system ran out of
    /// something, such as file descriptors.
    accept_again: Option<Nanos>,
    /// The listeners that may hold more connections than were taken, by
    /// their place in the configuration.
    accepting: Vec<bool>,
    /// The connections the edge holds, counted by the address they came
    /// from.
    sources: Sources,
    /// The UDP sockets whose reads keep failing, as the edge last wrote
    /// them into its health.
    failing: Vec<(usize, String)>,
    /// The edge's place among the edges, which says where it publishes.
    index: usize,
    /// Where the WebSockets of its connections are counted.
    web: Arc<WebTally>,
    /// What it counts as it works: connections by protocol and what the
    /// gateway routed for them. The rest is filled in when it publishes.
    counts: EdgeCounts,
    /// What it last published.
    published: EdgeCounts,
    /// How many times what client certificates are checked against had
    /// been replaced, as the edge last saw: read once a turn.
    trusted_at: u64,
    /// The connections that were setting up TLS, on a listener that asks
    /// for a client certificate, when that count last changed. Their
    /// certificate may have been checked against what was replaced, so
    /// each is checked again once its handshake ends.
    recheck_later: HashSet<u64>,
    /// Working space for the changes sent to its checks.
    changes: Vec<Change>,
    /// The number of the last change it took in: one with a lower number
    /// is older and is not applied.
    last_change: u64,
    /// Working space for the subscriptions whose credential has run out or
    /// been revoked, by connection and request.
    lapsed: Vec<(u64, RequestId)>,
    /// Start times emitted by a carrier during one `drive`/`deliver`/`shutdown` call.
    finished: Vec<Nanos>,
    /// TCP request start times waiting for their link/socket buffers to flush.
    pending_writes: PendingWrites,
    /// Most recent monotonic socket/ring read timestamp per connection.
    #[cfg(feature = "latency-breakdown")]
    last_read_at: HashMap<u64, Nanos>,
    /// Encoded reply timestamps waiting for link/socket flush completion.
    #[cfg(feature = "latency-breakdown")]
    pending_stamps: PendingStamps,
    /// HTTP/3 request start times waiting for UDP transmit, one list per `QuicSide`.
    quic_finished: Vec<Vec<(u64, Nanos)>>,
    /// First-byte times for plain-HTTP connections paused mid-sniff (1-3 bytes).
    sniff_started: Vec<(u64, Nanos)>,
    /// Partition served directly when running as a partition resident (`None`
    /// on ordinary edge threads).
    resident_partition: Option<PartitionId>,
    /// Queue receiving return tickets when lent attached connections close.
    returns: Arc<ReturnQueue>,
    /// Scratch buffer for draining `returns`.
    returned_scratch: Vec<ReturnTicket>,
    /// Number of connections currently lent from this edge to partition
    /// residents, still counted against `max_connections` and `Sources`.
    lent: usize,
    /// Per-connection dock place guards held by a partition resident, kept in
    /// a side table so `size_of::<Conn>()` stays unchanged.
    attached_guards: HashMap<u64, PlaceGuard>,
    /// Optional per-edge `io_uring` multishot provided-buffer receive ring.
    uring_recv: Option<zr_io::uring_buf_ring::UringRecvRing>,
    /// Whether `uring_recv` has signalled readable or holds buffered CQEs.
    uring_ready: bool,
    /// Open connection ids currently armed on `uring_recv` (kept in a side set
    /// so `size_of::<Conn>()` stays unchanged).
    uring_armed: HashSet<u64>,
    /// Reusable batch scratch for `UringRecvRing::poll_completions`.
    uring_events: Vec<zr_io::uring_buf_ring::RecvCompletion>,
    /// Reusable scratch list of connection ids whose multishot receive ended
    /// and may be re-armed once buffers are replenished.
    uring_rearm: Vec<u64>,
    /// Open connection ids currently running over kernel `kTLS`.
    ktls_conns: HashSet<u64>,
    /// Cumulative connections upgraded to kernel `kTLS` on this edge.
    ktls_offloaded_total: u64,
    /// Cumulative `ProvidedBufPool` leases delivered on this edge.
    uring_leases_total: u64,
    /// Cumulative buffer slots replenished to `UringRecvRing` on this edge.
    uring_replenishes_total: u64,
    /// Last `EdgeIoOffloadStats` snapshot published by this edge.
    published_io_offload: EdgeIoOffloadStats,
}

/// The body of an edge thread: runs the edge until the server stops, and
/// speaks for an edge that ended in any other way (DX11109).
///
/// Panics inside a single connection's carrier, checks, bindings, or outcome
/// encoding are caught per connection inside [`Edge`], closing only that
/// connection and incrementing [`EdgeStats::connection_panics`] (and
/// `zr_edge_connection_panics_total`). A panic outside any single connection
/// (such as in `Check::change`) unwinds here, and a poll that fails ends the
/// loop. Either way the edge is over: what it held is dropped, so its
/// connections are closed and its listeners with them. This writes why into
/// the server's health, marks the edge dead in its counts, and then does what
/// [`ServerConfig::on_edge_failure`] says. `wakers` are the wakers of every
/// edge, for stopping them.
///
/// [`EdgeStats::connection_panics`]: crate::EdgeStats::connection_panics
/// [`ServerConfig::on_edge_failure`]: crate::ServerConfig::on_edge_failure
pub(crate) fn guarded<A: App>(parts: EdgeParts<A>, wakers: Arc<[Arc<Waker>]>) {
    let index = parts.index;
    let shared = parts.shared.clone();
    let returns = parts.returns.clone();
    // The edge and all it holds are dropped in there, whichever way it
    // ends, before anything is said of it.
    let ran = catch_unwind(AssertUnwindSafe(|| run(parts)));
    // Stop accumulating return tickets from residents once this edge is gone.
    returns.close();
    // Changes for its checks are no longer taken, and those that wait are
    // let go, so that a call waiting for them learns the edge is gone.
    shared.inboxes[index].close();
    let reason = match ran {
        Ok(Ok(())) => return,
        Ok(Err(reason)) => reason,
        Err(payload) => format!("the edge panicked: {}", panic_text(&*payload)),
    };
    // This is still the edge's own thread, the only one that stores into
    // its block of counts.
    shared.edge_stats[index].died();
    shared.io_offload_stats[index].died();
    {
        // The panic may have come while the edge held this lock. What is
        // written here replaces whatever it left.
        let mut health = shared.health[index]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Its UDP sockets are closed, so none of them is failing any more.
        health.udp.clear();
        health.dead = Some(reason.clone());
    }
    shared.emit_event(
        EventLevel::Error,
        None,
        EventKind::ComponentStopped {
            component: "edge",
            id: Some(index as u32),
            reason: &reason,
        },
    );
    if shared.config.on_edge_failure == EdgeFailure::Stop {
        shared.stop.store(true, Ordering::SeqCst);
        for waker in wakers.iter() {
            let _ = waker.wake();
        }
        if let Some(docks) = &shared.docks {
            for dock in docks.iter() {
                dock.wake_partition();
            }
        }
    }
}

/// Maps a server listener protocol to the static label emitted in operational
/// events.
const fn listener_protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Http => "http",
        Protocol::Https => "https",
        Protocol::Http3 => "h3",
        Protocol::Native => "native",
        Protocol::Mqtt => "mqtt",
        Protocol::Smtp => "smtp",
        Protocol::Smtps => "smtps",
    }
}

/// The message a panic carried, if it carried one.
fn panic_text(payload: &(dyn Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "no message".to_string()
    }
}

/// Runs an edge until the server stops. It returns an error, with why, if
/// the edge had to end before that.
fn run<A: App>(parts: EdgeParts<A>) -> Result<(), String> {
    let (mut edge, memory) = Edge::from_parts(parts);
    let events = Events::with_capacity(1024);
    // The edge's working space for reads, through which the bytes of every
    // connection it holds pass, and its thread's stack, are made after the
    // runtime's start and its port's: they are offered huge pages and
    // touched here, on the edge's thread, where the settings say so
    // (DX12203). The events and the rest of what was just allocated share
    // the read buffer's region where they are not mapped on their own.
    let mut settle_addrs = vec![edge.buf.as_ptr() as usize, edge.rx.as_ptr() as usize];
    if let Some((start, _)) = edge.pool.storage_region() {
        settle_addrs.push(start);
    }
    memory.settle(&settle_addrs);
    #[cfg(test)]
    edge.shared
        .faults
        .buffers
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .extend([
            ("buf", edge.buf.as_ptr() as usize, edge.buf.len()),
            ("rx", edge.rx.as_ptr() as usize, edge.rx.len()),
        ]);
    edge.run(events)
}

/// How much the gateway has routed so far, in all and for WebSockets. Each
/// message of a native batch is routed, and counted, on its own (D268).
fn mark<A: App>(gateway: &Gateway<EdgeBackend<A>>, web: &WebTally) -> Mark {
    Mark {
        routed: gateway.stats().routed,
        ws: web.requests(),
    }
}

/// Control parameters passed through [`Edge::hand`] for budgeted hand-out.
struct HandCtl<'a> {
    write_remaining: &'a mut Option<usize>,
    to_write_ready: bool,
    report: &'a mut edge_turn::TurnReport,
    #[cfg(feature = "latency-breakdown")]
    stamps: Option<RequestStamps>,
}

/// Remaining per-turn allowances threaded through [`Edge::serve`].
struct ServeAllowance<'a> {
    read: &'a mut usize,
    write: &'a mut Option<usize>,
    flush: &'a mut usize,
    frames: Option<&'a mut FrameAllowance>,
}

/// Encoded byte estimate of one [`Delivery`] for turn outcome budgeting,
/// including [`edge_turn::FRAME_HEADER_FLOOR`] so fixed empty-body frames do
/// not count as zero bytes.
fn delivery_bytes(delivery: &Delivery) -> usize {
    let payload = match delivery {
        Delivery::Ended(_, refusal) => refusal.detail.len(),
        Delivery::Out(out) => match &out.reply {
            Reply::Accepted { body, .. }
            | Reply::Rejected { body }
            | Reply::Answer { body, .. }
            | Reply::Blob { body, .. } => body.len(),
            Reply::Push { topic, body, .. } => topic.len().saturating_add(body.len()),
            Reply::Lagged { topic, .. } => topic.len(),
            Reply::Refused(refusal) => refusal.detail.len(),
            Reply::Boundaries { boundaries } => boundaries.len().saturating_mul(12),
            Reply::Signalled
            | Reply::Subscribed { .. }
            | Reply::Unsubscribed
            | Reply::BlobStored { .. }
            | Reply::Durable { .. }
            | Reply::Withheld { .. }
            | Reply::ReplyErased { .. } => 0,
            _ => 0,
        },
    };
    edge_turn::FRAME_HEADER_FLOOR.saturating_add(payload)
}

/// Replaces a single outcome exceeding [`edge_turn::HandOutBudget::max_single_reply_bytes`]
/// with a bounded refusal or subscription end notice before carrier framing.
/// Returns `(request, topic)` only for [`Reply::Push`] so the caller drops the
/// subscription on the port only when the gateway confirms it is still active
/// and not already ending (a lagged subscription was already dropped by its
/// partition).
fn cap_oversize_delivery(delivery: Delivery) -> (Delivery, Option<(RequestId, bytes::Bytes)>) {
    match delivery {
        Delivery::Ended(req, _) => (
            Delivery::Ended(
                req,
                Refusal::new(
                    RefusalCode::TooLarge,
                    "the end notice exceeds the single-reply turn limit",
                ),
            ),
            None,
        ),
        Delivery::Out(out) => match out.reply {
            Reply::Accepted { .. } => (
                Delivery::Out(Outbound::new(
                    out.request,
                    Reply::Refused(Refusal::new(
                        RefusalCode::Internal,
                        "the command was carried out, but its reply exceeds the single-reply turn limit",
                    )),
                )),
                None,
            ),
            Reply::Push { topic, .. } => (
                Delivery::Ended(
                    out.request,
                    Refusal::new(
                        RefusalCode::TooLarge,
                        "the push exceeds the single-reply turn limit",
                    ),
                ),
                Some((out.request, topic)),
            ),
            Reply::Lagged { .. } => (
                Delivery::Ended(
                    out.request,
                    Refusal::new(
                        RefusalCode::TooLarge,
                        "the lag notice exceeds the single-reply turn limit",
                    ),
                ),
                None,
            ),
            _ => (
                Delivery::Out(Outbound::new(
                    out.request,
                    Reply::Refused(Refusal::new(
                        RefusalCode::TooLarge,
                        "the reply exceeds the single-reply turn limit",
                    )),
                )),
                None,
            ),
        },
    }
}

impl<A: App> Edge<A> {
    pub(crate) fn from_parts(parts: EdgeParts<A>) -> (Edge<A>, EdgeMemory) {
        let EdgeParts {
            index,
            poll,
            port,
            checks,
            listeners,
            shm_listener,
            quic,
            steer,
            shared,
            returns,
            pool_charge,
            memory,
        } = parts;
        let app = port.app().clone();
        let docks = shared.docks.clone();
        let gateway = Gateway::new(
            EdgeBackend::new(port, docks, shared.ingress_shedder.clone()),
            checks,
            shared.config.limits.clone(),
        )
        .with_budget(shared.budget.clone());
        let conns = Slab::new(table_limit(shared.config.max_connections));
        let pool = BlockPool::new(shared.config.pool_bytes());
        let rx = if quic.is_empty() {
            Vec::new()
        } else {
            vec![0; RX_SLOTS * READ_CHUNK]
        };
        let accepting = vec![false; listeners.len()];
        let sources = Sources::new(shared.config.max_connections_per_address);
        let trusted_at = shared.certificates.trusted();
        let quic_finished = (0..quic.len()).map(|_| Vec::new()).collect();
        let uring_recv = if shared.use_uring_recv() && listeners.iter().any(Option::is_some) {
            match zr_io::uring_buf_ring::UringRecvRing::new(
                shared.uring_buf_ring,
                zr_io::uring_buf_ring::DEFAULT_RECV_SQ_ENTRIES,
            ) {
                Ok(ring) => {
                    if let Some(raw_fd) = ring.raw_fd()
                        && poll
                            .registry()
                            .register(
                                &mut SourceFd(&raw_fd),
                                uring_recv_token(listeners.len()),
                                Interest::READABLE,
                            )
                            .is_ok()
                    {
                        Some(ring)
                    } else {
                        None
                    }
                }
                Err(_) => None,
            }
        } else {
            None
        };
        let link_cap = shared.config.link_cap();
        let edge = Edge {
            poll,
            listeners,
            shm_listener,
            shm_accepting: false,
            shm_spin: Vec::new(),
            gateway,
            app,
            conns,
            quic,
            steer,
            qready: Vec::new(),
            quic_more: false,
            tx: Vec::new(),
            rx,
            metas: [RecvMeta::default(); RX_SLOTS],
            timers: BTreeSet::new(),
            ready: VecDeque::new(),
            write_ready: VecDeque::new(),
            deferred_outcome: None,
            #[cfg(feature = "latency-breakdown")]
            deferred_outcome_stamps: None,
            delivered_conns: Vec::new(),
            deferred_queue: Vec::new(),
            gateway_closed_total: 0,
            subscriptions_dropped_total: 0,
            pool,
            _pool_charge: pool_charge,
            link_cap,
            link_bytes: 0,
            unpooled_link_bytes: 0,
            pool_read_waiters: VecDeque::new(),
            pool_write_waiters: VecDeque::new(),
            shared,
            buf: vec![0; READ_CHUNK],
            reply_buf: Vec::new(),
            draining: None,
            to_close: Vec::new(),
            more_outcomes: false,
            accept_again: None,
            accepting,
            sources,
            failing: Vec::new(),
            index,
            web: Arc::new(WebTally::new()),
            counts: EdgeCounts::default(),
            published: EdgeCounts::default(),
            trusted_at,
            recheck_later: HashSet::new(),
            changes: Vec::new(),
            last_change: 0,
            lapsed: Vec::new(),
            finished: Vec::new(),
            pending_writes: PendingWrites::default(),
            #[cfg(feature = "latency-breakdown")]
            last_read_at: HashMap::new(),
            #[cfg(feature = "latency-breakdown")]
            pending_stamps: PendingStamps::default(),
            quic_finished,
            sniff_started: Vec::new(),
            resident_partition: None,
            returns,
            returned_scratch: Vec::new(),
            lent: 0,
            attached_guards: HashMap::new(),
            uring_recv,
            uring_ready: false,
            uring_armed: HashSet::new(),
            uring_events: Vec::new(),
            uring_rearm: Vec::new(),
            ktls_conns: HashSet::new(),
            ktls_offloaded_total: 0,
            uring_leases_total: 0,
            uring_replenishes_total: 0,
            published_io_offload: EdgeIoOffloadStats::default(),
        };
        (edge, memory)
    }

    /// Constructs a partition-resident edge driver with no listeners, no QUIC,
    /// no buffer pool, and a slab sized for `max_attached`.
    pub(crate) fn for_resident(
        partition: PartitionId,
        index: usize,
        poll: Poll,
        port: EdgePort<A>,
        checks: Checks,
        shared: Arc<Shared>,
    ) -> Edge<A> {
        let app = port.app().clone();
        let gateway = Gateway::new(
            EdgeBackend::new(port, None, shared.ingress_shedder.clone()),
            checks,
            shared.config.limits.clone(),
        )
        .with_budget(shared.budget.clone());
        let conns = Slab::new(table_limit(shared.config.max_attached));
        let trusted_at = shared.certificates.trusted();
        let link_cap = shared.config.link_cap();
        Edge {
            poll,
            listeners: Vec::new(),
            shm_listener: None,
            shm_accepting: false,
            shm_spin: Vec::new(),
            gateway,
            app,
            conns,
            quic: Vec::new(),
            steer: None,
            qready: Vec::new(),
            quic_more: false,
            tx: Vec::new(),
            rx: Vec::new(),
            metas: [RecvMeta::default(); RX_SLOTS],
            timers: BTreeSet::new(),
            ready: VecDeque::new(),
            write_ready: VecDeque::new(),
            deferred_outcome: None,
            #[cfg(feature = "latency-breakdown")]
            deferred_outcome_stamps: None,
            delivered_conns: Vec::new(),
            deferred_queue: Vec::new(),
            gateway_closed_total: 0,
            subscriptions_dropped_total: 0,
            pool: BlockPool::disabled(),
            _pool_charge: Charge::new(),
            link_cap,
            link_bytes: 0,
            unpooled_link_bytes: 0,
            pool_read_waiters: VecDeque::new(),
            pool_write_waiters: VecDeque::new(),
            shared,
            buf: vec![0; READ_CHUNK],
            reply_buf: Vec::new(),
            draining: None,
            to_close: Vec::new(),
            more_outcomes: false,
            accept_again: None,
            accepting: Vec::new(),
            sources: Sources::new(None),
            failing: Vec::new(),
            index,
            web: Arc::new(WebTally::new()),
            counts: EdgeCounts::default(),
            published: EdgeCounts::default(),
            trusted_at,
            recheck_later: HashSet::new(),
            changes: Vec::new(),
            last_change: 0,
            lapsed: Vec::new(),
            finished: Vec::new(),
            pending_writes: PendingWrites::default(),
            #[cfg(feature = "latency-breakdown")]
            last_read_at: HashMap::new(),
            #[cfg(feature = "latency-breakdown")]
            pending_stamps: PendingStamps::default(),
            quic_finished: Vec::new(),
            sniff_started: Vec::new(),
            resident_partition: Some(partition),
            returns: Arc::new(ReturnQueue::new()),
            returned_scratch: Vec::new(),
            lent: 0,
            attached_guards: HashMap::new(),
            uring_recv: None,
            uring_ready: false,
            uring_armed: HashSet::new(),
            uring_events: Vec::new(),
            uring_rearm: Vec::new(),
            ktls_conns: HashSet::new(),
            ktls_offloaded_total: 0,
            uring_leases_total: 0,
            uring_replenishes_total: 0,
            published_io_offload: EdgeIoOffloadStats::default(),
        }
    }

    pub(crate) fn now(&self) -> Nanos {
        self.shared.clock.now()
    }

    #[cfg(unix)]
    pub(crate) fn poll_fd(&self) -> RawFd {
        self.poll.as_raw_fd()
    }

    pub(crate) fn poll_wait(&mut self, events: &mut Events, timeout: Duration) -> io::Result<()> {
        self.poll.poll(events, Some(timeout))
    }

    pub(crate) fn take_port(&mut self) -> Option<EdgePort<A>> {
        self.gateway.backend_mut().take_port()
    }

    pub(crate) fn resident_port_sleep(&mut self) -> bool {
        self.gateway.backend_mut().sleep_port()
    }

    pub(crate) fn resident_port_awake(&self) {
        self.gateway.backend().awake_port();
    }

    pub(crate) fn has_hand_out_backlog(&self) -> bool {
        self.more_outcomes || self.deferred_outcome.is_some() || !self.write_ready.is_empty()
    }

    pub(crate) fn has_resident_pending_work(&self, now: Nanos) -> bool {
        self.has_more_at(now)
            || self.gateway.backend().undropped() > 0
            || self.shared.inboxes[self.index].waiting()
    }

    pub(crate) fn next_resident_deadline(&self, now: Nanos) -> Option<Duration> {
        let mut soonest: Option<Duration> = None;
        let mut clamp = |dur: Duration| {
            soonest = Some(match soonest {
                Some(cur) => cur.min(dur),
                None => dur,
            });
        };
        if let Some(at) = self.gateway.next_lapse() {
            let wall = self.shared.clock.wall();
            clamp(Duration::from_nanos(at.0.saturating_sub(wall.0)));
        }
        if let Some(&(at, _)) = self.timers.first() {
            clamp(Duration::from_nanos(at.saturating_sub(now)));
        }
        if self.gateway.backend().undropped() > 0 {
            clamp(Duration::from_millis(1));
        }
        if let Some(at) = self.draining {
            clamp(Duration::from_millis(5).min(Duration::from_nanos(at.saturating_sub(now))));
        }
        soonest
    }

    pub(crate) fn begin_resident_drain(&mut self) {
        let now = self.now();
        if self.draining.is_none() {
            self.begin_drain(now);
        }
        self.drain_step(now);
        self.gateway.backend_mut().flush_port();
    }

    pub(crate) fn resident_drain_finished(&self) -> bool {
        self.draining
            .is_some_and(|deadline| self.conns.is_empty() || self.now() >= deadline)
    }

    pub(crate) fn resident_attached_count(&self) -> usize {
        self.conns.len()
    }

    pub(crate) fn resident_foreign_routed(&self) -> u64 {
        self.gateway.backend().foreign_routed
    }

    pub(crate) fn link_bytes(&self) -> usize {
        self.link_bytes
    }

    /// Resets per-connection scratch state after catching a panic inside a
    /// connection's carrier, check, binding, or outcome encoder, freeing any
    /// reserved attach dock place and recording the isolated panic.
    fn reset_after_conn_panic(&mut self) {
        {
            let backend = self.gateway.backend_mut();
            backend.allow_attach = false;
            backend.can_attach_conn = false;
            #[cfg(feature = "latency-breakdown")]
            {
                backend.current_read_at = None;
            }
            drop(backend.take_pending_attach());
        }
        self.finished.clear();
        self.reply_buf.clear();
        self.counts.connection_panics += 1;
        if let Some(partition) = self.resident_partition {
            self.shared.resident_stats[partition as usize].record_connection_panic();
        }
    }

    fn sync_link_bytes(&mut self, id: u64) {
        if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
            sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
        }
    }

    fn push_pool_write_waiter(&mut self, id: u64) {
        let cap = self.conns.len().saturating_mul(2).max(64);
        if self.pool_write_waiters.len() > cap {
            let conns = &self.conns;
            self.pool_write_waiters
                .retain(|&wid| matches!(conns.get(wid), Some(Entry::Tcp(_))));
        }
        self.pool_write_waiters.push_back(id);
    }

    fn push_pool_read_waiter(&mut self, id: u64) {
        let cap = self.conns.len().saturating_mul(2).max(64);
        if self.pool_read_waiters.len() > cap {
            let conns = &self.conns;
            self.pool_read_waiters
                .retain(|&wid| matches!(conns.get(wid), Some(Entry::Tcp(_))));
        }
        self.pool_read_waiters.push_back(id);
    }

    fn uring_unpooled_slack(&self) -> usize {
        if self.uring_recv.is_some() {
            self.shared.uring_buf_ring.total_bytes().unwrap_or(0)
        } else {
            0
        }
    }

    fn has_unpooled_uring_armed(&self) -> bool {
        !self.uring_armed.is_empty()
            && self
                .uring_armed
                .iter()
                .any(|&id| matches!(self.conns.get(id), Some(Entry::Tcp(c)) if !c.link.is_pooled()))
    }

    fn uring_unpooled_full(&self) -> bool {
        self.unpooled_link_bytes
            .saturating_add(self.uring_unpooled_slack())
            >= self.link_cap
    }

    fn reserve_unpooled_uring_for(&mut self, id: u64, now: Nanos) -> usize {
        let mut slack = if matches!(self.conns.get(id), Some(Entry::Tcp(c)) if !c.link.is_pooled())
            && self.has_unpooled_uring_armed()
        {
            self.uring_unpooled_slack()
        } else {
            0
        };
        if slack > 0 && self.unpooled_link_bytes.saturating_add(slack) >= self.link_cap {
            self.disarm_unpooled_uring(now);
            slack = 0;
        }
        slack
    }

    fn disarm_unpooled_uring(&mut self, now: Nanos) {
        if !self.uring_unpooled_full() || self.uring_armed.is_empty() {
            return;
        }
        let ids: Vec<u64> = self
            .uring_armed
            .iter()
            .copied()
            .filter(|&id| matches!(self.conns.get(id), Some(Entry::Tcp(c)) if !c.link.is_pooled()))
            .collect();
        if ids.is_empty() {
            return;
        }
        for id in ids {
            self.disarm_uring_for_conn(id, false, true, now, false);
            let push_read = if self.unpooled_link_bytes >= self.link_cap
                && let Some(Entry::Tcp(conn)) = self.conns.get_mut(id)
                && conn.readable()
                && !conn.read_eof()
                && !matches!(conn.upgrade, Upgrade::Asked(_))
                && (matches!(conn.phase, Phase::Sniff(_)) || !conn.link.read_paused())
                && !conn.read_waiting()
            {
                conn.set_read_waiting(true);
                true
            } else {
                false
            };
            if push_read {
                self.push_pool_read_waiter(id);
            }
        }
        // Replenish provided buffers only after every unpooled receive is
        // cancelled so still-armed peers cannot consume newly returned slots
        // past `link_cap`.
        if let Some(uring) = self.uring_recv.as_mut()
            && let Ok(rep) = uring.replenish()
            && rep > 0
        {
            self.uring_replenishes_total += rep as u64;
        }
    }

    fn close_gateway_state(&mut self, state: &mut ConnState) {
        let subs = state.subscriptions() as u64;
        self.gateway.closed(state);
        self.gateway_closed_total += 1;
        self.subscriptions_dropped_total += subs;
    }

    fn has_queued_work(&self) -> bool {
        !self.ready.is_empty()
            || !self.write_ready.is_empty()
            || self.more_outcomes
            || self.deferred_outcome.is_some()
            || !self.qready.is_empty()
            || self.quic_more
            || self.accepting.contains(&true)
            || self.shm_accepting
            || !self.shm_spin.is_empty()
            || self.returns.has_pending()
            || self.uring_ready
    }

    fn has_more_at(&self, now: Nanos) -> bool {
        self.has_queued_work() || self.timers.first().is_some_and(|&(at, _)| at <= now)
    }

    fn dispatch_events(&mut self, events: &Events, track_write_ready: bool) {
        for event in events.iter() {
            let token = event.token();
            if token == WAKER {
                continue;
            }
            if let Some(i) = self.listener_index(token) {
                if let Some(side) = self.quic.iter_mut().find(|side| side.index == i) {
                    if event.is_readable() || event.is_error() {
                        side.readable = true;
                    }
                    if event.is_writable() || event.is_error() {
                        side.writable = true;
                    }
                    continue;
                }
                self.accepting[i] = true;
                continue;
            }
            if self.is_shm_listener(token) {
                self.shm_accepting = true;
                continue;
            }
            if self.is_uring_recv(token) {
                self.uring_ready = true;
                continue;
            }
            // A token carries only a slot number. The slot's present
            // connection is the one the event is for: a connection's
            // socket leaves the poll before its slot is emptied.
            let Some(id) = token_conn(&self.conns, token) else {
                continue;
            };
            let armed_uring = self.uring_armed.contains(&id);
            match self.conns.get_mut(id) {
                Some(Entry::Tcp(conn)) => {
                    if !armed_uring
                        && (event.is_readable() || event.is_read_closed() || event.is_error())
                    {
                        conn.set_readable(true);
                    }
                    if !armed_uring && (event.is_read_closed() || event.is_error()) {
                        conn.mark_read_closed();
                    }
                    if event.is_writable() || event.is_write_closed() || event.is_error() {
                        conn.set_writable(true);
                        if conn.link_write_blocked()
                            && !conn.link.is_pooled()
                            && !conn.link.has_output()
                            && conn.link.can_write_stream()
                        {
                            conn.set_link_write_blocked(false);
                            conn.set_budget_writable(true);
                        }
                        if track_write_ready
                            && (!conn.flushed() || conn.budget_writable())
                            && !conn.write_queued()
                        {
                            conn.set_write_queued(true);
                            self.write_ready.push_back(id);
                        }
                    }
                    let pool_read_stalled = self.pool.is_enabled()
                        && !self.pool.has_free()
                        && conn.link.recv_tail_room(&self.pool) == 0;
                    let link_read_stalled =
                        !conn.link.is_pooled() && self.unpooled_link_bytes >= self.link_cap;
                    let deferred_read_only = conn.read_waiting()
                        && !event.is_writable()
                        && !event.is_write_closed()
                        && !event.is_read_closed()
                        && !event.is_error()
                        && (pool_read_stalled || link_read_stalled);
                    if !conn.queued() && !deferred_read_only {
                        conn.set_queued(true);
                        self.ready.push_back(id);
                    }
                }
                Some(Entry::Shm(shm)) => {
                    if (event.is_read_closed() || event.is_error())
                        && matches!(shm.phase, ShmPhase::Running { .. })
                    {
                        shm.wake_peer_closed = true;
                    }
                    if (event.is_readable()
                        || event.is_writable()
                        || event.is_read_closed()
                        || event.is_write_closed()
                        || event.is_error())
                        && !shm.queued
                    {
                        shm.queued = true;
                        self.ready.push_back(id);
                    }
                }
                Some(Entry::Quic(_)) | None => {}
            }
        }
    }

    fn accept_ready(&mut self, now: Nanos, burst: usize) {
        if self.accept_again.is_some_and(|at| at <= now) {
            self.accept_again = None;
            self.accepting.fill(true);
            if self.shm_listener.is_some() {
                self.shm_accepting = true;
            }
        }
        if burst == 0 {
            return;
        }
        // One burst from each listener that has connections waiting,
        // and then the connections the edge already holds get their
        // turn, however many more wait.
        for i in 0..self.accepting.len() {
            if self.accepting[i] {
                self.accepting[i] = self.accept(i, now, burst);
            }
        }
        if self.shm_accepting {
            self.shm_accepting = self.accept_shm_listener(now, burst);
        }
    }

    fn queue_shm_spin(&mut self) {
        for &id in &self.shm_spin {
            if let Some(Entry::Shm(shm)) = self.conns.get_mut(id)
                && !shm.queued
            {
                shm.queued = true;
                self.ready.push_back(id);
            }
        }
    }

    fn poll_once(
        &mut self,
        events: &mut Events,
        wait: Option<Duration>,
        track_write_ready: bool,
    ) -> Result<usize, String> {
        let polled = self.poll.poll(events, wait);
        if let Err(e) = polled {
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(0);
            }
            return Err(format!("the edge's poll failed: {e}"));
        }
        let count = events.iter().count();
        self.dispatch_events(events, track_write_ready);
        Ok(count)
    }

    fn reclaim_returned(&mut self) {
        if !self.returns.has_pending() {
            return;
        }
        self.returned_scratch.clear();
        self.returns.drain(&mut self.returned_scratch);
        for ticket in self.returned_scratch.drain(..) {
            self.lent = self.lent.saturating_sub(1);
            self.sources.leave(ticket.source);
            if let Some(label) = ticket.label {
                self.counts.closed(label);
            }
        }
        if self.resident_partition.is_none()
            && let Some(slot) = self.shared.edge_lent.get(self.index)
        {
            slot.store(self.lent, Ordering::Relaxed);
        }
    }

    fn step_unbounded(&mut self, events: &Events) -> edge_turn::TurnReport {
        self.reclaim_returned();
        let before_closed = self.gateway_closed_total;
        let before_subs = self.subscriptions_dropped_total;
        let mut report = edge_turn::TurnReport::default();
        let now = self.now();
        self.gateway.set_time(now, self.shared.clock.wall());
        // Between rounds: what was sent to the checks, if anything waits,
        // and then the subscriptions whose credential has run out or been
        // revoked. A round with neither pays a load and a compare.
        if self.shared.inboxes[self.index].waiting() {
            self.take_changes();
        }
        if self.gateway.lapsing() {
            self.end_lapsed(now);
        }
        self.dispatch_events(events, false);
        if self.uring_recv.is_some() {
            self.drain_uring_recv(now, &mut report);
        }
        self.accept_ready(now, ACCEPT_BURST);
        let mut no_write_budget = None;
        self.deliver_outcomes(now, None, &mut no_write_budget, &mut report);
        self.fire_timers(now, None, &mut report);
        self.recheck_trust(now);
        self.queue_shm_spin();
        self.serve_ready(now, None, &mut report);
        self.serve_quic(now);
        self.publish(now);
        report.gateway_closed = self.gateway_closed_total - before_closed;
        report.subscriptions_dropped = self.subscriptions_dropped_total - before_subs;
        report.has_more = self.has_more_at(now);
        report
    }

    /// Runs the take-in half of a callable edge turn: optional poll, pending
    /// check changes and lapses, listener accepts (when any), due timers,
    /// ready TCP connections, and `port.flush()`. Passing `budget = None`
    /// imposes no per-turn cap beyond the edge's usual burst constants.
    pub(crate) fn take_in(
        &mut self,
        events: &mut Events,
        poll: bool,
        wait: Option<Duration>,
        budget: Option<edge_turn::TakeInBudget>,
    ) -> Result<edge_turn::TurnReport, String> {
        self.reclaim_returned();
        let before_closed = self.gateway_closed_total;
        let before_subs = self.subscriptions_dropped_total;
        let mut report = edge_turn::TurnReport::default();
        if poll {
            let _ = self.poll_once(events, wait, budget.is_some())?;
        }
        let now = self.now();
        self.gateway.set_time(now, self.shared.clock.wall());
        if self.uring_recv.is_some() {
            self.drain_uring_recv(now, &mut report);
        }
        if self.shared.inboxes[self.index].waiting() {
            self.take_changes();
        }
        if self.gateway.lapsing() {
            self.end_lapsed(now);
        }
        let accept_burst = budget.map_or(ACCEPT_BURST, |b| b.max_connections.min(ACCEPT_BURST));
        self.accept_ready(now, accept_burst);
        self.fire_timers(now, budget.map(|b| b.max_timers), &mut report);
        self.recheck_trust(now);
        self.queue_shm_spin();
        self.serve_ready(now, budget, &mut report);
        self.gateway.backend_mut().flush_port();
        report.gateway_closed = self.gateway_closed_total - before_closed;
        report.subscriptions_dropped = self.subscriptions_dropped_total - before_subs;
        report.has_more = self.has_more_at(now);
        Ok(report)
    }

    /// Runs one budgeted take-in turn for a partition resident: polls or
    /// dispatches retained readiness events, takes check changes and lapses,
    /// adopts connections popped from its dock, fires due timers, serves ready
    /// connections under `budget` and `frame_budget` (with optional
    /// per-connection pause for backed-up connections), and flushes
    /// cross-partition sends.
    #[allow(
        clippy::too_many_arguments,
        reason = "resident take-in bundles poller state, adopted connections, turn budgets, and attached limits"
    )]
    pub(crate) fn resident_take_in(
        &mut self,
        events: &mut Events,
        do_poll: bool,
        has_retained_events: bool,
        adopted: &mut Vec<DockedConn>,
        budget: edge_turn::TakeInBudget,
        frame_budget: &mut FrameAllowance,
        pause_backed_up: bool,
        attached_limits: AttachedLimits,
    ) -> Result<(bool, edge_turn::TurnReport), String> {
        let before_closed = self.gateway_closed_total;
        let before_subs = self.subscriptions_dropped_total;
        let mut report = edge_turn::TurnReport::default();
        let mut worked = false;
        if do_poll {
            if self.poll_once(events, Some(Duration::ZERO), true)? > 0 {
                worked = true;
            }
        } else if has_retained_events {
            if !events.is_empty() {
                worked = true;
            }
            self.dispatch_events(events, true);
        }
        let now = self.now();
        self.gateway.set_time(now, self.shared.clock.wall());
        if self.uring_recv.is_some() {
            self.drain_uring_recv(now, &mut report);
        }
        if self.shared.inboxes[self.index].waiting() {
            self.take_changes();
            worked = true;
        }
        if self.gateway.lapsing() {
            self.end_lapsed(now);
            worked = true;
        }
        let mut write_rem = Some(budget.max_write_bytes);
        let mut flush_rem = budget.max_flush_bytes;
        for docked in adopted.drain(..) {
            self.adopt_conn(
                docked,
                attached_limits,
                now,
                &mut write_rem,
                &mut flush_rem,
                frame_budget,
                &mut report,
            );
            worked = true;
        }
        if self.draining.is_some() && !self.to_close.is_empty() {
            self.drain_step(now);
            worked = true;
        }
        self.fire_timers(now, Some(budget.max_timers), &mut report);
        self.recheck_trust(now);
        self.serve_ready_resident(
            now,
            budget,
            &mut write_rem,
            &mut flush_rem,
            frame_budget,
            pause_backed_up,
            &mut report,
        );
        self.gateway.backend_mut().flush_port();
        report.gateway_closed = self.gateway_closed_total - before_closed;
        report.subscriptions_dropped = self.subscriptions_dropped_total - before_subs;
        report.has_more = self.has_more_at(now);
        if report.timers_fired > 0
            || report.connections_served > 0
            || report.bytes_read > 0
            || report.plaintext_written > 0
            || report.socket_written > 0
            || report.gateway_closed > 0
        {
            worked = true;
        }
        Ok((worked, report))
    }

    /// Runs one budgeted hand-out turn for a partition resident, reporting
    /// whether any work was performed.
    pub(crate) fn resident_hand_out(
        &mut self,
        budget: edge_turn::HandOutBudget,
    ) -> (bool, edge_turn::TurnReport) {
        let report = self.hand_out(Some(budget));
        let worked = report.outcomes_delivered > 0
            || report.connections_served > 0
            || report.plaintext_written > 0
            || report.socket_written > 0
            || report.gateway_closed > 0;
        (worked, report)
    }

    /// Runs the hand-out half of a callable edge turn: pops and delivers
    /// outcomes from the port (respecting the single oversize reply rule and
    /// plaintext write allowance when budgeted) and flushes queued outbound
    /// bytes without reading new inbound data from transport links.
    ///
    /// While `allow_read = false` suppresses link reads and buffers
    /// non-`Writable` events in order for the next `take_in`, a carrier may
    /// still submit requests already held in its internal decode buffer, and
    /// capping an oversize push enqueues a `drop_subscription` notice; this
    /// method ends with `port.flush()` so neither stalls waiting for `take_in`.
    pub(crate) fn hand_out(
        &mut self,
        budget: Option<edge_turn::HandOutBudget>,
    ) -> edge_turn::TurnReport {
        let before_closed = self.gateway_closed_total;
        let before_subs = self.subscriptions_dropped_total;
        let mut report = edge_turn::TurnReport::default();
        let now = self.now();
        self.gateway.set_time(now, self.shared.clock.wall());
        let mut write_remaining = budget.map(|b| b.max_write_bytes);
        self.deliver_outcomes(now, budget, &mut write_remaining, &mut report);
        if let Some(b) = budget {
            self.flush_write_ready(now, b, &mut write_remaining, &mut report);
        } else {
            self.serve_ready(now, None, &mut report);
        }
        self.gateway.backend_mut().flush_port();
        report.gateway_closed = self.gateway_closed_total - before_closed;
        report.subscriptions_dropped = self.subscriptions_dropped_total - before_subs;
        report.has_more = self.has_more_at(now);
        report
    }

    pub(crate) fn shutdown_now(&mut self) {
        let now = self.now();
        self.deferred_outcome = None;
        #[cfg(feature = "latency-breakdown")]
        {
            self.deferred_outcome_stamps = None;
            self.last_read_at.clear();
        }
        self.write_ready.clear();
        // Each HTTP/3 peer is told once that its connection is closed.
        for id in self.conns.keys() {
            self.drop_conn(id, now);
            self.drop_shm_conn(id, now);
            self.remove_quic(id);
        }
        self.attached_guards.clear();
        if let Some(listener) = self.shm_listener.take() {
            let raw_fd = listener.as_raw_fd();
            let _ = self.poll.registry().deregister(&mut SourceFd(&raw_fd));
        }
        if let Some(ring) = self.uring_recv.take() {
            if let Some(raw_fd) = ring.raw_fd() {
                let _ = self.poll.registry().deregister(&mut SourceFd(&raw_fd));
            }
            drop(ring);
        }
        zr_io::ktls::drain_thread_tls_slab();
        if self.resident_partition.is_none() {
            self.returns.close();
        }
        debug_assert_eq!(self.pool.in_use(), 0, "pool blocks leaked on edge shutdown");
        debug_assert_eq!(self.link_bytes, 0, "link bytes leaked on edge shutdown");
        debug_assert_eq!(
            self.unpooled_link_bytes, 0,
            "unpooled link bytes leaked on edge shutdown"
        );
        self.send_quic(now);
        self.publish(now);
    }

    fn run(&mut self, mut events: Events) -> Result<(), String> {
        let mut ended = Ok(());
        // In the latency profile the edge never sleeps: it polls without
        // waiting, and so no partition has to wake it.
        let never_sleeps = self.shared.config.profile == Some(Profile::Latency);
        loop {
            let now = self.now();
            if self.shared.stop.load(Ordering::SeqCst) && self.draining.is_none() {
                self.begin_drain(now);
            }
            if let Some(deadline) = self.draining {
                self.drain_step(now);
                if self.conns.is_empty() || now >= deadline {
                    break;
                }
            }
            if self
                .uring_recv
                .as_mut()
                .is_some_and(zr_io::uring_buf_ring::UringRecvRing::has_pending_completions)
            {
                self.uring_ready = true;
            }
            let wait = if self.has_queued_work() || never_sleeps {
                Some(Duration::ZERO)
            } else {
                Some(self.wait(now))
            };
            if wait != Some(Duration::ZERO) {
                zr_io::ktls::drain_thread_tls_slab();
                self.publish_io_offload();
            }
            // The requests of the turn that has ended wake their partitions
            // now, with one fence for all of them, whether or not the edge
            // goes on at once (D265).
            self.gateway.backend_mut().flush_port();
            let slept = wait != Some(Duration::ZERO) && self.gateway.backend_mut().sleep_port();
            let wait = if slept { wait } else { Some(Duration::ZERO) };
            let polled = self.poll.poll(&mut events, wait);
            if slept {
                self.gateway.backend().awake_port();
            }
            #[cfg(test)]
            let polled = if self.shared.faults.poll_fails.swap(false, Ordering::Relaxed) {
                Err(io::Error::other("a fault the test set"))
            } else {
                polled
            };
            if let Err(e) = polled
                && e.kind() != io::ErrorKind::Interrupted
            {
                // Without its poll the edge learns of nothing any more. It
                // closes what it holds and says why it ends.
                ended = Err(format!("the edge's poll failed: {e}"));
                break;
            }
            #[cfg(test)]
            self.shared.faults.turns.fetch_add(1, Ordering::Relaxed);
            let _ = self.step_unbounded(&events);
        }
        self.shutdown_now();
        ended
    }

    /// Publishes the edge's counts for other threads, if they have changed
    /// since it last did (D452), and what it has to say of its health.
    fn publish(&mut self, now: Nanos) {
        if self.resident_partition.is_some() {
            return;
        }
        self.reclaim_returned();
        let mut counts = self.counts.clone();
        counts.gateway = self.gateway.stats().clone();
        counts.connections = self.held() as u64;
        counts.open[Label::Ws.at()] = self.web.open();
        counts.udp_read_errors = self.quic.iter().map(|side| side.reads.failed()).sum();
        counts.steering_dropped = self.steer.as_ref().map_or(0, Steer::dropped);
        counts.pool_blocks_in_use = self.pool.in_use() as u64;
        counts.pool_blocks_peak = self.pool.peak() as u64;
        counts.link_bytes = self.link_bytes as u64;
        if counts != self.published {
            self.shared.edge_stats[self.index].store(&counts);
            self.published = counts;
        }
        self.publish_io_offload();
        // The UDP sockets whose reads keep failing, written only when the
        // list changes (DX11107).
        let told = self.failing.iter().map(|(at, error)| (*at, error.as_str()));
        let same = self
            .quic
            .iter()
            .filter_map(|side| Some((side.index, side.reads.lasting(now)?)))
            .eq(told);
        if !same {
            let next_failing: Vec<(usize, String)> = self
                .quic
                .iter()
                .filter_map(|side| Some((side.index, side.reads.lasting(now)?.to_string())))
                .collect();
            if self.shared.event_sink.is_some() {
                for (at, err) in &next_failing {
                    if !self.failing.iter().any(|(prev_at, _)| prev_at == at) {
                        let addr = self.shared.config.listeners[*at].addr;
                        self.shared.emit_event(
                            EventLevel::Warn,
                            None,
                            EventKind::EdgeUdpReadError {
                                edge: self.index,
                                addr,
                                failing: true,
                                reason: err,
                            },
                        );
                    }
                }
                for (prev_at, _) in &self.failing {
                    if !next_failing.iter().any(|(at, _)| at == prev_at) {
                        let addr = self.shared.config.listeners[*prev_at].addr;
                        self.shared.emit_event(
                            EventLevel::Info,
                            None,
                            EventKind::EdgeUdpReadError {
                                edge: self.index,
                                addr,
                                failing: false,
                                reason: "recovered",
                            },
                        );
                    }
                }
            }
            self.failing = next_failing;
            let mut health = self.shared.health[self.index]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            health.udp.clone_from(&self.failing);
        }
    }

    /// Hands the changes sent to the edge's checks to them, and tells the
    /// sender of each what they did with it.
    fn take_changes(&mut self) {
        #[cfg(test)]
        self.shared
            .faults
            .change_locks
            .fetch_add(1, Ordering::Relaxed);
        self.shared.inboxes[self.index].take(&mut self.changes);
        for change in self.changes.drain(..) {
            // The server sends the changes in order; one older than a
            // change already taken in is never applied after it.
            let taken = if change.seq > self.last_change {
                self.last_change = change.seq;
                self.gateway.change(&*change.what)
            } else {
                Taken::default()
            };
            let _ = change.done.send((self.index, taken));
        }
    }

    /// Ends the subscriptions whose credential has run out or been revoked,
    /// each with a refusal its carrier is given.
    fn end_lapsed(&mut self, now: Nanos) {
        let mut lapsed = std::mem::take(&mut self.lapsed);
        self.gateway.lapsed(&mut lapsed);
        let mut no_budget = None;
        let mut ignored = edge_turn::TurnReport::default();
        let mut ctl = HandCtl {
            write_remaining: &mut no_budget,
            to_write_ready: false,
            report: &mut ignored,
            #[cfg(feature = "latency-breakdown")]
            stamps: None,
        };
        for (id, request) in lapsed.drain(..) {
            self.hand(id, now, &mut ctl, |gateway, state| {
                gateway.lapse(state, request)
            });
        }
        self.lapsed = lapsed;
    }

    /// How long the loop may sleep.
    fn wait(&self, now: Nanos) -> Duration {
        let mut wait = MAX_WAIT;
        if let Some(at) = self.gateway.next_lapse() {
            // A subscription's credential runs out then.
            let wall = self.shared.clock.wall();
            wait = wait.min(Duration::from_nanos(at.0.saturating_sub(wall.0)));
        }
        if let Some(&(at, _)) = self.timers.first() {
            wait = wait.min(Duration::from_nanos(at.saturating_sub(now)));
        }
        if let Some(at) = self.accept_again {
            wait = wait.min(Duration::from_nanos(at.saturating_sub(now)));
        }
        for side in &self.quic {
            if let Some(at) = side.endpoint.next_timeout() {
                wait = wait.min(Duration::from_nanos(at.saturating_sub(now)));
            }
            // A socket that was left alone for failing is read again then.
            if let Some(at) = side.reads.again() {
                wait = wait.min(Duration::from_nanos(at.saturating_sub(now)));
            }
        }
        if self.gateway.backend().undropped() > 0 {
            // A drop is waiting for room in a partition's queue, and is sent
            // again when the port is polled.
            wait = wait.min(Duration::from_millis(1));
        }
        if let Some(at) = self.draining {
            // While draining, look at the connections often.
            wait = wait
                .min(Duration::from_millis(5))
                .min(Duration::from_nanos(at.saturating_sub(now)));
        }
        wait
    }

    /// How many connections the edge holds: those in its table, the HTTP/3
    /// connections too early in their handshake to be in it yet, and any
    /// attached connections lent to partition residents until they end. TCP
    /// and HTTP/3 share one limit.
    fn held(&self) -> usize {
        let early: usize = self
            .quic
            .iter()
            .map(|side| side.endpoint.connections().saturating_sub(side.ids.len()))
            .sum();
        self.conns.len() + early + self.lent
    }

    fn listener_index(&self, token: Token) -> Option<usize> {
        let i = usize::MAX - 1 - token.0;
        (token.0 < usize::MAX && i < self.listeners.len()).then_some(i)
    }

    fn is_shm_listener(&self, token: Token) -> bool {
        self.shm_listener.is_some() && token == shm_listener_token(self.listeners.len())
    }

    fn is_uring_recv(&self, token: Token) -> bool {
        self.uring_recv.is_some() && token == uring_recv_token(self.listeners.len())
    }

    fn publish_io_offload(&mut self) {
        if self.resident_partition.is_some() {
            return;
        }
        let slab = zr_io::ktls::thread_tls_slab_stats();
        let stats = EdgeIoOffloadStats {
            ktls_offloaded: self.ktls_offloaded_total,
            ktls_active: self.ktls_conns.len() as u64,
            uring_armed: self.uring_armed.len() as u64,
            uring_leases_total: self.uring_leases_total,
            uring_replenishes_total: self.uring_replenishes_total,
            tls_slab_reuses: slab.reuses,
            tls_slab_pooled: slab.pooled as u64,
        };
        if stats != self.published_io_offload {
            self.shared.io_offload_stats[self.index].store(&stats);
            self.published_io_offload = stats;
        }
    }

    fn uring_tag_conn(&self, conn_tag: u64) -> Option<u64> {
        let slot = u32::try_from(conn_tag & 0xffff_ffff).ok()?;
        let cur = self.conns.key_at(slot)?;
        (conn_uring_tag(cur) == conn_tag).then_some(cur)
    }

    fn disarm_uring_for_conn(
        &mut self,
        id: u64,
        discard: bool,
        queue_if_data: bool,
        now: Nanos,
        replenish: bool,
    ) {
        if !self.uring_armed.remove(&id) {
            return;
        }
        if discard {
            if let Some(uring) = self.uring_recv.as_mut() {
                let _ = uring.cancel_and_drain_conn(conn_uring_tag(id));
            }
            return;
        }
        let mut collected = Vec::new();
        if let Some(uring) = self.uring_recv.as_mut() {
            let _ = uring.cancel_and_collect_conn(conn_uring_tag(id), &mut collected);
        }
        for ev in collected {
            match ev {
                zr_io::uring_buf_ring::RecvCompletion::Data { lease, .. } => {
                    self.uring_leases_total += 1;
                    if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
                        let data = lease.as_slice();
                        #[cfg(feature = "latency-breakdown")]
                        if !data.is_empty() {
                            self.last_read_at.insert(id, stamp_now());
                        }
                        conn.feed_uring_data(data, now, &mut self.pool);
                        sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
                        if queue_if_data && !conn.queued() {
                            conn.set_queued(true);
                            self.ready.push_back(id);
                        }
                    }
                    drop(lease);
                }
                zr_io::uring_buf_ring::RecvCompletion::Eof { .. } => {
                    if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
                        conn.feed_uring_eof();
                        if queue_if_data && !conn.queued() {
                            conn.set_queued(true);
                            self.ready.push_back(id);
                        }
                    }
                }
                zr_io::uring_buf_ring::RecvCompletion::NoBuffers { .. } => {}
                zr_io::uring_buf_ring::RecvCompletion::Error { error, .. } => {
                    if !zr_io::uring_buf_ring::is_uring_canceled_error(&error) {
                        if zr_io::ktls::is_ktls_control_record_error(&error)
                            && self
                                .conns
                                .get(id)
                                .is_some_and(|e| matches!(e, Entry::Tcp(c) if c.link.is_ktls()))
                        {
                            if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
                                let _ = conn.drain_ktls_control(&mut self.buf, &mut self.pool, now);
                                sync_conn_link(
                                    conn,
                                    &mut self.link_bytes,
                                    &mut self.unpooled_link_bytes,
                                );
                                if queue_if_data && !conn.queued() {
                                    conn.set_queued(true);
                                    self.ready.push_back(id);
                                }
                            }
                        } else if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
                            conn.feed_uring_error(&error.to_string(), &mut self.pool);
                            sync_conn_link(
                                conn,
                                &mut self.link_bytes,
                                &mut self.unpooled_link_bytes,
                            );
                            if queue_if_data && !conn.queued() {
                                conn.set_queued(true);
                                self.ready.push_back(id);
                            }
                        }
                    }
                }
            }
        }
        if replenish
            && (!self.uring_unpooled_full() || !self.has_unpooled_uring_armed())
            && let Some(uring) = self.uring_recv.as_mut()
            && let Ok(rep) = uring.replenish()
            && rep > 0
        {
            self.uring_replenishes_total += rep as u64;
        }
        if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
            let _ = self.poll.registry().reregister(
                &mut conn.socket,
                conn_token(id),
                Interest::READABLE | Interest::WRITABLE,
            );
            conn.set_readable(true);
        }
    }

    fn maybe_offload_and_arm(&mut self, id: u64, now: Nanos) {
        if self.resident_partition.is_some() {
            return;
        }
        let async_slack = if self.uring_recv.is_some() {
            self.shared.uring_buf_ring.total_bytes().unwrap_or(0)
        } else {
            0
        };
        let mut upgraded_with_buffered = false;
        let mut should_disarm = false;
        let mut can_arm = false;
        if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
            if conn.is_over(now) {
                return;
            }
            let attachable_native =
                self.shared.config.attach_to_partitions && conn.label == Some(Label::Zr1);
            if self.shared.use_ktls() && !conn.link.is_ktls() {
                let pooled = self.pool.is_enabled() && !attachable_native;
                if conn.try_upgrade_ktls(self.shared.config.link, pooled, &mut self.pool) {
                    if async_slack > 0 {
                        conn.link.set_async_recv_slack(async_slack);
                    }
                    sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
                    self.ktls_conns.insert(id);
                    self.ktls_offloaded_total += 1;
                    if conn.link.buffered() > 0 {
                        upgraded_with_buffered = true;
                    }
                }
            }
            let link_read_full = !conn.link.is_pooled()
                && self.unpooled_link_bytes.saturating_add(async_slack) >= self.link_cap;
            let paused_or_closing = conn.closing()
                || conn.read_eof()
                || conn.link.wants_shutdown()
                || conn.link.read_paused()
                || link_read_full
                || !matches!(conn.phase, Phase::Running(_))
                || !matches!(conn.upgrade, Upgrade::No)
                || attachable_native;
            if self.uring_armed.contains(&id) {
                if paused_or_closing {
                    should_disarm = true;
                }
            } else if self.uring_recv.is_some()
                && !paused_or_closing
                && !conn.readable()
                && !conn.queued()
            {
                let tls_ready = conn.link.info().transport != Transport::Tls
                    || conn.link.is_ktls()
                    || !self.shared.use_ktls();
                if tls_ready {
                    can_arm = true;
                }
            }
            if upgraded_with_buffered && !conn.queued() {
                conn.set_queued(true);
                self.ready.push_back(id);
            }
        }
        if should_disarm {
            self.disarm_uring_for_conn(id, false, true, now, true);
            return;
        }
        if can_arm {
            let Some(uring) = self.uring_recv.as_mut() else {
                return;
            };
            let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) else {
                return;
            };
            if self
                .poll
                .registry()
                .reregister(&mut conn.socket, conn_token(id), Interest::WRITABLE)
                .is_err()
            {
                return;
            }
            conn.set_readable(false);
            match uring.arm_recv_multishot(conn.socket.as_raw_fd(), conn_uring_tag(id)) {
                Ok(()) => {
                    self.uring_armed.insert(id);
                    if uring.has_pending_completions() {
                        self.uring_ready = true;
                    }
                }
                Err(_) => {
                    let _ = self.poll.registry().reregister(
                        &mut conn.socket,
                        conn_token(id),
                        Interest::READABLE | Interest::WRITABLE,
                    );
                    conn.set_readable(true);
                }
            }
        }
    }

    /// Restores `Interest::READABLE | Interest::WRITABLE` on `epoll` when the
    /// kernel terminates a multishot `io_uring` receive (`!more`, such as on
    /// `NoBuffers` or buffer exhaustion) and `maybe_offload_and_arm` does not
    /// immediately re-arm it (because `read_paused()`, `uring_unpooled_full()`,
    /// or `queued()` holds). Queues the connection or parks it on
    /// `pool_read_waiters` so buffered socket data cannot be orphaned.
    fn restore_epoll_after_uring_end(&mut self, id: u64) {
        let mut push_read = false;
        if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
            let _ = self.poll.registry().reregister(
                &mut conn.socket,
                conn_token(id),
                Interest::READABLE | Interest::WRITABLE,
            );
            conn.set_readable(true);
            let wants_read = !conn.read_eof()
                && !conn.link.wants_shutdown()
                && !matches!(conn.upgrade, Upgrade::Asked(_))
                && (matches!(conn.phase, Phase::Sniff(_)) || !conn.link.read_paused());
            if wants_read {
                let pool_stalled = self.pool.is_enabled()
                    && !self.pool.has_free()
                    && conn.link.recv_tail_room(&self.pool) == 0;
                let link_stalled =
                    !conn.link.is_pooled() && self.unpooled_link_bytes >= self.link_cap;
                if pool_stalled || link_stalled {
                    if !conn.read_waiting() {
                        conn.set_read_waiting(true);
                        push_read = true;
                    }
                } else if !conn.queued() {
                    conn.set_queued(true);
                    self.ready.push_back(id);
                }
            }
        }
        if push_read {
            self.push_pool_read_waiter(id);
        }
    }

    fn drain_uring_recv(&mut self, now: Nanos, report: &mut edge_turn::TurnReport) {
        use zr_io::uring_buf_ring::RecvCompletion;

        self.uring_ready = false;
        let mut events = std::mem::take(&mut self.uring_events);
        events.clear();
        let mut rearm = std::mem::take(&mut self.uring_rearm);
        rearm.clear();
        if let Some(uring) = self.uring_recv.as_mut() {
            let _ = uring.poll_completions_into(false, &mut events);
        } else {
            self.uring_events = events;
            self.uring_rearm = rearm;
            return;
        }
        for ev in events.drain(..) {
            match ev {
                RecvCompletion::Data {
                    conn_tag,
                    lease,
                    more,
                } => {
                    self.uring_leases_total += 1;
                    if let Some(id) = self.uring_tag_conn(conn_tag) {
                        if !more {
                            self.uring_armed.remove(&id);
                            rearm.push(id);
                        }
                        let uring_slack = self.uring_unpooled_slack();
                        if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
                            let data = lease.as_slice();
                            let n = data.len();
                            #[cfg(feature = "latency-breakdown")]
                            if n > 0 {
                                self.last_read_at.insert(id, stamp_now());
                            }
                            conn.feed_uring_data(data, now, &mut self.pool);
                            sync_conn_link(
                                conn,
                                &mut self.link_bytes,
                                &mut self.unpooled_link_bytes,
                            );
                            report.bytes_read = report.bytes_read.saturating_add(n);
                            if more
                                && (conn.link.read_paused()
                                    || (!conn.link.is_pooled()
                                        && self.unpooled_link_bytes.saturating_add(uring_slack)
                                            >= self.link_cap)
                                    || conn.closing()
                                    || conn.read_eof()
                                    || conn.link.wants_shutdown())
                            {
                                rearm.push(id);
                            }
                            if !conn.queued() {
                                conn.set_queued(true);
                                self.ready.push_back(id);
                            }
                        }
                    }
                    drop(lease);
                }
                RecvCompletion::Eof { conn_tag, more } => {
                    if let Some(id) = self.uring_tag_conn(conn_tag) {
                        if !more {
                            self.uring_armed.remove(&id);
                        }
                        if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
                            conn.feed_uring_eof();
                            if !conn.queued() {
                                conn.set_queued(true);
                                self.ready.push_back(id);
                            }
                        }
                    }
                }
                RecvCompletion::NoBuffers { conn_tag, more } => {
                    if !more && let Some(id) = self.uring_tag_conn(conn_tag) {
                        self.uring_armed.remove(&id);
                        rearm.push(id);
                    }
                }
                RecvCompletion::Error {
                    conn_tag,
                    error,
                    more,
                } => {
                    if let Some(id) = self.uring_tag_conn(conn_tag) {
                        if !more {
                            self.uring_armed.remove(&id);
                        }
                        if zr_io::uring_buf_ring::is_uring_canceled_error(&error) {
                            continue;
                        }
                        if zr_io::ktls::is_ktls_control_record_error(&error)
                            && self
                                .conns
                                .get(id)
                                .is_some_and(|e| matches!(e, Entry::Tcp(c) if c.link.is_ktls()))
                        {
                            if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
                                let got =
                                    conn.drain_ktls_control(&mut self.buf, &mut self.pool, now);
                                sync_conn_link(
                                    conn,
                                    &mut self.link_bytes,
                                    &mut self.unpooled_link_bytes,
                                );
                                report.bytes_read = report.bytes_read.saturating_add(got);
                                if !conn.queued() {
                                    conn.set_queued(true);
                                    self.ready.push_back(id);
                                }
                                if !more && !conn.read_eof() && !conn.link.wants_shutdown() {
                                    rearm.push(id);
                                }
                            }
                            continue;
                        }
                        if let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) {
                            conn.feed_uring_error(&error.to_string(), &mut self.pool);
                            sync_conn_link(
                                conn,
                                &mut self.link_bytes,
                                &mut self.unpooled_link_bytes,
                            );
                            if !conn.queued() {
                                conn.set_queued(true);
                                self.ready.push_back(id);
                            }
                        }
                    }
                }
            }
        }
        if self.uring_unpooled_full() {
            self.disarm_unpooled_uring(now);
        }
        for &id in &rearm {
            if self.uring_armed.contains(&id) {
                self.maybe_offload_and_arm(id, now);
            }
        }
        if let Some(uring) = self.uring_recv.as_mut() {
            if let Ok(rep) = uring.replenish()
                && rep > 0
            {
                self.uring_replenishes_total += rep as u64;
            }
            if uring.has_pending_completions() {
                self.uring_ready = true;
            }
        }
        for id in rearm.drain(..) {
            if !self.uring_armed.contains(&id) {
                self.maybe_offload_and_arm(id, now);
                if !self.uring_armed.contains(&id) {
                    self.restore_epoll_after_uring_end(id);
                }
            }
        }
        self.uring_events = events;
        self.uring_rearm = rearm;
    }

    fn accept_shm_listener(&mut self, now: Nanos, most: usize) -> bool {
        for _ in 0..most {
            let Some(listener) = &self.shm_listener else {
                return false;
            };
            let (stream, _) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                Err(_) => {
                    self.counts.accept_errors += 1;
                    self.accept_again = Some(now + 10_000_000);
                    return false;
                }
            };
            self.admit_shm_socket(stream, now);
        }
        true
    }

    fn admit_shm_socket(&mut self, stream: UnixStream, now: Nanos) {
        self.reclaim_returned();
        let room = if self.held() < self.shared.config.max_connections {
            self.conns.vacant_key()
        } else {
            None
        };
        let Some(id) = room else {
            self.counts.closed_at_limit += 1;
            return;
        };
        let profile = self.shared.config.profile.unwrap_or(Profile::Frugal);
        let effective_wake = self.shared.config.effective_shm_wake(profile);
        let shm_cfg = self.shared.config.shm_config();
        let Ok(mapping_bytes) = shm_cfg.validate() else {
            self.counts.accept_errors += 1;
            return;
        };
        let mut mapping_charge = Charge::new();
        if !mapping_charge.hold(&self.shared.budget, mapping_bytes) {
            self.counts.closed_at_limit += 1;
            return;
        }
        let raw_cfg = ShmRawServerConfig {
            shm: shm_cfg,
            wake: effective_wake,
            allow_no_wake: effective_wake == ShmWakeMode::None,
            peer_uid: self.shared.config.shm_peer_uid,
            dir: None,
        };
        let Ok(handshake) = ShmServerHandshake::new(stream, raw_cfg) else {
            self.counts.accept_errors += 1;
            return;
        };
        let raw_fd = handshake.stream_fd().as_raw_fd();
        if self
            .poll
            .registry()
            .register(&mut SourceFd(&raw_fd), conn_token(id), Interest::READABLE)
            .is_err()
        {
            self.counts.accept_errors += 1;
            return;
        }
        let deadline = now.saturating_add(nanos(self.shared.config.handshake_timeout));
        let share = self.shared.budget.share(self.shared.share);
        let shm = ShmConn {
            phase: ShmPhase::Handshake {
                handshake,
                registered: true,
                wants_write: false,
            },
            state: ConnState::new(ConnInfo::memory(id)),
            share,
            mapping_charge,
            held: VecDeque::new(),
            counted: false,
            closing: false,
            hard_deadline: Some(deadline),
            carrier_due: None,
            tx_retry: None,
            filed: None,
            queued: true,
            write_queued: false,
            budget_writable: false,
            budget_readable: false,
            wake_peer_closed: false,
        };
        match self.conns.insert(Entry::Shm(Box::new(shm))) {
            Ok(taken) => {
                debug_assert_eq!(taken, id);
            }
            Err(entry) => {
                let _ = self.poll.registry().deregister(&mut SourceFd(&raw_fd));
                drop(entry);
                self.counts.accept_errors += 1;
                return;
            }
        }
        self.ready.push_back(id);
    }

    /// Takes up to `most` connections from listener `i`. Returns whether
    /// the listener may hold more: it had not run dry when that many had
    /// been taken.
    ///
    /// Everything the listener gives counts toward `most`, a connection
    /// that is closed at once and an accept that fails too, so the call
    /// ends whatever arrives while it runs.
    fn accept(&mut self, i: usize, now: Nanos, most: usize) -> bool {
        for _ in 0..most {
            let Some((protocol, listener)) = &self.listeners[i] else {
                return false;
            };
            let protocol = *protocol;
            let (socket, peer) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                Err(_) => {
                    // Out of descriptors or memory: try again shortly rather
                    // than spin. The connection waits in the system's queue.
                    self.counts.accept_errors += 1;
                    self.accept_again = Some(now + 10_000_000);
                    return false;
                }
            };
            self.admit_socket(i, protocol, socket, peer, now);
        }
        true
    }

    /// Makes a connection of a socket a listener gave, or closes the socket
    /// with nothing sent. Every socket closed is counted once: at the limit
    /// when the edge has no room for it, as refused when its address holds
    /// too many connections, and with the accepts that failed when it could
    /// not be opened, registered with the poll or put in the table.
    fn admit_socket(
        &mut self,
        i: usize,
        protocol: Protocol,
        socket: mio::net::TcpStream,
        peer: SocketAddr,
        now: Nanos,
    ) {
        self.reclaim_returned();
        // Without room, for the edge holds as many connections as it may or
        // its table has no slot to give, the socket is closed with nothing
        // sent, and counted.
        let room = if self.held() < self.shared.config.max_connections {
            self.conns.vacant_key()
        } else {
            None
        };
        let Some(id) = room else {
            self.counts.closed_at_limit += 1;
            return;
        };
        let source = match self.sources.admit(peer.ip()) {
            Ok(source) => source,
            Err(Full) => {
                self.counts.address_refused += 1;
                return;
            }
        };
        #[cfg(test)]
        let fault = socket
            .local_addr()
            .ok()
            .and_then(|at| tests::fault(at.port()));
        let opened = self.open(i, protocol, socket, peer, id, now);
        #[cfg(test)]
        let opened = opened.filter(|_| fault != Some(tests::Step::Open));
        let Some(mut conn) = opened else {
            self.sources.leave(source);
            self.counts.accept_errors += 1;
            return;
        };
        conn.source = source;
        let registered = self.poll.registry().register(
            &mut conn.socket,
            conn_token(id),
            Interest::READABLE | Interest::WRITABLE,
        );
        #[cfg(test)]
        let registered = match registered {
            Ok(()) if fault == Some(tests::Step::Register) => {
                let _ = self.poll.registry().deregister(&mut conn.socket);
                Err(io::Error::other("a failure a test asked for"))
            }
            other => other,
        };
        if registered.is_err() {
            self.sources.leave(source);
            self.counts.accept_errors += 1;
            return;
        }
        conn.set_queued(true);
        let label = conn.label;
        let taken = self.conns.insert(Entry::Tcp(conn)).ok();
        debug_assert_eq!(taken, Some(id));
        if taken.is_none() {
            self.sources.leave(source);
            self.counts.accept_errors += 1;
            return;
        }
        if let Some(label) = label {
            self.counts.opened(label);
        }
        self.ready.push_back(id);
    }

    /// The connection for a socket that listener `i` gave, which is to be
    /// connection `id`. `None` if it cannot be made.
    fn open(
        &mut self,
        i: usize,
        protocol: Protocol,
        socket: mio::net::TcpStream,
        peer: SocketAddr,
        id: u64,
        now: Nanos,
    ) -> Option<Conn> {
        let _ = socket.set_nodelay(true);
        if self.shared.config.tcp_keepalive.is_some()
            || self.shared.config.tcp_user_timeout.is_some()
        {
            let _ = crate::listen::apply_tcp_options(
                &socket,
                self.shared.config.tcp_keepalive,
                self.shared.config.tcp_user_timeout,
            );
        }
        // Checks may trust the port a connection came in on, so a
        // connection whose own address is not known is not taken.
        let local = socket.local_addr().ok()?;
        let tls = matches!(protocol, Protocol::Https | Protocol::Smtps);
        let info = ConnInfo {
            id,
            peer,
            local,
            transport: if tls { Transport::Tls } else { Transport::Tcp },
            alpn: bytes::Bytes::new(),
            server_name: String::new(),
            verified_name: None,
            client_certificate: false,
        };
        let limits = self.shared.config.link;
        // Native TCP connections that may be handed over to a partition thread
        // stay unpooled so no edge BlockPool block can cross threads.
        let pooled = self.pool.is_enabled()
            && !(self.shared.config.attach_to_partitions && protocol == Protocol::Native);
        let mut link: Box<dyn ByteLink + Send> = if tls {
            let config = self.shared.tls[i].clone()?;
            Box::new(TlsLink::with_limits(config, info, limits).ok()?)
        } else if pooled {
            Box::new(TcpLink::pooled(info, limits))
        } else {
            Box::new(TcpLink::with_limits(info, limits))
        };
        if self.uring_recv.is_some() {
            link.set_async_recv_slack(self.shared.uring_buf_ring.total_bytes().unwrap_or(0));
        }
        let mut label = None;
        let phase = match protocol {
            Protocol::Http => Phase::Sniff(Vec::new()),
            Protocol::Https => Phase::Handshake(None),
            Protocol::Smtps => Phase::Handshake(Some(Choice::Smtp)),
            _ => {
                let choice = choice_for(protocol);
                let (carrier, chosen) =
                    make_carrier(&self.shared, &self.web, i, choice, link.info(), None);
                label = Some(chosen);
                Phase::Running(carrier)
            }
        };
        let handshake = nanos(self.shared.config.handshake_timeout);
        let share = self.shared.budget.share(self.shared.share);
        let mut conn = Conn::new(socket, link, phase, i, now.saturating_add(handshake), share);
        conn.label = label;
        if matches!(conn.phase, Phase::Running(_)) {
            conn.set_awaiting_first_bytes(true);
        }
        // A plain SMTP connection can turn into TLS where the server has
        // a certificate.
        if protocol == Protocol::Smtp
            && let Some(config) = &self.shared.tls[i]
        {
            conn.upgrade = Upgrade::Offered(config.clone());
        }
        Some(conn)
    }

    fn deliver_outcomes(
        &mut self,
        now: Nanos,
        budget: Option<edge_turn::HandOutBudget>,
        write_remaining: &mut Option<usize>,
        report: &mut edge_turn::TurnReport,
    ) {
        let Some(budget) = budget else {
            self.more_outcomes = false;
            let mut ctl = HandCtl {
                write_remaining,
                to_write_ready: false,
                report,
                #[cfg(feature = "latency-breakdown")]
                stamps: None,
            };
            let mut taken = 0;
            if let Some((id, del, _)) = self.deferred_outcome.take() {
                #[cfg(feature = "latency-breakdown")]
                {
                    ctl.stamps = self.deferred_outcome_stamps.take();
                }
                self.hand(id, now, &mut ctl, |gateway, state| {
                    to_send(gateway, state, del)
                });
                ctl.report.outcomes_delivered += 1;
                taken = 1;
            }
            for _ in taken..OUTCOME_BURST {
                #[cfg(feature = "latency-breakdown")]
                let Some((event, released, stamps)) =
                    self.gateway.backend_mut().poll_released_stamped()
                else {
                    return;
                };
                #[cfg(not(feature = "latency-breakdown"))]
                let Some((event, released)) = self.gateway.backend_mut().poll_released() else {
                    return;
                };
                #[cfg(feature = "latency-breakdown")]
                {
                    ctl.stamps = stamps;
                }
                let (conn_id, _) = event.target();
                let delivered = catch_unwind(AssertUnwindSafe(|| {
                    delivery(&*self.app, event, released, &mut self.reply_buf)
                }));
                let Ok((id, del)) = delivered else {
                    self.reset_after_conn_panic();
                    self.drop_conn(conn_id, now);
                    self.drop_shm_conn(conn_id, now);
                    self.remove_quic(conn_id);
                    continue;
                };
                self.hand(id, now, &mut ctl, |gateway, state| {
                    to_send(gateway, state, del)
                });
                ctl.report.outcomes_delivered += 1;
            }
            self.more_outcomes = true;
            return;
        };

        if budget.max_outcomes == 0 || budget.max_connections == 0 {
            self.more_outcomes = self.more_outcomes || self.deferred_outcome.is_some();
            return;
        }
        self.more_outcomes = false;
        let mut delivered_conns = std::mem::take(&mut self.delivered_conns);
        delivered_conns.clear();
        let mut outcomes = 0usize;
        let mut polled_dead = 0usize;
        let mut encoded_bytes = 0usize;
        loop {
            if outcomes.saturating_add(polled_dead) >= budget.max_outcomes
                || (outcomes > 0 && encoded_bytes >= budget.max_encoded_bytes)
            {
                self.more_outcomes = true;
                break;
            }
            #[cfg(feature = "latency-breakdown")]
            let (id, del, size, stamps) = if let Some(saved) = self.deferred_outcome.take() {
                let saved_stamps = self.deferred_outcome_stamps.take();
                if self.conns.get(saved.0).is_none() {
                    continue;
                }
                (saved.0, saved.1, saved.2, saved_stamps)
            } else {
                let Some((event, released, polled_stamps)) =
                    self.gateway.backend_mut().poll_released_stamped()
                else {
                    self.more_outcomes = false;
                    break;
                };
                let (conn_id, _) = event.target();
                if self.conns.get(conn_id).is_none() {
                    polled_dead += 1;
                    continue;
                }
                let delivered = catch_unwind(AssertUnwindSafe(|| {
                    delivery(&*self.app, event, released, &mut self.reply_buf)
                }));
                let Ok((id, del)) = delivered else {
                    self.reset_after_conn_panic();
                    self.drop_conn(conn_id, now);
                    self.drop_shm_conn(conn_id, now);
                    self.remove_quic(conn_id);
                    polled_dead += 1;
                    continue;
                };
                let size = delivery_bytes(&del);
                (id, del, size, polled_stamps)
            };
            #[cfg(not(feature = "latency-breakdown"))]
            let (id, del, size) = if let Some(saved) = self.deferred_outcome.take() {
                if self.conns.get(saved.0).is_none() {
                    continue;
                }
                saved
            } else {
                let Some((event, released)) = self.gateway.backend_mut().poll_released() else {
                    self.more_outcomes = false;
                    break;
                };
                let (conn_id, _) = event.target();
                if self.conns.get(conn_id).is_none() {
                    polled_dead += 1;
                    continue;
                }
                let delivered = catch_unwind(AssertUnwindSafe(|| {
                    delivery(&*self.app, event, released, &mut self.reply_buf)
                }));
                let Ok((id, del)) = delivered else {
                    self.reset_after_conn_panic();
                    self.drop_conn(conn_id, now);
                    self.drop_shm_conn(conn_id, now);
                    self.remove_quic(conn_id);
                    polled_dead += 1;
                    continue;
                };
                let size = delivery_bytes(&del);
                (id, del, size)
            };
            let known_conn = delivered_conns.contains(&id);
            if outcomes > 0 && !known_conn && delivered_conns.len() >= budget.max_connections {
                self.deferred_outcome = Some((id, del, size));
                #[cfg(feature = "latency-breakdown")]
                {
                    self.deferred_outcome_stamps = stamps;
                }
                self.more_outcomes = true;
                break;
            }
            let exceeds_hard = size > budget.max_single_reply_bytes;
            let exceeds_turn = size > budget.max_encoded_bytes;
            if exceeds_hard || exceeds_turn {
                if outcomes > 0 {
                    // Defer so this oversize outcome is handled alone on the next turn.
                    self.deferred_outcome = Some((id, del, size));
                    #[cfg(feature = "latency-breakdown")]
                    {
                        self.deferred_outcome_stamps = stamps;
                    }
                    self.more_outcomes = true;
                    break;
                }
                let (del, push_drop, effective_size) = if exceeds_hard {
                    let (replaced, push_drop) = cap_oversize_delivery(del);
                    let replaced_size = delivery_bytes(&replaced);
                    (replaced, push_drop, replaced_size)
                } else {
                    (del, None, size)
                };
                let mut delivered = false;
                let mut ctl = HandCtl {
                    write_remaining: &mut *write_remaining,
                    to_write_ready: true,
                    report: &mut *report,
                    #[cfg(feature = "latency-breakdown")]
                    stamps,
                };
                self.hand(id, now, &mut ctl, |gateway, state| {
                    let out = to_send(gateway, state, del);
                    if out.is_some() {
                        delivered = true;
                        if let Some((req, topic)) = push_drop {
                            gateway.backend_mut().drop_subscription_raw(id, req, topic);
                        }
                    }
                    out
                });
                if exceeds_hard && delivered {
                    report.oversize_capped += 1;
                }
                if exceeds_turn && delivered {
                    report.oversize_taken_alone = true;
                }
                outcomes += 1;
                encoded_bytes = effective_size;
                // Do not re-poll the port on the same turn; take the oversize outcome alone.
                self.more_outcomes = true;
                break;
            }
            if outcomes > 0 && encoded_bytes.saturating_add(size) > budget.max_encoded_bytes {
                self.deferred_outcome = Some((id, del, size));
                #[cfg(feature = "latency-breakdown")]
                {
                    self.deferred_outcome_stamps = stamps;
                }
                self.more_outcomes = true;
                break;
            }
            let mut ctl = HandCtl {
                write_remaining: &mut *write_remaining,
                to_write_ready: true,
                report: &mut *report,
                #[cfg(feature = "latency-breakdown")]
                stamps,
            };
            self.hand(id, now, &mut ctl, |gateway, state| {
                to_send(gateway, state, del)
            });
            if !known_conn {
                delivered_conns.push(id);
            }
            outcomes += 1;
            encoded_bytes = encoded_bytes.saturating_add(size);
        }
        self.delivered_conns = delivered_conns;
        report.outcomes_delivered += outcomes;
        report.encoded_bytes = report.encoded_bytes.saturating_add(encoded_bytes);
    }

    /// Gives the carrier of connection `id` what `give` lets through, if
    /// anything, and has the connection served. `give` is handed the
    /// gateway and the connection's state. Nothing is given to a connection
    /// that is gone: an answer for one has been counted by the port already.
    fn hand(
        &mut self,
        id: u64,
        now: Nanos,
        ctl: &mut HandCtl<'_>,
        give: impl FnOnce(&mut Gateway<EdgeBackend<A>>, &mut ConnState) -> Option<Outbound>,
    ) {
        #[cfg(feature = "latency-breakdown")]
        let stamps = ctl.stamps.take();
        let uring_slack = self.reserve_unpooled_uring_for(id, now);
        let conn = match self.conns.get_mut(id) {
            Some(Entry::Tcp(conn)) => conn,
            Some(Entry::Quic(q)) => {
                let Some(out) = give(&mut self.gateway, &mut q.state) else {
                    return;
                };
                if let Some(conn) = self.quic[q.side].endpoint.conn(q.handle) {
                    let before = mark(&self.gateway, &self.web);
                    let ran = catch_unwind(AssertUnwindSafe(|| {
                        q.carrier.deliver(
                            conn,
                            &mut gate(
                                &mut self.gateway,
                                &mut q.state,
                                &q.share,
                                &mut self.finished,
                            ),
                            out,
                            now,
                        );
                    }));
                    if ran.is_err() {
                        self.reset_after_conn_panic();
                        self.remove_quic(id);
                        return;
                    }
                    let after = mark(&self.gateway, &self.web);
                    self.counts.routed(Some(Label::H3), before, after);
                    for started in self.finished.drain(..) {
                        self.quic_finished[q.side].push((id, started));
                    }
                }
                if !q.queued {
                    q.queued = true;
                    self.qready.push(id);
                }
                return;
            }
            Some(Entry::Shm(shm)) => {
                let Some(out) = give(&mut self.gateway, &mut shm.state) else {
                    return;
                };
                if let ShmPhase::Running { link, carrier, .. } = &mut shm.phase {
                    link.uncharge_buffers();
                    let before = mark(&self.gateway, &self.web);
                    let ran = catch_unwind(AssertUnwindSafe(|| {
                        let mut held = ShmHeld {
                            link: link.as_mut(),
                            events: &mut shm.held,
                            allow_read: !ctl.to_write_ready,
                            write_budget: ctl.write_remaining.as_mut(),
                            plaintext_written: 0,
                            budget_write_blocked: false,
                            budget_read_blocked: false,
                        };
                        carrier.deliver(
                            &mut held,
                            &mut gate(
                                &mut self.gateway,
                                &mut shm.state,
                                &shm.share,
                                &mut self.finished,
                            ),
                            out,
                            now,
                        );
                        (
                            held.plaintext_written,
                            held.budget_write_blocked,
                            held.budget_read_blocked,
                        )
                    }));
                    let Ok((plaintext, write_blocked, read_blocked)) = ran else {
                        self.reset_after_conn_panic();
                        self.drop_shm_conn(id, now);
                        return;
                    };
                    let after = mark(&self.gateway, &self.web);
                    self.counts.routed(Some(Label::Zr1), before, after);
                    ctl.report.plaintext_written =
                        ctl.report.plaintext_written.saturating_add(plaintext);
                    if write_blocked {
                        shm.budget_writable = true;
                    }
                    if read_blocked {
                        shm.budget_readable = true;
                        if !shm.queued {
                            shm.queued = true;
                            self.ready.push_back(id);
                        }
                    }
                    if link.is_faulted() {
                        self.finished.clear();
                        self.pending_writes.drop_conn(id);
                        #[cfg(feature = "latency-breakdown")]
                        self.pending_stamps.drop_conn(id);
                    } else {
                        self.pending_writes.push_in_link(id, &mut self.finished);
                        #[cfg(feature = "latency-breakdown")]
                        if let Some(mut stamps) = stamps {
                            stamps.encode = stamp_now();
                            self.pending_stamps.push_in_link(id, stamps);
                        }
                    }
                    link.charge_buffers();
                    if ctl.to_write_ready {
                        if !shm.write_queued {
                            shm.write_queued = true;
                            self.write_ready.push_back(id);
                        }
                    } else if !shm.queued {
                        shm.queued = true;
                        self.ready.push_back(id);
                    }
                }
                return;
            }
            None => return,
        };
        let Some(out) = give(&mut self.gateway, &mut conn.state) else {
            return;
        };
        // As before the carrier is driven: its link's bytes are not
        // charged while it works. It is served after this, and they
        // are charged again there.
        conn.uncharge_buffers();
        let mut did_run = false;
        let mut write_failed = false;
        let mut write_blocked = false;
        let mut link_write_blocked = false;
        let mut read_blocked = false;
        let mut plaintext = 0usize;
        let mut panicked = false;
        let mut push_write_waiter = false;
        let conn_writable = conn.writable();
        if let Phase::Running(carrier) = &mut conn.phase {
            did_run = true;
            let link_write_room = (!conn.link.is_pooled()).then(|| {
                self.link_cap
                    .saturating_sub(uring_slack)
                    .saturating_sub(self.unpooled_link_bytes)
            });
            let before = mark(&self.gateway, &self.web);
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let mut held = Held {
                    socket: &mut conn.socket,
                    writable: conn_writable,
                    write_calls: &mut conn.write_calls,
                    link: &mut *conn.link,
                    events: &mut conn.held,
                    upgrade: &mut conn.upgrade,
                    pool: &mut self.pool,
                    allow_read: !ctl.to_write_ready,
                    write_budget: ctl.write_remaining.as_mut(),
                    link_write_room,
                    plaintext_written: 0,
                    budget_write_blocked: false,
                    link_write_blocked: false,
                    budget_read_blocked: false,
                    failed: false,
                };
                carrier.deliver(
                    &mut held,
                    &mut gate(
                        &mut self.gateway,
                        &mut conn.state,
                        &conn.share,
                        &mut self.finished,
                    ),
                    out,
                    now,
                );
                (
                    held.writable,
                    held.failed,
                    held.plaintext_written,
                    held.budget_write_blocked,
                    held.link_write_blocked,
                    held.budget_read_blocked,
                )
            }));
            match ran {
                Ok((writable, failed, pt, wb, lwb, rb)) => {
                    conn.set_writable(writable);
                    write_failed = failed;
                    plaintext = pt;
                    write_blocked = wb;
                    link_write_blocked = lwb;
                    read_blocked = rb;
                    let after = mark(&self.gateway, &self.web);
                    self.counts.routed(conn.label, before, after);
                }
                Err(_) => {
                    panicked = true;
                }
            }
        }
        if panicked {
            self.reset_after_conn_panic();
            self.drop_conn(id, now);
            return;
        }
        if did_run {
            ctl.report.plaintext_written = ctl.report.plaintext_written.saturating_add(plaintext);
            if write_blocked {
                conn.set_budget_writable(true);
            }
            if link_write_blocked {
                conn.set_link_write_blocked(true);
            }
            if read_blocked {
                conn.set_budget_readable(true);
                if !conn.queued() {
                    conn.set_queued(true);
                    self.ready.push_back(id);
                }
            }
            if write_failed {
                self.finished.clear();
                self.pending_writes.drop_conn(id);
                #[cfg(feature = "latency-breakdown")]
                self.pending_stamps.drop_conn(id);
            } else {
                self.pending_writes.push_in_link(id, &mut self.finished);
                #[cfg(feature = "latency-breakdown")]
                if let Some(mut stamps) = stamps {
                    stamps.encode = stamp_now();
                    self.pending_stamps.push_in_link(id, stamps);
                }
            }
            if ctl.to_write_ready {
                if !conn.write_queued() {
                    conn.set_write_queued(true);
                    self.write_ready.push_back(id);
                }
            } else if !conn.queued() {
                conn.set_queued(true);
                self.ready.push_back(id);
            }
        }
        sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
        if conn.link_write_blocked()
            && !conn.link.is_pooled()
            && self.unpooled_link_bytes >= self.link_cap
            && !conn.write_waiting()
        {
            conn.set_write_waiting(true);
            push_write_waiter = true;
        }
        if ctl.to_write_ready {
            // Re-charge link buffers in case budgeted `flush_write_ready` stops
            // before reaching this connection on the current turn.
            conn.charge_buffers();
        }
        if push_write_waiter {
            self.push_pool_write_waiter(id);
        }
        if self.uring_unpooled_full() {
            self.disarm_unpooled_uring(now);
        }
    }

    fn fire_timers(
        &mut self,
        now: Nanos,
        limit: Option<usize>,
        report: &mut edge_turn::TurnReport,
    ) {
        let cap = limit.unwrap_or(usize::MAX);
        let mut fired = 0;
        while fired < cap
            && let Some(&(at, id)) = self.timers.first()
        {
            if at > now {
                break;
            }
            self.timers.pop_first();
            fired += 1;
            match self.conns.get_mut(id) {
                Some(Entry::Tcp(conn)) => {
                    conn.filed = None;
                    if !conn.queued() {
                        conn.set_queued(true);
                        self.ready.push_back(id);
                    }
                }
                Some(Entry::Quic(q)) => {
                    q.filed = None;
                    if !q.queued {
                        q.queued = true;
                        self.qready.push(id);
                    }
                }
                Some(Entry::Shm(shm)) => {
                    shm.filed = None;
                    if !shm.queued {
                        shm.queued = true;
                        self.ready.push_back(id);
                    }
                }
                None => {}
            }
        }
        report.timers_fired += fired;
    }

    fn serve_ready(
        &mut self,
        now: Nanos,
        budget: Option<edge_turn::TakeInBudget>,
        report: &mut edge_turn::TurnReport,
    ) {
        if let Some(b) = budget {
            let initial = self.ready.len();
            let mut read_rem = b.max_read_bytes;
            let mut write_rem = Some(b.max_write_bytes);
            let mut flush_rem = b.max_flush_bytes;
            let mut served = 0;
            let mut scanned = 0;
            let mut deferred = std::mem::take(&mut self.deferred_queue);
            deferred.clear();
            while served < b.max_connections && scanned < initial {
                let Some(id) = self.ready.pop_front() else {
                    break;
                };
                scanned += 1;
                let conn = match self.conns.get(id) {
                    Some(Entry::Tcp(conn)) => conn,
                    Some(Entry::Shm(shm)) => {
                        if read_rem == 0
                            && let ShmPhase::Running { link, .. } = &shm.phase
                        {
                            let can_write_more =
                                shm.budget_writable && write_rem.is_some_and(|r| r > 0);
                            let can_flush_more = flush_rem > 0 && link.has_output();
                            let due_now = shm.due().is_some_and(|at| at <= now);
                            let needs_non_read = shm.is_over(now)
                                || can_write_more
                                || can_flush_more
                                || shm.budget_readable
                                || shm.wake_peer_closed
                                || due_now
                                || !shm.held.is_empty();
                            if !needs_non_read {
                                deferred.push(id);
                                continue;
                            }
                        }
                        self.serve_shm(
                            id,
                            now,
                            Some(ServeAllowance {
                                read: &mut read_rem,
                                write: &mut write_rem,
                                flush: &mut flush_rem,
                                frames: None,
                            }),
                            report,
                        );
                        served += 1;
                        continue;
                    }
                    Some(Entry::Quic(_)) | None => continue,
                };
                if read_rem == 0 {
                    let can_write_more = conn.budget_writable() && write_rem.is_some_and(|r| r > 0);
                    let can_flush_more = flush_rem > 0 && conn.writable() && !conn.flushed();
                    let due_now = conn.carrier_due.is_some_and(|at| at <= now)
                        || conn.hard_deadline.is_some_and(|at| at <= now);
                    let need_upgrade = matches!(conn.upgrade, Upgrade::Asked(_)) && conn.flushed();
                    let needs_non_read = conn.is_over(now)
                        || can_write_more
                        || can_flush_more
                        || conn.budget_readable()
                        || due_now
                        || need_upgrade
                        || matches!(conn.phase, Phase::Handshake(_) | Phase::Upgrading(_))
                        || !conn.held.is_empty();
                    if !needs_non_read {
                        // Scan past read-only connections so writable, closing,
                        // or due peers behind them are not starved; restore
                        // untouched read-only connections at the front in FIFO order.
                        deferred.push(id);
                        continue;
                    }
                }
                self.serve(
                    id,
                    now,
                    Some(ServeAllowance {
                        read: &mut read_rem,
                        write: &mut write_rem,
                        flush: &mut flush_rem,
                        frames: None,
                    }),
                    report,
                );
                served += 1;
            }
            for id in deferred.drain(..).rev() {
                self.ready.push_front(id);
            }
            self.deferred_queue = deferred;
            report.connections_served += served;
        } else {
            let count = self.ready.len();
            for _ in 0..count {
                let Some(id) = self.ready.pop_front() else {
                    break;
                };
                self.serve(id, now, None, report);
                report.connections_served += 1;
            }
        }
        self.wake_pool_waiters();
    }

    /// Resident counterpart to [`Edge::serve_ready`]: shares `write_rem`,
    /// `flush_rem`, and `frame_budget` with `adopt_conn` and enforces
    /// per-connection read pause for backed-up connections while clean
    /// connections behind them still receive their read share.
    #[allow(
        clippy::too_many_arguments,
        reason = "resident serve pass shares write, flush, and frame allowances across adoption and serving"
    )]
    fn serve_ready_resident(
        &mut self,
        now: Nanos,
        budget: edge_turn::TakeInBudget,
        write_rem: &mut Option<usize>,
        flush_rem: &mut usize,
        frame_budget: &mut FrameAllowance,
        pause_backed_up: bool,
        report: &mut edge_turn::TurnReport,
    ) {
        let initial = self.ready.len();
        let mut read_rem = budget.max_read_bytes;
        let mut served = 0;
        let mut scanned = 0;
        let mut deferred = std::mem::take(&mut self.deferred_queue);
        deferred.clear();
        while served < budget.max_connections && scanned < initial {
            let Some(id) = self.ready.pop_front() else {
                break;
            };
            scanned += 1;
            let Some(Entry::Tcp(conn)) = self.conns.get(id) else {
                continue;
            };
            let conn_backed_up = pause_backed_up && (!conn.flushed() || conn.budget_writable());
            let read_paused = conn_backed_up || read_rem == 0 || frame_budget.exhausted();
            if read_paused {
                let can_write_more = conn.budget_writable() && write_rem.is_some_and(|r| r > 0);
                let can_flush_more = *flush_rem > 0 && conn.writable() && !conn.flushed();
                let due_now = conn.carrier_due.is_some_and(|at| at <= now)
                    || conn.hard_deadline.is_some_and(|at| at <= now);
                let needs_non_read = conn.is_over(now)
                    || can_write_more
                    || can_flush_more
                    || due_now
                    || (!conn_backed_up && !frame_budget.exhausted() && conn.budget_readable());
                if !needs_non_read {
                    deferred.push(id);
                    continue;
                }
            }
            let prev_paused = frame_budget.paused;
            if conn_backed_up {
                frame_budget.paused = true;
            }
            self.serve(
                id,
                now,
                Some(ServeAllowance {
                    read: &mut read_rem,
                    write: write_rem,
                    flush: flush_rem,
                    frames: Some(frame_budget),
                }),
                report,
            );
            frame_budget.paused = prev_paused;
            served += 1;
        }
        for id in deferred.drain(..).rev() {
            self.ready.push_front(id);
        }
        self.deferred_queue = deferred;
        report.connections_served += served;
    }

    fn flush_write_ready(
        &mut self,
        now: Nanos,
        budget: edge_turn::HandOutBudget,
        write_remaining: &mut Option<usize>,
        report: &mut edge_turn::TurnReport,
    ) {
        let initial = self.write_ready.len();
        let mut flush_rem = budget.max_flush_bytes;
        let mut served = 0;
        let mut scanned = 0;
        let mut deferred = std::mem::take(&mut self.deferred_queue);
        deferred.clear();
        while served < budget.max_connections && scanned < initial {
            let Some(id) = self.write_ready.pop_front() else {
                break;
            };
            scanned += 1;
            let conn = match self.conns.get(id) {
                Some(Entry::Tcp(conn)) => conn,
                Some(Entry::Shm(shm)) => {
                    let w_rem = write_remaining.unwrap_or(usize::MAX);
                    let has_output = match &shm.phase {
                        ShmPhase::Running { link, .. } => link.has_output(),
                        ShmPhase::Handshake { .. } => false,
                    };
                    let can_drive_write = shm.budget_writable && w_rem > 0;
                    let can_flush = flush_rem > 0 && has_output;
                    let blocked_on_write =
                        w_rem == 0 && !can_flush && shm.budget_writable && !shm.is_over(now);
                    let blocked_on_flush = flush_rem == 0 && !can_drive_write && !shm.is_over(now);
                    if blocked_on_write || blocked_on_flush {
                        deferred.push(id);
                        continue;
                    }
                    self.flush_shm(id, now, write_remaining, &mut flush_rem, report);
                    served += 1;
                    continue;
                }
                Some(Entry::Quic(_)) | None => continue,
            };
            let w_rem = write_remaining.unwrap_or(usize::MAX);
            let can_drive_write = conn.budget_writable() && w_rem > 0;
            let can_flush = flush_rem > 0 && conn.writable() && !conn.flushed();
            let need_upgrade = matches!(conn.upgrade, Upgrade::Asked(_)) && conn.flushed();
            let blocked_on_write = w_rem == 0
                && !can_flush
                && conn.budget_writable()
                && !conn.is_over(now)
                && !need_upgrade;
            let blocked_on_flush =
                flush_rem == 0 && !can_drive_write && !conn.is_over(now) && !need_upgrade;
            if blocked_on_write || blocked_on_flush {
                deferred.push(id);
                continue;
            }
            self.flush_conn(id, now, write_remaining, &mut flush_rem, report);
            served += 1;
        }
        for id in deferred.drain(..).rev() {
            self.write_ready.push_front(id);
        }
        self.deferred_queue = deferred;
        report.connections_served += served;
        self.wake_pool_waiters();
    }

    /// Drives one connection in write-only mode (`allow_read = false`) and
    /// issues at most one socket write bounded by `flush_rem`.
    fn flush_conn(
        &mut self,
        id: u64,
        now: Nanos,
        write_remaining: &mut Option<usize>,
        flush_rem: &mut usize,
        report: &mut edge_turn::TurnReport,
    ) {
        let close_at = self.close_deadline(now);
        let uring_slack = self.reserve_unpooled_uring_for(id, now);
        let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) else {
            return;
        };
        conn.set_write_queued(false);
        conn.uncharge_buffers();
        let mut write_failed = false;
        let mut write_blocked = false;
        let mut link_write_blocked = false;
        let mut read_blocked = false;
        let mut panicked = false;
        if conn.link_write_blocked()
            && (conn.link.is_pooled()
                || self.unpooled_link_bytes < self.link_cap
                || (!conn.link.has_output() && conn.writable() && conn.link.can_write_stream()))
        {
            conn.set_link_write_blocked(false);
            conn.set_budget_writable(true);
        }
        let can_drive_write = (!conn.budget_writable() || write_remaining.is_none_or(|r| r > 0))
            && (!conn.link_write_blocked()
                || conn.link.is_pooled()
                || self.unpooled_link_bytes < self.link_cap
                || (!conn.link.has_output() && conn.writable() && conn.link.can_write_stream()));
        if can_drive_write && matches!(conn.phase, Phase::Running(_)) && conn.budget_writable() {
            conn.set_budget_writable(false);
            conn.held.push_back(ConnEvent::Writable {
                stream: StreamId::SINGLE,
            });
        }
        let conn_writable = conn.writable();
        if can_drive_write && let Phase::Running(carrier) = &mut conn.phase {
            if self.pool.is_enabled()
                && conn.link.pool_write_blocked()
                && (self.pool.has_free()
                    || (conn.link.is_pooled() && conn_writable && !conn.link.has_output()))
            {
                conn.link.notify_pool_writable();
            }
            let link_write_room = (!conn.link.is_pooled()).then(|| {
                self.link_cap
                    .saturating_sub(uring_slack)
                    .saturating_sub(self.unpooled_link_bytes)
            });
            #[cfg(feature = "latency-breakdown")]
            {
                self.gateway.backend_mut().current_read_at = self.last_read_at.get(&id).copied();
            }
            let before = mark(&self.gateway, &self.web);
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let mut held = Held {
                    socket: &mut conn.socket,
                    writable: conn_writable,
                    write_calls: &mut conn.write_calls,
                    link: &mut *conn.link,
                    events: &mut conn.held,
                    upgrade: &mut conn.upgrade,
                    pool: &mut self.pool,
                    allow_read: false,
                    write_budget: write_remaining.as_mut(),
                    link_write_room,
                    plaintext_written: 0,
                    budget_write_blocked: false,
                    link_write_blocked: false,
                    budget_read_blocked: false,
                    failed: false,
                };
                carrier.drive(
                    &mut held,
                    &mut gate(
                        &mut self.gateway,
                        &mut conn.state,
                        &conn.share,
                        &mut self.finished,
                    ),
                    now,
                );
                let is_done = carrier.is_done();
                let next_timeout = carrier.next_timeout();
                (
                    held.writable,
                    held.failed,
                    held.budget_write_blocked,
                    held.link_write_blocked,
                    held.budget_read_blocked,
                    held.plaintext_written,
                    is_done,
                    next_timeout,
                )
            }));
            #[cfg(feature = "latency-breakdown")]
            {
                self.gateway.backend_mut().current_read_at = None;
            }
            match ran {
                Ok((writable, failed, wb, lwb, rb, pt, is_done, next_timeout)) => {
                    conn.set_writable(writable);
                    write_failed = failed;
                    write_blocked = wb;
                    link_write_blocked = lwb;
                    read_blocked = rb;
                    report.plaintext_written = report.plaintext_written.saturating_add(pt);
                    let after = mark(&self.gateway, &self.web);
                    self.counts.routed(conn.label, before, after);
                    if is_done && !conn.closing() {
                        conn.set_closing(true);
                        conn.link.close(0, b"");
                        conn.hard_deadline = Some(close_at);
                    }
                    conn.carrier_due = next_timeout;
                }
                Err(_) => {
                    panicked = true;
                }
            }
        }
        if panicked {
            self.reset_after_conn_panic();
            self.drop_conn(id, now);
            return;
        }
        if write_blocked {
            conn.set_budget_writable(true);
        }
        if link_write_blocked {
            conn.set_link_write_blocked(true);
        }
        if read_blocked {
            conn.set_budget_readable(true);
        }
        let flush = conn.flush(&mut self.pool, Some(*flush_rem));
        *flush_rem = flush_rem.saturating_sub(flush.written);
        report.socket_written = report.socket_written.saturating_add(flush.written);
        let flush_state = FlushState {
            flushed: conn.flushed(),
            link_empty: !conn.link.has_output(),
            out_remaining: conn.out_remaining(),
            write_failed,
        };
        let over = conn.is_over(now);
        let more_write = flush.taken > 0
            || conn.budget_writable()
            || flush.budget_stopped
            || (conn.writable() && !conn.flushed() && !flush.pool_blocked);
        let need_upgrade = matches!(conn.upgrade, Upgrade::Asked(_)) && conn.flushed();
        let need_read_queue = conn.budget_readable() || need_upgrade;
        if !over {
            if !more_write && conn.flushed() && !conn.readable() && !conn.budget_readable() {
                conn.link.reclaim_idle();
            }
            conn.charge_buffers();
            sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
        }
        let link_can_retry = conn.link_write_blocked()
            && (conn.link.is_pooled()
                || self.unpooled_link_bytes < self.link_cap
                || (!conn.link.has_output() && conn.writable() && conn.link.can_write_stream()));
        let more_write = more_write || link_can_retry;
        let mut push_write_waiter = false;
        if !over {
            let pool_full_write = self.pool.is_enabled()
                && ((conn.link.pool_write_blocked()
                    && (conn.writable() || !conn.link.has_output()))
                    || flush.pool_blocked);
            let link_full_write = conn.link_write_blocked()
                && !conn.link.is_pooled()
                && self.unpooled_link_bytes >= self.link_cap
                && !link_can_retry;
            if (pool_full_write || link_full_write) && !conn.write_waiting() {
                conn.set_write_waiting(true);
                push_write_waiter = true;
            }
        }
        let due = if over {
            None
        } else {
            conn.carrier_due.into_iter().chain(conn.hard_deadline).min()
        };
        if !over && due != conn.filed {
            if let Some(old) = conn.filed.take() {
                self.timers.remove(&(old, id));
            }
            if let Some(at) = due {
                self.timers.insert((at, id));
                conn.filed = Some(at);
            }
        }
        if !over && more_write && !conn.write_queued() {
            conn.set_write_queued(true);
            self.write_ready.push_back(id);
        }
        if !over && (need_read_queue || due.is_some_and(|at| at <= now)) && !conn.queued() {
            conn.set_queued(true);
            self.ready.push_back(id);
        }
        let target = latency_target(self.resident_partition, self.index, &self.shared);
        self.pending_writes.record_flush(
            id,
            flush,
            flush_state,
            &mut self.finished,
            &self.shared.clock,
            target,
        );
        #[cfg(feature = "latency-breakdown")]
        {
            let bd = breakdown_target(self.resident_partition, self.index, &self.shared);
            self.pending_stamps.record_flush(id, flush, flush_state, bd);
        }
        if over {
            self.drop_conn(id, now);
            return;
        }
        if push_write_waiter {
            self.push_pool_write_waiter(id);
        }
        if self.uring_unpooled_full() {
            self.disarm_unpooled_uring(now);
        }
        self.maybe_offload_and_arm(id, now);
    }

    /// Wakes deferred TCP connections in FIFO order (outbound writers before
    /// readers) as pool blocks or unpooled link-buffer room become free.
    fn wake_pool_waiters(&mut self) {
        if self.pool_write_waiters.is_empty() && self.pool_read_waiters.is_empty() {
            return;
        }
        let mut pool_budget = if self.pool.is_enabled() {
            self.pool.free()
        } else {
            usize::MAX
        };
        let link_budget = self.link_cap.saturating_sub(self.unpooled_link_bytes);
        let mut link_wakes = if link_budget > 0 {
            link_budget.div_ceil(16 * 1024)
        } else {
            0
        };
        let mut skipped_write = Vec::new();
        while !self.pool_write_waiters.is_empty() && (pool_budget > 0 || link_wakes > 0) {
            let Some(id) = self.pool_write_waiters.pop_front() else {
                break;
            };
            let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) else {
                continue;
            };
            let pooled = conn.link.is_pooled();
            let link_blocked = conn.link_write_blocked() && !pooled;
            let pool_blocked = self.pool.is_enabled()
                && (conn.link.pool_write_blocked()
                    || (!pooled && conn.writable() && conn.link.has_output()));
            let mut woke = false;
            if link_blocked && link_wakes > 0 {
                conn.set_link_write_blocked(false);
                conn.set_budget_writable(true);
                link_wakes -= 1;
                woke = true;
            }
            if pool_blocked && pool_budget > 0 {
                conn.link.notify_pool_writable();
                pool_budget -= 1;
                woke = true;
            }
            let still_link_blocked = conn.link_write_blocked() && !pooled;
            let still_pool_blocked = self.pool.is_enabled()
                && (conn.link.pool_write_blocked()
                    || (!pooled && conn.writable() && conn.link.has_output()));
            if woke {
                if !conn.queued() {
                    conn.set_queued(true);
                    self.ready.push_back(id);
                }
                if self.resident_partition.is_some() && !conn.write_queued() {
                    conn.set_write_queued(true);
                    self.write_ready.push_back(id);
                }
            }
            if still_link_blocked || (still_pool_blocked && pool_budget == 0) {
                skipped_write.push(id);
            } else {
                conn.set_write_waiting(false);
            }
        }
        for id in skipped_write.into_iter().rev() {
            self.pool_write_waiters.push_front(id);
        }
        let mut skipped_read = Vec::new();
        while !self.pool_read_waiters.is_empty() && (pool_budget > 0 || link_wakes > 0) {
            let Some(id) = self.pool_read_waiters.pop_front() else {
                break;
            };
            let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) else {
                continue;
            };
            let pooled = conn.link.is_pooled();
            let wants_read = conn.readable()
                && !conn.read_eof()
                && !matches!(conn.upgrade, Upgrade::Asked(_))
                && (matches!(conn.phase, Phase::Sniff(_)) || !conn.link.read_paused());
            if !wants_read {
                conn.set_read_waiting(false);
                continue;
            }
            let need_pool = self.pool.is_enabled() && conn.link.recv_tail_room(&self.pool) == 0;
            let need_link = !pooled;
            let can_pool = !need_pool || pool_budget > 0;
            let can_link = !need_link || link_wakes > 0;
            if can_pool && can_link {
                conn.set_read_waiting(false);
                if need_pool {
                    pool_budget -= 1;
                }
                if need_link {
                    link_wakes -= 1;
                }
                if !conn.queued() {
                    conn.set_queued(true);
                    self.ready.push_back(id);
                }
            } else {
                skipped_read.push(id);
            }
        }
        for id in skipped_read.into_iter().rev() {
            self.pool_read_waiters.push_front(id);
        }
        if self.pool_write_waiters.is_empty() && self.pool_write_waiters.capacity() > 1024 {
            self.pool_write_waiters = VecDeque::new();
        }
        if self.pool_read_waiters.is_empty() && self.pool_read_waiters.capacity() > 1024 {
            self.pool_read_waiters = VecDeque::new();
        }
    }

    /// Deadline for a connection that has entered its final flush: `linger`
    /// from `now`, clamped to the shutdown deadline once a drain has begun.
    fn close_deadline(&self, now: Nanos) -> Nanos {
        let linger = now.saturating_add(nanos(self.shared.config.linger));
        match self.draining {
            Some(grace) => linger.min(grace),
            None => linger,
        }
    }

    /// Reads, drives and writes one connection. When `allowance` is `Some`,
    /// performs a single round bounded by its read, plaintext write, and socket
    /// flush allowances and keeps the connection queued when any work remains.
    fn serve(
        &mut self,
        id: u64,
        now: Nanos,
        mut allowance: Option<ServeAllowance<'_>>,
        report: &mut edge_turn::TurnReport,
    ) {
        let close_at = self.close_deadline(now);
        let draining = self.draining.is_some();
        let budgeted = allowance.is_some();
        let rounds = if budgeted { 1 } else { ROUNDS };
        if matches!(self.conns.get(id), Some(Entry::Shm(_))) {
            self.serve_shm(id, now, allowance, report);
            return;
        }
        let uring_slack = self.reserve_unpooled_uring_for(id, now);
        let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) else {
            return;
        };
        conn.set_queued(false);
        let mut again = false;
        let mut flush_pool_blocked = false;
        let mut yield_pool = false;
        let mut panicked = false;
        let mut hand_over: Option<(PartitionId, PlaceGuard)> = None;
        let mut rollback_code: Option<RefusalCode> = None;
        let handshake = nanos(self.shared.config.handshake_timeout);
        for round in 0..rounds {
            let was_empty_sniff = matches!(&conn.phase, Phase::Sniff(s) if s.is_empty());
            let frame_paused_before = allowance
                .as_ref()
                .and_then(|a| a.frames.as_deref())
                .is_some_and(FrameAllowance::exhausted);
            let read_suppressed = frame_paused_before && conn.readable() && !conn.read_eof();
            let read_limit = if frame_paused_before {
                Some(0)
            } else if !conn.link.is_pooled() {
                let effective_cap = self.link_cap.saturating_sub(uring_slack);
                let room = effective_cap.saturating_sub(self.unpooled_link_bytes);
                match allowance.as_ref() {
                    Some(a) => Some((*a.read).min(room)),
                    None if room < READ_BUDGET => Some(room),
                    None => None,
                }
            } else {
                allowance.as_ref().map(|a| *a.read)
            };
            #[cfg(feature = "latency-breakdown")]
            let read_at = stamp_now();
            let bytes_read = conn.read_socket(&mut self.buf, &mut self.pool, now, read_limit);
            sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
            if uring_slack > 0
                && !conn.link.is_pooled()
                && self.unpooled_link_bytes.saturating_add(uring_slack) >= self.link_cap
            {
                again = true;
            }
            #[cfg(feature = "latency-breakdown")]
            if bytes_read > 0 {
                self.last_read_at.insert(id, read_at);
            }
            if let Some(a) = allowance.as_mut() {
                *a.read = a.read.saturating_sub(bytes_read);
            }
            report.bytes_read = report.bytes_read.saturating_add(bytes_read);
            let read = bytes_read > 0;
            // The socket's readiness is reported once. If the link was too
            // full to read and the carrier makes room, the socket is read
            // again in this turn rather than waiting for an event that will
            // not come.
            let paused = conn.link.read_paused();
            if let Phase::Sniff(sniffed) = &conn.phase {
                if !conn.link.wants_shutdown()
                    && let Some(choice) = sniff(sniffed, conn.read_eof())
                {
                    let Phase::Sniff(sniffed) = std::mem::replace(&mut conn.phase, Phase::Closing)
                    else {
                        unreachable!()
                    };
                    let sniff_at = take_sniff_started(&mut self.sniff_started, id);
                    let (carrier, label) = make_carrier(
                        &self.shared,
                        &self.web,
                        conn.listener,
                        choice,
                        conn.link.info(),
                        sniff_at,
                    );
                    let pushed = conn.link.feed_pooled(&sniffed, now, &mut self.pool);
                    debug_assert_eq!(pushed, sniffed.len());
                    if conn.read_eof() {
                        conn.link.feed_eof();
                    }
                    conn.phase = Phase::Running(carrier);
                    conn.label = Some(label);
                    self.counts.opened(label);
                    conn.hard_deadline = None;
                } else if !conn.link.wants_shutdown() && was_empty_sniff && !sniffed.is_empty() {
                    self.sniff_started.push((id, now));
                }
            }
            if matches!(conn.phase, Phase::Handshake(_) | Phase::Upgrading(_)) {
                while let Some(event) = conn.link.poll_event() {
                    let decided = match &event {
                        ConnEvent::Connected => Some(true),
                        ConnEvent::Closed { .. } => Some(false),
                        _ => None,
                    };
                    conn.held.push_back(event);
                    match decided {
                        Some(true) => {
                            let mut info = conn.link.info().clone();
                            // Whether the client proved a certificate, and
                            // its name, which the handshake checked, are
                            // read once and kept for the gateway and the
                            // carrier. Only a listener that asks for one
                            // can have one.
                            let certs = self.shared.recheck[conn.listener].as_ref();
                            let app_cert = self
                                .shared
                                .config
                                .client_auth
                                .iter()
                                .any(|&(at, _)| at == conn.listener);
                            let mut admin_cert_denied = false;
                            if certs.is_some() {
                                let chain = conn.link.client_chain();
                                if app_cert {
                                    info.client_certificate = chain.is_some();
                                } else if let Some(chain) = chain {
                                    let allowed = self
                                        .shared
                                        .admin_cert_policy
                                        .as_ref()
                                        .is_some_and(|policy| {
                                            chain.first().is_some_and(|leaf| policy.allows(leaf))
                                        });
                                    info.client_certificate = allowed;
                                    admin_cert_denied = !allowed;
                                } else if !self.shared.config.listeners[conn.listener]
                                    .addr
                                    .ip()
                                    .is_loopback()
                                {
                                    admin_cert_denied = true;
                                }
                            }
                            info.verified_name = if app_cert {
                                taken_name(&self.shared, conn.link.verified_name()).map(Arc::new)
                            } else {
                                None
                            };
                            *conn.state.info_mut() = info.clone();
                            // A certificate checked before a reload whose
                            // sweep came while the handshake went on is
                            // checked again now, against what replaced it.
                            let recheck =
                                !self.recheck_later.is_empty() && self.recheck_later.remove(&id);
                            let untrusted = admin_cert_denied
                                || (recheck
                                    && certs
                                        .zip(conn.link.client_chain())
                                        .is_some_and(|(certs, chain)| !certs.trusts(chain)));
                            if untrusted {
                                conn.link.close(0, UNTRUSTED);
                                conn.phase = Phase::Closing;
                                self.counts.closed_untrusted += 1;
                                self.shared
                                    .certificates
                                    .note_untrusted(untrusted_line(self.index, &info));
                                let listener_cfg = &self.shared.config.listeners[conn.listener];
                                self.shared.emit_event(
                                    EventLevel::Warn,
                                    None,
                                    EventKind::ClientTlsRefused {
                                        listener: listener_cfg.addr,
                                        protocol: listener_protocol_name(listener_cfg.protocol),
                                        peer: info.peer,
                                        reason: if admin_cert_denied {
                                            "admin_cert_denied"
                                        } else {
                                            "client_cert_untrusted_on_reload"
                                        },
                                    },
                                );
                                break;
                            }
                            #[cfg(test)]
                            self.shared
                                .faults
                                .names
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .push(conn.state.verified_name().cloned());
                            // The carrier that asked for TLS goes on over it.
                            let carrier = match std::mem::replace(&mut conn.phase, Phase::Closing) {
                                Phase::Upgrading(carrier) => carrier,
                                Phase::Handshake(chosen) => {
                                    let choice = chosen.unwrap_or_else(|| alpn_choice(&info.alpn));
                                    let (carrier, label) = make_carrier(
                                        &self.shared,
                                        &self.web,
                                        conn.listener,
                                        choice,
                                        &info,
                                        None,
                                    );
                                    conn.label = Some(label);
                                    self.counts.opened(label);
                                    carrier
                                }
                                _ => unreachable!(),
                            };
                            conn.phase = Phase::Running(carrier);
                            conn.hard_deadline = None;
                            break;
                        }
                        Some(false) => {
                            if self.shared.event_sink.is_some() {
                                let listener_cfg = &self.shared.config.listeners[conn.listener];
                                let peer = conn.link.info().peer;
                                self.shared.emit_event(
                                    EventLevel::Warn,
                                    None,
                                    EventKind::ClientTlsRefused {
                                        listener: listener_cfg.addr,
                                        protocol: listener_protocol_name(listener_cfg.protocol),
                                        peer,
                                        reason: "tls_handshake_failed",
                                    },
                                );
                            }
                            conn.phase = Phase::Closing;
                            break;
                        }
                        None => {}
                    }
                }
            }
            // The carrier charges what it takes from the link and what it
            // holds for it. So that it finds the room it had before the
            // link was charged, the charge for the link's bytes is let go
            // while it works (DX11112).
            conn.uncharge_buffers();
            let mut write_failed = false;
            let mut write_blocked = false;
            let mut link_write_blocked = false;
            if matches!(conn.phase, Phase::Running(_)) {
                if !frame_paused_before && conn.budget_readable() {
                    conn.set_budget_readable(false);
                    if !conn.held.iter().any(|ev| {
                        matches!(
                            ev,
                            ConnEvent::Readable {
                                stream: StreamId::SINGLE
                            }
                        )
                    }) {
                        conn.held.push_front(ConnEvent::Readable {
                            stream: StreamId::SINGLE,
                        });
                    }
                }
                if conn.link_write_blocked()
                    && (conn.link.is_pooled()
                        || self.unpooled_link_bytes < self.link_cap
                        || (!conn.link.has_output()
                            && conn.writable()
                            && conn.link.can_write_stream()))
                {
                    conn.set_link_write_blocked(false);
                    conn.set_budget_writable(true);
                }
                let write_room = allowance
                    .as_ref()
                    .and_then(|a| *a.write)
                    .is_none_or(|rem| rem > 0);
                if conn.budget_writable() && write_room {
                    conn.set_budget_writable(false);
                    conn.held.push_back(ConnEvent::Writable {
                        stream: StreamId::SINGLE,
                    });
                }
            }
            let mut pending_attach: Option<(u64, PartitionId, PlaceGuard)> = None;
            let conn_writable = conn.writable();
            if let Phase::Running(carrier) = &mut conn.phase {
                if self.pool.is_enabled()
                    && conn.link.pool_write_blocked()
                    && (self.pool.has_free()
                        || (conn.link.is_pooled() && conn_writable && !conn.link.has_output()))
                {
                    conn.link.notify_pool_writable();
                }
                let allow_attach = self.resident_partition.is_none()
                    && self.gateway.backend().docks.is_some()
                    && matches!(conn.upgrade, Upgrade::No)
                    && !conn.link.is_pooled();
                {
                    let backend = self.gateway.backend_mut();
                    backend.allow_attach = allow_attach;
                    backend.can_attach_conn = allow_attach;
                    backend.draining = draining;
                    #[cfg(feature = "latency-breakdown")]
                    {
                        backend.current_read_at = self.last_read_at.get(&id).copied();
                    }
                }
                let link_write_room = (!conn.link.is_pooled()).then(|| {
                    self.link_cap
                        .saturating_sub(uring_slack)
                        .saturating_sub(self.unpooled_link_bytes)
                });
                let before = mark(&self.gateway, &self.web);
                let ran = catch_unwind(AssertUnwindSafe(|| {
                    let (write_budget, frame_budget) = match allowance.as_mut() {
                        Some(a) => (a.write.as_mut(), a.frames.as_deref_mut()),
                        None => (None, None),
                    };
                    let mut held = Held {
                        socket: &mut conn.socket,
                        writable: conn_writable,
                        write_calls: &mut conn.write_calls,
                        link: &mut *conn.link,
                        events: &mut conn.held,
                        upgrade: &mut conn.upgrade,
                        pool: &mut self.pool,
                        allow_read: true,
                        write_budget,
                        link_write_room,
                        plaintext_written: 0,
                        budget_write_blocked: false,
                        link_write_blocked: false,
                        budget_read_blocked: false,
                        failed: false,
                    };
                    carrier.drive(
                        &mut held,
                        &mut gate_budgeted(
                            &mut self.gateway,
                            &mut conn.state,
                            &conn.share,
                            &mut self.finished,
                            frame_budget,
                        ),
                        now,
                    );
                    let is_done = carrier.is_done();
                    let next_timeout = carrier.next_timeout();
                    (
                        held.writable,
                        held.failed,
                        held.budget_write_blocked,
                        held.link_write_blocked,
                        held.plaintext_written,
                        is_done,
                        next_timeout,
                    )
                }));
                let Ok((writable, failed, wb, lwb, pt, is_done, next_timeout)) = ran else {
                    panicked = true;
                    break;
                };
                {
                    let backend = self.gateway.backend_mut();
                    backend.allow_attach = false;
                    backend.can_attach_conn = false;
                    #[cfg(feature = "latency-breakdown")]
                    {
                        backend.current_read_at = None;
                    }
                    pending_attach = backend.take_pending_attach();
                }
                conn.set_writable(writable);
                write_failed = failed;
                write_blocked = wb;
                link_write_blocked = lwb;
                report.plaintext_written = report.plaintext_written.saturating_add(pt);
                let after = mark(&self.gateway, &self.web);
                self.counts.routed(conn.label, before, after);
                if is_done && !conn.closing() {
                    conn.set_closing(true);
                    conn.link.close(0, b"");
                    conn.hard_deadline = Some(close_at);
                }
                conn.carrier_due = next_timeout;
            }
            if write_blocked {
                conn.set_budget_writable(true);
            }
            if link_write_blocked {
                conn.set_link_write_blocked(true);
            }
            sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
            let flush_limit = allowance.as_ref().map(|a| *a.flush);
            let flush = conn.flush(&mut self.pool, flush_limit);
            sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
            if let Some(a) = allowance.as_mut() {
                *a.flush = a.flush.saturating_sub(flush.written);
            }
            report.socket_written = report.socket_written.saturating_add(flush.written);
            flush_pool_blocked = flush.pool_blocked;
            let flush_state = FlushState {
                flushed: conn.flushed(),
                link_empty: !conn.link.has_output(),
                out_remaining: conn.out_remaining(),
                write_failed,
            };
            let target = latency_target(self.resident_partition, self.index, &self.shared);
            self.pending_writes.record_flush(
                id,
                flush,
                flush_state,
                &mut self.finished,
                &self.shared.clock,
                target,
            );
            #[cfg(feature = "latency-breakdown")]
            {
                let bd = breakdown_target(self.resident_partition, self.index, &self.shared);
                self.pending_stamps.record_flush(id, flush, flush_state, bd);
            }
            if let Some((attach_id, partition, guard)) = pending_attach {
                if attach_id != id || conn.is_over(now) {
                    drop(guard);
                    break;
                }
                if draining
                    || !conn.flushed()
                    || !matches!(conn.phase, Phase::Running(_))
                    || !matches!(conn.upgrade, Upgrade::No)
                    || conn.link.is_pooled()
                {
                    drop(guard);
                    rollback_code = Some(if draining {
                        RefusalCode::ShuttingDown
                    } else {
                        RefusalCode::Overloaded
                    });
                    break;
                }
                conn.charge_buffers();
                sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
                hand_over = Some((partition, guard));
                break;
            }
            let taken = flush.taken;
            // Once its go-ahead has been sent, a connection that asked for
            // TLS turns into it, and the socket is read again for the
            // handshake. No new TLS handshake is started once draining.
            if !draining
                && conn.upgrade(
                    self.shared.config.link,
                    now.saturating_add(handshake),
                    &mut self.pool,
                )
            {
                sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
                if round + 1 == rounds {
                    again = true;
                }
                continue;
            }
            let can_read = (!self.pool.is_enabled()
                || self.pool.has_free()
                || conn.link.recv_tail_room(&self.pool) > 0)
                && (conn.link.is_pooled() || self.unpooled_link_bytes < self.link_cap);
            let more_input = conn.readable()
                && !conn.read_eof()
                && !matches!(conn.upgrade, Upgrade::Asked(_))
                && !conn.link.read_paused()
                && can_read;
            let unpaused = paused && !conn.link.read_paused() && can_read;
            let link_can_retry = conn.link_write_blocked()
                && (conn.link.is_pooled()
                    || self.unpooled_link_bytes < self.link_cap
                    || (!conn.link.has_output()
                        && conn.writable()
                        && conn.link.can_write_stream()));
            if self.pool.is_enabled()
                && !conn.writable()
                && self.pool.has_free()
                && (!self.pool_write_waiters.is_empty() || !self.pool_read_waiters.is_empty())
            {
                yield_pool = true;
                if more_input
                    || taken > 0
                    || conn.budget_writable()
                    || conn.budget_readable()
                    || link_can_retry
                    || flush.budget_stopped
                {
                    again = true;
                }
                break;
            }
            if budgeted {
                let frame_paused_after = allowance
                    .as_ref()
                    .and_then(|a| a.frames.as_deref())
                    .is_some_and(FrameAllowance::exhausted);
                let frame_stopped = read_suppressed || (!frame_paused_before && frame_paused_after);
                if frame_stopped {
                    conn.set_budget_readable(true);
                }
                if more_input
                    || taken > 0
                    || frame_stopped
                    || conn.budget_writable()
                    || conn.budget_readable()
                    || link_can_retry
                    || flush.budget_stopped
                    || (conn.writable() && !conn.flushed() && !flush_pool_blocked)
                {
                    again = true;
                }
                break;
            }
            if !(read || taken > 0 || unpaused || link_can_retry)
                || (!more_input && taken == 0 && !link_can_retry)
            {
                break;
            }
            if round + 1 == rounds {
                again = true;
            }
        }
        if panicked {
            self.reset_after_conn_panic();
            self.drop_conn(id, now);
            return;
        }
        if let Some((partition, guard)) = hand_over {
            self.hand_over_conn(id, partition, guard, now);
            return;
        }
        if let Some(code) = rollback_code {
            self.rollback_attach_in_place(id, code, now);
            return;
        }
        if conn.is_over(now) {
            self.drop_conn(id, now);
            return;
        }
        if !again
            && conn.flushed()
            && !conn.readable()
            && !conn.budget_writable()
            && !conn.budget_readable()
        {
            conn.link.reclaim_idle();
        }
        // What the link holds now, and what waits for the socket, is
        // charged until the edge next works on the connection.
        conn.charge_buffers();
        sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
        let conn_pooled = conn.link.is_pooled();
        let link_can_retry = conn.link_write_blocked()
            && (conn_pooled
                || self.unpooled_link_bytes < self.link_cap
                || (!conn.link.has_output() && conn.writable() && conn.link.can_write_stream()));
        let mut push_write = false;
        let mut push_read = false;
        let pool_full_write = self.pool.is_enabled()
            && ((conn.link.pool_write_blocked() && (conn.writable() || !conn.link.has_output()))
                || flush_pool_blocked);
        let link_full_write = conn.link_write_blocked()
            && !conn_pooled
            && self.unpooled_link_bytes >= self.link_cap
            && !link_can_retry;
        if (pool_full_write || link_full_write) && !conn.write_waiting() {
            conn.set_write_waiting(true);
            push_write = true;
        }
        let can_read_input = conn.readable()
            && !conn.read_eof()
            && !matches!(conn.upgrade, Upgrade::Asked(_))
            && (matches!(conn.phase, Phase::Sniff(_)) || !conn.link.read_paused());
        let pool_full_read = self.pool.is_enabled()
            && !self.pool.has_free()
            && conn.link.recv_tail_room(&self.pool) == 0;
        let link_full_read = !conn_pooled && self.unpooled_link_bytes >= self.link_cap;
        if can_read_input && (pool_full_read || link_full_read) && !conn.read_waiting() {
            conn.set_read_waiting(true);
            push_read = true;
            if pool_full_read {
                self.counts.pool_read_pauses += 1;
            }
        }
        let due = conn.carrier_due.into_iter().chain(conn.hard_deadline).min();
        let should_queue = due.is_some_and(|at| at <= now) || again || link_can_retry;
        if due != conn.filed {
            if let Some(old) = conn.filed.take() {
                self.timers.remove(&(old, id));
            }
            if let Some(at) = due {
                self.timers.insert((at, id));
                conn.filed = Some(at);
            }
        }
        if !yield_pool && should_queue && !conn.queued() {
            conn.set_queued(true);
            self.ready.push_back(id);
        }
        if push_write {
            self.push_pool_write_waiter(id);
        }
        if push_read {
            self.push_pool_read_waiter(id);
        }
        if yield_pool {
            self.wake_pool_waiters();
            if should_queue
                && let Some(Entry::Tcp(conn)) = self.conns.get_mut(id)
                && !conn.queued()
            {
                conn.set_queued(true);
                self.ready.push_back(id);
            }
        }
        if !conn_pooled && self.uring_unpooled_full() {
            self.disarm_unpooled_uring(now);
        }
        self.maybe_offload_and_arm(id, now);
    }

    /// Detaches an established native TCP/TLS connection from this edge and
    /// pushes it into `partition`'s dock while keeping it counted against this
    /// edge's connection limit, address limit, and open-protocol table until
    /// its [`ReturnTicket`] returns.
    fn hand_over_conn(
        &mut self,
        id: u64,
        partition: PartitionId,
        mut guard: PlaceGuard,
        now: Nanos,
    ) {
        let Some(dock) = self
            .gateway
            .backend()
            .docks
            .as_ref()
            .and_then(|docks| docks.get(partition as usize))
            .cloned()
        else {
            drop(guard);
            self.rollback_attach_in_place(id, RefusalCode::Stopped, now);
            return;
        };
        if !matches!(self.conns.get(id), Some(Entry::Tcp(_))) {
            return;
        }
        self.disarm_uring_for_conn(id, false, false, now, true);
        self.ktls_conns.remove(&id);
        let Some(Entry::Tcp(mut conn)) = self.conns.remove(id) else {
            return;
        };
        untrack_conn_link(
            &mut conn,
            &mut self.link_bytes,
            &mut self.unpooled_link_bytes,
        );
        if let Some(at) = conn.filed.take() {
            self.timers.remove(&(at, id));
        }
        if self
            .deferred_outcome
            .as_ref()
            .is_some_and(|&(saved, _, _)| saved == id)
        {
            self.deferred_outcome = None;
            #[cfg(feature = "latency-breakdown")]
            {
                self.deferred_outcome_stamps = None;
            }
        }
        self.pending_writes.drop_conn(id);
        #[cfg(feature = "latency-breakdown")]
        self.pending_stamps.drop_conn(id);
        #[cfg(feature = "latency-breakdown")]
        let last_read_at = self.last_read_at.remove(&id);
        take_sniff_started(&mut self.sniff_started, id);
        conn.release_pool(&mut self.pool);
        let _ = self.poll.registry().deregister(&mut conn.socket);
        let source = conn.source.take();
        let label = conn.label;
        guard.attach_ticket(self.returns.clone(), ReturnTicket { source, label });
        match dock.push(DockedConn {
            conn,
            guard,
            trusted_at: self.trusted_at,
            #[cfg(feature = "latency-breakdown")]
            last_read_at,
        }) {
            Ok(()) => {
                self.lent += 1;
                if let Some(slot) = self.shared.edge_lent.get(self.index) {
                    slot.store(self.lent, Ordering::Relaxed);
                }
            }
            Err(rejected) => {
                let (mut docked, code) = *rejected;
                let ticket = docked.guard.cancel_ticket();
                drop(docked.guard);
                let mut conn = docked.conn;
                if let Some(ticket) = ticket {
                    conn.source = ticket.source;
                    conn.label = ticket.label;
                }
                let Some(new_id) = self.conns.vacant_key() else {
                    self.sources.leave(conn.source.take());
                    if let Some(label) = conn.label {
                        self.counts.closed(label);
                    }
                    self.close_gateway_state(&mut conn.state);
                    return;
                };
                conn.reset_for_adoption(new_id);
                if self
                    .poll
                    .registry()
                    .register(
                        &mut conn.socket,
                        conn_token(new_id),
                        Interest::READABLE | Interest::WRITABLE,
                    )
                    .is_err()
                {
                    self.sources.leave(conn.source.take());
                    if let Some(label) = conn.label {
                        self.counts.closed(label);
                    }
                    self.close_gateway_state(&mut conn.state);
                    return;
                }
                if let Err(Entry::Tcp(mut conn)) = self.conns.insert(Entry::Tcp(conn)) {
                    let _ = self.poll.registry().deregister(&mut conn.socket);
                    self.sources.leave(conn.source.take());
                    if let Some(label) = conn.label {
                        self.counts.closed(label);
                    }
                    self.close_gateway_state(&mut conn.state);
                    return;
                }
                self.sync_link_bytes(new_id);
                #[cfg(feature = "latency-breakdown")]
                if let Some(at) = docked.last_read_at {
                    self.last_read_at.insert(new_id, at);
                }
                self.rollback_attach_in_place(new_id, code, now);
            }
        }
    }

    /// Completes a failed attach hand-over on the accepting edge by calling
    /// `Carrier::finish_attach(Err(code))` so the connection replies `ATTACHED`
    /// with `code` and continues serving as an ordinary connection.
    fn rollback_attach_in_place(&mut self, id: u64, code: RefusalCode, now: Nanos) {
        let close_at = self.close_deadline(now);
        let uring_slack = self.reserve_unpooled_uring_for(id, now);
        let Some(Entry::Tcp(conn)) = self.conns.get_mut(id) else {
            return;
        };
        conn.uncharge_buffers();
        let mut write_failed = false;
        let mut link_write_blocked = false;
        let mut panicked = false;
        let conn_writable = conn.writable();
        if let Phase::Running(carrier) = &mut conn.phase {
            let link_write_room = (!conn.link.is_pooled()).then(|| {
                self.link_cap
                    .saturating_sub(uring_slack)
                    .saturating_sub(self.unpooled_link_bytes)
            });
            #[cfg(feature = "latency-breakdown")]
            {
                self.gateway.backend_mut().current_read_at = self.last_read_at.get(&id).copied();
            }
            let before = mark(&self.gateway, &self.web);
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let mut held = Held {
                    socket: &mut conn.socket,
                    writable: conn_writable,
                    write_calls: &mut conn.write_calls,
                    link: &mut *conn.link,
                    events: &mut conn.held,
                    upgrade: &mut conn.upgrade,
                    pool: &mut self.pool,
                    allow_read: true,
                    write_budget: None,
                    link_write_room,
                    plaintext_written: 0,
                    budget_write_blocked: false,
                    link_write_blocked: false,
                    budget_read_blocked: false,
                    failed: false,
                };
                carrier.finish_attach(
                    &mut held,
                    &mut gate(
                        &mut self.gateway,
                        &mut conn.state,
                        &conn.share,
                        &mut self.finished,
                    ),
                    Err(code),
                    now,
                );
                let is_done = carrier.is_done();
                let next_timeout = carrier.next_timeout();
                (
                    held.writable,
                    held.failed,
                    held.link_write_blocked,
                    is_done,
                    next_timeout,
                )
            }));
            #[cfg(feature = "latency-breakdown")]
            {
                self.gateway.backend_mut().current_read_at = None;
            }
            match ran {
                Ok((writable, failed, lwb, is_done, next_timeout)) => {
                    conn.set_writable(writable);
                    write_failed = failed;
                    link_write_blocked = lwb;
                    let after = mark(&self.gateway, &self.web);
                    self.counts.routed(conn.label, before, after);
                    if is_done && !conn.closing() {
                        conn.set_closing(true);
                        conn.link.close(0, b"");
                        conn.hard_deadline = Some(close_at);
                    }
                    conn.carrier_due = next_timeout;
                }
                Err(_) => {
                    panicked = true;
                }
            }
        }
        if panicked {
            self.reset_after_conn_panic();
            self.drop_conn(id, now);
            return;
        }
        if link_write_blocked {
            conn.set_link_write_blocked(true);
        }
        let flush = conn.flush(&mut self.pool, None);
        let flush_state = FlushState {
            flushed: conn.flushed(),
            link_empty: !conn.link.has_output(),
            out_remaining: conn.out_remaining(),
            write_failed,
        };
        let over = conn.is_over(now);
        let mut push_write = false;
        if !over {
            conn.charge_buffers();
            sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
            if conn.link_write_blocked()
                && !conn.link.is_pooled()
                && self.unpooled_link_bytes >= self.link_cap
                && !conn.write_waiting()
            {
                conn.set_write_waiting(true);
                push_write = true;
            }
            let due = conn.carrier_due.into_iter().chain(conn.hard_deadline).min();
            if due != conn.filed {
                if let Some(old) = conn.filed.take() {
                    self.timers.remove(&(old, id));
                }
                if let Some(at) = due {
                    self.timers.insert((at, id));
                    conn.filed = Some(at);
                }
            }
            if !conn.queued() {
                conn.set_queued(true);
                self.ready.push_back(id);
            }
        }
        let target = latency_target(self.resident_partition, self.index, &self.shared);
        self.pending_writes.record_flush(
            id,
            flush,
            flush_state,
            &mut self.finished,
            &self.shared.clock,
            target,
        );
        #[cfg(feature = "latency-breakdown")]
        {
            let bd = breakdown_target(self.resident_partition, self.index, &self.shared);
            self.pending_stamps.record_flush(id, flush, flush_state, bd);
        }
        if over {
            self.drop_conn(id, now);
        } else if push_write {
            self.push_pool_write_waiter(id);
        }
        if self.uring_unpooled_full() {
            self.disarm_unpooled_uring(now);
        }
    }

    /// Adopts one [`DockedConn`] onto this partition resident: assigns a fresh
    /// table id, resets per-edge scheduling state (`queued`, `filed`, readiness
    /// flags), registers the socket in this resident's poller, calls
    /// `Carrier::finish_attach(Ok(attached_limits))`, flushes, and files timers.
    #[allow(
        clippy::too_many_arguments,
        reason = "adoption receives docked connection, limits, timestamp, and turn budgets"
    )]
    fn adopt_conn(
        &mut self,
        docked: DockedConn,
        attached_limits: AttachedLimits,
        now: Nanos,
        write_rem: &mut Option<usize>,
        flush_rem: &mut usize,
        frame_budget: &mut FrameAllowance,
        report: &mut edge_turn::TurnReport,
    ) {
        let DockedConn {
            mut conn,
            guard,
            trusted_at,
            #[cfg(feature = "latency-breakdown")]
            last_read_at,
        } = docked;
        if let Some(certs) = self
            .shared
            .recheck
            .get(conn.listener)
            .and_then(Option::as_ref)
            && (trusted_at != self.shared.certificates.trusted() || self.trusted_at != trusted_at)
            && let Some(chain) = conn.link.client_chain()
            && !certs.trusts(chain)
        {
            self.shared
                .certificates
                .note_untrusted(untrusted_line(self.index, conn.state.info()));
            conn.link.close(0, UNTRUSTED);
            self.close_gateway_state(&mut conn.state);
            drop(conn);
            drop(guard);
            return;
        }
        let Some(new_id) = self.conns.vacant_key() else {
            drop(conn);
            drop(guard);
            return;
        };
        conn.reset_for_adoption(new_id);
        if self
            .poll
            .registry()
            .register(
                &mut conn.socket,
                conn_token(new_id),
                Interest::READABLE | Interest::WRITABLE,
            )
            .is_err()
        {
            drop(conn);
            drop(guard);
            return;
        }
        let taken = match self.conns.insert(Entry::Tcp(conn)) {
            Ok(taken) => taken,
            Err(Entry::Tcp(mut conn)) => {
                let _ = self.poll.registry().deregister(&mut conn.socket);
                drop(conn);
                drop(guard);
                return;
            }
            Err(_) => {
                drop(guard);
                return;
            }
        };
        debug_assert_eq!(taken, new_id);
        self.attached_guards.insert(new_id, guard);
        #[cfg(feature = "latency-breakdown")]
        if let Some(at) = last_read_at {
            self.last_read_at.insert(new_id, at);
        }

        let close_at = self.close_deadline(now);
        let Some(Entry::Tcp(conn)) = self.conns.get_mut(new_id) else {
            return;
        };
        sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
        conn.uncharge_buffers();
        let mut write_failed = false;
        let mut write_blocked = false;
        let mut link_write_blocked = false;
        let mut panicked = false;
        let conn_writable = conn.writable();
        if let Phase::Running(carrier) = &mut conn.phase {
            let link_write_room = (!conn.link.is_pooled())
                .then(|| self.link_cap.saturating_sub(self.unpooled_link_bytes));
            #[cfg(feature = "latency-breakdown")]
            {
                self.gateway.backend_mut().current_read_at =
                    self.last_read_at.get(&new_id).copied();
            }
            let before = mark(&self.gateway, &self.web);
            let ran = catch_unwind(AssertUnwindSafe(|| {
                let mut held = Held {
                    socket: &mut conn.socket,
                    writable: conn_writable,
                    write_calls: &mut conn.write_calls,
                    link: &mut *conn.link,
                    events: &mut conn.held,
                    upgrade: &mut conn.upgrade,
                    pool: &mut self.pool,
                    allow_read: true,
                    write_budget: write_rem.as_mut(),
                    link_write_room,
                    plaintext_written: 0,
                    budget_write_blocked: false,
                    link_write_blocked: false,
                    budget_read_blocked: false,
                    failed: false,
                };
                carrier.finish_attach(
                    &mut held,
                    &mut gate_budgeted(
                        &mut self.gateway,
                        &mut conn.state,
                        &conn.share,
                        &mut self.finished,
                        Some(frame_budget),
                    ),
                    Ok(attached_limits),
                    now,
                );
                let is_done = carrier.is_done();
                let next_timeout = carrier.next_timeout();
                (
                    held.writable,
                    held.failed,
                    held.budget_write_blocked,
                    held.link_write_blocked,
                    held.plaintext_written,
                    is_done,
                    next_timeout,
                )
            }));
            #[cfg(feature = "latency-breakdown")]
            {
                self.gateway.backend_mut().current_read_at = None;
            }
            match ran {
                Ok((writable, failed, wb, lwb, pt, is_done, next_timeout)) => {
                    conn.set_writable(writable);
                    write_failed = failed;
                    write_blocked = wb;
                    link_write_blocked = lwb;
                    report.plaintext_written = report.plaintext_written.saturating_add(pt);
                    let after = mark(&self.gateway, &self.web);
                    self.counts.routed(conn.label, before, after);
                    if is_done && !conn.closing() {
                        conn.set_closing(true);
                        conn.link.close(0, b"");
                        conn.hard_deadline = Some(close_at);
                    }
                    conn.carrier_due = next_timeout;
                }
                Err(_) => {
                    panicked = true;
                }
            }
        }
        if panicked {
            self.reset_after_conn_panic();
            self.drop_conn(new_id, now);
            return;
        }
        if write_blocked {
            conn.set_budget_writable(true);
        }
        if link_write_blocked {
            conn.set_link_write_blocked(true);
        }
        if frame_budget.exhausted() {
            conn.set_budget_readable(true);
        }
        let flush = conn.flush(&mut self.pool, Some(*flush_rem));
        *flush_rem = flush_rem.saturating_sub(flush.written);
        report.socket_written = report.socket_written.saturating_add(flush.written);
        let flush_state = FlushState {
            flushed: conn.flushed(),
            link_empty: !conn.link.has_output(),
            out_remaining: conn.out_remaining(),
            write_failed,
        };
        let over = conn.is_over(now);
        let mut push_write = false;
        if !over {
            conn.charge_buffers();
            sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
            if conn.link_write_blocked()
                && !conn.link.is_pooled()
                && self.unpooled_link_bytes >= self.link_cap
                && !conn.write_waiting()
            {
                conn.set_write_waiting(true);
                push_write = true;
            }
            let due = conn.carrier_due.into_iter().chain(conn.hard_deadline).min();
            if let Some(at) = due {
                self.timers.insert((at, new_id));
                conn.filed = Some(at);
            }
            if (conn.budget_writable() || flush.budget_stopped || !conn.flushed())
                && !conn.write_queued()
            {
                conn.set_write_queued(true);
                self.write_ready.push_back(new_id);
            }
            conn.set_queued(true);
            self.ready.push_back(new_id);
        }
        let target = latency_target(self.resident_partition, self.index, &self.shared);
        self.pending_writes.record_flush(
            new_id,
            flush,
            flush_state,
            &mut self.finished,
            &self.shared.clock,
            target,
        );
        #[cfg(feature = "latency-breakdown")]
        {
            let bd = breakdown_target(self.resident_partition, self.index, &self.shared);
            self.pending_stamps
                .record_flush(new_id, flush, flush_state, bd);
        }
        if over {
            self.drop_conn(new_id, now);
        } else if push_write {
            self.push_pool_write_waiter(new_id);
        }
    }

    fn drop_conn(&mut self, id: u64, now: Nanos) {
        if !matches!(self.conns.get(id), Some(Entry::Tcp(_))) {
            return;
        }
        self.disarm_uring_for_conn(id, true, false, now, true);
        self.ktls_conns.remove(&id);
        let Some(Entry::Tcp(mut conn)) = self.conns.remove(id) else {
            return;
        };
        untrack_conn_link(
            &mut conn,
            &mut self.link_bytes,
            &mut self.unpooled_link_bytes,
        );
        let guard = self.attached_guards.remove(&id);
        conn.release_pool(&mut self.pool);
        if self.resident_partition.is_none()
            && let Some(label) = conn.label
        {
            self.counts.closed(label);
        }
        if let Some(at) = conn.filed.take() {
            self.timers.remove(&(at, id));
        }
        if self
            .deferred_outcome
            .as_ref()
            .is_some_and(|&(saved, _, _)| saved == id)
        {
            self.deferred_outcome = None;
            #[cfg(feature = "latency-breakdown")]
            {
                self.deferred_outcome_stamps = None;
            }
        }
        self.pending_writes.drop_conn(id);
        #[cfg(feature = "latency-breakdown")]
        {
            self.pending_stamps.drop_conn(id);
            self.last_read_at.remove(&id);
        }
        take_sniff_started(&mut self.sniff_started, id);
        self.sources.leave(conn.source.take());
        self.close_gateway_state(&mut conn.state);
        let _ = self.poll.registry().deregister(&mut conn.socket);
        // Close the socket before releasing the dock place and returning the
        // accounting ticket to the accepting edge.
        drop(conn);
        drop(guard);
    }

    /// Drives one shared-memory connection: completes the non-blocking
    /// `ZRSHMHS1` Unix-socket handshake or polls its inbound ring, drives the
    /// unchanged `WireCarrier`, flushes outbound frames into shared memory,
    /// and updates timers and backpressure retry scheduling.
    fn serve_shm(
        &mut self,
        id: u64,
        now: Nanos,
        mut allowance: Option<ServeAllowance<'_>>,
        report: &mut edge_turn::TurnReport,
    ) {
        enum HandshakeOutcome {
            None,
            Pending,
            Drop,
            Done(Box<zr_transport::shm::ShmRawHandshake>),
        }

        let close_at = self.close_deadline(now);
        let draining = self.draining.is_some();
        let budgeted = allowance.is_some();
        let rounds = if budgeted { 1 } else { ROUNDS };

        let handshake_outcome = {
            let Some(Entry::Shm(shm)) = self.conns.get_mut(id) else {
                return;
            };
            shm.queued = false;
            if shm.is_over(now) {
                HandshakeOutcome::Drop
            } else if let ShmPhase::Handshake {
                handshake,
                registered,
                wants_write,
            } = &mut shm.phase
            {
                match handshake.step() {
                    Ok(None) => {
                        let want_w = handshake.wants_write();
                        if want_w != *wants_write && *registered {
                            let raw_fd = handshake.stream_fd().as_raw_fd();
                            let interest = if want_w {
                                Interest::READABLE | Interest::WRITABLE
                            } else {
                                Interest::READABLE
                            };
                            if self
                                .poll
                                .registry()
                                .reregister(&mut SourceFd(&raw_fd), conn_token(id), interest)
                                .is_err()
                            {
                                HandshakeOutcome::Drop
                            } else {
                                *wants_write = want_w;
                                HandshakeOutcome::Pending
                            }
                        } else {
                            HandshakeOutcome::Pending
                        }
                    }
                    Err(_) => HandshakeOutcome::Drop,
                    Ok(Some(raw)) => {
                        if *registered {
                            let raw_fd = handshake.stream_fd().as_raw_fd();
                            let _ = self.poll.registry().deregister(&mut SourceFd(&raw_fd));
                            *registered = false;
                        }
                        HandshakeOutcome::Done(Box::new(raw))
                    }
                }
            } else {
                HandshakeOutcome::None
            }
        };

        match handshake_outcome {
            HandshakeOutcome::Drop => {
                self.drop_shm_conn(id, now);
                return;
            }
            HandshakeOutcome::Pending => {
                if let Some(Entry::Shm(shm)) = self.conns.get_mut(id) {
                    let due = shm.due();
                    if due != shm.filed {
                        if let Some(old) = shm.filed.take() {
                            self.timers.remove(&(old, id));
                        }
                        if let Some(at) = due {
                            self.timers.insert((at, id));
                            shm.filed = Some(at);
                        }
                    }
                }
                return;
            }
            HandshakeOutcome::Done(raw) => {
                if draining {
                    self.drop_shm_conn(id, now);
                    return;
                }
                let profile = self.shared.config.profile.unwrap_or(Profile::Frugal);
                let effective_wake = self.shared.config.effective_shm_wake(profile);
                if raw.wake.is_none() && effective_wake != ShmWakeMode::None {
                    self.drop_shm_conn(id, now);
                    return;
                }
                let share = match self.conns.get(id) {
                    Some(Entry::Shm(shm)) => shm.share.clone(),
                    _ => return,
                };
                let link = ShmHandshake::from_raw(
                    ConnInfo::memory(id),
                    *raw,
                    self.shared.config.link,
                    share,
                )
                .into_link();
                let (wake_registered, spinning) = if let Some(rx_fd) = link.rx_wake_fd() {
                    let raw_fd = rx_fd.as_raw_fd();
                    if self
                        .poll
                        .registry()
                        .register(&mut SourceFd(&raw_fd), conn_token(id), Interest::READABLE)
                        .is_err()
                    {
                        drop(link);
                        self.drop_shm_conn(id, now);
                        return;
                    }
                    (true, false)
                } else {
                    (false, true)
                };
                let mut raw = WireCarrier::new(self.shared.config.wire.clone())
                    .with_partitions(self.shared.partitions);
                if let Some(cluster_id) = self.shared.cluster_id {
                    raw = raw.with_cluster_id(cluster_id);
                }
                let carrier = Box::new(raw);
                if let Some(Entry::Shm(shm)) = self.conns.get_mut(id) {
                    shm.phase = ShmPhase::Running {
                        link: Box::new(link),
                        carrier,
                        wake_registered,
                        spinning,
                    };
                    shm.counted = true;
                    shm.hard_deadline = None;
                    self.counts.opened(Label::Zr1);
                    if spinning {
                        self.shm_spin.push(id);
                    }
                }
            }
            HandshakeOutcome::None => {}
        }

        let mut drop_now = false;
        let mut panicked = false;
        if let Some(Entry::Shm(shm)) = self.conns.get_mut(id)
            && let ShmPhase::Running {
                link,
                carrier,
                spinning,
                ..
            } = &mut shm.phase
        {
            let spinning = *spinning;
            let mut again = false;
            let mut write_failed = false;
            let mut flush_budget_stopped = false;
            // Release link buffer charge once across the serve rounds so
            // `link.read_paused()` stays consistent with `charging_paused`
            // and budgeted mode never spins when `budget.room() == 0`.
            link.uncharge_buffers();
            for round in 0..rounds {
                // Drain edge-triggered wakeup notifications strictly BEFORE
                // polling the ring so concurrent peer writes never lose a wake.
                if round == 0 {
                    let _ = link.drain_wake();
                }
                let allow_rx = allowance.as_ref().is_none_or(|a| *a.read > 0);
                let paused = link.read_paused();
                let before_rx = link.buffered();
                #[cfg(feature = "latency-breakdown")]
                let read_at = stamp_now();
                let polled_rx = if allow_rx { link.poll_rx() } else { false };
                let read_bytes = if link.is_faulted() {
                    0
                } else {
                    link.buffered().saturating_sub(before_rx)
                };
                #[cfg(feature = "latency-breakdown")]
                if read_bytes > 0 {
                    self.last_read_at.insert(id, read_at);
                }
                if let Some(a) = allowance.as_mut() {
                    *a.read = a.read.saturating_sub(read_bytes);
                }
                report.bytes_read = report.bytes_read.saturating_add(read_bytes);
                if allow_rx
                    && shm.wake_peer_closed
                    && !polled_rx
                    && !link.read_paused()
                    && !link.is_recv_eof()
                    && !link.is_closed()
                {
                    link.fail("shared-memory peer closed wakeup channel");
                    write_failed = true;
                }
                if shm.budget_readable {
                    shm.budget_readable = false;
                    if !shm.held.iter().any(|ev| {
                        matches!(
                            ev,
                            ConnEvent::Readable {
                                stream: StreamId::SINGLE
                            }
                        )
                    }) {
                        shm.held.push_front(ConnEvent::Readable {
                            stream: StreamId::SINGLE,
                        });
                    }
                }
                let write_room = allowance
                    .as_ref()
                    .and_then(|a| *a.write)
                    .is_none_or(|rem| rem > 0);
                if shm.budget_writable && write_room {
                    shm.budget_writable = false;
                    shm.held.push_back(ConnEvent::Writable {
                        stream: StreamId::SINGLE,
                    });
                }
                if link.budget_write_blocked() {
                    link.notify_budget_writable();
                }
                #[cfg(feature = "latency-breakdown")]
                {
                    self.gateway.backend_mut().current_read_at =
                        self.last_read_at.get(&id).copied();
                }
                let before = mark(&self.gateway, &self.web);
                let ran = catch_unwind(AssertUnwindSafe(|| {
                    let mut held = ShmHeld {
                        link: link.as_mut(),
                        events: &mut shm.held,
                        allow_read: true,
                        write_budget: allowance.as_mut().and_then(|a| a.write.as_mut()),
                        plaintext_written: 0,
                        budget_write_blocked: false,
                        budget_read_blocked: false,
                    };
                    carrier.drive(
                        &mut held,
                        &mut gate(
                            &mut self.gateway,
                            &mut shm.state,
                            &shm.share,
                            &mut self.finished,
                        ),
                        now,
                    );
                    let is_done = carrier.is_done();
                    let next_timeout = carrier.next_timeout();
                    (
                        held.budget_write_blocked,
                        held.plaintext_written,
                        is_done,
                        next_timeout,
                    )
                }));
                #[cfg(feature = "latency-breakdown")]
                {
                    self.gateway.backend_mut().current_read_at = None;
                }
                let Ok((write_blocked, plaintext, is_done, next_timeout)) = ran else {
                    panicked = true;
                    break;
                };
                report.plaintext_written = report.plaintext_written.saturating_add(plaintext);
                let after = mark(&self.gateway, &self.web);
                self.counts.routed(Some(Label::Zr1), before, after);
                if write_blocked {
                    shm.budget_writable = true;
                }
                if is_done && !shm.closing {
                    shm.closing = true;
                    link.close(0, b"");
                    shm.hard_deadline = Some(close_at);
                }
                shm.carrier_due = next_timeout;
                let allow_flush =
                    allowance.as_ref().is_none_or(|a| *a.flush > 0) || !link.has_output();
                let flushed_tx = if allow_flush {
                    let before_tx = link.buffered();
                    let progressed = link.flush_tx();
                    let flushed_bytes = if link.is_faulted() {
                        0
                    } else {
                        before_tx.saturating_sub(link.buffered())
                    };
                    if let Some(a) = allowance.as_mut() {
                        *a.flush = a.flush.saturating_sub(flushed_bytes);
                    }
                    report.socket_written = report.socket_written.saturating_add(flushed_bytes);
                    progressed
                } else {
                    flush_budget_stopped = true;
                    false
                };
                if write_failed || link.is_faulted() {
                    write_failed = true;
                    self.finished.clear();
                    self.pending_writes.drop_conn(id);
                    #[cfg(feature = "latency-breakdown")]
                    self.pending_stamps.drop_conn(id);
                } else if !link.has_output() {
                    if !self.finished.is_empty() || self.pending_writes.has(id) {
                        let block =
                            latency_target(self.resident_partition, self.index, &self.shared);
                        if matches!(block, LatencyTarget::Disabled) {
                            self.finished.clear();
                            self.pending_writes.drop_conn(id);
                        } else {
                            let done = self.shared.clock.now();
                            self.pending_writes.record_all(id, done, block);
                            for started in self.finished.drain(..) {
                                block.record_latency(done.saturating_sub(started));
                            }
                        }
                    }
                    #[cfg(feature = "latency-breakdown")]
                    if self.pending_stamps.has(id) {
                        let done = stamp_now();
                        let bd =
                            breakdown_target(self.resident_partition, self.index, &self.shared);
                        self.pending_stamps.record_all(id, done, bd);
                    }
                } else {
                    self.pending_writes.push_in_link(id, &mut self.finished);
                }
                let unpaused = paused && !link.read_paused();
                if write_failed
                    || link.is_faulted()
                    || ShmConn::running_is_over(shm.hard_deadline, shm.closing, link, carrier, now)
                {
                    break;
                }
                if !(polled_rx
                    || flushed_tx
                    || unpaused
                    || shm.budget_writable
                    || flush_budget_stopped)
                {
                    break;
                }
                if round + 1 == rounds {
                    again = true;
                }
            }

            if ShmConn::running_is_over(shm.hard_deadline, shm.closing, link, carrier, now) {
                drop_now = true;
            } else {
                if !again
                    && !link.has_output()
                    && link.buffered() == 0
                    && !shm.budget_writable
                    && !shm.budget_readable
                {
                    link.reclaim_idle();
                }
                link.charge_buffers();
                shm.tx_retry = if !spinning
                    && (link.has_output() || (link.budget_write_blocked() && shm.share.room() > 0))
                {
                    Some(now.saturating_add(SHM_TX_RETRY_NS))
                } else {
                    None
                };
                let due = shm.due();
                let should_queue = due.is_some_and(|at| at <= now) || again || shm.budget_readable;
                if due != shm.filed {
                    if let Some(old) = shm.filed.take() {
                        self.timers.remove(&(old, id));
                    }
                    if let Some(at) = due {
                        self.timers.insert((at, id));
                        shm.filed = Some(at);
                    }
                }
                if (shm.budget_writable || flush_budget_stopped) && !shm.write_queued {
                    shm.write_queued = true;
                    self.write_ready.push_back(id);
                }
                if should_queue && !shm.queued {
                    shm.queued = true;
                    self.ready.push_back(id);
                }
            }
        }
        if panicked {
            self.reset_after_conn_panic();
            self.drop_shm_conn(id, now);
            return;
        }
        if drop_now {
            self.drop_shm_conn(id, now);
        }
    }

    /// Drives one shared-memory connection in write-only mode
    /// (`allow_read = false`) and flushes queued outbound frames into shared
    /// memory during a budgeted hand-out turn.
    fn flush_shm(
        &mut self,
        id: u64,
        now: Nanos,
        write_remaining: &mut Option<usize>,
        flush_rem: &mut usize,
        report: &mut edge_turn::TurnReport,
    ) {
        let close_at = self.close_deadline(now);
        let mut drop_now = false;
        let mut panicked = false;
        if let Some(Entry::Shm(shm)) = self.conns.get_mut(id) {
            shm.write_queued = false;
            if let ShmPhase::Running {
                link,
                carrier,
                spinning,
                ..
            } = &mut shm.phase
            {
                let spinning = *spinning;
                link.uncharge_buffers();
                let mut write_blocked = false;
                let mut read_blocked = false;
                let can_drive_write = !shm.budget_writable || write_remaining.is_none_or(|r| r > 0);
                if can_drive_write && shm.budget_writable {
                    shm.budget_writable = false;
                    shm.held.push_back(ConnEvent::Writable {
                        stream: StreamId::SINGLE,
                    });
                }
                if can_drive_write {
                    if link.budget_write_blocked() {
                        link.notify_budget_writable();
                    }
                    #[cfg(feature = "latency-breakdown")]
                    {
                        self.gateway.backend_mut().current_read_at =
                            self.last_read_at.get(&id).copied();
                    }
                    let before = mark(&self.gateway, &self.web);
                    let ran = catch_unwind(AssertUnwindSafe(|| {
                        let mut held = ShmHeld {
                            link: link.as_mut(),
                            events: &mut shm.held,
                            allow_read: false,
                            write_budget: write_remaining.as_mut(),
                            plaintext_written: 0,
                            budget_write_blocked: false,
                            budget_read_blocked: false,
                        };
                        carrier.drive(
                            &mut held,
                            &mut gate(
                                &mut self.gateway,
                                &mut shm.state,
                                &shm.share,
                                &mut self.finished,
                            ),
                            now,
                        );
                        let is_done = carrier.is_done();
                        let next_timeout = carrier.next_timeout();
                        (
                            held.budget_write_blocked,
                            held.budget_read_blocked,
                            held.plaintext_written,
                            is_done,
                            next_timeout,
                        )
                    }));
                    #[cfg(feature = "latency-breakdown")]
                    {
                        self.gateway.backend_mut().current_read_at = None;
                    }
                    match ran {
                        Ok((wb, rb, pt, is_done, next_timeout)) => {
                            write_blocked = wb;
                            read_blocked = rb;
                            report.plaintext_written = report.plaintext_written.saturating_add(pt);
                            let after = mark(&self.gateway, &self.web);
                            self.counts.routed(Some(Label::Zr1), before, after);
                            if is_done && !shm.closing {
                                shm.closing = true;
                                link.close(0, b"");
                                shm.hard_deadline = Some(close_at);
                            }
                            shm.carrier_due = next_timeout;
                        }
                        Err(_) => {
                            panicked = true;
                        }
                    }
                }
                if !panicked {
                    if write_blocked {
                        shm.budget_writable = true;
                    }
                    if read_blocked {
                        shm.budget_readable = true;
                    }
                    let mut flush_budget_stopped = false;
                    let flushed_tx = if *flush_rem > 0 || !link.has_output() {
                        let before_buf = link.buffered();
                        let progressed = link.flush_tx();
                        let flushed_bytes = if link.is_faulted() {
                            0
                        } else {
                            before_buf.saturating_sub(link.buffered())
                        };
                        *flush_rem = flush_rem.saturating_sub(flushed_bytes);
                        report.socket_written = report.socket_written.saturating_add(flushed_bytes);
                        progressed
                    } else {
                        flush_budget_stopped = true;
                        false
                    };
                    if link.is_faulted() {
                        self.finished.clear();
                        self.pending_writes.drop_conn(id);
                        #[cfg(feature = "latency-breakdown")]
                        self.pending_stamps.drop_conn(id);
                    } else if !link.has_output() {
                        if !self.finished.is_empty() || self.pending_writes.has(id) {
                            let block =
                                latency_target(self.resident_partition, self.index, &self.shared);
                            if matches!(block, LatencyTarget::Disabled) {
                                self.finished.clear();
                                self.pending_writes.drop_conn(id);
                            } else {
                                let done = self.shared.clock.now();
                                self.pending_writes.record_all(id, done, block);
                                for started in self.finished.drain(..) {
                                    block.record_latency(done.saturating_sub(started));
                                }
                            }
                        }
                        #[cfg(feature = "latency-breakdown")]
                        if self.pending_stamps.has(id) {
                            let done = stamp_now();
                            let bd =
                                breakdown_target(self.resident_partition, self.index, &self.shared);
                            self.pending_stamps.record_all(id, done, bd);
                        }
                    } else {
                        self.pending_writes.push_in_link(id, &mut self.finished);
                    }
                    let over = ShmConn::running_is_over(
                        shm.hard_deadline,
                        shm.closing,
                        link,
                        carrier,
                        now,
                    );
                    let more_write = flushed_tx || shm.budget_writable || flush_budget_stopped;
                    if over {
                        drop_now = true;
                    } else {
                        if !more_write
                            && !link.has_output()
                            && link.buffered() == 0
                            && !shm.budget_readable
                        {
                            link.reclaim_idle();
                        }
                        link.charge_buffers();
                        shm.tx_retry = if !spinning
                            && (link.has_output()
                                || (link.budget_write_blocked() && shm.share.room() > 0))
                        {
                            Some(now.saturating_add(SHM_TX_RETRY_NS))
                        } else {
                            None
                        };
                        let due = shm.due();
                        if due != shm.filed {
                            if let Some(old) = shm.filed.take() {
                                self.timers.remove(&(old, id));
                            }
                            if let Some(at) = due {
                                self.timers.insert((at, id));
                                shm.filed = Some(at);
                            }
                        }
                        if more_write && !shm.write_queued {
                            shm.write_queued = true;
                            self.write_ready.push_back(id);
                        }
                        if (shm.budget_readable || due.is_some_and(|at| at <= now)) && !shm.queued {
                            shm.queued = true;
                            self.ready.push_back(id);
                        }
                    }
                }
            }
        }
        if panicked {
            self.reset_after_conn_panic();
            self.drop_shm_conn(id, now);
            return;
        }
        if drop_now {
            self.drop_shm_conn(id, now);
        }
    }

    fn drop_shm_conn(&mut self, id: u64, _now: Nanos) {
        if !matches!(self.conns.get(id), Some(Entry::Shm(_))) {
            return;
        }
        let Some(Entry::Shm(mut shm)) = self.conns.remove(id) else {
            return;
        };
        // Deregister poll descriptors strictly before dropping the underlying
        // socket or wake pipe descriptors.
        match &mut shm.phase {
            ShmPhase::Handshake {
                handshake,
                registered,
                ..
            } => {
                if *registered {
                    let raw_fd = handshake.stream_fd().as_raw_fd();
                    let _ = self.poll.registry().deregister(&mut SourceFd(&raw_fd));
                    *registered = false;
                }
            }
            ShmPhase::Running {
                link,
                wake_registered,
                spinning,
                ..
            } => {
                if *wake_registered && let Some(rx_fd) = link.rx_wake_fd() {
                    let raw_fd = rx_fd.as_raw_fd();
                    let _ = self.poll.registry().deregister(&mut SourceFd(&raw_fd));
                    *wake_registered = false;
                }
                if *spinning {
                    if let Some(pos) = self.shm_spin.iter().position(|&k| k == id) {
                        self.shm_spin.swap_remove(pos);
                    }
                    *spinning = false;
                }
            }
        }
        if shm.counted {
            self.counts.closed(Label::Zr1);
        }
        if let Some(at) = shm.filed.take() {
            self.timers.remove(&(at, id));
        }
        if self
            .deferred_outcome
            .as_ref()
            .is_some_and(|&(saved, _, _)| saved == id)
        {
            self.deferred_outcome = None;
            #[cfg(feature = "latency-breakdown")]
            {
                self.deferred_outcome_stamps = None;
            }
        }
        self.pending_writes.drop_conn(id);
        #[cfg(feature = "latency-breakdown")]
        {
            self.pending_stamps.drop_conn(id);
            self.last_read_at.remove(&id);
        }
        self.close_gateway_state(&mut shm.state);
    }

    /// Stops taking connections and lists every open connection to drain.
    fn begin_drain(&mut self, now: Nanos) {
        let grace = nanos(self.shared.config.shutdown_grace);
        // Closing a listener resets the connections still queued on it,
        // which the system has already taken in. They are taken here and
        // drained with the rest, so each hears that the server is shutting
        // down where its protocol can say so. No more than a burst is
        // taken from each, so that clients who keep connecting cannot keep
        // the server from shutting down: those past it are reset (DX11105).
        for i in 0..self.listeners.len() {
            self.accept(i, now, DRAIN_BURST);
        }
        if self.shm_listener.is_some() {
            self.accept_shm_listener(now, DRAIN_BURST);
        }
        self.accepting.fill(false);
        self.shm_accepting = false;
        self.draining = Some(now.saturating_add(grace));
        // The listeners stop here and new HTTP/3 clients are turned away,
        // so these are all the connections there will be.
        self.to_close = self.conns.keys();
        for slot in &mut self.listeners {
            if let Some((_, mut listener)) = slot.take() {
                let _ = self.poll.registry().deregister(&mut listener);
            }
        }
        if let Some(listener) = self.shm_listener.take() {
            let raw_fd = listener.as_raw_fd();
            let _ = self.poll.registry().deregister(&mut SourceFd(&raw_fd));
        }
    }

    /// Checks again the client certificates of the connections on the
    /// listeners that ask for one, once a reload has replaced what they are
    /// checked against, and closes those it no longer trusts. Otherwise it
    /// costs one load a turn, and nothing for each connection or what it
    /// carries.
    ///
    /// Each certificate is checked once, however many connections gave it.
    /// A connection still setting up TLS is noted, and checked once its
    /// handshake ends.
    fn recheck_trust(&mut self, now: Nanos) {
        let trusted = self.shared.certificates.trusted();
        if trusted == self.trusted_at {
            return;
        }
        self.trusted_at = trusted;
        self.recheck_later.clear();
        let close_at = self.close_deadline(now);
        // What each certificate checked came to, by the roots it was
        // checked against and the chain.
        let mut checked: HashMap<(usize, Vec<CertificateDer<'static>>), bool> = HashMap::new();
        let mut verdict = |certs: &Arc<ClientCerts>, chain: &[CertificateDer<'static>]| {
            *checked
                .entry((Arc::as_ptr(certs) as usize, chain.to_vec()))
                .or_insert_with(|| certs.trusts(chain))
        };
        let mut gone = Vec::new();
        for id in self.conns.keys() {
            match self.conns.get_mut(id) {
                Some(Entry::Tcp(conn)) => {
                    let Some(certs) = &self.shared.recheck[conn.listener] else {
                        continue;
                    };
                    if conn.closing() {
                        continue;
                    }
                    match conn.phase {
                        Phase::Handshake(_) | Phase::Upgrading(_) => {
                            self.recheck_later.insert(id);
                            continue;
                        }
                        Phase::Running(_) => {}
                        Phase::Sniff(_) | Phase::Closing => continue,
                    }
                    let Some(chain) = conn.link.client_chain() else {
                        continue;
                    };
                    if verdict(certs, chain) {
                        continue;
                    }
                    conn.set_closing(true);
                    conn.uncharge_buffers();
                    conn.link.close(0, UNTRUSTED);
                    sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
                    conn.hard_deadline = Some(close_at);
                    if !conn.queued() {
                        conn.set_queued(true);
                        self.ready.push_back(id);
                    }
                    self.counts.closed_untrusted += 1;
                    let line = untrusted_line(self.index, conn.state.info());
                    self.shared.certificates.note_untrusted(line);
                }
                Some(Entry::Quic(q)) => {
                    let side = &mut self.quic[q.side];
                    let Some(certs) = &self.shared.recheck[side.index] else {
                        continue;
                    };
                    if q.closing {
                        continue;
                    }
                    if !q.counted {
                        self.recheck_later.insert(id);
                        continue;
                    }
                    let Some(conn) = side.endpoint.conn(q.handle) else {
                        continue;
                    };
                    let Some(chain) = conn.client_chain() else {
                        continue;
                    };
                    if verdict(certs, &chain) {
                        continue;
                    }
                    conn.close(H3_NO_ERROR, UNTRUSTED);
                    self.counts.closed_untrusted += 1;
                    let line = untrusted_line(self.index, q.state.info());
                    self.shared.certificates.note_untrusted(line);
                    gone.push(id);
                }
                Some(Entry::Shm(_)) | None => {}
            }
        }
        // Removing one tells its client once, with the code it was closed
        // with.
        for id in gone {
            self.remove_quic(id);
        }
    }

    /// Tells every connection not yet notified that shutdown has begun.
    /// Carriers with a shutdown step handle their own drain at once, even with
    /// requests in flight; connections without one are closed once nothing is
    /// in flight and queued output is flushed.
    fn drain_step(&mut self, now: Nanos) {
        if self.to_close.is_empty() {
            return;
        }
        self.gateway.set_time(now, self.shared.clock.wall());
        let mut left = std::mem::take(&mut self.to_close);
        left.retain(|&id| !self.ask_to_close(id, now));
        self.to_close = left;
    }

    /// Tells a connection to drain at once. Returns whether it needs no more
    /// asking: its carrier accepted shutdown, it is already closing, or it is
    /// gone.
    fn ask_to_close(&mut self, id: u64, now: Nanos) -> bool {
        let close_at = self.close_deadline(now);
        match self.conns.get_mut(id) {
            None => true,
            Some(Entry::Tcp(conn)) => {
                if conn.closing() {
                    return true;
                }
                // A protocol that can announce or drain a shutdown is told at
                // once, even while requests are in flight or output is pending.
                // `linger` begins only once the carrier reports `is_done()`.
                conn.uncharge_buffers();
                let mut panicked = false;
                let conn_writable = conn.writable();
                let told = match &mut conn.phase {
                    Phase::Running(carrier) => {
                        let link_write_room = (!conn.link.is_pooled())
                            .then(|| self.link_cap.saturating_sub(self.unpooled_link_bytes));
                        let before = mark(&self.gateway, &self.web);
                        let ran = catch_unwind(AssertUnwindSafe(|| {
                            let mut held = Held {
                                socket: &mut conn.socket,
                                writable: conn_writable,
                                write_calls: &mut conn.write_calls,
                                link: &mut *conn.link,
                                events: &mut conn.held,
                                upgrade: &mut conn.upgrade,
                                pool: &mut self.pool,
                                allow_read: true,
                                write_budget: None,
                                link_write_room,
                                plaintext_written: 0,
                                budget_write_blocked: false,
                                link_write_blocked: false,
                                budget_read_blocked: false,
                                failed: false,
                            };
                            let told = carrier.shutdown(
                                &mut held,
                                &mut gate(
                                    &mut self.gateway,
                                    &mut conn.state,
                                    &conn.share,
                                    &mut self.finished,
                                ),
                                now,
                            );
                            let is_done = told && carrier.is_done();
                            (
                                held.writable,
                                held.failed,
                                held.link_write_blocked,
                                told,
                                is_done,
                            )
                        }));
                        match ran {
                            Ok((writable, write_failed, lwb, told, is_done)) => {
                                conn.set_writable(writable);
                                if lwb {
                                    conn.set_link_write_blocked(true);
                                }
                                let after = mark(&self.gateway, &self.web);
                                self.counts.routed(conn.label, before, after);
                                if write_failed {
                                    self.finished.clear();
                                    self.pending_writes.drop_conn(id);
                                    #[cfg(feature = "latency-breakdown")]
                                    self.pending_stamps.drop_conn(id);
                                } else {
                                    self.pending_writes.push_in_link(id, &mut self.finished);
                                }
                                if is_done {
                                    conn.set_closing(true);
                                    conn.link.close(0, b"");
                                    conn.hard_deadline = Some(close_at);
                                }
                                told
                            }
                            Err(_) => {
                                panicked = true;
                                true
                            }
                        }
                    }
                    _ => false,
                };
                if panicked {
                    self.reset_after_conn_panic();
                    self.drop_conn(id, now);
                    return true;
                }
                if !told {
                    if conn.state.in_flight() != 0 || !conn.flushed() {
                        conn.charge_buffers();
                        sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
                        if conn.link_write_blocked()
                            && !conn.link.is_pooled()
                            && self.unpooled_link_bytes >= self.link_cap
                            && !conn.write_waiting()
                        {
                            conn.set_write_waiting(true);
                            self.push_pool_write_waiter(id);
                        }
                        return false;
                    }
                    conn.set_closing(true);
                    if !matches!(conn.phase, Phase::Running(_)) {
                        conn.phase = Phase::Closing;
                    }
                    conn.link.close(0, b"the server is shutting down");
                    conn.hard_deadline = Some(close_at);
                }
                sync_conn_link(conn, &mut self.link_bytes, &mut self.unpooled_link_bytes);
                let push_write = conn.link_write_blocked()
                    && !conn.link.is_pooled()
                    && self.unpooled_link_bytes >= self.link_cap
                    && !conn.write_waiting();
                if push_write {
                    conn.set_write_waiting(true);
                }
                if !conn.queued() {
                    conn.set_queued(true);
                    self.ready.push_back(id);
                }
                if push_write {
                    self.push_pool_write_waiter(id);
                }
                true
            }
            Some(Entry::Quic(q)) => {
                if q.closing {
                    return true;
                }
                let mut panicked = false;
                let told = if let Some(conn) = self.quic[q.side].endpoint.conn(q.handle) {
                    let before = mark(&self.gateway, &self.web);
                    let ran = catch_unwind(AssertUnwindSafe(|| {
                        let told = q.carrier.shutdown(
                            conn,
                            &mut gate(
                                &mut self.gateway,
                                &mut q.state,
                                &q.share,
                                &mut self.finished,
                            ),
                            now,
                        );
                        let is_done = told && q.carrier.is_done();
                        (told, is_done)
                    }));
                    match ran {
                        Ok((told, is_done)) => {
                            let after = mark(&self.gateway, &self.web);
                            self.counts.routed(Some(Label::H3), before, after);
                            for started in self.finished.drain(..) {
                                self.quic_finished[q.side].push((id, started));
                            }
                            if is_done {
                                q.closing = true;
                                q.hard_deadline = Some(close_at);
                            }
                            told
                        }
                        Err(_) => {
                            panicked = true;
                            true
                        }
                    }
                } else {
                    true
                };
                if panicked {
                    self.reset_after_conn_panic();
                    self.remove_quic(id);
                    return true;
                }
                if !told {
                    if q.state.in_flight() != 0 {
                        return false;
                    }
                    if let Some(conn) = self.quic[q.side].endpoint.conn(q.handle) {
                        conn.close(0, b"the server is shutting down");
                    }
                    q.closing = true;
                    q.hard_deadline = Some(close_at);
                }
                if !q.queued {
                    q.queued = true;
                    self.qready.push(id);
                }
                true
            }
            Some(Entry::Shm(shm)) => {
                if shm.closing {
                    return true;
                }
                match &mut shm.phase {
                    ShmPhase::Handshake { .. } => {
                        shm.closing = true;
                        shm.hard_deadline = Some(now);
                        if !shm.queued {
                            shm.queued = true;
                            self.ready.push_back(id);
                        }
                        true
                    }
                    ShmPhase::Running { link, carrier, .. } => {
                        link.uncharge_buffers();
                        let before = mark(&self.gateway, &self.web);
                        let ran = catch_unwind(AssertUnwindSafe(|| {
                            let told = carrier.shutdown(
                                link.as_mut(),
                                &mut gate(
                                    &mut self.gateway,
                                    &mut shm.state,
                                    &shm.share,
                                    &mut self.finished,
                                ),
                                now,
                            );
                            let is_done = told && carrier.is_done();
                            (told, is_done)
                        }));
                        let Ok((told, is_done)) = ran else {
                            self.reset_after_conn_panic();
                            self.drop_shm_conn(id, now);
                            return true;
                        };
                        let after = mark(&self.gateway, &self.web);
                        self.counts.routed(Some(Label::Zr1), before, after);
                        if link.is_faulted() {
                            self.finished.clear();
                            self.pending_writes.drop_conn(id);
                            #[cfg(feature = "latency-breakdown")]
                            self.pending_stamps.drop_conn(id);
                        } else {
                            self.pending_writes.push_in_link(id, &mut self.finished);
                        }
                        if is_done {
                            shm.closing = true;
                            link.close(0, b"");
                            shm.hard_deadline = Some(close_at);
                        } else if !told {
                            if shm.state.in_flight() != 0 || link.has_output() {
                                link.charge_buffers();
                                return false;
                            }
                            shm.closing = true;
                            link.close(0, b"the server is shutting down");
                            shm.hard_deadline = Some(close_at);
                        }
                        link.charge_buffers();
                        if !shm.queued {
                            shm.queued = true;
                            self.ready.push_back(id);
                        }
                        true
                    }
                }
            }
        }
    }

    /// Reads the UDP sockets, takes in the new HTTP/3 connections, drives
    /// those with something to do and sends what they wrote.
    fn serve_quic(&mut self, now: Nanos) {
        self.quic_more = false;
        if let Some(steer) = &self.steer
            && steer.knocked()
        {
            let mut taken = 0;
            while let Some(passed) = steer.take() {
                let at = passed.arrival;
                if let Some(side) = self.quic.iter_mut().find(|s| s.index == at.listener) {
                    side.endpoint
                        .handle_datagram(now, at.peer, at.local_ip, at.ecn, &passed.data);
                }
                taken += 1;
                if taken == DATAGRAM_BURST {
                    steer.knock_again();
                    self.quic_more = true;
                    break;
                }
            }
        }
        for s in 0..self.quic.len() {
            // What is left of the edge's limit is the room this endpoint
            // has for new clients; once draining, admit no new handshakes.
            let room = if self.draining.is_some() {
                0
            } else {
                self.shared
                    .config
                    .max_connections
                    .saturating_sub(self.held())
            };
            let side = &mut self.quic[s];
            let held = side.endpoint.connections();
            side.endpoint.set_max_connections(held.saturating_add(room));
            // The socket is read for one turn: until it is dry, until a
            // burst of datagrams has been taken, or until a few of its
            // reads have failed (DX11107).
            if side.readable && side.reads.due(now) {
                let (rx, metas, steer) = (&mut self.rx, &mut self.metas, &self.steer);
                #[cfg(test)]
                let faults = &self.shared.faults;
                let QuicSide {
                    index,
                    socket,
                    udp,
                    endpoint,
                    reads,
                    ..
                } = &mut *side;
                let turn = reads.turn(now, DATAGRAM_BURST, || {
                    let read = {
                        let mut slots = rx.chunks_mut(READ_CHUNK);
                        let mut bufs: [IoSliceMut<'_>; RX_SLOTS] = std::array::from_fn(|_| {
                            IoSliceMut::new(slots.next().unwrap_or_default())
                        });
                        udp.recv(UdpSockRef::from(&*socket), &mut bufs, &mut metas[..])
                    };
                    #[cfg(test)]
                    let read = if faults.udp_reads_fail.load(Ordering::Relaxed) {
                        faults.udp_reads_failed.fetch_add(1, Ordering::Relaxed);
                        Err(io::Error::other("a fault the test set"))
                    } else {
                        read
                    };
                    let n = read?;
                    let mut taken = 0;
                    for (meta, slot) in metas[..n].iter().zip(rx.chunks(READ_CHUNK)) {
                        let arrival = Arrival {
                            listener: *index,
                            peer: meta.addr,
                            local_ip: meta.dst_ip,
                            ecn: meta.ecn.map(|ecn| ecn as u8),
                        };
                        let message = &slot[..meta.len.min(slot.len())];
                        for data in message.chunks(meta.stride.max(1)) {
                            taken += 1;
                            match steer.as_ref().map(|s| (s, s.elsewhere(data))) {
                                Some((steer, Some(to))) => steer.pass(to, arrival, data),
                                _ => endpoint.handle_datagram(
                                    now,
                                    arrival.peer,
                                    arrival.local_ip,
                                    arrival.ecn,
                                    data,
                                ),
                            }
                        }
                    }
                    Ok(taken)
                });
                match turn {
                    Turn::Dry => side.readable = false,
                    Turn::More => self.quic_more = true,
                    // The socket is read again when its pause is over.
                    Turn::Left => {}
                }
            }
            if side.endpoint.next_timeout().is_some_and(|at| at <= now) {
                side.endpoint.handle_timeout(now);
            }
            while let Some(handle) = side.endpoint.poll_accept() {
                if self.draining.is_some() {
                    side.endpoint.remove(handle);
                    continue;
                }
                let Some(conn) = side.endpoint.conn(handle) else {
                    continue;
                };
                let shared = &self.shared;
                let web = &self.web;
                let listener = side.index;
                let made = self.conns.insert_with(|id| {
                    conn.set_id(id);
                    let info = conn.info().clone();
                    Entry::Quic(QConn {
                        side: s,
                        handle,
                        carrier: make_h3_carrier(shared, web, listener, &info),
                        state: ConnState::new(info),
                        share: shared.budget.share(shared.share),
                        counted: false,
                        source: None,
                        closing: false,
                        hard_deadline: None,
                        filed: None,
                        queued: true,
                    })
                });
                let Some(id) = made else {
                    side.endpoint.remove(handle);
                    continue;
                };
                side.ids.insert(handle.raw(), id);
                self.counts.opened(Label::H3);
                self.qready.push(id);
            }
            while let Some(handle) = side.endpoint.poll_ready() {
                let Some(&id) = side.ids.get(&handle.raw()) else {
                    continue;
                };
                if let Some(Entry::Quic(q)) = self.conns.get_mut(id)
                    && !q.queued
                {
                    q.queued = true;
                    self.qready.push(id);
                }
            }
        }
        let ready = std::mem::take(&mut self.qready);
        for id in ready {
            self.drive_quic(id, now);
        }
        self.send_quic(now);
    }

    /// Lets an HTTP/3 connection's carrier take what happened to it.
    fn drive_quic(&mut self, id: u64, now: Nanos) {
        let close_at = self.close_deadline(now);
        let Some(Entry::Quic(q)) = self.conns.get_mut(id) else {
            return;
        };
        q.queued = false;
        if q.hard_deadline.is_some_and(|at| at <= now) {
            self.remove_quic(id);
            return;
        }
        let mut refused = false;
        let mut untrusted = false;
        let listener = self.quic[q.side].index;
        if let Some(conn) = self.quic[q.side].endpoint.conn(q.handle) {
            // Once its handshake is through, the client has proved the
            // address its packets come from, and the connection is counted
            // among those of that address. Counted earlier, packets that
            // only name an address would use up its connections (DX11106).
            if !q.counted && conn.is_established() {
                q.counted = true;
                // The name of the client's certificate, which the handshake
                // checked, is read once and kept for the gateway, before
                // the carrier sees a request that is not early data. The
                // carrier was made before the handshake, so a certificate
                // is no credential on the operator's path over HTTP/3.
                let app_cert = self
                    .shared
                    .config
                    .client_auth
                    .iter()
                    .any(|&(at, _)| at == listener);
                q.state.set_verified_name(if app_cert {
                    taken_name(&self.shared, conn.verified_name())
                } else {
                    None
                });
                // As over TCP, one checked before a reload whose sweep came
                // while the handshake went on is checked again. Only then
                // is its chain copied out of the connection.
                if !self.recheck_later.is_empty() && self.recheck_later.remove(&id) {
                    untrusted = self.shared.recheck[listener]
                        .as_ref()
                        .zip(conn.client_chain())
                        .is_some_and(|(certs, chain)| !certs.trusts(&chain));
                }
                if untrusted {
                    conn.close(H3_NO_ERROR, UNTRUSTED);
                }
                #[cfg(test)]
                self.shared
                    .faults
                    .names
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(q.state.verified_name().cloned());
                if !untrusted {
                    match self.sources.admit(conn.info().peer.ip()) {
                        Ok(source) => q.source = source,
                        Err(Full) => {
                            conn.close(
                                H3_EXCESSIVE_LOAD,
                                b"too many connections from this address",
                            );
                            refused = true;
                        }
                    }
                }
            }
            if !refused && !untrusted {
                let before = mark(&self.gateway, &self.web);
                let ran = catch_unwind(AssertUnwindSafe(|| {
                    q.carrier.drive(
                        conn,
                        &mut gate(
                            &mut self.gateway,
                            &mut q.state,
                            &q.share,
                            &mut self.finished,
                        ),
                        now,
                    );
                }));
                if ran.is_err() {
                    self.reset_after_conn_panic();
                    self.remove_quic(id);
                    return;
                }
                let after = mark(&self.gateway, &self.web);
                self.counts.routed(Some(Label::H3), before, after);
                for started in self.finished.drain(..) {
                    self.quic_finished[q.side].push((id, started));
                }
            }
        }
        if untrusted {
            self.counts.closed_untrusted += 1;
            let line = untrusted_line(self.index, q.state.info());
            self.shared.certificates.note_untrusted(line);
            self.remove_quic(id);
            return;
        }
        if refused {
            // Removing it tells the client once, with the code it was
            // closed with.
            self.counts.address_refused += 1;
            self.remove_quic(id);
            return;
        }
        let queried = catch_unwind(AssertUnwindSafe(|| {
            if q.carrier.is_done() {
                (true, None)
            } else {
                (false, q.carrier.next_timeout())
            }
        }));
        let Ok((is_done, next_timeout)) = queried else {
            self.reset_after_conn_panic();
            self.remove_quic(id);
            return;
        };
        let carrier_due = if is_done {
            if !q.closing {
                q.closing = true;
                q.hard_deadline = Some(close_at);
            }
            None
        } else {
            next_timeout
        };
        let due = carrier_due.into_iter().chain(q.hard_deadline).min();
        if due.is_some_and(|at| at <= now) && !q.queued {
            q.queued = true;
            self.qready.push(id);
        }
        if due != q.filed {
            if let Some(old) = q.filed.take() {
                self.timers.remove(&(old, id));
            }
            if let Some(at) = due {
                self.timers.insert((at, id));
                q.filed = Some(at);
            }
        }
    }

    /// Sends what the endpoints have for their peers, and removes the
    /// connections that are over.
    fn send_quic(&mut self, now: Nanos) {
        let mut gone = Vec::new();
        for (s, side) in self.quic.iter_mut().enumerate() {
            while side.writable {
                if let Some(d) = side.unsent.front() {
                    match side.send(d.peer, d.local_ip, d.ecn, &d.data, None) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => side.writable = false,
                        // Sent, or never to be: a datagram that cannot be
                        // sent is lost, and QUIC deals with losses.
                        _ => {
                            side.unsent.pop_front();
                        }
                    }
                    continue;
                }
                self.tx.clear();
                let Some(t) = side.endpoint.poll_transmit(now, &mut self.tx) else {
                    break;
                };
                let data = &self.tx[self.tx.len() - t.len..];
                let size = t.segment_size.unwrap_or(t.len).max(1);
                // Several datagrams go in one call where the system splits
                // them, and one at a time where it cannot, or found that it
                // no longer can.
                let whole = data.len() <= size || side.udp.max_gso_segments() > 1;
                let mut at = 0;
                while at < data.len() {
                    let end = if whole {
                        data.len()
                    } else {
                        (at + size).min(data.len())
                    };
                    let segments = (whole && data.len() > size).then_some(size);
                    match side.send(t.peer, t.local_ip, t.ecn, &data[at..end], segments) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            side.writable = false;
                            for datagram in data[at..].chunks(size) {
                                side.unsent.push_back(Unsent {
                                    peer: t.peer,
                                    local_ip: t.local_ip,
                                    ecn: t.ecn,
                                    data: datagram.to_vec(),
                                });
                            }
                            break;
                        }
                        _ => at = end,
                    }
                }
            }
            if side.writable && side.unsent.is_empty() && !self.quic_finished[s].is_empty() {
                let block = latency_target(self.resident_partition, self.index, &self.shared);
                if matches!(block, LatencyTarget::Disabled) {
                    self.quic_finished[s].clear();
                } else {
                    let done = self.shared.clock.now();
                    for (_, started) in self.quic_finished[s].drain(..) {
                        block.record_latency(done.saturating_sub(started));
                    }
                }
            }
            while let Some(handle) = side.endpoint.poll_drained() {
                match side.ids.get(&handle.raw()) {
                    Some(&id) => gone.push(id),
                    None => side.endpoint.remove(handle),
                }
            }
        }
        for id in gone {
            self.remove_quic(id);
        }
    }

    /// Forgets an HTTP/3 connection. One that is not over yet is closed on
    /// the spot.
    fn remove_quic(&mut self, id: u64) {
        if !matches!(self.conns.get(id), Some(Entry::Quic(_))) {
            return;
        }
        let Some(Entry::Quic(mut q)) = self.conns.remove(id) else {
            return;
        };
        if let Some(at) = q.filed.take() {
            self.timers.remove(&(at, id));
        }
        if self
            .deferred_outcome
            .as_ref()
            .is_some_and(|&(saved, _, _)| saved == id)
        {
            self.deferred_outcome = None;
            #[cfg(feature = "latency-breakdown")]
            {
                self.deferred_outcome_stamps = None;
            }
        }
        self.quic_finished[q.side].retain(|&(entry_id, _)| entry_id != id);
        let side = &mut self.quic[q.side];
        side.ids.remove(&q.handle.raw());
        side.endpoint.remove(q.handle);
        self.sources.leave(q.source.take());
        self.close_gateway_state(&mut q.state);
        self.counts.closed(Label::H3);
    }
}

/// Updates `link_bytes` and `unpooled_link_bytes` in O(1) to match `conn`'s
/// current link and sniff buffer bytes, handling pool-state transitions across
/// STARTTLS and `kTLS` upgrades.
fn sync_conn_link(conn: &mut Conn, link_bytes: &mut usize, unpooled_link_bytes: &mut usize) {
    let pooled = conn.link.is_pooled();
    let sniff = match &conn.phase {
        Phase::Sniff(bytes) => bytes.len(),
        _ => 0,
    };
    let total = conn.link.buffered().saturating_add(sniff);
    let was = conn.tracked_link_bytes;
    let was_unpooled = conn.tracked_unpooled();
    if was_unpooled {
        *unpooled_link_bytes = unpooled_link_bytes.saturating_sub(was);
    }
    *link_bytes = link_bytes.saturating_sub(was);
    *link_bytes = link_bytes.saturating_add(total);
    if !pooled {
        *unpooled_link_bytes = unpooled_link_bytes.saturating_add(total);
    }
    conn.tracked_link_bytes = total;
    conn.set_tracked_unpooled(!pooled);
}

/// Removes `conn`'s tracked bytes from `link_bytes` and `unpooled_link_bytes`
/// when dropping or handing the connection off to a partition resident.
fn untrack_conn_link(conn: &mut Conn, link_bytes: &mut usize, unpooled_link_bytes: &mut usize) {
    let was = conn.tracked_link_bytes;
    if was == 0 && !conn.tracked_unpooled() {
        return;
    }
    *link_bytes = link_bytes.saturating_sub(was);
    if conn.tracked_unpooled() {
        *unpooled_link_bytes = unpooled_link_bytes.saturating_sub(was);
    }
    conn.tracked_link_bytes = 0;
    conn.set_tracked_unpooled(false);
}

/// The gateway for one call to the carrier of the connection whose state
/// and share these are. Every call to a carrier is given this and nothing
/// else, so that no carrier ever charges the server's budget past its
/// connection's share (DX11102).
fn gate<'a, A: App>(
    gateway: &'a mut Gateway<EdgeBackend<A>>,
    state: &'a mut ConnState,
    share: &'a Budget,
    finished: &'a mut Vec<Nanos>,
) -> Sharing<'a, ConnGate<'a, EdgeBackend<A>>> {
    Sharing::new(gateway.conn(state), share, finished)
}

fn gate_budgeted<'a, A: App>(
    gateway: &'a mut Gateway<EdgeBackend<A>>,
    state: &'a mut ConnState,
    share: &'a Budget,
    finished: &'a mut Vec<Nanos>,
    frames: Option<&'a mut FrameAllowance>,
) -> Sharing<'a, ConnGate<'a, EdgeBackend<A>>> {
    Sharing::with_frame_budget(gateway.conn(state), share, finished, frames)
}

/// What the gateway lets through to a connection's carrier of a delivery,
/// if anything.
fn to_send<A: App>(
    gateway: &mut Gateway<EdgeBackend<A>>,
    state: &mut ConnState,
    delivery: Delivery,
) -> Option<Outbound> {
    match delivery {
        Delivery::Ended(request, refusal) => gateway.ended(state, request, refusal),
        Delivery::Out(mut out) => gateway.outgoing(state, &mut out).then_some(out),
    }
}

/// Makes the carrier for an HTTP/3 connection made through listener
/// `listener`, by its place in the configuration.
/// The name of a client's certificate as the gateway is given it: a common
/// name only where the server is told to take one.
fn taken_name(shared: &Shared, name: Option<VerifiedName>) -> Option<VerifiedName> {
    name.filter(|name| {
        shared.config.client_common_name || !matches!(name, VerifiedName::CommonName(_))
    })
}

/// What is noted of a connection closed because its client's certificate
/// is no longer trusted.
fn untrusted_line(edge: usize, info: &ConnInfo) -> String {
    let name = info.verified_name.as_deref().map_or_else(
        || "a certificate with no name".to_string(),
        ToString::to_string,
    );
    format!(
        "edge {edge}: the connection from {} was closed: its client certificate, {name}, is \
         no longer trusted",
        info.peer
    )
}

/// `time` in the edge's nanoseconds, or the most of them there are where
/// it is longer: a time too long to count is taken as never, and the
/// deadlines it gives are added to the clock without overflow, so that it
/// is never cut down to a short one.
fn nanos(time: Duration) -> Nanos {
    Nanos::try_from(time.as_nanos()).unwrap_or(Nanos::MAX)
}

fn make_h3_carrier(
    shared: &Shared,
    web: &Arc<WebTally>,
    listener: usize,
    info: &ConnInfo,
) -> Box<dyn Carrier> {
    let handler = GatewayHandler::new(
        shared.router(listener).clone(),
        shared.config.web.clone(),
        info.clone(),
    )
    .with_tally(web.clone())
    .with_policy(shared.policy(listener).clone())
    .with_min_share(shared.share.min(shared.config.memory_budget));
    Box::new(
        H3Carrier::new(handler, shared.config.h3.clone())
            .with_min_rate(shared.config.h3_min_rate)
            .with_reset_limit(shared.config.h3_max_resets, shared.config.h3_reset_window),
    )
}

/// Makes the carrier for a protocol, for a connection made through listener
/// `listener`, and says what the connection is counted under.
fn make_carrier(
    shared: &Shared,
    web: &Arc<WebTally>,
    listener: usize,
    choice: Choice,
    info: &ConnInfo,
    sniff_at: Option<Nanos>,
) -> (Box<dyn Carrier>, Label) {
    let handler = || {
        GatewayHandler::new(
            shared.router(listener).clone(),
            shared.config.web.clone(),
            info.clone(),
        )
        .with_tally(web.clone())
        .with_policy(shared.policy(listener).clone())
        .with_min_share(shared.share.min(shared.config.memory_budget))
    };
    match choice {
        Choice::H1 => {
            let mut carrier = H1Carrier::new(handler(), shared.h1.clone());
            if let Some(at) = sniff_at {
                carrier = carrier.with_first_byte(at);
            }
            (Box::new(carrier), Label::H1)
        }
        Choice::H2 => (
            Box::new(H2Carrier::new(handler(), shared.h2.clone())),
            Label::H2,
        ),
        Choice::Native => {
            let mut carrier =
                WireCarrier::new(shared.config.wire.clone()).with_partitions(shared.partitions);
            if let Some(cluster_id) = shared.cluster_id {
                carrier = carrier.with_cluster_id(cluster_id);
            }
            if shared.config.tell_routing.contains(&listener) {
                carrier = carrier.with_routing_hash(shared.routing_hash);
                carrier = match carrier.with_partition_rule(shared.partition_rule) {
                    Ok(with_rule) => with_rule,
                    Err(_) => {
                        let mut fallback = WireCarrier::new(shared.config.wire.clone())
                            .with_partitions(shared.partitions)
                            .with_routing_hash(shared.routing_hash);
                        if let Some(cluster_id) = shared.cluster_id {
                            fallback = fallback.with_cluster_id(cluster_id);
                        }
                        fallback
                    }
                };
            }
            (Box::new(carrier), Label::Zr1)
        }
        Choice::Mqtt => (
            Box::new(MqttCarrier::new(shared.config.mqtt.clone())),
            Label::Mqtt,
        ),
        Choice::Smtp => {
            let smtps = shared.config.listeners[listener].protocol == Protocol::Smtps;
            let label = if smtps { Label::Smtps } else { Label::Smtp };
            (
                Box::new(SmtpCarrier::new(shared.config.smtp.clone())),
                label,
            )
        }
    }
}

/// Decides what a plain HTTP connection speaks from its first bytes.
fn sniff(sniffed: &[u8], eof: bool) -> Option<Choice> {
    const PREFACE: &[u8] = b"PRI ";
    if sniffed.len() >= PREFACE.len() {
        return Some(if sniffed.starts_with(PREFACE) {
            Choice::H2
        } else {
            Choice::H1
        });
    }
    if !PREFACE.starts_with(sniffed) || eof {
        return Some(Choice::H1);
    }
    None
}

/// The carrier for what a TLS handshake chose.
fn alpn_choice(alpn: &[u8]) -> Choice {
    match alpn {
        b"h2" => Choice::H2,
        b"zr1" => Choice::Native,
        _ => Choice::H1,
    }
}

/// The carrier for a listener that speaks one protocol only.
fn choice_for(protocol: Protocol) -> Choice {
    match protocol {
        Protocol::Native => Choice::Native,
        Protocol::Mqtt => Choice::Mqtt,
        Protocol::Smtp | Protocol::Smtps => Choice::Smtp,
        Protocol::Http | Protocol::Https | Protocol::Http3 => Choice::H1,
    }
}

/// Callable edge-turn surface used internally by integration tests and later
/// partition-resident integration. Hidden from public API documentation.
#[doc(hidden)]
pub mod edge_turn {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use mio::{Events, Interest, Poll, Waker};
    use zr_base::CachePadded;
    use zr_core::App;
    use zr_gateway::{Charge, Checks};
    use zr_http::HttpBinding;
    use zr_io::SystemClock;
    #[cfg(feature = "latency-breakdown")]
    use zr_runtime::AtomicLatencyBreakdown;
    use zr_runtime::Runtime;
    use zr_transport::rustls;
    use zr_web::{PlainBinding, Router};

    use super::{Edge, EdgeMemory, EdgeParts, OUTCOME_BURST, WAKER, listener_token};
    use crate::admin::Certificates;
    use crate::config::{Listener, Protocol, ServerConfig};
    use crate::dock::ReturnQueue;
    use crate::error::ServerError;
    use crate::health::EdgeHealth;
    #[cfg(test)]
    use crate::server::Faults;
    use crate::server::{Inbox, Shared};
    use crate::stats::EdgeBlock;

    /// Default per-turn connection budget for a budgeted edge turn.
    pub const TURN_CONNECTIONS: usize = 64;
    /// Default per-turn due-timer budget for a budgeted edge turn.
    pub const TURN_TIMERS: usize = 64;
    /// Default per-turn byte allowance (64 KiB) for reads, encoded outcomes,
    /// plaintext writes handed to links, and socket flushes.
    pub const TURN_BYTES: usize = 64 * 1024;
    /// Minimum per-outcome byte floor added by budgeted outcome accounting so
    /// fixed empty-body frames do not count as zero bytes (`64 KiB / 16 B == 4,096`).
    pub const FRAME_HEADER_FLOOR: usize = 16;
    /// Default hard upper bound on a single oversize reply taken alone during a
    /// budgeted hand-out turn (matches the native default maximum frame size).
    pub const MAX_SINGLE_REPLY_BYTES: usize = (1 << 20) + (16 << 10);

    /// Allowances for one take-in half-turn.
    ///
    /// Setting `max_connections` to `0` skips serving ready TCP connections
    /// without draining them (`has_more` reflects queued items). Pending
    /// credential lapses (`end_lapsed`) still run to completion once a
    /// credential expires or is revoked.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct TakeInBudget {
        /// Maximum due timers moved to the ready queue.
        pub max_timers: usize,
        /// Maximum ready TCP connections served (one round each).
        pub max_connections: usize,
        /// Maximum total bytes read from TCP sockets across served connections.
        pub max_read_bytes: usize,
        /// Maximum total plaintext bytes written by carriers into transport
        /// links (charged before TLS encryption).
        pub max_write_bytes: usize,
        /// Maximum total wire bytes written to TCP sockets during flush.
        pub max_flush_bytes: usize,
    }

    impl Default for TakeInBudget {
        fn default() -> TakeInBudget {
            TakeInBudget {
                max_timers: TURN_TIMERS,
                max_connections: TURN_CONNECTIONS,
                max_read_bytes: TURN_BYTES,
                max_write_bytes: TURN_BYTES,
                max_flush_bytes: TURN_BYTES,
            }
        }
    }

    /// Allowances for one hand-out half-turn.
    ///
    /// Setting `max_outcomes` or `max_connections` to `0` skips polling the
    /// edge port, so `TurnReport::has_more` stays `false` unless an earlier
    /// turn already left `more_outcomes` or a deferred outcome pending.
    ///
    /// Under a tight `max_write_bytes`, carriers hold framed replies against
    /// their own `max_pending_output` limit while plaintext link writes are
    /// deferred; callers should keep `max_write_bytes` aligned with
    /// `max_encoded_bytes` or drain write-ready connections across turns
    /// before delivering large bursts to one connection.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct HandOutBudget {
        /// Maximum outcomes taken from the edge port (or deferred slot).
        pub max_outcomes: usize,
        /// Target encoded payload byte allowance across outcomes delivered in
        /// one turn. A single reply longer than this (up to
        /// [`HandOutBudget::max_single_reply_bytes`]) is taken alone on its own
        /// turn.
        pub max_encoded_bytes: usize,
        /// Hard upper bound on a single oversize reply taken alone. Outcomes
        /// exceeding this bound are replaced with a bounded refusal or
        /// subscription end notice before carrier framing.
        pub max_single_reply_bytes: usize,
        /// Maximum distinct connections delivered outcomes and maximum
        /// connections flushed in one turn.
        pub max_connections: usize,
        /// Maximum total plaintext bytes written by carriers into transport
        /// links across deliveries and outbound flushes (charged before TLS
        /// encryption).
        pub max_write_bytes: usize,
        /// Maximum total wire bytes written to TCP sockets during flush.
        pub max_flush_bytes: usize,
    }

    impl Default for HandOutBudget {
        fn default() -> HandOutBudget {
            HandOutBudget {
                max_outcomes: OUTCOME_BURST,
                max_encoded_bytes: TURN_BYTES,
                max_single_reply_bytes: MAX_SINGLE_REPLY_BYTES,
                max_connections: TURN_CONNECTIONS,
                max_write_bytes: TURN_BYTES,
                max_flush_bytes: TURN_BYTES,
            }
        }
    }

    /// Combined budget for one full callable turn (`take_in` + `hand_out`).
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct TurnBudget {
        /// Allowance for the take-in half.
        pub take_in: TakeInBudget,
        /// Allowance for the hand-out half.
        pub hand_out: HandOutBudget,
    }

    /// Summary of work performed during one `take_in`, `hand_out`, or `turn`.
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct TurnReport {
        /// Due timers moved onto the ready list.
        pub timers_fired: usize,
        /// Outcomes popped (or taken from the deferred slot) and processed.
        pub outcomes_delivered: usize,
        /// Estimated encoded bytes (payload plus [`FRAME_HEADER_FLOOR`]) of
        /// outcomes delivered on a budgeted turn (`0` when unbudgeted).
        pub encoded_bytes: usize,
        /// Whether an outcome exceeding `max_encoded_bytes` was taken alone.
        pub oversize_taken_alone: bool,
        /// Outcomes exceeding `max_single_reply_bytes` replaced with a bounded
        /// refusal or subscription end notice.
        pub oversize_capped: usize,
        /// TCP connections served (read/drive/flush or write-only flush).
        pub connections_served: usize,
        /// Bytes read from TCP sockets.
        pub bytes_read: usize,
        /// Plaintext bytes accepted from carriers by transport links.
        pub plaintext_written: usize,
        /// Wire bytes written to TCP sockets.
        pub socket_written: usize,
        /// Connections dropped during this call (`Gateway::closed` calls).
        pub gateway_closed: u64,
        /// Subscriptions dropped by `Gateway::closed` during this call.
        pub subscriptions_dropped: u64,
        /// Whether work remains queued that no future poll event will announce.
        pub has_more: bool,
    }

    impl TurnReport {
        fn merge(&mut self, other: TurnReport) {
            self.timers_fired = self.timers_fired.saturating_add(other.timers_fired);
            self.outcomes_delivered = self
                .outcomes_delivered
                .saturating_add(other.outcomes_delivered);
            self.encoded_bytes = self.encoded_bytes.saturating_add(other.encoded_bytes);
            self.oversize_taken_alone |= other.oversize_taken_alone;
            self.oversize_capped = self.oversize_capped.saturating_add(other.oversize_capped);
            self.connections_served = self
                .connections_served
                .saturating_add(other.connections_served);
            self.bytes_read = self.bytes_read.saturating_add(other.bytes_read);
            self.plaintext_written = self
                .plaintext_written
                .saturating_add(other.plaintext_written);
            self.socket_written = self.socket_written.saturating_add(other.socket_written);
            self.gateway_closed = self.gateway_closed.saturating_add(other.gateway_closed);
            self.subscriptions_dropped = self
                .subscriptions_dropped
                .saturating_add(other.subscriptions_dropped);
            self.has_more = other.has_more;
        }
    }

    /// Single-threaded driver wrapper around one server edge so callers can
    /// execute individual `take_in`, `hand_out`, or full `turn` steps with or
    /// without an explicit budget.
    pub struct CallableEdge<A: App> {
        edge: Edge<A>,
        events: Events,
        addr: SocketAddr,
        stopped: bool,
    }

    impl<A: App> CallableEdge<A> {
        /// Creates a standalone callable edge bound to one TCP listener on
        /// `addr` speaking `protocol` (with optional `tls` config).
        pub fn bind(
            runtime: &Runtime<A>,
            protocol: Protocol,
            addr: SocketAddr,
            tls: Option<Arc<rustls::ServerConfig>>,
            mut config: ServerConfig,
        ) -> Result<CallableEdge<A>, ServerError> {
            let std_listener = std::net::TcpListener::bind(addr)
                .map_err(|e| ServerError::io("could not bind listener", e))?;
            std_listener
                .set_nonblocking(true)
                .map_err(|e| ServerError::io("could not make listener non-blocking", e))?;
            let local = std_listener
                .local_addr()
                .map_err(|e| ServerError::io("could not read listener address", e))?;
            let mut listener = mio::net::TcpListener::from_std(std_listener);
            let poll = Poll::new().map_err(|e| ServerError::io("could not make a poll", e))?;
            let waker = Arc::new(
                Waker::new(poll.registry(), WAKER)
                    .map_err(|e| ServerError::io("could not make a waker", e))?,
            );
            poll.registry()
                .register(&mut listener, listener_token(0), Interest::READABLE)
                .map_err(|e| ServerError::io("could not watch a listener", e))?;
            let port = runtime.edge(move || {
                let _ = waker.wake();
            })?;
            config.edges = 1;
            config.listeners = vec![Listener {
                protocol,
                addr: local,
            }];
            let h1 = config.h1.clone();
            let h2 = config.h2.clone();
            let budget = config.budget();
            let pool_bytes = config.pool_bytes();
            let mut pool_charge = Charge::new();
            if pool_bytes > 0 && !pool_charge.hold(&budget, pool_bytes) {
                return Err(ServerError::Config(
                    "buffer_pool exceeds memory_budget".to_string(),
                ));
            }
            let plain: Arc<dyn HttpBinding> = Arc::new(PlainBinding::new(config.plain.clone()));
            let router = Arc::new(Router::new().mount(plain));
            let policy = Arc::new(config.origin_policy.clone());
            let share = config.share();
            let handle = runtime.handle();
            let shared = Arc::new(Shared {
                h1,
                h2,
                quic_budget: budget.share(config.quic_part()),
                budget,
                share,
                health: vec![Mutex::new(EdgeHealth::default())].into(),
                policies: vec![policy],
                certificates: Arc::new(Certificates::new(None, None, None, None, None)),
                recheck: vec![None].into(),
                admin_cert_policy: None,
                inboxes: vec![CachePadded::new(Inbox::default())].into(),
                changes: Mutex::new(0),
                partitions: handle.partitions(),
                cluster_id: runtime.cluster_id(),
                routing_hash: handle.routing_hash(),
                partition_rule: handle.partition_rule(),
                docks: None,
                resident_stats: Vec::new().into(),
                #[cfg(feature = "latency-breakdown")]
                resident_breakdown: Vec::new().into(),
                resident_health: Vec::new().into(),
                edge_lent: Arc::from([AtomicUsize::new(0)]),
                node_id: None,
                event_sink: None,
                #[cfg(test)]
                faults: Faults::default(),
                config,
                tls: vec![tls].into(),
                routers: vec![router].into(),
                edge_stats: vec![CachePadded::new(EdgeBlock::default())].into(),
                io_offload_stats: vec![CachePadded::default()].into(),
                enable_ktls: false,
                ktls_probe: zr_io::ktls::probe_ktls_support(),
                enable_uring_recv: false,
                multishot_recv_support: zr_io::uring_buf_ring::probe_multishot_recv_support(),
                uring_buf_ring: zr_io::uring_buf_ring::BufRingConfig::default(),
                ingress_shedder: None,
                #[cfg(feature = "latency-breakdown")]
                edge_breakdown: vec![CachePadded::new(AtomicLatencyBreakdown::new())].into(),
                stop: AtomicBool::new(false),
                clock: SystemClock::new(),
            });
            let parts = EdgeParts {
                index: 0,
                poll,
                port,
                checks: Checks::new(),
                listeners: vec![Some((protocol, listener))],
                shm_listener: None,
                quic: Vec::new(),
                steer: None,
                shared,
                returns: Arc::new(ReturnQueue::new()),
                pool_charge,
                memory: EdgeMemory::default(),
            };
            let (edge, _memory) = Edge::from_parts(parts);
            Ok(CallableEdge {
                edge,
                events: Events::with_capacity(1024),
                addr: local,
                stopped: false,
            })
        }

        /// The local socket address the listener bound to.
        pub fn addr(&self) -> SocketAddr {
            self.addr
        }

        /// Polls the OS event queue once (waiting up to `wait`) and dispatches
        /// readiness flags into the edge's internal queues without serving yet.
        pub fn poll_once(&mut self, wait: Option<Duration>) -> Result<usize, String> {
            self.edge.poll_once(&mut self.events, wait, false)
        }

        /// Runs the take-in half of a turn with optional polling and budget.
        pub fn take_in(
            &mut self,
            poll: bool,
            wait: Option<Duration>,
            budget: Option<TakeInBudget>,
        ) -> Result<TurnReport, String> {
            self.edge.take_in(&mut self.events, poll, wait, budget)
        }

        /// Runs the hand-out half of a turn with an optional budget.
        ///
        /// When budgeted, transport link reads are suppressed (`allow_read =
        /// false`) and non-`Writable` events are buffered in order for the next
        /// `take_in`. Any request decoded from bytes already buffered inside a
        /// carrier and any subscription drop triggered by capping an oversize
        /// push are flushed to the edge port before returning.
        pub fn hand_out(&mut self, budget: Option<HandOutBudget>) -> TurnReport {
            self.edge.hand_out(budget)
        }

        /// Runs one full edge turn. When `budget` is `None`, runs the exact
        /// unbounded step used by the ordinary edge thread loop.
        pub fn turn(
            &mut self,
            wait: Option<Duration>,
            budget: Option<TurnBudget>,
        ) -> Result<TurnReport, String> {
            match budget {
                None => {
                    self.edge.gateway.backend_mut().flush_port();
                    let polled = self.edge.poll.poll(&mut self.events, wait);
                    if let Err(e) = polled
                        && e.kind() != std::io::ErrorKind::Interrupted
                    {
                        return Err(format!("the edge's poll failed: {e}"));
                    }
                    let report = self.edge.step_unbounded(&self.events);
                    self.edge.gateway.backend_mut().flush_port();
                    Ok(report)
                }
                Some(b) => {
                    let mut report =
                        self.edge
                            .take_in(&mut self.events, true, wait, Some(b.take_in))?;
                    let out = self.edge.hand_out(Some(b.hand_out));
                    report.merge(out);
                    let now = self.edge.now();
                    self.edge.publish(now);
                    Ok(report)
                }
            }
        }

        /// Whether queued work remains that no future poll event will announce.
        pub fn has_more(&self) -> bool {
            let now = self.edge.now();
            self.edge.has_more_at(now)
        }

        /// Whether any dropped-subscription notice is still waiting on the port.
        pub fn has_undropped(&self) -> bool {
            self.edge.gateway.backend().undropped() > 0
        }

        /// Number of open connections currently held by the edge.
        pub fn connections(&self) -> usize {
            self.edge.conns.len()
        }

        /// Cumulative calls to `Gateway::closed` for connections dropped here.
        pub fn gateway_closed(&self) -> u64 {
            self.edge.gateway_closed_total
        }

        /// Cumulative subscriptions dropped by `Gateway::closed` here.
        pub fn subscriptions_dropped(&self) -> u64 {
            self.edge.subscriptions_dropped_total
        }

        /// Number of `read` calls issued across currently open TCP connections.
        pub fn open_read_calls(&self) -> u64 {
            self.edge
                .conns
                .iter()
                .filter_map(|(_, entry)| match entry {
                    super::Entry::Tcp(c) => Some(c.read_calls),
                    _ => None,
                })
                .sum()
        }

        /// Closes every open connection and publishes final counts.
        pub fn shutdown(mut self) {
            self.edge.shutdown_now();
            self.stopped = true;
        }
    }

    impl<A: App> Drop for CallableEdge<A> {
        fn drop(&mut self) {
            if !self.stopped {
                self.edge.shutdown_now();
                self.stopped = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_runtime::CoreSet;

    #[test]
    fn the_first_bytes_tell_http1_from_http2() {
        assert_eq!(sniff(b"", false), None);
        assert_eq!(sniff(b"PR", false), None);
        assert_eq!(sniff(b"PR", true), Some(Choice::H1));
        assert_eq!(sniff(b"PRI * HTTP/2.0", false), Some(Choice::H2));
        assert_eq!(sniff(b"GET / HTTP/1.1", false), Some(Choice::H1));
        assert_eq!(sniff(b"P", false), None);
        assert_eq!(sniff(b"POST", false), Some(Choice::H1));
        assert_eq!(sniff(b"G", false), Some(Choice::H1));
    }

    #[test]
    fn connection_tokens_fit_in_32_bits_and_stay_clear_of_the_others() {
        // The tokens a 32-bit target keeps for the waker and the listeners.
        let reserved = |token: usize| (0..=64).any(|i| token == (u32::MAX - i) as usize);
        // The first and the last slot the table can give, each holding its
        // first and its last value. A key is the slot's generation over the
        // slot's number.
        let last = table_limit(usize::MAX) as u64 - 1;
        for at in [0, last] {
            for generation in [0, u64::from(u32::MAX)] {
                let id = generation << 32 | at;
                let token = conn_token(id);
                assert!(
                    u32::try_from(token.0).is_ok(),
                    "connection {id:#x} has token {token:?}, which a 32-bit target cuts short"
                );
                assert!(
                    !reserved(token.0),
                    "connection {id:#x} has token {token:?}, which a 32-bit target keeps"
                );
                assert_ne!(token, WAKER, "connection {id:#x}");
                assert!(
                    (0..64).all(|i| token != listener_token(i)),
                    "connection {id:#x}"
                );
            }
        }
        // A token leads to the connection now in its slot, never to the one
        // before it.
        let mut conns = Slab::new(table_limit(4));
        let before = conns.insert(()).unwrap();
        assert_eq!(token_conn(&conns, conn_token(before)), Some(before));
        conns.remove(before);
        assert_eq!(token_conn(&conns, conn_token(before)), None);
        let now = conns.insert(()).unwrap();
        assert_eq!(
            conn_token(now),
            conn_token(before),
            "the slot is used again"
        );
        assert_eq!(token_conn(&conns, conn_token(before)), Some(now));
        assert_eq!(token_conn(&conns, WAKER), None);
        assert_eq!(token_conn(&conns, listener_token(0)), None);
    }

    /// What a connection takes in the edge's table, by its kind, and the
    /// table's entry. A field added to a connection makes it larger, and
    /// every connection held pays for it: the bounds are the sizes as they
    /// were measured, so that growth is a choice made with the figure in
    /// hand.
    #[test]
    fn a_connection_in_the_table_is_no_larger_than_it_was_measured() {
        let (conn, quic, entry) = (
            std::mem::size_of::<Conn>(),
            std::mem::size_of::<QConn>(),
            std::mem::size_of::<Entry>(),
        );
        println!("size_of: Conn {conn} bytes, QConn {quic} bytes, Entry {entry} bytes");
        #[cfg(target_pointer_width = "64")]
        for (name, size, bound) in [
            ("Conn", conn, 440),
            ("QConn", quic, 296),
            ("Entry", entry, 440),
        ] {
            assert!(size <= bound, "{name} is {size} bytes, over {bound}");
        }
    }

    #[test]
    fn the_handshake_chooses_by_alpn() {
        assert_eq!(alpn_choice(b"h2"), Choice::H2);
        assert_eq!(alpn_choice(b"http/1.1"), Choice::H1);
        assert_eq!(alpn_choice(b""), Choice::H1);
        assert_eq!(alpn_choice(b"zr1"), Choice::Native);
    }

    /// Starts a server of one edge in `profile`, pinned from `pin_from`,
    /// over a frugal runtime that keeps its threads off the edge's
    /// processor.
    fn serve(
        profile: Profile,
        pin_from: Option<usize>,
    ) -> Result<(crate::Server, zr_runtime::Runtime<zr_testkit::Ledger>), crate::ServerError> {
        let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .configure(|cfg| cfg.keep_off = pin_from.map(CoreSet::one).unwrap_or_default())
            .start()
            .unwrap();
        let server = crate::Server::builder(&runtime)
            .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
            .configure(|c| {
                c.profile = Some(profile);
                c.pin_from = pin_from;
            })
            .start()?;
        Ok((server, runtime))
    }

    /// A step of taking in a connection that a test makes fail, for the
    /// connections that come in on one port.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Step {
        /// Making the connection of the socket gives nothing.
        Open,
        /// Registering the socket with the edge's poll fails.
        Register,
    }

    /// The steps the tests make fail, by the port the connections come in
    /// on, so that tests beside them are not touched.
    static FAULTS: std::sync::Mutex<Vec<(u16, Step)>> = std::sync::Mutex::new(Vec::new());

    /// The step a test makes fail for the connections that come in on
    /// `port`, if any.
    pub(super) fn fault(port: u16) -> Option<Step> {
        let faults = FAULTS.lock().unwrap_or_else(PoisonError::into_inner);
        faults
            .iter()
            .find(|(at, _)| *at == port)
            .map(|&(_, step)| step)
    }

    /// A socket the edge accepted and then closed because it could not open
    /// it or register it is counted with the accepts that failed, and the
    /// edge goes on taking connections.
    #[test]
    fn a_socket_the_edge_could_not_make_a_connection_of_is_counted() {
        use std::io::Read;
        use std::time::Instant;
        for step in [Step::Open, Step::Register] {
            let (server, runtime) = serve(Profile::Frugal, None).unwrap();
            let addr = server.addr(Protocol::Http).unwrap();
            FAULTS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((addr.port(), step));
            let sum = |field: fn(&crate::EdgeStats) -> u64| -> u64 {
                server.edge_stats().iter().map(field).sum()
            };
            let wait_for = |what: &str, done: &dyn Fn() -> bool| {
                let deadline = Instant::now() + Duration::from_secs(10);
                while !done() {
                    assert!(
                        Instant::now() < deadline,
                        "{step:?}: waited 10 s for {what}"
                    );
                    std::thread::sleep(Duration::from_millis(2));
                }
            };
            let mut stream = std::net::TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            // The edge closes the socket with nothing sent, and counts it once.
            let mut byte = [0; 1];
            assert_eq!(stream.read(&mut byte).unwrap(), 0, "{step:?}");
            wait_for("the socket to be counted", &|| {
                sum(|e| e.accept_errors) >= 1
            });
            assert_eq!(sum(|e| e.accept_errors), 1, "{step:?}");
            assert_eq!(sum(|e| e.closed_at_limit), 0, "{step:?}");
            assert_eq!(sum(|e| e.connections), 0, "{step:?}");
            // Without the failure, the next connection is taken in.
            FAULTS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|(at, _)| *at != addr.port());
            let _held = std::net::TcpStream::connect(addr).unwrap();
            wait_for("the next connection to be taken in", &|| {
                sum(|e| e.connections) == 1
            });
            assert_eq!(sum(|e| e.accept_errors), 1, "{step:?}");
            server.shutdown();
            runtime.shutdown();
        }
    }

    /// How many turns the loop of an idle edge makes in `idle`.
    fn idle_turns(server: &crate::Server, idle: Duration) -> u64 {
        let turns = || server.faults().turns.load(Ordering::Relaxed);
        // The edge's first turns, while it starts, are not idle ones.
        std::thread::sleep(Duration::from_millis(50));
        let before = turns();
        std::thread::sleep(idle);
        turns() - before
    }

    #[test]
    fn an_idle_edge_sleeps_in_the_frugal_profile_and_polls_without_waiting_in_the_latency_one() {
        const IDLE: Duration = Duration::from_millis(300);
        let (server, runtime) = serve(Profile::Frugal, None).unwrap();
        let frugal = idle_turns(&server, IDLE);
        server.shutdown();
        runtime.shutdown();
        // With no connection, an idle edge wakes every 100 ms.
        assert!(
            frugal <= 20,
            "{frugal} turns of an idle frugal edge in {IDLE:?}"
        );
        #[cfg(target_os = "linux")]
        {
            let core = zr_io::thread::allowed_cores()
                .and_then(|cores| cores.iter().last())
                .unwrap();
            let (server, runtime) = serve(Profile::Latency, Some(core)).unwrap();
            let latency = idle_turns(&server, IDLE);
            server.shutdown();
            runtime.shutdown();
            assert!(
                latency >= 1000,
                "{latency} turns of an idle latency edge in {IDLE:?}, against {frugal} of a \
                 frugal one"
            );
        }
        #[cfg(not(target_os = "linux"))]
        match serve(Profile::Latency, Some(0)) {
            Err(crate::ServerError::Config(why)) => assert!(why.contains("cannot pin"), "{why}"),
            Err(other) => panic!("{other}"),
            Ok(_) => panic!("a latency edge started where nothing can be pinned"),
        }
    }

    /// The threads of this process the runtime starts without a processor
    /// of their own, by name, each with its id and the processors it may
    /// run on.
    #[cfg(target_os = "linux")]
    fn unpinned_runtime_threads() -> Vec<(String, u32, Vec<usize>)> {
        let mut found = Vec::new();
        for task in std::fs::read_dir("/proc/self/task").unwrap() {
            let task = task.unwrap().path();
            // A thread that ended since the directory was read has no files.
            let (Ok(comm), Ok(status)) = (
                std::fs::read_to_string(task.join("comm")),
                std::fs::read_to_string(task.join("status")),
            ) else {
                continue;
            };
            let name = comm.trim().to_string();
            let unpinned = ["zr-sync", "zr-prepare"].contains(&name.as_str())
                || name.starts_with("zr-follow-")
                || name.starts_with("zr-blobs-");
            if !unpinned {
                continue;
            }
            let list = status
                .lines()
                .find_map(|line| line.strip_prefix("Cpus_allowed_list:"))
                .expect("a thread's status names the processors it may run on");
            let mut cores = Vec::new();
            for part in list.trim().split(',').filter(|part| !part.is_empty()) {
                match part.split_once('-') {
                    Some((from, to)) => {
                        cores.extend(from.parse::<usize>().unwrap()..=to.parse::<usize>().unwrap())
                    }
                    None => cores.push(part.parse().unwrap()),
                }
            }
            let id = task.file_name().unwrap().to_str().unwrap().parse().unwrap();
            found.push((name, id, cores));
        }
        found.sort();
        found
    }

    /// Whether this process runs the test `name` of this module alone. If
    /// not, runs it so, in a process of the same test binary, and checks
    /// that it passed. A test that tells a runtime's threads by their names
    /// can count only its own where no other test of the binary runs one.
    #[cfg(target_os = "linux")]
    fn alone(name: &str) -> bool {
        const ALONE: &str = "ZR_SERVER_TEST_ALONE";
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let module = module_path!()
            .split_once("::")
            .map_or(module_path!(), |(_, module)| module);
        let test = format!("{module}::{name}");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test.as_str(), "--exact", "--test-threads=1", "--nocapture"])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let (out, errors) = (
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            output.status.success() && out.contains("1 passed"),
            "{test}, run alone:\n{out}\n{errors}"
        );
        false
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn with_the_edges_pinned_the_runtimes_unpinned_threads_keep_off_their_processors() {
        if !alone("with_the_edges_pinned_the_runtimes_unpinned_threads_keep_off_their_processors") {
            return;
        }
        let allowed: Vec<usize> = zr_io::thread::allowed_cores().unwrap().iter().collect();
        if allowed.len() < 3 {
            println!("skipped: this needs three processors, and there is {allowed:?}");
            return;
        }
        let (edge, partition) = (allowed[allowed.len() - 2], allowed[allowed.len() - 1]);
        // A log written and synced by helper threads, as where there is no
        // io_uring, in segments small enough to roll every few commands.
        let root = std::env::temp_dir().join(format!("zr-edge-keep-off-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let options = zr_io::StdOptions {
            uring: false,
            ..zr_io::StdOptions::default()
        };
        let storage = zr_runtime::DirStorage::open_with(&root, options)
            .unwrap()
            .segment_size(16 << 10);
        let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .storage(storage)
            .configure(|cfg| {
                cfg.partitions = 1;
                cfg.pin_from = Some(partition);
                cfg.keep_off = CoreSet::one(edge);
            })
            .start()
            .unwrap();
        let server = crate::Server::builder(&runtime)
            .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
            .configure(|c| {
                c.profile = Some(Profile::Frugal);
                c.pin_from = Some(edge);
            })
            .start()
            .unwrap();
        let handle = runtime.handle();
        for _ in 0..8 {
            let memo = zr_testkit::ledger::Command::Memo(vec![7; 4000]);
            match handle.command("account".to_string(), memo).wait() {
                zr_runtime::Outcome::Accepted { .. } => {}
                other => panic!("a memo was not accepted: {other:?}"),
            }
        }
        let threads = unpinned_runtime_threads();
        server.shutdown();
        runtime.shutdown();
        let _ = std::fs::remove_dir_all(&root);
        // The test runs alone in its process, so every such thread is this
        // runtime's.
        for named in ["zr-sync", "zr-follow-0"] {
            assert!(
                threads.iter().any(|(name, ..)| name == named),
                "no thread {named}: {threads:?}"
            );
        }
        for (name, id, cores) in &threads {
            for (core, whose) in [(edge, "the edge's"), (partition, "the partition's")] {
                assert!(
                    !cores.contains(&core),
                    "{name} (thread {id}) may run on processor {core}, {whose}: {cores:?}"
                );
            }
        }
    }

    /// Another test of this binary may run a runtime that keeps its threads
    /// off the last processor only, as the latency half of
    /// `an_idle_edge_sleeps_in_the_frugal_profile_and_polls_without_waiting_in_the_latency_one`
    /// does. Its threads are not the test above's to count, and the test
    /// tells them from its own only by running alone in its process.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_test_of_where_unpinned_threads_are_kept_counts_no_other_runtimes_threads() {
        let last = zr_io::thread::allowed_cores()
            .and_then(|cores| cores.iter().last())
            .unwrap();
        let beside = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .configure(|cfg| cfg.keep_off = CoreSet::one(last))
            .start()
            .unwrap();
        with_the_edges_pinned_the_runtimes_unpinned_threads_keep_off_their_processors();
        beside.shutdown();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_latency_edge_is_refused_where_the_runtimes_other_threads_share_its_processor() {
        let allowed = zr_io::thread::allowed_cores().unwrap();
        let cores: Vec<usize> = allowed.iter().collect();
        if cores.len() < 2 {
            println!("skipped: this needs two processors, and there is {allowed}");
            return;
        }
        let (first, edge) = (cores[0], cores[cores.len() - 1]);
        // A frugal runtime of one partition on the first processor, told to
        // keep off every other: its other threads have nowhere else to go,
        // so it puts them on those, and says so.
        let mut keep_off = allowed;
        keep_off.remove(first);
        let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .configure(|cfg| {
                cfg.partitions = 1;
                cfg.pin_from = Some(first);
                cfg.keep_off = keep_off;
            })
            .start()
            .unwrap();
        let health = runtime.health();
        assert!(
            health
                .refused
                .iter()
                .any(|(setting, _)| *setting == "keep_off"),
            "{health:?}"
        );
        let started = crate::Server::builder(&runtime)
            .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
            .configure(|c| {
                c.profile = Some(Profile::Latency);
                c.pin_from = Some(edge);
            })
            .start();
        let refused = match started {
            Err(crate::ServerError::Config(why)) => why,
            Err(other) => panic!("{other}"),
            Ok(server) => {
                server.shutdown();
                runtime.shutdown();
                panic!(
                    "a latency edge started on processor {edge}, which the runtime's other \
                     threads share"
                );
            }
        };
        runtime.shutdown();
        for said in [
            format!("{} processors are needed", cores.len() + 1),
            format!("may run on {}", cores.len()),
        ] {
            assert!(refused.contains(&said), "{said}: {refused}");
        }
    }

    /// How many of the whole pages of the `len` bytes from `start` are in
    /// memory, and how many there are, from the system's map of the
    /// process's pages (whose bit 63 says a page is present; a process may
    /// read that of its own pages without any right).
    #[cfg(target_os = "linux")]
    fn pages_in_memory(start: usize, len: usize) -> (usize, usize) {
        use std::io::{Read, Seek, SeekFrom};
        let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
        let page = smaps
            .lines()
            .find_map(|line| line.strip_prefix("KernelPageSize:"))
            .and_then(|size| size.trim().strip_suffix("kB"))
            .and_then(|kib| kib.trim().parse::<usize>().ok())
            .expect("the size of a page")
            * 1024;
        let (first, end) = (start.div_ceil(page), (start + len) / page);
        if end <= first {
            return (0, 0);
        }
        let mut map = std::fs::File::open("/proc/self/pagemap").unwrap();
        map.seek(SeekFrom::Start(first as u64 * 8)).unwrap();
        let mut entries = vec![0u8; (end - first) * 8];
        map.read_exact(&mut entries).unwrap();
        let (entries, _) = entries.as_chunks::<8>();
        let present = entries
            .iter()
            .filter(|entry| u64::from_le_bytes(**entry) & (1 << 63) != 0)
            .count();
        (present, end - first)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn with_prefault_an_edges_read_buffers_are_in_memory_before_its_first_connection() {
        let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .configure(|cfg| cfg.prefault = true)
            .start()
            .unwrap();
        // Before Linux 5.14 the system cannot touch memory for the process.
        if let Some((_, why)) = runtime
            .health()
            .refused
            .iter()
            .find(|(s, _)| *s == "prefault")
        {
            println!("skipped: prefault is refused here: {why}");
            return;
        }
        assert!(
            runtime.health().refused.is_empty(),
            "{:?}",
            runtime.health()
        );
        let local = "127.0.0.1:0".parse().unwrap();
        let server = crate::Server::builder(&runtime)
            .listen(Protocol::Http, local)
            .listen(Protocol::Http3, local)
            .tls(crate::TlsSettings::self_signed(&["localhost"]).unwrap())
            .start()
            .unwrap();
        // The edge writes where its buffers are before its loop, and the
        // loop counts its turns.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while server.faults().turns.load(Ordering::Relaxed) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the edge made no turn"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let buffers = server.faults().buffers.lock().unwrap().clone();
        let seen: Vec<_> = buffers
            .iter()
            .map(|(name, start, len)| (*name, pages_in_memory(*start, *len)))
            .collect();
        server.shutdown();
        runtime.shutdown();
        // Nothing has come in, so nothing has been written to them.
        assert!(
            seen.iter()
                .any(|(name, (_, pages))| *name == "rx" && *pages > 0),
            "{seen:?}"
        );
        for (name, (present, pages)) in &seen {
            assert_eq!(
                present, pages,
                "pages of the edge's {name} in memory, of all of them: {seen:?}"
            );
        }
    }

    /// A change that [`Noted`] takes.
    struct Note;

    /// Passes every message, and takes a [`Note`].
    struct Noted;

    impl zr_gateway::Check for Noted {
        fn name(&self) -> &'static str {
            "noted"
        }

        fn check(
            &mut self,
            _message: &mut zr_gateway::Message,
            _ctx: &zr_gateway::CheckCtx<'_>,
        ) -> zr_gateway::Verdict {
            zr_gateway::Verdict::Pass
        }

        fn change(&mut self, change: &dyn Any, _wall: zr_core::Timestamp) -> zr_gateway::Changed {
            if change.is::<Note>() {
                zr_gateway::Changed::Applied(zr_gateway::Ends::Nothing)
            } else {
                zr_gateway::Changed::NotMine
            }
        }
    }

    #[test]
    fn an_edge_takes_the_lock_on_the_changes_for_its_checks_only_when_one_waits() {
        let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let server = crate::Server::builder(&runtime)
            .configure(|config| config.edges = 2)
            .checks(|_| Checks::new().with(zr_gateway::Slot::Custom, Box::new(Noted)))
            .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
            .start()
            .unwrap();
        let locks = || server.faults().change_locks.load(Ordering::Relaxed);
        let mut client =
            zr_client::Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut ask = |n: usize| {
            for _ in 0..n {
                let reply = client.query("balance", "alice", "").unwrap();
                assert!(
                    matches!(reply, zr_client::Reply::Answer { .. }),
                    "{reply:?}"
                );
            }
        };
        ask(1_000);
        assert_eq!(locks(), 0, "a request takes no lock for the changes");
        let applied = server
            .change_checks(Note)
            .expect("the checks of both edges apply it");
        assert_eq!((applied.edges, applied.checks, applied.dead), (2, 2, 0));
        assert_eq!(locks(), 2, "each edge took the lock once, for the change");
        ask(1_000);
        assert_eq!(locks(), 2);
        server.shutdown();
        runtime.shutdown();
    }

    /// A change that [`Recording`] takes, by its number.
    struct Numbered(u32);

    /// Passes every message, and keeps in its edge's place the numbers of
    /// the [`Numbered`] changes it took, in the order it took them.
    struct Recording {
        edge: usize,
        taken: Arc<std::sync::Mutex<Vec<Vec<u32>>>>,
    }

    impl zr_gateway::Check for Recording {
        fn name(&self) -> &'static str {
            "recording"
        }

        fn check(
            &mut self,
            _message: &mut zr_gateway::Message,
            _ctx: &zr_gateway::CheckCtx<'_>,
        ) -> zr_gateway::Verdict {
            zr_gateway::Verdict::Pass
        }

        fn change(&mut self, change: &dyn Any, _wall: zr_core::Timestamp) -> zr_gateway::Changed {
            match change.downcast_ref::<Numbered>() {
                Some(Numbered(n)) => {
                    self.taken.lock().unwrap()[self.edge].push(*n);
                    zr_gateway::Changed::Applied(zr_gateway::Ends::Nothing)
                }
                None => zr_gateway::Changed::NotMine,
            }
        }
    }

    /// Runs `test` against a server with two edges, each with a
    /// [`Recording`] check, and what those checks took.
    fn recording(test: impl FnOnce(&crate::Server, &std::sync::Mutex<Vec<Vec<u32>>>)) {
        let taken = Arc::new(std::sync::Mutex::new(vec![Vec::new(); 2]));
        let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let given = taken.clone();
        let server = crate::Server::builder(&runtime)
            .configure(|config| config.edges = 2)
            .checks(move |edge| {
                let check = Recording {
                    edge,
                    taken: given.clone(),
                };
                Checks::new().with(zr_gateway::Slot::Custom, Box::new(check))
            })
            .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
            .start()
            .unwrap();
        test(&server, &taken);
        server.shutdown();
        runtime.shutdown();
    }

    #[test]
    fn two_changes_sent_at_once_reach_every_edge_in_one_order() {
        recording(|server, taken| {
            let (paused, at_pause) = std::sync::mpsc::channel();
            let (go, wait_for_go) = std::sync::mpsc::channel::<()>();
            // The first change stops after the first edge has it and before
            // the second does, until it is told to go on.
            server.faults().between_puts.set(move || {
                paused.send(()).unwrap();
                let _ = wait_for_go.recv_timeout(Duration::from_secs(10));
            });
            std::thread::scope(|scope| {
                let first = scope.spawn(|| server.change_checks(Numbered(1)));
                at_pause.recv().unwrap();
                let second = scope.spawn(|| server.change_checks(Numbered(2)));
                // The second change is given a second to reach the edges
                // while the first waits, which it could do only out of
                // order.
                let deadline = std::time::Instant::now() + Duration::from_secs(1);
                while !second.is_finished() && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                go.send(()).unwrap();
                first.join().unwrap().expect("the first change is applied");
                second
                    .join()
                    .unwrap()
                    .expect("the second change is applied");
            });
            let taken = taken.lock().unwrap();
            assert_eq!(
                taken[0], taken[1],
                "every edge took the changes in one order"
            );
            assert_eq!(taken[0], [1, 2]);
        });
    }

    #[test]
    fn an_edge_applies_no_change_older_than_one_it_has_applied() {
        recording(|server, taken| {
            let (done, acks) = std::sync::mpsc::channel();
            let change = |seq: u64, n: u32| Change {
                seq,
                what: Arc::new(Numbered(n)),
                done: done.clone(),
            };
            // Put in the wrong order, which the server itself never does.
            assert!(server.inbox(0).put(change(1_000_002, 2)));
            assert!(server.inbox(0).put(change(1_000_001, 1)));
            let wait = Duration::from_secs(10);
            let answers = [
                acks.recv_timeout(wait).unwrap(),
                acks.recv_timeout(wait).unwrap(),
            ]
            .map(|(edge, taken)| (edge, taken.applied));
            assert_eq!(answers, [(0, 1), (0, 0)], "the older change is not applied");
            assert_eq!(taken.lock().unwrap()[0], [2]);
        });
    }

    #[test]
    fn half_closed_http_request_completes_without_stalling() {
        use std::io::{Read as _, Write as _};
        use std::net::{Shutdown, TcpStream as StdTcpStream};

        for pool_bytes in [0, 8 * zr_transport::BLOCK_SIZE] {
            let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
                .memory()
                .partitions(1)
                .start()
                .unwrap();
            let server = crate::Server::builder(&runtime)
                .configure(|config| {
                    config.edges = 1;
                    config.buffer_pool = pool_bytes;
                })
                .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
                .start()
                .unwrap();
            let addr = server.addr(Protocol::Http).unwrap();

            // Send a short HTTP/1.1 keep-alive request immediately followed by
            // FIN. Without draining EOF after the short read, the server would
            // keep the connection open until idle timeout instead of closing
            // once the response is sent.
            for _ in 0..8 {
                let mut client = StdTcpStream::connect(addr).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                client.set_nodelay(true).unwrap();
                client
                    .write_all(b"GET / HTTP/1.1\r\nhost: localhost\r\n\r\n")
                    .unwrap();
                client.shutdown(Shutdown::Write).unwrap();
                let mut reply = Vec::new();
                client
                    .read_to_end(&mut reply)
                    .expect("half-closed request must finish with reply and server EOF");
                assert!(
                    reply.starts_with(b"HTTP/1.1 "),
                    "pool_bytes={pool_bytes} reply={:?}",
                    String::from_utf8_lossy(&reply)
                );
            }

            server.shutdown();
            runtime.shutdown();
        }
    }
}
