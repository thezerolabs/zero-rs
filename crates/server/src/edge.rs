//! An edge thread: its own event loop, its own connections, its own edge
//! port to the partitions and its own gateway.
//!
//! One loop does everything for the connections it holds: it reads their
//! sockets, drives their carriers, hands what they submit to the gateway,
//! delivers what the partitions answer and writes what is to be sent. It
//! sleeps in the operating system's poll, and a partition with something
//! for it wakes it through the poll's waker.
//!
//! The first edge also serves HTTP/3: for each HTTP/3 listener it holds a
//! UDP socket and the QUIC endpoint of every connection made through it.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use mio::net::{TcpListener, UdpSocket};
use mio::{Events, Interest, Poll, Token};
use zr_core::{App, Nanos};
use zr_gateway::{
    Carrier, Checks, ConnEvent, ConnInfo, ConnState, Connection, Gateway, Outbound, Transport,
};
use zr_h1::H1Carrier;
use zr_h2::H2Carrier;
use zr_h3::H3Carrier;
use zr_io::Clock;
use zr_mqtt::MqttCarrier;
use zr_runtime::EdgePort;
use zr_smtp::SmtpCarrier;
use zr_transport::{ByteLink, QuicEndpoint, QuicHandle, TcpLink, TlsLink};
use zr_web::GatewayHandler;
use zr_wire::WireCarrier;

use crate::backend::{Delivery, EdgeBackend, delivery};
use crate::config::Protocol;
use crate::conn::{Choice, Conn, Held, Phase, READ_CHUNK};
use crate::server::Shared;

/// The poll token of the waker.
pub(crate) const WAKER: Token = Token(usize::MAX);
/// The most the loop sleeps without a reason to wake.
const MAX_WAIT: Duration = Duration::from_millis(100);
/// How many times one connection is served in a row before others get a
/// turn.
const ROUNDS: usize = 4;
/// How many outcomes are delivered before the sockets get a turn.
const OUTCOME_BURST: usize = 4096;
/// How many datagrams are read from one UDP socket before the rest of the
/// loop gets a turn.
const DATAGRAM_BURST: usize = 1024;

/// The poll token of listener `i`.
pub(crate) fn listener_token(i: usize) -> Token {
    Token(usize::MAX - 1 - i)
}

/// What an edge thread is started with. Everything here can cross threads.
pub(crate) struct EdgeParts<A: App> {
    pub(crate) index: usize,
    pub(crate) poll: Poll,
    pub(crate) port: EdgePort<A>,
    pub(crate) checks: Checks,
    /// The TCP listeners, by their place in the configuration. The places
    /// of UDP listeners are empty.
    pub(crate) listeners: Vec<Option<(Protocol, TcpListener)>>,
    /// The HTTP/3 listeners this edge serves.
    pub(crate) quic: Vec<QuicSide>,
    pub(crate) shared: Arc<Shared>,
}

/// HTTP/3 on one UDP socket: the socket, the QUIC endpoint that holds every
/// connection made through it, and which connection each handle is.
pub(crate) struct QuicSide {
    /// The listener's place in the configuration, which gives its token.
    index: usize,
    socket: UdpSocket,
    endpoint: QuicEndpoint,
    readable: bool,
    /// Whether the socket takes datagrams. Once it refuses one, nothing more
    /// is asked of the endpoint until the socket can take more.
    writable: bool,
    /// The datagrams the socket refused, sent first when it can take more.
    /// They come from one transmit at most, so they are few.
    unsent: VecDeque<(SocketAddr, Vec<u8>)>,
    /// The connection id of each handle.
    ids: HashMap<u64, u64>,
}

impl QuicSide {
    /// A socket registered with the edge's poll under the listener's token,
    /// and its endpoint.
    pub(crate) fn new(index: usize, socket: UdpSocket, endpoint: QuicEndpoint) -> QuicSide {
        QuicSide {
            index,
            socket,
            endpoint,
            readable: true,
            writable: true,
            unsent: VecDeque::new(),
            ids: HashMap::new(),
        }
    }
}

/// One HTTP/3 connection: its carrier and what the gateway keeps for it.
/// The connection itself is in its endpoint.
struct QConn {
    side: usize,
    handle: QuicHandle,
    carrier: Box<dyn Carrier>,
    state: ConnState,
    closing: bool,
    /// When it is removed regardless, once shutdown has asked it to close.
    hard_deadline: Option<Nanos>,
    /// The deadline filed in the edge's timers.
    filed: Option<Nanos>,
    queued: bool,
}

/// An edge thread's loop.
struct Edge<A: App> {
    index: usize,
    poll: Poll,
    listeners: Vec<Option<(Protocol, TcpListener)>>,
    gateway: Gateway<EdgeBackend<A>>,
    app: Arc<A>,
    conns: HashMap<u64, Conn>,
    /// The HTTP/3 sockets and endpoints.
    quic: Vec<QuicSide>,
    /// HTTP/3 connections, by id.
    qconns: HashMap<u64, QConn>,
    /// HTTP/3 connections to drive before datagrams are sent.
    qready: Vec<u64>,
    /// Whether a UDP socket may hold more datagrams than were read.
    quic_more: bool,
    /// Working space for datagrams to send.
    tx: Vec<u8>,
    /// Deadlines, by time, then connection.
    timers: BTreeSet<(Nanos, u64)>,
    /// Connections to serve before the loop sleeps again.
    ready: Vec<u64>,
    next_seq: u64,
    shared: Arc<Shared>,
    buf: Vec<u8>,
    reply_buf: Vec<u8>,
    /// The time shutdown gives up waiting, once it has begun.
    draining: Option<Nanos>,
    /// Whether the edge port may hold more outcomes than were delivered.
    more_outcomes: bool,
    /// When accepting may be tried again after the system ran out of
    /// something, such as file descriptors.
    accept_again: Option<Nanos>,
}

/// Runs an edge thread until the server stops.
pub(crate) fn run<A: App>(parts: EdgeParts<A>) {
    let EdgeParts {
        index,
        poll,
        port,
        checks,
        listeners,
        quic,
        shared,
    } = parts;
    let app = port.app().clone();
    let gateway = Gateway::new(EdgeBackend { port }, checks, shared.config.limits.clone());
    let mut edge = Edge {
        index,
        poll,
        listeners,
        gateway,
        app,
        conns: HashMap::new(),
        quic,
        qconns: HashMap::new(),
        qready: Vec::new(),
        quic_more: false,
        tx: Vec::new(),
        timers: BTreeSet::new(),
        ready: Vec::new(),
        next_seq: 0,
        shared,
        buf: vec![0; READ_CHUNK],
        reply_buf: Vec::new(),
        draining: None,
        more_outcomes: false,
        accept_again: None,
    };
    edge.run();
}

impl<A: App> Edge<A> {
    fn now(&self) -> Nanos {
        self.shared.clock.now()
    }

    fn run(&mut self) {
        let mut events = Events::with_capacity(1024);
        loop {
            let now = self.now();
            if self.shared.stop.load(Ordering::SeqCst) && self.draining.is_none() {
                self.begin_drain(now);
            }
            if let Some(deadline) = self.draining {
                self.drain_step(now);
                if self.conns.is_empty() && self.qconns.is_empty() || now >= deadline {
                    break;
                }
            }
            let busy = !self.ready.is_empty()
                || self.more_outcomes
                || !self.qready.is_empty()
                || self.quic_more;
            let wait = if busy {
                Some(Duration::ZERO)
            } else {
                Some(self.wait(now))
            };
            let port = &self.gateway.backend().port;
            let slept = wait != Some(Duration::ZERO) && port.sleep();
            let wait = if slept { wait } else { Some(Duration::ZERO) };
            let polled = self.poll.poll(&mut events, wait);
            if slept {
                self.gateway.backend().port.awake();
            }
            if let Err(e) = polled
                && e.kind() != io::ErrorKind::Interrupted
            {
                break;
            }
            let now = self.now();
            self.gateway.set_time(now, self.shared.clock.wall());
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
                    self.accept(i, now);
                    continue;
                }
                let id = token.0 as u64;
                if let Some(conn) = self.conns.get_mut(&id) {
                    if event.is_readable() || event.is_read_closed() || event.is_error() {
                        conn.readable = true;
                    }
                    if event.is_writable() || event.is_write_closed() || event.is_error() {
                        conn.writable = true;
                    }
                    if !conn.queued {
                        conn.queued = true;
                        self.ready.push(id);
                    }
                }
            }
            if self.accept_again.is_some_and(|at| at <= now) {
                self.accept_again = None;
                for i in 0..self.listeners.len() {
                    self.accept(i, now);
                }
            }
            self.deliver_outcomes(now);
            self.fire_timers(now);
            self.serve_ready(now);
            self.serve_quic(now);
        }
        let now = self.now();
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for id in ids {
            self.drop_conn(id, now);
        }
        // Each peer is told once that its connection is closed.
        let ids: Vec<u64> = self.qconns.keys().copied().collect();
        for id in ids {
            self.remove_quic(id);
        }
        self.send_quic(now);
    }

    /// How long the loop may sleep.
    fn wait(&self, now: Nanos) -> Duration {
        let mut wait = MAX_WAIT;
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
        }
        if self.gateway.backend().port.undropped() > 0 {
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

    /// How many connections the edge holds: TCP connections, and HTTP/3
    /// connections with the handshakes in progress. They share one limit.
    fn held(&self) -> usize {
        let quic: usize = self
            .quic
            .iter()
            .map(|side| side.endpoint.connections())
            .sum();
        self.conns.len() + quic
    }

    fn listener_index(&self, token: Token) -> Option<usize> {
        let i = usize::MAX - 1 - token.0;
        (token.0 < usize::MAX && i < self.listeners.len()).then_some(i)
    }

    fn accept(&mut self, i: usize, now: Nanos) {
        loop {
            let Some((protocol, listener)) = &self.listeners[i] else {
                return;
            };
            let protocol = *protocol;
            let (socket, peer) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::ConnectionAborted => continue,
                Err(_) => {
                    // Out of descriptors or memory: try again shortly rather
                    // than spin.
                    self.accept_again = Some(now + 10_000_000);
                    return;
                }
            };
            if self.held() >= self.shared.config.max_connections {
                drop(socket);
                continue;
            }
            let _ = socket.set_nodelay(true);
            // Checks may trust the port a connection came in on, so a
            // connection whose own address is not known is not taken.
            let Ok(local) = socket.local_addr() else {
                continue;
            };
            self.next_seq += 1;
            let id = ((self.index as u64) << 48) | self.next_seq;
            let tls = protocol == Protocol::Https;
            let info = ConnInfo {
                id,
                peer,
                local,
                transport: if tls { Transport::Tls } else { Transport::Tcp },
                alpn: bytes::Bytes::new(),
                server_name: String::new(),
            };
            let limits = self.shared.config.link;
            let link: Box<dyn ByteLink + Send> = if tls {
                let Some(config) = self.shared.tls_tcp.clone() else {
                    continue;
                };
                match TlsLink::with_limits(config, info, limits) {
                    Ok(link) => Box::new(link),
                    Err(_) => continue,
                }
            } else {
                Box::new(TcpLink::with_limits(info, limits))
            };
            let phase = match protocol {
                Protocol::Http => Phase::Sniff(Vec::new()),
                Protocol::Https => Phase::Handshake,
                _ => Phase::Running(make_carrier(
                    &self.shared,
                    choice_for(protocol),
                    link.info(),
                )),
            };
            let handshake = self.shared.config.handshake_timeout.as_nanos() as u64;
            let mut conn = Conn::new(socket, link, phase, now + handshake);
            if matches!(conn.phase, Phase::Running(_)) {
                conn.hard_deadline = None;
            }
            if self
                .poll
                .registry()
                .register(
                    &mut conn.socket,
                    Token(id as usize),
                    Interest::READABLE | Interest::WRITABLE,
                )
                .is_err()
            {
                continue;
            }
            conn.queued = true;
            self.conns.insert(id, conn);
            self.ready.push(id);
        }
    }

    fn deliver_outcomes(&mut self, now: Nanos) {
        self.more_outcomes = false;
        for _ in 0..OUTCOME_BURST {
            let Some(event) = self.gateway.backend_mut().port.poll() else {
                return;
            };
            let (id, delivery) = delivery(&*self.app, event, &mut self.reply_buf);
            if let Some(q) = self.qconns.get_mut(&id) {
                let Some(out) = to_send(&mut self.gateway, &mut q.state, delivery) else {
                    continue;
                };
                if let Some(conn) = self.quic[q.side].endpoint.conn(q.handle) {
                    q.carrier
                        .deliver(conn, &mut self.gateway.conn(&mut q.state), out, now);
                }
                if !q.queued {
                    q.queued = true;
                    self.qready.push(id);
                }
                continue;
            }
            // Answers for a connection that is gone are dropped: the port has
            // counted them already.
            let Some(conn) = self.conns.get_mut(&id) else {
                continue;
            };
            let Some(out) = to_send(&mut self.gateway, &mut conn.state, delivery) else {
                continue;
            };
            if let Phase::Running(carrier) = &mut conn.phase {
                let mut held = Held {
                    link: &mut *conn.link,
                    events: &mut conn.held,
                };
                carrier.deliver(&mut held, &mut self.gateway.conn(&mut conn.state), out, now);
                if !conn.queued {
                    conn.queued = true;
                    self.ready.push(id);
                }
            }
        }
        self.more_outcomes = true;
    }

    fn fire_timers(&mut self, now: Nanos) {
        while let Some(&(at, id)) = self.timers.first() {
            if at > now {
                break;
            }
            self.timers.pop_first();
            if let Some(conn) = self.conns.get_mut(&id) {
                conn.filed = None;
                if !conn.queued {
                    conn.queued = true;
                    self.ready.push(id);
                }
            } else if let Some(q) = self.qconns.get_mut(&id) {
                q.filed = None;
                if !q.queued {
                    q.queued = true;
                    self.qready.push(id);
                }
            }
        }
    }

    fn serve_ready(&mut self, now: Nanos) {
        let ready = std::mem::take(&mut self.ready);
        for id in ready {
            self.serve(id, now);
        }
    }

    /// Reads, drives and writes one connection.
    fn serve(&mut self, id: u64, now: Nanos) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        conn.queued = false;
        let mut again = false;
        for round in 0..ROUNDS {
            let read = conn.read_socket(&mut self.buf, now);
            // The socket's readiness is reported once. If the link was too
            // full to read and the carrier makes room, the socket is read
            // again in this turn rather than waiting for an event that will
            // not come.
            let paused = conn.link.read_paused();
            if let Phase::Sniff(sniffed) = &conn.phase
                && let Some(choice) = sniff(sniffed, conn.read_eof())
            {
                let Phase::Sniff(sniffed) = std::mem::replace(&mut conn.phase, Phase::Closing)
                else {
                    unreachable!()
                };
                let carrier = make_carrier(&self.shared, choice, conn.link.info());
                conn.link.feed(&sniffed, now);
                if conn.read_eof() {
                    conn.link.feed_eof();
                }
                conn.phase = Phase::Running(carrier);
                conn.hard_deadline = None;
            }
            if matches!(conn.phase, Phase::Handshake) {
                while let Some(event) = conn.link.poll_event() {
                    let decided = match &event {
                        ConnEvent::Connected => Some(true),
                        ConnEvent::Closed { .. } => Some(false),
                        _ => None,
                    };
                    conn.held.push_back(event);
                    match decided {
                        Some(true) => {
                            let info = conn.link.info().clone();
                            *conn.state.info_mut() = info.clone();
                            let choice = alpn_choice(&info.alpn);
                            conn.phase = Phase::Running(make_carrier(&self.shared, choice, &info));
                            conn.hard_deadline = None;
                            break;
                        }
                        Some(false) => {
                            conn.phase = Phase::Closing;
                            break;
                        }
                        None => {}
                    }
                }
            }
            if let Phase::Running(carrier) = &mut conn.phase {
                let mut held = Held {
                    link: &mut *conn.link,
                    events: &mut conn.held,
                };
                carrier.drive(&mut held, &mut self.gateway.conn(&mut conn.state), now);
                if carrier.is_done() && !conn.closing {
                    conn.closing = true;
                    conn.link.close(0, b"");
                    let linger = self.shared.config.linger.as_nanos() as u64;
                    conn.hard_deadline = Some(now + linger);
                }
                conn.carrier_due = carrier.next_timeout();
            }
            let taken = conn.flush();
            let more_input = conn.readable && !conn.read_eof() && !conn.link.read_paused();
            let unpaused = paused && !conn.link.read_paused();
            if !(read || taken > 0 || unpaused) || !more_input && taken == 0 {
                break;
            }
            if round + 1 == ROUNDS {
                again = true;
            }
        }
        if conn.is_over(now) {
            self.drop_conn(id, now);
            return;
        }
        let due = conn.carrier_due.into_iter().chain(conn.hard_deadline).min();
        if (due.is_some_and(|at| at <= now) || again) && !conn.queued {
            conn.queued = true;
            self.ready.push(id);
        }
        if due != conn.filed {
            if let Some(old) = conn.filed.take() {
                self.timers.remove(&(old, id));
            }
            if let Some(at) = due {
                self.timers.insert((at, id));
                conn.filed = Some(at);
            }
        }
    }

    fn drop_conn(&mut self, id: u64, _now: Nanos) {
        let Some(mut conn) = self.conns.remove(&id) else {
            return;
        };
        if let Some(at) = conn.filed.take() {
            self.timers.remove(&(at, id));
        }
        self.gateway.closed(&mut conn.state);
        let _ = self.poll.registry().deregister(&mut conn.socket);
    }

    /// Stops taking connections and asks the idle ones to close.
    fn begin_drain(&mut self, now: Nanos) {
        let grace = self.shared.config.shutdown_grace.as_nanos() as u64;
        self.draining = Some(now + grace);
        for slot in &mut self.listeners {
            if let Some((_, mut listener)) = slot.take() {
                let _ = self.poll.registry().deregister(&mut listener);
            }
        }
    }

    /// Closes every connection that has nothing on its way, and those still
    /// choosing a protocol.
    fn drain_step(&mut self, now: Nanos) {
        let linger = self.shared.config.linger.as_nanos() as u64;
        let mut close = Vec::new();
        for (id, conn) in &self.conns {
            if !conn.closing && conn.state.in_flight() == 0 && conn.flushed() {
                close.push(*id);
            }
        }
        for id in close {
            if let Some(conn) = self.conns.get_mut(&id) {
                conn.closing = true;
                // A protocol that can say it is shutting down says so;
                // otherwise the connection is closed.
                let told = match &mut conn.phase {
                    Phase::Running(carrier) => {
                        let mut held = Held {
                            link: &mut *conn.link,
                            events: &mut conn.held,
                        };
                        carrier.shutdown(&mut held, &mut self.gateway.conn(&mut conn.state), now)
                    }
                    _ => false,
                };
                if !told {
                    conn.link.close(0, b"the server is shutting down");
                }
                conn.hard_deadline = Some(now + linger);
                if !conn.queued {
                    conn.queued = true;
                    self.ready.push(id);
                }
            }
        }
        for (id, q) in &mut self.qconns {
            if q.closing || q.state.in_flight() != 0 {
                continue;
            }
            q.closing = true;
            if let Some(conn) = self.quic[q.side].endpoint.conn(q.handle) {
                let told = q
                    .carrier
                    .shutdown(conn, &mut self.gateway.conn(&mut q.state), now);
                if !told {
                    conn.close(0, b"the server is shutting down");
                }
            }
            q.hard_deadline = Some(now + linger);
            if !q.queued {
                q.queued = true;
                self.qready.push(*id);
            }
        }
    }

    /// Reads the UDP sockets, takes in the new HTTP/3 connections, drives
    /// those with something to do and sends what they wrote.
    fn serve_quic(&mut self, now: Nanos) {
        self.quic_more = false;
        for s in 0..self.quic.len() {
            // What is left of the edge's limit is the room this endpoint
            // has for new clients.
            let room = self
                .shared
                .config
                .max_connections
                .saturating_sub(self.held());
            let side = &mut self.quic[s];
            let held = side.endpoint.connections();
            side.endpoint.set_max_connections(held.saturating_add(room));
            let mut taken = 0;
            while side.readable {
                if taken == DATAGRAM_BURST {
                    self.quic_more = true;
                    break;
                }
                taken += 1;
                match side.socket.recv_from(&mut self.buf) {
                    Ok((n, peer)) => {
                        side.endpoint
                            .handle_datagram(now, peer, None, None, &self.buf[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => side.readable = false,
                    // An error the network reported for an earlier datagram,
                    // or an interruption. QUIC finds out about losses itself.
                    Err(_) => {}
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
                self.next_seq += 1;
                let id = ((self.index as u64) << 48) | self.next_seq;
                conn.set_id(id);
                let info = conn.info().clone();
                let carrier = make_h3_carrier(&self.shared, &info);
                side.ids.insert(handle.raw(), id);
                let q = QConn {
                    side: s,
                    handle,
                    carrier,
                    state: ConnState::new(info),
                    closing: false,
                    hard_deadline: None,
                    filed: None,
                    queued: true,
                };
                self.qconns.insert(id, q);
                self.qready.push(id);
            }
            while let Some(handle) = side.endpoint.poll_ready() {
                let Some(&id) = side.ids.get(&handle.raw()) else {
                    continue;
                };
                if let Some(q) = self.qconns.get_mut(&id)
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
        let Some(q) = self.qconns.get_mut(&id) else {
            return;
        };
        q.queued = false;
        if q.hard_deadline.is_some_and(|at| at <= now) {
            self.remove_quic(id);
            return;
        }
        if let Some(conn) = self.quic[q.side].endpoint.conn(q.handle) {
            q.carrier
                .drive(conn, &mut self.gateway.conn(&mut q.state), now);
        }
        let carrier_due = if q.carrier.is_done() {
            None
        } else {
            q.carrier.next_timeout()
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
        for side in &mut self.quic {
            while side.writable {
                if let Some((peer, data)) = side.unsent.front() {
                    match side.socket.send_to(data, *peer) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => side.writable = false,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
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
                let mut at = 0;
                while at < data.len() {
                    let end = (at + size).min(data.len());
                    match side.socket.send_to(&data[at..end], t.peer) {
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            side.writable = false;
                            for datagram in data[at..].chunks(size) {
                                side.unsent.push_back((t.peer, datagram.to_vec()));
                            }
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        _ => at = end,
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
        let Some(mut q) = self.qconns.remove(&id) else {
            return;
        };
        if let Some(at) = q.filed.take() {
            self.timers.remove(&(at, id));
        }
        let side = &mut self.quic[q.side];
        side.ids.remove(&q.handle.raw());
        side.endpoint.remove(q.handle);
        self.gateway.closed(&mut q.state);
    }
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

/// Makes the carrier for an HTTP/3 connection.
fn make_h3_carrier(shared: &Shared, info: &ConnInfo) -> Box<dyn Carrier> {
    let handler = GatewayHandler::new(
        shared.router.clone(),
        shared.config.web.clone(),
        info.clone(),
    );
    Box::new(H3Carrier::new(handler, shared.config.h3.clone()))
}

/// Makes the carrier for a protocol.
fn make_carrier(shared: &Shared, choice: Choice, info: &ConnInfo) -> Box<dyn Carrier> {
    let handler = || {
        GatewayHandler::new(
            shared.router.clone(),
            shared.config.web.clone(),
            info.clone(),
        )
    };
    match choice {
        Choice::H1 => Box::new(H1Carrier::new(handler(), shared.h1.clone())),
        Choice::H2 => Box::new(H2Carrier::new(handler(), shared.h2.clone())),
        Choice::Native => Box::new(WireCarrier::new(shared.config.wire.clone())),
        Choice::Mqtt => Box::new(MqttCarrier::new(shared.config.mqtt.clone())),
        Choice::Smtp => Box::new(SmtpCarrier::new(shared.config.smtp.clone())),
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
        Protocol::Smtp => Choice::Smtp,
        Protocol::Http | Protocol::Https | Protocol::Http3 => Choice::H1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn the_handshake_chooses_by_alpn() {
        assert_eq!(alpn_choice(b"h2"), Choice::H2);
        assert_eq!(alpn_choice(b"http/1.1"), Choice::H1);
        assert_eq!(alpn_choice(b""), Choice::H1);
        assert_eq!(alpn_choice(b"zr1"), Choice::Native);
    }
}
