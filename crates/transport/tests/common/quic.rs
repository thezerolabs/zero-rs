//! A network in memory for the QUIC tests: endpoints joined by a queue of
//! datagrams and driven the way an event loop drives them, with a clock that
//! moves only when a test says so.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use zero_rs_transport::{
    QuicConfig, QuicConn, QuicEndpoint, QuicHandle, client_config, rustls, server_config,
};
use zr_base::Rng;
use zr_core::Nanos;
use zr_gateway::{ConnEvent, Connection, Read, StreamError, StreamId, StreamKind};

use super::{Receiver, Sender, identity, read_available};

/// One millisecond of the clock the tests pass in.
pub const MS: Nanos = 1_000_000;

/// One second of the clock the tests pass in.
pub const SEC: Nanos = 1_000 * MS;

/// The client endpoint of a [`Net::pair`].
pub const CLIENT: usize = 0;

/// The server endpoint of a [`Net::pair`].
pub const SERVER: usize = 1;

/// How many rounds a test may take to get where it wants to be.
const ROUNDS: usize = 400_000;

/// The TLS settings of a server, and of a client that trusts it.
pub struct Tls {
    /// The server's settings, with early data on.
    pub server: Arc<rustls::ServerConfig>,
    /// A client's settings. They remember the sessions made with them.
    pub client: Arc<rustls::ClientConfig>,
    /// What the client trusts: the server's own certificate.
    pub roots: rustls::RootCertStore,
}

impl Tls {
    /// A new identity for `localhost` that speaks `h3`.
    pub fn new() -> Tls {
        let (chain, key) = identity();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(chain[0].clone()).unwrap();
        Tls {
            server: server_config(chain, key, &[b"h3"], true).unwrap(),
            client: client_config(roots.clone(), &[b"h3"]),
            roots,
        }
    }

    /// Settings for a client that has not met the server yet.
    pub fn new_client(&self) -> Arc<rustls::ClientConfig> {
        client_config(self.roots.clone(), &[b"h3"])
    }
}

/// A datagram on its way.
struct Datagram {
    at: Nanos,
    to: usize,
    from: SocketAddr,
    ecn: Option<u8>,
    data: Vec<u8>,
}

/// Endpoints joined in memory.
///
/// A round does what one turn of an event loop does: it hands over the
/// datagrams that have arrived, fires the timers that are due, lets the
/// carriers work and sends what the endpoints have to send. Between rounds
/// the clock jumps to the next arrival or timer.
pub struct Net {
    /// The endpoints.
    pub ends: Vec<QuicEndpoint>,
    /// The address of each endpoint.
    pub addrs: Vec<SocketAddr>,
    /// The time every endpoint is told.
    pub now: Nanos,
    /// How long a datagram travels.
    pub latency: Nanos,
    wire: VecDeque<Datagram>,
    /// Loses one datagram in so many, as the generator decides.
    pub loss: Option<(Rng, u64)>,
    /// Flips one bit in one datagram in so many, as the generator decides.
    pub damage: Option<(Rng, u64)>,
    /// Loses every datagram.
    pub cut: bool,
    /// Whether drained connections are removed, as an event loop removes
    /// them.
    pub reap: bool,
    /// The connections each endpoint accepted, in the order it did.
    pub accepted: Vec<Vec<QuicHandle>>,
    /// The connections removed from each endpoint after they drained.
    pub gone: Vec<Vec<QuicHandle>>,
    /// How many datagrams did not arrive, or arrived damaged.
    pub lost: usize,
}

impl Net {
    /// A network with no endpoints. The clock starts well away from zero.
    pub fn new() -> Net {
        Net {
            ends: Vec::new(),
            addrs: Vec::new(),
            now: 5 * SEC,
            latency: MS,
            wire: VecDeque::new(),
            loss: None,
            damage: None,
            cut: false,
            reap: true,
            accepted: Vec::new(),
            gone: Vec::new(),
            lost: 0,
        }
    }

    /// A client endpoint, [`CLIENT`], and a server endpoint, [`SERVER`].
    pub fn pair(tls: &Tls, client: QuicConfig, server: QuicConfig) -> Net {
        let mut net = Net::new();
        net.add(QuicEndpoint::new(client, None, [1; 32]).unwrap());
        net.add(QuicEndpoint::new(server, Some(tls.server.clone()), [2; 32]).unwrap());
        net
    }

    /// Adds an endpoint and gives it an address. Returns its index.
    pub fn add(&mut self, mut end: QuicEndpoint) -> usize {
        let index = self.ends.len();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, index as u8 + 1)), 4433);
        end.set_local_addr(addr);
        self.ends.push(end);
        self.addrs.push(addr);
        self.accepted.push(Vec::new());
        self.gone.push(Vec::new());
        index
    }

    /// A connection the test knows the endpoint still holds.
    pub fn conn(&mut self, side: usize, handle: QuicHandle) -> &mut QuicConn {
        self.ends[side]
            .conn(handle)
            .expect("the endpoint holds the connection")
    }

    /// Hands over the datagrams that have arrived and fires the timers that
    /// are due.
    pub fn deliver(&mut self) {
        let mut waiting = VecDeque::with_capacity(self.wire.len());
        while let Some(datagram) = self.wire.pop_front() {
            if datagram.at > self.now {
                waiting.push_back(datagram);
                continue;
            }
            let local = self.addrs[datagram.to].ip();
            self.ends[datagram.to].handle_datagram(
                self.now,
                datagram.from,
                Some(local),
                datagram.ecn,
                &datagram.data,
            );
        }
        self.wire = waiting;
        for end in &mut self.ends {
            if end.next_timeout().is_some_and(|at| at <= self.now) {
                end.handle_timeout(self.now);
            }
        }
    }

    /// Lets `carrier` take every event of every connection of one endpoint
    /// that has any. Connections the endpoint has accepted since the last
    /// call are noted first, and are among them.
    pub fn pump(
        &mut self,
        side: usize,
        mut carrier: impl FnMut(QuicHandle, &mut QuicConn, &ConnEvent),
    ) {
        let end = &mut self.ends[side];
        while let Some(handle) = end.poll_accept() {
            self.accepted[side].push(handle);
        }
        while let Some(handle) = end.poll_ready() {
            let conn = end.conn(handle).expect("a connection with events is held");
            while let Some(event) = conn.poll_event() {
                carrier(handle, conn, &event);
            }
        }
    }

    /// Takes every event that waits at one endpoint.
    pub fn take(&mut self, side: usize) -> Vec<(QuicHandle, ConnEvent)> {
        let mut all = Vec::new();
        self.pump(side, |handle, _, event| all.push((handle, event.clone())));
        all
    }

    /// Sends everything the endpoints have to send and, unless the test
    /// does that itself, removes the connections that have drained.
    pub fn flush(&mut self) {
        for side in 0..self.ends.len() {
            // One buffer collects several transmits before it is emptied,
            // so that the endpoint both starts a buffer and adds to one.
            let mut buf = Vec::new();
            let mut transmits = 0;
            loop {
                transmits += 1;
                assert!(transmits < 100_000, "endpoint {side} never stops sending");
                let kept = buf.clone();
                let Some(transmit) = self.ends[side].poll_transmit(self.now, &mut buf) else {
                    assert_eq!(buf, kept, "the buffer changed though nothing is to be sent");
                    break;
                };
                assert!(transmit.len > 0, "a transmit with no bytes");
                assert_eq!(
                    buf.len(),
                    kept.len() + transmit.len,
                    "bytes that are not described"
                );
                assert_eq!(
                    buf[..kept.len()],
                    kept[..],
                    "bytes of an earlier transmit changed"
                );
                assert!(transmit.ecn.is_none_or(|bits| (1..=3).contains(&bits)));
                let size = transmit.segment_size.unwrap_or(transmit.len);
                assert!(size > 0, "segments of no bytes");
                let datagrams: Vec<Vec<u8>> =
                    buf[kept.len()..].chunks(size).map(<[u8]>::to_vec).collect();
                for data in datagrams {
                    assert!(data.len() <= 1472, "a datagram of {} bytes", data.len());
                    self.send(side, transmit.peer, transmit.ecn, data);
                }
                if buf.len() > 8 * 1024 {
                    buf.clear();
                }
            }
            if self.reap {
                while let Some(handle) = self.ends[side].poll_drained() {
                    assert!(self.ends[side].is_drained(handle));
                    self.ends[side].remove(handle);
                    self.gone[side].push(handle);
                }
            }
        }
    }

    /// Puts one datagram on the wire, which may lose or damage it.
    fn send(&mut self, from: usize, peer: SocketAddr, ecn: Option<u8>, mut data: Vec<u8>) {
        let Some(to) = self.addrs.iter().position(|addr| *addr == peer) else {
            // Nobody lives there.
            self.lost += 1;
            return;
        };
        if self.cut {
            self.lost += 1;
            return;
        }
        if let Some((rng, one_in)) = &mut self.loss
            && rng.chance(1, *one_in)
        {
            self.lost += 1;
            return;
        }
        if let Some((rng, one_in)) = &mut self.damage
            && rng.chance(1, *one_in)
        {
            let bit = rng.below(data.len() as u64 * 8) as usize;
            data[bit / 8] ^= 1 << (bit % 8);
            self.lost += 1;
        }
        let at = self.now + self.latency;
        self.wire.push_back(Datagram {
            at,
            to,
            from: self.addrs[from],
            ecn,
            data,
        });
    }

    /// When the next thing happens by itself: a datagram arrives or a timer
    /// is due.
    pub fn next_wake(&self) -> Option<Nanos> {
        let arrivals = self.wire.iter().map(|datagram| datagram.at);
        let timers = self.ends.iter().filter_map(QuicEndpoint::next_timeout);
        arrivals.chain(timers).min()
    }

    /// Runs rounds until `carriers` says the test is where it wants to be.
    /// `carriers` is called once a round, at the point where an event loop
    /// drives its carriers.
    pub fn run_until(&mut self, what: &str, mut carriers: impl FnMut(&mut Net) -> bool) {
        let mut at_rest = false;
        for _ in 0..ROUNDS {
            self.deliver();
            let done = carriers(self);
            self.flush();
            if done {
                return;
            }
            match self.next_wake() {
                Some(next) => self.now = self.now.max(next),
                // The carriers get one more look at what the last round
                // left behind, such as a connection that was removed.
                None if !at_rest => {}
                None => panic!("nothing more will happen, and no sign of {what}"),
            }
            at_rest = self.next_wake().is_none();
        }
        panic!("still no sign of {what} at {} ns", self.now);
    }

    /// Runs rounds until `time` has passed.
    pub fn run_for(&mut self, time: Nanos, mut carriers: impl FnMut(&mut Net)) {
        let until = self.now + time;
        for _ in 0..ROUNDS {
            self.deliver();
            carriers(self);
            self.flush();
            if self.now >= until {
                return;
            }
            let next = self.next_wake().map_or(until, |at| at.min(until));
            self.now = self.now.max(next);
        }
        panic!("the endpoints never rest");
    }
}

/// A carrier that reads every stream as far as it goes and keeps what it
/// saw.
#[derive(Default)]
pub struct Sink {
    /// Every event, in the order it came.
    pub events: Vec<ConnEvent>,
    /// What was read from each stream.
    pub data: BTreeMap<u64, Vec<u8>>,
    /// The streams that were read to their end.
    pub ended: BTreeSet<u64>,
    /// The streams a read found reset, with the peer's code.
    pub reset: BTreeMap<u64, u64>,
}

impl Sink {
    /// Notes one event and, if it says a stream is readable, reads the
    /// stream dry.
    pub fn on_event(&mut self, conn: &mut QuicConn, event: &ConnEvent) {
        self.events.push(event.clone());
        let ConnEvent::Readable { stream } = event else {
            return;
        };
        let (data, last) = read_available(conn, *stream);
        self.data
            .entry(stream.0)
            .or_default()
            .extend_from_slice(&data);
        match last {
            // A closed connection has no more to give, and says so in an
            // event of its own.
            Ok(Read::Blocked) | Err(StreamError::Closed) => {}
            Ok(Read::End) => {
                assert!(self.ended.insert(stream.0), "stream {stream} ended twice");
            }
            Err(StreamError::Reset(code)) => {
                self.reset.insert(stream.0, code);
            }
            other => panic!("reading stream {stream} gave {other:?}"),
        }
    }

    /// The streams the peer opened, of one kind, in the order they were
    /// announced.
    pub fn opened(&self, kind: StreamKind) -> Vec<u64> {
        let mut ids = Vec::new();
        for event in &self.events {
            if let ConnEvent::Opened {
                stream,
                kind: announced,
            } = event
            {
                assert_eq!(
                    stream.kind(),
                    *announced,
                    "stream {stream} has the other kind"
                );
                if *announced == kind {
                    ids.push(stream.0);
                }
            }
        }
        ids
    }

    /// Checks that the peer's streams were announced before anything else
    /// was said about them, and each only once. `client` says which side
    /// this carrier is on.
    pub fn check_announcements(&self, client: bool) {
        let mut announced = BTreeSet::new();
        for event in &self.events {
            let stream = match event {
                ConnEvent::Opened { stream, .. } => {
                    assert!(
                        announced.insert(stream.0),
                        "stream {stream} was announced twice"
                    );
                    assert_ne!(stream.client_initiated(), client, "our own stream {stream}");
                    continue;
                }
                ConnEvent::Readable { stream }
                | ConnEvent::Writable { stream }
                | ConnEvent::Reset { stream, .. }
                | ConnEvent::Stopped { stream, .. } => *stream,
                ConnEvent::Connected | ConnEvent::Closed { .. } => continue,
            };
            if stream.client_initiated() != client {
                assert!(
                    announced.contains(&stream.0),
                    "{event:?} came before the stream did"
                );
            }
        }
    }
}

/// Connects endpoint `from` to endpoint `to` and runs until the handshake is
/// through on both sides. Returns the connection's handle on each side.
///
/// No other connection of the two endpoints may have events meanwhile.
pub fn connect(
    net: &mut Net,
    client: &Arc<rustls::ClientConfig>,
    from: usize,
    to: usize,
) -> (QuicHandle, QuicHandle) {
    let made = net.ends[from]
        .connect(net.now, client.clone(), net.addrs[to], "localhost")
        .unwrap();
    let before = net.accepted[to].len();
    let mut connected = [false; 2];
    net.run_until("the handshake", |net| {
        for (index, side) in [from, to].into_iter().enumerate() {
            net.pump(side, |_, conn, event| {
                assert_eq!(*event, ConnEvent::Connected);
                assert!(!conn.in_early_data());
                assert!(!connected[index], "the handshake finished twice");
                connected[index] = true;
            });
        }
        connected == [true, true]
    });
    assert_eq!(net.accepted[to].len(), before + 1);
    (made, net.accepted[to][before])
}

/// Connects the client of a [`Net::pair`] to its server.
pub fn establish(net: &mut Net, tls: &Tls) -> (QuicHandle, QuicHandle) {
    connect(net, &tls.client, CLIENT, SERVER)
}

/// A client and a server with the given settings, connected. Returns the
/// TLS settings, the network, and the connection's handle on each side.
pub fn connected(client: QuicConfig, server: QuicConfig) -> (Tls, Net, QuicHandle, QuicHandle) {
    let tls = Tls::new();
    let mut net = Net::pair(&tls, client, server);
    let (made, accepted) = establish(&mut net, &tls);
    (tls, net, made, accepted)
}

/// Runs for a while and checks that no carrier is told anything meanwhile.
pub fn settle(net: &mut Net, time: Nanos) {
    net.run_for(time, |net| {
        for side in 0..net.ends.len() {
            net.pump(side, |_, _, event| {
                panic!("endpoint {side} was told {event:?}")
            });
        }
    });
}

/// What an [`exchange`] took.
pub struct Exchange {
    /// The stream it used.
    pub stream: StreamId,
    /// How many times the client's and the server's writes were cut short.
    pub stalls: [usize; 2],
    /// How many times the client and the server were told to read.
    pub wakeups: [usize; 2],
}

/// Sends `up` from the client to the server and `down` the other way on one
/// new two-way stream, and checks that both arrive whole. Each side reads
/// only when an event says it can and writes on only when an event says so.
pub fn exchange(
    net: &mut Net,
    client: QuicHandle,
    server: QuicHandle,
    up: &[u8],
    down: &[u8],
) -> Exchange {
    let stream = net.conn(CLIENT, client).open(StreamKind::Bi).unwrap();
    let mut up_sender = Sender::new(stream, up.to_vec(), true);
    let mut down_sender = Sender::new(stream, down.to_vec(), true);
    let mut up_receiver = Receiver::new(stream);
    let mut down_receiver = Receiver::new(stream);
    let mut announced = false;
    up_sender.pump(net.conn(CLIENT, client));
    net.run_until("both transfers", |net| {
        net.pump(CLIENT, |handle, conn, event| {
            if handle == client {
                up_sender.on_event(conn, event);
                down_receiver.on_event(conn, event);
            }
        });
        net.pump(SERVER, |handle, conn, event| {
            if handle != server {
                return;
            }
            // The server answers once it has heard of the stream.
            announced |= *event
                == ConnEvent::Opened {
                    stream,
                    kind: StreamKind::Bi,
                };
            if announced {
                down_sender.on_event(conn, event);
            }
            up_receiver.on_event(conn, event);
        });
        up_receiver.ended && down_receiver.ended
    });
    assert!(up_sender.done() && down_sender.done());
    assert!(
        up_receiver.data == up,
        "what the server read is not what the client wrote"
    );
    assert!(
        down_receiver.data == down,
        "what the client read is not what the server wrote"
    );
    Exchange {
        stream,
        stalls: [up_sender.stalls, down_sender.stalls],
        wakeups: [down_receiver.wakeups, up_receiver.wakeups],
    }
}
