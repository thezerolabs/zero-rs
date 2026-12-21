//! What QUIC holds for HTTP/3 connections stays within the memory budget.
//!
//! A client in another process opens many connections and on each sends
//! stream data the server cannot deliver: everything on a stream but its
//! first byte, which never comes. The protocol library keeps what arrived
//! behind the gap until the connection or the stream ends. Or it sends
//! handshake data the same way, a byte at a time in small packets that
//! share their datagrams with others. The server's memory, measured while
//! the connections hold it, stays under the bound docs/SIZING.md gives for
//! the default QUIC settings.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::congestion::{Controller, ControllerFactory};
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{
    ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    Event, TransportConfig,
};
use zero_rs_server::{Protocol, Server, ServerConfig, TlsSettings};
use zr_gateway::Budget;
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::{QuicEndpoint, insecure_client_config, server_config};

/// Set in the client's process: the server's address, how many
/// connections it opens and what it sends on each.
const CLIENT: &str = "ZR_QUIC_MEMORY_CLIENT";

/// A congestion window too large to hold anything back, so that a client
/// that never reads the server's acknowledgements still sends all the
/// flow control lets it. With no acknowledgements read, the byte it
/// dropped is never found lost and never sent again.
struct Open;

impl Controller for Open {
    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}
    fn on_mtu_update(&mut self, _: u16) {}
    fn window(&self) -> u64 {
        1 << 40
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Open)
    }
    fn initial_window(&self) -> u64 {
        1 << 40
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

impl ControllerFactory for Open {
    fn build(self: Arc<Self>, _: Instant, _: u16) -> Box<dyn Controller> {
        Box::new(Open)
    }
}

/// One client connection, driven by hand.
struct Raw {
    socket: UdpSocket,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    conn: Connection,
    buf: Vec<u8>,
    /// Datagrams sent since the server last sent one.
    ahead: usize,
}

impl Raw {
    /// Connects, or gives up after a few seconds.
    fn connect(server: SocketAddr) -> Option<Raw> {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);
        let crypto = QuicClientConfig::try_from(insecure_client_config(&[b"h3"])).unwrap();
        let mut config = ClientConfig::new(Arc::new(crypto));
        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(Open));
        transport.send_window(64 << 20);
        config.transport_config(Arc::new(transport));
        let (handle, conn) = endpoint
            .connect(Instant::now(), config, server, "localhost")
            .unwrap();
        let mut raw = Raw {
            socket,
            endpoint,
            handle,
            conn,
            buf: vec![0; 65_536],
            ahead: 0,
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut connected = None;
        while Instant::now() < deadline {
            raw.send(true);
            raw.receive();
            while let Some(event) = raw.conn.poll() {
                match event {
                    Event::Connected => connected = Some(Instant::now()),
                    Event::ConnectionLost { .. } => return None,
                    _ => {}
                }
            }
            // Once connected, the client's last handshake message has to
            // reach the server and be acknowledged before anything is
            // dropped on purpose.
            if connected.is_some_and(|at| at.elapsed() > Duration::from_millis(50)) {
                return Some(raw);
            }
            let now = Instant::now();
            if raw.conn.poll_timeout().is_some_and(|due| due <= now) {
                raw.conn.handle_timeout(now);
            }
        }
        None
    }

    /// Sends, or with `keep` false drops, every datagram the connection
    /// has ready.
    fn send(&mut self, keep: bool) -> usize {
        let mut sent = 0;
        let mut out = Vec::with_capacity(1500);
        loop {
            out.clear();
            let Some(transmit) = self.conn.poll_transmit(Instant::now(), 1, &mut out) else {
                break;
            };
            if keep {
                let _ = self
                    .socket
                    .send_to(&out[..transmit.size], transmit.destination);
                self.pace();
            }
            sent += 1;
        }
        sent
    }

    /// Keeps the client from sending faster than the server reads, which
    /// would only fill the socket's buffer and lose datagrams: every 64
    /// datagrams it waits until the server has sent something back, its
    /// acknowledgements, or a few milliseconds have passed. What the
    /// server sends is not read.
    fn pace(&mut self) {
        self.ahead += 1;
        if self.ahead < 64 {
            return;
        }
        let until = Instant::now() + Duration::from_millis(2);
        while Instant::now() < until {
            if self.socket.recv_from(&mut self.buf).is_ok() {
                while self.socket.recv_from(&mut self.buf).is_ok() {}
                break;
            }
        }
        self.ahead = 0;
    }

    /// Takes in what the server sent, during the handshake.
    fn receive(&mut self) {
        while let Ok((n, from)) = self.socket.recv_from(&mut self.buf) {
            let mut response = Vec::new();
            let event = self.endpoint.handle(
                Instant::now(),
                from,
                None,
                None,
                BytesMut::from(&self.buf[..n]),
                &mut response,
            );
            if let Some(DatagramEvent::ConnectionEvent(_, event)) = event {
                self.conn.handle_event(event);
            }
            while let Some(event) = self.conn.poll_endpoint_events() {
                if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                    self.conn.handle_event(event);
                }
            }
        }
    }

    /// Opens up to `streams` streams, drops each one's first byte, and
    /// sends the rest: up to `len` bytes on each in writes of `piece`,
    /// until the stream's flow control stops it. Stops when the
    /// connection's flow control or the stream limit does. Returns how many
    /// bytes went behind gaps.
    fn gaps(&mut self, dir: Dir, streams: usize, len: usize, piece: usize) -> usize {
        let mut behind = 0;
        let data = vec![1u8; piece];
        for _ in 0..streams {
            let Some(id) = self.conn.streams().open(dir) else {
                break;
            };
            // Nothing but the stream's first byte goes in what is dropped.
            self.send(true);
            if self.conn.send_stream(id).write(&[0]).is_err() {
                break;
            }
            self.send(false);
            let mut sent = 0;
            while sent < len {
                match self
                    .conn
                    .send_stream(id)
                    .write(&data[..piece.min(len - sent)])
                {
                    Ok(n) if n > 0 => {
                        sent += n;
                        self.send(true);
                    }
                    _ => break,
                }
            }
            behind += sent;
            if sent == 0 {
                // The connection has no more room.
                break;
            }
        }
        behind
    }

    /// Opens up to `streams` streams and on each sends `pieces` non-adjacent
    /// 1-byte frames (dropping every even byte so adjacent coalescing cannot
    /// collapse the gap entries). Returns how many out-of-order bytes were
    /// sent.
    fn stride_two_gaps(&mut self, dir: Dir, streams: usize, pieces: usize) -> usize {
        let mut behind = 0;
        for _ in 0..streams {
            let Some(id) = self.conn.streams().open(dir) else {
                break;
            };
            let mut sent = 0;
            for _ in 0..pieces {
                self.send(true);
                if self.conn.send_stream(id).write(&[0]).is_err() {
                    break;
                }
                self.send(false);
                match self.conn.send_stream(id).write(&[1]) {
                    Ok(1) => {
                        sent += 1;
                        self.send(true);
                    }
                    _ => break,
                }
            }
            behind += sent;
            if sent == 0 {
                break;
            }
        }
        behind
    }
}

/// A client whose packets are written by hand, since the protocol
/// library's own cannot be made to send its handshake data in pieces. It
/// starts a connection with an Initial packet that has no handshake data,
/// then sends handshake data from the second byte on, a byte to a packet,
/// so that all of it waits behind the first. Each of those packets shares
/// its datagram with packets the server cannot read.
struct Crafted {
    socket: UdpSocket,
    server: SocketAddr,
    keys: rustls::quic::DirectionalKeys,
    version: u32,
    dcid: [u8; 8],
    scid: [u8; 8],
    number: u64,
    ahead: usize,
    buf: Vec<u8>,
}

impl Crafted {
    /// A client of QUIC `version`, one whose Initial packets are protected
    /// as those of version 1 are.
    fn new(server: SocketAddr, n: u64, version: u32) -> Crafted {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(1)))
            .unwrap();
        let unique = (u64::from(std::process::id()) << 32) | n;
        let dcid = unique.to_be_bytes();
        let scid = (!unique).to_be_bytes();
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|suite| suite.quic_suite())
            .unwrap();
        let keys = suite
            .keys(&dcid, rustls::Side::Client, rustls::quic::Version::V1)
            .local;
        Crafted {
            socket,
            server,
            keys,
            version,
            dcid,
            scid,
            number: 0,
            ahead: 0,
            buf: vec![0; 65_536],
        }
    }

    /// Appends the header of a long header packet of `kind` (0 Initial,
    /// 1 0-RTT, 2 Handshake) whose packet number and payload take `len`
    /// bytes.
    fn header(&self, kind: u8, len: usize, out: &mut Vec<u8>) {
        // A long header, the fixed bit, and a packet number of four bytes.
        out.push(0xc3 | (kind << 4));
        out.extend_from_slice(&self.version.to_be_bytes());
        out.push(8);
        out.extend_from_slice(&self.dcid);
        out.push(8);
        out.extend_from_slice(&self.scid);
        if kind == 0 {
            // No token.
            out.push(0);
        }
        out.extend_from_slice(&(0x4000 | len as u16).to_be_bytes());
    }

    /// Appends an Initial packet with `frames`, protected as the client's.
    fn initial(&mut self, frames: &[u8], out: &mut Vec<u8>) {
        let start = out.len();
        self.header(0, 4 + frames.len() + 16, out);
        let at = out.len();
        out.extend_from_slice(&(self.number as u32).to_be_bytes());
        let payload = out.len();
        out.extend_from_slice(frames);
        let (head, body) = out.split_at_mut(payload);
        let tag = self
            .keys
            .packet
            .encrypt_in_place(self.number, &head[start..], body)
            .unwrap();
        out.extend_from_slice(tag.as_ref());
        let sample = out[at + 4..at + 20].to_vec();
        let (head, number) = out.split_at_mut(at);
        self.keys
            .header
            .encrypt_in_place(&sample, &mut head[start], &mut number[..4])
            .unwrap();
        self.number += 1;
    }

    /// Fills `out` up to `len` bytes with 0-RTT and Handshake packets the
    /// server has no keys for, of about 100 bytes each.
    fn fill(&self, len: usize, out: &mut Vec<u8>) {
        let mut kind = 1;
        while out.len() < len {
            let left = len - out.len();
            let size = if left >= 200 { 100 } else { left };
            let start = out.len();
            self.header(kind, 0, out);
            let header = out.len() - start;
            let body = size - header;
            out.truncate(out.len() - 2);
            out.extend_from_slice(&(0x4000 | body as u16).to_be_bytes());
            out.resize(start + size, 0x5a);
            kind = 3 - kind;
        }
    }

    fn send(&mut self, datagram: &[u8]) {
        let _ = self.socket.send_to(datagram, self.server);
        // As `Raw::pace` does: what the server sends back is not read.
        self.ahead += 1;
        if self.ahead < 64 {
            return;
        }
        let until = Instant::now() + Duration::from_millis(2);
        while Instant::now() < until {
            if self.socket.recv_from(&mut self.buf).is_ok() {
                while self.socket.recv_from(&mut self.buf).is_ok() {}
                break;
            }
        }
        self.ahead = 0;
    }

    /// Starts the connection, then sends `pieces` bytes of handshake data
    /// behind a gap, each in a datagram of `LONGEST` bytes.
    fn pieces(&mut self, pieces: usize) -> usize {
        const LONGEST: usize = zr_transport::LONGEST_DATAGRAM as usize;
        let mut datagram = Vec::with_capacity(LONGEST);
        // A PING: the connection starts with no handshake data.
        self.initial(&[0x01], &mut datagram);
        self.fill(1200, &mut datagram);
        self.send(&datagram);
        std::thread::sleep(Duration::from_millis(5));
        for offset in 1..=pieces {
            datagram.clear();
            // A CRYPTO frame of one byte at `offset`.
            let at = 0x4000 | offset as u16;
            let [high, low] = at.to_be_bytes();
            self.initial(&[0x06, high, low, 0x01, 0x16], &mut datagram);
            self.fill(LONGEST, &mut datagram);
            self.send(&datagram);
        }
        pieces
    }
}

/// The client's side: opens the connections, prints how many it got and
/// how much it sent behind gaps, and keeps them until it is killed.
fn client(spec: &str) {
    let mut parts = spec.split(' ');
    let server: SocketAddr = parts.next().unwrap().parse().unwrap();
    let count: usize = parts.next().unwrap().parse().unwrap();
    let shape = parts.next().unwrap().to_string();
    let rest: Vec<usize> = parts.map(|p| p.parse().unwrap()).collect();
    let mut conns = Vec::new();
    let (mut refused, mut behind) = (0, 0);
    if shape == "handshake" {
        let mut crafted = Vec::new();
        // The version is the second number, 1 if it is not given.
        let version = rest.get(1).map_or(1, |&version| version as u32);
        for n in 0..count {
            let mut client = Crafted::new(server, n as u64, version);
            behind += client.pieces(rest[0]);
            crafted.push(client);
        }
        println!("ready {} 0 {behind}", crafted.len());
        std::thread::sleep(Duration::from_secs(60));
        return;
    }
    for _ in 0..count {
        let Some(mut raw) = Raw::connect(server) else {
            refused += 1;
            continue;
        };
        behind += match shape.as_str() {
            // As much as each stream and the connection let through.
            "fill" => {
                raw.gaps(Dir::Bi, usize::MAX, 16 << 20, 16 << 10)
                    + raw.gaps(Dir::Uni, usize::MAX, 16 << 20, 16 << 10)
            }
            // A byte to a datagram, on up to `rest[0]` streams, `rest[1]`
            // bytes on each.
            "pieces" => raw.gaps(Dir::Bi, rest[0], rest[1], 1),
            // Non-adjacent 1-byte frames (stride 2), on up to `rest[0]`
            // streams, `rest[1]` gaps on each.
            "gaps" => raw.stride_two_gaps(Dir::Bi, rest[0], rest[1]),
            other => panic!("{other}"),
        };
        conns.push(raw);
    }
    println!("ready {} {refused} {behind}", conns.len());
    std::thread::sleep(Duration::from_secs(60));
}

/// The client's process: a test that does nothing unless run as one.
#[test]
fn client_process() {
    if let Ok(spec) = std::env::var(CLIENT) {
        client(&spec);
    }
}

/// The client's process, killed when the test is over, however it ends.
struct Attacker(Child);

impl Drop for Attacker {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Runs the client in another process and waits until it has sent all it
/// was asked to. Returns it with what it printed.
fn spawn(server: SocketAddr, count: usize, shape: &str) -> (Attacker, String) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "client_process", "--nocapture"])
        .env(CLIENT, format!("{server} {count} {shape}"))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let attacker = Attacker(child);
    let ready = BufReader::new(stdout)
        .lines()
        .find_map(|line| line.ok().filter(|l| l.starts_with("ready ")))
        .expect("the client says it is ready");
    (attacker, ready)
}

/// Datagrams the system dropped for want of room in the buffers of the
/// UDP sockets bound to `port`.
fn drops(port: u16) -> u64 {
    let table = std::fs::read_to_string("/proc/net/udp").unwrap();
    let local = format!(":{port:04X}");
    table
        .lines()
        .skip(1)
        .filter(|l| {
            l.split_whitespace()
                .nth(1)
                .is_some_and(|a| a.ends_with(&local))
        })
        .filter_map(|l| l.split_whitespace().last()?.parse::<u64>().ok())
        .sum()
}

/// This process's resident memory, in bytes.
fn resident() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
    let kib: usize = line.split_whitespace().nth(1).unwrap().parse().unwrap();
    kib * 1024
}

/// The budget of these tests: small, so that what the defaults would let
/// QUIC hold beside it is far more.
const BUDGET: usize = 16 << 20;

/// What the process may grow by beside the budget: what the edge keeps for
/// each connection beside what QUIC holds, and the allocator's own.
const SLACK: usize = 8 << 20;

/// Starts a server with the default settings, a budget of [`BUDGET`], and a
/// QUIC cap of `quic_cap`, has `count` clients do as `shape` says, and checks
/// that the process grew by no more than the budget and [`SLACK`] while they
/// held what they sent.
fn held_within_the_budget_in(count: usize, shape: &str, quic_cap: usize) {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, "127.0.0.1:0".parse().unwrap())
        .configure(|c| {
            c.memory_budget = BUDGET;
            c.quic_memory = Some(quic_cap);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();

    // The most the process holds, from before the clients start until
    // they have held what they sent for a while.
    let before = resident();
    let done = Arc::new(AtomicBool::new(false));
    let sampler = {
        let done = done.clone();
        std::thread::spawn(move || {
            let mut most = 0;
            while !done.load(Ordering::Relaxed) {
                most = most.max(resident());
                std::thread::sleep(Duration::from_millis(10));
            }
            most
        })
    };
    let (attacker, ready) = spawn(addr, count, shape);
    std::thread::sleep(Duration::from_secs(2));
    done.store(true, Ordering::Relaxed);
    let grew = sampler.join().unwrap().saturating_sub(before);
    let report = format!(
        "{count} clients, {shape}: {ready}; the process grew by {grew} bytes; \
         {} held, {:?} refused; {} datagrams dropped",
        server.memory_held(),
        server.memory_refused(),
        drops(addr.port())
    );
    eprintln!("{report}");
    assert!(grew <= BUDGET + SLACK, "{report}");
    assert!(server.memory_held() <= BUDGET, "{report}");
    // What the budget had no room for was refused, not taken in.
    let refused = server.memory_refused();
    assert!(refused.full + refused.share > 0, "{report}");

    drop(attacker);
    server.shutdown();
    runtime.shutdown();
}

fn held_within_the_budget(count: usize, shape: &str) {
    held_within_the_budget_in(count, shape, BUDGET);
}

#[test]
fn connections_that_fill_their_windows_behind_a_gap_stay_within_the_budget() {
    held_within_the_budget(48, "fill");
}

#[test]
fn streams_that_hold_data_in_small_pieces_behind_a_gap_stay_within_the_budget() {
    // Non-adjacent stride-2 gaps cannot be coalesced, so gap metadata
    // charging drives refusal within the budget.
    held_within_the_budget(4, "gaps 128 1024");
}

#[test]
fn handshake_data_in_small_packets_that_share_datagrams_stays_within_the_budget() {
    // Cap QUIC at 8 MiB so 16 clients (below `retry_above = 16`) sending
    // 2,000 gapped CRYPTO frames exceed the cap and trigger refusal.
    held_within_the_budget_in(16, "handshake 2000", 8 << 20);
}

#[test]
fn handshake_data_of_the_last_draft_version_in_small_packets_that_share_datagrams_stays_within_the_budget()
 {
    // QUIC draft 34, which the protocol library still speaks.
    held_within_the_budget_in(16, &format!("handshake 2000 {}", 0xff00_0022_u32), 8 << 20);
}

#[test]
fn dynamic_buffered_bytes_trip_quic_memory_refusal() {
    // With 64 KiB connection + 1 KiB stream base charges, 12 idle clients
    // fit far below 2 MiB; filling their 256 KiB receive windows behind a gap
    // trips dynamic charging refusal.
    held_within_the_budget_in(12, "fill", 2 << 20);
}

#[test]
fn five_thousand_idle_and_single_stream_clients_fit_in_default_quic_memory() {
    use zr_gateway::{Connection as _, StreamKind};

    let defaults = ServerConfig::default();
    let quic_part = defaults.quic_part();
    assert_eq!(quic_part, 384 << 20);
    let quic_cfg = zr_transport::QuicConfig {
        retry_above: None,
        ..defaults.quic
    };
    assert_eq!(quic_cfg.connection_memory(), 64 << 10);
    assert_eq!(quic_cfg.stream_memory(), 1 << 10);

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let chain = vec![cert.cert.der().clone()];
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());
    let server_tls = server_config(chain, key, &[b"h3"], false).unwrap();
    let client_tls = insecure_client_config(&[b"h3"]);

    let budget = Budget::with_reserve(defaults.memory_budget, defaults.reserve()).share(quic_part);
    let mut server = QuicEndpoint::new(quic_cfg.clone(), Some(server_tls), [1; 32]).unwrap();
    server.set_budget(budget.clone(), 0x10b);
    let server_addr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    server.set_local_addr(server_addr);
    let mut client = QuicEndpoint::new(quic_cfg.clone(), None, [2; 32]).unwrap();

    const CLIENTS: usize = 5_000;
    let mut now = 1_000_000_000u64;
    let mut buf = Vec::new();
    for i in 0..CLIENTS {
        let from: SocketAddr =
            SocketAddr::from(([10, 0, (i >> 8) as u8, (i & 0xff) as u8], 40_000));
        let ch = client
            .connect(now, client_tls.clone(), server_addr, "localhost")
            .unwrap();
        let mut s_handles = Vec::new();
        for _ in 0..8 {
            while let Some(tx) = client.poll_transmit(now, &mut buf) {
                let data = buf[buf.len() - tx.len..].to_vec();
                buf.clear();
                let chunk = tx.segment_size.unwrap_or(data.len()).max(1);
                for dgram in data.chunks(chunk) {
                    server.handle_datagram(now, from, Some(server_addr.ip()), tx.ecn, dgram);
                }
            }
            while let Some(h) = server.poll_accept() {
                s_handles.push(h);
            }
            while let Some(tx) = server.poll_transmit(now, &mut buf) {
                let data = buf[buf.len() - tx.len..].to_vec();
                buf.clear();
                let chunk = tx.segment_size.unwrap_or(data.len()).max(1);
                for dgram in data.chunks(chunk) {
                    client.handle_datagram(now, server_addr, None, tx.ecn, dgram);
                }
            }
            while let Some(h) = client.poll_ready() {
                if let Some(c) = client.conn(h) {
                    while c.poll_event().is_some() {}
                }
            }
            while let Some(h) = server.poll_ready() {
                if let Some(s) = server.conn(h) {
                    while s.poll_event().is_some() {}
                }
            }
            now += 1_000;
        }
        // Open 3 uni (HTTP/3 control/QPACK) + 1 bi stream per client.
        if let Some(c) = client.conn(ch) {
            for _ in 0..3 {
                let s = c.open(StreamKind::Uni).unwrap();
                let _ = c.write(s, &[0x00]);
            }
            let b = c.open(StreamKind::Bi).unwrap();
            let _ = c.write(b, &[0x01]);
        }
        while let Some(tx) = client.poll_transmit(now, &mut buf) {
            let data = buf[buf.len() - tx.len..].to_vec();
            buf.clear();
            let chunk = tx.segment_size.unwrap_or(data.len()).max(1);
            for dgram in data.chunks(chunk) {
                server.handle_datagram(now, from, Some(server_addr.ip()), tx.ecn, dgram);
            }
        }
        while let Some(h) = server.poll_ready() {
            if let Some(s) = server.conn(h) {
                while s.poll_event().is_some() {}
            }
        }
        client.remove(ch);
        while client.poll_transmit(now, &mut buf).is_some() {
            buf.clear();
        }
        let _ = s_handles;
    }
    assert_eq!(server.connections(), CLIENTS);
    assert_eq!(budget.refused().full, 0);
    assert_eq!(
        budget.used(),
        CLIENTS * (quic_cfg.connection_memory() + 4 * quic_cfg.stream_memory())
    );
}
