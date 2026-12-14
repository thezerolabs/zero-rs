//! What QUIC holds for HTTP/3 connections stays within the memory budget.
//!
//! A client in another process opens many connections and on each sends
//! stream data the server cannot deliver: everything on a stream but its
//! first byte, which never comes. The protocol library keeps what arrived
//! behind the gap until the connection or the stream ends. The server's
//! memory, measured while the connections hold it, stays under the bound
//! docs/SIZING.md gives for the default QUIC settings.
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
use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::insecure_client_config;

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

/// Starts a server with the default settings but a budget of [`BUDGET`],
/// has `count` clients do as `shape` says, and checks that the process
/// grew by no more than the budget and [`SLACK`] while they held what
/// they sent.
fn held_within_the_budget(count: usize, shape: &str) {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, "127.0.0.1:0".parse().unwrap())
        .configure(|c| c.memory_budget = BUDGET)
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

#[test]
fn connections_that_fill_their_windows_behind_a_gap_stay_within_the_budget() {
    held_within_the_budget(48, "fill");
}

#[test]
fn streams_that_hold_data_in_small_pieces_behind_a_gap_stay_within_the_budget() {
    held_within_the_budget(1, "pieces 128 1500");
}
