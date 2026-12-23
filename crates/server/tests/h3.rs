//! HTTP/3 end to end: a QUIC client on a real UDP socket, talking to the
//! server.

use std::collections::{HashMap, HashSet};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use zero_rs_server::{
    Check, CheckCtx, Checks, Protocol, Server, ServerConfig, Slot, TlsSettings, Verdict,
};
use zr_gateway::{CloseReason, ConnEvent, ConnInfo, Connection, Read, Reply, StreamId, StreamKind};
use zr_h3::error::{H3_EXCESSIVE_LOAD, H3_NO_ERROR, H3_REQUEST_CANCELLED};
use zr_h3::{frame, qpack, varint};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::rustls::ClientConfig;
use zr_transport::{QuicConfig, QuicEndpoint, QuicHandle, insecure_client_config};
use zr_web::OriginPolicy;

fn runtime(partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(partitions)
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn h3_server(runtime: &Runtime<Ledger>) -> Server {
    Server::builder(runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .start()
        .unwrap()
}

/// The most the head of a request kept while its body arrives is charged
/// in these tests, beside the body.
const HEAD: usize = 1024;

/// What QUIC is charged, with the server's default settings, for `conns`
/// connections whose clients have `streams` streams open between them.
fn quic(conns: usize, streams: usize) -> usize {
    let quic = ServerConfig::default().quic;
    conns * quic.connection_memory() + streams * quic.stream_memory()
}

/// Room in the budgets of these tests for what QUIC is charged, beside
/// what they are about.
const QUIC_ROOM: usize = 16 << 20;

/// Whether `held` is what `n` requests hold while their bodies arrive:
/// `part` bytes of body each, and the head of each.
fn parts_held(held: usize, n: usize, part: usize) -> bool {
    held >= n * part && held < n * (part + HEAD)
}

/// One response.
#[derive(Debug, Default)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// A small HTTP/3 client: QPACK with the static table only, one control
/// stream, requests on two-way streams.
struct H3 {
    socket: UdpSocket,
    endpoint: QuicEndpoint,
    handle: QuicHandle,
    start: Instant,
    connected: bool,
    closed: Option<CloseReason>,
    /// What arrived on each stream, unparsed.
    raw: HashMap<u64, Vec<u8>>,
    /// The streams the server finished.
    ended: HashSet<u64>,
    /// Whether the test expects the server to reset streams. Where it does
    /// not, a reset fails the test.
    resets_expected: bool,
    /// The streams the server reset, with the codes it gave.
    resets: HashMap<u64, u64>,
    /// The streams whose data is left unread, so that the server is given
    /// no more room on them than it had.
    unread: HashSet<u64>,
    buf: Vec<u8>,
}

impl H3 {
    fn connect(server: SocketAddr) -> H3 {
        match H3::try_connect(server) {
            Ok(h3) => h3,
            Err(reason) => panic!("closed waiting for the handshake: {reason:?}"),
        }
    }

    /// Connects, or says why the connection closed before the handshake
    /// was through.
    fn try_connect(server: SocketAddr) -> Result<H3, CloseReason> {
        H3::begin(server, insecure_client_config(&[b"h3"])).established()
    }

    /// A client that has sent nothing yet. `client` is its TLS
    /// configuration: one that was used for an earlier visit remembers the
    /// ticket the server gave then.
    fn begin(server: SocketAddr, client: Arc<ClientConfig>) -> H3 {
        let socket = UdpSocket::bind(local()).unwrap();
        let mut endpoint = QuicEndpoint::new(QuicConfig::default(), None, [7; 32]).unwrap();
        endpoint.set_local_addr(socket.local_addr().unwrap());
        let handle = endpoint.connect(0, client, server, "localhost").unwrap();
        H3 {
            socket,
            endpoint,
            handle,
            start: Instant::now(),
            connected: false,
            closed: None,
            raw: HashMap::new(),
            ended: HashSet::new(),
            resets_expected: false,
            resets: HashMap::new(),
            unread: HashSet::new(),
            buf: vec![0; 65_536],
        }
    }

    /// Waits for the handshake and opens the control stream, or says why
    /// the connection closed first.
    fn established(self) -> Result<H3, CloseReason> {
        let mut h3 = self;
        h3.until("the handshake", |h3| h3.connected || h3.closed.is_some());
        if let Some(reason) = h3.closed.take() {
            return Err(reason);
        }
        // The control stream, with empty settings: no dynamic table.
        let conn = h3.conn();
        let control = conn.open(StreamKind::Uni).unwrap();
        let mut out = Vec::new();
        varint::encode(frame::stream_type::CONTROL, &mut out);
        frame::encode_frame(frame::SETTINGS, &[], &mut out);
        h3.write_all(control, &out);
        Ok(h3)
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }

    /// Moves to a new socket, with another port, as a client behind a NAT
    /// does when the NAT gives it another port. The connection stays.
    fn rebind(&mut self) {
        let socket = UdpSocket::bind(local()).unwrap();
        self.endpoint.set_local_addr(socket.local_addr().unwrap());
        self.socket = socket;
    }

    fn conn(&mut self) -> &mut dyn Connection {
        self.endpoint
            .conn(self.handle)
            .expect("the connection is gone")
    }

    /// One round: send what is to be sent, wait a little for a datagram,
    /// fire the timers and take the connection's events.
    fn step(&mut self) {
        let now = self.now();
        loop {
            let mut tx = Vec::new();
            let Some(t) = self.endpoint.poll_transmit(now, &mut tx) else {
                break;
            };
            let data = &tx[tx.len() - t.len..];
            for datagram in data.chunks(t.segment_size.unwrap_or(t.len).max(1)) {
                self.socket.send_to(datagram, t.peer).unwrap();
            }
        }
        let wait = self
            .endpoint
            .next_timeout()
            .map_or(20_000_000, |at| at.saturating_sub(now))
            .clamp(1_000_000, 20_000_000);
        self.socket
            .set_read_timeout(Some(Duration::from_nanos(wait)))
            .unwrap();
        if let Ok((n, peer)) = self.socket.recv_from(&mut self.buf) {
            let now = self.now();
            self.endpoint
                .handle_datagram(now, peer, None, None, &self.buf[..n]);
        }
        let now = self.now();
        if self.endpoint.next_timeout().is_some_and(|at| at <= now) {
            self.endpoint.handle_timeout(now);
        }
        while self.endpoint.poll_ready().is_some() {}
        let Some(conn) = self.endpoint.conn(self.handle) else {
            self.closed.get_or_insert(CloseReason::Local);
            return;
        };
        let mut chunk = [0u8; 16 * 1024];
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Connected => self.connected = true,
                ConnEvent::Readable { stream } if self.unread.contains(&stream.0) => {}
                ConnEvent::Readable { stream } => loop {
                    match conn.read(stream, &mut chunk) {
                        Ok(Read::Data(n)) => self
                            .raw
                            .entry(stream.0)
                            .or_default()
                            .extend_from_slice(&chunk[..n]),
                        Ok(Read::End) => {
                            self.ended.insert(stream.0);
                            break;
                        }
                        Ok(Read::Blocked) | Err(_) => break,
                    }
                },
                ConnEvent::Reset { stream, code } => {
                    assert!(
                        self.resets_expected,
                        "the server reset stream {} with {code:#x}",
                        stream.0
                    );
                    self.resets.insert(stream.0, code);
                }
                ConnEvent::Closed { reason } => self.closed = Some(reason),
                _ => {}
            }
        }
    }

    /// Steps until `done` holds, for ten seconds at most.
    fn until(&mut self, what: &str, done: impl Fn(&H3) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            if !matches!(what, "the close" | "the handshake") {
                assert!(
                    self.closed.is_none(),
                    "closed waiting for {what}: {:?}",
                    self.closed
                );
            }
            self.step();
        }
    }

    fn write_all(&mut self, stream: StreamId, mut data: &[u8]) {
        while !data.is_empty() {
            let n = self.conn().write(stream, data).unwrap();
            data = &data[n..];
            if n == 0 {
                self.step();
            }
        }
    }

    /// Sends a request on a new stream and returns the stream.
    fn send(&mut self, method: &str, path: &str, body: &[u8]) -> u64 {
        let stream = self.conn().open(StreamKind::Bi).unwrap();
        let mut fields = Vec::new();
        qpack::encode_field_section(
            [
                (&b":method"[..], method.as_bytes()),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", path.as_bytes()),
            ],
            &mut fields,
        );
        let mut out = Vec::new();
        frame::encode_frame(frame::HEADERS, &fields, &mut out);
        if !body.is_empty() {
            frame::encode_frame(frame::DATA, body, &mut out);
        }
        self.write_all(stream, &out);
        self.conn().finish(stream).unwrap();
        stream.0
    }

    /// Starts a `POST` to `path` on a new stream and sends `part` of its
    /// body without ending it. Returns the stream.
    fn start(&mut self, path: &str, part: &[u8]) -> u64 {
        let stream = self.conn().open(StreamKind::Bi).unwrap();
        let mut fields = Vec::new();
        qpack::encode_field_section(
            [
                (&b":method"[..], &b"POST"[..]),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", path.as_bytes()),
            ],
            &mut fields,
        );
        let mut out = Vec::new();
        frame::encode_frame(frame::HEADERS, &fields, &mut out);
        frame::encode_frame(frame::DATA, part, &mut out);
        self.write_all(stream, &out);
        stream.0
    }

    /// Ends the body of a request begun with `start`.
    fn end(&mut self, stream: u64) {
        self.conn().finish(StreamId(stream)).unwrap();
    }

    /// Opens a request stream and sends a header section of `fields`, then
    /// `body` in one DATA frame unless it is empty, and ends the stream if
    /// `end` says so. Returns the stream.
    fn open_with(&mut self, fields: &[(&[u8], &[u8])], body: &[u8], end: bool) -> u64 {
        let stream = self.conn().open(StreamKind::Bi).unwrap();
        let mut section = Vec::new();
        qpack::encode_field_section(fields.iter().copied(), &mut section);
        let mut out = Vec::new();
        frame::encode_frame(frame::HEADERS, &section, &mut out);
        if !body.is_empty() {
            frame::encode_frame(frame::DATA, body, &mut out);
        }
        self.write_all(stream, &out);
        if end {
            self.conn().finish(stream).unwrap();
        }
        stream.0
    }

    /// As [`H3::open_with`], ending the stream, but sends the last `tail`
    /// bytes of the request, and the end of the stream with them, only
    /// once the rest has had time to arrive: so they come in one packet,
    /// read at once with the end.
    fn open_with_tail(&mut self, fields: &[(&[u8], &[u8])], body: &[u8], tail: usize) -> u64 {
        let stream = self.conn().open(StreamKind::Bi).unwrap();
        let mut section = Vec::new();
        qpack::encode_field_section(fields.iter().copied(), &mut section);
        let mut out = Vec::new();
        frame::encode_frame(frame::HEADERS, &section, &mut out);
        frame::encode_frame(frame::DATA, body, &mut out);
        let (first, last) = out.split_at(out.len() - tail);
        self.write_all(stream, first);
        wait(self, Duration::from_millis(50));
        self.write_all(stream, last);
        self.conn().finish(stream).unwrap();
        stream.0
    }

    /// Abandons a request that is still being sent: resets the stream.
    fn reset(&mut self, stream: u64) {
        self.conn().reset(StreamId(stream), H3_REQUEST_CANCELLED);
    }

    /// Waits for the whole response on `stream`.
    fn response(&mut self, stream: u64) -> Response {
        self.until("a response", |h3| h3.ended.contains(&stream));
        let raw = self.raw.remove(&stream).unwrap_or_default();
        let mut response = Response::default();
        for (ty, payload) in frames(&raw) {
            match ty {
                frame::HEADERS => {
                    for field in qpack::decode_field_section(payload, 64 << 10).unwrap() {
                        let name = String::from_utf8(field.name.to_vec()).unwrap();
                        let value = String::from_utf8(field.value.to_vec()).unwrap();
                        if name == ":status" {
                            response.status = value.parse().unwrap();
                        } else {
                            response.headers.push((name, value));
                        }
                    }
                }
                frame::DATA => response.body.extend_from_slice(payload),
                _ => {}
            }
        }
        response
    }

    /// Closes the connection as a client does when it is done: what arrived
    /// is acknowledged and the server is told.
    fn close(mut self) {
        self.step();
        self.conn().close(H3_NO_ERROR, b"");
        self.step();
    }

    fn request(&mut self, method: &str, path: &str, body: &str) -> Response {
        let stream = self.send(method, path, body.as_bytes());
        self.response(stream)
    }

    /// The stream ID in the GOAWAY on the server's control stream, if one
    /// came.
    fn goaway(&self) -> Option<u64> {
        // The server's one-way streams have IDs ending in binary 11.
        for (id, raw) in &self.raw {
            if id & 3 != 3 {
                continue;
            }
            let Some((ty, used)) = varint::decode(raw) else {
                continue;
            };
            if ty != frame::stream_type::CONTROL {
                continue;
            }
            for (ty, payload) in frames(&raw[used..]) {
                if ty == frame::GOAWAY {
                    return varint::decode(payload).map(|(id, _)| id);
                }
            }
        }
        None
    }
}

/// The whole frames in `raw`, as type and payload.
fn frames(mut raw: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    while let Some((ty, a)) = varint::decode(raw) {
        let Some((len, b)) = varint::decode(&raw[a..]) else {
            break;
        };
        let start = a + b;
        let end = start + len as usize;
        if end > raw.len() {
            break;
        }
        out.push((ty, &raw[start..end]));
        raw = &raw[end..];
    }
    out
}

#[test]
fn http3_serves_commands_and_queries() {
    let runtime = runtime(2);
    let server = h3_server(&runtime);
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());

    let response = h3.request("POST", "/c/deposit?key=ivy", "5");
    assert_eq!(
        (response.status, response.text()),
        (200, "5"),
        "{response:?}"
    );
    assert!(response.header("zr-position").is_some(), "{response:?}");

    let response = h3.request("GET", "/q/balance?key=ivy", "");
    assert_eq!((response.status, response.text()), (200, "5"));

    let response = h3.request("POST", "/c/withdraw?key=ivy", "50");
    assert_eq!(response.status, 422, "{response:?}");

    let response = h3.request("POST", "/c/frobnicate?key=ivy", "1");
    assert_eq!(response.status, 400, "{response:?}");

    let response = h3.request("GET", "/healthz", "");
    assert_eq!(response.status, 200, "{response:?}");
    assert!(
        response.text().contains("\"status\":\"ok\""),
        "{}",
        response.text()
    );

    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn many_requests_share_one_http3_connection_at_once() {
    let runtime = runtime(4);
    let server = h3_server(&runtime);
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());

    // As many requests as the server lets a client have at once are sent
    // before any response is read.
    let n = ServerConfig::default().quic.max_bidi_streams;
    let streams: Vec<u64> = (0..n)
        .map(|_| h3.send("POST", "/c/deposit?key=jack", b"1"))
        .collect();
    let mut balances: Vec<u64> = streams
        .iter()
        .map(|&stream| {
            let response = h3.response(stream);
            assert_eq!(response.status, 200, "{response:?}");
            response.text().parse().unwrap()
        })
        .collect();
    balances.sort_unstable();
    assert_eq!(balances, (1..=n).collect::<Vec<_>>());

    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn http1_responses_advertise_http3_when_it_is_served() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http, local())
        .listen(Protocol::Http3, local())
        .start()
        .unwrap();
    let port = server.addr(Protocol::Http3).unwrap().port();

    let mut tcp = TcpStream::connect(server.addr(Protocol::Http).unwrap()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    tcp.read_to_string(&mut response).unwrap();
    let expected = format!("alt-svc: h3=\":{port}\"; ma=86400\r\n");
    assert!(
        response.to_ascii_lowercase().contains(&expected),
        "{response}"
    );

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn http3_clients_are_told_with_goaway_that_the_server_is_shutting_down() {
    let runtime = runtime(1);
    let server = h3_server(&runtime);
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    let stream = h3.request("POST", "/c/deposit?key=liam", "2");
    assert_eq!((stream.status, stream.text()), (200, "2"));

    // The server waits for its connections to close, so the client has to
    // keep answering while it shuts down.
    let stopping = std::thread::spawn(move || server.shutdown());
    h3.until("the close", |h3| h3.closed.is_some());
    // The first request stream the server did not take on: the one after
    // stream 0.
    assert_eq!(h3.goaway(), Some(4));
    match &h3.closed {
        Some(CloseReason::Peer { code, .. }) => assert_eq!(*code, H3_NO_ERROR),
        other => panic!("closed with {other:?}"),
    }
    stopping.join().unwrap();
    runtime.shutdown();
}

/// Sends a request on a TCP connection and reads until the server closes
/// it. Returns what came back, which is nothing for a connection closed as
/// soon as it was accepted.
fn tcp_turned_away(addr: SocketAddr) -> Vec<u8> {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    // A server that has closed may make the write or the read fail.
    let _ = tcp.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n");
    let mut response = Vec::new();
    let _ = tcp.read_to_end(&mut response);
    response
}

#[test]
fn one_connection_limit_counts_tcp_and_http3_together() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http, local())
        .listen(Protocol::Http3, local())
        .configure(|config| config.max_connections = 1)
        .start()
        .unwrap();
    let http = server.addr(Protocol::Http).unwrap();
    let http3 = server.addr(Protocol::Http3).unwrap();

    // A TCP connection that is being served takes the one place, so a new
    // HTTP/3 client is refused.
    let mut tcp = TcpStream::connect(http).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .unwrap();
    let mut head = [0u8; 12];
    tcp.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    assert!(
        H3::try_connect(http3).is_err(),
        "an HTTP/3 connection was taken in past the limit"
    );

    // Once the TCP connection is gone, an HTTP/3 connection gets the place.
    drop(tcp);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut h3 = loop {
        if let Ok(h3) = H3::try_connect(http3) {
            break h3;
        }
        assert!(Instant::now() < deadline, "the place never came free");
        std::thread::sleep(Duration::from_millis(5));
    };
    let response = h3.request("GET", "/healthz", "");
    assert_eq!(response.status, 200, "{response:?}");

    // And while it holds it, a new TCP connection is closed at once.
    let response = tcp_turned_away(http);
    assert!(
        response.is_empty(),
        "a TCP connection was served past the limit: {}",
        String::from_utf8_lossy(&response)
    );

    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn the_limit_for_one_address_counts_tcp_and_http3_together() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http, local())
        .listen(Protocol::Http3, local())
        .configure(|config| config.max_connections_per_address = Some(1))
        .start()
        .unwrap();
    let http = server.addr(Protocol::Http).unwrap();
    let http3 = server.addr(Protocol::Http3).unwrap();
    let stats = || server.edge_stats().remove(0);

    // A TCP connection from the loopback address holds the one place.
    let mut tcp = TcpStream::connect(http).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    tcp.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .unwrap();
    let mut head = [0u8; 12];
    tcp.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");

    // An HTTP/3 connection from the same address gets through its
    // handshake, which is what proves its address, and is then closed and
    // told why.
    let reason = match H3::try_connect(http3) {
        Err(reason) => reason,
        Ok(mut h3) => {
            h3.until("the close", |h3| h3.closed.is_some());
            h3.closed.take().unwrap()
        }
    };
    match reason {
        CloseReason::Peer { code, reason } => {
            assert_eq!(code, H3_EXCESSIVE_LOAD);
            assert_eq!(&reason[..], b"too many connections from this address");
        }
        other => panic!("closed with {other:?}"),
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while stats().address_refused != 1 {
        assert!(Instant::now() < deadline, "the refusal was never counted");
        std::thread::sleep(Duration::from_millis(2));
    }

    // Once the TCP connection is gone, an HTTP/3 connection gets the place.
    drop(tcp);
    while stats().connections != 0 {
        assert!(Instant::now() < deadline, "the place never came free");
        std::thread::sleep(Duration::from_millis(2));
    }
    let mut h3 = H3::connect(http3);
    let response = h3.request("GET", "/healthz", "");
    assert_eq!(response.status, 200, "{response:?}");

    // And while it holds it, a new TCP connection is closed at once.
    let response = tcp_turned_away(http);
    assert!(
        response.is_empty(),
        "a TCP connection was served past the limit: {}",
        String::from_utf8_lossy(&response)
    );
    while stats().address_refused != 2 {
        assert!(
            Instant::now() < deadline,
            "the second refusal was never counted"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    // The HTTP/3 connection is still served.
    let response = h3.request("GET", "/healthz", "");
    assert_eq!(response.status, 200, "{response:?}");

    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn with_a_limit_for_one_address_a_client_that_comes_back_gets_no_early_data() {
    for (limit, early) in [(None, true), (Some(8), false)] {
        let runtime = runtime(1);
        let server = Server::builder(&runtime)
            .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
            .listen(Protocol::Http3, local())
            .configure(move |config| config.max_connections_per_address = limit)
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Http3).unwrap();

        // One TLS configuration for both visits: it remembers the ticket
        // the server gives on the first.
        let client = insecure_client_config(&[b"h3"]);
        let mut first = match H3::begin(addr, client.clone()).established() {
            Ok(h3) => h3,
            Err(reason) => panic!("limit {limit:?}: closed with {reason:?}"),
        };
        let response = first.request("GET", "/healthz", "");
        assert_eq!(response.status, 200, "limit {limit:?}: {response:?}");
        // The ticket follows the handshake at once; a few more rounds make
        // sure it is in.
        for _ in 0..5 {
            first.step();
        }
        first.close();

        // A client that comes back can open a stream before its handshake,
        // and so before it has proved its address, only where the server
        // takes early data. With a limit for one address it takes none, so
        // no request is served for a connection that is not yet counted.
        let mut second = H3::begin(addr, client.clone());
        let opened = second.conn().open(StreamKind::Bi).is_ok();
        assert_eq!(
            opened, early,
            "limit {limit:?}: a stream before the handshake"
        );
        // That visit sent nothing. Either way a client that comes back is
        // served once its handshake is through.
        drop(second);
        let mut again = match H3::begin(addr, client).established() {
            Ok(h3) => h3,
            Err(reason) => panic!("limit {limit:?}: closed with {reason:?}"),
        };
        let response = again.request("GET", "/healthz", "");
        assert_eq!(response.status, 200, "limit {limit:?}: {response:?}");
        again.close();

        server.shutdown();
        runtime.shutdown();
    }
}

/// A check that counts the messages each edge sees.
struct Count(Arc<Vec<AtomicUsize>>, usize);

impl Check for Count {
    fn name(&self) -> &'static str {
        "count"
    }

    fn check(&mut self, _: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        self.0[self.1].fetch_add(1, Ordering::Relaxed);
        Verdict::Pass
    }
}

/// A server with `edges` edges whose checks count the messages each edge
/// sees.
fn counting_h3_server(runtime: &Runtime<Ledger>, edges: usize) -> (Server, Arc<Vec<AtomicUsize>>) {
    let counts: Arc<Vec<AtomicUsize>> = Arc::new((0..edges).map(|_| AtomicUsize::new(0)).collect());
    let shared = counts.clone();
    let server = Server::builder(runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .configure(|cfg| cfg.edges = edges)
        .checks(move |edge| {
            Checks::new().with(Slot::Authenticate, Box::new(Count(shared.clone(), edge)))
        })
        .start()
        .unwrap();
    (server, counts)
}

#[test]
fn http3_connections_are_served_by_every_edge() {
    const EDGES: usize = 4;
    const CLIENTS: usize = 64;
    let runtime = runtime(2);
    let (server, counts) = counting_h3_server(&runtime, EDGES);
    let addr = server.addr(Protocol::Http3).unwrap();
    // Each client has a socket of its own, so a port of its own.
    let mut clients: Vec<H3> = (0..CLIENTS).map(|_| H3::connect(addr)).collect();
    for (i, h3) in clients.iter_mut().enumerate() {
        let response = h3.request("POST", &format!("/c/deposit?key=m{i}"), "1");
        assert_eq!(response.status, 200, "{response:?}");
    }
    let served: Vec<usize> = counts.iter().map(|n| n.load(Ordering::Relaxed)).collect();
    assert_eq!(served.iter().sum::<usize>(), CLIENTS, "{served:?}");
    // Where every edge has a socket of its own, the system spreads the
    // clients over them by a hash of their addresses: the chance that one
    // edge gets none of 64 is about 4 in 100 million.
    if cfg!(target_os = "linux") {
        assert!(served.iter().all(|&n| n > 0), "{served:?}");
    }
    // Shutting down closes the clients' connections.
    drop(clients);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_http3_client_whose_port_changes_keeps_its_connection() {
    const EDGES: usize = 4;
    let runtime = runtime(2);
    let (server, counts) = counting_h3_server(&runtime, EDGES);
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    let response = h3.request("POST", "/c/deposit?key=nora", "1");
    assert_eq!((response.status, response.text()), (200, "1"));
    let home = counts
        .iter()
        .position(|n| n.load(Ordering::Relaxed) == 1)
        .unwrap();
    // Each new port lands on one of the four edges by its hash, most of
    // them on another edge than the one that holds the connection. That
    // edge passes the datagrams on.
    for moved in 2..=12 {
        h3.rebind();
        let response = h3.request("POST", "/c/deposit?key=nora", "1");
        assert_eq!(
            (response.status, response.text()),
            (200, moved.to_string().as_str()),
            "after {} moves",
            moved - 1
        );
    }
    // The connection never left its edge.
    let served: Vec<usize> = counts.iter().map(|n| n.load(Ordering::Relaxed)).collect();
    assert_eq!(served[home], 12, "{served:?}");
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// A server that listens on every address answers each client from the
/// address the client sent to. A client takes datagrams from any other
/// address for someone else's and drops them, so it never connects. On
/// Linux every address 127.x.y.z is the machine's own, which makes a host
/// with two addresses out of one.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn http3_answers_from_the_address_the_client_sent_to() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, "0.0.0.0:0".parse().unwrap())
        .start()
        .unwrap();
    let port = server.addr(Protocol::Http3).unwrap().port();
    // The client sends from 127.0.0.1.
    let mut h3 = H3::connect(SocketAddr::from(([127, 0, 0, 2], port)));
    let response = h3.request("POST", "/c/deposit?key=far", "3");
    assert_eq!(
        (response.status, response.text()),
        (200, "3"),
        "{response:?}"
    );
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// The value of the one sample of `series` in a scrape, written as its name
/// and its labels.
fn sample(text: &str, series: &str) -> u64 {
    let found: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .collect();
    assert_eq!(found.len(), 1, "{series} in:\n{text}");
    found[0].parse().unwrap()
}

#[test]
fn http3_connections_and_requests_are_counted_and_the_counters_are_served_over_it() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen_with_metrics(Protocol::Http3, local())
        .start()
        .unwrap();
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    let response = h3.request("POST", "/c/deposit?key=pia", "6");
    assert_eq!((response.status, response.text()), (200, "6"));

    // The request was counted before it was answered, so the counters show
    // it now. The scrape is answered without the gateway: it adds nothing.
    let metrics = h3.request("GET", "/metrics", "");
    assert_eq!(metrics.status, 200, "{metrics:?}");
    assert_eq!(
        metrics.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    let text = metrics.text();
    let h3_labels = "{edge=\"0\",protocol=\"h3\"}";
    assert_eq!(sample(text, &format!("zr_edge_open{h3_labels}")), 1);
    assert_eq!(
        sample(text, &format!("zr_edge_requests_total{h3_labels}")),
        1
    );
    assert_eq!(sample(text, "zr_edge_connections{edge=\"0\"}"), 1);
    assert_eq!(sample(text, "zr_gateway_routed_total{edge=\"0\"}"), 1);
    let stats = server.edge_stats().remove(0);
    assert_eq!(stats.connections, 1);
    let counted = stats.protocol("h3").unwrap();
    assert_eq!((counted.open, counted.requests), (1, 1));
    assert_eq!(stats.gateway.routed, 1);

    // Once the connection has closed it is no longer open, and its request
    // stays counted.
    h3.close();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let stats = server.edge_stats().remove(0);
        let counted = stats.protocol("h3").unwrap();
        if stats.connections == 0 && counted.open == 0 {
            assert_eq!(counted.requests, 1);
            break;
        }
        assert!(Instant::now() < deadline, "still open: {stats:?}");
        std::thread::sleep(Duration::from_millis(2));
    }
    server.shutdown();
    runtime.shutdown();
}

/// The status of `GET {path}` over HTTP/1.1, on a connection of its own.
fn http1_status(addr: SocketAddr, path: &str) -> u16 {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        tcp,
        "GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    tcp.read_to_string(&mut response).unwrap();
    response
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("not an HTTP/1.1 response: {response}"))
}

#[test]
fn metrics_are_served_only_on_the_listener_named_whether_it_is_tcp_or_quic() {
    // A listener is named by its place among all of them, whatever it is
    // carried on: HTTP/3 first and HTTP named, then the other way round.
    for metrics_over_h3 in [false, true] {
        let runtime = runtime(1);
        let builder =
            Server::builder(&runtime).tls(TlsSettings::self_signed(&["localhost"]).unwrap());
        let builder = if metrics_over_h3 {
            builder
                .listen(Protocol::Http, local())
                .listen_with_metrics(Protocol::Http3, local())
        } else {
            builder
                .listen(Protocol::Http3, local())
                .listen_with_metrics(Protocol::Http, local())
        };
        let server = builder.start().unwrap();
        assert_eq!(server.config().metrics_listeners, [1]);
        let http = server.addr(Protocol::Http).unwrap();
        let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());

        let (over_h3, over_http) = if metrics_over_h3 {
            (200, 404)
        } else {
            (404, 200)
        };
        assert_eq!(h3.request("GET", "/metrics", "").status, over_h3);
        assert_eq!(http1_status(http, "/metrics"), over_http);
        // Both serve everything else.
        assert_eq!(h3.request("GET", "/healthz", "").status, 200);
        assert_eq!(http1_status(http, "/healthz"), 200);

        h3.close();
        server.shutdown();
        runtime.shutdown();
    }
}

#[test]
fn the_streams_of_one_http3_connection_add_up_against_its_share() {
    // Three parts fit in a connection's share and a fourth does not. The
    // budget has room for many more.
    const SHARE: usize = 40_000;
    const PART: usize = 12_000;
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .configure(|c| {
            c.memory_budget = (1 << 20) + QUIC_ROOM;
            c.connection_share = Some(SHARE);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();

    // Three uploads on one connection each hold a part, each on a stream
    // of its own.
    let mut h3 = H3::connect(addr);
    let held: Vec<u64> = (0..3).map(|_| h3.start("/blobs", &[b'x'; PART])).collect();
    // Each client has its control stream open, and each upload its own.
    h3.until("three parts held", |_| {
        parts_held(server.memory_held().saturating_sub(quic(1, 4)), 3, PART)
    });
    assert_eq!(server.memory_refused().share, 0);

    // The part of a fourth would take the connection past its share: that
    // upload is refused.
    let fourth = h3.start("/blobs", &[b'x'; PART]);
    let refused = h3.response(fourth);
    assert_eq!(refused.status, 503, "{refused:?}");
    let counted = server.memory_refused();
    assert!(counted.share >= 1, "{counted:?}");
    assert_eq!((counted.full, counted.replies), (0, 0), "{counted:?}");
    h3.until("the answer to be sent", |_| {
        parts_held(server.memory_held().saturating_sub(quic(1, 4)), 3, PART)
    });

    // A second connection holds a part of its own meanwhile, so the two
    // hold more than one share between them, and its upload is stored.
    let mut other = H3::connect(addr);
    let part = other.start("/blobs", &[b'y'; PART]);
    other.until("four parts held", |_| {
        parts_held(server.memory_held().saturating_sub(quic(2, 6)), 4, PART)
    });
    other.end(part);
    let stored = other.response(part);
    assert_eq!(stored.status, 201, "{stored:?}");

    // The three uploads that kept within the share are stored too.
    for stream in held {
        h3.end(stream);
        let stored = h3.response(stream);
        assert_eq!(stored.status, 201, "{stored:?}");
    }
    h3.until("the budget to come back", |_| {
        server.memory_held() == quic(2, 2)
    });
    let after = server.memory_refused();
    assert_eq!((after.share, after.full), (counted.share, 0), "{after:?}");
    h3.close();
    other.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_http3_body_larger_than_the_connections_share_is_answered_413_with_no_retry() {
    // The budget has room for the body many times over; a connection's
    // share of it has not.
    const SHARE: usize = 40_000;
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .configure(|c| {
            c.memory_budget = (1 << 20) + QUIC_ROOM;
            c.connection_share = Some(SHARE);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();

    // A byte more than a share: it could never be held, so it is refused
    // as too large, with nothing that says to try again.
    let mut h3 = H3::connect(addr);
    let upload = h3.start("/blobs", &[b'x'; SHARE + 1]);
    let refused = h3.response(upload);
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(refused.header("retry-after"), None, "{refused:?}");
    assert_eq!(refused.header("zr-retry-after-ms"), None, "{refused:?}");
    let counted = server.memory_refused();
    assert!(counted.share >= 1, "{counted:?}");
    assert_eq!(counted.full, 0, "{counted:?}");
    h3.until("the budget to come back", |_| {
        server.memory_held() == quic(1, 1)
    });
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_http3_body_of_a_whole_share_is_stored() {
    const SHARE: usize = 40_000;
    let (runtime, server, addr) = shared_upload_server(SHARE);
    let mut h3 = H3::connect(addr);

    // As much as a share, its length declared: it is stored.
    let length = SHARE.to_string();
    let fields: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/blobs"),
        (b"content-length", length.as_bytes()),
    ];
    let upload = h3.open_with(&fields, &[b'y'; SHARE], true);
    let stored = h3.response(upload);
    assert_eq!(stored.status, 201, "{stored:?}");
    h3.until("the budget to come back", |_| {
        server.memory_held() == quic(1, 1)
    });

    // The same, its length not declared: every byte of it is held, and it
    // is stored.
    let upload = h3.start("/blobs", &[b'x'; SHARE]);
    h3.end(upload);
    let stored = h3.response(upload);
    assert_eq!(stored.status, 201, "{stored:?}");
    h3.until("the budget to come back", |_| {
        server.memory_held() == quic(1, 1)
    });
    assert_eq!(server.memory_refused().share, 0);

    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// A server with a blob store on HTTP/3 whose connections each get a share
/// of `share` bytes of a budget of 1 MiB, beside room for QUIC.
fn shared_upload_server(share: usize) -> (Runtime<Ledger>, Server, SocketAddr) {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .configure(|c| {
            c.memory_budget = (1 << 20) + QUIC_ROOM;
            c.connection_share = Some(share);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    (runtime, server, addr)
}

#[test]
fn an_http3_declared_length_larger_than_the_share_is_answered_413_before_the_body_is_read() {
    const SHARE: usize = 40_000;
    let (runtime, server, addr) = shared_upload_server(SHARE);
    let mut h3 = H3::connect(addr);
    let length = (SHARE + 1).to_string();
    let fields: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/blobs"),
        (b"content-length", length.as_bytes()),
    ];
    let upload = h3.open_with(&fields, b"", false);
    let refused = h3.response(upload);
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(refused.header("retry-after"), None, "{refused:?}");
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_http3_body_that_fits_the_share_but_finds_no_room_while_it_arrives_is_answered_503_with_a_retry()
 {
    const SHARE: usize = 40_000;
    let (runtime, server, addr) = shared_upload_server(SHARE);
    let mut h3 = H3::connect(addr);
    let held = h3.start("/blobs", &[b'x'; 30_000]);
    h3.until("a part held", |_| {
        parts_held(server.memory_held().saturating_sub(quic(1, 2)), 1, 30_000)
    });

    // A part of another, which fits a share but not what is left of it.
    let refused = h3.start("/blobs", &[b'x'; 15_000]);
    let refused = h3.response(refused);
    assert_eq!(refused.status, 503, "{refused:?}");
    assert_eq!(refused.header("retry-after"), Some("1"), "{refused:?}");
    assert_eq!(
        refused.header("zr-retry-after-ms"),
        Some("1000"),
        "{refused:?}"
    );

    h3.end(held);
    let stored = h3.response(held);
    assert_eq!(stored.status, 201, "{stored:?}");
    h3.until("the budget to come back", |_| {
        server.memory_held() == quic(1, 1)
    });
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// A check that knows a caller only by a bearer token, and refuses one
/// with none as unknown.
struct Tokens;

impl Check for Tokens {
    fn name(&self) -> &'static str {
        "tokens"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        if message.credential.is_empty() {
            return Verdict::Refuse(zr_core::Refusal::new(
                zr_core::RefusalCode::Unauthorized,
                "who are you?",
            ));
        }
        message.principal = message.credential.clone();
        Verdict::Pass
    }
}

#[test]
fn an_anonymous_upload_to_the_plain_binding_is_answered_401_before_its_body_is_kept() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Tokens)))
        .start()
        .unwrap();
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    let upload = h3.start("/blobs", &[b'x'; 16_000]);
    let refused = h3.response(upload);
    assert_eq!(refused.status, 401, "{refused:?}");
    assert_eq!(
        refused.header("www-authenticate"),
        Some("Bearer"),
        "{refused:?}"
    );

    // A caller with a credential sends its body in pieces as before.
    let fields: [(&[u8], &[u8]); 5] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", b"/blobs"),
        (b"authorization", b"Bearer alice"),
    ];
    let upload = h3.open_with(&fields, &[b'x'; 16_000], false);
    for _ in 0..20 {
        h3.step();
    }
    assert!(!h3.ended.contains(&upload));
    let mut rest = Vec::new();
    frame::encode_frame(frame::DATA, &[b'x'; 16_000], &mut rest);
    h3.write_all(StreamId(upload), &rest);
    h3.end(upload);
    let answered = h3.response(upload);
    assert_ne!(answered.status, 401, "{answered:?}");
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// Sends an anonymous client's head of a `POST` to `path` of the JMAP
/// binding, declaring `length` bytes of body and waiting to be told the body
/// is wanted, through a running server whose checks know a caller only by a
/// bearer token, and asserts that it is answered 401 with the binding's
/// challenge, and nothing before it.
fn assert_refused_at_the_head(path: &str, length: usize) {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .binding(Arc::new(zr_jmap::JmapBinding::new(
            zr_jmap::JmapConfig::default(),
        )))
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Tokens)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    let mut h3 = H3::connect(addr);
    let length = length.to_string();
    let fields: [(&[u8], &[u8]); 7] = [
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", b"localhost"),
        (b":path", path.as_bytes()),
        (b"content-type", b"application/json"),
        (b"content-length", length.as_bytes()),
        (b"expect", b"100-continue"),
    ];
    let request = h3.open_with(&fields, b"", false);
    h3.until("the answer", |h3| h3.ended.contains(&request));
    let heads = frames(&h3.raw[&request])
        .iter()
        .filter(|(ty, _)| *ty == frame::HEADERS)
        .count();
    let refused = h3.response(request);
    assert_eq!(refused.status, 401, "{refused:?}");
    assert_eq!(
        refused.header("www-authenticate"),
        Some("Bearer"),
        "{refused:?}"
    );
    assert!(!refused.body.is_empty(), "{refused:?}");
    // No interim response came before it.
    assert_eq!(heads, 1, "{refused:?}");
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_http3_anonymous_request_longer_than_the_server_takes_is_answered_401_not_413() {
    // More than the binding takes in one request.
    assert_refused_at_the_head(zr_jmap::API_PATH, 10_000_001);
}

#[test]
fn an_http3_anonymous_upload_longer_than_the_server_takes_is_answered_401_not_413() {
    // More than the binding takes in one upload.
    let path = format!("{}A1/", zr_jmap::UPLOAD_PATH);
    assert_refused_at_the_head(&path, 50_000_001);
}

#[test]
fn an_http3_anonymous_request_with_a_body_where_none_is_taken_is_answered_401_not_413() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .binding(Arc::new(zr_jmap::JmapBinding::new(
            zr_jmap::JmapConfig::default(),
        )))
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Tokens)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    let mut h3 = H3::connect(addr);
    // The Session resource, the event source and downloads take no body.
    let paths = [
        zr_jmap::SESSION_PATH.to_string(),
        zr_jmap::WELL_KNOWN_PATH.to_string(),
        format!(
            "{}?types=*&closeafter=no&ping=0",
            zr_jmap::EVENT_SOURCE_PATH
        ),
        format!("{}A1/b1/name?accept=text/plain", zr_jmap::DOWNLOAD_PATH),
    ];
    fn get(path: &str) -> Vec<(&[u8], &[u8])> {
        vec![
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", path.as_bytes()),
        ]
    }
    for path in &paths {
        // With the length of the body in the head, and with only the body
        // itself to say there is one.
        for declared in [true, false] {
            let mut fields = get(path);
            let body: &[u8] = if declared {
                fields.push((b"content-length", b"10"));
                b""
            } else {
                b"0123456789"
            };
            let request = h3.open_with(&fields, body, false);
            let refused = h3.response(request);
            assert_eq!(refused.status, 401, "{path}: {refused:?}");
            assert_eq!(
                refused.header("www-authenticate"),
                Some("Bearer"),
                "{path}: {refused:?}"
            );
        }
    }
    // A caller with a credential is told of the limit.
    let mut fields = get(zr_jmap::SESSION_PATH);
    fields.push((b"authorization", b"Bearer alice"));
    let request = h3.open_with(&fields, b"0123456789", false);
    let refused = h3.response(request);
    assert_eq!(refused.status, 413, "{refused:?}");
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_http3_request_that_expects_100_continue_where_no_body_is_taken_is_never_told_to_send_it() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .binding(Arc::new(zr_jmap::JmapBinding::new(
            zr_jmap::JmapConfig::default(),
        )))
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Tokens)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    let mut h3 = H3::connect(addr);
    // Sends the head of a `GET` of `path` that expects `100 Continue`, waits
    // as long as a client would for it, sends ten bytes of body and returns
    // the answer and how many header sections came on the stream.
    let mut ask = |path: &str, credential: bool| {
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", path.as_bytes()),
            (b"expect", b"100-continue"),
        ];
        if credential {
            fields.push((b"authorization", b"Bearer alice"));
        }
        let request = h3.open_with(&fields, b"", false);
        let waited = Instant::now();
        h3.until("a client's wait for 100 Continue", |_| {
            waited.elapsed() >= Duration::from_millis(100)
        });
        let mut data = Vec::new();
        frame::encode_frame(frame::DATA, b"0123456789", &mut data);
        h3.write_all(StreamId(request), &data);
        h3.until("the answer", |h3| h3.ended.contains(&request));
        let heads = frames(&h3.raw[&request])
            .iter()
            .filter(|(ty, _)| *ty == frame::HEADERS)
            .count();
        (h3.response(request), heads)
    };
    // The Session resource, the event source and downloads take no body.
    for path in [
        zr_jmap::SESSION_PATH.to_string(),
        zr_jmap::WELL_KNOWN_PATH.to_string(),
        format!(
            "{}?types=*&closeafter=no&ping=0",
            zr_jmap::EVENT_SOURCE_PATH
        ),
        format!("{}A1/b1/name?accept=text/plain", zr_jmap::DOWNLOAD_PATH),
    ] {
        let (refused, heads) = ask(&path, false);
        assert_eq!(refused.status, 401, "{path}: {refused:?}");
        assert_eq!(
            refused.header("www-authenticate"),
            Some("Bearer"),
            "{path}: {refused:?}"
        );
        assert_eq!(heads, 1, "no interim response: {path}: {refused:?}");
    }
    // Nor is a caller with a credential, which is told of the limit.
    let (refused, heads) = ask(zr_jmap::SESSION_PATH, true);
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(heads, 1, "no interim response: {refused:?}");
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// An authentication check that lets every message through and names
/// nobody, without saying that it means to let anonymous messages in.
struct Unnamed;

impl Check for Unnamed {
    fn name(&self) -> &'static str {
        "unnamed"
    }

    fn check(&mut self, _: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }
}

#[test]
fn http3_does_not_give_an_anonymous_request_the_tenant_of_its_server_name() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .checks(|_| {
            let tenant = zr_tenancy::TenantCheck::new()
                .server_name("localhost", "acme")
                .unwrap();
            Checks::new()
                .with(Slot::Authenticate, Box::new(Unnamed))
                .with(Slot::Tenant, Box::new(tenant))
        })
        .start()
        .unwrap();
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    let response = h3.request("POST", "/c/deposit?key=ivy", "5");
    assert_eq!(response.status, 401, "{response:?}");
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// A deposit of one into `key`'s account, addressed to `authority`, with
/// the origin given if there is one. Returns the stream.
fn deposit_from(h3: &mut H3, authority: &str, origin: Option<&str>, key: &str) -> u64 {
    let path = format!("/c/deposit?key={key}");
    let mut fields: Vec<(&[u8], &[u8])> = vec![
        (b":method", b"POST"),
        (b":scheme", b"https"),
        (b":authority", authority.as_bytes()),
        (b":path", path.as_bytes()),
    ];
    if let Some(origin) = origin {
        fields.push((b"origin", origin.as_bytes()));
    }
    h3.open_with(&fields, b"1", true)
}

#[test]
fn http3_refuses_a_command_from_another_origin_and_takes_one_from_its_own() {
    let runtime = runtime(1);
    let server = h3_server(&runtime);
    let addr = server.addr(Protocol::Http3).unwrap();
    let authority = addr.to_string();
    let mut h3 = H3::connect(addr);
    let mut status = |origin: Option<&str>| {
        let stream = deposit_from(&mut h3, &authority, origin, "olga");
        let response = h3.response(stream);
        (response.status, response.text().to_string())
    };
    assert_eq!(status(Some("https://other.example")).0, 403);
    assert_eq!(status(Some(&format!("https://{addr}"))), (200, "1".into()));
    // HTTP/3 is always https: an http page on the same host and port is
    // another origin.
    assert_eq!(status(Some(&format!("http://{addr}"))).0, 403);
    assert_eq!(status(None), (200, "2".into()));
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// Starts a `POST` to `/c/x` that declares 4 KiB of content and sends one
/// byte of it every half second, until the server has answered or `wait`
/// has passed. Returns the stream, how many bytes of content were sent,
/// and how long it went on.
fn trickle(h3: &mut H3, wait: Duration) -> (u64, usize, Duration) {
    let started = Instant::now();
    let stream = h3.open_with(
        &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", b"/c/x"),
            (b"content-length", b"4096"),
        ],
        b"",
        false,
    );
    let mut sent = 0;
    let mut next = started + Duration::from_millis(500);
    while !h3.ended.contains(&stream) && started.elapsed() < wait {
        assert!(h3.closed.is_none(), "closed: {:?}", h3.closed);
        h3.step();
        if Instant::now() >= next && !h3.ended.contains(&stream) {
            let mut out = Vec::new();
            frame::encode_frame(frame::DATA, b"x", &mut out);
            // The server may have stopped reading by now, and said so.
            if h3.conn().write(StreamId(stream), &out) == Ok(out.len()) {
                sent += 1;
            }
            next += Duration::from_millis(500);
        }
    }
    (stream, sent, started.elapsed())
}

/// An HTTP/3 server whose requests and output may wait a second at most.
fn h3_server_waiting_a_second(
    runtime: &Runtime<Ledger>,
    change: impl FnOnce(&mut zero_rs_server::ServerConfig),
) -> Server {
    Server::builder(runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .configure(|config| {
            config.h3.request_idle_timeout = 1_000_000_000;
            change(config);
        })
        .binding(Arc::new(Big))
        .start()
        .unwrap()
}

#[test]
fn an_http3_request_that_comes_a_byte_every_half_second_is_answered_408_within_two_seconds() {
    let runtime = runtime(1);
    let server = h3_server_waiting_a_second(&runtime, |_| {});
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    let (stream, sent, took) = trickle(&mut h3, Duration::from_secs(10));
    let response = h3.response(stream);
    assert_eq!(response.status, 408, "{response:?}");
    assert!(sent < 20, "sent {sent} bytes before 408");
    assert!(
        took < Duration::from_secs(10),
        "answered after {took:?}, {sent} bytes sent"
    );
    // The connection goes on.
    assert_eq!(h3.request("GET", "/healthz", "").status, 200);
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// The size of the response of [`Big`]: four times what a client's stream
/// window lets the server send ahead of the client's reading.
const BIG: usize = 4 * 256 * 1024;

/// A binding that answers `/big` with [`BIG`] bytes.
struct Big;

impl HttpBinding for Big {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.path_str() == "/big"
    }

    fn start(&self, _: HttpRequest, _: &ConnInfo) -> Step {
        Step::Respond(HttpResponse::new(200).body(vec![b'x'; BIG]))
    }

    fn resume(&self, _: State, _: Reply) -> Step {
        Step::Respond(HttpResponse::new(500))
    }
}

#[test]
fn http3_output_that_a_client_gives_no_room_is_given_up_within_two_seconds() {
    assert_eq!(QuicConfig::default().stream_receive_window, 256 * 1024);
    let runtime = runtime(1);
    let server = h3_server_waiting_a_second(&runtime, |_| {});
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    h3.resets_expected = true;
    let started = Instant::now();
    let stream = h3.send("GET", "/big", b"");
    h3.unread.insert(stream);
    h3.until("the reset", |h3| h3.resets.contains_key(&stream));
    let took = started.elapsed();
    assert_eq!(h3.resets[&stream], H3_REQUEST_CANCELLED);
    // Not given up for want of room in the budget, which would be at
    // once, but for running out of time.
    assert!(took >= Duration::from_millis(500), "reset after {took:?}");
    assert!(took < Duration::from_secs(10), "reset after {took:?}");
    assert_eq!(h3.request("GET", "/healthz", "").status, 200);
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// The status of a deposit of one into `key`'s account over HTTP/1.1, from
/// `origin`, on a connection of its own.
fn http1_deposit_status(addr: SocketAddr, origin: &str, key: &str) -> u16 {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        tcp,
        "POST /c/deposit?key={key} HTTP/1.1\r\nhost: {addr}\r\norigin: {origin}\r\n\
         content-length: 1\r\nconnection: close\r\n\r\n1"
    )
    .unwrap();
    let mut response = String::new();
    tcp.read_to_string(&mut response).unwrap();
    response
        .strip_prefix("HTTP/1.1 ")
        .and_then(|rest| rest.get(..3))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("not an HTTP/1.1 response: {response}"))
}

#[test]
fn an_http3_listener_given_an_origin_policy_of_its_own_applies_it_and_the_others_do_not() {
    const APP: &str = "https://app.example";
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .listen(Protocol::Http, local())
        .listener_origin_policy(0, OriginPolicy::same_origin().allow_origin(APP).unwrap())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    let http = server.addr(Protocol::Http).unwrap();
    let mut h3 = H3::connect(addr);
    let mut status = |origin: Option<&str>| {
        let stream = deposit_from(&mut h3, "localhost", origin, "petra");
        let response = h3.response(stream);
        (response.status, response.text().to_string())
    };
    assert_eq!(status(Some(APP)), (200, "1".into()));
    assert_eq!(status(Some("https://other.example")).0, 403);
    // The HTTP listener keeps the server's policy, which does not let the
    // origin in.
    assert_eq!(http1_deposit_status(http, APP, "petra"), 403);
    assert_eq!(status(None), (200, "2".into()));
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// The header section of a `POST` to `/c/x` that declares 4 KiB of content.
const DECLARES_4K: [(&[u8], &[u8]); 5] = [
    (b":method", b"POST"),
    (b":scheme", b"https"),
    (b":authority", b"localhost"),
    (b":path", b"/c/x"),
    (b"content-length", b"4096"),
];

#[test]
fn with_no_minimum_rate_an_http3_request_that_comes_a_byte_every_half_second_is_waited_for() {
    let runtime = runtime(1);
    let server = h3_server_waiting_a_second(&runtime, |config| config.h3_min_rate = 0);
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    // What the server answers the request when it arrives whole.
    let whole = h3.open_with(&DECLARES_4K, &[b'x'; 4096], true);
    let answer = h3.response(whole).status;
    assert_ne!(answer, 408);

    let (stream, sent, took) = trickle(&mut h3, Duration::from_secs(3));
    assert!(
        !h3.ended.contains(&stream),
        "answered after {took:?}: {:?}",
        h3.raw.get(&stream)
    );
    assert!(sent >= 4, "{sent} bytes sent in {took:?}");
    let mut out = Vec::new();
    frame::encode_frame(frame::DATA, &vec![b'x'; 4096 - sent], &mut out);
    h3.write_all(StreamId(stream), &out);
    h3.end(stream);
    assert_eq!(h3.response(stream).status, answer);
    h3.close();
    server.shutdown();
    runtime.shutdown();
}

/// An HTTP/3 server with the reset limit changed as `change` says.
fn h3_server_counting_resets(
    runtime: &Runtime<Ledger>,
    change: impl FnOnce(&mut zero_rs_server::ServerConfig),
) -> Server {
    Server::builder(runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .configure(change)
        .start()
        .unwrap()
}

/// Starts a request that asks for 100 (Continue) before its content, waits
/// for the 100, which shows that the server has taken the request's head,
/// and abandons the request: resets the stream.
fn reset_once_taken(h3: &mut H3) -> u64 {
    let mut fields = DECLARES_4K.to_vec();
    fields.push((b"expect", b"100-continue"));
    let stream = h3.open_with(&fields, b"", false);
    h3.until("the 100", |h3| h3.raw.contains_key(&stream));
    h3.reset(stream);
    h3.step();
    stream
}

/// Steps for `time`.
fn wait(h3: &mut H3, time: Duration) {
    let until = Instant::now() + time;
    while Instant::now() < until {
        h3.step();
    }
}

#[test]
fn an_http3_connection_is_closed_at_one_reset_more_than_the_server_is_set_to_take() {
    let runtime = runtime(1);
    let server = h3_server_counting_resets(&runtime, |config| config.h3_max_resets = 10);
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    h3.resets_expected = true;
    for _ in 0..10 {
        reset_once_taken(&mut h3);
    }
    // Ten are not too many.
    wait(&mut h3, Duration::from_millis(100));
    assert_eq!(h3.request("GET", "/healthz", "").status, 200);
    reset_once_taken(&mut h3);
    h3.until("the close", |h3| h3.closed.is_some());
    match &h3.closed {
        Some(CloseReason::Peer { code, .. }) => assert_eq!(*code, H3_EXCESSIVE_LOAD),
        other => panic!("closed with {other:?}"),
    }
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn eleven_http3_resets_close_nothing_under_the_default_limit_or_spread_beyond_the_window() {
    for limited in [false, true] {
        let runtime = runtime(1);
        let server = h3_server_counting_resets(&runtime, |config| {
            if limited {
                // Ten at most, but in a millisecond.
                config.h3_max_resets = 10;
                config.h3_reset_window = 1_000_000;
            }
        });
        let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
        h3.resets_expected = true;
        for _ in 0..11 {
            reset_once_taken(&mut h3);
            if limited {
                wait(&mut h3, Duration::from_millis(20));
            }
        }
        wait(&mut h3, Duration::from_millis(100));
        assert!(h3.closed.is_none(), "closed: {:?}", h3.closed);
        assert_eq!(h3.request("GET", "/healthz", "").status, 200);
        h3.close();
        server.shutdown();
        runtime.shutdown();
    }
}

#[test]
fn over_http3_jmap_answers_limit_for_requests_over_the_share_and_accepts_advertised_size() {
    const SHARE: usize = 40_000;
    const CALL_HELD: usize = "Foo/get".len() + "c0".len();
    // Split inside the final 50 bytes before FIN so the carrier exercises its
    // arriving-body share check (`head.max(body)`).
    const TAIL: usize = 50;
    let jmap_body = |len: usize| {
        let prefix = format!(
            r#"{{"using":["{}"],"methodCalls":[["Foo/get",{{"accountId":"A1","pad":""#,
            zr_jmap::CORE_CAPABILITY
        );
        let suffix = r#""},"c0"]]}"#;
        let pad = len - prefix.len() - suffix.len();
        let body = format!("{prefix}{}{suffix}", "x".repeat(pad));
        assert_eq!(body.len(), len);
        body.into_bytes()
    };
    let assert_limit = |response: &Response| {
        assert_eq!(response.status, 400, "{response:?}");
        assert_eq!(
            response.header("content-type"),
            Some("application/problem+json"),
            "{response:?}"
        );
        assert_eq!(response.header("retry-after"), None, "{response:?}");
        assert_eq!(response.header("zr-retry-after-ms"), None, "{response:?}");
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["type"], "urn:ietf:params:jmap:error:limit", "{body}");
        assert_eq!(body["limit"], "maxSizeRequest", "{body}");
        assert_eq!(body["status"], 400, "{body}");
        assert!(body["detail"].is_string(), "{body}");
    };

    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http3, local())
        .binding(Arc::new(zr_jmap::JmapBinding::new(
            zr_jmap::JmapConfig::default(),
        )))
        .configure(|c| {
            c.memory_budget = (1 << 20) + QUIC_ROOM;
            c.connection_share = Some(SHARE);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    let mut h3 = H3::connect(addr);

    // Declared length over the share: limit problem without reading body.
    let over_len = (SHARE + 1).to_string();
    let stream = h3.open_with(
        &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", zr_jmap::API_PATH.as_bytes()),
            (b"content-type", b"application/json"),
            (b"content-length", over_len.as_bytes()),
        ],
        b"",
        false,
    );
    assert_limit(&h3.response(stream));
    assert!(server.memory_refused().share >= 1);

    // Undeclared length over the share while arriving.
    let stream = h3.open_with(
        &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", zr_jmap::API_PATH.as_bytes()),
            (b"content-type", b"application/json"),
        ],
        &vec![b' '; SHARE + 1],
        false,
    );
    assert_limit(&h3.response(stream));

    // Session advertises maxSizeRequest within the share, and a request of
    // exactly that size succeeds with the same sessionState.
    let session_resp = h3.request("GET", zr_jmap::SESSION_PATH, "");
    assert_eq!(session_resp.status, 200, "{session_resp:?}");
    let session: serde_json::Value = serde_json::from_slice(&session_resp.body).unwrap();
    let advertised = session["capabilities"][zr_jmap::CORE_CAPABILITY]["maxSizeRequest"]
        .as_u64()
        .unwrap() as usize;
    assert!(advertised > 0 && advertised <= SHARE, "{advertised}");
    let exact = jmap_body(advertised);
    let stream = h3.open_with(
        &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", zr_jmap::API_PATH.as_bytes()),
            (b"content-type", b"application/json"),
        ],
        &exact,
        true,
    );
    let ok = h3.response(stream);
    assert_eq!(ok.status, 200, "{ok:?}");
    let ok_json: serde_json::Value = serde_json::from_slice(&ok.body).unwrap();
    assert_eq!(ok_json["sessionState"], session["state"]);
    h3.until("budget back", |_| server.memory_held() == quic(1, 1));

    // Body + first call's held bytes == share succeeds; one byte more gets
    // the limit problem. While a body is still arriving the carrier charges
    // `head.max(body)`, so pausing inside the final 50 bytes before FIN must
    // never produce 503.
    let fits = jmap_body(SHARE - CALL_HELD);
    let stream = h3.open_with_tail(
        &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", zr_jmap::API_PATH.as_bytes()),
            (b"content-type", b"application/json"),
        ],
        &fits,
        TAIL,
    );
    assert_eq!(h3.response(stream).status, 200);
    h3.until("budget back", |_| server.memory_held() == quic(1, 1));

    let before = server.memory_refused().share;
    let over = jmap_body(SHARE - CALL_HELD + 1);
    let stream = h3.open_with_tail(
        &[
            (b":method", b"POST"),
            (b":scheme", b"https"),
            (b":authority", b"localhost"),
            (b":path", zr_jmap::API_PATH.as_bytes()),
            (b"content-type", b"application/json"),
        ],
        &over,
        TAIL,
    );
    assert_limit(&h3.response(stream));
    assert!(server.memory_refused().share > before);
    h3.until("budget back", |_| server.memory_held() == quic(1, 1));

    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn http3_requests_record_edge_and_command_latency() {
    let runtime = runtime(1);
    let server = h3_server(&runtime);
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    let dep = h3.request("POST", "/c/deposit?key=h3lat", "11");
    assert_eq!((dep.status, dep.text()), (200, "11"));
    let qry = h3.request("GET", "/q/balance?key=h3lat", "");
    assert_eq!((qry.status, qry.text()), (200, "11"));

    let deadline = Instant::now() + Duration::from_secs(5);
    while server.latency().count() < 2 {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for h3 latency"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let summary = server.health().request_latency;
    assert_eq!(summary.count, 2);
    assert!(summary.max > 0);
    assert_eq!(runtime.health().command_latency.count, 1);

    h3.close();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn http3_server_starts_and_serves_with_session_cache_size_zero() {
    let runtime = runtime(1);
    let tls = TlsSettings::self_signed(&["localhost"])
        .unwrap()
        .with_session_cache_size(0);
    let server = Server::builder(&runtime)
        .tls(tls)
        .listen(Protocol::Http3, local())
        .start()
        .unwrap();
    let mut h3 = H3::connect(server.addr(Protocol::Http3).unwrap());
    let dep = h3.request("POST", "/c/deposit?key=h3zero", "7");
    assert_eq!((dep.status, dep.text()), (200, "7"));
    h3.close();
    server.shutdown();
    runtime.shutdown();
}
