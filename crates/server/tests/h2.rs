//! HTTP/2 end to end: by prior knowledge over TCP, and by ALPN over TLS.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_h2::hpack::{Decoder, Encoder};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const WINDOW_UPDATE: u8 = 0x8;
const CONTINUATION: u8 = 0x9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const PRIORITY: u8 = 0x20;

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

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

fn write_frame(out: &mut impl Write, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    let mut head = [0u8; 9];
    head[..3].copy_from_slice(&len.to_be_bytes()[1..]);
    head[3] = kind;
    head[4] = flags;
    head[5..].copy_from_slice(&stream.to_be_bytes());
    out.write_all(&head).unwrap();
    out.write_all(payload).unwrap();
}

/// One response, as far as it has come.
#[derive(Debug, Default)]
struct Response {
    status: u16,
    headers: Vec<(Bytes, Bytes)>,
    body: Vec<u8>,
    done: bool,
}

impl Response {
    fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| &n[..] == name.as_bytes())
            .map(|(_, v)| &v[..])
    }

    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }
}

/// Just enough of an HTTP/2 client to send requests and read what comes back.
struct H2<S: Read + Write> {
    io: S,
    encoder: Encoder,
    decoder: Decoder,
    next_stream: u32,
    responses: HashMap<u32, Response>,
    /// A header block still waiting for its CONTINUATION frames.
    block: Option<(u32, u8, Vec<u8>)>,
    /// The last stream id and the error code of a GOAWAY, if one came.
    goaway: Option<(u32, u32)>,
    /// Whether the test expects the server to reset streams. Where it does
    /// not, a reset fails the test.
    resets_expected: bool,
    /// The streams the server reset, with the codes it gave.
    resets: Vec<(u32, u32)>,
}

impl<S: Read + Write> H2<S> {
    fn new(mut io: S) -> H2<S> {
        io.write_all(PREFACE).unwrap();
        write_frame(&mut io, SETTINGS, 0, 0, &[]);
        io.flush().unwrap();
        H2 {
            io,
            encoder: Encoder::new(),
            decoder: Decoder::new(4096, 64 << 10),
            next_stream: 1,
            responses: HashMap::new(),
            block: None,
            goaway: None,
            resets_expected: false,
            resets: Vec::new(),
        }
    }

    /// Starts a `POST` to `path` and sends `part` of its body without
    /// ending it. Returns its stream id. Nothing is read.
    fn start(&mut self, path: &str, part: &[u8]) -> u32 {
        let stream = self.next_stream;
        self.next_stream += 2;
        let mut block = Vec::new();
        let fields: [(&[u8], &[u8]); 4] = [
            (b":method", b"POST"),
            (b":scheme", b"http"),
            (b":path", path.as_bytes()),
            (b":authority", b"localhost"),
        ];
        self.encoder.encode(fields, &mut block);
        write_frame(&mut self.io, HEADERS, END_HEADERS, stream, &block);
        write_frame(&mut self.io, DATA, 0, stream, part);
        self.io.flush().unwrap();
        stream
    }

    /// Ends the body of a request begun with `start`.
    fn end(&mut self, stream: u32) {
        write_frame(&mut self.io, DATA, END_STREAM, stream, &[]);
        self.io.flush().unwrap();
    }

    /// Sends a request and returns its stream id. Nothing is read.
    fn send(&mut self, method: &str, path: &str, body: &[u8]) -> u32 {
        let stream = self.next_stream;
        self.next_stream += 2;
        let mut block = Vec::new();
        let fields: [(&[u8], &[u8]); 4] = [
            (b":method", method.as_bytes()),
            (b":scheme", b"http"),
            (b":path", path.as_bytes()),
            (b":authority", b"localhost"),
        ];
        self.encoder.encode(fields, &mut block);
        let flags = if body.is_empty() {
            END_HEADERS | END_STREAM
        } else {
            END_HEADERS
        };
        write_frame(&mut self.io, HEADERS, flags, stream, &block);
        if !body.is_empty() {
            write_frame(&mut self.io, DATA, END_STREAM, stream, body);
        }
        self.io.flush().unwrap();
        stream
    }

    fn request(&mut self, method: &str, path: &str, body: &str) -> Response {
        let stream = self.send(method, path, body.as_bytes());
        self.response(stream)
    }

    /// Reads frames until the response on `stream` is complete.
    fn response(&mut self, stream: u32) -> Response {
        while !self.responses.get(&stream).is_some_and(|r| r.done) {
            assert!(
                self.read_frame(),
                "the connection ended before stream {stream} was answered"
            );
        }
        self.responses.remove(&stream).unwrap()
    }

    /// Reads and handles one frame. Returns false at the end of the
    /// connection.
    fn read_frame(&mut self) -> bool {
        let mut head = [0u8; 9];
        match self.io.read_exact(&mut head) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                ) =>
            {
                return false;
            }
            Err(e) => panic!("{e}"),
        }
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut payload = vec![0; len];
        self.io.read_exact(&mut payload).unwrap();
        if let Some((open, _, _)) = &self.block {
            assert_eq!(
                (kind, stream),
                (CONTINUATION, *open),
                "a header block was interrupted"
            );
        }
        match kind {
            SETTINGS if flags & ACK == 0 => {
                write_frame(&mut self.io, SETTINGS, ACK, 0, &[]);
                self.io.flush().unwrap();
            }
            PING if flags & ACK == 0 => {
                write_frame(&mut self.io, PING, ACK, 0, &payload);
                self.io.flush().unwrap();
            }
            HEADERS => {
                let mut fragment = &payload[..];
                if flags & PADDED != 0 {
                    let pad = fragment[0] as usize;
                    fragment = &fragment[1..fragment.len() - pad];
                }
                if flags & PRIORITY != 0 {
                    fragment = &fragment[5..];
                }
                self.block = Some((stream, flags, fragment.to_vec()));
                if flags & END_HEADERS != 0 {
                    self.end_block();
                }
            }
            CONTINUATION => {
                let (_, _, block) = self.block.as_mut().expect("CONTINUATION without HEADERS");
                block.extend_from_slice(&payload);
                if flags & END_HEADERS != 0 {
                    self.end_block();
                }
            }
            DATA => {
                let mut data = &payload[..];
                if flags & PADDED != 0 {
                    let pad = data[0] as usize;
                    data = &data[1..data.len() - pad];
                }
                let response = self.responses.entry(stream).or_default();
                response.body.extend_from_slice(data);
                if flags & END_STREAM != 0 {
                    response.done = true;
                }
                // Give the credit back, so long responses keep coming.
                if len > 0 {
                    write_frame(
                        &mut self.io,
                        WINDOW_UPDATE,
                        0,
                        0,
                        &(len as u32).to_be_bytes(),
                    );
                    if flags & END_STREAM == 0 {
                        write_frame(
                            &mut self.io,
                            WINDOW_UPDATE,
                            0,
                            stream,
                            &(len as u32).to_be_bytes(),
                        );
                    }
                    self.io.flush().unwrap();
                }
            }
            RST_STREAM => {
                let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
                assert!(
                    self.resets_expected,
                    "stream {stream} was reset with code {code:#x}"
                );
                self.resets.push((stream, code));
            }
            GOAWAY => {
                let last = u32::from_be_bytes(payload[..4].try_into().unwrap()) & 0x7fff_ffff;
                let code = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                self.goaway = Some((last, code));
            }
            _ => {}
        }
        true
    }

    fn end_block(&mut self) {
        let (stream, flags, block) = self.block.take().unwrap();
        let mut fields = Vec::new();
        self.decoder.decode(&block, &mut fields).unwrap();
        let response = self.responses.entry(stream).or_default();
        for (name, value) in fields {
            if &name[..] == b":status" {
                response.status = std::str::from_utf8(&value).unwrap().parse().unwrap();
            } else {
                response.headers.push((name, value));
            }
        }
        if flags & END_STREAM != 0 {
            response.done = true;
        }
    }
}

#[test]
fn http2_by_prior_knowledge_serves_commands_and_queries() {
    let runtime = runtime(2);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let mut h2 = H2::new(connect(server.addr(Protocol::Http).unwrap()));

    let response = h2.request("POST", "/c/deposit?key=ivy", "5");
    assert_eq!((response.status, response.text()), (200, "5"));
    assert!(response.header("zr-position").is_some(), "{response:?}");

    let response = h2.request("GET", "/q/balance?key=ivy", "");
    assert_eq!((response.status, response.text()), (200, "5"));

    let response = h2.request("POST", "/c/withdraw?key=ivy", "50");
    assert_eq!(response.status, 422, "{response:?}");

    let response = h2.request("POST", "/c/frobnicate?key=ivy", "1");
    assert_eq!(response.status, 400, "{response:?}");

    let response = h2.request("GET", "/healthz", "");
    assert_eq!(response.status, 200, "{response:?}");
    assert!(
        response.text().contains("\"status\":\"ok\""),
        "{}",
        response.text()
    );

    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn many_requests_share_one_http2_connection_at_once() {
    let runtime = runtime(4);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let mut h2 = H2::new(connect(server.addr(Protocol::Http).unwrap()));

    // Fifty requests are sent before any response is read.
    const N: u64 = 50;
    let streams: Vec<u32> = (0..N)
        .map(|_| h2.send("POST", "/c/deposit?key=jack", b"1"))
        .collect();
    let mut balances: Vec<u64> = streams
        .iter()
        .map(|&stream| {
            let response = h2.response(stream);
            assert_eq!(response.status, 200, "{response:?}");
            response.text().parse().unwrap()
        })
        .collect();
    balances.sort_unstable();
    assert_eq!(balances, (1..=N).collect::<Vec<_>>());

    let response = h2.request("GET", "/q/balance?key=jack", "");
    assert_eq!(
        (response.status, response.text()),
        (200, N.to_string().as_str())
    );

    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn https_negotiates_http2_first() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .start()
        .unwrap();
    let config = zr_transport::insecure_client_config(&[b"h2", b"http/1.1"]);
    let conn = ClientConnection::new(config, ServerName::try_from("localhost").unwrap()).unwrap();
    let tls = StreamOwned::new(conn, connect(server.addr(Protocol::Https).unwrap()));
    let mut h2 = H2::new(tls);

    let response = h2.request("POST", "/c/deposit?key=kate", "3");
    assert_eq!((response.status, response.text()), (200, "3"));
    assert_eq!(h2.io.conn.alpn_protocol(), Some(&b"h2"[..]));

    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn http2_clients_are_told_with_goaway_that_the_server_is_shutting_down() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let mut h2 = H2::new(connect(server.addr(Protocol::Http).unwrap()));
    let stream = h2.send("POST", "/c/deposit?key=liam", b"2");
    let response = h2.response(stream);
    assert_eq!((response.status, response.text()), (200, "2"));

    server.shutdown();
    while h2.read_frame() {}
    // NO_ERROR, naming the last stream the server took on.
    assert_eq!(h2.goaway, Some((stream, 0)));
    runtime.shutdown();
}

/// The most the head of a request kept while its body arrives is charged
/// in these tests, beside the body.
const HEAD: usize = 1024;

/// Whether `held` is what `n` requests hold while their bodies arrive:
/// `part` bytes of body each, and the head of each.
fn parts_held(held: usize, n: usize, part: usize) -> bool {
    held >= n * part && held < n * (part + HEAD)
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn the_streams_of_one_http2_connection_add_up_against_its_share() {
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
        .listen(Protocol::Http, local())
        .configure(|c| {
            c.memory_budget = 1 << 20;
            c.connection_share = Some(SHARE);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    // Three uploads on one connection each hold a part, each on a stream
    // of its own.
    let mut h2 = H2::new(connect(addr));
    let held: Vec<u32> = (0..3).map(|_| h2.start("/blobs", &[b'x'; PART])).collect();
    wait_for("three parts held", || {
        parts_held(server.memory_held(), 3, PART)
    });
    assert_eq!(server.memory_refused().share, 0);

    // The part of a fourth would take the connection past its share: that
    // upload is refused, and the stream of an answered request is closed.
    h2.resets_expected = true;
    let fourth = h2.start("/blobs", &[b'x'; PART]);
    let refused = h2.response(fourth);
    assert_eq!(refused.status, 503, "{refused:?}");
    let counted = server.memory_refused();
    assert!(counted.share >= 1, "{counted:?}");
    assert_eq!((counted.full, counted.replies), (0, 0), "{counted:?}");
    wait_for("the answer to be sent", || {
        parts_held(server.memory_held(), 3, PART)
    });

    // A second connection holds a part of its own meanwhile, so the two
    // hold more than one share between them, and its upload is stored.
    let mut other = H2::new(connect(addr));
    let part = other.start("/blobs", &[b'y'; PART]);
    wait_for("four parts held", || {
        parts_held(server.memory_held(), 4, PART)
    });
    other.end(part);
    let stored = other.response(part);
    assert_eq!(stored.status, 201, "{stored:?}");

    // The three uploads that kept within the share are stored too.
    for stream in held {
        h2.end(stream);
        let stored = h2.response(stream);
        assert_eq!(stored.status, 201, "{stored:?}");
    }
    assert!(
        h2.resets
            .iter()
            .all(|&(stream, code)| (stream, code) == (fourth, 0)),
        "{:?}",
        h2.resets
    );
    wait_for("the budget to come back", || server.memory_held() == 0);
    let after = server.memory_refused();
    assert_eq!((after.share, after.full), (counted.share, 0), "{after:?}");
    drop((h2, other));
    server.shutdown();
    runtime.shutdown();
}

/// An authentication check that lets every message through and names
/// nobody, without saying that it means to let anonymous messages in.
struct Unnamed;

impl zr_gateway::Check for Unnamed {
    fn name(&self) -> &'static str {
        "unnamed"
    }

    fn check(
        &mut self,
        _: &mut zr_gateway::Message,
        _: &zr_gateway::CheckCtx<'_>,
    ) -> zr_gateway::Verdict {
        zr_gateway::Verdict::Pass
    }
}

#[test]
fn http2_does_not_give_an_anonymous_request_the_tenant_of_its_server_name() {
    use zr_gateway::{Checks, Slot};
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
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
    let config = zr_transport::insecure_client_config(&[b"h2"]);
    let conn = ClientConnection::new(config, ServerName::try_from("localhost").unwrap()).unwrap();
    let tls = StreamOwned::new(conn, connect(server.addr(Protocol::Https).unwrap()));
    let mut h2 = H2::new(tls);
    let response = h2.request("POST", "/c/deposit?key=kate", "3");
    assert_eq!(h2.io.conn.alpn_protocol(), Some(&b"h2"[..]));
    assert_eq!(response.status, 401, "{response:?}");
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}
