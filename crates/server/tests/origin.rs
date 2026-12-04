//! Which origins may send what changes state, and which hosts a listener
//! answers for, through a running server over HTTP/1.1 and HTTP/2, on plain
//! TCP and over TLS. The same over HTTP/3 is in `h3.rs`, beside its QUIC
//! client.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use zero_rs_server::{Protocol, Server, ServerBuilder, ServerError, TlsSettings};
use zr_h2::hpack::{Decoder, Encoder};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};
use zr_web::OriginPolicy;

const OTHER: &str = "https://other.example";
const APP: &str = "https://app.example";

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(1)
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

fn tls(addr: SocketAddr, alpn: &[u8]) -> StreamOwned<ClientConnection, TcpStream> {
    let config = zr_transport::insecure_client_config(&[alpn]);
    let name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    StreamOwned::new(conn, connect(addr))
}

/// A server for the ledger with the listeners given, in order, a
/// certificate for those that need one, and `settings` applied to the
/// builder.
fn server<'r>(
    runtime: &'r Runtime<Ledger>,
    listeners: &[Protocol],
    settings: impl FnOnce(ServerBuilder<'r, Ledger>) -> ServerBuilder<'r, Ledger>,
) -> Server {
    let mut builder =
        Server::builder(runtime).tls(TlsSettings::self_signed(&["localhost"]).unwrap());
    for &protocol in listeners {
        builder = builder.listen(protocol, local());
    }
    settings(builder).start().unwrap()
}

/// The status and the body of one HTTP/1.1 response.
fn h1_response(reader: &mut impl BufRead) -> (u16, String) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status = line
        .split(' ')
        .nth(1)
        .unwrap_or_else(|| panic!("no status in {line:?}"))
        .parse()
        .unwrap();
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        if name.trim().eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Sends one HTTP/1.1 request on `io`, with the `host` field and, if one
/// is given, the `origin` field, and reads the answer.
fn h1(
    io: impl Read + Write,
    head: &str,
    host: &str,
    origin: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut request = format!("{head}\r\nhost: {host}\r\n");
    if let Some(origin) = origin {
        request.push_str(&format!("origin: {origin}\r\n"));
    }
    if !body.is_empty() {
        request.push_str(&format!("content-length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    request.push_str(body);
    let mut reader = BufReader::new(io);
    reader.get_mut().write_all(request.as_bytes()).unwrap();
    h1_response(&mut reader)
}

/// A deposit of one into `key`'s account, over HTTP/1.1 on plain TCP.
fn h1_deposit(addr: SocketAddr, host: &str, origin: Option<&str>, key: &str) -> (u16, String) {
    let head = format!("POST /c/deposit?key={key} HTTP/1.1");
    h1(connect(addr), &head, host, origin, "1")
}

/// The same over TLS.
fn h1s_deposit(addr: SocketAddr, host: &str, origin: Option<&str>, key: &str) -> (u16, String) {
    let head = format!("POST /c/deposit?key={key} HTTP/1.1");
    h1(tls(addr, b"http/1.1"), &head, host, origin, "1")
}

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const SETTINGS: u8 = 0x4;
const PING: u8 = 0x6;
const GOAWAY: u8 = 0x7;
const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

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

/// Just enough of an HTTP/2 client for one small request at a time.
struct H2<S: Read + Write> {
    io: S,
    encoder: Encoder,
    decoder: Decoder,
    next_stream: u32,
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
        }
    }

    /// Sends a deposit of one into `key`'s account, with the scheme and
    /// authority given and the origin if one is, and returns the status
    /// of the answer.
    fn deposit(&mut self, scheme: &str, authority: &str, origin: Option<&str>, key: &str) -> u16 {
        let stream = self.next_stream;
        self.next_stream += 2;
        let path = format!("/c/deposit?key={key}");
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"POST"),
            (b":scheme", scheme.as_bytes()),
            (b":path", path.as_bytes()),
            (b":authority", authority.as_bytes()),
        ];
        if let Some(origin) = origin {
            fields.push((b"origin", origin.as_bytes()));
        }
        let mut block = Vec::new();
        self.encoder.encode(fields, &mut block);
        write_frame(&mut self.io, HEADERS, END_HEADERS, stream, &block);
        write_frame(&mut self.io, DATA, END_STREAM, stream, b"1");
        self.io.flush().unwrap();
        let mut status = 0;
        loop {
            let mut head = [0u8; 9];
            match self.io.read_exact(&mut head) {
                Ok(()) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
                    ) =>
                {
                    panic!("the connection ended before stream {stream} was answered")
                }
                Err(e) => panic!("{e}"),
            }
            let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            let (kind, flags) = (head[3], head[4]);
            let on = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
            let mut payload = vec![0; len];
            self.io.read_exact(&mut payload).unwrap();
            match kind {
                SETTINGS if flags & ACK == 0 => {
                    write_frame(&mut self.io, SETTINGS, ACK, 0, &[]);
                    self.io.flush().unwrap();
                }
                PING if flags & ACK == 0 => {
                    write_frame(&mut self.io, PING, ACK, 0, &payload);
                    self.io.flush().unwrap();
                }
                HEADERS if on == stream => {
                    // The answers here are small: one frame, no padding and
                    // no priority.
                    assert_eq!(flags & END_HEADERS, END_HEADERS, "a header block in pieces");
                    let mut fields = Vec::new();
                    self.decoder.decode(&payload, &mut fields).unwrap();
                    for (name, value) in fields {
                        if &name[..] == b":status" {
                            status = std::str::from_utf8(&value).unwrap().parse().unwrap();
                        }
                    }
                    if flags & END_STREAM != 0 {
                        return status;
                    }
                }
                DATA if on == stream && flags & END_STREAM != 0 => return status,
                RST_STREAM if on == stream => panic!("stream {stream} was reset"),
                GOAWAY => panic!("the server sent GOAWAY"),
                _ => {}
            }
        }
    }
}

#[test]
fn a_command_from_another_origin_is_refused_over_http1_and_http2_on_tcp_and_tls() {
    let runtime = runtime();
    let server = server(&runtime, &[Protocol::Http, Protocol::Https], |b| b);
    let http = server.addr(Protocol::Http).unwrap();
    let https = server.addr(Protocol::Https).unwrap();
    let (h, s) = (http.to_string(), https.to_string());

    assert_eq!(h1_deposit(http, &h, Some(OTHER), "a").0, 403);
    assert_eq!(h1s_deposit(https, &s, Some(OTHER), "a").0, 403);
    assert_eq!(
        H2::new(connect(http)).deposit("http", &h, Some(OTHER), "a"),
        403
    );
    assert_eq!(
        H2::new(tls(https, b"h2")).deposit("https", &s, Some(OTHER), "a"),
        403
    );
    // None of them reached the application.
    assert_eq!(h1_deposit(http, &h, None, "a"), (200, "1".to_string()));

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_command_from_the_listeners_own_origin_is_taken_and_an_http_origin_is_not_one_for_https() {
    let runtime = runtime();
    let server = server(&runtime, &[Protocol::Http, Protocol::Https], |b| b);
    let http = server.addr(Protocol::Http).unwrap();
    let https = server.addr(Protocol::Https).unwrap();
    let (h, s) = (http.to_string(), https.to_string());
    let own = format!("http://{h}");
    let own_tls = format!("https://{s}");
    let plain_for_tls = format!("http://{s}");

    assert_eq!(
        h1_deposit(http, &h, Some(&own), "b"),
        (200, "1".to_string())
    );
    assert_eq!(
        h1s_deposit(https, &s, Some(&own_tls), "b"),
        (200, "2".to_string())
    );
    assert_eq!(
        H2::new(connect(http)).deposit("http", &h, Some(&own), "b"),
        200
    );
    assert_eq!(
        H2::new(tls(https, b"h2")).deposit("https", &s, Some(&own_tls), "b"),
        200
    );
    // The server's origin over TLS is https: an http page on the same host
    // and port is another origin.
    assert_eq!(h1s_deposit(https, &s, Some(&plain_for_tls), "b").0, 403);
    assert_eq!(
        H2::new(tls(https, b"h2")).deposit("https", &s, Some(&plain_for_tls), "b"),
        403
    );
    assert_eq!(h1_deposit(http, &h, None, "b"), (200, "5".to_string()));

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_websocket_handshake_from_another_origin_is_refused() {
    let runtime = runtime();
    let server = server(&runtime, &[Protocol::Http], |b| b);
    let http = server.addr(Protocol::Http).unwrap();
    let handshake = "GET /ws HTTP/1.1\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
                     sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-protocol: zr.v1\r\n\
                     sec-websocket-version: 13";
    let (status, body) = h1(connect(http), handshake, &http.to_string(), Some(OTHER), "");
    assert_eq!(status, 403, "{body}");
    // The same handshake with no origin, as a client that is not a browser
    // sends it, opens the WebSocket.
    let (status, body) = h1(connect(http), handshake, &http.to_string(), None, "");
    assert_eq!(status, 101, "{body}");

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_origin_the_server_is_told_to_let_in_is_taken_and_another_is_still_refused() {
    let runtime = runtime();
    let policy = OriginPolicy::same_origin().allow_origin(APP).unwrap();
    let server = server(&runtime, &[Protocol::Http, Protocol::Https], |b| {
        b.origin_policy(policy)
    });
    let http = server.addr(Protocol::Http).unwrap();
    let https = server.addr(Protocol::Https).unwrap();
    let (h, s) = (http.to_string(), https.to_string());

    assert_eq!(h1_deposit(http, &h, Some(APP), "c"), (200, "1".to_string()));
    assert_eq!(h1_deposit(http, &h, Some(OTHER), "c").0, 403);
    assert_eq!(
        H2::new(tls(https, b"h2")).deposit("https", &s, Some(APP), "c"),
        200
    );
    assert_eq!(
        H2::new(tls(https, b"h2")).deposit("https", &s, Some(OTHER), "c"),
        403
    );
    // The listener's own origin is still let in beside the one added.
    let own = format!("http://{h}");
    assert_eq!(
        h1_deposit(http, &h, Some(&own), "c"),
        (200, "3".to_string())
    );

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_listener_given_a_policy_of_its_own_lets_in_what_the_others_refuse() {
    let runtime = runtime();
    let server = server(&runtime, &[Protocol::Http, Protocol::Http], |b| {
        b.listener_origin_policy(1, OriginPolicy::any_origin())
    });
    let strict = server.addrs()[0].1;
    let open = server.addrs()[1].1;
    let (st, op) = (strict.to_string(), open.to_string());

    assert_eq!(h1_deposit(strict, &st, Some(OTHER), "d").0, 403);
    assert_eq!(
        h1_deposit(open, &op, Some(OTHER), "d"),
        (200, "1".to_string())
    );
    assert_eq!(
        H2::new(connect(strict)).deposit("http", &st, Some(OTHER), "d"),
        403
    );
    assert_eq!(
        H2::new(connect(open)).deposit("http", &op, Some(OTHER), "d"),
        200
    );
    assert_eq!(h1_deposit(strict, &st, None, "d"), (200, "3".to_string()));

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_request_for_a_host_the_listener_does_not_answer_for_is_answered_421() {
    let runtime = runtime();
    let policy = OriginPolicy::same_origin()
        .allow_host("api.example")
        .unwrap();
    let server = server(&runtime, &[Protocol::Http, Protocol::Https], |b| {
        b.origin_policy(policy)
    });
    let http = server.addr(Protocol::Http).unwrap();
    let https = server.addr(Protocol::Https).unwrap();

    assert_eq!(h1_deposit(http, "other.example", None, "e").0, 421);
    // Once hosts are named, the listener's own address is not one of them.
    assert_eq!(h1_deposit(http, &http.to_string(), None, "e").0, 421);
    assert_eq!(
        H2::new(tls(https, b"h2")).deposit("https", "other.example", None, "e"),
        421
    );
    assert_eq!(
        h1_deposit(http, "api.example", None, "e"),
        (200, "1".to_string())
    );
    assert_eq!(
        H2::new(tls(https, b"h2")).deposit("https", "api.example", None, "e"),
        200
    );
    assert_eq!(
        h1s_deposit(https, "api.example", None, "e"),
        (200, "3".to_string())
    );

    server.shutdown();
    runtime.shutdown();
}

/// Why `start` refused, which must be the configuration.
fn refused(result: Result<Server, ServerError>) -> String {
    match result {
        Err(ServerError::Config(why)) => why,
        Err(e) => panic!("refused for another reason: {e}"),
        Ok(_) => panic!("the server started"),
    }
}

#[test]
fn a_server_given_an_origin_policy_it_cannot_apply_does_not_start() {
    let runtime = runtime();
    let tls = || TlsSettings::self_signed(&["localhost"]).unwrap();

    // A listener that is not there.
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .listener_origin_policy(1, OriginPolicy::any_origin())
            .start(),
    );
    assert!(why.contains("listener 1"), "{why}");

    // A listener that does not speak HTTP.
    let why = refused(
        Server::builder(&runtime)
            .tls(tls())
            .listen(Protocol::Http, local())
            .listen(Protocol::Mqtt, local())
            .listener_origin_policy(1, OriginPolicy::any_origin())
            .start(),
    );
    assert!(why.contains("listener 1"), "{why}");

    // One listener named twice, which only a list edited by hand can do:
    // the builder method replaces.
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|c| {
                c.listener_origin_policies
                    .push((0, OriginPolicy::any_origin()));
                c.listener_origin_policies
                    .push((0, OriginPolicy::same_origin()));
            })
            .start(),
    );
    assert!(why.contains("twice"), "{why}");

    // The builder method given the same place twice keeps the last.
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listener_origin_policy(0, OriginPolicy::same_origin())
        .listener_origin_policy(0, OriginPolicy::any_origin())
        .start()
        .unwrap();
    let http = server.addr(Protocol::Http).unwrap();
    assert_eq!(
        h1_deposit(http, &http.to_string(), Some(OTHER), "f"),
        (200, "1".to_string())
    );

    server.shutdown();
    runtime.shutdown();
}
