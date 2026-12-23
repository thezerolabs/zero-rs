//! What a connection's share of the memory budget says to a request whose
//! body it cannot hold, through a running server over HTTP/1.1 and HTTP/2.
//! A body larger than a whole share could never be held: it is refused as
//! too large, 413, with nothing that says to try again, and as soon as its
//! declared length says so, before any of it is read. A body that fits a
//! share but not the room left now is refused for now, 503, with a
//! `retry-after`, whether the carrier finds that while it arrives or the
//! handler once it is whole. The same over HTTP/3 is in `h3.rs`, beside its QUIC
//! client.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use zero_rs_server::{Protocol, Server};
use zr_h2::hpack::{Decoder, Encoder};
use zr_jmap::{API_PATH, CORE_CAPABILITY, JmapBinding, JmapConfig, SESSION_PATH, UPLOAD_PATH};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

/// A runtime with a blob store, for uploads.
fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap()
}

/// A server with one HTTP listener, a budget of `budget` bytes and a share
/// of `share` for each connection. Bodies may take the whole budget here:
/// what they leave free of it is in `body_pool.rs`.
fn server(runtime: &Runtime<Ledger>, budget: usize, share: usize) -> (Server, SocketAddr) {
    let server = Server::builder(runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .configure(|c| {
            c.memory_budget = budget;
            c.memory_reserve = Some(0);
            c.connection_share = Some(share);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    (server, addr)
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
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

/// A response: its status, header fields (names in lower case) and body.
#[derive(Debug)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Reads one HTTP/1.1 response with a `content-length` body.
fn h1_response(reader: &mut impl BufRead) -> Response {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status = line
        .split(' ')
        .nth(1)
        .unwrap_or_else(|| panic!("no status in {line:?}"))
        .parse()
        .unwrap();
    let mut headers = Vec::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        let (name, value) = (name.trim().to_ascii_lowercase(), value.trim().to_string());
        if name == "content-length" {
            length = value.parse().unwrap();
        }
        headers.push((name, value));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    Response {
        status,
        headers,
        body,
    }
}

/// Starts an upload of `body` bytes over HTTP/1.1 and sends `sent` of them.
fn h1_upload(addr: SocketAddr, body: usize, sent: usize) -> TcpStream {
    let mut stream = connect(addr);
    let head = format!("POST /blobs HTTP/1.1\r\nhost: test\r\ncontent-length: {body}\r\n\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&vec![b'x'; sent]).unwrap();
    stream
}

/// Opens an upload over HTTP/1.1 whose body comes in chunks, with no length
/// declared, and sends its first chunk, of `first` bytes.
fn h1_chunked_upload(addr: SocketAddr, first: usize) -> TcpStream {
    let mut stream = connect(addr);
    let head = "POST /blobs HTTP/1.1\r\nhost: test\r\ntransfer-encoding: chunked\r\n\r\n";
    stream.write_all(head.as_bytes()).unwrap();
    stream
        .write_all(format!("{first:x}\r\n").as_bytes())
        .unwrap();
    stream.write_all(&vec![b'x'; first]).unwrap();
    stream.write_all(b"\r\n").unwrap();
    stream
}

/// Asserts that a response says nothing about trying again.
fn no_retry(response: &Response) {
    assert_eq!(response.header("retry-after"), None, "{response:?}");
    assert_eq!(response.header("zr-retry-after-ms"), None, "{response:?}");
}

/// Asserts that a response says to try again in a second.
fn retry(response: &Response) {
    assert_eq!(response.header("retry-after"), Some("1"), "{response:?}");
    assert_eq!(
        response.header("zr-retry-after-ms"),
        Some("1000"),
        "{response:?}"
    );
}

/// The share of each connection in the HTTP/1.1 tests.
const H1_SHARE: usize = 100_000;

#[test]
fn over_http1_a_body_one_byte_larger_than_the_share_is_answered_413_with_no_retry() {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H1_SHARE);

    // The body comes in chunks, with no length declared, so the carrier
    // holds a whole share of it. Its last chunk, of one byte, makes it
    // larger than could ever be held while its blob is stored.
    let mut upload = h1_chunked_upload(addr, H1_SHARE);
    wait_for("a whole share held", || server.memory_held() == H1_SHARE);
    upload.write_all(b"1\r\nx\r\n0\r\n\r\n").unwrap();
    let refused = h1_response(&mut BufReader::new(&upload));
    assert_eq!(refused.status, 413, "{refused:?}");
    no_retry(&refused);
    assert!(server.memory_refused().share >= 1);

    drop(upload);
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_body_past_the_share_while_it_arrives_is_answered_413_and_the_connection_closed() {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H1_SHARE);

    // A body in chunks, with no length declared, of which a whole share
    // has come, and then a chunk that would take it past the share while
    // more is still to come: the carrier refuses it, and the rest of the
    // body is not read, so the connection ends with the answer.
    let mut upload = h1_chunked_upload(addr, H1_SHARE);
    wait_for("a whole share held", || server.memory_held() == H1_SHARE);
    upload
        .write_all(format!("{H1_SHARE:x}\r\nx").as_bytes())
        .unwrap();
    let mut reader = BufReader::new(&upload);
    let refused = h1_response(&mut reader);
    assert_eq!(refused.status, 413, "{refused:?}");
    no_retry(&refused);
    assert_eq!(refused.header("connection"), Some("close"), "{refused:?}");
    let mut rest = Vec::new();
    match reader.read_to_end(&mut rest) {
        Ok(_) => assert!(rest.is_empty(), "{rest:?}"),
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset, "{e}"),
    }

    drop(reader);
    drop(upload);
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_declared_length_larger_than_the_share_is_answered_413_before_the_body_is_read() {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H1_SHARE);

    // The head alone says the body could never be held: the answer comes
    // without a byte of it, and the connection ends with it.
    let upload = h1_upload(addr, H1_SHARE + 1, 0);
    let mut reader = BufReader::new(&upload);
    let refused = h1_response(&mut reader);
    assert_eq!(refused.status, 413, "{refused:?}");
    no_retry(&refused);
    assert_eq!(refused.header("connection"), Some("close"), "{refused:?}");
    let mut rest = Vec::new();
    match reader.read_to_end(&mut rest) {
        Ok(_) => assert!(rest.is_empty(), "{rest:?}"),
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset, "{e}"),
    }

    drop(reader);
    drop(upload);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_body_that_fits_the_share_but_finds_no_room_while_it_arrives_is_answered_503_with_a_retry()
 {
    // Two shares do not fit the budget at once.
    const BUDGET: usize = 150_000;
    let runtime = runtime();
    let (server, addr) = server(&runtime, BUDGET, H1_SHARE);

    let first = h1_upload(addr, 90_000, 80_000);
    wait_for("the first part held", || server.memory_held() == 80_000);
    // The second's part fits its share, but not what is left of the budget:
    // the carrier refuses it while it arrives, for now.
    let second = h1_upload(addr, 90_000, 80_000);
    let mut reader = BufReader::new(&second);
    let refused = h1_response(&mut reader);
    assert_eq!(refused.status, 503, "{refused:?}");
    retry(&refused);
    assert_eq!(refused.header("connection"), Some("close"), "{refused:?}");
    assert!(server.memory_refused().full >= 1);

    drop(reader);
    drop((first, second));
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

/// Asserts that `response` is the JMAP `limit` problem naming
/// `maxSizeRequest` (status 400) with no retry headers.
fn assert_jmap_limit(response: &Response) {
    assert_eq!(response.status, 400, "{response:?}");
    assert_eq!(
        response.header("content-type"),
        Some("application/problem+json"),
        "{response:?}"
    );
    no_retry(response);
    let body: Value = serde_json::from_slice(&response.body).expect("problem JSON");
    assert_eq!(body["type"], "urn:ietf:params:jmap:error:limit", "{body}");
    assert_eq!(body["limit"], "maxSizeRequest", "{body}");
    assert_eq!(body["status"], 400, "{body}");
    assert!(body["detail"].is_string(), "{body}");
}

/// The bytes `JmapBinding` keeps for the one call of `jmap_body`: its method
/// name (`Foo/get`) and call id (`c0`).
const JMAP_CALL_HELD: usize = "Foo/get".len() + "c0".len();

/// A valid JMAP Request object of `Foo/get` with exact byte length `len`.
fn jmap_body(len: usize) -> Vec<u8> {
    let prefix = format!(
        r#"{{"using":["{CORE_CAPABILITY}"],"methodCalls":[["Foo/get",{{"accountId":"A1","pad":""#
    );
    let suffix = r#""},"c0"]]}"#;
    let pad = len - prefix.len() - suffix.len();
    let body = format!("{prefix}{}{suffix}", "x".repeat(pad));
    assert_eq!(body.len(), len);
    body.into_bytes()
}

/// A server with one HTTP listener, JMAP mounted, a budget of 1 MiB and a
/// share of `share` bytes for each connection.
fn jmap_server(runtime: &Runtime<Ledger>, share: usize) -> (Server, SocketAddr) {
    let server = Server::builder(runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .binding(Arc::new(JmapBinding::new(JmapConfig::default())))
        .configure(|c| {
            c.memory_budget = 1 << 20;
            c.connection_share = Some(share);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    (server, addr)
}

#[test]
fn a_jmap_request_larger_than_the_share_is_answered_limit_before_its_body_is_read() {
    let runtime = runtime();
    let (server, addr) = jmap_server(&runtime, H1_SHARE);

    // Well within configured maxSizeRequest, and more than the connection
    // may hold: declared length gets the RFC 8620 limit problem without
    // reading the body.
    let mut stream = connect(addr);
    let head = format!(
        "POST {API_PATH} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n",
        H1_SHARE + 1
    );
    stream.write_all(head.as_bytes()).unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_jmap_limit(&refused);
    assert_eq!(refused.header("connection"), Some("close"), "{refused:?}");
    assert!(server.memory_refused().share >= 1);
    drop(stream);

    // Chunked with no length declared, one byte over the share.
    let mut stream = connect(addr);
    let head = format!(
        "POST {API_PATH} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         transfer-encoding: chunked\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream
        .write_all(format!("{H1_SHARE:x}\r\n").as_bytes())
        .unwrap();
    stream.write_all(&vec![b' '; H1_SHARE]).unwrap();
    stream.write_all(b"\r\n1\r\n \r\n0\r\n\r\n").unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_jmap_limit(&refused);
    drop(stream);

    // A JMAP upload over the share still returns 413 (not the API limit problem).
    let mut stream = connect(addr);
    let head = format!(
        "POST {UPLOAD_PATH}A1/ HTTP/1.1\r\nhost: test\r\ncontent-length: {}\r\n\r\n",
        H1_SHARE + 1
    );
    stream.write_all(head.as_bytes()).unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_eq!(refused.status, 413, "{refused:?}");
    no_retry(&refused);
    drop(stream);

    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_jmap_advertises_max_size_request_within_share_and_checks_first_call_boundary() {
    let runtime = runtime();
    let (server, addr) = jmap_server(&runtime, H1_SHARE);

    let mut stream = connect(addr);
    stream
        .write_all(format!("GET {SESSION_PATH} HTTP/1.1\r\nhost: test\r\n\r\n").as_bytes())
        .unwrap();
    let session_resp = h1_response(&mut BufReader::new(&stream));
    assert_eq!(session_resp.status, 200, "{session_resp:?}");
    let session: Value = serde_json::from_slice(&session_resp.body).unwrap();
    let advertised = session["capabilities"][CORE_CAPABILITY]["maxSizeRequest"]
        .as_u64()
        .unwrap() as usize;
    assert!(advertised > 0 && advertised <= H1_SHARE, "{advertised}");
    drop(stream);

    // A request of exactly the advertised maxSizeRequest is accepted and
    // carries the same sessionState.
    let exact = jmap_body(advertised);
    let mut stream = connect(addr);
    let head = format!(
        "POST {API_PATH} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n",
        exact.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&exact).unwrap();
    let ok = h1_response(&mut BufReader::new(&stream));
    assert_eq!(ok.status, 200, "{ok:?}");
    let ok_json: Value = serde_json::from_slice(&ok.body).unwrap();
    assert_eq!(ok_json["sessionState"], session["state"]);
    drop(stream);

    // Body + first call's held bytes == share succeeds; one byte more gets
    // the RFC 8620 maxSizeRequest limit problem.
    let fits = jmap_body(H1_SHARE - JMAP_CALL_HELD);
    let mut stream = connect(addr);
    let head = format!(
        "POST {API_PATH} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n",
        fits.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&fits).unwrap();
    assert_eq!(h1_response(&mut BufReader::new(&stream)).status, 200);
    drop(stream);

    let before = server.memory_refused().share;
    let over = jmap_body(H1_SHARE - JMAP_CALL_HELD + 1);
    let mut stream = connect(addr);
    let head = format!(
        "POST {API_PATH} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n",
        over.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&over).unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_jmap_limit(&refused);
    assert!(server.memory_refused().share > before);
    drop(stream);

    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_body_that_fits_the_share_but_not_the_room_left_now_is_answered_503_with_a_retry() {
    // Two shares do not fit the budget at once.
    const BUDGET: usize = 150_000;
    let runtime = runtime();
    let (server, addr) = server(&runtime, BUDGET, H1_SHARE);

    let first = h1_upload(addr, 90_000, 80_000);
    wait_for("the first part held", || server.memory_held() == 80_000);
    // The second fills the budget but for its last byte. With that byte its
    // body is whole: it fits a share, and the budget has no room for it now.
    let mut second = h1_upload(addr, 70_001, 70_000);
    wait_for("the budget full", || server.memory_held() == BUDGET);
    second.write_all(b"x").unwrap();
    let refused = h1_response(&mut BufReader::new(&second));
    assert_eq!(refused.status, 503, "{refused:?}");
    retry(&refused);
    assert!(server.memory_refused().full >= 1);

    drop((first, second));
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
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

/// Just enough of an HTTP/2 client for uploads in pieces. What it sends on
/// one connection stays within the window every connection starts with.
struct H2 {
    io: TcpStream,
    encoder: Encoder,
    decoder: Decoder,
}

impl H2 {
    fn new(addr: SocketAddr) -> H2 {
        let mut io = connect(addr);
        io.write_all(PREFACE).unwrap();
        frame(&mut io, SETTINGS, 0, 0, &[]);
        H2 {
            io,
            encoder: Encoder::new(),
            decoder: Decoder::new(4096, 64 << 10),
        }
    }

    /// Opens `stream` with the head of an upload.
    fn upload(&mut self, stream: u32) {
        self.upload_of(stream, None);
    }

    /// Opens `stream` with the head of an upload, which declares its length
    /// if `length` says so.
    fn upload_of(&mut self, stream: u32, length: Option<usize>) {
        let length = length.map(|n| n.to_string());
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"POST"),
            (b":scheme", b"http"),
            (b":path", b"/blobs"),
            (b":authority", b"test"),
        ];
        if let Some(length) = &length {
            fields.push((b"content-length", length.as_bytes()));
        }
        let mut block = Vec::new();
        self.encoder.encode(fields, &mut block);
        frame(&mut self.io, HEADERS, END_HEADERS, stream, &block);
    }

    /// Sends `data` on `stream`, as the end of its body if `end` says so.
    fn data(&mut self, stream: u32, data: &[u8], end: bool) {
        let flags = if end { END_STREAM } else { 0 };
        frame(&mut self.io, DATA, flags, stream, data);
    }

    /// Reads until the response on `stream` is complete.
    fn response(&mut self, stream: u32) -> Response {
        let mut response = Response {
            status: 0,
            headers: Vec::new(),
            body: Vec::new(),
        };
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
                SETTINGS if flags & ACK == 0 => frame(&mut self.io, SETTINGS, ACK, 0, &[]),
                PING if flags & ACK == 0 => frame(&mut self.io, PING, ACK, 0, &payload),
                HEADERS => {
                    // Every block is read, whatever its stream, to keep the
                    // decoder's table as the server's. The answers here are
                    // small: one frame, no padding and no priority.
                    assert_eq!(flags & END_HEADERS, END_HEADERS, "a header block in pieces");
                    let mut fields = Vec::new();
                    self.decoder.decode(&payload, &mut fields).unwrap();
                    if on != stream {
                        continue;
                    }
                    for (name, value) in fields {
                        let name = String::from_utf8(name.to_vec()).unwrap();
                        let value = String::from_utf8(value.to_vec()).unwrap();
                        if name == ":status" {
                            response.status = value.parse().unwrap();
                        } else {
                            response.headers.push((name, value));
                        }
                    }
                    if flags & END_STREAM != 0 {
                        return response;
                    }
                }
                DATA if on == stream => {
                    response.body.extend_from_slice(&payload);
                    if flags & END_STREAM != 0 {
                        return response;
                    }
                }
                RST_STREAM if on == stream => panic!("stream {stream} was reset"),
                GOAWAY => panic!("the server sent GOAWAY"),
                _ => {}
            }
        }
    }
}

fn frame(out: &mut impl Write, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
    let len = payload.len() as u32;
    let mut head = [0u8; 9];
    head[..3].copy_from_slice(&len.to_be_bytes()[1..]);
    head[3] = kind;
    head[4] = flags;
    head[5..].copy_from_slice(&stream.to_be_bytes());
    out.write_all(&head).unwrap();
    out.write_all(payload).unwrap();
    out.flush().unwrap();
}

/// The share of each connection in the HTTP/2 tests. What these tests send
/// on one connection stays within the window every connection starts with.
const H2_SHARE: usize = 40_000;

impl H2 {
    /// Sends `len` bytes of body on `stream` in frames no larger than a
    /// client may send before it has the server's settings, the last of
    /// them ending the stream if `end` says so.
    fn body(&mut self, stream: u32, len: usize, end: bool) {
        let mut left = len;
        while left > 16_384 {
            self.data(stream, &[b'x'; 16_384], false);
            left -= 16_384;
        }
        self.data(stream, &vec![b'x'; left], end);
    }
}

#[test]
fn over_http2_a_whole_body_one_byte_larger_than_the_share_is_answered_413_with_no_retry() {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H2_SHARE);
    let mut h2 = H2::new(addr);

    // Most of a share, which is held with the request's head, then the
    // rest of it and a byte more with the end of the stream: the carrier
    // hands the body on whole, and it could never be held while its blob
    // is stored.
    h2.upload(1);
    h2.body(1, H2_SHARE - HEAD, false);
    h2.data(1, &[b'x'; HEAD + 1], true);
    let refused = h2.response(1);
    assert_eq!(refused.status, 413, "{refused:?}");
    no_retry(&refused);
    assert!(server.memory_refused().share >= 1);

    drop(h2);
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_a_body_past_the_share_while_it_arrives_is_answered_413_with_no_retry() {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H2_SHARE);
    let mut h2 = H2::new(addr);

    // A byte more than a share, and the stream not ended: the carrier
    // refuses it.
    h2.upload(1);
    h2.body(1, H2_SHARE + 1, false);
    let refused = h2.response(1);
    assert_eq!(refused.status, 413, "{refused:?}");
    no_retry(&refused);
    assert!(server.memory_refused().share >= 1);

    drop(h2);
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_a_body_of_a_whole_share_is_stored() {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H2_SHARE);
    let mut h2 = H2::new(addr);

    h2.upload(1);
    h2.body(1, H2_SHARE, true);
    let stored = h2.response(1);
    assert_eq!(stored.status, 201, "{stored:?}");

    drop(h2);
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_a_declared_length_larger_than_the_share_is_answered_413_before_the_body_is_read() {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H2_SHARE);
    let mut h2 = H2::new(addr);

    h2.upload_of(1, Some(H2_SHARE + 1));
    let refused = h2.response(1);
    assert_eq!(refused.status, 413, "{refused:?}");
    no_retry(&refused);

    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_a_body_that_fits_the_share_but_finds_no_room_while_it_arrives_is_answered_503_with_a_retry()
 {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H2_SHARE);
    let mut h2 = H2::new(addr);

    // Most of the share is held by a part of one upload.
    h2.upload(1);
    h2.body(1, 30_000, false);
    wait_for("a part held", || {
        parts_held(server.memory_held(), 1, 30_000)
    });

    // A part of another, which fits a share but not what is left of it:
    // the carrier refuses it while it arrives, for now.
    h2.upload(3);
    h2.body(3, 15_000, false);
    let refused = h2.response(3);
    assert_eq!(refused.status, 503, "{refused:?}");
    retry(&refused);

    // The first, which kept within the share, is stored.
    h2.data(1, b"", true);
    let stored = h2.response(1);
    assert_eq!(stored.status, 201, "{stored:?}");

    drop(h2);
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_a_body_that_fits_the_share_while_the_share_is_busy_is_answered_503_with_a_retry() {
    let runtime = runtime();
    let (server, addr) = server(&runtime, 1 << 20, H2_SHARE);
    let mut h2 = H2::new(addr);

    // Most of the share is held by a part of one upload.
    h2.upload(1);
    h2.body(1, 30_000, false);

    // Another upload, whole, which fits a share but not what is left of
    // it: refused when it would be held while its blob is stored.
    h2.upload(3);
    h2.body(3, 15_000, true);
    let refused = h2.response(3);
    assert_eq!(refused.status, 503, "{refused:?}");
    retry(&refused);

    // The first, which kept within the share, is stored.
    h2.data(1, b"", true);
    let stored = h2.response(1);
    assert_eq!(stored.status, 201, "{stored:?}");

    drop(h2);
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

impl H2 {
    /// Opens `stream` with arbitrary header fields and optional `END_STREAM`.
    fn open(&mut self, stream: u32, fields: &[(&[u8], &[u8])], end: bool) {
        let mut block = Vec::new();
        self.encoder.encode(fields.iter().copied(), &mut block);
        let flags = END_HEADERS | if end { END_STREAM } else { 0 };
        frame(&mut self.io, HEADERS, flags, stream, &block);
    }

    /// Sends `bytes` on `stream` in frames of at most 16 KiB.
    fn send_bytes(&mut self, stream: u32, bytes: &[u8], end: bool) {
        let mut at = 0;
        while bytes.len() - at > 16_384 {
            self.data(stream, &bytes[at..at + 16_384], false);
            at += 16_384;
        }
        self.data(stream, &bytes[at..], end);
    }
}

#[test]
fn over_http2_jmap_answers_limit_for_requests_over_the_share_and_accepts_advertised_size() {
    let runtime = runtime();
    let (server, addr) = jmap_server(&runtime, H2_SHARE);

    // Declared length over the share: limit problem without reading body.
    let mut h2 = H2::new(addr);
    let over_len = (H2_SHARE + 1).to_string();
    h2.open(
        1,
        &[
            (b":method", b"POST"),
            (b":scheme", b"http"),
            (b":path", API_PATH.as_bytes()),
            (b":authority", b"test"),
            (b"content-type", b"application/json"),
            (b"content-length", over_len.as_bytes()),
        ],
        false,
    );
    assert_jmap_limit(&h2.response(1));
    assert!(server.memory_refused().share >= 1);
    drop(h2);

    // Undeclared length, one byte over the share while arriving.
    let mut h2 = H2::new(addr);
    h2.open(
        1,
        &[
            (b":method", b"POST"),
            (b":scheme", b"http"),
            (b":path", API_PATH.as_bytes()),
            (b":authority", b"test"),
            (b"content-type", b"application/json"),
        ],
        false,
    );
    h2.body(1, H2_SHARE + 1, false);
    assert_jmap_limit(&h2.response(1));
    drop(h2);

    // Session advertises maxSizeRequest within the share, and a request of
    // exactly that size succeeds with the same sessionState.
    let mut h2 = H2::new(addr);
    h2.open(
        1,
        &[
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":path", SESSION_PATH.as_bytes()),
            (b":authority", b"test"),
        ],
        true,
    );
    let session_resp = h2.response(1);
    assert_eq!(session_resp.status, 200, "{session_resp:?}");
    let session: Value = serde_json::from_slice(&session_resp.body).unwrap();
    let advertised = session["capabilities"][CORE_CAPABILITY]["maxSizeRequest"]
        .as_u64()
        .unwrap() as usize;
    assert!(advertised > 0 && advertised <= H2_SHARE, "{advertised}");
    let exact = jmap_body(advertised);
    h2.open(
        3,
        &[
            (b":method", b"POST"),
            (b":scheme", b"http"),
            (b":path", API_PATH.as_bytes()),
            (b":authority", b"test"),
            (b"content-type", b"application/json"),
        ],
        false,
    );
    h2.send_bytes(3, &exact, true);
    let ok = h2.response(3);
    assert_eq!(ok.status, 200, "{ok:?}");
    let ok_json: Value = serde_json::from_slice(&ok.body).unwrap();
    assert_eq!(ok_json["sessionState"], session["state"]);
    drop(h2);

    // Body + first call's held bytes == share succeeds when sent in pieces
    // with a pause inside the final 50 bytes before END_STREAM (never 503).
    const TAIL: usize = 50;
    let mut h2 = H2::new(addr);
    let fits = jmap_body(H2_SHARE - JMAP_CALL_HELD);
    h2.open(
        1,
        &[
            (b":method", b"POST"),
            (b":scheme", b"http"),
            (b":path", API_PATH.as_bytes()),
            (b":authority", b"test"),
            (b"content-type", b"application/json"),
        ],
        false,
    );
    let (fits_head, fits_tail) = fits.split_at(fits.len() - TAIL);
    h2.send_bytes(1, fits_head, false);
    wait_for("first piece of fits held", || {
        server.memory_held() == fits_head.len()
    });
    std::thread::sleep(Duration::from_millis(20));
    h2.data(1, fits_tail, true);
    assert_eq!(h2.response(1).status, 200);
    drop(h2);

    // Body + first call's held bytes == share + 1 gets the limit problem
    // (never 503), even when paused inside the final 50 bytes before END_STREAM.
    wait_for("the budget to come back", || server.memory_held() == 0);
    let before = server.memory_refused().share;
    let mut h2 = H2::new(addr);
    let over = jmap_body(H2_SHARE - JMAP_CALL_HELD + 1);
    h2.open(
        1,
        &[
            (b":method", b"POST"),
            (b":scheme", b"http"),
            (b":path", API_PATH.as_bytes()),
            (b":authority", b"test"),
            (b"content-type", b"application/json"),
        ],
        false,
    );
    let (over_head, over_tail) = over.split_at(over.len() - TAIL);
    h2.send_bytes(1, over_head, false);
    wait_for("first piece of over held", || {
        server.memory_held() == over_head.len()
    });
    std::thread::sleep(Duration::from_millis(20));
    h2.data(1, over_tail, true);
    assert_jmap_limit(&h2.response(1));
    assert!(server.memory_refused().share > before);
    drop(h2);

    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

const WINDOW_UPDATE: u8 = 0x8;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;

impl H2 {
    fn new_with_initial_window(addr: SocketAddr, initial_window: u32) -> H2 {
        let mut io = connect(addr);
        io.write_all(PREFACE).unwrap();
        let mut payload = [0u8; 6];
        payload[..2].copy_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
        payload[2..].copy_from_slice(&initial_window.to_be_bytes());
        frame(&mut io, SETTINGS, 0, 0, &payload);
        H2 {
            io,
            encoder: Encoder::new(),
            decoder: Decoder::new(4096, 64 << 10),
        }
    }

    fn window_update(&mut self, stream: u32, increment: u32) -> std::io::Result<()> {
        let len = 4u32;
        let mut head = [0u8; 9];
        head[..3].copy_from_slice(&len.to_be_bytes()[1..]);
        head[3] = WINDOW_UPDATE;
        head[4] = 0;
        head[5..].copy_from_slice(&stream.to_be_bytes());
        self.io.write_all(&head)?;
        self.io.write_all(&increment.to_be_bytes())?;
        self.io.flush()
    }
}

#[test]
fn slow_readers_holding_every_share_of_the_budget_drain_or_drop_so_an_upload_in_pieces_completes() {
    const K: usize = 4;
    const SHARE: usize = 128 * 1024;
    const BUDGET: usize = K * SHARE;
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .configure(|c| {
            c.memory_budget = BUDGET;
            c.memory_reserve = Some(0);
            c.connection_share = Some(SHARE);
            c.h2.min_rate = 1024;
            c.h2.stream_timeout = 150 * 1_000_000;
            c.h2.drain_time = 300 * 1_000_000;
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    // Seed a blob of exactly one connection share so GET /blobs/<id> fills each reader's share.
    let mut seeder = H2::new(addr);
    seeder.upload(1);
    seeder.body(1, SHARE, true);
    let seeded = seeder.response(1);
    assert_eq!(seeded.status, 201, "{seeded:?}");
    let seed_json: Value = serde_json::from_slice(&seeded.body).unwrap();
    let blob_id = seed_json["id"].as_str().unwrap().to_string();
    drop(seeder);
    wait_for("seed upload released", || server.memory_held() == 0);

    // Open K HTTP/2 zero-window readers that hold every share of the budget.
    let mut readers = Vec::with_capacity(K);
    for _ in 0..K {
        let mut h2 = H2::new_with_initial_window(addr, 0);
        let path = format!("/blobs/{blob_id}");
        h2.open(
            1,
            &[
                (b":method", b"GET"),
                (b":scheme", b"http"),
                (b":path", path.as_bytes()),
                (b":authority", b"test"),
            ],
            true,
        );
        readers.push(h2);
    }
    wait_for("slow readers holding all shares", || {
        server.memory_held() >= BUDGET - 4096
    });

    // Trickle WINDOW_UPDATE(1024) every 80 ms on each slow reader while reading
    // incoming frames so they stay reset/drained by drain_time rather than TCP stall.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut handles = Vec::with_capacity(K);
    for mut h2 in readers {
        let stop = stop.clone();
        handles.push(std::thread::spawn(move || {
            let _ = h2.io.set_read_timeout(Some(Duration::from_millis(20)));
            let mut buf = [0u8; 4096];
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                if h2.window_update(1, 1024).is_err() || h2.window_update(0, 1024).is_err() {
                    break;
                }
                if let Ok(0) = h2.io.read(&mut buf) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
        }));
    }

    // Attempt a 2-piece 128 KiB upload; once slow readers drain/drop it completes 201 Created.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut completed = false;
    while Instant::now() < deadline {
        let mut uploader = H2::new(addr);
        uploader.upload(1);
        uploader.body(1, SHARE / 2, false);
        std::thread::sleep(Duration::from_millis(40));
        uploader.body(1, SHARE / 2, true);
        let resp = uploader.response(1);
        if resp.status == 201 {
            completed = true;
            break;
        }
        assert_eq!(resp.status, 503, "unexpected upload status: {resp:?}");
        std::thread::sleep(Duration::from_millis(40));
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }
    assert!(
        completed,
        "2-piece 128 KiB upload did not complete 201 Created while slow readers trickled"
    );

    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}
