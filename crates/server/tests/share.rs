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

use zero_rs_server::{Protocol, Server};
use zr_h2::hpack::{Decoder, Encoder};
use zr_jmap::{JmapBinding, JmapConfig};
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
/// of `share` for each connection.
fn server(runtime: &Runtime<Ledger>, budget: usize, share: usize) -> (Server, SocketAddr) {
    let server = Server::builder(runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .configure(|c| {
            c.memory_budget = budget;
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

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A response: its status and its header fields, names in lower case.
#[derive(Debug)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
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
    Response { status, headers }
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

#[test]
fn a_jmap_request_larger_than_the_share_is_answered_413_before_its_body_is_read() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .binding(Arc::new(JmapBinding::new(JmapConfig::default())))
        .configure(|c| {
            c.memory_budget = 1 << 20;
            c.connection_share = Some(H1_SHARE);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    // Well within maxSizeRequest, and more than the connection may hold.
    let mut stream = connect(addr);
    let head = format!(
        "POST /jmap/api HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n",
        H1_SHARE + 1
    );
    stream.write_all(head.as_bytes()).unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_eq!(refused.status, 413, "{refused:?}");
    no_retry(&refused);

    drop(stream);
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
                DATA if on == stream && flags & END_STREAM != 0 => return response,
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

    // A whole share, then a byte with the end of the stream: the carrier
    // hands the body on whole, and it could never be held while its blob
    // is stored.
    h2.upload(1);
    h2.body(1, H2_SHARE, false);
    h2.data(1, b"x", true);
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
    wait_for("a part held", || server.memory_held() == 30_000);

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
