//! What a request whose caller the gateway's checks refuse gets, through a
//! running server over HTTP/1.1 and HTTP/2. The checks judge the caller as
//! soon as the head has arrived: the answer is the binding's 401 with its
//! challenge, before any of the body is read, with no `100 Continue`, and
//! never a 413, whatever length the head declares: for a request to the API
//! endpoint and for an upload alike. Where no body is taken, a body is no
//! reason to tell such a caller of a limit either: it gets the same 401 as
//! soon as the body shows itself, by a length in the head or by its first
//! bytes, and a client that expects `100 Continue` there is never told to
//! send the body. What the head alone settles, such as a method the resource does
//! not have, is answered as soon, before any limit on the body is applied.
//! The same over HTTP/3 is in `h3.rs`, beside its QUIC client.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use zero_rs_server::{Protocol, Server};
use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Check, CheckCtx, Checks, Message, Slot, Verdict};
use zr_h2::hpack::{Decoder, Encoder};
use zr_jmap::{
    API_PATH, DOWNLOAD_PATH, EVENT_SOURCE_PATH, JmapBinding, JmapConfig, SESSION_PATH, UPLOAD_PATH,
    WELL_KNOWN_PATH,
};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

/// More than the JMAP binding takes in one request by default.
const OVER_MAX_SIZE_REQUEST: usize = 10_000_001;

/// More than the JMAP binding takes in one upload by default.
const OVER_MAX_SIZE_UPLOAD: usize = 50_000_001;

/// A check that knows a caller only by a bearer token, and refuses one
/// with none as unknown.
struct Tokens;

impl Check for Tokens {
    fn name(&self) -> &'static str {
        "tokens"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        if message.credential.is_empty() {
            return Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "who are you?"));
        }
        message.principal = message.credential.clone();
        Verdict::Pass
    }
}

fn start() -> (Runtime<Ledger>, Server, SocketAddr) {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .binding(Arc::new(JmapBinding::new(JmapConfig::default())))
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Tokens)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    (runtime, server, addr)
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

/// A response: its status, its header fields, names in lower case, and the
/// statuses of the interim responses before it.
#[derive(Debug, Default)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    interim: Vec<u16>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Asserts that this is the binding's answer to a caller with no
    /// credential, and nothing a size or a limit would call for.
    fn assert_unauthorized(&self) {
        assert_eq!(self.status, 401, "{self:?}");
        assert_eq!(self.header("www-authenticate"), Some("Bearer"), "{self:?}");
        assert_eq!(self.interim, Vec::<u16>::new(), "{self:?}");
    }
}

/// Reads one HTTP/1.1 response with a `content-length` body, and any
/// interim responses before it.
fn h1_response(reader: &mut impl BufRead) -> Response {
    let mut response = Response::default();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let status: u16 = line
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
        if status < 200 {
            response.interim.push(status);
            continue;
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        response.status = status;
        response.headers = headers;
        return response;
    }
}

/// The head of a request to the API endpoint over HTTP/1.1, with a body of
/// `length` bytes and the fields in `extra`.
fn h1_head(length: usize, extra: &str) -> String {
    h1_head_of("POST", API_PATH, length, extra)
}

/// The head of a request over HTTP/1.1 with `method` and `path`, a body of
/// `length` bytes and the fields in `extra`.
fn h1_head_of(method: &str, path: &str, length: usize, extra: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nhost: test\r\ncontent-type: application/json\r\n\
         content-length: {length}\r\n{extra}\r\n"
    )
}

/// The path of an upload to the account `A1`.
fn upload_path() -> String {
    format!("{UPLOAD_PATH}A1/")
}

#[test]
fn over_http1_an_anonymous_request_longer_than_the_server_takes_is_answered_401_not_413() {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    stream
        .write_all(h1_head(OVER_MAX_SIZE_REQUEST, "").as_bytes())
        .unwrap();
    let mut reader = BufReader::new(&stream);
    let refused = h1_response(&mut reader);
    refused.assert_unauthorized();
    // The body the head declared was not read: the connection ends.
    assert_eq!(refused.header("connection"), Some("close"), "{refused:?}");
    let mut rest = Vec::new();
    match reader.read_to_end(&mut rest) {
        Ok(_) => assert!(rest.is_empty(), "{rest:?}"),
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset, "{e}"),
    }
    drop(reader);
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_an_anonymous_request_that_expects_100_continue_is_answered_401_without_it() {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    stream
        .write_all(h1_head(100, "expect: 100-continue\r\n").as_bytes())
        .unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    refused.assert_unauthorized();
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_an_anonymous_request_whose_body_is_on_its_way_is_answered_401_and_the_connection_closed()
 {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    stream.write_all(h1_head(1 << 20, "").as_bytes()).unwrap();
    stream.write_all(&[b' '; 64 << 10]).unwrap();
    let mut reader = BufReader::new(&stream);
    let refused = h1_response(&mut reader);
    refused.assert_unauthorized();
    assert_eq!(refused.header("connection"), Some("close"), "{refused:?}");
    drop(reader);
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_caller_with_a_credential_still_meets_the_limit_on_requests() {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    let head = h1_head(OVER_MAX_SIZE_REQUEST, "authorization: Bearer alice\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_eq!(refused.status, 413, "{refused:?}");
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_an_anonymous_request_with_a_body_where_none_is_taken_is_answered_401_not_413() {
    let (runtime, server, addr) = start();
    for path in [
        SESSION_PATH.to_string(),
        WELL_KNOWN_PATH.to_string(),
        format!("{EVENT_SOURCE_PATH}?types=*&closeafter=no&ping=0"),
        format!("{DOWNLOAD_PATH}A1/b1/name?accept=text/plain"),
    ] {
        let mut stream = connect(addr);
        stream
            .write_all(h1_head_of("GET", &path, 10, "").as_bytes())
            .unwrap();
        let refused = h1_response(&mut BufReader::new(&stream));
        refused.assert_unauthorized();
        assert_eq!(
            refused.header("connection"),
            Some("close"),
            "{path}: {refused:?}"
        );
    }
    server.shutdown();
    runtime.shutdown();
}

/// The paths of the binding that take no body: the Session resource, the
/// event source and downloads.
fn no_body_paths() -> [String; 4] {
    [
        SESSION_PATH.to_string(),
        WELL_KNOWN_PATH.to_string(),
        format!("{EVENT_SOURCE_PATH}?types=*&closeafter=no&ping=0"),
        format!("{DOWNLOAD_PATH}A1/b1/name?accept=text/plain"),
    ]
}

/// The head of a `GET` of `path` over HTTP/1.1 with a chunked body, the
/// fields in `extra`, and the first chunk, of ten bytes.
fn h1_chunked_get(path: &str, extra: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nhost: test\r\ntransfer-encoding: chunked\r\n{extra}\r\n\
         a\r\n0123456789\r\n"
    )
}

#[test]
fn over_http1_an_anonymous_request_with_a_chunked_body_where_none_is_taken_is_answered_401_not_413()
{
    let (runtime, server, addr) = start();
    for path in no_body_paths() {
        let mut stream = connect(addr);
        stream
            .write_all(h1_chunked_get(&path, "").as_bytes())
            .unwrap();
        let refused = h1_response(&mut BufReader::new(&stream));
        refused.assert_unauthorized();
        assert_eq!(
            refused.header("connection"),
            Some("close"),
            "{path}: {refused:?}"
        );
    }
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_caller_with_a_credential_is_told_a_body_is_not_taken_where_none_is() {
    let (runtime, server, addr) = start();
    for head in [
        h1_head_of("GET", SESSION_PATH, 10, "authorization: Bearer alice\r\n"),
        h1_chunked_get(SESSION_PATH, "authorization: Bearer alice\r\n"),
    ] {
        let mut stream = connect(addr);
        stream.write_all(head.as_bytes()).unwrap();
        let refused = h1_response(&mut BufReader::new(&stream));
        assert_eq!(refused.status, 413, "{head}: {refused:?}");
    }
    server.shutdown();
    runtime.shutdown();
}

/// How long a client waits, after a head that expects `100 Continue`, for a
/// server that wants the body to say so before it sends the body anyway.
const CONTINUE_WAIT: Duration = Duration::from_millis(100);

#[test]
fn over_http1_a_request_that_expects_100_continue_where_no_body_is_taken_is_never_told_to_send_it()
{
    let (runtime, server, addr) = start();
    let head = |path: &str, extra: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nhost: test\r\ntransfer-encoding: chunked\r\n\
             expect: 100-continue\r\n{extra}\r\n"
        )
    };
    for path in no_body_paths() {
        let mut stream = connect(addr);
        stream.write_all(head(&path, "").as_bytes()).unwrap();
        std::thread::sleep(CONTINUE_WAIT);
        stream.write_all(b"a\r\n0123456789\r\n").unwrap();
        let refused = h1_response(&mut BufReader::new(&stream));
        refused.assert_unauthorized();
    }
    // Nor is a caller with a credential, which is told of the limit.
    let mut stream = connect(addr);
    let head = head(SESSION_PATH, "authorization: Bearer alice\r\n");
    stream.write_all(head.as_bytes()).unwrap();
    std::thread::sleep(CONTINUE_WAIT);
    stream.write_all(b"a\r\n0123456789\r\n").unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(refused.interim, Vec::<u16>::new(), "{refused:?}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_an_anonymous_upload_longer_than_the_server_takes_is_answered_401_not_413() {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    let head = h1_head_of(
        "POST",
        &upload_path(),
        OVER_MAX_SIZE_UPLOAD,
        "expect: 100-continue\r\n",
    );
    stream.write_all(head.as_bytes()).unwrap();
    let mut reader = BufReader::new(&stream);
    let refused = h1_response(&mut reader);
    refused.assert_unauthorized();
    assert_eq!(refused.header("connection"), Some("close"), "{refused:?}");
    drop(reader);
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_caller_with_a_credential_still_meets_the_limit_on_uploads() {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    let head = h1_head_of(
        "POST",
        &upload_path(),
        OVER_MAX_SIZE_UPLOAD,
        "authorization: Bearer alice\r\n",
    );
    stream.write_all(head.as_bytes()).unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_eq!(refused.status, 413, "{refused:?}");
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_method_the_api_endpoint_does_not_have_is_answered_405_before_any_limit() {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    let head = h1_head_of("PUT", API_PATH, OVER_MAX_SIZE_REQUEST, "");
    stream.write_all(head.as_bytes()).unwrap();
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_eq!(refused.status, 405, "{refused:?}");
    assert_eq!(refused.header("allow"), Some("POST"), "{refused:?}");
    assert_eq!(refused.interim, Vec::<u16>::new(), "{refused:?}");
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_an_upload_with_a_method_or_an_account_the_endpoint_does_not_take_is_answered_before_any_limit()
 {
    let (runtime, server, addr) = start();
    for (method, path, status) in [
        ("PUT", upload_path(), 405),
        ("POST", UPLOAD_PATH.to_string(), 404),
    ] {
        let mut stream = connect(addr);
        let head = h1_head_of(method, &path, OVER_MAX_SIZE_UPLOAD, "");
        stream.write_all(head.as_bytes()).unwrap();
        let refused = h1_response(&mut BufReader::new(&stream));
        assert_eq!(refused.status, status, "{method} {path}: {refused:?}");
        assert_eq!(refused.interim, Vec::<u16>::new(), "{refused:?}");
    }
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
/// The error code of a reset that asks only that no more be sent.
const NO_ERROR: u32 = 0;

/// Just enough of an HTTP/2 client to send the head of a request and read
/// what comes back on its stream.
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

    /// Opens `stream` with the head of a request to the API endpoint that
    /// declares `length` bytes of body, with the fields in `extra`.
    fn head(&mut self, stream: u32, length: usize, extra: &[(&[u8], &[u8])]) {
        self.head_at(stream, API_PATH, length, extra);
    }

    /// Opens `stream` with the head of a `POST` to `path` that declares
    /// `length` bytes of body, with the fields in `extra`.
    fn head_at(&mut self, stream: u32, path: &str, length: usize, extra: &[(&[u8], &[u8])]) {
        let length = length.to_string();
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"POST"),
            (b":scheme", b"http"),
            (b":path", path.as_bytes()),
            (b":authority", b"test"),
            (b"content-type", b"application/json"),
            (b"content-length", length.as_bytes()),
        ];
        fields.extend_from_slice(extra);
        let mut block = Vec::new();
        self.encoder.encode(fields, &mut block);
        frame(&mut self.io, HEADERS, END_HEADERS, stream, &block);
    }

    /// Opens `stream` with the head of a `GET` of `path` with the fields in
    /// `extra`, and leaves the stream open for a body.
    fn get(&mut self, stream: u32, path: &str, extra: &[(&[u8], &[u8])]) {
        let mut fields: Vec<(&[u8], &[u8])> = vec![
            (b":method", b"GET"),
            (b":scheme", b"http"),
            (b":path", path.as_bytes()),
            (b":authority", b"test"),
        ];
        fields.extend_from_slice(extra);
        let mut block = Vec::new();
        self.encoder.encode(fields, &mut block);
        frame(&mut self.io, HEADERS, END_HEADERS, stream, &block);
    }

    /// Sends `data` on `stream` in a DATA frame that does not end it.
    fn data(&mut self, stream: u32, data: &[u8]) {
        frame(&mut self.io, DATA, 0, stream, data);
    }

    /// Reads until the response on `stream` is complete, and then until the
    /// stream is reset, if `reset` says it will be: returns the response and
    /// the reset's error code.
    fn response(&mut self, stream: u32, reset: bool) -> (Response, Option<u32>) {
        let mut response = Response::default();
        let mut done = false;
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
                    assert_eq!(flags & END_HEADERS, END_HEADERS, "a header block in pieces");
                    let mut fields = Vec::new();
                    self.decoder.decode(&payload, &mut fields).unwrap();
                    if on != stream {
                        continue;
                    }
                    let mut status = 0;
                    let mut headers = Vec::new();
                    for (name, value) in fields {
                        let name = String::from_utf8(name.to_vec()).unwrap();
                        let value = String::from_utf8(value.to_vec()).unwrap();
                        if name == ":status" {
                            status = value.parse().unwrap();
                        } else {
                            headers.push((name, value));
                        }
                    }
                    if status < 200 {
                        response.interim.push(status);
                    } else {
                        response.status = status;
                        response.headers = headers;
                    }
                    if flags & END_STREAM != 0 {
                        done = true;
                    }
                }
                DATA if on == stream && flags & END_STREAM != 0 => done = true,
                RST_STREAM if on == stream => {
                    assert!(done, "stream {stream} was reset before its answer ended");
                    let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
                    return (response, Some(code));
                }
                GOAWAY => panic!("the server sent GOAWAY"),
                _ => {}
            }
            if done && !reset {
                return (response, None);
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

#[test]
fn over_http2_an_anonymous_request_longer_than_the_server_takes_is_answered_401_not_413() {
    let (runtime, server, addr) = start();
    let mut h2 = H2::new(addr);
    h2.head(1, OVER_MAX_SIZE_REQUEST, &[]);
    let (refused, reset) = h2.response(1, true);
    refused.assert_unauthorized();
    // The body is not wanted: the client is asked to send none of it.
    assert_eq!(reset, Some(NO_ERROR));
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_an_anonymous_request_that_expects_100_continue_is_answered_401_without_it() {
    let (runtime, server, addr) = start();
    let mut h2 = H2::new(addr);
    h2.head(1, 100, &[(b"expect", b"100-continue")]);
    let (refused, reset) = h2.response(1, true);
    refused.assert_unauthorized();
    assert_eq!(reset, Some(NO_ERROR));
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_a_caller_with_a_credential_still_meets_the_limit_on_requests() {
    let (runtime, server, addr) = start();
    let mut h2 = H2::new(addr);
    h2.head(
        1,
        OVER_MAX_SIZE_REQUEST,
        &[(b"authorization", b"Bearer alice")],
    );
    let (refused, _) = h2.response(1, false);
    assert_eq!(refused.status, 413, "{refused:?}");
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_an_anonymous_upload_longer_than_the_server_takes_is_answered_401_not_413() {
    let (runtime, server, addr) = start();
    let mut h2 = H2::new(addr);
    h2.head_at(
        1,
        &upload_path(),
        OVER_MAX_SIZE_UPLOAD,
        &[(b"expect", b"100-continue")],
    );
    let (refused, reset) = h2.response(1, true);
    refused.assert_unauthorized();
    assert_eq!(reset, Some(NO_ERROR));
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_an_anonymous_request_with_a_body_where_none_is_taken_is_answered_401_not_413() {
    let (runtime, server, addr) = start();
    let mut h2 = H2::new(addr);
    let mut stream = 1;
    for path in no_body_paths() {
        // With the length of the body in the head, and with only the body
        // itself to say there is one.
        for declared in [true, false] {
            if declared {
                h2.get(stream, &path, &[(b"content-length", b"10")]);
            } else {
                h2.get(stream, &path, &[]);
                h2.data(stream, b"0123456789");
            }
            let (refused, reset) = h2.response(stream, true);
            refused.assert_unauthorized();
            assert_eq!(reset, Some(NO_ERROR), "{path}");
            stream += 2;
        }
    }
    // A caller with a credential is told of the limit.
    h2.get(stream, SESSION_PATH, &[(b"authorization", b"Bearer alice")]);
    h2.data(stream, b"0123456789");
    let (refused, _) = h2.response(stream, false);
    assert_eq!(refused.status, 413, "{refused:?}");
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_a_request_that_expects_100_continue_where_no_body_is_taken_is_never_told_to_send_it()
{
    let (runtime, server, addr) = start();
    let mut h2 = H2::new(addr);
    let mut stream = 1;
    for path in no_body_paths() {
        h2.get(stream, &path, &[(b"expect", b"100-continue")]);
        std::thread::sleep(CONTINUE_WAIT);
        h2.data(stream, b"0123456789");
        let (refused, reset) = h2.response(stream, true);
        refused.assert_unauthorized();
        assert_eq!(reset, Some(NO_ERROR), "{path}");
        stream += 2;
    }
    // Nor is a caller with a credential, which is told of the limit.
    let fields: [(&[u8], &[u8]); 2] = [
        (b"authorization", b"Bearer alice"),
        (b"expect", b"100-continue"),
    ];
    h2.get(stream, SESSION_PATH, &fields);
    std::thread::sleep(CONTINUE_WAIT);
    h2.data(stream, b"0123456789");
    let (refused, _) = h2.response(stream, false);
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(refused.interim, Vec::<u16>::new(), "{refused:?}");
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http1_a_body_sent_to_healthz_is_refused_at_its_head_and_not_kept() {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    stream
        .write_all(h1_head_of("POST", "/healthz", 1 << 20, "").as_bytes())
        .unwrap();
    stream.write_all(&[b'x'; 64 << 10]).unwrap();
    // Refused before the rest arrives: the body is not kept to be answered
    // 405 once it is whole.
    let refused = h1_response(&mut BufReader::new(&stream));
    assert_eq!(refused.status, 413, "{refused:?}");
    drop(stream);

    // A GET is answered as ever.
    let mut stream = connect(addr);
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .unwrap();
    let answered = h1_response(&mut BufReader::new(&stream));
    assert!(matches!(answered.status, 200 | 503), "{answered:?}");
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

/// The plain binding's upload, whose body it reads.
const BLOBS_PATH: &str = "/blobs";

#[test]
fn over_http1_an_anonymous_upload_to_the_plain_binding_is_answered_401_before_its_body_is_kept() {
    let (runtime, server, addr) = start();
    let mut stream = connect(addr);
    stream
        .write_all(h1_head_of("POST", BLOBS_PATH, 1 << 20, "").as_bytes())
        .unwrap();
    stream.write_all(&[b'x'; 64 << 10]).unwrap();
    let mut reader = BufReader::new(&stream);
    let refused = h1_response(&mut reader);
    refused.assert_unauthorized();
    // The rest of the body is never read: the connection ends.
    assert_eq!(refused.header("connection"), Some("close"), "{refused:?}");
    drop(reader);
    drop(stream);

    // A caller with a credential sends its body in pieces as before.
    let mut stream = connect(addr);
    let head = h1_head_of(
        "POST",
        BLOBS_PATH,
        128 << 10,
        "authorization: Bearer alice\r\n",
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&[b'x'; 64 << 10]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    stream.write_all(&[b'x'; 64 << 10]).unwrap();
    let answered = h1_response(&mut BufReader::new(&stream));
    assert_ne!(answered.status, 401, "{answered:?}");
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_an_anonymous_upload_to_the_plain_binding_is_answered_401_before_its_body_is_kept() {
    let (runtime, server, addr) = start();
    let mut h2 = H2::new(addr);
    h2.head_at(1, BLOBS_PATH, 1 << 20, &[]);
    h2.data(1, &[b'x'; 16_000]);
    let (refused, reset) = h2.response(1, true);
    refused.assert_unauthorized();
    // The rest of the body is not wanted.
    assert_eq!(reset, Some(NO_ERROR));

    // A caller with a credential sends its body in pieces as before.
    h2.head_at(
        3,
        BLOBS_PATH,
        32_000,
        &[(b"authorization", b"Bearer alice")],
    );
    h2.data(3, &[b'x'; 16_000]);
    std::thread::sleep(Duration::from_millis(100));
    frame(&mut h2.io, DATA, END_STREAM, 3, &[b'x'; 16_000]);
    let (answered, _) = h2.response(3, false);
    assert_ne!(answered.status, 401, "{answered:?}");
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}

/// A check that knows a caller by its bearer token alone, refuses one with
/// none, and counts the messages it is given.
#[derive(Clone, Default)]
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl Check for Counted {
    fn name(&self) -> &'static str {
        "counted"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        self.0.fetch_add(1, Ordering::Relaxed);
        if message.credential.is_empty() {
            return Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "who are you?"));
        }
        message.principal = message.credential.clone();
        Verdict::Pass
    }

    fn credential_only(&self) -> bool {
        true
    }
}

/// A server with only the plain binding, whose authentication check counts
/// what it is given.
fn start_counted() -> (Runtime<Ledger>, Server, SocketAddr, Counted) {
    let runtime = Runtime::builder(Ledger).memory().start().unwrap();
    let check = Counted::default();
    let made = check.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(made.clone())))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    (runtime, server, addr, check)
}

/// A command of the plain binding, whose body it reads.
const COMMAND_PATH: &str = "/c/pay?key=k1";

#[test]
fn over_http1_a_caller_whose_body_arrives_in_pieces_is_judged_once_by_a_check_of_its_credential() {
    let (runtime, server, addr, check) = start_counted();
    let mut stream = connect(addr);
    let head = h1_head_of(
        "POST",
        COMMAND_PATH,
        128 << 10,
        "authorization: Bearer alice\r\n",
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&[b'x'; 64 << 10]).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    stream.write_all(&[b'x'; 64 << 10]).unwrap();
    let answered = h1_response(&mut BufReader::new(&stream));
    assert_ne!(answered.status, 401, "{answered:?}");
    assert_eq!(check.count(), 1);
    drop(stream);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_http2_a_caller_whose_body_arrives_in_pieces_is_judged_once_by_a_check_of_its_credential() {
    let (runtime, server, addr, check) = start_counted();
    let mut h2 = H2::new(addr);
    h2.head_at(
        1,
        COMMAND_PATH,
        32_000,
        &[(b"authorization", b"Bearer alice")],
    );
    h2.data(1, &[b'x'; 16_000]);
    std::thread::sleep(Duration::from_millis(100));
    frame(&mut h2.io, DATA, END_STREAM, 1, &[b'x'; 16_000]);
    let (answered, _) = h2.response(1, false);
    assert_ne!(answered.status, 401, "{answered:?}");
    assert_eq!(check.count(), 1);
    drop(h2);
    server.shutdown();
    runtime.shutdown();
}
