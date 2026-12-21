//! The two modes of the sample server that the conformance scripts run
//! against: a WebSocket endpoint that echoes each message, and an SMTP
//! listener that takes mail. Each is off unless its option is given. The
//! tests start the `zr-ledger` program on loopback ports the system picks
//! and talk to it with clients written here over plain sockets.

use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(30);

/// The key of the opening handshake in RFC 6455 section 1.3, and the value
/// that accepts it.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// AUTH PLAIN for the user `smith@client.test`, with the password
/// `token-1` (which the mail mode knows) and with the password `wrong`.
const AUTH_KNOWN: &str = "AUTH PLAIN AHNtaXRoQGNsaWVudC50ZXN0AHRva2VuLTE=\r\n";
const AUTH_OTHER: &str = "AUTH PLAIN AHNtaXRoQGNsaWVudC50ZXN0AHdyb25n\r\n";

/// One `zr-ledger` process. It is killed when this is dropped.
struct Ledger {
    child: Child,
    /// Each line it prints, with when it came from its start.
    lines: Receiver<(Duration, String)>,
    said: Vec<String>,
    /// What it writes to its standard error, each line with when it came.
    errors: Option<JoinHandle<Vec<(Duration, String)>>>,
}

impl Ledger {
    /// Starts the program with `args` and waits until it has printed
    /// `listeners` lines that say where it listens.
    fn start(args: &[&str], listeners: usize) -> Ledger {
        let began = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_zr-ledger"))
            .args(args)
            .args(["--seconds", "120"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the program started");
        let stdout = child.stdout.take().expect("a pipe");
        let stderr = child.stderr.take().expect("a pipe");
        let (send, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send((began.elapsed(), line)).is_err() {
                    return;
                }
            }
        });
        let errors = std::thread::spawn(move || {
            BufReader::new(stderr)
                .lines()
                .map_while(Result::ok)
                .map(|line| (began.elapsed(), line))
                .collect()
        });
        let mut ledger = Ledger {
            child,
            lines,
            said: Vec::new(),
            errors: Some(errors),
        };
        let mut when = Vec::new();
        let until = Instant::now() + PATIENCE;
        while ledger.said.len() < listeners {
            let left = until.saturating_duration_since(Instant::now());
            match ledger.lines.recv_timeout(left) {
                Ok((at, line)) => {
                    ledger.said.push(line);
                    when.push(at);
                }
                Err(RecvTimeoutError::Timeout) => {
                    panic!("no {listeners} lines in {PATIENCE:?}; {}", ledger.end(when))
                }
                Err(RecvTimeoutError::Disconnected) => {
                    panic!("the program ended; {}", ledger.end(when))
                }
            }
        }
        ledger
    }

    /// Ends the program, and says how it ended, what it printed (of which
    /// `when` gives when each line of `said` came) and what it wrote to its
    /// standard error, each line with when it came from its start.
    fn end(&mut self, mut when: Vec<Duration>) -> String {
        let _ = self.child.kill();
        let mut story = match self.child.wait() {
            Ok(status) => status.to_string(),
            Err(e) => e.to_string(),
        };
        while let Ok((at, line)) = self.lines.recv_timeout(Duration::from_secs(1)) {
            self.said.push(line);
            when.push(at);
        }
        for (at, line) in when.iter().zip(&self.said) {
            let _ = write!(story, "\n  printed at {at:.3?}: {line}");
        }
        let errors = self.errors.take().and_then(|errors| errors.join().ok());
        for (at, line) in errors.unwrap_or_default() {
            let _ = write!(story, "\n  wrote at {at:.3?}: {line}");
        }
        story
    }

    /// The address on the line that holds `text`.
    fn addr(&self, text: &str) -> SocketAddr {
        let line = self
            .said
            .iter()
            .find(|line| line.contains(text))
            .unwrap_or_else(|| panic!("no line with {text:?} in {:?}", self.said));
        let after = line.split(" on ").nth(1).expect("a line with an address");
        let at = after.split([',', ' ']).next().unwrap();
        at.parse().expect("an address")
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).expect("the listener is there");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

/// Reads up to the end of the head of an HTTP response, a byte at a time so
/// that nothing after it is taken.
fn read_head(stream: &mut impl Read) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).expect("the response head");
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// The status code of a response head.
fn status_of(head: &str) -> u16 {
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

// ---- the WebSocket endpoint ----

/// The request that opens a WebSocket on `path`.
fn upgrade(path: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {KEY}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
}

/// A frame from a client: masked, as RFC 6455 requires.
fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
    let mut out = vec![(u8::from(fin) << 7) | opcode];
    match payload.len() {
        n if n < 126 => out.push(0x80 | n as u8),
        n if n < 65536 => {
            out.push(0x80 | 126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(0x80 | 127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(&MASK);
    out.extend(payload.iter().enumerate().map(|(i, b)| b ^ MASK[i % 4]));
    out
}

/// A frame from the server, which is not masked.
#[derive(Debug, PartialEq)]
struct Frame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

fn read_frame(stream: &mut impl Read) -> Option<Frame> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).ok()?;
    assert_eq!(head[1] & 0x80, 0, "the server masked a frame");
    let len = match head[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            stream.read_exact(&mut b).ok()?;
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            stream.read_exact(&mut b).ok()?;
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    Some(Frame {
        fin: head[0] & 0x80 != 0,
        opcode: head[0] & 0x0f,
        payload,
    })
}

/// A WebSocket opened on `path` of `addr`.
fn open_socket(addr: SocketAddr, path: &str) -> TcpStream {
    let mut stream = connect(addr);
    stream.write_all(upgrade(path).as_bytes()).unwrap();
    let head = read_head(&mut stream);
    assert_eq!(status_of(&head), 101, "{head}");
    assert!(head.contains(ACCEPT), "{head}");
    stream
}

const TEXT: u8 = 1;
const BINARY: u8 = 2;
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

fn echoing() -> (Ledger, SocketAddr) {
    let ledger = Ledger::start(&["--http", "127.0.0.1:0", "--ws-echo", "/echo"], 1);
    let addr = ledger.addr("Http on");
    (ledger, addr)
}

#[test]
fn the_echo_endpoint_sends_a_text_and_a_binary_message_back_unchanged() {
    let (_ledger, addr) = echoing();
    let mut stream = open_socket(addr, "/echo");
    let big = vec![0xa5u8; 70_000];
    for (opcode, payload) in [
        (TEXT, "hello, world".as_bytes().to_vec()),
        (BINARY, vec![0, 1, 2, 255, 254]),
        (TEXT, Vec::new()),
        (BINARY, big),
    ] {
        stream.write_all(&frame(true, opcode, &payload)).unwrap();
        let got = read_frame(&mut stream).expect("an echo");
        assert_eq!(
            got,
            Frame {
                fin: true,
                opcode,
                payload
            }
        );
    }
}

#[test]
fn a_message_in_three_fragments_with_a_ping_between_comes_back_as_one_message() {
    let (_ledger, addr) = echoing();
    let mut stream = open_socket(addr, "/echo");
    stream.write_all(&frame(false, TEXT, b"Hel")).unwrap();
    stream.write_all(&frame(true, PING, b"p")).unwrap();
    stream.write_all(&frame(false, 0, b"lo, ")).unwrap();
    stream.write_all(&frame(true, 0, b"world")).unwrap();
    let mut got = vec![
        read_frame(&mut stream).expect("a frame"),
        read_frame(&mut stream).expect("a frame"),
    ];
    got.sort_by_key(|frame| frame.opcode);
    assert_eq!(
        got,
        [
            Frame {
                fin: true,
                opcode: TEXT,
                payload: b"Hello, world".to_vec()
            },
            Frame {
                fin: true,
                opcode: PONG,
                payload: b"p".to_vec()
            },
        ]
    );
}

#[test]
fn a_close_comes_back_with_the_same_code() {
    let (_ledger, addr) = echoing();
    for code in [1000u16, 4000] {
        let mut stream = open_socket(addr, "/echo");
        stream
            .write_all(&frame(true, CLOSE, &code.to_be_bytes()))
            .unwrap();
        let got = read_frame(&mut stream).expect("the Close");
        assert_eq!(got.opcode, CLOSE, "{got:?}");
        assert_eq!(got.payload[..2], code.to_be_bytes(), "{got:?}");
        // The server ends the connection after its Close.
        let mut rest = Vec::new();
        stream
            .read_to_end(&mut rest)
            .expect("the server ends the connection");
        assert!(rest.is_empty(), "{rest:?}");
    }
}

#[test]
fn a_text_message_that_is_not_utf8_is_closed_with_1007() {
    let (_ledger, addr) = echoing();
    let mut stream = open_socket(addr, "/echo");
    stream
        .write_all(&frame(true, TEXT, &[0x66, 0xff, 0xfe]))
        .unwrap();
    let got = read_frame(&mut stream).expect("the Close");
    assert_eq!(got.opcode, CLOSE, "{got:?}");
    assert_eq!(got.payload[..2], 1007u16.to_be_bytes(), "{got:?}");
}

#[test]
fn without_the_option_the_echo_path_is_answered_as_any_other_path() {
    let ledger = Ledger::start(&["--http", "127.0.0.1:0"], 1);
    let addr = ledger.addr("Http on");
    let mut answers = Vec::new();
    for path in ["/echo", "/nowhere"] {
        let mut stream = connect(addr);
        stream.write_all(upgrade(path).as_bytes()).unwrap();
        let head = read_head(&mut stream);
        answers.push(status_of(&head));
    }
    assert_ne!(answers[0], 101);
    assert_eq!(answers[0], answers[1]);
}

// ---- the mail-accepting listener ----

/// The mail mode on ports the system picks: where it takes mail over SMTP,
/// and where it answers over HTTP.
fn mailing() -> (Ledger, SocketAddr, SocketAddr) {
    let ledger = Ledger::start(
        &[
            "--http",
            "127.0.0.1:0",
            "--mail-accept",
            "127.0.0.1:0",
            "--mail-http",
            "127.0.0.1:0",
        ],
        3,
    );
    let smtp = ledger.addr("accepting mail");
    let http = ledger.addr("counts and content");
    (ledger, smtp, http)
}

/// The next reply of an SMTP server: its code and all its lines. It reads a
/// byte at a time, so that nothing of what follows is taken before a switch
/// to TLS.
fn smtp_reply(stream: &mut impl Read) -> (u16, String) {
    let mut all = String::new();
    loop {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            stream.read_exact(&mut byte).expect("a reply");
            line.push(byte[0]);
        }
        let line = String::from_utf8(line).unwrap();
        all.push_str(&line);
        if line.as_bytes()[3] == b' ' {
            return (line[..3].parse().unwrap(), all);
        }
    }
}

/// Sends each line and checks the reply code that follows it.
fn exchange(stream: &mut (impl Read + Write), lines: &[(&str, u16)]) -> String {
    let mut last = String::new();
    for (line, code) in lines {
        stream.write_all(line.as_bytes()).unwrap();
        let (got, text) = smtp_reply(stream);
        assert_eq!(got, *code, "{line:?} got {text:?}");
        last = text;
    }
    last
}

/// A session that has said EHLO, with the greeting read.
fn session(smtp: SocketAddr) -> TcpStream {
    let mut stream = connect(smtp);
    assert_eq!(smtp_reply(&mut stream).0, 220);
    exchange(&mut stream, &[("EHLO client.test\r\n", 250)]);
    stream
}

/// How many messages `mailbox` holds, as the mail mode's HTTP listener says.
fn count(http: SocketAddr, mailbox: &str) -> u64 {
    let mut stream = connect(http);
    let request =
        format!("GET /q/count?key={mailbox} HTTP/1.1\r\nHost: l\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    assert_eq!(status_of(&text), 200, "{text}");
    text.rsplit("\r\n\r\n")
        .next()
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

#[test]
fn a_mail_to_a_mailbox_is_answered_250_and_counted() {
    let (_ledger, smtp, http) = mailing();
    assert_eq!(count(http, "ann@example.test"), 0);
    let mut stream = session(smtp);
    exchange(
        &mut stream,
        &[
            ("MAIL FROM:<a@client.test>\r\n", 250),
            ("RCPT TO:<ann@example.test>\r\n", 250),
            ("DATA\r\n", 354),
        ],
    );
    stream
        .write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
        .unwrap();
    let (code, text) = smtp_reply(&mut stream);
    assert_eq!(code, 250, "{text}");
    assert!(text.starts_with("250 2.0.0 OK "), "{text}");
    let until = Instant::now() + PATIENCE;
    while count(http, "ann@example.test") != 1 {
        assert!(Instant::now() < until, "the mail was not counted");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_mail_to_a_mailbox_that_is_closed_is_answered_550() {
    let (_ledger, smtp, http) = mailing();
    let mut stream = session(smtp);
    exchange(
        &mut stream,
        &[
            ("MAIL FROM:<a@client.test>\r\n", 250),
            ("RCPT TO:<nobody@example.test>\r\n", 250),
            ("DATA\r\n", 354),
        ],
    );
    stream
        .write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
        .unwrap();
    let (code, text) = smtp_reply(&mut stream);
    assert_eq!(code, 550, "{text}");
    assert!(text.starts_with("550 5.7.1 "), "{text}");
    assert_eq!(count(http, "nobody@example.test"), 0);
}

/// A session upgraded to TLS with STARTTLS, which has said EHLO again.
fn secure_session(smtp: SocketAddr) -> StreamOwned<ClientConnection, TcpStream> {
    let mut stream = session(smtp);
    exchange(&mut stream, &[("STARTTLS\r\n", 220)]);
    let config = zr_transport::insecure_client_config(&[b"smtp"]);
    let name = ServerName::try_from("localhost").unwrap();
    let mut tls = StreamOwned::new(ClientConnection::new(config, name).unwrap(), stream);
    exchange(&mut tls, &[("EHLO client.test\r\n", 250)]);
    tls
}

#[test]
fn auth_with_the_test_credential_is_taken_and_with_another_is_refused() {
    let (_ledger, smtp, _http) = mailing();
    let mut tls = secure_session(smtp);
    exchange(&mut tls, &[(AUTH_OTHER, 535), (AUTH_KNOWN, 235)]);
    // A session that was let in takes a mail.
    exchange(
        &mut tls,
        &[
            ("MAIL FROM:<smith@client.test>\r\n", 250),
            ("RCPT TO:<bob@example.test>\r\n", 250),
            ("DATA\r\n", 354),
        ],
    );
    tls.write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n").unwrap();
    let (code, text) = smtp_reply(&mut tls);
    assert_eq!(code, 250, "{text}");
    exchange(&mut tls, &[("QUIT\r\n", 221)]);
}

// ---- JMAP over shared ledger state & standalone SMTP STARTTLS ----

/// Sends one HTTP/1.1 request with `Connection: close` and returns `(status, body)`.
fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: &str,
) -> (u16, String) {
    let mut stream = connect(addr);
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{extra_headers}\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut text = String::new();
    stream.read_to_string(&mut text).unwrap();
    let status = status_of(&text);
    let resp_body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, resp_body)
}

#[test]
fn jmap_endpoints_share_state_with_plain_http_and_round_trip_idempotent_replies() {
    let ledger = Ledger::start(&["--http", "127.0.0.1:0"], 1);
    let http = ledger.addr("Http on");

    let (session_status, session_body) = http_request(http, "GET", "/.well-known/jmap", "", "");
    assert_eq!(session_status, 200, "{session_body}");
    let session: serde_json::Value = serde_json::from_str(&session_body).unwrap();
    assert_eq!(session["apiUrl"], "/jmap/api");
    assert!(session["capabilities"]["urn:ietf:params:jmap:core"].is_object());

    let api_body = serde_json::json!({
        "using": ["urn:ietf:params:jmap:core"],
        "methodCalls": [
            ["Core/echo", { "hello": "world" }, "c0"],
            ["Balance/deposit", { "accountId": "alice", "amount": 17 }, "c1"],
            ["Balance/get", { "accountId": "alice" }, "c2"],
            ["Balance/withdraw", { "accountId": "alice", "amount": 50 }, "c3"],
            ["Balance/withdraw", { "accountId": "alice", "amount": 5 }, "c4"],
            ["Balance/total", { "accountId": "alice" }, "c5"],
            ["Nope/unknown", { "accountId": "alice" }, "c6"]
        ]
    })
    .to_string();
    let (status, body) = http_request(
        http,
        "POST",
        "/jmap/api",
        "Content-Type: application/json\r\n",
        &api_body,
    );
    assert_eq!(status, 200, "{body}");
    let resp: serde_json::Value = serde_json::from_str(&body).unwrap();
    let calls = resp["methodResponses"].as_array().unwrap();
    assert_eq!(calls.len(), 7, "{resp}");
    assert_eq!(
        calls[0],
        serde_json::json!(["Core/echo", { "hello": "world" }, "c0"])
    );
    assert_eq!(
        calls[1],
        serde_json::json!(["Balance/deposit", { "balance": 17 }, "c1"])
    );
    assert_eq!(
        calls[2],
        serde_json::json!(["Balance/get", { "balance": 17 }, "c2"])
    );
    assert_eq!(
        calls[3],
        serde_json::json!(["error", { "type": "overdrawn", "balance": 17, "wanted": 50 }, "c3"])
    );
    assert_eq!(
        calls[4],
        serde_json::json!(["Balance/withdraw", { "balance": 12 }, "c4"])
    );
    assert_eq!(
        calls[5],
        serde_json::json!(["Balance/total", { "total": 12 }, "c5"])
    );
    assert_eq!(calls[6][0], "error");
    assert_eq!(calls[6][1]["type"], "unknownMethod");
    assert_eq!(calls[6][2], "c6");

    // Verify idempotent JSON reply round-tripping through encode_reply / decode_reply.
    let idem_body = serde_json::json!({
        "using": ["urn:ietf:params:jmap:core"],
        "methodCalls": [
            ["Balance/deposit", { "accountId": "alice", "amount": 3 }, "r0"]
        ]
    })
    .to_string();
    let headers = "Content-Type: application/json\r\nIdempotency-Key: jmap-idem-1\r\n";
    let (s1, b1) = http_request(http, "POST", "/jmap/api", headers, &idem_body);
    let (s2, b2) = http_request(http, "POST", "/jmap/api", headers, &idem_body);
    assert_eq!((s1, s2), (200, 200));
    let r1: serde_json::Value = serde_json::from_str(&b1).unwrap();
    let r2: serde_json::Value = serde_json::from_str(&b2).unwrap();
    assert_eq!(
        r1["methodResponses"][0],
        serde_json::json!(["Balance/deposit", { "balance": 15 }, "r0"])
    );
    assert_eq!(
        r2["methodResponses"][0],
        serde_json::json!(["Balance/deposit", { "balance": 15 }, "r0"])
    );

    // Cross-protocol read over the plain HTTP binding sees the exact same balance.
    let (q_status, q_body) = http_request(http, "GET", "/q/balance?key=alice", "", "");
    assert_eq!(q_status, 200, "{q_body}");
    assert_eq!(q_body.trim(), "15");
}

#[test]
fn standalone_smtp_advertises_and_upgrades_starttls() {
    let ledger = Ledger::start(&["--smtp", "127.0.0.1:0"], 1);
    let smtp = ledger.addr("Smtp on");

    let mut plain = connect(smtp);
    assert_eq!(smtp_reply(&mut plain).0, 220);
    let ehlo = exchange(&mut plain, &[("EHLO client.test\r\n", 250)]);
    assert!(
        ehlo.contains("STARTTLS"),
        "expected STARTTLS in EHLO: {ehlo:?}"
    );
    exchange(&mut plain, &[("QUIT\r\n", 221)]);

    let mut tls = secure_session(smtp);
    exchange(&mut tls, &[("QUIT\r\n", 221)]);
}
