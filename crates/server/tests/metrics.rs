//! What an edge counts by protocol, and `GET /metrics`, over real sockets
//! on the loopback interface; and the claim the counters are built for:
//! while a partition's queue is full they are read at once and exactly,
//! through the runtime's handle, through `GET /metrics`, and through
//! `zr-ctl`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use zero_rs_server::{EdgeStats, Protocol, Server, ServerError, TlsSettings};
use zr_client::{BatchCmd, Client};
use zr_core::{Log, PartitionId, RefusalCode, SnapshotStore, StoreError};
use zr_gateway::{Message, Reply, codec};
use zr_h2::hpack::{Decoder, Encoder};
use zr_runtime::{Outcome, Runtime, RuntimeError, Storage};
use zr_testkit::ledger::{Balance, Command};
use zr_testkit::{Ledger, MemLog};
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};
use zr_web::ws;

const LOCAL: &str = "127.0.0.1:0";

/// What every protocol is called, in the order an edge reports them.
const PROTOCOLS: [&str; 8] = ["h1", "h2", "h3", "ws", "zr1", "mqtt", "smtp", "smtps"];

/// Two partitions and somewhere to keep blobs, which SMTP needs.
fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    LOCAL.parse().unwrap()
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

fn tls_client(addr: SocketAddr, alpn: &[&[u8]]) -> StreamOwned<ClientConnection, TcpStream> {
    let config = zr_transport::insecure_client_config(alpn);
    let name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    StreamOwned::new(conn, connect(addr))
}

/// A response read off an HTTP/1.1 connection.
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
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn text(&self) -> &str {
        std::str::from_utf8(&self.body).unwrap()
    }
}

/// Reads one response with a `content-length` body, or none.
fn read_response(reader: &mut impl BufRead) -> Response {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status = line
        .split(' ')
        .nth(1)
        .unwrap_or_else(|| panic!("no status in {line:?}"));
    let status = status.parse().unwrap();
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let length: usize = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.parse().unwrap())
        .unwrap_or(0);
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    Response {
        status,
        headers,
        body,
    }
}

fn request(method: &str, target: &str, body: &str) -> String {
    format!(
        "{method} {target} HTTP/1.1\r\nhost: test\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Sends one request on a connection of its own and reads the response.
fn http(addr: SocketAddr, method: &str, target: &str, body: &str) -> Response {
    let mut reader = BufReader::new(connect(addr));
    reader
        .get_mut()
        .write_all(request(method, target, body).as_bytes())
        .unwrap();
    read_response(&mut reader)
}

/// Sends one request on a keep-alive connection and reads the response.
fn exchange<S: Read + Write>(
    conn: &mut BufReader<S>,
    method: &str,
    target: &str,
    body: &str,
) -> Response {
    conn.get_mut()
        .write_all(request(method, target, body).as_bytes())
        .unwrap();
    read_response(conn)
}

/// The value of the one sample of `series`, written as its name and its
/// labels.
fn sample(text: &str, series: &str) -> u64 {
    let found: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .collect();
    assert_eq!(found.len(), 1, "{series} in:\n{text}");
    found[0].parse().unwrap()
}

/// The protocols that show anything on an edge: each with its open
/// connections and its requests.
fn shown(stats: &EdgeStats) -> Vec<(&'static str, u64, u64)> {
    stats
        .protocols
        .iter()
        .filter(|p| p.open > 0 || p.requests > 0)
        .map(|p| (p.name, p.open, p.requests))
        .collect()
}

/// Waits until the one edge holds `connections`, shows `expected` and has
/// had `backend` messages refused by its backend, and returns what it
/// shows. An edge publishes at the end of each turn of its loop, so what a
/// client has just done may take a turn to show: a refusal among them,
/// which the edge writes to the client in the turn it counts it.
fn edge_shows(
    server: &Server,
    connections: u64,
    expected: &[(&str, u64, u64)],
    backend: u64,
) -> EdgeStats {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut edges = server.edge_stats();
        assert_eq!(edges.len(), 1);
        let stats = edges.remove(0);
        if stats.connections == connections
            && shown(&stats) == expected
            && stats.gateway.backend == backend
        {
            return stats;
        }
        assert!(
            Instant::now() < deadline,
            "the edge shows {stats:?}, not {connections} connections, {expected:?} \
             and {backend} refused by the backend"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Checks that a scrape shows, for edge 0, what `expected` says of each
/// protocol and nothing for the others.
fn scrape_shows(text: &str, connections: u64, expected: &[(&str, u64, u64)]) {
    for name in PROTOCOLS {
        let (open, requests) = expected
            .iter()
            .find(|(n, ..)| *n == name)
            .map_or((0, 0), |&(_, open, requests)| (open, requests));
        let labels = format!("{{edge=\"0\",protocol=\"{name}\"}}");
        assert_eq!(
            sample(text, &format!("zr_edge_open{labels}")),
            open,
            "{name}"
        );
        assert_eq!(
            sample(text, &format!("zr_edge_requests_total{labels}")),
            requests,
            "{name}"
        );
    }
    assert_eq!(sample(text, "zr_edge_connections{edge=\"0\"}"), connections);
    let routed: u64 = expected.iter().map(|&(_, _, requests)| requests).sum();
    assert_eq!(sample(text, "zr_gateway_routed_total{edge=\"0\"}"), routed);
}

/// Sends one request on a new HTTP/2 connection over `io` and reads the
/// response: its status and its body.
fn h2_request<S: Read + Write>(io: &mut S, method: &str, path: &str, body: &str) -> (u16, String) {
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
    const PADDED: u8 = 0x8;
    const PRIORITY: u8 = 0x20;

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

    io.write_all(PREFACE).unwrap();
    write_frame(io, SETTINGS, 0, 0, &[]);
    let mut block = Vec::new();
    let fields: [(&[u8], &[u8]); 4] = [
        (b":method", method.as_bytes()),
        (b":scheme", b"http"),
        (b":path", path.as_bytes()),
        (b":authority", b"localhost"),
    ];
    Encoder::new().encode(fields, &mut block);
    write_frame(io, HEADERS, END_HEADERS, 1, &block);
    write_frame(io, DATA, END_STREAM, 1, body.as_bytes());
    io.flush().unwrap();

    let mut decoder = Decoder::new(4096, 64 << 10);
    let mut status = 0;
    let mut answer = Vec::new();
    loop {
        let mut head = [0u8; 9];
        io.read_exact(&mut head).unwrap();
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut payload = vec![0; len];
        io.read_exact(&mut payload).unwrap();
        let mut content = &payload[..];
        if matches!(kind, DATA | HEADERS) && flags & PADDED != 0 {
            let pad = content[0] as usize;
            content = &content[1..content.len() - pad];
        }
        match kind {
            SETTINGS if flags & ACK == 0 => {
                write_frame(io, SETTINGS, ACK, 0, &[]);
                io.flush().unwrap();
            }
            PING if flags & ACK == 0 => {
                write_frame(io, PING, ACK, 0, &payload);
                io.flush().unwrap();
            }
            HEADERS if stream == 1 => {
                assert!(flags & END_HEADERS != 0, "a header block in pieces");
                if flags & PRIORITY != 0 {
                    content = &content[5..];
                }
                let mut fields = Vec::new();
                decoder.decode(content, &mut fields).unwrap();
                for (name, value) in &fields {
                    if &name[..] == b":status" {
                        status = std::str::from_utf8(value).unwrap().parse().unwrap();
                    }
                }
            }
            DATA if stream == 1 => answer.extend_from_slice(content),
            RST_STREAM | GOAWAY => panic!("the server ended the exchange: {payload:?}"),
            _ => {}
        }
        if stream == 1 && matches!(kind, DATA | HEADERS) && flags & END_STREAM != 0 {
            return (status, String::from_utf8(answer).unwrap());
        }
    }
}

/// Sends one command in the native protocol over `io` and reads its reply.
fn native_command<S: Read + Write>(io: &mut S, name: &str, key: &str, payload: &str) -> Reply {
    let mut codec = zr_wire::ClientCodec::new(zr_wire::ClientConfig::default());
    let id = codec
        .request(Message::command(
            0,
            name.to_string(),
            key.to_string(),
            payload.to_string(),
        ))
        .unwrap();
    io.write_all(codec.output()).unwrap();
    let n = codec.output().len();
    codec.advance(n);
    let mut buf = [0u8; 4096];
    loop {
        let n = io.read(&mut buf).unwrap();
        assert!(n > 0, "the connection was closed");
        let mut input = &buf[..n];
        while !input.is_empty() {
            match codec.receive(&mut input).unwrap() {
                Some(zr_wire::ClientEvent::Outbound(out)) => {
                    assert_eq!(out.request, id);
                    return out.reply;
                }
                Some(other) => panic!("{other:?}"),
                None => {}
            }
        }
    }
}

fn accepted(reply: Reply) -> String {
    match reply {
        Reply::Accepted { body, .. } => String::from_utf8(body.to_vec()).unwrap(),
        other => panic!("expected the command to be accepted, got {other:?}"),
    }
}

/// A WebSocket over HTTP/1.1 that speaks the gateway's encoding.
struct WebSocket {
    conn: BufReader<TcpStream>,
    decoder: ws::Decoder,
}

impl WebSocket {
    fn open(addr: SocketAddr) -> WebSocket {
        let mut conn = BufReader::new(connect(addr));
        conn.get_mut()
            .write_all(
                b"GET /ws HTTP/1.1\r\nhost: test\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
                  sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-protocol: zr.v1\r\n\
                  sec-websocket-version: 13\r\n\r\n",
            )
            .unwrap();
        let response = read_response(&mut conn);
        assert_eq!(response.status, 101, "{response:?}");
        WebSocket {
            conn,
            decoder: ws::Decoder::client(1 << 20),
        }
    }

    /// Sends `message` and reads the reply to it.
    fn call(&mut self, message: Message) -> Reply {
        let request = message.request;
        let mut encoded = Vec::new();
        codec::encode_message(&message, &mut encoded);
        let mut frame = Vec::new();
        ws::encode_message(&mut frame, &encoded, true, Some([7, 1, 7, 1]));
        self.conn.get_mut().write_all(&frame).unwrap();
        loop {
            let buf = self.conn.fill_buf().unwrap();
            assert!(!buf.is_empty(), "the WebSocket's connection was closed");
            let mut input = buf;
            let event = self.decoder.decode(&mut input).unwrap();
            let used = buf.len() - input.len();
            self.conn.consume(used);
            match event {
                Some(ws::WsEvent::Message { data, binary: true }) => {
                    let out = codec::decode_outbound(&data).unwrap();
                    assert_eq!(out.request, request);
                    return out.reply;
                }
                Some(other) => panic!("{other:?}"),
                None => {}
            }
        }
    }
}

fn mqtt_string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn mqtt_packet(kind: u8, body: &[u8]) -> Vec<u8> {
    assert!(body.len() < 128);
    let mut out = vec![kind, body.len() as u8];
    out.extend_from_slice(body);
    out
}

/// Reads one MQTT packet: its first byte and its body.
fn mqtt_read(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut first = [0u8; 2];
    stream.read_exact(&mut first).unwrap();
    assert!(first[1] < 128, "a long packet");
    let mut body = vec![0; first[1] as usize];
    stream.read_exact(&mut body).unwrap();
    (first[0], body)
}

/// An MQTT session that has published one command with QoS 1 and been
/// told it was taken.
fn mqtt_deposit(addr: SocketAddr, key: &str, amount: &str) -> TcpStream {
    let mut stream = connect(addr);
    let mut connect_body = Vec::new();
    mqtt_string(&mut connect_body, "MQTT");
    connect_body.extend_from_slice(&[4, 0x02, 0, 60]);
    mqtt_string(&mut connect_body, "counted");
    stream.write_all(&mqtt_packet(0x10, &connect_body)).unwrap();
    assert_eq!(mqtt_read(&mut stream), (0x20, vec![0, 0]), "CONNACK");
    let mut publish = Vec::new();
    mqtt_string(&mut publish, &format!("c/deposit/{key}"));
    publish.extend_from_slice(&[0, 2]);
    publish.extend_from_slice(amount.as_bytes());
    stream.write_all(&mqtt_packet(0x32, &publish)).unwrap();
    assert_eq!(mqtt_read(&mut stream), (0x40, vec![0, 2]), "PUBACK");
    stream
}

/// Reads SMTP reply lines until one without a continuation.
fn smtp_reply(reader: &mut impl BufRead) -> u16 {
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.len() >= 4, "short reply {line:?}");
        if line.as_bytes()[3] == b' ' {
            return line[..3].parse().unwrap();
        }
    }
}

/// Hands one message to the server over an SMTP session that stays open
/// afterwards. The message is stored as a blob, which is one request. The
/// application has no command for mail, so the command for the message is
/// turned down before it reaches a partition: the gateway counts it as
/// refused by its backend.
fn smtp_mail<S: Read + Write>(conn: &mut BufReader<S>) {
    assert_eq!(smtp_reply(conn), 220);
    for (line, code) in [
        ("EHLO client.test\r\n", 250),
        ("MAIL FROM:<a@client.test>\r\n", 250),
        ("RCPT TO:<b@server.test>\r\n", 250),
        ("DATA\r\n", 354),
    ] {
        conn.get_mut().write_all(line.as_bytes()).unwrap();
        assert_eq!(smtp_reply(conn), code, "{line:?}");
    }
    conn.get_mut()
        .write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
        .unwrap();
    let code = smtp_reply(conn);
    assert!((400..600).contains(&code), "{code}");
}

#[test]
fn metrics_are_served_only_on_the_listeners_named_for_them() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen_with_metrics(Protocol::Http, local())
        .start()
        .unwrap();
    assert_eq!(server.config().metrics_listeners, [1]);
    let public = server.addrs()[0].1;
    let private = server.addrs()[1].1;

    // Both listeners answer for the server's health, but only the one
    // named answers for its counters: to the other, /metrics is a path
    // like any other, which the application does not serve.
    for addr in [public, private] {
        assert_eq!(http(addr, "GET", "/healthz", "").status, 200);
    }
    let elsewhere = http(public, "GET", "/metrics", "");
    assert_eq!(elsewhere.status, 404, "{elsewhere:?}");
    assert!(!elsewhere.text().contains("zr_"), "{elsewhere:?}");

    let metrics = http(private, "GET", "/metrics", "");
    assert_eq!(metrics.status, 200, "{metrics:?}");
    assert_eq!(
        metrics.header("content-type"),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    assert_eq!(metrics.header("cache-control"), Some("no-store"));
    let text = metrics.text();
    let handle = runtime.handle();
    for partition in 0..2 {
        let stats = handle.stats_snapshot(partition).unwrap();
        let labels = format!("{{partition=\"{partition}\"}}");
        assert_eq!(sample(text, &format!("zr_partition_queued{labels}")), 0);
        assert_eq!(
            sample(text, &format!("zr_partition_queue_capacity{labels}")),
            stats.queue_capacity as u64
        );
        assert_eq!(
            sample(text, &format!("zr_partition_queue_refused_total{labels}")),
            0
        );
        assert_eq!(sample(text, &format!("zr_partition_stopped{labels}")), 0);
    }
    assert_eq!(sample(text, "zr_memory_budget_bytes"), 1 << 30);
    // Every line is a comment or a sample, and every family says what it
    // is before its samples.
    let mut declared = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, kind) = rest.split_once(' ').unwrap();
            assert!(kind == "counter" || kind == "gauge", "{line}");
            assert_eq!(kind == "counter", name.ends_with("_total"), "{line}");
            declared.push(name.to_string());
        } else if !line.starts_with("# HELP ") {
            let name = line.split(['{', ' ']).next().unwrap();
            assert_eq!(declared.last().map(String::as_str), Some(name), "{line}");
            let value = line.rsplit(' ').next().unwrap();
            value.parse::<u64>().unwrap();
        }
    }

    let posted = http(private, "POST", "/metrics", "");
    assert_eq!(posted.status, 405, "{posted:?}");
    assert_eq!(posted.header("allow"), Some("GET, HEAD"));

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_listener_that_cannot_serve_metrics_is_turned_down_at_the_start() {
    let runtime = runtime();
    let refused = |result: Result<Server, ServerError>| match result {
        Err(ServerError::Config(why)) => why,
        Err(other) => panic!("{other:?}"),
        Ok(_) => panic!("the server started"),
    };
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .listen_with_metrics(Protocol::Native, local())
            .start(),
    );
    assert!(why.contains("listener 1"), "{why}");
    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|config| config.metrics_listeners.push(1))
            .start(),
    );
    assert!(why.contains("listener 1"), "{why}");
    runtime.shutdown();
}

#[test]
fn every_protocol_is_counted_with_the_requests_it_routed() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .listen(Protocol::Mqtt, local())
        .listen(Protocol::Smtp, local())
        .start()
        .unwrap();
    let http_addr = server.addr(Protocol::Http).unwrap();
    edge_shows(&server, 0, &[], 0);

    // HTTP/1.1: a command and a query on one connection.
    let mut h1 = BufReader::new(connect(http_addr));
    let deposited = exchange(&mut h1, "POST", "/c/deposit?key=hana", "5");
    assert_eq!((deposited.status, deposited.text()), (200, "5"));
    let balance = exchange(&mut h1, "GET", "/q/balance?key=hana", "");
    assert_eq!((balance.status, balance.text()), (200, "5"));

    // HTTP/2 by prior knowledge, on the same listener.
    let mut h2 = connect(http_addr);
    let answer = h2_request(&mut h2, "POST", "/c/deposit?key=ivan", "4");
    assert_eq!(answer, (200, "4".to_string()));

    // A WebSocket: what it sends counts for ws, and the HTTP/1.1
    // connection that carries it counts for h1.
    let mut socket = WebSocket::open(http_addr);
    let reply = socket.call(Message::command(1, "deposit", "jill", "3"));
    assert_eq!(accepted(reply), "3");

    // The native protocol.
    let mut native = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    native
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert_eq!(
        accepted(native.command("deposit", "kurt", "2").unwrap()),
        "2"
    );

    // MQTT, and SMTP.
    let mqtt = mqtt_deposit(server.addr(Protocol::Mqtt).unwrap(), "lars", "1");
    let mut smtp = BufReader::new(connect(server.addr(Protocol::Smtp).unwrap()));
    smtp_mail(&mut smtp);

    let expected = [
        ("h1", 2, 2),
        ("h2", 1, 1),
        ("ws", 1, 1),
        ("zr1", 1, 1),
        ("mqtt", 1, 1),
        ("smtp", 1, 1),
    ];
    // The command for the mail is refused by the backend, since the
    // application has none for it.
    let stats = edge_shows(&server, 6, &expected, 1);
    // Over every protocol, the requests add up to what the gateway routed.
    assert_eq!(stats.gateway.routed, 7);
    let requests: u64 = stats.protocols.iter().map(|p| p.requests).sum();
    assert_eq!(requests, stats.gateway.routed);
    assert_eq!(stats.protocols.len(), PROTOCOLS.len());

    // The scrape says the same. Asked for on the HTTP/1.1 connection, it
    // adds no connection, and it is answered without the gateway, so it
    // adds no request.
    let metrics = exchange(&mut h1, "GET", "/metrics", "");
    assert_eq!(metrics.status, 200, "{metrics:?}");
    scrape_shows(metrics.text(), 6, &expected);
    let backend = "zr_gateway_refused_total{edge=\"0\",reason=\"backend\"}";
    assert_eq!(sample(metrics.text(), backend), 1);

    // Once the clients have gone nothing is open, and what was routed
    // stays counted.
    drop((h1, h2, socket, native, mqtt, smtp));
    let gone = expected.map(|(name, _, requests)| (name, 0, requests));
    let stats = edge_shows(&server, 0, &gone, 1);
    assert_eq!(stats.gateway.routed, 7);

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn each_message_of_a_native_batch_counts_as_a_request() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    edge_shows(&server, 0, &[], 0);
    let mut native = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    native
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let replies = native
        .command_batch(&[
            BatchCmd::new("deposit", "mona", "1"),
            BatchCmd::new("deposit", "nils", "2"),
            BatchCmd::new("deposit", "mona", "3"),
        ])
        .unwrap();
    let balances: Vec<String> = replies.into_iter().map(accepted).collect();
    assert_eq!(balances, ["1", "2", "4"]);
    // And a message alone counts as one, as it did before batches.
    assert_eq!(
        accepted(native.command("deposit", "nils", "1").unwrap()),
        "3"
    );
    let stats = edge_shows(&server, 1, &[("zr1", 1, 4)], 0);
    assert_eq!(stats.gateway.routed, 4);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_connection_over_tls_is_counted_under_what_its_handshake_chose() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Https, local())
        .listen(Protocol::Smtps, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .start()
        .unwrap();
    let https = server.addr(Protocol::Https).unwrap();

    let mut h1 = BufReader::new(tls_client(https, &[b"http/1.1"]));
    let deposited = exchange(&mut h1, "POST", "/c/deposit?key=mona", "5");
    assert_eq!((deposited.status, deposited.text()), (200, "5"));

    let mut h2 = tls_client(https, &[b"h2"]);
    let answer = h2_request(&mut h2, "POST", "/c/deposit?key=ned", "4");
    assert_eq!(answer, (200, "4".to_string()));

    let mut native = tls_client(https, &[zr_wire::ALPN]);
    let reply = native_command(&mut native, "deposit", "olga", "3");
    assert_eq!(accepted(reply), "3");

    let mut smtps = BufReader::new(tls_client(server.addr(Protocol::Smtps).unwrap(), &[]));
    smtp_mail(&mut smtps);

    // A connection whose handshake has not begun is held, but it has
    // chosen no protocol yet.
    let waiting = connect(https);

    let expected = [("h1", 1, 1), ("h2", 1, 1), ("zr1", 1, 1), ("smtps", 1, 1)];
    // As over plain TCP, the command for the mail is refused.
    let stats = edge_shows(&server, 5, &expected, 1);
    assert_eq!(stats.gateway.routed, 4);

    let metrics = exchange(&mut h1, "GET", "/metrics", "");
    assert_eq!(metrics.status, 200, "{metrics:?}");
    scrape_shows(metrics.text(), 5, &expected);

    drop((h1, h2, native, smtps, waiting));
    let gone = expected.map(|(name, _, requests)| (name, 0, requests));
    edge_shows(&server, 0, &gone, 1);

    server.shutdown();
    runtime.shutdown();
}

/// The storage of one partition, whose log the test can hold up.
struct HeldLog(MemLog);

impl Storage for HeldLog {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, _partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.0.reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(None)
    }

    /// Nothing to guard: its logs are this storage's own memory, which no
    /// other runtime opens.
    fn lock(&mut self) -> Result<Option<zr_runtime::DirLock>, RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zr_runtime::RunBook) -> zr_runtime::RunEntry,
    ) -> Result<Option<zr_runtime::RunBook>, StoreError> {
        Ok(None)
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn deposited(outcome: Outcome<Ledger>) -> u64 {
    match outcome {
        Outcome::Accepted {
            reply: Balance(balance),
            ..
        } => balance,
        other => panic!("expected the command to be accepted, got {other:?}"),
    }
}

fn refused(outcome: Outcome<Ledger>) -> RefusalCode {
    match outcome {
        Outcome::Refused(refusal) => refusal.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Runs `zr-ctl` with `args` as its binary does, and returns its exit
/// status and what it wrote to its output and to its error output.
fn zr_ctl(args: &[&str]) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = zr_client::ctl::run(args.iter().copied(), &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The middle of some durations.
fn median(mut took: Vec<Duration>) -> Duration {
    took.sort();
    took[took.len() / 2]
}

#[test]
fn the_counters_answer_at_once_and_exactly_while_a_partition_queue_is_full() {
    let log = MemLog::new();
    let runtime = Runtime::builder(Ledger)
        .storage(HeldLog(log.clone()))
        .configure(|cfg| {
            cfg.request_queue = 8;
            cfg.engine.max_waiting = 4;
            // A share of the whole queue, so that the handle fills it.
            cfg.edge_share = std::num::NonZeroUsize::new(8);
        })
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let handle = runtime.handle();
    // Made before the queue fills, and used once so that it has chosen its
    // protocol, so that a scrape times only its exchange.
    let mut scrape = BufReader::new(connect(addr));
    assert_eq!(exchange(&mut scrape, "GET", "/healthz", "").status, 200);

    // With the disk held up the engine fills, one command at a time, each
    // seen in the counters before the next is sent. Then, since the engine
    // takes nothing more, the queue in front of it fills, and every command
    // after that is turned away at the door: those sent through the handle,
    // and one sent through the server.
    log.hold(true);
    let mut calls = Vec::new();
    for waiting in 1..=4 {
        calls.push(handle.command("alice", Command::Deposit(1)));
        wait_for("the engine to take the command", || {
            handle.stats_snapshot(0).unwrap().engine.waiting == waiting
        });
    }
    for _ in 0..8 {
        let call = handle.command("alice", Command::Deposit(1));
        assert!(!call.is_ready(), "the queue is full already");
        calls.push(call);
    }
    for _ in 0..5 {
        assert_eq!(
            refused(handle.command("alice", Command::Deposit(1)).wait()),
            RefusalCode::Overloaded
        );
    }
    let overloaded = http(addr, "POST", "/c/deposit?key=alice", "1");
    assert_eq!(overloaded.status, 503, "{overloaded:?}");
    assert!(overloaded.header("retry-after").is_some(), "{overloaded:?}");
    let turned_away: u64 = 6;
    // The edge wrote the refusal in the turn it counted it, and publishes
    // its counts at the end of that turn: a moment later.
    wait_for("the edge to publish the refusal", || {
        server.edge_stats()[0].gateway.backend == 1
    });

    // Through the runtime's handle.
    let started = Instant::now();
    let stats = handle.stats_snapshot(0).unwrap();
    let snapshot_took = started.elapsed();
    assert_eq!(stats.engine.commands, 4);
    assert_eq!(stats.engine.waiting, 4);
    assert_eq!(stats.engine.refused, 0, "the engine never saw the others");
    assert_eq!(stats.queued, 8);
    assert_eq!(stats.queue_capacity, 8);
    assert_eq!(stats.queue_refused, turned_away);

    // Through GET /metrics.
    let started = Instant::now();
    let metrics = exchange(&mut scrape, "GET", "/metrics", "");
    let metrics_took = started.elapsed();
    assert_eq!(metrics.status, 200, "{metrics:?}");
    let text = metrics.text();
    for (family, value) in [
        ("zr_partition_commands_total", 4),
        ("zr_partition_waiting", 4),
        ("zr_partition_refused_total", 0),
        ("zr_partition_queued", 8),
        ("zr_partition_queue_capacity", 8),
        ("zr_partition_queue_refused_total", turned_away),
        ("zr_partition_stopped", 0),
    ] {
        let series = format!("{family}{{partition=\"0\"}}");
        assert_eq!(sample(text, &series), value, "{series}");
    }
    // The edge was turned away by the full queue too, and says so.
    let backend = "zr_gateway_refused_total{edge=\"0\",reason=\"backend\"}";
    assert_eq!(sample(text, backend), 1);
    assert_eq!(sample(text, "zr_gateway_routed_total{edge=\"0\"}"), 0);

    // Through zr-ctl, as its binary runs it.
    let addr = addr.to_string();
    let started = Instant::now();
    let (code, out, err) = zr_ctl(&["--addr", &addr, "--json", "stats"]);
    let ctl_took = started.elapsed();
    assert_eq!(code, 0, "{err}");
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    let partition = &json["partitions"][0];
    assert_eq!(partition["partition"], 0, "{json}");
    assert_eq!(partition["commands"], 4, "{json}");
    assert_eq!(partition["waiting"], 4, "{json}");
    assert_eq!(partition["refused"], 0, "{json}");
    assert_eq!(partition["queued"], 8, "{json}");
    assert_eq!(partition["queue_capacity"], 8, "{json}");
    assert_eq!(partition["queue_refused"], turned_away, "{json}");
    assert_eq!(json["edges"][0]["gateway_refused"]["backend"], 1, "{json}");
    assert_eq!(json["partitions"].as_array().unwrap().len(), 1, "{json}");

    // As text, one figure to a line under its partition.
    let (code, out, err) = zr_ctl(&["--addr", &addr, "stats"]);
    assert_eq!(code, 0, "{err}");
    let figures: Vec<&str> = out
        .lines()
        .skip_while(|line| *line != "partition 0")
        .skip(1)
        .take_while(|line| line.starts_with("  "))
        .collect();
    let figure = |name: &str| {
        figures.iter().find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some(name)).then(|| words.next().unwrap())
        })
    };
    assert_eq!(figure("waiting"), Some("4"), "{out}");
    assert_eq!(figure("queued"), Some("8"), "{out}");
    assert_eq!(figure("queue_capacity"), Some("8"), "{out}");
    assert_eq!(figure("queue_refused"), Some("6"), "{out}");

    // The partition is busy, not stopped, so it is well.
    let (code, out, err) = zr_ctl(&["--addr", &addr, "health"]);
    assert_eq!((code, out.as_str()), (0, "ok: 1 partition\n"), "{err}");

    // Read again, a few times each, for a steadier figure than one read.
    let snapshots: Vec<Duration> = (0..1000)
        .map(|_| {
            let started = Instant::now();
            let stats = handle.stats_snapshot(0).unwrap();
            let took = started.elapsed();
            assert_eq!(stats.queued, 8);
            took
        })
        .collect();
    let scrapes: Vec<Duration> = (0..20)
        .map(|_| {
            let started = Instant::now();
            let metrics = exchange(&mut scrape, "GET", "/metrics", "");
            let took = started.elapsed();
            assert_eq!(
                sample(metrics.text(), "zr_partition_queued{partition=\"0\"}"),
                8
            );
            took
        })
        .collect();
    // A small answer over the same connection, built from a few flags: about
    // what any HTTP round trip to this server costs here, for comparison.
    let health_checks: Vec<Duration> = (0..20)
        .map(|_| {
            let started = Instant::now();
            let health = exchange(&mut scrape, "GET", "/healthz", "");
            let took = started.elapsed();
            assert_eq!(health.status, 200, "{health:?}");
            took
        })
        .collect();
    println!(
        "MEASURE saturated server: stats_snapshot first {} ns, median {} ns; \
         GET /metrics first {} us, median {} us; GET /healthz median {} us; \
         zr-ctl stats {} us",
        snapshot_took.as_nanos(),
        median(snapshots).as_nanos(),
        metrics_took.as_micros(),
        median(scrapes).as_micros(),
        median(health_checks).as_micros(),
        ctl_took.as_micros()
    );
    // Nothing here waits for the partition: a read that did would not return
    // while the disk is held. The bounds only catch a read that is slow and
    // still returns; the figures printed above are the real measure.
    assert!(snapshot_took < Duration::from_secs(10), "{snapshot_took:?}");
    assert!(metrics_took < Duration::from_secs(10), "{metrics_took:?}");
    assert!(ctl_took < Duration::from_secs(10), "{ctl_took:?}");

    // Once the disk lets go, every command waiting or queued is taken, and
    // the counters show it.
    log.hold(false);
    for call in calls {
        deposited(call.wait());
    }
    let stats = handle.stats_snapshot(0).unwrap();
    assert_eq!(stats.engine.commands, 12);
    assert_eq!(stats.engine.accepted, 12);
    assert_eq!(stats.queued, 0);
    assert_eq!(stats.queue_refused, turned_away);
    // An outcome stops waiting as it is handed out, and the partition
    // publishes that just after, so the last caller may be a moment ahead.
    wait_for("nothing to wait for the disk", || {
        handle.stats_snapshot(0).unwrap().engine.waiting == 0
    });
    let metrics = exchange(&mut scrape, "GET", "/metrics", "");
    let text = metrics.text();
    assert_eq!(
        sample(text, "zr_partition_accepted_total{partition=\"0\"}"),
        12
    );
    assert_eq!(sample(text, "zr_partition_waiting{partition=\"0\"}"), 0);
    assert_eq!(sample(text, "zr_partition_queued{partition=\"0\"}"), 0);

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn get_metrics_reports_archive_local_bytes_max_and_overloaded() {
    use zr_core::RoutingSeed;
    use zr_io::{Faults, SimClock, SimDisk};
    use zr_runtime::{
        ArchiveConfig, ArchiveFollowerConfig, ArchiveRole, CutPolicy, DirStorage, GroupConfig,
        LinkConfig, TcpLinks,
    };

    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let peer_listener = std::net::TcpListener::bind(local()).unwrap();
    let peer_addr = peer_listener.local_addr().unwrap();
    let links = std::sync::Arc::new(
        TcpLinks::new(0, peer_listener, vec![peer_addr], LinkConfig::default()).unwrap(),
    );
    let max_bytes = 512u64;
    let arch_cfg = ArchiveFollowerConfig::new(
        ArchiveConfig::new(
            0,
            0,
            CutPolicy {
                max_segment_bytes: 200,
                ..CutPolicy::default()
            },
            max_bytes,
        ),
        ArchiveRole::Primary,
    );
    let mut group_cfg = GroupConfig::new(7, 0, 1, RoutingSeed::from_bytes([7; 16]));
    group_cfg.new_group = true;
    let group_cfg = group_cfg.with_archive(arch_cfg);
    let runtime = Runtime::builder(Ledger)
        .storage(DirStorage::new(disk.dir("node0")))
        .partitions(1)
        .group(group_cfg, links)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|config| config.metrics_listeners.push(0))
        .start()
        .unwrap();
    let addr = server.addrs()[0].1;

    let initial = http(addr, "GET", "/metrics", "");
    assert_eq!(initial.status, 200);
    assert_eq!(
        sample(
            initial.text(),
            "zr_archive_local_max_bytes{partition=\"0\"}"
        ),
        max_bytes
    );
    assert_eq!(
        sample(initial.text(), "zr_archive_local_bytes{partition=\"0\"}"),
        0
    );
    assert_eq!(
        sample(initial.text(), "zr_archive_overloaded{partition=\"0\"}"),
        0
    );

    let handle = runtime.handle();
    wait_for("archive quota reaches 95% and overloaded turns 1", || {
        let _ = handle.command("acct-a", Command::Deposit(10)).wait();
        let _ = runtime.archive_flush_segment(0);
        runtime.archive_overloaded(0)
    });

    let full = http(addr, "GET", "/metrics", "");
    assert_eq!(full.status, 200);
    let local_bytes = sample(full.text(), "zr_archive_local_bytes{partition=\"0\"}");
    assert!(
        local_bytes * 100 >= max_bytes * 95,
        "expected >= 95% of {max_bytes}, got {local_bytes}"
    );
    assert_eq!(
        sample(full.text(), "zr_archive_local_max_bytes{partition=\"0\"}"),
        max_bytes
    );
    assert_eq!(
        sample(full.text(), "zr_archive_overloaded{partition=\"0\"}"),
        1
    );
    assert!(
        sample(
            full.text(),
            "zr_archive_segments_closed_total{partition=\"0\"}"
        ) >= 1
    );

    server.shutdown();
    runtime.shutdown();
}
