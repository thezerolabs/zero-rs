//! The server end to end, over real sockets on the loopback interface.

use std::any::Any;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use zero_rs_server::{
    AdminToken, EdgeFailure, Protocol, Refused, Server, ServerHealth, TlsSettings,
};
use zr_blob::{BlobConfig, BlobScope, BlobSecret, MemBlobStore};
use zr_client::{BlobRef, Client, IdemKey, Reply};
use zr_core::{BlobStore, Refusal, RefusalCode, Timestamp};
use zr_gateway::{
    BLOB_STORE, Changed, Check, CheckCtx, Checks, ConnInfo, Message, Reply as GatewayReply, Slot,
    Verdict,
};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_io::SimClock;
use zr_runtime::{Outcome, Runtime};
use zr_testkit::Ledger;
use zr_testkit::inbox::{Count as Messages, Inbox, Query};
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};

const LOCAL: &str = "127.0.0.1:0";

fn runtime(partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(partitions)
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

/// Reads one response with a `content-length` body.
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

/// Sends one request on a fresh connection and reads the response.
fn http(addr: SocketAddr, method: &str, target: &str, body: &str) -> Response {
    let mut stream = connect(addr);
    stream
        .write_all(request(method, target, body).as_bytes())
        .unwrap();
    read_response(&mut BufReader::new(stream))
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn commands_and_queries_over_http1() {
    let runtime = runtime(2);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    let deposited = http(addr, "POST", "/c/deposit?key=alice", "5");
    assert_eq!(deposited.status, 200, "{deposited:?}");
    assert_eq!(deposited.text(), "5");
    assert!(deposited.header("zr-position").is_some(), "{deposited:?}");

    let balance = http(addr, "GET", "/q/balance?key=alice", "");
    assert_eq!((balance.status, balance.text()), (200, "5"));

    let too_much = http(addr, "POST", "/c/withdraw?key=alice", "50");
    assert_eq!(too_much.status, 422, "{too_much:?}");
    assert!(
        too_much.text().contains("insufficient"),
        "{}",
        too_much.text()
    );

    let unknown = http(addr, "POST", "/c/nothing?key=alice", "");
    assert_eq!(unknown.status, 400, "{unknown:?}");

    let not_a_number = http(addr, "POST", "/c/deposit?key=alice", "five");
    assert_eq!(not_a_number.status, 400, "{not_a_number:?}");

    // What came in over HTTP is what the embedded handle sees.
    let handle = runtime.handle();
    match handle
        .query("alice", zr_testkit::ledger::Query::Balance)
        .wait()
    {
        zr_runtime::Outcome::Answer { answer, .. } => assert_eq!(answer.0, 5),
        other => panic!("{other:?}"),
    }
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn one_connection_carries_many_requests_in_order() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let stream = connect(server.addr(Protocol::Http).unwrap());
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    // Pipelined: all are sent before any answer is read.
    let mut all = String::new();
    for i in 1..=20 {
        all.push_str(&request("POST", "/c/deposit?key=bob", &i.to_string()));
    }
    writer.write_all(all.as_bytes()).unwrap();
    let mut total = 0;
    for i in 1..=20 {
        total += i;
        let response = read_response(&mut reader);
        assert_eq!(
            (response.status, response.text()),
            (200, total.to_string().as_str())
        );
    }
    drop(server);
    runtime.shutdown();
}

#[test]
fn healthz_reports_every_partition_serving() {
    let runtime = runtime(3);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let health = http(server.addr(Protocol::Http).unwrap(), "GET", "/healthz", "");
    assert_eq!(health.status, 200);
    assert!(
        health.text().contains("\"status\":\"ok\""),
        "{}",
        health.text()
    );
    assert!(
        health.text().contains("\"partitions\":3"),
        "{}",
        health.text()
    );
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_subscription_over_http_streams_what_is_published() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let mut stream = connect(addr);
    stream
        .write_all(
            b"GET /sub?key=carol HTTP/1.1\r\nhost: test\r\naccept: text/event-stream\r\n\r\n",
        )
        .unwrap();
    let handle = runtime.handle();
    wait_for("the subscription", || {
        handle.stats(0).wait().unwrap().subscriptions == 1
    });
    assert_eq!(http(addr, "POST", "/c/deposit?key=carol", "7").status, 200);
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&seen).contains("deposited 7") {
        assert!(
            Instant::now() < deadline,
            "got {:?}",
            String::from_utf8_lossy(&seen)
        );
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "closed; got {:?}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&seen);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(
        text.to_ascii_lowercase().contains("text/event-stream"),
        "{text}"
    );
    // Closing the connection ends the subscription.
    drop(stream);
    wait_for("the subscription to end", || {
        handle.stats(0).wait().unwrap().subscriptions == 0
    });
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn the_native_protocol_serves_commands_queries_and_subscriptions() {
    let runtime = runtime(2);
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    match client.command("deposit", "dave", "9").unwrap() {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"9"),
        other => panic!("{other:?}"),
    }
    match client.query("balance", "dave", "").unwrap() {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"9"),
        other => panic!("{other:?}"),
    }
    // A repeat with the same idempotency key is decided once.
    for _ in 0..2 {
        match client
            .command_idem("deposit", "dave", "1", IdemKey(77))
            .unwrap()
        {
            Reply::Accepted { body, .. } => assert_eq!(&body[..], b"10"),
            other => panic!("{other:?}"),
        }
    }
    match client.command("frobnicate", "dave", "").unwrap() {
        Reply::Refused(refusal) => {
            assert_eq!(
                refusal.code,
                zr_client::RefusalCode::BadMessage,
                "{refusal:?}"
            )
        }
        other => panic!("{other:?}"),
    }

    let (sub, subscribed) = client.subscribe("dave").unwrap();
    assert!(
        matches!(subscribed, Reply::Subscribed { .. }),
        "{subscribed:?}"
    );
    let mut other = Client::connect(addr).unwrap();
    other.command("deposit", "dave", "2").unwrap();
    let pushed = client.recv().unwrap();
    assert_eq!(pushed.request, sub);
    match pushed.reply {
        Reply::Push { body, .. } => assert_eq!(&body[..], b"deposited 2"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        client.unsubscribe(sub, "dave").unwrap(),
        Reply::Unsubscribed
    ));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn many_clients_on_two_edge_threads_lose_nothing() {
    let runtime = runtime(4);
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .configure(|cfg| cfg.edges = 2)
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let threads: Vec<_> = (0..16)
        .map(|t| {
            std::thread::spawn(move || {
                let mut client = Client::connect(addr).unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(20)))
                    .unwrap();
                for i in 0..50 {
                    let key = format!("k{}", (t * 50 + i) % 37);
                    match client.command("deposit", key, "1").unwrap() {
                        Reply::Accepted { .. } => {}
                        other => panic!("{other:?}"),
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let handle = runtime.handle();
    let mut total = 0;
    for p in 0..4 {
        match handle
            .query(key_on(&handle, p), zr_testkit::ledger::Query::Total)
            .wait()
        {
            zr_runtime::Outcome::Answer { answer, .. } => total += answer.0,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(total, 16 * 50);
    server.shutdown();
    runtime.shutdown();
}

fn key_on(handle: &zr_runtime::Handle<Ledger>, partition: u32) -> String {
    (0..)
        .map(|i| format!("probe{i}"))
        .find(|k| handle.partition_of(k.as_bytes()) == partition)
        .unwrap()
}

fn tls_client(addr: SocketAddr, alpn: &[u8]) -> StreamOwned<ClientConnection, TcpStream> {
    let config = zr_transport::insecure_client_config(&[alpn]);
    let name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    StreamOwned::new(conn, connect(addr))
}

#[test]
fn https_serves_http1_and_the_native_protocol_by_alpn() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();

    let mut tls = tls_client(addr, b"http/1.1");
    tls.write_all(request("POST", "/c/deposit?key=erin", "3").as_bytes())
        .unwrap();
    let mut reader = BufReader::new(tls);
    let response = read_response(&mut reader);
    assert_eq!((response.status, response.text()), (200, "3"));
    assert_eq!(
        reader.get_ref().conn.alpn_protocol(),
        Some(&b"http/1.1"[..])
    );

    // The native protocol over TLS, through the client codec.
    let mut tls = tls_client(addr, zr_wire::ALPN);
    let mut codec = zr_wire::ClientCodec::new(zr_wire::ClientConfig::default());
    let id = codec
        .request(zr_client::Message::command(0, "deposit", "erin", "4"))
        .unwrap();
    tls.write_all(codec.output()).unwrap();
    let n = codec.output().len();
    codec.advance(n);
    let mut buf = [0u8; 4096];
    let reply = loop {
        let n = tls.read(&mut buf).unwrap();
        assert!(n > 0, "closed");
        let mut input = &buf[..n];
        if let Some(event) = codec.receive(&mut input).unwrap() {
            break event;
        }
    };
    match reply {
        zr_wire::ClientEvent::Outbound(out) => {
            assert_eq!(out.request, id);
            match out.reply {
                Reply::Accepted { body, .. } => assert_eq!(&body[..], b"7"),
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    }
    server.shutdown();
    runtime.shutdown();
}

fn mqtt_string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn mqtt_packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    let mut len = body.len();
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

/// Reads one MQTT packet: its first byte and its body.
fn mqtt_read(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).unwrap();
    let mut len = 0usize;
    let mut shift = 0;
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).unwrap();
        len |= ((byte[0] & 0x7f) as usize) << shift;
        shift += 7;
        if byte[0] & 0x80 == 0 {
            break;
        }
    }
    let mut body = vec![0; len];
    stream.read_exact(&mut body).unwrap();
    (first[0], body)
}

#[test]
fn mqtt_publishes_commands_and_follows_keys() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Mqtt, local())
        .start()
        .unwrap();
    let mut stream = connect(server.addr(Protocol::Mqtt).unwrap());

    let mut connect_body = Vec::new();
    mqtt_string(&mut connect_body, "MQTT");
    connect_body.extend_from_slice(&[4, 0x02, 0, 60]);
    mqtt_string(&mut connect_body, "test-client");
    stream.write_all(&mqtt_packet(0x10, &connect_body)).unwrap();
    assert_eq!(
        mqtt_read(&mut stream),
        (0x20, vec![0, 0]),
        "CONNACK, accepted"
    );

    let mut subscribe = vec![0, 1];
    mqtt_string(&mut subscribe, "t/frank");
    subscribe.push(0);
    stream.write_all(&mqtt_packet(0x82, &subscribe)).unwrap();
    assert_eq!(
        mqtt_read(&mut stream),
        (0x90, vec![0, 1, 0]),
        "SUBACK, granted QoS 0"
    );

    let mut publish = Vec::new();
    mqtt_string(&mut publish, "c/deposit/frank");
    publish.extend_from_slice(&[0, 2]);
    publish.extend_from_slice(b"4");
    stream.write_all(&mqtt_packet(0x32, &publish)).unwrap();

    // The push and the acknowledgement may come in either order.
    let mut acked = false;
    let mut pushed = false;
    while !(acked && pushed) {
        let (kind, body) = mqtt_read(&mut stream);
        match kind & 0xf0 {
            0x40 => {
                assert_eq!(body, vec![0, 2], "PUBACK for packet 2");
                acked = true;
            }
            0x30 => {
                let topic_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                assert_eq!(&body[2..2 + topic_len], b"t/frank");
                assert_eq!(&body[2 + topic_len..], b"deposited 4");
                pushed = true;
            }
            other => panic!("unexpected packet {other:#x}"),
        }
    }
    stream.write_all(&[0xe0, 0]).unwrap();
    server.shutdown();
    runtime.shutdown();
}

/// A check that lets through what comes with the credential `open sesame`
/// and refuses everything else as unauthorized.
struct Sesame;

impl Check for Sesame {
    fn name(&self) -> &'static str {
        "sesame"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        if &message.credential[..] == b"open sesame" {
            return Verdict::Pass;
        }
        Verdict::Refuse(zr_core::Refusal::new(
            zr_core::RefusalCode::Unauthorized,
            "unknown credential",
        ))
    }
}

/// An MQTT CONNECT from `test-client` with a clean session, and with the
/// password given, if one is.
fn mqtt_connect(password: Option<&str>) -> Vec<u8> {
    let mut body = Vec::new();
    mqtt_string(&mut body, "MQTT");
    // A password comes with a user name, and each has its flag.
    let flags = if password.is_some() { 0xc2 } else { 0x02 };
    body.extend_from_slice(&[4, flags, 0, 60]);
    mqtt_string(&mut body, "test-client");
    if let Some(password) = password {
        mqtt_string(&mut body, "device-7");
        mqtt_string(&mut body, password);
    }
    mqtt_packet(0x10, &body)
}

#[test]
fn mqtt_refuses_a_bad_credential_at_connect_where_one_is_required() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Mqtt, local())
        .configure(|config| config.mqtt.require_credential = true)
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Sesame)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Mqtt).unwrap();

    for password in [Some("open says me"), None] {
        let mut stream = connect(addr);
        stream.write_all(&mqtt_connect(password)).unwrap();
        assert_eq!(
            mqtt_read(&mut stream),
            (0x20, vec![0, 4]),
            "CONNACK, bad user name or password: {password:?}"
        );
        // The server ends the connection after it.
        match stream.read(&mut [0u8; 1]) {
            Ok(0) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("the connection is still open: {other:?}"),
        }
    }

    // The credential the check accepts connects, and its messages pass.
    let mut stream = connect(addr);
    stream
        .write_all(&mqtt_connect(Some("open sesame")))
        .unwrap();
    assert_eq!(
        mqtt_read(&mut stream),
        (0x20, vec![0, 0]),
        "CONNACK, accepted"
    );
    let mut publish = Vec::new();
    mqtt_string(&mut publish, "c/deposit/frank");
    publish.extend_from_slice(&[0, 2]);
    publish.extend_from_slice(b"4");
    stream.write_all(&mqtt_packet(0x32, &publish)).unwrap();
    assert_eq!(
        mqtt_read(&mut stream),
        (0x40, vec![0, 2]),
        "PUBACK for packet 2"
    );
    stream.write_all(&[0xe0, 0]).unwrap();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn mqtt_requires_credential_automatically_when_checks_do_unless_overridden() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Mqtt, local())
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Sesame)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Mqtt).unwrap();

    for password in [None, Some("open says me")] {
        let mut stream = connect(addr);
        stream.write_all(&mqtt_connect(password)).unwrap();
        assert_eq!(
            mqtt_read(&mut stream),
            (0x20, vec![0, 4]),
            "CONNACK, bad user name or password: {password:?}"
        );
        match stream.read(&mut [0u8; 1]) {
            Ok(0) => {}
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {}
            other => panic!("the connection is still open: {other:?}"),
        }
    }

    let mut stream = connect(addr);
    stream
        .write_all(&mqtt_connect(Some("open sesame")))
        .unwrap();
    assert_eq!(
        mqtt_read(&mut stream),
        (0x20, vec![0, 0]),
        "CONNACK, accepted"
    );
    stream.write_all(&[0xe0, 0]).unwrap();
    server.shutdown();

    let server = Server::builder(&runtime)
        .listen(Protocol::Mqtt, local())
        .mqtt_require_credential(false)
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(Sesame)))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Mqtt).unwrap();
    let mut stream = connect(addr);
    stream.write_all(&mqtt_connect(None)).unwrap();
    assert_eq!(
        mqtt_read(&mut stream),
        (0x20, vec![0, 0]),
        "CONNACK, anonymous allowed when overridden"
    );
    stream.write_all(&[0xe0, 0]).unwrap();
    server.shutdown();
    runtime.shutdown();
}

/// An MQTT PUBLISH: at QoS 1 with the packet identifier given, at QoS 0
/// with none.
fn mqtt_publish(topic: &str, packet_id: Option<u16>, payload: &str) -> Vec<u8> {
    let mut body = Vec::new();
    mqtt_string(&mut body, topic);
    if let Some(id) = packet_id {
        body.extend_from_slice(&id.to_be_bytes());
    }
    body.extend_from_slice(payload.as_bytes());
    mqtt_packet(if packet_id.is_some() { 0x32 } else { 0x30 }, &body)
}

#[test]
fn mqtt_subscribes_after_other_requests_twice_on_one_connection() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Mqtt, local())
        .start()
        .unwrap();
    let mut stream = connect(server.addr(Protocol::Mqtt).unwrap());
    stream.write_all(&mqtt_connect(None)).unwrap();
    assert_eq!(
        mqtt_read(&mut stream),
        (0x20, vec![0, 0]),
        "CONNACK, accepted"
    );

    let mut packet_id = 0u16;
    for key in ["frank", "grace"] {
        let topic = format!("c/deposit/{key}");
        // Several publishes come first, at both qualities of service, so
        // the subscribe is far from the first thing the connection asks:
        // the second time round it follows a subscription as well.
        let mut sent = Vec::new();
        for _ in 0..3 {
            packet_id += 1;
            sent.push(packet_id);
            stream
                .write_all(&mqtt_publish(&topic, Some(packet_id), "1"))
                .unwrap();
            stream.write_all(&mqtt_publish(&topic, None, "1")).unwrap();
        }
        let mut acked = Vec::new();
        for _ in 0..sent.len() {
            let (kind, body) = mqtt_read(&mut stream);
            assert_eq!(kind, 0x40, "{key}: a PUBACK, got {body:?}");
            acked.push(u16::from_be_bytes([body[0], body[1]]));
        }
        acked.sort_unstable();
        assert_eq!(acked, sent, "{key}: every publish acknowledged");

        packet_id += 1;
        let mut subscribe = packet_id.to_be_bytes().to_vec();
        mqtt_string(&mut subscribe, &format!("t/{key}"));
        subscribe.push(0);
        stream.write_all(&mqtt_packet(0x82, &subscribe)).unwrap();
        let [high, low] = packet_id.to_be_bytes();
        assert_eq!(
            mqtt_read(&mut stream),
            (0x90, vec![high, low, 0]),
            "{key}: SUBACK, granted QoS 0"
        );

        // What is published to the key now is delivered. The push and the
        // acknowledgement may come in either order.
        packet_id += 1;
        stream
            .write_all(&mqtt_publish(&topic, Some(packet_id), "7"))
            .unwrap();
        let (mut acked, mut pushed) = (false, false);
        while !(acked && pushed) {
            let (kind, body) = mqtt_read(&mut stream);
            match kind & 0xf0 {
                0x40 => {
                    assert_eq!(body, packet_id.to_be_bytes(), "{key}: PUBACK");
                    acked = true;
                }
                0x30 => {
                    let topic_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    assert_eq!(&body[2..2 + topic_len], format!("t/{key}").as_bytes());
                    assert_eq!(&body[2 + topic_len..], b"deposited 7");
                    pushed = true;
                }
                other => panic!("{key}: unexpected packet {other:#x}"),
            }
        }
    }
    stream.write_all(&[0xe0, 0]).unwrap();
    server.shutdown();
    runtime.shutdown();
}

/// Reads SMTP reply lines until one without a continuation.
fn smtp_reply(reader: &mut impl BufRead) -> (u16, String) {
    let mut all = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.len() >= 4, "short reply {line:?}");
        all.push_str(&line);
        if line.as_bytes()[3] == b' ' {
            return (line[..3].parse().unwrap(), all);
        }
    }
}

#[test]
fn smtp_takes_a_message_and_hands_it_to_the_application() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Smtp, local())
        .start()
        .unwrap();
    let stream = connect(server.addr(Protocol::Smtp).unwrap());
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    assert_eq!(smtp_reply(&mut reader).0, 220);
    // Without a certificate, STARTTLS is neither announced nor taken.
    writer.write_all(b"EHLO client.test\r\n").unwrap();
    let (code, text) = smtp_reply(&mut reader);
    assert_eq!(code, 250);
    assert!(!text.contains("STARTTLS"), "{text}");
    writer.write_all(b"STARTTLS\r\n").unwrap();
    assert_eq!(smtp_reply(&mut reader).0, 502);
    for (line, code) in [
        ("EHLO client.test\r\n", 250),
        ("MAIL FROM:<a@client.test>\r\n", 250),
        ("RCPT TO:<b@server.test>\r\n", 250),
        ("DATA\r\n", 354),
    ] {
        writer.write_all(line.as_bytes()).unwrap();
        let (got, text) = smtp_reply(&mut reader);
        assert_eq!(got, code, "{line:?} got {text:?}");
    }
    writer
        .write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
        .unwrap();
    // The sample application has no command for mail, so the message is
    // stored as a blob and then turned down; the client is told so.
    let (code, text) = smtp_reply(&mut reader);
    assert!((400..600).contains(&code), "{code} {text}");
    writer.write_all(b"QUIT\r\n").unwrap();
    assert_eq!(smtp_reply(&mut reader).0, 221);
    server.shutdown();
    runtime.shutdown();
}

/// A check that keeps the name and the credential of each message it sees,
/// and lets every one through.
struct Seen(Arc<Mutex<Vec<(String, String)>>>);

impl Check for Seen {
    fn name(&self) -> &'static str {
        "seen"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        let entry = (text(&message.name), text(&message.credential));
        self.0.lock().unwrap().push(entry);
        Verdict::Pass
    }
}

/// AUTH PLAIN for the user `smith@client.test` with the password `token-1`.
const AUTH_PLAIN: &str = "AUTH PLAIN AHNtaXRoQGNsaWVudC50ZXN0AHRva2VuLTE=\r\n";

#[test]
fn smtps_speaks_smtp_over_tls_and_its_mail_carries_the_auth_password() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let shared = seen.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Smtps, local())
        .listen(Protocol::Smtp, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(Seen(shared.clone()))))
        .start()
        .unwrap();
    let smtps = server.addr(Protocol::Smtps).unwrap();

    // Whatever protocol the client asks for, the listener speaks SMTP.
    for alpn in [&b"h2"[..], b"smtp"] {
        let mut tls = BufReader::new(tls_client(smtps, alpn));
        let (code, text) = smtp_reply(&mut tls);
        assert_eq!(code, 220, "{alpn:?}: {text}");
        assert_eq!(tls.get_ref().conn.alpn_protocol(), None);
        tls.get_mut().write_all(b"QUIT\r\n").unwrap();
        assert_eq!(smtp_reply(&mut tls).0, 221);
    }

    // Over TLS, EHLO announces AUTH, and the password of PLAIN goes with
    // the mail.
    let mut tls = BufReader::new(tls_client(smtps, b"smtp"));
    assert_eq!(smtp_reply(&mut tls).0, 220);
    tls.get_mut().write_all(b"EHLO client.test\r\n").unwrap();
    let (code, text) = smtp_reply(&mut tls);
    assert_eq!(code, 250);
    assert!(
        text.contains("250-AUTH PLAIN OAUTHBEARER XOAUTH2\r\n"),
        "{text}"
    );
    // TLS is there from the start: STARTTLS is not offered.
    assert!(!text.contains("STARTTLS"), "{text}");
    for (line, code) in [
        ("STARTTLS\r\n", 502),
        (AUTH_PLAIN, 235),
        ("MAIL FROM:<smith@client.test>\r\n", 250),
        ("RCPT TO:<b@server.test>\r\n", 250),
        ("DATA\r\n", 354),
    ] {
        tls.get_mut().write_all(line.as_bytes()).unwrap();
        let (got, text) = smtp_reply(&mut tls);
        assert_eq!(got, code, "{line:?} got {text:?}");
    }
    tls.get_mut()
        .write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
        .unwrap();
    // The sample application has no command for mail: the message is
    // stored and then turned down.
    let (code, text) = smtp_reply(&mut tls);
    assert!((400..600).contains(&code), "{code} {text}");
    tls.get_mut().write_all(b"QUIT\r\n").unwrap();
    assert_eq!(smtp_reply(&mut tls).0, 221);

    // Without TLS, AUTH is neither announced nor taken. STARTTLS is, as
    // the server has a certificate.
    let stream = connect(server.addr(Protocol::Smtp).unwrap());
    let mut writer = stream.try_clone().unwrap();
    let mut plain = BufReader::new(stream);
    assert_eq!(smtp_reply(&mut plain).0, 220);
    writer.write_all(b"EHLO client.test\r\n").unwrap();
    let (code, text) = smtp_reply(&mut plain);
    assert_eq!(code, 250);
    assert!(!text.contains("AUTH"), "{text}");
    assert!(text.contains("250-STARTTLS\r\n"), "{text}");
    writer.write_all(AUTH_PLAIN.as_bytes()).unwrap();
    assert_eq!(smtp_reply(&mut plain).0, 502);
    writer.write_all(b"QUIT\r\n").unwrap();
    assert_eq!(smtp_reply(&mut plain).0, 221);

    server.shutdown();
    runtime.shutdown();
    // The checks saw the password where it was given and the recipient
    // where it was named, and then the content being stored and the command
    // for the message, each with the password.
    let password = || String::from("token-1");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            (String::from("smtp.auth"), password()),
            (String::from("smtp.envelope"), password()),
            (BLOB_STORE.to_string(), password()),
            (String::from("smtp.message"), password()),
        ]
    );
}

/// AUTH OAUTHBEARER for the user `smith@client.test` with the token
/// `token-2`.
const AUTH_OAUTHBEARER: &str =
    "AUTH OAUTHBEARER bixhPXNtaXRoQGNsaWVudC50ZXN0LAFhdXRoPUJlYXJlciB0b2tlbi0yAQE=\r\n";

/// A plain SMTP connection to `addr`, greeted, whose EHLO announced
/// STARTTLS, and which has sent `starttls` and been told to go ahead. The
/// reader has nothing buffered.
fn starttls(addr: SocketAddr, starttls: &[u8]) -> TcpStream {
    let stream = connect(addr);
    let mut writer = stream.try_clone().unwrap();
    let mut plain = BufReader::new(stream);
    assert_eq!(smtp_reply(&mut plain).0, 220);
    writer.write_all(b"EHLO client.test\r\n").unwrap();
    let (code, text) = smtp_reply(&mut plain);
    assert_eq!(code, 250);
    assert!(text.contains("250-STARTTLS\r\n"), "{text}");
    assert!(!text.contains("AUTH"), "{text}");
    writer.write_all(starttls).unwrap();
    let (code, text) = smtp_reply(&mut plain);
    assert_eq!(code, 220, "{text}");
    // Nothing more comes in the clear.
    assert!(plain.buffer().is_empty(), "{:?}", plain.buffer());
    plain.into_inner()
}

#[test]
fn starttls_turns_an_smtp_connection_into_tls_and_its_mail_carries_the_auth_token() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let shared = seen.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Smtp, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(Seen(shared.clone()))))
        .start()
        .unwrap();
    // A command sent after STARTTLS in the same packet is never taken as
    // one (CVE-2011-0411).
    let stream = starttls(
        server.addr(Protocol::Smtp).unwrap(),
        b"STARTTLS\r\nMAIL FROM:<evil@attacker.test>\r\n",
    );
    let config = zr_transport::insecure_client_config(&[]);
    let name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    let mut tls = BufReader::new(StreamOwned::new(conn, stream));
    // Over TLS the client speaks first, and EHLO announces AUTH and not
    // STARTTLS.
    tls.get_mut().write_all(b"EHLO client.test\r\n").unwrap();
    let (code, text) = smtp_reply(&mut tls);
    assert_eq!(code, 250, "{text}");
    assert!(
        text.contains("250-AUTH PLAIN OAUTHBEARER XOAUTH2\r\n"),
        "{text}"
    );
    assert!(!text.contains("STARTTLS"), "{text}");
    for (line, code) in [
        ("STARTTLS\r\n", 503),
        (AUTH_OAUTHBEARER, 235),
        ("MAIL FROM:<smith@client.test>\r\n", 250),
        ("RCPT TO:<b@server.test>\r\n", 250),
        ("DATA\r\n", 354),
    ] {
        tls.get_mut().write_all(line.as_bytes()).unwrap();
        let (got, text) = smtp_reply(&mut tls);
        assert_eq!(got, code, "{line:?} got {text:?}");
    }
    tls.get_mut()
        .write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
        .unwrap();
    // The sample application has no command for mail: the message is
    // stored and then turned down.
    let (code, text) = smtp_reply(&mut tls);
    assert!((400..600).contains(&code), "{code} {text}");
    tls.get_mut().write_all(b"QUIT\r\n").unwrap();
    assert_eq!(smtp_reply(&mut tls).0, 221);

    server.shutdown();
    runtime.shutdown();
    // The checks saw the token where it was given and the recipient where
    // it was named, and then the content being stored and the command for
    // the message, each with the token.
    let token = || String::from("token-2");
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            (String::from("smtp.auth"), token()),
            (String::from("smtp.envelope"), token()),
            (BLOB_STORE.to_string(), token()),
            (String::from("smtp.message"), token()),
        ]
    );
}

/// A check that knows one password and one mailbox: it refuses any other
/// password given with AUTH, and any other recipient. It keeps the name of
/// each message it sees.
struct Door(Arc<Mutex<Vec<String>>>);

impl Check for Door {
    fn name(&self) -> &'static str {
        "door"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        let name = String::from_utf8_lossy(&message.name).into_owned();
        self.0.lock().unwrap().push(name);
        if message.name == b"smtp.auth"[..] && message.credential != b"token-1"[..] {
            let refusal = Refusal::new(RefusalCode::Unauthorized, "wrong password");
            return Verdict::Refuse(refusal);
        }
        if message.name == b"smtp.envelope"[..] && message.key != b"b@server.test"[..] {
            let refusal = Refusal::new(RefusalCode::NotFound, "nobody of that name");
            return Verdict::Refuse(refusal);
        }
        Verdict::Pass
    }
}

#[test]
fn smtp_turns_down_a_wrong_password_and_an_unknown_recipient_before_any_content() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let shared = seen.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Smtps, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(Door(shared.clone()))))
        .start()
        .unwrap();
    let mut tls = BufReader::new(tls_client(server.addr(Protocol::Smtps).unwrap(), b"smtp"));
    assert_eq!(smtp_reply(&mut tls).0, 220);
    for (line, code) in [
        ("EHLO client.test\r\n", 250),
        // The password `wrong`, and then the one the check knows.
        ("AUTH PLAIN AHNtaXRoQGNsaWVudC50ZXN0AHdyb25n\r\n", 535),
        (AUTH_PLAIN, 235),
        ("MAIL FROM:<smith@client.test>\r\n", 250),
        ("RCPT TO:<nobody@server.test>\r\n", 550),
        ("RCPT TO:<B@server.test>\r\n", 250),
        ("RSET\r\n", 250),
        ("MAIL FROM:<smith@client.test>\r\n", 250),
        ("RCPT TO:<nobody@server.test>\r\n", 550),
        // A message with no recipient is not asked for its content.
        ("DATA\r\n", 503),
        ("QUIT\r\n", 221),
    ] {
        tls.get_mut().write_all(line.as_bytes()).unwrap();
        let (got, text) = smtp_reply(&mut tls);
        assert_eq!(got, code, "{line:?} got {text:?}");
        // The client is told what the check said of a recipient, and
        // nothing of what it said of a password.
        if code == 550 {
            assert_eq!(text, "550 5.1.1 No such recipient: nobody of that name\r\n");
        }
        assert!(!text.contains("wrong password"), "{text}");
    }
    server.shutdown();
    runtime.shutdown();
    // The checks were asked about each password and each recipient, and
    // about nothing else: no content was stored and no command made.
    let seen = seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            "smtp.auth",
            "smtp.auth",
            "smtp.envelope",
            "smtp.envelope",
            "smtp.envelope"
        ]
    );
}

#[test]
fn a_client_that_does_not_start_tls_after_starttls_is_cut_off() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Smtp, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .start()
        .unwrap();
    let mut stream = starttls(server.addr(Protocol::Smtp).unwrap(), b"STARTTLS\r\n");
    // Commands in the clear go to the handshake, which fails on them.
    stream.write_all(b"EHLO client.test\r\n").unwrap();
    let mut received = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => received.extend_from_slice(&buf[..n]),
            // Waiting out the read timeout means the server kept the
            // connection open.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                panic!("the connection stayed open: {e}, {received:?}")
            }
            // The connection may be reset rather than closed.
            Err(_) => break,
        }
    }
    // What came back, if anything, is a TLS alert, not a reply.
    assert!(
        received.first().is_none_or(|&b| b == 0x15),
        "{:?}",
        String::from_utf8_lossy(&received)
    );
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn shutdown_closes_idle_connections_and_returns() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let mut idle = connect(addr);
    let response = http(addr, "GET", "/healthz", "");
    assert_eq!(response.status, 200);
    let started = Instant::now();
    server.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    let mut buf = [0u8; 16];
    assert_eq!(
        idle.read(&mut buf).unwrap_or(0),
        0,
        "the idle connection was closed"
    );
    assert!(
        TcpStream::connect(addr).is_err() || {
            // Some systems accept into the backlog of a closed listener's
            // address for a moment; nothing must answer there.
            let mut late = connect(addr);
            late.write_all(request("GET", "/healthz", "").as_bytes())
                .is_err()
                || late.read(&mut buf).map(|n| n == 0).unwrap_or(true)
        }
    );
    runtime.shutdown();
}

/// The first line of what the server answers on `stream`, read to the end
/// of its head, or what came before the connection was closed or 10 s had
/// passed.
fn status_line(stream: &mut TcpStream) -> String {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 512];
    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    let got = String::from_utf8_lossy(&got);
    got.lines().next().unwrap_or("").to_string()
}

/// Times too long for the edge's clock of nanoseconds to count to are
/// taken as never: neither a deadline past the clock's end, nor one cut
/// down to almost none as it is counted. A connection is served, an idle
/// one is kept until the shutdown, and the shutdown closes it and returns.
#[test]
fn times_too_long_to_count_in_nanoseconds_are_taken_as_never() {
    // `Duration::MAX` in nanoseconds is past the clock's end; 2^55 s, cut
    // to the clock's 64 bits, would be none at all.
    for far in [Duration::MAX, Duration::from_secs(1 << 55)] {
        let runtime = runtime(1);
        let server = Server::builder(&runtime)
            .configure(|config| {
                config.edges = 1;
                config.handshake_timeout = far;
                config.linger = far;
                config.shutdown_grace = far;
            })
            .listen(Protocol::Http, local())
            .listen_with_admin(Protocol::Http, local())
            .admin_token(AdminToken::new("a-token-for-the-test-of-far-times-0123456").unwrap())
            .start()
            .unwrap();
        let addr = server.addrs()[0].1;
        let mut idle = connect(addr);
        let mut asked = connect(addr);
        asked
            .write_all(request("GET", "/healthz", "").as_bytes())
            .unwrap();
        let answer = status_line(&mut asked);
        assert!(
            answer.starts_with("HTTP/1.1 200 "),
            "{far:?}: the answer was {answer:?}; {:?}",
            server.health()
        );
        idle.set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut buf = [0u8; 16];
        match idle.read(&mut buf) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            other => {
                panic!("{far:?}: an idle connection was closed long before its time: {other:?}")
            }
        }
        let started = Instant::now();
        server.shutdown();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{far:?}: the shutdown took {:?}",
            started.elapsed()
        );
        idle.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(
            idle.read(&mut buf).unwrap_or(0),
            0,
            "{far:?}: the shutdown did not close the idle connection"
        );
        runtime.shutdown();
    }
}

/// A check that counts the messages its edge sees.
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

#[test]
fn connections_are_served_by_every_edge() {
    const EDGES: usize = 4;
    const CONNECTIONS: usize = 64;
    let runtime = runtime(2);
    let counts: Arc<Vec<AtomicUsize>> = Arc::new((0..EDGES).map(|_| AtomicUsize::new(0)).collect());
    let shared = counts.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|cfg| cfg.edges = EDGES)
        .checks(move |edge| {
            Checks::new().with(Slot::Authenticate, Box::new(Count(shared.clone(), edge)))
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    // Every connection is held until all are made, so each comes from a
    // port of its own.
    let mut held: Vec<TcpStream> = (0..CONNECTIONS).map(|_| connect(addr)).collect();
    for (i, stream) in held.iter_mut().enumerate() {
        let target = format!("/c/deposit?key=k{i}");
        stream
            .write_all(request("POST", &target, "1").as_bytes())
            .unwrap();
    }
    for stream in held {
        assert_eq!(read_response(&mut BufReader::new(stream)).status, 200);
    }
    let served: Vec<usize> = counts.iter().map(|n| n.load(Ordering::Relaxed)).collect();
    assert_eq!(served.iter().sum::<usize>(), CONNECTIONS, "{served:?}");
    // Where each edge listens on a socket of its own, the system spreads
    // the connections over them by a hash of their addresses: the chance
    // that one edge gets none of 64 is about 4 in 100 million.
    if cfg!(target_os = "linux") {
        assert!(served.iter().all(|&n| n > 0), "{served:?}");
    }
    server.shutdown();
    runtime.shutdown();
}

/// The inodes of the sockets listening on `port` of the loopback interface,
/// from the system's table of TCP sockets.
#[cfg(target_os = "linux")]
fn listening_sockets(port: u16) -> Vec<u64> {
    listening_in(&std::fs::read_to_string("/proc/net/tcp").unwrap(), port)
}

/// The inodes of the sockets listening on `port` of the loopback interface
/// in `table`, a text in the form of `/proc/net/tcp`, each once: a table read
/// while sockets are made and closed can list a socket twice.
#[cfg(target_os = "linux")]
fn listening_in(table: &str, port: u16) -> Vec<u64> {
    let local = format!("0100007F:{port:04X}");
    let mut inodes: Vec<u64> = table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            // The local address, the state after the remote one, and the
            // inode after the user.
            if fields.get(1) != Some(&local.as_str()) || fields.get(3) != Some(&"0A") {
                return None;
            }
            fields.get(9)?.parse().ok()
        })
        .collect();
    inodes.sort_unstable();
    inodes.dedup();
    inodes
}

/// The inodes of the sockets this process holds a descriptor of.
#[cfg(target_os = "linux")]
fn sockets_held() -> Vec<u64> {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|fd| {
            let target = std::fs::read_link(fd.ok()?.path()).ok()?;
            let inode = target
                .to_str()?
                .strip_prefix("socket:[")?
                .strip_suffix(']')?;
            inode.parse().ok()
        })
        .collect()
}

#[cfg(target_os = "linux")]
#[test]
fn a_socket_the_table_lists_twice_is_counted_once() {
    let listener = std::net::TcpListener::bind(local()).unwrap();
    let port = listener.local_addr().unwrap().port();
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
    let once = listening_in(&table, port);
    assert_eq!(once.len(), 1, "{once:?}");
    // Each row listed twice, as a table read while it changed once listed
    // the rows of a port.
    let (_, rows) = table.split_once('\n').unwrap();
    let twice = format!("{table}{rows}");
    assert_eq!(listening_in(&twice, port), once);
    drop(listener);
}

#[cfg(target_os = "linux")]
#[test]
fn each_edge_listens_on_a_socket_of_its_own() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .configure(|cfg| cfg.edges = 3)
        .start()
        .unwrap();
    let ports = [Protocol::Http, Protocol::Native].map(|p| server.addr(p).unwrap().port());
    let ours = ports.map(listening_sockets);
    assert_eq!(ours.each_ref().map(Vec::len), [3, 3]);
    server.shutdown();
    // A port the server has let go may be given to any socket another test
    // or another process binds, so what must be gone are the server's own
    // sockets, told apart by their inodes, and not every socket on its ports.
    let held = sockets_held();
    let listening: Vec<u64> = ports.into_iter().flat_map(listening_sockets).collect();
    for inode in ours.iter().flatten() {
        assert!(!held.contains(inode), "socket {inode} is still held");
        assert!(!listening.contains(inode), "socket {inode} still listens");
    }
    runtime.shutdown();
}

/// A check that holds its edge on a message named `hold` until it is let
/// go. The first flag says it holds, the second that it may let go.
struct Hold(Arc<(Mutex<(bool, bool)>, Condvar)>);

impl Check for Hold {
    fn name(&self) -> &'static str {
        "hold"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        if message.name == b"hold"[..] {
            let (lock, wake) = &*self.0;
            let mut state = lock.lock().unwrap();
            state.0 = true;
            wake.notify_all();
            let deadline = Instant::now() + Duration::from_secs(10);
            while !state.1 && Instant::now() < deadline {
                state = wake
                    .wait_timeout(state, Duration::from_millis(50))
                    .unwrap()
                    .0;
            }
        }
        Verdict::Pass
    }
}

#[test]
fn connections_queued_when_shutdown_begins_are_told_it_is_shutting_down() {
    let runtime = runtime(1);
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let shared = gate.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Smtp, local())
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(Hold(shared.clone()))))
        .start()
        .unwrap();
    let mut holder = connect(server.addr(Protocol::Http).unwrap());
    holder
        .write_all(request("POST", "/c/hold?key=a", "1").as_bytes())
        .unwrap();
    let (lock, wake) = &*gate;
    {
        let mut state = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !state.0 {
            assert!(Instant::now() < deadline, "the check was never asked");
            state = wake
                .wait_timeout(state, Duration::from_millis(50))
                .unwrap()
                .0;
        }
    }
    // The edge is held, so the system queues these on the listener.
    let smtp = server.addr(Protocol::Smtp).unwrap();
    let queued: Vec<TcpStream> = (0..3).map(|_| connect(smtp)).collect();
    // `shutdown` waits for the edge, so it runs on a thread of its own, and
    // the edge is let go once it has had time to ask the edge to stop. An
    // edge let go before that takes and greets the connections first, and
    // they hear 421 after the greeting: the test cannot fail for it, it
    // only tests less.
    let stopping = std::thread::spawn(move || server.shutdown());
    std::thread::sleep(Duration::from_millis(200));
    lock.lock().unwrap().1 = true;
    wake.notify_all();
    for stream in queued {
        let mut reader = BufReader::new(stream);
        let mut said = Vec::new();
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) => panic!("closed after {said:?} with no 421"),
                Ok(_) => said.push(line.clone()),
                Err(e) => panic!("{e} after {said:?}"),
            }
            if line.starts_with("421 ") {
                break;
            }
        }
    }
    stopping.join().unwrap();
    runtime.shutdown();
}

/// A check that parks its edge on every message named `hold`, until the
/// test lets that one go. The first number counts the messages that have
/// parked it, the second those that may go on.
struct Park(Arc<(Mutex<(usize, usize)>, Condvar)>);

impl Park {
    /// Waits until `count` messages have parked the edge.
    fn parked(gate: &(Mutex<(usize, usize)>, Condvar), count: usize) {
        let (lock, wake) = gate;
        let mut state = lock.lock().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while state.0 < count {
            assert!(
                Instant::now() < deadline,
                "request {count} never reached its check"
            );
            state = wake
                .wait_timeout(state, Duration::from_millis(50))
                .unwrap()
                .0;
        }
    }

    /// Lets `count` more messages go on.
    fn let_go(gate: &(Mutex<(usize, usize)>, Condvar), count: usize) {
        let (lock, wake) = gate;
        lock.lock().unwrap().1 += count;
        wake.notify_all();
    }
}

impl Check for Park {
    fn name(&self) -> &'static str {
        "park"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        if message.name == b"hold"[..] {
            let (lock, wake) = &*self.0;
            let mut state = lock.lock().unwrap();
            state.0 += 1;
            wake.notify_all();
            let deadline = Instant::now() + Duration::from_secs(10);
            while state.1 == 0 && Instant::now() < deadline {
                state = wake
                    .wait_timeout(state, Duration::from_millis(50))
                    .unwrap()
                    .0;
            }
            state.1 = state.1.saturating_sub(1);
        }
        Verdict::Pass
    }
}

/// How many of `queued` the server has closed. Those it has are taken out.
fn closed_by_the_server(queued: &mut Vec<TcpStream>) -> usize {
    let before = queued.len();
    queued.retain_mut(|stream| {
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
            Ok(0) | Err(_) => false,
            Ok(_) => panic!("a connection that was never taken in was answered"),
        }
    });
    before - queued.len()
}

#[test]
fn a_request_is_served_after_one_burst_of_new_connections_however_many_wait() {
    // The most connections an edge takes from one listener in one turn of
    // its loop.
    const BURST: usize = 64;
    // How many wait on the listener each time: more than a burst, and fewer
    // than the system queues for a listener.
    const WAITING: usize = 94;
    const ROUNDS: usize = 4;

    let runtime = runtime(1);
    let gate = Arc::new((Mutex::new((0, 0)), Condvar::new()));
    let shared = gate.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        // The edge's table is full once the test's own connections are
        // made, so every connection it takes from the listener after that
        // is closed at once: taking one costs the edge next to nothing, and
        // the test sees which ones were taken.
        .configure(|cfg| cfg.max_connections = ROUNDS + 1)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(Park(shared.clone()))))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let mut established: Vec<TcpStream> = (0..=ROUNDS)
        .map(|_| {
            let mut stream = connect(addr);
            stream
                .write_all(request("GET", "/healthz", "").as_bytes())
                .unwrap();
            let response = read_response(&mut BufReader::new(stream.try_clone().unwrap()));
            assert_eq!(response.status, 200);
            stream
        })
        .collect();
    let hold = request("POST", "/c/hold?key=a", "1");

    // The first request parks the edge.
    established[0].write_all(hold.as_bytes()).unwrap();
    Park::parked(&gate, 1);
    let mut queued: Vec<TcpStream> = Vec::new();
    for (round, held) in established.iter_mut().enumerate().skip(1) {
        // While the edge is parked, the listener's queue is filled again,
        // and a request is sent on a connection the edge already holds.
        while queued.len() < WAITING {
            let stream = TcpStream::connect(addr).unwrap();
            stream.set_nonblocking(true).unwrap();
            queued.push(stream);
        }
        held.write_all(hold.as_bytes()).unwrap();
        // Let go, the edge finds both: connections to take, and the request.
        // The request parks it again when it is served.
        Park::let_go(&gate, 1);
        Park::parked(&gate, round + 1);
        // What the edge took from the listener before it served the request
        // is closed by now, or will be seen closed in a moment.
        let mut taken = closed_by_the_server(&mut queued);
        loop {
            std::thread::sleep(Duration::from_millis(20));
            let more = closed_by_the_server(&mut queued);
            if more == 0 {
                break;
            }
            taken += more;
        }
        assert!(
            taken <= BURST,
            "round {round}: the edge took {taken} of the {WAITING} connections that waited before \
             it served a request that was already there; with a queue that fills as fast as it is \
             emptied, the request would wait for ever"
        );
        assert!(taken > 0, "round {round}: no new connection was taken");
    }
    // Let the last request go, and any other that may come.
    Park::let_go(&gate, 1000);
    drop(queued);
    drop(established);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn one_address_holds_no_more_connections_than_it_may() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|cfg| cfg.max_connections_per_address = Some(2))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let healthz = request("GET", "/healthz", "");
    let served = |stream: &mut TcpStream| {
        stream.write_all(healthz.as_bytes()).unwrap();
        read_response(&mut BufReader::new(stream.try_clone().unwrap())).status
    };
    let refused = || server.edge_stats()[0].address_refused;

    // Every connection of this test comes from the loopback address.
    let mut first = connect(addr);
    let mut second = connect(addr);
    assert_eq!((served(&mut first), served(&mut second)), (200, 200));
    assert_eq!(refused(), 0);

    // A third is closed as soon as it is taken in, with no answer.
    let mut third = connect(addr);
    let _ = third.write_all(healthz.as_bytes());
    let mut answer = Vec::new();
    let _ = third.read_to_end(&mut answer);
    assert!(
        answer.is_empty(),
        "a third connection was served: {}",
        String::from_utf8_lossy(&answer)
    );
    wait_for("the refusal to be counted", || refused() == 1);
    // The two that are held are not disturbed by it.
    assert_eq!((served(&mut first), served(&mut second)), (200, 200));

    // When one of them ends, the address may have one more, and no more
    // than one.
    drop(first);
    wait_for("the edge to see the connection end", || {
        server.edge_stats()[0].connections == 1
    });
    let mut again = connect(addr);
    assert_eq!(served(&mut again), 200);
    let mut fourth = connect(addr);
    let _ = fourth.write_all(healthz.as_bytes());
    let _ = fourth.read_to_end(&mut answer);
    assert!(answer.is_empty(), "{}", String::from_utf8_lossy(&answer));
    wait_for("the second refusal to be counted", || refused() == 2);
    assert_eq!((served(&mut second), served(&mut again)), (200, 200));

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_configuration_that_cannot_work_is_refused() {
    let runtime = runtime(1);
    let none = Server::builder(&runtime).start();
    assert!(none.is_err());
    for protocol in [Protocol::Https, Protocol::Http3, Protocol::Smtps] {
        let no_cert = Server::builder(&runtime).listen(protocol, local()).start();
        assert!(
            matches!(no_cert, Err(zero_rs_server::ServerError::Config(_))),
            "{protocol:?}"
        );
    }
    runtime.shutdown();
}

#[test]
fn a_certificate_is_read_from_pem_files() {
    let dir = std::env::temp_dir().join(format!("zr-server-pem-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let made = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    std::fs::write(dir.join("cert.pem"), made.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), made.key_pair.serialize_pem()).unwrap();
    let tls = TlsSettings::from_pem_files(dir.join("cert.pem"), dir.join("key.pem")).unwrap();
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(tls)
        .start()
        .unwrap();
    let mut tls = tls_client(server.addr(Protocol::Https).unwrap(), b"http/1.1");
    tls.write_all(request("GET", "/healthz", "").as_bytes())
        .unwrap();
    assert_eq!(read_response(&mut BufReader::new(tls)).status, 200);
    let missing = TlsSettings::from_pem_files(dir.join("none.pem"), dir.join("key.pem"));
    assert!(matches!(missing, Err(zero_rs_server::ServerError::Tls(_))));
    server.shutdown();
    runtime.shutdown();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_client_that_sends_far_ahead_of_reading_is_held_back_not_dropped() {
    let runtime = runtime(2);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let stream = connect(server.addr(Protocol::Http).unwrap());
    let mut writer = stream.try_clone().unwrap();
    const N: u64 = 6000;
    // About 600 KiB of requests, more than the connection's buffers hold, so
    // reading from the socket must pause and resume.
    let sender = std::thread::spawn(move || {
        let mut all = Vec::new();
        for _ in 0..N {
            all.extend_from_slice(request("POST", "/c/deposit?key=gina", "1").as_bytes());
        }
        writer.write_all(&all).unwrap();
    });
    let mut reader = BufReader::new(stream);
    for i in 1..=N {
        let response = read_response(&mut reader);
        assert_eq!(
            (response.status, response.text()),
            (200, i.to_string().as_str())
        );
    }
    sender.join().unwrap();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_native_client_is_told_the_server_is_shutting_down() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let mut client = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert!(matches!(
        client.command("deposit", "hal", "1").unwrap(),
        Reply::Accepted { .. }
    ));
    server.shutdown();
    let error = client.recv().unwrap_err();
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::ConnectionAborted,
        "{error}"
    );
    match error
        .get_ref()
        .and_then(|e| e.downcast_ref::<zr_client::ClientError>())
    {
        Some(zr_client::ClientError::GoneAway { code, .. }) => {
            assert_eq!(*code, zr_client::RefusalCode::ShuttingDown)
        }
        other => panic!("{other:?}"),
    }
    runtime.shutdown();
}

#[test]
fn a_sealed_application_sends_clients_its_replies_in_the_clear() {
    use zr_seal::{Algorithm, KeyRing, NONCE_LEN, Sealed};
    let keys = KeyRing::new(1, Algorithm::Aes256Gcm, &[9; 32]).unwrap();
    let app = Sealed::new(Ledger, keys, [4; NONCE_LEN]);
    let runtime = Runtime::builder(app)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    // The second answer is the stored reply, read back from where it is
    // kept sealed.
    let send = || {
        let mut stream = connect(addr);
        let request = "POST /c/deposit?key=olga HTTP/1.1\r\nhost: test\r\n\
                       idempotency-key: 0123456789abcdef0123456789abcdef\r\n\
                       content-length: 1\r\n\r\n6";
        stream.write_all(request.as_bytes()).unwrap();
        read_response(&mut BufReader::new(stream))
    };
    for _ in 0..2 {
        let response = send();
        assert_eq!(
            (response.status, response.text()),
            (200, "6"),
            "{response:?}"
        );
    }
    assert_eq!(http(addr, "GET", "/q/balance?key=olga", "").text(), "6");
    server.shutdown();
    runtime.shutdown();
}

/// Uploads that wait for the rest of their bodies hold memory. Past the
/// server's budget for that, which every edge shares, more are refused with
/// 503. Once the clients leave, the budget is whole again and uploads are
/// taken.
#[test]
fn uploads_past_the_memory_budget_are_refused_until_others_end() {
    // Four parts fit in the budget, and so do four whole bodies, so the
    // parts that fit can always be finished.
    const BUDGET: usize = 256 * 1024;
    const BODY: usize = 64_000;
    const SENT: usize = 60_000;
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|c| {
            c.edges = 2;
            c.memory_budget = BUDGET;
            // Uploads may take the whole budget here.
            c.memory_reserve = Some(0);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    // The head of an upload and part of its body.
    let start = || {
        let mut stream = connect(addr);
        let head = format!("POST /blobs HTTP/1.1\r\nhost: test\r\ncontent-length: {BODY}\r\n\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&[b'x'; SENT]).unwrap();
        stream
    };

    // Eight parts are sent and no more than four fit, so at least four
    // uploads are refused.
    let mut streams: Vec<TcpStream> = (0..8).map(|_| start()).collect();
    let mut got = vec![Vec::new(); streams.len()];
    for stream in &streams {
        stream.set_nonblocking(true).unwrap();
    }
    let refused = |got: &[Vec<u8>]| {
        got.iter()
            .filter(|g| g.starts_with(b"HTTP/1.1 503 "))
            .count()
    };
    wait_for("four uploads refused", || {
        for (stream, got) in streams.iter_mut().zip(&mut got) {
            let mut buf = [0u8; 4096];
            if let Ok(n) = stream.read(&mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
        }
        refused(&got) >= 4
    });
    let held = server.memory_held();
    assert!(held <= BUDGET, "{held}");
    // The others are still waiting for their bodies, unanswered.
    for got in &got {
        assert!(
            got.is_empty() || got.starts_with(b"HTTP/1.1 503 "),
            "{got:?}"
        );
    }

    // The clients leave, and what their uploads held comes back.
    drop(streams);
    wait_for("the budget to come back", || server.memory_held() == 0);
    let mut streams: Vec<TcpStream> = (0..4).map(|_| start()).collect();
    wait_for("four parts held", || server.memory_held() == 4 * SENT);
    for stream in &mut streams {
        stream.write_all(&[b'x'; BODY - SENT]).unwrap();
    }
    for stream in streams {
        let response = read_response(&mut BufReader::new(stream));
        assert_eq!(response.status, 201, "{response:?}");
    }
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn one_connection_cannot_hold_more_than_its_share_while_another_still_gets_memory() {
    // The budget has room for everything that is sent here. A connection's
    // share of it has not.
    const BUDGET: usize = 1 << 20;
    const SHARE: usize = 100_000;
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|c| {
            c.memory_budget = BUDGET;
            c.connection_share = Some(SHARE);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    // The head of an upload of `body` bytes and the first `sent` of them.
    let start = |body: usize, sent: usize| {
        let mut stream = connect(addr);
        let head = format!("POST /blobs HTTP/1.1\r\nhost: test\r\ncontent-length: {body}\r\n\r\n");
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&vec![b'x'; sent]).unwrap();
        stream
    };
    // The head of an upload whose body comes in chunks, with no length
    // declared, and its first chunk, of `sent` bytes. Such a body is held
    // until it outgrows the share: a declared length larger than the share
    // is refused at once.
    let start_chunked = |sent: usize| {
        let mut stream = connect(addr);
        let head = "POST /blobs HTTP/1.1\r\nhost: test\r\ntransfer-encoding: chunked\r\n\r\n";
        stream.write_all(head.as_bytes()).unwrap();
        stream
            .write_all(format!("{sent:x}\r\n").as_bytes())
            .unwrap();
        stream.write_all(&vec![b'x'; sent]).unwrap();
        stream.write_all(b"\r\n").unwrap();
        stream
    };

    // Two connections each hold a part of an upload, each within its own
    // share, and together more than one share. The first sends its body in
    // chunks, so that it is held until it outgrows the share.
    let mut first = start_chunked(80_000);
    wait_for("the first part held", || server.memory_held() == 80_000);
    let mut second = start(95_000, 90_000);
    wait_for("both parts held", || server.memory_held() == 170_000);
    assert_eq!(server.memory_refused(), Refused::default());

    // A chunk of 40,000 bytes more would take the first past its share. Its
    // body is larger than a whole share and could never be held, so it is
    // refused as too large, with nothing that says to try again, though the
    // budget has room for it many times over; the refusal is counted as its
    // share's.
    first
        .write_all(format!("{:x}\r\nx", 40_000).as_bytes())
        .unwrap();
    let refused = read_response(&mut BufReader::new(&first));
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(refused.header("retry-after"), None, "{refused:?}");
    assert_eq!(refused.header("zr-retry-after-ms"), None, "{refused:?}");
    let counted = server.memory_refused();
    assert!(counted.share >= 1, "{counted:?}");
    assert_eq!((counted.full, counted.replies), (0, 0), "{counted:?}");
    // What it held comes back, and the second, which kept within its
    // share all along, finishes its upload.
    wait_for("the first connection's bytes to come back", || {
        server.memory_held() == 90_000
    });
    second.write_all(&[b'x'; 5_000]).unwrap();
    let stored = read_response(&mut BufReader::new(&second));
    assert_eq!(stored.status, 201, "{stored:?}");
    wait_for("the second connection's bytes to come back", || {
        server.memory_held() == 0
    });

    // A share can be used to its last byte: a body of a whole share is
    // held, by the carrier until its last byte and then while its blob is
    // stored.
    let mut third = start(SHARE, SHARE - 1);
    wait_for("all of a share but a byte held", || {
        server.memory_held() == SHARE - 1
    });
    third.write_all(b"x").unwrap();
    let stored = read_response(&mut BufReader::new(&third));
    assert_eq!(stored.status, 201, "{stored:?}");
    let after = server.memory_refused();
    assert_eq!((after.share, after.full), (counted.share, 0), "{after:?}");
    wait_for("the third connection's bytes to come back", || {
        server.memory_held() == 0
    });

    // A body one byte longer, in chunks: the carrier holds a whole share of
    // it, and with its last byte it could never be held while its blob is
    // stored. It is refused as too large, with nothing that says to try
    // again.
    let mut fourth = start_chunked(SHARE);
    wait_for("a whole share held", || server.memory_held() == SHARE);
    fourth.write_all(b"1\r\nx\r\n0\r\n\r\n").unwrap();
    let refused = read_response(&mut BufReader::new(&fourth));
    assert_eq!(refused.status, 413, "{refused:?}");
    assert_eq!(refused.header("retry-after"), None, "{refused:?}");
    assert_eq!(refused.header("zr-retry-after-ms"), None, "{refused:?}");
    drop((first, second, third, fourth));
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

/// A check that takes the credential for the tenant.
struct TenantFromCredential;

impl Check for TenantFromCredential {
    fn name(&self) -> &'static str {
        "tenant from credential"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        message.tenant = message.credential.clone();
        Verdict::Pass
    }
}

/// Sends one request on a fresh connection, with `token` as its bearer
/// token unless it is empty, and reads the response.
fn http_as(addr: SocketAddr, token: &str, method: &str, target: &str, body: &str) -> Response {
    let authorization = match token {
        "" => String::new(),
        token => format!("authorization: Bearer {token}\r\n"),
    };
    let mut stream = connect(addr);
    let request = format!(
        "{method} {target} HTTP/1.1\r\nhost: test\r\n{authorization}content-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    read_response(&mut BufReader::new(stream))
}

/// The id of a blob in a path: `<64 hex digits>-<length>`.
fn blob_id(blob: &BlobRef) -> String {
    format!("{}-{}", blob.hex(), blob.len)
}

/// A response's status, header fields and body, but for the `date` field,
/// which changes by the second.
fn seen(response: &Response) -> (u16, Vec<(String, String)>, &str) {
    let fields = response
        .headers
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("date"))
        .cloned()
        .collect();
    (response.status, fields, response.text())
}

#[test]
fn a_tenant_is_told_another_tenants_blob_does_not_exist_over_http_and_native() {
    const CONTRACT: &[u8] = b"secret-contract";
    let store = MemBlobStore::with_config(BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new([7u8; 32]),
        },
        ..BlobConfig::default()
    })
    .unwrap();
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(store)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .checks(|_| Checks::new().with(Slot::Tenant, Box::new(TenantFromCredential)))
        .start()
        .unwrap();
    let web = server.addr(Protocol::Http).unwrap();

    // Tenant A stores the contract over HTTP, and reads it back.
    let stored = http_as(web, "tenant-a", "POST", "/blobs", "secret-contract");
    assert_eq!(stored.status, 201, "{stored:?}");
    let json: serde_json::Value = serde_json::from_slice(&stored.body).unwrap();
    let hex = json["blob"].as_str().unwrap();
    let of_a = BlobRef::from_hex(hex, CONTRACT.len() as u64).unwrap();
    assert_eq!(json["id"].as_str().unwrap(), blob_id(&of_a));
    let read = http_as(
        web,
        "tenant-a",
        "GET",
        &format!("/blobs/{}", blob_id(&of_a)),
        "",
    );
    assert_eq!((read.status, &read.body[..]), (200, CONTRACT), "{read:?}");

    // The name the content has where blobs are not kept apart: its
    // SHA-256 and its length.
    let mut shared = MemBlobStore::new();
    let id = shared.begin().unwrap();
    shared.write(id, CONTRACT).unwrap();
    let sha256 = shared.finish(id).unwrap();
    assert_ne!(sha256, of_a);
    let never = BlobRef {
        hash: [5; 32],
        len: CONTRACT.len() as u64,
    };

    // Tenant B, or a client with no tenant, asking for it by A's name or
    // by its SHA-256 gets the answer a blob that does not exist gets.
    let absent = http_as(
        web,
        "tenant-b",
        "GET",
        &format!("/blobs/{}", blob_id(&never)),
        "",
    );
    assert_eq!(absent.status, 404, "{absent:?}");
    for token in ["tenant-b", ""] {
        for name in [of_a, sha256] {
            let got = http_as(web, token, "GET", &format!("/blobs/{}", blob_id(&name)), "");
            assert_eq!(seen(&got), seen(&absent), "{token:?} asking for {name:?}");
        }
    }

    // The same over the native protocol.
    let native = server.addr(Protocol::Native).unwrap();
    let connect_as = |tenant: &str| {
        let mut client = Client::connect(native).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client.set_credential(tenant.to_string());
        client
    };
    let refusal = |reply: Reply| match reply {
        Reply::Refused(refusal) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    };
    let mut b = connect_as("tenant-b");
    let absent = refusal(b.load_blob(&never).unwrap());
    assert_eq!(absent.code, zr_client::RefusalCode::NotFound);
    for name in [of_a, sha256] {
        assert_eq!(refusal(b.load_blob(&name).unwrap()), absent, "{name:?}");
    }
    // Tenant A gets the same name over either protocol, and the content.
    let mut a = connect_as("tenant-a");
    match a.store_blob(CONTRACT).unwrap() {
        Reply::BlobStored { blob } => assert_eq!(blob, of_a),
        other => panic!("{other:?}"),
    }
    match a.load_blob(&of_a).unwrap() {
        Reply::Blob { body, .. } => assert_eq!(&body[..], CONTRACT),
        other => panic!("{other:?}"),
    }
    // Tenant B storing the same content gets a name of its own.
    match b.store_blob(CONTRACT).unwrap() {
        Reply::BlobStored { blob } => {
            assert_ne!(blob, of_a);
            assert_ne!(blob, sha256);
        }
        other => panic!("{other:?}"),
    }
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn the_content_of_a_refused_mail_is_swept_after_its_expiry_and_an_accepted_mails_is_kept() {
    const SECOND: u64 = 1_000_000_000;
    let clock = SimClock::new(1_700_000_000 * SECOND);
    let store = MemBlobStore::new();
    let runtime = Runtime::builder(Inbox)
        .memory()
        .blobs(store.clone())
        .clock(Arc::new(clock.clone()))
        .configure(|cfg| {
            cfg.blob_ttl = Duration::from_secs(10);
            cfg.sweep_every = Duration::from_secs(1);
        })
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Smtp, local())
        .start()
        .unwrap();
    let stream = connect(server.addr(Protocol::Smtp).unwrap());
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    assert_eq!(smtp_reply(&mut reader).0, 220);
    writer.write_all(b"EHLO client.test\r\n").unwrap();
    assert_eq!(smtp_reply(&mut reader).0, 250);
    let mut send = |to: &str, content: &str| {
        for (line, code) in [
            (String::from("MAIL FROM:<a@client.test>\r\n"), 250),
            (format!("RCPT TO:<{to}>\r\n"), 250),
            (String::from("DATA\r\n"), 354),
        ] {
            writer.write_all(line.as_bytes()).unwrap();
            let (got, text) = smtp_reply(&mut reader);
            assert_eq!(got, code, "{line:?} got {text:?}");
        }
        writer
            .write_all(format!("{content}\r\n.\r\n").as_bytes())
            .unwrap();
        smtp_reply(&mut reader)
    };
    let (code, text) = send("ann@server.test", "Subject: hi\r\n\r\nkept");
    assert_eq!(code, 250, "{text}");
    // The inbox turns away mail for a mailbox whose name starts with
    // `nobody`: the content was stored, and no fact names it.
    let (code, text) = send("nobody@server.test", "Subject: hi\r\n\r\nturned away");
    assert!((400..600).contains(&code), "{code} {text}");
    writer.write_all(b"QUIT\r\n").unwrap();
    assert_eq!(smtp_reply(&mut reader).0, 221);

    let content = |blob: &BlobRef| String::from_utf8(store.get(blob).unwrap()).unwrap();
    wait_for("the accepted mail's content to be pinned", || {
        store.len() == 1
    });
    let accepted = store.refs()[0];
    assert!(content(&accepted).ends_with("kept\r\n"));
    let staged = store.staged_blobs();
    assert_eq!(staged.len(), 1);
    let refused = staged[0].0;
    assert!(content(&refused).ends_with("turned away\r\n"));

    clock.advance(11 * SECOND);
    wait_for("the refused mail's content to be swept", || {
        clock.advance(SECOND / 10);
        store.get(&refused).is_none()
    });
    assert!(content(&accepted).ends_with("kept\r\n"));
    let handle = runtime.handle();
    match handle.query("ann@server.test", Query::Count).wait() {
        Outcome::Answer {
            answer: Messages(n),
            ..
        } => assert_eq!(n, 1),
        other => panic!("{other:?}"),
    }
    assert_eq!(runtime.health().missing_blobs, 0);
    server.shutdown();
    runtime.shutdown();
}

/// A check change that asks the named edge to panic outside any connection.
struct BoomChange(usize);

/// A check that panics on [`BoomChange`] when running on the named edge,
/// after it has written down which edge it runs on, counted from one.
struct Boom(Arc<AtomicUsize>, usize);

impl Check for Boom {
    fn name(&self) -> &'static str {
        "boom"
    }

    fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn change(&mut self, change: &dyn Any, _: Timestamp) -> Changed {
        if let Some(BoomChange(target)) = change.downcast_ref::<BoomChange>()
            && *target == self.1
        {
            self.0.store(self.1 + 1, Ordering::SeqCst);
            panic!("the check cannot bear a change named boom");
        }
        Changed::NotMine
    }
}

/// Triggers an edge-level panic on `edge` outside any connection.
fn send_boom(server: &Server, edge: usize) {
    let _ = server.change_checks(BoomChange(edge));
}

/// The server's health once it names an edge that has died, or as it is
/// after a few seconds when it names none.
fn health_once_an_edge_is_dead(server: &Server) -> ServerHealth {
    let deadline = Instant::now() + Duration::from_secs(3);
    while server.health().dead.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    server.health()
}

#[test]
fn an_edge_that_panics_is_named_in_the_servers_health() {
    let runtime = runtime(1);
    let died = Arc::new(AtomicUsize::new(0));
    let shared = died.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .checks(move |edge| {
            Checks::new().with(Slot::Authenticate, Box::new(Boom(shared.clone(), edge)))
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    assert_eq!(http(addr, "POST", "/c/deposit?key=a", "1").status, 200);
    assert!(server.health().is_ok(), "{:?}", server.health());

    send_boom(&server, 0);
    assert_eq!(died.load(Ordering::SeqCst), 1);
    // It was the only edge, and its listener went with it: the port takes
    // no connection any more, while the process runs on.
    wait_for("the port to stop answering", || {
        TcpStream::connect(addr).is_err()
    });

    // The server knows that the edge died, and why.
    let health = health_once_an_edge_is_dead(&server);
    assert!(
        !health.is_ok() && health.dead.len() == 1,
        "the only edge has died and the port takes no connection, and the server's health says \
         nothing of it: {health:?}"
    );
    let (edge, reason) = &health.dead[0];
    assert_eq!(*edge, 0);
    assert!(
        reason.contains("the check cannot bear a change named boom"),
        "{reason}"
    );
    assert_eq!(
        reason,
        "the edge panicked: the check cannot bear a change named boom"
    );
    // Its counts say so too, and that it holds nothing any more.
    let stats = &server.edge_stats()[0];
    assert!(stats.dead, "{stats:?}");
    assert_eq!(stats.connections, 0);
    assert!(stats.protocols.iter().all(|p| p.open == 0), "{stats:?}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn when_one_edge_of_two_dies_the_other_serves_on_and_names_the_dead_one() {
    let runtime = runtime(1);
    let died = Arc::new(AtomicUsize::new(0));
    let shared = died.clone();
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Http, local())
        .configure(|cfg| cfg.edges = 2)
        .checks(move |edge| {
            Checks::new().with(Slot::Authenticate, Box::new(Boom(shared.clone(), edge)))
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    // Nothing was set: this is what a server does by default.
    assert_eq!(server.config().on_edge_failure, EdgeFailure::Report);
    assert_eq!(http(addr, "GET", "/healthz", "").status, 200);

    send_boom(&server, 0);
    let dead = died.load(Ordering::SeqCst) - 1;
    // Once the health names the edge, its listener is closed: no new
    // connection waits for a thread that is gone.
    let health = health_once_an_edge_is_dead(&server);
    let reason = "the edge panicked: the check cannot bear a change named boom";
    assert_eq!(health.dead, [(dead, reason.to_string())]);
    assert!(health.udp.is_empty(), "{health:?}");

    // The other edge serves every connection that comes.
    for i in 0..16 {
        let target = format!("/c/deposit?key=k{i}");
        assert_eq!(http(addr, "POST", &target, "1").status, 200);
    }
    // It answers for the server's health: a part of the server has stopped
    // for good, and which.
    let answer = http(addr, "GET", "/healthz", "");
    assert_eq!(answer.status, 503);
    let body = answer.text();
    assert!(body.starts_with("{\"status\":\"stopped\","), "{body}");
    let named = format!(
        "\"edges\":2,\"udp\":[],\"dead_edges\":[{{\"edge\":{dead},\"reason\":\"{reason}\"}}]}}"
    );
    assert!(body.ends_with(&named), "{body}");
    // And the counters show which edge died.
    let metrics = http(addr, "GET", "/metrics", "");
    assert_eq!(metrics.status, 200);
    for edge in 0..2 {
        let line = format!(
            "zr_edge_died_total{{edge=\"{edge}\"}} {}",
            u8::from(edge == dead)
        );
        assert!(
            metrics.text().lines().any(|l| l == line),
            "{line} is not in:\n{}",
            metrics.text()
        );
    }
    let stats = server.edge_stats();
    assert!(stats[dead].dead && !stats[1 - dead].dead, "{stats:?}");
    assert_eq!(stats[dead].connections, 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_server_set_to_stop_when_an_edge_dies_stops_every_edge() {
    const IDLE: u64 = 8;
    let runtime = runtime(1);
    let died = Arc::new(AtomicUsize::new(0));
    let shared = died.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|cfg| {
            cfg.edges = 2;
            cfg.on_edge_failure = EdgeFailure::Stop;
        })
        .checks(move |edge| {
            Checks::new().with(Slot::Authenticate, Box::new(Boom(shared.clone(), edge)))
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    // Connections with nothing on their way, each held by the edge that
    // took it in.
    let idle: Vec<TcpStream> = (0..IDLE).map(|_| connect(addr)).collect();
    wait_for("the edges to take the connections in", || {
        let held: u64 = server.edge_stats().iter().map(|s| s.connections).sum();
        held == IDLE
    });

    send_boom(&server, 0);
    let dead = died.load(Ordering::SeqCst) - 1;
    // The other edge stops too. Every connection is closed, whichever edge
    // held it.
    for mut stream in idle {
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => {}
            Ok(_) => panic!("a connection that asked nothing was answered"),
            Err(e) => assert!(
                !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ),
                "a connection was left open: {e}"
            ),
        }
    }
    // And with the listeners of both edges closed, the port takes no
    // connection.
    wait_for("the port to stop answering", || {
        TcpStream::connect(addr).is_err()
    });
    // Only the edge that panicked has died. The other ended as an edge
    // does when the server is shut down.
    let health = health_once_an_edge_is_dead(&server);
    assert_eq!(health.dead.len(), 1, "{health:?}");
    assert_eq!(health.dead[0].0, dead);
    let stats = server.edge_stats();
    assert!(stats[dead].dead && !stats[1 - dead].dead, "{stats:?}");
    server.shutdown();
    runtime.shutdown();
}

/// A request for the server's health of about a thousand bytes, so that a
/// few thousand of them fill every buffer between a client and the server.
fn padded_ask() -> Vec<u8> {
    let fill = "a".repeat(960);
    format!("GET /healthz HTTP/1.1\r\nhost: test\r\nx-fill: {fill}\r\n\r\n").into_bytes()
}

/// Sends request after request for `/healthz` on one connection and reads
/// no answer, until `full` says so or the socket has taken no byte for a
/// second, which is how it looks once every buffer between the two ends is
/// full. Returns the connection and how many bytes the socket took.
fn ask_and_read_nothing(addr: SocketAddr, mut full: impl FnMut() -> bool) -> (TcpStream, usize) {
    let ask = padded_ask();
    let batch = ask.repeat(16);
    let mut stream = connect(addr);
    stream.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut written = 0;
    let mut moved = Instant::now();
    while !full() && moved.elapsed() < Duration::from_secs(1) {
        assert!(Instant::now() < deadline, "the connection never filled");
        // Always the next bytes of the same run of requests.
        match stream.write(&batch[written % ask.len()..]) {
            Ok(n) => {
                written += n;
                moved = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => panic!("the connection failed: {e}"),
        }
    }
    stream.set_nonblocking(false).unwrap();
    (stream, written)
}

/// Sends what is left of the request the socket took a part of, asks once
/// more and for the connection to be closed, and reads every answer.
/// Returns how many requests went out in all and how many answers of 200
/// came back.
fn read_every_answer(mut stream: TcpStream, written: usize) -> (usize, usize) {
    let ask = padded_ask();
    let mut rest = ask[written % ask.len()..].to_vec();
    if rest.len() == ask.len() {
        rest.clear();
    }
    rest.extend_from_slice(b"GET /healthz HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n");
    let sent = written.div_ceil(ask.len()) + 1;
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = stream.try_clone().unwrap();
    let answers = std::thread::scope(|scope| {
        // The answers are read while the rest is written: the server takes
        // no more requests until the client takes answers.
        let reading = scope.spawn(move || {
            let mut all = Vec::new();
            reader.read_to_end(&mut all).unwrap();
            all
        });
        stream.write_all(&rest).unwrap();
        reading.join().unwrap()
    });
    let ok = b"HTTP/1.1 200 ";
    let answered = answers
        .windows(ok.len())
        .filter(|at| *at == &ok[..])
        .count();
    (sent, answered)
}

#[test]
fn what_a_link_holds_for_a_client_that_does_not_read_is_counted_against_the_budget() {
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let send = server.config().link.send;
    assert_eq!(server.memory_held(), 0);

    // A client asks and asks and reads no answer. The answers fill its
    // socket and then the send queue of its connection's link, and that
    // queue is memory of the server's like any other.
    // The count is the one that ended the sending. The charge makes way for
    // the carrier each time the connection is served, so a second look while
    // bytes still arrive could fall in between.
    let mut held = 0;
    let (stream, written) = ask_and_read_nothing(addr, || {
        held = server.memory_held();
        held >= send
    });
    assert!(
        held >= send,
        "the client took no answer until the send queue of its connection, {send} bytes, was \
         full, and the budget counts {held} bytes held"
    );
    // Counting them refuses nothing.
    assert_eq!(server.memory_refused(), Refused::default());

    // Once the client reads, every request it sent is answered, and the
    // bytes come back as the queues empty.
    let (sent, answered) = read_every_answer(stream, written);
    assert_eq!(answered, sent);
    wait_for("the budget to come back", || server.memory_held() == 0);
    assert_eq!(server.memory_refused(), Refused::default());
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_link_is_charged_what_is_left_of_a_share_and_nothing_is_closed_for_the_rest() {
    // A quarter of what the send queue of a link may hold by itself.
    const SHARE: usize = 64 * 1024;
    let runtime = runtime(1);
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|c| c.connection_share = Some(SHARE))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    assert!(server.config().link.send > SHARE);

    // The client reads nothing until every buffer is full, so its link
    // holds several times its share. The share is charged whole, and no
    // more than the share.
    let (stream, written) = ask_and_read_nothing(addr, || false);
    wait_for("the share to be charged whole", || {
        server.memory_held() == SHARE
    });
    // The link asked for no more than there was, so nothing was refused.
    assert_eq!(server.memory_refused(), Refused::default());

    // And nothing was closed. Though the link's bytes fill the share, the
    // carrier finds room in it for each answer: every request is answered
    // once the client reads.
    let (sent, answered) = read_every_answer(stream, written);
    assert_eq!(answered, sent);
    assert_eq!(server.memory_refused(), Refused::default());
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn what_the_links_hold_leaves_less_of_the_budget_for_the_other_connections() {
    // Less than the send queue of one link may hold.
    const BUDGET: usize = 200_000;
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|c| c.memory_budget = BUDGET)
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    assert!(server.config().link.send > BUDGET);
    // An upload of 4,000 bytes, of which the first half is sent.
    let upload = || {
        let mut stream = connect(addr);
        stream
            .write_all(b"POST /blobs HTTP/1.1\r\nhost: test\r\ncontent-length: 4000\r\n\r\n")
            .unwrap();
        stream.write_all(&[b'x'; 2000]).unwrap();
        stream
    };

    // One client reads nothing until every buffer is full. Its link holds
    // more than the budget, and the budget is charged to its last byte.
    let (stream, written) = ask_and_read_nothing(addr, || false);
    wait_for("the whole budget to be charged", || {
        server.memory_held() == BUDGET
    });
    assert_eq!(server.memory_refused(), Refused::default());

    // An upload on another connection finds no room, and is refused as
    // any upload past the budget is.
    let turned_away = upload();
    let refused = read_response(&mut BufReader::new(&turned_away));
    assert_eq!(refused.status, 503, "{refused:?}");
    let counted = server.memory_refused();
    assert!(counted.full >= 1, "{counted:?}");
    assert_eq!((counted.share, counted.replies), (0, 0), "{counted:?}");

    // The first client reads. Every request of its own is answered, and
    // what its link held comes back.
    let (sent, answered) = read_every_answer(stream, written);
    assert_eq!(answered, sent);
    wait_for("the budget to come back", || server.memory_held() == 0);

    // Now the same upload finds room.
    let mut taken = upload();
    taken.write_all(&[b'x'; 2000]).unwrap();
    let stored = read_response(&mut BufReader::new(&taken));
    assert_eq!(stored.status, 201, "{stored:?}");
    assert_eq!(server.memory_refused(), counted);
    drop((turned_away, taken));
    wait_for("the budget to come back", || server.memory_held() == 0);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn limits_that_would_let_a_connection_count_past_what_it_holds_stop_a_start() {
    let runtime = runtime(1);
    let start = |in_flight: usize, subscriptions: usize| {
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|cfg| {
                cfg.limits.max_in_flight = in_flight;
                cfg.limits.max_subscriptions = subscriptions;
            })
            .start()
            .map(Server::shutdown)
    };
    // A connection counts the requests it has on their way and its
    // subscriptions together, in 32 bits.
    let most = u32::MAX as usize;
    for (in_flight, subscriptions) in [(most, 1), (most / 2 + 1, most / 2 + 1), (most + 1, 0)] {
        let got = start(in_flight, subscriptions);
        assert!(
            matches!(&got, Err(zero_rs_server::ServerError::Config(why)) if why.contains("max_in_flight")),
            "{in_flight} + {subscriptions}: {got:?}"
        );
    }
    assert!(start(most / 2, most / 2).is_ok());
    runtime.shutdown();
}

struct PanicCheck {
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Check for PanicCheck {
    fn name(&self) -> &'static str {
        "panic-check"
    }

    fn check(&mut self, message: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        if message.name == b"panic_check"[..] {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
            panic!("check panic on one connection");
        }
        Verdict::Pass
    }
}

struct PanicBinding {
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl HttpBinding for PanicBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        matches!(
            head.path_str(),
            "/panic-check" | "/panic-start" | "/panic-resume"
        )
    }

    fn start(&self, request: HttpRequest, _: &ConnInfo) -> Step {
        match request.path_str() {
            "/panic-check" => Step::Submit {
                message: Message::command(1, "panic_check", "a", request.body.to_vec()),
                state: Box::new(()),
            },
            "/panic-start" => {
                if let Some(tx) = self.entered.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.release.lock().unwrap().take() {
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                }
                panic!("binding start panic on one connection");
            }
            "/panic-resume" => Step::Submit {
                message: Message::command(1, "deposit", "a", b"1".to_vec()),
                state: Box::new(()),
            },
            _ => Step::Respond(HttpResponse::new(404)),
        }
    }

    fn resume(&self, _: State, _: GatewayReply) -> Step {
        panic!("binding resume panic on one connection");
    }
}

#[test]
fn panicking_check_and_binding_close_only_their_connection_and_release_memory() {
    let runtime = runtime(1);
    let (check_entered_tx, check_entered_rx) = mpsc::channel();
    let (check_release_tx, check_release_rx) = mpsc::channel();
    let (bind_entered_tx, bind_entered_rx) = mpsc::channel();
    let (bind_release_tx, bind_release_rx) = mpsc::channel();
    let check_entered = Arc::new(Mutex::new(Some(check_entered_tx)));
    let check_release = Arc::new(Mutex::new(Some(check_release_rx)));
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Http, local())
        .configure(|cfg| cfg.edges = 1)
        .checks(move |_| {
            Checks::new().with(
                Slot::Authenticate,
                Box::new(PanicCheck {
                    entered: Mutex::new(check_entered.lock().unwrap().take()),
                    release: Mutex::new(check_release.lock().unwrap().take()),
                }),
            )
        })
        .binding(Arc::new(PanicBinding {
            entered: Mutex::new(Some(bind_entered_tx)),
            release: Mutex::new(Some(bind_release_rx)),
        }))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    // Keep one sibling connection open on the single edge throughout.
    let mut sibling = connect(addr);
    let mut sibling_reader = BufReader::new(sibling.try_clone().unwrap());
    sibling
        .write_all(request("GET", "/healthz", "").as_bytes())
        .unwrap();
    assert_eq!(read_response(&mut sibling_reader).status, 200);

    let send_half_and_wait = |stream: &mut TcpStream, path: &str, fill: u8| {
        let half = vec![fill; 32 * 1024];
        let head = format!(
            "POST {path} HTTP/1.1\r\nhost: test\r\ncontent-length: {}\r\n\r\n",
            half.len() * 2
        );
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&half).unwrap();
        wait_for("partial body charged to budget", || {
            server.memory_held() >= 32 * 1024
        });
        stream.write_all(&half).unwrap();
    };

    // 1. A check that panics while its request holds memory budget.
    let mut check_victim = connect(addr);
    send_half_and_wait(&mut check_victim, "/panic-check", b'x');
    check_entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("check was not entered");
    assert!(
        server.memory_held() >= 32 * 1024,
        "expected panicking check request to hold memory budget, got {}",
        server.memory_held()
    );
    check_release_tx.send(()).unwrap();
    let mut reply = Vec::new();
    let _ = check_victim.read_to_end(&mut reply);
    assert!(reply.is_empty(), "{}", String::from_utf8_lossy(&reply));
    drop(check_victim);

    wait_for("check panic connection dropped and memory released", || {
        let st = &server.edge_stats()[0];
        st.connection_panics == 1 && server.memory_held() == 0 && st.connections == 1
    });
    assert!(server.health().is_ok(), "{:?}", server.health());
    assert!(!server.edge_stats()[0].dead);

    // Sibling still serves on the same single-edge server.
    sibling
        .write_all(request("POST", "/c/deposit?key=a", "1").as_bytes())
        .unwrap();
    assert_eq!(read_response(&mut sibling_reader).status, 200);

    // 2. A binding start() that panics while its request holds memory budget.
    let mut bind_victim = connect(addr);
    send_half_and_wait(&mut bind_victim, "/panic-start", b'y');
    bind_entered_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("binding start was not entered");
    assert!(
        server.memory_held() >= 32 * 1024,
        "expected panicking binding request to hold memory budget, got {}",
        server.memory_held()
    );
    bind_release_tx.send(()).unwrap();
    reply.clear();
    let _ = bind_victim.read_to_end(&mut reply);
    assert!(reply.is_empty(), "{}", String::from_utf8_lossy(&reply));
    drop(bind_victim);

    wait_for("binding start panic dropped and memory released", || {
        let st = &server.edge_stats()[0];
        st.connection_panics == 2 && server.memory_held() == 0 && st.connections == 1
    });

    // 3. A binding resume() that panics on outcome delivery.
    let mut resume_victim = connect(addr);
    resume_victim
        .write_all(request("POST", "/panic-resume", "1").as_bytes())
        .unwrap();
    reply.clear();
    let _ = resume_victim.read_to_end(&mut reply);
    assert!(reply.is_empty(), "{}", String::from_utf8_lossy(&reply));
    drop(resume_victim);

    wait_for("binding resume panic dropped and memory released", || {
        let st = &server.edge_stats()[0];
        st.connection_panics == 3 && server.memory_held() == 0 && st.connections == 1
    });
    assert!(server.health().is_ok(), "{:?}", server.health());

    // Sibling and new connections keep serving cleanly, and metrics report 3 panics.
    sibling
        .write_all(request("GET", "/healthz", "").as_bytes())
        .unwrap();
    assert_eq!(read_response(&mut sibling_reader).status, 200);
    assert_eq!(http(addr, "POST", "/c/deposit?key=b", "1").status, 200);
    let metrics = http(addr, "GET", "/metrics", "");
    assert_eq!(metrics.status, 200);
    assert!(
        metrics
            .text()
            .lines()
            .any(|l| l == "zr_edge_connection_panics_total{edge=\"0\"} 3"),
        "{}",
        metrics.text()
    );

    drop(sibling_reader);
    drop(sibling);
    server.shutdown();
    runtime.shutdown();
}

#[derive(Clone)]
struct GatedLedger {
    armed: Arc<AtomicBool>,
    last_part: Arc<AtomicUsize>,
    entered1: Arc<AtomicBool>,
    gate1: Arc<(Mutex<bool>, Condvar)>,
    gate2: Arc<(Mutex<bool>, Condvar)>,
}

impl zr_core::App for GatedLedger {
    type Command = <Ledger as zr_core::App>::Command;
    type Query = <Ledger as zr_core::App>::Query;
    type Fact = <Ledger as zr_core::App>::Fact;
    type Reply = <Ledger as zr_core::App>::Reply;
    type Answer = <Ledger as zr_core::App>::Answer;
    type Rejection = <Ledger as zr_core::App>::Rejection;
    type State = <Ledger as zr_core::App>::State;

    fn init(&self, partition: zr_core::PartitionId) -> Self::State {
        Ledger.init(partition)
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &zr_core::DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        Ledger.decide(state, command, ctx, facts)
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut zr_core::ApplyCtx<'_>) {
        Ledger.apply(state, fact, ctx)
    }

    fn apply_timers(&self, fact: &Self::Fact, key: &[u8], timers: &mut zr_core::TimerPlan) {
        Ledger.apply_timers(fact, key, timers)
    }

    fn query(
        &self,
        state: &Self::State,
        query: &Self::Query,
        ctx: &zr_core::QueryCtx<'_>,
    ) -> Self::Answer {
        self.last_part
            .store(ctx.partition as usize, Ordering::Release);
        if self.armed.load(Ordering::Acquire) {
            let gate = if ctx.partition == 0 {
                self.entered1.store(true, Ordering::Release);
                Some(&self.gate1)
            } else {
                Some(&self.gate2)
            };
            if let Some(gate) = gate {
                let (lock, cv) = &**gate;
                let mut released = lock.lock().unwrap();
                let deadline = Instant::now() + Duration::from_secs(15);
                while !*released {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = cv.wait_timeout(released, rem).unwrap();
                    released = next;
                }
            }
        }
        Ledger.query(state, query, ctx)
    }

    fn publish(&self, key: &[u8], fact: &Self::Fact, out: &mut zr_core::Publish<'_>) {
        Ledger.publish(key, fact, out)
    }

    fn on_timer(&self, state: &Self::State, timer: &zr_core::Timer) -> Option<Self::Command> {
        Ledger.on_timer(state, timer)
    }

    fn encode_fact(&self, fact: &Self::Fact, ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
        Ledger.encode_fact(fact, ctx, out)
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &zr_core::CodecCtx<'_>,
    ) -> Result<zr_core::DecodeOutcome<Self::Fact>, zr_core::CodecError> {
        Ledger.decode_fact(bytes, ctx)
    }

    fn encode_reply(&self, reply: &Self::Reply, ctx: &zr_core::CodecCtx<'_>, out: &mut Vec<u8>) {
        Ledger.encode_reply(reply, ctx, out)
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &zr_core::CodecCtx<'_>,
    ) -> Result<zr_core::DecodeOutcome<Self::Reply>, zr_core::CodecError> {
        Ledger.decode_reply(bytes, ctx)
    }

    fn snapshot(&self, state: &Self::State, ctx: zr_core::SnapshotCtx, out: &mut Vec<u8>) -> bool {
        Ledger.snapshot(state, ctx, out)
    }

    fn restore(
        &self,
        bytes: &[u8],
        ctx: zr_core::SnapshotCtx,
    ) -> Result<Self::State, zr_core::CodecError> {
        Ledger.restore(bytes, ctx)
    }

    fn decode_command(
        &self,
        name: &str,
        payload: &[u8],
    ) -> Result<Self::Command, zr_core::CodecError> {
        Ledger.decode_command(name, payload)
    }

    fn decode_query(&self, name: &str, payload: &[u8]) -> Result<Self::Query, zr_core::CodecError> {
        Ledger.decode_query(name, payload)
    }

    fn encode_answer(&self, answer: &Self::Answer, out: &mut Vec<u8>) {
        Ledger.encode_answer(answer, out)
    }

    fn encode_rejection(&self, rejection: &Self::Rejection, out: &mut Vec<u8>) {
        Ledger.encode_rejection(rejection, out)
    }
}

#[test]
fn unpooled_link_bytes_stay_within_the_per_edge_cap_when_the_budget_is_full() {
    const BUDGET: usize = 200_000;
    const CONNS: usize = 32;
    let armed = Arc::new(AtomicBool::new(false));
    let last_part = Arc::new(AtomicUsize::new(0));
    let entered1 = Arc::new(AtomicBool::new(false));
    let gate1 = Arc::new((Mutex::new(false), Condvar::new()));
    let gate2 = Arc::new((Mutex::new(false), Condvar::new()));
    let runtime = Runtime::builder(GatedLedger {
        armed: armed.clone(),
        last_part: last_part.clone(),
        entered1: entered1.clone(),
        gate1: gate1.clone(),
        gate2: gate2.clone(),
    })
    .partitions(2)
    .memory()
    .blobs(MemBlobStore::new())
    .start()
    .unwrap();
    let handle = runtime.handle();
    let part_of = |k: &str| {
        let _ = handle.query(k, zr_testkit::ledger::Query::Balance).wait();
        last_part.load(Ordering::Acquire)
    };
    let key1 = (0..64)
        .map(|i| format!("hold-{i}"))
        .find(|k| part_of(k) == 0)
        .expect("key on partition 0");
    let key2 = (0..64)
        .map(|i| format!("hold-{i}"))
        .find(|k| part_of(k) == 1)
        .expect("key on partition 1");
    armed.store(true, Ordering::Release);
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Http, local())
        .configure(|cfg| {
            cfg.edges = 1;
            cfg.memory_budget = BUDGET;
            cfg.memory_reserve = Some(0);
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let cap = server.config().link_cap();
    assert!(
        cap < CONNS * server.config().link.recv,
        "cap {cap} should be well below {CONNS} full recv queues"
    );

    // Fill the entire memory budget with non-link upload bytes so every link
    // opened afterwards is unpooled from its first byte.
    const FILLERS: usize = 4;
    const FILL_SENT: usize = BUDGET / FILLERS;
    let fillers: Vec<TcpStream> = (0..FILLERS)
        .map(|_| {
            let mut stream = connect(addr);
            let head = format!(
                "POST /blobs HTTP/1.1\r\nhost: test\r\ncontent-length: {}\r\n\r\n",
                FILL_SENT + 1
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&vec![b'z'; FILL_SENT]).unwrap();
            stream
        })
        .collect();
    wait_for("memory budget to fill", || server.memory_held() == BUDGET);
    assert_eq!(server.link_bytes(), 0);

    // Open 31 TCP connections on partition 0 (`key1`), wait until partition 0
    // parks on `gate1`, then open a 32nd keeper connection on partition 1
    // (`key2`) so releasing `gate1` drains and reaps all 31 dropped
    // connections without blocking on `gate2`. Subsequent pipelined bytes wait
    // in `TcpLink` receive buffers without charging `memory_budget` or closing,
    // and we sample link_bytes throughout to verify it reaches near `cap` and
    // never exceeds `cap`.
    let req1 = format!("GET /q/balance?key={key1} HTTP/1.1\r\nhost: test\r\n\r\n");
    let req2 = format!("GET /q/balance?key={key2} HTTP/1.1\r\nhost: test\r\n\r\n");
    let ask = padded_ask();
    let batch = ask.repeat(16);
    let mut conns: Vec<(TcpStream, usize, bool)> = (0..CONNS - 1)
        .map(|_| {
            let mut stream = connect(addr);
            stream.write_all(req1.as_bytes()).unwrap();
            stream.set_nonblocking(true).unwrap();
            (stream, 0, true)
        })
        .collect();
    wait_for("partition to park on hold1", || {
        entered1.load(Ordering::Acquire)
    });
    let mut keeper_stream = connect(addr);
    keeper_stream.write_all(req2.as_bytes()).unwrap();
    keeper_stream.set_nonblocking(true).unwrap();
    conns.push((keeper_stream, 0, true));
    let mut peak_server = 0usize;
    let mut peak_edge = 0u64;
    let until = Instant::now() + Duration::from_secs(10);
    let mut quiet_since = Instant::now();
    while Instant::now() < until
        && quiet_since.elapsed() < Duration::from_millis(300)
        && conns.iter().any(|(_, _, open)| *open)
    {
        let mut moved = false;
        for (stream, written, open) in &mut conns {
            if !*open {
                continue;
            }
            match stream.write(&batch[*written % ask.len()..]) {
                Ok(n) if n > 0 => {
                    *written += n;
                    moved = true;
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    *open = false;
                    moved = true;
                }
                Err(e) => panic!("pipelining write failed: {e}"),
            }
            let held = server.link_bytes();
            let edge_held = server.edge_stats()[0].link_bytes;
            assert!(
                held <= cap,
                "server.link_bytes()={held} exceeded link_cap={cap}"
            );
            assert!(
                edge_held <= cap as u64,
                "edge link_bytes={edge_held} exceeded link_cap={cap}"
            );
            peak_server = peak_server.max(held);
            peak_edge = peak_edge.max(edge_held);
        }
        if moved {
            quiet_since = Instant::now();
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    let total_written: usize = conns.iter().map(|(_, w, _)| *w).sum();
    assert!(
        peak_server >= cap / 2 && peak_server <= cap,
        "expected unpooled link bytes peak in [{}, {cap}], got {peak_server} (total_written={total_written}, held={}, refused={:?}, conns={}, link_now={})",
        cap / 2,
        server.memory_held(),
        server.memory_refused(),
        server.edge_stats()[0].connections,
        server.link_bytes(),
    );
    assert!(
        peak_edge >= (cap / 2) as u64 && peak_edge <= cap as u64,
        "expected edge link_bytes peak in [{}, {cap}], got {peak_edge}",
        cap / 2
    );

    // Drop the filler uploads and all 31 `hold1` connections, then release
    // `gate1` so the edge reaps them and only the `hold2` keeper remains with
    // buffered bytes below `cap` for the /metrics scrape.
    drop(fillers);
    let keeper = conns.pop().unwrap();
    drop(conns);
    *gate1.0.lock().unwrap() = true;
    gate1.1.notify_all();
    wait_for("link_bytes to drop below cap for metrics scrape", || {
        let b = server.link_bytes();
        b > 0 && b < cap && server.edge_stats()[0].connections == 1
    });
    let metrics = http(addr, "GET", "/metrics", "");
    assert_eq!(metrics.status, 200);
    let metric_line = metrics
        .text()
        .lines()
        .find(|l| l.starts_with("zr_edge_link_bytes{edge=\"0\"} "))
        .expect("zr_edge_link_bytes metric missing")
        .to_string();
    let metric_val: usize = metric_line.rsplit(' ').next().unwrap().parse().unwrap();
    assert!(
        metric_val > 0 && metric_val <= cap,
        "{metric_line} expected in (0, {cap}]"
    );

    *gate2.0.lock().unwrap() = true;
    gate2.1.notify_all();
    let (mut stream, _, open) = keeper;
    if open {
        stream.set_nonblocking(false).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
        let mut sink = [0u8; 4096];
        let _ = stream.read(&mut sink);
    }
    drop(stream);

    wait_for("link_bytes and memory_held to return to 0", || {
        server.link_bytes() == 0
            && server.edge_stats()[0].link_bytes == 0
            && server.memory_held() == 0
    });
    server.shutdown();
    runtime.shutdown();
}
