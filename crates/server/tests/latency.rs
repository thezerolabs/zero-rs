//! Edge request latency and partition command latency end to end over real
//! sockets, `/metrics`, `Server::health()`, `Runtime::health()`, and `zr-ctl`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server};
use zr_client::{BatchCmd, Client};
use zr_gateway::Reply;
use zr_h2::hpack::{Decoder, Encoder};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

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

fn read_http(reader: &mut impl BufRead) -> (u16, String) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status: u16 = line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut length = 0usize;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).unwrap();
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((name, val)) = h.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            length = val.trim().parse().unwrap();
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    (status, String::from_utf8(body).unwrap())
}

fn http_req(
    conn: &mut BufReader<TcpStream>,
    method: &str,
    target: &str,
    body: &str,
) -> (u16, String) {
    let raw = format!(
        "{method} {target} HTTP/1.1\r\nhost: test\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    conn.get_mut().write_all(raw.as_bytes()).unwrap();
    read_http(conn)
}

fn sample(text: &str, series: &str) -> u64 {
    let found: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .collect();
    assert_eq!(found.len(), 1, "{series} in:\n{text}");
    found[0].parse().unwrap()
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

fn h2_request(io: &mut TcpStream, method: &str, path: &str, body: &str) -> (u16, String) {
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const DATA: u8 = 0x0;
    const HEADERS: u8 = 0x1;
    const SETTINGS: u8 = 0x4;
    const PING: u8 = 0x6;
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

    io.write_all(PREFACE).unwrap();
    write_frame(io, SETTINGS, 0, 0, &[]);
    // Send a PING too; control frames must not be counted as requests.
    write_frame(io, PING, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut block = Vec::new();
    Encoder::new().encode(
        [
            (&b":method"[..], method.as_bytes()),
            (b":scheme", b"http"),
            (b":path", path.as_bytes()),
            (b":authority", b"localhost"),
        ],
        &mut block,
    );
    write_frame(io, HEADERS, END_HEADERS, 1, &block);
    write_frame(io, DATA, END_STREAM, 1, body.as_bytes());
    io.flush().unwrap();

    let mut decoder = Decoder::new(4096, 64 << 10);
    let mut status = 0;
    let mut answer = Vec::new();
    let mut got_ping_ack = false;
    let mut got_stream = false;
    while !(got_ping_ack && got_stream) {
        let mut head = [0u8; 9];
        io.read_exact(&mut head).unwrap();
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (kind, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut payload = vec![0u8; len];
        io.read_exact(&mut payload).unwrap();
        match kind {
            SETTINGS if flags & ACK == 0 => {
                write_frame(io, SETTINGS, ACK, 0, &[]);
                io.flush().unwrap();
            }
            PING if flags & ACK != 0 => got_ping_ack = true,
            HEADERS if stream == 1 => {
                let mut fields = Vec::new();
                decoder.decode(&payload, &mut fields).unwrap();
                for (name, val) in &fields {
                    if &name[..] == b":status" {
                        status = std::str::from_utf8(val).unwrap().parse().unwrap();
                    }
                }
                if flags & END_STREAM != 0 {
                    got_stream = true;
                }
            }
            DATA if stream == 1 => {
                answer.extend_from_slice(&payload);
                if flags & END_STREAM != 0 {
                    got_stream = true;
                }
            }
            _ => {}
        }
    }
    (status, String::from_utf8(answer).unwrap())
}

fn mqtt_packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, body.len() as u8];
    out.extend_from_slice(body);
    out
}

fn mqtt_string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

fn mqtt_read(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut first = [0u8; 2];
    stream.read_exact(&mut first).unwrap();
    let mut body = vec![0u8; first[1] as usize];
    stream.read_exact(&mut body).unwrap();
    (first[0], body)
}

fn smtp_reply(reader: &mut impl BufRead) -> u16 {
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line.as_bytes()[3] == b' ' {
            return line[..3].parse().unwrap();
        }
    }
}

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

#[test]
fn latency_is_recorded_across_protocols_metrics_health_and_zr_ctl() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .listen(Protocol::Mqtt, local())
        .listen(Protocol::Smtp, local())
        .start()
        .unwrap();

    let http_addr = server.addr(Protocol::Http).unwrap();
    let mut expected_edge = 0u64;
    let mut expected_commands = 0u64;

    // 1. HTTP/1.1: command + query (2 edge requests, 1 command).
    let mut h1 = BufReader::new(connect(http_addr));
    assert_eq!(
        http_req(&mut h1, "POST", "/c/deposit?key=a", "5"),
        (200, "5".into())
    );
    assert_eq!(
        http_req(&mut h1, "GET", "/q/balance?key=a", ""),
        (200, "5".into())
    );
    expected_edge += 2;
    expected_commands += 1;

    // 2. HTTP/2 prior knowledge + PING control frame (1 edge request, 1 command).
    let mut h2 = connect(http_addr);
    assert_eq!(
        h2_request(&mut h2, "POST", "/c/deposit?key=b", "4"),
        (200, "4".into())
    );
    expected_edge += 1;
    expected_commands += 1;

    // 3. Native zr1: 1 single command + 1 batch of 3 commands (4 edge requests, 4 commands).
    let mut native = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    native
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert!(matches!(
        native.command("deposit", "c", "1").unwrap(),
        Reply::Accepted { .. }
    ));
    let batch = native
        .command_batch(&[
            BatchCmd::new("deposit", "d", "1"),
            BatchCmd::new("deposit", "e", "2"),
            BatchCmd::new("deposit", "d", "3"),
        ])
        .unwrap();
    assert_eq!(batch.len(), 3);
    expected_edge += 4;
    expected_commands += 4;

    // 4. MQTT: CONNECT + PINGREQ (not counted) + QoS 1 PUBLISH + SUBSCRIBE + UNSUBSCRIBE (3 edge requests, 1 command).
    let mut mqtt = connect(server.addr(Protocol::Mqtt).unwrap());
    let mut connect_body = Vec::new();
    mqtt_string(&mut connect_body, "MQTT");
    connect_body.extend_from_slice(&[4, 0x02, 0, 60]);
    mqtt_string(&mut connect_body, "lat-client");
    mqtt.write_all(&mqtt_packet(0x10, &connect_body)).unwrap();
    assert_eq!(mqtt_read(&mut mqtt), (0x20, vec![0, 0]));
    mqtt.write_all(&[0xc0, 0x00]).unwrap(); // PINGREQ
    assert_eq!(mqtt_read(&mut mqtt), (0xd0, vec![])); // PINGRESP
    let mut pub1 = Vec::new();
    mqtt_string(&mut pub1, "c/deposit/f");
    pub1.extend_from_slice(&[0, 1]);
    pub1.extend_from_slice(b"7");
    mqtt.write_all(&mqtt_packet(0x32, &pub1)).unwrap();
    assert_eq!(mqtt_read(&mut mqtt), (0x40, vec![0, 1]));
    let mut sub = vec![0, 2];
    mqtt_string(&mut sub, "t/f");
    sub.push(0);
    mqtt.write_all(&mqtt_packet(0x82, &sub)).unwrap();
    assert_eq!(mqtt_read(&mut mqtt), (0x90, vec![0, 2, 0]));
    let mut unsub = vec![0, 3];
    mqtt_string(&mut unsub, "t/f");
    mqtt.write_all(&mqtt_packet(0xa2, &unsub)).unwrap();
    assert_eq!(mqtt_read(&mut mqtt), (0xb0, vec![0, 3]));
    expected_edge += 3;
    expected_commands += 1;

    // 5. SMTP: 220 greeting (not counted) + EHLO + MAIL + RCPT + DATA + mail body = 5 edge requests.
    let mut smtp = BufReader::new(connect(server.addr(Protocol::Smtp).unwrap()));
    assert_eq!(smtp_reply(&mut smtp), 220);
    for (line, code) in [
        ("EHLO client.test\r\n", 250),
        ("MAIL FROM:<a@client.test>\r\n", 250),
        ("RCPT TO:<b@server.test>\r\n", 250),
        ("DATA\r\n", 354),
    ] {
        smtp.get_mut().write_all(line.as_bytes()).unwrap();
        assert_eq!(smtp_reply(&mut smtp), code);
    }
    smtp.get_mut()
        .write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
        .unwrap();
    let code = smtp_reply(&mut smtp);
    assert!((400..600).contains(&code));
    expected_edge += 5;

    wait_for("edge histogram catches up", || {
        server.latency().count() == expected_edge
    });
    assert_eq!(server.edge_latency(0).unwrap().count(), expected_edge);
    assert!(server.edge_latency(1).is_none());
    assert_eq!(server.edge_stats()[0].latency.count, expected_edge);
    let srv_health = server.health();
    assert!(srv_health.is_ok());
    assert_eq!(srv_health.request_latency.count, expected_edge);
    assert!(srv_health.request_latency.max > 0);
    assert!(srv_health.request_latency.p50 <= srv_health.request_latency.p99);
    assert!(srv_health.request_latency.p99 <= srv_health.request_latency.p999);
    assert!(srv_health.request_latency.p999 <= srv_health.request_latency.max);

    let rt_health = runtime.health();
    assert!(rt_health.is_ok());
    assert_eq!(rt_health.command_latency.count, expected_commands);
    assert!(rt_health.command_latency.max > 0);

    // `/healthz` JSON keys remain unchanged.
    let (status, healthz) = http_req(&mut h1, "GET", "/healthz", "");
    assert_eq!(status, 200);
    assert!(
        !healthz.contains("latency"),
        "unexpected key in /healthz: {healthz}"
    );
    expected_edge += 1;

    // `/metrics` scrape shows exact partition counts and consistent merged totals.
    let (status, text) = http_req(&mut h1, "GET", "/metrics", "");
    assert_eq!(status, 200);
    let p0 = sample(
        &text,
        "zr_partition_command_latency_samples_total{partition=\"0\"}",
    );
    let p1 = sample(
        &text,
        "zr_partition_command_latency_samples_total{partition=\"1\"}",
    );
    assert_eq!(
        p0,
        sample(&text, "zr_partition_commands_total{partition=\"0\"}")
    );
    assert_eq!(
        p1,
        sample(&text, "zr_partition_commands_total{partition=\"1\"}")
    );
    assert_eq!(p0 + p1, expected_commands);
    assert_eq!(
        sample(&text, "zr_command_latency_samples_total"),
        expected_commands
    );
    assert_eq!(
        sample(&text, "zr_edge_request_latency_samples_total{edge=\"0\"}"),
        expected_edge
    );
    assert_eq!(
        sample(&text, "zr_request_latency_samples_total"),
        expected_edge
    );
    for prefix in ["zr_command_latency", "zr_request_latency"] {
        let p50 = sample(&text, &format!("{prefix}_nanoseconds{{quantile=\"0.5\"}}"));
        let p99 = sample(&text, &format!("{prefix}_nanoseconds{{quantile=\"0.99\"}}"));
        let p999 = sample(
            &text,
            &format!("{prefix}_nanoseconds{{quantile=\"0.999\"}}"),
        );
        let max = sample(&text, &format!("{prefix}_max_nanoseconds"));
        assert!(
            p50 <= p99 && p99 <= p999 && p999 <= max && max > 0,
            "{prefix}"
        );
    }

    // `zr-ctl stats` and `--json stats` display quantiles and max.
    let addr = http_addr.to_string();
    let (code, out, err) = zr_ctl(&["--addr", &addr, "stats"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("command_latency_samples"), "{out}");
    assert!(out.contains("command_latency_nanoseconds"), "{out}");
    assert!(out.contains("command_latency_max_nanoseconds"), "{out}");
    assert!(out.contains("request_latency_samples"), "{out}");
    assert!(out.contains("request_latency_nanoseconds"), "{out}");
    assert!(out.contains("request_latency_max_nanoseconds"), "{out}");

    let (code, json, err) = zr_ctl(&["--addr", &addr, "--json", "stats"]);
    assert_eq!(code, 0, "{err}");
    assert!(
        json.contains("\"command_latency_nanoseconds\":{\"0.5\":"),
        "{json}"
    );
    assert!(
        json.contains("\"request_latency_nanoseconds\":{\"0.5\":"),
        "{json}"
    );

    drop((h1, h2, native, mqtt, smtp));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn plain_http_sniff_preserves_first_byte_timestamp_and_multi_edge_merges() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| c.edges = 2)
        .listen_with_metrics(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();

    // Send only `b"P"` so plain-HTTP protocol sniffing pauses waiting for `b"PRI "`.
    let mut slow = connect(addr);
    slow.write_all(b"P").unwrap();
    wait_for("edge accepts connection", || {
        server
            .edge_stats()
            .iter()
            .map(|e| e.connections)
            .sum::<u64>()
            == 1
    });
    thread::sleep(Duration::from_millis(50));
    slow.write_all(
        b"OST /c/deposit?key=sniff HTTP/1.1\r\nhost: test\r\ncontent-length: 1\r\n\r\n9",
    )
    .unwrap();
    let mut reader = BufReader::new(slow);
    assert_eq!(read_http(&mut reader), (200, "9".into()));

    // Additional requests across fresh connections to exercise multi-edge merging.
    for i in 0..8 {
        let mut c = BufReader::new(connect(addr));
        let (status, _) = http_req(&mut c, "POST", &format!("/c/deposit?key=m{i}"), "1");
        assert_eq!(status, 200);
    }

    wait_for("9 requests recorded across 2 edges", || {
        server.latency().count() == 9
    });
    let summary = server.health().request_latency;
    assert_eq!(summary.count, 9);
    // First-byte time came before the 50 ms sleep.
    assert!(
        summary.max >= 20_000_000,
        "expected max >= 20 ms including sniff delay, got {} ns",
        summary.max
    );

    let mut scrape = BufReader::new(connect(addr));
    let (status, text) = http_req(&mut scrape, "GET", "/metrics", "");
    assert_eq!(status, 200);
    let e0 = sample(&text, "zr_edge_request_latency_samples_total{edge=\"0\"}");
    let e1 = sample(&text, "zr_edge_request_latency_samples_total{edge=\"1\"}");
    let merged = sample(&text, "zr_request_latency_samples_total");
    assert_eq!(e0 + e1, merged);
    assert_eq!(merged, 9);

    drop((reader, scrape));
    server.shutdown();
    runtime.shutdown();
}
