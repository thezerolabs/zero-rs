//! End-to-end tests that `ServerConfig::handshake_timeout` bounds stalled
//! pre-handshake connections across plain HTTP, HTTPS, SMTPS, and SMTP
//! STARTTLS, and is cleared once a handshake completes.

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(400);
const READ_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_CLOSE_SLACK: Duration = Duration::from_secs(10);

/// A TLS record header claiming a 64-byte handshake record followed by only
/// 8 bytes of a ClientHello, enough to stall a TLS handshake mid-flight.
const HALF_CLIENT_HELLO: &[u8] = b"\x16\x03\x01\x00\x40\x01\x00\x00\x3c\x03\x03\x00\x00";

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
    stream.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

fn total_open_connections(server: &Server) -> u64 {
    server.edge_stats().iter().map(|s| s.connections).sum()
}

fn protocol_open(server: &Server, name: &str) -> u64 {
    server
        .edge_stats()
        .iter()
        .filter_map(|s| s.protocol(name))
        .map(|p| p.open)
        .sum()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + MAX_CLOSE_SLACK;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn expect_closed_after(stream: &mut TcpStream, started: Instant, label: &str) -> Duration {
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(0) => {}
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
            ) => {}
        Ok(n) => panic!("{label}: expected close without bytes, got {:?}", &buf[..n]),
        Err(err) => panic!("{label}: expected close before read timeout, got {err:?}"),
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed >= HANDSHAKE_TIMEOUT,
        "{label}: closed too early after {elapsed:?} (timeout is {HANDSHAKE_TIMEOUT:?})"
    );
    assert!(
        elapsed < MAX_CLOSE_SLACK,
        "{label}: closed too late after {elapsed:?} (slack is {MAX_CLOSE_SLACK:?})"
    );
    elapsed
}

fn assert_edge_healthy(server: &Server) {
    assert!(
        server.health().dead.is_empty(),
        "unexpected dead edge: {:?}",
        server.health()
    );
    for stats in server.edge_stats() {
        assert_eq!(stats.accept_errors, 0, "{stats:?}");
        assert_eq!(stats.closed_at_limit, 0, "{stats:?}");
    }
}

fn read_http_response(reader: &mut impl BufRead) -> (u16, String) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status: u16 = line
        .split(' ')
        .nth(1)
        .unwrap_or_else(|| panic!("no status in {line:?}"))
        .parse()
        .unwrap();
    let mut length = 0usize;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        let trimmed = header.trim_end();
        if trimmed.is_empty() {
            break;
        }
        let (name, value) = trimmed.split_once(':').unwrap();
        if name.trim().eq_ignore_ascii_case("content-length") {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    (status, String::from_utf8(body).unwrap())
}

fn send_http(
    stream: &mut (impl Read + Write),
    method: &str,
    target: &str,
    body: &str,
) -> (u16, String) {
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    stream.flush().unwrap();
    let mut reader = BufReader::new(stream);
    read_http_response(&mut reader)
}

fn read_smtp_reply(reader: &mut impl BufRead) -> (u16, String) {
    let mut all = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.len() >= 4, "short SMTP reply {line:?}");
        all.push_str(&line);
        if line.as_bytes()[3] == b' ' {
            return (line[..3].parse().unwrap(), all);
        }
    }
}

fn run_stall_case(
    server: &Server,
    addr: SocketAddr,
    prefix: &[u8],
    unpromoted_protocols: &[&str],
    label: &str,
) {
    let started = Instant::now();
    let mut stream = connect(addr);
    if !prefix.is_empty() {
        stream.write_all(prefix).unwrap();
        stream.flush().unwrap();
    }
    wait_for(&format!("{label}: accepted"), || {
        total_open_connections(server) == 1
    });
    for proto in unpromoted_protocols {
        assert_eq!(
            protocol_open(server, proto),
            0,
            "{label}: {proto} must not be counted open before handshake completes"
        );
    }
    let _ = expect_closed_after(&mut stream, started, label);
    drop(stream);
    wait_for(&format!("{label}: slot released"), || {
        total_open_connections(server) == 0
    });
    assert_edge_healthy(server);
}

fn tls_http1_client(addr: SocketAddr) -> StreamOwned<ClientConnection, TcpStream> {
    let config = zr_transport::insecure_client_config(&[b"http/1.1"]);
    let name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    StreamOwned::new(conn, connect(addr))
}

#[test]
fn handshake_timeout_reaps_stalled_connections_and_clears_after_completion() -> io::Result<()> {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .listen(Protocol::Http, local())
        .listen(Protocol::Https, local())
        .listen(Protocol::Smtp, local())
        .listen(Protocol::Smtps, local())
        .configure(|c| {
            c.edges = 1;
            c.handshake_timeout = HANDSHAKE_TIMEOUT;
        })
        .start()
        .unwrap();

    let http_addr = server.addr(Protocol::Http).unwrap();
    let https_addr = server.addr(Protocol::Https).unwrap();
    let smtp_addr = server.addr(Protocol::Smtp).unwrap();
    let smtps_addr = server.addr(Protocol::Smtps).unwrap();

    // 1. Silent TCP connection to plain HTTP.
    run_stall_case(&server, http_addr, &[], &["h1", "h2"], "http silent");

    // 2. Silent TCP connection to HTTPS.
    run_stall_case(&server, https_addr, &[], &["h1", "h2"], "https silent");

    // 3. Half-ClientHello TCP connection to HTTPS.
    run_stall_case(
        &server,
        https_addr,
        HALF_CLIENT_HELLO,
        &["h1", "h2"],
        "https half-ClientHello",
    );

    // 4. Silent TCP connection to SMTPS.
    run_stall_case(&server, smtps_addr, &[], &["smtps"], "smtps silent");

    // 5. Half-ClientHello TCP connection to SMTPS.
    run_stall_case(
        &server,
        smtps_addr,
        HALF_CLIENT_HELLO,
        &["smtps"],
        "smtps half-ClientHello",
    );

    // 6. SMTP STARTTLS stall after 220 ready reply.
    {
        let mut reader = BufReader::new(connect(smtp_addr));
        assert_eq!(read_smtp_reply(&mut reader).0, 220);
        reader.get_mut().write_all(b"EHLO localhost\r\n").unwrap();
        let (code, ehlo) = read_smtp_reply(&mut reader);
        assert_eq!(code, 250, "{ehlo}");
        assert!(ehlo.contains("STARTTLS"), "{ehlo}");
        wait_for("smtp connection open", || {
            total_open_connections(&server) == 1 && protocol_open(&server, "smtp") == 1
        });

        let started = Instant::now();
        reader.get_mut().write_all(b"STARTTLS\r\n").unwrap();
        assert_eq!(read_smtp_reply(&mut reader).0, 220);
        assert!(
            reader.buffer().is_empty(),
            "unexpected trailing bytes after 220 STARTTLS reply"
        );
        let _ = expect_closed_after(reader.get_mut(), started, "smtp STARTTLS stall");
        drop(reader);
        wait_for("smtp STARTTLS slot released", || {
            total_open_connections(&server) == 0 && protocol_open(&server, "smtp") == 0
        });
        assert_edge_healthy(&server);
    }

    // Positive control: completed plain HTTP and HTTPS handshakes clear the hard
    // handshake deadline and stay open past 2 * handshake_timeout.
    let keep_open_for = HANDSHAKE_TIMEOUT * 2 + Duration::from_millis(100);
    {
        let mut http = connect(http_addr);
        assert_eq!(send_http(&mut http, "GET", "/healthz", "").0, 200);
        std::thread::sleep(keep_open_for);
        assert_eq!(total_open_connections(&server), 1);
        assert_eq!(send_http(&mut http, "GET", "/healthz", "").0, 200);
        drop(http);
        wait_for("http positive control closed", || {
            total_open_connections(&server) == 0
        });
    }
    {
        let mut https = tls_http1_client(https_addr);
        assert_eq!(send_http(&mut https, "GET", "/healthz", "").0, 200);
        std::thread::sleep(keep_open_for);
        assert_eq!(total_open_connections(&server), 1);
        assert_eq!(send_http(&mut https, "GET", "/healthz", "").0, 200);
        drop(https);
        wait_for("https positive control closed", || {
            total_open_connections(&server) == 0
        });
    }

    // Server continues serving fresh commands and queries cleanly afterward.
    {
        let mut http = connect(http_addr);
        assert_eq!(
            send_http(&mut http, "POST", "/c/deposit?key=healthy", "1"),
            (200, "1".to_string())
        );
        let mut https = tls_http1_client(https_addr);
        assert_eq!(
            send_http(&mut https, "GET", "/q/balance?key=healthy", ""),
            (200, "1".to_string())
        );
    }
    wait_for("final connections closed", || {
        total_open_connections(&server) == 0
    });
    assert_edge_healthy(&server);

    server.shutdown();
    runtime.shutdown();
    Ok(())
}

#[test]
fn handshake_timeout_reaps_silent_smtp_native_and_mqtt_and_clears_on_first_bytes() -> io::Result<()>
{
    let timeout = Duration::from_secs(1);
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Smtp, local())
        .listen(Protocol::Native, local())
        .listen(Protocol::Mqtt, local())
        .configure(|c| {
            c.edges = 1;
            c.handshake_timeout = timeout;
        })
        .start()
        .unwrap();

    let smtp_addr = server.addr(Protocol::Smtp).unwrap();
    let native_addr = server.addr(Protocol::Native).unwrap();
    let mqtt_addr = server.addr(Protocol::Mqtt).unwrap();

    let expect_closed_for_timeout = |stream: &mut TcpStream, started: Instant, label: &str| {
        let mut buf = [0u8; 64];
        match stream.read(&mut buf) {
            Ok(0) => {}
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
                ) => {}
            Ok(n) => panic!("{label}: expected close without bytes, got {:?}", &buf[..n]),
            Err(err) => panic!("{label}: expected close before read timeout, got {err:?}"),
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed >= timeout,
            "{label}: closed too early after {elapsed:?} (timeout is {timeout:?})"
        );
        assert!(
            elapsed < MAX_CLOSE_SLACK,
            "{label}: closed too late after {elapsed:?} (slack is {MAX_CLOSE_SLACK:?})"
        );
    };

    // (a) Silent plain SMTP receives the 220 greeting and closes at handshake_timeout.
    {
        let started = Instant::now();
        let mut reader = BufReader::new(connect(smtp_addr));
        let (code, greeting) = read_smtp_reply(&mut reader);
        assert_eq!(code, 220, "{greeting}");
        expect_closed_for_timeout(reader.get_mut(), started, "smtp silent");
        drop(reader);
        wait_for("smtp silent slot released", || {
            total_open_connections(&server) == 0
        });
        assert_edge_healthy(&server);
    }

    // (b) Silent Native and MQTT connections close at handshake_timeout.
    for (addr, label) in [(native_addr, "native silent"), (mqtt_addr, "mqtt silent")] {
        let started = Instant::now();
        let mut stream = connect(addr);
        wait_for(&format!("{label}: accepted"), || {
            total_open_connections(&server) == 1
        });
        expect_closed_for_timeout(&mut stream, started, label);
        drop(stream);
        wait_for(&format!("{label}: slot released"), || {
            total_open_connections(&server) == 0
        });
        assert_edge_healthy(&server);
    }

    // (c) Plain SMTP sending EHLO clears the first-byte deadline and stays open past it.
    {
        let mut reader = BufReader::new(connect(smtp_addr));
        assert_eq!(read_smtp_reply(&mut reader).0, 220);
        reader.get_mut().write_all(b"EHLO example.com\r\n").unwrap();
        reader.get_mut().flush().unwrap();
        let (code, ehlo) = read_smtp_reply(&mut reader);
        assert_eq!(code, 250, "{ehlo}");
        std::thread::sleep(timeout + Duration::from_millis(500));
        assert_eq!(total_open_connections(&server), 1);
        reader.get_mut().write_all(b"NOOP\r\n").unwrap();
        reader.get_mut().flush().unwrap();
        let (code, noop) = read_smtp_reply(&mut reader);
        assert_eq!(code, 250, "{noop}");
        drop(reader);
        wait_for("smtp active slot released", || {
            total_open_connections(&server) == 0
        });
        assert_edge_healthy(&server);
    }

    server.shutdown();
    runtime.shutdown();
    Ok(())
}
