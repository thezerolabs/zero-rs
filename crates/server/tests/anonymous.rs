//! A client that sends no credential on a connection whose server name the
//! tenant check maps to a tenant, end to end over each front end that
//! carries a server name: the name's tenant is not given to it unless the
//! listener says anonymous use is meant. HTTP/2, HTTP/3 and JMAP are tried
//! in their own files.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_client::{Message, RefusalCode, Reply};
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict, codec};
use zr_runtime::Runtime;
use zr_tenancy::TenantCheck;
use zr_testkit::Ledger;
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};
use zr_web::ws;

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

fn tls(stream: TcpStream, alpn: &[&[u8]]) -> StreamOwned<ClientConnection, TcpStream> {
    let config = zr_transport::insecure_client_config(alpn);
    let name = ServerName::try_from("localhost").unwrap();
    StreamOwned::new(ClientConnection::new(config, name).unwrap(), stream)
}

/// An authentication check that lets every message through and names
/// nobody, without saying that it means to let anonymous messages in.
struct Unnamed;

impl Check for Unnamed {
    fn name(&self) -> &'static str {
        "unnamed"
    }

    fn check(&mut self, _: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }
}

/// The checks of a server whose name `localhost` is the tenant `acme`'s.
fn checks() -> Checks {
    let tenant = TenantCheck::new().server_name("localhost", "acme").unwrap();
    Checks::new()
        .with(Slot::Authenticate, Box::new(Unnamed))
        .with(Slot::Tenant, Box::new(tenant))
}

fn ledger() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .start()
        .unwrap()
}

fn server(runtime: &Runtime<Ledger>, protocol: Protocol) -> Server {
    Server::builder(runtime)
        .listen(protocol, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .checks(|_| checks())
        .start()
        .unwrap()
}

/// Reads an HTTP/1.1 response with a `content-length` body.
fn http_response(reader: &mut impl BufRead) -> (u16, String) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status = line.split(' ').nth(1).unwrap().parse().unwrap();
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

#[test]
fn https_does_not_give_an_anonymous_request_the_tenant_of_its_server_name() {
    let runtime = ledger();
    let server = server(&runtime, Protocol::Https);
    let addr = server.addr(Protocol::Https).unwrap();
    let mut stream = tls(connect(addr), &[b"http/1.1"]);
    stream
        .write_all(
            b"POST /c/deposit?key=erin HTTP/1.1\r\nhost: localhost\r\ncontent-length: 1\r\n\r\n3",
        )
        .unwrap();
    let (status, body) = http_response(&mut BufReader::new(stream));
    assert_eq!(status, 401, "{body}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_websocket_on_https_does_not_give_an_anonymous_message_the_tenant_of_its_server_name() {
    let runtime = ledger();
    let server = server(&runtime, Protocol::Https);
    let addr = server.addr(Protocol::Https).unwrap();
    let mut conn = BufReader::new(tls(connect(addr), &[b"http/1.1"]));
    conn.get_mut()
        .write_all(
            b"GET /ws HTTP/1.1\r\nhost: localhost\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
              sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\nsec-websocket-protocol: zr.v1\r\n\
              sec-websocket-version: 13\r\n\r\n",
        )
        .unwrap();
    let (status, body) = http_response(&mut conn);
    assert_eq!(status, 101, "{body}");

    // One deposit, with no credential.
    let mut encoded = Vec::new();
    codec::encode_message(&Message::command(1, "deposit", "erin", "3"), &mut encoded);
    let mut frame = Vec::new();
    ws::encode_message(&mut frame, &encoded, true, Some([7, 1, 7, 1]));
    conn.get_mut().write_all(&frame).unwrap();
    let mut decoder = ws::Decoder::client(1 << 20);
    let reply = loop {
        let buf = conn.fill_buf().unwrap();
        assert!(!buf.is_empty(), "the WebSocket's connection was closed");
        let mut input = buf;
        let event = decoder.decode(&mut input).unwrap();
        let used = buf.len() - input.len();
        conn.consume(used);
        match event {
            Some(ws::WsEvent::Message { data, binary: true }) => {
                let out = codec::decode_outbound(&data).unwrap();
                assert_eq!(out.request, 1);
                break out.reply;
            }
            Some(other) => panic!("{other:?}"),
            None => {}
        }
    };
    assert!(refused_for_no_credential(&reply), "{reply:?}");
    server.shutdown();
    runtime.shutdown();
}

/// Sends `messages` over the native protocol on TLS, alone or as one
/// batch, and reads as many replies.
fn native(addr: SocketAddr, mut messages: Vec<Message>, batch: bool) -> Vec<Reply> {
    let mut stream = tls(connect(addr), &[zr_wire::ALPN]);
    let mut codec = zr_wire::ClientCodec::new(zr_wire::ClientConfig::default());
    let count = messages.len();
    if batch {
        codec.request_batch(&mut messages).unwrap();
    } else {
        for message in messages {
            codec.request(message).unwrap();
        }
    }
    stream.write_all(codec.output()).unwrap();
    let n = codec.output().len();
    codec.advance(n);
    let mut replies = Vec::new();
    let mut buf = [0u8; 4096];
    while replies.len() < count {
        let n = stream.read(&mut buf).unwrap();
        assert!(n > 0, "closed after {} replies", replies.len());
        // The codec keeps what does not complete a frame yet.
        let mut input = &buf[..n];
        while let Some(event) = codec.receive(&mut input).unwrap() {
            match event {
                zr_wire::ClientEvent::Outbound(out) => replies.push(out.reply),
                other => panic!("{other:?}"),
            }
        }
    }
    replies
}

fn refused_for_no_credential(reply: &Reply) -> bool {
    matches!(reply, Reply::Refused(refusal)
        if refusal.code == RefusalCode::Unauthorized && refusal.detail == "credential required")
}

#[test]
fn the_native_protocol_does_not_give_an_anonymous_message_the_tenant_of_its_server_name() {
    let runtime = ledger();
    let server = server(&runtime, Protocol::Https);
    let addr = server.addr(Protocol::Https).unwrap();
    for batch in [false, true] {
        let messages = vec![
            Message::command(0, "deposit", "erin", "4"),
            Message::command(0, "deposit", "finn", "5"),
        ];
        let replies = native(addr, messages, batch);
        assert_eq!(replies.len(), 2);
        for reply in &replies {
            assert!(refused_for_no_credential(reply), "batch {batch}: {reply:?}");
        }
    }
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

/// Names a sender and a recipient without AUTH, and returns the reply to
/// the recipient, the first line the checks see.
fn anonymous_recipient(smtp: &mut BufReader<impl Read + Write>) -> (u16, String) {
    for (line, code) in [
        ("EHLO client.test\r\n", 250),
        ("MAIL FROM:<a@client.test>\r\n", 250),
    ] {
        smtp.get_mut().write_all(line.as_bytes()).unwrap();
        let (got, text) = smtp_reply(smtp);
        assert_eq!(got, code, "{line:?} got {text:?}");
    }
    smtp.get_mut()
        .write_all(b"RCPT TO:<b@server.test>\r\n")
        .unwrap();
    smtp_reply(smtp)
}

#[test]
fn smtps_does_not_give_anonymous_mail_the_tenant_of_its_server_name() {
    let runtime = ledger();
    let server = server(&runtime, Protocol::Smtps);
    let mut smtps = BufReader::new(tls(
        connect(server.addr(Protocol::Smtps).unwrap()),
        &[b"smtp"],
    ));
    assert_eq!(smtp_reply(&mut smtps).0, 220);
    let (code, text) = anonymous_recipient(&mut smtps);
    assert_eq!(code, 530, "{text}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn smtp_after_starttls_does_not_give_anonymous_mail_the_tenant_of_its_server_name() {
    let runtime = ledger();
    let server = server(&runtime, Protocol::Smtp);
    let stream = connect(server.addr(Protocol::Smtp).unwrap());
    let mut plain = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    assert_eq!(smtp_reply(&mut plain).0, 220);
    writer.write_all(b"EHLO client.test\r\n").unwrap();
    let (code, text) = smtp_reply(&mut plain);
    assert!(code == 250 && text.contains("STARTTLS"), "{text}");
    writer.write_all(b"STARTTLS\r\n").unwrap();
    assert_eq!(smtp_reply(&mut plain).0, 220);
    assert!(plain.buffer().is_empty());
    let mut smtp = BufReader::new(tls(plain.into_inner(), &[]));
    let (code, text) = anonymous_recipient(&mut smtp);
    assert_eq!(code, 530, "{text}");
    server.shutdown();
    runtime.shutdown();
}

/// A loopback address whose port was free a moment ago.
fn free_address() -> SocketAddr {
    std::net::TcpListener::bind(local())
        .unwrap()
        .local_addr()
        .unwrap()
}

/// Checks that map the name `localhost` to the tenant `acme`, with no
/// authentication check: each message that comes with that name would be
/// refused, unless `anonymous`.
fn tenants_only(anonymous: bool) -> Checks {
    let tenant = TenantCheck::new()
        .server_name("localhost", "acme")
        .unwrap()
        .allow_anonymous(anonymous);
    Checks::new().with(Slot::Tenant, Box::new(tenant))
}

#[test]
fn a_server_that_would_refuse_every_message_of_its_server_names_does_not_start() {
    let runtime = ledger();
    let (plain, named) = (free_address(), free_address());
    let refused = Server::builder(&runtime)
        .listen(Protocol::Http, plain)
        .listen(Protocol::Https, named)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .configure(|cfg| cfg.edges = 2)
        .checks(|_| tenants_only(false))
        .start();
    let why = match refused {
        Ok(_) => panic!("the server started"),
        Err(zero_rs_server::ServerError::Config(why)) => why,
        Err(other) => panic!("{other:?}"),
    };
    assert!(
        why.contains(&format!("listener 1 (Https on {named})")),
        "{why}"
    );
    assert!(why.contains("Slot::Authenticate"), "{why}");
    assert!(why.contains("allow_anonymous(true)"), "{why}");
    // Nothing it bound is left listening.
    for addr in [plain, named] {
        drop(std::net::TcpListener::bind(addr).unwrap());
    }

    // With either line added it starts on the same addresses, and a client
    // that sends no credential is given the name's tenant where anonymous
    // use is allowed.
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, plain)
        .listen(Protocol::Https, named)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .configure(|cfg| cfg.edges = 2)
        .checks(|_| tenants_only(true))
        .start()
        .unwrap();
    assert_eq!(server.addr(Protocol::Https), Some(named));
    let mut stream = tls(connect(named), &[b"http/1.1"]);
    stream
        .write_all(
            b"POST /c/deposit?key=erin HTTP/1.1\r\nhost: localhost\r\ncontent-length: 1\r\n\r\n3",
        )
        .unwrap();
    let (status, body) = http_response(&mut BufReader::new(stream));
    assert_eq!((status, body.as_str()), (200, "3"));
    server.shutdown();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, plain)
        .listen(Protocol::Https, named)
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .checks(|_| checks())
        .start()
        .unwrap();
    server.shutdown();

    // Where no listener carries a server name, the same checks start.
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .checks(|_| tenants_only(false))
        .start()
        .unwrap();
    server.shutdown();
    runtime.shutdown();
}

/// An authentication check that vouches for its sender without setting a
/// principal, standing in for a check that verifies a client certificate.
struct VerifiedUnnamed;

impl Check for VerifiedUnnamed {
    fn name(&self) -> &'static str {
        "verified-unnamed"
    }

    fn check(&mut self, _: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn authenticates_without_principal(&self) -> bool {
        true
    }
}

#[test]
fn a_server_with_a_check_that_authenticates_without_a_principal_gives_the_server_names_tenant() {
    let runtime = ledger();
    // Without the declaration, a message carrying a credential with no
    // principal is refused 403 and one with none is refused 401.
    let plain = server(&runtime, Protocol::Https);
    let addr = plain.addr(Protocol::Https).unwrap();
    let mut stream = tls(connect(addr), &[b"http/1.1"]);
    stream
        .write_all(
            b"POST /c/deposit?key=erin HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer tok\r\ncontent-length: 1\r\n\r\n3",
        )
        .unwrap();
    let (status, body) = http_response(&mut BufReader::new(stream));
    assert_eq!(status, 403, "{body}");
    plain.shutdown();

    // With the declaration, both succeed and take the server name's tenant
    // even when anonymous use is explicitly refused.
    let verified = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .checks(|_| {
            let tenant = TenantCheck::new()
                .server_name("localhost", "acme")
                .unwrap()
                .allow_anonymous(false);
            Checks::new()
                .with(Slot::Authenticate, Box::new(VerifiedUnnamed))
                .with(Slot::Tenant, Box::new(tenant))
        })
        .start()
        .unwrap();
    let addr = verified.addr(Protocol::Https).unwrap();
    for (req, want) in [
        (
            "POST /c/deposit?key=erin HTTP/1.1\r\nhost: localhost\r\ncontent-length: 1\r\n\r\n3",
            "3",
        ),
        (
            "POST /c/deposit?key=erin HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer tok\r\ncontent-length: 1\r\n\r\n4",
            "7",
        ),
    ] {
        let mut stream = tls(connect(addr), &[b"http/1.1"]);
        stream.write_all(req.as_bytes()).unwrap();
        let (status, body) = http_response(&mut BufReader::new(stream));
        assert_eq!((status, body.as_str()), (200, want), "{req}");
    }
    verified.shutdown();
    runtime.shutdown();
}
