//! The certificates of a running server: chosen by the name a client asks
//! for, and reloaded without a restart, over TLS on TCP and over QUIC.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_gateway::{CloseReason, ConnEvent, Connection, Read as StreamRead, StreamKind};
use zr_h3::error::H3_NO_ERROR;
use zr_h3::{frame, qpack, varint};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use zr_transport::rustls::{self, ClientConfig, ClientConnection, StreamOwned};
use zr_transport::{QuicConfig, QuicEndpoint, QuicHandle, client_config, insecure_client_config};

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

/// A certificate authority of its own.
struct Authority {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Authority {
    fn new(name: &str) -> Authority {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let cert = params.self_signed(&key).unwrap();
        Authority { cert, key }
    }

    /// A certificate for `names`, and its key.
    fn issue(&self, names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let params = rcgen::CertificateParams::new(names).unwrap();
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        (vec![cert.der().clone()], key)
    }

    fn settings(&self, names: &[&str]) -> TlsSettings {
        let (chain, key) = self.issue(names);
        TlsSettings::new(chain, key)
    }

    /// The TLS of a client that trusts this authority alone. A new one
    /// each time, so that no session is resumed.
    fn client(&self, alpn: &[&[u8]]) -> Arc<ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        client_config(roots, alpn)
    }
}

type Tls = StreamOwned<ClientConnection, TcpStream>;

/// A TLS connection to `addr` that asks for the server name `name` and
/// takes any certificate: a new client each time, so that no session is
/// resumed. Returns once the handshake is through.
fn tls(addr: SocketAddr, name: &str) -> Tls {
    let config = insecure_client_config(&[b"http/1.1"]);
    let name = ServerName::try_from(name.to_string()).unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut stream = StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock).unwrap();
    }
    stream
}

/// The certificate the server gave the connection.
fn presented(stream: &Tls) -> CertificateDer<'static> {
    stream.conn.peer_certificates().unwrap()[0]
        .clone()
        .into_owned()
}

/// Asks for `/healthz` on the connection, which stays open, and returns
/// the status.
fn healthz(stream: &mut Tls) -> u16 {
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .unwrap();
    let mut reader = BufReader::new(stream);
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
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    status
}

#[test]
fn https_gives_each_name_its_own_certificate_and_any_other_name_the_default() {
    let ca = Authority::new("ours");
    let default = ca.issue(&["localhost"]);
    let a = ca.issue(&["a.test"]);
    let b = ca.issue(&["b.test"]);
    let settings = TlsSettings::new(default.0.clone(), default.1)
        .with_name("a.test", a.0.clone(), a.1)
        .with_name("b.test", b.0.clone(), b.1);
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(settings)
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();
    for (name, expected) in [
        ("a.test", &a.0[0]),
        ("B.TEST", &b.0[0]),
        ("c.test", &default.0[0]),
        ("127.0.0.1", &default.0[0]),
    ] {
        let mut stream = tls(addr, name);
        assert_eq!(
            &presented(&stream),
            expected,
            "a client that asks for {name}"
        );
        assert_eq!(healthz(&mut stream), 200);
    }
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_reload_leaves_an_open_https_connection_alone_and_gives_the_next_one_the_new_certificate() {
    let ca = Authority::new("ours");
    let old = ca.issue(&["localhost"]);
    let new = ca.issue(&["localhost"]);
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(TlsSettings::new(old.0.clone(), old.1.clone_key()))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();
    let mut before = tls(addr, "localhost");
    assert_eq!(presented(&before), old.0[0]);
    assert_eq!(healthz(&mut before), 200);

    assert!(
        server
            .reload_tls(TlsSettings::new(new.0.clone(), new.1.clone_key()))
            .unwrap()
    );
    // The connection made before goes on, with the certificate it had.
    assert_eq!(healthz(&mut before), 200);
    assert_eq!(presented(&before), old.0[0]);
    // The next one gets the new certificate.
    let mut after = tls(addr, "localhost");
    assert_eq!(presented(&after), new.0[0]);
    assert_eq!(healthz(&mut after), 200);
    // The same certificates again change nothing.
    assert!(!server.reload_tls(TlsSettings::new(new.0, new.1)).unwrap());
    assert_eq!(presented(&tls(addr, "localhost")), presented(&after));
    server.shutdown();
    runtime.shutdown();
}

/// What a QUIC client found on a stream: what arrived, and whether the
/// server finished it.
#[derive(Default)]
struct Stream {
    raw: Vec<u8>,
    ended: bool,
}

/// A small HTTP/3 client: QPACK with the static table only, one control
/// stream, `GET` requests on two-way streams.
struct H3 {
    socket: UdpSocket,
    endpoint: QuicEndpoint,
    handle: QuicHandle,
    start: Instant,
    connected: bool,
    closed: Option<CloseReason>,
    streams: HashMap<u64, Stream>,
    buf: Vec<u8>,
}

impl H3 {
    /// Connects with the TLS of `client`, or says why the connection
    /// closed before its handshake was through.
    fn connect(server: SocketAddr, client: Arc<ClientConfig>) -> Result<H3, CloseReason> {
        let socket = UdpSocket::bind(local()).unwrap();
        let mut endpoint = QuicEndpoint::new(QuicConfig::default(), None, [7; 32]).unwrap();
        endpoint.set_local_addr(socket.local_addr().unwrap());
        let handle = endpoint.connect(0, client, server, "localhost").unwrap();
        let mut h3 = H3 {
            socket,
            endpoint,
            handle,
            start: Instant::now(),
            connected: false,
            closed: None,
            streams: HashMap::new(),
            buf: vec![0; 65_536],
        };
        h3.until("the handshake", |h3| h3.connected || h3.closed.is_some());
        if let Some(reason) = h3.closed.take() {
            return Err(reason);
        }
        let control = h3.conn().open(StreamKind::Uni).unwrap();
        let mut out = Vec::new();
        varint::encode(frame::stream_type::CONTROL, &mut out);
        frame::encode_frame(frame::SETTINGS, &[], &mut out);
        h3.write_all(control.0, &out);
        Ok(h3)
    }

    fn now(&self) -> u64 {
        self.start.elapsed().as_nanos() as u64
    }

    fn conn(&mut self) -> &mut dyn Connection {
        self.endpoint
            .conn(self.handle)
            .expect("the connection is gone")
    }

    /// Sends what is to be sent, waits a little for a datagram, fires the
    /// timers and takes the connection's events.
    fn step(&mut self) {
        let now = self.now();
        loop {
            let mut tx = Vec::new();
            let Some(t) = self.endpoint.poll_transmit(now, &mut tx) else {
                break;
            };
            let data = &tx[tx.len() - t.len..];
            for datagram in data.chunks(t.segment_size.unwrap_or(t.len).max(1)) {
                self.socket.send_to(datagram, t.peer).unwrap();
            }
        }
        self.socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        if let Ok((n, peer)) = self.socket.recv_from(&mut self.buf) {
            let now = self.now();
            self.endpoint
                .handle_datagram(now, peer, None, None, &self.buf[..n]);
        }
        let now = self.now();
        if self.endpoint.next_timeout().is_some_and(|at| at <= now) {
            self.endpoint.handle_timeout(now);
        }
        while self.endpoint.poll_ready().is_some() {}
        let Some(conn) = self.endpoint.conn(self.handle) else {
            self.closed.get_or_insert(CloseReason::Local);
            return;
        };
        let mut chunk = [0u8; 16 * 1024];
        while let Some(event) = conn.poll_event() {
            match event {
                ConnEvent::Connected => self.connected = true,
                ConnEvent::Readable { stream } => loop {
                    let got = self.streams.entry(stream.0).or_default();
                    match conn.read(stream, &mut chunk) {
                        Ok(StreamRead::Data(n)) => got.raw.extend_from_slice(&chunk[..n]),
                        Ok(StreamRead::End) => {
                            got.ended = true;
                            break;
                        }
                        Ok(StreamRead::Blocked) | Err(_) => break,
                    }
                },
                ConnEvent::Closed { reason } => self.closed = Some(reason),
                _ => {}
            }
        }
    }

    /// Steps until `done` holds, for ten seconds at most.
    fn until(&mut self, what: &str, done: impl Fn(&H3) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(self) {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            self.step();
        }
    }

    fn write_all(&mut self, stream: u64, mut data: &[u8]) {
        while !data.is_empty() {
            let n = self
                .conn()
                .write(zr_gateway::StreamId(stream), data)
                .unwrap();
            data = &data[n..];
            if n == 0 {
                self.step();
            }
        }
    }

    /// Asks for `/healthz` on a new stream and returns the status.
    fn healthz(&mut self) -> u16 {
        let stream = self.conn().open(StreamKind::Bi).unwrap();
        let mut fields = Vec::new();
        qpack::encode_field_section(
            [
                (&b":method"[..], &b"GET"[..]),
                (b":scheme", b"https"),
                (b":authority", b"localhost"),
                (b":path", b"/healthz"),
            ],
            &mut fields,
        );
        let mut out = Vec::new();
        frame::encode_frame(frame::HEADERS, &fields, &mut out);
        self.write_all(stream.0, &out);
        self.conn().finish(stream).unwrap();
        let id = stream.0;
        self.until("a response", |h3| {
            assert!(h3.closed.is_none(), "closed: {:?}", h3.closed);
            h3.streams.get(&id).is_some_and(|s| s.ended)
        });
        let raw = self.streams.remove(&id).unwrap().raw;
        let mut rest = &raw[..];
        while let Some((ty, a)) = varint::decode(rest) {
            let (len, b) = varint::decode(&rest[a..]).unwrap();
            let payload = &rest[a + b..a + b + len as usize];
            if ty == frame::HEADERS {
                for field in qpack::decode_field_section(payload, 64 << 10).unwrap() {
                    if &field.name[..] == b":status" {
                        return std::str::from_utf8(&field.value).unwrap().parse().unwrap();
                    }
                }
            }
            rest = &rest[a + b + len as usize..];
        }
        panic!("no status in the response");
    }

    fn close(mut self) {
        self.step();
        self.conn().close(H3_NO_ERROR, b"");
        self.step();
    }
}

#[test]
fn a_reload_leaves_an_open_http3_connection_alone_and_gives_the_next_one_the_new_certificate() {
    let old_ca = Authority::new("old");
    let new_ca = Authority::new("new");
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http3, local())
        .tls(old_ca.settings(&["localhost"]))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    // A client that trusts only the old authority gets through, and one
    // that trusts only the new one does not: the server has the old one's.
    let mut before = H3::connect(addr, old_ca.client(&[b"h3"])).unwrap();
    assert_eq!(before.healthz(), 200);
    assert!(H3::connect(addr, new_ca.client(&[b"h3"])).is_err());

    assert!(server.reload_tls(new_ca.settings(&["localhost"])).unwrap());
    // The connection made before goes on.
    assert_eq!(before.healthz(), 200);
    // The next ones get the new certificate.
    let mut after = H3::connect(addr, new_ca.client(&[b"h3"])).unwrap();
    assert_eq!(after.healthz(), 200);
    assert!(H3::connect(addr, old_ca.client(&[b"h3"])).is_err());
    assert_eq!(before.healthz(), 200);
    before.close();
    after.close();
    server.shutdown();
    runtime.shutdown();
}
