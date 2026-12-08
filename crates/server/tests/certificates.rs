//! The certificates of a running server: chosen by the name a client asks
//! for, and reloaded without a restart, over TLS on TCP and over QUIC; and
//! the certificates it asks its clients for, checked against roots and
//! revocation lists that reload the same way.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_server::{ClientAuth, Protocol, Server, ServerError, TlsSettings};
use zr_gateway::{CloseReason, ConnEvent, Connection, Read as StreamRead, StreamKind};
use zr_h3::error::H3_NO_ERROR;
use zr_h3::{frame, qpack, varint};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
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
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key).unwrap();
        Authority { cert, key }
    }

    fn der(&self) -> Vec<CertificateDer<'static>> {
        vec![self.cert.der().clone()]
    }

    /// A client's certificate for the DNS name `name`, with serial number
    /// `serial` (under 128), and its key.
    fn client_identity(
        &self,
        serial: u8,
        name: &str,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        assert!(serial < 128);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        (vec![cert.der().clone()], key)
    }

    /// A revocation list that names the certificates with these serial
    /// numbers.
    fn crl(&self, serials: &[u8]) -> CertificateRevocationListDer<'static> {
        let next =
            (rcgen::date_time_ymd(2090, 1, 1) - rcgen::date_time_ymd(1970, 1, 1)).unsigned_abs();
        self.crl_until(serials, next)
    }

    /// A revocation list as [`Authority::crl`] makes, whose next update is
    /// `next` after the start of 1970.
    fn crl_until(&self, serials: &[u8], next: Duration) -> CertificateRevocationListDer<'static> {
        let params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(1970, 1, 1) + next,
            crl_number: rcgen::SerialNumber::from_slice(&[1]),
            issuing_distribution_point: None,
            revoked_certs: serials
                .iter()
                .map(|&serial| rcgen::RevokedCertParams {
                    serial_number: rcgen::SerialNumber::from_slice(&[serial]),
                    revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                    reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                    invalidity_date: None,
                })
                .collect(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        params
            .signed_by(&self.cert, &self.key)
            .unwrap()
            .der()
            .clone()
    }

    /// The TLS of a client that trusts this authority and presents
    /// `identity`, if it has one. A new one each time, so that no session
    /// is resumed.
    fn client_with(
        &self,
        identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
        alpn: &[u8],
    ) -> Arc<ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![alpn.to_vec()];
        Arc::new(config)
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

    /// A certificate for `names` that is valid from `from` to `until` after
    /// the start of 1970, and its key.
    fn issue_dated(
        &self,
        names: &[&str],
        from: Duration,
        until: Duration,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.not_before = rcgen::date_time_ymd(1970, 1, 1) + from;
        params.not_after = rcgen::date_time_ymd(1970, 1, 1) + until;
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

/// A TLS connection to `addr` with the TLS of `config`, once its handshake
/// is through on this side, or why it failed.
fn tls_with(addr: SocketAddr, config: Arc<ClientConfig>) -> std::io::Result<Tls> {
    let name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut stream = StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok(stream)
}

/// Whether a client with the TLS of `config` is served `/healthz` at
/// `addr`. In TLS 1.3 a client finishes its handshake before the server has
/// judged its certificate, so one the server turns away learns it at its
/// first read.
fn served(addr: SocketAddr, config: Arc<ClientConfig>) -> bool {
    tls_with(addr, config).is_ok_and(|mut stream| try_healthz(&mut stream) == Some(200))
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
    try_healthz(stream).expect("an answer to /healthz")
}

/// Asks for `/healthz` on the connection, which stays open, and returns
/// the status, or `None` if the connection fails or closes first.
fn try_healthz(stream: &mut Tls) -> Option<u16> {
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .ok()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let status = line.split(' ').nth(1)?.parse().ok()?;
    let mut length = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).ok()?;
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().ok()?;
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).ok()?;
    Some(status)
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

    /// Writes all of `data` to `stream`, unless the connection fails or
    /// closes first.
    fn write_all(&mut self, stream: u64, mut data: &[u8]) {
        while !data.is_empty() && self.closed.is_none() {
            let Some(conn) = self.endpoint.conn(self.handle) else {
                return;
            };
            let Ok(n) = conn.write(zr_gateway::StreamId(stream), data) else {
                return;
            };
            data = &data[n..];
            if n == 0 {
                self.step();
            }
        }
    }

    /// Asks for `/healthz` on a new stream and returns the status.
    fn healthz(&mut self) -> u16 {
        let status = self.try_healthz();
        assert!(self.closed.is_none(), "closed: {:?}", self.closed);
        status.expect("an answer to /healthz")
    }

    /// Asks for `/healthz` on a new stream and returns the status, or `None`
    /// if the connection closes first.
    fn try_healthz(&mut self) -> Option<u16> {
        if self.closed.is_some() {
            return None;
        }
        let stream = self.endpoint.conn(self.handle)?.open(StreamKind::Bi).ok()?;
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
        if self.closed.is_some() {
            return None;
        }
        self.endpoint.conn(self.handle)?.finish(stream).ok()?;
        let id = stream.0;
        self.until("a response", |h3| {
            h3.closed.is_some() || h3.streams.get(&id).is_some_and(|s| s.ended)
        });
        if self.closed.is_some() {
            return None;
        }
        let raw = self.streams.remove(&id).unwrap().raw;
        let mut rest = &raw[..];
        while let Some((ty, a)) = varint::decode(rest) {
            let (len, b) = varint::decode(&rest[a..]).unwrap();
            let payload = &rest[a + b..a + b + len as usize];
            if ty == frame::HEADERS {
                for field in qpack::decode_field_section(payload, 64 << 10).unwrap() {
                    if &field.name[..] == b":status" {
                        return std::str::from_utf8(&field.value).unwrap().parse().ok();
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

/// Whether an HTTP/3 client with the TLS of `config` is served `/healthz`
/// at `addr`.
fn served_h3(addr: SocketAddr, config: Arc<ClientConfig>) -> bool {
    let Ok(mut h3) = H3::connect(addr, config) else {
        return false;
    };
    let served = h3.try_healthz() == Some(200);
    if h3.closed.is_none() {
        h3.close();
    }
    served
}

#[test]
fn a_listener_that_asks_for_a_client_certificate_serves_those_its_roots_trust_and_as_asked_those_with_none()
 {
    let ca = Authority::new("ours");
    let theirs = Authority::new("theirs");
    let tls = ca.settings(&["localhost"]).with_client_roots(ca.der());
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Required)
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Optional)
        .listen(Protocol::Https, local())
        .listen_with_client_auth(Protocol::Http3, local(), ClientAuth::Required)
        .tls(tls)
        .start()
        .unwrap();
    let addrs = server.addrs();
    let (required, optional, open, h3) = (addrs[0].1, addrs[1].1, addrs[2].1, addrs[3].1);
    let http = b"http/1.1";
    let ours = || Some(ca.client_identity(5, "alice.clients.test"));
    let foreign = || Some(theirs.client_identity(6, "mallory.clients.test"));
    // A certificate the roots trust is served everywhere.
    for addr in [required, optional, open] {
        assert!(served(addr, ca.client_with(ours(), http)), "{addr}");
    }
    assert!(served_h3(h3, ca.client_with(ours(), b"h3")));
    // None is served where one is not required.
    assert!(!served(required, ca.client_with(None, http)));
    assert!(!served_h3(h3, ca.client_with(None, b"h3")));
    assert!(served(optional, ca.client_with(None, http)));
    assert!(served(open, ca.client_with(None, http)));
    // One the roots do not trust is turned away where one is asked for;
    // where none is, it is not asked for, so not sent.
    assert!(!served(required, ca.client_with(foreign(), http)));
    assert!(!served(optional, ca.client_with(foreign(), http)));
    assert!(!served_h3(h3, ca.client_with(foreign(), b"h3")));
    assert!(served(open, ca.client_with(foreign(), http)));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_reload_gives_the_next_handshake_new_client_roots_and_lists_and_closes_open_connections_they_refuse()
 {
    let ca = Authority::new("ours");
    let next = Authority::new("next");
    let settings = ca.settings(&["localhost"]);
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Required)
        .listen(Protocol::Https, local())
        .listen(Protocol::Http, local())
        .tls(settings.clone().with_client_roots(ca.der()))
        .configure(|cfg| cfg.metrics_listeners = vec![2])
        .start()
        .unwrap();
    let addrs = server.addrs();
    let (addr, open, metrics) = (addrs[0].1, addrs[1].1, addrs[2].1);
    let http = b"http/1.1";
    let alice = || Some(ca.client_identity(5, "alice.clients.test"));
    let mut before = tls_with(addr, ca.client_with(alice(), http)).unwrap();
    assert_eq!(healthz(&mut before), 200);
    // A listener that asks for no certificate has nothing to recheck.
    let mut unasked = tls_with(open, ca.client_with(None, http)).unwrap();
    assert_eq!(healthz(&mut unasked), 200);

    // Another authority's clients, and not this one's: the connection
    // made before, whose certificate the new roots refuse, is closed.
    let roots = settings.clone().with_client_roots(next.der());
    assert!(server.reload_tls(roots.clone()).unwrap());
    assert!(!server.reload_tls(roots).unwrap());
    assert!(closed(&mut before), "a refused connection was left open");
    assert!(!served(addr, ca.client_with(alice(), http)));
    let carol = || Some(next.client_identity(8, "carol.clients.test"));
    let dave = || Some(next.client_identity(9, "dave.clients.test"));
    assert!(served(addr, ca.client_with(carol(), http)));
    let mut carol_open = tls_with(addr, ca.client_with(carol(), http)).unwrap();
    assert_eq!(healthz(&mut carol_open), 200);
    let mut dave_open = tls_with(addr, ca.client_with(dave(), http)).unwrap();
    assert_eq!(healthz(&mut dave_open), 200);

    // Carol's certificate goes on the list, and Dave's is not on it: her
    // open connection is closed, and his goes on.
    let listed = settings
        .clone()
        .with_client_roots(next.der())
        .with_client_crls(vec![next.crl(&[8])]);
    assert!(server.reload_tls(listed).unwrap());
    assert!(
        closed(&mut carol_open),
        "a revoked connection was left open"
    );
    assert_eq!(healthz(&mut dave_open), 200);
    assert!(!served(addr, ca.client_with(carol(), http)));
    assert!(served(addr, ca.client_with(dave(), http)));
    assert_eq!(healthz(&mut unasked), 200);
    // Each is counted, by the edge that closed it.
    let closed_untrusted: u64 = server
        .edge_stats()
        .iter()
        .map(|edge| edge.closed_untrusted)
        .sum();
    assert_eq!(closed_untrusted, 2);
    let text = get(metrics, "/metrics");
    assert_eq!(
        metric_sum(&text, "zr_edge_closed_untrusted_total{"),
        2,
        "{text}"
    );

    // Settings without client roots are refused, and change nothing.
    assert!(matches!(
        server.reload_tls(settings),
        Err(ServerError::Config(_))
    ));
    assert!(served(addr, ca.client_with(dave(), http)));
    assert!(!served(addr, ca.client_with(carol(), http)));
    assert_eq!(healthz(&mut dave_open), 200);
    server.shutdown();
    runtime.shutdown();
}

/// Whether the server closes `stream` within a few seconds. A connection
/// the server still serves answers `/healthz` meanwhile.
fn closed(stream: &mut Tls) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if try_healthz(stream).is_none() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// What a plain HTTP `GET path` at `addr` is answered with: the head and
/// the body.
fn get(addr: SocketAddr, path: &str) -> String {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        tcp,
        "GET {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    let mut text = String::new();
    tcp.read_to_string(&mut text).unwrap();
    text
}

/// The sum of the values of the metric lines of `text` that start with
/// `prefix`.
fn metric_sum(text: &str, prefix: &str) -> u64 {
    text.lines()
        .filter(|line| line.starts_with(prefix))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .sum()
}

/// The value of the metric line of `text` that starts with `prefix`, if
/// there is one.
fn metric(text: &str, prefix: &str) -> Option<f64> {
    text.lines()
        .find(|line| line.starts_with(prefix))
        .and_then(|line| line.rsplit(' ').next()?.parse().ok())
}

/// How long after the start of 1970 it is now.
fn now() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
}

/// A day.
const DAY: Duration = Duration::from_secs(86_400);

#[test]
fn a_certificate_past_its_end_or_before_its_start_stops_a_start_and_a_reload_with_a_named_reason() {
    let ca = Authority::new("ours");
    let runtime = runtime();
    let start = |pair: (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)| {
        Server::builder(&runtime)
            .listen(Protocol::Https, local())
            .listen(Protocol::Http, local())
            .tls(TlsSettings::new(pair.0, pair.1))
            .configure(|cfg| cfg.metrics_listeners = vec![1])
            .start()
    };
    let expired = || ca.issue_dated(&["localhost"], now() - 10 * DAY, now() - DAY);
    let early = || ca.issue_dated(&["localhost"], now() + DAY, now() + 10 * DAY);
    let why = |got: Result<_, ServerError>| match got {
        Err(ServerError::Tls(why)) => why,
        Err(other) => panic!("refused for another reason: {other:?}"),
        Ok(_) => panic!("taken"),
    };
    let refused = why(start(expired()).map(Server::shutdown));
    assert!(refused.contains("expired"), "{refused}");
    let refused = why(start(early()).map(Server::shutdown));
    assert!(refused.contains("not valid until"), "{refused}");

    // A server that started with a good one keeps it when a reload brings
    // one that has ended, or not begun.
    let fine = ca.issue_dated(&["localhost"], now() - DAY, now() + 30 * DAY);
    let given = fine.0[0].clone();
    let server = start(fine).unwrap();
    let addr = server.addr(Protocol::Https).unwrap();
    let metrics = server.addrs()[1].1;
    for pair in [expired(), early()] {
        let refused = why(server
            .reload_tls(TlsSettings::new(pair.0, pair.1))
            .map(drop));
        assert!(
            refused.contains("expired") || refused.contains("not valid until"),
            "{refused}"
        );
        assert_eq!(presented(&tls(addr, "localhost")), given);
    }
    // How many days it has left is published.
    let text = get(metrics, "/metrics");
    let left = metric(&text, "zr_tls_certificate_days_left{scope=\"public\"}");
    assert!(
        left.is_some_and(|days| (29.0..=30.0).contains(&days)),
        "{text}"
    );
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn client_lists_from_another_authority_stop_a_start_and_a_reload_and_keep_the_old() {
    let ca = Authority::new("ours");
    let other = Authority::new("other");
    let settings = || ca.settings(&["localhost"]).with_client_roots(ca.der());
    let runtime = runtime();
    let refused = Server::builder(&runtime)
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Required)
        .tls(settings().with_client_crls(vec![other.crl(&[])]))
        .start()
        .map(Server::shutdown);
    assert!(matches!(refused, Err(ServerError::Tls(_))), "{refused:?}");
    let server = Server::builder(&runtime)
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Required)
        .tls(settings().with_client_crls(vec![ca.crl(&[5])]))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();
    let http = b"http/1.1";
    let alice = || Some(ca.client_identity(5, "alice.clients.test"));
    let bob = || Some(ca.client_identity(6, "bob.clients.test"));
    assert!(!served(addr, ca.client_with(alice(), http)));
    // A list that names nobody, from an authority that is not a root: had
    // it been taken, Alice would be refused for want of a list of her
    // authority's, and so would every other client.
    let got = server.reload_tls(settings().with_client_crls(vec![other.crl(&[])]));
    assert!(matches!(got, Err(ServerError::Tls(_))), "{got:?}");
    assert!(!served(addr, ca.client_with(alice(), http)));
    assert!(served(addr, ca.client_with(bob(), http)));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_stale_client_list_stops_a_start_and_a_reload_unless_stale_lists_are_allowed() {
    let ca = Authority::new("ours");
    let settings = || ca.settings(&["localhost"]).with_client_roots(ca.der());
    let stale = || vec![ca.crl_until(&[5], now() - DAY)];
    let fresh = || vec![ca.crl_until(&[6], now() + 2 * DAY)];
    let runtime = runtime();
    let builder = || {
        Server::builder(&runtime)
            .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Required)
            .listen(Protocol::Http, local())
            .configure(|cfg| cfg.metrics_listeners = vec![1])
    };
    let refused = builder()
        .tls(settings().with_client_crls(stale()))
        .start()
        .map(Server::shutdown);
    assert!(matches!(refused, Err(ServerError::Tls(_))), "{refused:?}");
    let server = builder()
        .tls(settings().with_client_crls(fresh()))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();
    let metrics = server.addrs()[1].1;
    let http = b"http/1.1";
    let alice = || Some(ca.client_identity(5, "alice.clients.test"));
    let bob = || Some(ca.client_identity(6, "bob.clients.test"));
    assert!(served(addr, ca.client_with(alice(), http)));
    assert!(!served(addr, ca.client_with(bob(), http)));
    // The time left until the list's next update is published.
    let text = get(metrics, "/metrics");
    let left = metric(&text, "zr_tls_crl_next_update_seconds{scope=\"clients\"}");
    let expected = (2 * DAY).as_secs_f64();
    assert!(
        left.is_some_and(|left| (expected - 600.0..=expected).contains(&left)),
        "{text}"
    );

    // A stale list is refused, and the fresh one kept.
    let got = server.reload_tls(settings().with_client_crls(stale()));
    assert!(matches!(got, Err(ServerError::Tls(_))), "{got:?}");
    assert!(served(addr, ca.client_with(alice(), http)));
    assert!(!served(addr, ca.client_with(bob(), http)));
    // Allowed, it is taken, and still refuses what it names.
    let allowed = settings().with_client_crls(stale()).allow_stale_crls(true);
    assert!(server.reload_tls(allowed).unwrap());
    assert!(!served(addr, ca.client_with(alice(), http)));
    assert!(served(addr, ca.client_with(bob(), http)));
    let text = get(metrics, "/metrics");
    let left = metric(&text, "zr_tls_crl_next_update_seconds{scope=\"clients\"}");
    assert!(left.is_some_and(|left| left < 0.0), "{text}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn client_auth_names_a_listener_with_a_tls_handshake_once_and_needs_client_roots() {
    let ca = Authority::new("ours");
    let runtime = runtime();
    let start = |tls: Option<TlsSettings>, change: &dyn Fn(&mut zero_rs_server::ServerConfig)| {
        let mut builder = Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .listen(Protocol::Https, local())
            .configure(change);
        if let Some(tls) = tls {
            builder = builder.tls(tls);
        }
        builder.start().map(Server::shutdown)
    };
    let roots = || Some(ca.settings(&["localhost"]).with_client_roots(ca.der()));
    let config = |got: Result<(), ServerError>| matches!(got, Err(ServerError::Config(_)));
    // Plain HTTP has no handshake to ask in.
    assert!(config(start(roots(), &|c| c.client_auth =
        vec![(0, ClientAuth::Optional)])));
    // No such listener.
    assert!(config(start(roots(), &|c| c.client_auth =
        vec![(2, ClientAuth::Optional)])));
    // A listener named twice.
    assert!(config(start(roots(), &|c| {
        c.client_auth = vec![(1, ClientAuth::Optional), (1, ClientAuth::Required)]
    })));
    // No roots to check a certificate against.
    let plain = Some(ca.settings(&["localhost"]));
    assert!(config(
        start(plain, &|c| c.client_auth = vec![(1, ClientAuth::Required)])
    ));
    // And with them, it starts.
    assert!(
        start(roots(), &|c| c.client_auth =
            vec![(1, ClientAuth::Required)])
        .is_ok()
    );
    runtime.shutdown();
}
