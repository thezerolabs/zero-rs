//! The client over TLS.
//!
//! Most of these tests run against a live server, with a certificate made
//! in the test. The rest play a scripted server that speaks TLS, for what a
//! live one does not do on demand: stop reading, send a reply in pieces, or
//! cut the connection. As in the tests of the plain client, a script and its
//! test are never lined up by letting time pass: they block on each other's
//! bytes, or on a channel.
//!
//! The last tests run the `zr-ctl` binary over TLS, against a live server
//! and against a scripted one.

#![cfg(feature = "tls")]

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zero_rs_client::rustls::{self, RootCertStore};
use zero_rs_client::{
    BatchCmd, Client, ClientConfig, ClientError, FrameLimits, GroupClient, IdemKey, Message,
    Outbound, RefusalCode, Reply, RequestId,
};
use zr_blob::MemBlobStore;
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict};
use zr_runtime::{GroupConfig, LinkConfig, ReplicaConfig, Runtime, TcpLinks};
use zr_server::{Protocol, Server, TlsSettings};
use zr_testkit::Ledger;
use zr_wire::PREFACE;
use zr_wire::frame::{self, ClientFrame, ClientHello, Direction, FrameDecoder, ServerHello};

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

const MS: u64 = 1_000_000;

/// A certificate authority made for one test.
struct Authority {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Authority {
    fn new() -> Authority {
        // Each has a name of its own, so that one is not taken for another.
        static MADE: AtomicU64 = AtomicU64::new(0);
        let name = format!("test authority {}", MADE.fetch_add(1, Ordering::Relaxed));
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

    /// The authority as the roots a client trusts.
    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        roots
    }

    /// A certificate for `names` that the authority has signed, and its key.
    fn issue(&self, names: &[&str]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    /// The same, as what a server is given to present.
    fn settings(&self, names: &[&str]) -> TlsSettings {
        let (cert_chain, key) = self.issue(names);
        TlsSettings::new(cert_chain, key)
    }
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap()
}

/// A server with one TLS listener, whose certificate is for `localhost` and
/// comes from `authority`.
fn tls_server(runtime: &Runtime<Ledger>, authority: &Authority) -> (Server, SocketAddr) {
    let server = Server::builder(runtime)
        .listen(Protocol::Https, local())
        .tls(authority.settings(&["localhost"]))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();
    (server, addr)
}

/// A client of the TLS listener at `addr` that trusts `authority`.
fn connect(addr: SocketAddr, authority: &Authority) -> Client {
    let mut client = Client::connect_tls(addr, "localhost", authority.roots()).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client
}

/// The number a ledger answers with: a balance.
fn number(body: &[u8]) -> u64 {
    std::str::from_utf8(body).unwrap().parse().unwrap()
}

fn balance(reply: &Reply) -> Option<u64> {
    match reply {
        Reply::Accepted { body, .. } | Reply::Answer { body, .. } => Some(number(body)),
        _ => None,
    }
}

/// The TLS library's own error inside an `io::Error`, if it carries one.
fn tls(error: &io::Error) -> Option<&rustls::Error> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
}

/// The protocol's own error inside an `io::Error`, if it carries one.
fn wire(error: &io::Error) -> Option<&ClientError> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn commands_queries_and_subscriptions_work_over_tls() {
    let authority = Authority::new();
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(authority.settings(&["localhost", "127.0.0.1"]))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();

    let mut client = connect(addr, &authority);
    assert_eq!(client.peer_addr().unwrap(), addr);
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
        let reply = client
            .command_idem("deposit", "dave", "1", IdemKey(77))
            .unwrap();
        assert_eq!(balance(&reply), Some(10), "{reply:?}");
    }
    match client.command("frobnicate", "dave", "").unwrap() {
        Reply::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::BadMessage),
        other => panic!("{other:?}"),
    }
    client.ping().unwrap();

    // A push for a subscription, set off by a second client, which knows the
    // server by its address.
    let (sub, subscribed) = client.subscribe("dave").unwrap();
    assert!(
        matches!(subscribed, Reply::Subscribed { .. }),
        "{subscribed:?}"
    );
    let mut other = Client::connect_tls(addr, "127.0.0.1", authority.roots()).unwrap();
    other.set_read_timeout(Some(PATIENCE)).unwrap();
    let reply = other.command("deposit", "dave", "2").unwrap();
    assert_eq!(balance(&reply), Some(12), "{reply:?}");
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

    // A server that shuts down says so, and the client hears it.
    server.shutdown();
    let error = client.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    match wire(&error) {
        Some(ClientError::GoneAway { code, .. }) => assert_eq!(*code, RefusalCode::ShuttingDown),
        other => panic!("{other:?}"),
    }
    runtime.shutdown();
}

#[test]
fn blobs_go_both_ways_over_tls() {
    let authority = Authority::new();
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(MemBlobStore::new())
        .start()
        .unwrap();
    let (server, addr) = tls_server(&runtime, &authority);
    let mut client = connect(addr, &authority);

    // A few hundred TLS records each way, of bytes that do not repeat.
    let content: Vec<u8> = (0..3u32 << 20)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let blob = match client.store_blob(&content).unwrap() {
        Reply::BlobStored { blob } => blob,
        other => panic!("{other:?}"),
    };
    assert_eq!(blob.len, content.len() as u64);
    match client.load_blob(&blob).unwrap() {
        Reply::Blob { body, .. } => {
            assert_eq!(body.len(), content.len());
            assert!(body[..] == content[..], "the blob came back changed");
        }
        other => panic!("{other:?}"),
    }
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn batches_and_a_pipeline_lose_nothing_over_tls() {
    let authority = Authority::new();
    let runtime = runtime();
    let (server, addr) = tls_server(&runtime, &authority);
    let mut client = connect(addr, &authority);

    // One frame of commands, answered in the order they were given.
    let commands: Vec<BatchCmd<'_>> = (0..100)
        .map(|_| BatchCmd::new("deposit", "ivy", "1"))
        .collect();
    let replies = client.command_batch(&commands).unwrap();
    let balances: Vec<Option<u64>> = replies.iter().map(balance).collect();
    let expected: Vec<Option<u64>> = (1..=100).map(Some).collect();
    assert_eq!(balances, expected);

    // Then frame after frame through a pipeline, which keeps hundreds of
    // requests on their way while it takes the replies to earlier ones.
    const DEPOSITS: u64 = 10_000;
    client.set_max_queued(DEPOSITS as usize);
    let mut pipeline = client.pipeline(512);
    for _ in 0..DEPOSITS / 20 {
        let mut batch: Vec<Message> = (0..20)
            .map(|_| Message::command(0, "deposit", "ivy", "1"))
            .collect();
        pipeline.send_batch(&mut batch).unwrap();
    }
    // Each deposit is answered with the balance it left, so the answers are
    // the balances from 101 on, each of them once.
    let mut balances = Vec::new();
    while pipeline.in_flight() + pipeline.waiting() > 0 {
        let outbound = pipeline.recv().unwrap();
        balances.push(balance(&outbound.reply).unwrap_or_else(|| panic!("{outbound:?}")));
    }
    balances.sort_unstable();
    let expected: Vec<u64> = (101..=100 + DEPOSITS).collect();
    assert!(
        balances == expected,
        "a deposit was lost or made twice: {} answers",
        balances.len()
    );
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_waiting_client_keeps_its_connection_over_tls_by_sending_pings() {
    let authority = Authority::new();
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(authority.settings(&["localhost"]))
        .configure(|config| config.wire.idle_timeout = 1_000 * MS)
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();

    // A client that says nothing while it waits is closed by the server.
    let mut silent = connect(addr, &authority);
    silent.set_keepalive(None).unwrap();
    let error = silent.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");

    // One that sends pings while it waits is still there three idle
    // timeouts later.
    let mut client = connect(addr, &authority);
    client
        .set_keepalive(Some(Duration::from_millis(50)))
        .unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(3_000)))
        .unwrap();
    let error = client.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let reply = client.command("deposit", "kay", "4").unwrap();
    assert_eq!(balance(&reply), Some(4), "{reply:?}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn finishing_over_tls_still_brings_the_answers_the_server_holds() {
    let authority = Authority::new();
    let runtime = runtime();
    let (server, addr) = tls_server(&runtime, &authority);
    let mut client = connect(addr, &authority);

    client.set_autoflush(false);
    for _ in 0..50 {
        client
            .send(Message::command(0, "deposit", "joan", "1"))
            .unwrap();
    }
    // Finishing sends what was gathered before it ends this side.
    client.finish().unwrap();
    assert_eq!(client.unsent(), 0);
    let error = client
        .send(Message::command(0, "deposit", "joan", "1"))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe, "{error}");
    // Finishing twice is finishing once.
    client.finish().unwrap();

    for expected in 1..=50 {
        let outbound = client.recv().unwrap();
        assert_eq!(balance(&outbound.reply), Some(expected), "{outbound:?}");
    }
    let error = client.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    assert_eq!(wire(&error), Some(&ClientError::Closed));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_certificate_that_does_not_chain_to_the_roots_is_refused() {
    let authority = Authority::new();
    let stranger = Authority::new();
    let runtime = runtime();
    let (server, addr) = tls_server(&runtime, &authority);

    let error = Client::connect_tls(addr, "localhost", stranger.roots()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    assert_eq!(
        tls(&error),
        Some(&rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    );
    // A client that trusts nobody is refused the same way.
    let error = Client::connect_tls(addr, "localhost", RootCertStore::empty()).unwrap_err();
    assert_eq!(
        tls(&error),
        Some(&rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    );
    // The server is none the worse for it.
    let mut client = connect(addr, &authority);
    let reply = client.command("deposit", "lena", "3").unwrap();
    assert_eq!(balance(&reply), Some(3), "{reply:?}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_certificate_for_another_name_is_refused() {
    let authority = Authority::new();
    let runtime = runtime();
    let (server, addr) = tls_server(&runtime, &authority);

    for name in ["elsewhere.test", "127.0.0.1"] {
        let error = Client::connect_tls(addr, name, authority.roots()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{name}: {error}");
        assert!(
            matches!(
                tls(&error),
                Some(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForName
                        | rustls::CertificateError::NotValidForNameContext { .. }
                ))
            ),
            "{name}: {error:?}"
        );
    }
    // A name no certificate can be for is turned down before anything is
    // sent anywhere.
    let error = Client::connect_tls(addr, "not a name", authority.roots()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
    server.shutdown();
    runtime.shutdown();
}

/// A certificate for `localhost` that nobody but its own key has signed,
/// and that key.
fn self_signed() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![String::from("localhost")])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

#[test]
fn a_self_signed_certificate_is_accepted_only_as_a_root_the_caller_names() {
    // There is no way to connect without the checks, and a server with a
    // certificate of its own making does not need one: the caller names
    // that certificate as what it trusts.
    let (cert, key) = self_signed();
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(TlsSettings::new(vec![cert.clone()], key))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();

    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client = Client::connect_tls(addr, "localhost", roots).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let reply = client.command("deposit", "pia", "5").unwrap();
    assert_eq!(balance(&reply), Some(5), "{reply:?}");

    // Another certificate of the same kind, for the same name, is not it.
    let (other, _) = self_signed();
    let mut roots = RootCertStore::empty();
    roots.add(other).unwrap();
    let error = Client::connect_tls(addr, "localhost", roots).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    assert!(
        matches!(tls(&error), Some(rustls::Error::InvalidCertificate(_))),
        "{error:?}"
    );
    server.shutdown();
    runtime.shutdown();
}

/// Carries bytes both ways between its clients and a server, untouched, and
/// can stop passing on what the server sends or cut the connections it
/// carries, as a network would.
struct Relay {
    addr: SocketAddr,
    shared: Arc<Relayed>,
}

#[derive(Default)]
struct Relayed {
    /// Both sockets of every connection carried, until it is cut.
    sockets: Mutex<Vec<TcpStream>>,
    /// Whether each connection carried passes on what the server sends.
    muted: Mutex<Vec<Arc<AtomicBool>>>,
    accepted: AtomicU64,
    /// Bytes from the server that were not passed on.
    dropped: AtomicU64,
    stop: AtomicBool,
}

impl Relay {
    fn start(upstream: SocketAddr) -> Relay {
        let listener = TcpListener::bind(local()).unwrap();
        let addr = listener.local_addr().unwrap();
        let shared = Arc::new(Relayed::default());
        let relayed = Arc::clone(&shared);
        thread::spawn(move || {
            for client in listener.incoming() {
                if relayed.stop.load(Ordering::SeqCst) {
                    return;
                }
                let (Ok(client), Ok(server)) = (client, TcpStream::connect(upstream)) else {
                    continue;
                };
                relayed.accepted.fetch_add(1, Ordering::SeqCst);
                let muted = Arc::new(AtomicBool::new(false));
                relayed.muted.lock().unwrap().push(Arc::clone(&muted));
                relayed
                    .sockets
                    .lock()
                    .unwrap()
                    .extend([client.try_clone().unwrap(), server.try_clone().unwrap()]);
                let up = (client.try_clone().unwrap(), server.try_clone().unwrap());
                let none = Arc::new(AtomicBool::new(false));
                for (mut from, mut to, muted) in [(up.0, up.1, none), (server, client, muted)] {
                    let relayed = Arc::clone(&relayed);
                    thread::spawn(move || {
                        let mut buf = vec![0u8; 16 * 1024];
                        while let Ok(n @ 1..) = from.read(&mut buf) {
                            if muted.load(Ordering::SeqCst) {
                                relayed.dropped.fetch_add(n as u64, Ordering::SeqCst);
                            } else if to.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        let _ = to.shutdown(Shutdown::Write);
                    });
                }
            }
        });
        Relay { addr, shared }
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops passing on what the server sends over the connections carried
    /// so far.
    fn mute(&self) {
        for muted in self.shared.muted.lock().unwrap().iter() {
            muted.store(true, Ordering::SeqCst);
        }
    }

    fn dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::SeqCst)
    }

    /// Cuts every connection carried so far. Later ones are carried as
    /// before.
    fn cut(&self) {
        for socket in self.shared.sockets.lock().unwrap().drain(..) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }

    fn accepted(&self) -> u64 {
        self.shared.accepted.load(Ordering::SeqCst)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.cut();
        // Wakes the loop that accepts.
        drop(TcpStream::connect(self.addr));
    }
}

#[test]
fn with_reconnect_a_client_over_tls_dials_again_and_sends_a_keyed_command_again() {
    let authority = Authority::new();
    let runtime = runtime();
    let (server, addr) = tls_server(&runtime, &authority);
    let relay = Relay::start(addr);
    let mut client = Client::connect_tls(relay.addr(), "localhost", authority.roots()).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.set_reconnect(Some(PATIENCE)).unwrap();
    let reply = client
        .command_idem("deposit", "una", "5", IdemKey(41))
        .unwrap();
    assert_eq!(balance(&reply), Some(5), "{reply:?}");

    // The reply to the next one is lost on the way, and then the connection.
    relay.mute();
    let keyed = client
        .send(Message::command(0, "deposit", "una", "2").with_idem(IdemKey(42)))
        .unwrap();
    let started = Instant::now();
    while relay.dropped() == 0 {
        assert!(started.elapsed() < PATIENCE, "no reply came");
        thread::sleep(Duration::from_millis(5));
    }
    relay.cut();

    // The client dials again, with TLS, and sends the command again: the
    // server answers it as it did the first time, and carries it out once.
    let outbound = client.recv().unwrap();
    assert_eq!(outbound.request, keyed);
    assert_eq!(balance(&outbound.reply), Some(7), "{outbound:?}");
    let reply = client.query("balance", "una", "").unwrap();
    assert_eq!(balance(&reply), Some(7), "{reply:?}");
    assert_eq!(relay.accepted(), 2);
    drop(client);
    drop(relay);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_server_that_does_not_offer_the_native_protocol_is_refused() {
    let authority = Authority::new();

    // A live server's listener for mail speaks TLS and offers no protocol
    // by name. The handshake goes through, and the client stops there.
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Smtps, local())
        .tls(authority.settings(&["localhost"]))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Smtps).unwrap();
    let error = Client::connect_tls(addr, "localhost", authority.roots()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    assert_eq!(tls(&error), Some(&rustls::Error::NoApplicationProtocol));
    server.shutdown();
    runtime.shutdown();

    // A server that offers other protocols and not this one ends the
    // handshake itself.
    let config = peer_config(&authority, &[b"h2", b"http/1.1"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let script = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut conn = rustls::ServerConnection::new(config).unwrap();
        while conn.is_handshaking() {
            if conn.complete_io(&mut stream).is_err() {
                return false;
            }
        }
        true
    });
    let error = Client::connect_tls(addr, "localhost", authority.roots()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    assert_eq!(
        tls(&error),
        Some(&rustls::Error::AlertReceived(
            rustls::AlertDescription::NoApplicationProtocol
        ))
    );
    let shook_hands = script.join().unwrap();
    assert!(!shook_hands, "the handshake went through");
}

#[test]
fn a_listener_without_tls_is_refused_and_a_silent_one_is_given_up_on_time() {
    let authority = Authority::new();
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let plain = server.addr(Protocol::Native).unwrap();
    let error =
        Client::connect_tls_timeout(&plain, "localhost", authority.roots(), PATIENCE).unwrap_err();
    assert_ne!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    server.shutdown();
    runtime.shutdown();

    // A listener that takes the connection and never says a word.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = silent.local_addr().unwrap();
    let limit = Duration::from_millis(150);
    let started = Instant::now();
    let error =
        Client::connect_tls_timeout(&addr, "localhost", authority.roots(), limit).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert_eq!(error.to_string(), "timed out during the TLS handshake");
    assert!(started.elapsed() >= limit);

    // The same on a connection that is already open, and for a group's
    // client, whose connect timeout covers the handshake.
    let stream = TcpStream::connect(addr).unwrap();
    let error = Client::from_stream_tls(
        stream,
        "localhost",
        authority.roots(),
        ClientConfig::default(),
        Some(limit),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    let mut group = GroupClient::with_tls(
        &[(addr, "localhost")],
        authority.roots(),
        ClientConfig::default(),
    )
    .unwrap();
    group.set_connect_timeout(limit);
    let error = group.query("balance", "mona", "").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    drop(silent);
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

/// Passes on what it reads from one socket to the other, and keeps a copy.
fn relay(mut from: TcpStream, mut to: TcpStream, kept: Arc<Mutex<Vec<u8>>>) {
    thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    kept.lock().unwrap().extend_from_slice(&buf[..n]);
                    if to.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = to.shutdown(Shutdown::Write);
    });
}

/// Stands between one client and the server at `to`, as anyone on the way
/// could. Returns where the client should connect, and every byte that
/// passes in either direction, kept before it is passed on.
fn tap(to: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let kept = Arc::new(Mutex::new(Vec::new()));
    let seen = kept.clone();
    thread::spawn(move || {
        let (client, _) = listener.accept().unwrap();
        let server = TcpStream::connect(to).unwrap();
        relay(
            client.try_clone().unwrap(),
            server.try_clone().unwrap(),
            seen.clone(),
        );
        relay(server, client, seen);
    });
    (addr, kept)
}

#[test]
fn a_credential_crosses_the_wire_in_clear_without_tls_and_never_with_it() {
    const CREDENTIAL: &str = "token-5f1c9a7e-for-this-test-only";
    const KEY: &str = "nora-the-account-holder";
    let authority = Authority::new();
    let runtime = runtime();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let shared = seen.clone();
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, local())
        .listen(Protocol::Https, local())
        .tls(authority.settings(&["localhost"]))
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(Seen(shared.clone()))))
        .start()
        .unwrap();

    // Without TLS, whoever stands on the way reads the credential and what
    // it is used for. This is also what shows that the tap sees the bytes.
    let (addr, passed) = tap(server.addr(Protocol::Native).unwrap());
    let mut client = Client::connect(addr).unwrap();
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.set_credential(CREDENTIAL);
    let reply = client.command("deposit", KEY, "1").unwrap();
    assert_eq!(balance(&reply), Some(1), "{reply:?}");
    {
        let passed = passed.lock().unwrap();
        for clear in [CREDENTIAL, KEY, "deposit"] {
            assert!(contains(&passed, clear.as_bytes()), "{clear} did not pass");
        }
    }

    // With TLS, the same exchange passes the same place, and none of it can
    // be read there.
    let (addr, passed) = tap(server.addr(Protocol::Https).unwrap());
    let mut client = connect(addr, &authority);
    client.set_credential(CREDENTIAL);
    let reply = client.command("deposit", KEY, "1").unwrap();
    assert_eq!(balance(&reply), Some(2), "{reply:?}");
    {
        let passed = passed.lock().unwrap();
        assert!(passed.len() > 500, "only {} bytes passed", passed.len());
        for hidden in [CREDENTIAL, KEY, "deposit", "ZRW1"] {
            assert!(!contains(&passed, hidden.as_bytes()), "{hidden} passed");
        }
    }

    // The server had the credential both times.
    let had = (String::from("deposit"), String::from(CREDENTIAL));
    assert_eq!(*seen.lock().unwrap(), vec![had.clone(), had]);
    server.shutdown();
    runtime.shutdown();
}

/// Timers for a group that settles on its primaries quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

#[test]
fn a_group_client_follows_a_refusal_to_the_primary_over_tls() {
    const NAMES: [&str; 3] = [
        "node-0.group.test",
        "node-1.group.test",
        "node-2.group.test",
    ];
    let authority = Authority::new();

    // Three nodes of one group, each with a TLS listener and a certificate
    // for its own name.
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut running = Vec::new();
    let mut nodes: Vec<(SocketAddr, &str)> = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let links =
            TcpLinks::new(me as u16, listener, peers.clone(), LinkConfig::default()).unwrap();
        let mut cfg = GroupConfig::new(5, me as u16, 3, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(2)
            .memory()
            .group(cfg, Arc::new(links))
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Https, local())
            .tls(authority.settings(&[NAMES[me]]))
            .start()
            .unwrap();
        nodes.push((server.addr(Protocol::Https).unwrap(), NAMES[me]));
        running.push((server, runtime));
    }

    // The primary of the key's partition is the node that answers for it.
    // A new group chooses its first primary as it starts, and for a moment
    // a node that has not yet heard who that is refuses without a name, or
    // goes on to ask for another primary. So the group has settled once
    // both other nodes name the one that answers.
    let asked = |at: usize| -> Option<Reply> {
        let (addr, name) = nodes[at];
        let mut client =
            Client::connect_tls_timeout(&addr, name, authority.roots(), PATIENCE).ok()?;
        client.set_read_timeout(Some(PATIENCE)).unwrap();
        client.query("balance", "olga", "").ok()
    };
    let names = |at: usize, primary: usize| match asked(at) {
        Some(Reply::Refused(refusal)) => {
            refusal.code == RefusalCode::NotLeader
                && refusal.leader.map(usize::from) == Some(primary)
        }
        _ => false,
    };
    let deadline = Instant::now() + PATIENCE;
    let primary = 'settled: loop {
        assert!(
            Instant::now() < deadline,
            "the group did not settle on a primary"
        );
        for at in 0..3 {
            if matches!(asked(at), Some(Reply::Answer { .. }))
                && names((at + 1) % 3, at)
                && names((at + 2) % 3, at)
            {
                break 'settled at;
            }
        }
        thread::sleep(Duration::from_millis(10));
    };

    let mut group =
        GroupClient::with_tls(&nodes, authority.roots(), ClientConfig::default()).unwrap();
    group.set_read_timeout(Some(PATIENCE)).unwrap();
    group.set_node((primary + 1) % 3);
    let mut sum = 0;
    for i in 1..=10u64 {
        sum += i;
        let reply = group.command("deposit", "olga", i.to_string()).unwrap();
        assert_eq!(balance(&reply), Some(sum), "{reply:?}");
    }
    assert_eq!(group.hops(), 1, "one hop, then straight to the primary");
    assert_eq!(group.node(), primary);
    let answer = group.query("balance", "olga", "").unwrap();
    assert_eq!(balance(&answer), Some(sum));

    // Each node is checked against its own name: a client that has them
    // the wrong way round gets nowhere.
    let crossed: Vec<(SocketAddr, &str)> = (0..3)
        .map(|at| (nodes[at].0, NAMES[(at + 1) % 3]))
        .collect();
    let mut group =
        GroupClient::with_tls(&crossed, authority.roots(), ClientConfig::default()).unwrap();
    let error = group.query("balance", "olga", "").unwrap_err();
    assert!(
        matches!(tls(&error), Some(rustls::Error::InvalidCertificate(_))),
        "{error:?}"
    );
    for (server, runtime) in running {
        server.shutdown();
        runtime.shutdown();
    }
}

/// What a scripted server presents: a certificate for `localhost` from
/// `authority`, and the protocols it offers.
fn peer_config(authority: &Authority, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
    let (chain, key) = authority.issue(&["localhost"]);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

/// How the client's side of a connection ended, as its server saw it.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// With a TLS close.
    Closed,
    /// The socket ended without one.
    Cut,
}

/// The server's end of one TLS connection, driven by a script.
struct Peer {
    conn: rustls::ServerConnection,
    stream: TcpStream,
    decoder: FrameDecoder,
    /// Decrypted bytes that have not been decoded, from `at` to `len`.
    buf: Vec<u8>,
    at: usize,
    len: usize,
}

impl Peer {
    /// Takes a connection, shakes hands, and reads the bytes every client
    /// opens with.
    fn new(mut stream: TcpStream, config: Arc<rustls::ServerConfig>) -> Peer {
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_write_timeout(Some(PATIENCE)).unwrap();
        stream.set_nodelay(true).unwrap();
        let mut conn = rustls::ServerConnection::new(config).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut stream).expect("the TLS handshake");
        }
        assert_eq!(conn.alpn_protocol(), Some(zr_wire::ALPN));
        let mut peer = Peer {
            conn,
            stream,
            decoder: FrameDecoder::new(Direction::ToServer, FrameLimits::default()),
            buf: vec![0; 64 * 1024],
            at: 0,
            len: 0,
        };
        while peer.len < PREFACE.len() {
            peer.fill().expect("the client opens the connection");
        }
        assert_eq!(peer.buf[..PREFACE.len()], PREFACE);
        peer.at = PREFACE.len();
        // Then it says hello, and waits for the server's.
        let ClientFrame::Ping(body) = peer.frame() else {
            panic!("the client's hello comes first");
        };
        let hello = ClientHello::parse(&body).expect("the client's hello");
        assert_eq!(hello.version, zr_wire::VERSION);
        let mut out = Vec::new();
        frame::put_server_hello(&mut out, &ServerHello::new()).unwrap();
        peer.send(&out);
        peer
    }

    /// Reads more decrypted bytes behind those already there, or says how
    /// the client's side ended.
    fn fill(&mut self) -> Result<(), End> {
        loop {
            match self.conn.reader().read(&mut self.buf[self.len..]) {
                Ok(0) => return Err(End::Closed),
                Ok(n) => {
                    self.len += n;
                    return Ok(());
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Err(End::Cut),
                Err(error) => panic!("reading what the client sent: {error}"),
            }
            match self.conn.read_tls(&mut self.stream) {
                Ok(_) => {}
                // A signal that lands in the read is not the client: read
                // again.
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // A client that goes away with replies it has not read
                // resets the connection.
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                    return Err(End::Cut);
                }
                Err(error) => panic!("reading from the client: {error}"),
            }
            self.conn
                .process_new_packets()
                .expect("TLS from the client");
        }
    }

    /// The next frame from the client, or how its side ended.
    fn try_frame(&mut self) -> Result<ClientFrame, End> {
        loop {
            let mut input = &self.buf[self.at..self.len];
            let frame = self
                .decoder
                .decode(&mut input)
                .expect("a well-formed frame from the client");
            self.at = self.len - input.len();
            if let Some(frame) = frame {
                return Ok(ClientFrame::parse(frame).expect("a frame that decodes"));
            }
            self.at = 0;
            self.len = 0;
            self.fill()?;
        }
    }

    /// The next frame from the client, which has to come.
    fn frame(&mut self) -> ClientFrame {
        self.try_frame().expect("another frame from the client")
    }

    /// The next frame from the client, which has to be a message.
    fn message(&mut self) -> Message {
        match self.frame() {
            ClientFrame::Message(message) => message,
            other => panic!("expected a message, got {other:?}"),
        }
    }

    /// Sends a reply or a push.
    fn reply(&mut self, request: RequestId, reply: Reply) {
        self.send(&outbound_bytes(request, reply));
    }

    /// Answers a ping.
    fn pong(&mut self, body: &[u8]) {
        let mut out = Vec::new();
        frame::put_pong(&mut out, body).unwrap();
        self.send(&out);
    }

    /// Sends bytes to the client, under TLS.
    fn send(&mut self, bytes: &[u8]) {
        let records = self.records(bytes);
        self.raw(&records);
    }

    /// The TLS records that carry `bytes`, not sent yet.
    fn records(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut records = Vec::new();
        let mut rest = bytes;
        while !rest.is_empty() {
            let taken = self.conn.writer().write(rest).unwrap();
            rest = &rest[taken..];
            while self.conn.wants_write() {
                self.conn.write_tls(&mut records).unwrap();
            }
        }
        records
    }

    /// Sends bytes as they are, under nothing.
    fn raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("writing to the client");
    }

    /// Whether the client's socket is still open for what it sends: nothing
    /// comes, and no end either.
    fn socket_is_open(&mut self) -> bool {
        self.stream
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut byte = [0u8; 1];
        let open = match self.stream.read(&mut byte) {
            Ok(n) => panic!("the client sent {n} more bytes, or ended its socket"),
            Err(error) => matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
        };
        self.stream.set_read_timeout(Some(PATIENCE)).unwrap();
        open
    }

    /// Closes the connection the way a server does: it ends its side with a
    /// TLS close and takes what the client still sends, so that nothing it
    /// sent itself is lost to a reset.
    fn close(mut self) {
        self.conn.send_close_notify();
        let mut records = Vec::new();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut records).unwrap();
        }
        self.raw(&records);
        self.cut();
    }

    /// Ends the server's side of the socket with no TLS close, and takes
    /// what the client still sends.
    fn cut(mut self) {
        self.stream
            .shutdown(Shutdown::Write)
            .expect("ending the server's side");
        let mut buf = [0u8; 4096];
        while matches!(self.stream.read(&mut buf), Ok(n) if n > 0) {}
    }
}

/// One reply or push, framed as a server sends it.
fn outbound_bytes(request: RequestId, reply: Reply) -> Vec<u8> {
    let mut out = Vec::new();
    let max = FrameLimits::default().max_outbound();
    frame::put_outbound(&mut out, &Outbound::new(request, reply), max).unwrap();
    out
}

/// A small message for when only its being there matters.
fn note() -> Message {
    Message::signal(0, "note", "k", "")
}

/// Starts a server that speaks TLS and plays `script` for the one connection
/// it accepts, and connects a client to it. The thread gives back what the
/// script returns.
fn scripted<T, F>(script: F) -> (Client, JoinHandle<T>)
where
    T: Send + 'static,
    F: FnOnce(Peer) -> T + Send + 'static,
{
    let authority = Authority::new();
    let config = peer_config(&authority, &[zr_wire::ALPN]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (stream, _) = listener.accept().expect("a connection from the client");
        script(Peer::new(stream, config))
    });
    let stream = TcpStream::connect(addr).unwrap();
    let client = Client::from_stream_tls(
        stream,
        "localhost",
        authority.roots(),
        ClientConfig::default(),
        Some(PATIENCE),
    )
    .expect("connecting to the scripted server");
    (client, thread)
}

/// Lets the client go, waits for the script to end and passes on its
/// failures.
fn done<T>(client: Client, script: JoinHandle<T>) -> T {
    drop(client);
    script.join().expect("the server's script")
}

#[test]
fn a_long_wait_under_tls_sends_pings_so_that_the_server_keeps_the_connection() {
    let (mut client, script) = scripted(|mut peer| {
        assert_eq!(peer.message().request, 1);
        // The answer is held back until the client has shown twice that it
        // is still there.
        for _ in 0..2 {
            assert_eq!(peer.frame(), ClientFrame::Ping(Bytes::new()));
            peer.pong(b"");
        }
        peer.reply(1, Reply::Signalled);
        // A slow machine may fit another ping in before the answer is read.
        while let Ok(frame) = peer.try_frame() {
            assert_eq!(frame, ClientFrame::Ping(Bytes::new()));
        }
    });
    client
        .set_keepalive(Some(Duration::from_millis(25)))
        .unwrap();
    let started = Instant::now();
    assert_eq!(client.signal("note", "k", "").unwrap(), Reply::Signalled);
    assert!(started.elapsed() >= Duration::from_millis(50));
    // The answers to those pings are nobody's business.
    assert_eq!(client.waiting(), 0);
    done(client, script);
}

/// What request `n` of the tests below carries: 256 KiB that differ from
/// byte to byte and from request to request.
fn cargo(n: u64) -> Bytes {
    let bytes: Vec<u8> = (0..256 * 1024u64)
        .map(|i| (i.wrapping_mul(31).wrapping_add(n.wrapping_mul(131)) >> 3) as u8)
        .collect();
    Bytes::from(bytes)
}

#[test]
fn a_large_exchange_both_ways_under_tls_does_not_get_stuck() {
    const COUNT: u64 = 64;
    let (mut client, script) = scripted(|mut peer| {
        // Answers each request as it comes, without a thought for whether
        // the client is reading: its writes simply wait, as a busy server's
        // would.
        for _ in 0..COUNT {
            let message = peer.message();
            let position = zero_rs_client::Position {
                partition: 0,
                lsn: zero_rs_client::Lsn(message.request),
            };
            peer.reply(
                message.request,
                Reply::Answer {
                    position,
                    body: message.payload,
                },
            );
        }
        peer.try_frame().unwrap_err()
    });

    // 16 MiB go out before a single reply is taken, and as much comes back,
    // far more than the connection itself holds. The client gets through
    // by reading ahead, under TLS as without it, whenever the server stops
    // taking its requests.
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    client.set_keepalive(None).unwrap();
    client.set_autoflush(false);
    client.set_max_read_ahead(64 * 1024 * 1024);
    for request in 1..=COUNT {
        client
            .send(Message::query(0, "echo", "k", cargo(request)))
            .unwrap();
    }
    client.flush().unwrap();
    for request in 1..=COUNT {
        let outbound = client.recv().unwrap();
        assert_eq!(outbound.request, request);
        let Reply::Answer { body, .. } = outbound.reply else {
            panic!("expected an answer");
        };
        assert!(body == cargo(request), "answer {request} arrived changed");
    }
    assert_eq!(done(client, script), End::Closed);
}

#[test]
fn a_write_that_stalls_under_tls_times_out_and_later_sends_every_byte_once() {
    let (read_now, told) = mpsc::channel::<()>();
    let (total, counted) = mpsc::channel::<u64>();
    let (mut client, script) = scripted(move |mut peer| {
        told.recv_timeout(PATIENCE)
            .expect("the test says when to read");
        let mut requests = 0;
        let end = loop {
            match peer.try_frame() {
                Ok(ClientFrame::Message(message)) => {
                    requests += 1;
                    assert_eq!(message.request, requests);
                    assert!(
                        message.payload == cargo(requests),
                        "request {requests} arrived changed"
                    );
                }
                Ok(other) => panic!("expected a message, got {other:?}"),
                Err(end) => break end,
            }
        };
        let sent = counted
            .recv_timeout(PATIENCE)
            .expect("the test says how many it sent");
        assert_eq!(requests, sent);
        end
    });

    client.set_keepalive(None).unwrap();
    client
        .set_write_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    client.set_autoflush(false);
    let mut sent = 0;
    // A connection that took nothing for 40 ms is not always full: the
    // kernel can still move what the server's side has room for, under one
    // segment, on a timer of its own, and then take more from the client.
    // On a busy machine that can fall within the next flush, which then
    // sends everything queued. So the client fills the connection until a
    // flush, too, times out; a few MiB fill it.
    let error = loop {
        let error = loop {
            assert!(sent < 400, "100 MiB went into a connection nobody reads");
            match client.send(Message::signal(0, "note", "k", cargo(sent + 1))) {
                Ok(_) => sent += 1,
                Err(error) => break error,
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
        assert_eq!(error.to_string(), "timed out sending to the server");
        assert!(client.unsent() > 0);
        match client.flush() {
            Err(error) => break error,
            // The kernel took all that was queued.
            Ok(()) => assert_eq!(client.unsent(), 0),
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");

    // A call that waits is held to its own limit too, though it is the
    // sending that is stuck.
    client.set_write_timeout(None).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let started = Instant::now();
    let error = client.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert_eq!(error.to_string(), "timed out waiting for the server");
    assert!(started.elapsed() >= Duration::from_millis(60));
    client.set_read_timeout(None).unwrap();

    // The connection is as it was: once the server reads, the rest goes
    // out, all of it and only once, and the records that were on their way
    // when the socket stopped are neither lost nor sent again.
    read_now.send(()).unwrap();
    client.flush().unwrap();
    assert_eq!(client.unsent(), 0);
    total.send(sent).unwrap();
    // Dropping the client says goodbye in TLS.
    assert_eq!(done(client, script), End::Closed);
}

#[test]
fn a_reply_that_comes_in_pieces_under_tls_keeps_to_the_read_timeout_and_arrives_whole() {
    let (rest_now, told) = mpsc::channel::<()>();
    let (mut client, script) = scripted(move |mut peer| {
        assert_eq!(peer.message().request, 1);
        // The whole reply is in one TLS record, of which half is sent.
        let record = peer.records(&outbound_bytes(1, Reply::Signalled));
        let (first, rest) = record.split_at(record.len() / 2);
        peer.raw(first);
        told.recv_timeout(PATIENCE)
            .expect("the test says when to send the rest");
        peer.raw(rest);

        // Then a push of many records, a few bytes at a time.
        let body = Bytes::from(vec![7u8; 100 * 1024]);
        let push = Reply::Push {
            topic: Bytes::from_static(b"k"),
            place: zr_core::Place::whole(zero_rs_client::Position {
                partition: 0,
                lsn: zero_rs_client::Lsn(1),
            }),
            body,
        };
        let records = peer.records(&outbound_bytes(1, push));
        for piece in records.chunks(1_000) {
            peer.raw(piece);
        }
        while peer.try_frame().is_ok() {}
    });
    client.set_keepalive(None).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let started = Instant::now();
    let error = client.signal("note", "k", "").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{error}");
    assert_eq!(error.to_string(), "timed out waiting for the server");
    assert!(started.elapsed() >= Duration::from_millis(100));

    // The half that came was kept, and the reply is whole when the rest
    // comes.
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    rest_now.send(()).unwrap();
    let outbound = client.recv().unwrap();
    assert_eq!((outbound.request, outbound.reply), (1, Reply::Signalled));
    match client.recv().unwrap().reply {
        Reply::Push { body, .. } => {
            assert_eq!(body.len(), 100 * 1024);
            assert!(body.iter().all(|byte| *byte == 7));
        }
        other => panic!("{other:?}"),
    }
    done(client, script);
}

#[test]
fn finishing_under_tls_ends_the_session_and_leaves_the_socket_open() {
    let (mut client, script) = scripted(|mut peer| {
        assert_eq!(peer.message().request, 1);
        assert_eq!(peer.message().request, 2);
        // The client has said, in TLS, that this is all.
        assert_eq!(peer.try_frame().unwrap_err(), End::Closed);
        // Its socket has not ended, which a server would take for the end
        // of the connection, answers and all.
        assert!(peer.socket_is_open());
        peer.reply(2, Reply::Signalled);
        peer.reply(1, Reply::Signalled);
        peer.close();
    });
    client.set_autoflush(false);
    client.send(note()).unwrap();
    client.send(note()).unwrap();
    client.finish().unwrap();
    assert_eq!(client.unsent(), 0);
    let error = client.send(note()).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    assert_eq!(client.ping().unwrap_err().kind(), io::ErrorKind::BrokenPipe);

    assert_eq!(client.recv().unwrap().request, 2);
    assert_eq!(client.recv().unwrap().request, 1);
    let error = client.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(error.to_string(), "the server closed the connection");
    done(client, script);
}

#[test]
fn a_socket_that_ends_without_a_tls_close_is_reported_as_a_plain_one_that_ends() {
    // Between frames, it is a server that closed without a word.
    let (mut client, script) = scripted(|mut peer| {
        assert_eq!(peer.message().request, 1);
        peer.reply(1, Reply::Signalled);
        peer.cut();
    });
    assert_eq!(client.signal("note", "k", "").unwrap(), Reply::Signalled);
    let error = client.recv().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted, "{error}");
    assert_eq!(wire(&error), Some(&ClientError::Closed));
    done(client, script);

    // Inside a frame, it is a connection that ended inside a frame.
    let (mut client, script) = scripted(|mut peer| {
        assert_eq!(peer.message().request, 1);
        let reply = outbound_bytes(1, Reply::Signalled);
        peer.send(&reply[..reply.len() - 1]);
        peer.cut();
    });
    let error = client.signal("note", "k", "").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{error}");
    assert_eq!(wire(&error), Some(&ClientError::Truncated));
    done(client, script);
}

#[test]
fn a_client_that_is_dropped_says_goodbye_in_tls() {
    let (client, script) = scripted(|mut peer| peer.try_frame().unwrap_err());
    assert_eq!(done(client, script), End::Closed);
}

/// The `zr-ctl` binary of this crate.
const ZR_CTL: &str = env!("CARGO_BIN_EXE_zr-ctl");

fn zr_ctl(args: &[&str]) -> Output {
    Command::new(ZR_CTL).args(args).output().unwrap()
}

/// Runs `zr-ctl` over TLS against the listener at `addr`, with the roots in
/// `roots` and whatever else `more` says. It is given far longer than it
/// needs, unless `more` says otherwise.
fn zr_ctl_tls(roots: &PemFile, addr: &str, more: &[&str]) -> Output {
    let path = roots.path.as_str();
    let mut args = vec!["--tls", "--roots", path, "--addr", addr, "--timeout", "20"];
    args.extend_from_slice(more);
    zr_ctl(&args)
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

/// A file for `zr-ctl` to read its roots from, in a directory of its own
/// that goes when this does.
struct PemFile {
    dir: PathBuf,
    path: String,
}

impl PemFile {
    fn new(content: &str) -> PemFile {
        // Tests of one run share a process, so each file has its number.
        static MADE: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zr-client-tls-{}-{}",
            std::process::id(),
            MADE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("roots.pem");
        std::fs::write(&path, content).unwrap();
        PemFile {
            path: path.to_str().unwrap().to_string(),
            dir,
        }
    }

    /// The certificate of `authority`, as the roots to trust.
    fn of(authority: &Authority) -> PemFile {
        PemFile::new(&authority.cert.pem())
    }
}

impl Drop for PemFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn zr_ctl_asks_a_live_server_for_its_health_and_its_counters_over_tls() {
    let authority = Authority::new();
    let roots = PemFile::of(&authority);
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Https, local())
        .tls(authority.settings(&["localhost", "127.0.0.1"]))
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();
    // Something for the counters to show, from a client of the same
    // listener.
    let mut client = connect(addr, &authority);
    let reply = client.command("deposit", "zoe", "4").unwrap();
    assert_eq!(balance(&reply), Some(4), "{reply:?}");

    // The listener is named by its address, which its certificate holds.
    let output = zr_ctl_tls(&roots, &addr.to_string(), &["health"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(text(&output.stdout), "ok: 2 partitions\n");
    assert_eq!(text(&output.stderr), "");

    // `https://` in front of the address asks for TLS as `--tls` does, and
    // the name to check can be given apart from the address. The roots may
    // come from a file that holds more than them: what cannot be a root is
    // passed over.
    let bundle = PemFile::new(&format!(
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{}",
        authority.cert.pem()
    ));
    let output = zr_ctl(&[
        "--addr",
        &format!("https://{addr}/"),
        "--roots",
        &bundle.path,
        "--server-name=localhost",
        "--timeout=20",
        "--json",
        "health",
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let report = text(&output.stdout);
    assert!(
        report.starts_with("{\"status\":\"ok\",\"partitions\":2,"),
        "{report}"
    );

    // The counters, which this listener serves.
    let output = zr_ctl_tls(&roots, &addr.to_string(), &["stats"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let counters = text(&output.stdout);
    for line in ["partition 0", "partition 1"] {
        assert!(counters.lines().any(|l| l == line), "{line}: {counters}");
    }
    assert!(
        counters.lines().any(|l| l.starts_with("  commands ")),
        "{counters}"
    );
    let output = zr_ctl_tls(&roots, &addr.to_string(), &["--json", "stats"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let counters = text(&output.stdout);
    assert!(
        counters.starts_with("{\"partitions\":[{\"partition\":0,"),
        "{counters}"
    );

    drop(client);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn zr_ctl_gets_no_answer_over_tls_from_a_server_it_cannot_check() {
    let authority = Authority::new();
    let roots = PemFile::of(&authority);
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(MemBlobStore::new())
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .listen(Protocol::Http, local())
        .listen(Protocol::Smtps, local())
        .tls(authority.settings(&["localhost"]))
        .start()
        .unwrap();
    let https = server.addr(Protocol::Https).unwrap().to_string();
    let http = server.addr(Protocol::Http).unwrap().to_string();
    let smtps = server.addr(Protocol::Smtps).unwrap().to_string();
    let no_answer = |output: &Output, why: &[&str]| {
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert_eq!(text(&output.stdout), "", "{output:?}");
        for word in why {
            assert!(text(&output.stderr).contains(word), "{word}: {output:?}");
        }
    };

    // With the right roots and the name the certificate holds, it answers.
    let named = &["--server-name", "localhost", "health"];
    let output = zr_ctl_tls(&roots, &https, named);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(text(&output.stdout), "ok: 1 partition\n");

    // Roots the server's certificate does not chain to.
    let others = PemFile::of(&Authority::new());
    let output = zr_ctl_tls(&others, &https, named);
    no_answer(&output, &["the TLS handshake", "certificate"]);

    // A name the certificate does not hold: one given, and the one taken
    // from the address when none is given.
    let output = zr_ctl_tls(
        &roots,
        &https,
        &["--server-name", "ledger.example", "health"],
    );
    no_answer(&output, &["the TLS handshake", "certificate"]);
    let output = zr_ctl_tls(&roots, &https, &["health"]);
    no_answer(&output, &["the TLS handshake", "certificate"]);

    // A listener that speaks TLS and does not choose HTTP/1.1 by name: the
    // one for mail.
    let output = zr_ctl_tls(&roots, &smtps, named);
    no_answer(&output, &["the TLS handshake", "protocol"]);

    // A listener without TLS asked over TLS, and the one with TLS asked
    // without: neither is answered, whichever way the server turns them
    // down.
    let output = zr_ctl_tls(
        &roots,
        &http,
        &["--server-name=localhost", "--timeout=2", "health"],
    );
    no_answer(&output, &[]);
    let output = zr_ctl(&["--addr", &https, "--timeout", "2", "health"]);
    no_answer(&output, &[]);

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn zr_ctl_takes_roots_it_cannot_use_for_a_wrong_command_line() {
    let authority = Authority::new();
    let roots = PemFile::of(&authority);
    let wrong = |args: &[&str], why: &[&str]| {
        let output = zr_ctl(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert_eq!(text(&output.stdout), "", "{args:?}");
        for word in why {
            assert!(
                text(&output.stderr).contains(word),
                "{args:?}, {word}: {output:?}"
            );
        }
    };

    // A file that is not there, one without a certificate, and one whose
    // certificate is none. No server is asked: the status would be 3.
    let missing = format!("{}.none", roots.path);
    wrong(
        &["--tls", "--roots", &missing, "health"],
        &[missing.as_str()],
    );
    let empty = PemFile::new("nothing of use\n");
    wrong(
        &["--tls", "--roots", &empty.path, "health"],
        &[empty.path.as_str(), "no certificate"],
    );
    let other = PemFile::new("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    wrong(
        &["--tls", "--roots", &other.path, "health"],
        &[other.path.as_str(), "no certificate"],
    );

    // TLS without roots, roots without TLS, and TLS with an address that
    // says the listener has none.
    wrong(&["--tls", "health"], &["--roots", "usage: zr-ctl"]);
    wrong(
        &["--addr", "https://127.0.0.1:8443", "health"],
        &["--roots", "usage: zr-ctl"],
    );
    wrong(
        &["--roots", &roots.path, "health"],
        &["--tls", "usage: zr-ctl"],
    );
    wrong(
        &["--server-name", "localhost", "health"],
        &["--tls", "usage: zr-ctl"],
    );
    wrong(
        &[
            "--tls",
            "--roots",
            &roots.path,
            "--addr",
            "http://127.0.0.1:8080",
            "health",
        ],
        &["http://", "usage: zr-ctl"],
    );

    let output = zr_ctl(&["--help"]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    for option in ["--tls", "--roots", "--server-name"] {
        assert!(text(&output.stdout).contains(option), "{option}");
    }
}

/// Starts a server that speaks TLS and HTTP/1.1, takes one connection, reads
/// one request and sends `answer`. It then ends its side as `end` says: with
/// a TLS close, or by ending the socket alone. The thread gives back the
/// head of the request.
fn https_answer_once(
    authority: &Authority,
    answer: String,
    end: End,
) -> (SocketAddr, JoinHandle<String>) {
    let config = peer_config(authority, &[b"http/1.1"]);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a connection from zr-ctl");
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_write_timeout(Some(PATIENCE)).unwrap();
        let mut conn = rustls::ServerConnection::new(config).unwrap();
        while conn.is_handshaking() {
            conn.complete_io(&mut stream).expect("the TLS handshake");
        }
        assert_eq!(conn.alpn_protocol(), Some(&b"http/1.1"[..]));
        let mut head = Vec::new();
        let mut buf = [0u8; 4096];
        while !contains(&head, b"\r\n\r\n") {
            match conn.reader().read(&mut buf) {
                Ok(0) => panic!("the request ended early"),
                Ok(n) => head.extend_from_slice(&buf[..n]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    conn.read_tls(&mut stream).expect("reading the request");
                    conn.process_new_packets().expect("TLS from zr-ctl");
                }
                Err(error) => panic!("reading the request: {error}"),
            }
        }
        conn.writer().write_all(answer.as_bytes()).unwrap();
        if end == End::Closed {
            conn.send_close_notify();
        }
        while conn.wants_write() {
            conn.write_tls(&mut stream).unwrap();
        }
        // The socket ends either way, and what zr-ctl still sends is taken,
        // so that nothing sent to it is lost to a reset.
        stream.shutdown(Shutdown::Write).unwrap();
        while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
        String::from_utf8(head).unwrap()
    });
    (addr, thread)
}

#[test]
fn an_answer_without_a_length_counts_over_tls_only_if_the_server_ends_it_with_a_tls_close() {
    let authority = Authority::new();
    let roots = PemFile::of(&authority);
    let ask = |answer: String, end: End| {
        let (addr, server) = https_answer_once(&authority, answer, end);
        let output = zr_ctl_tls(
            &roots,
            &addr.to_string(),
            &["--server-name", "localhost", "health"],
        );
        // Had zr-ctl never come, the script would be waiting for it still.
        drop(TcpStream::connect(addr));
        (output, server.join().expect("the server's script"))
    };
    let body = r#"{"status":"ok","partitions":1,"stopped":[],"followers":[]}"#;
    let open = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n{body}");

    // Ended by the server in TLS, the answer is whole.
    let (output, head) = ask(open.clone(), End::Closed);
    assert!(head.starts_with("GET /healthz HTTP/1.1\r\n"), "{head}");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(text(&output.stdout), "ok: 1 partition\n");

    // The same bytes and then the end of the socket alone, which anyone on
    // the way could have brought about, and sooner.
    let (output, _) = ask(open, End::Cut);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(text(&output.stdout), "");
    assert!(
        text(&output.stderr).contains("without a TLS close"),
        "{output:?}"
    );

    // An answer that says how long it is is whole when that much has come,
    // however the connection ends after it.
    let sized = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    let (output, _) = ask(sized, End::Cut);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(text(&output.stdout), "ok: 1 partition\n");
}
