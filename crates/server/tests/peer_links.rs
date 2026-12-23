//! The links between the replicas of a group over TLS: what they carry, and
//! the peers they refuse.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_server::{PeerTls, ServerError, TlsLinks, TlsSettings};
use zr_core::{IdemKey, RefusalCode};
use zr_runtime::{
    GroupConfig, Inbound, KeyPlacement, LinkConfig, LinkRefusal, LinkStats, Outcome, PeerLinks,
    ReplicaConfig, Runtime, TcpLinks,
};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use zr_transport::rustls;

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

/// A routing seed other than the group's.
const OTHER_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([9; 16]);

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// The names of the replicas of the groups here, in the order of their
/// numbers.
const NAMES: [&str; 3] = [
    "replica-0.group.test",
    "replica-1.group.test",
    "replica-2.group.test",
];

/// A certificate authority of its own, as a group has.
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

    fn der(&self) -> Vec<CertificateDer<'static>> {
        vec![self.cert.der().clone()]
    }

    /// A certificate for `names`, for server and client authentication
    /// both, changed as `change` says, and its key.
    fn make(
        &self,
        names: &[&str],
        change: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> (rcgen::Certificate, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        change(&mut params);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert, key)
    }

    fn issue_with(
        &self,
        names: &[&str],
        change: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> TlsSettings {
        let (cert, key) = self.make(names, change);
        TlsSettings::new(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    fn issue(&self, names: &[&str]) -> TlsSettings {
        self.issue_with(names, |_| {})
    }

    /// What replica `me` of a group named [`NAMES`] needs, from this
    /// authority.
    fn peer(&self, me: u16) -> PeerTls {
        let identity = self.issue(&[NAMES[usize::from(me)]]);
        PeerTls::new(me, &NAMES, self.der(), identity).unwrap()
    }
}

/// Where a node's links hand what arrives, for the test to look at.
#[derive(Default)]
struct Collect(Mutex<Vec<Bytes>>);

impl Collect {
    fn got(&self) -> Vec<Bytes> {
        self.0.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// The version links speak unless told otherwise, as every node here does.
const AT: u16 = zr_cluster::Versions::RELEASED.highest();

impl Inbound for Collect {
    fn deliver(&self, version: u16, message: Bytes) {
        assert_eq!(
            version, AT,
            "links that agree nothing else speak the version a node speaks unless told otherwise"
        );
        self.0.lock().unwrap().push(message);
    }
}

/// The listeners of a group of three on the loopback interface, bound
/// before any node starts so that each knows where the others are.
struct Group {
    peers: Vec<SocketAddr>,
    listeners: Vec<Option<TcpListener>>,
    /// Sockets the group keeps bound as long as it lasts, so that the
    /// system cannot give their ports to another test while a node here may
    /// still dial them (see [`Group::close`] and [`Group::hold`]).
    _held: Vec<socket2::Socket>,
}

impl Group {
    fn new() -> Group {
        let listeners: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let peers = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        Group {
            peers,
            listeners: listeners.into_iter().map(Some).collect(),
            _held: Vec::new(),
        }
    }

    /// Links over `tls` on the listener at `at`: replica `at`'s, unless a
    /// test puts another replica there.
    fn links(&mut self, at: usize, tls: PeerTls, cfg: LinkConfig) -> TlsLinks {
        let listener = self.listeners[at].take().unwrap();
        TlsLinks::new(listener, self.peers.clone(), tls, cfg).unwrap()
    }

    /// The same links, started, and what they hand on.
    fn node(&mut self, at: usize, tls: PeerTls, cfg: LinkConfig) -> (TlsLinks, Arc<Collect>) {
        let links = self.links(at, tls, cfg);
        let collect = Arc::new(Collect::default());
        links.start(collect.clone()).unwrap();
        (links, collect)
    }

    /// Makes replica `at` one that cannot be reached: nobody listens at its
    /// address. The address is that of a socket bound and not listening,
    /// which the group keeps. A listener closed instead would give its port
    /// back, and the system may give it to a node of another test running
    /// at the same time, which a node here would then reach in its stead.
    /// For a group none of whose nodes has been made.
    fn close(&mut self, at: usize) {
        use socket2::{Domain, Protocol, SockAddr, Socket, Type};
        let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        socket.bind(&SockAddr::from(loopback)).unwrap();
        self.peers[at] = socket.local_addr().unwrap().as_socket().unwrap();
        self.listeners[at] = None;
        self._held.push(socket);
    }

    /// Keeps every listener of the group open until the group is dropped,
    /// which a test does after its nodes: the node on one may stop, but its
    /// port is not given back while the others may still dial it, and such
    /// a dial waits unanswered until its node stops. For a test whose nodes
    /// go on sending while the others stop, as replicas do; a test that
    /// checks what a node's stop does to a connection it has not taken yet
    /// needs the listener closed with the node. For a group none of whose
    /// nodes has been made.
    fn hold(&mut self) {
        for listener in self.listeners.iter().flatten() {
            let kept = listener.try_clone().unwrap();
            self._held.push(socket2::Socket::from(kept));
        }
    }
}

/// A message of the cluster from replica `from`, which `view` tells apart
/// from the others.
fn message(from: u16, view: u64) -> Bytes {
    let mut out = Vec::new();
    zr_cluster::Message::new(7, 0, from, view, zr_cluster::Body::StartViewChange)
        .encode_at(AT, &mut out)
        .unwrap();
    Bytes::from(out)
}

fn sender(message: &Bytes) -> u16 {
    zr_cluster::Message::decode_at(AT, message).unwrap().from
}

fn view(message: &Bytes) -> u64 {
    zr_cluster::Message::decode_at(AT, message).unwrap().view
}

/// Messages as the links put them on the wire: each after its length.
fn frame(messages: &[Bytes]) -> Vec<u8> {
    let mut out = Vec::new();
    for message in messages {
        out.extend_from_slice(&(message.len() as u32).to_le_bytes());
        out.extend_from_slice(message);
    }
    out
}

/// Waits until `what` holds. A wait that runs out names the line of the
/// test that waited, as do the other helpers here that wait or check.
#[track_caller]
fn wait_for(what: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !what() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The TLS of a client that dials a node: it trusts `trusts`, presents
/// `identity` if it has one, and asks for the application protocols
/// `alpn`.
fn client_with(
    trusts: &Authority,
    identity: Option<TlsSettings>,
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trusts.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match identity {
        Some(identity) => builder
            .with_client_auth_cert(identity.cert_chain, identity.key)
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

/// The TLS of a client that dials a node as its peers do.
fn client(trusts: &Authority, identity: Option<TlsSettings>) -> Arc<rustls::ClientConfig> {
    client_with(trusts, identity, &[b"zr-peer"])
}

type Intruder = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// The hello a node of cluster 0, as the links here are, says after the
/// replica numbers: a frame of the node, as bit 31 of its length says, of
/// kind 1 and of the first version of that kind, with the CRC-32C of what
/// follows it, then the cluster, the node `from`, the node it is meant for,
/// replica 1, which every hello here is said to, and the lowest and highest
/// versions of the peer protocol it speaks, here those a node speaks unless
/// told otherwise.
fn hello(from: u16) -> Vec<u8> {
    let versions = zr_cluster::Versions::RELEASED;
    let mut rest = 0u64.to_le_bytes().to_vec();
    rest.extend_from_slice(&from.to_le_bytes());
    rest.extend_from_slice(&1u16.to_le_bytes());
    rest.extend_from_slice(&versions.lowest().to_le_bytes());
    rest.extend_from_slice(&versions.highest().to_le_bytes());
    rest.extend_from_slice(&[2, 12]);
    rest.extend_from_slice(&0u32.to_le_bytes());
    rest.extend_from_slice(&0u64.to_le_bytes());
    let len = (2 + 4 + rest.len()) as u32 | 1 << 31;
    let mut out = len.to_le_bytes().to_vec();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&zr_base::crc32c(&rest).to_le_bytes());
    out.extend_from_slice(&rest);
    out
}

/// Dials the node at `at` over TLS as a client of `config` that asks for
/// the replica named `server`, says it is replica `says`, says the hello of
/// that replica, and sends `bytes`. Returns the replica the node said it
/// is, if it said so, and the connection, which the test keeps open as long
/// as it likes, past the hello the node answered with.
fn intrude(
    at: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    server: &str,
    says: u16,
    bytes: &[u8],
) -> (Option<u16>, Intruder) {
    let tcp = TcpStream::connect(at).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    let name = ServerName::try_from(server.to_string()).unwrap();
    let conn = rustls::ClientConnection::new(config, name).unwrap();
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    let mut out = says.to_le_bytes().to_vec();
    out.extend_from_slice(&hello(says));
    out.extend_from_slice(bytes);
    // A node that refuses the peer may close the connection before all of
    // this is written.
    let _ = stream.write_all(&out).and_then(|()| stream.flush());
    let mut said = [0u8; 2];
    let said = stream
        .read_exact(&mut said)
        .ok()
        .map(|()| u16::from_le_bytes(said));
    if said.is_some() {
        // The node's hello, which it answers a hello with, once it has
        // taken the replica the certificate proved.
        let mut answer = [0u8; 40];
        let _ = stream.read_exact(&mut answer);
    }
    (said, stream)
}

#[test]
fn messages_go_both_ways_in_order_over_tls_links() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (la, ca) = group.node(0, ours.peer(0), LinkConfig::default());
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    for v in 1..=50 {
        assert!(la.send(1, AT, message(0, v)));
    }
    for v in 1..=5 {
        assert!(lb.send(0, AT, message(1, v)));
    }
    wait_for(|| cb.count() == 50 && ca.count() == 5);
    let there: Vec<(u16, u64)> = cb.got().iter().map(|m| (sender(m), view(m))).collect();
    assert_eq!(there, (1..=50).map(|v| (0, v)).collect::<Vec<_>>());
    let back: Vec<(u16, u64)> = ca.got().iter().map(|m| (sender(m), view(m))).collect();
    assert_eq!(back, (1..=5).map(|v| (1, v)).collect::<Vec<_>>());
    assert!(!la.send(0, AT, message(0, 51)));
    assert!(!la.send(3, AT, message(0, 51)));
    la.stop();
    lb.stop();
    let (a, b) = (la.stats(), lb.stats());
    assert_eq!((a.sent, a.received, a.dropped), (50, 5, 0), "{a:?}");
    assert_eq!((b.sent, b.received, b.dropped), (5, 50, 0), "{b:?}");
    assert_eq!((a.connects, a.failed, a.refused), (1, 0, 0), "{a:?}");
    assert_eq!((b.connects, b.failed, b.refused), (1, 0, 0), "{b:?}");
}

/// A message of the cluster from replica `from`, made `len` bytes long
/// with bytes that change from place to place, so that a byte lost, added
/// or moved shows.
fn long_message(from: u16, n: u64, len: usize) -> Bytes {
    let mut out = message(from, n).to_vec();
    let mut x = (n + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push(x as u8);
    }
    Bytes::from(out)
}

/// Checks that the messages `got` are those `sent`, naming the first
/// message and byte that differ rather than printing megabytes.
#[track_caller]
fn assert_same(got: &[Bytes], sent: &[Bytes]) {
    assert_eq!(got.len(), sent.len());
    for (n, (got, sent)) in got.iter().zip(sent).enumerate() {
        assert_eq!(got.len(), sent.len(), "the length of message {n}");
        let differs = got.iter().zip(sent.iter()).position(|(a, b)| a != b);
        assert_eq!(differs, None, "the first byte that differs in message {n}");
    }
}

#[test]
fn messages_longer_than_a_tls_record_arrive_whole_both_ways() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (la, ca) = group.node(0, ours.peer(0), LinkConfig::default());
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    // A record of TLS carries 16 KiB, rustls takes up to 64 KiB of a write
    // at a time, and a sender gathers up to 256 KiB to write at once: the
    // lengths fall on either side of each, up to 3 MiB.
    let lengths = [
        (16 << 10) - 1,
        (16 << 10) + 1,
        (64 << 10) + 3,
        (256 << 10) + 5,
        1 << 20,
        3 << 20,
    ];
    let there: Vec<Bytes> = lengths
        .iter()
        .zip(1..)
        .map(|(&len, n)| long_message(0, n, len))
        .collect();
    let back: Vec<Bytes> = lengths
        .iter()
        .rev()
        .zip(1..)
        .map(|(&len, n)| long_message(1, n, len))
        .collect();
    for message in &there {
        assert!(la.send(1, AT, message.clone()));
    }
    for message in &back {
        assert!(lb.send(0, AT, message.clone()));
    }
    wait_for(|| cb.count() == there.len() && ca.count() == back.len());
    assert_same(&cb.got(), &there);
    assert_same(&ca.got(), &back);
    la.stop();
    lb.stop();
    let (a, b) = (la.stats(), lb.stats());
    assert_eq!(
        (a.sent, a.received, a.dropped, a.refused),
        (6, 6, 0, 0),
        "{a:?}"
    );
    assert_eq!(
        (b.sent, b.received, b.dropped, b.refused),
        (6, 6, 0, 0),
        "{b:?}"
    );
    assert_eq!((a.connects, a.failed), (1, 0), "{a:?}");
    assert_eq!((b.connects, b.failed), (1, 0), "{b:?}");
}

#[test]
fn a_peer_that_renews_its_keys_on_a_link_is_still_heard() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    let replica_0 = client(&ours, Some(ours.issue(&[NAMES[0]])));
    let (said, mut conn) = intrude(
        lb.local_addr(),
        replica_0,
        NAMES[1],
        0,
        &frame(&[message(0, 1)]),
    );
    assert_eq!(said, Some(1));
    wait_for(|| cb.count() == 1);
    // TLS 1.3 renews the keys of a connection with a key update, which
    // rustls sends of itself before a key has carried too many records:
    // here one before each message...
    for v in 2..=4 {
        conn.conn.refresh_traffic_keys().unwrap();
        conn.write_all(&frame(&[message(0, v)])).unwrap();
        conn.flush().unwrap();
    }
    // ...and two with nothing between them.
    conn.conn.refresh_traffic_keys().unwrap();
    conn.conn.refresh_traffic_keys().unwrap();
    conn.write_all(&frame(&[message(0, 5)])).unwrap();
    conn.flush().unwrap();
    wait_for(|| cb.count() == 5);
    assert_eq!(
        cb.got().iter().map(view).collect::<Vec<_>>(),
        vec![1, 2, 3, 4, 5]
    );
    let stats = lb.stats();
    assert_eq!((stats.received, stats.refused), (5, 0), "{stats:?}");
}

#[test]
fn a_peer_without_a_certificate_from_the_group_is_refused_counted_and_carries_nothing() {
    let ours = Authority::new("ours");
    let theirs = Authority::new("theirs");
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), LinkConfig::default());
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    let says_replica_0 = frame(&[message(0, 1)]);

    // A client with no certificate at all.
    let (said, _conn) = intrude(
        lb.local_addr(),
        client(&ours, None),
        NAMES[1],
        0,
        &says_replica_0,
    );
    assert_eq!(said, None);
    wait_for(|| lb.stats().refused == 1);

    // One whose certificate names replica 0, from another authority.
    let (said, _conn) = intrude(
        lb.local_addr(),
        client(&ours, Some(theirs.issue(&[NAMES[0]]))),
        NAMES[1],
        0,
        &says_replica_0,
    );
    assert_eq!(said, None);
    wait_for(|| lb.stats().refused == 2);

    // A node of the group whose links are plain TCP.
    let plain = TcpLinks::new(
        0,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        group.peers.clone(),
        LinkConfig::default(),
    )
    .unwrap();
    plain.start(Arc::new(Collect::default())).unwrap();
    assert!(plain.send(1, AT, message(0, 1)));
    wait_for(|| lb.stats().refused == 3);
    plain.stop();

    // None of it arrived, and the node's own peers are still heard.
    assert_eq!(cb.count(), 0);
    assert!(la.send(1, AT, message(0, 2)));
    wait_for(|| cb.count() == 1);
    assert_eq!(view(&cb.got()[0]), 2);
    assert_eq!(lb.stats().received, 1);
}

#[test]
fn a_peer_whose_certificate_names_another_replica_is_refused_counted_and_carries_nothing() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), LinkConfig::default());
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    let cases: [(&[&str], u16); 5] = [
        // Replica 2's certificate, from a peer that says it is replica 0.
        (&[NAMES[2]], 0),
        // The node's own certificate.
        (&[NAMES[1]], 1),
        // One for a name that is no replica's.
        (&["replica-9.group.test"], 0),
        // One for two replicas.
        (&[NAMES[0], NAMES[2]], 0),
        // One for every name in the domain, which names them all.
        (&["*.group.test"], 0),
    ];
    for (n, (names, says)) in cases.into_iter().enumerate() {
        let (said, _conn) = intrude(
            lb.local_addr(),
            client(&ours, Some(ours.issue(names))),
            NAMES[1],
            says,
            &frame(&[message(says, 1)]),
        );
        assert_eq!(said, None, "a certificate for {names:?}");
        wait_for(|| lb.stats().refused == n as u64 + 1);
    }
    assert_eq!(cb.count(), 0);
    assert!(la.send(1, AT, message(0, 2)));
    wait_for(|| cb.count() == 1);
    assert_eq!(view(&cb.got()[0]), 2);
    assert_eq!(lb.stats().received, 1);
}

#[test]
fn a_peer_that_does_not_ask_for_the_protocol_of_the_links_is_refused() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    for (n, alpn) in [&[][..], &[&b"h2"[..]][..]].into_iter().enumerate() {
        let (said, _conn) = intrude(
            lb.local_addr(),
            client_with(&ours, Some(ours.issue(&[NAMES[0]])), alpn),
            NAMES[1],
            0,
            &frame(&[message(0, 1)]),
        );
        assert_eq!(said, None, "{alpn:?}");
        wait_for(|| lb.stats().refused == n as u64 + 1);
    }
    assert_eq!(cb.count(), 0);
    assert_eq!(lb.stats().received, 0);
}

#[test]
fn a_peer_whose_messages_name_another_sender_is_cut_off() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    let replica_0 = || client(&ours, Some(ours.issue(&[NAMES[0]])));
    // Replica 0 proves who it is, then sends a message from replica 2.
    let (said, _first) = intrude(
        lb.local_addr(),
        replica_0(),
        NAMES[1],
        0,
        &frame(&[message(2, 1)]),
    );
    assert_eq!(said, Some(1));
    wait_for(|| lb.stats().refused == 1);
    // Or one too short to name a sender.
    let (said, _second) = intrude(
        lb.local_addr(),
        replica_0(),
        NAMES[1],
        0,
        &frame(&[Bytes::from_static(b"abc")]),
    );
    assert_eq!(said, Some(1));
    wait_for(|| lb.stats().refused == 2);
    assert_eq!(cb.count(), 0);
    // Its own messages are taken.
    let (said, _third) = intrude(
        lb.local_addr(),
        replica_0(),
        NAMES[1],
        0,
        &frame(&[message(0, 2), message(0, 3)]),
    );
    assert_eq!(said, Some(1));
    wait_for(|| cb.count() == 2);
    assert_eq!(cb.got().iter().map(view).collect::<Vec<_>>(), vec![2, 3]);
    assert_eq!(lb.stats().refused, 2);
}

#[test]
fn a_node_will_not_send_to_a_peer_that_cannot_prove_it_is_the_replica_dialled() {
    let ours = Authority::new("ours");
    let cfg = LinkConfig {
        max_backoff: Duration::from_secs(60),
        ..LinkConfig::default()
    };
    let mut group = Group::new();
    // Replica 0 dials replica 1's address until it stops, so the group
    // keeps the address while it may.
    group.hold();
    let (la, _ca) = group.node(0, ours.peer(0), cfg);
    // Replica 2, with a certificate from the group's authority, listens
    // where replica 0 looks for replica 1.
    let (impostor, ci) = group.node(1, ours.peer(2), cfg);
    // Messages until four dials have failed, however long their setups
    // take. For each count k of failures, the instant before the last look
    // that saw fewer, and the instant after the first look that saw k or
    // more.
    let began = Instant::now();
    let mut fewer = [None; 5];
    let mut reached = [None; 5];
    let mut v = 0;
    loop {
        let ahead = Instant::now();
        let failed = la.stats().failed;
        let behind = Instant::now();
        for (k, (fewer, reached)) in fewer.iter_mut().zip(&mut reached).enumerate() {
            if failed < k as u64 {
                *fewer = Some(ahead);
            } else if reached.is_none() {
                *reached = Some(behind);
            }
        }
        if failed >= 4 {
            break;
        }
        assert!(began.elapsed() < PATIENCE, "{:?}", la.stats());
        v += 1;
        la.send(1, AT, message(0, v));
        std::thread::sleep(Duration::from_millis(2));
    }
    let stats = la.stats();
    let ms = began.elapsed().as_secs_f64() * 1000.0;
    // The dial after failure k waits for the pause that follows it, which
    // doubles from ten milliseconds, so failure k + 1 is seen no sooner
    // than that pause after the last look that had not seen failure k. A
    // slow machine only widens the gap.
    for (k, (fewer, reached)) in fewer.iter().zip(&reached[1..]).enumerate().skip(1) {
        let gap = reached.expect("seen") - fewer.expect("looked before");
        let pause = Duration::from_millis(10 << (k - 1));
        assert!(
            gap >= pause,
            "failure {} was seen {gap:?} after the last look without failure {k}, \
             within the pause of {pause:?}: {stats:?}",
            k + 1
        );
    }
    // Each failure is tried again after a pause that doubles from ten
    // milliseconds, the links' first pause, so in `ms` there are at most
    // this many.
    let most = 1 + (ms / 10.0 + 1.0).log2().floor() as u64;
    assert!(
        stats.failed <= most,
        "{} failures in {ms:.0} ms: {stats:?}",
        stats.failed
    );
    // Every message was dropped; none went to the impostor. Once each is
    // counted, no dial is under way, and the pause after the last failure
    // has begun.
    wait_for(|| la.stats().dropped == v);
    // A failed dial is tried again for the first message that comes once
    // its pause has passed, which is ten milliseconds after the first
    // failure and twice as long after each next one: a message sent that
    // long after the failure is not dropped unsent but dialled for. Twice.
    for _ in 0..2 {
        let failed = la.stats().failed;
        std::thread::sleep(Duration::from_millis(10 << (failed - 1)));
        v += 1;
        assert!(la.send(1, AT, message(0, v)));
        wait_for(|| la.stats().dropped == v);
        let stats = la.stats();
        assert_eq!(stats.failed, failed + 1, "{stats:?}");
    }
    let stats = la.stats();
    assert_eq!((stats.connects, stats.sent), (0, 0), "{stats:?}");
    // Replica 0 turned the impostor down, which the impostor counts as a
    // setup its peer abandoned.
    wait_for(|| impostor.stats().abandoned >= 1);
    assert_eq!(impostor.stats().received, 0);
    assert_eq!(ci.count(), 0);
}

#[test]
fn a_bad_record_closes_that_connection_only_and_is_counted() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), LinkConfig::default());
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    assert!(la.send(1, AT, message(0, 1)));
    wait_for(|| cb.count() == 1);
    // A second connection, from replica 2, which no node runs here, proves
    // who it is and is heard...
    let (said, mut conn) = intrude(
        lb.local_addr(),
        client(&ours, Some(ours.issue(&[NAMES[2]]))),
        NAMES[1],
        2,
        &frame(&[message(2, 2)]),
    );
    assert_eq!(said, Some(1));
    wait_for(|| cb.count() == 2);
    // ...until a record on it does not decrypt.
    let mut record = vec![0x17, 0x03, 0x03, 0x00, 0x20];
    record.extend_from_slice(&[0xa5; 32]);
    conn.sock.write_all(&record).unwrap();
    wait_for(|| lb.stats().refused == 1);
    // The node said why, and closed it.
    assert!(!matches!(conn.read(&mut [0u8; 8]), Ok(n) if n > 0));
    // The first connection carries on.
    assert!(la.send(1, AT, message(0, 3)));
    wait_for(|| cb.count() == 3);
    assert_eq!(cb.got().iter().map(view).collect::<Vec<_>>(), vec![1, 2, 3]);
    let stats = la.stats();
    assert_eq!((stats.connects, stats.failed), (1, 0), "{stats:?}");
    assert_eq!(lb.stats().refused, 1);
}

#[test]
fn a_peer_that_sends_a_message_too_long_over_tls_is_cut_off() {
    let ours = Authority::new("ours");
    let cfg = LinkConfig {
        max_message: 64,
        ..LinkConfig::default()
    };
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), cfg);
    let (lb, cb) = group.node(1, ours.peer(1), cfg);
    assert!(la.send(1, AT, message(0, 1)));
    wait_for(|| cb.count() == 1);
    // A peer of the group sends one longer than the node takes.
    assert!(la.send(1, AT, Bytes::from(vec![0u8; 65])));
    wait_for(|| lb.stats().refused == 1);
    // It is heard again once it has dialled anew.
    let deadline = Instant::now() + PATIENCE;
    let mut v = 1;
    while cb.count() < 2 {
        assert!(Instant::now() < deadline, "not heard again");
        v += 1;
        la.send(1, AT, message(0, v));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(la.stats().connects, 2);
    // A peer that says a message is longer than any is cut off before it
    // sends it.
    let (said, _conn) = intrude(
        lb.local_addr(),
        client(&ours, Some(ours.issue(&[NAMES[0]]))),
        NAMES[1],
        0,
        &u32::MAX.to_le_bytes(),
    );
    assert_eq!(said, Some(1));
    wait_for(|| lb.stats().refused == 2);
    assert!(cb.got().iter().all(|m| m.len() <= 64));
}

#[test]
fn a_peer_that_cannot_be_reached_over_tls_costs_dropped_messages_and_nothing_more() {
    let ours = Authority::new("ours");
    let cfg = LinkConfig {
        queue: 4,
        ..LinkConfig::default()
    };
    let mut group = Group::new();
    group.close(1);
    let (la, _ca) = group.node(0, ours.peer(0), cfg);
    let (_lc, cc) = group.node(2, ours.peer(2), cfg);
    let mut taken = 0;
    for _ in 0..1000 {
        taken += u64::from(la.send(1, AT, message(0, 1)));
    }
    // The queue holds four at most; the rest were dropped at once.
    assert!(taken < 1000);
    wait_for(|| la.stats().dropped == 1000);
    // The rest of the group is reached as before.
    assert!(la.send(2, AT, message(0, 2)));
    wait_for(|| cc.count() == 1);
    // A link counts a message as sent once its write has returned, which
    // may be after the peer has read it.
    wait_for(|| la.stats().sent >= 1);
    let stats = la.stats();
    assert_eq!(
        (stats.sent, stats.connects, stats.refused),
        (1, 1, 0),
        "{stats:?}"
    );
    assert!(stats.failed >= 1, "{stats:?}");
}

/// Sends messages from replica 0 to replica 1 until one arrives, as the
/// protocol sends again what matters.
#[track_caller]
fn until_heard(la: &TlsLinks, cb: &Collect) {
    let deadline = Instant::now() + PATIENCE;
    let mut v = 100;
    while cb.count() == 0 {
        assert!(Instant::now() < deadline, "never heard");
        v += 1;
        la.send(1, AT, message(0, v));
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn connections_that_say_nothing_hold_the_inbound_slots_only_until_their_setup_times_out() {
    let ours = Authority::new("ours");
    // Three slots, of which one address may hold two with connections that
    // have not proved which replica they are.
    let cfg = LinkConfig {
        max_inbound: 3,
        max_unproven_per_address: 2,
        ..LinkConfig::default()
    };
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), cfg);
    let (lb, cb) = group.node(1, ours.peer(1), cfg);
    // The clock starts before the connections exist, so before the node
    // starts the setup clock of either: the node may take a connection in
    // and start its clock before `connect` has returned here, and on a busy
    // machine this thread may wait long after that to run again.
    let began = Instant::now();
    // Two connections that never begin a handshake take all the slots
    // their address may hold...
    let mut silent: Vec<TcpStream> = (0..2)
        .map(|_| TcpStream::connect(lb.local_addr()).unwrap())
        .collect();
    // ...so a third is closed at once.
    let mut third = TcpStream::connect(lb.local_addr()).unwrap();
    wait_for(|| lb.stats().refused == 1);
    third.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(!matches!(third.read(&mut [0u8; 1]), Ok(n) if n > 0));
    // The node closes them when their setup has taken two seconds.
    for conn in &mut silent {
        conn.set_read_timeout(Some(PATIENCE)).unwrap();
        assert!(!matches!(conn.read(&mut [0u8; 1]), Ok(n) if n > 0));
    }
    let held = began.elapsed();
    assert!(
        held >= Duration::from_millis(1900) && held < Duration::from_secs(10),
        "{held:?}"
    );
    wait_for(|| lb.stats().refused >= 3);
    // Then a peer of the group gets a slot.
    until_heard(&la, &cb);
    assert_eq!(la.stats().connects, 1);
}

#[test]
fn stopping_tls_links_ends_their_threads_even_in_the_middle_of_a_setup() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    // Replica 1's address takes connections and never answers.
    let mute = group.listeners[1].take().unwrap();
    let (la, _ca) = group.node(0, ours.peer(0), LinkConfig::default());
    let (lc, _cc) = group.node(2, ours.peer(2), LinkConfig::default());
    // Replica 0 dials replica 1, which says nothing back...
    assert!(la.send(1, AT, message(0, 1)));
    // ...and replica 2 takes a connection that says nothing.
    let connected = Instant::now();
    let mut quiet = TcpStream::connect(lc.local_addr()).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    la.stop();
    lc.stop();
    // The setup on replica 2 ended with the stop. The time only guards
    // against a hang: on a loaded machine a stop may take longer than the
    // two seconds a setup has, so what proves that the stop ended both
    // setups, and not their deadline, are the counts below. A setup that
    // runs out of time is counted as refused at the end that took it and
    // as failed at the end that dialled.
    quiet.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(!matches!(quiet.read(&mut [0u8; 1]), Ok(n) if n > 0));
    let closed = connected.elapsed();
    assert!(closed < Duration::from_secs(10), "{closed:?}");
    // A setup cut short by a stop is not counted against the peer.
    let (a, c) = (la.stats(), lc.stats());
    assert_eq!((a.connects, a.failed, a.sent), (0, 0, 0), "{a:?}");
    assert_eq!((c.refused, c.abandoned), (0, 0), "{c:?}");
    drop(mute);
}

/// How long a test waits to see a connection closed: long past the two
/// seconds a setup may take, short of [`PATIENCE`].
const CLOSE_WITHIN: Duration = Duration::from_secs(10);

/// Checks what a read of a connection the node should have closed found:
/// the end of the stream, or an error, and not a read that only timed out.
#[track_caller]
fn gone(read: io::Result<usize>) {
    match read {
        Ok(0) => {}
        Err(e)
            if !matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) => {}
        other => panic!("the node did not close the connection: {other:?}"),
    }
}

/// Checks that the node closes `conn` within [`CLOSE_WITHIN`].
#[track_caller]
fn closed(conn: &mut TcpStream) {
    match conn.set_read_timeout(Some(CLOSE_WITHIN)) {
        Ok(()) => gone(conn.read(&mut [0u8; 1])),
        // macOS refuses an option on a socket whose connection the peer has
        // already reset, with EINVAL: the node closed it.
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {}
        Err(e) => panic!("the read timeout could not be set: {e}"),
    }
}

/// How often a [`Drip`] sends a byte: far more often than a read of the
/// node times out.
const DRIP_EVERY: Duration = Duration::from_millis(5);

/// A connection to a node that begins a TLS record of 12 KiB, the first of
/// a handshake, and then brings it a byte at a time, one every
/// [`DRIP_EVERY`], from a thread of its own: it would take a minute to
/// finish the record. Each byte leaves as it is written, without waiting
/// for the node to acknowledge the one before, which can take some 40 ms
/// and would leave pauses near a read's timeout. It stops when dropped, or
/// when the node closes the connection.
struct Drip {
    conn: TcpStream,
    stop: Arc<AtomicBool>,
    /// How many bytes it has written.
    written: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl Drip {
    fn start(to: SocketAddr) -> Drip {
        let conn = TcpStream::connect(to).unwrap();
        conn.set_nodelay(true).unwrap();
        let mut out = conn.try_clone().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let written = Arc::new(AtomicU64::new(0));
        let (stopping, writing) = (stop.clone(), written.clone());
        let thread = std::thread::spawn(move || {
            let header = [0x16, 0x03, 0x01, 0x30, 0x00];
            let mut sent = out.write_all(&header).map(|()| header.len());
            while let Ok(n) = sent {
                writing.fetch_add(n as u64, Ordering::Relaxed);
                if stopping.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(DRIP_EVERY);
                sent = out.write_all(&[0]).map(|()| 1);
            }
        });
        Drip {
            conn,
            stop,
            written,
            thread: Some(thread),
        }
    }

    fn written(&self) -> u64 {
        self.written.load(Ordering::Relaxed)
    }
}

impl Drop for Drip {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[test]
fn a_setup_whose_bytes_come_one_at_a_time_is_closed_when_its_two_seconds_are_up() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), LinkConfig::default());
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    // The clock starts before the connection exists, as above.
    let began = Instant::now();
    let mut drip = Drip::start(lb.local_addr());
    // The node has taken it: it holds a slot and has proved nothing.
    wait_for(|| lb.stats().inbound_unproven == 1);
    // Its bytes keep coming, yet the node closes it when its setup has
    // taken two seconds. The node does so within a read's timeout, 50 ms,
    // of the two seconds; the test allows far more, for a busy machine.
    closed(&mut drip.conn);
    let held = began.elapsed();
    println!("closed after {held:?}");
    assert!(
        held >= Duration::from_millis(1900) && held < CLOSE_WITHIN,
        "{held:?}"
    );
    wait_for(|| lb.stats().refused == 1);
    // Its slot is given back, and a peer of the group takes one.
    wait_for(|| lb.stats().inbound == 0);
    until_heard(&la, &cb);
    let stats = lb.stats();
    assert_eq!(
        (stats.inbound, stats.inbound_unproven, stats.refused),
        (1, 0, 1),
        "{stats:?}"
    );
}

#[test]
fn stopping_tls_links_ends_a_setup_whose_bytes_come_one_at_a_time() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (lb, _cb) = group.node(1, ours.peer(1), LinkConfig::default());
    let mut drip = Drip::start(lb.local_addr());
    wait_for(|| lb.stats().inbound_unproven == 1);
    // The node took the connection before its thread for it began the
    // setup: twenty more bytes, some 100 ms, make sure the setup is under
    // way, and still far from its two seconds, when the links stop.
    let taken = drip.written();
    wait_for(|| drip.written() >= taken + 20);
    let stopping = Instant::now();
    lb.stop();
    // The setup ends with the stop, within a read's timeout of it; the
    // test allows far more, for a busy machine.
    closed(&mut drip.conn);
    println!("closed {:?} after the stop", stopping.elapsed());
    // It gives its slot back, and is not counted against the peer.
    wait_for(|| lb.stats().inbound == 0);
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.abandoned), (0, 0), "{stats:?}");
}

#[test]
fn a_hello_whose_record_comes_one_byte_at_a_time_after_the_setup_is_closed_when_its_two_seconds_are_up()
 {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    // The clock starts before the connection exists, as above.
    let began = Instant::now();
    let tcp = TcpStream::connect(lb.local_addr()).unwrap();
    tcp.set_nodelay(true).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    let name = ServerName::try_from(NAMES[1].to_string()).unwrap();
    let config = client(&ours, Some(ours.issue(&[NAMES[0]])));
    let mut stream =
        rustls::StreamOwned::new(rustls::ClientConnection::new(config, name).unwrap(), tcp);
    // Replica 0 proves who it is and says so, and hears the node say who
    // it is: the setup is done.
    stream.write_all(&0u16.to_le_bytes()).unwrap();
    stream.flush().unwrap();
    let mut said = [0u8; 2];
    stream.read_exact(&mut said).unwrap();
    assert_eq!(u16::from_le_bytes(said), 1);
    // Then its hello, at the head of a record of 12 KiB that comes a byte
    // at a time, one every 5 ms: a minute to come whole. Each byte comes
    // long before a read of the node times out.
    let mut plain = hello(0);
    plain.resize(12 << 10, 0);
    stream.conn.writer().write_all(&plain).unwrap();
    let mut record = Vec::new();
    while stream.conn.wants_write() {
        stream.conn.write_tls(&mut record).unwrap();
    }
    let mut out = stream.sock.try_clone().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let dripping = std::thread::spawn({
        let stop = stop.clone();
        move || {
            for byte in record {
                if stop.load(Ordering::Relaxed) || out.write_all(&[byte]).is_err() {
                    break;
                }
                std::thread::sleep(DRIP_EVERY);
            }
        }
    });
    // The node closes it when its two seconds from the connection are up,
    // within a read's timeout; the test allows far more, for a busy
    // machine.
    stream.sock.set_read_timeout(Some(CLOSE_WITHIN)).unwrap();
    gone(stream.read(&mut [0u8; 1]));
    let held = began.elapsed();
    stop.store(true, Ordering::Relaxed);
    dripping.join().unwrap();
    println!("closed after {held:?}");
    assert!(
        held >= Duration::from_millis(1900) && held < CLOSE_WITHIN,
        "{held:?}"
    );
    wait_for(|| lb.stats().refused == 1);
    wait_for(|| lb.stats().inbound == 0);
    let stats = lb.stats();
    assert_eq!((stats.received, cb.count()), (0, 0), "{stats:?}");
}

/// The first bytes of a TLS handshake from replica 0 to replica 1, as
/// replica 0's links send them.
fn client_hello(ours: &Authority) -> Vec<u8> {
    let config = client(ours, Some(ours.issue(&[NAMES[0]])));
    let name = ServerName::try_from(NAMES[1].to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(config, name).unwrap();
    let mut hello = Vec::new();
    conn.write_tls(&mut hello).unwrap();
    hello
}

#[test]
fn a_connection_its_peer_gave_up_on_during_its_setup_is_not_counted_as_refused() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    // Replica 0 dials replica 1 before replica 1's links have started, as
    // in a group whose replicas start one after another: the system takes
    // the connection into the queue of replica 1's listener, where its
    // handshake waits, and replica 0 gives up on it and closes it.
    let mut early = TcpStream::connect(group.peers[1]).unwrap();
    early.write_all(&client_hello(&ours)).unwrap();
    drop(early);
    // Then replica 1 starts, and takes that connection first, and replica
    // 0 dials it again and is heard.
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    let (la, _ca) = group.node(0, ours.peer(0), LinkConfig::default());
    until_heard(&la, &cb);
    // The first connection has ended once replica 0's is the only one.
    wait_for(|| {
        let stats = lb.stats();
        (stats.inbound, stats.inbound_unproven) == (1, 0)
    });
    // A connection that says nothing and is closed before its setup ends.
    let quiet = TcpStream::connect(lb.local_addr()).unwrap();
    wait_for(|| lb.stats().inbound_unproven == 1);
    drop(quiet);
    wait_for(|| lb.stats().inbound_unproven == 0);
    // Neither was a setup the node refused: each is counted as abandoned.
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.abandoned), (0, 2), "{stats:?}");
    assert_eq!(la.stats().connects, 1, "{:?}", la.stats());
}

#[test]
fn a_newer_connection_that_proves_the_same_replica_replaces_the_older() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    let (lb, cb) = group.node(1, ours.peer(1), LinkConfig::default());
    let replica_0 = || client(&ours, Some(ours.issue(&[NAMES[0]])));
    // Replica 0 proves who it is, then says nothing, as a connection whose
    // replica went away without a word would...
    let (said, mut older) = intrude(lb.local_addr(), replica_0(), NAMES[1], 0, &[]);
    assert_eq!(said, Some(1));
    wait_for(|| {
        let stats = lb.stats();
        (stats.inbound, stats.inbound_unproven) == (1, 0)
    });
    // ...and dials anew while it is still open, and is heard.
    let (said, mut newer) = intrude(
        lb.local_addr(),
        replica_0(),
        NAMES[1],
        0,
        &frame(&[message(0, 1)]),
    );
    assert_eq!(said, Some(1));
    wait_for(|| cb.count() == 1);
    // The older is closed and gives its slot back, and is not counted as
    // refused.
    older.sock.set_read_timeout(Some(CLOSE_WITHIN)).unwrap();
    gone(older.read(&mut [0u8; 1]));
    wait_for(|| lb.stats().inbound == 1);
    // The newer carries on.
    newer.write_all(&frame(&[message(0, 2)])).unwrap();
    newer.flush().unwrap();
    wait_for(|| cb.count() == 2);
    assert_eq!(cb.got().iter().map(view).collect::<Vec<_>>(), vec![1, 2]);
    let stats = lb.stats();
    assert_eq!(
        (stats.inbound, stats.inbound_unproven, stats.refused),
        (1, 0, 0),
        "{stats:?}"
    );
}

/// Timers for a group that notices a lost primary quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

/// Sends a request to the group as a client that follows refusals would,
/// until a node answers it.
#[track_caller]
fn ask(
    nodes: &[Runtime<Ledger>],
    mut send: impl FnMut(&Runtime<Ledger>) -> Outcome<Ledger>,
) -> Outcome<Ledger> {
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0;
    loop {
        assert!(Instant::now() < deadline, "no node took the request");
        let outcome = send(&nodes[at]);
        let Outcome::Refused(refusal) = &outcome else {
            return outcome;
        };
        match refusal.code {
            RefusalCode::NotLeader => match refusal.leader.map(usize::from) {
                Some(leader) if leader != at && leader < nodes.len() => at = leader,
                _ => {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(2));
                }
            },
            RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                at = (at + 1) % nodes.len();
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => panic!("unexpected refusal {refusal:?}"),
        }
    }
}

#[track_caller]
fn deposit(nodes: &[Runtime<Ledger>], key: &str, idem: u128, amount: u64) -> u64 {
    let outcome = ask(nodes, |node| {
        node.handle()
            .command_once(key, IdemKey(idem), Command::Deposit(amount))
            .wait()
    });
    match outcome {
        Outcome::Accepted {
            reply: Balance(balance),
            ..
        } => balance,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

#[track_caller]
fn balance(nodes: &[Runtime<Ledger>], key: &str) -> u64 {
    let outcome = ask(nodes, |node| {
        node.handle().query(key, Query::Balance).wait()
    });
    match outcome {
        Outcome::Answer {
            answer: Answer(balance),
            ..
        } => balance,
        other => panic!("expected an answer, got {other:?}"),
    }
}

#[test]
fn a_group_of_three_over_tls_on_one_machine_decides_for_every_partition() {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    // The replicas stop one at a time and go on sending to each other until
    // they do, so the group keeps their ports until all have stopped.
    group.hold();
    let mut links = Vec::new();
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let tls = Arc::new(group.links(usize::from(me), ours.peer(me), LinkConfig::default()));
            links.push(tls.clone());
            let mut cfg = GroupConfig::new(11, me, 3, GROUP_SEED);
            cfg.new_group = true;
            cfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(4)
                .memory()
                .group(cfg, tls)
                .start()
                .unwrap()
        })
        .collect();
    // Two keys in each of the four partitions, as the group's seed places
    // them, so that the group of each has commands to decide.
    let mut keys = Vec::new();
    for partition in 0..4 {
        let handle = nodes[0].handle();
        let its = (0..)
            .map(|i| format!("key-{i}"))
            .filter(|key| handle.partition_of(key.as_bytes()) == partition);
        keys.extend(its.take(2));
    }
    let mut sums = vec![0u64; keys.len()];
    for i in 0..60u64 {
        let at = (i % keys.len() as u64) as usize;
        sums[at] += i;
        assert_eq!(deposit(&nodes, &keys[at], u128::from(i) + 1, i), sums[at]);
    }
    for (key, sum) in keys.iter().zip(sums) {
        assert_eq!(balance(&nodes, key), sum);
    }
    drop(nodes);
    for tls in links {
        let stats = tls.stats();
        assert!(stats.sent > 0 && stats.received > 0, "{stats:?}");
        // Every message of the protocol names the replica that sent it,
        // so none was cut off for naming another. A dial that a replica
        // gave up on while its peer was still starting is abandoned, and
        // not counted here.
        assert_eq!(stats.refused, 0, "{stats:?}");
    }
}

/// A node's side of its links that places keys as it is made to, and keeps
/// what arrives and what it is told of the peers it refused.
struct Placed {
    placement: KeyPlacement,
    got: Collect,
    refused: Mutex<Vec<String>>,
}

impl Placed {
    fn new(placement: KeyPlacement) -> Arc<Placed> {
        Arc::new(Placed {
            placement,
            got: Collect::default(),
            refused: Mutex::new(Vec::new()),
        })
    }

    fn refused(&self) -> Vec<String> {
        self.refused.lock().unwrap().clone()
    }
}

impl Inbound for Placed {
    fn deliver(&self, version: u16, message: Bytes) {
        self.got.deliver(version, message);
    }

    fn placement(&self) -> KeyPlacement {
        self.placement
    }

    fn peer_refused(&self, why: String) {
        self.refused.lock().unwrap().push(why);
    }
}

/// What a test names a seed by: the hex of its fingerprint.
fn hex(seed: zr_core::RoutingSeed) -> String {
    format!("{:016x}", seed.fingerprint())
}

#[test]
fn tls_links_whose_nodes_place_keys_otherwise_carry_nothing_and_say_which() {
    let ours = Authority::new("ours");
    let by_seed = (
        KeyPlacement::new(4, GROUP_SEED),
        KeyPlacement::new(4, OTHER_SEED),
        [hex(GROUP_SEED), hex(OTHER_SEED)],
    );
    let by_count = (
        KeyPlacement::new(4, GROUP_SEED),
        KeyPlacement::new(8, GROUP_SEED),
        ["4 partitions".to_string(), "8 partitions".to_string()],
    );
    for (a, b, names) in [by_seed, by_count] {
        let mut group = Group::new();
        group.hold();
        let la = group.links(0, ours.peer(0), LinkConfig::default());
        let lb = group.links(1, ours.peer(1), LinkConfig::default());
        let (na, nb) = (Placed::new(a), Placed::new(b));
        la.start(na.clone()).unwrap();
        lb.start(nb.clone()).unwrap();
        // Long enough for each to dial the other a few times.
        let until = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < until {
            la.send(1, AT, message(0, 1));
            lb.send(0, AT, message(1, 1));
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(na.got.count(), 0, "replica 0 took a message");
        assert_eq!(nb.got.count(), 0, "replica 1 took a message");
        // No connection was made, and a refused setup is a failed one,
        // after which the pause before the next dial doubles from 10 ms.
        for links in [&la, &lb] {
            let stats = links.stats();
            assert_eq!((stats.connects, stats.sent), (0, 0), "{stats:?}");
            assert!(stats.failed <= 10, "{stats:?}");
        }
        wait_for(|| {
            !na.refused().is_empty()
                && !nb.refused().is_empty()
                && la.stats().misplaced > 0
                && lb.stats().misplaced > 0
        });
        // Each names the replica its setup proved, and both placements.
        for (node, peer) in [(&na, "replica 1"), (&nb, "replica 0")] {
            let why = &node.refused()[0];
            assert!(why.contains(peer), "{why}");
            for name in &names {
                assert!(why.contains(name.as_str()), "{why}");
            }
        }
        for links in [&la, &lb] {
            let stats = links.stats();
            assert_eq!(stats.received, 0, "{stats:?}");
        }
        la.stop();
        lb.stop();
    }
}

#[test]
fn a_replica_given_another_seed_on_an_empty_directory_starts_and_every_link_to_it_is_refused_by_name()
 {
    let ours = Authority::new("ours");
    let mut group = Group::new();
    group.hold();
    let root = std::env::temp_dir().join(format!("zr-other-seed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut links = Vec::new();
    // Replica 2 is given another seed than the others, on a directory of
    // its own that is empty: nothing at its start can tell.
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let tls = Arc::new(group.links(usize::from(me), ours.peer(me), LinkConfig::default()));
            links.push(tls.clone());
            let seed = if me == 2 { OTHER_SEED } else { GROUP_SEED };
            let mut cfg = GroupConfig::new(11, me, 3, seed);
            cfg.new_group = true;
            cfg.tune = quick;
            let builder = Runtime::builder(Ledger).partitions(4);
            let builder = if me == 2 {
                builder.dir(&root)
            } else {
                builder.memory()
            };
            builder.group(cfg, tls).start().unwrap()
        })
        .collect();
    // It records the seed it was given, with its number of partitions.
    let recorded = std::fs::read_to_string(root.join("partitions")).unwrap();
    assert_eq!(
        recorded,
        format!("4\nseed siphash-1-3 {}\n", "09".repeat(16))
    );

    // The other two decide without it, for every partition.
    let (two, _) = nodes.split_at(2);
    let mut keys = Vec::new();
    for partition in 0..4 {
        let handle = two[0].handle();
        let its = (0..)
            .map(|i| format!("key-{i}"))
            .filter(|key| handle.partition_of(key.as_bytes()) == partition);
        keys.extend(its.take(1));
    }
    for (i, key) in keys.iter().enumerate() {
        assert_eq!(deposit(two, key, i as u128 + 1, 5), 5);
    }

    // Each side refuses the other's connections, and names it and both
    // seeds.
    let told = |node: &Runtime<Ledger>| node.handle().health().peers_refused;
    wait_for(|| nodes.iter().all(|node| !told(node).is_empty()));
    // Each refused peer is named once, however often it dials.
    wait_for(|| links[..2].iter().all(|tls| tls.stats().misplaced >= 2));
    for node in two {
        let told = told(node);
        assert_eq!(told.len(), 1, "{told:?}");
        let why = &told[0];
        assert!(why.contains("replica 2"), "{why}");
        assert!(why.contains(&hex(OTHER_SEED)), "{why}");
        assert!(why.contains(&hex(GROUP_SEED)), "{why}");
    }
    let told = told(&nodes[2]);
    assert!(told.len() <= 2, "{told:?}");
    for why in &told {
        assert!(why.contains(&hex(GROUP_SEED)), "{why}");
        assert!(why.contains(&hex(OTHER_SEED)), "{why}");
    }
    // A refused peer does not make a node unhealthy.
    assert!(nodes[0].handle().health().is_ok());
    drop(nodes);
    for tls in links {
        assert!(tls.stats().misplaced > 0, "{:?}", tls.stats());
    }
    let _ = std::fs::remove_dir_all(&root);
}

fn peer_tls(
    ca: &Authority,
    me: u16,
    names: &[&str],
    identity: TlsSettings,
) -> Result<PeerTls, ServerError> {
    PeerTls::new(me, names, ca.der(), identity)
}

#[test]
fn peer_tls_refuses_what_its_peers_would_refuse() {
    let ours = Authority::new("ours");
    let theirs = Authority::new("theirs");
    // What it takes: a certificate from the group's authority for this
    // replica's name, which may be an address.
    let tls = peer_tls(&ours, 1, &NAMES, ours.issue(&[NAMES[1]])).unwrap();
    assert_eq!(tls.me(), 1);
    let by_address = ["10.0.0.1", "10.0.0.2"];
    assert!(peer_tls(&ours, 0, &by_address, ours.issue(&["10.0.0.1"])).is_ok());

    use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
    let refused = [
        (
            "for servers only",
            ours.issue_with(&[NAMES[1]], |p| p.extended_key_usages = vec![ServerAuth]),
        ),
        (
            "for clients only",
            ours.issue_with(&[NAMES[1]], |p| p.extended_key_usages = vec![ClientAuth]),
        ),
        (
            "that has expired",
            ours.issue_with(&[NAMES[1]], |p| {
                p.not_after = rcgen::date_time_ymd(2000, 1, 1);
            }),
        ),
        ("from another authority", theirs.issue(&[NAMES[1]])),
        ("for another replica", ours.issue(&[NAMES[2]])),
        ("for two replicas", ours.issue(&[NAMES[1], NAMES[2]])),
        (
            "for every name in the domain",
            ours.issue(&["*.group.test"]),
        ),
    ];
    for (what, identity) in refused {
        match peer_tls(&ours, 1, &NAMES, identity) {
            Err(ServerError::Tls(_)) => {}
            other => panic!("a certificate {what} gave {other:?}"),
        }
    }
    // A group without an authority.
    let no_authority = PeerTls::new(1, &NAMES, Vec::new(), ours.issue(&[NAMES[1]]));
    assert!(
        matches!(no_authority, Err(ServerError::Tls(_))),
        "{no_authority:?}"
    );
    // Names that cannot tell the replicas apart, or leave one out.
    let wrong: [(u16, &[&str]); 3] = [
        (3, &NAMES),
        (0, &[NAMES[0], NAMES[0]]),
        (0, &[NAMES[0], "not a name!"]),
    ];
    for (me, names) in wrong {
        match peer_tls(&ours, me, names, ours.issue(&[NAMES[0]])) {
            Err(ServerError::Config(_)) => {}
            other => panic!("replica {me} of {names:?} gave {other:?}"),
        }
    }
}

#[test]
fn peer_tls_is_read_from_pem_files() {
    let ours = Authority::new("ours");
    let dir = std::env::temp_dir().join(format!("zr-peer-pem-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (ca, cert, key) = (
        dir.join("ca.pem"),
        dir.join("node.pem"),
        dir.join("node-key.pem"),
    );
    let (node_cert, node_key) = ours.make(&[NAMES[2]], |_| {});
    std::fs::write(&ca, ours.cert.pem()).unwrap();
    std::fs::write(&cert, node_cert.pem()).unwrap();
    std::fs::write(&key, node_key.serialize_pem()).unwrap();
    let tls = PeerTls::from_pem_files(2, &NAMES, &ca, &cert, &key).unwrap();
    assert_eq!(tls.me(), 2);
    // A file of the authority with no certificate in it, and one that is
    // not there.
    let missing = dir.join("missing.pem");
    for authority in [&key, &missing] {
        let got = PeerTls::from_pem_files(2, &NAMES, authority, &cert, &key);
        assert!(matches!(got, Err(ServerError::Tls(_))), "{got:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The address the connections of a [`Flood`] come from: on the loopback
/// interface, as the nodes here are, but another address than theirs.
const FLOOD_FROM: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));

/// A socket bound to `from`, for a connection to `to`.
fn bound(from: IpAddr, to: SocketAddr) -> io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let socket = Socket::new(Domain::for_address(to), Type::STREAM, Some(Protocol::TCP))?;
    socket.bind(&SockAddr::from(SocketAddr::new(from, 0)))?;
    Ok(socket)
}

/// A connection to `to` from `from`, which says nothing.
fn connect_from(from: IpAddr, to: SocketAddr) -> io::Result<TcpStream> {
    let socket = bound(from, to)?;
    socket.connect_timeout(&to.into(), Duration::from_secs(1))?;
    Ok(TcpStream::from(socket))
}

/// Connections from [`FLOOD_FROM`] to one node that say nothing, kept open
/// by a thread of their own: as soon as the node closes one, the thread
/// opens another, so that the address holds every slot the node lets it
/// hold. It stops when dropped.
struct Flood {
    stop: Arc<AtomicBool>,
    /// How many of its connections the node has closed.
    closed: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl Flood {
    /// Starts keeping up to `most` connections open to `to`. None where
    /// [`FLOOD_FROM`] cannot be bound, as on macOS unless it is set up; on
    /// Linux it fails instead, as [`loopback`] does.
    fn start(to: SocketAddr, most: usize) -> Option<Flood> {
        match bound(FLOOD_FROM, to) {
            Ok(_) => {}
            Err(e) if cfg!(target_os = "linux") => panic!("{FLOOD_FROM} cannot be bound: {e}"),
            Err(e) => {
                println!("skipped: {FLOOD_FROM} cannot be bound on this system: {e}");
                return None;
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let closed = Arc::new(AtomicU64::new(0));
        let (stopping, closing) = (stop.clone(), closed.clone());
        let thread = std::thread::spawn(move || {
            let mut held: Vec<TcpStream> = Vec::new();
            while !stopping.load(Ordering::Relaxed) {
                // The connections the node has closed: a read that does not
                // only find nothing waiting finds the end or an error.
                held.retain_mut(|conn| {
                    let open = matches!(
                        conn.read(&mut [0u8; 1]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock
                    );
                    if !open {
                        closing.fetch_add(1, Ordering::Relaxed);
                    }
                    open
                });
                // One new connection at a time, with a pause, so that what
                // the node refuses at once costs it little.
                if held.len() < most
                    && let Ok(conn) = connect_from(FLOOD_FROM, to)
                {
                    conn.set_nonblocking(true).unwrap();
                    held.push(conn);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        Some(Flood {
            stop,
            closed,
            thread: Some(thread),
        })
    }

    fn closed(&self) -> u64 {
        self.closed.load(Ordering::Relaxed)
    }
}

impl Drop for Flood {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Checks that replica 1 hears replica 0, which sends as the protocol does,
/// again until a message arrives, on the first connection replica 0 makes:
/// the first message heard is the first sent, and replica 0 has made one
/// connection, with no failure. A connection the node refused shows at
/// once: replica 0's setup fails, over TLS in its handshake, over plain
/// links for want of an answer to its hello. `stats` are replica 0's.
/// Returns how long the first message took to arrive.
#[track_caller]
fn heard_on_the_first_connection(
    la: &dyn PeerLinks,
    stats: &dyn Fn() -> LinkStats,
    cb: &Collect,
) -> Duration {
    let began = Instant::now();
    let mut v = 100;
    while cb.count() == 0 {
        let now = stats();
        assert!(now.failed == 0 && now.connects <= 1, "{now:?}");
        assert!(began.elapsed() < PATIENCE, "never heard: {now:?}");
        v += 1;
        la.send(1, AT, message(0, v));
        std::thread::sleep(Duration::from_millis(10));
    }
    let took = began.elapsed();
    assert_eq!(view(&cb.got()[0]), 101, "{:?}", stats());
    let now = stats();
    assert_eq!((now.failed, now.connects), (0, 1), "{now:?}");
    took
}

#[test]
fn a_peer_is_heard_at_once_while_one_address_holds_all_the_slots_it_may_with_connections_that_say_nothing()
 {
    let ours = Authority::new("ours");
    let cfg = LinkConfig::default();
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), cfg);
    let (lb, cb) = group.node(1, ours.peer(1), cfg);
    let Some(flood) = Flood::start(lb.local_addr(), cfg.max_inbound + 1) else {
        return;
    };
    // Once the node has closed one of its connections as it came, the
    // address holds every slot it may.
    wait_for(|| flood.closed() >= 1);
    let took = heard_on_the_first_connection(&la, &|| la.stats(), &cb);
    println!("heard in {took:?}");
    // What the address opened past its share was closed as it came.
    let stats = lb.stats();
    assert!(stats.refused_per_address >= 1, "{stats:?}");
    drop(flood);
}

#[test]
fn a_peer_that_has_proved_its_replica_no_longer_counts_against_its_address() {
    let ours = Authority::new("ours");
    // The connections here come from the replicas' own address, so no slot
    // is kept for them: what is tested is the limit of their address alone.
    let cfg = LinkConfig {
        max_unproven_per_address: 1,
        reserved_for_proven: 0,
        ..LinkConfig::default()
    };
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), cfg);
    let (lb, cb) = group.node(1, ours.peer(1), cfg);
    // Replica 0's connection proves its replica in its setup...
    until_heard(&la, &cb);
    // ...so a connection from the same address that says nothing is
    // taken, and one more is closed as it comes.
    let began = Instant::now();
    let mut silent = TcpStream::connect(lb.local_addr()).unwrap();
    let mut more = TcpStream::connect(lb.local_addr()).unwrap();
    wait_for(|| lb.stats().refused_per_address == 1);
    more.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(!matches!(more.read(&mut [0u8; 1]), Ok(n) if n > 0));
    // The silent one holds its slot until its setup times out.
    silent.set_read_timeout(Some(PATIENCE)).unwrap();
    assert!(!matches!(silent.read(&mut [0u8; 1]), Ok(n) if n > 0));
    let held = began.elapsed();
    assert!(held >= Duration::from_millis(1900), "{held:?}");
    // Replica 0 is heard on its connection throughout.
    let before = cb.count();
    assert!(la.send(1, AT, message(0, 1000)));
    wait_for(|| cb.count() > before);
    assert_eq!(la.stats().connects, 1, "{:?}", la.stats());
    // The node counts a setup that timed out once it has closed it.
    wait_for(|| lb.stats().refused == 2);
    let stats = lb.stats();
    assert_eq!(
        (stats.refused, stats.refused_per_address),
        (2, 1),
        "{stats:?}"
    );
}

/// Plain links on the listener of replica `at` of `group`, started, and
/// what they hand on.
fn plain_node(group: &mut Group, at: u16, cfg: LinkConfig) -> (TcpLinks, Arc<Collect>) {
    let listener = group.listeners[usize::from(at)].take().unwrap();
    let links = TcpLinks::new(at, listener, group.peers.clone(), cfg).unwrap();
    let collect = Arc::new(Collect::default());
    links.start(collect.clone()).unwrap();
    (links, collect)
}

#[test]
fn over_plain_links_a_peer_is_heard_at_once_while_one_address_holds_all_the_slots_it_may_with_connections_that_say_nothing()
 {
    let cfg = LinkConfig::default();
    let mut group = Group::new();
    let (la, _ca) = plain_node(&mut group, 0, cfg);
    let (lb, cb) = plain_node(&mut group, 1, cfg);
    let Some(flood) = Flood::start(lb.local_addr(), cfg.max_inbound + 1) else {
        return;
    };
    wait_for(|| flood.closed() >= 1);
    let took = heard_on_the_first_connection(&la, &|| la.stats(), &cb);
    println!("heard in {took:?}");
    let stats = lb.stats();
    assert!(stats.refused_per_address >= 1, "{stats:?}");
    drop(flood);
}

/// 127.0.0.`n`, an address of the loopback interface other than the
/// nodes', for connections to `to` to come from. None where it cannot be
/// bound, as on macOS unless it is set up. On Linux, where it always can,
/// the test fails instead, so that a run there shows the test ran.
fn loopback(n: u8, to: SocketAddr) -> Option<IpAddr> {
    let at = IpAddr::V4(Ipv4Addr::new(127, 0, 0, n));
    match bound(at, to) {
        Ok(_) => Some(at),
        Err(e) if cfg!(target_os = "linux") => panic!("{at} cannot be bound: {e}"),
        Err(e) => {
            println!("skipped: {at} cannot be bound on this system: {e}");
            None
        }
    }
}

/// Opens a connection to `links` from `from` that says the hello of node
/// `sender` and then a message from it, which the node hands on, and waits
/// until it has: the node took the connection and reads it.
#[track_caller]
fn taken(links: &TcpLinks, cb: &Collect, from: IpAddr, sender: u16) -> TcpStream {
    let n = cb.count() + 1;
    let refused = links.stats().refused;
    let mut conn = connect_from(from, links.local_addr()).unwrap();
    let mut out = hello(sender);
    out.extend_from_slice(&frame(&[message(sender, n as u64)]));
    // A node that refuses the connection may close it before this is
    // written.
    let _ = conn.write_all(&out);
    wait_for(|| cb.count() == n || links.stats().refused > refused);
    let stats = links.stats();
    assert_eq!(
        stats.refused, refused,
        "a connection from {from} was refused: {stats:?}"
    );
    conn
}

/// Opens a connection to `links` from `from`, and checks that the node
/// closes it as it comes, and counts it.
#[track_caller]
fn refused(links: &TcpLinks, from: IpAddr) {
    let refused = links.stats().refused;
    let mut conn = connect_from(from, links.local_addr()).unwrap();
    wait_for(|| links.stats().refused > refused);
    closed(&mut conn);
    assert_eq!(links.stats().refused, refused + 1, "{:?}", links.stats());
}

#[test]
fn a_replicas_address_gets_a_kept_slot_while_other_addresses_fill_the_room_for_connections_not_yet_proven()
 {
    // Twelve slots: eight for connections not yet proven, two of them per
    // address, and four kept for the addresses of the replicas.
    let cfg = LinkConfig {
        max_inbound: 12,
        max_unproven_per_address: 2,
        reserved_for_proven: 4,
        ..LinkConfig::default()
    };
    // Plain links, where a hello that names no replica of the group
    // leaves a connection unproven for as long as it lasts, and so
    // holding its slot past the two seconds of a setup.
    let mut group = Group::new();
    let (lb, cb) = plain_node(&mut group, 1, cfg);
    let Some(others) = (2..=6)
        .map(|n| loopback(n, lb.local_addr()))
        .collect::<Option<Vec<IpAddr>>>()
    else {
        return;
    };
    // Replicas 0 and 2 listen at this address, so it may hold two of the
    // kept slots.
    let replicas = group.peers[0].ip();
    // Four other addresses fill the room with two connections each...
    let mut strangers: Vec<TcpStream> = others[..4]
        .iter()
        .flat_map(|&at| [at, at])
        .map(|at| taken(&lb, &cb, at, 5))
        .collect();
    let stats = lb.stats();
    assert_eq!((stats.inbound, stats.inbound_unproven), (8, 8), "{stats:?}");
    // ...so that a fifth is refused, while the replicas' address is taken
    // into the kept slots, as many times as it has replicas.
    refused(&lb, others[4]);
    let first = taken(&lb, &cb, replicas, 5);
    let second = taken(&lb, &cb, replicas, 5);
    refused(&lb, replicas);
    let stats = lb.stats();
    assert_eq!(
        (
            stats.inbound,
            stats.inbound_unproven,
            stats.taken_into_reserve
        ),
        (10, 10, 2),
        "{stats:?}"
    );
    // A connection that closes gives its kept slot back. One that proves
    // which replica it is gives its address's kept slot back too, and holds
    // a slot as a proven connection.
    drop(second);
    wait_for(|| lb.stats().inbound == 9);
    let proven = taken(&lb, &cb, replicas, 0);
    let third = taken(&lb, &cb, replicas, 5);
    refused(&lb, replicas);
    let stats = lb.stats();
    assert_eq!(
        (
            stats.inbound,
            stats.inbound_unproven,
            stats.taken_into_reserve
        ),
        (11, 10, 4),
        "{stats:?}"
    );
    // So it goes in the room for connections not yet proven: one that
    // proves gives its place there back, and another address takes it.
    drop(strangers.remove(0));
    wait_for(|| lb.stats().inbound == 10);
    let names_two = taken(&lb, &cb, others[0], 2);
    let fifth = taken(&lb, &cb, others[4], 5);
    let stats = lb.stats();
    assert_eq!(
        (
            stats.inbound,
            stats.inbound_unproven,
            stats.taken_into_reserve
        ),
        (12, 10, 4),
        "{stats:?}"
    );
    // Every slot comes back as the connections close.
    drop((strangers, first, proven, third, names_two, fifth));
    wait_for(|| {
        let stats = lb.stats();
        (stats.inbound, stats.inbound_unproven) == (0, 0)
    });
    let stats = lb.stats();
    assert_eq!(
        (stats.refused, stats.taken_into_reserve),
        (3, 4),
        "{stats:?}"
    );
}

const SUFFIX: &str = "zr.cluster.test";

fn suffix_peer(ca: &Authority, me: u16) -> PeerTls {
    let name = format!("n{me}.{SUFFIX}");
    PeerTls::with_suffix(me, SUFFIX, ca.der(), ca.issue(&[name.as_str()])).unwrap()
}

fn closed_addr() -> (SocketAddr, socket2::Socket) {
    use socket2::{Domain, Protocol, SockAddr, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    socket.bind(&SockAddr::from(loopback)).unwrap();
    let addr = socket.local_addr().unwrap().as_socket().unwrap();
    (addr, socket)
}

#[test]
fn tls_suffix_certificate_rule_accepts_valid_node_names_and_refuses_bad_certificates() {
    let ours = Authority::new("ours");
    let n0 = format!("n0.{SUFFIX}");
    let n1 = format!("n1.{SUFFIX}");
    let n2 = format!("n2.{SUFFIX}");
    let star = format!("*.{SUFFIX}");
    let n_star = format!("n*.{SUFFIX}");
    let reserved = format!("n65535.{SUFFIX}");
    let api = format!("api.{SUFFIX}");

    // Valid: canonical name, uppercase variant, and extra names outside the
    // suffix or non-node labels without wildcards under the suffix.
    assert_eq!(
        PeerTls::with_suffix(0, SUFFIX, ours.der(), ours.issue(&[&n0]))
            .unwrap()
            .me(),
        0
    );
    assert!(
        PeerTls::with_suffix(0, SUFFIX, ours.der(), ours.issue(&["N0.ZR.CLUSTER.TEST"])).is_ok()
    );
    assert!(
        PeerTls::with_suffix(
            0,
            SUFFIX,
            ours.der(),
            ours.issue(&[&n0, &api, "other.example.net", "*.other.example.net"]),
        )
        .is_ok()
    );

    // Refused at PeerTls construction.
    let bad_certs: &[&[&str]] = &[
        &[&n0, &n1],
        &[&n0, "N1.ZR.CLUSTER.TEST"],
        &[&star],
        &[&n0, &star],
        &[&n0, &n_star],
        &[&n2],
        &[&reserved],
        &[&api],
    ];
    for names in bad_certs {
        assert!(
            matches!(
                PeerTls::with_suffix(0, SUFFIX, ours.der(), ours.issue(names)),
                Err(ServerError::Tls(_))
            ),
            "expected TLS error for {names:?}"
        );
    }
    assert!(matches!(
        PeerTls::with_suffix(u16::MAX, SUFFIX, ours.der(), ours.issue(&[&n0])),
        Err(ServerError::Config(_))
    ));
    assert!(matches!(
        PeerTls::with_suffix(0, "*.cluster.test", ours.der(), ours.issue(&[&n0])),
        Err(ServerError::Config(_))
    ));

    // PEM file constructor under suffix.
    let dir = std::env::temp_dir().join(format!("zr-peer-suffix-pem-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (ca_p, cert_p, key_p) = (
        dir.join("ca.pem"),
        dir.join("node.pem"),
        dir.join("key.pem"),
    );
    let (node_cert, node_key) = ours.make(&[&n2], |_| {});
    std::fs::write(&ca_p, ours.cert.pem()).unwrap();
    std::fs::write(&cert_p, node_cert.pem()).unwrap();
    std::fs::write(&key_p, node_key.serialize_pem()).unwrap();
    let from_files =
        PeerTls::from_pem_files_with_suffix(2, SUFFIX, &ca_p, &cert_p, &key_p).unwrap();
    assert_eq!(from_files.me(), 2);
    let _ = std::fs::remove_dir_all(&dir);

    // Live inbound enforcement on node 1.
    let lb = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig::default(),
    )
    .unwrap();
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let cases: [(&[&str], u16); 7] = [
        (&[&n0, &n2], 0),
        (&[&star], 0),
        (&[&n0, &star], 0),
        (&[&n0, &n_star], 0),
        (&[&n2], 0),
        (&[&n1], 1),
        (&[&reserved], 0),
    ];
    for (idx, (names, says)) in cases.into_iter().enumerate() {
        let (said, _conn) = intrude(
            lb.local_addr(),
            client(&ours, Some(ours.issue(names))),
            &n1,
            says,
            &frame(&[message(says, 1)]),
        );
        assert_eq!(said, None, "expected refusal for {names:?}");
        wait_for(|| lb.stats().refused == idx as u64 + 1);
    }
    assert_eq!(cb.count(), 0);

    // Outbound enforcement: node 0 refuses a server presenting two node names
    // or a wildcard under the cluster suffix even though the server name fits.
    for bad_server in [&[n1.as_str(), n2.as_str()][..], &[star.as_str()][..]] {
        let fake = TcpListener::bind("127.0.0.1:0").unwrap();
        let fake_addr = fake.local_addr().unwrap().to_string();
        let identity = ours.issue(bad_server);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ours.cert.der().clone()).unwrap();
        let srv_cfg = zr_transport::mutual_server_config(
            identity.cert_chain,
            identity.key,
            roots,
            zr_transport::Crls::default(),
            &[b"zr-peer"],
        )
        .unwrap();
        let server = std::thread::spawn(move || {
            let (tcp, _) = fake.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let conn = rustls::ServerConnection::new(srv_cfg).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, tcp);
            let _ = stream.read(&mut [0u8; 2]);
        });
        let cfg = LinkConfig {
            max_backoff: Duration::from_secs(10),
            ..LinkConfig::default()
        };
        let la = TlsLinks::listen(
            TcpListener::bind("127.0.0.1:0").unwrap(),
            suffix_peer(&ours, 0),
            cfg,
        )
        .unwrap();
        la.peer(1, Some(&fake_addr));
        la.start(Arc::new(Collect::default())).unwrap();
        assert!(la.send(1, AT, message(0, 1)));
        wait_for(|| la.stats().failed >= 1);
        assert_eq!((la.stats().connects, la.stats().sent), (0, 0));
        la.stop();
        server.join().unwrap();
    }

    // TlsLinks::new with suffix mode takes any peer list length containing `me`.
    let l0 = TcpListener::bind("127.0.0.1:0").unwrap();
    let l1 = TcpListener::bind("127.0.0.1:0").unwrap();
    let peers = vec![l0.local_addr().unwrap(), l1.local_addr().unwrap()];
    let la = TlsLinks::new(l0, peers, suffix_peer(&ours, 0), LinkConfig::default()).unwrap();
    la.peer(1, Some(&lb.local_addr().to_string()));
    la.start(Arc::new(Collect::default())).unwrap();
    assert!(la.send(1, AT, message(0, 9)));
    wait_for(|| cb.count() == 1);
    assert_eq!(view(&cb.got()[0]), 9);
    la.stop();
    lb.stop();
    drop(l1);
}

#[test]
fn tls_links_refuse_peers_with_no_shared_version_at_both_ends() {
    let ours = Authority::new("ours");
    let old = zr_cluster::Versions::RELEASED.highest();
    let new = zr_cluster::Versions::rehearse();
    let v_old = zr_cluster::Versions::new(old, old).unwrap();
    let v_new = zr_cluster::Versions::new(new, new).unwrap();

    let la = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 0),
        LinkConfig {
            versions: v_old,
            max_backoff: Duration::from_millis(20),
            ..LinkConfig::default()
        },
    )
    .unwrap();
    let lb = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig {
            versions: v_new,
            max_backoff: Duration::from_millis(20),
            ..LinkConfig::default()
        },
    )
    .unwrap();
    la.peer(1, Some(&lb.local_addr().to_string()));
    let ca = Arc::new(Collect::default());
    let cb = Arc::new(Collect::default());
    la.start(ca.clone()).unwrap();
    lb.start(cb.clone()).unwrap();

    let mut out = Vec::new();
    zr_cluster::Message::new(0, 0, 0, 1, zr_cluster::Body::StartViewChange)
        .encode_at(old, &mut out)
        .unwrap();
    let msg = Bytes::from(out);
    let expected_a = LinkRefusal::NoSharedVersion {
        ours: v_old,
        theirs: v_new,
    };
    let expected_b = LinkRefusal::NoSharedVersion {
        ours: v_new,
        theirs: v_old,
    };
    wait_for(|| {
        la.send(1, old, msg.clone());
        la.refusals()
            .iter()
            .any(|r| r.dialled && r.peer == Some(1) && r.why == expected_a)
            && lb
                .refusals()
                .iter()
                .any(|r| !r.dialled && r.peer == Some(0) && r.why == expected_b)
    });
    la.stop();
    lb.stop();
    assert_eq!((ca.count(), cb.count()), (0, 0));
    assert_eq!((la.stats().connects, lb.stats().received), (0, 0));
    assert!(la.stats().versions_refused >= 1 && lb.stats().versions_refused >= 1);
}

#[test]
fn over_tls_a_backup_answers_a_learner_and_a_retired_node_sends_its_notice() {
    let ours = Authority::new("ours");
    let backup = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig::default(),
    )
    .unwrap();
    let cb = Arc::new(Collect::default());
    backup.start(cb.clone()).unwrap();

    let learner_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let learner_addr = learner_l.local_addr().unwrap().to_string();
    let learner =
        TlsLinks::listen(learner_l, suffix_peer(&ours, 42), LinkConfig::default()).unwrap();
    learner.peer(42, Some(&learner_addr));
    learner.peer(1, Some(&backup.local_addr().to_string()));
    let cl = Arc::new(Collect::default());
    learner.start(cl.clone()).unwrap();

    assert!(learner.send(1, AT, message(42, 1)));
    wait_for(|| cb.count() == 1);
    assert_eq!((sender(&cb.got()[0]), view(&cb.got()[0])), (42, 1));
    // Over TLS the learner is proven immediately and no longer counts as unproven.
    wait_for(|| backup.stats().inbound == 1 && backup.stats().inbound_unproven == 0);

    // Backup answers learner without any record naming node 42.
    assert!(backup.send(42, AT, message(1, 2)));
    wait_for(|| cl.count() == 1);
    assert_eq!((sender(&cl.got()[0]), view(&cl.got()[0])), (1, 2));

    // When learner's connection closes, its said entry is dropped.
    learner.stop();
    wait_for(|| backup.stats().inbound == 0);
    assert!(!backup.send(42, AT, message(1, 3)));
    backup.stop();

    // Retired node with no standing peers replies with its notice.
    let retired = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 99),
        LinkConfig::default(),
    )
    .unwrap();
    let c_ret = Arc::new(Collect::default());
    retired.start(c_ret.clone()).unwrap();

    let rep_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let rep_addr = rep_l.local_addr().unwrap().to_string();
    let replica = TlsLinks::listen(rep_l, suffix_peer(&ours, 0), LinkConfig::default()).unwrap();
    replica.peer(0, Some(&rep_addr));
    replica.peer(99, Some(&retired.local_addr().to_string()));
    let c_rep = Arc::new(Collect::default());
    replica.start(c_rep.clone()).unwrap();

    assert!(replica.send(99, AT, message(0, 10)));
    wait_for(|| c_ret.count() == 1);
    assert!(retired.send(0, AT, message(99, 11)));
    wait_for(|| c_rep.count() == 1);
    assert_eq!((sender(&c_rep.got()[0]), view(&c_rep.got()[0])), (99, 11));

    replica.stop();
    retired.stop();
}

#[test]
fn over_tls_a_moved_member_is_reached_at_its_said_address_after_its_record_address_fails() {
    let ours = Authority::new("ours");
    let (dead_addr, _held_dead) = closed_addr();

    let lb = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig {
            max_backoff: Duration::from_millis(20),
            ..LinkConfig::default()
        },
    )
    .unwrap();
    // Node 1's record still points to node 0's old, dead address.
    lb.peer(0, Some(&dead_addr.to_string()));
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    // Node 0 moved to a new address and announces it over TLS.
    let moved_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let moved_addr = moved_l.local_addr().unwrap().to_string();
    let moved = TlsLinks::listen(moved_l, suffix_peer(&ours, 0), LinkConfig::default()).unwrap();
    moved.peer(0, Some(&moved_addr));
    moved.peer(1, Some(&lb.local_addr().to_string()));
    let c_moved = Arc::new(Collect::default());
    moved.start(c_moved.clone()).unwrap();

    assert!(moved.send(1, AT, message(0, 1)));
    wait_for(|| cb.count() == 1);

    // Node 1 tries the dead record address, falls back to the TLS-proven said
    // address, and reaches node 0.
    assert!(lb.send(0, AT, message(1, 55)));
    wait_for(|| c_moved.count() == 1);
    assert_eq!(view(&c_moved.got()[0]), 55);

    // Updating the record to the new address keeps the connection seamlessly.
    lb.peer(0, Some(&moved_addr));
    assert!(lb.send(0, AT, message(1, 56)));
    wait_for(|| c_moved.count() == 2);
    assert_eq!(lb.stats().connects, 1);

    // Resetting the record back to dead and stopping node 0 drops the said
    // entry so subsequent sends fail on the dead record address alone.
    lb.peer(0, Some(&dead_addr.to_string()));
    moved.stop();
    wait_for(|| lb.stats().inbound == 0);
    let failed_before = lb.stats().failed;
    wait_for(|| {
        lb.send(0, AT, message(1, 57));
        lb.stats().failed > failed_before
    });
    lb.stop();
}

#[test]
fn over_tls_the_way_back_table_caps_entries_per_source_address_and_max_peers() {
    let ours = Authority::new("ours");
    let lb = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig {
            max_peers: 3,
            ..LinkConfig::default()
        },
    )
    .unwrap();
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let start_peer = |id: u16| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let links = TlsLinks::listen(l, suffix_peer(&ours, id), LinkConfig::default()).unwrap();
        links.peer(id, Some(&addr));
        links.peer(1, Some(&lb.local_addr().to_string()));
        let got = Arc::new(Collect::default());
        links.start(got.clone()).unwrap();
        (links, got)
    };

    let (p10, c10) = start_peer(10);
    let (p11, c11) = start_peer(11);
    let (p12, _c12) = start_peer(12);

    assert!(p10.send(1, AT, message(10, 1)));
    wait_for(|| cb.count() == 1);
    assert!(p11.send(1, AT, message(11, 2)));
    wait_for(|| cb.count() == 2);
    // Third said entry from 127.0.0.1 is refused even though max_peers is 3.
    assert!(p12.send(1, AT, message(12, 3)));
    wait_for(|| cb.count() == 3);
    assert_eq!(lb.peers_refused(), 1);
    assert!(!lb.send(12, AT, message(1, 12)));

    // Honest peers 10 and 11 are kept and reachable.
    assert!(lb.send(10, AT, message(1, 10)));
    assert!(lb.send(11, AT, message(1, 11)));
    wait_for(|| c10.count() == 1 && c11.count() == 1);

    p10.stop();
    p11.stop();
    p12.stop();
    lb.stop();

    // Separate node testing max_peers = 2 across one record peer and one said peer:
    // a second said peer from 127.0.0.1 is refused even though the per-IP said cap is 2.
    let lc = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig {
            max_peers: 2,
            ..LinkConfig::default()
        },
    )
    .unwrap();
    lc.peer(0, Some("127.0.0.1:1"));
    let cc = Arc::new(Collect::default());
    lc.start(cc.clone()).unwrap();

    let start_for_c = |id: u16| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let links = TlsLinks::listen(l, suffix_peer(&ours, id), LinkConfig::default()).unwrap();
        links.peer(id, Some(&addr));
        links.peer(1, Some(&lc.local_addr().to_string()));
        let got = Arc::new(Collect::default());
        links.start(got.clone()).unwrap();
        (links, got)
    };

    let (q10, cq10) = start_for_c(10);
    let (q11, _cq11) = start_for_c(11);
    assert!(q10.send(1, AT, message(10, 1)));
    wait_for(|| cc.count() == 1);
    assert!(q11.send(1, AT, message(11, 2)));
    wait_for(|| cc.count() == 2);
    assert_eq!(lc.peers_refused(), 1);
    assert!(!lc.send(11, AT, message(1, 11)));
    assert!(lc.send(10, AT, message(1, 10)));
    wait_for(|| cq10.count() == 1);

    q10.stop();
    q11.stop();
    lc.stop();
}

/// A hello optionally carrying field 1 (the dialler's said address) and
/// field 3 (the dialler's keep-alive period in milliseconds).
fn hello_with_fields(
    from: u16,
    to: u16,
    addr: Option<&str>,
    keep_alive_ms: Option<u64>,
) -> Vec<u8> {
    let versions = zr_cluster::Versions::RELEASED;
    let mut rest = 0u64.to_le_bytes().to_vec();
    rest.extend_from_slice(&from.to_le_bytes());
    rest.extend_from_slice(&to.to_le_bytes());
    rest.extend_from_slice(&versions.lowest().to_le_bytes());
    rest.extend_from_slice(&versions.highest().to_le_bytes());
    if let Some(addr) = addr {
        rest.push(1);
        rest.push(addr.len() as u8);
        rest.extend_from_slice(addr.as_bytes());
    }
    rest.extend_from_slice(&[2, 12]);
    rest.extend_from_slice(&0u32.to_le_bytes());
    rest.extend_from_slice(&0u64.to_le_bytes());
    if let Some(ms) = keep_alive_ms {
        rest.extend_from_slice(&[3, 8]);
        rest.extend_from_slice(&ms.to_le_bytes());
    }
    let len = (2 + 4 + rest.len()) as u32 | 1 << 31;
    let mut out = len.to_le_bytes().to_vec();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&zr_base::crc32c(&rest).to_le_bytes());
    out.extend_from_slice(&rest);
    out
}

/// A payload of `len` bytes (`len >= 16`) naming `from` in the sender field
/// (bytes 13..15).
fn large_message(from: u16, len: usize) -> Bytes {
    let mut out = vec![0u8; len];
    out[13..15].copy_from_slice(&from.to_le_bytes());
    Bytes::from(out)
}

#[test]
fn over_tls_keep_alive_keeps_quiet_links_open_with_different_periods() {
    let ours = Authority::new("ours");
    let la = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 0),
        LinkConfig {
            keep_alive: Duration::from_millis(80),
            ..LinkConfig::default()
        },
    )
    .unwrap();
    let lb = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig {
            keep_alive: Duration::from_millis(400),
            ..LinkConfig::default()
        },
    )
    .unwrap();
    la.peer(1, Some(&lb.local_addr().to_string()));
    lb.peer(0, Some(&la.local_addr().to_string()));
    let (ca, cb) = (Arc::new(Collect::default()), Arc::new(Collect::default()));
    la.start(ca.clone()).unwrap();
    lb.start(cb.clone()).unwrap();

    assert!(la.send(1, AT, message(0, 1)));
    assert!(lb.send(0, AT, message(1, 1)));
    wait_for(|| cb.count() == 1 && ca.count() == 1);
    assert_eq!((la.stats().connects, lb.stats().connects), (1, 1));

    // Past 3 * 80 ms and 2 * 400 ms: each reader honours the dialler's period.
    std::thread::sleep(Duration::from_millis(950));
    assert_eq!((ca.count(), cb.count()), (1, 1));
    assert_eq!((la.stats().sent, lb.stats().sent), (1, 1));
    assert!(lb.stats().skipped >= 3, "{:?}", lb.stats());
    assert!(la.stats().skipped >= 1, "{:?}", la.stats());
    assert_eq!((la.stats().connects, lb.stats().connects), (1, 1));

    assert!(la.send(1, AT, message(0, 2)));
    assert!(lb.send(0, AT, message(1, 2)));
    wait_for(|| cb.count() == 2 && ca.count() == 2);
    assert_eq!((la.stats().connects, lb.stats().connects), (1, 1));
    assert_eq!((la.stats().refused, lb.stats().refused), (0, 0));

    la.stop();
    lb.stop();
}

#[test]
fn over_tls_a_vanished_peer_frees_its_slot_and_said_address() {
    let ours = Authority::new("ours");
    let lb = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig::default(),
    )
    .unwrap();
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let (dead_addr, _held_dead) = closed_addr();
    let dead_addr = dead_addr.to_string();
    let n10 = format!("n10.{SUFFIX}");
    let n1 = format!("n1.{SUFFIX}");
    let tcp = TcpStream::connect(lb.local_addr()).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    let cfg = client(&ours, Some(ours.issue(&[&n10])));
    let conn = rustls::ClientConnection::new(cfg, ServerName::try_from(n1).unwrap()).unwrap();
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    let mut out = 10u16.to_le_bytes().to_vec();
    out.extend_from_slice(&hello_with_fields(10, 1, Some(&dead_addr), Some(80)));
    let quiet_since = Instant::now();
    stream.write_all(&out).unwrap();
    stream.flush().unwrap();
    let mut said = [0u8; 2];
    stream.read_exact(&mut said).unwrap();
    assert_eq!(u16::from_le_bytes(said), 1);
    let mut answer = [0u8; 40];
    stream.read_exact(&mut answer).unwrap();

    wait_for(|| lb.stats().inbound == 1 && lb.stats().inbound_unproven == 0);
    wait_for(|| lb.send(10, AT, message(1, 1)));

    // Keep the TLS stream open and silent past 3 * 80 ms.
    wait_for(|| lb.stats().inbound == 0);
    let elapsed = quiet_since.elapsed();
    assert!(
        elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(10),
        "expected close around 3 * 80 ms, got {elapsed:?}"
    );
    assert_eq!(lb.stats().refused, 0, "{:?}", lb.stats());
    assert!(!lb.send(10, AT, message(1, 2)));

    drop(stream);
    lb.stop();
}

#[test]
fn over_tls_stop_ends_promptly_against_a_trickling_proven_peer() {
    let ours = Authority::new("ours");
    let lb = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 1),
        LinkConfig::default(),
    )
    .unwrap();
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let n0 = format!("n0.{SUFFIX}");
    let n1 = format!("n1.{SUFFIX}");
    let cfg = client(&ours, Some(ours.issue(&[&n0])));
    let (said, mut stream) = intrude(lb.local_addr(), cfg, &n1, 0, &frame(&[message(0, 1)]));
    assert_eq!(said, Some(1));
    wait_for(|| cb.count() == 1);
    assert_eq!((lb.stats().inbound, lb.stats().inbound_unproven), (1, 0));

    // Encrypt one 12 KiB application record into memory, then trickle its
    // ciphertext onto the TCP socket one byte every 5 ms.
    let plain = frame(&[large_message(0, 12 * 1024)]);
    stream.conn.writer().write_all(&plain).unwrap();
    let mut ciphertext = Vec::new();
    while stream.conn.wants_write() {
        stream.conn.write_tls(&mut ciphertext).unwrap();
    }
    stream.sock.set_nodelay(true).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let trickler = std::thread::spawn(move || {
        for &byte in &ciphertext {
            if stop2.load(Ordering::Relaxed) || stream.sock.write_all(&[byte]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    std::thread::sleep(Duration::from_millis(100));
    let began = Instant::now();
    lb.stop();
    let took = began.elapsed();
    stop.store(true, Ordering::Relaxed);
    trickler.join().unwrap();

    assert!(took < Duration::from_secs(10), "stop took {took:?}");
    wait_for(|| lb.stats().inbound == 0);
    assert_eq!(cb.count(), 1);
    assert_eq!(lb.stats().refused, 0);
}

#[test]
fn over_tls_stop_ends_promptly_against_a_non_reading_peer() {
    let ours = Authority::new("ours");
    let fake = TcpListener::bind("127.0.0.1:0").unwrap();
    let fake_addr = fake.local_addr().unwrap().to_string();
    let n1 = format!("n1.{SUFFIX}");
    let identity = ours.issue(&[&n1]);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ours.cert.der().clone()).unwrap();
    let srv_cfg = zr_transport::mutual_server_config(
        identity.cert_chain,
        identity.key,
        roots,
        zr_transport::Crls::default(),
        &[b"zr-peer"],
    )
    .unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let done2 = done.clone();
    let server = std::thread::spawn(move || {
        let (tcp, _) = fake.accept().unwrap();
        tcp.set_read_timeout(Some(PATIENCE)).unwrap();
        let conn = rustls::ServerConnection::new(srv_cfg).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        let mut peer_id = [0u8; 2];
        stream.read_exact(&mut peer_id).unwrap();
        assert_eq!(u16::from_le_bytes(peer_id), 0);
        stream.write_all(&1u16.to_le_bytes()).unwrap();
        stream.flush().unwrap();
        let mut theirs = [0u8; 50];
        stream.read_exact(&mut theirs).unwrap();
        stream
            .write_all(&hello_with_fields(1, 0, None, None))
            .unwrap();
        stream.flush().unwrap();
        while !done2.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });

    let la = TlsLinks::listen(
        TcpListener::bind("127.0.0.1:0").unwrap(),
        suffix_peer(&ours, 0),
        LinkConfig {
            queue: 4,
            ..LinkConfig::default()
        },
    )
    .unwrap();
    la.peer(1, Some(&fake_addr));
    la.start(Arc::new(Collect::default())).unwrap();

    let chunk = large_message(0, 256 * 1024);
    let fill_deadline = Instant::now() + PATIENCE;
    let mut full_since: Option<Instant> = None;
    loop {
        assert!(
            Instant::now() < fill_deadline,
            "failed to fill TLS socket buffer"
        );
        if la.send(1, AT, chunk.clone()) {
            full_since = None;
        } else if la.stats().connects == 1 {
            let since = *full_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_millis(120) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        } else {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    let began = Instant::now();
    la.stop();
    let took = began.elapsed();
    done.store(true, Ordering::Relaxed);
    server.join().unwrap();

    assert!(took < Duration::from_secs(10), "stop took {took:?}");
}

#[test]
fn tls_links_deliver_via_direct_send_fall_back_above_record_cap_and_apply_spin_and_busy_poll() {
    let ours = Authority::new("ours");
    let cfg = LinkConfig {
        direct_send: true,
        spin: Duration::from_micros(100),
        busy_poll_us: 50,
        ..LinkConfig::default()
    };
    let mut group = Group::new();
    let (la, _ca) = group.node(0, ours.peer(0), cfg);
    let (lb, cb) = group.node(1, ours.peer(1), cfg);

    // First message opens the TLS connection through the sender thread.
    assert!(la.send(1, AT, message(0, 1)));
    wait_for(|| cb.count() == 1);

    // Subsequent small messages fit inside the TLS direct-send cap and hit
    // directly while preserving strict order over the single TLS connection.
    for v in 2..=16u64 {
        assert!(la.send(1, AT, message(0, v)));
        wait_for(|| cb.count() == v as usize);
    }
    wait_for(|| la.stats().sent == 16);
    let mid = la.stats();
    assert_eq!(mid.sent, 16, "{mid:?}");
    assert_eq!(mid.connects, 1, "{mid:?}");
    assert!(
        mid.direct_send_hits > 0,
        "expected TLS direct sends: {mid:?}"
    );
    assert_eq!(
        mid.direct_send_attempts,
        mid.direct_send_hits + mid.direct_send_partial + mid.direct_send_fallbacks,
        "{mid:?}"
    );
    assert!(mid.busy_poll_applied + mid.busy_poll_unset >= 1, "{mid:?}");
    let mid_b = lb.stats();
    assert!(
        mid_b.busy_poll_applied + mid_b.busy_poll_unset >= 1,
        "{mid_b:?}"
    );

    // A 24 KiB message exceeds the 16 KiB TLS direct-send threshold and falls
    // back cleanly to the sender thread without dropping or reordering.
    let big = large_message(0, 24 * 1024);
    assert!(la.send(1, AT, big.clone()));
    wait_for(|| cb.count() == 17);
    wait_for(|| la.stats().sent == 17);
    let got = cb.got();
    assert_eq!(
        got[..16].iter().map(view).collect::<Vec<_>>(),
        (1..=16u64).collect::<Vec<_>>()
    );
    assert_eq!(got[16], big);

    let after = la.stats();
    assert_eq!(after.sent, 17, "{after:?}");
    assert!(
        after.direct_send_fallbacks > mid.direct_send_fallbacks,
        "oversized TLS message must fall back: before={mid:?} after={after:?}"
    );
    assert_eq!(
        after.direct_send_attempts,
        after.direct_send_hits + after.direct_send_partial + after.direct_send_fallbacks,
        "{after:?}"
    );
    assert_eq!(lb.stats().refused, 0);

    let began = Instant::now();
    la.stop();
    lb.stop();
    assert!(began.elapsed() < Duration::from_secs(10));
}
