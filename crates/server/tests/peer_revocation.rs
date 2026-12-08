//! The links between the replicas of a group: the revocation lists of the
//! group's authority, and certificates reloaded while the links run.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_server::{
    AdminToken, Crls, PeerTls, Protocol, Server, ServerError, TlsLinks, TlsSettings,
};
use zr_runtime::{Inbound, LinkConfig, PeerLinks, Runtime};
use zr_testkit::Ledger;
use zr_transport::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use zr_transport::rustls;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// The names of the replicas of the groups here, in the order of their
/// numbers.
const NAMES: [&str; 3] = [
    "replica-0.group.test",
    "replica-1.group.test",
    "replica-2.group.test",
];

/// A group's certificate authority, which also signs revocation lists.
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

    /// A certificate for replica `replica`, with serial number `serial`
    /// (under 128), for server and client authentication both.
    fn identity(&self, replica: usize, serial: u8) -> TlsSettings {
        assert!(serial < 128);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![NAMES[replica].to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        TlsSettings::new(vec![cert.der().clone()], key)
    }

    /// The certificate and key of [`Authority::identity`], as PEM.
    fn identity_pem(&self, replica: usize, serial: u8) -> (String, String) {
        assert!(serial < 128);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![NAMES[replica].to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// A revocation list that names the certificates with these serial
    /// numbers.
    fn crl(&self, serials: &[u8]) -> CertificateRevocationListDer<'static> {
        let next =
            (rcgen::date_time_ymd(2090, 1, 1) - rcgen::date_time_ymd(1970, 1, 1)).unsigned_abs();
        self.crl_until(serials, next)
    }

    /// The list of [`Authority::crl`], as PEM.
    fn crl_pem(&self, serials: &[u8]) -> String {
        let der = self.crl(serials);
        let body: Vec<String> = base64(&der)
            .as_bytes()
            .chunks(64)
            .map(|line| String::from_utf8(line.to_vec()).unwrap())
            .collect();
        format!(
            "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
            body.join("\n")
        )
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

    /// The TLS of replica `me`, with certificate `identity`, checking the
    /// lists `crls`.
    fn peer(
        &self,
        me: u16,
        identity: TlsSettings,
        crls: Vec<CertificateRevocationListDer<'static>>,
    ) -> PeerTls {
        PeerTls::new(me, &NAMES, self.der(), identity)
            .unwrap()
            .with_crls(crls)
            .unwrap()
    }
}

/// `bytes` in base64, with padding.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A folder of its own for a test's files, removed at the end.
struct Folder(PathBuf);

impl Folder {
    fn new(test: &str) -> Folder {
        static MADE: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zr-server-peer-{test}-{}-{}",
            std::process::id(),
            MADE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes `text` to the file `name`, whole.
    fn write(&self, name: &str, text: &str) {
        let part = self.path(&format!("{name}.part"));
        std::fs::write(&part, text).unwrap();
        std::fs::rename(&part, self.path(name)).unwrap();
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The token of the operator's path in these tests.
const TOKEN: &str = "a-token-for-the-tests-of-peer-links";

/// Whether the peer closes `stream` within a few seconds; a stream it
/// keeps open only waits.
fn link_closed(stream: &mut Dialled) -> bool {
    stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut byte = [0u8; 1];
    match stream.read(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// The version of the peer protocol the links here speak.
const AT: u16 = zr_cluster::Versions::RELEASED.highest();

/// Where a node's links hand what arrives.
#[derive(Default)]
struct Collect(Mutex<Vec<Bytes>>);

impl Collect {
    fn views(&self) -> Vec<(u16, u64)> {
        let got = self.0.lock().unwrap();
        got.iter()
            .map(|m| {
                let m = zr_cluster::Message::decode_at(AT, m).unwrap();
                (m.from, m.view)
            })
            .collect()
    }

    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl Inbound for Collect {
    fn deliver(&self, version: u16, message: Bytes) {
        assert_eq!(version, AT);
        self.0.lock().unwrap().push(message);
    }
}

/// The listeners of a group of three, bound before any node starts.
struct Group {
    peers: Vec<SocketAddr>,
    listeners: Vec<Option<TcpListener>>,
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
        }
    }

    /// Links over `tls` on the listener at `at`, started.
    fn node(&mut self, at: usize, tls: PeerTls) -> (TlsLinks, Arc<Collect>) {
        let listener = self.listeners[at].take().unwrap();
        let cfg = LinkConfig {
            max_backoff: Duration::from_millis(50),
            ..LinkConfig::default()
        };
        let links = TlsLinks::new(listener, self.peers.clone(), tls, cfg).unwrap();
        let collect = Arc::new(Collect::default());
        links.start(collect.clone()).unwrap();
        (links, collect)
    }
}

/// A message of the cluster from replica `from`, told apart by `view`.
fn message(from: u16, view: u64) -> Bytes {
    let mut out = Vec::new();
    zr_cluster::Message::new(7, 0, from, view, zr_cluster::Body::StartViewChange)
        .encode_at(AT, &mut out)
        .unwrap();
    Bytes::from(out)
}

/// The hello of replica `from` meant for replica `to` on links tried alone
/// (cluster 0, released versions, default key placement).
fn hello(from: u16, to: u16) -> Vec<u8> {
    let versions = zr_cluster::Versions::RELEASED;
    let mut rest = 0u64.to_le_bytes().to_vec();
    rest.extend_from_slice(&from.to_le_bytes());
    rest.extend_from_slice(&to.to_le_bytes());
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

/// A message as the links put it on the wire: after its length.
fn frame(message: &Bytes) -> Vec<u8> {
    let mut out = (message.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(message);
    out
}

#[track_caller]
fn wait_for(what: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !what() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The TLS of a client that dials a node as its peers do, trusting `ca`
/// and presenting `identity`.
fn client(ca: &Authority, identity: TlsSettings) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(identity.cert_chain, identity.key)
        .unwrap();
    config.alpn_protocols = vec![b"zr-peer".to_vec()];
    Arc::new(config)
}

type Dialled = rustls::StreamOwned<rustls::ClientConnection, TcpStream>;

/// Dials the node at `at`, replica 0, as replica `says` with the TLS of
/// `config`, and sends its hello and `bytes`. Returns the replica the
/// node said it is, if it said so, and the connection, with the node's
/// answer to the hello read from it if the node gave one.
fn dial(
    at: SocketAddr,
    config: Arc<rustls::ClientConfig>,
    says: u16,
    bytes: &[u8],
) -> (Option<u16>, Dialled) {
    let tcp = TcpStream::connect(at).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    let name = ServerName::try_from(NAMES[0]).unwrap();
    let conn = rustls::ClientConnection::new(config, name).unwrap();
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    let mut out = says.to_le_bytes().to_vec();
    out.extend_from_slice(&hello(says, 0));
    out.extend_from_slice(bytes);
    let _ = stream.write_all(&out).and_then(|()| stream.flush());
    let mut said = [0u8; 2];
    let said = stream
        .read_exact(&mut said)
        .ok()
        .map(|()| u16::from_le_bytes(said));
    let mut answer = [0u8; 40];
    if said.is_some() && stream.read_exact(&mut answer).is_ok() {
        assert_eq!(answer[..], hello(0, says)[..]);
    }
    (said, stream)
}

/// Sends from `links` to replica `to` until `done` holds.
#[track_caller]
fn send_until(links: &TlsLinks, from: u16, to: u16, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    let mut view = 1000;
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {:?}", links.stats());
        view += 1;
        links.send(to, AT, message(from, view));
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap()
}

/// A server that holds `peer`, through which its certificates reload.
fn server(runtime: &Runtime<Ledger>, peer: &PeerTls) -> Server {
    server_with(runtime, peer, |builder| builder)
}

/// A server as [`server`] makes, with what `more` adds to its settings.
fn server_with<'r>(
    runtime: &'r Runtime<Ledger>,
    peer: &PeerTls,
    more: impl FnOnce(
        zero_rs_server::ServerBuilder<'r, Ledger>,
    ) -> zero_rs_server::ServerBuilder<'r, Ledger>,
) -> Server {
    let builder = Server::builder(runtime)
        .listen(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .peer_tls(peer.clone());
    more(builder).start().unwrap()
}

#[test]
fn a_peer_whose_certificate_is_on_the_revocation_list_is_refused_both_ways() {
    let ca = Authority::new("ours");
    let list = ca.crl(&[11]);
    let mut group = Group::new();
    let (l0, c0) = group.node(0, ca.peer(0, ca.identity(0, 10), vec![list]));

    // A peer that dials with replica 1's revoked certificate is refused;
    // one with another certificate of replica 1 is taken.
    let (said, _refused) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 1)),
    );
    assert_eq!(said, None);
    wait_for(|| l0.stats().refused == 1);
    let (said, _taken) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 12)),
        1,
        &frame(&message(1, 2)),
    );
    assert_eq!(said, Some(0));
    wait_for(|| c0.count() == 1);
    assert_eq!(c0.views(), [(1, 2)]);

    // Replica 1, whose certificate is the revoked one, is not sent to:
    // replica 0 turns it down when it dials it.
    let (l1, c1) = group.node(1, ca.peer(1, ca.identity(1, 11), Vec::new()));
    send_until(&l0, 0, 1, || l0.stats().failed >= 2);
    assert_eq!(l0.stats().connects, 0, "{:?}", l0.stats());
    assert_eq!(c1.count(), 0);
    assert_eq!(l1.stats().received, 0);
    // Replica 2, whose certificate is not on the list, is.
    let (_l2, c2) = group.node(2, ca.peer(2, ca.identity(2, 13), Vec::new()));
    assert!(l0.send(2, AT, message(0, 1)));
    wait_for(|| c2.count() == 1);
}

#[test]
fn a_certificate_that_a_reload_puts_on_the_list_is_refused_at_the_next_handshake_and_its_links_closed()
 {
    let ca = Authority::new("ours");
    let own = ca.identity(0, 10);
    let tls = ca.peer(0, own.clone(), vec![ca.crl(&[99])]);
    let mut group = Group::new();
    let (l0, c0) = group.node(0, tls.clone());
    // Replica 2 runs with a certificate the reload puts on the list, and
    // replica 0 has dialled it.
    let (_l2, c2) = group.node(2, ca.peer(2, ca.identity(2, 13), vec![ca.crl(&[99])]));
    let runtime = runtime();
    let server = server(&runtime, &tls);
    assert!(l0.send(2, AT, message(0, 1)));
    wait_for(|| c2.count() == 1);
    assert_eq!(l0.stats().connects, 1);

    let (said, mut open) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 1)),
    );
    assert_eq!(said, Some(0));
    wait_for(|| c0.count() == 1);

    let reloaded = ca.peer(0, own, vec![ca.crl(&[99, 11, 13])]);
    assert!(server.reload_peer_tls(reloaded).unwrap());
    // The link replica 1 dialled with the certificate now on the list is
    // closed, and so is the one replica 0 dialled to replica 2.
    assert!(link_closed(&mut open), "a revoked link was left open");
    wait_for(|| tls.closed_untrusted() == 2);
    assert_eq!(c0.count(), 1);
    // Replica 2 is not dialled again: the handshake refuses it.
    send_until(&l0, 0, 2, || l0.stats().failed >= 2);
    assert_eq!(l0.stats().connects, 1, "{:?}", l0.stats());
    assert_eq!(c2.count(), 1);
    // A new one with the certificate now on the list is refused, and one
    // with another certificate of the same replica is taken.
    let (said, _refused) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 3)),
    );
    assert_eq!(said, None);
    wait_for(|| l0.stats().refused == 1);
    let (said, mut taken) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 12)),
        1,
        &frame(&message(1, 4)),
    );
    assert_eq!(said, Some(0));
    wait_for(|| c0.count() == 2);
    assert_eq!(c0.views(), [(1, 1), (1, 4)]);
    // A reload that leaves it alone leaves its link open.
    let again = ca.peer(0, ca.identity(0, 14), vec![ca.crl(&[99, 11, 13])]);
    assert!(server.reload_peer_tls(again).unwrap());
    taken.write_all(&frame(&message(1, 5))).unwrap();
    taken.flush().unwrap();
    wait_for(|| c0.count() == 3);
    assert_eq!(tls.closed_untrusted(), 2);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn lists_given_to_a_clone_of_the_links_settings_reach_the_links() {
    let ca = Authority::new("ours");
    let tls = ca.peer(0, ca.identity(0, 10), Vec::new());
    let mut group = Group::new();
    let (l0, c0) = group.node(0, tls.clone());
    let _listed = tls.clone().with_crls(vec![ca.crl(&[11])]).unwrap();
    let (said, _refused) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 1)),
    );
    assert_eq!(said, None);
    wait_for(|| l0.stats().refused == 1);
    let (said, _taken) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 12)),
        1,
        &frame(&message(1, 2)),
    );
    assert_eq!(said, Some(0));
    wait_for(|| c0.count() == 1);
}

#[test]
fn a_reload_of_peer_settings_that_no_links_were_made_with_is_refused() {
    let ca = Authority::new("ours");
    let tls = ca.peer(0, ca.identity(0, 10), Vec::new());
    let mut group = Group::new();
    let (_l0, _c0) = group.node(0, tls.clone());
    // Settings of their own, which no links use: a reload through them
    // would change nothing the links do.
    let apart = ca.peer(0, ca.identity(0, 10), Vec::new());
    let runtime = runtime();
    let server = server(&runtime, &apart);
    let got = server.reload_peer_tls(ca.peer(0, ca.identity(0, 11), vec![ca.crl(&[12])]));
    assert!(matches!(got, Err(ServerError::Config(_))), "{got:?}");
    server.shutdown();
    // Through the links' own, it is taken.
    let linked = server_with(&runtime, &tls, |b| b);
    let got = linked.reload_peer_tls(ca.peer(0, ca.identity(0, 11), vec![ca.crl(&[12])]));
    assert!(matches!(got, Ok(true)), "{got:?}");
    linked.shutdown();
    runtime.shutdown();
}

#[test]
fn a_stale_peer_list_is_refused_unless_stale_lists_are_allowed() {
    let ca = Authority::new("ours");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let day = Duration::from_secs(86_400);
    let stale = || ca.crl_until(&[11], now - day);
    let base = || PeerTls::new(0, &NAMES, ca.der(), ca.identity(0, 10)).unwrap();
    let got = base().with_crls(vec![stale()]);
    assert!(matches!(got, Err(ServerError::Tls(_))), "{got:?}");
    let got = base().with_crls(Crls::new(vec![stale()]).allow_stale(true));
    assert!(got.is_ok(), "{got:?}");
    let got = base()
        .allow_stale_crls(true)
        .and_then(|tls| tls.with_crls(vec![stale()]));
    assert!(got.is_ok(), "{got:?}");
    // Taken, the stale list still refuses what it names.
    let tls = got.unwrap();
    let mut group = Group::new();
    let (l0, _c0) = group.node(0, tls);
    let (said, _refused) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 1)),
    );
    assert_eq!(said, None);
    // A fresh one, due soon, is taken without being allowed.
    let fresh = ca.crl_until(&[11], now + day);
    assert!(base().with_crls(vec![fresh]).is_ok());
}

#[test]
fn a_reload_of_the_files_reads_the_peer_files_again_all_or_none_with_the_public_ones() {
    let ca = Authority::new("ours");
    let files = Folder::new("files");
    files.write("ca.crt", &ca.cert.pem());
    let (cert, key) = ca.identity_pem(0, 10);
    files.write("peer.crt", &cert);
    files.write("peer.k", &key);
    files.write("list.crl", &ca.crl_pem(&[99]));
    let tls = PeerTls::from_pem_files(
        0,
        &NAMES,
        files.path("ca.crt"),
        files.path("peer.crt"),
        files.path("peer.k"),
    )
    .unwrap()
    .with_crls_from_pem_file(files.path("list.crl"))
    .unwrap();
    let public = TlsSettings::self_signed(&["localhost"]).unwrap();
    let (public_cert, public_key) = (public.cert_chain[0].clone(), public.key.clone_key());
    files.write("public.crt", &pem("CERTIFICATE", &public_cert));
    files.write("public.k", &pem("PRIVATE KEY", public_key.secret_der()));
    let mut group = Group::new();
    let (l0, c0) = group.node(0, tls.clone());
    let runtime = runtime();
    let server = server_with(&runtime, &tls, |b| {
        b.listen(Protocol::Https, "127.0.0.1:0".parse().unwrap())
            .tls(
                TlsSettings::from_pem_files(files.path("public.crt"), files.path("public.k"))
                    .unwrap(),
            )
    });

    // The list names replica 1's certificate, and the public files are
    // broken: nothing is taken.
    files.write("list.crl", &ca.crl_pem(&[99, 11]));
    files.write("public.crt", "not a certificate\n");
    assert!(server.reload_tls_files().is_err());
    let (said, _taken) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 1)),
    );
    assert_eq!(said, Some(0));
    wait_for(|| c0.count() == 1);
    // Mended, both are.
    files.write("public.crt", &pem("CERTIFICATE", &public_cert));
    assert!(server.reload_tls_files().unwrap());
    let (said, _refused) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 2)),
    );
    assert_eq!(said, None);
    // A file gone is refused, and keeps what is in use.
    std::fs::remove_file(files.path("list.crl")).unwrap();
    let got = server.reload_tls_files();
    assert!(
        matches!(&got, Err(e) if e.to_string().contains("list.crl")),
        "{got:?}"
    );
    let (said, _refused) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 3)),
    );
    assert_eq!(said, None);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn zr_ctl_adds_a_peer_list_to_a_node_that_started_without_one() {
    let ca = Authority::new("ours");
    let files = Folder::new("ctl");
    files.write("list.crl", &ca.crl_pem(&[11]));
    let tls = ca.peer(0, ca.identity(0, 10), Vec::new());
    let mut group = Group::new();
    let (l0, _c0) = group.node(0, tls.clone());
    let runtime = runtime();
    let server = server_with(&runtime, &tls, |b| {
        b.listen_with_admin(Protocol::Http, "127.0.0.1:0".parse().unwrap())
            .admin_token(AdminToken::new(TOKEN).unwrap())
    });
    let admin = server.addrs()[1].1.to_string();
    files.write("ctl.tok", TOKEN);
    let list = files.path("list.crl");
    let token = files.path("ctl.tok");
    let args = [
        "--addr",
        &admin,
        "--token-file",
        token.to_str().unwrap(),
        "--peer-crls",
        list.to_str().unwrap(),
        "reload-tls",
    ];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = zr_client::ctl::run(args.iter().copied(), &mut out, &mut err);
    let (out, err) = (
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    );
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    assert!(out.contains("were read again"), "{out}");
    let (said, _refused) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 1)),
    );
    assert_eq!(said, None);
    // The list is now one of the files a reload reads again.
    files.write("list.crl", &ca.crl_pem(&[]));
    assert!(server.reload_tls_files().unwrap());
    let (said, _taken) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(1, 11)),
        1,
        &frame(&message(1, 2)),
    );
    assert_eq!(said, Some(0));
    server.shutdown();
    runtime.shutdown();
}

/// `der` as a PEM block with the label `label`.
fn pem(label: &str, der: &[u8]) -> String {
    let body: Vec<String> = base64(der)
        .as_bytes()
        .chunks(64)
        .map(|line| String::from_utf8(line.to_vec()).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        body.join("\n")
    )
}

#[test]
fn after_a_reload_new_links_carry_the_new_certificate_and_an_open_link_keeps_running() {
    let ca = Authority::new("ours");
    let old = ca.identity(0, 20);
    let new = ca.identity(0, 21);
    let tls = ca.peer(0, old, Vec::new());
    let mut group = Group::new();
    // Replica 2's listener is the test's own, to see what replica 0
    // presents when it dials.
    let listener2 = group.listeners[2].take().unwrap();
    let (l0, c0) = group.node(0, tls.clone());
    let (l1, c1) = group.node(1, ca.peer(1, ca.identity(1, 30), Vec::new()));
    let runtime = runtime();
    let server = server(&runtime, &tls);
    assert!(l0.send(1, AT, message(0, 1)));
    assert!(l1.send(0, AT, message(1, 1)));
    wait_for(|| c0.count() == 1 && c1.count() == 1);

    assert!(
        server
            .reload_peer_tls(ca.peer(0, new.clone(), Vec::new()))
            .unwrap()
    );
    // The links already made go on, with no new connection.
    assert!(l0.send(1, AT, message(0, 2)));
    assert!(l1.send(0, AT, message(1, 2)));
    wait_for(|| c0.count() == 2 && c1.count() == 2);
    assert_eq!((l0.stats().connects, l1.stats().connects), (1, 1));

    // A peer that dials replica 0 now is given the new certificate.
    let (said, dialled) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(2, 40)),
        2,
        &frame(&message(2, 1)),
    );
    assert_eq!(said, Some(0));
    assert_eq!(
        dialled.conn.peer_certificates().unwrap()[0],
        new.cert_chain[0]
    );
    // And replica 0 presents it when it dials.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .build()
    .unwrap();
    let identity = ca.identity(2, 41);
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(identity.cert_chain, identity.key)
        .unwrap();
    config.alpn_protocols = vec![b"zr-peer".to_vec()];
    assert!(l0.send(2, AT, message(0, 1)));
    let (tcp, _) = listener2.accept().unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    let conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
    let mut stream = rustls::StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock).unwrap();
    }
    assert_eq!(
        stream.conn.peer_certificates().unwrap()[0],
        new.cert_chain[0]
    );

    // A reload for another replica is refused, and changes nothing.
    let other = PeerTls::new(1, &NAMES, ca.der(), ca.identity(1, 31)).unwrap();
    assert!(matches!(
        server.reload_peer_tls(other),
        Err(ServerError::Config(_))
    ));
    let (_, dialled) = dial(
        l0.local_addr(),
        client(&ca, ca.identity(2, 42)),
        2,
        &frame(&message(2, 2)),
    );
    assert_eq!(
        dialled.conn.peer_certificates().unwrap()[0],
        new.cert_chain[0]
    );
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_node_whose_own_certificate_is_on_its_list_or_whose_list_is_not_its_authoritys_does_not_start()
{
    let ca = Authority::new("ours");
    let theirs = Authority::new("theirs");
    // Its own certificate is on the list: its peers would refuse it.
    let got = PeerTls::new(0, &NAMES, ca.der(), ca.identity(0, 10))
        .unwrap()
        .with_crls(vec![ca.crl(&[10])]);
    assert!(matches!(got, Err(ServerError::Tls(_))), "{got:?}");
    // A list that another authority signed says nothing of this group's
    // certificates, so no peer's could be checked.
    let got = PeerTls::new(0, &NAMES, ca.der(), ca.identity(0, 10))
        .unwrap()
        .with_crls(vec![theirs.crl(&[])]);
    assert!(matches!(got, Err(ServerError::Tls(_))), "{got:?}");
    // The group's own list, which does not name it, is taken.
    let got = PeerTls::new(0, &NAMES, ca.der(), ca.identity(0, 10))
        .unwrap()
        .with_crls(vec![ca.crl(&[11])]);
    assert!(got.is_ok(), "{got:?}");
}
