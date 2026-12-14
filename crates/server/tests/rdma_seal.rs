//! Sealing integration tests for RDMA peer links over TLS 1.3.
//!
//! Exercises the real TLS 1.3 exporter on loopback (including TLS 1.2 refusal),
//! HKDF-SHA256 domain separation and AES-256-GCM authentication, generation
//! table retention and bounds, end-to-end sealed and unsealed sessions over
//! the in-process verbs stand-in (including mixed `trusted_fabric` negotiation,
//! ciphertext tampering, CRL revocation, and failure-detection bound
//! forwarding), and `sealed_over_the_device` over a real verbs device when
//! present (or failing when `ZR_RDMA_DEVICE=required`).

#![cfg(all(target_os = "linux", target_env = "gnu"))]
#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_server::rdma_seal::{
    EXPORT_LEN, EXPORTER_CONTEXT, EXPORTER_LABEL, ExportedSecret, KeyTable, MAX_RETIRED_PER_SLOT,
    derive_seal, export_tls13_secret,
};
use zero_rs_server::{Crls, PeerTls, TlsLinks, TlsSettings};
use zr_cluster::Versions;
use zr_core::RoutingSeed;
use zr_io::rdma::frame::{AAD_LEN, FLAG_SEALED, HEADER_LEN, Lane, Refused, Seal, TAG_LEN};
use zr_io::rdma::net::{self, Sysfs};
use zr_io::rdma::stand_in::{DeviceSpec, Fabric, Transform};
use zr_io::rdma::verbs::{GidKind, LibVerbs, LinkLayer, Verbs};
use zr_runtime::rdma::control::message_lane;
use zr_runtime::rdma::{
    Cause, Direction, KeyParams, PeerState, RdmaKeys, RdmaMode, RdmaProvider, RdmaTestConfig,
};
use zr_runtime::{
    GroupConfig, Inbound, LinkConfig, LinkSecurity, LinkStream, PeerLinks, RdmaConfig,
    ReplicaConfig, Runtime, TcpLinks,
};
use zr_testkit::Ledger;
use zr_transport::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use zr_transport::rustls::{self, ProtocolVersion};
use zr_transport::{mutual_client_config, mutual_server_config};

const CLUSTER: u64 = 0x7711_2233_4455_6677;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const WAIT_LIMIT: Duration = Duration::from_secs(20);
const TEST_ALPN: &[u8] = b"zr-peer";

const TAG_PROTO: u8 = 1;
const TAG_CTRL: u8 = 9;
const TAG_BULK: u8 = 10;

const NAMES: [&str; 3] = [
    "replica-0.seal.test",
    "replica-1.seal.test",
    "replica-2.seal.test",
];

static SYSFS_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSysfs {
    root: PathBuf,
}

impl TempSysfs {
    fn hardware(devices: &[&str]) -> Self {
        let id = SYSFS_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("zr-rdma-seal-sysfs-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let pci_dir = root.join("devices/pci0000:00/0000:00:01.0");
        fs::create_dir_all(&pci_dir).expect("create pci dir");
        for &dev in devices {
            let ib = root.join("class/infiniband").join(dev);
            fs::create_dir_all(&ib).expect("create ib device dir");
            symlink(&pci_dir, ib.join("device")).expect("symlink pci parent");
        }
        Self { root }
    }

    fn sysfs(&self) -> Sysfs {
        Sysfs::at(&self.root)
    }
}

impl Drop for TempSysfs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Authority {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Authority {
    fn new(name: &str) -> Self {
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
        Self { cert, key }
    }

    fn ca_der(&self) -> Vec<CertificateDer<'static>> {
        vec![self.cert.der().clone()]
    }

    fn roots(&self) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        roots
    }

    fn identity_raw(
        &self,
        replica: usize,
        serial: u8,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        assert!(serial > 0 && serial < 128);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![NAMES[replica].to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        (vec![cert.der().clone()], key)
    }

    fn identity(&self, replica: usize, serial: u8) -> TlsSettings {
        let (chain, key) = self.identity_raw(replica, serial);
        TlsSettings::new(chain, key)
    }

    fn peer_tls(&self, replica: u16, count: usize, serial: u8) -> PeerTls {
        PeerTls::new(
            replica,
            &NAMES[..count],
            self.ca_der(),
            self.identity(usize::from(replica), serial),
        )
        .unwrap()
    }

    fn crl(&self, serials: &[u8]) -> CertificateRevocationListDer<'static> {
        let params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(2090, 1, 1),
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
}

/// RDMA left to choose, as every test here was written for: the default
/// became Off in D591.
fn auto_rdma() -> RdmaConfig {
    RdmaConfig {
        mode: RdmaMode::Auto,
        ..RdmaConfig::default()
    }
}

fn hw_provider(fabric: &Fabric, sysfs: &TempSysfs, skip_self_test: bool) -> RdmaProvider {
    let mut cfg = RdmaTestConfig::new(fabric.stand_in(), sysfs.sysfs());
    cfg.skip_self_test = skip_self_test;
    cfg.guard_tcp_bias_ns = 2_000_000;
    RdmaProvider::custom(cfg)
}

fn bind_pair(ip: IpAddr) -> (TcpListener, TcpListener, Vec<SocketAddr>) {
    let l0 = TcpListener::bind((ip, 0)).unwrap();
    let l1 = TcpListener::bind((ip, 0)).unwrap();
    let addrs = vec![l0.local_addr().unwrap(), l1.local_addr().unwrap()];
    (l0, l1, addrs)
}

fn link_cfg(rdma: RdmaConfig) -> LinkConfig {
    LinkConfig {
        cluster_id: CLUSTER,
        rdma,
        keep_alive: Duration::ZERO,
        ..LinkConfig::default()
    }
}

const fn tag_for(lane: Lane) -> u8 {
    match lane {
        Lane::Protocol => TAG_PROTO,
        Lane::Control => TAG_CTRL,
        Lane::Bulk => TAG_BULK,
    }
}

fn make_marked_msg(lane: Lane, partition: u32, sender: u16, seq: u64, marker: &[u8]) -> Bytes {
    let mut buf = Vec::with_capacity(23 + marker.len());
    buf.push(tag_for(lane));
    buf.extend_from_slice(&CLUSTER.to_le_bytes());
    buf.extend_from_slice(&partition.to_le_bytes());
    buf.extend_from_slice(&sender.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.extend_from_slice(marker);
    Bytes::from(buf)
}

fn msg_seq(msg: &[u8]) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&msg[15..23]);
    u64::from_le_bytes(raw)
}

fn msg_sender(msg: &[u8]) -> u16 {
    u16::from_le_bytes([msg[13], msg[14]])
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[derive(Default)]
struct Collector {
    messages: Mutex<Vec<Bytes>>,
}

impl Collector {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn snapshot(&self) -> Vec<Bytes> {
        self.messages.lock().unwrap().clone()
    }

    fn len(&self) -> usize {
        self.messages.lock().unwrap().len()
    }

    fn is_empty(&self) -> bool {
        self.messages.lock().unwrap().is_empty()
    }

    fn clear(&self) {
        self.messages.lock().unwrap().clear();
    }
}

impl Inbound for Collector {
    fn deliver(&self, _version: u16, message: Bytes) {
        self.messages.lock().unwrap().push(message);
    }
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT_LIMIT;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for: {what}");
}

fn send_guaranteed(links: &dyn PeerLinks, to: u16, msg: Bytes) {
    let ver = Versions::RELEASED.highest();
    let deadline = Instant::now() + WAIT_LIMIT;
    while !links.send(to, ver, msg.clone()) {
        assert!(Instant::now() < deadline, "timed out queueing send to {to}");
        thread::sleep(Duration::from_millis(2));
    }
}

/// Sends one initial message each way to trigger lazy outbound TCP dials,
/// waits for both messages to arrive and all three traffic classes to switch
/// onto RDMA on both peers, then clears both collectors before test assertions.
fn bring_up_rdma(what: &str, a: &TlsLinks, b: &TlsLinks, in_a: &Collector, in_b: &Collector) {
    send_guaranteed(a, 1, make_marked_msg(Lane::Protocol, 0, 0, 0, b"kick-ab"));
    send_guaranteed(b, 0, make_marked_msg(Lane::Protocol, 0, 1, 0, b"kick-ba"));
    wait_until("initial TLS proof messages delivered", || {
        in_a.len() == 1 && in_b.len() == 1
    });
    let deadline = Instant::now() + WAIT_LIMIT;
    loop {
        let sa = a.stats();
        let sb = b.stats();
        if sa.rdma_peers == 1
            && sb.rdma_peers == 1
            && sa.rdma_switches >= 3
            && sb.rdma_switches >= 3
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for: {what} (a={:?}, b={:?})",
            a.rdma().peers,
            b.rdma().peers
        );
        thread::sleep(Duration::from_millis(5));
    }
    in_a.clear();
    in_b.clear();
}

fn finish_handshake(conn: &mut rustls::Connection, tcp: &mut TcpStream) {
    while conn.is_handshaking() || conn.wants_write() {
        match conn.complete_io(tcp) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => panic!("TLS handshake error: {e}"),
        }
    }
}

fn loopback_handshake(
    client_cfg: Arc<rustls::ClientConfig>,
    server_cfg: Arc<rustls::ServerConfig>,
    server_name: &str,
) -> (rustls::Connection, rustls::Connection) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let server_thread = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut conn =
            rustls::Connection::Server(rustls::ServerConnection::new(server_cfg).unwrap());
        finish_handshake(&mut conn, &mut tcp);
        // Exchange one byte so TLS 1.3 client post-handshake cert check completes.
        let mut ping = [0u8; 1];
        match &mut conn {
            rustls::Connection::Server(srv) => {
                let mut stream = rustls::Stream::new(srv, &mut tcp);
                stream.read_exact(&mut ping).unwrap();
                stream.write_all(&[0x5A]).unwrap();
                stream.flush().unwrap();
            }
            rustls::Connection::Client(_) => panic!("expected server TLS connection"),
        }
        conn
    });
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let name = ServerName::try_from(server_name).unwrap().to_owned();
    let mut client =
        rustls::Connection::Client(rustls::ClientConnection::new(client_cfg, name).unwrap());
    assert!(
        export_tls13_secret(&client).is_none(),
        "exporter must return None before handshake finishes"
    );
    finish_handshake(&mut client, &mut tcp);
    let mut pong = [0u8; 1];
    match &mut client {
        rustls::Connection::Client(cli) => {
            let mut stream = rustls::Stream::new(cli, &mut tcp);
            stream.write_all(&[0xA5]).unwrap();
            stream.flush().unwrap();
            stream.read_exact(&mut pong).unwrap();
        }
        rustls::Connection::Server(_) => panic!("expected client TLS connection"),
    }
    assert_eq!(pong, [0x5A]);
    let server = server_thread.join().unwrap();
    (client, server)
}

fn base_params(direction: Direction, sender: u16, receiver: u16, peer: u16) -> KeyParams {
    KeyParams {
        cluster_id: CLUSTER,
        sender,
        receiver,
        peer,
        direction,
        lane: Lane::Protocol,
        session_id: 0x0102_0304_0506_0708,
        nonce_a: [0x11; 16],
        nonce_b: [0x22; 16],
        epoch: 0,
    }
}

/// Real loopback mTLS `LinkSecurity` that relies on the default
/// `LinkSecurity::rdma_keys() -> None` to test a custom security without keys.
struct KeylessTlsSecurity {
    me: u16,
    peer: u16,
    peer_name: ServerName<'static>,
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
}

struct SimpleTlsStream {
    tls: rustls::Connection,
    tcp: TcpStream,
}

impl Read for SimpleTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut did_read = false;
        loop {
            match self.tls.reader().read(buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                done => return done,
            }
            if did_read {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            did_read = true;
            if self.tls.read_tls(&mut self.tcp)? == 0 {
                return Ok(0);
            }
            self.tls
                .process_new_packets()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if self.tls.wants_write() {
                let _ = self.tls.write_tls(&mut self.tcp);
            }
        }
    }
}

impl Write for SimpleTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.tls.writer().write(buf)?;
        while self.tls.wants_write() {
            match self.tls.write_tls(&mut self.tcp) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.writer().flush()?;
        while self.tls.wants_write() {
            self.tls.write_tls(&mut self.tcp)?;
        }
        self.tcp.flush()
    }
}

impl LinkStream for SimpleTlsStream {
    fn wants_write(&self) -> bool {
        self.tls.wants_write()
    }
}

fn read_exact_setup(
    stream: &mut SimpleTlsStream,
    buf: &mut [u8],
    give_up: &dyn Fn() -> bool,
) -> io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        if give_up() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_all_setup(
    stream: &mut SimpleTlsStream,
    buf: &[u8],
    give_up: &dyn Fn() -> bool,
) -> io::Result<()> {
    stream.tls.writer().write_all(buf)?;
    while stream.tls.wants_write() {
        if give_up() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match stream.tls.write_tls(&mut stream.tcp) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    stream.tcp.flush()
}

impl LinkSecurity for KeylessTlsSecurity {
    fn dial(
        &self,
        _to: u16,
        mut tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<Box<dyn LinkStream>> {
        let mut tls = rustls::Connection::Client(
            rustls::ClientConnection::new(Arc::clone(&self.client), self.peer_name.clone())
                .map_err(io::Error::other)?,
        );
        while tls.is_handshaking() || tls.wants_write() {
            if give_up() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match tls.complete_io(&mut tcp) {
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        let mut stream = SimpleTlsStream { tls, tcp };
        write_all_setup(&mut stream, &self.me.to_le_bytes(), give_up)?;
        let mut reply = [0u8; 2];
        read_exact_setup(&mut stream, &mut reply, give_up)?;
        Ok(Box::new(stream))
    }

    fn accept(
        &self,
        mut tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<(Box<dyn LinkStream>, u16)> {
        let mut tls = rustls::Connection::Server(
            rustls::ServerConnection::new(Arc::clone(&self.server)).map_err(io::Error::other)?,
        );
        while tls.is_handshaking() || tls.wants_write() {
            if give_up() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match tls.complete_io(&mut tcp) {
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        let mut stream = SimpleTlsStream { tls, tcp };
        let mut heard = [0u8; 2];
        read_exact_setup(&mut stream, &mut heard, give_up)?;
        write_all_setup(&mut stream, &self.me.to_le_bytes(), give_up)?;
        Ok((Box::new(stream), self.peer))
    }
}

#[test]
fn loopback_tls13_exporter_matches_both_ends_and_separates_reconnects() {
    assert_eq!(EXPORTER_LABEL, b"EXPERIMENTAL-zero-rs-rdma-v1");
    assert!(EXPORTER_CONTEXT.is_empty());

    let ca = Authority::new("exporter-test-ca");
    let (c0, k0) = ca.identity_raw(0, 1);
    let (c1, k1) = ca.identity_raw(1, 2);
    let client_cfg =
        mutual_client_config(ca.roots(), Crls::default(), c0, k0, &[TEST_ALPN]).unwrap();
    let server_cfg =
        mutual_server_config(c1, k1, ca.roots(), Crls::default(), &[TEST_ALPN]).unwrap();

    let (cli1, srv1) =
        loopback_handshake(Arc::clone(&client_cfg), Arc::clone(&server_cfg), NAMES[1]);
    assert_eq!(cli1.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(srv1.protocol_version(), Some(ProtocolVersion::TLSv1_3));

    let sec_cli1 = export_tls13_secret(&cli1).expect("client TLS 1.3 exporter");
    let sec_srv1 = export_tls13_secret(&srv1).expect("server TLS 1.3 exporter");
    assert!(
        sec_cli1.eq_bytes(&sec_srv1),
        "client and server must export identical 32 bytes from one TLS 1.3 connection"
    );

    // Calling exporter twice on the same connection is deterministic.
    let sec_cli1_again = export_tls13_secret(&cli1).unwrap();
    assert!(sec_cli1.eq_bytes(&sec_cli1_again));

    // A fresh connection on reconnect must yield distinct exported bytes.
    let (cli2, srv2) = loopback_handshake(client_cfg, server_cfg, NAMES[1]);
    let sec_cli2 = export_tls13_secret(&cli2).unwrap();
    let sec_srv2 = export_tls13_secret(&srv2).unwrap();
    assert!(sec_cli2.eq_bytes(&sec_srv2));
    assert!(
        !sec_cli1.eq_bytes(&sec_cli2),
        "separate TLS 1.3 connections must export distinct secrets"
    );

    // Client Out and Server In derive matching AES-256-GCM seals.
    let mut seal_out =
        derive_seal(&sec_cli1, base_params(Direction::Out, 0, 1, 1)).expect("out seal");
    let mut seal_in = derive_seal(&sec_srv1, base_params(Direction::In, 0, 1, 0)).expect("in seal");
    let aad = [0x42u8; AAD_LEN];
    let plain = b"authenticated-loopback-rdma-payload";
    let mut buf = plain.to_vec();
    let mut tag = [0u8; TAG_LEN];
    seal_out.seal(42, &aad, &mut buf, &mut tag);
    assert_ne!(buf.as_slice(), plain.as_slice());
    assert_eq!(seal_in.open(42, &aad, &mut buf, &tag), Ok(()));
    assert_eq!(buf.as_slice(), plain.as_slice());
}

#[test]
fn tls12_connection_yields_no_exporter_secret_and_clears_stale_entry() {
    let ca = Authority::new("tls12-test-ca");
    let (c1, k1) = ca.identity_raw(1, 2);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(c1, k1)
            .unwrap(),
    );
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(ca.roots())
            .with_no_client_auth(),
    );

    let (cli, srv) = loopback_handshake(client_cfg, server_cfg, NAMES[1]);
    assert_eq!(cli.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert_eq!(srv.protocol_version(), Some(ProtocolVersion::TLSv1_2));
    assert!(export_tls13_secret(&cli).is_none());
    assert!(export_tls13_secret(&srv).is_none());

    // Installing from a non-TLS-1.3 connection also clears any stale prior generation.
    let table = KeyTable::new(4);
    let _old_lease = table
        .install(
            1,
            Direction::Out,
            ExportedSecret::from_bytes([0x99; EXPORT_LEN]),
        )
        .unwrap();
    assert!(table.generation(1, Direction::Out).is_some());
    assert!(table.install_from_tls(&cli, 1, Direction::Out).is_none());
    assert_eq!(table.generation(1, Direction::Out), None);
}

#[test]
fn hkdf_and_aead_reject_wrong_direction_lane_epoch_cluster_nonce_aad_and_tampering() {
    let secret = ExportedSecret::from_bytes([0x3Cu8; EXPORT_LEN]);
    let p_out = base_params(Direction::Out, 0, 1, 1);
    let mut sender = derive_seal(&secret, p_out).unwrap();
    let aad = [0x77u8; AAD_LEN];
    let plain = b"strict-domain-separation-check-payload-0123456789";
    let mut ct = plain.to_vec();
    let mut tag = [0u8; TAG_LEN];
    sender.seal(7, &aad, &mut ct, &mut tag);

    // Helper verifying `other` cannot open `(ct, tag)` and zeroes buffer on failure.
    let assert_refused = |other: &mut dyn Seal,
                          num: u64,
                          aad_in: &[u8; AAD_LEN],
                          tag_in: &[u8; TAG_LEN],
                          flip_ct: Option<usize>| {
        let mut copy = ct.clone();
        if let Some(idx) = flip_ct {
            copy[idx] ^= 0x80;
        }
        assert_eq!(other.open(num, aad_in, &mut copy, tag_in), Err(Refused));
        assert!(
            copy.iter().all(|&b| b == 0),
            "failed open must zero payload buffer"
        );
    };

    // Matching receiver succeeds on a fresh copy.
    let mut receiver = derive_seal(&secret, base_params(Direction::In, 0, 1, 0)).unwrap();
    let mut good = ct.clone();
    assert_eq!(receiver.open(7, &aad, &mut good, &tag), Ok(()));
    assert_eq!(good.as_slice(), plain.as_slice());

    // Tampered ciphertext, tag, AAD (including immediate credit bytes 32..36), and SEND number.
    assert_refused(&mut receiver, 7, &aad, &tag, Some(0));
    assert_refused(&mut receiver, 7, &aad, &tag, Some(ct.len() - 1));
    let mut bad_tag = tag;
    bad_tag[15] ^= 0x01;
    assert_refused(&mut receiver, 7, &aad, &bad_tag, None);
    let mut bad_aad = aad;
    bad_aad[35] ^= 0x01;
    assert_refused(&mut receiver, 7, &bad_aad, &tag, None);
    assert_refused(&mut receiver, 8, &aad, &tag, None);

    // Opposite direction (sender=1, receiver=0) with identical exporter bytes MUST NOT open.
    let mut rev_dir = derive_seal(&secret, base_params(Direction::Out, 1, 0, 0)).unwrap();
    assert_refused(&mut rev_dir, 7, &aad, &tag, None);

    // Distinct traffic classes.
    for other_lane in [Lane::Control, Lane::Bulk] {
        let mut p = base_params(Direction::In, 0, 1, 0);
        p.lane = other_lane;
        let mut s = derive_seal(&secret, p).unwrap();
        assert_refused(&mut s, 7, &aad, &tag, None);
    }

    // Distinct epoch, cluster, session id, nonce_a, nonce_b.
    let mutations: [fn(&mut KeyParams); 5] = [
        |p| p.epoch = 1,
        |p| p.cluster_id ^= 1,
        |p| p.session_id ^= 1,
        |p| p.nonce_a[0] ^= 1,
        |p| p.nonce_b[15] ^= 1,
    ];
    for mutate in mutations {
        let mut p = base_params(Direction::In, 0, 1, 0);
        mutate(&mut p);
        let mut s = derive_seal(&secret, p).unwrap();
        assert_refused(&mut s, 7, &aad, &tag, None);
    }

    // Empty payload (credit-only fragment) still authenticates AAD and tag.
    let mut empty = [];
    let mut empty_tag = [0u8; TAG_LEN];
    sender.seal(9, &aad, &mut empty, &mut empty_tag);
    assert_eq!(receiver.open(9, &aad, &mut empty, &empty_tag), Ok(()));
    assert_eq!(
        receiver.open(9, &bad_aad, &mut empty, &empty_tag),
        Err(Refused)
    );
}

#[test]
fn key_table_generation_lifetime_and_bounded_caps() {
    let table = KeyTable::new(4);
    let lease1 = table
        .install(
            1,
            Direction::Out,
            ExportedSecret::from_bytes([1u8; EXPORT_LEN]),
        )
        .unwrap();
    let g1 = lease1.generation();
    assert_eq!(table.generation(1, Direction::Out), Some(g1));

    // Derive two seals under generation 1 (e.g., two active session paths).
    let p_proto = base_params(Direction::Out, 0, 1, 1);
    let mut p_bulk = p_proto;
    p_bulk.lane = Lane::Bulk;
    let mut seal_a = table.seal_for(p_proto, g1).unwrap();
    let seal_b = table.seal_for(p_bulk, g1).unwrap();
    assert_eq!(table.active_seal_count(1, Direction::Out, g1), 2);
    assert!(table.has_generation(1, Direction::Out, g1));

    // Reconnect before lease1 drops: installs generation 2.
    let lease2 = table
        .install(
            1,
            Direction::Out,
            ExportedSecret::from_bytes([2u8; EXPORT_LEN]),
        )
        .unwrap();
    let g2 = lease2.generation();
    assert!(g2 > g1);
    assert_eq!(table.generation(1, Direction::Out), Some(g2));
    assert!(
        table.seal_for(p_proto, g1).is_none(),
        "superseded generation must never mint new epoch keys"
    );
    assert!(table.seal_for(p_proto, g2).is_some());

    // Dropping the older stream's lease MUST NOT remove generation 2.
    drop(lease1);
    assert_eq!(table.generation(1, Direction::Out), Some(g2));

    // Generation 1 remains tracked in retired until BOTH active seals end.
    assert!(table.has_generation(1, Direction::Out, g1));
    assert_eq!(table.retired_count(1, Direction::Out), 1);
    let aad = [0x10u8; AAD_LEN];
    let mut sample = b"in-flight".to_vec();
    let mut tag = [0u8; TAG_LEN];
    seal_a.seal(0, &aad, &mut sample, &mut tag);
    let mut peer_in = derive_seal(
        &ExportedSecret::from_bytes([1u8; EXPORT_LEN]),
        base_params(Direction::In, 0, 1, 0),
    )
    .unwrap();
    assert_eq!(peer_in.open(0, &aad, &mut sample, &tag), Ok(()));

    drop(seal_a);
    assert!(table.has_generation(1, Direction::Out, g1));
    assert_eq!(table.active_seal_count(1, Direction::Out, g1), 1);

    drop(seal_b);
    assert!(!table.has_generation(1, Direction::Out, g1));
    assert_eq!(table.retired_count(1, Direction::Out), 0);

    // Dropping lease2 with no active seals prunes the slot completely.
    drop(lease2);
    assert_eq!(table.generation(1, Direction::Out), None);
    assert_eq!(table.slot_count(), 0);

    // Reconnect storm: retired list stays bounded at MAX_RETIRED_PER_SLOT.
    let mut held_seals = Vec::new();
    let mut last_lease = None;
    for i in 0..64u8 {
        let lease = table
            .install(
                1,
                Direction::Out,
                ExportedSecret::from_bytes([i; EXPORT_LEN]),
            )
            .unwrap();
        let g = lease.generation();
        held_seals.push(table.seal_for(p_proto, g).unwrap());
        last_lease = Some(lease);
    }
    assert_eq!(table.slot_count(), 1);
    assert!(table.retired_count(1, Direction::Out) <= MAX_RETIRED_PER_SLOT);
    drop(held_seals);
    drop(last_lease);
    assert_eq!(table.slot_count(), 0);

    // Distinct peer slot cap prevents unbounded growth without evicting live peers.
    let small = KeyTable::with_max_slots(4);
    let mut live = Vec::new();
    for peer in 1..=4u16 {
        let l = small
            .install(
                peer,
                Direction::Out,
                ExportedSecret::from_bytes([peer as u8; EXPORT_LEN]),
            )
            .expect("within slot cap");
        live.push(l);
    }
    assert_eq!(small.slot_count(), 4);
    assert!(
        small
            .install(
                5,
                Direction::Out,
                ExportedSecret::from_bytes([5; EXPORT_LEN])
            )
            .is_none(),
        "overflow peer must not evict live peers"
    );
    for peer in 1..=4u16 {
        assert!(small.generation(peer, Direction::Out).is_some());
    }
    live.pop();
    assert_eq!(small.slot_count(), 3);
    let _p5 = small
        .install(
            5,
            Direction::Out,
            ExportedSecret::from_bytes([5; EXPORT_LEN]),
        )
        .expect("freed slot accepts new peer");
    assert_eq!(small.slot_count(), 4);
}

#[test]
fn tls_without_trusted_fabric_and_without_keys_stays_on_tls() {
    let ca = Authority::new("keyless-ca");
    let (c0, k0) = ca.identity_raw(0, 1);
    let (c1, k1) = ca.identity_raw(1, 2);
    let cli0 = mutual_client_config(
        ca.roots(),
        Crls::default(),
        c0.clone(),
        k0.clone_key(),
        &[TEST_ALPN],
    )
    .unwrap();
    let srv0 = mutual_server_config(c0, k0, ca.roots(), Crls::default(), &[TEST_ALPN]).unwrap();
    let cli1 = mutual_client_config(
        ca.roots(),
        Crls::default(),
        c1.clone(),
        k1.clone_key(),
        &[TEST_ALPN],
    )
    .unwrap();
    let srv1 = mutual_server_config(c1, k1, ca.roots(), Crls::default(), &[TEST_ALPN]).unwrap();

    let sysfs = TempSysfs::hardware(&["mlx_hw0"]);
    let fabric = Fabric::with_devices(101, vec![DeviceSpec::hardware("mlx_hw0")]);
    let (l0, l1, addrs) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let sec0: Arc<dyn LinkSecurity> = Arc::new(KeylessTlsSecurity {
        me: 0,
        peer: 1,
        peer_name: ServerName::try_from(NAMES[1]).unwrap().to_owned(),
        client: cli0,
        server: srv0,
    });
    let sec1: Arc<dyn LinkSecurity> = Arc::new(KeylessTlsSecurity {
        me: 1,
        peer: 0,
        peer_name: ServerName::try_from(NAMES[0]).unwrap().to_owned(),
        client: cli1,
        server: srv1,
    });

    let a = TcpLinks::new(0, l0, addrs.clone(), link_cfg(auto_rdma()))
        .unwrap()
        .secured(sec0)
        .with_rdma_provider(hw_provider(&fabric, &sysfs, false));
    let b = TcpLinks::new(1, l1, addrs, link_cfg(auto_rdma()))
        .unwrap()
        .secured(sec1)
        .with_rdma_provider(hw_provider(&fabric, &sysfs, false));

    let in_a = Collector::new();
    let in_b = Collector::new();
    a.start(in_a).unwrap();
    b.start(in_b.clone()).unwrap();

    assert!(!a.rdma_thread_started());
    assert!(!b.rdma_thread_started());
    let snap = a.rdma();
    let why = snap.unavailable.unwrap_or_default();
    assert_eq!(
        why, "TLS is active without RDMA key export or rdma.trusted_fabric",
        "unexpected unavailable reason: {why:?}"
    );
    assert_eq!(snap.counters.by_cause[Cause::CannotSeal.index()], 1);
    assert_eq!(fabric.mapped_regions(), 0);

    let msg = make_marked_msg(Lane::Protocol, 0, 0, 1, b"stays-on-tls");
    wait_until("keyless TLS delivers message over TCP/TLS", || {
        let _ = a.send(1, Versions::RELEASED.highest(), msg.clone());
        !in_b.is_empty()
    });
    assert_eq!(a.stats().rdma_sent, 0);
    assert_eq!(b.stats().rdma_received, 0);

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn tls_without_trusted_fabric_seals_every_fragment() {
    let ca = Authority::new("sealed-ca");
    let tls0 = ca.peer_tls(0, 2, 1);
    let tls1 = ca.peer_tls(1, 2, 2);

    let sysfs = TempSysfs::hardware(&["mlx_hw0"]);
    let fabric = Fabric::with_devices(202, vec![DeviceSpec::hardware("mlx_hw0")]);
    fabric.set_record_sends(true);
    let (l0, l1, addrs) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let a = TlsLinks::new(l0, addrs.clone(), tls0, link_cfg(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, true));
    let b = TlsLinks::new(l1, addrs, tls1, link_cfg(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, true));

    let in_a = Collector::new();
    let in_b = Collector::new();
    a.start(in_a.clone()).unwrap();
    b.start(in_b.clone()).unwrap();

    bring_up_rdma("sealed TLS RDMA sessions reach Rdma", &a, &b, &in_a, &in_b);

    let secret_marker = b"CONFIDENTIAL-MARKER-PLAINTEXT-9F42A17E-NEVER-IN-WIRE-BYTES";
    let mut seq = 1u64;
    for lane in Lane::ALL {
        for _ in 0..10 {
            send_guaranteed(&a, 1, make_marked_msg(lane, 0, 0, seq, secret_marker));
            seq += 1;
            send_guaranteed(&b, 0, make_marked_msg(lane, 0, 1, seq, secret_marker));
            seq += 1;
        }
    }
    wait_until("all 60 sealed messages delivered", || {
        in_a.len() == 30 && in_b.len() == 30
    });
    assert!(a.stats().rdma_sent > 0 && b.stats().rdma_received > 0);
    assert!(b.stats().rdma_sent > 0 && a.stats().rdma_received > 0);

    for m in in_a.snapshot().into_iter().chain(in_b.snapshot()) {
        assert!(contains_subslice(&m, secret_marker));
    }

    let recorded = fabric.recorded_sends();
    assert!(!recorded.is_empty());
    let short_needle = &secret_marker[..24];
    for frag in &recorded {
        assert!(
            frag.bytes.len() >= HEADER_LEN + TAG_LEN,
            "sealed fragment shorter than header+tag: {}",
            frag.bytes.len()
        );
        assert_ne!(
            frag.bytes[3] & FLAG_SEALED,
            0,
            "every fragment under TLS without trusted_fabric must carry FLAG_SEALED"
        );
        assert_eq!(
            &frag.bytes[28..32],
            &[0, 0, 0, 0],
            "sealed fragment header CRC field must stay zeroed"
        );
        assert!(
            !contains_subslice(&frag.bytes, short_needle),
            "plaintext marker leaked into recorded RDMA fragment!"
        );
    }

    let keys_a = a.rdma_keys();
    let keys_b = b.rdma_keys();
    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
    wait_until("key tables drain on stop", || {
        keys_a.slot_count() == 0 && keys_b.slot_count() == 0
    });
}

#[test]
fn one_trusted_fabric_and_one_default_stays_sealed() {
    let ca = Authority::new("mixed-seal-ca");
    let tls0 = ca.peer_tls(0, 2, 1);
    let tls1 = ca.peer_tls(1, 2, 2);

    let sysfs = TempSysfs::hardware(&["mlx_hw0"]);
    let fabric = Fabric::with_devices(303, vec![DeviceSpec::hardware("mlx_hw0")]);
    fabric.set_record_sends(true);
    let (l0, l1, addrs) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));

    // Node 0 sets trusted_fabric=true (Able), node 1 keeps default false (Required).
    let cfg_able = link_cfg(RdmaConfig {
        trusted_fabric: true,
        ..auto_rdma()
    });
    let cfg_req = link_cfg(RdmaConfig {
        trusted_fabric: false,
        ..auto_rdma()
    });

    let a = TlsLinks::new(l0, addrs.clone(), tls0, cfg_able)
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, true));
    let b = TlsLinks::new(l1, addrs, tls1, cfg_req)
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, true));

    let in_a = Collector::new();
    let in_b = Collector::new();
    a.start(in_a.clone()).unwrap();
    b.start(in_b.clone()).unwrap();

    bring_up_rdma(
        "mixed trusted_fabric pair opens sealed session",
        &a,
        &b,
        &in_a,
        &in_b,
    );

    let marker = b"MIXED-NEGOTIATION-MUST-REMAIN-SEALED-PAYLOAD-44AA";
    for seq in 1..=12u64 {
        send_guaranteed(&a, 1, make_marked_msg(Lane::Control, 0, 0, seq, marker));
    }
    wait_until("all 12 messages delivered", || in_b.len() == 12);
    assert!(a.stats().rdma_sent > 0);

    let recorded = fabric.recorded_sends();
    assert!(!recorded.is_empty());
    for frag in &recorded {
        assert_ne!(frag.bytes[3] & FLAG_SEALED, 0);
        assert!(!contains_subslice(&frag.bytes, &marker[..24]));
    }

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn tls_with_trusted_fabric_is_unsealed() {
    let ca = Authority::new("trusted-ca");
    let tls0 = ca.peer_tls(0, 2, 1);
    let tls1 = ca.peer_tls(1, 2, 2);

    let sysfs = TempSysfs::hardware(&["mlx_hw0"]);
    let fabric = Fabric::with_devices(404, vec![DeviceSpec::hardware("mlx_hw0")]);
    fabric.set_record_sends(true);
    let (l0, l1, addrs) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let cfg = link_cfg(RdmaConfig {
        trusted_fabric: true,
        ..auto_rdma()
    });
    let a = TlsLinks::new(l0, addrs.clone(), tls0, cfg)
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, true));
    let b = TlsLinks::new(l1, addrs, tls1, cfg)
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, true));

    let in_a = Collector::new();
    let in_b = Collector::new();
    a.start(in_a.clone()).unwrap();
    b.start(in_b.clone()).unwrap();

    bring_up_rdma(
        "trusted_fabric pair opens unsealed session",
        &a,
        &b,
        &in_a,
        &in_b,
    );

    let marker = b"UNSEALED-TRUSTED-FABRIC-MARKER-8811CC";
    for seq in 1..=8u64 {
        send_guaranteed(&a, 1, make_marked_msg(Lane::Bulk, 0, 0, seq, marker));
    }
    wait_until("all 8 unsealed messages delivered", || in_b.len() == 8);
    assert!(a.stats().rdma_sent > 0);

    let recorded = fabric.recorded_sends();
    assert!(!recorded.is_empty());
    assert!(recorded.iter().all(|f| f.bytes[3] & FLAG_SEALED == 0));
    assert!(
        recorded.iter().any(|f| contains_subslice(&f.bytes, marker)),
        "expected unsealed payload marker to appear in wire bytes when both sides trust fabric"
    );

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn a_fragment_that_fails_to_open_ends_the_session() {
    let ca = Authority::new("tamper-ca");
    let tls0 = ca.peer_tls(0, 2, 1);
    let tls1 = ca.peer_tls(1, 2, 2);

    let sysfs = TempSysfs::hardware(&["mlx_hw0"]);
    let fabric = Fabric::with_devices(505, vec![DeviceSpec::hardware("mlx_hw0")]);
    fabric.set_record_sends(true);
    let (l0, l1, addrs) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let a = TlsLinks::new(l0, addrs.clone(), tls0, link_cfg(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, true));
    let b = TlsLinks::new(l1, addrs, tls1, link_cfg(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, true));

    let in_a = Collector::new();
    let in_b = Collector::new();
    a.start(in_a.clone()).unwrap();
    b.start(in_b.clone()).unwrap();

    bring_up_rdma("sealed session Rdma before tamper", &a, &b, &in_a, &in_b);

    // Send a warm-up Bulk message so we can identify the exact Bulk QP.
    let warm = make_marked_msg(Lane::Bulk, 0, 0, 1, b"warmup-bulk-payload");
    send_guaranteed(&a, 1, warm);
    wait_until("warmup message delivered", || in_b.len() == 1);

    let bulk_qp = fabric
        .recorded_sends()
        .into_iter()
        .rev()
        .find(|s| {
            s.bytes.len() >= HEADER_LEN + TAG_LEN
                && s.bytes[1] == 0
                && s.bytes[2] == Lane::Bulk.as_u8()
        })
        .expect("recorded Bulk data fragment")
        .from_qp;

    // Flip the first byte after the 32-byte header (inside ciphertext/tag).
    fabric.push_transform(
        bulk_qp,
        Transform::CorruptByte {
            offset: HEADER_LEN,
            xor: 0x01,
        },
    );

    let target_marker = b"MUST-DELIVER-INTACT-VIA-TCP-RESEND";
    let msg2 = make_marked_msg(Lane::Bulk, 0, 0, 2, target_marker);
    send_guaranteed(&a, 1, msg2.clone());

    wait_until(
        "receiver records SealFailed, fallback, and message arrives intact",
        || {
            b.rdma().counters.by_cause[Cause::SealFailed.index()] >= 1
                && b.stats().rdma_fallbacks >= 1
                && in_b.len() == 2
        },
    );
    let delivered = in_b.snapshot();
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered[1], msg2);

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn keys_changed_end_the_session() {
    let ca = Authority::new("keys-changed-ca");
    let tls0 = ca.peer_tls(0, 2, 1);
    let tls1 = ca.peer_tls(1, 2, 2);

    let sysfs = TempSysfs::hardware(&["mlx_hw0"]);
    let fabric = Fabric::with_devices(605, vec![DeviceSpec::hardware("mlx_hw0")]);
    let (l0, l1, addrs) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let a = TlsLinks::new(l0, addrs.clone(), tls0, link_cfg(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, false));
    let b = TlsLinks::new(l1, addrs, tls1, link_cfg(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, false));

    let in_a = Collector::new();
    let in_b = Collector::new();
    a.start(in_a.clone()).unwrap();
    b.start(in_b.clone()).unwrap();

    bring_up_rdma("sealed session Rdma before key clear", &a, &b, &in_a, &in_b);

    // Clear the outbound generation while TCP remains open so check_key_generations
    // terminates the active sealed session strictly with Cause::KeysChanged.
    let keys_a = a.rdma_keys();
    keys_a.clear_current(1, Direction::Out);
    wait_until("session closes with KeysChanged", || {
        a.stats().rdma_peers == 0
            && a.stats().rdma_fallbacks >= 1
            && a.rdma().counters.by_cause[Cause::KeysChanged.index()] >= 1
    });

    // Traffic continues safely over TLS TCP.
    let after = make_marked_msg(Lane::Protocol, 0, 0, 99, b"after-keys-changed");
    send_guaranteed(&a, 1, after.clone());
    wait_until("post-fallback message delivered over TLS", || {
        in_b.snapshot().contains(&after)
    });

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn keys_changed_on_revocation_ends_the_session() {
    let ca = Authority::new("revoke-ca");
    let tls0 = ca.peer_tls(0, 2, 1);
    let tls1 = ca.peer_tls(1, 2, 2);

    let sysfs = TempSysfs::hardware(&["mlx_hw0"]);
    let fabric = Fabric::with_devices(606, vec![DeviceSpec::hardware("mlx_hw0")]);
    let (l0, l1, addrs) = bind_pair(IpAddr::V4(Ipv4Addr::LOCALHOST));

    // Keep keep_alive = Duration::ZERO to prove revocation closes the RDMA
    // session even while TCP links are otherwise idle.
    let a = TlsLinks::new(l0, addrs.clone(), tls0.clone(), link_cfg(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, false));
    let b = TlsLinks::new(l1, addrs, tls1, link_cfg(auto_rdma()))
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, false));

    let in_a = Collector::new();
    let in_b = Collector::new();
    a.start(in_a.clone()).unwrap();
    b.start(in_b.clone()).unwrap();

    bring_up_rdma(
        "sealed session Rdma before revocation",
        &a,
        &b,
        &in_a,
        &in_b,
    );
    send_guaranteed(
        &a,
        1,
        make_marked_msg(Lane::Protocol, 0, 0, 1, b"pre-revoke"),
    );
    wait_until("pre-revoke message delivered", || in_b.len() == 1);

    let keys_a = a.rdma_keys();
    assert!(keys_a.generation(1, Direction::Out).is_some());
    assert!(keys_a.generation(1, Direction::In).is_some());

    // Revoke replica 1's certificate (serial 2) on node 0.
    let crl = ca.crl(&[2]);
    let tls0_updated = tls0.with_crls(vec![crl]).unwrap();
    assert!(tls0_updated.closed_untrusted() > 0);

    // Exporter generations are cleared immediately by revocation.
    assert_eq!(keys_a.generation(1, Direction::Out), None);
    assert_eq!(keys_a.generation(1, Direction::In), None);

    wait_until("RDMA session closes after CRL revocation", || {
        let c = a.rdma().counters.by_cause;
        a.stats().rdma_peers == 0
            && a.stats().rdma_fallbacks >= 1
            && (c[Cause::KeysChanged.index()] >= 1 || c[Cause::TcpClosed.index()] >= 1)
    });

    a.stop();
    b.stop();
    assert_eq!(fabric.mapped_regions(), 0);
}

#[test]
fn tls_links_forwards_bound_failure_detection() {
    fn tune_partition(rc: &mut ReplicaConfig) {
        rc.election_timeout = if rc.partition == 1 {
            250_000_000
        } else {
            600_000_000
        };
    }

    let ca = Authority::new("bound-ca");
    let tls0 = ca.peer_tls(0, 3, 1);
    let sysfs = TempSysfs::hardware(&["mlx_hw0"]);
    let fabric = Fabric::with_devices(707, vec![DeviceSpec::hardware("mlx_hw0")]);

    let l0 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let l1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let l2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let peers = vec![
        l0.local_addr().unwrap(),
        l1.local_addr().unwrap(),
        l2.local_addr().unwrap(),
    ];

    let links = Arc::new(
        TlsLinks::new(
            l0,
            peers,
            tls0,
            link_cfg(RdmaConfig {
                mode: RdmaMode::On,
                ..auto_rdma()
            }),
        )
        .unwrap()
        .with_rdma_provider(hw_provider(&fabric, &sysfs, false)),
    );
    let mut g = GroupConfig::new(CLUSTER, 0, 3, GROUP_SEED);
    g.new_group = true;
    g.tune = tune_partition;
    let peer_links = Arc::clone(&links);
    let rt = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .group(g, peer_links)
        .start()
        .unwrap();
    assert_eq!(
        links.rdma_timeout_code(),
        Some(8),
        "TlsLinks must forward bound_failure_detection to TcpLinks"
    );
    rt.shutdown();
    drop(l1);
    drop(l2);
    assert_eq!(fabric.mapped_regions(), 0);
}

struct Discovered {
    name: String,
    bind_ip: IpAddr,
    software: bool,
}

fn discover_device(test: &str) -> Option<Discovered> {
    match find_device() {
        Ok(dev) => {
            println!(
                "fact: {test} using device {} (software={}) on {}",
                dev.name, dev.software, dev.bind_ip
            );
            Some(dev)
        }
        Err(why) => {
            let required = std::env::var("ZR_RDMA_DEVICE").is_ok_and(|v| v == "required");
            assert!(
                !required,
                "{test}: no RDMA device ({why}), and ZR_RDMA_DEVICE=required"
            );
            println!("skipped: no RDMA device ({why}): {test}");
            None
        }
    }
}

fn find_device() -> Result<Discovered, String> {
    let verbs = LibVerbs::load().map_err(|why| why.to_string())?;
    let names = verbs.device_names().map_err(|why| why.to_string())?;
    let sysfs = Sysfs::system();
    let mut software_fallback: Option<Discovered> = None;

    for name in names {
        let Ok(ctx) = verbs.open(&name) else {
            continue;
        };
        let Ok(facts) = verbs.query_device(&ctx) else {
            let _ = verbs.close(ctx);
            continue;
        };
        if facts.iwarp {
            let _ = verbs.close(ctx);
            continue;
        }
        let is_sw = net::software_signs(&sysfs, &name, facts.vendor_id).is_software();
        let mut found_ip: Option<IpAddr> = None;
        for port in 1..=facts.ports {
            let Ok(pf) = verbs.query_port(&ctx, port) else {
                continue;
            };
            if !pf.active() {
                continue;
            }
            let Ok(gids) = verbs.gids(&ctx, port) else {
                continue;
            };
            let ip = match pf.link_layer {
                LinkLayer::Ethernet => gids
                    .iter()
                    .filter(|g| g.kind == GidKind::RoceV2)
                    .chain(gids.iter().filter(|g| g.kind == GidKind::RoceV1))
                    .find_map(|g| {
                        let addr = Ipv6Addr::from(g.raw).to_ipv4_mapped().map(IpAddr::V4)?;
                        let iface = net::interface_of(addr).ok()??;
                        net::choose_gid(&gids, pf.link_layer, &iface, addr, &sysfs)?;
                        TcpListener::bind((addr, 0)).ok()?;
                        Some(addr)
                    }),
                LinkLayer::InfiniBand | LinkLayer::Unspecified => None,
            };
            if ip.is_some() {
                found_ip = ip;
                break;
            }
        }
        let _ = verbs.close(ctx);
        if let Some(bind_ip) = found_ip {
            let dev = Discovered {
                name,
                bind_ip,
                software: is_sw,
            };
            if !is_sw {
                return Ok(dev);
            }
            if software_fallback.is_none() {
                software_fallback = Some(dev);
            }
        }
    }

    software_fallback
        .ok_or_else(|| "no active RoCE port with a bindable local IPv4 address".to_owned())
}

#[test]
fn sealed_over_the_device() {
    let Some(dev) = discover_device("sealed_over_the_device") else {
        return;
    };

    let ca = Authority::new("device-sealed-ca");
    let tls0 = ca.peer_tls(0, 2, 1);
    let tls1 = ca.peer_tls(1, 2, 2);
    let (l0, l1, addrs) = bind_pair(dev.bind_ip);

    let cfg = link_cfg(RdmaConfig {
        mode: RdmaMode::Auto,
        software: dev.software,
        trusted_fabric: false,
        ..auto_rdma()
    });
    let a = TlsLinks::new(l0, addrs.clone(), tls0.clone(), cfg).unwrap();
    let b = TlsLinks::new(l1, addrs, tls1, cfg).unwrap();

    let in_a = Collector::new();
    let in_b = Collector::new();
    a.start(in_a.clone()).unwrap();
    b.start(in_b.clone()).unwrap();

    bring_up_rdma(
        "real device sealed TLS RDMA sessions reach Rdma",
        &a,
        &b,
        &in_a,
        &in_b,
    );

    assert_eq!(a.rdma().peers[0].state, PeerState::Rdma);
    assert_eq!(b.rdma().peers[0].state, PeerState::Rdma);
    let keys_a = a.rdma_keys();
    let keys_b = b.rdma_keys();
    assert!(keys_a.generation(1, Direction::Out).is_some());
    assert!(keys_a.generation(1, Direction::In).is_some());
    assert!(keys_b.generation(0, Direction::Out).is_some());
    assert!(keys_b.generation(0, Direction::In).is_some());

    let mut sent_ab: [Vec<u64>; 3] = Default::default();
    let mut sent_ba: [Vec<u64>; 3] = Default::default();
    let mut seq = 1u64;
    let payload_sizes = [32usize, 256, 4096];
    for (idx, lane) in Lane::ALL.into_iter().enumerate() {
        let marker = vec![0xA0u8.wrapping_add(idx as u8); payload_sizes[idx]];
        for _ in 0..20 {
            send_guaranteed(&a, 1, make_marked_msg(lane, 0, 0, seq, &marker));
            sent_ab[lane.index()].push(seq);
            seq += 1;

            send_guaranteed(&b, 0, make_marked_msg(lane, 0, 1, seq, &marker));
            sent_ba[lane.index()].push(seq);
            seq += 1;
        }
    }

    wait_until("all 120 sealed real-device messages delivered", || {
        in_a.len() == 60 && in_b.len() == 60
    });

    let verify_order = |got: Vec<Bytes>, expected_sender: u16, expected: &[Vec<u64>; 3]| {
        let mut by_lane: [Vec<u64>; 3] = Default::default();
        let mut seen = HashSet::new();
        for msg in got {
            assert_eq!(msg_sender(&msg), expected_sender);
            let s = msg_seq(&msg);
            assert!(seen.insert(s), "duplicate message seq {s}");
            by_lane[message_lane(&msg).index()].push(s);
        }
        assert_eq!(&by_lane, expected);
    };
    verify_order(in_b.snapshot(), 0, &sent_ab);
    verify_order(in_a.snapshot(), 1, &sent_ba);

    let sa = a.stats();
    let sb = b.stats();
    assert!(sa.rdma_sent > 0 && sb.rdma_received > 0);
    assert!(sb.rdma_sent > 0 && sa.rdma_received > 0);
    assert_eq!(sa.rdma_lost, 0);
    assert_eq!(sb.rdma_lost, 0);
    println!(
        "fact: sealed_over_the_device a_sent={} a_rdma_sent={} a_direct_hits={} b_rdma_recv={} switches={}",
        sa.sent, sa.rdma_sent, sa.direct_send_hits, sb.rdma_received, sa.rdma_switches
    );

    // Revoking replica 1 ends the live sealed session cleanly.
    let crl = ca.crl(&[2]);
    let tls0 = tls0.with_crls(vec![crl]).unwrap();
    assert!(tls0.closed_untrusted() > 0);
    assert_eq!(keys_a.generation(1, Direction::Out), None);
    assert_eq!(keys_a.generation(1, Direction::In), None);
    wait_until("live sealed session ends on revocation", || {
        let c = a.rdma().counters.by_cause;
        a.stats().rdma_peers == 0
            && a.stats().rdma_fallbacks >= 1
            && (c[Cause::KeysChanged.index()] >= 1 || c[Cause::TcpClosed.index()] >= 1)
    });
    let c = a.rdma().counters.by_cause;
    println!(
        "fact: sealed_over_the_device revoked fallbacks={} keys_changed={} tcp_closed={}",
        a.stats().rdma_fallbacks,
        c[Cause::KeysChanged.index()],
        c[Cause::TcpClosed.index()]
    );

    a.stop();
    b.stop();
    wait_until("live device key tables drain on stop", || {
        keys_a.slot_count() == 0 && keys_b.slot_count() == 0
    });
}
