//! Integration tests for admin listener client-certificate CRLs and live
//! open-connection revocation re-check on reload.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
};
use zr_transport::rustls::{self, ClientConnection, RootCertStore, StreamOwned};

const PATIENCE: Duration = Duration::from_secs(10);

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zr-admin-crls-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let target = self.path(name);
        let tmp = self.path(&format!("{name}.tmp"));
        std::fs::write(&tmp, text).unwrap();
        std::fs::rename(&tmp, &target).unwrap();
        target
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Authority {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Authority {
    fn new(cn: &str) -> Authority {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key).unwrap();
        Authority { cert, key }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn issue(
        &self,
        dns_name: &str,
        serial: u8,
    ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![dns_name.to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial]));
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        (
            cert.der().clone(),
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }

    fn crl_until(
        &self,
        serials: &[u8],
        crl_number: u8,
        next: Duration,
    ) -> CertificateRevocationListDer<'static> {
        let params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(1970, 1, 1) + next,
            crl_number: rcgen::SerialNumber::from_slice(&[crl_number]),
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

    fn crl_pem(&self, serials: &[u8], crl_number: u8) -> String {
        let next =
            (rcgen::date_time_ymd(2090, 1, 1) - rcgen::date_time_ymd(1970, 1, 1)).unsigned_abs();
        let params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(1970, 1, 1) + next,
            crl_number: rcgen::SerialNumber::from_slice(&[crl_number]),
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
            .pem()
            .unwrap()
    }
}

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap()
}

fn tls_connect(
    addr: SocketAddr,
    server_root: &CertificateDer<'static>,
    client_cert: &CertificateDer<'static>,
    client_key: &PrivateKeyDer<'static>,
) -> std::io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(server_root.clone()).unwrap();
    let cfg = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![client_cert.clone()], client_key.clone_key())
            .unwrap(),
    );
    let name = ServerName::try_from("localhost".to_string()).unwrap();
    let conn = ClientConnection::new(cfg, name).unwrap();
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut stream = StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok(stream)
}

fn exchange_keep_alive(
    stream: &mut StreamOwned<ClientConnection, TcpStream>,
    method: &str,
    path: &str,
    extra_headers: &str,
) -> std::io::Result<(u16, String)> {
    let req = format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{extra_headers}content-length: 0\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "connection closed before response headers",
                ));
            }
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            }
            Err(e) => return Err(e),
        }
    };
    let head = std::str::from_utf8(&raw[..header_end]).unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let content_len: usize = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while raw.len() < header_end + content_len {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "connection closed before response body",
            ));
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let body = String::from_utf8(raw[header_end..header_end + content_len].to_vec()).unwrap();
    Ok((status, body))
}

fn percent_encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[test]
fn admin_crl_reload_refuses_new_handshakes_and_closes_open_connections() {
    let dir = Folder::new("live");
    let server_ca = Authority::new("server-ca");
    let admin_ca = Authority::new("admin-ca");
    let (srv_cert, srv_key) = server_ca.issue("localhost", 10);
    let (n1_cert, n1_key) = admin_ca.issue("n1.zr.example.test", 1);
    let (n2_cert, n2_key) = admin_ca.issue("n2.zr.example.test", 2);

    let crl_initial = dir.write("admin-initial.crl.pem", &admin_ca.crl_pem(&[], 1));
    let crl_revoked = dir.write("admin-revoked.crl.pem", &admin_ca.crl_pem(&[1], 2));

    let server_cert_pem = CertificateDer::from_pem_slice(server_ca.cert.pem().as_bytes()).unwrap();
    let tls = TlsSettings::new(vec![srv_cert], srv_key)
        .with_admin_roots(vec![admin_ca.der()])
        .with_admin_crls_from_pem_file(&crl_initial)
        .unwrap();
    let rt = runtime();
    let server = Server::builder(&rt)
        .listen_with_admin(Protocol::Https, "0.0.0.0:0".parse().unwrap())
        .tls(tls)
        .admin_cluster_suffix("zr.example.test")
        .node_snapshot(|| (Some(1), Some(7), vec![]))
        .start()
        .unwrap();
    let admin_addr = SocketAddr::from(([127, 0, 0, 1], server.addrs()[0].1.port()));

    // Open an authenticated keep-alive HTTPS admin connection as n1.
    let mut n1_keep_alive = tls_connect(admin_addr, &server_cert_pem, &n1_cert, &n1_key).unwrap();
    let (status, body) = exchange_keep_alive(&mut n1_keep_alive, "GET", "/admin/node", "").unwrap();
    assert_eq!(status, 200, "{body}");

    // Trigger reload with a fresh CRL revoking n1 (serial 1) via ?admin-crls=.
    let mut n2_conn = tls_connect(admin_addr, &server_cert_pem, &n2_cert, &n2_key).unwrap();
    let reload_path = format!(
        "/admin/reload-tls?admin-crls={}",
        percent_encode(&crl_revoked.display().to_string())
    );
    let (status, body) =
        exchange_keep_alive(&mut n2_conn, "POST", &reload_path, "x-zr-admin: 1\r\n").unwrap();
    assert_eq!(status, 202, "{body}");

    let deadline = Instant::now() + PATIENCE;
    loop {
        let (status, report) =
            exchange_keep_alive(&mut n2_conn, "GET", "/admin/reload-tls", "").unwrap();
        assert_eq!(status, 200, "{report}");
        if report.contains("\"done\":1") {
            assert!(
                report.contains("\"result\":\"reloaded\""),
                "expected reloaded outcome: {report}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for reload: {report}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // 1. A new TLS handshake with n1's revoked certificate is refused. In
    //    TLS 1.3 the client may leave `is_handshaking()` before reading the
    //    server's alert, so also try one request when `tls_connect` returns Ok.
    let n1_refused = match tls_connect(admin_addr, &server_cert_pem, &n1_cert, &n1_key) {
        Err(_) => true,
        Ok(mut stream) => exchange_keep_alive(&mut stream, "GET", "/admin/node", "").is_err(),
    };
    assert!(
        n1_refused,
        "new handshake with revoked admin cert n1 must fail"
    );

    // 2. The already-open keep-alive admin connection using n1 is closed by re-check.
    let deadline = Instant::now() + PATIENCE;
    loop {
        if !server.last_untrusted().is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for edge re-check to close revoked open admin connection"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let closed = exchange_keep_alive(&mut n1_keep_alive, "GET", "/admin/node", "");
    assert!(
        closed.is_err(),
        "already-open revoked admin connection must be closed, got {closed:?}"
    );

    // 3. Unrevoked certificate n2 continues to succeed (both open and new connections).
    let (status, body) = exchange_keep_alive(&mut n2_conn, "GET", "/admin/node", "").unwrap();
    assert_eq!(status, 200, "{body}");
    let mut n2_fresh = tls_connect(admin_addr, &server_cert_pem, &n2_cert, &n2_key).unwrap();
    let (status, body) = exchange_keep_alive(&mut n2_fresh, "GET", "/admin/node", "").unwrap();
    assert_eq!(status, 200, "{body}");

    drop(n1_keep_alive);
    drop(n2_conn);
    drop(n2_fresh);
    server.shutdown();
    rt.shutdown();
}

#[test]
fn admin_crl_stale_policy_and_missing_roots_refusal() {
    let server_ca = Authority::new("server-ca");
    let admin_ca = Authority::new("admin-ca");
    let (srv_cert, srv_key) = server_ca.issue("localhost", 10);
    let expired_next =
        (rcgen::date_time_ymd(2021, 1, 1) - rcgen::date_time_ymd(1970, 1, 1)).unsigned_abs();
    let expired = admin_ca.crl_until(&[], 1, expired_next);

    let rt = runtime();
    // Stale admin CRL is refused by default.
    let tls_stale = TlsSettings::new(vec![srv_cert.clone()], srv_key.clone_key())
        .with_admin_roots(vec![admin_ca.der()])
        .with_admin_crls(vec![expired.clone()]);
    assert!(
        Server::builder(&rt)
            .listen_with_admin(Protocol::Https, "0.0.0.0:0".parse().unwrap())
            .tls(tls_stale)
            .admin_cluster_suffix("zr.example.test")
            .start()
            .is_err(),
        "stale admin CRL must be refused by default"
    );

    // Accepted when allow_stale_admin_crls(true) is set.
    let tls_allow = TlsSettings::new(vec![srv_cert], srv_key)
        .with_admin_roots(vec![admin_ca.der()])
        .with_admin_crls(vec![expired])
        .allow_stale_admin_crls(true);
    let srv = Server::builder(&rt)
        .listen_with_admin(Protocol::Https, "0.0.0.0:0".parse().unwrap())
        .tls(tls_allow)
        .admin_cluster_suffix("zr.example.test")
        .start()
        .unwrap();
    srv.shutdown();

    // Passing ?admin-crls= on a server without admin roots is refused.
    let dir = Folder::new("no-roots");
    let crl_path = dir.write("unused.crl.pem", &admin_ca.crl_pem(&[], 1));
    let token = zero_rs_server::AdminToken::new("test-admin-token-0123456789").unwrap();
    let srv_no_roots = Server::builder(&rt)
        .listen_with_admin(Protocol::Http, "127.0.0.1:0".parse().unwrap())
        .admin_token(token)
        .start()
        .unwrap();
    let addr = srv_no_roots.addrs()[0].1;
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "POST /admin/reload-tls?admin-crls={} HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer test-admin-token-0123456789\r\nx-zr-admin: 1\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        percent_encode(&crl_path.display().to_string())
    );
    tcp.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    let _ = tcp.read_to_string(&mut resp);
    assert!(resp.starts_with("HTTP/1.1 202"), "{resp}");

    let deadline = Instant::now() + PATIENCE;
    loop {
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tcp.write_all(
            b"GET /admin/reload-tls HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer test-admin-token-0123456789\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
        )
        .unwrap();
        let mut report = String::new();
        let _ = tcp.read_to_string(&mut report);
        if report.contains("\"done\":1") {
            assert!(
                report.contains("\"result\":\"refused\""),
                "expected refused outcome without admin roots: {report}"
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for refused reload: {report}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    srv_no_roots.shutdown();
    rt.shutdown();
}
