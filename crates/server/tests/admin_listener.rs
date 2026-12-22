//! Integration tests for administration listeners: loopback-or-client-cert
//! startup enforcement, strict client-certificate identity checks, `GET
//! /admin/node` with its non-blocking runtime binding seam, and `zr-ctl node`
//! (including client certificate flags and pre-join node-number verification).

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zero_rs_server::{
    AdminToken, Listener, PeerTls, Protocol, Server, ServerConfig, ServerError, TlsSettings,
};
use zr_client::ctl::{NO_NODE, NodeInfo, NodePartition, parse_node_info, verify_node_number};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zr_transport::rustls::{self, ClientConnection, StreamOwned};

const TOKEN: &str = "admin-listener-integration-token-0123456789";

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Folder {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-admin-listener-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Folder(path)
    }

    fn write(&self, name: &str, contents: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_string()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let path: &Path = &self.0;
        let _ = std::fs::remove_dir_all(path);
    }
}

struct Issued {
    cert: String,
    key: String,
}

impl Issued {
    fn self_signed(names: &[&str]) -> Issued {
        let key = rcgen::KeyPair::generate().unwrap();
        let list: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
        let params = rcgen::CertificateParams::new(list).unwrap();
        let cert = params.self_signed(&key).unwrap();
        Issued {
            cert: cert.pem(),
            key: key.serialize_pem(),
        }
    }

    fn der(&self) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(self.cert.as_bytes()).unwrap()
    }

    fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_slice(self.key.as_bytes()).unwrap()
    }
}

struct Ca {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl Ca {
    fn new() -> Ca {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key).unwrap();
        Ca { cert, key }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn issue(&self, names: &[&str]) -> Issued {
        self.issue_with(names, |params| {
            params.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
        })
    }

    fn issue_with(
        &self,
        names: &[&str],
        change: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> Issued {
        let key = rcgen::KeyPair::generate().unwrap();
        let list: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
        let mut params = rcgen::CertificateParams::new(list).unwrap();
        change(&mut params);
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Issued {
            cert: cert.pem(),
            key: key.serialize_pem(),
        }
    }
}

fn runtime(partitions: u32) -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(partitions)
        .start()
        .unwrap()
}

fn local_v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn local_v6() -> SocketAddr {
    "[::1]:0".parse().unwrap()
}

fn token() -> AdminToken {
    AdminToken::new(TOKEN).unwrap()
}

fn ctl(args: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = zr_client::ctl::run(args.iter().copied(), &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn http_raw(addr: SocketAddr, method: &str, path: &str, headers: &str) -> (u16, String, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        tcp,
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{headers}connection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).unwrap();
    parse_http(&raw).expect("valid HTTP response")
}

fn https_raw(
    addr: SocketAddr,
    server_root: &CertificateDer<'static>,
    identity: Option<&Issued>,
    method: &str,
    path: &str,
    headers: &str,
) -> Option<(u16, String, String)> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_root.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match identity {
        Some(id) => builder
            .with_client_auth_cert(vec![id.der()], id.key_der())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(Arc::new(config), name).unwrap();
    let tcp = TcpStream::connect(addr).ok()?;
    tcp.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    let mut stream = StreamOwned::new(conn, tcp);
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{headers}connection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    parse_http(&raw)
}

fn parse_http(raw: &[u8]) -> Option<(u16, String, String)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    let status = head.lines().next()?.split(' ').nth(1)?.parse().ok()?;
    Some((status, head, body))
}

#[test]
fn startup_enforces_loopback_or_client_certificate_on_every_admin_listener() {
    let server_cert = Issued::self_signed(&["localhost"]);
    let admin_ca = Ca::new();
    let tls_plain = || TlsSettings::new(vec![server_cert.der()], server_cert.key_der());
    let tls_mtls = || tls_plain().with_admin_roots(vec![admin_ca.der()]);
    let rt = runtime(1);

    // Loopback IPv4 plain HTTP with token starts.
    let s = Server::builder(&rt)
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(token())
        .start()
        .unwrap();
    s.shutdown();

    // Loopback IPv4 plain HTTP without token is refused.
    assert!(matches!(
        Server::builder(&rt)
            .listen_with_admin(Protocol::Http, local_v4())
            .start(),
        Err(ServerError::Config(_))
    ));

    // Loopback IPv4 HTTPS mTLS starts.
    let s = Server::builder(&rt)
        .listen_with_admin(Protocol::Https, local_v4())
        .tls(tls_mtls())
        .start()
        .unwrap();
    s.shutdown();

    // Loopback IPv6 plain HTTP (with token) and HTTPS mTLS pass config checks and start when IPv6 is enabled.
    for (proto, tls, with_token) in [
        (Protocol::Http, None, true),
        (Protocol::Https, Some(tls_mtls()), false),
    ] {
        let cfg = ServerConfig {
            listeners: vec![Listener {
                protocol: proto,
                addr: local_v6(),
            }],
            admin_listeners: vec![0],
            tls: tls.clone(),
            admin_token: with_token.then(token),
            ..ServerConfig::default()
        };
        assert!(cfg.check_admin_listeners().is_ok(), "IPv6 {proto:?}");
        let mut b = Server::builder(&rt).listen_with_admin(proto, local_v6());
        if let Some(t) = tls {
            b = b.tls(t);
        }
        if with_token {
            b = b.admin_token(token());
        }
        match b.start() {
            Ok(server) => server.shutdown(),
            // Skip bind only on hosts without IPv6 loopback; never accept a config refusal.
            Err(ServerError::Io { .. }) => {}
            Err(other) => panic!("unexpected IPv6 loopback error for {proto:?}: {other}"),
        }
    }

    // Non-loopback HTTPS mTLS without admin_cluster_suffix or admin_operators is refused.
    for addr in ["0.0.0.0:0", "192.0.2.1:8443", "[2001:db8::1]:8443"] {
        let err = match Server::builder(&rt)
            .listen_with_admin(Protocol::Https, addr.parse().unwrap())
            .tls(tls_mtls())
            .start()
        {
            Err(ServerError::Config(msg)) => msg,
            Err(other) => panic!("expected Config refusal for {addr} without policy, got {other}"),
            Ok(server) => {
                server.shutdown();
                panic!("expected refusal for {addr} without identity policy");
            }
        };
        assert!(
            err.contains("admin_cluster_suffix") && err.contains("admin_operators"),
            "{addr}: {err}"
        );
    }

    // Non-loopback HTTPS mTLS (0.0.0.0:0) starts live with suffix or operator; RFC 5737 / RFC 3849 pass config check.
    let s = Server::builder(&rt)
        .listen_with_admin(Protocol::Https, "0.0.0.0:0".parse().unwrap())
        .tls(tls_mtls())
        .admin_cluster_suffix("zr.example.test")
        .start()
        .unwrap();
    s.shutdown();
    let s = Server::builder(&rt)
        .listen_with_admin(Protocol::Https, "0.0.0.0:0".parse().unwrap())
        .tls(tls_mtls())
        .admin_operator("ops.admin.test")
        .start()
        .unwrap();
    s.shutdown();
    for addr in ["192.0.2.1:8443", "[2001:db8::1]:8443"] {
        let cfg = ServerConfig {
            listeners: vec![Listener {
                protocol: Protocol::Https,
                addr: addr.parse().unwrap(),
            }],
            admin_listeners: vec![0],
            tls: Some(tls_mtls()),
            admin_cluster_suffix: Some("zr.example.test".to_string()),
            ..ServerConfig::default()
        };
        assert!(cfg.check_admin_listeners().is_ok(), "{addr}");
    }

    // Duplicate admin_listeners index is refused before binding.
    let dup_cfg = ServerConfig {
        listeners: vec![Listener {
            protocol: Protocol::Http,
            addr: local_v4(),
        }],
        admin_listeners: vec![0, 0],
        admin_token: Some(token()),
        ..ServerConfig::default()
    };
    let dup_err = dup_cfg.check_admin_listeners().unwrap_err().to_string();
    assert!(dup_err.contains("twice"), "{dup_err}");

    // Non-loopback plain HTTP, non-loopback HTTPS without admin roots, and non-loopback HTTP/3
    // are all refused BEFORE binding, even when admin_token and an identity policy are configured.
    for addr in [
        "0.0.0.0:0",
        "192.0.2.1:8080",
        "[::]:0",
        "[2001:db8::1]:8080",
        "[::ffff:127.0.0.1]:8080",
    ] {
        let sock: SocketAddr = addr.parse().unwrap();
        for (proto, tls, with_token) in [
            (Protocol::Http, None, false),
            (Protocol::Http, None, true),
            (Protocol::Http, Some(tls_mtls()), true),
            (Protocol::Https, Some(tls_plain()), false),
            (Protocol::Https, Some(tls_plain()), true),
            (Protocol::Http3, Some(tls_mtls()), true),
        ] {
            let mut b = Server::builder(&rt)
                .listen_with_admin(proto, sock)
                .admin_cluster_suffix("zr.example.test");
            if let Some(t) = tls {
                b = b.tls(t);
            }
            if with_token {
                b = b.admin_token(token());
            }
            let err = match b.start() {
                Err(ServerError::Config(msg)) => msg,
                Err(other) => panic!("expected Config refusal for {addr} {proto:?}, got {other}"),
                Ok(server) => {
                    server.shutdown();
                    panic!("expected refusal for {addr} {proto:?} token={with_token}");
                }
            };
            assert!(
                err.contains("loopback")
                    && err.contains("client certificate")
                    && err.contains("listener 0"),
                "{addr} {proto:?}: {err}"
            );
        }
    }

    // Invalid admin certificate policy configs fail at startup.
    assert!(matches!(
        Server::builder(&rt)
            .listen_with_admin(Protocol::Https, local_v4())
            .tls(tls_mtls())
            .admin_cluster_suffix("*.zr.example.test")
            .start(),
        Err(ServerError::Config(_))
    ));
    assert!(matches!(
        Server::builder(&rt)
            .listen_with_admin(Protocol::Https, local_v4())
            .tls(tls_mtls())
            .admin_cluster_suffix("zr.example.test")
            .admin_operator("n0.zr.example.test")
            .start(),
        Err(ServerError::Config(_))
    ));

    rt.shutdown();
}

#[test]
fn admin_https_listener_authorizes_node_and_operator_certs_and_rejects_others_before_reading() {
    let server_cert = Issued::self_signed(&["localhost"]);
    let admin_ca = Ca::new();
    let other_ca = Ca::new();
    let tls = TlsSettings::new(vec![server_cert.der()], server_cert.key_der())
        .with_admin_roots(vec![admin_ca.der()]);
    let rt = runtime(2);

    // Non-loopback (0.0.0.0:0) HTTPS admin listener WITH admin_token also set,
    // plus a loopback HTTPS admin listener and a public HTTP listener.
    let snapshot_calls = Arc::new(AtomicU64::new(0));
    let snapshot_counter = snapshot_calls.clone();
    let server = Server::builder(&rt)
        .listen(Protocol::Http, local_v4())
        .listen_with_admin(Protocol::Https, "0.0.0.0:0".parse().unwrap())
        .listen_with_admin(Protocol::Https, local_v4())
        .tls(tls)
        .admin_token(token())
        .admin_cluster_suffix("zr.example.test")
        .admin_operator("ops.admin.test")
        .node_snapshot(move || {
            snapshot_counter.fetch_add(1, Ordering::SeqCst);
            (
                Some(7),
                Some(42),
                vec![(1, "backup".to_string()), (0, "primary".to_string())],
            )
        })
        .start()
        .unwrap();

    let public_addr = server.addrs()[0].1;
    let remote_port = server.addrs()[1].1.port();
    let remote_connect: SocketAddr = format!("127.0.0.1:{remote_port}").parse().unwrap();
    let local_https = server.addrs()[2].1;
    let bearer = format!("authorization: Bearer {TOKEN}\r\n");

    // Unauthorized certificates signed by admin_ca or another CA are rejected at the TLS handshake
    // before any HTTP request is read or counted.
    let cn_only = admin_ca.issue_with(&[], |params| {
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "n7.zr.example.test");
    });
    let uri_only = admin_ca.issue_with(&[], |params| {
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::Ia5String::try_from("https://n7.zr.example.test/").unwrap(),
        )];
    });
    let bad_certs = [
        admin_ca.issue(&["rogue.zr.example.test"]),
        admin_ca.issue(&["*.zr.example.test"]),
        admin_ca.issue(&["n1.zr.example.test", "n2.zr.example.test"]),
        admin_ca.issue(&["n7.zr.example.test", "ops.admin.test"]),
        admin_ca.issue(&["n65535.zr.example.test"]),
        admin_ca.issue(&["n01.zr.example.test"]),
        cn_only,
        uri_only,
        other_ca.issue(&["n7.zr.example.test"]),
    ];
    for target in [remote_connect, local_https] {
        for bad in &bad_certs {
            assert_eq!(
                https_raw(
                    target,
                    &server_cert.der(),
                    Some(bad),
                    "GET",
                    "/admin/node",
                    ""
                ),
                None,
                "unauthorized cert must fail handshake on {target}"
            );
        }
    }

    // Non-loopback HTTPS admin listener rejects missing client cert EVEN WITH a valid bearer token!
    assert_eq!(
        https_raw(
            remote_connect,
            &server_cert.der(),
            None,
            "GET",
            "/admin/node",
            &bearer,
        ),
        None
    );

    // Zero HTTP requests reached the handler or edge request accounting during rejected handshakes.
    assert_eq!(snapshot_calls.load(Ordering::SeqCst), 0);
    let edge_stats = server.edge_stats();
    assert_eq!(edge_stats.iter().map(|e| e.latency.count).sum::<u64>(), 0);
    assert_eq!(edge_stats.iter().map(|e| e.gateway.routed).sum::<u64>(), 0);
    assert_eq!(
        edge_stats
            .iter()
            .filter_map(|e| e.protocol("h1"))
            .map(|p| p.requests)
            .sum::<u64>(),
        0
    );

    // Public listener does not expose /admin/node.
    assert_eq!(http_raw(public_addr, "GET", "/admin/node", "").0, 404);

    // Authorized identities: canonical node cert (lower & upper) and configured operator cert.
    let node_cert = admin_ca.issue(&["n7.zr.example.test"]);
    let node_upper = admin_ca.issue(&["N42.ZR.EXAMPLE.TEST"]);
    let op_cert = admin_ca.issue(&["ops.admin.test"]);
    for target in [remote_connect, local_https] {
        for cert in [&node_cert, &node_upper, &op_cert] {
            let (status, head, body) = https_raw(
                target,
                &server_cert.der(),
                Some(cert),
                "GET",
                "/admin/node",
                "",
            )
            .expect("authorized client cert must succeed");
            assert_eq!(status, 200, "{body}");
            assert!(
                head.to_ascii_lowercase()
                    .contains("cache-control: no-store"),
                "{head}"
            );
            assert_eq!(
                body,
                r#"{"node":7,"cluster":42,"partitions":[{"partition":0,"role":"primary"},{"partition":1,"role":"backup"}]}"#
            );
        }
    }
    assert_eq!(snapshot_calls.load(Ordering::SeqCst), 6);

    // Loopback HTTPS admin listener rejects unauthenticated request at head BEFORE body is sent/read.
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server_cert.der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let conn =
        ClientConnection::new(Arc::new(cfg), ServerName::try_from("localhost").unwrap()).unwrap();
    let tcp = TcpStream::connect(local_https).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut stream = StreamOwned::new(conn, tcp);
    // Declare a 1 MiB body (well over the 4 KiB route limit) and intentionally do NOT send it.
    stream
        .write_all(
            b"POST /admin/retire-token-keys HTTP/1.1\r\n\
              host: localhost\r\n\
              x-zr-admin: 1\r\n\
              content-type: application/json\r\n\
              content-length: 1048576\r\n\r\n",
        )
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    assert!(
        status_line.starts_with("HTTP/1.1 401"),
        "expected 401 before reading body, got {status_line:?}"
    );

    // Loopback HTTPS admin listener accepts valid bearer token when configured.
    let (status, _, _) = https_raw(
        local_https,
        &server_cert.der(),
        None,
        "GET",
        "/admin/node",
        &bearer,
    )
    .unwrap();
    assert_eq!(status, 200);

    server.shutdown();
    rt.shutdown();
}

#[test]
fn node_endpoint_reflects_default_seam_peer_tls_dynamic_updates_and_http_guards() {
    let rt = runtime(3);
    let bearer = format!("authorization: Bearer {TOKEN}\r\n");

    // Default binding seam without peer_tls: standalone runtime reports null node/cluster.
    let server = Server::builder(&rt)
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(token())
        .start()
        .unwrap();
    let addr = server.addrs()[0].1;
    let (status, head, body) = http_raw(addr, "GET", "/admin/node", &bearer);
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store")
    );
    assert_eq!(
        parse_node_info(body.as_bytes()).unwrap(),
        NodeInfo {
            node: None,
            cluster: None,
            partitions: vec![
                NodePartition {
                    partition: 0,
                    role: "standalone".to_string(),
                },
                NodePartition {
                    partition: 1,
                    role: "standalone".to_string(),
                },
                NodePartition {
                    partition: 2,
                    role: "standalone".to_string(),
                },
            ],
        }
    );

    // HEAD is allowed with empty body; POST returns 405 with allow: GET, HEAD; query returns 400; Origin returns 403.
    let (status, _, head_body) = http_raw(addr, "HEAD", "/admin/node", &bearer);
    assert_eq!(status, 200);
    assert!(head_body.is_empty());
    let (status, resp_head, _) = http_raw(
        addr,
        "POST",
        "/admin/node",
        &format!("{bearer}x-zr-admin: 1\r\ncontent-length: 0\r\n"),
    );
    assert_eq!(status, 405);
    assert!(
        resp_head.to_ascii_lowercase().contains("allow: get, head"),
        "{resp_head}"
    );
    assert_eq!(http_raw(addr, "GET", "/admin/node?x=1", &bearer).0, 400);
    assert_eq!(
        http_raw(
            addr,
            "GET",
            "/admin/node",
            &format!("{bearer}origin: https://other.example\r\n"),
        )
        .0,
        403
    );
    assert_eq!(http_raw(addr, "GET", "/admin/node", "").0, 401);
    server.shutdown();

    // Default seam with peer_tls reports peer_tls.me() as node number.
    let ca = Ca::new();
    let n5 = ca.issue(&["n5.zr.example.test"]);
    let peer_tls = PeerTls::with_suffix(
        5,
        "zr.example.test",
        vec![ca.der()],
        TlsSettings::new(vec![n5.der()], n5.key_der()),
    )
    .unwrap();
    let server = Server::builder(&rt)
        .peer_tls(peer_tls)
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(token())
        .start()
        .unwrap();
    let (_, _, body) = http_raw(server.addrs()[0].1, "GET", "/admin/node", &bearer);
    let info = parse_node_info(body.as_bytes()).unwrap();
    assert_eq!(info.node, Some(5));
    assert_eq!(info.cluster, None);
    assert_eq!(info.partitions.len(), 3);
    server.shutdown();

    // Dynamic node_snapshot seam publishes updated roles immediately on subsequent GETs.
    let state = Arc::new(Mutex::new((
        Some(12u16),
        Some(77u64),
        vec![(0u32, "learner".to_string())],
    )));
    let reader = state.clone();
    let server = Server::builder(&rt)
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(token())
        .node_snapshot(move || reader.lock().unwrap().clone())
        .start()
        .unwrap();
    let addr = server.addrs()[0].1;
    let (_, _, body) = http_raw(addr, "GET", "/admin/node", &bearer);
    assert_eq!(
        body,
        r#"{"node":12,"cluster":77,"partitions":[{"partition":0,"role":"learner"}]}"#
    );
    *state.lock().unwrap() = (
        Some(12),
        Some(77),
        vec![(2, "retired".to_string()), (0, "member".to_string())],
    );
    let (_, _, body) = http_raw(addr, "GET", "/admin/node", &bearer);
    assert_eq!(
        body,
        r#"{"node":12,"cluster":77,"partitions":[{"partition":0,"role":"member"},{"partition":2,"role":"retired"}]}"#
    );
    server.shutdown();
    rt.shutdown();
}

#[test]
fn zr_ctl_node_supports_ca_client_cert_and_pre_join_node_number_check() {
    let files = Folder::new("ctl-node");
    let server_cert = Issued::self_signed(&["localhost"]);
    let admin_ca = Ca::new();
    let ops = admin_ca.issue(&["ops.admin.test"]);
    let rogue = admin_ca.issue(&["rogue.admin.test"]);

    let server_ca_path = files.write("ca.pem", &server_cert.cert);
    let ops_cert_path = files.write("ops.crt", &ops.cert);
    let ops_key_path = files.write("ops.key", &ops.key);
    let rogue_cert_path = files.write("rogue.crt", &rogue.cert);
    let rogue_key_path = files.write("rogue.key", &rogue.key);

    let tls = TlsSettings::new(vec![server_cert.der()], server_cert.key_der())
        .with_admin_roots(vec![admin_ca.der()]);
    let rt = runtime(2);
    let server = Server::builder(&rt)
        .listen(Protocol::Http, local_v4())
        .listen_with_admin(Protocol::Https, "0.0.0.0:0".parse().unwrap())
        .tls(tls)
        .admin_cluster_suffix("zr.example.test")
        .admin_operator("ops.admin.test")
        .node_snapshot(|| {
            (
                Some(7),
                Some(9001),
                vec![(0, "primary".to_string()), (1, "backup".to_string())],
            )
        })
        .start()
        .unwrap();

    let public_addr = server.addrs()[0].1.to_string();
    let admin_addr = format!("127.0.0.1:{}", server.addrs()[1].1.port());

    // Plain human-readable output using --ca, --cert, --key.
    let (code, out, err) = ctl(&[
        "--addr",
        &admin_addr,
        "--tls",
        "--ca",
        &server_ca_path,
        "--server-name",
        "localhost",
        "--cert",
        &ops_cert_path,
        "--key",
        &ops_key_path,
        "node",
    ]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    assert_eq!(
        out,
        "node: 7\ncluster: 9001\npartitions: 2\n  partition 0: primary\n  partition 1: backup\n"
    );

    // JSON output using --roots and pre-join helper check on parsed bytes.
    let (code, out, err) = ctl(&[
        "--addr",
        &admin_addr,
        "--tls",
        "--roots",
        &server_ca_path,
        "--server-name",
        "localhost",
        "--cert",
        &ops_cert_path,
        "--key",
        &ops_key_path,
        "--json",
        "node",
    ]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    let parsed = parse_node_info(out.as_bytes()).unwrap();
    assert!(verify_node_number(&admin_addr, &parsed, 7).is_ok());
    assert!(verify_node_number(&admin_addr, &parsed, 8).is_err());
    assert!(verify_node_number(&admin_addr, &parsed, NO_NODE).is_err());

    // Pre-join --expect-node matching succeeds (exit 0).
    let (code, out, err) = ctl(&[
        "--addr",
        &admin_addr,
        "--tls",
        "--ca",
        &server_ca_path,
        "--server-name",
        "localhost",
        "--cert",
        &ops_cert_path,
        "--key",
        &ops_key_path,
        "node",
        "--expect-node",
        "7",
    ]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");

    // Pre-join --expect-node mismatch refuses (exit 1) and names both numbers.
    let (code, out, err) = ctl(&[
        "--addr",
        &admin_addr,
        "--tls",
        "--ca",
        &server_ca_path,
        "--server-name",
        "localhost",
        "--cert",
        &ops_cert_path,
        "--key",
        &ops_key_path,
        "node",
        "--expect-node",
        "9",
    ]);
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.is_empty());
    assert!(
        err.contains("expected node 9")
            && err.contains("reported node 7")
            && err.contains(&admin_addr),
        "{err}"
    );

    // Unauthorized certificate is rejected at TLS handshake (non-zero exit).
    let (code, _, _) = ctl(&[
        "--addr",
        &admin_addr,
        "--tls",
        "--ca",
        &server_ca_path,
        "--server-name",
        "localhost",
        "--cert",
        &rogue_cert_path,
        "--key",
        &rogue_key_path,
        "node",
    ]);
    assert_eq!(code, 3);

    // Non-admin listener returns exit 3 naming admin_listeners.
    let (code, _, err) = ctl(&["--addr", &public_addr, "node"]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("admin_listeners"), "{err}");

    server.shutdown();

    // Unnumbered standalone node fails --expect-node with exit 1.
    let tok_path = files.write("token", TOKEN);
    let standalone = Server::builder(&rt)
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(token())
        .start()
        .unwrap();
    let (code, out, err) = ctl(&[
        "--addr",
        &standalone.addrs()[0].1.to_string(),
        "--token-file",
        &tok_path,
        "node",
        "--expect-node",
        "0",
    ]);
    assert_eq!(code, 1, "{out}{err}");
    assert!(out.is_empty());
    assert!(err.contains("no node number"), "{err}");
    standalone.shutdown();
    rt.shutdown();
}

#[test]
fn admin_https_hot_reload_rotates_admin_roots_and_keeps_identity_policy() {
    let server_cert = Issued::self_signed(&["localhost"]);
    let ca1 = Ca::new();
    let ca2 = Ca::new();
    let ca1_node = ca1.issue(&["n7.zr.example.test"]);
    let ca1_rogue = ca1.issue(&["rogue.zr.example.test"]);
    let ca2_node = ca2.issue(&["n7.zr.example.test"]);
    let ca2_rogue = ca2.issue(&["rogue.zr.example.test"]);
    let bearer = format!("authorization: Bearer {TOKEN}\r\n");

    let tls_ca1 = TlsSettings::new(vec![server_cert.der()], server_cert.key_der())
        .with_admin_roots(vec![ca1.der()]);
    let tls_ca2 = TlsSettings::new(vec![server_cert.der()], server_cert.key_der())
        .with_admin_roots(vec![ca2.der()]);

    let rt = runtime(1);
    let server = Server::builder(&rt)
        .listen_with_admin(Protocol::Https, "0.0.0.0:0".parse().unwrap())
        .tls(tls_ca1)
        .admin_token(token())
        .admin_cluster_suffix("zr.example.test")
        .node_snapshot(|| (Some(7), Some(11), vec![(0, "member".to_string())]))
        .start()
        .unwrap();
    let target: SocketAddr = format!("127.0.0.1:{}", server.addrs()[0].1.port())
        .parse()
        .unwrap();

    // Before reload: CA1 valid node passes; CA1 rogue, CA2 node, and missing cert are rejected.
    assert_eq!(
        https_raw(
            target,
            &server_cert.der(),
            Some(&ca1_node),
            "GET",
            "/admin/node",
            ""
        )
        .map(|(s, _, _)| s),
        Some(200)
    );
    assert_eq!(
        https_raw(
            target,
            &server_cert.der(),
            Some(&ca1_rogue),
            "GET",
            "/admin/node",
            ""
        ),
        None
    );
    assert_eq!(
        https_raw(
            target,
            &server_cert.der(),
            Some(&ca2_node),
            "GET",
            "/admin/node",
            ""
        ),
        None
    );
    assert_eq!(
        https_raw(
            target,
            &server_cert.der(),
            None,
            "GET",
            "/admin/node",
            &bearer
        ),
        None
    );

    // Hot-reload admin_roots from CA1 to CA2.
    assert!(server.reload_tls(tls_ca2).unwrap());

    // After reload: CA1 rejected, CA2 valid node passes, CA2 rogue rejected, missing cert rejected.
    assert_eq!(
        https_raw(
            target,
            &server_cert.der(),
            Some(&ca1_node),
            "GET",
            "/admin/node",
            ""
        ),
        None
    );
    assert_eq!(
        https_raw(
            target,
            &server_cert.der(),
            Some(&ca2_node),
            "GET",
            "/admin/node",
            ""
        )
        .map(|(s, _, _)| s),
        Some(200)
    );
    assert_eq!(
        https_raw(
            target,
            &server_cert.der(),
            Some(&ca2_rogue),
            "GET",
            "/admin/node",
            ""
        ),
        None
    );
    assert_eq!(
        https_raw(
            target,
            &server_cert.der(),
            None,
            "GET",
            "/admin/node",
            &bearer
        ),
        None
    );

    server.shutdown();
    rt.shutdown();
}

#[test]
fn public_and_admin_tls_listeners_reject_tls_1_2_clients() {
    let rt = runtime(1);
    let cert = Issued::self_signed(&["localhost"]);
    let tls = TlsSettings::new(vec![cert.der()], cert.key_der());
    let server = Server::builder(&rt)
        .tls(tls)
        .admin_token(token())
        .listen(Protocol::Https, local_v4())
        .listen_with_admin(Protocol::Https, local_v4())
        .start()
        .unwrap();

    let public_addr = server.addr(Protocol::Https).unwrap();
    let admin_addr = server.addrs()[1].1;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls12_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    tls12_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls12_cfg = Arc::new(tls12_cfg);

    for (label, addr) in [("public", public_addr), ("admin", admin_addr)] {
        let sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let conn = ClientConnection::new(tls12_cfg.clone(), name).unwrap();
        let mut stream = StreamOwned::new(conn, sock);
        let res = stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let handshake_err = match res {
            Ok(()) => stream.read(&mut [0u8; 64]).is_err(),
            Err(_) => true,
        };
        assert!(
            handshake_err
                || stream.conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_2),
            "{label} TLS listener must reject TLS 1.2 client"
        );
    }

    // Confirm a TLS 1.3 client is accepted on the admin listener.
    let status = https_raw(
        admin_addr,
        &cert.der(),
        None,
        "GET",
        "/admin/node",
        &format!("Authorization: Bearer {TOKEN}\r\n"),
    )
    .map(|(s, _, _)| s);
    assert_eq!(status, Some(200));

    server.shutdown();
    rt.shutdown();
}
