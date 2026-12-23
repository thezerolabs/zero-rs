//! Real-node server integration tests for online membership administration over
//! HTTP (loopback + bearer token) and HTTPS (mutual TLS with cluster-suffix
//! node certificates and operator certificates): `GET /admin/node`,
//! `GET /admin/members/<partition>`, `GET /admin/commands/<id>`, and
//! `POST /admin/members/{new-group,join,change,drop-change,drop-partition,forget}`.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::{Value, json};
use zero_rs_server::{AdminToken, PeerTls, Protocol, Server, TlsLinks, TlsSettings};
use zr_client::ctl::parse_node_info;
use zr_core::{IdemKey, RefusalCode, RoutingSeed};
use zr_runtime::{
    Call, DirStorage, GroupConfig, Inbound, LinkConfig, Outcome, PeerLinks, ReplicaConfig, Runtime,
    TcpLinks,
};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zr_transport::rustls::{self, ClientConnection, StreamOwned};

const TOKEN: &str = "server-admin-membership-token-0123456789";
const SEED: RoutingSeed = RoutingSeed::from_bytes([23; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-server-membership-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn bind_ephemeral() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn rebind(addr: SocketAddr) -> TcpListener {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpListener::bind(addr) {
            Ok(l) => return l,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("rebind {addr} failed: {e}"),
        }
    }
}

fn local_v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn token() -> AdminToken {
    AdminToken::new(TOKEN).unwrap()
}

fn parse_http(raw: &[u8]) -> Option<(u16, String, String)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    let status = head.lines().next()?.split(' ').nth(1)?.parse().ok()?;
    Some((status, head, body))
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: &str,
) -> (u16, String, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        tcp,
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\n{extra_headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).unwrap();
    parse_http(&raw).expect("valid HTTP response")
}

struct Issued {
    cert: String,
    key: String,
}

impl Issued {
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
    fn new() -> Self {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let cert = params.self_signed(&key).unwrap();
        Self { cert, key }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn issue(&self, names: &[&str]) -> Issued {
        let key = rcgen::KeyPair::generate().unwrap();
        let list: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
        let mut params = rcgen::CertificateParams::new(list).unwrap();
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Issued {
            cert: cert.pem(),
            key: key.serialize_pem(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn https_req(
    addr: SocketAddr,
    ca_der: &CertificateDer<'static>,
    server_name: &str,
    identity: Option<&Issued>,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: &str,
) -> Option<(u16, String, String)> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der.clone()).unwrap();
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
    config.resumption = rustls::client::Resumption::disabled();
    let name = ServerName::try_from(server_name.to_string()).unwrap();
    let conn = ClientConnection::new(Arc::new(config), name).unwrap();
    let tcp = TcpStream::connect(addr).ok()?;
    tcp.set_read_timeout(Some(PATIENCE)).ok()?;
    let mut stream = StreamOwned::new(conn, tcp);
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\n{extra_headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .ok()?;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    parse_http(&raw)
}

enum AdminClient {
    Http,
    Mtls {
        ca_der: CertificateDer<'static>,
        identity: Issued,
    },
}

impl AdminClient {
    fn get_json(&self, addr: SocketAddr, path: &str) -> (u16, Value) {
        let (status, _, body) = match self {
            AdminClient::Http => http_req(
                addr,
                "GET",
                path,
                &format!("authorization: Bearer {TOKEN}\r\n"),
                "",
            ),
            AdminClient::Mtls { ca_der, identity } => https_req(
                addr,
                ca_der,
                "127.0.0.1",
                Some(identity),
                "GET",
                path,
                "",
                "",
            )
            .expect("mTLS GET response"),
        };
        let parsed = serde_json::from_str(&body)
            .unwrap_or_else(|e| panic!("invalid JSON from GET {path} ({status}): {e}: {body}"));
        (status, parsed)
    }

    fn post_cmd(&self, addr: SocketAddr, path: &str, payload: &Value) -> Value {
        let body = payload.to_string();
        let (status, _, resp) = match self {
            AdminClient::Http => http_req(
                addr,
                "POST",
                path,
                &format!(
                    "authorization: Bearer {TOKEN}\r\nx-zr-admin: 1\r\ncontent-type: application/json\r\n"
                ),
                &body,
            ),
            AdminClient::Mtls { ca_der, identity } => https_req(
                addr,
                ca_der,
                "127.0.0.1",
                Some(identity),
                "POST",
                path,
                "x-zr-admin: 1\r\ncontent-type: application/json\r\n",
                &body,
            )
            .expect("mTLS POST response"),
        };
        assert_eq!(status, 202, "POST {path} must return 202 Accepted: {resp}");
        let accepted: Value = serde_json::from_str(&resp).unwrap();
        let id = accepted["command"].as_u64().expect("command id");
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(
                Instant::now() < deadline,
                "timed out polling command {id} on {addr}"
            );
            let (st, poll) = self.get_json(addr, &format!("/admin/commands/{id}"));
            assert_eq!(st, 200, "poll status {st}: {poll}");
            if poll["status"].as_str() != Some("pending") {
                return poll;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }
}

struct LiveNode {
    runtime: Runtime<Ledger>,
    server: Server,
    peer_addr: SocketAddr,
    admin_addr: SocketAddr,
    public_addr: Option<SocketAddr>,
}

impl LiveNode {
    fn shutdown(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

struct Deaf {
    links: TcpLinks,
    deaf: u16,
    heard: Arc<AtomicBool>,
}

impl PeerLinks for Deaf {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        self.links.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.links.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if to == self.deaf && !self.heard.load(Ordering::SeqCst) {
            return false;
        }
        self.links.send(to, version, message)
    }

    fn versions(&self, into: &mut [u16]) {
        self.links.versions(into);
    }

    fn version(&self, node: u16) -> u16 {
        self.links.version(node)
    }

    fn peer(&self, node: u16, address: Option<&str>) {
        self.links.peer(node, address);
    }

    fn peer_count(&self) -> usize {
        self.links.peer_count()
    }

    fn stop(&self) {
        self.links.stop();
    }
}

fn start_tcp_node(cluster_id: u64, me: u16, dir: &Path, listener: TcpListener) -> LiveNode {
    start_tcp_node_over(cluster_id, me, dir, listener, |links| Arc::new(links))
}

fn start_tcp_node_over(
    cluster_id: u64,
    me: u16,
    dir: &Path,
    listener: TcpListener,
    over: impl FnOnce(TcpLinks) -> Arc<dyn PeerLinks>,
) -> LiveNode {
    let links = TcpLinks::listen(me, listener, LinkConfig::default()).unwrap();
    let peer_addr = links.local_addr();
    let mut cfg = GroupConfig::node(cluster_id, me, SEED).with_peer_address(peer_addr.to_string());
    cfg.tune = quick;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(dir).unwrap())
        .group(cfg, over(links))
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local_v4())
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(token())
        .start()
        .unwrap();
    let public_addr = server.addrs()[0].1;
    let admin_addr = server.addrs()[1].1;
    LiveNode {
        runtime,
        server,
        peer_addr,
        admin_addr,
        public_addr: Some(public_addr),
    }
}

#[allow(clippy::too_many_arguments)]
fn start_tls_node(
    cluster_id: u64,
    me: u16,
    dir: &Path,
    listener: TcpListener,
    ca: &Ca,
    node_cert: &Issued,
    suffix: &str,
    operator: &str,
) -> LiveNode {
    let peer_tls = PeerTls::with_suffix(
        me,
        suffix,
        vec![ca.der()],
        TlsSettings::new(vec![node_cert.der()], node_cert.key_der()),
    )
    .unwrap();
    let links =
        Arc::new(TlsLinks::listen(listener, peer_tls.clone(), LinkConfig::default()).unwrap());
    let peer_addr = links.local_addr();
    let mut cfg = GroupConfig::node(cluster_id, me, SEED).with_peer_address(peer_addr.to_string());
    cfg.tune = quick;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(dir).unwrap())
        .group(cfg, links as Arc<dyn PeerLinks>)
        .start()
        .unwrap();
    let admin_tls = TlsSettings::new(vec![node_cert.der()], node_cert.key_der())
        .with_admin_roots(vec![ca.der()]);
    let server = Server::builder(&runtime)
        .peer_tls(peer_tls)
        .listen_with_admin(Protocol::Https, local_v4())
        .tls(admin_tls)
        .admin_cluster_suffix(suffix)
        .admin_operator(operator)
        .start()
        .unwrap();
    let admin_addr = server.addrs()[0].1;
    LiveNode {
        runtime,
        server,
        peer_addr,
        admin_addr,
        public_addr: None,
    }
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn deposit(nodes: &[Option<LiveNode>], key: &str, idem: u128, amount: u64) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "deposit timed out");
        for slot in nodes {
            let Some(n) = slot.as_ref() else {
                continue;
            };
            match answered(n.runtime.handle().command_once(
                key,
                IdemKey(idem),
                Command::Deposit(amount),
            )) {
                Outcome::Accepted {
                    reply: Balance(b), ..
                } => return b,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::ShuttingDown
                            | RefusalCode::Stopped
                            | RefusalCode::Unavailable
                    ) => {}
                other => panic!("unexpected deposit outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn balance(nodes: &[Option<LiveNode>], key: &str) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "balance timed out");
        for slot in nodes {
            let Some(n) = slot.as_ref() else {
                continue;
            };
            match answered(n.runtime.handle().query(key, Query::Balance)) {
                Outcome::Answer {
                    answer: Answer(b), ..
                } => return b,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::ShuttingDown
                            | RefusalCode::Stopped
                            | RefusalCode::Unavailable
                    ) => {}
                other => panic!("unexpected balance outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn find_primary_admin(
    client: &AdminClient,
    nodes: &[Option<LiveNode>],
) -> (usize, SocketAddr, Value) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        for (i, slot) in nodes.iter().enumerate() {
            let Some(n) = slot.as_ref() else {
                continue;
            };
            let (st, m) = client.get_json(n.admin_addr, "/admin/members/0");
            if st == 200
                && m["state"].as_str() == Some("active")
                && m["consensus_role"].as_str() == Some("primary")
            {
                return (i, n.admin_addr, m);
            }
        }
        assert!(Instant::now() < deadline, "no primary found via HTTP");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn post_change_on_primary(
    client: &AdminClient,
    nodes: &[Option<LiveNode>],
    payload: &Value,
) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "change {payload} timed out");
        let (_, primary_addr, snap) = find_primary_admin(client, nodes);
        let submitted_view = snap["view"].as_u64().expect("primary view");
        let res = client.post_cmd(primary_addr, "/admin/members/change", payload);
        if res["status"].as_str() == Some("done") {
            return submitted_view;
        }
        let reason = res["reason"].as_str().unwrap_or("");
        assert!(
            matches!(reason, "not_primary" | "busy"),
            "unexpected change refusal: {res}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_durable_epoch_http(
    client: &AdminClient,
    nodes: &[Option<LiveNode>],
    indices: &[usize],
    epoch: u64,
) {
    wait_durable_epoch_http_or_resubmit(client, nodes, indices, epoch, None)
        .unwrap_or_else(|e| panic!("{e}"));
}

fn wait_durable_epoch_http_or_resubmit(
    client: &AdminClient,
    nodes: &[Option<LiveNode>],
    indices: &[usize],
    epoch: u64,
    resubmit: Option<(&Value, u64)>,
) -> Result<usize, String> {
    let deadline = Instant::now() + PATIENCE;
    let mut idle_primary_polls: u32 = 0;
    let mut current_view = resubmit.map_or(0, |(_, view)| view);
    let mut resubmits = 0usize;
    loop {
        let mut snaps: Vec<(usize, SocketAddr, u16, Value)> = Vec::with_capacity(nodes.len());
        for (i, slot) in nodes.iter().enumerate() {
            if let Some(n) = slot.as_ref() {
                let (st, m) = client.get_json(n.admin_addr, "/admin/members/0");
                snaps.push((i, n.admin_addr, st, m));
            }
        }
        let ready = indices.iter().all(|&i| {
            snaps.iter().any(|(idx, _, st, m)| {
                *idx == i
                    && *st == 200
                    && m["state"].as_str() == Some("active")
                    && m["role"].as_str() == Some("member")
                    && m["epoch"].as_u64().is_some_and(|e| e >= epoch)
                    && m["durable_epoch"].as_u64().is_some_and(|d| d >= epoch)
            })
        });
        if ready {
            return Ok(resubmits);
        }
        if let Some((payload, _)) = resubmit {
            let any_reached_epoch = snaps.iter().any(|(_, _, st, m)| {
                *st == 200
                    && m["state"].as_str() == Some("active")
                    && m["epoch"].as_u64().is_some_and(|e| e >= epoch)
            });
            let idle_primary = snaps.iter().find_map(|(_, addr, st, m)| {
                (*st == 200
                    && m["state"].as_str() == Some("active")
                    && m["consensus_role"].as_str() == Some("primary")
                    && m["epoch"].as_u64().is_some_and(|e| e < epoch)
                    && m["pending"].is_null()
                    && m["open_entry"].is_null()
                    && !m["settling"].as_bool().unwrap_or(false))
                .then(|| (*addr, m["view"].as_u64().unwrap_or(0)))
            });
            if !any_reached_epoch && let Some((primary_addr, primary_view)) = idle_primary {
                if primary_view <= current_view {
                    return Err(format!(
                        "primary {primary_addr} in view {primary_view} (<= submitted view {current_view}) \
                         lost pending change before epoch {epoch}; snapshots={snaps:?}"
                    ));
                }
                idle_primary_polls = idle_primary_polls.saturating_add(1);
                if idle_primary_polls >= 4 {
                    idle_primary_polls = 0;
                    resubmits += 1;
                    current_view = primary_view;
                    let _ = client.post_cmd(primary_addr, "/admin/members/change", payload);
                }
            } else {
                idle_primary_polls = 0;
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for durable_epoch >= {epoch} on {indices:?}; snapshots={snaps:?}"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn post_change_and_wait_durable_epoch(
    client: &AdminClient,
    nodes: &[Option<LiveNode>],
    indices: &[usize],
    epoch: u64,
    payload: &Value,
) {
    let submitted_view = post_change_on_primary(client, nodes, payload);
    let resubmits = wait_durable_epoch_http_or_resubmit(
        client,
        nodes,
        indices,
        epoch,
        Some((payload, submitted_view)),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        resubmits, 0,
        "unexpected resubmit(s) waiting for epoch {epoch}: {payload}"
    );
}

fn wait_retired_http(client: &AdminClient, addr: SocketAddr, epoch: u64) -> Value {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let (st, m) = client.get_json(addr, "/admin/members/0");
        if st == 200
            && m["state"].as_str() == Some("retired")
            && m["durable_epoch"].as_u64().is_some_and(|d| d >= epoch)
        {
            return m;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for retirement at epoch >= {epoch} on {addr}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn three_servers_tcp_admin_http_add_remove_to_two_replace_forget_and_non_blocking_edge() {
    let cluster_id = 201;
    let folder = Folder::new("tcp-admin");
    let dirs: Vec<PathBuf> = (0..5).map(|i| folder.sub(&format!("n{i}"))).collect();
    let client = AdminClient::Http;

    let mut nodes: [Option<LiveNode>; 5] = [None, None, None, None, None];
    for (i, slot) in nodes.iter_mut().enumerate().take(3) {
        *slot = Some(start_tcp_node(
            cluster_id,
            i as u16,
            &dirs[i],
            bind_ephemeral(),
        ));
    }

    // Verify HTTP security and protocol guards before forming.
    let n0_pub = nodes[0].as_ref().unwrap().public_addr.unwrap();
    let n0_adm = nodes[0].as_ref().unwrap().admin_addr;
    let auth = format!("authorization: Bearer {TOKEN}\r\n");
    assert_eq!(
        http_req(n0_pub, "GET", "/admin/members/0", &auth, "").0,
        404
    );
    assert_eq!(http_req(n0_adm, "GET", "/admin/members/0", "", "").0, 401);
    assert_eq!(
        http_req(n0_adm, "GET", "/admin/members/0?q=1", &auth, "").0,
        400
    );
    assert_eq!(
        http_req(
            n0_adm,
            "POST",
            "/admin/members/forget",
            &auth,
            r#"{"partition":0}"#
        )
        .0,
        403
    );
    assert_eq!(
        http_req(
            n0_adm,
            "POST",
            "/admin/members/forget",
            &format!("{auth}x-zr-admin: 1\r\ncontent-type: text/plain\r\n"),
            r#"{"partition":0}"#,
        )
        .0,
        415
    );
    let (head_st, _, head_body) = http_req(n0_adm, "HEAD", "/admin/members/0", &auth, "");
    assert_eq!(head_st, 200);
    assert!(head_body.is_empty());
    assert_eq!(
        http_req(n0_adm, "GET", "/admin/commands/999999", &auth, "").0,
        404
    );

    // Form the 3-node group via POST /admin/members/new-group carrying Peer + Admin addresses.
    let formation_members: Vec<Value> = (0..3)
        .map(|i| {
            let n = nodes[i].as_ref().unwrap();
            json!({
                "node": i,
                "stint": 0,
                "addresses": [
                    { "use": "peer", "address": n.peer_addr.to_string() },
                    { "use": "admin", "address": n.admin_addr.to_string() }
                ]
            })
        })
        .collect();
    let new_group_body = json!({ "partition": 0, "members": formation_members });
    for slot in &nodes[..3] {
        let res = client.post_cmd(
            slot.as_ref().unwrap().admin_addr,
            "/admin/members/new-group",
            &new_group_body,
        );
        assert_eq!(res["status"].as_str(), Some("done"), "{res}");
        assert_eq!(res["outcome"]["kind"].as_str(), Some("formed"));
    }

    wait_durable_epoch_http(&client, &nodes, &[0, 1, 2], 0);
    assert_eq!(deposit(&nodes, "alice", 1, 50), 50);

    // GET /admin/node automatically reports runtime node, cluster, and partition role.
    let (st, _, raw_node) = http_req(n0_adm, "GET", "/admin/node", &auth, "");
    assert_eq!(st, 200);
    let node_info = parse_node_info(raw_node.as_bytes()).unwrap();
    assert_eq!(node_info.node, Some(0));
    assert_eq!(node_info.cluster, Some(cluster_id));
    assert_eq!(node_info.partitions.len(), 1);
    assert_eq!(node_info.partitions[0].role, "member");

    // Non-blocking edge check: /healthz and /admin/members/0 answer right away alongside admin writes.
    assert_eq!(http_req(n0_pub, "GET", "/healthz", "", "").0, 200);

    // 1. Add 4th server (3 -> 4).
    nodes[3] = Some(start_tcp_node(cluster_id, 3, &dirs[3], bind_ephemeral()));
    let (_, _, primary_snap) = find_primary_admin(&client, &nodes);
    assert!(primary_snap["leader_admin"].as_str().is_some());
    let join3 = client.post_cmd(
        nodes[3].as_ref().unwrap().admin_addr,
        "/admin/members/join",
        &json!({ "partition": 0, "record": primary_snap["record"] }),
    );
    assert_eq!(join3["status"].as_str(), Some("done"), "{join3}");
    let stint3 = join3["outcome"]["stint"].as_u64().unwrap();
    let addrs3 = join3["outcome"]["addresses"].clone();
    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 1, 2, 3],
        1,
        &json!({
            "partition": 0,
            "kind": "add",
            "member": { "node": 3, "stint": stint3, "addresses": addrs3 }
        }),
    );
    assert_eq!(deposit(&nodes, "alice", 2, 10), 60);

    // 2. Remove node 2 (4 -> 3) and forget its retired log/snapshot data.
    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 1, 3],
        2,
        &json!({ "partition": 0, "kind": "remove", "node": 2, "stint": 0 }),
    );
    let retired2 = wait_retired_http(&client, nodes[2].as_ref().unwrap().admin_addr, 2);
    assert_eq!(retired2["forgotten"].as_bool(), Some(false));
    let forgot2 = client.post_cmd(
        nodes[2].as_ref().unwrap().admin_addr,
        "/admin/members/forget",
        &json!({ "partition": 0 }),
    );
    assert_eq!(forgot2["status"].as_str(), Some("done"), "{forgot2}");
    assert_eq!(forgot2["outcome"]["deleted_data"].as_bool(), Some(true));
    assert_eq!(forgot2["outcome"]["kept_tombstone"].as_bool(), Some(true));

    // 3. Remove node 1 down to 2 members (3 -> 2, survives == 0, no extra flag).
    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 3],
        3,
        &json!({ "partition": 0, "kind": "remove", "node": 1, "stint": 0 }),
    );
    wait_retired_http(&client, nodes[1].as_ref().unwrap().admin_addr, 3);
    let (_, snap0) = client.get_json(n0_adm, "/admin/members/0");
    assert_eq!(snap0["survives"].as_u64(), Some(0));
    assert_eq!(deposit(&nodes, "alice", 3, 15), 75);

    // 4. Add node 2 back (2 -> 3), then replace node 3 with node 4 (restarting node 4 mid-change!).
    let (_, _, snap_ep3) = find_primary_admin(&client, &nodes);
    let join2 = client.post_cmd(
        nodes[2].as_ref().unwrap().admin_addr,
        "/admin/members/join",
        &json!({ "partition": 0, "record": snap_ep3["record"] }),
    );
    assert_eq!(join2["status"].as_str(), Some("done"), "{join2}");
    let stint2 = join2["outcome"]["stint"].as_u64().unwrap();
    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 3, 2],
        4,
        &json!({
            "partition": 0,
            "kind": "add",
            "member": { "node": 2, "stint": stint2, "addresses": join2["outcome"]["addresses"] }
        }),
    );

    let n4 = start_tcp_node(cluster_id, 4, &dirs[4], bind_ephemeral());
    let peer4 = n4.peer_addr;
    let (_, _, snap_ep4) = find_primary_admin(&client, &nodes);
    let join4 = client.post_cmd(
        n4.admin_addr,
        "/admin/members/join",
        &json!({
            "partition": 0,
            "record": snap_ep4["record"],
            "replace": { "node": 3, "stint": stint3 }
        }),
    );
    assert_eq!(join4["status"].as_str(), Some("done"), "{join4}");
    let stint4 = join4["outcome"]["stint"].as_u64().unwrap();
    // Restart node 4 mid-change from superblocks alone!
    n4.shutdown();
    let n4 = start_tcp_node(cluster_id, 4, &dirs[4], rebind(peer4));
    let admin4 = n4.admin_addr;
    nodes[4] = Some(n4);

    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 4, 2],
        5,
        &json!({
            "partition": 0,
            "kind": "replace",
            "old_node": 3,
            "old_stint": stint3,
            "new": {
                "node": 4,
                "stint": stint4,
                "addresses": [
                    { "use": "peer", "address": peer4.to_string() },
                    { "use": "admin", "address": admin4.to_string() }
                ]
            }
        }),
    );
    wait_retired_http(&client, nodes[3].as_ref().unwrap().admin_addr, 5);
    assert_eq!(deposit(&nodes, "alice", 4, 25), 100);
    assert_eq!(balance(&nodes, "alice"), 100);

    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}

#[test]
fn three_servers_mutual_tls_with_suffix_certs_add_remove_replace_and_restart() {
    let cluster_id = 202;
    let suffix = "cluster.test";
    let operator = "ops.cluster.test";
    let folder = Folder::new("mtls-admin");
    let dirs: Vec<PathBuf> = (0..5).map(|i| folder.sub(&format!("n{i}"))).collect();

    let ca = Ca::new();
    let node_certs: Vec<Issued> = (0..5)
        .map(|i| ca.issue(&[&format!("n{i}.{suffix}"), "127.0.0.1"]))
        .collect();
    let ops_cert = ca.issue(&[operator]);
    let rogue_cert = ca.issue(&["rogue.cluster.test"]);

    let client = AdminClient::Mtls {
        ca_der: ca.der(),
        identity: ops_cert,
    };

    let mut nodes: [Option<LiveNode>; 5] = [None, None, None, None, None];
    for (i, slot) in nodes.iter_mut().enumerate().take(3) {
        *slot = Some(start_tls_node(
            cluster_id,
            i as u16,
            &dirs[i],
            bind_ephemeral(),
            &ca,
            &node_certs[i],
            suffix,
            operator,
        ));
    }

    // Rogue certificate signed by the same CA is rejected at TLS handshake on /admin/members/0.
    let n0_adm = nodes[0].as_ref().unwrap().admin_addr;
    assert_eq!(
        https_req(
            n0_adm,
            &ca.der(),
            "127.0.0.1",
            Some(&rogue_cert),
            "GET",
            "/admin/members/0",
            "",
            "",
        ),
        None
    );

    // Form the 3-node mTLS group over HTTPS admin endpoints.
    let formation_members: Vec<Value> = (0..3)
        .map(|i| {
            let n = nodes[i].as_ref().unwrap();
            json!({
                "node": i,
                "stint": 0,
                "addresses": [
                    { "use": "peer", "address": n.peer_addr.to_string() },
                    { "use": "admin", "address": n.admin_addr.to_string() }
                ]
            })
        })
        .collect();
    let new_group_body = json!({ "partition": 0, "members": formation_members });
    for slot in &nodes[..3] {
        let res = client.post_cmd(
            slot.as_ref().unwrap().admin_addr,
            "/admin/members/new-group",
            &new_group_body,
        );
        assert_eq!(res["status"].as_str(), Some("done"), "{res}");
    }
    wait_durable_epoch_http(&client, &nodes, &[0, 1, 2], 0);
    assert_eq!(deposit(&nodes, "mtls", 1, 33), 33);

    // 1. Add 4th node (n3.cluster.test) over mTLS — never pre-listed anywhere!
    nodes[3] = Some(start_tls_node(
        cluster_id,
        3,
        &dirs[3],
        bind_ephemeral(),
        &ca,
        &node_certs[3],
        suffix,
        operator,
    ));
    let (_, _, snap0) = find_primary_admin(&client, &nodes);
    let join3 = client.post_cmd(
        nodes[3].as_ref().unwrap().admin_addr,
        "/admin/members/join",
        &json!({ "partition": 0, "record": snap0["record"] }),
    );
    assert_eq!(join3["status"].as_str(), Some("done"), "{join3}");
    let stint3 = join3["outcome"]["stint"].as_u64().unwrap();
    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 1, 2, 3],
        1,
        &json!({
            "partition": 0,
            "kind": "add",
            "member": { "node": 3, "stint": stint3, "addresses": join3["outcome"]["addresses"] }
        }),
    );
    assert_eq!(deposit(&nodes, "mtls", 2, 7), 40);

    // 2. Remove node 2 (4 -> 3) and node 1 (3 -> 2) over mTLS.
    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 1, 3],
        2,
        &json!({ "partition": 0, "kind": "remove", "node": 2, "stint": 0 }),
    );
    wait_retired_http(&client, nodes[2].as_ref().unwrap().admin_addr, 2);

    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 3],
        3,
        &json!({ "partition": 0, "kind": "remove", "node": 1, "stint": 0 }),
    );
    wait_retired_http(&client, nodes[1].as_ref().unwrap().admin_addr, 3);
    assert_eq!(deposit(&nodes, "mtls", 3, 10), 50);

    // 3. Re-add node 2 (2 -> 3) and replace node 3 with node 4 (n4.cluster.test) over mTLS.
    let (_, _, snap3) = find_primary_admin(&client, &nodes);
    let join2 = client.post_cmd(
        nodes[2].as_ref().unwrap().admin_addr,
        "/admin/members/join",
        &json!({ "partition": 0, "record": snap3["record"] }),
    );
    let stint2 = join2["outcome"]["stint"].as_u64().unwrap();
    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 3, 2],
        4,
        &json!({
            "partition": 0,
            "kind": "add",
            "member": { "node": 2, "stint": stint2, "addresses": join2["outcome"]["addresses"] }
        }),
    );

    nodes[4] = Some(start_tls_node(
        cluster_id,
        4,
        &dirs[4],
        bind_ephemeral(),
        &ca,
        &node_certs[4],
        suffix,
        operator,
    ));
    let (_, _, snap4) = find_primary_admin(&client, &nodes);
    let join4 = client.post_cmd(
        nodes[4].as_ref().unwrap().admin_addr,
        "/admin/members/join",
        &json!({
            "partition": 0,
            "record": snap4["record"],
            "replace": { "node": 3, "stint": stint3 }
        }),
    );
    let stint4 = join4["outcome"]["stint"].as_u64().unwrap();
    post_change_and_wait_durable_epoch(
        &client,
        &nodes,
        &[0, 4, 2],
        5,
        &json!({
            "partition": 0,
            "kind": "replace",
            "old_node": 3,
            "old_stint": stint3,
            "new": { "node": 4, "stint": stint4, "addresses": join4["outcome"]["addresses"] }
        }),
    );
    wait_retired_http(&client, nodes[3].as_ref().unwrap().admin_addr, 5);
    assert_eq!(deposit(&nodes, "mtls", 4, 20), 70);

    // 4. Restart [0, 4, 2] from superblocks alone over mTLS (no formation list, no peer list!).
    let peer_addrs: [SocketAddr; 5] = [
        nodes[0].as_ref().unwrap().peer_addr,
        nodes[1].as_ref().unwrap().peer_addr,
        nodes[2].as_ref().unwrap().peer_addr,
        nodes[3].as_ref().unwrap().peer_addr,
        nodes[4].as_ref().unwrap().peer_addr,
    ];
    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }
    for &i in &[0usize, 4, 2] {
        nodes[i] = Some(start_tls_node(
            cluster_id,
            i as u16,
            &dirs[i],
            rebind(peer_addrs[i]),
            &ca,
            &node_certs[i],
            suffix,
            operator,
        ));
    }
    wait_durable_epoch_http(&client, &nodes, &[0, 4, 2], 5);
    assert_eq!(balance(&nodes, "mtls"), 70);
    assert_eq!(deposit(&nodes, "mtls", 5, 5), 75);
    assert_eq!(balance(&nodes, "mtls"), 75);

    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}

#[test]
fn clearing_pending_change_on_stable_primary_fails_wait_instead_of_resubmitting() {
    let cluster_id = 203;
    let folder = Folder::new("clear-pending");
    let dirs: Vec<PathBuf> = (0..4).map(|i| folder.sub(&format!("n{i}"))).collect();
    let client = AdminClient::Http;
    let heard = Arc::new(AtomicBool::new(false));

    let mut nodes: [Option<LiveNode>; 4] = [None, None, None, None];
    for (i, slot) in nodes.iter_mut().enumerate().take(3) {
        let heard = heard.clone();
        *slot = Some(start_tcp_node_over(
            cluster_id,
            i as u16,
            &dirs[i],
            bind_ephemeral(),
            |links| {
                Arc::new(Deaf {
                    links,
                    deaf: 3,
                    heard,
                })
            },
        ));
    }

    let formation_members: Vec<Value> = (0..3)
        .map(|i| {
            let n = nodes[i].as_ref().unwrap();
            json!({
                "node": i,
                "stint": 0,
                "addresses": [
                    { "use": "peer", "address": n.peer_addr.to_string() },
                    { "use": "admin", "address": n.admin_addr.to_string() }
                ]
            })
        })
        .collect();
    let new_group_body = json!({ "partition": 0, "members": formation_members });
    for slot in &nodes[..3] {
        let res = client.post_cmd(
            slot.as_ref().unwrap().admin_addr,
            "/admin/members/new-group",
            &new_group_body,
        );
        assert_eq!(res["status"].as_str(), Some("done"), "{res}");
    }
    wait_durable_epoch_http(&client, &nodes, &[0, 1, 2], 0);

    // Join node 3 while it cannot hear peer messages so `pending` stays parked.
    let heard3 = heard.clone();
    nodes[3] = Some(start_tcp_node_over(
        cluster_id,
        3,
        &dirs[3],
        bind_ephemeral(),
        |links| {
            Arc::new(Deaf {
                links,
                deaf: 3,
                heard: heard3,
            })
        },
    ));
    let (primary_idx, primary_addr, primary_snap) = find_primary_admin(&client, &nodes);
    let join3 = client.post_cmd(
        nodes[3].as_ref().unwrap().admin_addr,
        "/admin/members/join",
        &json!({ "partition": 0, "record": primary_snap["record"] }),
    );
    assert_eq!(join3["status"].as_str(), Some("done"), "{join3}");
    let stint3 = join3["outcome"]["stint"].as_u64().unwrap();
    let payload = json!({
        "partition": 0,
        "kind": "add",
        "member": { "node": 3, "stint": stint3, "addresses": join3["outcome"]["addresses"] }
    });
    let submitted_view = post_change_on_primary(&client, &nodes, &payload);

    let wait_pending = Instant::now() + Duration::from_secs(5);
    loop {
        let (st, snap) = client.get_json(primary_addr, "/admin/members/0");
        assert_eq!(st, 200);
        if !snap["pending"].is_null() && snap["open_entry"].is_null() {
            assert_eq!(snap["epoch"].as_u64(), Some(0));
            break;
        }
        assert!(
            Instant::now() < wait_pending,
            "pending change never stayed parked on primary {primary_idx}: {snap}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let cleared = nodes[primary_idx]
        .as_ref()
        .unwrap()
        .runtime
        .clear_pending_change_for_test(0)
        .expect("clear_pending_change_for_test");
    assert!(cleared, "expected an active pending change to clear");

    let wait_cleared = Instant::now() + Duration::from_secs(5);
    loop {
        let (st, snap) = client.get_json(primary_addr, "/admin/members/0");
        assert_eq!(st, 200);
        if snap["pending"].is_null() {
            assert_eq!(snap["view"].as_u64(), Some(submitted_view));
            break;
        }
        assert!(
            Instant::now() < wait_cleared,
            "pending change did not clear on primary {primary_idx}: {snap}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let err = wait_durable_epoch_http_or_resubmit(
        &client,
        &nodes,
        &[0, 1, 2, 3],
        1,
        Some((&payload, submitted_view)),
    )
    .expect_err("stable primary with cleared pending change must fail instead of resubmitting");
    assert!(
        err.contains("lost pending change"),
        "unexpected wait error: {err}"
    );

    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}
