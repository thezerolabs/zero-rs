//! Operator HTTP admin routes and `zr-ctl` subcommands for token key rotation,
//! key retirement, token revocation and unrevocation, and end-to-end client
//! certificate authentication on a public listener.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zero_rs_server::{AdminToken, ClientAuth, Protocol, Server, TlsSettings};
use zr_auth::token::TokenId;
use zr_auth::{Acl, Claims, Keys, Kinds, Names, TokenAuth, Who, issue};
use zr_client::{Client, RefusalCode, Reply};
use zr_core::Timestamp;
use zr_gateway::{Checks, Slot};
use zr_runtime::{Outcome, Runtime};
use zr_testkit::Ledger;
use zr_testkit::ledger::Command;
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zr_transport::rustls::{self, ClientConnection, StreamOwned};

const EDGES: usize = 2;
const HOUR: Duration = Duration::from_secs(3_600);
const ADMIN_SECRET: &str = "admin-token-for-token-ops-tests-0123456789";

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn wall() -> Timestamp {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    Timestamp(u64::try_from(since.as_nanos()).unwrap())
}

fn after(at: Timestamp, lasts: Duration) -> Timestamp {
    Timestamp(at.0 + u64::try_from(lasts.as_nanos()).unwrap())
}

fn before(at: Timestamp, lasts: Duration) -> Timestamp {
    Timestamp(at.0 - u64::try_from(lasts.as_nanos()).unwrap())
}

fn token(keys: &Keys, id: [u8; 16], expires: Timestamp) -> String {
    issue(
        keys,
        &Claims::new("alice", expires)
            .unwrap()
            .with_id(TokenId::new(id))
            .with_issued_at(wall()),
    )
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn decode_hex_32(text: &str) -> Result<[u8; 32], String> {
    if text.len() != 64 {
        return Err("key hex must be 64 characters".into());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| "key hex contains non-hex characters".to_string())?;
    }
    Ok(out)
}

/// Reads a simple key file where each non-empty line is `<u32 id> <64 hex chars>`,
/// with the last line becoming the current signing key.
fn read_keys_file(path: &Path) -> Result<Keys, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let mut keys: Option<Keys> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (id_str, hex_str) = line.split_once(char::is_whitespace).ok_or_else(|| {
            format!(
                "{}: line {}: expected '<id> <hex>'",
                path.display(),
                idx + 1
            )
        })?;
        let id: u32 = id_str
            .parse()
            .map_err(|_| format!("{}: line {}: invalid key id", path.display(), idx + 1))?;
        let secret = decode_hex_32(hex_str.trim())
            .map_err(|why| format!("{}: line {}: {why}", path.display(), idx + 1))?;
        match &mut keys {
            None => {
                keys = Some(
                    Keys::new(id, &secret)
                        .map_err(|e| format!("{}: line {}: {e}", path.display(), idx + 1))?,
                );
            }
            Some(ring) => {
                ring.rotate(id, &secret)
                    .map_err(|e| format!("{}: line {}: {e}", path.display(), idx + 1))?;
            }
        }
    }
    keys.ok_or_else(|| format!("{}: key file holds no keys", path.display()))
}

struct Folder(PathBuf);

impl Folder {
    fn new(tag: &str) -> Folder {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zr-admin-tokens-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, text: &str) {
        let part = self.path(&format!("{name}.part"));
        std::fs::write(&part, text).unwrap();
        std::fs::rename(&part, self.path(name)).unwrap();
    }

    fn write_keys(&self, name: &str, entries: &[(u32, [u8; 32])]) {
        let mut text = String::new();
        for (id, secret) in entries {
            use std::fmt::Write as _;
            let _ = writeln!(text, "{id} {}", hex_of(secret));
        }
        self.write(name, &text);
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn token_file() -> &'static Path {
    static FILE: OnceLock<PathBuf> = OnceLock::new();
    FILE.get_or_init(|| {
        let file = std::env::temp_dir().join(format!(
            "zr-admin-tokens-operator-{}.tok",
            std::process::id()
        ));
        std::fs::write(&file, format!("{ADMIN_SECRET}\n")).unwrap();
        file
    })
}

fn ctl(args: &[&str]) -> (i32, String, String) {
    let tok = token_file().to_str().unwrap();
    ctl_bare(&[&["--token-file", tok][..], args].concat())
}

fn ctl_bare(args: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = zr_client::ctl::run(args.iter().copied(), &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: &[u8],
) -> (u16, String, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{extra_headers}content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    tcp.write_all(head.as_bytes()).unwrap();
    if !body.is_empty() {
        tcp.write_all(body).unwrap();
    }
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match tcp.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e)
                if e.kind() == std::io::ErrorKind::ConnectionReset
                    && raw.windows(4).any(|w| w == b"\r\n\r\n") =>
            {
                break;
            }
            Err(e) => panic!("reading response from {method} {path}: {e}"),
        }
    }
    let response = String::from_utf8(raw).unwrap();
    let (res_head, res_body) = response.split_once("\r\n\r\n").unwrap();
    let status = res_head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, res_head.to_string(), res_body.to_string())
}

fn admin_post(addr: SocketAddr, path: &str, body: &str) -> (u16, String, String) {
    let ct = if body.is_empty() {
        ""
    } else {
        "content-type: application/json\r\n"
    };
    let headers = format!("authorization: Bearer {ADMIN_SECRET}\r\nx-zr-admin: 1\r\n{ct}");
    raw_http(addr, "POST", path, &headers, body.as_bytes())
}

fn admin_post_json(addr: SocketAddr, path: &str, body: &str) -> (u16, String, String) {
    let headers = format!(
        "authorization: Bearer {ADMIN_SECRET}\r\nx-zr-admin: 1\r\ncontent-type: application/json\r\n"
    );
    raw_http(addr, "POST", path, &headers, body.as_bytes())
}

fn admin_get(addr: SocketAddr, path: &str) -> (u16, String, String) {
    let headers = format!("authorization: Bearer {ADMIN_SECRET}\r\n");
    raw_http(addr, "GET", path, &headers, b"")
}

fn wait_job(addr: SocketAddr, path: &str, id: u64) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (status, _, body) = admin_get(addr, &format!("{path}?id={id}"));
        assert_eq!(status, 200, "{path}?id={id}: {body}");
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        if json["result"] != "pending" {
            return json;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting on {path}?id={id}: {body}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn connections(server: &Server) -> Vec<u64> {
    server.edge_stats().iter().map(|e| e.connections).collect()
}

fn one_on_each_edge(server: &Server, native: SocketAddr, spare: &mut Vec<Client>) -> Vec<Client> {
    let mut on: Vec<Option<Client>> = (0..EDGES).map(|_| None).collect();
    for _ in 0..200 {
        if on.iter().all(Option::is_some) {
            break;
        }
        let before = connections(server);
        let mut client = Client::connect(native).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert!(matches!(
            client.query("balance", "alice", "").unwrap(),
            Reply::Refused(_)
        ));
        let deadline = Instant::now() + Duration::from_secs(10);
        let edge = loop {
            let now = connections(server);
            if let Some(edge) = (0..EDGES).find(|&e| now[e] > before[e]) {
                break edge;
            }
            assert!(Instant::now() < deadline, "connection count did not move");
            std::thread::sleep(Duration::from_millis(2));
        };
        if on[edge].is_none() {
            on[edge] = Some(client);
        } else {
            spare.push(client);
        }
    }
    on.into_iter().map(Option::unwrap).collect()
}

fn refusal_detail(reply: &Reply) -> &str {
    match reply {
        Reply::Refused(r) => {
            assert_eq!(r.code, RefusalCode::Unauthorized, "{r:?}");
            &r.detail
        }
        other => panic!("expected Unauthorized refusal, got {other:?}"),
    }
}

struct Issued {
    cert: String,
    key: String,
}

impl Issued {
    fn new(names: &[&str]) -> Issued {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let made = rcgen::generate_simple_self_signed(names).unwrap();
        Issued {
            cert: made.cert.pem(),
            key: made.key_pair.serialize_pem(),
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
        let cert = params.self_signed(&key).unwrap();
        Ca { cert, key }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn client(&self, name: &str) -> Issued {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        Issued {
            cert: cert.pem(),
            key: key.serialize_pem(),
        }
    }
}

#[test]
fn non_admin_listener_and_unauthorized_or_malformed_requests_are_refused() {
    let runtime = runtime();
    let keys = Keys::new(1, &[0x11; 32]).unwrap();
    let auth = TokenAuth::new(keys).failure_limit(None);
    let server = Server::builder(&runtime)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .listen(Protocol::Http, local())
        .listen_with_admin(Protocol::Http, local())
        .admin_token(AdminToken::new(ADMIN_SECRET).unwrap())
        .start()
        .unwrap();
    let public_http = server.addrs()[0].1;
    let admin_http = server.addrs()[1].1;

    let paths = [
        "/admin/rotate-token-keys",
        "/admin/retire-token-keys",
        "/admin/revoke-token",
        "/admin/unrevoke-token",
    ];
    let bearer = format!("authorization: Bearer {ADMIN_SECRET}\r\n");

    // Non-admin listener refuses every admin route with 404.
    for path in paths {
        for method in ["GET", "POST"] {
            let (status, _, _) = raw_http(public_http, method, path, "", b"");
            assert_eq!(status, 404, "{method} {path} on public listener");
        }
    }
    let hex_id = hex_of(&[0xAB; 16]);
    for args in [
        vec!["--addr", &public_http.to_string(), "rotate-token-keys"],
        vec!["--addr", &public_http.to_string(), "retire-token-keys", "1"],
        vec![
            "--addr",
            &public_http.to_string(),
            "revoke-token",
            &hex_id,
            "--until-ns",
            "9999999999999999999",
        ],
        vec![
            "--addr",
            &public_http.to_string(),
            "unrevoke-token",
            &hex_id,
        ],
    ] {
        let (code, _, err) = ctl(&args);
        assert_eq!(code, 3, "{args:?}: {err}");
        assert!(err.contains("admin_listeners"), "{args:?}: {err}");
    }

    // Auth, CSRF, and method guards on the admin listener.
    for path in paths {
        // Missing token -> 401 with www-authenticate: Bearer.
        let (status, head, _) = raw_http(admin_http, "GET", path, "", b"");
        assert_eq!(status, 401, "GET {path} without token");
        assert!(
            head.to_ascii_lowercase()
                .contains("www-authenticate: bearer"),
            "{head}"
        );
        let (status, _, _) = raw_http(admin_http, "POST", path, "x-zr-admin: 1\r\n", b"");
        assert_eq!(status, 401, "POST {path} without token");

        // Wrong token -> 401.
        let (status, _, _) = raw_http(
            admin_http,
            "POST",
            path,
            "authorization: Bearer wrong-token-value-0123456789\r\nx-zr-admin: 1\r\n",
            b"",
        );
        assert_eq!(status, 401, "POST {path} wrong token");

        // POST without x-zr-admin -> 403.
        let (status, _, _) = raw_http(admin_http, "POST", path, &bearer, b"");
        assert_eq!(status, 403, "POST {path} without x-zr-admin");

        // Origin header -> 403.
        let cross = format!("{bearer}x-zr-admin: 1\r\norigin: https://elsewhere.example\r\n");
        let (status, _, _) = raw_http(admin_http, "POST", path, &cross, b"");
        assert_eq!(status, 403, "POST {path} with Origin");
        let (status, _, _) = raw_http(admin_http, "GET", path, &cross, b"");
        assert_eq!(status, 403, "GET {path} with Origin");

        // Disallowed method -> 405 with Allow header.
        let (status, head, _) = raw_http(admin_http, "PUT", path, &bearer, b"");
        assert_eq!(status, 405, "PUT {path}");
        assert!(head.to_ascii_lowercase().contains("allow:"), "{head}");

        // Initial GET returns 200 with result "none" and cache-control: no-store.
        let (status, head, body) = admin_get(admin_http, path);
        assert_eq!(status, 200, "GET {path}: {body}");
        assert!(
            head.to_ascii_lowercase()
                .contains("cache-control: no-store"),
            "{head}"
        );
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["asked"], 0, "{body}");
        assert_eq!(json["result"], "none", "{body}");

        // Unknown job id -> 404; invalid job id -> 400.
        assert_eq!(admin_get(admin_http, &format!("{path}?id=1")).0, 404);
        assert_eq!(admin_get(admin_http, &format!("{path}?id=0")).0, 400);
        assert_eq!(admin_get(admin_http, &format!("{path}?id=abc")).0, 400);
    }

    // zr-ctl without credential exits 4.
    let admin_str = admin_http.to_string();
    let (code, _, err) = ctl_bare(&["--addr", &admin_str, "rotate-token-keys"]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("credential"), "{err}");

    // Query parameters on token POST endpoints are rejected with 400.
    assert_eq!(
        admin_post(admin_http, "/admin/rotate-token-keys?secret=abc", "").0,
        400
    );
    assert_eq!(
        admin_post(
            admin_http,
            "/admin/unrevoke-token?id=00",
            &format!("{{\"id\":\"{hex_id}\"}}"),
        )
        .0,
        400
    );

    // Body limit 0 on rotate-token-keys -> 413 when non-empty body sent.
    let (status, _, _) = admin_post(admin_http, "/admin/rotate-token-keys", "{}");
    assert_eq!(status, 413);

    // Oversized body on retire/revoke/unrevoke -> 413.
    let big = " ".repeat(5000);
    assert_eq!(
        admin_post(admin_http, "/admin/retire-token-keys", &big).0,
        413
    );
    assert_eq!(admin_post(admin_http, "/admin/revoke-token", &big).0, 413);
    assert_eq!(admin_post(admin_http, "/admin/unrevoke-token", &big).0, 413);

    // Missing or wrong Content-Type on JSON body endpoints -> 415.
    let no_ct = format!("{bearer}x-zr-admin: 1\r\n");
    assert_eq!(
        raw_http(
            admin_http,
            "POST",
            "/admin/retire-token-keys",
            &no_ct,
            b"{\"keys\":[1]}"
        )
        .0,
        415
    );
    let plain_ct = format!("{no_ct}content-type: text/plain\r\n");
    assert_eq!(
        raw_http(
            admin_http,
            "POST",
            "/admin/unrevoke-token",
            &plain_ct,
            format!("{{\"id\":\"{hex_id}\"}}").as_bytes()
        )
        .0,
        415
    );

    // Strict JSON and hex validation -> 400.
    for bad in [
        "",
        "[]",
        "{}",
        "{\"keys\":[]}",
        "{\"keys\":[1,]}",
        "{\"keys\":[01]}",
        "{\"keys\":[-1]}",
        "{\"keys\":[4294967296]}",
        "{\"keys\":[\"1\"]}",
        "{\"keys\":[1],\"extra\":true}",
        "{\"keys\":[1],\"keys\":[2]}",
        "{\"keys\":[1]} trailing",
    ] {
        assert_eq!(
            admin_post_json(admin_http, "/admin/retire-token-keys", bad).0,
            400,
            "retire accepted {bad:?}"
        );
    }
    let too_many = format!(
        "{{\"keys\":[{}]}}",
        (0..257)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(
        admin_post(admin_http, "/admin/retire-token-keys", &too_many).0,
        400
    );

    for bad in [
        "{}",
        &format!("{{\"id\":\"{hex_id}\"}}"),
        "{\"until_ns\":10}",
        "{\"id\":\"00\",\"until_ns\":10}",
        &format!("{{\"id\":\"{hex_id}00\",\"until_ns\":10}}"),
        "{\"id\":\"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz\",\"until_ns\":10}",
        &format!("{{\"id\":\"{hex_id}\",\"until_ns\":01}}"),
        &format!("{{\"id\":\"{hex_id}\",\"until_ns\":\"10\"}}"),
        &format!("{{\"id\":\"{hex_id}\",\"until_ns\":10,\"id\":\"{hex_id}\"}}"),
        &format!("{{\"id\":\"{hex_id}\",\"until_ns\":10,\"x\":1}}"),
    ] {
        assert_eq!(
            admin_post(admin_http, "/admin/revoke-token", bad).0,
            400,
            "revoke accepted {bad:?}"
        );
    }

    for bad in [
        "{}",
        "{\"id\":\"short\"}",
        &format!("{{\"id\":\"{hex_id}\",\"until_ns\":10}}"),
        &format!("{{\"id\":\"{hex_id}\",\"id\":\"{hex_id}\"}}"),
    ] {
        assert_eq!(
            admin_post(admin_http, "/admin/unrevoke-token", bad).0,
            400,
            "unrevoke accepted {bad:?}"
        );
    }

    // No loader configured: rotate-token-keys reports refused ("unconfigured") and zr-ctl exits 1.
    let (code, out, err) = ctl(&["--addr", &admin_str, "--json", "rotate-token-keys"]);
    assert_eq!(code, 1, "{out}{err}");
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["result"], "refused");
    assert_eq!(json["reason"], "unconfigured");

    // Token admin jobs never touch /admin/reload-tls counters.
    let (status, _, tls_report) = admin_get(admin_http, "/admin/reload-tls");
    assert_eq!(status, 200);
    assert!(tls_report.contains("\"asked\":0"), "{tls_report}");

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn rotate_token_keys_runs_on_admin_thread_rotates_every_edge_and_leaks_no_secrets() {
    let dir = Folder::new("rotate");
    let secret1 = [0x1A; 32];
    let secret2 = [0x2B; 32];
    let secret3 = [0x3C; 32];
    let secret2_hex = hex_of(&secret2);
    let key_path = dir.path("keys.txt");
    dir.write_keys("keys.txt", &[(1, secret1)]);

    let loader_threads: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let threads_seen = loader_threads.clone();
    let gate_entered: Arc<Mutex<Option<mpsc::Sender<()>>>> = Arc::new(Mutex::new(None));
    let gate_release: Arc<Mutex<Option<mpsc::Receiver<()>>>> = Arc::new(Mutex::new(None));
    let entered_hook = gate_entered.clone();
    let release_hook = gate_release.clone();
    let load_path = key_path.clone();

    let runtime = runtime();
    let initial = Keys::new(1, &secret1).unwrap();
    let auth = TokenAuth::new(initial.clone()).failure_limit(None);
    let server = Server::builder(&runtime)
        .configure(|cfg| cfg.edges = EDGES)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .token_keys_loader(move || {
            let name = std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .to_string();
            threads_seen.lock().unwrap().push(name);
            if let Some(tx) = entered_hook.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = release_hook.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
            read_keys_file(&load_path)
        })
        .listen(Protocol::Native, local())
        .listen_with_admin(Protocol::Http, local())
        .admin_token(AdminToken::new(ADMIN_SECRET).unwrap())
        .start()
        .unwrap();

    let native = server.addrs()[0].1;
    let admin = server.addrs()[1].1;
    let admin_str = admin.to_string();

    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, native, &mut spare);
    let expires = after(wall(), HOUR);

    let key2_ring = Keys::new(2, &secret2).unwrap();
    let tok2 = token(&key2_ring, [2; 16], expires);
    for client in &mut clients {
        client.set_credential(tok2.clone());
        assert!(matches!(
            client.query("balance", "alice", "").unwrap(),
            Reply::Refused(_)
        ));
    }

    // Write keys 1 + 2 to file and pause the loader mid-run to prove edges stay responsive.
    dir.write_keys("keys.txt", &[(1, secret1), (2, secret2)]);
    let (enter_tx, enter_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *gate_entered.lock().unwrap() = Some(enter_tx);
    *gate_release.lock().unwrap() = Some(release_rx);

    let (status, _, post_body) = admin_post(admin, "/admin/rotate-token-keys", "");
    assert_eq!(status, 202, "{post_body}");
    let post_json: serde_json::Value = serde_json::from_str(&post_body).unwrap();
    let job_id = post_json["job"].as_u64().unwrap();
    assert_eq!(job_id, 1);

    enter_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // While the loader is blocked, an edge still answers /healthz and GET status.
    assert_eq!(raw_http(admin, "GET", "/healthz", "", b"").0, 200);
    let (st, _, pending_body) = admin_get(admin, "/admin/rotate-token-keys?id=1");
    assert_eq!(st, 200);
    assert!(
        pending_body.contains("\"result\":\"pending\""),
        "{pending_body}"
    );

    release_tx.send(()).unwrap();
    let done = wait_job(admin, "/admin/rotate-token-keys", job_id);
    assert_eq!(done["result"], "applied", "{done}");
    assert_eq!(done["edges"], EDGES as u64, "{done}");
    assert!(
        !done.to_string().contains(&secret2_hex),
        "secret leaked in response"
    );
    assert_eq!(
        loader_threads.lock().unwrap().as_slice(),
        &["zr-admin".to_string()]
    );

    // Tokens signed with key 2 now verify on every edge with zero restarts.
    for client in &mut clients {
        client.set_credential(tok2.clone());
        assert!(matches!(
            client.query("balance", "alice", "").unwrap(),
            Reply::Answer { .. }
        ));
    }

    // Corrupt file refused without disturbing active keys.
    dir.write("keys.txt", "not-valid-key-line\n");
    let (code, out, err) = ctl(&["--addr", &admin_str, "--json", "rotate-token-keys"]);
    assert_eq!(code, 1, "{out}{err}");
    let refused: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(refused["result"], "refused");
    assert_eq!(refused["reason"], "load_failed");
    assert!(!out.contains(&secret2_hex));
    for client in &mut clients {
        assert!(matches!(
            client.query("balance", "alice", "").unwrap(),
            Reply::Answer { .. }
        ));
    }

    // Rebinding key id 2 to another secret is refused with reason "rebound".
    dir.write_keys("keys.txt", &[(1, secret1), (2, secret3)]);
    let (code, out, err) = ctl(&["--addr", &admin_str, "--json", "rotate-token-keys"]);
    assert_eq!(code, 1, "{out}{err}");
    let rebound: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rebound["result"], "refused");
    assert_eq!(rebound["reason"], "rebound");
    assert!(!out.contains(&hex_of(&secret3)));

    // Adding key 3 via zr-ctl plain text and via Server::reload_token_keys succeeds.
    dir.write_keys("keys.txt", &[(1, secret1), (2, secret2), (3, secret3)]);
    let (code, out, err) = ctl(&["--addr", &admin_str, "rotate-token-keys"]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    assert!(out.contains("rotated token keys"), "{out}");
    assert!(!out.contains(&hex_of(&secret3)));
    let tok3 = token(&Keys::new(3, &secret3).unwrap(), [3; 16], expires);
    for client in &mut clients {
        client.set_credential(tok3.clone());
        assert!(matches!(
            client.query("balance", "alice", "").unwrap(),
            Reply::Answer { .. }
        ));
    }

    let direct = server.reload_token_keys().unwrap();
    assert_eq!(direct.edges, EDGES);

    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn revoke_unrevoke_and_retire_token_keys_round_trip_and_drop_live_subscriptions() {
    let dir = Folder::new("revoke-retire");
    let secret1 = [0x51; 32];
    let secret2 = [0x62; 32];
    let key_path = dir.path("keys.txt");
    dir.write_keys("keys.txt", &[(1, secret1), (2, secret2)]);
    let load_path = key_path.clone();

    let runtime = runtime();
    let handle = runtime.handle();
    let mut ring = Keys::new(1, &secret1).unwrap();
    ring.rotate(2, &secret2).unwrap();
    let auth = TokenAuth::new(ring.clone()).failure_limit(None);
    let server = Server::builder(&runtime)
        .configure(|cfg| cfg.edges = EDGES)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .token_keys_loader(move || read_keys_file(&load_path))
        .listen(Protocol::Native, local())
        .listen_with_admin(Protocol::Http, local())
        .admin_token(AdminToken::new(ADMIN_SECRET).unwrap())
        .start()
        .unwrap();

    let native = server.addrs()[0].1;
    let admin = server.addrs()[1].1;
    let admin_str = admin.to_string();

    let mut spare = Vec::new();
    let mut clients = one_on_each_edge(&server, native, &mut spare);
    let expires = after(wall(), HOUR);

    let revoked_id = [0x0A; 16];
    let kept_id = [0x0B; 16];
    let revoked_hex = hex_of(&revoked_id);
    let tok_revoked = token(&Keys::new(2, &secret2).unwrap(), revoked_id, expires);
    let tok_kept = token(&Keys::new(2, &secret2).unwrap(), kept_id, expires);
    let tok_key1 = token(&Keys::new(1, &secret1).unwrap(), [0x0C; 16], expires);

    // Subscribe under revoked_id on every edge, plus kept_id and key1 on edge 0.
    let mut revoked_subs = Vec::new();
    for client in &mut clients {
        client.set_credential(tok_revoked.clone());
        let (sub, reply) = client.subscribe("acct").unwrap();
        assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
        revoked_subs.push(sub);
    }
    clients[0].set_credential(tok_kept.clone());
    let (kept_sub, reply) = clients[0].subscribe("kept").unwrap();
    assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");

    // Passed until_ns is refused (job 1), and a later valid revoke (job 2) does not mask job 1.
    let past = before(wall(), Duration::from_secs(60));
    let (st1, _, b1) = admin_post(
        admin,
        "/admin/revoke-token",
        &format!("{{\"id\":\"{revoked_hex}\",\"until_ns\":{}}}", past.0),
    );
    assert_eq!(st1, 202, "{b1}");
    let id1 = serde_json::from_str::<serde_json::Value>(&b1).unwrap()["job"]
        .as_u64()
        .unwrap();
    let past_done = wait_job(admin, "/admin/revoke-token", id1);
    assert_eq!(past_done["result"], "refused", "{past_done}");
    assert_eq!(past_done["reason"], "passed", "{past_done}");

    // Note: even a refused revoke ends subscriptions held under that id on this node;
    // drain them and re-subscribe to verify the accepted revoke end-to-end as well.
    for (client, sub) in clients.iter_mut().zip(revoked_subs.drain(..)) {
        let ended = client.recv().unwrap();
        assert_eq!(ended.request, sub);
        assert!(refusal_detail(&ended.reply).contains("revoked"));
    }
    for client in &mut clients {
        client.set_credential(tok_revoked.clone());
        let (sub, reply) = client.subscribe("acct").unwrap();
        assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
        revoked_subs.push(sub);
    }

    // Revoke via zr-ctl (uppercase hex accepted and normalized).
    let until_str = expires.0.to_string();
    let upper_hex = revoked_hex.to_ascii_uppercase();
    let (code, out, err) = ctl(&[
        "--addr",
        &admin_str,
        "--json",
        "revoke-token",
        &upper_hex,
        "--until-ns",
        &until_str,
    ]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    let rev_json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rev_json["result"], "applied", "{rev_json}");
    assert_eq!(rev_json["edges"], EDGES as u64);

    // Earlier job 1 still reports refused ("passed") when queried by ?id=1.
    let (st, _, b1_again) = admin_get(admin, &format!("/admin/revoke-token?id={id1}"));
    assert_eq!(st, 200);
    let j1_again: serde_json::Value = serde_json::from_str(&b1_again).unwrap();
    assert_eq!(j1_again["result"], "refused", "{j1_again}");
    assert_eq!(j1_again["reason"], "passed", "{j1_again}");

    // Every edge ends the revoked subscription and refuses the revoked token.
    for (client, sub) in clients.iter_mut().zip(revoked_subs) {
        let ended = client.recv().unwrap();
        assert_eq!(ended.request, sub);
        assert!(refusal_detail(&ended.reply).contains("revoked"));
        client.set_credential(tok_revoked.clone());
        let reply = client.query("balance", "alice", "").unwrap();
        assert!(refusal_detail(&reply).contains("revoked"));
    }

    // The subscription under kept_id stays alive and receives pushes.
    assert!(matches!(
        handle.command("kept", Command::Deposit(9)).wait(),
        Outcome::Accepted { .. }
    ));
    let push = clients[0].recv().unwrap();
    assert_eq!(push.request, kept_sub);
    assert!(matches!(push.reply, Reply::Push { .. }), "{push:?}");

    // Unrevoke via zr-ctl restores token acceptance on every edge.
    let (code, out, err) = ctl(&["--addr", &admin_str, "unrevoke-token", &revoked_hex]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    assert!(out.contains("unrevoked token"), "{out}");
    for client in &mut clients {
        client.set_credential(tok_revoked.clone());
        assert!(matches!(
            client.query("balance", "alice", "").unwrap(),
            Reply::Answer { .. }
        ));
    }

    // Subscribe under key 1 on both edges, then retire key 1 via zr-ctl.
    let mut key1_subs = Vec::new();
    for client in &mut clients {
        client.set_credential(tok_key1.clone());
        let (sub, reply) = client.subscribe("k1").unwrap();
        assert!(matches!(reply, Reply::Subscribed { .. }), "{reply:?}");
        key1_subs.push(sub);
    }

    let (code, out, err) = ctl(&["--addr", &admin_str, "--json", "retire-token-keys", "1"]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    let ret_json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(ret_json["result"], "applied", "{ret_json}");

    for (client, sub) in clients.iter_mut().zip(key1_subs) {
        let ended = client.recv().unwrap();
        assert_eq!(ended.request, sub);
        assert!(
            matches!(ended.reply, Reply::Refused(ref r) if r.code == RefusalCode::Unauthorized)
        );
        client.set_credential(tok_key1.clone());
        assert!(matches!(
            client.query("balance", "alice", "").unwrap(),
            Reply::Refused(ref r) if r.code == RefusalCode::Unauthorized
        ));
    }

    // Re-rotating a file that still contains retired key 1 is refused with reason "retired".
    let (code, out, err) = ctl(&["--addr", &admin_str, "--json", "rotate-token-keys"]);
    assert_eq!(code, 1, "{out}{err}");
    let again: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(again["result"], "refused", "{again}");
    assert_eq!(again["reason"], "retired", "{again}");

    drop((clients, spare));
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn admin_client_certificate_authenticates_token_ops_over_https() {
    let dir = Folder::new("admin-mtls");
    let secret1 = [0x71; 32];
    let secret2 = [0x72; 32];
    dir.write_keys("keys.txt", &[(1, secret1), (2, secret2)]);
    let load_path = dir.path("keys.txt");

    let server_cert = Issued::new(&["localhost"]);
    let ops_ca = Ca::new();
    let public_ca = Ca::new();
    let ops_client = ops_ca.client("ops.admin.test");
    let public_client = public_ca.client("alice.clients.test");
    dir.write("server.crt", &server_cert.cert);
    dir.write("ops.crt", &ops_client.cert);
    dir.write("ops.k", &ops_client.key);
    dir.write("alice.crt", &public_client.cert);
    dir.write("alice.k", &public_client.key);

    let tls = TlsSettings::new(vec![server_cert.der()], server_cert.key_der())
        .with_admin_roots(vec![ops_ca.der()]);
    let runtime = runtime();
    let auth = TokenAuth::new(Keys::new(1, &secret1).unwrap()).failure_limit(None);
    let server = Server::builder(&runtime)
        .checks(move |_| Checks::new().with(Slot::Authenticate, Box::new(auth.clone())))
        .token_keys_loader(move || read_keys_file(&load_path))
        .listen_with_admin(Protocol::Https, local())
        .tls(tls)
        .start()
        .unwrap();
    let admin = server.addrs()[0].1.to_string();
    let p = |name: &str| dir.path(name).to_str().unwrap().to_string();

    let (code, out, err) = ctl_bare(&[
        "--addr",
        &admin,
        "--tls",
        "--roots",
        &p("server.crt"),
        "--server-name",
        "localhost",
        "--cert",
        &p("ops.crt"),
        "--key",
        &p("ops.k"),
        "rotate-token-keys",
    ]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");

    // Public-CA certificate cannot call token ops on admin listener.
    let (code, _, _) = ctl_bare(&[
        "--addr",
        &admin,
        "--tls",
        "--roots",
        &p("server.crt"),
        "--server-name",
        "localhost",
        "--cert",
        &p("alice.crt"),
        "--key",
        &p("alice.k"),
        "rotate-token-keys",
    ]);
    assert_ne!(code, 0);

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn public_mtls_listener_authenticates_verified_client_cert_when_enabled() {
    let server_cert = Issued::new(&["localhost"]);
    let client_ca = Ca::new();
    let alice_cert = client_ca.client("alice.clients.test");

    let https_query = |addr: SocketAddr, identity: Option<&Issued>, auth_header: &str| -> u16 {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(server_cert.der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut cfg = match identity {
            Some(id) => builder
                .with_client_auth_cert(vec![id.der()], id.key_der())
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::try_from("localhost").unwrap();
        let conn = ClientConnection::new(Arc::new(cfg), name).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut stream = StreamOwned::new(conn, tcp);
        write!(
            stream,
            "GET /q/balance?key=alice HTTP/1.1\r\nhost: localhost\r\n{auth_header}connection: close\r\n\r\n"
        )
        .unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        response.split(' ').nth(1).unwrap().parse().unwrap()
    };

    let keys = Keys::new(1, &[0x99; 32]).unwrap();
    let acl = Acl::new()
        .allow(
            Who::Principal("dns:alice.clients.test".into()),
            Kinds::QUERY,
            Names::Any,
        )
        .unwrap();
    let tls = TlsSettings::new(vec![server_cert.der()], server_cert.key_der())
        .with_client_roots(vec![client_ca.der()]);

    // With trust_client_certs off (default): refused 401.
    let runtime = runtime();
    let auth_off = TokenAuth::new(keys.clone()).failure_limit(None);
    let acl_off = acl.clone();
    let s_off = Server::builder(&runtime)
        .checks(move |_| {
            Checks::new()
                .with(Slot::Authenticate, Box::new(auth_off.clone()))
                .with(Slot::Authorize, Box::new(acl_off.clone()))
        })
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Optional)
        .tls(tls.clone())
        .start()
        .unwrap();
    assert_eq!(https_query(s_off.addrs()[0].1, Some(&alice_cert), ""), 401);
    s_off.shutdown();

    // With trust_client_certs on: cert without token passes 200; no cert gets 401; bad token gets 401.
    let auth_on = TokenAuth::new(keys)
        .trust_client_certs(true)
        .failure_limit(None);
    let s_on = Server::builder(&runtime)
        .checks(move |_| {
            Checks::new()
                .with(Slot::Authenticate, Box::new(auth_on.clone()))
                .with(Slot::Authorize, Box::new(acl.clone()))
        })
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Optional)
        .tls(tls)
        .start()
        .unwrap();
    let addr = s_on.addrs()[0].1;
    assert_eq!(https_query(addr, Some(&alice_cert), ""), 200);
    assert_eq!(https_query(addr, None, ""), 401);
    assert_eq!(
        https_query(addr, Some(&alice_cert), "authorization: Bearer invalid\r\n"),
        401
    );
    s_on.shutdown();
    runtime.shutdown();
}
