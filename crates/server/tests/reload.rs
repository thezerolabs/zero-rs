//! Reloading a running server's certificates from outside: `zr-ctl
//! reload-tls` and the operator's path it asks, `/admin/reload-tls`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use zero_rs_server::{AdminToken, ClientAuth, Protocol, Server, ServerError, TlsSettings};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::insecure_client_config;
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zr_transport::rustls::{self, ClientConnection, StreamOwned};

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

/// A certificate for `names`, signed by itself: its PEM and its key's.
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

/// A folder of its own for a test's files, removed at the end.
struct Folder(PathBuf);

impl Folder {
    fn new(test: &str) -> Folder {
        static MADE: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zr-server-reload-{test}-{}-{}",
            std::process::id(),
            MADE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Folder(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes `text` to the file `name`, whole: a reader sees the old file
    /// or the new one.
    fn write(&self, name: &str, text: &str) {
        let part = self.path(&format!("{name}.part"));
        std::fs::write(&part, text).unwrap();
        std::fs::rename(&part, self.path(name)).unwrap();
    }

    /// Writes the certificate and key of `issued` as `cert.pem` and
    /// `key.pem`, under `prefix`.
    fn issue(&self, prefix: &str, issued: &Issued) {
        self.write(&format!("{prefix}cert.pem"), &issued.cert);
        self.write(&format!("{prefix}key.pem"), &issued.key);
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The certificate an HTTPS listener at `addr` gives a new client that asks
/// for `name`.
fn presented(addr: SocketAddr, name: &str) -> CertificateDer<'static> {
    let config = insecure_client_config(&[b"http/1.1"]);
    let name = ServerName::try_from(name.to_string()).unwrap();
    let conn = ClientConnection::new(config, name).unwrap();
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut stream = StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock).unwrap();
    }
    stream.conn.peer_certificates().unwrap()[0]
        .clone()
        .into_owned()
}

/// Sends `method` `path` with no body to the plain HTTP listener at `addr`
/// and returns the status and the body.
fn http(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    http_with(addr, method, path, "content-length: 0\r\n")
}

fn http_with(addr: SocketAddr, method: &str, path: &str, more: &str) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        tcp,
        "{method} {path} HTTP/1.1\r\nhost: localhost\r\n{more}connection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, body.to_string())
}

/// The token of the operator's path of the servers here.
const TOKEN: &str = "a-token-for-the-reload-tests-0123456789";

/// The headers of a request that may change something on the operator's
/// path: the token, and the header that says it is not a browser's.
const CHANGE: &str = "authorization: Bearer a-token-for-the-reload-tests-0123456789\r\n\
                      x-zr-admin: 1\r\ncontent-length: 0\r\n";

/// A file that holds [`TOKEN`], for `zr-ctl`.
fn token_file() -> &'static Path {
    static FILE: OnceLock<PathBuf> = OnceLock::new();
    FILE.get_or_init(|| {
        let file =
            std::env::temp_dir().join(format!("zr-server-reload-{}.tok", std::process::id()));
        std::fs::write(&file, format!("{TOKEN}\n")).unwrap();
        file
    })
}

/// Sends `method` `path` on the operator's path at `addr` as its operator
/// does, with the token, and returns the status and the body.
fn admin_http(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    http_with(addr, method, path, CHANGE)
}

/// Runs `zr-ctl` with `args` and the token's file: its exit status, what
/// it wrote out and what it wrote as errors.
fn ctl(args: &[&str]) -> (i32, String, String) {
    let token = token_file().to_str().unwrap();
    ctl_bare(&[&["--token-file", token][..], args].concat())
}

/// Runs `zr-ctl` with `args` alone.
fn ctl_bare(args: &[&str]) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = zr_client::ctl::run(args.iter().copied(), &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// A server with an HTTPS listener whose certificate is read from `files`,
/// and a plain HTTP listener that serves the operator's path.
fn server(runtime: &Runtime<Ledger>, tls: TlsSettings) -> (Server, SocketAddr, SocketAddr) {
    let server = Server::builder(runtime)
        .listen(Protocol::Https, local())
        .listen_with_admin(Protocol::Http, local())
        .tls(tls)
        .admin_token(AdminToken::new(TOKEN).unwrap())
        .start()
        .unwrap();
    let https = server.addrs()[0].1;
    let admin = server.addrs()[1].1;
    (server, https, admin)
}

#[test]
fn zr_ctl_reload_tls_has_a_running_server_read_its_files_again() {
    let files = Folder::new("ctl");
    let (a, b) = (Issued::new(&["localhost"]), Issued::new(&["localhost"]));
    files.issue("", &a);
    let tls = TlsSettings::from_pem_files(files.path("cert.pem"), files.path("key.pem")).unwrap();
    let runtime = runtime();
    let (server, https, admin) = server(&runtime, tls);
    let at = admin.to_string();
    assert_eq!(presented(https, "localhost"), a.der());
    // Before any reload the path says none was done.
    let (status, report) = admin_http(admin, "GET", "/admin/reload-tls");
    assert_eq!(status, 200);
    assert!(report.contains("\"done\":0"), "{report}");
    assert!(report.contains("\"result\":\"none\""), "{report}");

    files.issue("", &b);
    let (code, out, err) = ctl(&["--addr", &at, "reload-tls"]);
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    assert!(
        out.contains("reload 1: the certificates were read again"),
        "{out}"
    );
    assert_eq!(presented(https, "localhost"), b.der());

    // The files hold what is in use: nothing changes, and it says so.
    let (code, out, _) = ctl(&["--addr", &at, "reload-tls"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("reload 2: nothing changed"), "{out}");
    let (code, out, _) = ctl(&["--addr", &at, "--json", "reload-tls"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with('{') && out.ends_with("}\n"), "{out}");
    assert!(out.contains("\"done\":3"), "{out}");
    assert!(out.contains("\"result\":\"unchanged\""), "{out}");
    assert_eq!(presented(https, "localhost"), b.der());
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_file_that_does_not_parse_is_refused_and_the_server_keeps_serving_its_certificates() {
    let files = Folder::new("bad");
    let (a, b, c) = (
        Issued::new(&["localhost"]),
        Issued::new(&["localhost"]),
        Issued::new(&["localhost"]),
    );
    let (named, named_again) = (Issued::new(&["a.test"]), Issued::new(&["a.test"]));
    files.issue("", &a);
    files.issue("a-", &named);
    let tls = TlsSettings::from_pem_files(files.path("cert.pem"), files.path("key.pem"))
        .unwrap()
        .with_name_from_pem_files("a.test", files.path("a-cert.pem"), files.path("a-key.pem"))
        .unwrap();
    let runtime = runtime();
    let (server, https, admin) = server(&runtime, tls);
    let at = admin.to_string();

    // A file that holds no certificate.
    files.write("cert.pem", "not a certificate\n");
    let (code, out, _) = ctl(&["--addr", &at, "reload-tls"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("reload 1 was refused"), "{out}");
    assert!(out.contains("cert.pem"), "{out}");
    assert_eq!(presented(https, "localhost"), a.der());
    assert_eq!(presented(https, "a.test"), named.der());

    // A key that is not the certificate's.
    files.write("cert.pem", &b.cert);
    files.write("key.pem", &c.key);
    let (code, out, _) = ctl(&["--addr", &at, "reload-tls"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("reload 2 was refused"), "{out}");
    assert_eq!(presented(https, "localhost"), a.der());
    let (status, report) = admin_http(admin, "GET", "/admin/reload-tls");
    assert_eq!(status, 200);
    assert!(report.contains("\"result\":\"refused\""), "{report}");

    // All or none: a good default with a name whose file does not parse
    // changes nothing.
    files.issue("", &b);
    files.write("a-cert.pem", "-----BEGIN CERTIFICATE-----\nAAAA\n");
    let (code, out, _) = ctl(&["--addr", &at, "reload-tls"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("a-cert.pem"), "{out}");
    assert_eq!(presented(https, "localhost"), a.der());
    assert_eq!(presented(https, "a.test"), named.der());

    // The same refusal through the call on the server.
    let wrong = TlsSettings::new(vec![b.der()], c.key_der());
    assert!(matches!(server.reload_tls(wrong), Err(ServerError::Tls(_))));
    assert_eq!(presented(https, "localhost"), a.der());

    // Once the files are good, all of them come in together.
    files.issue("a-", &named_again);
    let (code, out, _) = ctl(&["--addr", &at, "reload-tls"]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(presented(https, "localhost"), b.der());
    assert_eq!(presented(https, "a.test"), named_again.der());
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_listener_not_named_for_the_operators_path_answers_it_as_any_unknown_path() {
    let issued = Issued::new(&["localhost"]);
    let tls = TlsSettings::new(vec![issued.der()], issued.key_der());
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen_with_admin(Protocol::Http, local())
        .tls(tls)
        .admin_token(AdminToken::new(TOKEN).unwrap())
        .start()
        .unwrap();
    let (plain, admin) = (server.addrs()[0].1, server.addrs()[1].1);
    for method in ["GET", "POST"] {
        let unknown = http(plain, method, "/admin/no-such-path");
        assert_eq!(
            http(plain, method, "/admin/reload-tls"),
            unknown,
            "{method}"
        );
        // On the listener that serves the operator's path, a path it does
        // not know is unknown there too.
        assert_eq!(
            http(admin, method, "/admin/no-such-path"),
            unknown,
            "{method}"
        );
    }
    let (code, out, err) = ctl(&["--addr", &plain.to_string(), "reload-tls"]);
    assert_eq!(code, 3, "{out}");
    assert!(err.contains("admin_listeners"), "{err}");

    // Where it is served: a POST is taken, with its number; another method
    // is not, and a POST with a body is not either, since a reload carries
    // nothing.
    let (status, body) = admin_http(admin, "POST", "/admin/reload-tls");
    assert_eq!((status, body.as_str()), (202, "{\"reload\":1}"));
    let (status, _) = admin_http(admin, "PUT", "/admin/reload-tls");
    assert_eq!(status, 405);
    let (status, _) = http_with(
        admin,
        "POST",
        "/admin/reload-tls",
        "authorization: Bearer a-token-for-the-reload-tests-0123456789\r\nx-zr-admin: 1\r\n\
         content-length: 5\r\n\r\nhello",
    );
    assert!((400..500).contains(&status), "{status}");
    // Settings given whole are not read from files, so the reload changes
    // nothing.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (_, report) = admin_http(admin, "GET", "/admin/reload-tls");
        if report.contains("\"done\":1") {
            assert!(report.contains("\"asked\":1"), "{report}");
            assert!(report.contains("\"result\":\"unchanged\""), "{report}");
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{report}");
        std::thread::sleep(Duration::from_millis(5));
    }
    server.shutdown();
    runtime.shutdown();
}

/// The reload is handed to the server's admin thread: while it waits on a
/// file that has not come yet, the edge that took the request goes on
/// serving, the operator's path among the rest.
#[cfg(unix)]
#[test]
fn an_edge_thread_never_parses_the_files_of_a_reload() {
    let files = Folder::new("edge");
    let (a, b) = (Issued::new(&["localhost"]), Issued::new(&["localhost"]));
    files.issue("", &a);
    let tls = TlsSettings::from_pem_files(files.path("cert.pem"), files.path("key.pem")).unwrap();
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .configure(|config| config.edges = 1)
        .listen(Protocol::Https, local())
        .listen_with_admin(Protocol::Http, local())
        .tls(tls)
        .admin_token(AdminToken::new(TOKEN).unwrap())
        .start()
        .unwrap();
    let (https, admin) = (server.addrs()[0].1, server.addrs()[1].1);

    // The certificate's file becomes a pipe: whoever opens it to read
    // waits until the test writes to it.
    let cert = files.path("cert.pem");
    std::fs::remove_file(&cert).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&cert)
        .status()
        .unwrap();
    assert!(made.success());
    files.write("key.pem", &b.key);

    let (status, body) = admin_http(admin, "POST", "/admin/reload-tls");
    assert_eq!((status, body.as_str()), (202, "{\"reload\":1}"));
    // The one edge answers while the reload waits for its file.
    assert_eq!(http(admin, "GET", "/healthz").0, 200);
    // The admin thread has begun the reload, and waits.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (_, report) = admin_http(admin, "GET", "/admin/reload-tls");
        if report.contains("\"asked\":1,\"begun\":1,\"done\":0") {
            break;
        }
        assert!(
            report.contains("\"asked\":1,\"begun\":0,\"done\":0"),
            "{report}"
        );
        assert!(std::time::Instant::now() < deadline, "{report}");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(presented(https, "localhost"), a.der());
    assert_eq!(http(admin, "GET", "/healthz").0, 200);
    // A request while it runs is for the next reload.
    let (_, body) = admin_http(admin, "POST", "/admin/reload-tls");
    assert_eq!(body, "{\"reload\":2}");
    let (_, body) = admin_http(admin, "POST", "/admin/reload-tls");
    assert_eq!(body, "{\"reload\":2}");

    write_pipe(&cert, &b.cert);
    wait_done(admin, 1);
    let (_, report) = admin_http(admin, "GET", "/admin/reload-tls");
    assert!(report.contains("\"result\":\"reloaded\""), "{report}");
    assert_eq!(presented(https, "localhost"), b.der());
    // The second reload reads the pipe again.
    write_pipe(&cert, &b.cert);
    wait_done(admin, 2);
    let (_, report) = admin_http(admin, "GET", "/admin/reload-tls");
    assert!(report.contains("\"result\":\"unchanged\""), "{report}");
    std::fs::remove_file(&cert).unwrap();
    server.shutdown();
    runtime.shutdown();
}

/// Writes `text` into the pipe at `path`, for the reader waiting on it.
#[cfg(unix)]
fn write_pipe(path: &Path, text: &str) {
    let mut pipe = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    pipe.write_all(text.as_bytes()).unwrap();
}

/// Waits until the operator's path says reload `number` is done.
fn wait_done(admin: SocketAddr, number: u64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (_, report) = admin_http(admin, "GET", "/admin/reload-tls");
        if report.contains(&format!("\"done\":{number}")) {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "{report}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// What the operator's path at `addr` answers a request with the extra
/// headers `more`: the status, and the head.
fn admin_head(addr: SocketAddr, method: &str, more: &str) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        tcp,
        "{method} /admin/reload-tls HTTP/1.1\r\nhost: localhost\r\n{more}content-length: 0\r\n\
         connection: close\r\n\r\n"
    )
    .unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    let head = answer.split_once("\r\n\r\n").unwrap().0.to_string();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head)
}

#[test]
fn a_change_on_the_operators_path_needs_a_credential_the_operators_header_and_no_origin() {
    let issued = Issued::new(&["localhost"]);
    let runtime = runtime();
    let (server, _, admin) = server(
        &runtime,
        TlsSettings::new(vec![issued.der()], issued.key_der()),
    );
    let bearer = format!("authorization: Bearer {TOKEN}\r\n");
    let header = "x-zr-admin: 1\r\n";
    // No credential, and a wrong one: the client is asked for one.
    for more in [
        header.to_string(),
        format!("authorization: Bearer {TOKEN}x\r\n{header}"),
        format!("authorization: Bearer {}\r\n{header}", &TOKEN[1..]),
        format!("authorization: Basic {TOKEN}\r\n{header}"),
    ] {
        let (status, head) = admin_head(admin, "POST", &more);
        assert_eq!(status, 401, "{more:?}: {head}");
        assert!(
            head.to_ascii_lowercase()
                .contains("www-authenticate: bearer"),
            "{head}"
        );
    }
    // The credential without the operator's header, as a form or a link
    // on another site could send it.
    let (status, head) = admin_head(admin, "POST", &bearer);
    assert_eq!(status, 403, "{head}");
    // A request a browser sent for another site's page.
    let cross = format!("{bearer}{header}origin: https://elsewhere.example\r\n");
    let (status, head) = admin_head(admin, "POST", &cross);
    assert_eq!(status, 403, "{head}");
    // None of them asked for a reload.
    let (status, report) = admin_http(admin, "GET", "/admin/reload-tls");
    assert_eq!(status, 200);
    assert!(report.contains("\"asked\":0"), "{report}");
    // Nor is the report given without the credential.
    let (status, head) = admin_head(admin, "GET", "");
    assert_eq!(status, 401, "{head}");
    // With both, it is taken.
    let (status, head) = admin_head(admin, "POST", &format!("{bearer}{header}"));
    assert_eq!(status, 202, "{head}");
    // What only reads stays open.
    assert_eq!(http(admin, "GET", "/healthz").0, 200);
    // zr-ctl without the token is refused, and says so by its own status.
    let (code, out, err) = ctl_bare(&["--addr", &admin.to_string(), "reload-tls"]);
    assert_eq!(code, 4, "{out}{err}");
    assert!(err.contains("credential"), "{err}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_server_whose_operators_path_has_no_credential_to_ask_for_does_not_start() {
    let issued = Issued::new(&["localhost"]);
    let ca = Ca::new();
    let tls = || TlsSettings::new(vec![issued.der()], issued.key_der());
    let runtime = runtime();
    let start = |tls: TlsSettings, admin: Protocol, token: bool, auth: bool| {
        let mut builder = Server::builder(&runtime)
            .listen(Protocol::Https, local())
            .listen_with_admin(admin, local())
            .tls(tls);
        if token {
            builder = builder.admin_token(AdminToken::new(TOKEN).unwrap());
        }
        if auth {
            builder = builder.configure(|cfg| cfg.client_auth = vec![(1, ClientAuth::Optional)]);
        }
        builder.start().map(Server::shutdown)
    };
    let config = |got: Result<(), ServerError>| matches!(got, Err(ServerError::Config(_)));
    // Neither a token nor admin roots.
    assert!(config(start(tls(), Protocol::Http, false, false)));
    assert!(config(start(tls(), Protocol::Https, false, false)));
    // Admin roots on a listener without TLS, where no certificate comes.
    let roots = || tls().with_admin_roots(vec![ca.der()]);
    assert!(config(start(roots(), Protocol::Http, false, false)));
    // The operator's listener among those of the public roots.
    let both = || roots().with_client_roots(vec![ca.der()]);
    assert!(config(start(both(), Protocol::Https, true, true)));
    // And with one or the other, it starts.
    assert!(start(tls(), Protocol::Http, true, false).is_ok());
    assert!(start(roots(), Protocol::Https, false, false).is_ok());
    // A token too short to be one is refused before.
    assert!(AdminToken::new("short").is_err());
    assert!(AdminToken::new("sixteen bytes, with spaces").is_err());
    assert!(format!("{:?}", AdminToken::new(TOKEN).unwrap()).contains(".."));
    assert!(!format!("{:?}", AdminToken::new(TOKEN).unwrap()).contains(TOKEN));
    runtime.shutdown();
}

/// A certificate authority of its own, for client certificates.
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

    /// A client's certificate and key, as PEM.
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

/// What the operator's path over TLS at `addr` answers a `POST` with the
/// operator's header and no token, from a client that trusts `server` and
/// presents `identity`, if it has one; `None` if the handshake failed.
fn admin_tls(
    addr: SocketAddr,
    server: &CertificateDer<'static>,
    identity: Option<&Issued>,
) -> Option<u16> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(server.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let mut config = match identity {
        Some(issued) => builder
            .with_client_auth_cert(vec![issued.der()], issued.key_der())
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from("localhost").unwrap();
    let conn = ClientConnection::new(Arc::new(config), name).unwrap();
    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut stream = StreamOwned::new(conn, tcp);
    stream
        .write_all(
            b"POST /admin/reload-tls HTTP/1.1\r\nhost: localhost\r\nx-zr-admin: 1\r\n\
              content-length: 0\r\nconnection: close\r\n\r\n",
        )
        .ok()?;
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    let answer = String::from_utf8_lossy(&answer);
    answer.split(' ').nth(1)?.parse().ok()
}

#[test]
fn a_client_certificate_of_the_admin_roots_is_a_credential_and_one_of_the_public_roots_is_not() {
    let files = Folder::new("roots");
    let issued = Issued::new(&["localhost"]);
    let (operators, public) = (Ca::new(), Ca::new());
    let tls = TlsSettings::new(vec![issued.der()], issued.key_der())
        .with_client_roots(vec![public.der()])
        .with_admin_roots(vec![operators.der()]);
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Required)
        .listen_with_admin(Protocol::Https, local())
        .tls(tls)
        .start()
        .unwrap();
    let (open, admin) = (server.addrs()[0].1, server.addrs()[1].1);
    let operator = operators.client("ops.clients.test");
    let alice = public.client("alice.clients.test");
    assert_eq!(admin_tls(admin, &issued.der(), Some(&operator)), Some(202));
    // A certificate of the public roots is not the operator's.
    assert_ne!(admin_tls(admin, &issued.der(), Some(&alice)), Some(202));
    // Nor is none.
    assert_eq!(admin_tls(admin, &issued.der(), None), Some(401));
    // Where the public roots are asked, the operator's certificate is not
    // one of theirs: its handshake is refused.
    assert_eq!(admin_tls(open, &issued.der(), Some(&operator)), None);

    // zr-ctl presents it.
    files.write("server.crt", &issued.cert);
    files.write("ops.crt", &operator.cert);
    files.write("ops.k", &operator.key);
    files.write("alice.crt", &alice.cert);
    files.write("alice.k", &alice.key);
    let path = |name: &str| files.path(name).to_str().unwrap().to_string();
    let at = admin.to_string();
    let with = |cert: &str, key: &str| {
        ctl_bare(&[
            "--addr",
            &at,
            "--tls",
            "--roots",
            &path("server.crt"),
            "--server-name",
            "localhost",
            "--cert",
            &path(cert),
            "--key",
            &path(key),
            "reload-tls",
        ])
    };
    let (code, out, err) = with("ops.crt", "ops.k");
    assert_eq!((code, err.as_str()), (0, ""), "{out}");
    let (code, out, err) = with("alice.crt", "alice.k");
    assert_ne!(code, 0, "{out}{err}");
    server.shutdown();
    runtime.shutdown();
}

#[cfg(unix)]
#[test]
fn stopping_a_server_waits_on_a_reload_stuck_on_a_file_no_longer_than_its_grace() {
    let files = Folder::new("stop");
    let a = Issued::new(&["localhost"]);
    files.issue("", &a);
    let tls = TlsSettings::from_pem_files(files.path("cert.pem"), files.path("key.pem")).unwrap();
    let runtime = runtime();
    let grace = Duration::from_millis(500);
    let server = Server::builder(&runtime)
        .configure(|config| {
            config.shutdown_grace = grace;
            config.linger = grace;
        })
        .listen(Protocol::Https, local())
        .listen_with_admin(Protocol::Http, local())
        .tls(tls)
        .admin_token(AdminToken::new(TOKEN).unwrap())
        .start()
        .unwrap();
    let admin = server.addrs()[1].1;
    // The certificate's file becomes a pipe nobody writes to.
    let cert = files.path("cert.pem");
    std::fs::remove_file(&cert).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&cert)
        .status()
        .unwrap();
    assert!(made.success());
    let (status, _) = admin_http(admin, "POST", "/admin/reload-tls");
    assert_eq!(status, 202);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (_, report) = admin_http(admin, "GET", "/admin/reload-tls");
        if report.contains("\"begun\":1") {
            break;
        }
        assert!(Instant::now() < deadline, "{report}");
        std::thread::sleep(Duration::from_millis(5));
    }
    let (stopped, gone) = std::sync::mpsc::channel();
    let began = Instant::now();
    std::thread::spawn(move || {
        server.shutdown();
        let _ = stopped.send(());
    });
    let waited = gone.recv_timeout(grace + Duration::from_secs(12));
    let took = began.elapsed();
    // Whatever happened, the reader is let go.
    write_pipe(&cert, &a.cert);
    assert!(waited.is_ok(), "the server had not stopped after {took:?}");
    assert!(took < grace + Duration::from_secs(10), "{took:?}");
    runtime.shutdown();
}

#[test]
fn a_reload_with_the_same_bytes_at_new_paths_reads_the_new_paths_from_then_on() {
    let (old, new) = (Folder::new("old-paths"), Folder::new("new-paths"));
    let (a, b) = (Issued::new(&["localhost"]), Issued::new(&["localhost"]));
    old.issue("", &a);
    new.issue("", &a);
    let tls = TlsSettings::from_pem_files(old.path("cert.pem"), old.path("key.pem")).unwrap();
    let runtime = runtime();
    let (server, https, _) = server(&runtime, tls);
    let moved = TlsSettings::from_pem_files(new.path("cert.pem"), new.path("key.pem")).unwrap();
    // The same certificate: nothing changes in what is served.
    assert!(!server.reload_tls(moved).unwrap());
    assert_eq!(presented(https, "localhost"), a.der());
    // A reload of the files reads the new ones.
    new.issue("", &b);
    assert!(server.reload_tls_files().unwrap());
    assert_eq!(presented(https, "localhost"), b.der());
    // And no longer the old.
    old.write("cert.pem", "not a certificate\n");
    assert!(!server.reload_tls_files().unwrap());
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_file_gone_at_a_reload_is_refused_by_its_name_and_the_server_keeps_serving() {
    let files = Folder::new("gone");
    let (a, b) = (Issued::new(&["localhost"]), Issued::new(&["localhost"]));
    files.issue("", &a);
    let tls = TlsSettings::from_pem_files(files.path("cert.pem"), files.path("key.pem")).unwrap();
    let runtime = runtime();
    let (server, https, admin) = server(&runtime, tls);
    std::fs::remove_file(files.path("key.pem")).unwrap();
    files.write("cert.pem", &b.cert);
    let (code, out, _) = ctl(&["--addr", &admin.to_string(), "reload-tls"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("key.pem"), "{out}");
    assert_eq!(presented(https, "localhost"), a.der());
    let got = server.reload_tls_files();
    assert!(
        matches!(&got, Err(e) if e.to_string().contains("key.pem")),
        "{got:?}"
    );
    assert_eq!(presented(https, "localhost"), a.der());
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn reloads_from_many_threads_at_once_leave_what_is_served_and_what_is_held_the_same() {
    const THREADS: usize = 6;
    const ROUNDS: usize = 20;
    let issued: Vec<Issued> = (0..THREADS).map(|_| Issued::new(&["localhost"])).collect();
    let settings = |i: usize| TlsSettings::new(vec![issued[i].der()], issued[i].key_der());
    let runtime = runtime();
    let (server, https, admin) = server(&runtime, settings(0));
    for round in 0..ROUNDS {
        std::thread::scope(|scope| {
            for i in 0..THREADS {
                let (server, settings) = (&server, settings(i));
                scope.spawn(move || {
                    server.reload_tls(settings).unwrap();
                });
            }
            // The operator's path asks at the same time.
            scope.spawn(|| assert_eq!(admin_http(admin, "POST", "/admin/reload-tls").0, 202));
        });
        // What a new handshake is given is what the server holds as in use:
        // a reload to it changes nothing, and one to another does.
        let served = presented(https, "localhost");
        let at = issued.iter().position(|i| i.der() == served).unwrap();
        assert!(!server.reload_tls(settings(at)).unwrap(), "round {round}");
        let other = (at + 1) % THREADS;
        assert!(server.reload_tls(settings(other)).unwrap(), "round {round}");
        assert_eq!(presented(https, "localhost"), issued[other].der());
    }
    server.shutdown();
    runtime.shutdown();
}

#[cfg(unix)]
fn admin_post_json(addr: SocketAddr, path: &str, body: &str) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        tcp,
        "POST {path} HTTP/1.1\r\nhost: localhost\r\n\
         authorization: Bearer {TOKEN}\r\nx-zr-admin: 1\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    tcp.read_to_string(&mut answer).unwrap();
    let (head, resp_body) = answer.split_once("\r\n\r\n").unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, resp_body.to_string())
}

#[cfg(unix)]
#[test]
fn reload_tls_rejects_non_regular_crl_files_without_blocking_later_admin_jobs() {
    let files = Folder::new("crl-regular");
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let node_key = rcgen::KeyPair::generate().unwrap();
    let mut node_params = rcgen::CertificateParams::new(vec!["n0.zr.test".to_string()]).unwrap();
    node_params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let node_cert = node_params.signed_by(&node_key, &ca_cert, &ca_key).unwrap();
    let peer_tls = zero_rs_server::PeerTls::with_suffix(
        0,
        "zr.test",
        vec![ca_cert.der().clone()],
        TlsSettings::new(
            vec![node_cert.der().clone()],
            PrivateKeyDer::Pkcs8(node_key.serialize_der().into()),
        ),
    )
    .unwrap();
    let listener = std::net::TcpListener::bind(local()).unwrap();
    let _links = zero_rs_server::TlsLinks::listen(
        listener,
        peer_tls.clone(),
        zr_runtime::LinkConfig::default(),
    )
    .unwrap();

    let a = Issued::new(&["localhost"]);
    files.issue("", &a);
    let tls = TlsSettings::from_pem_files(files.path("cert.pem"), files.path("key.pem")).unwrap();
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .configure(|config| config.edges = 1)
        .listen(Protocol::Https, local())
        .listen_with_admin(Protocol::Http, local())
        .tls(tls)
        .peer_tls(peer_tls)
        .admin_token(AdminToken::new(TOKEN).unwrap())
        .start()
        .unwrap();
    let admin = server.addrs()[1].1;

    let client_fifo = files.path("client.crl.fifo");
    let peer_fifo = files.path("peer.crl.fifo");
    let crl_dir = files.path("crl.dir");
    std::fs::create_dir_all(&crl_dir).unwrap();
    for fifo in [&client_fifo, &peer_fifo] {
        let made = std::process::Command::new("mkfifo")
            .arg(fifo)
            .status()
            .unwrap();
        assert!(made.success());
    }

    let cases = [
        (
            format!("/admin/reload-tls?client-crls={}", client_fifo.display()),
            "client.crl.fifo",
        ),
        (
            format!("/admin/reload-tls?peer-crls={}", peer_fifo.display()),
            "peer.crl.fifo",
        ),
        (
            format!("/admin/reload-tls?client-crls={}", crl_dir.display()),
            "crl.dir",
        ),
    ];
    for (idx, (path, name)) in cases.iter().enumerate() {
        let number = (idx + 1) as u64;
        let (status, body) = admin_http(admin, "POST", path);
        assert_eq!(status, 202, "{path}: {body}");
        wait_done(admin, number);
        let (_, report) = admin_http(admin, "GET", "/admin/reload-tls");
        assert!(report.contains("\"result\":\"refused\""), "{report}");
        assert!(
            report.contains(name) && report.contains("not a regular file"),
            "{report}"
        );
    }

    // A token revocation submitted right after completes promptly.
    let (status, body) = admin_post_json(
        admin,
        "/admin/revoke-token",
        "{\"id\":\"00000000000000000000000000000001\",\"until_ns\":9999999999999999999}",
    );
    assert_eq!(status, 202, "{body}");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, report) = admin_http(admin, "GET", "/admin/revoke-token?id=1");
        if !report.contains("\"result\":\"pending\"") {
            break;
        }
        assert!(Instant::now() < deadline, "{report}");
        std::thread::sleep(Duration::from_millis(5));
    }

    server.shutdown();
    runtime.shutdown();
}

#[cfg(unix)]
#[test]
fn in_process_reload_tls_does_not_block_while_file_reload_waits_on_fifo() {
    let files = Folder::new("nonblocking-now");
    let (a, b) = (Issued::new(&["localhost"]), Issued::new(&["localhost"]));
    files.issue("", &a);
    let tls = TlsSettings::from_pem_files(files.path("cert.pem"), files.path("key.pem")).unwrap();
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .configure(|config| config.edges = 1)
        .listen(Protocol::Https, local())
        .listen_with_admin(Protocol::Http, local())
        .tls(tls)
        .admin_token(AdminToken::new(TOKEN).unwrap())
        .start()
        .unwrap();
    let (https, admin) = (server.addrs()[0].1, server.addrs()[1].1);

    let cert = files.path("cert.pem");
    std::fs::remove_file(&cert).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&cert)
        .status()
        .unwrap();
    assert!(made.success());

    let (status, body) = admin_http(admin, "POST", "/admin/reload-tls");
    assert_eq!((status, body.as_str()), (202, "{\"reload\":1}"));
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let (_, report) = admin_http(admin, "GET", "/admin/reload-tls");
        if report.contains("\"begun\":1") {
            break;
        }
        assert!(Instant::now() < deadline, "{report}");
        std::thread::sleep(Duration::from_millis(5));
    }

    // In-process reload_tls must complete promptly without blocking on the FIFO read.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let in_mem = TlsSettings::new(vec![b.der()], b.key_der());
    let server_ref = &server;
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let res = server_ref.reload_tls(in_mem);
            let _ = done_tx.send(res);
        });
        let res = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("in-process reload_tls blocked behind file reload FIFO");
        assert!(res.unwrap(), "expected certificate change");
        assert_eq!(presented(https, "localhost"), b.der());
        write_pipe(&cert, &a.cert);
    });

    wait_done(admin, 1);
    assert_eq!(presented(https, "localhost"), b.der());
    std::fs::remove_file(&cert).unwrap();
    server.shutdown();
    runtime.shutdown();
}
