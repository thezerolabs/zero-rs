//! Reloading a running server's certificates from outside: `zr-ctl
//! reload-tls` and the operator's path it asks, `/admin/reload-tls`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use zero_rs_server::{Protocol, Server, ServerError, TlsSettings};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::insecure_client_config;
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zr_transport::rustls::{ClientConnection, StreamOwned};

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

/// Runs `zr-ctl` with `args`: its exit status, what it wrote out and what
/// it wrote as errors.
fn ctl(args: &[&str]) -> (i32, String, String) {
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
    let (status, report) = http(admin, "GET", "/admin/reload-tls");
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
    let (status, report) = http(admin, "GET", "/admin/reload-tls");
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
    let (status, body) = http(admin, "POST", "/admin/reload-tls");
    assert_eq!((status, body.as_str()), (202, "{\"reload\":1}"));
    let (status, _) = http(admin, "PUT", "/admin/reload-tls");
    assert_eq!(status, 405);
    let (status, _) = http_with(
        admin,
        "POST",
        "/admin/reload-tls",
        "content-length: 5\r\n\r\nhello",
    );
    assert!((400..500).contains(&status), "{status}");
    // Settings given whole are not read from files, so the reload changes
    // nothing.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (_, report) = http(admin, "GET", "/admin/reload-tls");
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

    let (status, body) = http(admin, "POST", "/admin/reload-tls");
    assert_eq!((status, body.as_str()), (202, "{\"reload\":1}"));
    // The one edge answers while the reload waits for its file.
    assert_eq!(http(admin, "GET", "/healthz").0, 200);
    // The admin thread has begun the reload, and waits.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let (_, report) = http(admin, "GET", "/admin/reload-tls");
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
    let (_, body) = http(admin, "POST", "/admin/reload-tls");
    assert_eq!(body, "{\"reload\":2}");
    let (_, body) = http(admin, "POST", "/admin/reload-tls");
    assert_eq!(body, "{\"reload\":2}");

    write_pipe(&cert, &b.cert);
    wait_done(admin, 1);
    let (_, report) = http(admin, "GET", "/admin/reload-tls");
    assert!(report.contains("\"result\":\"reloaded\""), "{report}");
    assert_eq!(presented(https, "localhost"), b.der());
    // The second reload reads the pipe again.
    write_pipe(&cert, &b.cert);
    wait_done(admin, 2);
    let (_, report) = http(admin, "GET", "/admin/reload-tls");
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
        let (_, report) = http(admin, "GET", "/admin/reload-tls");
        if report.contains(&format!("\"done\":{number}")) {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "{report}");
        std::thread::sleep(Duration::from_millis(5));
    }
}
