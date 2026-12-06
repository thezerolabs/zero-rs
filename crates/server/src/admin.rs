//! What an operator can change in a running server: its certificates, by a
//! call on [`Server`](crate::Server) or through the operator's path,
//! `/admin/reload-tls`, which a server serves only on the listeners named in
//! [`ServerConfig::admin_listeners`](crate::ServerConfig::admin_listeners).
//!
//! A reload reads, parses and checks on the thread that asks for it, never
//! on an edge thread. The path's binding runs on an edge thread, so it only
//! hands the reload to the server's admin thread, `zr-admin`, and answers
//! at once with the reload's number; a `GET` of the same path says which
//! reload was done last and how it went.

use std::fmt::Write as _;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use zr_gateway::{ConnInfo, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_transport::{CertTable, ClientCerts, ServerCerts};
use zr_web::error::{error_response, json_string};

use crate::config::TlsSettings;
use crate::error::ServerError;
use crate::peer::{PeerState, PeerTls};

/// The operator's path that reloads the certificates from their files.
pub(crate) const RELOAD_TLS: &str = "/admin/reload-tls";

/// The paths the operator's binding answers, each with what it asks for.
/// Another job is another line here and another arm in [`Admin::run`].
const PATHS: &[(&str, Job)] = &[(RELOAD_TLS, Job::ReloadTls)];

/// What the operator's path can ask the admin thread for.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Job {
    /// Read the certificates' files again, and swap in what they hold.
    ReloadTls,
}

/// The certificates of a running server that can be reloaded, and what is
/// in use now.
pub(crate) struct Certificates {
    /// What the handshakes of HTTPS, HTTP/3, SMTPS and STARTTLS choose
    /// their certificate from; `None` when the server has no certificate.
    public: Option<Arc<ServerCerts>>,
    /// What the listeners that ask for a client certificate check it
    /// against; `None` when none asks.
    clients: Option<Arc<ClientCerts>>,
    /// What is in use now. Held while a reload reads, checks and swaps, so
    /// reloads take turns; the edges never take it.
    now: Mutex<Now>,
}

/// The settings in use now, as last given or read.
struct Now {
    tls: Option<TlsSettings>,
    peer: Option<PeerTls>,
}

/// What a reload built and checked, to be swapped in together once every
/// part is.
#[derive(Default)]
struct Built {
    /// The new settings, when they differ from those in use.
    tls: Option<TlsSettings>,
    /// Their table, when their certificates differ.
    table: Option<CertTable>,
    /// Their client roots, when they differ and a listener asks for a
    /// client certificate.
    clients: Option<ClientCerts>,
    /// The links' new TLS, when it differs.
    peer: Option<Arc<PeerState>>,
}

impl Certificates {
    pub(crate) fn new(
        public: Option<Arc<ServerCerts>>,
        clients: Option<Arc<ClientCerts>>,
        tls: Option<TlsSettings>,
        peer: Option<PeerTls>,
    ) -> Certificates {
        Certificates {
            public,
            clients,
            now: Mutex::new(Now { tls, peer }),
        }
    }

    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Swaps in the certificates and client roots of `tls`, if they differ
    /// from those in use. See [`Server::reload_tls`](crate::Server::reload_tls).
    pub(crate) fn reload_tls(&self, tls: TlsSettings) -> Result<bool, ServerError> {
        let mut now = self.now();
        let built = self.build_public(&now, tls)?;
        Ok(self.swap(&mut now, built))
    }

    /// Swaps in what the peer settings `peer` set up connections with, if
    /// it differs from what is in use. See
    /// [`Server::reload_peer_tls`](crate::Server::reload_peer_tls).
    pub(crate) fn reload_peer(&self, peer: PeerTls) -> Result<bool, ServerError> {
        let mut now = self.now();
        let Some(current) = &now.peer else {
            return Err(ServerError::Config(
                "the server was started without the links' TLS, so it has none to reload: \
                 give it with peer_tls()"
                    .into(),
            ));
        };
        let built = Built {
            peer: current.taken_from(&peer)?,
            ..Built::default()
        };
        Ok(self.swap(&mut now, built))
    }

    /// Reads again every file the settings in use were read from, and swaps
    /// in what they hold: all of it, or nothing if one part fails. See
    /// [`Server::reload_tls_files`](crate::Server::reload_tls_files).
    pub(crate) fn reload_files(&self) -> Result<bool, ServerError> {
        let mut now = self.now();
        let mut built = match &now.tls {
            Some(tls) if tls.has_files() => {
                let again = tls.read_again()?;
                self.build_public(&now, again)?
            }
            _ => Built::default(),
        };
        if let Some(peer) = &now.peer {
            built.peer = peer.read_again()?;
        }
        Ok(self.swap(&mut now, built))
    }

    /// The table and client roots of `tls`, built and checked, with `tls`
    /// itself; nothing if it holds what is in use.
    fn build_public(&self, now: &Now, tls: TlsSettings) -> Result<Built, ServerError> {
        let Some(current) = &now.tls else {
            return Err(ServerError::Config(
                "the server was started without a certificate, so it has none to reload: \
                 give it one with tls()"
                    .into(),
            ));
        };
        let same_certificates = current.same_certificates(&tls);
        let same_clients = current.same_client_roots(&tls);
        if same_certificates && same_clients {
            return Ok(Built::default());
        }
        let table = match same_certificates {
            true => None,
            false => Some(tls.table()?),
        };
        let clients = match (same_clients, &self.clients) {
            (false, Some(_)) => Some(tls.client_certs()?),
            _ => None,
        };
        Ok(Built {
            tls: Some(tls),
            table,
            clients,
            peer: None,
        })
    }

    /// Swaps in what was built, and says whether anything was.
    fn swap(&self, now: &mut Now, built: Built) -> bool {
        let changed = built.tls.is_some() || built.peer.is_some();
        if let (Some(table), Some(certs)) = (built.table, &self.public) {
            certs.replace(table);
        }
        if let (Some(clients), Some(in_use)) = (built.clients, &self.clients) {
            in_use.replace(clients);
        }
        if let Some(tls) = built.tls {
            now.tls = Some(tls);
        }
        if let (Some(state), Some(peer)) = (built.peer, &now.peer) {
            peer.install(state);
        }
        changed
    }
}

/// The operator's jobs, between the path's binding, which asks, and the
/// admin thread, which does them.
pub(crate) struct Admin {
    certificates: Arc<Certificates>,
    queue: Mutex<Queue>,
    wake: Condvar,
}

/// The reloads asked for and done.
#[derive(Debug, Default)]
struct Queue {
    /// The number of the last reload asked for; the first is 1.
    asked: u64,
    /// The number of the last reload the admin thread began.
    begun: u64,
    /// The number of the last reload done.
    done: u64,
    /// How the last reload done went.
    last: Option<Outcome>,
    /// Set when the server stops.
    stop: bool,
}

/// How a reload went.
#[derive(Clone, Debug)]
enum Outcome {
    Reloaded,
    Unchanged,
    Refused(String),
}

impl Admin {
    pub(crate) fn new(certificates: Arc<Certificates>) -> Admin {
        Admin {
            certificates,
            queue: Mutex::new(Queue::default()),
            wake: Condvar::new(),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks for a reload and returns its number. Requests that come before
    /// the admin thread begins one are done by that one.
    fn ask(&self, job: Job) -> u64 {
        let Job::ReloadTls = job;
        let mut queue = self.queue();
        // A reload asked for but not begun reads the files after this
        // request came, so this request shares it. Once begun, it may have
        // read them already, so a request then asks for the next one.
        if queue.asked == queue.begun {
            queue.asked += 1;
        }
        let number = queue.asked;
        drop(queue);
        self.wake.notify_one();
        number
    }

    /// The admin thread's work: each reload asked for, one at a time,
    /// until the server stops.
    pub(crate) fn run(&self) {
        loop {
            let number = {
                let mut queue = self.queue();
                while !queue.stop && queue.asked == queue.begun {
                    queue = self
                        .wake
                        .wait(queue)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                if queue.stop {
                    return;
                }
                queue.begun = queue.asked;
                queue.asked
            };
            let outcome = match self.certificates.reload_files() {
                Ok(true) => Outcome::Reloaded,
                Ok(false) => Outcome::Unchanged,
                Err(e) => Outcome::Refused(e.to_string()),
            };
            let mut queue = self.queue();
            queue.done = number;
            queue.last = Some(outcome);
        }
    }

    /// Stops the admin thread once the reload it is doing, if any, is done.
    pub(crate) fn stop(&self) {
        self.queue().stop = true;
        self.wake.notify_all();
    }

    /// What `GET` on the path says.
    fn report(&self) -> String {
        let queue = self.queue();
        let (result, detail) = match &queue.last {
            None => ("none", ""),
            Some(Outcome::Reloaded) => ("reloaded", ""),
            Some(Outcome::Unchanged) => ("unchanged", ""),
            Some(Outcome::Refused(why)) => ("refused", why.as_str()),
        };
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"asked\":{},\"begun\":{},\"done\":{},\"result\":\"{result}\",\"detail\":",
            queue.asked, queue.begun, queue.done
        );
        json_string(&mut out, detail);
        out.push('}');
        out
    }
}

/// The operator's path, `/admin/reload-tls`.
pub(crate) struct AdminBinding {
    admin: Arc<Admin>,
}

impl AdminBinding {
    pub(crate) fn new(admin: Arc<Admin>) -> AdminBinding {
        AdminBinding { admin }
    }
}

fn job(head: &HttpRequest) -> Option<Job> {
    let path = head.path_str();
    PATHS
        .iter()
        .find(|(known, _)| *known == path)
        .map(|(_, job)| *job)
}

impl HttpBinding for AdminBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        job(head).is_some()
    }

    /// The path takes no body: a reload carries no key material, the server
    /// reads its own files.
    fn body_limit(&self, _head: &HttpRequest) -> Option<usize> {
        Some(0)
    }

    fn start(&self, request: HttpRequest, _conn: &ConnInfo) -> Step {
        let Some(job) = job(&request) else {
            return Step::Respond(error_response(404, "notfound", "no such resource"));
        };
        let answer = match request.method_str() {
            "POST" => {
                let number = self.admin.ask(job);
                HttpResponse::json(202, format!("{{\"reload\":{number}}}"))
            }
            "GET" | "HEAD" => HttpResponse::json(200, self.admin.report()),
            _ => error_response(
                405,
                "methodnotallowed",
                "use POST to ask for a reload, GET to see how the last one went",
            )
            .header("allow", "GET, HEAD, POST"),
        };
        Step::Respond(answer.header("cache-control", "no-store"))
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        Step::Respond(HttpResponse::json(
            500,
            "{\"error\":\"internal\",\"detail\":\"\"}",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::time::Duration;

    use zr_gateway::VerifiedName;
    use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use zr_transport::rustls;

    use crate::{ClientAuth, Protocol, Server, TlsSettings};

    type Pair = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);
    type Ca = (rcgen::Certificate, rcgen::KeyPair);

    /// A certificate for `names` that `ca` signs, and its key.
    fn issue(ca: &Ca, names: &[&str]) -> Pair {
        issue_with(ca, names, |_| {})
    }

    /// A certificate as [`issue`] makes, with the settings `change` makes.
    fn issue_with(
        ca: &Ca,
        names: &[&str],
        change: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> Pair {
        let key = rcgen::KeyPair::generate().unwrap();
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        change(&mut params);
        let cert = params.signed_by(&key, &ca.0, &ca.1).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        (vec![cert.der().clone()], key)
    }

    /// A certificate authority of its own.
    fn authority() -> Ca {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        (params.self_signed(&key).unwrap(), key)
    }

    /// A revocation list of `ca` that names the certificates with these
    /// serial numbers.
    fn crl(
        ca: &Ca,
        serials: &[u8],
    ) -> zr_transport::pki_types::CertificateRevocationListDer<'static> {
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
        params.signed_by(&ca.0, &ca.1).unwrap().der().clone()
    }

    /// A runtime for a server, in memory.
    fn runtime() -> zr_runtime::Runtime<zr_testkit::Ledger> {
        zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap()
    }

    /// The TLS of a client that trusts `ca` and presents `identity`, if it
    /// has one, offering the protocols `alpn`.
    fn client_tls(
        ca: &CertificateDer<'static>,
        identity: Option<Pair>,
        alpn: &[&[u8]],
    ) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(config)
    }

    /// Reads an SMTP reply, all its lines, and returns its code.
    fn smtp_reply(reader: &mut impl BufRead) -> u16 {
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.len() >= 4, "short reply {line:?}");
            if line.as_bytes()[3] == b' ' {
                return line[..3].parse().unwrap();
            }
        }
    }

    /// A TLS connection that trusts `ca` and presents `identity`, if it
    /// has one.
    fn connect(
        addr: std::net::SocketAddr,
        ca: &CertificateDer<'static>,
        identity: Option<Pair>,
    ) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let name = ServerName::try_from("localhost").unwrap();
        let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        rustls::StreamOwned::new(conn, tcp)
    }

    /// Asks for `/healthz` on the connection, and checks that it is served.
    fn healthz(stream: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>) {
        stream
            .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        let mut length = 0;
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        reader.read_exact(&mut vec![0; length]).unwrap();
    }

    #[test]
    fn a_clients_name_is_kept_in_its_connections_gateway_state_and_its_certificate_checked_once() {
        const REQUESTS: u64 = 200;
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = (params.self_signed(&key).unwrap(), key);
        let root = ca.0.der().clone();
        let (chain, own) = issue(&ca, &["localhost"]);
        let runtime = zr_runtime::Runtime::builder(zr_testkit::Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let local = "127.0.0.1:0".parse().unwrap();
        let server = Server::builder(&runtime)
            .listen_with_client_auth(Protocol::Https, local, ClientAuth::Optional)
            .tls(TlsSettings::new(chain, own).with_client_roots(vec![root.clone()]))
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Https).unwrap();
        let clients = server.certificates().clients.clone().unwrap();
        let names = || server.faults().names.lock().unwrap().clone();

        let alice = issue(&ca, &["alice.clients.test"]);
        let mut stream = connect(addr, &root, Some(alice));
        healthz(&mut stream);
        let alice = Some(VerifiedName::Dns("alice.clients.test".into()));
        assert_eq!(names(), std::slice::from_ref(&alice));
        assert_eq!(clients.lookups(), 1);
        // What the connection carries reads neither the roots nor the name
        // from the certificate again.
        for _ in 1..REQUESTS {
            healthz(&mut stream);
        }
        assert_eq!(clients.lookups(), 1);
        assert_eq!(names().len(), 1);
        // A client with no certificate has no name, and nothing to check.
        healthz(&mut connect(addr, &root, None));
        assert_eq!(names(), [alice, None]);
        assert_eq!(clients.lookups(), 1);
        server.shutdown();
        runtime.shutdown();
    }

    #[test]
    fn a_clients_name_over_smtps_and_after_starttls_is_kept_as_over_https() {
        let ca = authority();
        let root = ca.0.der().clone();
        let (chain, own) = issue(&ca, &["localhost"]);
        let runtime = runtime();
        let local = "127.0.0.1:0".parse().unwrap();
        let server = Server::builder(&runtime)
            .listen_with_client_auth(Protocol::Smtps, local, ClientAuth::Optional)
            .listen_with_client_auth(Protocol::Smtp, local, ClientAuth::Optional)
            .tls(TlsSettings::new(chain, own).with_client_roots(vec![root.clone()]))
            .start()
            .unwrap();
        let names = || server.faults().names.lock().unwrap().clone();
        let name = ServerName::try_from("localhost").unwrap();

        // SMTPS: TLS from the first byte.
        let alice = issue(&ca, &["alice.clients.test"]);
        let tls = client_tls(&root, Some(alice), &[]);
        let conn = rustls::ClientConnection::new(tls, name.clone()).unwrap();
        let tcp = TcpStream::connect(server.addr(Protocol::Smtps).unwrap()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut smtps = BufReader::new(rustls::StreamOwned::new(conn, tcp));
        assert_eq!(smtp_reply(&mut smtps), 220);
        smtps.get_mut().write_all(b"EHLO client.test\r\n").unwrap();
        assert_eq!(smtp_reply(&mut smtps), 250);
        let alice = Some(VerifiedName::Dns("alice.clients.test".into()));
        assert_eq!(names(), std::slice::from_ref(&alice));

        // SMTP, turned into TLS by STARTTLS.
        let tcp = TcpStream::connect(server.addr(Protocol::Smtp).unwrap()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut plain = BufReader::new(tcp.try_clone().unwrap());
        let mut writer = tcp;
        assert_eq!(smtp_reply(&mut plain), 220);
        writer.write_all(b"EHLO client.test\r\n").unwrap();
        assert_eq!(smtp_reply(&mut plain), 250);
        writer.write_all(b"STARTTLS\r\n").unwrap();
        assert_eq!(smtp_reply(&mut plain), 220);
        assert!(plain.buffer().is_empty());
        let bob = issue(&ca, &["bob.clients.test"]);
        let conn = rustls::ClientConnection::new(client_tls(&root, Some(bob), &[]), name).unwrap();
        let mut smtp = BufReader::new(rustls::StreamOwned::new(conn, plain.into_inner()));
        smtp.get_mut().write_all(b"EHLO client.test\r\n").unwrap();
        assert_eq!(smtp_reply(&mut smtp), 250);
        let bob = Some(VerifiedName::Dns("bob.clients.test".into()));
        assert_eq!(names(), [alice, bob]);
        server.shutdown();
        runtime.shutdown();
    }

    #[test]
    fn a_clients_common_name_is_its_name_only_where_the_server_is_told_to_take_it() {
        let ca = authority();
        let root = ca.0.der().clone();
        let runtime = runtime();
        for take in [false, true] {
            let (chain, own) = issue(&ca, &["localhost"]);
            let local = "127.0.0.1:0".parse().unwrap();
            let server = Server::builder(&runtime)
                .listen_with_client_auth(Protocol::Https, local, ClientAuth::Required)
                .tls(TlsSettings::new(chain, own).with_client_roots(vec![root.clone()]))
                .configure(|cfg| cfg.client_common_name = take)
                .start()
                .unwrap();
            let addr = server.addr(Protocol::Https).unwrap();
            // No alternative name, and a common name.
            let bob = issue_with(&ca, &[], |params| {
                params.distinguished_name = rcgen::DistinguishedName::new();
                params
                    .distinguished_name
                    .push(rcgen::DnType::CommonName, "Bob");
            });
            healthz(&mut connect(addr, &root, Some(bob)));
            let expected = take.then(|| VerifiedName::CommonName("Bob".into()));
            let names = server.faults().names.lock().unwrap().clone();
            assert_eq!(names, [expected], "taken: {take}");
            server.shutdown();
        }
        runtime.shutdown();
    }

    #[test]
    fn a_reload_rechecks_each_open_certificate_once_and_what_connections_carry_never() {
        const REQUESTS: u64 = 100;
        let ca = authority();
        let root = ca.0.der().clone();
        let (chain, own) = issue(&ca, &["localhost"]);
        let settings = TlsSettings::new(chain, own).with_client_roots(vec![root.clone()]);
        let runtime = runtime();
        let local = "127.0.0.1:0".parse().unwrap();
        let server = Server::builder(&runtime)
            .listen_with_client_auth(Protocol::Https, local, ClientAuth::Optional)
            .tls(settings.clone())
            .configure(|cfg| cfg.edges = 1)
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Https).unwrap();
        let clients = server.certificates().clients.clone().unwrap();
        let serial = |n: u8| {
            move |params: &mut rcgen::CertificateParams| {
                params.serial_number = Some(rcgen::SerialNumber::from_slice(&[n]));
            }
        };
        let alice = issue_with(&ca, &["alice.clients.test"], serial(5));
        let bob = issue_with(&ca, &["bob.clients.test"], serial(6));
        let copy = |pair: &Pair| Some((pair.0.clone(), pair.1.clone_key()));
        // Alice twice, Bob once, and a client with no certificate.
        let mut open: Vec<_> = [copy(&alice), copy(&alice), copy(&bob), None]
            .into_iter()
            .map(|identity| connect(addr, &root, identity))
            .collect();
        for _ in 0..REQUESTS {
            for stream in &mut open {
                healthz(stream);
            }
        }
        assert_eq!(clients.rechecks(), 0);
        assert_eq!(clients.lookups(), 3);

        // Bob's certificate goes on the list: each certificate the open
        // connections gave is checked once, and Bob's connection closed.
        let listed = settings.with_client_crls(vec![crl(&ca, &[6])]);
        assert!(server.reload_tls(listed).unwrap());
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while clients.rechecks() < 2 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(clients.rechecks(), 2);
        let mut bob_open = open.remove(2);
        let mut line = String::new();
        let _ = bob_open.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n");
        let read = BufReader::new(&mut bob_open).read_line(&mut line);
        assert!(read.is_err() || line.is_empty(), "{line}");
        for _ in 0..REQUESTS {
            for stream in &mut open {
                healthz(stream);
            }
        }
        assert_eq!(clients.rechecks(), 2);
        assert_eq!(clients.lookups(), 3);
        server.shutdown();
        runtime.shutdown();
    }
}
