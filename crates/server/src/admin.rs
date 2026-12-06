//! What an operator can change in a running server: its certificates, by a
//! call on [`Server`](crate::Server) or through the operator's path,
//! `/admin/reload-tls`, which a server serves only on the listeners named in
//! [`ServerConfig::admin_listeners`](crate::ServerConfig::admin_listeners).
//!
//! A reload reads, parses and checks on the thread that asks for it, never
//! on an edge thread. The path's binding runs on an edge thread, so it only
//! hands the reload to the server's admin thread, `zr-admin`, and answers
//! at once with the reload's number; a `GET` of the same path says which
//! reload was done last and how it went. Every request there needs a
//! credential: the operator's token, or a client certificate of the admin
//! roots.
//!
//! A reload that replaces what client certificates are checked against
//! raises a count every edge reads once a turn, and wakes the edges: each
//! then checks again the certificates of the connections it holds on the
//! listeners that asked for one, and closes those no longer trusted.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use mio::Waker;
use zr_gateway::{ConnInfo, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_transport::{CertTable, ClientCerts, ServerCerts};
use zr_web::error::{error_response, json_string};

use crate::config::{AdminToken, TlsSettings};
use crate::error::ServerError;
use crate::peer::{LAST_UNTRUSTED, PeerState, PeerTls};

/// The operator's path that reloads the certificates from their files.
pub(crate) const RELOAD_TLS: &str = "/admin/reload-tls";

/// The header a request that changes something must carry: a form or a
/// link on a page in a browser cannot send it.
const OPERATOR_HEADER: &str = "x-zr-admin";

/// The query parameters of a `POST` that name new files for the lists.
const CLIENT_CRLS: &str = "client-crls";
const PEER_CRLS: &str = "peer-crls";

/// The most reloads that may wait for the admin thread with files of their
/// own; past it a request is answered `503`. Requests for the same files
/// as the last one waiting share it, so only an operator who names new
/// files again and again gets here.
const MOST_WAITING: usize = 16;

/// What the operator's path can ask the admin thread for: a reload of the
/// files, with new files for the revocation lists if the request names
/// them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Job {
    client_crls: Option<PathBuf>,
    peer_crls: Option<PathBuf>,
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
    /// What the HTTPS listeners of the operator's path check a client
    /// certificate against; `None` without admin roots.
    admin: Option<Arc<ClientCerts>>,
    /// What the links to the group set up connections with, shared with
    /// them; `None` when the server was given none.
    peer: Option<PeerTls>,
    /// How many times what client certificates are checked against has
    /// been replaced. Raised with `Release` once the new roots are in
    /// place; each edge reads it once a turn.
    trusted: AtomicU64,
    /// The wakers of the edges, to wake them once it is raised. Set once
    /// the edges' polls are made.
    wakers: OnceLock<Arc<[Arc<Waker>]>>,
    /// What is in use now. Held while a reload reads, checks and swaps, so
    /// reloads take turns; the edges never take it.
    now: Mutex<Now>,
    /// What was noted of the last connections closed because their
    /// client's certificate was no longer trusted, oldest first.
    untrusted: Mutex<VecDeque<String>>,
}

/// The settings in use now, as last given or read.
struct Now {
    tls: Option<TlsSettings>,
}

/// What a reload built and checked, to be swapped in together once every
/// part is.
#[derive(Default)]
struct Built {
    /// The new settings, which are in use from then on whether or not what
    /// they hold differs: the files they name are those read next.
    tls: Option<TlsSettings>,
    /// Whether they hold other certificates or roots than those in use.
    changed: bool,
    /// Their table, when their certificates differ.
    table: Option<CertTable>,
    /// Their client roots, when they differ and a listener asks for a
    /// client certificate.
    clients: Option<ClientCerts>,
    /// Their admin roots, when they differ and the server checks them.
    admin: Option<ClientCerts>,
    /// The links' new TLS, with whether it differs in what it holds.
    peer: Option<(Arc<PeerState>, bool)>,
}

impl Certificates {
    pub(crate) fn new(
        public: Option<Arc<ServerCerts>>,
        clients: Option<Arc<ClientCerts>>,
        admin: Option<Arc<ClientCerts>>,
        tls: Option<TlsSettings>,
        peer: Option<PeerTls>,
    ) -> Certificates {
        Certificates {
            public,
            clients,
            admin,
            peer,
            trusted: AtomicU64::new(0),
            wakers: OnceLock::new(),
            now: Mutex::new(Now { tls }),
            untrusted: Mutex::new(VecDeque::new()),
        }
    }

    /// Notes why an edge closed a connection after a reload: its client's
    /// certificate is no longer trusted. Only the last few are kept. An
    /// edge notes it only when it closes one, never for each request.
    pub(crate) fn note_untrusted(&self, line: String) {
        let mut last = self
            .untrusted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.len() == LAST_UNTRUSTED {
            last.pop_front();
        }
        last.push_back(line);
    }

    /// What was noted of the last connections closed because their
    /// client's certificate was no longer trusted, oldest first.
    pub(crate) fn last_untrusted(&self) -> Vec<String> {
        let last = self
            .untrusted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        last.iter().cloned().collect()
    }

    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the wakers of the edges, to wake once what client
    /// certificates are checked against is replaced.
    pub(crate) fn wake_edges(&self, wakers: Arc<[Arc<Waker>]>) {
        let _ = self.wakers.set(wakers);
    }

    /// How many times what client certificates are checked against has
    /// been replaced: one load, made by each edge once a turn.
    pub(crate) fn trusted(&self) -> u64 {
        self.trusted.load(Ordering::Acquire)
    }

    /// What the server's own certificate and the client lists say of when
    /// they end, for `/metrics`.
    pub(crate) fn public(&self) -> Option<&Arc<ServerCerts>> {
        self.public.as_ref()
    }

    pub(crate) fn clients(&self) -> Option<&Arc<ClientCerts>> {
        self.clients.as_ref()
    }

    pub(crate) fn peer(&self) -> Option<&PeerTls> {
        self.peer.as_ref()
    }

    /// Swaps in the certificates and client roots of `tls`, and takes the
    /// files it names as those to read again. Says whether what it holds
    /// differs from what was in use. See
    /// [`Server::reload_tls`](crate::Server::reload_tls).
    pub(crate) fn reload_tls(&self, tls: TlsSettings) -> Result<bool, ServerError> {
        let mut now = self.now();
        let built = self.build_public(&now, tls)?;
        Ok(self.swap(&mut now, built))
    }

    /// Swaps in what the peer settings `peer` set up connections with. See
    /// [`Server::reload_peer_tls`](crate::Server::reload_peer_tls).
    pub(crate) fn reload_peer(&self, peer: PeerTls) -> Result<bool, ServerError> {
        let mut now = self.now();
        let current = self.linked_peer()?;
        let built = Built {
            peer: Some(current.taken_from(&peer)?),
            ..Built::default()
        };
        Ok(self.swap(&mut now, built))
    }

    /// The links' TLS the server was given, if links were made with it or
    /// a clone of it: a reload through any other would change nothing the
    /// links do.
    fn linked_peer(&self) -> Result<&PeerTls, ServerError> {
        let Some(peer) = &self.peer else {
            return Err(ServerError::Config(
                "the server was started without the links' TLS, so it has none to reload: \
                 give it with peer_tls()"
                    .into(),
            ));
        };
        if !peer.is_linked() {
            return Err(ServerError::Config(
                "no links were made with the links' TLS given to peer_tls(), so a reload \
                 through it would change nothing: give the server the PeerTls the links \
                 were made with, or a clone of it"
                    .into(),
            ));
        }
        Ok(peer)
    }

    /// Reads again every file the settings in use were read from, with the
    /// client lists read from `client_crls` and the links' lists from
    /// `peer_crls` instead where they are given, and swaps in what they
    /// hold: all of it, or nothing if one part fails. See
    /// [`Server::reload_tls_files`](crate::Server::reload_tls_files).
    pub(crate) fn reload_files(
        &self,
        client_crls: Option<&Path>,
        peer_crls: Option<&Path>,
    ) -> Result<bool, ServerError> {
        let mut now = self.now();
        let mut built = match (&now.tls, client_crls) {
            (Some(tls), _) => {
                let mut tls = tls.clone();
                if let Some(crls) = client_crls {
                    tls.set_client_crls_file(crls)?;
                }
                if tls.has_files() {
                    let again = tls.read_again()?;
                    self.build_public(&now, again)?
                } else {
                    Built::default()
                }
            }
            (None, Some(_)) => {
                return Err(ServerError::Config(
                    "the server was started without a certificate, so it has no client \
                     revocation lists to read"
                        .into(),
                ));
            }
            (None, None) => Built::default(),
        };
        match (&self.peer, peer_crls) {
            (Some(_), _) => built.peer = self.linked_peer()?.read_again(peer_crls)?,
            (None, Some(_)) => {
                return Err(ServerError::Config(
                    "the server was started without the links' TLS, so it has no revocation \
                     lists of theirs to read: give it with peer_tls()"
                        .into(),
                ));
            }
            (None, None) => {}
        }
        Ok(self.swap(&mut now, built))
    }

    /// The table and roots of `tls`, built and checked where they differ
    /// from those in use, with `tls` itself.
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
        let same_admin = current.same_admin_roots(&tls);
        let table = match same_certificates {
            true => None,
            false => Some(tls.table()?),
        };
        let clients = match (same_clients, &self.clients) {
            (false, Some(_)) => Some(tls.client_certs()?),
            _ => None,
        };
        let admin = match (same_admin, &self.admin) {
            (false, Some(_)) => Some(tls.admin_certs()?.ok_or_else(|| {
                ServerError::Config(
                    "the operator's listeners check client certificates against the admin \
                     roots, and the new settings have none: give them with_admin_roots()"
                        .into(),
                )
            })?),
            _ => None,
        };
        Ok(Built {
            changed: !(same_certificates && same_clients && same_admin),
            tls: Some(tls),
            table,
            clients,
            admin,
            peer: None,
        })
    }

    /// Swaps in what was built, and says whether anything in it differs
    /// from what was in use.
    fn swap(&self, now: &mut Now, built: Built) -> bool {
        let mut changed = built.changed;
        let mut trust = false;
        if let (Some(table), Some(certs)) = (built.table, &self.public) {
            certs.replace(table);
        }
        if let (Some(clients), Some(in_use)) = (built.clients, &self.clients) {
            in_use.replace(clients);
            trust = true;
        }
        if let (Some(admin), Some(in_use)) = (built.admin, &self.admin) {
            in_use.replace(admin);
            trust = true;
        }
        if let Some(tls) = built.tls {
            now.tls = Some(tls);
        }
        if let (Some((state, differs)), Some(peer)) = (built.peer, &self.peer) {
            peer.install(state);
            changed |= differs;
        }
        if trust {
            // Once the new roots are in place: an edge that sees the new
            // count checks against them.
            self.trusted.fetch_add(1, Ordering::Release);
            for waker in self.wakers.get().into_iter().flat_map(|all| all.iter()) {
                let _ = waker.wake();
            }
        }
        changed
    }
}

/// The operator's jobs, between the path's binding, which asks, and the
/// admin thread, which does them.
pub(crate) struct Admin {
    certificates: Arc<Certificates>,
    queue: Mutex<Queue>,
    /// Woken when a job is asked for, or the server stops.
    wake: Condvar,
    /// Woken when the admin thread ends.
    gone: Condvar,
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
    /// The reloads asked for and not begun, in order, each with its number.
    waiting: VecDeque<(u64, Job)>,
    /// How the last reload done went.
    last: Option<Outcome>,
    /// Set when the server stops.
    stop: bool,
    /// Set when the admin thread has ended.
    exited: bool,
}

/// How a reload went.
#[derive(Clone, Debug)]
enum Outcome {
    Reloaded,
    Unchanged,
    Refused(String),
}

/// Marks the admin thread ended when it is dropped, however the thread
/// ends.
struct Exit<'a>(&'a Admin);

impl Drop for Exit<'_> {
    fn drop(&mut self) {
        self.0.queue().exited = true;
        self.0.gone.notify_all();
    }
}

impl Admin {
    pub(crate) fn new(certificates: Arc<Certificates>) -> Admin {
        Admin {
            certificates,
            queue: Mutex::new(Queue::default()),
            wake: Condvar::new(),
            gone: Condvar::new(),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Asks for a reload and returns its number; `None` if too many wait.
    /// A request for the same files as the last reload waiting shares it:
    /// that reload reads the files after the request came.
    fn ask(&self, job: Job) -> Option<u64> {
        let mut queue = self.queue();
        if let Some((number, waiting)) = queue.waiting.back()
            && *waiting == job
        {
            return Some(*number);
        }
        if queue.waiting.len() >= MOST_WAITING {
            return None;
        }
        queue.asked += 1;
        let number = queue.asked;
        queue.waiting.push_back((number, job));
        drop(queue);
        self.wake.notify_all();
        Some(number)
    }

    /// The admin thread's work: each reload asked for, one at a time,
    /// until the server stops.
    pub(crate) fn run(&self) {
        let _exit = Exit(self);
        loop {
            let (number, job) = {
                let mut queue = self.queue();
                while !queue.stop && queue.waiting.is_empty() {
                    queue = self
                        .wake
                        .wait(queue)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                let Some((number, job)) = queue.waiting.pop_front().filter(|_| !queue.stop) else {
                    return;
                };
                queue.begun = number;
                (number, job)
            };
            let outcome = match self
                .certificates
                .reload_files(job.client_crls.as_deref(), job.peer_crls.as_deref())
            {
                Ok(true) => Outcome::Reloaded,
                Ok(false) => Outcome::Unchanged,
                Err(e) => Outcome::Refused(e.to_string()),
            };
            let mut queue = self.queue();
            queue.done = number;
            queue.last = Some(outcome);
        }
    }

    /// Tells the admin thread to stop once the reload it is doing, if any,
    /// is done.
    pub(crate) fn stop(&self) {
        self.queue().stop = true;
        self.wake.notify_all();
    }

    /// Waits until the admin thread has ended, or until `until`, where
    /// there is one: a grace too long for the clock to count to has none.
    /// Says whether it has ended: a reload stuck on a file that never comes
    /// is not waited on past then.
    pub(crate) fn wait_gone(&self, until: Option<Instant>) -> bool {
        let mut queue = self.queue();
        while !queue.exited {
            let Some(until) = until else {
                queue = self
                    .gone
                    .wait(queue)
                    .unwrap_or_else(PoisonError::into_inner);
                continue;
            };
            let Some(left) = until.checked_duration_since(Instant::now()) else {
                return false;
            };
            queue = self
                .gone
                .wait_timeout(queue, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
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
    /// The token a request may prove itself with.
    token: Option<AdminToken>,
}

impl AdminBinding {
    pub(crate) fn new(admin: Arc<Admin>, token: Option<AdminToken>) -> AdminBinding {
        AdminBinding { admin, token }
    }

    /// Whether the request carries a credential: the token, as
    /// `authorization: Bearer <token>`, or a client certificate the
    /// handshake checked against the admin roots. Only the HTTPS listeners
    /// of the operator's path ask for a certificate, and only against the
    /// admin roots, so any certificate on a connection here is one of
    /// theirs.
    fn proved(&self, request: &HttpRequest, conn: &ConnInfo) -> bool {
        if conn.client_certificate {
            return true;
        }
        let (Some(token), Some(given)) = (&self.token, request.headers.get("authorization")) else {
            return false;
        };
        let given: &[u8] = given;
        let scheme = b"bearer ";
        if given.len() < scheme.len() || !given[..scheme.len()].eq_ignore_ascii_case(scheme) {
            return false;
        }
        token.matches(given[scheme.len()..].trim_ascii())
    }
}

/// The job a request asks for, from its query: new files for the lists, if
/// it names them.
fn job_of(request: &HttpRequest) -> Result<Job, HttpResponse> {
    let path = |name: &str| -> Result<Option<PathBuf>, HttpResponse> {
        let Some(value) = request.query_param(name) else {
            return Ok(None);
        };
        match std::str::from_utf8(&value) {
            Ok(text) if !text.is_empty() => Ok(Some(PathBuf::from(text))),
            _ => Err(error_response(
                400,
                "badrequest",
                &format!("{name} must name a file on the server, as UTF-8 text"),
            )),
        }
    };
    Ok(Job {
        client_crls: path(CLIENT_CRLS)?,
        peer_crls: path(PEER_CRLS)?,
    })
}

impl HttpBinding for AdminBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.path_str() == RELOAD_TLS
    }

    /// The path takes no body: a reload carries no key material, the server
    /// reads its own files.
    fn body_limit(&self, _head: &HttpRequest) -> Option<usize> {
        Some(0)
    }

    fn start(&self, request: HttpRequest, conn: &ConnInfo) -> Step {
        let answer = if request.headers.get("origin").is_some() {
            // A browser sends it with a request a page made, of this site
            // or another: no page has a say here.
            error_response(
                403,
                "forbidden",
                "the operator's path takes no request a browser sends for a page",
            )
        } else if !self.proved(&request, conn) {
            error_response(
                401,
                "unauthorized",
                "the operator's path needs the operator's token or certificate",
            )
            .header("www-authenticate", "Bearer")
        } else {
            match request.method_str() {
                "POST" if request.headers.get(OPERATOR_HEADER).is_none() => error_response(
                    403,
                    "forbidden",
                    "a request that changes something carries the header x-zr-admin",
                ),
                "POST" => match job_of(&request) {
                    Err(refused) => refused,
                    Ok(job) => match self.admin.ask(job) {
                        Some(number) => HttpResponse::json(202, format!("{{\"reload\":{number}}}")),
                        None => error_response(
                            503,
                            "unavailable",
                            "too many reloads with files of their own wait already",
                        ),
                    },
                },
                "GET" | "HEAD" => HttpResponse::json(200, self.admin.report()),
                _ => error_response(
                    405,
                    "methodnotallowed",
                    "use POST to ask for a reload, GET to see how the last one went",
                )
                .header("allow", "GET, HEAD, POST"),
            }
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
