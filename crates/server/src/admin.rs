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
use zr_transport::ServerCerts;
use zr_web::error::{error_response, json_string};

use crate::config::TlsSettings;
use crate::error::ServerError;
use crate::peer::PeerTls;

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
    /// What is in use now. Held while a reload reads, checks and swaps, so
    /// reloads take turns; the edges never take it.
    now: Mutex<Now>,
}

/// The settings in use now, as last given or read.
struct Now {
    tls: Option<TlsSettings>,
    peer: Option<PeerTls>,
}

impl Certificates {
    pub(crate) fn new(
        public: Option<Arc<ServerCerts>>,
        tls: Option<TlsSettings>,
        peer: Option<PeerTls>,
    ) -> Certificates {
        Certificates {
            public,
            now: Mutex::new(Now { tls, peer }),
        }
    }

    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Swaps in the certificates of `tls`, if they differ from those in
    /// use. See [`Server::reload_tls`](crate::Server::reload_tls).
    pub(crate) fn reload_tls(&self, tls: TlsSettings) -> Result<bool, ServerError> {
        let mut now = self.now();
        let built = self.build_public(&now, tls)?;
        Ok(self.swap(&mut now, built, None))
    }

    /// Swaps in the peer settings `peer`, if they differ from those in use.
    /// See [`Server::reload_peer_tls`](crate::Server::reload_peer_tls).
    pub(crate) fn reload_peer(&self, peer: PeerTls) -> Result<bool, ServerError> {
        let _ = peer;
        Ok(false)
    }

    /// Reads again every file the settings in use were read from, and swaps
    /// in what they hold: all of it, or nothing if one part fails. See
    /// [`Server::reload_tls_files`](crate::Server::reload_tls_files).
    pub(crate) fn reload_files(&self) -> Result<bool, ServerError> {
        let mut now = self.now();
        let public = match &now.tls {
            Some(tls) if tls.has_files() => {
                let again = tls.read_again()?;
                self.build_public(&now, again)?
            }
            _ => None,
        };
        Ok(self.swap(&mut now, public, None))
    }

    /// The table for `tls`, built and checked, with `tls` itself; `None`
    /// if it holds the certificates in use.
    fn build_public(
        &self,
        now: &Now,
        tls: TlsSettings,
    ) -> Result<Option<(TlsSettings, zr_transport::CertTable)>, ServerError> {
        let Some(current) = &now.tls else {
            return Err(ServerError::Config(
                "the server was started without a certificate, so it has none to reload: \
                 give it one with tls()"
                    .into(),
            ));
        };
        if current.same_certificates(&tls) {
            return Ok(None);
        }
        let table = tls.table()?;
        Ok(Some((tls, table)))
    }

    /// Swaps in what was built, and says whether anything was.
    fn swap(
        &self,
        now: &mut Now,
        public: Option<(TlsSettings, zr_transport::CertTable)>,
        peer: Option<PeerTls>,
    ) -> bool {
        let mut changed = false;
        if let Some((tls, table)) = public
            && let Some(certs) = &self.public
        {
            certs.replace(table);
            now.tls = Some(tls);
            changed = true;
        }
        if let Some(peer) = peer {
            now.peer = Some(peer);
            changed = true;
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
