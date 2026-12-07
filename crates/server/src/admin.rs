//! What an operator can change in a running server: its certificates and its
//! token keys and revocations, by calls on [`Server`](crate::Server) or through
//! the operator's paths served only on the listeners named in
//! [`ServerConfig::admin_listeners`](crate::ServerConfig::admin_listeners):
//!
//! * `/admin/node`: report this node's number, cluster identity, and held
//!   partitions with their roles from last-published runtime state (read-only,
//!   never blocks an edge thread).
//! * `/admin/reload-tls`: re-read TLS certificates, roots, and revocation lists
//!   from their configured files.
//! * `/admin/rotate-token-keys`: re-read token signing keys through the loader
//!   configured with [`ServerBuilder::token_keys_loader`](crate::ServerBuilder::token_keys_loader)
//!   (carries no body, so raw key material never crosses HTTP).
//! * `/admin/retire-token-keys`: permanently retire one or more numeric key ids.
//! * `/admin/revoke-token`: revoke a 16-byte token id until a Unix timestamp in
//!   nanoseconds.
//! * `/admin/unrevoke-token`: clear an active token revocation.
//!
//! File reading, parsing, key loading, and log writes run on the calling thread
//! or on the server's admin thread, `zr-admin`, never on an edge thread. The
//! binding validates input on the edge thread, queues the job to `zr-admin`,
//! and answers `202 Accepted` at once with the reload or job number; a `GET` of
//! the same path reports its outcome (with `?id=N` for an individual token
//! job). Every request needs a credential: the operator's token, or a client
//! certificate chaining to the admin roots.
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
use zr_core::Timestamp;
use zr_gateway::{ChangeRefusal, ConnInfo, Message, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_transport::pki_types::{CertificateDer, DnsName, ServerName, UnixTime};
use zr_transport::rustls;
use zr_transport::rustls::client::danger::HandshakeSignatureValid;
use zr_transport::rustls::client::verify_server_name;
use zr_transport::rustls::server::ParsedCertificate;
use zr_transport::rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use zr_transport::rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use zr_transport::{CertTable, ClientCerts, ServerCerts, certificate_dns_names};
use zr_web::error::{error_response, json_string, refusal_name};

use crate::config::{AdminToken, TlsSettings};
use crate::error::ServerError;
use crate::peer::{LAST_UNTRUSTED, PeerState, PeerTls};
use crate::server::{Applied, ChangeError, ReloadKeysError, TokenOps};

/// The operator's path that reports this node's number, cluster identity, and
/// held partitions with their roles.
pub(crate) const NODE: &str = "/admin/node";
/// The operator's path that reloads the certificates from their files.
pub(crate) const RELOAD_TLS: &str = "/admin/reload-tls";
/// The operator's path that reloads token signing keys via the configured loader.
pub(crate) const ROTATE_TOKEN_KEYS: &str = "/admin/rotate-token-keys";
/// The operator's path that permanently retires token signing key ids.
pub(crate) const RETIRE_TOKEN_KEYS: &str = "/admin/retire-token-keys";
/// The operator's path that revokes a token id until a timestamp.
pub(crate) const REVOKE_TOKEN: &str = "/admin/revoke-token";
/// The operator's path that clears a token id revocation.
pub(crate) const UNREVOKE_TOKEN: &str = "/admin/unrevoke-token";

/// Node number reserved to mean no node (65,535).
pub(crate) const NO_NODE: u16 = u16::MAX;

/// The header a request that changes something must carry: a form or a
/// link on a page in a browser cannot send it.
const OPERATOR_HEADER: &str = "x-zr-admin";

/// The query parameters of a `POST /admin/reload-tls` that name new files for
/// the lists.
const CLIENT_CRLS: &str = "client-crls";
const PEER_CRLS: &str = "peer-crls";

/// The most reloads that may wait for the admin thread with files of their
/// own; past it a request is answered `503`. Requests for the same files
/// as the last one waiting share it, so only an operator who names new
/// files again and again gets here.
const MOST_WAITING: usize = 16;

/// The most token admin jobs that may wait for `zr-admin` at once across all
/// token admin routes; past it a request is answered `503`.
const MOST_WAITING_TOKEN: usize = 64;

/// How many completed job outcomes are kept per token admin route for `?id=N`.
const KEPT_OUTCOMES: usize = 64;

/// Maximum key ids accepted in one `POST /admin/retire-token-keys` body.
const MAX_RETIRE_KEYS: usize = 256;

/// Body limits for token admin `POST` requests.
const MAX_RETIRE_BODY: usize = 4096;
const MAX_REVOKE_BODY: usize = 512;
const MAX_UNREVOKE_BODY: usize = 256;

/// Which token admin route a request targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenOpKind {
    Rotate = 0,
    Retire = 1,
    Revoke = 2,
    Unrevoke = 3,
}

impl TokenOpKind {
    fn index(self) -> usize {
        self as usize
    }
}

/// One partition held by this node and its current membership role, as
/// answered by `GET /admin/node`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PartitionRole {
    /// Partition index.
    pub(crate) partition: u32,
    /// Role label (for example `"member"`, `"learner"`, `"retired"`,
    /// `"primary"`, `"backup"`, or `"standalone"`).
    pub(crate) role: String,
}

/// Non-blocking snapshot of this node's identity and held partitions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NodeSnapshot {
    /// Operator-assigned node number (`0..=65,534`), or `None` when not
    /// configured as a numbered cluster node.
    pub(crate) node: Option<u16>,
    /// Cluster identity, or `None` when running standalone.
    pub(crate) cluster: Option<u64>,
    /// Partitions held by this node and their roles.
    pub(crate) partitions: Vec<PartitionRole>,
}

/// Binding seam through which [`AdminBinding`] reads last-published runtime
/// state without blocking an edge thread.
///
/// Membership-change endpoints attach the runtime's administration handle in
/// `server.rs` by implementing this trait.
pub(crate) trait AdminRuntime: Send + Sync {
    /// Returns the latest published node identity and held partitions without
    /// waiting on any partition thread or performing I/O.
    fn node_snapshot(&self) -> NodeSnapshot;
}

/// [`AdminRuntime`] backed by a non-blocking snapshot closure.
pub(crate) struct FnAdminRuntime<F>(F);

impl<F> FnAdminRuntime<F>
where
    F: Fn() -> NodeSnapshot + Send + Sync,
{
    pub(crate) fn new(snapshot: F) -> Self {
        Self(snapshot)
    }
}

impl<F> AdminRuntime for FnAdminRuntime<F>
where
    F: Fn() -> NodeSnapshot + Send + Sync,
{
    fn node_snapshot(&self) -> NodeSnapshot {
        (self.0)()
    }
}

/// Authorization policy checked against the leaf client certificate presented
/// on an HTTPS administration listener.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AdminCertPolicy {
    /// Lowercased cluster DNS suffix authorizing `n<number>.<suffix>` nodes.
    cluster_suffix: Option<String>,
    /// Lowercased explicit operator DNS names (non-wildcard, distinct).
    operators: Vec<DnsName<'static>>,
}

impl AdminCertPolicy {
    /// Validates and builds the administration client-certificate policy from
    /// configuration fields.
    pub(crate) fn from_config(
        cluster_suffix: Option<&str>,
        operators: &[String],
    ) -> Result<AdminCertPolicy, ServerError> {
        let cluster_suffix = match cluster_suffix {
            Some(suffix) => Some(validate_cluster_suffix(suffix)?),
            None => None,
        };
        let mut parsed_ops: Vec<DnsName<'static>> = Vec::with_capacity(operators.len());
        for raw in operators {
            let name = validate_operator_name(raw)?;
            if parsed_ops
                .iter()
                .any(|existing| existing.as_ref().eq_ignore_ascii_case(name.as_ref()))
            {
                return Err(ServerError::Config(format!(
                    "admin_operators lists {raw:?} more than once"
                )));
            }
            if let Some(suffix) = &cluster_suffix
                && label_under_suffix(name.as_ref(), suffix)
                    .and_then(parse_node_label)
                    .is_some()
            {
                return Err(ServerError::Config(format!(
                    "admin_operators entry {raw:?} overlaps the node name namespace under \
                     admin_cluster_suffix {suffix:?}"
                )));
            }
            parsed_ops.push(name);
        }
        Ok(AdminCertPolicy {
            cluster_suffix,
            operators: parsed_ops,
        })
    }

    /// Whether `cert` names an authorized node or operator identity using
    /// strict canonical DER subject alternative name parsing and `rustls`
    /// name verification.
    pub(crate) fn allows(&self, cert: &CertificateDer<'_>) -> bool {
        let Ok(parsed) = ParsedCertificate::try_from(cert) else {
            return false;
        };
        let Some(dns_names) = certificate_dns_names(cert) else {
            return false;
        };
        let has_any_wildcard = dns_names.iter().any(|dns| dns.contains('*'));

        if self.cluster_suffix.is_none() && self.operators.is_empty() {
            if dns_names.len() != 1 || has_any_wildcard {
                return false;
            }
            let dns = &dns_names[0];
            if dns.ends_with('.') {
                return false;
            }
            let Ok(name) = DnsName::try_from(dns.as_str()) else {
                return false;
            };
            let lower = name.to_lowercase_owned();
            return verify_server_name(&parsed, &ServerName::DnsName(lower)).is_ok();
        }

        let mut node_found: Option<u16> = None;
        if let Some(suffix) = &self.cluster_suffix {
            for dns in &dns_names {
                let Some(label) = label_under_suffix(dns, suffix) else {
                    continue;
                };
                if label.contains('*') {
                    return false;
                }
                if let Some(node) = parse_node_label(label) {
                    if node_found.is_some() {
                        return false;
                    }
                    node_found = Some(node);
                }
            }
        }

        let mut op_found: Option<&DnsName<'static>> = None;
        if !self.operators.is_empty() {
            for dns in &dns_names {
                let trimmed = dns.strip_suffix('.').unwrap_or(dns);
                if let Some(op) = self
                    .operators
                    .iter()
                    .find(|op| trimmed.eq_ignore_ascii_case(op.as_ref()))
                {
                    if op_found.is_some() {
                        return false;
                    }
                    op_found = Some(op);
                }
                if dns.contains('*')
                    && self.operators.iter().any(|op| {
                        op.as_ref().split_once('.').is_some_and(|(_, parent)| {
                            label_under_suffix(dns, parent).is_some_and(|label| label.contains('*'))
                        })
                    })
                {
                    return false;
                }
            }
        }

        match (node_found, op_found) {
            (Some(node), None) => {
                let Some(suffix) = self.cluster_suffix.as_deref() else {
                    return false;
                };
                let Ok(expected) = DnsName::try_from(format!("n{node}.{suffix}")) else {
                    return false;
                };
                verify_server_name(&parsed, &ServerName::DnsName(expected)).is_ok()
            }
            (None, Some(op)) => {
                !has_any_wildcard
                    && verify_server_name(&parsed, &ServerName::DnsName(op.clone())).is_ok()
            }
            (Some(_), Some(_)) | (None, None) => false,
        }
    }
}

/// Wraps a reloadable [`ClientCertVerifier`] for HTTPS administration
/// listeners so any presented client certificate must both chain to the admin
/// roots and satisfy [`AdminCertPolicy`] during the TLS handshake before any
/// request bytes are read.
#[derive(Debug)]
pub(crate) struct AdminCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    policy: Arc<AdminCertPolicy>,
}

impl AdminCertVerifier {
    pub(crate) fn wrap(
        inner: Arc<dyn ClientCertVerifier>,
        policy: Arc<AdminCertPolicy>,
    ) -> Arc<dyn ClientCertVerifier> {
        Arc::new(Self { inner, policy })
    }
}

impl ClientCertVerifier for AdminCertVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        if !self.policy.allows(end_entity) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Validates a cluster DNS suffix and returns its lowercased form.
fn validate_cluster_suffix(suffix: &str) -> Result<String, ServerError> {
    if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') || suffix.ends_with('.')
    {
        return Err(ServerError::Config(format!(
            "{suffix:?} is not a valid cluster DNS suffix"
        )));
    }
    let dns = DnsName::try_from(suffix)
        .map_err(|_| ServerError::Config(format!("{suffix:?} is not a DNS name")))?
        .to_lowercase_owned();
    let lower = dns.as_ref();
    if DnsName::try_from(format!("n{}.{lower}", NO_NODE - 1)).is_err() {
        return Err(ServerError::Config(format!(
            "cluster DNS suffix {suffix:?} is too long for node names"
        )));
    }
    Ok(lower.to_string())
}

/// Validates an explicit operator DNS name and returns its lowercased form.
fn validate_operator_name(name: &str) -> Result<DnsName<'static>, ServerError> {
    if name.is_empty() || name.contains('*') || name.starts_with('.') || name.ends_with('.') {
        return Err(ServerError::Config(format!(
            "{name:?} is not a valid operator DNS name"
        )));
    }
    DnsName::try_from(name)
        .map(|dns| dns.to_lowercase_owned())
        .map_err(|_| ServerError::Config(format!("{name:?} is not a DNS name")))
}

/// The single leftmost label of `dns` when `dns` lies directly under `suffix`
/// (case-insensitive ASCII, ignoring one optional trailing dot).
fn label_under_suffix<'a>(dns: &'a str, suffix: &str) -> Option<&'a str> {
    let dns = dns.strip_suffix('.').unwrap_or(dns);
    let (label, rest) = dns.split_once('.')?;
    (!label.is_empty() && rest.eq_ignore_ascii_case(suffix)).then_some(label)
}

/// Parses a canonical node label `n<number>` (case-insensitive `n`, decimal
/// digits without leading zeros, `0..=65,534`).
fn parse_node_label(label: &str) -> Option<u16> {
    let digits = label.strip_prefix(['n', 'N'])?;
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    let node: u16 = digits.parse().ok()?;
    (node != NO_NODE).then_some(node)
}

/// Formats `snapshot` as the JSON payload returned by `GET /admin/node`.
fn format_node_report(mut snapshot: NodeSnapshot) -> String {
    snapshot.partitions.sort_by_key(|p| p.partition);
    let mut out = String::with_capacity(64 + snapshot.partitions.len().saturating_mul(32));
    out.push_str("{\"node\":");
    match snapshot.node.filter(|&n| n != NO_NODE) {
        Some(node) => {
            let _ = write!(out, "{node}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"cluster\":");
    match snapshot.cluster {
        Some(cluster) => {
            let _ = write!(out, "{cluster}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"partitions\":[");
    for (i, part) in snapshot.partitions.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"partition\":{},\"role\":", part.partition);
        json_string(&mut out, &part.role);
        out.push('}');
    }
    out.push_str("]}");
    out
}

/// Which operator route an HTTP request matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Route {
    Node,
    ReloadTls,
    Token(TokenOpKind),
}

impl Route {
    fn from_path(path: &str) -> Option<Route> {
        match path {
            NODE => Some(Route::Node),
            RELOAD_TLS => Some(Route::ReloadTls),
            ROTATE_TOKEN_KEYS => Some(Route::Token(TokenOpKind::Rotate)),
            RETIRE_TOKEN_KEYS => Some(Route::Token(TokenOpKind::Retire)),
            REVOKE_TOKEN => Some(Route::Token(TokenOpKind::Revoke)),
            UNREVOKE_TOKEN => Some(Route::Token(TokenOpKind::Unrevoke)),
            _ => None,
        }
    }
}

/// What the operator's TLS reload path asks the admin thread for: a reload of
/// the files, with new files for the revocation lists if the request names
/// them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Job {
    client_crls: Option<PathBuf>,
    peer_crls: Option<PathBuf>,
}

/// What a token admin route asks `zr-admin` to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenJob {
    Rotate,
    Retire(Vec<u32>),
    Revoke { id: [u8; 16], until: Timestamp },
    Unrevoke { id: [u8; 16] },
}

/// One queued unit of work for `zr-admin`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Work {
    Tls(u64, Job),
    Token(TokenOpKind, u64, TokenJob),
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

/// The TLS reloads asked for and done.
#[derive(Debug, Default)]
struct TlsState {
    /// The number of the last reload asked for; the first is 1.
    asked: u64,
    /// The number of the last reload the admin thread began.
    begun: u64,
    /// The number of the last reload done.
    done: u64,
    /// How many TLS reloads wait in `work`.
    waiting: usize,
    /// How the last reload done went.
    last: Option<Outcome>,
}

/// The token jobs asked for and done for one [`TokenOpKind`].
#[derive(Debug, Default)]
struct TokenState {
    asked: u64,
    begun: u64,
    done: u64,
    last: Option<(u64, TokenOutcome)>,
    outcomes: VecDeque<(u64, TokenOutcome)>,
}

/// The queued work and per-route state shared with `zr-admin`.
#[derive(Debug, Default)]
struct Queue {
    tls: TlsState,
    tokens: [TokenState; 4],
    token_waiting: usize,
    work: VecDeque<Work>,
    /// Set when the server stops.
    stop: bool,
    /// Set when the admin thread has ended.
    exited: bool,
}

/// How a TLS reload went.
#[derive(Clone, Debug)]
enum Outcome {
    Reloaded,
    Unchanged,
    Refused(String),
}

/// How a token admin job went. Never carries raw secret bytes.
#[derive(Clone, Debug)]
enum TokenOutcome {
    Applied(Applied),
    Refused {
        reason: &'static str,
        refusal_code: Option<&'static str>,
        leader: Option<u16>,
        unwritten_keys: Vec<u32>,
        detail: String,
    },
}

const MAX_REFUSAL_DETAIL: usize = 2048;

fn cap_detail(mut detail: String) -> String {
    if detail.len() > MAX_REFUSAL_DETAIL {
        detail.truncate(detail.floor_char_boundary(MAX_REFUSAL_DETAIL));
    }
    detail
}

fn outcome_of_change(result: Result<Applied, ChangeError>) -> TokenOutcome {
    match result {
        Ok(applied) => TokenOutcome::Applied(applied),
        Err(err) => {
            let detail = cap_detail(err.to_string());
            let (reason, refusal_code, leader, unwritten_keys) = match err {
                ChangeError::Refused {
                    reason: ChangeRefusal::Full,
                    ..
                } => ("full", None, None, Vec::new()),
                ChangeError::Refused {
                    reason: ChangeRefusal::Passed,
                    ..
                } => ("passed", None, None, Vec::new()),
                ChangeError::Refused {
                    reason: ChangeRefusal::Rebound { .. },
                    ..
                } => ("rebound", None, None, Vec::new()),
                ChangeError::Refused {
                    reason: ChangeRefusal::Retired { .. },
                    ..
                } => ("retired", None, None, Vec::new()),
                ChangeError::Refused {
                    reason: ChangeRefusal::Other(_),
                    ..
                } => ("other", None, None, Vec::new()),
                ChangeError::Refused { .. } => ("refused", None, None, Vec::new()),
                ChangeError::NotApplied { .. } => ("not_applied", None, None, Vec::new()),
                ChangeError::NotEverywhere { .. } => ("not_everywhere", None, None, Vec::new()),
                ChangeError::NoEdge => ("no_edge", None, None, Vec::new()),
                ChangeError::NotWritten { refusal, keys } => (
                    "not_written",
                    Some(refusal_name(refusal.code)),
                    refusal.leader,
                    keys,
                ),
            };
            TokenOutcome::Refused {
                reason,
                refusal_code,
                leader,
                unwritten_keys,
                detail,
            }
        }
    }
}

fn outcome_of_reload(result: Result<Applied, ReloadKeysError>) -> TokenOutcome {
    match result {
        Ok(applied) => TokenOutcome::Applied(applied),
        Err(ReloadKeysError::Unconfigured) => TokenOutcome::Refused {
            reason: "unconfigured",
            refusal_code: None,
            leader: None,
            unwritten_keys: Vec::new(),
            detail: ReloadKeysError::Unconfigured.to_string(),
        },
        Err(ReloadKeysError::Load(why)) => TokenOutcome::Refused {
            reason: "load_failed",
            refusal_code: None,
            leader: None,
            unwritten_keys: Vec::new(),
            detail: cap_detail(why),
        },
        Err(ReloadKeysError::Change(err)) => outcome_of_change(Err(err)),
    }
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

    /// Asks for a TLS reload and returns its number; `None` if too many wait.
    /// A request for the same files as the last TLS reload waiting shares it:
    /// that reload reads the files after the request came.
    fn ask_tls(&self, job: Job) -> Option<u64> {
        let mut queue = self.queue();
        if queue.stop || queue.exited {
            return None;
        }
        if let Some(Work::Tls(number, waiting)) = queue.work.back()
            && *waiting == job
        {
            return Some(*number);
        }
        if queue.tls.waiting >= MOST_WAITING {
            return None;
        }
        queue.tls.asked += 1;
        queue.tls.waiting += 1;
        let number = queue.tls.asked;
        queue.work.push_back(Work::Tls(number, job));
        drop(queue);
        self.wake.notify_all();
        Some(number)
    }

    /// Asks for a token admin job and returns its per-route job number, or
    /// `None` if too many token jobs are already queued.
    fn ask_token(&self, kind: TokenOpKind, job: TokenJob) -> Option<u64> {
        let mut queue = self.queue();
        if queue.stop || queue.exited {
            return None;
        }
        if kind == TokenOpKind::Rotate
            && let Some(Work::Token(TokenOpKind::Rotate, number, TokenJob::Rotate)) =
                queue.work.back()
        {
            return Some(*number);
        }
        if queue.token_waiting >= MOST_WAITING_TOKEN {
            return None;
        }
        let state = &mut queue.tokens[kind.index()];
        state.asked += 1;
        let number = state.asked;
        queue.token_waiting += 1;
        queue.work.push_back(Work::Token(kind, number, job));
        drop(queue);
        self.wake.notify_all();
        Some(number)
    }

    /// The admin thread's work: each queued job, one at a time, until the
    /// server stops. `tokens` is owned by this thread rather than stored in
    /// [`Admin`], avoiding any `Arc` cycle through `Shared`'s router.
    pub(crate) fn run(&self, tokens: Arc<TokenOps>) {
        let _exit = Exit(self);
        loop {
            let work = {
                let mut queue = self.queue();
                while !queue.stop && queue.work.is_empty() {
                    queue = self
                        .wake
                        .wait(queue)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                let Some(work) = queue.work.pop_front().filter(|_| !queue.stop) else {
                    return;
                };
                match &work {
                    Work::Tls(number, _) => {
                        queue.tls.waiting -= 1;
                        queue.tls.begun = *number;
                    }
                    Work::Token(kind, number, _) => {
                        queue.token_waiting -= 1;
                        queue.tokens[kind.index()].begun = *number;
                    }
                }
                work
            };
            match work {
                Work::Tls(number, job) => {
                    let outcome = match self
                        .certificates
                        .reload_files(job.client_crls.as_deref(), job.peer_crls.as_deref())
                    {
                        Ok(true) => Outcome::Reloaded,
                        Ok(false) => Outcome::Unchanged,
                        Err(e) => Outcome::Refused(e.to_string()),
                    };
                    let mut queue = self.queue();
                    queue.tls.done = number;
                    queue.tls.last = Some(outcome);
                }
                Work::Token(kind, number, job) => {
                    let outcome = match job {
                        TokenJob::Rotate => {
                            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                tokens.reload_token_keys()
                            })) {
                                Ok(res) => outcome_of_reload(res),
                                Err(_) => TokenOutcome::Refused {
                                    reason: "load_failed",
                                    refusal_code: None,
                                    leader: None,
                                    unwritten_keys: Vec::new(),
                                    detail: "token key loader panicked".to_string(),
                                },
                            }
                        }
                        TokenJob::Retire(keys) => {
                            outcome_of_change(tokens.retire_token_keys(&keys))
                        }
                        TokenJob::Revoke { id, until } => {
                            outcome_of_change(tokens.revoke_token(id, until))
                        }
                        TokenJob::Unrevoke { id } => outcome_of_change(tokens.unrevoke_token(id)),
                    };
                    let mut queue = self.queue();
                    let state = &mut queue.tokens[kind.index()];
                    state.done = number;
                    if state.outcomes.len() == KEPT_OUTCOMES {
                        state.outcomes.pop_front();
                    }
                    state.outcomes.push_back((number, outcome.clone()));
                    state.last = Some((number, outcome));
                }
            }
        }
    }

    /// Tells the admin thread to stop once the job it is doing, if any,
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

    /// What `GET /admin/reload-tls` says.
    fn report_tls(&self) -> String {
        let queue = self.queue();
        let tls = &queue.tls;
        let (result, detail) = match &tls.last {
            None => ("none", ""),
            Some(Outcome::Reloaded) => ("reloaded", ""),
            Some(Outcome::Unchanged) => ("unchanged", ""),
            Some(Outcome::Refused(why)) => ("refused", why.as_str()),
        };
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"asked\":{},\"begun\":{},\"done\":{},\"result\":\"{result}\",\"detail\":",
            tls.asked, tls.begun, tls.done
        );
        json_string(&mut out, detail);
        out.push('}');
        out
    }

    /// What `GET` on a token admin route says, either for `?id=N` or the latest
    /// completed job of that kind.
    fn report_token(&self, kind: TokenOpKind, requested_id: Option<u64>) -> HttpResponse {
        let queue = self.queue();
        let state = &queue.tokens[kind.index()];
        match requested_id {
            Some(id) => {
                if id > state.asked {
                    return error_response(404, "notfound", &format!("unknown job id {id}"));
                }
                if let Some((_, outcome)) = state.outcomes.iter().find(|(n, _)| *n == id) {
                    return HttpResponse::json(200, format_token_report(state, Some(id), outcome));
                }
                if id > state.done {
                    if queue.exited {
                        let exited = TokenOutcome::Refused {
                            reason: "exited",
                            refusal_code: None,
                            leader: None,
                            unwritten_keys: Vec::new(),
                            detail: "the admin worker stopped before finishing this job"
                                .to_string(),
                        };
                        return HttpResponse::json(
                            200,
                            format_token_report(state, Some(id), &exited),
                        );
                    }
                    return HttpResponse::json(
                        200,
                        format!(
                            "{{\"job\":{id},\"asked\":{},\"begun\":{},\"done\":{},\"result\":\"pending\",\"detail\":\"\"}}",
                            state.asked, state.begun, state.done
                        ),
                    );
                }
                error_response(
                    410,
                    "gone",
                    &format!("job {id} completed earlier and is no longer retained"),
                )
            }
            None => match &state.last {
                Some((id, outcome)) => {
                    HttpResponse::json(200, format_token_report(state, Some(*id), outcome))
                }
                None => HttpResponse::json(
                    200,
                    format!(
                        "{{\"asked\":{},\"begun\":{},\"done\":{},\"result\":\"none\",\"detail\":\"\"}}",
                        state.asked, state.begun, state.done
                    ),
                ),
            },
        }
    }
}

fn format_token_report(state: &TokenState, job: Option<u64>, outcome: &TokenOutcome) -> String {
    let mut out = String::from("{");
    if let Some(id) = job {
        let _ = write!(out, "\"job\":{id},");
    }
    let _ = write!(
        out,
        "\"asked\":{},\"begun\":{},\"done\":{},",
        state.asked, state.begun, state.done
    );
    match outcome {
        TokenOutcome::Applied(applied) => {
            let _ = write!(
                out,
                "\"result\":\"applied\",\"edges\":{},\"checks\":{},\"dead\":{},\"detail\":\"\"}}",
                applied.edges, applied.checks, applied.dead
            );
        }
        TokenOutcome::Refused {
            reason,
            refusal_code,
            leader,
            unwritten_keys,
            detail,
        } => {
            let _ = write!(out, "\"result\":\"refused\",\"reason\":\"{reason}\",");
            if let Some(code) = refusal_code {
                let _ = write!(out, "\"refusal_code\":\"{code}\",");
            }
            if let Some(leader) = leader {
                let _ = write!(out, "\"leader\":{leader},");
            }
            if !unwritten_keys.is_empty() {
                out.push_str("\"unwritten_keys\":[");
                for (i, key) in unwritten_keys.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "{key}");
                }
                out.push_str("],");
            }
            out.push_str("\"detail\":");
            json_string(&mut out, detail);
            out.push('}');
        }
    }
    out
}

/// The operator's administration binding mounted on `admin_listeners`.
pub(crate) struct AdminBinding {
    admin: Arc<Admin>,
    runtime: Arc<dyn AdminRuntime>,
    /// The token a request may prove itself with on loopback listeners.
    token: Option<AdminToken>,
    /// Whether this listener is bound to a non-loopback address and therefore
    /// requires an authorized client certificate rather than a bearer token.
    require_cert: bool,
}

impl AdminBinding {
    pub(crate) fn new(
        admin: Arc<Admin>,
        runtime: Arc<dyn AdminRuntime>,
        token: Option<AdminToken>,
        require_cert: bool,
    ) -> AdminBinding {
        AdminBinding {
            admin,
            runtime,
            token,
            require_cert,
        }
    }

    /// Whether the request carries a credential: an authorized client
    /// certificate checked against the admin roots and [`AdminCertPolicy`], or
    /// (on loopback listeners only) `authorization: Bearer <token>`.
    fn proved(&self, request: &HttpRequest, conn: &ConnInfo) -> bool {
        if conn.client_certificate {
            return true;
        }
        if self.require_cert {
            return false;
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

/// Ensures a `POST` carrying a JSON payload declares `content-type: application/json`.
fn require_json_content_type(request: &HttpRequest) -> Result<(), HttpResponse> {
    let mut all = request.headers.get_all("content-type");
    let (Some(raw), None) = (all.next(), all.next()) else {
        return Err(error_response(
            415,
            "unsupportedmediatype",
            "content-type must be application/json",
        ));
    };
    let media = std::str::from_utf8(raw)
        .ok()
        .and_then(|text| text.split(';').next())
        .map(str::trim);
    if media.is_some_and(|m| m.eq_ignore_ascii_case("application/json")) {
        Ok(())
    } else {
        Err(error_response(
            415,
            "unsupportedmediatype",
            "content-type must be application/json",
        ))
    }
}

/// Parses the optional `?id=N` query on a token admin `GET` request.
fn query_job_id(request: &HttpRequest) -> Result<Option<u64>, HttpResponse> {
    if request.query.is_empty() {
        return Ok(None);
    }
    let query = std::str::from_utf8(&request.query)
        .map_err(|_| error_response(400, "badrequest", "query string must be valid UTF-8"))?;
    let Some(raw_id) = query.strip_prefix("id=") else {
        return Err(error_response(
            400,
            "badrequest",
            "only the query parameter id=<positive integer> is accepted",
        ));
    };
    if raw_id.is_empty()
        || !raw_id.bytes().all(|b| b.is_ascii_digit())
        || (raw_id.len() > 1 && raw_id.starts_with('0'))
    {
        return Err(error_response(
            400,
            "badrequest",
            "id must be a positive decimal integer",
        ));
    }
    let id: u64 = raw_id.parse().ok().filter(|&n| n > 0).ok_or_else(|| {
        error_response(400, "badrequest", "id must be a positive decimal integer")
    })?;
    Ok(Some(id))
}

/// Minimal strict RFC 8259 cursor for bounded admin JSON bodies.
struct JsonCursor<'a> {
    rest: &'a [u8],
}

impl<'a> JsonCursor<'a> {
    fn new(body: &'a [u8]) -> Result<JsonCursor<'a>, &'static str> {
        std::str::from_utf8(body).map_err(|_| "request body must be valid UTF-8")?;
        Ok(JsonCursor { rest: body })
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.rest.first() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.rest = &self.rest[1..];
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), &'static str> {
        match self.rest.first() {
            Some(&b) if b == expected => {
                self.rest = &self.rest[1..];
                Ok(())
            }
            _ => Err("malformed JSON body"),
        }
    }

    fn parse_plain_string(&mut self) -> Result<&'a str, &'static str> {
        self.expect(b'"')?;
        let mut end = 0;
        while end < self.rest.len() {
            let b = self.rest[end];
            if b == b'"' {
                let text =
                    std::str::from_utf8(&self.rest[..end]).map_err(|_| "invalid UTF-8 string")?;
                self.rest = &self.rest[end + 1..];
                return Ok(text);
            }
            if b < 0x20 || b == b'\\' {
                return Err("string must contain plain unescaped characters");
            }
            end += 1;
        }
        Err("unterminated JSON string")
    }

    fn parse_u64(&mut self) -> Result<u64, &'static str> {
        let mut end = 0;
        while end < self.rest.len() && self.rest[end].is_ascii_digit() {
            end += 1;
        }
        if end == 0 {
            return Err("expected unsigned integer");
        }
        if end > 1 && self.rest[0] == b'0' {
            return Err("integer must not have leading zeros");
        }
        let text = std::str::from_utf8(&self.rest[..end]).map_err(|_| "invalid integer")?;
        let value = text.parse::<u64>().map_err(|_| "integer out of range")?;
        self.rest = &self.rest[end..];
        Ok(value)
    }

    fn parse_u32(&mut self) -> Result<u32, &'static str> {
        let value = self.parse_u64()?;
        u32::try_from(value).map_err(|_| "key id exceeds u32::MAX")
    }

    fn parse_u32_array(&mut self, max: usize) -> Result<Vec<u32>, &'static str> {
        self.expect(b'[')?;
        self.skip_ws();
        let mut out = Vec::new();
        if self.rest.first() == Some(&b']') {
            self.rest = &self.rest[1..];
            return Ok(out);
        }
        loop {
            if out.len() >= max {
                return Err("keys exceeds maximum count per request");
            }
            out.push(self.parse_u32()?);
            self.skip_ws();
            match self.rest.first() {
                Some(&b',') => {
                    self.rest = &self.rest[1..];
                    self.skip_ws();
                }
                Some(&b']') => {
                    self.rest = &self.rest[1..];
                    return Ok(out);
                }
                _ => return Err("malformed keys array"),
            }
        }
    }

    fn parse_object(
        &mut self,
        mut on_field: impl FnMut(&str, &mut JsonCursor<'a>) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        self.skip_ws();
        self.expect(b'{')?;
        self.skip_ws();
        if self.rest.first() == Some(&b'}') {
            self.rest = &self.rest[1..];
        } else {
            loop {
                let key = self.parse_plain_string()?;
                self.skip_ws();
                self.expect(b':')?;
                self.skip_ws();
                on_field(key, self)?;
                self.skip_ws();
                match self.rest.first() {
                    Some(&b',') => {
                        self.rest = &self.rest[1..];
                        self.skip_ws();
                    }
                    Some(&b'}') => {
                        self.rest = &self.rest[1..];
                        break;
                    }
                    _ => return Err("malformed JSON object"),
                }
            }
        }
        self.skip_ws();
        if !self.rest.is_empty() {
            return Err("trailing bytes after JSON object");
        }
        Ok(())
    }
}

fn decode_hex_16(text: &str) -> Result<[u8; 16], &'static str> {
    let bytes = text.as_bytes();
    if bytes.len() != 32 {
        return Err("id must be exactly 32 hexadecimal characters");
    }
    let nibble = |b: u8| -> Result<u8, &'static str> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err("id must contain only hexadecimal characters"),
        }
    };
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = (nibble(bytes[i * 2])? << 4) | nibble(bytes[i * 2 + 1])?;
    }
    Ok(out)
}

fn bad_json(why: &str) -> HttpResponse {
    error_response(400, "badrequest", why)
}

fn token_job_of(kind: TokenOpKind, request: &HttpRequest) -> Result<TokenJob, HttpResponse> {
    if !request.query.is_empty() {
        return Err(error_response(
            400,
            "badrequest",
            "token admin POST requests take no query parameters",
        ));
    }
    match kind {
        TokenOpKind::Rotate => {
            if !request.body.is_empty() {
                return Err(error_response(
                    413,
                    "payloadtoolarge",
                    "rotate-token-keys takes no request body",
                ));
            }
            Ok(TokenJob::Rotate)
        }
        TokenOpKind::Retire => {
            require_json_content_type(request)?;
            let mut cursor = JsonCursor::new(&request.body).map_err(bad_json)?;
            let mut keys: Option<Vec<u32>> = None;
            cursor
                .parse_object(|field, c| match field {
                    "keys" => {
                        if keys.is_some() {
                            return Err("duplicate field 'keys'");
                        }
                        keys = Some(c.parse_u32_array(MAX_RETIRE_KEYS)?);
                        Ok(())
                    }
                    _ => Err("unknown field in retire-token-keys request"),
                })
                .map_err(bad_json)?;
            let keys = keys.ok_or_else(|| bad_json("missing required field 'keys'"))?;
            if keys.is_empty() {
                return Err(bad_json("keys must list at least one key id"));
            }
            Ok(TokenJob::Retire(keys))
        }
        TokenOpKind::Revoke => {
            require_json_content_type(request)?;
            let mut cursor = JsonCursor::new(&request.body).map_err(bad_json)?;
            let mut id: Option<[u8; 16]> = None;
            let mut until_ns: Option<u64> = None;
            cursor
                .parse_object(|field, c| match field {
                    "id" => {
                        if id.is_some() {
                            return Err("duplicate field 'id'");
                        }
                        id = Some(decode_hex_16(c.parse_plain_string()?)?);
                        Ok(())
                    }
                    "until_ns" => {
                        if until_ns.is_some() {
                            return Err("duplicate field 'until_ns'");
                        }
                        until_ns = Some(c.parse_u64()?);
                        Ok(())
                    }
                    _ => Err("unknown field in revoke-token request"),
                })
                .map_err(bad_json)?;
            let id = id.ok_or_else(|| bad_json("missing required field 'id'"))?;
            let until =
                Timestamp(until_ns.ok_or_else(|| bad_json("missing required field 'until_ns'"))?);
            Ok(TokenJob::Revoke { id, until })
        }
        TokenOpKind::Unrevoke => {
            require_json_content_type(request)?;
            let mut cursor = JsonCursor::new(&request.body).map_err(bad_json)?;
            let mut id: Option<[u8; 16]> = None;
            cursor
                .parse_object(|field, c| match field {
                    "id" => {
                        if id.is_some() {
                            return Err("duplicate field 'id'");
                        }
                        id = Some(decode_hex_16(c.parse_plain_string()?)?);
                        Ok(())
                    }
                    _ => Err("unknown field in unrevoke-token request"),
                })
                .map_err(bad_json)?;
            let id = id.ok_or_else(|| bad_json("missing required field 'id'"))?;
            Ok(TokenJob::Unrevoke { id })
        }
    }
}

impl AdminBinding {
    /// Checks route existence, browser origin, operator credentials, method,
    /// CSRF header, early-data safety, query absence, and JSON content type
    /// before reading a request body or returning a body-limit response.
    fn check_head(&self, head: &HttpRequest, conn: &ConnInfo) -> Result<Route, HttpResponse> {
        let Some(route) = Route::from_path(head.path_str()) else {
            return Err(error_response(404, "notfound", "no such resource")
                .header("cache-control", "no-store"));
        };
        if head.headers.get("origin").is_some() {
            // A browser sends it with a request a page made, of this site
            // or another: no page has a say here.
            return Err(error_response(
                403,
                "forbidden",
                "the operator's path takes no request a browser sends for a page",
            )
            .header("cache-control", "no-store"));
        }
        if !self.proved(head, conn) {
            let response = if self.require_cert {
                error_response(
                    401,
                    "unauthorized",
                    "a non-loopback administration listener requires an authorized client \
                     certificate",
                )
            } else {
                error_response(
                    401,
                    "unauthorized",
                    "the operator's path needs the operator's token or certificate",
                )
                .header("www-authenticate", "Bearer")
            };
            return Err(response.header("cache-control", "no-store"));
        }
        if route == Route::Node {
            return match head.method_str() {
                "GET" | "HEAD" => {
                    if !head.query.is_empty() {
                        Err(
                            error_response(400, "badrequest", "node takes no query parameters")
                                .header("cache-control", "no-store"),
                        )
                    } else {
                        Ok(route)
                    }
                }
                _ => Err(error_response(
                    405,
                    "methodnotallowed",
                    "use GET or HEAD to read node identity and partition roles",
                )
                .header("allow", "GET, HEAD")
                .header("cache-control", "no-store")),
            };
        }
        match head.method_str() {
            "POST" => {
                if head.headers.get(OPERATOR_HEADER).is_none() {
                    return Err(error_response(
                        403,
                        "forbidden",
                        "a request that changes something carries the header x-zr-admin",
                    )
                    .header("cache-control", "no-store"));
                }
                if head.early {
                    return Err(error_response(
                        425,
                        "tooearly",
                        "a request that changes something cannot be sent as early data",
                    )
                    .header("cache-control", "no-store"));
                }
                if let Route::Token(kind) = route {
                    if !head.query.is_empty() {
                        return Err(error_response(
                            400,
                            "badrequest",
                            "token admin POST requests take no query parameters",
                        )
                        .header("cache-control", "no-store"));
                    }
                    if kind != TokenOpKind::Rotate
                        && let Err(resp) = require_json_content_type(head)
                    {
                        return Err(resp.header("cache-control", "no-store"));
                    }
                }
                Ok(route)
            }
            "GET" | "HEAD" => Ok(route),
            _ => Err(error_response(
                405,
                "methodnotallowed",
                "use POST to submit an operator job, GET to inspect its status",
            )
            .header("allow", "GET, HEAD, POST")
            .header("cache-control", "no-store")),
        }
    }
}

impl HttpBinding for AdminBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        Route::from_path(head.path_str()).is_some()
    }

    fn head(&self, head: &HttpRequest, conn: &ConnInfo) -> Result<Option<Message>, HttpResponse> {
        self.check_head(head, conn).map(|_| None)
    }

    /// Strict per-route body limit. Certificate and token key reloads take no
    /// body so secret key material never crosses HTTP.
    fn body_limit(&self, head: &HttpRequest) -> Option<usize> {
        if head.method_str() != "POST" {
            return Some(0);
        }
        match Route::from_path(head.path_str()) {
            Some(Route::Node | Route::ReloadTls | Route::Token(TokenOpKind::Rotate)) => Some(0),
            Some(Route::Token(TokenOpKind::Retire)) => Some(MAX_RETIRE_BODY),
            Some(Route::Token(TokenOpKind::Revoke)) => Some(MAX_REVOKE_BODY),
            Some(Route::Token(TokenOpKind::Unrevoke)) => Some(MAX_UNREVOKE_BODY),
            None => Some(0),
        }
    }

    fn start(&self, request: HttpRequest, conn: &ConnInfo) -> Step {
        let route = match self.check_head(&request, conn) {
            Ok(route) => route,
            Err(resp) => return Step::Respond(resp),
        };
        let answer = match (request.method_str(), route) {
            ("POST", Route::ReloadTls) => match job_of(&request) {
                Err(refused) => refused,
                Ok(job) => match self.admin.ask_tls(job) {
                    Some(number) => HttpResponse::json(202, format!("{{\"reload\":{number}}}")),
                    None => error_response(
                        503,
                        "unavailable",
                        "too many reloads with files of their own wait already",
                    ),
                },
            },
            ("POST", Route::Token(kind)) => match token_job_of(kind, &request) {
                Err(refused) => refused,
                Ok(job) => match self.admin.ask_token(kind, job) {
                    Some(number) => HttpResponse::json(202, format!("{{\"job\":{number}}}")),
                    None => {
                        error_response(503, "unavailable", "too many token admin jobs wait already")
                    }
                },
            },
            ("GET" | "HEAD", Route::Node) => {
                HttpResponse::json(200, format_node_report(self.runtime.node_snapshot()))
            }
            ("GET" | "HEAD", Route::ReloadTls) => HttpResponse::json(200, self.admin.report_tls()),
            ("GET" | "HEAD", Route::Token(kind)) => match query_job_id(&request) {
                Err(refused) => refused,
                Ok(id) => self.admin.report_token(kind, id),
            },
            _ => {
                let allow = if route == Route::Node {
                    "GET, HEAD"
                } else {
                    "GET, HEAD, POST"
                };
                error_response(405, "methodnotallowed", "method not allowed").header("allow", allow)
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

    #[test]
    fn admin_cert_policy_validates_node_operator_and_canonical_der_rules() {
        use super::{AdminCertPolicy, NO_NODE, NodeSnapshot, PartitionRole, format_node_report};
        use rcgen::SanType;

        let ia5 = |text: &str| rcgen::Ia5String::try_from(text).unwrap();
        let ca = authority();
        let cert_for = |names: &[&str]| issue(&ca, names).0.remove(0);

        // Suffix-only policy: accepts canonical n<0..=65534>.<suffix> once without wildcards.
        let suffix = AdminCertPolicy::from_config(Some("ZR.Example.Test"), &[]).unwrap();
        assert!(suffix.allows(&cert_for(&["n0.zr.example.test"])));
        assert!(suffix.allows(&cert_for(&["N42.ZR.EXAMPLE.TEST"])));
        assert!(suffix.allows(&cert_for(&["n65534.zr.example.test"])));
        assert!(suffix.allows(&cert_for(&[
            "n7.zr.example.test",
            "api.zr.example.test",
            "other.example.net",
            "*.other.example.net",
            "sub.n8.zr.example.test",
        ])));
        for bad in [
            &[][..],
            &["ops.zr.example.test"],
            &["n0.other.example.test"],
            &["n0.zr.example.test", "n1.zr.example.test"],
            &["n0.zr.example.test", "N1.ZR.EXAMPLE.TEST"],
            &["n0.zr.example.test", "n0.zr.example.test"],
            &["*.zr.example.test"],
            &["n0.zr.example.test", "*.zr.example.test"],
            &["n0.zr.example.test", "n*.zr.example.test"],
            &["n65535.zr.example.test"],
            &["n65536.zr.example.test"],
            &["n00.zr.example.test"],
            &["n01.zr.example.test"],
            &["n.zr.example.test"],
            &["127.0.0.1"],
        ] {
            assert!(
                !suffix.allows(&cert_for(bad)),
                "expected suffix policy refusal for {bad:?}"
            );
        }

        // Substring traps: literal node name in CN, URI SAN, or RFC822 SAN must never authorize.
        let cn_only = issue_with(&ca, &[], |params| {
            params.distinguished_name = rcgen::DistinguishedName::new();
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "n0.zr.example.test");
        })
        .0
        .remove(0);
        assert!(!suffix.allows(&cn_only));
        let non_dns_sans = issue_with(&ca, &[], |params| {
            params.subject_alt_names = vec![
                SanType::URI(ia5("https://n0.zr.example.test/admin")),
                SanType::Rfc822Name(ia5("ops@n0.zr.example.test")),
                SanType::IpAddress("127.0.0.1".parse().unwrap()),
            ];
        })
        .0
        .remove(0);
        assert!(!suffix.allows(&non_dns_sans));

        // Malformed / non-canonical DER blobs fail closed without panicking.
        assert!(!suffix.allows(&CertificateDer::from(Vec::new())));
        assert!(!suffix.allows(&CertificateDer::from(b"n0.zr.example.test".to_vec())));
        let mut truncated = cert_for(&["n0.zr.example.test"]).as_ref().to_vec();
        truncated.pop();
        assert!(!suffix.allows(&CertificateDer::from(truncated)));

        // Operator-only policy: exact single match, case-insensitive, zero wildcards.
        let ops = AdminCertPolicy::from_config(
            None,
            &["Alice.Ops.Test".to_string(), "bob.ops.test".to_string()],
        )
        .unwrap();
        assert!(ops.allows(&cert_for(&["alice.ops.test"])));
        assert!(ops.allows(&cert_for(&["BOB.OPS.TEST"])));
        assert!(ops.allows(&cert_for(&["alice.ops.test", "extra.other.test"])));
        for bad in [
            &[][..],
            &["carol.ops.test"],
            &["n0.zr.example.test"],
            &["alice.ops.test", "bob.ops.test"],
            &["alice.ops.test", "alice.ops.test"],
            &["*.ops.test"],
            &["alice.ops.test", "*.ops.test"],
            &["alice.ops.test", "*.other.test"],
        ] {
            assert!(
                !ops.allows(&cert_for(bad)),
                "expected operator policy refusal for {bad:?}"
            );
        }

        // Combined policy accepts either one node or one operator, never both or wildcard overlap.
        let combined =
            AdminCertPolicy::from_config(Some("zr.example.test"), &["ops.admin.test".to_string()])
                .unwrap();
        assert!(combined.allows(&cert_for(&["n3.zr.example.test"])));
        assert!(combined.allows(&cert_for(&["ops.admin.test"])));
        assert!(!combined.allows(&cert_for(&["n3.zr.example.test", "ops.admin.test"])));
        assert!(!combined.allows(&cert_for(&["n3.zr.example.test", "*.admin.test"])));
        assert!(!combined.allows(&cert_for(&["ops.admin.test", "*.zr.example.test"])));

        // Loopback default policy (neither suffix nor operators): requires exactly one
        // valid non-wildcard DNS SAN without a trailing dot.
        let default = AdminCertPolicy::from_config(None, &[]).unwrap();
        assert!(default.allows(&cert_for(&["ops.clients.test"])));
        assert!(!default.allows(&cert_for(&["a.clients.test", "b.clients.test"])));
        assert!(!default.allows(&cert_for(&["ops.clients.test", "ops.clients.test"])));
        let trailing_dot = issue_with(&ca, &[], |params| {
            params.subject_alt_names = vec![SanType::DnsName(ia5("ops.clients.test."))];
        })
        .0
        .remove(0);
        assert!(!default.allows(&trailing_dot));
        assert!(!default.allows(&cert_for(&["*.clients.test"])));
        assert!(!default.allows(&cn_only));
        assert!(!default.allows(&non_dns_sans));

        // Configuration validation errors.
        for bad_suffix in ["", "*.zr.test", ".zr.test", "zr.test.", "127.0.0.1"] {
            assert!(AdminCertPolicy::from_config(Some(bad_suffix), &[]).is_err());
        }
        let label = "a".repeat(61);
        let long_suffix = format!("{label}.{label}.{label}.{label}");
        assert!(AdminCertPolicy::from_config(Some(&long_suffix), &[]).is_err());
        for bad_op in ["", "*.ops.test", ".ops.test", "ops.test.", "127.0.0.1"] {
            assert!(AdminCertPolicy::from_config(None, &[bad_op.to_string()]).is_err());
        }
        assert!(
            AdminCertPolicy::from_config(None, &["ops.test".to_string(), "OPS.TEST".to_string()],)
                .is_err()
        );
        assert!(
            AdminCertPolicy::from_config(
                Some("zr.example.test"),
                &["n12.zr.example.test".to_string()],
            )
            .is_err()
        );

        // Node report formatting sorts partitions, escapes role strings, and masks NO_NODE.
        let json = format_node_report(NodeSnapshot {
            node: Some(7),
            cluster: Some(42),
            partitions: vec![
                PartitionRole {
                    partition: 2,
                    role: "learner".to_string(),
                },
                PartitionRole {
                    partition: 0,
                    role: "primary".to_string(),
                },
            ],
        });
        assert_eq!(
            json,
            "{\"node\":7,\"cluster\":42,\"partitions\":[{\"partition\":0,\"role\":\"primary\"},{\"partition\":2,\"role\":\"learner\"}]}"
        );
        let standalone = format_node_report(NodeSnapshot {
            node: Some(NO_NODE),
            cluster: None,
            partitions: Vec::new(),
        });
        assert_eq!(
            standalone,
            "{\"node\":null,\"cluster\":null,\"partitions\":[]}"
        );
    }
}
