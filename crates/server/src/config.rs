//! How a server is set up.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use zr_gateway::{Budget, Limits};
use zr_h1::H1Config;
use zr_h2::H2Config;
use zr_h3::H3Config;
use zr_io::shm::{DEFAULT_MAX_FRAME, DEFAULT_RING_CAP};
use zr_mqtt::MqttConfig;
use zr_runtime::{CoreSet, EventSinkHandle, Profile, RuntimeConfig};
use zr_smtp::SmtpConfig;
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use zr_transport::shm::{ShmConfig, ShmRawServerConfig};
use zr_transport::{
    BLOCK_SIZE, CertTable, ClientAuth, ClientCerts, Crls, DEFAULT_SESSION_CACHE_SIZE,
    DEFAULT_TICKET_LIFETIME_SECS, LinkLimits, MAX_BLOCKS, MAX_SESSION_CACHE_SIZE, PeerUidRule,
    QuicConfig, ShmWakeMode, TlsProfile,
};
use zr_web::{PlainConfig, WebLimits};
use zr_wire::WireConfig;

use crate::error::ServerError;

/// What a listener speaks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// HTTP over plain TCP: HTTP/1.1, or HTTP/2 for a client that starts
    /// with the HTTP/2 preface.
    Http,
    /// HTTP over TLS. The handshake chooses HTTP/2 or HTTP/1.1, or the native
    /// protocol for ALPN `zr1`. Needs [`ServerConfig::tls`].
    Https,
    /// HTTP/3 over QUIC, on UDP. Needs [`ServerConfig::tls`].
    Http3,
    /// The native protocol over plain TCP.
    Native,
    /// MQTT 3.1.1 over plain TCP.
    Mqtt,
    /// SMTP over plain TCP. With [`ServerConfig::tls`] set, it offers
    /// STARTTLS (RFC 3207), and once that has turned the connection into
    /// TLS, AUTH as [`Protocol::Smtps`] does.
    Smtp,
    /// SMTP over TLS from the first byte (RFC 8314), as for mail submission
    /// on port 465. The handshake chooses no protocol: the listener speaks
    /// SMTP only, and offers AUTH with PLAIN, OAUTHBEARER and XOAUTH2.
    /// Needs [`ServerConfig::tls`].
    Smtps,
}

impl Protocol {
    /// Whether the listener uses UDP.
    pub fn is_udp(self) -> bool {
        self == Protocol::Http3
    }

    /// Whether the listener needs a certificate.
    pub fn needs_tls(self) -> bool {
        matches!(self, Protocol::Https | Protocol::Http3 | Protocol::Smtps)
    }
}

/// One address to listen on.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    /// What is spoken there.
    pub protocol: Protocol,
    /// The address. Port zero picks a free port; see `Server::addrs`.
    pub addr: SocketAddr,
}

/// The certificates the server presents: a chain and its private key, and
/// for each name in a table of names, another (SNI); and, for the
/// listeners that ask their clients for a certificate, the authorities
/// those are checked against.
///
/// Settings read from files remember the files, so that
/// [`Server::reload_tls_files`](crate::Server::reload_tls_files) can read
/// them again while the server runs.
pub struct TlsSettings {
    /// The certificate chain, the server's own certificate first, for a
    /// client that asks for a name the table does not hold, or for none.
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// The private key of the first certificate.
    pub key: PrivateKeyDer<'static>,
    /// The files `cert_chain` and `key` were read from, if they were.
    files: Option<(PathBuf, PathBuf)>,
    /// The table of names, in the order given.
    names: Vec<Named>,
    /// What client certificates are checked against.
    clients: Clients,
    /// What the client certificates of the operator's path are checked
    /// against, apart from those of the public listeners.
    admin: Clients,
    /// Maximum number of TLS sessions retained in memory per server TLS
    /// configuration (`0` disables session caching).
    session_cache_size: usize,
    /// Cryptographic key-exchange and cipher-suite profile for TLS 1.3
    /// listeners (defaults to [`TlsProfile::HybridPq`]).
    profile: TlsProfile,
    /// Whether stateless 256-bit `Aes256GcmTicketer` TLS 1.3 tickets are
    /// enabled (`None` follows `session_cache_size > 0`, `Some(flag)` sets
    /// explicitly).
    stateless_tickets: Option<bool>,
    /// Lifetime in seconds advertised and enforced by stateless TLS 1.3
    /// session tickets.
    ticket_lifetime_secs: u32,
}

/// The authorities that issue the certificates of clients, and their
/// revocation lists, each with the file it was read from, if it was.
#[derive(Clone, Default)]
struct Clients {
    roots: Vec<CertificateDer<'static>>,
    roots_file: Option<PathBuf>,
    crls: Vec<CertificateRevocationListDer<'static>>,
    crls_file: Option<PathBuf>,
    /// Whether a list past its next update is taken.
    allow_stale: bool,
}

impl Clients {
    /// Whether they hold the same roots and lists, and take stale lists
    /// alike, wherever they came from.
    fn same(&self, other: &Clients) -> bool {
        self.roots == other.roots
            && self.crls == other.crls
            && self.allow_stale == other.allow_stale
    }

    /// The lists, with whether stale ones are taken.
    fn crls(&self) -> Crls {
        Crls::new(self.crls.clone()).allow_stale(self.allow_stale)
    }
}

/// The certificate for one name of [`TlsSettings`].
struct Named {
    name: String,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    files: Option<(PathBuf, PathBuf)>,
}

impl Clone for Named {
    fn clone(&self) -> Named {
        Named {
            name: self.name.clone(),
            cert_chain: self.cert_chain.clone(),
            key: self.key.clone_key(),
            files: self.files.clone(),
        }
    }
}

impl TlsSettings {
    /// Default number of sessions kept per server TLS configuration (4,096).
    pub const DEFAULT_SESSION_CACHE_SIZE: usize = DEFAULT_SESSION_CACHE_SIZE;
    /// Maximum allowed value for [`TlsSettings::with_session_cache_size`]
    /// (1,048,576), bounding eager allocation inside `rustls`'s memory cache.
    pub const MAX_SESSION_CACHE_SIZE: usize = MAX_SESSION_CACHE_SIZE;

    /// Settings that present `cert_chain`, the server's own certificate
    /// first, proved with `key`.
    pub fn new(
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> TlsSettings {
        TlsSettings {
            cert_chain,
            key,
            files: None,
            names: Vec::new(),
            clients: Clients::default(),
            admin: Clients::default(),
            session_cache_size: Self::DEFAULT_SESSION_CACHE_SIZE,
            profile: TlsProfile::HybridPq,
            stateless_tickets: None,
            ticket_lifetime_secs: DEFAULT_TICKET_LIFETIME_SECS,
        }
    }

    /// Sets how many sessions each server TLS configuration remembers in memory
    /// for resumption (default [`TlsSettings::DEFAULT_SESSION_CACHE_SIZE`],
    /// 4,096).
    ///
    /// Setting `0` disables server-side session caching
    /// (`NoServerSessionStorage`), suppresses TLS 1.3 resumption tickets, and
    /// leaves early data disabled. Values above
    /// [`TlsSettings::MAX_SESSION_CACHE_SIZE`] are rejected when the server
    /// checks limits or starts. Listeners asking for client certificates always
    /// disable resumption regardless of this setting. This size is applied at
    /// server start; [`Server::reload_tls`](crate::Server::reload_tls) replaces
    /// only certificates and trust stores in place.
    pub fn with_session_cache_size(mut self, size: usize) -> TlsSettings {
        self.session_cache_size = size;
        self
    }

    /// The configured maximum number of TLS sessions cached in memory per
    /// server TLS configuration (`0` when disabled).
    pub fn session_cache_size(&self) -> usize {
        self.session_cache_size
    }

    /// Selects the TLS 1.3 key-exchange and cipher-suite [`TlsProfile`] for
    /// server listeners (defaults to [`TlsProfile::HybridPq`]).
    pub fn with_profile(mut self, profile: TlsProfile) -> TlsSettings {
        self.profile = profile;
        self
    }

    /// Returns the configured [`TlsProfile`].
    pub fn profile(&self) -> TlsProfile {
        self.profile
    }

    /// Enables or disables 256-bit stateless `Aes256GcmTicketer` TLS 1.3
    /// session resumption tickets (enabled by default whenever
    /// `session_cache_size > 0` and no client certificate is requested).
    pub fn with_stateless_tickets(mut self, enabled: bool) -> TlsSettings {
        self.stateless_tickets = Some(enabled);
        self
    }

    /// Whether 256-bit stateless TLS 1.3 session tickets are enabled.
    pub fn stateless_tickets(&self) -> bool {
        self.stateless_tickets
            .unwrap_or(self.session_cache_size > 0)
    }

    /// Sets the lifetime in seconds of stateless TLS 1.3 session tickets
    /// (default `7,200` seconds; rolling keys every half lifetime).
    pub fn with_ticket_lifetime_secs(mut self, secs: u32) -> TlsSettings {
        self.ticket_lifetime_secs = secs;
        self
    }

    /// Configured stateless TLS 1.3 session ticket lifetime in seconds.
    pub fn ticket_lifetime_secs(&self) -> u32 {
        self.ticket_lifetime_secs
    }

    /// Presents `cert_chain` and `key` instead to a client that asks for
    /// `name` (SNI), a DNS name compared without regard to case. A client
    /// that asks for another name, or for none, gets the default
    /// certificate. The certificate must be one for `name`, which the
    /// server checks when it starts or reloads. A name given twice keeps
    /// the later certificate.
    pub fn with_name(
        mut self,
        name: &str,
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> TlsSettings {
        self.names.push(Named {
            name: name.to_string(),
            cert_chain,
            key,
            files: None,
        });
        self
    }

    /// The same as [`TlsSettings::with_name`], with the certificate chain
    /// and its key read from PEM files, which a reload reads again.
    pub fn with_name_from_pem_files(
        mut self,
        name: &str,
        cert: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<TlsSettings, ServerError> {
        let (cert, key) = (cert.as_ref(), key.as_ref());
        let (cert_chain, read) = read_pair(cert, key)?;
        self.names.push(Named {
            name: name.to_string(),
            cert_chain,
            key: read,
            files: Some((cert.to_path_buf(), key.to_path_buf())),
        });
        Ok(self)
    }

    /// Reads a certificate chain and a private key from PEM files, which a
    /// reload reads again.
    pub fn from_pem_files(
        cert: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<TlsSettings, ServerError> {
        let (cert, key) = (cert.as_ref(), key.as_ref());
        let (cert_chain, read) = read_pair(cert, key)?;
        let mut tls = TlsSettings::new(cert_chain, read);
        tls.files = Some((cert.to_path_buf(), key.to_path_buf()));
        Ok(tls)
    }

    /// Checks the certificates of clients, on the listeners that ask for one
    /// ([`ServerConfig::client_auth`]), against the authorities `roots`:
    /// a client's certificate must chain to one of them. These replace any
    /// roots given before.
    pub fn with_client_roots(mut self, roots: Vec<CertificateDer<'static>>) -> TlsSettings {
        self.clients.roots = roots;
        self.clients.roots_file = None;
        self
    }

    /// The same as [`TlsSettings::with_client_roots`], with the roots read
    /// from a PEM file, which a reload reads again.
    pub fn with_client_roots_from_pem_file(
        mut self,
        roots: impl AsRef<Path>,
    ) -> Result<TlsSettings, ServerError> {
        let roots = roots.as_ref();
        self.clients.roots = read_roots(roots)?;
        self.clients.roots_file = Some(roots.to_path_buf());
        Ok(self)
    }

    /// Looks up the certificate of each client that presents one on the
    /// revocation lists `crls` of the client roots' authorities, and
    /// refuses it at the handshake if it is on one. With lists, a client
    /// whose authority has none among them is refused too, since whether
    /// its certificate was revoked cannot be told; only the client's own
    /// certificate is looked up. Each list must be issued by one of the
    /// client roots and signed with its key, and once there are lists,
    /// every root must have one; a list past the date it gives for the
    /// next one is refused unless [`TlsSettings::allow_stale_crls`] allows
    /// it. These replace any lists given before.
    pub fn with_client_crls(
        mut self,
        crls: Vec<CertificateRevocationListDer<'static>>,
    ) -> TlsSettings {
        self.clients.crls = crls;
        self.clients.crls_file = None;
        self
    }

    /// The same as [`TlsSettings::with_client_crls`], with the lists read
    /// from a PEM file, which a reload reads again.
    pub fn with_client_crls_from_pem_file(
        mut self,
        crls: impl AsRef<Path>,
    ) -> Result<TlsSettings, ServerError> {
        let crls = crls.as_ref();
        self.clients.crls = read_crls(crls)?;
        self.clients.crls_file = Some(crls.to_path_buf());
        Ok(self)
    }

    /// Takes a client revocation list past the date it gives for its next
    /// update, which is refused by default: a server does not start with
    /// one, a reload to one is refused, and a handshake checked against one
    /// that has gone past it since is refused, so that lists no longer kept
    /// fresh fail closed. With `allow` such a list is taken, and the
    /// certificates on it are still refused.
    pub fn allow_stale_crls(mut self, allow: bool) -> TlsSettings {
        self.clients.allow_stale = allow;
        self
    }

    /// Checks the client certificates of the operator's path, on the HTTPS
    /// listeners of [`ServerConfig::admin_listeners`], against
    /// the authorities `roots`, which are apart from the roots of the
    /// public listeners: a client whose certificate chains to one of them
    /// may ask for what the path changes. These replace any given before.
    pub fn with_admin_roots(mut self, roots: Vec<CertificateDer<'static>>) -> TlsSettings {
        self.admin.roots = roots;
        self.admin.roots_file = None;
        self
    }

    /// The same as [`TlsSettings::with_admin_roots`], with the roots read
    /// from a PEM file, which a reload reads again.
    pub fn with_admin_roots_from_pem_file(
        mut self,
        roots: impl AsRef<Path>,
    ) -> Result<TlsSettings, ServerError> {
        let roots = roots.as_ref();
        self.admin.roots = read_roots(roots)?;
        self.admin.roots_file = Some(roots.to_path_buf());
        Ok(self)
    }

    /// Looks up the certificate of each client on the operator's HTTPS
    /// listeners on the revocation lists `crls` of the admin roots'
    /// authorities, and refuses it at the handshake if it is on one. With
    /// lists, a client whose authority has none among them is refused too,
    /// since whether its certificate was revoked cannot be told; only the
    /// client's own certificate is looked up. Each list must be issued by one
    /// of the admin roots and signed with its key, and once there are lists,
    /// every root must have one; a list past the date it gives for the next
    /// one is refused unless [`TlsSettings::allow_stale_admin_crls`] allows
    /// it. These replace any lists given before.
    pub fn with_admin_crls(
        mut self,
        crls: Vec<CertificateRevocationListDer<'static>>,
    ) -> TlsSettings {
        self.admin.crls = crls;
        self.admin.crls_file = None;
        self
    }

    /// The same as [`TlsSettings::with_admin_crls`], with the lists read from
    /// a PEM file, which a reload reads again.
    pub fn with_admin_crls_from_pem_file(
        mut self,
        crls: impl AsRef<Path>,
    ) -> Result<TlsSettings, ServerError> {
        let crls = crls.as_ref();
        self.admin.crls = read_crls(crls)?;
        self.admin.crls_file = Some(crls.to_path_buf());
        Ok(self)
    }

    /// Takes an admin revocation list past the date it gives for its next
    /// update, which is refused by default: a server does not start with
    /// one, a reload to one is refused, and a handshake checked against one
    /// that has gone past it since is refused, so that lists no longer kept
    /// fresh fail closed. With `allow` such a list is taken, and the
    /// certificates on it are still refused.
    pub fn allow_stale_admin_crls(mut self, allow: bool) -> TlsSettings {
        self.admin.allow_stale = allow;
        self
    }

    /// A self-signed certificate for the given names, made now. For tests and
    /// local development only: clients must be told to accept it.
    pub fn self_signed(names: &[&str]) -> Result<TlsSettings, ServerError> {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let made = rcgen::generate_simple_self_signed(names)
            .map_err(|e| ServerError::Tls(format!("could not make a certificate: {e}")))?;
        Ok(TlsSettings::new(
            vec![made.cert.der().clone()],
            PrivateKeyDer::Pkcs8(made.key_pair.serialize_der().into()),
        ))
    }

    /// Whether any part of the settings was read from a file.
    pub(crate) fn has_files(&self) -> bool {
        self.files.is_some()
            || self.names.iter().any(|named| named.files.is_some())
            || self.clients.roots_file.is_some()
            || self.clients.crls_file.is_some()
            || self.admin.roots_file.is_some()
            || self.admin.crls_file.is_some()
    }

    /// The same settings with every part that was read from files read
    /// again; the parts that were given stay as they are.
    pub(crate) fn read_again(&self) -> Result<TlsSettings, ServerError> {
        let mut again = self.clone();
        if let Some((cert, key)) = &self.files {
            (again.cert_chain, again.key) = read_pair(cert, key)?;
        }
        for named in &mut again.names {
            if let Some((cert, key)) = &named.files {
                (named.cert_chain, named.key) = read_pair(cert, key)?;
            }
        }
        if let Some(roots) = &self.clients.roots_file {
            again.clients.roots = read_roots(roots)?;
        }
        if let Some(crls) = &self.clients.crls_file {
            again.clients.crls = read_crls(crls)?;
        }
        if let Some(roots) = &self.admin.roots_file {
            again.admin.roots = read_roots(roots)?;
        }
        if let Some(crls) = &self.admin.crls_file {
            again.admin.crls = read_crls(crls)?;
        }
        Ok(again)
    }

    /// Whether `other` checks client certificates against the same roots
    /// and lists, wherever they came from.
    pub(crate) fn same_client_roots(&self, other: &TlsSettings) -> bool {
        self.clients.same(&other.clients)
    }

    /// What client certificates are checked against, built and checked.
    pub(crate) fn client_certs(&self) -> Result<ClientCerts, ServerError> {
        if self.clients.roots.is_empty() {
            return Err(ServerError::Config(
                "client_auth names listeners that ask for a client certificate, \
                 and the TLS settings have no roots to check one against: \
                 give them with_client_roots()"
                    .into(),
            ));
        }
        ClientCerts::new(self.clients.roots.clone(), self.clients.crls())
            .map_err(|e| ServerError::Tls(format!("the client roots: {e}")))
    }

    /// Whether the settings have roots for the client certificates of the
    /// operator's path.
    pub(crate) fn has_admin_roots(&self) -> bool {
        !self.admin.roots.is_empty()
    }

    /// Whether `other` checks the client certificates of the operator's
    /// path against the same roots, wherever they came from.
    pub(crate) fn same_admin_roots(&self, other: &TlsSettings) -> bool {
        self.admin.same(&other.admin)
    }

    /// What the client certificates of the operator's path are checked
    /// against, built and checked; `None` without admin roots.
    pub(crate) fn admin_certs(&self) -> Result<Option<ClientCerts>, ServerError> {
        if self.admin.roots.is_empty() {
            return Ok(None);
        }
        ClientCerts::new(self.admin.roots.clone(), self.admin.crls())
            .map(Some)
            .map_err(|e| ServerError::Tls(format!("the admin roots: {e}")))
    }

    /// The files the client lists are read from, which a reload reads
    /// again, in place of the lists given before.
    pub(crate) fn set_client_crls_file(&mut self, crls: &Path) -> Result<(), ServerError> {
        self.clients.crls = read_crls(crls)?;
        self.clients.crls_file = Some(crls.to_path_buf());
        Ok(())
    }

    /// The files the admin lists are read from, which a reload reads
    /// again, in place of the lists given before.
    pub(crate) fn set_admin_crls_file(&mut self, crls: &Path) -> Result<(), ServerError> {
        self.admin.crls = read_crls(crls)?;
        self.admin.crls_file = Some(crls.to_path_buf());
        Ok(())
    }

    /// Whether `other` holds the same certificates and keys for the same
    /// names, wherever they came from.
    pub(crate) fn same_certificates(&self, other: &TlsSettings) -> bool {
        fn same(
            (chain, key): (&[CertificateDer<'_>], &PrivateKeyDer<'_>),
            (other_chain, other_key): (&[CertificateDer<'_>], &PrivateKeyDer<'_>),
        ) -> bool {
            chain.len() == other_chain.len()
                && chain.iter().zip(other_chain).all(|(a, b)| **a == **b)
                && key.secret_der() == other_key.secret_der()
        }
        same(
            (&self.cert_chain, &self.key),
            (&other.cert_chain, &other.key),
        ) && self.names.len() == other.names.len()
            && self.names.iter().zip(&other.names).all(|(a, b)| {
                a.name == b.name && same((&a.cert_chain, &a.key), (&b.cert_chain, &b.key))
            })
    }

    /// The table of certificates the server's handshakes choose from, with
    /// every key read and checked against its certificate.
    pub(crate) fn table(&self) -> Result<CertTable, ServerError> {
        let tls = |e: zr_transport::TransportError| ServerError::Tls(e.to_string());
        let mut table =
            CertTable::new(self.cert_chain.clone(), self.key.clone_key()).map_err(tls)?;
        for named in &self.names {
            table
                .name(&named.name, named.cert_chain.clone(), named.key.clone_key())
                .map_err(tls)?;
        }
        Ok(table)
    }
}

/// Reads a certificate chain and its private key from PEM files.
fn read_pair(
    cert: &Path,
    key: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), ServerError> {
    let cert_chain = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| ServerError::Tls(format!("{}: {e}", cert.display())))?;
    if cert_chain.is_empty() {
        return Err(ServerError::Tls(format!(
            "{}: no certificate in the file",
            cert.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| ServerError::Tls(format!("{}: {e}", key.display())))?;
    Ok((cert_chain, key))
}

/// Reads the certificates of authorities from a PEM file.
pub(crate) fn read_roots(path: &Path) -> Result<Vec<CertificateDer<'static>>, ServerError> {
    let roots = CertificateDer::pem_file_iter(path)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| ServerError::Tls(format!("{}: {e}", path.display())))?;
    if roots.is_empty() {
        return Err(ServerError::Tls(format!(
            "{}: no certificate in the file",
            path.display()
        )));
    }
    Ok(roots)
}

/// Maximum size in bytes accepted for a certificate revocation list PEM file.
pub(crate) const MAX_CRL_BYTES: usize = 16 * 1024 * 1024;

/// Reads certificate revocation lists from a regular PEM file of at most
/// [`MAX_CRL_BYTES`] bytes.
pub(crate) fn read_crls(
    path: &Path,
) -> Result<Vec<CertificateRevocationListDer<'static>>, ServerError> {
    use std::io::Read as _;

    let file = zr_io::StdDir::open_readonly_regular(path)
        .map_err(|e| ServerError::Tls(format!("{}: {e}", path.display())))?;
    let len = file
        .metadata()
        .map_err(|e| ServerError::Tls(format!("{}: {e}", path.display())))?
        .len();
    if len > MAX_CRL_BYTES as u64 {
        return Err(ServerError::Tls(format!(
            "{}: revocation list file is {len} bytes, exceeding the {MAX_CRL_BYTES}-byte limit",
            path.display()
        )));
    }
    let mut pem = Vec::new();
    file.take(MAX_CRL_BYTES as u64 + 1)
        .read_to_end(&mut pem)
        .map_err(|e| ServerError::Tls(format!("{}: {e}", path.display())))?;
    if pem.len() > MAX_CRL_BYTES {
        return Err(ServerError::Tls(format!(
            "{}: revocation list file exceeds the {MAX_CRL_BYTES}-byte limit",
            path.display()
        )));
    }
    let crls = CertificateRevocationListDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ServerError::Tls(format!("{}: {e}", path.display())))?;
    if crls.is_empty() {
        return Err(ServerError::Tls(format!(
            "{}: no revocation list in the file",
            path.display()
        )));
    }
    Ok(crls)
}

impl Clone for TlsSettings {
    fn clone(&self) -> TlsSettings {
        TlsSettings {
            cert_chain: self.cert_chain.clone(),
            key: self.key.clone_key(),
            files: self.files.clone(),
            names: self.names.clone(),
            clients: self.clients.clone(),
            admin: self.admin.clone(),
            session_cache_size: self.session_cache_size,
            profile: self.profile,
            stateless_tickets: self.stateless_tickets,
            ticket_lifetime_secs: self.ticket_lifetime_secs,
        }
    }
}

impl fmt::Debug for TlsSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.names.iter().map(|named| named.name.as_str()).collect();
        f.debug_struct("TlsSettings")
            .field("certificates", &self.cert_chain.len())
            .field("names", &names)
            .field("client_roots", &self.clients.roots.len())
            .field("client_crls", &self.clients.crls.len())
            .field("allow_stale_crls", &self.clients.allow_stale)
            .field("admin_roots", &self.admin.roots.len())
            .field("session_cache_size", &self.session_cache_size)
            .field("profile", &self.profile)
            .field("stateless_tickets", &self.stateless_tickets())
            .field("ticket_lifetime_secs", &self.ticket_lifetime_secs)
            .field("from_files", &self.has_files())
            .finish_non_exhaustive()
    }
}

/// The secret a client of the operator's path proves itself with, sent as
/// `authorization: Bearer <token>`: see [`ServerConfig::admin_token`].
///
/// It is compared in a time that does not depend on where a guess first
/// differs, and it is never shown: its `Debug` says only that it is there.
#[derive(Clone)]
pub struct AdminToken(std::sync::Arc<[u8]>);

impl AdminToken {
    /// The shortest token taken, in bytes.
    pub const MIN_LEN: usize = 16;
    /// The longest token taken, in bytes.
    pub const MAX_LEN: usize = 4096;

    /// The token `token`: from 16 to 4,096 visible ASCII characters, with
    /// no space, as an HTTP header carries it.
    pub fn new(token: impl Into<Vec<u8>>) -> Result<AdminToken, ServerError> {
        let token = token.into();
        if !(AdminToken::MIN_LEN..=AdminToken::MAX_LEN).contains(&token.len()) {
            return Err(ServerError::Config(format!(
                "the admin token has {} bytes, and must have from {} to {}",
                token.len(),
                AdminToken::MIN_LEN,
                AdminToken::MAX_LEN
            )));
        }
        if !token.iter().all(u8::is_ascii_graphic) {
            return Err(ServerError::Config(
                "the admin token must be visible ASCII characters, with no space".into(),
            ));
        }
        Ok(AdminToken(token.into()))
    }

    /// The token held in the file at `path`, with the line break that ends
    /// it, if one does, taken off.
    ///
    /// On Unix, the file is opened once without following a final-component
    /// symbolic link and must be a regular file with no group or other
    /// permission bits (`mode & 0o077 == 0`).
    pub fn from_file(path: impl AsRef<Path>) -> Result<AdminToken, ServerError> {
        let path = path.as_ref();
        #[cfg(unix)]
        let mut token = {
            use std::io::Read as _;
            use std::os::unix::fs::PermissionsExt as _;

            let mut file = zr_io::StdDir::open_readonly_nofollow(path)
                .map_err(|e| ServerError::io(format!("could not read {}", path.display()), e))?;
            let meta = file
                .metadata()
                .map_err(|e| ServerError::io(format!("could not read {}", path.display()), e))?;
            if !meta.is_file() {
                return Err(ServerError::Config(format!(
                    "admin token file {} is not a regular file",
                    path.display()
                )));
            }
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(ServerError::Config(format!(
                    "admin token file {} has mode {mode:04o}; group and other permissions must be cleared (0600 or 0400)",
                    path.display()
                )));
            }
            let mut token = Vec::new();
            file.read_to_end(&mut token)
                .map_err(|e| ServerError::io(format!("could not read {}", path.display()), e))?;
            token
        };
        #[cfg(not(unix))]
        let mut token = std::fs::read(path)
            .map_err(|e| ServerError::io(format!("could not read {}", path.display()), e))?;
        while token
            .last()
            .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
        {
            token.pop();
        }
        AdminToken::new(token)
    }

    /// Whether `given` is this token, in a time that depends on the lengths
    /// alone: every byte of the longer is looked at, whichever differ.
    pub(crate) fn matches(&self, given: &[u8]) -> bool {
        let token: &[u8] = &self.0;
        let longest = token.len().max(given.len());
        let mut differ = u8::from(token.len() != given.len());
        for i in 0..longest {
            let a = token.get(i).copied().unwrap_or(0);
            let b = given.get(i).copied().unwrap_or(0);
            differ |= a ^ b;
        }
        std::hint::black_box(differ) == 0
    }
}

impl fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminToken(..)")
    }
}

/// What a server does when one of its edge threads dies. See
/// [`ServerConfig::on_edge_failure`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum EdgeFailure {
    /// The other edges serve on: the connections they hold, and the new
    /// ones. `/healthz` answers 503 from then on and names the dead edge.
    ///
    /// On Linux, where each edge listens on sockets of its own, the system
    /// spreads new connections over the edges that are left. The HTTP/3
    /// connections of the dead edge are lost, and their clients connect
    /// again once they time out. Elsewhere the first edge alone serves
    /// HTTP/3: if it is the one that died, HTTP/3 is over, and the other
    /// edges serve TCP on.
    #[default]
    Report,
    /// The whole server stops as [`Server::shutdown`] stops it: every other
    /// edge stops taking connections, tells each one to drain at once, finishes
    /// requests already read within [`ServerConfig::shutdown_grace`], and ends.
    /// Every port then refuses connections. The [`Server`] is still there to be
    /// asked, and its health names the edge that died.
    ///
    /// [`Server`]: crate::Server
    /// [`Server::shutdown`]: crate::Server::shutdown
    Stop,
}

/// TCP keep-alive probe settings applied to accepted client sockets
/// ([`ServerConfig::tcp_keepalive`]).
///
/// Unix kernels accept keep-alive idle and interval timers in whole seconds, so
/// `idle` and `interval` must be between `1` second and
/// [`TcpKeepalive::MAX_SECONDS`] seconds (matching Linux's `MAX_TCP_KEEPIDLE`
/// and `MAX_TCP_KEEPINTVL` of 32,767 s; sub-second fractions are truncated by
/// `socket2`), and `retries` must be in `1..=TcpKeepalive::MAX_RETRIES`
/// (matching Linux's `MAX_TCP_KEEPCNT` of 127).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TcpKeepalive {
    /// Idle time before the kernel sends the first keep-alive probe
    /// (`TCP_KEEPIDLE` on Linux, `TCP_KEEPALIVE` on macOS).
    pub idle: Duration,
    /// Interval between consecutive unacknowledged keep-alive probes
    /// (`TCP_KEEPINTVL`), or `None` for the operating system default.
    pub interval: Option<Duration>,
    /// Maximum unacknowledged probes before dropping the socket
    /// (`TCP_KEEPCNT`), or `None` for the operating system default.
    pub retries: Option<u32>,
}

impl TcpKeepalive {
    /// Largest accepted `idle` or `interval` duration, in seconds (32,767 s,
    /// matching Linux's kernel limit for `TCP_KEEPIDLE` and `TCP_KEEPINTVL`).
    pub const MAX_SECONDS: u64 = 32_767;
    /// Largest accepted probe count (127, matching Linux's `TCP_KEEPCNT` limit).
    pub const MAX_RETRIES: u32 = 127;

    /// Keep-alive settings with the given `idle` duration and OS defaults for
    /// probe interval and retry count.
    pub const fn new(idle: Duration) -> TcpKeepalive {
        TcpKeepalive {
            idle,
            interval: None,
            retries: None,
        }
    }

    /// Sets the interval between consecutive unacknowledged probes.
    pub const fn with_interval(mut self, interval: Duration) -> TcpKeepalive {
        self.interval = Some(interval);
        self
    }

    /// Sets the maximum number of unacknowledged probes before closing.
    pub const fn with_retries(mut self, retries: u32) -> TcpKeepalive {
        self.retries = Some(retries);
        self
    }

    pub(crate) fn check(self) -> Result<(), ServerError> {
        let min = Duration::from_secs(1);
        let max = Duration::from_secs(Self::MAX_SECONDS);
        if self.idle < min || self.idle > max {
            return Err(ServerError::Config(format!(
                "tcp_keepalive.idle ({:?}) must be between 1s and {}s",
                self.idle,
                Self::MAX_SECONDS
            )));
        }
        if let Some(interval) = self.interval
            && (interval < min || interval > max)
        {
            return Err(ServerError::Config(format!(
                "tcp_keepalive.interval ({interval:?}) must be between 1s and {}s",
                Self::MAX_SECONDS
            )));
        }
        if let Some(retries) = self.retries
            && !(1..=Self::MAX_RETRIES).contains(&retries)
        {
            return Err(ServerError::Config(format!(
                "tcp_keepalive.retries ({retries}) must be between 1 and {}",
                Self::MAX_RETRIES
            )));
        }
        Ok(())
    }

    pub(crate) fn to_socket2(self) -> socket2::TcpKeepalive {
        let mut ka = socket2::TcpKeepalive::new().with_time(self.idle);
        #[cfg(any(
            target_os = "android",
            target_os = "dragonfly",
            target_os = "freebsd",
            target_os = "illumos",
            target_os = "ios",
            target_os = "linux",
            target_os = "macos",
            target_os = "netbsd",
            target_os = "windows",
        ))]
        {
            if let Some(interval) = self.interval {
                ka = ka.with_interval(interval);
            }
            if let Some(retries) = self.retries {
                ka = ka.with_retries(retries);
            }
        }
        ka
    }
}

/// Everything a server is set up with.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    /// Where to listen.
    pub listeners: Vec<Listener>,
    /// The listeners, by their place in [`ServerConfig::listeners`], that
    /// also answer `GET /metrics`: the counters of every partition and every
    /// edge, in the Prometheus text format. Only HTTP, HTTPS and HTTP/3
    /// listeners can.
    ///
    /// None does by default. The counters tell whoever reads them how busy
    /// the server is and how each partition fares, so they are served only
    /// where the operator puts them, such as on a listener bound to a
    /// private address (D454). See also
    /// [`ServerBuilder::listen_with_metrics`](crate::ServerBuilder::listen_with_metrics).
    pub metrics_listeners: Vec<usize>,
    /// The listeners, by their place in [`ServerConfig::listeners`], that
    /// answer `GET /healthz`, or `None` for the default placement. Only HTTP,
    /// HTTPS and HTTP/3 listeners can; duplicate or out-of-range indices are
    /// rejected at startup.
    ///
    /// When `None` (the default), `GET /healthz` is mounted on every HTTP,
    /// HTTPS and HTTP/3 listener: public listeners (those in neither
    /// [`ServerConfig::metrics_listeners`] nor
    /// [`ServerConfig::admin_listeners`]) omit free-form error, warning,
    /// panic, follower, and log-damage strings, while listeners in
    /// `metrics_listeners` or `admin_listeners` return full detail. When
    /// `Some(vec![])`, `GET /healthz` is not mounted on any listener. When
    /// `Some(indices)`, `GET /healthz` is mounted only on those listeners,
    /// with full detail. See also
    /// [`ServerBuilder::health_listeners`](crate::ServerBuilder::health_listeners)
    /// and
    /// [`ServerBuilder::listen_with_health`](crate::ServerBuilder::listen_with_health).
    pub health_listeners: Option<Vec<usize>>,
    /// The listeners, by their place in [`ServerConfig::listeners`], whose
    /// clients of the native protocol are told in the hello how keys are
    /// placed on partitions ([`RoutingHash`](zr_core::RoutingHash)), so
    /// that a client can tell which partition a key is in and send it
    /// there. Only native and HTTPS listeners can: HTTPS for a client that
    /// chooses the native protocol by ALPN.
    ///
    /// None does by default. Whoever is told can choose keys that all land
    /// on one partition, for as long as the data is kept, which the routing
    /// seed is there to stop: name only listeners whose clients the
    /// operator trusts, such as services on a private network or clients
    /// with certificates. Every native client is told the number of
    /// partitions, which is no secret. See also
    /// [`ServerBuilder::tell_routing`](crate::ServerBuilder::tell_routing).
    pub tell_routing: Vec<usize>,
    /// How many edge threads serve connections. Each takes connections from
    /// every TCP listener. On Linux each edge listens on a socket of its own,
    /// bound with `SO_REUSEPORT`, and the system spreads new connections
    /// over the edges by a hash of their addresses. Elsewhere the edges share
    /// one socket for each listener.
    ///
    /// HTTP/3 is spread the same way on Linux: each edge has a UDP socket
    /// and a QUIC endpoint of its own. A client whose address changes has
    /// its datagrams handed to another edge, which passes them on to the
    /// edge that holds its connection, known by its connection IDs.
    /// Elsewhere the first edge serves HTTP/3.
    pub edges: usize,
    /// Pin edge thread `i` to core `pin_from + i`.
    ///
    /// The runtime's threads that have no processor of their own keep off
    /// these processors only if the runtime was told them at its start:
    /// give it [`ServerConfig::edge_cores`] as
    /// [`RuntimeConfig::keep_off`].
    pub pin_from: Option<usize>,
    /// How the edge threads wait for work. `None`, the default, is the
    /// profile of the runtime the server serves.
    ///
    /// In [`Profile::Frugal`] an edge with nothing to do sleeps in its poll
    /// until a socket, a partition or a timer wakes it. In
    /// [`Profile::Latency`] it never sleeps: it polls without waiting, and
    /// takes a whole processor while it runs. Each edge must then be pinned
    /// with [`ServerConfig::pin_from`], on a system that can pin, to a
    /// processor no partition of the runtime is pinned to and that the
    /// runtime keeps its other threads off ([`RuntimeConfig::keep_off`]),
    /// which it can only where a processor is left for them (where none is,
    /// the runtime's [`Health::refused`](zr_runtime::Health::refused) names
    /// `keep_off`); otherwise the server refuses to start.
    pub profile: Option<Profile>,
    /// What the server does when one of its edge threads dies: by a panic
    /// outside any single connection (for example in `Check::change`) or
    /// because the system's poll failed. Panics inside a single connection's
    /// checks, bindings, carriers, or outcome encoding are isolated to that
    /// connection, closing only it and incrementing
    /// [`EdgeStats::connection_panics`] (and `zr_edge_connection_panics_total`).
    /// The dead edge is over either way. Its connections are closed and its
    /// listeners with them, and it is not started again. [`Server::health`]
    /// and `/healthz` name it and say why, and [`EdgeStats::dead`] and
    /// `/metrics` show it.
    ///
    /// [`EdgeFailure::Report`], the default, leaves the other edges
    /// serving. [`EdgeFailure::Stop`] stops the whole server.
    ///
    /// With one edge, which is the default for [`ServerConfig::edges`], the
    /// two come to the same: no thread is left to take connections, every
    /// port refuses them, and the process runs on. Neither setting ends the
    /// process. A program that is to end, or to start a new server, when an
    /// edge dies asks [`Server::health`] now and then (DX11110).
    ///
    /// [`Server::health`]: crate::Server::health
    /// [`EdgeStats::connection_panics`]: crate::EdgeStats::connection_panics
    /// [`EdgeStats::dead`]: crate::EdgeStats::dead
    pub on_edge_failure: EdgeFailure,
    /// The certificate, for HTTPS, HTTP/3, SMTPS and STARTTLS.
    pub tls: Option<TlsSettings>,
    /// The gateway's limits.
    pub limits: Limits,
    /// Buffer limits of each TCP connection.
    pub link: LinkLimits,
    /// Per-edge byte bound for the fixed-size TCP buffer block pool, or `0`
    /// (the default) to disable pooling and use per-connection buffers that
    /// release capacity above 1 KiB when emptied.
    ///
    /// When non-zero, each edge thread owns one lock-free pool of
    /// [`ServerConfig::BUFFER_BLOCK_SIZE`]-byte (16 KiB) blocks sized by
    /// rounding `buffer_pool` down to whole blocks. The pool's full byte
    /// capacity (`blocks * BUFFER_BLOCK_SIZE`) is charged to
    /// [`ServerConfig::memory_budget`] as a whole when the server starts, and
    /// returned when the edge stops. Idle TCP connections hold zero blocks.
    /// While an edge's pool has no free block, the edge stops reading from
    /// further TCP sockets and continues flushing outbound buffers until
    /// blocks return, then resumes deferred readable sockets in arrival order.
    ///
    /// A non-zero value below [`ServerConfig::BUFFER_BLOCK_SIZE`], above the
    /// maximum block count, or whose sum across [`ServerConfig::edges`]
    /// exceeds [`ServerConfig::memory_budget`] is rejected when the server
    /// starts.
    pub buffer_pool: usize,
    /// Per-edge byte cap on unpooled TCP/TLS transport-link buffers (receive
    /// and send queues held between sockets and carriers), or `None` (the
    /// default) for
    /// `(memory_budget / 4 / edges.max(1)).max(2 * (link.recv + link.send + 64 KiB))`.
    ///
    /// Setting `Some(0)` is rejected by [`ServerConfig::check_limits`]. Once an
    /// edge's unpooled link bytes reach [`ServerConfig::link_cap`], the edge
    /// stops reading further bytes from sockets into unpooled links and defers
    /// unpooled link writes (still writing directly to writable empty plain TCP
    /// or `kTLS` sockets) until buffered bytes drain below the cap.
    pub link_memory: Option<usize>,
    /// How many connections the kernel may queue on each listening TCP socket
    /// waiting for an edge thread to accept them (default
    /// [`ServerConfig::DEFAULT_LISTEN_BACKLOG`], 128; valid range
    /// `1..=ServerConfig::MAX_LISTEN_BACKLOG`). The operating system may cap
    /// this value (for example Linux `net.core.somaxconn`).
    pub listen_backlog: u32,
    /// Optional TCP keep-alive probe settings applied to each accepted client
    /// socket. `None` (the default) leaves keep-alive off and incurs no extra
    /// socket option call on accept.
    pub tcp_keepalive: Option<TcpKeepalive>,
    /// Optional TCP user timeout (`TCP_USER_TIMEOUT` on Linux/Android): the
    /// longest unacknowledged transmitted data may remain before the kernel
    /// forcibly closes the connection. Valid range is `1ms` through
    /// [`ServerConfig::MAX_TCP_USER_TIMEOUT`] (`u32::MAX` ms, roughly 49.7
    /// days), validated on every platform. On macOS and other systems without
    /// `TCP_USER_TIMEOUT`, this setting is accepted after validation and has
    /// no effect on the socket. `None` (the default) uses the system default
    /// with no extra socket option call on accept.
    pub tcp_user_timeout: Option<Duration>,
    /// The most connections one edge thread holds: TCP connections and the
    /// HTTP/3 connections it serves, handshakes included, counted together.
    /// Past it, a new TCP connection is closed as soon as it is accepted and
    /// a new HTTP/3 client is refused.
    pub max_connections: usize,
    /// The most connections one client address may hold on one edge thread,
    /// or `None`, the default, for no limit of its own. Past it, a new TCP
    /// connection from that address is closed as soon as it is accepted,
    /// and an HTTP/3 connection is closed, with `H3_EXCESSIVE_LOAD`, once
    /// its handshake is through.
    ///
    /// An IPv4 client is counted by its address, and an IPv6 client by the
    /// first 64 bits of its address: one IPv6 host commonly holds a whole
    /// /64 network. Each edge counts on its own, as
    /// [`ServerConfig::max_connections`] is counted, so with several edges
    /// one address may hold this many on each of them. A TCP connection
    /// counts from the moment it is accepted. An HTTP/3 connection counts
    /// once its handshake is through, which proves the address it claims:
    /// counted earlier, anyone could use up another address's connections
    /// with packets that only name it. So that nothing is served before
    /// then, a server with this limit takes no early data (0-RTT) over
    /// HTTP/3: a client that comes back waits for its handshake as a new
    /// one does.
    ///
    /// Clients that share an address, behind one proxy or one translator
    /// of addresses, share the limit too. Leave it unset where the clients
    /// are a few proxies (DX11106).
    pub max_connections_per_address: Option<usize>,
    /// The most bytes the connections may hold together for their clients,
    /// across every edge. Counted against it are:
    ///
    /// * the bodies of requests still arriving, uploads among them, on
    ///   every HTTP version, and on HTTP/2 and HTTP/3 the head kept with
    ///   each: its method, path, authority and header fields, and 64 bytes
    ///   for each field its list has room for;
    /// * on HTTP/3, the part of a header section that has arrived;
    /// * what a web binding keeps for a request while one of its steps
    ///   waits on the gateway, and the events an event stream is sent
    ///   before its response begins;
    /// * WebSocket messages, native frames and MQTT packets still arriving,
    ///   and the content of mail being received, with the input an SMTP
    ///   connection holds back;
    /// * on an MQTT connection, the password it connected with, 64 bytes for
    ///   each push that waits for its PUBACK and, for a session that is not
    ///   kept, its client identifier and the filters of its subscriptions,
    ///   64 bytes each beside the filter;
    /// * each MQTT session that is kept: 128 bytes, 16 for the caller, its
    ///   client identifier, and 64 bytes for each subscription beside its
    ///   key, from when it is kept until it ends, after its connection has
    ///   gone too;
    /// * the key of each subscription, for as long as it lasts;
    /// * output waiting for clients that read slowly, on every protocol;
    /// * the buffers of TCP and shared-memory links, as below, and the
    ///   mapping of each accepted shared-memory connection
    ///   (`2 * shm_ring_bytes + 4096` bytes, held directly against the budget
    ///   until the connection ends);
    /// * each edge's [`ServerConfig::buffer_pool`], charged whole as the
    ///   server starts.
    ///
    /// What would take the total past it is refused in its protocol's
    /// words: a request whose body is arriving is answered 503, an HTTP/2
    /// or HTTP/3 stream that would hold more is reset, an HTTP/1.1
    /// connection whose output does not fit is closed, a native connection
    /// is told `Overloaded` and closed, a subscription is refused as
    /// overloaded, a WebSocket is closed with 1013 (try again later), a mail
    /// message is answered 452 at its end, an MQTT CONNECT is answered with
    /// return code 3 and another MQTT connection is closed, and a server
    /// whose pools do not fit does not start. Connections give the bytes
    /// back as they send them and when they end. What a connection holds
    /// only while its edge works on it is not counted, so each edge may go
    /// past the budget by what one connection takes in or is given at a
    /// time. Nor is the head of an HTTP/1.1 request whose body is arriving:
    /// one on each connection, read from at most
    /// [`H1Config::max_head_bytes`].
    ///
    /// What clients send ahead of the server may not take all of it: the
    /// bodies, headers, frames, packets, messages and mail content still
    /// arriving grow only while
    /// [`ServerConfig::memory_reserve`] of the budget stays free, so that
    /// answers, subscriptions and requests that arrive whole find room
    /// however many clients hold bodies open. Past that, what arrives is
    /// refused as above.
    ///
    /// A TCP connection's buffers between its socket and its carrier are
    /// counted as well: those of its link, which [`ServerConfig::link`]
    /// bounds, and up to 64 KiB on its way to the socket. They are counted
    /// from one turn of the edge's work on the connection to the next, as
    /// far as the connection's share and the budget have room, and they
    /// make way for what the connection's own carrier asks for. So a
    /// client that does not read, or whose requests wait, takes from what
    /// the other connections may hold. Nothing is refused or closed on
    /// account of these buffers themselves. Where they find no room they
    /// are held all the same, within the link's limits, and that part of
    /// them is not counted (DX11112). What QUIC holds for HTTP/3 clients
    /// is counted as input, from the moment a client is taken in, before
    /// its handshake: for each connection,
    /// [`QuicConfig::connection_memory`], 64 KiB with the defaults (`48 KiB`
    /// fixed state plus a `16 KiB` local dynamic quantum), and for each stream
    /// the client opens, while data may still arrive on it,
    /// [`QuicConfig::stream_memory`], 1 KiB, plus dynamic buffered bytes above
    /// the connection's `16 KiB` local quantum (and excess handshake `CRYPTO`
    /// frames beyond the normal handshake allowance), within
    /// [`ServerConfig::quic_memory`] of the budget.
    /// A client there is no room for is refused, and a stream is refused
    /// with `H3_REQUEST_REJECTED` (docs/SIZING.md, "QUIC memory"; D809).
    /// The default is 1 GiB.
    pub memory_budget: usize,
    /// The part of [`ServerConfig::memory_budget`] that what clients send
    /// ahead of the server may not take, in bytes, or `None`, the default,
    /// for a quarter of the budget: 256 MiB of the default 1 GiB.
    ///
    /// A request body still arriving, on every HTTP version, with the head
    /// kept with it, a native frame, an MQTT packet or a WebSocket message
    /// not yet whole, the content of mail being received, and what QUIC
    /// holds for HTTP/3 clients are held only while the budget keeps this
    /// much free; past it, they are refused as
    /// [`ServerConfig::memory_budget`] says. Everything else may use it:
    /// answers and output waiting for clients, the keys of subscriptions,
    /// requests that arrive whole, and the rest. So clients that send
    /// bodies slowly, however many, cannot keep the server from answering
    /// on the connections it holds (D639). New HTTP/3 clients and the
    /// streams they open are input themselves, and are refused while
    /// input has taken the rest of the budget (D641).
    ///
    /// A reserve larger than the budget is refused when the server starts:
    /// nothing sent in pieces could be held.
    pub memory_reserve: Option<usize>,
    /// The most of [`ServerConfig::memory_budget`] that what QUIC holds for
    /// HTTP/3 clients may take, in bytes, or `None`, the default, for half
    /// of what input may take: 384 MiB of the default 1 GiB.
    ///
    /// Each connection a client starts and each stream it opens are
    /// charged what they may hold, not what they hold (docs/SIZING.md,
    /// "QUIC memory"), so without this part a few clients that open every
    /// stream they may could take all that input may, and refuse bodies,
    /// frames and messages sent in pieces on the other protocols. A client
    /// or a stream this part has no room for is refused as one the budget
    /// has no room for, and counted in `Refused::share` (D642). A part
    /// larger than the budget is refused when the server starts.
    pub quic_memory: Option<usize>,
    /// The most of [`ServerConfig::memory_budget`] one connection may hold,
    /// in bytes: its share. Everything a connection is charged counts
    /// against its share, however many requests, streams or WebSockets it
    /// has open. What would take a connection past its share is refused in
    /// its protocol's words, exactly as what would take the server past its
    /// budget is, while the other connections still get memory.
    ///
    /// `None`, the default, gives each connection
    /// [`ServerConfig::largest_frame`]: room for the largest request to
    /// arrive, or the largest answer to leave. With every other default
    /// that is 64 MiB, a sixteenth of the budget, so that a few
    /// connections holding bodies cannot fill what bodies may take of it
    /// (D640; it was twice that before 0.4.0). The default follows the
    /// limits it is made from, so raising one of them raises it.
    ///
    /// A share may be set lower than the largest frame. A request or an
    /// answer larger than the share is then never held whole: it is
    /// refused once it has grown past the share. An HTTP binding may name
    /// a larger body limit for a request than any limit here. The default
    /// cannot see it, so where a binding takes bodies larger than
    /// [`ServerConfig::largest_frame`], set the share by hand. See
    /// [`ServerConfig::share`].
    pub connection_share: Option<usize>,
    /// How long a new connection may take to send its first bytes or finish
    /// its TLS handshake. On plain `Smtp`, `Mqtt`, and `Native` listeners it
    /// bounds the wait for the client's first bytes, complementing carrier
    /// timeouts once bytes arrive. It also bounds the handshake that STARTTLS
    /// starts on a plain SMTP connection, counted from the STARTTLS.
    pub handshake_timeout: Duration,
    /// How long a closing connection may take to flush what it was sent.
    /// Defaults to 5 seconds and must not exceed [`ServerConfig::shutdown_grace`].
    pub linger: Duration,
    /// How long shutdown waits for draining connections to finish answering
    /// requests already read and flush their output. Defaults to 5 seconds and
    /// must be at least [`ServerConfig::linger`], checked when the server starts.
    pub shutdown_grace: Duration,
    /// Advertise HTTP/3 with `alt-svc` on HTTP/1.1 and HTTP/2 responses when
    /// there is an HTTP/3 listener.
    pub advertise_h3: bool,
    /// HTTP/1.1.
    pub h1: H1Config,
    /// HTTP/2.
    pub h2: H2Config,
    /// HTTP/3.
    pub h3: H3Config,
    /// QUIC, under HTTP/3. Its `max_connections` bounds the connections of
    /// each HTTP/3 listener on each edge on its own, within
    /// [`ServerConfig::max_connections`] and what
    /// [`ServerConfig::memory_budget`] has room for. Its `retry_above`
    /// says, for each edge, when a new client has to prove its address
    /// first. Its `max_segments`, 64 here, is how many datagrams to one
    /// client may go out in one call to the system, which splits them.
    /// Where the system cannot, they go out one at a time.
    ///
    /// The server's defaults differ from [`QuicConfig::default`] where
    /// what QUIC holds is charged to the budget (D641, D809):
    /// `receive_window` and `send_window` are 256 KiB, not 1 MiB;
    /// each connection starts at [`QuicConfig::connection_memory`] (64 KiB:
    /// 48 KiB fixed state plus a 16 KiB local dynamic quantum) and each open
    /// stream at [`QuicConfig::stream_memory`] (1 KiB), plus dynamic buffered
    /// bytes above the local quantum; `max_bidi_streams` is 32, not 128, and
    /// `max_uni_streams` 8, not 100 (HTTP/3 needs three); and `retry_above`
    /// is 16, not 1,024, bounding pre-validation handshake memory per edge.
    pub quic: QuicConfig,
    /// The HTTP handler shared by every HTTP version.
    pub web: WebLimits,
    /// The plain HTTP binding.
    pub plain: PlainConfig,
    /// The native protocol.
    pub wire: WireConfig,
    /// MQTT. Defaults to `idle_timeout = 60 s` (for `keep_alive = 0`) and
    /// `max_keep_alive = 300 s` (at most `450 s` silence). When the server's
    /// checks require a credential (`Checks::requires_credential`), `Server`
    /// sets `mqtt.require_credential = true` automatically unless overridden
    /// with `ServerBuilder::mqtt_require_credential`.
    pub mqtt: MqttConfig,
    /// SMTP.
    pub smtp: SmtpConfig,
    /// Which origins may send an HTTP request that can change state, and
    /// which hosts the HTTP listeners answer for: the policy of every
    /// HTTP, HTTPS and HTTP/3 listener that
    /// [`ServerConfig::listener_origin_policies`] does not name.
    ///
    /// The default, [`OriginPolicy::same_origin`](zr_web::OriginPolicy::same_origin),
    /// lets a browser send a command or open a WebSocket only from a page
    /// of the listener's own origin, and answers for any host. A request
    /// with no `Origin` field, as a client that is not a browser sends it,
    /// is let through, and so is one that only reads. An origin that is
    /// not let in is answered 403, and a host that is not answered for
    /// 421. See [`OriginPolicy`](zr_web::OriginPolicy) for what a policy
    /// can say, and for when letting every origin in is safe.
    pub origin_policy: zr_web::OriginPolicy,
    /// Policies for single listeners, each in place of
    /// [`ServerConfig::origin_policy`] for the listener at that place in
    /// [`ServerConfig::listeners`]. Empty by default.
    ///
    /// Only HTTP, HTTPS and HTTP/3 listeners have a policy. A server whose
    /// list names another listener, a place past the end, or one place
    /// twice does not start. See also
    /// [`ServerBuilder::listener_origin_policy`](crate::ServerBuilder::listener_origin_policy).
    pub listener_origin_policies: Vec<(usize, zr_web::OriginPolicy)>,
    /// The slowest an HTTP/3 client may be, in bytes a second, at sending a
    /// request and at taking the output of an exchange: what it moves buys
    /// more of [`H3Config::request_idle_timeout`] only at this rate, never
    /// more than that timeout at once. 1,024 by default, the default of
    /// [`H1Config::min_rate`] and [`H2Config::min_rate`], so that a client
    /// meets one rule whatever version it speaks. Zero asks for no rate:
    /// any byte then gives the whole timeout again. See
    /// [`H3Carrier::with_min_rate`](zr_h3::H3Carrier::with_min_rate).
    pub h3_min_rate: u32,
    /// How many request streams an HTTP/3 client may bring to an end early
    /// within [`ServerConfig::h3_reset_window`] before its connection is
    /// closed with `H3_EXCESSIVE_LOAD`: the defence against the rapid reset
    /// attack. 1,000 by default, the default of [`H2Config::max_resets`].
    /// See [`H3Carrier::with_reset_limit`](zr_h3::H3Carrier::with_reset_limit)
    /// for what counts.
    ///
    /// A stream refused because [`H3Config::max_request_streams`] or
    /// [`H3Config::max_partial_requests`] is reached counts too, and
    /// nothing tells an HTTP/3 client of those two limits. Keep them no
    /// lower than `quic.max_bidi_streams`, the limit a client is told of,
    /// as the defaults are (128 each). Set lower, they let a client that
    /// keeps to every limit it was told of be counted, and in the end
    /// closed; the server starts all the same, since a lower
    /// `max_partial_requests` is also a defence against clients that hold
    /// requests open.
    pub h3_max_resets: u32,
    /// The time, in nanoseconds, over which
    /// [`ServerConfig::h3_max_resets`] is counted. 30 seconds by default,
    /// the default of [`H2Config::reset_window`], and in the same unit.
    /// Zero is taken as one nanosecond.
    pub h3_reset_window: zr_core::Nanos,
    /// The listeners, by their place in [`ServerConfig::listeners`], that
    /// also serve the operator's admin paths:
    ///
    /// * Read-only: `/admin/node`, `/admin/placement`,
    ///   `/admin/members/<partition>`, `/admin/commands/<id>`.
    /// * TLS and token administration: `/admin/reload-tls`,
    ///   `/admin/rotate-token-keys`, `/admin/retire-token-keys`,
    ///   `/admin/revoke-token`, `/admin/unrevoke-token`.
    /// * Membership, view-rebuild, fencing, and loss-waiver mutations
    ///   (destructive and cluster-state-changing operations):
    ///   `/admin/members/join`, `/admin/members/change`,
    ///   `/admin/members/drop-change`, `/admin/members/drop-partition`,
    ///   `/admin/members/forget`, `/admin/members/new-group`,
    ///   `/admin/members/transfer-leadership`, `/admin/views/rebuild`,
    ///   `/admin/fence`, `/admin/unfence`, and `/admin/accept-loss`.
    ///
    /// A `GET /admin/node` answers immediately from last-published runtime
    /// state with the node's number, cluster identity, and held partitions
    /// with their roles. A `POST` on a mutating route submits work to the
    /// server's `zr-admin` thread or runtime admin queue and answers `202` at
    /// once with the reload, job, or command number; a `GET` reports its
    /// outcome (with `?id=N` on token admin routes, or via
    /// `/admin/commands/<id>` for runtime membership, view, fencing, and
    /// `accept-loss` commands). Matching `zr-ctl` subcommands call them. Only
    /// HTTP, HTTPS and HTTP/3 listeners can serve them.
    ///
    /// None does by default. Every admin listener must be bound to a loopback
    /// address (`127.0.0.0/8` or `::1`) or require a client certificate
    /// (HTTPS with [`TlsSettings::with_admin_roots`]) and an explicit identity
    /// policy ([`ServerConfig::admin_cluster_suffix`] or
    /// [`ServerConfig::admin_operators`]); a server refuses to start with an
    /// admin listener that is neither, or with duplicate indices in
    /// `admin_listeners`. Non-loopback HTTPS admin listeners enforce mandatory
    /// mutual TLS and do not accept a bearer token alone. On loopback
    /// listeners, every request still needs a credential: the token of
    /// [`ServerConfig::admin_token`], or, on an HTTPS listener, an authorized
    /// client certificate chaining to the admin roots; without one the answer
    /// is `401`. Presented client certificates are checked for a strictly valid
    /// canonical DER DNS subject alternative name matching
    /// [`ServerConfig::admin_cluster_suffix`] or
    /// [`ServerConfig::admin_operators`] when configured, or a single
    /// non-wildcard DNS SAN without a trailing dot on loopback when neither is
    /// set; unauthorized certificates are refused during the TLS handshake
    /// before any request bytes are read. A `POST` needs the
    /// header `x-zr-admin` as well, and a request with an `Origin` header is
    /// refused, so that a page in a browser cannot send one: both are answered
    /// `403`. A server with admin listeners and neither a token nor admin
    /// roots on an HTTPS one does not start, and an admin listener cannot be
    /// one of [`ServerConfig::client_auth`]. A `POST` to `/admin/reload-tls`
    /// may name new files for the revocation lists, `?client-crls=<path>`,
    /// `?peer-crls=<path>`, and `?admin-crls=<path>`, paths on the server, read
    /// with the rest. A `GET`
    /// tells why the last reload was refused, file names included. Name a
    /// listener only the operator can reach all the same. See also
    /// [`ServerBuilder::listen_with_admin`](crate::ServerBuilder::listen_with_admin).
    pub admin_listeners: Vec<usize>,
    /// The listeners, by their place in [`ServerConfig::listeners`], that
    /// ask each client for a certificate, each with whether a client that
    /// sends none is served. Only HTTPS, HTTP/3, SMTPS and SMTP, for
    /// STARTTLS, can, and [`ServerConfig::tls`] must have the roots to
    /// check the certificates against
    /// ([`TlsSettings::with_client_roots`]). A listener may be named once.
    ///
    /// None does by default. A certificate that is sent is checked against
    /// the roots and the revocation lists whatever the setting says, and
    /// one that fails the check fails the handshake. The name of a
    /// certificate that passes, its first email address, DNS name or URI
    /// among its subject alternative names, or else its subject's common
    /// name, is handed to the gateway with the connection, in its
    /// `ConnState`. These listeners resume no session and take no early
    /// data, so that every connection's certificate is checked in full. See
    /// also
    /// [`ServerBuilder::listen_with_client_auth`](crate::ServerBuilder::listen_with_client_auth).
    pub client_auth: Vec<(usize, ClientAuth)>,
    /// Whether a client certificate with no subject alternative names is
    /// known by the common name of its subject. Off by default: a common
    /// name is a label, not a name an authority vouches for in the way it
    /// does for an alternative name, and the name is handed on as a
    /// credential. With it off, such a certificate passes the handshake and
    /// its connection has no verified name.
    pub client_common_name: bool,
    /// The token the operator's path asks for, on loopback listeners of
    /// [`ServerConfig::admin_listeners`]: **every** `/admin/*` request
    /// (`GET`, `HEAD`, and `POST`) requires a credential — either this token
    /// as `authorization: Bearer <token>` (accepted **only on loopback** admin
    /// listeners) or a connection whose client certificate chains to the admin
    /// roots ([`TlsSettings::with_admin_roots`]). One of the two is needed for
    /// a server with admin listeners to start. See also
    /// [`ServerBuilder::admin_token`](crate::ServerBuilder::admin_token).
    pub admin_token: Option<AdminToken>,
    /// The most the wall clocks of a group's nodes may differ by. A revoke
    /// kept in the log ([`Server::revoke_token`](crate::Server::revoke_token))
    /// is held this much longer than its token could pass: its entry ends
    /// by the clock of partition 0's primary, and a node whose clock is
    /// behind that one still refuses the token until its own clock has
    /// passed the end. 1 second by default; a group whose clocks may differ
    /// by more must say so here.
    pub clock_skew: Duration,
    /// Optional cluster DNS suffix (for example `"zr.example.net"`) used on
    /// HTTPS listeners in [`ServerConfig::admin_listeners`] to authorize node
    /// client certificates naming `n<number>.<suffix>` (`0..=65,534`,
    /// canonical decimal without leading zeros, exactly one such DNS SAN, and
    /// no wildcard directly under the suffix). `None` by default.
    pub admin_cluster_suffix: Option<String>,
    /// Explicit DNS names of authorized operator client certificates accepted
    /// on HTTPS listeners in [`ServerConfig::admin_listeners`] (non-wildcard
    /// DNS names, compared without regard to ASCII case; a certificate must
    /// carry exactly one matching DNS SAN and no wildcard). Empty by default.
    ///
    /// When both `admin_cluster_suffix` and `admin_operators` are unset
    /// (permitted only on loopback HTTPS admin listeners), a client
    /// certificate chaining to [`TlsSettings::with_admin_roots`] must carry
    /// **exactly one** strictly valid canonical DER non-wildcard DNS SAN
    /// without a trailing dot.
    pub admin_operators: Vec<String>,
    /// Optional Unix-domain socket path for local shared-memory native (`zr1`)
    /// connections. `None` by default.
    ///
    /// When set, the server binds a Unix stream socket at this path with
    /// permissions [`ServerConfig::shm_socket_mode`] (default `0o600`), refuses
    /// symlinks or non-socket files at the path, removes only stale sockets
    /// with no live listener, authenticates peers with
    /// [`ServerConfig::shm_peer_uid`], and serves the unchanged native (`zr1`)
    /// protocol over per-connection shared-memory ring pairs. Operators should
    /// place `shm_path` inside an owner-only (`0o700`) directory so other local
    /// users cannot race path replacements between `bind` and `chmod`.
    pub shm_path: Option<PathBuf>,
    /// Per-ring byte capacity (`c2s` and `s2c`) for shared-memory connections
    /// accepted on [`ServerConfig::shm_path`]. Must be a power of two in
    /// `4 KiB..=64 MiB`. Each accepted shared-memory connection charges its
    /// mapping (`2 * shm_ring_bytes + 4096` bytes) directly against
    /// [`ServerConfig::memory_budget`] until the connection ends. Defaults to
    /// [`ServerConfig::DEFAULT_SHM_RING_BYTES`] (256 KiB).
    pub shm_ring_bytes: usize,
    /// Maximum single-frame payload bytes for shared-memory rings accepted on
    /// [`ServerConfig::shm_path`]. Must be in `1..=shm_ring_bytes - 4`.
    /// Defaults to [`ServerConfig::DEFAULT_SHM_MAX_FRAME`] (64 KiB).
    pub shm_max_frame: usize,
    /// Wakeup mode offered to shared-memory clients on
    /// [`ServerConfig::shm_path`]. When `None` (the default), selects
    /// [`ShmWakeMode::None`] (busy-poll) under [`Profile::Latency`] and
    /// [`ShmWakeMode::Enabled`] (unidirectional split pipes) under
    /// [`Profile::Frugal`].
    pub shm_wake: Option<ShmWakeMode>,
    /// Kernel-verified Unix peer UID authorization rule for shared-memory
    /// clients on [`ServerConfig::shm_path`]. Defaults to
    /// [`PeerUidRule::SameAsOwner`].
    ///
    /// Only Linux seals the shared memory against a client that truncates
    /// it, which would end the server with `SIGBUS`. On every other platform
    /// the rule must admit only the server's own user
    /// ([`PeerUidRule::SameAsOwner`], or [`PeerUidRule::Exact`] naming that
    /// user); the server refuses to start otherwise.
    pub shm_peer_uid: PeerUidRule,
    /// POSIX permission mode applied to the Unix-domain socket at
    /// [`ServerConfig::shm_path`] before listening. Defaults to
    /// [`ServerConfig::DEFAULT_SHM_SOCKET_MODE`] (`0o600`, owner read/write
    /// only). Must be in `1..=0o777`.
    pub shm_socket_mode: u32,
    /// Whether native TCP/TLS (`zr1`) connections may attach to a partition's
    /// serving thread via the partition-affine capability and `ATTACH` frame.
    ///
    /// Off (`false`) by default. When enabled, the server mounts a resident on
    /// every partition thread, reserves one reusable resident port per
    /// partition from the runtime's `max_edges`, and builds check instances for
    /// both edges and partition residents (`edges + partitions` total).
    pub attach_to_partitions: bool,
    /// Maximum number of attached connections one partition may hold at once
    /// (waiting in its dock or adopted on its thread) when
    /// [`ServerConfig::attach_to_partitions`] is enabled.
    ///
    /// Defaults to [`ServerConfig::DEFAULT_MAX_ATTACHED`] (`1_024`). Must be at
    /// least `1` when [`ServerConfig::attach_to_partitions`] is `true`.
    pub max_attached: usize,
    /// Optional structured operational event sink.
    ///
    /// When unset ([`EventSinkHandle::none`]), [`Server::builder`](crate::Server::builder)
    /// inherits the runtime's event sink automatically unless overridden with
    /// [`ServerBuilder::event_sink`](crate::ServerBuilder::event_sink).
    pub event_sink: EventSinkHandle,
    /// Enables always-on per-edge and per-resident request latency histograms
    /// (`AtomicHistogram`). Defaults to `true`.
    ///
    /// When `false`, edge and resident threads skip completion clock reads and
    /// histogram updates (per-stage timestamps behind the `latency-breakdown`
    /// feature remain unaffected).
    pub latency_histograms: bool,
}

impl ServerConfig {
    /// Default TCP listen backlog per listening socket (128).
    pub const DEFAULT_LISTEN_BACKLOG: u32 = 128;
    /// Maximum accepted [`ServerConfig::listen_backlog`] value (65,535).
    pub const MAX_LISTEN_BACKLOG: u32 = 65_535;
    /// Maximum accepted [`ServerConfig::tcp_user_timeout`] value
    /// (`u32::MAX` milliseconds, matching Linux's 32-bit `c_uint` option).
    pub const MAX_TCP_USER_TIMEOUT: Duration = Duration::from_millis(u32::MAX as u64);
    /// The fixed size of one block in [`ServerConfig::buffer_pool`]: 16 KiB.
    pub const BUFFER_BLOCK_SIZE: usize = BLOCK_SIZE;
    /// Default per-ring byte capacity for shared-memory connections (256 KiB).
    pub const DEFAULT_SHM_RING_BYTES: usize = DEFAULT_RING_CAP;
    /// Default maximum single-frame payload bytes for shared-memory connections (64 KiB).
    pub const DEFAULT_SHM_MAX_FRAME: usize = DEFAULT_MAX_FRAME;
    /// Default POSIX permission mode for the shared-memory Unix socket (`0o600`).
    pub const DEFAULT_SHM_SOCKET_MODE: u32 = 0o600;
    /// Default maximum attached connections per partition (1,024).
    pub const DEFAULT_MAX_ATTACHED: usize = 1_024;

    /// Shared-memory ring configuration derived from [`ServerConfig::shm_ring_bytes`]
    /// and [`ServerConfig::shm_max_frame`].
    pub(crate) fn shm_config(&self) -> ShmConfig {
        ShmConfig {
            ring_cap: self.shm_ring_bytes,
            max_frame: self.shm_max_frame,
        }
    }

    /// Effective shared-memory wakeup mode offered for `profile`.
    pub(crate) fn effective_shm_wake(&self, profile: Profile) -> ShmWakeMode {
        self.shm_wake.unwrap_or(match profile {
            Profile::Latency => ShmWakeMode::None,
            Profile::Frugal => ShmWakeMode::Enabled,
        })
    }

    /// Exact byte capacity allocated for one edge's buffer pool after rounding
    /// [`ServerConfig::buffer_pool`] down to whole blocks.
    pub(crate) fn pool_bytes(&self) -> usize {
        (self.buffer_pool / BLOCK_SIZE) * BLOCK_SIZE
    }

    /// The largest single request or answer the configuration allows, in
    /// bytes: the largest of the gateway's payload and blob limits, the
    /// native protocol's three frame limits, the HTTP body, blob and
    /// WebSocket message limits, the header limits of the three HTTP
    /// versions, the SMTP message limit and the MQTT packet limit. With
    /// the defaults it is the native protocol's blob frame limit, 64 MiB
    /// plus 65,599 bytes.
    pub fn largest_frame(&self) -> usize {
        let header_list = usize::try_from(self.h2.max_header_list_size).unwrap_or(usize::MAX);
        [
            self.limits.max_payload,
            self.limits.max_blob,
            self.wire.max_frame,
            self.wire.max_batch_frame,
            self.wire.max_blob_frame,
            self.web.max_body,
            self.web.max_ws_message,
            self.plain.max_body,
            self.plain.max_blob,
            self.h1.max_head_bytes,
            header_list,
            self.h2.max_header_block_size,
            self.h3.max_field_section_size,
            self.smtp.max_message_size,
            self.mqtt.max_packet,
        ]
        .into_iter()
        .max()
        .unwrap_or(0)
    }

    /// The share of [`ServerConfig::memory_budget`] each connection gets,
    /// in bytes: [`ServerConfig::connection_share`] where it is set, and
    /// otherwise [`ServerConfig::largest_frame`].
    pub fn share(&self) -> usize {
        self.connection_share
            .unwrap_or_else(|| self.largest_frame())
    }

    /// The part of [`ServerConfig::memory_budget`] kept from what clients
    /// send ahead of the server, in bytes:
    /// [`ServerConfig::memory_reserve`] where it is set, and otherwise a
    /// quarter of the budget.
    pub fn reserve(&self) -> usize {
        self.memory_reserve.unwrap_or(self.memory_budget / 4)
    }

    /// The part of [`ServerConfig::memory_budget`] what QUIC holds for
    /// HTTP/3 clients may take, in bytes: [`ServerConfig::quic_memory`]
    /// where it is set, and otherwise half of what input may take.
    pub fn quic_part(&self) -> usize {
        self.quic_memory
            .unwrap_or_else(|| self.memory_budget.saturating_sub(self.reserve()) / 2)
    }

    /// Per-edge byte cap for unpooled TCP/TLS link buffers:
    /// [`ServerConfig::link_memory`] where set, and otherwise
    /// `(memory_budget / 4 / edges.max(1)).max(2 * (link.recv + link.send + 64 KiB))`.
    pub fn link_cap(&self) -> usize {
        self.link_memory.unwrap_or_else(|| {
            let one_link = self
                .link
                .recv
                .saturating_add(self.link.send)
                .saturating_add(64 * 1024);
            (self.memory_budget / 4 / self.edges.max(1)).max(one_link.saturating_mul(2))
        })
    }

    /// The server's memory budget, with its reserve.
    pub(crate) fn budget(&self) -> Budget {
        Budget::with_reserve(self.memory_budget, self.reserve())
    }

    /// Checks that the native protocol's frames hold every request the
    /// gateway allows, when a listener speaks it (`Native`, or `Https`,
    /// which carries it too): a message with the longest name, key,
    /// credential and payload must fit `wire.max_frame`, and the largest
    /// blob with its credential must fit `wire.max_blob_frame`. Otherwise
    /// a client would be sent off for a request the gateway takes, so a
    /// server with such settings does not start, and the error names the
    /// two settings that disagree.
    ///
    /// Whatever the listeners speak, `limits.max_in_flight` and
    /// `limits.max_subscriptions` together may be no more than `u32::MAX`,
    /// what a connection counts its waiting requests in, and `shutdown_grace`
    /// must be at least `linger`.
    pub fn check_limits(&self) -> Result<(), ServerError> {
        if !(1..=Self::MAX_LISTEN_BACKLOG).contains(&self.listen_backlog) {
            return Err(ServerError::Config(format!(
                "listen_backlog ({}) must be between 1 and {}",
                self.listen_backlog,
                Self::MAX_LISTEN_BACKLOG
            )));
        }
        if let Some(keepalive) = self.tcp_keepalive {
            keepalive.check()?;
        }
        if let Some(timeout) = self.tcp_user_timeout
            && (timeout < Duration::from_millis(1) || timeout > Self::MAX_TCP_USER_TIMEOUT)
        {
            return Err(ServerError::Config(format!(
                "tcp_user_timeout ({timeout:?}) must be between 1ms and {}ms",
                u32::MAX
            )));
        }
        if let Some(tls) = &self.tls
            && tls.session_cache_size > TlsSettings::MAX_SESSION_CACHE_SIZE
        {
            return Err(ServerError::Config(format!(
                "tls session_cache_size ({}) exceeds the maximum of {}",
                tls.session_cache_size,
                TlsSettings::MAX_SESSION_CACHE_SIZE
            )));
        }
        if self.reserve() > self.memory_budget {
            return Err(ServerError::Config(format!(
                "memory_reserve ({}) is larger than memory_budget ({}): no request body, frame \
                 or message sent in pieces could be held",
                self.reserve(),
                self.memory_budget
            )));
        }
        if self.quic_part() > self.memory_budget {
            return Err(ServerError::Config(format!(
                "quic_memory ({}) is larger than memory_budget ({})",
                self.quic_part(),
                self.memory_budget
            )));
        }
        if self.link_memory == Some(0) {
            return Err(ServerError::Config(
                "link_memory must be at least 1 byte when set".into(),
            ));
        }
        if self.shutdown_grace < self.linger {
            return Err(ServerError::Config(format!(
                "shutdown_grace ({:?}) is less than linger ({:?}): a closing connection cannot \
                 linger past shutdown_grace",
                self.shutdown_grace, self.linger
            )));
        }
        if self.buffer_pool > 0 {
            if self.buffer_pool < BLOCK_SIZE {
                return Err(ServerError::Config(format!(
                    "buffer_pool ({}) is smaller than one block ({BLOCK_SIZE} bytes); set 0 to \
                     disable or at least {BLOCK_SIZE}",
                    self.buffer_pool
                )));
            }
            if self.buffer_pool / BLOCK_SIZE > MAX_BLOCKS {
                return Err(ServerError::Config(format!(
                    "buffer_pool ({}) exceeds the maximum of {MAX_BLOCKS} blocks of {BLOCK_SIZE} \
                     bytes",
                    self.buffer_pool
                )));
            }
            let edges = self.edges.max(1);
            let total = edges.checked_mul(self.buffer_pool);
            if total.is_none_or(|bytes| bytes > self.memory_budget) {
                return Err(ServerError::Config(format!(
                    "buffer_pool ({}) across {edges} edge(s) exceeds memory_budget ({})",
                    self.buffer_pool, self.memory_budget
                )));
            }
        }
        if !self.limits.counts_in_32_bits() {
            return Err(ServerError::Config(format!(
                "limits.max_in_flight {} and limits.max_subscriptions {} together are more \
                 than {}, the most a connection counts",
                self.limits.max_in_flight,
                self.limits.max_subscriptions,
                u32::MAX
            )));
        }
        if let Some(path) = &self.shm_path {
            if path.as_os_str().is_empty() {
                return Err(ServerError::Config("shm_path must not be empty".into()));
            }
            self.shm_config()
                .validate()
                .map_err(|e| ServerError::Config(format!("shm ring settings: {e}")))?;
            if !(1..=0o777).contains(&self.shm_socket_mode) {
                return Err(ServerError::Config(format!(
                    "shm_socket_mode ({:#o}) must be between 0o1 and 0o777",
                    self.shm_socket_mode
                )));
            }
            // The edges make their mappings with no directory, as the default
            // raw configuration does.
            let edge_side = ShmRawServerConfig {
                peer_uid: self.shm_peer_uid,
                ..ShmRawServerConfig::default()
            };
            if edge_side.check_peer_uid().is_err() {
                return Err(ServerError::Config(format!(
                    "shm_peer_uid ({:?}) must admit only the server's own user on this \
                     platform: its shared memory cannot be sealed against a client that \
                     truncates it; use PeerUidRule::SameAsOwner",
                    self.shm_peer_uid
                )));
            }
        }
        if self.attach_to_partitions && self.max_attached == 0 {
            return Err(ServerError::Config(
                "max_attached must be at least 1 when attach_to_partitions is enabled".into(),
            ));
        }
        let native = self
            .listeners
            .iter()
            .any(|l| matches!(l.protocol, Protocol::Native | Protocol::Https))
            || self.shm_path.is_some();
        if !native {
            return Ok(());
        }
        let limits = &self.limits;
        let frame = self.wire.limits();
        // A frame's length counts its type byte.
        let message = zr_gateway::codec::max_message_len(
            limits.max_name,
            limits.max_key,
            limits.max_credential,
            limits.max_payload,
        )
        .saturating_add(1);
        if message > frame.max_frame {
            return Err(ServerError::Config(format!(
                "the gateway allows a message of up to {message} bytes as a frame \
                 (limits.max_payload {}, max_name {}, max_key {}, max_credential {}), \
                 more than wire.max_frame {}",
                limits.max_payload,
                limits.max_name,
                limits.max_key,
                limits.max_credential,
                frame.max_frame
            )));
        }
        // The type byte, a request id, the length of the credential, the
        // longest credential a blob frame carries, and the blob.
        let credential = limits
            .max_credential
            .min(zr_wire::frame::MAX_BLOB_CREDENTIAL);
        let blob = (1 + 8 + 2 + credential).saturating_add(limits.max_blob);
        if blob > frame.max_blob_frame {
            return Err(ServerError::Config(format!(
                "the gateway allows a blob of up to {blob} bytes as a frame \
                 (limits.max_blob {}, max_credential {}), more than wire.max_blob_frame {}",
                limits.max_blob, limits.max_credential, frame.max_blob_frame
            )));
        }
        Ok(())
    }

    /// Checks [`ServerConfig::admin_listeners`], [`ServerConfig::admin_cluster_suffix`],
    /// and [`ServerConfig::admin_operators`].
    ///
    /// Every admin listener must refer to a distinct configured HTTP, HTTPS, or
    /// HTTP/3 listener, must not also appear in [`ServerConfig::client_auth`],
    /// must be bound to a loopback address (`127.0.0.0/8` or `::1`) or require
    /// a client certificate (HTTPS with [`TlsSettings::with_admin_roots`])
    /// paired with [`ServerConfig::admin_cluster_suffix`] or
    /// [`ServerConfig::admin_operators`], and must have a credential to verify
    /// (`admin_token` on loopback, or HTTPS admin roots).
    pub fn check_admin_listeners(&self) -> Result<(), ServerError> {
        let _ = crate::admin::AdminCertPolicy::from_config(
            self.admin_cluster_suffix.as_deref(),
            &self.admin_operators,
        )?;
        let admin_roots = self.tls.as_ref().is_some_and(TlsSettings::has_admin_roots);
        let has_identity_policy =
            self.admin_cluster_suffix.is_some() || !self.admin_operators.is_empty();
        for (i, &at) in self.admin_listeners.iter().enumerate() {
            if self.admin_listeners[..i].contains(&at) {
                return Err(ServerError::Config(format!(
                    "admin_listeners names listener {at} twice"
                )));
            }
            let Some(listener) = self.listeners.get(at) else {
                return Err(ServerError::Config(format!(
                    "admin_listeners names listener {at}, but there are only {}",
                    self.listeners.len()
                )));
            };
            if !matches!(
                listener.protocol,
                Protocol::Http | Protocol::Https | Protocol::Http3
            ) {
                return Err(ServerError::Config(format!(
                    "listener {at} speaks {:?}, which cannot answer {}",
                    listener.protocol,
                    crate::admin::RELOAD_TLS
                )));
            }
            if self.client_auth.iter().any(|&(was, _)| was == at) {
                return Err(ServerError::Config(format!(
                    "listener {at} serves the operator's path, which checks the admin roots, \
                     not those of client_auth: give the operator a listener of its own"
                )));
            }
            let is_loopback = listener.addr.ip().is_loopback();
            let has_mtls = admin_roots && listener.protocol == Protocol::Https;
            if !is_loopback && !has_mtls {
                return Err(ServerError::Config(format!(
                    "admin listener {at} ({:?} on {}) is neither bound to a loopback address nor \
                     configured to require a client certificate: every admin listener must bind \
                     to a loopback address (127.0.0.0/8 or ::1) or speak HTTPS with admin roots \
                     (with_admin_roots())",
                    listener.protocol, listener.addr
                )));
            }
            if !is_loopback && !has_identity_policy {
                return Err(ServerError::Config(format!(
                    "non-loopback admin listener {at} (on {}) requires an explicit client \
                     certificate identity policy: set admin_cluster_suffix or admin_operators",
                    listener.addr
                )));
            }
            if self.admin_token.is_none() && !has_mtls {
                return Err(ServerError::Config(format!(
                    "listener {at} serves the operator's path ({:?}) and has no credential to \
                     ask for: give admin_token, or admin roots on an HTTPS listener",
                    listener.protocol
                )));
            }
        }
        Ok(())
    }

    /// The processors the edges are pinned to, from
    /// [`pin_from`](ServerConfig::pin_from), one for each of the
    /// [`edges`](ServerConfig::edges); none when it is not set. For the
    /// runtime the server is to serve, as [`RuntimeConfig::keep_off`], so
    /// that the threads the runtime starts unpinned keep off them.
    pub fn edge_cores(&self) -> CoreSet {
        let Some(first) = self.pin_from else {
            return CoreSet::new();
        };
        (0..self.edges)
            .map_while(|edge| first.checked_add(edge))
            .collect()
    }

    /// The profile the edges run in, given the settings of the runtime the
    /// server serves, checked: in the latency profile each edge must be
    /// pinned, where pinning can be done, away from every partition's
    /// processor, since both would spin there, and on a processor the
    /// runtime keeps its other threads off, which would take turns with it.
    pub(crate) fn edge_profile(
        &self,
        runtime: &RuntimeConfig,
        can_pin: bool,
    ) -> Result<Profile, ServerError> {
        let profile = self.profile.unwrap_or(runtime.profile);
        if profile != Profile::Latency {
            return Ok(profile);
        }
        let Some(first) = self.pin_from else {
            return Err(ServerError::Config(
                "the latency profile takes a processor for each edge: set pin_from".into(),
            ));
        };
        if !can_pin {
            return Err(ServerError::Config(
                "this system cannot pin a thread to a processor, and the latency profile needs \
                 each edge pinned"
                    .into(),
            ));
        }
        if let Some(partitions) = runtime.pin_from {
            for edge in 0..self.edges {
                let core = first.saturating_add(edge);
                let partition = core.wrapping_sub(partitions);
                if core >= partitions && partition < runtime.partitions as usize {
                    return Err(ServerError::Config(format!(
                        "edge {edge} would be pinned to processor {core}, which partition \
                         {partition} is pinned to"
                    )));
                }
            }
        }
        for edge in 0..self.edges {
            let core = first.saturating_add(edge);
            if !runtime.keep_off.contains(core) {
                return Err(ServerError::Config(format!(
                    "edge {edge} would be pinned to processor {core}, which the runtime's other \
                     threads do not keep off: start the runtime with the edges' processors \
                     (ServerConfig::edge_cores) in RuntimeConfig::keep_off"
                )));
            }
        }
        Ok(profile)
    }

    /// Refuses edges in the latency profile where the runtime, which was
    /// told to keep its threads that are not pinned off them, could not:
    /// its partitions and its `keep_off` took every processor it may run
    /// on, so it put those threads on the processors of `keep_off`, and its
    /// health names `keep_off` (a frugal runtime does; a latency one refuses
    /// to start). `refused` is the runtime's
    /// [`Health::refused`](zr_runtime::Health::refused), and `allowed` the
    /// processors it may run on, where the system says.
    pub(crate) fn edge_room(
        &self,
        runtime: &RuntimeConfig,
        refused: &[(&'static str, String)],
        allowed: Option<&CoreSet>,
    ) -> Result<(), ServerError> {
        if !refused.iter().any(|(setting, _)| *setting == "keep_off") {
            return Ok(());
        }
        let within = |core: &usize| allowed.is_none_or(|allowed| allowed.contains(*core));
        let partitions: CoreSet = runtime
            .pin_from
            .map(|first| {
                (0..runtime.partitions as usize)
                    .map(|partition| first.saturating_add(partition))
                    .filter(within)
                    .collect()
            })
            .unwrap_or_default();
        let mut taken = partitions;
        for core in runtime.keep_off.iter().chain(self.edge_cores().iter()) {
            if within(&core) {
                taken.insert(core);
            }
        }
        let may = allowed.map_or_else(
            || "processors the system does not name".to_string(),
            |allowed| format!("{} ({allowed})", allowed.len()),
        );
        Err(ServerError::Config(format!(
            "edges in the latency profile would take turns with the runtime's threads that are \
             not pinned, which share the processors keep_off names ({}) because the runtime's \
             partitions and those take every processor it may run on: {} processors are needed \
             (one for each of its {} pinned partitions and of the {} others that keep_off and \
             the edges name, and one more for those threads), and it may run on {may}",
            runtime.keep_off,
            taken.len() + 1,
            partitions.len(),
            taken.len() - partitions.len(),
        )))
    }
}

impl Default for ServerConfig {
    fn default() -> ServerConfig {
        ServerConfig {
            listeners: Vec::new(),
            metrics_listeners: Vec::new(),
            health_listeners: None,
            tell_routing: Vec::new(),
            edges: 1,
            pin_from: None,
            profile: None,
            on_edge_failure: EdgeFailure::Report,
            tls: None,
            limits: Limits::default(),
            link: LinkLimits::default(),
            buffer_pool: 0,
            link_memory: None,
            listen_backlog: Self::DEFAULT_LISTEN_BACKLOG,
            tcp_keepalive: None,
            tcp_user_timeout: None,
            max_connections: 100_000,
            max_connections_per_address: None,
            memory_budget: 1 << 30,
            memory_reserve: None,
            quic_memory: None,
            connection_share: None,
            handshake_timeout: Duration::from_secs(10),
            linger: Duration::from_secs(5),
            shutdown_grace: Duration::from_secs(5),
            advertise_h3: true,
            h1: H1Config::default(),
            h2: H2Config::default(),
            h3: H3Config::default(),
            quic: QuicConfig {
                receive_window: 256 * 1024,
                send_window: 256 * 1024,
                max_bidi_streams: 32,
                max_uni_streams: 8,
                retry_above: Some(16),
                max_segments: 64,
                ..QuicConfig::default()
            },
            web: WebLimits::default(),
            plain: PlainConfig::default(),
            wire: WireConfig::default(),
            mqtt: MqttConfig::default(),
            smtp: SmtpConfig::default(),
            origin_policy: zr_web::OriginPolicy::same_origin(),
            listener_origin_policies: Vec::new(),
            h3_min_rate: 1024,
            h3_max_resets: 1000,
            h3_reset_window: 30_000_000_000,
            admin_listeners: Vec::new(),
            client_auth: Vec::new(),
            client_common_name: false,
            admin_token: None,
            clock_skew: Duration::from_secs(1),
            admin_cluster_suffix: None,
            admin_operators: Vec::new(),
            shm_path: None,
            shm_ring_bytes: Self::DEFAULT_SHM_RING_BYTES,
            shm_max_frame: Self::DEFAULT_SHM_MAX_FRAME,
            shm_wake: None,
            shm_peer_uid: PeerUidRule::SameAsOwner,
            shm_socket_mode: Self::DEFAULT_SHM_SOCKET_MODE,
            attach_to_partitions: false,
            max_attached: Self::DEFAULT_MAX_ATTACHED,
            event_sink: EventSinkHandle::none(),
            latency_histograms: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_share_is_the_largest_frame_the_configuration_allows() {
        let config = ServerConfig::default();
        assert_eq!(config.connection_share, None);
        assert_eq!(config.largest_frame(), (64 << 20) + 65_599);
        assert_eq!(config.share(), (64 << 20) + 65_599);
        // Eleven connections holding a whole share of bodies each fit in
        // what input may take of the budget; a twelfth does not.
        let input = config.memory_budget - config.reserve();
        assert_eq!(input / config.share(), 11);
    }

    #[test]
    fn the_default_reserve_is_a_quarter_of_the_budget_and_one_past_the_budget_is_refused() {
        let mut config = ServerConfig::default();
        assert_eq!(config.memory_reserve, None);
        assert_eq!(config.reserve(), 256 << 20);
        config.memory_budget = 1000;
        assert_eq!(config.reserve(), 250);
        config.memory_reserve = Some(1000);
        assert_eq!(config.reserve(), 1000);
        assert!(config.check_limits().is_ok());
        config.memory_reserve = Some(1001);
        let err = config.check_limits().unwrap_err().to_string();
        assert!(err.contains("memory_reserve (1001)"), "{err}");
        assert!(err.contains("memory_budget (1000)"), "{err}");
    }

    #[test]
    fn the_default_quic_part_is_half_of_what_input_may_take_and_one_past_the_budget_is_refused() {
        let mut config = ServerConfig::default();
        assert_eq!(config.quic_memory, None);
        assert_eq!(config.quic_part(), 384 << 20);
        config.memory_budget = 1000;
        assert_eq!(config.quic_part(), 375);
        config.quic_memory = Some(1000);
        assert!(config.check_limits().is_ok());
        config.quic_memory = Some(1001);
        let err = config.check_limits().unwrap_err().to_string();
        assert!(err.contains("quic_memory (1001)"), "{err}");
    }

    #[test]
    fn the_default_share_follows_every_limit_it_is_made_from() {
        // Each limit in turn, raised past all the others.
        let raised: [fn(&mut ServerConfig, usize); 15] = [
            |c, n| c.limits.max_payload = n,
            |c, n| c.limits.max_blob = n,
            |c, n| c.wire.max_frame = n,
            |c, n| c.wire.max_batch_frame = n,
            |c, n| c.wire.max_blob_frame = n,
            |c, n| c.web.max_body = n,
            |c, n| c.web.max_ws_message = n,
            |c, n| c.plain.max_body = n,
            |c, n| c.plain.max_blob = n,
            |c, n| c.h1.max_head_bytes = n,
            |c, n| c.h2.max_header_list_size = n as u32,
            |c, n| c.h2.max_header_block_size = n,
            |c, n| c.h3.max_field_section_size = n,
            |c, n| c.smtp.max_message_size = n,
            |c, n| c.mqtt.max_packet = n,
        ];
        for (at, raise) in raised.iter().enumerate() {
            let mut config = ServerConfig::default();
            let large = 1 << 30;
            raise(&mut config, large);
            assert_eq!(config.largest_frame(), large, "limit {at}");
            assert_eq!(config.share(), large, "limit {at}");
        }
        // Lowering every limit lowers it too.
        let mut config = ServerConfig::default();
        for raise in &raised {
            raise(&mut config, 1000);
        }
        assert_eq!((config.largest_frame(), config.share()), (1000, 1000));
    }

    #[test]
    fn a_share_that_is_set_is_the_share_and_the_largest_never_wraps() {
        let mut config = ServerConfig {
            connection_share: Some(4096),
            ..ServerConfig::default()
        };
        assert_eq!(config.share(), 4096);
        config.connection_share = None;
        config.limits.max_blob = usize::MAX;
        assert_eq!(config.share(), usize::MAX);
    }

    #[test]
    fn the_edges_follow_the_runtimes_profile_unless_told_and_spin_only_pinned_off_the_partitions() {
        // Both runtimes keep their other threads off the processors the
        // edges are pinned to below.
        let edges: CoreSet = [2, 3, 8, 9].into_iter().collect();
        let frugal = RuntimeConfig {
            keep_off: edges,
            ..RuntimeConfig::default()
        };
        let mut latency = RuntimeConfig::for_profile(Profile::Latency);
        latency.partitions = 4;
        latency.pin_from = Some(4);
        latency.keep_off = edges;
        let mut config = ServerConfig {
            edges: 2,
            ..ServerConfig::default()
        };
        // Frugal, by default and when told, needs nothing.
        assert_eq!(
            config.edge_profile(&frugal, false).unwrap(),
            Profile::Frugal
        );
        config.profile = Some(Profile::Frugal);
        assert_eq!(
            config.edge_profile(&latency, false).unwrap(),
            Profile::Frugal
        );
        // Latency, from the runtime or when told, needs each edge pinned.
        config.profile = None;
        let refused = |config: &ServerConfig, runtime: &RuntimeConfig, can_pin: bool| match config
            .edge_profile(runtime, can_pin)
        {
            Err(ServerError::Config(why)) => why,
            other => panic!("{other:?}"),
        };
        assert!(refused(&config, &latency, true).contains("pin_from"));
        config.profile = Some(Profile::Latency);
        assert!(refused(&config, &frugal, true).contains("pin_from"));
        config.pin_from = Some(2);
        assert!(refused(&config, &frugal, false).contains("cannot pin"));
        assert_eq!(
            config.edge_profile(&frugal, true).unwrap(),
            Profile::Latency
        );
        // Never on a partition's processor: edges on 2 and 3 are clear of
        // partitions on 4 to 7; on 3 and 4, the second is not.
        assert_eq!(
            config.edge_profile(&latency, true).unwrap(),
            Profile::Latency
        );
        config.pin_from = Some(3);
        let why = refused(&config, &latency, true);
        assert!(
            why.contains("edge 1") && why.contains("processor 4") && why.contains("partition 0"),
            "{why}"
        );
        config.pin_from = Some(7);
        assert!(refused(&config, &latency, true).contains("partition 3"));
        config.pin_from = Some(8);
        assert_eq!(
            config.edge_profile(&latency, true).unwrap(),
            Profile::Latency
        );
    }

    #[test]
    fn a_latency_edge_is_refused_where_the_runtime_says_its_other_threads_share_keep_off() {
        let config = ServerConfig {
            edges: 2,
            pin_from: Some(6),
            ..ServerConfig::default()
        };
        let runtime = RuntimeConfig {
            partitions: 6,
            pin_from: Some(0),
            keep_off: config.edge_cores(),
            ..RuntimeConfig::default()
        };
        let allowed: CoreSet = (0..8).collect();
        config.edge_room(&runtime, &[], Some(&allowed)).unwrap();
        let shared = [(
            "keep_off",
            "its other threads share those it names".to_string(),
        )];
        match config.edge_room(&runtime, &shared, Some(&allowed)) {
            Err(ServerError::Config(why)) => {
                for said in [
                    "6 pinned partitions",
                    "the 2 others",
                    "9 processors are needed",
                    "may run on 8 (0-7)",
                ] {
                    assert!(why.contains(said), "{said}: {why}");
                }
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_latency_edge_spins_only_where_the_runtime_keeps_its_other_threads_off() {
        let mut config = ServerConfig {
            edges: 2,
            ..ServerConfig::default()
        };
        assert!(config.edge_cores().is_empty());
        config.pin_from = Some(8);
        assert_eq!(config.edge_cores(), [8, 9].into_iter().collect());
        let mut runtime = RuntimeConfig::for_profile(Profile::Latency);
        runtime.partitions = 4;
        runtime.pin_from = Some(4);
        // Not told the edges' processors, or told only one of them.
        for keep_off in [CoreSet::new(), CoreSet::one(8)] {
            runtime.keep_off = keep_off;
            match config.edge_profile(&runtime, true) {
                Err(ServerError::Config(why)) => assert!(
                    why.contains("edge_cores") && why.contains("keep_off"),
                    "{why}"
                ),
                other => panic!("{other:?}"),
            }
        }
        runtime.keep_off = config.edge_cores();
        assert_eq!(
            config.edge_profile(&runtime, true).unwrap(),
            Profile::Latency
        );
        // A frugal edge is not held to it.
        runtime.keep_off = CoreSet::new();
        config.profile = Some(Profile::Frugal);
        assert_eq!(
            config.edge_profile(&runtime, true).unwrap(),
            Profile::Frugal
        );
    }

    #[test]
    fn buffer_pool_limits_are_checked() {
        let mut config = ServerConfig::default();
        assert_eq!(config.buffer_pool, 0);
        assert_eq!(config.pool_bytes(), 0);
        config.check_limits().unwrap();

        // Smaller than one block is rejected.
        for small in [1, ServerConfig::BUFFER_BLOCK_SIZE - 1] {
            config.buffer_pool = small;
            let err = config.check_limits().unwrap_err().to_string();
            assert!(err.contains("buffer_pool"), "{err}");
        }

        // Non-multiples above one block round down cleanly.
        config.memory_budget = 64 * 1024;
        config.edges = 1;
        config.buffer_pool = 2 * ServerConfig::BUFFER_BLOCK_SIZE + 500;
        config.check_limits().unwrap();
        assert_eq!(config.pool_bytes(), 2 * ServerConfig::BUFFER_BLOCK_SIZE);

        // Multi-edge total past memory_budget is rejected.
        config.edges = 2;
        config.buffer_pool = 2 * ServerConfig::BUFFER_BLOCK_SIZE;
        config.check_limits().unwrap();
        config.edges = 3;
        let err = config.check_limits().unwrap_err().to_string();
        assert!(
            err.contains("buffer_pool") && err.contains("memory_budget"),
            "{err}"
        );

        // Overflowing product is rejected without panicking.
        config.memory_budget = usize::MAX;
        config.edges = 4;
        config.buffer_pool = usize::MAX / 2;
        assert!(config.check_limits().is_err());
    }

    #[test]
    fn link_memory_and_default_link_cap_are_checked() {
        let mut config = ServerConfig::default();
        assert_eq!(config.link_memory, None);
        let floor = (config.link.recv + config.link.send + 64 * 1024) * 2;
        assert_eq!(config.link_cap(), (config.memory_budget / 4).max(floor));

        // Multiple edges split the default quarter budget, clamped by the floor.
        config.edges = 4;
        assert_eq!(config.link_cap(), (config.memory_budget / 16).max(floor));

        // Small budget falls back to 2 * (link.recv + link.send + 64 KiB).
        config.memory_budget = 200_000;
        config.edges = 1;
        assert_eq!(config.link_cap(), floor);

        // Explicit positive override is respected; Some(0) is rejected.
        config.link_memory = Some(128 * 1024);
        assert_eq!(config.link_cap(), 128 * 1024);
        config.check_limits().unwrap();

        config.link_memory = Some(0);
        let err = config.check_limits().unwrap_err().to_string();
        assert!(err.contains("link_memory"), "{err}");
    }

    #[test]
    fn listen_backlog_keepalive_user_timeout_and_session_cache_are_checked() {
        let mut config = ServerConfig::default();
        assert_eq!(config.listen_backlog, ServerConfig::DEFAULT_LISTEN_BACKLOG);
        assert_eq!(config.listen_backlog, 128);
        assert_eq!(config.tcp_keepalive, None);
        assert_eq!(config.tcp_user_timeout, None);
        config.check_limits().unwrap();

        // listen_backlog bounds: 1..=MAX_LISTEN_BACKLOG (65,535).
        config.listen_backlog = 0;
        assert!(
            config
                .check_limits()
                .unwrap_err()
                .to_string()
                .contains("listen_backlog")
        );
        config.listen_backlog = ServerConfig::MAX_LISTEN_BACKLOG + 1;
        assert!(
            config
                .check_limits()
                .unwrap_err()
                .to_string()
                .contains("listen_backlog")
        );
        for ok in [1, 128, ServerConfig::MAX_LISTEN_BACKLOG] {
            config.listen_backlog = ok;
            config.check_limits().unwrap();
        }

        // tcp_keepalive bounds: 1s..=MAX_SECONDS, retries 1..=MAX_RETRIES.
        for bad in [
            TcpKeepalive::new(Duration::ZERO),
            TcpKeepalive::new(Duration::from_millis(999)),
            TcpKeepalive::new(Duration::from_secs(TcpKeepalive::MAX_SECONDS + 1)),
            TcpKeepalive::new(Duration::from_secs(TcpKeepalive::MAX_SECONDS))
                .with_interval(Duration::from_millis(500)),
            TcpKeepalive::new(Duration::from_secs(10))
                .with_interval(Duration::from_secs(TcpKeepalive::MAX_SECONDS + 1)),
            TcpKeepalive::new(Duration::from_secs(10)).with_retries(0),
            TcpKeepalive::new(Duration::from_secs(10)).with_retries(TcpKeepalive::MAX_RETRIES + 1),
        ] {
            config.tcp_keepalive = Some(bad);
            assert!(
                config
                    .check_limits()
                    .unwrap_err()
                    .to_string()
                    .contains("tcp_keepalive"),
                "expected refusal for {bad:?}"
            );
        }
        config.tcp_keepalive = Some(
            TcpKeepalive::new(Duration::from_secs(60))
                .with_interval(Duration::from_secs(15))
                .with_retries(4),
        );
        config.check_limits().unwrap();
        config.tcp_keepalive = None;

        // tcp_user_timeout bounds: 1ms..=MAX_TCP_USER_TIMEOUT.
        for bad in [
            Duration::ZERO,
            Duration::from_micros(999),
            ServerConfig::MAX_TCP_USER_TIMEOUT + Duration::from_nanos(1),
            ServerConfig::MAX_TCP_USER_TIMEOUT + Duration::from_millis(1),
        ] {
            config.tcp_user_timeout = Some(bad);
            assert!(
                config
                    .check_limits()
                    .unwrap_err()
                    .to_string()
                    .contains("tcp_user_timeout"),
                "expected refusal for {bad:?}"
            );
        }
        for ok in [
            Duration::from_millis(1),
            Duration::from_secs(30),
            ServerConfig::MAX_TCP_USER_TIMEOUT,
        ] {
            config.tcp_user_timeout = Some(ok);
            config.check_limits().unwrap();
        }
        config.tcp_user_timeout = None;

        // TlsSettings session_cache_size: default 4096, 0 disables, > MAX rejected.
        let base_tls = TlsSettings::self_signed(&["localhost"]).unwrap();
        assert_eq!(
            base_tls.session_cache_size(),
            TlsSettings::DEFAULT_SESSION_CACHE_SIZE
        );
        for ok in [0, 1, 4096, TlsSettings::MAX_SESSION_CACHE_SIZE] {
            let tls = base_tls.clone().with_session_cache_size(ok);
            assert_eq!(tls.clone().session_cache_size(), ok);
            assert!(format!("{tls:?}").contains("session_cache_size"));
            config.tls = Some(tls);
            config.check_limits().unwrap();
        }
        config.tls =
            Some(base_tls.with_session_cache_size(TlsSettings::MAX_SESSION_CACHE_SIZE + 1));
        assert!(
            config
                .check_limits()
                .unwrap_err()
                .to_string()
                .contains("session_cache_size")
        );
    }

    #[test]
    fn admin_listeners_require_loopback_or_client_certificate_and_credential() {
        let cert = TlsSettings::self_signed(&["localhost"]).unwrap();
        let root = cert.cert_chain[0].clone();
        let tls_no_admin = cert.clone();
        let tls_mtls = cert.with_admin_roots(vec![root]);
        let token = AdminToken::new("admin-config-test-token-0123456789").unwrap();

        let check_with_policy = |addr: &str,
                                 protocol: Protocol,
                                 tls: Option<TlsSettings>,
                                 with_token: bool,
                                 suffix: Option<&str>,
                                 operators: &[&str]| {
            let mut config = ServerConfig {
                listeners: vec![Listener {
                    protocol,
                    addr: addr.parse().unwrap(),
                }],
                admin_listeners: vec![0],
                tls,
                admin_token: with_token.then(|| token.clone()),
                admin_cluster_suffix: suffix.map(str::to_string),
                admin_operators: operators.iter().map(|s| (*s).to_string()).collect(),
                ..ServerConfig::default()
            };
            let res = config.check_admin_listeners();
            config.admin_listeners.clear();
            assert!(config.check_admin_listeners().is_ok());
            res
        };
        let check = |addr: &str, protocol: Protocol, tls: Option<TlsSettings>, with_token: bool| {
            let defaults = ServerConfig::default();
            assert_eq!(defaults.admin_cluster_suffix, None);
            assert!(defaults.admin_operators.is_empty());
            check_with_policy(addr, protocol, tls, with_token, None, &[])
        };

        // Allowed: IPv4 & IPv6 loopback plain HTTP with token, loopback HTTPS with mTLS or token.
        for loopback in ["127.0.0.1:8080", "127.0.0.2:8080", "[::1]:8080"] {
            assert!(
                check(loopback, Protocol::Http, None, true).is_ok(),
                "{loopback}"
            );
            assert!(
                check(loopback, Protocol::Https, Some(tls_mtls.clone()), false).is_ok(),
                "{loopback}"
            );
            assert!(
                check(loopback, Protocol::Https, Some(tls_mtls.clone()), true).is_ok(),
                "{loopback}"
            );
            assert!(
                check(loopback, Protocol::Https, Some(tls_no_admin.clone()), true).is_ok(),
                "{loopback}"
            );
            // Loopback without any credential is refused.
            assert!(
                check(loopback, Protocol::Http, None, false).is_err(),
                "{loopback}"
            );
            assert!(
                check(loopback, Protocol::Https, Some(tls_no_admin.clone()), false).is_err(),
                "{loopback}"
            );
        }

        // Refused: duplicate listener indices in admin_listeners.
        let dup = ServerConfig {
            listeners: vec![Listener {
                protocol: Protocol::Http,
                addr: "127.0.0.1:8080".parse().unwrap(),
            }],
            admin_listeners: vec![0, 0],
            admin_token: Some(token.clone()),
            ..ServerConfig::default()
        };
        let dup_err = dup.check_admin_listeners().unwrap_err().to_string();
        assert!(dup_err.contains("twice"), "{dup_err}");

        // Non-loopback IPv4 & IPv6 HTTPS with admin roots requires an explicit identity policy.
        for remote in [
            "0.0.0.0:8443",
            "192.0.2.1:8443",
            "[::]:8443",
            "[2001:db8::1]:8443",
            "[::ffff:127.0.0.1]:8443",
        ] {
            // Refused: non-loopback HTTPS with admin_roots alone (no suffix and no operators).
            for tok in [false, true] {
                let err = check(remote, Protocol::Https, Some(tls_mtls.clone()), tok)
                    .unwrap_err()
                    .to_string();
                assert!(
                    err.contains("admin_cluster_suffix") && err.contains("admin_operators"),
                    "{remote} missing policy: {err}"
                );
            }

            // Allowed: non-loopback HTTPS with admin_roots plus suffix or explicit operator.
            assert!(
                check_with_policy(
                    remote,
                    Protocol::Https,
                    Some(tls_mtls.clone()),
                    false,
                    Some("zr.example.test"),
                    &[],
                )
                .is_ok(),
                "{remote} suffix"
            );
            assert!(
                check_with_policy(
                    remote,
                    Protocol::Https,
                    Some(tls_mtls.clone()),
                    true,
                    None,
                    &["ops.admin.test"],
                )
                .is_ok(),
                "{remote} operator"
            );

            // Refused: non-loopback plain HTTP (with or without token / admin roots).
            for (tls, tok) in [(None, false), (None, true), (Some(tls_mtls.clone()), true)] {
                let err = check_with_policy(
                    remote,
                    Protocol::Http,
                    tls,
                    tok,
                    Some("zr.example.test"),
                    &[],
                )
                .unwrap_err()
                .to_string();
                assert!(
                    err.contains("loopback") && err.contains("client certificate"),
                    "{remote} HTTP: {err}"
                );
            }

            // Refused: non-loopback HTTPS without admin roots (even with admin_token and policy).
            for tok in [false, true] {
                let err = check_with_policy(
                    remote,
                    Protocol::Https,
                    Some(tls_no_admin.clone()),
                    tok,
                    Some("zr.example.test"),
                    &[],
                )
                .unwrap_err()
                .to_string();
                assert!(
                    err.contains("loopback") && err.contains("client certificate"),
                    "{remote} HTTPS no mTLS: {err}"
                );
            }

            // Refused: non-loopback HTTP/3 (even with admin roots, token, and policy).
            let err = check_with_policy(
                remote,
                Protocol::Http3,
                Some(tls_mtls.clone()),
                true,
                Some("zr.example.test"),
                &[],
            )
            .unwrap_err()
            .to_string();
            assert!(
                err.contains("loopback") && err.contains("client certificate"),
                "{remote} HTTP/3: {err}"
            );
        }
    }

    #[test]
    fn shm_config_defaults_validation_and_profile_wake_selection() {
        let mut config = ServerConfig::default();
        assert_eq!(config.shm_path, None);
        assert_eq!(config.shm_ring_bytes, ServerConfig::DEFAULT_SHM_RING_BYTES);
        assert_eq!(config.shm_max_frame, ServerConfig::DEFAULT_SHM_MAX_FRAME);
        assert_eq!(config.shm_wake, None);
        assert_eq!(config.shm_peer_uid, PeerUidRule::SameAsOwner);
        assert_eq!(
            config.shm_socket_mode,
            ServerConfig::DEFAULT_SHM_SOCKET_MODE
        );
        assert_eq!(
            config.effective_shm_wake(Profile::Frugal),
            ShmWakeMode::Enabled
        );
        assert_eq!(
            config.effective_shm_wake(Profile::Latency),
            ShmWakeMode::None
        );

        config.shm_wake = Some(ShmWakeMode::EventFd);
        assert_eq!(
            config.effective_shm_wake(Profile::Frugal),
            ShmWakeMode::EventFd
        );
        assert_eq!(
            config.effective_shm_wake(Profile::Latency),
            ShmWakeMode::EventFd
        );
        config.shm_wake = None;

        // Empty shm_path rejected.
        config.shm_path = Some(PathBuf::new());
        assert!(
            config
                .check_limits()
                .unwrap_err()
                .to_string()
                .contains("shm_path")
        );

        // Non-power-of-two ring bytes rejected when shm_path is set.
        config.shm_path = Some(PathBuf::from("test-shm.sock"));
        config.shm_ring_bytes = 5000;
        assert!(
            config
                .check_limits()
                .unwrap_err()
                .to_string()
                .contains("shm")
        );
        config.shm_ring_bytes = ServerConfig::DEFAULT_SHM_RING_BYTES;

        // Invalid socket permission modes rejected.
        for bad_mode in [0, 0o1600, 0o4777] {
            config.shm_socket_mode = bad_mode;
            assert!(
                config
                    .check_limits()
                    .unwrap_err()
                    .to_string()
                    .contains("shm_socket_mode")
            );
        }
        config.shm_socket_mode = 0o600;
        config.check_limits().unwrap();

        // A rule that admits other users stands where the mapping is sealed
        // (Linux), and is refused at start everywhere else.
        config.shm_peer_uid = PeerUidRule::Any;
        if cfg!(target_os = "linux") {
            config.check_limits().unwrap();
        } else {
            assert!(
                config
                    .check_limits()
                    .unwrap_err()
                    .to_string()
                    .contains("shm_peer_uid")
            );
        }
        config.shm_peer_uid = PeerUidRule::SameAsOwner;
        config.check_limits().unwrap();

        // Native wire limits are validated when only shm_path is set.
        config.wire.max_frame = 16;
        assert!(
            config
                .check_limits()
                .unwrap_err()
                .to_string()
                .contains("wire.max_frame")
        );
    }

    #[test]
    fn attach_to_partitions_defaults_and_validation() {
        let mut config = ServerConfig::default();
        assert!(!config.attach_to_partitions);
        assert_eq!(config.max_attached, ServerConfig::DEFAULT_MAX_ATTACHED);
        assert_eq!(config.max_attached, 1_024);
        config.check_limits().unwrap();

        config.max_attached = 0;
        // Ignored while attach_to_partitions is off.
        config.check_limits().unwrap();

        config.attach_to_partitions = true;
        assert!(
            config
                .check_limits()
                .unwrap_err()
                .to_string()
                .contains("max_attached")
        );

        config.max_attached = 1;
        config.check_limits().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn admin_token_from_file_rejects_group_or_other_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!("zr-admin-token-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        let raw = "admin-token-mode-test-0123456789\n";
        std::fs::write(&path, raw).unwrap();

        for bad in [0o644u32, 0o640u32] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(bad)).unwrap();
            let err = AdminToken::from_file(&path).unwrap_err().to_string();
            let octal = format!("{bad:04o}");
            assert!(
                err.contains(&octal),
                "error for mode {octal} should name the mode, got: {err}"
            );
            assert!(
                err.contains(&path.display().to_string()),
                "error for mode {octal} should name the path, got: {err}"
            );
        }

        for good in [0o600u32, 0o400u32] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(good)).unwrap();
            let token = AdminToken::from_file(&path).unwrap();
            assert!(token.matches(raw.trim_end().as_bytes()));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
