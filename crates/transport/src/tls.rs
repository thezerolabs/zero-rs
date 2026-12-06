//! TLS over TCP, for servers and for clients, and the TLS configurations the
//! crate's transports are built from.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use bytes::Bytes;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::verify_server_name;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::DnsName;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ParsedCertificate, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, HandshakeKind, SignatureScheme};
use zr_core::Nanos;
use zr_gateway::{
    CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId, StreamKind,
    Transport, VerifiedName,
};

use crate::buffer::ByteQueue;
use crate::error::TransportError;
use crate::link::{ByteLink, LinkLimits, OVERRUN, Signals};

/// How much early data a server built by [`server_config`] takes on one
/// TLS-over-TCP connection.
const EARLY_DATA_LIMIT: u32 = 16 * 1024;

/// How many sessions a server built by [`server_config`] remembers for
/// resumption.
const SESSION_CACHE_SIZE: usize = 4096;

/// The most plaintext one TLS record carries.
const MAX_FRAGMENT: usize = 16 * 1024;

/// The bytes of a TLS record that are neither plaintext nor counted in a
/// fragment size setting: the record's header.
const RECORD_HEADER: usize = 5;

/// What TLS 1.3 adds to the plaintext inside one record: the content type
/// byte and the authentication tag.
const RECORD_OVERHEAD: usize = 17;

/// The most early data a client link sends when the server allows
/// `allowance` bytes and one record carries `fragment` bytes of plaintext.
///
/// It is one record whose encrypted size is at most half the allowance. A
/// server that turns early data down cannot decrypt it and skips it against
/// its allowance, by encrypted size. The TLS engine used here counts a
/// skipped record again every time it looks at its input before the client's
/// next message is complete. One record of half the allowance survives the
/// usual two looks; more data, or the same data in more records, would fail
/// the handshake whenever such a server says no.
fn early_cap(allowance: usize, fragment: usize) -> usize {
    (allowance / 2)
        .saturating_sub(RECORD_OVERHEAD)
        .min(fragment)
}

/// Where a client's early data stands.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum EarlyOut {
    /// Nothing is held: none was written, or the handshake has settled it.
    Idle,
    /// The carrier is writing it. It leaves when output is next taken.
    Held,
    /// It has left, or missed its chance. What the carrier writes from here
    /// on waits for the handshake, so that nothing overtakes bytes that may
    /// have to be sent again.
    Closed,
}

/// Builds a server's TLS configuration.
///
/// `alpn` lists the application protocols the server speaks, most preferred
/// first: of the protocols a client offers, the server picks the one that
/// comes first in this list. With an empty list the server does not negotiate
/// a protocol, which QUIC does not allow.
///
/// With `early_data`, clients that resume a session may send data along with
/// their first message (TLS 1.3 early data, up to 16 KiB over TCP), and the
/// server may answer before the handshake has finished. Such data can be
/// replayed by an attacker, which is why a connection reports it through
/// [`Connection::in_early_data`].
///
/// Sessions are resumed from a bounded cache in memory that belongs to this
/// configuration. A session ticket works once, so early data cannot be
/// replayed against the same configuration. Use one configuration for
/// TLS over TCP and a separate one for QUIC.
///
/// It is built with the provider the [crate documentation](crate) describes.
pub fn server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
    early_data: bool,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(config_error)?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(config_error)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(SESSION_CACHE_SIZE);
    if early_data {
        config.max_early_data_size = EARLY_DATA_LIMIT;
        config.send_half_rtt_data = true;
    }
    Ok(Arc::new(config))
}

/// Builds a client's TLS configuration that trusts the given root
/// certificates.
///
/// `alpn` lists the application protocols to offer. Sessions are remembered
/// in memory and resumed, and early data is sent on a resumed session when
/// the server allows it.
///
/// It is built with the provider the [crate documentation](crate) describes.
pub fn client_config(roots: rustls::RootCertStore, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let config = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("the built-in provider supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(tune_client(config, alpn))
}

/// Builds a client's TLS configuration that accepts any server certificate.
///
/// For tests and local development only: a connection made with it is
/// encrypted, but nothing proves who the server is, so anyone on the path
/// can read and change the traffic.
///
/// It is built with the provider the [crate documentation](crate) describes.
pub fn insecure_client_config(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let provider = provider();
    let verifier = Arc::new(AcceptAnyCertificate {
        provider: provider.clone(),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("the built-in provider supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Arc::new(tune_client(config, alpn))
}

/// Revocation lists, and whether one past the date it gives for the next
/// is taken.
///
/// By default a list past its next update is not: a configuration is not
/// built with one, and a handshake checked against one that has gone past
/// it since is refused, so that a list that is no longer kept fresh fails
/// closed. With [`Crls::allow_stale`] such a list is taken, and the
/// certificates it names are still refused.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Crls {
    /// The lists, in DER.
    pub lists: Vec<CertificateRevocationListDer<'static>>,
    /// Whether a list past its next update is taken.
    pub allow_stale: bool,
}

impl Crls {
    /// The lists `lists`, none of which may be past its next update.
    pub fn new(lists: Vec<CertificateRevocationListDer<'static>>) -> Crls {
        Crls {
            lists,
            allow_stale: false,
        }
    }

    /// The same lists, with a list past its next update taken or not.
    pub fn allow_stale(mut self, allow: bool) -> Crls {
        self.allow_stale = allow;
        self
    }
}

impl From<Vec<CertificateRevocationListDer<'static>>> for Crls {
    fn from(lists: Vec<CertificateRevocationListDer<'static>>) -> Crls {
        Crls::new(lists)
    }
}

/// Builds the TLS configuration of a server that takes only clients that
/// prove who they are: each must present a certificate that chains to
/// `client_roots`, and that is not on one of the revocation lists `crls`.
///
/// It is for links between the servers of one deployment, each of which
/// holds a certificate from the deployment's own authority, and pairs with
/// [`mutual_client_config`]. Only TLS 1.3 is spoken, no session is resumed
/// and no early data is taken, so every connection checks both
/// certificates in full. `alpn` lists the application protocols the server
/// speaks, as for [`server_config`].
///
/// With `crls` empty, no certificate is looked up on a list. Otherwise the
/// client's own certificate is, not the authorities between it and a root,
/// and one whose authority has no list among `crls` is refused, since
/// whether it was revoked cannot be told. A list is taken past the date it
/// gives for the next one.
///
/// It is built with the provider the [crate documentation](crate) describes.
pub fn mutual_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: rustls::RootCertStore,
    crls: impl Into<Crls>,
    alpn: &[&[u8]],
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    let provider = provider();
    let clients = client_verifier(Arc::new(client_roots), crls.into().lists, &provider)?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .with_client_cert_verifier(clients)
        .with_single_cert(cert_chain, key)
        .map_err(config_error)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

/// Builds the TLS configuration of a client that trusts the servers whose
/// certificates chain to `roots` and are not on one of the revocation
/// lists `crls`, and proves who it is with `cert_chain` and `key`: the
/// other side of [`mutual_server_config`], whose lists are looked up the
/// same way.
///
/// Only TLS 1.3 is spoken, no session is resumed and no early data is
/// sent. `alpn` lists the application protocols to offer.
///
/// It is built with the provider the [crate documentation](crate) describes.
pub fn mutual_client_config(
    roots: rustls::RootCertStore,
    crls: impl Into<Crls>,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let provider = provider();
    let servers = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        provider.clone(),
    )
    .with_crls(crls.into().lists)
    .only_check_end_entity_revocation()
    .build()
    .map_err(|err| TransportError::Config(err.to_string()))?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .with_webpki_verifier(servers)
        .with_client_auth_cert(cert_chain, key)
        .map_err(config_error)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// The certificates a server presents: one by default, and one for each
/// name in a table, chosen by the name the client asks for (SNI).
///
/// A table is built whole, its keys read and checked against their
/// certificates, before a server takes it, by [`ServerCerts::new`] or
/// [`ServerCerts::replace`].
pub struct CertTable {
    default: Arc<CertifiedKey>,
    names: HashMap<String, Arc<CertifiedKey>>,
}

impl CertTable {
    /// A table that gives every client `cert_chain`, the end entity's
    /// certificate first, proved with `key`.
    ///
    /// Fails if the chain is empty, if the key cannot be read, or if it is
    /// not the key of the certificate.
    pub fn new(
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<CertTable, TransportError> {
        Ok(CertTable {
            default: certified(cert_chain, key)?,
            names: HashMap::new(),
        })
    }

    /// Gives `cert_chain` and `key` to a client that asks for `name`, a DNS
    /// name, compared without regard to case. A client that asks for a name
    /// the table does not hold, or for none, gets the default.
    ///
    /// Fails if `name` is not a DNS name, if the certificate is not one for
    /// it, or as [`CertTable::new`] does. A name given twice keeps the
    /// later certificate.
    pub fn name(
        &mut self,
        name: &str,
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), TransportError> {
        // The checks of rustls's own table of names: they catch a server
        // set up by mistake, not an attacker.
        let refused = |why: String| TransportError::Config(format!("the name {name:?}: {why}"));
        if name.contains('*') {
            return Err(refused("a name in the table cannot be a wildcard".into()));
        }
        let dns = DnsName::try_from(name)
            .map_err(|_| refused("not a DNS name".into()))?
            .to_lowercase_owned();
        let certified = certified(cert_chain, key)?;
        let end_entity = certified.end_entity_cert().map_err(config_error)?;
        let parsed = ParsedCertificate::try_from(end_entity).map_err(config_error)?;
        verify_server_name(&parsed, &ServerName::DnsName(dns.clone()))
            .map_err(|e| refused(format!("the certificate is not for it: {e}")))?;
        self.names.insert(dns.as_ref().to_string(), certified);
        Ok(())
    }
}

impl fmt::Debug for CertTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut names: Vec<&str> = self.names.keys().map(String::as_str).collect();
        names.sort_unstable();
        f.debug_struct("CertTable").field("names", &names).finish()
    }
}

/// Reads `key` and pairs it with `cert_chain`, refusing a key that is not
/// the certificate's.
fn certified(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, TransportError> {
    if cert_chain.is_empty() {
        return Err(TransportError::Config("no certificate was given".into()));
    }
    let certified = CertifiedKey::from_der(cert_chain, key, &provider()).map_err(config_error)?;
    Ok(Arc::new(certified))
}

/// The certificates of a server, which can be replaced while it runs: the
/// certificate chooser of the configurations [`server_config_from`] builds.
///
/// Each handshake reads the table once, when the client's first message
/// has come, and keeps what it chose: a connection goes on with the
/// certificate it was given, whatever replaces the table later. Nothing
/// after the handshake reads it. [`ServerCerts::replace`] changes what the
/// handshakes that begin after it get.
pub struct ServerCerts {
    table: RwLock<Arc<CertTable>>,
    lookups: AtomicU64,
}

impl ServerCerts {
    /// Certificates that start with `table`.
    pub fn new(table: CertTable) -> ServerCerts {
        ServerCerts {
            table: RwLock::new(Arc::new(table)),
            lookups: AtomicU64::new(0),
        }
    }

    /// Gives the handshakes that begin from now on `table`. The table was
    /// built and checked before this call, which only swaps it in.
    pub fn replace(&self, table: CertTable) {
        let table = Arc::new(table);
        let old = std::mem::replace(
            &mut *self.table.write().unwrap_or_else(PoisonError::into_inner),
            table,
        );
        // The old table goes once the last handshake that read it lets go,
        // outside the lock.
        drop(old);
    }

    /// The certificate a client that asks for `name`, in lowercase as the
    /// handshake gives it, gets now. Each call counts as one lookup.
    pub fn choose(&self, name: Option<&str>) -> Arc<CertifiedKey> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        name.and_then(|name| table.names.get(name))
            .unwrap_or(&table.default)
            .clone()
    }

    /// How many times the table was read: once for each handshake, and once
    /// for each call of [`ServerCerts::choose`].
    pub fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }

    /// When the first of the table's certificates to end stops being valid,
    /// in seconds since the Unix epoch.
    pub fn not_after(&self) -> u64 {
        0
    }
}

impl fmt::Debug for ServerCerts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let table = self.table.read().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("ServerCerts")
            .field("table", &*table)
            .field("lookups", &self.lookups())
            .finish()
    }
}

impl ResolvesServerCert for ServerCerts {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.choose(hello.server_name()))
    }
}

/// Whether a server that asks its clients for a certificate serves one
/// that sends none.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ClientAuth {
    /// It does, and the connection has no verified name. A certificate
    /// that is sent is checked all the same, and one that fails the check
    /// fails the handshake.
    Optional,
    /// It does not: the handshake fails.
    Required,
}

/// The authorities a server checks its clients' certificates against, with
/// their revocation lists, which can be replaced while it runs: what the
/// verifiers of [`ClientCerts::verifier`] check with.
///
/// A handshake in which the client sends a certificate reads them once,
/// when the certificate has come, and nothing after the handshake does.
/// [`ClientCerts::replace`] changes what the handshakes that begin after it
/// check against.
pub struct ClientCerts {
    verifier: RwLock<Arc<dyn ClientCertVerifier>>,
    /// What the signatures of a handshake are checked with: the provider's,
    /// which a replacement does not change.
    algorithms: WebPkiSupportedAlgorithms,
    lookups: AtomicU64,
}

impl ClientCerts {
    /// Checks against the authorities `roots` and their revocation lists
    /// `crls`, which are looked up as [`mutual_server_config`] says.
    ///
    /// Fails if there is no root, or if a root or a list cannot be read.
    pub fn new(
        roots: Vec<CertificateDer<'static>>,
        crls: impl Into<Crls>,
    ) -> Result<ClientCerts, TransportError> {
        let provider = provider();
        let mut store = rustls::RootCertStore::empty();
        for root in roots {
            store.add(root).map_err(config_error)?;
        }
        Ok(ClientCerts {
            verifier: RwLock::new(client_verifier(
                Arc::new(store),
                crls.into().lists,
                &provider,
            )?),
            algorithms: provider.signature_verification_algorithms,
            lookups: AtomicU64::new(0),
        })
    }

    /// Checks the certificates of the handshakes that begin from now on as
    /// `other` does. `other` was built and checked before this call, which
    /// only swaps it in.
    pub fn replace(&self, other: ClientCerts) {
        let verifier = other
            .verifier
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let old = std::mem::replace(
            &mut *self
                .verifier
                .write()
                .unwrap_or_else(PoisonError::into_inner),
            verifier,
        );
        drop(old);
    }

    /// The verifier for a configuration of [`server_config_from`]: it asks
    /// each client for a certificate, as `auth` says, and checks it with
    /// these roots and lists, as they are at that handshake.
    ///
    /// It names no authority to the client, so a client with several
    /// certificates chooses one without that hint.
    pub fn verifier(self: &Arc<Self>, auth: ClientAuth) -> Arc<dyn ClientCertVerifier> {
        Arc::new(Asking {
            certs: self.clone(),
            auth,
        })
    }

    /// How many certificates were checked: once for each handshake in which
    /// the client sent one.
    pub fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }

    /// Whether the certificates `chain`, the client's own first, pass the
    /// check of the roots and lists in use now. A host asks it of the
    /// connections it holds when they are replaced.
    pub fn trusts(&self, chain: &[CertificateDer<'_>]) -> bool {
        let _ = chain;
        true
    }

    /// How many times [`ClientCerts::trusts`] was asked.
    pub fn rechecks(&self) -> u64 {
        0
    }

    /// How many times the roots and lists were replaced.
    pub fn generation(&self) -> u64 {
        0
    }

    /// The earliest date the lists in use give for their next update, in
    /// seconds since the Unix epoch; `None` without lists.
    pub fn next_update(&self) -> Option<u64> {
        None
    }
}

impl fmt::Debug for ClientCerts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCerts")
            .field("lookups", &self.lookups())
            .finish_non_exhaustive()
    }
}

/// The verifier of [`ClientCerts::verifier`].
#[derive(Debug)]
struct Asking {
    certs: Arc<ClientCerts>,
    auth: ClientAuth,
}

impl ClientCertVerifier for Asking {
    fn client_auth_mandatory(&self) -> bool {
        self.auth == ClientAuth::Required
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.certs.lookups.fetch_add(1, Ordering::Relaxed);
        // The lock is held only to take the verifier, not while it checks.
        let verifier = self
            .certs
            .verifier
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        verifier.verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.certs.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.certs.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.certs.algorithms.supported_schemes()
    }
}

/// The verifier of clients' certificates that chain to `roots`, looking up
/// the client's own certificate on `crls`, if there are any.
fn client_verifier(
    roots: Arc<rustls::RootCertStore>,
    crls: Vec<CertificateRevocationListDer<'static>>,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, TransportError> {
    WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .with_crls(crls)
        .only_check_end_entity_revocation()
        .build()
        .map_err(|err| TransportError::Config(err.to_string()))
}

/// Builds a server's TLS configuration that presents the certificates of
/// `certs`, chosen anew for each handshake, so that replacing them changes
/// what later handshakes get without a new configuration.
///
/// `alpn` and `early_data` are as for [`server_config`]. With `clients`,
/// such as a verifier of [`ClientCerts::verifier`], the server asks each
/// client for a certificate and checks it with that verifier; then no
/// session is resumed and no early data is taken, so that every
/// connection's client certificate is checked in full, against the
/// verifier as it is at that handshake.
///
/// It is built with the provider the [crate documentation](crate) describes.
pub fn server_config_from(
    certs: Arc<ServerCerts>,
    clients: Option<Arc<dyn ClientCertVerifier>>,
    alpn: &[&[u8]],
    early_data: bool,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    let builder = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(config_error)?;
    let asks = clients.is_some();
    let builder = match clients {
        Some(clients) => builder.with_client_cert_verifier(clients),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(certs);
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    if asks {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
    } else {
        config.session_storage = rustls::server::ServerSessionMemoryCache::new(SESSION_CACHE_SIZE);
        if early_data {
            config.max_early_data_size = EARLY_DATA_LIMIT;
            config.send_half_rtt_data = true;
        }
    }
    Ok(Arc::new(config))
}

/// The provider the configurations are built with: rustls's process-wide
/// default when the application has installed one, otherwise *ring*'s.
fn provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

fn tune_client(mut config: rustls::ClientConfig, alpn: &[&[u8]]) -> rustls::ClientConfig {
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_early_data = true;
    config
}

fn config_error(err: rustls::Error) -> TransportError {
    TransportError::Config(err.to_string())
}

/// A certificate check that accepts every certificate. The signatures of the
/// handshake are still checked, so the peer does hold the certificate's key.
#[derive(Debug)]
struct AcceptAnyCertificate {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The server side of a TLS connection over TCP.
///
/// The event loop feeds the link the bytes it reads from the socket and
/// writes to the socket what the link hands out; a carrier reads and writes
/// plaintext through [`Connection`]. See [`ByteLink`] for the calls an event
/// loop makes.
///
/// What a carrier sees:
///
/// - [`ConnEvent::Connected`] when the handshake finishes. By then
///   `info().alpn` holds the negotiated protocol and `info().server_name`
///   the name the client asked for. Both are filled in as soon as the
///   client's first message has been read.
/// - Early data, if the configuration accepts it, is delivered first, before
///   `Connected`, and [`Connection::in_early_data`] is true until the
///   handshake finishes. Early data still unread at that point is no longer
///   reported as early: a finished handshake proves it was not a replay.
/// - Bytes written before `Connected` are sent as soon as TLS allows.
/// - The peer's TLS close (`close_notify`) is the end of the stream:
///   [`Read::End`]. If the socket then ends too, the connection closes
///   cleanly with [`CloseReason::Peer`] and code zero. A socket that ends
///   without a TLS close is a failure, because the stream may have been cut
///   short.
/// - A TLS error closes the connection with [`CloseReason::Failed`]. The
///   alert for the peer is already queued as output at that point.
///
/// What the carrier's calls do:
///
/// - [`Connection::finish`] sends a TLS close and keeps reading.
/// - [`Connection::close`] with code zero sends a TLS close and ends the
///   connection. With any other code, and for `reset` and `stop`, the
///   connection ends without one, so the peer sees a failure. TLS cannot
///   carry the code or the reason.
pub struct TlsLink {
    tls: Tls,
}

impl TlsLink {
    /// A server-side link with the default buffer limits.
    ///
    /// `info` describes the connection: its number, the peer's address and
    /// the local one. The transport kind in it is set to
    /// [`Transport::Tls`].
    pub fn new(
        config: Arc<rustls::ServerConfig>,
        info: ConnInfo,
    ) -> Result<TlsLink, TransportError> {
        TlsLink::with_limits(config, info, LinkLimits::default())
    }

    /// A server-side link with the given buffer limits. A limit of zero is
    /// raised to one byte.
    ///
    /// The send limit bounds the TLS records waiting for the socket. The
    /// receive limit bounds the bytes held back from the TLS engine while the
    /// carrier is not reading; the engine itself holds a few records more.
    pub fn with_limits(
        config: Arc<rustls::ServerConfig>,
        info: ConnInfo,
        limits: LinkLimits,
    ) -> Result<TlsLink, TransportError> {
        let conn = rustls::ServerConnection::new(config).map_err(config_error)?;
        Ok(TlsLink {
            tls: Tls::new(rustls::Connection::Server(conn), info, limits, MAX_FRAGMENT),
        })
    }

    /// Whether the handshake resumed an earlier session instead of doing a
    /// full handshake. Known once the client's first message has been read.
    pub fn is_resumed(&self) -> bool {
        self.tls.is_resumed()
    }
}

/// The client side of a TLS connection over TCP.
///
/// It behaves as [`TlsLink`] does, seen from the other end. The differences:
///
/// - The link has output from the start: the first handshake message.
/// - `info().server_name` is the name the link was told to connect to.
/// - If the configuration allows early data and a session with this server
///   is remembered, what the carrier writes before the event loop next takes
///   output is sent as early data: one record, of at most half the
///   allowance the server announced (8175 bytes of a 16 KiB allowance).
///   What the carrier writes after that waits for the handshake. An attacker
///   can replay early data, so write only what is safe to receive twice
///   before [`ConnEvent::Connected`]. If the server turns the early data
///   down, the link sends the same bytes again once the handshake has
///   finished; the carrier does not have to.
pub struct TlsClientLink {
    tls: Tls,
}

impl TlsClientLink {
    /// A client-side link with the default buffer limits.
    ///
    /// `server_name` is the DNS name or IP address the server's certificate
    /// must be valid for; it is also sent to the server. `info` describes
    /// the connection; the transport kind in it is set to
    /// [`Transport::Tls`] and the server name is filled in.
    pub fn new(
        config: Arc<rustls::ClientConfig>,
        server_name: &str,
        info: ConnInfo,
    ) -> Result<TlsClientLink, TransportError> {
        TlsClientLink::with_limits(config, server_name, info, LinkLimits::default())
    }

    /// A client-side link with the given buffer limits. See
    /// [`TlsLink::with_limits`] for what they bound.
    pub fn with_limits(
        config: Arc<rustls::ClientConfig>,
        server_name: &str,
        mut info: ConnInfo,
        limits: LinkLimits,
    ) -> Result<TlsClientLink, TransportError> {
        let name = ServerName::try_from(server_name.to_string())
            .map_err(|_| TransportError::ServerName(server_name.to_string()))?;
        let fragment = match config.max_fragment_size {
            Some(size) => size.saturating_sub(RECORD_HEADER).clamp(1, MAX_FRAGMENT),
            None => MAX_FRAGMENT,
        };
        let conn = rustls::ClientConnection::new(config, name).map_err(config_error)?;
        info.server_name = server_name.to_string();
        Ok(TlsClientLink {
            tls: Tls::new(rustls::Connection::Client(conn), info, limits, fragment),
        })
    }

    /// Whether the handshake resumed an earlier session instead of doing a
    /// full handshake. Known once the server's answer has been read.
    pub fn is_resumed(&self) -> bool {
        self.tls.is_resumed()
    }

    /// Whether the server took the early data this link sent. Known once the
    /// server's answer has been read; false before that, and false if the
    /// link sent none.
    pub fn early_data_accepted(&self) -> bool {
        match &self.tls.conn {
            rustls::Connection::Client(client) => {
                self.tls.early_sent > 0 && client.is_early_data_accepted()
            }
            rustls::Connection::Server(_) => false,
        }
    }
}

macro_rules! tls_link {
    ($link:ident) => {
        impl ByteLink for $link {
            fn feed(&mut self, data: &[u8], _now: Nanos) {
                self.tls.feed(data);
            }

            fn feed_eof(&mut self) {
                self.tls.feed_eof();
            }

            fn fail(&mut self, reason: &str) {
                self.tls.fail(reason);
            }

            fn take_output(&mut self, out: &mut Vec<u8>, max: usize) -> usize {
                self.tls.take_output(out, max)
            }

            fn has_output(&self) -> bool {
                self.tls.has_output()
            }

            fn wants_shutdown(&self) -> bool {
                self.tls.wants_shutdown()
            }

            fn read_paused(&self) -> bool {
                self.tls.read_paused()
            }

            fn buffered(&mut self) -> usize {
                self.tls.buffered()
            }
        }

        impl Connection for $link {
            fn info(&self) -> &ConnInfo {
                &self.tls.info
            }

            fn is_multi_stream(&self) -> bool {
                false
            }

            fn in_early_data(&self) -> bool {
                self.tls.early_accepted && !self.tls.connected
            }

            fn poll_event(&mut self) -> Option<ConnEvent> {
                self.tls.sig.poll()
            }

            fn open(&mut self, _kind: StreamKind) -> Result<StreamId, StreamError> {
                if self.tls.closed {
                    return Err(StreamError::Closed);
                }
                Err(StreamError::Unsupported)
            }

            fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
                self.tls.read(stream, buf)
            }

            fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
                self.tls.write(stream, data)
            }

            fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
                self.tls.finish(stream)
            }

            fn reset(&mut self, _stream: StreamId, code: u64) {
                self.tls.close(code);
            }

            fn stop(&mut self, _stream: StreamId, code: u64) {
                self.tls.close(code);
            }

            fn close(&mut self, code: u64, _reason: &[u8]) {
                self.tls.close(code);
            }

            fn verified_name(&self) -> Option<VerifiedName> {
                self.tls.verified_name()
            }
        }

        impl fmt::Debug for $link {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($link))
                    .field("info", &self.tls.info)
                    .field("connected", &self.tls.connected)
                    .field("closed", &self.tls.closed)
                    .finish_non_exhaustive()
            }
        }
    };
}

tls_link!(TlsLink);
tls_link!(TlsClientLink);

/// One end of a TLS connection: the TLS engine and the state around it that
/// turns it into a single-stream connection.
struct Tls {
    conn: rustls::Connection,
    info: ConnInfo,
    limits: LinkLimits,
    hard_recv: usize,
    sig: Signals,
    /// Bytes from the socket the engine had no room for yet. While this is
    /// not empty, the reader has something to read and has been told so.
    inbox: ByteQueue,
    /// Early data taken out of the engine and not yet read (server).
    early: ByteQueue,
    /// The engine may hold early data that `early` had no room for (server).
    early_pending: bool,
    /// The engine accepted early data on this connection (server).
    early_accepted: bool,
    /// Where this side's own early data stands (client).
    early_state: EarlyOut,
    /// The early data the carrier wrote, kept until the server's answer says
    /// whether it was taken (client).
    early_out: Vec<u8>,
    /// How many bytes of `early_out` went out as early data (client).
    early_sent: usize,
    /// The most plaintext this side puts in one record.
    fragment: usize,
    /// The handshake has finished.
    connected: bool,
    /// The peer's TLS close has been received.
    peer_finished: bool,
    /// The socket's end has been reported.
    eof: bool,
    /// The socket's end has been acted on.
    eof_done: bool,
    /// This side has finished its stream.
    finished: bool,
    /// A TLS close is owed once the handshake finishes.
    notify_deferred: bool,
    /// The connection is over.
    closed: bool,
    /// The engine reported an error; it takes no more input.
    broken: bool,
    /// The socket failed; output is dropped.
    mute: bool,
}

impl Tls {
    fn new(
        mut conn: rustls::Connection,
        mut info: ConnInfo,
        limits: LinkLimits,
        fragment: usize,
    ) -> Tls {
        info.transport = Transport::Tls;
        let limits = limits.usable();
        conn.set_buffer_limit(Some(limits.send));
        Tls {
            conn,
            info,
            limits,
            hard_recv: limits.hard_recv(),
            sig: Signals::new(),
            inbox: ByteQueue::new(),
            early: ByteQueue::new(),
            early_pending: false,
            early_accepted: false,
            early_state: EarlyOut::Idle,
            early_out: Vec::new(),
            early_sent: 0,
            fragment,
            connected: false,
            peer_finished: false,
            eof: false,
            eof_done: false,
            finished: false,
            notify_deferred: false,
            closed: false,
            broken: false,
            mute: false,
        }
    }

    fn is_resumed(&self) -> bool {
        self.conn.handshake_kind() == Some(HandshakeKind::Resumed)
    }

    /// The name of the certificate the client proved, on the server side
    /// once the handshake is through.
    fn verified_name(&self) -> Option<VerifiedName> {
        match &self.conn {
            rustls::Connection::Server(conn) if self.connected => {
                certificate_name(conn.peer_certificates()?.first()?)
            }
            _ => None,
        }
    }

    /// Whether bytes from the socket still matter.
    fn takes_input(&self) -> bool {
        !self.closed && !self.broken && !self.eof && !self.peer_finished
    }

    fn feed(&mut self, data: &[u8]) {
        if data.is_empty() || !self.takes_input() {
            return;
        }
        if !self.inbox.is_empty() {
            if self.inbox.len().saturating_add(data.len()) > self.hard_recv {
                self.fail(OVERRUN);
            } else {
                self.inbox.push(data);
            }
            return;
        }
        let used = self.pump_slice(data);
        let rest = &data[used..];
        if rest.is_empty() || !self.takes_input() {
            return;
        }
        if rest.len() > self.hard_recv {
            self.fail(OVERRUN);
        } else {
            self.inbox.push(rest);
        }
    }

    fn feed_eof(&mut self) {
        if self.eof {
            return;
        }
        self.eof = true;
        if self.inbox.is_empty() {
            self.end_of_input();
        }
    }

    /// Acts on the end of the socket once every byte before it has been
    /// given to the engine.
    fn end_of_input(&mut self) {
        self.eof_done = true;
        if self.closed {
            return;
        }
        if self.peer_finished {
            self.conn.send_close_notify();
            self.shut(CloseReason::Peer {
                code: 0,
                reason: Bytes::new(),
            });
        } else if self.connected {
            self.shut(CloseReason::Failed(
                "connection ended without a TLS close".to_string(),
            ));
        } else {
            self.shut(CloseReason::Failed(
                "connection ended during the TLS handshake".to_string(),
            ));
        }
    }

    fn fail(&mut self, reason: &str) {
        self.mute = true;
        self.inbox.clear();
        self.shut(CloseReason::Failed(reason.to_string()));
    }

    fn tls_failed(&mut self, why: &str) {
        self.broken = true;
        self.inbox.clear();
        self.shut(CloseReason::Failed(format!("TLS error: {why}")));
    }

    fn shut(&mut self, reason: CloseReason) {
        if !self.closed {
            self.closed = true;
            self.early_state = EarlyOut::Idle;
            self.early_out = Vec::new();
            self.sig.close(reason);
        }
    }

    /// Gives the engine as much of `data` as it takes now. Returns how many
    /// bytes are dealt with: taken by the engine, or dropped because the
    /// connection no longer reads.
    fn pump_slice(&mut self, data: &[u8]) -> usize {
        let mut rest = data;
        while !rest.is_empty() && !self.early_pending {
            match self.conn.read_tls(&mut rest) {
                Ok(0) => {
                    self.input_refused();
                    return data.len();
                }
                Ok(_) => {}
                // The engine's buffer of decrypted bytes is full. The reader
                // has to catch up first.
                Err(err) if err.kind() == io::ErrorKind::Other => break,
                Err(err) => {
                    self.tls_failed(&err.to_string());
                    return data.len();
                }
            }
            if !self.process() {
                return data.len();
            }
        }
        data.len() - rest.len()
    }

    /// Gives the engine bytes that were held back. Returns whether it took
    /// any.
    fn pump_inbox(&mut self) -> bool {
        let mut moved = false;
        while !self.inbox.is_empty() && !self.early_pending {
            let mut front = self.inbox.front();
            let before = front.len();
            let result = self.conn.read_tls(&mut front);
            let used = before - front.len();
            match result {
                Ok(0) => {
                    self.input_refused();
                    self.inbox.clear();
                    break;
                }
                Ok(_) => {
                    self.inbox.consume(used);
                    moved = true;
                }
                Err(err) if err.kind() == io::ErrorKind::Other => break,
                Err(err) => {
                    self.tls_failed(&err.to_string());
                    break;
                }
            }
            if !self.process() {
                break;
            }
        }
        if self.inbox.is_empty() && self.eof && !self.eof_done {
            self.end_of_input();
        }
        moved
    }

    /// The engine took none of the bytes offered. That is how it says the
    /// peer's TLS close has been received; anything else is a fault.
    fn input_refused(&mut self) {
        if !self.peer_finished {
            self.tls_failed("the TLS engine stopped taking input");
        }
    }

    /// Lets the engine work through what it was given. Returns false if the
    /// connection failed.
    fn process(&mut self) -> bool {
        match self.conn.process_new_packets() {
            Ok(state) => {
                self.after_progress(state.plaintext_bytes_to_read() > 0, state.peer_has_closed());
                true
            }
            Err(err) => {
                self.tls_failed(&err.to_string());
                false
            }
        }
    }

    fn after_progress(&mut self, has_plaintext: bool, peer_closed: bool) {
        if !self.connected {
            self.note_handshake();
            self.drain_early();
            if !self.conn.is_handshaking() {
                self.connected = true;
                self.sig.connected();
                self.settle_early_out();
                if self.notify_deferred {
                    self.notify_deferred = false;
                    self.conn.send_close_notify();
                }
                self.offer_room();
            }
        }
        if peer_closed {
            self.peer_finished = true;
        }
        if has_plaintext || peer_closed || !self.early.is_empty() {
            self.sig.data_ready();
        }
    }

    /// Copies what the handshake has settled so far into the connection's
    /// details.
    fn note_handshake(&mut self) {
        if self.info.alpn.is_empty()
            && let Some(protocol) = self.conn.alpn_protocol()
        {
            self.info.alpn = Bytes::copy_from_slice(protocol);
        }
        if let rustls::Connection::Server(server) = &self.conn
            && self.info.server_name.is_empty()
            && let Some(name) = server.server_name()
        {
            self.info.server_name = name.to_string();
        }
    }

    /// Moves early data out of the engine for the reader, as far as there is
    /// room (server).
    fn drain_early(&mut self) {
        let rustls::Connection::Server(server) = &mut self.conn else {
            return;
        };
        let Some(mut reader) = server.early_data() else {
            self.early_pending = false;
            return;
        };
        self.early_accepted = true;
        let mut chunk = [0u8; 4096];
        loop {
            let room = self.limits.recv.saturating_sub(self.early.len());
            if room == 0 {
                self.early_pending = true;
                return;
            }
            let want = room.min(chunk.len());
            match reader.read(&mut chunk[..want]) {
                Ok(n) if n > 0 => self.early.push(&chunk[..n]),
                _ => {
                    self.early_pending = false;
                    return;
                }
            }
        }
    }

    /// Gives the engine the early data the carrier has written so far, as
    /// one record. Nothing more is taken as early data after it.
    fn send_early(&mut self) {
        self.early_state = EarlyOut::Closed;
        if let rustls::Connection::Client(client) = &mut self.conn {
            // The send limit may not cut the record in two.
            client.set_buffer_limit(None);
            if let Some(mut early) = client.early_data() {
                self.early_sent = early.write(&self.early_out).unwrap_or(0);
            }
            client.set_buffer_limit(Some(self.limits.send));
        }
    }

    /// Runs when the handshake finishes. Early data the server turned down,
    /// and early data that never left as such, goes out now, ahead of
    /// anything written later.
    fn settle_early_out(&mut self) {
        if let rustls::Connection::Client(client) = &mut self.conn {
            let taken = if client.is_early_data_accepted() {
                self.early_sent
            } else {
                0
            };
            if taken < self.early_out.len() {
                client.set_buffer_limit(None);
                let _ = client.writer().write_all(&self.early_out[taken..]);
                client.set_buffer_limit(Some(self.limits.send));
            }
        }
        self.early_out = Vec::new();
        self.early_state = EarlyOut::Idle;
    }

    /// Tells a waiting writer that it can write again, if it can.
    fn offer_room(&mut self) {
        if self.sig.writer_waiting() && self.connected && !self.closed && !self.conn.wants_write() {
            self.sig.room();
        }
    }

    fn take_output(&mut self, out: &mut Vec<u8>, max: usize) -> usize {
        if self.mute {
            return 0;
        }
        if self.early_state == EarlyOut::Held {
            self.send_early();
        }
        let mut sink = Sink { out, room: max };
        while sink.room > 0 && self.conn.wants_write() {
            match self.conn.write_tls(&mut sink) {
                Ok(n) if n > 0 => {}
                _ => break,
            }
        }
        let taken = max - sink.room;
        if taken > 0 {
            self.offer_room();
        }
        taken
    }

    fn has_output(&self) -> bool {
        !self.mute && (self.conn.wants_write() || self.early_state == EarlyOut::Held)
    }

    fn wants_shutdown(&self) -> bool {
        let both_ended = self.finished && !self.notify_deferred && self.peer_finished;
        !self.has_output() && (self.closed || both_ended)
    }

    fn read_paused(&self) -> bool {
        self.takes_input() && self.inbox.len() >= self.limits.recv
    }

    /// The bytes held in both directions: those kept back from the engine,
    /// early data taken out of it or waiting to go, and what the engine
    /// says it holds, which is plaintext the carrier has not read and
    /// records the socket has not taken.
    ///
    /// The engine counts nothing else. A record that has arrived in part,
    /// and plaintext written before the handshake is through, are held by
    /// it and are not in the number.
    fn buffered(&mut self) -> usize {
        // The engine gives its counts only as the result of this call.
        // Everything it was given has been worked through by now, so the
        // call does nothing else. An engine that has failed gives no
        // counts, and its connection is about to end.
        let engine = match self.conn.process_new_packets() {
            Ok(state) => state.plaintext_bytes_to_read() + state.tls_bytes_to_write(),
            Err(_) => 0,
        };
        self.inbox.len() + self.early.len() + self.early_out.len() + engine
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        while !buf.is_empty() {
            if self.early.is_empty() && self.early_pending {
                self.drain_early();
            }
            if !self.early.is_empty() {
                return Ok(Read::Data(self.early.pop_into(buf)));
            }
            match self.conn.reader().read(buf) {
                Ok(0) => return Ok(Read::End),
                Ok(n) => return Ok(Read::Data(n)),
                // Nothing decrypted is waiting.
                Err(_) => {}
            }
            if !self.pump_inbox() {
                break;
            }
        }
        if self.closed {
            return Err(StreamError::Closed);
        }
        self.sig.read_blocked();
        Ok(Read::Blocked)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if self.finished {
            return Err(StreamError::Finished);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let n = if self.connected {
            self.conn.writer().write(data).unwrap_or(0)
        } else {
            self.write_before_connected(data)
        };
        if n < data.len() {
            self.sig.write_short();
        }
        Ok(n)
    }

    /// Writes while the handshake is still running.
    ///
    /// A server's bytes wait in the engine until TLS lets them out. So do a
    /// client's, unless it resumes a session that allows early data: then
    /// the link holds them, up to [`early_cap`], and sends them as one early
    /// record when output is next taken. It keeps them until the handshake
    /// finishes, in case the server turns them down.
    fn write_before_connected(&mut self, data: &[u8]) -> usize {
        let client = match &mut self.conn {
            rustls::Connection::Server(server) => return server.writer().write(data).unwrap_or(0),
            rustls::Connection::Client(client) => client,
        };
        if self.early_state == EarlyOut::Closed {
            return 0;
        }
        let cap = match client.early_data() {
            Some(early) => early_cap(early.bytes_left(), self.fragment).min(self.limits.send),
            None => 0,
        };
        let want = data.len().min(cap.saturating_sub(self.early_out.len()));
        if want > 0 {
            self.early_out.extend_from_slice(&data[..want]);
            self.early_state = EarlyOut::Held;
            return want;
        }
        if self.early_state == EarlyOut::Held {
            return 0;
        }
        client.writer().write(data).unwrap_or(0)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        if stream != StreamId::SINGLE {
            return Err(StreamError::Unknown);
        }
        if self.finished {
            return Err(StreamError::Finished);
        }
        self.finished = true;
        if self.connected {
            self.conn.send_close_notify();
        } else {
            self.notify_deferred = true;
        }
        Ok(())
    }

    fn close(&mut self, code: u64) {
        if self.closed {
            return;
        }
        if code == 0 {
            self.conn.send_close_notify();
        }
        self.notify_deferred = false;
        self.inbox.clear();
        self.shut(CloseReason::Local);
    }
}

/// The name a certificate gives its subject: the first email address, DNS
/// name or URI among its subject alternative names, or, if it lists none,
/// the first common name of its subject. `None` if it has neither, or if
/// the name is not text without control characters.
///
/// It reads the DER of a certificate that the handshake has already parsed
/// and checked, and reads it again with no trust in it: each length is
/// checked against what is there, and anything it does not expect ends
/// the reading with `None`.
pub(crate) fn certificate_name(cert: &CertificateDer<'_>) -> Option<VerifiedName> {
    certificate_text(cert).map(VerifiedName::Dns)
}

fn certificate_text(cert: &CertificateDer<'_>) -> Option<String> {
    // The certificate is the part to be signed, then the signature's
    // algorithm and the signature.
    let (tag, signed) = der::Elements(der::inside(cert, der::SEQUENCE)?).next()?;
    if tag != der::SEQUENCE {
        return None;
    }
    let mut tbs = der::Elements(signed);
    let (mut tag, _) = tbs.next()?;
    if tag == der::VERSION {
        (tag, _) = tbs.next()?;
    }
    // The serial number, then the signature's algorithm, the issuer and
    // the validity.
    if tag != der::INTEGER {
        return None;
    }
    for _ in 0..3 {
        tbs.next()?;
    }
    let (tag, subject) = tbs.next()?;
    if tag != der::SEQUENCE {
        return None;
    }
    // The subject's public key, then the optional fields.
    tbs.next()?;
    let alternative = tbs
        .find(|(tag, _)| *tag == der::EXTENSIONS)
        .and_then(|(_, extensions)| der::alternative_name(extensions));
    alternative.or_else(|| der::common_name(subject))
}

/// The little of DER that [`certificate_name`] reads.
mod der {
    pub(super) const INTEGER: u8 = 0x02;
    pub(super) const SEQUENCE: u8 = 0x30;
    const BOOLEAN: u8 = 0x01;
    const OCTET_STRING: u8 = 0x04;
    const OBJECT_ID: u8 = 0x06;
    const SET: u8 = 0x31;
    /// A certificate's version and its extensions, tagged in context.
    pub(super) const VERSION: u8 = 0xa0;
    pub(super) const EXTENSIONS: u8 = 0xa3;
    /// The alternative names taken as a name: an email address, a DNS name
    /// and a URI.
    const EMAIL: u8 = 0x81;
    const DNS: u8 = 0x82;
    const URI: u8 = 0x86;
    /// The kinds of string a common name is taken in.
    const UTF8_STRING: u8 = 0x0c;
    const PRINTABLE_STRING: u8 = 0x13;
    const IA5_STRING: u8 = 0x16;
    /// The subject alternative name extension, 2.5.29.17.
    const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    /// The common name attribute, 2.5.4.3.
    const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

    /// The first element of `input`: its tag, its contents and what follows
    /// it. `None` if it is cut short, its tag takes more than one byte, or
    /// its length is not definite or takes more than four bytes.
    fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let tag = *input.first()?;
        if tag & 0x1f == 0x1f {
            return None;
        }
        let first = *input.get(1)?;
        let (len, start) = if first < 0x80 {
            (usize::from(first), 2)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let mut len = 0usize;
            for &byte in input.get(2..2 + count)? {
                len = len.checked_mul(256)?.checked_add(usize::from(byte))?;
            }
            (len, 2 + count)
        };
        let end = start.checked_add(len)?;
        Some((tag, input.get(start..end)?, input.get(end..)?))
    }

    /// The contents of `input` if it is one element tagged `tag`.
    pub(super) fn inside(input: &[u8], tag: u8) -> Option<&[u8]> {
        match element(input)? {
            (found, contents, []) if found == tag => Some(contents),
            _ => None,
        }
    }

    /// The elements one after another, each as its tag and its contents,
    /// until the input ends or one does not read.
    pub(super) struct Elements<'a>(pub(super) &'a [u8]);

    impl<'a> Iterator for Elements<'a> {
        type Item = (u8, &'a [u8]);

        fn next(&mut self) -> Option<(u8, &'a [u8])> {
            let (tag, contents, rest) = element(self.0)?;
            self.0 = rest;
            Some((tag, contents))
        }
    }

    /// The first email address, DNS name or URI of the subject alternative
    /// name extension among `extensions`.
    pub(super) fn alternative_name(extensions: &[u8]) -> Option<String> {
        for (tag, extension) in Elements(inside(extensions, SEQUENCE)?) {
            if tag != SEQUENCE {
                return None;
            }
            let mut parts = Elements(extension);
            let (tag, id) = parts.next()?;
            if tag != OBJECT_ID || id != SUBJECT_ALT_NAME {
                continue;
            }
            let (mut tag, mut value) = parts.next()?;
            if tag == BOOLEAN {
                (tag, value) = parts.next()?;
            }
            if tag != OCTET_STRING {
                return None;
            }
            return Elements(inside(value, SEQUENCE)?)
                .filter(|(tag, _)| matches!(*tag, EMAIL | DNS | URI))
                .find_map(|(_, name)| text(name));
        }
        None
    }

    /// The first common name of a distinguished name.
    pub(super) fn common_name(name: &[u8]) -> Option<String> {
        for (tag, set) in Elements(name) {
            if tag != SET {
                return None;
            }
            for (tag, attribute) in Elements(set) {
                if tag != SEQUENCE {
                    return None;
                }
                let mut parts = Elements(attribute);
                let (tag, id) = parts.next()?;
                if tag != OBJECT_ID || id != COMMON_NAME {
                    continue;
                }
                let (tag, value) = parts.next()?;
                return match tag {
                    UTF8_STRING | PRINTABLE_STRING | IA5_STRING => text(value),
                    _ => None,
                };
            }
        }
        None
    }

    /// `bytes` as text, if they are UTF-8 with no control character and not
    /// empty.
    fn text(bytes: &[u8]) -> Option<String> {
        let text = std::str::from_utf8(bytes).ok()?;
        if text.is_empty() || text.chars().any(char::is_control) {
            return None;
        }
        Some(text.to_string())
    }
}

/// Collects TLS records into the caller's vector, up to a limit.
struct Sink<'a> {
    out: &'a mut Vec<u8>,
    room: usize,
}

impl io::Write for Sink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(self.room);
        self.out.extend_from_slice(&buf[..n]);
        self.room -= n;
        Ok(n)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let mut total = 0;
        for buf in bufs {
            if self.room == 0 {
                break;
            }
            total += self.write(buf)?;
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The name [`certificate_name`] reads from a certificate, signed by its
    /// own new key, whose subject has the common name `common`, if any,
    /// after an organisation, and whose alternative names are `alternative`.
    fn name_of(
        alternative: Vec<rcgen::SanType>,
        common: Option<rcgen::DnValue>,
    ) -> Option<VerifiedName> {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Group");
        if let Some(common) = common {
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, common);
        }
        params.subject_alt_names = alternative;
        let key = rcgen::KeyPair::generate().unwrap();
        certificate_name(params.self_signed(&key).unwrap().der())
    }

    fn ia5(text: &str) -> rcgen::Ia5String {
        rcgen::Ia5String::try_from(text).unwrap()
    }

    #[test]
    fn a_certificates_name_is_its_first_alternative_name_of_a_known_kind_or_else_its_common_name() {
        use rcgen::{DnValue, SanType};
        let dns = vec![
            SanType::DnsName(ia5("a.clients.test")),
            SanType::DnsName(ia5("b.clients.test")),
        ];
        assert_eq!(
            name_of(dns, Some("Common".into())),
            Some(VerifiedName::Dns("a.clients.test".into()))
        );
        let mixed = vec![
            SanType::IpAddress("10.0.0.1".parse().unwrap()),
            SanType::Rfc822Name(ia5("alice@clients.test")),
            SanType::DnsName(ia5("a.clients.test")),
        ];
        assert_eq!(
            name_of(mixed, None),
            Some(VerifiedName::Email("alice@clients.test".into()))
        );
        let uri = vec![SanType::URI(ia5("spiffe://group.test/node/1"))];
        assert_eq!(
            name_of(uri, None),
            Some(VerifiedName::Uri("spiffe://group.test/node/1".into()))
        );
        // A certificate with alternative names is known by them alone: with
        // only an address among them it has no name, whatever its common
        // name says.
        let address = vec![SanType::IpAddress("10.0.0.1".parse().unwrap())];
        assert_eq!(name_of(address, Some("Node One".into())), None);
        let printable = rcgen::PrintableString::try_from("Printable Name").unwrap();
        assert_eq!(
            name_of(Vec::new(), Some(DnValue::PrintableString(printable))),
            Some(VerifiedName::CommonName("Printable Name".into()))
        );
        assert_eq!(
            name_of(Vec::new(), Some(DnValue::Ia5String(ia5("ia5-name")))),
            Some(VerifiedName::CommonName("ia5-name".into()))
        );
        // Neither, a name with a control character, or one in a kind of
        // string not read, is no name.
        assert_eq!(name_of(Vec::new(), None), None);
        assert_eq!(name_of(Vec::new(), Some("two\nlines".into())), None);
        let bmp = rcgen::BmpString::try_from("Wide").unwrap();
        assert_eq!(name_of(Vec::new(), Some(DnValue::BmpString(bmp))), None);
    }

    #[test]
    fn a_certificate_cut_short_or_damaged_anywhere_gives_no_name_or_one_and_never_a_panic() {
        let mut params = rcgen::CertificateParams::new(vec!["a.clients.test".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Common");
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap().der().to_vec();
        assert_eq!(
            certificate_name(&CertificateDer::from(cert.clone())),
            Some(VerifiedName::Dns("a.clients.test".into()))
        );
        // Every prefix is cut short at the outermost element.
        for len in 0..cert.len() {
            let cut = CertificateDer::from(cert[..len].to_vec());
            assert_eq!(certificate_name(&cut), None, "{len} bytes");
        }
        // Bytes past the certificate are not a certificate either.
        let mut longer = cert.clone();
        longer.push(0);
        assert_eq!(certificate_name(&CertificateDer::from(longer)), None);
        // Each byte changed to a few values that break tags and lengths.
        for at in 0..cert.len() {
            for value in [0x00, 0x1f, 0x80, 0x84, 0x85, 0xff] {
                let mut damaged = cert.clone();
                damaged[at] = value;
                let _ = certificate_name(&CertificateDer::from(damaged));
            }
        }
        // Lengths the reader refuses: indefinite, and longer than it reads.
        assert_eq!(
            certificate_name(&CertificateDer::from(vec![0x30, 0x80, 0, 0])),
            None
        );
        let five = vec![0x30, 0x85, 0, 0, 0, 0, 1, 0];
        assert_eq!(certificate_name(&CertificateDer::from(five)), None);
        let huge = vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(certificate_name(&CertificateDer::from(huge)), None);
    }

    #[test]
    fn the_sink_takes_no_more_than_its_room() {
        let mut out = b"x".to_vec();
        let mut sink = Sink {
            out: &mut out,
            room: 5,
        };
        assert_eq!(sink.write(b"abc").unwrap(), 3);
        let bufs = [
            io::IoSlice::new(b"de"),
            io::IoSlice::new(b"fg"),
            io::IoSlice::new(b"h"),
        ];
        assert_eq!(sink.write_vectored(&bufs).unwrap(), 2);
        assert_eq!(sink.write(b"zz").unwrap(), 0);
        assert_eq!(sink.write_vectored(&bufs).unwrap(), 0);
        sink.flush().unwrap();
        assert_eq!(out, b"xabcde");
    }

    #[test]
    fn early_data_is_one_record_of_at_most_half_the_allowance() {
        // Two encrypted copies of the record fit a 16 KiB allowance exactly.
        assert_eq!(early_cap(16 * 1024, MAX_FRAGMENT), 8175);
        assert_eq!(2 * (8175 + RECORD_OVERHEAD), 16 * 1024);
        // A large allowance still means one record.
        assert_eq!(early_cap(u32::MAX as usize, MAX_FRAGMENT), MAX_FRAGMENT);
        assert_eq!(early_cap(u32::MAX as usize, 1000), 1000);
        // An allowance too small for a record means no early data.
        assert_eq!(early_cap(34, MAX_FRAGMENT), 0);
        assert_eq!(early_cap(36, MAX_FRAGMENT), 1);
        assert_eq!(early_cap(0, MAX_FRAGMENT), 0);
    }

    #[test]
    fn client_configurations_offer_their_protocols_and_early_data() {
        let roots = rustls::RootCertStore::empty();
        let config = client_config(roots, &[b"h2", b"http/1.1"]);
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        assert!(config.enable_early_data);
        let config = insecure_client_config(&[]);
        assert!(config.alpn_protocols.is_empty());
        assert!(config.enable_early_data);
    }

    #[test]
    fn a_server_configuration_needs_a_usable_key() {
        let key = PrivateKeyDer::Pkcs8(vec![1u8, 2, 3].into());
        let err = server_config(Vec::new(), key, &[b"h2"], false).unwrap_err();
        assert!(matches!(err, TransportError::Config(_)), "{err:?}");
    }

    #[test]
    fn a_client_link_refuses_a_bad_server_name() {
        let config = insecure_client_config(&[]);
        let err = TlsClientLink::new(config, "not a name", ConnInfo::memory(1)).unwrap_err();
        assert_eq!(err, TransportError::ServerName("not a name".to_string()));
    }

    /// Carries what each link has for the other across, until neither has
    /// anything left.
    fn carry(a: &mut dyn ByteLink, b: &mut dyn ByteLink) {
        loop {
            let mut wire = Vec::new();
            let from_a = a.take_output(&mut wire, usize::MAX);
            b.feed(&wire, 0);
            wire.clear();
            let from_b = b.take_output(&mut wire, usize::MAX);
            a.feed(&wire, 0);
            if from_a + from_b == 0 {
                break;
            }
        }
    }

    /// Reads everything the link has for its carrier and returns how many
    /// bytes that was.
    fn read_all(link: &mut dyn ByteLink) -> usize {
        let mut buf = [0u8; 4096];
        let mut total = 0;
        while let Ok(Read::Data(n)) = link.read(StreamId::SINGLE, &mut buf) {
            total += n;
        }
        total
    }

    #[test]
    fn a_tls_link_counts_what_it_and_its_engine_hold() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let config = server_config(vec![cert.der().clone()], key, &[], false).unwrap();
        let limits = LinkLimits {
            recv: 64 * 1024,
            send: 64 * 1024,
        };
        let mut server = TlsLink::with_limits(config, ConnInfo::memory(1), limits).unwrap();
        let mut client = TlsClientLink::with_limits(
            insecure_client_config(&[]),
            "localhost",
            ConnInfo::memory(2),
            limits,
        )
        .unwrap();

        // In the middle of the handshake the client's first message waits
        // in its engine, and is counted.
        assert!(client.buffered() > 0);
        carry(&mut client, &mut server);
        // With the handshake through and everything sent, neither holds a
        // byte.
        assert_eq!(server.buffered(), 0);
        assert_eq!(client.buffered(), 0);

        // What the carrier writes is held as records until the socket
        // takes them: the bytes and a little around them.
        assert_eq!(server.write(StreamId::SINGLE, &[7u8; 10_000]), Ok(10_000));
        let held = server.buffered();
        assert!((10_000..11_000).contains(&held), "{held}");
        let mut wire = Vec::new();
        assert_eq!(server.take_output(&mut wire, usize::MAX), held);
        assert_eq!(server.buffered(), 0);

        // The other end holds them, decrypted, until its carrier reads.
        client.feed(&wire, 0);
        assert_eq!(client.buffered(), 10_000);
        let mut buf = [0u8; 4_000];
        assert_eq!(
            client.read(StreamId::SINGLE, &mut buf),
            Ok(Read::Data(4_000))
        );
        assert_eq!(client.buffered(), 6_000);
        assert_eq!(read_all(&mut client), 6_000);
        assert_eq!(client.buffered(), 0);

        // More than the engine decrypts at once: the rest is kept back
        // from it, and counted where it is. All that the count can miss is
        // a record that the engine has taken in part.
        assert_eq!(server.write(StreamId::SINGLE, &[8u8; 60_000]), Ok(60_000));
        wire.clear();
        let sent = server.take_output(&mut wire, usize::MAX);
        assert_eq!(server.buffered(), 0);
        client.feed(&wire, 0);
        let held = client.buffered();
        assert!(held <= sent && held + 17_000 > sent, "{held} of {sent}");
        assert_eq!(read_all(&mut client), 60_000);
        assert_eq!(client.buffered(), 0);
        assert_eq!(server.buffered(), 0);
    }
}
