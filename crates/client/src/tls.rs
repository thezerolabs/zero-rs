//! TLS under a connection.
//!
//! A [`TlsStream`] is a TCP socket with a TLS session on it. It reads and
//! writes as the socket does, and gives up when the socket's own timeouts
//! say so, so that whoever uses it keeps its deadlines the way it keeps them
//! on a plain socket. Two rules make that work:
//!
//! - **A write counts only when it has left.** [`TlsStream::write`] returns
//!   the bytes it took only once the socket has taken the whole TLS record
//!   made of them. If the socket stops taking bytes first, the write fails
//!   with the socket's timeout, and the next write finishes that record
//!   before it reports those same bytes as taken. The caller therefore
//!   offers the same bytes again after a timeout, as it would to a socket.
//!
//! - **A read never waits twice.** On a socket that waits,
//!   [`TlsStream::read`] reads from the socket at most once. If that does
//!   not complete a record, it fails with [`io::ErrorKind::WouldBlock`], and
//!   the caller, who knows how long it may still wait, calls again.
//!
//! The crypto provider is the process-wide default when the application has
//! installed one, and `aws-lc-rs`'s otherwise (D208). The standard `TlsConfig`
//! (used for `initial` connections via `with_safe_default_protocol_versions`)
//! accepts TLS 1.3 (preferring hybrid post-quantum `X25519MLKEM768` with the
//! default provider) and TLS 1.2 classical fallback when connecting to TLS 1.2
//! servers. By contrast, `fast_resume` builds a TLS 1.3-only client
//! configuration for resuming cached TLS 1.3 PSK tickets, and `zero-rs-server`
//! listeners always require TLS 1.3. The certificate checks are those of
//! rustls, and nothing here turns them off (DX11404).

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, HandshakeKind, NamedGroup, RootCertStore};

use crate::is_timeout;

/// Default number of TLS 1.3 session tickets cached per [`TlsSessionCache`].
const DEFAULT_CLIENT_SESSION_CACHE_SIZE: usize = 256;

/// The most of the caller's bytes one write takes: what fits in one TLS
/// record. A write is reported when its record has left, so this is also the
/// step in which sending is seen to move.
const RECORD: usize = 16 * 1024;

/// How many times a read on a socket that does not wait reads from the
/// socket without getting any of the server's bytes out of it, before it
/// says there is nothing yet. A record takes about five such reads, and TLS
/// has messages of its own that carry nothing for the caller.
const IDLE_READS: usize = 64;

/// Session store wrapper around [`ClientSessionMemoryCache`] that tracks which
/// [`ServerName`]s currently hold at least one TLS 1.3 ticket so reconnecting
/// clients can switch to their X25519-only `fast_resume` configuration (skipping
/// ML-KEM encapsulation) and immediately fall back to `initial_pq` on miss.
#[derive(Debug)]
pub(crate) struct TrackingSessionStore {
    inner: Arc<ClientSessionMemoryCache>,
    tls13_tickets: Mutex<HashMap<ServerName<'static>, usize>>,
}

impl TrackingSessionStore {
    pub(crate) fn new(capacity: usize) -> Arc<TrackingSessionStore> {
        Arc::new(TrackingSessionStore {
            inner: Arc::new(ClientSessionMemoryCache::new(capacity.max(1))),
            tls13_tickets: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn has_tls13_ticket(&self, server_name: &ServerName<'static>) -> bool {
        self.tls13_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(server_name)
            .copied()
            .unwrap_or(0)
            > 0
    }

    pub(crate) fn clear_tickets_for(&self, server_name: &ServerName<'static>) {
        self.tls13_tickets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(server_name);
        while self.inner.take_tls13_ticket(server_name).is_some() {}
    }
}

impl rustls::client::ClientSessionStore for TrackingSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.inner.set_tls12_session(server_name, value);
    }

    fn tls12_session(
        &self,
        server_name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.inner.insert_tls13_ticket(server_name.clone(), value);
        let mut counts = self.tls13_tickets.lock().unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(server_name).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        let taken = self.inner.take_tls13_ticket(server_name);
        let mut counts = self.tls13_tickets.lock().unwrap_or_else(|e| e.into_inner());
        match taken {
            Some(_) => {
                if let Some(c) = counts.get_mut(server_name) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        counts.remove(server_name);
                    }
                }
            }
            None => {
                counts.remove(server_name);
            }
        }
        taken
    }
}

type CachedSettingsEntry = (Vec<u8>, Vec<u8>, Arc<Settings>);

/// Reusable client-side TLS 1.3 PSK session cache and paired `(initial_pq,
/// fast_resume)` configuration cache across [`crate::Client`] connections.
///
/// The initial handshake to an endpoint offers hybrid post-quantum
/// `X25519MLKEM768` first (with classical fallback) and caches 256-bit PSK
/// session tickets sent by the server. Subsequent reconnects sharing the same
/// [`TlsSessionCache`] resume with 256-bit PSK + classical `X25519` (skipping
/// `X25519MLKEM768`), automatically falling back to a fresh `X25519MLKEM768`
/// handshake without completing a classical full handshake if the server rejects
/// the ticket (for example after ticket expiry or server restart).
#[derive(Clone)]
pub struct TlsSessionCache {
    store: Arc<TrackingSessionStore>,
    configs: Arc<Mutex<Vec<CachedSettingsEntry>>>,
}

impl Default for TlsSessionCache {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for TlsSessionCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSessionCache").finish_non_exhaustive()
    }
}

impl TlsSessionCache {
    /// Creates a new [`TlsSessionCache`] with default capacity (`256` endpoints).
    #[must_use]
    pub fn new() -> TlsSessionCache {
        Self::with_capacity(DEFAULT_CLIENT_SESSION_CACHE_SIZE)
    }

    /// Creates a new [`TlsSessionCache`] retaining up to `capacity` endpoints.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> TlsSessionCache {
        TlsSessionCache {
            store: TrackingSessionStore::new(capacity),
            configs: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub(crate) fn settings_for(
        &self,
        roots: RootCertStore,
        alpn: &[u8],
    ) -> io::Result<Arc<Settings>> {
        let fp = roots_fingerprint(&roots);
        {
            let guard = self.configs.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((_, _, existing)) =
                guard.iter().find(|(r_fp, a, _)| *r_fp == fp && a == alpn)
            {
                return Ok(Arc::clone(existing));
            }
        }
        let built = build_settings(roots, alpn, None, Some(self.clone()), true)?;
        let mut guard = self.configs.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, _, existing)) = guard.iter().find(|(r_fp, a, _)| *r_fp == fp && a == alpn) {
            return Ok(Arc::clone(existing));
        }
        if guard.len() >= 16 {
            guard.remove(0);
        }
        guard.push((fp, alpn.to_vec(), Arc::clone(&built)));
        Ok(built)
    }
}

fn roots_fingerprint(roots: &RootCertStore) -> Vec<u8> {
    let mut out = Vec::new();
    for anchor in &roots.roots {
        out.extend_from_slice(&(anchor.subject.len() as u32).to_le_bytes());
        out.extend_from_slice(anchor.subject.as_ref());
        out.extend_from_slice(&(anchor.subject_public_key_info.len() as u32).to_le_bytes());
        out.extend_from_slice(anchor.subject_public_key_info.as_ref());
    }
    out
}

/// Paired TLS client configurations sharing one certificate verifier and
/// session store: `initial` accepts TLS 1.3 (preferring hybrid PQ
/// `X25519MLKEM768`) and TLS 1.2 classical fallback, while optional
/// `fast_resume` is TLS 1.3-only for classical PSK resumption.
/// (`zero-rs-server` listeners always require TLS 1.3.)
pub(crate) struct Settings {
    initial: Arc<ClientConfig>,
    fast_resume: Option<Arc<ClientConfig>>,
    cache: Option<TlsSessionCache>,
}

impl Settings {
    pub(crate) fn cache(&self) -> Option<TlsSessionCache> {
        self.cache.clone()
    }

    fn can_fast_resume(&self, name: &ServerName<'static>) -> bool {
        self.fast_resume.is_some()
            && self
                .cache
                .as_ref()
                .is_some_and(|c| c.store.has_tls13_ticket(name))
    }

    fn clear_tickets_for(&self, name: &ServerName<'static>) {
        if let Some(c) = &self.cache {
            c.store.clear_tickets_for(name);
        }
    }
}

fn pq_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

fn classical_resume_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

/// The settings for connections that trust `roots` and ask for the protocol
/// `alpn`.
///
/// No client certificate is offered, and no early data is sent: what goes
/// out before the handshake ends can be sent again by someone else, and a
/// client's first bytes carry its credential (DX11403).
pub(crate) fn settings(roots: RootCertStore, alpn: &[u8]) -> io::Result<Arc<Settings>> {
    build_settings(roots, alpn, None, Some(TlsSessionCache::new()), false)
}

/// Builds or reuses paired TLS settings backed by `cache`.
pub(crate) fn settings_with_cache(
    roots: RootCertStore,
    alpn: &[u8],
    cache: TlsSessionCache,
) -> io::Result<Arc<Settings>> {
    cache.settings_for(roots, alpn)
}

/// A client's own certificate chain and its key, which it presents when the
/// server asks for one.
pub(crate) type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

/// The settings of [`settings`], presenting `identity`, where one is given,
/// to a server that asks for a client certificate.
pub(crate) fn settings_as(
    roots: RootCertStore,
    alpn: &[u8],
    identity: Option<Identity>,
) -> io::Result<Arc<Settings>> {
    let cache = identity.is_none().then(TlsSessionCache::new);
    build_settings(roots, alpn, identity, cache, false)
}

fn build_settings(
    roots: RootCertStore,
    alpn: &[u8],
    identity: Option<Identity>,
    cache: Option<TlsSessionCache>,
    enable_fast_resume: bool,
) -> io::Result<Arc<Settings>> {
    let custom_default = CryptoProvider::get_default().cloned();
    let initial_provider = custom_default
        .clone()
        .unwrap_or_else(|| Arc::new(pq_provider()));

    if enable_fast_resume
        && let (false, None, None, Some(session_cache)) = (
            roots.is_empty(),
            identity.as_ref(),
            custom_default.as_ref(),
            &cache,
        )
    {
        let roots_arc = Arc::new(roots);
        let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
            rustls::client::WebPkiServerVerifier::builder_with_provider(
                roots_arc,
                Arc::clone(&initial_provider),
            )
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        let store_dyn: Arc<dyn rustls::client::ClientSessionStore> =
            Arc::clone(&session_cache.store) as _;

        let mut initial = ClientConfig::builder_with_provider(initial_provider)
            .with_safe_default_protocol_versions()
            .map_err(tls_error)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&verifier))
            .with_no_client_auth();
        initial.alpn_protocols = vec![alpn.to_vec()];
        initial.resumption = Resumption::store(Arc::clone(&store_dyn));

        let shared_creds = Arc::clone(&initial.client_auth_cert_resolver);
        let fast_provider = Arc::new(classical_resume_provider());
        let mut fast = ClientConfig::builder_with_provider(fast_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_error)?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_cert_resolver(shared_creds);
        fast.alpn_protocols = vec![alpn.to_vec()];
        fast.resumption = Resumption::store(store_dyn);

        return Ok(Arc::new(Settings {
            initial: Arc::new(initial),
            fast_resume: Some(Arc::new(fast)),
            cache,
        }));
    }

    let builder = ClientConfig::builder_with_provider(initial_provider)
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(roots);
    let mut config = match identity {
        Some((chain, key)) => {
            let mut cfg = builder
                .with_client_auth_cert(chain, key)
                .map_err(tls_error)?;
            cfg.resumption = Resumption::disabled();
            cfg
        }
        None => {
            let mut cfg = builder.with_no_client_auth();
            if let Some(ref session_cache) = cache {
                let store_dyn: Arc<dyn rustls::client::ClientSessionStore> =
                    Arc::clone(&session_cache.store) as _;
                cfg.resumption = Resumption::store(store_dyn);
            }
            cfg
        }
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(Settings {
        initial: Arc::new(config),
        fast_resume: None,
        cache,
    }))
}

/// The name a server's certificate is checked against: a DNS name or an IP
/// address.
pub(crate) fn server_name(name: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(name.to_owned()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?} is neither a DNS name nor an IP address, so no certificate can be checked against it"),
        )
    })
}

/// The `io::Error` for a failure of TLS, which it carries inside.
fn tls_error(error: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

/// A TCP socket with a TLS session on it. See the [module](self) for how its
/// reads and writes behave.
pub(crate) struct TlsStream {
    conn: ClientConnection,
    socket: TcpStream,
    /// How many of the caller's bytes are in a record that the socket has
    /// not taken in full.
    owed: usize,
    /// Whether the socket has been told not to wait.
    nonblocking: bool,
    /// Whether the TLS close has been queued.
    closing: bool,
    /// Whether the server has ended its side with a TLS close.
    closed: bool,
    /// Decrypted application-data bytes known to remain unread inside `conn`
    /// after the most recent `process_new_packets` / `reader().read(...)` call.
    plaintext_remaining: usize,
}

/// Sentinel error returned internally when a `fast_resume` attempt sees the
/// server decline PSK resumption (`HandshakeKind::Full` /
/// `FullWithHelloRetryRequest`), triggering an immediate reconnect on
/// `initial` (`X25519MLKEM768`) per D599.
#[derive(Debug)]
struct FastResumeDeclined;

impl fmt::Display for FastResumeDeclined {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("server declined TLS 1.3 PSK resumption on fast-resume configuration")
    }
}

impl std::error::Error for FastResumeDeclined {}

impl TlsStream {
    /// Runs the TLS handshake on `socket`, attempting X25519-only PSK
    /// `fast_resume` first whenever a TLS 1.3 ticket is cached for `name` and
    /// falling back to a fresh TCP connection on `initial` (`X25519MLKEM768`)
    /// if the server does not resume (when `peer_addr` is known).
    pub(crate) fn connect(
        socket: TcpStream,
        name: ServerName<'static>,
        settings: Arc<Settings>,
        deadline: Option<Instant>,
    ) -> io::Result<TlsStream> {
        let peer_addr = socket.peer_addr().ok();
        Self::connect_with_fallback(socket, peer_addr, name, settings, deadline)
    }

    pub(crate) fn connect_with_fallback(
        socket: TcpStream,
        peer_addr: Option<SocketAddr>,
        name: ServerName<'static>,
        settings: Arc<Settings>,
        deadline: Option<Instant>,
    ) -> io::Result<TlsStream> {
        if peer_addr.is_some()
            && settings.can_fast_resume(&name)
            && let Some(fast_cfg) = settings.fast_resume.as_ref()
        {
            match Self::connect_one(socket, name.clone(), Arc::clone(fast_cfg), deadline, true) {
                Ok(stream) => return Ok(stream),
                Err(err)
                    if err
                        .get_ref()
                        .is_some_and(|inner| inner.is::<FastResumeDeclined>()) =>
                {
                    settings.clear_tickets_for(&name);
                    let addr = peer_addr.expect("checked Some");
                    let fresh = match deadline {
                        Some(dl) => {
                            let rem = dl.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                return Err(io::Error::new(
                                    io::ErrorKind::TimedOut,
                                    "timed out during the TLS handshake",
                                ));
                            }
                            TcpStream::connect_timeout(&addr, rem)?
                        }
                        None => TcpStream::connect(addr)?,
                    };
                    return Self::connect_one(
                        fresh,
                        name,
                        Arc::clone(&settings.initial),
                        deadline,
                        false,
                    );
                }
                Err(err) => return Err(err),
            }
        }
        Self::connect_one(socket, name, Arc::clone(&settings.initial), deadline, false)
    }

    fn connect_one(
        socket: TcpStream,
        name: ServerName<'static>,
        cfg: Arc<ClientConfig>,
        deadline: Option<Instant>,
        require_resumed: bool,
    ) -> io::Result<TlsStream> {
        let asked = cfg.alpn_protocols.first().cloned();
        let conn = ClientConnection::new(cfg, name).map_err(tls_error)?;
        let mut stream = TlsStream {
            conn,
            socket,
            owed: 0,
            nonblocking: false,
            closing: false,
            closed: false,
            plaintext_remaining: 0,
        };
        stream.handshake(deadline, require_resumed)?;
        // A server that knows nothing of ALPN finishes the handshake without
        // choosing a protocol, and rustls lets that pass. Whatever such a
        // server speaks, it has not said it is the protocol asked for
        // (DX11405).
        if stream.conn.alpn_protocol() != asked.as_deref() {
            let _ = stream.finish();
            return Err(tls_error(rustls::Error::NoApplicationProtocol));
        }
        Ok(stream)
    }

    /// Whether this TLS connection resumed a cached session.
    pub(crate) fn is_resumed(&self) -> bool {
        self.conn.handshake_kind() == Some(HandshakeKind::Resumed)
    }

    /// Key-exchange group negotiated during this handshake, if any.
    pub(crate) fn negotiated_kx_group(&self) -> Option<NamedGroup> {
        self.conn.negotiated_key_exchange_group().map(|g| g.name())
    }

    /// The socket underneath, for its settings.
    pub(crate) fn socket(&self) -> &TcpStream {
        &self.socket
    }

    /// Chooses whether the socket waits. A stream starts out on a socket
    /// that does.
    pub(crate) fn set_nonblocking(&mut self, on: bool) -> io::Result<()> {
        self.socket.set_nonblocking(on)?;
        self.nonblocking = on;
        Ok(())
    }

    /// Whether decrypted application data is already buffered inside rustls
    /// and can be read without waiting on the socket.
    pub(crate) fn has_buffered_plaintext(&self) -> bool {
        self.plaintext_remaining > 0
    }

    /// Reads bytes the server sent.
    ///
    /// `Ok(0)` is the end of the server's side, whether it ended with a TLS
    /// close or the socket just ended: the native protocol frames what it
    /// sends, so its client knows what it got whole (DX11407), and a caller
    /// that cannot tell asks [`TlsStream::closed`]. A timeout of
    /// the socket comes back as the socket gives it, and
    /// [`io::ErrorKind::WouldBlock`] also means that what has come so far
    /// holds nothing to hand out yet.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // What TLS itself has to say, such as its close, goes out when the
        // socket takes it. Reading does not depend on that.
        if self.conn.wants_write() {
            let _ = self.send_records();
        }
        let mut reads = 0;
        loop {
            match self.conn.reader().read(buf) {
                Ok(n) => {
                    self.plaintext_remaining = self.plaintext_remaining.saturating_sub(n);
                    return Ok(n);
                }
                // The socket ended without a TLS close.
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    self.plaintext_remaining = 0;
                    return Ok(0);
                }
                // Nothing decrypted is waiting.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.plaintext_remaining = 0;
                }
                Err(error) => return Err(error),
            }
            // A socket that waits is read once, so that a call never waits
            // longer than the socket's timeout. One that does not wait is
            // read until it has nothing more, within reason.
            let again = if self.nonblocking {
                reads < IDLE_READS
            } else {
                reads == 0
            };
            if !again {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            reads += 1;
            // The end of the socket is noted by TLS, and the reader says
            // which kind of end it was.
            self.conn.read_tls(&mut self.socket)?;
            self.process()?;
        }
    }

    /// Whether the server has ended its side with a TLS close. A read that
    /// returns `Ok(0)` without one means the socket just ended, which anyone
    /// on the way can bring about. A caller whose protocol does not say
    /// where an answer ends has to ask.
    pub(crate) fn closed(&self) -> bool {
        self.closed
    }

    /// Sends some of `buf` and returns how much.
    ///
    /// The bytes count as sent when the socket has taken the whole record
    /// made of them. If the socket's timeout passes first, this fails with
    /// that timeout and keeps the record: the caller offers the same bytes
    /// again, and the call that sees the record leave reports them.
    pub(crate) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.owed == 0 {
            // TLS's own messages go first, so that the caller's bytes find
            // its buffer empty and are taken whole.
            self.send_records()?;
            let take = buf.len().min(RECORD);
            self.owed = self.conn.writer().write(&buf[..take])?;
        }
        self.send_records()?;
        Ok(std::mem::take(&mut self.owed))
    }

    /// Ends this side of the session with a TLS close, and leaves the socket
    /// open in both directions.
    ///
    /// A server that has had the TLS close answers what it still holds, ends
    /// its own side and closes the socket. If the socket ended as well, the
    /// server would take the connection to be over and drop those answers
    /// (DX11408). The close goes out now if the socket takes it, and with a
    /// later read if not. A server that has already closed the socket needs
    /// no close.
    pub(crate) fn finish(&mut self) -> io::Result<()> {
        if !self.closing {
            self.closing = true;
            self.conn.send_close_notify();
        }
        match self.send_records() {
            Err(error) if is_timeout(&error) || is_gone(&error) => Ok(()),
            other => other,
        }
    }

    /// Runs the handshake to its end, with the socket's timeouts set to what
    /// is left until `deadline`.
    fn handshake(&mut self, deadline: Option<Instant>, require_resumed: bool) -> io::Result<()> {
        self.set_nonblocking(false)?;
        // The handshake's messages are small and wait for one another.
        self.socket.set_nodelay(true)?;
        if deadline.is_none() {
            self.socket.set_read_timeout(None)?;
            self.socket.set_write_timeout(None)?;
        }
        loop {
            if let Some(deadline) = deadline {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "timed out during the TLS handshake",
                    ));
                }
                self.socket.set_read_timeout(Some(left))?;
                self.socket.set_write_timeout(Some(left))?;
            }
            if self.conn.wants_write() {
                match self.conn.write_tls(&mut self.socket) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(_) => {}
                    // A timeout is looked into at the top of the loop.
                    Err(error) if retry(&error) => {}
                    Err(error) => return Err(error),
                }
                continue;
            }
            if !self.conn.is_handshaking() {
                return Ok(());
            }
            match self.conn.read_tls(&mut self.socket) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the connection ended during the TLS handshake",
                    ));
                }
                Ok(_) => {
                    self.process()?;
                    if require_resumed
                        && let Some(kind) = self.conn.handshake_kind()
                        && kind != HandshakeKind::Resumed
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            FastResumeDeclined,
                        ));
                    }
                }
                Err(error) if retry(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }

    /// Lets TLS work through what was read from the socket. If TLS fails,
    /// its last word to the server, an alert, is sent if the socket takes
    /// it, and the failure is the error.
    fn process(&mut self) -> io::Result<()> {
        match self.conn.process_new_packets() {
            Ok(state) => {
                self.closed |= state.peer_has_closed();
                self.plaintext_remaining = state.plaintext_bytes_to_read();
                Ok(())
            }
            Err(error) => {
                self.plaintext_remaining = 0;
                let _ = self.send_records();
                Err(tls_error(error))
            }
        }
    }

    /// Sends the records TLS has made. An error leaves the rest where it
    /// is, for a later call.
    fn send_records(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.socket) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl Drop for TlsStream {
    /// Says in TLS that the client is leaving, if the socket takes that at
    /// once, so that the server sees a connection closed and not one cut
    /// off.
    fn drop(&mut self) {
        if self.owed == 0 && !self.conn.is_handshaking() && self.set_nonblocking(true).is_ok() {
            let _ = self.finish();
        }
    }
}

/// Whether a socket call should be made again: it was interrupted, or its
/// timeout passed and the caller decides whether there is time left.
fn retry(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted || is_timeout(error)
}

/// Whether a write failed because the server has closed the connection.
fn is_gone(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
    )
}
