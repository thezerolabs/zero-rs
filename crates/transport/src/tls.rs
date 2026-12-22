//! TLS over TCP, for servers and for clients, and the TLS configurations the
//! crate's transports are built from.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read as _, Write as _};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use aws_lc_rs::aead;
use bytes::Bytes;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, ResolvesClientCert, Resumption,
    WebPkiServerVerifier, verify_server_name,
};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SupportedKxGroup,
    WebPkiSupportedAlgorithms,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::pki_types::DnsName;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, ParsedCertificate, ProducesTickets, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::{
    CipherSuite, DigitallySignedStruct, DistinguishedName, HandshakeKind, NamedGroup,
    ProtocolVersion, SignatureScheme,
};
use zr_base::wipe::Wiped;
use zr_base::{Entropy, OsEntropy};
use zr_core::Nanos;
use zr_gateway::{
    CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId, StreamKind,
    Transport, VerifiedName,
};
use zr_io::{Clock, SystemClock};

use crate::buffer::ByteQueue;
use crate::error::TransportError;
use crate::link::{ByteLink, LinkLimits, OVERRUN, Signals};

/// How much early data a server built by [`server_config`] takes on one
/// TLS-over-TCP connection.
const EARLY_DATA_LIMIT: u32 = 16 * 1024;

/// Default number of sessions a server built by [`server_config`] or
/// [`server_config_from`] remembers for resumption.
pub const DEFAULT_SESSION_CACHE_SIZE: usize = 4096;

/// Default number of client-side resumption entries held in a
/// [`ClientSessionMemoryCache`].
pub const DEFAULT_CLIENT_SESSION_CACHE_SIZE: usize = 256;

/// Default lifetime, in seconds, for stateless 256-bit AEAD TLS 1.3 session
/// tickets produced by [`Aes256GcmTicketer`] (12 hours). The ticket key rolls
/// every half lifetime, so a ticket resumes for at least 6 and at most 12
/// hours.
pub const DEFAULT_TICKET_LIFETIME_SECS: u32 = 12 * 60 * 60;

/// Upper bound on server TLS session cache capacity.
///
/// `rustls::server::ServerSessionMemoryCache::new` eagerly reserves backing
/// hash-map and eviction-queue capacity up front, so rejecting larger values
/// prevents unbounded startup allocations.
pub const MAX_SESSION_CACHE_SIZE: usize = 1_048_576;

/// Key-exchange and cipher-suite profile for TLS 1.3-only configurations
/// (`server_config*_with_resumption*`, [`client_config_with_resumption`], and
/// [`fast_resumption_client_config`], including all `zero-rs-server` TLS
/// listeners).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlsProfile {
    /// Hybrid post-quantum TLS 1.3 prioritizing `X25519MLKEM768` with classical
    /// `X25519`, `SECP256R1`, and `SECP384R1` fallback, and 256-bit AES-GCM
    /// prioritized first.
    #[default]
    HybridPq,
    /// Strict 256-bit hybrid post-quantum TLS 1.3: `X25519MLKEM768` prioritized
    /// first with classical fallback, restricted to 256-bit TLS 1.3 cipher
    /// suites (`TLS13_AES_256_GCM_SHA384` and `TLS13_CHACHA20_POLY1305_SHA256`)
    /// so every session ticket derives a 256-bit or stronger PSK.
    HybridPq256,
    /// Classical ECDHE (`X25519`, `SECP256R1`, `SECP384R1`) without ML-KEM,
    /// with 256-bit cipher suites prioritized first.
    ///
    /// A full handshake on this profile has no post-quantum protection. For
    /// reconnects that skip ML-KEM yet stay post-quantum safe, use the
    /// second configuration of [`fast_resumption_client_config`], which only
    /// resumes, and is post-quantum safe when the handshake that began its
    /// chain of tickets was an `X25519MLKEM768` one.
    Classical,
}

impl TlsProfile {
    /// Builds the `aws-lc-rs` [`CryptoProvider`] corresponding to this profile.
    #[must_use]
    pub fn crypto_provider(self) -> CryptoProvider {
        match self {
            TlsProfile::HybridPq => pq_crypto_provider(),
            TlsProfile::HybridPq256 => {
                let mut provider = pq_crypto_provider();
                provider.cipher_suites = vec![
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
                    rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
                ];
                provider
            }
            TlsProfile::Classical => classical_crypto_provider(),
        }
    }
}

/// Builds an `aws-lc-rs` [`CryptoProvider`] prioritizing hybrid post-quantum
/// key exchange (`X25519MLKEM768`) followed by classical `X25519`, `SECP256R1`,
/// and `SECP384R1`, and 256-bit `TLS13_AES_256_GCM_SHA384` first among TLS 1.3
/// cipher suites.
///
/// Built from `rustls::crypto::aws_lc_rs::default_provider()`, so it retains
/// both TLS 1.3 and TLS 1.2 cipher suites; protocol versions are selected by
/// each configuration builder (`with_safe_default_protocol_versions` for
/// TLS 1.3 + TLS 1.2, or `with_protocol_versions(&[&TLS13])` for TLS 1.3 only).
#[must_use]
pub fn pq_crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

/// Builds an `aws-lc-rs` [`CryptoProvider`] using classical ECDHE key exchange
/// (`X25519`, `SECP256R1`, `SECP384R1`) without ML-KEM, keeping 256-bit
/// `TLS13_AES_256_GCM_SHA384` first among cipher suites.
#[must_use]
pub fn classical_crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1,
    ];
    provider
}

/// A key-exchange group that marks a client configuration as one that only
/// resumes. The second configuration of [`fast_resumption_client_config`]
/// offers its groups through these. Each behaves exactly as the group it
/// wraps, so the handshake's bytes are unchanged; what differs is that
/// [`TlsClientLink`] refuses a full handshake on a configuration that offers
/// one of them, and the QUIC client refuses the configuration.
struct ResumeOnlyGroup(fn() -> &'static dyn SupportedKxGroup);

impl fmt::Debug for ResumeOnlyGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ResumeOnlyGroup").field(&(self.0)()).finish()
    }
}

impl SupportedKxGroup for ResumeOnlyGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        (self.0)().start()
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        (self.0)().start_and_complete(peer_pub_key)
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        (self.0)().ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        (self.0)().name()
    }

    fn fips(&self) -> bool {
        (self.0)().fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        (self.0)().usable_for_version(version)
    }
}

fn x25519() -> &'static dyn SupportedKxGroup {
    rustls::crypto::aws_lc_rs::kx_group::X25519
}

fn secp256r1() -> &'static dyn SupportedKxGroup {
    rustls::crypto::aws_lc_rs::kx_group::SECP256R1
}

fn secp384r1() -> &'static dyn SupportedKxGroup {
    rustls::crypto::aws_lc_rs::kx_group::SECP384R1
}

static RESUME_ONLY_X25519: ResumeOnlyGroup = ResumeOnlyGroup(x25519);
static RESUME_ONLY_SECP256R1: ResumeOnlyGroup = ResumeOnlyGroup(secp256r1);
static RESUME_ONLY_SECP384R1: ResumeOnlyGroup = ResumeOnlyGroup(secp384r1);

/// The groups of [`classical_crypto_provider`], each marked resume-only.
fn resume_only_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        &RESUME_ONLY_X25519,
        &RESUME_ONLY_SECP256R1,
        &RESUME_ONLY_SECP384R1,
    ]
}

/// Whether a configuration with `provider` only resumes: it offers at least
/// one resume-only group.
pub(crate) fn is_resume_only(provider: &CryptoProvider) -> bool {
    provider.kx_groups.iter().any(|group| {
        resume_only_groups()
            .iter()
            .any(|marker| std::ptr::addr_eq(*group, *marker))
    })
}

/// Why a link on a resume-only configuration failed.
const FULL_HANDSHAKE_REFUSED: &str = "the server did not resume the session, and this \
    fast-resume configuration refuses a full handshake: connect with the initial configuration";

/// Configuration for 256-bit symmetric TLS 1.3 PSK session resumption.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsSessionResumptionConfig {
    /// Maximum entries held in the server-side in-memory session cache
    /// (`ServerSessionMemoryCache`) when stateless tickets are disabled.
    /// Set to `0` together with `stateless_tickets = false` to disable
    /// resumption completely.
    pub server_cache_size: usize,
    /// Suggested capacity for the paired client-side
    /// [`ClientSessionMemoryCache`].
    pub client_cache_size: usize,
    /// Lifetime in seconds of stateless 256-bit AES-256-GCM session tickets
    /// issued by [`Aes256GcmTicketer`], sent to clients as the ticket's
    /// lifetime. The server enforces it by rolling the ticket key every half
    /// lifetime and dropping a key once it is a lifetime old: a ticket
    /// resumes for at least half and at most all of this time.
    pub ticket_lifetime_secs: u32,
    /// Number of TLS 1.3 `NewSessionTicket` messages sent after a completed
    /// handshake.
    pub tickets_per_handshake: usize,
    /// Enables stateless 256-bit AES-256-GCM session tickets via
    /// [`Aes256GcmTicketer`], seeded from the injected [`Entropy`] source.
    ///
    /// Stateless tickets are local to the ticketer's generated key(s) and are
    /// not shared across server instances. They cannot be combined with 0-RTT
    /// early data: setting both `stateless_tickets: true` and
    /// `early_data: true` is rejected with [`TransportError::Config`].
    pub stateless_tickets: bool,
    /// Enables TLS 1.3 0-RTT early data on resumed sessions.
    ///
    /// 0-RTT early data requires `stateless_tickets: false` (a stateful
    /// single-use in-memory session cache so replayed tickets are rejected).
    /// Setting `early_data: true` together with `stateless_tickets: true` is
    /// rejected with [`TransportError::Config`]. When
    /// `stateless_tickets: false` and `server_cache_size == 0`, session
    /// resumption and early data both remain disabled.
    pub early_data: bool,
}

impl Default for TlsSessionResumptionConfig {
    fn default() -> Self {
        Self {
            server_cache_size: DEFAULT_SESSION_CACHE_SIZE,
            client_cache_size: DEFAULT_CLIENT_SESSION_CACHE_SIZE,
            ticket_lifetime_secs: DEFAULT_TICKET_LIFETIME_SECS,
            tickets_per_handshake: 2,
            stateless_tickets: true,
            early_data: false,
        }
    }
}

/// Wire version byte for [`Aes256GcmTicketer`] envelopes.
const TICKET_VERSION: u8 = 1;

/// Byte length of the ticket key identifier prefix.
const TICKET_KEY_ID_LEN: usize = 8;

/// Byte length of the AES-256-GCM ticket nonce.
const TICKET_NONCE_LEN: usize = 12;

/// Byte length of the AES-256-GCM authentication tag.
const TICKET_TAG_LEN: usize = 16;

/// Header bytes in front of ticket ciphertext: `version (1) || key_id (8) || nonce (12)`.
const TICKET_HEADER_LEN: usize = 1 + TICKET_KEY_ID_LEN + TICKET_NONCE_LEN;

struct TicketKey {
    id: [u8; TICKET_KEY_ID_LEN],
    aead: aead::LessSafeKey,
    nonce_prefix: [u8; 4],
    nonce_start: u64,
    nonce_issued: AtomicU64,
    /// When the key was made, on its ticketer's clock.
    born: Nanos,
}

impl TicketKey {
    fn generate(entropy: &dyn Entropy, born: Nanos) -> Result<Self, TransportError> {
        let map_err = |err| TransportError::Config(format!("TLS ticket entropy failed: {err}"));
        let mut id = [0u8; TICKET_KEY_ID_LEN];
        entropy.fill_bytes(&mut id).map_err(map_err)?;
        let mut key_bytes = [0u8; 32];
        entropy.fill_bytes(&mut key_bytes).map_err(map_err)?;
        let raw_key = Wiped::new(key_bytes);
        let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &*raw_key).map_err(|_| {
            TransportError::Config("failed to initialize AES-256-GCM ticket key".into())
        })?;
        let mut nonce_prefix = [0u8; 4];
        entropy.fill_bytes(&mut nonce_prefix).map_err(map_err)?;
        let nonce_start = entropy.next_u64().map_err(map_err)?;
        Ok(Self {
            id,
            aead: aead::LessSafeKey::new(unbound),
            nonce_prefix,
            nonce_start,
            nonce_issued: AtomicU64::new(0),
            born,
        })
    }

    /// How long ago, at `now`, the key was made.
    fn age(&self, now: Nanos) -> Nanos {
        now.saturating_sub(self.born)
    }

    fn next_nonce(&self) -> Option<[u8; TICKET_NONCE_LEN]> {
        let mut issued = self.nonce_issued.load(Ordering::Relaxed);
        let seq = loop {
            let next = issued.checked_add(1)?;
            match self.nonce_issued.compare_exchange_weak(
                issued,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break issued,
                Err(current) => issued = current,
            }
        };
        let counter = self.nonce_start.wrapping_add(seq);
        let mut nonce = [0u8; TICKET_NONCE_LEN];
        nonce[..4].copy_from_slice(&self.nonce_prefix);
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        Some(nonce)
    }
}

struct TicketerKeys {
    current: TicketKey,
    previous: Option<TicketKey>,
}

/// Stateless TLS 1.3 session ticketer using 256-bit `AES-256-GCM` keys from
/// an injectable [`Entropy`] source.
///
/// The ticketer rolls its key on its clock, as `rustls` asks of a ticketer
/// (its `ProducesTickets::lifetime` contract): a key seals new tickets for
/// half the lifetime, then only opens the tickets it sealed until it is a
/// lifetime old, and then it is dropped. So a ticket resumes for at least
/// half and at most all of its lifetime, and a key read out of the process
/// opens at most one lifetime of tickets. Keys roll lazily, when the
/// ticketer is next used; after a pause of a lifetime or more, both keys go
/// at once.
///
/// [`Aes256GcmTicketer::rotate`] rolls the key early, keeping the previous
/// key for the tickets it sealed.
pub struct Aes256GcmTicketer {
    keys: RwLock<TicketerKeys>,
    lifetime_secs: u32,
    max_ciphertext_len: AtomicUsize,
    /// Where the keys after the first come from.
    entropy: Arc<dyn Entropy>,
    /// The clock the keys roll on.
    clock: Arc<dyn Clock>,
    /// How long a key seals new tickets: half the lifetime, at least one
    /// nanosecond. A key opens tickets for twice this.
    period: Nanos,
}

impl Aes256GcmTicketer {
    /// Creates a new 256-bit `AES-256-GCM` ticketer whose first key comes
    /// from `entropy`.
    ///
    /// Its keys roll on the system's monotonic clock, and the keys after the
    /// first come from the operating system ([`OsEntropy`]): `entropy` is
    /// borrowed only for the first. To choose both, as a deterministic
    /// simulation does, use [`Aes256GcmTicketer::with_clock`].
    pub fn new(lifetime_secs: u32, entropy: &dyn Entropy) -> Result<Self, TransportError> {
        Self::build(
            lifetime_secs,
            entropy,
            Arc::new(OsEntropy::new()),
            Arc::new(SystemClock::new()),
        )
    }

    /// Creates a ticketer whose keys all come from `entropy` and roll on
    /// `clock`.
    pub fn with_clock(
        lifetime_secs: u32,
        entropy: Arc<dyn Entropy>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        Self::build(lifetime_secs, &*entropy, Arc::clone(&entropy), clock)
    }

    fn build(
        lifetime_secs: u32,
        first: &dyn Entropy,
        entropy: Arc<dyn Entropy>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        let current = TicketKey::generate(first, clock.now())?;
        Ok(Self {
            keys: RwLock::new(TicketerKeys {
                current,
                previous: None,
            }),
            lifetime_secs,
            max_ciphertext_len: AtomicUsize::new(0),
            entropy,
            clock,
            period: (u64::from(lifetime_secs) * 1_000_000_000 / 2).max(1),
        })
    }

    /// Generates a fresh 256-bit `AES-256-GCM` ticket key from `entropy` and
    /// demotes the previous current key to decryption-only.
    pub fn rotate(&self, entropy: &dyn Entropy) -> Result<(), TransportError> {
        let fresh = TicketKey::generate(entropy, self.clock.now())?;
        let mut guard = self.keys.write().unwrap_or_else(PoisonError::into_inner);
        let prev = std::mem::replace(&mut guard.current, fresh);
        guard.previous = Some(prev);
        Ok(())
    }

    /// Whether a key `age` old still opens the tickets it sealed.
    fn opens(&self, age: Nanos) -> bool {
        age < self.period.saturating_mul(2)
    }

    /// Rolls the key at `now` if the current one has sealed tickets for a
    /// whole period, dropping a previous key that is a lifetime old. Returns
    /// whether the current key may seal tickets: `false` when a new key was
    /// due and could not be made.
    fn roll(&self, now: Nanos) -> bool {
        {
            let guard = self.keys.read().unwrap_or_else(PoisonError::into_inner);
            if guard.current.age(now) < self.period {
                return true;
            }
        }
        let mut guard = self.keys.write().unwrap_or_else(PoisonError::into_inner);
        if guard.current.age(now) < self.period {
            return true;
        }
        let Ok(fresh) = TicketKey::generate(&*self.entropy, now) else {
            return false;
        };
        let old = std::mem::replace(&mut guard.current, fresh);
        guard.previous = self.opens(old.age(now)).then_some(old);
        true
    }

    /// Returns the configured ticket lifetime hint, in seconds.
    #[must_use]
    pub const fn lifetime_secs(&self) -> u32 {
        self.lifetime_secs
    }
}

impl fmt::Debug for Aes256GcmTicketer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aes256GcmTicketer")
            .field("lifetime_secs", &self.lifetime_secs)
            .finish_non_exhaustive()
    }
}

impl ProducesTickets for Aes256GcmTicketer {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        self.lifetime_secs
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        let now = self.clock.now();
        if !self.roll(now) {
            return None;
        }
        let guard = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        let nonce_bytes = guard.current.next_nonce()?;
        let mut out = Vec::with_capacity(TICKET_HEADER_LEN + plain.len() + TICKET_TAG_LEN);
        out.push(TICKET_VERSION);
        out.extend_from_slice(&guard.current.id);
        out.extend_from_slice(&nonce_bytes);
        let mut header = [0u8; TICKET_HEADER_LEN];
        header.copy_from_slice(&out);
        out.extend_from_slice(plain);
        let nonce = aead::Nonce::assume_unique_for_key(nonce_bytes);
        let tag = guard
            .current
            .aead
            .seal_in_place_separate_tag(
                nonce,
                aead::Aad::from(header.as_slice()),
                &mut out[TICKET_HEADER_LEN..],
            )
            .ok()?;
        out.extend_from_slice(tag.as_ref());
        self.max_ciphertext_len
            .fetch_max(out.len(), Ordering::SeqCst);
        Some(out)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        if cipher.len() < TICKET_HEADER_LEN + TICKET_TAG_LEN
            || cipher.len() > self.max_ciphertext_len.load(Ordering::SeqCst)
        {
            return None;
        }
        if cipher[0] != TICKET_VERSION {
            return None;
        }
        let header = &cipher[..TICKET_HEADER_LEN];
        let key_id = &cipher[1..1 + TICKET_KEY_ID_LEN];
        let nonce_bytes = &cipher[1 + TICKET_KEY_ID_LEN..TICKET_HEADER_LEN];
        let body = &cipher[TICKET_HEADER_LEN..];
        let (ciphertext, tag) = body.split_at(body.len().checked_sub(TICKET_TAG_LEN)?);
        let nonce = aead::Nonce::try_assume_unique_for_key(nonce_bytes).ok()?;

        // Rolling here too drops a key past its time even while no tickets
        // are issued. Whether a key still opens is judged by its age alone,
        // so a roll that could not make a new key changes nothing here.
        let now = self.clock.now();
        let _ = self.roll(now);
        let guard = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        let key = if guard.current.id.as_slice() == key_id && self.opens(guard.current.age(now)) {
            &guard.current.aead
        } else if let Some(prev) = &guard.previous
            && prev.id.as_slice() == key_id
            && self.opens(prev.age(now))
        {
            &prev.aead
        } else {
            return None;
        };

        let mut plain = ciphertext.to_vec();
        key.open_in_place_separate_tag(nonce, aead::Aad::from(header), tag, &mut plain)
            .ok()?;
        Some(plain)
    }
}

fn check_session_cache_size(size: usize) -> Result<(), TransportError> {
    if size > MAX_SESSION_CACHE_SIZE {
        return Err(TransportError::Config(format!(
            "TLS session cache size {size} exceeds the maximum of {MAX_SESSION_CACHE_SIZE}"
        )));
    }
    Ok(())
}

fn apply_session_cache(
    config: &mut rustls::ServerConfig,
    session_cache_size: usize,
    early_data: bool,
) {
    if session_cache_size == 0 {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
    } else {
        config.session_storage = rustls::server::ServerSessionMemoryCache::new(session_cache_size);
        if early_data {
            config.max_early_data_size = EARLY_DATA_LIMIT;
            config.send_half_rtt_data = true;
        }
    }
}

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

/// Builds a server's TLS configuration accepting **TLS 1.3 and TLS 1.2**.
///
/// All `zero-rs-server` listeners use [`server_config_from_with_resumption`]
/// instead and therefore accept TLS 1.3 only.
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
    server_config_with_session_cache(
        cert_chain,
        key,
        alpn,
        early_data,
        DEFAULT_SESSION_CACHE_SIZE,
    )
}

/// Builds a server's TLS configuration accepting **TLS 1.3 and TLS 1.2**, like
/// [`server_config`], sizing its in-memory resumption cache to
/// `session_cache_size` entries.
///
/// A size of `0` disables server-side session caching
/// (`NoServerSessionStorage`), suppresses TLS 1.3 resumption tickets, and
/// leaves early data disabled. Values above [`MAX_SESSION_CACHE_SIZE`] are
/// refused with [`TransportError::Config`].
pub fn server_config_with_session_cache(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
    early_data: bool,
    session_cache_size: usize,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    check_session_cache_size(session_cache_size)?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(config_error)?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(config_error)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_secret_extraction = true;
    apply_session_cache(&mut config, session_cache_size, early_data);
    Ok(Arc::new(config))
}

/// Builds a client's TLS configuration that trusts the given root
/// certificates and accepts **TLS 1.3 and TLS 1.2**.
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

/// Builds a client's TLS configuration that accepts any server certificate and
/// accepts **TLS 1.3 and TLS 1.2**.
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
/// whether it was revoked cannot be told. The lists are checked first, as
/// [`check_crls`] says, and a handshake checked against a list past its
/// next update is refused unless [`Crls::allow_stale`] says otherwise.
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
    let crls = crls.into();
    check_lists(
        &client_roots.roots,
        &crls,
        &provider.signature_verification_algorithms,
        unix_now(),
    )?;
    let clients = client_verifier(Arc::new(client_roots), crls, &provider)?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .with_client_cert_verifier(clients)
        .with_single_cert(cert_chain, key)
        .map_err(config_error)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_secret_extraction = true;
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
    let crls = crls.into();
    check_lists(
        &roots.roots,
        &crls,
        &provider.signature_verification_algorithms,
        unix_now(),
    )?;
    let servers = server_verifier(Arc::new(roots), crls, &provider)?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .with_webpki_verifier(servers)
        .with_client_auth_cert(cert_chain, key)
        .map_err(config_error)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_secret_extraction = true;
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
    /// When the first of the default chain's certificates ends, in seconds
    /// since the Unix epoch.
    default_ends: i64,
    names: HashMap<String, (Arc<CertifiedKey>, i64)>,
}

impl CertTable {
    /// A table that gives every client `cert_chain`, the end entity's
    /// certificate first, proved with `key`.
    ///
    /// Fails if the chain is empty, if the key cannot be read, if it is not
    /// the key of the certificate, or if a certificate of the chain has
    /// expired or is not valid yet: no client would take it.
    pub fn new(
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<CertTable, TransportError> {
        let (default, default_ends) = certified(cert_chain, key)?;
        Ok(CertTable {
            default,
            default_ends,
            names: HashMap::new(),
        })
    }

    /// When the first of the table's certificates to end stops being valid,
    /// in seconds since the Unix epoch.
    pub fn not_after(&self) -> u64 {
        let ends = self
            .names
            .values()
            .map(|(_, ends)| *ends)
            .fold(self.default_ends, i64::min);
        u64::try_from(ends).unwrap_or(0)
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
        let (certified, ends) = certified(cert_chain, key)?;
        let end_entity = certified.end_entity_cert().map_err(config_error)?;
        let parsed = ParsedCertificate::try_from(end_entity).map_err(config_error)?;
        verify_server_name(&parsed, &ServerName::DnsName(dns.clone()))
            .map_err(|e| refused(format!("the certificate is not for it: {e}")))?;
        self.names
            .insert(dns.as_ref().to_string(), (certified, ends));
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
/// the certificate's and a chain that is out of date. Gives when the first
/// of its certificates ends, in seconds since the Unix epoch.
fn certified(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<(Arc<CertifiedKey>, i64), TransportError> {
    if cert_chain.is_empty() {
        return Err(TransportError::Config("no certificate was given".into()));
    }
    let ends = in_date(&cert_chain, unix_now())?;
    let certified = CertifiedKey::from_der(cert_chain, key, &provider()).map_err(config_error)?;
    Ok((Arc::new(certified), ends))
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
    /// What [`CertTable::not_after`] gave for the table in use.
    not_after: AtomicU64,
}

impl ServerCerts {
    /// Certificates that start with `table`.
    pub fn new(table: CertTable) -> ServerCerts {
        ServerCerts {
            not_after: AtomicU64::new(table.not_after()),
            table: RwLock::new(Arc::new(table)),
            lookups: AtomicU64::new(0),
        }
    }

    /// Gives the handshakes that begin from now on `table`. The table was
    /// built and checked before this call, which only swaps it in.
    pub fn replace(&self, table: CertTable) {
        self.not_after.store(table.not_after(), Ordering::Relaxed);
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
            .map_or(&table.default, |(certified, _)| certified)
            .clone()
    }

    /// How many times the table was read: once for each handshake, and once
    /// for each call of [`ServerCerts::choose`].
    pub fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }

    /// When the first of the certificates of the table in use to end stops
    /// being valid, in seconds since the Unix epoch.
    pub fn not_after(&self) -> u64 {
        self.not_after.load(Ordering::Relaxed)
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
    checks: RwLock<Arc<Checks>>,
    /// What the signatures of a handshake are checked with: the provider's,
    /// which a replacement does not change.
    algorithms: WebPkiSupportedAlgorithms,
    lookups: AtomicU64,
    rechecks: AtomicU64,
    generation: AtomicU64,
}

/// What a client's certificate is checked with, built whole before it is
/// put in place.
struct Checks {
    verifier: Arc<dyn ClientCertVerifier>,
    /// The earliest next update among the lists, in seconds since the Unix
    /// epoch.
    next_update: Option<u64>,
}

impl ClientCerts {
    /// Checks against the authorities `roots` and their revocation lists
    /// `crls`, which are looked up as [`mutual_server_config`] says.
    ///
    /// Fails if there is no root, if a root or a list cannot be read, or if
    /// the lists fail the checks [`check_crls`] makes: each from a root and
    /// signed with its key, one for every root once there is one, and none
    /// stale unless [`Crls::allow_stale`] allows it.
    pub fn new(
        roots: Vec<CertificateDer<'static>>,
        crls: impl Into<Crls>,
    ) -> Result<ClientCerts, TransportError> {
        let provider = provider();
        let crls = crls.into();
        let mut store = rustls::RootCertStore::empty();
        for root in roots {
            store.add(root).map_err(config_error)?;
        }
        let next_update = check_lists(
            &store.roots,
            &crls,
            &provider.signature_verification_algorithms,
            unix_now(),
        )?
        .map(|at| u64::try_from(at).unwrap_or(0));
        let verifier = client_verifier(Arc::new(store), crls, &provider)?;
        Ok(ClientCerts {
            checks: RwLock::new(Arc::new(Checks {
                verifier,
                next_update,
            })),
            algorithms: provider.signature_verification_algorithms,
            lookups: AtomicU64::new(0),
            rechecks: AtomicU64::new(0),
            generation: AtomicU64::new(0),
        })
    }

    /// Convenience constructor for Dual-CA rotation (`[current_ca, next_ca]`).
    ///
    /// Both authorities are trusted concurrently during rotation so live peers
    /// and newly-provisioned peers authenticate seamlessly until the old CA is
    /// retired via [`ClientCerts::replace`].
    pub fn dual_ca(
        current_ca: CertificateDer<'static>,
        next_ca: CertificateDer<'static>,
        crls: impl Into<Crls>,
    ) -> Result<ClientCerts, TransportError> {
        ClientCerts::new(vec![current_ca, next_ca], crls)
    }

    /// Checks the certificates of the handshakes that begin from now on as
    /// `other` does. `other` was built and checked before this call, which
    /// only swaps it in, and then counts one more generation, so that a
    /// host that sees the new count checks its connections again with what
    /// replaced the old.
    pub fn replace(&self, other: ClientCerts) {
        let checks = other
            .checks
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let old = std::mem::replace(
            &mut *self.checks.write().unwrap_or_else(PoisonError::into_inner),
            checks,
        );
        drop(old);
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// What certificates are checked with now. The lock is held only to
    /// take it, not while it checks.
    fn checks(&self) -> Arc<Checks> {
        self.checks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
        self.rechecks.fetch_add(1, Ordering::Relaxed);
        let Some((own, intermediates)) = chain.split_first() else {
            return false;
        };
        self.checks()
            .verifier
            .verify_client_cert(own, intermediates, UnixTime::now())
            .is_ok()
    }

    /// How many times [`ClientCerts::trusts`] was asked.
    pub fn rechecks(&self) -> u64 {
        self.rechecks.load(Ordering::Relaxed)
    }

    /// How many times the roots and lists were replaced. A host compares it
    /// with the count it last saw to learn that it should check its
    /// connections again; once it sees a new count, [`ClientCerts::trusts`]
    /// checks with what replaced the old.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The earliest date the lists in use give for their next update, in
    /// seconds since the Unix epoch; `None` without lists.
    pub fn next_update(&self) -> Option<u64> {
        self.checks().next_update
    }
}

impl fmt::Debug for ClientCerts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCerts")
            .field("lookups", &self.lookups())
            .field("generation", &self.generation())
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
        self.certs
            .checks()
            .verifier
            .verify_client_cert(end_entity, intermediates, now)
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
/// the client's own certificate on the lists of `crls`, if there are any,
/// and refusing it once a list it is looked up in is past its next update,
/// unless stale lists are allowed.
fn client_verifier(
    roots: Arc<rustls::RootCertStore>,
    crls: Crls,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<dyn ClientCertVerifier>, TransportError> {
    let builder = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .with_crls(crls.lists)
        .only_check_end_entity_revocation();
    let builder = match crls.allow_stale {
        true => builder,
        false => builder.enforce_revocation_expiration(),
    };
    builder
        .build()
        .map_err(|err| TransportError::Config(err.to_string()))
}

/// The verifier of servers' certificates that chain to `roots`, looking up
/// a server's own certificate on the lists of `crls` as [`client_verifier`]
/// looks up a client's.
fn server_verifier(
    roots: Arc<rustls::RootCertStore>,
    crls: Crls,
    provider: &Arc<CryptoProvider>,
) -> Result<Arc<rustls::client::WebPkiServerVerifier>, TransportError> {
    let builder =
        rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .with_crls(crls.lists)
            .only_check_end_entity_revocation();
    let builder = match crls.allow_stale {
        true => builder,
        false => builder.enforce_revocation_expiration(),
    };
    builder
        .build()
        .map_err(|err| TransportError::Config(err.to_string()))
}

/// Checks revocation lists against the roots `roots`, as the
/// configurations of this module check them before they are built, and
/// gives the earliest date among the lists for the next update, in seconds
/// since the Unix epoch; `None` without lists.
///
/// Each list must be issued by one of the roots and signed with its key,
/// since only the list of a certificate's own authority is looked up: a
/// list of an authority between a root and the certificates is not taken.
/// Once there is a list, every root must have one, or each certificate it
/// issued would be refused. A list past its next update is refused unless
/// [`Crls::allow_stale`] says otherwise.
pub fn check_crls(
    roots: &rustls::RootCertStore,
    crls: &Crls,
) -> Result<Option<u64>, TransportError> {
    let provider = provider();
    let earliest = check_lists(
        &roots.roots,
        crls,
        &provider.signature_verification_algorithms,
        unix_now(),
    )?;
    Ok(earliest.map(|at| u64::try_from(at).unwrap_or(0)))
}

/// The verifiers a host checks the certificates of the connections it holds
/// with again, when what it trusts is replaced: one for clients and one for
/// servers, built as the configurations of [`mutual_server_config`] and
/// [`mutual_client_config`] build theirs.
pub fn mutual_verifiers(
    roots: rustls::RootCertStore,
    crls: impl Into<Crls>,
) -> Result<
    (
        Arc<dyn ClientCertVerifier>,
        Arc<rustls::client::WebPkiServerVerifier>,
    ),
    TransportError,
> {
    let provider = provider();
    let crls = crls.into();
    check_lists(
        &roots.roots,
        &crls,
        &provider.signature_verification_algorithms,
        unix_now(),
    )?;
    let roots = Arc::new(roots);
    Ok((
        client_verifier(roots.clone(), crls.clone(), &provider)?,
        server_verifier(roots, crls, &provider)?,
    ))
}

/// Builds a server's TLS configuration that presents the certificates of
/// `certs`, chosen anew for each handshake, so that replacing them changes
/// what later handshakes get without a new configuration.
///
/// Builds a hot-reloadable server TLS configuration accepting **TLS 1.3 and
/// TLS 1.2**, with `alpn` and `early_data` as for [`server_config`].
///
/// `zero-rs-server` listeners use [`server_config_from_with_resumption`]
/// instead and therefore accept TLS 1.3 only. With `clients`,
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
    server_config_from_with_session_cache(
        certs,
        clients,
        alpn,
        early_data,
        DEFAULT_SESSION_CACHE_SIZE,
    )
}

/// Builds a server's TLS configuration accepting **TLS 1.3 and TLS 1.2**, like
/// [`server_config_from`], sizing its in-memory resumption cache to
/// `session_cache_size` entries when `clients` is `None`.
///
/// A size of `0` disables server-side session caching
/// (`NoServerSessionStorage`), suppresses TLS 1.3 resumption tickets, and
/// leaves early data disabled. Values above [`MAX_SESSION_CACHE_SIZE`] are
/// always refused with [`TransportError::Config`], even when `clients` is
/// `Some` (where resumption stays disabled so client certificates are checked
/// on every handshake).
pub fn server_config_from_with_session_cache(
    certs: Arc<ServerCerts>,
    clients: Option<Arc<dyn ClientCertVerifier>>,
    alpn: &[&[u8]],
    early_data: bool,
    session_cache_size: usize,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    check_session_cache_size(session_cache_size)?;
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
    config.enable_secret_extraction = true;
    if asks {
        apply_session_cache(&mut config, 0, false);
    } else {
        apply_session_cache(&mut config, session_cache_size, early_data);
    }
    Ok(Arc::new(config))
}

/// A client's leaf certificate and private key for mutual TLS that can be
/// atomically hot-reloaded without dropping existing connections.
///
/// Each handshake reads the current identity once via [`ResolvesClientCert`];
/// [`ClientIdentity::replace`] swaps in a newly validated certificate and key
/// for subsequent handshakes while open connections continue uninterrupted.
pub struct ClientIdentity {
    cert: RwLock<Arc<(Arc<CertifiedKey>, i64)>>,
    lookups: AtomicU64,
    generation: AtomicU64,
    not_after: AtomicU64,
}

impl ClientIdentity {
    /// Builds a hot-reloadable client identity from `cert_chain` (leaf first)
    /// and `key`, validating the key against the certificate and checking
    /// certificate validity dates.
    pub fn new(
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<ClientIdentity, TransportError> {
        let (certified_key, ends) = certified(cert_chain, key)?;
        Ok(ClientIdentity {
            not_after: AtomicU64::new(u64::try_from(ends).unwrap_or(0)),
            cert: RwLock::new(Arc::new((certified_key, ends))),
            lookups: AtomicU64::new(0),
            generation: AtomicU64::new(0),
        })
    }

    /// Validates `cert_chain` and `key` and atomically installs them for all
    /// handshakes starting after this call.
    pub fn replace(
        &self,
        cert_chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), TransportError> {
        let (certified_key, ends) = certified(cert_chain, key)?;
        self.not_after
            .store(u64::try_from(ends).unwrap_or(0), Ordering::Relaxed);
        let next = Arc::new((certified_key, ends));
        let old = std::mem::replace(
            &mut *self.cert.write().unwrap_or_else(PoisonError::into_inner),
            next,
        );
        drop(old);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Returns the currently active [`CertifiedKey`] and increments the lookup
    /// counter.
    pub fn current(&self) -> Arc<CertifiedKey> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let guard = self.cert.read().unwrap_or_else(PoisonError::into_inner);
        guard.0.clone()
    }

    /// Number of handshakes or explicit calls that resolved this identity.
    pub fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }

    /// Number of times [`ClientIdentity::replace`] has rotated the identity.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Earliest expiration timestamp (`notAfter`) in the active chain, in
    /// seconds since the Unix epoch.
    pub fn not_after(&self) -> u64 {
        self.not_after.load(Ordering::Relaxed)
    }
}

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity")
            .field("lookups", &self.lookups())
            .field("generation", &self.generation())
            .field("not_after", &self.not_after())
            .finish()
    }
}

impl ResolvesClientCert for ClientIdentity {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

struct ServerChecks {
    verifier: Arc<WebPkiServerVerifier>,
    next_update: Option<u64>,
}

/// Trust anchors and CRLs a TLS client verifies servers against, supporting
/// atomic Dual-CA (`[current_ca, next_ca]`) hot-reload without dropping live
/// connections.
pub struct ServerRoots {
    checks: RwLock<Arc<ServerChecks>>,
    algorithms: WebPkiSupportedAlgorithms,
    lookups: AtomicU64,
    generation: AtomicU64,
}

impl ServerRoots {
    /// Builds a hot-reloadable server verifier trusting `roots` and enforcing
    /// `crls`.
    pub fn new(
        roots: Vec<CertificateDer<'static>>,
        crls: impl Into<Crls>,
    ) -> Result<ServerRoots, TransportError> {
        let provider = provider();
        let crls = crls.into();
        let mut store = rustls::RootCertStore::empty();
        for root in roots {
            store.add(root).map_err(config_error)?;
        }
        let next_update = check_lists(
            &store.roots,
            &crls,
            &provider.signature_verification_algorithms,
            unix_now(),
        )?
        .map(|at| u64::try_from(at).unwrap_or(0));
        let verifier = server_verifier(Arc::new(store), crls, &provider)?;
        Ok(ServerRoots {
            checks: RwLock::new(Arc::new(ServerChecks {
                verifier,
                next_update,
            })),
            algorithms: provider.signature_verification_algorithms,
            lookups: AtomicU64::new(0),
            generation: AtomicU64::new(0),
        })
    }

    /// Convenience constructor for Dual-CA rotation (`[current_ca, next_ca]`).
    pub fn dual_ca(
        current_ca: CertificateDer<'static>,
        next_ca: CertificateDer<'static>,
        crls: impl Into<Crls>,
    ) -> Result<ServerRoots, TransportError> {
        ServerRoots::new(vec![current_ca, next_ca], crls)
    }

    /// Atomically replaces the active trust roots and CRLs with `other` for
    /// all handshakes beginning after this call.
    pub fn replace(&self, other: ServerRoots) {
        let checks = other
            .checks
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let old = std::mem::replace(
            &mut *self.checks.write().unwrap_or_else(PoisonError::into_inner),
            checks,
        );
        drop(old);
        self.generation.fetch_add(1, Ordering::Release);
    }

    fn checks(&self) -> Arc<ServerChecks> {
        self.checks
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Number of server certificates checked through this bundle.
    pub fn lookups(&self) -> u64 {
        self.lookups.load(Ordering::Relaxed)
    }

    /// Number of times [`ServerRoots::replace`] has rotated the trust store.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Earliest `nextUpdate` among the active CRLs, in seconds since the Unix
    /// epoch; `None` when no CRLs are loaded.
    pub fn next_update(&self) -> Option<u64> {
        self.checks().next_update
    }
}

impl fmt::Debug for ServerRoots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerRoots")
            .field("lookups", &self.lookups())
            .field("generation", &self.generation())
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for ServerRoots {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.lookups.fetch_add(1, Ordering::Relaxed);
        self.checks().verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Builds a mutual **TLS 1.3-only** client configuration backed by
/// hot-reloadable [`ServerRoots`] (for Dual-CA rotation) and a hot-reloadable
/// [`ClientIdentity`] (for leaf certificate rotation).
///
/// Open connections continue undisturbed when either bundle is replaced; every
/// subsequent handshake uses the rotated trust roots and leaf certificate.
pub fn mutual_client_config_from(
    roots: Arc<ServerRoots>,
    identity: Arc<ClientIdentity>,
    alpn: &[&[u8]],
) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let mut config = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .dangerous()
        .with_custom_certificate_verifier(roots)
        .with_client_cert_resolver(identity);
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_secret_extraction = true;
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

/// Where the stateless ticket keys of a resumption builder come from.
enum TicketKeys<'a> {
    /// The first key from this source, the later ones from the operating
    /// system, rolled on the system clock ([`Aes256GcmTicketer::new`]).
    Seeded(&'a dyn Entropy),
    /// Every key from the source, rolled on the clock
    /// ([`Aes256GcmTicketer::with_clock`]).
    Clocked(Arc<dyn Entropy>, Arc<dyn Clock>),
}

fn apply_resumption_config(
    config: &mut rustls::ServerConfig,
    resumption: &TlsSessionResumptionConfig,
    keys: TicketKeys<'_>,
) -> Result<(), TransportError> {
    check_session_cache_size(resumption.server_cache_size)?;
    if resumption.early_data && resumption.stateless_tickets {
        return Err(TransportError::Config(
            "TLS 1.3 0-RTT early data requires stateful single-use session storage \
             (stateless_tickets = false)"
                .into(),
        ));
    }
    if !resumption.stateless_tickets && resumption.server_cache_size == 0 {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        return Ok(());
    }
    if resumption.server_cache_size > 0 {
        config.session_storage =
            rustls::server::ServerSessionMemoryCache::new(resumption.server_cache_size);
    } else {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    }
    if resumption.stateless_tickets {
        let lifetime = resumption.ticket_lifetime_secs;
        let ticketer = match keys {
            TicketKeys::Seeded(entropy) => Aes256GcmTicketer::new(lifetime, entropy)?,
            TicketKeys::Clocked(entropy, clock) => {
                Aes256GcmTicketer::with_clock(lifetime, entropy, clock)?
            }
        };
        config.ticketer = Arc::new(ticketer);
    }
    config.send_tls13_tickets = resumption.tickets_per_handshake;
    if resumption.early_data {
        config.max_early_data_size = EARLY_DATA_LIMIT;
        config.send_half_rtt_data = true;
    }
    Ok(())
}

/// Builds a **TLS 1.3-only** server configuration using `profile` and 256-bit
/// symmetric PSK session resumption configured by `resumption` and seeded via
/// `entropy`.
///
/// The stateless ticket key rolls every half
/// [`TlsSessionResumptionConfig::ticket_lifetime_secs`] on the system's
/// monotonic clock; the first key comes from `entropy` and the later ones
/// from the operating system (see [`Aes256GcmTicketer::new`]). Use
/// [`server_config_with_resumption_clock`] to choose both.
pub fn server_config_with_resumption(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
    profile: TlsProfile,
    resumption: &TlsSessionResumptionConfig,
    entropy: &dyn Entropy,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    single_cert_with_resumption(
        cert_chain,
        key,
        alpn,
        profile,
        resumption,
        TicketKeys::Seeded(entropy),
    )
}

fn single_cert_with_resumption(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
    profile: TlsProfile,
    resumption: &TlsSessionResumptionConfig,
    keys: TicketKeys<'_>,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(profile.crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(config_error)?
            .with_no_client_auth()
            .with_single_cert(cert_chain, key)
            .map_err(config_error)?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_secret_extraction = true;
    apply_resumption_config(&mut config, resumption, keys)?;
    Ok(Arc::new(config))
}

/// Builds a **TLS 1.3-only** server configuration as
/// [`server_config_with_resumption`] does, with every stateless ticket key
/// drawn from `entropy` and rolled on `clock` (see
/// [`Aes256GcmTicketer::with_clock`]).
pub fn server_config_with_resumption_clock(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
    profile: TlsProfile,
    resumption: &TlsSessionResumptionConfig,
    entropy: Arc<dyn Entropy>,
    clock: Arc<dyn Clock>,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    single_cert_with_resumption(
        cert_chain,
        key,
        alpn,
        profile,
        resumption,
        TicketKeys::Clocked(entropy, clock),
    )
}

/// Builds a hot-reloadable **TLS 1.3-only** server configuration backed by
/// [`ServerCerts`] with `profile` and 256-bit symmetric PSK session resumption
/// configured by `resumption` and seeded via `entropy`.
///
/// All `zero-rs-server` TLS listeners are built with this function and
/// therefore accept TLS 1.3 only.
///
/// When `clients` is `Some`, session resumption is disabled so client
/// certificates are verified on every handshake.
///
/// The stateless ticket key rolls as with [`server_config_with_resumption`];
/// use [`server_config_from_with_resumption_clock`] to choose the clock and
/// the source of every key.
pub fn server_config_from_with_resumption(
    certs: Arc<ServerCerts>,
    clients: Option<Arc<dyn ClientCertVerifier>>,
    alpn: &[&[u8]],
    profile: TlsProfile,
    resumption: &TlsSessionResumptionConfig,
    entropy: &dyn Entropy,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    reloadable_with_resumption(
        certs,
        clients,
        alpn,
        profile,
        resumption,
        TicketKeys::Seeded(entropy),
    )
}

/// Builds a hot-reloadable **TLS 1.3-only** server configuration as
/// [`server_config_from_with_resumption`] does, with every stateless ticket
/// key drawn from `entropy` and rolled on `clock` (see
/// [`Aes256GcmTicketer::with_clock`]).
pub fn server_config_from_with_resumption_clock(
    certs: Arc<ServerCerts>,
    clients: Option<Arc<dyn ClientCertVerifier>>,
    alpn: &[&[u8]],
    profile: TlsProfile,
    resumption: &TlsSessionResumptionConfig,
    entropy: Arc<dyn Entropy>,
    clock: Arc<dyn Clock>,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    reloadable_with_resumption(
        certs,
        clients,
        alpn,
        profile,
        resumption,
        TicketKeys::Clocked(entropy, clock),
    )
}

fn reloadable_with_resumption(
    certs: Arc<ServerCerts>,
    clients: Option<Arc<dyn ClientCertVerifier>>,
    alpn: &[&[u8]],
    profile: TlsProfile,
    resumption: &TlsSessionResumptionConfig,
    keys: TicketKeys<'_>,
) -> Result<Arc<rustls::ServerConfig>, TransportError> {
    check_session_cache_size(resumption.server_cache_size)?;
    let builder = rustls::ServerConfig::builder_with_provider(Arc::new(profile.crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?;
    let asks = clients.is_some();
    let builder = match clients {
        Some(clients) => builder.with_client_cert_verifier(clients),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(certs);
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_secret_extraction = true;
    if asks {
        apply_session_cache(&mut config, 0, false);
    } else {
        apply_resumption_config(&mut config, resumption, keys)?;
    }
    Ok(Arc::new(config))
}

/// Creates a shared in-memory client session cache for TLS 1.3 PSK resumption.
#[must_use]
pub fn client_session_cache(capacity: usize) -> Arc<ClientSessionMemoryCache> {
    Arc::new(ClientSessionMemoryCache::new(capacity))
}

/// Builds a **TLS 1.3-only** client configuration using `profile` and
/// `session_store` for 256-bit symmetric PSK session resumption.
pub fn client_config_with_resumption(
    roots: rustls::RootCertStore,
    alpn: &[&[u8]],
    profile: TlsProfile,
    session_store: Arc<dyn ClientSessionStore>,
    early_data: bool,
) -> Result<Arc<rustls::ClientConfig>, TransportError> {
    let mut config =
        rustls::ClientConfig::builder_with_provider(Arc::new(profile.crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(config_error)?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.resumption = Resumption::store(session_store);
    config.enable_early_data = early_data;
    config.enable_secret_extraction = true;
    Ok(Arc::new(config))
}

/// Builds a paired `(initial_pq, fast_resume)` **TLS 1.3-only** client
/// configuration sharing one certificate verifier, one client-credential
/// resolver, and `session_store`.
///
/// `initial_pq` offers `X25519MLKEM768` first, with 256-bit AEAD, on a
/// fresh handshake and stores stateless 256-bit PSK tickets in
/// `session_store`. Like [`TlsProfile::HybridPq256`], it keeps classical
/// groups as a fallback: against a server that has no ML-KEM group, its
/// handshake is classical, and so is every session resumed from its
/// tickets. A client that needs post-quantum protection connects only to
/// servers with `X25519MLKEM768`, as every zero-rs server profile but
/// [`TlsProfile::Classical`] offers it.
/// Reconnecting with `fast_resume` resumes over `X25519` + 256-bit PSK,
/// skipping ML-KEM encapsulation and decapsulation during reconnect storms,
/// and satisfies `rustls`'s `Arc::ptr_eq` verifier and credential identity
/// check for cross-config resumption.
///
/// `fast_resume` only resumes. A resumed session is post-quantum safe only
/// if the chain of tickets behind it began with an ML-KEM handshake, so a
/// [`TlsClientLink`] on `fast_resume` refuses a full handshake: when the
/// server takes no stored ticket (none is left, it expired, or the server
/// restarted and lost its ticket key), the link fails with
/// [`CloseReason::Failed`] right after the server's hello, before any
/// ticket from that server is stored, and the caller connects again with
/// `initial_pq`. A server that asks for a different key share
/// (`HelloRetryRequest`) is refused the same way. The QUIC client refuses
/// `fast_resume` outright, since it cannot make that check; hand it
/// `initial_pq`. `fast_resume` passed to `rustls` directly is not checked.
pub fn fast_resumption_client_config(
    roots: rustls::RootCertStore,
    alpn: &[&[u8]],
    session_store: Arc<dyn ClientSessionStore>,
    early_data: bool,
) -> Result<(Arc<rustls::ClientConfig>, Arc<rustls::ClientConfig>), TransportError> {
    let pq_provider = Arc::new(TlsProfile::HybridPq256.crypto_provider());
    let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&pq_provider),
        )
        .build()
        .map_err(|err| TransportError::Config(err.to_string()))?;

    let mut initial = rustls::ClientConfig::builder_with_provider(pq_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier))
        .with_no_client_auth();
    initial.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    initial.resumption = Resumption::store(Arc::clone(&session_store));
    initial.enable_early_data = early_data;
    initial.enable_secret_extraction = true;

    let shared_creds = Arc::clone(&initial.client_auth_cert_resolver);

    let mut fast_provider = classical_crypto_provider();
    fast_provider.kx_groups = resume_only_groups();
    fast_provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let mut resume = rustls::ClientConfig::builder_with_provider(Arc::new(fast_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(config_error)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(shared_creds);
    resume.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    resume.resumption = Resumption::store(session_store);
    resume.enable_early_data = early_data;
    resume.enable_secret_extraction = true;

    Ok((Arc::new(initial), Arc::new(resume)))
}

/// The provider the configurations are built with: rustls's process-wide
/// default when the application has installed one, otherwise `aws-lc-rs`
/// configured for hybrid post-quantum TLS 1.3 (`X25519MLKEM768` prioritized
/// first with classical fallback).
fn provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(pq_crypto_provider()))
}

fn tune_client(mut config: rustls::ClientConfig, alpn: &[&[u8]]) -> rustls::ClientConfig {
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    config.enable_early_data = true;
    config.enable_secret_extraction = true;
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
    tls: Option<Tls>,
}

impl TlsLink {
    fn inner(&self) -> &Tls {
        self.tls.as_ref().expect("TlsLink active")
    }

    fn inner_mut(&mut self) -> &mut Tls {
        self.tls.as_mut().expect("TlsLink active")
    }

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
        let can_extract = config.enable_secret_extraction;
        let conn = rustls::ServerConnection::new(config).map_err(config_error)?;
        let mut tls = Tls::new(rustls::Connection::Server(conn), info, limits, MAX_FRAGMENT);
        tls.secret_extraction_enabled = can_extract;
        Ok(TlsLink { tls: Some(tls) })
    }

    /// Whether the handshake resumed an earlier session instead of doing a
    /// full handshake. Known once the client's first message has been read.
    pub fn is_resumed(&self) -> bool {
        self.inner().is_resumed()
    }

    /// The key-exchange group negotiated during the handshake, such as
    /// [`NamedGroup::X25519MLKEM768`], once the handshake has completed.
    pub fn negotiated_key_exchange_group(&self) -> Option<NamedGroup> {
        self.inner().negotiated_key_exchange_group()
    }

    /// The cipher suite negotiated during the handshake once known.
    pub fn negotiated_cipher_suite(&self) -> Option<CipherSuite> {
        self.inner().negotiated_cipher_suite()
    }

    /// The TLS protocol version negotiated during the handshake once known.
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.inner().protocol_version()
    }

    /// Releases idle wrapper queue capacity and shrinks `rustls`'s inbound
    /// deframer buffer back to its 4 KiB floor when the connection sits at a
    /// complete TLS record boundary with no unread data buffered.
    pub fn reclaim_idle(&mut self) {
        self.inner_mut().reclaim_idle();
    }

    /// Whether this connection has finished its TLS 1.3 handshake, flushed all
    /// pending TLS records (including `NewSessionTicket` flights), sits on an
    /// exact record boundary, and can extract directional traffic secrets for
    /// kernel `kTLS` offload.
    pub fn can_extract_ktls(&self) -> bool {
        self.tls.as_ref().is_some_and(Tls::can_extract_ktls)
    }

    /// Consumes this user-space `TlsLink` once [`Self::can_extract_ktls`] is
    /// `true`, returning directional `(tx_keys, rx_keys)` for
    /// [`zr_io::ktls::install_ktls`] together with a zero-idle-buffer
    /// [`KtlsLink`] replacement.
    #[allow(clippy::result_large_err)]
    pub fn into_ktls(
        mut self,
        limits: LinkLimits,
        pooled: bool,
        pool: &mut crate::pool::BlockPool,
    ) -> Result<KtlsExtracted, TlsLink> {
        if !self.can_extract_ktls() {
            return Err(self);
        }
        let Some(tls) = self.tls.take() else {
            return Err(self);
        };
        tls.into_ktls(limits, pooled, pool)
            .ok_or(TlsLink { tls: None })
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
    tls: Option<Tls>,
}

impl TlsClientLink {
    fn inner(&self) -> &Tls {
        self.tls.as_ref().expect("TlsClientLink active")
    }

    fn inner_mut(&mut self) -> &mut Tls {
        self.tls.as_mut().expect("TlsClientLink active")
    }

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
        let resume_only = is_resume_only(config.crypto_provider());
        let can_extract = config.enable_secret_extraction;
        let conn = rustls::ClientConnection::new(config, name).map_err(config_error)?;
        info.server_name = server_name.to_string();
        let mut tls = Tls::new(rustls::Connection::Client(conn), info, limits, fragment);
        tls.resume_only = resume_only;
        tls.secret_extraction_enabled = can_extract;
        Ok(TlsClientLink { tls: Some(tls) })
    }

    /// Whether the handshake resumed an earlier session instead of doing a
    /// full handshake. Known once the server's answer has been read.
    pub fn is_resumed(&self) -> bool {
        self.inner().is_resumed()
    }

    /// The key-exchange group negotiated during the handshake, such as
    /// [`NamedGroup::X25519MLKEM768`], once the handshake has completed.
    pub fn negotiated_key_exchange_group(&self) -> Option<NamedGroup> {
        self.inner().negotiated_key_exchange_group()
    }

    /// The cipher suite negotiated during the handshake once known.
    pub fn negotiated_cipher_suite(&self) -> Option<CipherSuite> {
        self.inner().negotiated_cipher_suite()
    }

    /// The TLS protocol version negotiated during the handshake once known.
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.inner().protocol_version()
    }

    /// Whether the server took the early data this link sent. Known once the
    /// server's answer has been read; false before that, and false if the
    /// link sent none.
    pub fn early_data_accepted(&self) -> bool {
        let tls = self.inner();
        match &tls.conn {
            rustls::Connection::Client(client) => {
                tls.early_sent > 0 && client.is_early_data_accepted()
            }
            rustls::Connection::Server(_) => false,
        }
    }

    /// Releases idle wrapper queue capacity and shrinks `rustls`'s inbound
    /// deframer buffer back to its 4 KiB floor when the connection sits at a
    /// complete TLS record boundary with no unread data buffered.
    pub fn reclaim_idle(&mut self) {
        self.inner_mut().reclaim_idle();
    }

    /// Whether this client connection can extract TLS 1.3 traffic keys for
    /// kernel `kTLS` offload.
    pub fn can_extract_ktls(&self) -> bool {
        self.tls.as_ref().is_some_and(Tls::can_extract_ktls)
    }

    /// Consumes this user-space `TlsClientLink` once [`Self::can_extract_ktls`]
    /// is `true`, returning directional `(tx_keys, rx_keys)` and a replacement
    /// [`KtlsLink`].
    #[allow(clippy::result_large_err)]
    pub fn into_ktls(
        mut self,
        limits: LinkLimits,
        pooled: bool,
        pool: &mut crate::pool::BlockPool,
    ) -> Result<KtlsExtracted, TlsClientLink> {
        if !self.can_extract_ktls() {
            return Err(self);
        }
        let Some(tls) = self.tls.take() else {
            return Err(self);
        };
        tls.into_ktls(limits, pooled, pool)
            .ok_or(TlsClientLink { tls: None })
    }
}

/// Extracted directional TLS 1.3 traffic keys and zero-idle-buffer replacement
/// [`KtlsLink`] produced when handing a completed handshake off to Linux
/// `kTLS`.
#[derive(Debug)]
#[non_exhaustive]
pub struct KtlsExtracted {
    /// Replacement [`ByteLink`] preserving handshake identity (`ConnInfo`,
    /// `VerifiedName`, and peer certificate chain) with zero user-space TLS
    /// record state.
    pub link: KtlsLink,
    /// Outbound (`TLS_TX`) traffic keys and initial record sequence number.
    pub tx_keys: zr_io::ktls::KtlsTrafficKeys,
    /// Inbound (`TLS_RX`) traffic keys and initial record sequence number.
    pub rx_keys: zr_io::ktls::KtlsTrafficKeys,
}

/// Post-handshake kernel-offloaded TLS [`ByteLink`].
///
/// Once directional traffic secrets have been installed on the kernel socket
/// via [`zr_io::ktls::install_ktls`], the entire `rustls` state machine and its
/// internal record buffers are dropped. `KtlsLink` delegates plaintext queueing
/// to [`crate::TcpLink`] (sharing the edge's [`crate::BlockPool`] when pooled
/// so an idle connection holds zero heap buffer bytes) while preserving
/// `Transport::Tls` metadata, verified peer certificates, and TLS `close_notify`
/// alert framing.
#[derive(Debug)]
pub struct KtlsLink {
    inner: crate::TcpLink,
    verified_name: Option<VerifiedName>,
    client_chain: Option<Box<[CertificateDer<'static>]>>,
    peer_closed_tls: bool,
    close_notify_pending: bool,
    close_notify_sent: bool,
}

impl KtlsLink {
    fn new(
        info: ConnInfo,
        limits: LinkLimits,
        pooled: bool,
        verified_name: Option<VerifiedName>,
        client_chain: Option<Box<[CertificateDer<'static>]>>,
    ) -> KtlsLink {
        KtlsLink {
            inner: crate::TcpLink::new_with_transport(info, limits, pooled),
            verified_name,
            client_chain,
            peer_closed_tls: false,
            close_notify_pending: false,
            close_notify_sent: false,
        }
    }
}

impl ByteLink for KtlsLink {
    fn feed(&mut self, data: &[u8], now: Nanos) {
        if self.peer_closed_tls {
            return;
        }
        self.inner.feed(data, now);
    }

    fn feed_eof(&mut self) {
        if self.peer_closed_tls {
            if !self.close_notify_sent {
                self.close_notify_pending = true;
            }
            self.inner.shut_peer_clean();
        } else {
            self.close_notify_pending = false;
            self.inner
                .shut_failed("connection ended without a TLS close");
        }
    }

    fn fail(&mut self, reason: &str) {
        self.close_notify_pending = false;
        self.inner.fail(reason);
    }

    fn take_output(&mut self, out: &mut Vec<u8>, max: usize) -> usize {
        let n = self.inner.take_output(out, max);
        if !self.inner.has_output() {
            self.inner.reclaim_idle();
        }
        n
    }

    fn has_output(&self) -> bool {
        self.inner.has_output()
    }

    fn wants_shutdown(&self) -> bool {
        !self.close_notify_pending && self.inner.wants_shutdown()
    }

    fn read_paused(&self) -> bool {
        self.inner.read_paused()
    }

    fn buffered(&mut self) -> usize {
        self.inner.buffered()
    }

    fn wants_write_shutdown(&self) -> bool {
        false
    }

    fn client_chain(&self) -> Option<&[CertificateDer<'static>]> {
        self.client_chain.as_deref()
    }

    fn is_pooled(&self) -> bool {
        self.inner.is_pooled()
    }

    fn recv_tail_room(&self, pool: &crate::pool::BlockPool) -> usize {
        if self.peer_closed_tls {
            return 0;
        }
        self.inner.recv_tail_room(pool)
    }

    fn recv_spare<'a>(&self, pool: &'a mut crate::pool::BlockPool) -> Option<&'a mut [u8]> {
        if self.peer_closed_tls {
            return None;
        }
        self.inner.recv_spare(pool)
    }

    fn commit_recv(&mut self, n: usize, now: Nanos, pool: &mut crate::pool::BlockPool) {
        if self.peer_closed_tls {
            return;
        }
        self.inner.commit_recv(n, now, pool);
    }

    fn push_recv_block(
        &mut self,
        block: crate::pool::BlockId,
        len: usize,
        now: Nanos,
        pool: &mut crate::pool::BlockPool,
    ) {
        if self.peer_closed_tls {
            pool.release(block);
            return;
        }
        self.inner.push_recv_block(block, len, now, pool);
    }

    fn feed_pooled(&mut self, data: &[u8], now: Nanos, pool: &mut crate::pool::BlockPool) -> usize {
        if self.peer_closed_tls {
            return 0;
        }
        self.inner.feed_pooled(data, now, pool)
    }

    fn read_pooled(
        &mut self,
        stream: StreamId,
        buf: &mut [u8],
        pool: &mut crate::pool::BlockPool,
    ) -> Result<Read, StreamError> {
        let res = self.inner.read_pooled(stream, buf, pool);
        if self.inner.buffered() == 0 {
            self.inner.reclaim_idle();
        }
        res
    }

    fn write_pooled(
        &mut self,
        stream: StreamId,
        data: &[u8],
        pool: &mut crate::pool::BlockPool,
    ) -> Result<usize, StreamError> {
        self.inner.write_pooled(stream, data, pool)
    }

    fn can_write_stream(&self) -> bool {
        self.inner.can_write_stream()
    }

    fn peek_output_pooled<'a>(&self, pool: &'a crate::pool::BlockPool) -> &'a [u8] {
        self.inner.peek_output_pooled(pool)
    }

    fn advance_output_pooled(&mut self, n: usize, pool: &mut crate::pool::BlockPool) {
        self.inner.advance_output_pooled(n, pool);
        if !self.inner.has_output() {
            self.inner.reclaim_idle();
        }
    }

    fn take_output_into(&mut self, dst: &mut [u8]) -> usize {
        let n = self.inner.take_output_into(dst);
        if !self.inner.has_output() {
            self.inner.reclaim_idle();
        }
        n
    }

    fn write_output(
        &mut self,
        writer: &mut dyn io::Write,
        pool: &mut crate::pool::BlockPool,
    ) -> io::Result<usize> {
        let res = self.inner.write_output(writer, pool);
        if !self.inner.has_output() {
            self.inner.reclaim_idle();
        }
        res
    }

    fn pool_write_blocked(&self) -> bool {
        self.inner.pool_write_blocked()
    }

    fn notify_pool_writable(&mut self) {
        self.inner.notify_pool_writable();
    }

    fn fail_pooled(&mut self, reason: &str, pool: &mut crate::pool::BlockPool) {
        self.close_notify_pending = false;
        self.inner.fail_pooled(reason, pool);
    }

    fn release_pooled(&mut self, pool: &mut crate::pool::BlockPool) {
        self.inner.release_pooled(pool);
    }

    fn unpooled_buffered(&mut self) -> usize {
        self.inner.unpooled_buffered()
    }

    fn reclaim_idle(&mut self) {
        self.inner.reclaim_idle();
    }

    fn is_ktls(&self) -> bool {
        true
    }

    fn needs_ktls_close_notify(&self) -> bool {
        !self.inner.has_output() && self.close_notify_pending && !self.close_notify_sent
    }

    fn mark_ktls_close_notify_sent(&mut self) {
        self.close_notify_pending = false;
        self.close_notify_sent = true;
    }

    fn note_ktls_peer_close_notify(&mut self) {
        if !self.peer_closed_tls {
            self.peer_closed_tls = true;
            self.inner.feed_eof();
        }
    }

    fn set_async_recv_slack(&mut self, bytes: usize) {
        self.inner.set_async_recv_slack(bytes);
    }
}

impl Connection for KtlsLink {
    fn info(&self) -> &ConnInfo {
        self.inner.info()
    }

    fn is_multi_stream(&self) -> bool {
        false
    }

    fn in_early_data(&self) -> bool {
        false
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.inner.poll_event()
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.inner.open(kind)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        let res = self.inner.read(stream, buf);
        if self.inner.buffered() == 0 {
            self.inner.reclaim_idle();
        }
        res
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        self.inner.write(stream, data)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.inner.finish(stream)?;
        if !self.close_notify_sent {
            self.close_notify_pending = true;
        }
        Ok(())
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.close_notify_pending = false;
        self.inner.reset(stream, code);
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.close_notify_pending = false;
        self.inner.stop(stream, code);
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.close_notify_pending = code == 0 && !self.close_notify_sent;
        self.inner.close(code, reason);
    }

    fn verified_name(&self) -> Option<VerifiedName> {
        self.verified_name.clone()
    }
}

macro_rules! tls_link {
    ($link:ident) => {
        impl ByteLink for $link {
            fn feed(&mut self, data: &[u8], _now: Nanos) {
                self.inner_mut().feed(data);
            }

            fn feed_eof(&mut self) {
                self.inner_mut().feed_eof();
            }

            fn fail(&mut self, reason: &str) {
                self.inner_mut().fail(reason);
            }

            fn take_output(&mut self, out: &mut Vec<u8>, max: usize) -> usize {
                self.inner_mut().take_output(out, max)
            }

            fn take_output_into(&mut self, dst: &mut [u8]) -> usize {
                self.inner_mut().take_output_into(dst)
            }

            fn write_output(
                &mut self,
                writer: &mut dyn io::Write,
                _pool: &mut crate::pool::BlockPool,
            ) -> io::Result<usize> {
                self.inner_mut().write_output(writer)
            }

            fn has_output(&self) -> bool {
                self.inner().has_output()
            }

            fn wants_shutdown(&self) -> bool {
                self.inner().wants_shutdown()
            }

            fn read_paused(&self) -> bool {
                self.inner().read_paused()
            }

            fn buffered(&mut self) -> usize {
                self.inner_mut().buffered()
            }

            fn client_chain(&self) -> Option<&[CertificateDer<'static>]> {
                self.inner().client_chain()
            }

            fn reclaim_idle(&mut self) {
                self.inner_mut().reclaim_idle();
            }

            fn can_extract_ktls(&self) -> bool {
                self.tls.as_ref().is_some_and(Tls::can_extract_ktls)
            }

            fn extract_ktls(
                &mut self,
                limits: LinkLimits,
                pooled: bool,
                pool: &mut crate::pool::BlockPool,
            ) -> Option<(
                Box<dyn ByteLink + Send>,
                zr_io::ktls::KtlsTrafficKeys,
                zr_io::ktls::KtlsTrafficKeys,
            )> {
                if !self.can_extract_ktls() {
                    return None;
                }
                let tls = self.tls.take()?;
                let extracted = tls.into_ktls(limits, pooled, pool)?;
                Some((
                    Box::new(extracted.link),
                    extracted.tx_keys,
                    extracted.rx_keys,
                ))
            }
        }

        impl Connection for $link {
            fn info(&self) -> &ConnInfo {
                &self.inner().info
            }

            fn is_multi_stream(&self) -> bool {
                false
            }

            fn in_early_data(&self) -> bool {
                let tls = self.inner();
                tls.early_accepted && !tls.connected
            }

            fn poll_event(&mut self) -> Option<ConnEvent> {
                self.inner_mut().sig.poll()
            }

            fn open(&mut self, _kind: StreamKind) -> Result<StreamId, StreamError> {
                if self.inner().closed {
                    return Err(StreamError::Closed);
                }
                Err(StreamError::Unsupported)
            }

            fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
                self.inner_mut().read(stream, buf)
            }

            fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
                self.inner_mut().write(stream, data)
            }

            fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
                self.inner_mut().finish(stream)
            }

            fn reset(&mut self, _stream: StreamId, code: u64) {
                self.inner_mut().close(code);
            }

            fn stop(&mut self, _stream: StreamId, code: u64) {
                self.inner_mut().close(code);
            }

            fn close(&mut self, code: u64, _reason: &[u8]) {
                self.inner_mut().close(code);
            }

            fn verified_name(&self) -> Option<VerifiedName> {
                self.inner().verified_name()
            }
        }

        impl fmt::Debug for $link {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match &self.tls {
                    Some(tls) => f
                        .debug_struct(stringify!($link))
                        .field("info", &tls.info)
                        .field("connected", &tls.connected)
                        .field("closed", &tls.closed)
                        .finish_non_exhaustive(),
                    None => f
                        .debug_struct(stringify!($link))
                        .field("extracted", &true)
                        .finish_non_exhaustive(),
                }
            }
        }
    };
}

tls_link!(TlsLink);
tls_link!(TlsClientLink);

/// Tracks 5-byte TLS wire record boundaries across bytes fed to `read_tls`
/// so idle buffer reclaim knows both whether `rustls`'s internal deframer
/// buffer may have grown above its 4 KiB read floor and whether the stream is
/// currently parked at an exact record boundary.
#[derive(Default)]
struct RecordTracker {
    hdr: [u8; RECORD_HEADER],
    hdr_have: u8,
    rem: u16,
    deframer_grown: bool,
}

impl RecordTracker {
    fn before_read(&mut self) {
        if self.hdr_have != 0 || self.rem != 0 {
            self.deframer_grown = true;
        }
    }

    fn mark_grown(&mut self) {
        self.deframer_grown = true;
    }

    fn at_record_boundary(&self) -> bool {
        self.hdr_have == 0 && self.rem == 0
    }

    /// How many leading bytes of `bytes`, fed next, reach the end of the
    /// record they are in, or all of them if they do not. At least one when
    /// `bytes` is not empty.
    fn to_boundary(&self, bytes: &[u8]) -> usize {
        let mut used = 0;
        let mut rem = usize::from(self.rem);
        let mut hdr = self.hdr;
        let mut have = usize::from(self.hdr_have);
        loop {
            if rem > 0 {
                return used + rem.min(bytes.len() - used);
            }
            let take = (RECORD_HEADER - have).min(bytes.len() - used);
            hdr[have..have + take].copy_from_slice(&bytes[used..used + take]);
            have += take;
            used += take;
            if have < RECORD_HEADER {
                return used;
            }
            rem = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
            if rem == 0 {
                return used;
            }
            have = 0;
        }
    }

    fn note(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.rem > 0 {
                let take = bytes.len().min(usize::from(self.rem));
                self.rem -= take as u16;
                bytes = &bytes[take..];
                continue;
            }
            let start = usize::from(self.hdr_have);
            let need = RECORD_HEADER - start;
            let take = bytes.len().min(need);
            self.hdr[start..start + take].copy_from_slice(&bytes[..take]);
            self.hdr_have += take as u8;
            bytes = &bytes[take..];
            if usize::from(self.hdr_have) == RECORD_HEADER {
                self.rem = u16::from_be_bytes([self.hdr[3], self.hdr[4]]);
                self.hdr_have = 0;
            }
        }
    }
}

/// Reader that always yields `WouldBlock` (never `Ok(0)` / EOF) so calling
/// `rustls::Connection::read_tls` triggers `DeframerVecBuffer::prepare_read`'s
/// built-in shrink to 4 KiB without marking the TLS stream as having seen EOF.
struct WouldBlockReader;

impl io::Read for WouldBlockReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }
}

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
    /// Wire record boundary state for zero-overhead idle deframer shrinking.
    wire: RecordTracker,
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
    /// A client on a resume-only configuration: a full handshake is refused
    /// (see [`fast_resumption_client_config`]).
    resume_only: bool,
    /// Whether `rustls` secret extraction was enabled on this connection's
    /// configuration.
    secret_extraction_enabled: bool,
}

fn convert_traffic_secret(
    seq: u64,
    secret: rustls::ConnectionTrafficSecrets,
) -> Option<zr_io::ktls::KtlsTrafficKeys> {
    use zr_io::ktls::{
        KtlsAes128GcmKeys, KtlsAes256GcmKeys, KtlsChaCha20Poly1305Keys, KtlsTrafficKeys,
    };
    let rec_seq = seq.to_be_bytes();
    match secret {
        rustls::ConnectionTrafficSecrets::Aes128Gcm { key, iv } => {
            let key_bytes: [u8; 16] = key.as_ref().try_into().ok()?;
            let iv_full: [u8; 12] = iv.as_ref().try_into().ok()?;
            let mut salt = [0u8; 4];
            let mut iv_tail = [0u8; 8];
            salt.copy_from_slice(&iv_full[..4]);
            iv_tail.copy_from_slice(&iv_full[4..]);
            Some(KtlsTrafficKeys::Aes128Gcm(KtlsAes128GcmKeys::tls13(
                key_bytes, iv_tail, salt, rec_seq,
            )))
        }
        rustls::ConnectionTrafficSecrets::Aes256Gcm { key, iv } => {
            let key_bytes: [u8; 32] = key.as_ref().try_into().ok()?;
            let iv_full: [u8; 12] = iv.as_ref().try_into().ok()?;
            let mut salt = [0u8; 4];
            let mut iv_tail = [0u8; 8];
            salt.copy_from_slice(&iv_full[..4]);
            iv_tail.copy_from_slice(&iv_full[4..]);
            Some(KtlsTrafficKeys::Aes256Gcm(KtlsAes256GcmKeys::tls13(
                key_bytes, iv_tail, salt, rec_seq,
            )))
        }
        rustls::ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
            let key_bytes: [u8; 32] = key.as_ref().try_into().ok()?;
            let iv_full: [u8; 12] = iv.as_ref().try_into().ok()?;
            Some(KtlsTrafficKeys::ChaCha20Poly1305(
                KtlsChaCha20Poly1305Keys::tls13(key_bytes, iv_full, rec_seq),
            ))
        }
        _ => None,
    }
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
            wire: RecordTracker::default(),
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
            resume_only: false,
            secret_extraction_enabled: false,
        }
    }

    fn can_extract_ktls(&self) -> bool {
        self.secret_extraction_enabled
            && self.connected
            && !self.closed
            && !self.broken
            && !self.peer_finished
            && !self.eof
            && !self.finished
            && !self.notify_deferred
            && !self.mute
            && self.early_state == EarlyOut::Idle
            && self.early_out.is_empty()
            && self.inbox.is_empty()
            && self.early.is_empty()
            && !self.early_pending
            && self.wire.at_record_boundary()
            && !self.conn.wants_write()
            && self.protocol_version() == Some(ProtocolVersion::TLSv1_3)
            && matches!(
                self.negotiated_cipher_suite(),
                Some(
                    CipherSuite::TLS13_AES_256_GCM_SHA384
                        | CipherSuite::TLS13_AES_128_GCM_SHA256
                        | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
                )
            )
    }

    fn into_ktls(
        mut self,
        limits: LinkLimits,
        pooled: bool,
        pool: &mut crate::pool::BlockPool,
    ) -> Option<KtlsExtracted> {
        if !self.can_extract_ktls() {
            return None;
        }
        let verified_name = self.verified_name();
        let client_chain = self.client_chain().map(|c| c.to_vec().into_boxed_slice());
        // Drain any already-decrypted plaintext buffered in rustls using the
        // thread-local TLS slab scratch buffer before consuming `self.conn`.
        let mut pending = Vec::new();
        {
            let mut scratch = zr_io::ktls::checkout_thread_tls_buf();
            scratch.resize(zr_io::ktls::DEFAULT_TLS_SLAB_BUF_CAP, 0);
            loop {
                match self.conn.reader().read(scratch.as_mut_slice()) {
                    Ok(n) if n > 0 => pending.extend_from_slice(&scratch[..n]),
                    _ => break,
                }
            }
        }
        let secrets = self.conn.dangerous_extract_secrets().ok()?;
        let tx_keys = convert_traffic_secret(secrets.tx.0, secrets.tx.1)?;
        let rx_keys = convert_traffic_secret(secrets.rx.0, secrets.rx.1)?;
        let mut link = KtlsLink::new(self.info, limits, pooled, verified_name, client_chain);
        link.inner.set_signals(self.sig);
        if !pending.is_empty() {
            let _ = link.feed_pooled(&pending, 0, pool);
            pending.fill(0);
        }
        Some(KtlsExtracted {
            link,
            tx_keys,
            rx_keys,
        })
    }

    fn is_resumed(&self) -> bool {
        self.conn.handshake_kind() == Some(HandshakeKind::Resumed)
    }

    fn negotiated_key_exchange_group(&self) -> Option<NamedGroup> {
        self.conn
            .negotiated_key_exchange_group()
            .map(|group| group.name())
    }

    fn negotiated_cipher_suite(&self) -> Option<CipherSuite> {
        self.conn
            .negotiated_cipher_suite()
            .map(|suite| suite.suite())
    }

    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.conn.protocol_version()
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

    /// The certificates the client proved itself with, on the server side
    /// once the handshake is through.
    fn client_chain(&self) -> Option<&[CertificateDer<'static>]> {
        match &self.conn {
            rustls::Connection::Server(conn) if self.connected => conn.peer_certificates(),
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
            self.wire.before_read();
            let before = rest;
            let mut offer = &rest[..self.offer_len(rest)];
            let offered = offer.len();
            let result = self.conn.read_tls(&mut offer);
            let used = offered - offer.len();
            rest = &rest[used..];
            match result {
                Ok(0) => {
                    self.input_refused();
                    return data.len();
                }
                Ok(_) => {
                    self.wire.note(&before[..used]);
                }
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
            self.wire.before_read();
            let before = self.inbox.front();
            let mut front = &before[..self.offer_len(before)];
            let offered = front.len();
            let result = self.conn.read_tls(&mut front);
            let used = offered - front.len();
            match result {
                Ok(0) => {
                    self.input_refused();
                    self.inbox.clear();
                    break;
                }
                Ok(_) => {
                    self.wire.note(&before[..used]);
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

    /// How much of `data` to give the engine at once. A resume-only client
    /// gives it one record at a time until the server's hello has shown
    /// whether the session resumed, so that a refused full handshake has
    /// read nothing after the hello: no certificate, and no ticket sent with
    /// the server's first flight.
    fn offer_len(&self, data: &[u8]) -> usize {
        if self.resume_only && self.conn.handshake_kind().is_none() {
            self.wire.to_boundary(data)
        } else {
            data.len()
        }
    }

    /// Whether this is a resume-only client whose server has answered with
    /// a full handshake, or asked for another key share first.
    fn refuses_handshake(&self) -> bool {
        self.resume_only
            && matches!(
                self.conn.handshake_kind(),
                Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest)
            )
    }

    /// Lets the engine work through what it was given. Returns false if the
    /// connection failed.
    fn process(&mut self) -> bool {
        match self.conn.process_new_packets() {
            Ok(_) if self.refuses_handshake() => {
                // Nothing this side queued goes out, and no more input is
                // read, so the handshake never finishes and no ticket from
                // this server reaches the store.
                self.fail(FULL_HANDSHAKE_REFUSED);
                false
            }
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
                self.wire.mark_grown();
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
        let mut chunk = zr_io::ktls::checkout_thread_tls_buf();
        chunk.resize(zr_io::ktls::DEFAULT_TLS_SLAB_BUF_CAP, 0);
        loop {
            let room = self.limits.recv.saturating_sub(self.early.len());
            if room == 0 {
                self.early_pending = true;
                return;
            }
            let want = room.min(chunk.len());
            match reader.read(&mut chunk.as_mut_slice()[..want]) {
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

    fn take_output_into(&mut self, dst: &mut [u8]) -> usize {
        if self.mute || dst.is_empty() {
            return 0;
        }
        if self.early_state == EarlyOut::Held {
            self.send_early();
        }
        let mut sink = SliceSink { dst, at: 0 };
        while sink.at < sink.dst.len() && self.conn.wants_write() {
            match self.conn.write_tls(&mut sink) {
                Ok(n) if n > 0 => {}
                _ => break,
            }
        }
        let taken = sink.at;
        if taken > 0 {
            self.offer_room();
        }
        taken
    }

    fn write_output(&mut self, writer: &mut dyn io::Write) -> io::Result<usize> {
        if self.mute {
            return Ok(0);
        }
        if self.early_state == EarlyOut::Held {
            self.send_early();
        }
        if !self.conn.wants_write() {
            return Ok(0);
        }
        let n = self.conn.write_tls(writer)?;
        if n > 0 {
            self.offer_room();
        }
        Ok(n)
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

    fn reclaim_idle(&mut self) {
        if self.inbox.is_empty() {
            self.inbox.clear();
        }
        if self.early.is_empty() {
            self.early.clear();
        }
        if self.early_out.is_empty() && self.early_out.capacity() > 0 {
            self.early_out = Vec::new();
        }
        if self.wire.deframer_grown
            && self.connected
            && !self.closed
            && !self.broken
            && !self.peer_finished
            && !self.eof
            && self.inbox.is_empty()
            && self.early.is_empty()
            && !self.early_pending
            && self.wire.at_record_boundary()
            && self.conn.wants_read()
            && let Err(err) = self.conn.read_tls(&mut WouldBlockReader)
            && err.kind() == io::ErrorKind::WouldBlock
        {
            self.wire.deframer_grown = false;
        }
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

/// The name a certificate gives its subject. A certificate with the subject
/// alternative name extension is known by that alone: its first email
/// address, DNS name or URI, of that kind, and no name if it lists none of
/// them. One without the extension is known by the first common name of its
/// subject, which a host takes only when it is told to. `None` too if the
/// name is not text without control characters.
///
/// It reads the DER of a certificate that the handshake has already parsed
/// and checked, and reads it again with no trust in it: each length is
/// checked against what is there, and anything it does not expect ends
/// the reading with `None`.
pub(crate) fn certificate_name(cert: &CertificateDer<'_>) -> Option<VerifiedName> {
    let tbs = der::tbs(cert)?;
    match tbs.extensions.map(der::alternative_name) {
        Some(Some(alternative)) => alternative,
        _ => der::common_name(tbs.subject).map(VerifiedName::CommonName),
    }
}

/// Every DNS name in the subject alternative name extension of `cert`, in the
/// order the certificate lists them.
///
/// Returns `Some(Vec::new())` when `cert` is well-formed and carries no DNS
/// alternative names. Returns `None` if `cert` fails certificate parsing,
/// repeats the subject alternative name extension, uses non-minimal DER
/// lengths or a non-canonical critical flag, has malformed or trailing DER
/// bytes in its extensions, carries an empty `GeneralNames` or an unknown
/// `GeneralName` tag, or contains a DNS entry that is empty, non-ASCII, or
/// holds a control or whitespace character.
///
/// Use this only to count or classify names already presented in `cert`;
/// checking whether `cert` is valid for a specific server name remains the
/// TLS library's judgement (`rustls::client::verify_server_name`).
pub fn certificate_dns_names(cert: &CertificateDer<'_>) -> Option<Vec<String>> {
    ParsedCertificate::try_from(cert).ok()?;
    let tbs = der::tbs(cert)?;
    match tbs.extensions {
        Some(extensions) => der::dns_names(extensions),
        None => Some(Vec::new()),
    }
}

/// Seconds since the Unix epoch now.
fn unix_now() -> i64 {
    i64::try_from(UnixTime::now().as_secs()).unwrap_or(i64::MAX)
}

/// `seconds` since the Unix epoch as a date and time in UTC, to name it in
/// an error.
fn utc(seconds: i64) -> String {
    let (days, of_day) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    let (y, m, d) = der::civil_from_days(days);
    let (hour, minute, second) = (of_day / 3600, of_day / 60 % 60, of_day % 60);
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Refuses a chain one of whose certificates has expired, or is not valid
/// yet, at `now`, in seconds since the Unix epoch, or whose dates cannot be
/// read. Gives the earliest end among them.
fn in_date(chain: &[CertificateDer<'_>], now: i64) -> Result<i64, TransportError> {
    let mut ends = i64::MAX;
    for (at, cert) in chain.iter().enumerate() {
        let which = match at {
            0 => "the certificate".to_string(),
            _ => format!("certificate {} of the chain", at + 1),
        };
        let refused = |why: String| TransportError::Config(format!("{which} {why}"));
        let Some((from, until)) = der::tbs(cert).and_then(|tbs| der::validity(tbs.validity)) else {
            return Err(refused("has dates that cannot be read".into()));
        };
        if now > until {
            return Err(refused(format!("expired on {}", utc(until))));
        }
        if now < from {
            return Err(refused(format!("is not valid until {}", utc(from))));
        }
        ends = ends.min(until);
    }
    Ok(ends)
}

/// Checks revocation lists against the roots `roots` before anything is
/// built with them, and gives the earliest next update among them; `None`
/// without lists.
///
/// Each list must be issued by one of the roots, and signed with its key:
/// a list from any other authority would leave the certificates it is
/// meant for refused, since only a certificate's own authority's list is
/// looked up. Once there is a list, every root must have one, or each
/// certificate it issued would be refused for want of a list to look it
/// up in. A list past its next update is refused, unless stale lists are
/// allowed.
fn check_lists(
    roots: &[rustls::pki_types::TrustAnchor<'_>],
    crls: &Crls,
    algorithms: &WebPkiSupportedAlgorithms,
    now: i64,
) -> Result<Option<i64>, TransportError> {
    if crls.lists.is_empty() {
        return Ok(None);
    }
    let mut covered = vec![false; roots.len()];
    let mut earliest = i64::MAX;
    for (at, list) in crls.lists.iter().enumerate() {
        let refused = |why: &str| {
            TransportError::Config(format!(
                "revocation list {} of {}: {why}",
                at + 1,
                crls.lists.len()
            ))
        };
        let read = der::revocation_list(list).ok_or_else(|| refused("it cannot be read"))?;
        let mut named = false;
        let mut signed = None;
        for (index, root) in roots.iter().enumerate() {
            if root.subject.as_ref() != read.issuer {
                continue;
            }
            named = true;
            if signed_by(&read, root.subject_public_key_info.as_ref(), algorithms) {
                signed = Some(index);
                break;
            }
        }
        match (named, signed) {
            (false, _) => {
                return Err(refused(
                    "its issuer is none of the roots; a list must come from a root",
                ));
            }
            (true, None) => {
                return Err(refused(
                    "it is in a root's name and not signed with that root's key",
                ));
            }
            (true, Some(index)) => covered[index] = true,
        }
        if now >= read.next_update && !crls.allow_stale {
            return Err(refused(&format!(
                "it is stale: its next update was due on {}; stale lists are refused unless \
                 they are allowed",
                utc(read.next_update)
            )));
        }
        earliest = earliest.min(read.next_update);
    }
    if let Some(at) = covered.iter().position(|covered| !covered) {
        return Err(TransportError::Config(format!(
            "root {} of {} has no revocation list, and other roots have one: every certificate \
             it issued would be refused",
            at + 1,
            roots.len()
        )));
    }
    Ok(Some(earliest))
}

/// Whether the list `read` is signed with the key whose public key info,
/// without its outer tag and length, is `key_info`, by one of `algorithms`.
fn signed_by(
    read: &der::List<'_>,
    key_info: &[u8],
    algorithms: &WebPkiSupportedAlgorithms,
) -> bool {
    let Some((key_algorithm, key)) = der::public_key(key_info) else {
        return false;
    };
    algorithms.all.iter().any(|algorithm| {
        algorithm.public_key_alg_id().as_ref() == key_algorithm
            && algorithm.signature_alg_id().as_ref() == read.algorithm
            && algorithm
                .verify_signature(key, read.signed, read.signature)
                .is_ok()
    })
}

/// The little of DER that [`certificate_name`], [`in_date`] and
/// [`check_lists`] read.
mod der {
    use zr_gateway::VerifiedName;

    const INTEGER: u8 = 0x02;
    const SEQUENCE: u8 = 0x30;
    const BOOLEAN: u8 = 0x01;
    const BIT_STRING: u8 = 0x03;
    const OCTET_STRING: u8 = 0x04;
    const OBJECT_ID: u8 = 0x06;
    const SET: u8 = 0x31;
    /// A certificate's version and its extensions, tagged in context.
    const VERSION: u8 = 0xa0;
    const EXTENSIONS: u8 = 0xa3;
    /// The alternative names taken as a name: an email address, a DNS name
    /// and a URI.
    const EMAIL: u8 = 0x81;
    const DNS: u8 = 0x82;
    const URI: u8 = 0x86;
    /// The kinds of string a common name is taken in.
    const UTF8_STRING: u8 = 0x0c;
    const PRINTABLE_STRING: u8 = 0x13;
    const IA5_STRING: u8 = 0x16;
    /// The two ways a date is written.
    const UTC_TIME: u8 = 0x17;
    const GENERALIZED_TIME: u8 = 0x18;
    /// The subject alternative name extension, 2.5.29.17.
    const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
    /// The common name attribute, 2.5.4.3.
    const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

    /// The first element of `input`: its tag, its contents and what follows
    /// it. `None` if it is cut short, its tag takes more than one byte, or
    /// its length is not a minimal definite encoding of at most four bytes.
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
            let bytes = input.get(2..2 + count)?;
            // DER requires minimal definite-length encodings: no leading zero
            // byte and no long form for lengths below 0x80.
            if bytes[0] == 0 {
                return None;
            }
            let mut len = 0usize;
            for &byte in bytes {
                len = len.checked_mul(256)?.checked_add(usize::from(byte))?;
            }
            if len < 0x80 {
                return None;
            }
            (len, 2 + count)
        };
        let end = start.checked_add(len)?;
        Some((tag, input.get(start..end)?, input.get(end..)?))
    }

    /// The contents of `input` if it is one element tagged `tag`.
    fn inside(input: &[u8], tag: u8) -> Option<&[u8]> {
        match element(input)? {
            (found, contents, []) if found == tag => Some(contents),
            _ => None,
        }
    }

    /// The elements one after another, each as its tag and its contents,
    /// until the input ends or one does not read.
    struct Elements<'a>(&'a [u8]);

    impl<'a> Iterator for Elements<'a> {
        type Item = (u8, &'a [u8]);

        fn next(&mut self) -> Option<(u8, &'a [u8])> {
            let (tag, contents, rest) = element(self.0)?;
            self.0 = rest;
            Some((tag, contents))
        }
    }

    /// The parts of a certificate's signed part that are read, each as its
    /// contents.
    pub(super) struct Tbs<'a> {
        pub(super) validity: &'a [u8],
        pub(super) subject: &'a [u8],
        pub(super) extensions: Option<&'a [u8]>,
    }

    /// The signed part of the certificate `cert`.
    pub(super) fn tbs(cert: &[u8]) -> Option<Tbs<'_>> {
        // The certificate is the part to be signed, then the signature's
        // algorithm and the signature.
        let (tag, signed) = Elements(inside(cert, SEQUENCE)?).next()?;
        if tag != SEQUENCE {
            return None;
        }
        let mut fields = Elements(signed);
        let (mut tag, _) = fields.next()?;
        if tag == VERSION {
            (tag, _) = fields.next()?;
        }
        // The serial number, then the signature's algorithm and the issuer.
        if tag != INTEGER {
            return None;
        }
        fields.next()?;
        fields.next()?;
        let (tag, validity) = fields.next()?;
        if tag != SEQUENCE {
            return None;
        }
        let (tag, subject) = fields.next()?;
        if tag != SEQUENCE {
            return None;
        }
        // The subject's public key, then the optional fields.
        fields.next()?;
        let extensions = fields
            .find(|(tag, _)| *tag == EXTENSIONS)
            .map(|(_, extensions)| extensions);
        Some(Tbs {
            validity,
            subject,
            extensions,
        })
    }

    /// A certificate's validity: its first and its last second, in seconds
    /// since the Unix epoch.
    pub(super) fn validity(validity: &[u8]) -> Option<(i64, i64)> {
        let mut dates = Elements(validity);
        let (tag, from) = dates.next()?;
        let from = time(tag, from)?;
        let (tag, until) = dates.next()?;
        let until = time(tag, until)?;
        dates.0.is_empty().then_some((from, until))
    }

    /// A date written as a UTC time or a generalized time, in UTC, to the
    /// second, as certificates and revocation lists write them, in seconds
    /// since the Unix epoch.
    fn time(tag: u8, text: &[u8]) -> Option<i64> {
        let number = |digits: &[u8]| {
            digits.iter().try_fold(0i64, |sum, &digit| {
                digit
                    .is_ascii_digit()
                    .then(|| sum * 10 + i64::from(digit - b'0'))
            })
        };
        let (year, rest) = match (tag, text.len()) {
            // Two digits of the year: 50 and above are of the 1900s.
            (UTC_TIME, 13) => {
                let year = number(&text[..2])?;
                (
                    if year >= 50 { 1900 + year } else { 2000 + year },
                    &text[2..],
                )
            }
            (GENERALIZED_TIME, 15) => (number(&text[..4])?, &text[4..]),
            _ => return None,
        };
        if rest[10] != b'Z' {
            return None;
        }
        let month = number(&rest[0..2])?;
        let day = number(&rest[2..4])?;
        let (hour, minute, second) = (
            number(&rest[4..6])?,
            number(&rest[6..8])?,
            number(&rest[8..10])?,
        );
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return None,
        };
        if day < 1 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
        Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
    }

    /// Days from 1970-01-01 to `y`-`m`-`d` of the civil calendar, counted
    /// in eras of 400 years from 0000-03-01.
    fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let year_of_era = y - era * 400;
        let day_of_year = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
    }

    /// The civil date `days` after 1970-01-01: the year, the month and the
    /// day.
    pub(super) fn civil_from_days(days: i64) -> (i64, i64, i64) {
        let days = days + 719_468;
        let era = days.div_euclid(146_097);
        let day_of_era = days - era * 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let shifted = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * shifted + 2) / 5 + 1;
        let month = if shifted < 10 {
            shifted + 3
        } else {
            shifted - 9
        };
        let year = year_of_era + era * 400;
        (if month <= 2 { year + 1 } else { year }, month, day)
    }

    /// What is checked of a revocation list before it is used.
    pub(super) struct List<'a> {
        /// The part that is signed, whole, with its tag and length.
        pub(super) signed: &'a [u8],
        /// The contents of its issuer's name.
        pub(super) issuer: &'a [u8],
        /// The date it gives for the next list, in seconds since the Unix
        /// epoch.
        pub(super) next_update: i64,
        /// The contents of its signature's algorithm identifier.
        pub(super) algorithm: &'a [u8],
        /// The signature.
        pub(super) signature: &'a [u8],
    }

    /// The parts of the revocation list `list` that are checked. A list
    /// without a next update is not read: its freshness cannot be told.
    pub(super) fn revocation_list(list: &[u8]) -> Option<List<'_>> {
        let body = inside(list, SEQUENCE)?;
        let (tag, tbs, rest) = element(body)?;
        if tag != SEQUENCE {
            return None;
        }
        let signed = &body[..body.len() - rest.len()];
        let mut parts = Elements(rest);
        let (tag, algorithm) = parts.next()?;
        if tag != SEQUENCE {
            return None;
        }
        let (tag, bits) = parts.next()?;
        if tag != BIT_STRING || !parts.0.is_empty() {
            return None;
        }
        let (&0, signature) = bits.split_first()? else {
            return None;
        };
        // The version, if any, then the signature's algorithm, the issuer,
        // this update and the next.
        let mut fields = Elements(tbs);
        let (mut tag, _) = fields.next()?;
        if tag == INTEGER {
            (tag, _) = fields.next()?;
        }
        if tag != SEQUENCE {
            return None;
        }
        let (tag, issuer) = fields.next()?;
        if tag != SEQUENCE {
            return None;
        }
        let (tag, this_update) = fields.next()?;
        time(tag, this_update)?;
        let (tag, next_update) = fields.next()?;
        let next_update = time(tag, next_update)?;
        Some(List {
            signed,
            issuer,
            next_update,
            algorithm,
            signature,
        })
    }

    /// A subject public key info, given without its outer tag and length:
    /// the contents of its algorithm identifier, and the key.
    pub(super) fn public_key(info: &[u8]) -> Option<(&[u8], &[u8])> {
        let mut parts = Elements(info);
        let (tag, algorithm) = parts.next()?;
        if tag != SEQUENCE {
            return None;
        }
        let (tag, bits) = parts.next()?;
        if tag != BIT_STRING || !parts.0.is_empty() {
            return None;
        }
        match bits.split_first()? {
            (&0, key) => Some((algorithm, key)),
            _ => None,
        }
    }

    /// The name the subject alternative name extension among `extensions`
    /// gives: its first email address, DNS name or URI, of that kind.
    /// `None` if there is no such extension; `Some(None)` if it lists none
    /// of those, or the extensions cannot be read.
    pub(super) fn alternative_name(extensions: &[u8]) -> Option<Option<VerifiedName>> {
        let Some(list) = inside(extensions, SEQUENCE) else {
            return Some(None);
        };
        for (tag, extension) in Elements(list) {
            if tag != SEQUENCE {
                return Some(None);
            }
            let mut parts = Elements(extension);
            let Some((OBJECT_ID, id)) = parts.next() else {
                return Some(None);
            };
            if id != SUBJECT_ALT_NAME {
                continue;
            }
            let Some((mut tag, mut value)) = parts.next() else {
                return Some(None);
            };
            if tag == BOOLEAN {
                let Some(next) = parts.next() else {
                    return Some(None);
                };
                (tag, value) = next;
            }
            if tag != OCTET_STRING {
                return Some(None);
            }
            let Some(names) = inside(value, SEQUENCE) else {
                return Some(None);
            };
            return Some(Elements(names).find_map(|(tag, name)| {
                let kind = match tag {
                    EMAIL => VerifiedName::Email,
                    DNS => VerifiedName::Dns,
                    URI => VerifiedName::Uri,
                    _ => return None,
                };
                text(name).map(kind)
            }));
        }
        None
    }

    /// Every DNS name (`dNSName`, context tag 2) in the subject alternative
    /// name extension among `extensions`.
    ///
    /// Fails closed (`None`) if the extension sequence has non-minimal DER
    /// lengths, malformed or trailing bytes, repeats the subject alternative
    /// name extension, carries a non-canonical critical `BOOLEAN` (`!= 0xff`),
    /// has an empty `GeneralNames` or an unknown `GeneralName` tag, or holds
    /// an empty, non-ASCII, control-character, or whitespace DNS entry.
    pub(super) fn dns_names(extensions: &[u8]) -> Option<Vec<String>> {
        let list = inside(extensions, SEQUENCE)?;
        let mut exts = Elements(list);
        let mut found: Option<Vec<String>> = None;
        for (tag, extension) in exts.by_ref() {
            if tag != SEQUENCE {
                return None;
            }
            let mut parts = Elements(extension);
            let (OBJECT_ID, id) = parts.next()? else {
                return None;
            };
            if id != SUBJECT_ALT_NAME {
                continue;
            }
            if found.is_some() {
                return None;
            }
            let (mut tag, mut value) = parts.next()?;
            if tag == BOOLEAN {
                if value != [0xff] {
                    return None;
                }
                (tag, value) = parts.next()?;
            }
            if tag != OCTET_STRING || !parts.0.is_empty() {
                return None;
            }
            let names_seq = inside(value, SEQUENCE)?;
            if names_seq.is_empty() {
                return None;
            }
            let mut names = Elements(names_seq);
            let mut dns = Vec::new();
            for (tag, name) in names.by_ref() {
                if !matches!(
                    tag,
                    0xa0 | 0x81 | 0x82 | 0xa3 | 0xa4 | 0xa5 | 0x86 | 0x87 | 0x88
                ) {
                    return None;
                }
                if tag == DNS {
                    if !name.is_ascii() || name.iter().any(u8::is_ascii_whitespace) {
                        return None;
                    }
                    dns.push(text(name)?);
                }
            }
            if !names.0.is_empty() {
                return None;
            }
            found = Some(dns);
        }
        if !exts.0.is_empty() {
            return None;
        }
        Some(found.unwrap_or_default())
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

struct SliceSink<'a> {
    dst: &'a mut [u8],
    at: usize,
}

impl io::Write for SliceSink<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = buf.len().min(self.dst.len() - self.at);
        self.dst[self.at..self.at + n].copy_from_slice(&buf[..n]);
        self.at += n;
        Ok(n)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let mut total = 0;
        for buf in bufs {
            if self.at == self.dst.len() {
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

    #[test]
    fn certificate_dns_names_lists_every_dns_san_and_fails_closed_on_malformed_der() {
        use rcgen::SanType;
        let issue = |sans: Vec<SanType>| {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.subject_alt_names = sans;
            let key = rcgen::KeyPair::generate().unwrap();
            params.self_signed(&key).unwrap().der().clone()
        };

        let none = issue(Vec::new());
        assert_eq!(certificate_dns_names(&none), Some(Vec::new()));

        let mixed = issue(vec![
            SanType::IpAddress("10.0.0.1".parse().unwrap()),
            SanType::DnsName(ia5("n0.cluster.test")),
            SanType::Rfc822Name(ia5("ops@cluster.test")),
            SanType::DnsName(ia5("*.cluster.test")),
            SanType::URI(ia5("spiffe://cluster.test/node/0")),
            SanType::DnsName(ia5("other.example.net")),
        ]);
        assert_eq!(
            certificate_dns_names(&mixed),
            Some(vec![
                "n0.cluster.test".to_string(),
                "*.cluster.test".to_string(),
                "other.example.net".to_string(),
            ])
        );

        let cut = CertificateDer::from(mixed.as_ref()[..mixed.len() / 2].to_vec());
        assert_eq!(certificate_dns_names(&cut), None);
        let mut trailing = mixed.as_ref().to_vec();
        trailing.push(0);
        assert_eq!(certificate_dns_names(&CertificateDer::from(trailing)), None);

        // Two subject alternative name extensions in one extension sequence are refused.
        let one_san: &[u8] = &[
            0x30, 0x0e, // Extension SEQUENCE
            0x06, 0x03, 0x55, 0x1d, 0x11, // OID 2.5.29.17
            0x04, 0x07, // OCTET STRING
            0x30, 0x05, // GeneralNames SEQUENCE
            0x82, 0x03, b'a', b'.', b'b', // dNSName "a.b"
        ];
        let mut single_ext = vec![0x30, one_san.len() as u8];
        single_ext.extend_from_slice(one_san);
        assert_eq!(der::dns_names(&single_ext), Some(vec!["a.b".to_string()]));
        let mut dup_ext = vec![0x30, (one_san.len() * 2) as u8];
        dup_ext.extend_from_slice(one_san);
        dup_ext.extend_from_slice(one_san);
        assert_eq!(der::dns_names(&dup_ext), None);

        // Helper encoding minimal DER TLV for unit tests below.
        let tlv = |tag: u8, body: &[u8]| {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                assert!(body.len() <= 0xff);
                out.push(0x81);
                out.push(body.len() as u8);
            }
            out.extend_from_slice(body);
            out
        };
        let san_exts = |critical: Option<&[u8]>, ext_value: &[u8]| {
            let mut body = vec![0x06, 0x03, 0x55, 0x1d, 0x11];
            if let Some(flag) = critical {
                body.extend_from_slice(&tlv(0x01, flag));
            }
            body.extend_from_slice(&tlv(0x04, ext_value));
            tlv(0x30, &tlv(0x30, &body))
        };

        // Non-minimal DER lengths are rejected: 0x81 0x05 (< 0x80) and 0x82 0x00 0x80 (leading 0).
        let long_short_seq = &[0x30, 0x81, 0x05, 0x82, 0x03, b'a', b'.', b'b'];
        assert_eq!(der::dns_names(&san_exts(None, long_short_seq)), None);

        let name_128 = vec![b'a'; 128];
        let mut minimal_128 = vec![0x82, 0x81, 0x80];
        minimal_128.extend_from_slice(&name_128);
        assert_eq!(
            der::dns_names(&san_exts(None, &tlv(0x30, &minimal_128))),
            Some(vec!["a".repeat(128)])
        );
        let mut leading_zero_128 = vec![0x82, 0x82, 0x00, 0x80];
        leading_zero_128.extend_from_slice(&name_128);
        assert_eq!(
            der::dns_names(&san_exts(None, &tlv(0x30, &leading_zero_128))),
            None
        );

        // Critical BOOLEAN is accepted only when encoded canonically as [0xff].
        let valid_gn = tlv(0x30, &[0x82, 0x03, b'a', b'.', b'b']);
        assert_eq!(
            der::dns_names(&san_exts(Some(&[0xff]), &valid_gn)),
            Some(vec!["a.b".to_string()])
        );
        for bad_bool in [&[][..], &[0x00], &[0x01], &[0xff, 0xff]] {
            assert_eq!(
                der::dns_names(&san_exts(Some(bad_bool), &valid_gn)),
                None,
                "expected refusal for BOOLEAN {bad_bool:?}"
            );
        }

        // Empty GeneralNames (RFC 5280 requires SIZE (1..MAX)) is rejected.
        assert_eq!(der::dns_names(&san_exts(None, &[0x30, 0x00])), None);

        // Unknown / wrong-constructed GeneralName tags are rejected.
        for bad_tag in [
            0x80u8, 0xa1, 0xa2, 0x83, 0x84, 0x85, 0xa6, 0xa7, 0xa8, 0x89, 0x0c,
        ] {
            let gn = tlv(0x30, &[bad_tag, 0x03, b'a', b'.', b'b']);
            assert_eq!(
                der::dns_names(&san_exts(None, &gn)),
                None,
                "expected refusal for GeneralName tag {bad_tag:#x}"
            );
        }

        // dNSName containing ASCII whitespace is rejected.
        let space_gn = tlv(0x30, &[0x82, 0x04, b'a', b' ', b'.', b'b']);
        assert_eq!(der::dns_names(&san_exts(None, &space_gn)), None);
        let tab_gn = tlv(0x30, &[0x82, 0x04, b'a', b'\t', b'.', b'b']);
        assert_eq!(der::dns_names(&san_exts(None, &tab_gn)), None);
    }

    #[test]
    fn session_cache_size_configures_disables_and_bounds_resumption() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        let cert_der = cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(key.serialize_der().into());

        // Oversized cache is refused on both builders, including when client auth is set.
        assert!(matches!(
            server_config_with_session_cache(
                vec![cert_der.clone()],
                key_der.clone_key(),
                &[],
                false,
                MAX_SESSION_CACHE_SIZE + 1,
            ),
            Err(TransportError::Config(_))
        ));
        let table = CertTable::new(vec![cert_der.clone()], key_der.clone_key()).unwrap();
        let certs = Arc::new(ServerCerts::new(table));
        let client_certs =
            Arc::new(ClientCerts::new(vec![cert_der.clone()], Crls::default()).unwrap());
        assert!(matches!(
            server_config_from_with_session_cache(
                certs.clone(),
                Some(client_certs.verifier(ClientAuth::Required)),
                &[],
                false,
                MAX_SESSION_CACHE_SIZE + 1,
            ),
            Err(TransportError::Config(_))
        ));

        let handshake_pair = |srv_cfg: &Arc<rustls::ServerConfig>,
                              cli_cfg: &Arc<rustls::ClientConfig>| {
            let mut s = TlsLink::new(srv_cfg.clone(), ConnInfo::memory(1)).unwrap();
            let mut c =
                TlsClientLink::new(cli_cfg.clone(), "localhost", ConnInfo::memory(2)).unwrap();
            carry(&mut c, &mut s);
            (c.is_resumed(), s.is_resumed())
        };

        // Positive cache size enables TLS 1.3 resumption across connections.
        let cached =
            server_config_from_with_session_cache(certs.clone(), None, &[], true, 16).unwrap();
        let cli_cached = insecure_client_config(&[]);
        assert_eq!(handshake_pair(&cached, &cli_cached), (false, false));
        assert_eq!(handshake_pair(&cached, &cli_cached), (true, true));

        // Zero cache size disables caching, tickets, and early data.
        let disabled = server_config_from_with_session_cache(certs, None, &[], true, 0).unwrap();
        assert_eq!(disabled.send_tls13_tickets, 0);
        assert_eq!(disabled.max_early_data_size, 0);
        let cli_disabled = insecure_client_config(&[]);
        assert_eq!(handshake_pair(&disabled, &cli_disabled), (false, false));
        assert_eq!(handshake_pair(&disabled, &cli_disabled), (false, false));

        // Direct single-cert helper also disables resumption at size 0.
        let direct_zero =
            server_config_with_session_cache(vec![cert_der], key_der, &[], true, 0).unwrap();
        assert_eq!(direct_zero.send_tls13_tickets, 0);
        assert_eq!(direct_zero.max_early_data_size, 0);
        let cli_direct = insecure_client_config(&[]);
        assert_eq!(handshake_pair(&direct_zero, &cli_direct), (false, false));
        assert_eq!(handshake_pair(&direct_zero, &cli_direct), (false, false));
    }

    #[test]
    fn record_tracker_handles_split_headers_multi_records_and_zero_length() {
        let mut t = RecordTracker::default();
        assert!(t.at_record_boundary());
        assert!(!t.deframer_grown);

        // Zero-length TLS record header arrives split across two reads (2 + 3 bytes).
        t.before_read();
        assert!(!t.deframer_grown);
        t.note(&[23, 3]);
        assert!(!t.at_record_boundary());
        t.before_read();
        assert!(t.deframer_grown);
        t.note(&[3, 0, 0]);
        assert!(t.at_record_boundary());

        // Two back-to-back records in one slice: payload 4 bytes + payload 2 bytes.
        t.deframer_grown = false;
        t.before_read();
        assert!(!t.deframer_grown);
        let two = [23u8, 3, 3, 0, 4, 1, 2, 3, 4, 23, 3, 3, 0, 2, 9];
        t.note(&two);
        assert!(!t.at_record_boundary());
        assert_eq!(t.rem, 1);
        t.before_read();
        assert!(t.deframer_grown);
        t.note(&[10]);
        assert!(t.at_record_boundary());
    }

    #[test]
    fn record_tracker_measures_the_bytes_up_to_the_next_record_boundary() {
        let two = [22u8, 3, 3, 0, 4, 1, 2, 3, 4, 23, 3, 3, 0, 2, 9, 9];
        let mut t = RecordTracker::default();
        // At a boundary: the whole first record, header and body.
        assert_eq!(t.to_boundary(&two), 9);
        // Not enough bytes for the record: all of them.
        assert_eq!(t.to_boundary(&two[..3]), 3);
        assert_eq!(t.to_boundary(&two[..7]), 7);
        // Inside a header, then inside a body.
        t.note(&two[..2]);
        assert_eq!(t.to_boundary(&two[2..]), 7);
        t.note(&two[2..6]);
        assert_eq!(t.to_boundary(&two[6..]), 3);
        t.note(&two[6..9]);
        assert!(t.at_record_boundary());
        assert_eq!(t.to_boundary(&two[9..]), 7);
        // A record with an empty body ends with its header.
        assert_eq!(
            RecordTracker::default().to_boundary(&[23, 3, 3, 0, 0, 1]),
            5
        );
    }

    #[test]
    fn tls_reclaim_idle_preserves_partial_records_and_large_exchange() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let config = server_config(vec![cert.der().clone()], key, &[], false).unwrap();
        let mut server = TlsLink::new(config, ConnInfo::memory(1)).unwrap();
        let mut client = TlsClientLink::new(
            insecure_client_config(&[]),
            "localhost",
            ConnInfo::memory(2),
        )
        .unwrap();
        carry(&mut client, &mut server);
        server.reclaim_idle();
        client.reclaim_idle();
        assert!(!server.inner().wire.deframer_grown);
        assert!(!client.inner().wire.deframer_grown);

        // Feed half of a 16 KiB+ ciphertext record, invoke reclaim_idle mid-record,
        // then feed the rest and confirm exact plaintext delivery.
        let payload: Vec<u8> = (0..65_536).map(|i| (i * 13 + 5) as u8).collect();
        assert_eq!(client.write(StreamId::SINGLE, &payload), Ok(payload.len()));
        let mut wire = Vec::new();
        let sent = client.take_output(&mut wire, usize::MAX);
        assert!(sent > 65_536);

        let split = 7_000;
        server.feed(&wire[..split], 0);
        assert!(!server.inner().wire.at_record_boundary());
        assert!(server.inner().wire.deframer_grown);
        server.reclaim_idle();
        // Mid-record reclaim must stay deferred until the record finishes.
        assert!(server.inner().wire.deframer_grown);

        server.feed(&wire[split..], 0);
        let mut received = Vec::with_capacity(payload.len());
        let mut chunk = [0u8; 8192];
        while let Ok(Read::Data(n)) = server.read(StreamId::SINGLE, &mut chunk) {
            received.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(received, payload);
        assert_eq!(server.buffered(), 0);
        assert!(server.inner().wire.at_record_boundary());
        assert!(server.inner().wire.deframer_grown);

        server.reclaim_idle();
        assert!(!server.inner().wire.deframer_grown);

        // Subsequent small record does not re-mark deframer_grown.
        assert_eq!(client.write(StreamId::SINGLE, b"ping"), Ok(4));
        carry(&mut client, &mut server);
        let mut small = [0u8; 16];
        assert_eq!(server.read(StreamId::SINGLE, &mut small), Ok(Read::Data(4)));
        assert_eq!(&small[..4], b"ping");
        assert!(!server.inner().wire.deframer_grown);
    }

    #[test]
    fn tls_write_output_drains_directly_and_preserves_bytes_on_would_block() {
        struct FlakySink {
            out: Vec<u8>,
            limit: usize,
            block_next: bool,
        }

        impl io::Write for FlakySink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.block_next {
                    self.block_next = false;
                    return Err(io::Error::from(io::ErrorKind::WouldBlock));
                }
                let n = buf.len().min(self.limit);
                self.out.extend_from_slice(&buf[..n]);
                Ok(n)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let key = PrivateKeyDer::Pkcs8(key.serialize_der().into());
        let config = server_config(vec![cert.der().clone()], key, &[], false).unwrap();
        let mut server = TlsLink::new(config, ConnInfo::memory(1)).unwrap();
        let mut client = TlsClientLink::new(
            insecure_client_config(&[]),
            "localhost",
            ConnInfo::memory(2),
        )
        .unwrap();
        carry(&mut client, &mut server);

        let payload = b"direct tls output without intermediate copy";
        assert_eq!(client.write(StreamId::SINGLE, payload), Ok(payload.len()));
        assert!(client.has_output());

        let mut pool = crate::pool::BlockPool::disabled();
        let mut sink = FlakySink {
            out: Vec::new(),
            limit: 17,
            block_next: true,
        };
        assert_eq!(
            client
                .write_output(&mut sink, &mut pool)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(client.has_output());
        while client.has_output() {
            let n = client.write_output(&mut sink, &mut pool).unwrap();
            assert!(n > 0);
        }
        assert_eq!(client.write_output(&mut sink, &mut pool).unwrap(), 0);

        server.feed(&sink.out, 0);
        let mut got = vec![0u8; payload.len() + 8];
        assert_eq!(
            server.read(StreamId::SINGLE, &mut got),
            Ok(Read::Data(payload.len()))
        );
        assert_eq!(&got[..payload.len()], payload);
        client.reclaim_idle();
        server.reclaim_idle();
        assert_eq!(client.buffered(), 0);
        assert_eq!(server.buffered(), 0);
    }
}
