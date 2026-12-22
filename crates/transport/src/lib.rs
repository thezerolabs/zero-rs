//! TLS over TCP and QUIC as state machines with no I/O inside, behind the gateway connection interface.
//!
//! An event loop owns the sockets. It feeds the objects in this crate the
//! bytes and datagrams it reads, and takes from them what to send. Protocol
//! code sees every transport the same way, as a
//! [`zr_gateway::Connection`]:
//!
//! - [`TcpLink`]: plain TCP. One stream, the bytes as they are.
//! - [`TlsLink`] and [`TlsClientLink`]: TLS over TCP, server and client side.
//!   One stream.
//! - [`ShmLink`]: local shared-memory ring pair (via `zero-rs-io`), with a
//!   Unix-socket descriptor handshake in [`shm`]. One stream.
//! - [`QuicEndpoint`]: QUIC, as server, client or both. It holds every
//!   connection made through one UDP socket; each is a [`QuicConn`] with
//!   many streams. Endpoints on several threads can share a UDP port as a
//!   [`QuicGroup`].
//!
//! The TCP and TLS single-stream transports are driven through [`ByteLink`];
//! [`ShmLink`] drives its ring pair directly through non-blocking step calls;
//! the QUIC endpoint has its own calls, described on [`QuicEndpoint`].
//!
//! The TCP, TLS, and QUIC state machines never open a socket or a file, start
//! a thread, or wait; [`shm`] contains zero `unsafe` code and delegates all
//! mapping, credential, descriptor-passing, and wakeup operations to
//! `zero-rs-io`. Time is passed in as [`zr_core::Nanos`], so the same code
//! runs in production, in tests and in a simulator. Every buffer and queue has
//! a limit, and input from the network or a peer mapping, however malformed,
//! ends at worst in a closed connection.
//!
//! The TLS configurations for all of this come from [`server_config`],
//! [`client_config`] and [`insecure_client_config`], and for links on which
//! both ends prove who they are, such as those between the replicas of a
//! group, from [`mutual_server_config`] and [`mutual_client_config`]. A
//! server whose certificates are to change while it runs, or that presents
//! one for each name a client may ask for, builds its configuration with
//! [`server_config_from`] over [`ServerCerts`], whose [`CertTable`] it
//! replaces, and, to ask its clients for a certificate, over
//! [`ClientCerts`] too; each handshake reads them once, and nothing after.
//! The configurations are built with rustls's process-wide default
//! provider when the application has installed one
//! ([`rustls::crypto::CryptoProvider::install_default`]), and with
//! `aws-lc-rs` configured with hybrid post-quantum key exchange
//! (`X25519MLKEM768` prioritized first with classical fallback,
//! [`pq_crypto_provider`]) otherwise. QUIC needs a provider that has
//! `TLS13_AES_128_GCM_SHA256`.
//!
//! Protocol versions depend on the builder:
//!
//! - [`server_config`], [`server_config_with_session_cache`],
//!   [`server_config_from`], [`server_config_from_with_session_cache`],
//!   [`client_config`], and [`insecure_client_config`] accept **TLS 1.3 and
//!   TLS 1.2**.
//! - [`server_config_with_resumption`], [`server_config_with_resumption_clock`],
//!   [`server_config_from_with_resumption`],
//!   [`server_config_from_with_resumption_clock`],
//!   [`client_config_with_resumption`], [`fast_resumption_client_config`],
//!   [`mutual_server_config`], [`mutual_client_config`], and
//!   [`mutual_client_config_from`] accept **TLS 1.3 only**.
//!
//! QUIC/HTTP/3, peer links, and all `zero-rs-server` TLS listeners (which are
//! built with [`server_config_from_with_resumption`]) accept **TLS 1.3 only**.
//! The TLS library itself is re-exported as [`rustls`], its certificate
//! and key types as [`pki_types`], and the post-quantum/classical signature
//! helpers as [`crypto`].

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod buffer;
mod error;
mod group;
mod link;
mod pool;
mod quic;
pub mod shm;
mod tcp;
mod tls;

#[doc(hidden)]
pub use aws_lc_rs;
pub use error::TransportError;
pub use group::QuicGroup;
pub use link::{ByteLink, LinkLimits};
pub use pool::{BLOCK_SIZE, BlockId, BlockPool, MAX_BLOCKS};
pub use quic::{LONGEST_DATAGRAM, QuicConfig, QuicConn, QuicEndpoint, QuicHandle, Transmit};
pub use rustls;
pub use rustls::pki_types;
pub use shm::{
    PeerUidRule, ShmClientConfig, ShmHandshake, ShmLink, ShmLinkWake, ShmServerConfig, ShmWakeMode,
    accept_shm, connect_shm,
};
pub use tcp::TcpLink;
pub use tls::{
    Aes256GcmTicketer, CertTable, ClientAuth, ClientCerts, ClientIdentity, Crls,
    DEFAULT_CLIENT_SESSION_CACHE_SIZE, DEFAULT_SESSION_CACHE_SIZE, DEFAULT_TICKET_LIFETIME_SECS,
    KtlsExtracted, KtlsLink, MAX_SESSION_CACHE_SIZE, ServerCerts, ServerRoots, TlsClientLink,
    TlsLink, TlsProfile, TlsSessionResumptionConfig, certificate_dns_names, check_crls,
    classical_crypto_provider, client_config, client_config_with_resumption, client_session_cache,
    fast_resumption_client_config, insecure_client_config, mutual_client_config,
    mutual_client_config_from, mutual_server_config, mutual_verifiers, pq_crypto_provider,
    server_config, server_config_from, server_config_from_with_resumption,
    server_config_from_with_resumption_clock, server_config_from_with_session_cache,
    server_config_with_resumption, server_config_with_resumption_clock,
    server_config_with_session_cache,
};
pub use zr_wire::crypto;
