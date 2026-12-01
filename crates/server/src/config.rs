//! How a server is set up.

use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use zr_gateway::Limits;
use zr_h1::H1Config;
use zr_h2::H2Config;
use zr_h3::H3Config;
use zr_mqtt::MqttConfig;
use zr_smtp::SmtpConfig;
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer};
use zr_transport::{LinkLimits, QuicConfig};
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

/// The certificate chain and private key the server presents.
pub struct TlsSettings {
    /// The certificate chain, the server's own certificate first.
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// The private key of the first certificate.
    pub key: PrivateKeyDer<'static>,
}

impl TlsSettings {
    /// Reads a certificate chain and a private key from PEM files.
    pub fn from_pem_files(
        cert: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<TlsSettings, ServerError> {
        let (cert, key) = (cert.as_ref(), key.as_ref());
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
        Ok(TlsSettings { cert_chain, key })
    }

    /// A self-signed certificate for the given names, made now. For tests and
    /// local development only: clients must be told to accept it.
    pub fn self_signed(names: &[&str]) -> Result<TlsSettings, ServerError> {
        let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
        let made = rcgen::generate_simple_self_signed(names)
            .map_err(|e| ServerError::Tls(format!("could not make a certificate: {e}")))?;
        Ok(TlsSettings {
            cert_chain: vec![made.cert.der().clone()],
            key: PrivateKeyDer::Pkcs8(made.key_pair.serialize_der().into()),
        })
    }
}

impl Clone for TlsSettings {
    fn clone(&self) -> TlsSettings {
        TlsSettings {
            cert_chain: self.cert_chain.clone(),
            key: self.key.clone_key(),
        }
    }
}

impl fmt::Debug for TlsSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsSettings")
            .field("certificates", &self.cert_chain.len())
            .finish_non_exhaustive()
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
    /// private address (DX0807). See also
    /// [`ServerBuilder::listen_with_metrics`](crate::ServerBuilder::listen_with_metrics).
    pub metrics_listeners: Vec<usize>,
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
    pub pin_from: Option<usize>,
    /// The certificate, for HTTPS, HTTP/3, SMTPS and STARTTLS.
    pub tls: Option<TlsSettings>,
    /// The gateway's limits.
    pub limits: Limits,
    /// Buffer limits of each TCP connection.
    pub link: LinkLimits,
    /// The most connections one edge thread holds: TCP connections and the
    /// HTTP/3 connections it serves, handshakes included, counted together.
    /// Past it, a new TCP connection is closed as soon as it is accepted and
    /// a new HTTP/3 client is refused.
    pub max_connections: usize,
    /// The most bytes the connections may hold together for their clients,
    /// across every edge: the bodies of requests still arriving, uploads
    /// among them, WebSocket messages and MQTT packets still arriving, the
    /// content of mail being received, and output waiting for clients that
    /// read slowly. What would take the total past it is refused in its
    /// protocol's words: a request whose body is arriving is answered 503,
    /// an HTTP/2 or HTTP/3 stream that would hold more is reset, an
    /// HTTP/1.1 connection whose output does not fit is closed, a native
    /// connection is told `Overloaded` and closed, a WebSocket is closed
    /// with 1013 (try again later), a mail message is answered 452 at its
    /// end, and an MQTT connection is closed. Connections give the
    /// bytes back as they send them and when they end. What a connection
    /// holds only while its edge works on it is not counted, so each edge
    /// may go past the budget by what one connection takes in or is given
    /// at a time. Nor are a TCP connection's buffers between its socket and
    /// its carrier: those of its link, which [`ServerConfig::link`] bounds,
    /// and up to 64 KiB on its way to the socket. The default is 1 GiB.
    pub memory_budget: usize,
    /// How long a new connection may take to send its first bytes or finish
    /// its TLS handshake. It also bounds the handshake that STARTTLS starts
    /// on a plain SMTP connection, counted from the STARTTLS.
    pub handshake_timeout: Duration,
    /// How long a closing connection may take to flush what it was sent.
    pub linger: Duration,
    /// How long shutdown waits for answers still on their way.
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
    /// [`ServerConfig::max_connections`]. Its `retry_above` says, for each
    /// edge, when a new client has to prove its address first. Its
    /// `max_segments`, 64 here, is how many datagrams to one client may go
    /// out in one call to the system, which splits them. Where the system
    /// cannot, they go out one at a time.
    pub quic: QuicConfig,
    /// The HTTP handler shared by every HTTP version.
    pub web: WebLimits,
    /// The plain HTTP binding.
    pub plain: PlainConfig,
    /// The native protocol.
    pub wire: WireConfig,
    /// MQTT.
    pub mqtt: MqttConfig,
    /// SMTP.
    pub smtp: SmtpConfig,
}

impl Default for ServerConfig {
    fn default() -> ServerConfig {
        ServerConfig {
            listeners: Vec::new(),
            metrics_listeners: Vec::new(),
            edges: 1,
            pin_from: None,
            tls: None,
            limits: Limits::default(),
            link: LinkLimits::default(),
            max_connections: 100_000,
            memory_budget: 1 << 30,
            handshake_timeout: Duration::from_secs(10),
            linger: Duration::from_secs(10),
            shutdown_grace: Duration::from_secs(5),
            advertise_h3: true,
            h1: H1Config::default(),
            h2: H2Config::default(),
            h3: H3Config::default(),
            quic: QuicConfig {
                max_segments: 64,
                ..QuicConfig::default()
            },
            web: WebLimits::default(),
            plain: PlainConfig::default(),
            wire: WireConfig::default(),
            mqtt: MqttConfig::default(),
            smtp: SmtpConfig::default(),
        }
    }
}
