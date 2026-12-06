//! The connection interface: what a carrier sees of a transport.
//!
//! The interface is shaped by the widest transport, QUIC: many streams on one
//! connection, each a reliable ordered byte stream, in one or both
//! directions, each with its own flow control and its own way to be
//! abandoned. A TCP or TLS connection is the one-stream case: a single
//! two-way stream with id 0 that is open from the start.
//!
//! Nothing here does I/O or reads a clock. The owner of a connection feeds it
//! bytes or datagrams from the network and takes what it wants to send; a
//! carrier only ever sees this interface.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;

/// Identifies a stream within a connection.
///
/// Multi-stream transports number streams as QUIC does: the lowest bit says
/// who opened it (0 client, 1 server), the next bit its direction (0 two-way,
/// 1 one-way).
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StreamId(pub u64);

impl StreamId {
    /// The only stream of a single-stream connection.
    pub const SINGLE: StreamId = StreamId(0);

    /// Whether the client opened the stream.
    pub fn client_initiated(self) -> bool {
        self.0 & 1 == 0
    }

    /// The stream's direction.
    pub fn kind(self) -> StreamKind {
        if self.0 & 2 == 0 {
            StreamKind::Bi
        } else {
            StreamKind::Uni
        }
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The direction of a stream.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum StreamKind {
    /// Both sides send.
    Bi,
    /// Only the side that opened it sends.
    Uni,
}

/// Something that happened on a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnEvent {
    /// The handshake finished. From here on `in_early_data` is false and the
    /// negotiated protocol in `info` is final.
    Connected,
    /// The peer opened a stream.
    Opened {
        /// The new stream.
        stream: StreamId,
        /// Its direction.
        kind: StreamKind,
    },
    /// A stream has bytes to read, or has reached its end.
    ///
    /// This is reported once. Read until [`Read::Blocked`], [`Read::End`] or
    /// an error; only then is new data reported again.
    Readable {
        /// The stream.
        stream: StreamId,
    },
    /// A stream whose `write` took fewer bytes than offered can take more.
    Writable {
        /// The stream.
        stream: StreamId,
    },
    /// The peer abandoned its sending side of a stream. Bytes not yet read
    /// are lost.
    Reset {
        /// The stream.
        stream: StreamId,
        /// The peer's error code.
        code: u64,
    },
    /// The peer asked us to stop sending on a stream.
    Stopped {
        /// The stream.
        stream: StreamId,
        /// The peer's error code.
        code: u64,
    },
    /// The connection is over. No more events follow.
    Closed {
        /// Why.
        reason: CloseReason,
    },
}

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// This side closed it.
    Local,
    /// The peer closed it.
    Peer {
        /// The peer's error code. Zero for a clean close.
        code: u64,
        /// The peer's reason, if it gave one.
        reason: Bytes,
    },
    /// Nothing arrived for too long.
    TimedOut,
    /// The transport failed: a protocol violation, a TLS alert, a socket
    /// error.
    Failed(String),
}

/// The outcome of a read that did not fail.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Read {
    /// This many bytes were put at the front of the buffer. Never zero.
    Data(usize),
    /// The peer finished the stream and everything has been read.
    End,
    /// Nothing to read now. A `Readable` event follows when there is.
    Blocked,
}

/// Why a stream operation failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// The peer reset the stream.
    Reset(u64),
    /// The peer asked us to stop sending.
    Stopped(u64),
    /// This side already finished or reset the stream.
    Finished,
    /// The stream does not exist, or is not open in that direction.
    Unknown,
    /// No more streams may be opened now.
    Limit,
    /// The transport has one stream and cannot open more.
    Unsupported,
    /// The connection is closed.
    Closed,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamError::Reset(c) => write!(f, "stream reset by peer (code {c})"),
            StreamError::Stopped(c) => write!(f, "peer stopped the stream (code {c})"),
            StreamError::Finished => f.write_str("stream already finished"),
            StreamError::Unknown => f.write_str("unknown stream"),
            StreamError::Limit => f.write_str("stream limit reached"),
            StreamError::Unsupported => f.write_str("transport has a single stream"),
            StreamError::Closed => f.write_str("connection closed"),
        }
    }
}

impl std::error::Error for StreamError {}

/// The kind of transport under a connection.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    /// Plain TCP.
    Tcp,
    /// TLS over TCP.
    Tls,
    /// QUIC over UDP.
    Quic,
    /// In memory, for tests and the simulator.
    Memory,
}

/// What is known about a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnInfo {
    /// A number for the connection, unique on its edge core while it lives.
    pub id: u64,
    /// The peer's address.
    pub peer: SocketAddr,
    /// The local address the peer connected to.
    pub local: SocketAddr,
    /// The kind of transport.
    pub transport: Transport,
    /// The application protocol negotiated in the handshake (ALPN). Empty if
    /// none, or not yet known.
    pub alpn: Bytes,
    /// The server name the client asked for (SNI). Empty if none.
    pub server_name: String,
    /// The name of the certificate the client proved in the handshake, with
    /// its kind, once the handshake has checked it against the roots the
    /// listener trusts; `None` before, for a client that proved none, for a
    /// certificate whose name the host does not take, and on the side that
    /// dialled. The host sets it once, when the handshake ends.
    pub verified_name: Option<Arc<VerifiedName>>,
    /// Whether the client proved a certificate in the handshake, named or
    /// not. The host sets it once, when the handshake ends.
    pub client_certificate: bool,
}

/// The name of a certificate a client proved, with its kind: the first
/// email address, DNS name or URI among the certificate's subject
/// alternative names, or, for a certificate with no such extension, the
/// common name of its subject.
///
/// The kinds are apart: `alice@example.com` as an email address and as a
/// common name are different names.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum VerifiedName {
    /// A DNS name among the subject alternative names.
    Dns(String),
    /// An email address among the subject alternative names.
    Email(String),
    /// A URI among the subject alternative names.
    Uri(String),
    /// The common name of the subject, of a certificate that has no subject
    /// alternative names.
    CommonName(String),
}

impl VerifiedName {
    /// The name, without its kind.
    pub fn as_str(&self) -> &str {
        match self {
            VerifiedName::Dns(name)
            | VerifiedName::Email(name)
            | VerifiedName::Uri(name)
            | VerifiedName::CommonName(name) => name,
        }
    }
}

impl fmt::Display for VerifiedName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            VerifiedName::Dns(_) => "dns",
            VerifiedName::Email(_) => "email",
            VerifiedName::Uri(_) => "uri",
            VerifiedName::CommonName(_) => "cn",
        };
        write!(f, "{kind}:{}", self.as_str())
    }
}

impl ConnInfo {
    /// Details for a connection that exists only in memory.
    pub fn memory(id: u64) -> ConnInfo {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        ConnInfo {
            id,
            peer: addr,
            local: addr,
            transport: Transport::Memory,
            alpn: Bytes::new(),
            server_name: String::new(),
            verified_name: None,
            client_certificate: false,
        }
    }

    /// Whether the transport encrypts.
    pub fn is_secure(&self) -> bool {
        matches!(self.transport, Transport::Tls | Transport::Quic)
    }
}

/// One connection, as a carrier sees it.
///
/// The methods never block. A read with nothing to read and a write with no
/// room say so, and an event follows when that changes.
pub trait Connection {
    /// What is known about the connection.
    fn info(&self) -> &ConnInfo;

    /// Whether the transport carries many streams. If not, the only stream is
    /// [`StreamId::SINGLE`] and it is open from the start.
    fn is_multi_stream(&self) -> bool;

    /// Whether bytes read now may have arrived as early data: sent by the
    /// client before the handshake finished, and so open to replay.
    fn in_early_data(&self) -> bool;

    /// The next event, if any. Call until it returns `None`.
    fn poll_event(&mut self) -> Option<ConnEvent>;

    /// Opens a stream from this side.
    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError>;

    /// Reads from a stream into `buf`.
    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError>;

    /// Writes to a stream. Returns how many bytes were taken, which may be
    /// fewer than offered, or zero. When fewer are taken, a
    /// [`ConnEvent::Writable`] follows once there is room.
    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError>;

    /// Ends this side's sending on a stream. What was written is still
    /// delivered.
    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError>;

    /// Abandons this side's sending on a stream. What was written but not
    /// delivered may be lost. On a single-stream transport this closes the
    /// connection.
    fn reset(&mut self, stream: StreamId, code: u64);

    /// Asks the peer to stop sending on a stream, and discards what arrives.
    /// On a single-stream transport this closes the connection.
    fn stop(&mut self, stream: StreamId, code: u64);

    /// Closes the connection. Zero is a clean close.
    fn close(&mut self, code: u64, reason: &[u8]);

    /// Whether [`start_tls`](Connection::start_tls) can turn this
    /// connection into TLS: it is plain TCP and the host has a certificate
    /// for it.
    fn can_start_tls(&self) -> bool {
        false
    }

    /// Turns this plain connection into the server side of a TLS session on
    /// the same transport, as STARTTLS asks (RFC 3207). The handshake starts
    /// once everything written before has been sent. What was received and
    /// not read is thrown away, never read: it came before TLS. Nothing can
    /// be read until [`ConnEvent::Connected`], and from then on `info` says
    /// the transport is TLS. Write nothing until then either. A handshake
    /// that fails closes the connection.
    ///
    /// Returns false, and changes nothing, if the connection cannot start
    /// TLS.
    fn start_tls(&mut self) -> bool {
        false
    }

    /// The name of the certificate the client presented, with its kind,
    /// once the handshake has checked it against the roots the listener
    /// trusts: on the side that took the connection, after
    /// [`ConnEvent::Connected`]. `None` for a client that presented none,
    /// for a certificate with no name it can give, for a transport without
    /// TLS, and on the side that dialled.
    ///
    /// It is read from the certificate on each call, so a host reads it
    /// once, when the handshake ends, and keeps it, as the server does in
    /// the connection's [`ConnInfo::verified_name`].
    fn verified_name(&self) -> Option<VerifiedName> {
        None
    }
}
