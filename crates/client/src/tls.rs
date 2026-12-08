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
//! The settings follow those the server builds its own with: the
//! process-wide crypto provider when the application has installed one, and
//! `aws-lc-rs`'s otherwise (D208), and TLS 1.3 and 1.2. The certificate checks
//! are those of rustls, and nothing here turns them off (DX11404).

use std::io::{self, Read as _, Write as _};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Instant;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

use crate::is_timeout;

/// The most of the caller's bytes one write takes: what fits in one TLS
/// record. A write is reported when its record has left, so this is also the
/// step in which sending is seen to move.
const RECORD: usize = 16 * 1024;

/// How many times a read on a socket that does not wait reads from the
/// socket without getting any of the server's bytes out of it, before it
/// says there is nothing yet. A record takes about five such reads, and TLS
/// has messages of its own that carry nothing for the caller.
const IDLE_READS: usize = 64;

/// The settings for connections that trust `roots` and ask for the protocol
/// `alpn`.
///
/// No client certificate is offered, and no early data is sent: what goes
/// out before the handshake ends can be sent again by someone else, and a
/// client's first bytes carry its credential (DX11403).
pub(crate) fn settings(roots: RootCertStore, alpn: &[u8]) -> io::Result<Arc<ClientConfig>> {
    settings_as(roots, alpn, None)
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
) -> io::Result<Arc<ClientConfig>> {
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(roots);
    let mut config = match identity {
        Some((chain, key)) => {
            let mut cfg = builder
                .with_client_auth_cert(chain, key)
                .map_err(tls_error)?;
            cfg.resumption = rustls::client::Resumption::disabled();
            cfg
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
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
}

impl TlsStream {
    /// Runs the TLS handshake on `socket`, until `deadline` at the latest.
    ///
    /// The server has to present a certificate that chains to one of the
    /// roots in `settings` and is valid for `name`, and has to choose the
    /// protocol that `settings` asks for. Until all of that holds, nothing
    /// of the caller's is sent, because there is no stream to send it on:
    /// a failure is an error here.
    pub(crate) fn connect(
        socket: TcpStream,
        name: ServerName<'static>,
        settings: Arc<ClientConfig>,
        deadline: Option<Instant>,
    ) -> io::Result<TlsStream> {
        let asked = settings.alpn_protocols.first().cloned();
        let conn = ClientConnection::new(settings, name).map_err(tls_error)?;
        let mut stream = TlsStream {
            conn,
            socket,
            owed: 0,
            nonblocking: false,
            closing: false,
            closed: false,
        };
        stream.handshake(deadline)?;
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
                Ok(n) => return Ok(n),
                // The socket ended without a TLS close.
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                // Nothing decrypted is waiting.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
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
    fn handshake(&mut self, deadline: Option<Instant>) -> io::Result<()> {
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
                Ok(_) => self.process()?,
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
                Ok(())
            }
            Err(error) => {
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
