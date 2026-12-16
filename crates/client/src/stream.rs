//! What a client's bytes travel on.
//!
//! A [`Stream`] is a TCP socket, as it is or under TLS. Everything above it
//! reads, writes and waits the same way on both (DX11406): the socket's
//! timeouts say how long a call may wait, a timeout comes back as the
//! socket's own error, and a write reports only bytes that have left.

use std::io::{self, Read as _, Write as _};
use std::net::{Shutdown, TcpStream};

#[cfg(feature = "tls")]
use crate::tls::TlsStream;

/// A TCP socket, as it is or under TLS.
pub(crate) enum Stream {
    /// The socket as it is.
    Plain(TcpStream),
    /// The socket under TLS.
    #[cfg(feature = "tls")]
    Tls(Box<TlsStream>),
}

impl Stream {
    /// The socket, for its settings and its addresses.
    pub(crate) fn socket(&self) -> &TcpStream {
        match self {
            Stream::Plain(socket) => socket,
            #[cfg(feature = "tls")]
            Stream::Tls(tls) => tls.socket(),
        }
    }

    /// Chooses whether the socket waits.
    pub(crate) fn set_nonblocking(&mut self, on: bool) -> io::Result<()> {
        match self {
            Stream::Plain(socket) => socket.set_nonblocking(on),
            #[cfg(feature = "tls")]
            Stream::Tls(tls) => tls.set_nonblocking(on),
        }
    }

    /// Reads bytes the server sent. `Ok(0)` is the end of the server's
    /// side.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(socket) => socket.read(buf),
            #[cfg(feature = "tls")]
            Stream::Tls(tls) => tls.read(buf),
        }
    }

    /// Whether the end of the server's side, once a read has reported it, is
    /// known to be the server's doing. A plain socket has one kind of end,
    /// and it counts. Under TLS only an end that came with a TLS close does:
    /// the socket alone can be ended by anyone on the way.
    pub(crate) fn server_ended(&self) -> bool {
        match self {
            Stream::Plain(_) => true,
            #[cfg(feature = "tls")]
            Stream::Tls(tls) => tls.closed(),
        }
    }

    /// Sends some of `buf` and returns how much. After a timeout the caller
    /// offers the same bytes again.
    pub(crate) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(socket) => socket.write(buf),
            #[cfg(feature = "tls")]
            Stream::Tls(tls) => tls.write(buf),
        }
    }

    /// Ends this side of the connection, which tells the server that
    /// nothing more will come, and leaves the server's side open.
    pub(crate) fn finish(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(socket) => socket.shutdown(Shutdown::Write),
            #[cfg(feature = "tls")]
            Stream::Tls(tls) => tls.finish(),
        }
    }

    #[cfg(feature = "tls")]
    pub(crate) fn tls_resumed(&self) -> Option<bool> {
        match self {
            Stream::Plain(_) => None,
            Stream::Tls(tls) => Some(tls.is_resumed()),
        }
    }

    #[cfg(feature = "tls")]
    pub(crate) fn tls_negotiated_kx_group(&self) -> Option<rustls::NamedGroup> {
        match self {
            Stream::Plain(_) => None,
            Stream::Tls(tls) => tls.negotiated_kx_group(),
        }
    }
}
