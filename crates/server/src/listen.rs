//! Binding the listeners' sockets.
//!
//! Where the kernel spreads the connections of one port over several
//! sockets, each edge gets a socket of its own for every listener, bound
//! with `SO_REUSEPORT`. Linux picks the socket by a hash of a connection's
//! addresses, so each edge takes its share without waking the others. It
//! hands out UDP datagrams the same way. Darwin and the other BSDs do not
//! spread: they give every connection to one of the sockets, the oldest or
//! the newest. There the edges share one TCP socket, as copies of its
//! descriptor, and one UDP socket serves HTTP/3 on the first edge.

use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};

use socket2::{Domain, Protocol as IpProtocol, SockAddr, Socket, Type};

/// Whether the kernel spreads a port's connections over the sockets bound
/// to it with `SO_REUSEPORT`.
pub(crate) const SPREADS: bool = cfg!(any(target_os = "linux", target_os = "android"));

/// How many connections a listening socket holds that its edge has not
/// taken yet, the figure the standard library uses. The system may hold
/// fewer.
const BACKLOG: i32 = 128;

/// Binds `addr` for TCP, without blocking: one socket for each of `edges`
/// edges where the kernel spreads connections, and otherwise one for all
/// of them.
pub(crate) fn tcp(addr: SocketAddr, edges: usize) -> io::Result<Vec<TcpListener>> {
    let copies = if SPREADS { edges } else { 1 };
    if copies <= 1 {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        return Ok(vec![listener]);
    }
    let addr = free_port(addr, Type::STREAM)?;
    (0..copies)
        .map(|_| shared_socket(addr, Type::STREAM).map(TcpListener::from))
        .collect()
}

/// Binds `addr` for UDP, without blocking, as [`tcp`] does for TCP.
pub(crate) fn udp(addr: SocketAddr, edges: usize) -> io::Result<Vec<UdpSocket>> {
    let copies = if SPREADS { edges } else { 1 };
    if copies <= 1 {
        let socket = UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        return Ok(vec![socket]);
    }
    let addr = free_port(addr, Type::DGRAM)?;
    (0..copies)
        .map(|_| shared_socket(addr, Type::DGRAM).map(UdpSocket::from))
        .collect()
}

/// A socket for TCP or UDP, by `ty`.
fn socket(addr: SocketAddr, ty: Type) -> io::Result<Socket> {
    let protocol = if ty == Type::STREAM {
        IpProtocol::TCP
    } else {
        IpProtocol::UDP
    };
    Socket::new(Domain::for_address(addr), ty, Some(protocol))
}

/// One of the sockets bound to `addr` with `SO_REUSEPORT`.
fn shared_socket(addr: SocketAddr, ty: Type) -> io::Result<Socket> {
    let socket = socket(addr, ty)?;
    if ty == Type::STREAM {
        // As the standard library does, so that a port whose earlier
        // connections are still in TIME_WAIT can be listened on again.
        socket.set_reuse_address(true)?;
    }
    reuse_port(&socket)?;
    socket.bind(&SockAddr::from(addr))?;
    if ty == Type::STREAM {
        socket.listen(BACKLOG)?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn reuse_port(socket: &Socket) -> io::Result<()> {
    socket.set_reuse_port(true)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn reuse_port(_: &Socket) -> io::Result<()> {
    Err(io::Error::other("ports are not shared on this system"))
}

/// The address to bind the shared sockets to: `addr`, with the port the
/// system picks when its port is 0. It is bound once first without
/// `SO_REUSEPORT`, which fails, as a plain bind does, when anything else
/// holds the port. A socket with `SO_REUSEPORT` would otherwise join the
/// sockets another server of the same user bound there, and the two would
/// share the connections without a word.
fn free_port(addr: SocketAddr, ty: Type) -> io::Result<SocketAddr> {
    let probe = socket(addr, ty)?;
    if ty == Type::STREAM {
        probe.set_reuse_address(true)?;
    }
    probe.bind(&SockAddr::from(addr))?;
    probe
        .local_addr()?
        .as_socket()
        .ok_or_else(|| io::Error::other("the system gave no address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    #[test]
    fn every_socket_of_a_listener_has_the_same_address() {
        for edges in [1, 3] {
            let want = if SPREADS { edges } else { 1 };
            let tcp = tcp(local(), edges).unwrap();
            assert_eq!(tcp.len(), want);
            let first = tcp[0].local_addr().unwrap();
            assert_ne!(first.port(), 0);
            assert!(tcp.iter().all(|s| s.local_addr().unwrap() == first));
            let udp = udp(local(), edges).unwrap();
            assert_eq!(udp.len(), want);
            let first = udp[0].local_addr().unwrap();
            assert_ne!(first.port(), 0);
            assert!(udp.iter().all(|s| s.local_addr().unwrap() == first));
        }
    }

    #[test]
    fn a_port_that_is_taken_is_refused_as_before() {
        for edges in [1, 4] {
            let held = std::net::TcpListener::bind(local()).unwrap();
            let err = tcp(held.local_addr().unwrap(), edges).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{edges}: {err}");
            // Another server's shared sockets too.
            let other = tcp(local(), edges).unwrap();
            let err = tcp(other[0].local_addr().unwrap(), edges).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{edges}: {err}");

            let held = std::net::UdpSocket::bind(local()).unwrap();
            let err = udp(held.local_addr().unwrap(), edges).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{edges}: {err}");
            let other = udp(local(), edges).unwrap();
            let err = udp(other[0].local_addr().unwrap(), edges).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{edges}: {err}");
        }
    }
}
