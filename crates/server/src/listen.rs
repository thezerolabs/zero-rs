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
use std::os::fd::AsFd;
use std::time::Duration;

use socket2::{Domain, Protocol as IpProtocol, SockAddr, SockRef, Socket, Type};

use crate::config::TcpKeepalive;

/// Whether the kernel spreads a port's connections over the sockets bound
/// to it with `SO_REUSEPORT`.
pub(crate) const SPREADS: bool = cfg!(any(target_os = "linux", target_os = "android"));

/// Binds `addr` for TCP with listen queue length `backlog`, without blocking:
/// one socket for each of `edges` edges where the kernel spreads connections,
/// and otherwise one for all of them.
pub(crate) fn tcp(addr: SocketAddr, edges: usize, backlog: i32) -> io::Result<Vec<TcpListener>> {
    let copies = if SPREADS { edges } else { 1 };
    if copies <= 1 {
        let listener = single_tcp(addr, backlog)?;
        return Ok(vec![listener]);
    }
    let addr = free_port(addr, Type::STREAM)?;
    (0..copies)
        .map(|_| shared_socket(addr, Type::STREAM, Some(backlog)).map(TcpListener::from))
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
        .map(|_| shared_socket(addr, Type::DGRAM, None).map(UdpSocket::from))
        .collect()
}

/// Applies optional TCP keep-alive and Linux/Android `TCP_USER_TIMEOUT`
/// settings to an accepted client socket. Returns immediately without syscalls
/// when both options are `None`.
pub(crate) fn apply_tcp_options(
    socket: &impl AsFd,
    keepalive: Option<TcpKeepalive>,
    user_timeout: Option<Duration>,
) -> io::Result<()> {
    if keepalive.is_none() && user_timeout.is_none() {
        return Ok(());
    }
    let sock = SockRef::from(socket);
    if let Some(ka) = keepalive {
        sock.set_tcp_keepalive(&ka.to_socket2())?;
    }
    if let Some(timeout) = user_timeout {
        set_user_timeout(&sock, timeout)?;
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_user_timeout(socket: &SockRef<'_>, timeout: Duration) -> io::Result<()> {
    socket.set_tcp_user_timeout(Some(timeout))
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_user_timeout(_socket: &SockRef<'_>, _timeout: Duration) -> io::Result<()> {
    Ok(())
}

/// A single non-blocking TCP listener bound to `addr` without `SO_REUSEPORT`,
/// honoring the caller's `backlog` instead of the standard library's fixed 128.
fn single_tcp(addr: SocketAddr, backlog: i32) -> io::Result<TcpListener> {
    let socket = socket(addr, Type::STREAM)?;
    socket.set_reuse_address(true)?;
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(backlog)?;
    socket.set_nonblocking(true)?;
    Ok(TcpListener::from(socket))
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
fn shared_socket(addr: SocketAddr, ty: Type, backlog: Option<i32>) -> io::Result<Socket> {
    let socket = socket(addr, ty)?;
    if ty == Type::STREAM {
        // As the standard library does, so that a port whose earlier
        // connections are still in TIME_WAIT can be listened on again.
        socket.set_reuse_address(true)?;
    }
    reuse_port(&socket)?;
    socket.bind(&SockAddr::from(addr))?;
    if let Some(backlog) = backlog {
        socket.listen(backlog)?;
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
            let tcp = tcp(local(), edges, 128).unwrap();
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
            let err = tcp(held.local_addr().unwrap(), edges, 128).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{edges}: {err}");
            // Another server's shared sockets too.
            let other = tcp(local(), edges, 128).unwrap();
            let err = tcp(other[0].local_addr().unwrap(), edges, 128).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{edges}: {err}");

            let held = std::net::UdpSocket::bind(local()).unwrap();
            let err = udp(held.local_addr().unwrap(), edges).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{edges}: {err}");
            let other = udp(local(), edges).unwrap();
            let err = udp(other[0].local_addr().unwrap(), edges).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "{edges}: {err}");
        }
    }

    #[test]
    fn custom_listen_backlog_binds_and_accepts() {
        for (edges, backlog) in [(1, 1), (1, 1024), (2, 2048)] {
            let listeners = tcp(local(), edges, backlog).unwrap();
            let addr = listeners[0].local_addr().unwrap();
            let _client = std::net::TcpStream::connect(addr).unwrap();
            let mut accepted = false;
            for _ in 0..50 {
                for l in &listeners {
                    if l.accept().is_ok() {
                        accepted = true;
                        break;
                    }
                }
                if accepted {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(accepted, "edges={edges} backlog={backlog}");
        }
    }

    #[test]
    fn apply_tcp_options_sets_keepalive_and_user_timeout() {
        let listener = std::net::TcpListener::bind(local()).unwrap();
        let addr = listener.local_addr().unwrap();
        let _client = std::net::TcpStream::connect(addr).unwrap();
        let (stream, _) = listener.accept().unwrap();

        // Default None/None leaves keepalive untouched and succeeds.
        apply_tcp_options(&stream, None, None).unwrap();
        let sock = SockRef::from(&stream);
        assert!(!sock.keepalive().unwrap());

        let ka = TcpKeepalive::new(Duration::from_secs(45))
            .with_interval(Duration::from_secs(10))
            .with_retries(5);
        let uto = Duration::from_secs(30);
        apply_tcp_options(&stream, Some(ka), Some(uto)).unwrap();

        assert!(sock.keepalive().unwrap());
        assert_eq!(sock.tcp_keepalive_time().unwrap(), Duration::from_secs(45));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert_eq!(
                sock.tcp_keepalive_interval().unwrap(),
                Duration::from_secs(10)
            );
            assert_eq!(sock.tcp_keepalive_retries().unwrap(), 5);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(sock.tcp_user_timeout().unwrap(), Some(uto));
    }
}
