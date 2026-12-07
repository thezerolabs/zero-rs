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

use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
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

/// Identity `(st_dev, st_ino)` of a bound Unix-domain socket file so shutdown
/// removes only the exact socket this server created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnixSocketId {
    dev: u64,
    ino: u64,
}

/// Whether `err` indicates a non-blocking Unix `connect` probe is still in
/// flight (a live listener exists at the path).
fn is_connect_in_progress(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const EINPROGRESS: i32 = 115;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    const EINPROGRESS: i32 = 36;
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        err.raw_os_error() == Some(EINPROGRESS)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        false
    }
}

/// Binds a non-blocking Unix-domain stream listener at `path` with POSIX
/// permission mode `mode` (applied before `listen`) and listen queue length
/// `backlog`.
///
/// Refuses symlinks and non-socket files without modifying them. When a Unix
/// socket already exists at `path`, probes it via a non-blocking `connect`:
/// refuses with `AddrInUse` if a live listener responds or the probe is in
/// progress, and removes only a stale socket (`ConnectionRefused` / `NotFound`).
/// Callers should place `path` inside an owner-only (`0o700`) directory so
/// other local users cannot race path replacements between `bind` and `chmod`.
pub(crate) fn unix(
    path: &Path,
    backlog: i32,
    mode: u32,
) -> io::Result<(UnixListener, UnixSocketId)> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to bind shared-memory socket over a symlink",
                ));
            }
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "refusing to bind shared-memory socket over a non-socket file",
                ));
            }
            let probe_addr = SockAddr::unix(path)?;
            let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
            probe.set_nonblocking(true)?;
            match probe.connect(&probe_addr) {
                Ok(()) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "shared-memory socket is already in use",
                    ));
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    match fs::symlink_metadata(path) {
                        Ok(cur)
                            if !cur.file_type().is_symlink()
                                && cur.file_type().is_socket()
                                && cur.dev() == meta.dev()
                                && cur.ino() == meta.ino() =>
                        {
                            match fs::remove_file(path) {
                                Ok(()) => {}
                                Err(rm) if rm.kind() == io::ErrorKind::NotFound => {}
                                Err(rm) => return Err(rm),
                            }
                        }
                        Ok(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "shared-memory socket path changed while removing stale socket",
                            ));
                        }
                        Err(rm) if rm.kind() == io::ErrorKind::NotFound => {}
                        Err(rm) => return Err(rm),
                    }
                }
                Err(err) if is_connect_in_progress(&err) => {
                    return Err(io::Error::new(
                        io::ErrorKind::AddrInUse,
                        "shared-memory socket is already in use",
                    ));
                }
                Err(err) => return Err(err),
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let addr = SockAddr::unix(path)?;
    let sock = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    sock.bind(&addr)?;
    // Capture the bound socket's `(dev, ino)` immediately before changing
    // permissions so error cleanup only ever unlinks the socket we bound.
    let id = match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_socket() => {
            UnixSocketId {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bound shared-memory path is not a socket",
            ));
        }
        Err(err) => return Err(err),
    };
    if let Err(err) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        remove_unix(path, id);
        return Err(err);
    }
    match fs::symlink_metadata(path) {
        Ok(meta)
            if !meta.file_type().is_symlink()
                && meta.file_type().is_socket()
                && meta.dev() == id.dev
                && meta.ino() == id.ino => {}
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared-memory socket path changed during bind",
            ));
        }
        Err(err) => {
            remove_unix(path, id);
            return Err(err);
        }
    }
    if let Err(err) = sock.listen(backlog) {
        remove_unix(path, id);
        return Err(err);
    }
    if let Err(err) = sock.set_nonblocking(true) {
        remove_unix(path, id);
        return Err(err);
    }
    Ok((UnixListener::from(sock), id))
}

/// Removes `path` only if it is still a non-symlink Unix socket with identity
/// `id`.
pub(crate) fn remove_unix(path: &Path, id: UnixSocketId) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && meta.file_type().is_socket()
        && meta.dev() == id.dev
        && meta.ino() == id.ino
    {
        let _ = fs::remove_file(path);
    }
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

    #[test]
    fn unix_listener_enforces_mode_refuses_symlinks_and_cleans_stale_sockets() {
        let dir = std::env::temp_dir().join(format!("zr-listen-unix-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Refuses regular file without removing it.
        let file_path = dir.join("regular");
        fs::write(&file_path, b"keep").unwrap();
        let err = unix(&file_path, 16, 0o600).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read(&file_path).unwrap(), b"keep");

        // 2. Refuses symlink without following or removing it.
        let link_path = dir.join("symlink");
        std::os::unix::fs::symlink(&file_path, &link_path).unwrap();
        let err = unix(&link_path, 16, 0o600).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(
            fs::symlink_metadata(&link_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&file_path).unwrap(), b"keep");

        // 3. Binds fresh socket with 0o600, refuses live listener, cleans stale socket.
        let sock_path = dir.join("shm.sock");
        let (listener, id) = unix(&sock_path, 16, 0o600).unwrap();
        let meta = fs::symlink_metadata(&sock_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(id.dev, meta.dev());
        assert_eq!(id.ino, meta.ino());

        let err = unix(&sock_path, 16, 0o600).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);

        // Drop live listener leaving a stale socket file behind.
        drop(listener);
        assert!(fs::symlink_metadata(&sock_path).is_ok());

        // Stale socket is cleaned and rebound cleanly.
        let (listener2, id2) = unix(&sock_path, 16, 0o600).unwrap();
        // A different live socket's id (guaranteed distinct inode while both
        // exist) must NOT remove `listener2`'s socket.
        let other_path = dir.join("other.sock");
        let (other_listener, other_id) = unix(&other_path, 16, 0o600).unwrap();
        assert_ne!(id2, other_id);
        remove_unix(&sock_path, other_id);
        assert!(fs::symlink_metadata(&sock_path).is_ok());
        drop(other_listener);
        remove_unix(&other_path, other_id);
        assert!(fs::symlink_metadata(&other_path).is_err());

        drop(listener2);
        remove_unix(&sock_path, id2);
        assert!(fs::symlink_metadata(&sock_path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
