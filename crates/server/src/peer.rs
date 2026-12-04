//! The links between the replicas of a group, over TLS that proves both
//! ends of every connection.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use zr_runtime::{
    Inbound, LinkConfig, LinkRefused, LinkSecurity, LinkStats, LinkStream, PeerLinks, TcpLinks,
};
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, ServerName, UnixTime};
use zr_transport::rustls;
use zr_transport::rustls::client::WebPkiServerVerifier;
use zr_transport::rustls::client::danger::ServerCertVerifier;
use zr_transport::rustls::client::verify_server_name;
use zr_transport::rustls::server::{ParsedCertificate, WebPkiClientVerifier};
use zr_transport::{mutual_client_config, mutual_server_config};

use crate::config::TlsSettings;
use crate::error::ServerError;

/// The application protocol both ends of a link agree on in the handshake,
/// so that neither takes a connection meant for another service that uses
/// the same certificates. It names the framing, which does not change: the
/// version of the peer protocol a link speaks is agreed by the hellos that
/// follow, as over plain TCP.
const ALPN: &[u8] = b"zr-peer";

/// What one node needs to run its links to the rest of its group over TLS:
/// its replica number, the name of every replica, the group's own
/// certificate authority, and its certificate and key.
///
/// Every node holds a certificate from the group's authority and trusts
/// that authority alone. Each replica has a name, a DNS name or an IP
/// address, and every node is given the same list of them, in the order of
/// the replicas' numbers. A node's certificate names its own replica among
/// its subject alternative names, and no other replica of the group: that
/// is how a peer proves which replica it is (D393). A certificate valid
/// for several of the names, as a wildcard may be, proves none of them.
/// Since every node both dials and takes connections, a certificate that
/// lists extended key usages must allow both server and client
/// authentication.
#[derive(Clone)]
pub struct PeerTls {
    me: u16,
    names: Arc<[ServerName<'static>]>,
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
}

impl PeerTls {
    /// The TLS of replica `me` of a group whose replicas are named `names`,
    /// in the order of their numbers, that trusts the certificates of
    /// authority `ca` and presents `identity`.
    ///
    /// It fails if the names are not distinct DNS names or IP addresses, or
    /// if its peers would refuse `identity` now: a certificate that does not
    /// chain to `ca`, has expired, does not allow both server and client
    /// authentication, or does not name replica `me` alone.
    pub fn new(
        me: u16,
        names: &[&str],
        ca: Vec<CertificateDer<'static>>,
        identity: TlsSettings,
    ) -> Result<PeerTls, ServerError> {
        if usize::from(me) >= names.len() {
            return Err(ServerError::Config(format!(
                "replica {me} is past the {} names of the group",
                names.len()
            )));
        }
        let mut parsed: Vec<ServerName<'static>> = Vec::with_capacity(names.len());
        for name in names {
            let server_name = ServerName::try_from(*name)
                .map_err(|_| {
                    ServerError::Config(format!("{name:?} is not a DNS name or an IP address"))
                })?
                .to_owned();
            if parsed.contains(&server_name) {
                return Err(ServerError::Config(format!(
                    "{name:?} names two replicas of the group"
                )));
            }
            parsed.push(server_name);
        }
        let names: Arc<[ServerName<'static>]> = parsed.into();
        let mut roots = rustls::RootCertStore::empty();
        for cert in ca {
            roots
                .add(cert)
                .map_err(|e| ServerError::Tls(format!("the group's authority: {e}")))?;
        }
        let chain = identity.cert_chain;
        let Some(own) = chain.first().cloned() else {
            return Err(ServerError::Tls("no certificate".to_string()));
        };
        let tls = |e: zr_transport::TransportError| ServerError::Tls(e.to_string());
        let server = mutual_server_config(
            chain.clone(),
            identity.key.clone_key(),
            roots.clone(),
            &[ALPN],
        )
        .map_err(tls)?;
        let client = mutual_client_config(roots.clone(), chain.clone(), identity.key, &[ALPN])
            .map_err(tls)?;

        // The checks the peers make of this node's certificate, made now, so
        // that a node they would refuse does not start.
        let would_refuse =
            |e: rustls::Error| ServerError::Tls(format!("the certificate would be refused: {e}"));
        let provider = server.crypto_provider().clone();
        let roots = Arc::new(roots);
        let (intermediates, now) = (&chain[1..], UnixTime::now());
        WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
            .build()
            .map_err(|e| ServerError::Tls(e.to_string()))?
            .verify_client_cert(&own, intermediates, now)
            .map_err(would_refuse)?;
        WebPkiServerVerifier::builder_with_provider(roots, provider)
            .build()
            .map_err(|e| ServerError::Tls(e.to_string()))?
            .verify_server_cert(&own, intermediates, &names[usize::from(me)], &[], now)
            .map_err(would_refuse)?;
        if replica_of(&own, &names) != Some(me) {
            return Err(ServerError::Tls(
                "the certificate names another replica of the group too".to_string(),
            ));
        }
        Ok(PeerTls {
            me,
            names,
            client,
            server,
        })
    }

    /// Reads the TLS of replica `me` from PEM files: the certificates of
    /// the group's authority from `ca`, and the node's certificate chain
    /// and private key from `cert` and `key`. See [`PeerTls::new`].
    pub fn from_pem_files(
        me: u16,
        names: &[&str],
        ca: impl AsRef<Path>,
        cert: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<PeerTls, ServerError> {
        let ca = ca.as_ref();
        let roots = CertificateDer::pem_file_iter(ca)
            .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
            .map_err(|e| ServerError::Tls(format!("{}: {e}", ca.display())))?;
        if roots.is_empty() {
            return Err(ServerError::Tls(format!(
                "{}: no certificate in the file",
                ca.display()
            )));
        }
        PeerTls::new(me, names, roots, TlsSettings::from_pem_files(cert, key)?)
    }

    /// The number of the replica this node is.
    pub fn me(&self) -> u16 {
        self.me
    }
}

impl fmt::Debug for PeerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerTls")
            .field("me", &self.me)
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

/// The links between the replicas of a group over TLS: the runtime's
/// [`TcpLinks`], with every connection set up by [`PeerTls`] (D392). They
/// are the links for a group across hosts; the plain [`TcpLinks`] are the
/// choice for a network the group trusts.
///
/// Each connection proves both ends. The node that dials asks for the
/// replica it means to reach by name, and takes the connection only from a
/// certificate of the group's authority that names that replica alone. The
/// node that takes the connection asks for a certificate of the group's
/// authority and learns from it which replica dialled; one that names no
/// replica of the group, several, or the node itself, is refused. After the
/// handshake each end says which replica it is, and the connection is
/// closed unless that is the replica its certificate names. The dialler
/// sends nothing until the other end has said so, since in TLS 1.3 a client
/// finishes its handshake before the server has judged its certificate
/// (D393). Then the two nodes say their hellos, as over plain TCP, which
/// agree the version of the peer protocol the link speaks; a hello must
/// name the replica its certificate names, and the node's cluster. Then
/// each message must name, as its sender, the replica its connection
/// proved (D394). A message names the replica number of the
/// node's `GroupConfig`, so a node's [`PeerTls`] must be given that same
/// number, as in the example below, or its peers refuse all it sends.
///
/// The limits of [`LinkConfig`] hold as over plain TCP. A connection whose
/// setup fails, or that brings a record that does not decrypt, is closed
/// alone and counted: in [`LinkStats::failed`] on the node that dialled,
/// which tries again after a pause that doubles, and in
/// [`LinkStats::refused`] on the node that took it, unless the dialler
/// ended the setup first, by closing the connection, giving up on it or
/// turning the node down: that counts in [`LinkStats::abandoned`]. Until
/// its handshake has named a replica of the group other than this node, a
/// connection holds a place in the room for such connections, where its
/// address may hold [`LinkConfig::max_unproven_per_address`] at most, or,
/// from the address of a replica of the group, one of the slots that
/// [`LinkConfig::reserved_for_proven`] keeps for those addresses. Its
/// handshake must end within two seconds however the peer spaces its bytes,
/// and ends at a stop of the links too, within a read's timeout either way,
/// or a write's if the peer does not read what the handshake writes.
/// A connection that proves a replica takes the place of that replica's
/// older connection, which is closed.
///
/// A group of three, with one node per machine:
///
/// ```no_run
/// use std::net::SocketAddr;
/// use std::sync::Arc;
/// use zero_rs_server::{PeerTls, TlsLinks};
/// use zr_runtime::{GroupConfig, LinkConfig, Runtime};
/// # use zr_testkit::Ledger;
///
/// let names = [
///     "node-0.ledger.internal",
///     "node-1.ledger.internal",
///     "node-2.ledger.internal",
/// ];
/// let peers: Vec<SocketAddr> = vec![
///     "10.0.0.1:7071".parse()?,
///     "10.0.0.2:7071".parse()?,
///     "10.0.0.3:7071".parse()?,
/// ];
/// let me = 0; // 1 and 2 on the other machines.
/// // The group's authority, and this node's certificate, which names
/// // "node-0.ledger.internal", and its key.
/// let tls = PeerTls::from_pem_files(me, &names, "ca.pem", "node.pem", "node-key.pem")?;
/// // The links say the group's cluster in their hellos.
/// let cfg = LinkConfig {
///     cluster_id: 7,
///     ..LinkConfig::default()
/// };
/// let links = TlsLinks::bind(peers, tls, cfg)?;
/// let mut group = GroupConfig::new(7, me, 3);
/// // On the first start of a new group only, and then on every node.
/// group.new_group = true;
/// let runtime = Runtime::builder(Ledger)
///     .partitions(4)
///     .dir("/var/lib/ledger")
///     .group(group, Arc::new(links))
///     .start()?;
/// # runtime.shutdown();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct TlsLinks {
    links: TcpLinks,
}

impl TlsLinks {
    /// Links for the replica `tls` is for, of a group whose replicas listen
    /// at `peers`, in the order of their numbers. Listens at its own
    /// address at once.
    pub fn bind(peers: Vec<SocketAddr>, tls: PeerTls, cfg: LinkConfig) -> io::Result<TlsLinks> {
        let at = peers
            .get(usize::from(tls.me))
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address for me"))?;
        TlsLinks::new(TcpListener::bind(at)?, peers, tls, cfg)
    }

    /// Links for the replica `tls` is for, which listens on `listener`, of a
    /// group whose replicas listen at `peers`. For a group whose listeners
    /// are bound before their addresses are known, as on port 0.
    pub fn new(
        listener: TcpListener,
        peers: Vec<SocketAddr>,
        tls: PeerTls,
        cfg: LinkConfig,
    ) -> io::Result<TlsLinks> {
        if peers.len() != tls.names.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the group has not as many addresses as names",
            ));
        }
        let links = TcpLinks::new(tls.me, listener, peers, cfg)?;
        Ok(TlsLinks {
            links: links.secured(Arc::new(Secured(tls))),
        })
    }

    /// The address this node listens at.
    pub fn local_addr(&self) -> SocketAddr {
        self.links.local_addr()
    }

    /// What the links have done.
    pub fn stats(&self) -> LinkStats {
        self.links.stats()
    }

    /// The links refused at their hello, as [`TcpLinks::refusals`] says.
    pub fn refusals(&self) -> Vec<LinkRefused> {
        self.links.refusals()
    }
}

impl PeerLinks for TlsLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        self.links.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.links.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        self.links.send(to, version, message)
    }

    fn versions(&self, into: &mut [u16]) {
        self.links.versions(into);
    }

    fn stop(&self) {
        self.links.stop();
    }
}

/// The security of [`TlsLinks`]: TLS as [`PeerTls`] sets it up.
struct Secured(PeerTls);

impl LinkSecurity for Secured {
    fn dial(
        &self,
        to: u16,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<Box<dyn LinkStream>> {
        let PeerTls {
            me, names, client, ..
        } = &self.0;
        let name = names
            .get(usize::from(to))
            .cloned()
            .ok_or_else(|| refused("no such replica"))?;
        let conn = rustls::ClientConnection::new(client.clone(), name).map_err(tls_error)?;
        let mut stream = TlsStream {
            tls: rustls::Connection::Client(conn),
            tcp,
        };
        stream.handshake(give_up)?;
        if stream.replica(names)? != to {
            return Err(refused("the certificate names another replica"));
        }
        stream.say(*me, give_up)?;
        if stream.hear(give_up)? != to {
            return Err(refused("the peer says it is another replica"));
        }
        Ok(Box::new(stream))
    }

    fn accept(
        &self,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<(Box<dyn LinkStream>, u16)> {
        let PeerTls {
            me, names, server, ..
        } = &self.0;
        let conn = rustls::ServerConnection::new(server.clone()).map_err(tls_error)?;
        let mut stream = TlsStream {
            tls: rustls::Connection::Server(conn),
            tcp,
        };
        stream.handshake(give_up).map_err(turned_down)?;
        let peer = stream.replica(names)?;
        if peer == *me {
            return Err(refused("the certificate names this node"));
        }
        if stream.hear(give_up).map_err(turned_down)? != peer {
            return Err(refused(
                "the peer says it is another replica than its certificate names",
            ));
        }
        stream.say(*me, give_up)?;
        Ok((Box::new(stream), peer))
    }
}

/// The replica a certificate names: the one name of the group it is valid
/// for. None if it is valid for none of them, or for several.
fn replica_of(cert: &CertificateDer<'_>, names: &[ServerName<'static>]) -> Option<u16> {
    let cert = ParsedCertificate::try_from(cert).ok()?;
    let mut named = names
        .iter()
        .enumerate()
        .filter(|(_, name)| verify_server_name(&cert, name).is_ok());
    let (at, _) = named.next()?;
    if named.next().is_some() {
        return None;
    }
    u16::try_from(at).ok()
}

/// A peer the links do not take, and why.
fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why.to_string())
}

fn tls_error(err: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}

/// An error of a setup, made one of kind
/// [`io::ErrorKind::ConnectionAborted`] if it is an alert from the peer:
/// the peer turned this node down, as a replica that dials a node whose
/// certificate does not name the replica it dialled does, and the links
/// count the connection as abandoned, not as refused. Any other error is
/// left as it is.
fn turned_down(err: io::Error) -> io::Error {
    let alert = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        .is_some_and(|tls| matches!(tls, rustls::Error::AlertReceived(_)));
    if !alert {
        return err;
    }
    match err.into_inner() {
        Some(inner) => io::Error::new(io::ErrorKind::ConnectionAborted, inner),
        None => io::ErrorKind::ConnectionAborted.into(),
    }
}

/// Whether an error only says that a read or a write timed out or was
/// interrupted, so that it is to be tried again.
fn waits(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// A TLS connection over a blocking TCP socket whose reads time out often.
///
/// What it reads and writes goes through the socket at once: a write
/// returns once its records are with the socket, so a link counts a message
/// as sent only then. Records that do not decrypt, or an alert from the
/// peer, are an error of kind [`io::ErrorKind::InvalidData`].
///
/// While it is set up, its socket is read and written through [`Setup`], so
/// that the setup ends within a read's timeout of the moment `give_up` says
/// to stop, however the peer spaces its bytes, or within a write's timeout
/// if a write is under way, which only a peer that does not read can make
/// it wait for.
struct TlsStream {
    tls: rustls::Connection,
    tcp: TcpStream,
}

/// The socket of a [`TlsStream`] while it is set up. Each read and write
/// first asks `give_up`, and finds the time up once it says to stop. rustls
/// reads for as long as bytes come, so without it a peer that sends a byte
/// at a time, each before a read times out, would keep a setup going past
/// its deadline, and past a stop of the links.
struct Setup<'a> {
    tcp: &'a mut TcpStream,
    give_up: &'a dyn Fn() -> bool,
}

impl Setup<'_> {
    fn in_time(&self) -> io::Result<()> {
        if (self.give_up)() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the setup did not finish in time",
            ));
        }
        Ok(())
    }
}

impl Read for Setup<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.in_time()?;
        self.tcp.read(buf)
    }
}

impl Write for Setup<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.in_time()?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

impl TlsStream {
    /// Runs the handshake to its end, waiting out the socket's timeouts
    /// until `give_up` says to stop.
    fn handshake(&mut self, give_up: &dyn Fn() -> bool) -> io::Result<()> {
        let mut io = Setup {
            tcp: &mut self.tcp,
            give_up,
        };
        while self.tls.is_handshaking() {
            if give_up() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the handshake did not finish in time",
                ));
            }
            match self.tls.complete_io(&mut io) {
                Ok(_) => {}
                Err(e) if waits(&e) => {}
                Err(e) => return Err(e),
            }
        }
        write_out(&mut self.tls, &mut io)
    }

    /// The replica the peer's certificate names, once the peer has agreed
    /// to speak the links' protocol.
    fn replica(&self, names: &[ServerName<'static>]) -> io::Result<u16> {
        if self.tls.alpn_protocol() != Some(ALPN) {
            return Err(refused("the peer does not speak the protocol of the links"));
        }
        self.tls
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|cert| replica_of(cert, names))
            .ok_or_else(|| refused("the certificate names no one replica of the group"))
    }

    /// Says which replica this end is.
    fn say(&mut self, replica: u16, give_up: &dyn Fn() -> bool) -> io::Result<()> {
        self.tls.writer().write_all(&replica.to_le_bytes())?;
        let mut io = Setup {
            tcp: &mut self.tcp,
            give_up,
        };
        write_out(&mut self.tls, &mut io)?;
        io.flush()
    }

    /// Hears which replica the other end says it is.
    fn hear(&mut self, give_up: &dyn Fn() -> bool) -> io::Result<u16> {
        let mut io = Setup {
            tcp: &mut self.tcp,
            give_up,
        };
        let mut said = [0u8; 2];
        let mut got = 0;
        while got < said.len() {
            if give_up() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the peer did not say who it is in time",
                ));
            }
            match read_through(&mut self.tls, &mut io, &mut said[got..]) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => got += n,
                Err(e) if waits(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(u16::from_le_bytes(said))
    }
}

/// Writes to `io` all the records `tls` has to send.
fn write_out(tls: &mut rustls::Connection, io: &mut dyn Write) -> io::Result<()> {
    while tls.wants_write() {
        match tls.write_tls(io) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads into `buf` what the peer sent over `tls`, taking records from
/// `io` when none are waiting. It reads `io` at most once: if that makes no
/// bytes whole, it says so as a read that timed out does, with
/// [`io::ErrorKind::WouldBlock`], so that its caller looks at its deadline
/// and at a stop of the links between reads of the socket. Otherwise a
/// peer that sent a record of up to 16 KiB a byte at a time, each in time
/// for the next read, would keep its caller in one read for as long as the
/// record took to come, past the two seconds a hello may take.
fn read_through<S: Read + Write>(
    tls: &mut rustls::Connection,
    io: &mut S,
    buf: &mut [u8],
) -> io::Result<usize> {
    let mut read = false;
    loop {
        match tls.reader().read(buf) {
            // Nothing is waiting: more records are needed.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            // Bytes, or the end: a clean one after the peer's
            // close_notify, an error after a bare end of the socket.
            done => return done,
        }
        if read {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        read = true;
        tls.read_tls(io)?;
        if let Err(e) = tls.process_new_packets() {
            // Tell the peer why, if the socket takes it.
            let _ = write_out(tls, io);
            return Err(tls_error(e));
        }
        // Answer what the records asked for, such as new keys.
        write_out(tls, io)?;
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read_through(&mut self.tls, &mut self.tcp, buf)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.tls.writer().write(buf)?;
        write_out(&mut self.tls, &mut self.tcp)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tls.writer().flush()?;
        write_out(&mut self.tls, &mut self.tcp)?;
        self.tcp.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket that gives the bytes of a record one at a time, each in
    /// time for the next read, and then times out, and counts the reads that
    /// gave a byte. What is written to it is taken and dropped.
    struct Trickle {
        bytes: Vec<u8>,
        reads: usize,
    }

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.bytes.is_empty() || buf.is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            buf[0] = self.bytes.remove(0);
            self.reads += 1;
            Ok(1)
        }
    }

    impl Write for Trickle {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_read_over_tls_that_makes_no_bytes_whole_reads_the_socket_once_and_says_it_would_block() {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let name = ServerName::try_from("peer").unwrap();
        let client = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
        let mut tls = rustls::Connection::Client(client);
        // The head of a handshake record of 1000 bytes, then 59 of them: a
        // record that comes a byte at a time and is not whole when they end.
        let mut bytes = vec![0x16, 0x03, 0x03, 0x03, 0xe8];
        bytes.resize(64, 0);
        let mut io = Trickle { bytes, reads: 0 };
        let mut buf = [0u8; 4];
        let read = read_through(&mut tls, &mut io, &mut buf);
        // One read of the socket, and back to the caller, which looks at its
        // deadline before it reads again; not a read for each byte until the
        // socket has no more.
        assert_eq!(read.map_err(|e| e.kind()), Err(io::ErrorKind::WouldBlock));
        assert_eq!(io.reads, 1, "the socket is read once");
    }
}
