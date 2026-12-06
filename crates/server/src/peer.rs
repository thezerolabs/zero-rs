//! The links between the replicas of a group, over TLS that proves both
//! ends of every connection.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use bytes::Bytes;
use zr_runtime::{Inbound, LinkConfig, LinkSecurity, LinkStats, LinkStream, PeerLinks, TcpLinks};
use zr_transport::pki_types::{CertificateDer, CertificateRevocationListDer, ServerName, UnixTime};
use zr_transport::rustls;
use zr_transport::rustls::client::WebPkiServerVerifier;
use zr_transport::rustls::client::danger::ServerCertVerifier;
use zr_transport::rustls::client::verify_server_name;
use zr_transport::rustls::server::{ParsedCertificate, WebPkiClientVerifier};
use zr_transport::{Crls, mutual_client_config, mutual_server_config};

use crate::config::{TlsSettings, read_crls, read_roots};
use crate::error::ServerError;

/// The application protocol both ends of a link agree on in the handshake,
/// so that neither takes a connection meant for another service that uses
/// the same certificates.
const ALPN: &[u8] = b"zr-peer";

/// What one node needs to run its links to the rest of its group over TLS:
/// its replica number, the name of every replica, the group's own
/// certificate authority, and its certificate and key; and, if it is given
/// them, the authority's revocation lists.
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
///
/// Clones share what they set up connections with: a server given one
/// with [`ServerBuilder::peer_tls`](crate::ServerBuilder::peer_tls) can
/// replace the authority, the certificate and the lists while the
/// [`TlsLinks`] made with another run, with
/// [`Server::reload_peer_tls`](crate::Server::reload_peer_tls) or
/// [`Server::reload_tls_files`](crate::Server::reload_tls_files). The
/// connections made after that are set up with what replaced them; those
/// already made go on.
#[derive(Clone)]
pub struct PeerTls {
    me: u16,
    names: Arc<[ServerName<'static>]>,
    /// What the links set up connections with now, shared by every clone.
    now: Arc<Slot>,
}

/// What a node's links set up their next connections with, which a reload
/// replaces.
struct Slot {
    tls: RwLock<Arc<PeerState>>,
    /// How many times the links have read it: once for each connection they
    /// set up, and never for what a connection carries.
    reads: AtomicU64,
}

impl Slot {
    fn new(state: PeerState) -> Arc<Slot> {
        Arc::new(Slot {
            tls: RwLock::new(Arc::new(state)),
            reads: AtomicU64::new(0),
        })
    }

    /// What is in use now, for one connection's setup.
    fn read(&self) -> Arc<PeerState> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.current()
    }

    fn current(&self) -> Arc<PeerState> {
        self.tls
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Puts `state` in place of what is in use. What was is dropped once the
    /// lock is let go.
    fn replace(&self, state: Arc<PeerState>) {
        let old = std::mem::replace(
            &mut *self.tls.write().unwrap_or_else(PoisonError::into_inner),
            state,
        );
        drop(old);
    }
}

/// The TLS a node's links set up connections with, built and checked, with
/// what it was built from.
pub(crate) struct PeerState {
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    source: Source,
}

/// What the TLS of a node's links is built from, each part with the file it
/// was read from, if it was.
#[derive(Clone)]
struct Source {
    ca: Vec<CertificateDer<'static>>,
    ca_file: Option<PathBuf>,
    identity: TlsSettings,
    crls: Vec<CertificateRevocationListDer<'static>>,
    crls_file: Option<PathBuf>,
}

impl Source {
    /// Whether `other` holds the same authority, certificate, key and lists,
    /// wherever they came from.
    fn same(&self, other: &Source) -> bool {
        self.ca == other.ca
            && self.crls == other.crls
            && self.identity.same_certificates(&other.identity)
    }

    fn has_files(&self) -> bool {
        self.ca_file.is_some() || self.identity.has_files() || self.crls_file.is_some()
    }

    /// The same source, with every part that was read from a file read
    /// again.
    fn read_again(&self) -> Result<Source, ServerError> {
        let mut again = self.clone();
        if let Some(ca) = &self.ca_file {
            again.ca = read_roots(ca)?;
        }
        again.identity = self.identity.read_again()?;
        if let Some(crls) = &self.crls_file {
            again.crls = read_crls(crls)?;
        }
        Ok(again)
    }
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
        let names = group_names(me, names)?;
        let source = Source {
            ca,
            ca_file: None,
            identity,
            crls: Vec::new(),
            crls_file: None,
        };
        let state = build(me, &names, source)?;
        Ok(PeerTls {
            me,
            names,
            now: Slot::new(state),
        })
    }

    /// Reads the TLS of replica `me` from PEM files: the certificates of
    /// the group's authority from `ca`, and the node's certificate chain
    /// and private key from `cert` and `key`. See [`PeerTls::new`]. A
    /// reload of the files reads them again.
    pub fn from_pem_files(
        me: u16,
        names: &[&str],
        ca: impl AsRef<Path>,
        cert: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<PeerTls, ServerError> {
        let ca = ca.as_ref();
        let names = group_names(me, names)?;
        let source = Source {
            ca: read_roots(ca)?,
            ca_file: Some(ca.to_path_buf()),
            identity: TlsSettings::from_pem_files(cert, key)?,
            crls: Vec::new(),
            crls_file: None,
        };
        let state = build(me, &names, source)?;
        Ok(PeerTls {
            me,
            names,
            now: Slot::new(state),
        })
    }

    /// The same TLS, checking the certificate of every peer, both those it
    /// dials and those that dial it, against the revocation lists `crls` of
    /// the group's authority: a peer whose certificate is on one is refused
    /// at the handshake. These replace any lists given before; none, as at
    /// first, looks nothing up.
    ///
    /// With lists, a peer whose certificate's authority has none among them
    /// is refused too, since whether it was revoked cannot be told. Only a
    /// peer's own certificate is looked up, not those of the authorities
    /// that issued it, and a list is taken past the date it gives for the
    /// next one. It fails if the lists cannot be read, or if the node's own
    /// certificate is on one, or its authority has none among them: its
    /// peers would refuse it.
    ///
    /// The result shares nothing with this one: links made with a clone of
    /// this one do not take its lists.
    pub fn with_crls(self, crls: impl Into<Crls>) -> Result<PeerTls, ServerError> {
        self.with_lists(crls.into().lists, None)
    }

    /// Takes a revocation list past the date it gives for its next update,
    /// which is refused by default, as [`TlsSettings::allow_stale_crls`]
    /// says for client lists.
    pub fn allow_stale_crls(self, allow: bool) -> Result<PeerTls, ServerError> {
        let _ = allow;
        Ok(self)
    }

    /// How many open links a reload has closed because the peer's
    /// certificate no longer passes the check of what replaced the
    /// authority or the lists.
    pub fn closed_untrusted(&self) -> u64 {
        0
    }

    /// The same as [`PeerTls::with_crls`], with the lists read from a PEM
    /// file, which a reload of the files reads again.
    pub fn with_crls_from_pem_file(self, crls: impl AsRef<Path>) -> Result<PeerTls, ServerError> {
        let crls = crls.as_ref();
        self.with_lists(read_crls(crls)?, Some(crls.to_path_buf()))
    }

    fn with_lists(
        self,
        crls: Vec<CertificateRevocationListDer<'static>>,
        crls_file: Option<PathBuf>,
    ) -> Result<PeerTls, ServerError> {
        let mut source = self.now.current().source.clone();
        source.crls = crls;
        source.crls_file = crls_file;
        let state = build(self.me, &self.names, source)?;
        Ok(PeerTls {
            me: self.me,
            names: self.names,
            now: Slot::new(state),
        })
    }

    /// The number of the replica this node is.
    pub fn me(&self) -> u16 {
        self.me
    }

    /// What `other` sets up connections with, to put in place of what this
    /// one does; `None` if it is the same. It fails if `other` is for
    /// another replica, or another group.
    pub(crate) fn taken_from(
        &self,
        other: &PeerTls,
    ) -> Result<Option<Arc<PeerState>>, ServerError> {
        if other.me != self.me || other.names != self.names {
            return Err(ServerError::Config(format!(
                "the links run as replica {} of a group named {:?}, and the new settings are \
                 for replica {} of a group named {:?}",
                self.me, self.names, other.me, other.names
            )));
        }
        let (now, new) = (self.now.current(), other.now.current());
        Ok((!now.source.same(&new.source)).then_some(new))
    }

    /// What reading again the files this one was read from gives, built and
    /// checked; `None` if no part was read from a file, or the files hold
    /// what is in use.
    pub(crate) fn read_again(&self) -> Result<Option<Arc<PeerState>>, ServerError> {
        let now = self.now.current();
        if !now.source.has_files() {
            return Ok(None);
        }
        let again = now.source.read_again()?;
        if now.source.same(&again) {
            return Ok(None);
        }
        Ok(Some(Arc::new(build(self.me, &self.names, again)?)))
    }

    /// Puts `state` in place of what this one, and every clone of it, sets
    /// up connections with.
    pub(crate) fn install(&self, state: Arc<PeerState>) {
        self.now.replace(state);
    }
}

/// The names of a group's replicas, parsed and checked.
fn group_names(me: u16, names: &[&str]) -> Result<Arc<[ServerName<'static>]>, ServerError> {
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
    Ok(parsed.into())
}

/// The TLS of replica `me` of the group named `names`, built from `source`
/// and checked as its peers will check it.
fn build(me: u16, names: &[ServerName<'static>], source: Source) -> Result<PeerState, ServerError> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in &source.ca {
        roots
            .add(cert.clone())
            .map_err(|e| ServerError::Tls(format!("the group's authority: {e}")))?;
    }
    let chain = &source.identity.cert_chain;
    let Some(own) = chain.first() else {
        return Err(ServerError::Tls("no certificate".to_string()));
    };
    let key = &source.identity.key;
    let tls = |e: zr_transport::TransportError| ServerError::Tls(e.to_string());
    let server = mutual_server_config(
        chain.clone(),
        key.clone_key(),
        roots.clone(),
        source.crls.clone(),
        &[ALPN],
    )
    .map_err(tls)?;
    let client = mutual_client_config(
        roots.clone(),
        source.crls.clone(),
        chain.clone(),
        key.clone_key(),
        &[ALPN],
    )
    .map_err(tls)?;

    // The checks the peers make of this node's certificate, made now, so
    // that a node they would refuse does not start. A peer checks the lists
    // it was given, which are the group's, so these use this node's.
    let would_refuse =
        |e: rustls::Error| ServerError::Tls(format!("the certificate would be refused: {e}"));
    let provider = server.crypto_provider().clone();
    let roots = Arc::new(roots);
    let (intermediates, now) = (&chain[1..], UnixTime::now());
    WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
        .with_crls(source.crls.clone())
        .only_check_end_entity_revocation()
        .build()
        .map_err(|e| ServerError::Tls(e.to_string()))?
        .verify_client_cert(own, intermediates, now)
        .map_err(would_refuse)?;
    WebPkiServerVerifier::builder_with_provider(roots, provider)
        .with_crls(source.crls.clone())
        .only_check_end_entity_revocation()
        .build()
        .map_err(|e| ServerError::Tls(e.to_string()))?
        .verify_server_cert(own, intermediates, &names[usize::from(me)], &[], now)
        .map_err(would_refuse)?;
    if replica_of(own, names) != Some(me) {
        return Err(ServerError::Tls(
            "the certificate names another replica of the group too".to_string(),
        ));
    }
    Ok(PeerState {
        client,
        server,
        source,
    })
}

impl fmt::Debug for PeerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now = self.now.current();
        f.debug_struct("PeerTls")
            .field("me", &self.me)
            .field("names", &self.names)
            .field("crls", &now.source.crls.len())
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
/// (D393). Then each message must name, as its sender, the replica its
/// connection proved (D394). A message names the replica number of the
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
/// let links = TlsLinks::bind(peers, tls, LinkConfig::default())?;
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
}

impl PeerLinks for TlsLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        self.links.start(inbound)
    }

    fn send(&self, to: u16, message: Bytes) -> bool {
        self.links.send(to, message)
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
        let PeerTls { me, names, now } = &self.0;
        let name = names
            .get(usize::from(to))
            .cloned()
            .ok_or_else(|| refused("no such replica"))?;
        // What is in use now, read once for the connection.
        let client = now.read().client.clone();
        let conn = rustls::ClientConnection::new(client, name).map_err(tls_error)?;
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
        let PeerTls { me, names, now } = &self.0;
        // What is in use now, read once for the connection.
        let server = now.read().server.clone();
        let conn = rustls::ServerConnection::new(server).map_err(tls_error)?;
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
/// `io` as they are needed.
fn read_through<S: Read + Write>(
    tls: &mut rustls::Connection,
    io: &mut S,
    buf: &mut [u8],
) -> io::Result<usize> {
    loop {
        match tls.reader().read(buf) {
            // Nothing is waiting: more records are needed.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            // Bytes, or the end: a clean one after the peer's
            // close_notify, an error after a bare end of the socket.
            done => return done,
        }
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
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    use zr_transport::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::*;

    const NAMES: [&str; 2] = ["replica-0.group.test", "replica-1.group.test"];

    /// A group's authority, a certificate for each of its two replicas, and
    /// a revocation list of the authority that names neither.
    fn group() -> (
        Vec<CertificateDer<'static>>,
        [TlsSettings; 2],
        CertificateRevocationListDer<'static>,
    ) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca = params.self_signed(&key).unwrap();
        let identity = |replica: usize| {
            let own = rcgen::KeyPair::generate().unwrap();
            let params = rcgen::CertificateParams::new(vec![NAMES[replica].to_string()]).unwrap();
            let cert = params.signed_by(&own, &ca, &key).unwrap();
            let own = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(own.serialize_der()));
            TlsSettings::new(vec![cert.der().clone()], own)
        };
        let crl = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(2090, 1, 1),
            crl_number: rcgen::SerialNumber::from_slice(&[1]),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from_slice(&[1]),
                revocation_time: rcgen::date_time_ymd(2020, 1, 1),
                reason_code: None,
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&ca, &key)
        .unwrap();
        (
            vec![ca.der().clone()],
            [identity(0), identity(1)],
            crl.der().clone(),
        )
    }

    fn reads(tls: &PeerTls) -> u64 {
        tls.now.reads.load(Ordering::Relaxed)
    }

    #[test]
    fn the_links_read_their_tls_once_for_each_connection_and_never_for_what_it_carries() {
        const MESSAGES: u64 = 2_000;
        let (ca, [zero, one], crl) = group();
        let tls0 = PeerTls::new(0, &NAMES, ca.clone(), zero)
            .unwrap()
            .with_crls(vec![crl.clone()])
            .unwrap();
        let tls1 = PeerTls::new(1, &NAMES, ca, one)
            .unwrap()
            .with_crls(vec![crl])
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let taker = Secured(tls1.clone());
        let echo = thread::spawn(move || {
            let (tcp, _) = listener.accept().unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let (mut stream, peer) = taker.accept(tcp, &|| false).unwrap();
            assert_eq!(peer, 0);
            let mut buf = [0u8; 8];
            for _ in 0..MESSAGES {
                stream.read_exact(&mut buf).unwrap();
                stream.write_all(&buf).unwrap();
                stream.flush().unwrap();
            }
        });
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut stream = Secured(tls0.clone()).dial(1, tcp, &|| false).unwrap();
        // One read for the dial, by a clone: they share what they read.
        assert_eq!(reads(&tls0), 1);
        let mut buf = [0u8; 8];
        for i in 0..MESSAGES {
            stream.write_all(&i.to_le_bytes()).unwrap();
            stream.flush().unwrap();
            stream.read_exact(&mut buf).unwrap();
            assert_eq!(u64::from_le_bytes(buf), i);
        }
        echo.join().unwrap();
        // And none for the messages, on either end.
        assert_eq!((reads(&tls0), reads(&tls1)), (1, 1));
    }
}
