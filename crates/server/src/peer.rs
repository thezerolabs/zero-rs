//! The links between the replicas of a group, over TLS that proves both
//! ends of every connection.

use std::collections::VecDeque;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use bytes::Bytes;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use zr_runtime::rdma::{Direction, RdmaKeys, RdmaProvider, RdmaStats};
use zr_runtime::{
    EventSink, Inbound, LinkConfig, LinkRefused, LinkSecurity, LinkStats, LinkStream, PeerLinks,
    TcpLinks,
};
use zr_transport::pki_types::{
    CertificateDer, CertificateRevocationListDer, DnsName, ServerName, UnixTime,
};
use zr_transport::rustls;
use zr_transport::rustls::client::WebPkiServerVerifier;
use zr_transport::rustls::client::danger::ServerCertVerifier;
use zr_transport::rustls::client::verify_server_name;
use zr_transport::rustls::server::ParsedCertificate;
use zr_transport::rustls::server::danger::ClientCertVerifier;
use zr_transport::{
    CertTable, Crls, certificate_dns_names, check_crls, mutual_client_config, mutual_server_config,
    mutual_verifiers,
};

use crate::config::{TlsSettings, read_crls, read_roots};
use crate::error::ServerError;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use crate::rdma_seal::{KeyLease, KeyTable, export_tls13_secret};

/// The application protocol both ends of a link agree on in the handshake,
/// so that neither takes a connection meant for another service that uses
/// the same certificates. It names the framing, which does not change: the
/// version of the peer protocol a link speaks is agreed by the hellos that
/// follow, as over plain TCP.
const ALPN: &[u8] = b"zr-peer";

/// How many of the links last closed for a certificate no longer trusted
/// are kept, with why, for the program to read and log.
pub(crate) const LAST_UNTRUSTED: usize = 16;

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
/// [`Server::reload_tls_files`](crate::Server::reload_tls_files), and
/// [`PeerTls::with_crls`] on any clone gives the running links its lists.
/// The connections made after that are set up with what replaced them.
/// Those already made go on, unless the authority or the lists changed and
/// no longer pass the peer's certificate: such a link is closed, and
/// counted in [`PeerTls::closed_untrusted`].
#[derive(Clone)]
pub struct PeerTls {
    me: u16,
    naming: Naming,
    /// What the links set up connections with now, shared by every clone.
    now: Arc<Slot>,
}

/// The node number reserved to mean no node (65,535).
const NO_NODE: u16 = u16::MAX;

/// How the certificates of a cluster or fixed group name their nodes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Naming {
    /// A fixed list of distinct DNS names or IP addresses, indexed by replica
    /// number.
    List(Arc<[ServerName<'static>]>),
    /// A cluster DNS suffix: node `n` (`0..=65,534`) is named `n<n>.<suffix>`,
    /// and a certificate must carry exactly one such DNS name under the suffix
    /// and no wildcard that could match one.
    Suffix(Arc<str>),
}

impl Naming {
    fn name_of(&self, node: u16) -> Option<ServerName<'static>> {
        match self {
            Naming::List(names) => names.get(usize::from(node)).cloned(),
            Naming::Suffix(suffix) => node_server_name(node, suffix),
        }
    }

    fn node_of(&self, cert: &CertificateDer<'_>) -> Option<u16> {
        match self {
            Naming::List(names) => replica_of(cert, names),
            Naming::Suffix(suffix) => node_of_suffix(cert, suffix),
        }
    }
}

/// What a node's links set up their next connections with, which a reload
/// replaces, and the links open now.
struct Slot {
    tls: RwLock<Arc<PeerState>>,
    /// How many times the links have read it: once for each connection they
    /// set up, and never for what a connection carries.
    reads: AtomicU64,
    /// Whether links were made with it, or with a clone of it.
    linked: AtomicBool,
    /// The links set up and not yet dropped, each with the certificates
    /// its peer proved, so that a reload can check them again. A link is
    /// put here once, when its setup ends, and never looked at for what it
    /// carries.
    open: Mutex<Vec<Weak<Open>>>,
    /// How many open links a reload closed because their peer's
    /// certificate no longer passed.
    closed_untrusted: AtomicU64,
    /// The last of them, with why.
    last_untrusted: Mutex<VecDeque<String>>,
}

/// One link set up and not yet dropped, as a reload sees it.
struct Open {
    /// A handle on its socket, through which a reload shuts it.
    tcp: TcpStream,
    /// The certificates its peer proved, its own first.
    chain: Vec<CertificateDer<'static>>,
    /// The replica at the other end, and which end dialled.
    peer: u16,
    dialled: bool,
    /// Marked once this link is closed or revoked so a concurrent handshake
    /// cannot install a stale RDMA exporter lease afterwards.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    revoked: AtomicBool,
    /// TLS 1.3 exporter lease tied to this connection's lifetime.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    rdma_key: Mutex<Option<KeyLease>>,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl Open {
    /// Marks the link closed and drops its RDMA exporter lease outside the
    /// mutex so `KeyTable` remains a strict leaf lock.
    fn revoke_rdma_key(&self) {
        let lease = {
            let mut guard = self.rdma_key.lock().unwrap_or_else(PoisonError::into_inner);
            self.revoked.store(true, Ordering::Release);
            guard.take()
        };
        drop(lease);
    }
}

impl Slot {
    fn new(state: PeerState) -> Arc<Slot> {
        Arc::new(Slot {
            tls: RwLock::new(Arc::new(state)),
            reads: AtomicU64::new(0),
            linked: AtomicBool::new(false),
            open: Mutex::new(Vec::new()),
            closed_untrusted: AtomicU64::new(0),
            last_untrusted: Mutex::new(VecDeque::new()),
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

    /// Puts `state` in place of what is in use, and returns what was. What
    /// was is dropped by the caller, once the lock is let go.
    fn replace(&self, state: Arc<PeerState>) -> Arc<PeerState> {
        std::mem::replace(
            &mut *self.tls.write().unwrap_or_else(PoisonError::into_inner),
            state,
        )
    }

    fn open(&self) -> std::sync::MutexGuard<'_, Vec<Weak<Open>>> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes a link whose setup has ended, and lets go of those dropped
    /// since.
    fn register(&self, link: &Arc<Open>) {
        let mut open = self.open();
        open.retain(|weak| weak.strong_count() > 0);
        open.push(Arc::downgrade(link));
    }

    /// Checks every open link against `state`, and shuts those it no
    /// longer passes.
    fn sweep(&self, state: &PeerState, naming: &Naming) {
        let open: Vec<Arc<Open>> = {
            let mut open = self.open();
            open.retain(|weak| weak.strong_count() > 0);
            open.iter().filter_map(Weak::upgrade).collect()
        };
        for link in open {
            if !state.trusts(&link, naming) {
                self.close_untrusted(&link);
            }
        }
    }

    /// Shuts a link whose peer's certificate is no longer trusted, counts
    /// it and notes why.
    fn close_untrusted(&self, link: &Open) {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        link.revoke_rdma_key();
        let _ = link.tcp.shutdown(Shutdown::Both);
        self.closed_untrusted.fetch_add(1, Ordering::Relaxed);
        let side = if link.dialled {
            "dialled to"
        } else {
            "taken from"
        };
        let line = format!(
            "the link {side} replica {} was closed: its certificate is no longer trusted",
            link.peer
        );
        let mut last = self
            .last_untrusted
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.len() == LAST_UNTRUSTED {
            last.pop_front();
        }
        last.push_back(line);
    }
}

/// The TLS a node's links set up connections with, built and checked, with
/// what it was built from.
pub(crate) struct PeerState {
    client: Arc<rustls::ClientConfig>,
    server: Arc<rustls::ServerConfig>,
    /// What the certificates of the links open when this is put in place
    /// are checked with again: those of the peers that dialled, and those
    /// of the peers this node dialled.
    accepts: Arc<dyn ClientCertVerifier>,
    dials: Arc<WebPkiServerVerifier>,
    /// When the node's own certificate ends, in seconds since the Unix
    /// epoch.
    not_after: u64,
    /// The earliest next update among the lists, in seconds since the
    /// Unix epoch; `None` without lists.
    next_update: Option<u64>,
    source: Source,
}

impl PeerState {
    /// Whether the certificate of the open link `link` passes the checks of
    /// this state.
    fn trusts(&self, link: &Open, naming: &Naming) -> bool {
        let Some((own, intermediates)) = link.chain.split_first() else {
            return false;
        };
        let now = UnixTime::now();
        if link.dialled {
            let Some(name) = naming.name_of(link.peer) else {
                return false;
            };
            self.dials
                .verify_server_cert(own, intermediates, &name, &[], now)
                .is_ok()
        } else {
            self.accepts
                .verify_client_cert(own, intermediates, now)
                .is_ok()
        }
    }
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
    /// Whether a list past its next update is taken.
    allow_stale: bool,
}

impl Source {
    /// Whether `other` holds the same authority, certificate, key and lists,
    /// and takes stale lists alike, wherever they came from.
    fn same(&self, other: &Source) -> bool {
        self.same_trust(other) && self.identity.same_certificates(&other.identity)
    }

    /// Whether `other` checks the peers' certificates as this one does.
    fn same_trust(&self, other: &Source) -> bool {
        self.ca == other.ca && self.crls == other.crls && self.allow_stale == other.allow_stale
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
    /// chain to `ca`, has expired or has not begun, does not allow both
    /// server and client authentication, or does not name replica `me`
    /// alone.
    pub fn new(
        me: u16,
        names: &[&str],
        ca: Vec<CertificateDer<'static>>,
        identity: TlsSettings,
    ) -> Result<PeerTls, ServerError> {
        let naming = Naming::List(group_names(me, names)?);
        let source = Source {
            ca,
            ca_file: None,
            identity,
            crls: Vec::new(),
            crls_file: None,
            allow_stale: false,
        };
        let state = build(me, &naming, source)?;
        Ok(PeerTls {
            me,
            naming,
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
        let naming = Naming::List(group_names(me, names)?);
        let source = Source {
            ca: read_roots(ca)?,
            ca_file: Some(ca.to_path_buf()),
            identity: TlsSettings::from_pem_files(cert, key)?,
            crls: Vec::new(),
            crls_file: None,
            allow_stale: false,
        };
        let state = build(me, &naming, source)?;
        Ok(PeerTls {
            me,
            naming,
            now: Slot::new(state),
        })
    }

    /// The TLS of node `me` (`0..=65,534`) in a cluster whose nodes are named
    /// `n<number>.<suffix>`, trusting authority `ca` and presenting
    /// `identity`.
    ///
    /// A certificate proves node `n` only when it chains to `ca`, is valid
    /// for `n<n>.<suffix>`, carries exactly one DNS subject alternative name
    /// of the form `n<number>.<suffix>` (case-insensitive, canonical decimal
    /// without leading zeros, `0..=65,534`), and carries no wildcard DNS name
    /// under `suffix` that could match such a name. DNS names outside `suffix`
    /// and non-node labels without wildcards under `suffix` are not counted.
    ///
    /// Fails if `me` is `65,535`, if `suffix` is not a valid DNS name (or is
    /// too long for `n65534.<suffix>`), or if peers would refuse `identity`
    /// now.
    pub fn with_suffix(
        me: u16,
        suffix: &str,
        ca: Vec<CertificateDer<'static>>,
        identity: TlsSettings,
    ) -> Result<PeerTls, ServerError> {
        let naming = Naming::Suffix(cluster_suffix(me, suffix)?);
        let source = Source {
            ca,
            ca_file: None,
            identity,
            crls: Vec::new(),
            crls_file: None,
            allow_stale: false,
        };
        let state = build(me, &naming, source)?;
        Ok(PeerTls {
            me,
            naming,
            now: Slot::new(state),
        })
    }

    /// Reads the TLS of node `me` under cluster DNS `suffix` from PEM files.
    /// See [`PeerTls::with_suffix`]. A reload of the files reads them again.
    pub fn from_pem_files_with_suffix(
        me: u16,
        suffix: &str,
        ca: impl AsRef<Path>,
        cert: impl AsRef<Path>,
        key: impl AsRef<Path>,
    ) -> Result<PeerTls, ServerError> {
        let ca = ca.as_ref();
        let naming = Naming::Suffix(cluster_suffix(me, suffix)?);
        let source = Source {
            ca: read_roots(ca)?,
            ca_file: Some(ca.to_path_buf()),
            identity: TlsSettings::from_pem_files(cert, key)?,
            crls: Vec::new(),
            crls_file: None,
            allow_stale: false,
        };
        let state = build(me, &naming, source)?;
        Ok(PeerTls {
            me,
            naming,
            now: Slot::new(state),
        })
    }

    /// Checks the certificate of every peer, both those it dials and those
    /// that dial it, against the revocation lists `crls` of the group's
    /// authority: a peer whose certificate is on one is refused at the
    /// handshake. These replace any lists given before; none, as at first,
    /// looks nothing up.
    ///
    /// With lists, a peer whose certificate's authority has none among them
    /// is refused too, since whether it was revoked cannot be told. Only a
    /// peer's own certificate is looked up, not those of the authorities
    /// that issued it. Each list must be issued by the group's authority
    /// and signed with its key, and none may be past the date it gives for
    /// its next update, unless [`Crls::allow_stale`] or
    /// [`PeerTls::allow_stale_crls`] allows it; once a list taken goes past
    /// that date, the handshakes it checks are refused unless stale lists
    /// are allowed. It fails if the lists cannot be read or fail those
    /// checks, or if the node's own certificate is on one: its peers would
    /// refuse it. Then nothing changes.
    ///
    /// The lists are put in place for this one and every clone of it,
    /// links already running included: the links open whose peer is on a
    /// list are closed.
    pub fn with_crls(self, crls: impl Into<Crls>) -> Result<PeerTls, ServerError> {
        let crls = crls.into();
        let mut source = self.now.current().source.clone();
        source.crls = crls.lists;
        source.crls_file = None;
        source.allow_stale |= crls.allow_stale;
        self.put(source)?;
        Ok(self)
    }

    /// Takes a revocation list past the date it gives for its next update,
    /// which is refused by default, as [`TlsSettings::allow_stale_crls`]
    /// says for client lists: with `allow`, such a list is taken, and the
    /// certificates on it are still refused. Put in place as
    /// [`PeerTls::with_crls`] puts lists.
    pub fn allow_stale_crls(self, allow: bool) -> Result<PeerTls, ServerError> {
        let mut source = self.now.current().source.clone();
        source.allow_stale = allow;
        self.put(source)?;
        Ok(self)
    }

    /// The same as [`PeerTls::with_crls`], with the lists read from a PEM
    /// file, which a reload of the files reads again.
    pub fn with_crls_from_pem_file(self, crls: impl AsRef<Path>) -> Result<PeerTls, ServerError> {
        let crls = crls.as_ref();
        let mut source = self.now.current().source.clone();
        source.crls = read_crls(crls)?;
        source.crls_file = Some(crls.to_path_buf());
        self.put(source)?;
        Ok(self)
    }

    /// How many open links a reload has closed because the peer's
    /// certificate no longer passes the check of what replaced the
    /// authority or the lists.
    pub fn closed_untrusted(&self) -> u64 {
        self.now.closed_untrusted.load(Ordering::Relaxed)
    }

    /// The last links closed for that, at most 16, the oldest first, each
    /// with the replica at the other end. zero-rs keeps no log, so this is
    /// for the program to log.
    pub fn last_untrusted(&self) -> Vec<String> {
        self.now
            .last_untrusted
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    /// The number of the replica this node is.
    pub fn me(&self) -> u16 {
        self.me
    }

    /// Builds `source` and puts it in place.
    fn put(&self, source: Source) -> Result<(), ServerError> {
        let state = build(self.me, &self.naming, source)?;
        self.install(Arc::new(state));
        Ok(())
    }

    /// Whether links were made with this one or a clone of it.
    pub(crate) fn is_linked(&self) -> bool {
        self.now.linked.load(Ordering::Acquire)
    }

    /// When the node's own certificate in use ends, in seconds since the
    /// Unix epoch.
    pub(crate) fn not_after(&self) -> u64 {
        self.now.current().not_after
    }

    /// The earliest next update among the lists in use, in seconds since
    /// the Unix epoch; `None` without lists.
    pub(crate) fn next_update(&self) -> Option<u64> {
        self.now.current().next_update
    }

    /// What `other` sets up connections with, to put in place of what this
    /// one does, with whether it differs in what it holds; files it was
    /// read from are taken either way. It fails if `other` is for another
    /// replica, or another group.
    pub(crate) fn taken_from(
        &self,
        other: &PeerTls,
    ) -> Result<(Arc<PeerState>, bool), ServerError> {
        if other.me != self.me || other.naming != self.naming {
            return Err(ServerError::Config(format!(
                "the links run as replica {} of a group named {:?}, and the new settings are \
                 for replica {} of a group named {:?}",
                self.me, self.naming, other.me, other.naming
            )));
        }
        let (now, new) = (self.now.current(), other.now.current());
        let changed = !now.source.same(&new.source);
        Ok((new, changed))
    }

    /// Current peer TLS state snapshot.
    pub(crate) fn snapshot(&self) -> Arc<PeerState> {
        self.now.current()
    }

    /// What reading again the files this one was read from gives relative to
    /// `base`, with the lists read from `crls` instead, if it is given, built
    /// and checked, and whether it differs in what it holds; `None` if no part
    /// was read from a file and no list file is given.
    pub(crate) fn read_again_from(
        &self,
        base: &Arc<PeerState>,
        crls: Option<&Path>,
    ) -> Result<Option<(Arc<PeerState>, bool)>, ServerError> {
        let mut source = base.source.clone();
        if let Some(crls) = crls {
            source.crls_file = Some(crls.to_path_buf());
        }
        if !source.has_files() {
            return Ok(None);
        }
        let again = source.read_again()?;
        let changed = !base.source.same(&again);
        Ok(Some((
            Arc::new(build(self.me, &self.naming, again)?),
            changed,
        )))
    }

    /// What reading again the files this one was read from gives, with the
    /// lists read from `crls` instead, if it is given, built and checked,
    /// and whether it differs in what it holds; `None` if no part was read
    /// from a file and no list file is given.
    #[allow(dead_code)]
    pub(crate) fn read_again(
        &self,
        crls: Option<&Path>,
    ) -> Result<Option<(Arc<PeerState>, bool)>, ServerError> {
        let now = self.now.current();
        self.read_again_from(&now, crls)
    }

    /// Puts `state` in place of what this one, and every clone of it, sets
    /// up connections with. If it checks the peers' certificates otherwise
    /// than what it replaces, the links open are checked again with it,
    /// and those it refuses are closed.
    pub(crate) fn install(&self, state: Arc<PeerState>) {
        let old = self.now.replace(state.clone());
        if !old.source.same_trust(&state.source) {
            self.now.sweep(&state, &self.naming);
        }
        drop(old);
    }
}

/// Validates node number `me` and cluster DNS suffix `suffix`, returning the
/// lowercased suffix.
fn cluster_suffix(me: u16, suffix: &str) -> Result<Arc<str>, ServerError> {
    if me == NO_NODE {
        return Err(ServerError::Config(
            "node number 65535 is reserved for no node".to_string(),
        ));
    }
    if suffix.is_empty() || suffix.contains('*') || suffix.starts_with('.') || suffix.ends_with('.')
    {
        return Err(ServerError::Config(format!(
            "{suffix:?} is not a valid cluster DNS suffix"
        )));
    }
    let dns = DnsName::try_from(suffix)
        .map_err(|_| ServerError::Config(format!("{suffix:?} is not a DNS name")))?
        .to_lowercase_owned();
    let lower = dns.as_ref();
    if node_server_name(NO_NODE - 1, lower).is_none() {
        return Err(ServerError::Config(format!(
            "cluster DNS suffix {suffix:?} is too long for node names"
        )));
    }
    Ok(Arc::from(lower))
}

/// Builds the canonical [`ServerName`] `n<node>.<suffix>` for `node < 65535`.
fn node_server_name(node: u16, suffix: &str) -> Option<ServerName<'static>> {
    if node == NO_NODE {
        return None;
    }
    let dns = DnsName::try_from(format!("n{node}.{suffix}")).ok()?;
    Some(ServerName::DnsName(dns))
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

/// The TLS of node `me` under `naming`, built from `source` and checked as its
/// peers will check it.
fn build(me: u16, naming: &Naming, source: Source) -> Result<PeerState, ServerError> {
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
    // The certificate's dates, with a named reason if it has ended or not
    // begun, and the key against it.
    let not_after = CertTable::new(chain.clone(), key.clone_key())
        .map_err(tls)?
        .not_after();
    let crls = Crls::new(source.crls.clone()).allow_stale(source.allow_stale);
    let next_update = check_crls(&roots, &crls).map_err(tls)?;
    let server = mutual_server_config(
        chain.clone(),
        key.clone_key(),
        roots.clone(),
        crls.clone(),
        &[ALPN],
    )
    .map_err(tls)?;
    let client = mutual_client_config(
        roots.clone(),
        crls.clone(),
        chain.clone(),
        key.clone_key(),
        &[ALPN],
    )
    .map_err(tls)?;
    let (accepts, dials) = mutual_verifiers(roots, crls).map_err(tls)?;

    // The checks the peers make of this node's certificate, made now, so
    // that a node they would refuse does not start. A peer checks the lists
    // it was given, which are the group's, so these use this node's.
    let would_refuse =
        |e: rustls::Error| ServerError::Tls(format!("the certificate would be refused: {e}"));
    let (intermediates, now) = (&chain[1..], UnixTime::now());
    let own_name = naming
        .name_of(me)
        .ok_or_else(|| ServerError::Config(format!("no name for node {me}")))?;
    accepts
        .verify_client_cert(own, intermediates, now)
        .map_err(would_refuse)?;
    dials
        .verify_server_cert(own, intermediates, &own_name, &[], now)
        .map_err(would_refuse)?;
    if naming.node_of(own) != Some(me) {
        return Err(ServerError::Tls(
            "the certificate must name this node alone without a matching wildcard".to_string(),
        ));
    }
    Ok(PeerState {
        client,
        server,
        accepts,
        dials,
        not_after,
        next_update,
        source,
    })
}

impl fmt::Debug for PeerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let now = self.now.current();
        let mut s = f.debug_struct("PeerTls");
        s.field("me", &self.me);
        match &self.naming {
            Naming::List(names) => s.field("names", names),
            Naming::Suffix(suffix) => s.field("suffix", suffix),
        };
        s.field("crls", &now.source.crls.len())
            .field("allow_stale_crls", &now.source.allow_stale)
            .field("closed_untrusted", &self.closed_untrusted())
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
/// # fn seed_from_configuration() -> zr_core::RoutingSeed { zr_core::RoutingSeed::NONE }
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
/// // The group's routing seed, kept with every node's configuration.
/// let seed = seed_from_configuration();
/// let mut group = GroupConfig::new(7, me, 3, seed);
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
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    rdma_keys: Arc<KeyTable>,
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

    /// Links for the node `tls` is for, which listens on `listener`, starting
    /// with an empty peer table populated via [`PeerLinks::peer`].
    pub fn listen(listener: TcpListener, tls: PeerTls, cfg: LinkConfig) -> io::Result<TlsLinks> {
        let max_peers = cfg.max_peers;
        let links = TcpLinks::listen(tls.me, listener, cfg)?;
        tls.now.linked.store(true, Ordering::Release);
        let secured = Arc::new(Secured::new(tls, max_peers));
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let rdma_keys = Arc::clone(&secured.keys);
        Ok(TlsLinks {
            links: links.secured(secured),
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            rdma_keys,
        })
    }

    /// Links for the replica `tls` is for, which listens on `listener`, of a
    /// group whose replicas listen at `peers`. For a group whose listeners
    /// are bound before their addresses are known, as on port 0. When `tls`
    /// uses a fixed name list ([`PeerTls::new`]), `peers` must have as many
    /// addresses as names; under a cluster suffix ([`PeerTls::with_suffix`]),
    /// `peers` may have any length containing `tls.me()`.
    pub fn new(
        listener: TcpListener,
        peers: Vec<SocketAddr>,
        tls: PeerTls,
        cfg: LinkConfig,
    ) -> io::Result<TlsLinks> {
        if let Naming::List(names) = &tls.naming
            && peers.len() != names.len()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the group has not as many addresses as names",
            ));
        }
        let max_peers = cfg.max_peers;
        let links = TcpLinks::new(tls.me, listener, peers, cfg)?;
        tls.now.linked.store(true, Ordering::Release);
        let secured = Arc::new(Secured::new(tls, max_peers));
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let rdma_keys = Arc::clone(&secured.keys);
        Ok(TlsLinks {
            links: links.secured(secured),
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            rdma_keys,
        })
    }

    /// The address this node listens at.
    pub fn local_addr(&self) -> SocketAddr {
        self.links.local_addr()
    }

    /// How many peer or said-address entries were refused because the peer
    /// table or per-source-IP way-back cap was reached.
    pub fn peers_refused(&self) -> u64 {
        self.links.peers_refused()
    }

    /// Snapshot of RDMA availability, per-peer state, setup latency guard
    /// measurements, and detailed transport counters.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub fn rdma(&self) -> RdmaStats {
        self.links.rdma()
    }

    /// Injects a custom RDMA verbs provider (such as the in-process stand-in)
    /// before [`PeerLinks::start`] is called.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn with_rdma_provider(mut self, provider: RdmaProvider) -> TlsLinks {
        self.links = self.links.with_rdma_provider(provider);
        self
    }

    /// Chosen verbs transport timer code (`4.096 µs * 2^code`), if a device was
    /// opened.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_timeout_code(&self) -> Option<u8> {
        self.links.rdma_timeout_code()
    }

    /// Whether the RDMA completion-poller thread was started.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_thread_started(&self) -> bool {
        self.links.rdma_thread_started()
    }

    /// Returns the TLS 1.3 RDMA exporter key table owned by these links.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_keys(&self) -> Arc<KeyTable> {
        Arc::clone(&self.rdma_keys)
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

    fn send_batch(&self, to: u16, messages: &[(u16, Bytes)]) -> usize {
        self.links.send_batch(to, messages)
    }

    fn set_spin(&self, spin: Duration) {
        self.links.set_spin(spin);
    }

    fn bound_failure_detection(&self, within: Duration) {
        self.links.bound_failure_detection(within);
    }

    fn set_event_sink(&self, node_id: u64, sink: Arc<dyn EventSink>) {
        self.links.set_event_sink(node_id, sink);
    }

    fn versions(&self, into: &mut [u16]) {
        self.links.versions(into);
    }

    fn version(&self, node: u16) -> u16 {
        self.links.version(node)
    }

    fn peer(&self, node: u16, address: Option<&str>) {
        self.links.peer(node, address);
    }

    fn peer_count(&self) -> usize {
        self.links.peer_count()
    }

    fn set_local_wire_caps(&self, caps: Option<zr_runtime::PeerWireCaps>) {
        self.links.set_local_wire_caps(caps);
    }

    fn peer_wire_caps(&self, node: u16) -> Option<zr_runtime::PeerWireCaps> {
        self.links.peer_wire_caps(node)
    }

    fn stop(&self) {
        self.links.stop();
    }
}

/// The security of [`TlsLinks`]: TLS as [`PeerTls`] sets it up, together with
/// its TLS 1.3 RDMA exporter key table on Linux with glibc.
struct Secured {
    tls: PeerTls,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    keys: Arc<KeyTable>,
}

impl Secured {
    fn new(tls: PeerTls, max_peers: usize) -> Self {
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let _ = max_peers;
        Self {
            tls,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            keys: KeyTable::new(max_peers),
        }
    }
}

impl LinkSecurity for Secured {
    fn dial(
        &self,
        to: u16,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<Box<dyn LinkStream>> {
        let PeerTls { me, naming, now } = &self.tls;
        let name = naming
            .name_of(to)
            .ok_or_else(|| refused("no such replica"))?;
        // What is in use now, read once for the connection.
        let state = now.read();
        let conn = rustls::ClientConnection::new(state.client.clone(), name).map_err(tls_error)?;
        let mut stream = TlsStream {
            tls: rustls::Connection::Client(conn),
            tcp,
            open: None,
        };
        stream.handshake(give_up)?;
        if stream.replica(naming)? != to {
            return Err(refused("the certificate names another replica"));
        }
        stream.say(*me, give_up)?;
        if stream.hear(give_up)? != to {
            return Err(refused("the peer says it is another replica"));
        }
        stream.register(
            now,
            naming,
            &state,
            to,
            true,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            &self.keys,
        )?;
        Ok(Box::new(stream))
    }

    fn accept(
        &self,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<(Box<dyn LinkStream>, u16)> {
        let PeerTls { me, naming, now } = &self.tls;
        // What is in use now, read once for the connection.
        let state = now.read();
        let conn = rustls::ServerConnection::new(state.server.clone()).map_err(tls_error)?;
        let mut stream = TlsStream {
            tls: rustls::Connection::Server(conn),
            tcp,
            open: None,
        };
        stream.handshake(give_up).map_err(turned_down)?;
        let peer = stream.replica(naming)?;
        if peer == *me || peer == NO_NODE {
            return Err(refused("the certificate names this node"));
        }
        if stream.hear(give_up).map_err(turned_down)? != peer {
            return Err(refused(
                "the peer says it is another replica than its certificate names",
            ));
        }
        stream.say(*me, give_up)?;
        stream.register(
            now,
            naming,
            &state,
            peer,
            false,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            &self.keys,
        )?;
        Ok((Box::new(stream), peer))
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn rdma_keys(&self) -> Option<Arc<dyn RdmaKeys>> {
        let keys = Arc::clone(&self.keys);
        Some(keys)
    }
}

/// The single leftmost label of `dns` when `dns` lies directly under `suffix`
/// (case-insensitive ASCII, ignoring one optional trailing dot).
fn label_under_suffix<'a>(dns: &'a str, suffix: &str) -> Option<&'a str> {
    let dns = dns.strip_suffix('.').unwrap_or(dns);
    let (label, rest) = dns.split_once('.')?;
    (!label.is_empty() && rest.eq_ignore_ascii_case(suffix)).then_some(label)
}

/// Parses a canonical node label `n<number>` (case-insensitive `n`, decimal
/// digits without leading zeros, `0..=65,534`).
fn parse_node_label(label: &str) -> Option<u16> {
    let digits = label.strip_prefix(['n', 'N'])?;
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return None;
    }
    let node: u16 = digits.parse().ok()?;
    (node != NO_NODE).then_some(node)
}

/// The node a certificate names under cluster DNS `suffix`: exactly one DNS
/// subject alternative name has the form `n<number>.<suffix>`, no DNS entry
/// directly under `suffix` contains a wildcard `*`, and the TLS library judges
/// the certificate valid for `n<number>.<suffix>`.
fn node_of_suffix(cert: &CertificateDer<'_>, suffix: &str) -> Option<u16> {
    let parsed = ParsedCertificate::try_from(cert).ok()?;
    let dns_names = certificate_dns_names(cert)?;
    let mut found: Option<u16> = None;
    for dns in &dns_names {
        let Some(label) = label_under_suffix(dns, suffix) else {
            continue;
        };
        if label.contains('*') {
            return None;
        }
        if let Some(node) = parse_node_label(label) {
            if found.is_some() {
                return None;
            }
            found = Some(node);
        }
    }
    let node = found?;
    let expected = node_server_name(node, suffix)?;
    verify_server_name(&parsed, &expected).ok()?;
    Some(node)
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

/// A TLS connection over a blocking TCP socket whose reads and writes time
/// out often.
///
/// Each read calls the socket at most once and returns
/// [`io::ErrorKind::WouldBlock`] if no plaintext byte became whole; each
/// write or flush calls the socket at most once and returns
/// [`io::ErrorKind::WouldBlock`] when buffered ciphertext remains, so the
/// caller's bounded loop sees a stop or a deadline promptly even against a
/// trickling or non-reading peer. Records that do not decrypt, or an alert
/// from the peer, are an error of kind [`io::ErrorKind::InvalidData`].
///
/// While it is set up, its socket is read and written through [`Setup`], so
/// that the setup ends within a poll timeout of the moment `give_up` says
/// to stop, however the peer spaces its bytes or stalls reading.
struct TlsStream {
    tls: rustls::Connection,
    tcp: TcpStream,
    /// The link as a reload sees it, once its setup has ended: dropped with
    /// the stream, which takes it off the slot's list.
    open: Option<Arc<Open>>,
}

impl TlsStream {
    /// Puts the link, whose setup has just ended with `used`, on the list
    /// a reload checks again. If what is in use was replaced while it was
    /// set up, by something that checks the peers otherwise, it is checked
    /// here with that, since the sweep of that reload may have missed it.
    fn register(
        &mut self,
        slot: &Slot,
        naming: &Naming,
        used: &Arc<PeerState>,
        peer: u16,
        dialled: bool,
        #[cfg(all(target_os = "linux", target_env = "gnu"))] keys: &KeyTable,
    ) -> io::Result<()> {
        let chain = self
            .tls
            .peer_certificates()
            .map(<[CertificateDer<'static>]>::to_vec)
            .unwrap_or_default();
        let open = Arc::new(Open {
            tcp: self.tcp.try_clone()?,
            chain,
            peer,
            dialled,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            revoked: AtomicBool::new(false),
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            rdma_key: Mutex::new(None),
        });
        slot.register(&open);
        let now = slot.current();
        if !Arc::ptr_eq(&now, used)
            && !now.source.same_trust(&used.source)
            && !now.trusts(&open, naming)
        {
            slot.close_untrusted(&open);
            return Err(refused("the certificate is no longer trusted"));
        }
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            let exported = export_tls13_secret(&self.tls);
            let mut guard = open.rdma_key.lock().unwrap_or_else(PoisonError::into_inner);
            if open.revoked.load(Ordering::Acquire) {
                drop(guard);
                return Err(refused("the certificate is no longer trusted"));
            }
            let dir = if dialled {
                Direction::Out
            } else {
                Direction::In
            };
            *guard = match exported {
                Some(secret) => keys.install(peer, dir, secret),
                None => {
                    keys.clear_current(peer, dir);
                    None
                }
            };
        }
        self.open = Some(open);
        Ok(())
    }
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
        write_all_setup(&mut self.tls, &mut io)
    }

    /// The node the peer's certificate names, once the peer has agreed to
    /// speak the links' protocol.
    fn replica(&self, naming: &Naming) -> io::Result<u16> {
        if self.tls.alpn_protocol() != Some(ALPN) {
            return Err(refused("the peer does not speak the protocol of the links"));
        }
        self.tls
            .peer_certificates()
            .and_then(|chain| chain.first())
            .and_then(|cert| naming.node_of(cert))
            .ok_or_else(|| refused("the certificate names no single node of the cluster"))
    }

    /// Says which replica this end is.
    fn say(&mut self, replica: u16, give_up: &dyn Fn() -> bool) -> io::Result<()> {
        self.tls.writer().write_all(&replica.to_le_bytes())?;
        let mut io = Setup {
            tcp: &mut self.tcp,
            give_up,
        };
        write_all_setup(&mut self.tls, &mut io)?;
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

/// Writes to `io` at most one batch of records `tls` has queued, returning
/// immediately when nothing is waiting.
fn write_once(tls: &mut rustls::Connection, io: &mut dyn Write) -> io::Result<()> {
    if !tls.wants_write() {
        return Ok(());
    }
    match tls.write_tls(io) {
        Ok(0) => Err(io::ErrorKind::WriteZero.into()),
        Ok(_) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Writes to `io` all the records `tls` has queued during setup, waiting out
/// short write timeouts until `io` says to give up.
fn write_all_setup(tls: &mut rustls::Connection, io: &mut Setup<'_>) -> io::Result<()> {
    while tls.wants_write() {
        io.in_time()?;
        match write_once(tls, io) {
            Ok(()) => {}
            Err(e) if waits(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Reads into `buf` what the peer sent over `tls`, taking records from
/// `io` when none are waiting. It reads `io` at most once and writes `io` at
/// most once: if that makes no bytes whole or buffered ciphertext remains to
/// send, it says so as a timeout does, with [`io::ErrorKind::WouldBlock`], so
/// that its caller looks at its deadline and at a stop of the links between
/// socket calls. Otherwise a peer that sent a record of up to 16 KiB a byte
/// at a time, or stopped reading during a key update, would keep its caller
/// stuck past a deadline or a stop.
fn read_through<S: Read + Write>(
    tls: &mut rustls::Connection,
    io: &mut S,
    buf: &mut [u8],
) -> io::Result<usize> {
    if !tls.is_handshaking() && tls.wants_write() {
        write_once(tls, io)?;
        if tls.wants_write() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
    }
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
            let _ = write_once(tls, io);
            return Err(tls_error(e));
        }
        // Answer what the records asked for, such as new keys.
        write_once(tls, io)?;
    }
}

/// Feeds `buf` into `tls` once any previously buffered ciphertext has been
/// drained, issuing at most one socket write per call. Once `tls.writer()`
/// accepts `n` bytes, a waiting error on the subsequent socket write still
/// returns `Ok(n)` so the caller never re-submits those plaintext bytes; the
/// caller's next write or [`flush_through`] drains the queued ciphertext.
fn write_through(
    tls: &mut rustls::Connection,
    io: &mut dyn Write,
    buf: &[u8],
) -> io::Result<usize> {
    if tls.wants_write() {
        write_once(tls, io)?;
        return Err(io::ErrorKind::WouldBlock.into());
    }
    let n = tls.writer().write(buf)?;
    match write_once(tls, io) {
        Ok(()) => Ok(n),
        Err(e) if waits(&e) => Ok(n),
        Err(e) => Err(e),
    }
}

/// Drains queued TLS ciphertext with at most one socket write, returning
/// [`io::ErrorKind::WouldBlock`] if more ciphertext remains so the caller can
/// check stop and deadline flags before retrying.
fn flush_through(tls: &mut rustls::Connection, io: &mut dyn Write) -> io::Result<()> {
    tls.writer().flush()?;
    if tls.wants_write() {
        write_once(tls, io)?;
        if tls.wants_write() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
    }
    io.flush()
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        read_through(&mut self.tls, &mut self.tcp, buf)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_through(&mut self.tls, &mut self.tcp, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        flush_through(&mut self.tls, &mut self.tcp)
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl Drop for TlsStream {
    fn drop(&mut self) {
        if let Some(open) = self.open.take() {
            open.revoke_rdma_key();
        }
    }
}

impl LinkStream for TlsStream {
    fn wants_write(&self) -> bool {
        self.tls.wants_write()
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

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
        let taker = Secured::new(tls1.clone(), 4);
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
        let mut stream = Secured::new(tls0.clone(), 4)
            .dial(1, tcp, &|| false)
            .unwrap();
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
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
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

    #[test]
    fn suffix_certificate_rule_accepts_one_canonical_node_name_and_refuses_wildcards_and_duplicates()
     {
        let issue = |names: &[&str]| {
            let key = rcgen::KeyPair::generate().unwrap();
            let list: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
            let params = rcgen::CertificateParams::new(list).unwrap();
            params.self_signed(&key).unwrap().der().clone()
        };
        let suffix = "zr.example.test";

        assert_eq!(
            node_of_suffix(&issue(&["n0.zr.example.test"]), suffix),
            Some(0)
        );
        assert_eq!(
            node_of_suffix(&issue(&["N42.ZR.EXAMPLE.TEST"]), suffix),
            Some(42)
        );
        assert_eq!(
            node_of_suffix(&issue(&["n65534.zr.example.test"]), suffix),
            Some(65534)
        );
        // Names outside the suffix and non-node labels without wildcards do not count.
        assert_eq!(
            node_of_suffix(
                &issue(&[
                    "n7.zr.example.test",
                    "api.zr.example.test",
                    "other.example.net",
                    "*.other.example.net",
                    "sub.n8.zr.example.test",
                ]),
                suffix,
            ),
            Some(7)
        );

        // Refused: two node names, duplicate, wildcards under suffix, reserved 65535,
        // leading zeros, non-node only, empty.
        for bad in [
            &[][..],
            &["api.zr.example.test"],
            &["n0.other.example.test"],
            &["n0.zr.example.test", "n1.zr.example.test"],
            &["n0.zr.example.test", "N1.ZR.EXAMPLE.TEST"],
            &["n0.zr.example.test", "n0.zr.example.test"],
            &["*.zr.example.test"],
            &["n0.zr.example.test", "*.zr.example.test"],
            &["n0.zr.example.test", "n*.zr.example.test"],
            &["*0.zr.example.test"],
            &["n65535.zr.example.test"],
            &["n65536.zr.example.test"],
            &["n00.zr.example.test"],
            &["n01.zr.example.test"],
            &["n.zr.example.test"],
            &["10.0.0.1"],
        ] {
            assert_eq!(
                node_of_suffix(&issue(bad), suffix),
                None,
                "expected refusal for {bad:?}"
            );
        }

        // Suffix validation refuses reserved node 65535, wildcards, dots, IPs, and empty.
        assert!(cluster_suffix(NO_NODE, suffix).is_err());
        for bad_suffix in [
            "",
            "*.example.test",
            ".example.test",
            "example.test.",
            "127.0.0.1",
        ] {
            assert!(
                cluster_suffix(0, bad_suffix).is_err(),
                "expected suffix refusal for {bad_suffix:?}"
            );
        }
        let too_long = format!(
            "{}.test",
            "a".repeat(60) + "." + &"b".repeat(60) + "." + &"c".repeat(60) + "." + &"d".repeat(60)
        );
        assert!(cluster_suffix(0, &too_long).is_err());
    }

    #[test]
    fn write_through_and_flush_through_write_socket_at_most_once_per_call() {
        let (ca, [id0, id1], _crl) = group();
        let tls0 = PeerTls::new(0, &NAMES, ca.clone(), id0).unwrap();
        let tls1 = PeerTls::new(1, &NAMES, ca, id1).unwrap();
        let name1 = ServerName::try_from(NAMES[1]).unwrap().to_owned();
        let mut client = rustls::Connection::Client(
            rustls::ClientConnection::new(tls0.now.current().client.clone(), name1).unwrap(),
        );
        let mut server = rustls::Connection::Server(
            rustls::ServerConnection::new(tls1.now.current().server.clone()).unwrap(),
        );

        let transfer = |from: &mut rustls::Connection, to: &mut rustls::Connection| {
            let mut wire = Vec::new();
            while from.wants_write() {
                from.write_tls(&mut wire).unwrap();
            }
            let mut slice = wire.as_slice();
            while !slice.is_empty() {
                let n = to.read_tls(&mut slice).unwrap();
                if n == 0 {
                    break;
                }
            }
            to.process_new_packets().unwrap();
        };
        while client.is_handshaking() || server.is_handshaking() {
            transfer(&mut client, &mut server);
            transfer(&mut server, &mut client);
        }
        transfer(&mut client, &mut server);
        transfer(&mut server, &mut client);

        struct SlowSink {
            bytes: Vec<u8>,
            calls: usize,
            block_next: bool,
        }
        impl Write for SlowSink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.block_next {
                    self.block_next = false;
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                self.block_next = true;
                let take = buf.len().min(17);
                self.bytes.extend_from_slice(&buf[..take]);
                Ok(take)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let payload: Vec<u8> = (0..4096usize)
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        let mut sink = SlowSink {
            bytes: Vec::new(),
            calls: 0,
            block_next: true,
        };

        let mut sent = 0;
        while sent < payload.len() {
            let before = sink.calls;
            match write_through(&mut client, &mut sink, &payload[sent..]) {
                Ok(n) => {
                    assert!(n > 0);
                    assert!(sink.calls - before <= 1);
                    sent += n;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert_eq!(sink.calls - before, 1);
                }
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }
        assert!(client.wants_write());
        let before = sink.calls;
        let blocked = write_through(&mut client, &mut sink, b"extra");
        assert_eq!(
            blocked.err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        assert_eq!(sink.calls - before, 1);

        loop {
            let before = sink.calls;
            match flush_through(&mut client, &mut sink) {
                Ok(()) => {
                    assert!(sink.calls - before <= 1);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert_eq!(sink.calls - before, 1);
                }
                Err(e) => panic!("unexpected flush error: {e}"),
            }
        }
        assert!(!client.wants_write());

        let mut slice = sink.bytes.as_slice();
        let mut decrypted = Vec::new();
        let mut chunk = [0u8; 512];
        while !slice.is_empty() {
            let n = server.read_tls(&mut slice).unwrap();
            assert!(n > 0);
            server.process_new_packets().unwrap();
            loop {
                match server.reader().read(&mut chunk) {
                    Ok(0) => break,
                    Ok(k) => decrypted.extend_from_slice(&chunk[..k]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("unexpected read error: {e}"),
                }
            }
        }
        assert_eq!(decrypted, payload);

        // Even when draining queued ciphertext finishes in a single socket write,
        // write_through must still issue only that one write and return WouldBlock
        // before accepting new plaintext on the next call.
        struct DrainOnceSink {
            bytes: Vec<u8>,
            calls: usize,
            block_first: bool,
        }
        impl Write for DrainOnceSink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.calls += 1;
                if self.block_first {
                    self.block_first = false;
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                self.bytes.extend_from_slice(buf);
                Ok(buf.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut drain_sink = DrainOnceSink {
            bytes: Vec::new(),
            calls: 0,
            block_first: true,
        };
        assert_eq!(
            write_through(&mut client, &mut drain_sink, b"first").unwrap(),
            5
        );
        assert_eq!(drain_sink.calls, 1);
        assert!(client.wants_write());
        let drained = write_through(&mut client, &mut drain_sink, b"second");
        assert_eq!(
            drained.err().map(|e| e.kind()),
            Some(io::ErrorKind::WouldBlock)
        );
        assert_eq!(drain_sink.calls, 2);
        assert!(!client.wants_write());
        assert_eq!(
            write_through(&mut client, &mut drain_sink, b"second").unwrap(),
            6
        );
        assert_eq!(drain_sink.calls, 3);
        assert!(!client.wants_write());

        let mut slice = drain_sink.bytes.as_slice();
        let mut tail = Vec::new();
        while !slice.is_empty() {
            let n = server.read_tls(&mut slice).unwrap();
            assert!(n > 0);
            server.process_new_packets().unwrap();
            loop {
                match server.reader().read(&mut chunk) {
                    Ok(0) => break,
                    Ok(k) => tail.extend_from_slice(&chunk[..k]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("unexpected read error: {e}"),
                }
            }
        }
        assert_eq!(tail, b"firstsecond");
    }
}
