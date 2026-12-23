//! Partition-affine native client ([`AffineClient`]) and its bounded pipeline
//! ([`AffinePipeline`]).
//!
//! [`AffineClient`] keeps one ordinary connection to a server and, when the
//! server advertises `CAP_AFFINE` (enabled by `attach_to_partitions` on the
//! server) together with a partition count, lazily opens one attached
//! connection for each partition a key maps to. Requests for that partition
//! then run directly on the partition's serving thread with zero cross-thread
//! hand-offs.
//!
//! Against a server that does not advertise `CAP_AFFINE`, [`AffineClient`]
//! routes every call over its single ordinary connection and opens no extra
//! sockets. Requests larger than an attached connection's limits (such as
//! frames over 64 KiB), blob operations, and requests for partitions whose
//! `ATTACH` was refused all travel transparently over the ordinary connection.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(feature = "tls")]
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_core::{
    BlobRef, IdemKey, Incarnation, Lsn, Mark, PartitionId, Partitioner, Position, Promise,
    RefusalCode, RoutingHash,
};
use zr_gateway::{After, Kind, Message, Outbound, Reply, RequestId};
use zr_wire::{ClientConfig, FrameLimits};

use crate::inbox::Inbox;
#[cfg(feature = "tls")]
use crate::tls;
use crate::{
    BatchCmd, Client, ClientError, ClientEvent, DEFAULT_KEEPALIVE, DEFAULT_MAX_QUEUED,
    DEFAULT_MAX_QUEUED_BYTES, DEFAULT_MAX_READ_AHEAD, DEFAULT_PONG_WAIT, HELLO_WAIT, PromisedReply,
    answers, cluster_mismatch_error, left_until, nonzero, receive_first, timed_out,
};

/// Initial cooldown after a partition refuses `ATTACH`, before asking again.
pub const DEFAULT_ATTACH_BACKOFF: Duration = Duration::from_secs(1);

/// Maximum cooldown after repeated refused `ATTACH` attempts for a partition.
pub const MAX_ATTACH_BACKOFF: Duration = Duration::from_secs(30);

/// Upper bound on per-partition slots tracked by one [`AffineClient`], keeping
/// client memory bounded even if a peer advertises a very large partition count.
const MAX_AFFINE_SLOTS: usize = 4096;

/// Optional caller-supplied key transformation matching server-side key
/// rewriting checks (for example tenant prefixing).
type KeyRewrite = Box<dyn Fn(&[u8]) -> Vec<u8> + Send>;

/// Identifies one underlying connection owned by [`AffineClient`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
enum ConnKey {
    Ordinary,
    Partition(PartitionId),
}

/// How [`AffineClient`] dials additional connections to the same server.
enum DialTarget {
    Plain(SocketAddr),
    #[cfg(feature = "tls")]
    Tls {
        addr: SocketAddr,
        name: rustls::pki_types::ServerName<'static>,
        settings: Arc<tls::Settings>,
    },
}

impl DialTarget {
    fn addr(&self) -> SocketAddr {
        match self {
            DialTarget::Plain(addr) => *addr,
            #[cfg(feature = "tls")]
            DialTarget::Tls { addr, .. } => *addr,
        }
    }
}

/// State of one partition's lazy attachment slot.
enum Slot {
    /// An open connection that attached to this partition.
    Attached(Box<Client>),
    /// A previous attach attempt was refused or closed before `ATTACHED`;
    /// avoid retrying until `until`, doubling `backoff` up to the configured
    /// maximum.
    BackedOff { until: Instant, backoff: Duration },
}

/// Client settings mirrored onto the ordinary connection and every lazily
/// created partition connection.
struct Settings {
    config: ClientConfig,
    connect_timeout: Option<Duration>,
    attach_backoff: Duration,
    max_attach_backoff: Duration,
    autoflush: bool,
    credential: Bytes,
    read_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    keepalive: Option<Duration>,
    pong_wait: Option<Duration>,
    max_queued: usize,
    max_queued_bytes: usize,
    max_read_ahead: usize,
    reconnect: Option<Duration>,
}

impl Settings {
    fn new(config: ClientConfig, connect_timeout: Option<Duration>) -> Settings {
        Settings {
            config,
            connect_timeout,
            attach_backoff: DEFAULT_ATTACH_BACKOFF,
            max_attach_backoff: MAX_ATTACH_BACKOFF,
            autoflush: true,
            credential: Bytes::new(),
            read_timeout: None,
            write_timeout: None,
            keepalive: Some(DEFAULT_KEEPALIVE),
            pong_wait: Some(DEFAULT_PONG_WAIT),
            max_queued: DEFAULT_MAX_QUEUED,
            max_queued_bytes: DEFAULT_MAX_QUEUED_BYTES,
            max_read_ahead: DEFAULT_MAX_READ_AHEAD,
            reconnect: None,
        }
    }
}

/// A single-threaded native client that routes each key over a connection
/// attached to that key's partition.
///
/// `AffineClient` opens one ordinary connection up front, reads the server's
/// hello to learn whether partition attachment (`CAP_AFFINE`) is supported and
/// how keys map to partitions, and then lazily opens and attaches one
/// connection per partition on first use (or eagerly via
/// [`warm`](AffineClient::warm)).
///
/// When the server does not advertise `CAP_AFFINE`, every call runs over the
/// single ordinary connection with no extra sockets opened. Requests that do
/// not fit an attached connection's limits (for example frames larger than
/// 64 KiB), blob operations (`store_blob`, `load_blob`), and requests for
/// partitions whose `ATTACH` was refused all route transparently over the
/// ordinary connection.
///
/// Like [`Client`], an `AffineClient` is used by one thread at a time and
/// spawns no background threads. Call [`keep_alive`](AffineClient::keep_alive)
/// periodically if the client stays idle; any attached connection closed by the
/// server for idleness is forgotten and lazily recreated and re-attached on its
/// next use.
pub struct AffineClient {
    target: DialTarget,
    settings: Settings,
    ordinary: Client,
    pinned_cluster: Option<u64>,
    affine: bool,
    partitioner: Option<Partitioner>,
    key_rewrite: Option<KeyRewrite>,
    slots: BTreeMap<PartitionId, Slot>,
    next_request: RequestId,
    last_request: RequestId,
    misrouted: u64,
    sub_conns: HashMap<RequestId, ConnKey>,
    pending_subs: HashMap<RequestId, ConnKey>,
    ending_subs: HashMap<RequestId, ConnKey>,
    in_flight: HashMap<ConnKey, usize>,
    send_order: VecDeque<ConnKey>,
    recv_cursor: usize,
    /// Replies and pushes an [`AffinePipeline`] read while it waited for
    /// room, kept for `recv`. Its limits are the client's
    /// `set_max_queued` and `set_max_queued_bytes`.
    stashed: Inbox,
    recv_poll_waits: usize,
    recv_poll_timeouts: usize,
}

impl fmt::Debug for AffineClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AffineClient")
            .field("peer", &self.target.addr())
            .field("is_affine", &self.affine)
            .field("partitions", &self.partitions())
            .field("attached", &self.attached_count())
            .field("misrouted", &self.misrouted)
            .field("last_request", &self.last_request)
            .field("waiting", &self.waiting())
            .field("unsent", &self.unsent())
            .finish_non_exhaustive()
    }
}

impl AffineClient {
    /// Connects to a server over plain TCP and negotiates the native protocol
    /// hello on the ordinary connection.
    ///
    /// Partition connections are opened lazily on first use, or up front with
    /// [`warm`](AffineClient::warm).
    pub fn connect(addr: impl ToSocketAddrs) -> io::Result<AffineClient> {
        AffineClient::connect_with(addr, ClientConfig::default())
    }

    /// Connects to a server over plain TCP with explicit [`ClientConfig`].
    pub fn connect_with(
        addr: impl ToSocketAddrs,
        config: ClientConfig,
    ) -> io::Result<AffineClient> {
        let stream = TcpStream::connect(addr)?;
        let peer = stream.peer_addr()?;
        let ordinary = Client::plain(stream, config.clone(), HELLO_WAIT)?;
        Ok(AffineClient::from_ordinary(
            DialTarget::Plain(peer),
            Settings::new(config, None),
            ordinary,
        ))
    }

    /// Connects to a server over plain TCP, giving up with
    /// [`io::ErrorKind::TimedOut`] if connecting and the hello together take
    /// longer than `timeout`.
    pub fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<AffineClient> {
        AffineClient::connect_timeout_with(addr, ClientConfig::default(), timeout)
    }

    /// Connects to a server over plain TCP with explicit [`ClientConfig`] and
    /// connect timeout.
    pub fn connect_timeout_with(
        addr: &SocketAddr,
        config: ClientConfig,
        timeout: Duration,
    ) -> io::Result<AffineClient> {
        let deadline = Instant::now().checked_add(timeout);
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        let peer = stream.peer_addr().unwrap_or(*addr);
        let hello_wait = deadline.map_or(timeout, left_until);
        let ordinary = Client::plain(stream, config.clone(), hello_wait)?;
        Ok(AffineClient::from_ordinary(
            DialTarget::Plain(peer),
            Settings::new(config, Some(timeout)),
            ordinary,
        ))
    }

    /// Connects to a server over TLS (`ALPN zr1`) and negotiates the native
    /// protocol hello on the ordinary connection.
    ///
    /// Every lazily opened partition connection verifies the server
    /// certificate against `server_name` and `roots` with the same TLS
    /// settings.
    #[cfg(feature = "tls")]
    pub fn connect_tls(
        addr: impl ToSocketAddrs,
        server_name: &str,
        roots: rustls::RootCertStore,
    ) -> io::Result<AffineClient> {
        AffineClient::connect_tls_with(addr, server_name, roots, ClientConfig::default())
    }

    /// Connects to a server over TLS (`ALPN zr1`) with explicit
    /// [`ClientConfig`].
    #[cfg(feature = "tls")]
    pub fn connect_tls_with(
        addr: impl ToSocketAddrs,
        server_name: &str,
        roots: rustls::RootCertStore,
        config: ClientConfig,
    ) -> io::Result<AffineClient> {
        let name = tls::server_name(server_name)?;
        let settings = tls::settings(roots, zr_wire::ALPN)?;
        let stream = TcpStream::connect(addr)?;
        let peer = stream.peer_addr()?;
        let ordinary = Client::over_tls(
            stream,
            name.clone(),
            Arc::clone(&settings),
            config.clone(),
            None,
        )?;
        Ok(AffineClient::from_ordinary(
            DialTarget::Tls {
                addr: peer,
                name,
                settings,
            },
            Settings::new(config, None),
            ordinary,
        ))
    }

    /// Connects to a server over TLS (`ALPN zr1`), giving up with
    /// [`io::ErrorKind::TimedOut`] if connecting, the TLS handshake, and the
    /// hello together take longer than `timeout`.
    #[cfg(feature = "tls")]
    pub fn connect_tls_timeout(
        addr: &SocketAddr,
        server_name: &str,
        roots: rustls::RootCertStore,
        timeout: Duration,
    ) -> io::Result<AffineClient> {
        AffineClient::connect_tls_timeout_with(
            addr,
            server_name,
            roots,
            ClientConfig::default(),
            timeout,
        )
    }

    /// Connects to a server over TLS (`ALPN zr1`) with explicit
    /// [`ClientConfig`] and connect timeout.
    #[cfg(feature = "tls")]
    pub fn connect_tls_timeout_with(
        addr: &SocketAddr,
        server_name: &str,
        roots: rustls::RootCertStore,
        config: ClientConfig,
        timeout: Duration,
    ) -> io::Result<AffineClient> {
        let name = tls::server_name(server_name)?;
        let settings = tls::settings(roots, zr_wire::ALPN)?;
        let deadline = Instant::now().checked_add(timeout);
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        let peer = stream.peer_addr().unwrap_or(*addr);
        let ordinary = Client::over_tls(
            stream,
            name.clone(),
            Arc::clone(&settings),
            config.clone(),
            deadline,
        )?;
        Ok(AffineClient::from_ordinary(
            DialTarget::Tls {
                addr: peer,
                name,
                settings,
            },
            Settings::new(config, Some(timeout)),
            ordinary,
        ))
    }

    /// Builds an `AffineClient` from its already-established ordinary
    /// connection, deriving routing metadata from the server's hello.
    fn from_ordinary(target: DialTarget, settings: Settings, ordinary: Client) -> AffineClient {
        let pinned_cluster = ordinary.cluster_id();
        let partitioner = derive_partitioner(&ordinary);
        let affine = ordinary.supports_affine() && partitioner.is_some();
        let next_request = ordinary.next_request().max(1);
        let mut stashed = Inbox::new(settings.max_queued);
        stashed.set_max_bytes(settings.max_queued_bytes);
        AffineClient {
            target,
            settings,
            ordinary,
            pinned_cluster,
            affine,
            partitioner,
            key_rewrite: None,
            slots: BTreeMap::new(),
            next_request,
            last_request: 0,
            misrouted: 0,
            sub_conns: HashMap::new(),
            pending_subs: HashMap::new(),
            ending_subs: HashMap::new(),
            in_flight: HashMap::new(),
            send_order: VecDeque::new(),
            recv_cursor: 0,
            stashed,
            recv_poll_waits: 0,
            recv_poll_timeouts: 0,
        }
    }

    #[doc(hidden)]
    pub fn recv_poll_waits(&self) -> usize {
        self.recv_poll_waits
    }

    #[doc(hidden)]
    pub fn recv_poll_timeouts(&self) -> usize {
        self.recv_poll_timeouts
    }

    /// Whether the server advertised `CAP_AFFINE` and a partition count, so
    /// partition-attached connections are in use.
    pub fn is_affine(&self) -> bool {
        self.affine
    }

    /// The non-zero fleet `cluster_id` pinned on this client from the server's
    /// hello or [`AffineClient::with_cluster`], if any.
    pub fn cluster_id(&self) -> Option<u64> {
        self.pinned_cluster
    }

    /// Verifies that the connected server advertised `cluster_id` in its hello
    /// and pins that fleet identity across all lazily opened partition
    /// connections and reconnects.
    ///
    /// Fails with [`io::ErrorKind::InvalidInput`] if `cluster_id == 0`, or
    /// [`io::ErrorKind::PermissionDenied`] if the server's hello advertised a
    /// different `cluster_id` (or none).
    pub fn with_cluster(mut self, cluster_id: u64) -> io::Result<AffineClient> {
        self.ordinary = self.ordinary.with_cluster(cluster_id)?;
        self.pinned_cluster = Some(cluster_id);
        Ok(self)
    }

    /// The number of partitions announced by the server's hello, if any.
    pub fn partitions(&self) -> Option<u32> {
        self.partitioner.map(|p| p.partitions())
    }

    /// The [`Partitioner`] derived from the server's hello (partition count,
    /// routing hash, and partition rule), if the server announced partitions.
    pub fn partitioner(&self) -> Option<Partitioner> {
        self.partitioner
    }

    /// Returns the partition that `key` maps to under the server's routing
    /// settings (after applying any configured key rewrite), or `None` if the
    /// server did not announce a partition count.
    pub fn partition_of(&self, key: &[u8]) -> Option<PartitionId> {
        let partitioner = self.partitioner?;
        match &self.key_rewrite {
            Some(rewrite) => {
                let rewritten = rewrite(key);
                Some(partitioner.partition_of(&rewritten))
            }
            None => Some(partitioner.partition_of(key)),
        }
    }

    /// Number of currently open attached partition connections.
    pub fn attached_count(&self) -> usize {
        self.slots
            .values()
            .filter(|slot| matches!(slot, Slot::Attached(c) if c.attached_partition().is_some()))
            .count()
    }

    /// Whether an open connection is currently attached to `partition`.
    pub fn is_attached(&self, partition: PartitionId) -> bool {
        matches!(
            self.slots.get(&partition),
            Some(Slot::Attached(c)) if c.attached_partition() == Some(partition)
        )
    }

    /// Number of replies received on an attached connection whose position
    /// named a different partition than the connection's attached partition.
    ///
    /// A sustained non-zero count indicates that keys are being rewritten on
    /// the server (configure [`set_key_rewrite`](AffineClient::set_key_rewrite))
    /// or that a seeded server listener does not have `tell_routing` enabled.
    pub fn misrouted(&self) -> u64 {
        self.misrouted
    }

    /// The protocol version negotiated with the server.
    pub fn version(&self) -> u8 {
        self.ordinary.version()
    }

    /// The address of the server.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.target.addr())
    }

    /// Total `(items, bytes)` currently queued across `stashed`, the ordinary
    /// connection, and all open attached partition connections.
    fn total_queued(&self) -> (usize, usize) {
        let (mut items, mut bytes) = (self.stashed.len(), self.stashed.bytes());
        let (oi, ob) = self.ordinary.queued_totals();
        items = items.saturating_add(oi);
        bytes = bytes.saturating_add(ob);
        for slot in self.slots.values() {
            if let Slot::Attached(conn) = slot {
                let (ci, cb) = conn.queued_totals();
                items = items.saturating_add(ci);
                bytes = bytes.saturating_add(cb);
            }
        }
        (items, bytes)
    }

    /// Total `(items, bytes)` queued everywhere except `exclude`.
    fn extra_for(&self, exclude: ConnKey) -> (usize, usize) {
        let (mut items, mut bytes) = self.total_queued();
        if let Some(conn) = self.conn_ref(exclude) {
            let (ci, cb) = conn.queued_totals();
            items = items.saturating_sub(ci);
            bytes = bytes.saturating_sub(cb);
        }
        (items, bytes)
    }

    /// How many replies and pushes have arrived across all open connections
    /// and wait for [`recv`](AffineClient::recv).
    pub fn waiting(&self) -> usize {
        self.total_queued().0
    }

    /// How many bytes of requests are queued and have not been sent yet across
    /// all open connections.
    pub fn unsent(&self) -> usize {
        let mut total = self.ordinary.unsent();
        for slot in self.slots.values() {
            if let Slot::Attached(conn) = slot {
                total += conn.unsent();
            }
        }
        total
    }

    /// The request id assigned most recently, or `0` if none has been sent.
    pub fn last_request(&self) -> RequestId {
        self.last_request
    }

    /// Whether both sides negotiated promise framing (`CAP_PROMISE`).
    pub fn supports_promises(&self) -> bool {
        self.ordinary.supports_promises()
    }

    /// Number of `Replicated` answers waiting for durability confirmation
    /// across all open connections.
    pub fn kept_answers(&self) -> usize {
        let mut total = self.ordinary.kept_answers();
        for slot in self.slots.values() {
            if let Slot::Attached(conn) = slot {
                total += conn.kept_answers();
            }
        }
        total
    }

    /// Returns the next pending [`ClientEvent`] across all open connections,
    /// if any.
    pub fn poll_event(&mut self) -> Option<ClientEvent> {
        if let Some(event) = self.ordinary.poll_event() {
            return Some(event);
        }
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot
                && let Some(event) = conn.poll_event()
            {
                return Some(event);
            }
        }
        None
    }

    /// Drains and returns all pending [`ClientEvent`] notices across all open
    /// connections.
    pub fn take_events(&mut self) -> Vec<ClientEvent> {
        let mut events = self.ordinary.take_events();
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                events.extend(conn.take_events());
            }
        }
        events
    }

    /// Installs a client-side key transform used when computing the owning
    /// partition for a request key, matching server-side key rewrites such as
    /// tenancy prefixes.
    pub fn set_key_rewrite(&mut self, rewrite: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) {
        self.key_rewrite = Some(Box::new(rewrite));
    }

    /// Clears any key transform installed by
    /// [`set_key_rewrite`](AffineClient::set_key_rewrite).
    pub fn clear_key_rewrite(&mut self) {
        self.key_rewrite = None;
    }

    /// Sets the timeout used when dialing new partition connections (or
    /// refreshing an idle-closed ordinary connection). `None` uses
    /// [`HELLO_WAIT`]. Zero is not allowed.
    pub fn set_connect_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.settings.connect_timeout = nonzero(timeout)?;
        Ok(())
    }

    /// Sets the initial and maximum backoff after a partition refuses `ATTACH`
    /// or closes before answering `ATTACHED`. Defaults are
    /// [`DEFAULT_ATTACH_BACKOFF`] (1 s) and [`MAX_ATTACH_BACKOFF`] (30 s).
    ///
    /// Returns [`io::ErrorKind::InvalidInput`] if either duration is zero or if
    /// `initial > max`.
    pub fn set_attach_backoff(&mut self, initial: Duration, max: Duration) -> io::Result<()> {
        if initial.is_zero() || max.is_zero() || initial > max {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "attach backoff durations must be non-zero with initial <= max",
            ));
        }
        self.settings.attach_backoff = initial;
        self.settings.max_attach_backoff = max;
        let now = Instant::now();
        for slot in self.slots.values_mut() {
            if let Slot::BackedOff { until, backoff } = slot {
                *backoff = (*backoff).min(max);
                if let Some(cap) = now.checked_add(*backoff)
                    && *until > cap
                {
                    *until = cap;
                }
            }
        }
        Ok(())
    }

    /// Chooses whether requests are flushed immediately on send or buffered
    /// until [`flush`](AffineClient::flush) or a wait.
    pub fn set_autoflush(&mut self, on: bool) {
        self.settings.autoflush = on;
        self.ordinary.set_autoflush(on);
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_autoflush(on);
            }
        }
    }

    /// Sets the credential stamped on messages and blob requests across the
    /// ordinary connection and all attached partition connections.
    pub fn set_credential(&mut self, credential: impl Into<Bytes>) {
        let cred = credential.into();
        self.settings.credential = cred.clone();
        self.ordinary.set_credential(cred.clone());
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_credential(cred.clone());
            }
        }
    }

    /// Sets the read timeout across the ordinary connection and all attached
    /// partition connections. Zero is not allowed.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        let timeout = nonzero(timeout)?;
        self.ordinary.set_read_timeout(timeout)?;
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_read_timeout(timeout)?;
            }
        }
        self.settings.read_timeout = timeout;
        Ok(())
    }

    /// Sets the write timeout across the ordinary connection and all attached
    /// partition connections. Zero is not allowed.
    pub fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        let timeout = nonzero(timeout)?;
        self.ordinary.set_write_timeout(timeout)?;
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_write_timeout(timeout)?;
            }
        }
        self.settings.write_timeout = timeout;
        Ok(())
    }

    /// Sets the keepalive ping interval across all connections. Zero is not
    /// allowed.
    pub fn set_keepalive(&mut self, interval: Option<Duration>) -> io::Result<()> {
        let interval = nonzero(interval)?;
        self.ordinary.set_keepalive(interval)?;
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_keepalive(interval)?;
            }
        }
        self.settings.keepalive = interval;
        Ok(())
    }

    /// Sets how long each connection waits after a ping falls due before
    /// treating the server as gone. Zero is not allowed.
    pub fn set_pong_wait(&mut self, wait: Option<Duration>) -> io::Result<()> {
        let wait = nonzero(wait)?;
        self.ordinary.set_pong_wait(wait)?;
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_pong_wait(wait)?;
            }
        }
        self.settings.pong_wait = wait;
        Ok(())
    }

    /// Sets the maximum number of replies and pushes queued across the entire
    /// client (the ordinary connection, all attached partition connections,
    /// and any [`AffinePipeline`] buffer combined).
    ///
    /// When the global count reaches this limit, decoding stops and leaves any
    /// remaining unread bytes buffered on their sockets, and sends that must
    /// wait fail with [`io::ErrorKind::WouldBlock`] until the caller receives.
    /// When the global queue is empty, at least one item is always decoded so
    /// a single oversized frame never deadlocks.
    pub fn set_max_queued(&mut self, max: usize) {
        self.settings.max_queued = max;
        self.stashed.set_max(max);
        self.ordinary.set_max_queued(max);
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_max_queued(max);
            }
        }
    }

    /// Sets the maximum bytes of replies and pushes queued across the entire
    /// client (the ordinary connection, all attached partition connections,
    /// and any [`AffinePipeline`] buffer combined).
    ///
    /// Once queued bytes reach this limit (with at least one item queued),
    /// decoding stops until the caller receives, leaving unread bytes buffered
    /// safely on their sockets.
    pub fn set_max_queued_bytes(&mut self, max: usize) {
        self.settings.max_queued_bytes = max;
        self.stashed.set_max_bytes(max);
        self.ordinary.set_max_queued_bytes(max);
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_max_queued_bytes(max);
            }
        }
    }

    /// Sets how many bytes each connection may read ahead of the caller.
    pub fn set_max_read_ahead(&mut self, max: usize) {
        self.settings.max_read_ahead = max;
        self.ordinary.set_max_read_ahead(max);
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_max_read_ahead(max);
            }
        }
    }

    /// Enables or disables automatic reconnecting across the ordinary
    /// connection and every attached partition connection.
    ///
    /// When enabled before the first request, any lost attached connection
    /// dials again, exchanges `HELLO`, sends `ATTACH` and waits for `ATTACHED`
    /// before re-sending safe requests or resuming subscriptions. Turning it on
    /// after the first request fails with [`io::ErrorKind::InvalidInput`].
    pub fn set_reconnect(&mut self, within: Option<Duration>) -> io::Result<()> {
        let within = nonzero(within)?;
        if within.is_some() && self.last_request != 0 && self.settings.reconnect.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "connecting again is turned on before the first request is queued",
            ));
        }
        self.ordinary.set_reconnect(within)?;
        for slot in self.slots.values_mut() {
            if let Slot::Attached(conn) = slot {
                conn.set_reconnect(within)?;
            }
        }
        self.settings.reconnect = within;
        Ok(())
    }

    /// Eagerly opens and attaches one connection for every partition announced
    /// by the server (up to the internal slot cap), returning how many
    /// partitions are attached afterwards.
    ///
    /// Does nothing and returns `Ok(0)` when the server does not advertise
    /// `CAP_AFFINE`. Partitions that refuse `ATTACH` enter backoff without
    /// failing `warm`.
    pub fn warm(&mut self) -> io::Result<usize> {
        if !self.affine {
            return Ok(0);
        }
        let Some(partitions) = self.partitions() else {
            return Ok(0);
        };
        let count = partitions.min(MAX_AFFINE_SLOTS as u32);
        for partition in 0..count {
            let _ = self.ensure_attached(partition);
        }
        Ok(self.attached_count())
    }

    /// Keeps all open connections alive and detects closed connections without
    /// blocking for a reply.
    ///
    /// Any attached connection that the server closed for idleness (when
    /// reconnect is not enabled) is forgotten so that it is lazily recreated
    /// and re-attached on its next use. Returns whether at least one keepalive
    /// ping was sent.
    pub fn keep_alive(&mut self) -> io::Result<bool> {
        let mut pinged = false;
        let ord_extra = self.extra_for(ConnKey::Ordinary);
        match self.ordinary.keep_alive_with(Some(ord_extra)) {
            Ok(sent) => pinged |= sent,
            Err(error) => {
                if self.settings.reconnect.is_none()
                    && is_idle_goaway(&error)
                    && self.ordinary.waiting() == 0
                    && !self.in_flight.contains_key(&ConnKey::Ordinary)
                    && !self.has_subs_on(ConnKey::Ordinary)
                {
                    self.refresh_ordinary()?;
                } else {
                    return Err(error);
                }
            }
        }
        let partitions: Vec<PartitionId> = self.slots.keys().copied().collect();
        for partition in partitions {
            let extra = self.extra_for(ConnKey::Partition(partition));
            let outcome = match self.slots.get_mut(&partition) {
                Some(Slot::Attached(conn)) => conn.keep_alive_with(Some(extra)),
                _ => continue,
            };
            match outcome {
                Ok(sent) => pinged |= sent,
                Err(error) => {
                    if self.settings.reconnect.is_none()
                        && !self.in_flight.contains_key(&ConnKey::Partition(partition))
                        && !self.has_subs_on(ConnKey::Partition(partition))
                    {
                        // Attached connection ended while idle (or its resident
                        // stopped) with no active subscriptions: forget it so
                        // the next use recreates it.
                        let can_drop = match self.slots.get(&partition) {
                            Some(Slot::Attached(conn)) => conn.waiting() == 0,
                            _ => false,
                        };
                        if can_drop {
                            self.drop_slot(partition);
                            continue;
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(pinged)
    }

    /// Flushes queued bytes on the ordinary connection and every open attached
    /// connection.
    pub fn flush(&mut self) -> io::Result<()> {
        if self.ordinary.unsent() > 0 || self.ordinary.is_down() {
            self.ordinary.flush()?;
        }
        let partitions: Vec<PartitionId> = self.slots.keys().copied().collect();
        for partition in partitions {
            if let Some(Slot::Attached(conn)) = self.slots.get_mut(&partition)
                && (conn.unsent() > 0 || conn.is_down())
            {
                conn.flush()?;
            }
        }
        Ok(())
    }

    /// Sends a ping over the ordinary connection and returns its round-trip
    /// duration.
    pub fn ping(&mut self) -> io::Result<Duration> {
        self.ensure_ordinary()?;
        match self.ordinary.ping() {
            Ok(elapsed) => Ok(elapsed),
            Err(error)
                if self.settings.reconnect.is_none()
                    && is_idle_goaway(&error)
                    && self.ordinary.waiting() == 0
                    && !self.has_subs_on(ConnKey::Ordinary) =>
            {
                self.refresh_ordinary()?;
                self.ordinary.ping()
            }
            Err(error) => Err(error),
        }
    }

    /// Sends one message over the appropriate connection (attached partition
    /// connection when applicable and within attached limits, otherwise the
    /// ordinary connection) and waits for its reply.
    pub fn call(&mut self, message: Message) -> io::Result<Reply> {
        self.call_inner(message).map(|r| r.reply)
    }

    /// Sends one message with an explicit [`Promise`] and waits for its reply
    /// and promise metadata.
    pub fn call_with(
        &mut self,
        mut message: Message,
        promise: Promise,
    ) -> io::Result<PromisedReply> {
        message.promise = Some(promise);
        self.call_inner(message)
    }

    /// Sends a command and waits for its reply.
    pub fn command(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::command(0, name, key, payload))
    }

    /// Sends an idempotent command and waits for its reply.
    pub fn command_idem(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
        idem: IdemKey,
    ) -> io::Result<Reply> {
        self.call(Message::command(0, name, key, payload).with_idem(idem))
    }

    /// Sends a query and waits for its reply.
    pub fn query(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::query(0, name, key, payload))
    }

    /// Sends a query after `after` in `incarnation` at read point `promise`
    /// and waits for its answer and promise metadata.
    pub fn query_after_in(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
        after: Position,
        incarnation: u32,
        promise: Promise,
    ) -> io::Result<PromisedReply> {
        let mut msg = Message::query(0, name, key, payload).with_after(after);
        msg.after_incarnation = Some(incarnation);
        self.call_with(msg, promise)
    }

    /// Sends a signal and waits for its reply.
    pub fn signal(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::signal(0, name, key, payload))
    }

    /// Sends a batch of commands split by owning partition and by each
    /// connection's `max_batch` / `max_batch_frame` limits, returning replies
    /// in the caller's original order.
    ///
    /// Commands larger than an attached connection's limits or belonging to a
    /// backed-off partition travel over the ordinary connection. Ordering
    /// between different partitions is not promised.
    ///
    /// Queue room is checked across `stashed` and every target connection
    /// before the first chunk is sent, so [`io::ErrorKind::WouldBlock`] before
    /// sending leaves no chunk sent. If a later chunk fails after earlier
    /// chunks have been answered, the replies already received are kept with
    /// their request ids and promise metadata for [`recv`](AffineClient::recv).
    pub fn command_batch(&mut self, commands: &[BatchCmd<'_>]) -> io::Result<Vec<Reply>> {
        self.room_to_wait()?;
        if commands.is_empty() {
            return self.ordinary.command_batch(commands);
        }
        if !self.affine {
            return self
                .command_batch_ordinary_all(commands)
                .map(|v| v.into_iter().map(|o| o.reply).collect());
        }

        let messages: Vec<Message> = commands.iter().map(BatchCmd::message).collect();
        let ceiling = self.attached_frame_ceiling();
        let promised = self.ordinary.supports_promises();

        let mut by_partition: BTreeMap<PartitionId, Vec<usize>> = BTreeMap::new();
        let mut ordinary_indices: Vec<usize> = Vec::new();
        let batch_max_req = self.next_request.saturating_add(messages.len() as u64);
        for (idx, msg) in messages.iter().enumerate() {
            if message_fits_frame(
                msg,
                &self.settings.credential,
                promised,
                ceiling,
                batch_max_req,
            ) && let Some(partition) = self.partition_of(&msg.key)
            {
                by_partition.entry(partition).or_default().push(idx);
            } else {
                ordinary_indices.push(idx);
            }
        }

        let mut partition_plans: Vec<(PartitionId, Vec<Vec<usize>>)> = Vec::new();
        for (partition, indices) in by_partition {
            if !self.ensure_attached(partition) {
                ordinary_indices.extend(indices);
                continue;
            }
            let Some(conn) = self.conn_ref(ConnKey::Partition(partition)) else {
                ordinary_indices.extend(indices);
                continue;
            };
            let limits = *conn.limits();
            let conn_promised = conn.supports_promises();
            let (chunks, overflow) = split_batch_indices(
                &messages,
                &indices,
                &self.settings.credential,
                &limits,
                conn_promised,
                batch_max_req,
            );
            ordinary_indices.extend(overflow);
            if !chunks.is_empty() {
                conn.room_to_wait()?;
                partition_plans.push((partition, chunks));
            }
        }

        let ordinary_plan = if !ordinary_indices.is_empty() {
            self.ensure_ordinary()?;
            self.ordinary.room_to_wait()?;
            let limits = *self.ordinary.limits();
            let ord_promised = self.ordinary.supports_promises();
            Some(split_batch_indices(
                &messages,
                &ordinary_indices,
                &self.settings.credential,
                &limits,
                ord_promised,
                batch_max_req,
            ))
        } else {
            None
        };

        let mut answered: Vec<Option<Outbound>> = vec![None; commands.len()];
        let stash_completed = |stashed: &mut Inbox, answered: Vec<Option<Outbound>>| {
            let mut done: Vec<Outbound> = answered.into_iter().flatten().collect();
            done.sort_by_key(|o| o.request);
            for outbound in done {
                stashed.push(outbound);
            }
        };

        for (partition, chunks) in partition_plans {
            for chunk in chunks {
                let batch_cmds: Vec<BatchCmd<'_>> = chunk.iter().map(|&i| commands[i]).collect();
                match self.run_partition_batch(partition, &batch_cmds) {
                    Ok(chunk_outbounds) => {
                        for (orig_idx, outbound) in chunk.into_iter().zip(chunk_outbounds) {
                            answered[orig_idx] = Some(outbound);
                        }
                    }
                    Err(error) => {
                        stash_completed(&mut self.stashed, answered);
                        return Err(error);
                    }
                }
            }
        }

        if let Some((chunks, single_overflow)) = ordinary_plan {
            for chunk in chunks {
                let batch_cmds: Vec<BatchCmd<'_>> = chunk.iter().map(|&i| commands[i]).collect();
                match self.command_batch_ordinary_all(&batch_cmds) {
                    Ok(chunk_outbounds) => {
                        for (orig_idx, outbound) in chunk.into_iter().zip(chunk_outbounds) {
                            answered[orig_idx] = Some(outbound);
                        }
                    }
                    Err(error) => {
                        stash_completed(&mut self.stashed, answered);
                        return Err(error);
                    }
                }
            }
            for orig_idx in single_overflow {
                match self.call_outbound_on_ordinary(messages[orig_idx].clone()) {
                    Ok(outbound) => {
                        answered[orig_idx] = Some(outbound);
                    }
                    Err(error) => {
                        stash_completed(&mut self.stashed, answered);
                        return Err(error);
                    }
                }
            }
        }

        Ok(answered.into_iter().flatten().map(|o| o.reply).collect())
    }

    /// Subscribes to `key` on its partition's attached connection (or the
    /// ordinary connection when unattached) and waits for `Subscribed` or a
    /// refusal.
    pub fn subscribe(&mut self, key: impl Into<Bytes>) -> io::Result<(RequestId, Reply)> {
        self.subscribe_message(Message::subscribe(0, key))
            .map(|(id, pr)| (id, pr.reply))
    }

    /// Subscribes to `key` after `after` and waits for `Subscribed` or a
    /// refusal.
    pub fn subscribe_after(
        &mut self,
        key: impl Into<Bytes>,
        after: impl Into<Mark>,
    ) -> io::Result<(RequestId, Reply)> {
        let mark: Mark = after.into();
        let after = if mark.fact().is_whole() && mark.run.is_none() {
            After::Position(mark.position())
        } else {
            After::Mark(Box::new(mark))
        };
        self.subscribe_message(Message::subscribe(0, key).with_after(after))
            .map(|(id, pr)| (id, pr.reply))
    }

    /// Subscribes to `key` after `after` in `incarnation` at read point
    /// `promise` and waits for its first reply (`Subscribed` or refusal).
    pub fn subscribe_after_in(
        &mut self,
        key: impl Into<Bytes>,
        after: impl Into<Mark>,
        incarnation: u32,
        promise: Promise,
    ) -> io::Result<(RequestId, PromisedReply)> {
        let mark: Mark = after.into();
        let after = if mark.fact().is_whole() && mark.run.is_none() {
            After::Position(mark.position())
        } else {
            After::Mark(Box::new(mark))
        };
        let mut msg = Message::subscribe(0, key).with_after(after);
        msg.after_incarnation = Some(incarnation);
        msg.promise = Some(promise);
        self.subscribe_message(msg)
    }

    /// Ends the subscription `request` for `key` over the exact connection that
    /// holds it.
    pub fn unsubscribe(&mut self, request: RequestId, key: impl Into<Bytes>) -> io::Result<Reply> {
        self.call(Message::unsubscribe(request, key))
    }

    /// Stores a blob over the ordinary connection.
    ///
    /// Attached connections do not accept blob frames, so blobs always travel
    /// over the ordinary connection without disturbing any attached partition
    /// connection.
    pub fn store_blob(&mut self, bytes: &[u8]) -> io::Result<Reply> {
        self.ensure_ordinary()?;
        self.ordinary.set_next_request(self.next_request);
        match self.ordinary.store_blob(bytes) {
            Ok(reply) => {
                self.sync_ordinary_ids();
                Ok(reply)
            }
            Err(error)
                if self.settings.reconnect.is_none()
                    && is_idle_goaway(&error)
                    && self.ordinary.waiting() == 0
                    && !self.has_subs_on(ConnKey::Ordinary) =>
            {
                self.sync_ordinary_ids();
                self.refresh_ordinary()?;
                self.ordinary.set_next_request(self.next_request);
                let res = self.ordinary.store_blob(bytes);
                self.sync_ordinary_ids();
                res
            }
            Err(error) => {
                self.sync_ordinary_ids();
                Err(error)
            }
        }
    }

    /// Loads a stored blob over the ordinary connection.
    pub fn load_blob(&mut self, blob: &BlobRef) -> io::Result<Reply> {
        self.ensure_ordinary()?;
        self.ordinary.set_next_request(self.next_request);
        match self.ordinary.load_blob(blob) {
            Ok(reply) => {
                self.sync_ordinary_ids();
                Ok(reply)
            }
            Err(error)
                if self.settings.reconnect.is_none()
                    && is_idle_goaway(&error)
                    && self.ordinary.waiting() == 0
                    && !self.has_subs_on(ConnKey::Ordinary) =>
            {
                self.sync_ordinary_ids();
                self.refresh_ordinary()?;
                self.ordinary.set_next_request(self.next_request);
                let res = self.ordinary.load_blob(blob);
                self.sync_ordinary_ids();
                res
            }
            Err(error) => {
                self.sync_ordinary_ids();
                Err(error)
            }
        }
    }

    /// Waits until `lsn` in `incarnation` is durable on partition 0.
    pub fn wait_durable(&mut self, incarnation: Incarnation, lsn: Lsn) -> io::Result<()> {
        self.wait_durable_on(Bytes::new(), 0, incarnation, lsn)
            .map(|_| ())
    }

    /// Waits until `lsn` in `incarnation` is durable on `partition`.
    ///
    /// Swapping `partition` and `incarnation` fails to compile:
    ///
    /// ```compile_fail,E0308
    /// use zero_rs_client::{AffineClient, Incarnation, Lsn, PartitionId};
    ///
    /// fn swapped(
    ///     client: &mut AffineClient,
    ///     partition: PartitionId,
    ///     incarnation: Incarnation,
    ///     lsn: Lsn,
    /// ) {
    ///     let _ = client.wait_durable_on("k", incarnation, partition, lsn);
    /// }
    /// ```
    pub fn wait_durable_on(
        &mut self,
        key: impl Into<Bytes>,
        partition: PartitionId,
        incarnation: Incarnation,
        lsn: Lsn,
    ) -> io::Result<Position> {
        let mut msg = Message::new(Kind::WaitDurable, 0).with_after(Position { partition, lsn });
        msg.key = key.into();
        msg.after_incarnation = Some(incarnation.get());
        let reply = self.call_inner(msg)?.reply;
        match reply {
            Reply::Durable { position, .. } => Ok(position),
            Reply::Refused(r) => Err(crate::wire_error(ClientError::Refused(r))),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected reply to wait_durable",
            )),
        }
    }

    /// Returns closed `(incarnation, boundary)` pairs strictly after `since` on
    /// partition 0.
    pub fn boundaries(&mut self, since: Option<u32>) -> io::Result<Vec<(u32, Lsn)>> {
        self.boundaries_on(Bytes::new(), 0, since)
    }

    /// Returns closed `(incarnation, boundary)` pairs strictly after `since` on
    /// `partition`.
    pub fn boundaries_on(
        &mut self,
        key: impl Into<Bytes>,
        partition: PartitionId,
        since: Option<u32>,
    ) -> io::Result<Vec<(u32, Lsn)>> {
        let mut msg = Message::new(Kind::Boundaries, 0).with_after(Position {
            partition,
            lsn: Lsn::ZERO,
        });
        msg.key = key.into();
        msg.after_incarnation = since;
        let reply = self.call_inner(msg)?.reply;
        match reply {
            Reply::Boundaries { boundaries } => Ok(boundaries),
            Reply::Refused(r) => Err(crate::wire_error(ClientError::Refused(r))),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected reply to boundaries",
            )),
        }
    }

    /// Queues a message with an explicit [`Promise`] without waiting for its
    /// reply and returns its assigned request id.
    pub fn send_with(&mut self, mut message: Message, promise: Promise) -> io::Result<RequestId> {
        message.promise = Some(promise);
        self.send(message)
    }

    /// Queues a message on the appropriate connection without waiting for its
    /// reply and returns its globally unique request id.
    pub fn send(&mut self, message: Message) -> io::Result<RequestId> {
        self.send_tracked(message).map(|(req, _)| req)
    }

    /// Queues one message and returns both its assigned request id and the
    /// connection that owns it.
    fn send_tracked(&mut self, message: Message) -> io::Result<(RequestId, ConnKey)> {
        let kind = message.kind;
        let conn_key = self.route_and_prepare(&message)?;
        self.send_on(conn_key, message, kind)
    }

    /// Queues a batch of messages split by owning partition and attached
    /// limits, writing each message's assigned request id back into `messages`
    /// in place.
    ///
    /// Ordering across different partitions is not promised.
    pub fn send_batch(&mut self, messages: &mut [Message]) -> io::Result<()> {
        let mut sent = Vec::new();
        self.send_batch_tracked(messages, &mut sent)
    }

    /// Queues a batch of messages split by owner, appending each actually-sent
    /// `(RequestId, ConnKey)` to `sent` as each chunk succeeds so callers such
    /// as [`AffinePipeline`] never lose track of a sent prefix if a later
    /// chunk fails.
    fn send_batch_tracked(
        &mut self,
        messages: &mut [Message],
        sent: &mut Vec<(RequestId, ConnKey)>,
    ) -> io::Result<()> {
        if messages.is_empty() {
            return self.ordinary.send_batch(messages);
        }
        if !self.affine {
            self.ensure_ordinary()?;
            self.ordinary.set_next_request(self.next_request);
            let res = self.ordinary.send_batch(messages);
            self.sync_ordinary_ids();
            res?;
            for msg in messages.iter() {
                self.note_sent(ConnKey::Ordinary, msg.kind, msg.request);
                sent.push((msg.request, ConnKey::Ordinary));
            }
            return Ok(());
        }

        let ceiling = self.attached_frame_ceiling();
        let promised = self.ordinary.supports_promises();
        let batch_max_req = self.next_request.saturating_add(messages.len() as u64);
        let mut by_partition: BTreeMap<PartitionId, Vec<usize>> = BTreeMap::new();
        let mut ordinary_indices: Vec<usize> = Vec::new();
        for (idx, msg) in messages.iter().enumerate() {
            if msg.kind == Kind::Unsubscribe {
                match self.subscription_owner(msg.request) {
                    Some(ConnKey::Partition(p)) if self.has_attached_slot(p) => {
                        by_partition.entry(p).or_default().push(idx);
                    }
                    Some(ConnKey::Ordinary) => ordinary_indices.push(idx),
                    _ => {
                        if message_fits_frame(
                            msg,
                            &self.settings.credential,
                            promised,
                            ceiling,
                            msg.request,
                        ) && let Some(p) = self.partition_of(&msg.key)
                        {
                            by_partition.entry(p).or_default().push(idx);
                        } else {
                            ordinary_indices.push(idx);
                        }
                    }
                }
            } else if message_fits_frame(
                msg,
                &self.settings.credential,
                promised,
                ceiling,
                batch_max_req,
            ) && let Some(p) = self.target_partition_for_message(msg)
            {
                by_partition.entry(p).or_default().push(idx);
            } else {
                ordinary_indices.push(idx);
            }
        }

        for (partition, indices) in by_partition {
            if !self.ensure_attached(partition) {
                ordinary_indices.extend(indices);
                continue;
            }
            let Some(conn) = self.conn_ref(ConnKey::Partition(partition)) else {
                ordinary_indices.extend(indices);
                continue;
            };
            let limits = *conn.limits();
            let conn_promised = conn.supports_promises();
            let (chunks, overflow) = split_batch_indices(
                messages,
                &indices,
                &self.settings.credential,
                &limits,
                conn_promised,
                batch_max_req,
            );
            ordinary_indices.extend(overflow);
            for chunk in chunks {
                self.send_chunk_on(ConnKey::Partition(partition), messages, &chunk, sent)?;
            }
        }

        if !ordinary_indices.is_empty() {
            self.ensure_ordinary()?;
            let limits = *self.ordinary.limits();
            let ord_promised = self.ordinary.supports_promises();
            let (chunks, single_overflow) = split_batch_indices(
                messages,
                &ordinary_indices,
                &self.settings.credential,
                &limits,
                ord_promised,
                batch_max_req,
            );
            for chunk in chunks {
                self.send_chunk_on(ConnKey::Ordinary, messages, &chunk, sent)?;
            }
            for orig_idx in single_overflow {
                let kind = messages[orig_idx].kind;
                let (req, owner) =
                    self.send_on(ConnKey::Ordinary, messages[orig_idx].clone(), kind)?;
                messages[orig_idx].request = req;
                sent.push((req, owner));
            }
        }

        Ok(())
    }

    /// Returns the next reply or push from any open connection, waiting if
    /// none has arrived yet.
    pub fn recv(&mut self) -> io::Result<Outbound> {
        if let Some(outbound) = self.stashed.pop() {
            return Ok(outbound);
        }
        self.recv_wire()
    }

    /// Attempts to return the next already-arrived or non-blockingly readable
    /// reply or push from any open connection without waiting for the server.
    ///
    /// Returns `Ok(None)` when no complete message is immediately available.
    /// Queued requests are not flushed by this call.
    pub fn try_recv(&mut self) -> io::Result<Option<Outbound>> {
        if let Some(outbound) = self.stashed.pop() {
            return Ok(Some(outbound));
        }
        let keys = self.open_keys();
        if let Some(outbound) = self.try_pop_buffered(&keys)? {
            return Ok(Some(outbound));
        }
        self.try_sweep(&keys)
    }

    /// Fails with [`io::ErrorKind::WouldBlock`] when as many replies and
    /// pushes wait to be received, across the connections and what a
    /// pipeline kept, as `set_max_queued` allows, or as many bytes of them
    /// as `set_max_queued_bytes` allows: the caller is to receive first.
    fn room_to_wait(&self) -> io::Result<()> {
        let (items, bytes) = self.total_queued();
        let (max, max_bytes) = (
            self.settings.max_queued.max(1),
            self.settings.max_queued_bytes,
        );
        if items >= max || (items > 0 && bytes >= max_bytes) {
            return Err(receive_first(format!(
                "{items} replies and pushes of {bytes} bytes are waiting to be received and the \
                 most allowed is {max} of {max_bytes} bytes"
            )));
        }
        Ok(())
    }

    /// Creates a bounded pipeline keeping at most `max_in_flight` requests
    /// unanswered across all connections of this [`AffineClient`].
    pub fn pipeline(&mut self, max_in_flight: usize) -> AffinePipeline<'_> {
        let before = self.stashed.len();
        AffinePipeline {
            client: self,
            max: max_in_flight.max(1),
            open: HashMap::new(),
            in_flight: 0,
            counted: HashMap::new(),
            before,
        }
    }

    /// Receives the next outbound event directly from the underlying
    /// connections (bypassing `self.stashed`, which callers check first).
    fn recv_wire(&mut self) -> io::Result<Outbound> {
        let keys = self.open_keys();
        // Always drain already-buffered replies/pushes before flushing so
        // server backpressure never deadlocks `recv` and salvaged replies are
        // delivered before errors.
        if let Some(outbound) = self.try_pop_buffered(&keys)? {
            return Ok(outbound);
        }

        let started = Instant::now();
        let deadline = self
            .settings
            .read_timeout
            .and_then(|limit| started.checked_add(limit));

        // Drive reconnection on any down connections with the caller's real
        // budget (capped at HELLO_WAIT).
        self.redial_down_conns(&keys, deadline, started)?;
        if let Some(outbound) = self.try_pop_buffered(&keys)? {
            return Ok(outbound);
        }

        if let Err(error) = self.flush_for_recv(&keys) {
            if let Some(outbound) = self.try_pop_buffered(&keys)? {
                return Ok(outbound);
            }
            return Err(error);
        }
        if let Some(outbound) = self.try_sweep(&keys)? {
            return Ok(outbound);
        }

        let keys = self.open_keys();
        let candidates = self.active_candidates(&keys);
        if candidates.len() <= 1 {
            let key = candidates.first().copied().unwrap_or(ConnKey::Ordinary);
            return self.blocking_recv_on(key);
        }

        #[cfg(unix)]
        {
            self.wait_readable_multi(&candidates, deadline, started)
        }
        #[cfg(not(unix))]
        {
            self.recv_within_on(
                candidates[self.recv_cursor % candidates.len()],
                deadline.map_or(Duration::from_secs(1), |dl| {
                    dl.saturating_duration_since(Instant::now())
                }),
            )
        }
    }

    /// Multiplexes across multiple active connections with a single `poll(2)`
    /// wait bounded by `min(remaining_deadline, earliest_timer_wait)`.
    #[cfg(unix)]
    fn wait_readable_multi(
        &mut self,
        candidates: &[ConnKey],
        deadline: Option<Instant>,
        started: Instant,
    ) -> io::Result<Outbound> {
        let mut ready = Vec::with_capacity(candidates.len());
        loop {
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Err(timed_out("timed out waiting for the server"));
            }
            if candidates
                .iter()
                .any(|&key| self.conn_ref(key).is_some_and(Client::is_down))
            {
                self.redial_down_conns(candidates, deadline, started)?;
                if let Some(outbound) = self.try_pop_buffered(candidates)? {
                    return Ok(outbound);
                }
                if let Some(outbound) = self.try_sweep(candidates)? {
                    return Ok(outbound);
                }
            }

            let now = Instant::now();
            let mut wait = deadline.map(|dl| dl.saturating_duration_since(now));
            let mut due_keys = Vec::new();
            for &key in candidates {
                if let Some(conn) = self.conn_ref(key)
                    && let Some(t) = conn.next_timer_wait(now)
                {
                    if t.is_zero() {
                        due_keys.push(key);
                    }
                    wait = Some(wait.map_or(t, |w| w.min(t)));
                }
            }

            if !due_keys.is_empty() {
                self.service_due_timers(&due_keys, candidates, started)?;
                if let Some(outbound) = self.try_pop_buffered(candidates)? {
                    return Ok(outbound);
                }
                continue;
            }

            if wait.is_some_and(|w| w.is_zero()) {
                return Err(timed_out("timed out waiting for the server"));
            }

            let mut fd_keys = Vec::with_capacity(candidates.len());
            let mut polled = false;
            let poll_res = {
                let mut fds = Vec::with_capacity(candidates.len());
                for &key in candidates {
                    if let Some(fd) = self.conn_ref(key).and_then(Client::poll_fd) {
                        fd_keys.push(key);
                        fds.push(fd);
                    }
                }
                if fds.is_empty() {
                    None
                } else {
                    polled = true;
                    Some(zr_io::system::wait_readable_fds(&fds, wait, &mut ready))
                }
            };
            if polled {
                self.recv_poll_waits += 1;
            }
            match poll_res {
                Some(Ok(0)) => {
                    self.recv_poll_timeouts += 1;
                }
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(error),
                None => {
                    if let Some(outbound) = self.try_sweep(candidates)? {
                        return Ok(outbound);
                    }
                    if deadline.is_some_and(|dl| Instant::now() >= dl) {
                        return Err(timed_out("timed out waiting for the server"));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "no active pollable connection",
                    ));
                }
            }

            if !ready.is_empty() {
                let start = self.recv_cursor % ready.len();
                for offset in 0..ready.len() {
                    let idx = ready[(start + offset) % ready.len()];
                    let key = fd_keys[idx];
                    let extra = self.extra_for(key);
                    let res = match self.conn_mut(key) {
                        Some(conn) => conn.try_recv_nonblocking_with(Some(extra)),
                        None => continue,
                    };
                    match res {
                        Ok(Some(outbound)) => {
                            if let Some(pos) = candidates.iter().position(|&c| c == key) {
                                self.recv_cursor = (pos + 1) % candidates.len();
                            }
                            self.observe_outbound(key, &outbound);
                            return Ok(outbound);
                        }
                        Ok(None) => {}
                        Err(error) => {
                            self.observe_recv_error(key, &error);
                            self.cleanup_if_dead(key);
                            return Err(error);
                        }
                    }
                }
            }

            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Err(timed_out("timed out waiting for the server"));
            }

            let after_now = Instant::now();
            let expired: Vec<ConnKey> = candidates
                .iter()
                .copied()
                .filter(|&key| {
                    self.conn_ref(key)
                        .and_then(|c| c.next_timer_wait(after_now))
                        .is_some_and(|w| w.is_zero())
                })
                .collect();
            if !expired.is_empty() {
                self.service_due_timers(&expired, candidates, started)?;
                if let Some(outbound) = self.try_pop_buffered(candidates)? {
                    return Ok(outbound);
                }
            }
        }
    }

    #[cfg(unix)]
    fn service_due_timers(
        &mut self,
        due_keys: &[ConnKey],
        candidates: &[ConnKey],
        started: Instant,
    ) -> io::Result<()> {
        for &key in due_keys {
            let extra = self.extra_for(key);
            let res = match self.conn_mut(key) {
                Some(conn) => conn.service_timers(started, Some(extra)),
                None => continue,
            };
            if let Err(error) = res {
                if self.any_waiting(candidates) {
                    return Ok(());
                }
                self.observe_recv_error(key, &error);
                self.cleanup_if_dead(key);
                return Err(error);
            }
        }
        Ok(())
    }

    /// Pops one already-buffered outbound message across `keys` in fair
    /// round-robin order without touching any socket.
    fn try_pop_buffered(&mut self, keys: &[ConnKey]) -> io::Result<Option<Outbound>> {
        if keys.is_empty() {
            return Ok(None);
        }
        let start = self.recv_cursor % keys.len();
        for offset in 0..keys.len() {
            let idx = (start + offset) % keys.len();
            let key = keys[idx];
            let extra = self.extra_for(key);
            let res = match self.conn_mut(key) {
                Some(conn) => conn.pop_buffered_with(Some(extra)),
                None => continue,
            };
            match res {
                Ok(Some(outbound)) => {
                    self.recv_cursor = (idx + 1) % keys.len();
                    self.observe_outbound(key, &outbound);
                    return Ok(Some(outbound));
                }
                Ok(None) => {}
                Err(error) => {
                    self.observe_recv_error(key, &error);
                    self.cleanup_if_dead(key);
                    return Err(error);
                }
            }
        }
        Ok(None)
    }

    /// Redials any connections in `keys` that are currently down, giving each
    /// the remaining caller budget (capped at [`HELLO_WAIT`]).
    fn redial_down_conns(
        &mut self,
        keys: &[ConnKey],
        deadline: Option<Instant>,
        started: Instant,
    ) -> io::Result<()> {
        for &key in keys {
            if !self.conn_ref(key).is_some_and(Client::is_down) {
                continue;
            }
            let attempt_cap = Instant::now().checked_add(HELLO_WAIT);
            let redial_dl = match (deadline, attempt_cap) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let res = match self.conn_mut(key) {
                Some(conn) => conn.redial_if_down(redial_dl, started),
                None => continue,
            };
            if let Err(error) = res {
                if error.kind() == io::ErrorKind::TimedOut
                    && deadline.is_none_or(|dl| Instant::now() < dl)
                {
                    continue;
                }
                if self.any_waiting(keys) {
                    return Ok(());
                }
                self.cleanup_if_dead(key);
                return Err(error);
            }
        }
        Ok(())
    }

    /// Flushes unsent bytes on `keys` prior to waiting in `recv_wire`,
    /// ignoring `WouldBlock` (server backpressure) and deferring non-`WouldBlock`
    /// flush errors while any connection still holds buffered replies.
    fn flush_for_recv(&mut self, keys: &[ConnKey]) -> io::Result<()> {
        let mut deferred_error: Option<(ConnKey, io::Error)> = None;
        for &key in keys {
            let needs_flush = self
                .conn_ref(key)
                .is_some_and(|c| c.unsent() > 0 && !c.is_down());
            if !needs_flush {
                continue;
            }
            let res = match self.conn_mut(key) {
                Some(conn) => conn.flush(),
                None => continue,
            };
            match res {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    if deferred_error.is_none() {
                        deferred_error = Some((key, error));
                    }
                }
            }
        }
        if let Some((key, error)) = deferred_error {
            if self.any_waiting(keys) {
                return Ok(());
            }
            self.cleanup_if_dead(key);
            return Err(error);
        }
        Ok(())
    }

    fn any_waiting(&self, keys: &[ConnKey]) -> bool {
        keys.iter()
            .any(|&key| self.conn_ref(key).is_some_and(|c| c.waiting() > 0))
    }

    /// Performs one fair non-blocking sweep across `keys`.
    fn try_sweep(&mut self, keys: &[ConnKey]) -> io::Result<Option<Outbound>> {
        if keys.is_empty() {
            return Ok(None);
        }
        let start = self.recv_cursor % keys.len();
        for offset in 0..keys.len() {
            let idx = (start + offset) % keys.len();
            let key = keys[idx];
            let extra = self.extra_for(key);
            let res = match self.conn_mut(key) {
                Some(conn) => conn.try_recv_nonblocking_with(Some(extra)),
                None => continue,
            };
            match res {
                Ok(Some(outbound)) => {
                    self.recv_cursor = (idx + 1) % keys.len();
                    self.observe_outbound(key, &outbound);
                    return Ok(Some(outbound));
                }
                Ok(None) => {}
                Err(error) => {
                    self.observe_recv_error(key, &error);
                    self.cleanup_if_dead(key);
                    return Err(error);
                }
            }
        }
        Ok(None)
    }

    /// Performs a blocking `recv()` on one connection.
    fn blocking_recv_on(&mut self, key: ConnKey) -> io::Result<Outbound> {
        let extra = self.extra_for(key);
        let Some(conn) = self.conn_mut(key) else {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "partition connection is no longer open",
            ));
        };
        match conn.recv_with_extra(Some(extra)) {
            Ok(outbound) => {
                self.observe_outbound(key, &outbound);
                Ok(outbound)
            }
            Err(error) => {
                self.observe_recv_error(key, &error);
                self.cleanup_if_dead(key);
                Err(error)
            }
        }
    }

    /// Performs a bounded-slice `recv_within_with(slice, extra)` on one connection.
    #[cfg(not(unix))]
    fn recv_within_on(&mut self, key: ConnKey, slice: Duration) -> io::Result<Outbound> {
        let extra = self.extra_for(key);
        let Some(conn) = self.conn_mut(key) else {
            return Err(timed_out("partition connection closed"));
        };
        match conn.recv_within_with(slice, Some(extra)) {
            Ok(outbound) => {
                self.observe_outbound(key, &outbound);
                Ok(outbound)
            }
            Err(error) => {
                if error.kind() != io::ErrorKind::TimedOut {
                    self.observe_recv_error(key, &error);
                    self.cleanup_if_dead(key);
                }
                Err(error)
            }
        }
    }

    /// Unified synchronous request path used by `call`, `call_with`, `command`,
    /// `query`, `signal`, `subscribe*`, `unsubscribe`, `wait_durable_on`, and
    /// `boundaries_on`.
    fn call_inner(&mut self, message: Message) -> io::Result<PromisedReply> {
        let kind = message.kind;
        let unsub_id = (kind == Kind::Unsubscribe).then_some(message.request);
        let req_id_for_fit = unsub_id.unwrap_or(self.next_request);
        let conn_key = self.route_and_prepare(&message)?;
        match conn_key {
            ConnKey::Ordinary => {
                let res = self.call_on_ordinary(message)?;
                self.record_sync_sub_lifecycle(kind, unsub_id, ConnKey::Ordinary, &res.reply);
                Ok(res)
            }
            ConnKey::Partition(partition) => {
                let extra = self.extra_for(ConnKey::Partition(partition));
                let Some(Slot::Attached(conn)) = self.slots.get_mut(&partition) else {
                    let res = self.call_on_ordinary(message)?;
                    self.record_sync_sub_lifecycle(kind, unsub_id, ConnKey::Ordinary, &res.reply);
                    return Ok(res);
                };
                if !message_fits_frame(
                    &message,
                    &self.settings.credential,
                    conn.supports_promises(),
                    conn.limits().max_frame,
                    req_id_for_fit,
                ) {
                    let res = self.call_on_ordinary(message)?;
                    self.record_sync_sub_lifecycle(kind, unsub_id, ConnKey::Ordinary, &res.reply);
                    return Ok(res);
                }
                let retry_msg = (conn.near_idle() && self.settings.reconnect.is_none())
                    .then(|| message.clone());
                if kind != Kind::Unsubscribe {
                    conn.set_next_request(self.next_request);
                }
                let attached = conn.attached_partition();
                match conn.call_promised_with(message, Some(extra)) {
                    Ok(res) => {
                        let next = conn.next_request();
                        let last = conn.last_request();
                        self.advance_ids(next, last);
                        if attached == Some(partition)
                            && res
                                .reply
                                .position()
                                .is_some_and(|p| p.partition != partition)
                        {
                            self.misrouted += 1;
                        }
                        self.record_sync_sub_lifecycle(
                            kind,
                            unsub_id,
                            ConnKey::Partition(partition),
                            &res.reply,
                        );
                        Ok(res)
                    }
                    Err(error) => {
                        let (next, last, waiting) = self
                            .conn_ref(ConnKey::Partition(partition))
                            .map_or((0, 0, 0), |c| {
                                (c.next_request(), c.last_request(), c.waiting())
                            });
                        self.advance_ids(next, last);
                        let should_retry_idle = self.settings.reconnect.is_none()
                            && is_idle_goaway(&error)
                            && retry_msg.is_some()
                            && waiting == 0
                            && !self.has_subs_on(ConnKey::Partition(partition));
                        self.cleanup_if_dead(ConnKey::Partition(partition));
                        if should_retry_idle && let Some(retry) = retry_msg {
                            let retry_fit_id = unsub_id.unwrap_or(self.next_request);
                            if self.ensure_attached(partition)
                                && let Some(Slot::Attached(fresh)) = self.slots.get_mut(&partition)
                                && message_fits_frame(
                                    &retry,
                                    &self.settings.credential,
                                    fresh.supports_promises(),
                                    fresh.limits().max_frame,
                                    retry_fit_id,
                                )
                            {
                                if kind != Kind::Unsubscribe {
                                    fresh.set_next_request(self.next_request);
                                }
                                let fresh_attached = fresh.attached_partition();
                                let res = fresh.call_promised_with(retry, Some(extra));
                                let next = fresh.next_request();
                                let last = fresh.last_request();
                                self.advance_ids(next, last);
                                let res = res?;
                                if fresh_attached == Some(partition)
                                    && res
                                        .reply
                                        .position()
                                        .is_some_and(|p| p.partition != partition)
                                {
                                    self.misrouted += 1;
                                }
                                self.record_sync_sub_lifecycle(
                                    kind,
                                    unsub_id,
                                    ConnKey::Partition(partition),
                                    &res.reply,
                                );
                                return Ok(res);
                            }
                            let res = self.call_on_ordinary(retry)?;
                            self.record_sync_sub_lifecycle(
                                kind,
                                unsub_id,
                                ConnKey::Ordinary,
                                &res.reply,
                            );
                            return Ok(res);
                        }
                        Err(error)
                    }
                }
            }
        }
    }

    fn record_sync_sub_lifecycle(
        &mut self,
        kind: Kind,
        unsub_id: Option<RequestId>,
        conn_key: ConnKey,
        reply: &Reply,
    ) {
        if kind == Kind::Subscribe && matches!(reply, Reply::Subscribed { .. }) {
            self.sub_conns.insert(self.last_request, conn_key);
        }
        if let Some(id) = unsub_id
            && matches!(reply, Reply::Unsubscribed)
        {
            self.sub_conns.remove(&id);
        }
    }

    /// Executes a synchronous `call_promised` on the ordinary connection with
    /// idle-close refresh when safe.
    fn call_on_ordinary(&mut self, message: Message) -> io::Result<PromisedReply> {
        self.call_outbound_on_ordinary(message)
            .map(PromisedReply::from)
    }

    /// Executes a synchronous `call_outbound` on the ordinary connection with
    /// idle-close refresh when safe.
    fn call_outbound_on_ordinary(&mut self, message: Message) -> io::Result<Outbound> {
        self.ensure_ordinary()?;
        let kind = message.kind;
        let retry_msg = (self.ordinary.near_idle()
            && self.settings.reconnect.is_none()
            && self.ordinary.waiting() == 0
            && !self.has_subs_on(ConnKey::Ordinary))
        .then(|| message.clone());
        if kind != Kind::Unsubscribe {
            self.ordinary.set_next_request(self.next_request);
        }
        let extra = self.extra_for(ConnKey::Ordinary);
        match self.ordinary.call_outbound_with(message, Some(extra)) {
            Ok(res) => {
                self.sync_ordinary_ids();
                Ok(res)
            }
            Err(error)
                if is_idle_goaway(&error)
                    && self.ordinary.waiting() == 0
                    && !self.has_subs_on(ConnKey::Ordinary) =>
            {
                self.sync_ordinary_ids();
                if let Some(retry) = retry_msg {
                    self.refresh_ordinary()?;
                    if kind != Kind::Unsubscribe {
                        self.ordinary.set_next_request(self.next_request);
                    }
                    let res = self.ordinary.call_outbound_with(retry, Some(extra));
                    self.sync_ordinary_ids();
                    res
                } else {
                    Err(error)
                }
            }
            Err(error) => {
                self.sync_ordinary_ids();
                Err(error)
            }
        }
    }

    /// Executes a synchronous subscribe message and returns its assigned
    /// request id alongside the server's reply.
    fn subscribe_message(&mut self, message: Message) -> io::Result<(RequestId, PromisedReply)> {
        let res = self.call_inner(message)?;
        Ok((self.last_request, res))
    }

    /// Executes one partition sub-batch with idle-close recovery and misrouted
    /// reply tracking.
    fn run_partition_batch(
        &mut self,
        partition: PartitionId,
        commands: &[BatchCmd<'_>],
    ) -> io::Result<Vec<Outbound>> {
        let extra = self.extra_for(ConnKey::Partition(partition));
        let Some(Slot::Attached(conn)) = self.slots.get_mut(&partition) else {
            return self.command_batch_ordinary_all(commands);
        };
        conn.set_next_request(self.next_request);
        let attached = conn.attached_partition();
        match conn.command_batch_outbound_with(commands, Some(extra)) {
            Ok(outbounds) => {
                let next = conn.next_request();
                let last = conn.last_request();
                self.advance_ids(next, last);
                if attached == Some(partition) {
                    for out in &outbounds {
                        if out
                            .reply
                            .position()
                            .is_some_and(|p| p.partition != partition)
                        {
                            self.misrouted += 1;
                        }
                    }
                }
                Ok(outbounds)
            }
            Err(error) => {
                let (next, last, waiting) = self
                    .conn_ref(ConnKey::Partition(partition))
                    .map_or((0, 0, 0), |c| {
                        (c.next_request(), c.last_request(), c.waiting())
                    });
                self.advance_ids(next, last);
                let should_retry_idle = self.settings.reconnect.is_none()
                    && is_idle_goaway(&error)
                    && waiting == 0
                    && !self.has_subs_on(ConnKey::Partition(partition));
                self.cleanup_if_dead(ConnKey::Partition(partition));
                if should_retry_idle {
                    if self.ensure_attached(partition)
                        && let Some(Slot::Attached(fresh)) = self.slots.get_mut(&partition)
                    {
                        fresh.set_next_request(self.next_request);
                        let fresh_attached = fresh.attached_partition();
                        let res = fresh.command_batch_outbound_with(commands, Some(extra));
                        let next = fresh.next_request();
                        let last = fresh.last_request();
                        self.advance_ids(next, last);
                        let outbounds = res?;
                        if fresh_attached == Some(partition) {
                            for out in &outbounds {
                                if out
                                    .reply
                                    .position()
                                    .is_some_and(|p| p.partition != partition)
                                {
                                    self.misrouted += 1;
                                }
                            }
                        }
                        return Ok(outbounds);
                    }
                    return self.command_batch_ordinary_all(commands);
                }
                Err(error)
            }
        }
    }

    /// Executes a command batch on the ordinary connection with idle refresh.
    fn command_batch_ordinary_all(
        &mut self,
        commands: &[BatchCmd<'_>],
    ) -> io::Result<Vec<Outbound>> {
        self.ensure_ordinary()?;
        let extra = self.extra_for(ConnKey::Ordinary);
        self.ordinary.set_next_request(self.next_request);
        match self
            .ordinary
            .command_batch_outbound_with(commands, Some(extra))
        {
            Ok(outbounds) => {
                self.sync_ordinary_ids();
                Ok(outbounds)
            }
            Err(error)
                if self.settings.reconnect.is_none()
                    && is_idle_goaway(&error)
                    && self.ordinary.waiting() == 0
                    && !self.has_subs_on(ConnKey::Ordinary) =>
            {
                self.sync_ordinary_ids();
                self.refresh_ordinary()?;
                self.ordinary.set_next_request(self.next_request);
                let res = self
                    .ordinary
                    .command_batch_outbound_with(commands, Some(extra));
                self.sync_ordinary_ids();
                res
            }
            Err(error) => {
                self.sync_ordinary_ids();
                Err(error)
            }
        }
    }

    /// Queues one message on `conn_key` (falling back to ordinary if an
    /// attached connection rejects it as over its frame limit) and returns the
    /// assigned request id together with the connection that actually sent it.
    fn send_on(
        &mut self,
        conn_key: ConnKey,
        message: Message,
        kind: Kind,
    ) -> io::Result<(RequestId, ConnKey)> {
        match conn_key {
            ConnKey::Ordinary => {
                self.ensure_ordinary()?;
                let retry_msg = (self.ordinary.near_idle()
                    && self.settings.reconnect.is_none()
                    && self.ordinary.waiting() == 0
                    && !self.has_subs_on(ConnKey::Ordinary))
                .then(|| message.clone());
                if kind != Kind::Unsubscribe {
                    self.ordinary.set_next_request(self.next_request);
                }
                match self.ordinary.send(message) {
                    Ok(req) => {
                        self.sync_ordinary_ids();
                        self.note_sent(ConnKey::Ordinary, kind, req);
                        Ok((req, ConnKey::Ordinary))
                    }
                    Err(error)
                        if is_idle_goaway(&error)
                            && self.ordinary.waiting() == 0
                            && !self.has_subs_on(ConnKey::Ordinary) =>
                    {
                        self.sync_ordinary_ids();
                        if let Some(retry) = retry_msg {
                            self.refresh_ordinary()?;
                            if kind != Kind::Unsubscribe {
                                self.ordinary.set_next_request(self.next_request);
                            }
                            let res = self.ordinary.send(retry);
                            self.sync_ordinary_ids();
                            let req = res?;
                            self.note_sent(ConnKey::Ordinary, kind, req);
                            Ok((req, ConnKey::Ordinary))
                        } else {
                            Err(error)
                        }
                    }
                    Err(error) => {
                        self.sync_ordinary_ids();
                        Err(error)
                    }
                }
            }
            ConnKey::Partition(partition) => {
                let req_id_for_fit = if kind == Kind::Unsubscribe {
                    message.request
                } else {
                    self.next_request
                };
                let Some(Slot::Attached(conn)) = self.slots.get_mut(&partition) else {
                    return self.send_on(ConnKey::Ordinary, message, kind);
                };
                if !message_fits_frame(
                    &message,
                    &self.settings.credential,
                    conn.supports_promises(),
                    conn.limits().max_frame,
                    req_id_for_fit,
                ) {
                    return self.send_on(ConnKey::Ordinary, message, kind);
                }
                let retry_msg = (conn.near_idle() && self.settings.reconnect.is_none())
                    .then(|| message.clone());
                if kind != Kind::Unsubscribe {
                    conn.set_next_request(self.next_request);
                }
                match conn.send(message) {
                    Ok(req) => {
                        let next = conn.next_request();
                        let last = conn.last_request();
                        self.advance_ids(next, last);
                        self.note_sent(ConnKey::Partition(partition), kind, req);
                        Ok((req, ConnKey::Partition(partition)))
                    }
                    Err(error) => {
                        let (next, last, waiting) = self
                            .conn_ref(ConnKey::Partition(partition))
                            .map_or((0, 0, 0), |c| {
                                (c.next_request(), c.last_request(), c.waiting())
                            });
                        self.advance_ids(next, last);
                        let should_retry_idle = self.settings.reconnect.is_none()
                            && is_idle_goaway(&error)
                            && retry_msg.is_some()
                            && waiting == 0
                            && !self.has_subs_on(ConnKey::Partition(partition));
                        self.cleanup_if_dead(ConnKey::Partition(partition));
                        if should_retry_idle && let Some(retry) = retry_msg {
                            let target = if self.ensure_attached(partition) {
                                ConnKey::Partition(partition)
                            } else {
                                ConnKey::Ordinary
                            };
                            return self.send_on(target, retry, kind);
                        }
                        Err(error)
                    }
                }
            }
        }
    }

    /// Sends one pre-sized batch chunk on `conn_key` (with one-shot idle-close
    /// recovery when safe), copies assigned request ids back into `messages`,
    /// and appends each sent `(RequestId, ConnKey)` to `sent`.
    fn send_chunk_on(
        &mut self,
        conn_key: ConnKey,
        messages: &mut [Message],
        chunk: &[usize],
        sent: &mut Vec<(RequestId, ConnKey)>,
    ) -> io::Result<()> {
        let mut sub: Vec<Message> = chunk.iter().map(|&i| messages[i].clone()).collect();
        let next_id = self.next_request;
        let actual_key = if self.conn_ref(conn_key).is_some() {
            conn_key
        } else {
            self.ensure_ordinary()?;
            ConnKey::Ordinary
        };
        let can_retry_idle = self.settings.reconnect.is_none()
            && !self.has_subs_on(actual_key)
            && self
                .conn_ref(actual_key)
                .is_some_and(|c| c.near_idle() && c.waiting() == 0);
        let outcome = match self.conn_mut(actual_key) {
            Some(conn) => {
                conn.set_next_request(next_id);
                let res = conn.send_batch(&mut sub);
                let ids = (conn.next_request(), conn.last_request());
                (res, ids)
            }
            None => {
                self.ordinary.set_next_request(next_id);
                let res = self.ordinary.send_batch(&mut sub);
                let ids = (self.ordinary.next_request(), self.ordinary.last_request());
                (res, ids)
            }
        };
        let (res, (next, last)) = outcome;
        self.advance_ids(next, last);
        if let Err(error) = res {
            let waiting_zero = self.conn_ref(actual_key).is_some_and(|c| c.waiting() == 0);
            let retry_idle = can_retry_idle && waiting_zero && is_idle_goaway(&error);
            self.cleanup_if_dead(actual_key);
            if retry_idle {
                let retry_key = match actual_key {
                    ConnKey::Partition(partition) => {
                        if self.ensure_attached(partition) {
                            ConnKey::Partition(partition)
                        } else {
                            self.ensure_ordinary()?;
                            ConnKey::Ordinary
                        }
                    }
                    ConnKey::Ordinary => {
                        self.refresh_ordinary()?;
                        ConnKey::Ordinary
                    }
                };
                let mut retry_sub: Vec<Message> =
                    chunk.iter().map(|&i| messages[i].clone()).collect();
                let retry_next = self.next_request;
                let (retry_res, (r_next, r_last)) = match self.conn_mut(retry_key) {
                    Some(conn) => {
                        conn.set_next_request(retry_next);
                        let r = conn.send_batch(&mut retry_sub);
                        (r, (conn.next_request(), conn.last_request()))
                    }
                    None => {
                        self.ordinary.set_next_request(retry_next);
                        let r = self.ordinary.send_batch(&mut retry_sub);
                        (
                            r,
                            (self.ordinary.next_request(), self.ordinary.last_request()),
                        )
                    }
                };
                self.advance_ids(r_next, r_last);
                if let Err(err2) = retry_res {
                    self.cleanup_if_dead(retry_key);
                    return Err(err2);
                }
                for (&orig_idx, sent_msg) in chunk.iter().zip(retry_sub.iter()) {
                    messages[orig_idx].request = sent_msg.request;
                    self.note_sent(retry_key, sent_msg.kind, sent_msg.request);
                    sent.push((sent_msg.request, retry_key));
                }
                return Ok(());
            }
            return Err(error);
        }
        for (&orig_idx, sent_msg) in chunk.iter().zip(sub.iter()) {
            messages[orig_idx].request = sent_msg.request;
            self.note_sent(actual_key, sent_msg.kind, sent_msg.request);
            sent.push((sent_msg.request, actual_key));
        }
        Ok(())
    }

    /// Chooses the target connection for `message` and lazily opens/attaches
    /// its partition connection when applicable.
    fn route_and_prepare(&mut self, message: &Message) -> io::Result<ConnKey> {
        if message.kind == Kind::Unsubscribe
            && let Some(owner) = self.subscription_owner(message.request)
        {
            return Ok(match owner {
                ConnKey::Ordinary => ConnKey::Ordinary,
                ConnKey::Partition(p) if self.has_attached_slot(p) => ConnKey::Partition(p),
                ConnKey::Partition(_) => ConnKey::Ordinary,
            });
        }
        if !self.affine {
            return Ok(ConnKey::Ordinary);
        }
        let ceiling = self.attached_frame_ceiling();
        let req_id_for_fit = if message.kind == Kind::Unsubscribe {
            message.request
        } else {
            self.next_request
        };
        if !message_fits_frame(
            message,
            &self.settings.credential,
            self.ordinary.supports_promises(),
            ceiling,
            req_id_for_fit,
        ) {
            return Ok(ConnKey::Ordinary);
        }
        let Some(partition) = self.target_partition_for_message(message) else {
            return Ok(ConnKey::Ordinary);
        };
        if self.ensure_attached(partition) {
            Ok(ConnKey::Partition(partition))
        } else {
            Ok(ConnKey::Ordinary)
        }
    }

    /// Looks up which connection owns an active or pending subscription id.
    fn subscription_owner(&self, request: RequestId) -> Option<ConnKey> {
        self.sub_conns
            .get(&request)
            .or_else(|| self.pending_subs.get(&request))
            .copied()
    }

    /// Whether `partition` currently holds an open attached connection slot
    /// (as opposed to a backoff entry or absent slot).
    fn has_attached_slot(&self, partition: PartitionId) -> bool {
        matches!(self.slots.get(&partition), Some(Slot::Attached(_)))
    }

    /// Computes the owning partition for `message`.
    fn target_partition_for_message(&self, message: &Message) -> Option<PartitionId> {
        match message.kind {
            Kind::WaitDurable | Kind::Boundaries => message
                .after
                .as_ref()
                .map(|a| a.position().partition)
                .filter(|&p| self.partitions().is_some_and(|n| p < n)),
            _ => self.partition_of(&message.key),
        }
    }

    /// Conservative maximum single-frame size any attached connection can
    /// accept, used to bypass lazy attachment for obviously oversized frames.
    fn attached_frame_ceiling(&self) -> usize {
        self.ordinary
            .limits()
            .max_frame
            .min(zr_wire::frame::ATTACHED_MAX_FRAME)
    }

    /// Ensures `partition` has a live attached connection if it is not backed
    /// off, returning `true` when `Slot::Attached` is ready for use.
    fn ensure_attached(&mut self, partition: PartitionId) -> bool {
        if !self.affine {
            return false;
        }
        let has_subs = self.has_subs_on(ConnKey::Partition(partition));
        let extra = self.extra_for(ConnKey::Partition(partition));
        let need_drop = match self.slots.get_mut(&partition) {
            Some(Slot::Attached(conn)) => {
                if !has_subs
                    && ((conn.is_idle_clean() && conn.probe_idle_closed_with(Some(extra)))
                        || (conn.is_over() && !conn.has_reconnect() && conn.waiting() == 0))
                {
                    true
                } else {
                    return true;
                }
            }
            Some(Slot::BackedOff { until, .. }) => {
                if Instant::now() < *until {
                    return false;
                }
                false
            }
            None => false,
        };
        if need_drop {
            self.drop_slot(partition);
        }
        if !self.slots.contains_key(&partition) && self.slots.len() >= MAX_AFFINE_SLOTS {
            return false;
        }
        let prev_backoff = match self.slots.get(&partition) {
            Some(Slot::BackedOff { backoff, .. }) => Some(*backoff),
            _ => None,
        };
        match self.dial_and_attach(partition) {
            Ok(Some(conn)) => {
                self.slots.insert(partition, Slot::Attached(Box::new(conn)));
                true
            }
            Ok(None) | Err(_) => {
                let next = match prev_backoff {
                    None => self.settings.attach_backoff,
                    Some(prev) => prev.saturating_mul(2).min(self.settings.max_attach_backoff),
                };
                let until = Instant::now()
                    .checked_add(next)
                    .unwrap_or_else(Instant::now);
                self.slots.insert(
                    partition,
                    Slot::BackedOff {
                        until,
                        backoff: next,
                    },
                );
                false
            }
        }
    }

    /// Dials a fresh connection to the server, attempts `ATTACH(partition)`,
    /// and applies mirrored settings when accepted.
    fn dial_and_attach(&self, partition: PartitionId) -> io::Result<Option<Client>> {
        let mut conn = self.dial_new()?;
        if let Some(read) = self.settings.read_timeout {
            conn.set_read_timeout(Some(read))?;
        }
        if let Some(write) = self.settings.write_timeout {
            conn.set_write_timeout(Some(write))?;
        }
        if !conn.supports_affine() {
            return Ok(None);
        }
        let attached = conn.attach(partition)?;
        if !attached.is_ok() {
            return Ok(None);
        }
        self.apply_settings(&mut conn)?;
        Ok(Some(conn))
    }

    /// Dials a fresh unattached connection with the configured transport and
    /// `ClientConfig`.
    fn dial_new(&self) -> io::Result<Client> {
        let timeout = self.settings.connect_timeout.unwrap_or(HELLO_WAIT);
        let deadline = Instant::now().checked_add(timeout);
        let config = self.settings.config.clone();
        let conn = match &self.target {
            DialTarget::Plain(addr) => {
                let stream = TcpStream::connect_timeout(addr, timeout)?;
                let hello_wait = deadline.map_or(timeout, left_until);
                Client::plain(stream, config, hello_wait)?
            }
            #[cfg(feature = "tls")]
            DialTarget::Tls {
                addr,
                name,
                settings,
            } => {
                let stream = TcpStream::connect_timeout(addr, timeout)?;
                Client::over_tls(stream, name.clone(), Arc::clone(settings), config, deadline)?
            }
        };
        if let Some(expected) = self.pinned_cluster {
            conn.with_cluster(expected)
        } else if let Some(unexpected) = conn.cluster_id() {
            // If the initial ordinary connection advertised no `cluster_id`,
            // refuse a later socket that suddenly belongs to a formatted fleet.
            Err(cluster_mismatch_error(
                Some(self.target.addr()),
                0,
                Some(unexpected),
            ))
        } else {
            Ok(conn)
        }
    }

    /// Mirrors all configured client settings onto `conn`.
    fn apply_settings(&self, conn: &mut Client) -> io::Result<()> {
        conn.set_autoflush(self.settings.autoflush);
        if !self.settings.credential.is_empty() {
            conn.set_credential(self.settings.credential.clone());
        }
        conn.set_read_timeout(self.settings.read_timeout)?;
        conn.set_write_timeout(self.settings.write_timeout)?;
        conn.set_keepalive(self.settings.keepalive)?;
        conn.set_pong_wait(self.settings.pong_wait)?;
        conn.set_max_queued(self.settings.max_queued);
        conn.set_max_queued_bytes(self.settings.max_queued_bytes);
        conn.set_max_read_ahead(self.settings.max_read_ahead);
        if let Some(within) = self.settings.reconnect {
            conn.set_reconnect(Some(within))?;
        }
        Ok(())
    }

    /// Ensures the ordinary connection has not been closed for idleness before
    /// writing a new request.
    fn ensure_ordinary(&mut self) -> io::Result<()> {
        let extra = self.extra_for(ConnKey::Ordinary);
        if self.ordinary.is_idle_clean()
            && !self.has_subs_on(ConnKey::Ordinary)
            && self.ordinary.probe_idle_closed_with(Some(extra))
        {
            self.refresh_ordinary()?;
        }
        Ok(())
    }

    /// Replaces a dead/idle-closed ordinary connection with a fresh one.
    fn refresh_ordinary(&mut self) -> io::Result<()> {
        let mut fresh = self.dial_new()?;
        self.apply_settings(&mut fresh)?;
        if let Some(partitioner) = derive_partitioner(&fresh) {
            self.partitioner = Some(partitioner);
        }
        self.affine = fresh.supports_affine() && self.partitioner.is_some();
        self.ordinary = fresh;
        Ok(())
    }

    fn conn_ref(&self, key: ConnKey) -> Option<&Client> {
        match key {
            ConnKey::Ordinary => Some(&self.ordinary),
            ConnKey::Partition(p) => match self.slots.get(&p) {
                Some(Slot::Attached(conn)) => Some(conn.as_ref()),
                _ => None,
            },
        }
    }

    fn conn_mut(&mut self, key: ConnKey) -> Option<&mut Client> {
        match key {
            ConnKey::Ordinary => Some(&mut self.ordinary),
            ConnKey::Partition(p) => match self.slots.get_mut(&p) {
                Some(Slot::Attached(conn)) => Some(conn.as_mut()),
                _ => None,
            },
        }
    }

    fn sync_ordinary_ids(&mut self) {
        let next = self.ordinary.next_request();
        let last = self.ordinary.last_request();
        self.advance_ids(next, last);
    }

    fn advance_ids(&mut self, next: RequestId, last: RequestId) {
        self.next_request = self.next_request.max(next).max(1);
        if last != 0 {
            self.last_request = last;
        }
    }

    fn note_sent(&mut self, key: ConnKey, kind: Kind, request: RequestId) {
        match kind {
            Kind::Subscribe => {
                self.pending_subs.insert(request, key);
            }
            Kind::Unsubscribe => {
                self.ending_subs.insert(request, key);
            }
            _ => {}
        }
        let count = self.in_flight.entry(key).or_insert(0);
        if *count == 0 {
            self.send_order.push_back(key);
        }
        *count = count.saturating_add(1);
    }

    fn observe_outbound(&mut self, key: ConnKey, outbound: &Outbound) {
        if let ConnKey::Partition(partition) = key
            && self
                .conn_ref(key)
                .is_some_and(|c| c.attached_partition() == Some(partition))
            && outbound
                .reply
                .position()
                .is_some_and(|pos| pos.partition != partition)
        {
            self.misrouted += 1;
        }
        match &outbound.reply {
            Reply::Subscribed { .. } => {
                if let Some(owner) = self.pending_subs.remove(&outbound.request) {
                    self.sub_conns.insert(outbound.request, owner);
                    self.decrement_in_flight(owner);
                }
            }
            Reply::Push { .. } => {}
            _ => {
                let was_pending_sub = self.pending_subs.remove(&outbound.request).is_some();
                let was_ending = self.ending_subs.remove(&outbound.request).is_some();
                let was_active_sub = matches!(
                    outbound.reply,
                    Reply::Unsubscribed | Reply::Lagged { .. } | Reply::Refused(_)
                ) && self.sub_conns.remove(&outbound.request).is_some();
                // Unsolicited termination (`Lagged` or `Refused`) of an
                // already-active subscription has no matching `in_flight`
                // counter to decrement.
                let unsolicited_sub_end = was_active_sub && !was_pending_sub && !was_ending;
                if !unsolicited_sub_end {
                    self.decrement_in_flight(key);
                }
            }
        }
    }

    fn observe_recv_error(&mut self, key: ConnKey, error: &io::Error) {
        if let Some(req) = outcome_unknown_request(error) {
            self.pending_subs.remove(&req);
            self.ending_subs.remove(&req);
            self.decrement_in_flight(key);
        }
    }

    fn decrement_in_flight(&mut self, key: ConnKey) {
        if let Some(count) = self.in_flight.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.in_flight.remove(&key);
            }
        }
        while let Some(&front) = self.send_order.front() {
            if self.in_flight.contains_key(&front) {
                break;
            }
            self.send_order.pop_front();
        }
    }

    fn has_subs_on(&self, key: ConnKey) -> bool {
        self.sub_conns.values().any(|&k| k == key) || self.pending_subs.values().any(|&k| k == key)
    }

    fn open_keys(&self) -> Vec<ConnKey> {
        let mut keys = Vec::with_capacity(1 + self.slots.len());
        keys.push(ConnKey::Ordinary);
        for (&partition, slot) in &self.slots {
            if matches!(slot, Slot::Attached(_)) {
                keys.push(ConnKey::Partition(partition));
            }
        }
        keys
    }

    fn active_candidates(&self, keys: &[ConnKey]) -> Vec<ConnKey> {
        let mut out = Vec::new();
        for &key in keys {
            let active = self.in_flight.contains_key(&key)
                || self.has_subs_on(key)
                || self
                    .conn_ref(key)
                    .is_some_and(|c| c.waiting() > 0 || c.is_down());
            if active {
                out.push(key);
            }
        }
        if out.is_empty() { keys.to_vec() } else { out }
    }

    fn cleanup_if_dead(&mut self, key: ConnKey) {
        if let ConnKey::Partition(partition) = key
            && self
                .conn_ref(key)
                .is_some_and(|c| c.is_over() && !c.has_reconnect() && c.waiting() == 0)
        {
            self.drop_slot(partition);
        }
    }

    fn drop_slot(&mut self, partition: PartitionId) {
        let key = ConnKey::Partition(partition);
        self.slots.remove(&partition);
        self.in_flight.remove(&key);
        self.sub_conns.retain(|_, owner| *owner != key);
        self.pending_subs.retain(|_, owner| *owner != key);
        self.ending_subs.retain(|_, owner| *owner != key);
        self.send_order.retain(|&k| k != key);
    }
}

/// Requests in flight across an [`AffineClient`], bounded to at most a set
/// number of unanswered requests at a time.
///
/// Created by [`AffineClient::pipeline`]. Mirrors [`Pipeline`](crate::Pipeline)
/// while distributing each request and batch over the owning partition's
/// attached connection (or the ordinary connection when over attached limits).
///
/// What arrives while `send` or `send_batch` waits for room is kept, in
/// order, for `recv`. As with [`Pipeline`](crate::Pipeline), what is kept
/// shares a strict combined budget with the ordinary connection and all
/// attached partition connections: once the total replies and pushes waiting
/// to be received reach [`AffineClient::set_max_queued`] or
/// [`AffineClient::set_max_queued_bytes`], decoding stops (leaving unread
/// bytes buffered safely on the sockets) and `send` fails with
/// [`io::ErrorKind::WouldBlock`] until the caller receives. When the global
/// queue is empty, at least one item is always decoded so a single oversized
/// frame never deadlocks.
#[derive(Debug)]
pub struct AffinePipeline<'a> {
    client: &'a mut AffineClient,
    max: usize,
    open: HashMap<RequestId, (usize, ConnKey)>,
    in_flight: usize,
    counted: HashMap<RequestId, usize>,
    before: usize,
}

impl AffinePipeline<'_> {
    /// Maximum number of requests allowed in flight at once.
    pub fn max_in_flight(&self) -> usize {
        self.max
    }

    /// Number of requests sent through this pipeline that have not yet been
    /// answered.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Number of replies and pushes waiting to be received across all
    /// connections.
    pub fn waiting(&self) -> usize {
        self.client.waiting()
    }

    /// Queues one message once there is room under
    /// [`max_in_flight`](AffinePipeline::max_in_flight) and returns its
    /// globally unique request id.
    pub fn send(&mut self, message: Message) -> io::Result<RequestId> {
        self.make_room(1)?;
        let (request, owner) = self.client.send_tracked(message)?;
        self.opened(request, owner);
        Ok(request)
    }

    /// Queues a batch of messages (split per partition and attached limits)
    /// once there is room under
    /// [`max_in_flight`](AffinePipeline::max_in_flight).
    ///
    /// If a multi-connection batch fails partway through, every prefix chunk
    /// that was already queued on a connection is still tracked in
    /// [`in_flight`](AffinePipeline::in_flight) so its replies can be drained.
    pub fn send_batch(&mut self, messages: &mut [Message]) -> io::Result<()> {
        self.make_room(messages.len())?;
        let mut sent = Vec::with_capacity(messages.len());
        let res = self.client.send_batch_tracked(messages, &mut sent);
        for (request, owner) in sent {
            self.opened(request, owner);
        }
        if res.is_err() {
            self.prune_dead_connections();
        }
        res
    }

    /// Returns the next reply or push from any connection, waiting if none has
    /// arrived yet.
    pub fn recv(&mut self) -> io::Result<Outbound> {
        if let Some(outbound) = self.client.stashed.pop() {
            if self.before > 0 {
                self.before -= 1;
            } else if answers(&outbound.reply) && !self.uncount(outbound.request) {
                self.answered(outbound.request);
            }
            return Ok(outbound);
        }
        match self.client.recv_wire() {
            Ok(outbound) => {
                if answers(&outbound.reply) {
                    self.answered(outbound.request);
                }
                Ok(outbound)
            }
            Err(error) => {
                if let Some(req) = outcome_unknown_request(&error) {
                    self.answered(req);
                }
                self.prune_dead_connections();
                Err(error)
            }
        }
    }

    /// Waits until `n` more requests fit under the limit, keeping what
    /// arrives meanwhile for `recv`. The combined count and bytes across
    /// `stashed`, the ordinary connection, and all attached connections are
    /// enforced strictly on every read and decode; once full, `make_room` fails
    /// with [`io::ErrorKind::WouldBlock`] with unread bytes left safely on
    /// their sockets.
    fn make_room(&mut self, n: usize) -> io::Result<()> {
        let most = self.max.saturating_sub(n);
        while self.in_flight > most {
            self.client.room_to_wait()?;
            let outbound = match self.client.recv_wire() {
                Ok(outbound) => outbound,
                Err(error) => {
                    if let Some(req) = outcome_unknown_request(&error) {
                        self.answered(req);
                    }
                    self.prune_dead_connections();
                    return Err(error);
                }
            };
            if answers(&outbound.reply) && self.open.contains_key(&outbound.request) {
                self.answered(outbound.request);
                *self.counted.entry(outbound.request).or_insert(0) += 1;
            }
            self.client.stashed.push(outbound);
        }
        Ok(())
    }

    fn opened(&mut self, request: RequestId, owner: ConnKey) {
        self.open
            .entry(request)
            .and_modify(|(count, _)| *count += 1)
            .or_insert((1, owner));
        self.in_flight += 1;
    }

    fn uncount(&mut self, request: RequestId) -> bool {
        let Some(count) = self.counted.get_mut(&request) else {
            return false;
        };
        *count -= 1;
        if *count == 0 {
            self.counted.remove(&request);
        }
        true
    }

    fn answered(&mut self, request: RequestId) {
        if let Some((count, _)) = self.open.get_mut(&request) {
            *count -= 1;
            if *count == 0 {
                self.open.remove(&request);
            }
            self.in_flight -= 1;
        }
    }

    /// Removes tracked in-flight requests whose owning connection has died and
    /// been dropped (so callers draining remaining live partitions never hang
    /// waiting on a dead connection).
    fn prune_dead_connections(&mut self) {
        let mut dropped = 0usize;
        let client = &*self.client;
        self.open.retain(|req, (count, owner)| {
            let alive = match *owner {
                ConnKey::Ordinary => {
                    !client.ordinary.is_over()
                        || client.ordinary.has_reconnect()
                        || client.ordinary.waiting() > 0
                }
                ConnKey::Partition(p) => matches!(client.slots.get(&p), Some(Slot::Attached(_))),
            };
            if !alive {
                dropped += *count;
                self.counted.remove(req);
            }
            alive
        });
        self.in_flight = self.in_flight.saturating_sub(dropped);
    }
}

/// Builds a [`Partitioner`] from `client`'s server hello, defaulting to
/// [`RoutingHash::Hash64`] when the listener did not advertise a routing seed.
fn derive_partitioner(client: &Client) -> Option<Partitioner> {
    let hello = client.server_hello()?;
    let count = hello
        .partitions
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0)?;
    let routing = hello.routing.unwrap_or(RoutingHash::Hash64);
    let rule = hello.effective_partition_rule();
    Partitioner::with_routing_hash(count, routing)
        .with_rule(rule)
        .ok()
}

/// Returns the single lost request id if `error` is a per-request
/// [`ClientError::OutcomeUnknown`].
fn outcome_unknown_request(error: &io::Error) -> Option<RequestId> {
    match error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
    {
        Some(ClientError::OutcomeUnknown {
            request: Some(req), ..
        }) => Some(*req),
        _ => None,
    }
}

/// Whether `error` is a server idle-timeout `GOAWAY(ShuttingDown)` closing an
/// idle connection before reading any newly sent frame.
fn is_idle_goaway(error: &io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<ClientError>()),
        Some(ClientError::GoneAway {
            code: RefusalCode::ShuttingDown,
            detail,
        }) if detail.contains("idle")
    )
}

/// Returns whether `message` (with `default_cred` stamped if `message.credential`
/// is empty and `request_id` assigned when `message.kind != Kind::Unsubscribe`)
/// fits inside a `MESSAGE` frame of at most `max_frame` bytes.
fn message_fits_frame(
    message: &Message,
    default_cred: &[u8],
    promised: bool,
    max_frame: usize,
    request_id: RequestId,
) -> bool {
    let cred_len = if message.credential.is_empty() {
        default_cred.len()
    } else {
        message.credential.len()
    };
    let raw_min = 1usize
        .saturating_add(message.name.len())
        .saturating_add(message.key.len())
        .saturating_add(cred_len)
        .saturating_add(message.payload.len());
    if raw_min > max_frame {
        return false;
    }
    let upper = 1usize.saturating_add(zr_gateway::codec::max_message_len(
        message.name.len(),
        message.key.len(),
        cred_len,
        message.payload.len(),
    ));
    if upper <= max_frame {
        return true;
    }
    let exact_body = exact_message_body_len(message, default_cred, promised, request_id);
    exact_body.saturating_add(1) <= max_frame
}

/// Exact encoded body length of `message` with `default_cred` stamped when
/// `message.credential` is empty and `request_id` applied.
fn exact_message_body_len(
    message: &Message,
    default_cred: &[u8],
    promised: bool,
    request_id: RequestId,
) -> usize {
    let mut buf = Vec::new();
    let mut target = message.clone();
    if target.kind != Kind::Unsubscribe {
        target.request = request_id;
    }
    if target.credential.is_empty() && !default_cred.is_empty() {
        target.credential = Bytes::copy_from_slice(default_cred);
    }
    if promised {
        zr_gateway::codec::encode_message_promised(&target, &mut buf);
    } else {
        zr_gateway::codec::encode_message(&target, &mut buf);
    }
    buf.len()
}

/// Exact encoded body length of one entry inside a `MESSAGE_BATCH` (where
/// `default_cred` is carried once in the batch header rather than stamped onto
/// each entry), using worst-case `max_request_id` for non-unsubscribe messages.
fn exact_batch_entry_body_len(
    message: &Message,
    promised: bool,
    max_request_id: RequestId,
) -> usize {
    let mut buf = Vec::new();
    let mut target = message.clone();
    if target.kind != Kind::Unsubscribe {
        target.request = max_request_id;
    }
    if promised {
        zr_gateway::codec::encode_message_promised(&target, &mut buf);
    } else {
        zr_gateway::codec::encode_message(&target, &mut buf);
    }
    buf.len()
}

/// Splits `indices` into sub-batches that satisfy `limits.max_batch`,
/// `limits.max_batch_frame`, and `limits.max_frame`, returning `(chunks,
/// overflow)` where `overflow` holds entries that cannot fit even as a
/// single-entry batch under `limits`.
fn split_batch_indices(
    messages: &[Message],
    indices: &[usize],
    shared_cred: &[u8],
    limits: &FrameLimits,
    promised: bool,
    max_request_id: RequestId,
) -> (Vec<Vec<usize>>, Vec<usize>) {
    let max_batch = limits.max_batch.min(zr_wire::frame::MAX_BATCH);
    if max_batch == 0 {
        return (Vec::new(), indices.to_vec());
    }
    // 1 byte frame type + 2 bytes entry count + 2 bytes shared credential len + shared credential.
    let header_len = 5usize.saturating_add(shared_cred.len());
    let mut chunks: Vec<Vec<usize>> = Vec::new();
    let mut overflow: Vec<usize> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    let mut current_bytes = header_len;

    for &idx in indices {
        let msg = &messages[idx];
        let upper_body = zr_gateway::codec::max_message_len(
            msg.name.len(),
            msg.key.len(),
            msg.credential.len(),
            msg.payload.len(),
        );
        // Compute exact body length only when the conservative upper bound
        // approaches either the single-message or batch-frame ceiling.
        let body_len = if upper_body.saturating_add(1) > limits.max_frame
            || current_bytes.saturating_add(4).saturating_add(upper_body) > limits.max_batch_frame
        {
            exact_batch_entry_body_len(msg, promised, max_request_id)
        } else {
            upper_body
        };
        let entry_wire = 4usize.saturating_add(body_len);
        // Entry cannot fit alone on this connection's batch limits.
        if body_len.saturating_add(1) > limits.max_frame
            || header_len.saturating_add(entry_wire) > limits.max_batch_frame
        {
            overflow.push(idx);
            continue;
        }
        if !current.is_empty()
            && (current.len() >= max_batch
                || current_bytes.saturating_add(entry_wire) > limits.max_batch_frame)
        {
            chunks.push(std::mem::take(&mut current));
            current_bytes = header_len;
        }
        current.push(idx);
        current_bytes = current_bytes.saturating_add(entry_wire);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    (chunks, overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send<T: Send>() {}

    #[test]
    fn affine_client_is_send() {
        assert_send::<AffineClient>();
    }

    #[test]
    fn default_attach_backoff_constants_match_design() {
        assert_eq!(DEFAULT_ATTACH_BACKOFF, Duration::from_secs(1));
        assert_eq!(MAX_ATTACH_BACKOFF, Duration::from_secs(30));
    }

    #[test]
    fn message_fits_frame_matches_wire_encoder_across_boundary() {
        let max_frame = zr_wire::frame::ATTACHED_MAX_FRAME;
        for req_id in [1u64, 128, 1_000_000] {
            for cred in [&b""[..], &b"bearer-token-1234"[..]] {
                for payload_len in [
                    0usize,
                    1024,
                    max_frame - 120,
                    max_frame - 64,
                    max_frame - 32,
                    max_frame - 20,
                    max_frame - 10,
                    max_frame,
                    max_frame + 1,
                ] {
                    let msg = Message::command(0, "memo", "acct-1", vec![b'a'; payload_len]);
                    let fits = message_fits_frame(&msg, cred, false, max_frame, req_id);
                    let mut stamped = msg.clone();
                    stamped.request = req_id;
                    if !cred.is_empty() {
                        stamped.credential = Bytes::copy_from_slice(cred);
                    }
                    let mut wire = Vec::new();
                    let encoded =
                        zr_wire::frame::put_message(&mut wire, &stamped, max_frame).is_ok();
                    assert_eq!(
                        fits,
                        encoded,
                        "mismatch for req_id={req_id}, payload_len={payload_len}, cred_len={}",
                        cred.len()
                    );
                }
            }
        }
    }

    #[test]
    fn split_batch_indices_respects_max_batch_and_max_batch_frame_and_overflows_large_items() {
        let limits = FrameLimits {
            max_frame: 128,
            max_blob_frame: 0,
            max_batch_frame: 220,
            max_batch: 2,
        };
        let messages = [
            Message::command(0, "deposit", "k1", "1"),
            Message::command(0, "deposit", "k2", "2"),
            Message::command(0, "deposit", "k3", "3"),
            Message::command(0, "memo", "k4", vec![b'x'; 200]),
        ];
        let indices = [0, 1, 2, 3];
        let (chunks, overflow) = split_batch_indices(&messages, &indices, b"", &limits, false, 4);
        assert_eq!(overflow, [3]);
        assert_eq!(chunks, [vec![0, 1], vec![2]]);
    }

    #[cfg(unix)]
    #[test]
    fn idle_recv_with_two_attached_subscriptions_uses_one_poll_wait_and_wakes_immediately() {
        use std::io::Read as _;
        use std::io::Write as _;
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};
        use std::thread;
        use zr_wire::frame::{self, ClientFrame, Direction, FrameDecoder, ServerHello};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let push_conn: Arc<Mutex<Option<TcpStream>>> = Arc::new(Mutex::new(None));
        let push_conn_srv = Arc::clone(&push_conn);
        let sub_req_p1: Arc<Mutex<Option<RequestId>>> = Arc::new(Mutex::new(None));
        let sub_req_p1_srv = Arc::clone(&sub_req_p1);

        let srv = thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let push_conn = Arc::clone(&push_conn_srv);
                let sub_req_p1 = Arc::clone(&sub_req_p1_srv);
                handlers.push(thread::spawn(move || {
                    let mut preface = [0u8; zr_wire::PREFACE.len()];
                    if stream.read_exact(&mut preface).is_err() {
                        return;
                    }
                    let mut dec = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
                    let mut buf = [0u8; 4096];
                    let mut pending = Vec::new();
                    let mut attached: Option<PartitionId> = None;
                    loop {
                        let n = match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        pending.extend_from_slice(&buf[..n]);
                        let mut input = pending.as_slice();
                        while let Ok(Some(raw)) = dec.decode(&mut input) {
                            match ClientFrame::parse(raw).unwrap() {
                                ClientFrame::Ping(_) => {
                                    let mut hello = ServerHello::new();
                                    hello.capabilities =
                                        zr_wire::frame::CAPABILITIES | zr_wire::frame::CAP_AFFINE;
                                    hello.partitions = Some(2);
                                    let mut out = Vec::new();
                                    frame::put_server_hello(&mut out, &hello).unwrap();
                                    stream.write_all(&out).unwrap();
                                }
                                ClientFrame::Attach { partition: p } => {
                                    attached = Some(p);
                                    let mut out = Vec::new();
                                    frame::put_attached(
                                        &mut out,
                                        &zr_wire::frame::Attached::ok(p, FrameLimits::default()),
                                    )
                                    .unwrap();
                                    stream.write_all(&out).unwrap();
                                }
                                ClientFrame::Message(msg) if msg.kind == Kind::Subscribe => {
                                    let p = attached.unwrap_or(0);
                                    let mut out = Vec::new();
                                    frame::put_outbound(
                                        &mut out,
                                        &Outbound::new(
                                            msg.request,
                                            Reply::Subscribed {
                                                mark: Mark::whole(Position {
                                                    partition: p,
                                                    lsn: Lsn(1),
                                                }),
                                            },
                                        ),
                                        usize::MAX,
                                    )
                                    .unwrap();
                                    stream.write_all(&out).unwrap();
                                    if p == 1 {
                                        *sub_req_p1.lock().unwrap() = Some(msg.request);
                                        *push_conn.lock().unwrap() =
                                            Some(stream.try_clone().unwrap());
                                    }
                                }
                                _ => {}
                            }
                        }
                        let consumed = pending.len() - input.len();
                        pending.drain(..consumed);
                    }
                }));
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let mut affine = AffineClient::connect(addr).unwrap();
        affine.set_keepalive(None).unwrap();
        assert_eq!(affine.warm().unwrap(), 2);
        let p = affine.partitioner().unwrap();
        let k0 = (0..10_000u32)
            .map(|i| format!("k-{i}"))
            .find(|k| p.partition_of(k.as_bytes()) == 0)
            .unwrap();
        let k1 = (0..10_000u32)
            .map(|i| format!("k-{i}"))
            .find(|k| p.partition_of(k.as_bytes()) == 1)
            .unwrap();
        let (_s0, _) = affine.subscribe(k0).unwrap();
        let (s1, _) = affine.subscribe(k1).unwrap();
        affine
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();

        affine.recv_poll_waits = 0;
        let started = Instant::now();
        let err = affine.recv().unwrap_err();
        let elapsed = started.elapsed();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(elapsed >= Duration::from_millis(120), "elapsed {elapsed:?}");
        assert_eq!(
            affine.recv_poll_waits, 1,
            "idle recv should block in 1 poll wait, got {}",
            affine.recv_poll_waits
        );

        affine
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut writer = push_conn.lock().unwrap().take().unwrap();
        let req_id = sub_req_p1.lock().unwrap().unwrap();
        assert_eq!(req_id, s1);
        let pusher = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            let mut out = Vec::new();
            frame::put_outbound(
                &mut out,
                &Outbound::new(
                    req_id,
                    Reply::Push {
                        topic: Bytes::from_static(b"t"),
                        place: zr_core::Place::whole(Position {
                            partition: 1,
                            lsn: Lsn(2),
                        }),
                        body: Bytes::from_static(b"wake"),
                    },
                ),
                usize::MAX,
            )
            .unwrap();
            writer.write_all(&out).unwrap();
            writer.flush().unwrap();
        });

        affine.recv_poll_waits = 0;
        let wake_start = Instant::now();
        let got = affine.recv().unwrap();
        let wake_elapsed = wake_start.elapsed();
        pusher.join().unwrap();
        assert_eq!(got.request, s1);
        assert_eq!(affine.recv_poll_waits, 1);
        assert!(
            wake_elapsed < Duration::from_secs(10),
            "push wake took {wake_elapsed:?}"
        );

        drop(affine);
        drop(srv);
    }
}
