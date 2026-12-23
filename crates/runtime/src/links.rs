//! The links between the replicas of a group.
//!
//! The replica of a partition on one node talks to the same partition's
//! replica on every other node of its group. The messages of all the
//! partitions of a node go over one set of links, since each message says
//! which partition it is for. A link only carries bytes, a message at a
//! time; the runtime encodes and decodes them.
//!
//! [`PeerLinks`] is what the runtime asks of the links, so that a test or a
//! simulator can carry the messages its own way. [`TcpLinks`] carries them
//! over TCP, with a thread for each peer it sends to and one for each
//! connection it reads from. Given a [`LinkSecurity`], they first set up
//! each connection with it: `zero-rs-server`'s TLS links, the links for a
//! group across hosts, do so to encrypt every connection and prove which
//! replica is at each end (D392). Without one, as [`TcpLinks::new`] makes
//! them, they are plain TCP, the choice for a network the group trusts
//! (D351).
//!
//! Nothing a link holds grows without limit. Each peer has a queue bounded by
//! both a set number of messages ([`LinkConfig::queue`]) and, for the protocol
//! class, a set number of bytes ([`LinkConfig::protocol_max_bytes`]); control
//! and bulk classes have their own count and byte bounds. A message that finds
//! its queue full is dropped, as a network may drop it: the protocol sends
//! again what matters. A peer that cannot be reached is tried again after a
//! pause that doubles, up to [`LinkConfig::max_backoff`], and what is sent to
//! it meanwhile is dropped.
//!
//! Every connection between two nodes opens with a hello, each way: the
//! node that dials sends its own, and the node that takes the connection
//! answers with its own once it has read it. A hello says the cluster, the
//! node, the replica it is meant for, the lowest and highest versions of
//! the peer protocol, the messages replicas send each other, that the node
//! speaks ([`LinkConfig::versions`]), and how it places keys, its number
//! of partitions and the fingerprint of its routing seed
//! ([`KeyPlacement`], from [`Inbound::placement`]). A link speaks the
//! highest version both its nodes speak, which each end works out alone
//! from the two hellos, and its messages are encoded at that version
//! ([`PeerLinks::versions`]). A link whose nodes speak no version in
//! common, are of other clusters, place keys otherwise, or that reached
//! another node than the one dialled, is refused at both ends, counted,
//! and recorded with why ([`TcpLinks::refusals`]): a node that takes a
//! connection whose hello is meant for another replica refuses it before
//! the connection proves anything there, so that a dialler with a wrong
//! list of peers cannot take the place of a live connection; one that
//! places keys otherwise is also counted in [`LinkStats::misplaced`] and
//! named to the node ([`Inbound::peer_refused`]). Two replicas that placed
//! keys otherwise would hold a key in different partitions, so they never
//! exchange a message. A hello is no proof: over plain TCP whoever can
//! reach the port can send any, so it guards against a replica started
//! with the wrong settings, not against an impostor. On the wire a hello
//! is a frame of the node, not a message of a partition, as bit 31 of its
//! length says: the length, then its kind (1, a hello) and the version of
//! the kind (1), the CRC-32C of what follows, the cluster (eight bytes),
//! the node (two), the replica it is meant for (two), and the lowest and
//! highest versions (two each), every number little-endian, then fields of
//! an identifier, a length and a value, which a node that does not know
//! them skips: field 1 carries the listening address the dialler says
//! (`"host:port"`, 1 to 128 ASCII bytes, omitted in answers and when unset),
//! field 2 carries the key placement (12 bytes: partition count, four bytes,
//! and routing seed fingerprint, eight), and field 3 carries the dialler's
//! keep-alive period in milliseconds (eight bytes, little-endian, at least
//! one, omitted in answers and when disabled). An answer hello is 40 bytes
//! in all (26 with no field). Before its hello, a connection that sends
//! anything but a frame of the node of at most 1024 bytes — including a
//! frame of length 0 — is refused as [`LinkRefusal::NoHello`], so that a
//! hello has room for the fields later releases add and a connection that
//! has proved nothing makes a node hold no more than that. After its hello,
//! a frame of length 0 (a keep-alive) and a frame of the node of a kind this
//! node does not know are skipped without delivery and counted in
//! [`LinkStats::skipped`]: while a plain connection is still unproven they
//! prove nothing, store no said address and do not extend its two-second
//! setup limit; once the connection is proven each resets the idle timer of
//! three times the keep-alive period the dialler announced.
//!
//! The connections a node takes from its peers are bounded too, and a
//! connection that has not yet proved which replica it is holds less than
//! one that has. Over a [`LinkSecurity`] a connection proves it by its
//! setup, and a hello that names the replica it proved; over plain TCP,
//! where nothing is proved, nothing changes in any table until the first
//! whole message arrives naming the hello's node as its sender (a node named
//! by a record proves its slot without storing a said address; an
//! unconfigured node stays in the unproven pool and may store its said
//! address while the connection lasts). A connection has two seconds to
//! bring its whole setup and its hello (and, over plain TCP, its first whole
//! valid message), however it spaces its bytes; otherwise it is closed
//! and counted as refused. A connection whose peer closes it, or gives up
//! on it, before its whole hello is counted as abandoned instead: a slow
//! start or load shows there, an impostor does not. One address holds at most
//! [`LinkConfig::max_unproven_per_address`] unproven connections in the
//! room there is for them, so connections that say nothing, from one
//! address, cannot keep out the replicas at other addresses. That room is
//! [`LinkConfig::max_inbound`] less the
//! [`LinkConfig::reserved_for_proven`] slots kept for the addresses the
//! group's replicas listen at: when the room is full, or a replica's address
//! holds as many there as it may, a connection from that address takes a
//! kept slot, up to as many at once as there are replicas at that address.
//! So connections from several other addresses cannot keep out a replica
//! that dials from the address it listens at, while a kept slot is left for
//! it: fewer are kept where `max_inbound` is small (see
//! [`LinkConfig::reserved_for_proven`]), and the proven connections of the
//! group hold slots of `max_inbound` too. That is a mitigation, not a
//! proof: an address proves nothing of who sends from it, whoever can send
//! from a replica's address shares its kept slots, and a replica that dials
//! from another address than the one it listens at, as from a host with
//! several addresses, through address translation, or from a temporary
//! IPv6 address, finds none. Over plain TCP a hello that names a replica is
//! believed (D351), so it is no guard against a sender that names one; the
//! connection is then held to that replica, each of its messages naming it
//! as its sender, as over a security.
//!
//! A connection that proves a replica takes the place of that replica's
//! older connection, if one is still read, and closes it: each peer sends
//! over one connection at a time, so a replica that dials anew, after its
//! connection broke without a word reaching this node, does not leave the
//! dead one holding a slot. A proven connection whose dialler announced a
//! keep-alive period ([`LinkConfig::keep_alive`]) is closed quietly,
//! releasing its slot and any said address it supplied, when three times
//! that period passes without a whole frame. Over plain TCP a sender
//! whose hello and first message name a replica takes that replica's place
//! too, and so can cut it off, as it can already speak as it (D351).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
use std::sync::Condvar;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{
    Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_cluster::{PEER_WIRE_CAPS_LEN, PeerWireCaps, Versions};
use zr_core::{PartitionRule, PlacementKeyError, RoutingSeed};

use crate::events::{EventKind, EventLevel, EventSink, OperationalEvent};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
use crate::rdma::control::{ControlFrame, Decoded, KIND_RDMA};
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use crate::rdma::layer::{DirectLane, Layer, PeerDriver, StartParams};
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use crate::rdma::select::{REPEAT_INTERVAL, RdmaCounters, RdmaStats};
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use crate::rdma::session::{
    AtomicCounters, ClassLimits, ClassQueues, DirectPostOutcome, RdmaKeys, TcpWriteBatch,
};
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use crate::rdma::wait::Wake;
#[cfg(all(target_os = "linux", target_env = "gnu"))]
use zr_io::rdma::frame::Lane;

/// Where a node's links hand the messages that arrive, and what they ask of
/// the node: how it places keys, and whom to name when a peer places them
/// otherwise.
pub trait Inbound: Send + Sync + 'static {
    /// Takes one message as it arrived, over a link that speaks `version`
    /// of the peer protocol: the version it was encoded at, and is to be
    /// read at. It must not block: a message that finds no room is dropped.
    fn deliver(&self, version: u16, message: Bytes);

    /// Takes one message as part of a single socket read batch without waking
    /// its destination yet, returning `Some(target)` when `target` should be
    /// woken once the read batch ends via [`wake_batch`](Self::wake_batch).
    ///
    /// The default delegates to [`deliver`](Self::deliver) and returns `None`,
    /// preserving immediate wake semantics for existing implementations.
    fn deliver_deferred(&self, version: u16, message: Bytes) -> Option<u32> {
        self.deliver(version, message);
        None
    }

    /// Wakes each distinct destination returned by
    /// [`deliver_deferred`](Self::deliver_deferred) during one socket read
    /// batch, at most once per destination. `targets` contains deduplicated
    /// identifiers. The default does nothing.
    fn wake_batch(&self, targets: &[u32]) {
        let _ = targets;
    }

    /// How this node places keys, which its links tell each peer as they
    /// connect to it, and hold each peer that connects to them to. A
    /// runtime gives its number of partitions, its routing seed's
    /// fingerprint, and its partition rule. The default,
    /// [`KeyPlacement::default`], is for links tried alone, with no runtime
    /// behind them: it agrees only with itself.
    fn placement(&self) -> KeyPlacement {
        KeyPlacement::default()
    }

    /// A peer that connected and was refused because it places keys
    /// otherwise, named in `why`: where it connected from, the replica it
    /// proved it is if it did, and how each of the two places keys. It
    /// must not block. The default does nothing; a runtime lists what it
    /// is told in [`Health::peers_refused`](crate::Health::peers_refused).
    fn peer_refused(&self, why: String) {
        let _ = why;
    }
}

/// How a node places keys on its partitions: their number, the fingerprint of
/// the routing seed that chooses a key's partition
/// ([`RoutingSeed::fingerprint`]), never the seed, and the [`PartitionRule`]
/// that extracts each key's placement slice. Two replicas of a group that place
/// keys otherwise would hold a key in different partitions, so their links
/// refuse each other.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct KeyPlacement {
    /// The number of partitions.
    pub partitions: u32,
    /// The fingerprint of the routing seed.
    pub fingerprint: u64,
    /// The partition rule that extracts each key's placement slice.
    pub rule: PartitionRule,
}

impl KeyPlacement {
    /// How a node with `partitions` partitions, whose keys `seed` places under
    /// [`PartitionRule::WholeKey`], places keys.
    pub fn new(partitions: u32, seed: RoutingSeed) -> KeyPlacement {
        KeyPlacement {
            partitions,
            fingerprint: seed.fingerprint(),
            rule: PartitionRule::WholeKey,
        }
    }

    /// Returns this placement configured with `rule`, rejecting invalid
    /// [`PartitionRule::Prefix`] field counts outside `1..=4`.
    pub fn with_rule(mut self, rule: PartitionRule) -> Result<KeyPlacement, PlacementKeyError> {
        rule.validate()?;
        self.rule = rule;
        Ok(self)
    }
}

/// The links of one node to the other replicas of its group.
pub trait PeerLinks: Send + Sync + 'static {
    /// Starts carrying messages, and hands what arrives to `inbound`.
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()>;

    /// Gives the links the cluster of the group they carry, before
    /// [`start`](Self::start): the cluster their hello says. Returns, as
    /// the error, the cluster the links' own settings name instead, if they
    /// name another; the runtime then does not start. Links that say no
    /// hello, as in tests, need no cluster and return `Ok`. It has no
    /// default, so that links that wrap others cannot forget to hand it
    /// on, and say no cluster in their hello.
    fn cluster(&self, cluster_id: u64) -> Result<(), u64>;

    /// Queues one message for replica `to`, encoded at `version` of the
    /// peer protocol, the version [`versions`](Self::versions) gave for
    /// that replica. It never blocks. Returns false if the message was
    /// dropped: the link is full or down, or there is no such peer. A
    /// message whose link speaks another version when it is to be written,
    /// having been set up again meanwhile with a peer that now speaks other
    /// versions, is dropped then.
    ///
    /// It must be harmless after [`stop`](Self::stop): the message is
    /// dropped, and the call neither blocks nor panics. A
    /// partition's thread that a shutdown left running may still send as it
    /// ends, after the runtime has stopped the links.
    fn send(&self, to: u16, version: u16, message: Bytes) -> bool;

    /// Sends `messages` to replica `to` in slice order without blocking,
    /// returning how many were accepted (the rest were dropped).
    ///
    /// The default calls [`send`](Self::send) for each message; [`TcpLinks`]
    /// gathers them into one non-blocking write when the direct path is open.
    fn send_batch(&self, to: u16, messages: &[(u16, Bytes)]) -> usize {
        let mut accepted = 0;
        for (version, message) in messages {
            if self.send(to, *version, message.clone()) {
                accepted += 1;
            }
        }
        accepted
    }

    /// Gives the links a default poll-before-sleep duration from the runtime's
    /// profile before [`start`](Self::start). Links configured with an
    /// explicit non-zero [`LinkConfig::spin`] keep their own setting. Does
    /// nothing by default.
    fn set_spin(&self, spin: Duration) {
        let _ = spin;
    }

    /// Tells the links the failure-detection bound derived from the group's
    /// smallest election timeout (`smallest_election_timeout / 2`), called by
    /// the runtime before [`start`](Self::start) so transport retry timers stay
    /// inside that bound. Does nothing by default.
    fn bound_failure_detection(&self, within: Duration) {
        let _ = within;
    }

    /// Attaches an optional structured operational event sink and local node ID
    /// before [`start`](Self::start). Does nothing by default.
    fn set_event_sink(&self, node_id: u64, sink: Arc<dyn EventSink>) {
        let _ = (node_id, sink);
    }

    /// Writes into `into[i]`, for each replica `i` it has room for, the
    /// version of the peer protocol the link to that replica speaks: the
    /// version its last connection agreed, or the highest this node speaks
    /// before any, the version most peers speak while a group is upgraded
    /// one node at a time. What it writes for this node says nothing. Links
    /// that do not agree a version, as in tests, speak the highest of the
    /// newest release, as this default says.
    fn versions(&self, into: &mut [u16]) {
        into.fill(Versions::RELEASED.highest());
    }

    /// The version of the peer protocol the link to replica `node` speaks:
    /// what [`versions`](Self::versions) writes for that replica.
    ///
    /// The default asks [`versions`](Self::versions) for a slice that
    /// reaches `node`, so its cost grows with the node's number. Links that
    /// keep a table of their peers, as [`TcpLinks`] does, answer with one
    /// lookup, and links that wrap others hand the call on.
    fn version(&self, node: u16) -> u16 {
        let at = usize::from(node);
        let mut few = [0u16; 16];
        if at < few.len() {
            self.versions(&mut few);
            return few[at];
        }
        let mut all = vec![0u16; at + 1];
        self.versions(&mut all);
        all[at]
    }

    /// Sets or changes the peer address of `node` (text `"host:port"`, at
    /// most 128 ASCII bytes), or drops `node`'s configured address when
    /// `address` is `None`.
    ///
    /// Called with this node's own number, sets (or clears) the listening
    /// address this node says in its opening hello when dialling peers.
    /// Does nothing by default, for test doubles that hold no table of peers.
    fn peer(&self, node: u16, address: Option<&str>) {
        let _ = (node, address);
    }

    /// Number of distinct remote peers currently registered in this link
    /// table (`0` for in-memory test doubles that hold no OS sockets).
    #[doc(hidden)]
    fn peer_count(&self) -> usize {
        0
    }

    /// Publishes this node's local [`PeerWireCaps`] for announcement in field 5
    /// of subsequent link hellos (`None` omits field 5). Does nothing by
    /// default.
    #[doc(hidden)]
    fn set_local_wire_caps(&self, caps: Option<PeerWireCaps>) {
        let _ = caps;
    }

    /// Returns the last [`PeerWireCaps`] announced in a verified link hello by
    /// replica `node`, if any.
    #[doc(hidden)]
    fn peer_wire_caps(&self, node: u16) -> Option<PeerWireCaps> {
        let _ = node;
        None
    }

    /// Stops carrying messages. The link threads end soon after.
    fn stop(&self);
}

/// A connection between two replicas once it is set up: what a link writes
/// its messages to, or reads them from.
///
/// Its reads and writes time out as the TCP connection under it does, and
/// the link waits a timeout out and tries again. Bytes from the peer that
/// the stream cannot take, such as a TLS record that does not decrypt, are
/// an error of kind [`io::ErrorKind::InvalidData`]: the link closes that
/// connection and counts it as refused.
pub trait LinkStream: Read + Write + Send {
    /// Whether this stream holds buffered outbound bytes (such as TLS
    /// ciphertext or a post-handshake key-update reply) that must be written
    /// to the underlying socket before further progress can be made.
    fn wants_write(&self) -> bool {
        false
    }
}

impl LinkStream for TcpStream {}

/// What sets up each connection between replicas before messages go over
/// it, and proves which replica is at the other end. [`TcpLinks::secured`]
/// runs the links over one.
///
/// Both calls get a TCP connection whose reads time out often, and
/// `give_up`, which says when to stop waiting: the links are stopping, or
/// the setup has taken too long. A security asks it before each read and
/// each write of the setup, and not only when a read has timed out: a peer
/// may send its bytes one at a time, each in time for the next read, or
/// take what is written to it a little at a time, so that a security that
/// asked only before its reads could go on writing in small pieces past the
/// deadline, and past a stop. An error closes the connection and is
/// counted; a node that was dialling tries again after a pause that
/// doubles.
///
/// The stream a setup gives must likewise perform at most one socket read per
/// [`Read::read`] and at most one socket write per [`Write::write`] or
/// [`Write::flush`], returning [`io::ErrorKind::WouldBlock`] or
/// [`io::ErrorKind::TimedOut`] if no plaintext byte became whole or buffered
/// bytes remain to be written: the links look at their deadlines and at a
/// stop between calls, so a stream that looped on the socket would let a
/// trickling or slow-reading peer hold a thread past a deadline or a stop.
///
/// The kind of an error of [`accept`](Self::accept) says who ended the
/// setup. [`io::ErrorKind::UnexpectedEof`],
/// [`ConnectionReset`](io::ErrorKind::ConnectionReset),
/// [`ConnectionAborted`](io::ErrorKind::ConnectionAborted) and
/// [`BrokenPipe`](io::ErrorKind::BrokenPipe) say that the peer closed the
/// connection, or gave up on it, before its setup ended, and the links
/// count it in [`LinkStats::abandoned`]; a security reports a setup its
/// peer turned down, as by an alert, as one of them. Any other kind says
/// that this node would not take the connection, and the links count it
/// in [`LinkStats::refused`].
pub trait LinkSecurity: Send + Sync + 'static {
    /// Sets up a connection this node made to replica `to`. It fails unless
    /// the other end proves it is `to` and has taken the connection.
    fn dial(
        &self,
        to: u16,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<Box<dyn LinkStream>>;

    /// Sets up a connection a peer made to this node, and returns the
    /// replica the peer proved it is. Each message read from the connection
    /// must then name that replica as its sender (D394).
    fn accept(
        &self,
        tcp: TcpStream,
        give_up: &dyn Fn() -> bool,
    ) -> io::Result<(Box<dyn LinkStream>, u16)>;

    /// Optional TLS-exported key source used to seal RDMA frames when a
    /// security is configured without [`RdmaConfig::trusted_fabric`].
    ///
    /// Returns `None` by default, leaving secured links on TCP unless the
    /// fabric is explicitly trusted.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn rdma_keys(&self) -> Option<Arc<dyn RdmaKeys>> {
        None
    }
}

/// How a node chooses whether to use RDMA for peer links.
///
/// The default is [`RdmaMode::Off`] (D591): the links have not yet run on an
/// InfiniBand or RoCE card, so a node takes the RDMA path only when its
/// operator opts in with [`RdmaMode::Auto`] or [`RdmaMode::On`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RdmaMode {
    /// Use a proven hardware device when it is not slower than TCP; stay on
    /// TCP with no error otherwise. Opt-in until the links have run on a
    /// hardware device (D591).
    Auto,
    /// Require a local device at start (refusing startup if unavailable), and
    /// report an error while carrying traffic over TCP for any peer without a
    /// live session.
    On,
    /// Never load or use RDMA. The default.
    #[default]
    Off,
}

/// How the RDMA completion poller waits for completions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RdmaPoll {
    /// Follow the runtime's [`Profile`](crate::Profile): wait on completion
    /// events under frugal, spin then wait under latency.
    #[default]
    Profile,
    /// Poll continuously without sleeping, dedicating one processor core.
    Busy,
}

/// Configuration for RDMA peer links.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RdmaConfig {
    /// Whether RDMA is automatic, required, or disabled; disabled by default.
    pub mode: RdmaMode,
    /// Operator assertion that the fabric is trusted; both sides must enable
    /// this to leave a TLS-backed RDMA session unsealed.
    pub trusted_fabric: bool,
    /// Allow `auto` to use software RDMA providers (intended for testing).
    pub software: bool,
    /// Completion waiting policy.
    pub poll: RdmaPoll,
}

/// Default byte cap on one peer's outbound protocol class queue (64 MiB).
pub const DEFAULT_PROTOCOL_MAX_BYTES: usize = 64 * 1024 * 1024;

/// The limits of [`TcpLinks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkConfig {
    /// How many messages wait for one peer before more are dropped. The
    /// protocol class is also bounded in total buffered bytes by
    /// [`protocol_max_bytes`](Self::protocol_max_bytes); control and bulk
    /// classes carry their own fixed count and byte bounds.
    pub queue: usize,
    /// The most buffered bytes allowed in one peer's outbound protocol class
    /// queue before more protocol messages are dropped and counted in
    /// [`LinkStats::dropped`]. Defaults to `DEFAULT_PROTOCOL_MAX_BYTES`
    /// (64 MiB) and must be at least [`max_message`](Self::max_message):
    /// [`TcpLinks::new`] refuses smaller values.
    pub protocol_max_bytes: usize,
    /// The longest message taken from a peer. A peer that sends a longer
    /// one has its connection closed. It must be less than 2^31, since a
    /// length with bit 31 set is that of a frame of the node:
    /// [`TcpLinks::new`] refuses links whose setting is not.
    pub max_message: usize,
    /// How many connections from peers are read at once. More are closed
    /// as they come. A connection that is not set up within two seconds,
    /// its hello read, is closed and gives its slot back. It must be more
    /// than
    /// [`max_unproven_per_address`](Self::max_unproven_per_address), so that
    /// one address cannot hold every slot: [`TcpLinks::new`] refuses links
    /// whose settings let it, with an error that names both.
    pub max_inbound: usize,
    /// The longest pause before a peer that could not be reached is tried
    /// again.
    pub max_backoff: Duration,
    /// How many connections from one address are read at once, in the room
    /// for connections from any address, before they have proved which
    /// replica they are. More from that address are closed as they come,
    /// and counted in [`LinkStats::refused_per_address`], unless replicas of
    /// the group listen at that address and it has a kept slot left (see
    /// [`reserved_for_proven`](Self::reserved_for_proven)). A connection
    /// proves it over a [`LinkSecurity`] by its setup and a hello that names
    /// the replica it proved, and over plain TCP by a hello and first whole
    /// valid message naming a configured replica of the group, other than
    /// this node; it then no longer counts here (unconfigured plain nodes
    /// stay unproven). 0 is taken as 1.
    pub max_unproven_per_address: usize,
    /// How many of the [`max_inbound`](Self::max_inbound) slots are kept
    /// for the addresses the group's replicas listen at, as the list of
    /// peers gives them. A connection not yet proven from such an address
    /// takes a kept slot when the room for connections from any address is
    /// full, or its address holds as many there as it may, up to as many at
    /// once as there are replicas at that address; each is counted in
    /// [`LinkStats::taken_into_reserve`]. Connections not yet proven from
    /// other addresses never take them. A connection in a kept slot that
    /// proves which replica it is gives the kept slot back and keeps its
    /// slot of `max_inbound`, as any proven connection does, so proven
    /// connections, from any address, leave fewer kept slots free: while
    /// the room is full and every peer holds a proven connection, a replica
    /// that dials anew before its old connection is closed finds a kept
    /// slot only if more are kept than the group has peers (the default of
    /// 16 leaves two in a group of fifteen).
    ///
    /// It is a mitigation, not a proof. An address proves nothing of who
    /// sends from it: whoever can send from a replica's address, as another
    /// process on its host, shares that address's kept slots. A replica
    /// that dials from another address than the one it listens at, as from
    /// a host with several addresses, through address translation, or from
    /// a temporary IPv6 address, finds no kept slot, only the room from any
    /// address.
    ///
    /// The kept slots give way first: fewer are kept where `max_inbound`
    /// would otherwise leave the unproven connections less room than twice
    /// what one address may hold, and none where it has fewer slots than
    /// that, so that one address never holds all the room there is for
    /// unproven connections.
    pub reserved_for_proven: usize,
    /// The versions of the peer protocol this node speaks, which its hello
    /// says. A link speaks the highest version both its nodes speak, and is
    /// refused at both ends if they speak none in common. By default the
    /// versions the newest release speaks, [`Versions::RELEASED`]: a group
    /// is upgraded one node at a time by releases that each speak the
    /// version before theirs too. Versions this build cannot encode are
    /// refused by [`TcpLinks::new`], with an error that names both.
    pub versions: Versions,
    /// The cluster this node is of, which its hello says: a link to a node
    /// of another cluster is refused at both ends. 0 by default, which
    /// leaves it to the group: a runtime gives its links its group's
    /// [`GroupConfig::cluster_id`](crate::GroupConfig::cluster_id) before
    /// they start ([`PeerLinks::cluster`]). A cluster other than 0 must be
    /// the group's, or the runtime does not start; links used without a
    /// runtime say the cluster given here.
    pub cluster_id: u64,
    /// The most peers this node may keep in its table at once, whether named
    /// by configuration ([`PeerLinks::peer`]) or remembered from a proven
    /// connection's said address. A newcomer past this bound is refused and
    /// counted ([`TcpLinks::peers_refused`]); nothing already in the table is
    /// put out.
    pub max_peers: usize,
    /// How often an open outbound connection with nothing to send writes an
    /// empty keep-alive frame (`len == 0`). Announced in field 3 of the
    /// dialler's opening hello (in whole milliseconds, at least 1 ms); the
    /// reader closes the proven connection quietly if three times that
    /// period passes without a whole frame. [`Duration::ZERO`] disables
    /// keep-alives (nothing is announced or sent). Non-zero values under
    /// 1 ms or above `u64::MAX` ms are refused with
    /// [`io::ErrorKind::InvalidInput`]. A keep-alive never opens a new
    /// connection.
    pub keep_alive: Duration,
    /// Whether callers try a non-blocking write straight to a peer's open
    /// socket before falling back to that peer's sender thread.
    ///
    /// Enabled by default (`true`). A direct write runs only when the peer's
    /// outbound queue is empty, no previous partial write or buffered flush is
    /// pending, the peer's write lock is uncontended (`try_lock`), the socket
    /// is ready, and the frame fits the direct-write limit. Callers never
    /// block; partial writes hand their remaining tail bytes to the head of
    /// the sender thread's active write buffer ahead of any queued frame so
    /// frames are never split or interleaved. Uses no idle processor time.
    pub direct_send: bool,
    /// How long a peer link's sender and reader threads poll for more work
    /// right after activity before sleeping.
    ///
    /// [`Duration::ZERO`] by default so idle links use no extra processor
    /// time. When left at zero and attached to a runtime in
    /// [`Profile::Latency`](crate::Profile::Latency), the runtime applies
    /// [`LATENCY_LINK_SPIN`](crate::LATENCY_LINK_SPIN) before starting the
    /// links. Idle poll timeouts never trigger a new spin window.
    pub spin: Duration,
    /// Optional Linux `SO_BUSY_POLL` socket option in microseconds, applied to
    /// both accepted inbound and dialled outbound peer sockets (plain and
    /// secured).
    ///
    /// `0` by default, leaving the socket option unchanged. On Linux, if the
    /// kernel refuses the option (for example `EPERM` or `ENOPROTOOPT`), the
    /// failure is counted in [`LinkStats::busy_poll_unset`] without refusing
    /// the connection or stopping the node. On non-Linux systems any non-zero
    /// value is a no-op counted in [`LinkStats::busy_poll_unset`].
    pub busy_poll_us: u32,
    /// RDMA peer-link settings (off by default, D591; under `Auto` it stays on
    /// TCP with zero extra threads or mapped memory when no usable hardware
    /// device is found).
    pub rdma: RdmaConfig,
}

impl Default for LinkConfig {
    fn default() -> LinkConfig {
        LinkConfig {
            queue: 4096,
            protocol_max_bytes: DEFAULT_PROTOCOL_MAX_BYTES,
            max_message: 4 << 20,
            max_inbound: 64,
            max_backoff: Duration::from_secs(1),
            max_unproven_per_address: 8,
            reserved_for_proven: 16,
            versions: Versions::RELEASED,
            cluster_id: 0,
            max_peers: DEFAULT_MAX_PEERS,
            keep_alive: DEFAULT_KEEP_ALIVE,
            direct_send: true,
            spin: Duration::ZERO,
            busy_poll_us: 0,
            rdma: RdmaConfig::default(),
        }
    }
}

impl LinkConfig {
    /// How many connections not yet proven one address may hold:
    /// `max_unproven_per_address`, with 0 taken as 1.
    fn per_address(&self) -> usize {
        self.max_unproven_per_address.max(1)
    }

    /// How many slots are kept from the connections not yet proven:
    /// `reserved_for_proven`, as many of them as leave those connections
    /// room for two addresses' worth, and none where `max_inbound` is less.
    fn kept(&self) -> usize {
        let two_addresses = self.per_address().saturating_mul(2);
        self.reserved_for_proven
            .min(self.max_inbound.saturating_sub(two_addresses))
    }

    /// How many connections that have not proved which replica they are
    /// may be read at once: `max_inbound` less the kept slots. Once
    /// [`check`](Self::check) has passed, it is always more than one
    /// address may hold.
    fn unproven_room(&self) -> usize {
        self.max_inbound - self.kept()
    }

    /// The keep-alive period in milliseconds announced in the opening hello
    /// and enforced by sender threads, or `None` when disabled
    /// (`Duration::ZERO`).
    fn keep_alive_ms(&self) -> Option<u64> {
        if self.keep_alive.is_zero() {
            return None;
        }
        u64::try_from(self.keep_alive.as_millis())
            .ok()
            .filter(|&ms| ms >= 1)
    }

    /// Refuses settings under which one address could hold all the room
    /// there is for connections not yet proven: `max_inbound` no more than
    /// `max_unproven_per_address`. The error names both. Refuses too a
    /// `max_message` that a length with bit 31 set could reach, a
    /// `protocol_max_bytes` smaller than `max_message`, versions this build
    /// cannot encode, and a non-zero `keep_alive` shorter than one millisecond
    /// or past `u64::MAX` milliseconds.
    fn check(&self) -> io::Result<()> {
        if self.max_message >= NODE_FRAME as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "max_message ({}) must be less than 2^31: a length with bit 31 set is that \
                     of a frame of the node",
                    self.max_message
                ),
            ));
        }
        if self.protocol_max_bytes < self.max_message {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "protocol_max_bytes ({}) must be at least max_message ({})",
                    self.protocol_max_bytes, self.max_message
                ),
            ));
        }
        let known = Versions::known();
        if !self.versions.within(known) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "versions ({}) must be among those of the peer protocol this build knows ({})",
                    self.versions, known
                ),
            ));
        }
        if self.max_inbound <= self.per_address() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "max_inbound ({}) must be more than max_unproven_per_address ({}, where 0 \
                     counts as 1), or one address could hold every slot of the links",
                    self.max_inbound, self.max_unproven_per_address
                ),
            ));
        }
        if !self.keep_alive.is_zero() && self.keep_alive_ms().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "keep_alive ({:?}) must be zero (disabled) or between 1 ms and {} ms",
                    self.keep_alive,
                    u64::MAX
                ),
            ));
        }
        Ok(())
    }
}

/// What a node's links did, counted from their start, and the connections
/// from peers they read now. A later release may count more, so it is made
/// outside this crate from [`LinkStats::default`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkStats {
    /// Messages written to a peer's connection.
    pub sent: u64,
    /// Messages read from peers.
    pub received: u64,
    /// Messages dropped: their peer's queue was full, or the peer could
    /// not be reached, or their link no longer spoke the version they were
    /// encoded at.
    pub dropped: u64,
    /// Of [`dropped`](Self::dropped), the messages whose link no longer
    /// spoke the version they were encoded at when they were to be written:
    /// it was set up again after they were queued, with a peer that now
    /// speaks other versions, or set up for the first time with a peer that
    /// does not speak this node's highest. Each time a link's version
    /// changes, at most what its queue holds ([`LinkConfig::queue`]) and
    /// what each partition encodes for that peer in the round it is in go
    /// stale: the runtime reads the versions once a round.
    pub stale: u64,
    /// Connections made to peers, set up, and whose hello the peer
    /// answered.
    pub connects: u64,
    /// Connections to peers that could not be made or set up: the peer was
    /// down, could not prove it is the replica dialled, or answered with a
    /// hello this node would not take, or with none. Each is tried again
    /// after a pause that doubles.
    pub failed: u64,
    /// Connections from peers this node closed: too many at once, or too
    /// many from one address before they proved which replica they are, a
    /// setup it would not take (a certificate, a record or a name) or that
    /// took too long, a hello it would not take (including one that places
    /// keys otherwise, [`misplaced`](Self::misplaced)), or none, in the
    /// time a setup may take, bytes the stream could not take, a message
    /// too long, or a message that names another sender than the replica
    /// the peer proved it is, or over plain TCP the one its hello named. A
    /// connection its peer closed, or gave up on, during its setup is not
    /// refused but [`abandoned`](Self::abandoned).
    pub refused: u64,
    /// Of [`refused`](Self::refused), the connections closed as they came
    /// because their address already held as many connections that had not
    /// proved which replica they are as
    /// [`LinkConfig::max_unproven_per_address`] allows in the room for them
    /// from any address, and, if replicas of the group listen at it, found
    /// no kept slot either.
    pub refused_per_address: u64,
    /// Connections from peers that the peer closed, or gave up on, during
    /// their setup, before this node had taken or refused them: over a
    /// [`LinkSecurity`], a setup the peer ended by closing or resetting the
    /// connection, or by turning this node down; over either, a connection
    /// closed before its whole hello. A slow start or
    /// load shows here, an impostor does not: a connection that brings a
    /// certificate, a record or a name this node would not take is
    /// [`refused`](Self::refused).
    pub abandoned: u64,
    /// Of [`refused`](Self::refused), the connections whose peer places
    /// keys otherwise than this node: its hello names another number of
    /// partitions, or another routing seed. Each is named to the node
    /// ([`Inbound::peer_refused`]) and recorded in [`TcpLinks::refusals`]
    /// at both ends.
    pub misplaced: u64,
    /// Connections from a peer's address taken into the slots kept for the
    /// group's replicas ([`LinkConfig::reserved_for_proven`]), because the
    /// room for connections not yet proven was full, or their address held
    /// as many there as it may.
    pub taken_into_reserve: u64,
    /// The connections from peers read now, each in one of the
    /// [`LinkConfig::max_inbound`] slots. Not a count from the start: it
    /// goes down as connections close. Reads and writes time out at the
    /// links' poll interval so active connections end promptly at
    /// [`PeerLinks::stop`].
    pub inbound: u64,
    /// Of [`inbound`](Self::inbound), those that have not yet proved which
    /// replica they are.
    pub inbound_unproven: u64,
    /// Links refused because their two nodes speak no version of the peer
    /// protocol in common, at either end: each is counted in
    /// [`failed`](Self::failed) too at the end that dialled, or in
    /// [`refused`](Self::refused) at the end that took the connection, and
    /// recorded in [`TcpLinks::refusals`].
    pub versions_refused: u64,
    /// Frames skipped on connections already set up: frames of the node,
    /// not messages of a partition, of a kind this node does not know,
    /// additions of a newer node that this one does without, and frames of
    /// length 0, which hold nothing.
    pub skipped: u64,
    /// Messages for which the caller attempted a non-blocking direct send
    /// ([`LinkConfig::direct_send`]). At quiescence this equals
    /// `direct_send_hits + direct_send_partial + direct_send_fallbacks`.
    pub direct_send_attempts: u64,
    /// Of [`direct_send_attempts`](Self::direct_send_attempts), messages
    /// written completely and flushed directly on the caller's thread without
    /// waking or handing off to the peer's sender thread.
    pub direct_send_hits: u64,
    /// Of [`direct_send_attempts`](Self::direct_send_attempts), messages
    /// accepted in part by the socket or left with buffered stream bytes (such
    /// as TLS ciphertext), whose remaining tail or flush was handed to the
    /// head of the peer's sender thread ahead of queued frames.
    pub direct_send_partial: u64,
    /// Of [`direct_send_attempts`](Self::direct_send_attempts), messages not
    /// written directly: fell back to the peer's outbound queue (because the
    /// queue was non-empty, the write lock was contended, a prior partial
    /// write or flush was pending, the socket returned `WouldBlock`, the
    /// connection was closed or being revalidated, the protocol version
    /// differed, the transport was not TCP, or the batch exceeded the direct
    /// size cap) or encountered a fatal socket write error.
    pub direct_send_fallbacks: u64,
    /// Of [`direct_send_fallbacks`](Self::direct_send_fallbacks), messages
    /// that fell back because the peer's write lock was already held by
    /// another thread.
    pub direct_send_contended: u64,
    /// Of [`direct_send_fallbacks`](Self::direct_send_fallbacks), messages
    /// that fell back because the peer's outbound queue was non-empty, the
    /// sender thread held popped messages not yet written, or a prior partial
    /// direct write or flush was still pending.
    pub direct_send_queued: u64,
    /// Duplicate partition wakes avoided by peer reader threads waking each
    /// destination partition at most once per socket read batch.
    pub reader_wakes_coalesced: u64,
    /// Peer sockets (inbound and outbound) on which a non-zero
    /// [`LinkConfig::busy_poll_us`] was accepted by the kernel.
    pub busy_poll_applied: u64,
    /// Peer sockets (inbound and outbound) for which a non-zero
    /// [`LinkConfig::busy_poll_us`] was requested but refused by the kernel or
    /// unsupported on this platform.
    pub busy_poll_unset: u64,
    /// Peers currently carrying replication traffic over an active RDMA session.
    pub rdma_peers: u64,
    /// Of [`sent`](Self::sent), messages posted over RDMA queue pairs.
    pub rdma_sent: u64,
    /// Of [`received`](Self::received), messages delivered from RDMA queue pairs.
    pub rdma_received: u64,
    /// Traffic-path switches from TCP to RDMA across all peers.
    pub rdma_switches: u64,
    /// RDMA session fallbacks back to TCP across all peers.
    pub rdma_fallbacks: u64,
    /// Unconfirmed RDMA messages re-queued on TCP after a session fallback.
    pub rdma_resent: u64,
    /// Of [`dropped`](Self::dropped), unconfirmed RDMA messages dropped when a
    /// fallback hand-over timed out or the peer restarted.
    pub rdma_lost: u64,
    /// Times a peer failed or stayed off RDMA while [`RdmaMode::On`] was configured.
    pub rdma_required_unmet: u64,
}

/// Why a link was refused at its hello: a [`LinkRefused`] says it, with which
/// peer and at which end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkRefusal {
    /// The two nodes speak no version of the peer protocol in common:
    /// `ours` are this node's, `theirs` the peer's. One of them is to be
    /// upgraded, or a release was skipped.
    NoSharedVersion {
        /// The versions this node speaks.
        ours: Versions,
        /// The versions the peer speaks.
        theirs: Versions,
    },
    /// The peer is of another cluster.
    OtherCluster {
        /// This node's cluster.
        ours: u64,
        /// The peer's.
        theirs: u64,
    },
    /// The link reached another replica than the one it was meant for: the
    /// list of peers is wrong, or a node runs with the wrong number. At the
    /// end that dialled, the answer names another replica than the one
    /// dialled; at the end that took the connection, the hello is meant for
    /// another replica than this node, or, over a [`LinkSecurity`], names
    /// another than the one its peer proved. Both ends of a link that
    /// reached the wrong node record the same two numbers.
    OtherNode {
        /// The replica dialled, which a hello names as the one it is meant
        /// for; or, over a security, the replica the peer proved.
        expected: u16,
        /// The replica reached: the one an answer names, or this node; or,
        /// over a security, the one the peer's hello names.
        said: u16,
    },
    /// The peer places keys otherwise than this node: another number of
    /// partitions, another routing seed, or another partition rule.
    OtherPlacement {
        /// How this node places keys.
        ours: KeyPlacement,
        /// How the peer places keys.
        theirs: KeyPlacement,
    },
    /// The peer's hello named this node's own node number.
    SelfNode(u16),
    /// The peer did not open with a hello, or sent one that is not whole
    /// and sound: a node of a release before hellos, or no node at all.
    NoHello,
    /// The peer took the connection this node dialled and did not answer
    /// its hello: a node still starting, or too loaded to answer in time, a
    /// node that refused the connection before reading the hello, or no
    /// node at all. Recorded at the end that dialled only.
    NoAnswer(Unanswered),
}

/// How a hello went without an answer ([`LinkRefusal::NoAnswer`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unanswered {
    /// No whole answer came in the two seconds a setup may take.
    Late,
    /// The peer closed the connection, or gave up on it, before a whole
    /// answer came.
    Left,
}

impl fmt::Display for LinkRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkRefusal::NoSharedVersion { ours, theirs } => write!(
                f,
                "no version of the peer protocol in common: this node speaks {ours}, the peer \
                 {theirs}"
            ),
            LinkRefusal::OtherCluster { ours, theirs } => write!(
                f,
                "a node of cluster {theirs}, not of this node's cluster {ours}"
            ),
            LinkRefusal::OtherNode { expected, said } => write!(
                f,
                "the link found replica {said} where it expected replica {expected}"
            ),
            LinkRefusal::OtherPlacement { ours, theirs } => write!(
                f,
                "the peer places keys over {} partitions with {} under rule {}, and this node \
                 over {} partitions with {} under rule {}",
                theirs.partitions,
                seed_name(theirs.fingerprint),
                theirs.rule,
                ours.partitions,
                seed_name(ours.fingerprint),
                ours.rule,
            ),
            LinkRefusal::SelfNode(node) => {
                write!(f, "the peer claims this node's own node number {node}")
            }
            LinkRefusal::NoHello => f.write_str("the peer did not open with a hello"),
            LinkRefusal::NoAnswer(Unanswered::Late) => {
                f.write_str("the peer gave no answer to the hello within two seconds")
            }
            LinkRefusal::NoAnswer(Unanswered::Left) => {
                f.write_str("the peer closed the connection without answering the hello")
            }
        }
    }
}

/// A link refused at its hello, as [`TcpLinks::refusals`] records it. Not
/// to be taken for [`zr_core::Refusal`], a request's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LinkRefused {
    /// The replica the peer is: the one dialled, the one it proved, or the
    /// one its hello said. None for a connection taken over plain TCP that
    /// brought no hello.
    pub peer: Option<u16>,
    /// The address of the peer, without its port.
    pub address: IpAddr,
    /// Whether this node dialled the connection, or took it.
    pub dialled: bool,
    /// Why it was refused.
    pub why: LinkRefusal,
    /// How many times it was refused for that reason, at that end, since
    /// the entry was made.
    pub times: u64,
}

/// How many refusals [`TcpLinks::refusals`] keeps.
const REFUSALS_KEPT: usize = 16;

/// A message queued for a peer: the version of the peer protocol it was
/// encoded at, and its bytes.
type Queued = (u16, Bytes);

/// Bit 31 of a frame's length: the frame is the node's, not a message of a
/// partition.
const NODE_FRAME: u32 = 1 << 31;
/// The longest frame taken before a connection's hello has been read: room
/// for a hello with fields of later releases, read into a buffer of this
/// size on the stack.
const MAX_OPENING: usize = 1024;
/// The kind of frame of the node that a hello is.
const HELLO: u8 = 1;
/// The version of the hello's kind this build writes. A later version of
/// the kind adds fields, and never changes the fixed part.
const HELLO_VERSION: u8 = 1;
/// The bytes of a frame of the node before what its CRC covers: its kind,
/// the version of the kind and the CRC.
const NODE_HEAD: usize = 6;
/// The bytes of a hello's fixed part: the cluster, the node, the replica it
/// is meant for, and the lowest and highest versions.
const HELLO_FIXED: usize = 16;
/// The node number reserved to mean no node (65,535).
const NO_NODE: u16 = u16::MAX;
/// The default cap on entries in a node's peer table (named or said).
const DEFAULT_MAX_PEERS: usize = 256;
/// The default period between empty keep-alive frames on quiet open links.
const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(5);
/// The most way-back (said) entries remembered from one source IP address.
const MAX_SAID_PER_ADDRESS: usize = 2;
/// The most resolved socket addresses tried for one text address per dial.
const MAX_RESOLVED_ADDRS: usize = 8;
/// Lock-free version cache size covering node numbers `0..FAST_VERSIONS`.
const FAST_VERSIONS: usize = 16;
/// Number of lazily allocated high-node version pages (`256 * 256 = 65_536`).
const VERSION_PAGES: usize = 256;
/// Number of node entries in one high-node version page.
const VERSION_PAGE_SIZE: usize = 256;

/// Lock-free two-level atomic cache of agreed peer-protocol versions for node
/// numbers `>= FAST_VERSIONS` (`0..=65_534`).
///
/// The base array is allocated once per [`TcpLinks`]; each 512-byte page is
/// initialized lazily when a peer in that `256`-node range is registered or
/// updated, so reads take zero locks, zero hash lookups, and zero allocations.
struct HighVersions(Box<[OnceLock<Box<[AtomicU16; VERSION_PAGE_SIZE]>>; VERSION_PAGES]>);

impl Default for HighVersions {
    fn default() -> Self {
        let mut pages = Vec::with_capacity(VERSION_PAGES);
        pages.resize_with(VERSION_PAGES, OnceLock::new);
        let boxed = pages
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("allocated exactly VERSION_PAGES entries"));
        Self(boxed)
    }
}

impl HighVersions {
    #[inline]
    fn get(&self, node: u16, fallback: u16) -> u16 {
        match self.0[usize::from(node >> 8)].get() {
            Some(page) => page[usize::from(node & 0xFF)].load(Ordering::Relaxed),
            None => fallback,
        }
    }

    #[inline]
    fn ensure_slot(&self, node: u16, default_version: u16) -> &AtomicU16 {
        let page = self.0[usize::from(node >> 8)].get_or_init(|| {
            let mut entries = Vec::with_capacity(VERSION_PAGE_SIZE);
            entries.resize_with(VERSION_PAGE_SIZE, || AtomicU16::new(default_version));
            entries
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!("allocated exactly VERSION_PAGE_SIZE entries"))
        });
        &page[usize::from(node & 0xFF)]
    }

    #[inline]
    fn set(&self, node: u16, version: u16, default_version: u16) {
        self.ensure_slot(node, default_version)
            .store(version, Ordering::Relaxed);
    }

    #[inline]
    fn reset(&self, node: u16, default_version: u16) {
        if let Some(page) = self.0[usize::from(node >> 8)].get() {
            page[usize::from(node & 0xFF)].store(default_version, Ordering::Relaxed);
        }
    }
}

/// The identifier of the hello field that carries the listening address the
/// dialler says (`"host:port"`, 1 to 128 ASCII bytes).
const FIELD_ADDRESS: u8 = 1;
/// The longest peer address accepted in a hello or by [`PeerLinks::peer`].
const MAX_ADDRESS_LEN: usize = 128;
/// The identifier of the hello field that carries how the node places keys.
const FIELD_PLACEMENT: u8 = 2;
/// The bytes of a key placement field's value: the number of partitions
/// (four bytes) and the routing seed's fingerprint (eight), little-endian.
const PLACEMENT_LEN: usize = 12;
/// The bytes of a key placement field in a hello, identifier and length
/// included.
const HELLO_PLACEMENT: usize = 2 + PLACEMENT_LEN;
/// The identifier of the hello field that carries the dialler's keep-alive
/// period in milliseconds (`u64` little-endian, at least 1).
const FIELD_KEEP_ALIVE: u8 = 3;
/// The bytes of a keep-alive field's value (`u64` milliseconds LE).
const KEEP_ALIVE_LEN: usize = 8;
/// The bytes of a keep-alive field in a hello, identifier and length included.
const HELLO_KEEP_ALIVE: usize = 2 + KEEP_ALIVE_LEN;
/// The identifier of the hello field that carries the partition rule: tag `0`
/// (1 byte) for [`PartitionRule::WholeKey`], or tag `1` followed by `separator`
/// and `fields` in `1..=4` (3 bytes) for [`PartitionRule::Prefix`]. Omitted
/// when [`PartitionRule::WholeKey`] so older peers and fixed-length frames stay
/// unchanged; absent defaults to [`PartitionRule::WholeKey`].
const FIELD_PARTITION_RULE: u8 = 4;
/// The longest encoded partition rule value (`[1, separator, fields]`).
const MAX_PARTITION_RULE_LEN: usize = 3;
/// The longest partition rule field in a hello, identifier and length included.
const MAX_HELLO_PARTITION_RULE: usize = 2 + MAX_PARTITION_RULE_LEN;
/// The identifier of the hello field carrying two-phase rolling upgrade
/// [`PeerWireCaps`] (`6` bytes: `min_supported_ver`, `max_supported_ver`,
/// `active_wire_ver`, each `u16` little-endian). Omitted when unset.
const FIELD_WIRE_CAPS: u8 = 5;
/// The bytes of a wire-capabilities field's value.
const WIRE_CAPS_LEN: usize = PEER_WIRE_CAPS_LEN;
/// The bytes of a wire-capabilities field in a hello, identifier and length included.
const HELLO_WIRE_CAPS: usize = 2 + WIRE_CAPS_LEN;
/// A hello with only its key placement field, its length included.
const HELLO_BYTES: usize = 4 + NODE_HEAD + HELLO_FIXED + HELLO_PLACEMENT;
/// The longest hello this node writes, its length included.
const MAX_HELLO_BYTES: usize = HELLO_BYTES
    + (2 + MAX_ADDRESS_LEN)
    + HELLO_KEEP_ALIVE
    + MAX_HELLO_PARTITION_RULE
    + HELLO_WIRE_CAPS;

/// Whether `host` is a non-empty sequence of RFC 1123 dot-separated labels
/// (covering IPv4 dotted quads and DNS hostnames, with at most one optional
/// trailing dot): each label is 1..=63 ASCII alphanumeric or hyphen bytes and
/// neither begins nor ends with a hyphen.
fn valid_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Whether `addr` is a well-formed `"host:port"` peer address of at most
/// [`MAX_ADDRESS_LEN`] ASCII bytes with no whitespace or control characters.
/// When `require_port` is true (as for a said address on the wire), port 0 is
/// refused.
fn valid_address(addr: &str, require_port: bool) -> bool {
    if addr.is_empty() || addr.len() > MAX_ADDRESS_LEN {
        return false;
    }
    if addr
        .bytes()
        .any(|b| !b.is_ascii() || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return false;
    }
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return false;
    };
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || (port_str.len() > 1 && port_str.starts_with('0'))
    {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if require_port && port == 0 {
        return false;
    }
    if let Some(bracketed) = host.strip_prefix('[') {
        let Some(inner) = bracketed.strip_suffix(']') else {
            return false;
        };
        inner.parse::<Ipv6Addr>().is_ok()
    } else {
        valid_hostname(host)
    }
}

/// What a node says first on each connection to another.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Hello {
    cluster_id: u64,
    node: u16,
    /// The node the hello is meant for: the one dialled, or, in an answer,
    /// the one that dialled.
    to: u16,
    versions: Versions,
    /// The listening address the dialler says (field 1; absent in answers and
    /// when the dialler has set none).
    address: Option<String>,
    /// How the node places keys on its partitions (field 2 and optional field
    /// 4; defaults to [`KeyPlacement::default`] when omitted).
    placement: KeyPlacement,
    /// The dialler's keep-alive period in milliseconds (field 3; `>= 1`,
    /// absent in answers and when disabled).
    keep_alive_ms: Option<u64>,
    /// Optional two-phase rolling-upgrade wire capabilities (field 5).
    wire_caps: Option<PeerWireCaps>,
}

impl Hello {
    /// Encodes the hello into a stack buffer with no allocation, returning
    /// the buffer and the encoded byte length.
    fn encode(&self) -> ([u8; MAX_HELLO_BYTES], usize) {
        let mut out = [0u8; MAX_HELLO_BYTES];
        out[4] = HELLO;
        out[5] = HELLO_VERSION;
        out[10..18].copy_from_slice(&self.cluster_id.to_le_bytes());
        out[18..20].copy_from_slice(&self.node.to_le_bytes());
        out[20..22].copy_from_slice(&self.to.to_le_bytes());
        out[22..24].copy_from_slice(&self.versions.lowest().to_le_bytes());
        out[24..26].copy_from_slice(&self.versions.highest().to_le_bytes());
        let mut at = 26;
        if let Some(addr) = &self.address {
            let bytes = addr.as_bytes();
            debug_assert!(!bytes.is_empty() && bytes.len() <= MAX_ADDRESS_LEN);
            out[at] = FIELD_ADDRESS;
            out[at + 1] = bytes.len() as u8;
            out[at + 2..at + 2 + bytes.len()].copy_from_slice(bytes);
            at += 2 + bytes.len();
        }
        out[at] = FIELD_PLACEMENT;
        out[at + 1] = PLACEMENT_LEN as u8;
        out[at + 2..at + 6].copy_from_slice(&self.placement.partitions.to_le_bytes());
        out[at + 6..at + 14].copy_from_slice(&self.placement.fingerprint.to_le_bytes());
        at += HELLO_PLACEMENT;
        if let Some(ms) = self.keep_alive_ms {
            debug_assert!(ms >= 1);
            out[at] = FIELD_KEEP_ALIVE;
            out[at + 1] = KEEP_ALIVE_LEN as u8;
            out[at + 2..at + 10].copy_from_slice(&ms.to_le_bytes());
            at += HELLO_KEEP_ALIVE;
        }
        if self.placement.rule != PartitionRule::WholeKey {
            match self.placement.rule.to_wire_bytes() {
                Ok((bytes, len)) => {
                    out[at] = FIELD_PARTITION_RULE;
                    out[at + 1] = len as u8;
                    out[at + 2..at + 2 + len].copy_from_slice(&bytes[..len]);
                    at += 2 + len;
                }
                Err(_) => {
                    // Fail closed if `pub rule` was mutated directly to an
                    // invalid rule: emit invalid field bytes so the peer
                    // rejects the hello rather than silently assuming WholeKey.
                    let raw = match self.placement.rule {
                        PartitionRule::Prefix { separator, fields } => [1, separator, fields],
                        _ => [u8::MAX, 0, 0],
                    };
                    out[at] = FIELD_PARTITION_RULE;
                    out[at + 1] = raw.len() as u8;
                    out[at + 2..at + 2 + raw.len()].copy_from_slice(&raw);
                    at += 2 + raw.len();
                }
            }
        }
        if let Some(caps) = self.wire_caps {
            out[at] = FIELD_WIRE_CAPS;
            out[at + 1] = WIRE_CAPS_LEN as u8;
            out[at + 2..at + 4].copy_from_slice(&caps.min_supported_ver.to_le_bytes());
            out[at + 4..at + 6].copy_from_slice(&caps.max_supported_ver.to_le_bytes());
            out[at + 6..at + 8].copy_from_slice(&caps.active_wire_ver.to_le_bytes());
            at += HELLO_WIRE_CAPS;
        }
        let len = (at - 4) as u32 | NODE_FRAME;
        out[..4].copy_from_slice(&len.to_le_bytes());
        let crc = zr_base::crc32c(&out[4 + NODE_HEAD..at]);
        out[6..10].copy_from_slice(&crc.to_le_bytes());
        (out, at)
    }

    #[cfg(test)]
    fn bytes(&self) -> Vec<u8> {
        let (buf, len) = self.encode();
        buf[..len].to_vec()
    }

    /// Reads a hello from what follows the length of a frame of the node.
    /// None if it is not one: another kind, version 0 of the kind, a CRC
    /// that does not match, a fixed part cut short, node number 65,535, a
    /// range of no versions, a repeated or malformed address field, a
    /// placement field of the wrong length or repeated, a keep-alive field
    /// that is repeated, zero, or not 8 bytes, a repeated or malformed
    /// partition rule field, or fields that do not fill the frame. Unknown
    /// fields are skipped.
    fn read(frame: &[u8]) -> Option<Hello> {
        let (head, rest) = frame.split_at_checked(NODE_HEAD)?;
        if head[0] != HELLO || head[1] == 0 || zr_base::crc32c(rest).to_le_bytes() != head[2..] {
            return None;
        }
        let (fixed, mut fields) = rest.split_at_checked(HELLO_FIXED)?;
        let mut address = None;
        let mut placement = None;
        let mut keep_alive_ms = None;
        let mut rule = None;
        let mut wire_caps = None;
        while let [id, len, more @ ..] = fields {
            let (value, tail) = more.split_at_checked(usize::from(*len))?;
            match *id {
                FIELD_ADDRESS => {
                    if address.is_some() {
                        return None;
                    }
                    let text = std::str::from_utf8(value).ok()?;
                    if !valid_address(text, true) {
                        return None;
                    }
                    address = Some(text.to_string());
                }
                FIELD_PLACEMENT => {
                    if placement.is_some() || value.len() != PLACEMENT_LEN {
                        return None;
                    }
                    let mut partitions = [0u8; 4];
                    partitions.copy_from_slice(&value[..4]);
                    let mut fingerprint = [0u8; 8];
                    fingerprint.copy_from_slice(&value[4..]);
                    placement = Some(KeyPlacement {
                        partitions: u32::from_le_bytes(partitions),
                        fingerprint: u64::from_le_bytes(fingerprint),
                        rule: PartitionRule::WholeKey,
                    });
                }
                FIELD_KEEP_ALIVE => {
                    if keep_alive_ms.is_some() || value.len() != KEEP_ALIVE_LEN {
                        return None;
                    }
                    let mut raw = [0u8; KEEP_ALIVE_LEN];
                    raw.copy_from_slice(value);
                    let ms = u64::from_le_bytes(raw);
                    if ms == 0 {
                        return None;
                    }
                    keep_alive_ms = Some(ms);
                }
                FIELD_PARTITION_RULE => {
                    if rule.is_some() {
                        return None;
                    }
                    let (&tag, payload) = value.split_first()?;
                    rule = Some(PartitionRule::from_wire_parts(tag, payload)?);
                }
                FIELD_WIRE_CAPS => {
                    if wire_caps.is_some() || value.len() != WIRE_CAPS_LEN {
                        return None;
                    }
                    wire_caps = Some(PeerWireCaps::decode(value)?);
                }
                _ => {}
            }
            fields = tail;
        }
        if !fields.is_empty() {
            return None;
        }
        let u16_at = |at: usize| u16::from_le_bytes([fixed[at], fixed[at + 1]]);
        let mut cluster = [0u8; 8];
        cluster.copy_from_slice(&fixed[..8]);
        let node = u16_at(8);
        let to = u16_at(10);
        if node == NO_NODE || to == NO_NODE {
            return None;
        }
        let mut placement = placement.unwrap_or_default();
        placement.rule = rule.unwrap_or(PartitionRule::WholeKey);
        Some(Hello {
            cluster_id: u64::from_le_bytes(cluster),
            node,
            to,
            versions: Versions::new(u16_at(12), u16_at(14))?,
            address,
            placement,
            keep_alive_ms,
            wire_caps,
        })
    }
}

/// How long a link thread waits before it looks whether it is to stop.
const POLL: Duration = Duration::from_millis(50);
/// How long a link waits for a connection to a peer.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a write to a peer may take before its connection is dropped.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// The first pause before a peer that could not be reached is tried again.
const FIRST_BACKOFF: Duration = Duration::from_millis(10);
/// How many bytes a link gathers into one write.
const GATHER: usize = 256 * 1024;
/// Stack buffer size used for direct non-blocking writes without heap
/// allocation.
const DIRECT_STACK_BUF: usize = 4 * 1024;
/// Largest total framed bytes written directly from the caller's thread over a
/// secured (TLS) link (one full TLS 1.3 plaintext record). Larger secured
/// frames go to the sender thread so cipher work does not stall the partition
/// thread.
const TLS_DIRECT_MAX: usize = 16 * 1024;
/// Maximum capacity retained by a peer's partial-write tail buffer once
/// drained, keeping steady-state per-peer memory bounded.
const TAIL_RETAIN_CAP: usize = 64 * 1024;
/// Reader buffer size held by an unproven plain connection before its first
/// valid message arrives.
const UNPROVEN_READ_BUF: usize = 4 * 1024;
/// Reader buffer size used for proven peer connections to coalesce multiple
/// frames arriving in a single socket read.
const PROVEN_READ_BUF: usize = 64 * 1024;
/// Number of outbound traffic classes per peer (`Protocol`, `Control`, `Bulk`).
const NUM_CLASSES: usize = 3;
/// Consensus and view-change traffic class index.
const CLASS_PROTOCOL: usize = 0;
/// Catch-up request, header reply, and blob metadata traffic class index.
const CLASS_CONTROL: usize = 1;
/// Repair, snapshot install, and blob chunk transfer traffic class index.
const CLASS_BULK: usize = 2;
/// Maximum queued messages for non-protocol classes.
const MAX_NON_PROTOCOL_MSGS: usize = 2_048;
/// Byte bound of the control class queue (8 MiB).
const CONTROL_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Byte bound of the bulk class queue (32 MiB).
const BULK_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Per-turn byte floor granted to an aged control class queue (64 KiB).
const CONTROL_FLOOR_BYTES: usize = 64 * 1024;
/// Per-turn byte floor granted to an aged bulk class queue (4 MiB).
const BULK_FLOOR_BYTES: usize = 4 * 1024 * 1024;
/// Age threshold before control and bulk floors are served ahead of protocol.
const CLASS_FLOOR_WAIT: Duration = Duration::from_millis(50);
/// Default failure-detection bound (`500 ms` default election timeout / 2).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const DEFAULT_FAILURE_BOUND: Duration = Duration::from_millis(250);
/// Maximum queued fallback node-level control replies (`No` / `Down`) on a
/// plain-TCP peer whose RDMA layer is inactive.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const MAX_REPLY_CONTROL: usize = 16;
/// Transport tag recorded inside a peer's write slot while traffic uses TCP.
const TRANSPORT_TCP: u8 = 0;
/// Transport tag recorded inside a peer's write slot while traffic uses RDMA.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const TRANSPORT_RDMA: u8 = 1;
/// Transport tag recorded inside a peer's write slot while draining fallback
/// resend and held messages before returning to TCP.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const TRANSPORT_HOLDING: u8 = 2;

/// Maps a peer message tag byte to its traffic class index (`0` = protocol,
/// `1` = control, `2` = bulk), shared with `crate::rdma::control::class_of`.
#[inline]
const fn class_index_of_tag(tag: u8) -> usize {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        crate::rdma::control::class_of(tag).index()
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        match tag {
            7 | 8 | 9 | 14 | 18 | 20 | 21 | 22 | 23 | 64 | 65 | 66 | 68 | 69 | 70 | 96 | 98
            | 99 => CLASS_CONTROL,
            10 | 13 | 19 | 67 | 97 => CLASS_BULK,
            _ => CLASS_PROTOCOL,
        }
    }
}

/// Exposes the TCP class-queue index of message tag `tag` for integration tests
/// verifying consistency across TCP and RDMA.
#[doc(hidden)]
#[inline]
pub const fn message_class_for_tag(tag: u8) -> u8 {
    class_index_of_tag(tag) as u8
}

#[inline]
fn message_class(message: &[u8]) -> usize {
    message
        .first()
        .copied()
        .map_or(CLASS_PROTOCOL, class_index_of_tag)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[inline]
const fn lane_of_class(class: usize) -> Lane {
    match class {
        CLASS_CONTROL => Lane::Control,
        CLASS_BULK => Lane::Bulk,
        _ => Lane::Protocol,
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn class_limits_for(cap: usize, protocol_bytes: usize) -> ClassLimits {
    let cap = cap.max(1);
    ClassLimits {
        protocol_messages: cap,
        protocol_bytes,
        control_messages: cap.min(MAX_NON_PROTOCOL_MSGS),
        control_bytes: CONTROL_MAX_BYTES,
        bulk_messages: cap.min(MAX_NON_PROTOCOL_MSGS),
        bulk_bytes: BULK_MAX_BYTES,
        control_floor_bytes: CONTROL_FLOOR_BYTES,
        bulk_floor_bytes: BULK_FLOOR_BYTES,
        floor_wait: CLASS_FLOOR_WAIT,
    }
}
/// How long a [`LinkSecurity`] may take to set up a connection and the
/// hello to be exchanged after it, and a connection over plain TCP to bring
/// its hello and its first whole message.
const SETUP_TIMEOUT: Duration = Duration::from_secs(2);

fn duration_to_nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// What a node is told of a peer refused for placing keys otherwise: where
/// it connected from, the replica it proved it is if it did, and how each
/// of the two places keys. No port, so that a peer that dials again is
/// named as before.
fn refusal(peer: Option<u16>, from: IpAddr, theirs: KeyPlacement, ours: KeyPlacement) -> String {
    let who = match peer {
        Some(replica) => format!("replica {replica} at {from}"),
        None => format!("a peer at {from}"),
    };
    format!(
        "{who} places keys over {} partitions with {} under rule {}, and this node over {} \
         partitions with {} under rule {}",
        theirs.partitions,
        seed_name(theirs.fingerprint),
        theirs.rule,
        ours.partitions,
        seed_name(ours.fingerprint),
        ours.rule,
    )
}

/// A routing seed, named by its fingerprint.
fn seed_name(fingerprint: u64) -> String {
    if fingerprint == RoutingSeed::NONE.fingerprint() {
        "no routing seed".to_string()
    } else {
        format!("the routing seed of fingerprint {fingerprint:016x}")
    }
}

/// Where a message names its sender: the replica number in the header that
/// every message of the cluster begins with (`zr_cluster::Message`), after
/// a tag of one byte, the cluster of eight and the partition of four.
const SENDER_AT: usize = 13;

/// Addresses a peer's sender thread may dial.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Target {
    record: Option<String>,
    said: Option<String>,
}

/// A way-back listening address supplied by one proven inbound connection.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SaidEntry {
    /// Slot number of the inbound connection that supplied this address.
    slot: u64,
    /// Monotonic proof sequence assigned when that connection proved.
    proof_seq: u64,
    /// Canonical source IP address of that connection.
    from: IpAddr,
    /// Listening address (`"host:port"`) announced in field 1 of the hello.
    address: String,
}

/// A proven connection's claim to install a way-back address.
struct SaidClaim {
    slot: u64,
    proof_seq: u64,
    from: IpAddr,
    address: String,
    tls: bool,
}

/// Outcome of waiting for outbound work on a peer's [`OutQueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitResult {
    /// Queued messages or a message-free ring signal need attention.
    Ready,
    /// The wait duration elapsed without queued work or a ring signal.
    Timeout,
    /// The queue was closed or the stop predicate became true.
    Closed,
}

/// Three-class bounded per-peer outbound queue (`Protocol`, `Control`, `Bulk`)
/// supporting lock-free per-class emptiness reads and message-free wake-ups.
///
/// On Linux with glibc this shares the exact [`ClassQueues`] instance owned by
/// the peer's RDMA sender driver when RDMA is active; on other platforms it
/// uses an equivalent portable three-class implementation.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
struct OutQueue {
    inner: Arc<ClassQueues>,
    /// Earliest turn each non-protocol class (`0` = control, `1` = bulk) was
    /// left unserved while non-empty behind higher-priority traffic.
    starved_since: Mutex<[Option<Instant>; 2]>,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl OutQueue {
    fn new(cap: usize, proto_max_bytes: usize) -> OutQueue {
        let limits = class_limits_for(cap, proto_max_bytes);
        let wake = Arc::new(Wake::new());
        let counters = Arc::new(AtomicCounters::new());
        OutQueue {
            inner: Arc::new(ClassQueues::new(limits, wake, counters)),
            starved_since: Mutex::new([None; 2]),
        }
    }

    fn raw_queues(&self) -> Arc<ClassQueues> {
        Arc::clone(&self.inner)
    }

    #[inline]
    fn is_class_empty(&self, class: usize) -> bool {
        self.inner.is_empty(lane_of_class(class))
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.inner.is_all_empty()
    }

    #[cfg(test)]
    fn has_signal(&self) -> bool {
        !self.inner.is_all_empty() || self.inner.wake().peek()
    }

    #[cfg(test)]
    fn is_waiting(&self) -> bool {
        self.inner.wake().is_parked()
    }

    /// Pushes `item` into its tag's class queue if open and within bounds.
    fn try_push(&self, item: Queued) -> bool {
        self.inner.try_send(item.0, item.1, Instant::now())
    }

    /// Wakes the sender thread without queuing a message.
    fn ring(&self) {
        self.inner.wake().ring();
    }

    /// Closes all three class queues and wakes the sender thread immediately.
    fn close(&self) {
        self.inner.close();
    }

    /// Waits up to `timeout` until any class queue is non-empty, `ring()` fires,
    /// or `stop()` / `close()` triggers.
    fn wait_for_work(
        &self,
        timeout: Duration,
        spin: Duration,
        allow_spin: bool,
        stop: &dyn Fn() -> bool,
    ) -> WaitResult {
        self.wait_for_predicate(timeout, spin, allow_spin, stop, || {
            !self.inner.is_all_empty()
        })
    }

    /// Waits up to `timeout` until `can_take()` returns `true`, a wake-up ring
    /// fires, or `stop()` / `close()` triggers.
    fn wait_for_predicate(
        &self,
        timeout: Duration,
        spin: Duration,
        allow_spin: bool,
        stop: &dyn Fn() -> bool,
        can_take: impl Fn() -> bool,
    ) -> WaitResult {
        let woke = self
            .inner
            .wake()
            .wait_timeout_if(timeout, spin, allow_spin, || {
                stop() || self.inner.is_closed() || can_take()
            });
        if stop() {
            return WaitResult::Closed;
        }
        if can_take() {
            return WaitResult::Ready;
        }
        if self.inner.is_closed() {
            return WaitResult::Closed;
        }
        if woke {
            WaitResult::Ready
        } else {
            WaitResult::Timeout
        }
    }

    /// Pops queued messages up to [`GATHER`] framed bytes honoring class
    /// priority (`Protocol` > `Control` > `Bulk`), starvation-gated per-turn
    /// floors (`64 KiB` control, `4 MiB` bulk after `50 ms` without service),
    /// and per-partition round-robin on bulk.
    fn pop_gather(&self, each: impl FnMut(u16, &Bytes)) -> u64 {
        self.pop_gather_at(Instant::now(), each)
    }

    fn pop_gather_at(&self, now: Instant, mut each: impl FnMut(u16, &Bytes)) -> u64 {
        let limits = self.inner.limits();
        let starved = *lock(&self.starved_since);
        let ctrl_due = starved[0]
            .is_some_and(|since| now.saturating_duration_since(since) >= limits.floor_wait)
            && self
                .inner
                .oldest_age(Lane::Control, now)
                .is_some_and(|age| age >= limits.floor_wait);
        let bulk_due = starved[1]
            .is_some_and(|since| now.saturating_duration_since(since) >= limits.floor_wait)
            && self
                .inner
                .oldest_age(Lane::Bulk, now)
                .is_some_and(|age| age >= limits.floor_wait);
        let mut schedule = [(Lane::Protocol, 0usize); 5];
        let mut len = 0usize;
        if ctrl_due {
            schedule[len] = (Lane::Control, limits.control_floor_bytes);
            len += 1;
        }
        if bulk_due {
            schedule[len] = (Lane::Bulk, limits.bulk_floor_bytes);
            len += 1;
        }
        schedule[len] = (Lane::Protocol, usize::MAX);
        len += 1;
        if !ctrl_due {
            schedule[len] = (Lane::Control, limits.control_floor_bytes);
            len += 1;
        }
        if !bulk_due {
            schedule[len] = (Lane::Bulk, limits.bulk_floor_bytes);
            len += 1;
        }
        let (mut total_bytes, mut count) = (0usize, 0u64);
        let (mut popped_ctrl, mut popped_bulk) = (false, false);
        for &(lane, budget) in &schedule[..len] {
            let mut class_bytes = 0usize;
            while (count == 0 || total_bytes < GATHER) && (class_bytes == 0 || class_bytes < budget)
            {
                let Some(msg) = self.inner.pop(lane) else {
                    break;
                };
                match lane {
                    Lane::Control => popped_ctrl = true,
                    Lane::Bulk => popped_bulk = true,
                    Lane::Protocol => {}
                }
                let framed = 4usize.saturating_add(msg.bytes.len());
                each(msg.version, &msg.bytes);
                total_bytes = total_bytes.saturating_add(framed);
                class_bytes = class_bytes.saturating_add(framed);
                count += 1;
            }
            if count > 0 && total_bytes >= GATHER {
                break;
            }
        }
        let mut starved = lock(&self.starved_since);
        if popped_ctrl || self.inner.is_empty(Lane::Control) {
            starved[0] = None;
        } else {
            starved[0].get_or_insert(now);
        }
        if popped_bulk || self.inner.is_empty(Lane::Bulk) {
            starved[1] = None;
        } else {
            starved[1].get_or_insert(now);
        }
        count
    }

    /// Drops queued messages from `class` up to [`GATHER`] framed bytes when a
    /// peer cannot be reached over TCP.
    fn drop_class_gather(&self, class: usize) -> u64 {
        let lane = lane_of_class(class);
        let (mut bytes, mut count) = (0usize, 0u64);
        while count == 0 || bytes < GATHER {
            let Some(msg) = self.inner.pop(lane) else {
                break;
            };
            bytes = bytes.saturating_add(4usize.saturating_add(msg.bytes.len()));
            count += 1;
        }
        count
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
struct PortableItem {
    version: u16,
    bytes: Bytes,
    enqueued_at: Instant,
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[derive(Default)]
struct PortableBulk {
    by_partition: HashMap<u32, VecDeque<PortableItem>>,
    order: VecDeque<u32>,
    len: usize,
    bytes: usize,
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
impl PortableBulk {
    fn partition_of(message: &[u8]) -> u32 {
        if message.len() < SENDER_AT + 2 {
            return 0;
        }
        match message.get(9..13) {
            Some(s) => u32::from_le_bytes([s[0], s[1], s[2], s[3]]),
            None => 0,
        }
    }

    fn push(&mut self, item: PortableItem, max_msgs: usize, max_bytes: usize) -> bool {
        let Some(next_bytes) = self.bytes.checked_add(item.bytes.len()) else {
            return false;
        };
        if self.len >= max_msgs || next_bytes > max_bytes {
            return false;
        }
        let part = Self::partition_of(&item.bytes);
        let entry = self.by_partition.entry(part).or_default();
        if entry.is_empty() {
            self.order.push_back(part);
        }
        self.bytes = next_bytes;
        self.len += 1;
        entry.push_back(item);
        true
    }

    fn pop(&mut self) -> Option<PortableItem> {
        while let Some(part) = self.order.pop_front() {
            let Some(q) = self.by_partition.get_mut(&part) else {
                continue;
            };
            if let Some(item) = q.pop_front() {
                self.len -= 1;
                self.bytes = self.bytes.saturating_sub(item.bytes.len());
                if q.is_empty() {
                    self.by_partition.remove(&part);
                } else {
                    self.order.push_back(part);
                }
                return Some(item);
            }
            self.by_partition.remove(&part);
        }
        None
    }

    fn oldest(&self) -> Option<Instant> {
        self.by_partition
            .values()
            .filter_map(|q| q.front().map(|m| m.enqueued_at))
            .min()
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[derive(Default)]
struct QueueBuf {
    protocol: VecDeque<PortableItem>,
    protocol_bytes: usize,
    control: VecDeque<PortableItem>,
    control_bytes: usize,
    bulk: PortableBulk,
    /// Earliest turn each non-protocol class (`0` = control, `1` = bulk) was
    /// left unserved while non-empty behind higher-priority traffic.
    starved_since: [Option<Instant>; 2],
    closed: bool,
    waiting: bool,
    rung: bool,
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
impl QueueBuf {
    fn is_all_empty(&self) -> bool {
        self.protocol.is_empty() && self.control.is_empty() && self.bulk.len == 0
    }

    fn pop_class(&mut self, class: usize) -> Option<PortableItem> {
        match class {
            CLASS_CONTROL => {
                let item = self.control.pop_front()?;
                self.control_bytes = self.control_bytes.saturating_sub(item.bytes.len());
                Some(item)
            }
            CLASS_BULK => self.bulk.pop(),
            _ => {
                let item = self.protocol.pop_front()?;
                self.protocol_bytes = self.protocol_bytes.saturating_sub(item.bytes.len());
                Some(item)
            }
        }
    }

    fn class_len(&self, class: usize) -> usize {
        match class {
            CLASS_CONTROL => self.control.len(),
            CLASS_BULK => self.bulk.len,
            _ => self.protocol.len(),
        }
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
struct OutQueue {
    inner: Mutex<QueueBuf>,
    ready: Condvar,
    counts: [AtomicUsize; NUM_CLASSES],
    rung: AtomicBool,
    proto_cap: usize,
    proto_max_bytes: usize,
    other_cap: usize,
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
impl OutQueue {
    fn new(cap: usize, proto_max_bytes: usize) -> OutQueue {
        let proto_cap = cap.max(1);
        OutQueue {
            inner: Mutex::new(QueueBuf::default()),
            ready: Condvar::new(),
            counts: [
                AtomicUsize::new(0),
                AtomicUsize::new(0),
                AtomicUsize::new(0),
            ],
            rung: AtomicBool::new(false),
            proto_cap,
            proto_max_bytes,
            other_cap: proto_cap.min(MAX_NON_PROTOCOL_MSGS),
        }
    }

    #[inline]
    fn is_class_empty(&self, class: usize) -> bool {
        self.counts[class].load(Ordering::Acquire) == 0
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.counts.iter().all(|c| c.load(Ordering::Acquire) == 0)
    }

    fn has_signal(&self) -> bool {
        !self.is_empty() || self.rung.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn is_waiting(&self) -> bool {
        lock(&self.inner).waiting
    }

    fn try_push(&self, (version, bytes): Queued) -> bool {
        let class = message_class(&bytes);
        let item = PortableItem {
            version,
            bytes,
            enqueued_at: Instant::now(),
        };
        let mut buf = lock(&self.inner);
        if buf.closed {
            return false;
        }
        let ok = match class {
            CLASS_CONTROL => {
                let next = buf.control_bytes.checked_add(item.bytes.len());
                if buf.control.len() >= self.other_cap || next.is_none_or(|b| b > CONTROL_MAX_BYTES)
                {
                    false
                } else {
                    buf.control_bytes = next.unwrap_or(buf.control_bytes);
                    buf.control.push_back(item);
                    true
                }
            }
            CLASS_BULK => buf.bulk.push(item, self.other_cap, BULK_MAX_BYTES),
            _ => {
                let next = buf.protocol_bytes.checked_add(item.bytes.len());
                if buf.protocol.len() >= self.proto_cap
                    || next.is_none_or(|b| b > self.proto_max_bytes)
                {
                    false
                } else {
                    buf.protocol_bytes = next.unwrap_or(buf.protocol_bytes);
                    buf.protocol.push_back(item);
                    true
                }
            }
        };
        if !ok {
            return false;
        }
        self.counts[class].store(buf.class_len(class), Ordering::Release);
        let notify = std::mem::take(&mut buf.waiting);
        drop(buf);
        if notify {
            self.ready.notify_one();
        }
        true
    }

    fn ring(&self) {
        let mut buf = lock(&self.inner);
        buf.rung = true;
        self.rung.store(true, Ordering::Release);
        let notify = std::mem::take(&mut buf.waiting);
        drop(buf);
        if notify {
            self.ready.notify_one();
        }
    }

    fn close(&self) {
        let mut buf = lock(&self.inner);
        buf.closed = true;
        buf.rung = true;
        self.rung.store(true, Ordering::Release);
        buf.waiting = false;
        drop(buf);
        self.ready.notify_all();
    }

    fn wait_for_work(
        &self,
        timeout: Duration,
        spin: Duration,
        allow_spin: bool,
        stop: &dyn Fn() -> bool,
    ) -> WaitResult {
        let mut remaining = timeout;
        if allow_spin && !spin.is_zero() && !self.has_signal() && !stop() {
            let budget = spin.min(timeout);
            if !budget.is_zero() {
                let start = Instant::now();
                while !self.has_signal() && !stop() {
                    if start.elapsed() >= budget {
                        break;
                    }
                    std::hint::spin_loop();
                }
                remaining = timeout.saturating_sub(start.elapsed());
            }
        }
        if stop() {
            return WaitResult::Closed;
        }
        let mut buf = lock(&self.inner);
        if !buf.is_all_empty() || buf.rung {
            buf.rung = false;
            self.rung.store(false, Ordering::Release);
            return if buf.closed && buf.is_all_empty() {
                WaitResult::Closed
            } else {
                WaitResult::Ready
            };
        }
        if buf.closed || stop() {
            return WaitResult::Closed;
        }
        if remaining.is_zero() {
            return WaitResult::Timeout;
        }
        buf.waiting = true;
        let mut buf = match self.ready.wait_timeout(buf, remaining) {
            Ok((guard, _)) => guard,
            Err(poisoned) => poisoned.into_inner().0,
        };
        buf.waiting = false;
        if stop() {
            return WaitResult::Closed;
        }
        if !buf.is_all_empty() || buf.rung {
            buf.rung = false;
            self.rung.store(false, Ordering::Release);
            if buf.closed && buf.is_all_empty() {
                WaitResult::Closed
            } else {
                WaitResult::Ready
            }
        } else if buf.closed {
            WaitResult::Closed
        } else {
            WaitResult::Timeout
        }
    }

    fn pop_gather(&self, each: impl FnMut(u16, &Bytes)) -> u64 {
        self.pop_gather_at(Instant::now(), each)
    }

    fn pop_gather_at(&self, now: Instant, mut each: impl FnMut(u16, &Bytes)) -> u64 {
        let mut buf = lock(&self.inner);
        let ctrl_due = buf.starved_since[0]
            .is_some_and(|since| now.saturating_duration_since(since) >= CLASS_FLOOR_WAIT)
            && buf
                .control
                .front()
                .is_some_and(|m| now.saturating_duration_since(m.enqueued_at) >= CLASS_FLOOR_WAIT);
        let bulk_due = buf.starved_since[1]
            .is_some_and(|since| now.saturating_duration_since(since) >= CLASS_FLOOR_WAIT)
            && buf
                .bulk
                .oldest()
                .is_some_and(|t| now.saturating_duration_since(t) >= CLASS_FLOOR_WAIT);
        let mut schedule = [(CLASS_PROTOCOL, 0usize); 5];
        let mut len = 0usize;
        if ctrl_due {
            schedule[len] = (CLASS_CONTROL, CONTROL_FLOOR_BYTES);
            len += 1;
        }
        if bulk_due {
            schedule[len] = (CLASS_BULK, BULK_FLOOR_BYTES);
            len += 1;
        }
        schedule[len] = (CLASS_PROTOCOL, usize::MAX);
        len += 1;
        if !ctrl_due {
            schedule[len] = (CLASS_CONTROL, CONTROL_FLOOR_BYTES);
            len += 1;
        }
        if !bulk_due {
            schedule[len] = (CLASS_BULK, BULK_FLOOR_BYTES);
            len += 1;
        }
        let (mut total_bytes, mut count) = (0usize, 0u64);
        let (mut popped_ctrl, mut popped_bulk) = (false, false);
        for &(class, budget) in &schedule[..len] {
            let mut class_bytes = 0usize;
            while (count == 0 || total_bytes < GATHER) && (class_bytes == 0 || class_bytes < budget)
            {
                let Some(item) = buf.pop_class(class) else {
                    break;
                };
                match class {
                    CLASS_CONTROL => popped_ctrl = true,
                    CLASS_BULK => popped_bulk = true,
                    _ => {}
                }
                let framed = 4usize.saturating_add(item.bytes.len());
                each(item.version, &item.bytes);
                total_bytes = total_bytes.saturating_add(framed);
                class_bytes = class_bytes.saturating_add(framed);
                count += 1;
            }
            if count > 0 && total_bytes >= GATHER {
                break;
            }
        }
        if popped_ctrl || buf.control.is_empty() {
            buf.starved_since[0] = None;
        } else {
            buf.starved_since[0].get_or_insert(now);
        }
        if popped_bulk || buf.bulk.len == 0 {
            buf.starved_since[1] = None;
        } else {
            buf.starved_since[1].get_or_insert(now);
        }
        for (c, slot) in self.counts.iter().enumerate() {
            slot.store(buf.class_len(c), Ordering::Release);
        }
        count
    }
}

fn shrink_tail(tail: &mut Vec<u8>) {
    tail.clear();
    if tail.capacity() > TAIL_RETAIN_CAP {
        *tail = Vec::new();
    }
}

/// Shared outbound socket state for one peer, guarded by write lock `W`.
///
/// Global lock order for outbound state is strictly `W -> S(L) -> Q(L)` and
/// `W -> S(L) -> O`. `W` never nests with `State::peers`, `State::inbound`, or
/// `PeerEntry::target`. Callers in `send`/`send_batch` take at most one lock at
/// a time via `try_lock` and drop it before queueing or ringing.
struct WriteSlot {
    conn: Option<OutConn>,
    /// Per-class active transport tag checked under `W` before any direct TCP write.
    transport: [u8; NUM_CLASSES],
    /// Per-class interlock set while the sender thread holds messages popped
    /// from that class queue that have not finished writing to `conn`.
    sender_holding: [bool; NUM_CLASSES],
    /// Unwritten tail bytes (`tail[tail_pos..]`) from a partial direct write,
    /// drained strictly ahead of any queued frame so frames never interleave.
    tail: Vec<u8>,
    tail_pos: usize,
    /// True when accepted plaintext may still have buffered stream bytes (such
    /// as TLS ciphertext) waiting to be flushed by the sender thread.
    pending_flush: bool,
    /// Messages represented by `tail` / `pending_flush`, accounted into
    /// `State::sent` once flushed or `State::dropped` if the connection breaks.
    pending_count: u64,
    /// Set when a direct write drops a broken connection so the sender thread
    /// applies reconnect backoff before dialling anew.
    broken: bool,
}

impl Default for WriteSlot {
    fn default() -> WriteSlot {
        WriteSlot {
            conn: None,
            transport: [TRANSPORT_TCP; NUM_CLASSES],
            sender_holding: [false; NUM_CLASSES],
            tail: Vec::new(),
            tail_pos: 0,
            pending_flush: false,
            pending_count: 0,
            broken: false,
        }
    }
}

impl WriteSlot {
    fn has_pending(&self) -> bool {
        self.tail_pos < self.tail.len() || self.pending_flush
    }

    fn clear_pending(&mut self) {
        shrink_tail(&mut self.tail);
        self.tail_pos = 0;
        self.pending_flush = false;
        self.pending_count = 0;
    }

    /// Discards a connection left in an unknown byte-stream state after a
    /// panic while holding `W`, folding any unflushed messages into
    /// `State::dropped` and returning the handle to drop outside `W`.
    fn take_corrupted(&mut self, state: &State) -> Option<OutConn> {
        let dead = self.conn.take();
        let lost = std::mem::take(&mut self.pending_count);
        self.clear_pending();
        self.sender_holding = [false; NUM_CLASSES];
        self.broken = true;
        if lost > 0 {
            state.dropped.fetch_add(lost, Ordering::Relaxed);
        }
        if let Some(conn) = &dead {
            let addr = conn.addr.parse::<SocketAddr>().ok();
            state.emit_event(
                EventLevel::Warn,
                EventKind::PeerLinkDropped {
                    addr,
                    peer: 0,
                    reason: "writer_corrupted",
                },
            );
        }
        dead
    }
}

enum WriterTry<'a> {
    Guard(MutexGuard<'a, WriteSlot>),
    Contended,
    Recovered,
}

/// Result of attempting a non-blocking direct write for one or more frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectOutcome {
    /// Accepted whole (flushed) or in part (tail/flush handed to the sender
    /// thread ahead of the outbound queue).
    Accepted,
    /// Not written (zero bytes accepted); caller should enqueue to `OutQueue`.
    Fallback,
    /// Fatal socket error dropped the connection and counted the messages in
    /// `State::dropped`.
    Dropped,
}

/// Shared outbound handle for one peer entry, cloned out of `State::peers` so
/// direct writes and queueing never hold the peer table lock.
struct PeerOut {
    queue: OutQueue,
    writer: Mutex<WriteSlot>,
    /// Lock-free per-class route hint (`TRANSPORT_TCP` / `RDMA` / `HOLDING`),
    /// written only by the peer's sender thread under `W`.
    route: [AtomicU8; NUM_CLASSES],
    /// Non-blocking direct RDMA posters (populated only when RDMA is active and
    /// touched only when `route[class] == TRANSPORT_RDMA`).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    direct_rdma: RwLock<Option<[Arc<dyn DirectLane>; NUM_CLASSES]>>,
    /// Fast flag indicating queued fallback kind-5 control replies (`No` /
    /// `Down { unknown: true }`) when RDMA is inactive on this node.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    has_reply_control: AtomicBool,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    reply_control: Mutex<VecDeque<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    target_gen: Arc<AtomicU64>,
}

impl PeerOut {
    fn new(
        cap: usize,
        proto_max_bytes: usize,
        stop: Arc<AtomicBool>,
        target_gen: Arc<AtomicU64>,
    ) -> PeerOut {
        PeerOut {
            queue: OutQueue::new(cap, proto_max_bytes),
            writer: Mutex::new(WriteSlot::default()),
            route: [
                AtomicU8::new(TRANSPORT_TCP),
                AtomicU8::new(TRANSPORT_TCP),
                AtomicU8::new(TRANSPORT_TCP),
            ],
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            direct_rdma: RwLock::new(None),
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            has_reply_control: AtomicBool::new(false),
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            reply_control: Mutex::new(VecDeque::new()),
            stop,
            target_gen,
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn install_direct_rdma(&self, lanes: [Arc<dyn DirectLane>; NUM_CLASSES]) {
        *write_lock(&self.direct_rdma) = Some(lanes);
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn disarm_direct_rdma(&self) {
        for r in &self.route {
            r.store(TRANSPORT_TCP, Ordering::Release);
        }
        let taken = write_lock(&self.direct_rdma).take();
        if let Some(lanes) = taken {
            for lane in lanes {
                lane.disarm();
            }
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn push_reply_control(&self, wire: Vec<u8>) {
        let mut q = lock(&self.reply_control);
        if q.len() >= MAX_REPLY_CONTROL {
            return;
        }
        q.push_back(wire);
        self.has_reply_control.store(true, Ordering::Release);
        drop(q);
        self.queue.ring();
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[inline]
    fn has_reply_control(&self) -> bool {
        self.has_reply_control.load(Ordering::Acquire)
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn drain_reply_control(&self, dst: &mut Vec<u8>) -> bool {
        if !self.has_reply_control.load(Ordering::Acquire) {
            return false;
        }
        let mut q = lock(&self.reply_control);
        let mut any = false;
        while let Some(frame) = q.pop_front() {
            dst.extend_from_slice(&frame);
            any = true;
        }
        self.has_reply_control.store(false, Ordering::Release);
        any
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn try_direct_rdma(
        &self,
        state: &State,
        class: usize,
        messages: &[(u16, Bytes)],
    ) -> DirectOutcome {
        if messages.is_empty() {
            return DirectOutcome::Accepted;
        }
        let count = messages.len() as u64;
        state
            .direct_send_attempts
            .fetch_add(count, Ordering::Relaxed);
        if !self.queue.is_class_empty(class) {
            state
                .direct_send_fallbacks
                .fetch_add(count, Ordering::Relaxed);
            state.direct_send_queued.fetch_add(count, Ordering::Relaxed);
            return DirectOutcome::Fallback;
        }
        let poster = read_lock(&self.direct_rdma)
            .as_ref()
            .map(|lanes| Arc::clone(&lanes[class]));
        let Some(poster) = poster else {
            state
                .direct_send_fallbacks
                .fetch_add(count, Ordering::Relaxed);
            return DirectOutcome::Fallback;
        };
        match poster.try_post(messages, Instant::now()) {
            DirectPostOutcome::Accepted => {
                state.direct_send_hits.fetch_add(count, Ordering::Relaxed);
                DirectOutcome::Accepted
            }
            DirectPostOutcome::Contended => {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                state
                    .direct_send_contended
                    .fetch_add(count, Ordering::Relaxed);
                DirectOutcome::Fallback
            }
            DirectPostOutcome::Queued => {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                state.direct_send_queued.fetch_add(count, Ordering::Relaxed);
                DirectOutcome::Fallback
            }
            DirectPostOutcome::Fallback => {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                DirectOutcome::Fallback
            }
        }
    }

    fn lock_writer(&self, state: &State) -> MutexGuard<'_, WriteSlot> {
        loop {
            match self.writer.lock() {
                Ok(guard) => return guard,
                Err(poisoned) => {
                    let mut slot = poisoned.into_inner();
                    let dead = slot.take_corrupted(state);
                    self.writer.clear_poison();
                    drop(slot);
                    drop(dead);
                }
            }
        }
    }

    fn try_lock_writer(&self, state: &State) -> WriterTry<'_> {
        match self.writer.try_lock() {
            Ok(guard) => WriterTry::Guard(guard),
            Err(TryLockError::WouldBlock) => WriterTry::Contended,
            Err(TryLockError::Poisoned(poisoned)) => {
                let mut slot = poisoned.into_inner();
                let dead = slot.take_corrupted(state);
                self.writer.clear_poison();
                drop(slot);
                drop(dead);
                self.queue.ring();
                WriterTry::Recovered
            }
        }
    }

    /// Tries to write all framed `messages` directly in one non-blocking write
    /// call without blocking the caller or overtaking queued frames of any
    /// touched traffic class.
    fn try_direct_batch(&self, state: &State, messages: &[(u16, Bytes)]) -> DirectOutcome {
        if messages.is_empty() {
            return DirectOutcome::Accepted;
        }
        let count = messages.len() as u64;
        state
            .direct_send_attempts
            .fetch_add(count, Ordering::Relaxed);
        let limit = if state.secured.load(Ordering::Relaxed) {
            TLS_DIRECT_MAX
        } else {
            GATHER
        };
        let mut total = 0usize;
        let mut class_mask = 0u8;
        for (_, msg) in messages {
            class_mask |= 1u8 << message_class(msg);
            let Some(frame_len) = msg.len().checked_add(4) else {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                return DirectOutcome::Fallback;
            };
            let Some(next) = total.checked_add(frame_len) else {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                return DirectOutcome::Fallback;
            };
            total = next;
            if total > limit {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                return DirectOutcome::Fallback;
            }
        }
        for c in 0..NUM_CLASSES {
            if class_mask & (1u8 << c) != 0 && !self.queue.is_class_empty(c) {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                state.direct_send_queued.fetch_add(count, Ordering::Relaxed);
                return DirectOutcome::Fallback;
            }
        }
        let mut slot = match self.try_lock_writer(state) {
            WriterTry::Guard(guard) => guard,
            WriterTry::Contended => {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                state
                    .direct_send_contended
                    .fetch_add(count, Ordering::Relaxed);
                return DirectOutcome::Fallback;
            }
            WriterTry::Recovered => {
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                return DirectOutcome::Fallback;
            }
        };
        for c in 0..NUM_CLASSES {
            if class_mask & (1u8 << c) != 0 && slot.transport[c] != TRANSPORT_TCP {
                drop(slot);
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                return DirectOutcome::Fallback;
            }
        }
        let class_busy = (0..NUM_CLASSES).any(|c| {
            class_mask & (1u8 << c) != 0
                && (slot.sender_holding[c] || !self.queue.is_class_empty(c))
        });
        if slot.has_pending() || class_busy {
            drop(slot);
            state
                .direct_send_fallbacks
                .fetch_add(count, Ordering::Relaxed);
            state.direct_send_queued.fetch_add(count, Ordering::Relaxed);
            return DirectOutcome::Fallback;
        }
        let sgen = state.said_gen.load(Ordering::Acquire);
        let tgen = self.target_gen.load(Ordering::Acquire);
        let WriteSlot {
            conn,
            tail,
            tail_pos,
            pending_flush,
            pending_count,
            broken,
            ..
        } = &mut *slot;
        let Some(active) = conn.as_mut() else {
            drop(slot);
            state
                .direct_send_fallbacks
                .fetch_add(count, Ordering::Relaxed);
            return DirectOutcome::Fallback;
        };
        if active.said_gen != sgen
            || active.target_gen != tgen
            || messages.iter().any(|(v, _)| *v != active.version)
        {
            drop(slot);
            state
                .direct_send_fallbacks
                .fetch_add(count, Ordering::Relaxed);
            return DirectOutcome::Fallback;
        }
        let use_stack = total <= DIRECT_STACK_BUF;
        let write_res = if use_stack {
            let mut stack = [0u8; DIRECT_STACK_BUF];
            let mut at = 0;
            for (_, msg) in messages {
                stack[at..at + 4].copy_from_slice(&(msg.len() as u32).to_le_bytes());
                at += 4;
                stack[at..at + msg.len()].copy_from_slice(msg);
                at += msg.len();
            }
            match active.stream.write(&stack[..total]) {
                Ok(k) if k > 0 && k < total => {
                    tail.clear();
                    tail.extend_from_slice(&stack[k..total]);
                    *tail_pos = 0;
                    Ok(k)
                }
                other => other,
            }
        } else {
            tail.clear();
            tail.reserve(total);
            for (_, msg) in messages {
                put(tail, msg);
            }
            active.stream.write(tail)
        };
        match write_res {
            Ok(0) => {
                let dead = conn.take();
                shrink_tail(tail);
                *tail_pos = 0;
                *pending_flush = false;
                *pending_count = 0;
                *broken = true;
                drop(slot);
                drop(dead);
                state.dropped.fetch_add(count, Ordering::Relaxed);
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                self.queue.ring();
                DirectOutcome::Dropped
            }
            Ok(k) if k >= total => {
                let flush_res = if active.stream.wants_write() {
                    // `write()` already attempted one socket write and left
                    // buffered outbound bytes (for example TLS ciphertext after
                    // `WouldBlock` or a partial write): hand draining to the
                    // sender thread without a second write call here.
                    Err(io::ErrorKind::WouldBlock.into())
                } else {
                    active.stream.flush()
                };
                match flush_res {
                    Ok(()) => {
                        active.last_write = Instant::now();
                        if !use_stack {
                            shrink_tail(tail);
                        }
                        *tail_pos = 0;
                        drop(slot);
                        state.sent.fetch_add(count, Ordering::Relaxed);
                        state.direct_send_hits.fetch_add(count, Ordering::Relaxed);
                        DirectOutcome::Accepted
                    }
                    Err(e) if waits(&e) => {
                        if !use_stack {
                            shrink_tail(tail);
                        }
                        *tail_pos = 0;
                        *pending_flush = true;
                        *pending_count = count;
                        drop(slot);
                        self.queue.ring();
                        state
                            .direct_send_partial
                            .fetch_add(count, Ordering::Relaxed);
                        DirectOutcome::Accepted
                    }
                    Err(_) => {
                        let dead = conn.take();
                        shrink_tail(tail);
                        *tail_pos = 0;
                        *pending_flush = false;
                        *pending_count = 0;
                        *broken = true;
                        drop(slot);
                        drop(dead);
                        state.dropped.fetch_add(count, Ordering::Relaxed);
                        state
                            .direct_send_fallbacks
                            .fetch_add(count, Ordering::Relaxed);
                        self.queue.ring();
                        DirectOutcome::Dropped
                    }
                }
            }
            Ok(k) => {
                if !use_stack {
                    *tail_pos = k;
                }
                *pending_flush = true;
                *pending_count = count;
                drop(slot);
                self.queue.ring();
                state
                    .direct_send_partial
                    .fetch_add(count, Ordering::Relaxed);
                DirectOutcome::Accepted
            }
            Err(e) if waits(&e) => {
                if !use_stack {
                    shrink_tail(tail);
                }
                *tail_pos = 0;
                drop(slot);
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                DirectOutcome::Fallback
            }
            Err(_) => {
                let dead = conn.take();
                shrink_tail(tail);
                *tail_pos = 0;
                *pending_flush = false;
                *pending_count = 0;
                *broken = true;
                drop(slot);
                drop(dead);
                state.dropped.fetch_add(count, Ordering::Relaxed);
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                self.queue.ring();
                DirectOutcome::Dropped
            }
        }
    }
}

/// Everything the table keeps for one peer node.
struct PeerEntry {
    /// Unique identifier for this sender instance, distinguishing a peer that
    /// is removed and added again.
    id: u64,
    /// Address from configuration or a group record, if any.
    record: Option<String>,
    /// Literal IP of `record`, if it parsed as a [`SocketAddr`], tracked in
    /// [`Admission::replicas_at`].
    record_ip: Option<IpAddr>,
    /// Way-back address from a live proven inbound connection, if any.
    said: Option<SaidEntry>,
    /// Highest proof sequence observed for this peer entry, preventing an
    /// older paused connection from overwriting a newer one (including when
    /// the newer connection carried no said address).
    last_proof_seq: u64,
    /// Shared outbound queue and non-blocking direct write slot.
    out: Arc<PeerOut>,
    /// Whether this entry's sender thread has been scheduled to start.
    spawned: bool,
    /// Signals this peer's sender thread to end when the entry is removed.
    stop: Arc<AtomicBool>,
    /// Version of the peer protocol last agreed on this peer's link.
    version: Arc<AtomicU16>,
    /// Shared target snapshot read by the sender thread when `target_gen` moves.
    target: Arc<Mutex<Target>>,
    /// Bumped whenever `target` changes; checked with an acquire load per send.
    target_gen: Arc<AtomicU64>,
}

impl PeerEntry {
    /// Synchronizes `target` with `record` and `said`, bumping `target_gen`
    /// only when the snapshot changes.
    fn sync_target(&self) {
        let next = Target {
            record: self.record.clone(),
            said: self.said.as_ref().map(|s| s.address.clone()),
        };
        let mut cur = lock(&self.target);
        if *cur != next {
            *cur = next;
            self.target_gen.fetch_add(1, Ordering::Release);
        }
    }
}

/// Everything needed to spawn one peer's sender thread outside
/// [`State::peers`].
struct SpawnSpec {
    to: u16,
    id: u64,
    out: Arc<PeerOut>,
    stop: Arc<AtomicBool>,
    version: Arc<AtomicU16>,
    target: Arc<Mutex<Target>>,
    target_gen: Arc<AtomicU64>,
    node: Node,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    rdma_driver: Option<Box<dyn PeerDriver>>,
}

/// Sender resources returned for signalling and dropping outside
/// [`State::peers`].
struct RemovedPeer {
    stop: Arc<AtomicBool>,
    out: Arc<PeerOut>,
}

impl RemovedPeer {
    fn shutdown(self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        self.out.disarm_direct_rdma();
        self.out.queue.close();
    }
}

/// Outcome of recording a peer's said (way-back) address.
enum SaidOutcome {
    /// Over plain TCP the node already has a configured record address, so
    /// the said address is ignored (not stored and not counted as refused).
    Ignored,
    /// A newer connection has already proved this node; drop without altering
    /// the table or counting as refused.
    Stale,
    /// Stored under this connection's slot; spawns a sender thread if `Some`.
    Stored(Option<Box<SpawnSpec>>),
    /// Refused because the source IP already holds two said entries, the peer
    /// table already holds [`LinkConfig::max_peers`] entries, or over plain
    /// TCP another source IP already holds a live said entry for that node.
    Refused,
}

/// A live dynamic sender thread, joined when done or at [`PeerLinks::stop`].
struct SenderThread {
    done: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

/// Result of setting or updating a peer's configured record address.
struct RecordUpdate {
    old_ip: Option<IpAddr>,
    new_ip: Option<IpAddr>,
    spawn: Option<Box<SpawnSpec>>,
}

/// Table sizing and initial version copied from [`LinkConfig`].
#[derive(Clone, Copy, Default)]
struct PeerLimits {
    max_peers: usize,
    queue: usize,
    protocol_max_bytes: usize,
    default_version: u16,
}

/// Bounded map from node number to peer entry, holding both configured
/// (record) peers and live way-back (said) peers.
#[derive(Default)]
struct PeerTable {
    me: u16,
    limits: PeerLimits,
    next_id: u64,
    entries: HashMap<u16, PeerEntry>,
    /// Live said entries per canonical source IP address.
    said_by_ip: HashMap<IpAddr, usize>,
    /// Configured literal record peer IPs, extending `said_cap_for` so
    /// co-located configured TLS members do not exhaust way-back room for
    /// unconfigured joining learners.
    records_by_ip: HashMap<IpAddr, usize>,
    /// Node settings once [`PeerLinks::start`] has run.
    started: Option<Node>,
}

impl PeerTable {
    fn dec_said_ip(&mut self, from: IpAddr) {
        if let Some(here) = self.said_by_ip.get_mut(&from) {
            *here -= 1;
            if *here == 0 {
                self.said_by_ip.remove(&from);
            }
        }
    }

    fn inc_record_ip(&mut self, ip: Option<IpAddr>) {
        if let Some(addr) = ip {
            *self.records_by_ip.entry(addr).or_insert(0) += 1;
        }
    }

    fn dec_record_ip(&mut self, ip: Option<IpAddr>) {
        if let Some(addr) = ip
            && let Some(here) = self.records_by_ip.get_mut(&addr)
        {
            *here -= 1;
            if *here == 0 {
                self.records_by_ip.remove(&addr);
            }
        }
    }

    fn said_cap_for(&self, from: IpAddr) -> usize {
        MAX_SAID_PER_ADDRESS.saturating_add(count(&self.records_by_ip, from))
    }

    fn make_entry(
        &mut self,
        to: u16,
        record: Option<String>,
        record_ip: Option<IpAddr>,
        said: Option<SaidEntry>,
    ) -> (PeerEntry, Option<Box<SpawnSpec>>) {
        self.next_id += 1;
        let id = self.next_id;
        let last_proof_seq = said.as_ref().map_or(0, |s| s.proof_seq);
        let stop = Arc::new(AtomicBool::new(false));
        let version = Arc::new(AtomicU16::new(self.limits.default_version));
        let target = Arc::new(Mutex::new(Target {
            record: record.clone(),
            said: said.as_ref().map(|s| s.address.clone()),
        }));
        let target_gen = Arc::new(AtomicU64::new(0));
        let out = Arc::new(PeerOut::new(
            self.limits.queue.max(1),
            self.limits.protocol_max_bytes,
            stop.clone(),
            target_gen.clone(),
        ));
        let (spawned, spec) = match self.started.clone() {
            Some(node) => (
                true,
                Some(Box::new(SpawnSpec {
                    to,
                    id,
                    out: out.clone(),
                    stop: stop.clone(),
                    version: version.clone(),
                    target: target.clone(),
                    target_gen: target_gen.clone(),
                    node,
                    #[cfg(all(target_os = "linux", target_env = "gnu"))]
                    rdma_driver: None,
                })),
            ),
            None => (false, None),
        };
        let entry = PeerEntry {
            id,
            record,
            record_ip,
            said,
            last_proof_seq,
            out,
            spawned,
            stop,
            version,
            target,
            target_gen,
        };
        (entry, spec)
    }

    /// Sets or updates `node`'s configured record address. Over plain TCP,
    /// any existing said address for `node` is cleared immediately.
    ///
    /// Returns `Err(())` when `node` is a newcomer and the table is already
    /// at `max_peers`, leaving existing entries untouched.
    fn set_record(&mut self, node: u16, addr: String, tls: bool) -> Result<RecordUpdate, ()> {
        let new_ip = addr.parse::<SocketAddr>().ok().map(address);
        if let Some(entry) = self.entries.get_mut(&node) {
            let old_ip = entry.record_ip;
            entry.record = Some(addr);
            entry.record_ip = new_ip;
            let cleared_ip = if !tls {
                entry.said.take().map(|old| old.from)
            } else {
                None
            };
            entry.sync_target();
            if old_ip != new_ip {
                self.dec_record_ip(old_ip);
                self.inc_record_ip(new_ip);
            }
            if let Some(from) = cleared_ip {
                self.dec_said_ip(from);
            }
            return Ok(RecordUpdate {
                old_ip,
                new_ip,
                spawn: None,
            });
        }
        if self.entries.len() >= self.limits.max_peers {
            return Err(());
        }
        self.inc_record_ip(new_ip);
        let (entry, spawn) = self.make_entry(node, Some(addr), new_ip, None);
        self.entries.insert(node, entry);
        Ok(RecordUpdate {
            old_ip: None,
            new_ip,
            spawn,
        })
    }

    /// Clears `node`'s configured record address, removing the entry if no
    /// live said address backs it.
    fn clear_record(&mut self, node: u16) -> (Option<IpAddr>, Option<RemovedPeer>) {
        let Some(entry) = self.entries.get_mut(&node) else {
            return (None, None);
        };
        let old_ip = entry.record_ip.take();
        entry.record = None;
        entry.sync_target();
        let has_said = entry.said.is_some();
        self.dec_record_ip(old_ip);
        if has_said {
            return (old_ip, None);
        }
        let removed = self.entries.remove(&node).map(|e| RemovedPeer {
            stop: e.stop,
            out: e.out,
        });
        (old_ip, removed)
    }

    /// Force-removes a newcomer entry matching `id` when spawning its sender
    /// thread failed, even if a concurrent `set_record` or `set_said` attached
    /// state to that entry in the meantime.
    fn rollback_entry(&mut self, node: u16, id: u64) -> Option<(Option<IpAddr>, RemovedPeer)> {
        if self.entries.get(&node).is_none_or(|e| e.id != id) {
            return None;
        }
        let entry = self.entries.remove(&node)?;
        self.dec_record_ip(entry.record_ip);
        if let Some(said) = entry.said {
            self.dec_said_ip(said.from);
        }
        Some((
            entry.record_ip,
            RemovedPeer {
                stop: entry.stop,
                out: entry.out,
            },
        ))
    }

    /// Records that `node` was proved by a newer connection carrying no said
    /// address, preventing an older paused connection from installing a stale
    /// said address into an existing entry.
    fn note_proof(&mut self, node: u16, proof_seq: u64) {
        if let Some(entry) = self.entries.get_mut(&node)
            && proof_seq > entry.last_proof_seq
        {
            entry.last_proof_seq = proof_seq;
        }
    }

    /// Records `claim.address` as the way-back address of `node` from proven
    /// inbound connection `claim.slot` (`claim.proof_seq`) at canonical source
    /// IP `claim.from`.
    fn set_said(&mut self, node: u16, claim: SaidClaim) -> SaidOutcome {
        if node == self.me || node == NO_NODE {
            return SaidOutcome::Refused;
        }
        if let Some(entry) = self.entries.get(&node) {
            if !claim.tls && entry.record.is_some() {
                return SaidOutcome::Ignored;
            }
            if claim.proof_seq <= entry.last_proof_seq {
                return SaidOutcome::Stale;
            }
            if !claim.tls
                && let Some(existing) = &entry.said
                && existing.from != claim.from
            {
                return SaidOutcome::Refused;
            }
            let same_ip = entry.said.as_ref().is_some_and(|s| s.from == claim.from);
            if !same_ip && count(&self.said_by_ip, claim.from) >= self.said_cap_for(claim.from) {
                if claim.tls
                    && let Some(entry) = self.entries.get_mut(&node)
                {
                    entry.last_proof_seq = claim.proof_seq;
                }
                return SaidOutcome::Refused;
            }
            let old_from = self
                .entries
                .get_mut(&node)
                .and_then(|e| e.said.take())
                .map(|old| old.from);
            if let Some(old_from) = old_from {
                self.dec_said_ip(old_from);
            }
            *self.said_by_ip.entry(claim.from).or_insert(0) += 1;
            if let Some(entry) = self.entries.get_mut(&node) {
                entry.last_proof_seq = claim.proof_seq;
                entry.said = Some(SaidEntry {
                    slot: claim.slot,
                    proof_seq: claim.proof_seq,
                    from: claim.from,
                    address: claim.address,
                });
                entry.sync_target();
            }
            return SaidOutcome::Stored(None);
        }
        if count(&self.said_by_ip, claim.from) >= self.said_cap_for(claim.from)
            || self.entries.len() >= self.limits.max_peers
        {
            return SaidOutcome::Refused;
        }
        *self.said_by_ip.entry(claim.from).or_insert(0) += 1;
        let said = SaidEntry {
            slot: claim.slot,
            proof_seq: claim.proof_seq,
            from: claim.from,
            address: claim.address,
        };
        let (entry, spec) = self.make_entry(node, None, None, Some(said));
        self.entries.insert(node, entry);
        SaidOutcome::Stored(spec)
    }

    /// Removes `node`'s way-back address when supplied by `slot`, dropping
    /// the entry too if no configured record address backs it.
    fn clear_said(&mut self, node: u16, slot: u64) -> Option<RemovedPeer> {
        let old_from = {
            let entry = self.entries.get_mut(&node)?;
            if entry.said.as_ref()?.slot != slot {
                return None;
            }
            let old = entry.said.take()?;
            entry.sync_target();
            old.from
        };
        self.dec_said_ip(old_from);
        if self.entries.get(&node).is_some_and(|e| e.record.is_none()) {
            return self.entries.remove(&node).map(|e| RemovedPeer {
                stop: e.stop,
                out: e.out,
            });
        }
        None
    }
}

/// Inbound slot accounting paired with the admission limits so one lock
/// governs both.
#[derive(Debug, Default)]
struct InboundGate {
    held: Held,
    admission: Admission,
}

#[derive(Default)]
struct State {
    stop: AtomicBool,
    secured: AtomicBool,
    sent: AtomicU64,
    received: AtomicU64,
    dropped: AtomicU64,
    stale: AtomicU64,
    connects: AtomicU64,
    failed: AtomicU64,
    refused: AtomicU64,
    refused_per_address: AtomicU64,
    abandoned: AtomicU64,
    misplaced: AtomicU64,
    taken_into_reserve: AtomicU64,
    versions_refused: AtomicU64,
    skipped: AtomicU64,
    direct_send_attempts: AtomicU64,
    direct_send_hits: AtomicU64,
    direct_send_partial: AtomicU64,
    direct_send_fallbacks: AtomicU64,
    direct_send_contended: AtomicU64,
    direct_send_queued: AtomicU64,
    reader_wakes_coalesced: AtomicU64,
    busy_poll_applied: AtomicU64,
    busy_poll_unset: AtomicU64,
    spin_nanos: AtomicU64,
    peers_refused: AtomicU64,
    /// Initial peer-protocol version copied from [`LinkConfig::versions`].
    default_version: u16,
    /// Dynamic table of peers, behind an [`RwLock`] so `send` takes only a
    /// shared read lock on the steady-state path.
    peers: RwLock<PeerTable>,
    /// The listening address this node announces in field 1 of its hello.
    said_address: RwLock<Option<String>>,
    /// Bumped whenever `said_address` changes.
    said_gen: AtomicU64,
    /// Optional local two-phase rolling-upgrade wire capabilities announced in
    /// field 5 of hellos.
    local_wire_caps: RwLock<Option<PeerWireCaps>>,
    /// Verified peer wire capabilities received in field 5 of peer hellos.
    peer_wire_caps: RwLock<HashMap<u16, PeerWireCaps>>,
    /// Bumped whenever `clear_record` or `rollback_entry` removes a peer entry
    /// so still-open inbound readers can restore a peer's way-back address
    /// without locking on the steady-state hot path.
    peers_cleared_gen: AtomicU64,
    /// Inbound connections being read and admission rules for new ones.
    inbound: Mutex<InboundGate>,
    /// Lock-free cache of agreed peer-protocol versions for node numbers
    /// `0..FAST_VERSIONS`.
    fast_versions: [AtomicU16; FAST_VERSIONS],
    /// Lock-free two-level cache of agreed peer-protocol versions for node
    /// numbers `>= FAST_VERSIONS`.
    high_versions: HighVersions,
    /// The newest refusals, oldest first, at most [`REFUSALS_KEPT`].
    refusals: Mutex<VecDeque<LinkRefused>>,
    /// Live sender threads (reaped as new ones start, joined at stop).
    senders: Mutex<Vec<SenderThread>>,
    /// Failure-detection bound in nanoseconds (`smallest_election_timeout / 2`).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    failure_bound_nanos: AtomicU64,
    /// Optional RDMA coordinator installed by [`PeerLinks::start`].
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    rdma_layer: RwLock<Option<Arc<Layer>>>,
    /// Monotonic counter identifying each proven inbound TCP connection so a
    /// replaced older reader cannot clear a newer connection's `in_up` state.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    in_conn_seq: AtomicU64,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    in_conn_latest: Mutex<HashMap<u16, u64>>,
    /// Dynamic peer RDMA-attach + sender-spawn calls currently executing,
    /// awaited by [`TcpLinks::stop`] before draining senders and stopping the
    /// RDMA poller so no `PeerHandles` survive teardown.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    in_flight_spawns: AtomicUsize,
    /// Optional structured operational event sink metadata (`(node_id, sink)`).
    event_sink: OnceLock<(u64, Arc<dyn EventSink>)>,
}

impl State {
    #[inline]
    fn emit_event(&self, level: EventLevel, kind: EventKind<'_>) {
        if let Some((node_id, sink)) = self.event_sink.get() {
            sink.emit(&OperationalEvent::now(level, Some(*node_id), None, kind));
        }
    }

    fn has_record(&self, node: u16) -> bool {
        read_lock(&self.peers)
            .entries
            .get(&node)
            .is_some_and(|entry| entry.record.is_some())
    }

    fn has_peer(&self, node: u16) -> bool {
        read_lock(&self.peers).entries.contains_key(&node)
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn matches_record_ip(&self, node: u16, from: IpAddr) -> bool {
        read_lock(&self.peers)
            .entries
            .get(&node)
            .is_some_and(|entry| entry.record_ip == Some(from))
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn rdma_layer(&self) -> Option<Arc<Layer>> {
        read_lock(&self.rdma_layer).clone()
    }

    fn said_address(&self) -> Option<String> {
        read_lock(&self.said_address).clone()
    }

    fn local_wire_caps(&self) -> Option<PeerWireCaps> {
        *read_lock(&self.local_wire_caps)
    }

    fn set_peer_wire_caps(&self, peer: u16, caps: Option<PeerWireCaps>) {
        let mut map = write_lock(&self.peer_wire_caps);
        if let Some(caps) = caps {
            map.insert(peer, caps);
        } else {
            map.remove(&peer);
        }
    }

    fn set_version(&self, to: u16, id: u64, slot: &AtomicU16, version: u16) {
        slot.store(version, Ordering::Relaxed);
        // Hold the shared `peers` lock across the store so a concurrent
        // removal holding the write lock cannot have its reset clobbered.
        if let Some(fast) = self.fast_versions.get(usize::from(to)) {
            let table = read_lock(&self.peers);
            if table.entries.get(&to).is_some_and(|e| e.id == id) {
                fast.store(version, Ordering::Relaxed);
            }
        } else {
            let table = read_lock(&self.peers);
            if table.entries.get(&to).is_some_and(|e| e.id == id) {
                self.high_versions.set(to, version, self.default_version);
            }
        }
    }

    /// Resets the cached version for `to` to `default_version`. Callers must
    /// hold `self.peers` for writing so this cannot race with
    /// [`Self::set_version`].
    fn reset_fast_version(&self, to: u16) {
        if let Some(fast) = self.fast_versions.get(usize::from(to)) {
            fast.store(self.default_version, Ordering::Relaxed);
        } else {
            self.high_versions.reset(to, self.default_version);
        }
    }

    /// Updates `Admission::replicas_at`. Callers must hold `self.peers` for
    /// writing (global lock order `peers -> inbound`) so concurrent `peer()`
    /// calls cannot reorder increments and decrements.
    fn update_replica_ip(&self, old_ip: Option<IpAddr>, new_ip: Option<IpAddr>) {
        if old_ip == new_ip {
            return;
        }
        let mut gate = lock(&self.inbound);
        if let Some(old) = old_ip {
            gate.admission.remove_replica_at(old);
        }
        if let Some(new) = new_ip {
            gate.admission.add_replica_at(new);
        }
    }

    /// Removes newcomer `node` (`id`) after `spawn_sender` fails, restoring
    /// `said_by_ip`, `replicas_at`, and `fast_versions` under `peers -> inbound`.
    fn rollback_failed_spawn(&self, node: u16, id: u64) {
        let removed = {
            let mut table = write_lock(&self.peers);
            match table.rollback_entry(node, id) {
                Some((record_ip, removed)) => {
                    self.reset_fast_version(node);
                    self.peers_cleared_gen.fetch_add(1, Ordering::Release);
                    self.update_replica_ip(record_ip, None);
                    Some(removed)
                }
                None => None,
            }
        };
        if let Some(removed) = removed {
            removed.shutdown();
        }
        if !self.stop.load(Ordering::Relaxed) {
            self.peers_refused.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Counts and records a link refused at its hello. A refusal equal to
    /// one recorded, of the same peer at the same end for the same reason,
    /// raises that one's count and becomes the newest, so that a peer tried
    /// again every second does not push out every other reason.
    fn refuse(&self, peer: Option<u16>, address: IpAddr, dialled: bool, why: LinkRefusal) {
        let mut kept = lock(&self.refusals);
        // Counted under the lock, so that the count and the record agree
        // whenever both are read.
        if matches!(why, LinkRefusal::NoSharedVersion { .. }) {
            self.versions_refused.fetch_add(1, Ordering::Relaxed);
        }
        let same = |r: &LinkRefused| {
            (r.peer, r.address, r.dialled, r.why) == (peer, address, dialled, why)
        };
        let refusal = match kept.iter().position(same).and_then(|at| kept.remove(at)) {
            Some(again) => LinkRefused {
                times: again.times + 1,
                ..again
            },
            None => LinkRefused {
                peer,
                address,
                dialled,
                why,
                times: 1,
            },
        };
        if kept.len() >= REFUSALS_KEPT {
            kept.pop_front();
        }
        kept.push_back(refusal);
        drop(kept);
        if self.event_sink.get().is_some() {
            let reason = why.to_string();
            self.emit_event(
                EventLevel::Warn,
                EventKind::PeerLinkRefused {
                    addr: Some(SocketAddr::new(address, 0)),
                    peer: peer.map(u64::from),
                    reason: &reason,
                },
            );
        }
    }
}

/// What decides which connections from peers a node takes, as its settings
/// and the addresses of its group give it. With [`Held::take`], it is the
/// one place where that is decided.
///
/// A connection not yet proven goes into the room for such connections from
/// any address, [`LinkConfig::unproven_room`], while its address holds
/// fewer there than it may. When that room is full, or its address holds as
/// many there as it may, a connection from an address that a replica of
/// the group listens at goes into the kept slots, [`LinkConfig::kept`], up
/// to as many at once as there are replicas at that address. Addresses are
/// compared without their port, an IPv4 address written as IPv6 being the
/// IPv4 address.
#[derive(Debug, Default)]
struct Admission {
    /// [`LinkConfig::max_inbound`].
    max_inbound: usize,
    /// How many connections not yet proven one address may hold in the
    /// room for them.
    per_address: usize,
    /// The room for connections not yet proven, from any address.
    open: usize,
    /// The slots kept for the addresses of the group's replicas.
    kept: usize,
    /// How many replicas of the group, other than this node, listen at
    /// each address.
    replicas_at: HashMap<IpAddr, usize>,
}

impl Admission {
    /// What decides for replica `me` of a group whose replicas listen at
    /// `peers`, under `cfg`. Refuses settings that [`LinkConfig::check`]
    /// refuses.
    #[cfg(test)]
    fn new(me: u16, peers: &[SocketAddr], cfg: &LinkConfig) -> io::Result<Admission> {
        cfg.check()?;
        let mut replicas_at = HashMap::new();
        for (at, peer) in peers.iter().enumerate() {
            if at != usize::from(me) {
                *replicas_at.entry(address(*peer)).or_insert(0) += 1;
            }
        }
        Ok(Admission {
            max_inbound: cfg.max_inbound,
            per_address: cfg.per_address(),
            open: cfg.unproven_room(),
            kept: cfg.kept(),
            replicas_at,
        })
    }

    /// What decides for a node starting with an empty peer table under `cfg`.
    fn empty(cfg: &LinkConfig) -> io::Result<Admission> {
        cfg.check()?;
        Ok(Admission {
            max_inbound: cfg.max_inbound,
            per_address: cfg.per_address(),
            open: cfg.unproven_room(),
            kept: cfg.kept(),
            replicas_at: HashMap::new(),
        })
    }

    fn add_replica_at(&mut self, from: IpAddr) {
        *self.replicas_at.entry(from).or_insert(0) += 1;
    }

    fn remove_replica_at(&mut self, from: IpAddr) {
        if let Some(here) = self.replicas_at.get_mut(&from) {
            *here -= 1;
            if *here == 0 {
                self.replicas_at.remove(&from);
            }
        }
    }

    /// How many replicas of the group, other than this node, listen at
    /// `from`.
    fn replicas_at(&self, from: IpAddr) -> usize {
        self.replicas_at.get(&from).copied().unwrap_or(0)
    }
}

/// Where a connection not yet proven holds its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pool {
    /// The room for connections not yet proven, from any address.
    Open,
    /// The slots kept for the addresses of the group's replicas.
    Kept,
}

/// The slots of [`LinkConfig::max_inbound`] that connections from peers
/// hold, and where those that have not yet proved which replica they are
/// hold their place.
#[derive(Debug, Default)]
struct Held {
    /// Connections being read.
    all: usize,
    /// Of them, those not yet proven in the room for them from any address.
    open: usize,
    /// Of them, those not yet proven in the kept slots.
    kept: usize,
    /// Those in the room from any address, by the address they come from.
    /// An address has an entry only while it holds one, so the table holds
    /// at most [`LinkConfig::unproven_room`] entries.
    open_by_address: HashMap<IpAddr, usize>,
    /// Those in the kept slots, by the address they come from, as
    /// `open_by_address`: at most [`LinkConfig::kept`] entries.
    kept_by_address: HashMap<IpAddr, usize>,
    /// The proven connection of each replica, by the replica it proved: at
    /// most one, since a newer connection that proves the same replica
    /// takes the older one's place, and closes it.
    proven: HashMap<u16, Proven>,
    /// The number the next slot gets.
    next: u64,
    /// Monotonic sequence assigned each time a connection proves a replica,
    /// ordering way-back updates under concurrent reconnects.
    next_proof: u64,
}

/// The proven connection of a replica.
#[derive(Debug)]
struct Proven {
    /// The number of its slot.
    slot: u64,
    /// A handle on its socket, by which a newer connection that proves the
    /// same replica closes it.
    socket: Option<TcpStream>,
}

/// Why a connection from a peer was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Crowded {
    /// Its address holds as many unproven connections as it may in the room
    /// from any address, and, if replicas of the group listen at it, it
    /// found no kept slot either. The address is looked at first, so a
    /// connection refused for both reasons counts here.
    Address,
    /// The node reads as many connections, or as many unproven ones, as it
    /// may.
    Node,
}

/// How many `by_address` holds for `from`.
fn count(by_address: &HashMap<IpAddr, usize>, from: IpAddr) -> usize {
    by_address.get(&from).copied().unwrap_or(0)
}

impl Held {
    /// Takes a connection from `from`, not yet proven, if there is room for
    /// it, and says where it holds its place.
    fn take(&mut self, from: IpAddr, admission: &Admission) -> Result<Pool, Crowded> {
        let open_here = count(&self.open_by_address, from);
        let kept_here = count(&self.kept_by_address, from);
        let free = self.all < admission.max_inbound;
        let pool = if free && open_here < admission.per_address && self.open < admission.open {
            Pool::Open
        } else if free && kept_here < admission.replicas_at(from) && self.kept < admission.kept {
            Pool::Kept
        } else if open_here >= admission.per_address {
            return Err(Crowded::Address);
        } else {
            return Err(Crowded::Node);
        };
        let (held, by_address) = self.pool(pool);
        *held += 1;
        *by_address.entry(from).or_insert(0) += 1;
        self.all += 1;
        Ok(pool)
    }

    /// The count of `pool`, and its table by address.
    fn pool(&mut self, pool: Pool) -> (&mut usize, &mut HashMap<IpAddr, usize>) {
        match pool {
            Pool::Open => (&mut self.open, &mut self.open_by_address),
            Pool::Kept => (&mut self.kept, &mut self.kept_by_address),
        }
    }

    /// A connection from `from` has proved which replica it is: it gives
    /// back its place in `pool` and keeps its slot.
    fn prove(&mut self, from: IpAddr, pool: Pool) {
        let (held, by_address) = self.pool(pool);
        *held -= 1;
        if let Some(here) = by_address.get_mut(&from) {
            *here -= 1;
            if *here == 0 {
                by_address.remove(&from);
            }
        }
    }

    /// A connection from `from` has closed: it gives back its slot, and its
    /// place in `pool` if it had not proved which replica it is.
    fn close(&mut self, from: IpAddr, pool: Pool, proven: bool) {
        if !proven {
            self.prove(from, pool);
        }
        self.all -= 1;
    }

    /// Makes `proven` the connection of `replica`, and returns the socket of
    /// the one it takes the place of, to be closed.
    fn replace(&mut self, replica: u16, proven: Proven) -> Option<TcpStream> {
        self.proven.insert(replica, proven)?.socket
    }

    /// Whether `slot` is still the active proven connection of `replica`.
    fn is_proven(&self, replica: u16, slot: u64) -> bool {
        self.proven.get(&replica).is_some_and(|p| p.slot == slot)
    }

    /// The connection of slot `slot`, which proved `replica`, has closed: it
    /// is forgotten, unless a newer one has taken its place. Returns its
    /// socket, if it was still there.
    fn forget(&mut self, replica: u16, slot: u64) -> Option<TcpStream> {
        if self.proven.get(&replica)?.slot != slot {
            return None;
        }
        self.proven.remove(&replica)?.socket
    }
}

/// The slot one connection from a peer holds, from when the node takes it
/// until its thread ends.
struct Slot {
    state: Arc<State>,
    from: IpAddr,
    /// Where it held its place until it proved which replica it is.
    pool: Pool,
    /// Its number, by which the tables of proven connections and said
    /// addresses know it.
    number: u64,
    /// A handle on its connection's socket, which the table of proven
    /// connections takes once it proves a replica.
    socket: Option<TcpStream>,
    /// The node it proved for inbound slot accounting, once it has.
    proven: Option<u16>,
    /// Monotonic sequence assigned when [`Self::prove`] succeeded (`0` before).
    proof_seq: u64,
    /// The node whose way-back address this connection installed, if any.
    said: Option<u16>,
}

impl Slot {
    /// Takes a slot for a connection from `from`, if there is room.
    fn take(state: &Arc<State>, from: IpAddr) -> Result<Slot, Crowded> {
        let (pool, number) = {
            let mut gate = lock(&state.inbound);
            let InboundGate { held, admission } = &mut *gate;
            let pool = held.take(from, admission)?;
            held.next += 1;
            (pool, held.next)
        };
        if pool == Pool::Kept {
            state.taken_into_reserve.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Slot {
            state: state.clone(),
            from,
            pool,
            number,
            socket: None,
            proven: None,
            proof_seq: 0,
            said: None,
        })
    }

    /// The connection has proved it is `replica`. It takes the place of the
    /// replica's older connection, if one is still read, and closes it: each
    /// peer sends over one connection at a time, so the older one is dead,
    /// or about to be, and would otherwise hold its slot until it ends.
    /// Returns the monotonic proof sequence assigned under `state.inbound`.
    fn prove(&mut self, replica: u16) -> u64 {
        if self.proven.is_some() {
            return self.proof_seq;
        }
        self.proven = Some(replica);
        let (seq, older) = {
            let mut gate = lock(&self.state.inbound);
            gate.held.prove(self.from, self.pool);
            gate.held.next_proof += 1;
            let seq = gate.held.next_proof;
            let proven = Proven {
                slot: self.number,
                socket: self.socket.take(),
            };
            (seq, gate.held.replace(replica, proven))
        };
        self.proof_seq = seq;
        // Its reader finds the end of the stream, and gives its slot back.
        if let Some(older) = older {
            let _ = older.shutdown(Shutdown::Both);
        }
        seq
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // Clear any way-back entry (and reset `fast_versions` under `peers`)
        // before releasing the inbound slot, so callers observing
        // `inbound == 0` never still see the closed connection's said route.
        let removed = self.said.and_then(|node| {
            let mut table = write_lock(&self.state.peers);
            let removed = table.clear_said(node, self.number);
            if removed.is_some() {
                self.state.reset_fast_version(node);
            }
            removed.map(|r| (node, r))
        });
        let socket = {
            let mut gate = lock(&self.state.inbound);
            gate.held.close(self.from, self.pool, self.proven.is_some());
            self.proven
                .and_then(|replica| gate.held.forget(replica, self.number))
        };
        drop(socket);
        if let Some((node, removed)) = removed {
            removed.shutdown();
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            if let Some(layer) = self.state.rdma_layer() {
                layer.remove_peer(node);
            }
            #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
            let _ = node;
        }
    }
}

/// The address a connection from `at` counts against: an IPv4 address
/// written as IPv6 is the IPv4 address.
fn address(at: SocketAddr) -> IpAddr {
    at.ip().to_canonical()
}

/// What every thread of a node's links knows of the node.
#[derive(Clone)]
struct Node {
    me: u16,
    cfg: LinkConfig,
    security: Option<Arc<dyn LinkSecurity>>,
    /// How the node places keys, as its hello says.
    placement: KeyPlacement,
}

impl Node {
    /// Whether `node` is a valid node number other than this node (`0..=65534`
    /// and not `self.me`).
    fn is_other_node(&self, node: u16) -> bool {
        node != self.me && node != NO_NODE
    }

    /// The hello this node sends when dialling node `to`, including its said
    /// listening address (field 1) when set via [`PeerLinks::peer`] and its
    /// keep-alive period (field 3) when enabled.
    fn dial_hello(&self, to: u16, state: &State) -> Hello {
        Hello {
            cluster_id: self.cfg.cluster_id,
            node: self.me,
            to,
            versions: self.cfg.versions,
            address: state.said_address(),
            placement: self.placement,
            keep_alive_ms: self.cfg.keep_alive_ms(),
            wire_caps: state.local_wire_caps(),
        }
    }

    /// The hello this node sends in answer to node `to`'s opening hello.
    fn answer_hello(&self, to: u16, state: &State) -> Hello {
        Hello {
            cluster_id: self.cfg.cluster_id,
            node: self.me,
            to,
            versions: self.cfg.versions,
            address: None,
            placement: self.placement,
            keep_alive_ms: None,
            wire_caps: state.local_wire_caps(),
        }
    }

    /// The version a link whose other end said `theirs` speaks, or why it
    /// is refused; with `expected`, the node the other end must be. A hello
    /// meant for another node than this node is refused before anything else
    /// of the node is looked at, so that a connection that reached the wrong
    /// node proves nothing there.
    fn judge(
        &self,
        theirs: &Hello,
        expected: Option<u16>,
        local_caps: Option<PeerWireCaps>,
    ) -> Result<u16, LinkRefusal> {
        if theirs.cluster_id != self.cfg.cluster_id {
            return Err(LinkRefusal::OtherCluster {
                ours: self.cfg.cluster_id,
                theirs: theirs.cluster_id,
            });
        }
        if theirs.to != self.me {
            return Err(LinkRefusal::OtherNode {
                expected: theirs.to,
                said: self.me,
            });
        }
        if theirs.node == self.me {
            return Err(LinkRefusal::SelfNode(self.me));
        }
        if let Some(expected) = expected
            && theirs.node != expected
        {
            return Err(LinkRefusal::OtherNode {
                expected,
                said: theirs.node,
            });
        }
        if theirs.placement != self.placement {
            return Err(LinkRefusal::OtherPlacement {
                ours: self.placement,
                theirs: theirs.placement,
            });
        }
        let shared =
            self.cfg
                .versions
                .shared(theirs.versions)
                .ok_or(LinkRefusal::NoSharedVersion {
                    ours: self.cfg.versions,
                    theirs: theirs.versions,
                })?;
        if let Some(ours_caps) = local_caps {
            let theirs_caps = theirs.wire_caps.unwrap_or_else(|| {
                let active = Versions::RELEASED
                    .lowest()
                    .clamp(theirs.versions.lowest(), theirs.versions.highest());
                PeerWireCaps::new(theirs.versions.lowest(), theirs.versions.highest(), active)
                    .expect("valid hello versions")
            });
            if theirs_caps.max_supported_ver < ours_caps.min_supported_ver
                || theirs_caps.min_supported_ver > ours_caps.max_supported_ver
            {
                return Err(LinkRefusal::NoSharedVersion {
                    ours: self.cfg.versions,
                    theirs: theirs.versions,
                });
            }
            let low = self
                .cfg
                .versions
                .lowest()
                .max(theirs.versions.lowest())
                .max(ours_caps.min_supported_ver)
                .max(theirs_caps.min_supported_ver);
            let high = shared
                .min(ours_caps.max_supported_ver)
                .min(theirs_caps.max_supported_ver);
            if low > high {
                return Err(LinkRefusal::NoSharedVersion {
                    ours: self.cfg.versions,
                    theirs: theirs.versions,
                });
            }
            let desired = ours_caps.active_wire_ver.max(theirs_caps.active_wire_ver);
            return Ok(desired.clamp(low, high));
        }
        Ok(shared)
    }
}

/// Links over TCP: a listener for the peers, and a connection to each peer in
/// the node's table made by a thread of its own.
///
/// A group across hosts runs them secured: [`TcpLinks::secured`] sets up
/// each connection with a [`LinkSecurity`], as `zero-rs-server`'s TLS links
/// do to encrypt it and prove which node is at each end (D392). As
/// [`TcpLinks::bind`], [`TcpLinks::new`] and [`TcpLinks::listen`] make them,
/// nothing is encrypted or authenticated: whoever can reach the peer address
/// can speak as any node, so plain links are the choice for a network the
/// group trusts (D351).
///
/// Each connection opens with a hello each way, which says the cluster, the
/// node, the versions of the peer protocol it speaks, how it places keys, and
/// (when set on the dialler via [`PeerLinks::peer`] with its own node number)
/// the address the dialler listens at; the link speaks the highest version
/// both hold. A message then goes on the wire as its length, four bytes
/// little-endian, then the message.
pub struct TcpLinks {
    me: u16,
    cfg: LinkConfig,
    /// The cluster the hello says: the settings' own, or the group's that
    /// [`PeerLinks::cluster`] gave in place of a 0.
    cluster: AtomicU64,
    local: SocketAddr,
    listener: Mutex<Option<TcpListener>>,
    security: Option<Arc<dyn LinkSecurity>>,
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    rdma_provider: Option<crate::rdma::RdmaProvider>,
    state: Arc<State>,
    acceptor: Mutex<Option<JoinHandle<()>>>,
}

impl TcpLinks {
    /// Links for node `me` of a group whose nodes listen at `peers`, in the
    /// order of their numbers. Listens at `peers[me]` at once. They are
    /// plain, for a network the group trusts, until [`TcpLinks::secured`] is
    /// given a security.
    pub fn bind(me: u16, peers: Vec<SocketAddr>, cfg: LinkConfig) -> io::Result<TcpLinks> {
        let at = peers
            .get(usize::from(me))
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address for me"))?;
        TcpLinks::new(me, TcpListener::bind(at)?, peers, cfg)
    }

    /// Links for node `me`, which listens on `listener`, starting with an
    /// empty table of peers to be populated with [`PeerLinks::peer`]. Refuses
    /// node number `65,535` (reserved for no node) and any settings that
    /// [`TcpLinks::new`] refuses.
    pub fn listen(me: u16, listener: TcpListener, cfg: LinkConfig) -> io::Result<TcpLinks> {
        if me == NO_NODE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "node number 65535 is reserved for no node",
            ));
        }
        let admission = Admission::empty(&cfg)?;
        let local = listener.local_addr()?;
        let default_version = cfg.versions.highest();
        let limits = PeerLimits {
            max_peers: cfg.max_peers,
            queue: cfg.queue.max(1),
            protocol_max_bytes: cfg.protocol_max_bytes,
            default_version,
        };
        Ok(TcpLinks {
            me,
            cfg,
            cluster: AtomicU64::new(cfg.cluster_id),
            local,
            listener: Mutex::new(Some(listener)),
            security: None,
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            rdma_provider: None,
            state: Arc::new(State {
                spin_nanos: AtomicU64::new(duration_to_nanos(cfg.spin)),
                #[cfg(all(target_os = "linux", target_env = "gnu"))]
                failure_bound_nanos: AtomicU64::new(duration_to_nanos(DEFAULT_FAILURE_BOUND)),
                default_version,
                peers: RwLock::new(PeerTable {
                    me,
                    limits,
                    ..PeerTable::default()
                }),
                inbound: Mutex::new(InboundGate {
                    held: Held::default(),
                    admission,
                }),
                fast_versions: std::array::from_fn(|_| AtomicU16::new(default_version)),
                ..State::default()
            }),
            acceptor: Mutex::new(None),
        })
    }

    /// Links for node `me`, which listens on `listener`, of a group whose
    /// nodes listen at `peers` (formation shorthand where `peers[i]` is node
    /// `i`). For a group whose listeners are bound before their addresses are
    /// known, as on port 0. They are plain, as [`TcpLinks::bind`] makes them.
    /// Settings under which one address could hold every slot are refused
    /// with an error of kind [`io::ErrorKind::InvalidInput`] (see
    /// [`LinkConfig::max_inbound`]), as are a [`LinkConfig::max_message`] of
    /// 2^31 or more, [`LinkConfig::versions`] this build cannot encode, and
    /// more peers than [`LinkConfig::max_peers`].
    pub fn new(
        me: u16,
        listener: TcpListener,
        peers: Vec<SocketAddr>,
        cfg: LinkConfig,
    ) -> io::Result<TcpLinks> {
        if usize::from(me) >= peers.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the replica number is past the list of peers",
            ));
        }
        if peers.len() > usize::from(u16::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "more peers than there are replica numbers",
            ));
        }
        let peer_count = peers.len() - 1;
        if peer_count > cfg.max_peers {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "peer count ({peer_count}) exceeds max_peers ({})",
                    cfg.max_peers
                ),
            ));
        }
        let links = TcpLinks::listen(me, listener, cfg)?;
        for (at, addr) in peers.into_iter().enumerate() {
            if at != usize::from(me) {
                links.peer(at as u16, Some(&addr.to_string()));
            }
        }
        Ok(links)
    }

    /// The same links, with each connection set up by `security` before a
    /// message goes over it. A peer must prove which node it is, and each
    /// message it sends must name that node as its sender (D394). It takes
    /// the place of any security given before, and is for links that have not
    /// started.
    pub fn secured(mut self, security: Arc<dyn LinkSecurity>) -> TcpLinks {
        self.state.secured.store(true, Ordering::Release);
        self.security = Some(security);
        self
    }

    /// The address this node listens at.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// How many peer or said-address entries were refused because the peer
    /// table already held [`LinkConfig::max_peers`] entries, a source IP
    /// address already held two said addresses, or (over plain TCP) another
    /// source IP already held a live said address for that node.
    pub fn peers_refused(&self) -> u64 {
        self.state.peers_refused.load(Ordering::Relaxed)
    }

    /// The links refused at their hello, and the hellos this node said that
    /// got no answer, the newest last: up to 16, each with how many times
    /// it was refused for the same reason, at the same end. A link refused
    /// is counted in [`LinkStats`] too; this says why. Nothing is logged
    /// here: an embedding program logs from it.
    pub fn refusals(&self) -> Vec<LinkRefused> {
        lock(&self.state.refusals).iter().copied().collect()
    }

    /// Injects a custom RDMA verbs provider (such as the in-process stand-in)
    /// before [`PeerLinks::start`] is called.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn with_rdma_provider(mut self, provider: crate::rdma::RdmaProvider) -> TcpLinks {
        self.rdma_provider = Some(provider);
        self
    }

    /// Snapshot of RDMA availability, per-peer state, setup latency guard
    /// measurements, and detailed transport counters.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    pub fn rdma(&self) -> RdmaStats {
        match self.state.rdma_layer() {
            Some(layer) => layer.stats(),
            None => RdmaStats::default(),
        }
    }

    /// Whether the `zr-rdma` completion-poller thread was started.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_thread_started(&self) -> bool {
        self.state.rdma_layer().is_some_and(|l| l.is_active())
    }

    /// Whether inbound TCP messages pass through the RDMA open-gate wrapper.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_reader_wrapped(&self) -> bool {
        self.state.rdma_layer().is_some_and(|l| l.reader_wrapped())
    }

    /// Completion queue capacity (in entries) allocated for the RDMA device,
    /// if a device was opened.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_cq_capacity(&self) -> Option<u32> {
        self.state.rdma_layer().and_then(|l| l.cq_capacity())
    }

    /// Chosen verbs transport timer code (`4.096 µs * 2^code`), if a device was
    /// opened.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_timeout_code(&self) -> Option<u8> {
        self.state.rdma_layer().and_then(|l| l.timeout_code())
    }

    /// Returns `(go_outcomes_sent, stay_outcomes_sent)` emitted by this node's
    /// setup latency guard.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_guard_outcomes(&self) -> (u64, u64) {
        self.state
            .rdma_layer()
            .map_or((0, 0), |l| l.guard_outcomes())
    }

    /// Moves `peer`'s active RDMA queue pair on traffic class `lane` (`0..3`)
    /// into the error state to exercise fallback and recovery in tests.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn fail_rdma_lane(&self, peer: u16, lane: usize) -> bool {
        let Some(l) = Lane::ALL.get(lane).copied() else {
            return false;
        };
        self.state
            .rdma_layer()
            .is_some_and(|layer| layer.fail_lane_qp(peer, l))
    }

    /// Cumulative outer-loop iterations of the `zr-rdma` completion poller thread.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn rdma_poller_wakes(&self) -> u64 {
        self.state
            .rdma_layer()
            .map_or(0, |layer| layer.poller_wakes())
    }

    /// Injects a synthetic panic on the `zr-rdma` completion poller thread to
    /// verify unwind recovery and TCP hand-over in tests.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[doc(hidden)]
    pub fn inject_rdma_poller_panic(&self) -> bool {
        self.state
            .rdma_layer()
            .is_some_and(|layer| layer.inject_poller_panic())
    }

    /// What the links have done.
    pub fn stats(&self) -> LinkStats {
        let s = &self.state;
        let (inbound, inbound_unproven) = {
            let gate = lock(&s.inbound);
            (
                gate.held.all as u64,
                (gate.held.open + gate.held.kept) as u64,
            )
        };
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let rc = s
            .rdma_layer()
            .map_or_else(RdmaCounters::default, |l| l.quick_counters());
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let (
            rdma_peers,
            rdma_sent,
            rdma_received,
            rdma_switches,
            rdma_fallbacks,
            rdma_resent,
            rdma_lost,
            rdma_required_unmet,
            rdma_stale,
        ) = (
            rc.rdma_peers,
            rc.rdma_sent,
            rc.rdma_received,
            rc.rdma_switches,
            rc.rdma_fallbacks,
            rc.rdma_resent,
            rc.rdma_lost,
            rc.rdma_required_unmet,
            rc.stale_versions,
        );
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let (
            rdma_peers,
            rdma_sent,
            rdma_received,
            rdma_switches,
            rdma_fallbacks,
            rdma_resent,
            rdma_lost,
            rdma_required_unmet,
            rdma_stale,
        ) = (0, 0, 0, 0, 0, 0, 0, 0, 0);
        LinkStats {
            sent: s.sent.load(Ordering::Relaxed).saturating_add(rdma_sent),
            received: s
                .received
                .load(Ordering::Relaxed)
                .saturating_add(rdma_received),
            dropped: s
                .dropped
                .load(Ordering::Relaxed)
                .saturating_add(rdma_lost)
                .saturating_add(rdma_stale),
            stale: s.stale.load(Ordering::Relaxed).saturating_add(rdma_stale),
            connects: s.connects.load(Ordering::Relaxed),
            failed: s.failed.load(Ordering::Relaxed),
            refused: s.refused.load(Ordering::Relaxed),
            refused_per_address: s.refused_per_address.load(Ordering::Relaxed),
            abandoned: s.abandoned.load(Ordering::Relaxed),
            misplaced: s.misplaced.load(Ordering::Relaxed),
            taken_into_reserve: s.taken_into_reserve.load(Ordering::Relaxed),
            inbound,
            inbound_unproven,
            versions_refused: s.versions_refused.load(Ordering::Relaxed),
            skipped: s.skipped.load(Ordering::Relaxed),
            direct_send_attempts: s.direct_send_attempts.load(Ordering::Relaxed),
            direct_send_hits: s.direct_send_hits.load(Ordering::Relaxed),
            direct_send_partial: s.direct_send_partial.load(Ordering::Relaxed),
            direct_send_fallbacks: s.direct_send_fallbacks.load(Ordering::Relaxed),
            direct_send_contended: s.direct_send_contended.load(Ordering::Relaxed),
            direct_send_queued: s.direct_send_queued.load(Ordering::Relaxed),
            reader_wakes_coalesced: s.reader_wakes_coalesced.load(Ordering::Relaxed),
            busy_poll_applied: s.busy_poll_applied.load(Ordering::Relaxed),
            busy_poll_unset: s.busy_poll_unset.load(Ordering::Relaxed),
            rdma_peers,
            rdma_sent,
            rdma_received,
            rdma_switches,
            rdma_fallbacks,
            rdma_resent,
            rdma_lost,
            rdma_required_unmet,
        }
    }
}

fn spawn(name: String, run: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
    zr_io::thread::spawn(&name, None, run)
}

/// Spawns one peer's sender thread under `state.senders`, reaping any threads
/// that have already exited outside the lock. Returns `Err` if the links are
/// stopping or the OS refused to start the thread.
fn spawn_sender(state: &Arc<State>, spec: SpawnSpec) -> io::Result<()> {
    let finished: Vec<JoinHandle<()>> = {
        let mut senders = lock(&state.senders);
        let mut reaped = Vec::new();
        let mut idx = 0;
        while idx < senders.len() {
            if senders[idx].done.load(Ordering::Acquire) {
                reaped.push(senders.swap_remove(idx).handle);
            } else {
                idx += 1;
            }
        }
        reaped
    };
    for handle in finished {
        let _ = handle.join();
    }
    let mut senders = lock(&state.senders);
    if state.stop.load(Ordering::Acquire) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "the links are stopping",
        ));
    }
    let name = format!("zr-link-{}-{}", spec.node.me, spec.to);
    let state2 = state.clone();
    let done = Arc::new(AtomicBool::new(false));
    let done2 = done.clone();
    let handle = spawn(name, move || {
        send(&state2, spec);
        done2.store(true, Ordering::Release);
    })?;
    senders.push(SenderThread { done, handle });
    Ok(())
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
struct SpawnGuard<'a>(&'a AtomicUsize);

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl Drop for SpawnGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn attach_dynamic_rdma(state: &State, spec: &mut SpawnSpec) {
    let Some(layer) = state.rdma_layer() else {
        return;
    };
    if !layer.is_active() {
        return;
    }
    let version = spec.version.load(Ordering::Relaxed);
    if let Some(handles) = layer.add_peer(spec.to, spec.out.queue.raw_queues(), version) {
        spec.out.install_direct_rdma(handles.direct);
        spec.rdma_driver = Some(handles.driver);
    }
}

/// Attaches RDMA handles (when active on Linux-gnu) and spawns a dynamic peer
/// sender thread, serialized against [`TcpLinks::stop`] via a Dekker fence on
/// `state.in_flight_spawns` so no `PeerHandles` survive teardown.
fn spawn_dynamic_peer(state: &Arc<State>, spec: Box<SpawnSpec>) -> bool {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        state.in_flight_spawns.fetch_add(1, Ordering::AcqRel);
        let _guard = SpawnGuard(&state.in_flight_spawns);
        std::sync::atomic::fence(Ordering::SeqCst);
        if state.stop.load(Ordering::Acquire) {
            return false;
        }
        let mut spec = spec;
        let peer = spec.to;
        let out = spec.out.clone();
        attach_dynamic_rdma(state, &mut spec);
        if spawn_sender(state, *spec).is_ok() {
            true
        } else {
            out.disarm_direct_rdma();
            if let Some(layer) = state.rdma_layer() {
                layer.remove_peer(peer);
            }
            false
        }
    }
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    {
        spawn_sender(state, *spec).is_ok()
    }
}

/// Records `addr` as `peer`'s way-back address for `slot`, verifying under
/// `peers -> inbound` that a secured `slot` is still the active proven
/// connection and spawning a sender thread outside [`State::peers`] when
/// `peer` is a newcomer.
fn install_said(
    state: &Arc<State>,
    slot: &mut Slot,
    peer: u16,
    addr: String,
    tls: bool,
    proof_seq: u64,
) {
    let outcome = {
        let mut table = write_lock(&state.peers);
        if tls && !lock(&state.inbound).held.is_proven(peer, slot.number) {
            SaidOutcome::Stale
        } else {
            table.set_said(
                peer,
                SaidClaim {
                    slot: slot.number,
                    proof_seq,
                    from: slot.from,
                    address: addr,
                    tls,
                },
            )
        }
    };
    match outcome {
        SaidOutcome::Ignored => {
            if !tls {
                slot.prove(peer);
            }
        }
        SaidOutcome::Stale => {}
        SaidOutcome::Refused => {
            state.peers_refused.fetch_add(1, Ordering::Relaxed);
        }
        SaidOutcome::Stored(None) => {
            slot.said = Some(peer);
        }
        SaidOutcome::Stored(Some(spec)) => {
            let id = spec.id;
            if spawn_dynamic_peer(state, spec) {
                slot.said = Some(peer);
            } else {
                state.rollback_failed_spawn(peer, id);
            }
        }
    }
}

fn enqueue_slice(state: &State, out: &PeerOut, messages: &[(u16, Bytes)]) -> usize {
    let mut accepted = 0;
    let mut dropped = 0u64;
    for (version, message) in messages {
        if out.queue.try_push((*version, message.clone())) {
            accepted += 1;
        } else {
            dropped += 1;
        }
    }
    if dropped > 0 {
        state.dropped.fetch_add(dropped, Ordering::Relaxed);
    }
    accepted
}

fn send_class_run(
    state: &State,
    out: &PeerOut,
    direct_send: bool,
    class: usize,
    run: &[(u16, Bytes)],
) -> usize {
    if run.is_empty() {
        return 0;
    }
    if direct_send {
        let route = out.route[class].load(Ordering::Relaxed);
        if route == TRANSPORT_TCP {
            match out.try_direct_batch(state, run) {
                DirectOutcome::Accepted => return run.len(),
                DirectOutcome::Dropped => return 0,
                DirectOutcome::Fallback => {}
            }
        } else {
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            if route == TRANSPORT_RDMA {
                match out.try_direct_rdma(state, class, run) {
                    DirectOutcome::Accepted => return run.len(),
                    DirectOutcome::Dropped => return 0,
                    DirectOutcome::Fallback => {}
                }
            } else {
                let count = run.len() as u64;
                state
                    .direct_send_attempts
                    .fetch_add(count, Ordering::Relaxed);
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                state.direct_send_queued.fetch_add(count, Ordering::Relaxed);
            }
            #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
            {
                let count = run.len() as u64;
                state
                    .direct_send_attempts
                    .fetch_add(count, Ordering::Relaxed);
                state
                    .direct_send_fallbacks
                    .fetch_add(count, Ordering::Relaxed);
                state.direct_send_queued.fetch_add(count, Ordering::Relaxed);
            }
        }
    }
    enqueue_slice(state, out, run)
}

impl PeerLinks for TcpLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        if self.cfg.rdma.mode == RdmaMode::On {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "RDMA is built only for Linux with glibc",
            ));
        }
        let Some(listener) = lock(&self.listener).take() else {
            return Err(io::Error::other("the links have started already"));
        };
        listener.set_nonblocking(true)?;
        let me = self.me;
        let spin = if self.cfg.spin.is_zero() {
            Duration::from_nanos(self.state.spin_nanos.load(Ordering::Relaxed))
        } else {
            self.cfg.spin
        };
        let cluster_id = self.cluster.load(Ordering::Relaxed);
        let placement = inbound.placement();

        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        let (reader_inbound, mut rdma_peers) = {
            let (initial_peers, peer_addrs) = {
                let table = read_lock(&self.state.peers);
                let mut init = Vec::with_capacity(table.entries.len());
                let mut addrs = Vec::with_capacity(table.entries.len());
                for (&peer, entry) in &table.entries {
                    init.push((
                        peer,
                        entry.out.queue.raw_queues(),
                        entry.version.load(Ordering::Relaxed),
                    ));
                    if let Some(rec) = entry.record.as_deref()
                        && let Ok(sa) = rec.parse::<SocketAddr>()
                    {
                        addrs.push((peer, sa));
                    }
                }
                (init, addrs)
            };
            let profile = if spin.is_zero() {
                crate::config::Profile::Frugal
            } else {
                crate::config::Profile::Latency
            };
            let failure_bound =
                Duration::from_nanos(self.state.failure_bound_nanos.load(Ordering::Relaxed));
            let keys = self.security.as_ref().and_then(|sec| sec.rdma_keys());
            let started = match Layer::start(StartParams {
                local: me,
                cluster_id,
                local_addr: self.local,
                peer_addrs,
                max_peers: self.cfg.max_peers,
                max_message: self.cfg.max_message,
                rdma: self.cfg.rdma,
                profile,
                latency_spin: spin,
                failure_bound,
                tls: self.security.is_some(),
                keys,
                class_limits: class_limits_for(self.cfg.queue, self.cfg.protocol_max_bytes),
                initial_peers,
                inbound,
                provider: self.rdma_provider.clone(),
            }) {
                Ok(started) => started,
                Err(err) => {
                    *lock(&self.listener) = Some(listener);
                    return Err(err);
                }
            };
            *write_lock(&self.state.rdma_layer) = Some(Arc::new(started.layer));
            (started.inbound, started.peers)
        };
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let reader_inbound = inbound;

        let node = Node {
            me,
            cfg: LinkConfig {
                cluster_id,
                spin,
                ..self.cfg
            },
            security: self.security.clone(),
            placement,
        };
        let (state, accepting) = (self.state.clone(), node.clone());
        let handle = match spawn(format!("zr-links-{me}"), move || {
            accept(&state, &listener, &reader_inbound, &accepting)
        }) {
            Ok(h) => h,
            Err(err) => {
                #[cfg(all(target_os = "linux", target_env = "gnu"))]
                {
                    let now = Instant::now();
                    for (_, mut h) in rdma_peers {
                        for d in &h.direct {
                            d.disarm();
                        }
                        h.driver.hand_over_on_exit(now);
                    }
                    if let Some(layer) = self.state.rdma_layer() {
                        layer.stop();
                    }
                }
                return Err(err);
            }
        };
        *lock(&self.acceptor) = Some(handle);
        let initial: Vec<SpawnSpec> = {
            let mut table = write_lock(&self.state.peers);
            table.started = Some(node.clone());
            table
                .entries
                .iter_mut()
                .filter_map(|(&to, entry)| {
                    if entry.spawned {
                        return None;
                    }
                    entry.spawned = true;
                    #[cfg(all(target_os = "linux", target_env = "gnu"))]
                    let rdma_driver = rdma_peers.remove(&to).map(|handles| {
                        entry.out.install_direct_rdma(handles.direct);
                        handles.driver
                    });
                    Some(SpawnSpec {
                        to,
                        id: entry.id,
                        out: entry.out.clone(),
                        stop: entry.stop.clone(),
                        version: entry.version.clone(),
                        target: entry.target.clone(),
                        target_gen: entry.target_gen.clone(),
                        node: node.clone(),
                        #[cfg(all(target_os = "linux", target_env = "gnu"))]
                        rdma_driver,
                    })
                })
                .collect()
        };
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        for (_, mut unused) in rdma_peers {
            for d in &unused.direct {
                d.disarm();
            }
            unused.driver.hand_over_on_exit(Instant::now());
        }
        for spec in initial {
            spawn_sender(&self.state, spec)?;
        }
        Ok(())
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        match self.cfg.cluster_id {
            0 => {
                self.cluster.store(cluster_id, Ordering::Relaxed);
                Ok(())
            }
            ours if ours == cluster_id => Ok(()),
            ours => Err(ours),
        }
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        let out = {
            let table = read_lock(&self.state.peers);
            let Some(entry) = table.entries.get(&to) else {
                return false;
            };
            entry.out.clone()
        };
        if self.state.stop.load(Ordering::Relaxed) || out.stop.load(Ordering::Relaxed) {
            self.state.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let class = message_class(&message);
        let item = (version, message);
        if self.cfg.direct_send {
            let route = out.route[class].load(Ordering::Relaxed);
            if route == TRANSPORT_TCP {
                match out.try_direct_batch(&self.state, std::slice::from_ref(&item)) {
                    DirectOutcome::Accepted => return true,
                    DirectOutcome::Dropped => return false,
                    DirectOutcome::Fallback => {}
                }
            } else {
                #[cfg(all(target_os = "linux", target_env = "gnu"))]
                if route == TRANSPORT_RDMA {
                    match out.try_direct_rdma(&self.state, class, std::slice::from_ref(&item)) {
                        DirectOutcome::Accepted => return true,
                        DirectOutcome::Dropped => return false,
                        DirectOutcome::Fallback => {}
                    }
                } else {
                    self.state
                        .direct_send_attempts
                        .fetch_add(1, Ordering::Relaxed);
                    self.state
                        .direct_send_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                    self.state
                        .direct_send_queued
                        .fetch_add(1, Ordering::Relaxed);
                }
                #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
                {
                    self.state
                        .direct_send_attempts
                        .fetch_add(1, Ordering::Relaxed);
                    self.state
                        .direct_send_fallbacks
                        .fetch_add(1, Ordering::Relaxed);
                    self.state
                        .direct_send_queued
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if out.queue.try_push(item) {
            true
        } else {
            self.state.dropped.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    fn send_batch(&self, to: u16, messages: &[(u16, Bytes)]) -> usize {
        if messages.is_empty() {
            return 0;
        }
        let out = {
            let table = read_lock(&self.state.peers);
            let Some(entry) = table.entries.get(&to) else {
                return 0;
            };
            entry.out.clone()
        };
        if self.state.stop.load(Ordering::Relaxed) || out.stop.load(Ordering::Relaxed) {
            self.state
                .dropped
                .fetch_add(messages.len() as u64, Ordering::Relaxed);
            return 0;
        }
        if !self.cfg.direct_send {
            return enqueue_slice(&self.state, &out, messages);
        }
        let all_tcp = (0..NUM_CLASSES)
            .all(|c| out.route[c].load(Ordering::Relaxed) == TRANSPORT_TCP)
            || messages
                .iter()
                .all(|(_, m)| out.route[message_class(m)].load(Ordering::Relaxed) == TRANSPORT_TCP);
        if all_tcp {
            match out.try_direct_batch(&self.state, messages) {
                DirectOutcome::Accepted => return messages.len(),
                DirectOutcome::Dropped => return 0,
                DirectOutcome::Fallback => return enqueue_slice(&self.state, &out, messages),
            }
        }
        let mut accepted = 0;
        let mut start = 0;
        while start < messages.len() {
            let class = message_class(&messages[start].1);
            let mut end = start + 1;
            while end < messages.len() && message_class(&messages[end].1) == class {
                end += 1;
            }
            accepted += send_class_run(&self.state, &out, true, class, &messages[start..end]);
            start = end;
        }
        accepted
    }

    fn set_spin(&self, spin: Duration) {
        if self.cfg.spin.is_zero() {
            self.state
                .spin_nanos
                .store(duration_to_nanos(spin), Ordering::Relaxed);
        }
    }

    fn bound_failure_detection(&self, within: Duration) {
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        self.state
            .failure_bound_nanos
            .store(duration_to_nanos(within), Ordering::Relaxed);
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        let _ = within;
    }

    fn set_event_sink(&self, node_id: u64, sink: Arc<dyn EventSink>) {
        let _ = self.state.event_sink.set((node_id, sink));
    }

    fn versions(&self, into: &mut [u16]) {
        let fast_len = into.len().min(FAST_VERSIONS);
        for (at, version) in into[..fast_len].iter_mut().enumerate() {
            *version = self.state.fast_versions[at].load(Ordering::Relaxed);
        }
        if into.len() > FAST_VERSIONS {
            let fallback = self.cfg.versions.highest();
            for (offset, version) in into[FAST_VERSIONS..].iter_mut().enumerate() {
                let at = FAST_VERSIONS + offset;
                *version = u16::try_from(at).map_or(fallback, |node| {
                    self.state.high_versions.get(node, fallback)
                });
            }
        }
    }

    fn version(&self, node: u16) -> u16 {
        if let Some(fast) = self.state.fast_versions.get(usize::from(node)) {
            return fast.load(Ordering::Relaxed);
        }
        self.state
            .high_versions
            .get(node, self.cfg.versions.highest())
    }

    fn peer(&self, node: u16, address: Option<&str>) {
        if node == NO_NODE {
            return;
        }
        if node == self.me {
            let next = match address {
                Some(addr) if valid_address(addr, true) => Some(addr),
                Some(_) => return,
                None => None,
            };
            let mut said = write_lock(&self.state.said_address);
            if said.as_deref() != next {
                *said = next.map(str::to_string);
                self.state.said_gen.fetch_add(1, Ordering::Release);
            }
            return;
        }
        match address {
            Some(addr) => {
                if !valid_address(addr, false) {
                    return;
                }
                let tls = self.state.secured.load(Ordering::Acquire);
                let spawn = {
                    let mut table = write_lock(&self.state.peers);
                    let Ok(update) = table.set_record(node, addr.to_string(), tls) else {
                        self.state.peers_refused.fetch_add(1, Ordering::Relaxed);
                        return;
                    };
                    self.state.update_replica_ip(update.old_ip, update.new_ip);
                    update.spawn
                };
                if usize::from(node) >= FAST_VERSIONS {
                    self.state
                        .high_versions
                        .ensure_slot(node, self.state.default_version);
                }
                if let Some(spec) = spawn {
                    let id = spec.id;
                    if !spawn_dynamic_peer(&self.state, spec) {
                        self.state.rollback_failed_spawn(node, id);
                    }
                }
            }
            None => {
                let removed = {
                    let mut table = write_lock(&self.state.peers);
                    let (old_ip, removed) = table.clear_record(node);
                    if removed.is_some() {
                        self.state.reset_fast_version(node);
                        self.state.peers_cleared_gen.fetch_add(1, Ordering::Release);
                    }
                    self.state.update_replica_ip(old_ip, None);
                    removed
                };
                if let Some(removed) = removed {
                    removed.shutdown();
                    #[cfg(all(target_os = "linux", target_env = "gnu"))]
                    if let Some(layer) = self.state.rdma_layer() {
                        layer.remove_peer(node);
                    }
                }
            }
        }
    }

    fn peer_count(&self) -> usize {
        read_lock(&self.state.peers)
            .entries
            .keys()
            .filter(|&&k| k != self.me)
            .count()
    }

    fn set_local_wire_caps(&self, caps: Option<PeerWireCaps>) {
        let mut guard = write_lock(&self.state.local_wire_caps);
        if *guard != caps {
            *guard = caps;
            self.state.said_gen.fetch_add(1, Ordering::Release);
        }
    }

    fn peer_wire_caps(&self, node: u16) -> Option<PeerWireCaps> {
        read_lock(&self.state.peer_wire_caps).get(&node).copied()
    }

    fn stop(&self) {
        self.state.stop.store(true, Ordering::SeqCst);
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            // Dekker pair with `spawn_dynamic_peer`: wait for any concurrent
            // `peer(Some)` or `install_said` to either push its sender thread
            // or drop its `PeerHandles` before draining senders and stopping
            // the RDMA poller.
            std::sync::atomic::fence(Ordering::SeqCst);
            while self.state.in_flight_spawns.load(Ordering::Acquire) != 0 {
                std::thread::yield_now();
            }
        }
        let outs: Vec<Arc<PeerOut>> = read_lock(&self.state.peers)
            .entries
            .values()
            .map(|entry| entry.out.clone())
            .collect();
        for out in &outs {
            out.queue.close();
        }
        if let Some(handle) = lock(&self.acceptor).take() {
            let _ = handle.join();
        }
        // Join every peer sender thread BEFORE stopping the RDMA poller so
        // every poster hands over and drops its buffer-owner reference first.
        loop {
            let senders: Vec<SenderThread> = lock(&self.state.senders).drain(..).collect();
            if senders.is_empty() {
                break;
            }
            for sender in senders {
                let _ = sender.handle.join();
            }
        }
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            for out in &outs {
                out.disarm_direct_rdma();
            }
            // Re-snapshot peers in case a dynamic entry was inserted right
            // before `stop` settled.
            let current_outs: Vec<Arc<PeerOut>> = read_lock(&self.state.peers)
                .entries
                .values()
                .map(|entry| entry.out.clone())
                .collect();
            for out in &current_outs {
                out.queue.close();
                out.disarm_direct_rdma();
            }
            if let Some(layer) = self.state.rdma_layer() {
                layer.stop();
            }
        }
        // The readers end within a poll; they hold nothing to wait for.
        let deadline = Instant::now() + 4 * POLL;
        while lock(&self.state.inbound).held.all > 0 && Instant::now() < deadline {
            std::thread::sleep(POLL / 10);
        }
    }
}

impl Drop for TcpLinks {
    fn drop(&mut self) {
        self.stop();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn read_lock<T>(m: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    m.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_lock<T>(m: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    m.write().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The body of the thread that takes connections from peers.
fn accept(state: &Arc<State>, listener: &TcpListener, inbound: &Arc<dyn Inbound>, node: &Node) {
    while !state.stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, at)) => {
                let slot = match Slot::take(state, address(at)) {
                    Ok(slot) => slot,
                    Err(crowded) => {
                        state.refused.fetch_add(1, Ordering::Relaxed);
                        if crowded == Crowded::Address {
                            state.refused_per_address.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                };
                if prepare(&stream, state, node.cfg.busy_poll_us).is_err() {
                    state.refused.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let state2 = state.clone();
                let inbound = inbound.clone();
                let node = node.clone();
                // The slot goes with the thread, and back when it ends, or
                // at once if it cannot start.
                let started = spawn("zr-link-in".to_string(), move || {
                    take(&state2, stream, &*inbound, &node, slot);
                });
                if started.is_err() {
                    state.refused.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(POLL / 5),
            Err(_) => std::thread::sleep(POLL / 5),
        }
    }
}

/// Applies `SO_BUSY_POLL` when `micros > 0`, recording success or refusal in
/// `state` without refusing the connection or stopping the node.
fn apply_busy_poll(state: &State, stream: &TcpStream, micros: u32) {
    if micros == 0 {
        return;
    }
    match zr_io::system::set_busy_poll(stream, micros) {
        Ok(true) => {
            state.busy_poll_applied.fetch_add(1, Ordering::Relaxed);
        }
        Ok(false) | Err(_) => {
            state.busy_poll_unset.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Readies a connection from a peer: blocking, with reads and writes that
/// time out at [`POLL`] so the thread sees a stop or a deadline promptly even
/// when a peer trickles bytes or stops reading.
fn prepare(stream: &TcpStream, state: &State, busy_poll_us: u32) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(POLL))?;
    stream.set_write_timeout(Some(POLL))?;
    stream.set_nodelay(true)?;
    apply_busy_poll(state, stream, busy_poll_us);
    Ok(())
}

/// Per-connection opening state handed from [`take`] to [`read`].
struct ReadConn {
    peer: u16,
    tls: bool,
    version: u16,
    said_address: Option<String>,
    keep_alive_ms: Option<u64>,
    wire_caps: Option<PeerWireCaps>,
    setup_deadline: Instant,
}

/// The body of a thread that takes one connection from a peer: it sets the
/// connection up as the node's security says, reads the peer's hello and
/// answers it, then reads its messages.
///
/// The setup and the hello (and, over plain TCP, the first whole valid
/// message) must end within [`SETUP_TIMEOUT`], so that a connection that says
/// nothing gives its slot back, over plain TCP as over a security (D397).
/// The answer goes whether the link is taken or not, once a whole hello is
/// read, so that the dialler can name why it was refused. Over a security,
/// the hello must name the node the setup proved, which immediately proves
/// the connection and records any said address under the way-back rules. Over
/// plain TCP, nothing an unproven connection says enters the peer table until
/// its first whole message arrives naming the hello's node as sender; a node
/// named by a record then proves its slot without storing a said address,
/// while an unconfigured node keeps its slot in the unproven pool and stores
/// its said address under the way-back bounds.
fn take(state: &Arc<State>, tcp: TcpStream, inbound: &dyn Inbound, node: &Node, mut slot: Slot) {
    match tcp.try_clone() {
        Ok(socket) => slot.socket = Some(socket),
        Err(_) => {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    let read_sock = if !node.cfg.spin.is_zero() {
        match tcp.try_clone() {
            Ok(sock) => Some(sock),
            Err(_) => {
                state.refused.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    } else {
        None
    };
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let (mut stream, proved): (Box<dyn LinkStream>, Option<u16>) = match &node.security {
        None => (Box::new(tcp), None),
        Some(security) => {
            let give_up = || state.stop.load(Ordering::Relaxed) || Instant::now() >= deadline;
            match security.accept(tcp, &give_up) {
                // Any valid node number other than this node may open.
                Ok((stream, peer)) if node.is_other_node(peer) => (stream, Some(peer)),
                _ if state.stop.load(Ordering::Relaxed) => return,
                Err(e) if peer_left(&e) => {
                    state.abandoned.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(e) => {
                    state.refused.fetch_add(1, Ordering::Relaxed);
                    if state.event_sink.get().is_some() {
                        let reason = format!("tls_accept_failed: {e}");
                        state.emit_event(
                            EventLevel::Warn,
                            EventKind::PeerLinkRefused {
                                addr: Some(SocketAddr::new(slot.from, 0)),
                                peer: None,
                                reason: &reason,
                            },
                        );
                    }
                    return;
                }
                Ok((_, peer)) => {
                    state.refused.fetch_add(1, Ordering::Relaxed);
                    state.emit_event(
                        EventLevel::Warn,
                        EventKind::PeerLinkRefused {
                            addr: Some(SocketAddr::new(slot.from, 0)),
                            peer: Some(u64::from(peer)),
                            reason: "unexpected_peer_node",
                        },
                    );
                    return;
                }
            }
        }
    };
    let stopping = || state.stop.load(Ordering::Relaxed);
    let hello = match read_hello(&stopping, &mut *stream, deadline) {
        Ok(hello) => hello,
        Err(Opening::Short(short)) => {
            match short {
                Short::Late | Short::Bad => {
                    state.refused.fetch_add(1, Ordering::Relaxed);
                }
                Short::Left if !state.stop.load(Ordering::Relaxed) => {
                    state.abandoned.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
            return;
        }
        Err(Opening::NotHello) => {
            state.refused.fetch_add(1, Ordering::Relaxed);
            state.refuse(proved, slot.from, false, LinkRefusal::NoHello);
            return;
        }
    };
    let verdict = node.judge(&hello, proved, state.local_wire_caps());
    let (answer_buf, answer_len) = node.answer_hello(hello.node, state).encode();
    let answered = write_all_bounded(&mut *stream, &answer_buf[..answer_len], &stopping, deadline);
    let version = match (verdict, answered) {
        (Err(why), _) => {
            state.refused.fetch_add(1, Ordering::Relaxed);
            if let LinkRefusal::OtherPlacement { ours, theirs } = why {
                state.misplaced.fetch_add(1, Ordering::Relaxed);
                inbound.peer_refused(refusal(proved, slot.from, theirs, ours));
            }
            state.refuse(Some(proved.unwrap_or(hello.node)), slot.from, false, why);
            return;
        }
        (Ok(_), Err(_)) if state.stop.load(Ordering::Relaxed) => return,
        (Ok(_), Err(e)) => {
            let counter = if peer_left(&e) {
                &state.abandoned
            } else {
                &state.refused
            };
            counter.fetch_add(1, Ordering::Relaxed);
            return;
        }
        (Ok(version), Ok(())) => version,
    };
    let conn = if let Some(peer) = proved {
        let proof_seq = slot.prove(peer);
        state.set_peer_wire_caps(peer, hello.wire_caps);
        if let Some(addr) = hello.address.clone() {
            install_said(state, &mut slot, peer, addr, true, proof_seq);
        } else {
            write_lock(&state.peers).note_proof(peer, proof_seq);
        }
        ReadConn {
            peer,
            tls: true,
            version,
            said_address: hello.address,
            keep_alive_ms: hello.keep_alive_ms,
            wire_caps: hello.wire_caps,
            setup_deadline: deadline,
        }
    } else {
        // Over plain TCP nothing changes in any table until the first whole
        // message names `hello.node` as its sender within `deadline`.
        ReadConn {
            peer: hello.node,
            tls: false,
            version,
            said_address: hello.address,
            keep_alive_ms: hello.keep_alive_ms,
            wire_caps: hello.wire_caps,
            setup_deadline: deadline,
        }
    };
    let read_sock = match read_sock {
        Some(sock) => {
            if sock.set_nonblocking(true).is_err() {
                state.refused.fetch_add(1, Ordering::Relaxed);
                return;
            }
            Some(sock)
        }
        None => None,
    };
    let inbound_peer = conn.peer;
    let inbound_tls = conn.tls;
    let inbound_from = slot.from;
    state.emit_event(
        EventLevel::Info,
        EventKind::PeerLinkEstablished {
            addr: Some(SocketAddr::new(inbound_from, 0)),
            peer: u64::from(inbound_peer),
            inbound: true,
            tls: inbound_tls,
        },
    );
    read(
        state,
        &mut *stream,
        read_sock.as_ref(),
        &mut slot,
        conn,
        inbound,
        node,
    );
    if !state.stop.load(Ordering::Relaxed) {
        state.emit_event(
            EventLevel::Warn,
            EventKind::PeerLinkDropped {
                addr: Some(SocketAddr::new(inbound_from, 0)),
                peer: u64::from(inbound_peer),
                reason: "inbound_closed",
            },
        );
    }
}

/// Why a read fell short of filling its buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Short {
    /// The links are stopping.
    Stop,
    /// The time it was given ran out.
    Late,
    /// The stream could not take the bytes, as a TLS record that does not
    /// decrypt.
    Bad,
    /// The peer closed the connection, or gave up on it.
    Left,
    /// Another error.
    Broken,
}

/// Why a connection did not open with a hello.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opening {
    /// Its reads fell short.
    Short(Short),
    /// It sent bytes that are not a hello.
    NotHello,
}

/// Reads the hello a connection opens with, which must have come whole by
/// `by`: a frame of the node of at most [`MAX_OPENING`] bytes, checked at
/// its length before a byte of it is read.
fn read_hello<S: Read + ?Sized>(
    stop: &dyn Fn() -> bool,
    stream: &mut S,
    by: Instant,
) -> Result<Hello, Opening> {
    let mut head = [0u8; 4];
    fill_up(stop, stream, &mut head, Some(by)).map_err(Opening::Short)?;
    let word = u32::from_le_bytes(head);
    let len = (word & !NODE_FRAME) as usize;
    if word & NODE_FRAME == 0 || len > MAX_OPENING {
        return Err(Opening::NotHello);
    }
    let mut frame = [0u8; MAX_OPENING];
    fill_up(stop, stream, &mut frame[..len], Some(by)).map_err(Opening::Short)?;
    Hello::read(&frame[..len]).ok_or(Opening::NotHello)
}

/// Writes `buf` completely and flushes `stream`, checking `stop` and
/// `deadline` before every call so a slow or non-reading peer never holds a
/// thread past `POLL` on stop or past `deadline` while running.
fn write_all_bounded<S: Write + ?Sized>(
    stream: &mut S,
    buf: &[u8],
    stop: &dyn Fn() -> bool,
    deadline: Instant,
) -> io::Result<()> {
    let mut sent = 0;
    while sent < buf.len() {
        if stop() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the links are stopping",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the write did not finish in time",
            ));
        }
        match stream.write(&buf[sent..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => sent += n,
            Err(e) if waits(&e) => {}
            Err(e) => return Err(e),
        }
    }
    loop {
        if stop() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the links are stopping",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the write did not finish in time",
            ));
        }
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(e) if waits(&e) => {}
            Err(e) => return Err(e),
        }
    }
}

/// Whether an error says that the peer closed the connection, or gave up
/// on it (see [`LinkSecurity`]).
fn peer_left(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
    )
}

/// Whether an error only says that a read or a write timed out or was
/// interrupted, so that it is to be tried again.
fn waits(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

fn classify_read_err(e: &io::Error) -> Short {
    if e.kind() == io::ErrorKind::InvalidData {
        Short::Bad
    } else if peer_left(e) {
        Short::Left
    } else {
        Short::Broken
    }
}

fn record_short(state: &State, err: Short, refuse_late: bool) {
    match err {
        Short::Bad => {
            state.refused.fetch_add(1, Ordering::Relaxed);
        }
        Short::Late if refuse_late => {
            state.refused.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
}

/// Fills `buf` from `stream`, waiting out read timeouts until `stop` says to
/// stop, or until `by` if it is given, and says why if it could not.
fn fill_up<S: Read + ?Sized>(
    stop: &dyn Fn() -> bool,
    stream: &mut S,
    buf: &mut [u8],
    by: Option<Instant>,
) -> Result<(), Short> {
    let mut got = 0;
    while got < buf.len() {
        if stop() {
            return Err(Short::Stop);
        }
        if by.is_some_and(|by| Instant::now() >= by) {
            return Err(Short::Late);
        }
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err(Short::Left),
            Ok(n) => got += n.min(buf.len() - got),
            Err(e) if waits(&e) => {}
            Err(e) => return Err(classify_read_err(&e)),
        }
    }
    Ok(())
}

/// Reusable read context carrying the peer reader's stream, optional OS socket
/// handle (set non-blocking when `spin > 0`), stop flag, and spin state.
struct ReadCtx<'a, S: LinkStream + ?Sized> {
    state: &'a State,
    stream: &'a mut S,
    sock: Option<&'a TcpStream>,
    stop: &'a dyn Fn() -> bool,
    spin: Duration,
    /// Only spin immediately after receiving bytes, never after an idle poll
    /// timeout, so quiet connections consume no spin processor time.
    allow_spin: bool,
}

impl<S: LinkStream + ?Sized> ReadCtx<'_, S> {
    fn read_some(&mut self, dst: &mut [u8], by: Option<Instant>) -> Result<usize, Short> {
        loop {
            if (self.stop)() {
                return Err(Short::Stop);
            }
            if by.is_some_and(|by| Instant::now() >= by) {
                return Err(Short::Late);
            }
            match self.stream.read(dst) {
                Ok(0) => return Err(Short::Left),
                Ok(n) => {
                    self.allow_spin = true;
                    return Ok(n.min(dst.len()));
                }
                Err(e) if waits(&e) => {
                    if self.allow_spin && !self.spin.is_zero() {
                        self.allow_spin = false;
                        let start = Instant::now();
                        while start.elapsed() < self.spin {
                            if (self.stop)() {
                                return Err(Short::Stop);
                            }
                            if by.is_some_and(|by| Instant::now() >= by) {
                                return Err(Short::Late);
                            }
                            std::hint::spin_loop();
                            match self.stream.read(dst) {
                                Ok(0) => return Err(Short::Left),
                                Ok(n) => {
                                    self.allow_spin = true;
                                    return Ok(n.min(dst.len()));
                                }
                                Err(err) if waits(&err) => {}
                                Err(err) => return Err(classify_read_err(&err)),
                            }
                        }
                    }
                    if let Some(tcp) = self.sock {
                        let wait = match by {
                            Some(deadline) => {
                                POLL.min(deadline.saturating_duration_since(Instant::now()))
                            }
                            None => POLL,
                        };
                        if !wait.is_zero() {
                            if self.stream.wants_write() {
                                let _ = zr_io::system::wait_writable(tcp, wait);
                            } else {
                                let _ = zr_io::system::wait_readable(tcp, wait);
                            }
                        }
                    } else if !self.spin.is_zero() {
                        std::thread::yield_now();
                    }
                }
                Err(e) => return Err(classify_read_err(&e)),
            }
        }
    }

    fn fill_exact(&mut self, buf: &mut [u8], by: Option<Instant>, refuse_late: bool) -> bool {
        let mut got = 0;
        while got < buf.len() {
            match self.read_some(&mut buf[got..], by) {
                Ok(n) => got += n,
                Err(err) => {
                    record_short(self.state, err, refuse_late);
                    return false;
                }
            }
        }
        true
    }

    fn skip(&mut self, mut len: usize, by: Option<Instant>, refuse_late: bool) -> bool {
        let mut piece = [0u8; 1024];
        while len > 0 {
            let n = len.min(piece.len());
            if !self.fill_exact(&mut piece[..n], by, refuse_late) {
                return false;
            }
            len -= n;
        }
        true
    }
}

/// Bounded read buffer allowing one socket read (or TLS decrypt batch) to feed
/// multiple frames without extra system calls or allocations for headers.
struct ReadBuf {
    buf: Vec<u8>,
    pos: usize,
    end: usize,
}

impl ReadBuf {
    fn new(cap: usize) -> ReadBuf {
        ReadBuf {
            buf: vec![0u8; cap],
            pos: 0,
            end: 0,
        }
    }

    fn grow_to(&mut self, cap: usize) {
        if self.buf.len() >= cap {
            return;
        }
        self.compact();
        self.buf.resize(cap, 0);
    }

    fn available(&self) -> usize {
        self.end - self.pos
    }

    fn compact(&mut self) {
        if self.pos == self.end {
            self.pos = 0;
            self.end = 0;
        } else if self.pos > 0 {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
        }
    }

    /// Ensures `need <= self.buf.len()` bytes are buffered, invoking
    /// `before_read` immediately before any underlying stream read so complete
    /// frames parsed from the prior read wake their partitions before waiting.
    fn ensure<S: LinkStream + ?Sized>(
        &mut self,
        ctx: &mut ReadCtx<'_, S>,
        need: usize,
        by: Option<Instant>,
        refuse_late: bool,
        mut before_read: impl FnMut(),
    ) -> bool {
        debug_assert!(need <= self.buf.len());
        while self.available() < need {
            before_read();
            self.compact();
            match ctx.read_some(&mut self.buf[self.end..], by) {
                Ok(n) => self.end += n,
                Err(err) => {
                    record_short(ctx.state, err, refuse_late);
                    return false;
                }
            }
        }
        true
    }

    fn take_slice(&mut self, n: usize) -> &[u8] {
        let start = self.pos;
        self.pos += n;
        &self.buf[start..start + n]
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    fn peek_first(&self) -> Option<u8> {
        (self.pos < self.end).then(|| self.buf[self.pos])
    }

    fn drain_into(&mut self, dst: &mut [u8]) -> usize {
        let n = self.available().min(dst.len());
        dst[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
        self.pos += n;
        if self.pos == self.end {
            self.pos = 0;
            self.end = 0;
        }
        n
    }

    fn discard(&mut self, n: usize) -> usize {
        let drop_n = self.available().min(n);
        self.pos += drop_n;
        if self.pos == self.end {
            self.pos = 0;
            self.end = 0;
        }
        drop_n
    }
}

/// Deduplicates partition wake-ups across all frames parsed from one socket
/// read batch, flushing on read boundary and on drop (including error exits).
struct ReaderBatch<'a> {
    state: &'a State,
    inbound: &'a dyn Inbound,
    mask: u64,
    targets: Vec<u32>,
    coalesced: u64,
}

impl<'a> ReaderBatch<'a> {
    fn new(state: &'a State, inbound: &'a dyn Inbound) -> ReaderBatch<'a> {
        ReaderBatch {
            state,
            inbound,
            mask: 0,
            targets: Vec::new(),
            coalesced: 0,
        }
    }

    fn note(&mut self, target: u32) {
        if target < 64 {
            let bit = 1u64 << target;
            if self.mask & bit != 0 {
                self.coalesced += 1;
                return;
            }
            self.mask |= bit;
            self.targets.push(target);
        } else if self.targets.contains(&target) {
            self.coalesced += 1;
        } else {
            self.targets.push(target);
        }
    }

    fn flush(&mut self) {
        if self.coalesced > 0 {
            let coalesced = std::mem::take(&mut self.coalesced);
            self.state
                .reader_wakes_coalesced
                .fetch_add(coalesced, Ordering::Relaxed);
        }
        if !self.targets.is_empty() {
            self.mask = 0;
            let mut targets = std::mem::take(&mut self.targets);
            self.inbound.wake_batch(&targets);
            targets.clear();
            self.targets = targets;
        }
    }
}

impl Drop for ReaderBatch<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Computes the next idle deadline without panicking on very large wire
/// keep-alive values (`None` when disabled or past [`Instant`]'s range).
fn idle_deadline(idle_timeout: Option<Duration>) -> Option<Instant> {
    idle_timeout.and_then(|t| Instant::now().checked_add(t))
}

/// The node a message says it is from.
fn sender(message: &[u8]) -> Option<u16> {
    let at = message.get(SENDER_AT..SENDER_AT + 2)?;
    Some(u16::from_le_bytes([at[0], at[1]]))
}

/// Reads the frames of one connection once its hello has been read.
///
/// Every message must name `conn.peer` as its sender at bytes 13..15 (D394).
/// Over plain TCP (`!conn.tls`), the connection remains unproven until its
/// first whole valid message arrives before `conn.setup_deadline`: empty
/// frames (`len == 0`) and skipped node frames prove nothing, record no said
/// address, and do not extend `conn.setup_deadline`. Once proven, if the
/// dialler announced a keep-alive period, the reader closes the connection
/// quietly (without incrementing [`LinkStats::refused`]) after three times
/// that period passes without a whole frame.
///
/// Multiple complete frames yielded by a single socket read are delivered via
/// [`Inbound::deliver_deferred`] and each affected destination partition is
/// woken at most once before the next read call (or on exit).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
struct InConnGuard<'a> {
    state: &'a State,
    layer: Option<Arc<Layer>>,
    peer: u16,
    version: u16,
    seq: u64,
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl<'a> InConnGuard<'a> {
    fn new(state: &'a State, peer: u16, version: u16) -> Self {
        Self {
            state,
            layer: None,
            peer,
            version,
            seq: 0,
        }
    }

    fn activate(&mut self) {
        if self.layer.is_some() {
            return;
        }
        let Some(layer) = self.state.rdma_layer() else {
            return;
        };
        if !layer.is_active() {
            return;
        }
        let seq = self.state.in_conn_seq.fetch_add(1, Ordering::Relaxed) + 1;
        // Hold `in_conn_latest` across `set_tcp_in` (strict leaf order
        // `in_conn_latest -> layer.events`) so concurrent reader replacements
        // cannot invert `true`/`false` notifications.
        let mut latest = lock(&self.state.in_conn_latest);
        latest.insert(self.peer, seq);
        layer.set_tcp_in(self.peer, true, self.version);
        drop(latest);
        self.seq = seq;
        self.layer = Some(layer);
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
impl Drop for InConnGuard<'_> {
    fn drop(&mut self) {
        let Some(layer) = self.layer.take() else {
            return;
        };
        let mut latest = lock(&self.state.in_conn_latest);
        if latest.get(&self.peer) == Some(&self.seq) {
            latest.remove(&self.peer);
            layer.set_tcp_in(self.peer, false, self.version);
        }
    }
}

/// Dispatches one verified kind-5 RDMA control frame read on a proven peer TCP
/// connection. Returns `false` when the connection must be refused and closed.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn handle_rdma_node_frame(
    state: &State,
    slot: &Slot,
    peer: u16,
    tls: bool,
    frame: &[u8],
    batch: &mut ReaderBatch<'_>,
) -> bool {
    let decoded = match ControlFrame::decode_frame(frame) {
        Ok(d) => d,
        Err(_) => {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return false;
        }
    };
    let Some(layer) = state.rdma_layer() else {
        state.skipped.fetch_add(1, Ordering::Relaxed);
        return true;
    };
    match decoded {
        Decoded::UnknownSubKind(_) => {
            state.skipped.fetch_add(1, Ordering::Relaxed);
            if layer.is_active() {
                layer.on_decoded_control(peer, decoded);
            }
            true
        }
        Decoded::Frame(ctrl) => {
            if matches!(ctrl, ControlFrame::Offer(_))
                && !tls
                && !state.matches_record_ip(peer, slot.from)
            {
                state.refused.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            if layer.is_active() {
                match ctrl {
                    ControlFrame::Switch { session_id, lane } => {
                        // Rule 5: flush all preceding TCP messages before opening
                        // the lane's RDMA receive gate.
                        batch.flush();
                        if !layer.try_open_switch_gate_sync(peer, session_id, lane) {
                            layer.on_decoded_control(
                                peer,
                                Decoded::Frame(ControlFrame::Switch { session_id, lane }),
                            );
                        }
                    }
                    ControlFrame::Down { .. } => {
                        batch.flush();
                        layer.on_decoded_control(peer, Decoded::Frame(ctrl));
                    }
                    other => {
                        layer.on_decoded_control(peer, Decoded::Frame(other));
                    }
                }
            } else {
                let reply = match ctrl {
                    ControlFrame::Offer(offer) => Some(ControlFrame::No {
                        session_id: offer.session_id,
                        reason: layer.no_reason(),
                    }),
                    ControlFrame::Down {
                        session_id,
                        unknown: false,
                        ..
                    } => Some(ControlFrame::Down {
                        session_id,
                        unknown: true,
                        delivered: [0; 3],
                    }),
                    _ => None,
                };
                if let Some(frame_out) = reply {
                    let out = read_lock(&state.peers)
                        .entries
                        .get(&peer)
                        .map(|e| e.out.clone());
                    if let Some(out) = out {
                        out.push_reply_control(frame_out.to_wire());
                    }
                }
            }
            true
        }
    }
}

fn read<S: LinkStream + ?Sized>(
    state: &Arc<State>,
    stream: &mut S,
    sock: Option<&TcpStream>,
    slot: &mut Slot,
    conn: ReadConn,
    inbound: &dyn Inbound,
    node: &Node,
) {
    let idle_timeout = conn
        .keep_alive_ms
        .map(|ms| Duration::from_millis(ms.saturating_mul(3)));
    let mut verified = conn.tls;
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    let mut in_guard = InConnGuard::new(state, conn.peer, conn.version);
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    if verified {
        in_guard.activate();
    }
    let mut idle_by = if verified {
        idle_deadline(idle_timeout)
    } else {
        None
    };
    let hello_said = conn.said_address;
    let hello_wire_caps = conn.wire_caps;
    let mut last_cleared_gen = state.peers_cleared_gen.load(Ordering::Acquire);
    let initial_cap = if verified {
        PROVEN_READ_BUF
    } else {
        UNPROVEN_READ_BUF
    };
    let mut rbuf = ReadBuf::new(initial_cap);
    let mut batch = ReaderBatch::new(state, inbound);
    let stopping = || state.stop.load(Ordering::Relaxed);
    let mut ctx = ReadCtx {
        state,
        stream,
        sock,
        stop: &stopping,
        spin: node.cfg.spin,
        allow_spin: false,
    };
    loop {
        let (by, refuse_late) = if verified {
            (idle_by, false)
        } else {
            (Some(conn.setup_deadline), true)
        };
        if !rbuf.ensure(&mut ctx, 4, by, refuse_late, || batch.flush()) {
            return;
        }
        let head = rbuf.take_slice(4);
        let word = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let len = (word & !NODE_FRAME) as usize;
        if len > node.cfg.max_message {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if word & NODE_FRAME != 0 {
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            if verified && len > 0 {
                if !rbuf.ensure(&mut ctx, 1, by, refuse_late, || batch.flush()) {
                    return;
                }
                if rbuf.peek_first() == Some(KIND_RDMA) {
                    if len > PROVEN_READ_BUF {
                        state.refused.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    if !rbuf.ensure(&mut ctx, len, by, refuse_late, || batch.flush()) {
                        return;
                    }
                    let frame = rbuf.take_slice(len);
                    if !handle_rdma_node_frame(state, slot, conn.peer, conn.tls, frame, &mut batch)
                    {
                        return;
                    }
                    idle_by = idle_deadline(idle_timeout);
                    continue;
                }
            }
            let skipped_buf = rbuf.discard(len);
            let rem = len - skipped_buf;
            if rem > 0 {
                batch.flush();
                if !ctx.skip(rem, by, refuse_late) {
                    return;
                }
            }
            state.skipped.fetch_add(1, Ordering::Relaxed);
            if verified {
                idle_by = idle_deadline(idle_timeout);
            }
            continue;
        }
        if len == 0 {
            // Counted in `skipped` and never delivered. On an unproven plain
            // connection it proves nothing, installs no said address, and
            // does not extend `setup_deadline`.
            state.skipped.fetch_add(1, Ordering::Relaxed);
            if verified {
                idle_by = idle_deadline(idle_timeout);
            }
            continue;
        }
        let body = if len <= rbuf.buf.len() {
            if !rbuf.ensure(&mut ctx, len, by, refuse_late, || batch.flush()) {
                return;
            }
            Bytes::copy_from_slice(rbuf.take_slice(len))
        } else {
            let mut body = vec![0u8; len];
            let have = rbuf.drain_into(&mut body);
            if have < len {
                batch.flush();
                if !ctx.fill_exact(&mut body[have..], by, refuse_late) {
                    return;
                }
            }
            Bytes::from(body)
        };
        if sender(&body) != Some(conn.peer) {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if !verified {
            verified = true;
            state.set_peer_wire_caps(conn.peer, hello_wire_caps);
            // Capture the clear generation before checking or installing the
            // route so a concurrent `clear_record` that removes `conn.peer`
            // right after this check bumps the counter past `last_cleared_gen`.
            last_cleared_gen = state.peers_cleared_gen.load(Ordering::Acquire);
            // Proof and way-back installation happen before delivery so a
            // receiver that immediately replies already sees the route.
            if state.has_record(conn.peer) {
                slot.prove(conn.peer);
            } else if let Some(addr) = hello_said.as_ref() {
                let proof_seq = slot.number;
                install_said(state, slot, conn.peer, addr.clone(), false, proof_seq);
            }
            rbuf.grow_to(PROVEN_READ_BUF);
            #[cfg(all(target_os = "linux", target_env = "gnu"))]
            in_guard.activate();
        } else if let Some(addr) = hello_said.as_ref() {
            let cleared = state.peers_cleared_gen.load(Ordering::Acquire);
            if cleared != last_cleared_gen {
                last_cleared_gen = cleared;
                if !state.has_peer(conn.peer) {
                    let proof_seq = if conn.tls {
                        slot.proof_seq
                    } else {
                        slot.number
                    };
                    install_said(state, slot, conn.peer, addr.clone(), conn.tls, proof_seq);
                }
            }
        }
        idle_by = idle_deadline(idle_timeout);
        state.received.fetch_add(1, Ordering::Relaxed);
        if let Some(target) = inbound.deliver_deferred(conn.version, body) {
            batch.note(target);
        }
    }
}

/// An open outbound connection shared through a peer's [`WriteSlot`].
struct OutConn {
    stream: Box<dyn LinkStream>,
    /// Cloned handle on the underlying TCP socket (non-blocking when
    /// [`LinkConfig::direct_send`] is enabled), used by the sender thread to
    /// wait for `POLLOUT` on `WouldBlock` without spinning.
    socket: Option<TcpStream>,
    version: u16,
    addr: String,
    used_said: bool,
    target_gen: u64,
    said_gen: u64,
    last_write: Instant,
}

impl OutConn {
    /// Checks whether target snapshot `snap` (at generation `tgen`) or local
    /// said-address changes require dropping this connection.
    fn still_valid_with(&mut self, state: &State, snap: &Target, tgen: u64) -> bool {
        if state.said_gen.load(Ordering::Acquire) != self.said_gen {
            return false;
        }
        if tgen == self.target_gen {
            return true;
        }
        self.target_gen = tgen;
        if snap.record.as_deref() == Some(self.addr.as_str()) {
            self.used_said = false;
            return true;
        }
        self.used_said && snap.said.as_deref() == Some(self.addr.as_str()) && snap.record.is_none()
    }
}

/// Revalidates `out`'s active connection against `said_gen` and `target`
/// without nesting `W` (`out.writer`) and `target`. Returns `true` if an
/// invalid connection was dropped.
fn revalidate_conn(
    state: &State,
    out: &PeerOut,
    target: &Mutex<Target>,
    target_gen: &AtomicU64,
) -> bool {
    let stale_meta = {
        let slot = out.lock_writer(state);
        slot.conn.as_ref().is_some_and(|active| {
            state.said_gen.load(Ordering::Acquire) != active.said_gen
                || target_gen.load(Ordering::Acquire) != active.target_gen
        })
    };
    if !stale_meta {
        return false;
    }
    let tgen = target_gen.load(Ordering::Acquire);
    let snap = lock(target).clone();
    let (dropped, lost, dead) = {
        let mut slot = out.lock_writer(state);
        if let Some(active) = slot.conn.as_mut()
            && !active.still_valid_with(state, &snap, tgen)
        {
            let lost = std::mem::take(&mut slot.pending_count);
            slot.clear_pending();
            (true, lost, slot.conn.take())
        } else {
            (false, 0, None)
        }
    };
    drop(dead);
    if lost > 0 {
        state.dropped.fetch_add(lost, Ordering::Relaxed);
    }
    dropped
}

/// Consecutive sub-50 µs `POLLOUT` wakeups allowed before yielding to the
/// scheduler so multi-record TLS drains do not pay a yield per chunk.
const INSTANT_POLL_YIELD: u8 = 16;

fn wait_writable_step(
    socket: Option<&TcpStream>,
    now: Instant,
    deadline: Instant,
    spin_until: &mut Option<Instant>,
    instant_polls: &mut u8,
) {
    if let Some(until) = *spin_until {
        if now < until {
            std::hint::spin_loop();
            return;
        }
        *spin_until = None;
    }
    let remaining = deadline.saturating_duration_since(now);
    if let Some(tcp) = socket {
        let wait = POLL.min(remaining);
        if !wait.is_zero() {
            let began = Instant::now();
            if zr_io::system::wait_writable(tcp, wait)
                && began.elapsed() < Duration::from_micros(50)
            {
                *instant_polls = instant_polls.saturating_add(1);
                if *instant_polls >= INSTANT_POLL_YIELD {
                    *instant_polls = 0;
                    std::thread::yield_now();
                }
            } else {
                *instant_polls = 0;
            }
        }
    } else {
        std::thread::yield_now();
    }
}

fn write_slice_out(
    active: &mut OutConn,
    buf: &[u8],
    stop: &dyn Fn() -> bool,
    deadline: Instant,
    spin: Duration,
) -> io::Result<()> {
    let mut sent = 0;
    let mut spin_until: Option<Instant> = None;
    let mut spin_ready = !spin.is_zero();
    let mut instant_polls = 0u8;
    while sent < buf.len() {
        if stop() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the links are stopping",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the write did not finish in time",
            ));
        }
        match active.stream.write(&buf[sent..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                sent += n.min(buf.len() - sent);
                spin_until = None;
                spin_ready = !spin.is_zero();
                instant_polls = 0;
            }
            Err(e) if waits(&e) => {
                if spin_ready {
                    spin_ready = false;
                    spin_until = now.checked_add(spin);
                }
                wait_writable_step(
                    active.socket.as_ref(),
                    now,
                    deadline,
                    &mut spin_until,
                    &mut instant_polls,
                );
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn flush_out(
    active: &mut OutConn,
    stop: &dyn Fn() -> bool,
    deadline: Instant,
    spin: Duration,
) -> io::Result<()> {
    let mut spin_until: Option<Instant> = None;
    let mut spin_ready = !spin.is_zero();
    let mut instant_polls = 0u8;
    loop {
        if stop() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the links are stopping",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the write did not finish in time",
            ));
        }
        match active.stream.flush() {
            Ok(()) => return Ok(()),
            Err(e) if waits(&e) => {
                if spin_ready {
                    spin_ready = false;
                    spin_until = now.checked_add(spin);
                }
                wait_writable_step(
                    active.socket.as_ref(),
                    now,
                    deadline,
                    &mut spin_until,
                    &mut instant_polls,
                );
            }
            Err(e) => return Err(e),
        }
    }
}

fn write_all_out(
    active: &mut OutConn,
    buf: &[u8],
    stop: &dyn Fn() -> bool,
    deadline: Instant,
    spin: Duration,
) -> io::Result<()> {
    write_slice_out(active, buf, stop, deadline, spin)?;
    flush_out(active, stop, deadline, spin)
}

/// Finishes any partial direct-write tail bytes and pending stream flush in
/// `slot` strictly ahead of queued messages. Returns `Err(dead_conn)` on
/// failure so the caller drops the closed socket outside `W`.
fn drain_pending(
    state: &State,
    slot: &mut WriteSlot,
    stop: &dyn Fn() -> bool,
    spin: Duration,
) -> Result<(), Option<OutConn>> {
    let flush_ok = {
        let WriteSlot {
            conn,
            tail,
            tail_pos,
            pending_flush,
            ..
        } = slot;
        match conn.as_mut() {
            Some(active) => {
                let deadline = Instant::now() + WRITE_TIMEOUT;
                let wrote = if *tail_pos < tail.len() {
                    write_slice_out(active, &tail[*tail_pos..], stop, deadline, spin).is_ok()
                } else {
                    true
                };
                let ok =
                    wrote && (!*pending_flush || flush_out(active, stop, deadline, spin).is_ok());
                if ok {
                    active.last_write = Instant::now();
                }
                ok
            }
            None => false,
        }
    };
    let count = std::mem::take(&mut slot.pending_count);
    slot.clear_pending();
    if flush_ok {
        if count > 0 {
            state.sent.fetch_add(count, Ordering::Relaxed);
        }
        Ok(())
    } else {
        let dead = slot.conn.take();
        if count > 0 {
            state.dropped.fetch_add(count, Ordering::Relaxed);
        }
        Err(dead)
    }
}

fn drop_slot_on_exit(state: &State, out: &PeerOut) {
    let (lost, dead) = {
        let mut slot = out.lock_writer(state);
        let lost = std::mem::take(&mut slot.pending_count);
        slot.clear_pending();
        slot.sender_holding = [false; NUM_CLASSES];
        (lost, slot.conn.take())
    };
    drop(dead);
    if lost > 0 {
        state.dropped.fetch_add(lost, Ordering::Relaxed);
    }
}

/// Writes an empty keep-alive frame (`len == 0`) when `period` has elapsed
/// since `active`'s last write, returning `false` if the write failed. Never
/// increments [`LinkStats::sent`] or [`LinkStats::dropped`].
fn maybe_keep_alive(
    active: &mut OutConn,
    period: Option<Duration>,
    stop: &dyn Fn() -> bool,
    spin: Duration,
) -> bool {
    let Some(period) = period else {
        return true;
    };
    if active.last_write.elapsed() < period {
        return true;
    }
    let deadline = Instant::now() + WRITE_TIMEOUT;
    if write_all_out(active, &[0u8; 4], stop, deadline, spin).is_ok() {
        active.last_write = Instant::now();
        true
    } else {
        false
    }
}

/// The body of the thread that sends to node `spec.to`. It opens a connection
/// when it has something to send and none, resolving text addresses at dial
/// time, trying the configured record address first and (over a security) the
/// peer's said address if the record address fails. When a connection is
/// already open and `direct_send` is enabled, it completes any partial direct
/// write or pending flush strictly ahead of queued frames, and drains queued
/// frames while holding the peer's write lock `W` (`W -> Q`). When a
/// connection is open and `keep_alive` is enabled, it writes an empty frame
/// once per period while quiet; it never opens a connection for a keep-alive.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn sync_slot_routes(out: &PeerOut, slot: &mut WriteSlot, driver: &dyn PeerDriver) {
    let tr = driver.transports_u8();
    slot.transport = tr;
    for (dst, &val) in out.route.iter().zip(&tr) {
        dst.store(val, Ordering::Release);
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn write_rdma_tcp_batch(
    state: &State,
    slot: &mut WriteSlot,
    batch: &TcpWriteBatch,
    stop: &dyn Fn() -> bool,
    spin: Duration,
) -> Result<bool, Option<OutConn>> {
    if batch.is_empty() {
        return Ok(false);
    }
    slot.sender_holding = [true; NUM_CLASSES];
    let deadline = Instant::now() + WRITE_TIMEOUT;
    let ok = slot
        .conn
        .as_mut()
        .is_some_and(|active| write_all_out(active, &batch.bytes, stop, deadline, spin).is_ok());
    slot.sender_holding = [false; NUM_CLASSES];
    let fresh = batch.messages.saturating_sub(batch.resent_messages);
    if ok {
        if let Some(active) = slot.conn.as_mut() {
            active.last_write = Instant::now();
        }
        if fresh > 0 {
            state.sent.fetch_add(fresh, Ordering::Relaxed);
        }
        Ok(true)
    } else {
        slot.clear_pending();
        // Count every message dropped on this failed TCP write (both fresh and
        // resent). Resent messages are already outside `rdma_lost`, so
        // `TcpLinks::stats().dropped` does not double-count them.
        if batch.messages > 0 {
            state.dropped.fetch_add(batch.messages, Ordering::Relaxed);
        }
        Err(slot.conn.take())
    }
}

/// Sender thread body when this peer is attached to an active RDMA layer.
///
/// Preserves the strict lock order `W -> S(L) -> Q(L)` during transport
/// transitions and TCP gathers, executes RDMA posts outside `W` (`S(L) -> Q(L)`
/// and `S(L) -> O`), and parks whenever `driver.can_take_now(now)` is false.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn send_rdma(state: &State, mut spec: SpawnSpec, mut driver: Box<dyn PeerDriver>) {
    let to = spec.to;
    let id = spec.id;
    let out = spec.out;
    let peer_stop = spec.stop;
    let version_slot = spec.version;
    let target = spec.target;
    let target_gen = spec.target_gen;
    let node = spec.node;
    let _ = spec.rdma_driver.take();

    let layer = state.rdma_layer();
    let keep_alive = node.cfg.keep_alive_ms().map(Duration::from_millis);
    let link_spin = node.cfg.spin;
    let mut backoff = FIRST_BACKOFF;
    let mut retry_at = Instant::now();
    let mut last_target_gen = target_gen.load(Ordering::Acquire);
    let mut allow_spin = false;
    let mut tcp_up = false;
    let mut tcp_ver = version_slot.load(Ordering::Relaxed);
    let mut batch = TcpWriteBatch::default();
    driver.set_tcp_connection(false, tcp_ver);

    let is_stopping = || state.stop.load(Ordering::Relaxed) || peer_stop.load(Ordering::Relaxed);
    let notify_tcp =
        |driver: &mut dyn PeerDriver, tcp_up: &mut bool, tcp_ver: &mut u16, ver: Option<u16>| {
            let up = ver.is_some();
            let next_ver = ver.unwrap_or(*tcp_ver);
            if *tcp_up != up || (up && *tcp_ver != next_ver) {
                *tcp_up = up;
                *tcp_ver = next_ver;
                driver.set_tcp_connection(up, next_ver);
                if let Some(ref l) = layer {
                    l.set_tcp_out(to, up, next_ver);
                }
            }
        };
    let finish = |driver: &mut dyn PeerDriver, tcp_up: &mut bool, tcp_ver: &mut u16| {
        drop_slot_on_exit(state, &out);
        notify_tcp(driver, tcp_up, tcp_ver, None);
        driver.hand_over_on_exit(Instant::now());
        for r in &out.route {
            r.store(TRANSPORT_TCP, Ordering::Release);
        }
    };

    loop {
        if is_stopping() {
            finish(&mut *driver, &mut tcp_up, &mut tcp_ver);
            return;
        }
        if revalidate_conn(state, &out, &target, &target_gen) {
            notify_tcp(&mut *driver, &mut tcp_up, &mut tcp_ver, None);
            backoff = FIRST_BACKOFF;
            retry_at = Instant::now();
        }

        // Phase 1: under write lock `W`, flush any partial direct TCP write,
        // apply transport transitions (`W -> S(L)`), sync per-class routes, and
        // write gathered TCP control/resend/data frames.
        let mut did_work = false;
        let (has_conn, need_dial, transports, wait) = {
            let mut slot = out.lock_writer(state);
            if slot.broken {
                slot.broken = false;
                notify_tcp(&mut *driver, &mut tcp_up, &mut tcp_ver, None);
                retry_at = Instant::now() + backoff;
            }
            if slot.has_pending() {
                if let Err(dead) = drain_pending(state, &mut slot, &is_stopping, link_spin) {
                    drop(slot);
                    drop(dead);
                    notify_tcp(&mut *driver, &mut tcp_up, &mut tcp_ver, None);
                    retry_at = Instant::now() + backoff;
                    allow_spin = false;
                    continue;
                }
                did_work = true;
            }
            notify_tcp(
                &mut *driver,
                &mut tcp_up,
                &mut tcp_ver,
                slot.conn.as_ref().map(|c| c.version),
            );
            let now = Instant::now();
            driver.step_tcp_and_transitions(now, &mut batch);
            if !batch.is_empty() && slot.conn.is_some() {
                match write_rdma_tcp_batch(state, &mut slot, &batch, &is_stopping, link_spin) {
                    Ok(wrote) => {
                        sync_slot_routes(&out, &mut slot, &*driver);
                        did_work |= wrote;
                    }
                    Err(dead) => {
                        sync_slot_routes(&out, &mut slot, &*driver);
                        drop(slot);
                        drop(dead);
                        notify_tcp(&mut *driver, &mut tcp_up, &mut tcp_ver, None);
                        retry_at = Instant::now() + backoff;
                        allow_spin = false;
                        continue;
                    }
                }
            } else {
                sync_slot_routes(&out, &mut slot, &*driver);
            }
            let tr = slot.transport;
            let has_conn = slot.conn.is_some();
            let need_dial = !has_conn
                && (driver.has_outbound_control()
                    || tr.iter().enumerate().any(|(c, &t)| {
                        t == TRANSPORT_HOLDING
                            || (t == TRANSPORT_TCP && !out.queue.is_class_empty(c))
                    }));
            let mut wait = match (slot.conn.as_ref(), keep_alive) {
                (Some(active), Some(period)) => {
                    POLL.min(period.saturating_sub(active.last_write.elapsed()))
                }
                _ => POLL,
            };
            if tr.contains(&TRANSPORT_RDMA) || tr.contains(&TRANSPORT_HOLDING) {
                wait = wait.min(REPEAT_INTERVAL);
            }
            (has_conn, need_dial, tr, wait)
        };

        // Phase 2: outside `W`, post RDMA probes, answers, data, and credits
        // under per-lane lock `S(L)`. If a session closed or failed, loop back
        // immediately so Phase 1 transitions to `Holding` under `W` and sends `Down`.
        if driver.step_rdma_posts(Instant::now()) {
            allow_spin = true;
            continue;
        }

        // Phase 3: open outbound TCP connection when control, Holding, or TCP
        // class work needs it.
        if need_dial {
            let tgen = target_gen.load(Ordering::Acquire);
            if tgen != last_target_gen {
                last_target_gen = tgen;
                backoff = FIRST_BACKOFF;
                retry_at = Instant::now();
            }
            let now = Instant::now();
            if now >= retry_at {
                let sgen = state.said_gen.load(Ordering::Acquire);
                let snap = lock(&target).clone();
                match open_target(state, to, &snap, &node, &peer_stop) {
                    Ok((dialed, addr, used_said)) => {
                        let ver = dialed.version;
                        let opened = OutConn {
                            stream: dialed.stream,
                            socket: dialed.socket,
                            version: ver,
                            addr,
                            used_said,
                            target_gen: tgen,
                            said_gen: sgen,
                            last_write: Instant::now(),
                        };
                        state.connects.fetch_add(1, Ordering::Relaxed);
                        backoff = FIRST_BACKOFF;
                        state.set_version(to, id, &version_slot, ver);
                        {
                            let mut slot = out.lock_writer(state);
                            slot.conn = Some(opened);
                            slot.broken = false;
                        }
                        notify_tcp(&mut *driver, &mut tcp_up, &mut tcp_ver, Some(ver));
                        allow_spin = true;
                        continue;
                    }
                    Err(_) => {
                        if !is_stopping() {
                            state.failed.fetch_add(1, Ordering::Relaxed);
                        }
                        retry_at = Instant::now() + backoff;
                        backoff = (backoff * 2).min(node.cfg.max_backoff.max(FIRST_BACKOFF));
                    }
                }
            }
            // Drop unreachable plain-TCP messages (leaving RDMA control frames
            // and Holding resend blocks intact for when the peer reconnects).
            let mut dropped = 0u64;
            for (c, &t) in transports.iter().enumerate() {
                if t == TRANSPORT_TCP {
                    dropped = dropped.saturating_add(out.queue.drop_class_gather(c));
                }
            }
            if dropped > 0 {
                state.dropped.fetch_add(dropped, Ordering::Relaxed);
            }
            allow_spin = false;
            let dial_wait = retry_at.saturating_duration_since(Instant::now()).min(wait);
            match out.queue.wait_for_predicate(
                dial_wait,
                Duration::ZERO,
                false,
                &is_stopping,
                || false,
            ) {
                WaitResult::Closed => {
                    finish(&mut *driver, &mut tcp_up, &mut tcp_ver);
                    return;
                }
                WaitResult::Ready | WaitResult::Timeout => continue,
            }
        }

        // Phase 4: park strictly when there is nothing this sender may take now.
        match out
            .queue
            .wait_for_predicate(wait, link_spin, allow_spin, &is_stopping, || {
                driver.can_take_now(Instant::now())
            }) {
            WaitResult::Closed => {
                finish(&mut *driver, &mut tcp_up, &mut tcp_ver);
                return;
            }
            WaitResult::Timeout => {
                allow_spin = false;
                if has_conn {
                    if revalidate_conn(state, &out, &target, &target_gen) {
                        notify_tcp(&mut *driver, &mut tcp_up, &mut tcp_ver, None);
                        backoff = FIRST_BACKOFF;
                        retry_at = Instant::now();
                    } else {
                        let mut slot = out.lock_writer(state);
                        if slot.has_pending() {
                            if let Err(dead) =
                                drain_pending(state, &mut slot, &is_stopping, link_spin)
                            {
                                drop(slot);
                                drop(dead);
                                notify_tcp(&mut *driver, &mut tcp_up, &mut tcp_ver, None);
                                retry_at = Instant::now() + backoff;
                            } else {
                                allow_spin = true;
                            }
                        } else if let Some(active) = slot.conn.as_mut()
                            && !maybe_keep_alive(active, keep_alive, &is_stopping, link_spin)
                        {
                            let dead = slot.conn.take();
                            let dead_addr = dead
                                .as_ref()
                                .and_then(|c| c.addr.parse::<SocketAddr>().ok());
                            drop(slot);
                            drop(dead);
                            state.emit_event(
                                EventLevel::Warn,
                                EventKind::PeerLinkDropped {
                                    addr: dead_addr,
                                    peer: u64::from(to),
                                    reason: "keepalive_failed",
                                },
                            );
                            notify_tcp(&mut *driver, &mut tcp_up, &mut tcp_ver, None);
                            retry_at = Instant::now() + backoff;
                        }
                    }
                }
            }
            WaitResult::Ready => {
                allow_spin = did_work;
            }
        }
    }
}

fn send(state: &State, spec: SpawnSpec) {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    let spec = {
        let mut spec = spec;
        if let Some(driver) = spec.rdma_driver.take() {
            send_rdma(state, spec, driver);
            return;
        }
        spec
    };
    let SpawnSpec {
        to,
        id,
        out,
        stop: peer_stop,
        version: version_slot,
        target,
        target_gen,
        node,
        ..
    } = spec;
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    let has_queued = || !out.queue.is_empty() || out.has_reply_control();
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let has_queued = || !out.queue.is_empty();
    let keep_alive = node.cfg.keep_alive_ms().map(Duration::from_millis);
    let link_spin = node.cfg.spin;
    let mut backoff = FIRST_BACKOFF;
    let mut retry_at = Instant::now();
    let mut last_target_gen = target_gen.load(Ordering::Acquire);
    let mut buf = Vec::new();
    let mut allow_spin = false;
    let is_stopping = || state.stop.load(Ordering::Relaxed) || peer_stop.load(Ordering::Relaxed);
    loop {
        if is_stopping() {
            drop_slot_on_exit(state, &out);
            return;
        }
        let (has_conn, wait) = {
            let mut slot = out.lock_writer(state);
            if slot.broken {
                slot.broken = false;
                retry_at = Instant::now() + backoff;
            }
            if slot.has_pending() {
                if let Err(dead) = drain_pending(state, &mut slot, &is_stopping, link_spin) {
                    drop(slot);
                    drop(dead);
                    retry_at = Instant::now() + backoff;
                    allow_spin = false;
                } else {
                    allow_spin = true;
                }
                continue;
            }
            let wait = match (slot.conn.as_ref(), keep_alive) {
                (Some(active), Some(period)) => {
                    POLL.min(period.saturating_sub(active.last_write.elapsed()))
                }
                _ => POLL,
            };
            (slot.conn.is_some(), wait)
        };
        match out
            .queue
            .wait_for_work(wait, link_spin, allow_spin, &is_stopping)
        {
            WaitResult::Closed => {
                drop_slot_on_exit(state, &out);
                return;
            }
            WaitResult::Timeout => {
                allow_spin = false;
                if has_conn {
                    if revalidate_conn(state, &out, &target, &target_gen) {
                        backoff = FIRST_BACKOFF;
                        retry_at = Instant::now();
                    } else {
                        let mut slot = out.lock_writer(state);
                        if slot.has_pending() {
                            if let Err(dead) =
                                drain_pending(state, &mut slot, &is_stopping, link_spin)
                            {
                                drop(slot);
                                drop(dead);
                                retry_at = Instant::now() + backoff;
                            } else {
                                allow_spin = true;
                            }
                        } else if let Some(active) = slot.conn.as_mut()
                            && !maybe_keep_alive(active, keep_alive, &is_stopping, link_spin)
                        {
                            let dead = slot.conn.take();
                            drop(slot);
                            drop(dead);
                            retry_at = Instant::now() + backoff;
                        }
                    }
                }
                continue;
            }
            WaitResult::Ready => {}
        }
        if revalidate_conn(state, &out, &target, &target_gen) {
            backoff = FIRST_BACKOFF;
            retry_at = Instant::now();
        }
        let need_dial = {
            let mut slot = out.lock_writer(state);
            if slot.broken {
                slot.broken = false;
                retry_at = Instant::now() + backoff;
            }
            if slot.has_pending() {
                if let Err(dead) = drain_pending(state, &mut slot, &is_stopping, link_spin) {
                    drop(slot);
                    drop(dead);
                    retry_at = Instant::now() + backoff;
                    allow_spin = false;
                    has_queued()
                } else {
                    match drain_queued_under_lock(
                        state,
                        &out,
                        &mut slot,
                        &mut buf,
                        DrainOpts {
                            keep_alive,
                            stop: &is_stopping,
                            spin: link_spin,
                        },
                    ) {
                        Ok(_) => {
                            allow_spin = true;
                            false
                        }
                        Err(dead) => {
                            drop(slot);
                            drop(dead);
                            retry_at = Instant::now() + backoff;
                            allow_spin = false;
                            false
                        }
                    }
                }
            } else if slot.conn.is_none() {
                has_queued()
            } else {
                match drain_queued_under_lock(
                    state,
                    &out,
                    &mut slot,
                    &mut buf,
                    DrainOpts {
                        keep_alive,
                        stop: &is_stopping,
                        spin: link_spin,
                    },
                ) {
                    Ok(worked) => {
                        allow_spin = worked;
                        false
                    }
                    Err(dead) => {
                        drop(slot);
                        drop(dead);
                        retry_at = Instant::now() + backoff;
                        allow_spin = false;
                        false
                    }
                }
            }
        };
        if !need_dial {
            continue;
        }
        let tgen = target_gen.load(Ordering::Acquire);
        if tgen != last_target_gen {
            last_target_gen = tgen;
            backoff = FIRST_BACKOFF;
            retry_at = Instant::now();
        }
        let opened = if Instant::now() < retry_at {
            None
        } else {
            let sgen = state.said_gen.load(Ordering::Acquire);
            let snap = lock(&target).clone();
            match open_target(state, to, &snap, &node, &peer_stop) {
                Ok((dialed, addr, used_said)) => Some(OutConn {
                    stream: dialed.stream,
                    socket: dialed.socket,
                    version: dialed.version,
                    addr,
                    used_said,
                    target_gen: tgen,
                    said_gen: sgen,
                    last_write: Instant::now(),
                }),
                Err(_) => {
                    if !is_stopping() {
                        state.failed.fetch_add(1, Ordering::Relaxed);
                    }
                    // The pause counts from the failure, which a setup
                    // can be slow to reach.
                    retry_at = Instant::now() + backoff;
                    backoff = (backoff * 2).min(node.cfg.max_backoff.max(FIRST_BACKOFF));
                    None
                }
            }
        };
        let Some(opened) = opened else {
            let count = out.queue.pop_gather(|_, _| {});
            if count > 0 {
                state.dropped.fetch_add(count, Ordering::Relaxed);
            }
            allow_spin = false;
            continue;
        };
        state.connects.fetch_add(1, Ordering::Relaxed);
        backoff = FIRST_BACKOFF;
        // Publish agreed version before taking `W` so `W` never nests above
        // `State::peers`.
        state.set_version(to, id, &version_slot, opened.version);
        {
            let mut slot = out.lock_writer(state);
            slot.conn = Some(opened);
            slot.broken = false;
            match drain_queued_under_lock(
                state,
                &out,
                &mut slot,
                &mut buf,
                DrainOpts {
                    keep_alive,
                    stop: &is_stopping,
                    spin: link_spin,
                },
            ) {
                Ok(worked) => allow_spin = worked,
                Err(dead) => {
                    drop(slot);
                    drop(dead);
                    retry_at = Instant::now() + backoff;
                    allow_spin = false;
                }
            }
        }
    }
}

/// Parameters controlling a single queued-batch drain on the sender thread.
struct DrainOpts<'a> {
    keep_alive: Option<Duration>,
    stop: &'a dyn Fn() -> bool,
    spin: Duration,
}

/// Newly dialled outbound connection after hello exchange succeeds.
struct Dialed {
    stream: Box<dyn LinkStream>,
    socket: Option<TcpStream>,
    version: u16,
}

/// Pops up to [`GATHER`] framed bytes while holding `W` (`slot`), keeping
/// `sender_holding` set across the write so no direct send overtakes popped
/// messages. Returns `Ok(worked)` when `conn` stays healthy, or
/// `Err(dead_conn)` when the write failed and `slot.conn` was taken.
fn drain_queued_under_lock(
    state: &State,
    out: &PeerOut,
    slot: &mut WriteSlot,
    buf: &mut Vec<u8>,
    opts: DrainOpts<'_>,
) -> Result<bool, Option<OutConn>> {
    let Some(version) = slot.conn.as_ref().map(|c| c.version) else {
        return Ok(false);
    };
    slot.sender_holding = [true; NUM_CLASSES];
    buf.clear();
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    let wrote_reply_ctrl = out.drain_reply_control(buf);
    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    let wrote_reply_ctrl = false;
    let mut stale = 0u64;
    let handed = out.queue.pop_gather(|at, message| {
        if at == version {
            put(buf, message);
        } else {
            stale += 1;
        }
    });
    if handed == 0 && !wrote_reply_ctrl {
        slot.sender_holding = [false; NUM_CLASSES];
        return Ok(false);
    }
    let count = handed - stale;
    if stale > 0 {
        state.stale.fetch_add(stale, Ordering::Relaxed);
        state.dropped.fetch_add(stale, Ordering::Relaxed);
    }
    if count == 0 && !wrote_reply_ctrl {
        let alive = slot
            .conn
            .as_mut()
            .is_some_and(|active| maybe_keep_alive(active, opts.keep_alive, opts.stop, opts.spin));
        slot.sender_holding = [false; NUM_CLASSES];
        return if alive {
            Ok(false)
        } else {
            Err(slot.conn.take())
        };
    }
    let deadline = Instant::now() + WRITE_TIMEOUT;
    let ok = slot
        .conn
        .as_mut()
        .is_some_and(|active| write_all_out(active, buf, opts.stop, deadline, opts.spin).is_ok());
    slot.sender_holding = [false; NUM_CLASSES];
    if ok {
        if let Some(active) = slot.conn.as_mut() {
            active.last_write = Instant::now();
        }
        if count > 0 {
            state.sent.fetch_add(count, Ordering::Relaxed);
        }
        Ok(true)
    } else {
        slot.clear_pending();
        if count > 0 {
            state.dropped.fetch_add(count, Ordering::Relaxed);
        }
        Err(slot.conn.take())
    }
}

/// Resolves `"host:port"` into up to [`MAX_RESOLVED_ADDRS`] socket addresses,
/// taking a numeric IPv4/IPv6 socket address without consulting DNS. Non-literal
/// hostnames invoke `ToSocketAddrs::to_socket_addrs`, which blocks in the OS
/// resolver on that peer's sender thread only.
fn resolve(addr: &str) -> io::Result<Vec<SocketAddr>> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Ok(vec![sock]);
    }
    let resolved: Vec<SocketAddr> = addr.to_socket_addrs()?.take(MAX_RESOLVED_ADDRS).collect();
    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no socket address resolved for {addr:?}"),
        ));
    }
    Ok(resolved)
}

/// Dials a text address `"host:port"`, trying each resolved socket address in
/// order until one opens or the links stop.
fn dial_addr(
    state: &State,
    to: u16,
    addr: &str,
    node: &Node,
    peer_stop: &AtomicBool,
) -> io::Result<Dialed> {
    let addrs = resolve(addr)?;
    let mut last_err = None;
    for sock in addrs {
        if state.stop.load(Ordering::Relaxed) || peer_stop.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "the links are stopping",
            ));
        }
        match open(state, to, sock, node, peer_stop) {
            Ok(opened) => return Ok(opened),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("dial failed")))
}

/// Dials `to` using `target`: tries the record address first and, over a
/// [`LinkSecurity`], falls back to the peer's said address if the record
/// address fails. Over plain TCP a peer with a record address never has a
/// said address.
fn open_target(
    state: &State,
    to: u16,
    target: &Target,
    node: &Node,
    peer_stop: &AtomicBool,
) -> io::Result<(Dialed, String, bool)> {
    if let Some(rec) = &target.record {
        match dial_addr(state, to, rec, node, peer_stop) {
            Ok(dialed) => {
                return Ok((dialed, rec.clone(), false));
            }
            Err(err) => {
                let stopping =
                    state.stop.load(Ordering::Relaxed) || peer_stop.load(Ordering::Relaxed);
                if node.security.is_some()
                    && !stopping
                    && let Some(said) = &target.said
                    && said != rec
                {
                    let dialed = dial_addr(state, to, said, node, peer_stop)?;
                    return Ok((dialed, said.clone(), true));
                }
                return Err(err);
            }
        }
    }
    if let Some(said) = &target.said {
        let dialed = dial_addr(state, to, said, node, peer_stop)?;
        return Ok((dialed, said.clone(), true));
    }
    Err(io::Error::new(
        io::ErrorKind::NotConnected,
        "peer has no address",
    ))
}

/// Makes a connection to node `to`, at `addr`, sets it up as the node's
/// security says, and opens it with this node's hello. Returns it with the
/// cloned socket handle (switched to non-blocking once the hello finishes when
/// [`LinkConfig::direct_send`] is enabled) and the version of the peer
/// protocol it speaks, once the answer has come and names the node dialled, of
/// this node's cluster, speaking a version in common with this node. An answer
/// this node would not take is recorded with why, as is a hello that got no
/// answer: the peer closed the connection, or said nothing within the setup
/// time. A connection that could not be made, or set up, is not recorded: it
/// is counted in [`LinkStats::failed`], and the security says why.
fn open(
    state: &State,
    to: u16,
    addr: SocketAddr,
    node: &Node,
    peer_stop: &AtomicBool,
) -> io::Result<Dialed> {
    let tcp = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    tcp.set_nodelay(true)?;
    apply_busy_poll(state, &tcp, node.cfg.busy_poll_us);
    tcp.set_write_timeout(Some(POLL))?;
    tcp.set_read_timeout(Some(POLL))?;
    let socket = if node.cfg.direct_send {
        Some(tcp.try_clone()?)
    } else {
        None
    };
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let stopping = || state.stop.load(Ordering::Relaxed) || peer_stop.load(Ordering::Relaxed);
    let mut stream: Box<dyn LinkStream> = match node.security.as_deref() {
        None => Box::new(tcp),
        Some(security) => {
            match security.dial(to, tcp, &|| stopping() || Instant::now() >= deadline) {
                Ok(s) => s,
                Err(e) => {
                    if !stopping() && state.event_sink.get().is_some() {
                        let reason = format!("tls_dial_failed: {e}");
                        state.emit_event(
                            EventLevel::Warn,
                            EventKind::PeerLinkRefused {
                                addr: Some(addr),
                                peer: Some(u64::from(to)),
                                reason: &reason,
                            },
                        );
                    }
                    return Err(e);
                }
            }
        }
    };
    let refused = |why: LinkRefusal| {
        state.refuse(Some(to), address(addr), true, why);
        io::Error::new(io::ErrorKind::ConnectionRefused, why.to_string())
    };
    let (hello_buf, hello_len) = node.dial_hello(to, state).encode();
    let said = write_all_bounded(&mut *stream, &hello_buf[..hello_len], &stopping, deadline);
    match said {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::TimedOut && !stopping() => {
            return Err(refused(LinkRefusal::NoAnswer(Unanswered::Late)));
        }
        Err(e) if peer_left(&e) && !stopping() => {
            return Err(refused(LinkRefusal::NoAnswer(Unanswered::Left)));
        }
        Err(e) => return Err(e),
    }
    let theirs = match read_hello(&stopping, &mut *stream, deadline) {
        Ok(hello) => hello,
        Err(Opening::NotHello) => return Err(refused(LinkRefusal::NoHello)),
        Err(Opening::Short(Short::Late)) => {
            return Err(refused(LinkRefusal::NoAnswer(Unanswered::Late)));
        }
        Err(Opening::Short(Short::Left)) if !stopping() => {
            return Err(refused(LinkRefusal::NoAnswer(Unanswered::Left)));
        }
        Err(Opening::Short(short)) => {
            return Err(io::Error::other(format!(
                "no answer to the hello: {short:?}"
            )));
        }
    };
    let version = node
        .judge(&theirs, Some(to), state.local_wire_caps())
        .map_err(refused)?;
    state.set_peer_wire_caps(to, theirs.wire_caps);
    if let Some(sock) = &socket {
        sock.set_nonblocking(true)?;
    }
    state.emit_event(
        EventLevel::Info,
        EventKind::PeerLinkEstablished {
            addr: Some(addr),
            peer: u64::from(to),
            inbound: false,
            tls: node.security.is_some(),
        },
    );
    Ok(Dialed {
        stream,
        socket,
        version,
    })
}

fn put(buf: &mut Vec<u8>, message: &[u8]) {
    buf.extend_from_slice(&(message.len() as u32).to_le_bytes());
    buf.extend_from_slice(message);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The version links speak unless told otherwise, as every pair here
    /// does.
    const AT: u16 = Versions::RELEASED.highest();

    struct Collect(Mutex<Vec<Bytes>>);

    impl Inbound for Collect {
        fn deliver(&self, version: u16, message: Bytes) {
            assert_eq!(
                version, AT,
                "links that agree nothing else speak the version a node speaks unless told otherwise"
            );
            lock(&self.0).push(message);
        }
    }

    fn pair() -> (TcpLinks, TcpLinks, Arc<Collect>, Arc<Collect>) {
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let peers = vec![a.local_addr().unwrap(), b.local_addr().unwrap()];
        let cfg = LinkConfig {
            queue: 8,
            ..LinkConfig::default()
        };
        let la = TcpLinks::new(0, a, peers.clone(), cfg).unwrap();
        let lb = TcpLinks::new(1, b, peers, cfg).unwrap();
        let ca = Arc::new(Collect(Mutex::new(Vec::new())));
        let cb = Arc::new(Collect(Mutex::new(Vec::new())));
        la.start(ca.clone()).unwrap();
        lb.start(cb.clone()).unwrap();
        (la, lb, ca, cb)
    }

    fn wait_for(what: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !what() {
            assert!(Instant::now() < deadline, "timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn rdma_is_off_unless_an_operator_opts_in() {
        // D591: the links have not run on an InfiniBand or RoCE card yet.
        assert_eq!(RdmaMode::default(), RdmaMode::Off);
        assert_eq!(RdmaConfig::default().mode, RdmaMode::Off);
        assert_eq!(LinkConfig::default().rdma.mode, RdmaMode::Off);
    }

    #[test]
    fn messages_go_both_ways_in_the_order_they_were_sent() {
        let (la, lb, ca, cb) = pair();
        // Each names its sender, as the replica each connection's hello
        // named must be.
        for i in 0..5u64 {
            while !la.send(1, AT, numbered(0, i)) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(lb.send(0, AT, numbered(1, 9)));
        wait_for(|| lock(&cb.0).len() == 5 && lock(&ca.0).len() == 1);
        let got: Vec<Bytes> = lock(&cb.0).clone();
        assert_eq!(got, (0..5u64).map(|i| numbered(0, i)).collect::<Vec<_>>());
        assert_eq!(lock(&ca.0)[0], numbered(1, 9));
        assert!(!la.send(0, AT, Bytes::from_static(b"to myself")));
        assert!(!la.send(7, AT, Bytes::from_static(b"to nobody")));
        la.stop();
        lb.stop();
        assert_eq!(la.stats().sent, 5);
        assert_eq!(lb.stats().received, 5);
    }

    #[test]
    fn a_peer_that_cannot_be_reached_costs_dropped_messages_and_nothing_more() {
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        // A port nobody listens on any more.
        let gone = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let cfg = LinkConfig {
            queue: 4,
            ..LinkConfig::default()
        };
        let links = TcpLinks::new(0, a, vec![SocketAddr::from(([127, 0, 0, 1], 0)), gone], cfg);
        let links = links.unwrap();
        links
            .start(Arc::new(Collect(Mutex::new(Vec::new()))))
            .unwrap();
        let mut taken = 0;
        for _ in 0..1000 {
            taken += u64::from(links.send(1, AT, Bytes::from_static(b"hello")));
        }
        // The queue holds four at most; the rest were dropped at once.
        assert!(taken < 1000);
        wait_for(|| links.stats().dropped == 1000);
        assert_eq!(links.stats().sent, 0);
        links.stop();
    }

    #[test]
    fn a_peer_that_sends_a_message_too_long_is_cut_off() {
        let (la, lb, _ca, cb) = pair();
        let mut raw = TcpStream::connect(lb.local_addr()).unwrap();
        raw.write_all(&(u32::MAX).to_le_bytes()).unwrap();
        wait_for(|| lb.stats().refused == 1);
        // Its own peers are still heard.
        assert!(la.send(1, AT, message_from(0)));
        wait_for(|| lock(&cb.0).len() == 1);
        la.stop();
        lb.stop();
    }

    /// A message of the cluster from replica `from`.
    fn message_from(from: u16) -> Bytes {
        numbered(from, 1)
    }

    /// A message of the cluster from replica `from`, of view `n`, so that
    /// messages can be told apart.
    fn numbered(from: u16, n: u64) -> Bytes {
        let mut out = Vec::new();
        zr_cluster::Message::new(7, 3, from, n, zr_cluster::Body::StartViewChange)
            .encode_at(Versions::RELEASED.highest(), &mut out)
            .unwrap();
        Bytes::from(out)
    }

    /// What decides for replica 0 of a group whose replicas listen at
    /// `peers`, under `cfg`.
    fn admission(cfg: &LinkConfig, peers: &[&str]) -> Admission {
        let peers: Vec<SocketAddr> = peers.iter().map(|p| p.parse().unwrap()).collect();
        Admission::new(0, &peers, cfg).unwrap()
    }

    #[test]
    fn connections_not_yet_proven_are_held_to_their_address_and_kept_from_the_last_slots() {
        let cfg = LinkConfig {
            max_inbound: 8,
            max_unproven_per_address: 2,
            reserved_for_proven: 3,
            ..LinkConfig::default()
        };
        assert_eq!((cfg.unproven_room(), cfg.kept()), (5, 3));
        // A group of one: no address but this node's has a replica.
        let alone = admission(&cfg, &["10.0.0.9:1"]);
        let at = |n: u8| IpAddr::from([10, 0, 0, n]);
        let mut held = Held::default();
        // One address holds two, and no more.
        assert_eq!(held.take(at(1), &alone), Ok(Pool::Open));
        assert_eq!(held.take(at(1), &alone), Ok(Pool::Open));
        assert_eq!(held.take(at(1), &alone), Err(Crowded::Address));
        // Others hold the rest of five, and no more: the last three slots
        // are kept.
        for n in [2, 2, 3] {
            assert_eq!(held.take(at(n), &alone), Ok(Pool::Open));
        }
        assert_eq!(held.take(at(4), &alone), Err(Crowded::Node));
        assert_eq!(held.take(at(2), &alone), Err(Crowded::Address));
        assert_eq!((held.all, held.open, held.kept), (5, 5, 0));
        // A connection that proves itself gives back its unproven slot and
        // keeps its slot, so its address may hold another.
        held.prove(at(1), Pool::Open);
        assert_eq!(held.take(at(1), &alone), Ok(Pool::Open));
        assert_eq!((held.all, held.open), (6, 5));
        // Proven connections may hold the kept slots, and once every slot is
        // held nothing more is taken.
        held.prove(at(2), Pool::Open);
        held.prove(at(3), Pool::Open);
        assert_eq!(held.take(at(4), &alone), Ok(Pool::Open));
        assert_eq!(held.take(at(5), &alone), Ok(Pool::Open));
        assert_eq!((held.all, held.open), (8, 5));
        assert_eq!(held.take(at(6), &alone), Err(Crowded::Node));
        // Closing gives back what each held, and the table forgets an
        // address that holds nothing.
        for (n, proven) in [
            (1, true),
            (1, false),
            (1, false),
            (2, true),
            (2, false),
            (3, true),
            (4, false),
            (5, false),
        ] {
            held.close(at(n), Pool::Open, proven);
        }
        assert_eq!((held.all, held.open, held.kept), (0, 0, 0));
        assert!(held.open_by_address.is_empty(), "{held:?}");

        // By default one address holds 8 of the 48 that are not kept.
        let usual = LinkConfig::default();
        assert_eq!(
            (usual.max_unproven_per_address, usual.unproven_room()),
            (8, 48)
        );
        // With fewer slots than two addresses may hold and the kept ones
        // together, fewer are kept: with two slots, none (and links with
        // so few are not made, as the next test shows).
        let few = LinkConfig {
            max_inbound: 2,
            ..LinkConfig::default()
        };
        assert_eq!(few.unproven_room(), 2);
        let some = LinkConfig {
            max_inbound: 20,
            ..LinkConfig::default()
        };
        assert_eq!(some.unproven_room(), 16);
        // No limit per address is one connection.
        let one = LinkConfig {
            max_unproven_per_address: 0,
            ..cfg
        };
        let alone = admission(&one, &["10.0.0.9:1"]);
        let mut held = Held::default();
        assert_eq!(held.take(at(1), &alone), Ok(Pool::Open));
        assert_eq!(held.take(at(1), &alone), Err(Crowded::Address));
    }

    #[test]
    fn a_replicas_address_is_taken_into_the_kept_slots_as_many_times_as_it_has_replicas() {
        let cfg = LinkConfig {
            max_inbound: 8,
            max_unproven_per_address: 2,
            reserved_for_proven: 3,
            ..LinkConfig::default()
        };
        // Replica 0 is this node, at 10.0.0.9; replicas 1 and 2 listen at
        // 10.0.0.7, the one written as IPv6, and replica 3 at 10.0.0.8.
        let group = admission(
            &cfg,
            &[
                "10.0.0.9:1",
                "[::ffff:10.0.0.7]:2",
                "10.0.0.7:3",
                "10.0.0.8:4",
            ],
        );
        assert_eq!((group.open, group.kept), (5, 3));
        let at = |n: u8| IpAddr::from([10, 0, 0, n]);
        let mut held = Held::default();
        // The address of two replicas holds two in the room from any
        // address, and then, though there is room left there, two of the
        // kept slots, and no more.
        assert_eq!(held.take(at(7), &group), Ok(Pool::Open));
        assert_eq!(held.take(at(7), &group), Ok(Pool::Open));
        assert_eq!(held.take(at(7), &group), Ok(Pool::Kept));
        assert_eq!(held.take(at(7), &group), Ok(Pool::Kept));
        assert_eq!(held.take(at(7), &group), Err(Crowded::Address));
        // Other addresses fill the room from any address...
        for n in [1, 1, 2] {
            assert_eq!(held.take(at(n), &group), Ok(Pool::Open));
        }
        // ...and then find none, nor does this node's own address, which
        // has no replica of the group but this node.
        assert_eq!(held.take(at(3), &group), Err(Crowded::Node));
        assert_eq!(held.take(at(9), &group), Err(Crowded::Node));
        // The address of replica 3 still finds a kept slot, its one.
        assert_eq!(held.take(at(8), &group), Ok(Pool::Kept));
        assert_eq!((held.all, held.open, held.kept), (8, 5, 3));
        assert_eq!(held.take(at(8), &group), Err(Crowded::Node));
        // A connection in a kept slot that proves itself gives the kept slot
        // back, and keeps its slot; once a stranger closes, the address may
        // hold another in the kept slots.
        held.prove(at(7), Pool::Kept);
        assert_eq!((held.all, held.open, held.kept), (8, 5, 2));
        held.close(at(1), Pool::Open, false);
        assert_eq!(held.take(at(7), &group), Ok(Pool::Kept));
        assert_eq!((held.all, held.open, held.kept), (8, 4, 3));
        // Every count comes back to nothing as the connections close, from
        // either pool, proven or not.
        for (n, pool, proven) in [
            (7, Pool::Open, false),
            (7, Pool::Open, false),
            (7, Pool::Kept, true),
            (7, Pool::Kept, false),
            (7, Pool::Kept, false),
            (1, Pool::Open, false),
            (2, Pool::Open, false),
            (8, Pool::Kept, false),
        ] {
            held.close(at(n), pool, proven);
        }
        assert_eq!((held.all, held.open, held.kept), (0, 0, 0));
        assert!(
            held.open_by_address.is_empty() && held.kept_by_address.is_empty(),
            "{held:?}"
        );
    }

    #[test]
    fn by_default_a_replica_that_dials_anew_finds_a_kept_slot_while_every_peer_holds_one() {
        // A group of fifteen, each replica at an address of its own, with
        // the settings by default: 48 slots for connections not yet proven
        // and 16 kept.
        let peers: Vec<String> = (0..15).map(|n| format!("10.0.1.{n}:7")).collect();
        let peers: Vec<&str> = peers.iter().map(String::as_str).collect();
        let group = admission(&LinkConfig::default(), &peers);
        assert_eq!((group.open, group.kept), (48, 16));
        let replica = |n: u8| IpAddr::from([10, 0, 1, n]);
        let stranger = |n: u8| IpAddr::from([10, 0, 2, n]);
        let mut held = Held::default();
        // Each of the fourteen peers holds a proven connection...
        for n in 1..15 {
            assert_eq!(held.take(replica(n), &group), Ok(Pool::Open));
            held.prove(replica(n), Pool::Open);
        }
        // ...and connections that say nothing, from six other addresses,
        // fill the room for those not yet proven.
        for n in 0..48 {
            assert_eq!(held.take(stranger(n / 8), &group), Ok(Pool::Open));
        }
        assert_eq!(held.take(stranger(6), &group), Err(Crowded::Node));
        assert_eq!((held.all, held.open, held.kept), (62, 48, 0));
        // A peer that dials anew while its old connection is still held is
        // taken, into a kept slot; so is a second; then every slot is held.
        assert_eq!(held.take(replica(5), &group), Ok(Pool::Kept));
        assert_eq!(held.take(replica(5), &group), Err(Crowded::Node));
        assert_eq!(held.take(replica(6), &group), Ok(Pool::Kept));
        assert_eq!(held.take(replica(7), &group), Err(Crowded::Node));
        assert_eq!((held.all, held.open, held.kept), (64, 48, 2));
    }

    #[test]
    fn one_address_never_holds_all_the_room_for_connections_not_yet_proven() {
        // With 8 per address and 16 slots kept, as by default, the kept
        // slots give way first: the room left is always more than one
        // address may hold, and twice as much where there are slots for it.
        for (max_inbound, room) in [(9, 9), (20, 16), (24, 16), (25, 16), (64, 48)] {
            let cfg = LinkConfig {
                max_inbound,
                ..LinkConfig::default()
            };
            assert_eq!(cfg.unproven_room(), room, "{max_inbound} slots");
            assert!(room > cfg.max_unproven_per_address, "{max_inbound} slots");
        }
        // Where the slots are no more than one address may hold, links are
        // not made, and the error names the settings.
        let made = |cfg: LinkConfig| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            TcpLinks::new(0, listener, vec![at, at], cfg)
        };
        for (max_inbound, max_unproven_per_address) in [(8, 8), (2, 8), (0, 8), (1, 0)] {
            let cfg = LinkConfig {
                max_inbound,
                max_unproven_per_address,
                ..LinkConfig::default()
            };
            let Err(e) = made(cfg) else {
                panic!("{max_inbound} slots and {max_unproven_per_address} per address were taken");
            };
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
            let said = e.to_string();
            assert!(
                said.contains("max_inbound") && said.contains("max_unproven_per_address"),
                "{said}"
            );
        }
        // One more slot than an address may hold is enough; 0 per address
        // is taken as 1.
        for (max_inbound, max_unproven_per_address) in [(9, 8), (2, 0)] {
            let cfg = LinkConfig {
                max_inbound,
                max_unproven_per_address,
                ..LinkConfig::default()
            };
            assert!(made(cfg).is_ok(), "{max_inbound} slots");
        }
    }

    #[test]
    fn an_ipv4_address_written_as_ipv6_is_the_same_address() {
        let at = |s: &str| address(s.parse().unwrap());
        assert_eq!(at("[::ffff:127.0.0.2]:7"), at("127.0.0.2:9"));
        assert_ne!(at("[::1]:7"), at("127.0.0.1:7"));
        assert_ne!(at("127.0.0.2:7"), at("127.0.0.1:7"));
    }

    #[test]
    fn the_sender_is_read_where_the_cluster_writes_it() {
        assert_eq!(sender(&message_from(0x0201)), Some(0x0201));
        assert_eq!(sender(&message_from(0)), Some(0));
        assert_eq!(sender(&message_from(0)[..SENDER_AT + 1]), None);
    }

    /// A security that proves nothing: the dialler names itself in two
    /// bytes, and the other end believes it. It shows what the links do with
    /// what a security says.
    struct Named(u16);

    impl LinkSecurity for Named {
        fn dial(
            &self,
            _to: u16,
            mut tcp: TcpStream,
            _give_up: &dyn Fn() -> bool,
        ) -> io::Result<Box<dyn LinkStream>> {
            tcp.write_all(&self.0.to_le_bytes())?;
            Ok(Box::new(tcp))
        }

        fn accept(
            &self,
            mut tcp: TcpStream,
            give_up: &dyn Fn() -> bool,
        ) -> io::Result<(Box<dyn LinkStream>, u16)> {
            let mut name = [0u8; 2];
            let mut got = 0;
            while got < name.len() {
                if give_up() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                match tcp.read(&mut name[got..]) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(n) => got += n,
                    Err(e) if waits(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok((Box::new(tcp), u16::from_le_bytes(name)))
        }
    }

    #[test]
    fn over_secured_links_a_peer_is_held_to_the_replica_it_proved() {
        let listeners: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let mut listeners = listeners.into_iter();
        let cfg = LinkConfig {
            queue: 8,
            ..LinkConfig::default()
        };
        let la = TcpLinks::new(0, listeners.next().unwrap(), peers.clone(), cfg).unwrap();
        let la = la.secured(Arc::new(Named(0)));
        let lb = TcpLinks::new(1, listeners.next().unwrap(), peers, cfg).unwrap();
        let lb = lb.secured(Arc::new(Named(1)));
        let ca = Arc::new(Collect(Mutex::new(Vec::new())));
        let cb = Arc::new(Collect(Mutex::new(Vec::new())));
        la.start(ca).unwrap();
        lb.start(cb.clone()).unwrap();
        assert!(la.send(1, AT, message_from(0)));
        wait_for(|| lock(&cb.0).len() == 1);
        assert_eq!(la.stats().connects, 1);

        // A peer that proved it is replica 2, which no node runs here, says
        // so in its hello, and sends a message from replica 0, is cut off.
        let mut raw = TcpStream::connect(lb.local_addr()).unwrap();
        let mut bytes = 2u16.to_le_bytes().to_vec();
        bytes.extend_from_slice(&hello(0, 2, 1).bytes());
        put(&mut bytes, &message_from(0));
        raw.write_all(&bytes).unwrap();
        wait_for(|| lb.stats().refused == 1);
        // One that proves it is this node or 65,535 is refused before its
        // hello; one for another node that sends no hello is refused too.
        for (n, name) in [1u16, 3, NO_NODE].into_iter().enumerate() {
            let mut raw = TcpStream::connect(lb.local_addr()).unwrap();
            let mut bytes = name.to_le_bytes().to_vec();
            put(&mut bytes, &message_from(name));
            raw.write_all(&bytes).unwrap();
            wait_for(|| lb.stats().refused == 2 + n as u64);
        }
        // What they sent was not taken; the peer is still heard.
        assert!(la.send(1, AT, message_from(0)));
        wait_for(|| lock(&cb.0).len() == 2);
        assert!(lock(&cb.0).iter().all(|m| sender(m) == Some(0)));
        la.stop();
        lb.stop();
        assert_eq!(lb.stats().received, 2);
        assert_eq!(lb.stats().refused, 4);
    }

    /// The hello of node `node` of cluster `cluster_id` meant for node `to`,
    /// speaking the versions a node speaks unless told otherwise, with no said
    /// address, the default placement, and no keep-alive field.
    fn hello(cluster_id: u64, node: u16, to: u16) -> Hello {
        Hello {
            cluster_id,
            node,
            to,
            versions: Versions::RELEASED,
            address: None,
            placement: KeyPlacement::default(),
            keep_alive_ms: None,
            wire_caps: None,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn a_hello_is_a_frame_of_the_node_of_kind_one_and_reads_back_whatever_fields_follow() {
        let said = Hello {
            cluster_id: 0x0102_0304_0506_0708,
            node: 3,
            to: 4,
            versions: Versions::new(1, 2).unwrap(),
            address: None,
            placement: KeyPlacement {
                partitions: 0x090a_0b0c,
                fingerprint: 0x1112_1314_1516_1718,
                rule: PartitionRule::WholeKey,
            },
            keep_alive_ms: None,
            wire_caps: None,
        };
        let bytes = said.bytes();
        // Its length, 36, with bit 31 set; kind 1, version 1 of the kind;
        // the CRC-32C of the rest; the cluster, the node, the replica it is
        // meant for, the lowest and the highest version; then field 2,
        // length 12, the partition count and routing seed fingerprint.
        let crc = zr_base::crc32c(&bytes[10..]).to_le_bytes();
        assert_eq!(
            hex(&bytes),
            format!(
                "24000080 0101 {} 0807060504030201 0300 0400 0100 0200 020c 0c0b0a09 \
                 1817161514131211",
                hex(&crc)
            )
            .replace(' ', "")
        );
        assert_eq!(Hello::read(&bytes[4..]), Some(said.clone()));

        // Field 1 carries the listening address the dialler says.
        for addr in ["127.0.0.1:7071", "[::1]:7071", "n3.cluster.test:7071"] {
            let with_addr = Hello {
                address: Some(addr.to_string()),
                ..said.clone()
            };
            let encoded = with_addr.bytes();
            assert_eq!(Hello::read(&encoded[4..]), Some(with_addr));
        }

        // Field 3 carries the dialler's keep-alive period in milliseconds (>= 1).
        for ms in [1u64, 5_000, u64::MAX] {
            let with_ka = Hello {
                keep_alive_ms: Some(ms),
                ..said.clone()
            };
            let encoded = with_ka.bytes();
            assert_eq!(encoded.len(), HELLO_BYTES + HELLO_KEEP_ALIVE);
            assert_eq!(Hello::read(&encoded[4..]), Some(with_ka));
        }

        // A bare hello with no field reads back the default placement.
        let mut bare = bytes[4..4 + NODE_HEAD + HELLO_FIXED].to_vec();
        let bare_crc = zr_base::crc32c(&bare[NODE_HEAD..]).to_le_bytes();
        bare[2..6].copy_from_slice(&bare_crc);
        assert_eq!(
            Hello::read(&bare),
            Some(Hello {
                placement: KeyPlacement::default(),
                ..said.clone()
            })
        );

        // Fields it does not know are skipped, if they fill the frame; the
        // CRC covers them.
        let with = |fields: &[u8]| {
            let mut frame = bytes[4..].to_vec();
            frame.extend_from_slice(fields);
            let crc = zr_base::crc32c(&frame[NODE_HEAD..]).to_le_bytes();
            frame[2..6].copy_from_slice(&crc);
            frame
        };
        assert_eq!(
            Hello::read(&with(&[8, 2, 0xaa, 0xbb, 9, 0])),
            Some(said.clone())
        );
        assert_eq!(Hello::read(&with(&[8, 3, 0xaa, 0xbb])), None);
        assert_eq!(Hello::read(&with(&[8])), None);
        // Malformed, empty, oversized, port-zero, non-UTF-8, or repeated
        // field 1 (said address) is refused.
        assert_eq!(Hello::read(&with(&[FIELD_ADDRESS, 0])), None);
        assert_eq!(Hello::read(&with(&[FIELD_ADDRESS, 2, 0xaa, 0xbb])), None);
        let port_zero = b"127.0.0.1:0";
        let mut bad_addr = vec![FIELD_ADDRESS, port_zero.len() as u8];
        bad_addr.extend_from_slice(port_zero);
        assert_eq!(Hello::read(&with(&bad_addr)), None);
        let too_long = format!("{}:7071", "a".repeat(124));
        assert_eq!(too_long.len(), MAX_ADDRESS_LEN + 1);
        let mut long_addr = vec![FIELD_ADDRESS, too_long.len() as u8];
        long_addr.extend_from_slice(too_long.as_bytes());
        assert_eq!(Hello::read(&with(&long_addr)), None);
        let good = b"127.0.0.1:7071";
        let mut dup_addr = vec![FIELD_ADDRESS, good.len() as u8];
        dup_addr.extend_from_slice(good);
        dup_addr.extend_from_slice(&[FIELD_ADDRESS, good.len() as u8]);
        dup_addr.extend_from_slice(good);
        assert_eq!(Hello::read(&with(&dup_addr)), None);
        // Zero, wrong-length, or repeated field 3 (keep-alive) is refused.
        assert_eq!(Hello::read(&with(&[FIELD_KEEP_ALIVE, 0])), None);
        assert_eq!(
            Hello::read(&with(&[FIELD_KEEP_ALIVE, 7, 1, 0, 0, 0, 0, 0, 0])),
            None
        );
        assert_eq!(
            Hello::read(&with(&[FIELD_KEEP_ALIVE, 9, 1, 0, 0, 0, 0, 0, 0, 0, 0])),
            None
        );
        assert_eq!(
            Hello::read(&with(&[FIELD_KEEP_ALIVE, 8, 0, 0, 0, 0, 0, 0, 0, 0])),
            None
        );
        let mut dup_ka = vec![FIELD_KEEP_ALIVE, 8];
        dup_ka.extend_from_slice(&100u64.to_le_bytes());
        dup_ka.extend_from_slice(&[FIELD_KEEP_ALIVE, 8]);
        dup_ka.extend_from_slice(&100u64.to_le_bytes());
        assert_eq!(Hello::read(&with(&dup_ka)), None);
        // Node number 65,535 is reserved for no node.
        for at in [14usize, 16] {
            let mut reserved = bytes[4..].to_vec();
            reserved[at..at + 2].copy_from_slice(&NO_NODE.to_le_bytes());
            let crc = zr_base::crc32c(&reserved[NODE_HEAD..]).to_le_bytes();
            reserved[2..6].copy_from_slice(&crc);
            assert_eq!(Hello::read(&reserved), None, "NO_NODE at {at}");
        }
        // A repeated placement field, or one of another length, is no hello.
        assert_eq!(
            Hello::read(&with(&[
                FIELD_PLACEMENT,
                12,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ])),
            None
        );
        let with_bare = |fields: &[u8]| {
            let mut frame = bare.clone();
            frame.extend_from_slice(fields);
            let crc = zr_base::crc32c(&frame[NODE_HEAD..]).to_le_bytes();
            frame[2..6].copy_from_slice(&crc);
            frame
        };
        assert_eq!(
            Hello::read(&with_bare(&[
                FIELD_PLACEMENT,
                11,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ])),
            None
        );
        assert_eq!(
            Hello::read(&with_bare(&[
                FIELD_PLACEMENT,
                13,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0
            ])),
            None
        );
        // Field 4 carries the partition rule when not WholeKey; omitted field 4
        // defaults to WholeKey, explicit WholeKey (tag 0) reads back cleanly,
        // and field order relative to field 2 does not matter.
        let prefix = PartitionRule::prefix(0x1f, 2).unwrap();
        let with_rule = Hello {
            placement: said.placement.with_rule(prefix).unwrap(),
            ..said.clone()
        };
        let encoded_rule = with_rule.bytes();
        assert_eq!(encoded_rule.len(), HELLO_BYTES + MAX_HELLO_PARTITION_RULE);
        assert_eq!(Hello::read(&encoded_rule[4..]), Some(with_rule.clone()));
        assert_eq!(
            Hello::read(&with(&[FIELD_PARTITION_RULE, 1, 0])),
            Some(said.clone())
        );
        let mut rule_before_placement =
            vec![FIELD_PARTITION_RULE, 3, 1, 0x1f, 2, FIELD_PLACEMENT, 12];
        rule_before_placement.extend_from_slice(&said.placement.partitions.to_le_bytes());
        rule_before_placement.extend_from_slice(&said.placement.fingerprint.to_le_bytes());
        assert_eq!(
            Hello::read(&with_bare(&rule_before_placement)),
            Some(with_rule)
        );
        // Empty, wrong-length, unknown-tag, invalid-fields, or repeated field 4
        // is refused as no hello.
        for bad in [
            &[FIELD_PARTITION_RULE, 0][..],
            &[FIELD_PARTITION_RULE, 2, 0, 0][..],
            &[FIELD_PARTITION_RULE, 1, 1][..],
            &[FIELD_PARTITION_RULE, 2, 1, 0x1f][..],
            &[FIELD_PARTITION_RULE, 4, 1, 0x1f, 2, 0][..],
            &[FIELD_PARTITION_RULE, 1, 2][..],
            &[FIELD_PARTITION_RULE, 3, 2, 0x1f, 2][..],
            &[FIELD_PARTITION_RULE, 3, 1, 0x1f, 0][..],
            &[FIELD_PARTITION_RULE, 3, 1, 0x1f, 5][..],
            &[FIELD_PARTITION_RULE, 3, 1, 0x1f, 255][..],
            &[FIELD_PARTITION_RULE, 1, 0, FIELD_PARTITION_RULE, 1, 0][..],
            &[
                FIELD_PARTITION_RULE,
                3,
                1,
                0x1f,
                2,
                FIELD_PARTITION_RULE,
                3,
                1,
                0x1f,
                2,
            ][..],
        ] {
            assert_eq!(
                Hello::read(&with(bad)),
                None,
                "accepted bad field 4: {bad:?}"
            );
        }
        // KeyPlacement::with_rule rejects invalid field counts; direct mutation
        // of `pub rule` to an invalid rule fails closed on encode instead of
        // silently downgrading to WholeKey.
        for bad_fields in [0u8, 5, u8::MAX] {
            let invalid = PartitionRule::Prefix {
                separator: 0x1f,
                fields: bad_fields,
            };
            assert_eq!(
                said.placement.with_rule(invalid),
                Err(PlacementKeyError::InvalidFields(bad_fields))
            );
            let mut mutated = said.clone();
            mutated.placement.rule = invalid;
            let raw = mutated.bytes();
            assert_eq!(raw.len(), HELLO_BYTES + MAX_HELLO_PARTITION_RULE);
            assert_eq!(Hello::read(&raw[4..]), None);
        }
        // Maximum hello (field 1 + field 2 + field 3 + field 4 + field 5) fits MAX_HELLO_BYTES.
        let max_addr = format!("{}.{}:7071", "a".repeat(61), "b".repeat(61));
        assert_eq!(max_addr.len(), MAX_ADDRESS_LEN);
        let max_hello = Hello {
            address: Some(max_addr),
            placement: said.placement.with_rule(prefix).unwrap(),
            keep_alive_ms: Some(5_000),
            wire_caps: Some(PeerWireCaps::new(1, 3, 2).unwrap()),
            ..said.clone()
        };
        let max_encoded = max_hello.bytes();
        assert_eq!(max_encoded.len(), MAX_HELLO_BYTES);
        assert_eq!(Hello::read(&max_encoded[4..]), Some(max_hello));
        // A later version of the kind is read by its fixed part; version 0 is refused.
        let mut later = with(&[]);
        later[1] = 2;
        assert_eq!(Hello::read(&later), Some(said));
        later[1] = 0;
        assert_eq!(Hello::read(&later), None);

        // Another kind, a CRC that does not match, a fixed part cut short,
        // or a range of no versions is no hello.
        let mut other = bytes[4..].to_vec();
        other[0] = 2;
        assert_eq!(Hello::read(&other), None);
        let mut broken = bytes[4..].to_vec();
        broken[12] ^= 1;
        assert_eq!(Hello::read(&broken), None);
        for cut in 0..bytes.len() - 4 {
            assert_eq!(Hello::read(&bytes[4..4 + cut]), None, "cut at {cut}");
        }
        let mut none = bytes[4..].to_vec();
        none[18..20].copy_from_slice(&3u16.to_le_bytes());
        let crc = zr_base::crc32c(&none[NODE_HEAD..]).to_le_bytes();
        none[2..6].copy_from_slice(&crc);
        assert_eq!(Hello::read(&none), None, "versions 3 to 2");
    }

    #[test]
    fn links_whose_messages_could_set_bit_31_or_whose_versions_this_build_cannot_encode_are_not_made()
     {
        let made = |cfg: LinkConfig| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            TcpLinks::new(0, listener, vec![at, at], cfg)
        };
        let past = Versions::new(1, Versions::KNOWN.highest() + 1).unwrap();
        for (cfg, named) in [
            (
                LinkConfig {
                    max_message: 1 << 31,
                    ..LinkConfig::default()
                },
                "max_message",
            ),
            (
                LinkConfig {
                    protocol_max_bytes: (4 << 20) - 1,
                    ..LinkConfig::default()
                },
                "protocol_max_bytes",
            ),
            (
                LinkConfig {
                    versions: past,
                    ..LinkConfig::default()
                },
                "versions",
            ),
        ] {
            let Err(e) = made(cfg) else {
                panic!("{cfg:?} was taken");
            };
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
            assert!(e.to_string().contains(named), "{e}");
        }
        assert!(
            made(LinkConfig {
                max_message: (1 << 31) - 1,
                protocol_max_bytes: (1 << 31) - 1,
                versions: Versions::KNOWN,
                ..LinkConfig::default()
            })
            .is_ok()
        );
    }

    /// Plain links for node 0 of a group of `replicas` on the loopback
    /// interface, of cluster 7, started, and what they hand on; the other
    /// addresses are bound, and returned, so that nothing else takes them.
    fn alone(replicas: usize) -> (TcpLinks, Arc<Collect>, Vec<TcpListener>) {
        let listeners: Vec<TcpListener> = (0..replicas)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let mut listeners = listeners.into_iter();
        let cfg = LinkConfig {
            cluster_id: 7,
            ..LinkConfig::default()
        };
        let links = TcpLinks::new(0, listeners.next().unwrap(), peers, cfg).unwrap();
        let got = Arc::new(Collect(Mutex::new(Vec::new())));
        links.start(got.clone()).unwrap();
        (links, got, listeners.collect())
    }

    /// Opens a connection to `links` with `opening`, and reads the hello it
    /// answers with, if it answers.
    fn opened(links: &TcpLinks, opening: &[u8]) -> (TcpStream, Option<Hello>) {
        let mut raw = TcpStream::connect(links.local_addr()).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        raw.write_all(opening).unwrap();
        let mut answer = [0u8; HELLO_BYTES];
        let answer = raw
            .read_exact(&mut answer)
            .ok()
            .and_then(|()| Hello::read(&answer[4..]));
        (raw, answer)
    }

    #[test]
    fn a_node_that_takes_a_connection_answers_any_whole_hello_and_refuses_the_ones_it_would_not_take()
     {
        let (links, got, _held) = alone(3);
        let at = IpAddr::from([127, 0, 0, 1]);
        // Another cluster: answered, so that the dialler can name it, then
        // refused.
        let (_, answer) = opened(&links, &hello(8, 1, 0).bytes());
        assert_eq!(answer, Some(hello(7, 0, 1)));
        // It is recorded once the answer has gone.
        wait_for(|| links.refusals().len() == 1);
        // No hello: a message first, as a node of a release before hellos
        // sends; a frame of the node too long to be one; a hello whose CRC
        // does not match. None is answered.
        let mut first = Vec::new();
        put(&mut first, &message_from(1));
        let mut long = ((MAX_OPENING + 1) as u32 | NODE_FRAME)
            .to_le_bytes()
            .to_vec();
        long.extend_from_slice(&[0; MAX_OPENING + 1]);
        let mut broken = hello(7, 1, 0).bytes();
        broken[20] ^= 1;
        for opening in [&first[..], &long[..], &broken[..]] {
            let (_, answer) = opened(&links, opening);
            assert_eq!(answer, None);
        }
        wait_for(|| links.stats().refused == 4);
        assert_eq!(
            links.refusals(),
            [
                LinkRefused {
                    peer: Some(1),
                    address: at,
                    dialled: false,
                    why: LinkRefusal::OtherCluster { ours: 7, theirs: 8 },
                    times: 1,
                },
                LinkRefused {
                    peer: None,
                    address: at,
                    dialled: false,
                    why: LinkRefusal::NoHello,
                    times: 3,
                },
            ]
        );
        // A hello of this node's own cluster from a replica is answered and
        // taken, and its messages are read.
        let (mut raw, answer) = opened(&links, &hello(7, 2, 0).bytes());
        assert_eq!(answer, Some(hello(7, 0, 2)));
        let mut bytes = Vec::new();
        put(&mut bytes, &message_from(2));
        raw.write_all(&bytes).unwrap();
        wait_for(|| lock(&got.0).len() == 1);
        // The hello proved the connection; those refused have given their
        // slots back.
        wait_for(|| {
            let stats = links.stats();
            (stats.inbound, stats.inbound_unproven) == (1, 0)
        });
        let stats = links.stats();
        assert_eq!((stats.refused, stats.versions_refused), (4, 0), "{stats:?}");
        links.stop();
    }

    #[test]
    fn after_its_hello_a_connection_skips_empty_frames_and_frames_of_the_node_it_does_not_know() {
        let (links, got, _held) = alone(2);
        let (mut raw, answer) = opened(&links, &hello(7, 1, 0).bytes());
        assert!(answer.is_some());
        let mut bytes = Vec::new();
        // A frame of length 0, as a keep-alive.
        bytes.extend_from_slice(&0u32.to_le_bytes());
        // A frame of the node of a kind this node does not know, longer
        // than the piece it is skipped in.
        bytes.extend_from_slice(&(3000u32 | NODE_FRAME).to_le_bytes());
        bytes.extend_from_slice(&[9; 3000]);
        // A second hello.
        bytes.extend_from_slice(&hello(7, 1, 0).bytes());
        put(&mut bytes, &message_from(1));
        raw.write_all(&bytes).unwrap();
        wait_for(|| lock(&got.0).len() == 1);
        assert_eq!(lock(&got.0)[0], message_from(1));
        // Each frame skipped is counted: the empty one, the one of an
        // unknown kind and the second hello.
        let stats = links.stats();
        assert_eq!(
            (stats.skipped, stats.refused, stats.received),
            (3, 0, 1),
            "{stats:?}"
        );
        // A frame of the node longer than a message may be cuts it off.
        raw.write_all(&(((4u32 << 20) + 1) | NODE_FRAME).to_le_bytes())
            .unwrap();
        wait_for(|| links.stats().refused == 1);
        links.stop();
    }

    #[test]
    fn a_dialler_answered_by_another_node_or_cluster_refuses_the_link_and_says_why() {
        // Node 0 of a group of two dials replica 1's address, where a
        // listener answers each connection with a hello of its own choosing.
        let fake = TcpListener::bind("127.0.0.1:0").unwrap();
        let mine = TcpListener::bind("127.0.0.1:0").unwrap();
        let peers = vec![mine.local_addr().unwrap(), fake.local_addr().unwrap()];
        let cfg = LinkConfig {
            cluster_id: 7,
            max_backoff: Duration::from_millis(20),
            ..LinkConfig::default()
        };
        let links = TcpLinks::new(0, mine, peers, cfg).unwrap();
        links
            .start(Arc::new(Collect(Mutex::new(Vec::new()))))
            .unwrap();
        let answers = [hello(7, 2, 0), hello(9, 1, 0)];
        // The listener is handed back and kept: a connection made after the
        // two answers waits in its queue, unanswered, rather than being
        // reset, which the dialler would record as a hello with no answer.
        let answering = std::thread::spawn(move || {
            for answer in answers {
                let (mut conn, _) = fake.accept().unwrap();
                let mut head = [0u8; 4];
                conn.read_exact(&mut head).unwrap();
                let word = u32::from_le_bytes(head);
                assert_ne!(word & NODE_FRAME, 0);
                let len = (word & !NODE_FRAME) as usize;
                assert_eq!(len, HELLO_BYTES - 4 + HELLO_KEEP_ALIVE);
                let mut theirs = vec![0u8; len];
                conn.read_exact(&mut theirs).unwrap();
                assert_eq!(
                    Hello::read(&theirs),
                    Some(Hello {
                        keep_alive_ms: Some(DEFAULT_KEEP_ALIVE.as_millis() as u64),
                        ..hello(7, 0, 1)
                    })
                );
                conn.write_all(&answer.bytes()).unwrap();
            }
            fake
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while links.refusals().len() < 2 {
            assert!(Instant::now() < deadline, "{:?}", links.refusals());
            links.send(1, AT, message_from(0));
            std::thread::sleep(Duration::from_millis(5));
        }
        let _fake = answering.join().unwrap();
        let why: Vec<LinkRefusal> = links.refusals().iter().map(|r| r.why).collect();
        assert_eq!(
            why,
            [
                LinkRefusal::OtherNode {
                    expected: 1,
                    said: 2
                },
                LinkRefusal::OtherCluster { ours: 7, theirs: 9 },
            ]
        );
        assert!(
            links
                .refusals()
                .iter()
                .all(|r| r.dialled && r.peer == Some(1))
        );
        // A dial is counted as failed a moment after its refusal is
        // recorded, by the thread that dialled.
        wait_for(|| links.stats().failed >= 2);
        let stats = links.stats();
        assert_eq!((stats.connects, stats.sent), (0, 0), "{stats:?}");
        assert!(stats.failed >= 2, "{stats:?}");
        links.stop();
    }

    #[test]
    fn a_refusal_that_comes_again_is_counted_on_its_entry_and_the_record_keeps_the_newest_sixteen()
    {
        let state = State::default();
        let at = IpAddr::from([10, 0, 0, 1]);
        let none = LinkRefusal::NoSharedVersion {
            ours: Versions::RELEASED,
            theirs: Versions::RELEASED,
        };
        state.refuse(Some(1), at, true, none);
        state.refuse(Some(2), at, true, LinkRefusal::NoHello);
        state.refuse(Some(1), at, true, none);
        let kept = lock(&state.refusals).clone();
        assert_eq!(
            kept.iter().map(|r| (r.peer, r.times)).collect::<Vec<_>>(),
            [(Some(2), 1), (Some(1), 2)]
        );
        assert_eq!(state.versions_refused.load(Ordering::Relaxed), 2);
        for n in 0..20u16 {
            state.refuse(Some(n), at, false, LinkRefusal::NoHello);
        }
        let kept = lock(&state.refusals).clone();
        assert_eq!(kept.len(), 16);
        assert_eq!(kept.front().map(|r| r.peer), Some(Some(4)));
        assert_eq!(kept.back().map(|r| r.peer), Some(Some(19)));
    }

    #[test]
    fn over_plain_tcp_a_connection_is_held_to_the_replica_its_hello_named() {
        let (links, got, _held) = alone(3);
        let (mut raw, answer) = opened(&links, &hello(7, 1, 0).bytes());
        assert!(answer.is_some());
        // A message from the replica the hello named, then one from another
        // replica of the group, then one more from the first.
        let mut bytes = Vec::new();
        put(&mut bytes, &message_from(1));
        put(&mut bytes, &message_from(2));
        put(&mut bytes, &message_from(1));
        raw.write_all(&bytes).unwrap();
        // The second cuts the connection off; nothing after it is read.
        wait_for(|| links.stats().refused == 1);
        assert_eq!(*lock(&got.0), [message_from(1)]);
        let mut rest = [0u8; 1];
        let closed = raw.read(&mut rest);
        assert!(
            matches!(&closed, Ok(0)) || closed.as_ref().is_err_and(peer_left),
            "{closed:?}"
        );
        let stats = links.stats();
        assert_eq!((stats.received, stats.refused), (1, 1), "{stats:?}");
        links.stop();
    }

    #[test]
    fn a_hello_that_reaches_another_replica_than_the_one_dialled_is_refused_at_both_ends_and_the_live_link_stays()
     {
        // Node 0's list of peers is wrong: it has replica 2 at replica 1's
        // address.
        let listeners: Vec<TcpListener> = (0..3)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let wrong = vec![peers[0], peers[1], peers[1]];
        let mut listeners = listeners.into_iter();
        let cfg = LinkConfig {
            cluster_id: 7,
            queue: 1024,
            max_backoff: Duration::from_millis(20),
            ..LinkConfig::default()
        };
        let la = TcpLinks::new(0, listeners.next().unwrap(), wrong, cfg).unwrap();
        let lb = TcpLinks::new(1, listeners.next().unwrap(), peers, cfg).unwrap();
        let _held = listeners.next().unwrap();
        let ca = Arc::new(Collect(Mutex::new(Vec::new())));
        let cb = Arc::new(Collect(Mutex::new(Vec::new())));
        la.start(ca).unwrap();
        lb.start(cb.clone()).unwrap();
        // Message `n` from replica 0.
        let numbered = |n: u64| {
            let mut out = Vec::new();
            zr_cluster::Message::new(7, 3, 0, n, zr_cluster::Body::StartViewChange)
                .encode_at(AT, &mut out)
                .unwrap();
            Bytes::from(out)
        };
        let mut sent = 0u64;
        let send = |sent: &mut u64| {
            if la.send(1, AT, numbered(*sent)) {
                *sent += 1;
            }
        };
        send(&mut sent);
        wait_for(|| !lock(&cb.0).is_empty());
        assert_eq!(la.stats().connects, 1);

        // While the link to replica 1 carries messages, node 0 dials replica
        // 2, and reaches replica 1.
        let wrong = LinkRefusal::OtherNode {
            expected: 2,
            said: 1,
        };
        let refused = |links: &TcpLinks, peer: u16, dialled: bool| {
            links
                .refusals()
                .iter()
                .any(|r| (r.peer, r.dialled, r.why) == (Some(peer), dialled, wrong))
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !(refused(&la, 2, true) && refused(&lb, 0, false)) {
            assert!(
                Instant::now() < deadline,
                "{:?} {:?}",
                la.refusals(),
                lb.refusals()
            );
            la.send(2, AT, numbered(u64::MAX));
            send(&mut sent);
            std::thread::sleep(Duration::from_millis(2));
        }
        for _ in 0..5 {
            send(&mut sent);
        }
        wait_for(|| lock(&cb.0).len() as u64 == sent);
        // Every message to replica 1 came, in order, over the one connection
        // node 0 made.
        assert_eq!(*lock(&cb.0), (0..sent).map(numbered).collect::<Vec<_>>());
        let (a, b) = (la.stats(), lb.stats());
        assert_eq!((a.connects, a.sent), (1, sent), "{a:?}");
        assert_eq!(b.received, sent, "{b:?}");
        assert!(b.refused >= 1, "{b:?}");
        la.stop();
        lb.stop();
    }

    /// Fields of a hello, of a kind no node knows, that take exactly `n`
    /// bytes; `n` is not 1.
    fn fields(mut n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while n > 0 {
            let mut len = (n - 2).min(200);
            if n - 2 - len == 1 {
                len -= 1;
            }
            out.extend_from_slice(&[0xf0, len as u8]);
            out.extend(std::iter::repeat_n(0xaa, len));
            n -= 2 + len;
        }
        out
    }

    /// `said` on the wire with `fields` after its fixed part.
    fn hello_with(said: Hello, fields: &[u8]) -> Vec<u8> {
        let mut out = said.bytes();
        out.extend_from_slice(fields);
        let len = (out.len() - 4) as u32 | NODE_FRAME;
        out[..4].copy_from_slice(&len.to_le_bytes());
        let crc = zr_base::crc32c(&out[4 + NODE_HEAD..]).to_le_bytes();
        out[6..10].copy_from_slice(&crc);
        out
    }

    #[test]
    fn a_hello_whose_frame_takes_up_to_a_kibibyte_is_answered_and_a_longer_one_is_none() {
        let (links, _got, _held) = alone(2);
        let bare = HELLO_BYTES - 4;
        let longest = hello_with(hello(7, 1, 0), &fields(1024 - bare));
        assert_eq!(longest.len(), 4 + 1024);
        assert_eq!(Hello::read(&longest[4..]), Some(hello(7, 1, 0)));
        let (raw, answer) = opened(&links, &longest);
        assert!(answer.is_some());
        drop(raw);
        let (_, answer) = opened(&links, &hello_with(hello(7, 1, 0), &fields(1025 - bare)));
        assert_eq!(answer, None);
        wait_for(|| links.stats().refused == 1);
        links.stop();
    }

    #[test]
    fn a_dialler_whose_hello_gets_no_answer_records_why_once_for_each_peer_and_reason() {
        // Node 0 of a group of three: at replica 1's address a listener
        // closes each connection it takes; at replica 2's, one is bound and
        // takes none, so that a connection is made and nothing is said on it.
        let mine = TcpListener::bind("127.0.0.1:0").unwrap();
        let closing = TcpListener::bind("127.0.0.1:0").unwrap();
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let peers = vec![
            mine.local_addr().unwrap(),
            closing.local_addr().unwrap(),
            silent.local_addr().unwrap(),
        ];
        let cfg = LinkConfig {
            cluster_id: 7,
            max_backoff: Duration::from_millis(20),
            ..LinkConfig::default()
        };
        let links = TcpLinks::new(0, mine, peers, cfg).unwrap();
        links
            .start(Arc::new(Collect(Mutex::new(Vec::new()))))
            .unwrap();
        let done = Arc::new(AtomicBool::new(false));
        closing.set_nonblocking(true).unwrap();
        let closer = std::thread::spawn({
            let done = done.clone();
            move || {
                while !done.load(Ordering::Relaxed) {
                    match closing.accept() {
                        Ok((conn, _)) => drop(conn),
                        Err(_) => std::thread::sleep(Duration::from_millis(2)),
                    }
                }
            }
        });
        let of = |peer: u16| -> Vec<LinkRefused> {
            links
                .refusals()
                .into_iter()
                .filter(|r| r.peer == Some(peer))
                .collect()
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        while of(1).first().is_none_or(|r| r.times < 3) || of(2).is_empty() {
            assert!(Instant::now() < deadline, "{:?}", links.refusals());
            links.send(1, AT, message_from(0));
            links.send(2, AT, message_from(0));
            std::thread::sleep(Duration::from_millis(5));
        }
        done.store(true, Ordering::Relaxed);
        closer.join().unwrap();
        // One entry for each peer, counted each time it came again.
        for peer in [1, 2] {
            let kept = of(peer);
            assert_eq!(kept.len(), 1, "{kept:?}");
            assert!(kept[0].dialled, "{kept:?}");
            assert!(kept[0].why.to_string().contains("answer"), "{kept:?}");
        }
        assert_ne!(of(1)[0].why, of(2)[0].why);
        let stats = links.stats();
        assert_eq!((stats.connects, stats.sent), (0, 0), "{stats:?}");
        links.stop();
    }

    #[test]
    fn valid_address_accepts_ipv4_ipv6_and_dns_and_refuses_malformed_inputs() {
        for good in [
            "127.0.0.1:7071",
            "[::1]:7071",
            "[::ffff:127.0.0.1]:7071",
            "n1.cluster.test:7071",
            "n1.cluster.test.:7071",
            "my-node-1.prod:7071",
            "localhost:1",
            "a.b:65535",
        ] {
            assert!(valid_address(good, true), "{good}");
            assert!(valid_address(good, false), "{good}");
        }
        assert!(!valid_address("127.0.0.1:0", true));
        assert!(valid_address("127.0.0.1:0", false));
        for bad in [
            "",
            "localhost",
            ":7071",
            ".:7071",
            "..:7071",
            ".a:7071",
            "a..b:7071",
            "a.b..:7071",
            "-bad.test:7071",
            "bad-.test:7071",
            "bad_host.test:7071",
            "bad/host:7071",
            "user@host:7071",
            "*.cluster.test:7071",
            "127.0.0.1:",
            "127.0.0.1:+7071",
            "127.0.0.1:07",
            "127.0.0.1:65536",
            "::1:7071",
            "[::1:7071",
            "[not-ipv6]:7071",
            "127.0.0.1:7071 ",
            "127.0.0.1:7071\n",
            "n1.café:7071",
        ] {
            assert!(!valid_address(bad, true), "{bad:?}");
            assert!(!valid_address(bad, false), "{bad:?}");
        }
        let label_too_long = format!("{}:7071", "a".repeat(64));
        assert!(!valid_address(&label_too_long, true));
        let max = format!("{}.{}:7071", "a".repeat(61), "b".repeat(61));
        assert_eq!(max.len(), MAX_ADDRESS_LEN);
        assert!(valid_address(&max, true));
        let over = format!("a{max}");
        assert!(!valid_address(&over, true));
    }

    #[test]
    fn peer_table_enforces_source_cap_max_peers_lifetime_and_plain_record_precedence() {
        let mut table = PeerTable {
            me: 0,
            limits: PeerLimits {
                max_peers: 3,
                queue: 4,
                protocol_max_bytes: DEFAULT_PROTOCOL_MAX_BYTES,
                default_version: AT,
            },
            ..PeerTable::default()
        };
        let ip1 = IpAddr::from([10, 0, 0, 1]);
        let ip2 = IpAddr::from([10, 0, 0, 2]);
        let claim = |slot: u64, proof_seq: u64, from: IpAddr, addr: &str, tls: bool| SaidClaim {
            slot,
            proof_seq,
            from,
            address: addr.into(),
            tls,
        };

        // Node 1 has a configured record address.
        assert!(table.set_record(1, "10.0.0.11:7000".into(), false).is_ok());

        // Rule 4 (plain): said address for a record-named node is ignored.
        assert!(matches!(
            table.set_said(1, claim(10, 10, ip1, "10.0.0.99:7000", false)),
            SaidOutcome::Ignored
        ));
        assert!(table.entries[&1].said.is_none());
        assert!(table.said_by_ip.is_empty());

        // Rule 4 (TLS): said address for a record-named node is stored beside record.
        assert!(matches!(
            table.set_said(1, claim(11, 11, ip1, "10.0.0.99:7000", true)),
            SaidOutcome::Stored(None)
        ));
        assert_eq!(
            table.entries[&1].said.as_ref().map(|s| s.address.as_str()),
            Some("10.0.0.99:7000")
        );
        assert_eq!(table.said_by_ip.get(&ip1), Some(&1));

        // Rule 3: second entry from ip1 succeeds; third from ip1 is refused
        // without evicting existing entries.
        assert!(matches!(
            table.set_said(2, claim(12, 12, ip1, "10.0.0.12:7000", false)),
            SaidOutcome::Stored(None)
        ));
        assert!(matches!(
            table.set_said(3, claim(13, 13, ip1, "10.0.0.13:7000", false)),
            SaidOutcome::Refused
        ));
        assert!(!table.entries.contains_key(&3));
        assert_eq!(table.said_by_ip.get(&ip1), Some(&2));

        // Plain cross-IP overwrite of live said entry is refused.
        assert!(matches!(
            table.set_said(2, claim(14, 14, ip2, "10.0.0.88:7000", false)),
            SaidOutcome::Refused
        ));
        assert_eq!(
            table.entries[&2].said.as_ref().map(|s| s.address.as_str()),
            Some("10.0.0.12:7000")
        );

        // Third total peer (from ip2) hits max_peers = 3; fourth is refused.
        assert!(matches!(
            table.set_said(3, claim(15, 15, ip2, "10.0.0.13:7000", false)),
            SaidOutcome::Stored(None)
        ));
        assert!(matches!(
            table.set_said(4, claim(16, 16, ip2, "10.0.0.14:7000", false)),
            SaidOutcome::Refused
        ));
        assert!(table.set_record(4, "10.0.0.14:7000".into(), false).is_err());
        assert_eq!(table.entries.len(), 3);

        // Rule 2: stale slot number clears nothing; active slot clears entry.
        assert!(table.clear_said(2, 999).is_none());
        assert!(table.entries.contains_key(&2));
        assert!(table.clear_said(2, 12).is_some());
        assert!(!table.entries.contains_key(&2));
        assert_eq!(table.said_by_ip.get(&ip1), Some(&1));

        // Promoting a plain said peer to a record peer clears its said slot.
        assert!(table.set_record(3, "10.0.0.33:7000".into(), false).is_ok());
        assert!(table.entries[&3].said.is_none());
        assert!(!table.said_by_ip.contains_key(&ip2));

        // Clearing node 1's said entry keeps node 1 because its record stays.
        assert!(table.clear_said(1, 11).is_none());
        assert!(table.entries.contains_key(&1));
        assert!(table.said_by_ip.is_empty());
        assert!(table.clear_record(1).1.is_some());
        assert!(!table.entries.contains_key(&1));
    }

    #[test]
    fn configured_same_ip_tls_peers_leave_way_back_room_for_joining_learners() {
        let mut table = PeerTable {
            me: 0,
            limits: PeerLimits {
                max_peers: 8,
                queue: 4,
                protocol_max_bytes: DEFAULT_PROTOCOL_MAX_BYTES,
                default_version: AT,
            },
            ..PeerTable::default()
        };
        let ip = IpAddr::from([127, 0, 0, 1]);
        let claim = |slot: u64, proof_seq: u64, addr: &str| SaidClaim {
            slot,
            proof_seq,
            from: ip,
            address: addr.into(),
            tls: true,
        };

        assert!(table.set_record(1, "127.0.0.1:7001".into(), true).is_ok());
        assert!(table.set_record(2, "127.0.0.1:7002".into(), true).is_ok());
        assert_eq!(table.records_by_ip.get(&ip), Some(&2));
        assert_eq!(table.said_cap_for(ip), MAX_SAID_PER_ADDRESS + 2);

        // Both configured TLS peers install their way-back addresses.
        assert!(matches!(
            table.set_said(1, claim(1, 1, "127.0.0.1:7001")),
            SaidOutcome::Stored(None)
        ));
        assert!(matches!(
            table.set_said(2, claim(2, 2, "127.0.0.1:7002")),
            SaidOutcome::Stored(None)
        ));
        // MAX_SAID_PER_ADDRESS unconfigured joining learners still fit.
        assert!(matches!(
            table.set_said(3, claim(3, 3, "127.0.0.1:7003")),
            SaidOutcome::Stored(None)
        ));
        assert!(matches!(
            table.set_said(4, claim(4, 4, "127.0.0.1:7004")),
            SaidOutcome::Stored(None)
        ));
        // A 3rd unconfigured newcomer from the same IP is refused.
        assert!(matches!(
            table.set_said(5, claim(5, 5, "127.0.0.1:7005")),
            SaidOutcome::Refused
        ));
    }

    #[test]
    fn stale_proof_seq_is_rejected_and_failed_spawn_rollback_clears_concurrent_said() {
        let ip1 = IpAddr::from([10, 0, 0, 1]);
        let ip2 = IpAddr::from([10, 0, 0, 2]);
        let claim = |slot: u64, proof_seq: u64, from: IpAddr, addr: &str, tls: bool| SaidClaim {
            slot,
            proof_seq,
            from,
            address: addr.into(),
            tls,
        };

        let mut table = PeerTable {
            me: 0,
            limits: PeerLimits {
                max_peers: 8,
                queue: 4,
                protocol_max_bytes: DEFAULT_PROTOCOL_MAX_BYTES,
                default_version: AT,
            },
            ..PeerTable::default()
        };

        // Newer TLS proof_seq installed; older paused proof_seq is rejected as Stale.
        assert!(matches!(
            table.set_said(5, claim(20, 5, ip1, "10.0.0.52:7000", true)),
            SaidOutcome::Stored(None)
        ));
        assert!(matches!(
            table.set_said(5, claim(10, 3, ip2, "10.0.0.51:7000", true)),
            SaidOutcome::Stale
        ));
        assert!(matches!(
            table.set_said(5, claim(20, 5, ip1, "10.0.0.51:7000", true)),
            SaidOutcome::Stale
        ));
        assert_eq!(
            table.entries[&5].said.as_ref().map(|s| s.address.as_str()),
            Some("10.0.0.52:7000")
        );
        assert_eq!(table.said_by_ip.get(&ip1), Some(&1));
        assert!(!table.said_by_ip.contains_key(&ip2));

        // Newer proof carrying no said address raises last_proof_seq via note_proof.
        table.note_proof(5, 8);
        assert!(matches!(
            table.set_said(5, claim(25, 7, ip1, "10.0.0.53:7000", true)),
            SaidOutcome::Stale
        ));
        assert_eq!(
            table.entries[&5].said.as_ref().map(|s| s.address.as_str()),
            Some("10.0.0.52:7000")
        );

        // Plain same-IP ordering: older slot cannot overwrite a newer slot's said address.
        assert!(matches!(
            table.set_said(6, claim(30, 30, ip1, "10.0.0.62:7000", false)),
            SaidOutcome::Stored(None)
        ));
        assert!(matches!(
            table.set_said(6, claim(12, 12, ip1, "10.0.0.61:7000", false)),
            SaidOutcome::Stale
        ));
        assert_eq!(
            table.entries[&6].said.as_ref().map(|s| s.address.as_str()),
            Some("10.0.0.62:7000")
        );

        // Rollback force-removes a newcomer entry even if a concurrent set_said attached to it.
        assert!(table.set_record(9, "10.0.0.9:7000".into(), true).is_ok());
        let id9 = table.entries[&9].id;
        assert!(matches!(
            table.set_said(9, claim(40, 40, ip2, "10.0.0.99:7000", true)),
            SaidOutcome::Stored(None)
        ));
        assert_eq!(table.said_by_ip.get(&ip2), Some(&1));
        let (record_ip, _removed) = table.rollback_entry(9, id9).expect("must force-remove");
        assert_eq!(record_ip, Some(IpAddr::from([10, 0, 0, 9])));
        assert!(!table.entries.contains_key(&9));
        assert!(!table.said_by_ip.contains_key(&ip2));

        // Full State + Slot check: a newer TLS connection proving with address == None
        // (even on an empty PeerTable, and even after it closes) stops an older paused
        // connection from installing a stale said address.
        let cfg = LinkConfig::default();
        let state = Arc::new(State {
            default_version: AT,
            peers: RwLock::new(PeerTable {
                me: 0,
                limits: PeerLimits {
                    max_peers: 8,
                    queue: 4,
                    protocol_max_bytes: DEFAULT_PROTOCOL_MAX_BYTES,
                    default_version: AT,
                },
                ..PeerTable::default()
            }),
            inbound: Mutex::new(InboundGate {
                held: Held::default(),
                admission: Admission::empty(&cfg).unwrap(),
            }),
            fast_versions: std::array::from_fn(|_| AtomicU16::new(AT)),
            ..State::default()
        });
        let mut s1 = Slot::take(&state, ip1).unwrap();
        let mut s2 = Slot::take(&state, ip1).unwrap();
        let seq1 = s1.prove(7);
        let seq2 = s2.prove(7);
        assert!(seq2 > seq1);
        write_lock(&state.peers).note_proof(7, seq2);

        install_said(&state, &mut s1, 7, "10.0.0.71:7000".into(), true, seq1);
        assert!(s1.said.is_none());
        assert!(!read_lock(&state.peers).entries.contains_key(&7));
        assert_eq!(state.peers_refused.load(Ordering::Relaxed), 0);

        drop(s2);
        install_said(&state, &mut s1, 7, "10.0.0.71:7000".into(), true, seq1);
        assert!(s1.said.is_none());
        assert!(!read_lock(&state.peers).entries.contains_key(&7));
        assert_eq!(state.peers_refused.load(Ordering::Relaxed), 0);
        drop(s1);
        assert_eq!(lock(&state.inbound).held.all, 0);
    }

    #[test]
    fn links_refuse_reserved_node_number_and_peer_lists_past_max_peers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let err = TcpLinks::listen(NO_NODE, listener, LinkConfig::default())
            .err()
            .expect("node 65535 must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let cfg = LinkConfig {
            max_peers: 1,
            ..LinkConfig::default()
        };
        let err = TcpLinks::new(0, listener, vec![at, at, at], cfg)
            .err()
            .expect("2 peers past max_peers=1 must be refused");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("max_peers"), "{err}");

        // LinkConfig::keep_alive accepts zero (disabled) and >= 1 ms up to u64::MAX ms,
        // and refuses sub-millisecond non-zero values and overflows.
        let disabled = LinkConfig {
            keep_alive: Duration::ZERO,
            ..LinkConfig::default()
        };
        assert!(disabled.check().is_ok());
        assert_eq!(disabled.keep_alive_ms(), None);

        for bad in [
            Duration::from_nanos(1),
            Duration::from_micros(999),
            Duration::MAX,
        ] {
            let bad_cfg = LinkConfig {
                keep_alive: bad,
                ..LinkConfig::default()
            };
            let err = bad_cfg.check().expect_err("invalid keep_alive must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert!(err.to_string().contains("keep_alive"), "{err}");
        }

        // Very large wire keep-alive values must not panic on Instant addition.
        let _ = idle_deadline(Some(Duration::from_millis(u64::MAX)));

        // LinkConfig remains Copy after adding direct_send, spin, and busy_poll_us.
        let copy_a = cfg;
        let copy_b = cfg;
        assert_eq!(copy_a, copy_b);
        let defaults = LinkConfig::default();
        assert!(defaults.direct_send);
        assert_eq!(defaults.spin, Duration::ZERO);
        assert_eq!(defaults.busy_poll_us, 0);
    }

    /// Stream wrapper that accepts only `1..=7` bytes per `write` once armed
    /// and returns one `WouldBlock` from `flush` after each armed write.
    struct TrickleStream {
        inner: TcpStream,
        armed: Arc<AtomicBool>,
        step: usize,
        stall_flush: bool,
    }

    impl Read for TrickleStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Write for TrickleStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.armed.load(Ordering::Acquire) {
                return self.inner.write(buf);
            }
            let cap = (self.step % 7) + 1;
            self.step = self.step.wrapping_add(1);
            let limit = buf.len().min(cap);
            self.stall_flush = true;
            self.inner.write(&buf[..limit])
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.armed.load(Ordering::Acquire) && self.stall_flush {
                self.stall_flush = false;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.inner.flush()
        }
    }

    impl LinkStream for TrickleStream {}

    struct TrickleSecurity {
        me: u16,
        armed: Arc<AtomicBool>,
    }

    impl LinkSecurity for TrickleSecurity {
        fn dial(
            &self,
            _to: u16,
            mut tcp: TcpStream,
            _give_up: &dyn Fn() -> bool,
        ) -> io::Result<Box<dyn LinkStream>> {
            tcp.write_all(&self.me.to_le_bytes())?;
            Ok(Box::new(TrickleStream {
                inner: tcp,
                armed: self.armed.clone(),
                step: 0,
                stall_flush: false,
            }))
        }

        fn accept(
            &self,
            tcp: TcpStream,
            give_up: &dyn Fn() -> bool,
        ) -> io::Result<(Box<dyn LinkStream>, u16)> {
            Named(self.me).accept(tcp, give_up)
        }
    }

    fn sized_message(from: u16, seq: u64, len: usize) -> Bytes {
        let mut out = vec![0x5au8; len.max(24)];
        out[SENDER_AT..SENDER_AT + 2].copy_from_slice(&from.to_le_bytes());
        out[16..24].copy_from_slice(&seq.to_le_bytes());
        Bytes::from(out)
    }

    #[test]
    fn direct_send_partial_byte_writer_delivers_every_frame_whole_and_in_order() {
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let peers = vec![a.local_addr().unwrap(), b.local_addr().unwrap()];
        let armed = Arc::new(AtomicBool::new(false));
        let cfg = LinkConfig {
            queue: 128,
            direct_send: true,
            ..LinkConfig::default()
        };
        let la = TcpLinks::new(0, a, peers.clone(), cfg)
            .unwrap()
            .secured(Arc::new(TrickleSecurity {
                me: 0,
                armed: armed.clone(),
            }));
        let lb = TcpLinks::new(1, b, peers, cfg)
            .unwrap()
            .secured(Arc::new(Named(1)));
        let cb = Arc::new(Collect(Mutex::new(Vec::new())));
        la.start(Arc::new(Collect(Mutex::new(Vec::new())))).unwrap();
        lb.start(cb.clone()).unwrap();

        let mut expected = Vec::new();
        let first = numbered(0, 0);
        expected.push(first.clone());
        assert!(la.send(1, AT, first));
        wait_for(|| lock(&cb.0).len() == 1);

        // Arm the 1..=7 byte-at-a-time writer with a stalled flush.
        armed.store(true, Ordering::Release);

        // Mix single sends (small stack-encoded and 5 KiB tail-encoded, both
        // under TLS_DIRECT_MAX) with a gathered send_batch.
        for i in 1..=36u64 {
            let msg = if i == 10 || i == 25 {
                sized_message(0, i, 5_000)
            } else {
                numbered(0, i)
            };
            expected.push(msg.clone());
            assert!(la.send(1, AT, msg), "send {i} dropped unexpectedly");
            if i.is_multiple_of(6) {
                let want = expected.len();
                wait_for(|| lock(&cb.0).len() == want);
            }
        }
        let batch: Vec<(u16, Bytes)> = (37..=40u64).map(|i| (AT, numbered(0, i))).collect();
        for (_, msg) in &batch {
            expected.push(msg.clone());
        }
        assert_eq!(la.send_batch(1, &batch), batch.len());

        wait_for(|| lock(&cb.0).len() == expected.len());
        wait_for(|| la.stats().sent == expected.len() as u64);
        assert_eq!(*lock(&cb.0), expected);
        la.stop();
        lb.stop();

        let sa = la.stats();
        let sb = lb.stats();
        assert_eq!(sa.sent, expected.len() as u64, "{sa:?}");
        assert_eq!(sb.received, expected.len() as u64, "{sb:?}");
        assert_eq!(sb.refused, 0, "{sb:?}");
        assert!(
            sa.direct_send_partial > 0,
            "expected partial hand-offs: {sa:?}"
        );
        assert_eq!(
            sa.direct_send_attempts,
            sa.direct_send_hits + sa.direct_send_partial + sa.direct_send_fallbacks,
            "{sa:?}"
        );
    }

    struct AlwaysWouldBlock;

    impl Read for AlwaysWouldBlock {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    impl Write for AlwaysWouldBlock {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    impl LinkStream for AlwaysWouldBlock {}

    struct FlushStallStream {
        written: Arc<Mutex<Vec<u8>>>,
        stalls_left: usize,
        report_wants_write: bool,
        flush_calls: Arc<AtomicU64>,
    }

    impl Read for FlushStallStream {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for FlushStallStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            lock(&self.written).extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flush_calls.fetch_add(1, Ordering::Relaxed);
            if self.stalls_left > 0 {
                self.stalls_left -= 1;
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(())
        }
    }

    impl LinkStream for FlushStallStream {
        fn wants_write(&self) -> bool {
            self.report_wants_write && self.stalls_left > 0
        }
    }

    fn mock_out_conn(stream: Box<dyn LinkStream>) -> OutConn {
        OutConn {
            stream,
            socket: None,
            version: AT,
            addr: "127.0.0.1:7000".to_string(),
            used_said: false,
            target_gen: 0,
            said_gen: 0,
            last_write: Instant::now(),
        }
    }

    #[test]
    fn direct_send_hits_when_idle_and_falls_back_on_contention_queue_pending_flush_and_transport() {
        // End-to-end direct hits on plain TCP and disabled toggle.
        for direct in [true, false] {
            let a = TcpListener::bind("127.0.0.1:0").unwrap();
            let b = TcpListener::bind("127.0.0.1:0").unwrap();
            let peers = vec![a.local_addr().unwrap(), b.local_addr().unwrap()];
            let cfg = LinkConfig {
                queue: 16,
                direct_send: direct,
                ..LinkConfig::default()
            };
            let la = TcpLinks::new(0, a, peers.clone(), cfg).unwrap();
            let lb = TcpLinks::new(1, b, peers, cfg).unwrap();
            let cb = Arc::new(Collect(Mutex::new(Vec::new())));
            la.start(Arc::new(Collect(Mutex::new(Vec::new())))).unwrap();
            lb.start(cb.clone()).unwrap();

            for i in 0..8u64 {
                assert!(la.send(1, AT, numbered(0, i)));
                wait_for(|| lock(&cb.0).len() == (i + 1) as usize);
            }
            wait_for(|| la.stats().sent == 8);
            let sa = la.stats();
            assert_eq!(sa.sent, 8, "{sa:?}");
            if direct {
                assert!(sa.direct_send_hits >= 1, "{sa:?}");
                assert_eq!(
                    sa.direct_send_attempts,
                    sa.direct_send_hits + sa.direct_send_partial + sa.direct_send_fallbacks,
                    "{sa:?}"
                );
            } else {
                assert_eq!(sa.direct_send_attempts, 0, "{sa:?}");
                assert_eq!(sa.direct_send_hits, 0, "{sa:?}");
            }
            la.stop();
            lb.stop();
        }

        // Deterministic unit checks for contention, queued backlog, pending
        // flush hand-off, sender_holding, and non-TCP transport tag.
        let state = State::default();
        let stop = Arc::new(AtomicBool::new(false));
        let tgen = Arc::new(AtomicU64::new(0));
        let out = PeerOut::new(4, DEFAULT_PROTOCOL_MAX_BYTES, stop, tgen);
        let wire = Arc::new(Mutex::new(Vec::new()));
        let flush_calls = Arc::new(AtomicU64::new(0));
        lock(&out.writer).conn = Some(mock_out_conn(Box::new(FlushStallStream {
            written: wire.clone(),
            stalls_left: 1,
            report_wants_write: true,
            flush_calls: flush_calls.clone(),
        })));

        // Empty batch is a zero-cost no-op that does not bump attempt counters.
        assert_eq!(out.try_direct_batch(&state, &[]), DirectOutcome::Accepted);
        assert_eq!(state.direct_send_attempts.load(Ordering::Relaxed), 0);

        let m1 = numbered(0, 1);
        let m2 = numbered(0, 2);
        let m3 = numbered(0, 3);

        // 1. Contended write lock never blocks and counts direct_send_contended.
        {
            let _held = lock(&out.writer);
            assert_eq!(
                out.try_direct_batch(&state, &[(AT, m1.clone())]),
                DirectOutcome::Fallback
            );
        }
        assert_eq!(state.direct_send_contended.load(Ordering::Relaxed), 1);

        // 2. Non-TCP transport tag forces fallback without writing bytes.
        lock(&out.writer).transport[CLASS_PROTOCOL] = 1;
        assert_eq!(
            out.try_direct_batch(&state, &[(AT, m1.clone())]),
            DirectOutcome::Fallback
        );
        lock(&out.writer).transport[CLASS_PROTOCOL] = TRANSPORT_TCP;
        assert!(lock(&wire).is_empty());

        // 3. sender_holding forces fallback so direct writes never pass popped data.
        lock(&out.writer).sender_holding[CLASS_PROTOCOL] = true;
        assert_eq!(
            out.try_direct_batch(&state, &[(AT, m1.clone())]),
            DirectOutcome::Fallback
        );
        lock(&out.writer).sender_holding[CLASS_PROTOCOL] = false;
        assert_eq!(state.direct_send_queued.load(Ordering::Relaxed), 1);

        // 4. Write accepts all bytes, flush returns WouldBlock -> pending_flush
        //    handed to sender thread; next direct send falls back to queue.
        assert_eq!(
            out.try_direct_batch(&state, &[(AT, m1.clone())]),
            DirectOutcome::Accepted
        );
        assert_eq!(flush_calls.load(Ordering::Relaxed), 0);
        assert_eq!(state.direct_send_partial.load(Ordering::Relaxed), 1);
        assert_eq!(state.sent.load(Ordering::Relaxed), 0);
        assert!(out.queue.has_signal());

        assert_eq!(
            out.try_direct_batch(&state, &[(AT, m2.clone())]),
            DirectOutcome::Fallback
        );
        assert_eq!(state.direct_send_queued.load(Ordering::Relaxed), 2);
        assert!(out.queue.try_push((AT, m2.clone())));

        // Draining pending flush then queued m2 preserves strict order [m1, m2].
        {
            let mut slot = lock(&out.writer);
            let never = || false;
            assert!(drain_pending(&state, &mut slot, &never, Duration::ZERO).is_ok());
            assert_eq!(state.sent.load(Ordering::Relaxed), 1);
            let mut buf = Vec::new();
            let opts = DrainOpts {
                keep_alive: None,
                stop: &never,
                spin: Duration::ZERO,
            };
            assert_eq!(
                drain_queued_under_lock(&state, &out, &mut slot, &mut buf, opts).ok(),
                Some(true)
            );
            assert_eq!(state.sent.load(Ordering::Relaxed), 2);
        }

        // 5. Once drained, next message hits directly and flushes immediately.
        assert_eq!(
            out.try_direct_batch(&state, &[(AT, m3.clone())]),
            DirectOutcome::Accepted
        );
        assert_eq!(state.direct_send_hits.load(Ordering::Relaxed), 1);
        assert_eq!(state.sent.load(Ordering::Relaxed), 3);

        let mut want = Vec::new();
        put(&mut want, &m1);
        put(&mut want, &m2);
        put(&mut want, &m3);
        assert_eq!(*lock(&wire), want);

        // 6. Bounded queue drop preserved when socket always returns WouldBlock.
        let bstate = State::default();
        let bout = PeerOut::new(
            4,
            DEFAULT_PROTOCOL_MAX_BYTES,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        );
        lock(&bout.writer).conn = Some(mock_out_conn(Box::new(AlwaysWouldBlock)));
        let (mut accepted, mut dropped) = (0usize, 0usize);
        for i in 0..20u64 {
            let item = (AT, numbered(0, i));
            assert_eq!(
                bout.try_direct_batch(&bstate, std::slice::from_ref(&item)),
                DirectOutcome::Fallback
            );
            if bout.queue.try_push(item) {
                accepted += 1;
            } else {
                dropped += 1;
            }
        }
        assert_eq!((accepted, dropped), (4, 16));
        assert_eq!(bstate.direct_send_attempts.load(Ordering::Relaxed), 20);
        assert_eq!(bstate.direct_send_fallbacks.load(Ordering::Relaxed), 20);
        assert_eq!(bstate.direct_send_hits.load(Ordering::Relaxed), 0);
        assert_eq!(bstate.direct_send_partial.load(Ordering::Relaxed), 0);

        // 7. Poisoned WriteSlot drops the corrupted connection, folds pending
        //    messages into dropped, marks broken, and clears poison for reuse.
        let pstate = State::default();
        let pout = Arc::new(PeerOut::new(
            4,
            DEFAULT_PROTOCOL_MAX_BYTES,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicU64::new(0)),
        ));
        {
            let mut slot = lock(&pout.writer);
            slot.conn = Some(mock_out_conn(Box::new(AlwaysWouldBlock)));
            slot.pending_flush = true;
            slot.pending_count = 3;
            slot.sender_holding[CLASS_PROTOCOL] = true;
        }
        let pclone = pout.clone();
        assert!(
            std::thread::spawn(move || {
                let _guard = pclone.writer.lock().unwrap();
                panic!("simulated panic while holding writer lock");
            })
            .join()
            .is_err()
        );
        assert_eq!(
            pout.try_direct_batch(&pstate, &[(AT, m1.clone())]),
            DirectOutcome::Fallback
        );
        assert_eq!(pstate.dropped.load(Ordering::Relaxed), 3);
        assert_eq!(pstate.direct_send_contended.load(Ordering::Relaxed), 0);
        assert_eq!(pstate.direct_send_fallbacks.load(Ordering::Relaxed), 1);
        assert!(pout.queue.has_signal());
        {
            let mut slot = pout.lock_writer(&pstate);
            assert!(slot.conn.is_none());
            assert!(!slot.has_pending());
            assert_eq!(slot.sender_holding, [false; NUM_CLASSES]);
            assert!(slot.broken);
            slot.broken = false;
            slot.conn = Some(mock_out_conn(Box::new(FlushStallStream {
                written: Arc::new(Mutex::new(Vec::new())),
                stalls_left: 0,
                report_wants_write: false,
                flush_calls: Arc::new(AtomicU64::new(0)),
            })));
        }
        assert_eq!(
            pout.try_direct_batch(&pstate, &[(AT, m2)]),
            DirectOutcome::Accepted
        );
        assert_eq!(pstate.direct_send_hits.load(Ordering::Relaxed), 1);
    }

    struct ChunkedReader(VecDeque<Vec<u8>>);

    impl Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let Some(front) = self.0.front_mut() else {
                return Ok(0);
            };
            let n = front.len().min(buf.len());
            buf[..n].copy_from_slice(&front[..n]);
            front.drain(..n);
            if front.is_empty() {
                self.0.pop_front();
            }
            Ok(n)
        }
    }

    impl Write for ChunkedReader {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl LinkStream for ChunkedReader {}

    #[derive(Default)]
    struct CoalescingInbound {
        messages: Mutex<Vec<Bytes>>,
        wakes: Mutex<Vec<Vec<u32>>>,
    }

    impl Inbound for CoalescingInbound {
        fn deliver(&self, _version: u16, message: Bytes) {
            lock(&self.messages).push(message);
        }

        fn deliver_deferred(&self, _version: u16, message: Bytes) -> Option<u32> {
            let p = u32::from_le_bytes([message[9], message[10], message[11], message[12]]);
            lock(&self.messages).push(message);
            Some(p)
        }

        fn wake_batch(&self, targets: &[u32]) {
            lock(&self.wakes).push(targets.to_vec());
        }
    }

    fn part_msg(from: u16, partition: u32, view: u64) -> Bytes {
        let mut out = Vec::new();
        zr_cluster::Message::new(7, partition, from, view, zr_cluster::Body::StartViewChange)
            .encode_at(AT, &mut out)
            .unwrap();
        Bytes::from(out)
    }

    fn reader_state() -> (Arc<State>, Slot, Node) {
        let cfg = LinkConfig::default();
        let state = Arc::new(State {
            default_version: AT,
            inbound: Mutex::new(InboundGate {
                held: Held::default(),
                admission: Admission::empty(&cfg).unwrap(),
            }),
            fast_versions: std::array::from_fn(|_| AtomicU16::new(AT)),
            ..State::default()
        });
        let slot = Slot::take(&state, IpAddr::from([127, 0, 0, 1])).unwrap();
        let node = Node {
            me: 0,
            cfg,
            security: None,
            placement: KeyPlacement::default(),
        };
        (state, slot, node)
    }

    #[test]
    fn reader_coalesces_burst_of_frames_in_single_read_into_one_wake_per_partition() {
        // 1. Single read holding 12 interleaved frames across partitions 0 (8) and 2 (4).
        let (state, mut slot, node) = reader_state();
        slot.prove(1);
        let mut expected = Vec::new();
        let mut wire = Vec::new();
        for i in 0..12u64 {
            let partition = if i.is_multiple_of(3) { 2 } else { 0 };
            let m = part_msg(1, partition, i);
            put(&mut wire, &m);
            expected.push(m);
        }
        let mut reader = ChunkedReader(VecDeque::from([wire]));
        let inbound = CoalescingInbound::default();
        let conn = ReadConn {
            peer: 1,
            tls: true,
            version: AT,
            said_address: None,
            keep_alive_ms: None,
            wire_caps: None,
            setup_deadline: Instant::now() + SETUP_TIMEOUT,
        };
        read(&state, &mut reader, None, &mut slot, conn, &inbound, &node);
        assert_eq!(*lock(&inbound.messages), expected);
        assert_eq!(*lock(&inbound.wakes), [vec![2, 0]]);
        assert_eq!(state.received.load(Ordering::Relaxed), 12);
        assert_eq!(state.reader_wakes_coalesced.load(Ordering::Relaxed), 10);

        // 2. Split frame boundary flushes complete frames before the second read.
        let (state2, mut slot2, node2) = reader_state();
        slot2.prove(1);
        let msgs: Vec<Bytes> = (0..4u64).map(|i| part_msg(1, 0, i)).collect();
        let mut raw_a = Vec::new();
        put(&mut raw_a, &msgs[0]);
        put(&mut raw_a, &msgs[1]);
        let mut third = Vec::new();
        put(&mut third, &msgs[2]);
        raw_a.extend_from_slice(&third[..5]);
        let mut raw_b = third[5..].to_vec();
        put(&mut raw_b, &msgs[3]);
        let mut reader2 = ChunkedReader(VecDeque::from([raw_a, raw_b]));
        let inbound2 = CoalescingInbound::default();
        let conn2 = ReadConn {
            peer: 1,
            tls: true,
            version: AT,
            said_address: None,
            keep_alive_ms: None,
            wire_caps: None,
            setup_deadline: Instant::now() + SETUP_TIMEOUT,
        };
        read(
            &state2,
            &mut reader2,
            None,
            &mut slot2,
            conn2,
            &inbound2,
            &node2,
        );
        assert_eq!(*lock(&inbound2.messages), msgs);
        assert_eq!(*lock(&inbound2.wakes), [vec![0], vec![0]]);
        assert_eq!(state2.reader_wakes_coalesced.load(Ordering::Relaxed), 2);

        // 3. Invalid frame mid-burst still flushes wake for valid frame before closing.
        let (state3, mut slot3, node3) = reader_state();
        slot3.prove(1);
        let mut bad_burst = Vec::new();
        let good = part_msg(1, 5, 1);
        put(&mut bad_burst, &good);
        put(&mut bad_burst, &part_msg(2, 5, 2));
        let mut reader3 = ChunkedReader(VecDeque::from([bad_burst]));
        let inbound3 = CoalescingInbound::default();
        let conn3 = ReadConn {
            peer: 1,
            tls: true,
            version: AT,
            said_address: None,
            keep_alive_ms: None,
            wire_caps: None,
            setup_deadline: Instant::now() + SETUP_TIMEOUT,
        };
        read(
            &state3,
            &mut reader3,
            None,
            &mut slot3,
            conn3,
            &inbound3,
            &node3,
        );
        assert_eq!(*lock(&inbound3.messages), [good]);
        assert_eq!(*lock(&inbound3.wakes), [vec![5]]);
        assert_eq!(state3.received.load(Ordering::Relaxed), 1);
        assert_eq!(state3.refused.load(Ordering::Relaxed), 1);

        // 4. Bitmask boundary (63) and overflow vector path (64 + duplicate 64).
        let (state4, mut slot4, node4) = reader_state();
        slot4.prove(1);
        let mut high_wire = Vec::new();
        for (idx, part) in [63u32, 64, 63, 64].into_iter().enumerate() {
            put(&mut high_wire, &part_msg(1, part, idx as u64));
        }
        let mut reader4 = ChunkedReader(VecDeque::from([high_wire]));
        let inbound4 = CoalescingInbound::default();
        let conn4 = ReadConn {
            peer: 1,
            tls: true,
            version: AT,
            said_address: None,
            keep_alive_ms: None,
            wire_caps: None,
            setup_deadline: Instant::now() + SETUP_TIMEOUT,
        };
        read(
            &state4,
            &mut reader4,
            None,
            &mut slot4,
            conn4,
            &inbound4,
            &node4,
        );
        assert_eq!(lock(&inbound4.messages).len(), 4);
        assert_eq!(*lock(&inbound4.wakes), [vec![63, 64]]);
        assert_eq!(state4.reader_wakes_coalesced.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn out_queue_spin_zero_parks_and_nonzero_spin_wakes_promptly_on_stop() {
        let queue = Arc::new(OutQueue::new(4, DEFAULT_PROTOCOL_MAX_BYTES));
        let never = || false;
        // spin == 0 parks on timeout and wakes immediately on ring().
        assert_eq!(
            queue.wait_for_work(Duration::from_millis(10), Duration::ZERO, true, &never),
            WaitResult::Timeout
        );
        let q2 = queue.clone();
        let ringer = std::thread::spawn(move || {
            wait_for(|| q2.is_waiting());
            q2.ring();
        });
        assert_eq!(
            queue.wait_for_work(Duration::from_secs(5), Duration::ZERO, true, &never),
            WaitResult::Ready
        );
        ringer.join().unwrap();

        // Large non-zero spin stops promptly when stop flips true (never hangs).
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let stopper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            s2.store(true, Ordering::Release);
        });
        let began = Instant::now();
        let res = queue.wait_for_work(
            Duration::from_secs(30),
            Duration::from_secs(30),
            true,
            &|| stop.load(Ordering::Acquire),
        );
        let elapsed = began.elapsed();
        stopper.join().unwrap();
        assert_eq!(res, WaitResult::Closed);
        assert!(elapsed < Duration::from_secs(10), "spin took {elapsed:?}");

        // End-to-end links with set_spin (applied only when cfg.spin == 0) and explicit spin.
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let peers = vec![a.local_addr().unwrap(), b.local_addr().unwrap()];
        let la = TcpLinks::new(0, a, peers.clone(), LinkConfig::default()).unwrap();
        la.set_spin(Duration::from_micros(200));
        assert_eq!(
            la.state.spin_nanos.load(Ordering::Relaxed),
            Duration::from_micros(200).as_nanos() as u64
        );
        let lb = TcpLinks::new(
            1,
            b,
            peers,
            LinkConfig {
                spin: Duration::from_micros(75),
                ..LinkConfig::default()
            },
        )
        .unwrap();
        lb.set_spin(Duration::from_micros(500));
        assert_eq!(
            lb.state.spin_nanos.load(Ordering::Relaxed),
            Duration::from_micros(75).as_nanos() as u64
        );
        let ca = Arc::new(Collect(Mutex::new(Vec::new())));
        let cb = Arc::new(Collect(Mutex::new(Vec::new())));
        la.start(ca.clone()).unwrap();
        lb.start(cb.clone()).unwrap();
        assert!(la.send(1, AT, numbered(0, 1)));
        assert!(lb.send(0, AT, numbered(1, 2)));
        wait_for(|| lock(&cb.0).len() == 1 && lock(&ca.0).len() == 1);
        let stop_at = Instant::now();
        la.stop();
        lb.stop();
        assert!(stop_at.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn busy_poll_option_default_is_unset_and_nonzero_never_refuses_links() {
        for micros in [0u32, 50, u32::MAX] {
            let a = TcpListener::bind("127.0.0.1:0").unwrap();
            let b = TcpListener::bind("127.0.0.1:0").unwrap();
            let peers = vec![a.local_addr().unwrap(), b.local_addr().unwrap()];
            let cfg = LinkConfig {
                busy_poll_us: micros,
                ..LinkConfig::default()
            };
            let la = TcpLinks::new(0, a, peers.clone(), cfg).unwrap();
            let lb = TcpLinks::new(1, b, peers, cfg).unwrap();
            let cb = Arc::new(Collect(Mutex::new(Vec::new())));
            la.start(Arc::new(Collect(Mutex::new(Vec::new())))).unwrap();
            lb.start(cb.clone()).unwrap();
            assert!(la.send(1, AT, numbered(0, u64::from(micros))));
            wait_for(|| lock(&cb.0).len() == 1);
            let (sa, sb) = (la.stats(), lb.stats());
            if micros == 0 {
                assert_eq!((sa.busy_poll_applied, sa.busy_poll_unset), (0, 0));
                assert_eq!((sb.busy_poll_applied, sb.busy_poll_unset), (0, 0));
            } else if micros == u32::MAX {
                assert!(sa.busy_poll_unset >= 1, "{sa:?}");
                assert!(sb.busy_poll_unset >= 1, "{sb:?}");
            } else {
                assert!(sa.busy_poll_applied + sa.busy_poll_unset >= 1, "{sa:?}");
                assert!(sb.busy_poll_applied + sb.busy_poll_unset >= 1, "{sb:?}");
            }
            la.stop();
            lb.stop();
        }
    }

    #[test]
    fn out_queue_never_starves_protocol_behind_aged_bulk_and_grants_floors_under_protocol_flood() {
        let tagged = |tag: u8, len: usize| -> Bytes {
            let mut buf = vec![0u8; len.max(16)];
            buf[0] = tag;
            Bytes::from(buf)
        };
        let proto_tag = 3u8; // Commit (CLASS_PROTOCOL)
        let ctrl_tag = 8u8; // Headers (CLASS_CONTROL)
        let bulk_tag = 13u8; // InstallSnap (CLASS_BULK)
        assert_eq!(class_index_of_tag(proto_tag), CLASS_PROTOCOL);
        assert_eq!(class_index_of_tag(ctrl_tag), CLASS_CONTROL);
        assert_eq!(class_index_of_tag(bulk_tag), CLASS_BULK);

        // 1. Aged 1 MiB bulk backlog (31 frames, all > CLASS_FLOOR_WAIT old)
        //    must NEVER starve protocol heartbeats, even when every write turn
        //    advances by more than CLASS_FLOOR_WAIT (simulating a slow link).
        let queue = OutQueue::new(64, DEFAULT_PROTOCOL_MAX_BYTES);
        let bulk_1mib = tagged(bulk_tag, 1024 * 1024);
        for _ in 0..31 {
            assert!(queue.try_push((AT, bulk_1mib.clone())));
        }
        let mut now = Instant::now() + CLASS_FLOOR_WAIT * 2;
        let proto_hb = tagged(proto_tag, 64);
        for turn in 0..10 {
            assert!(queue.try_push((AT, proto_hb.clone())));
            let mut tags = Vec::new();
            let popped = queue.pop_gather_at(now, |_, msg| tags.push(msg[0]));
            assert!(popped >= 2, "turn {turn} popped {popped}");
            assert_eq!(
                tags[0], proto_tag,
                "turn {turn}: aged bulk frame starved protocol heartbeat ({tags:?})"
            );
            assert!(
                tags.contains(&bulk_tag),
                "turn {turn}: bulk should still make progress behind small heartbeat ({tags:?})"
            );
            // Refill the consumed bulk chunk and advance past CLASS_FLOOR_WAIT.
            assert!(queue.try_push((AT, bulk_1mib.clone())));
            now += CLASS_FLOOR_WAIT + Duration::from_millis(10);
        }

        // 2. Under sustained protocol saturation (>= GATHER every turn), control
        //    and bulk are granted their rescue floors once starved for
        //    CLASS_FLOOR_WAIT, after which protocol immediately regains priority
        //    even if further aged control/bulk frames remain queued.
        let flooded = OutQueue::new(512, DEFAULT_PROTOCOL_MAX_BYTES);
        let proto_chunk = tagged(proto_tag, 16 * 1024);
        let ctrl_chunk = tagged(ctrl_tag, CONTROL_FLOOR_BYTES);
        let bulk_chunk = tagged(bulk_tag, 1024 * 1024);
        for _ in 0..2 {
            assert!(flooded.try_push((AT, ctrl_chunk.clone())));
            assert!(flooded.try_push((AT, bulk_chunk.clone())));
        }
        for _ in 0..128 {
            assert!(flooded.try_push((AT, proto_chunk.clone())));
        }
        let t0 = Instant::now();

        // Turn 1 (t0): protocol fills GATHER; control and bulk start aging as starved.
        let mut turn1 = Vec::new();
        assert!(flooded.pop_gather_at(t0, |_, m| turn1.push(m[0])) > 0);
        assert!(turn1.iter().all(|&t| t == proto_tag), "{turn1:?}");

        // Turn 2 (t0 + 25 ms): still under CLASS_FLOOR_WAIT -> protocol keeps priority.
        let mut turn2 = Vec::new();
        assert!(flooded.pop_gather_at(t0 + Duration::from_millis(25), |_, m| turn2.push(m[0])) > 0);
        assert!(turn2.iter().all(|&t| t == proto_tag), "{turn2:?}");

        // Turn 3 (t0 + CLASS_FLOOR_WAIT): both control and bulk floors are granted.
        let mut turn3 = Vec::new();
        assert!(flooded.pop_gather_at(t0 + CLASS_FLOOR_WAIT, |_, m| turn3.push(m[0])) >= 2);
        assert_eq!(
            turn3[0], ctrl_tag,
            "expected control floor first: {turn3:?}"
        );
        assert!(
            turn3.contains(&bulk_tag),
            "expected bulk floor in same rescue turn: {turn3:?}"
        );

        // Turn 4 (t0 + CLASS_FLOOR_WAIT + 1 ms): second control and bulk frames
        // are still >= CLASS_FLOOR_WAIT old, yet cooldown was reset on Turn 3 so
        // protocol immediately regains priority.
        let mut turn4 = Vec::new();
        assert!(
            flooded.pop_gather_at(t0 + CLASS_FLOOR_WAIT + Duration::from_millis(1), |_, m| {
                turn4.push(m[0])
            }) > 0
        );
        assert!(turn4.iter().all(|&t| t == proto_tag), "{turn4:?}");
    }

    #[test]
    fn plain_tcp_clear_record_restores_way_back_route_on_still_open_inbound_link() {
        let cfg = LinkConfig {
            queue: 16,
            ..LinkConfig::default()
        };
        let listener_a = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_a = listener_a.local_addr().unwrap().to_string();
        let listener_b = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_b = listener_b.local_addr().unwrap().to_string();
        let listener_c = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_c = listener_c.local_addr().unwrap().to_string();

        let la = TcpLinks::listen(0, listener_a, cfg).unwrap();
        let lb = TcpLinks::listen(1, listener_b, cfg).unwrap();
        let lc = TcpLinks::listen(2, listener_c, cfg).unwrap();

        let ca = Arc::new(Collect(Mutex::new(Vec::new())));
        let cb = Arc::new(Collect(Mutex::new(Vec::new())));
        let cc = Arc::new(Collect(Mutex::new(Vec::new())));

        // Node 1 announces its own listening address and knows node 0, while
        // node 0 initially has no record for node 1.
        lb.peer(1, Some(&addr_b));
        lb.peer(0, Some(&addr_a));

        // Node 2 announces its own listening address and already has a record
        // on node 0 before connecting.
        lc.peer(2, Some(&addr_c));
        lc.peer(0, Some(&addr_a));
        la.peer(2, Some(&addr_c));

        la.start(ca.clone()).unwrap();
        lb.start(cb.clone()).unwrap();
        lc.start(cc.clone()).unwrap();

        // Scenario A: initial said -> set_record (wipes said) -> clear_record
        // (drops peer entry) -> subsequent frame on the same open socket
        // restores the way-back route without reconnecting.
        assert!(lb.send(0, AT, numbered(1, 1)));
        wait_for(|| lock(&ca.0).iter().any(|m| *m == numbered(1, 1)));
        assert!(la.state.has_peer(1));
        assert!(la.send(1, AT, numbered(0, 10)));
        wait_for(|| lock(&cb.0).iter().any(|m| *m == numbered(0, 10)));
        let connects_b = lb.stats().connects;
        assert!(connects_b >= 1);

        la.peer(1, Some(&addr_b));
        la.peer(1, None);
        assert!(!la.state.has_peer(1));
        assert_eq!(la.state.peers_cleared_gen.load(Ordering::Acquire), 1);
        assert!(!la.send(1, AT, numbered(0, 19)));

        assert!(lb.send(0, AT, numbered(1, 2)));
        wait_for(|| lock(&ca.0).iter().any(|m| *m == numbered(1, 2)));
        assert!(la.state.has_peer(1));
        assert!(la.send(1, AT, numbered(0, 20)));
        wait_for(|| lock(&cb.0).iter().any(|m| *m == numbered(0, 20)));
        assert_eq!(lb.stats().connects, connects_b);

        // Scenario B: connection verified while a record existed -> clear_record
        // removes the peer -> subsequent frame on the same open socket restores
        // the way-back route from the hello's said address.
        assert!(lc.send(0, AT, numbered(2, 1)));
        wait_for(|| lock(&ca.0).iter().any(|m| *m == numbered(2, 1)));
        assert!(la.send(2, AT, numbered(0, 30)));
        wait_for(|| lock(&cc.0).iter().any(|m| *m == numbered(0, 30)));
        let connects_c = lc.stats().connects;
        assert!(connects_c >= 1);

        la.peer(2, None);
        assert!(!la.state.has_peer(2));
        assert_eq!(la.state.peers_cleared_gen.load(Ordering::Acquire), 2);
        assert!(!la.send(2, AT, numbered(0, 39)));

        assert!(lc.send(0, AT, numbered(2, 2)));
        wait_for(|| lock(&ca.0).iter().any(|m| *m == numbered(2, 2)));
        assert!(la.state.has_peer(2));
        assert!(la.send(2, AT, numbered(0, 40)));
        wait_for(|| lock(&cc.0).iter().any(|m| *m == numbered(0, 40)));
        assert_eq!(lc.stats().connects, connects_c);

        // Closing the inbound peers cleans up both restored said entries via Slot::drop.
        lb.stop();
        lc.stop();
        wait_for(|| la.stats().inbound == 0);
        assert!(!la.state.has_peer(1));
        assert!(!la.state.has_peer(2));
        la.stop();
    }

    #[test]
    fn protocol_queue_enforces_byte_cap_and_counts_every_dropped_message() {
        let a = TcpListener::bind("127.0.0.1:0").unwrap();
        let b = TcpListener::bind("127.0.0.1:0").unwrap();
        let peers = vec![a.local_addr().unwrap(), b.local_addr().unwrap()];
        let cfg = LinkConfig {
            queue: 4096,
            max_message: 4 << 20,
            protocol_max_bytes: 4 << 20,
            direct_send: false,
            ..LinkConfig::default()
        };
        // Leave links unstarted so peer 1's outbound queue stays unconsumed.
        let links = TcpLinks::new(0, a, peers, cfg).unwrap();
        let mut raw = vec![0u8; 1 << 20];
        raw[0] = 1; // Prepare (CLASS_PROTOCOL)
        let msg = Bytes::from(raw);
        let mut accepted = 0usize;
        let mut refused = 0u64;
        for _ in 0..7 {
            if links.send(1, AT, msg.clone()) {
                accepted += 1;
            } else {
                refused += 1;
            }
        }
        assert_eq!((accepted, refused), (4, 3));
        assert_eq!(links.stats().dropped, 3);
        let out = read_lock(&links.state.peers)
            .entries
            .get(&1)
            .unwrap()
            .out
            .clone();
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        assert!(lock(&out.queue.inner).protocol_bytes <= 4 << 20);
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        assert!(out.queue.inner.bytes(Lane::Protocol) <= 4 << 20);

        let mut popped = 0usize;
        let _ = out.queue.pop_gather(|_, _| popped += 1);
        assert!(popped >= 1);
        #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
        assert_eq!(
            lock(&out.queue.inner).protocol_bytes,
            (4 - popped) * (1 << 20)
        );
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        assert_eq!(
            out.queue.inner.bytes(Lane::Protocol),
            (4 - popped) * (1 << 20)
        );
        for _ in 0..popped {
            assert!(links.send(1, AT, msg.clone()));
        }
        assert!(!links.send(1, AT, msg));
        assert_eq!(links.stats().dropped, 4);
    }

    #[test]
    fn hello_encode_golden_bytes_and_wire_md_lengths() {
        // 1. Minimal Hello::encode output (always carries field 2): 36-byte body, 40 wire bytes.
        let minimal = Hello {
            cluster_id: 0x0102_0304_0506_0708,
            node: 1,
            to: 2,
            versions: Versions::new(2, 2).unwrap(),
            address: None,
            placement: KeyPlacement {
                partitions: 16,
                fingerprint: 0x1122_3344_5566_7788,
                rule: PartitionRule::WholeKey,
            },
            keep_alive_ms: None,
            wire_caps: None,
        };
        let (min_buf, min_len) = minimal.encode();
        let min_bytes = &min_buf[..min_len];
        assert_eq!(min_len, HELLO_BYTES);
        assert_eq!(min_len, 40);
        assert_eq!(
            u32::from_le_bytes(min_bytes[..4].try_into().unwrap()),
            36 | NODE_FRAME
        );
        let min_crc = zr_base::crc32c(&min_bytes[10..]).to_le_bytes();
        let mut min_expected = Vec::with_capacity(40);
        min_expected.extend_from_slice(&[0x24, 0x00, 0x00, 0x80, 0x01, 0x01]);
        min_expected.extend_from_slice(&min_crc);
        min_expected.extend_from_slice(&[
            0x08,
            0x07,
            0x06,
            0x05,
            0x04,
            0x03,
            0x02,
            0x01, // cluster_id
            0x01,
            0x00, // node
            0x02,
            0x00, // to
            0x02,
            0x00,
            0x02,
            0x00, // versions 2..=2
            FIELD_PLACEMENT,
            12, // field 2
            0x10,
            0x00,
            0x00,
            0x00, // partitions = 16
            0x88,
            0x77,
            0x66,
            0x55,
            0x44,
            0x33,
            0x22,
            0x11, // fingerprint
        ]);
        assert_eq!(min_bytes, min_expected.as_slice());
        assert_eq!(Hello::read(&min_bytes[4..]), Some(minimal.clone()));

        // 2. Dialler hello with "127.0.0.1:7000" and 5000 ms keep-alive: 62-byte body, 66 wire bytes.
        let dialler = Hello {
            address: Some("127.0.0.1:7000".to_string()),
            keep_alive_ms: Some(5_000),
            ..minimal.clone()
        };
        let (dial_buf, dial_len) = dialler.encode();
        let dial_bytes = &dial_buf[..dial_len];
        assert_eq!(dial_len, 66);
        assert_eq!(
            u32::from_le_bytes(dial_bytes[..4].try_into().unwrap()),
            62 | NODE_FRAME
        );
        let dial_crc = zr_base::crc32c(&dial_bytes[10..]).to_le_bytes();
        let mut dial_expected = Vec::with_capacity(66);
        dial_expected.extend_from_slice(&[0x3e, 0x00, 0x00, 0x80, 0x01, 0x01]);
        dial_expected.extend_from_slice(&dial_crc);
        dial_expected.extend_from_slice(&[
            0x08,
            0x07,
            0x06,
            0x05,
            0x04,
            0x03,
            0x02,
            0x01, // cluster_id
            0x01,
            0x00, // node
            0x02,
            0x00, // to
            0x02,
            0x00,
            0x02,
            0x00, // versions 2..=2
            FIELD_ADDRESS,
            14, // field 1
        ]);
        dial_expected.extend_from_slice(b"127.0.0.1:7000");
        dial_expected.extend_from_slice(&[
            FIELD_PLACEMENT,
            12, // field 2
            0x10,
            0x00,
            0x00,
            0x00, // partitions = 16
            0x88,
            0x77,
            0x66,
            0x55,
            0x44,
            0x33,
            0x22,
            0x11, // fingerprint
            FIELD_KEEP_ALIVE,
            8, // field 3
        ]);
        dial_expected.extend_from_slice(&5_000u64.to_le_bytes());
        assert_eq!(dial_bytes, dial_expected.as_slice());
        assert_eq!(Hello::read(&dial_bytes[4..]), Some(dialler));

        // 3. Maximum hello with 128-byte address + field 2 + field 3 + Prefix field 4 + field 5.
        // Note: body length is 189 (0x8000_00bd) and total framed length is MAX_HELLO_BYTES = 193.
        let max_addr = format!("{}.{}:7000", "a".repeat(63), "b".repeat(59));
        assert_eq!(max_addr.len(), MAX_ADDRESS_LEN);
        assert!(valid_address(&max_addr, true));
        let prefix = PartitionRule::prefix(b':', 2).unwrap();
        let caps = PeerWireCaps::new(2, 3, 2).unwrap();
        let maximal = Hello {
            address: Some(max_addr.clone()),
            placement: minimal.placement.with_rule(prefix).unwrap(),
            keep_alive_ms: Some(5_000),
            wire_caps: Some(caps),
            ..minimal
        };
        let (max_buf, max_len) = maximal.encode();
        let max_bytes = &max_buf[..max_len];
        assert_eq!(max_len, MAX_HELLO_BYTES);
        assert_eq!(max_len, 193);
        assert_eq!(
            u32::from_le_bytes(max_bytes[..4].try_into().unwrap()),
            189 | NODE_FRAME
        );
        let max_crc = zr_base::crc32c(&max_bytes[10..]).to_le_bytes();
        let mut max_expected = Vec::with_capacity(193);
        max_expected.extend_from_slice(&[0xbd, 0x00, 0x00, 0x80, 0x01, 0x01]);
        max_expected.extend_from_slice(&max_crc);
        max_expected.extend_from_slice(&[
            0x08,
            0x07,
            0x06,
            0x05,
            0x04,
            0x03,
            0x02,
            0x01, // cluster_id
            0x01,
            0x00, // node
            0x02,
            0x00, // to
            0x02,
            0x00,
            0x02,
            0x00, // versions 2..=2
            FIELD_ADDRESS,
            128, // field 1
        ]);
        max_expected.extend_from_slice(max_addr.as_bytes());
        max_expected.extend_from_slice(&[
            FIELD_PLACEMENT,
            12, // field 2
            0x10,
            0x00,
            0x00,
            0x00, // partitions = 16
            0x88,
            0x77,
            0x66,
            0x55,
            0x44,
            0x33,
            0x22,
            0x11, // fingerprint
            FIELD_KEEP_ALIVE,
            8, // field 3
        ]);
        max_expected.extend_from_slice(&5_000u64.to_le_bytes());
        max_expected.extend_from_slice(&[
            FIELD_PARTITION_RULE,
            3,
            1,
            b':',
            2, // field 4 (Prefix)
            FIELD_WIRE_CAPS,
            6,
            0x02,
            0x00,
            0x03,
            0x00,
            0x02,
            0x00, // field 5 (2, 3, 2)
        ]);
        assert_eq!(max_bytes, max_expected.as_slice());
        assert_eq!(Hello::read(&max_bytes[4..]), Some(maximal));

        let wire_md = include_str!("../../../docs/WIRE.md");
        for expected in ["36..=189", "0x8000_0024..=0x8000_00bd", "40..=193"] {
            assert!(
                wire_md.contains(expected),
                "docs/WIRE.md is missing Hello length {expected}"
            );
        }
    }
}
