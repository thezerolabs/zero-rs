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
//! Each connection then begins with a hello from the node that dialled:
//! how it places keys, its number of partitions and the fingerprint of its
//! routing seed ([`KeyPlacement`], from [`Inbound::placement`]). The node
//! dialled answers a hello that places keys as it does with its own, and
//! closes the connection otherwise, counting it in
//! [`LinkStats::misplaced`] and naming the peer to the node
//! ([`Inbound::peer_refused`]); the node that dialled sends nothing until
//! that answer has come. Two replicas that placed keys otherwise would hold
//! a key in different partitions, so they never exchange a message. A
//! hello is no proof: over plain TCP whoever can reach the port can send
//! any, so it guards against a replica started with the wrong settings, not
//! against an impostor.
//!
//! Nothing a link holds grows without limit. Each peer has a queue of a set
//! number of messages, and a message that finds it full is dropped, as a
//! network may drop it: the protocol sends again what matters. A peer that
//! cannot be reached is tried again after a pause that doubles, up to
//! [`LinkConfig::max_backoff`], and what is sent to it meanwhile is dropped.
//!
//! The connections a node takes from its peers are bounded too, and a
//! connection that has not yet proved which replica it is holds less than
//! one that has. Over a [`LinkSecurity`] a connection proves it by its
//! setup; over plain TCP, where nothing is proved, by a first whole message
//! that names a replica of the group, other than this node, as its sender.
//! A connection has two seconds to bring its whole setup and its hello,
//! however it spaces its bytes, and over plain TCP its first whole message
//! too, which may be as long as [`LinkConfig::max_message`] (4 MiB by
//! default, some 17 Mbit/s for two seconds); otherwise it is closed and
//! counted as refused.
//! A connection whose peer closes it, or gives up on it, before then is
//! counted as abandoned instead: a slow start or load shows there, an
//! impostor does not. Over plain TCP a connection whose first message
//! names no replica of the group is then read on, unproven, for as long as
//! it lasts. One address holds at most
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
//! IPv6 address, finds none. Over plain TCP a first message that names a
//! replica is believed (D351), so it is no guard against a sender that
//! names one.
//!
//! A connection that proves a replica takes the place of that replica's
//! older connection, if one is still read, and closes it: each peer sends
//! over one connection at a time, so a replica that dials anew, after its
//! connection broke without a word reaching this node, does not leave the
//! dead one holding a slot. A replica that vanishes and never dials again
//! leaves its last connection holding one slot, and nothing bounds for how
//! long: a node writes nothing on the connections it takes but its answer
//! to their hello, and they have no keep-alive. Over plain TCP a sender whose first message names a
//! replica takes that replica's place too, and so can cut it off, as it can
//! already speak as it (D351).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_core::RoutingSeed;

/// Where a node's links hand the messages that arrive, and what they ask of
/// the node: how it places keys, and whom to name when a peer places them
/// otherwise.
pub trait Inbound: Send + Sync + 'static {
    /// Takes one message as it arrived. It must not block: a message that
    /// finds no room is dropped.
    fn deliver(&self, message: Bytes);

    /// How this node places keys, which its links tell each peer as they
    /// connect to it, and hold each peer that connects to them to. A
    /// runtime gives its number of partitions and its routing seed's
    /// fingerprint. The default, [`KeyPlacement::default`], is for links
    /// tried alone, with no runtime behind them: it agrees only with itself.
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

/// How a node places keys on its partitions: their number, and the
/// fingerprint of the routing seed that chooses a key's partition
/// ([`RoutingSeed::fingerprint`]), never the seed. Two replicas of a group
/// that place keys otherwise would hold a key in different partitions, so
/// their links refuse each other.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct KeyPlacement {
    /// The number of partitions.
    pub partitions: u32,
    /// The fingerprint of the routing seed.
    pub fingerprint: u64,
}

impl KeyPlacement {
    /// How a node with `partitions` partitions, whose keys `seed` places,
    /// places keys.
    pub fn new(partitions: u32, seed: RoutingSeed) -> KeyPlacement {
        KeyPlacement {
            partitions,
            fingerprint: seed.fingerprint(),
        }
    }
}

/// The links of one node to the other replicas of its group.
pub trait PeerLinks: Send + Sync + 'static {
    /// Starts carrying messages, and hands what arrives to `inbound`.
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()>;

    /// Queues one message for replica `to`. It never blocks. Returns false
    /// if the message was dropped: the link is full or down, or there is no
    /// such peer.
    ///
    /// It must be harmless after [`stop`](Self::stop): the message is
    /// dropped, and the call neither blocks nor panics. A
    /// partition's thread that a shutdown left running may still send as it
    /// ends, after the runtime has stopped the links.
    fn send(&self, to: u16, message: Bytes) -> bool;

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
pub trait LinkStream: Read + Write + Send {}

impl<T: Read + Write + Send> LinkStream for T {}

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
}

/// The limits of [`TcpLinks`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkConfig {
    /// How many messages wait for one peer before more are dropped.
    pub queue: usize,
    /// The longest message taken from a peer. A peer that sends a longer
    /// one has its connection closed.
    pub max_message: usize,
    /// How many connections from peers are read at once. More are closed
    /// as they come. A connection that is not set up within two seconds is
    /// closed and gives its slot back: over plain TCP, where there is no
    /// setup, one that has not brought its first whole message by then,
    /// which may be as long as [`max_message`](Self::max_message). It must
    /// be more than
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
    /// proves it over a [`LinkSecurity`] by its setup, and over plain TCP by
    /// a first whole message that names a replica of the group, other than
    /// this node, as its sender; it then no longer counts here. 0 is taken
    /// as 1.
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
}

impl Default for LinkConfig {
    fn default() -> LinkConfig {
        LinkConfig {
            queue: 4096,
            max_message: 4 << 20,
            max_inbound: 64,
            max_backoff: Duration::from_secs(1),
            max_unproven_per_address: 8,
            reserved_for_proven: 16,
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

    /// Refuses settings under which one address could hold all the room
    /// there is for connections not yet proven: `max_inbound` no more than
    /// `max_unproven_per_address`. The error names both.
    fn check(&self) -> io::Result<()> {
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
        Ok(())
    }
}

/// What a node's links did, counted from their start, and the connections
/// from peers they read now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkStats {
    /// Messages written to a peer's connection.
    pub sent: u64,
    /// Messages read from peers.
    pub received: u64,
    /// Messages dropped: their peer's queue was full, or the peer could
    /// not be reached.
    pub dropped: u64,
    /// Connections made to peers, set up, and whose hello the peer
    /// answered.
    pub connects: u64,
    /// Connections to peers that could not be made or set up: the peer was
    /// down, could not prove it is the replica dialled, or did not answer
    /// the hello with its own in the time a setup may take, as a peer that
    /// places keys otherwise does not. Each is tried again after a pause
    /// that doubles.
    pub failed: u64,
    /// Connections from peers this node closed: too many at once, or too
    /// many from one address before they proved which replica they are, a
    /// setup it would not take (a certificate, a record or a name) or that
    /// took too long, a hello that did not come in that time, that is not
    /// this version's or that places keys otherwise
    /// ([`misplaced`](Self::misplaced)), over plain TCP a first whole
    /// message that did not come in the time a setup may take, bytes the
    /// stream could not take,
    /// a message too long, or a message that names another sender than the
    /// replica the peer proved it is. A connection its peer closed, or gave
    /// up on, during its setup is not refused but
    /// [`abandoned`](Self::abandoned).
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
    /// connection, or by turning this node down; over plain TCP, a
    /// connection closed before its first whole message; over either, one
    /// closed before its whole hello. A slow start or
    /// load shows here, an impostor does not: a connection that brings a
    /// certificate, a record or a name this node would not take is
    /// [`refused`](Self::refused).
    pub abandoned: u64,
    /// Of [`refused`](Self::refused), the connections whose peer places
    /// keys otherwise than this node: its hello names another number of
    /// partitions, or another routing seed. Each is named to the node
    /// ([`Inbound::peer_refused`]), and the peer's link to this node fails
    /// for want of an answer.
    pub misplaced: u64,
    /// Connections from a peer's address taken into the slots kept for the
    /// group's replicas ([`LinkConfig::reserved_for_proven`]), because the
    /// room for connections not yet proven was full, or their address held
    /// as many there as it may.
    pub taken_into_reserve: u64,
    /// The connections from peers read now, each in one of the
    /// [`LinkConfig::max_inbound`] slots. Not a count from the start: it
    /// goes down as connections close. A setup in progress at a stop of the
    /// links may hold its slot up to two seconds after
    /// [`PeerLinks::stop`] returns, while it writes to a peer that does not
    /// read.
    pub inbound: u64,
    /// Of [`inbound`](Self::inbound), those that have not yet proved which
    /// replica they are.
    pub inbound_unproven: u64,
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
/// How long a [`LinkSecurity`] may take to set up a connection and the
/// hello to be exchanged after it, and a connection over plain TCP to bring
/// its hello and its first whole message.
const SETUP_TIMEOUT: Duration = Duration::from_secs(2);

/// How each connection between replicas begins: a length of 0, which no
/// reader of messages takes, so that a node of a version without the hello
/// refuses it, then `zrl` and the version of the hello.
const HELLO_HEAD: [u8; 8] = [0, 0, 0, 0, b'z', b'r', b'l', 1];

/// The length of a hello: its head, then the number of partitions, four
/// bytes little-endian, and the routing seed's fingerprint, eight bytes
/// little-endian.
const HELLO_LEN: usize = 20;

/// The hello of a node that places keys as `placement` says.
fn hello(placement: KeyPlacement) -> [u8; HELLO_LEN] {
    let mut out = [0u8; HELLO_LEN];
    out[..8].copy_from_slice(&HELLO_HEAD);
    out[8..12].copy_from_slice(&placement.partitions.to_le_bytes());
    out[12..].copy_from_slice(&placement.fingerprint.to_le_bytes());
    out
}

/// How a hello of this version says its node places keys.
fn placement_of(hello: &[u8; HELLO_LEN]) -> KeyPlacement {
    let mut partitions = [0u8; 4];
    partitions.copy_from_slice(&hello[8..12]);
    let mut fingerprint = [0u8; 8];
    fingerprint.copy_from_slice(&hello[12..]);
    KeyPlacement {
        partitions: u32::from_le_bytes(partitions),
        fingerprint: u64::from_le_bytes(fingerprint),
    }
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
        "{who} places keys over {} partitions with {}, and this node over {} partitions with {}",
        theirs.partitions,
        seed_name(theirs.fingerprint),
        ours.partitions,
        seed_name(ours.fingerprint),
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

#[derive(Default)]
struct State {
    stop: AtomicBool,
    sent: AtomicU64,
    received: AtomicU64,
    dropped: AtomicU64,
    connects: AtomicU64,
    failed: AtomicU64,
    refused: AtomicU64,
    refused_per_address: AtomicU64,
    abandoned: AtomicU64,
    misplaced: AtomicU64,
    taken_into_reserve: AtomicU64,
    /// The connections from peers being read.
    held: Mutex<Held>,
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
#[derive(Debug)]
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
    /// Its number, by which the table of proven connections knows it.
    number: u64,
    /// A handle on its connection's socket, which the table of proven
    /// connections takes once it proves a replica.
    socket: Option<TcpStream>,
    /// The replica it proved, once it has.
    proven: Option<u16>,
}

impl Slot {
    /// Takes a slot for a connection from `from`, if there is room.
    fn take(state: &Arc<State>, from: IpAddr, admission: &Admission) -> Result<Slot, Crowded> {
        let (pool, number) = {
            let mut held = lock(&state.held);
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
        })
    }

    /// The connection has proved it is `replica`. It takes the place of the
    /// replica's older connection, if one is still read, and closes it: each
    /// peer sends over one connection at a time, so the older one is dead,
    /// or about to be, and would otherwise hold its slot until it ends.
    fn prove(&mut self, replica: u16) {
        if self.proven.is_some() {
            return;
        }
        self.proven = Some(replica);
        let older = {
            let mut held = lock(&self.state.held);
            held.prove(self.from, self.pool);
            let proven = Proven {
                slot: self.number,
                socket: self.socket.take(),
            };
            held.replace(replica, proven)
        };
        // Its reader finds the end of the stream, and gives its slot back.
        if let Some(older) = older {
            let _ = older.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let socket = {
            let mut held = lock(&self.state.held);
            held.close(self.from, self.pool, self.proven.is_some());
            self.proven
                .and_then(|replica| held.forget(replica, self.number))
        };
        drop(socket);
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
    /// How many replicas the group has.
    replicas: usize,
    cfg: LinkConfig,
    admission: Arc<Admission>,
    security: Option<Arc<dyn LinkSecurity>>,
    /// How the node places keys, as its hello says.
    placement: KeyPlacement,
}

impl Node {
    /// Whether `replica` is a replica of the group other than this node.
    fn is_peer(&self, replica: u16) -> bool {
        replica != self.me && usize::from(replica) < self.replicas
    }
}

/// Links over TCP: a listener for the peers, and a connection to each of
/// them made by a thread of its own.
///
/// A group across hosts runs them secured: [`TcpLinks::secured`] sets up
/// each connection with a [`LinkSecurity`], as `zero-rs-server`'s TLS links
/// do to encrypt it and prove which replica is at each end (D392). As
/// [`TcpLinks::bind`] and [`TcpLinks::new`] make them, nothing is encrypted
/// or authenticated: whoever can reach the peer address can speak as any
/// replica, so plain links are the choice for a network the group trusts
/// (D351).
///
/// Each connection begins, after its setup, with the hello of the node that
/// dialled: a length of 0, `zrl` and the version 1, then the number of
/// partitions, four bytes little-endian, and the routing seed's
/// fingerprint, eight bytes little-endian, 20 bytes in all. The node
/// dialled answers with its own if the two agree, and closes the connection
/// otherwise. Then each message goes on the wire as its length, four bytes
/// little-endian, then the message.
pub struct TcpLinks {
    me: u16,
    peers: Vec<SocketAddr>,
    cfg: LinkConfig,
    admission: Arc<Admission>,
    local: SocketAddr,
    listener: Mutex<Option<TcpListener>>,
    queues: Vec<Option<SyncSender<Bytes>>>,
    receivers: Mutex<Vec<Option<Receiver<Bytes>>>>,
    security: Option<Arc<dyn LinkSecurity>>,
    state: Arc<State>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl TcpLinks {
    /// Links for replica `me` of a group whose replicas listen at `peers`,
    /// in the order of their numbers. Listens at `peers[me]` at once. They
    /// are plain, for a network the group trusts, until
    /// [`TcpLinks::secured`] is given a security.
    pub fn bind(me: u16, peers: Vec<SocketAddr>, cfg: LinkConfig) -> io::Result<TcpLinks> {
        let at = peers
            .get(usize::from(me))
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address for me"))?;
        TcpLinks::new(me, TcpListener::bind(at)?, peers, cfg)
    }

    /// Links for replica `me`, which listens on `listener`, of a group whose
    /// replicas listen at `peers`. For a group whose listeners are bound
    /// before their addresses are known, as on port 0. They are plain, as
    /// [`TcpLinks::bind`] makes them. Settings under which one address could
    /// hold every slot are refused with an error of kind
    /// [`io::ErrorKind::InvalidInput`] (see [`LinkConfig::max_inbound`]).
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
        let admission = Arc::new(Admission::new(me, &peers, &cfg)?);
        let local = listener.local_addr()?;
        let mut queues = Vec::with_capacity(peers.len());
        let mut receivers = Vec::with_capacity(peers.len());
        for at in 0..peers.len() {
            if at == usize::from(me) {
                queues.push(None);
                receivers.push(None);
            } else {
                let (tx, rx) = sync_channel(cfg.queue.max(1));
                queues.push(Some(tx));
                receivers.push(Some(rx));
            }
        }
        Ok(TcpLinks {
            me,
            peers,
            cfg,
            admission,
            local,
            listener: Mutex::new(Some(listener)),
            queues,
            receivers: Mutex::new(receivers),
            security: None,
            state: Arc::new(State::default()),
            threads: Mutex::new(Vec::new()),
        })
    }

    /// The same links, with each connection set up by `security` before a
    /// message goes over it. A peer must prove which replica it is, and each
    /// message it sends must name that replica as its sender (D394). It
    /// takes the place of any security given before, and is for links that
    /// have not started.
    pub fn secured(mut self, security: Arc<dyn LinkSecurity>) -> TcpLinks {
        self.security = Some(security);
        self
    }

    /// The address this node listens at.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// What the links have done.
    pub fn stats(&self) -> LinkStats {
        let s = &self.state;
        let (inbound, inbound_unproven) = {
            let held = lock(&s.held);
            (held.all as u64, (held.open + held.kept) as u64)
        };
        LinkStats {
            sent: s.sent.load(Ordering::Relaxed),
            received: s.received.load(Ordering::Relaxed),
            dropped: s.dropped.load(Ordering::Relaxed),
            connects: s.connects.load(Ordering::Relaxed),
            failed: s.failed.load(Ordering::Relaxed),
            refused: s.refused.load(Ordering::Relaxed),
            refused_per_address: s.refused_per_address.load(Ordering::Relaxed),
            abandoned: s.abandoned.load(Ordering::Relaxed),
            misplaced: s.misplaced.load(Ordering::Relaxed),
            taken_into_reserve: s.taken_into_reserve.load(Ordering::Relaxed),
            inbound,
            inbound_unproven,
        }
    }
}

fn spawn(name: String, run: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name(name).spawn(run)
}

impl PeerLinks for TcpLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let Some(listener) = lock(&self.listener).take() else {
            return Err(io::Error::other("the links have started already"));
        };
        listener.set_nonblocking(true)?;
        let mut threads = lock(&self.threads);
        let me = self.me;
        let node = Node {
            me,
            replicas: self.peers.len(),
            cfg: self.cfg,
            admission: self.admission.clone(),
            security: self.security.clone(),
            placement: inbound.placement(),
        };
        let (state, accepting) = (self.state.clone(), node.clone());
        threads.push(spawn(format!("zr-links-{me}"), move || {
            accept(&state, &listener, &inbound, &accepting)
        })?);
        let mut receivers = lock(&self.receivers);
        for (at, rx) in receivers.iter_mut().enumerate() {
            let Some(rx) = rx.take() else { continue };
            let (state, sending) = (self.state.clone(), node.clone());
            let addr = self.peers[at];
            // `new` holds the peers to the replica numbers.
            let to = at as u16;
            threads.push(spawn(format!("zr-link-{me}-{at}"), move || {
                send(&state, to, addr, &rx, &sending)
            })?);
        }
        Ok(())
    }

    fn send(&self, to: u16, message: Bytes) -> bool {
        let Some(Some(tx)) = self.queues.get(usize::from(to)) else {
            return false;
        };
        match tx.try_send(message) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.state.dropped.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    fn stop(&self) {
        self.state.stop.store(true, Ordering::SeqCst);
        let threads: Vec<JoinHandle<()>> = lock(&self.threads).drain(..).collect();
        for handle in threads {
            let _ = handle.join();
        }
        // The readers end within a poll; they hold nothing to wait for.
        let deadline = Instant::now() + 4 * POLL;
        while lock(&self.state.held).all > 0 && Instant::now() < deadline {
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

/// The body of the thread that takes connections from peers.
fn accept(state: &Arc<State>, listener: &TcpListener, inbound: &Arc<dyn Inbound>, node: &Node) {
    while !state.stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, at)) => {
                let slot = match Slot::take(state, address(at), &node.admission) {
                    Ok(slot) => slot,
                    Err(crowded) => {
                        state.refused.fetch_add(1, Ordering::Relaxed);
                        if crowded == Crowded::Address {
                            state.refused_per_address.fetch_add(1, Ordering::Relaxed);
                        }
                        continue;
                    }
                };
                if prepare(&stream).is_err() {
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

/// Readies a connection from a peer: blocking, with reads that time out
/// often enough for its thread to see the links stop, and writes, which
/// only a setup makes, that time out as a link's do.
fn prepare(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(POLL))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    stream.set_nodelay(true)
}

/// The body of a thread that takes one connection from a peer: it sets the
/// connection up as the node's security says, then reads its messages.
///
/// The setup must end within [`SETUP_TIMEOUT`]. Over plain TCP there is no
/// setup, and the connection must bring its first whole message as soon,
/// so that a connection that says nothing gives its slot back as it does
/// over a security (D397). The hello must come in the same time, after the
/// setup, and place keys as this node does (see [`greet`]). A setup that
/// proves a replica of the group, or over plain TCP a first message that
/// names one, proves the connection once the hello agrees, which then takes
/// the place of any older connection of that replica. A setup the peer
/// ended, by closing the connection or giving up on it, is counted as
/// abandoned; one this node would not take, as refused.
fn take(state: &State, mut tcp: TcpStream, inbound: &dyn Inbound, node: &Node, mut slot: Slot) {
    match tcp.try_clone() {
        Ok(socket) => slot.socket = Some(socket),
        Err(_) => {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let Some(security) = &node.security else {
        if !greet(state, &mut tcp, None, slot.from, inbound, node, deadline) {
            return;
        }
        let first_by = Some(deadline);
        return read(state, &mut tcp, None, first_by, inbound, node, &mut slot);
    };
    let give_up = || state.stop.load(Ordering::Relaxed) || Instant::now() >= deadline;
    match security.accept(tcp, &give_up) {
        // A peer that proves to be this node, or no replica of the group,
        // is not one of its peers.
        Ok((mut stream, peer)) if node.is_peer(peer) => {
            if !greet(
                state,
                &mut *stream,
                Some(peer),
                slot.from,
                inbound,
                node,
                deadline,
            ) {
                return;
            }
            slot.prove(peer);
            read(
                state,
                &mut *stream,
                Some(peer),
                None,
                inbound,
                node,
                &mut slot,
            );
        }
        _ if state.stop.load(Ordering::Relaxed) => {}
        Err(e) if peer_left(&e) => {
            state.abandoned.fetch_add(1, Ordering::Relaxed);
        }
        _ => {
            state.refused.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Reads the hello a connection from `from` begins with, by `by`, and
/// answers it with this node's own if the peer places keys as this node
/// does. Returns whether it did. A hello that does not come whole by then
/// is counted as [`fill`] counts it; one that is not this version's is
/// refused; one that places keys otherwise is refused, counted as
/// misplaced, and named to the node with `peer`, the replica the setup
/// proved, if it did. An answer the peer does not take counts the
/// connection as abandoned if the peer left, and as refused otherwise.
fn greet<S: Read + Write + ?Sized>(
    state: &State,
    stream: &mut S,
    peer: Option<u16>,
    from: IpAddr,
    inbound: &dyn Inbound,
    node: &Node,
    by: Instant,
) -> bool {
    let mut theirs = [0u8; HELLO_LEN];
    if !fill(state, stream, &mut theirs, Some(by)) {
        return false;
    }
    let ours = hello(node.placement);
    if theirs[..HELLO_HEAD.len()] != HELLO_HEAD {
        state.refused.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    if theirs != ours {
        state.refused.fetch_add(1, Ordering::Relaxed);
        state.misplaced.fetch_add(1, Ordering::Relaxed);
        inbound.peer_refused(refusal(peer, from, placement_of(&theirs), node.placement));
        return false;
    }
    match stream.write_all(&ours).and_then(|()| stream.flush()) {
        Ok(()) => true,
        Err(_) if state.stop.load(Ordering::Relaxed) => false,
        Err(e) => {
            let counted = if peer_left(&e) {
                &state.abandoned
            } else {
                &state.refused
            };
            counted.fetch_add(1, Ordering::Relaxed);
            false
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

/// Fills `buf` from `stream`, waiting out read timeouts until the links
/// stop, or until `by` if it is given. Returns false at the end of the
/// stream, on an error, at a stop or at `by`. Bytes the stream could not
/// take, and bytes that have not all come by `by`, count the connection as
/// refused; with `by`, the peer closing the connection or giving up on it
/// first counts it as abandoned; a stop counts nothing.
fn fill<S: Read + ?Sized>(
    state: &State,
    stream: &mut S,
    buf: &mut [u8],
    by: Option<Instant>,
) -> bool {
    let mut got = 0;
    while got < buf.len() {
        if state.stop.load(Ordering::Relaxed) {
            return false;
        }
        if by.is_some_and(|by| Instant::now() >= by) {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let left = match stream.read(&mut buf[got..]) {
            Ok(0) => true,
            Ok(n) => {
                got += n;
                continue;
            }
            Err(e) if waits(&e) => continue,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                state.refused.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            Err(e) => peer_left(&e),
        };
        if left && by.is_some() && !state.stop.load(Ordering::Relaxed) {
            state.abandoned.fetch_add(1, Ordering::Relaxed);
        }
        return false;
    }
    true
}

/// The replica a message says it is from.
fn sender(message: &[u8]) -> Option<u16> {
    let at = message.get(SENDER_AT..SENDER_AT + 2)?;
    Some(u16::from_le_bytes([at[0], at[1]]))
}

/// Reads the messages of one connection. With `peer`, the replica the
/// connection proved it is, each message must name it as its sender: the
/// connection is proven, but the runtime believes the sender a message
/// names (D394). With `first_by`, over plain TCP, the first message must
/// have come whole by then, or the connection is closed and counted as
/// refused, or as abandoned if its peer closed it first, as a setup is
/// over a security; if it names a replica of the group other than this
/// node as its sender, it proves the connection's `slot`. A first message
/// that names no such replica is taken as any other, since plain links
/// check nothing, and leaves the connection unproven for as long as it
/// lasts.
fn read<S: Read + ?Sized>(
    state: &State,
    stream: &mut S,
    peer: Option<u16>,
    first_by: Option<Instant>,
    inbound: &dyn Inbound,
    node: &Node,
    slot: &mut Slot,
) {
    let mut by = first_by;
    let mut head = [0u8; 4];
    while fill(state, stream, &mut head, by) {
        let len = u32::from_le_bytes(head) as usize;
        if len == 0 || len > node.cfg.max_message {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut body = vec![0u8; len];
        if !fill(state, stream, &mut body, by) {
            return;
        }
        if by.take().is_some()
            && let Some(from) = sender(&body).filter(|&from| node.is_peer(from))
        {
            slot.prove(from);
        }
        if peer.is_some_and(|peer| sender(&body) != Some(peer)) {
            state.refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        state.received.fetch_add(1, Ordering::Relaxed);
        inbound.deliver(Bytes::from(body));
    }
}

/// The body of the thread that sends to replica `to`, at `addr`.
fn send(state: &State, to: u16, addr: SocketAddr, rx: &Receiver<Bytes>, node: &Node) {
    let mut conn: Option<Box<dyn LinkStream>> = None;
    let mut backoff = FIRST_BACKOFF;
    let mut retry_at = Instant::now();
    let mut buf = Vec::new();
    while !state.stop.load(Ordering::Relaxed) {
        let first = match rx.recv_timeout(POLL) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
        buf.clear();
        let mut count = 1u64;
        put(&mut buf, &first);
        while buf.len() < GATHER {
            let Ok(message) = rx.try_recv() else { break };
            put(&mut buf, &message);
            count += 1;
        }
        if conn.is_none() {
            if Instant::now() < retry_at {
                state.dropped.fetch_add(count, Ordering::Relaxed);
                continue;
            }
            match open(state, to, addr, node) {
                Ok(stream) => {
                    state.connects.fetch_add(1, Ordering::Relaxed);
                    backoff = FIRST_BACKOFF;
                    conn = Some(stream);
                }
                Err(_) => {
                    if !state.stop.load(Ordering::Relaxed) {
                        state.failed.fetch_add(1, Ordering::Relaxed);
                    }
                    // The pause counts from the failure, which a setup can
                    // be slow to reach.
                    retry_at = Instant::now() + backoff;
                    backoff = (backoff * 2).min(node.cfg.max_backoff.max(FIRST_BACKOFF));
                    state.dropped.fetch_add(count, Ordering::Relaxed);
                    continue;
                }
            }
        }
        let Some(stream) = conn.as_mut() else {
            continue;
        };
        if stream.write_all(&buf).and_then(|()| stream.flush()).is_ok() {
            state.sent.fetch_add(count, Ordering::Relaxed);
        } else {
            conn = None;
            retry_at = Instant::now() + backoff;
            state.dropped.fetch_add(count, Ordering::Relaxed);
        }
    }
}

/// Makes a connection to replica `to`, at `addr`, sets it up as the node's
/// security says, and sends the node's hello. The connection is made only
/// once the peer has answered with the same hello, its own, which a peer
/// that places keys otherwise never sends: it closes the connection. The
/// setup and the answer must come within [`SETUP_TIMEOUT`], and a stop of
/// the links ends the wait for them within a [`POLL`].
fn open(state: &State, to: u16, addr: SocketAddr, node: &Node) -> io::Result<Box<dyn LinkStream>> {
    let stream = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    stream.set_read_timeout(Some(POLL))?;
    let deadline = Instant::now() + SETUP_TIMEOUT;
    let give_up = || state.stop.load(Ordering::Relaxed) || Instant::now() >= deadline;
    let mut stream: Box<dyn LinkStream> = match &node.security {
        Some(security) => security.dial(to, stream, &give_up)?,
        None => Box::new(stream),
    };
    let ours = hello(node.placement);
    stream.write_all(&ours)?;
    stream.flush()?;
    let mut answer = [0u8; HELLO_LEN];
    let mut got = 0;
    while got < answer.len() {
        if give_up() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the peer did not answer the hello",
            ));
        }
        match stream.read(&mut answer[got..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if waits(&e) => {}
            Err(e) => return Err(e),
        }
    }
    if answer != ours {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the peer answered the hello with another",
        ));
    }
    Ok(stream)
}

fn put(buf: &mut Vec<u8>, message: &[u8]) {
    buf.extend_from_slice(&(message.len() as u32).to_le_bytes());
    buf.extend_from_slice(message);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Collect(Mutex<Vec<Bytes>>);

    impl Inbound for Collect {
        fn deliver(&self, message: Bytes) {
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
    fn messages_go_both_ways_in_the_order_they_were_sent() {
        let (la, lb, ca, cb) = pair();
        for i in 0..5u8 {
            while !la.send(1, Bytes::from(vec![i; 3])) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert!(lb.send(0, Bytes::from_static(b"back")));
        wait_for(|| lock(&cb.0).len() == 5 && lock(&ca.0).len() == 1);
        let got: Vec<Bytes> = lock(&cb.0).clone();
        assert_eq!(
            got,
            (0..5u8)
                .map(|i| Bytes::from(vec![i; 3]))
                .collect::<Vec<_>>()
        );
        assert_eq!(lock(&ca.0)[0], Bytes::from_static(b"back"));
        assert!(!la.send(0, Bytes::from_static(b"to myself")));
        assert!(!la.send(7, Bytes::from_static(b"to nobody")));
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
            taken += u64::from(links.send(1, Bytes::from_static(b"hello")));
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
        raw.write_all(&hello(KeyPlacement::default())).unwrap();
        raw.write_all(&(u32::MAX).to_le_bytes()).unwrap();
        wait_for(|| lb.stats().refused == 1);
        // Its own peers are still heard.
        assert!(la.send(1, Bytes::from_static(b"still here")));
        wait_for(|| lock(&cb.0).len() == 1);
        la.stop();
        lb.stop();
    }

    /// A message of the cluster from replica `from`.
    fn message_from(from: u16) -> Bytes {
        let mut out = Vec::new();
        zr_cluster::Message {
            cluster_id: 7,
            partition: 3,
            from,
            view: 1,
            body: zr_cluster::Body::StartViewChange,
        }
        .encode(&mut out);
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
        assert!(la.send(1, message_from(0)));
        wait_for(|| lock(&cb.0).len() == 1);
        assert_eq!(la.stats().connects, 1);

        // A peer that proved it is replica 2, which no node runs here, and
        // sends a message from replica 0 is cut off.
        let mut raw = TcpStream::connect(lb.local_addr()).unwrap();
        let mut bytes = 2u16.to_le_bytes().to_vec();
        bytes.extend_from_slice(&hello(KeyPlacement::default()));
        put(&mut bytes, &message_from(0));
        raw.write_all(&bytes).unwrap();
        wait_for(|| lb.stats().refused == 1);
        // One that proves it is this node, or no replica of the group, is
        // refused before anything it sends is read.
        for (n, name) in [1u16, 3].into_iter().enumerate() {
            let mut raw = TcpStream::connect(lb.local_addr()).unwrap();
            let mut bytes = name.to_le_bytes().to_vec();
            bytes.extend_from_slice(&hello(KeyPlacement::default()));
            put(&mut bytes, &message_from(name));
            raw.write_all(&bytes).unwrap();
            wait_for(|| lb.stats().refused == 2 + n as u64);
        }
        // What they sent was not taken; the peer is still heard.
        assert!(la.send(1, message_from(0)));
        wait_for(|| lock(&cb.0).len() == 2);
        assert!(lock(&cb.0).iter().all(|m| sender(m) == Some(0)));
        la.stop();
        lb.stop();
        assert_eq!(lb.stats().received, 2);
        assert_eq!(lb.stats().refused, 3);
    }
}
