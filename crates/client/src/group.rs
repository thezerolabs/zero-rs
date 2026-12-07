//! A client of a replication group.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io;
use std::net::{SocketAddr, TcpStream};
#[cfg(feature = "tls")]
use std::sync::Arc;
#[cfg(feature = "tls")]
use std::time::Instant;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use zr_core::placement::MAX_HOPS;
use zr_core::{IdemKey, PartitionId, Refusal, RefusalCode};
use zr_gateway::{Message, Reply};
use zr_wire::ClientConfig;

use crate::Client;

/// How long a [`GroupClient`] waits for a connection to a node, unless
/// [`GroupClient::set_connect_timeout`] says otherwise.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum number of plain-TCP connections cached for redirect addresses not
/// listed in the initial `nodes` slice.
const MAX_LEARNED: usize = 64;

/// Maximum number of learned `partition -> target` hints kept for `Moved`
/// redirection.
const MAX_PARTITION_HINTS: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HopTarget {
    Node(usize),
    Addr(SocketAddr),
}

fn is_routable_redirect(addr: SocketAddr) -> bool {
    !addr.ip().is_unspecified() && !addr.ip().is_multicast() && addr.port() != 0
}

/// What a group's connections are made with when they go over TLS.
#[cfg(feature = "tls")]
struct Tls {
    /// The roots and the protocol, shared by every connection.
    settings: Arc<rustls::ClientConfig>,
    /// The name each node's certificate is checked against.
    names: Vec<rustls::pki_types::ServerName<'static>>,
}

/// A client of a replication group: the group's nodes, by replica number,
/// and a connection to each node it has needed.
///
/// Every node of a group takes every request, but only the primary of the
/// key's partition decides it. A non-primary or non-holder refuses with
/// [`RefusalCode::NotLeader`], naming the primary (by address in field 1 of
/// the TLV block, or by replica number). A node whose mapping says the key
/// belongs to another partition refuses with [`RefusalCode::Moved`], naming
/// that partition when known. A group client sends each request to the node
/// that last answered (or that the last refusal steered it to). When refused
/// with `NotLeader` or `Moved`, it follows the redirect if the message is
/// safe to send again, up to one shared hop bound ([`MAX_HOPS`], default 3,
/// adjustable with [`GroupClient::set_max_hops`]), returning the last refusal
/// once the bound is reached. Any other refusal, and any redirect that names
/// no other node, is returned immediately.
///
/// What is safe to send again is what [`Message::safe_to_repeat`] says: a
/// query, a subscribe or an unsubscribe, and a command with an idempotency
/// key. A command sent with [`GroupClient::command`] carries a key the
/// client makes, so that sending it again cannot carry it out twice: a
/// primary that steps down refuses what it took and had not yet committed,
/// and the next primary may have committed it all the same. Sent again with
/// its key, it is answered as it was decided, or decided once (D42). A
/// command made with [`Message::command`] and no key, and a signal, are not
/// sent again: [`call`](GroupClient::call) returns the `NotLeader` refusal,
/// and the command or signal may or may not have taken effect.
///
/// ```no_run
/// use zero_rs_client::{GroupClient, Reply};
///
/// let nodes = vec![
///     "10.0.0.1:7070".parse().unwrap(),
///     "10.0.0.2:7070".parse().unwrap(),
///     "10.0.0.3:7070".parse().unwrap(),
/// ];
/// let mut group = GroupClient::new(nodes);
/// match group.command("deposit", "account-7", "100")? {
///     Reply::Accepted { position, .. } => println!("done at {position:?}"),
///     other => println!("{other:?}"),
/// }
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct GroupClient {
    nodes: Vec<SocketAddr>,
    #[cfg(feature = "tls")]
    tls: Option<Tls>,
    config: ClientConfig,
    clients: Vec<Option<Client>>,
    /// Plain-TCP connections learned from `NotLeader` field 1 addresses that
    /// are not in `nodes`. Never populated on TLS clients because learned
    /// addresses carry no verified server name.
    learned: HashMap<SocketAddr, Client>,
    /// The node index a request goes to first when `learned_at` is `None`.
    at: usize,
    /// When set, the learned plain-TCP redirect address a request goes to
    /// first.
    learned_at: Option<SocketAddr>,
    /// Best known target for each partition seen in replies or `NotLeader`
    /// field 2, used when following `Moved`.
    partition_targets: HashMap<PartitionId, HopTarget>,
    /// Shared maximum number of `NotLeader` and `Moved` hops per call.
    max_hops: u32,
    connect_timeout: Duration,
    read_timeout: Option<Duration>,
    hops: u64,
    /// The high half of every idempotency key this client makes, and the
    /// low half of the next.
    key_base: u64,
    next_key: u64,
}

impl GroupClient {
    /// A client of the group whose nodes listen at `nodes`, in the order of
    /// their replica numbers. It connects to a node when it first needs it.
    pub fn new(nodes: Vec<SocketAddr>) -> GroupClient {
        GroupClient::with_config(nodes, ClientConfig::default())
    }

    /// A client of the group whose nodes listen at `nodes`, whose
    /// connections are held to `config`.
    pub fn with_config(nodes: Vec<SocketAddr>, config: ClientConfig) -> GroupClient {
        // Keys of different clients must differ: the high half is drawn at
        // random, as the standard library seeds its hash maps.
        let key_base = RandomState::new().hash_one(SystemTime::now());
        GroupClient {
            clients: nodes.iter().map(|_| None).collect(),
            learned: HashMap::new(),
            nodes,
            #[cfg(feature = "tls")]
            tls: None,
            config,
            at: 0,
            learned_at: None,
            partition_targets: HashMap::new(),
            max_hops: MAX_HOPS,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: None,
            hops: 0,
            key_base,
            next_key: 0,
        }
    }

    /// A client of the group whose nodes listen at the addresses in `nodes`,
    /// in the order of their replica numbers, whose connections all go over
    /// TLS and are held to `config`.
    ///
    /// Each connection is made as [`Client::connect_tls`] makes one: the
    /// node has to present a certificate that chains to one of `roots` and
    /// is valid for the name given with its address, and has to agree to the
    /// native protocol. A request that is sent again to the node a refusal
    /// names goes over TLS like any other.
    #[cfg(feature = "tls")]
    pub fn with_tls(
        nodes: &[(SocketAddr, &str)],
        roots: rustls::RootCertStore,
        config: ClientConfig,
    ) -> io::Result<GroupClient> {
        let names = nodes
            .iter()
            .map(|(_, name)| crate::tls::server_name(name))
            .collect::<io::Result<Vec<_>>>()?;
        let settings = crate::tls::settings(roots, zr_wire::ALPN)?;
        let addrs = nodes.iter().map(|(addr, _)| *addr).collect();
        let mut group = GroupClient::with_config(addrs, config);
        group.tls = Some(Tls { settings, names });
        Ok(group)
    }

    /// Sets how long to wait for a connection to a node. Over TLS that
    /// includes the handshake. The node's answer to the hello has as long
    /// again, or, over TLS, what is left of it.
    pub fn set_connect_timeout(&mut self, timeout: Duration) {
        self.connect_timeout = timeout;
    }

    /// Sets the read timeout of every connection, as
    /// [`Client::set_read_timeout`] does, for those made from now on too.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = timeout;
        for client in self.clients.iter_mut().flatten() {
            client.set_read_timeout(timeout)?;
        }
        for client in self.learned.values_mut() {
            client.set_read_timeout(timeout)?;
        }
        Ok(())
    }

    /// The node a request goes to first: the one that last answered.
    pub fn node(&self) -> usize {
        self.at
    }

    /// Sends the next request to node `node` first.
    pub fn set_node(&mut self, node: usize) {
        if node < self.nodes.len() {
            self.at = node;
            self.learned_at = None;
        }
    }

    /// The shared maximum number of `NotLeader` and `Moved` redirects followed
    /// for a single safe-to-repeat call (defaults to [`MAX_HOPS`]).
    pub fn max_hops(&self) -> u32 {
        self.max_hops
    }

    /// Sets the shared maximum number of `NotLeader` and `Moved` redirects
    /// followed for a single safe-to-repeat call.
    pub fn set_max_hops(&mut self, max_hops: u32) {
        self.max_hops = max_hops;
    }

    /// How many requests were sent again to the node a refusal named.
    pub fn hops(&self) -> u64 {
        self.hops
    }

    /// The connection to node `node`, made if there is none.
    pub fn client(&mut self, node: usize) -> io::Result<&mut Client> {
        if node >= self.nodes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the group has no node {node}"),
            ));
        }
        if self.clients[node].is_none() {
            let mut client = self.connect(node)?;
            client.set_read_timeout(self.read_timeout)?;
            self.clients[node] = Some(client);
        }
        match self.clients[node].as_mut() {
            Some(client) => Ok(client),
            None => Err(io::Error::other("the connection was just made")),
        }
    }

    /// Connects to node `node`, over TLS if that is how this client was
    /// made. The connect timeout is for the whole of it.
    fn connect(&self, node: usize) -> io::Result<Client> {
        let addr = self.nodes[node];
        let config = self.config.clone();
        #[cfg(feature = "tls")]
        if let Some(tls) = &self.tls {
            let deadline = Instant::now().checked_add(self.connect_timeout);
            let stream = TcpStream::connect_timeout(&addr, self.connect_timeout)?;
            let name = tls.names[node].clone();
            let settings = tls.settings.clone();
            return Client::over_tls(stream, name, settings, config, deadline);
        }
        let stream = TcpStream::connect_timeout(&addr, self.connect_timeout)?;
        Client::plain(stream, config, self.connect_timeout)
    }

    /// Sends a message and waits for its final reply. `NotLeader` and `Moved`
    /// refusals steer the next request and, when [`Message::safe_to_repeat`]
    /// holds, resend this one under one shared hop bound ([`Self::max_hops`],
    /// defaulting to [`MAX_HOPS`]).
    ///
    /// Safe to send again is what [`Message::safe_to_repeat`] says: a query,
    /// a subscribe or an unsubscribe, and a command with an idempotency key,
    /// which [`command`](GroupClient::command) always gives one. For
    /// `NotLeader`, field 1 (`address`) in the TLV block is preferred over the
    /// replica-number hint (over TLS, only addresses present in the configured
    /// `nodes` list are dialed). For `Moved`, a previously learned target for
    /// the named partition is preferred, falling back to rotating through the
    /// configured nodes. Once `max_hops` redirects have been followed, the
    /// last refusal is returned. Any other message (a command made with
    /// [`Message::command`] and no key, or a signal) is never sent again: the
    /// refusal is returned as it came, and the command or signal may or may
    /// not have taken effect.
    ///
    /// A connection that fails is closed, and the next request goes to the
    /// next node first. An `Err` means the request may or may not have
    /// reached its node, as with [`Client::call`].
    pub fn call(&mut self, message: Message) -> io::Result<Reply> {
        let mut current = self.current_target();
        // Only what is safe to send again is kept to be sent again.
        let template = message.safe_to_repeat().then(|| message.clone());
        let mut outgoing = message;
        let mut used_hops = 0u32;
        loop {
            let reply = self.call_target(current, outgoing)?;
            if let Some(pos) = reply.position() {
                self.remember_partition(pos.partition, current);
            }
            let Reply::Refused(refusal) = &reply else {
                return Ok(reply);
            };
            let Some(next) = self.next_target(current, refusal) else {
                return Ok(reply);
            };
            // The next request goes where this one should have gone, whether
            // or not this one is sent again.
            self.set_target(next);
            if used_hops >= self.max_hops {
                return Ok(reply);
            }
            let Some(again) = template.as_ref() else {
                return Ok(reply);
            };
            used_hops += 1;
            self.hops += 1;
            current = next;
            outgoing = again.clone();
        }
    }

    fn current_target(&self) -> HopTarget {
        match self.learned_at {
            Some(addr) => HopTarget::Addr(addr),
            None => HopTarget::Node(self.at),
        }
    }

    fn set_target(&mut self, target: HopTarget) {
        match target {
            HopTarget::Node(node) => {
                self.at = node;
                self.learned_at = None;
            }
            HopTarget::Addr(addr) => {
                self.learned_at = Some(addr);
            }
        }
    }

    fn allows_learned_addr(&self) -> bool {
        #[cfg(feature = "tls")]
        {
            self.tls.is_none()
        }
        #[cfg(not(feature = "tls"))]
        {
            true
        }
    }

    fn remember_partition(&mut self, partition: PartitionId, target: HopTarget) {
        if !self.partition_targets.contains_key(&partition)
            && self.partition_targets.len() >= MAX_PARTITION_HINTS
        {
            self.partition_targets.clear();
        }
        self.partition_targets.insert(partition, target);
    }

    fn next_target(&mut self, current: HopTarget, refusal: &Refusal) -> Option<HopTarget> {
        match refusal.code {
            RefusalCode::NotLeader => {
                let by_addr = refusal
                    .route
                    .as_deref()
                    .and_then(|rt| rt.address.as_deref())
                    .and_then(|s| s.parse::<SocketAddr>().ok())
                    .filter(|&addr| is_routable_redirect(addr))
                    .and_then(|addr| {
                        if let Some(i) = self.nodes.iter().position(|&a| a == addr) {
                            Some(HopTarget::Node(i))
                        } else if self.allows_learned_addr() {
                            Some(HopTarget::Addr(addr))
                        } else {
                            None
                        }
                    });
                let target = by_addr.or_else(|| {
                    refusal
                        .leader
                        .map(usize::from)
                        .filter(|&i| i < self.nodes.len())
                        .map(HopTarget::Node)
                });
                if let Some(p) = refusal.partition {
                    if let Some(t) = target {
                        self.remember_partition(p, t);
                    } else if self.partition_targets.get(&p) == Some(&current) {
                        self.partition_targets.remove(&p);
                    }
                }
                target.filter(|&t| t != current)
            }
            RefusalCode::Moved => {
                if let Some(p) = refusal.partition
                    && let Some(&hint) = self.partition_targets.get(&p)
                {
                    if hint != current {
                        return Some(hint);
                    }
                    self.partition_targets.remove(&p);
                }
                if self.nodes.is_empty() {
                    return None;
                }
                match current {
                    HopTarget::Node(idx) if self.nodes.len() > 1 => {
                        Some(HopTarget::Node((idx + 1) % self.nodes.len()))
                    }
                    HopTarget::Node(_) => None,
                    HopTarget::Addr(_) => Some(HopTarget::Node(self.at % self.nodes.len())),
                }
            }
            _ => None,
        }
    }

    fn client_at_addr(&mut self, addr: SocketAddr) -> io::Result<&mut Client> {
        if !self.learned.contains_key(&addr) {
            let stream = TcpStream::connect_timeout(&addr, self.connect_timeout)?;
            let mut client = Client::plain(stream, self.config.clone(), self.connect_timeout)?;
            client.set_read_timeout(self.read_timeout)?;
            if self.learned.len() >= MAX_LEARNED
                && let Some(&evict) = self.learned.keys().next()
            {
                self.learned.remove(&evict);
            }
            self.learned.insert(addr, client);
        }
        self.learned
            .get_mut(&addr)
            .ok_or_else(|| io::Error::other("the connection was just made"))
    }

    fn call_target(&mut self, target: HopTarget, message: Message) -> io::Result<Reply> {
        match target {
            HopTarget::Node(node) => {
                let result = self.client(node).and_then(|client| client.call(message));
                if result.is_err() {
                    // Whatever went wrong, the connection is not used again,
                    // any learned partition hints pointing here are pruned,
                    // and the next request tries the next node first.
                    self.clients[node] = None;
                    self.partition_targets.retain(|_, v| *v != target);
                    if self.at == node {
                        self.at = (node + 1) % self.nodes.len().max(1);
                    }
                }
                result
            }
            HopTarget::Addr(addr) => {
                let result = self
                    .client_at_addr(addr)
                    .and_then(|client| client.call(message));
                if result.is_err() {
                    self.learned.remove(&addr);
                    self.partition_targets.retain(|_, v| *v != target);
                    if self.learned_at == Some(addr) {
                        self.learned_at = None;
                    }
                }
                result
            }
        }
    }

    /// Sends a command with an idempotency key of the client's making, and
    /// waits for its reply: `Accepted`, `Withheld`, `Rejected` or a refusal.
    pub fn command(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        let idem = self.new_key();
        self.command_idem(name, key, payload, idem)
    }

    /// Sends a command with the caller's idempotency key, and waits for its
    /// reply. Sending it again with the same key, after an `Err` or a
    /// refusal, carries it out at most once.
    pub fn command_idem(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
        idem: IdemKey,
    ) -> io::Result<Reply> {
        self.call(Message::command(0, name, key, payload).with_idem(idem))
    }

    /// Sends a query and waits for its reply: `Answer` or a refusal.
    pub fn query(
        &mut self,
        name: impl Into<Bytes>,
        key: impl Into<Bytes>,
        payload: impl Into<Bytes>,
    ) -> io::Result<Reply> {
        self.call(Message::query(0, name, key, payload))
    }

    /// An idempotency key no other command of this client has, and no
    /// other client's, but by a chance of one in 2^64.
    pub fn new_key(&mut self) -> IdemKey {
        self.next_key = self.next_key.wrapping_add(1);
        IdemKey((u128::from(self.key_base) << 64) | u128::from(self.next_key))
    }
}
