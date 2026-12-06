//! A client of a replication group.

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
use zr_core::{IdemKey, RefusalCode};
use zr_gateway::{Message, Reply};
use zr_wire::ClientConfig;

use crate::Client;

/// How long a [`GroupClient`] waits for a connection to a node, unless
/// [`GroupClient::set_connect_timeout`] says otherwise.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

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
/// key's partition decides it. Any other node refuses with
/// [`RefusalCode::NotLeader`], naming the primary when it knows it. A group
/// client sends each request to the node that last answered. Refused so, it
/// sends the next request to the node named, and this one too, once, if it
/// is safe to send again: one hop, never more (D361). Any other reply, and
/// a `NotLeader` that names no other node, is returned as it came. The
/// partitions of a group may have their primaries on different nodes; the
/// client takes each request where the last one was decided, and lets the
/// refusals steer it.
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
    /// The node a request goes to first.
    at: usize,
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
            nodes,
            #[cfg(feature = "tls")]
            tls: None,
            config,
            at: 0,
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
        }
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

    /// Sends a message and waits for its final reply. A `NotLeader` refusal
    /// that names another node sends the next request there, and this one
    /// too, once, if it is safe to send again.
    ///
    /// Safe to send again is what [`Message::safe_to_repeat`] says: a query,
    /// a subscribe or an unsubscribe, and a command with an idempotency key,
    /// which [`command`](GroupClient::command) always gives one. Such a
    /// message is sent to the node named, which counts a hop, and what that
    /// node answers is returned. Any other message, a command made with
    /// [`Message::command`] and no key or a signal, is not sent again: the
    /// refusal is returned as it came, and the command or signal may or may
    /// not take effect, as [`RefusalCode::NotLeader`] says. Sending it again
    /// is the caller's choice, and could carry it out twice.
    ///
    /// A connection that fails is closed, and the next request goes to the
    /// next node first. An `Err` means the request may or may not have
    /// reached its node, as with [`Client::call`].
    pub fn call(&mut self, message: Message) -> io::Result<Reply> {
        let first = self.at;
        // Only what is safe to send again is kept to be sent again.
        let again = message.safe_to_repeat().then(|| message.clone());
        let reply = self.call_at(first, message)?;
        if let Reply::Refused(refusal) = &reply
            && refusal.code == RefusalCode::NotLeader
            && let Some(leader) = refusal.leader.map(usize::from)
            && leader != first
            && leader < self.nodes.len()
        {
            // The next request goes where this one should have gone,
            // whether or not this one is sent again.
            self.at = leader;
            if let Some(message) = again {
                self.hops += 1;
                return self.call_at(leader, message);
            }
        }
        Ok(reply)
    }

    fn call_at(&mut self, node: usize, message: Message) -> io::Result<Reply> {
        let result = self.client(node).and_then(|client| client.call(message));
        if result.is_err() {
            // Whatever went wrong, the connection is not used again, and the
            // next request tries the next node first.
            self.clients[node] = None;
            if self.at == node {
                self.at = (node + 1) % self.nodes.len().max(1);
            }
        }
        result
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
