//! One replica of a replication group as a process of its own, for a group
//! whose replicas run in separate processes, on one machine or on several.
//!
//! A node is what `zr-bench cluster` starts three of in one process: a
//! runtime that is one replica of every partition, with its links to the
//! other replicas. Here an operator starts each node, and tells it its
//! number in the group and the addresses at which the nodes listen for
//! each other. A node opens that port, and, when it is asked to, one more
//! that takes the native protocol, for callers on another machine. Neither
//! takes an order about the benchmark: what a node does is fixed when it is
//! started (DX24002).
//!
//! The nodes of `cluster` all listen before the first of them starts its
//! replicas, so its group forms at once, and as a rule with every
//! partition's primary on one node. Nodes that an operator starts one
//! after another would form theirs differently: a node alone moves from
//! view to view, each partition at its own pace, and the nodes that join
//! it then find a primary for each partition wherever its view happens to
//! put it. So a node first listens, then waits until every other node
//! listens ([`wait_for_peers`]), and only then starts its replicas: the
//! group forms as it does in one process (DX24005).

use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zr_core::RefusalCode;
use zr_io::StdDir;
use zr_runtime::{
    DirStorage, GroupConfig, Handle, LinkConfig, LinkStats, Outcome, PeerLinks, RdmaConfig,
    RdmaMode, RdmaPoll, Runtime, TcpLinks,
};
use zr_server::{PeerTls, Protocol, Server, TlsLinks};
use zr_testkit::Ledger;
use zr_testkit::ledger::Query;

use crate::{Args, Counted};

/// The identity of the group when `--cluster-id` does not give one, which
/// is the one `zr-bench cluster` gives its group.
const CLUSTER_ID: u64 = 0x7a72_6265_6e63_6801;

/// How long a node waits before it looks again whether the other nodes
/// listen.
const PEER_POLL: Duration = Duration::from_millis(20);

/// How long one look at one node may take.
const PEER_CONNECT: Duration = Duration::from_secs(1);

/// The options of `zr-bench node` that say what the node is. The program
/// reads the options of its storage beside these.
pub const NODE_OPTIONS: &[&str] = &[
    "config",
    "id",
    "peers",
    "cluster-id",
    "listen",
    "partitions",
    "edges",
    "new-group",
    "wait-for-peers",
    "stop-after",
    "callers",
    "tls-names",
    "tls-ca",
    "tls-cert",
    "tls-key",
    "rdma",
    "rdma-software",
    "rdma-trusted-fabric",
    "rdma-poll",
];

/// What the links of a node need to go over TLS that proves both ends: the
/// name of every replica, the group's certificate authority, and this
/// node's certificate and key, as PEM files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkTls {
    /// `--tls-names`: the name of each replica, in the order of their
    /// numbers. A node's certificate names its own replica and no other.
    pub names: Vec<String>,
    /// `--tls-ca`: the certificates of the group's authority.
    pub ca: PathBuf,
    /// `--tls-cert`: this node's certificate chain.
    pub cert: PathBuf,
    /// `--tls-key`: this node's private key.
    pub key: PathBuf,
}

/// What a command line, or a config file, says a node is.
#[derive(Clone, Debug, PartialEq)]
pub struct NodeOptions {
    /// `--id`: this node's number in the group, from 0.
    pub id: u16,
    /// `--peers`: the addresses at which the nodes listen for each other,
    /// in the order of their numbers. This node listens at its own. Their
    /// count is the size of the group.
    pub peers: Vec<SocketAddr>,
    /// `--cluster-id`: the identity of the group, which every node of the
    /// group is given and every message between them carries. A node drops
    /// the messages of another group, and refuses storage that a node of
    /// another group left. Not 0. Without it, the identity of the group of
    /// `zr-bench cluster`.
    pub cluster_id: u64,
    /// `--listen`: where the node takes the native protocol, if it does.
    pub listen: Option<SocketAddr>,
    /// `--partitions`: how many partitions the node has, which every node
    /// of a group must agree on.
    pub partitions: u32,
    /// `--edges`: the edge threads of the server behind `--listen`.
    pub edges: usize,
    /// `--new-group`: whether storage that was never formatted starts a
    /// new group. On unless the line says off (DX24004).
    pub new_group: bool,
    /// `--wait-for-peers`: whether the node starts its replicas only once
    /// every other node listens. On unless the line says off, which is for
    /// a group that is to run without one of its nodes.
    pub wait_for_peers: bool,
    /// `--tls-names`, `--tls-ca`, `--tls-cert` and `--tls-key`: the links
    /// go over TLS. Without them they are plain TCP.
    pub tls: Option<LinkTls>,
    /// `--stop-after`: how long the node runs. Without it, until it is
    /// killed.
    pub stop_after: Option<Duration>,
    /// `--callers`: whether the node runs the cases of `cluster` with
    /// callers of its own, if it is the primary of every partition when
    /// the group has formed. Off unless the line says on.
    pub callers: bool,
    /// `--rdma`, `--rdma-software`, `--rdma-trusted-fabric`, and `--rdma-poll`:
    /// RDMA peer-link settings (`auto` by default).
    pub rdma: RdmaConfig,
}

/// The address `text` names: an IP address and a port, or a host name and
/// a port, which is looked up.
fn address(option: &str, text: &str) -> SocketAddr {
    text.to_socket_addrs()
        .ok()
        .and_then(|mut found| found.next())
        .unwrap_or_else(|| panic!("--{option} {text}: not an address with a port"))
}

/// The addresses that `text` lists, with commas between them.
pub(crate) fn addresses(option: &str, text: &str) -> Vec<SocketAddr> {
    text.split(',')
        .map(|one| address(option, one.trim()))
        .collect()
}

impl NodeOptions {
    /// Reads what a node is from its options. Panics on an option left out
    /// that a node cannot do without, and on a value that cannot be read,
    /// so that a mistyped line does not start another node than the one
    /// asked for.
    pub fn from_args(args: &Args) -> NodeOptions {
        assert!(
            args.words.len() == 1,
            "{}: node takes options only",
            args.words.join(" ")
        );
        let peers = match args.get("peers") {
            Some(text) => addresses("peers", text),
            None => panic!("--peers: the addresses the nodes listen at for each other, by number"),
        };
        let id: u16 = match args.get("id") {
            Some(_) => args.num("id", 0),
            None => panic!("--id: the number of this node in the group, from 0"),
        };
        assert!(
            usize::from(id) < peers.len(),
            "--id {id}: --peers lists {} nodes, numbered from 0",
            peers.len()
        );
        let cluster_id: u64 = args.num("cluster-id", CLUSTER_ID);
        assert!(
            cluster_id != 0,
            "--cluster-id 0: a group's identity is not 0"
        );
        let tls_options = ["tls-names", "tls-ca", "tls-cert", "tls-key"];
        let given = tls_options
            .iter()
            .filter(|option| args.get(option).is_some())
            .count();
        assert!(
            given == 0 || given == tls_options.len(),
            "links over TLS need all of --{}",
            tls_options.join(", --")
        );
        let tls = args.get("tls-names").map(|names| {
            let names: Vec<String> = names.split(',').map(|n| n.trim().to_string()).collect();
            assert!(
                names.len() == peers.len(),
                "--tls-names: {} names for {} nodes",
                names.len(),
                peers.len()
            );
            let path = |option: &str| PathBuf::from(args.get(option).unwrap_or_default());
            LinkTls {
                names,
                ca: path("tls-ca"),
                cert: path("tls-cert"),
                key: path("tls-key"),
            }
        });
        let stop_after = args.get("stop-after").map(|text| {
            let seconds: f64 = args.num("stop-after", 0.0);
            assert!(
                seconds.is_finite() && seconds >= 0.0,
                "--stop-after {text}: a number of seconds"
            );
            Duration::from_secs_f64(seconds)
        });
        let rdma_mode = match args.get("rdma").unwrap_or("auto") {
            "auto" => RdmaMode::Auto,
            "on" => RdmaMode::On,
            "off" => RdmaMode::Off,
            other => panic!("--rdma {other}: expected auto, on, or off"),
        };
        let rdma_poll = match args.get("rdma-poll").unwrap_or("profile") {
            "profile" => RdmaPoll::Profile,
            "busy" => RdmaPoll::Busy,
            other => panic!("--rdma-poll {other}: expected profile or busy"),
        };
        let rdma = RdmaConfig {
            mode: rdma_mode,
            trusted_fabric: args.switch("rdma-trusted-fabric", false),
            software: args.switch("rdma-software", false),
            poll: rdma_poll,
        };
        NodeOptions {
            id,
            peers,
            cluster_id,
            listen: args.get("listen").map(|text| address("listen", text)),
            partitions: args.num("partitions", 4),
            edges: args.num("edges", 1),
            new_group: args.switch("new-group", true),
            wait_for_peers: args.switch("wait-for-peers", true),
            tls,
            stop_after,
            callers: args.switch("callers", false),
            rdma,
        }
    }

    /// How the links of the node go, as its first line says it.
    pub fn links(&self) -> &'static str {
        if self.tls.is_some() { "TLS" } else { "plain" }
    }
}

/// The links of a node to the other replicas, which listen from when they
/// are made and carry nothing until the node starts.
pub struct NodeLinks {
    kind: Kind,
}

/// The links by their kind, each kept for what it counts.
enum Kind {
    Plain(Arc<TcpLinks>),
    Tls(Arc<TlsLinks>),
}

impl NodeLinks {
    /// Makes the links of the node that `options` describe, plain or over
    /// TLS, and listens for its peers at the node's own address.
    pub fn bind(options: &NodeOptions) -> io::Result<NodeLinks> {
        let me = options.id;
        let at = options
            .peers
            .get(usize::from(me))
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address for me"))?;
        let no_port = |e: io::Error| {
            io::Error::new(
                e.kind(),
                format!("node {me}: could not listen for its peers at {at}: {e}"),
            )
        };
        // The hello each connection opens with says the group's cluster.
        // The runtime gives it the links as it starts; naming it here too
        // is allowed, as it is the group's.
        let cfg = LinkConfig {
            cluster_id: options.cluster_id,
            rdma: options.rdma,
            ..LinkConfig::default()
        };
        let kind = match &options.tls {
            None => Kind::Plain(Arc::new(
                TcpLinks::bind(me, options.peers.clone(), cfg).map_err(no_port)?,
            )),
            Some(tls) => {
                let names: Vec<&str> = tls.names.iter().map(String::as_str).collect();
                let proof = PeerTls::from_pem_files(me, &names, &tls.ca, &tls.cert, &tls.key)
                    .map_err(|e| io::Error::other(format!("node {me}: {e}")))?;
                Kind::Tls(Arc::new(
                    TlsLinks::bind(options.peers.clone(), proof, cfg).map_err(no_port)?,
                ))
            }
        };
        Ok(NodeLinks { kind })
    }

    /// The address the node listens at for the other replicas.
    pub fn at(&self) -> SocketAddr {
        match &self.kind {
            Kind::Plain(links) => links.local_addr(),
            Kind::Tls(links) => links.local_addr(),
        }
    }

    /// What the links did.
    pub fn stats(&self) -> LinkStats {
        match &self.kind {
            Kind::Plain(links) => links.stats(),
            Kind::Tls(links) => links.stats(),
        }
    }

    /// The links as a runtime takes them.
    pub(crate) fn shared(&self) -> Arc<dyn PeerLinks> {
        match &self.kind {
            Kind::Plain(links) => links.clone(),
            Kind::Tls(links) => links.clone(),
        }
    }
}

/// Waits until every other node of the group listens for its peers, which
/// a connection to it shows, or until `until` has passed, which is an
/// error that names the nodes still missing.
///
/// A node that listens has not started its replicas: it waits as this one
/// does. Once the last node listens, each finds the others within a moment
/// and they start together. The connection that shows a node listens is
/// closed at once and says nothing. Over plain links the node it was made
/// to sees a connection that ended; over TLS it counts a connection
/// refused, one for each other node, since nothing proved who made it.
pub fn wait_for_peers(options: &NodeOptions, until: Option<Instant>) -> io::Result<()> {
    let me = usize::from(options.id);
    let mut missing: Vec<usize> = (0..options.peers.len())
        .filter(|&node| node != me)
        .collect();
    loop {
        missing.retain(|&node| {
            TcpStream::connect_timeout(&options.peers[node], PEER_CONNECT).is_err()
        });
        if missing.is_empty() {
            return Ok(());
        }
        if until.is_some_and(|until| Instant::now() >= until) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "node {me}: nodes {missing:?} did not listen for their peers in the time \
                     this node was given"
                ),
            ));
        }
        std::thread::sleep(PEER_POLL);
    }
}

/// One replica of a group, running: its runtime, its links to the other
/// replicas, and the server that takes the native protocol, if it was
/// asked for.
pub struct Node {
    me: u16,
    runtime: Runtime<Ledger>,
    handle: Handle<Ledger>,
    links: NodeLinks,
    server: Option<Server>,
}

impl Node {
    /// Starts the node that `options` describe over `links`, with its
    /// partitions in `dir`, or in memory without one. A directory a node
    /// left is taken up where that node ended.
    pub fn start(
        options: &NodeOptions,
        links: NodeLinks,
        dir: Option<Arc<StdDir>>,
    ) -> io::Result<Node> {
        let me = options.id;
        let replicas = u16::try_from(options.peers.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many peers"))?;
        let mut cfg = GroupConfig::new(options.cluster_id, me, replicas, crate::ROUTING_SEED);
        cfg.new_group = options.new_group;
        let builder = Runtime::builder(Ledger).partitions(options.partitions);
        let builder = match dir {
            Some(dir) => builder.storage(DirStorage::new(dir)),
            None => builder.memory(),
        };
        let runtime = builder
            .group(cfg, links.shared())
            .start()
            .map_err(|e| io::Error::other(format!("node {me}: {e}")))?;
        let server = match options.listen {
            Some(listen) => {
                let started = Server::builder(&runtime)
                    .listen(Protocol::Native, listen)
                    .configure(|c| c.edges = options.edges)
                    .start();
                match started {
                    Ok(server) => Some(server),
                    Err(e) => {
                        runtime.shutdown();
                        return Err(io::Error::other(format!(
                            "node {me}: could not take the native protocol at {listen}: {e}"
                        )));
                    }
                }
            }
            None => None,
        };
        Ok(Node {
            me,
            handle: runtime.handle(),
            runtime,
            links,
            server,
        })
    }

    /// The handle of the node's runtime, for callers in its process.
    pub fn handle(&self) -> &Handle<Ledger> {
        &self.handle
    }

    /// The primary of every partition, as this node's own replicas know
    /// it, once they know it of every one: waited for at most `patience`.
    ///
    /// The node asks its own replicas, with the balance of a key of each
    /// partition: the replica that is the primary answers, and one that is
    /// not refuses and names the node it follows. Nothing is asked of
    /// another node.
    pub fn primaries(&self, patience: Duration) -> io::Result<Vec<usize>> {
        let deadline = Instant::now() + patience;
        let mut primaries = Vec::new();
        for partition in 0..self.handle.partitions() {
            let key = (0u64..)
                .map(|i| format!("ready{i}"))
                .find(|key| self.handle.partition_of(key.as_bytes()) == partition)
                .expect("some key falls in every partition");
            let primary = loop {
                match self.handle.query(key.as_str(), Query::Balance).wait() {
                    Outcome::Answer { .. } => break self.me,
                    Outcome::Refused(refusal) if refusal.code == RefusalCode::NotLeader => {
                        if let Some(leader) = refusal.leader
                            && leader != self.me
                        {
                            break leader;
                        }
                    }
                    _ => {}
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "node {}: partition {partition} had no primary in {patience:?}",
                            self.me
                        ),
                    ));
                }
                std::thread::sleep(PEER_POLL);
            };
            primaries.push(usize::from(primary));
        }
        Ok(primaries)
    }

    /// What the engines of this node have counted so far, over all its
    /// partitions.
    pub fn counted(&self) -> Counted {
        let mut sum = Counted::default();
        for partition in 0..self.handle.partitions() {
            sum.add(&self.handle, partition);
        }
        sum
    }

    /// The address the node takes the native protocol at, if it does.
    pub fn clients_at(&self) -> Option<SocketAddr> {
        self.server
            .as_ref()
            .and_then(|server| server.addr(Protocol::Native))
    }

    /// What the node's links did.
    pub fn link_stats(&self) -> LinkStats {
        self.links.stats()
    }

    /// Stops the node.
    pub fn shutdown(self) {
        let Node {
            runtime,
            handle,
            server,
            ..
        } = self;
        if let Some(server) = server {
            server.shutdown();
        }
        drop(handle);
        runtime.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(words: &[&str]) -> NodeOptions {
        NodeOptions::from_args(&Args::from_words(words.iter().map(|w| w.to_string())))
    }

    const PEERS: &str = "127.0.0.1:7071,127.0.0.1:7072,127.0.0.1:7073";

    #[test]
    fn a_node_is_what_its_line_says_and_the_rest_is_as_the_cluster_run_has_it() {
        let node = options(&["node", "--id", "1", "--peers", PEERS]);
        assert_eq!(
            node,
            NodeOptions {
                id: 1,
                peers: vec![
                    "127.0.0.1:7071".parse().unwrap(),
                    "127.0.0.1:7072".parse().unwrap(),
                    "127.0.0.1:7073".parse().unwrap(),
                ],
                cluster_id: CLUSTER_ID,
                listen: None,
                partitions: 4,
                edges: 1,
                new_group: true,
                wait_for_peers: true,
                tls: None,
                stop_after: None,
                callers: false,
                rdma: RdmaConfig::default(),
            }
        );
        assert_eq!(node.links(), "plain");
        let node = options(&[
            "node",
            "--id",
            "2",
            "--peers",
            PEERS,
            "--cluster-id",
            "12345",
            "--listen",
            "127.0.0.1:7070",
            "--partitions",
            "1",
            "--edges",
            "2",
            "--new-group",
            "off",
            "--wait-for-peers",
            "off",
            "--stop-after",
            "0.5",
            "--callers",
            "on",
            "--tls-names",
            "n0.test, n1.test,n2.test",
            "--tls-ca",
            "ca.pem",
            "--tls-cert",
            "node.pem",
            "--tls-key",
            "node-key.pem",
        ]);
        assert_eq!(node.id, 2);
        assert_eq!(node.cluster_id, 12345);
        assert_eq!(node.listen, Some("127.0.0.1:7070".parse().unwrap()));
        assert_eq!((node.partitions, node.edges), (1, 2));
        assert!(!node.new_group && !node.wait_for_peers && node.callers);
        assert_eq!(node.stop_after, Some(Duration::from_millis(500)));
        assert_eq!(node.links(), "TLS");
        assert_eq!(
            node.tls,
            Some(LinkTls {
                names: vec![
                    "n0.test".to_string(),
                    "n1.test".to_string(),
                    "n2.test".to_string()
                ],
                ca: PathBuf::from("ca.pem"),
                cert: PathBuf::from("node.pem"),
                key: PathBuf::from("node-key.pem"),
            })
        );
    }

    #[test]
    #[should_panic(expected = "--cluster-id 0: a group's identity is not 0")]
    fn a_group_without_an_identity_is_refused() {
        options(&["node", "--id", "0", "--peers", PEERS, "--cluster-id", "0"]);
    }

    #[test]
    #[should_panic(expected = "--id: the number of this node")]
    fn a_node_without_a_number_is_refused() {
        options(&["node", "--peers", PEERS]);
    }

    #[test]
    #[should_panic(expected = "--id 3: --peers lists 3 nodes")]
    fn a_number_past_the_list_of_peers_is_refused() {
        options(&["node", "--id", "3", "--peers", PEERS]);
    }

    #[test]
    #[should_panic(expected = "--peers 127.0.0.1: not an address with a port")]
    fn a_peer_without_a_port_is_refused() {
        options(&["node", "--id", "0", "--peers", "127.0.0.1"]);
    }

    #[test]
    #[should_panic(expected = "links over TLS need all of --tls-names")]
    fn some_of_the_options_of_tls_without_the_others_are_refused() {
        options(&["node", "--id", "0", "--peers", PEERS, "--tls-ca", "ca.pem"]);
    }

    #[test]
    fn rdma_options_are_parsed_for_node_and_link() {
        let node = options(&[
            "node",
            "--id",
            "0",
            "--peers",
            PEERS,
            "--rdma",
            "on",
            "--rdma-software",
            "on",
            "--rdma-trusted-fabric",
            "on",
            "--rdma-poll",
            "busy",
        ]);
        assert_eq!(
            node.rdma,
            RdmaConfig {
                mode: RdmaMode::On,
                trusted_fabric: true,
                software: true,
                poll: RdmaPoll::Busy,
            }
        );
        let off = options(&["node", "--id", "0", "--peers", PEERS, "--rdma", "off"]);
        assert_eq!(off.rdma.mode, RdmaMode::Off);
    }
}
