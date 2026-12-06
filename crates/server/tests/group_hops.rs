//! How often a group client is sent on by a refusal, over many requests to
//! the keys of every partition of a group of three, and where each
//! partition's primary is. A count, not a timing: it says how much a
//! client that remembered a node for each partition would save.

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server};
use zr_client::{Client, GroupClient, Reply};
use zr_runtime::{GroupConfig, LinkConfig, ReplicaConfig, Runtime, TcpLinks};
use zr_testkit::Ledger;

/// The routing seed of the groups these tests start.
const GROUP_SEED: zr_core::RoutingSeed = zr_core::RoutingSeed::from_bytes([7; 16]);

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// The partitions of each node.
const PARTITIONS: u32 = 4;

/// The requests the client sends in every run of the tests. They go to the
/// partitions in turn, so each class of request the test has is met fifty
/// times: a request to each of the four partitions, coming after one to
/// another partition, whichever node is that partition's primary.
/// `ZR_GROUP_HOPS_REQUESTS` asks for another number; the nightly run asks
/// for 1,000 (scripts/nightly.sh).
const REQUESTS: usize = 200;

/// The requests to send: [`REQUESTS`], or what `ZR_GROUP_HOPS_REQUESTS`
/// asks for. A value that is not a number above zero fails the test rather
/// than run another number than the one asked for.
fn requests() -> usize {
    match std::env::var("ZR_GROUP_HOPS_REQUESTS") {
        Err(std::env::VarError::NotPresent) => REQUESTS,
        Ok(text) => match text.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => panic!("ZR_GROUP_HOPS_REQUESTS={text:?} is not a number of requests above zero"),
        },
        Err(e) => panic!("ZR_GROUP_HOPS_REQUESTS: {e}"),
    }
}

/// Timers for a group that notices a lost primary quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

struct Node {
    server: Server,
    runtime: Runtime<Ledger>,
}

impl Node {
    fn stop(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

/// A new group of three nodes of [`PARTITIONS`] partitions each, and the
/// addresses their servers listen at for the native protocol.
fn group() -> (Vec<Node>, Vec<SocketAddr>) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = Vec::new();
    let mut addrs = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let me = me as u16;
        let links = TcpLinks::new(me, listener, peers.clone(), LinkConfig::default()).unwrap();
        let mut cfg = GroupConfig::new(5, me, 3, GROUP_SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(PARTITIONS)
            .memory()
            .group(cfg, Arc::new(links))
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, "127.0.0.1:0".parse().unwrap())
            .start()
            .unwrap();
        addrs.push(server.addr(Protocol::Native).unwrap());
        nodes.push(Node { server, runtime });
    }
    (nodes, addrs)
}

/// The node that answers a query for `key`: the primary of its partition.
fn primary_of(addrs: &[SocketAddr], key: &str) -> usize {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "no node answered for {key}");
        for (at, addr) in addrs.iter().enumerate() {
            let Ok(mut client) = Client::connect(addr) else {
                continue;
            };
            if let Ok(Reply::Answer { .. }) = client.query("balance", key.to_owned(), "") {
                return at;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_group_client_counts_its_hops_over_the_keys_of_every_partition() {
    let requests = requests();
    let (nodes, addrs) = group();
    // A key of each partition, as the nodes place keys.
    let handle = nodes[0].runtime.handle();
    let keys: Vec<String> = (0..PARTITIONS)
        .map(|partition| {
            (0..)
                .map(|n| format!("account-{n}"))
                .find(|key| handle.partition_of(key.as_bytes()) == partition)
                .unwrap()
        })
        .collect();
    drop(handle);
    let before: Vec<usize> = keys.iter().map(|key| primary_of(&addrs, key)).collect();

    // The partitions in turn, which is the worst order for a client that
    // follows only where the last request was decided.
    let mut client = GroupClient::new(addrs.clone());
    client.set_read_timeout(Some(PATIENCE)).unwrap();
    let (mut accepted, mut refused) = (0, 0);
    for n in 0..requests {
        let key = keys[n % keys.len()].clone();
        match client.command("deposit", key, "1").unwrap() {
            Reply::Accepted { .. } => accepted += 1,
            Reply::Refused(_) => refused += 1,
            other => panic!("unexpected reply {other:?}"),
        }
    }
    let hops = client.hops();
    let after: Vec<usize> = keys.iter().map(|key| primary_of(&addrs, key)).collect();
    // A client that remembered a node for each partition, starting from
    // node 0 as this one did, would hop once for each partition whose
    // primary is elsewhere, while the primaries stay where they are.
    let remembered = before.iter().filter(|&&node| node != 0).count();
    println!(
        "group hops: {hops} over {requests} requests ({:.3} a request), {accepted} accepted, \
         {refused} refused; primaries by partition before {before:?}, after {after:?}; a node \
         for each partition would have made {remembered}",
        hops as f64 / requests as f64
    );
    assert_eq!(accepted + refused, requests);
    // At most one hop a request, by the rule of one hop.
    assert!(hops <= requests as u64, "{hops}");
    for node in nodes {
        node.stop();
    }
}
