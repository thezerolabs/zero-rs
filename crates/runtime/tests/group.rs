//! Runtimes that run as the replicas of a replication group, in one
//! process, with links that hand each message straight to the node it is
//! for.

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    DirStorage, GroupConfig, Inbound, LinkConfig, Outcome, PeerLinks, ReplicaConfig, Runtime,
    RuntimeConfig, RuntimeError, TcpLinks,
};
use zr_core::{App, ApplyCtx, CodecError, DecideCtx, IdemKey, PartitionId, QueryCtx, RefusalCode};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// Timers for a group that notices a lost primary quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

enum Node {
    /// Not started yet: what is sent to it waits, up to a point.
    Waiting(VecDeque<Bytes>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

/// The network of a group in one process. A node can be cut off from the
/// others and joined again.
struct Net {
    nodes: Mutex<Vec<Node>>,
    cut: Mutex<Vec<bool>>,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| Node::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
        })
    }

    fn links(self: &Arc<Net>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
    }

    fn cut(&self, node: usize, cut: bool) {
        lock(&self.cut)[node] = cut;
    }
}

struct NetLinks {
    me: u16,
    net: Arc<Net>,
}

impl PeerLinks for NetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let node = &mut nodes[usize::from(self.me)];
            let Node::Waiting(waiting) = std::mem::replace(node, Node::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
        };
        for message in waiting {
            inbound.deliver(message);
        }
        Ok(())
    }

    fn send(&self, to: u16, message: Bytes) -> bool {
        {
            let cut = lock(&self.net.cut);
            if cut[usize::from(self.me)] || cut.get(usize::from(to)).is_none_or(|&c| c) {
                return false;
            }
        }
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(Node::Running(inbound)) => inbound.clone(),
                Some(Node::Waiting(waiting)) if waiting.len() < 4096 => {
                    waiting.push_back(message);
                    return true;
                }
                _ => return false,
            }
        };
        inbound.deliver(message);
        true
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = Node::Stopped;
    }
}

/// A disk in memory whose writes take no time, which outlives the runtimes
/// that use it.
fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// A node of one partition, unless `change` says otherwise.
fn start(
    disk: &SimDisk,
    group: GroupConfig,
    links: Arc<dyn PeerLinks>,
    change: impl FnOnce(&mut RuntimeConfig),
) -> Result<Runtime<Ledger>, RuntimeError> {
    Runtime::builder(Ledger)
        .partitions(1)
        .configure(change)
        .storage(DirStorage::new(disk.dir("node")))
        .group(group, links)
        .start()
}

/// A group of `n` nodes on a network of its own, each started new.
fn group(
    n: u16,
    tune: fn(&mut ReplicaConfig),
    change: fn(&mut RuntimeConfig),
) -> (Arc<Net>, Vec<Option<Runtime<Ledger>>>) {
    let net = Net::new(usize::from(n));
    let nodes = (0..n)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, n);
            cfg.new_group = true;
            cfg.tune = tune;
            Some(start(&disk(), cfg, net.links(me), change).unwrap())
        })
        .collect();
    (net, nodes)
}

/// Sends a request to the group as a client that follows refusals would:
/// to the node it was pointed at, or else to the next one, until one
/// answers it. Returns the node that did, and the outcome.
fn ask(
    nodes: &[Option<Runtime<Ledger>>],
    mut send: impl FnMut(&Runtime<Ledger>) -> Outcome<Ledger>,
) -> (usize, Outcome<Ledger>) {
    let deadline = Instant::now() + PATIENCE;
    let mut at = 0;
    loop {
        assert!(Instant::now() < deadline, "no node took the request");
        let Some(node) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let outcome = send(node);
        let Outcome::Refused(refusal) = &outcome else {
            return (at, outcome);
        };
        match refusal.code {
            RefusalCode::NotLeader => match refusal.leader {
                Some(leader)
                    if usize::from(leader) != at && nodes[usize::from(leader)].is_some() =>
                {
                    at = usize::from(leader);
                }
                _ => {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(2));
                }
            },
            RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                at = (at + 1) % nodes.len();
                std::thread::sleep(Duration::from_millis(2));
            }
            _ => panic!("unexpected refusal {refusal:?}"),
        }
    }
}

fn deposit(nodes: &[Option<Runtime<Ledger>>], key: &str, idem: u128, amount: u64) -> (usize, u64) {
    let (at, outcome) = ask(nodes, |node| {
        node.handle()
            .command_once(key, IdemKey(idem), Command::Deposit(amount))
            .wait()
    });
    match outcome {
        Outcome::Accepted {
            reply: Balance(balance),
            ..
        } => (at, balance),
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

fn balance(nodes: &[Option<Runtime<Ledger>>], key: &str) -> (usize, u64) {
    let (at, outcome) = ask(nodes, |node| {
        node.handle().query(key, Query::Balance).wait()
    });
    match outcome {
        Outcome::Answer {
            answer: Answer(balance),
            ..
        } => (at, balance),
        other => panic!("expected an answer, got {other:?}"),
    }
}

#[test]
fn a_group_of_three_keeps_what_it_acknowledged_when_its_primary_stops() {
    let (_net, mut nodes) = group(3, quick, |_| {});
    let mut primary = 0;
    for i in 1..=10u64 {
        let (at, now) = deposit(&nodes, "alice", u128::from(i), i);
        assert_eq!(now, i * (i + 1) / 2);
        primary = at;
    }
    assert_eq!(balance(&nodes, "alice"), (primary, 55));

    // A backup refuses, and names a primary other than itself.
    let backup = (primary + 1) % 3;
    let outcome = nodes[backup]
        .as_ref()
        .unwrap()
        .handle()
        .command("alice", Command::Deposit(1))
        .wait();
    match outcome {
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::NotLeader);
            assert_ne!(refusal.leader.map(usize::from), Some(backup));
        }
        other => panic!("a backup took a command: {other:?}"),
    }

    nodes[primary].take().unwrap().shutdown();
    let (next, now) = deposit(&nodes, "alice", 11, 5);
    assert_ne!(next, primary);
    assert_eq!(now, 60, "the new primary has every acknowledged deposit");
    // A deposit sent again with its key is not decided twice.
    assert_eq!(deposit(&nodes, "alice", 11, 5).1, 60);
    assert_eq!(balance(&nodes, "alice").1, 60);
}

#[test]
fn a_subscriber_of_a_primary_that_steps_down_is_told_its_subscription_ended() {
    let (net, nodes) = group(3, quick, |_| {});
    let (primary, _) = deposit(&nodes, "bob", 1, 1);
    let mut sub = nodes[primary].as_ref().unwrap().handle().subscribe("bob");
    match sub.recv_timeout(PATIENCE) {
        Ok(Some(Outcome::Subscribed { .. })) => {}
        other => panic!("expected the subscription to start, got {other:?}"),
    }
    deposit(&nodes, "bob", 2, 2);
    match sub.recv_timeout(PATIENCE) {
        Ok(Some(Outcome::Push { .. })) => {}
        other => panic!("expected the deposit's item, got {other:?}"),
    }

    // Cut off, the primary is replaced; joined again, it learns of it.
    net.cut(primary, true);
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(
            Instant::now() < deadline,
            "no other node became the primary"
        );
        let found = (0..3).filter(|&i| i != primary).find(|&i| {
            matches!(
                nodes[i]
                    .as_ref()
                    .unwrap()
                    .handle()
                    .command_once("bob", IdemKey(3), Command::Deposit(3))
                    .wait(),
                Outcome::Accepted { .. }
            )
        });
        if found.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    net.cut(primary, false);
    let ended = loop {
        match sub.recv_timeout(PATIENCE) {
            Ok(Some(Outcome::Push { .. })) => continue,
            Ok(Some(Outcome::Ended { refusal, .. })) => break refusal,
            other => panic!("expected the subscription to end, got {other:?}"),
        }
    };
    assert_eq!(ended.code, RefusalCode::NotLeader);
    assert!(sub.is_ended());
    assert_eq!(balance(&nodes, "bob").1, 6);
}

#[test]
fn a_replica_asleep_is_woken_by_its_disk_and_its_peers_and_never_waits_for_a_tick() {
    // Timers so long that a request that waited for one would show: the
    // replicas tick every few seconds and sleep up to half a minute.
    fn slow(c: &mut ReplicaConfig) {
        c.heartbeat = 10_000 * MS;
        c.election_timeout = 20_000 * MS;
        c.request_timeout = 10_000 * MS;
    }
    fn sleepy(cfg: &mut RuntimeConfig) {
        cfg.spin = 1;
        cfg.max_sleep = Duration::from_secs(30);
    }
    let began = Instant::now();
    let (_net, nodes) = group(3, slow, sleepy);
    // A new group chooses its first primary as its messages arrive, without
    // waiting for a timer.
    let mut primary = 0;
    for i in 1..=20u64 {
        let (at, now) = deposit(&nodes, "carol", u128::from(i), 1);
        assert_eq!(now, i);
        primary = at;
    }
    assert_eq!(balance(&nodes, "carol"), (primary, 20));
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "the group took {:?}: something waited for a tick",
        began.elapsed()
    );
    let handle = nodes[primary].as_ref().unwrap().handle();
    assert!(handle.sleeps(0).parked > 0, "the primary never slept");

    // Asleep for up to half a minute, every node ends at once when it is
    // shut down.
    let stopping = Instant::now();
    for node in nodes.into_iter().flatten() {
        node.shutdown();
    }
    assert!(
        stopping.elapsed() < Duration::from_secs(5),
        "the shutdown took {:?}: something waited for a sleep to end",
        stopping.elapsed()
    );
}

#[test]
fn a_group_of_one_keeps_what_it_acknowledged_across_a_restart() {
    let disk = disk();
    let net = Net::new(1);
    let mut cfg = GroupConfig::new(9, 0, 1);
    cfg.new_group = true;
    cfg.tune = quick;
    let node = start(&disk, cfg.clone(), net.links(0), |_| {}).unwrap();
    let nodes = vec![Some(node)];
    for i in 1..=5u64 {
        assert_eq!(deposit(&nodes, "dan", u128::from(i), 2).1, 2 * i);
    }
    for node in nodes {
        node.unwrap().shutdown();
    }

    // Started again, with `new_group` still set: the replica is formatted
    // already, so it starts from its disk.
    let net = Net::new(1);
    let node = start(&disk, cfg, net.links(0), |_| {}).unwrap();
    let nodes = vec![Some(node)];
    assert_eq!(balance(&nodes, "dan").1, 10);
    assert_eq!(deposit(&nodes, "dan", 6, 1).1, 11);
    // A deposit sent again with a key from before the restart gets the
    // answer it got then, and is not decided again.
    assert_eq!(deposit(&nodes, "dan", 3, 2).1, 6);
    assert_eq!(balance(&nodes, "dan").1, 11);
}

#[test]
fn a_node_whose_superblock_is_gone_is_never_formatted_as_a_new_group() {
    let disk = disk();
    let mut cfg = GroupConfig::new(7, 0, 1);
    cfg.new_group = true;
    cfg.tune = quick;
    let net = Net::new(1);
    let nodes = vec![Some(
        start(&disk, cfg.clone(), net.links(0), |_| {}).unwrap(),
    )];
    assert_eq!(deposit(&nodes, "fay", 1, 4).1, 4);
    for node in nodes {
        node.unwrap().shutdown();
    }

    // The superblock is lost, the batches are not: formatting would forget
    // the views the replica voted in, so the start is refused, and the
    // node has to recover from the others.
    let meta = disk
        .dir("node")
        .subdir("p0000")
        .and_then(|p| p.subdir("replica"))
        .and_then(|r| r.subdir("meta"))
        .unwrap();
    meta.remove(zr_wal::SUPERBLOCK_NAME).unwrap();
    let net = Net::new(1);
    match start(&disk, cfg, net.links(0), |_| {}) {
        Err(RuntimeError::Config(why)) => assert!(why.contains("holds data"), "{why}"),
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a replica that lost its superblock was formatted afresh"),
    }
}

#[test]
fn a_group_is_refused_without_hooks_to_clone_with_a_blob_store_or_with_a_settings_mistake() {
    let net = Net::new(3);
    let started = Runtime::builder(Ledger)
        .memory()
        .group(GroupConfig::new(7, 0, 3), net.links(0))
        .hooks(|_| ())
        .start();
    assert!(matches!(started, Err(RuntimeError::Config(_))));

    let mut even = GroupConfig::new(7, 0, 2);
    even.new_group = true;
    let started = start(&disk(), even, net.links(0), |_| {});
    assert!(matches!(started, Err(RuntimeError::Config(_))));

    let started = start(&disk(), GroupConfig::new(0, 0, 3), net.links(0), |_| {});
    assert!(matches!(started, Err(RuntimeError::Config(_))));

    // A blob's body would live on one node only.
    let started = Runtime::builder(Ledger)
        .memory()
        .blobs(zr_blob::MemBlobStore::new())
        .group(GroupConfig::new(7, 0, 3), net.links(0))
        .start();
    match started {
        Err(RuntimeError::Config(why)) => assert!(why.contains("blob"), "{why}"),
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a replica took a blob store"),
    }
}

#[test]
fn a_group_of_three_over_tcp_on_one_machine_decides_for_every_partition() {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut links = Vec::new();
    let nodes: Vec<Option<Runtime<Ledger>>> = listeners
        .into_iter()
        .enumerate()
        .map(|(me, listener)| {
            let me = me as u16;
            let tcp = Arc::new(
                TcpLinks::new(me, listener, peers.clone(), LinkConfig::default()).unwrap(),
            );
            links.push(tcp.clone());
            let mut cfg = GroupConfig::new(11, me, 3);
            cfg.new_group = true;
            cfg.tune = quick;
            Some(start(&disk(), cfg, tcp, |c| c.partitions = 4).unwrap())
        })
        .collect();
    let keys = ["erin", "frank", "gina", "hal", "ida", "jon"];
    let mut sums = [0u64; 6];
    for i in 0..60u64 {
        let at = (i % 6) as usize;
        sums[at] += i;
        assert_eq!(deposit(&nodes, keys[at], u128::from(i) + 1, i).1, sums[at]);
    }
    for (key, sum) in keys.iter().zip(sums) {
        assert_eq!(balance(&nodes, key).1, sum);
    }
    drop(nodes);
    for tcp in links {
        let stats = tcp.stats();
        assert!(stats.sent > 0 && stats.received > 0, "{stats:?}");
    }
}

/// An application that panics when it is asked to decide thirteen.
struct Fragile;

impl App for Fragile {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        state: &u64,
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, ()> {
        assert!(*command != 13, "thirteen is unlucky");
        facts.push(*command);
        Ok(state + command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        *state += fact;
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn encode_fact(&self, fact: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(&self, bytes: &[u8]) -> Result<u64, CodecError> {
        bytes
            .try_into()
            .map(u64::from_le_bytes)
            .map_err(|_| CodecError::new("not eight bytes"))
    }

    fn encode_reply(&self, reply: &u64, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(&self, bytes: &[u8]) -> Result<u64, CodecError> {
        self.decode_fact(bytes)
    }
}

/// Sends `command` for the key `k` with the idempotency key `idem` to each
/// node but `skip` in turn until one accepts it. Returns that node and its
/// reply.
fn accepted_by(
    nodes: &[Runtime<Fragile>],
    skip: Option<usize>,
    idem: u128,
    command: u64,
) -> (usize, u64) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "no node took {command}");
        for (at, node) in nodes.iter().enumerate() {
            if Some(at) == skip {
                continue;
            }
            let outcome = node
                .handle()
                .command_once("k", IdemKey(idem), command)
                .wait();
            if let Outcome::Accepted { reply, .. } = outcome {
                return (at, reply);
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_replica_whose_application_panics_leaves_its_group_which_goes_on_without_it() {
    let net = Net::new(3);
    let nodes: Vec<Runtime<Fragile>> = (0..3)
        .map(|me| {
            let mut cfg = GroupConfig::new(7, me, 3);
            cfg.new_group = true;
            cfg.tune = quick;
            Runtime::builder(Fragile)
                .partitions(1)
                .storage(DirStorage::new(disk().dir("node")))
                .group(cfg, net.links(me))
                .start()
                .unwrap()
        })
        .collect();
    let (primary, reply) = accepted_by(&nodes, None, 1, 5);
    assert_eq!(reply, 5);

    // The request that hit the panic still gets its answer, and the
    // replica takes no further part.
    let handle = nodes[primary].handle();
    match handle.command("k", 13).wait() {
        Outcome::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Internal),
        other => panic!("expected the panic to be reported, got {other:?}"),
    }
    match handle.command("k", 1).wait() {
        Outcome::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Stopped);
            assert!(
                refusal.detail.contains("thirteen is unlucky"),
                "{}",
                refusal.detail
            );
        }
        other => panic!("a replica that left decided {other:?}"),
    }
    assert_eq!(nodes[primary].health().stopped.len(), 1);

    // The other two choose a primary between them, which has what the
    // group committed before.
    let (next, reply) = accepted_by(&nodes, Some(primary), 2, 2);
    assert_ne!(next, primary);
    assert_eq!(reply, 7);
    for node in nodes {
        node.shutdown();
    }
}
