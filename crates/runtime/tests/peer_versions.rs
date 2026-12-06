//! Replicas whose builds speak different versions of the peer protocol, the
//! messages replicas send each other, over real links on one machine: what
//! a group upgraded one node at a time goes through.
//!
//! The newest release speaks one version. These tests run in a process
//! that also knows the one after it, made up for them and known only once
//! a test asks for it as it runs ([`Versions::rehearse`]), in which a
//! replica's acknowledgement of a prepared batch is longer than in the
//! newest: a pair that spoke the wrong version could not read each other's
//! acknowledgements. A node not yet upgraded speaks the newest version a
//! release speaks; an upgraded one the made-up one too.

use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, Inbound, LinkConfig, LinkRefusal, LinkRefused, Outcome,
    PeerLinks, ReplicaConfig, Runtime, TcpLinks,
};
use zr_cluster::{Body, Message, Versions};
use zr_core::{IdemKey, RefusalCode, RoutingSeed};
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const MS: u64 = 1_000_000;

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// The cluster of every group here.
const CLUSTER: u64 = 11;

/// Timers for a group that notices a lost primary quickly.
fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn versions(lowest: u16, highest: u16) -> Versions {
    Versions::new(lowest, highest).unwrap()
}

/// The newest version a release speaks, which a node not yet upgraded
/// speaks here.
fn old() -> u16 {
    Versions::RELEASED.highest()
}

/// The version after [`old`], made up for these tests, which an upgraded
/// node speaks here too. This process knows it from the first call on.
fn new() -> u16 {
    Versions::rehearse()
}

/// A disk in memory whose writes take no time.
fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// A new group of as many nodes as `ranges` over plain links on the
/// loopback interface, node `i` speaking the versions `ranges[i]`, each
/// running two partitions. Returns the nodes and their links.
fn group(ranges: &[Versions]) -> (Vec<Option<Runtime<Ledger>>>, Vec<Arc<TcpLinks>>) {
    let n = ranges.len();
    let listeners: Vec<TcpListener> = (0..n)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut links = Vec::new();
    let nodes = listeners
        .into_iter()
        .zip(ranges)
        .enumerate()
        .map(|(me, (listener, &range))| {
            let me = me as u16;
            let cfg = LinkConfig {
                versions: range,
                cluster_id: CLUSTER,
                ..LinkConfig::default()
            };
            let tcp = Arc::new(TcpLinks::new(me, listener, peers.clone(), cfg).unwrap());
            links.push(tcp.clone());
            let mut group = GroupConfig::new(CLUSTER, me, n as u16, RoutingSeed::NONE);
            group.new_group = true;
            group.tune = quick;
            let node = Runtime::builder(Ledger)
                .partitions(2)
                .storage(DirStorage::new(disk().dir("node")))
                .group(group, tcp)
                .start()
                .unwrap();
            Some(node)
        })
        .collect();
    (nodes, links)
}

/// Sends a request to the group as a client that follows refusals would,
/// until a node answers it.
fn ask(
    nodes: &[Option<Runtime<Ledger>>],
    mut send: impl FnMut(&Runtime<Ledger>) -> Outcome<Ledger>,
) -> Outcome<Ledger> {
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
            return outcome;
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

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn deposit(nodes: &[Option<Runtime<Ledger>>], key: &str, idem: u128, amount: u64) -> u64 {
    let outcome = ask(nodes, |node| {
        answered(
            node.handle()
                .command_once(key, IdemKey(idem), Command::Deposit(amount)),
        )
    });
    match outcome {
        Outcome::Accepted {
            reply: Balance(balance),
            ..
        } => balance,
        other => panic!("expected the deposit to be accepted, got {other:?}"),
    }
}

fn balance(nodes: &[Option<Runtime<Ledger>>], key: &str) -> u64 {
    match ask(nodes, |node| {
        answered(node.handle().query(key, Query::Balance))
    }) {
        Outcome::Answer {
            answer: Answer(balance),
            ..
        } => balance,
        other => panic!("expected an answer, got {other:?}"),
    }
}

/// The version node `of`'s links speak to each peer, `0` for itself.
fn spoken(links: &TcpLinks, of: usize, n: usize) -> Vec<u16> {
    let mut all = vec![0u16; n];
    links.versions(&mut all);
    all[of] = 0;
    all
}

/// Waits until `what` holds, for at most [`PATIENCE`].
#[track_caller]
fn wait_for(what: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !what() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn replicas_whose_versions_overlap_commit_with_each_pair_at_the_highest_version_it_shares() {
    // Node 0 has not been upgraded; nodes 1 and 2 have, and still speak
    // the version node 0 speaks.
    let (old, new) = (old(), new());
    let (mut nodes, links) = group(&[versions(old, old), versions(old, new), versions(old, new)]);
    let mut sum = 0;
    for i in 1..=20u64 {
        sum += i;
        assert_eq!(deposit(&nodes, "alice", u128::from(i), i), sum);
    }
    // Each pair speaks the highest version both know: node 0 speaks the
    // old one to both, nodes 1 and 2 the new one to each other.
    wait_for(|| spoken(&links[0], 0, 3) == [0, old, old]);
    wait_for(|| spoken(&links[1], 1, 3) == [old, 0, new]);
    wait_for(|| spoken(&links[2], 2, 3) == [old, new, 0]);

    // With node 0 stopped, nodes 1 and 2 are the only quorum there is, and
    // they speak the new version to each other.
    nodes[0].take().unwrap().shutdown();
    for i in 21..=40u64 {
        sum += i;
        assert_eq!(deposit(&nodes, "alice", u128::from(i), i), sum);
    }
    assert_eq!(balance(&nodes, "alice"), sum);

    // No message went unread, and no link was refused.
    for node in nodes.iter().flatten() {
        let health = node.health();
        assert_eq!(
            (health.unreadable_messages, health.unknown_messages),
            (0, 0),
            "{:?}",
            health.last_dropped
        );
    }
    drop(nodes);
    for tcp in &links {
        let stats = tcp.stats();
        assert_eq!(stats.versions_refused, 0, "{stats:?}");
        assert!(stats.sent > 0 && stats.received > 0, "{stats:?}");
    }
}

/// What each link here may hold for its peer.
const QUEUE: usize = 64;

/// Node `me` of a group whose nodes listen at `peers`, over plain links
/// at `listener` speaking `range`, on `disk`, running two partitions; a
/// node of a new group if `new_group`, else one started again. Returns the
/// node and its links.
fn started(
    me: u16,
    listener: TcpListener,
    peers: &[SocketAddr],
    range: Versions,
    disk: &SimDisk,
    new_group: bool,
) -> (Runtime<Ledger>, Arc<TcpLinks>) {
    let cfg = LinkConfig {
        versions: range,
        cluster_id: CLUSTER,
        queue: QUEUE,
        ..LinkConfig::default()
    };
    let tcp = Arc::new(TcpLinks::new(me, listener, peers.to_vec(), cfg).unwrap());
    let mut group = GroupConfig::new(CLUSTER, me, peers.len() as u16, RoutingSeed::NONE);
    group.new_group = new_group;
    group.tune = quick;
    let node = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::new(disk.dir("node")))
        .group(group, tcp.clone())
        .start()
        .unwrap();
    (node, tcp)
}

/// Binds `at` again once the node that listened there has let it go.
fn bind_again(at: SocketAddr) -> TcpListener {
    let deadline = Instant::now() + PATIENCE;
    loop {
        match TcpListener::bind(at) {
            Ok(listener) => return listener,
            Err(e) => {
                assert!(Instant::now() < deadline, "{at}: {e}");
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[test]
fn links_speak_their_highest_version_until_a_hello_says_otherwise_and_a_peer_started_again_with_another_range_costs_a_bounded_few()
 {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let disks: Vec<SimDisk> = (0..3).map(|_| disk()).collect();
    let (old, new) = (old(), new());
    let (mut nodes, mut links) = (Vec::new(), Vec::new());
    for (me, listener) in listeners.into_iter().enumerate() {
        let (node, tcp) = started(
            me as u16,
            listener,
            &peers,
            versions(old, new),
            &disks[me],
            true,
        );
        nodes.push(Some(node));
        links.push(tcp);
    }
    let (mut sum, mut next) = (0, 1u64);
    let mut more = |nodes: &[Option<Runtime<Ledger>>], sum: &mut u64| {
        for _ in 0..10 {
            *sum += next;
            assert_eq!(deposit(nodes, "alice", u128::from(next), next), *sum);
            next += 1;
        }
    };
    more(&nodes, &mut sum);
    more(&nodes, &mut sum);
    // Every node speaks the old and the new version, so every link comes
    // to speak the new one; a node that encodes at it before a link's
    // first hello loses nothing.
    for tcp in &links {
        let stats = tcp.stats();
        assert_eq!(stats.stale, 0, "{stats:?}");
    }
    for (i, tcp) in links.iter().enumerate() {
        wait_for(|| spoken(tcp, i, 3).iter().all(|&v| v == 0 || v == new));
    }

    // Node 2 is started again on its disk and at its address, first with
    // only the old version, then with both again.
    for range in [versions(old, old), versions(old, new)] {
        nodes[2].take().unwrap().shutdown();
        links[2].stop();
        let before: Vec<u64> = links.iter().map(|l| l.stats().stale).collect();
        let (node, tcp) = started(2, bind_again(peers[2]), &peers, range, &disks[2], false);
        nodes[2] = Some(node);
        links[2] = tcp;
        more(&nodes, &mut sum);
        // A link to it is set up again at the version both now share.
        let to = range.highest();
        wait_for(|| (0..2).any(|i| spoken(&links[i], i, 3)[2] == to));
        more(&nodes, &mut sum);
        // What a link to it drops as stale is what sat in its queue when
        // it was set up again, and what the two partitions encoded for it
        // in the round each was in: a round here sends a peer a few.
        for (tcp, before) in links.iter().zip(&before).take(2) {
            let stats = tcp.stats();
            assert!(
                stats.stale - before <= (QUEUE + 2 * 32) as u64,
                "{range}: {stats:?}"
            );
        }
        // Node 2's own links speak its highest version from the start, as
        // its peers do.
        let stats = links[2].stats();
        assert_eq!(stats.stale, 0, "{range}: {stats:?}");
    }
    assert_eq!(balance(&nodes, "alice"), sum);
    for node in nodes.iter().flatten() {
        let health = node.health();
        assert_eq!(
            (health.unreadable_messages, health.unknown_messages),
            (0, 0),
            "{:?}",
            health.last_dropped
        );
    }
}

/// Where a node's links hand what arrives, with the version of the link
/// each message came over.
#[derive(Default)]
struct Collect(Mutex<Vec<(u16, Bytes)>>);

impl Collect {
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl Inbound for Collect {
    fn deliver(&self, version: u16, message: Bytes) {
        self.0.lock().unwrap().push((version, message));
    }
}

/// A message of the cluster from replica `from`, which `view` tells apart
/// from the others, at `version`.
fn message(from: u16, view: u64, version: u16) -> Bytes {
    let mut out = Vec::new();
    Message::new(CLUSTER, 0, from, view, Body::StartViewChange)
        .encode_at(version, &mut out)
        .unwrap();
    Bytes::from(out)
}

/// Plain links for the two nodes of a group of two on the loopback
/// interface, node 0 speaking the versions `a` and node 1 `b`, started,
/// and what each hands on.
fn pair(a: Versions, b: Versions) -> (TcpLinks, Arc<Collect>, TcpLinks, Arc<Collect>) {
    let listeners: Vec<TcpListener> = (0..2)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut listeners = listeners.into_iter();
    let links = |me: u16, versions: Versions, listener: TcpListener| {
        let cfg = LinkConfig {
            versions,
            cluster_id: CLUSTER,
            ..LinkConfig::default()
        };
        TcpLinks::new(me, listener, peers.clone(), cfg).unwrap()
    };
    let la = links(0, a, listeners.next().unwrap());
    let lb = links(1, b, listeners.next().unwrap());
    let (ca, cb) = (Arc::new(Collect::default()), Arc::new(Collect::default()));
    la.start(ca.clone()).unwrap();
    lb.start(cb.clone()).unwrap();
    (la, ca, lb, cb)
}

/// The refusal of `links` by `peer` at the end that `dialled` says, if
/// the links recorded one.
fn refusal(links: &TcpLinks, peer: u16, dialled: bool) -> Option<LinkRefused> {
    links
        .refusals()
        .into_iter()
        .find(|r| r.peer == Some(peer) && r.dialled == dialled)
}

#[test]
fn two_nodes_that_share_no_version_refuse_the_link_at_both_ends_and_say_why() {
    // Node 1 speaks only a version that node 0 does not know.
    let (old, new) = (old(), new());
    let (la, ca, lb, cb) = pair(versions(old, old), versions(new, new));
    // Each sends to the other until both ends of both links have refused.
    let deadline = Instant::now() + PATIENCE;
    let mut view = 0;
    while [(&la, 1), (&lb, 0)]
        .iter()
        .any(|&(links, peer)| (0..2).any(|end| refusal(links, peer, end == 0).is_none()))
    {
        assert!(Instant::now() < deadline, "the links were not refused");
        view += 1;
        la.send(1, old, message(0, view, old));
        lb.send(0, new, message(1, view, new));
        std::thread::sleep(Duration::from_millis(20));
    }
    la.stop();
    lb.stop();
    // Nothing went over: no connection was set up.
    assert_eq!((ca.count(), cb.count()), (0, 0));
    let (a, b) = (la.stats(), lb.stats());
    assert_eq!((a.connects, b.connects), (0, 0), "{a:?} {b:?}");
    assert!(a.failed > 0 && a.refused > 0, "{a:?}");
    assert!(b.failed > 0 && b.refused > 0, "{b:?}");

    // Each end names why, with both ranges: the dialler from the hello the
    // other answered with, the acceptor from the one it was sent.
    let ours = versions(old, old);
    let theirs = versions(new, new);
    for (links, peer, ours, theirs) in [(&la, 1, ours, theirs), (&lb, 0, theirs, ours)] {
        for dialled in [true, false] {
            let r = refusal(links, peer, dialled).unwrap();
            assert_eq!(
                r.why,
                LinkRefusal::NoSharedVersion { ours, theirs },
                "{r:?}"
            );
            assert!(r.times >= 1, "{r:?}");
            let text = r.why.to_string();
            assert!(text.contains("no version"), "{text}");
        }
    }
    // Every refusal is counted, and a refusal that comes again is counted
    // on its entry rather than taking another: each node keeps two, one
    // for each end of its link. A node that stops while the other's hello
    // is on its way leaves that hello without an answer, which the other
    // records too, as such.
    for links in [&la, &lb] {
        let (refusals, unanswered): (Vec<LinkRefused>, Vec<LinkRefused>) = links
            .refusals()
            .into_iter()
            .partition(|r| matches!(r.why, LinkRefusal::NoSharedVersion { .. }));
        assert!(
            unanswered
                .iter()
                .all(|r| r.dialled && matches!(r.why, LinkRefusal::NoAnswer(_))),
            "{unanswered:?}"
        );
        assert_eq!(refusals.len(), 2, "{refusals:?}");
        let times: u64 = refusals.iter().map(|r| r.times).sum();
        assert_eq!(links.stats().versions_refused, times, "{refusals:?}");
    }
}
