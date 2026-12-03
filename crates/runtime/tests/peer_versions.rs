//! Replicas whose builds speak different versions of the peer protocol, the
//! messages replicas send each other, over real links on one machine: what
//! a group upgraded one node at a time goes through.
//!
//! The released builds speak one version. These tests run in a build with
//! the `upgrade-rehearsal` feature, which knows a second one, made up for
//! them, in which a replica's acknowledgement of a prepared batch is longer
//! than in the first: a pair that spoke the wrong version could not read
//! each other's acknowledgements.

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_runtime::{
    Call, DirStorage, GroupConfig, LinkConfig, Outcome, PeerLinks, ReplicaConfig, Runtime, TcpLinks,
};
use zr_cluster::Versions;
use zr_core::{IdemKey, RefusalCode};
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
            let mut group = GroupConfig::new(CLUSTER, me, n as u16);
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
    let (mut nodes, links) = group(&[versions(1, 1), versions(1, 2), versions(1, 2)]);
    let mut sum = 0;
    for i in 1..=20u64 {
        sum += i;
        assert_eq!(deposit(&nodes, "alice", u128::from(i), i), sum);
    }
    // Each pair speaks the highest version both know: node 0 speaks the
    // first to both, nodes 1 and 2 the second to each other.
    wait_for(|| spoken(&links[0], 0, 3) == [0, 1, 1]);
    wait_for(|| spoken(&links[1], 1, 3) == [1, 0, 2]);
    wait_for(|| spoken(&links[2], 2, 3) == [1, 2, 0]);

    // With node 0 stopped, nodes 1 and 2 are the only quorum there is, and
    // they speak the second version to each other.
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
