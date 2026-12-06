//! The cluster a node's links say in their hello: the group's, whatever the
//! links' own settings leave out, and never another.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use zero_rs_runtime::{DirStorage, GroupConfig, LinkConfig, Runtime, TcpLinks};
use zr_core::RoutingSeed;
use zr_io::{Faults, SimClock, SimDisk};
use zr_testkit::ledger::Ledger;

/// The cluster of the groups here.
const CLUSTER: u64 = 7;

/// A disk in memory whose writes take no time.
fn disk() -> SimDisk {
    let disk = SimDisk::new(1, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// Node 0 of a new group of three of cluster [`CLUSTER`], over plain
/// links on the loopback interface made with `cfg`, as its builder starts
/// it. Returns what the start gave and the addresses of the three, whose
/// listeners the others' are kept bound with.
fn start(
    cfg: LinkConfig,
) -> (
    Result<Runtime<Ledger>, zero_rs_runtime::RuntimeError>,
    Vec<SocketAddr>,
    Vec<TcpListener>,
) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut listeners = listeners.into_iter();
    let links = Arc::new(TcpLinks::new(0, listeners.next().unwrap(), peers.clone(), cfg).unwrap());
    let mut group = GroupConfig::new(CLUSTER, 0, 3, RoutingSeed::NONE);
    group.new_group = true;
    let node = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk().dir("node")))
        .group(group, links)
        .start();
    (node, peers, listeners.collect())
}

/// The hello of replica 1 of cluster `cluster_id`, meant for replica 0,
/// that speaks the versions a node speaks unless told otherwise: a frame of
/// the node, as bit 31 of its length says, of kind 1 and of the first
/// version of that kind, with the CRC-32C of what follows it, then the
/// cluster, the node, the node it is meant for, and the lowest and highest
/// versions.
fn hello(cluster_id: u64) -> Vec<u8> {
    let versions = zr_cluster::Versions::RELEASED;
    let mut rest = cluster_id.to_le_bytes().to_vec();
    rest.extend_from_slice(&1u16.to_le_bytes());
    rest.extend_from_slice(&0u16.to_le_bytes());
    rest.extend_from_slice(&versions.lowest().to_le_bytes());
    rest.extend_from_slice(&versions.highest().to_le_bytes());
    rest.extend_from_slice(&[2, 12]);
    rest.extend_from_slice(&1u32.to_le_bytes());
    rest.extend_from_slice(&RoutingSeed::NONE.fingerprint().to_le_bytes());
    let len = (2 + 4 + rest.len()) as u32 | 1 << 31;
    let mut out = len.to_le_bytes().to_vec();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&zr_base::crc32c(&rest).to_le_bytes());
    out.extend_from_slice(&rest);
    out
}

/// The cluster the hello that `at` answers `opening` with says.
fn answered_cluster(at: SocketAddr, opening: &[u8]) -> u64 {
    let mut raw = TcpStream::connect(at).unwrap();
    raw.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    raw.write_all(opening).unwrap();
    let mut head = [0u8; 4];
    raw.read_exact(&mut head).unwrap();
    let len = (u32::from_le_bytes(head) & !(1 << 31)) as usize;
    let mut frame = vec![0u8; len];
    raw.read_exact(&mut frame).unwrap();
    // The kind, the version of the kind and the CRC, then the cluster.
    u64::from_le_bytes(frame[6..14].try_into().unwrap())
}

#[test]
fn links_that_name_no_cluster_say_the_groups_in_their_hello() {
    let (node, peers, _held) = start(LinkConfig::default());
    let node = node.unwrap();
    assert_eq!(answered_cluster(peers[0], &hello(CLUSTER)), CLUSTER);
    node.shutdown();
}

#[test]
fn links_that_name_the_groups_cluster_are_taken_and_links_that_name_another_are_refused_at_start() {
    let (node, peers, _held) = start(LinkConfig {
        cluster_id: CLUSTER,
        ..LinkConfig::default()
    });
    let node = node.unwrap();
    assert_eq!(answered_cluster(peers[0], &hello(CLUSTER)), CLUSTER);
    node.shutdown();

    let (node, _, _held) = start(LinkConfig {
        cluster_id: CLUSTER + 2,
        ..LinkConfig::default()
    });
    let Err(e) = node else {
        panic!("a node whose links say another cluster than its group's started");
    };
    let text = e.to_string();
    assert!(text.contains("cluster"), "{text}");
    assert!(text.contains(&CLUSTER.to_string()), "{text}");
    assert!(text.contains(&(CLUSTER + 2).to_string()), "{text}");
}
