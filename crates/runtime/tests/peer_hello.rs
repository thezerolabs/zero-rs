//! The hello that begins each connection between replicas: how the node
//! that dialled places keys, which the node it dialled holds it to.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{Inbound, KeyPlacement, LinkConfig, LinkRefusal, PeerLinks, TcpLinks};
use zr_cluster::{Body, Message, Versions};
use zr_core::{PartitionRule, RoutingSeed};

/// The version of the peer protocol the links here speak.
const AT: u16 = Versions::RELEASED.highest();

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// How long a test waits to see a connection closed: long past the two
/// seconds a setup may take, short of [`PATIENCE`].
const CLOSE_WITHIN: Duration = Duration::from_secs(10);

const SEED: RoutingSeed = RoutingSeed::from_bytes([7; 16]);
const OTHER: RoutingSeed = RoutingSeed::from_bytes([9; 16]);

/// A node's side of its links: how it places keys, what arrives, and the
/// peers it is told it refused.
struct Node {
    placement: KeyPlacement,
    got: Mutex<Vec<Bytes>>,
    refused: Mutex<Vec<String>>,
}

impl Node {
    fn new(placement: KeyPlacement) -> Arc<Node> {
        Arc::new(Node {
            placement,
            got: Mutex::new(Vec::new()),
            refused: Mutex::new(Vec::new()),
        })
    }

    fn got(&self) -> MutexGuard<'_, Vec<Bytes>> {
        self.got.lock().unwrap()
    }

    fn refused(&self) -> MutexGuard<'_, Vec<String>> {
        self.refused.lock().unwrap()
    }
}

impl Inbound for Node {
    fn deliver(&self, version: u16, message: Bytes) {
        assert_eq!(version, AT);
        self.got().push(message);
    }

    fn placement(&self) -> KeyPlacement {
        self.placement
    }

    fn peer_refused(&self, why: String) {
        self.refused().push(why);
    }
}

/// Replicas 0 and 1 of a group of two on the loopback interface, over plain
/// links, started for nodes that place keys as `a` and `b` say.
fn pair(a: KeyPlacement, b: KeyPlacement) -> (TcpLinks, Arc<Node>, TcpLinks, Arc<Node>) {
    let listeners: Vec<TcpListener> = (0..2)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut listeners = listeners.into_iter();
    let cfg = LinkConfig::default();
    let la = TcpLinks::new(0, listeners.next().unwrap(), peers.clone(), cfg).unwrap();
    let lb = TcpLinks::new(1, listeners.next().unwrap(), peers, cfg).unwrap();
    let (na, nb) = (Node::new(a), Node::new(b));
    la.start(na.clone()).unwrap();
    lb.start(nb.clone()).unwrap();
    (la, na, lb, nb)
}

#[track_caller]
fn wait_for(what: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !what() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Checks that the node closes `conn` within [`CLOSE_WITHIN`]: a read
/// finds the end of the stream, or the connection reset, and not a read
/// that only timed out.
#[track_caller]
fn closed(conn: &mut TcpStream) {
    conn.set_read_timeout(Some(CLOSE_WITHIN)).unwrap();
    match conn.read(&mut [0u8; 1]) {
        Ok(0) => {}
        Err(e)
            if !matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) => {}
        other => panic!("the node did not close the connection: {other:?}"),
    }
}

/// A message on the wire: its length, four bytes little-endian, then it.
fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = (message.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(message);
    out
}

/// A cluster message from replica `from`, carrying its sender at bytes 13..15.
fn msg(from: u16, view: u64) -> Bytes {
    let mut out = Vec::new();
    Message::new(0, 0, from, view, Body::StartViewChange)
        .encode_at(AT, &mut out)
        .unwrap();
    Bytes::from(out)
}

/// The hello of replica `from` meant for replica `to` that places keys as
/// `placement` says, as a node-level frame of kind 1 and kind version
/// `version` (40 bytes: 4-byte length with bit 31 set, kind, version,
/// CRC-32C, fixed part, and field 2 carrying the 12-byte key placement).
fn hello(from: u16, to: u16, placement: KeyPlacement, version: u8) -> Vec<u8> {
    hello_with_keep_alive(from, to, placement, version, None)
}

/// The same hello, optionally carrying field 3 (the dialler's keep-alive
/// period in milliseconds, 10 bytes: `[3, 8]` + `u64` LE) and field 4 (when
/// `placement.rule != PartitionRule::WholeKey`).
fn hello_with_keep_alive(
    from: u16,
    to: u16,
    placement: KeyPlacement,
    version: u8,
    keep_alive_ms: Option<u64>,
) -> Vec<u8> {
    hello_with_extra(from, to, placement, version, keep_alive_ms, &[])
}

/// Builds a hello frame with optional field 3, field 4 (when `placement.rule`
/// is not `WholeKey`), and raw trailing TLV bytes in `extra`.
fn hello_with_extra(
    from: u16,
    to: u16,
    placement: KeyPlacement,
    version: u8,
    keep_alive_ms: Option<u64>,
    extra: &[u8],
) -> Vec<u8> {
    let versions = Versions::RELEASED;
    let mut rest = 0u64.to_le_bytes().to_vec();
    rest.extend_from_slice(&from.to_le_bytes());
    rest.extend_from_slice(&to.to_le_bytes());
    rest.extend_from_slice(&versions.lowest().to_le_bytes());
    rest.extend_from_slice(&versions.highest().to_le_bytes());
    rest.extend_from_slice(&[2, 12]);
    rest.extend_from_slice(&placement.partitions.to_le_bytes());
    rest.extend_from_slice(&placement.fingerprint.to_le_bytes());
    if let Some(ms) = keep_alive_ms {
        rest.extend_from_slice(&[3, 8]);
        rest.extend_from_slice(&ms.to_le_bytes());
    }
    if placement.rule != PartitionRule::WholeKey {
        let (raw, len) = placement.rule.to_wire_bytes().unwrap();
        rest.extend_from_slice(&[4, len as u8]);
        rest.extend_from_slice(&raw[..len]);
    }
    rest.extend_from_slice(extra);
    let len = (2 + 4 + rest.len()) as u32 | 1 << 31;
    let mut out = len.to_le_bytes().to_vec();
    out.extend_from_slice(&[1, version]);
    out.extend_from_slice(&zr_base::crc32c(&rest).to_le_bytes());
    out.extend_from_slice(&rest);
    out
}

/// What a test names a seed by: the hex of its fingerprint.
fn hex(seed: RoutingSeed) -> String {
    format!("{:016x}", seed.fingerprint())
}

/// The most dials one node makes to a peer that refuses each in a second
/// and a half: a refused setup is a failed one, and the pause before the
/// next doubles from 10 ms, so the eighth comes after 1.27 s.
const MOST_DIALS: u64 = 10;

/// Sends from each node to the other for a second and a half, long enough
/// for each to dial the other a few times, and checks that nothing arrived,
/// that no connection was made, and that neither dialled more often than a
/// pause that doubles allows; then waits until each has refused the
/// other's connection and been told why, and returns what each was told
/// first.
#[track_caller]
fn refused_both_ways(a: KeyPlacement, b: KeyPlacement) -> (String, String) {
    let (la, na, lb, nb) = pair(a, b);
    let until = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < until {
        la.send(1, AT, msg(0, 1));
        lb.send(0, AT, msg(1, 1));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(na.got().len(), 0, "replica 0 took a message");
    assert_eq!(nb.got().len(), 0, "replica 1 took a message");
    for links in [&la, &lb] {
        let stats = links.stats();
        assert_eq!((stats.connects, stats.sent), (0, 0), "{stats:?}");
        assert!(stats.failed <= MOST_DIALS, "{stats:?}");
    }
    wait_for(|| {
        !na.refused().is_empty()
            && !nb.refused().is_empty()
            && la.stats().misplaced > 0
            && lb.stats().misplaced > 0
    });
    for links in [&la, &lb] {
        let stats = links.stats();
        assert!(stats.refused >= stats.misplaced, "{stats:?}");
        assert_eq!(stats.received, 0, "{stats:?}");
    }
    la.stop();
    lb.stop();
    (na.refused()[0].clone(), nb.refused()[0].clone())
}

#[test]
fn links_whose_nodes_place_keys_with_other_seeds_carry_nothing_and_say_which() {
    let (to_a, to_b) = refused_both_ways(KeyPlacement::new(4, SEED), KeyPlacement::new(4, OTHER));
    for why in [&to_a, &to_b] {
        assert!(why.contains(&hex(SEED)), "{why}");
        assert!(why.contains(&hex(OTHER)), "{why}");
        assert!(why.contains("127.0.0.1"), "{why}");
    }
    // A node that places keys with no seed, as a group made before seeds
    // does, is named as such.
    let (to_a, to_b) = refused_both_ways(
        KeyPlacement::new(4, SEED),
        KeyPlacement::new(4, RoutingSeed::NONE),
    );
    for why in [&to_a, &to_b] {
        assert!(why.contains(&hex(SEED)), "{why}");
        assert!(why.contains("no routing seed"), "{why}");
    }
}

#[test]
fn links_whose_nodes_have_other_numbers_of_partitions_carry_nothing_and_say_which() {
    let (to_a, to_b) = refused_both_ways(KeyPlacement::new(4, SEED), KeyPlacement::new(8, SEED));
    for why in [&to_a, &to_b] {
        assert!(why.contains("4 partitions"), "{why}");
        assert!(why.contains("8 partitions"), "{why}");
    }
}

#[test]
fn a_connection_begins_with_a_hello_with_key_placement_and_one_without_it_is_refused() {
    let placed = KeyPlacement::new(4, SEED);
    let (la, _na, lb, nb) = pair(placed, placed);
    let ours = hello(0, 1, placed, 1);
    let reply = hello(1, 0, placed, 1);
    assert_eq!(ours.len(), 40);

    // The hello, answered with the node's own; then a message from replica
    // 0, which arrives.
    let mut greeted = TcpStream::connect(lb.local_addr()).unwrap();
    greeted.write_all(&ours).unwrap();
    greeted.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 40];
    greeted.read_exact(&mut answer).unwrap();
    assert_eq!(answer.to_vec(), reply);
    let first = msg(0, 1);
    greeted.write_all(&frame(&first)).unwrap();
    wait_for(|| nb.got().len() == 1);
    assert_eq!(nb.got()[0], first);

    // A message with no hello before it, as from a node that does not
    // speak this version, and longer than a hello, so that the node reads
    // as much as one: closed, refused, and not named as a placement.
    let mut bare = TcpStream::connect(lb.local_addr()).unwrap();
    bare.write_all(&frame(b"a message with no hello before it at all"))
        .unwrap();
    closed(&mut bare);
    // A hello of kind version 0 (invalid).
    let mut zero_ver = TcpStream::connect(lb.local_addr()).unwrap();
    zero_ver.write_all(&hello(0, 1, placed, 0)).unwrap();
    zero_ver.write_all(&frame(&msg(0, 2))).unwrap();
    closed(&mut zero_ver);
    wait_for(|| lb.stats().refused == 2);
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.misplaced), (2, 0), "{stats:?}");
    assert!(nb.refused().is_empty());
    // A hello of another placement: answered with this node's own so the
    // dialler knows why, then closed, and named.
    let mut misplaced = TcpStream::connect(lb.local_addr()).unwrap();
    misplaced
        .write_all(&hello(0, 1, KeyPlacement::new(4, OTHER), 1))
        .unwrap();
    misplaced.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 40];
    misplaced.read_exact(&mut answer).unwrap();
    assert_eq!(answer.to_vec(), reply);
    closed(&mut misplaced);
    wait_for(|| lb.stats().refused == 3 && !nb.refused().is_empty());
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.misplaced), (3, 1), "{stats:?}");
    assert_eq!(nb.got().len(), 1);
    let told = nb.refused().clone();
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(
        told[0].contains(&hex(OTHER)) && told[0].contains(&hex(SEED)),
        "{told:?}"
    );

    // Links agree with themselves.
    assert!(la.send(1, AT, msg(0, 3)));
    wait_for(|| nb.got().len() == 2);
    la.stop();
    lb.stop();
}

/// Replica 0 of a group of two on the loopback interface, over plain links,
/// started for a node that places keys as `placement` says, whose replica 1
/// is at `peer`.
fn dialler(placement: KeyPlacement, peer: SocketAddr) -> (TcpLinks, Arc<Node>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let peers = vec![listener.local_addr().unwrap(), peer];
    let links = TcpLinks::new(0, listener, peers, LinkConfig::default()).unwrap();
    let node = Node::new(placement);
    links.start(node.clone()).unwrap();
    (links, node)
}

/// Sends to replica 1 until a connection to it is made or has failed, and
/// checks that it failed: no connection made, nothing sent.
#[track_caller]
fn fails_to_connect(links: &TcpLinks) {
    wait_for(|| {
        links.send(1, AT, msg(0, 1));
        let stats = links.stats();
        stats.failed >= 1 || stats.connects >= 1
    });
    let stats = links.stats();
    assert_eq!((stats.connects, stats.sent), (0, 0), "{stats:?}");
}

#[test]
fn a_node_makes_no_connection_to_a_peer_that_does_not_answer_its_hello_with_its_own() {
    let placed = KeyPlacement::new(4, SEED);

    // A peer that never answers: it listens, and never takes a connection,
    // as a node that has not started yet does. Its connections are set up
    // by the system, and wait.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let (links, _node) = dialler(placed, silent.local_addr().unwrap());
    fails_to_connect(&links);
    links.stop();
    // A node that stops while it waits for an answer stops at once.
    let (links, _node) = dialler(placed, silent.local_addr().unwrap());
    links.send(1, AT, msg(0, 1));
    std::thread::sleep(Duration::from_millis(100));
    let stopping = Instant::now();
    links.stop();
    assert!(stopping.elapsed() < Duration::from_secs(10));
    assert_eq!(links.stats().connects, 0);

    // A peer that answers with the hello of another placement.
    let other = KeyPlacement::new(4, OTHER);
    let answering = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = answering.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut conn, _) = answering.accept().unwrap();
        conn.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut theirs = [0u8; 50];
        conn.read_exact(&mut theirs).unwrap();
        conn.write_all(&hello(1, 0, other, 1)).unwrap();
        // Holds the connection until the node closes it.
        let _ = conn.read(&mut [0u8; 1]);
        theirs
    });
    let (links, _node) = dialler(placed, at);
    fails_to_connect(&links);
    assert!(links.refusals().iter().any(|r| {
        r.dialled
            && r.peer == Some(1)
            && r.why
                == LinkRefusal::OtherPlacement {
                    ours: placed,
                    theirs: other,
                }
    }));
    links.stop();
    // What the node wrote first was its hello, including the default 5 s keep-alive (field 3).
    assert_eq!(
        peer.join().unwrap().to_vec(),
        hello_with_keep_alive(0, 1, placed, 1, Some(5_000))
    );
}

#[test]
fn links_with_matching_prefix_partition_rule_connect_and_deliver() {
    let rule = PartitionRule::prefix(0x1f, 2).unwrap();
    let placed = KeyPlacement::new(4, SEED).with_rule(rule).unwrap();
    let (la, na, lb, nb) = pair(placed, placed);

    let ab = msg(0, 1);
    let ba = msg(1, 2);
    wait_for(|| {
        la.send(1, AT, ab.clone());
        lb.send(0, AT, ba.clone());
        !nb.got().is_empty() && !na.got().is_empty()
    });
    assert_eq!(nb.got()[0], ab);
    assert_eq!(na.got()[0], ba);
    assert_eq!(la.stats().misplaced, 0);
    assert_eq!(lb.stats().misplaced, 0);

    // Raw peer greeting carrying field 4 receives a 45-byte answer with field 4.
    let ours = hello(0, 1, placed, 1);
    let reply = hello(1, 0, placed, 1);
    assert_eq!(ours.len(), 45);
    let mut greeted = TcpStream::connect(lb.local_addr()).unwrap();
    greeted.write_all(&ours).unwrap();
    greeted.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 45];
    greeted.read_exact(&mut answer).unwrap();
    assert_eq!(answer.to_vec(), reply);

    la.stop();
    lb.stop();
}

#[test]
fn links_whose_nodes_use_other_partition_rules_carry_nothing_and_say_which() {
    let whole = KeyPlacement::new(4, SEED);
    let p_1f_2 = KeyPlacement::new(4, SEED)
        .with_rule(PartitionRule::prefix(0x1f, 2).unwrap())
        .unwrap();
    let p_1f_1 = KeyPlacement::new(4, SEED)
        .with_rule(PartitionRule::prefix(0x1f, 1).unwrap())
        .unwrap();
    let p_colon_2 = KeyPlacement::new(4, SEED)
        .with_rule(PartitionRule::prefix(b':', 2).unwrap())
        .unwrap();

    for (a, b, name_a, name_b) in [
        (whole, p_1f_2, "whole-key", "prefix 0x1f 2"),
        (p_1f_2, p_1f_1, "prefix 0x1f 2", "prefix 0x1f 1"),
        (p_1f_2, p_colon_2, "prefix 0x1f 2", "prefix 0x3a 2"),
    ] {
        let (to_a, to_b) = refused_both_ways(a, b);
        for why in [&to_a, &to_b] {
            assert!(why.contains(name_a), "{why}");
            assert!(why.contains(name_b), "{why}");
            assert!(why.contains("127.0.0.1"), "{why}");
        }
        let display = LinkRefusal::OtherPlacement { ours: a, theirs: b }.to_string();
        assert!(display.contains(name_a), "{display}");
        assert!(display.contains(name_b), "{display}");
    }
}

#[test]
fn peer_hello_partition_rule_compat_and_malformed_field_rejection() {
    // Omitting field 4 defaults to WholeKey, and explicit tag 0 also matches WholeKey.
    let whole = KeyPlacement::new(4, SEED);
    let (la_w, _na_w, lb_w, nb_w) = pair(whole, whole);
    let explicit_whole = hello_with_extra(0, 1, whole, 1, None, &[4, 1, 0]);
    let mut conn = TcpStream::connect(lb_w.local_addr()).unwrap();
    conn.write_all(&explicit_whole).unwrap();
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer_w = [0u8; 40];
    conn.read_exact(&mut answer_w).unwrap();
    assert_eq!(answer_w.to_vec(), hello(1, 0, whole, 1));
    let m = msg(0, 7);
    conn.write_all(&frame(&m)).unwrap();
    wait_for(|| nb_w.got().len() == 1);
    assert_eq!(nb_w.got()[0], m);
    drop(conn);
    la_w.stop();
    lb_w.stop();

    // Against a Prefix node, malformed / duplicate / unknown-tag field 4 is
    // refused as NoHello (not misplaced), while omitted field 4 defaults to
    // WholeKey and is refused as misplaced naming both rules.
    let prefix = KeyPlacement::new(4, SEED)
        .with_rule(PartitionRule::prefix(0x1f, 2).unwrap())
        .unwrap();
    let (la_p, _na_p, lb_p, nb_p) = pair(prefix, prefix);
    let bad_fields: &[&[u8]] = &[
        &[4, 0],
        &[4, 2, 0, 0],
        &[4, 3, 1, 0x1f, 0],
        &[4, 3, 1, 0x1f, 5],
        &[4, 3, 2, 0x1f, 2],
        &[4, 3, 1, 0x1f, 2, 4, 3, 1, 0x1f, 2],
    ];
    for extra in bad_fields {
        let mut bad = TcpStream::connect(lb_p.local_addr()).unwrap();
        let bytes = hello_with_extra(0, 1, whole, 1, None, extra);
        bad.write_all(&bytes).unwrap();
        closed(&mut bad);
    }
    let expected_bad = bad_fields.len() as u64;
    wait_for(|| lb_p.stats().refused == expected_bad);
    assert_eq!(lb_p.stats().misplaced, 0);
    assert!(nb_p.refused().is_empty());

    // Omitted field 4 (older node on WholeKey) connects to Prefix node:
    // answered with Prefix node's 45-byte hello, closed, counted as misplaced.
    let mut legacy = TcpStream::connect(lb_p.local_addr()).unwrap();
    legacy.write_all(&hello(0, 1, whole, 1)).unwrap();
    legacy.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer_p = [0u8; 45];
    legacy.read_exact(&mut answer_p).unwrap();
    assert_eq!(answer_p.to_vec(), hello(1, 0, prefix, 1));
    closed(&mut legacy);
    wait_for(|| lb_p.stats().refused == expected_bad + 1 && !nb_p.refused().is_empty());
    assert_eq!(lb_p.stats().misplaced, 1);
    let why = &nb_p.refused()[0];
    assert!(
        why.contains("whole-key") && why.contains("prefix 0x1f 2"),
        "{why}"
    );
    assert!(nb_p.got().is_empty());

    la_p.stop();
    lb_p.stop();
}
