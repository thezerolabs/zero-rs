//! The hello that begins each connection between replicas: how the node
//! that dialled places keys, which the node it dialled holds it to.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{Inbound, KeyPlacement, LinkConfig, PeerLinks, TcpLinks};
use zr_core::RoutingSeed;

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
    fn deliver(&self, message: Bytes) {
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

/// The hello of a node that places keys as `placement` says, as this
/// version writes it: a length of 0, which no reader of messages takes,
/// `zrl` and the version, 1 here, then the number of partitions, four bytes
/// little-endian, and the seed's fingerprint, eight bytes little-endian.
/// The node that dials writes its own; the node dialled answers one that
/// agrees with its own placement with its own, and closes the connection
/// otherwise.
fn hello(placement: KeyPlacement, version: u8) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, b'z', b'r', b'l', version];
    out.extend_from_slice(&placement.partitions.to_le_bytes());
    out.extend_from_slice(&placement.fingerprint.to_le_bytes());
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
        la.send(1, Bytes::from_static(b"from replica 0"));
        lb.send(0, Bytes::from_static(b"from replica 1"));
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
fn a_connection_begins_with_a_hello_of_twenty_bytes_and_one_without_it_is_refused() {
    let placed = KeyPlacement::new(4, SEED);
    let (la, _na, lb, nb) = pair(placed, placed);
    let ours = hello(placed, 1);
    assert_eq!(ours.len(), 20);

    // The hello, answered with the node's own; then a message, which
    // arrives.
    let mut greeted = TcpStream::connect(lb.local_addr()).unwrap();
    greeted.write_all(&ours).unwrap();
    greeted.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 20];
    greeted.read_exact(&mut answer).unwrap();
    assert_eq!(answer.to_vec(), ours);
    greeted.write_all(&frame(b"after a hello")).unwrap();
    wait_for(|| nb.got().len() == 1);
    assert_eq!(nb.got()[0], Bytes::from_static(b"after a hello"));

    // A message with no hello before it, as from a node that does not
    // speak this version, and longer than a hello, so that the node reads
    // as much as one: closed, refused, and not named as a placement.
    let mut bare = TcpStream::connect(lb.local_addr()).unwrap();
    bare.write_all(&frame(b"a message with no hello before it"))
        .unwrap();
    closed(&mut bare);
    // A hello of another version.
    let mut later = TcpStream::connect(lb.local_addr()).unwrap();
    later.write_all(&hello(placed, 2)).unwrap();
    later.write_all(&frame(b"after another hello")).unwrap();
    closed(&mut later);
    wait_for(|| lb.stats().refused == 2);
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.misplaced), (2, 0), "{stats:?}");
    assert!(nb.refused().is_empty());
    // A hello of another placement: closed with no answer, and named.
    let mut misplaced = TcpStream::connect(lb.local_addr()).unwrap();
    misplaced
        .write_all(&hello(KeyPlacement::new(4, OTHER), 1))
        .unwrap();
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
    assert!(la.send(1, Bytes::from_static(b"from replica 0")));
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
        links.send(1, Bytes::from_static(b"from replica 0"));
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
    links.send(1, Bytes::from_static(b"from replica 0"));
    std::thread::sleep(Duration::from_millis(100));
    let stopping = Instant::now();
    links.stop();
    assert!(stopping.elapsed() < Duration::from_secs(1));

    // A peer that answers with the hello of another placement.
    let answering = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = answering.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut conn, _) = answering.accept().unwrap();
        conn.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut theirs = [0u8; 20];
        conn.read_exact(&mut theirs).unwrap();
        conn.write_all(&hello(KeyPlacement::new(4, OTHER), 1))
            .unwrap();
        // Holds the connection until the node closes it.
        let _ = conn.read(&mut [0u8; 1]);
        theirs
    });
    let (links, _node) = dialler(placed, at);
    fails_to_connect(&links);
    links.stop();
    // What the node wrote first was its hello.
    assert_eq!(peer.join().unwrap().to_vec(), hello(placed, 1));
}
