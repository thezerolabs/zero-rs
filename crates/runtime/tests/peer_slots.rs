//! The connections a node's plain links take from peers: how long one that
//! has not yet said its hello may hold a slot, and how long one that has.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{Inbound, LinkConfig, PeerLinks, TcpLinks};

/// Far longer than anything here takes when it works.
const PATIENCE: Duration = Duration::from_secs(20);

/// How long a test waits to see a connection closed: long past the two
/// seconds a setup may take, short of [`PATIENCE`].
const CLOSE_WITHIN: Duration = Duration::from_secs(10);

/// Where a node's links hand what arrives, for the test to look at.
#[derive(Default)]
struct Collect(Mutex<Vec<Bytes>>);

impl Collect {
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// The version links speak unless told otherwise, as every node here does.
const AT: u16 = zr_cluster::Versions::RELEASED.highest();

impl Inbound for Collect {
    fn deliver(&self, version: u16, message: Bytes) {
        assert_eq!(
            version, AT,
            "links that agree nothing else speak the version a node speaks unless told otherwise"
        );
        self.0.lock().unwrap().push(message);
    }
}

/// A message of the cluster from replica `from`, which `view` tells apart
/// from the others.
fn message(from: u16, view: u64) -> Bytes {
    let mut out = Vec::new();
    zr_cluster::Message::new(7, 0, from, view, zr_cluster::Body::StartViewChange)
        .encode_at(AT, &mut out)
        .unwrap();
    Bytes::from(out)
}

/// The hello a node of cluster 0, as the links here are, sends first on
/// each connection: a frame of the node, as bit 31 of its length says, of
/// kind 1 and of the first version of that kind, with the CRC-32C of what
/// follows it, then the cluster, the node `from`, the node `to` it is meant
/// for, and the lowest and highest versions of the peer protocol it speaks,
/// here those a node speaks unless told otherwise.
fn hello(from: u16, to: u16) -> Vec<u8> {
    let versions = zr_cluster::Versions::RELEASED;
    let mut rest = 0u64.to_le_bytes().to_vec();
    rest.extend_from_slice(&from.to_le_bytes());
    rest.extend_from_slice(&to.to_le_bytes());
    rest.extend_from_slice(&versions.lowest().to_le_bytes());
    rest.extend_from_slice(&versions.highest().to_le_bytes());
    // Field 2: default key placement (0 partitions, fingerprint 0).
    rest.extend_from_slice(&[2, 12]);
    rest.extend_from_slice(&0u32.to_le_bytes());
    rest.extend_from_slice(&0u64.to_le_bytes());
    let len = (2 + 4 + rest.len()) as u32 | 1 << 31;
    let mut out = len.to_le_bytes().to_vec();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&zr_base::crc32c(&rest).to_le_bytes());
    out.extend_from_slice(&rest);
    out
}

/// A connection to `links`, replica 1, that has said the hello of node
/// `from`, and read the hello the node answers with: replica 1's, of the
/// same cluster, meant for `from`.
#[track_caller]
fn said_hello(links: &TcpLinks, from: u16) -> TcpStream {
    let mut conn = TcpStream::connect(links.local_addr()).unwrap();
    conn.write_all(&hello(from, 1)).unwrap();
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 40];
    conn.read_exact(&mut answer).unwrap();
    assert_eq!(answer[..], hello(1, from)[..]);
    conn
}

/// Messages as the links put them on the wire: each after its length.
fn frame(messages: &[Bytes]) -> Vec<u8> {
    let mut out = Vec::new();
    for message in messages {
        out.extend_from_slice(&(message.len() as u32).to_le_bytes());
        out.extend_from_slice(message);
    }
    out
}

/// Replicas 0 and 1 of a group of three on the loopback interface, over
/// plain links with the limits `cfg`, started, and what each hands on.
/// Nobody listens as replica 2.
fn pair(cfg: LinkConfig) -> (TcpLinks, Arc<Collect>, TcpLinks, Arc<Collect>) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut listeners = listeners.into_iter();
    let la = TcpLinks::new(0, listeners.next().unwrap(), peers.clone(), cfg).unwrap();
    let lb = TcpLinks::new(1, listeners.next().unwrap(), peers, cfg).unwrap();
    let (ca, cb) = (Arc::new(Collect::default()), Arc::new(Collect::default()));
    la.start(ca.clone()).unwrap();
    lb.start(cb.clone()).unwrap();
    (la, ca, lb, cb)
}

/// Waits until `what` holds. A wait that runs out names the line of the
/// test that waited, as do the other helpers here that wait or check.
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

/// Sends messages from replica 0 to replica 1 until one arrives, as the
/// protocol sends again what matters.
#[track_caller]
fn until_heard(la: &TcpLinks, cb: &Collect) {
    let deadline = Instant::now() + PATIENCE;
    let mut v = 100;
    while cb.count() == 0 {
        assert!(Instant::now() < deadline, "never heard");
        v += 1;
        la.send(1, AT, message(0, v));
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn plain_connections_that_say_nothing_hold_the_inbound_slots_only_until_their_setup_times_out() {
    // Three slots, of which one address may hold two with connections that
    // have not proved which replica they are.
    let cfg = LinkConfig {
        max_inbound: 3,
        max_unproven_per_address: 2,
        ..LinkConfig::default()
    };
    let (la, _ca, lb, cb) = pair(cfg);
    // The clock starts before the connections exist, so before the node
    // starts the setup clock of either: the node may take a connection in
    // and start its clock before `connect` has returned here, and on a busy
    // machine this thread may wait long after that to run again.
    let began = Instant::now();
    // Two connections that never send a byte take all the slots their
    // address may hold...
    let mut silent: Vec<TcpStream> = (0..2)
        .map(|_| TcpStream::connect(lb.local_addr()).unwrap())
        .collect();
    // ...so a third is closed at once.
    let mut third = TcpStream::connect(lb.local_addr()).unwrap();
    wait_for(|| lb.stats().refused == 1);
    closed(&mut third);
    // The node closes them when they have brought no hello in two seconds,
    // as it closes a TLS connection whose setup takes as long.
    for conn in &mut silent {
        closed(conn);
    }
    let held = began.elapsed();
    assert!(
        held >= Duration::from_millis(1900) && held < CLOSE_WITHIN,
        "{held:?}"
    );
    // Each is counted as refused.
    wait_for(|| lb.stats().refused >= 3);
    // Then a peer of the group gets a slot.
    until_heard(&la, &cb);
    assert_eq!(la.stats().connects, 1);
    la.stop();
    lb.stop();
    assert_eq!(lb.stats().refused, 3, "{:?}", lb.stats());
}

#[test]
fn a_plain_connection_that_stops_inside_its_hello_is_closed_when_its_setup_times_out() {
    let (_la, _ca, lb, cb) = pair(LinkConfig::default());
    let began = Instant::now();
    let mut conn = TcpStream::connect(lb.local_addr()).unwrap();
    // The length of a hello and the first half of it, then nothing.
    let bytes = hello(0, 1);
    conn.write_all(&bytes[..bytes.len() / 2]).unwrap();
    closed(&mut conn);
    let held = began.elapsed();
    assert!(
        held >= Duration::from_millis(1900) && held < CLOSE_WITHIN,
        "{held:?}"
    );
    wait_for(|| lb.stats().refused == 1);
    assert_eq!(cb.count(), 0);
}

#[test]
fn a_plain_connection_closed_before_its_whole_hello_is_counted_as_abandoned() {
    let (la, _ca, lb, cb) = pair(LinkConfig::default());
    // The length of a hello and the first half of it, then the peer closes
    // the connection; and a connection closed before a byte.
    let bytes = hello(0, 1);
    for sent in [bytes.len() / 2, 0] {
        let mut conn = TcpStream::connect(lb.local_addr()).unwrap();
        conn.write_all(&bytes[..sent]).unwrap();
        wait_for(|| lb.stats().inbound_unproven == 1);
        drop(conn);
        wait_for(|| lb.stats().inbound_unproven == 0);
    }
    // Neither was a connection the node refused.
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.abandoned), (0, 2), "{stats:?}");
    assert_eq!(cb.count(), 0);
    // A connection closed after its hello is not counted.
    until_heard(&la, &cb);
    la.stop();
    wait_for(|| lb.stats().inbound == 0);
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.abandoned), (0, 2), "{stats:?}");
}

#[test]
fn a_plain_connection_that_has_said_its_hello_may_then_be_quiet() {
    let (_la, _ca, lb, cb) = pair(LinkConfig::default());
    let mut conn = said_hello(&lb, 0);
    conn.write_all(&frame(&[message(0, 1)])).unwrap();
    wait_for(|| cb.count() == 1);
    // Longer than a setup may take: a link with nothing to send sends
    // nothing, and is not closed for it.
    std::thread::sleep(Duration::from_millis(2500));
    conn.write_all(&frame(&[message(0, 2)])).unwrap();
    wait_for(|| cb.count() == 2);
    assert_eq!(lb.stats().refused, 0, "{:?}", lb.stats());
}

#[test]
fn a_plain_connection_proves_itself_by_a_hello_that_names_a_replica_of_the_group() {
    // The connections here come from the replicas' own address, so no slot
    // is kept for them: what is tested is the limit of their address alone.
    let cfg = LinkConfig {
        max_unproven_per_address: 1,
        reserved_for_proven: 0,
        ..LinkConfig::default()
    };
    let (_la, _ca, lb, cb) = pair(cfg);
    // A connection whose hello names replica 0 has proved what it can over
    // plain TCP, and no longer counts against its address...
    let mut proven = said_hello(&lb, 0);
    proven.write_all(&frame(&[message(0, 1)])).unwrap();
    wait_for(|| cb.count() == 1);
    // ...so another from there is taken. Its hello names no replica of the
    // group of three: its messages are taken as any message is over plain
    // links, but the connection stays unproven...
    let mut unproven = said_hello(&lb, 5);
    unproven.write_all(&frame(&[message(5, 2)])).unwrap();
    wait_for(|| cb.count() == 2);
    // ...so one more from there is closed as it comes, and counted.
    let mut more = TcpStream::connect(lb.local_addr()).unwrap();
    closed(&mut more);
    wait_for(|| lb.stats().refused_per_address == 1);
    // The two that were taken are still read.
    proven.write_all(&frame(&[message(0, 3)])).unwrap();
    unproven.write_all(&frame(&[message(5, 4)])).unwrap();
    wait_for(|| cb.count() == 4);
    let stats = lb.stats();
    assert_eq!(
        (stats.refused, stats.refused_per_address),
        (1, 1),
        "{stats:?}"
    );
}

#[test]
fn a_newer_plain_connection_from_a_replica_replaces_the_older() {
    let (_la, _ca, lb, cb) = pair(LinkConfig::default());
    // A connection whose hello names replica 0, and a message, then
    // nothing more, as a connection whose replica went away without a word
    // would...
    let mut older = said_hello(&lb, 0);
    older.write_all(&frame(&[message(0, 1)])).unwrap();
    wait_for(|| cb.count() == 1);
    // ...and replica 0 dials anew while it is still open.
    let mut newer = said_hello(&lb, 0);
    newer.write_all(&frame(&[message(0, 2)])).unwrap();
    wait_for(|| cb.count() == 2);
    // The older is closed and gives its slot back, and is not counted as
    // refused.
    closed(&mut older);
    wait_for(|| lb.stats().inbound == 1);
    // The newer carries on.
    newer.write_all(&frame(&[message(0, 3)])).unwrap();
    wait_for(|| cb.count() == 3);
    let stats = lb.stats();
    assert_eq!(
        (stats.inbound, stats.inbound_unproven, stats.refused),
        (1, 0, 0),
        "{stats:?}"
    );
}
