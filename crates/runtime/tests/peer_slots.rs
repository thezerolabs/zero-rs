//! The connections a node's plain links take from peers: how long one that
//! has not yet said anything may hold a slot, and how long one that has.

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

impl Inbound for Collect {
    fn deliver(&self, message: Bytes) {
        self.0.lock().unwrap().push(message);
    }
}

/// A message of the cluster from replica `from`, which `view` tells apart
/// from the others.
fn message(from: u16, view: u64) -> Bytes {
    let mut out = Vec::new();
    zr_cluster::Message {
        cluster_id: 7,
        partition: 0,
        from,
        view,
        body: zr_cluster::Body::StartViewChange,
    }
    .encode(&mut out);
    Bytes::from(out)
}

/// The hello of links tried alone, which place keys as
/// `KeyPlacement::default()` says: a length of 0, `zrl` and the version 1,
/// then no partitions and a fingerprint of 0.
const HELLO: [u8; 20] = [
    0, 0, 0, 0, b'z', b'r', b'l', 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

/// Begins `conn` as a node's link does: writes the hello, and reads the
/// node's answer, which is the same.
#[track_caller]
fn greet(conn: &mut TcpStream) {
    conn.write_all(&HELLO).unwrap();
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 20];
    conn.read_exact(&mut answer).unwrap();
    assert_eq!(answer, HELLO);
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
        la.send(1, message(0, v));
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
fn a_plain_connection_that_stops_inside_its_first_message_is_closed_when_its_setup_times_out() {
    let (_la, _ca, lb, cb) = pair(LinkConfig::default());
    let began = Instant::now();
    let mut conn = TcpStream::connect(lb.local_addr()).unwrap();
    // The hello, the length of a message and the first half of it, then
    // nothing.
    greet(&mut conn);
    let bytes = frame(&[message(0, 1)]);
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
fn a_plain_connection_closed_before_its_first_whole_message_is_counted_as_abandoned() {
    let (la, _ca, lb, cb) = pair(LinkConfig::default());
    // The hello, the length of a message and the first half of it, then
    // the peer closes the connection; and a connection closed before a
    // byte.
    let bytes = frame(&[message(0, 1)]);
    for sent in [bytes.len() / 2, 0] {
        let mut conn = TcpStream::connect(lb.local_addr()).unwrap();
        if sent > 0 {
            greet(&mut conn);
        }
        conn.write_all(&bytes[..sent]).unwrap();
        wait_for(|| lb.stats().inbound_unproven == 1);
        drop(conn);
        wait_for(|| lb.stats().inbound_unproven == 0);
    }
    // Neither was a connection the node refused.
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.abandoned), (0, 2), "{stats:?}");
    assert_eq!(cb.count(), 0);
    // A connection closed after its first whole message is not counted.
    until_heard(&la, &cb);
    la.stop();
    wait_for(|| lb.stats().inbound == 0);
    let stats = lb.stats();
    assert_eq!((stats.refused, stats.abandoned), (0, 2), "{stats:?}");
}

#[test]
fn a_plain_connection_that_has_brought_a_whole_message_may_then_be_quiet() {
    let (_la, _ca, lb, cb) = pair(LinkConfig::default());
    let mut conn = TcpStream::connect(lb.local_addr()).unwrap();
    greet(&mut conn);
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
fn a_plain_connection_proves_itself_by_a_first_message_that_names_a_replica_of_the_group() {
    // The connections here come from the replicas' own address, so no slot
    // is kept for them: what is tested is the limit of their address alone.
    let cfg = LinkConfig {
        max_unproven_per_address: 1,
        reserved_for_proven: 0,
        ..LinkConfig::default()
    };
    let (_la, _ca, lb, cb) = pair(cfg);
    // A connection whose first message names replica 0 has proved what it
    // can over plain TCP, and no longer counts against its address...
    let mut proven = TcpStream::connect(lb.local_addr()).unwrap();
    greet(&mut proven);
    proven.write_all(&frame(&[message(0, 1)])).unwrap();
    wait_for(|| cb.count() == 1);
    // ...so another from there is taken. Its first message names no
    // replica of the group of three: it is taken as any message is over
    // plain links, but the connection stays unproven...
    let mut unproven = TcpStream::connect(lb.local_addr()).unwrap();
    greet(&mut unproven);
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
    // A connection whose first message names replica 0, then nothing more,
    // as a connection whose replica went away without a word would...
    let mut older = TcpStream::connect(lb.local_addr()).unwrap();
    greet(&mut older);
    older.write_all(&frame(&[message(0, 1)])).unwrap();
    wait_for(|| cb.count() == 1);
    // ...and replica 0 dials anew while it is still open.
    let mut newer = TcpStream::connect(lb.local_addr()).unwrap();
    greet(&mut newer);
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
