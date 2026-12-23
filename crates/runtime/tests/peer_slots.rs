//! The connections a node's plain links take from peers: how long one that
//! has not yet said its hello may hold a slot, and how long one that has.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{Inbound, LinkConfig, LinkRefusal, PeerLinks, TcpLinks};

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

/// A hello optionally carrying field 1 (the dialler's said address) and
/// field 3 (the dialler's keep-alive period in milliseconds).
fn hello_with_fields(
    from: u16,
    to: u16,
    addr: Option<&str>,
    keep_alive_ms: Option<u64>,
) -> Vec<u8> {
    let versions = zr_cluster::Versions::RELEASED;
    let mut rest = 0u64.to_le_bytes().to_vec();
    rest.extend_from_slice(&from.to_le_bytes());
    rest.extend_from_slice(&to.to_le_bytes());
    rest.extend_from_slice(&versions.lowest().to_le_bytes());
    rest.extend_from_slice(&versions.highest().to_le_bytes());
    if let Some(addr) = addr {
        rest.push(1);
        rest.push(addr.len() as u8);
        rest.extend_from_slice(addr.as_bytes());
    }
    // Field 2: default key placement (0 partitions, fingerprint 0).
    rest.extend_from_slice(&[2, 12]);
    rest.extend_from_slice(&0u32.to_le_bytes());
    rest.extend_from_slice(&0u64.to_le_bytes());
    if let Some(ms) = keep_alive_ms {
        rest.extend_from_slice(&[3, 8]);
        rest.extend_from_slice(&ms.to_le_bytes());
    }
    let len = (2 + 4 + rest.len()) as u32 | 1 << 31;
    let mut out = len.to_le_bytes().to_vec();
    out.extend_from_slice(&[1, 1]);
    out.extend_from_slice(&zr_base::crc32c(&rest).to_le_bytes());
    out.extend_from_slice(&rest);
    out
}

/// A hello optionally carrying field 1 (the dialler's said address).
fn hello_with_address(from: u16, to: u16, addr: Option<&str>) -> Vec<u8> {
    hello_with_fields(from, to, addr, None)
}

/// Opens a plain connection to `links` (node `to`) saying node `from` and
/// optional listening address `addr`, verifies the 40-byte answer hello, and
/// returns the stream.
#[track_caller]
fn greet(links: &TcpLinks, from: u16, to: u16, addr: Option<&str>) -> TcpStream {
    let mut conn = TcpStream::connect(links.local_addr()).unwrap();
    conn.write_all(&hello_with_address(from, to, addr)).unwrap();
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 40];
    conn.read_exact(&mut answer).unwrap();
    assert_eq!(answer[..], hello(to, from)[..]);
    conn
}

#[test]
fn an_unproven_plain_connection_puts_nothing_in_the_peer_table_and_times_out() {
    let (_la, _ca, lb, cb) = pair(LinkConfig::default());
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = target.local_addr().unwrap().to_string();

    // Saying a hello with a said address without sending a first whole
    // message proves nothing: the address is not in any table, and the
    // connection is closed after the two-second setup timeout.
    let began = Instant::now();
    let mut silent = greet(&lb, 10, 1, Some(&target_addr));
    assert_eq!(lb.stats().inbound_unproven, 1);
    assert!(!lb.send(10, AT, message(1, 1)));
    closed(&mut silent);
    let held = began.elapsed();
    assert!(
        held >= Duration::from_millis(1900) && held < CLOSE_WITHIN,
        "{held:?}"
    );
    wait_for(|| lb.stats().refused == 1 && lb.stats().inbound == 0);
    assert!(!lb.send(10, AT, message(1, 2)));

    // A first message whose sender disagrees with the hello is refused and
    // leaves nothing in the peer table.
    let mut wrong_sender = greet(&lb, 10, 1, Some(&target_addr));
    wrong_sender.write_all(&frame(&[message(9, 1)])).unwrap();
    closed(&mut wrong_sender);
    wait_for(|| lb.stats().refused == 2 && lb.stats().inbound == 0);
    assert!(!lb.send(10, AT, message(1, 3)));

    // Claiming this node's own number or the reserved number 65,535 is refused.
    let mut self_claim = greet(&lb, 1, 1, None);
    closed(&mut self_claim);
    wait_for(|| lb.stats().refused == 3);
    assert!(
        lb.refusals()
            .iter()
            .any(|r| r.why == LinkRefusal::SelfNode(1))
    );

    let mut reserved = TcpStream::connect(lb.local_addr()).unwrap();
    reserved.write_all(&hello(u16::MAX, 1)).unwrap();
    closed(&mut reserved);
    wait_for(|| lb.stats().refused == 4);
    assert!(lb.refusals().iter().any(|r| r.why == LinkRefusal::NoHello));
    assert_eq!(cb.count(), 0);
}

#[test]
fn a_backup_answers_a_learner_no_record_names_and_drops_the_route_on_close() {
    let (_la, _ca, lb, cb) = pair(LinkConfig::default());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let learner_addr = listener.local_addr().unwrap().to_string();
    let learner = TcpLinks::listen(10, listener, LinkConfig::default()).unwrap();
    learner.peer(10, Some(&learner_addr));
    learner.peer(1, Some(&lb.local_addr().to_string()));
    let cl = Arc::new(Collect::default());
    learner.start(cl.clone()).unwrap();

    assert!(learner.send(1, AT, message(10, 1)));
    wait_for(|| cb.count() == 1);

    // Backup has no configured record for node 10, yet reaches it via the way back.
    assert!(lb.send(10, AT, message(1, 42)));
    wait_for(|| cl.count() == 1);
    assert_eq!(cl.0.lock().unwrap()[0], message(1, 42));

    // When the learner's inbound connection closes, its said entry goes too.
    learner.stop();
    wait_for(|| lb.stats().inbound == 0);
    assert!(!lb.send(10, AT, message(1, 43)));
    lb.stop();
}

#[test]
fn a_retired_nodes_notice_reaches_a_replica_that_dials_it() {
    let retired_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let retired_addr = retired_listener.local_addr().unwrap().to_string();
    let retired = TcpLinks::listen(2, retired_listener, LinkConfig::default()).unwrap();
    let c_ret = Arc::new(Collect::default());
    retired.start(c_ret.clone()).unwrap();

    let replica_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let replica_addr = replica_listener.local_addr().unwrap().to_string();
    let replica = TcpLinks::listen(0, replica_listener, LinkConfig::default()).unwrap();
    replica.peer(0, Some(&replica_addr));
    replica.peer(2, Some(&retired_addr));
    let c_rep = Arc::new(Collect::default());
    replica.start(c_rep.clone()).unwrap();

    assert!(replica.send(2, AT, message(0, 1)));
    wait_for(|| c_ret.count() == 1);

    // Retired node keeps no standing peers, yet sends its notice back.
    assert!(retired.send(0, AT, message(2, 99)));
    wait_for(|| c_rep.count() == 1);
    assert_eq!(c_rep.0.lock().unwrap()[0], message(2, 99));

    replica.stop();
    retired.stop();
}

#[test]
fn the_way_back_table_caps_entries_per_source_address_and_max_peers_without_evicting_honest_peers()
{
    let cfg = LinkConfig {
        max_peers: 10,
        max_unproven_per_address: 6,
        max_inbound: 16,
        ..LinkConfig::default()
    };
    let lb_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let lb = TcpLinks::listen(1, lb_listener, cfg).unwrap();
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let start_peer = |id: u16| {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let links = TcpLinks::listen(id, l, LinkConfig::default()).unwrap();
        links.peer(id, Some(&addr));
        links.peer(1, Some(&lb.local_addr().to_string()));
        let got = Arc::new(Collect::default());
        links.start(got.clone()).unwrap();
        (links, got)
    };

    let (p10, c10) = start_peer(10);
    let (p11, c11) = start_peer(11);
    let (p12, _c12) = start_peer(12);

    assert!(p10.send(1, AT, message(10, 1)));
    wait_for(|| cb.count() == 1);
    assert!(p11.send(1, AT, message(11, 2)));
    wait_for(|| cb.count() == 2);
    // Third entry from the same source IP (127.0.0.1) is refused.
    assert!(p12.send(1, AT, message(12, 3)));
    wait_for(|| cb.count() == 3);
    assert_eq!(lb.peers_refused(), 1);
    assert!(!lb.send(12, AT, message(1, 12)));

    // Neither honest peer was evicted.
    assert!(lb.send(10, AT, message(1, 10)));
    assert!(lb.send(11, AT, message(1, 11)));
    wait_for(|| c10.count() == 1 && c11.count() == 1);

    // Dropping node 10 frees one source-IP slot for node 13.
    p10.stop();
    wait_for(|| !lb.send(10, AT, message(1, 100)));
    let (p13, c13) = start_peer(13);
    assert!(p13.send(1, AT, message(13, 4)));
    wait_for(|| cb.count() == 4);
    assert!(lb.send(13, AT, message(1, 13)));
    wait_for(|| c13.count() == 1);

    p11.stop();
    p12.stop();
    p13.stop();
    lb.stop();

    // Now test max_peers = 2: one configured peer + one said peer fill it.
    let small_cfg = LinkConfig {
        max_peers: 2,
        max_unproven_per_address: 6,
        max_inbound: 16,
        ..LinkConfig::default()
    };
    let sm_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sm = TcpLinks::listen(1, sm_listener, small_cfg).unwrap();
    let c_sm = Arc::new(Collect::default());
    let l0 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p0_addr = l0.local_addr().unwrap().to_string();
    let p0 = TcpLinks::listen(0, l0, LinkConfig::default()).unwrap();
    let c0 = Arc::new(Collect::default());
    p0.start(c0.clone()).unwrap();
    sm.peer(0, Some(&p0_addr));
    sm.start(c_sm.clone()).unwrap();

    let l20 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p20_addr = l20.local_addr().unwrap().to_string();
    let p20 = TcpLinks::listen(20, l20, LinkConfig::default()).unwrap();
    p20.peer(20, Some(&p20_addr));
    p20.peer(1, Some(&sm.local_addr().to_string()));
    let c20 = Arc::new(Collect::default());
    p20.start(c20.clone()).unwrap();
    assert!(p20.send(1, AT, message(20, 1)));
    wait_for(|| c_sm.count() == 1);

    // Second said entry from 127.0.0.1 fits the per-IP cap (2), yet exceeds max_peers (2).
    let l21 = TcpListener::bind("127.0.0.1:0").unwrap();
    let p21_addr = l21.local_addr().unwrap().to_string();
    let mut c21 = greet(&sm, 21, 1, Some(&p21_addr));
    c21.write_all(&frame(&[message(21, 2)])).unwrap();
    wait_for(|| c_sm.count() == 2);
    assert_eq!(sm.peers_refused(), 1);
    assert!(!sm.send(21, AT, message(1, 21)));

    // Adding a configured peer past max_peers is refused too.
    sm.peer(22, Some(&p21_addr));
    assert_eq!(sm.peers_refused(), 2);
    assert!(!sm.send(22, AT, message(1, 22)));

    // Existing record peer 0 and said peer 20 stay intact.
    assert!(sm.send(0, AT, message(1, 1)));
    assert!(sm.send(20, AT, message(1, 2)));
    wait_for(|| c0.count() == 1 && c20.count() == 1);

    drop(c21);
    drop(l21);
    p0.stop();
    p20.stop();
    sm.stop();
}

#[test]
fn over_plain_links_no_said_address_is_stored_for_a_node_a_record_names() {
    // Node 2 listens at the address node 1's record assigns to node 0, so
    // node 1's dial to the record address fails; even then, node 1 must never
    // store or dial the decoy address said over plain TCP.
    let wrong_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let wrong_addr = wrong_l.local_addr().unwrap().to_string();
    let wrong = TcpLinks::listen(2, wrong_l, LinkConfig::default()).unwrap();
    wrong.start(Arc::new(Collect::default())).unwrap();

    let decoy = TcpListener::bind("127.0.0.1:0").unwrap();
    decoy.set_nonblocking(true).unwrap();
    let decoy_addr = decoy.local_addr().unwrap().to_string();

    let cfg = LinkConfig {
        max_backoff: Duration::from_millis(20),
        ..LinkConfig::default()
    };
    let lb_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let lb = TcpLinks::listen(1, lb_l, cfg).unwrap();
    lb.peer(0, Some(&wrong_addr));
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let mut claimed = greet(&lb, 0, 1, Some(&decoy_addr));
    claimed.write_all(&frame(&[message(0, 1)])).unwrap();
    wait_for(|| cb.count() == 1);
    assert_eq!(lb.peers_refused(), 0);

    wait_for(|| {
        lb.send(0, AT, message(1, 7));
        lb.stats().failed >= 1
    });
    assert_eq!(
        decoy.accept().err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock),
        "plain link must never dial a said address for a record-named node"
    );

    // Updating a peer to its real address clears any earlier said address and
    // delivers to the record address.
    let real_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let real_addr = real_l.local_addr().unwrap().to_string();
    let real = TcpLinks::listen(0, real_l, LinkConfig::default()).unwrap();
    let c_real = Arc::new(Collect::default());
    real.start(c_real.clone()).unwrap();

    lb.peer(0, Some(&real_addr));
    wait_for(|| {
        lb.send(0, AT, message(1, 8));
        c_real.count() >= 1
    });
    assert_eq!(
        decoy.accept().err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );

    // Reverse order: said address first (node 15 unconfigured), then a record
    // address is set, which clears the said address immediately.
    let mut c15 = greet(&lb, 15, 1, Some(&decoy_addr));
    c15.write_all(&frame(&[message(15, 1)])).unwrap();
    wait_for(|| cb.count() == 2);
    let r15_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let r15_addr = r15_l.local_addr().unwrap().to_string();
    let r15 = TcpLinks::listen(15, r15_l, LinkConfig::default()).unwrap();
    let c_r15 = Arc::new(Collect::default());
    r15.start(c_r15.clone()).unwrap();
    lb.peer(15, Some(&r15_addr));
    assert!(lb.send(15, AT, message(1, 15)));
    wait_for(|| c_r15.count() == 1);
    assert_eq!(
        decoy.accept().err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock)
    );

    drop((claimed, c15));
    real.stop();
    r15.stop();
    wrong.stop();
    lb.stop();
}

#[test]
fn peer_adds_updates_and_removes_peers_while_links_run() {
    let la = TcpLinks::listen(
        0,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        LinkConfig::default(),
    )
    .unwrap();
    la.start(Arc::new(Collect::default())).unwrap();
    assert!(!la.send(1, AT, message(0, 1)));

    let lb1 = TcpLinks::listen(
        1,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        LinkConfig::default(),
    )
    .unwrap();
    let c1 = Arc::new(Collect::default());
    lb1.start(c1.clone()).unwrap();
    la.peer(1, Some(&lb1.local_addr().to_string()));
    assert!(la.send(1, AT, message(0, 2)));
    wait_for(|| c1.count() == 1);

    let lb2 = TcpLinks::listen(
        1,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        LinkConfig::default(),
    )
    .unwrap();
    let c2 = Arc::new(Collect::default());
    lb2.start(c2.clone()).unwrap();
    la.peer(1, Some(&lb2.local_addr().to_string()));
    assert!(la.send(1, AT, message(0, 3)));
    wait_for(|| c2.count() == 1);

    la.peer(1, None);
    assert!(!la.send(1, AT, message(0, 4)));

    la.stop();
    lb1.stop();
    lb2.stop();
}

/// A payload of `len` bytes (`len >= 16`) naming `from` in the sender field
/// (bytes 13..15) so `TcpLinks` accepts it without encoding a full body.
fn large_message(from: u16, len: usize) -> Bytes {
    let mut out = vec![0u8; len];
    out[13..15].copy_from_slice(&from.to_le_bytes());
    Bytes::from(out)
}

#[test]
fn keep_alive_keeps_quiet_links_open_with_different_periods_and_never_dials() {
    let quiet = TcpListener::bind("127.0.0.1:0").unwrap();
    quiet.set_nonblocking(true).unwrap();

    let la = TcpLinks::listen(
        0,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        LinkConfig {
            keep_alive: Duration::from_millis(80),
            ..LinkConfig::default()
        },
    )
    .unwrap();
    let lb = TcpLinks::listen(
        1,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        LinkConfig {
            keep_alive: Duration::from_millis(400),
            ..LinkConfig::default()
        },
    )
    .unwrap();
    la.peer(1, Some(&lb.local_addr().to_string()));
    la.peer(2, Some(&quiet.local_addr().unwrap().to_string()));
    lb.peer(0, Some(&la.local_addr().to_string()));
    let (ca, cb) = (Arc::new(Collect::default()), Arc::new(Collect::default()));
    la.start(ca.clone()).unwrap();
    lb.start(cb.clone()).unwrap();

    assert!(la.send(1, AT, message(0, 1)));
    assert!(lb.send(0, AT, message(1, 1)));
    wait_for(|| cb.count() == 1 && ca.count() == 1);
    assert_eq!((la.stats().connects, lb.stats().connects), (1, 1));

    // Past 3 * 80 ms (la's own period) and 2 * 400 ms (lb's period): each
    // reader waits three times the dialler's announced period, so neither
    // quiet link closes.
    std::thread::sleep(Duration::from_millis(950));
    assert_eq!((ca.count(), cb.count()), (1, 1));
    assert_eq!((la.stats().sent, lb.stats().sent), (1, 1));
    assert!(lb.stats().skipped >= 3, "{:?}", lb.stats());
    assert!(la.stats().skipped >= 1, "{:?}", la.stats());
    assert_eq!((la.stats().connects, lb.stats().connects), (1, 1));
    assert_eq!(
        quiet.accept().err().map(|e| e.kind()),
        Some(io::ErrorKind::WouldBlock),
        "keep-alive must never dial a peer with no open connection"
    );

    // Follow-up messages still travel over the original connections.
    assert!(la.send(1, AT, message(0, 2)));
    assert!(lb.send(0, AT, message(1, 2)));
    wait_for(|| cb.count() == 2 && ca.count() == 2);
    assert_eq!((la.stats().connects, lb.stats().connects), (1, 1));
    assert_eq!((la.stats().refused, lb.stats().refused), (0, 0));

    la.stop();
    lb.stop();
}

#[test]
fn a_vanished_plain_peer_frees_its_slot_and_said_address_after_three_periods() {
    let lb = TcpLinks::listen(
        1,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        LinkConfig::default(),
    )
    .unwrap();
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let _dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = _dead.local_addr().unwrap().to_string();

    let mut conn = TcpStream::connect(lb.local_addr()).unwrap();
    conn.write_all(&hello_with_fields(10, 1, Some(&dead_addr), Some(80)))
        .unwrap();
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 40];
    conn.read_exact(&mut answer).unwrap();
    assert_eq!(answer[..], hello(1, 10)[..]);

    let quiet_since = Instant::now();
    conn.write_all(&frame(&[message(10, 1)])).unwrap();
    wait_for(|| cb.count() == 1);
    assert_eq!(lb.stats().inbound, 1);
    assert!(lb.send(10, AT, message(1, 1)));

    // Hold the socket open without sending anything more, simulating a
    // peer that vanished without closing.
    wait_for(|| lb.stats().inbound == 0);
    let elapsed = quiet_since.elapsed();
    assert!(
        elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(10),
        "expected close around 3 * 80 ms, got {elapsed:?}"
    );
    assert_eq!(lb.stats().refused, 0, "{:?}", lb.stats());
    assert!(!lb.send(10, AT, message(1, 2)));

    drop(conn);
    lb.stop();
}

#[test]
fn keep_alives_on_an_unproven_plain_connection_prove_nothing_and_do_not_extend_setup() {
    let lb = TcpLinks::listen(
        1,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        LinkConfig::default(),
    )
    .unwrap();
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let began = Instant::now();
    let mut conn = TcpStream::connect(lb.local_addr()).unwrap();
    // Announce a long keep-alive (60 s) and a said address, then send only
    // empty keep-alive frames without any real message.
    conn.write_all(&hello_with_fields(12, 1, Some("127.0.0.1:1"), Some(60_000)))
        .unwrap();
    conn.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut answer = [0u8; 40];
    conn.read_exact(&mut answer).unwrap();

    let limit = Instant::now() + CLOSE_WITHIN;
    let mut checked_route = false;
    while lb.stats().inbound > 0 && Instant::now() < limit {
        if conn.write_all(&0u32.to_le_bytes()).is_err() {
            break;
        }
        if !checked_route && lb.stats().skipped >= 3 {
            assert!(!lb.send(12, AT, message(1, 1)));
            checked_route = true;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    wait_for(|| lb.stats().inbound == 0);
    let held = began.elapsed();
    assert!(
        held >= Duration::from_millis(1900) && held < CLOSE_WITHIN,
        "expected setup timeout near 2 s, got {held:?}"
    );
    assert!(checked_route, "expected keep-alives to be read and skipped");
    assert_eq!(lb.stats().refused, 1, "{:?}", lb.stats());
    assert_eq!(cb.count(), 0);
    assert!(!lb.send(12, AT, message(1, 2)));

    // Before the opening hello, a frame of length 0 is refused immediately as NoHello.
    let mut pre = TcpStream::connect(lb.local_addr()).unwrap();
    pre.write_all(&0u32.to_le_bytes()).unwrap();
    closed(&mut pre);
    wait_for(|| lb.stats().refused == 2);
    assert!(
        lb.refusals()
            .iter()
            .any(|r| !r.dialled && r.why == LinkRefusal::NoHello),
        "{:?}",
        lb.refusals()
    );

    lb.stop();
}

#[test]
fn stop_ends_promptly_against_a_trickling_proven_plain_peer() {
    let lb = TcpLinks::listen(
        1,
        TcpListener::bind("127.0.0.1:0").unwrap(),
        LinkConfig::default(),
    )
    .unwrap();
    lb.peer(0, Some("127.0.0.1:1"));
    let cb = Arc::new(Collect::default());
    lb.start(cb.clone()).unwrap();

    let mut conn = said_hello(&lb, 0);
    conn.set_nodelay(true).unwrap();
    conn.write_all(&frame(&[message(0, 1)])).unwrap();
    wait_for(|| cb.count() == 1);
    assert_eq!((lb.stats().inbound, lb.stats().inbound_unproven), (1, 0));

    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let trickle_payload = frame(&[large_message(0, 16 * 1024)]);
    let trickler = std::thread::spawn(move || {
        for &byte in &trickle_payload {
            if stop2.load(Ordering::Relaxed) || conn.write_all(&[byte]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });

    std::thread::sleep(Duration::from_millis(100));
    let began = Instant::now();
    lb.stop();
    let took = began.elapsed();
    stop.store(true, Ordering::Relaxed);
    trickler.join().unwrap();

    assert!(took < Duration::from_secs(10), "stop took {took:?}");
    wait_for(|| lb.stats().inbound == 0);
    assert_eq!(cb.count(), 1);
    assert_eq!(lb.stats().refused, 0);
}

#[test]
fn stop_ends_promptly_against_a_non_reading_or_slow_plain_peer() {
    for slow_read in [false, true] {
        let sink_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let sink_addr = sink_l.local_addr().unwrap().to_string();
        let done = Arc::new(AtomicBool::new(false));
        let done2 = done.clone();
        let peer = std::thread::spawn(move || {
            let (mut conn, _) = sink_l.accept().unwrap();
            conn.set_read_timeout(Some(PATIENCE)).unwrap();
            let mut theirs = [0u8; 50];
            conn.read_exact(&mut theirs).unwrap();
            conn.write_all(&hello(1, 0)).unwrap();
            let mut one = [0u8; 1];
            while !done2.load(Ordering::Relaxed) {
                if slow_read {
                    let _ = conn.read(&mut one);
                    std::thread::sleep(Duration::from_millis(100));
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });

        let la = TcpLinks::listen(
            0,
            TcpListener::bind("127.0.0.1:0").unwrap(),
            LinkConfig {
                queue: 4,
                ..LinkConfig::default()
            },
        )
        .unwrap();
        la.peer(1, Some(&sink_addr));
        la.start(Arc::new(Collect::default())).unwrap();

        let chunk = large_message(0, 256 * 1024);
        let fill_deadline = Instant::now() + PATIENCE;
        let mut full_since: Option<Instant> = None;
        loop {
            assert!(
                Instant::now() < fill_deadline,
                "failed to fill socket buffer (slow_read={slow_read})"
            );
            if la.send(1, AT, chunk.clone()) {
                full_since = None;
            } else if la.stats().connects == 1 {
                let since = *full_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= Duration::from_millis(120) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            } else {
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        let began = Instant::now();
        la.stop();
        let took = began.elapsed();
        done.store(true, Ordering::Relaxed);
        peer.join().unwrap();

        assert!(
            took < Duration::from_secs(10),
            "stop took {took:?} (slow_read={slow_read})"
        );
    }
}
