//! A running server with faults that only a test of this crate can switch
//! on: what an edge does when the system fails it.

use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use zr_runtime::Runtime;
use zr_testkit::Ledger;

use crate::{Protocol, Server, TlsSettings};

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn a_udp_socket_whose_every_read_fails_costs_a_few_reads_a_turn_and_shows_in_the_health() {
    // After this many failed reads in one turn the edge leaves the socket
    // for the turn, and when no read of the turn worked, for this long.
    const ERROR_BURST: u64 = 8;
    const PAUSE: Duration = Duration::from_millis(10);

    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http3, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    assert!(server.health().is_ok(), "{:?}", server.health());
    assert_eq!(server.health().edges, 1);

    let faults = server.faults();
    let failed = || faults.udp_reads_failed.load(Ordering::Relaxed);
    let turns = || faults.turns.load(Ordering::Relaxed);
    faults.udp_reads_fail.store(true, Ordering::Relaxed);
    // A datagram, so that the edge has a reason to read the socket. It is
    // no QUIC packet, and a read that fails does not take it.
    let knock = UdpSocket::bind(local()).unwrap();
    knock.send_to(b"knock", addr).unwrap();
    wait_for("the first read to fail", || failed() > 0);

    let (failed_before, turns_before) = (failed(), turns());
    let started = Instant::now();
    std::thread::sleep(Duration::from_millis(300));
    let (failed, turns) = (failed() - failed_before, turns() - turns_before);
    // The edge may have come back to the socket once for each pause that
    // has passed, and once more at each end of the measurement.
    let visits = (started.elapsed().as_nanos() / PAUSE.as_nanos()) as u64 + 2;
    assert!(
        failed <= ERROR_BURST * visits,
        "{failed} reads failed in {turns} turns of the loop, where {visits} visits to the socket \
         may cost {ERROR_BURST} each"
    );
    // And the edge slept between its visits: it did not go round its loop
    // with nothing to do.
    assert!(
        turns <= 10 * visits,
        "{turns} turns of the loop for {visits} visits to the socket"
    );

    // Failing that lasts is in the server's health, with the error.
    wait_for("the failing socket to show in the health", || {
        !server.health().udp.is_empty()
    });
    let health = server.health();
    assert!(!health.is_ok());
    assert_eq!(health.udp.len(), 1, "{health:?}");
    let (edge, listener, error) = &health.udp[0];
    assert_eq!((*edge, *listener), (0, 0));
    assert!(error.contains("a fault the test set"), "{error}");

    // The socket is still read: once its reads work, the health says so.
    faults.udp_reads_fail.store(false, Ordering::Relaxed);
    knock.send_to(b"knock", addr).unwrap();
    wait_for("the health to clear", || server.health().is_ok());

    server.shutdown();
    runtime.shutdown();
}
