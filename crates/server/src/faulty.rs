//! A running server with faults that only a test of this crate can switch
//! on: what an edge does when the system fails it.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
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

/// Asks for `/healthz` on a connection of its own and returns the whole
/// answer, head and body.
fn healthz(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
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
        .listen_with_metrics(Protocol::Http, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http3).unwrap();
    let http = server.addr(Protocol::Http).unwrap();
    assert!(server.health().is_ok(), "{:?}", server.health());
    assert_eq!(server.health().edges, 1);

    let faults = server.faults();
    let failed = || faults.udp_reads_failed.load(Ordering::Relaxed);
    let turns = || faults.turns.load(Ordering::Relaxed);
    faults.udp_reads_fail.store(true, Ordering::Relaxed);
    // A datagram, so that the edge has a reason to read the socket. It is
    // no QUIC packet.
    let knock = UdpSocket::bind(local()).unwrap();
    knock.send_to(b"knock", addr).unwrap();
    wait_for("the first read to fail", || failed() > 0);

    let (failed_before, turns_before) = (failed(), turns());
    let started = Instant::now();
    std::thread::sleep(Duration::from_millis(300));
    let (failed_since, turns) = (failed() - failed_before, turns() - turns_before);
    // The edge may have come back to the socket once for each pause that
    // has passed, and once more at each end of the measurement.
    let visits = (started.elapsed().as_nanos() / PAUSE.as_nanos()) as u64 + 2;
    assert!(
        failed_since <= ERROR_BURST * visits,
        "{failed_since} reads failed in {turns} turns of the loop, where {visits} visits to the \
         socket may cost {ERROR_BURST} each"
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
    // `/healthz` says the same. The server still serves, so the answer is
    // 200, and the status is no longer `ok`.
    let answer = healthz(http);
    assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
    assert!(answer.contains("\"status\":\"degraded\""), "{answer}");
    assert!(
        answer.contains(
            "\"edges\":1,\"udp\":[{\"edge\":0,\"listener\":0,\"error\":\"a fault the test set\"}]"
        ),
        "{answer}"
    );

    // The socket is still read: once its reads work, the health says so.
    faults.udp_reads_fail.store(false, Ordering::Relaxed);
    knock.send_to(b"knock", addr).unwrap();
    wait_for("the health to clear", || server.health().is_ok());
    let answer = healthz(http);
    assert!(answer.contains("\"status\":\"ok\""), "{answer}");
    assert!(answer.contains("\"udp\":[]"), "{answer}");
    // Every read that failed was counted, and no more than failed.
    wait_for("the failed reads to be counted", || {
        server.edge_stats()[0].udp_read_errors == failed()
    });

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_edge_whose_poll_fails_is_named_in_the_servers_health() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    assert!(healthz(addr).starts_with("HTTP/1.1 200 "));
    assert!(server.health().is_ok(), "{:?}", server.health());

    // The edge's next poll fails. An edge with nothing to do comes back
    // from its poll within a tenth of a second.
    let faults = server.faults();
    faults.poll_fails.store(true, Ordering::Relaxed);
    wait_for("the edge's poll to fail", || {
        !faults.poll_fails.load(Ordering::Relaxed)
    });
    // It was the only edge, and its listener went with it: the port takes
    // no connection any more, while the process runs on.
    wait_for("the port to stop answering", || {
        TcpStream::connect(addr).is_err()
    });

    // The server knows that the edge ended, and why.
    let deadline = Instant::now() + Duration::from_secs(3);
    while server.health().dead.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let health = server.health();
    assert!(
        !health.is_ok() && health.dead.len() == 1,
        "the only edge has ended and the port takes no connection, and the server's health says \
         nothing of it: {health:?}"
    );
    let (edge, reason) = &health.dead[0];
    assert_eq!(*edge, 0);
    assert!(reason.contains("a fault the test set"), "{reason}");
    assert_eq!(reason, "the edge's poll failed: a fault the test set");
    // Its counts say so too.
    let stats = &server.edge_stats()[0];
    assert!(stats.dead, "{stats:?}");
    assert_eq!(stats.connections, 0);
    server.shutdown();
    runtime.shutdown();
}
