//! What an edge counts of the connections it could not take: those past
//! its limit, and the accepts that failed for want of file descriptors.
//! Over real sockets on the loopback interface.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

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
        assert!(Instant::now() < deadline, "waited 10 s for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A client connection, and what reads its answers.
struct Client {
    stream: TcpStream,
    reader: BufReader<TcpStream>,
}

impl Client {
    fn new(stream: TcpStream) -> Client {
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let reader = BufReader::new(stream.try_clone().unwrap());
        Client { stream, reader }
    }

    fn connect(addr: SocketAddr) -> Client {
        Client::new(TcpStream::connect(addr).unwrap())
    }

    /// Asks for `/healthz` and returns the status of the answer, or `None`
    /// when the connection ended without one.
    fn health(&mut self) -> Option<u16> {
        self.stream
            .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
            .ok()?;
        let mut status = String::new();
        if self.reader.read_line(&mut status).ok()? == 0 {
            return None;
        }
        let mut length = 0;
        loop {
            let mut line = String::new();
            self.reader.read_line(&mut line).ok()?;
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().ok()?;
            }
        }
        let mut body = vec![0; length];
        self.reader.read_exact(&mut body).ok()?;
        status.split(' ').nth(1)?.parse().ok()
    }
}

#[test]
fn a_connection_past_the_edges_limit_is_closed_and_counted() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|config| {
            config.edges = 1;
            config.max_connections = 2;
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let at_limit = || server.edge_stats()[0].closed_at_limit;

    let mut held: Vec<Client> = (0..2).map(|_| Client::connect(addr)).collect();
    for client in &mut held {
        assert_eq!(client.health(), Some(200));
    }
    assert_eq!(at_limit(), 0);
    // Each connection past the limit is closed as soon as it is taken in,
    // with nothing sent, and counted once.
    for counted in 1..=3 {
        let mut past = Client::connect(addr);
        assert_eq!(
            past.health(),
            None,
            "a connection past the limit was served"
        );
        wait_for("the connection past the limit to be counted", || {
            at_limit() == counted
        });
    }
    // The connections held are not disturbed by it.
    for client in &mut held {
        assert_eq!(client.health(), Some(200));
    }
    // When one of them ends there is room for one more.
    drop(held.pop());
    wait_for("the edge to see the connection end", || {
        server.edge_stats()[0].connections == 1
    });
    let mut again = Client::connect(addr);
    assert_eq!(again.health(), Some(200));
    assert_eq!(at_limit(), 3);
    assert_eq!(server.edge_stats()[0].accept_errors, 0);
    server.shutdown();
    runtime.shutdown();
}

/// Set in the process that runs the test of failed accepts, which is
/// started with a low limit of open files so that it can use them all up
/// without taking any from the tests beside it.
#[cfg(unix)]
const LOW_LIMIT: &str = "ZR_EDGE_COUNTS_LOW_LIMIT";

/// The error a call that would make a file descriptor returns when the
/// process has as many as it may, on Linux and on macOS.
#[cfg(unix)]
const EMFILE: i32 = 24;

#[cfg(unix)]
#[test]
fn an_accept_that_fails_for_want_of_file_descriptors_is_counted_and_tried_again() {
    const NAME: &str =
        "an_accept_that_fails_for_want_of_file_descriptors_is_counted_and_tried_again";
    if std::env::var_os(LOW_LIMIT).is_none() {
        // The limit is lowered for that process alone, by the shell that
        // starts it.
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("ulimit -n 256 && exec \"$0\" \"$@\"")
            .arg(std::env::current_exe().unwrap())
            .args([NAME, "--exact", "--test-threads=1", "--nocapture"])
            .env(LOW_LIMIT, "1")
            .output()
            .unwrap();
        let (out, errors) = (
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            output.status.success() && out.contains("1 passed"),
            "{NAME}, run with a limit of 256 open files:\n{out}\n{errors}"
        );
        return;
    }
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|config| {
            config.edges = 1;
            config.max_connections = 16;
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Http).unwrap();
    let failed = || server.edge_stats()[0].accept_errors;
    assert_eq!(failed(), 0);

    // Every file descriptor the process may have is taken, and one is given
    // back for the client's end of the connection.
    let mut taken = Vec::new();
    loop {
        match std::fs::File::open("/dev/null") {
            Ok(file) => taken.push(file),
            Err(e) if e.raw_os_error() == Some(EMFILE) => break,
            Err(e) => panic!("opening /dev/null: {e}"),
        }
        assert!(
            taken.len() < 4096,
            "the limit of open files was not lowered"
        );
    }
    drop(taken.pop());
    let stream = TcpStream::connect(addr).unwrap();
    // The system has made the connection, and the edge has no descriptor
    // to take it with.
    wait_for("an accept to fail and be counted", || failed() >= 1);
    assert_eq!(server.edge_stats()[0].connections, 0);
    // Once there are descriptors again, the edge takes the connection that
    // waited and serves it.
    drop(taken);
    let mut client = Client::new(stream);
    match client.health() {
        Some(status) => assert_eq!(status, 200),
        None if cfg!(target_os = "macos") => {
            // macOS XNU aborts the dequeued socket inside `accept(2)` on
            // EMFILE instead of leaving it in the listen backlog; confirm the
            // edge recovers and serves a fresh connection once descriptors
            // return.
            let mut fresh = Client::connect(addr);
            assert_eq!(fresh.health(), Some(200));
        }
        None => panic!("expected the waited connection to be served (200), got EOF"),
    }
    assert_eq!(server.edge_stats()[0].closed_at_limit, 0);
    server.shutdown();
    runtime.shutdown();
}
