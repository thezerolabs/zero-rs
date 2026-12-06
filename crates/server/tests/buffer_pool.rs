//! Integration tests for the per-edge bounded fixed-size TCP buffer pool:
//! configuration checks, whole-pool budget charging, zero blocks held by idle
//! connections, the stop-reading rule under pool exhaustion, forward progress
//! on a single-block pool under pipelining and large exchanges, and TLS output
//! staging through the pool.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server, ServerConfig, ServerError, TlsSettings};
use zr_blob::MemBlobStore;
use zr_client::{Client as NativeClient, Reply as NativeReply};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::ServerName;
use zr_transport::{insecure_client_config, rustls};

const BLOCK: usize = ServerConfig::BUFFER_BLOCK_SIZE;

fn runtime() -> Runtime<Ledger> {
    Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .blobs(MemBlobStore::new())
        .start()
        .unwrap()
}

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    stream
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(2));
    }
}

struct Response {
    status: u16,
    location: Option<String>,
    body: Vec<u8>,
}

fn read_response(reader: &mut BufReader<impl Read>) -> Response {
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).unwrap();
    assert!(n > 0, "connection closed before HTTP status line");
    let status: u16 = status_line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut content_length = 0usize;
    let mut location = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap();
            } else if name.eq_ignore_ascii_case("location") {
                location = Some(value.trim().to_string());
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).unwrap();
    Response {
        status,
        location,
        body,
    }
}

fn health_request(stream: &mut TcpStream, reader: &mut BufReader<TcpStream>) -> u16 {
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n")
        .unwrap();
    read_response(reader).status
}

fn refused(result: Result<Server, ServerError>) -> String {
    match result {
        Err(ServerError::Config(why)) => why,
        Err(other) => panic!("expected config error, got {other:?}"),
        Ok(server) => {
            server.shutdown();
            panic!("expected server start to be refused");
        }
    }
}

fn padded_ask() -> Vec<u8> {
    let fill = "a".repeat(960);
    format!("GET /healthz HTTP/1.1\r\nhost: test\r\nx-fill: {fill}\r\n\r\n").into_bytes()
}

fn ask_and_read_nothing(
    addr: SocketAddr,
    mut full: impl FnMut(Duration) -> bool,
) -> (TcpStream, usize) {
    let ask = padded_ask();
    let batch = ask.repeat(16);
    let mut stream = connect(addr);
    stream.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut written = 0usize;
    let mut moved = Instant::now();
    while !full(moved.elapsed()) && moved.elapsed() < Duration::from_secs(2) {
        assert!(Instant::now() < deadline, "slow socket never filled pool");
        match stream.write(&batch[written % ask.len()..]) {
            Ok(n) => {
                written += n;
                moved = Instant::now();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => panic!("slow socket write failed: {e}"),
        }
    }
    stream.set_nonblocking(false).unwrap();
    (stream, written)
}

fn read_every_answer(mut stream: TcpStream, written: usize) -> (usize, usize) {
    let ask = padded_ask();
    let mut rest = ask[written % ask.len()..].to_vec();
    if rest.len() == ask.len() {
        rest.clear();
    }
    rest.extend_from_slice(b"GET /healthz HTTP/1.1\r\nhost: test\r\nconnection: close\r\n\r\n");
    let sent = written.div_ceil(ask.len()) + 1;
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let mut reader = stream.try_clone().unwrap();
    let answers = std::thread::scope(|scope| {
        let reading = scope.spawn(move || {
            let mut all = Vec::new();
            reader.read_to_end(&mut all).unwrap();
            all
        });
        stream.write_all(&rest).unwrap();
        reading.join().unwrap()
    });
    let ok = b"HTTP/1.1 200 ";
    let answered = answers
        .windows(ok.len())
        .filter(|at| *at == &ok[..])
        .count();
    (sent, answered)
}

#[test]
fn invalid_buffer_pool_configs_are_rejected_and_valid_pools_charge_budget_as_a_whole() {
    let runtime = runtime();

    for small in [1, BLOCK - 1] {
        let why = refused(
            Server::builder(&runtime)
                .listen(Protocol::Http, local())
                .configure(|c| c.buffer_pool = small)
                .start(),
        );
        assert!(why.contains("buffer_pool"), "{why}");
    }

    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|c| {
                c.memory_budget = 2 * BLOCK;
                c.buffer_pool = 3 * BLOCK;
            })
            .start(),
    );
    assert!(
        why.contains("buffer_pool") && why.contains("memory_budget"),
        "{why}"
    );

    let why = refused(
        Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|c| {
                c.edges = 2;
                c.memory_budget = 3 * BLOCK;
                c.buffer_pool = 2 * BLOCK;
            })
            .start(),
    );
    assert!(
        why.contains("buffer_pool") && why.contains("memory_budget"),
        "{why}"
    );

    // Non-multiple rounds down to whole blocks; charge is taken immediately on start.
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .configure(|c| {
            c.edges = 2;
            c.memory_budget = 16 * BLOCK;
            c.buffer_pool = 2 * BLOCK + 512;
        })
        .start()
        .unwrap();
    assert_eq!(server.memory_held(), 4 * BLOCK);
    for edge in server.edge_stats() {
        assert_eq!(edge.pool_blocks_in_use, 0);
        assert_eq!(edge.pool_blocks_peak, 0);
        assert_eq!(edge.pool_read_pauses, 0);
    }
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn many_idle_keep_alive_connections_hold_zero_pool_blocks() {
    const POOL_BLOCKS: usize = 8;
    const HTTP_CONNS: usize = 120;
    const NATIVE_CONNS: usize = 16;

    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .configure(|c| {
            c.edges = 1;
            c.buffer_pool = POOL_BLOCKS * BLOCK;
        })
        .start()
        .unwrap();
    let http_addr = server.addr(Protocol::Http).unwrap();
    let native_addr = server.addr(Protocol::Native).unwrap();
    let pool_bytes = POOL_BLOCKS * BLOCK;
    assert_eq!(server.memory_held(), pool_bytes);

    let big = vec![0x5a; 40 * 1024];
    let mut http_held = Vec::with_capacity(HTTP_CONNS);
    for i in 0..HTTP_CONNS {
        let mut stream = connect(http_addr);
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        assert_eq!(health_request(&mut stream, &mut reader), 200);
        if i % 15 == 0 {
            let head = format!(
                "POST /blobs HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\n\r\n",
                big.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(&big).unwrap();
            let stored = read_response(&mut reader);
            assert_eq!(stored.status, 201);
            let loc = stored.location.expect("missing blob location");
            let get = format!("GET {loc} HTTP/1.1\r\nhost: localhost\r\n\r\n");
            stream.write_all(get.as_bytes()).unwrap();
            let fetched = read_response(&mut reader);
            assert_eq!(fetched.status, 200);
            assert_eq!(fetched.body, big);
        }
        http_held.push((stream, reader));
    }

    let mut native_held = Vec::with_capacity(NATIVE_CONNS);
    let memo = bytes::Bytes::from(vec![b'm'; 40 * 1024]);
    for i in 0..NATIVE_CONNS {
        let mut client = NativeClient::connect(native_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let reply = client.query("balance", "alice", "").unwrap();
        assert!(matches!(reply, NativeReply::Answer { .. }), "{reply:?}");
        if i % 4 == 0 {
            let reply = client.command("memo", "alice", memo.clone()).unwrap();
            assert!(matches!(reply, NativeReply::Accepted { .. }), "{reply:?}");
        }
        native_held.push(client);
    }

    let total = (HTTP_CONNS + NATIVE_CONNS) as u64;
    wait_for("all keep-alive connections open and pool drained", || {
        let stats = &server.edge_stats()[0];
        stats.connections == total
            && stats.pool_blocks_in_use == 0
            && server.memory_held() == pool_bytes
    });
    let stats = &server.edge_stats()[0];
    assert_eq!(stats.connections, total);
    assert_eq!(stats.pool_blocks_in_use, 0);
    assert!((1..=POOL_BLOCKS as u64).contains(&stats.pool_blocks_peak));
    assert_eq!(server.memory_held(), pool_bytes);

    drop(http_held);
    drop(native_held);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn exhausted_pool_stops_reading_keeps_flushing_and_resumes_deferred_sockets() {
    for blocks in [1usize, 2usize] {
        let runtime = runtime();
        let server = Server::builder(&runtime)
            .listen(Protocol::Http, local())
            .configure(|c| {
                c.edges = 1;
                c.memory_budget = 16 << 20;
                c.buffer_pool = blocks * BLOCK;
            })
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Http).unwrap();

        // Warm keep-alive clients already past protocol sniffing before exhaustion.
        let mut warm: Vec<(TcpStream, BufReader<TcpStream>)> = (0..4)
            .map(|_| {
                let mut stream = connect(addr);
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                assert_eq!(health_request(&mut stream, &mut reader), 200);
                (stream, reader)
            })
            .collect();

        // Fill the slow connection's kernel send buffer and every block in the pool.
        let (slow, written) = ask_and_read_nothing(addr, |stalled| {
            stalled >= Duration::from_millis(50)
                && server.edge_stats()[0].pool_blocks_in_use == blocks as u64
        });
        wait_for("pool fully occupied by slow outbound socket", || {
            server.edge_stats()[0].pool_blocks_in_use == blocks as u64
        });
        assert_eq!(
            server.edge_stats()[0].pool_blocks_peak,
            blocks as u64,
            "blocks={blocks}"
        );

        // Send requests on both already-established keep-alive sockets and brand-new sockets.
        let req = b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n";
        for (stream, _) in &mut warm {
            stream.write_all(req).unwrap();
        }
        let mut fresh: Vec<(TcpStream, BufReader<TcpStream>)> = (0..8)
            .map(|_| {
                let mut stream = connect(addr);
                stream.write_all(req).unwrap();
                let reader = BufReader::new(stream.try_clone().unwrap());
                (stream, reader)
            })
            .collect();

        wait_for("edge to pause reading while pool is empty", || {
            server.edge_stats()[0].pool_read_pauses >= 1
        });
        let while_full = &server.edge_stats()[0];
        assert_eq!(while_full.pool_blocks_in_use, blocks as u64);
        assert_eq!(while_full.pool_blocks_peak, blocks as u64);

        // Confirm a deferred socket is actually held back before slow drains.
        fresh[0]
            .0
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut peek = [0u8; 1];
        let err = fresh[0].0.read(&mut peek).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "expected deferred read to stay paused while pool is full, got {err:?}"
        );
        fresh[0]
            .0
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();

        // Drain the slow socket so blocks return; every deferred request must finish cleanly.
        let (sent, answered) = read_every_answer(slow, written);
        assert_eq!(answered, sent, "blocks={blocks}");

        for (stream, reader) in warm.iter_mut().chain(fresh.iter_mut()) {
            assert_eq!(read_response(reader).status, 200, "blocks={blocks}");
            // Follow-up request confirms edge-triggered readability was not lost.
            assert_eq!(health_request(stream, reader), 200, "blocks={blocks}");
        }

        wait_for("all blocks returned after drain", || {
            let stats = &server.edge_stats()[0];
            stats.pool_blocks_in_use == 0 && server.memory_held() == blocks * BLOCK
        });
        let after = &server.edge_stats()[0];
        assert_eq!(after.pool_blocks_in_use, 0, "blocks={blocks}");
        assert_eq!(after.pool_blocks_peak, blocks as u64, "blocks={blocks}");
        assert!(after.pool_read_pauses >= 1, "blocks={blocks}");
        assert_eq!(server.memory_held(), blocks * BLOCK, "blocks={blocks}");

        drop(warm);
        drop(fresh);
        server.shutdown();
        runtime.shutdown();
    }
}

#[test]
fn single_block_pool_completes_large_and_pipelined_exchanges_without_deadlock() {
    let runtime = runtime();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .configure(|c| {
            c.edges = 1;
            c.buffer_pool = BLOCK;
        })
        .start()
        .unwrap();
    let http_addr = server.addr(Protocol::Http).unwrap();
    let native_addr = server.addr(Protocol::Native).unwrap();

    // 100 KiB upload and download over a 16 KiB single-block pool.
    let payload: Vec<u8> = (0..(100 * 1024)).map(|i| (i % 251) as u8).collect();
    let mut stream = connect(http_addr);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let head = format!(
        "POST /blobs HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\n\r\n",
        payload.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&payload).unwrap();
    let stored = read_response(&mut reader);
    assert_eq!(stored.status, 201);
    let loc = stored.location.expect("missing blob location");
    stream
        .write_all(format!("GET {loc} HTTP/1.1\r\nhost: localhost\r\n\r\n").as_bytes())
        .unwrap();
    let fetched = read_response(&mut reader);
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.body, payload);

    // 24 pipelined partition queries totaling > 16 KiB sent in one burst on a 1-block pool.
    let fill = "p".repeat(800);
    let one =
        format!("GET /q/balance?key=alice HTTP/1.1\r\nhost: localhost\r\nx-pad: {fill}\r\n\r\n");
    let burst = one.repeat(24);
    assert!(burst.len() > BLOCK);
    stream.write_all(burst.as_bytes()).unwrap();
    for i in 0..24 {
        let resp = read_response(&mut reader);
        assert_eq!(resp.status, 200, "pipelined response {i}");
    }

    // Large native protocol command (64 KiB) over the same 1-block pool.
    let mut native = NativeClient::connect(native_addr).unwrap();
    native
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let memo = vec![b'z'; 64 * 1024];
    let reply = native.command("memo", "alice", memo).unwrap();
    assert!(matches!(reply, NativeReply::Accepted { .. }), "{reply:?}");

    wait_for("single-block pool idle", || {
        server.edge_stats()[0].pool_blocks_in_use == 0
    });
    let stats = &server.edge_stats()[0];
    assert_eq!(stats.pool_blocks_peak, 1);
    assert_eq!(stats.pool_blocks_in_use, 0);
    assert_eq!(server.memory_held(), BLOCK);

    drop(stream);
    drop(reader);
    drop(native);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn tls_listener_stages_output_in_tiny_pool_and_returns_blocks_when_idle() {
    let runtime = runtime();
    let tls = TlsSettings::self_signed(&["localhost"]).unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Https, local())
        .tls(tls)
        .configure(|c| {
            c.edges = 1;
            c.buffer_pool = 2 * BLOCK;
        })
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();

    let client_cfg: Arc<rustls::ClientConfig> = insecure_client_config(&[b"http/1.1"]);
    let name = ServerName::try_from("localhost").unwrap().to_owned();
    let conn = rustls::ClientConnection::new(client_cfg, name).unwrap();
    let tcp = connect(addr);
    let mut tls_stream = rustls::StreamOwned::new(conn, tcp);

    let payload: Vec<u8> = (0..(48 * 1024)).map(|i| (i % 239) as u8).collect();
    let head = format!(
        "POST /blobs HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\n\r\n",
        payload.len()
    );
    tls_stream.write_all(head.as_bytes()).unwrap();
    tls_stream.write_all(&payload).unwrap();
    tls_stream.flush().unwrap();

    let mut reader = BufReader::new(tls_stream);
    let stored = read_response(&mut reader);
    assert_eq!(stored.status, 201);
    let loc = stored.location.expect("missing blob location");
    reader
        .get_mut()
        .write_all(format!("GET {loc} HTTP/1.1\r\nhost: localhost\r\n\r\n").as_bytes())
        .unwrap();
    reader.get_mut().flush().unwrap();
    let fetched = read_response(&mut reader);
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.body, payload);

    wait_for("TLS pooled output block returned while idle", || {
        server.edge_stats()[0].pool_blocks_in_use == 0
    });
    let stats = &server.edge_stats()[0];
    assert!((1..=2).contains(&stats.pool_blocks_peak));
    assert_eq!(stats.pool_blocks_in_use, 0);
    assert_eq!(server.memory_held(), 2 * BLOCK);

    drop(reader);
    server.shutdown();
    runtime.shutdown();
}
