//! Real-socket integration tests for partition-affine native connection
//! attachment (`attach_to_partitions`): dock hand-over, zero cross-thread
//! hand-offs and wake-ups, TLS attachment, capacity limits, per-edge/address
//! accounting, resident failure recovery, graceful shutdown, second-server
//! port reuse, anti-starvation under saturated hand-out, adoption timer
//! reset, bounded commit latency under saturated budgets, and check-factory
//! sizing/change delivery.

#![forbid(unsafe_code)]

use std::any::Any;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use zero_rs_server::{
    Check, CheckCtx, Checks, ClientAuth, EdgeFailure, Protocol, Server, ServerConfig, Slot,
    TlsSettings, Verdict,
};
use zr_core::{BlobRef, PartitionId, Refusal, RefusalCode, Timestamp};
use zr_gateway::{Changed, Ends, Message, Outbound, Reply};
use zr_runtime::{Handle, Runtime};
use zr_testkit::Ledger;
use zr_transport::pki_types::pem::PemObject;
use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zr_transport::rustls::{self, ClientConnection, StreamOwned};
use zr_wire::ClientEvent;
use zr_wire::frame::{
    self, Attached, ClientHello, Direction, FrameDecoder, FrameLimits, OutboundBatch, ServerHello,
};

const DEADLINE: Duration = Duration::from_secs(10);
const CLIENT_MAX_FRAME: u32 = 1 << 20;

fn local() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

/// Finds a short ASCII routing key owned by `target` partition.
fn key_for(handle: &Handle<Ledger>, target: PartitionId) -> String {
    for i in 0..10_000u32 {
        let key = format!("acct-{i}");
        if handle.partition_of(key.as_bytes()) == target {
            return key;
        }
    }
    panic!("could not find routing key for partition {target}");
}

/// Parsed server-to-client native wire event.
#[derive(Debug)]
enum WireItem {
    Hello(ServerHello),
    Attached(Attached),
    Outbound(Outbound),
    GoAway { code: RefusalCode, detail: String },
    Eof,
}

/// Synchronous native wire test client working identically over plain TCP and
/// TLS (`StreamOwned<ClientConnection, TcpStream>`).
struct WireConn<S: Read + Write> {
    stream: S,
    decoder: FrameDecoder,
    limits: FrameLimits,
    queued: VecDeque<WireItem>,
    buf: Vec<u8>,
}

impl WireConn<TcpStream> {
    fn connect(addr: SocketAddr) -> WireConn<TcpStream> {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_nodelay(true).unwrap();
        stream.set_read_timeout(Some(DEADLINE)).unwrap();
        stream.set_write_timeout(Some(DEADLINE)).unwrap();
        WireConn::new(stream)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) {
        self.stream.set_read_timeout(timeout).unwrap();
    }
}

impl WireConn<StreamOwned<ClientConnection, TcpStream>> {
    fn connect_tls(addr: SocketAddr) -> WireConn<StreamOwned<ClientConnection, TcpStream>> {
        let cfg = zr_transport::insecure_client_config(&[zr_wire::ALPN]);
        let name = ServerName::try_from("localhost").unwrap();
        let conn = ClientConnection::new(cfg, name).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(DEADLINE)).unwrap();
        tcp.set_write_timeout(Some(DEADLINE)).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        // Complete the TLS 1.3 handshake before handing over to native wire framing.
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        WireConn::new(tls)
    }

    fn connect_mtls(
        addr: SocketAddr,
        server_cert: &CertificateDer<'static>,
        client_cert: CertificateDer<'static>,
        client_key: PrivateKeyDer<'static>,
    ) -> WireConn<StreamOwned<ClientConnection, TcpStream>> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(server_cert.clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![client_cert], client_key)
            .unwrap();
        cfg.alpn_protocols = vec![zr_wire::ALPN.to_vec()];
        let name = ServerName::try_from("localhost").unwrap();
        let conn = ClientConnection::new(Arc::new(cfg), name).unwrap();
        let tcp = TcpStream::connect(addr).unwrap();
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(DEADLINE)).unwrap();
        tcp.set_write_timeout(Some(DEADLINE)).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock).unwrap();
        }
        WireConn::new(tls)
    }
}

impl<S: Read + Write> WireConn<S> {
    fn new(stream: S) -> WireConn<S> {
        let limits = FrameLimits {
            max_frame: CLIENT_MAX_FRAME as usize,
            ..FrameLimits::default()
        };
        WireConn {
            stream,
            decoder: FrameDecoder::new(Direction::ToClient, limits),
            limits,
            queued: VecDeque::new(),
            buf: vec![0u8; 64 * 1024],
        }
    }

    fn send_raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).unwrap();
        self.stream.flush().unwrap();
    }

    fn hello(&mut self, capabilities: u32) -> ServerHello {
        let mut out = zr_wire::PREFACE.to_vec();
        let hello = ClientHello {
            version: zr_wire::VERSION,
            capabilities,
            max_frame: CLIENT_MAX_FRAME,
        };
        frame::put_ping(&mut out, &hello.encode()).unwrap();
        self.send_raw(&out);
        match self.next_item().unwrap() {
            WireItem::Hello(h) => h,
            other => panic!("expected HELLO, got {other:?}"),
        }
    }

    fn attach(&mut self, partition: PartitionId) -> Attached {
        let mut out = Vec::new();
        frame::put_attach(&mut out, partition).unwrap();
        self.send_raw(&out);
        match self.next_item().unwrap() {
            WireItem::Attached(a) => a,
            other => panic!("expected ATTACHED, got {other:?}"),
        }
    }

    fn hello_and_attach(&mut self, partition: PartitionId) -> (ServerHello, Attached) {
        let hello = self.hello(frame::CAP_AFFINE);
        assert_ne!(
            hello.capabilities & frame::CAP_AFFINE,
            0,
            "server must advertise CAP_AFFINE when attach_to_partitions is on"
        );
        let attached = self.attach(partition);
        (hello, attached)
    }

    fn send_message(&mut self, msg: &Message) {
        let mut out = Vec::new();
        frame::put_message(&mut out, msg, usize::MAX).unwrap();
        self.send_raw(&out);
    }

    fn command(&mut self, request: u64, name: &str, key: &str, payload: &[u8]) -> Outbound {
        let msg = Message::command(request, name.to_string(), key.to_string(), payload.to_vec());
        self.send_message(&msg);
        self.next_outbound()
    }

    fn query(&mut self, request: u64, name: &str, key: &str) -> Outbound {
        let msg = Message::query(request, name.to_string(), key.to_string(), Vec::new());
        self.send_message(&msg);
        self.next_outbound()
    }

    fn subscribe(&mut self, request: u64, key: &str) -> Outbound {
        let msg = Message::subscribe(request, key.to_string());
        self.send_message(&msg);
        self.next_outbound()
    }

    fn next_outbound(&mut self) -> Outbound {
        match self.next_item().unwrap() {
            WireItem::Outbound(out) => out,
            other => panic!("expected OUTBOUND, got {other:?}"),
        }
    }

    fn next_item(&mut self) -> io::Result<WireItem> {
        loop {
            if let Some(item) = self.queued.pop_front() {
                return Ok(item);
            }
            let n = match self.stream.read(&mut self.buf) {
                Ok(0) => return Ok(WireItem::Eof),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            let mut input = &self.buf[..n];
            while let Some(got) = self.decoder.decode(&mut input).unwrap() {
                match got.kind {
                    frame::HELLO => {
                        let h = ServerHello::parse(&got.body).unwrap();
                        self.queued.push_back(WireItem::Hello(h));
                    }
                    frame::ATTACHED => {
                        let a = Attached::parse(&got.body).unwrap();
                        self.queued.push_back(WireItem::Attached(a));
                    }
                    frame::OUTBOUND_BATCH => {
                        let batch = OutboundBatch::parse(got, &self.limits).unwrap();
                        for entry in batch {
                            self.queued.push_back(WireItem::Outbound(entry.unwrap()));
                        }
                    }
                    _ => match ClientEvent::parse(got).unwrap() {
                        ClientEvent::Outbound(out) => {
                            self.queued.push_back(WireItem::Outbound(out))
                        }
                        ClientEvent::Pong(_) => {}
                        ClientEvent::GoAway { code, detail } => {
                            self.queued.push_back(WireItem::GoAway { code, detail });
                        }
                    },
                }
            }
        }
    }
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let stop = Instant::now() + DEADLINE;
    while !cond() {
        assert!(Instant::now() < stop, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn attach_disabled_by_default_refuses_attach_and_leaves_zero_residents() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| c.edges = 1)
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    assert!(!server.config().attach_to_partitions);
    assert_eq!(
        server.config().max_attached,
        ServerConfig::DEFAULT_MAX_ATTACHED
    );
    assert!(server.resident_stats().is_empty());

    let addr = server.addr(Protocol::Native).unwrap();
    let mut client = WireConn::connect(addr);
    let hello = client.hello(frame::CAP_AFFINE);
    assert_eq!(
        hello.capabilities & frame::CAP_AFFINE,
        0,
        "default config must not advertise CAP_AFFINE"
    );
    let out = client.command(1, "deposit", "alice", b"5");
    assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");

    // Sending an unsolicited ATTACH when CAP_AFFINE was not negotiated is
    // rejected as an unknown frame type with GOAWAY(BadMessage) and closes.
    let mut unsolicited = WireConn::connect(addr);
    let hello2 = unsolicited.hello(frame::CAP_AFFINE);
    assert_eq!(hello2.capabilities & frame::CAP_AFFINE, 0);
    let mut raw_attach = Vec::new();
    frame::put_attach(&mut raw_attach, 0).unwrap();
    unsolicited.send_raw(&raw_attach);
    match unsolicited.next_item().unwrap() {
        WireItem::GoAway { code, .. } => assert_eq!(code, RefusalCode::BadMessage),
        other => panic!("expected GOAWAY(BadMessage) on unsolicited ATTACH, got {other:?}"),
    }
    assert!(matches!(
        unsolicited.next_item(),
        Ok(WireItem::Eof) | Err(_)
    ));

    drop(client);
    drop(unsolicited);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_command_on_an_attached_connection_crosses_no_thread_and_wakes_none() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    // Attached client on partition 0.
    let mut attached = WireConn::connect(addr);
    let (_hello, ans) = attached.hello_and_attach(0);
    assert!(ans.is_ok(), "attach must succeed: {ans:?}");
    assert_eq!(ans.partition, 0);
    assert_eq!(ans.max_frame, Some(frame::ATTACHED_MAX_FRAME as u64));
    assert_eq!(ans.max_blob_frame, Some(0));
    assert_eq!(
        ans.max_batch_frame,
        Some(frame::ATTACHED_MAX_BATCH_FRAME as u64)
    );

    // Warm up one command so the initial attach wake-up has settled.
    let warm = attached.command(1, "deposit", &key0, b"1");
    assert!(matches!(warm.reply, Reply::Accepted { .. }), "{warm:?}");

    // The claim: 20 sequential commands on the attached connection cross 0
    // threads and issue 0 cross-thread wake-ups.
    let before = handle.path_counts(0);
    for req in 2..=21 {
        let out = attached.command(req, "deposit", &key0, b"1");
        assert_eq!(out.request, req);
        assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
    }
    let after = handle.path_counts(0);
    assert_eq!(
        after.total_handoffs() - before.total_handoffs(),
        0,
        "attached commands must cross 0 threads: before={before:?} after={after:?}"
    );
    assert_eq!(
        after.total_wakeups() - before.total_wakeups(),
        0,
        "attached commands must issue 0 wake-ups: before={before:?} after={after:?}"
    );

    // Control in the same test: one command on an ordinary (unattached)
    // connection crosses 2 threads (request + answer) and wakes at most 2.
    let mut ordinary = WireConn::connect(addr);
    let _ = ordinary.hello(0);
    let before_ord = handle.path_counts(0);
    let ord = ordinary.command(1, "deposit", &key0, b"1");
    assert!(matches!(ord.reply, Reply::Accepted { .. }), "{ord:?}");
    let after_ord = handle.path_counts(0);
    assert_eq!(
        after_ord.total_handoffs() - before_ord.total_handoffs(),
        2,
        "ordinary command must record 2 hand-offs (request + answer): before={before_ord:?} after={after_ord:?}"
    );
    assert!(
        after_ord.total_wakeups() - before_ord.total_wakeups() <= 2,
        "ordinary command wakes at most 2 threads"
    );

    let rstats = server.resident_stats();
    assert_eq!(rstats.len(), 2);
    assert_eq!(rstats[0].partition, 0);
    assert_eq!(rstats[0].attached, 1);
    assert_eq!(rstats[0].foreign, 0);
    assert!(rstats[0].take_in_turns > 0);
    assert!(rstats[0].hand_out_turns > 0);
    assert!(!rstats[0].dead);
    assert!(rstats[0].latency.count >= 21);

    drop(attached);
    drop(ordinary);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_connection_is_handed_over_with_what_it_had_read() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    // Pipeline PREFACE + HELLO + ATTACH(0) + deposit(10) + query(balance) in
    // one TCP write so the edge reads the commands before hand-over.
    let mut client = WireConn::connect(addr);
    let mut wire = zr_wire::PREFACE.to_vec();
    let hello = ClientHello {
        version: zr_wire::VERSION,
        capabilities: frame::CAP_AFFINE,
        max_frame: CLIENT_MAX_FRAME,
    };
    frame::put_ping(&mut wire, &hello.encode()).unwrap();
    frame::put_attach(&mut wire, 0).unwrap();
    frame::put_message(
        &mut wire,
        &Message::command(1, "deposit", key0.clone(), b"10".to_vec()),
        usize::MAX,
    )
    .unwrap();
    frame::put_message(
        &mut wire,
        &Message::query(2, "balance", key0.clone(), Vec::new()),
        usize::MAX,
    )
    .unwrap();
    client.send_raw(&wire);

    let h = match client.next_item().unwrap() {
        WireItem::Hello(h) => h,
        other => panic!("expected HELLO, got {other:?}"),
    };
    assert_ne!(h.capabilities & frame::CAP_AFFINE, 0);
    let att = match client.next_item().unwrap() {
        WireItem::Attached(a) => a,
        other => panic!("expected ATTACHED, got {other:?}"),
    };
    assert!(att.is_ok(), "{att:?}");
    let r1 = client.next_outbound();
    assert_eq!(r1.request, 1);
    match r1.reply {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"10"),
        other => panic!("expected Accepted(10), got {other:?}"),
    }
    let r2 = client.next_outbound();
    assert_eq!(r2.request, 2);
    match r2.reply {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"10"),
        other => panic!("expected Answer(10), got {other:?}"),
    }

    drop(client);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn attach_past_a_partitions_places_is_refused_and_the_connection_serves_on() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.max_attached = 2;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    let mut c1 = WireConn::connect(addr);
    assert!(c1.hello_and_attach(0).1.is_ok());
    let mut c2 = WireConn::connect(addr);
    assert!(c2.hello_and_attach(0).1.is_ok());

    // 3rd attach exceeds max_attached = 2: refused Overloaded, serves on as ordinary.
    let mut c3 = WireConn::connect(addr);
    let (_h, refused) = c3.hello_and_attach(0);
    assert_eq!(refused.refusal, Some(RefusalCode::Overloaded));
    let out = c3.command(1, "deposit", "alice", b"7");
    assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");

    // Closing c1 frees one place so c4 attaches cleanly.
    drop(c1);
    wait_until("resident 0 attached count drops to 1", || {
        server.resident_stats()[0].attached == 1
    });

    let mut c4 = WireConn::connect(addr);
    assert!(c4.hello_and_attach(0).1.is_ok());
    let out4 = c4.command(1, "deposit", "alice", b"3");
    match out4.reply {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"10"),
        other => panic!("expected Accepted(10), got {other:?}"),
    }

    drop(c2);
    drop(c3);
    drop(c4);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn an_attached_connection_stays_counted_at_its_edge_and_its_address_until_it_ends() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.max_connections = 2;
            c.max_connections_per_address = Some(2);
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    let mut c1 = WireConn::connect(addr);
    assert!(c1.hello_and_attach(0).1.is_ok());
    let mut c2 = WireConn::connect(addr);
    assert!(c2.hello_and_attach(0).1.is_ok());

    wait_until("edge counts 2 lent connections", || {
        let stats = server.edge_stats();
        let zr1 = stats[0]
            .protocols
            .iter()
            .find(|p| p.name == "zr1")
            .unwrap()
            .open;
        server.edge_lent() == [2] && stats[0].connections == 2 && zr1 == 2
    });

    // 3rd connection from loopback must be rejected immediately because the 2
    // lent attached connections still hold both the edge and address slots.
    let mut c3 = WireConn::connect(addr);
    let mut probe = zr_wire::PREFACE.to_vec();
    let hello = ClientHello {
        version: zr_wire::VERSION,
        capabilities: 0,
        max_frame: CLIENT_MAX_FRAME,
    };
    frame::put_ping(&mut probe, &hello.encode()).unwrap();
    let _ = c3.stream.write_all(&probe);
    let mut byte = [0u8; 1];
    let closed_or_err = match c3.stream.read(&mut byte) {
        Ok(0) | Err(_) => true,
        Ok(_) => false,
    };
    assert!(closed_or_err, "3rd connection must be closed at limit");
    drop(c3);

    // Dropping c1 returns its ticket (source + label) back to the edge.
    drop(c1);
    wait_until("edge reclaims ticket from c1", || {
        let stats = server.edge_stats();
        let zr1 = stats[0]
            .protocols
            .iter()
            .find(|p| p.name == "zr1")
            .unwrap()
            .open;
        server.edge_lent() == [1] && stats[0].connections == 1 && zr1 == 1
    });

    // A 4th connection from loopback now succeeds (proving both max_connections
    // and max_connections_per_address were released via ReturnTicket).
    let mut c4 = WireConn::connect(addr);
    let _ = c4.hello(frame::CAP_AFFINE);
    let out = c4.command(1, "deposit", "bob", b"4");
    assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");

    drop(c2);
    drop(c4);
    wait_until("edge counts return to zero", || {
        let stats = server.edge_stats();
        let zr1 = stats[0]
            .protocols
            .iter()
            .find(|p| p.name == "zr1")
            .unwrap()
            .open;
        server.edge_lent() == [0] && stats[0].connections == 0 && zr1 == 0
    });

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_command_for_another_partition_on_an_attached_connection_is_carried_out_and_counted() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key1 = key_for(&handle, 1);

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    // Attach to partition 0, then send a command and query owned by partition 1.
    let mut client = WireConn::connect(addr);
    assert!(client.hello_and_attach(0).1.is_ok());

    let out1 = client.command(1, "deposit", &key1, b"42");
    match out1.reply {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"42"),
        other => panic!("expected Accepted(42), got {other:?}"),
    }
    let out2 = client.query(2, "balance", &key1);
    match out2.reply {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"42"),
        other => panic!("expected Answer(42), got {other:?}"),
    }

    let rstats = server.resident_stats();
    assert_eq!(
        rstats[0].foreign, 2,
        "resident 0 must count both foreign-partition requests: {rstats:?}"
    );

    drop(client);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_client_that_does_not_read_holds_up_no_other_connection_and_no_commit() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.wire.write_timeout = 30_000_000_000;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    // Slow attached client subscribes and then stops reading completely.
    let mut slow = WireConn::connect(addr);
    assert!(slow.hello_and_attach(0).1.is_ok());
    let sub = slow.subscribe(1, "firehose");
    assert!(matches!(sub.reply, Reply::Subscribed { .. }), "{sub:?}");

    // Fast attached client on the same partition.
    let mut fast = WireConn::connect(addr);
    assert!(fast.hello_and_attach(0).1.is_ok());

    // Blast large signals to fill the slow subscriber's output and kernel buffer.
    let handle = runtime.handle();
    let stop_flood = Arc::new(AtomicBool::new(false));
    let flood_flag = stop_flood.clone();
    let payload = bytes::Bytes::from(vec![b'x'; 8 * 1024]);
    let producer = thread::spawn(move || {
        while !flood_flag.load(Ordering::Relaxed) {
            drop(handle.signal("firehose", payload.clone()));
            thread::sleep(Duration::from_micros(200));
        }
    });

    // Give the flood a brief moment to build outbound pressure on `slow`.
    thread::sleep(Duration::from_millis(50));

    // Fast client commits 20 commands cleanly without stalling.
    for req in 1..=20u64 {
        let out = fast.command(req, "deposit", "fast-acct", b"1");
        assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
    }

    stop_flood.store(true, Ordering::Relaxed);
    producer.join().unwrap();
    drop(slow);
    drop(fast);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn over_tls_the_edge_makes_the_handshake_and_the_partitions_thread_makes_none() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    let tls = TlsSettings::self_signed(&["localhost"]).unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .tls(tls)
        .listen(Protocol::Https, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();

    // Handshake completes on the edge over ALPN zr1, then attaches to partition 0.
    let mut client = WireConn::connect_tls(addr);
    let (_hello, ans) = client.hello_and_attach(0);
    assert!(ans.is_ok(), "TLS attach must succeed: {ans:?}");

    // Warm up one command, then prove 10 encrypted commands on the attached
    // TLS connection cross 0 threads and wake 0 threads.
    let warm = client.command(1, "deposit", &key0, b"1");
    assert!(matches!(warm.reply, Reply::Accepted { .. }), "{warm:?}");

    let before = handle.path_counts(0);
    for req in 2..=11 {
        let out = client.command(req, "deposit", &key0, b"2");
        assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
    }
    let after = handle.path_counts(0);
    assert_eq!(
        after.total_handoffs() - before.total_handoffs(),
        0,
        "attached TLS commands must cross 0 threads: before={before:?} after={after:?}"
    );
    assert_eq!(
        after.total_wakeups() - before.total_wakeups(),
        0,
        "attached TLS commands must issue 0 wake-ups: before={before:?} after={after:?}"
    );
    assert_eq!(server.resident_stats()[0].attached, 1);

    drop(client);
    server.shutdown();
    runtime.shutdown();
}

struct PanicOnChange {
    target: usize,
    mine: usize,
}

impl Check for PanicOnChange {
    fn name(&self) -> &'static str {
        "panic-on-change"
    }

    fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn change(&mut self, change: &dyn Any, _wall: Timestamp) -> Changed {
        if change.downcast_ref::<PanicNow>().is_some() && self.mine == self.target {
            panic!("intentional resident check panic for test");
        }
        Changed::NotMine
    }
}

struct PanicNow;

struct PanicOnCommand {
    trigger: &'static str,
}

impl Check for PanicOnCommand {
    fn name(&self) -> &'static str {
        "panic-on-command"
    }

    fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        if message.name_str() == self.trigger {
            panic!("intentional attached check panic for test");
        }
        Verdict::Pass
    }
}

#[test]
fn a_resident_that_dies_closes_its_connections_and_gives_back_their_places() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.max_connections = 2;
        })
        .checks_with_total(|index, _| {
            Checks::new().with(
                Slot::Custom,
                Box::new(PanicOnChange {
                    target: 1,
                    mine: index,
                }),
            )
        })
        .listen(Protocol::Native, local())
        .listen(Protocol::Http, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();
    let http_addr = server.addr(Protocol::Http).unwrap();

    let mut c1 = WireConn::connect(addr);
    assert!(c1.hello_and_attach(0).1.is_ok());
    let mut c2 = WireConn::connect(addr);
    assert!(c2.hello_and_attach(0).1.is_ok());

    wait_until("2 lent connections before resident panic", || {
        server.edge_lent() == [2] && server.resident_stats()[0].attached == 2
    });

    // Trigger resident-level panic outside any connection via Check::change on Resident 0.
    let _ = server.change_checks(PanicNow);

    // Both attached connections must be closed by Resident 0's drop.
    assert!(matches!(c1.next_item(), Ok(WireItem::Eof) | Err(_)));
    assert!(matches!(c2.next_item(), Ok(WireItem::Eof) | Err(_)));
    drop(c1);
    drop(c2);

    wait_until("resident 0 marked dead and lent places reclaimed", || {
        let rs = server.resident_stats();
        let health = server.health();
        rs[0].dead
            && rs[0].attached == 0
            && !health.is_ok()
            && health.dead.iter().any(|(idx, _)| *idx == 1)
            && server.edge_lent() == [0]
            && server.edge_stats()[0].connections == 0
    });

    // HTTP /healthz reports 503 stopped once any resident has died.
    let mut http = TcpStream::connect(http_addr).unwrap();
    http.set_read_timeout(Some(DEADLINE)).unwrap();
    http.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut resp = String::new();
    http.read_to_string(&mut resp).unwrap();
    assert!(
        resp.starts_with("HTTP/1.1 503 "),
        "expected /healthz 503 after resident panic, got: {resp}"
    );
    assert!(
        resp.contains("\"status\":\"stopped\""),
        "expected stopped status in /healthz body, got: {resp}"
    );

    // Partition 0's engine is still alive: an ordinary connection trying to
    // attach to partition 0 gets Stopped and continues serving on the edge.
    let mut c3 = WireConn::connect(addr);
    let (_h, ans) = c3.hello_and_attach(0);
    assert_eq!(ans.refusal, Some(RefusalCode::Stopped));
    let out = c3.command(1, "deposit", &key0, b"9");
    assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");

    // Partition 1's resident is unaffected and still accepts attachments.
    let mut c4 = WireConn::connect(addr);
    assert!(c4.hello_and_attach(1).1.is_ok());

    drop(c3);
    drop(c4);
    server.shutdown();
    runtime.shutdown();
}

struct HoldAndPanic;

struct BarrierPanicCheck {
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<Option<mpsc::Receiver<()>>>,
}

impl Check for BarrierPanicCheck {
    fn name(&self) -> &'static str {
        "barrier-panic"
    }

    fn check(&mut self, _: &mut Message, _: &CheckCtx<'_>) -> Verdict {
        Verdict::Pass
    }

    fn change(&mut self, change: &dyn Any, _wall: Timestamp) -> Changed {
        if change.downcast_ref::<HoldAndPanic>().is_some() {
            if let Some(tx) = self.entered.lock().unwrap().take() {
                let _ = tx.send(());
            }
            if let Some(rx) = self.release.lock().unwrap().take() {
                let _ = rx.recv_timeout(DEADLINE);
            }
            panic!("panic while another connection waits in dock");
        }
        Changed::NotMine
    }
}

#[test]
fn a_connection_waiting_in_the_dock_when_the_resident_ends_is_closed() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let entered_slot = Arc::new(Mutex::new(Some(entered_tx)));
    let release_slot = Arc::new(Mutex::new(Some(release_rx)));

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .checks_with_total(move |index, _total| {
            if index == 1 {
                Checks::new().with(
                    Slot::Custom,
                    Box::new(BarrierPanicCheck {
                        entered: Mutex::new(entered_slot.lock().unwrap().take()),
                        release: Mutex::new(release_slot.lock().unwrap().take()),
                    }),
                )
            } else {
                Checks::new()
            }
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    // Connection A attaches to partition 0.
    let mut ca = WireConn::connect(addr);
    assert!(ca.hello_and_attach(0).1.is_ok());

    // Pause Resident 0 outside any connection via Check::change.
    let changer = std::thread::scope(|scope| {
        let h = scope.spawn(|| server.change_checks(HoldAndPanic));
        entered_rx
            .recv_timeout(DEADLINE)
            .expect("resident 0 did not enter barrier change");

        // While partition 0 is paused inside take_in, Connection B sends ATTACH(0).
        // The edge hands Connection B into dock[0], where it waits unadopted.
        let mut cb = WireConn::connect(addr);
        let _ = cb.hello(frame::CAP_AFFINE);
        let mut attach_frame = Vec::new();
        frame::put_attach(&mut attach_frame, 0).unwrap();
        cb.send_raw(&attach_frame);

        wait_until("Connection B docked while Resident 0 paused", || {
            server.edge_lent() == [2]
        });

        // Release Resident 0 so it panics: Drop must close dock[0] and drop
        // Connection B without sending ATTACHED, returning both places to the edge.
        release_tx.send(()).unwrap();

        assert!(matches!(ca.next_item(), Ok(WireItem::Eof) | Err(_)));
        assert!(
            matches!(cb.next_item(), Ok(WireItem::Eof) | Err(_)),
            "waiting docked connection must close when resident dies"
        );

        drop(ca);
        drop(cb);
        h.join().unwrap()
    });
    let _ = changer;
    wait_until("both places returned after dock close", || {
        server.resident_stats()[0].dead && server.edge_lent() == [0]
    });

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn shutdown_tells_attached_connections_and_ends_within_the_grace() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let grace = Duration::from_secs(2);
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.shutdown_grace = grace;
            c.linger = grace;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    let mut client = WireConn::connect(addr);
    assert!(client.hello_and_attach(0).1.is_ok());
    let out = client.command(1, "deposit", "alice", b"5");
    assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");

    let start = Instant::now();
    let shutdown = thread::spawn(move || server.shutdown());

    match client.next_item().unwrap() {
        WireItem::GoAway { code, .. } => assert_eq!(code, RefusalCode::ShuttingDown),
        other => panic!("expected GOAWAY(ShuttingDown), got {other:?}"),
    }
    drop(client);
    shutdown.join().unwrap();
    assert!(
        start.elapsed() < grace,
        "shutdown took {:?}, expected well under grace {:?}",
        start.elapsed(),
        grace
    );

    runtime.shutdown();
}

#[test]
fn a_server_whose_runtime_has_too_few_ports_for_its_residents_does_not_start() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .configure(|c| c.max_edges = 2)
        .start()
        .unwrap();

    // Needs 2 resident ports + 1 edge port = 3 > max_edges (2).
    let err = match Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .start()
    {
        Ok(server) => {
            server.shutdown();
            panic!("expected start refusal when max_edges is too small");
        }
        Err(err) => err.to_string(),
    };
    assert!(
        err.contains("max_edges"),
        "startup error must name max_edges, got: {err}"
    );

    // Partial start rollback must leave no resident mounted and return lent ports.
    let ok = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = false;
        })
        .listen(Protocol::Native, local())
        .start()
        .expect("failed start must not block an ordinary server if slots remain");
    ok.shutdown();
    runtime.shutdown();
}

#[test]
fn a_second_server_on_the_same_runtime_attaches_again() {
    // Tight max_edges = 4: 2 reusable resident ports + 1 edge port for server 1
    // + 1 edge port for server 2. Server 2 can only start if Server 1 cleanly
    // returned both lent resident ports on shutdown.
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .configure(|c| c.max_edges = 4)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    // Server 1 attaches a client, deposits 100, and leaves an active
    // subscription on key0 before shutting down.
    let server1 = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.shutdown_grace = Duration::from_millis(100);
            c.linger = Duration::from_millis(100);
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let mut c1 = WireConn::connect(server1.addr(Protocol::Native).unwrap());
    assert!(c1.hello_and_attach(0).1.is_ok());
    let dep = c1.command(1, "deposit", &key0, b"100");
    assert!(matches!(dep.reply, Reply::Accepted { .. }), "{dep:?}");
    let sub = c1.subscribe(2, &key0);
    assert!(matches!(sub.reply, Reply::Subscribed { .. }), "{sub:?}");
    server1.shutdown();
    drop(c1);

    // Emit signals for the old subscription before and during Server 2 start.
    for _ in 0..8 {
        let _ = handle
            .signal(key0.as_str(), bytes::Bytes::from_static(b"stale-push"))
            .wait();
    }

    // Server 2 reuses the lent resident ports with bumped lending generation.
    let server2 = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .start()
        .expect("server 2 must reuse returned resident ports within max_edges = 4");
    let mut c2 = WireConn::connect(server2.addr(Protocol::Native).unwrap());
    assert!(c2.hello_and_attach(0).1.is_ok());

    // Emit more signals for key0 while c2 holds the reused slab slot 0.
    for _ in 0..4 {
        let _ = handle
            .signal(key0.as_str(), bytes::Bytes::from_static(b"stale-push-2"))
            .wait();
    }

    // c2 must receive ONLY its own query and command replies, never a stale push
    // or answer from Server 1's connection.
    let q = c2.query(1, "balance", &key0);
    assert_eq!(q.request, 1);
    match q.reply {
        Reply::Answer { body, .. } => assert_eq!(&body[..], b"100"),
        other => panic!("expected Answer(100), got stale or wrong reply {other:?}"),
    }
    let dep2 = c2.command(2, "deposit", &key0, b"5");
    assert_eq!(dep2.request, 2);
    match dep2.reply {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"105"),
        other => panic!("expected Accepted(105), got {other:?}"),
    }

    drop(c2);
    server2.shutdown();
    runtime.shutdown();
}

#[test]
fn a_blob_frame_on_an_attached_connection_is_refused_for_its_request_alone() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    let mut client = WireConn::connect(addr);
    let (_h, att) = client.hello_and_attach(0);
    assert!(att.is_ok());
    assert_eq!(att.max_blob_frame, Some(0));

    // Send raw STORE_BLOB (req 1), raw LOAD_BLOB (req 2), and a valid command
    // (req 3). Both blob requests must be refused Unsupported alone while the
    // connection stays open and carries out req 3.
    let mut raw = Vec::new();
    frame::put_store_blob(&mut raw, 1, b"", &[b'b'; 64], usize::MAX).unwrap();
    let blob_ref = BlobRef {
        hash: [0x11; 32],
        len: 64,
    };
    frame::put_load_blob(&mut raw, 2, b"", &blob_ref).unwrap();
    frame::put_message(
        &mut raw,
        &Message::command(3, "deposit", "alice", b"12".to_vec()),
        usize::MAX,
    )
    .unwrap();
    client.send_raw(&raw);

    let r1 = client.next_outbound();
    assert_eq!(r1.request, 1);
    match r1.reply {
        Reply::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Unsupported),
        other => panic!("expected Refused(Unsupported) for STORE_BLOB, got {other:?}"),
    }
    let r2 = client.next_outbound();
    assert_eq!(r2.request, 2);
    match r2.reply {
        Reply::Refused(refusal) => assert_eq!(refusal.code, RefusalCode::Unsupported),
        other => panic!("expected Refused(Unsupported) for LOAD_BLOB, got {other:?}"),
    }
    let r3 = client.next_outbound();
    assert_eq!(r3.request, 3);
    match r3.reply {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"12"),
        other => panic!("expected Accepted(12) after blob refusals, got {other:?}"),
    }

    drop(client);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn attached_reads_do_not_starve_while_pushes_saturate_hand_out_budget() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.wire.write_timeout = 30_000_000_000;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    // Attach 4 subscribers that continuously drain pushes from a heavy producer,
    // keeping hand-out saturated on partition 0.
    let stop_all = Arc::new(AtomicBool::new(false));
    let mut sub_threads = Vec::new();
    for _ in 0..4 {
        let mut sub = WireConn::connect(addr);
        assert!(sub.hello_and_attach(0).1.is_ok());
        let ok = sub.subscribe(1, "hot-topic");
        assert!(matches!(ok.reply, Reply::Subscribed { .. }), "{ok:?}");
        sub.set_read_timeout(Some(Duration::from_millis(50)));
        let flag = stop_all.clone();
        sub_threads.push(thread::spawn(move || {
            let mut pushes = 0u64;
            while !flag.load(Ordering::Relaxed) {
                match sub.next_item() {
                    Ok(WireItem::Outbound(Outbound {
                        reply: Reply::Push { .. },
                        ..
                    })) => pushes += 1,
                    Ok(WireItem::Eof) => break,
                    _ => {}
                }
            }
            pushes
        }));
    }

    let handle = runtime.handle();
    let flood_flag = stop_all.clone();
    let payload = bytes::Bytes::from(vec![b'p'; 4 * 1024]);
    let producer = thread::spawn(move || {
        while !flood_flag.load(Ordering::Relaxed) {
            for _ in 0..16 {
                drop(handle.signal("hot-topic", payload.clone()));
            }
            thread::sleep(Duration::from_micros(100));
        }
    });

    // Give pushes time to saturate hand-out.
    thread::sleep(Duration::from_millis(50));

    // A separate attached client must still read and commit 50 commands without
    // starvation while hand-out runs at its budget.
    let mut commander = WireConn::connect(addr);
    assert!(commander.hello_and_attach(0).1.is_ok());
    for req in 1..=50u64 {
        let out = commander.command(req, "deposit", "cmd-acct", b"1");
        assert_eq!(out.request, req);
        assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
    }

    stop_all.store(true, Ordering::Relaxed);
    producer.join().unwrap();
    let total_pushes: u64 = sub_threads.into_iter().map(|t| t.join().unwrap()).sum();
    assert!(
        total_pushes > 0,
        "subscribers must have received continuous pushes during hand-out saturation test"
    );

    drop(commander);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn adopted_connection_resets_queued_and_filed_so_idle_timeout_fires() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.wire.idle_timeout = 150_000_000; // 150 ms
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    let mut client = WireConn::connect(addr);
    assert!(client.hello_and_attach(0).1.is_ok());
    let out = client.command(1, "deposit", "alice", b"1");
    assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");

    // Stay silent: the adopted connection's idle timer must have been filed in
    // the resident's timer set and send GOAWAY(ShuttingDown, "... idle ...").
    let start = Instant::now();
    match client.next_item().unwrap() {
        WireItem::GoAway { code, detail } => {
            assert_eq!(code, RefusalCode::ShuttingDown);
            assert!(
                detail.contains("idle"),
                "expected idle timeout detail, got {detail:?}"
            );
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "idle timeout took too long: {:?}",
                start.elapsed()
            );
        }
        other => panic!("expected idle GOAWAY after adoption, got {other:?}"),
    }

    drop(client);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn commit_latency_remains_bounded_while_attached_connections_saturate_budgets() {
    for use_tls in [false, true] {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(1)
            .start()
            .unwrap();
        let mut builder = Server::builder(&runtime).configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        });
        let protocol = if use_tls {
            builder = builder.tls(TlsSettings::self_signed(&["localhost"]).unwrap());
            Protocol::Https
        } else {
            Protocol::Native
        };
        let server = builder.listen(protocol, local()).start().unwrap();
        let addr = server.addr(protocol).unwrap();

        // Spawn 4 attached load generators sending continuous 4 KiB commands to
        // saturate resident read, frame, and plaintext write budgets.
        let stop_load = Arc::new(AtomicBool::new(false));
        let mut loaders = Vec::new();
        for worker in 0..4usize {
            let flag = stop_load.clone();
            loaders.push(thread::spawn(move || {
                let body = vec![b'm'; 4 * 1024];
                if use_tls {
                    let mut c = WireConn::connect_tls(addr);
                    assert!(c.hello_and_attach(0).1.is_ok());
                    let mut req = 1u64;
                    while !flag.load(Ordering::Relaxed) {
                        let out = c.command(req, "memo", &format!("load-{worker}"), &body);
                        assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
                        req += 1;
                    }
                } else {
                    let mut c = WireConn::connect(addr);
                    assert!(c.hello_and_attach(0).1.is_ok());
                    let mut req = 1u64;
                    while !flag.load(Ordering::Relaxed) {
                        let out = c.command(req, "memo", &format!("load-{worker}"), &body);
                        assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
                        req += 1;
                    }
                }
            }));
        }

        // Let saturation build briefly.
        thread::sleep(Duration::from_millis(30));

        // Measure 100 sequential commits on a dedicated attached probe client
        // so p99 and max are distinct.
        let mut samples_us = Vec::with_capacity(100);
        if use_tls {
            let mut probe = WireConn::connect_tls(addr);
            assert!(probe.hello_and_attach(0).1.is_ok());
            for req in 1..=100u64 {
                let t0 = Instant::now();
                let out = probe.command(req, "deposit", "probe", b"1");
                let dt = t0.elapsed();
                assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
                samples_us.push(dt.as_micros() as u64);
            }
        } else {
            let mut probe = WireConn::connect(addr);
            assert!(probe.hello_and_attach(0).1.is_ok());
            for req in 1..=100u64 {
                let t0 = Instant::now();
                let out = probe.command(req, "deposit", "probe", b"1");
                let dt = t0.elapsed();
                assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
                samples_us.push(dt.as_micros() as u64);
            }
        }

        stop_load.store(true, Ordering::Relaxed);
        for t in loaders {
            t.join().unwrap();
        }

        samples_us.sort_unstable();
        let p50 = samples_us[samples_us.len() / 2];
        let p99 = samples_us[(samples_us.len() * 99) / 100];
        let max = *samples_us.last().unwrap();
        let rs = server.resident_stats();
        eprintln!(
            "saturated_budget_latency use_tls={use_tls} samples={} p50={p50}us p99={p99}us max={max}us take_in_max={}ns hand_out_max={}ns",
            samples_us.len(),
            rs[0].take_in_max_nanos,
            rs[0].hand_out_max_nanos
        );
        assert!(rs[0].take_in_turns > 0 && rs[0].take_in_max_nanos > 0);
        assert!(rs[0].hand_out_turns > 0 && rs[0].hand_out_max_nanos > 0);
        assert!(
            p99 < 2_000_000,
            "use_tls={use_tls} p50={p50}us p99={p99}us max={max}us take_in_max={}ns hand_out_max={}ns",
            rs[0].take_in_max_nanos,
            rs[0].hand_out_max_nanos
        );

        server.shutdown();
        runtime.shutdown();
    }
}

struct ToggleDeny(bool);

struct DynamicCheck {
    instance: usize,
    deny: bool,
    seen: Arc<AtomicUsize>,
}

impl Check for DynamicCheck {
    fn name(&self) -> &'static str {
        "dynamic-check"
    }

    fn check(&mut self, _message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        self.seen.fetch_add(1, Ordering::Relaxed);
        if self.deny {
            Verdict::Refuse(Refusal::new(
                RefusalCode::Forbidden,
                format!("denied by instance {}", self.instance),
            ))
        } else {
            Verdict::Pass
        }
    }

    fn change(&mut self, change: &dyn Any, _wall: Timestamp) -> Changed {
        if let Some(ToggleDeny(deny)) = change.downcast_ref::<ToggleDeny>() {
            self.deny = *deny;
            Changed::Applied(Ends::Nothing)
        } else {
            Changed::NotMine
        }
    }
}

#[test]
fn checks_factory_receives_total_instance_count_and_changes_reach_residents() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    let factory_calls = Arc::new(Mutex::new(Vec::new()));
    let resident0_seen = Arc::new(AtomicUsize::new(0));
    let calls_ref = factory_calls.clone();
    let seen_ref = resident0_seen.clone();

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 2;
            c.attach_to_partitions = true;
        })
        .checks_with_total(move |index, total| {
            calls_ref.lock().unwrap().push((index, total));
            let seen = if index == 2 {
                seen_ref.clone()
            } else {
                Arc::new(AtomicUsize::new(0))
            };
            Checks::new().with(
                Slot::Custom,
                Box::new(DynamicCheck {
                    instance: index,
                    deny: false,
                    seen,
                }),
            )
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();

    // Factory must be called once per edge and once per resident with total = edges + partitions = 4.
    assert_eq!(
        *factory_calls.lock().unwrap(),
        [(0, 4), (1, 4), (2, 4), (3, 4)]
    );

    let mut client = WireConn::connect(server.addr(Protocol::Native).unwrap());
    assert!(client.hello_and_attach(0).1.is_ok());

    let out1 = client.command(1, "deposit", &key0, b"1");
    assert!(matches!(out1.reply, Reply::Accepted { .. }), "{out1:?}");
    assert_eq!(resident0_seen.load(Ordering::Relaxed), 1);

    // Live check change must reach both edges AND both residents (4 instances).
    let applied = server.change_checks(ToggleDeny(true)).unwrap();
    assert_eq!(applied.edges, 4);
    assert_eq!(applied.checks, 4);
    assert_eq!(applied.dead, 0);

    // Already-attached connection immediately sees the updated policy on partition 0.
    let out2 = client.command(2, "deposit", &key0, b"1");
    match out2.reply {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Forbidden);
            assert!(
                refusal.detail.contains("instance 2"),
                "expected check from resident 0 (instance 2), got: {}",
                refusal.detail
            );
        }
        other => panic!("expected Forbidden from resident 0 check, got {other:?}"),
    }

    drop(client);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn pipelined_commands_resume_cleanly_across_multi_turn_frame_allowance_pauses() {
    // Small intake_burst forces multiple FrameAllowance pauses across both
    // connections, including turns where a connection is visited while
    // FrameAllowance is already exhausted by its peer.
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .configure(|c| c.intake_burst = 8)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    let mut c1 = WireConn::connect(addr);
    assert!(c1.hello_and_attach(0).1.is_ok());
    let mut c2 = WireConn::connect(addr);
    assert!(c2.hello_and_attach(0).1.is_ok());

    const COUNT: u64 = 64;
    let mut batch1 = Vec::new();
    let mut batch2 = Vec::new();
    for req in 1..=COUNT {
        frame::put_message(
            &mut batch1,
            &Message::command(req, "deposit", "pipelined-a", b"1".to_vec()),
            usize::MAX,
        )
        .unwrap();
        frame::put_message(
            &mut batch2,
            &Message::command(req, "deposit", "pipelined-b", b"1".to_vec()),
            usize::MAX,
        )
        .unwrap();
    }
    c1.send_raw(&batch1);
    c2.send_raw(&batch2);

    for req in 1..=COUNT {
        let r1 = c1.next_outbound();
        assert_eq!(r1.request, req);
        assert!(matches!(r1.reply, Reply::Accepted { .. }), "{r1:?}");
    }
    for req in 1..=COUNT {
        let r2 = c2.next_outbound();
        assert_eq!(r2.request, req);
        assert!(matches!(r2.reply, Reply::Accepted { .. }), "{r2:?}");
    }

    let q1 = c1.query(COUNT + 1, "balance", "pipelined-a");
    match q1.reply {
        Reply::Answer { body, .. } => assert_eq!(&body[..], COUNT.to_string().as_bytes()),
        other => panic!("expected Answer({COUNT}), got {other:?}"),
    }
    let q2 = c2.query(COUNT + 1, "balance", "pipelined-b");
    match q2.reply {
        Reply::Answer { body, .. } => assert_eq!(&body[..], COUNT.to_string().as_bytes()),
        other => panic!("expected Answer({COUNT}), got {other:?}"),
    }

    drop(c1);
    drop(c2);
    server.shutdown();
    runtime.shutdown();
}

struct TestIssued {
    cert_pem: String,
    key_pem: String,
}

impl TestIssued {
    fn self_signed(names: &[&str]) -> TestIssued {
        let names: Vec<String> = names.iter().map(|n| (*n).to_string()).collect();
        let made = rcgen::generate_simple_self_signed(names).unwrap();
        TestIssued {
            cert_pem: made.cert.pem(),
            key_pem: made.key_pair.serialize_pem(),
        }
    }

    fn der(&self) -> CertificateDer<'static> {
        CertificateDer::from_pem_slice(self.cert_pem.as_bytes()).unwrap()
    }

    fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes()).unwrap()
    }
}

struct TestCa {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl TestCa {
    fn new() -> TestCa {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        TestCa { cert, key }
    }

    fn der(&self) -> CertificateDer<'static> {
        self.cert.der().clone()
    }

    fn client(&self, name: &str) -> TestIssued {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
        TestIssued {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }
}

#[test]
fn live_mtls_reload_disconnects_attached_connection_and_returns_its_place() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let server_cert = TestIssued::self_signed(&["localhost"]);
    let ca1 = TestCa::new();
    let ca2 = TestCa::new();
    let alice = ca1.client("alice.clients.test");
    let bob = ca2.client("bob.clients.test");

    let tls1 = TlsSettings::new(vec![server_cert.der()], server_cert.key_der())
        .with_client_roots(vec![ca1.der()]);
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.max_attached = 1;
            c.max_connections = 2;
        })
        .tls(tls1)
        .listen_with_client_auth(Protocol::Https, local(), ClientAuth::Required)
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Https).unwrap();

    // Alice authenticates under ca1 and attaches to partition 0.
    let mut c_alice =
        WireConn::connect_mtls(addr, &server_cert.der(), alice.der(), alice.key_der());
    assert!(c_alice.hello_and_attach(0).1.is_ok());
    let dep = c_alice.command(1, "deposit", "alice", b"5");
    assert!(matches!(dep.reply, Reply::Accepted { .. }), "{dep:?}");
    wait_until("alice attached on resident 0", || {
        server.resident_stats()[0].attached == 1 && server.edge_lent() == [1]
    });

    // Replace client roots with ca2: resident 0 must drop Alice and return her place.
    let tls2 = TlsSettings::new(vec![server_cert.der()], server_cert.key_der())
        .with_client_roots(vec![ca2.der()]);
    assert!(server.reload_tls(tls2).unwrap());

    assert!(
        matches!(c_alice.next_item(), Ok(WireItem::Eof) | Err(_)),
        "attached connection with revoked client CA must close"
    );
    drop(c_alice);

    wait_until("revoked attached connection reclaimed", || {
        server.resident_stats()[0].attached == 0
            && server.edge_lent() == [0]
            && !server.last_untrusted().is_empty()
    });

    // Bob (signed by ca2) can now claim the freed max_attached = 1 place.
    let mut c_bob = WireConn::connect_mtls(addr, &server_cert.der(), bob.der(), bob.key_der());
    assert!(c_bob.hello_and_attach(0).1.is_ok());
    let dep2 = c_bob.command(1, "deposit", "alice", b"7");
    match dep2.reply {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"12"),
        other => panic!("expected Accepted(12), got {other:?}"),
    }

    drop(c_bob);
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn edge_failure_stop_shuts_down_surviving_edges_and_residents_when_resident_dies() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(2)
        .start()
        .unwrap();

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.on_edge_failure = EdgeFailure::Stop;
            c.shutdown_grace = Duration::from_millis(250);
            c.linger = Duration::from_millis(250);
        })
        .checks_with_total(|index, _| {
            Checks::new().with(
                Slot::Custom,
                Box::new(PanicOnChange {
                    target: 1,
                    mine: index,
                }),
            )
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    // One attached connection on each partition plus one ordinary connection on edge 0.
    let mut c0 = WireConn::connect(addr);
    assert!(c0.hello_and_attach(0).1.is_ok());
    let mut c1 = WireConn::connect(addr);
    assert!(c1.hello_and_attach(1).1.is_ok());
    let mut ord = WireConn::connect(addr);
    let _ = ord.hello(0);

    wait_until("both residents have 1 attached connection", || {
        let rs = server.resident_stats();
        rs[0].attached == 1 && rs[1].attached == 1 && server.edge_lent() == [2]
    });

    // Panic resident 0 outside any connection: EdgeFailure::Stop must propagate
    // to edge 0 and resident 1.
    let _ = server.change_checks(PanicNow);

    assert!(matches!(c0.next_item(), Ok(WireItem::Eof) | Err(_)));
    match c1.next_item() {
        Ok(WireItem::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        })
        | Ok(WireItem::Eof)
        | Err(_) => {}
        other => panic!("expected surviving resident 1 connection to drain, got {other:?}"),
    }
    match ord.next_item() {
        Ok(WireItem::GoAway {
            code: RefusalCode::ShuttingDown,
            ..
        })
        | Ok(WireItem::Eof)
        | Err(_) => {}
        other => panic!("expected edge 0 connection to drain, got {other:?}"),
    }

    drop(c0);
    drop(c1);
    drop(ord);

    wait_until(
        "resident 0 dead and resident 1 drained under EdgeFailure::Stop",
        || {
            let rs = server.resident_stats();
            rs[0].dead && rs[1].attached == 0 && !server.health().is_ok()
        },
    );

    server.shutdown();
    runtime.shutdown();
}

#[test]
fn attached_connection_check_panic_closes_only_that_connection() {
    let runtime = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .unwrap();
    let handle = runtime.handle();
    let key0 = key_for(&handle, 0);

    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.attach_to_partitions = true;
            c.max_attached = 2;
        })
        .checks(|_| {
            Checks::new().with(
                Slot::Custom,
                Box::new(PanicOnCommand {
                    trigger: "panic_now",
                }),
            )
        })
        .listen(Protocol::Native, local())
        .start()
        .unwrap();
    let addr = server.addr(Protocol::Native).unwrap();

    let mut victim = WireConn::connect(addr);
    assert!(victim.hello_and_attach(0).1.is_ok());
    let mut sibling = WireConn::connect(addr);
    assert!(sibling.hello_and_attach(0).1.is_ok());

    wait_until("2 attached connections on resident 0", || {
        server.edge_lent() == [2] && server.resident_stats()[0].attached == 2
    });

    // Send a check-panicking command with a payload on victim.
    victim.send_message(&Message::command(
        1,
        "panic_now",
        key0.clone(),
        vec![b'p'; 16 * 1024],
    ));
    assert!(matches!(victim.next_item(), Ok(WireItem::Eof) | Err(_)));
    drop(victim);

    wait_until(
        "only victim dropped and panic counted on resident 0",
        || {
            let rs = server.resident_stats();
            !rs[0].dead
                && rs[0].connection_panics == 1
                && rs[0].attached == 1
                && server.edge_lent() == [1]
                && server.memory_held() == 0
        },
    );
    assert!(server.health().is_ok(), "{:?}", server.health());

    // Sibling stays healthy and continues running commands on resident 0.
    let out = sibling.command(1, "deposit", &key0, b"5");
    assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");

    // The freed max_attached slot can be claimed by a new attached connection.
    let mut newcomer = WireConn::connect(addr);
    assert!(newcomer.hello_and_attach(0).1.is_ok());
    let out2 = newcomer.command(1, "deposit", &key0, b"7");
    match out2.reply {
        Reply::Accepted { body, .. } => assert_eq!(&body[..], b"12"),
        other => panic!("expected Accepted(12), got {other:?}"),
    }

    drop(sibling);
    drop(newcomer);
    server.shutdown();
    runtime.shutdown();
}
