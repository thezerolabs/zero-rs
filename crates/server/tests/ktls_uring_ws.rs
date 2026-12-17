//! End-to-end Linux `kTLS` (`>= 6.1`) + `io_uring` `UringRecvRing`
//! (`PROVIDE_BUFFERS` + `RECV_MULTISHOT`) + `TlsBufferSlab` fallback test over
//! TLS 1.3 (`X25519MLKEM768`) WebSocket connections, including server-only idle
//! per-connection memory measurement (`#189`).

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rcgen::generate_simple_self_signed;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, StreamOwned};
use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_base::alloc::Counting;
use zr_gateway::{Message, Reply, codec};
use zr_io::ktls::TlsDataPath;
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_web::ws;

#[global_allocator]
static ALLOCATOR: Counting = Counting::keeping_bytes();

const HELPER_ADDR_ENV: &str = "ZR_KTLS_WS_HELPER_ADDR";
const HELPER_COUNT_ENV: &str = "ZR_KTLS_WS_HELPER_COUNT";
const HELPER_CERT_HEX_ENV: &str = "ZR_KTLS_WS_HELPER_CERT_HEX";

fn make_cert_pair() -> (Vec<u8>, TlsSettings, RootCertStore) {
    let certified =
        generate_simple_self_signed(vec!["localhost".to_string()]).expect("self-signed cert");
    let cert_bytes = certified.cert.der().to_vec();
    let cert_der = CertificateDer::from(cert_bytes.clone());
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add root");
    let tls = TlsSettings::new(vec![cert_der], key_der);
    (cert_bytes, tls, roots)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn build_client_config(roots: RootCertStore, suite_index: Option<usize>) -> Arc<ClientConfig> {
    let mut base = rustls::crypto::aws_lc_rs::default_provider();
    // Ensure hybrid PQ `X25519MLKEM768` is preferred on the client.
    let tls13_suites: Vec<_> = base
        .cipher_suites
        .iter()
        .copied()
        .filter(|cs| matches!(cs, rustls::SupportedCipherSuite::Tls13(_)))
        .collect();
    if let Some(idx) = suite_index {
        base.cipher_suites = vec![tls13_suites[idx % tls13_suites.len()]];
    } else {
        base.cipher_suites = tls13_suites;
    }
    let provider = Arc::new(CryptoProvider { ..base });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("tls13")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    Arc::new(cfg)
}

struct TlsWsClient {
    reader: BufReader<StreamOwned<ClientConnection, TcpStream>>,
    decoder: ws::Decoder,
}

impl TlsWsClient {
    fn connect(addr: SocketAddr, cfg: Arc<ClientConfig>) -> TlsWsClient {
        let tcp = TcpStream::connect(addr).expect("tcp connect");
        tcp.set_nodelay(true).expect("nodelay");
        tcp.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .expect("write timeout");
        let name = ServerName::try_from("localhost").expect("server name");
        let tls_conn = ClientConnection::new(cfg, name).expect("client connection");
        let mut stream = StreamOwned::new(tls_conn, tcp);
        stream
            .write_all(
                b"GET /ws HTTP/1.1\r\n\
                  Host: localhost\r\n\
                  Origin: https://localhost\r\n\
                  Upgrade: websocket\r\n\
                  Connection: Upgrade\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Protocol: zr.v3\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\n",
            )
            .expect("write ws upgrade");
        stream.flush().expect("flush ws upgrade");

        assert_eq!(
            stream.conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            stream
                .conn
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768),
            "handshake must negotiate X25519MLKEM768"
        );

        let mut reader = BufReader::with_capacity(512, stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).expect("read status");
        assert!(
            status_line.starts_with("HTTP/1.1 101 "),
            "expected 101 Switching Protocols, got {status_line:?}"
        );
        loop {
            let mut hdr = String::new();
            reader.read_line(&mut hdr).expect("read header");
            if hdr == "\r\n" || hdr.is_empty() {
                break;
            }
        }
        TlsWsClient {
            reader,
            decoder: ws::Decoder::client(1 << 20),
        }
    }

    fn send(&mut self, msg: &Message) {
        let mut payload = Vec::new();
        codec::encode_message(msg, &mut payload);
        let mut frame = Vec::new();
        ws::encode_message(&mut frame, &payload, true, Some([0x13, 0x37, 0x42, 0x99]));
        self.reader.get_mut().write_all(&frame).expect("write ws");
        self.reader.get_mut().flush().expect("flush ws");
    }

    fn recv(&mut self) -> (u64, Reply) {
        loop {
            let buf = self.reader.fill_buf().expect("fill_buf ws");
            assert!(!buf.is_empty(), "unexpected EOF on TLS WebSocket");
            let mut slice = buf;
            let ev = self.decoder.decode(&mut slice).expect("decode ws");
            let used = buf.len() - slice.len();
            self.reader.consume(used);
            if let Some(ws::WsEvent::Message { data, binary: true }) = ev {
                let out = codec::decode_outbound(&data).expect("decode outbound");
                return (out.request, out.reply);
            }
        }
    }

    fn call(&mut self, msg: Message) -> Reply {
        let req = msg.request;
        self.send(&msg);
        let (got_req, reply) = self.recv();
        assert_eq!(got_req, req);
        reply
    }

    fn close_clean(mut self) {
        let mut close_frame = Vec::new();
        ws::encode_close(
            &mut close_frame,
            Some(ws::close::NORMAL),
            "",
            Some([1, 2, 3, 4]),
        );
        let _ = self.reader.get_mut().write_all(&close_frame);
        self.reader.get_mut().conn.send_close_notify();
        let _ = self.reader.get_mut().flush();
    }
}

#[cfg(target_os = "linux")]
fn read_vm_rss_kib() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let digits = rest.split_whitespace().next().expect("VmRSS numeric value");
            return digits.parse::<usize>().expect("parse VmRSS KiB");
        }
    }
    panic!("VmRSS row missing from /proc/self/status");
}

#[cfg(not(target_os = "linux"))]
fn read_vm_rss_kib() -> usize {
    0
}

fn run_helper_if_requested() -> bool {
    let Ok(addr_str) = std::env::var(HELPER_ADDR_ENV) else {
        return false;
    };
    let addr: SocketAddr = addr_str.parse().expect("helper addr");
    let count: usize = std::env::var(HELPER_COUNT_ENV)
        .expect("helper count")
        .parse()
        .expect("parse count");
    let cert_bytes = hex_decode(&std::env::var(HELPER_CERT_HEX_ENV).expect("cert hex"));
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(cert_bytes))
        .expect("helper add root");
    let cfg = build_client_config(roots, None);

    let mut clients = Vec::with_capacity(count);
    for _ in 0..count {
        clients.push(TlsWsClient::connect(addr, cfg.clone()));
    }
    // Verify live query traffic on first and last connection before idling.
    for idx in [0, count - 1] {
        match clients[idx].call(Message::query(1, "balance", "idle-probe", "")) {
            Reply::Answer { body, .. } => assert_eq!(body.as_ref(), b"0"),
            other => panic!("unexpected helper query reply: {other:?}"),
        }
    }

    println!("READY {count}");
    std::io::stdout().flush().expect("flush stdout");

    // Block until parent closes stdin.
    let mut sink = [0u8; 16];
    let _ = std::io::stdin().read(&mut sink);

    for client in clients {
        client.close_clean();
    }
    true
}

#[test]
fn edge_serves_tls_websockets_via_ktls_and_uring_and_measures_idle_memory() {
    if run_helper_if_requested() {
        return;
    }

    let (cert_bytes, tls, roots) = make_cert_pair();

    // -------------------------------------------------------------------------
    // Phase 1: Live TLS 1.3 (`X25519MLKEM768`) WebSockets across all 3 cipher
    // suites (`AES-256-GCM`, `AES-128-GCM`, `ChaCha20-Poly1305`) over `kTLS`
    // and `UringRecvRing`, including pub/sub push fan-out and clean close.
    // -------------------------------------------------------------------------
    {
        let rt = Runtime::builder(Ledger)
            .memory()
            .partitions(1)
            .start()
            .expect("start runtime");
        let server = Server::builder(&rt)
            .tls(tls.clone())
            .listen(Protocol::Https, "127.0.0.1:0".parse().unwrap())
            .configure(|c| {
                c.edges = 1;
                c.max_connections = 64;
                c.origin_policy = zr_web::OriginPolicy::any_origin();
            })
            .start()
            .expect("start server");
        let addr = server.addr(Protocol::Https).expect("https addr");

        #[cfg(target_os = "linux")]
        {
            if let Some(ver) = server.ktls_probe().kernel_version
                && ver >= zr_io::ktls::MIN_KTLS_KERNEL_VERSION
            {
                assert_eq!(server.ktls_probe().data_path, TlsDataPath::KernelTls);
                assert!(server.ktls_probe().is_ktls_available());
                assert!(
                    server.multishot_recv_support().is_supported(),
                    "Linux >= 6.1 build host must support UringRecvRing multishot recv: {:?}",
                    server.multishot_recv_support()
                );
            }
        }

        let mut clients = Vec::with_capacity(6);
        for i in 0..6 {
            let cfg = build_client_config(roots.clone(), Some(i % 3));
            clients.push(TlsWsClient::connect(addr, cfg));
        }

        // Wait for edge publication of offload & WebSocket counters.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let ws_open = server.edge_stats()[0].protocol("ws").map_or(0, |p| p.open);
            let io = server.io_offload_stats()[0];
            let ready = if server.ktls_probe().is_ktls_available()
                && server.multishot_recv_support().is_supported()
            {
                ws_open == 6 && io.ktls_active == 6 && io.uring_armed == 6
            } else {
                ws_open == 6
            };
            if ready {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for 6 TLS WebSockets to arm: ws_open={ws_open}, io={io:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }

        // Subscribe all 6 TLS WebSockets to `acct-ktls`, then drive deposits
        // through `UringRecvRing` + `kTLS` and verify broadcast pushes.
        for c in &mut clients {
            match c.call(Message::subscribe(10, "acct-ktls")) {
                Reply::Subscribed { .. } => {}
                other => panic!("expected Subscribed, got {other:?}"),
            }
        }
        let cmd1 = Message::command(20, "deposit", "acct-ktls", "125");
        clients[0].send(&cmd1);
        let mut saw_accepted = false;
        let mut saw_push0 = false;
        for _ in 0..2 {
            match clients[0].recv() {
                (20, Reply::Accepted { body, .. }) => {
                    assert_eq!(body.as_ref(), b"125");
                    saw_accepted = true;
                }
                (10, Reply::Push { body, .. }) => {
                    assert_eq!(body.as_ref(), b"deposited 125");
                    saw_push0 = true;
                }
                other => panic!("unexpected frame on client 0: {other:?}"),
            }
        }
        assert!(saw_accepted && saw_push0);
        for c in &mut clients[1..] {
            let (req, rep) = c.recv();
            assert_eq!(req, 10);
            match rep {
                Reply::Push { body, .. } => assert_eq!(body.as_ref(), b"deposited 125"),
                other => panic!("expected Push(deposited 125), got {other:?}"),
            }
        }
        // Issue queries on client 1 (AES-128-GCM), client 2 (ChaCha20-Poly1305),
        // and client 5 through UringRecvRing + kTLS.
        for idx in [1, 2, 5] {
            match clients[idx].call(Message::query(30, "balance", "acct-ktls", "")) {
                Reply::Answer { body, .. } => assert_eq!(body.as_ref(), b"125"),
                other => panic!("expected Answer(125), got {other:?}"),
            }
        }

        if server.ktls_probe().is_ktls_available() && server.multishot_recv_support().is_supported()
        {
            let io = server.io_offload_stats()[0];
            assert_eq!(io.ktls_offloaded, 6);
            assert_eq!(io.ktls_active, 6);
            assert_eq!(io.uring_armed, 6);
            assert!(
                io.uring_leases_total >= 9,
                "expected multishot leases > 0, got {io:?}"
            );
            assert!(
                io.uring_replenishes_total >= 9,
                "expected replenished buffer slots > 0, got {io:?}"
            );
        }

        for c in clients {
            c.close_clean();
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let conns = server.edge_stats()[0].connections;
            let io = server.io_offload_stats()[0];
            if conns == 0 && io.ktls_active == 0 && io.uring_armed == 0 && io.tls_slab_pooled == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for clean close: conns={conns}, io={io:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }

        server.shutdown();
        rt.shutdown();
    }

    // -------------------------------------------------------------------------
    // Phase 2: `SlabPooledFallback` (`ServerBuilder::ktls(false)`) reuses
    // thread-local `TlsBufferSlab` buffers and drains them to `0` when idle.
    // -------------------------------------------------------------------------
    {
        let rt = Runtime::builder(Ledger)
            .memory()
            .partitions(1)
            .start()
            .expect("start runtime");
        let server = Server::builder(&rt)
            .tls(tls.clone())
            .ktls(false)
            .uring_recv(false)
            .listen(Protocol::Https, "127.0.0.1:0".parse().unwrap())
            .configure(|c| {
                c.edges = 1;
                c.max_connections = 32;
                c.origin_policy = zr_web::OriginPolicy::any_origin();
            })
            .start()
            .expect("start fallback server");
        let addr = server.addr(Protocol::Https).expect("https addr");
        let cfg = build_client_config(roots.clone(), None);

        let mut c1 = TlsWsClient::connect(addr, cfg.clone());
        let mut c2 = TlsWsClient::connect(addr, cfg);
        let cmd = Message::command(1, "deposit", "acct-fallback", "42");
        match c1.call(cmd) {
            Reply::Accepted { body, .. } => assert_eq!(body.as_ref(), b"42"),
            other => panic!("unexpected fallback reply: {other:?}"),
        }
        match c2.call(Message::query(2, "balance", "acct-fallback", "")) {
            Reply::Answer { body, .. } => assert_eq!(body.as_ref(), b"42"),
            other => panic!("unexpected fallback query: {other:?}"),
        }

        // Wait briefly for the edge thread to enter idle poll and drain its
        // thread-local `TlsBufferSlab`.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let io = server.io_offload_stats()[0];
            if io.tls_slab_reuses >= 1 && io.tls_slab_pooled == 0 {
                assert_eq!(io.ktls_offloaded, 0);
                assert_eq!(io.ktls_active, 0);
                assert_eq!(io.uring_armed, 0);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected fallback TlsBufferSlab reuse and idle drain to 0, got {io:?}"
            );
            thread::sleep(Duration::from_millis(15));
        }

        c1.close_clean();
        c2.close_clean();
        server.shutdown();
        rt.shutdown();
    }

    // -------------------------------------------------------------------------
    // Phase 3: Measure server-only idle per-connection memory across 1,000 live
    // TLS 1.3 + WebSocket connections opened from an external helper process.
    // -------------------------------------------------------------------------
    {
        const IDLE_CONNS: usize = 1_000;
        let rt = Runtime::builder(Ledger)
            .memory()
            .partitions(1)
            .start()
            .expect("start runtime");
        let server = Server::builder(&rt)
            .tls(tls)
            .listen(Protocol::Https, "127.0.0.1:0".parse().unwrap())
            .configure(|c| {
                c.edges = 1;
                c.max_connections = 2_048;
                c.origin_policy = zr_web::OriginPolicy::any_origin();
            })
            .start()
            .expect("start memory-measurement server");
        let addr = server.addr(Protocol::Https).expect("https addr");

        // Warm up one connection and close it so one-time thread-locals settle,
        // and pre-grow the connection slab to `IDLE_CONNS`? No — let the slab
        // grow naturally so `Slab<Entry>` + `Conn` + `KtlsLink` + `H1Carrier` +
        // `WebSocket` session memory is all included honestly in the delta!
        {
            let warm_cfg = build_client_config(roots, None);
            let mut warm = TlsWsClient::connect(addr, warm_cfg);
            let _ = warm.call(Message::query(1, "balance", "idle-probe", ""));
            warm.close_clean();
            let deadline = Instant::now() + Duration::from_secs(5);
            while server.edge_stats()[0].connections != 0
                || server.io_offload_stats()[0].tls_slab_pooled != 0
            {
                assert!(Instant::now() < deadline, "warmup close timed out");
                thread::sleep(Duration::from_millis(10));
            }
        }
        thread::sleep(Duration::from_millis(30));

        let heap_before = ALLOCATOR.bytes();
        let rss_before_kib = read_vm_rss_kib();

        let exe = std::env::current_exe().expect("current_exe");
        let mut child = Command::new(exe)
            .arg("--exact")
            .arg("edge_serves_tls_websockets_via_ktls_and_uring_and_measures_idle_memory")
            .arg("--nocapture")
            .env(HELPER_ADDR_ENV, addr.to_string())
            .env(HELPER_COUNT_ENV, IDLE_CONNS.to_string())
            .env(HELPER_CERT_HEX_ENV, hex_encode(&cert_bytes))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn helper client process");

        let mut child_out = BufReader::new(child.stdout.take().expect("child stdout"));
        let mut ready_line = String::new();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            ready_line.clear();
            let n = child_out
                .read_line(&mut ready_line)
                .expect("read helper stdout");
            assert!(n > 0, "helper exited before printing READY");
            if ready_line.trim() == format!("READY {IDLE_CONNS}") {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for READY");
        }

        // Wait for the server edge to enter idle sleep with all 1,000 TLS+WS
        // connections upgraded to kTLS, armed on UringRecvRing, and slab drained.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let ws_open = server.edge_stats()[0].protocol("ws").map_or(0, |p| p.open) as usize;
            let io = server.io_offload_stats()[0];
            let settled = if server.ktls_probe().is_ktls_available()
                && server.multishot_recv_support().is_supported()
            {
                ws_open == IDLE_CONNS
                    && io.ktls_active == IDLE_CONNS as u64
                    && io.uring_armed == IDLE_CONNS as u64
                    && io.tls_slab_pooled == 0
            } else {
                ws_open == IDLE_CONNS && io.tls_slab_pooled == 0
            };
            if settled {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {IDLE_CONNS} idle TLS+WS conns: ws_open={ws_open}, io={io:?}"
            );
            thread::sleep(Duration::from_millis(15));
        }
        thread::sleep(Duration::from_millis(30));

        let heap_after = ALLOCATOR.bytes();
        let rss_after_kib = read_vm_rss_kib();
        let heap_delta = heap_after.saturating_sub(heap_before);
        let heap_per_conn = heap_delta / IDLE_CONNS;
        let rss_delta_kib = rss_after_kib.saturating_sub(rss_before_kib);
        let rss_per_conn = (rss_delta_kib * 1024) / IDLE_CONNS;

        println!(
            "idle_tls_ws_{IDLE_CONNS}: heap_before={heap_before} heap_after={heap_after} \
             heap_delta_bytes={heap_delta} heap_per_conn_bytes={heap_per_conn} \
             rss_before_kib={rss_before_kib} rss_after_kib={rss_after_kib} \
             rss_delta_kib={rss_delta_kib} rss_per_conn_bytes={rss_per_conn} \
             ktls_active={} uring_armed={}",
            server.io_offload_stats()[0].ktls_active,
            server.io_offload_stats()[0].uring_armed,
        );

        #[cfg(target_os = "linux")]
        if server.ktls_probe().is_ktls_available() && server.multishot_recv_support().is_supported()
        {
            assert!(
                heap_per_conn < 4 * 1024,
                "idle kTLS + UringRecvRing TLS+WebSocket connection exceeded 4 KiB heap target: \
                 {heap_per_conn} B/conn (total delta {heap_delta} B across {IDLE_CONNS} conns)"
            );
        }

        // Release helper stdin so all 1,000 clients close cleanly.
        drop(child.stdin.take());
        let status = child.wait().expect("wait helper");
        assert!(status.success(), "helper failed: {status}");

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let conns = server.edge_stats()[0].connections;
            let io = server.io_offload_stats()[0];
            if conns == 0 && io.ktls_active == 0 && io.uring_armed == 0 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for 1,000 connections to close: conns={conns}, io={io:?}"
            );
            thread::sleep(Duration::from_millis(15));
        }

        server.shutdown();
        rt.shutdown();
    }
}
