//! End-to-end integration tests for the opt-in `latency-breakdown` feature:
//! verifies all nine per-request monotonic stamps, all eight consecutive
//! intervals, exact nanosecond conservation, `delta` phase isolation across
//! 1-client and 16-client TCP runs, shared-memory (`zr1`) links, attached
//! partition-resident connections, and clean default builds when disabled.

#![forbid(unsafe_code)]

#[cfg(feature = "latency-breakdown")]
mod enabled {
    use std::collections::VecDeque;
    use std::io::{self, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::thread;
    use std::time::{Duration, Instant};

    use zero_rs_server::{Protocol, STEP_COUNT, STEP_NAMES, Server};
    use zr_client::{Client, Reply};
    use zr_core::PartitionId;
    use zr_gateway::{Message, Outbound};
    use zr_runtime::{Handle, Runtime};
    use zr_testkit::Ledger;
    use zr_wire::ClientEvent;
    use zr_wire::frame::{
        self, Attached, ClientHello, Direction, FrameDecoder, FrameLimits, OutboundBatch,
        ServerHello,
    };

    const DEADLINE: Duration = Duration::from_secs(10);
    const CLIENT_MAX_FRAME: u32 = 1 << 20;

    fn local() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
        let stop = Instant::now() + DEADLINE;
        while !cond() {
            assert!(Instant::now() < stop, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn key_for(handle: &Handle<Ledger>, target: PartitionId) -> String {
        for i in 0..10_000u32 {
            let key = format!("acct-{i}");
            if handle.partition_of(key.as_bytes()) == target {
                return key;
            }
        }
        panic!("could not find routing key for partition {target}");
    }

    #[derive(Debug)]
    enum WireItem {
        Hello(ServerHello),
        Attached(Attached),
        Outbound(Outbound),
        Eof,
    }

    struct WireConn {
        stream: TcpStream,
        decoder: FrameDecoder,
        limits: FrameLimits,
        queued: VecDeque<WireItem>,
        buf: Vec<u8>,
    }

    impl WireConn {
        fn connect(addr: SocketAddr) -> WireConn {
            let stream = TcpStream::connect(addr).unwrap();
            stream.set_nodelay(true).unwrap();
            stream.set_read_timeout(Some(DEADLINE)).unwrap();
            stream.set_write_timeout(Some(DEADLINE)).unwrap();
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

        fn hello_and_attach(&mut self, partition: PartitionId) -> Attached {
            let mut out = zr_wire::PREFACE.to_vec();
            let hello = ClientHello {
                version: zr_wire::VERSION,
                capabilities: frame::CAP_AFFINE,
                max_frame: CLIENT_MAX_FRAME,
            };
            frame::put_ping(&mut out, &hello.encode()).unwrap();
            self.send_raw(&out);
            match self.next_item().unwrap() {
                WireItem::Hello(h) => {
                    assert_ne!(h.capabilities & frame::CAP_AFFINE, 0);
                }
                other => panic!("expected HELLO, got {other:?}"),
            }
            let mut attach_buf = Vec::new();
            frame::put_attach(&mut attach_buf, partition).unwrap();
            self.send_raw(&attach_buf);
            match self.next_item().unwrap() {
                WireItem::Attached(a) => a,
                other => panic!("expected ATTACHED, got {other:?}"),
            }
        }

        fn command(&mut self, request: u64, name: &str, key: &str, payload: &[u8]) -> Outbound {
            let msg =
                Message::command(request, name.to_string(), key.to_string(), payload.to_vec());
            let mut out = Vec::new();
            frame::put_message(&mut out, &msg, usize::MAX).unwrap();
            self.send_raw(&out);
            match self.next_item().unwrap() {
                WireItem::Outbound(reply) => reply,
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
                                self.queued.push_back(WireItem::Outbound(out));
                            }
                            ClientEvent::Pong(_) => {}
                            ClientEvent::GoAway { code, detail } => {
                                panic!("unexpected GOAWAY ({code:?}): {detail}");
                            }
                        },
                    }
                }
            }
        }
    }

    fn assert_valid_breakdown(bd: &zero_rs_server::LatencyBreakdown, expected: u64) {
        assert_eq!(bd.count(), expected);
        assert_eq!(
            bd.monotone_violations(),
            0,
            "all nine per-request stamps must advance monotonically"
        );
        assert_eq!(STEP_NAMES.len(), STEP_COUNT);
        for (step, name) in STEP_NAMES.iter().enumerate() {
            assert_eq!(
                bd.step_summary(step).count,
                expected,
                "step {step} ({name}) must record every request"
            );
        }
        assert_eq!(
            bd.step_sum_nanos(),
            bd.total_nanos(),
            "sum of the 8 interval means must equal total read->write latency exactly"
        );
        assert!(bd.total_summary().p50 > 0);
        let table = bd.format_table();
        for name in STEP_NAMES {
            assert!(table.contains(name), "table missing step {name}:\n{table}");
        }
        let total_label = format!("total (n={expected})");
        assert!(
            table.contains(&total_label),
            "table missing {total_label}:\n{table}"
        );
    }

    #[test]
    fn tcp_one_and_sixteen_clients_record_all_nine_monotonic_stamps() {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Native).unwrap();

        // Phase 1: single client sending commands and queries.
        let mut client = Client::connect(addr).unwrap();
        client.set_read_timeout(Some(DEADLINE)).unwrap();
        for i in 0..50u64 {
            let key = format!("acct-{}", i % 8);
            assert!(matches!(
                client.command("deposit", key, "1").unwrap(),
                Reply::Accepted { .. }
            ));
        }
        for i in 0..10u64 {
            let key = format!("acct-{}", i % 8);
            assert!(matches!(
                client.query("balance", key, "").unwrap(),
                Reply::Answer { .. }
            ));
        }
        drop(client);

        wait_for("phase 1 breakdown samples", || {
            server.latency_breakdown().count() >= 60
        });
        let after_1 = server.latency_breakdown();
        assert_valid_breakdown(&after_1, 60);

        // Phase 2: 16 concurrent clients sending 25 commands each (400 total).
        let workers: Vec<_> = (0..16u64)
            .map(|cid| {
                thread::spawn(move || {
                    let mut c = Client::connect(addr).unwrap();
                    c.set_read_timeout(Some(DEADLINE)).unwrap();
                    for i in 0..25u64 {
                        let key = format!("c{cid}-k{}", i % 4);
                        assert!(matches!(
                            c.command("deposit", key, "1").unwrap(),
                            Reply::Accepted { .. }
                        ));
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }

        wait_for("phase 2 breakdown samples", || {
            server.latency_breakdown().count() >= 460
        });
        let after_16 = server.latency_breakdown();
        let phase_16 = after_16.delta(&after_1);
        assert_valid_breakdown(&phase_16, 400);

        server.shutdown();
        runtime.shutdown();
    }

    #[cfg(all(unix, not(miri)))]
    #[test]
    fn shm_client_records_all_nine_monotonic_stamps() {
        struct TempDir(std::path::PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = TempDir(std::env::temp_dir().join(format!(
            "zr-bd-shm-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        )));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        let sock = dir.0.join("node.sock");

        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .start()
            .unwrap();
        let server = Server::builder(&runtime).listen_shm(&sock).start().unwrap();

        let mut client = Client::connect_shm(&sock).unwrap();
        client.set_read_timeout(Some(DEADLINE)).unwrap();
        for i in 0..40u64 {
            let key = format!("shm-{}", i % 8);
            assert!(matches!(
                client.command("deposit", key, "1").unwrap(),
                Reply::Accepted { .. }
            ));
        }
        for i in 0..10u64 {
            let key = format!("shm-{}", i % 8);
            assert!(matches!(
                client.query("balance", key, "").unwrap(),
                Reply::Answer { .. }
            ));
        }
        drop(client);

        wait_for("shm breakdown samples", || {
            server.latency_breakdown().count() >= 50
        });
        let bd = server.latency_breakdown();
        assert_valid_breakdown(&bd, 50);

        server.shutdown();
        runtime.shutdown();
    }

    #[test]
    fn attached_partition_resident_records_all_nine_monotonic_stamps() {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .start()
            .unwrap();
        let handle = runtime.handle();
        let local_key = key_for(&handle, 0);
        let foreign_key = key_for(&handle, 1);
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, local())
            .configure(|c| {
                c.attach_to_partitions = true;
            })
            .start()
            .unwrap();
        let addr = server.addr(Protocol::Native).unwrap();

        let mut conn = WireConn::connect(addr);
        let attached = conn.hello_and_attach(0);
        assert!(
            attached.is_ok(),
            "attach to partition 0 must succeed: {attached:?}"
        );

        for req in 1..=40u64 {
            let out = conn.command(req, "deposit", &local_key, b"1");
            assert!(matches!(out.reply, Reply::Accepted { .. }));
        }
        for req in 41..=50u64 {
            let out = conn.command(req, "deposit", &foreign_key, b"1");
            assert!(matches!(out.reply, Reply::Accepted { .. }));
        }
        drop(conn);

        wait_for("attached resident breakdown samples", || {
            server.latency_breakdown().count() >= 50
        });
        let bd = server.latency_breakdown();
        assert_valid_breakdown(&bd, 50);

        server.shutdown();
        runtime.shutdown();
    }
}

#[cfg(not(feature = "latency-breakdown"))]
mod disabled {
    use std::net::SocketAddr;
    use std::thread;
    use std::time::{Duration, Instant};

    use zero_rs_server::{Protocol, Server};
    use zr_client::{Client, Reply};
    use zr_runtime::Runtime;
    use zr_testkit::Ledger;

    #[test]
    fn default_build_serves_requests_cleanly_without_breakdown_feature() {
        let runtime = Runtime::builder(Ledger)
            .memory()
            .partitions(2)
            .start()
            .unwrap();
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Native, addr)
            .start()
            .unwrap();
        let mut client = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        for _ in 0..10 {
            assert!(matches!(
                client.command("deposit", "alice", "1").unwrap(),
                Reply::Accepted { .. }
            ));
        }
        drop(client);
        let stop = Instant::now() + Duration::from_secs(10);
        while server.latency().count() < 10 {
            assert!(Instant::now() < stop, "timed out waiting for edge latency");
            thread::sleep(Duration::from_millis(2));
        }
        assert!(server.latency().count() >= 10);
        server.shutdown();
        runtime.shutdown();
    }
}
