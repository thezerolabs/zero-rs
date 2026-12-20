//! Group `/healthz` (`without_primary`) and `/metrics` (`zr_group_*`) tests
//! against a live 3-node replicated `Server` group.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use zero_rs_server::{AdminToken, Protocol, Server};
use zr_core::{IdemKey, RefusalCode, RoutingSeed};
use zr_runtime::{Call, GroupConfig, LinkConfig, Outcome, ReplicaConfig, Runtime, TcpLinks};
use zr_testkit::ledger::{Balance, Command, Ledger};

const SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const TOKEN: &str = "health-group-test-admin-token-0123456789";
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(20);

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 200 * MS;
    c.request_timeout = 50 * MS;
}

fn local_v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

struct LiveNode {
    server: Server,
    runtime: Runtime<Ledger>,
    health_addr: SocketAddr,
    metrics_addr: SocketAddr,
}

impl LiveNode {
    fn shutdown(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

fn start_group() -> Vec<Option<LiveNode>> {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let mut nodes = Vec::with_capacity(3);
    for (me, listener) in listeners.into_iter().enumerate() {
        let me = me as u16;
        let links =
            Arc::new(TcpLinks::new(me, listener, peers.clone(), LinkConfig::default()).unwrap());
        let mut cfg = GroupConfig::new(11, me, 3, SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .memory()
            .group(cfg, links)
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .listen(Protocol::Http, local_v4())
            .listen_with_metrics(Protocol::Http, local_v4())
            .listen_with_admin(Protocol::Http, local_v4())
            .admin_token(AdminToken::new(TOKEN).unwrap())
            .start()
            .unwrap();
        let health_addr = server.addrs()[0].1;
        let metrics_addr = server.addrs()[1].1;
        nodes.push(Some(LiveNode {
            server,
            runtime,
            health_addr,
            metrics_addr,
        }));
    }
    nodes
}

fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        tcp,
        "GET {path} HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    (status, body)
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn deposit_once(nodes: &[Option<LiveNode>], key: &str, idem: u128, amount: u64) -> usize {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "deposit timed out");
        for (idx, slot) in nodes.iter().enumerate() {
            let Some(node) = slot.as_ref() else {
                continue;
            };
            match answered(node.runtime.handle().command_once(
                key,
                IdemKey(idem),
                Command::Deposit(amount),
            )) {
                Outcome::Accepted {
                    reply: Balance(_), ..
                } => return idx,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::ShuttingDown
                            | RefusalCode::Stopped
                            | RefusalCode::Unavailable
                    ) => {}
                other => panic!("unexpected deposit outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn group_health_and_metrics_report_healthy_and_without_primary() {
    let mut nodes = start_group();
    let primary_idx = deposit_once(&nodes, "acct", 1, 50);

    // Wait until all nodes report healthy status and the primary exposes all
    // five zr_group_* metric families including member ack LSNs.
    let deadline = Instant::now() + PATIENCE;
    let mut saw_all_metrics = false;
    while Instant::now() < deadline {
        let mut all_ok = true;
        for slot in &nodes {
            let node = slot.as_ref().unwrap();
            let (status, body) = http_get(node.health_addr, "/healthz");
            assert_eq!(status, 200, "{body}");
            let json: Value = serde_json::from_str(&body).unwrap();
            if json["status"].as_str() != Some("ok") {
                all_ok = false;
            }
        }
        if all_ok {
            let primary = nodes[primary_idx].as_ref().unwrap();
            let (status, metrics) = http_get(primary.metrics_addr, "/metrics");
            assert_eq!(status, 200);
            if metrics.contains("zr_group_role{partition=\"0\"} 4")
                && metrics.contains("zr_group_view{partition=\"0\"}")
                && metrics.contains("zr_group_commit_lsn{partition=\"0\"}")
                && metrics.contains("zr_group_replica_lag_records{partition=\"0\"}")
                && metrics.contains("zr_group_member_ack_lsn{partition=\"0\",member=")
            {
                saw_all_metrics = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        saw_all_metrics,
        "expected ok /healthz and all 5 zr_group_* families on primary"
    );

    // Stop 2 (f + 1) replicas so the survivor loses quorum and cannot elect a primary.
    let survivor_idx = (primary_idx + 1) % 3;
    for (idx, slot) in nodes.iter_mut().enumerate() {
        if idx != survivor_idx {
            slot.take().unwrap().shutdown();
        }
    }
    let survivor = nodes[survivor_idx].as_ref().unwrap();

    // Wait past 3 * election_timeout (600 ms) with generous margin for scheduling jitter.
    let degrade_deadline = Instant::now() + PATIENCE;
    let mut degraded_json = None;
    while Instant::now() < degrade_deadline {
        let (status, body) = http_get(survivor.health_addr, "/healthz");
        assert_eq!(status, 200, "{body}");
        let json: Value = serde_json::from_str(&body).unwrap();
        let without = json["without_primary"].as_array();
        if json["status"].as_str() == Some("degraded")
            && without.is_some_and(|arr| arr.iter().any(|e| e["partition"].as_u64() == Some(0)))
        {
            degraded_json = Some(json);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let degraded = degraded_json.expect("survivor should degrade with without_primary for p=0");
    let entry = degraded["without_primary"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["partition"].as_u64() == Some(0))
        .unwrap();
    assert!(
        entry["without_primary_ms"].as_u64().unwrap_or(0) >= 600,
        "expected without_primary_ms >= 3 * election_timeout: {degraded}"
    );

    let (status, metrics) = http_get(survivor.metrics_addr, "/metrics");
    assert_eq!(status, 200);
    for family in [
        "zr_group_role{partition=\"0\"}",
        "zr_group_view{partition=\"0\"}",
        "zr_group_commit_lsn{partition=\"0\"}",
        "zr_group_replica_lag_records{partition=\"0\"}",
    ] {
        assert!(
            metrics.contains(family),
            "missing {family} in survivor /metrics:\n{metrics}"
        );
    }

    nodes[survivor_idx].take().unwrap().shutdown();
}
