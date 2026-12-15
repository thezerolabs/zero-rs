//! Real-node HTTP admin integration tests for cluster-wide read-only write
//! fencing (`GET /admin/fence`, `POST /admin/fence`, and `POST /admin/unfence`).

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zero_rs_server::{AdminToken, Protocol, Server};
use zr_core::{IdemKey, RefusalCode, RoutingSeed};
use zr_runtime::{
    Call, DirStorage, GroupConfig, LinkConfig, Outcome, PeerLinks, ReplicaConfig, Runtime, TcpLinks,
};
use zr_testkit::ledger::{Answer, Balance, Command, Ledger, Query};

const TOKEN: &str = "server-admin-fence-token-0123456789abcdef";
const SEED: RoutingSeed = RoutingSeed::from_bytes([29; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-server-fence-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn bind_ephemeral() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn rebind(addr: SocketAddr) -> TcpListener {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match TcpListener::bind(addr) {
            Ok(l) => return l,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("rebind {addr} failed: {e}"),
        }
    }
}

fn local_v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn token() -> AdminToken {
    AdminToken::new(TOKEN).unwrap()
}

fn parse_http(raw: &[u8]) -> Option<(u16, String, String)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    let status = head.lines().next()?.split(' ').nth(1)?.parse().ok()?;
    Some((status, head, body))
}

fn get_json(addr: SocketAddr, path: &str) -> (u16, Value) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        tcp,
        "GET {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {TOKEN}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).unwrap();
    let (status, _, body) = parse_http(&raw).expect("valid HTTP response");
    let parsed = serde_json::from_str(&body)
        .unwrap_or_else(|e| panic!("invalid JSON from GET {path} ({status}): {e}: {body}"));
    (status, parsed)
}

fn post_cmd(addr: SocketAddr, path: &str, payload: &Value) -> Value {
    let body = payload.to_string();
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        tcp,
        "POST {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {TOKEN}\r\nx-zr-admin: 1\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).unwrap();
    let (status, _, resp) = parse_http(&raw).expect("valid HTTP response");
    assert_eq!(status, 202, "POST {path} must return 202 Accepted: {resp}");
    let accepted: Value = serde_json::from_str(&resp).unwrap();
    let id = accepted["command"].as_u64().expect("command id");
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out polling command {id} on {addr}"
        );
        let (st, poll) = get_json(addr, &format!("/admin/commands/{id}"));
        assert_eq!(st, 200, "poll status {st}: {poll}");
        if poll["status"].as_str() != Some("pending") {
            return poll;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

struct LiveNode {
    runtime: Runtime<Ledger>,
    server: Server,
    peer_addr: SocketAddr,
    admin_addr: SocketAddr,
}

impl LiveNode {
    fn shutdown(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

fn start_node(cluster_id: u64, me: u16, dir: &Path, listener: TcpListener) -> LiveNode {
    let links = Arc::new(TcpLinks::listen(me, listener, LinkConfig::default()).unwrap());
    let peer_addr = links.local_addr();
    let mut cfg = GroupConfig::node(cluster_id, me, SEED).with_peer_address(peer_addr.to_string());
    cfg.tune = quick;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(dir).unwrap())
        .group(cfg, links as Arc<dyn PeerLinks>)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local_v4())
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(token())
        .start()
        .unwrap();
    let admin_addr = server.addrs()[1].1;
    LiveNode {
        runtime,
        server,
        peer_addr,
        admin_addr,
    }
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn deposit(nodes: &[Option<LiveNode>], key: &str, idem: u128, amount: u64) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "deposit timed out");
        for slot in nodes {
            let Some(n) = slot.as_ref() else {
                continue;
            };
            match answered(n.runtime.handle().command_once(
                key,
                IdemKey(idem),
                Command::Deposit(amount),
            )) {
                Outcome::Accepted {
                    reply: Balance(b), ..
                } => return b,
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

fn balance(nodes: &[Option<LiveNode>], key: &str) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "balance timed out");
        for slot in nodes {
            let Some(n) = slot.as_ref() else {
                continue;
            };
            match answered(n.runtime.handle().query(key, Query::Balance)) {
                Outcome::Answer {
                    answer: Answer(b), ..
                } => return b,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::ShuttingDown
                            | RefusalCode::Stopped
                            | RefusalCode::Unavailable
                    ) => {}
                other => panic!("unexpected balance outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn find_primary_admin(nodes: &[Option<LiveNode>]) -> (usize, SocketAddr) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        for (i, slot) in nodes.iter().enumerate() {
            let Some(n) = slot.as_ref() else {
                continue;
            };
            let (st, m) = get_json(n.admin_addr, "/admin/members/0");
            if st == 200
                && m["state"].as_str() == Some("active")
                && m["consensus_role"].as_str() == Some("primary")
            {
                return (i, n.admin_addr);
            }
        }
        assert!(Instant::now() < deadline, "no primary found via HTTP");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn http_admin_fence_blocks_writes_persists_across_restart_and_unfences() {
    let folder = Folder::new("group-fence");
    let cluster_id = 0x1660_0412;
    let dirs = [folder.sub("n0"), folder.sub("n1"), folder.sub("n2")];
    let listeners = [bind_ephemeral(), bind_ephemeral(), bind_ephemeral()];
    let peer_addrs = [
        listeners[0].local_addr().unwrap(),
        listeners[1].local_addr().unwrap(),
        listeners[2].local_addr().unwrap(),
    ];

    let mut nodes: Vec<Option<LiveNode>> = listeners
        .into_iter()
        .enumerate()
        .map(|(i, l)| Some(start_node(cluster_id, i as u16, &dirs[i], l)))
        .collect();

    let formation_members: Vec<Value> = (0..3)
        .map(|i| {
            let n = nodes[i].as_ref().unwrap();
            json!({
                "node": i,
                "stint": 0,
                "addresses": [
                    { "use": "peer", "address": peer_addrs[i].to_string() },
                    { "use": "admin", "address": n.admin_addr.to_string() }
                ]
            })
        })
        .collect();
    let members_json = json!({
        "partition": 0,
        "members": formation_members
    });
    for slot in &nodes {
        let addr = slot.as_ref().unwrap().admin_addr;
        let res = post_cmd(addr, "/admin/members/new-group", &members_json);
        assert_eq!(
            res["status"].as_str(),
            Some("done"),
            "new-group failed: {res}"
        );
    }

    assert_eq!(deposit(&nodes, "acct", 1, 100), 100);
    assert_eq!(balance(&nodes, "acct"), 100);

    // 1. `GET /admin/fence` initially reports unfenced on every node.
    let (_, primary_addr) = find_primary_admin(&nodes);
    let (st, initial_fence) = get_json(primary_addr, "/admin/fence");
    assert_eq!(st, 200, "GET /admin/fence failed: {initial_fence}");
    assert_eq!(initial_fence["fenced"].as_bool(), Some(false));
    assert_eq!(
        initial_fence["partitions"][0]["fenced"].as_bool(),
        Some(false)
    );

    // 2. `POST /admin/fence` at epoch 5 replicates and commits across the group.
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "POST /admin/fence timed out");
        let (_, paddr) = find_primary_admin(&nodes);
        let res = post_cmd(paddr, "/admin/fence", &json!({"epoch": 5}));
        if res["status"].as_str() == Some("done") {
            break;
        }
        assert_eq!(
            res["reason"].as_str(),
            Some("not_primary"),
            "unexpected /admin/fence refusal: {res}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Wait for all 3 nodes to report `fenced = true` at epoch 5 via `GET /admin/fence`.
    let deadline = Instant::now() + PATIENCE;
    loop {
        let all_fenced = nodes.iter().all(|slot| {
            let addr = slot.as_ref().unwrap().admin_addr;
            let (st, info) = get_json(addr, "/admin/fence");
            st == 200
                && info["fenced"].as_bool() == Some(true)
                && info["partitions"][0]["fenced"].as_bool() == Some(true)
                && info["partitions"][0]["current_epoch"].as_u64() == Some(5)
                && info["partitions"][0]["fenced_epoch"].as_u64() == Some(5)
        });
        if all_fenced {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "GET /admin/fence did not converge to fenced=true on all 3 nodes"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // 3. Writes on the primary are refused with `Unavailable` while reads succeed!
    let (p_idx, _) = find_primary_admin(&nodes);
    match answered(
        nodes[p_idx]
            .as_ref()
            .unwrap()
            .runtime
            .handle()
            .command_once("acct", IdemKey(2), Command::Deposit(50)),
    ) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Unavailable),
        other => panic!("expected Unavailable refusal while fenced, got {other:?}"),
    }
    assert_eq!(balance(&nodes, "acct"), 100);

    // 4. Restart all 3 nodes from disk -> fence persists and still blocks writes!
    let saved_addrs: Vec<SocketAddr> = nodes
        .iter()
        .map(|s| s.as_ref().unwrap().peer_addr)
        .collect();
    for slot in &mut nodes {
        if let Some(n) = slot.take() {
            n.shutdown();
        }
    }
    for i in 0..3 {
        let l = rebind(saved_addrs[i]);
        nodes[i] = Some(start_node(cluster_id, i as u16, &dirs[i], l));
    }
    let (p_idx, p_addr) = find_primary_admin(&nodes);
    let (st, after_restart_fence) = get_json(p_addr, "/admin/fence");
    assert_eq!(st, 200);
    assert_eq!(after_restart_fence["fenced"].as_bool(), Some(true));
    assert_eq!(
        after_restart_fence["partitions"][0]["fenced_epoch"].as_u64(),
        Some(5)
    );
    match answered(
        nodes[p_idx]
            .as_ref()
            .unwrap()
            .runtime
            .handle()
            .command_once("acct", IdemKey(3), Command::Deposit(50)),
    ) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Unavailable),
        other => panic!("expected Unavailable refusal after restart, got {other:?}"),
    }
    assert_eq!(balance(&nodes, "acct"), 100);

    // 5. Stale `POST /admin/unfence` (`epoch <= 5`) is refused with `stale_epoch`.
    let (_, p_addr) = find_primary_admin(&nodes);
    let stale_res = post_cmd(p_addr, "/admin/unfence", &json!({"epoch": 5}));
    assert_eq!(stale_res["status"].as_str(), Some("refused"));
    assert_eq!(stale_res["reason"].as_str(), Some("stale_epoch"));

    // 6. `POST /admin/unfence` at strictly higher epoch 6 clears fence and restores writes!
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "POST /admin/unfence timed out");
        let (_, paddr) = find_primary_admin(&nodes);
        let res = post_cmd(paddr, "/admin/unfence", &json!({"epoch": 6}));
        if res["status"].as_str() == Some("done") {
            break;
        }
        assert_eq!(
            res["reason"].as_str(),
            Some("not_primary"),
            "unexpected /admin/unfence refusal: {res}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let deadline = Instant::now() + PATIENCE;
    loop {
        let all_unfenced = nodes.iter().all(|slot| {
            let addr = slot.as_ref().unwrap().admin_addr;
            let (st, info) = get_json(addr, "/admin/fence");
            st == 200
                && info["fenced"].as_bool() == Some(false)
                && info["partitions"][0]["fenced"].as_bool() == Some(false)
                && info["partitions"][0]["current_epoch"].as_u64() == Some(6)
        });
        if all_unfenced {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "GET /admin/fence did not converge to fenced=false on all 3 nodes"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    assert_eq!(deposit(&nodes, "acct", 4, 50), 150);
    assert_eq!(balance(&nodes, "acct"), 150);

    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}
