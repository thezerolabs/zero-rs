//! Live multi-node server integration tests for operational admin endpoints and
//! partition-affine native attachment on replicated groups:
//! `GET /admin/placement`, `POST /admin/members/transfer-leadership`,
//! `POST /admin/views/rebuild`, and zero cross-thread hand-offs on an attached
//! native connection to a 3-node replication group.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::{Value, json};
use zero_rs_server::{AdminToken, Protocol, Server};
use zr_core::{
    Lsn, PartitionId, Projection, RefusalCode, RoutingSeed, StoreError, Timestamp, ViewBatch,
    ViewStore,
};
use zr_gateway::{Message, Outbound, Reply};
use zr_runtime::{
    Call, GossipConfig, GroupConfig, Inbound, LinkConfig, Outcome, PeerLinks, ReplicaConfig,
    Runtime, TcpLinks,
};
use zr_testkit::ledger::{Answer, Command, Fact, Ledger, Query};
use zr_wire::ClientEvent;
use zr_wire::frame::{
    self, Attached, ClientHello, Direction, FrameDecoder, FrameLimits, OutboundBatch, ServerHello,
};

const TOKEN: &str = "server-admin-ops-token-0123456789abcdef";
const SEED: RoutingSeed = RoutingSeed::from_bytes([31; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(20);
const SETTLE: Duration = Duration::from_secs(60);
const CLIENT_MAX_FRAME: u32 = 1 << 20;

fn local_v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn token() -> AdminToken {
    AdminToken::new(TOKEN).unwrap()
}

fn quick(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("request did not settle within {PATIENCE:?}"))
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + SETTLE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn parse_http(raw: &[u8]) -> Option<(u16, String, String)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = String::from_utf8_lossy(&raw[split + 4..]).into_owned();
    let status = head.lines().next()?.split(' ').nth(1)?.parse().ok()?;
    Some((status, head, body))
}

fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &str,
    body: &str,
) -> (u16, String, String) {
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        tcp,
        "{method} {path} HTTP/1.1\r\nhost: {addr}\r\n{extra_headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw).unwrap();
    parse_http(&raw).expect("valid HTTP response")
}

fn admin_get_json(addr: SocketAddr, path: &str) -> (u16, Value) {
    let (status, _, body) = http_req(
        addr,
        "GET",
        path,
        &format!("authorization: Bearer {TOKEN}\r\n"),
        "",
    );
    let parsed = serde_json::from_str(&body)
        .unwrap_or_else(|e| panic!("invalid JSON from GET {path} ({status}): {e}: {body}"));
    (status, parsed)
}

fn admin_post_cmd(addr: SocketAddr, path: &str, payload: &Value) -> Value {
    let body = payload.to_string();
    let (status, _, resp) = http_req(
        addr,
        "POST",
        path,
        &format!(
            "authorization: Bearer {TOKEN}\r\nx-zr-admin: 1\r\ncontent-type: application/json\r\n"
        ),
        &body,
    );
    assert_eq!(status, 202, "POST {path} must return 202 Accepted: {resp}");
    let accepted: Value = serde_json::from_str(&resp).unwrap();
    let id = accepted["command"].as_u64().expect("command id");
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out polling command {id} on {addr}"
        );
        let (st, poll) = admin_get_json(addr, &format!("/admin/commands/{id}"));
        assert_eq!(st, 200, "poll status {st}: {poll}");
        if poll["status"].as_str() != Some("pending") {
            return poll;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

struct Node {
    server: Server,
    runtime: Runtime<Ledger>,
    admin_addr: Option<SocketAddr>,
    native_addr: Option<SocketAddr>,
}

impl Node {
    fn shutdown(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

fn ask_deposit(nodes: &[Node], key: &str, amount: u64) -> (usize, Lsn) {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "no node accepted deposit({key})");
        match answered(
            nodes[at]
                .runtime
                .handle()
                .command(key, Command::Deposit(amount)),
        ) {
            Outcome::Accepted { position, .. } => return (at, position.lsn),
            Outcome::Refused(r) => {
                if let Some(hint) = r.leader.map(usize::from)
                    && hint < nodes.len()
                    && hint != at
                {
                    at = hint;
                } else {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            other => panic!("unexpected deposit outcome: {other:?}"),
        }
    }
}

fn ask_balance(nodes: &[Node], key: &str) -> u64 {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "no node answered balance({key})");
        match answered(nodes[at].runtime.handle().query(key, Query::Balance)) {
            Outcome::Answer {
                answer: Answer(n), ..
            } => return n,
            Outcome::Refused(r) => {
                if let Some(hint) = r.leader.map(usize::from)
                    && hint < nodes.len()
                    && hint != at
                {
                    at = hint;
                } else {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            other => panic!("unexpected query outcome: {other:?}"),
        }
    }
}

/// Wrapper around live `TcpLinks` that drops outbound traffic to or from any
/// cut node while keeping `Inbound` placement and version negotiation intact.
struct CutLinks {
    me: u16,
    inner: TcpLinks,
    cuts: Arc<[AtomicBool]>,
}

impl PeerLinks for CutLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        self.inner.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.inner.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if self.cuts[usize::from(self.me)].load(Ordering::SeqCst)
            || self
                .cuts
                .get(usize::from(to))
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return false;
        }
        self.inner.send(to, version, message)
    }

    fn versions(&self, into: &mut [u16]) {
        self.inner.versions(into);
    }

    fn stop(&self) {
        self.inner.stop();
    }
}

/// Minimal in-memory `ViewStore` using only `zr_core` types.
#[derive(Default)]
struct MapViewStore {
    checkpoint: Lsn,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl ViewStore for MapViewStore {
    fn checkpoint(&self) -> Lsn {
        self.checkpoint
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        for (k, v) in &batch.puts {
            self.entries.insert(k.clone(), v.clone());
        }
        for k in &batch.deletes {
            self.entries.remove(k);
        }
        self.checkpoint = checkpoint;
        Ok(())
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.entries.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        for (k, v) in self.entries.range(prefix.to_vec()..) {
            if !k.starts_with(prefix) {
                break;
            }
            if !visit(k, v) {
                break;
            }
        }
        Ok(())
    }
}

struct BalancesProjection;

impl Projection<Ledger> for BalancesProjection {
    fn name(&self) -> &str {
        "balances"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(amount) = fact {
            let acct = String::from_utf8_lossy(key);
            out.put(format!("acct/{acct}"), format!("{lsn}:{amount}"));
        }
    }
}

#[derive(Debug)]
#[allow(dead_code)]
enum WireItem {
    Hello(ServerHello),
    Attached(Attached),
    Outbound(Outbound),
    GoAway { code: RefusalCode, detail: String },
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
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        stream.set_write_timeout(Some(PATIENCE)).unwrap();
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

    fn hello_and_attach(&mut self, partition: PartitionId) -> (ServerHello, Attached) {
        let mut out = zr_wire::PREFACE.to_vec();
        let hello = ClientHello {
            version: zr_wire::VERSION,
            capabilities: frame::CAP_AFFINE,
            max_frame: CLIENT_MAX_FRAME,
        };
        frame::put_ping(&mut out, &hello.encode()).unwrap();
        self.send_raw(&out);
        let server_hello = match self.next_item().unwrap() {
            WireItem::Hello(h) => h,
            other => panic!("expected HELLO, got {other:?}"),
        };
        assert_ne!(
            server_hello.capabilities & frame::CAP_AFFINE,
            0,
            "server must advertise CAP_AFFINE when attach_to_partitions is on"
        );
        let mut attach_buf = Vec::new();
        frame::put_attach(&mut attach_buf, partition).unwrap();
        self.send_raw(&attach_buf);
        let attached = match self.next_item().unwrap() {
            WireItem::Attached(a) => a,
            other => panic!("expected ATTACHED, got {other:?}"),
        };
        (server_hello, attached)
    }

    fn command(&mut self, request: u64, name: &str, key: &str, payload: &[u8]) -> Outbound {
        let msg = Message::command(request, name.to_string(), key.to_string(), payload.to_vec());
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
                            self.queued.push_back(WireItem::GoAway { code, detail });
                        }
                    },
                }
            }
        }
    }
}

fn start_admin_group(
    cluster_id: u64,
    partitions: u32,
    tune: fn(&mut ReplicaConfig),
    gossip_cfg: GossipConfig,
    with_view: bool,
    snapshot_every: u64,
) -> (Vec<Node>, Arc<[AtomicBool]>) {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let cuts: Arc<[AtomicBool]> = (0..3).map(|_| AtomicBool::new(false)).collect();

    let mut nodes = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let me_u16 = me as u16;
        let inner = TcpLinks::new(me_u16, listener, peers.clone(), LinkConfig::default()).unwrap();
        let links: Arc<dyn PeerLinks> = Arc::new(CutLinks {
            me: me_u16,
            inner,
            cuts: cuts.clone(),
        });
        let mut gcfg = GroupConfig::new(cluster_id, me_u16, 3, SEED).with_gossip_config(gossip_cfg);
        gcfg.new_group = true;
        gcfg.tune = tune;
        let mut builder = Runtime::builder(Ledger)
            .partitions(partitions)
            .configure(|c| {
                if snapshot_every > 0 {
                    c.snapshot_every = snapshot_every;
                }
            })
            .memory();
        if with_view {
            builder = builder.view(|_| {
                Ok((
                    Box::new(BalancesProjection),
                    Box::new(MapViewStore::default()),
                ))
            });
        }
        let runtime = builder.group(gcfg, links).start().unwrap();
        let server = Server::builder(&runtime)
            .listen_with_admin(Protocol::Http, local_v4())
            .admin_token(token())
            .start()
            .unwrap();
        let admin_addr = server.addrs()[0].1;
        nodes.push(Node {
            server,
            runtime,
            admin_addr: Some(admin_addr),
            native_addr: None,
        });
    }
    (nodes, cuts)
}

// ---------------------------------------------------------------------------
// 1. GET /admin/placement over live HTTP on a 3-node cluster
// ---------------------------------------------------------------------------

#[test]
fn admin_placement_endpoint_returns_converged_snapshot_and_enforces_guards() {
    let gossip_cfg = GossipConfig {
        table_interval_ns: 40 * MS,
        hint_flush_interval_ns: 200 * MS,
        ..GossipConfig::default()
    };
    let (nodes, _cuts) = start_admin_group(61, 2, quick, gossip_cfg, false, 0);

    let (leader0, _) = ask_deposit(&nodes, "alice", 10);
    let admin0 = nodes[0].admin_addr.unwrap();

    // Auth, method, and query-string guards.
    let (unauth, _, _) = http_req(admin0, "GET", "/admin/placement", "", "");
    assert_eq!(unauth, 401);
    let (bad_method, _, _) = http_req(
        admin0,
        "POST",
        "/admin/placement",
        &format!("authorization: Bearer {TOKEN}\r\nx-zr-admin: 1\r\n"),
        "{}",
    );
    assert_eq!(bad_method, 405);
    let (bad_query, _, _) = http_req(
        admin0,
        "GET",
        "/admin/placement?extra=1",
        &format!("authorization: Bearer {TOKEN}\r\n"),
        "",
    );
    assert_eq!(bad_query, 400);

    let expected_fp = format!("{:016x}", SEED.fingerprint());
    wait_for(
        "GET /admin/placement converges across all 3 servers",
        || {
            nodes.iter().enumerate().all(|(idx, node)| {
                let (st, val) = admin_get_json(node.admin_addr.unwrap(), "/admin/placement");
                if st != 200
                    || val["cluster_id"].as_u64() != Some(61)
                    || val["node_id"].as_u64() != Some(idx as u64)
                    || val["partitions"].as_u64() != Some(2)
                    || val["routing_seed"].as_str() != Some(expected_fp.as_str())
                {
                    return false;
                }
                let Some(entries) = val["entries"].as_array() else {
                    return false;
                };
                entries.len() == 2
                    && entries.iter().all(|e| {
                        e["members"].as_array().is_some_and(|m| m.len() == 3)
                            && e["primary"].as_u64().is_some()
                    })
            })
        },
    );

    // Sanity check: placement entry for partition owning "alice" matches observed leader.
    let part = nodes[0].runtime.handle().partition_of(b"alice");
    let (st, snap) = admin_get_json(admin0, "/admin/placement");
    assert_eq!(st, 200);
    let entry = snap["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["partition"].as_u64() == Some(u64::from(part)))
        .expect("entry for alice's partition");
    assert_eq!(entry["primary"].as_u64(), Some(leader0 as u64));

    for node in nodes {
        node.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 2. POST /admin/members/transfer-leadership over live HTTP
// ---------------------------------------------------------------------------

#[test]
fn admin_transfer_leadership_endpoint_moves_primary_via_http() {
    let (nodes, _cuts) = start_admin_group(62, 1, quick, GossipConfig::default(), false, 0);
    let (primary, _) = ask_deposit(&nodes, "alice", 40);
    let target = (primary + 1) % 3;

    // Backup node refuses transfer-leadership with reason "not_primary".
    let refused = admin_post_cmd(
        nodes[target].admin_addr.unwrap(),
        "/admin/members/transfer-leadership",
        &json!({ "partition": 0, "target": primary }),
    );
    assert_eq!(refused["status"].as_str(), Some("refused"), "{refused}");
    assert_eq!(refused["reason"].as_str(), Some("not_primary"), "{refused}");

    // Primary node accepts transfer-leadership and hands leadership to target.
    let done = admin_post_cmd(
        nodes[primary].admin_addr.unwrap(),
        "/admin/members/transfer-leadership",
        &json!({ "partition": 0, "target": target }),
    );
    assert_eq!(done["status"].as_str(), Some("done"), "{done}");
    assert_eq!(
        done["outcome"]["kind"].as_str(),
        Some("transferred_leadership"),
        "{done}"
    );
    assert_eq!(
        done["outcome"]["target"].as_u64(),
        Some(target as u64),
        "{done}"
    );

    wait_for(
        "target becomes primary via HTTP transfer-leadership",
        || {
            matches!(
                answered(
                    nodes[target]
                        .runtime
                        .handle()
                        .command("alice", Command::Deposit(15))
                ),
                Outcome::Accepted { .. }
            )
        },
    );
    assert_eq!(ask_balance(&nodes, "alice"), 55);

    for node in nodes {
        node.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 3. POST /admin/views/rebuild recovers a skipped view over live HTTP
// ---------------------------------------------------------------------------

#[test]
fn admin_views_rebuild_endpoint_recovers_skipped_view_via_http() {
    fn small_log(c: &mut ReplicaConfig) {
        quick(c);
        c.max_batches = 32;
        c.release_step = 4;
    }

    let (nodes, cuts) = start_admin_group(63, 1, small_log, GossipConfig::default(), true, 8);
    let (primary, _) = ask_deposit(&nodes, "alice", 10);
    let _ = ask_deposit(&nodes, "bob", 20);
    let lagged = (primary + 2) % 3;
    let healthy = (primary + 1) % 3;

    wait_for("all three servers observe initial view checkpoint", || {
        nodes.iter().all(|n| {
            n.runtime
                .handle()
                .view("balances")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= Lsn(2))
        })
    });

    // Cut lagged node over live TcpLinks and advance snapshots well past LSN 2.
    cuts[lagged].store(true, Ordering::SeqCst);
    let mut last_lsn = Lsn(2);
    for i in 1..=36u64 {
        let acct = match i % 3 {
            0 => "alice",
            1 => "bob",
            _ => "carol",
        };
        let (_, at) = ask_deposit(&nodes, acct, 10 + i);
        last_lsn = at;
    }

    // Reconnect lagged node: snapshot install skips its view and degrades health.
    cuts[lagged].store(false, Ordering::SeqCst);
    wait_for(
        "lagged server installs snapshot and reports skipped view",
        || {
            nodes[lagged]
                .runtime
                .health()
                .followers
                .iter()
                .any(|(p, name, _)| *p == 0 && name == "balances")
        },
    );
    wait_for("healthy peer view catches up through last_lsn", || {
        nodes[healthy]
            .runtime
            .handle()
            .view("balances")
            .and_then(|v| v.checkpoint(0).ok())
            .is_some_and(|cp| cp >= last_lsn)
    });

    // Rebuild the skipped view via POST /admin/views/rebuild over HTTP using
    // the `"view"` key sent by `zr-ctl rebuild-view`.
    let done = admin_post_cmd(
        nodes[lagged].admin_addr.unwrap(),
        "/admin/views/rebuild",
        &json!({ "partition": 0, "view": "balances" }),
    );
    assert_eq!(done["status"].as_str(), Some("done"), "{done}");
    assert_eq!(
        done["outcome"]["kind"].as_str(),
        Some("rebuilt_view"),
        "{done}"
    );
    assert_eq!(done["outcome"]["name"].as_str(), Some("balances"), "{done}");
    assert!(
        done["outcome"]["checkpoint"].as_u64().unwrap_or(0) >= last_lsn.0,
        "{done}"
    );

    // Also verify the `"name"` alias is accepted on the same endpoint.
    let done_alias = admin_post_cmd(
        nodes[lagged].admin_addr.unwrap(),
        "/admin/views/rebuild",
        &json!({ "partition": 0, "name": "balances" }),
    );
    assert_eq!(done_alias["status"].as_str(), Some("done"), "{done_alias}");

    // Health recovers and rebuilt view matches healthy peer on past and new writes.
    assert!(
        nodes[lagged].runtime.health().is_ok(),
        "health should recover: {:?}",
        nodes[lagged].runtime.health()
    );
    let v_healthy = nodes[healthy].runtime.handle().view("balances").unwrap();
    let v_rebuilt = nodes[lagged].runtime.handle().view("balances").unwrap();
    for key in [b"acct/alice".as_slice(), b"acct/bob", b"acct/carol"] {
        assert_eq!(
            v_rebuilt.get(0, key).unwrap(),
            v_healthy.get(0, key).unwrap()
        );
    }

    let (_, after_lsn) = ask_deposit(&nodes, "erin", 99);
    wait_for("rebuilt view follows new writes", || {
        v_rebuilt.checkpoint(0).unwrap() >= after_lsn
            && v_healthy.checkpoint(0).unwrap() >= after_lsn
    });
    assert_eq!(
        v_rebuilt.get(0, b"acct/erin").unwrap(),
        v_healthy.get(0, b"acct/erin").unwrap()
    );

    for node in nodes {
        node.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 4. Attached native connection on a 3-node replicated group: 0 hand-offs
// ---------------------------------------------------------------------------

#[test]
fn attached_native_connection_on_replicated_group_has_zero_handoffs() {
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    let mut nodes = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let me_u16 = me as u16;
        let links = TcpLinks::new(me_u16, listener, peers.clone(), LinkConfig::default()).unwrap();
        let mut gcfg = GroupConfig::new(64, me_u16, 3, SEED);
        gcfg.new_group = true;
        gcfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .memory()
            .group(gcfg, Arc::new(links))
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .configure(|c| {
                c.edges = 1;
                c.attach_to_partitions = true;
            })
            .listen(Protocol::Native, local_v4())
            .start()
            .unwrap();
        let native_addr = server.addr(Protocol::Native).unwrap();
        nodes.push(Node {
            server,
            runtime,
            admin_addr: None,
            native_addr: Some(native_addr),
        });
    }

    // Identify the primary of partition 0.
    let (primary, _) = ask_deposit(&nodes, "alice", 1);
    let primary_handle = nodes[primary].runtime.handle();
    let native_addr = nodes[primary].native_addr.unwrap();

    // Open a native TCP connection directly to the primary and attach to partition 0.
    let mut conn = WireConn::connect(native_addr);
    let (_hello, attached) = conn.hello_and_attach(0);
    assert!(
        attached.is_ok(),
        "ATTACH(0) must succeed on group primary: {attached:?}"
    );
    assert_eq!(attached.partition, 0);

    // Warm up one command so the dock adoption wake-up has settled.
    let warm = conn.command(1, "deposit", "alice", b"5");
    assert!(matches!(warm.reply, Reply::Accepted { .. }), "{warm:?}");

    // 15 sequential commands over the attached native connection on the group primary
    // cross 0 edge<->partition threads and issue 0 edge<->partition wake-ups.
    let before = primary_handle.path_counts(0);
    for req in 2..=16u64 {
        let out = conn.command(req, "deposit", "alice", b"1");
        assert_eq!(out.request, req);
        assert!(matches!(out.reply, Reply::Accepted { .. }), "{out:?}");
    }
    let after = primary_handle.path_counts(0);
    assert_eq!(
        after.total_handoffs() - before.total_handoffs(),
        0,
        "attached commands on group primary must cross 0 threads: before={before:?} after={after:?}"
    );
    assert_eq!(
        after.edge_wakeups - before.edge_wakeups,
        0,
        "attached commands on group primary must issue 0 edge wake-ups: before={before:?} after={after:?}"
    );

    let rstats = nodes[primary].server.resident_stats();
    assert_eq!(rstats.len(), 1);
    assert_eq!(rstats[0].attached, 1);
    assert!(!rstats[0].dead);

    drop(conn);
    for node in nodes {
        node.shutdown();
    }
}
