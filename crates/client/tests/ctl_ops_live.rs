//! Real-server end-to-end tests for operational `zr-ctl` commands and live
//! single-seed `GroupClient` fleet routing.
//!
//! Spins up real multi-node `Server` + `Runtime<Ledger>` clusters (with live
//! HTTP admin listeners, native protocol listeners, placement gossip, and
//! lowered `max_connections`) and executes the real `zr-ctl` binary across:
//! 1. `zr-ctl format` + booting real multi-partition `Runtime`s without
//!    `new_group` + `zr-ctl placement` (verifying `GET /admin/placement` and
//!    `routing_seed` fingerprint).
//! 2. `zr-ctl drain` (calling `POST /admin/members/transfer-leadership` and
//!    proving primaries move off the drained node).
//! 3. `zr-ctl move` (full 7-step live move on a leader-held partition, plus
//!    interrupted `--stop-after join`, `--stop-after commit`, resume, and
//!    idempotent completion).
//! 4. `zr-ctl rebalance --plan` and `--apply` onto a newly enrolled empty
//!    sixth node, plus live single-seed `GroupClient` routing across moves and
//!    rebalance.
//! 5. `zr-ctl rebuild-view` (calling `POST /admin/views/rebuild` with the
//!    `"view"` field and verifying an out-of-service view is rebuilt and
//!    healthy).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::{GroupClient, MAX_HOPS, Reply};
use zr_core::placement::{Lists, Marks, plan, ring};
use zr_core::{
    Committed, IdemKey, Lsn, Nanos, PartitionId, Partitioner, Projection, Promise, RefusalCode,
    RoutingSeed, Sink, SinkError, SinkEvent, SinkMode, StoreError, Timestamp, ViewBatch, ViewStore,
};
use zr_io::{Clock, Dir, DirLock, Faults, File, IoBuf, Pending, SimClock, SimDisk};
use zr_runtime::{
    ActiveMembers, AddressUse, Call, DirStorage, GossipConfig, GroupConfig, Inbound,
    IncarnationCause, LinkConfig, Member, MemberAddress, MemberRole, Members, MembershipError,
    MemoryAcks, MemoryQuorum, OnLoss, Origin, Outcome, PartitionSlotState, PeerLinks,
    ReplicaConfig, Role, Runtime, RuntimeConfig, TcpLinks, TransferError,
};
use zr_server::{AdminToken, Protocol, Server};
use zr_testkit::ledger::{Answer, Balance, Command as LedgerCommand, Fact, Ledger, Query};

const ZR_CTL: &str = env!("CARGO_BIN_EXE_zr-ctl");
const TOKEN: &str = "ctl-ops-live-admin-token-0123456789abcdef";
const SEED: RoutingSeed = RoutingSeed::from_bytes([53; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);
const SETTLE: Duration = Duration::from_secs(60);
const TEST_MAX_CONNECTIONS: usize = 128;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-ctl-ops-live-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn write_token(&self) -> String {
        let p = self.0.join("admin.token");
        std::fs::write(&p, format!("{TOKEN}\n")).unwrap();
        p.to_str().unwrap().to_string()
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

fn small_log_quick(c: &mut ReplicaConfig) {
    quick(c);
    c.max_batches = 32;
    c.release_step = 4;
}

fn fast_gossip() -> GossipConfig {
    GossipConfig {
        table_interval_ns: 40 * MS,
        hint_flush_interval_ns: 200 * MS,
        ..GossipConfig::default()
    }
}

fn bind_ephemeral() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

fn local_v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn admin_token() -> AdminToken {
    AdminToken::new(TOKEN).unwrap()
}

fn run_ctl(args: &[&str]) -> Output {
    Command::new(ZR_CTL).args(args).output().unwrap()
}

fn ok_ctl(args: &[&str]) -> (String, String) {
    let out = run_ctl(args);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "zr-ctl {args:?} failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    (stdout, stderr)
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("runtime call did not settle within {PATIENCE:?}"))
}

#[track_caller]
fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + SETTLE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn dir_files(path: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(path) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_file())
            && let Ok(name) = entry.file_name().into_string()
        {
            names.push(name);
        }
    }
    names.sort();
    names
}

/// Returns `true` once `replica_dir` holds at least one finalized `.snap` file
/// and its `batches/` directory has released batch 1 (`<first:020>.frame` > 1).
fn log_released_past_one(replica_dir: &Path) -> bool {
    let has_snap = dir_files(&replica_dir.join("snap"))
        .iter()
        .any(|f| f.ends_with(".snap"));
    if !has_snap {
        return false;
    }
    let min_first = dir_files(&replica_dir.join("batches"))
        .iter()
        .filter_map(|f| f.strip_suffix(".frame"))
        .filter_map(|stem| stem.parse::<u64>().ok())
        .min();
    min_first.is_some_and(|first| first > 1)
}

fn key_for_partition(partitions: u32, target: PartitionId) -> String {
    let p = Partitioner::new(partitions, SEED);
    for i in 0..100_000u32 {
        let candidate = format!("ctl-live-k-{i}");
        if p.partition_of(candidate.as_bytes()) == target {
            return candidate;
        }
    }
    panic!("no key found for partition {target}");
}

struct LiveServerNode {
    id: u16,
    dir: PathBuf,
    // Declare `server` before `runtime` so implicit Drop order on unwind
    // shuts down HTTP/native listeners before stopping the runtime.
    server: Server,
    runtime: Runtime<Ledger>,
    peer_addr: SocketAddr,
    native_addr: SocketAddr,
    admin_addr: SocketAddr,
}

impl LiveServerNode {
    fn start(
        cluster_id: u64,
        id: u16,
        partitions: u32,
        dir: PathBuf,
        listener: TcpListener,
    ) -> Self {
        let links = Arc::new(TcpLinks::listen(id, listener, LinkConfig::default()).unwrap());
        let peer_addr = links.local_addr();
        let mut cfg = GroupConfig::node(cluster_id, id, SEED)
            .with_peer_address(peer_addr.to_string())
            .with_gossip_config(fast_gossip());
        cfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(partitions)
            .storage(DirStorage::open(&dir).unwrap())
            .group(cfg, links as Arc<dyn PeerLinks>)
            .start()
            .unwrap();
        let server = Server::builder(&runtime)
            .configure(|c| {
                c.edges = 1;
                c.max_connections = TEST_MAX_CONNECTIONS;
            })
            .listen(Protocol::Native, local_v4())
            .tell_routing(0)
            .listen_with_admin(Protocol::Http, local_v4())
            .admin_token(admin_token())
            .start()
            .unwrap();
        let native_addr = server.addr(Protocol::Native).expect("native listener");
        let admin_addr = server.addr(Protocol::Http).expect("admin listener");
        if let Some(admin) = runtime.admin() {
            admin.set_listener_addresses(
                Some(native_addr.to_string()),
                Some(admin_addr.to_string()),
            );
        }
        Self {
            id,
            dir,
            server,
            runtime,
            peer_addr,
            native_addr,
            admin_addr,
        }
    }

    fn active(&self, partition: PartitionId) -> Option<ActiveMembers> {
        self.runtime
            .members(partition)
            .ok()
            .and_then(|pm| pm.active().cloned())
    }

    fn shutdown(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

fn transfer_leadership_to(nodes: &[LiveServerNode], partition: PartitionId, target: u16) {
    let deadline = Instant::now() + SETTLE;
    let target_idx = nodes
        .iter()
        .position(|n| n.id == target)
        .unwrap_or_else(|| panic!("target node {target} not in fleet"));
    loop {
        assert!(
            Instant::now() < deadline,
            "leadership transfer to node {target} on partition {partition} timed out"
        );
        if nodes[target_idx]
            .active(partition)
            .is_some_and(|a| a.consensus_role == Role::Primary && a.info.role == MemberRole::Member)
        {
            return;
        }
        let (p_idx, _) = find_primary(nodes, partition);
        if nodes[p_idx].id == target {
            return;
        }
        match nodes[p_idx].runtime.transfer_leadership(partition, target) {
            Ok(_) => {
                let step_wait = Instant::now() + Duration::from_millis(500);
                while Instant::now() < step_wait {
                    if nodes[target_idx].active(partition).is_some_and(|a| {
                        a.consensus_role == Role::Primary && a.info.role == MemberRole::Member
                    }) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
            Err(MembershipError::Transfer {
                error:
                    TransferError::NotPrimary | TransferError::Busy | TransferError::ChangeInProgress,
                ..
            })
            | Err(MembershipError::Busy(_)) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!(
                "unexpected transfer_leadership error on partition {partition} ({} -> {target}): {err}",
                nodes[p_idx].id
            ),
        }
    }
}

fn find_primary(nodes: &[LiveServerNode], partition: PartitionId) -> (usize, ActiveMembers) {
    let deadline = Instant::now() + SETTLE;
    loop {
        for (idx, n) in nodes.iter().enumerate() {
            if let Some(act) = n.active(partition)
                && act.consensus_role == Role::Primary
                && act.info.role == MemberRole::Member
            {
                return (idx, act);
            }
        }
        assert!(
            Instant::now() < deadline,
            "no primary elected for partition {partition}"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn ask_deposit(nodes: &[LiveServerNode], key: &str, idem: u128, amount: u64) -> u64 {
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(Instant::now() < deadline, "deposit({key}) timed out");
        for node in nodes {
            match answered(node.runtime.handle().command_once(
                key,
                IdemKey(idem),
                LedgerCommand::Deposit(amount),
            )) {
                Outcome::Accepted {
                    reply: Balance(b), ..
                } => return b,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader
                            | RefusalCode::Overloaded
                            | RefusalCode::Unavailable
                            | RefusalCode::Stopped
                            | RefusalCode::ShuttingDown
                    ) => {}
                other => panic!("unexpected deposit outcome: {other:?}"),
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn parse_balance_body(body: &[u8]) -> u64 {
    std::str::from_utf8(body)
        .expect("utf8 balance reply")
        .trim()
        .parse()
        .unwrap_or_else(|e| {
            panic!(
                "invalid balance reply {:?}: {e}",
                String::from_utf8_lossy(body)
            )
        })
}

fn client_deposit_once(client: &mut GroupClient, key: &str, idem: IdemKey, amount: u64) -> u64 {
    let deadline = Instant::now() + SETTLE;
    let body = amount.to_string();
    loop {
        assert!(
            Instant::now() < deadline,
            "GroupClient deposit({key}) timed out"
        );
        match client.command_idem("deposit", key.to_owned(), body.clone(), idem) {
            Ok(Reply::Accepted { body, .. }) => return parse_balance_body(&body),
            Ok(Reply::Refused(r))
                if matches!(
                    r.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Unavailable
                ) =>
            {
                std::thread::sleep(Duration::from_millis(15));
            }
            Ok(other) => panic!("unexpected GroupClient deposit reply on {key}: {other:?}"),
            Err(_) => std::thread::sleep(Duration::from_millis(15)),
        }
    }
}

fn client_balance(client: &mut GroupClient, key: &str) -> u64 {
    let deadline = Instant::now() + SETTLE;
    loop {
        assert!(
            Instant::now() < deadline,
            "GroupClient balance({key}) timed out"
        );
        match client.query("balance", key.to_owned(), "") {
            Ok(Reply::Answer { body, .. }) => return parse_balance_body(&body),
            Ok(Reply::Refused(r))
                if matches!(
                    r.code,
                    RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Unavailable
                ) =>
            {
                std::thread::sleep(Duration::from_millis(15));
            }
            Ok(other) => panic!("unexpected GroupClient query reply on {key}: {other:?}"),
            Err(_) => std::thread::sleep(Duration::from_millis(15)),
        }
    }
}

// ---------------------------------------------------------------------------
// Test 1: `zr-ctl format` -> boot real multi-partition cluster without
//         `new_group` -> `zr-ctl placement`
// ---------------------------------------------------------------------------

#[test]
fn live_zr_ctl_format_boots_multi_partition_cluster_and_placement_reports_seed_fingerprint() {
    let cluster_id = 8_101;
    let partitions = 2u32;
    let root = Folder::new("format-placement");
    let token_file = root.write_token();
    let dirs: Vec<PathBuf> = (0..3).map(|i| root.sub(&format!("n{i}"))).collect();

    // Hold peer listeners open during offline `zr-ctl format` to avoid port races.
    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let peer_addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let members_spec = format!(
        "0,peer={};1,peer={};2,peer={}",
        peer_addrs[0], peer_addrs[1], peer_addrs[2]
    );

    for node in 0..3u16 {
        for part in 0..partitions {
            let (stdout, _) = ok_ctl(&[
                "format",
                "--dir",
                dirs[usize::from(node)].to_str().unwrap(),
                "--cluster-id",
                &cluster_id.to_string(),
                "--partition",
                &part.to_string(),
                "--node",
                &node.to_string(),
                "--members",
                &members_spec,
                "--no-peer-check",
                "--json",
            ]);
            assert!(stdout.contains("\"formatted\":true"), "{stdout}");
        }
    }

    // Boot all 3 real nodes with `GroupConfig::node` (no `new_group`!) and real HTTP admin servers.
    let nodes: Vec<LiveServerNode> = listeners
        .into_iter()
        .enumerate()
        .map(|(i, listener)| {
            LiveServerNode::start(cluster_id, i as u16, partitions, dirs[i].clone(), listener)
        })
        .collect();

    let keys: Vec<String> = (0..partitions)
        .map(|p| key_for_partition(partitions, p))
        .collect();
    for (p, key) in keys.iter().enumerate() {
        assert_eq!(ask_deposit(&nodes, key, (p + 1) as u128, 25), 25);
    }

    // Wait for placement gossip convergence on all 3 servers.
    wait_for(
        "formatted 3-node cluster placement gossip converges",
        || {
            nodes.iter().all(|n| {
                n.runtime.placement_snapshot().is_some_and(|snap| {
                    snap.cluster_id == cluster_id
                        && snap.partitions == partitions
                        && snap.entries.len() == partitions as usize
                        && snap
                            .entries
                            .iter()
                            .all(|e| e.primary.is_some() && e.members.len() == 3)
                })
            })
        },
    );

    let admin0 = nodes[0].admin_addr.to_string();
    let expected_fp = format!("{:016x}", SEED.fingerprint());

    let (table, _) = ok_ctl(&["--addr", &admin0, "--token-file", &token_file, "placement"]);
    assert!(
        table.contains(&format!("cluster_id: {cluster_id}")),
        "{table}"
    );
    assert!(
        table.contains(&format!("partitions: {partitions}")),
        "{table}"
    );
    assert!(
        table.contains("PARTITION  EPOCH  VIEW  LEADER  MEMBERS"),
        "{table}"
    );

    let (json, _) = ok_ctl(&[
        "--addr",
        &admin0,
        "--token-file",
        &token_file,
        "--json",
        "placement",
    ]);
    assert!(
        json.contains(&format!("\"cluster_id\":{cluster_id}")),
        "{json}"
    );
    assert!(
        json.contains(&format!("\"partitions\":{partitions}")),
        "{json}"
    );
    assert!(
        json.contains(&format!("\"routing_seed\":\"{expected_fp}\"")),
        "expected routing_seed fingerprint {expected_fp} in placement JSON: {json}"
    );

    for node in nodes {
        node.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Test 2: Real 5 -> 6 node Server fleet: `zr-ctl placement`, `drain`,
//         `move` (full 7-step + `--stop-after` + resume), `rebalance`
//         (`--plan` and `--apply`), and single-seed `GroupClient` routing
// ---------------------------------------------------------------------------

#[test]
fn live_zr_ctl_drain_move_rebalance_and_group_client_routing() {
    let cluster_id = 8_102;
    let partitions = 6u32;
    let replicas = 3usize;
    let root = Folder::new("fleet-ops");
    let token_file = root.write_token();

    // Start 5 live Server + Runtime nodes (0..5) holding 6 ring-placed partitions of 3.
    let mut nodes: Vec<LiveServerNode> = (0..5u16)
        .map(|i| {
            LiveServerNode::start(
                cluster_id,
                i,
                partitions,
                root.sub(&format!("n{i}")),
                bind_ephemeral(),
            )
        })
        .collect();

    let ring_lists = ring(&[0, 1, 2, 3, 4], partitions, replicas).unwrap();
    for (p_idx, member_ids) in ring_lists.iter().enumerate() {
        let p = p_idx as PartitionId;
        let member_vec: Vec<Member> = member_ids
            .iter()
            .map(|&nid| {
                let n = &nodes[usize::from(nid)];
                Member::new(
                    nid,
                    0,
                    vec![
                        MemberAddress {
                            use_kind: AddressUse::Peer,
                            address: n.peer_addr.to_string(),
                        },
                        MemberAddress {
                            use_kind: AddressUse::Client,
                            address: n.native_addr.to_string(),
                        },
                        MemberAddress {
                            use_kind: AddressUse::Admin,
                            address: n.admin_addr.to_string(),
                        },
                    ],
                )
                .unwrap()
            })
            .collect();
        let members = Members::from_vec(member_vec).unwrap();
        for &nid in member_ids {
            nodes[usize::from(nid)]
                .runtime
                .new_group(p, members.clone())
                .unwrap();
        }
    }

    for p in 0..partitions {
        let _ = find_primary(&nodes, p);
    }
    wait_for(
        "5-node fleet placement gossip converges for all 6 partitions",
        || {
            nodes.iter().all(|n| {
                n.runtime.placement_snapshot().is_some_and(|snap| {
                    snap.cluster_id == cluster_id
                        && snap.partitions == partitions
                        && snap.entries.len() == partitions as usize
                        && snap.entries.iter().all(|e| {
                            e.primary.is_some()
                                && e.members.len() == replicas
                                && e.members
                                    .iter()
                                    .all(|m| m.client_addr.is_some() && m.admin_addr.is_some())
                        })
                })
            })
        },
    );

    // Real single-seed `GroupClient` given ONLY node 0's native address.
    // Query partitions unheld by node 0 first so `GroupClient` learns all 5 nodes'
    // `USE_CLIENT` addresses from real `Server` `NotLeader` TLV refusals, then
    // deposit on every partition and verify settled 0-hop routing.
    let keys: Vec<String> = (0..partitions)
        .map(|p| key_for_partition(partitions, p))
        .collect();
    let mut expected = vec![0u64; partitions as usize];
    let mut client = GroupClient::new(vec![nodes[0].native_addr]);
    client.set_read_timeout(Some(PATIENCE)).unwrap();

    // Order unheld partitions of node 0 first so single-seed discovery learns every peer address.
    let mut ordered_parts: Vec<u32> = (0..partitions)
        .filter(|&p| !ring_lists[p as usize].contains(&0))
        .collect();
    ordered_parts.extend((0..partitions).filter(|&p| ring_lists[p as usize].contains(&0)));

    for &p in &ordered_parts {
        let before_hops = client.hops();
        let got = client_deposit_once(
            &mut client,
            &keys[p as usize],
            IdemKey(u128::from(p) + 100),
            10,
        );
        assert_eq!(got, 10);
        expected[p as usize] = 10;
        let used = client.hops() - before_hops;
        assert!(
            used <= u64::from(MAX_HOPS),
            "single-seed GroupClient used {used} > {MAX_HOPS} hops on partition {p}"
        );
    }
    let settled_hops = client.hops();
    for p in 0..partitions {
        assert_eq!(
            client_balance(&mut client, &keys[p as usize]),
            expected[p as usize]
        );
    }
    assert_eq!(
        client.hops(),
        settled_hops,
        "settled single-seed GroupClient must hit every primary in 0 hops"
    );

    let admin0 = nodes[0].admin_addr.to_string();
    let expected_fp = format!("{:016x}", SEED.fingerprint());

    // 1. `zr-ctl placement` against live server.
    let (place_json, _) = ok_ctl(&[
        "--addr",
        &admin0,
        "--token-file",
        &token_file,
        "--json",
        "placement",
    ]);
    assert!(
        place_json.contains(&format!("\"cluster_id\":{cluster_id}")),
        "{place_json}"
    );
    assert!(
        place_json.contains(&format!("\"routing_seed\":\"{expected_fp}\"")),
        "{place_json}"
    );

    // 2. `zr-ctl drain`: pick a node currently leading >= 1 partition and drain it.
    let drain_node = (0..5u16)
        .find(|&nid| {
            (0..partitions).any(|p| {
                nodes[usize::from(nid)]
                    .active(p)
                    .is_some_and(|a| a.consensus_role == Role::Primary)
            })
        })
        .expect("some node leads at least one partition");
    let non_drain_admin = nodes[usize::from((drain_node + 1) % 5)]
        .admin_addr
        .to_string();
    let (drain_json, _) = ok_ctl(&[
        "--addr",
        &non_drain_admin,
        "--token-file",
        &token_file,
        "--json",
        "drain",
        &drain_node.to_string(),
    ]);
    assert!(drain_json.contains("\"remaining_led\":0"), "{drain_json}");
    for p in 0..partitions {
        let is_primary = nodes[usize::from(drain_node)]
            .active(p)
            .is_some_and(|a| a.consensus_role == Role::Primary);
        assert!(
            !is_primary,
            "drained node {drain_node} must not lead partition {p}"
        );
    }

    // 3a. `zr-ctl move` (full 7-step live move off a partition's current primary).
    let p_full = 0u32;
    let (p_full_pri_idx, p_full_act) = find_primary(&nodes, p_full);
    let from_a = nodes[p_full_pri_idx].id;
    let p_full_members: BTreeSet<u16> = p_full_act
        .info
        .record
        .members
        .iter()
        .map(|m| m.node)
        .collect();
    let to_a = (0..5u16)
        .find(|n| !p_full_members.contains(n))
        .expect("non-holder target for full move");
    let to_a_admin = nodes[usize::from(to_a)].admin_addr.to_string();
    let from_a_admin = nodes[usize::from(from_a)].admin_addr.to_string();
    let seed_a_admin = nodes[usize::from(*p_full_members.iter().find(|&&n| n != from_a).unwrap())]
        .admin_addr
        .to_string();

    let (move_a_json, _) = ok_ctl(&[
        "--addr",
        &seed_a_admin,
        "--token-file",
        &token_file,
        "--json",
        "move",
        &p_full.to_string(),
        &from_a.to_string(),
        &to_a.to_string(),
        "--at",
        &to_a_admin,
        "--from-admin",
        &from_a_admin,
    ]);
    assert!(move_a_json.contains("\"join\""), "{move_a_json}");
    assert!(move_a_json.contains("\"transfer\""), "{move_a_json}");
    assert!(move_a_json.contains("\"register\""), "{move_a_json}");
    assert!(move_a_json.contains("\"forget\""), "{move_a_json}");
    assert!(
        move_a_json.contains("\"stopped_after\":null"),
        "{move_a_json}"
    );

    // Verify target is active Member and source is Retired + forgotten with empty data dirs.
    let to_a_act = nodes[usize::from(to_a)]
        .active(p_full)
        .expect("target must be active after move");
    assert_eq!(to_a_act.info.role, MemberRole::Member);
    assert!(to_a_act.info.record.epoch >= 1);
    assert!(matches!(
        nodes[usize::from(from_a)]
            .runtime
            .members(p_full)
            .unwrap()
            .state,
        PartitionSlotState::Retired {
            forgotten: true,
            ..
        }
    ));
    let from_a_pdir = nodes[usize::from(from_a)]
        .dir
        .join(format!("p{p_full:04}"))
        .join("replica");
    assert!(dir_files(&from_a_pdir.join("batches")).is_empty());
    assert!(from_a_pdir.join("meta").join("superblock").is_file());
    assert!(from_a_pdir.join("meta").join("superblock.1").is_file());

    // Single-seed `GroupClient` follows the live move seamlessly and preserves state.
    let after_a = client_deposit_once(&mut client, &keys[p_full as usize], IdemKey(200), 15);
    expected[p_full as usize] += 15;
    assert_eq!(after_a, expected[p_full as usize]);

    // 3b. `zr-ctl move` with `--stop-after join`, `--stop-after commit`, resume, and idempotent re-run.
    let p_step = 1u32;
    let (_, p_step_act) = find_primary(&nodes, p_step);
    let p_step_members: Vec<u16> = p_step_act
        .info
        .record
        .members
        .iter()
        .map(|m| m.node)
        .collect();
    let from_b = p_step_members[0];
    let to_b = (0..5u16)
        .find(|n| !p_step_members.contains(n))
        .expect("non-holder target for stepped move");
    let to_b_admin = nodes[usize::from(to_b)].admin_addr.to_string();
    let from_b_admin = nodes[usize::from(from_b)].admin_addr.to_string();
    let seed_b_admin = nodes[usize::from(p_step_members[1])].admin_addr.to_string();

    let (step1_json, _) = ok_ctl(&[
        "--addr",
        &seed_b_admin,
        "--token-file",
        &token_file,
        "--json",
        "move",
        &p_step.to_string(),
        &from_b.to_string(),
        &to_b.to_string(),
        "--at",
        &to_b_admin,
        "--from-admin",
        &from_b_admin,
        "--stop-after",
        "join",
    ]);
    assert!(
        step1_json.contains("\"stopped_after\":\"join\""),
        "{step1_json}"
    );
    assert_eq!(
        nodes[usize::from(to_b)].active(p_step).unwrap().info.role,
        MemberRole::Learner
    );

    let (step2_json, _) = ok_ctl(&[
        "--addr",
        &seed_b_admin,
        "--token-file",
        &token_file,
        "--json",
        "move",
        &p_step.to_string(),
        &from_b.to_string(),
        &to_b.to_string(),
        "--at",
        &to_b_admin,
        "--from-admin",
        &from_b_admin,
        "--stop-after",
        "commit",
    ]);
    assert!(
        step2_json.contains("\"stopped_after\":\"commit\""),
        "{step2_json}"
    );
    assert!(
        !step2_json.contains("\"forget\""),
        "--stop-after commit must not forget source: {step2_json}"
    );
    wait_for(
        "source node from_b retires (unforgotten after --stop-after commit)",
        || {
            matches!(
                nodes[usize::from(from_b)]
                    .runtime
                    .members(p_step)
                    .unwrap()
                    .state,
                PartitionSlotState::Retired {
                    forgotten: false,
                    ..
                }
            )
        },
    );

    let (step3_json, _) = ok_ctl(&[
        "--addr",
        &seed_b_admin,
        "--token-file",
        &token_file,
        "--json",
        "move",
        &p_step.to_string(),
        &from_b.to_string(),
        &to_b.to_string(),
        "--at",
        &to_b_admin,
        "--from-admin",
        &from_b_admin,
    ]);
    assert!(step3_json.contains("\"forget\""), "{step3_json}");
    assert!(matches!(
        nodes[usize::from(from_b)]
            .runtime
            .members(p_step)
            .unwrap()
            .state,
        PartitionSlotState::Retired {
            forgotten: true,
            ..
        }
    ));

    // Idempotent 4th run reports already complete cleanly.
    let (step4_txt, _) = ok_ctl(&[
        "--addr",
        &seed_b_admin,
        "--token-file",
        &token_file,
        "move",
        &p_step.to_string(),
        &from_b.to_string(),
        &to_b.to_string(),
        "--at",
        &to_b_admin,
        "--from-admin",
        &from_b_admin,
    ]);
    assert!(step4_txt.contains("already complete"), "{step4_txt}");

    // 4. Enroll empty 6th node (`node 5`) and run `zr-ctl rebalance --plan` and `--apply`.
    let n5 = LiveServerNode::start(cluster_id, 5, partitions, root.sub("n5"), bind_ephemeral());
    let node5_binding = format!("5={}", n5.admin_addr);
    nodes.push(n5);

    // Wait for placement gossip on node 0 to reflect moves A and B before planning rebalance.
    wait_for("gossip reflects moves A and B on node 0", || {
        let ep0 = find_primary(&nodes, p_full).1.info.record.epoch;
        let ep1 = find_primary(&nodes, p_step).1.info.record.epoch;
        nodes[0].runtime.placement_snapshot().is_some_and(|snap| {
            let ok0 = snap
                .entries
                .iter()
                .any(|e| e.partition == p_full && e.epoch >= u64::from(ep0));
            let ok1 = snap
                .entries
                .iter()
                .any(|e| e.partition == p_step && e.epoch >= u64::from(ep1));
            ok0 && ok1
        })
    });

    // 4a. `rebalance --plan` (strictly read-only).
    let (plan_json, _) = ok_ctl(&[
        "--addr",
        &admin0,
        "--token-file",
        &token_file,
        "--node",
        &node5_binding,
        "--json",
        "rebalance",
        "--plan",
    ]);
    assert!(plan_json.contains("\"mode\":\"plan\""), "{plan_json}");
    assert!(
        plan_json.contains("\"to\":5"),
        "plan must move replicas onto node 5: {plan_json}"
    );
    for p in 0..partitions {
        assert_eq!(
            nodes[5].runtime.members(p).unwrap().state,
            PartitionSlotState::Empty,
            "rebalance --plan must not mutate node 5"
        );
    }

    // 4b. `rebalance --apply` (executes moves one at a time + primary transfers).
    let (apply_out, _) = ok_ctl(&[
        "--addr",
        &admin0,
        "--token-file",
        &token_file,
        "--node",
        &node5_binding,
        "rebalance",
        "--apply",
    ]);
    assert!(
        apply_out.contains("rebalance --apply: complete"),
        "{apply_out}"
    );

    // Verify balanced 6-node 6-partition R=3 layout: exactly 3 replicas per node.
    let mut rep_counts: BTreeMap<u16, u32> = (0..6).map(|n| (n, 0)).collect();
    let mut final_lists: Vec<Vec<u16>> = Vec::with_capacity(partitions as usize);
    for p in 0..partitions {
        let (_, act) = find_primary(&nodes, p);
        assert_eq!(act.info.record.members.len(), replicas);
        let ids: Vec<u16> = act.info.record.members.iter().map(|m| m.node).collect();
        for &nid in &ids {
            *rep_counts.entry(nid).or_default() += 1;
        }
        final_lists.push(ids);
    }
    for (&nid, &reps) in &rep_counts {
        assert_eq!(
            reps, 3,
            "node {nid} replica count {reps} != 3 after 6-node rebalance: {rep_counts:?}"
        );
    }

    // Check primary balance; if a non-target backup transiently won a view change
    // during `rebalance --apply`'s `wait_leader_changed`, settle each partition onto
    // its canonical planned leader with retry before asserting 1 primary per node.
    let measure_primaries = |nodes: &[LiveServerNode]| -> (BTreeMap<u16, u32>, Option<u32>) {
        let mut counts: BTreeMap<u16, u32> = (0..6).map(|n| (n, 0)).collect();
        let mut n5_part = None;
        for p in 0..partitions {
            let (p_idx, _) = find_primary(nodes, p);
            *counts.entry(nodes[p_idx].id).or_default() += 1;
            if nodes[p_idx].id == 5 {
                n5_part = Some(p);
            }
        }
        (counts, n5_part)
    };
    let (mut pri_counts, mut node5_primary_part) = measure_primaries(&nodes);
    if pri_counts.values().any(|&c| c != 1) {
        let lists = Lists::new(final_lists).unwrap();
        let canonical = plan(cluster_id, &lists, &[0, 1, 2, 3, 4, 5], &[], &Marks::new()).unwrap();
        for p in 0..partitions {
            if let Some(target) = canonical.leaders().get(p) {
                transfer_leadership_to(&nodes, p, target);
            }
        }
        (pri_counts, node5_primary_part) = measure_primaries(&nodes);
    }
    for (&nid, &pris) in &pri_counts {
        assert_eq!(
            pris, 1,
            "node {nid} primary count {pris} != 1 after 6-node rebalance: {pri_counts:?}"
        );
    }
    let p5 = node5_primary_part.expect("node 5 must lead one partition after rebalance");

    // Single-seed `GroupClient` discovers node 5 from live `NotLeader` TLV redirects and
    // executes both reads and writes across all 6 partitions cleanly.
    for p in 0..partitions {
        assert_eq!(
            client_balance(&mut client, &keys[p as usize]),
            expected[p as usize],
            "balance mismatch on partition {p} after rebalance"
        );
    }
    let bal_on_n5 = client_deposit_once(&mut client, &keys[p5 as usize], IdemKey(300), 33);
    expected[p5 as usize] += 33;
    assert_eq!(bal_on_n5, expected[p5 as usize]);

    for node in nodes {
        node.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Test 3: `zr-ctl rebuild-view` over live HTTP recovers a skipped view
// ---------------------------------------------------------------------------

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

    fn set_spin(&self, spin: Duration) {
        self.inner.set_spin(spin);
    }

    fn bound_failure_detection(&self, within: Duration) {
        self.inner.bound_failure_detection(within);
    }

    fn versions(&self, into: &mut [u16]) {
        self.inner.versions(into);
    }

    fn stop(&self) {
        self.inner.stop();
    }
}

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

#[test]
fn live_zr_ctl_rebuild_view_recovers_skipped_view_on_real_server() {
    let cluster_id = 8_103;
    let root = Folder::new("rebuild-view");
    let token_file = root.write_token();

    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let peers: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let cuts: Arc<[AtomicBool]> = (0..3).map(|_| AtomicBool::new(false)).collect();

    let mut runtimes = Vec::with_capacity(3);
    let mut servers = Vec::with_capacity(3);
    let mut admin_addrs = Vec::with_capacity(3);
    let mut node_dirs = Vec::with_capacity(3);
    for (me, listener) in listeners.into_iter().enumerate() {
        let me_u16 = me as u16;
        let inner = TcpLinks::new(me_u16, listener, peers.clone(), LinkConfig::default()).unwrap();
        let links: Arc<dyn PeerLinks> = Arc::new(CutLinks {
            me: me_u16,
            inner,
            cuts: cuts.clone(),
        });
        let mut gcfg = GroupConfig::new(cluster_id, me_u16, 3, SEED);
        gcfg.new_group = true;
        gcfg.tune = small_log_quick;
        let node_dir = root.sub(&format!("n{me}"));
        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 8;
                c.sink_poll = Duration::from_millis(20);
            })
            .storage(DirStorage::open(&node_dir).unwrap())
            .view(|_| {
                Ok((
                    Box::new(BalancesProjection) as Box<dyn Projection<Ledger>>,
                    Box::new(MapViewStore::default()) as Box<dyn ViewStore>,
                ))
            })
            .group(gcfg, links)
            .start()
            .unwrap();
        let srv = Server::builder(&rt)
            .configure(|c| {
                c.edges = 1;
                c.max_connections = TEST_MAX_CONNECTIONS;
            })
            .listen_with_admin(Protocol::Http, local_v4())
            .admin_token(admin_token())
            .start()
            .unwrap();
        admin_addrs.push(srv.addr(Protocol::Http).unwrap());
        node_dirs.push(node_dir);
        runtimes.push(rt);
        servers.push(srv);
    }

    let deposit_rt = |runtimes: &[Runtime<Ledger>], key: &str, amount: u64| -> (usize, Lsn) {
        let deadline = Instant::now() + SETTLE;
        let mut at = 0usize;
        loop {
            assert!(Instant::now() < deadline, "deposit({key}) timed out");
            match answered(
                runtimes[at]
                    .handle()
                    .command(key, LedgerCommand::Deposit(amount)),
            ) {
                Outcome::Accepted { position, .. } => return (at, position.lsn),
                Outcome::Refused(r) => {
                    at = r
                        .leader
                        .map(usize::from)
                        .filter(|&l| l < runtimes.len() && l != at)
                        .unwrap_or((at + 1) % runtimes.len());
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("unexpected deposit outcome: {other:?}"),
            }
        }
    };

    let (primary, _) = deposit_rt(&runtimes, "alice", 10);
    let _ = deposit_rt(&runtimes, "bob", 20);
    let lagged = (primary + 2) % 3;
    let healthy = (primary + 1) % 3;

    wait_for("all 3 servers observe initial view checkpoint", || {
        runtimes.iter().all(|rt| {
            rt.handle()
                .view("balances")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= Lsn(2))
        })
    });

    // Cut lagged backup and commit enough records to trigger snapshots + log release.
    cuts[lagged].store(true, Ordering::SeqCst);
    let mut last_lsn = Lsn(2);
    for i in 1..=36u64 {
        let acct = match i % 3 {
            0 => "alice",
            1 => "bob",
            _ => "carol",
        };
        let (_, at) = deposit_rt(&runtimes, acct, 10 + i);
        last_lsn = at;
    }

    // Wait for the surviving nodes to snapshot and release batch 1 before reconnecting `lagged`
    // so `lagged` deterministically installs a snapshot and skips its `"balances"` view.
    wait_for(
        "surviving replicas snapshot and release early batches before reconnect",
        || {
            [primary, healthy].iter().all(|&idx| {
                let rep = node_dirs[idx].join("p0000").join("replica");
                log_released_past_one(&rep)
            })
        },
    );

    // Reconnect lagged backup -> installs snapshot, skips `"balances"` view, degrades health.
    cuts[lagged].store(false, Ordering::SeqCst);
    wait_for("lagged server reports skipped balances view", || {
        runtimes[lagged]
            .health()
            .followers
            .iter()
            .any(|(p, name, _)| *p == 0 && name == "balances")
    });
    wait_for("healthy peer view catches up through last_lsn", || {
        runtimes[healthy]
            .handle()
            .view("balances")
            .and_then(|v| v.checkpoint(0).ok())
            .is_some_and(|cp| cp >= last_lsn)
    });

    // Rebuild the skipped view using the real `zr-ctl rebuild-view` binary.
    let lagged_admin = admin_addrs[lagged].to_string();
    let (rebuild_json, _) = ok_ctl(&[
        "--addr",
        &lagged_admin,
        "--token-file",
        &token_file,
        "--json",
        "rebuild-view",
        "0",
        "balances",
    ]);
    assert!(
        rebuild_json.contains("\"status\":\"done\""),
        "{rebuild_json}"
    );
    assert!(
        rebuild_json.contains("\"kind\":\"rebuilt_view\""),
        "{rebuild_json}"
    );
    assert!(
        rebuild_json.contains("\"name\":\"balances\""),
        "{rebuild_json}"
    );

    assert!(
        runtimes[lagged].health().is_ok(),
        "lagged server health should recover after zr-ctl rebuild-view: {:?}",
        runtimes[lagged].health()
    );

    let v_healthy = runtimes[healthy].handle().view("balances").unwrap();
    let v_rebuilt = runtimes[lagged].handle().view("balances").unwrap();
    for key in [b"acct/alice".as_slice(), b"acct/bob", b"acct/carol"] {
        assert_eq!(
            v_rebuilt.get(0, key).unwrap(),
            v_healthy.get(0, key).unwrap()
        );
    }

    let (_, after_lsn) = deposit_rt(&runtimes, "erin", 99);
    wait_for("rebuilt view tracks new live writes", || {
        v_rebuilt.checkpoint(0).unwrap() >= after_lsn
            && v_healthy.checkpoint(0).unwrap() >= after_lsn
    });
    assert_eq!(
        v_rebuilt.get(0, b"acct/erin").unwrap(),
        v_healthy.get(0, b"acct/erin").unwrap()
    );

    // Verify query on final balance stays intact.
    let deadline = Instant::now() + SETTLE;
    let mut erin_bal = None;
    while erin_bal.is_none() {
        assert!(Instant::now() < deadline, "query erin balance timed out");
        for rt in &runtimes {
            if let Outcome::Answer {
                answer: Answer(b), ..
            } = answered(rt.handle().query("erin", Query::Balance))
            {
                erin_bal = Some(b);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(erin_bal, Some(99));

    for srv in servers {
        srv.shutdown();
    }
    for rt in runtimes {
        rt.shutdown();
    }
}

#[derive(Clone)]
struct GatedAuditSink {
    name: &'static str,
    pos: Arc<Mutex<Lsn>>,
    allow: Arc<AtomicBool>,
    reseeds: Arc<AtomicU64>,
}

impl GatedAuditSink {
    fn new(name: &'static str, allow: bool) -> Self {
        Self {
            name,
            pos: Arc::new(Mutex::new(Lsn::ZERO)),
            allow: Arc::new(AtomicBool::new(allow)),
            reseeds: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl Sink for GatedAuditSink {
    fn name(&self) -> &str {
        self.name
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        Ok(*self.pos.lock().unwrap())
    }

    fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
        if let SinkEvent::ReseedRequired { snapshot, .. } = event {
            self.reseeds.fetch_add(1, Ordering::Relaxed);
            if !self.allow.load(Ordering::Acquire) {
                return Ok(());
            }
            *self.pos.lock().unwrap() = *snapshot;
        }
        Ok(())
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        if !self.allow.load(Ordering::Acquire) {
            return Err(SinkError("sink delivery gated in test".to_string()));
        }
        if let Some(last) = batch.last() {
            *self.pos.lock().unwrap() = last.lsn;
        }
        Ok(())
    }
}

fn http_get_admin_body(addr: SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (_, body) = raw
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("malformed HTTP response for {path}: {raw}"));
    assert!(
        raw.starts_with("HTTP/1.1 200"),
        "expected HTTP 200 for {path}, got: {raw}"
    );
    body.to_string()
}

/// Extracts top-level JSON object keys (depth == 1) from a well-formed JSON object string.
fn top_level_json_keys(body: &str) -> BTreeSet<String> {
    let bytes = body.trim().as_bytes();
    assert_eq!(
        bytes.first().copied(),
        Some(b'{'),
        "not a JSON object: {body}"
    );
    let mut keys = BTreeSet::new();
    let mut i = 1usize;
    let mut depth = 1i32;
    let mut expecting_key = true;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i + 1;
                i += 1;
                let mut key = String::new();
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if i < bytes.len() {
                            key.push(bytes[i] as char);
                        }
                    } else if bytes[i] == b'"' {
                        break;
                    } else {
                        key.push(bytes[i] as char);
                    }
                    i += 1;
                }
                let _ = start;
                if depth == 1 && expecting_key {
                    keys.insert(key);
                    expecting_key = false;
                }
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth -= 1,
            b',' if depth == 1 => expecting_key = true,
            _ => {}
        }
        i += 1;
    }
    keys
}

/// Scans CLI source text for every field read from `/admin/members/{p}` JSON
/// objects (`<var>.(get|str_field|u16_field|u32_field|u64_field|bool_field)("...")`).
fn extract_cli_members_fields(src: &str) -> BTreeSet<String> {
    const VARS: &[&str] = &[
        "snap",
        "psnap",
        "lsnap",
        "msnap",
        "fsnap",
        "tsnap",
        "init_snap",
        "initial_snap",
        "fresh_snap",
        "ps2",
        "ls",
        "other",
    ];
    const METHODS: &[&str] = &[
        "get(\"",
        "str_field(\"",
        "u16_field(\"",
        "u32_field(\"",
        "u64_field(\"",
        "bool_field(\"",
    ];
    let mut out = BTreeSet::new();
    for var in VARS {
        let needle = format!("{var}.");
        for (pos, _) in src.match_indices(&needle) {
            if pos > 0 {
                let prev = src.as_bytes()[pos - 1];
                if prev.is_ascii_alphanumeric() || prev == b'_' {
                    continue;
                }
            }
            let rest = src[pos + needle.len()..].trim_start();
            for m in METHODS {
                if let Some(after) = rest.strip_prefix(m)
                    && let Some(end) = after.find('"')
                {
                    out.insert(after[..end].to_string());
                }
            }
        }
    }
    out
}

#[test]
fn live_zr_ctl_move_rebuilds_skipped_view_waits_for_sinks_and_verifies_members_contract() {
    let cluster_id = 8_185;
    let root = Folder::new("move-views-sinks-185");
    let token_file = root.write_token();

    let audit_sinks: Vec<GatedAuditSink> = (0..4)
        .map(|i| GatedAuditSink::new("audit", i != 3))
        .collect();
    let shared_leader_sink = GatedAuditSink::new("leader_audit", true);
    let leader_sinks: Vec<GatedAuditSink> = (0..4)
        .map(|i| {
            if i < 3 {
                shared_leader_sink.clone()
            } else {
                GatedAuditSink::new("leader_audit", true)
            }
        })
        .collect();

    let mut runtimes = Vec::with_capacity(4);
    let mut servers = Vec::with_capacity(4);
    let mut peer_addrs = Vec::with_capacity(4);
    let mut native_addrs = Vec::with_capacity(4);
    let mut admin_addrs = Vec::with_capacity(4);
    let mut node_dirs = Vec::with_capacity(4);

    for me in 0..4usize {
        let me_u16 = me as u16;
        let listener = bind_ephemeral();
        let links = Arc::new(TcpLinks::listen(me_u16, listener, LinkConfig::default()).unwrap());
        let peer_addr = links.local_addr();
        let mut gcfg = GroupConfig::node(cluster_id, me_u16, SEED)
            .with_peer_address(peer_addr.to_string())
            .with_gossip_config(fast_gossip());
        gcfg.tune = small_log_quick;
        let dir = root.sub(&format!("n{me}"));
        let audit = audit_sinks[me].clone();
        let leader_audit = leader_sinks[me].clone();
        let rt = Runtime::builder(Ledger)
            .partitions(2)
            .configure(|c| {
                c.snapshot_every = 8;
                c.sink_poll = Duration::from_millis(20);
            })
            .storage(DirStorage::open(&dir).unwrap())
            .view(|_| {
                Ok((
                    Box::new(BalancesProjection) as Box<dyn Projection<Ledger>>,
                    Box::new(MapViewStore::default()) as Box<dyn ViewStore>,
                ))
            })
            .sink(move |_| Box::new(audit.clone()))
            .sink(move |_| Box::new(leader_audit.clone()))
            .sink_cap("leader_audit", 16 << 20)
            .sink_mode("leader_audit", SinkMode::LeaderOnly)
            .group(gcfg, links as Arc<dyn PeerLinks>)
            .start()
            .unwrap();
        let srv = Server::builder(&rt)
            .configure(|c| {
                c.edges = 1;
                c.max_connections = TEST_MAX_CONNECTIONS;
            })
            .listen(Protocol::Native, local_v4())
            .tell_routing(0)
            .listen_with_admin(Protocol::Http, local_v4())
            .admin_token(admin_token())
            .start()
            .unwrap();
        let native_addr = srv.addr(Protocol::Native).unwrap();
        let admin_addr = srv.addr(Protocol::Http).unwrap();
        if let Some(admin) = rt.admin() {
            admin.set_listener_addresses(
                Some(native_addr.to_string()),
                Some(admin_addr.to_string()),
            );
        }
        peer_addrs.push(peer_addr);
        native_addrs.push(native_addr);
        admin_addrs.push(admin_addr);
        node_dirs.push(dir);
        runtimes.push(rt);
        servers.push(srv);
    }

    // Form partition 0 across nodes [0, 1, 2], leaving partition 1 Empty on all nodes
    // and partition 0 Empty on target node 3.
    let initial_members = Members::from_vec(
        (0..3u16)
            .map(|id| {
                let idx = usize::from(id);
                Member::new(
                    id,
                    0,
                    vec![
                        MemberAddress::new(AddressUse::Peer, peer_addrs[idx].to_string()).unwrap(),
                        MemberAddress::new(AddressUse::Client, native_addrs[idx].to_string())
                            .unwrap(),
                        MemberAddress::new(AddressUse::Admin, admin_addrs[idx].to_string())
                            .unwrap(),
                    ],
                )
                .unwrap()
            })
            .collect(),
    )
    .unwrap();
    for rt in runtimes.iter().take(3) {
        rt.new_group(0, initial_members.clone()).unwrap();
    }

    let key_alice = key_for_partition(2, 0);
    let deposit_p0 = |runtimes: &[Runtime<Ledger>], amount: u64| -> (usize, Lsn) {
        let deadline = Instant::now() + SETTLE;
        let mut at = 0usize;
        loop {
            assert!(Instant::now() < deadline, "deposit({key_alice}) timed out");
            match answered(
                runtimes[at]
                    .handle()
                    .command(key_alice.as_str(), LedgerCommand::Deposit(amount)),
            ) {
                Outcome::Accepted { position, .. } => return (at, position.lsn),
                Outcome::Refused(r) => {
                    at = r
                        .leader
                        .map(usize::from)
                        .filter(|&l| l < 3 && l != at)
                        .unwrap_or((at + 1) % 3);
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("unexpected deposit outcome: {other:?}"),
            }
        }
    };

    // Commit 36 deposits on partition 0 so `[0, 1, 2]` snapshot and release batch 1,
    // forcing learner node 3 to catch up via peer snapshot install (skipping `balances`
    // and raising `SinkEvent::ReseedRequired` on `audit`).
    let mut last_lsn = Lsn::ZERO;
    let mut primary_idx = 0usize;
    for i in 1..=36u64 {
        let (p_idx, lsn) = deposit_p0(&runtimes, 10 + i);
        primary_idx = p_idx;
        last_lsn = lsn;
    }
    wait_for("nodes 0..3 snapshot and release batch 1", || {
        (0..3).all(|idx| {
            let rep = node_dirs[idx].join("p0000").join("replica");
            log_released_past_one(&rep)
                && runtimes[idx]
                    .handle()
                    .view("balances")
                    .and_then(|v| v.checkpoint(0).ok())
                    .is_some_and(|cp| cp >= last_lsn)
                && *audit_sinks[idx].pos.lock().unwrap() >= last_lsn
        })
    });

    let from_node = primary_idx as u16;
    let staying_idx = (0..3).find(|&i| i != primary_idx).unwrap();
    let admin_seed = admin_addrs[primary_idx].to_string();
    let admin3 = admin_addrs[3].to_string();
    let from_str = from_node.to_string();

    // 1. Run `zr-ctl move 0 <from> 3 --stop-after catch-up` WITHOUT `--views`.
    let (catchup_json, _) = ok_ctl(&[
        "--addr",
        &admin_seed,
        "--token-file",
        &token_file,
        "--json",
        "move",
        "0",
        &from_str,
        "3",
        "--at",
        &admin3,
        "--stop-after",
        "catch-up",
    ]);
    assert!(
        catchup_json.contains("\"stopped_after\":\"catch-up\""),
        "{catchup_json}"
    );

    // Inspect real `GET /admin/members/0` on learner node 3: it must emit
    // `"views_live":false`, `"skipped_views":["balances"]`, and `"sinks_live":false`
    // (because `audit_sinks[3]` is still gated!).
    let learner_snap_before = http_get_admin_body(admin_addrs[3], "/admin/members/0");
    assert!(
        learner_snap_before.contains("\"views_live\":false"),
        "learner snapshot must report views_live:false before rebuild: {learner_snap_before}"
    );
    assert!(
        learner_snap_before.contains("\"skipped_views\":[\"balances\"]"),
        "learner snapshot must report skipped_views:[\"balances\"]: {learner_snap_before}"
    );
    assert!(
        learner_snap_before.contains("\"sinks_live\":false"),
        "learner snapshot must report sinks_live:false while non-leader-only sink is behind: {learner_snap_before}"
    );

    // 2. Resume `zr-ctl move` WITHOUT `--views` under a short timeout while
    //    `audit_sinks[3]` remains gated: step 3 must discover and rebuild
    //    `"balances"` automatically, yet refuse to advance past step 3 while
    //    `"audit"` is still not caught up!
    let blocked_out = run_ctl(&[
        "--addr",
        &admin_seed,
        "--token-file",
        &token_file,
        "--timeout",
        "400ms",
        "move",
        "0",
        &from_str,
        "3",
        "--at",
        &admin3,
    ]);
    assert_ne!(
        blocked_out.status.code(),
        Some(0),
        "move must not advance past step 3 while non-leader-only sink is behind"
    );
    let blocked_err = String::from_utf8(blocked_out.stderr).unwrap();
    assert!(
        blocked_err.contains("views and sinks"),
        "expected step 3 timeout naming views and sinks, got: {blocked_err}"
    );

    // Confirm `"balances"` was rebuilt even without `--views`, while `sinks_live` is still false.
    let learner_snap_mid = http_get_admin_body(admin_addrs[3], "/admin/members/0");
    assert!(
        learner_snap_mid.contains("\"views_live\":true"),
        "balances view should be live after automatic rebuild: {learner_snap_mid}"
    );
    assert!(
        learner_snap_mid.contains("\"skipped_views\":[]"),
        "skipped_views should be empty after automatic rebuild: {learner_snap_mid}"
    );
    assert!(
        learner_snap_mid.contains("\"sinks_live\":false"),
        "sinks_live must remain false until non-leader-only sink catches up: {learner_snap_mid}"
    );

    // 3. Ungate `audit_sinks[3]` (keeping `leader_sinks[3]` paused on the learner!)
    //    and advance its reseeded position to the installed snapshot base so
    //    `SinkFollower` catches up through `last_lsn`, then run `zr-ctl move --keep`
    //    WITHOUT `--views` to completion!
    let base3 = runtimes[3].installed_snapshot_lsn(0).unwrap_or(Lsn::ZERO);
    assert!(
        base3 > Lsn::ZERO,
        "learner node 3 must have installed a peer snapshot"
    );
    *audit_sinks[3].pos.lock().unwrap() = base3;
    audit_sinks[3].allow.store(true, Ordering::Release);

    let (done_json, _) = ok_ctl(&[
        "--addr",
        &admin_seed,
        "--token-file",
        &token_file,
        "--json",
        "move",
        "0",
        &from_str,
        "3",
        "--at",
        &admin3,
        "--keep",
    ]);
    assert!(done_json.contains("\"stopped_after\":null"), "{done_json}");

    // Verify `balances` view and `audit` sink on promoted node 3 are completely caught up
    // and match `staying_idx`!
    assert!(
        runtimes[3].health().is_ok(),
        "promoted node 3 health must be clean: {:?}",
        runtimes[3].health()
    );
    let v_staying = runtimes[staying_idx].handle().view("balances").unwrap();
    let v_new = runtimes[3].handle().view("balances").unwrap();
    let lookup_key = format!("acct/{key_alice}");
    assert_eq!(
        v_new.get(0, lookup_key.as_bytes()).unwrap(),
        v_staying.get(0, lookup_key.as_bytes()).unwrap(),
    );
    assert!(
        v_new.get(0, lookup_key.as_bytes()).unwrap().is_some(),
        "rebuilt balances view on node 3 must contain {lookup_key}"
    );
    assert!(*audit_sinks[3].pos.lock().unwrap() >= last_lsn);
    assert!(audit_sinks[3].reseeds.load(Ordering::Relaxed) >= 1);

    // 4. Contract check: every field read by `ops_cli.rs` and `members_cli.rs`
    //    from `/admin/members/{p}` is emitted by the real `Server` across
    //    `Active` (member + learner), `Retired` (kept on `from_node`), and
    //    `Empty` (partition 1 on node 3).
    let active_member_body = http_get_admin_body(admin_addrs[3], "/admin/members/0");
    let retired_deadline = Instant::now() + Duration::from_secs(10);
    let retired_body = loop {
        let body = http_get_admin_body(admin_addrs[primary_idx], "/admin/members/0");
        if body.contains("\"state\":\"retired\"") {
            break body;
        }
        assert!(
            Instant::now() < retired_deadline,
            "removed node {primary_idx} did not transition to retired state: {body}"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let empty_body = http_get_admin_body(admin_addrs[3], "/admin/members/1");

    let mut server_keys = top_level_json_keys(&learner_snap_before);
    server_keys.extend(top_level_json_keys(&active_member_body));
    server_keys.extend(top_level_json_keys(&retired_body));
    server_keys.extend(top_level_json_keys(&empty_body));

    let mut cli_fields = extract_cli_members_fields(include_str!("../src/bin/ops_cli.rs"));
    cli_fields.extend(extract_cli_members_fields(include_str!(
        "../src/bin/members_cli.rs"
    )));
    assert!(
        cli_fields.contains("views_live")
            && cli_fields.contains("skipped_views")
            && cli_fields.contains("sinks_live"),
        "CLI field extractor must observe views_live, skipped_views, and sinks_live: {cli_fields:?}"
    );
    let missing: Vec<&String> = cli_fields
        .iter()
        .filter(|field| !server_keys.contains(*field))
        .collect();
    assert!(
        missing.is_empty(),
        "CLI reads /admin/members/{{p}} fields that the real Server never emits: {missing:?}\nserver_keys={server_keys:?}"
    );

    for srv in servers {
        srv.shutdown();
    }
    for rt in runtimes {
        rt.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Test 5: Automatic and operator incarnation changes surface in `Health`,
// `GroupStats`, `/healthz`, `/metrics`, `zr-ctl health`, `zr-ctl stats`, and
// `zr-ctl accept-loss` (`POST /admin/accept-loss`).
// ---------------------------------------------------------------------------

struct StepWallClock {
    started: Instant,
    wall_ns: AtomicU64,
}

impl StepWallClock {
    fn new(wall_ns: u64) -> Arc<Self> {
        Arc::new(Self {
            started: Instant::now(),
            wall_ns: AtomicU64::new(wall_ns),
        })
    }

    fn set_wall_ns(&self, wall_ns: u64) {
        self.wall_ns.store(wall_ns, Ordering::Release);
    }
}

impl Clock for StepWallClock {
    fn now(&self) -> Nanos {
        self.started.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }

    fn wall(&self) -> Timestamp {
        Timestamp(self.wall_ns.load(Ordering::Acquire))
    }
}

struct CutGate {
    cut: AtomicBool,
}

impl CutGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cut: AtomicBool::new(false),
        })
    }

    fn cut(&self) {
        self.cut.store(true, Ordering::Release);
    }

    fn check(&self) -> io::Result<()> {
        if self.cut.load(Ordering::Acquire) {
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "simulated power cut",
            ))
        } else {
            Ok(())
        }
    }
}

struct CutGateDir {
    inner: Arc<dyn Dir>,
    gate: Arc<CutGate>,
}

impl CutGateDir {
    fn over(inner: Arc<dyn Dir>, gate: &Arc<CutGate>) -> Arc<dyn Dir> {
        Arc::new(Self {
            inner,
            gate: gate.clone(),
        })
    }

    fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
        Box::new(CutGateFile {
            inner,
            gate: self.gate.clone(),
        })
    }
}

impl Dir for CutGateDir {
    fn list(&self) -> io::Result<Vec<String>> {
        self.inner.list()
    }

    fn exists(&self, name: &str) -> io::Result<bool> {
        self.inner.exists(name)
    }

    fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
        Ok(self.file(self.inner.open(name)?))
    }

    fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
        self.gate.check()?;
        Ok(self.file(self.inner.create(name)?))
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        self.gate.check()?;
        self.inner.remove(name)
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.gate.check()?;
        self.inner.rename(from, to)
    }

    fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
        self.gate.check()?;
        self.inner.link_into(name, subdir, to)
    }

    fn sync(&self) -> io::Result<()> {
        self.gate.check()?;
        self.inner.sync()
    }

    fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
        Ok(CutGateDir::over(self.inner.subdir(name)?, &self.gate))
    }

    fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
        Ok(self
            .inner
            .open_subdir(name)?
            .map(|dir| CutGateDir::over(dir, &self.gate)))
    }

    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
        self.inner.begin_prepare(name, len)
    }

    fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
        self.inner.lock(name)
    }

    fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

struct CutGateFile {
    inner: Box<dyn File>,
    gate: Arc<CutGate>,
}

impl File for CutGateFile {
    fn len(&self) -> io::Result<u64> {
        self.inner.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.gate.check()?;
        self.inner.write_at(offset, data)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.gate.check()?;
        self.inner.sync()
    }

    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.gate.check()?;
        self.inner.set_len(len)
    }

    fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
        self.gate.check()?;
        self.inner.begin_write_sync(offset, buf)
    }

    fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
        self.inner.poll_write_sync()
    }

    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
}

enum MemNetSlot {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct MemNet {
    slots: Mutex<Vec<MemNetSlot>>,
}

impl MemNet {
    fn new(n: usize) -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new(
                (0..n)
                    .map(|_| MemNetSlot::Waiting(VecDeque::new()))
                    .collect(),
            ),
        })
    }

    fn links(self: &Arc<Self>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(MemNetLinks {
            me,
            net: self.clone(),
        })
    }
}

struct MemNetLinks {
    me: u16,
    net: Arc<MemNet>,
}

impl PeerLinks for MemNetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut slots = self.net.slots.lock().unwrap_or_else(|e| e.into_inner());
            let slot = &mut slots[usize::from(self.me)];
            let MemNetSlot::Waiting(waiting) =
                std::mem::replace(slot, MemNetSlot::Running(inbound.clone()))
            else {
                return Err(io::Error::other("started twice"));
            };
            waiting
        };
        for (version, message) in waiting {
            inbound.deliver(version, message);
        }
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        let inbound = {
            let mut slots = self.net.slots.lock().unwrap_or_else(|e| e.into_inner());
            match slots.get_mut(usize::from(to)) {
                Some(MemNetSlot::Running(inbound)) => inbound.clone(),
                Some(MemNetSlot::Waiting(waiting)) if waiting.len() < 4096 => {
                    waiting.push_back((version, message));
                    return true;
                }
                _ => return false,
            }
        };
        inbound.deliver(version, message);
        true
    }

    fn stop(&self) {
        let mut slots = self.net.slots.lock().unwrap_or_else(|e| e.into_inner());
        slots[usize::from(self.me)] = MemNetSlot::Stopped;
    }
}

fn fast_incarnation_tuning(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 200 * MS;
    c.request_timeout = 40 * MS;
}

fn warm_memory_exposure(nodes: &[Runtime<Ledger>], want_incarnation: u32) {
    let deposit_once = |nodes: &[Runtime<Ledger>]| -> Option<usize> {
        for (idx, rt) in nodes.iter().enumerate() {
            if let Ok(Outcome::Accepted { .. }) = rt
                .handle()
                .command_with(
                    Origin::key("alice"),
                    None,
                    LedgerCommand::Deposit(1),
                    Some(Promise::Replicated),
                )
                .wait_timeout(Duration::from_secs(2))
            {
                return Some(idx);
            }
        }
        None
    };

    wait_for("leader elected and memory exposure durably armed", || {
        let all_exposed = nodes.iter().all(|n| {
            n.memory_stats(0).is_some_and(|s| {
                s.active && s.incarnation == want_incarnation && s.exposed && s.q_rec == 3
            })
        });
        if !all_exposed {
            let _ = deposit_once(nodes);
        }
        nodes.iter().all(|n| {
            n.memory_stats(0).is_some_and(|s| {
                s.active
                    && s.incarnation == want_incarnation
                    && s.exposed
                    && s.q_rec == 3
                    && s.commit >= Lsn(1)
                    && s.commit == s.commit_mem
                    && s.unsynced_batches == 0
            })
        })
    });
}

#[test]
fn incarnation_changes_and_accept_loss_surface_in_health_stats_and_zr_ctl() {
    let folder = Folder::new("incarnation-accept-loss");
    let token_file = folder.write_token();
    let t1 = 1_700_000_000_000_000_000u64;
    let clock = StepWallClock::new(t1);
    let disks: Vec<SimDisk> = (0..3)
        .map(|i| {
            let d = SimDisk::new(900 + i, SimClock::new(0));
            d.set_faults(Faults {
                latency: (0, 0),
                ..Faults::default()
            });
            d
        })
        .collect();

    let start_server = |rt: &Runtime<Ledger>| -> (Server, String) {
        let srv = Server::builder(rt)
            .listen_with_admin(Protocol::Http, local_v4())
            .configure(|c| {
                c.edges = 1;
                c.max_connections = TEST_MAX_CONNECTIONS;
                c.metrics_listeners.push(0);
            })
            .admin_token(admin_token())
            .start()
            .unwrap();
        let addr = srv.addr(Protocol::Http).unwrap().to_string();
        (srv, addr)
    };

    // Phase 1: Form 3-node `MemoryAcks::On` group, arm superblock exposure, and
    // simulate a whole-group power cut before clean shutdown can clear exposure.
    let cut1 = CutGate::new();
    let net1 = MemNet::new(3);
    let nodes1: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(88, me, 3, SEED);
            gcfg.new_group = true;
            gcfg.tune = fast_incarnation_tuning;
            gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
            gcfg.on_loss = OnLoss::Automatic;
            gcfg.incarnation_auto_window_ms = 60_000;
            Runtime::builder(Ledger)
                .partitions(1)
                .clock(clock.clone())
                .configure(|c: &mut RuntimeConfig| {
                    c.shutdown_grace = Duration::from_millis(80);
                })
                .storage(DirStorage::new(CutGateDir::over(
                    disks[usize::from(me)].dir("node"),
                    &cut1,
                )))
                .group(gcfg, net1.links(me))
                .start()
                .unwrap()
        })
        .collect();

    warm_memory_exposure(&nodes1, 0);
    cut1.cut();
    for rt in nodes1 {
        rt.shutdown();
    }
    for disk in &disks {
        disk.crash();
    }

    // Phase 2: Advance wall clock past `incarnation_auto_window_ms` (120 s > 60 s)
    // and restart all 3 nodes so an automatic incarnation change (incarnation 1)
    // is decided.
    clock.set_wall_ns(t1 + 120_000_000_000);
    let cut2 = CutGate::new();
    let net2 = MemNet::new(3);
    let nodes2: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(88, me, 3, SEED);
            gcfg.new_group = false;
            gcfg.tune = fast_incarnation_tuning;
            gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
            gcfg.on_loss = OnLoss::Automatic;
            gcfg.incarnation_auto_window_ms = 60_000;
            Runtime::builder(Ledger)
                .partitions(1)
                .clock(clock.clone())
                .configure(|c: &mut RuntimeConfig| {
                    c.shutdown_grace = Duration::from_millis(80);
                })
                .storage(DirStorage::new(CutGateDir::over(
                    disks[usize::from(me)].dir("node"),
                    &cut2,
                )))
                .group(gcfg, net2.links(me))
                .start()
                .unwrap()
        })
        .collect();
    let mut servers2 = Vec::with_capacity(3);
    let mut admins2 = Vec::with_capacity(3);
    for rt in &nodes2 {
        let (srv, addr) = start_server(rt);
        servers2.push(srv);
        admins2.push(addr);
    }

    wait_for(
        "automatic incarnation 1 committed across all 3 nodes",
        || {
            nodes2.iter().all(|n| {
                n.memory_stats(0)
                    .is_some_and(|s| s.incarnation == 1 && !s.lost_memory)
            }) && nodes2.iter().any(|n| n.health().incarnation_changes == 1)
        },
    );

    let auto_idx = nodes2
        .iter()
        .position(|n| n.health().incarnation_changes == 1)
        .expect("collector node recorded automatic incarnation 1");
    let h_auto = nodes2[auto_idx].health();
    assert_eq!(h_auto.incarnation_changes, 1);
    assert_eq!(h_auto.incarnation_changes_auto, 1);
    assert_eq!(h_auto.incarnation_changes_operator, 0);
    assert_eq!(h_auto.last_incarnation_changes.len(), 1);
    assert_eq!(h_auto.last_incarnation_changes[0].incarnation, 1);
    assert_eq!(
        h_auto.last_incarnation_changes[0].cause,
        IncarnationCause::Automatic
    );

    let gs_auto = nodes2[auto_idx]
        .handle()
        .stats_snapshot(0)
        .unwrap()
        .group
        .expect("group stats present");
    assert_eq!(gs_auto.incarnation_changes, 1);
    assert_eq!(gs_auto.incarnation_changes_auto, 1);
    assert_eq!(gs_auto.incarnation_changes_operator, 0);

    let (health_text_auto, _) = ok_ctl(&["--addr", &admins2[auto_idx], "health"]);
    assert!(
        health_text_auto.contains("incarnation changes decided: 1 (automatic: 1, operator: 0)"),
        "expected summary in zr-ctl health:\n{health_text_auto}"
    );
    assert!(
        health_text_auto.contains("entered incarnation 1")
            && health_text_auto.contains("cause: automatic")
            && health_text_auto.contains("may be lost"),
        "expected detail line in zr-ctl health:\n{health_text_auto}"
    );

    let (health_json_auto, _) = ok_ctl(&["--addr", &admins2[auto_idx], "--json", "health"]);
    assert!(
        health_json_auto.contains("\"incarnation_changes\":1")
            && health_json_auto.contains("\"incarnation_changes_auto\":1")
            && health_json_auto.contains("\"incarnation_changes_operator\":0")
            && health_json_auto.contains("\"cause\":\"automatic\""),
        "unexpected zr-ctl --json health:\n{health_json_auto}"
    );

    let has_stat_row = |text: &str, name: &str, val: &str| {
        text.lines()
            .any(|l| l.split_whitespace().collect::<Vec<_>>() == [name, val])
    };
    let (stats_text_auto, _) = ok_ctl(&["--addr", &admins2[auto_idx], "stats"]);
    assert!(
        has_stat_row(&stats_text_auto, "incarnation_changes", "1")
            && has_stat_row(&stats_text_auto, "incarnation_changes_auto", "1")
            && has_stat_row(&stats_text_auto, "incarnation_changes_operator", "0"),
        "expected incarnation counters in zr-ctl stats:\n{stats_text_auto}"
    );

    // Re-expose in incarnation 1 and simulate a second whole-group power cut
    // only 10 s later (inside `incarnation_auto_window_ms = 60_000`).
    warm_memory_exposure(&nodes2, 1);
    cut2.cut();
    for srv in servers2 {
        srv.shutdown();
    }
    for rt in nodes2 {
        rt.shutdown();
    }
    for disk in &disks {
        disk.crash();
    }

    // Phase 3: Restart all 3 nodes inside `incarnation_auto_window_ms` so the
    // group waits for an operator `accept-loss` quorum, then waive via
    // `zr-ctl accept-loss 0` (`POST /admin/accept-loss`).
    clock.set_wall_ns(t1 + 130_000_000_000);
    let net3 = MemNet::new(3);
    let nodes3: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(88, me, 3, SEED);
            gcfg.new_group = false;
            gcfg.tune = fast_incarnation_tuning;
            gcfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
            gcfg.on_loss = OnLoss::Automatic;
            gcfg.incarnation_auto_window_ms = 60_000;
            Runtime::builder(Ledger)
                .partitions(1)
                .clock(clock.clone())
                .configure(|c: &mut RuntimeConfig| {
                    c.shutdown_grace = Duration::from_millis(80);
                })
                .storage(DirStorage::new(disks[usize::from(me)].dir("node")))
                .group(gcfg, net3.links(me))
                .start()
                .unwrap()
        })
        .collect();
    let mut servers3 = Vec::with_capacity(3);
    let mut admins3 = Vec::with_capacity(3);
    for rt in &nodes3 {
        let (srv, addr) = start_server(rt);
        servers3.push(srv);
        admins3.push(addr);
    }

    // Wait past `4 * election_timeout` (`4 * 200 ms = 800 ms`) while confirming
    // automatic recovery stayed blocked inside the 60 s window.
    std::thread::sleep(Duration::from_millis(1_100));
    assert!(
        nodes3
            .iter()
            .all(|n| n.memory_stats(0).is_some_and(|s| s.incarnation == 1)),
        "second automatic incarnation must remain blocked inside incarnation_auto_window_ms"
    );

    let (accept_out, _) = ok_ctl(&[
        "--addr",
        &admins3[0],
        "--peer-admin",
        &admins3[1],
        "--token-file",
        &token_file,
        "accept-loss",
        "0",
    ]);
    assert!(
        accept_out.contains("accept-loss: partition 0 waived on 2 node(s)")
            && accept_out.contains("durable_head=")
            && accept_out.contains("may be lost"),
        "unexpected zr-ctl accept-loss output:\n{accept_out}"
    );

    wait_for(
        "operator incarnation 2 committed across all 3 nodes",
        || {
            nodes3.iter().all(|n| {
                n.memory_stats(0)
                    .is_some_and(|s| s.incarnation == 2 && !s.lost_memory)
            }) && nodes3
                .iter()
                .any(|n| n.health().incarnation_changes_operator == 1)
        },
    );

    let op_idx = nodes3
        .iter()
        .position(|n| n.health().incarnation_changes_operator == 1)
        .expect("collector node recorded operator incarnation 2");
    let h_op = nodes3[op_idx].health();
    assert_eq!(h_op.incarnation_changes, 1);
    assert_eq!(h_op.incarnation_changes_auto, 0);
    assert_eq!(h_op.incarnation_changes_operator, 1);
    assert_eq!(h_op.last_incarnation_changes.len(), 1);
    assert_eq!(h_op.last_incarnation_changes[0].incarnation, 2);
    assert_eq!(
        h_op.last_incarnation_changes[0].cause,
        IncarnationCause::Operator
    );

    let gs_op = nodes3[op_idx]
        .handle()
        .stats_snapshot(0)
        .unwrap()
        .group
        .expect("group stats present");
    assert_eq!(gs_op.incarnation_changes, 1);
    assert_eq!(gs_op.incarnation_changes_auto, 0);
    assert_eq!(gs_op.incarnation_changes_operator, 1);

    let (health_text_op, _) = ok_ctl(&["--addr", &admins3[op_idx], "health"]);
    assert!(
        health_text_op.contains("incarnation changes decided: 1 (automatic: 0, operator: 1)")
            && health_text_op.contains("entered incarnation 2")
            && health_text_op.contains("cause: operator")
            && health_text_op.contains("may be lost"),
        "expected operator incarnation in zr-ctl health:\n{health_text_op}"
    );

    let (stats_text_op, _) = ok_ctl(&["--addr", &admins3[op_idx], "stats"]);
    assert!(
        has_stat_row(&stats_text_op, "incarnation_changes", "1")
            && has_stat_row(&stats_text_op, "incarnation_changes_auto", "0")
            && has_stat_row(&stats_text_op, "incarnation_changes_operator", "1"),
        "expected operator incarnation counters in zr-ctl stats:\n{stats_text_op}"
    );

    for srv in servers3 {
        srv.shutdown();
    }
    for rt in nodes3 {
        rt.shutdown();
    }
}

#[cfg(feature = "tls")]
#[test]
fn live_zr_ctl_https_scheme_placement_and_members() {
    use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use zr_server::TlsSettings;

    let root = Folder::new("https-scheme");
    let token_file = root.write_token();

    // Generate self-signed CA and server certificate valid for 127.0.0.1.
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.distinguished_name = rcgen::DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "zr-ctl test CA");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem_path = root.0.join("ca.pem");
    std::fs::write(&ca_pem_path, ca_cert.pem()).unwrap();

    let srv_key = rcgen::KeyPair::generate().unwrap();
    let mut srv_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    srv_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();
    let tls_settings = TlsSettings::new(
        vec![CertificateDer::from(srv_cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.serialize_der())),
    );

    let cluster_id = 8801u64;
    let listener = bind_ephemeral();
    let links = Arc::new(TcpLinks::listen(0, listener, LinkConfig::default()).unwrap());
    let peer_addr = links.local_addr();
    let mut gcfg = GroupConfig::node(cluster_id, 0, SEED)
        .with_peer_address(peer_addr.to_string())
        .with_gossip_config(fast_gossip());
    gcfg.tune = quick;
    let runtime = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::open(root.sub("n0")).unwrap())
        .group(gcfg, links)
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| {
            c.edges = 1;
            c.max_connections = TEST_MAX_CONNECTIONS;
        })
        .listen_with_admin(Protocol::Https, local_v4())
        .tls(tls_settings)
        .admin_token(admin_token())
        .start()
        .unwrap();
    let admin_addr = server.addr(Protocol::Https).expect("https admin listener");
    runtime
        .admin()
        .unwrap()
        .set_listener_addresses(None, Some(admin_addr.to_string()));

    let member = Member {
        node: 0,
        stint: 0,
        addresses: vec![
            MemberAddress {
                use_kind: AddressUse::Peer,
                address: peer_addr.to_string(),
            },
            MemberAddress {
                use_kind: AddressUse::Admin,
                address: admin_addr.to_string(),
            },
        ],
    };
    let members = Members::from_vec(vec![member]).unwrap();
    runtime
        .new_group(0, members)
        .expect("form single-node group on partition 0");
    wait_for("partition 0 primary ready", || {
        runtime
            .members(0)
            .ok()
            .and_then(|pm| pm.active().cloned())
            .is_some_and(|a| a.consensus_role == Role::Primary)
    });

    let https_url = format!("https://{admin_addr}");
    let https_url_slash = format!("https://{admin_addr}/");
    let http_url = format!("http://{admin_addr}");
    let ca_str = ca_pem_path.to_str().unwrap();

    let (p_out, _) = ok_ctl(&[
        "--addr",
        &https_url,
        "--roots",
        ca_str,
        "--token-file",
        &token_file,
        "placement",
    ]);
    assert!(p_out.contains("cluster_id: 8801"), "{p_out}");
    assert!(p_out.contains("partitions: 2"), "{p_out}");

    let (m_out, _) = ok_ctl(&[
        "--addr",
        &https_url_slash,
        "--roots",
        ca_str,
        "--token-file",
        &token_file,
        "members",
    ]);
    assert!(m_out.contains("partition 0"), "{m_out}");

    // `http://` combined with `--tls` must exit 2 for both placement and members.
    for sub in ["placement", "members"] {
        let out = run_ctl(&[
            "--addr",
            &http_url,
            "--tls",
            "--roots",
            ca_str,
            "--token-file",
            &token_file,
            sub,
        ]);
        assert_eq!(out.status.code(), Some(2), "{sub}: {out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("http://"), "{sub}: {err}");
    }

    server.shutdown();
    runtime.shutdown();
}
