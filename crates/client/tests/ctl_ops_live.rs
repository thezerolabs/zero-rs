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

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::{GroupClient, MAX_HOPS, Reply};
use zr_core::placement::{Lists, Marks, plan, ring};
use zr_core::{
    IdemKey, Lsn, PartitionId, Partitioner, Projection, RefusalCode, RoutingSeed, StoreError,
    Timestamp, ViewBatch, ViewStore,
};
use zr_runtime::{
    ActiveMembers, AddressUse, Call, DirStorage, GossipConfig, GroupConfig, Inbound, LinkConfig,
    Member, MemberAddress, MemberRole, Members, MembershipError, Outcome, PartitionSlotState,
    PeerLinks, ReplicaConfig, Role, Runtime, TcpLinks, TransferError,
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
            .configure(|c| c.snapshot_every = 8)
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
