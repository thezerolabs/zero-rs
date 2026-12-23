//! End-to-end single-seed `GroupClient` walk-of-changes tests against live
//! multi-node `Server` + `Runtime` clusters over plain TCP and TLS.
//!
//! Each test boots 6 real nodes (`0..6`), forms an initial 3-node group
//! `[0, 1, 2]` with explicit peer, client, and administration addresses, and
//! creates a `GroupClient` seeded with ONLY node 0's client address. It then
//! walks the live group through:
//! 1. `Add` node 3 (`[0, 1, 2, 3]`),
//! 2. `Replace` node 0 with node 4 (`[4, 1, 2, 3]`) and shuts down the initial
//!    seed node 0 completely,
//! 3. `Replace` node 1 with node 5 (`[4, 5, 2, 3]`) and shuts down node 1,
//! 4. `Remove` node 2 (`[4, 5, 3]`) and shuts down node 2,
//! 5. Live leadership transfer among `[3, 4, 5]`,
//!
//! verifying after every step that the client reaches the live primary using
//! only committed-record `NotLeader` routing fields and commits idempotent
//! commands with zero lost acknowledgements.

#![forbid(unsafe_code)]

use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::{GroupClient, IdemKey, RefusalCode, Reply};
use zr_core::RoutingSeed;
use zr_runtime::{
    AddressUse, DEFAULT_CHANGE_HOLD, DirStorage, GroupConfig, GroupRecord, Inbound, LearnerMove,
    LinkConfig, Member, MemberAddress, MemberChange, Members, MembershipError, PartitionSlotState,
    PeerLinks, ReplicaConfig, Role, Runtime, TcpLinks, TransferStatus,
};
use zr_server::{AdminToken, Protocol, Server};
use zr_testkit::Ledger;

const TOKEN: &str = "group-walk-integration-token-0123456789";
const SEED: RoutingSeed = RoutingSeed::from_bytes([47; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Folder(PathBuf);

impl Folder {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-group-walk-{label}-{}-{id}", std::process::id()));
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

fn local_v4() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

struct LiveNode {
    id: u16,
    server: Server,
    runtime: Runtime<Ledger>,
    peer_addr: SocketAddr,
    client_addr: SocketAddr,
    admin_addr: SocketAddr,
}

impl LiveNode {
    fn shutdown(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }

    fn formation_member(&self) -> Member {
        Member::new(
            self.id,
            0,
            vec![
                MemberAddress::new(AddressUse::Peer, self.peer_addr.to_string()).unwrap(),
                MemberAddress::new(AddressUse::Client, self.client_addr.to_string()).unwrap(),
                MemberAddress::new(AddressUse::Admin, self.admin_addr.to_string()).unwrap(),
            ],
        )
        .unwrap()
    }
}

struct Deaf {
    links: TcpLinks,
    deaf: u16,
    heard: Arc<AtomicBool>,
}

impl PeerLinks for Deaf {
    fn start(&self, inbound: Arc<dyn Inbound>) -> std::io::Result<()> {
        self.links.start(inbound)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.links.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if to == self.deaf && !self.heard.load(Ordering::SeqCst) {
            return false;
        }
        self.links.send(to, version, message)
    }

    fn versions(&self, into: &mut [u16]) {
        self.links.versions(into);
    }

    fn version(&self, node: u16) -> u16 {
        self.links.version(node)
    }

    fn peer(&self, node: u16, address: Option<&str>) {
        self.links.peer(node, address);
    }

    fn peer_count(&self) -> usize {
        self.links.peer_count()
    }

    fn stop(&self) {
        self.links.stop();
    }
}

fn start_tcp_node(cluster_id: u64, me: u16, dir: &Path) -> LiveNode {
    start_tcp_node_over(cluster_id, me, dir, |links| Arc::new(links))
}

fn start_tcp_node_over(
    cluster_id: u64,
    me: u16,
    dir: &Path,
    over: impl FnOnce(TcpLinks) -> Arc<dyn PeerLinks>,
) -> LiveNode {
    let links = TcpLinks::listen(me, bind_ephemeral(), LinkConfig::default()).unwrap();
    let peer_addr = links.local_addr();
    let mut cfg = GroupConfig::node(cluster_id, me, SEED).with_peer_address(peer_addr.to_string());
    cfg.tune = quick;
    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(dir).unwrap())
        .group(cfg, over(links))
        .start()
        .unwrap();
    let server = Server::builder(&runtime)
        .configure(|c| c.max_connections = 128)
        .listen(Protocol::Native, local_v4())
        .listen_with_admin(Protocol::Http, local_v4())
        .admin_token(AdminToken::new(TOKEN).unwrap())
        .start()
        .unwrap();
    let client_addr = server.addrs()[0].1;
    let admin_addr = server.addrs()[1].1;
    LiveNode {
        id: me,
        runtime,
        server,
        peer_addr,
        client_addr,
        admin_addr,
    }
}

fn form_initial_group(nodes: &[Option<LiveNode>], initial: &[usize]) {
    let members = Members::from_vec(
        initial
            .iter()
            .map(|&i| nodes[i].as_ref().unwrap().formation_member())
            .collect(),
    )
    .unwrap();
    for &i in initial {
        nodes[i]
            .as_ref()
            .unwrap()
            .runtime
            .new_group(0, members.clone())
            .unwrap();
    }
    wait_durable_epoch(nodes, initial, 0);
}

fn wait_durable_epoch(nodes: &[Option<LiveNode>], indices: &[usize], epoch: u32) {
    wait_durable_epoch_or_resubmit(nodes, indices, epoch, None).unwrap_or_else(|e| panic!("{e}"));
}

fn wait_durable_epoch_or_resubmit(
    nodes: &[Option<LiveNode>],
    indices: &[usize],
    epoch: u32,
    resubmit: Option<(&MemberChange, u64)>,
) -> Result<usize, String> {
    let deadline = Instant::now() + PATIENCE;
    let mut idle_primary_polls: u32 = 0;
    let mut current_view = resubmit.map_or(0, |(_, view)| view);
    let mut resubmits = 0usize;
    loop {
        let ready = indices.iter().all(|&i| {
            nodes[i].as_ref().is_some_and(|n| {
                n.runtime
                    .members(0)
                    .ok()
                    .and_then(|m| m.durable_epoch())
                    .is_some_and(|d| d >= epoch)
            })
        });
        if ready {
            return Ok(resubmits);
        }
        if let Some((change, _)) = resubmit {
            let mut any_reached_epoch = false;
            let mut idle_primary = None;
            for (idx, slot) in nodes.iter().enumerate() {
                let Some(n) = slot.as_ref() else {
                    continue;
                };
                if let Ok(pm) = n.runtime.members(0)
                    && let PartitionSlotState::Active(active) = pm.state
                {
                    if active.info.record.epoch >= epoch {
                        any_reached_epoch = true;
                    } else if active.consensus_role == Role::Primary
                        && active.info.pending.is_none()
                        && active.info.open_entry.is_none()
                        && !active.info.settling
                    {
                        idle_primary = Some((idx, active.view));
                    }
                }
            }
            if !any_reached_epoch && let Some((primary_idx, primary_view)) = idle_primary {
                if primary_view <= current_view {
                    return Err(format!(
                        "primary {primary_idx} in view {primary_view} (<= submitted view {current_view}) \
                         lost pending change before epoch {epoch}"
                    ));
                }
                idle_primary_polls = idle_primary_polls.saturating_add(1);
                if idle_primary_polls >= 4 {
                    idle_primary_polls = 0;
                    resubmits += 1;
                    current_view = primary_view;
                    let _ = nodes[primary_idx].as_ref().unwrap().runtime.change(
                        0,
                        change.clone(),
                        DEFAULT_CHANGE_HOLD,
                    );
                }
            } else {
                idle_primary_polls = 0;
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for durable_epoch >= {epoch} on {indices:?}; states={:?}",
                indices
                    .iter()
                    .map(|&i| (i, nodes[i].as_ref().and_then(|n| n.runtime.members(0).ok())))
                    .collect::<Vec<_>>()
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn wait_retired(node: &LiveNode, epoch: u32) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Ok(pm) = node.runtime.members(0)
            && matches!(
                pm.state,
                PartitionSlotState::Retired { durable_epoch, .. } if durable_epoch >= epoch
            )
        {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for node {} retirement at epoch >= {epoch}",
            node.id
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_primary(nodes: &[Option<LiveNode>], active: &[usize]) -> (usize, GroupRecord) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        for &i in active {
            if let Some(n) = nodes[i].as_ref()
                && let Ok(pm) = n.runtime.members(0)
                && let PartitionSlotState::Active(active_info) = pm.state
                && active_info.consensus_role == Role::Primary
            {
                return (i, active_info.info.record);
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for a primary among {active:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_primary_is(nodes: &[Option<LiveNode>], active: &[usize], target: usize) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let target_leads = nodes[target].as_ref().is_some_and(|n| {
            n.runtime.members(0).ok().is_some_and(|pm| {
                matches!(
                    pm.state,
                    PartitionSlotState::Active(ref a) if a.consensus_role == Role::Primary
                )
            })
        });
        let others_backup = active.iter().filter(|&&i| i != target).all(|&i| {
            nodes[i].as_ref().is_some_and(|n| {
                n.runtime.members(0).ok().is_some_and(|pm| {
                    matches!(
                        pm.state,
                        PartitionSlotState::Active(ref a)
                            if a.consensus_role == Role::Backup
                                && a.leader == Some(target as u16)
                    )
                })
            })
        });
        if target_leads && others_backup {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for node {target} to lead {active:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn register_change_on_primary(
    nodes: &[Option<LiveNode>],
    active: &[usize],
    change: MemberChange,
) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(
            Instant::now() < deadline,
            "timed out registering membership change {change:?}"
        );
        let (primary_idx, _) = wait_primary(nodes, active);
        let submitted_view = nodes[primary_idx]
            .as_ref()
            .unwrap()
            .runtime
            .members(0)
            .ok()
            .and_then(|pm| match pm.state {
                PartitionSlotState::Active(a) => Some(a.view),
                _ => None,
            })
            .expect("primary active view");
        match nodes[primary_idx].as_ref().unwrap().runtime.change(
            0,
            change.clone(),
            DEFAULT_CHANGE_HOLD,
        ) {
            Ok(_) => return submitted_view,
            Err(MembershipError::Change { .. } | MembershipError::Busy(_)) => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => panic!("unexpected error registering change {change:?}: {err:?}"),
        }
    }
}

fn add_member(nodes: &[Option<LiveNode>], active: &[usize], newcomer: usize, next_epoch: u32) {
    let (_, record) = wait_primary(nodes, active);
    let join = nodes[newcomer]
        .as_ref()
        .unwrap()
        .runtime
        .join(0, record, LearnerMove { replace: None })
        .unwrap();
    assert!(
        join.addresses
            .iter()
            .any(|a| a.use_kind == AddressUse::Client),
        "joined node {newcomer} must advertise its client address: {:?}",
        join.addresses
    );
    let member = Member::new(newcomer as u16, join.stint, join.addresses).unwrap();
    let change = MemberChange::Add(member);
    let submitted_view = register_change_on_primary(nodes, active, change.clone());
    let mut after: Vec<usize> = active.to_vec();
    after.push(newcomer);
    let resubmits =
        wait_durable_epoch_or_resubmit(nodes, &after, next_epoch, Some((&change, submitted_view)))
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        resubmits, 0,
        "unexpected resubmit(s) adding node {newcomer}"
    );
}

fn replace_member(
    nodes: &[Option<LiveNode>],
    active: &[usize],
    old_idx: usize,
    new_idx: usize,
    next_epoch: u32,
) {
    let (_, record) = wait_primary(nodes, active);
    let old_stint = record
        .members
        .iter()
        .find(|m| m.node == old_idx as u16)
        .expect("old member in current record")
        .stint;
    let join = nodes[new_idx]
        .as_ref()
        .unwrap()
        .runtime
        .join(
            0,
            record,
            LearnerMove {
                replace: Some((old_idx as u16, old_stint)),
            },
        )
        .unwrap();
    assert!(
        join.addresses
            .iter()
            .any(|a| a.use_kind == AddressUse::Client),
        "replacement node {new_idx} must advertise its client address: {:?}",
        join.addresses
    );
    let new_member = Member::new(new_idx as u16, join.stint, join.addresses).unwrap();
    let change = MemberChange::Replace {
        old_node: old_idx as u16,
        old_stint,
        new: new_member,
    };
    let submitted_view = register_change_on_primary(nodes, active, change.clone());
    let after: Vec<usize> = active
        .iter()
        .map(|&i| if i == old_idx { new_idx } else { i })
        .collect();
    let resubmits =
        wait_durable_epoch_or_resubmit(nodes, &after, next_epoch, Some((&change, submitted_view)))
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        resubmits, 0,
        "unexpected resubmit(s) replacing {old_idx} with {new_idx}"
    );
    wait_retired(nodes[old_idx].as_ref().unwrap(), next_epoch);
}

fn remove_member(nodes: &[Option<LiveNode>], active: &[usize], old_idx: usize, next_epoch: u32) {
    let (_, record) = wait_primary(nodes, active);
    let old_stint = record
        .members
        .iter()
        .find(|m| m.node == old_idx as u16)
        .expect("removed member in current record")
        .stint;
    let change = MemberChange::Remove {
        node: old_idx as u16,
        stint: old_stint,
    };
    let submitted_view = register_change_on_primary(nodes, active, change.clone());
    let after: Vec<usize> = active.iter().copied().filter(|&i| i != old_idx).collect();
    let resubmits =
        wait_durable_epoch_or_resubmit(nodes, &after, next_epoch, Some((&change, submitted_view)))
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        resubmits, 0,
        "unexpected resubmit(s) removing node {old_idx}"
    );
    wait_retired(nodes[old_idx].as_ref().unwrap(), next_epoch);
}

fn parse_u64(body: &[u8]) -> u64 {
    std::str::from_utf8(body).unwrap().parse().unwrap()
}

fn client_deposit(
    client: &mut GroupClient,
    key: &'static str,
    idem: u128,
    amount: u64,
    expected_balance: u64,
) {
    let deadline = Instant::now() + PATIENCE;
    let payload = amount.to_string();
    loop {
        assert!(
            Instant::now() < deadline,
            "deposit idem={idem} amount={amount} timed out"
        );
        match client.command_idem("deposit", key, payload.clone(), IdemKey(idem)) {
            Ok(Reply::Accepted { body, .. }) => {
                assert_eq!(
                    parse_u64(&body),
                    expected_balance,
                    "deposit idem={idem} observed wrong balance"
                );
                return;
            }
            Ok(Reply::Refused(refusal))
                if matches!(
                    refusal.code,
                    RefusalCode::NotLeader
                        | RefusalCode::Overloaded
                        | RefusalCode::Unavailable
                        | RefusalCode::ShuttingDown
                        | RefusalCode::Stopped
                ) =>
            {
                if refusal.code == RefusalCode::NotLeader {
                    assert_eq!(
                        refusal.partition,
                        Some(0),
                        "NotLeader refusal must identify partition 0: {refusal:?}"
                    );
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(other) => panic!("unexpected deposit reply: {other:?}"),
            Err(_) => {
                // Transient disconnect while a retired node shuts down or primary transfers.
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn client_balance(client: &mut GroupClient, key: &'static str) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "balance query timed out");
        match client.query("balance", key, "") {
            Ok(Reply::Answer { body, .. }) => return parse_u64(&body),
            Ok(Reply::Refused(refusal))
                if matches!(
                    refusal.code,
                    RefusalCode::NotLeader
                        | RefusalCode::Overloaded
                        | RefusalCode::Unavailable
                        | RefusalCode::ShuttingDown
                        | RefusalCode::Stopped
                ) =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(other) => panic!("unexpected query reply: {other:?}"),
            Err(_) => {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn run_walk_of_changes(nodes: &mut [Option<LiveNode>], client: &mut GroupClient) {
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut expected = 0u64;
    let mut next_idem = 1u128;

    let mut deposit_and_check = |client: &mut GroupClient, amount: u64| {
        expected += amount;
        let idem = next_idem;
        next_idem += 1;
        client_deposit(client, "walk", idem, amount, expected);
        // Repeating the same idempotency key never double-applies.
        client_deposit(client, "walk", idem, amount, expected);
        assert_eq!(client_balance(client, "walk"), expected);
    };

    // Epoch 0: [0, 1, 2] — client has ONLY node 0's address.
    deposit_and_check(client, 10);

    // Step 1: Add node 3 -> epoch 1 [0, 1, 2, 3].
    add_member(nodes, &[0, 1, 2], 3, 1);
    deposit_and_check(client, 15);

    // Step 2: Replace node 0 with node 4 -> epoch 2 [4, 1, 2, 3].
    // The client's ONLY initial seed (node 0) retires here!
    replace_member(nodes, &[0, 1, 2, 3], 0, 4, 2);
    // Client learns [4, 1, 2, 3] purely from committed-record NotLeader route.
    deposit_and_check(client, 20);
    // Shut down initial seed node 0 permanently, then keep committing.
    nodes[0].take().unwrap().shutdown();
    deposit_and_check(client, 5);

    // Step 3: Replace node 1 with node 5 -> epoch 3 [4, 5, 2, 3].
    replace_member(nodes, &[4, 1, 2, 3], 1, 5, 3);
    deposit_and_check(client, 25);
    nodes[1].take().unwrap().shutdown();
    deposit_and_check(client, 5);

    // Step 4: Remove node 2 -> epoch 4 [4, 5, 3].
    remove_member(nodes, &[4, 5, 2, 3], 2, 4);
    deposit_and_check(client, 30);
    nodes[2].take().unwrap().shutdown();
    deposit_and_check(client, 5);

    // Step 5: Transfer leadership among [3, 4, 5] and verify single-hop follow.
    let (old_primary, _) = wait_primary(nodes, &[3, 4, 5]);
    let target = [3usize, 4, 5]
        .into_iter()
        .find(|&n| n != old_primary)
        .unwrap();
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(
            Instant::now() < deadline,
            "leadership transfer {old_primary} -> {target} timed out"
        );
        match nodes[old_primary]
            .as_ref()
            .unwrap()
            .runtime
            .transfer_leadership(0, target as u16)
        {
            Ok(TransferStatus::Started { .. } | TransferStatus::AlreadyLeader) => break,
            Err(_) => std::thread::sleep(Duration::from_millis(25)),
        }
    }
    wait_primary_is(nodes, &[3, 4, 5], target);

    deposit_and_check(client, 40);
    assert!(
        client.hops() > 0,
        "single-seed client must have followed committed-record NotLeader hops"
    );
    let route = client
        .route(0)
        .expect("client cached learned route for partition 0");
    assert!(
        route.own(),
        "learned route after backup NotLeader redirect must be own=true: {route:?}"
    );
    assert!(
        route.epoch() >= 4,
        "learned route epoch must reflect final epoch >= 4: {route:?}"
    );
    assert_eq!(route.leader(), Some(target as u16));
    let mut learned_members = route.members().to_vec();
    learned_members.sort_unstable();
    assert_eq!(learned_members, vec![3, 4, 5]);
}

#[test]
fn group_client_single_seed_walks_membership_changes_over_tcp() {
    let folder = Folder::new("tcp-walk");
    let dirs: Vec<PathBuf> = (0..6).map(|i| folder.sub(&format!("n{i}"))).collect();
    let mut nodes: Vec<Option<LiveNode>> = (0..6)
        .map(|i| Some(start_tcp_node(501, i as u16, &dirs[i])))
        .collect();
    form_initial_group(&nodes, &[0, 1, 2]);

    // Seed GroupClient with ONLY node 0's client address.
    let seed0 = nodes[0].as_ref().unwrap().client_addr;
    let mut client = GroupClient::new(vec![seed0]);
    run_walk_of_changes(&mut nodes, &mut client);

    for slot in nodes.drain(..).flatten() {
        slot.shutdown();
    }
}

#[test]
fn clearing_pending_change_on_stable_primary_fails_group_walk_helper() {
    let folder = Folder::new("clear-pending-walk");
    let dirs: Vec<PathBuf> = (0..4).map(|i| folder.sub(&format!("n{i}"))).collect();
    let heard = Arc::new(AtomicBool::new(false));
    let mut nodes: Vec<Option<LiveNode>> = (0..3)
        .map(|i| {
            let heard = heard.clone();
            Some(start_tcp_node_over(503, i as u16, &dirs[i], |links| {
                Arc::new(Deaf {
                    links,
                    deaf: 3,
                    heard,
                })
            }))
        })
        .collect();
    nodes.push(None);
    form_initial_group(&nodes, &[0, 1, 2]);

    let heard3 = heard.clone();
    nodes[3] = Some(start_tcp_node_over(503, 3, &dirs[3], |links| {
        Arc::new(Deaf {
            links,
            deaf: 3,
            heard: heard3,
        })
    }));
    let (primary_idx, record) = wait_primary(&nodes, &[0, 1, 2]);
    let join = nodes[3]
        .as_ref()
        .unwrap()
        .runtime
        .join(0, record, LearnerMove { replace: None })
        .unwrap();
    let member = Member::new(3, join.stint, join.addresses).unwrap();
    let change = MemberChange::Add(member);
    let submitted_view = register_change_on_primary(&nodes, &[0, 1, 2], change.clone());

    let wait_pending = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(pm) = nodes[primary_idx].as_ref().unwrap().runtime.members(0)
            && let PartitionSlotState::Active(a) = pm.state
            && a.info.pending.is_some()
            && a.info.open_entry.is_none()
        {
            assert_eq!(a.info.record.epoch, 0);
            break;
        }
        assert!(Instant::now() < wait_pending, "pending change never parked");
        std::thread::sleep(Duration::from_millis(15));
    }

    let cleared = nodes[primary_idx]
        .as_ref()
        .unwrap()
        .runtime
        .clear_pending_change_for_test(0)
        .expect("clear_pending_change_for_test");
    assert!(cleared, "expected active pending change to clear");

    let wait_cleared = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(pm) = nodes[primary_idx].as_ref().unwrap().runtime.members(0)
            && let PartitionSlotState::Active(a) = pm.state
            && a.info.pending.is_none()
        {
            assert_eq!(a.view, submitted_view);
            break;
        }
        assert!(
            Instant::now() < wait_cleared,
            "pending change did not clear"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let err =
        wait_durable_epoch_or_resubmit(&nodes, &[0, 1, 2, 3], 1, Some((&change, submitted_view)))
            .expect_err(
                "stable primary with cleared pending change must fail instead of resubmitting",
            );
    assert!(
        err.contains("lost pending change"),
        "unexpected wait error: {err}"
    );

    for slot in nodes.drain(..).flatten() {
        slot.shutdown();
    }
}

#[cfg(feature = "tls")]
mod tls_walk {
    use zero_rs_client::ClientConfig;
    use zero_rs_client::rustls::RootCertStore;
    use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use zr_server::{PeerTls, TlsLinks, TlsSettings};

    use super::*;

    struct Issued {
        cert_der: CertificateDer<'static>,
        key_der: Vec<u8>,
    }

    impl Issued {
        fn der(&self) -> CertificateDer<'static> {
            self.cert_der.clone()
        }

        fn key_der(&self) -> PrivateKeyDer<'static> {
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
        }
    }

    struct Ca {
        cert: rcgen::Certificate,
        key: rcgen::KeyPair,
    }

    impl Ca {
        fn new() -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            let cert = params.self_signed(&key).unwrap();
            Self { cert, key }
        }

        fn der(&self) -> CertificateDer<'static> {
            self.cert.der().clone()
        }

        fn roots(&self) -> RootCertStore {
            let mut roots = RootCertStore::empty();
            roots.add(self.cert.der().clone()).unwrap();
            roots
        }

        fn issue(&self, names: &[&str]) -> Issued {
            let key = rcgen::KeyPair::generate().unwrap();
            let list: Vec<String> = names.iter().map(|s| (*s).to_string()).collect();
            let mut params = rcgen::CertificateParams::new(list).unwrap();
            params.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
            let cert = params.signed_by(&key, &self.cert, &self.key).unwrap();
            Issued {
                cert_der: cert.der().clone(),
                key_der: key.serialize_der(),
            }
        }
    }

    fn start_tls_node(
        cluster_id: u64,
        me: u16,
        dir: &Path,
        ca: &Ca,
        cert: &Issued,
        suffix: &str,
        operator: &str,
    ) -> LiveNode {
        let peer_tls = PeerTls::with_suffix(
            me,
            suffix,
            vec![ca.der()],
            TlsSettings::new(vec![cert.der()], cert.key_der()),
        )
        .unwrap();
        let links = Arc::new(
            TlsLinks::listen(bind_ephemeral(), peer_tls.clone(), LinkConfig::default()).unwrap(),
        );
        let peer_addr = links.local_addr();
        let mut cfg =
            GroupConfig::node(cluster_id, me, SEED).with_peer_address(peer_addr.to_string());
        cfg.tune = quick;
        let runtime = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::open(dir).unwrap())
            .group(cfg, links as Arc<dyn PeerLinks>)
            .start()
            .unwrap();
        let server_tls =
            TlsSettings::new(vec![cert.der()], cert.key_der()).with_admin_roots(vec![ca.der()]);
        let server = Server::builder(&runtime)
            .configure(|c| c.max_connections = 128)
            .peer_tls(peer_tls)
            .listen(Protocol::Https, local_v4())
            .listen_with_admin(Protocol::Https, local_v4())
            .tls(server_tls)
            .admin_cluster_suffix(suffix)
            .admin_operator(operator)
            .start()
            .unwrap();
        let client_addr = server.addrs()[0].1;
        let admin_addr = server.addrs()[1].1;
        LiveNode {
            id: me,
            runtime,
            server,
            peer_addr,
            client_addr,
            admin_addr,
        }
    }

    #[test]
    fn group_client_single_seed_walks_membership_changes_over_tls() {
        let suffix = "cluster.test";
        let operator = "ops.cluster.test";
        let folder = Folder::new("tls-walk");
        let dirs: Vec<PathBuf> = (0..6).map(|i| folder.sub(&format!("n{i}"))).collect();

        let ca = Ca::new();
        let node_certs: Vec<Issued> = (0..6)
            .map(|i| ca.issue(&[&format!("n{i}.{suffix}"), "127.0.0.1"]))
            .collect();

        let mut nodes: Vec<Option<LiveNode>> = (0..6)
            .map(|i| {
                Some(start_tls_node(
                    502,
                    i as u16,
                    &dirs[i],
                    &ca,
                    &node_certs[i],
                    suffix,
                    operator,
                ))
            })
            .collect();
        form_initial_group(&nodes, &[0, 1, 2]);

        // Seed TLS GroupClient with ONLY node 0's address and cluster-suffix name.
        // Learned redirects to nodes 1..5 are verified automatically as `n<k>.cluster.test`.
        let seed0 = nodes[0].as_ref().unwrap().client_addr;
        let mut client = GroupClient::with_tls(
            &[(seed0, "n0.cluster.test")],
            ca.roots(),
            ClientConfig::default(),
        )
        .unwrap();
        run_walk_of_changes(&mut nodes, &mut client);

        for slot in nodes.drain(..).flatten() {
            slot.shutdown();
        }
    }
}
