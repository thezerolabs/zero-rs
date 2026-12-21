//! Live replication-group membership tests over real TCP links and disk
//! storage: dynamic address book without static peer lists, add/remove
//! (including 3 -> 2 without extra flags), replace with mid-change restart,
//! address updates and peer-port migration, restart from superblocks alone,
//! tombstone-preserving `forget`, durable learner move conflict checks, atomic
//! `drop_change` / `drop_partition` guards, unregistered learner view
//! progression, and live `new_group` formation.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    ActiveMembers, AddressUse, Call, ChangeAccepted, ChangeError, DEFAULT_CHANGE_HOLD, DirStorage,
    ExpectedChange, GroupConfig, Inbound, LearnerMove, LinkConfig, Member, MemberAddress,
    MemberChange, MemberRole, Members, MembershipError, Outcome, PartitionSlotState, PeerLinks,
    ReplicaConfig, Runtime, TcpLinks,
};
use zr_cluster::{Body, Message};
use zr_core::{
    IdemKey, Lsn, Projection, RefusalCode, RoutingSeed, Timestamp, ViewBatch, ViewStore,
};
use zr_store::MemViewStore;
use zr_testkit::ledger::{Answer, Balance, Command, Fact, Ledger, Query};

const SEED: RoutingSeed = RoutingSeed::from_bytes([19; 16]);
const MS: u64 = 1_000_000;
const PATIENCE: Duration = Duration::from_secs(30);

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-group-membership-{label}-{}-{id}",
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

impl Drop for TempDir {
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

fn peer_member(node: u16, stint: u64, peer: SocketAddr) -> Member {
    Member::new(
        node,
        stint,
        vec![MemberAddress {
            use_kind: AddressUse::Peer,
            address: peer.to_string(),
        }],
    )
    .unwrap()
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("no answer within {PATIENCE:?}"))
}

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn start_formation_node(
    cluster_id: u64,
    me: u16,
    dir: &Path,
    listener: TcpListener,
    members: Vec<Member>,
) -> (Runtime<Ledger>, SocketAddr) {
    let links = Arc::new(TcpLinks::listen(me, listener, LinkConfig::default()).unwrap());
    let addr = links.local_addr();
    let mut cfg = GroupConfig::new(cluster_id, me, members.len() as u16, SEED)
        .with_formation_members(members)
        .with_peer_address(addr.to_string());
    cfg.new_group = true;
    cfg.tune = quick;
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(dir).unwrap())
        .group(cfg, links)
        .start()
        .unwrap();
    (rt, addr)
}

fn start_node_from_disk(
    cluster_id: u64,
    me: u16,
    dir: &Path,
    listener: TcpListener,
) -> (Runtime<Ledger>, SocketAddr) {
    let links = Arc::new(TcpLinks::listen(me, listener, LinkConfig::default()).unwrap());
    let addr = links.local_addr();
    let mut cfg = GroupConfig::node(cluster_id, me, SEED).with_peer_address(addr.to_string());
    cfg.tune = quick;
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(dir).unwrap())
        .group(cfg, links)
        .start()
        .unwrap();
    (rt, addr)
}

fn find_primary(nodes: &[Option<Runtime<Ledger>>]) -> (usize, &Runtime<Ledger>) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        for (i, slot) in nodes.iter().enumerate() {
            let Some(rt) = slot.as_ref() else {
                continue;
            };
            if let Ok(pm) = rt.members(0)
                && let Some(active) = pm.active()
                && active.consensus_role == zero_rs_runtime::Role::Primary
            {
                return (i, rt);
            }
        }
        assert!(Instant::now() < deadline, "no primary elected");
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn active_of(rt: &Runtime<Ledger>) -> Option<ActiveMembers> {
    rt.members(0).ok().and_then(|m| m.active().cloned())
}

fn deposit(nodes: &[Option<Runtime<Ledger>>], key: &str, idem: u128, amount: u64) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "deposit timed out");
        for slot in nodes {
            let Some(rt) = slot.as_ref() else {
                continue;
            };
            match answered(
                rt.handle()
                    .command_once(key, IdemKey(idem), Command::Deposit(amount)),
            ) {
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

fn balance(nodes: &[Option<Runtime<Ledger>>], key: &str) -> u64 {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "balance query timed out");
        for slot in nodes {
            let Some(rt) = slot.as_ref() else {
                continue;
            };
            match answered(rt.handle().query(key, Query::Balance)) {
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

fn submit_change(
    nodes: &[Option<Runtime<Ledger>>],
    change: MemberChange,
) -> zero_rs_runtime::ChangeAccepted {
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "change {change:?} timed out");
        let (_, primary) = find_primary(nodes);
        match primary.change(0, change.clone(), DEFAULT_CHANGE_HOLD) {
            Ok(accepted) => return accepted,
            Err(MembershipError::Change {
                error:
                    ChangeError::NotPrimary { .. }
                    | ChangeError::AnotherInProgress
                    | ChangeError::EntryOpen
                    | ChangeError::HandedOut,
                ..
            })
            | Err(MembershipError::Busy(_)) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => panic!("unexpected change error for {change:?}: {err}"),
        }
    }
}

fn wait_epoch_durable(nodes: &[Option<Runtime<Ledger>>], indices: &[usize], epoch: u32) {
    wait_for(&format!("epoch {epoch} durable on {indices:?}"), || {
        indices.iter().all(|&i| {
            nodes[i].as_ref().is_some_and(|rt| {
                rt.members(0).ok().is_some_and(|m| {
                    m.active().is_some_and(|a| {
                        a.info.role == MemberRole::Member
                            && a.info.record.epoch >= epoch
                            && a.durable_epoch.is_some_and(|d| d >= epoch)
                    })
                })
            })
        })
    });
}

fn wait_retired(rt: &Runtime<Ledger>, epoch: u32) {
    wait_for(&format!("retirement at epoch >= {epoch}"), || {
        matches!(
            rt.members(0),
            Ok(pm) if matches!(
                pm.state,
                PartitionSlotState::Retired { durable_epoch, .. } if durable_epoch >= epoch
            )
        )
    });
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

#[test]
fn three_nodes_tcp_add_remove_including_to_two_replace_address_and_restart_without_formation_list()
{
    let cluster_id = 101;
    let root = TempDir::new("lifecycle");
    let dirs: Vec<PathBuf> = (0..5).map(|i| root.sub(&format!("n{i}"))).collect();

    // Bind 3 listeners first to build the epoch-0 formation record (no static peer list on TcpLinks!).
    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let mut addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let formation: Vec<Member> = (0..3u16)
        .map(|i| peer_member(i, 0, addrs[usize::from(i)]))
        .collect();

    let mut nodes: [Option<Runtime<Ledger>>; 5] = [None, None, None, None, None];
    for (i, listener) in listeners.into_iter().enumerate() {
        let (rt, _) =
            start_formation_node(cluster_id, i as u16, &dirs[i], listener, formation.clone());
        nodes[i] = Some(rt);
    }

    assert_eq!(deposit(&nodes, "alice", 1, 10), 10);
    assert_eq!(balance(&nodes, "alice"), 10);

    // 1. Add 4th node (3 -> 4).
    let (n3, addr3) = start_node_from_disk(cluster_id, 3, &dirs[3], bind_ephemeral());
    addrs.push(addr3);
    let rec0 = active_of(find_primary(&nodes).1).unwrap().info.record;
    let joined3 = n3.join(0, rec0, LearnerMove::default()).unwrap();
    assert!(!joined3.already_learner);
    assert_ne!(joined3.stint, 0);
    let stint3 = joined3.stint;
    nodes[3] = Some(n3);

    let m3 = peer_member(3, stint3, addr3);
    assert_eq!(
        submit_change(&nodes, MemberChange::Add(m3)),
        ChangeAccepted::UnderWay
    );
    wait_epoch_durable(&nodes, &[0, 1, 2, 3], 1);
    assert_eq!(deposit(&nodes, "alice", 2, 5), 15);

    // 2. Remove node 2 (4 -> 3).
    assert_eq!(
        submit_change(&nodes, MemberChange::Remove { node: 2, stint: 0 }),
        ChangeAccepted::UnderWay
    );
    wait_epoch_durable(&nodes, &[0, 1, 3], 2);
    wait_retired(nodes[2].as_ref().unwrap(), 2);
    assert_eq!(deposit(&nodes, "alice", 3, 7), 22);

    // 3. Remove node 1 down to 2 members (3 -> 2, with no extra flag).
    assert_eq!(
        submit_change(&nodes, MemberChange::Remove { node: 1, stint: 0 }),
        ChangeAccepted::UnderWay
    );
    wait_epoch_durable(&nodes, &[0, 3], 3);
    wait_retired(nodes[1].as_ref().unwrap(), 3);
    assert_eq!(deposit(&nodes, "alice", 4, 8), 30);
    assert_eq!(balance(&nodes, "alice"), 30);

    // 4. Add retired node 2 back (2 -> 3), replacing its retired tombstone cleanly.
    let rec3 = active_of(find_primary(&nodes).1).unwrap().info.record;
    let joined2 = nodes[2]
        .as_ref()
        .unwrap()
        .join(0, rec3, LearnerMove::default())
        .unwrap();
    assert!(!joined2.already_learner);
    let stint2 = joined2.stint;
    let m2 = peer_member(2, stint2, addrs[2]);
    assert_eq!(
        submit_change(&nodes, MemberChange::Add(m2)),
        ChangeAccepted::UnderWay
    );
    wait_epoch_durable(&nodes, &[0, 3, 2], 4);
    assert_eq!(deposit(&nodes, "alice", 5, 10), 40);

    // 5. Replace node 3 with node 4, restarting node 4 mid-change from superblocks alone!
    let (n4, addr4) = start_node_from_disk(cluster_id, 4, &dirs[4], bind_ephemeral());
    addrs.push(addr4);
    let rec4 = active_of(find_primary(&nodes).1).unwrap().info.record;
    let joined4 = n4
        .join(
            0,
            rec4,
            LearnerMove {
                replace: Some((3, stint3)),
            },
        )
        .unwrap();
    let stint4 = joined4.stint;
    // Shut down node 4 and restart from superblocks alone (GroupConfig::node) mid-change.
    n4.shutdown();
    let (n4, _) = start_node_from_disk(cluster_id, 4, &dirs[4], rebind(addr4));
    nodes[4] = Some(n4);

    let m4 = peer_member(4, stint4, addr4);
    assert_eq!(
        submit_change(
            &nodes,
            MemberChange::Replace {
                old_node: 3,
                old_stint: stint3,
                new: m4,
            },
        ),
        ChangeAccepted::UnderWay
    );
    wait_epoch_durable(&nodes, &[0, 4, 2], 5);
    wait_retired(nodes[3].as_ref().unwrap(), 5);
    assert_eq!(deposit(&nodes, "alice", 6, 12), 52);

    // 6. Online NewAddress adding an admin address for node 4.
    assert_eq!(
        submit_change(
            &nodes,
            MemberChange::NewAddress {
                node: 4,
                stint: stint4,
                addresses: vec![
                    MemberAddress {
                        use_kind: AddressUse::Peer,
                        address: addr4.to_string(),
                    },
                    MemberAddress {
                        use_kind: AddressUse::Admin,
                        address: "127.0.0.1:19444".to_string(),
                    },
                ],
            },
        ),
        ChangeAccepted::UnderWay
    );
    wait_epoch_durable(&nodes, &[0, 4, 2], 6);
    for &i in &[0usize, 4, 2] {
        let active = active_of(nodes[i].as_ref().unwrap()).unwrap();
        let entry4 = active
            .info
            .record
            .members
            .iter()
            .find(|m| m.node == 4)
            .unwrap();
        assert_eq!(entry4.address(AddressUse::Admin), Some("127.0.0.1:19444"));
    }

    // 7. Peer-port migration via NewAddress: stop node 4, commit new peer port on [0, 2], restart node 4 there.
    nodes[4].take().unwrap().shutdown();
    let listener4_new = bind_ephemeral();
    let addr4_new = listener4_new.local_addr().unwrap();
    addrs[4] = addr4_new;
    assert_eq!(
        submit_change(
            &nodes,
            MemberChange::NewAddress {
                node: 4,
                stint: stint4,
                addresses: vec![MemberAddress {
                    use_kind: AddressUse::Peer,
                    address: addr4_new.to_string(),
                }],
            },
        ),
        ChangeAccepted::UnderWay
    );
    wait_epoch_durable(&nodes, &[0, 2], 7);
    let (n4_reborn, _) = start_node_from_disk(cluster_id, 4, &dirs[4], listener4_new);
    nodes[4] = Some(n4_reborn);
    wait_epoch_durable(&nodes, &[0, 4, 2], 7);
    assert_eq!(deposit(&nodes, "alice", 7, 8), 60);

    // 8. Full restart of [0, 4, 2] with GroupConfig::node ONLY (no formation list, no static peer list!).
    for slot in &mut nodes {
        if let Some(rt) = slot.take() {
            rt.shutdown();
        }
    }
    for &i in &[0usize, 4, 2] {
        let (rt, _) = start_node_from_disk(cluster_id, i as u16, &dirs[i], rebind(addrs[i]));
        nodes[i] = Some(rt);
    }
    wait_epoch_durable(&nodes, &[0, 4, 2], 7);
    assert_eq!(balance(&nodes, "alice"), 60);
    assert_eq!(deposit(&nodes, "alice", 8, 5), 65);
    assert_eq!(balance(&nodes, "alice"), 65);

    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}

/// Capturing peer links used to verify that a restarted, forgotten retired
/// partition still answers lower-epoch peer messages with an `Epoch` notice.
struct NoticeLinks {
    inbound: Mutex<Option<Arc<dyn Inbound>>>,
    sent: Mutex<VecDeque<(u16, Message)>>,
}

impl NoticeLinks {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inbound: Mutex::new(None),
            sent: Mutex::new(VecDeque::new()),
        })
    }

    fn deliver(&self, msg: &Message) {
        let version = zr_cluster::Versions::RELEASED.highest();
        let mut bytes = Vec::new();
        msg.encode_at(version, &mut bytes).unwrap();
        let inbound = self.inbound.lock().unwrap().clone().unwrap();
        inbound.deliver(version, Bytes::from(bytes));
    }

    fn take_sent(&self) -> Vec<(u16, Message)> {
        self.sent.lock().unwrap().drain(..).collect()
    }
}

impl PeerLinks for NoticeLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        *self.inbound.lock().unwrap() = Some(inbound);
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if let Ok(decoded) = Message::decode_at(version, &message) {
            self.sent.lock().unwrap().push_back((to, decoded));
        }
        true
    }

    fn stop(&self) {
        *self.inbound.lock().unwrap() = None;
    }
}

#[test]
fn forget_keeps_retired_tombstone_answers_lower_epoch_notices_across_restart_and_rejoin_replaces_it()
 {
    let cluster_id = 102;
    let root = TempDir::new("forget-tombstone");
    let dirs: Vec<PathBuf> = (0..3).map(|i| root.sub(&format!("n{i}"))).collect();

    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let formation: Vec<Member> = (0..3u16)
        .map(|i| peer_member(i, 0, addrs[usize::from(i)]))
        .collect();

    let mut nodes: [Option<Runtime<Ledger>>; 3] = [None, None, None];
    for (i, listener) in listeners.into_iter().enumerate() {
        let (rt, _) =
            start_formation_node(cluster_id, i as u16, &dirs[i], listener, formation.clone());
        nodes[i] = Some(rt);
    }

    // Write enough commits so node 2 definitely holds replica log files.
    for k in 1..=6u128 {
        deposit(&nodes, "acct", k, 10);
    }

    // Remove node 2 -> retires autonomously at epoch 1.
    assert_eq!(
        submit_change(&nodes, MemberChange::Remove { node: 2, stint: 0 }),
        ChangeAccepted::UnderWay
    );
    wait_epoch_durable(&nodes, &[0, 1], 1);
    wait_retired(nodes[2].as_ref().unwrap(), 1);

    let log_dir = dirs[2].join("p0000").join("replica").join("batches");
    let meta_dir = dirs[2].join("p0000").join("replica").join("meta");
    assert!(
        !dir_files(&log_dir).is_empty(),
        "expected log files before forget in {}",
        log_dir.display()
    );

    // Forget removes log/snapshot data while keeping the retired superblock pair.
    let first = nodes[2].as_ref().unwrap().forget(0).unwrap();
    assert!(first.deleted_data);
    assert!(first.kept_tombstone);
    assert_eq!(first.epoch, Some(1));
    assert!(
        dir_files(&log_dir).is_empty(),
        "log dir must be empty after forget"
    );
    assert!(meta_dir.join("superblock").is_file());
    assert!(meta_dir.join("superblock.1").is_file());

    // Idempotent second forget call.
    let second = nodes[2].as_ref().unwrap().forget(0).unwrap();
    assert!(!second.deleted_data);
    assert!(second.kept_tombstone);
    assert_eq!(second.epoch, Some(1));

    // Restart node 2 with GroupConfig::node; it must boot cleanly as Retired+forgotten
    // without touching/creating log files, and still answer lower-epoch notices.
    nodes[2].take().unwrap().shutdown();
    let notice_links = NoticeLinks::new();
    let mut cfg2 = GroupConfig::node(cluster_id, 2, SEED).with_peer_address(addrs[2].to_string());
    cfg2.tune = quick;
    let n2 = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(&dirs[2]).unwrap())
        .group(cfg2, notice_links.clone())
        .start()
        .unwrap();

    let pm = n2.members(0).unwrap();
    assert!(matches!(
        pm.state,
        PartitionSlotState::Retired {
            durable_epoch: 1,
            forgotten: true,
            ..
        }
    ));
    assert!(
        dir_files(&log_dir).is_empty(),
        "restarting a forgotten retired tombstone must not create log files"
    );

    // Lower-epoch peer message gets an epoch-1 notice back from the boot-retired responder.
    notice_links.deliver(&Message::in_epoch(
        cluster_id,
        0,
        1,
        0,
        0,
        0,
        Body::StartViewChange,
    ));
    let mut replies = Vec::new();
    wait_for("retired epoch notice", || {
        replies.extend(notice_links.take_sent());
        !replies.is_empty()
    });
    assert_eq!(replies[0].0, 1);
    assert_eq!(replies[0].1.epoch, 1);
    assert!(matches!(replies[0].1.body, Body::Epoch { .. }));

    // Rejoining replaces the forgotten retired tombstone cleanly.
    let rec1 = active_of(find_primary(&nodes).1).unwrap().info.record;
    let rejoined = n2.join(0, rec1, LearnerMove::default()).unwrap();
    assert!(!rejoined.already_learner);
    assert_ne!(rejoined.stint, 0);
    assert!(matches!(
        n2.members(0).unwrap().state,
        PartitionSlotState::Active(_)
    ));

    n2.shutdown();
    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}

#[test]
fn learner_move_record_conflicts_drop_change_atomic_expected_check_and_drop_partition_guards() {
    let cluster_id = 103;
    let root = TempDir::new("guards");
    let dirs: Vec<PathBuf> = (0..4).map(|i| root.sub(&format!("n{i}"))).collect();

    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let formation: Vec<Member> = (0..3u16)
        .map(|i| peer_member(i, 0, addrs[usize::from(i)]))
        .collect();

    let mut nodes: [Option<Runtime<Ledger>>; 3] = [None, None, None];
    for (i, listener) in listeners.into_iter().enumerate() {
        let (rt, _) =
            start_formation_node(cluster_id, i as u16, &dirs[i], listener, formation.clone());
        nodes[i] = Some(rt);
    }
    assert_eq!(deposit(&nodes, "k", 1, 1), 1);

    let (n3, _) = start_node_from_disk(cluster_id, 3, &dirs[3], bind_ephemeral());
    let rec0 = active_of(find_primary(&nodes).1).unwrap().info.record;

    // 1. Join node 3 as a learner replacing (2, 0).
    let mv_replace2 = LearnerMove {
        replace: Some((2, 0)),
    };
    let joined = n3.join(0, rec0.clone(), mv_replace2).unwrap();
    assert!(!joined.already_learner);
    let stint3 = joined.stint;

    // Idempotent retry for the exact same move returns already_learner = true and same stint.
    let retry = n3.join(0, rec0.clone(), mv_replace2).unwrap();
    assert!(retry.already_learner);
    assert_eq!(retry.stint, stint3);

    // Different move (`add`) fails with ConflictingMove naming timestamp and remedy.
    let conflict_add = n3
        .join(0, rec0.clone(), LearnerMove::default())
        .unwrap_err();
    assert!(matches!(
        conflict_add,
        MembershipError::ConflictingMove {
            partition: 0,
            node: 3,
            existing_stint,
            existing_replace: Some((2, 0)),
            joined_at_ms,
        } if existing_stint == stint3 && joined_at_ms > 0
    ));
    let msg = conflict_add.to_string();
    assert!(msg.contains("zr-ctl remove"), "{msg}");

    // Different move (`replace (1, 0)`) also fails with ConflictingMove.
    let conflict_rep1 = n3
        .join(
            0,
            rec0,
            LearnerMove {
                replace: Some((1, 0)),
            },
        )
        .unwrap_err();
    assert!(matches!(
        conflict_rep1,
        MembershipError::ConflictingMove { .. }
    ));

    // 2. drop_partition on a Member refuses with DropRefusedMember.
    let member_drop = nodes[1]
        .as_ref()
        .unwrap()
        .drop_partition(0, Some(0), None)
        .unwrap_err();
    assert!(matches!(
        member_drop,
        MembershipError::Change {
            error: ChangeError::DropRefusedMember,
            ..
        }
    ));

    // 3. drop_partition on learner with wrong stint or wrong move is refused.
    assert!(matches!(
        n3.drop_partition(0, Some(stint3.wrapping_add(1)), Some(mv_replace2)),
        Err(MembershipError::DropRefused(_))
    ));
    assert!(matches!(
        n3.drop_partition(0, Some(stint3), Some(LearnerMove::default())),
        Err(MembershipError::DropRefused(_))
    ));

    // 4. Atomic drop_change expected-change verification on the primary:
    // register a Replace pointing at an unreachable node 9 so it stays pending.
    let ghost = peer_member(9, 99, "127.0.0.1:1".parse().unwrap());
    assert_eq!(
        submit_change(
            &nodes,
            MemberChange::Replace {
                old_node: 2,
                old_stint: 0,
                new: ghost,
            },
        ),
        ChangeAccepted::UnderWay
    );

    // Wrong expected change must be refused and leave the pending change registered.
    let (_, primary) = find_primary(&nodes);
    let mismatch = primary
        .drop_change(0, Some(ExpectedChange::Add { node: 9, stint: 99 }))
        .unwrap_err();
    assert!(matches!(mismatch, MembershipError::ChangeMismatch { .. }));
    assert!(
        active_of(primary).unwrap().info.pending.is_some(),
        "mismatched drop_change must leave the pending change intact"
    );

    // Matching expected change drops the pending registration cleanly.
    let dropped = primary
        .drop_change(
            0,
            Some(ExpectedChange::Replace {
                old_node: 2,
                old_stint: 0,
                new_node: 9,
                new_stint: 99,
            }),
        )
        .unwrap();
    assert!(dropped);
    assert!(active_of(primary).unwrap().info.pending.is_none());
    // Idempotent second drop_change returns Ok(false).
    assert!(!primary.drop_change(0, None).unwrap());

    // 5. Unregistered learner drop_partition with matching stint and move succeeds atomically.
    assert!(
        n3.drop_partition(0, Some(stint3), Some(mv_replace2))
            .unwrap()
    );
    assert_eq!(n3.members(0).unwrap().state, PartitionSlotState::Empty);
    assert!(dir_files(&dirs[3].join("p0000").join("replica").join("meta")).is_empty());
    assert!(dir_files(&dirs[3].join("p0000").join("replica").join("batches")).is_empty());

    n3.shutdown();
    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}

struct AccountBalances;

impl Projection<Ledger> for AccountBalances {
    fn name(&self) -> &str {
        "accounts"
    }

    fn project(&mut self, _lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if let Fact::Deposited(amount) = fact {
            out.put(key.to_vec(), amount.to_string().into_bytes());
        }
    }
}

#[test]
fn unregistered_learner_pulls_commit_and_its_view_follows() {
    let cluster_id = 104;
    let root = TempDir::new("learner-view");
    let dirs: Vec<PathBuf> = (0..4).map(|i| root.sub(&format!("n{i}"))).collect();

    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let formation: Vec<Member> = (0..3u16)
        .map(|i| peer_member(i, 0, addrs[usize::from(i)]))
        .collect();

    let mut nodes: [Option<Runtime<Ledger>>; 3] = [None, None, None];
    for (i, listener) in listeners.into_iter().enumerate() {
        let (rt, _) =
            start_formation_node(cluster_id, i as u16, &dirs[i], listener, formation.clone());
        nodes[i] = Some(rt);
    }

    // Commit deposits before node 3 joins.
    assert_eq!(deposit(&nodes, "alice", 1, 42), 42);
    assert_eq!(deposit(&nodes, "bob", 2, 77), 77);

    // Join node 3 as an UNREGISTERED learner (never call `change` on the primary).
    let (n3, addr3) = start_node_from_disk(cluster_id, 3, &dirs[3], bind_ephemeral());
    let rec0 = active_of(find_primary(&nodes).1).unwrap().info.record;
    let joined = n3.join(0, rec0, LearnerMove::default()).unwrap();
    assert!(!joined.already_learner);
    n3.shutdown();

    // Restart node 3 with a View attached; because partition 0 is already formatted
    // on disk as a learner, no slot is empty and the view boots cleanly.
    let links3 = Arc::new(TcpLinks::listen(3, rebind(addr3), LinkConfig::default()).unwrap());
    let mut cfg3 = GroupConfig::node(cluster_id, 3, SEED).with_peer_address(addr3.to_string());
    cfg3.tune = quick;
    let n3_with_view = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(&dirs[3]).unwrap())
        .group(cfg3, links3)
        .view(|_| {
            Ok((
                Box::new(AccountBalances) as Box<dyn Projection<Ledger>>,
                Box::new(MemViewStore::new()) as Box<dyn ViewStore>,
            ))
        })
        .start()
        .unwrap();

    let view = n3_with_view
        .handle()
        .view("accounts")
        .expect("accounts view");
    wait_for(
        "unregistered learner view to catch up initial commits",
        || {
            view.get(0, b"alice").ok().flatten().as_deref() == Some(b"42")
                && view.get(0, b"bob").ok().flatten().as_deref() == Some(b"77")
        },
    );

    // A later commit on [0, 1, 2] is also pulled by the unregistered learner and projected.
    assert_eq!(deposit(&nodes, "carol", 3, 99), 99);
    wait_for(
        "unregistered learner view to follow subsequent commit",
        || view.get(0, b"carol").ok().flatten().as_deref() == Some(b"99"),
    );
    let active3 = active_of(&n3_with_view).unwrap();
    assert_eq!(active3.info.role, MemberRole::Learner);
    assert!(active3.commit >= 3 && active3.readable >= 3);

    // Starting an empty discover-only node with a registered view succeeds
    // without invoking `make_view` for the unheld slot, and reports
    // `StoreError::NotHeld(0)` / `MembershipError::NotHeld(0)` until joined.
    let empty_dir = root.sub("n_empty_view");
    let empty_links =
        Arc::new(TcpLinks::listen(4, bind_ephemeral(), LinkConfig::default()).unwrap());
    let mut empty_cfg = GroupConfig::node(cluster_id, 4, SEED)
        .with_peer_address(empty_links.local_addr().to_string());
    empty_cfg.tune = quick;
    let view_maker_calls = Arc::new(AtomicU64::new(0));
    let calls_for_maker = Arc::clone(&view_maker_calls);
    let empty_rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(&empty_dir).unwrap())
        .group(empty_cfg, empty_links)
        .view(move |_| {
            calls_for_maker.fetch_add(1, Ordering::Relaxed);
            Ok((
                Box::new(AccountBalances) as Box<dyn Projection<Ledger>>,
                Box::new(MemViewStore::new()) as Box<dyn ViewStore>,
            ))
        })
        .start()
        .expect("empty discover-only node with registered view starts cleanly");
    assert_eq!(
        view_maker_calls.load(Ordering::Relaxed),
        0,
        "make_view must not be invoked for an unheld partition slot at startup"
    );
    let empty_view = empty_rt
        .handle()
        .view("balances")
        .expect("view handle available on empty node");
    assert!(!empty_view.held(0));
    assert!(matches!(
        empty_view.get(0, b"alice"),
        Err(zr_core::StoreError::NotHeld(0))
    ));
    assert!(matches!(
        empty_view.checkpoint(0),
        Err(zr_core::StoreError::NotHeld(0))
    ));
    assert!(matches!(
        empty_rt.rebuild_view(0, "balances"),
        Err(MembershipError::NotHeld(0))
    ));
    empty_rt.shutdown();

    n3_with_view.shutdown();
    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}

#[test]
fn live_new_group_forms_empty_nodes_and_is_idempotent() {
    let cluster_id = 105;
    let root = TempDir::new("new-group");
    let dirs: Vec<PathBuf> = (0..3).map(|i| root.sub(&format!("n{i}"))).collect();

    let mut nodes: Vec<Option<Runtime<Ledger>>> = Vec::new();
    let mut member_vec = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let (rt, addr) = start_node_from_disk(cluster_id, i as u16, dir, bind_ephemeral());
        assert_eq!(rt.members(0).unwrap().state, PartitionSlotState::Empty);
        member_vec.push(peer_member(i as u16, 0, addr));
        nodes.push(Some(rt));
    }
    let members = Members::from_vec(member_vec).unwrap();

    for slot in &nodes {
        let rt = slot.as_ref().unwrap();
        let formed = rt.new_group(0, members.clone()).unwrap();
        assert_eq!(formed.partition, 0);
        assert_eq!(formed.epoch, 0);
        assert!(!formed.already_formed);
        // Repeating new_group with the same member list is idempotent.
        let again = rt.new_group(0, members.clone()).unwrap();
        assert!(again.already_formed);
    }

    wait_epoch_durable(&nodes, &[0, 1, 2], 0);
    assert_eq!(deposit(&nodes, "alice", 1, 100), 100);
    assert_eq!(balance(&nodes, "alice"), 100);

    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}

#[test]
fn refused_join_and_new_group_write_no_superblock_or_learner_move_to_disk() {
    use zr_core::{PartitionId, Sink, SinkError, SinkMode, StoreError};
    use zr_testkit::shelf::Shelf;

    #[derive(Clone)]
    struct DummySink(&'static str);
    impl Sink for DummySink {
        fn name(&self) -> &str {
            self.0
        }
        fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
            Ok(Lsn::ZERO)
        }
        fn deliver(&mut self, _batch: &[zr_core::Committed<'_>]) -> Result<(), SinkError> {
            Ok(())
        }
    }

    fn assert_no_replica_metadata(dir: &Path, label: &str) {
        let rep = dir.join("p0000").join("replica");
        assert!(
            !rep.join("superblock").exists()
                && !rep.join("superblock.1").exists()
                && !rep.join("superblock.new").exists(),
            "{label}: refused operation must not write superblock files to disk"
        );
        assert!(
            !rep.join("learner.move").exists() && !rep.join("learner.move.tmp").exists(),
            "{label}: refused operation must not write learner.move to disk"
        );
    }

    let cluster_id = 17001;
    let root = TempDir::new("refused-preflight-170");

    // Case 1: `make_view` fails during pre-flight -> neither `new_group` nor `join`
    // writes `superblock` or `learner.move`.
    let dir_bad_view = root.sub("bad_view");
    let l0 = bind_ephemeral();
    let addr0 = l0.local_addr().unwrap();
    let links0 = Arc::new(TcpLinks::listen(0, l0, LinkConfig::default()).unwrap());
    let mut cfg0 = GroupConfig::node(cluster_id, 0, SEED).with_peer_address(addr0.to_string());
    cfg0.tune = quick;
    let rt0 = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(&dir_bad_view).unwrap())
        .view(|_| Err(StoreError::Invalid("injected view open refusal".into())))
        .group(cfg0, links0)
        .start()
        .unwrap();
    let members0 = Members::from_vec(vec![peer_member(0, 0, addr0)]).unwrap();
    let other_addr: SocketAddr = "127.0.0.1:19999".parse().unwrap();
    let incoming_other = zr_cluster::GroupRecord::formation(
        Members::from_vec(vec![peer_member(1, 0, other_addr)]).unwrap(),
    );
    assert!(rt0.new_group(0, members0.clone()).is_err());
    assert_no_replica_metadata(&dir_bad_view, "bad_view new_group");
    assert!(
        rt0.join(0, incoming_other.clone(), LearnerMove { replace: None })
            .is_err()
    );
    assert_no_replica_metadata(&dir_bad_view, "bad_view join");
    rt0.shutdown();

    // Case 2: `SinkMode::LeaderOnly` without `sink_cap` on an initially empty node ->
    // startup succeeds without calling `make_sink`, and both `new_group` and `join`
    // fail pre-flight without writing `superblock` or `learner.move`.
    let dir_bad_sink = root.sub("bad_sink");
    let l1 = bind_ephemeral();
    let addr1 = l1.local_addr().unwrap();
    let links1 = Arc::new(TcpLinks::listen(0, l1, LinkConfig::default()).unwrap());
    let mut cfg1 = GroupConfig::node(cluster_id, 0, SEED).with_peer_address(addr1.to_string());
    cfg1.tune = quick;
    let rt1 = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(&dir_bad_sink).unwrap())
        .sink(|_| Box::new(DummySink("leader_sink")))
        .sink_mode("leader_sink", SinkMode::LeaderOnly)
        .group(cfg1, links1)
        .start()
        .unwrap();
    let members1 = Members::from_vec(vec![peer_member(0, 0, addr1)]).unwrap();
    assert!(rt1.new_group(0, members1).is_err());
    assert_no_replica_metadata(&dir_bad_sink, "bad_sink new_group");
    assert!(
        rt1.join(0, incoming_other.clone(), LearnerMove { replace: None })
            .is_err()
    );
    assert_no_replica_metadata(&dir_bad_sink, "bad_sink join");
    rt1.shutdown();

    // Case 3: Application with tables (`Shelf`) whose replica storage provides
    // `snapshots: None` on an initially empty node -> `start()` succeeds cleanly
    // while both `new_group` and `join` fail pre-flight without writing
    // `superblock` or `learner.move`.
    struct NoReplicaSnapshots(DirStorage);
    impl zero_rs_runtime::Storage for NoReplicaSnapshots {
        fn lock(
            &mut self,
        ) -> Result<Option<zero_rs_runtime::DirLock>, zero_rs_runtime::RuntimeError> {
            self.0.lock()
        }
        fn check_partitions(&mut self, partitions: u32) -> Result<(), zr_core::StoreError> {
            self.0.check_partitions(partitions)
        }
        fn check_routing(
            &mut self,
            partitions: u32,
            given: Option<RoutingSeed>,
        ) -> Result<RoutingSeed, zr_core::StoreError> {
            self.0.check_routing(partitions, given)
        }
        fn check_partition_routing(
            &mut self,
            partitions: u32,
            given: Option<RoutingSeed>,
            rule: zr_core::PartitionRule,
        ) -> Result<(RoutingSeed, zr_core::PartitionRule), zr_core::StoreError> {
            self.0.check_partition_routing(partitions, given, rule)
        }
        fn log(
            &mut self,
            partition: zr_core::PartitionId,
        ) -> Result<Box<dyn zr_core::Log>, zero_rs_runtime::RuntimeError> {
            self.0.log(partition)
        }
        fn snapshots(
            &mut self,
            partition: zr_core::PartitionId,
        ) -> Result<Option<Box<dyn zr_core::SnapshotStore>>, zero_rs_runtime::RuntimeError>
        {
            self.0.snapshots(partition)
        }
        fn runs(
            &mut self,
            build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
        ) -> Result<Option<zero_rs_runtime::RunBook>, zr_core::StoreError> {
            self.0.runs(build)
        }
        fn replica(
            &mut self,
            partition: zr_core::PartitionId,
        ) -> Result<zero_rs_runtime::ReplicaDirs, zero_rs_runtime::RuntimeError> {
            let mut dirs = self.0.replica(partition)?;
            dirs.snapshots = None;
            Ok(dirs)
        }
    }

    let dir_bad_tables = root.sub("bad_tables");
    let l2 = bind_ephemeral();
    let addr2 = l2.local_addr().unwrap();
    let links2 = Arc::new(TcpLinks::listen(0, l2, LinkConfig::default()).unwrap());
    let mut cfg2 = GroupConfig::node(cluster_id, 0, SEED).with_peer_address(addr2.to_string());
    cfg2.tune = quick;
    let rt2 = Runtime::builder(Shelf::new())
        .partitions(1)
        .configure(|c| {
            c.snapshot_every = 8;
            c.engine.state_table_bytes = 8 << 20;
            c.engine.pin_bytes = 16 << 20;
            c.loaders = 1;
        })
        .storage(NoReplicaSnapshots(
            DirStorage::open(&dir_bad_tables).unwrap(),
        ))
        .group(cfg2, links2)
        .start()
        .unwrap();
    let members2 = Members::from_vec(vec![peer_member(0, 0, addr2)]).unwrap();
    // Also exercise invalid even-sized formation list and local-member-already-in-incoming join!
    let even_members = Members::from_vec(vec![
        peer_member(0, 0, addr2),
        peer_member(1, 0, other_addr),
    ])
    .unwrap();
    assert!(rt2.new_group(0, even_members).is_err());
    assert_no_replica_metadata(&dir_bad_tables, "even_members new_group");
    assert!(rt2.new_group(0, members2.clone()).is_err());
    assert_no_replica_metadata(&dir_bad_tables, "bad_tables new_group");
    let incoming_self = zr_cluster::GroupRecord::formation(members2);
    assert!(
        rt2.join(0, incoming_self, LearnerMove { replace: None })
            .is_err()
    );
    assert_no_replica_metadata(&dir_bad_tables, "self_in_incoming join");
    assert!(
        rt2.join(0, incoming_other, LearnerMove { replace: None })
            .is_err()
    );
    assert_no_replica_metadata(&dir_bad_tables, "bad_tables join");
    rt2.shutdown();
}

#[test]
fn live_join_replace_and_restart_with_views_sinks_and_tables_supports_empty_and_retired_slots() {
    use zr_cluster::Role;
    use zr_core::{PartitionId, Sink, SinkError, SinkEvent, StoreError};
    use zr_store::{DiskViewConfig, DiskViewStore};
    use zr_testkit::shelf::{
        Answer as ShelfAnswer, Command as ShelfCommand, Fact as ShelfFact, Query as ShelfQuery,
        Shelf,
    };

    struct ShelfView;
    impl Projection<Shelf> for ShelfView {
        fn name(&self) -> &str {
            "items"
        }
        fn project(
            &mut self,
            _lsn: Lsn,
            _at: Timestamp,
            _key: &[u8],
            fact: &ShelfFact,
            out: &mut ViewBatch,
        ) {
            match fact {
                ShelfFact::Item(item, value) => out.put(item.clone(), value.clone()),
                ShelfFact::Gone(item) => out.delete(item.clone()),
                _ => {}
            }
        }
    }

    #[derive(Clone, Default)]
    struct DurableMemSink {
        pos: Arc<Mutex<Lsn>>,
        delivered: Arc<AtomicU64>,
        reseeds: Arc<AtomicU64>,
    }
    impl Sink for DurableMemSink {
        fn name(&self) -> &str {
            "audit"
        }
        fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
            Ok(*self.pos.lock().unwrap())
        }
        fn event(&mut self, event: &SinkEvent) -> Result<(), SinkError> {
            if let SinkEvent::ReseedRequired { snapshot, .. } = event {
                *self.pos.lock().unwrap() = *snapshot;
                self.reseeds.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        }
        fn deliver(&mut self, batch: &[zr_core::Committed<'_>]) -> Result<(), SinkError> {
            if let Some(last) = batch.last() {
                *self.pos.lock().unwrap() = last.lsn;
                self.delivered
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            Ok(())
        }
    }

    fn small_log_quick(c: &mut ReplicaConfig) {
        quick(c);
        c.pipeline = 8;
        c.max_batches = 24;
        c.release_step = 2;
        c.catch_up_room = Some(0);
    }

    let cluster_id = 17002;
    let root = TempDir::new("empty-views-sinks-tables-170");
    let dirs: Vec<PathBuf> = (0..4).map(|i| root.sub(&format!("n{i}"))).collect();
    let sinks: Vec<DurableMemSink> = (0..4).map(|_| DurableMemSink::default()).collect();
    let view_calls: Vec<Arc<AtomicU64>> = (0..4).map(|_| Arc::new(AtomicU64::new(0))).collect();
    let sink_calls: Vec<Arc<AtomicU64>> = (0..4).map(|_| Arc::new(AtomicU64::new(0))).collect();

    // Single shared builder used identically for initial active nodes, empty
    // target node 3, and post-move restarts of both target and retired source!
    let build_node = |me: u16, listener: TcpListener| -> (Runtime<Shelf>, SocketAddr) {
        let idx = usize::from(me);
        let addr = listener.local_addr().unwrap();
        let links = Arc::new(TcpLinks::listen(me, listener, LinkConfig::default()).unwrap());
        let mut gcfg = GroupConfig::node(cluster_id, me, SEED).with_peer_address(addr.to_string());
        gcfg.tune = small_log_quick;
        let dir = dirs[idx].clone();
        let v_dir = dir.join("views");
        let sink = sinks[idx].clone();
        let v_cnt = Arc::clone(&view_calls[idx]);
        let s_cnt = Arc::clone(&sink_calls[idx]);
        let rt = Runtime::builder(Shelf::new())
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 6;
                c.engine.state_table_bytes = 8 << 20;
                c.engine.pin_bytes = 16 << 20;
                c.loaders = 1;
            })
            .storage(DirStorage::open(&dir).unwrap())
            .view(move |p| {
                v_cnt.fetch_add(1, Ordering::Relaxed);
                let p_view_dir = v_dir.join(format!("items-p{p:04}"));
                std::fs::create_dir_all(&p_view_dir).unwrap();
                let store_dir =
                    zr_io::StdDir::open(&p_view_dir, zr_io::StdOptions::default()).unwrap();
                Ok((
                    Box::new(ShelfView) as Box<dyn Projection<Shelf>>,
                    Box::new(DiskViewStore::open_runs(
                        store_dir,
                        DiskViewConfig::default(),
                    )?) as Box<dyn ViewStore>,
                ))
            })
            .sink(move |_| {
                s_cnt.fetch_add(1, Ordering::Relaxed);
                Box::new(sink.clone())
            })
            .group(gcfg, links)
            .start()
            .expect("node with view, sink, and tables starts cleanly");
        (rt, addr)
    };

    // Start nodes 0, 1, 2 unheld, then form partition 0 live via `new_group`.
    let mut nodes: Vec<Option<Runtime<Shelf>>> = Vec::new();
    let mut addrs: Vec<SocketAddr> = Vec::new();
    for me in 0..3u16 {
        let (rt, addr) = build_node(me, bind_ephemeral());
        assert_eq!(view_calls[usize::from(me)].load(Ordering::Relaxed), 0);
        assert_eq!(sink_calls[usize::from(me)].load(Ordering::Relaxed), 0);
        nodes.push(Some(rt));
        addrs.push(addr);
    }
    let initial_members = Members::from_vec(
        (0..3u16)
            .map(|i| peer_member(i, 0, addrs[usize::from(i)]))
            .collect(),
    )
    .unwrap();
    for me in 0..3usize {
        nodes[me]
            .as_ref()
            .unwrap()
            .new_group(0, initial_members.clone())
            .unwrap();
        assert_eq!(view_calls[me].load(Ordering::Relaxed), 1);
        assert_eq!(sink_calls[me].load(Ordering::Relaxed), 1);
    }

    let put_shelf =
        |nodes: &[Option<Runtime<Shelf>>], indices: &[usize], k: &[u8], v: &[u8]| -> Lsn {
            let deadline = Instant::now() + PATIENCE;
            loop {
                assert!(Instant::now() < deadline, "shelf put timed out");
                for &idx in indices {
                    let out = nodes[idx]
                        .as_ref()
                        .unwrap()
                        .handle()
                        .command(
                            k.to_vec(),
                            ShelfCommand::Put {
                                item: k.to_vec(),
                                value: v.to_vec(),
                            },
                        )
                        .wait();
                    if let Outcome::Accepted { position, .. } = out {
                        return position.lsn;
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        };

    // Commit 32 items so snapshots advance and batch 1 is released on [0, 1, 2]
    // (forcing target node 3 to catch up via snapshot install and reseed/rebuild).
    let mut pre_move_lsn = Lsn::ZERO;
    for i in 0..32u32 {
        let k = format!("item-{i:02}").into_bytes();
        let v = format!("val-{i:02}").into_bytes();
        pre_move_lsn = put_shelf(&nodes, &[0, 1, 2], &k, &v);
    }
    wait_for("views and sinks on [0, 1, 2] reach pre_move_lsn", || {
        (0..3).all(|idx| {
            let rt = nodes[idx].as_ref().unwrap();
            rt.handle()
                .view("items")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= pre_move_lsn)
                && *sinks[idx].pos.lock().unwrap() >= pre_move_lsn
                && rt.handle().reader(0).is_some()
        })
    });

    // Pick a backup node as `source_node` so we don't even need a manual transfer,
    // or transfer leadership if source leads; find current primary & a backup source.
    let mut primary_idx = 0usize;
    wait_for("elect primary on [0, 1, 2]", || {
        for (idx, slot) in nodes.iter().enumerate().take(3) {
            if slot
                .as_ref()
                .unwrap()
                .members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.consensus_role == Role::Primary)
            {
                primary_idx = idx;
                return true;
            }
        }
        false
    });
    let source_idx = (0..3).find(|&i| i != primary_idx).unwrap();
    let healthy_idx = (0..3)
        .find(|&i| i != primary_idx && i != source_idx)
        .unwrap();
    let source_node = source_idx as u16;
    let primary_rec = nodes[primary_idx]
        .as_ref()
        .unwrap()
        .members(0)
        .unwrap()
        .active()
        .unwrap()
        .info
        .record
        .clone();

    // Start target node 3 with partition 0 unheld using the exact same `build_node`.
    let (rt3, addr3) = build_node(3, bind_ephemeral());
    addrs.push(addr3);
    assert_eq!(view_calls[3].load(Ordering::Relaxed), 0);
    assert_eq!(sink_calls[3].load(Ordering::Relaxed), 0);
    let v3 = rt3
        .handle()
        .view("items")
        .expect("deferred view handle available before join");
    assert!(!v3.held(0));
    assert!(matches!(v3.get(0, b"item-00"), Err(StoreError::NotHeld(0))));
    assert!(rt3.handle().reader(0).is_none());

    // Join node 3 live as learner replacing `source_node`.
    let joined3 = rt3
        .join(
            0,
            primary_rec,
            LearnerMove {
                replace: Some((source_node, 0)),
            },
        )
        .expect("live learner join succeeds with view, sink, and tables");
    assert_eq!(view_calls[3].load(Ordering::Relaxed), 1);
    assert_eq!(sink_calls[3].load(Ordering::Relaxed), 1);
    assert!(v3.held(0));
    assert!(rt3.handle().reader(0).is_some());

    wait_for("learner node 3 catches up through pre_move_lsn", || {
        rt3.members(0)
            .ok()
            .and_then(|pm| pm.active().cloned())
            .is_some_and(|a| a.readable >= pre_move_lsn.0)
    });

    // Rebuild node 3's view over live peer links from an existing member!
    let rebuilt = rt3
        .rebuild_view(0, "items")
        .expect("learner rebuilds view from peer over live TCP links");
    assert!(rebuilt.checkpoint >= pre_move_lsn);
    assert_eq!(
        v3.get(0, b"item-00").unwrap().as_deref(),
        Some(b"val-00".as_slice())
    );
    assert_eq!(
        v3.get(0, b"item-31").unwrap().as_deref(),
        Some(b"val-31".as_slice())
    );
    wait_for(
        "learner health ok after view rebuild and sink reseed",
        || rt3.health().is_ok(),
    );

    // Replace `source_node` with node 3.
    nodes.push(Some(rt3));
    let m3 = peer_member(3, joined3.stint, addr3);
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "replace timed out");
        let Some(p_rt) = nodes.iter().flatten().find(|rt| {
            rt.members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.consensus_role == Role::Primary)
        }) else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        match p_rt.change(
            0,
            MemberChange::Replace {
                old_node: source_node,
                old_stint: 0,
                new: m3.clone(),
            },
            DEFAULT_CHANGE_HOLD,
        ) {
            Ok(ChangeAccepted::UnderWay | ChangeAccepted::Done) => break,
            Err(_) => std::thread::sleep(Duration::from_millis(15)),
        }
    }

    wait_for(
        "epoch 1 durable on [primary, healthy, 3] and source retired",
        || {
            let active_ok = [primary_idx, healthy_idx, 3].iter().all(|&idx| {
                nodes[idx]
                    .as_ref()
                    .unwrap()
                    .members(0)
                    .ok()
                    .and_then(|pm| pm.active().cloned())
                    .is_some_and(|a| {
                        a.info.role == MemberRole::Member
                            && a.info.record.epoch >= 1
                            && a.durable_epoch.is_some_and(|d| d >= 1)
                    })
            });
            let retired_ok = matches!(
                nodes[source_idx].as_ref().unwrap().members(0),
                Ok(pm) if matches!(pm.state, PartitionSlotState::Retired { durable_epoch, .. } if durable_epoch >= 1)
            );
            active_ok && retired_ok
        },
    );

    // Autonomous retirement on `source_idx` detached its view, tables, and sink!
    let src_rt = nodes[source_idx].as_ref().unwrap();
    let v_src = src_rt.handle().view("items").unwrap();
    assert!(!v_src.held(0));
    assert!(matches!(
        v_src.get(0, b"item-00"),
        Err(StoreError::NotHeld(0))
    ));
    assert!(src_rt.handle().reader(0).is_none());

    // Commit a post-move write and verify view, tables, and sink on node 3.
    let post_lsn = put_shelf(
        &nodes,
        &[primary_idx, healthy_idx, 3],
        b"item-post",
        b"val-post",
    );
    wait_for(
        "target node 3 view, tables reader, and sink reach post_lsn",
        || {
            let rt3 = nodes[3].as_ref().unwrap();
            rt3.handle()
                .view("items")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= post_lsn)
                && *sinks[3].pos.lock().unwrap() >= post_lsn
                && rt3
                    .handle()
                    .reader(0)
                    .is_some_and(|r| r.newest() >= post_lsn)
        },
    );

    // Restart BOTH target node 3 and retired source node with the EXACT SAME `build_node`!
    nodes[3].take().unwrap().shutdown();
    nodes[source_idx].take().unwrap().shutdown();

    let (restarted_src, _) = build_node(source_node, rebind(addrs[source_idx]));
    let (restarted_target, _) = build_node(3, rebind(addrs[3]));
    nodes[source_idx] = Some(restarted_src);
    nodes[3] = Some(restarted_target);

    // Retired source started cleanly without calling `make_view(0)` or `make_sink(0)` again,
    // and reports its retired slot (`StoreError::NotHeld(0)`).
    assert_eq!(view_calls[source_idx].load(Ordering::Relaxed), 1);
    assert_eq!(sink_calls[source_idx].load(Ordering::Relaxed), 1);
    let src_after = nodes[source_idx].as_ref().unwrap();
    assert!(matches!(
        src_after.members(0).unwrap().state,
        PartitionSlotState::Retired {
            durable_epoch: 1,
            ..
        }
    ));
    let v_src_after = src_after.handle().view("items").unwrap();
    assert!(!v_src_after.held(0));
    assert!(matches!(
        v_src_after.get(0, b"item-post"),
        Err(StoreError::NotHeld(0))
    ));
    assert!(src_after.handle().reader(0).is_none());

    // Restarted target node 3 serves view, tables, queries, commands, and sink!
    let after_restart_lsn = put_shelf(
        &nodes,
        &[primary_idx, healthy_idx, 3],
        b"item-after-restart",
        b"val-after-restart",
    );
    wait_for(
        "restarted target node 3 view, tables, and sink reach after_restart_lsn",
        || {
            let rt3 = nodes[3].as_ref().unwrap();
            rt3.handle()
                .view("items")
                .and_then(|v| v.checkpoint(0).ok())
                .is_some_and(|cp| cp >= after_restart_lsn)
                && *sinks[3].pos.lock().unwrap() >= after_restart_lsn
                && rt3
                    .handle()
                    .reader(0)
                    .is_some_and(|r| r.newest() >= after_restart_lsn)
        },
    );
    let rt3_after = nodes[3].as_ref().unwrap();
    let v3_after = rt3_after.handle().view("items").unwrap();
    assert!(v3_after.held(0));
    assert_eq!(
        v3_after.get(0, b"item-00").unwrap().as_deref(),
        Some(b"val-00".as_slice())
    );
    assert_eq!(
        v3_after.get(0, b"item-post").unwrap().as_deref(),
        Some(b"val-post".as_slice())
    );
    assert_eq!(
        v3_after.get(0, b"item-after-restart").unwrap().as_deref(),
        Some(b"val-after-restart".as_slice())
    );
    // Verify direct table reader on target node 3 AND a table query (`ShelfQuery::Item`)!
    let table_view3 = rt3_after.handle().reader(0).unwrap().view().unwrap();
    let mut row_buf = Vec::new();
    assert!(
        table_view3
            .get(
                zr_testkit::shelf::ITEMS,
                b"item-after-restart",
                &mut row_buf
            )
            .unwrap()
    );
    assert_eq!(row_buf.as_slice(), b"val-after-restart");
    let deadline = Instant::now() + PATIENCE;
    let queried = loop {
        assert!(Instant::now() < deadline, "shelf query timed out");
        let mut got = None;
        for &idx in &[primary_idx, healthy_idx, 3] {
            let out = nodes[idx]
                .as_ref()
                .unwrap()
                .handle()
                .query(
                    b"item-after-restart".to_vec(),
                    ShelfQuery::Item(b"item-after-restart".to_vec()),
                )
                .wait();
            if let Outcome::Answer { answer, .. } = out {
                got = Some(answer);
                break;
            }
        }
        if let Some(ans) = got {
            break ans;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(
        queried,
        ShelfAnswer::Value(Some(b"val-after-restart".to_vec()))
    );
    assert!(sinks[3].delivered.load(Ordering::Relaxed) >= 2);

    for slot in nodes.into_iter().flatten() {
        slot.shutdown();
    }
}

#[test]
fn single_member_blob_group_with_skipped_pin_or_leftover_sync_mark_boots_whole_and_adds_second_member()
 {
    fn fast_release_blobs(c: &mut ReplicaConfig) {
        quick(c);
        c.release_step = 2;
        c.replicates_blobs = true;
    }

    let dir = TempDir::new("single-blob-whole");
    let node0_data = dir.sub("n0-data");
    let node0_blobs = dir.sub("n0-blobs");
    let node1_data = dir.sub("n1-data");
    let node1_blobs = dir.sub("n1-blobs");

    let open_blobs = |p: &Path| {
        let d = zr_io::StdDir::open(p, zr_io::StdOptions::default()).unwrap();
        zr_blob::FileBlobStore::open(d, zr_blob::BlobConfig::default()).unwrap()
    };

    // 1. Form a single-member blob-enabled group on node 0, upload a blob,
    //    deliver 20 records so snapshots are taken and batch 1 is released
    //    (`base > 0`, `first > 1`).
    let l0 = bind_ephemeral();
    let addr0 = l0.local_addr().unwrap();
    let m0 = peer_member(0, 0, addr0);
    let links0 = Arc::new(TcpLinks::listen(0, l0, LinkConfig::default()).unwrap());
    let mut cfg0 = GroupConfig::new(91, 0, 1, SEED)
        .with_formation_members(vec![m0.clone()])
        .with_peer_address(addr0.to_string());
    cfg0.new_group = true;
    cfg0.tune = fast_release_blobs;
    cfg0.blob_copy_timeout = Duration::from_millis(250);

    let rt0 = Runtime::builder(zr_testkit::inbox::Inbox)
        .partitions(1)
        .configure(|c| {
            c.snapshot_every = 4;
            c.blob_ttl = Duration::from_secs(60);
        })
        .storage(DirStorage::open(&node0_data).unwrap())
        .blobs(open_blobs(&node0_blobs))
        .group(cfg0, links0)
        .start()
        .unwrap();
    assert!(rt0.health().blobs_whole);

    let payload = Bytes::from_static(b"sole-member-blob-payload");
    let bref = {
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(Instant::now() < deadline, "upload on sole member timed out");
            match answered(rt0.handle().store_blob_on(0, Bytes::new(), payload.clone())) {
                Ok(bref) => break bref,
                Err(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Unavailable
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(r) => panic!("upload on sole member must succeed: {r:?}"),
            }
        }
    };
    for _ in 0..20 {
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(
                Instant::now() < deadline,
                "Deliver on sole member timed out"
            );
            match answered(
                rt0.handle()
                    .command("box", zr_testkit::inbox::Command::Deliver(bref)),
            ) {
                Outcome::Accepted { .. } => break,
                Outcome::Refused(r)
                    if matches!(
                        r.code,
                        RefusalCode::NotLeader | RefusalCode::Overloaded | RefusalCode::Unavailable
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => panic!("expected Deliver accepted, got {other:?}"),
            }
        }
    }
    let snap_dir = node0_data.join("p0000").join("replica").join("snap");
    let log_dir = node0_data.join("p0000").join("replica").join("log");
    wait_for("node 0 saves snapshots and releases batch 1", || {
        let snaps = std::fs::read_dir(&snap_dir).ok().map_or(0, |it| {
            it.filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().ends_with(".snap"))
                .count()
        });
        let has_first_batch = std::fs::read_dir(&log_dir).ok().is_some_and(|mut it| {
            it.any(|e| {
                e.ok().is_some_and(|e| {
                    let n = e.file_name();
                    let s = n.to_string_lossy();
                    s.starts_with("00000000000000000001.")
                        || s.starts_with("batch-00000000000000000001.")
                })
            })
        });
        snaps >= 2 && !has_first_batch
    });
    rt0.shutdown();
    {
        let meta = zr_io::StdDir::open(
            node0_data.join("p0000").join("replica").join("meta"),
            zr_io::StdOptions::default(),
        )
        .unwrap();
        assert!(
            zr_wal::Superblock::open_with_area(meta)
                .unwrap()
                .state()
                .base
                > Lsn::ZERO
        );
    }

    // 2. Sub-case A: reset saved pin checkpoint to 0 so `BlobPinFollower::new_group`
    //    observes `saved < first - 1` (`skipped == true`) on restart.
    {
        use zr_core::BlobStore as _;
        let mut store = open_blobs(&node0_blobs);
        store.save_pinned(0, Lsn::ZERO).unwrap();
    }
    let start_node0 = || {
        let listener = rebind(addr0);
        let links = Arc::new(TcpLinks::listen(0, listener, LinkConfig::default()).unwrap());
        let mut cfg = GroupConfig::node(91, 0, SEED).with_peer_address(addr0.to_string());
        cfg.tune = fast_release_blobs;
        cfg.blob_copy_timeout = Duration::from_millis(250);
        Runtime::builder(zr_testkit::inbox::Inbox)
            .partitions(1)
            .configure(|c| {
                c.snapshot_every = 4;
                c.blob_ttl = Duration::from_secs(60);
            })
            .storage(DirStorage::open(&node0_data).unwrap())
            .blobs(open_blobs(&node0_blobs))
            .group(cfg, links)
            .start()
            .unwrap()
    };

    let rt0 = start_node0();
    let whole_deadline = Instant::now() + PATIENCE;
    while !rt0.health().blobs_whole {
        assert!(
            Instant::now() < whole_deadline,
            "sole member with skipped pin checkpoint never became blobs_whole"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    rt0.shutdown();

    // 3. Sub-case B: leave a durable `sync-0.lsn` mark on disk and restart.
    {
        use zr_core::BlobStore as _;
        let mut store = open_blobs(&node0_blobs);
        store.save_sync_mark(0, Lsn(5)).unwrap();
        assert_eq!(store.sync_mark(0).unwrap(), Some(Lsn(5)));
    }
    let rt0 = start_node0();
    let whole_deadline = Instant::now() + PATIENCE;
    while !rt0.health().blobs_whole {
        assert!(
            Instant::now() < whole_deadline,
            "sole member with leftover sync mark never became blobs_whole"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    // 4. Add a second member (`node 1`): `Add` must not deadlock on blob
    //    wholeness confirmation, and `node 1` must sync `bref` and promote.
    let l1 = bind_ephemeral();
    let addr1 = l1.local_addr().unwrap();
    let links1 = Arc::new(TcpLinks::listen(1, l1, LinkConfig::default()).unwrap());
    let mut cfg1 = GroupConfig::node(91, 1, SEED).with_peer_address(addr1.to_string());
    cfg1.tune = fast_release_blobs;
    cfg1.blob_copy_timeout = Duration::from_millis(250);
    let rt1 = Runtime::builder(zr_testkit::inbox::Inbox)
        .partitions(1)
        .configure(|c| {
            c.snapshot_every = 4;
            c.blob_ttl = Duration::from_secs(60);
        })
        .storage(DirStorage::open(&node1_data).unwrap())
        .blobs(open_blobs(&node1_blobs))
        .group(cfg1, links1)
        .start()
        .unwrap();

    wait_for("node 0 active record", || {
        rt0.members(0).is_ok_and(|pm| pm.active().is_some())
    });
    let rec0 = rt0
        .members(0)
        .unwrap()
        .active()
        .unwrap()
        .info
        .record
        .clone();
    let joined1 = rt1.join(0, rec0, LearnerMove::default()).unwrap();
    let m1 = peer_member(1, joined1.stint, addr1);
    let accepted = {
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(
                Instant::now() < deadline,
                "change(Add) on sole member timed out"
            );
            match rt0.change(0, MemberChange::Add(m1.clone()), DEFAULT_CHANGE_HOLD) {
                Ok(accepted) => break accepted,
                Err(MembershipError::Change {
                    error:
                        ChangeError::NotPrimary { .. }
                        | ChangeError::AnotherInProgress
                        | ChangeError::EntryOpen
                        | ChangeError::HandedOut,
                    ..
                })
                | Err(MembershipError::Busy(_)) => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(err) => panic!("change(Add) on sole member must accept: {err}"),
            }
        }
    };
    assert!(matches!(
        accepted,
        ChangeAccepted::UnderWay | ChangeAccepted::Done
    ));

    let add_deadline = Instant::now() + PATIENCE;
    loop {
        assert!(
            Instant::now() < add_deadline,
            "Add of second member to sole blob member timed out: {:?}",
            rt0.members(0)
        );
        if let Ok(pm0) = rt0.members(0)
            && let Some(a0) = pm0.active()
            && a0.info.record.epoch >= 1
            && a0.info.record.members.len() == 2
            && rt1.health().blobs_whole
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let loaded = answered(rt1.handle().load_blob(bref)).expect("node 1 must hold synced blob");
    assert_eq!(loaded, payload);

    rt1.shutdown();
    rt0.shutdown();
}

#[test]
fn join_and_new_group_sync_stops_recover_on_fleet_node_restart() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use zr_io::{Dir, DirLock, File, IoBuf, Pending, Ready, SimClock, SimDisk};

    struct SyncStopControl {
        disk: SimDisk,
        armed: AtomicBool,
        stopped: AtomicBool,
        syncs: AtomicUsize,
        limit: AtomicUsize,
    }

    impl SyncStopControl {
        fn new(disk: SimDisk) -> Self {
            Self {
                disk,
                armed: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                syncs: AtomicUsize::new(0),
                limit: AtomicUsize::new(0),
            }
        }

        fn arm(&self, limit: usize) {
            self.syncs.store(0, Ordering::SeqCst);
            self.limit.store(limit, Ordering::SeqCst);
            self.stopped.store(false, Ordering::SeqCst);
            self.armed.store(true, Ordering::SeqCst);
        }

        fn disarm(&self) {
            self.armed.store(false, Ordering::SeqCst);
            self.stopped.store(false, Ordering::SeqCst);
        }

        fn check_open(&self) -> io::Result<()> {
            if self.stopped.load(Ordering::SeqCst) {
                return Err(io::Error::other("simulated stop after sync"));
            }
            Ok(())
        }

        fn before_sync(&self) -> io::Result<()> {
            self.check_open()?;
            if self.armed.load(Ordering::SeqCst) && self.limit.load(Ordering::SeqCst) == 0 {
                self.stopped.store(true, Ordering::SeqCst);
                self.disk.crash();
                return Err(io::Error::other("simulated crash before first sync"));
            }
            Ok(())
        }

        fn after_sync(&self) -> io::Result<()> {
            if !self.armed.load(Ordering::SeqCst) {
                return Ok(());
            }
            let done = self.syncs.fetch_add(1, Ordering::SeqCst) + 1;
            let limit = self.limit.load(Ordering::SeqCst);
            if done >= limit {
                self.stopped.store(true, Ordering::SeqCst);
                self.disk.crash();
                return Err(io::Error::other(format!(
                    "simulated crash after sync {done}"
                )));
            }
            Ok(())
        }
    }

    struct SyncStopDir {
        inner: Arc<dyn Dir>,
        ctl: Arc<SyncStopControl>,
    }

    struct SyncStopFile {
        inner: Box<dyn File>,
        ctl: Arc<SyncStopControl>,
    }

    impl File for SyncStopFile {
        fn len(&self) -> io::Result<u64> {
            self.ctl.check_open()?;
            self.inner.len()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.ctl.check_open()?;
            self.inner.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.ctl.check_open()?;
            self.inner.write_at(offset, data)
        }

        fn sync(&mut self) -> io::Result<()> {
            self.ctl.before_sync()?;
            self.inner.sync()?;
            self.ctl.after_sync()
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.ctl.check_open()?;
            self.inner.set_len(len)
        }

        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
            self.ctl.before_sync()?;
            self.inner.begin_write_sync(offset, buf)
        }

        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            let (buf, res) = self.inner.poll_write_sync()?;
            let out = match res {
                Ok(()) => self.ctl.after_sync(),
                Err(e) => Err(e),
            };
            Some((buf, out))
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    impl Dir for SyncStopDir {
        fn list(&self) -> io::Result<Vec<String>> {
            self.ctl.check_open()?;
            self.inner.list()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.ctl.check_open()?;
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.ctl.check_open()?;
            Ok(Box::new(SyncStopFile {
                inner: self.inner.open(name)?,
                ctl: self.ctl.clone(),
            }))
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.ctl.check_open()?;
            Ok(Box::new(SyncStopFile {
                inner: self.inner.create(name)?,
                ctl: self.ctl.clone(),
            }))
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.ctl.check_open()?;
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.ctl.check_open()?;
            self.inner.rename(from, to)
        }

        fn sync(&self) -> io::Result<()> {
            self.ctl.before_sync()?;
            self.inner.sync()?;
            self.ctl.after_sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            self.ctl.check_open()?;
            Ok(Arc::new(SyncStopDir {
                inner: self.inner.subdir(name)?,
                ctl: self.ctl.clone(),
            }))
        }

        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            self.ctl.check_open()?;
            Ok(self.inner.open_subdir(name)?.map(|inner| {
                Arc::new(SyncStopDir {
                    inner,
                    ctl: self.ctl.clone(),
                }) as Arc<dyn Dir>
            }))
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
            if let Err(e) = self.ctl.before_sync() {
                return Box::new(Ready(Some(Err(e))));
            }
            let mut p = self.inner.begin_prepare(name, len);
            let res = loop {
                if let Some(r) = p.poll() {
                    break r;
                }
                p.wait(Duration::from_millis(1));
            };
            Box::new(Ready(Some(res.and_then(|()| self.ctl.after_sync()))))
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

    let cluster_id = 20801;
    let other_addr: SocketAddr = "127.0.0.1:29999".parse().unwrap();
    let incoming = zr_cluster::GroupRecord::formation(
        Members::from_vec(vec![peer_member(0, 0, other_addr)]).unwrap(),
    );
    let move_for = LearnerMove {
        replace: Some((0, 0)),
    };

    // 1. Run `join` on a `GroupConfig::node` runtime over a `Dir` that stops
    //    after each sync in turn (`limit = 0, 1, 2, ...`).
    for (join_stops, limit) in (0..64usize).enumerate() {
        let clock = SimClock::new(1_000_000_000);
        let disk = SimDisk::new(208 + limit as u64, clock);
        let ctl = Arc::new(SyncStopControl::new(disk.clone()));
        let wrapped: Arc<dyn Dir> = Arc::new(SyncStopDir {
            inner: disk.dir("node1"),
            ctl: ctl.clone(),
        });

        let l1 = bind_ephemeral();
        let addr1 = l1.local_addr().unwrap();
        let links1 = Arc::new(TcpLinks::listen(1, l1, LinkConfig::default()).unwrap());
        let mut cfg1 = GroupConfig::node(cluster_id, 1, SEED).with_peer_address(addr1.to_string());
        cfg1.tune = quick;
        let rt1 = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(wrapped).segment_size(64 << 10))
            .group(cfg1, links1)
            .start()
            .expect("empty fleet node must start");

        ctl.arm(limit);
        let res = rt1.join(0, incoming.clone(), move_for);
        ctl.disarm();
        rt1.shutdown();

        if res.is_ok() {
            assert!(
                join_stops >= 5,
                "expected multiple sync stops before join completed, got {join_stops}"
            );
            break;
        }

        // Start a brand-new `GroupConfig::node` runtime on the exact same directories.
        let l2 = bind_ephemeral();
        let addr2 = l2.local_addr().unwrap();
        let links2 = Arc::new(TcpLinks::listen(1, l2, LinkConfig::default()).unwrap());
        let mut cfg2 = GroupConfig::node(cluster_id, 1, SEED).with_peer_address(addr2.to_string());
        cfg2.tune = quick;
        let rt2 = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("node1")).segment_size(64 << 10))
            .group(cfg2, links2)
            .start()
            .unwrap_or_else(|e| {
                panic!("fleet node restart after join sync stop {limit} failed: {e}")
            });

        let state = rt2.members(0).expect("members(0)").state;
        match &state {
            PartitionSlotState::Empty => {}
            PartitionSlotState::Active(active) => {
                assert_eq!(
                    active.info.role,
                    MemberRole::Learner,
                    "join sync stop {limit}: active slot must be a learner, got {active:?}"
                );
            }
            other => panic!("join sync stop {limit}: unexpected slot state {other:?}"),
        }

        let repeated = rt2
            .join(0, incoming.clone(), move_for)
            .unwrap_or_else(|e| panic!("repeated join after sync stop {limit} failed: {e}"));
        assert_eq!(repeated.move_for, move_for);
        match rt2
            .members(0)
            .expect("members(0) after repeated join")
            .state
        {
            PartitionSlotState::Active(active) => {
                assert_eq!(active.info.role, MemberRole::Learner);
            }
            other => panic!("expected learner after repeated join at {limit}, got {other:?}"),
        }
        rt2.shutdown();
    }

    // 2. Run `new_group` on a `GroupConfig::node` runtime over a `Dir` that
    //    stops after each sync in turn (`limit = 0, 1, 2, ...`).
    for (ng_stops, limit) in (0..64usize).enumerate() {
        let clock = SimClock::new(1_000_000_000);
        let disk = SimDisk::new(1208 + limit as u64, clock);
        let ctl = Arc::new(SyncStopControl::new(disk.clone()));
        let wrapped: Arc<dyn Dir> = Arc::new(SyncStopDir {
            inner: disk.dir("node1"),
            ctl: ctl.clone(),
        });

        let l1 = bind_ephemeral();
        let addr1 = l1.local_addr().unwrap();
        let links1 = Arc::new(TcpLinks::listen(1, l1, LinkConfig::default()).unwrap());
        let mut cfg1 = GroupConfig::node(cluster_id, 1, SEED).with_peer_address(addr1.to_string());
        cfg1.tune = quick;
        let rt1 = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(wrapped).segment_size(64 << 10))
            .group(cfg1, links1)
            .start()
            .expect("empty fleet node must start");

        let members1 = Members::from_vec(vec![peer_member(1, 0, addr1)]).unwrap();
        ctl.arm(limit);
        let res = rt1.new_group(0, members1.clone());
        ctl.disarm();
        rt1.shutdown();

        if res.is_ok() {
            assert!(
                ng_stops >= 4,
                "expected multiple sync stops before new_group completed, got {ng_stops}"
            );
            break;
        }

        let l2 = rebind(addr1);
        let links2 = Arc::new(TcpLinks::listen(1, l2, LinkConfig::default()).unwrap());
        let mut cfg2 = GroupConfig::node(cluster_id, 1, SEED).with_peer_address(addr1.to_string());
        cfg2.tune = quick;
        let rt2 = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("node1")).segment_size(64 << 10))
            .group(cfg2, links2)
            .start()
            .unwrap_or_else(|e| {
                panic!("fleet node restart after new_group sync stop {limit} failed: {e}")
            });

        let state = rt2.members(0).expect("members(0)").state;
        match state {
            PartitionSlotState::Empty => {
                // Half-format was cleared back to empty: a join on this slot must succeed!
                let joined = rt2.join(0, incoming.clone(), move_for).unwrap_or_else(|e| {
                    panic!("join after new_group half-format stop {limit} failed: {e}")
                });
                assert!(!joined.already_learner);
            }
            PartitionSlotState::Active(active) => {
                assert_eq!(active.info.role, MemberRole::Member);
                let repeated = rt2.new_group(0, members1).unwrap_or_else(|e| {
                    panic!("repeated new_group after sync stop {limit} failed: {e}")
                });
                assert!(repeated.already_formed);
            }
            other => panic!("new_group sync stop {limit}: unexpected slot state {other:?}"),
        }
        rt2.shutdown();
    }
}

#[test]
fn damaged_superblock_on_one_partition_lets_other_partitions_start_on_fleet_node() {
    let cluster_id = 20802;
    let root = TempDir::new("damaged-sb-fleet-208");
    let data = root.sub("node0");

    let l0 = bind_ephemeral();
    let addr0 = l0.local_addr().unwrap();
    let links0 = Arc::new(TcpLinks::listen(0, l0, LinkConfig::default()).unwrap());
    let mut cfg0 = GroupConfig::node(cluster_id, 0, SEED).with_peer_address(addr0.to_string());
    cfg0.tune = quick;
    let rt0 = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::open(&data).unwrap())
        .group(cfg0, links0)
        .start()
        .unwrap();

    let members0 = Members::from_vec(vec![peer_member(0, 0, addr0)]).unwrap();
    rt0.new_group(0, members0.clone()).unwrap();
    rt0.new_group(1, members0).unwrap();

    let key_p0 = (0..10_000u32)
        .map(|i| format!("acct-{i}"))
        .find(|k| rt0.handle().partition_of(k.as_bytes()) == 0)
        .unwrap();
    let key_p1 = (0..10_000u32)
        .map(|i| format!("acct-{i}"))
        .find(|k| rt0.handle().partition_of(k.as_bytes()) == 1)
        .unwrap();

    let nodes = [Some(rt0)];
    assert_eq!(deposit(&nodes, &key_p0, 1, 40), 40);
    assert_eq!(deposit(&nodes, &key_p1, 2, 75), 75);
    let [Some(rt0)] = nodes else { unreachable!() };
    rt0.shutdown();

    // Corrupt both superblock copies of partition 0 while leaving partition 1 intact.
    let rep0 = data.join("p0000").join("replica").join("meta");
    for name in ["superblock", "superblock.1"] {
        let path = rep0.join(name);
        let mut bytes = std::fs::read(&path).expect("superblock copy must exist");
        bytes[24] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
    }

    // Restart with `GroupConfig::node`: partition 1 must start and serve while
    // partition 0 is isolated as stopped (and its damaged copies are not
    // silently remade at generation 0).
    let l1 = rebind(addr0);
    let links1 = Arc::new(TcpLinks::listen(0, l1, LinkConfig::default()).unwrap());
    let mut cfg1 = GroupConfig::node(cluster_id, 0, SEED).with_peer_address(addr0.to_string());
    cfg1.tune = quick;
    let rt1 = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::open(&data).unwrap())
        .group(cfg1, links1)
        .start()
        .expect(
            "fleet node must start surviving partitions when one partition has damaged superblocks",
        );

    assert!(
        rt1.health().stopped.iter().any(|(p, _)| *p == 0),
        "damaged partition 0 must appear in health().stopped: {:?}",
        rt1.health().stopped
    );
    match answered(rt1.handle().query(key_p0.as_str(), Query::Balance)) {
        Outcome::Refused(r) => assert_eq!(r.code, RefusalCode::Stopped),
        other => panic!("expected Stopped refusal on damaged partition 0, got {other:?}"),
    }

    let nodes1 = [Some(rt1)];
    assert_eq!(balance(&nodes1, &key_p1), 75);
    assert_eq!(deposit(&nodes1, &key_p1, 3, 25), 100);
    let [Some(rt1)] = nodes1 else { unreachable!() };
    rt1.shutdown();

    // Also remove both superblock files of partition 0 while keeping its log
    // files ("holds data without a superblock"): partition 1 must still start.
    for name in ["superblock", "superblock.1"] {
        std::fs::remove_file(rep0.join(name)).unwrap();
    }
    let l2 = rebind(addr0);
    let links2 = Arc::new(TcpLinks::listen(0, l2, LinkConfig::default()).unwrap());
    let mut cfg2 = GroupConfig::node(cluster_id, 0, SEED).with_peer_address(addr0.to_string());
    cfg2.tune = quick;
    let rt2 = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::open(&data).unwrap())
        .group(cfg2, links2)
        .start()
        .expect("fleet node must start surviving partitions when one partition lacks a superblock");
    assert!(
        rt2.health().stopped.iter().any(|(p, _)| *p == 0),
        "superblock-less partition 0 with log files must appear in health().stopped: {:?}",
        rt2.health().stopped
    );
    let nodes2 = [Some(rt2)];
    assert_eq!(balance(&nodes2, &key_p1), 100);
    let [Some(rt2)] = nodes2 else { unreachable!() };
    rt2.shutdown();
}

#[test]
fn concurrent_joins_to_one_node_enforce_max_moves_and_allow_idempotent_rejoin() {
    use std::sync::Barrier;

    let cluster_id = 21201;
    let root = TempDir::new("max-moves-212");
    let data = root.sub("target");

    let l = bind_ephemeral();
    let addr = l.local_addr().unwrap();
    let links = Arc::new(TcpLinks::listen(3, l, LinkConfig::default()).unwrap());
    let mut cfg = GroupConfig::node(cluster_id, 3, SEED).with_peer_address(addr.to_string());
    cfg.tune = quick;
    let rt = Arc::new(
        Runtime::builder(Ledger)
            .partitions(4)
            .storage(DirStorage::open(&data).unwrap())
            .group(cfg, links)
            .start()
            .unwrap(),
    );

    let other_addr: SocketAddr = "127.0.0.1:29998".parse().unwrap();
    let incoming = zr_cluster::GroupRecord::formation(
        Members::from_vec(vec![peer_member(0, 0, other_addr)]).unwrap(),
    );
    let move_for = LearnerMove {
        replace: Some((0, 0)),
    };

    // Default `max_moves` is 2: send 3 concurrent joins for partitions 0, 1, 2.
    let barrier = Arc::new(Barrier::new(3));
    let mut handles = Vec::new();
    for partition in 0..3u32 {
        let rt2 = rt.clone();
        let bar2 = barrier.clone();
        let rec = incoming.clone();
        handles.push(std::thread::spawn(move || {
            bar2.wait();
            (partition, rt2.join(partition, rec, move_for))
        }));
    }
    let results: Vec<(u32, Result<_, MembershipError>)> =
        handles.into_iter().map(|h| h.join().unwrap()).collect();

    let ok_partitions: Vec<u32> = results
        .iter()
        .filter_map(|(p, r)| r.as_ref().ok().map(|_| *p))
        .collect();
    let overloaded: Vec<u32> = results
        .iter()
        .filter_map(|(p, r)| match r {
            Err(MembershipError::Overloaded(msg)) => {
                assert_eq!(r.as_ref().unwrap_err().reason_code(), "overloaded");
                assert!(msg.contains("max_moves = 2"), "unexpected detail: {msg}");
                Some(*p)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        ok_partitions.len(),
        2,
        "default max_moves = 2 must admit exactly 2 concurrent joins, got results: {results:?}"
    );
    assert_eq!(
        overloaded.len(),
        1,
        "third concurrent join must fail with MembershipError::Overloaded: {results:?}"
    );

    // Idempotent re-join for one of the already-admitted partitions must still
    // succeed while the node is at `max_moves = 2`, whereas a fresh join on
    // partition 3 must be refused with `Overloaded`.
    let rejoin = rt
        .join(ok_partitions[0], incoming.clone(), move_for)
        .expect("idempotent rejoin of held learner must succeed at max_moves");
    assert!(rejoin.already_learner);
    assert!(matches!(
        rt.join(3, incoming.clone(), move_for),
        Err(MembershipError::Overloaded(_))
    ));

    if let Ok(rt) = Arc::try_unwrap(rt) {
        rt.shutdown();
    } else {
        panic!("worker threads still hold Runtime Arc");
    }

    // Also verify custom `with_max_moves(1)` with 2 concurrent joins.
    let data1 = root.sub("target_cap1");
    let l1 = bind_ephemeral();
    let addr1 = l1.local_addr().unwrap();
    let links1 = Arc::new(TcpLinks::listen(4, l1, LinkConfig::default()).unwrap());
    let mut cfg1 = GroupConfig::node(cluster_id, 4, SEED)
        .with_peer_address(addr1.to_string())
        .with_max_moves(1);
    cfg1.tune = quick;
    let rt1 = Arc::new(
        Runtime::builder(Ledger)
            .partitions(2)
            .storage(DirStorage::open(&data1).unwrap())
            .group(cfg1, links1)
            .start()
            .unwrap(),
    );
    let barrier1 = Arc::new(Barrier::new(2));
    let mut handles1 = Vec::new();
    for partition in 0..2u32 {
        let rt_c = rt1.clone();
        let bar_c = barrier1.clone();
        let rec = incoming.clone();
        handles1.push(std::thread::spawn(move || {
            bar_c.wait();
            rt_c.join(partition, rec, move_for)
        }));
    }
    let res1: Vec<Result<_, MembershipError>> =
        handles1.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(res1.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        res1.iter()
            .filter(|r| matches!(r, Err(MembershipError::Overloaded(_))))
            .count(),
        1
    );
    if let Ok(rt1) = Arc::try_unwrap(rt1) {
        rt1.shutdown();
    } else {
        panic!("worker threads still hold Runtime Arc");
    }
}

#[test]
fn shorthand_formed_three_node_group_refuses_member_change_naming_cause_and_remedy() {
    let root = TempDir::new("shorthand-refuses-change");
    let cluster_id = 0x5100_0252;
    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();

    let mut nodes: Vec<Option<Runtime<Ledger>>> = Vec::new();
    for (me, listener) in listeners.into_iter().enumerate() {
        let dir = root.sub(&format!("n{me}"));
        let links = Arc::new(
            TcpLinks::new(me as u16, listener, addrs.clone(), LinkConfig::default()).unwrap(),
        );
        let mut cfg = GroupConfig::new(cluster_id, me as u16, 3, SEED);
        cfg.new_group = true;
        cfg.tune = quick;
        let rt = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::open(&dir).unwrap())
            .group(cfg, links)
            .start()
            .unwrap();
        nodes.push(Some(rt));
    }

    let (_, primary) = find_primary(&nodes);
    let replacement = peer_member(3, 1, "127.0.0.1:19999".parse().unwrap());
    let err = primary
        .change(
            0,
            MemberChange::Replace {
                old_node: 2,
                old_stint: 0,
                new: replacement,
            },
            DEFAULT_CHANGE_HOLD,
        )
        .expect_err("shorthand-formed group must refuse member replacement");
    let text = err.to_string();
    assert!(
        text.contains("address-less shorthand"),
        "expected shorthand cause in refusal, got: {text}"
    );
    assert!(
        text.contains("with_formation_members"),
        "expected remedy in refusal, got: {text}"
    );

    for slot in &mut nodes {
        if let Some(rt) = slot.take() {
            rt.shutdown();
        }
    }
}

#[test]
fn forget_requires_durable_next_epoch_quorum_unless_forced() {
    use zr_cluster::Role;

    let root = TempDir::new("forget-quorum-234");
    let cluster_id = 0x5100_0234;
    let dirs: Vec<PathBuf> = (0..5).map(|i| root.sub(&format!("n{i}"))).collect();
    let listeners: Vec<TcpListener> = (0..3).map(|_| bind_ephemeral()).collect();
    let mut addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let formation: Vec<Member> = (0..3u16)
        .map(|i| peer_member(i, 0, addrs[usize::from(i)]))
        .collect();

    let start_member =
        |me: u16, addr: SocketAddr, listener: TcpListener, new_group: bool| -> Runtime<Ledger> {
            let links = Arc::new(TcpLinks::listen(me, listener, LinkConfig::default()).unwrap());
            let mut cfg = if new_group {
                let mut c = GroupConfig::new(cluster_id, me, 3, SEED)
                    .with_formation_members(formation.clone())
                    .with_peer_address(addr.to_string());
                c.new_group = true;
                c
            } else {
                GroupConfig::node(cluster_id, me, SEED).with_peer_address(addr.to_string())
            };
            cfg.tune = quick;
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::open(&dirs[usize::from(me)]).unwrap())
                .group(cfg, links)
                .start()
                .unwrap()
        };

    let mut nodes: Vec<Option<Runtime<Ledger>>> = listeners
        .into_iter()
        .enumerate()
        .map(|(me, l)| Some(start_member(me as u16, addrs[me], l, true)))
        .collect();

    let (primary_idx, primary) = find_primary(&nodes);
    assert!(matches!(
        primary
            .handle()
            .command("acct", Command::Deposit(42))
            .wait(),
        Outcome::Accepted { .. }
    ));
    let retire_idx = (0..3).find(|&i| i != primary_idx).unwrap();
    let keep_idx = (0..3)
        .find(|&i| i != primary_idx && i != retire_idx)
        .unwrap();

    // Join node 3 and replace `retire_idx` with node 3.
    let l3 = bind_ephemeral();
    let addr3 = l3.local_addr().unwrap();
    addrs.push(addr3);
    let rt3 = start_member(3, addr3, l3, false);
    let rec0 = nodes[primary_idx]
        .as_ref()
        .unwrap()
        .members(0)
        .unwrap()
        .active()
        .unwrap()
        .info
        .record
        .clone();
    let j3 = rt3
        .join(
            0,
            rec0,
            LearnerMove {
                replace: Some((retire_idx as u16, 0)),
            },
        )
        .unwrap();
    nodes.push(Some(rt3));

    let m3 = peer_member(3, j3.stint, addr3);
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "replace timed out");
        let Some(p_rt) = nodes.iter().flatten().find(|rt| {
            rt.members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.consensus_role == Role::Primary)
        }) else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        match p_rt.change(
            0,
            MemberChange::Replace {
                old_node: retire_idx as u16,
                old_stint: 0,
                new: m3.clone(),
            },
            DEFAULT_CHANGE_HOLD,
        ) {
            Ok(_) => break,
            Err(_) => std::thread::sleep(Duration::from_millis(15)),
        }
    }

    wait_for("epoch 1 durable and source retired", || {
        let active_ok = [primary_idx, keep_idx, 3].iter().all(|&i| {
            nodes[i]
                .as_ref()
                .unwrap()
                .members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| {
                    a.info.role == MemberRole::Member
                        && a.info.record.epoch >= 1
                        && a.durable_epoch.is_some_and(|d| d >= 1)
                })
        });
        let retired_ok = matches!(
            nodes[retire_idx].as_ref().unwrap().members(0),
            Ok(pm) if matches!(pm.state, PartitionSlotState::Retired { durable_epoch, .. } if durable_epoch >= 1)
        );
        active_ok && retired_ok
    });

    // Shut down all epoch-1 voting members so quorum is unreachable:
    // `forget(0)` MUST refuse with Busy and preserve log/snapshot files.
    for i in [primary_idx, keep_idx, 3] {
        nodes[i].take().unwrap().shutdown();
    }
    let retired_batches = dirs[retire_idx].join("p0000/replica/batches");
    assert!(
        std::fs::read_dir(&retired_batches)
            .unwrap()
            .next()
            .is_some(),
        "expected batch files before forget"
    );
    let err = nodes[retire_idx]
        .as_ref()
        .unwrap()
        .forget(0)
        .expect_err("forget must refuse while next-epoch quorum is unreachable");
    assert!(matches!(err, MembershipError::Busy(_)), "{err:?}");
    assert!(
        std::fs::read_dir(&retired_batches)
            .unwrap()
            .next()
            .is_some(),
        "refused forget must preserve log files on disk"
    );

    // Bring epoch-1 quorum back up: `forget(0)` now confirms durable epoch >= 1 and succeeds.
    for i in [primary_idx, keep_idx, 3] {
        nodes[i] = Some(start_member(i as u16, addrs[i], rebind(addrs[i]), false));
    }
    wait_for("epoch 1 quorum back online", || {
        [primary_idx, keep_idx, 3].iter().all(|&i| {
            nodes[i]
                .as_ref()
                .unwrap()
                .members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.durable_epoch.is_some_and(|d| d >= 1))
        })
    });
    let res = nodes[retire_idx]
        .as_ref()
        .unwrap()
        .forget(0)
        .expect("forget must succeed once next-epoch quorum confirms durable epoch");
    assert!(res.deleted_data);
    assert!(res.kept_tombstone);
    assert_eq!(res.epoch, Some(1));

    // Retire a second member (`keep_idx` replaced by node 4), shut down quorum,
    // and verify `forget_forced(0)` deletes data even without quorum.
    let l4 = bind_ephemeral();
    let addr4 = l4.local_addr().unwrap();
    addrs.push(addr4);
    let rt4 = start_member(4, addr4, l4, false);
    let rec1 = nodes[primary_idx]
        .as_ref()
        .unwrap()
        .members(0)
        .unwrap()
        .active()
        .unwrap()
        .info
        .record
        .clone();
    let j4 = rt4
        .join(
            0,
            rec1,
            LearnerMove {
                replace: Some((keep_idx as u16, 0)),
            },
        )
        .unwrap();
    nodes.push(Some(rt4));
    let m4 = peer_member(4, j4.stint, addr4);
    let deadline = Instant::now() + PATIENCE;
    loop {
        assert!(Instant::now() < deadline, "second replace timed out");
        let Some(p_rt) = nodes.iter().flatten().find(|rt| {
            rt.members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.consensus_role == Role::Primary)
        }) else {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        };
        match p_rt.change(
            0,
            MemberChange::Replace {
                old_node: keep_idx as u16,
                old_stint: 0,
                new: m4.clone(),
            },
            DEFAULT_CHANGE_HOLD,
        ) {
            Ok(_) => break,
            Err(_) => std::thread::sleep(Duration::from_millis(15)),
        }
    }
    wait_for("second source retired at epoch 2", || {
        matches!(
            nodes[keep_idx].as_ref().unwrap().members(0),
            Ok(pm) if matches!(pm.state, PartitionSlotState::Retired { durable_epoch, .. } if durable_epoch >= 2)
        )
    });
    for i in [primary_idx, 3, 4] {
        nodes[i].take().unwrap().shutdown();
    }
    let forced = nodes[keep_idx]
        .as_ref()
        .unwrap()
        .forget_forced(0)
        .expect("forget_forced must succeed without quorum");
    assert!(forced.deleted_data);
    assert!(forced.kept_tombstone);
    assert_eq!(forced.epoch, Some(2));

    for slot in &mut nodes {
        if let Some(rt) = slot.take() {
            rt.shutdown();
        }
    }
}

#[test]
fn forget_replica_is_crash_safe_across_sync_and_remove_faults() {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use zr_io::{Dir, DirLock, File, IoBuf, Pending, Ready, SimClock, SimDisk};

    struct ForgetCtl {
        disk: SimDisk,
        armed: AtomicBool,
        stopped: AtomicBool,
        syncs: AtomicUsize,
        limit: AtomicUsize,
        fail_meta_remove: AtomicBool,
    }

    impl ForgetCtl {
        fn new(disk: SimDisk) -> Self {
            Self {
                disk,
                armed: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                syncs: AtomicUsize::new(0),
                limit: AtomicUsize::new(0),
                fail_meta_remove: AtomicBool::new(false),
            }
        }
        fn arm(&self, limit: usize) {
            self.syncs.store(0, Ordering::SeqCst);
            self.limit.store(limit, Ordering::SeqCst);
            self.stopped.store(false, Ordering::SeqCst);
            self.armed.store(true, Ordering::SeqCst);
        }
        fn disarm(&self) {
            self.armed.store(false, Ordering::SeqCst);
            self.stopped.store(false, Ordering::SeqCst);
            self.fail_meta_remove.store(false, Ordering::SeqCst);
        }
        fn check_open(&self) -> io::Result<()> {
            if self.stopped.load(Ordering::SeqCst) {
                return Err(io::Error::other("simulated forget stop"));
            }
            Ok(())
        }
        fn before_sync(&self) -> io::Result<()> {
            self.check_open()?;
            if self.armed.load(Ordering::SeqCst) && self.limit.load(Ordering::SeqCst) == 0 {
                self.stopped.store(true, Ordering::SeqCst);
                self.disk.crash();
                return Err(io::Error::other("simulated crash before sync"));
            }
            Ok(())
        }
        fn after_sync(&self) -> io::Result<()> {
            if !self.armed.load(Ordering::SeqCst) {
                return Ok(());
            }
            let done = self.syncs.fetch_add(1, Ordering::SeqCst) + 1;
            if done >= self.limit.load(Ordering::SeqCst) {
                self.stopped.store(true, Ordering::SeqCst);
                self.disk.crash();
                return Err(io::Error::other(format!(
                    "simulated crash after sync {done}"
                )));
            }
            Ok(())
        }
    }

    struct ForgetFile {
        inner: Box<dyn File>,
        ctl: Arc<ForgetCtl>,
    }
    impl File for ForgetFile {
        fn len(&self) -> io::Result<u64> {
            self.ctl.check_open()?;
            self.inner.len()
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.ctl.check_open()?;
            self.inner.read_at(offset, buf)
        }
        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.ctl.check_open()?;
            self.inner.write_at(offset, data)
        }
        fn sync(&mut self) -> io::Result<()> {
            self.ctl.before_sync()?;
            self.inner.sync()?;
            self.ctl.after_sync()
        }
        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.ctl.check_open()?;
            self.inner.set_len(len)
        }
        fn begin_write_sync(&mut self, offset: u64, buf: IoBuf) -> io::Result<()> {
            self.ctl.before_sync()?;
            self.inner.begin_write_sync(offset, buf)
        }
        fn poll_write_sync(&mut self) -> Option<(IoBuf, io::Result<()>)> {
            let (buf, res) = self.inner.poll_write_sync()?;
            let out = match res {
                Ok(()) => self.ctl.after_sync(),
                Err(e) => Err(e),
            };
            Some((buf, out))
        }
        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }
    }

    struct ForgetDir {
        inner: Arc<dyn Dir>,
        ctl: Arc<ForgetCtl>,
        in_meta: bool,
    }
    impl Dir for ForgetDir {
        fn list(&self) -> io::Result<Vec<String>> {
            self.ctl.check_open()?;
            self.inner.list()
        }
        fn exists(&self, name: &str) -> io::Result<bool> {
            self.ctl.check_open()?;
            self.inner.exists(name)
        }
        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.ctl.check_open()?;
            Ok(Box::new(ForgetFile {
                inner: self.inner.open(name)?,
                ctl: self.ctl.clone(),
            }))
        }
        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.ctl.check_open()?;
            Ok(Box::new(ForgetFile {
                inner: self.inner.create(name)?,
                ctl: self.ctl.clone(),
            }))
        }
        fn remove(&self, name: &str) -> io::Result<()> {
            self.ctl.check_open()?;
            if self.in_meta && self.ctl.fail_meta_remove.load(Ordering::SeqCst) {
                return Err(io::Error::other("injected meta remove failure"));
            }
            self.inner.remove(name)
        }
        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.ctl.check_open()?;
            self.inner.rename(from, to)
        }
        fn sync(&self) -> io::Result<()> {
            self.ctl.before_sync()?;
            self.inner.sync()?;
            self.ctl.after_sync()
        }
        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            self.ctl.check_open()?;
            Ok(Arc::new(ForgetDir {
                inner: self.inner.subdir(name)?,
                ctl: self.ctl.clone(),
                in_meta: name == "meta",
            }))
        }
        fn open_subdir(&self, name: &str) -> io::Result<Option<Arc<dyn Dir>>> {
            self.ctl.check_open()?;
            Ok(self.inner.open_subdir(name)?.map(|inner| {
                Arc::new(ForgetDir {
                    inner,
                    ctl: self.ctl.clone(),
                    in_meta: name == "meta",
                }) as Arc<dyn Dir>
            }))
        }
        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
            Box::new(Ready(Some(
                self.inner
                    .begin_prepare(name, len)
                    .poll()
                    .unwrap_or_else(|| Err(io::Error::other("unexpected pending"))),
            )))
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

    let setup_retired = |seed: u64, cluster_id: u64| {
        use zr_cluster::Role;

        let clock = SimClock::new(1_000_000_000);
        let disks: Vec<SimDisk> = (0..4)
            .map(|i| SimDisk::new(seed + i * 100, clock.clone()))
            .collect();
        for d in &disks {
            d.set_faults(zr_io::Faults {
                latency: (0, 0),
                ..zr_io::Faults::default()
            });
        }
        let ctl = Arc::new(ForgetCtl::new(disks[0].clone()));
        let listeners: Vec<TcpListener> = (0..4).map(|_| bind_ephemeral()).collect();
        let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
        let mut nodes: Vec<Option<Runtime<Ledger>>> = Vec::new();
        for i in 0..3usize {
            let links = Arc::new(
                TcpLinks::listen(
                    i as u16,
                    listeners[i].try_clone().unwrap(),
                    LinkConfig::default(),
                )
                .unwrap(),
            );
            let mut cfg = GroupConfig::node(cluster_id, i as u16, SEED)
                .with_peer_address(addrs[i].to_string());
            cfg.tune = quick;
            let root: Arc<dyn Dir> = if i == 0 {
                Arc::new(ForgetDir {
                    inner: disks[0].dir("node0"),
                    ctl: ctl.clone(),
                    in_meta: false,
                })
            } else {
                disks[i].dir("node")
            };
            let rt = Runtime::builder(Ledger)
                .partitions(1)
                .configure(|rc| {
                    rc.snapshot_every = 2;
                })
                .storage(DirStorage::new(root))
                .group(cfg, links)
                .start()
                .unwrap();
            nodes.push(Some(rt));
        }
        let init_members =
            Members::from_vec((0..3).map(|i| peer_member(i as u16, 0, addrs[i])).collect())
                .unwrap();
        for slot in &nodes {
            slot.as_ref()
                .unwrap()
                .new_group(0, init_members.clone())
                .unwrap();
        }
        for seq in 1..=6u128 {
            let _ = deposit(&nodes, "a", seq, 1);
        }
        let snap_dir = disks[0]
            .dir("node0")
            .subdir("p0000")
            .unwrap()
            .subdir("replica")
            .unwrap()
            .subdir("snap")
            .unwrap();
        wait_for("node 0 snapshot persisted before replace", || {
            !snap_dir.list().unwrap().is_empty()
        });

        // Join node 3 and replace node 0 so node 0 genuinely persists MemberRole::Retired.
        let links3 = Arc::new(
            TcpLinks::listen(3, listeners[3].try_clone().unwrap(), LinkConfig::default()).unwrap(),
        );
        let mut cfg3 =
            GroupConfig::node(cluster_id, 3, SEED).with_peer_address(addrs[3].to_string());
        cfg3.tune = quick;
        let rt3 = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disks[3].dir("node")))
            .group(cfg3, links3)
            .start()
            .unwrap();
        let rec0 = nodes[0]
            .as_ref()
            .unwrap()
            .members(0)
            .unwrap()
            .active()
            .unwrap()
            .info
            .record
            .clone();
        let j3 = rt3
            .join(
                0,
                rec0,
                LearnerMove {
                    replace: Some((0, 0)),
                },
            )
            .unwrap();
        nodes.push(Some(rt3));
        let m3 = peer_member(3, j3.stint, addrs[3]);
        let deadline = Instant::now() + PATIENCE;
        loop {
            assert!(Instant::now() < deadline, "replace node 0 timed out");
            let Some(p_rt) = nodes.iter().flatten().find(|rt| {
                rt.members(0)
                    .ok()
                    .and_then(|pm| pm.active().cloned())
                    .is_some_and(|a| a.consensus_role == Role::Primary)
            }) else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            match p_rt.change(
                0,
                MemberChange::Replace {
                    old_node: 0,
                    old_stint: 0,
                    new: m3.clone(),
                },
                DEFAULT_CHANGE_HOLD,
            ) {
                Ok(_) => break,
                Err(_) => std::thread::sleep(Duration::from_millis(15)),
            }
        }
        wait_for("node 0 retired on disk", || {
            matches!(
                nodes[0].as_ref().unwrap().members(0),
                Ok(pm) if matches!(pm.state, PartitionSlotState::Retired { durable_epoch, .. } if durable_epoch >= 1)
            )
        });
        for node in nodes.iter_mut().take(4).skip(1) {
            node.take().unwrap().shutdown();
        }
        let rt0 = nodes[0].take().unwrap();
        assert!(rt0.replica_retired(0));
        let members_single = Members::from_vec(vec![peer_member(0, 0, addrs[0])]).unwrap();
        (disks[0].clone(), ctl, rt0, addrs[0], members_single)
    };

    let replica_dirs_empty = |disk: &SimDisk| {
        let base = disk
            .dir("node0")
            .subdir("p0000")
            .unwrap()
            .subdir("replica")
            .unwrap();
        ["batches", "snap", "meta"].iter().all(|name| {
            base.open_subdir(name)
                .unwrap()
                .is_none_or(|d| d.list().unwrap().is_empty())
        })
    };

    // Part 1: Crash on sync fault at every step (`limit = 0, 1, 2, ...`).
    for (saw_sync_stop, limit) in (0..16usize).enumerate() {
        let (disk, ctl, mut rt1, addr, members1) =
            setup_retired(45_600 + limit as u64, 45_601 + limit as u64);
        ctl.arm(limit);
        let res = rt1.forget_replica(0);
        if res.is_ok() {
            ctl.disarm();
            assert!(replica_dirs_empty(&disk));
            rt1.shutdown();
            assert!(
                saw_sync_stop >= 3,
                "expected at least 3 sync stops (log, snap, meta), got {saw_sync_stop}"
            );
            break;
        }
        assert!(
            rt1.replica_retired(0),
            "limit {limit}: in-memory retired state must stay intact when clear_dir fails"
        );
        ctl.disarm();
        rt1.shutdown();

        let l2 = rebind(addr);
        let links2 = Arc::new(TcpLinks::listen(0, l2, LinkConfig::default()).unwrap());
        let mut cfg2 =
            GroupConfig::node(45_601 + limit as u64, 0, SEED).with_peer_address(addr.to_string());
        cfg2.tune = quick;
        let mut rt2 = Runtime::builder(Ledger)
            .partitions(1)
            .storage(DirStorage::new(disk.dir("node0")))
            .group(cfg2, links2)
            .start()
            .unwrap_or_else(|e| panic!("restart after forget sync stop {limit} failed: {e}"));
        assert!(
            rt2.health().stopped.is_empty(),
            "limit {limit}: {:?}",
            rt2.health()
        );
        rt2.forget_replica(0)
            .unwrap_or_else(|e| panic!("forget_replica retry after restart {limit} failed: {e}"));
        assert!(replica_dirs_empty(&disk));
        rt2.new_group(0, members1)
            .unwrap_or_else(|e| panic!("new_group after forget {limit} failed: {e}"));
        rt2.shutdown();
    }

    // Part 2: Failing `remove` inside `meta` preserves retired state and allows in-process retry.
    let (disk, ctl, mut rt, _addr, members1) = setup_retired(46_700, 46_702);
    ctl.fail_meta_remove.store(true, Ordering::SeqCst);
    assert!(rt.forget_replica(0).is_err());
    assert!(rt.replica_retired(0));
    ctl.disarm();
    rt.forget_replica(0).unwrap();
    assert!(replica_dirs_empty(&disk));
    rt.new_group(0, members1).unwrap();
    rt.shutdown();
}

#[test]
fn replica_log_dir_sync_retry_surfaces_in_disk_stats_and_health() {
    use zr_io::{Faults, SimClock, SimDisk};

    let disk = SimDisk::new(47_701, SimClock::new(1_000_000_000));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let listener = bind_ephemeral();
    let addr = listener.local_addr().unwrap();
    let links = Arc::new(TcpLinks::listen(0, listener, LinkConfig::default()).unwrap());
    let mut cfg = GroupConfig::new(47_701, 0, 1, SEED).with_peer_address(addr.to_string());
    cfg.new_group = true;
    cfg.tune = quick;
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("node0")))
        .group(cfg, links)
        .start()
        .unwrap();

    // Prime the replica so it is primary, then fail the next log dir sync once.
    let mut slot = [Some(rt)];
    assert_eq!(deposit(&slot, "a", 1, 1), 1);
    disk.fail_next_dir_syncs_in("node0/p0000/replica/batches", 1);
    assert_eq!(deposit(&slot, "a", 2, 1), 2);
    let rt = slot[0].take().unwrap();
    assert!(
        rt.health().stopped.is_empty(),
        "transient dir sync failure must retry: {:?}",
        rt.health()
    );
    let disk_stats = rt.handle().stats_snapshot(0).unwrap().group.unwrap().disk;
    assert_eq!(disk_stats.retried, 1);
    assert_eq!(rt.health().dir_sync_retries, 1);
    rt.shutdown();
}
