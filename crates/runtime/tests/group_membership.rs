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
    ReplicaConfig, Runtime, RuntimeError, TcpLinks,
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

fn find_primary<'a>(nodes: &'a [Option<Runtime<Ledger>>]) -> (usize, &'a Runtime<Ledger>) {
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

    // Starting an empty discover-only node with a registered view is refused.
    let empty_dir = root.sub("n_empty_view");
    let empty_links =
        Arc::new(TcpLinks::listen(4, bind_ephemeral(), LinkConfig::default()).unwrap());
    let mut empty_cfg = GroupConfig::node(cluster_id, 4, SEED)
        .with_peer_address(empty_links.local_addr().to_string());
    empty_cfg.tune = quick;
    let err = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(&empty_dir).unwrap())
        .group(empty_cfg, empty_links)
        .view(|_| {
            Ok((
                Box::new(AccountBalances) as Box<dyn Projection<Ledger>>,
                Box::new(MemViewStore::new()) as Box<dyn ViewStore>,
            ))
        })
        .start();
    assert!(matches!(err, Err(RuntimeError::Config(_))));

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
