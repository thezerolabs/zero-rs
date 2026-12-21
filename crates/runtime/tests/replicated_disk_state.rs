//! End-to-end integration tests for replicated `disk_state` groups with
//! streaming checkpoint catch-up (issue #173).

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_runtime::{
    ActiveMembers, DirStorage, GroupConfig, Inbound, LearnerMove, MembershipError, PeerLinks,
    Runtime, RuntimeConfig, RuntimeError, Storage,
};
use zr_cluster::{
    AddressUse, Body, ChangeError, Config as ReplicaConfig, DEFAULT_CHANGE_HOLD, Member,
    MemberAddress, MemberChange, MemberRole, Message, Role,
};
use zr_core::{App, Lsn, PartitionId, RoutingSeed};
use zr_engine::Outcome;
use zr_io::{Dir, Faults, SimClock, SimDisk};
use zr_state::DiskStoreConfig;
use zr_state::Settings;
use zr_state::checkpoint::parse_seal_file_name;
use zr_state::disk::settings_for_tables;
use zr_state::listing::file_bytes;
use zr_state::merge::DeviceMeasureMode;
use zr_state::run::Reads;
use zr_state::transfer::{
    PROGRESS_FILE_NAME, ReceiverConfig, SenderConfig, TransferPinRegistry, TransferReceiver,
    TransferSender, load_progress,
};
use zr_testkit::shelf::{Answer, Command, Query, Shelf};
use zr_wal::verify_superblock;

const MS: u64 = 1_000_000;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([7; 16]);
const WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const SNAP_EVERY: u64 = 8;
const TABLE_BYTES: u64 = 2 * 1024;
const CACHE_BYTES: u64 = 256 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn quick_disk_replica(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
    // Exceeds (3 + l0_max) * SNAP_EVERY = (3 + 4) * 8 = 56.
    c.max_batches = 128;
    // Use small chunks so multi-run checkpoints span several round-trips.
    c.snapshot_chunk = 1024;
    c.snapshot_window = 4;
}

fn disk_cfg() -> DiskStoreConfig {
    DiskStoreConfig {
        settings: Settings {
            block_size: 4096,
            table_bytes: TABLE_BYTES,
            snapshot_every: SNAP_EVERY,
            tier_ratio: 2,
            piece_bytes: 64 * 1024,
            ..Settings::default()
        },
        stated_device_rate: Some(6_000_000_000),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: Some(CACHE_BYTES),
        cache_account_bytes: CACHE_BYTES,
        cache_shards: 1,
        log_reserve_bytes: 0,
        l0_max: 4,
        l0_hard: 16,
        read_back_through_cache: true,
        ..DiskStoreConfig::default()
    }
}

fn configure_node(cfg: &mut RuntimeConfig) {
    cfg.partitions = 1;
    cfg.snapshot_every = SNAP_EVERY;
    cfg.snapshot_on_shutdown = false;
    cfg.publish_gap = Duration::from_millis(1);
    cfg.publish_floor = Duration::from_millis(1);
    cfg.follower_idle = Duration::from_millis(1);
    cfg.scrub_rate = 0;
    cfg.engine.state_table_bytes = 4 * 1024;
    cfg.engine.pin_bytes = 0;
    cfg.disk_state = Some(disk_cfg());
}

fn fast_sim_disk(seed: u64) -> SimDisk {
    let clock = SimClock::new(seed);
    let disk = SimDisk::new(seed, clock);
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    panic!("timed out waiting for: {what}");
}

enum NodeSlot {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

#[derive(Clone, Debug)]
struct SnapEvent {
    from: u16,
    to: u16,
    snap_lsn: u64,
    offset: u64,
    total_len: u64,
    is_request: bool,
}

struct Net {
    nodes: Mutex<Vec<NodeSlot>>,
    cut: Mutex<Vec<bool>>,
    events: Mutex<Vec<SnapEvent>>,
    install_chunks: AtomicUsize,
    cut_sender_after_chunks: Mutex<Option<(u16, u16, usize)>>,
    sender_was_cut: AtomicBool,
}

impl Net {
    fn new(n: usize) -> Arc<Net> {
        Arc::new(Net {
            nodes: Mutex::new((0..n).map(|_| NodeSlot::Waiting(VecDeque::new())).collect()),
            cut: Mutex::new(vec![false; n]),
            events: Mutex::new(Vec::new()),
            install_chunks: AtomicUsize::new(0),
            cut_sender_after_chunks: Mutex::new(None),
            sender_was_cut: AtomicBool::new(false),
        })
    }

    fn links(self: &Arc<Self>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: self.clone(),
        })
    }

    fn cut(&self, node: usize, cut: bool) {
        lock(&self.cut)[node] = cut;
    }

    fn restart(&self, node: usize) {
        lock(&self.nodes)[node] = NodeSlot::Waiting(VecDeque::new());
    }

    fn arm_cut_sender(&self, from: u16, to: u16, after_chunks: usize) {
        self.sender_was_cut.store(false, Ordering::SeqCst);
        *lock(&self.cut_sender_after_chunks) = Some((from, to, after_chunks));
    }

    fn clear_events(&self) {
        lock(&self.events).clear();
        self.install_chunks.store(0, Ordering::SeqCst);
    }

    fn events(&self) -> Vec<SnapEvent> {
        lock(&self.events).clone()
    }
}

struct NetLinks {
    me: u16,
    net: Arc<Net>,
}

impl PeerLinks for NetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let slot = &mut nodes[usize::from(self.me)];
            let NodeSlot::Waiting(waiting) =
                std::mem::replace(slot, NodeSlot::Running(inbound.clone()))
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
        if let Ok(decoded) = Message::decode_at(version, &message) {
            match decoded.body {
                Body::SnapRequest { snap_lsn, offset } => {
                    lock(&self.net.events).push(SnapEvent {
                        from: self.me,
                        to,
                        snap_lsn,
                        offset,
                        total_len: 0,
                        is_request: true,
                    });
                }
                Body::InstallSnap {
                    snap_lsn,
                    offset,
                    total_len,
                    ..
                } => {
                    let count = self.net.install_chunks.fetch_add(1, Ordering::SeqCst) + 1;
                    lock(&self.net.events).push(SnapEvent {
                        from: self.me,
                        to,
                        snap_lsn,
                        offset,
                        total_len,
                        is_request: false,
                    });
                    if total_len > 0 {
                        let cut_now = {
                            let mut armed = lock(&self.net.cut_sender_after_chunks);
                            if let Some((af, at, need)) = *armed
                                && af == self.me
                                && at == to
                                && count >= need
                            {
                                *armed = None;
                                true
                            } else {
                                false
                            }
                        };
                        if cut_now {
                            self.net.cut(usize::from(self.me), true);
                            self.net.sender_was_cut.store(true, Ordering::SeqCst);
                            return false;
                        }
                    }
                }
                _ => {}
            }
        }
        {
            let cut = lock(&self.net.cut);
            if cut[usize::from(self.me)] || cut.get(usize::from(to)).is_none_or(|&c| c) {
                return false;
            }
        }
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(NodeSlot::Running(inbound)) => inbound.clone(),
                Some(NodeSlot::Waiting(waiting)) if waiting.len() < 4096 => {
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
        lock(&self.net.nodes)[usize::from(self.me)] = NodeSlot::Stopped;
    }
}

fn start_node(
    disk: &SimDisk,
    group: GroupConfig,
    links: Arc<dyn PeerLinks>,
) -> Result<Runtime<Shelf>, RuntimeError> {
    Runtime::builder(Shelf::new())
        .configure(configure_node)
        .storage(DirStorage::new(disk.dir("node")))
        .group(group, links)
        .start()
}

fn start_group(cluster_id: u64, n: u16) -> (Arc<Net>, Vec<SimDisk>, Vec<Option<Runtime<Shelf>>>) {
    let net = Net::new(usize::from(n));
    let mut disks = Vec::with_capacity(usize::from(n));
    let mut nodes = Vec::with_capacity(usize::from(n));
    for me in 0..n {
        let disk = fast_sim_disk(u64::from(me) + 10);
        let mut gcfg = GroupConfig::new(cluster_id, me, n, GROUP_SEED);
        gcfg.new_group = true;
        gcfg.tune = quick_disk_replica;
        let rt = start_node(&disk, gcfg, net.links(me)).expect("group node starts");
        disks.push(disk);
        nodes.push(Some(rt));
    }
    (net, disks, nodes)
}

fn active_info(rt: &Runtime<Shelf>) -> Option<ActiveMembers> {
    rt.members(0).ok().and_then(|m| m.active().cloned())
}

fn find_primary(nodes: &[Option<Runtime<Shelf>>]) -> Option<usize> {
    nodes.iter().position(|slot| {
        slot.as_ref()
            .and_then(active_info)
            .is_some_and(|info| info.consensus_role == Role::Primary)
    })
}

fn wait_primary(nodes: &[Option<Runtime<Shelf>>]) -> usize {
    let mut found = None;
    wait_until("primary elected", || {
        found = find_primary(nodes);
        found.is_some()
    });
    found.expect("primary")
}

fn send_put(nodes: &[Option<Runtime<Shelf>>], key: &[u8], value: &[u8]) -> Lsn {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let mut idx = 0usize;
    loop {
        assert!(Instant::now() < deadline, "timed out putting key");
        if let Some(rt) = nodes.get(idx).and_then(Option::as_ref) {
            let call = rt.handle().command(
                key.to_vec(),
                Command::Put {
                    item: key.to_vec(),
                    value: value.to_vec(),
                },
            );
            match call.wait() {
                Outcome::Accepted { position, .. } => return position.lsn,
                Outcome::Refused(_) => {}
                other => panic!("unexpected command outcome: {other:?}"),
            }
        }
        idx = (idx + 1) % nodes.len();
        thread::sleep(Duration::from_millis(10));
    }
}

fn query_item_on(rt: &Runtime<Shelf>, key: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    match rt
        .handle()
        .query(key.to_vec(), Query::Item(key.to_vec()))
        .wait()
    {
        Outcome::Answer {
            answer: Answer::Value(v),
            ..
        } => Ok(v),
        Outcome::Refused(_) => Err(()),
        other => panic!("unexpected query outcome: {other:?}"),
    }
}

fn wait_query_item_on(
    nodes: &[Option<Runtime<Shelf>>],
    target: u16,
    key: &[u8],
) -> Option<Vec<u8>> {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let rt = nodes[usize::from(target)].as_ref().unwrap();
    loop {
        match rt
            .handle()
            .query(key.to_vec(), Query::Item(key.to_vec()))
            .wait()
        {
            Outcome::Answer {
                answer: Answer::Value(v),
                ..
            } => return v,
            Outcome::Refused(refusal) => {
                assert!(
                    Instant::now() < deadline,
                    "timed out querying promoted primary: {refusal:?}"
                );
                if refusal.code == zr_core::RefusalCode::NotLeader
                    && let Some(p) = find_primary(nodes)
                    && p != usize::from(target)
                    && let Some(primary_rt) = nodes[p].as_ref()
                {
                    let _ = primary_rt.transfer_leadership(0, target);
                }
                thread::sleep(Duration::from_millis(5));
            }
            other => panic!("unexpected query outcome: {other:?}"),
        }
    }
}

fn query_item_any(nodes: &[Option<Runtime<Shelf>>], key: &[u8]) -> Option<Vec<u8>> {
    let deadline = Instant::now() + WAIT_TIMEOUT;
    let mut idx = 0usize;
    loop {
        assert!(Instant::now() < deadline, "timed out querying key");
        if let Some(rt) = nodes.get(idx).and_then(Option::as_ref)
            && let Ok(val) = query_item_on(rt, key)
        {
            return val;
        }
        idx = (idx + 1) % nodes.len();
        thread::sleep(Duration::from_millis(10));
    }
}

fn patterned_value(i: u64, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    let head = i.to_le_bytes();
    out[..head.len().min(len)].copy_from_slice(&head[..head.len().min(len)]);
    for (at, byte) in out.iter_mut().enumerate().skip(head.len()) {
        *byte = ((i.wrapping_mul(37).wrapping_add(at as u64)) & 0xff) as u8;
    }
    out
}

fn write_items(nodes: &[Option<Runtime<Shelf>>], count: u64) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut pairs = Vec::with_capacity(count as usize);
    for i in 0..count {
        let key = format!("item-{i:04}").into_bytes();
        let val = patterned_value(i, 512);
        let _ = send_put(nodes, &key, &val);
        pairs.push((key, val));
    }
    pairs
}

fn node_state_dir(disk: &SimDisk, partition: PartitionId) -> Arc<dyn Dir> {
    let mut storage = DirStorage::new(disk.dir("node"));
    storage
        .state_dir(partition)
        .expect("state_dir io")
        .expect("state_dir present")
}

fn newest_seal_boundary(dir: &dyn Dir) -> Option<u64> {
    dir.list()
        .ok()?
        .into_iter()
        .filter_map(|name| parse_seal_file_name(&name))
        .max()
}

fn replica_base(disk: &SimDisk, partition: PartitionId) -> u64 {
    let mut storage = DirStorage::new(disk.dir("node"));
    let Ok(dirs) = storage.replica(partition) else {
        return 0;
    };
    let Ok(report) = verify_superblock(&*dirs.meta) else {
        return 0;
    };
    report.active.map_or(0, |(_, _, state, _)| state.base.0)
}

fn write_all_synced(dir: &dyn Dir, name: &str, data: &[u8]) {
    let tmp = format!("{name}.test.tmp");
    let mut f = dir.create(&tmp).expect("create temp file");
    f.write_at(0, data).expect("write temp file");
    f.sync().expect("sync temp file");
    drop(f);
    dir.rename(&tmp, name).expect("rename temp file");
    dir.sync().expect("sync dir");
}

fn read_all(dir: &dyn Dir, name: &str) -> Vec<u8> {
    let f = dir.open(name).expect("open file");
    let len = f.len().expect("file len") as usize;
    let mut buf = vec![0u8; len];
    let mut pos = 0usize;
    while pos < len {
        let n = f.read_at(pos as u64, &mut buf[pos..]).expect("read file");
        assert!(n > 0, "unexpected eof reading {name}");
        pos += n;
    }
    buf
}

fn local_peer_addr(node: u16) -> String {
    format!("localhost:{}", 19_500 + node)
}

fn local_member(node: u16, stint: u64) -> Member {
    Member::new(
        node,
        stint,
        vec![MemberAddress {
            use_kind: AddressUse::Peer,
            address: local_peer_addr(node),
        }],
    )
    .expect("valid member")
}

fn transfer_leadership_to(nodes: &[Option<Runtime<Shelf>>], target: u16) {
    wait_until("target node promoted to primary", || {
        if let Some(p) = find_primary(nodes) {
            if p == usize::from(target) {
                return true;
            }
            if let Some(rt) = nodes[p].as_ref() {
                let _ = rt.transfer_leadership(0, target);
            }
        }
        false
    });
}

fn shutdown_all(mut nodes: Vec<Option<Runtime<Shelf>>>) {
    for slot in &mut nodes {
        if let Some(rt) = slot.take() {
            rt.shutdown();
        }
    }
}

#[test]
fn group_refuses_insufficient_max_batches_for_disk_state() {
    let disk = fast_sim_disk(1);
    let net = Net::new(1);
    let mut gcfg = GroupConfig::new(100, 0, 1, GROUP_SEED);
    gcfg.new_group = true;
    gcfg.tune = |c| {
        c.heartbeat = 20 * MS;
        c.election_timeout = 300 * MS;
        c.request_timeout = 50 * MS;
        // Requires >= (3 + 4) * 8 = 56 batches.
        c.max_batches = 32;
    };
    match start_node(&disk, gcfg, net.links(0)) {
        Err(RuntimeError::Config(why)) => {
            assert!(
                why.contains("snapshot") || why.contains("batches") || why.contains("log"),
                "unexpected config refusal: {why}"
            );
        }
        Err(other) => panic!("expected Config error, got {other:?}"),
        Ok(_) => panic!("insufficient max_batches should be refused"),
    }
}

#[test]
fn three_node_disk_state_seals_checkpoints_and_releases_log() {
    let (_net, disks, nodes) = start_group(201, 3);
    let _p = wait_primary(&nodes);
    let written = write_items(&nodes, 72);

    for (idx, disk) in disks.iter().enumerate() {
        let state = node_state_dir(disk, 0);
        wait_until(&format!("node {idx} seals checkpoint"), || {
            newest_seal_boundary(&*state).is_some()
        });
    }
    wait_until("group releases log behind sealed checkpoints", || {
        disks.iter().any(|d| replica_base(d, 0) > 0)
            && nodes.iter().any(|s| {
                s.as_ref()
                    .and_then(|rt| rt.disk_store_health(0))
                    .is_some_and(|h| h.sealed_frontier >= 2 && h.floor > 0)
            })
    });
    for (idx, slot) in nodes.iter().enumerate() {
        let health = slot
            .as_ref()
            .unwrap()
            .disk_store_health(0)
            .unwrap_or_else(|| panic!("node {idx} missing disk_store_health"));
        assert!(health.stopped.is_none(), "node {idx} stopped: {health:?}");
    }
    for (key, val) in &written {
        assert_eq!(query_item_any(&nodes, key), Some(val.clone()));
    }
    let next_target = ((wait_primary(&nodes) + 1) % 3) as u16;
    transfer_leadership_to(&nodes, next_target);
    for (key, val) in &written {
        assert_eq!(
            wait_query_item_on(&nodes, next_target, key),
            Some(val.clone())
        );
    }
    shutdown_all(nodes);
}

#[test]
fn lagging_backup_catches_up_via_checkpoint_stream_and_promotes() {
    let (net, disks, nodes) = start_group(202, 3);
    let _p = wait_primary(&nodes);
    net.cut(2, true);
    let written = write_items(&nodes, 96);

    wait_until("nodes 0 and 1 seal multiple checkpoints", || {
        newest_seal_boundary(&*node_state_dir(&disks[0], 0)).is_some_and(|b| b >= 3)
            && newest_seal_boundary(&*node_state_dir(&disks[1], 0)).is_some_and(|b| b >= 3)
    });
    // Wait until a leader has released its log past 0 so node 2 must stream a checkpoint.
    wait_until("primary advances log release past zero", || {
        disks[0..2].iter().any(|d| replica_base(d, 0) > 0)
    });

    net.clear_events();
    net.cut(2, false);

    wait_until("node 2 installs streamed checkpoint", || {
        nodes[2]
            .as_ref()
            .and_then(|rt| rt.installed_snapshot_lsn(0))
            .is_some_and(|lsn| lsn > Lsn::ZERO)
    });
    assert!(
        net.events()
            .iter()
            .any(|ev| !ev.is_request && ev.to == 2 && ev.total_len > 0),
        "expected InstallSnap stream frames to node 2"
    );

    transfer_leadership_to(&nodes, 2);
    for (key, val) in &written {
        assert_eq!(wait_query_item_on(&nodes, 2, key), Some(val.clone()));
    }
    let extra_k = b"post-promote".to_vec();
    let extra_v = b"value-after-catchup".to_vec();
    let _ = send_put(&nodes, &extra_k, &extra_v);
    assert_eq!(wait_query_item_on(&nodes, 2, &extra_k), Some(extra_v));
    shutdown_all(nodes);
}

#[test]
fn mid_stream_sender_crash_switches_to_surviving_peer_and_completes() {
    let (net, disks, mut nodes) = start_group(203, 3);
    let _p = wait_primary(&nodes);
    net.cut(2, true);
    let written = write_items(&nodes, 96);

    wait_until("nodes 0 and 1 seal checkpoints and advance base", || {
        newest_seal_boundary(&*node_state_dir(&disks[0], 0)).is_some_and(|b| b >= 3)
            && newest_seal_boundary(&*node_state_dir(&disks[1], 0)).is_some_and(|b| b >= 3)
            && disks[0..2].iter().any(|d| replica_base(d, 0) > 0)
    });

    // Cut whichever peer starts serving node 2 after its first chunk.
    let initial_primary = find_primary(&nodes).unwrap_or(0) as u16;
    net.clear_events();
    net.arm_cut_sender(initial_primary, 2, 1);
    net.cut(2, false);

    // Wait briefly if node 2 picked the other peer; either way ensure sender cut triggers or
    // node 2 completes cleanly from the surviving peer.
    wait_until("node 2 finishes checkpoint catch-up", || {
        nodes[2]
            .as_ref()
            .and_then(|rt| rt.installed_snapshot_lsn(0))
            .is_some_and(|lsn| lsn > Lsn::ZERO)
    });
    if net.sender_was_cut.load(Ordering::SeqCst) {
        assert!(
            net.events()
                .iter()
                .any(|ev| !ev.is_request && ev.to == 2 && ev.from != initial_primary),
            "expected node 2 to complete catch-up from surviving peer"
        );
    }
    let survivor = if initial_primary == 0 { 1 } else { 0 };
    if let Some(rt) = nodes[usize::from(initial_primary)].take() {
        rt.shutdown();
    }
    net.cut(usize::from(initial_primary), true);
    transfer_leadership_to(&nodes, 2);
    for (key, val) in &written {
        assert_eq!(wait_query_item_on(&nodes, 2, key), Some(val.clone()));
    }
    let _ = survivor;
    shutdown_all(nodes);
}

#[test]
fn mid_stream_receiver_crash_resumes_from_progress_note_skipping_held_runs() {
    let (net, disks, mut nodes) = start_group(204, 3);
    let _p = wait_primary(&nodes);
    net.cut(2, true);
    let written = write_items(&nodes, 96);

    wait_until("node 0 seals checkpoints and releases log", || {
        newest_seal_boundary(&*node_state_dir(&disks[0], 0)).is_some_and(|b| b >= 3)
            && disks[0..2].iter().any(|d| replica_base(d, 0) > 0)
    });

    // Shut down node 2 and stage a partial transfer into node 2's state/incoming.
    if let Some(rt) = nodes[2].take() {
        rt.shutdown();
    }
    let src_dir = node_state_dir(&disks[0], 0);
    let dst_dir = node_state_dir(&disks[2], 0);
    let boundary = newest_seal_boundary(&*src_dir).expect("source seal boundary");
    let mut sender = TransferSender::open(
        src_dir,
        boundary,
        Reads::ThroughCache,
        SenderConfig::default(),
        Arc::new(TransferPinRegistry::new()),
        1,
    )
    .expect("open sender");
    let total = sender.total();
    let mut receiver = TransferReceiver::begin(
        dst_dir.clone(),
        settings_for_tables(Shelf::new().tables(), disk_cfg().settings),
        total,
        ReceiverConfig {
            reads: Reads::ThroughCache,
            ..ReceiverConfig::default()
        },
        None,
    )
    .expect("begin receiver");
    let mut staged_off = 0u64;
    let stop_at = (total / 2).max(1);
    while staged_off < stop_at {
        let Some(chunk) = sender
            .read_chunk(staged_off, 1024, 1)
            .expect("sender read_chunk")
        else {
            break;
        };
        let _ = receiver
            .write_chunk(staged_off, &chunk.data)
            .expect("receiver write_chunk");
        staged_off = receiver.progress().next_offset;
        if receiver.progress().seal_verified && staged_off >= stop_at {
            break;
        }
    }
    let prog = load_progress(&*dst_dir, Reads::ThroughCache)
        .expect("load progress")
        .expect("progress note exists");
    assert!(prog.seal_verified && prog.next_offset > 0 && prog.next_offset < total);
    let expected_resume_off = prog.next_offset;
    drop(receiver);
    drop(sender);

    // Restart node 2 on the staged disk and verify it resumes at a non-zero offset.
    net.clear_events();
    net.restart(2);
    let mut gcfg2 = GroupConfig::new(204, 2, 3, GROUP_SEED);
    gcfg2.tune = quick_disk_replica;
    let rt2 = start_node(&disks[2], gcfg2, net.links(2)).expect("node 2 restarts");
    nodes[2] = Some(rt2);
    net.cut(2, false);

    wait_until("node 2 completes resumed checkpoint install", || {
        nodes[2]
            .as_ref()
            .and_then(|rt| rt.installed_snapshot_lsn(0))
            .is_some_and(|lsn| lsn > Lsn::ZERO)
    });
    assert!(
        net.events().iter().any(|ev| {
            ev.is_request && ev.from == 2 && ev.snap_lsn > 0 && ev.offset >= expected_resume_off
        }),
        "expected node 2 to resume from >= {expected_resume_off}, saw {:?}",
        net.events()
    );

    transfer_leadership_to(&nodes, 2);
    for (key, val) in &written {
        assert_eq!(wait_query_item_on(&nodes, 2, key), Some(val.clone()));
    }
    shutdown_all(nodes);
}

#[test]
fn mid_install_receiver_crash_recovers_via_incoming_pins_and_completes() {
    let (net, disks, mut nodes) = start_group(205, 3);
    let _p = wait_primary(&nodes);
    net.cut(2, true);
    let written = write_items(&nodes, 96);

    wait_until("node 0 seals checkpoints and releases log", || {
        newest_seal_boundary(&*node_state_dir(&disks[0], 0)).is_some_and(|b| b >= 3)
            && disks[0..2].iter().any(|d| replica_base(d, 0) > 0)
    });

    if let Some(rt) = nodes[2].take() {
        rt.shutdown();
    }
    let src_dir = node_state_dir(&disks[0], 0);
    let dst_dir = node_state_dir(&disks[2], 0);
    let boundary = newest_seal_boundary(&*src_dir).expect("source seal boundary");
    let mut sender = TransferSender::open(
        src_dir,
        boundary,
        Reads::ThroughCache,
        SenderConfig::default(),
        Arc::new(TransferPinRegistry::new()),
        1,
    )
    .expect("open sender");
    let total = sender.total();
    let mut receiver = TransferReceiver::begin(
        dst_dir.clone(),
        settings_for_tables(Shelf::new().tables(), disk_cfg().settings),
        total,
        ReceiverConfig {
            reads: Reads::ThroughCache,
            ..ReceiverConfig::default()
        },
        None,
    )
    .expect("begin receiver");
    let mut off = 0u64;
    while off < total {
        let Some(chunk) = sender.read_chunk(off, 4096, 1).expect("sender read_chunk") else {
            break;
        };
        let outcome = receiver
            .write_chunk(off, &chunk.data)
            .expect("receiver write_chunk");
        if matches!(outcome, zr_state::transfer::ChunkOutcome::ReadyToInstall) {
            break;
        }
        off = receiver.progress().next_offset;
    }
    let mut prog = load_progress(&*dst_dir, Reads::ThroughCache)
        .expect("load progress")
        .expect("progress note present");
    assert!(prog.seal_verified && prog.intent_verified);
    // Simulate crash right after marking `installing = true` and promoting a staged run
    // into `live_dir` before committing the new `seal.<boundary>`.
    let incoming = dst_dir.subdir("incoming").expect("incoming subdir");
    let promoted = prog.staged_files.iter().next().copied();
    if let Some(fid) = promoted {
        let name = fid.file_name();
        let data = read_all(&*incoming, &name);
        write_all_synced(&*dst_dir, &name, &data);
        prog.held_files.insert(fid);
    }
    prog.installing = true;
    let encoded = prog.encode().expect("encode installing progress");
    let framed = file_bytes(prog.position, &encoded);
    write_all_synced(&*incoming, PROGRESS_FILE_NAME, &framed);
    assert!(incoming.exists(PROGRESS_FILE_NAME).unwrap());
    drop(receiver);
    drop(sender);

    // Reboot node 2: `load_incoming_pins` preserves the promoted run and catch-up completes.
    net.restart(2);
    let mut gcfg2 = GroupConfig::new(205, 2, 3, GROUP_SEED);
    gcfg2.tune = quick_disk_replica;
    let rt2 = start_node(&disks[2], gcfg2, net.links(2)).expect("node 2 restarts");
    nodes[2] = Some(rt2);
    net.cut(2, false);

    wait_until("node 2 finishes interrupted install", || {
        nodes[2]
            .as_ref()
            .and_then(|rt| rt.installed_snapshot_lsn(0))
            .is_some_and(|lsn| lsn > Lsn::ZERO)
    });
    transfer_leadership_to(&nodes, 2);
    for (key, val) in &written {
        assert_eq!(wait_query_item_on(&nodes, 2, key), Some(val.clone()));
    }
    shutdown_all(nodes);
}

#[test]
fn learner_with_empty_disk_state_catches_up_cross_epoch() {
    let (net, disks, mut nodes) = {
        let net = Net::new(4);
        let formation: Vec<Member> = (0..3u16).map(|m| local_member(m, 0)).collect();
        let mut disks = Vec::with_capacity(4);
        let mut nodes = Vec::with_capacity(3);
        for me in 0..3u16 {
            let disk = fast_sim_disk(u64::from(me) + 50);
            let mut gcfg = GroupConfig::new(206, me, 3, GROUP_SEED)
                .with_peer_address(local_peer_addr(me))
                .with_formation_members(formation.clone());
            gcfg.new_group = true;
            gcfg.tune = quick_disk_replica;
            let rt = start_node(&disk, gcfg, net.links(me)).expect("initial node starts");
            disks.push(disk);
            nodes.push(Some(rt));
        }
        disks.push(fast_sim_disk(99));
        (net, disks, nodes)
    };
    let _p = wait_primary(&nodes);
    let written = write_items(&nodes, 96);

    wait_until("initial group seals checkpoints and releases log", || {
        newest_seal_boundary(&*node_state_dir(&disks[0], 0)).is_some_and(|b| b >= 3)
            && disks[0..3].iter().any(|d| replica_base(d, 0) > 0)
    });

    // Boot node 3 empty and join as a learner.
    let mut gcfg3 = GroupConfig::node(206, 3, GROUP_SEED).with_peer_address(local_peer_addr(3));
    gcfg3.tune = quick_disk_replica;
    let node3 = start_node(&disks[3], gcfg3, net.links(3)).expect("learner node starts");
    let rec = nodes
        .iter()
        .filter_map(Option::as_ref)
        .find_map(active_info)
        .expect("active group record")
        .info
        .record;
    let joined = node3
        .join(0, rec, LearnerMove::default())
        .expect("learner joins");
    nodes.push(Some(node3));

    let add_deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        assert!(Instant::now() < add_deadline, "timed out adding learner 3");
        let Some(p) = find_primary(&nodes[0..3]) else {
            thread::sleep(Duration::from_millis(10));
            continue;
        };
        let member3 = local_member(3, joined.stint);
        match nodes[p]
            .as_ref()
            .unwrap()
            .change(0, MemberChange::Add(member3), DEFAULT_CHANGE_HOLD)
        {
            Ok(_) => break,
            Err(MembershipError::Change {
                error:
                    ChangeError::NotPrimary { .. }
                    | ChangeError::AnotherInProgress
                    | ChangeError::EntryOpen
                    | ChangeError::HandedOut,
                ..
            })
            | Err(MembershipError::Busy(_)) => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(err) => panic!("unexpected MemberChange::Add error: {err}"),
        }
    }

    let promo_deadline = Instant::now() + WAIT_TIMEOUT;
    loop {
        if active_info(nodes[3].as_ref().unwrap()).is_some_and(|info| {
            info.info.role == MemberRole::Member
                && info.info.record.epoch >= 1
                && info.durable_epoch.is_some_and(|d| d >= 1)
        }) {
            break;
        }
        if Instant::now() >= promo_deadline {
            panic!(
                "timed out waiting for learner 3 promotion:\n  node0={:?}\n  node3={:?}\n  node3_installed={:?}\n  node3_base={}\n  node0_base={}\n  events={:?}",
                active_info(nodes[0].as_ref().unwrap()),
                active_info(nodes[3].as_ref().unwrap()),
                nodes[3].as_ref().unwrap().installed_snapshot_lsn(0),
                replica_base(&disks[3], 0),
                replica_base(&disks[0], 0),
                net.events()
                    .into_iter()
                    .filter(|e| e.from == 3 || e.to == 3)
                    .take(25)
                    .collect::<Vec<_>>(),
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        nodes[3]
            .as_ref()
            .unwrap()
            .installed_snapshot_lsn(0)
            .is_some_and(|lsn| lsn > Lsn::ZERO),
        "expected learner 3 to install cross-epoch checkpoint"
    );

    transfer_leadership_to(&nodes, 3);
    for (key, val) in &written {
        assert_eq!(wait_query_item_on(&nodes, 3, key), Some(val.clone()));
    }
    shutdown_all(nodes);
}
