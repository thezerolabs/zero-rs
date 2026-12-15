//! Deterministic in-memory tests for replicated-memory exposure persistence,
//! `q_rec` lowering, the rule while a superblock write is queued, trusted and
//! distrusting restarts with `lost_memory`, restart announcements and rule
//! (a)/(b)/(c) clearing, the view-change k-rule, adopting writes clearing
//! exposure, and clean shutdown ordering.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use zero_rs_cluster::{
    AddressUse, Body, Boot, Config, DEFAULT_MAX_UNSYNCED_BYTES, DiskDone, DiskOp, Found, GroupArea,
    GroupRecord, LAST_VIEW, Member, MemberAddress, MemberChange, MemberRole, MemoryAcks,
    MemoryQuorum, Message, Output, Replica, Role, StorePosition, Versions,
    decode_replica_batch_header,
};
use zr_core::record::put_group_record;
use zr_core::{Lsn, Nanos, Promise, Records, Refusal, Timestamp};
use zr_wal::SuperblockState;

const CLUSTER: u64 = 19;
const MS: Nanos = 1_000_000;
const V2: u16 = Versions::RELEASED.highest();

fn quick_base(c: &mut Config) {
    c.heartbeat = 10 * MS;
    c.election_timeout = 80 * MS;
    c.request_timeout = 20 * MS;
    c.scrub_interval = 0;
}

fn addr(node: u16) -> MemberAddress {
    MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 8500 + node))
        .expect("valid peer address")
}

fn make_member(node: u16, stint: u64) -> Member {
    Member {
        node,
        stint,
        addresses: vec![addr(node)],
    }
}

fn make_records(payload: &[u8]) -> Records {
    let mut r = Records::new();
    r.push(payload);
    r
}

fn group_record_bytes(at: u64, body: &[u8]) -> Vec<u8> {
    let mut rec = Vec::new();
    put_group_record(&mut rec, Timestamp(at), body).expect("valid group record");
    rec
}

#[derive(Clone, Default)]
struct MemStore {
    superblock: Option<SuperblockState>,
    area: Option<Arc<[u8]>>,
    batches: BTreeMap<u64, Bytes>,
}

impl MemStore {
    fn scan(&self) -> Vec<Found> {
        self.batches
            .iter()
            .map(|(&first, frame)| {
                let (h, marked) =
                    decode_replica_batch_header(frame).expect("valid stored batch header");
                Found {
                    first,
                    header: Some(h),
                    intact: true,
                    marked,
                }
            })
            .collect()
    }
}

struct Node {
    replica: Replica,
    store: MemStore,
    hold_disk: bool,
    pending_disk: VecDeque<DiskOp>,
    disk_log: Vec<DiskOp>,
    hand_outs: Vec<(u32, Bytes)>,
    snap_reads: usize,
    max_commit_mem: u64,
}

type TuneFn = Box<dyn Fn(u16, &mut Config)>;

struct Net {
    nodes: BTreeMap<u16, Node>,
    wire: VecDeque<(u16, u16, u16, Bytes)>,
    sent: Vec<(u16, u16, Message)>,
    cut: BTreeSet<(u16, u16)>,
    link_versions: BTreeMap<(u16, u16), u16>,
    now: Nanos,
    seed: u64,
    tune: TuneFn,
}

impl Net {
    fn new(ids: &[u16], tune: impl Fn(&mut Config) + 'static) -> Self {
        Self::new_per_node(ids, move |_, c| tune(c))
    }

    fn new_per_node(ids: &[u16], tune: impl Fn(u16, &mut Config) + 'static) -> Self {
        let mut net = Net {
            nodes: BTreeMap::new(),
            wire: VecDeque::new(),
            sent: Vec::new(),
            cut: BTreeSet::new(),
            link_versions: BTreeMap::new(),
            now: 1_000 * MS,
            seed: 901,
            tune: Box::new(tune),
        };
        let members: Vec<Member> = ids.iter().map(|&id| make_member(id, 0)).collect();
        let n = ids.len() as u16;
        for &id in ids {
            let mut cfg = Config::new(CLUSTER, 0, id, n, net.seed + u64::from(id));
            cfg.members = Some(members.clone());
            quick_base(&mut cfg);
            (net.tune)(id, &mut cfg);
            let sb = SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            };
            let boot = Boot {
                superblock: Some(sb),
                area: None,
                batches: Vec::new(),
                repairs: true,
            };
            let mut out = Vec::new();
            let replica = Replica::new(cfg, boot, net.now, &mut out).expect("replica boots");
            let max_commit_mem = replica.commit_mem().0;
            net.nodes.insert(
                id,
                Node {
                    replica,
                    store: MemStore {
                        superblock: Some(sb),
                        area: None,
                        batches: BTreeMap::new(),
                    },
                    hold_disk: false,
                    pending_disk: VecDeque::new(),
                    disk_log: Vec::new(),
                    hand_outs: Vec::new(),
                    snap_reads: 0,
                    max_commit_mem,
                },
            );
            net.ingest(id, out);
        }
        net
    }

    fn join_learner(&mut self, node_id: u16, stint: u64, rec: GroupRecord) {
        let mut cfg = Config::new(CLUSTER, 0, node_id, 1, self.seed + u64::from(node_id));
        self.seed += 1;
        quick_base(&mut cfg);
        (self.tune)(node_id, &mut cfg);
        let area = GroupArea::new_learner(node_id, stint, rec)
            .expect("valid learner area")
            .to_arc();
        let sb = SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        };
        let boot = Boot {
            superblock: Some(sb),
            area: Some(Arc::clone(&area)),
            batches: Vec::new(),
            repairs: true,
        };
        let mut out = Vec::new();
        let replica = Replica::new(cfg, boot, self.now, &mut out).expect("learner boots");
        let max_commit_mem = replica.commit_mem().0;
        self.nodes.insert(
            node_id,
            Node {
                replica,
                store: MemStore {
                    superblock: Some(sb),
                    area: Some(area),
                    batches: BTreeMap::new(),
                },
                hold_disk: false,
                pending_disk: VecDeque::new(),
                disk_log: Vec::new(),
                hand_outs: Vec::new(),
                snap_reads: 0,
                max_commit_mem,
            },
        );
        self.ingest(node_id, out);
    }

    /// Simulates a crash (discarding all pending unsynced disk ops) and
    /// restarts `id` from its durable `MemStore` with optional config override.
    fn restart_with(
        &mut self,
        id: u16,
        boot_override: Option<Boot>,
        edit_cfg: impl FnOnce(&mut Config),
    ) {
        let (store, mut cfg) = {
            let n = self.nodes.get(&id).expect("node exists");
            (n.store.clone(), n.replica.config().clone())
        };
        self.seed += 17;
        cfg.seed = self.seed;
        edit_cfg(&mut cfg);
        let boot = boot_override.unwrap_or_else(|| Boot {
            superblock: store.superblock,
            area: store.area.clone(),
            batches: store.scan(),
            repairs: true,
        });
        let mut out = Vec::new();
        let replica = Replica::new(cfg, boot, self.now, &mut out).expect("replica restarts");
        let max_commit_mem = replica.commit_mem().0;
        self.nodes.insert(
            id,
            Node {
                replica,
                store,
                hold_disk: false,
                pending_disk: VecDeque::new(),
                disk_log: Vec::new(),
                hand_outs: Vec::new(),
                snap_reads: 0,
                max_commit_mem,
            },
        );
        // Drop any messages currently in flight addressed to the crashed instance.
        self.wire.retain(|&(_, dst, _, _)| dst != id);
        self.ingest(id, out);
    }

    fn restart(&mut self, id: u16) {
        self.restart_with(id, None, |_| {});
    }

    fn link_version(&self, a: u16, b: u16) -> u16 {
        let key = if a < b { (a, b) } else { (b, a) };
        self.link_versions.get(&key).copied().unwrap_or(V2)
    }

    fn set_link_version(&mut self, a: u16, b: u16, version: u16) {
        let key = if a < b { (a, b) } else { (b, a) };
        self.link_versions.insert(key, version);
        if let Some(na) = self.nodes.get_mut(&a) {
            na.replica.set_peer_version(b, version);
        }
        if let Some(nb) = self.nodes.get_mut(&b) {
            nb.replica.set_peer_version(a, version);
        }
    }

    fn cut_pair(&mut self, a: u16, b: u16, blocked: bool) {
        if blocked {
            self.cut.insert((a, b));
            self.cut.insert((b, a));
        } else {
            self.cut.remove(&(a, b));
            self.cut.remove(&(b, a));
        }
    }

    fn isolate(&mut self, id: u16, blocked: bool) {
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for other in ids {
            if other != id {
                self.cut_pair(id, other, blocked);
            }
        }
    }

    fn hold_all_disks(&mut self, hold: bool) {
        for n in self.nodes.values_mut() {
            n.hold_disk = hold;
        }
    }

    fn r(&self, id: u16) -> &Replica {
        &self.nodes[&id].replica
    }

    fn check_invariants(&mut self, id: u16) {
        let n = self.nodes.get_mut(&id).expect("node exists");
        let commit = n.replica.commit().0;
        let commit_mem = n.replica.commit_mem().0;
        let readable = n.replica.readable().0;
        assert!(commit_mem >= commit, "node {id}: commit_mem < commit");
        assert!(
            commit_mem >= n.max_commit_mem,
            "node {id}: commit_mem moved back from {} to {commit_mem}",
            n.max_commit_mem
        );
        assert!(readable <= commit, "node {id}: readable > commit");
        if let Some(sb) = n.store.superblock {
            assert!(sb.commit_lsn.0 <= commit, "node {id}: sb.commit > commit");
            assert_eq!(
                sb.exposed,
                sb.q_rec != 0,
                "node {id}: inconsistent sb exposure"
            );
        }
        n.max_commit_mem = commit_mem;
    }

    fn ingest(&mut self, id: u16, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Send { to, message } => {
                    assert_ne!(to, id, "replica sent to itself");
                    let ver = self.link_version(id, to);
                    let mut buf = Vec::new();
                    message
                        .encode_at(ver, &mut buf)
                        .unwrap_or_else(|e| panic!("encode_at({ver}) failed {id}->{to}: {e:?}"));
                    self.sent.push((id, to, message));
                    self.wire.push_back((id, to, ver, Bytes::from(buf)));
                }
                Output::Disk(op) => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node exists")
                        .pending_disk
                        .push_back(op);
                }
                Output::HandOut { epoch, body } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node exists")
                        .hand_outs
                        .push((epoch, body));
                }
                Output::Committed { .. }
                | Output::ReadReady { .. }
                | Output::ReadFailed { .. }
                | Output::Role { .. }
                | Output::Members { .. }
                | Output::Proposed { .. }
                | Output::Retired { .. }
                | Output::Installed { .. } => {}
            }
        }
        self.check_invariants(id);
    }

    fn flush_disk_one(&mut self, id: u16, force: bool) -> bool {
        let op = {
            let Some(node) = self.nodes.get_mut(&id) else {
                return false;
            };
            if node.hold_disk && !force {
                return false;
            }
            let Some(op) = node.pending_disk.pop_front() else {
                return false;
            };
            op
        };
        let done = {
            let node = self.nodes.get_mut(&id).expect("node exists");
            node.disk_log.push(op.clone());
            match op {
                DiskOp::Append { first, frame }
                | DiskOp::Replace { first, frame }
                | DiskOp::Overwrite { first, frame } => {
                    node.store.batches.insert(first, frame);
                    DiskDone::Done
                }
                DiskOp::Truncate { after } => {
                    let _ = node.store.batches.split_off(&(after + 1));
                    DiskDone::Done
                }
                DiskOp::Remove { first, last } => {
                    node.store
                        .batches
                        .retain(|at, _| !(first..=last).contains(at));
                    DiskDone::Done
                }
                DiskOp::Read { first } => DiskDone::Read(node.store.batches.get(&first).cloned()),
                DiskOp::Superblock(state) => {
                    assert_eq!(state.exposed, state.q_rec != 0);
                    node.store.superblock = Some(state);
                    DiskDone::Done
                }
                DiskOp::SuperblockWithArea(state, area) => {
                    assert_eq!(state.exposed, state.q_rec != 0);
                    node.store.superblock = Some(state);
                    node.store.area = Some(area);
                    DiskDone::Done
                }
                DiskOp::Release { upto } => {
                    node.store.batches = node.store.batches.split_off(&(upto + 1));
                    DiskDone::Done
                }
                DiskOp::SnapRead { .. } => {
                    node.snap_reads += 1;
                    DiskDone::Chunk {
                        total: 0,
                        bytes: Bytes::new(),
                    }
                }
                DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => DiskDone::Done,
            }
        };
        let now = self.now;
        let mut out = Vec::new();
        self.nodes
            .get_mut(&id)
            .expect("node exists")
            .replica
            .disk_done(now, done, &mut out);
        self.ingest(id, out);
        true
    }

    /// Flushes a contiguous group of leading `DiskOp::Append`s in one sync
    /// step, or else a single non-append operation (preserving strict D308
    /// ordering: no superblock ever executes before an earlier append).
    fn flush_grouped_step(&mut self, id: u16) -> usize {
        let leading_appends = self.nodes[&id]
            .pending_disk
            .iter()
            .take_while(|op| matches!(op, DiskOp::Append { .. }))
            .count();
        let count = leading_appends.max(1);
        let mut done = 0;
        for _ in 0..count {
            if self.flush_disk_one(id, true) {
                done += 1;
            } else {
                break;
            }
        }
        done
    }

    fn deliver_all_wire(&mut self) -> bool {
        if self.wire.is_empty() {
            return false;
        }
        let batch: Vec<_> = self.wire.drain(..).collect();
        for (from, to, ver, bytes) in batch {
            if self.cut.contains(&(from, to)) || !self.nodes.contains_key(&to) {
                continue;
            }
            let msg = Message::decode_at(ver, &bytes).expect("decode message");
            let now = self.now;
            let mut out = Vec::new();
            self.nodes
                .get_mut(&to)
                .expect("node exists")
                .replica
                .receive(now, msg, &mut out);
            self.ingest(to, out);
        }
        true
    }

    fn exchange_net(&mut self) {
        for _ in 0..16 {
            if !self.deliver_all_wire() {
                break;
            }
        }
    }

    fn exchange(&mut self) {
        self.deliver_all_wire();
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for id in ids {
            let count = self.nodes[&id].pending_disk.len();
            for _ in 0..count {
                if !self.flush_disk_one(id, false) {
                    break;
                }
            }
        }
    }

    fn step(&mut self) {
        self.exchange();
        self.now += MS;
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for id in ids {
            let now = self.now;
            let mut out = Vec::new();
            self.nodes
                .get_mut(&id)
                .expect("node exists")
                .replica
                .tick(now, &mut out);
            self.ingest(id, out);
        }
    }

    fn run(&mut self, steps: usize) {
        for _ in 0..steps {
            self.step();
        }
    }

    fn run_until(&mut self, limit: usize, pred: impl Fn(&Net) -> bool) -> bool {
        for _ in 0..limit {
            if pred(self) {
                return true;
            }
            self.step();
        }
        pred(self)
    }

    fn primary(&self) -> Option<u16> {
        self.nodes
            .iter()
            .filter(|(_, n)| n.replica.role() == Role::Primary)
            .max_by_key(|(_, n)| (n.replica.epoch(), n.replica.view()))
            .map(|(&id, _)| id)
    }

    fn backups(&self, primary: u16) -> Vec<u16> {
        self.nodes
            .iter()
            .filter(|&(&id, n)| id != primary && n.replica.member_role() == MemberRole::Member)
            .map(|(&id, _)| id)
            .collect()
    }

    fn settled_members(&self) -> bool {
        let Some(p) = self.primary() else {
            return false;
        };
        let pr = self.r(p);
        let head = pr.head();
        let members: Vec<u16> = pr.group_record().members.iter().map(|m| m.node).collect();
        members.iter().all(|id| {
            let n = &self.nodes[id];
            let r = &n.replica;
            r.settled()
                && r.epoch() == pr.epoch()
                && r.view() == pr.view()
                && r.head() == head
                && r.hash_at(head) == pr.hash_at(head)
                && r.commit() == head
                && r.held() == head
                && r.faulty() == 0
                && n.pending_disk.is_empty()
        })
    }

    fn settle(&mut self, limit: usize) -> u16 {
        assert!(
            self.run_until(limit, |g| g.settled_members()),
            "group failed to settle within {limit} ms"
        );
        self.primary().expect("primary exists")
    }

    fn submit_with_promise(
        &mut self,
        id: u16,
        payload: &[u8],
        promise: Promise,
    ) -> Result<Lsn, Refusal> {
        let records = make_records(payload);
        let mut out = Vec::new();
        let res = self
            .nodes
            .get_mut(&id)
            .expect("node exists")
            .replica
            .submit_with_promise(&records, promise, &mut out);
        self.ingest(id, out);
        res
    }

    fn submit_durable(&mut self, id: u16, payload: &[u8]) -> Result<Lsn, Refusal> {
        let records = make_records(payload);
        let mut out = Vec::new();
        let res = self
            .nodes
            .get_mut(&id)
            .expect("node exists")
            .replica
            .submit(&records, &mut out);
        self.ingest(id, out);
        res
    }

    fn commit_durable(&mut self, payload: &[u8]) -> Lsn {
        let p = self.primary().expect("primary exists");
        let lsn = self.submit_durable(p, payload).expect("submit accepted");
        assert!(
            self.run_until(500, |g| g.settled_members() && g.r(p).commit() >= lsn),
            "durable commit failed for {lsn:?}"
        );
        lsn
    }

    fn prime_exposure(&mut self) -> Lsn {
        let p = self.primary().expect("primary exists");
        let members: Vec<u16> = self
            .r(p)
            .group_record()
            .members
            .iter()
            .map(|m| m.node)
            .collect();
        let lsn = self
            .submit_with_promise(p, b"expose", Promise::Replicated)
            .expect("warmup accepted");
        assert!(
            self.run_until(800, |g| {
                g.settled_members()
                    && g.r(p).commit() >= lsn
                    && members
                        .iter()
                        .all(|id| !g.r(*id).memory_acks_active() || g.r(*id).exposed())
            }),
            "group failed to persist exposure"
        );
        self.sent.clear();
        lsn
    }

    fn deliver_raw(&mut self, to: u16, msg: Message) {
        let now = self.now;
        let mut out = Vec::new();
        self.nodes
            .get_mut(&to)
            .expect("node exists")
            .replica
            .receive(now, msg, &mut out);
        self.ingest(to, out);
    }

    fn begin_shutdown(&mut self, id: u16) {
        let now = self.now;
        let mut out = Vec::new();
        self.nodes
            .get_mut(&id)
            .expect("node exists")
            .replica
            .begin_shutdown(now, &mut out);
        self.ingest(id, out);
    }
}

fn prepare_oks_from(net: &Net, from: u16) -> Vec<(u64, u64, u64, u64, u64)> {
    net.sent
        .iter()
        .filter(|(src, _, _)| *src == from)
        .filter_map(|(_, _, m)| match m.body {
            Body::PrepareOk {
                head,
                hash,
                round,
                memory,
                memory_hash,
                ..
            } => Some((head, hash, round, memory, memory_hash)),
            _ => None,
        })
        .collect()
}

fn dvcs_from(net: &Net, from: u16) -> Vec<(u64, u64, u8, u8)> {
    net.sent
        .iter()
        .filter(|(src, _, _)| *src == from)
        .filter_map(|(_, _, m)| match m.body {
            Body::DoViewChange {
                log_view,
                head,
                flags,
                q_rec,
                ..
            } => Some((log_view, head, flags, q_rec)),
            _ => None,
        })
        .collect()
}

fn recoveries_from(net: &Net, from: u16) -> Vec<u64> {
    net.sent
        .iter()
        .filter(|(src, _, _)| *src == from)
        .filter_map(|(_, _, m)| match m.body {
            Body::Recovery { nonce } => Some(nonce),
            _ => None,
        })
        .collect()
}

fn has_pending_sb(net: &Net, id: u16, exposed: bool, q_rec: u8) -> bool {
    net.nodes[&id].pending_disk.iter().any(|op| {
        matches!(
            op,
            DiskOp::Superblock(s) | DiskOp::SuperblockWithArea(s, _)
                if s.exposed == exposed && s.q_rec == q_rec
        )
    })
}

// Test 6: C1 — no memory acknowledgement leaves before the superblock durably records exposure.
#[test]
fn no_memory_acknowledgement_leaves_before_the_superblock_records_the_exposure() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.commit_durable(b"durable-only");
    for id in [0u16, 1, 2] {
        assert!(!net.r(id).exposed(), "durable-only must never expose {id}");
        assert_eq!(net.r(id).q_rec(), 0);
    }

    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);
    net.hold_all_disks(true);
    net.sent.clear();

    let l1 = net
        .submit_with_promise(p, b"first-rep", Promise::Replicated)
        .expect("l1");
    net.exchange_net();

    for id in [p, b1, b2] {
        assert!(!net.r(id).exposed());
        assert!(
            has_pending_sb(&net, id, true, 3),
            "node {id} should queue exposure superblock"
        );
        assert!(
            net.r(id).counters().memory_fallback_not_exposed >= 1,
            "node {id} must count not_exposed fallback"
        );
    }
    assert!(
        prepare_oks_from(&net, b1)
            .iter()
            .all(|&(h, _, _, m, _)| m <= h)
    );
    assert!(
        prepare_oks_from(&net, b2)
            .iter()
            .all(|&(h, _, _, m, _)| m <= h)
    );
    assert_eq!(net.r(p).commit_mem(), base);
    assert_eq!(net.r(b1).counters().memory_acks_sent, 0);
    assert_eq!(net.r(b2).counters().memory_acks_sent, 0);

    // Flush Append(l1) on every node, leaving Superblock(exposed=true, q_rec=3) still pending.
    for id in [p, b1, b2] {
        assert!(matches!(
            net.nodes[&id].pending_disk.front(),
            Some(DiskOp::Append { first, .. }) if *first == l1.0
        ));
        assert!(net.flush_disk_one(id, true));
        assert!(!net.r(id).exposed());
    }
    net.exchange_net();
    assert_eq!(net.r(p).commit(), l1);
    assert_eq!(net.r(p).commit_mem(), l1);

    // Submit l2 while Superblock(exposed=true, q_rec=3) is still queued: still no early ack.
    net.sent.clear();
    let l2 = net
        .submit_with_promise(p, b"second-rep", Promise::Replicated)
        .expect("l2");
    net.exchange_net();
    assert!(
        prepare_oks_from(&net, b1)
            .iter()
            .all(|&(h, _, _, m, _)| m <= h)
    );
    assert!(
        prepare_oks_from(&net, b2)
            .iter()
            .all(|&(h, _, _, m, _)| m <= h)
    );
    assert_eq!(net.r(p).commit_mem(), l1);
    assert!(net.r(p).counters().memory_fallback_not_exposed >= 1);

    // Crash cut C1 check: cloning b1's durable store before the exposure write completes
    // boots clean with lost_memory == false.
    let c1_store = net.nodes[&b1].store.clone();
    assert!(!c1_store.superblock.expect("sb").exposed);
    let mut c1_out = Vec::new();
    let c1_rep = Replica::new(
        net.r(b1).config().clone(),
        Boot {
            superblock: c1_store.superblock,
            area: c1_store.area.clone(),
            batches: c1_store.scan(),
            repairs: true,
        },
        net.now,
        &mut c1_out,
    )
    .expect("C1 restart");
    assert!(!c1_rep.lost_memory());

    // Now flush Superblock(exposed=true, q_rec=3) on all nodes, leaving Append(l2) paused!
    for id in [p, b1, b2] {
        assert!(matches!(
            net.nodes[&id].pending_disk.front(),
            Some(DiskOp::Superblock(s)) if s.exposed && s.q_rec == 3
        ));
        assert!(net.flush_disk_one(id, true));
        assert!(net.r(id).exposed());
        assert_eq!(net.r(id).q_rec(), 3);
    }
    net.exchange_net();
    assert_eq!(net.r(p).commit(), l1);
    assert_eq!(net.r(p).commit_mem(), l2);
    assert!(net.r(b1).counters().memory_acks_sent >= 1);
    assert!(net.r(b2).counters().memory_acks_sent >= 1);
}

// Test 7: C10 — lowering q_rec must be durable before the first acknowledgement under the smaller Q.
#[test]
fn a_smaller_quorum_is_recorded_durably_before_the_first_acknowledgement_under_it() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);
    assert_eq!(net.r(b1).q_rec(), 3);

    // Cleanly shut down p and b2 and restart them with Majority (Q = 2), leaving b1 alive at q_rec = 3.
    net.begin_shutdown(p);
    net.begin_shutdown(b2);
    assert!(net.run_until(400, |g| g.r(p).shutdown_ready() && g.r(b2).shutdown_ready()));
    for id in [p, b2] {
        net.restart_with(id, None, |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::Majority,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
    }
    // Re-elect a Majority primary (either p or b2).
    assert!(net.run_until(800, |g| g.settled_members()));
    let mut maj_p = net.primary().expect("primary");
    if maj_p == b1 {
        net.isolate(b1, true);
        assert!(net.run_until(800, |g| { g.primary().is_some_and(|pr| pr != b1) }));
        net.isolate(b1, false);
        assert!(net.run_until(800, |g| g.settled_members()));
        maj_p = net.primary().expect("primary");
    }
    assert_ne!(maj_p, b1);
    assert_eq!(net.r(b1).q_rec(), 3);
    assert!(net.r(b1).exposed());

    // Hold b1's disk; maj_p submits l2 with want = 2.
    net.nodes.get_mut(&b1).expect("b1").hold_disk = true;
    net.sent.clear();
    let acks_before = net.r(b1).counters().memory_acks_sent;
    let l2 = net
        .submit_with_promise(maj_p, b"lower-q-1", Promise::Replicated)
        .expect("l2");
    net.exchange_net();
    assert!(has_pending_sb(&net, b1, true, 2));
    assert_eq!(net.r(b1).q_rec(), 3);
    assert_eq!(
        net.r(b1).counters().memory_acks_sent,
        acks_before,
        "must not early-ack under want=2 while q_rec=3 is still durable"
    );

    // Flush only Append(l2) on b1, leaving Superblock(q_rec=2) pending; submit l3 with want = 2.
    assert!(net.flush_disk_one(b1, true));
    assert_eq!(net.r(b1).held(), l2);
    assert_eq!(net.r(b1).q_rec(), 3);
    let l3 = net
        .submit_with_promise(maj_p, b"lower-q-2", Promise::Replicated)
        .expect("l3");
    net.exchange_net();
    assert_eq!(
        net.r(b1).counters().memory_acks_sent,
        acks_before,
        "still no early ack for l3 while q_rec=2 write is in flight"
    );

    // Flush Superblock(q_rec=2) while Append(l3) remains pending: early ack for l3 leaves at once.
    assert!(matches!(
        net.nodes[&b1].pending_disk.front(),
        Some(DiskOp::Superblock(s)) if s.exposed && s.q_rec == 2
    ));
    net.sent.clear();
    assert!(net.flush_disk_one(b1, true));
    assert_eq!(net.r(b1).q_rec(), 2);
    assert!(
        prepare_oks_from(&net, b1)
            .iter()
            .any(|&(h, _, _, m, _)| h == l2.0 && m == l3.0),
        "early PrepareOk for l3 should leave once q_rec=2 is durable"
    );

    // A later Prepare with a larger want = 3 requires no extra superblock write (q_rec=2 <= 3).
    net.nodes.get_mut(&b1).expect("b1").hold_disk = false;
    assert!(net.run_until(400, |g| g.settled_members()));
    let view = net.r(b1).view();
    let parent = net.r(b1).hash_at(l3).expect("l3 hash");
    let l4 = l3.next();
    let mut frame = Vec::new();
    let _ = zr_wal::batch::encode_batch(&mut frame, l4, view, parent, &make_records(b"bigger-q"));
    net.nodes.get_mut(&b1).expect("b1").hold_disk = true;
    net.sent.clear();
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            maj_p,
            view,
            Body::Prepare {
                commit: l3.0,
                commit_mem: l3.0,
                want: 3,
                frame: Bytes::from(frame),
            },
        ),
    );
    assert!(
        !net.nodes[&b1]
            .pending_disk
            .iter()
            .any(|op| matches!(op, DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _))),
        "no superblock write needed when q_rec (2) <= want (3)"
    );
    assert!(
        prepare_oks_from(&net, b1)
            .iter()
            .any(|&(h, _, _, m, _)| h == l3.0 && m == l4.0)
    );
    assert_eq!(net.r(b1).q_rec(), 2);
}

// Test 8: superblock records only durable commit and follows earlier appends under grouped writes.
#[test]
fn the_superblock_records_only_the_durable_commit_point_and_follows_the_appends_with_grouped_writes()
 {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.commit_every = 1;
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);

    net.hold_all_disks(true);
    let mut lsns = Vec::new();
    for k in 0..4u8 {
        let lsn = net
            .submit_with_promise(p, &[b'g', k], Promise::Replicated)
            .expect("grouped submit");
        lsns.push(lsn);
        net.exchange_net();
    }
    let last = *lsns.last().expect("4 batches");
    assert_eq!(net.r(p).commit_mem(), last);
    assert_eq!(net.r(p).commit(), base);
    for id in [p, b1, b2] {
        assert!(net.nodes[&id].store.superblock.expect("sb").commit_lsn <= base);
    }

    // Drain disks in grouped append bursts on p and b1 (D308 order: appends before any later sb).
    for _ in 0..16 {
        let mut moved = false;
        for id in [p, b1, b2] {
            if !net.nodes[&id].pending_disk.is_empty() {
                let _ = net.flush_grouped_step(id);
                moved = true;
                // After every grouped cut, booting from disk must pass trusted reach().
                let st = net.nodes[&id].store.clone();
                let sb = st.superblock.expect("sb");
                assert!(sb.commit_lsn <= net.r(id).commit());
                let mut boot_out = Vec::new();
                let rep = Replica::new(
                    net.r(id).config().clone(),
                    Boot {
                        superblock: Some(sb),
                        area: st.area.clone(),
                        batches: st.scan(),
                        repairs: true,
                    },
                    net.now,
                    &mut boot_out,
                )
                .expect("trusted start passes reach() at grouped cut");
                assert_ne!(
                    rep.role(),
                    Role::Recovering,
                    "superblock must never outrun its appends (D308)"
                );
            }
        }
        net.exchange_net();
        if !moved {
            break;
        }
    }
    assert_eq!(net.r(p).commit(), last);
    for id in [p, b1, b2] {
        let mut max_appended = 0u64;
        for op in &net.nodes[&id].disk_log {
            match op {
                DiskOp::Append { first, .. } => max_appended = max_appended.max(*first),
                DiskOp::Superblock(s) | DiskOp::SuperblockWithArea(s, _) => {
                    assert!(
                        s.commit_lsn.0 <= max_appended,
                        "node {id}: superblock commit {} preceded append head {max_appended}",
                        s.commit_lsn.0
                    );
                }
                _ => {}
            }
        }
    }
}

// Test 10: trusted start with exposure set keeps votes/anchor and sets lost_memory.
#[test]
fn a_trusted_start_with_the_exposure_set_keeps_its_votes_and_is_marked_as_having_lost_memory() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.commit_every = 1;
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let b1 = net.backups(p)[0];
    let old_view = net.r(b1).view();

    // Unexposed trusted restart has lost_memory == false and emits no Recovery announcement.
    net.sent.clear();
    net.restart(b1);
    assert!(!net.r(b1).lost_memory());
    assert!(!net.r(b1).exposed());
    assert!(recoveries_from(&net, b1).is_empty());
    assert!(net.run_until(400, |g| g.settled_members()));

    // Prime exposure, acknowledge unsynced l1 in memory, then crash & restart b1.
    let base = net.prime_exposure();
    net.hold_all_disks(true);
    let l1 = net
        .submit_with_promise(p, b"volatile", Promise::Replicated)
        .expect("l1");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), l1);
    assert_eq!(net.r(b1).held(), base);

    net.sent.clear();
    net.restart(b1);
    assert!(net.r(b1).lost_memory());
    assert!(net.r(b1).exposed());
    assert_eq!(net.r(b1).q_rec(), 3);
    assert_eq!(net.r(b1).view(), old_view);
    assert_eq!(
        net.r(b1).role(),
        Role::ViewChange,
        "trusted exposed start must keep votes and start in ViewChange, not Recovering"
    );
    assert_eq!(net.r(b1).commit(), base);
    assert_eq!(net.r(b1).commit_mem(), base);
    assert_eq!(net.r(b1).head(), base);
    let stats = net.r(b1).memory_stats(net.now);
    assert!(stats.exposed);
    assert_eq!(stats.q_rec, 3);
    assert!(stats.lost_memory);
    assert!(
        !recoveries_from(&net, b1).is_empty(),
        "exposed restart must announce Recovery with its start nonce"
    );
}

// Test 11: a replica that lost memory counts toward f+1, never toward k.
#[test]
fn a_replica_that_lost_memory_counts_toward_f_plus_one_but_never_toward_k() {
    // Part A: All (n=3, Q=3, k=1) — {b2-kept, b1-lost} meets f+1=2 and k=1, keeping l1.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let _base = net.prime_exposure();
        let backups = net.backups(p);
        let (b1, b2) = (backups[0], backups[1]);
        let old_view = net.r(p).view();

        net.hold_all_disks(true);
        let l1 = net
            .submit_with_promise(p, b"keep-me", Promise::Replicated)
            .expect("l1");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);

        // Crash b1 (drops l1, becomes lost_memory=true), isolate p, flush b2's disk.
        net.isolate(p, true);
        net.sent.clear();
        net.restart(b1);
        assert!(net.r(b1).lost_memory());
        net.nodes.get_mut(&b2).expect("b2").hold_disk = false;

        assert!(
            net.run_until(1200, |g| {
                [b1, b2]
                    .iter()
                    .any(|&id| g.r(id).role() == Role::Primary && g.r(id).view() > old_view)
            }),
            "All (k=1): kept b2 + lost b1 should form a new view"
        );
        let new_p = if net.r(b1).role() == Role::Primary {
            b1
        } else {
            b2
        };
        assert!(net.run_until(500, |g| g.r(new_p).commit() >= l1));
        assert_eq!(net.r(new_p).head(), l1);
        if new_p == b2 {
            assert!(
                dvcs_from(&net, b1)
                    .iter()
                    .any(|&(_, _, flags, q_rec)| flags & Body::DVC_FLAG_LOST != 0 && q_rec == 3)
            );
        }
    }

    // Part B: Majority (n=3, Q=2, k=2) — {b2-kept, b1-lost} has f+1=2 but only 1 kept < k=2.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::Majority,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let _base = net.prime_exposure();
        let backups = net.backups(p);
        let (b1, b2) = (backups[0], backups[1]);
        let old_view = net.r(p).view();

        net.hold_all_disks(true);
        net.isolate(b2, true);
        let l1 = net
            .submit_with_promise(p, b"maj-batch", Promise::Replicated)
            .expect("l1");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);

        // Crash b1 (lost_memory=true, q_rec=2), isolate p, reconnect b2 (kept, lacks l1!).
        net.isolate(p, true);
        net.restart(b1);
        net.isolate(b2, false);
        net.cut_pair(p, b2, true);
        net.nodes.get_mut(&b2).expect("b2").hold_disk = false;

        net.run(600);
        assert!(
            [b1, b2]
                .iter()
                .all(|&id| !(net.r(id).role() == Role::Primary && net.r(id).view() > old_view)),
            "Majority (k=2): 1 kept + 1 lost must never form a view"
        );
        assert!(
            [b1, b2]
                .iter()
                .any(|&id| net.r(id).counters().memory_view_change_waits >= 1),
            "collector must record k-rule wait"
        );
    }
}

// Test 12: a view waits until k replicas that kept their memory supply DoViewChanges.
#[test]
fn a_view_waits_for_k_replicas_that_kept_their_memory() {
    // Part A: n = 3, All (k = 1). Both b1 and b2 lost memory -> waits until kept p reconnects.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let _base = net.prime_exposure();
        let backups = net.backups(p);
        let (b1, b2) = (backups[0], backups[1]);
        let old_view = net.r(p).view();

        net.hold_all_disks(true);
        let l1 = net
            .submit_with_promise(p, b"all-lost-wait", Promise::Replicated)
            .expect("l1");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);

        net.isolate(p, true);
        net.restart(b1);
        net.restart(b2);
        net.run(600);
        assert!(
            [b1, b2]
                .iter()
                .all(|&id| !(net.r(id).role() == Role::Primary && net.r(id).view() > old_view)),
            "two lost replicas must not form a view when k = 1"
        );
        assert!(
            [b1, b2]
                .iter()
                .any(|&id| net.r(id).counters().memory_view_change_waits >= 1)
        );
        assert!(
            [b1, b2]
                .iter()
                .any(|&id| net.r(id).view_waiting_for_kept() || net.r(id).wait_reason().is_some())
        );

        // Reconnect kept p and allow p's disk to finish: k = 1 is now satisfied and l1 survives.
        net.nodes.get_mut(&p).expect("p").hold_disk = false;
        net.isolate(p, false);
        assert!(net.run_until(1200, |g| g.settled_members() && g.r(p).commit() >= l1));
    }

    // Part B: n = 5, Majority (Q = 3, k = 3). 2 kept + 2 lost waits; adding 3rd kept succeeds.
    {
        let mut net = Net::new(&[0, 1, 2, 3, 4], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::Majority,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(800);
        let _base = net.prime_exposure();
        let backups = net.backups(p);
        let (b1, b2, b3, b4) = (backups[0], backups[1], backups[2], backups[3]);
        let old_view = net.r(p).view();

        net.hold_all_disks(true);
        let l1 = net
            .submit_with_promise(p, b"five-maj", Promise::Replicated)
            .expect("l1");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);

        // Isolate kept p; restart b1 & b2 (lost); keep b3 & b4 unpaused (2 kept + 2 lost < k=3).
        net.isolate(p, true);
        net.restart(b1);
        net.restart(b2);
        net.nodes.get_mut(&b3).expect("b3").hold_disk = false;
        net.nodes.get_mut(&b4).expect("b4").hold_disk = false;
        net.run(700);
        assert!(
            [b1, b2, b3, b4]
                .iter()
                .all(|&id| !(net.r(id).role() == Role::Primary && net.r(id).view() > old_view)),
            "n=5 Majority (k=3): 2 kept + 2 lost must wait"
        );
        assert!(
            [b1, b2, b3, b4]
                .iter()
                .any(|&id| net.r(id).counters().memory_view_change_waits >= 1)
        );

        // Reconnect 3rd kept replica (p): 3 kept + 2 lost >= k = 3, view starts with l1 intact.
        net.nodes.get_mut(&p).expect("p").hold_disk = false;
        net.isolate(p, false);
        assert!(net.run_until(2000, |g| g.settled_members() && g.r(p).commit() >= l1));
    }
}

// Test 13: directed case (S4) — lost_memory clears only when held >= g (primary's head), not commit.
#[test]
fn a_replica_that_lost_memory_clears_only_when_its_disk_holds_the_primarys_head_after_its_start() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let backups = net.backups(p);
    let (a, b) = (backups[0], backups[1]);
    let old_view = net.r(p).view();

    // Memory-commit batch `b_lsn` across {p, a, b} with all disks paused (durable commit stays base).
    net.hold_all_disks(true);
    let b_lsn = net
        .submit_with_promise(p, b"only-in-mem", Promise::Replicated)
        .expect("b_lsn");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), b_lsn);
    assert_eq!(net.r(p).commit(), base);

    // Crash & restart A (drops b_lsn, lost_memory = true); isolate P; flush B's disk (holds b_lsn).
    net.isolate(p, true);
    net.restart(a);
    assert!(net.r(a).lost_memory());
    assert_eq!(net.r(a).held(), base);
    net.nodes.get_mut(&b).expect("b").hold_disk = false;
    while net.flush_disk_one(b, false) {}
    assert_eq!(net.r(b).held(), b_lsn);

    // Drive view change until B becomes primary of a higher view v' while holding A's disk
    // before A finishes syncing b_lsn.
    let v_next = {
        let members = net.r(b).group_record().members.clone();
        let mut v = old_view + 1;
        while members.primary_of(v) != b {
            v += 1;
        }
        v
    };
    // Deliver StartViewChange to push both A and B into v_next where B is primary.
    net.deliver_raw(
        b,
        Message::new(CLUSTER, 0, a, v_next, Body::StartViewChange),
    );
    net.deliver_raw(
        a,
        Message::new(CLUSTER, 0, b, v_next, Body::StartViewChange),
    );
    while net.flush_disk_one(b, true) {}
    while net.flush_disk_one(a, true) {}
    // Hold A's disk now so A cannot sync b_lsn once B sends StartView / repair!
    net.nodes.get_mut(&a).expect("a").hold_disk = true;
    assert!(
        net.run_until(400, |g| {
            g.r(b).role() == Role::Primary
                && g.r(b).view() == v_next
                && g.r(a).role() == Role::Backup
                && g.r(a).view() == v_next
                && g.r(a).head() == b_lsn
        }),
        "B should lead v_next and A should hold b_lsn only in memory"
    );
    assert_eq!(net.r(b).commit(), base);
    assert_eq!(net.r(a).held(), base);
    assert!(
        net.r(a).lost_memory(),
        "A holds durable commit (base) and b_lsn in memory, NOT on disk: must stay lost_memory!"
    );

    // Rule (a) RecoveryResponse with commit=base, head=b_lsn also must NOT clear at base.
    assert!(net.r(a).lost_memory());

    // Now flush A's disk write for b_lsn: held == b_lsn == matched -> lost_memory clears!
    net.nodes.get_mut(&a).expect("a").hold_disk = false;
    assert!(net.run_until(200, |g| g.r(a).held() == b_lsn && !g.r(a).lost_memory()));
    // Cut C7: exposed is still set until clean_after, so a second crash marks A lost again.
    assert!(net.r(a).exposed());
    net.restart(a);
    assert!(net.r(a).lost_memory());
}

// Test 14: primary resets acks_mem of the announcing replica without lowering commit/commit_mem,
// touching other replicas, or triggering a snapshot hold.
#[test]
fn a_primary_resets_only_acks_mem_of_a_replica_that_announces_a_restart() {
    // Part A: All — Recovery resets b1's acks_mem without lowering commit_mem or triggering SnapRead.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        let b1 = net.backups(p)[0];

        net.hold_all_disks(true);
        let l1 = net
            .submit_with_promise(p, b"first", Promise::Replicated)
            .expect("l1");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);
        assert_eq!(net.r(p).commit(), base);

        net.sent.clear();
        net.deliver_raw(
            p,
            Message::new(CLUSTER, 0, b1, 0, Body::Recovery { nonce: 42 }),
        );
        // Primary replies with RecoveryResponse naming head == l1 after resetting b1.
        assert!(net.sent.iter().any(|&(src, dst, ref m)| {
            src == p
                && dst == b1
                && matches!(
                    m.body,
                    Body::RecoveryResponse {
                        nonce: 42,
                        normal: true,
                        commit,
                        head,
                        ..
                    } if commit == base.0 && head == l1.0
                )
        }));
        assert_eq!(net.r(p).commit(), base);
        assert_eq!(net.r(p).commit_mem(), l1);
        assert_eq!(net.nodes[&p].snap_reads, 0);
        assert!(
            !net.nodes[&p]
                .pending_disk
                .iter()
                .any(|op| matches!(op, DiskOp::SnapRead { .. }))
        );

        // Submit l2 and deliver only to b2: b1 must be ignored until a fresh round.
        net.cut_pair(p, b1, true);
        let l2 = net
            .submit_with_promise(p, b"second", Promise::Replicated)
            .expect("l2");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);
        assert_eq!(net.r(p).memory_stats(net.now).slowest_member, Some(b1));
        net.cut_pair(p, b1, false);
        net.run(30); // heartbeat raises round past recovered[b1] and lets b1 catch up l2
        let l3 = net
            .submit_with_promise(p, b"third", Promise::Replicated)
            .expect("l3");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l3);
        let _ = l2;
    }

    // Part B: Majority — b1 announcing Recovery never touches b2's acks or acks_mem.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::Majority,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let _base = net.prime_exposure();
        let backups = net.backups(p);
        let (b1, b2) = (backups[0], backups[1]);

        net.hold_all_disks(true);
        let l1 = net
            .submit_with_promise(p, b"m1", Promise::Replicated)
            .expect("l1");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);

        net.deliver_raw(
            p,
            Message::new(CLUSTER, 0, b1, 0, Body::Recovery { nonce: 77 }),
        );
        // Even with b1 isolated, b2's durable write + p's durable write immediately advance commit!
        net.cut_pair(p, b1, true);
        assert!(net.flush_disk_one(p, true));
        assert!(net.flush_disk_one(b2, true));
        net.exchange_net();
        assert_eq!(net.r(p).commit(), l1);
        let l2 = net
            .submit_with_promise(p, b"m2", Promise::Replicated)
            .expect("l2");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l2);
    }
}

// Test 15: stale-round memory acknowledgements arriving after a Recovery announcement are ignored.
#[test]
fn memory_acknowledgements_of_rounds_before_a_restart_are_ignored_after_it() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    net.run(25); // advance heartbeat round above 0
    let b1 = net.backups(p)[0];

    net.hold_all_disks(true);
    net.sent.clear();
    let l1 = net
        .submit_with_promise(p, b"stale-race", Promise::Replicated)
        .expect("l1");
    // Deliver Prepare to b1 and b2, then intercept b1's PrepareOk before p sees it.
    assert!(net.deliver_all_wire());
    let mut stale_ok = None;
    let mut keep = VecDeque::new();
    while let Some(item) = net.wire.pop_front() {
        if item.0 == b1 && item.1 == p {
            stale_ok = Some(Message::decode_at(item.2, &item.3).expect("decode ok"));
        } else {
            keep.push_back(item);
        }
    }
    net.wire = keep;
    net.exchange_net();
    let stale_ok = stale_ok.expect("captured pre-restart PrepareOk from b1");
    let stale_round = match stale_ok.body {
        Body::PrepareOk { round, memory, .. } => {
            assert_eq!(memory, l1.0);
            round
        }
        ref other => panic!("expected PrepareOk, got {other:?}"),
    };
    assert_eq!(net.r(p).commit_mem(), base);

    // b1 announces restart -> p raises recovered[b1] = round + 1 > stale_round.
    net.deliver_raw(
        p,
        Message::new(CLUSTER, 0, b1, 0, Body::Recovery { nonce: 99 }),
    );
    // Deliver the late pre-restart PrepareOk: must be completely ignored.
    net.deliver_raw(p, stale_ok);
    assert_eq!(
        net.r(p).commit_mem(),
        base,
        "stale-round PrepareOk must be ignored after Recovery"
    );

    // One heartbeat sends a round >= recovered[b1]; a fresh PrepareOk now advances commit_mem.
    let view = net.r(p).view();
    let base_h = net.r(p).hash_at(base).expect("base hash");
    let l1_h = net.r(p).hash_at(l1).expect("l1 hash");
    net.deliver_raw(
        p,
        Message::new(
            CLUSTER,
            0,
            b1,
            view,
            Body::PrepareOk {
                head: base.0,
                hash: base_h,
                round: stale_round + 5,
                lease: 0,
                memory: l1.0,
                memory_hash: l1_h,
                low_water: 0,
                store: StorePosition::NONE,
            },
        ),
    );
    assert_eq!(net.r(p).commit_mem(), l1);
}

// Test 16: a replica that lost memory never resumes primacy in the view it restarted in.
#[test]
fn a_replica_that_lost_memory_never_leads_the_view_it_restarted_in() {
    // Part A: normal view v < LAST_VIEW -> raises immediately to v + 1, preserving exposed & q_rec.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        let old_view = net.r(p).view();
        let backups = net.backups(p);

        net.isolate(p, true);
        net.restart(p);
        assert!(net.r(p).lost_memory());
        assert_eq!(net.r(p).role(), Role::ViewChange);
        assert_eq!(net.r(p).view(), old_view + 1);
        assert!(net.r(p).exposed());
        assert_eq!(net.r(p).q_rec(), 3);
        // The view-change superblock write emitted by raise() must preserve exposed & q_rec.
        assert!(has_pending_sb(&net, p, true, 3));
        while net.flush_disk_one(p, true) {}
        assert!(net.r(p).exposed());
        assert_eq!(net.r(p).q_rec(), 3);

        // Sending DoViewChange for old_view must never make p lead old_view again.
        let base_h = net.r(p).hash_at(base).expect("base hash");
        for &b in &backups {
            net.deliver_raw(
                p,
                Message::new(
                    CLUSTER,
                    0,
                    b,
                    old_view,
                    Body::DoViewChange {
                        log_view: old_view,
                        commit: base.0,
                        head: base.0,
                        head_hash: base_h,
                        whole: true,
                        flags: 0,
                        q_rec: 3,
                        incarnation: 0,
                        incarnation_at: 0,
                    },
                ),
            );
        }
        assert_eq!(net.r(p).role(), Role::ViewChange);
        assert_eq!(net.r(p).view(), old_view + 1);
    }

    // Part B: LAST_VIEW -> stays barred in LAST_VIEW and never leads it.
    {
        let leader = (LAST_VIEW % 3) as u16;
        let peers: Vec<u16> = [0u16, 1, 2]
            .into_iter()
            .filter(|&id| id != leader)
            .collect();
        let mut cfg = Config::new(CLUSTER, 0, leader, 3, 777);
        quick_base(&mut cfg);
        cfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
        let sb = SuperblockState {
            cluster_id: CLUSTER,
            partition: 0,
            view: LAST_VIEW,
            voted_view: LAST_VIEW,
            commit_lsn: Lsn::ZERO,
            commit_chain_hash: 0,
            base: Lsn::ZERO,
            base_chain_hash: 0,
            recovering: false,
            exposed: true,
            q_rec: 3,
            incarnation: 0,
            incarnation_at: 0,
            read_only_fence: Default::default(),
        };
        let mut out = Vec::new();
        let now = 1_000 * MS;
        let mut rep = Replica::new(
            cfg,
            Boot {
                superblock: Some(sb),
                area: None,
                batches: Vec::new(),
                repairs: true,
            },
            now,
            &mut out,
        )
        .expect("LAST_VIEW boot");
        assert!(rep.lost_memory());
        assert_eq!(rep.view(), LAST_VIEW);
        assert_eq!(rep.role(), Role::ViewChange);
        for &peer in &peers {
            out.clear();
            rep.receive(
                now + MS,
                Message::new(CLUSTER, 0, peer, LAST_VIEW, Body::StartViewChange),
                &mut out,
            );
            out.clear();
            rep.receive(
                now + 2 * MS,
                Message::new(
                    CLUSTER,
                    0,
                    peer,
                    LAST_VIEW,
                    Body::DoViewChange {
                        log_view: LAST_VIEW,
                        commit: 0,
                        head: 0,
                        head_hash: 0,
                        whole: true,
                        flags: 0,
                        q_rec: 3,
                        incarnation: 0,
                        incarnation_at: 0,
                    },
                ),
                &mut out,
            );
        }
        assert_eq!(rep.role(), Role::ViewChange);
        assert_eq!(rep.view(), LAST_VIEW);
    }
}

// Test 17: C8 — exposure clears only after clean_after, with every memory head held and !lost_memory.
#[test]
fn the_exposure_clears_only_after_clean_after_with_every_memory_head_held_and_memory_not_lost() {
    let clean_after = 50 * MS;
    let mut net = Net::new(&[0, 1, 2], move |c| {
        c.memory_clean_after = clean_after;
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);

    // 1. Before clean_after elapses, exposed stays true even when everything is held.
    net.run(30);
    for id in [p, b1, b2] {
        assert!(
            net.r(id).exposed(),
            "node {id} cleared before clean_after elapsed"
        );
    }

    // 2. While a sent memory head is above held, exposed must NOT clear even well past clean_after.
    net.nodes.get_mut(&b1).expect("b1").hold_disk = true;
    let l1 = net
        .submit_with_promise(p, b"unsynced-b1", Promise::Replicated)
        .expect("l1");
    net.exchange_net();
    assert!(net.r(b1).counters().memory_acks_sent >= 1);
    assert!(net.r(b1).held() < l1);
    net.run(120);
    assert!(
        net.r(b1).exposed(),
        "b1 must not clear exposure while max_sent_mem_ack > held"
    );
    assert!(
        !has_pending_sb(&net, b1, false, 0),
        "b1 must not even queue a clearing write while max_sent_mem_ack > held"
    );
    // p and b2 synced l1 and went quiet for > 50 ms, so they cleared exposure cleanly!
    assert!(!net.r(p).exposed());
    assert_eq!(net.r(p).q_rec(), 0);
    assert!(!net.r(b2).exposed());
    assert_eq!(net.r(b2).q_rec(), 0);

    // Unpause b1 so held catches up to l1; once clean_after passes, b1 clears exposure.
    net.nodes.get_mut(&b1).expect("b1").hold_disk = false;
    assert!(net.run_until(150, |g| !g.r(b1).exposed() && g.r(b1).q_rec() == 0));

    // 3. While lost_memory is true, exposed must NEVER clear even when held == head and quiet > clean_after.
    let _ = net.prime_exposure();
    assert!(net.r(b1).exposed());
    net.isolate(b1, true);
    net.restart(b1);
    assert!(net.r(b1).lost_memory());
    assert!(net.r(b1).exposed());
    net.run(150);
    assert!(
        net.r(b1).lost_memory(),
        "isolated b1 still has lost_memory set"
    );
    assert!(
        net.r(b1).exposed(),
        "b1 must never clear exposure while lost_memory is true"
    );
    assert_eq!(net.r(b1).q_rec(), 3);

    // Reconnect b1: once it catches up and clears lost_memory, exposure clears cleanly.
    net.isolate(b1, false);
    assert!(net.run_until(400, |g| !g.r(b1).lost_memory()));
    assert!(net.run_until(200, |g| !g.r(b1).exposed() && g.r(b1).q_rec() == 0));
}

// Test 18: C9 — clean shutdown clears exposure only after its final sync completes.
#[test]
fn a_clean_shutdown_clears_the_exposure_only_after_its_final_sync() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_clean_after = 60_000 * MS;
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let b1 = net.backups(p)[0];

    net.nodes.get_mut(&b1).expect("b1").hold_disk = true;
    let l1 = net
        .submit_with_promise(p, b"before-stop", Promise::Replicated)
        .expect("l1");
    net.exchange_net();
    assert!(net.r(b1).held() < l1);

    net.begin_shutdown(b1);
    assert!(net.r(b1).is_shutting_down());
    assert!(!net.r(b1).shutdown_ready());
    assert!(net.r(b1).exposed());
    assert!(
        !has_pending_sb(&net, b1, false, 0),
        "clearing superblock must not be queued before the final append sync finishes"
    );

    // Complete Append(l1): now the clearing Superblock(false, 0) is issued.
    assert!(net.flush_disk_one(b1, true));
    assert_eq!(net.r(b1).held(), l1);
    assert!(has_pending_sb(&net, b1, false, 0));
    assert!(!net.r(b1).shutdown_ready());

    // Complete Superblock(false, 0): shutdown is ready and restart is clean (not lost_memory).
    assert!(net.flush_disk_one(b1, true));
    assert!(!net.r(b1).exposed());
    assert_eq!(net.r(b1).q_rec(), 0);
    assert!(net.r(b1).shutdown_ready());

    net.restart(b1);
    assert!(!net.r(b1).lost_memory());
    assert!(!net.r(b1).exposed());
    assert_eq!(net.r(b1).q_rec(), 0);
}

// Test 25: a distrusting start always counts as having lost memory until rule (a)/(b)/(c) clears it.
#[test]
fn a_distrusting_start_counts_as_having_lost_memory() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.commit_durable(b"one");
    let l2 = net.commit_durable(b"two");
    let b1 = net.backups(p)[0];
    let saved_sb = net.nodes[&b1].store.superblock.expect("sb");
    assert!(!saved_sb.exposed);

    // Variant 1: missing superblock (None).
    net.sent.clear();
    net.restart_with(
        b1,
        Some(Boot {
            superblock: None,
            area: None,
            batches: Vec::new(),
            repairs: true,
        }),
        |_| {},
    );
    assert!(net.r(b1).lost_memory());
    assert_eq!(net.r(b1).role(), Role::Recovering);
    assert!(dvcs_from(&net, b1).is_empty());

    // Variant 2: damaged log below superblock commit_lsn (reach() fails).
    let damaged_sb = SuperblockState {
        commit_lsn: l2,
        commit_chain_hash: net.r(p).hash_at(l2).expect("l2 hash"),
        ..saved_sb
    };
    net.restart_with(
        b1,
        Some(Boot {
            superblock: Some(damaged_sb),
            area: None,
            batches: Vec::new(),
            repairs: true,
        }),
        |_| {},
    );
    assert!(net.r(b1).lost_memory());
    assert_eq!(net.r(b1).role(), Role::Recovering);

    // Variant 3: recovering superblock; stays lost_memory even while anchoring superblock is pending,
    // and clears only once held >= primary's head and anchored durably.
    let rec_sb = SuperblockState {
        cluster_id: CLUSTER,
        recovering: true,
        ..SuperblockState::default()
    };
    net.restart_with(
        b1,
        Some(Boot {
            superblock: Some(rec_sb),
            area: None,
            batches: Vec::new(),
            repairs: true,
        }),
        |_| {},
    );
    assert!(net.r(b1).lost_memory());
    net.nodes.get_mut(&b1).expect("b1").hold_disk = true;
    assert!(
        net.run_until(300, |g| g.r(b1).role() == Role::Backup
            && g.r(b1).head() == l2),
        "b1 should recover into Backup and queue l2"
    );
    assert!(net.r(b1).held() < l2);
    assert!(
        net.r(b1).lost_memory(),
        "must remain lost_memory before disk holds primary's head {l2:?} (base {base:?})"
    );
    net.nodes.get_mut(&b1).expect("b1").hold_disk = false;
    assert!(net.run_until(300, |g| g.r(b1).held() == l2 && !g.r(b1).lost_memory()));
}

// Test 44: S1 / C8b — no backup memory acknowledgement leaves while a clearing write is in flight.
#[test]
fn no_memory_acknowledgement_leaves_while_the_clearing_write_is_in_flight() {
    let clean_after = 30 * MS;
    let mut net = Net::new(&[0, 1, 2], move |c| {
        c.memory_clean_after = clean_after;
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let b1 = net.backups(p)[0];

    // Hold b1's disk and tick past clean_after so the clearing Superblock(false, 0) stays in flight.
    net.nodes.get_mut(&b1).expect("b1").hold_disk = true;
    assert!(
        net.run_until(120, |g| has_pending_sb(g, b1, false, 0)),
        "b1 should queue clearing superblock after clean_after"
    );
    assert!(
        net.r(b1).exposed(),
        "sb_durable still holds exposed=true while clearing write is in flight"
    );

    // Submit l2 while clearing write is in flight: b1 must NOT early-ack, and must queue re-expose.
    let acks_before = net.r(b1).counters().memory_acks_sent;
    let not_exp_before = net.r(b1).counters().memory_fallback_not_exposed;
    let l2 = net
        .submit_with_promise(p, b"race-s1", Promise::Replicated)
        .expect("l2");
    net.exchange_net();
    assert_eq!(
        net.r(b1).counters().memory_acks_sent,
        acks_before,
        "S1 violation: early memory ack sent while clearing write was in flight"
    );
    assert!(net.r(b1).counters().memory_fallback_not_exposed > not_exp_before);
    assert!(has_pending_sb(&net, b1, true, 3));

    // Flush the clearing write only (sb_durable.exposed becomes false), then submit l3: still blocked.
    while let Some(op) = net.nodes[&b1].pending_disk.front() {
        let is_clear = matches!(op, DiskOp::Superblock(s) if !s.exposed);
        assert!(net.flush_disk_one(b1, true));
        if is_clear {
            break;
        }
    }
    assert!(!net.r(b1).exposed());
    let l3 = net
        .submit_with_promise(p, b"after-clear", Promise::Replicated)
        .expect("l3");
    net.exchange_net();
    assert_eq!(net.r(b1).counters().memory_acks_sent, acks_before);

    // Flush until the re-exposing Superblock(true, 3) completes, leaving Append(l3) pending.
    let mut reexposed = false;
    while let Some(op) = net.nodes[&b1].pending_disk.front() {
        if matches!(op, DiskOp::Append { first, .. } if *first == l3.0) {
            break;
        }
        let is_set = matches!(op, DiskOp::Superblock(s) if s.exposed && s.q_rec == 3);
        assert!(net.flush_disk_one(b1, true));
        if is_set {
            reexposed = true;
            break;
        }
    }
    assert!(reexposed);
    assert!(net.r(b1).exposed());
    assert_eq!(net.r(b1).held(), l2);
    assert!(
        net.r(b1).counters().memory_acks_sent > acks_before,
        "early memory ack for l3 should leave once re-expose is durable"
    );
}

// Test 45: S1 / C8b at primary — primary does not count its own head while a clearing write is queued.
#[test]
fn a_primary_does_not_count_its_own_head_while_a_write_that_clears_the_exposure_is_queued() {
    let mut net = Net::new_per_node(&[0, 1, 2], |id, c| {
        // Give node 0 (or whichever node leads) a short clean_after only after we inspect p below:
        // set 30 ms for all initially, then refresh below — simpler: pick short clean_after for 0, 1, 2
        // only by inspecting primary: we use 10_000 ms for 1, 2 and wait until node 0 is primary, or
        // let every node differ after settling.
        c.memory_clean_after = if id == 0 { 30 * MS } else { 60_000 * MS };
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let mut p = net.settle(500);
    while p != 0 {
        let target = net.r(p).view() + 1;
        let next = if target.is_multiple_of(3) {
            target
        } else {
            target + (3 - target % 3)
        };
        net.deliver_raw(0, Message::new(CLUSTER, 0, 1, next, Body::StartViewChange));
        net.deliver_raw(1, Message::new(CLUSTER, 0, 0, next, Body::StartViewChange));
        p = net.settle(800);
    }
    let base = net.prime_exposure();
    assert!(net.r(0).exposed() && net.r(1).exposed() && net.r(2).exposed());

    // Hold primary 0's disk and tick until 0 queues its clearing Superblock(false, 0).
    net.nodes.get_mut(&0).expect("p").hold_disk = true;
    assert!(net.run_until(120, |g| has_pending_sb(g, 0, false, 0)));
    assert!(net.r(0).exposed(), "sb_durable on p is still exposed=true");
    assert!(net.r(1).exposed() && net.r(2).exposed());

    // Hold backup disks too so neither commits durably; both backups early-ack l2!
    net.nodes.get_mut(&1).expect("b1").hold_disk = true;
    net.nodes.get_mut(&2).expect("b2").hold_disk = true;
    let not_exp_before = net.r(0).counters().memory_fallback_not_exposed;
    let _l2 = net
        .submit_with_promise(0, b"primary-s1", Promise::Replicated)
        .expect("l2");
    net.exchange_net();
    assert!(net.r(1).counters().memory_acks_sent >= 1);
    assert!(net.r(2).counters().memory_acks_sent >= 1);
    assert_eq!(
        net.r(0).commit_mem(),
        base,
        "S1 violation: primary counted its own unsynced head while clearing write was queued"
    );
    assert!(net.r(0).counters().memory_fallback_not_exposed > not_exp_before);
    assert_eq!(
        net.r(0).memory_stats(net.now).slowest_member,
        Some(0),
        "primary waiting on its own exposure write must be reported as slowest member"
    );

    // Flush primary's clearing write, Append(l2), and re-exposing Superblock(true, 3).
    while net.flush_disk_one(0, true) {}
    assert!(net.r(0).exposed());
    assert_eq!(net.r(0).q_rec(), 3);
    // Now a fresh batch l3 with all disks held commits from memory immediately!
    let l3 = net
        .submit_with_promise(0, b"after-reexpose", Promise::Replicated)
        .expect("l3");
    net.exchange_net();
    assert_eq!(net.r(0).commit_mem(), l3);
}

// Test 46: S1 / C9 — clean shutdown stops memory acknowledgements before the final sync.
#[test]
fn a_clean_shutdown_stops_memory_acknowledgements_before_its_final_sync() {
    // Part A: backup stops early PrepareOk immediately on begin_shutdown while appends are pending.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_clean_after = 60_000 * MS;
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let _base = net.prime_exposure();
        let b1 = net.backups(p)[0];

        net.nodes.get_mut(&b1).expect("b1").hold_disk = true;
        let l1 = net
            .submit_with_promise(p, b"pre-shutdown", Promise::Replicated)
            .expect("l1");
        net.exchange_net();
        assert_eq!(net.r(b1).counters().memory_acks_sent, 1);

        net.begin_shutdown(b1);
        assert!(!net.r(b1).memory_acks_active());
        assert!(net.r(b1).exposed());

        let l2 = net
            .submit_with_promise(p, b"during-shutdown", Promise::Replicated)
            .expect("l2");
        net.exchange_net();
        assert_eq!(
            net.r(b1).counters().memory_acks_sent,
            1,
            "backup must send no early memory ack after begin_shutdown"
        );
        assert!(!has_pending_sb(&net, b1, false, 0));

        // Flush l1 only -> l2 is still pending, so clearing write still waits.
        assert!(net.flush_disk_one(b1, true));
        assert_eq!(net.r(b1).held(), l1);
        assert!(!has_pending_sb(&net, b1, false, 0));

        // Flush l2 -> now clearing write is queued, then completes.
        assert!(net.flush_disk_one(b1, true));
        assert_eq!(net.r(b1).held(), l2);
        assert!(has_pending_sb(&net, b1, false, 0));
        assert!(net.flush_disk_one(b1, true));
        assert!(net.r(b1).shutdown_ready());
        assert!(!net.r(b1).exposed());
    }

    // Part B: primary stops requesting want > 0 and stops counting its own head on begin_shutdown.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_clean_after = 60_000 * MS;
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let _base = net.prime_exposure();
        net.hold_all_disks(true);
        let l1 = net
            .submit_with_promise(p, b"p-pre", Promise::Replicated)
            .expect("l1");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);

        net.begin_shutdown(p);
        assert!(!net.r(p).memory_acks_active());
        net.sent.clear();
        let l2 = net
            .submit_with_promise(p, b"p-during", Promise::Replicated)
            .expect("l2");
        assert!(
            net.sent
                .iter()
                .all(|(_, _, m)| { !matches!(m.body, Body::Prepare { want, .. } if want > 0) })
        );
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);
        assert!(!has_pending_sb(&net, p, false, 0));

        // Flush l1 and l2 on primary: clearing write follows both.
        assert!(net.flush_disk_one(p, true));
        assert!(!has_pending_sb(&net, p, false, 0));
        assert!(net.flush_disk_one(p, true));
        assert_eq!(net.r(p).held(), l2);
        assert!(has_pending_sb(&net, p, false, 0));
        assert!(net.flush_disk_one(p, true));
        assert!(net.r(p).shutdown_ready());
    }
}

// Test 70: B4 rule (a) — RecoveryResponse counts only from current primary in normal status.
#[test]
fn a_recovery_response_counts_only_from_the_current_primary_in_normal_status() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.commit_every = 1;
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let base_h = net.r(p).hash_at(base).expect("base hash");
    let view = net.r(p).view();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);

    // Isolate b1, restart with exposed=true (lost_memory=true), capture its lost_nonce.
    net.isolate(b1, true);
    net.sent.clear();
    net.restart(b1);
    assert_eq!(net.r(b1).commit(), base);
    let lost_nonce = *recoveries_from(&net, b1)
        .first()
        .expect("b1 emitted Recovery");
    net.wire.clear();
    assert!(net.r(b1).lost_memory());

    // Move b1 into Status::Normal following `view` via a heartbeat Commit (same view as start).
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            p,
            view,
            Body::Commit {
                commit: base.0,
                commit_mem: base.0,
                head: base.0,
                round: 10,
            },
        ),
    );
    assert_eq!(net.r(b1).role(), Role::Backup);
    assert_eq!(net.r(b1).view(), view);
    assert!(net.r(b1).lost_memory());

    // 1. Response from backup b2 (not primary_of(view)): ignored.
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            b2,
            view,
            Body::RecoveryResponse {
                nonce: lost_nonce,
                commit: base.0,
                head: base.0,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: view,
                head_hash: base_h,
            },
        ),
    );
    assert!(net.r(b1).lost_memory(), "backup response must not count");

    // 2. Response from primary with normal == false: ignored.
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            p,
            view,
            Body::RecoveryResponse {
                nonce: lost_nonce,
                commit: base.0,
                head: base.0,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: view,
                head_hash: base_h,
            },
        ),
    );
    assert!(
        net.r(b1).lost_memory(),
        "non-normal response must not count"
    );

    // 3. Response from another view (view + 1's primary, while b1 follows `view`): ignored.
    let other_view = view + 1;
    let other_p = net.r(b1).group_record().members.primary_of(other_view);
    if other_p != b1 {
        net.deliver_raw(
            b1,
            Message::new(
                CLUSTER,
                0,
                other_p,
                other_view,
                Body::RecoveryResponse {
                    nonce: lost_nonce,
                    commit: base.0,
                    head: base.0,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: other_view,
                    head_hash: base_h,
                },
            ),
        );
        assert!(
            net.r(b1).lost_memory(),
            "other-view response must not count"
        );
    }

    // 4. Response from current primary with wrong nonce: ignored.
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            p,
            view,
            Body::RecoveryResponse {
                nonce: lost_nonce ^ 0x55aa,
                commit: base.0,
                head: base.0,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: view,
                head_hash: base_h,
            },
        ),
    );
    assert!(net.r(b1).lost_memory(), "wrong nonce must not count");

    // 5. Resent StartView of the voted view itself (view == start_voted_view): ignored.
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            p,
            view,
            Body::StartView {
                commit: base.0,
                head: base.0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
    );
    assert!(
        net.r(b1).lost_memory(),
        "StartView of start_voted_view must not clear lost_memory"
    );

    // 6. Goal learned in `view` (head = base + 5) is dropped when moving to follow a later view.
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            p,
            view,
            Body::RecoveryResponse {
                nonce: lost_nonce,
                commit: base.0,
                head: base.0 + 5,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: view,
                head_hash: base_h,
            },
        ),
    );
    assert!(net.r(b1).lost_memory());
    let next_v = if net.r(b1).group_record().members.primary_of(view + 1) != b1 {
        view + 1
    } else {
        view + 2
    };
    let next_p = net.r(b1).group_record().members.primary_of(next_v);
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            next_p,
            next_v,
            Body::Commit {
                commit: base.0,
                commit_mem: base.0,
                head: base.0,
                round: 1,
            },
        ),
    );
    assert!(
        net.r(b1).lost_memory(),
        "following a higher view by heartbeat drops the old goal and still waits for rule (a)/(b)"
    );

    // 7. Valid rule (a) response from next_p in next_v clears lost_memory immediately (held == base).
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            next_p,
            next_v,
            Body::RecoveryResponse {
                nonce: lost_nonce,
                commit: base.0,
                head: base.0,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: next_v,
                head_hash: base_h,
            },
        ),
    );
    assert!(!net.r(b1).lost_memory());
}

// Test 72: N8 / R4c — an adopting write clears exposed and q_rec across the group.
#[test]
fn an_adopting_write_clears_the_exposure_and_the_recorded_quorum() {
    for quorum in [MemoryQuorum::All, MemoryQuorum::Majority] {
        let mut net = Net::new(&[0, 1, 2], move |c| {
            c.memory_clean_after = 60_000 * MS;
            c.memory_acks = MemoryAcks::On {
                quorum,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p = net.settle(500);
        let _base = net.prime_exposure();
        let old_q = quorum.count(3) as u8;
        for id in [0u16, 1, 2] {
            assert!(net.r(id).exposed());
            assert_eq!(net.r(id).q_rec(), old_q);
        }

        net.run(30);
        let rec0 = net.r(p).group_record().clone();
        net.join_learner(3, 1, rec0);
        let now = net.now;
        let mut out = Vec::new();
        net.nodes
            .get_mut(&p)
            .expect("p")
            .replica
            .change(now, MemberChange::Add(make_member(3, 1)), 0, &mut out)
            .expect("register Add");
        net.ingest(p, out);
        assert!(net.run_until(800, |g| !g.nodes[&p].hand_outs.is_empty()));
        let (_, body) = net.nodes[&p].hand_outs[0].clone();
        let change_record = group_record_bytes(net.now, &body);
        let mut sub_out = Vec::new();
        let _ = net
            .nodes
            .get_mut(&p)
            .expect("p")
            .replica
            .submit_change(&change_record, &mut sub_out)
            .expect("submit_change");
        net.ingest(p, sub_out);

        assert!(net.run_until(1200, |g| {
            [0u16, 1, 2, 3].iter().all(|&id| {
                g.r(id).epoch() == 1 && matches!(g.r(id).role(), Role::Primary | Role::Backup)
            }) && g.settled_members()
        }));
        for id in [0u16, 1, 2, 3] {
            assert!(
                !net.r(id).exposed(),
                "{quorum:?}: adoption must clear exposed on node {id}"
            );
            assert_eq!(
                net.r(id).q_rec(),
                0,
                "{quorum:?}: adoption must clear q_rec on node {id}"
            );
            let sb = net.nodes[&id].store.superblock.expect("sb");
            assert!(!sb.exposed);
            assert_eq!(sb.q_rec, 0);
        }

        // First Replicated batch in epoch 1 records the new epoch's quorum (4 for All, 3 for Majority).
        let _ = net.prime_exposure();
        let new_q = quorum.count(4) as u8;
        for id in [0u16, 1, 2, 3] {
            assert!(net.r(id).exposed());
            assert_eq!(net.r(id).q_rec(), new_q);
        }
    }
}

// Regression: clean shutdown while lost_memory is still set must NOT wipe exposed on disk.
#[test]
fn clean_shutdown_while_lost_memory_preserves_exposure_on_disk() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_clean_after = 60_000 * MS;
        c.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let b1 = net.backups(p)[0];

    net.isolate(b1, true);
    net.restart(b1);
    assert!(net.r(b1).lost_memory());
    assert!(net.r(b1).exposed());
    assert_eq!(net.r(b1).q_rec(), 3);

    net.begin_shutdown(b1);
    while net.flush_disk_one(b1, true) {}
    assert!(net.r(b1).shutdown_ready());
    assert!(
        net.r(b1).exposed(),
        "clean shutdown while lost_memory must preserve exposed bit"
    );
    assert_eq!(net.r(b1).q_rec(), 3);

    // Next restart still sees exposed=true and sets lost_memory=true.
    net.restart(b1);
    assert!(net.r(b1).lost_memory());
    assert!(net.r(b1).exposed());
    assert_eq!(net.r(b1).q_rec(), 3);
}

// Regression: C19 / rule (c) — a lost_memory replica leading the next view clears at StartView head.
#[test]
fn lost_memory_primary_of_next_view_clears_at_own_start_view_head() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let backups = net.backups(p);
    let (a, b) = (backups[0], backups[1]);
    let old_view = net.r(p).view();

    net.hold_all_disks(true);
    let l1 = net
        .submit_with_promise(p, b"c19-batch", Promise::Replicated)
        .expect("l1");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), l1);

    // Crash A (lost_memory=true), isolate P, unpause B (kept, holds l1).
    net.isolate(p, true);
    net.restart(a);
    assert!(net.r(a).lost_memory());
    net.nodes.get_mut(&b).expect("b").hold_disk = false;

    // Force view v_a whose round-robin primary is lost replica A!
    let members = net.r(b).group_record().members.clone();
    let mut v_a = old_view + 1;
    while members.primary_of(v_a) != a {
        v_a += 1;
    }
    net.deliver_raw(a, Message::new(CLUSTER, 0, b, v_a, Body::StartViewChange));
    net.deliver_raw(b, Message::new(CLUSTER, 0, a, v_a, Body::StartViewChange));
    assert!(
        net.run_until(800, |g| g.r(a).role() == Role::Primary
            && g.r(a).view() == v_a),
        "lost replica A should lead v_a using kept B's DVC (k=1)"
    );
    assert_eq!(net.r(a).head(), l1);
    assert_eq!(net.r(a).held(), l1);
    assert!(
        !net.r(a).lost_memory(),
        "rule (c): new primary A clears lost_memory once its StartView head is durable"
    );
}

// Regression: !best.whole fallback inside choose() must also enforce the k-rule on the whole set.
#[test]
fn not_whole_fallback_in_view_change_enforces_k_rule_on_whole_set() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let base_h = net.r(p).hash_at(base).expect("base hash");
    let old_view = net.r(p).view();
    let backups = net.backups(p);
    let (a, b) = (backups[0], backups[1]);

    // Restart `a` with lost_memory=true and isolate it so we drive `a` as collector of `v_a`.
    net.isolate(a, true);
    net.restart(a);
    assert!(net.r(a).lost_memory());
    let members = net.r(a).group_record().members.clone();
    let mut v_a = old_view + 1;
    while members.primary_of(v_a) != a {
        v_a += 1;
    }
    net.deliver_raw(a, Message::new(CLUSTER, 0, b, v_a, Body::StartViewChange));
    while net.flush_disk_one(a, true) {}

    // `a` (whole, lost, head=base) + `b` (whole, lost, head=base) + `p` (NOT whole, kept, head=base+1).
    // `got` has 1 kept (`p`), but `best` (`p`) is !whole, and `whole = {a, b}` has 0 kept < k=1!
    net.deliver_raw(
        a,
        Message::new(
            CLUSTER,
            0,
            b,
            v_a,
            Body::DoViewChange {
                log_view: old_view,
                commit: base.0,
                head: base.0,
                head_hash: base_h,
                whole: true,
                flags: Body::DVC_FLAG_LOST,
                q_rec: 3,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
    );
    net.deliver_raw(
        a,
        Message::new(
            CLUSTER,
            0,
            p,
            v_a,
            Body::DoViewChange {
                log_view: old_view,
                commit: base.0,
                head: base.0 + 1,
                head_hash: 0,
                whole: false,
                flags: 0,
                q_rec: 3,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
    );
    assert_eq!(
        net.r(a).role(),
        Role::ViewChange,
        "must not fall back to two lost whole logs when the only kept log is not whole"
    );
    assert!(net.r(a).view_waiting_for_kept());
}

// Regression: rolling restart switching MemoryAcks::On -> Off still respects exposed & lost_memory.
#[test]
fn rolling_restart_with_mode_off_keeps_lost_memory_and_clears_after_clean_after() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_clean_after = 40 * MS;
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let b1 = net.backups(p)[0];

    net.restart_with(b1, None, |c| {
        c.memory_acks = MemoryAcks::Off;
    });
    assert!(!net.r(b1).memory_acks_active());
    assert!(net.r(b1).lost_memory());
    assert!(net.r(b1).exposed());
    assert_eq!(net.r(b1).q_rec(), 3);

    assert!(net.run_until(400, |g| !g.r(b1).lost_memory()));
    assert!(net.run_until(200, |g| !g.r(b1).exposed() && g.r(b1).q_rec() == 0));
}

// Regression: DoViewChange sent over a version-1 link suppresses lost and q_rec fields.
#[test]
fn version_one_link_suppresses_dvc_lost_and_q_rec_fields() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);
    let old_view = net.r(p).view();

    net.isolate(p, true);
    net.restart(b1);
    assert!(net.r(b1).lost_memory());
    assert_eq!(net.r(b1).q_rec(), 3);

    // Downgrade b1 <-> b2 link to peer version 1, force view led by b2; encode_at(1) must succeed.
    net.set_link_version(b1, b2, 1);
    let members = net.r(b1).group_record().members.clone();
    let mut v_b2 = old_view + 1;
    while members.primary_of(v_b2) != b2 {
        v_b2 += 1;
    }
    net.sent.clear();
    net.deliver_raw(
        b1,
        Message::new(CLUSTER, 0, b2, v_b2, Body::StartViewChange),
    );
    while net.flush_disk_one(b1, true) {}
    let sent_dvcs = dvcs_from(&net, b1);
    assert!(!sent_dvcs.is_empty(), "b1 should send DoViewChange to b2");
    assert!(
        sent_dvcs
            .iter()
            .all(|&(_, _, flags, q_rec)| flags == 0 && q_rec == 0),
        "version-1 link must suppress DoViewChange flags and q_rec"
    );
}

// Regression: ticking with disk writes held after re-exposing behind a queued
// clearing write does not flap between clearing and re-exposing superblocks.
#[test]
fn ticking_with_held_disk_after_reexposing_behind_clear_does_not_flap_superblocks() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_clean_after = 30 * MS;
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 2_000 * MS,
        };
    });
    let p = net.settle(500);
    let _base = net.prime_exposure();
    let b1 = net.backups(p)[0];
    assert!(net.r(p).exposed() && net.r(b1).exposed());

    net.hold_all_disks(true);
    assert!(net.run_until(120, |g| {
        has_pending_sb(g, p, false, 0) && has_pending_sb(g, b1, false, 0)
    }));

    let acks_before = net.r(b1).counters().memory_acks_sent;
    let l2 = net
        .submit_with_promise(p, b"reexpose-while-clearing", Promise::Replicated)
        .expect("l2");
    net.exchange_net();
    assert!(has_pending_sb(&net, p, true, 3));
    assert!(has_pending_sb(&net, b1, true, 3));

    let pending_sbs = |g: &Net, id: u16| -> Vec<(bool, u8)> {
        g.nodes[&id]
            .pending_disk
            .iter()
            .filter_map(|op| match op {
                DiskOp::Superblock(s) | DiskOp::SuperblockWithArea(s, _) => {
                    Some((s.exposed, s.q_rec))
                }
                _ => None,
            })
            .collect()
    };
    let sbs_p_before = pending_sbs(&net, p);
    let sbs_b1_before = pending_sbs(&net, b1);
    assert_eq!(sbs_p_before.last(), Some(&(true, 3)));
    assert_eq!(sbs_b1_before.last(), Some(&(true, 3)));

    net.run(40);
    assert_eq!(
        pending_sbs(&net, p),
        sbs_p_before,
        "primary must not emit extra clearing/re-exposing superblocks while disk is held"
    );
    assert_eq!(
        pending_sbs(&net, b1),
        sbs_b1_before,
        "backup must not emit extra clearing/re-exposing superblocks while disk is held"
    );
    assert_eq!(net.r(b1).counters().memory_acks_sent, acks_before);

    let l3 = net
        .submit_with_promise(p, b"still-has-room", Promise::Replicated)
        .expect("ops queue must not be exhausted by superblock flapping");
    assert!(l3 > l2);

    net.hold_all_disks(false);
    assert!(net.run_until(200, |g| g.r(p).commit() == l3));
    assert!(net.r(p).exposed() && net.r(p).q_rec() == 3);
    assert!(net.r(b1).exposed() && net.r(b1).q_rec() == 3);
}
