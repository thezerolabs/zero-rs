//! Deterministic in-memory tests for incarnation changes, automatic and
//! operator waivers, collector incarnation-entry placement, receiver checks,
//! start truncation of trailing incarnation entries, membership isolation,
//! reader/snapshot base incarnation derivation, and mode transitions between
//! `Off`, `All`, and `Majority`.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use zero_rs_cluster::{
    AddressUse, BatchMark, Body, Boot, Config, DEFAULT_INCARNATION_AUTO_WINDOW_MS,
    DEFAULT_MAX_UNSYNCED_AGE, DEFAULT_MAX_UNSYNCED_BYTES, DiskDone, DiskOp, Found,
    FoundIncarnation, GroupArea, GroupRecord, IncarnationCause, MarkedHeader, Member,
    MemberAddress, MemberChange, MemberRole, MemoryAcks, MemoryQuorum, Message, OnLoss, Output,
    Replica, Role, Versions, batch_header_hash_for, check_replica_batch_mark,
    decode_replica_batch_header_mark, encode_incarnation_batch, encode_incarnation_entry_batch,
    parse_incarnation_batch_body,
};
use zr_core::record::{
    INCARNATION_BODY_LEN, INCARNATION_RECORD_LEN, IncarnationBody, RECORD_FLAG_INCARNATION,
    RecordView, RecordWriter, put_group_record, put_incarnation_record,
};
use zr_core::{Lsn, Nanos, Promise, Records, Refusal, RefusalCode, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::encode_batch;

const CLUSTER: u64 = 29;
const MS: Nanos = 1_000_000;
const V2: u16 = Versions::RELEASED.highest();

fn quick_base(c: &mut Config) {
    c.heartbeat = 10 * MS;
    c.election_timeout = 80 * MS;
    c.request_timeout = 20 * MS;
    c.scrub_interval = 0;
    c.commit_every = 1;
}

fn mem_on(quorum: MemoryQuorum) -> MemoryAcks {
    MemoryAcks::On {
        quorum,
        max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
        max_unsynced_age: DEFAULT_MAX_UNSYNCED_AGE,
    }
}

fn addr(node: u16) -> MemberAddress {
    MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 9200 + node))
        .expect("valid peer address")
}

fn make_member(node: u16, stint: u64) -> Member {
    Member {
        node,
        stint,
        addresses: vec![addr(node)],
    }
}

fn make_record_at(ts: u64, key: &[u8]) -> Records {
    let mut raw = Vec::new();
    let w = RecordWriter::begin(&mut raw, Timestamp(ts), None, None, key, b"ok");
    w.finish();
    let mut r = Records::new();
    r.push(&raw);
    r
}

fn make_multi_record_at(times_and_keys: &[(u64, &[u8])]) -> Records {
    let mut r = Records::new();
    for &(ts, key) in times_and_keys {
        let mut raw = Vec::new();
        let w = RecordWriter::begin(&mut raw, Timestamp(ts), None, None, key, b"ok");
        w.finish();
        r.push(&raw);
    }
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
    snaps: BTreeMap<u64, Bytes>,
    snap_staging: Vec<u8>,
}

impl MemStore {
    fn scan(&self) -> (Vec<Found>, Vec<FoundIncarnation>) {
        let mut found = Vec::new();
        let mut incs = Vec::new();
        for (&first, frame) in &self.batches {
            let (h, mark) =
                decode_replica_batch_header_mark(frame).expect("valid stored batch header");
            let intact = check_replica_batch_mark(frame).is_ok();
            found.push(Found {
                first,
                header: Some(h),
                intact,
                marked: mark.is_group(),
            });
            if mark.is_incarnation() {
                let body = parse_incarnation_batch_body(frame).ok().map(|(_, _, b)| b);
                incs.push(FoundIncarnation { first, body });
            }
        }
        (found, incs)
    }
}

struct Node {
    replica: Replica,
    store: MemStore,
    hold_disk: bool,
    pending_disk: VecDeque<DiskOp>,
    disk_log: Vec<DiskOp>,
    hand_outs: Vec<(u32, Bytes)>,
    installed: Vec<Lsn>,
    last_incarnation: u32,
    max_commit_mem: u64,
}

type TuneFn = Box<dyn Fn(u16, &mut Config)>;
type SnapshotNote = (Lsn, Timestamp, Vec<(u32, Lsn, u64)>);

struct Net {
    nodes: BTreeMap<u16, Node>,
    wire: VecDeque<(u16, u16, u16, Bytes)>,
    sent: Vec<(u16, u16, Message)>,
    cut: BTreeSet<(u16, u16)>,
    link_versions: BTreeMap<(u16, u16), u16>,
    drop_start_view_to: BTreeSet<u16>,
    now: Nanos,
    wall_ms: u64,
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
            drop_start_view_to: BTreeSet::new(),
            now: 1_000 * MS,
            wall_ms: 100_000,
            seed: 1201,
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
            let mut replica = Replica::new(cfg, boot, net.now, &mut out).expect("replica boots");
            replica.set_wall(net.wall_ms);
            let max_commit_mem = replica.commit_mem().0;
            net.nodes.insert(
                id,
                Node {
                    replica,
                    store: MemStore {
                        superblock: Some(sb),
                        area: None,
                        batches: BTreeMap::new(),
                        snaps: BTreeMap::new(),
                        snap_staging: Vec::new(),
                    },
                    hold_disk: false,
                    pending_disk: VecDeque::new(),
                    disk_log: Vec::new(),
                    hand_outs: Vec::new(),
                    installed: Vec::new(),
                    last_incarnation: 0,
                    max_commit_mem,
                },
            );
            net.ingest(id, out);
        }
        net
    }

    fn set_wall_all(&mut self, wall_ms: u64) {
        self.wall_ms = wall_ms;
        for node in self.nodes.values_mut() {
            node.replica.set_wall(wall_ms);
        }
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
        let mut replica = Replica::new(cfg, boot, self.now, &mut out).expect("learner boots");
        replica.set_wall(self.wall_ms);
        self.nodes.insert(
            node_id,
            Node {
                replica,
                store: MemStore {
                    superblock: Some(sb),
                    area: Some(area),
                    batches: BTreeMap::new(),
                    snaps: BTreeMap::new(),
                    snap_staging: Vec::new(),
                },
                hold_disk: false,
                pending_disk: VecDeque::new(),
                disk_log: Vec::new(),
                hand_outs: Vec::new(),
                installed: Vec::new(),
                last_incarnation: 0,
                max_commit_mem: 0,
            },
        );
        self.ingest(node_id, out);
    }

    fn restart_with(
        &mut self,
        id: u16,
        note: Option<SnapshotNote>,
        edit_cfg: impl FnOnce(&mut Config),
    ) {
        let (store, mut cfg) = {
            let n = self.nodes.get(&id).expect("node exists");
            (n.store.clone(), n.replica.config().clone())
        };
        self.seed += 17;
        cfg.seed = self.seed;
        edit_cfg(&mut cfg);
        let (batches, incs) = store.scan();
        let boot = Boot {
            superblock: store.superblock,
            area: store.area.clone(),
            batches,
            repairs: true,
        };
        let mut out = Vec::new();
        let mut replica = Replica::new_with_incarnations(cfg, boot, &incs, self.now, &mut out)
            .expect("replica restarts");
        replica.set_wall(self.wall_ms);
        if let Some((lsn, ts, list)) = note {
            replica.note_time(lsn, ts, &list);
        }
        let max_commit_mem = replica.commit_mem().0;
        let last_incarnation = replica.incarnation();
        self.nodes.insert(
            id,
            Node {
                replica,
                store,
                hold_disk: false,
                pending_disk: VecDeque::new(),
                disk_log: Vec::new(),
                hand_outs: Vec::new(),
                installed: Vec::new(),
                last_incarnation,
                max_commit_mem,
            },
        );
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
        let inc = n.replica.incarnation();
        assert!(commit_mem >= commit, "node {id}: commit_mem < commit");
        assert!(readable <= commit, "node {id}: readable > commit");
        if inc == n.last_incarnation {
            // `commit_mem` never falls backward unless cutting across an
            // incarnation entry (which advances `inc` right after the cut).
            n.max_commit_mem = n.max_commit_mem.max(commit_mem);
        } else {
            n.last_incarnation = inc;
            n.max_commit_mem = commit_mem;
        }
        if let Some(sb) = n.store.superblock {
            if !sb.recovering {
                assert!(sb.commit_lsn.0 <= commit, "node {id}: sb.commit > commit");
            }
            assert_eq!(sb.exposed, sb.q_rec != 0, "node {id}: bad sb exposure");
            assert!(
                !(sb.incarnation == 0 && sb.incarnation_at != 0),
                "node {id}: incarnation_at set with incarnation 0"
            );
        }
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
                Output::Installed { lsn } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node exists")
                        .installed
                        .push(lsn);
                }
                Output::Committed { .. }
                | Output::ReadReady { .. }
                | Output::ReadFailed { .. }
                | Output::Role { .. }
                | Output::Members { .. }
                | Output::Proposed { .. }
                | Output::Retired { .. } => {}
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
                    assert!(!(state.incarnation == 0 && state.incarnation_at != 0));
                    node.store.superblock = Some(state);
                    DiskDone::Done
                }
                DiskOp::SuperblockWithArea(state, area) => {
                    assert_eq!(state.exposed, state.q_rec != 0);
                    assert!(!(state.incarnation == 0 && state.incarnation_at != 0));
                    node.store.superblock = Some(state);
                    node.store.area = Some(area);
                    DiskDone::Done
                }
                DiskOp::Release { upto } => {
                    node.store.batches = node.store.batches.split_off(&(upto + 1));
                    DiskDone::Done
                }
                DiskOp::SnapRead { lsn, offset, len } => {
                    if let Some(blob) = node.store.snaps.get(&lsn) {
                        let start = (offset as usize).min(blob.len());
                        let end = start.saturating_add(len).min(blob.len());
                        DiskDone::Chunk {
                            total: blob.len() as u64,
                            bytes: blob.slice(start..end),
                        }
                    } else {
                        DiskDone::Chunk {
                            total: 0,
                            bytes: Bytes::new(),
                        }
                    }
                }
                DiskOp::SnapWrite { offset, bytes } => {
                    if offset == 0 {
                        node.store.snap_staging.clear();
                    }
                    node.store.snap_staging.extend_from_slice(&bytes);
                    DiskDone::Done
                }
                DiskOp::SnapInstall { lsn, len } => {
                    assert_eq!(node.store.snap_staging.len() as u64, len);
                    let data = Bytes::from(std::mem::take(&mut node.store.snap_staging));
                    node.store.snaps.insert(lsn, data);
                    DiskDone::Done
                }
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

    fn flush_disk_all(&mut self, id: u16, force: bool) {
        while self.flush_disk_one(id, force) {}
    }

    fn deliver_one(&mut self) -> bool {
        let Some((from, to, ver, bytes)) = self.wire.pop_front() else {
            return false;
        };
        if self.cut.contains(&(from, to)) || !self.nodes.contains_key(&to) {
            return true;
        }
        let msg = Message::decode_at(ver, &bytes).expect("decode message");
        if self.drop_start_view_to.contains(&to) && matches!(msg.body, Body::StartView { .. }) {
            return true;
        }
        let now = self.now;
        let mut out = Vec::new();
        self.nodes
            .get_mut(&to)
            .expect("node exists")
            .replica
            .receive(now, msg, &mut out);
        self.ingest(to, out);
        true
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

    fn drain_disks(&mut self) -> bool {
        let mut did = false;
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for id in ids {
            while self.flush_disk_one(id, false) {
                did = true;
            }
        }
        did
    }

    fn drain(&mut self) {
        for _ in 0..4000 {
            let d = self.drain_disks();
            let w = self.deliver_one();
            if !d && !w {
                return;
            }
        }
        panic!("network did not quiesce");
    }

    fn tick(&mut self, step: Nanos) {
        self.now += step;
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for id in ids {
            let mut out = Vec::new();
            self.nodes
                .get_mut(&id)
                .expect("node exists")
                .replica
                .tick(self.now, &mut out);
            self.ingest(id, out);
        }
    }

    fn step_ms(&mut self, ms: u64) {
        for _ in 0..(ms / 10).max(1) {
            self.drain();
            self.tick(10 * MS);
            self.drain();
        }
    }

    fn leader(&self) -> Option<u16> {
        let mut leaders: Vec<u16> = self
            .nodes
            .iter()
            .filter(|(_, n)| n.replica.role() == Role::Primary)
            .map(|(&id, _)| id)
            .collect();
        if leaders.len() == 1 {
            leaders.pop()
        } else {
            leaders
                .into_iter()
                .max_by_key(|&id| self.nodes[&id].replica.view())
        }
    }

    fn elect(&mut self) -> u16 {
        for _ in 0..300 {
            self.drain();
            if let Some(p) = self.leader() {
                let v = self.r(p).view();
                let ready = self
                    .nodes
                    .values()
                    .filter(|n| n.replica.role() == Role::Backup && n.replica.view() == v)
                    .count();
                if ready >= 1 {
                    return p;
                }
            }
            self.tick(10 * MS);
        }
        panic!("no leader elected");
    }

    fn submit_at(
        &mut self,
        id: u16,
        ts: u64,
        key: &[u8],
        promise: Promise,
    ) -> Result<Lsn, Refusal> {
        let recs = make_record_at(ts, key);
        let mut out = Vec::new();
        let res = self
            .nodes
            .get_mut(&id)
            .expect("node exists")
            .replica
            .submit_with_promise(&recs, promise, &mut out);
        self.ingest(id, out);
        res
    }

    fn record_snapshot(&mut self, id: u16, lsn: u64, ts: u64, list: &[(u32, Lsn, u64)]) {
        let n = self.nodes.get_mut(&id).expect("node exists");
        n.store
            .snaps
            .insert(lsn, Bytes::from(format!("snap-{lsn}")));
        n.replica.snapshot_saved(Lsn(lsn));
        n.replica.note_time(Lsn(lsn), Timestamp(ts), list);
    }

    fn release(&mut self, id: u16, upto: u64) {
        let now = self.now;
        let mut out = Vec::new();
        self.nodes
            .get_mut(&id)
            .expect("node exists")
            .replica
            .release(now, Lsn(upto), &mut out);
        self.ingest(id, out);
    }

    fn accept_loss(&mut self, id: u16) -> Result<(), Refusal> {
        let now = self.now;
        let mut out = Vec::new();
        let res = self
            .nodes
            .get_mut(&id)
            .expect("node exists")
            .replica
            .accept_loss(now, &mut out);
        self.ingest(id, out);
        res
    }

    fn expose_and_mem_commit(&mut self, ts: u64) -> (u16, u64, u64) {
        let p = self.elect();
        let base_lsn = self
            .submit_at(p, ts, b"durable", Promise::Replicated)
            .expect("submit durable")
            .0;
        self.step_ms(120);
        for (&id, n) in &self.nodes {
            if n.replica.members().role == MemberRole::Member {
                assert!(n.replica.exposed(), "node {id} should be exposed");
                assert!(n.replica.commit().0 >= base_lsn);
            }
        }
        self.hold_all_disks(true);
        let mem_lsn = self
            .submit_at(p, ts + 10, b"mem-only", Promise::Replicated)
            .expect("submit mem")
            .0;
        self.drain();
        assert_eq!(self.r(p).commit().0, base_lsn);
        assert_eq!(self.r(p).commit_mem().0, mem_lsn);
        (p, base_lsn, mem_lsn)
    }
}

#[test]
fn with_every_replica_present_and_k_unmet_a_new_incarnation_starts_at_the_best_durable_log() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    net.set_wall_all(500_000);
    let (_p, durable, mem) = net.expose_and_mem_commit(1_000);
    assert_eq!(durable, 1);
    assert_eq!(mem, 2);

    // Flush the second batch only to node 2's disk before power cut so node 2 holds head=2.
    net.flush_disk_all(2, true);
    let best_hash = net.r(2).hash_at(Lsn(2)).expect("hash at 2");
    for id in [0, 1, 2] {
        net.restart(id);
        assert!(net.r(id).lost_memory());
    }

    net.step_ms(400);
    let leader = net.leader().expect("new leader formed automatically");
    assert_eq!(net.r(leader).incarnation(), 1);
    assert_eq!(net.r(leader).incarnation_at_ms(), 500_000);
    // Boundary H_0 is node 2's durable head 2, so entry sits at LSN 3.
    let frame = net.nodes[&leader]
        .store
        .batches
        .get(&3)
        .expect("incarnation entry at 3");
    let (h, at, body) = parse_incarnation_batch_body(frame).expect("valid incarnation batch");
    assert_eq!(h.first, Lsn(3));
    assert_eq!(at, Timestamp(1_010));
    assert_eq!(body.incarnation, 1);
    assert_eq!(body.boundary, Lsn(2));
    assert_eq!(body.hash, best_hash);
    assert_eq!(body.decided_at, 500_000);
    for id in [0, 1, 2] {
        assert_eq!(net.r(id).incarnation(), 1, "node {id} should be at inc 1");
        assert!(
            !net.r(id).exposed(),
            "node {id} cleared exposed with log view"
        );
        assert_eq!(net.r(id).commit(), Lsn(3));
    }
}

#[test]
fn the_boundary_of_a_new_incarnation_is_at_or_above_every_durable_commit_point() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Automatic;
    });
    let p = net.elect();
    for i in 1..=3u64 {
        net.submit_at(p, 2_000 + i * 10, b"d", Promise::Replicated)
            .unwrap();
    }
    net.step_ms(120);
    let durable_hash = net.r(p).hash_at(Lsn(3)).unwrap();
    // Hold disks on all nodes, append a durable request at 4 flushed to quorum {0, 1} only.
    net.hold_all_disks(true);
    net.submit_at(p, 2_040, b"d4", Promise::Durable).unwrap();
    net.drain();
    net.flush_disk_all(0, true);
    net.flush_disk_all(1, true);
    net.drain();
    assert_eq!(net.r(p).commit(), Lsn(4));
    let h4 = net.r(p).hash_at(Lsn(4)).unwrap();

    // Append an unsynced replicated batch at 5 (only in memory).
    net.submit_at(p, 2_050, b"m5", Promise::Replicated).unwrap();
    net.drain();
    assert_eq!(net.r(p).commit_mem(), Lsn(5));
    assert_eq!(net.r(p).commit(), Lsn(4));

    // Crash all 3 (batch 5 lost on every disk; batch 4 durable on 0 and 1).
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let p2 = net.leader().expect("incarnation formed");
    assert_eq!(net.r(p2).incarnation(), 1);
    let changes = net.r(p2).incarnation_changes();
    assert_eq!(changes.len(), 1);
    assert!(changes[0].boundary >= Lsn(4));
    assert_eq!(changes[0].boundary, Lsn(4));
    assert_eq!(changes[0].boundary_hash, h4);
    assert_eq!(net.r(p2).hash_at(Lsn(3)), Some(durable_hash));
    assert_eq!(net.r(p2).hash_at(Lsn(4)), Some(h4));
}

#[test]
fn a_replicas_incarnation_is_its_logs_and_changes_only_with_an_entry_its_log_takes_or_cuts() {
    // Part A: live returning replica with commit_mem > H_0 cuts old-incarnation
    // tail and advances only when it takes the incarnation entry into its log.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Operator;
    });
    let (p, durable, mem) = net.expose_and_mem_commit(3_000);
    assert_eq!((durable, mem), (1, 2));
    // Isolate live leader `p` while it holds commit=1, commit_mem=2, head=2.
    net.isolate(p, true);
    let others: Vec<u16> = [0, 1, 2].into_iter().filter(|&id| id != p).collect();
    for &id in &others {
        net.restart(id);
    }
    net.step_ms(400);
    for &id in &others {
        net.accept_loss(id).expect("past 4 * election_timeout");
    }
    net.step_ms(400);
    let new_p = others
        .iter()
        .copied()
        .find(|&id| net.r(id).role() == Role::Primary)
        .expect("new primary among others");
    assert_eq!(net.r(new_p).incarnation(), 1);
    assert_eq!(net.r(p).incarnation(), 0);
    assert_eq!(net.r(p).commit_mem(), Lsn(2));

    // Heal `p` and release its disk: `p` cuts its old batch 2, takes inc-1 entry at 2.
    net.nodes.get_mut(&p).unwrap().hold_disk = false;
    net.isolate(p, false);
    net.step_ms(300);
    assert_eq!(net.r(p).incarnation(), 1);
    assert_eq!(net.r(p).hash_at(Lsn(2)), net.r(new_p).hash_at(Lsn(2)));

    // Part B: bogus StartView incarnation cross-check halts the backup as damaged.
    let view = net.r(new_p).view();
    let head = net.r(new_p).head().0;
    let commit = net.r(new_p).commit().0;
    net.deliver_raw(
        p,
        Message::new(
            CLUSTER,
            0,
            new_p,
            view,
            Body::StartView {
                commit,
                head,
                incarnation: 9,
                incarnation_at: 999_999,
            },
        ),
    );
    net.drain();
    assert_eq!(net.r(p).role(), Role::Stopped);
    assert_eq!(net.r(p).incarnation(), 1);
    assert_eq!(net.accept_loss(p).unwrap_err().code, RefusalCode::Stopped);

    // Part C: bogus RecoveryResponse incarnation cross-check halts an unanchored peer.
    let mut rnet = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
    });
    let rp = rnet.elect();
    rnet.submit_at(rp, 100, b"a", Promise::Durable).unwrap();
    rnet.step_ms(100);
    let victim = (0..3).find(|&id| id != rp).unwrap();
    let helper = (0..3).find(|&id| id != rp && id != victim).unwrap();
    rnet.nodes.get_mut(&victim).unwrap().store.superblock = None;
    rnet.isolate(victim, true);
    rnet.restart(victim);
    assert_eq!(rnet.r(victim).role(), Role::Recovering);
    let nonce = rnet
        .sent
        .iter()
        .rev()
        .find_map(|(from, _, m)| {
            (*from == victim).then_some(&m.body).and_then(|b| match *b {
                Body::Recovery { nonce } => Some(nonce),
                _ => None,
            })
        })
        .expect("recovery nonce");
    let rv = rnet.r(rp).view();
    let rh = rnet.r(rp).head().0;
    let rc = rnet.r(rp).commit().0;
    let rhash = rnet.r(rp).hash_at(Lsn(rh)).unwrap();
    rnet.deliver_raw(
        victim,
        Message::new(
            CLUSTER,
            0,
            helper,
            rv,
            Body::RecoveryResponse {
                nonce,
                commit: rc,
                head: rh,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: rv,
                head_hash: rhash,
            },
        ),
    );
    rnet.deliver_raw(
        victim,
        Message::new(
            CLUSTER,
            0,
            rp,
            rv,
            Body::RecoveryResponse {
                nonce,
                commit: rc,
                head: rh,
                incarnation: 4,
                incarnation_at: 123,
                normal: true,
                log_view: rv,
                head_hash: rhash,
            },
        ),
    );
    rnet.isolate(victim, false);
    rnet.step_ms(120);
    assert_eq!(rnet.r(victim).role(), Role::Stopped);
}

#[test]
fn no_memory_acknowledgement_is_given_in_a_new_incarnation_before_its_entry_is_durably_committed() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Automatic;
    });
    net.expose_and_mem_commit(4_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    // Wait until a collector becomes primary with incarnation entry at LSN 2,
    // holding backup disks so entry 2 cannot commit durably yet.
    let mut primary = None;
    for _ in 0..200 {
        net.drain_disks();
        let _ = net.deliver_one();
        if let Some(p) = net.leader() {
            primary = Some(p);
            for id in [0, 1, 2] {
                if id != p {
                    net.nodes.get_mut(&id).unwrap().hold_disk = true;
                }
            }
            break;
        }
        if net.wire.is_empty() {
            net.tick(10 * MS);
        }
    }
    let p = primary.expect("collector became primary");
    assert_eq!(net.r(p).incarnation(), 1);
    assert_eq!(net.r(p).head(), Lsn(2));
    assert_eq!(net.r(p).commit(), Lsn(1));

    // Submit a Replicated batch at LSN 3 while incarnation entry 2 is uncommitted.
    net.sent.clear();
    let lsn3 = net
        .submit_at(p, 4_020, b"after-inc", Promise::Replicated)
        .expect("R2 ignores incarnation entry")
        .0;
    assert_eq!(lsn3, 3);
    net.drain();

    // Primary sent want = 0, did not set exposed, and commit_mem stayed at commit (1).
    let prepare_want = net
        .sent
        .iter()
        .find_map(|(from, _, m)| {
            (*from == p).then_some(&m.body).and_then(|b| match *b {
                Body::Prepare { want, .. } => Some(want),
                _ => None,
            })
        })
        .expect("prepare emitted");
    assert_eq!(prepare_want, 0);
    assert_eq!(net.r(p).commit(), Lsn(1));
    assert_eq!(net.r(p).commit_mem(), Lsn(1));
    assert!(!net.r(p).exposed());

    // Once backup disks drain and entry 2 is durably committed, memory acks work again.
    net.hold_all_disks(false);
    net.step_ms(120);
    assert!(net.r(p).commit() >= Lsn(3));
    net.submit_at(p, 4_030, b"expose", Promise::Replicated)
        .unwrap();
    net.step_ms(120);
    net.hold_all_disks(true);
    let lsn5 = net
        .submit_at(p, 4_040, b"fast", Promise::Replicated)
        .unwrap()
        .0;
    net.drain();
    assert_eq!(net.r(p).commit_mem().0, lsn5);
    assert!(net.r(p).commit().0 < lsn5);
}

#[test]
fn the_operators_word_waives_k_only_when_restart_quorum_do_view_changes_of_one_view_carry_it() {
    // Sub-case A: default restart_quorum (f + 1 = 2 on 3 nodes).
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Operator;
    });
    let p = net.elect();
    assert_eq!(
        net.accept_loss(p).unwrap_err().code,
        RefusalCode::Forbidden,
        "refused in Normal status"
    );
    net.expose_and_mem_commit(5_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    // Immediately after restart: before 4 * election_timeout (320 ms).
    net.step_ms(100);
    assert_eq!(net.accept_loss(0).unwrap_err().code, RefusalCode::TooEarly);

    // Advance past 4 * election_timeout.
    net.step_ms(300);
    // Single stray command on one replica waives nothing.
    net.accept_loss(0).expect("single replica accepts command");
    assert!(net.r(0).accept_loss_set());
    net.step_ms(200);
    assert!(
        net.leader().is_none(),
        "single accept_loss must not waive k"
    );
    assert_eq!(net.r(0).incarnation(), 0);

    // Restart clears volatile accept_loss.
    net.restart(0);
    assert!(!net.r(0).accept_loss_set());
    net.step_ms(400);

    // Sub-case B: custom restart_quorum = 3 waits until all 3 carry accept_loss.
    let mut net3 = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Operator;
        c.restart_quorum = Some(3);
    });
    net3.expose_and_mem_commit(6_000);
    for id in [0, 1, 2] {
        net3.restart(id);
    }
    net3.step_ms(400);
    net3.accept_loss(0).unwrap();
    net3.accept_loss(1).unwrap();
    net3.step_ms(200);
    assert!(
        net3.leader().is_none(),
        "2 of 3 must not waive when restart_quorum is 3"
    );
    net3.accept_loss(2).unwrap();
    net3.step_ms(300);
    let leader3 = net3.leader().expect("all 3 accept_loss waives k");
    assert_eq!(net3.r(leader3).incarnation(), 1);
    assert_eq!(
        net3.r(leader3).incarnation_changes()[0].cause,
        IncarnationCause::Operator
    );
    // Entering Normal status clears volatile accept_loss.
    for id in [0, 1, 2] {
        assert!(!net3.r(id).accept_loss_set());
    }
}

#[test]
fn an_incarnation_change_no_backup_declared_is_abandoned_by_a_later_view_without_its_collector() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Operator;
    });
    let p = net.elect();
    net.submit_at(p, 7_000, b"seed", Promise::Replicated)
        .unwrap();
    net.step_ms(120);
    // Isolate node 2 while it keeps its memory.
    net.isolate(2, true);
    // Crash nodes 0 and 1 with exposure set so both lose memory.
    net.restart(0);
    net.restart(1);
    net.step_ms(400);
    net.accept_loss(0).unwrap();
    net.accept_loss(1).unwrap();

    // Run until collector among {0, 1} becomes primary in incarnation 1, BEFORE
    // its peer declares the new view.
    let mut collector = None;
    for _ in 0..300 {
        net.drain_disks();
        let _ = net.deliver_one();
        if let Some(c) = [0u16, 1]
            .into_iter()
            .find(|&id| net.r(id).role() == Role::Primary)
        {
            collector = Some(c);
            break;
        }
        if net.wire.is_empty() {
            net.tick(10 * MS);
        }
    }
    let collector = collector.expect("collector entered primary with inc 1");
    let collector_view = net.r(collector).view();
    let peer = if collector == 0 { 1 } else { 0 };
    assert_eq!(net.r(collector).incarnation(), 1);
    assert_eq!(net.r(collector).log_view(), collector_view);
    assert_eq!(net.r(peer).incarnation(), 0);

    // Isolate collector immediately (dropping any StartView it emitted) and reconnect peer + 2.
    net.wire.retain(|&(src, _, _, _)| src != collector);
    net.isolate(collector, true);
    net.cut_pair(peer, 2, false);
    net.step_ms(500);

    // Node 2 kept memory (k = 1 satisfied), so {peer, 2} form a higher view in incarnation 0.
    let new_p = [peer, 2]
        .into_iter()
        .find(|&id| net.r(id).role() == Role::Primary)
        .expect("{peer, 2} formed view without collector");
    assert_eq!(net.r(new_p).incarnation(), 0);
    assert!(net.r(new_p).view() > collector_view);
    assert!(net.r(new_p).log_view() > net.r(collector).log_view());

    // Collector returns and follows the new view, cutting its abandoned incarnation-1 entry.
    net.isolate(collector, false);
    net.step_ms(400);
    assert_eq!(net.r(collector).incarnation(), 0);
    assert_eq!(
        net.nodes[&collector]
            .store
            .superblock
            .expect("sb")
            .incarnation,
        0
    );
}

#[test]
fn the_log_is_chosen_by_log_view_whatever_the_incarnation() {
    // Sub-case A: higher log_view (inc 0) beats lower log_view (inc 5) even with lower head.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
    });
    net.isolate(0, true);
    // Hold node 0's disk while raising to view 3 so both peer DVCs arrive before `choose` runs.
    net.nodes.get_mut(&0).unwrap().hold_disk = true;
    let target_view = 3u64;
    net.deliver_raw(
        0,
        Message::new(CLUSTER, 0, 1, target_view, Body::StartViewChange),
    );
    net.deliver_raw(
        0,
        Message::new(CLUSTER, 0, 2, target_view, Body::StartViewChange),
    );
    assert_eq!(net.r(0).view(), target_view);
    assert_eq!(net.r(0).role(), Role::ViewChange);

    net.deliver_raw(
        0,
        Message::new(
            CLUSTER,
            0,
            1,
            target_view,
            Body::DoViewChange {
                log_view: 1,
                commit: 0,
                head: 5,
                head_hash: 0x5555,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 5,
                incarnation_at: 50_000,
            },
        ),
    );
    net.deliver_raw(
        0,
        Message::new(
            CLUSTER,
            0,
            2,
            target_view,
            Body::DoViewChange {
                log_view: 2,
                commit: 0,
                head: 2,
                head_hash: 0x2222,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
    );
    net.sent.clear();
    net.flush_disk_all(0, true);
    let asked_node2 = net.sent.iter().any(|&(from, to, ref m)| {
        from == 0 && to == 2 && matches!(m.body, Body::HeadersRequest { .. })
    });
    let asked_node1 = net.sent.iter().any(|&(from, to, ref m)| {
        from == 0 && to == 1 && matches!(m.body, Body::HeadersRequest { .. })
    });
    assert!(
        asked_node2 && !asked_node1,
        "must choose higher log_view (node 2) regardless of incarnation"
    );
    assert_eq!(net.r(0).incarnation(), 0);

    // Sub-case B: equal log_view -> higher head (inc 0) beats lower head (inc 7).
    let mut net2 = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
    });
    net2.isolate(0, true);
    net2.nodes.get_mut(&0).unwrap().hold_disk = true;
    let tv = 3u64;
    net2.deliver_raw(0, Message::new(CLUSTER, 0, 1, tv, Body::StartViewChange));
    net2.deliver_raw(0, Message::new(CLUSTER, 0, 2, tv, Body::StartViewChange));
    net2.deliver_raw(
        0,
        Message::new(
            CLUSTER,
            0,
            1,
            tv,
            Body::DoViewChange {
                log_view: 1,
                commit: 0,
                head: 1,
                head_hash: 0x1111,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 7,
                incarnation_at: 70_000,
            },
        ),
    );
    net2.deliver_raw(
        0,
        Message::new(
            CLUSTER,
            0,
            2,
            tv,
            Body::DoViewChange {
                log_view: 1,
                commit: 0,
                head: 4,
                head_hash: 0x4444,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
    );
    net2.sent.clear();
    net2.flush_disk_all(0, true);
    let asked_peer2 = net2.sent.iter().any(|&(from, to, ref m)| {
        from == 0 && to == 2 && matches!(m.body, Body::HeadersRequest { .. })
    });
    let asked_peer1 = net2.sent.iter().any(|&(from, to, ref m)| {
        from == 0 && to == 1 && matches!(m.body, Body::HeadersRequest { .. })
    });
    assert!(
        asked_peer2 && !asked_peer1,
        "higher head must win over higher incarnation"
    );
}

#[test]
fn the_incarnation_entry_is_placed_by_the_collector_alone_in_its_batch_with_its_own_mark_and_record_kind()
 {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    let p = net.elect();

    // Primary refuses any client/caller submission containing an incarnation record.
    let mut raw_inc = Vec::new();
    put_incarnation_record(
        &mut raw_inc,
        Timestamp(10),
        IncarnationBody {
            incarnation: 1,
            boundary: Lsn(0),
            hash: 0,
            decided_at: 100,
        },
    )
    .unwrap();
    assert_eq!(raw_inc.len(), INCARNATION_RECORD_LEN);
    assert_eq!(raw_inc[0], 1);
    assert_eq!(raw_inc[1], RECORD_FLAG_INCARNATION);
    let mut forged = Records::new();
    forged.push(&raw_inc);
    let mut out = Vec::new();
    let err = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit(&forged, &mut out)
        .unwrap_err();
    assert_eq!(err.code, RefusalCode::Forbidden);

    // Ordinary ASCII payload whose byte 1 happens to have bit 4 set is NOT rejected.
    let mut ascii = Records::new();
    ascii.push(b"payload");
    // Submit only a valid RecordWriter batch on the live cluster so later collector timestamp works.
    assert!(net.r(p).head() == Lsn(0));
    let mut test_net = Net::new(&[0, 1, 2], |_| {});
    let tp = test_net.elect();
    let mut tout = Vec::new();
    assert!(
        test_net
            .nodes
            .get_mut(&tp)
            .unwrap()
            .replica
            .submit(&ascii, &mut tout)
            .is_ok()
    );

    // Trigger collector incarnation entry and inspect its WAL batch mark, hash, and record kind.
    net.set_wall_all(777_000);
    net.expose_and_mem_commit(8_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let leader = net.leader().expect("incarnation formed");
    let frame = net.nodes[&leader]
        .store
        .batches
        .get(&2)
        .expect("incarnation entry at 2");
    let (h, mark) = check_replica_batch_mark(frame).expect("valid marked frame");
    assert_eq!(mark, BatchMark::Incarnation);
    assert_eq!(h.count, 1);
    assert_eq!(h.body_len as usize, 4 + INCARNATION_RECORD_LEN);
    // Bit 30 distinguishes the incarnation chain hash from both Plain and Group hashes.
    let inc_hash = batch_header_hash_for(&h, BatchMark::Incarnation);
    assert_ne!(inc_hash, batch_header_hash_for(&h, BatchMark::Plain));
    assert_ne!(inc_hash, batch_header_hash_for(&h, BatchMark::Group));
    assert_eq!(net.r(leader).hash_at(Lsn(2)), Some(inc_hash));

    // Record body is exactly 28 bytes under version 1, flag bit 4 alone.
    let rec_bytes = &frame[frame.len() - INCARNATION_RECORD_LEN..];
    assert_eq!(rec_bytes[0], 1);
    assert_eq!(rec_bytes[1], RECORD_FLAG_INCARNATION);
    assert_eq!(
        u16::from_le_bytes([rec_bytes[10], rec_bytes[11]]) as usize,
        INCARNATION_BODY_LEN
    );
    let view = RecordView::parse(rec_bytes).expect("parses");
    assert_eq!(view.incarnation.unwrap().decided_at, 777_000);
    assert!(view.body.is_none());
    assert!(view.system.is_none());
}

#[test]
fn the_incarnation_entry_carries_the_time_of_the_last_record_before_it_or_of_the_snapshot_at_the_boundary()
 {
    // Part A: multi-record batch before boundary -> takes last record's timestamp on cache miss.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    let p = net.elect();
    let multi = make_multi_record_at(&[(1_111, b"k1"), (2_222, b"k2"), (9_876, b"k3")]);
    let mut out = Vec::new();
    let last = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit_with_promise(&multi, Promise::Replicated, &mut out)
        .unwrap();
    net.ingest(p, out);
    assert_eq!(last, Lsn(3));
    net.step_ms(120);

    // Restart all 3 so every node's in-memory batch cache is empty (forces DiskOp::Read!).
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let p2 = net
        .leader()
        .expect("collector read boundary time from disk");
    assert_eq!(net.r(p2).incarnation(), 1);
    let did_read = net.nodes[&p2]
        .disk_log
        .iter()
        .any(|op| matches!(op, DiskOp::Read { first: 1 }));
    assert!(did_read, "collector must issue DiskOp::Read on cache miss");
    let frame = net.nodes[&p2].store.batches.get(&4).expect("entry at 4");
    let (_, at, body) = parse_incarnation_batch_body(frame).unwrap();
    assert_eq!(at, Timestamp(9_876));
    assert_eq!(body.boundary, Lsn(3));

    // Part B: empty log above snapshot base -> takes snapshot's noted time.
    let mut snet = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
        c.catch_up_room = Some(0);
    });
    let sp = snet.elect();
    snet.submit_at(sp, 55_555, b"snap", Promise::Replicated)
        .unwrap();
    snet.step_ms(120);
    for id in [0, 1, 2] {
        snet.record_snapshot(id, 1, 55_555, &[]);
        snet.release(id, 1);
    }
    snet.step_ms(80);
    for id in [0, 1, 2] {
        assert_eq!(snet.r(id).base(), Lsn(1));
        assert_eq!(snet.r(id).head(), Lsn(1));
        snet.restart_with(id, Some((Lsn(1), Timestamp(55_555), vec![])), |_| {});
    }
    snet.step_ms(400);
    let sp2 = snet.leader().expect("collector used snapshot note_time");
    let frame = snet.nodes[&sp2].store.batches.get(&2).expect("entry at 2");
    let (_, at, body) = parse_incarnation_batch_body(frame).unwrap();
    assert_eq!(at, Timestamp(55_555));
    assert_eq!(body.boundary, Lsn(1));
}

#[test]
fn a_batch_with_the_incarnation_mark_that_fails_its_check_is_taken_as_damaged() {
    // Sub-case A: valid WAL frame with BATCH_FLAG_INCARNATION carrying a plain record body.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
    });
    let p = net.elect();
    let backup = (0..3).find(|&id| id != p).unwrap();
    let view = net.r(p).view();
    let mut plain_rec = Vec::new();
    RecordWriter::begin(&mut plain_rec, Timestamp(10), None, None, b"k", b"v").finish();
    let mut bad_frame = Vec::new();
    encode_incarnation_batch(&mut bad_frame, Lsn(1), view, 0, &plain_rec);
    net.deliver_raw(
        backup,
        Message::new(
            CLUSTER,
            0,
            p,
            view,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: Bytes::from(bad_frame),
            },
        ),
    );
    net.drain();
    assert_eq!(net.r(backup).role(), Role::Stopped);

    // Sub-case B: structurally valid incarnation batch whose number skips from 0 to 2.
    let mut net2 = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
    });
    let p2 = net2.elect();
    let b2 = (0..3).find(|&id| id != p2).unwrap();
    let v2 = net2.r(p2).view();
    let mut skip_frame = Vec::new();
    encode_incarnation_entry_batch(
        &mut skip_frame,
        1,
        v2,
        0,
        Timestamp(0),
        IncarnationBody {
            incarnation: 2,
            boundary: Lsn(0),
            hash: 0,
            decided_at: 100,
        },
    )
    .unwrap();
    net2.deliver_raw(
        b2,
        Message::new(
            CLUSTER,
            0,
            p2,
            v2,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: Bytes::from(skip_frame),
            },
        ),
    );
    net2.drain();
    assert_eq!(net2.r(b2).role(), Role::Stopped);

    // Sub-case C: damaged incarnation batch found on disk at start is distrusted.
    let mut net3 = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
    });
    let p3 = net3.elect();
    let b3 = (0..3).find(|&id| id != p3).unwrap();
    let mut disk_bad = Vec::new();
    encode_incarnation_batch(&mut disk_bad, Lsn(1), 0, 0, &plain_rec);
    net3.nodes
        .get_mut(&b3)
        .unwrap()
        .store
        .batches
        .insert(1, Bytes::from(disk_bad));
    net3.restart(b3);
    assert_eq!(net3.r(b3).role(), Role::Recovering);
    assert_eq!(net3.r(b3).counters().distrusted_logs, 1);
}

#[test]
fn a_start_cuts_a_trailing_incarnation_entry_whose_view_is_above_its_log_view() {
    // Collector writes incarnation entry in view 5, crashes BEFORE its log-view superblock
    // write (sb.view stays 1). On restart, the trailing entry is truncated before any DVC.
    let mut cfg = Config::new(CLUSTER, 0, 0, 3, 77);
    quick_base(&mut cfg);
    cfg.memory_acks = mem_on(MemoryQuorum::All);
    let members: Vec<Member> = [0, 1, 2].into_iter().map(|id| make_member(id, 0)).collect();
    cfg.members = Some(members);

    let mut b1_frame = Vec::new();
    let r1 = make_record_at(100, b"a");
    let h1_hash = encode_batch(&mut b1_frame, Lsn(1), 1, 0, &r1);
    let (h1, _) = decode_replica_batch_header_mark(&b1_frame).unwrap();

    let inc_body = IncarnationBody {
        incarnation: 1,
        boundary: Lsn(1),
        hash: h1_hash,
        decided_at: 9_000,
    };
    let mut inc_frame = Vec::new();
    let inc_hash =
        encode_incarnation_entry_batch(&mut inc_frame, 2, 5, h1_hash, Timestamp(100), inc_body)
            .unwrap();
    let (h2, _) = decode_replica_batch_header_mark(&inc_frame).unwrap();

    // Also attach a follow-on view-5 plain batch (backup crash before declare!).
    let mut b3_frame = Vec::new();
    let r3 = make_record_at(110, b"b");
    encode_batch(&mut b3_frame, Lsn(3), 5, inc_hash, &r3);
    let (h3, _) = decode_replica_batch_header_mark(&b3_frame).unwrap();

    let sb = SuperblockState {
        cluster_id: CLUSTER,
        partition: 0,
        view: 1,
        voted_view: 5,
        commit_lsn: Lsn(1),
        commit_chain_hash: h1_hash,
        base: Lsn(0),
        base_chain_hash: 0,
        recovering: false,
        exposed: true,
        q_rec: 3,
        incarnation: 0,
        incarnation_at: 0,
        read_only_fence: Default::default(),
    };
    let boot = Boot {
        superblock: Some(sb),
        area: None,
        batches: vec![
            Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            },
            Found {
                first: 2,
                header: Some(h2),
                intact: true,
                marked: false,
            },
            Found {
                first: 3,
                header: Some(h3),
                intact: true,
                marked: false,
            },
        ],
        repairs: true,
    };
    let incs = [FoundIncarnation {
        first: 2,
        body: Some(inc_body),
    }];
    let mut out = Vec::new();
    let mut r = Replica::new_with_incarnations(cfg, boot, &incs, 1_000 * MS, &mut out)
        .expect("trusted start cuts trailing incarnation entry");
    assert_eq!(r.head(), Lsn(1));
    assert_eq!(r.incarnation(), 0);
    assert_eq!(r.counters().truncated, 2);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::Truncate { after: 1 }))),
        "must emit DiskOp::Truncate after 1"
    );
    // No DoViewChange is sent while the truncate is still pending.
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Send { message, .. } if matches!(message.body, Body::DoViewChange { .. })))
    );
    // Complete pending disk ops and confirm replica remains at head 1, incarnation 0.
    let disk_count = out.iter().filter(|o| matches!(o, Output::Disk(_))).count();
    out.clear();
    for _ in 0..disk_count {
        r.disk_done(1_001 * MS, DiskDone::Done, &mut out);
    }
    assert_eq!(r.head(), Lsn(1));
    assert_eq!(r.incarnation(), 0);
}

#[test]
fn the_rules_of_membership_ignore_the_incarnation_entry_and_the_memory_point_stops_at_it() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Automatic;
    });
    net.expose_and_mem_commit(9_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    // Wait for collector to become primary with uncommitted incarnation entry at LSN 2,
    // holding backup disks so entry 2 stays uncommitted.
    let mut primary = None;
    for _ in 0..200 {
        net.drain_disks();
        let _ = net.deliver_one();
        if let Some(p) = net.leader() {
            primary = Some(p);
            for id in [0, 1, 2] {
                if id != p {
                    net.nodes.get_mut(&id).unwrap().hold_disk = true;
                }
            }
            break;
        }
        if net.wire.is_empty() {
            net.tick(10 * MS);
        }
    }
    let p = primary.expect("collector became primary");
    assert_eq!(net.r(p).head(), Lsn(2));
    assert_eq!(net.r(p).commit(), Lsn(1));
    assert!(
        net.r(p).members().open_entry.is_none(),
        "R4 ignores incarnation entry"
    );

    // R2 ignores incarnation entry: normal submit is accepted right behind uncommitted entry 2.
    let lsn3 = net
        .submit_at(p, 9_020, b"plain-after-inc", Promise::Replicated)
        .expect("R2 must allow plain append after uncommitted incarnation entry");
    assert_eq!(lsn3, Lsn(3));

    // R7 ignores incarnation entry: primary read is accepted (not refused Overloaded).
    let now = net.now;
    let mut rout = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .read(now, 42, &mut rout)
        .expect("R7 must ignore incarnation entry");
    net.ingest(p, rout);

    // Memory commit point stops strictly before uncommitted incarnation entry 2.
    net.drain();
    assert_eq!(net.r(p).commit_mem(), Lsn(1));

    // R9 ignores incarnation entry: durable commit advances straight across entry 2 and 3.
    net.hold_all_disks(false);
    net.step_ms(160);
    assert!(net.r(p).commit() >= Lsn(3));
    assert_eq!(net.r(p).members().record.epoch, 0);

    // A real membership change (adding member 3) also proceeds cleanly after incarnation 1.
    let rec0 = net.r(p).members().record.clone();
    net.join_learner(3, 1, rec0);
    let now = net.now;
    let mut cout = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .change(now, MemberChange::Add(make_member(3, 1)), 0, &mut cout)
        .expect("membership change accepted after incarnation entry");
    net.ingest(p, cout);
    for _ in 0..100 {
        net.step_ms(20);
        if let Some((_, body)) = net.nodes.get_mut(&p).unwrap().hand_outs.pop() {
            let raw = group_record_bytes(9_100, &body);
            let mut sout = Vec::new();
            net.nodes
                .get_mut(&p)
                .unwrap()
                .replica
                .submit_change(&raw, &mut sout)
                .expect("submit group change");
            net.ingest(p, sout);
            break;
        }
    }
    net.step_ms(300);
    for id in [0, 1, 2, 3] {
        assert_eq!(
            net.r(id).members().record.epoch,
            1,
            "node {id} adopted epoch 1"
        );
        assert_eq!(
            net.r(id).incarnation(),
            1,
            "node {id} preserved incarnation 1"
        );
    }
}

#[test]
fn an_automatic_incarnation_needs_every_sender_to_allow_it() {
    // Nodes 0 and 1 allow Automatic, while node 2 requires Operator.
    let mut net = Net::new_per_node(&[0, 1, 2], |id, c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = if id == 2 {
            OnLoss::Operator
        } else {
            OnLoss::Automatic
        };
    });
    net.expose_and_mem_commit(10_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(500);
    assert!(
        net.leader().is_none(),
        "one node with OnLoss::Operator must block automatic incarnation"
    );
    for id in [0, 1, 2] {
        assert_eq!(net.r(id).incarnation(), 0);
    }
    // Switching node 2 to Automatic lets all 3 carry DVC_FLAG_AUTO_ALLOWED and recover.
    net.restart_with(2, None, |c| {
        c.on_loss = OnLoss::Automatic;
    });
    net.step_ms(400);
    let leader = net.leader().expect("all 3 now allow automatic incarnation");
    assert_eq!(net.r(leader).incarnation(), 1);
}

#[test]
fn config_check_refuses_a_restart_quorum_below_f_plus_one_and_pin_bytes_not_above_the_backlog_bound()
 {
    // 3-node group: majority (f + 1) is 2, n is 3.
    let mut c = Config::new(CLUSTER, 0, 0, 3, 1);
    c.restart_quorum = Some(1);
    assert!(c.check().is_err(), "restart_quorum below f + 1 must fail");
    c.restart_quorum = Some(0);
    assert!(c.check().is_err(), "restart_quorum 0 must fail");
    c.restart_quorum = Some(4);
    assert!(c.check().is_err(), "restart_quorum above n must fail");
    c.restart_quorum = Some(2);
    assert!(c.check().is_ok());
    c.restart_quorum = Some(3);
    assert!(c.check().is_ok());

    // Zero automatic window is refused.
    c.incarnation_auto_window_ms = 0;
    assert!(c.check().is_err(), "zero auto window must fail");
    c.incarnation_auto_window_ms = DEFAULT_INCARNATION_AUTO_WINDOW_MS;

    // pin_bytes <= max_unsynced_bytes is refused when memory_acks is On.
    c.memory_acks = MemoryAcks::On {
        quorum: MemoryQuorum::All,
        max_unsynced_bytes: 1_048_576,
        max_unsynced_age: DEFAULT_MAX_UNSYNCED_AGE,
    };
    c.pin_bytes = Some(1_048_576);
    assert!(
        c.check().is_err(),
        "pin_bytes == max_unsynced_bytes must fail"
    );
    c.pin_bytes = Some(512_000);
    assert!(
        c.check().is_err(),
        "pin_bytes < max_unsynced_bytes must fail"
    );
    c.pin_bytes = Some(1_048_577);
    assert!(
        c.check().is_ok(),
        "pin_bytes > max_unsynced_bytes must pass"
    );
}

#[test]
fn a_second_automatic_incarnation_within_the_window_waits_for_the_operators_word() {
    let window_ms = 60_000u64;
    let mut net = Net::new(&[0, 1, 2], move |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
        c.incarnation_auto_window_ms = window_ms;
    });
    net.set_wall_all(1_000_000);
    net.expose_and_mem_commit(11_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let p1 = net.leader().expect("first automatic incarnation");
    assert_eq!(net.r(p1).incarnation(), 1);
    assert_eq!(net.r(p1).incarnation_at_ms(), 1_000_000);

    // Expose again and crash all 3 only 10 s later (inside the 60 s window).
    net.set_wall_all(1_010_000);
    net.expose_and_mem_commit(11_100);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    assert!(
        net.leader().is_none(),
        "second automatic incarnation inside window must wait"
    );
    assert!(
        [0, 1, 2]
            .into_iter()
            .any(|id| net.r(id).view_waiting_for_kept()),
        "collector must report view_waiting_for_kept inside window"
    );

    // Operator's word waives inside the window.
    net.accept_loss(0).expect("past 4 * election_timeout");
    net.accept_loss(1).expect("past 4 * election_timeout");
    net.step_ms(300);
    let p2 = net.leader().expect("operator waived inside window");
    assert_eq!(net.r(p2).incarnation(), 2);
    assert_eq!(net.r(p2).incarnation_at_ms(), 1_010_000);
    assert_eq!(net.r(p2).counters().incarnation_changes_operator, 1);

    // A third loss AFTER the full window elapses recovers automatically again.
    net.set_wall_all(1_010_000 + window_ms);
    net.expose_and_mem_commit(11_200);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let p3 = net.leader().expect("automatic resumes once window passes");
    assert_eq!(net.r(p3).incarnation(), 3);
    assert_eq!(net.r(p3).counters().incarnation_changes_auto, 1);
}

#[test]
fn every_incarnation_change_is_logged_counted_and_listed() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
        c.incarnation_auto_window_ms = 1_000;
    });
    net.set_wall_all(250_000);
    net.expose_and_mem_commit(12_000);
    let expected_hash = net.r(0).hash_at(Lsn(1)).unwrap();
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let p = net.leader().expect("incarnation 1");
    let c = net.r(p).counters();
    assert_eq!(c.incarnation_changes, 1);
    assert_eq!(c.incarnation_changes_auto, 1);
    assert_eq!(c.incarnation_changes_operator, 0);
    let list = net.r(p).incarnation_changes();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].partition, 0);
    assert_eq!(list[0].view, net.r(p).view());
    assert_eq!(list[0].incarnation, 1);
    assert_eq!(list[0].boundary, Lsn(1));
    assert_eq!(list[0].boundary_hash, expected_hash);
    assert_eq!(list[0].decided_at, 250_000);
    assert_eq!(list[0].cause, IncarnationCause::Automatic);

    // MemoryStats exposes current incarnation and decision time.
    let stats = net.r(p).memory_stats(net.now);
    assert_eq!(stats.incarnation, 1);
    assert_eq!(stats.incarnation_at, 250_000);
}

#[test]
fn an_abandoned_incarnation_number_is_decided_again_and_the_logs_incarnation_goes_back_when_the_entry_is_cut()
 {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Operator;
        c.incarnation_auto_window_ms = 1_000;
    });
    net.set_wall_all(10_000);
    let p = net.elect();
    net.submit_at(p, 13_000, b"d1", Promise::Replicated)
        .unwrap();
    net.step_ms(120);
    // Keep node 2 isolated with its memory intact.
    net.isolate(2, true);
    net.restart(0);
    net.restart(1);
    net.step_ms(400);
    net.accept_loss(0).unwrap();
    net.accept_loss(1).unwrap();

    // Stop as soon as collector writes incarnation 1 (boundary 1, T=10_000) before peer declares.
    let mut collector = None;
    for _ in 0..300 {
        net.drain_disks();
        let _ = net.deliver_one();
        if let Some(c) = [0u16, 1]
            .into_iter()
            .find(|&id| net.r(id).role() == Role::Primary)
        {
            collector = Some(c);
            break;
        }
        if net.wire.is_empty() {
            net.tick(10 * MS);
        }
    }
    let collector = collector.expect("collector produced inc 1");
    let peer = if collector == 0 { 1 } else { 0 };
    assert_eq!(net.r(collector).incarnation(), 1);
    assert_eq!(net.r(collector).incarnation_at_ms(), 10_000);
    // Nothing of abandoned incarnation 1 was durably committed.
    assert_eq!(net.r(collector).commit(), Lsn(1));

    // Isolate collector and let {peer, 2} form a view in incarnation 0 and commit batch 2 durably.
    net.wire.retain(|&(src, _, _, _)| src != collector);
    net.isolate(collector, true);
    net.cut_pair(peer, 2, false);
    net.step_ms(500);
    let p2 = [peer, 2]
        .into_iter()
        .find(|&id| net.r(id).role() == Role::Primary)
        .expect("new primary in inc 0");
    assert_eq!(net.r(p2).incarnation(), 0);
    let lsn2 = net
        .submit_at(p2, 13_050, b"d2", Promise::Replicated)
        .unwrap();
    assert_eq!(lsn2, Lsn(2));
    net.step_ms(160);
    assert_eq!(net.r(p2).commit(), Lsn(2));

    // Reconnect collector: it cuts its abandoned inc-1 entry and returns to incarnation 0.
    net.isolate(collector, false);
    net.step_ms(300);
    assert_eq!(net.r(collector).incarnation(), 0);
    assert_eq!(net.r(collector).incarnation_at_ms(), 0);
    let sb = net.nodes[&collector].store.superblock.expect("sb");
    assert_eq!((sb.incarnation, sb.incarnation_at), (0, 0));

    // Re-expose all three replicas (collector cleared exposure when declaring view with inc 1)
    // before crashing all three exposed at a later wall clock.
    let lsn3 = net
        .submit_at(p2, 13_080, b"d3-reexpose", Promise::Replicated)
        .unwrap();
    assert_eq!(lsn3, Lsn(3));
    net.step_ms(160);
    for id in [0, 1, 2] {
        assert!(
            net.r(id).exposed(),
            "node {id} should be exposed before crash"
        );
        assert_eq!(net.r(id).commit(), Lsn(3));
    }

    // Now crash all 3 exposed at a later wall clock and decide incarnation 1 AGAIN at boundary 3!
    net.set_wall_all(5_000_000);
    for id in [0, 1, 2] {
        net.restart_with(id, None, |c| {
            c.on_loss = OnLoss::Automatic;
        });
    }
    net.step_ms(400);
    let p3 = net
        .leader()
        .expect("incarnation 1 re-decided at boundary 3");
    assert_eq!(net.r(p3).incarnation(), 1);
    assert_eq!(net.r(p3).incarnation_at_ms(), 5_000_000);
    let change = net.r(p3).incarnation_changes()[0];
    assert_eq!(change.incarnation, 1);
    assert_eq!(change.boundary, Lsn(3));
    assert_eq!(change.decided_at, 5_000_000);
    for id in [0, 1, 2] {
        assert_eq!(net.r(id).incarnation(), 1);
        assert_eq!(net.r(id).commit(), Lsn(4));
    }
}

#[test]
fn a_backup_that_missed_the_start_view_takes_the_entry_by_a_heartbeat_and_carries_its_number() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    net.set_wall_all(333_000);
    net.expose_and_mem_commit(14_000);
    for id in [0, 1, 2] {
        net.restart(id);
        assert!(net.r(id).exposed());
    }
    // Drop EVERY StartView sent to all 3 replicas so backups MUST learn the new view
    // strictly through Commit heartbeats!
    net.drop_start_view_to.extend([0, 1, 2]);
    net.step_ms(500);
    let p = net.leader().expect("collector started new view");
    assert_eq!(net.r(p).incarnation(), 1);
    for id in [0, 1, 2] {
        assert_ne!(net.r(id).role(), Role::Stopped);
        assert_eq!(
            net.r(id).incarnation(),
            1,
            "node {id} learned inc 1 via heartbeat"
        );
        assert_eq!(net.r(id).incarnation_at_ms(), 333_000);
        // Log-view write cleared exposed and q_rec in the same pair write.
        let sb = net.nodes[&id].store.superblock.expect("sb");
        assert!(!sb.exposed, "node {id} cleared exposure on declare");
        assert_eq!(sb.q_rec, 0);
        assert_eq!(sb.incarnation, 1);
        assert_eq!(sb.incarnation_at, 333_000);
    }

    // Trigger another view change and confirm the backups carry incarnation=1 in DoViewChange.
    net.sent.clear();
    net.drop_start_view_to.clear();
    net.isolate(p, true);
    net.step_ms(400);
    let dvc_has_inc1 = net.sent.iter().any(|&(from, _, ref m)| {
        from != p
            && matches!(
                m.body,
                Body::DoViewChange {
                    incarnation: 1,
                    incarnation_at: 333_000,
                    ..
                }
            )
    });
    assert!(
        dvc_has_inc1,
        "backup must carry incarnation 1 in later DoViewChange"
    );
}

#[test]
fn a_replica_that_recovers_across_an_incarnation_change_takes_its_entry() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    net.set_wall_all(444_000);
    net.expose_and_mem_commit(15_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let p = net.leader().expect("incarnation 1 formed");
    assert_eq!(net.r(p).incarnation(), 1);
    net.submit_at(p, 15_050, b"post", Promise::Durable).unwrap();
    net.step_ms(120);

    // Wipe node != p's superblock & log (unanchored recovery from scratch across inc 1).
    let victim = (0..3).find(|&id| id != p).unwrap();
    {
        let store = &mut net.nodes.get_mut(&victim).unwrap().store;
        store.superblock = None;
        store.batches.clear();
    }
    net.restart(victim);
    assert_eq!(net.r(victim).role(), Role::Recovering);
    assert_eq!(net.r(victim).incarnation(), 0);

    net.step_ms(400);
    assert_eq!(net.r(victim).role(), Role::Backup);
    assert_eq!(net.r(victim).incarnation(), 1);
    assert_eq!(net.r(victim).incarnation_at_ms(), 444_000);
    assert_eq!(net.r(victim).head(), net.r(p).head());
    let sb = net.nodes[&victim].store.superblock.expect("sb");
    assert!(!sb.recovering);
    assert_eq!((sb.incarnation, sb.incarnation_at), (1, 444_000));
}

#[test]
fn a_learner_takes_an_incarnation_entry_and_its_number() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    net.set_wall_all(555_000);
    net.expose_and_mem_commit(16_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let p = net.leader().expect("incarnation 1");
    assert_eq!(net.r(p).incarnation(), 1);

    let rec = net.r(p).members().record.clone();
    net.join_learner(3, 1, rec);
    // Register learner 3 with the primary so it receives heartbeats/prepares and syncs.
    let now = net.now;
    let mut out = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .change(now, MemberChange::Add(make_member(3, 1)), 0, &mut out)
        .expect("register learner");
    net.ingest(p, out);
    net.step_ms(300);

    assert_eq!(net.r(3).role(), Role::Backup);
    assert_eq!(net.r(3).members().role, MemberRole::Learner);
    assert_eq!(net.r(3).incarnation(), 1);
    assert_eq!(net.r(3).incarnation_at_ms(), 555_000);
    // Incarnation entry does NOT count as a group mark for learner drop check.
    assert!(net.r(3).can_drop_partition().is_ok());
}

#[test]
fn an_install_past_an_incarnation_entry_takes_the_number_from_the_snapshots_list() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
        c.catch_up_room = Some(0);
    });
    net.set_wall_all(666_000);
    net.expose_and_mem_commit(17_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(400);
    let p = net.leader().expect("incarnation 1");
    let lag = (0..3).find(|&id| id != p).unwrap();
    let other = (0..3).find(|&id| id != p && id != lag).unwrap();

    // Commit another batch in incarnation 1, then isolate `lag` with wiped log.
    net.isolate(lag, true);
    net.submit_at(p, 17_050, b"post1", Promise::Durable)
        .unwrap();
    net.submit_at(p, 17_060, b"post2", Promise::Durable)
        .unwrap();
    net.step_ms(160);
    let snap_lsn = net.r(p).commit().0;
    assert!(snap_lsn >= 4);
    let snap_list = vec![(0u32, Lsn(1), 666_000u64)];
    for id in [p, other] {
        net.record_snapshot(id, snap_lsn, 17_060, &snap_list);
        net.release(id, snap_lsn);
    }
    net.step_ms(100);
    assert_eq!(net.r(p).base().0, snap_lsn);

    // Wipe `lag`'s store so it must install the snapshot past incarnation entry 2.
    {
        let st = &mut net.nodes.get_mut(&lag).unwrap().store;
        st.superblock = None;
        st.batches.clear();
    }
    net.restart(lag);
    net.isolate(lag, false);
    for _ in 0..200 {
        net.step_ms(10);
        if let Some(lsn) = net.nodes.get_mut(&lag).unwrap().installed.pop() {
            // Driver calls note_time upon Output::Installed with the snapshot's list.
            net.nodes
                .get_mut(&lag)
                .unwrap()
                .replica
                .note_time(lsn, Timestamp(17_060), &snap_list);
            break;
        }
    }
    net.step_ms(200);
    assert_eq!(net.r(lag).role(), Role::Backup);
    assert_eq!(net.r(lag).base().0, snap_lsn);
    assert_eq!(net.r(lag).base_incarnation(), (1, 666_000));
    assert_eq!(net.r(lag).incarnation(), 1);
    assert_eq!(net.r(lag).incarnation_at_ms(), 666_000);
}

#[test]
fn a_power_cut_right_after_a_snapshot_and_release_starts_the_next_incarnation() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
        c.incarnation_auto_window_ms = 10_000;
        c.catch_up_room = Some(0);
    });
    net.set_wall_all(200_000);
    let p = net.elect();
    net.submit_at(p, 42_000, b"k1", Promise::Replicated)
        .unwrap();
    net.step_ms(120);
    // Snapshot and release the entire log on all 3 while still exposed, then cut power immediately.
    for id in [0, 1, 2] {
        assert!(net.r(id).exposed());
        net.record_snapshot(id, 1, 42_000, &[]);
        net.release(id, 1);
    }
    net.step_ms(80);
    for id in [0, 1, 2] {
        assert_eq!(net.r(id).base(), Lsn(1));
        assert_eq!(net.r(id).head(), Lsn(1));
        assert!(net.nodes[&id].store.batches.is_empty());
        // Driver notes the durable snapshot's (lsn, Core.at, list) at open before stepping.
        net.restart_with(id, Some((Lsn(1), Timestamp(42_000), vec![])), |_| {});
    }
    net.step_ms(400);
    let p2 = net
        .leader()
        .expect("next incarnation started after release + power cut");
    assert_eq!(net.r(p2).incarnation(), 1);
    let frame = net.nodes[&p2].store.batches.get(&2).expect("entry at 2");
    let (_, at, body) = parse_incarnation_batch_body(frame).unwrap();
    assert_eq!(at, Timestamp(42_000));
    assert_eq!(body.incarnation, 1);
    assert_eq!(body.boundary, Lsn(1));
    assert_eq!(body.decided_at, 200_000);

    // Repeat a second snapshot + release past incarnation 1, then power cut again!
    net.set_wall_all(250_000);
    net.submit_at(p2, 43_500, b"k2", Promise::Replicated)
        .unwrap();
    net.step_ms(120);
    let list1 = vec![(0u32, Lsn(1), 200_000u64)];
    for id in [0, 1, 2] {
        assert!(net.r(id).exposed());
        net.record_snapshot(id, 3, 43_500, &list1);
        net.release(id, 3);
    }
    net.step_ms(80);
    for id in [0, 1, 2] {
        net.restart_with(id, Some((Lsn(3), Timestamp(43_500), list1.clone())), |_| {});
    }
    net.step_ms(400);
    let p3 = net
        .leader()
        .expect("incarnation 2 started from released inc-1 base");
    assert_eq!(net.r(p3).incarnation(), 2);
    let frame2 = net.nodes[&p3].store.batches.get(&4).expect("entry at 4");
    let (_, at2, body2) = parse_incarnation_batch_body(frame2).unwrap();
    assert_eq!(at2, Timestamp(43_500));
    assert_eq!(body2.incarnation, 2);
    assert_eq!(body2.boundary, Lsn(3));
    assert_eq!(body2.decided_at, 250_000);
}

#[test]
fn mode_changes_between_off_all_and_majority_preserve_exposure_and_memory_safety() {
    // Exercise all 6 directed transitions:
    // Off -> All -> Majority -> Off -> Majority -> All -> Off.
    let modes = [
        MemoryAcks::Off,
        mem_on(MemoryQuorum::All),
        mem_on(MemoryQuorum::Majority),
        MemoryAcks::Off,
        mem_on(MemoryQuorum::Majority),
        mem_on(MemoryQuorum::All),
        MemoryAcks::Off,
    ];
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::Off;
        c.on_loss = OnLoss::Automatic;
        c.incarnation_auto_window_ms = 1_000;
    });
    let mut ts = 20_000u64;
    let mut expected_durable = 0u64;
    for (step_idx, pair) in modes.windows(2).enumerate() {
        let next_mode = pair[1];
        net.set_wall_all(1_000_000 + (step_idx as u64 + 1) * 10_000);
        // Clean rolling restart one node at a time into `next_mode`.
        for id in [0u16, 1, 2] {
            let now = net.now;
            let mut out = Vec::new();
            net.nodes
                .get_mut(&id)
                .unwrap()
                .replica
                .begin_shutdown(now, &mut out);
            net.ingest(id, out);
            net.step_ms(60);
            assert!(
                net.r(id).shutdown_ready(),
                "step {step_idx} node {id} shutdown_ready"
            );
            net.restart_with(id, None, |c| {
                c.memory_acks = next_mode;
            });
            net.step_ms(160);
        }
        let p = net.elect();
        ts += 100;
        let lsn = net
            .submit_at(p, ts, b"mode-step", Promise::Replicated)
            .expect("submit after mode transition")
            .0;
        net.step_ms(120);
        assert!(net.r(p).commit().0 >= lsn);
        assert!(lsn > expected_durable);
        expected_durable = lsn;
        match next_mode {
            MemoryAcks::Off => {
                assert!(!net.r(p).memory_acks_active());
                assert_eq!(net.r(p).commit_mem(), net.r(p).commit());
            }
            MemoryAcks::On { quorum, .. } => {
                assert!(net.r(p).memory_acks_active());
                assert!(net.r(p).exposed());
                let want_q = u8::try_from(quorum.count(3)).unwrap();
                assert!(net.r(p).q_rec() > 0 && net.r(p).q_rec() <= want_q);
            }
        }
    }

    // Unclean restart directly from Majority -> Off preserves `sb.exposed` / `q_rec` and
    // still respects k-rule + automatic incarnation so no committed record is lost.
    let mut unet = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Automatic;
    });
    unet.set_wall_all(900_000);
    let (_p, durable, _mem) = unet.expose_and_mem_commit(30_000);
    for id in [0, 1, 2] {
        unet.restart_with(id, None, |c| {
            c.memory_acks = MemoryAcks::Off;
        });
        assert!(unet.r(id).exposed());
        assert_eq!(unet.r(id).q_rec(), 2);
        assert!(unet.r(id).lost_memory());
    }
    unet.step_ms(400);
    let up = unet
        .leader()
        .expect("unclean Majority -> Off recovers safely via inc 1");
    assert_eq!(unet.r(up).incarnation(), 1);
    assert!(unet.r(up).commit().0 >= durable);
    assert!(!unet.r(up).exposed());
}

#[test]
fn unnoted_base_blocks_do_view_change_when_memory_acks_or_incarnation_present() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
        c.catch_up_room = Some(0);
    });
    let p = net.elect();
    net.submit_at(p, 50_000, b"a", Promise::Replicated).unwrap();
    net.step_ms(120);
    for id in [0, 1, 2] {
        net.record_snapshot(id, 1, 50_000, &[]);
        net.release(id, 1);
    }
    net.step_ms(80);

    // Restart ALL 3 WITHOUT calling note_time: none may send a DoViewChange.
    net.sent.clear();
    for id in [0, 1, 2] {
        net.restart(id);
    }
    net.step_ms(300);
    assert!(
        net.leader().is_none(),
        "must not elect while base is unnoted"
    );
    assert!(
        !net.sent
            .iter()
            .any(|(_, _, m)| matches!(m.body, Body::DoViewChange { .. })),
        "no DoViewChange may leave with unnoted base in memory-ack mode"
    );
    assert!(
        [0, 1, 2]
            .into_iter()
            .all(|id| net.r(id).counters().unnoted_base > 0)
    );

    // Calling note_time unblocks DoViewChange and lets the incarnation form.
    for id in [0, 1, 2] {
        net.nodes
            .get_mut(&id)
            .unwrap()
            .replica
            .note_time(Lsn(1), Timestamp(50_000), &[]);
    }
    net.step_ms(400);
    let p2 = net.leader().expect("note_time unblocks view change");
    assert_eq!(net.r(p2).incarnation(), 1);
}

#[test]
fn two_consecutive_incarnations_out_of_order_repair_succeeds() {
    // Build a 3-batch chain: plain batch 1, incarnation-1 batch 2, incarnation-2 batch 3.
    let mut b1 = Vec::new();
    let r1 = make_record_at(100, b"k1");
    let h1_hash = encode_batch(&mut b1, Lsn(1), 1, 0, &r1);
    let (h1, _) = decode_replica_batch_header_mark(&b1).unwrap();

    let inc1_body = IncarnationBody {
        incarnation: 1,
        boundary: Lsn(1),
        hash: h1_hash,
        decided_at: 1_000,
    };
    let mut b2 = Vec::new();
    let h2_hash =
        encode_incarnation_entry_batch(&mut b2, 2, 2, h1_hash, Timestamp(100), inc1_body).unwrap();
    let (h2, _) = decode_replica_batch_header_mark(&b2).unwrap();

    let inc2_body = IncarnationBody {
        incarnation: 2,
        boundary: Lsn(2),
        hash: h2_hash,
        decided_at: 2_000,
    };
    let mut b3 = Vec::new();
    let h3_hash =
        encode_incarnation_entry_batch(&mut b3, 3, 3, h2_hash, Timestamp(100), inc2_body).unwrap();
    let (h3, _) = decode_replica_batch_header_mark(&b3).unwrap();

    // Boot node 1 unanchored with batches 2 and 3 marked faulty (headers known via sync).
    let mut cfg = Config::new(CLUSTER, 0, 1, 3, 88);
    quick_base(&mut cfg);
    let members: Vec<Member> = [0, 1, 2].into_iter().map(|id| make_member(id, 0)).collect();
    cfg.members = Some(members);
    let boot = Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            partition: 0,
            recovering: true,
            ..SuperblockState::default()
        }),
        area: None,
        batches: vec![
            Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            },
            Found {
                first: 2,
                header: Some(h2),
                intact: false,
                marked: false,
            },
            Found {
                first: 3,
                header: Some(h3),
                intact: false,
                marked: false,
            },
        ],
        repairs: true,
    };
    let incs = [
        FoundIncarnation {
            first: 2,
            body: None,
        },
        FoundIncarnation {
            first: 3,
            body: None,
        },
    ];
    let mut out = Vec::new();
    let now = 1_000 * MS;
    let mut r = Replica::new_with_incarnations(cfg, boot, &incs, now, &mut out)
        .expect("unanchored boot with two faulty incarnation entries");
    // Deliver repairs strictly OUT OF ORDER: batch 3 (inc=2) BEFORE batch 2 (inc=1)!
    let m3 = MarkedHeader::incarnation(h3);
    assert_eq!(m3.hash(), h3_hash);
    r.receive(
        now + MS,
        Message::new(
            CLUSTER,
            0,
            0,
            3,
            Body::Repair {
                first: 3,
                hash: h3_hash,
                base: 0,
                frame: Some(Bytes::from(b3)),
            },
        ),
        &mut out,
    );
    assert_ne!(
        r.role(),
        Role::Stopped,
        "out-of-order inc-2 repair must wait for faulty inc-1, not halt damaged"
    );
    assert_eq!(r.incarnation(), 0);

    // Now deliver batch 2 (inc=1): both 2 and held 3 verify and apply in order!
    r.receive(
        now + 2 * MS,
        Message::new(
            CLUSTER,
            0,
            0,
            3,
            Body::Repair {
                first: 2,
                hash: h2_hash,
                base: 0,
                frame: Some(Bytes::from(b2)),
            },
        ),
        &mut out,
    );
    assert_ne!(r.role(), Role::Stopped);
    assert_eq!(r.incarnation(), 2);
    assert_eq!(r.incarnation_at_ms(), 2_000);
}

#[test]
fn v1_link_suppresses_incarnation_fields_and_blocks_waiver() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    net.expose_and_mem_commit(60_000);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    // Downgrade link (0, 1) to protocol version 1.
    net.set_link_version(0, 1, 1);
    net.set_link_version(0, 2, 1);
    net.set_link_version(1, 2, 1);
    net.sent.clear();
    net.step_ms(400);
    assert!(
        net.leader().is_none(),
        "exposed cluster with all links at v1 must not count stripped DVCs as kept memory"
    );

    // Every wire message encoded at v1 succeeded (checked in Net::ingest) and carried zeros.
    for (_, _, m) in &net.sent {
        if let Body::DoViewChange {
            flags,
            q_rec,
            incarnation,
            incarnation_at,
            ..
        } = m.body
        {
            assert_eq!((flags, q_rec, incarnation, incarnation_at), (0, 0, 0, 0));
        }
    }
    // Under Majority (Q = 2, k = 2), even if node 2's v1 DoViewChange suppresses LOST,
    // nodes 0 and 1 have kept_count = 1 < k = 2 and v1_peers non-empty, so waiver waits.
    let mut net2 = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Automatic;
    });
    net2.expose_and_mem_commit(61_000);
    for id in [0, 1, 2] {
        net2.restart(id);
    }
    net2.set_link_version(0, 2, 1);
    net2.set_link_version(1, 2, 1);
    net2.step_ms(300);
    assert!(
        net2.leader().is_none(),
        "v1 peer link must block automatic incarnation waiver"
    );
    // Upgrading links back to v2 restores automatic waiver cleanly.
    net2.set_link_version(0, 2, V2);
    net2.set_link_version(1, 2, V2);
    net2.step_ms(500);
    let leader = net2.leader().expect("upgraded v2 links elect leader");
    assert_eq!(net2.r(leader).incarnation(), 1);
}

#[test]
fn incarnation_entry_after_uncommitted_group_entry_syncs_and_adopts_cleanly() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    let p = net.elect();
    net.submit_at(p, 70_000, b"seed", Promise::Replicated)
        .unwrap();
    net.step_ms(120);
    for id in [0, 1, 2] {
        assert!(net.r(id).exposed());
        assert_eq!(net.r(id).commit(), Lsn(1));
    }

    // Register learner 3 and wait for the primary to hand out the epoch-1 group entry.
    let rec0 = net.r(p).members().record.clone();
    net.join_learner(3, 1, rec0);
    let now = net.now;
    let mut cout = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .change(now, MemberChange::Add(make_member(3, 1)), 0, &mut cout)
        .expect("register learner 3");
    net.ingest(p, cout);
    let mut hand_out = None;
    for _ in 0..100 {
        net.step_ms(20);
        if let Some((_, body)) = net.nodes.get_mut(&p).unwrap().hand_outs.pop() {
            hand_out = Some(body);
            break;
        }
    }
    let body = hand_out.expect("primary emitted group entry hand-out");

    // Hold voting backups' disks and isolate learner 3 so the group entry at q = 2
    // becomes durable ONLY on primary `p` and stays uncommitted at the power cut.
    net.isolate(3, true);
    let backups: Vec<u16> = [0, 1, 2].into_iter().filter(|&id| id != p).collect();
    for &b in &backups {
        net.nodes.get_mut(&b).unwrap().hold_disk = true;
    }
    let raw = group_record_bytes(70_050, &body);
    let mut sout = Vec::new();
    let q = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit_change(&raw, &mut sout)
        .expect("submit uncommitted group entry");
    net.ingest(p, sout);
    assert_eq!(q, Lsn(2));
    net.flush_disk_all(p, true);
    assert_eq!(net.r(p).head(), Lsn(2));
    assert_eq!(net.r(p).commit(), Lsn(1));

    // Unclean restart of all 3 voting members: collector chooses `p`'s log (head = 2,
    // uncommitted Group entry) and places Incarnation at q + 1 = 3.
    net.wire.clear();
    for id in [0, 1, 2] {
        net.restart(id);
        assert!(net.r(id).lost_memory());
    }
    net.step_ms(600);

    // Backups accepted Incarnation at q + 1 (zero `marked_refused`!), synced q = 2,
    // committed q = 2, cut uncommitted 3 during R4 adoption, and entered epoch 1 cleanly.
    for id in [0, 1, 2] {
        assert_eq!(
            net.r(id).counters().marked_refused,
            0,
            "node {id} must not reject incarnation entry following open group entry"
        );
        assert_eq!(
            net.r(id).members().record.epoch,
            1,
            "node {id} adopted epoch 1"
        );
        assert_eq!(net.r(id).commit(), Lsn(2));
        assert!(!net.r(id).exposed());
    }
    // Reconnect learner 3: it adopts epoch 1 as a full voting member too.
    net.isolate(3, false);
    net.step_ms(400);
    assert_eq!(net.r(3).members().record.epoch, 1);
    assert_eq!(net.r(3).members().role, MemberRole::Member);
}

#[test]
fn missed_start_view_and_redecided_incarnation_snapshot_install_succeeds() {
    // Part A: live returning leader holds commit=1, commit_mem=3, head=3 in incarnation 0,
    // misses StartView (follows strictly via heartbeat Commit), installs a divergent snapshot
    // at base=2 (< commit_mem=3) across incarnation 1, holds declare() until note_time runs,
    // then clears exposed and persists sb.incarnation = 1.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Operator;
        c.catch_up_room = Some(0);
    });
    net.set_wall_all(700_000);
    let p = net.elect();
    net.submit_at(p, 80_000, b"d1", Promise::Replicated)
        .unwrap();
    net.step_ms(120);
    net.hold_all_disks(true);
    net.submit_at(p, 80_010, b"m2", Promise::Replicated)
        .unwrap();
    net.submit_at(p, 80_020, b"m3", Promise::Replicated)
        .unwrap();
    net.drain();
    assert_eq!(net.r(p).commit(), Lsn(1));
    assert_eq!(net.r(p).commit_mem(), Lsn(3));
    assert_eq!(net.r(p).head(), Lsn(3));

    // Isolate live leader `p`; crash and operator-waive the other two into incarnation 1.
    net.isolate(p, true);
    let others: Vec<u16> = [0, 1, 2].into_iter().filter(|&id| id != p).collect();
    for &id in &others {
        net.restart(id);
    }
    net.step_ms(400);
    for &id in &others {
        net.accept_loss(id).unwrap();
    }
    net.step_ms(400);
    let new_p = others
        .iter()
        .copied()
        .find(|&id| net.r(id).role() == Role::Primary)
        .expect("new primary in incarnation 1");
    assert_eq!(net.r(new_p).incarnation(), 1);
    assert_eq!(net.r(new_p).commit(), Lsn(2));

    // Snapshot & release at LSN 2 (< p.commit_mem = 3) on both quorum nodes.
    let snap_list = vec![(0u32, Lsn(1), 700_000u64)];
    for &id in &others {
        net.record_snapshot(id, 2, 80_000, &snap_list);
        net.release(id, 2);
    }
    net.step_ms(100);
    assert_eq!(net.r(new_p).base(), Lsn(2));

    // Drop every StartView to `p` so it follows purely via heartbeat Commit.
    net.drop_start_view_to.insert(p);
    net.nodes.get_mut(&p).unwrap().hold_disk = false;
    net.isolate(p, false);
    let mut installed_lsn = None;
    for _ in 0..200 {
        net.step_ms(10);
        if let Some(lsn) = net.nodes.get_mut(&p).unwrap().installed.pop() {
            installed_lsn = Some(lsn);
            break;
        }
    }
    assert_eq!(installed_lsn, Some(Lsn(2)));
    assert_eq!(net.r(p).base(), Lsn(2));
    assert_eq!(net.r(p).commit(), Lsn(2));
    assert_eq!(net.r(p).commit_mem(), Lsn(2));

    // Before note_time is called, declare() holds so sb.incarnation = 0 is never persisted.
    net.step_ms(60);
    assert!(
        net.r(p).log_view() < net.r(p).view(),
        "declare must wait for note_time after unnoted divergent snapshot install"
    );
    assert!(net.r(p).exposed());

    // Once note_time hands the snapshot's boundary list, declare() completes, clears
    // exposure, and records incarnation (1, 700_000) in the superblock.
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .note_time(Lsn(2), Timestamp(80_000), &snap_list);
    net.step_ms(160);
    assert_eq!(net.r(p).log_view(), net.r(p).view());
    assert_eq!(net.r(p).incarnation(), 1);
    assert_eq!(net.r(p).incarnation_at_ms(), 700_000);
    let sb = net.nodes[&p].store.superblock.expect("sb");
    assert!(
        !sb.exposed,
        "declare after cross-incarnation install clears exposure"
    );
    assert_eq!((sb.incarnation, sb.incarnation_at), (1, 700_000));

    // Part B: note_time accepts lsn < prev on strictly higher incarnation or divergent
    // re-decided boundary prefix, while still ignoring older same-chain snapshots.
    let r = &mut net.nodes.get_mut(&p).unwrap().replica;
    r.note_time(Lsn(10), Timestamp(100), &[(0, Lsn(1), 700_000)]);
    assert_eq!(r.noted_time(), Some((Lsn(10), Timestamp(100))));
    // Same chain, lower LSN -> ignored.
    r.note_time(Lsn(8), Timestamp(80), &[(0, Lsn(1), 700_000)]);
    assert_eq!(r.noted_time(), Some((Lsn(10), Timestamp(100))));
    // Empty prefix of current list, lower LSN -> ignored.
    r.note_time(Lsn(7), Timestamp(70), &[]);
    assert_eq!(r.noted_time(), Some((Lsn(10), Timestamp(100))));
    // Strictly higher incarnation at lower LSN -> accepted.
    r.note_time(
        Lsn(8),
        Timestamp(85),
        &[(0, Lsn(1), 700_000), (1, Lsn(6), 800_000)],
    );
    assert_eq!(r.noted_time(), Some((Lsn(8), Timestamp(85))));
    // Divergent re-decided boundary at lower LSN -> accepted.
    r.note_time(
        Lsn(6),
        Timestamp(65),
        &[(0, Lsn(1), 700_000), (1, Lsn(5), 900_000)],
    );
    assert_eq!(r.noted_time(), Some((Lsn(6), Timestamp(65))));
}

#[test]
fn split_headerless_run_overwritten_by_incarnation_declares_cleanly() {
    let mut b1 = Vec::new();
    let r1 = make_record_at(100, b"k1");
    let h1_hash = encode_batch(&mut b1, Lsn(1), 1, 0, &r1);
    let (h1, _) = decode_replica_batch_header_mark(&b1).unwrap();

    let inc_body = IncarnationBody {
        incarnation: 1,
        boundary: Lsn(1),
        hash: h1_hash,
        decided_at: 5_000,
    };
    let mut inc_frame = Vec::new();
    let inc_hash =
        encode_incarnation_entry_batch(&mut inc_frame, 2, 3, h1_hash, Timestamp(100), inc_body)
            .unwrap();
    let (h2, _) = decode_replica_batch_header_mark(&inc_frame).unwrap();

    // Node 1 starts anchored in view 1 with commit=1 and a headerless faulty run spanning 2..=3.
    let mut cfg = Config::new(CLUSTER, 0, 1, 3, 91);
    quick_base(&mut cfg);
    cfg.memory_acks = mem_on(MemoryQuorum::All);
    cfg.members = Some([0, 1, 2].into_iter().map(|id| make_member(id, 0)).collect());
    let sb = SuperblockState {
        cluster_id: CLUSTER,
        partition: 0,
        view: 1,
        voted_view: 1,
        commit_lsn: Lsn(1),
        commit_chain_hash: h1_hash,
        base: Lsn(0),
        base_chain_hash: 0,
        recovering: false,
        exposed: true,
        q_rec: 3,
        incarnation: 0,
        incarnation_at: 0,
        read_only_fence: Default::default(),
    };
    let boot = Boot {
        superblock: Some(sb),
        area: None,
        batches: vec![
            Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            },
            Found {
                first: 2,
                header: None,
                intact: false,
                marked: false,
            },
            Found {
                first: 4,
                header: None,
                intact: false,
                marked: false,
            },
        ],
        repairs: true,
    };
    let now = 1_000 * MS;
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, boot, now, &mut out).expect("anchored boot");
    // Drain initial boot disk op(s) before following view 3.
    let mut boot_ops = out
        .drain(..)
        .filter(|o| matches!(o, Output::Disk(_)))
        .count();
    while boot_ops > 0 {
        boot_ops -= 1;
        let mut next = Vec::new();
        r.disk_done(now + MS / 2, DiskDone::Done, &mut next);
        boot_ops += next
            .into_iter()
            .filter(|o| matches!(o, Output::Disk(_)))
            .count();
    }
    // Follow primary 0 in view 3 (StartView head = 2, incarnation = 1).
    r.receive(
        now + MS,
        Message::new(
            CLUSTER,
            0,
            0,
            3,
            Body::StartView {
                commit: 1,
                head: 2,
                incarnation: 1,
                incarnation_at: 5_000,
            },
        ),
        &mut out,
    );
    for o in out.drain(..) {
        if matches!(o, Output::Disk(_)) {
            r.disk_done(now + 2 * MS, DiskDone::Done, &mut Vec::new());
        }
    }
    // Deliver header for incarnation entry at 2 (splits headerless run 2..=3 via Overwrite).
    r.receive(
        now + 3 * MS,
        Message::new(
            CLUSTER,
            0,
            0,
            3,
            Body::Headers {
                normal: true,
                log_view: 3,
                head: 2,
                head_hash: inc_hash,
                after: 1,
                after_hash: h1_hash,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader::incarnation(h2)],
            },
        ),
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Send { message, .. }
            if matches!(message.body, Body::RepairRequest { first: 2, hash } if hash == inc_hash)
    )));
    out.clear();
    r.receive(
        now + 4 * MS,
        Message::new(
            CLUSTER,
            0,
            0,
            3,
            Body::Repair {
                first: 2,
                hash: inc_hash,
                base: 0,
                frame: Some(Bytes::from(inc_frame)),
            },
        ),
        &mut out,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::Overwrite { first: 2, .. })))
    );
    let mut pending_ops = out
        .drain(..)
        .filter(|o| matches!(o, Output::Disk(_)))
        .count();
    while pending_ops > 0 {
        pending_ops -= 1;
        let mut next = Vec::new();
        r.disk_done(now + 5 * MS, DiskDone::Done, &mut next);
        pending_ops += next
            .into_iter()
            .filter(|o| matches!(o, Output::Disk(_)))
            .count();
    }
    assert_eq!(r.incarnation(), 1);
    assert_eq!(r.incarnation_at_ms(), 5_000);
    assert_eq!(r.commit_mem(), Lsn(1));
    // Re-send header so sync advances matched to 2, truncates stale 3.., and declares view 3.
    r.receive(
        now + 6 * MS,
        Message::new(
            CLUSTER,
            0,
            0,
            3,
            Body::Headers {
                normal: true,
                log_view: 3,
                head: 2,
                head_hash: inc_hash,
                after: 1,
                after_hash: h1_hash,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader::incarnation(h2)],
            },
        ),
        &mut out,
    );
    let mut more = out
        .drain(..)
        .filter(|o| matches!(o, Output::Disk(_)))
        .count();
    while more > 0 {
        more -= 1;
        let mut next = Vec::new();
        r.disk_done(now + 7 * MS, DiskDone::Done, &mut next);
        more += next
            .into_iter()
            .filter(|o| matches!(o, Output::Disk(_)))
            .count();
    }
    assert_eq!(r.log_view(), 3);
    assert_eq!(r.head(), Lsn(2));
    assert!(!r.exposed());
    assert_ne!(r.role(), Role::Stopped);
}

#[test]
fn anchored_boot_tolerates_headerless_or_faulty_incarnation_batch_before_intact_incarnation() {
    let mut b1 = Vec::new();
    let r1 = make_record_at(100, b"k1");
    let h1_hash = encode_batch(&mut b1, Lsn(1), 1, 0, &r1);
    let (h1, _) = decode_replica_batch_header_mark(&b1).unwrap();

    let inc1 = IncarnationBody {
        incarnation: 1,
        boundary: Lsn(1),
        hash: h1_hash,
        decided_at: 1_000,
    };
    let mut b2 = Vec::new();
    let h2_hash =
        encode_incarnation_entry_batch(&mut b2, 2, 2, h1_hash, Timestamp(100), inc1).unwrap();
    let (h2, _) = decode_replica_batch_header_mark(&b2).unwrap();

    let mut b3 = Vec::new();
    let r3 = make_record_at(110, b"k3");
    let h3_hash = encode_batch(&mut b3, Lsn(3), 2, h2_hash, &r3);
    let (h3, _) = decode_replica_batch_header_mark(&b3).unwrap();

    let inc2 = IncarnationBody {
        incarnation: 2,
        boundary: Lsn(3),
        hash: h3_hash,
        decided_at: 2_000,
    };
    let mut b4 = Vec::new();
    encode_incarnation_entry_batch(&mut b4, 4, 3, h3_hash, Timestamp(110), inc2).unwrap();
    let (h4, _) = decode_replica_batch_header_mark(&b4).unwrap();

    let make_cfg = || {
        let mut cfg = Config::new(CLUSTER, 0, 1, 3, 95);
        quick_base(&mut cfg);
        cfg.memory_acks = mem_on(MemoryQuorum::All);
        cfg.members = Some([0, 1, 2].into_iter().map(|id| make_member(id, 0)).collect());
        cfg
    };
    let sb = SuperblockState {
        cluster_id: CLUSTER,
        partition: 0,
        view: 3,
        voted_view: 3,
        commit_lsn: Lsn(1),
        commit_chain_hash: h1_hash,
        base: Lsn(0),
        base_chain_hash: 0,
        recovering: false,
        exposed: false,
        q_rec: 0,
        incarnation: 2,
        incarnation_at: 2_000,
        read_only_fence: Default::default(),
    };

    // Sub-case A: batch 2 lost its header (faulty, headerless) before intact inc-2 at 4.
    let boot_a = Boot {
        superblock: Some(sb),
        area: None,
        batches: vec![
            Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            },
            Found {
                first: 2,
                header: None,
                intact: false,
                marked: false,
            },
            Found {
                first: 3,
                header: Some(h3),
                intact: true,
                marked: false,
            },
            Found {
                first: 4,
                header: Some(h4),
                intact: true,
                marked: false,
            },
        ],
        repairs: true,
    };
    let mut out = Vec::new();
    let ra = Replica::new_with_incarnations(
        make_cfg(),
        boot_a,
        &[FoundIncarnation {
            first: 4,
            body: Some(inc2),
        }],
        1_000 * MS,
        &mut out,
    )
    .expect("headerless gap stays anchored");
    assert_eq!(ra.role(), Role::ViewChange);
    assert_eq!(ra.counters().distrusted_logs, 0);
    assert_eq!(ra.incarnation(), 2);

    // Sub-case B: batch 2 has intact incarnation header but torn body (!intact, body: None).
    let boot_b = Boot {
        superblock: Some(sb),
        area: None,
        batches: vec![
            Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            },
            Found {
                first: 2,
                header: Some(h2),
                intact: false,
                marked: false,
            },
            Found {
                first: 3,
                header: Some(h3),
                intact: true,
                marked: false,
            },
            Found {
                first: 4,
                header: Some(h4),
                intact: true,
                marked: false,
            },
        ],
        repairs: true,
    };
    out.clear();
    let rb = Replica::new_with_incarnations(
        make_cfg(),
        boot_b,
        &[
            FoundIncarnation {
                first: 2,
                body: None,
            },
            FoundIncarnation {
                first: 4,
                body: Some(inc2),
            },
        ],
        1_000 * MS,
        &mut out,
    )
    .expect("corrupt-body faulty incarnation batch stays anchored");
    assert_eq!(rb.role(), Role::ViewChange);
    assert_eq!(rb.counters().distrusted_logs, 0);
    assert_eq!(rb.incarnation(), 2);

    // Sub-case C: intact incarnation batch with malformed body (body: None) is still distrusted.
    let boot_c = Boot {
        superblock: Some(sb),
        area: None,
        batches: vec![
            Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            },
            Found {
                first: 2,
                header: Some(h2),
                intact: true,
                marked: false,
            },
        ],
        repairs: true,
    };
    out.clear();
    let rc = Replica::new_with_incarnations(
        make_cfg(),
        boot_c,
        &[FoundIncarnation {
            first: 2,
            body: None,
        }],
        1_000 * MS,
        &mut out,
    )
    .expect("distrusts malformed intact incarnation batch");
    assert_eq!(rc.role(), Role::Recovering);
    assert_eq!(rc.counters().distrusted_logs, 1);
}

#[test]
fn faulty_highest_dvc_blocks_automatic_waiver_and_allows_operator_waiver() {
    // Part A (3 members, Automatic): all 3 exposed members crash and carry
    // `DVC_FLAG_LOST | DVC_FLAG_AUTO_ALLOWED`, while the member with the
    // highest head holds an intact batch 3 above the whole quorum (head 2)
    // followed by an unrepairable faulty batch 4 (`whole = false`).
    // `OnLoss::Automatic` must NOT waive `k` over `whole` (len 2 < n) because
    // choosing `greatest(&whole)` would silently drop intact durable batch 3;
    // the group must wait until an explicit operator `accept_loss` quorum
    // authorizes incarnation 1.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Automatic;
    });
    net.set_wall_all(1_700_000_000_000);
    let p = net.elect();
    net.submit_at(p, 10_000, b"a", Promise::Replicated).unwrap();
    net.submit_at(p, 10_010, b"b", Promise::Replicated).unwrap();
    net.step_ms(120);
    assert_eq!(net.r(p).commit(), Lsn(2));
    for id in [0, 1, 2] {
        assert!(net.r(id).exposed());
    }
    // Append an intact batch 3 and a corrupt batch 4 on `p`'s disk only so it
    // boots with `head = 4, faulty = 1 (whole = false)` above whole peers at 2.
    net.hold_all_disks(true);
    let mut b3 = Vec::new();
    let parent2 = net.r(p).hash_at(Lsn(2)).expect("hash at 2");
    let rec3 = make_record_at(10_020, b"c");
    let h3 = encode_batch(&mut b3, Lsn(3), net.r(p).view(), parent2, &rec3);
    let mut b4 = Vec::new();
    let rec4 = make_record_at(10_030, b"d");
    let _ = encode_batch(&mut b4, Lsn(4), net.r(p).view(), h3, &rec4);
    let last = b4.len() - 1;
    b4[last] ^= 0xff;
    {
        let batches = &mut net.nodes.get_mut(&p).unwrap().store.batches;
        batches.insert(3, Bytes::from(b3));
        batches.insert(4, Bytes::from(b4));
    }
    net.hold_all_disks(false);
    for id in [0, 1, 2] {
        net.restart(id);
    }
    assert_eq!(net.r(p).head(), Lsn(4));
    assert_eq!(net.r(p).faulty(), 1);
    net.step_ms(600);
    assert!(
        net.leader().is_none(),
        "automatic waiver must not drop a leading faulty member's intact durable suffix"
    );
    // Explicit operator authorization over a restart quorum opens incarnation 1.
    for id in [0, 1, 2] {
        net.accept_loss(id).expect("accept_loss");
    }
    net.step_ms(600);
    let p2 = net
        .leader()
        .expect("operator waiver opens incarnation 1 once authorized");
    assert_eq!(net.r(p2).incarnation(), 1);
    for id in [0, 1, 2] {
        assert_eq!(net.r(id).incarnation(), 1);
        assert_eq!(net.r(id).faulty(), 0);
        assert!(net.r(id).settled());
    }

    // Part B (5 members, Majority, Operator): member with highest head has a
    // faulty tail (`whole = false`) and KEPT memory (`kept(&got) = 3 >= k = 3`),
    // while `whole` has only 2 kept-memory members (`kept(&whole) = 2 < k = 3`).
    // Under `OnLoss::Operator`, the cluster must wait until operator `accept_loss`
    // covers a restart quorum (`3`) of `got` (even when one of those 3 is the
    // `!whole` member so `whole` alone has only `2` accept_loss flags).
    let mut net5 = Net::new(&[0, 1, 2, 3, 4], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Operator;
    });
    net5.set_wall_all(1_700_000_000_000);
    let p5 = net5.elect();
    net5.submit_at(p5, 20_000, b"a", Promise::Replicated)
        .unwrap();
    net5.submit_at(p5, 20_010, b"b", Promise::Replicated)
        .unwrap();
    net5.step_ms(160);
    assert_eq!(net5.r(p5).commit(), Lsn(2));
    // Pick 2 members to crash (lose memory), keep 2 whole members live, and
    // give the 5th (kept-memory) member a higher faulty batch at LSN 3 via a
    // failed disk read on its own corrupt batch.
    let peers: Vec<u16> = (0..5u16).filter(|&id| id != p5).collect();
    let (faulty_kept, lost_a, lost_b, whole_kept) = (peers[0], peers[1], peers[2], peers[3]);
    // Deliver batch 3 to `faulty_kept` only by submitting on `p5` while others
    // are isolated, then corrupting batch 3 on `faulty_kept` and suspecting it
    // without losing `faulty_kept`'s memory.
    net5.isolate(lost_a, true);
    net5.isolate(lost_b, true);
    net5.isolate(whole_kept, true);
    net5.submit_at(p5, 20_020, b"c", Promise::Replicated)
        .unwrap();
    net5.step_ms(60);
    assert_eq!(net5.r(faulty_kept).head(), Lsn(3));
    // Corrupt batch 3 on `faulty_kept`, remove it from `p5`, and crash
    // `{p5, lost_a}` so `faulty_kept` cannot repair batch 3 from `p5`.
    // Then trigger a readback (`suspect`) on `faulty_kept` so it marks batch 3
    // faulty while keeping its memory. After reconnecting, the 5 members are:
    // 2 lost (`p5`, `lost_a`) and 3 kept (`faulty_kept` with `!whole`, plus
    // whole `lost_b` and `whole_kept`).
    net5.nodes.get_mut(&p5).unwrap().store.batches.remove(&3);
    net5.restart(p5);
    net5.restart(lost_a);
    if let Some(frame) = net5
        .nodes
        .get_mut(&faulty_kept)
        .unwrap()
        .store
        .batches
        .get_mut(&3)
    {
        let mut owned = frame.to_vec();
        let idx = owned.len() - 1;
        owned[idx] ^= 0xff;
        *frame = Bytes::from(owned);
    }
    let mut out = Vec::new();
    net5.nodes
        .get_mut(&faulty_kept)
        .unwrap()
        .replica
        .suspect(Lsn(3), &mut out);
    net5.ingest(faulty_kept, out);
    net5.step_ms(40);
    assert_eq!(net5.r(faulty_kept).faulty(), 1);
    assert!(!net5.r(faulty_kept).lost_memory());

    net5.isolate(lost_a, false);
    net5.isolate(lost_b, false);
    net5.isolate(whole_kept, false);
    net5.step_ms(400);
    assert!(
        net5.leader().is_none(),
        "must wait for operator waiver when kept(&whole)=2 < k=3"
    );

    // Authorize loss on `{faulty_kept, p5, lost_a}`: 3 == restart_quorum in
    // `got`, even though `whole` alone only contains 2 accept_loss flags.
    for id in [faulty_kept, p5, lost_a] {
        net5.accept_loss(id).expect("accept_loss");
    }
    net5.step_ms(600);
    let leader5 = net5
        .leader()
        .expect("operator waiver over full DVC set opens incarnation 1");
    assert_eq!(net5.r(leader5).incarnation(), 1);
    for id in 0..5u16 {
        assert_eq!(net5.r(id).incarnation(), 1);
        assert_eq!(net5.r(id).faulty(), 0);
        assert!(net5.r(id).settled());
    }
}

#[test]
fn log_incarnation_preserves_superblock_incarnation_while_incarnation_batch_is_faulty() {
    let mut b1 = Vec::new();
    let h1_hash = encode_batch(&mut b1, Lsn(1), 1, 0, &make_record_at(100, b"k1"));
    let (h1, _) = decode_replica_batch_header_mark(&b1).unwrap();

    let inc1 = IncarnationBody {
        incarnation: 1,
        boundary: Lsn(1),
        hash: h1_hash,
        decided_at: 6_602,
    };
    let mut b2 = Vec::new();
    let h2_hash =
        encode_incarnation_entry_batch(&mut b2, 2, 2, h1_hash, Timestamp(100), inc1).unwrap();
    let (h2, _) = decode_replica_batch_header_mark(&b2).unwrap();

    let mut b3 = Vec::new();
    let h3_hash = encode_batch(&mut b3, Lsn(3), 2, h2_hash, &make_record_at(110, b"k3"));
    let (h3, _) = decode_replica_batch_header_mark(&b3).unwrap();

    let mut cfg = Config::new(CLUSTER, 0, 0, 3, 77);
    quick_base(&mut cfg);
    cfg.memory_acks = mem_on(MemoryQuorum::All);
    cfg.members = Some([0, 1, 2].into_iter().map(|id| make_member(id, 0)).collect());
    let sb = SuperblockState {
        cluster_id: CLUSTER,
        partition: 0,
        view: 2,
        voted_view: 3,
        commit_lsn: Lsn(3),
        commit_chain_hash: h3_hash,
        base: Lsn(0),
        base_chain_hash: 0,
        recovering: false,
        exposed: true,
        q_rec: 3,
        incarnation: 1,
        incarnation_at: 6_602,
        read_only_fence: Default::default(),
    };
    let boot = Boot {
        superblock: Some(sb),
        area: None,
        batches: vec![
            Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            },
            Found {
                first: 2,
                header: Some(h2),
                intact: false,
                marked: false,
            },
            Found {
                first: 3,
                header: Some(h3),
                intact: true,
                marked: false,
            },
        ],
        repairs: true,
    };
    let mut out = Vec::new();
    let r = Replica::new_with_incarnations(
        cfg,
        boot,
        &[FoundIncarnation {
            first: 2,
            body: None,
        }],
        1_000 * MS,
        &mut out,
    )
    .expect("stays anchored with faulty incarnation batch");
    assert_eq!(r.counters().distrusted_logs, 0);
    assert_eq!(r.role(), Role::ViewChange);
    assert_eq!(r.log_incarnation(), (1, 6_602));
    assert_eq!(r.incarnation(), 1);
    assert_eq!(r.incarnation_at_ms(), 6_602);
}

#[test]
fn recovering_member_is_not_settled_until_anchoring_superblock_is_durable() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Automatic;
    });
    net.set_wall_all(1_700_000_000_000);
    let p = net.elect();
    net.submit_at(p, 10_000, b"a", Promise::Replicated).unwrap();
    net.submit_at(p, 10_010, b"b", Promise::Replicated).unwrap();
    net.step_ms(120);
    assert_eq!(net.r(p).commit(), Lsn(2));

    let b = (0..3u16).find(|&id| id != p).unwrap();
    {
        let st = &mut net.nodes.get_mut(&b).unwrap().store;
        st.superblock.as_mut().expect("sb").recovering = true;
        st.batches.clear();
    }
    net.restart(b);
    assert_eq!(net.r(b).role(), Role::Recovering);
    assert!(!net.r(b).is_anchored());

    // Hold `b`'s disk and manually flush every disk op EXCEPT the anchoring
    // `DiskOp::Superblock { recovering: false }`.
    net.nodes.get_mut(&b).unwrap().hold_disk = true;
    let mut saw_anchoring_sb = false;
    for _ in 0..400 {
        net.drain();
        net.tick(MS);
        net.drain();
        while let Some(op) = net.nodes[&b].pending_disk.front() {
            let is_anchoring_sb = matches!(
                op,
                DiskOp::Superblock(s) | DiskOp::SuperblockWithArea(s, _) if !s.recovering
            );
            if is_anchoring_sb {
                saw_anchoring_sb = true;
                break;
            }
            assert!(net.flush_disk_one(b, true));
            net.drain();
        }
        if saw_anchoring_sb {
            break;
        }
    }
    assert!(
        saw_anchoring_sb,
        "recovering backup must issue anchoring superblock"
    );
    // While the anchoring superblock is still in flight on disk, `b` has
    // already caught up in memory (`Backup`, `head == 2`, `is_anchored`) but
    // MUST NOT report `settled() == true`.
    assert_eq!(net.r(b).role(), Role::Backup);
    assert_eq!(net.r(b).head(), Lsn(2));
    assert!(net.r(b).is_anchored());
    assert!(
        !net.r(b).settled(),
        "voting member must not report settled while sb_durable.recovering is still true"
    );

    // Once the anchoring superblock completes on disk, `settled()` becomes
    // true and an immediate crash/restart boots anchored.
    net.nodes.get_mut(&b).unwrap().hold_disk = false;
    net.step_ms(40);
    assert!(net.r(b).settled());
    net.restart(b);
    assert!(net.r(b).is_anchored());
    assert_eq!(net.r(b).role(), Role::ViewChange);
}

#[test]
fn truncation_with_faulty_committed_incarnation_repairs_instead_of_leaking_stale_incarnation() {
    // Build a 4-batch log where:
    // - LSN 1: plain (view 1)
    // - LSN 2: committed incarnation 1 at T1 = 6_602 (view 2)
    // - LSN 3: plain (view 2), committed
    // - LSN 4: uncommitted incarnation 2 at T2 = 9_900 (view 3, only on node 0)
    let mut b1 = Vec::new();
    let h1_hash = encode_batch(&mut b1, Lsn(1), 1, 0, &make_record_at(100, b"k1"));

    let inc1 = IncarnationBody {
        incarnation: 1,
        boundary: Lsn(1),
        hash: h1_hash,
        decided_at: 6_602,
    };
    let mut b2 = Vec::new();
    let h2_hash =
        encode_incarnation_entry_batch(&mut b2, 2, 2, h1_hash, Timestamp(100), inc1).unwrap();
    let mut b2_bad = b2.clone();
    let last_idx = b2_bad.len() - 1;
    b2_bad[last_idx] ^= 0xff;
    assert!(check_replica_batch_mark(&b2_bad).is_err());
    assert!(decode_replica_batch_header_mark(&b2_bad).is_ok());

    let mut b3 = Vec::new();
    let h3_hash = encode_batch(&mut b3, Lsn(3), 2, h2_hash, &make_record_at(110, b"k3"));

    let inc2 = IncarnationBody {
        incarnation: 2,
        boundary: Lsn(3),
        hash: h3_hash,
        decided_at: 9_900,
    };
    let mut b4 = Vec::new();
    let _h4_hash =
        encode_incarnation_entry_batch(&mut b4, 4, 3, h3_hash, Timestamp(110), inc2).unwrap();

    // Part 1 (Primary finish_install path): node 0 boots anchored in view 3
    // with `sb.incarnation = 2 (T2)`, faulty committed LSN 2, and uncommitted
    // LSN 4 (`inc 2`). Nodes 1 and 2 hold intact LSN 1..=3 (`inc 1`) in higher
    // log_view 4 (`voted_view = 5` so the next view is 6, led by node 0!).
    // When node 0 becomes primary of view 6 choosing log_view 4 (head 3, inc 1),
    // it truncates LSN 4, clears `sb_incarnation_trusted`, repairs LSN 2 from
    // peers BEFORE persisting its superblock or sending `StartView`, and never
    // sends stale `(2, 9_900)` or `(0, 0)`.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    net.set_wall_all(1_700_000_000_000);
    {
        let st0 = &mut net.nodes.get_mut(&0).unwrap().store;
        st0.superblock = Some(SuperblockState {
            cluster_id: CLUSTER,
            partition: 0,
            view: 3,
            voted_view: 5,
            commit_lsn: Lsn(3),
            commit_chain_hash: h3_hash,
            base: Lsn(0),
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 2,
            incarnation_at: 9_900,
            read_only_fence: Default::default(),
        });
        st0.batches.clear();
        st0.batches.insert(1, Bytes::from(b1.clone()));
        st0.batches.insert(2, Bytes::from(b2_bad.clone()));
        st0.batches.insert(3, Bytes::from(b3.clone()));
        st0.batches.insert(4, Bytes::from(b4.clone()));
    }
    for id in [1u16, 2] {
        let st = &mut net.nodes.get_mut(&id).unwrap().store;
        st.superblock = Some(SuperblockState {
            cluster_id: CLUSTER,
            partition: 0,
            view: 4,
            voted_view: 5,
            commit_lsn: Lsn(3),
            commit_chain_hash: h3_hash,
            base: Lsn(0),
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 1,
            incarnation_at: 6_602,
            read_only_fence: Default::default(),
        });
        st.batches.clear();
        st.batches.insert(1, Bytes::from(b1.clone()));
        st.batches.insert(2, Bytes::from(b2.clone()));
        st.batches.insert(3, Bytes::from(b3.clone()));
    }
    for id in [0u16, 1, 2] {
        net.restart(id);
    }
    assert_eq!(net.r(0).faulty(), 1);
    assert_eq!(net.r(0).head(), Lsn(4));
    assert_eq!(net.r(0).log_incarnation(), (2, 9_900));
    net.sent.clear();
    net.nodes.get_mut(&0).unwrap().disk_log.clear();

    net.step_ms(600);
    let leader = net
        .leader()
        .expect("cluster elects cleanly without halting backups");
    assert_eq!(
        leader, 0,
        "node 0 led view 6 and repaired LSN 2 before StartView"
    );
    for id in [0u16, 1, 2] {
        assert_ne!(net.r(id).role(), Role::Stopped);
        assert_eq!(net.r(id).counters().anomalies, 0);
        assert_eq!(net.r(id).incarnation(), 1);
        assert_eq!(net.r(id).incarnation_at_ms(), 6_602);
        assert_eq!(net.r(id).head(), Lsn(3));
        assert_eq!(net.r(id).faulty(), 0);
        assert!(net.r(id).settled());
    }
    for (from, _, msg) in &net.sent {
        if *from == 0
            && let Body::StartView {
                incarnation,
                incarnation_at,
                ..
            } = msg.body
        {
            assert_eq!(
                (incarnation, incarnation_at),
                (1, 6_602),
                "node 0 StartView must carry repaired incarnation (1, 6_602), never stale (2, 9_900) or (0, 0)"
            );
        }
    }
    for op in &net.nodes[&0].disk_log {
        if let DiskOp::Superblock(s) | DiskOp::SuperblockWithArea(s, _) = op
            && s.view >= 6
        {
            assert_eq!(
                (s.incarnation, s.incarnation_at),
                (1, 6_602),
                "node 0 view-6 superblock must persist repaired (1, 6_602)"
            );
        }
    }

    // Part 2 (Backup cut_after / declare path, including missed StartView):
    // nodes 1 and 2 elect node 1 in view 4 (`inc 1`, head 3) while node 0 is
    // isolated, then node 0 boots in view 3 with `sb.incarnation = 2`, faulty
    // LSN 2, and uncommitted LSN 4, misses StartView, syncs via headers,
    // truncates LSN 4, repairs LSN 2, and declares view 4 with `(1, 6_602)`.
    let mut net2 = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::All);
        c.on_loss = OnLoss::Automatic;
    });
    net2.set_wall_all(1_700_000_000_000);
    for id in [1u16, 2] {
        let st = &mut net2.nodes.get_mut(&id).unwrap().store;
        st.superblock = Some(SuperblockState {
            cluster_id: CLUSTER,
            partition: 0,
            view: 3,
            voted_view: 3,
            commit_lsn: Lsn(3),
            commit_chain_hash: h3_hash,
            base: Lsn(0),
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 1,
            incarnation_at: 6_602,
            read_only_fence: Default::default(),
        });
        st.batches.clear();
        st.batches.insert(1, Bytes::from(b1.clone()));
        st.batches.insert(2, Bytes::from(b2.clone()));
        st.batches.insert(3, Bytes::from(b3.clone()));
    }
    {
        let st0 = &mut net2.nodes.get_mut(&0).unwrap().store;
        st0.superblock = Some(SuperblockState {
            cluster_id: CLUSTER,
            partition: 0,
            view: 3,
            voted_view: 3,
            commit_lsn: Lsn(3),
            commit_chain_hash: h3_hash,
            base: Lsn(0),
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 2,
            incarnation_at: 9_900,
            read_only_fence: Default::default(),
        });
        st0.batches.clear();
        st0.batches.insert(1, Bytes::from(b1));
        st0.batches.insert(2, Bytes::from(b2_bad));
        st0.batches.insert(3, Bytes::from(b3));
        st0.batches.insert(4, Bytes::from(b4));
    }
    net2.isolate(0, true);
    for id in [0u16, 1, 2] {
        net2.restart(id);
    }
    net2.step_ms(400);
    let p2 = net2.leader().expect("nodes 1 and 2 elect in view 4+");
    assert_ne!(p2, 0);
    assert_eq!(net2.r(p2).incarnation(), 1);
    let p2_view = net2.r(p2).view();

    // Reconnect node 0 while dropping StartView to node 0 so it follows via
    // Commit/Prepare + Headers -> cut_after(3) -> declare().
    net2.drop_start_view_to.insert(0);
    net2.nodes.get_mut(&0).unwrap().disk_log.clear();
    net2.isolate(0, false);
    net2.step_ms(600);
    for id in [0u16, 1, 2] {
        assert_ne!(net2.r(id).role(), Role::Stopped);
        assert_eq!(net2.r(id).counters().anomalies, 0);
        assert_eq!(net2.r(id).incarnation(), 1);
        assert_eq!(net2.r(id).incarnation_at_ms(), 6_602);
        assert_eq!(net2.r(id).head(), Lsn(3));
        assert_eq!(net2.r(id).faulty(), 0);
        assert!(net2.r(id).settled());
    }
    for op in &net2.nodes[&0].disk_log {
        if let DiskOp::Superblock(s) | DiskOp::SuperblockWithArea(s, _) = op
            && s.view >= p2_view
        {
            assert_eq!(
                (s.incarnation, s.incarnation_at),
                (1, 6_602),
                "backup view superblock after truncation must persist repaired (1, 6_602)"
            );
        }
    }
}

#[test]
fn not_whole_untrusted_replica_with_uncommitted_faulty_incarnation_still_sends_dvc() {
    // Node 0 boots anchored in view 2 (`commit = 1`) with an unrepairable
    // body-corrupt uncommitted incarnation batch at LSN 2 (`view = 2`, above
    // commit, held by no peer) followed by a trailing uncommitted incarnation
    // batch at LSN 3 (`view = 3 > sb.view = 2`) that boot truncation cuts
    // (`sb_incarnation_trusted = false`). Node 1 holds the intact committed log
    // (`commit = 1, head = 1`) in higher `log_view = 3`, and node 2 is isolated.
    // Under D315, node 0 (`!whole`) must still send DoViewChange so the 2-of-3
    // quorum `{0, 1}` elects a primary and truncates node 0's corrupt tail.
    let mut b1 = Vec::new();
    let h1_hash = encode_batch(&mut b1, Lsn(1), 1, 0, &make_record_at(100, b"k1"));

    let inc1 = IncarnationBody {
        incarnation: 1,
        boundary: Lsn(1),
        hash: h1_hash,
        decided_at: 6_602,
    };
    let mut b2 = Vec::new();
    let h2_hash =
        encode_incarnation_entry_batch(&mut b2, 2, 2, h1_hash, Timestamp(100), inc1).unwrap();
    let mut b2_bad = b2.clone();
    let last_idx = b2_bad.len() - 1;
    b2_bad[last_idx] ^= 0xff;
    assert!(check_replica_batch_mark(&b2_bad).is_err());

    let inc2 = IncarnationBody {
        incarnation: 2,
        boundary: Lsn(2),
        hash: h2_hash,
        decided_at: 7_700,
    };
    let mut b3 = Vec::new();
    let _ = encode_incarnation_entry_batch(&mut b3, 3, 3, h2_hash, Timestamp(100), inc2).unwrap();

    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = mem_on(MemoryQuorum::Majority);
        c.on_loss = OnLoss::Automatic;
    });
    net.set_wall_all(1_700_000_000_000);
    {
        let st0 = &mut net.nodes.get_mut(&0).unwrap().store;
        st0.superblock = Some(SuperblockState {
            cluster_id: CLUSTER,
            partition: 0,
            view: 2,
            voted_view: 3,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1_hash,
            base: Lsn(0),
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
            read_only_fence: Default::default(),
        });
        st0.batches.clear();
        st0.batches.insert(1, Bytes::from(b1.clone()));
        st0.batches.insert(2, Bytes::from(b2_bad));
        st0.batches.insert(3, Bytes::from(b3));
    }
    {
        let st1 = &mut net.nodes.get_mut(&1).unwrap().store;
        st1.superblock = Some(SuperblockState {
            cluster_id: CLUSTER,
            partition: 0,
            view: 3,
            voted_view: 3,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1_hash,
            base: Lsn(0),
            base_chain_hash: 0,
            recovering: false,
            exposed: false,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
            read_only_fence: Default::default(),
        });
        st1.batches.clear();
        st1.batches.insert(1, Bytes::from(b1));
    }
    net.isolate(2, true);
    net.restart(0);
    net.restart(1);
    assert_eq!(net.r(0).head(), Lsn(2));
    assert_eq!(net.r(0).commit(), Lsn(1));
    assert_eq!(net.r(0).faulty(), 1);
    net.sent.clear();

    net.step_ms(600);
    let saw_dvc_from_0 = net.sent.iter().any(|(from, _, msg)| {
        *from == 0 && matches!(msg.body, Body::DoViewChange { whole: false, .. })
    });
    assert!(
        saw_dvc_from_0,
        "node 0 (!whole with faulty uncommitted tail) must still send DoViewChange"
    );
    let leader = net
        .leader()
        .expect("2-of-3 quorum elects cleanly with !whole peer");
    assert_eq!(net.r(leader).head(), Lsn(1));
    for id in [0u16, 1] {
        assert_eq!(net.r(id).faulty(), 0);
        assert_eq!(net.r(id).head(), Lsn(1));
        assert!(net.r(id).settled());
    }
}
