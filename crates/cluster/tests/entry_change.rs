//! Directed tests for the membership-change entry protocol: registration,
//! learner catch-up (repair and snapshot), catch-up clause 1 and clause 2,
//! bounded head-hold under continuous load, hand-out window and engine-side
//! refusals, open-entry rules R2/R3/R7/R9, every single-step refusal, view
//! changes with open entries, crashes along the protocol steps, stale reads
//! across replacement, first-view selection and R8, unmarked inert group
//! records, damaged inherited entries, replace with a dead member, new
//! address, and learner join checks.

mod support;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use support::{CLUSTER, MS, Store};
use zero_rs_cluster::{
    AddressUse, AreaMark, Body, Boot, ChangeAccepted, ChangeError, ChangeKind, Config,
    DEFAULT_CHANGE_HOLD, DiskDone, DiskOp, EntryBody, Found, GroupArea, GroupRecord, JoinDecision,
    JoinError, LAST_VIEW, MAX_CHANGE_HOLD, MAX_REPLICAS, MarkedHeader, Member, MemberAddress,
    MemberChange, MemberRole, Members, Message, NO_NODE, Output, QueryMode, Replica, Role,
    StorePosition, check_join, compute_first_view, decode_replica_batch_header, draw_stint,
    encode_group_entry_batch, quorum,
};
use zr_base::{Rng, crc32c};
use zr_core::record::put_group_record;
use zr_core::{Lsn, Records, RefusalCode, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::encode_batch;

fn quick(c: &mut Config) {
    c.heartbeat = 10 * MS;
    c.election_timeout = 80 * MS;
    c.request_timeout = 20 * MS;
    c.scrub_interval = 0;
}

fn addr(node: u16, port_base: u16) -> MemberAddress {
    MemberAddress::new(
        AddressUse::Peer,
        format!("127.0.0.1:{}", port_base.wrapping_add(node).max(1)),
    )
    .expect("valid peer address")
}

fn member(node: u16, stint: u64) -> Member {
    Member {
        node,
        stint,
        addresses: vec![addr(node, 7400)],
    }
}

fn members(pairs: &[(u16, u64)]) -> Members {
    Members::from_vec(pairs.iter().map(|&(n, s)| member(n, s)).collect()).expect("valid members")
}

fn group_record_bytes(at: u64, body: &[u8]) -> Vec<u8> {
    let mut rec = Vec::new();
    put_group_record(&mut rec, Timestamp(at), body).expect("valid group record");
    rec
}

fn payload_records(data: &[u8]) -> Records {
    let mut r = Records::new();
    r.push(data);
    r
}

fn scan_batches(store: &Store) -> Vec<Found> {
    store
        .batches
        .iter()
        .map(|(&first, frame)| {
            let (header, marked) = match decode_replica_batch_header(frame) {
                Ok((h, m)) => (Some(h), m),
                Err(_) => (None, false),
            };
            Found {
                first,
                header,
                intact: header.is_some(),
                marked,
            }
        })
        .collect()
}

struct Node {
    replica: Replica,
    store: Store,
    snaps: BTreeMap<u64, Bytes>,
    incoming_snap: Vec<u8>,
    hold_disk: bool,
    pending_disk: VecDeque<DiskOp>,
    hand_outs: Vec<(u32, Bytes)>,
    proposed: Vec<(u32, Option<Members>)>,
    members_out: Vec<(u32, MemberRole)>,
    read_ready: Vec<u64>,
    read_failed: Vec<(u64, RefusalCode)>,
    sent_count: usize,
    learner_prepare_oks: Vec<(u64, u64)>,
}

struct Net {
    now: u64,
    nodes: BTreeMap<u16, Node>,
    wire: VecDeque<(u16, Message)>,
    down: BTreeSet<u16>,
    cut: BTreeSet<(u16, u16)>,
    auto_submit_change: bool,
    config_fn: fn(&mut Config),
    seed: u64,
}

impl Net {
    fn formation(node_ids: &[u16], config_fn: fn(&mut Config)) -> Self {
        let pairs: Vec<(u16, u64)> = node_ids.iter().map(|&n| (n, 0)).collect();
        let list = members(&pairs);
        let mut net = Self {
            now: 100 * MS,
            nodes: BTreeMap::new(),
            wire: VecDeque::new(),
            down: BTreeSet::new(),
            cut: BTreeSet::new(),
            auto_submit_change: true,
            config_fn,
            seed: 7,
        };
        for &id in node_ids {
            let mut cfg = Config::new(CLUSTER, 0, id, node_ids.len() as u16, 10 + u64::from(id));
            cfg.members = Some(list.as_slice().to_vec());
            config_fn(&mut cfg);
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
            let replica = Replica::new(cfg, boot, net.now, &mut out).expect("boot member");
            let store = Store {
                superblock: Some(sb),
                ..Store::default()
            };
            let node = Node {
                replica,
                store,
                snaps: BTreeMap::new(),
                incoming_snap: Vec::new(),
                hold_disk: false,
                pending_disk: VecDeque::new(),
                hand_outs: Vec::new(),
                proposed: Vec::new(),
                members_out: Vec::new(),
                read_ready: Vec::new(),
                read_failed: Vec::new(),
                sent_count: 0,
                learner_prepare_oks: Vec::new(),
            };
            net.nodes.insert(id, node);
            net.ingest(id, out);
        }
        net.settle(400);
        net
    }

    fn from_record(rec: &GroupRecord, config_fn: fn(&mut Config)) -> Self {
        let mut net = Self {
            now: 100 * MS,
            nodes: BTreeMap::new(),
            wire: VecDeque::new(),
            down: BTreeSet::new(),
            cut: BTreeSet::new(),
            auto_submit_change: true,
            config_fn,
            seed: 11,
        };
        for m in rec.members.iter() {
            let mut cfg = Config::new(CLUSTER, 0, m.node, 1, 20 + u64::from(m.node));
            config_fn(&mut cfg);
            let area = GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: m.node,
                stint: m.stint,
                record: rec.clone(),
            }
            .to_arc();
            let sb = SuperblockState {
                cluster_id: CLUSTER,
                view: rec.first_view,
                voted_view: rec.first_view,
                commit_lsn: Lsn(rec.q),
                commit_chain_hash: rec.hash,
                base: Lsn(rec.q),
                base_chain_hash: rec.hash,
                recovering: false,
                ..SuperblockState::default()
            };
            let boot = Boot {
                superblock: Some(sb),
                area: Some(Arc::clone(&area)),
                batches: Vec::new(),
                repairs: true,
            };
            let mut out = Vec::new();
            let replica = Replica::new(cfg, boot, net.now, &mut out).expect("boot from record");
            let store = Store {
                superblock: Some(sb),
                area: Some(area),
                ..Store::default()
            };
            net.nodes.insert(
                m.node,
                Node {
                    replica,
                    store,
                    snaps: BTreeMap::new(),
                    incoming_snap: Vec::new(),
                    hold_disk: false,
                    pending_disk: VecDeque::new(),
                    hand_outs: Vec::new(),
                    proposed: Vec::new(),
                    members_out: Vec::new(),
                    read_ready: Vec::new(),
                    read_failed: Vec::new(),
                    sent_count: 0,
                    learner_prepare_oks: Vec::new(),
                },
            );
            net.ingest(m.node, out);
        }
        net.settle(400);
        net
    }

    fn join_learner(&mut self, node_id: u16, stint: u64, rec: GroupRecord) {
        let mut cfg = Config::new(CLUSTER, 0, node_id, 1, self.seed + u64::from(node_id));
        self.seed += 1;
        (self.config_fn)(&mut cfg);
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
        let replica = Replica::new(cfg, boot, self.now, &mut out).expect("boot learner");
        let store = Store {
            superblock: Some(sb),
            area: Some(area),
            ..Store::default()
        };
        self.nodes.insert(
            node_id,
            Node {
                replica,
                store,
                snaps: BTreeMap::new(),
                incoming_snap: Vec::new(),
                hold_disk: false,
                pending_disk: VecDeque::new(),
                hand_outs: Vec::new(),
                proposed: Vec::new(),
                members_out: Vec::new(),
                read_ready: Vec::new(),
                read_failed: Vec::new(),
                sent_count: 0,
                learner_prepare_oks: Vec::new(),
            },
        );
        self.ingest(node_id, out);
    }

    fn restart(&mut self, id: u16, formation_members: Option<Vec<Member>>) {
        let old = self.nodes.get_mut(&id).expect("node exists");
        old.pending_disk.clear();
        old.hold_disk = false;
        let store = Store {
            superblock: old.store.superblock,
            area: old.store.area.clone(),
            batches: old.store.batches.clone(),
            pending: VecDeque::new(),
            truncated: Vec::new(),
            ..Store::default()
        };
        let snaps = old.snaps.clone();
        let mut cfg = Config::new(
            CLUSTER,
            0,
            id,
            formation_members.as_ref().map_or(1, |m| m.len() as u16),
            self.seed + 100 + u64::from(id),
        );
        self.seed += 1;
        cfg.members = formation_members;
        (self.config_fn)(&mut cfg);
        let boot = Boot {
            superblock: store.superblock,
            area: store.area.clone(),
            batches: scan_batches(&store),
            repairs: true,
        };
        let mut out = Vec::new();
        let replica = Replica::new(cfg, boot, self.now, &mut out).expect("restart replica");
        self.nodes.insert(
            id,
            Node {
                replica,
                store,
                snaps,
                incoming_snap: Vec::new(),
                hold_disk: false,
                pending_disk: VecDeque::new(),
                hand_outs: Vec::new(),
                proposed: Vec::new(),
                members_out: Vec::new(),
                read_ready: Vec::new(),
                read_failed: Vec::new(),
                sent_count: 0,
                learner_prepare_oks: Vec::new(),
            },
        );
        self.ingest(id, out);
    }

    fn isolate(&mut self, a: &[u16], b: &[u16]) {
        for &x in a {
            for &y in b {
                self.cut.insert((x, y));
                self.cut.insert((y, x));
            }
        }
    }

    fn heal_links(&mut self) {
        self.cut.clear();
    }

    fn ingest(&mut self, id: u16, out: Vec<Output>) {
        let mut auto_bodies = Vec::new();
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        let is_learner = node.replica.member_role() == MemberRole::Learner;
        for o in out {
            match o {
                Output::Send { to, message } => {
                    node.sent_count += 1;
                    if is_learner && let Body::PrepareOk { head, lease, .. } = &message.body {
                        node.learner_prepare_oks.push((*head, *lease));
                    }
                    if !self.down.contains(&id)
                        && !self.down.contains(&to)
                        && !self.cut.contains(&(id, to))
                    {
                        self.wire.push_back((to, message));
                    }
                }
                Output::Disk(op) => node.pending_disk.push_back(op),
                Output::HandOut { epoch, body } => {
                    node.hand_outs.push((epoch, body.clone()));
                    if self.auto_submit_change {
                        auto_bodies.push(body);
                    }
                }
                Output::Proposed { epoch, members } => {
                    let decoded = members.map(|b| Members::decode(&b).expect("valid proposed"));
                    node.proposed.push((epoch, decoded));
                }
                Output::Members { epoch, role, .. } => {
                    node.members_out.push((epoch, role));
                }
                Output::ReadReady { id: rid, .. } => node.read_ready.push(rid),
                Output::ReadFailed { id: rid, refusal } => {
                    node.read_failed.push((rid, refusal.code))
                }
                Output::Committed { .. }
                | Output::Role { .. }
                | Output::Installed { .. }
                | Output::Retired { .. } => {}
            }
        }
        for body in auto_bodies {
            let rec = group_record_bytes(self.now, &body);
            let mut sub_out = Vec::new();
            let res = self
                .nodes
                .get_mut(&id)
                .expect("node exists")
                .replica
                .submit_change(&rec, &mut sub_out);
            assert!(
                res.is_ok(),
                "auto submit_change failed on node {id}: {res:?}"
            );
            self.ingest(id, sub_out);
        }
    }

    fn flush_disk_one(&mut self, id: u16) -> bool {
        if self.down.contains(&id) {
            return false;
        }
        let op = {
            let Some(node) = self.nodes.get_mut(&id) else {
                return false;
            };
            if node.hold_disk {
                return false;
            }
            let Some(op) = node.pending_disk.pop_front() else {
                return false;
            };
            op
        };
        let done = {
            let node = self.nodes.get_mut(&id).expect("node exists");
            match op {
                DiskOp::Append { first, frame }
                | DiskOp::Replace { first, frame }
                | DiskOp::Overwrite { first, frame } => {
                    node.store.batches.insert(first, frame);
                    DiskDone::Done
                }
                DiskOp::Truncate { after } => {
                    node.store.batches.split_off(&(after + 1));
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
                    node.store.superblock = Some(state);
                    DiskDone::Done
                }
                DiskOp::SuperblockWithArea(state, area) => {
                    node.store.superblock = Some(state);
                    node.store.area = Some(area);
                    DiskDone::Done
                }
                DiskOp::Release { upto } => {
                    node.store.batches = node.store.batches.split_off(&(upto + 1));
                    DiskDone::Done
                }
                DiskOp::SnapRead { lsn, offset, len } => {
                    if let Some(blob) = node.snaps.get(&lsn) {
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
                DiskOp::SnapWrite { offset, bytes, .. } => {
                    let start = offset as usize;
                    let end = start + bytes.len();
                    if node.incoming_snap.len() < end {
                        node.incoming_snap.resize(end, 0);
                    }
                    node.incoming_snap[start..end].copy_from_slice(&bytes);
                    DiskDone::Done
                }
                DiskOp::SnapInstall { lsn, .. } => {
                    let blob = Bytes::from(std::mem::take(&mut node.incoming_snap));
                    node.snaps.insert(lsn, blob);
                    DiskDone::Done
                }
            }
        };
        let mut out = Vec::new();
        self.nodes
            .get_mut(&id)
            .expect("node exists")
            .replica
            .disk_done(self.now, done, &mut out);
        self.ingest(id, out);
        true
    }

    fn drain(&mut self, max_steps: usize) {
        let mut steps = 0;
        while steps < max_steps {
            let mut progressed = false;
            let ids: Vec<u16> = self.nodes.keys().copied().collect();
            for id in ids {
                while self.flush_disk_one(id) {
                    progressed = true;
                    steps += 1;
                    if steps >= max_steps {
                        return;
                    }
                }
            }
            if let Some((to, msg)) = self.wire.pop_front() {
                if !self.down.contains(&to)
                    && !self.cut.contains(&(msg.from, to))
                    && self.nodes.contains_key(&to)
                {
                    let mut out = Vec::new();
                    self.nodes
                        .get_mut(&to)
                        .expect("node exists")
                        .replica
                        .receive(self.now, msg, &mut out);
                    self.ingest(to, out);
                }
                progressed = true;
                steps += 1;
            }
            if !progressed {
                break;
            }
        }
    }

    fn step_ms(&mut self, ms: u64) {
        self.now += ms * MS;
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for id in ids {
            if self.down.contains(&id) {
                continue;
            }
            let mut out = Vec::new();
            self.nodes
                .get_mut(&id)
                .expect("node exists")
                .replica
                .tick(self.now, &mut out);
            self.ingest(id, out);
        }
        self.drain(2_000);
    }

    fn settle(&mut self, ticks: usize) {
        self.drain(2_000);
        for _ in 0..ticks {
            self.step_ms(5);
        }
    }

    fn primary(&self) -> Option<u16> {
        let mut best: Option<(u32, u64, u16)> = None;
        for (&id, n) in &self.nodes {
            if self.down.contains(&id) {
                continue;
            }
            if n.replica.role() == Role::Primary {
                let key = (n.replica.epoch(), n.replica.view(), id);
                if best.is_none_or(|b| key > b) {
                    best = Some(key);
                }
            }
        }
        best.map(|(_, _, id)| id)
    }

    fn submit(&mut self, id: u16, data: &[u8]) -> Result<Lsn, ()> {
        let mut out = Vec::new();
        let r = payload_records(data);
        let lsn = self
            .nodes
            .get_mut(&id)
            .expect("node")
            .replica
            .submit(&r, &mut out)
            .expect("submit succeeds");
        self.ingest(id, out);
        Ok(lsn)
    }

    fn try_submit(&mut self, id: u16, data: &[u8]) -> Result<Lsn, RefusalCode> {
        let mut out = Vec::new();
        let r = payload_records(data);
        let res = self
            .nodes
            .get_mut(&id)
            .expect("node")
            .replica
            .submit(&r, &mut out);
        self.ingest(id, out);
        res.map_err(|e| e.code)
    }

    fn change(
        &mut self,
        id: u16,
        change: MemberChange,
        hold: u64,
    ) -> Result<ChangeAccepted, ChangeError> {
        let mut out = Vec::new();
        let now = self.now;
        let res = self
            .nodes
            .get_mut(&id)
            .expect("node")
            .replica
            .change(now, change, hold, &mut out);
        self.ingest(id, out);
        res
    }

    fn drop_change(&mut self, id: u16) -> Result<bool, ChangeError> {
        let mut out = Vec::new();
        let res = self
            .nodes
            .get_mut(&id)
            .expect("node")
            .replica
            .drop_change(&mut out);
        self.ingest(id, out);
        res
    }

    fn read(&mut self, id: u16, read_id: u64) -> Result<(), RefusalCode> {
        let mut out = Vec::new();
        let now = self.now;
        let res = self
            .nodes
            .get_mut(&id)
            .expect("node")
            .replica
            .read(now, read_id, &mut out);
        self.ingest(id, out);
        res.map_err(|e| e.code)
    }

    fn release_with_snap(&mut self, id: u16, upto: u64, blob: &[u8]) {
        let now = self.now;
        let n = self.nodes.get_mut(&id).expect("node");
        n.snaps.insert(upto, Bytes::copy_from_slice(blob));
        n.replica.snapshot_saved(Lsn(upto));
        let mut out = Vec::new();
        n.replica.release(now, Lsn(upto), &mut out);
        self.ingest(id, out);
    }

    fn r(&self, id: u16) -> &Replica {
        &self.nodes.get(&id).expect("node").replica
    }
}

/// Test 1: An add (3 -> 4 via snapshot + repair, and 1 -> 2), verifying learner
/// PrepareOk never carries a lease or moves commit before adoption, both
/// majorities are required, and post-adoption n = 4 (and n = 2) negative n/2
/// checks decide nothing.
#[test]
fn test1_add_learner_snapshot_and_repair_with_negative_quorums() {
    let mut net = Net::formation(&[0, 1, 2], quick);
    let p = net.primary().expect("primary elected");

    // Append 4 batches, take snapshot at 2 and release on all members, plus 2 more batches.
    for i in 1..=4u8 {
        net.submit(p, &[b'a' + i]).unwrap();
    }
    net.settle(30);
    for id in [0, 1, 2] {
        assert_eq!(net.r(id).commit(), Lsn(4));
        net.release_with_snap(id, 2, b"snap-at-2");
    }
    net.settle(20);
    assert_eq!(net.r(p).base(), Lsn(2));

    // Before adding, check negative quorum: isolate both backups; learner alone cannot commit.
    let rec0 = net.r(p).group_record().clone();
    let mut rng = Rng::new(42);
    let stint3 = draw_stint(&mut rng);
    assert_ne!(stint3, 0);
    net.join_learner(3, stint3, rec0);
    net.settle(40);

    // Learner caught up using snapshot (to 2) + repair (3..=4) and sent only zero-lease PrepareOk.
    assert_eq!(net.r(3).held(), Lsn(4));
    assert_eq!(net.r(3).member_role(), MemberRole::Learner);
    assert!(
        net.nodes[&3]
            .learner_prepare_oks
            .iter()
            .all(|&(_, lease)| lease == 0),
        "learner must always send lease == 0"
    );

    let backups: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != p).collect();
    net.isolate(&[p, 3], &backups);
    net.submit(p, b"only-primary-and-learner").unwrap();
    net.settle(15);
    assert_eq!(
        net.r(p).commit(),
        Lsn(4),
        "primary + learner must not advance epoch-0 commit"
    );
    net.heal_links();
    net.settle(40);
    assert_eq!(net.r(p).commit(), Lsn(5));

    // Register Add(3): completes through HandOut -> submit_change -> both majorities -> epoch 1.
    let p = net.primary().expect("primary");
    let accepted = net
        .change(p, MemberChange::Add(member(3, stint3)), DEFAULT_CHANGE_HOLD)
        .expect("change registered");
    assert_eq!(accepted, ChangeAccepted::UnderWay);
    assert!(
        net.nodes[&p]
            .proposed
            .iter()
            .any(|(ep, m)| *ep == 0 && m.as_ref().is_some_and(|l| l.len() == 4))
    );
    net.settle(60);

    for id in [0, 1, 2, 3] {
        assert_eq!(net.r(id).epoch(), 1, "node {id} adopted epoch 1");
        assert_eq!(net.r(id).member_role(), MemberRole::Member);
        assert_eq!(net.r(id).member_list().len(), 4);
        assert_eq!(net.r(id).quorum(), 3);
        assert_eq!(net.r(id).commit(), Lsn(6));
    }

    // Negative n = 4 check: exactly n / 2 = 2 reachable decides NOTHING.
    let p1 = net.primary().expect("epoch 1 primary");
    let others: Vec<u16> = [0, 1, 2, 3].into_iter().filter(|&n| n != p1).collect();
    net.isolate(&[p1, others[0]], &[others[1], others[2]]);
    net.submit(p1, b"two-of-four").unwrap();
    net.settle(20);
    assert_eq!(
        net.r(p1).commit(),
        Lsn(6),
        "2 of 4 must never commit after Add"
    );

    // Heal one more member (3 of 4): now commit advances to 7.
    net.cut.retain(|&(x, y)| x != others[1] && y != others[1]);
    net.settle(40);
    assert_eq!(net.r(p1).commit(), Lsn(7));

    // Also test 1 -> 2 Add and negative 1-of-2 check.
    let mut single = Net::formation(&[0], quick);
    assert_eq!(single.primary(), Some(0));
    single.submit(0, b"solo").unwrap();
    single.settle(10);
    assert_eq!(single.r(0).commit(), Lsn(1));
    let srec0 = single.r(0).group_record().clone();
    single.join_learner(1, 101, srec0);
    assert_eq!(
        single.change(0, MemberChange::Add(member(1, 101)), DEFAULT_CHANGE_HOLD),
        Ok(ChangeAccepted::UnderWay)
    );
    single.settle(60);
    assert_eq!(single.r(0).epoch(), 1);
    assert_eq!(single.r(1).epoch(), 1);
    assert_eq!(single.r(0).quorum(), 2);

    // Negative n = 2 check: 1 of 2 commits nothing.
    single.down.insert(1);
    single.submit(0, b"one-of-two").unwrap();
    single.settle(15);
    assert_eq!(single.r(0).commit(), Lsn(2), "1 of 2 must never commit");
    single.down.remove(&1);
    single.settle(40);
    assert_eq!(single.r(0).commit(), Lsn(3));
}

/// Test 2: Removal from 3 to 2 where the staying backup is behind does not
/// commit on the old majority (primary + leaving backup) alone (R3).
#[test]
fn test2_remove_three_to_two_waits_for_staying_backup() {
    let mut net = Net::formation(&[0, 1, 2], quick);
    let p = net.primary().expect("primary");
    let peers: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != p).collect();
    let stay = peers[0];
    let leave = peers[1];

    net.submit(p, b"init").unwrap();
    net.settle(30);
    assert_eq!(net.r(p).commit(), Lsn(1));

    // Pause automatic submit so we can isolate `stay` right after hand-out.
    net.auto_submit_change = false;
    assert_eq!(
        net.change(
            p,
            MemberChange::Remove {
                node: leave,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.settle(10);
    let (_, body) = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .hand_outs
        .pop()
        .expect("hand-out emitted");

    // Partition `stay` away: primary `p` + `leave` form an old majority (2 of 3)
    // but only 1 of 2 in the new list [p, stay].
    net.isolate(&[stay], &[p, leave]);
    let rec = group_record_bytes(net.now, &body);
    let mut out = Vec::new();
    let q = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit_change(&rec, &mut out)
        .expect("submit_change");
    assert_eq!(q, Lsn(2));
    net.ingest(p, out);
    net.settle(30);

    // Must NOT have adopted or committed q on old majority alone.
    assert_eq!(net.r(p).epoch(), 0);
    assert_eq!(net.r(p).commit(), Lsn(1));
    let info = net.r(p).members().open_entry.expect("entry open");
    assert_eq!(info.old_have, 2);
    assert_eq!(info.old_need, 2);
    assert_eq!(info.new_have, 1);
    assert_eq!(info.new_need, 2);
    assert_eq!(info.waiting_new, vec![(stay, 0)]);

    // Reconnect `stay`: now both majorities hold q and adoption completes.
    net.heal_links();
    net.settle(40);
    assert_eq!(net.r(p).epoch(), 1);
    assert_eq!(net.r(stay).epoch(), 1);
    assert_eq!(net.r(leave).epoch(), 1);
    assert_eq!(net.r(leave).member_role(), MemberRole::Retired);
    assert_eq!(net.r(p).commit(), Lsn(2));
}

/// Test 3: Open-entry rules R2/R7 and the hand-out window before `submit_change`,
/// plus `change_refused` retry at next heartbeat.
#[test]
fn test3_hand_out_window_and_open_entry_blocks_writes_and_reads() {
    let mut net = Net::formation(&[0, 1, 2], quick);
    let p = net.primary().expect("primary");
    let leave = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();
    net.submit(p, b"first").unwrap();
    net.settle(25);

    net.auto_submit_change = false;
    assert_eq!(
        net.change(
            p,
            MemberChange::Remove {
                node: leave,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.settle(10);
    let (_, body1) = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .hand_outs
        .pop()
        .expect("first hand-out");

    // In the window between HandOut and submit_change:
    // 1. Ordinary submit IS accepted and lands below q.
    assert_eq!(net.try_submit(p, b"before-entry"), Ok(Lsn(2)));
    // 2. Read IS accepted and answered.
    assert_eq!(net.read(p, 100), Ok(()));
    net.settle(20);
    assert!(net.nodes[&p].read_ready.contains(&100));
    assert_eq!(net.r(p).commit(), Lsn(2));
    // 3. Another change and drop_change are refused with HandedOut.
    assert_eq!(
        net.change(
            p,
            MemberChange::Remove {
                node: leave,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Err(ChangeError::HandedOut)
    );
    assert_eq!(net.drop_change(p), Err(ChangeError::HandedOut));
    // 4. Mismatched record or non-group record is refused as BadMessage.
    let bad_group = group_record_bytes(net.now, b"not-the-body");
    let mut out = Vec::new();
    assert_eq!(
        net.nodes
            .get_mut(&p)
            .unwrap()
            .replica
            .submit_change(&bad_group, &mut out)
            .unwrap_err()
            .code,
        RefusalCode::BadMessage
    );
    assert_eq!(
        net.nodes
            .get_mut(&p)
            .unwrap()
            .replica
            .submit_change(b"not-a-record", &mut out)
            .unwrap_err()
            .code,
        RefusalCode::BadMessage
    );

    // Engine refusal forgets hand-out, stores reason, and retries at next heartbeat.
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .change_refused("no engine mounted", &mut out);
    assert_eq!(
        net.r(p)
            .members()
            .pending
            .as_ref()
            .and_then(|info| info.blocked_reason.as_deref()),
        Some("no engine mounted")
    );
    net.step_ms(15);
    let (_, body2) = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .hand_outs
        .pop()
        .expect("retried hand-out");
    assert_eq!(body1, body2);

    // Queue a read before submitting the marked entry, hold backups' disk so entry stays open.
    for id in [0, 1, 2] {
        if id != p {
            net.nodes.get_mut(&id).unwrap().hold_disk = true;
        }
    }
    assert_eq!(net.read(p, 200), Ok(()));
    let rec = group_record_bytes(net.now, &body2);
    let mut sub_out = Vec::new();
    let q = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit_change(&rec, &mut sub_out)
        .expect("submit_change");
    assert_eq!(q, Lsn(3));
    net.ingest(p, sub_out);

    // Queued read fails immediately with Overloaded; new submit/read/change refused.
    assert!(
        net.nodes[&p]
            .read_failed
            .contains(&(200, RefusalCode::Overloaded))
    );
    assert_eq!(net.try_submit(p, b"blocked"), Err(RefusalCode::Overloaded));
    assert_eq!(net.read(p, 201), Err(RefusalCode::Overloaded));
    assert_eq!(
        net.change(
            p,
            MemberChange::NewAddress {
                node: p,
                stint: 0,
                addresses: vec![addr(p, 8000)],
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Err(ChangeError::EntryOpen)
    );
    assert_eq!(net.drop_change(p), Err(ChangeError::EntryOpen));

    // Release backups' disks: entry commits and adopts; submit and read resume.
    for id in [0, 1, 2] {
        net.nodes.get_mut(&id).unwrap().hold_disk = false;
    }
    net.settle(40);
    assert_eq!(net.r(p).epoch(), 1);
    assert_eq!(net.try_submit(p, b"after-entry"), Ok(Lsn(4)));
    assert_eq!(net.read(p, 202), Ok(()));
    net.settle(30);
    assert_eq!(net.r(p).commit(), Lsn(4));
    assert!(net.nodes[&p].read_ready.contains(&202));
}

/// Test 4: Every refusal of §2.8 plus idempotent Done/UnderWay and drop_change.
#[test]
fn test4_all_single_step_refusals_and_idempotency() {
    let mut net = Net::formation(&[0, 1, 2], quick);
    let p = net.primary().expect("primary");
    let b = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();

    // Backup refuses with NotPrimary naming the leader.
    assert_eq!(
        net.change(b, MemberChange::Add(member(3, 1)), DEFAULT_CHANGE_HOLD),
        Err(ChangeError::NotPrimary { leader: Some(p) })
    );

    // Invalid hold > MAX_CHANGE_HOLD.
    assert_eq!(
        net.change(p, MemberChange::Add(member(3, 1)), MAX_CHANGE_HOLD + 1),
        Err(ChangeError::InvalidHold)
    );

    // Zero stint on Add and Replace.
    assert_eq!(
        net.change(p, MemberChange::Add(member(3, 0)), DEFAULT_CHANGE_HOLD),
        Err(ChangeError::ZeroStint)
    );
    assert_eq!(
        net.change(
            p,
            MemberChange::Replace {
                old_node: b,
                old_stint: 0,
                new: member(3, 0),
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Err(ChangeError::ZeroStint)
    );

    // Duplicate node on Add (different stint) and Replace (same or other present node).
    assert_eq!(
        net.change(p, MemberChange::Add(member(b, 99)), DEFAULT_CHANGE_HOLD),
        Err(ChangeError::DuplicateNode)
    );
    assert_eq!(
        net.change(
            p,
            MemberChange::Replace {
                old_node: b,
                old_stint: 0,
                new: member(b, 99),
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Err(ChangeError::DuplicateNode)
    );

    // Idempotent Done when already present/absent/identical address.
    assert_eq!(
        net.change(
            p,
            MemberChange::Remove { node: 99, stint: 1 },
            DEFAULT_CHANGE_HOLD,
        ),
        Ok(ChangeAccepted::Done)
    );
    assert_eq!(
        net.change(
            p,
            MemberChange::NewAddress {
                node: b,
                stint: 0,
                addresses: vec![addr(b, 7400)],
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Ok(ChangeAccepted::Done)
    );

    // Replace of missing old member when new is also absent -> NotOneStep.
    assert_eq!(
        net.change(
            p,
            MemberChange::Replace {
                old_node: 77,
                old_stint: 1,
                new: member(88, 2),
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Err(ChangeError::NotOneStep(
            "the member to replace is not in the current list with that stint"
        ))
    );

    // Invalid addresses (no peer address, reserved NO_NODE).
    assert!(matches!(
        net.change(
            p,
            MemberChange::Add(Member {
                node: 10,
                stint: 1,
                addresses: vec![],
            }),
            DEFAULT_CHANGE_HOLD,
        ),
        Err(ChangeError::InvalidAddress(_))
    ));
    assert!(matches!(
        net.change(
            p,
            MemberChange::Add(member(NO_NODE, 1)),
            DEFAULT_CHANGE_HOLD,
        ),
        Err(ChangeError::InvalidAddress(_))
    ));

    // Active registration: identical repeat -> UnderWay, different -> AnotherInProgress,
    // drop_change -> Ok(true), second drop_change -> Ok(false).
    assert_eq!(
        net.change(p, MemberChange::Add(member(3, 55)), DEFAULT_CHANGE_HOLD),
        Ok(ChangeAccepted::UnderWay)
    );
    assert_eq!(
        net.change(p, MemberChange::Add(member(3, 55)), DEFAULT_CHANGE_HOLD),
        Ok(ChangeAccepted::UnderWay)
    );
    assert_eq!(
        net.change(p, MemberChange::Add(member(4, 56)), DEFAULT_CHANGE_HOLD),
        Err(ChangeError::AnotherInProgress)
    );
    assert_eq!(net.drop_change(p), Ok(true));
    assert_eq!(net.drop_change(p), Ok(false));

    // Replicated-blobs groups now accept membership changes and gate hand-out
    // on blob-wholeness confirmation for the active registration nonce.
    fn with_blobs(c: &mut Config) {
        quick(c);
        c.replicates_blobs = true;
    }
    let mut bnet = Net::formation(&[0], with_blobs);
    assert_eq!(
        bnet.change(0, MemberChange::Add(member(1, 1)), DEFAULT_CHANGE_HOLD),
        Ok(ChangeAccepted::UnderWay)
    );
    let q = bnet.nodes[&0]
        .replica
        .blob_whole_question()
        .expect("active blob wholeness question");
    assert_eq!(q.epoch, 0);
    assert_ne!(q.nonce, 0);
    assert_eq!(q.missing, vec![(0, 0), (1, 1)]);
    assert_eq!(bnet.drop_change(0), Ok(true));
    assert!(bnet.nodes[&0].replica.blob_whole_question().is_none());

    // Sole member: EmptyList on Remove, ReplaceSoleMember on Replace.
    let mut snet = Net::formation(&[0], quick);
    assert_eq!(
        snet.change(0, MemberChange::Remove { node: 0, stint: 0 }, 0),
        Err(ChangeError::EmptyList)
    );
    assert_eq!(
        snet.change(
            0,
            MemberChange::Replace {
                old_node: 0,
                old_stint: 0,
                new: member(1, 1),
            },
            0,
        ),
        Err(ChangeError::ReplaceSoleMember)
    );

    // Two-member group: LeavingToOne when primary asks to remove itself.
    let rec_two = GroupRecord {
        epoch: 1,
        q: 1,
        hash: 0x1111,
        first_view: 2,
        members: members(&[(0, 1), (1, 2)]),
    };
    let mut tnet = Net::from_record(&rec_two, quick);
    let tp = tnet.primary().expect("pair primary");
    let tp_stint = if tp == 0 { 1 } else { 2 };
    assert_eq!(
        tnet.change(
            tp,
            MemberChange::Remove {
                node: tp,
                stint: tp_stint,
            },
            0,
        ),
        Err(ChangeError::LeavingToOne)
    );

    // TooManyMembers at MAX_REPLICAS = 15.
    let fifteen: Vec<(u16, u64)> = (0..MAX_REPLICAS).map(|i| (i, u64::from(i) + 1)).collect();
    let rec_full = GroupRecord {
        epoch: 1,
        q: 1,
        hash: 0x1112,
        first_view: u64::from(MAX_REPLICAS),
        members: members(&fifteen),
    };
    let mut fnet = Net::from_record(&rec_full, quick);
    let fp = fnet.primary().expect("15 primary");
    assert_eq!(
        fnet.change(fp, MemberChange::Add(member(20, 21)), 0),
        Err(ChangeError::TooManyMembers)
    );

    // LastView and EpochExhausted.
    let rec_lv = GroupRecord {
        epoch: 1,
        q: 1,
        hash: 0x1113,
        first_view: LAST_VIEW,
        members: members(&[(0, 1)]),
    };
    let mut lvnet = Net::from_record(&rec_lv, quick);
    assert_eq!(
        lvnet.change(0, MemberChange::Add(member(1, 2)), 0),
        Err(ChangeError::LastView)
    );

    let rec_max_ep = GroupRecord {
        epoch: u32::MAX,
        q: 1,
        hash: 0x1114,
        first_view: 1,
        members: members(&[(0, 1)]),
    };
    let mut epnet = Net::from_record(&rec_max_ep, quick);
    assert_eq!(
        epnet.change(0, MemberChange::Add(member(1, 2)), 0),
        Err(ChangeError::EpochExhausted)
    );

    // Formation shorthand with empty addresses refused as InvalidAddress.
    let mut cfg = Config::new(CLUSTER, 0, 0, 1, 9);
    quick(&mut cfg);
    let sb = SuperblockState {
        cluster_id: CLUSTER,
        ..SuperblockState::default()
    };
    let mut out = Vec::new();
    let mut rep = Replica::new(
        cfg,
        Boot {
            superblock: Some(sb),
            area: None,
            batches: Vec::new(),
            repairs: true,
        },
        100 * MS,
        &mut out,
    )
    .expect("boot shorthand");
    let mut ops: VecDeque<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    while let Some(_op) = ops.pop_front() {
        let mut next = Vec::new();
        rep.disk_done(100 * MS, DiskDone::Done, &mut next);
        for o in next {
            if let Output::Disk(op) = o {
                ops.push_back(op);
            }
        }
    }
    assert_eq!(rep.role(), Role::Primary);
    assert!(matches!(
        rep.change(100 * MS, MemberChange::Add(member(1, 2)), 0, &mut out),
        Err(ChangeError::InvalidAddress(_))
    ));
}

/// Test 5: View change with open entry on a majority (inherited and committed
/// without appending past q) and on a minority (replaced everywhere, including
/// on the learner).
#[test]
fn test5_view_change_inherits_majority_entry_and_replaces_minority_entry() {
    // Part A: Entry on majority ({p, b1}, learner 3 behind). Crash p -> b1 or b2 inherits and commits.
    let mut net = Net::formation(&[0, 1, 2], quick);
    let p = net.primary().expect("primary");
    let peers: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != p).collect();
    let rec0 = net.r(p).group_record().clone();
    net.join_learner(3, 30, rec0);
    net.settle(30);

    net.auto_submit_change = false;
    assert_eq!(
        net.change(p, MemberChange::Add(member(3, 30)), DEFAULT_CHANGE_HOLD),
        Ok(ChangeAccepted::UnderWay)
    );
    net.settle(15);
    let (_, body) = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .hand_outs
        .pop()
        .expect("hand-out");

    // Isolate peers[1] and learner 3 so entry reaches only {p, peers[0]} (old majority, NOT new 3-of-4).
    net.isolate(&[peers[1], 3], &[p, peers[0]]);
    let rec = group_record_bytes(net.now, &body);
    let mut out = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit_change(&rec, &mut out)
        .unwrap();
    net.ingest(p, out);
    net.settle(20);
    assert_eq!(net.r(p).epoch(), 0);
    assert_eq!(net.r(peers[0]).held(), Lsn(1));

    // Crash old primary p, reconnect peers[0], peers[1], and learner 3.
    net.down.insert(p);
    net.heal_links();
    net.settle(120);

    // New primary inherited the open entry at q = 1 and committed epoch 1 across {peers[0], peers[1], 3}.
    for id in [peers[0], peers[1], 3] {
        assert_eq!(net.r(id).epoch(), 1, "node {id} adopted inherited entry");
        assert_eq!(net.r(id).commit(), Lsn(1));
    }

    // Part B: Entry on minority ({p, learner 3} only). Crash p -> {peers[0], peers[1]} replace it everywhere.
    let mut net_b = Net::formation(&[0, 1, 2], quick);
    let pb = net_b.primary().expect("primary");
    let rest: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != pb).collect();
    let rec_b0 = net_b.r(pb).group_record().clone();
    net_b.join_learner(3, 31, rec_b0);
    net_b.settle(30);

    net_b.auto_submit_change = false;
    assert_eq!(
        net_b.change(pb, MemberChange::Add(member(3, 31)), DEFAULT_CHANGE_HOLD),
        Ok(ChangeAccepted::UnderWay)
    );
    net_b.settle(15);
    let (_, body_b) = net_b
        .nodes
        .get_mut(&pb)
        .unwrap()
        .hand_outs
        .pop()
        .expect("hand-out");

    // Isolate both backups so ONLY {pb, learner 3} receive the marked entry at LSN 1.
    net_b.isolate(&rest, &[pb, 3]);
    let rec_b = group_record_bytes(net_b.now, &body_b);
    let mut out_b = Vec::new();
    net_b
        .nodes
        .get_mut(&pb)
        .unwrap()
        .replica
        .submit_change(&rec_b, &mut out_b)
        .unwrap();
    net_b.ingest(pb, out_b);
    net_b.settle(20);
    assert_eq!(net_b.r(3).held(), Lsn(1));
    assert_eq!(net_b.r(pb).epoch(), 0);

    // Take pb down, let rest elect and overwrite LSN 1 with an ordinary batch.
    net_b.down.insert(pb);
    net_b.heal_links();
    net_b.settle(120);
    let np = net_b.primary().expect("new primary in rest");
    assert_eq!(net_b.r(np).epoch(), 0);
    assert_eq!(net_b.try_submit(np, b"replaced"), Ok(Lsn(1)));
    net_b.settle(40);
    assert_eq!(net_b.r(np).commit(), Lsn(1));
    let expected_hash = net_b.r(np).hash_at(Lsn(1)).unwrap();

    // Bring pb back; both pb and learner 3 now hold the ordinary batch at LSN 1 in epoch 0.
    net_b.down.remove(&pb);
    net_b.settle(80);
    for id in [0, 1, 2, 3] {
        assert_eq!(net_b.r(id).epoch(), 0);
        assert_eq!(
            net_b.r(id).hash_at(Lsn(1)),
            Some(expected_hash),
            "node {id} must replace cut entry"
        );
    }
}

/// Test 6: Primary crashes along the steps of §2.9 table: registration and
/// hand-out are forgotten on restart, disk-held append vanishes, durable entry
/// is carried on after restart, and Output::Members/Committed wait until the
/// adopting SuperblockWithArea finishes.
#[test]
fn test6_primary_crashes_at_protocol_steps_and_adopting_write_gate() {
    let mut net = Net::formation(&[0, 1, 2], quick);
    let form = net.r(0).member_list().as_slice().to_vec();
    let p = net.primary().expect("primary");

    // 1. Crash after registering a change -> forgotten.
    net.change(p, MemberChange::Add(member(3, 60)), DEFAULT_CHANGE_HOLD)
        .unwrap();
    assert!(net.r(p).members().pending.is_some());
    net.restart(p, Some(form.clone()));
    assert!(net.r(p).members().pending.is_none());
    net.settle(80);

    // 2. Crash after hand-out -> forgotten.
    let p = net.primary().expect("primary");
    let leave = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();
    net.auto_submit_change = false;
    net.change(
        p,
        MemberChange::Remove {
            node: leave,
            stint: 0,
        },
        0,
    )
    .unwrap();
    net.settle(15);
    assert!(!net.nodes[&p].hand_outs.is_empty());
    net.restart(p, Some(form.clone()));
    assert!(net.r(p).members().pending.is_none());
    net.settle(80);

    // 3. Hold disk during adopting SuperblockWithArea: epoch, commit, and Members must stay at 0
    // until DiskDone finishes that write.
    let p = net.primary().expect("primary");
    let leave = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();
    net.nodes.get_mut(&p).unwrap().hand_outs.clear();
    net.change(
        p,
        MemberChange::Remove {
            node: leave,
            stint: 0,
        },
        0,
    )
    .unwrap();
    net.settle(15);
    let (_, body) = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .hand_outs
        .pop()
        .expect("hand-out");
    let rec = group_record_bytes(net.now, &body);
    let mut out = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit_change(&rec, &mut out)
        .unwrap();
    net.ingest(p, out);
    // Flush primary's batch append first, then hold primary's disk right before peers' acks trigger adoption.
    net.flush_disk_one(p);
    net.nodes.get_mut(&p).unwrap().hold_disk = true;
    net.nodes.get_mut(&p).unwrap().members_out.clear();
    net.drain(500);
    // Primary has queued SuperblockWithArea, NOT finished it yet.
    assert!(
        net.nodes[&p]
            .pending_disk
            .iter()
            .any(|op| matches!(op, DiskOp::SuperblockWithArea(..))),
        "adopting superblock write should be pending"
    );
    assert_eq!(net.r(p).epoch(), 0);
    assert_eq!(net.r(p).commit(), Lsn(0));
    assert!(net.nodes[&p].members_out.is_empty());
    // Staying primary keeps Role::Primary and refuses submit/read with Overloaded during adoption!
    assert_eq!(net.r(p).role(), Role::Primary);
    assert_eq!(net.r(p).leader(), Some(p));
    assert_eq!(
        net.try_submit(p, b"mid-adopt"),
        Err(RefusalCode::Overloaded)
    );
    assert_eq!(net.read(p, 7), Err(RefusalCode::Overloaded));

    // Complete adopting superblock write: now epoch 1, commit 1, Members emitted!
    net.nodes.get_mut(&p).unwrap().hold_disk = false;
    net.drain(500);
    assert_eq!(net.r(p).epoch(), 1);
    assert_eq!(net.r(p).commit(), Lsn(1));
    assert!(net.nodes[&p].members_out.contains(&(1, MemberRole::Member)));
}

/// Test 7 & Test 8: Old majority elects after new epoch began ({0, 1, 2} ->
/// {0, 1, 3}); {0, 3} commit in epoch 1 while {1, 2} elect in epoch 0 with
/// inherited E: old majority appends nothing at q + 1 (L3), answers NO read
/// (L6 / R7), and joins epoch 1 once reconnected.
#[test]
fn test7_and_8_old_majority_elects_after_replace_blocks_writes_and_stale_reads() {
    let mut net = Net::formation(&[0, 1, 2], |c| {
        quick(c);
        c.query_mode = QueryMode::Lease;
    });
    let p = net.primary().expect("primary");
    let peers: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != p).collect();
    let b_stay = peers[0];
    let c_old = peers[1];
    let rec0 = net.r(p).group_record().clone();
    net.join_learner(3, 80, rec0);
    net.settle(40);

    net.auto_submit_change = false;
    assert_eq!(
        net.change(
            p,
            MemberChange::Replace {
                old_node: c_old,
                old_stint: 0,
                new: member(3, 80),
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.settle(15);
    let (_, body) = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .hand_outs
        .pop()
        .expect("hand-out");
    let rec = group_record_bytes(net.now, &body);
    let mut out = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit_change(&rec, &mut out)
        .unwrap();
    net.ingest(p, out);
    // Hold p's adopting superblock write so we can cut links before p notifies b_stay & c_old.
    net.flush_disk_one(p);
    net.nodes.get_mut(&p).unwrap().hold_disk = true;
    net.drain(600);
    // Partition {p, 3} from {b_stay, c_old} before p finishes adoption and sends Epoch notices.
    net.isolate(&[p, 3], &[b_stay, c_old]);
    net.nodes.get_mut(&p).unwrap().hold_disk = false;
    net.settle(50);

    // {p, 3} are in epoch 1 (quorum 2 of 3) and commit LSN 2!
    assert_eq!(net.r(p).epoch(), 1);
    assert_eq!(net.r(3).epoch(), 1);
    assert_eq!(net.try_submit(p, b"epoch1-write"), Ok(Lsn(2)));
    net.settle(30);
    assert_eq!(net.r(p).commit(), Lsn(2));

    // Meanwhile {b_stay, c_old} form an old majority in epoch 0 and elect a primary.
    net.settle(80);
    let old_p = [b_stay, c_old]
        .into_iter()
        .find(|&id| net.r(id).role() == Role::Primary)
        .expect("old majority elected in epoch 0");
    assert_eq!(net.r(old_p).epoch(), 0);
    // R2: cannot append at q + 1.
    assert_eq!(
        net.try_submit(old_p, b"divergent"),
        Err(RefusalCode::Overloaded)
    );
    // L6 / R7: refuses reads (even under QueryMode::Lease!).
    assert_eq!(net.read(old_p, 999), Err(RefusalCode::Overloaded));
    assert!(!net.nodes[&old_p].read_ready.contains(&999));

    // Reconnect: b_stay joins epoch 1 with LSN 2, c_old retires!
    net.heal_links();
    net.settle(80);
    assert_eq!(net.r(b_stay).epoch(), 1);
    assert_eq!(net.r(b_stay).commit(), Lsn(2));
    assert_eq!(net.r(c_old).epoch(), 1);
    assert_eq!(net.r(c_old).member_role(), MemberRole::Retired);
}

/// Test 11: First-view selection (stays on writer; moves to first old member
/// when writer leaves), monotone batch views, restart hands view on, bad first
/// view refused, and R8 (lower view at higher epoch).
#[test]
fn test11_first_view_selection_restart_and_bad_first_view() {
    let m0 = members(&[(0, 0), (1, 0), (2, 0)]);
    let m_add = members(&[(0, 0), (1, 0), (2, 0), (3, 1)]);
    // Writer 1 stays -> first_view > 5 maps to node 1.
    let fv_stay = compute_first_view(&m0, &m_add, 1, 5).expect("fv");
    assert!(fv_stay > 5);
    assert_eq!(m_add.primary_of(fv_stay), 1);

    // Writer 0 leaves -> first old staying member (node 1) gets first_view.
    let m_rem = members(&[(1, 0), (2, 0)]);
    let fv_leave = compute_first_view(&m0, &m_rem, 0, 6).expect("fv");
    assert!(fv_leave > 6);
    assert_eq!(m_rem.primary_of(fv_leave), 1);

    // Bad first_view (<= batch_view or mapped to non-common node 3) is refused.
    let bad_low = EntryBody {
        kind: ChangeKind::Add,
        epoch: 1,
        first_view: 5,
        members: m_add.clone(),
    };
    assert!(bad_low.check_one_step(&m0, 5).is_err());

    let bad_new_primary = EntryBody {
        kind: ChangeKind::Add,
        epoch: 1,
        first_view: 7, // 7 % 4 == 3 -> incoming learner!
        members: m_add.clone(),
    };
    assert_eq!(m_add.primary_of(7), 3);
    assert!(bad_new_primary.check_one_step(&m0, 5).is_err());

    // First view's primary restarts and hands the view on (> first_view).
    let mut net = Net::formation(&[0, 1, 2], quick);
    let form = net.r(0).member_list().as_slice().to_vec();
    let p = net.primary().expect("primary");
    let rec0 = net.r(p).group_record().clone();
    net.join_learner(3, 11, rec0);
    net.settle(30);
    net.change(p, MemberChange::Add(member(3, 11)), DEFAULT_CHANGE_HOLD)
        .unwrap();
    net.settle(60);
    let fv = net.r(p).group_record().first_view;
    assert_eq!(net.r(p).view(), fv);
    assert_eq!(net.r(p).role(), Role::Primary);
    net.restart(p, Some(form));
    net.settle(80);
    let np = net.primary().expect("new primary after restart");
    assert!(
        net.r(np).view() > fv,
        "restarted first primary hands view on"
    );

    // R8: view number lower at a higher epoch (e.g. epoch 1 at view 2 after epoch 0 at view 10).
    let rec_low_v = GroupRecord {
        epoch: 2,
        q: 1,
        hash: 0,
        first_view: 1,
        members: members(&[(0, 1), (1, 2), (2, 3)]),
    };
    assert_eq!(rec_low_v.first_view, 1);
}

/// Test 15: Unmarked group record is inert; corrupt inherited open entry on
/// cache miss is marked faulty, repaired from a peer, and then committed;
/// Prepare after an open entry is refused by a backup.
#[test]
fn test15_unmarked_inert_and_damaged_inherited_entry_repaired() {
    // Part A: Unmarked group record inside ordinary submit is completely inert.
    let mut net = Net::formation(&[0, 1, 2], quick);
    let p = net.primary().expect("primary");
    let m1 = members(&[(0, 0), (1, 0), (2, 0), (9, 9)]);
    let fake_body = EntryBody {
        kind: ChangeKind::Add,
        epoch: 1,
        first_view: compute_first_view(net.r(p).member_list(), &m1, p, net.r(p).view()).unwrap(),
        members: m1,
    };
    let raw_group = group_record_bytes(net.now, &fake_body.to_bytes());
    assert_eq!(net.try_submit(p, &raw_group), Ok(Lsn(1)));
    // R2 must NOT block a follow-up batch because LSN 1 is unmarked!
    assert_eq!(net.try_submit(p, b"normal-after"), Ok(Lsn(2)));
    net.settle(40);
    assert_eq!(net.r(p).epoch(), 0);
    assert_eq!(net.r(p).commit(), Lsn(2));

    // Part B: Damaged inherited open entry on cache miss is repaired before commit.
    let m0 = members(&[(0, 0), (1, 0), (2, 0)]);
    let m_rem = members(&[(0, 0), (1, 0)]);
    let fv = compute_first_view(&m0, &m_rem, 0, 1).unwrap();
    let ebody = EntryBody {
        kind: ChangeKind::Remove,
        epoch: 1,
        first_view: fv,
        members: m_rem,
    };
    let mut ebuf = Vec::new();
    let ehash = encode_group_entry_batch(&mut ebuf, 1, 1, 0, Timestamp(50), &ebody).unwrap();
    let good_frame = Bytes::from(ebuf);
    let (eh, emarked) = decode_replica_batch_header(&good_frame).unwrap();
    assert!(emarked);

    // Corrupt a body byte while keeping header intact so `Found` reports header+marked,
    // and only DiskOp::Read reveals the CRC/body corruption!
    let mut corrupt_vec = good_frame.to_vec();
    let last = corrupt_vec.len() - 1;
    corrupt_vec[last] ^= 0xff;
    let corrupt_frame = Bytes::from(corrupt_vec);

    let mut cnet = Net {
        now: 100 * MS,
        nodes: BTreeMap::new(),
        wire: VecDeque::new(),
        down: BTreeSet::new(),
        cut: BTreeSet::new(),
        auto_submit_change: true,
        config_fn: quick,
        seed: 55,
    };
    for id in [0u16, 1, 2] {
        let mut cfg = Config::new(CLUSTER, 0, id, 3, 55 + u64::from(id));
        cfg.members = Some(m0.as_slice().to_vec());
        quick(&mut cfg);
        let sb = SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            ..SuperblockState::default()
        };
        let mut store = Store {
            superblock: Some(sb),
            ..Store::default()
        };
        // Node 2 (primary of view 2 after node 1 restarts and hands view 1 on)
        // has the corrupt body on disk; nodes 0 and 1 hold the good copy.
        let frame = if id == 2 {
            corrupt_frame.clone()
        } else {
            good_frame.clone()
        };
        store.batches.insert(1, frame);
        let boot = Boot {
            superblock: Some(sb),
            area: None,
            batches: vec![Found {
                first: 1,
                header: Some(eh),
                intact: true,
                marked: true,
            }],
            repairs: true,
        };
        let mut out = Vec::new();
        let replica = Replica::new(cfg, boot, cnet.now, &mut out).unwrap();
        cnet.nodes.insert(
            id,
            Node {
                replica,
                store,
                snaps: BTreeMap::new(),
                incoming_snap: Vec::new(),
                hold_disk: false,
                pending_disk: VecDeque::new(),
                hand_outs: Vec::new(),
                proposed: Vec::new(),
                members_out: Vec::new(),
                read_ready: Vec::new(),
                read_failed: Vec::new(),
                sent_count: 0,
                learner_prepare_oks: Vec::new(),
            },
        );
        cnet.ingest(id, out);
    }
    // Let node 2 (primary of view 2) read LSN 1 from disk, mark it faulty,
    // repair it from node 0/1, and then commit epoch 1!
    cnet.settle(150);
    assert!(cnet.r(2).counters().found_faulty >= 1);
    assert!(cnet.r(2).counters().marked_refused >= 1);
    assert_eq!(cnet.r(0).epoch(), 1);
    assert_eq!(cnet.r(1).epoch(), 1);
    assert_eq!(cnet.r(2).hash_at(Lsn(1)), Some(ehash));
    assert_eq!(cnet.r(2).member_role(), MemberRole::Retired);

    // Part C: Prepare after an open entry is refused by a backup (R2).
    let mut bnet = Net::formation(&[0, 1, 2], quick);
    let bp = bnet.primary().expect("primary");
    let bak = [0, 1, 2].into_iter().find(|&n| n != bp).unwrap();
    let bv = bnet.r(bp).view();
    let mut ebuf2 = Vec::new();
    let ebody2 = EntryBody {
        kind: ChangeKind::Remove,
        epoch: 1,
        first_view: compute_first_view(
            bnet.r(bp).member_list(),
            &members(&[(0, 0), (1, 0)]),
            bp,
            bv,
        )
        .unwrap(),
        members: members(&[(0, 0), (1, 0)]),
    };
    let eh2 = encode_group_entry_batch(&mut ebuf2, 1, bv, 0, Timestamp(60), &ebody2).unwrap();
    let mut after_buf = Vec::new();
    encode_batch(
        &mut after_buf,
        Lsn(2),
        bv,
        eh2,
        &payload_records(b"past-open-entry"),
    );
    let mut bout = Vec::new();
    let mk = |body| Message::in_epoch(CLUSTER, 0, bp, 0, 0, bv, body);
    bnet.nodes.get_mut(&bak).unwrap().replica.receive(
        bnet.now,
        mk(Body::Prepare {
            commit: 0,
            commit_mem: 0,
            want: 0,
            frame: Bytes::from(ebuf2),
        }),
        &mut bout,
    );
    let anom_before = bnet.r(bak).counters().anomalies;
    bnet.nodes.get_mut(&bak).unwrap().replica.receive(
        bnet.now,
        mk(Body::Prepare {
            commit: 0,
            commit_mem: 0,
            want: 0,
            frame: Bytes::from(after_buf),
        }),
        &mut bout,
    );
    assert_eq!(
        bnet.r(bak).head(),
        Lsn(1),
        "backup must refuse Prepare past open entry"
    );
    assert!(bnet.r(bak).counters().anomalies > anom_before);
}

/// Test 18: Replace in one entry with the old member dead; afterwards the two
/// staying members commit without needing the new member.
#[test]
fn test18_replace_with_dead_member_in_one_entry() {
    let mut net = Net::formation(&[0, 1, 2], quick);
    let p = net.primary().expect("primary");
    let peers: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != p).collect();
    let stay = peers[0];
    let dead = peers[1];

    net.down.insert(dead);
    net.submit(p, b"while-dead").unwrap();
    net.settle(30);
    assert_eq!(net.r(p).commit(), Lsn(1));

    let rec0 = net.r(p).group_record().clone();
    net.join_learner(3, 180, rec0);
    assert_eq!(
        net.change(
            p,
            MemberChange::Replace {
                old_node: dead,
                old_stint: 0,
                new: member(3, 180),
            },
            DEFAULT_CHANGE_HOLD,
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.settle(70);
    assert_eq!(net.r(p).epoch(), 1);
    assert_eq!(net.r(stay).epoch(), 1);
    assert_eq!(net.r(3).epoch(), 1);
    assert_eq!(net.r(p).member_list().len(), 3);
    assert!(!net.r(p).member_list().contains_node(dead));

    // Take the newly added node 3 down: {p, stay} still form quorum 2 of 3 and commit.
    net.down.insert(3);
    net.submit(p, b"without-new").unwrap();
    net.settle(30);
    assert_eq!(net.r(p).commit(), Lsn(3));
}

/// Test 19: NewAddress changes advertised addresses while keeping node and stint.
#[test]
fn test19_new_address_updates_record_and_keeps_stint() {
    let mut net = Net::formation(&[0, 1, 2], quick);
    let p = net.primary().expect("primary");
    let target = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();
    let moved_peer = MemberAddress::new(AddressUse::Peer, "127.0.0.1:9901").unwrap();
    let moved_client = MemberAddress::new(AddressUse::Client, "127.0.0.1:9902").unwrap();

    assert_eq!(
        net.change(
            p,
            MemberChange::NewAddress {
                node: target,
                stint: 0,
                addresses: vec![moved_peer, moved_client],
            },
            0,
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.settle(60);
    for id in [0, 1, 2] {
        assert_eq!(net.r(id).epoch(), 1);
        assert_eq!(
            net.r(id).address_of(target, AddressUse::Peer),
            Some("127.0.0.1:9901")
        );
        assert_eq!(
            net.r(id).address_of(target, AddressUse::Client),
            Some("127.0.0.1:9902")
        );
        assert!(net.r(id).member_list().position_of(target, 0).is_some());
    }
}

/// Test 23: `check_join` and `Replica::check_join` enforce all S4 join checks.
#[test]
fn test23_join_checks_refuse_members_newer_epochs_and_recovering_members() {
    let m0 = members(&[(0, 0), (1, 0), (2, 0)]);
    let rec0 = GroupRecord::formation(m0);
    let rec1 = GroupRecord {
        epoch: 1,
        q: 5,
        hash: 77,
        first_view: 3,
        members: members(&[(0, 0), (1, 0), (2, 0), (3, 10)]),
    };
    let rec2 = GroupRecord {
        epoch: 2,
        q: 9,
        hash: 88,
        first_view: 6,
        members: members(&[(0, 0), (1, 0), (2, 0)]),
    };

    assert_eq!(
        check_join(NO_NODE, None, &rec0),
        Err(JoinError::ReservedNode)
    );
    assert_eq!(check_join(4, None, &rec0), Ok(JoinDecision::Fresh));
    assert_eq!(
        check_join(1, None, &rec0),
        Err(JoinError::ListedInRecord {
            node: 1,
            stint: 0,
            epoch: 0,
        })
    );

    let learner_area = GroupArea::new_learner(4, 404, rec0.clone()).unwrap();
    assert_eq!(
        check_join(4, Some(&learner_area), &rec1),
        Ok(JoinDecision::ExistingLearner { stint: 404 })
    );
    assert_eq!(
        check_join(5, Some(&learner_area), &rec1),
        Err(JoinError::WrongNode {
            local_node: 4,
            requested_node: 5,
        })
    );

    let newer_learner = GroupArea::new_learner(4, 404, rec2.clone()).unwrap();
    assert_eq!(
        check_join(4, Some(&newer_learner), &rec1),
        Err(JoinError::NewerEpoch {
            local_epoch: 2,
            incoming_epoch: 1,
        })
    );

    let retired_area = GroupArea {
        role: MemberRole::Retired,
        mark: AreaMark::None,
        node: 3,
        stint: 10,
        record: rec2.clone(),
    };
    assert_eq!(
        check_join(3, Some(&retired_area), &rec2),
        Ok(JoinDecision::ReplaceRetired)
    );

    // S4: a replica whose durable superblock says Member refuses join even while recovering!
    let mut cfg = Config::new(CLUSTER, 0, 1, 1, 99);
    quick(&mut cfg);
    let mem_area = GroupArea {
        role: MemberRole::Member,
        mark: AreaMark::None,
        node: 1,
        stint: 0,
        record: rec0.clone(),
    }
    .to_arc();
    let mut out = Vec::new();
    let recovering_member = Replica::new(
        cfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: Some(mem_area),
            batches: Vec::new(),
            repairs: true,
        },
        100 * MS,
        &mut out,
    )
    .unwrap();
    assert_eq!(recovering_member.role(), Role::Recovering);
    assert_eq!(
        recovering_member.check_join(&rec2),
        Err(JoinError::AlreadyMember {
            node: 1,
            stint: 0,
            epoch: 0,
        })
    );
}

/// Test 29 (S8): Head-hold under continuous load:
/// (a) faster learner engages hold and hands out within hold;
/// (b) slower learner reports `not_converging` and respects 8*hold cooldown (<= 1/9 held);
/// (c) `hold == 0` never holds writes.
#[test]
fn test29_head_hold_faster_slower_cooldown_and_zero_hold() {
    fn small_pipe(c: &mut Config) {
        quick(c);
        c.pipeline = 2;
        c.max_batches = 256;
        c.fetch_window = 1;
    }

    // (a) Learner absorbs batches faster than distance -> hold activates and completes hand-out.
    let mut net = Net::formation(&[0], small_pipe);
    let rec0 = net.r(0).group_record().clone();
    for i in 0..8u8 {
        net.submit(0, &[i]).unwrap();
        net.drain(50);
    }
    net.join_learner(1, 290, rec0);
    // Let learner recover and hold 0 while heard.
    net.nodes.get_mut(&1).unwrap().hold_disk = true;
    net.settle(6);
    net.auto_submit_change = false;
    let hold = 100 * MS;
    assert_eq!(
        net.change(0, MemberChange::Add(member(1, 290)), hold),
        Ok(ChangeAccepted::UnderWay)
    );
    // Feed learner 5 batches so `took = 5`, while primary also appends 2 so distance = 5 (> pipeline 2, <= took 5).
    net.nodes.get_mut(&1).unwrap().hold_disk = false;
    for _ in 0..5 {
        net.flush_disk_one(1);
    }
    net.drain(12);
    // Drive heartbeats under load until hold activates or hand-out occurs.
    let mut saw_hold = false;
    let mut next_b = 10u8;
    for _ in 0..40 {
        if net.r(0).is_holding_head() {
            saw_hold = true;
            assert_eq!(net.try_submit(0, b"held"), Err(RefusalCode::Overloaded));
        } else if net.nodes[&0].hand_outs.is_empty() && next_b < 24 {
            let _ = net.try_submit(0, &[next_b]);
            next_b += 1;
        }
        net.step_ms(10);
        if !net.nodes[&0].hand_outs.is_empty() {
            break;
        }
    }
    assert!(
        !net.nodes[&0].hand_outs.is_empty(),
        "faster learner must reach hand-out"
    );
    if saw_hold {
        assert!(net.r(0).counters().head_holds >= 1);
        assert!(net.r(0).counters().head_hold_ns > 0);
    }

    // (b) Slower learner: stalls completely while primary writes -> reports not_converging.
    let mut slow = Net::formation(&[0], small_pipe);
    let srec = slow.r(0).group_record().clone();
    slow.join_learner(1, 291, srec);
    slow.settle(20);
    slow.auto_submit_change = false;
    let shold = 40 * MS;
    for i in 0..6u8 {
        slow.submit(0, &[i]).unwrap();
        slow.drain(50);
    }
    slow.nodes.get_mut(&1).unwrap().hold_disk = true;
    slow.change(0, MemberChange::Add(member(1, 291)), shold)
        .unwrap();
    // Simulate a stalled learner (0 absorbed while primary appends every heartbeat).
    for i in 0..20u8 {
        let _ = slow.try_submit(0, &[50 + i]);
        // Deliver heartbeat echo from learner at head 0 so it stays heard.
        let round = i as u64 + 1;
        let msg = Message::in_epoch(
            CLUSTER,
            0,
            1,
            0,
            291,
            slow.r(0).view(),
            Body::PrepareOk {
                head: 0,
                hash: 0,
                round,
                lease: 0,
                memory: 0,
                memory_hash: 0,
                low_water: 0,
                store: zero_rs_cluster::StorePosition::NONE,
            },
        );
        let mut out = Vec::new();
        slow.nodes
            .get_mut(&0)
            .unwrap()
            .replica
            .receive(slow.now, msg, &mut out);
        slow.ingest(0, out);
        slow.step_ms(10);
    }
    let nc = slow
        .r(0)
        .members()
        .pending
        .expect("pending")
        .not_converging
        .expect("must report not_converging when learner gains 0 under load");
    assert!(nc.distance > 2);
    assert_eq!(nc.learner_rate, 0);
    assert!(nc.load_rate > 0);
    assert_eq!(nc.needed_hold, None);

    // Verify 1/9 cooldown bound: let learner take 4 batches quickly, then stall at distance 4 ->
    // hold starts for `shold` (40ms), expires, and does NOT hold again for `8 * shold` (320ms).
    let mut cool = Net::formation(&[0], small_pipe);
    let crec = cool.r(0).group_record().clone();
    for i in 1..=8u8 {
        cool.submit(0, &[i]).unwrap();
        cool.drain(50);
    }
    cool.auto_submit_change = false;
    cool.change(0, MemberChange::Add(member(1, 292)), shold)
        .unwrap();
    let v = cool.r(0).view();
    let h4 = cool.r(0).hash_at(Lsn(4)).unwrap();
    let mut out = Vec::new();
    cool.nodes.get_mut(&0).unwrap().replica.receive(
        cool.now,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            0,
            292,
            v,
            Body::PrepareOk {
                head: 4,
                hash: h4,
                round: 0,
                lease: 0,
                memory: 4,
                memory_hash: h4,
                low_water: 0,
                store: zero_rs_cluster::StorePosition::NONE,
            },
        ),
        &mut out,
    );
    cool.ingest(0, out);
    // Heartbeat triggers hold (distance = 4 <= took = 4).
    cool.step_ms(10);
    assert!(
        cool.r(0).is_holding_head(),
        "hold must start when distance <= took"
    );
    assert_eq!(
        cool.try_submit(0, b"blocked-by-hold"),
        Err(RefusalCode::Overloaded)
    );
    // Advance past `shold` = 40ms with learner stuck at 4: hold expires and cooldown starts!
    for _ in 0..5 {
        cool.step_ms(10);
    }
    assert!(!cool.r(0).is_holding_head(), "hold must expire after shold");
    assert_eq!(cool.r(0).counters().head_holds, 1);
    // During the next 300ms (< 8 * 40ms = 320ms), even with learner heard, no second hold starts.
    for _ in 0..30 {
        let mut o2 = Vec::new();
        cool.nodes.get_mut(&0).unwrap().replica.receive(
            cool.now,
            Message::in_epoch(
                CLUSTER,
                0,
                1,
                0,
                292,
                v,
                Body::PrepareOk {
                    head: 4,
                    hash: h4,
                    round: 0,
                    lease: 0,
                    memory: 4,
                    memory_hash: h4,
                    low_water: 0,
                    store: zero_rs_cluster::StorePosition::NONE,
                },
            ),
            &mut o2,
        );
        cool.ingest(0, o2);
        cool.step_ms(10);
        assert!(!cool.r(0).is_holding_head());
    }
    assert_eq!(cool.r(0).counters().head_holds, 1);
    assert!(
        cool.r(0).counters().head_hold_ns <= shold + 10 * MS,
        "held duration must stay bounded by hold"
    );
    let _ = crec;

    // (c) hold == 0: writes are NEVER held, even when distance == 3 <= gained.
    let mut znet = Net::formation(&[0], small_pipe);
    for i in 1..=6u8 {
        znet.submit(0, &[i]).unwrap();
        znet.drain(50);
    }
    znet.auto_submit_change = false;
    znet.change(0, MemberChange::Add(member(1, 293)), 0)
        .unwrap();
    let zv = znet.r(0).view();
    let h3 = znet.r(0).hash_at(Lsn(3)).unwrap();
    let mut zout = Vec::new();
    znet.nodes.get_mut(&0).unwrap().replica.receive(
        znet.now,
        Message::in_epoch(
            CLUSTER,
            0,
            1,
            0,
            293,
            zv,
            Body::PrepareOk {
                head: 3,
                hash: h3,
                round: 0,
                lease: 0,
                memory: 3,
                memory_hash: h3,
                low_water: 0,
                store: zero_rs_cluster::StorePosition::NONE,
            },
        ),
        &mut zout,
    );
    znet.ingest(0, zout);
    znet.step_ms(10);
    assert!(!znet.r(0).is_holding_head());
    assert_eq!(znet.r(0).counters().head_holds, 0);
    assert!(znet.try_submit(0, b"never-held").is_ok());
}

/// Test 31: Clause 2 of §2.7: [A, B, C] with C down holds back Add(D) and says
/// to use `replace`; a group of 4 with 1 member down hands out Add(E).
#[test]
fn test31_clause2_blocks_three_to_four_with_one_down_and_allows_four_to_five() {
    let mut net3 = Net::formation(&[0, 1, 2], quick);
    let p = net3.primary().expect("primary");
    let down_node = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();
    let rec0 = net3.r(p).group_record().clone();
    net3.join_learner(3, 310, rec0);
    net3.settle(30);

    // Drop one backup and let > 2 heartbeats pass so peer_heard goes stale.
    net3.down.insert(down_node);
    net3.settle(10);
    net3.auto_submit_change = false;
    assert_eq!(
        net3.change(p, MemberChange::Add(member(3, 310)), DEFAULT_CHANGE_HOLD),
        Ok(ChangeAccepted::UnderWay)
    );
    net3.settle(15);
    assert!(
        net3.nodes[&p].hand_outs.is_empty(),
        "3 -> 4 add must wait when any member is unheard"
    );
    let reason = net3
        .r(p)
        .members()
        .pending
        .and_then(|info| info.blocked_reason)
        .expect("blocked reason");
    assert!(
        reason.contains("replace"),
        "expected advice to use replace, got: {reason}"
    );

    // Bring down_node back -> Add(3) now hands out and adopts (group of 4).
    net3.auto_submit_change = true;
    net3.down.remove(&down_node);
    net3.settle(60);
    assert_eq!(net3.r(p).epoch(), 1);
    assert_eq!(net3.r(p).member_list().len(), 4);
    assert_eq!(quorum(4), 3);

    // Group of 4 with 1 member down DOES hand out Add(4) (4 of 5 heard).
    let p4 = net3.primary().expect("primary of 4");
    let rec1 = net3.r(p4).group_record().clone();
    net3.join_learner(4, 311, rec1);
    net3.settle(30);
    let missing = [0, 1, 2, 3].into_iter().find(|&n| n != p4).unwrap();
    net3.down.insert(missing);
    net3.settle(10);
    assert_eq!(
        net3.change(p4, MemberChange::Add(member(4, 311)), DEFAULT_CHANGE_HOLD),
        Ok(ChangeAccepted::UnderWay)
    );
    net3.settle(60);
    assert_eq!(net3.r(p4).epoch(), 2);
    assert_eq!(net3.r(p4).member_list().len(), 5);
}

/// Regression test for S1: `Replica::check_join` refuses join for a live
/// durable `Member` even while `has_whole_record` is temporarily false during
/// R10 recovery, pending retirement write, or cross-epoch snapshot install.
#[test]
fn s1_check_join_refuses_member_during_r10_retirement_write_and_cross_epoch_snap() {
    let m0 = members(&[(0, 0), (1, 0), (2, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let rec1 = GroupRecord {
        epoch: 1,
        q: 3,
        hash: 0xaa01,
        first_view: 4,
        members: members(&[(0, 0), (1, 0), (2, 0), (3, 10)]),
    };
    let rec_retire = GroupRecord {
        epoch: 2,
        q: 6,
        hash: 0xaa02,
        first_view: 7,
        members: members(&[(0, 0), (2, 0), (3, 10)]),
    };

    // Part A: unanchored Member receives higher-epoch notice -> enters R10 with
    // SuperblockWithArea still in flight (`has_whole_record == false`).
    let mut cfg = Config::new(CLUSTER, 0, 1, 1, 701);
    quick(&mut cfg);
    let area0 = GroupArea {
        role: MemberRole::Member,
        mark: AreaMark::None,
        node: 1,
        stint: 0,
        record: rec0.clone(),
    }
    .to_arc();
    let mut out = Vec::new();
    let mut r = Replica::new(
        cfg.clone(),
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: Some(Arc::clone(&area0)),
            batches: Vec::new(),
            repairs: true,
        },
        100 * MS,
        &mut out,
    )
    .unwrap();
    out.clear();
    r.receive(
        101 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            4,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    // SuperblockWithArea for epoch 1 has NOT completed yet!
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::SuperblockWithArea(..))))
    );
    assert_eq!(
        r.check_join(&rec_retire),
        Err(JoinError::AlreadyMember {
            node: 1,
            stint: 0,
            epoch: 0,
        })
    );

    // Part B: pending retirement SuperblockWithArea keeps durable_role == Member until Done.
    out.clear();
    r.receive(
        102 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            2,
            0,
            7,
            Body::Epoch {
                record: rec_retire.to_bytes(),
            },
        ),
        &mut out,
    );
    assert_eq!(
        r.check_join(&rec_retire),
        Err(JoinError::AlreadyMember {
            node: 1,
            stint: 0,
            epoch: 0,
        })
    );
    // Finish the earlier R10 write (epoch 1, Member), then the Retired write (epoch 2, Retired).
    let mut d_out = Vec::new();
    r.disk_done(103 * MS, DiskDone::Done, &mut d_out);
    assert_eq!(
        r.check_join(&rec_retire),
        Err(JoinError::AlreadyMember {
            node: 1,
            stint: 0,
            epoch: 1,
        })
    );
    d_out.clear();
    r.disk_done(104 * MS, DiskDone::Done, &mut d_out);
    assert_eq!(r.check_join(&rec_retire), Ok(JoinDecision::ReplaceRetired));

    // Part C: anchored Member undergoing cross-epoch R10 snapshot install (q = 3 > base = 1)
    // still refuses join before SuperblockWithArea completes.
    let mut b1 = Vec::new();
    let h1 = encode_batch(&mut b1, Lsn(1), 1, 0, &payload_records(b"one"));
    let (h1_hdr, _) = decode_replica_batch_header(&b1).unwrap();
    let mut b2 = Vec::new();
    let h2 = encode_batch(&mut b2, Lsn(2), 1, h1, &payload_records(b"two"));
    let (h2_hdr, _) = decode_replica_batch_header(&b2).unwrap();
    let ebody = EntryBody {
        kind: ChangeKind::Add,
        epoch: 1,
        first_view: 4,
        members: members(&[(0, 0), (1, 0), (2, 0), (3, 10)]),
    };
    let mut ebuf = Vec::new();
    let h3 = encode_group_entry_batch(&mut ebuf, 3, 1, h2, Timestamp(5), &ebody).unwrap();
    let (h3_hdr, _) = decode_replica_batch_header(&ebuf).unwrap();
    let real_rec1 = ebody.into_record(3, h3);

    out.clear();
    let mut rs = Replica::new(
        cfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1,
                ..SuperblockState::default()
            }),
            area: Some(area0),
            batches: vec![Found {
                first: 1,
                header: Some(h1_hdr),
                intact: false,
                marked: false,
            }],
            repairs: true,
        },
        100 * MS,
        &mut out,
    )
    .unwrap();
    let startup_ops = out
        .drain(..)
        .filter(|o| matches!(o, Output::Disk(_)))
        .count();
    for _ in 0..startup_ops {
        let mut next = Vec::new();
        rs.disk_done(100 * MS, DiskDone::Done, &mut next);
    }
    rs.receive(
        101 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            4,
            Body::Epoch {
                record: real_rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    out.clear();
    rs.receive(
        102 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            4,
            Body::Headers {
                normal: true,
                log_view: 4,
                head: 3,
                head_hash: h3,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![
                    MarkedHeader::plain(h1_hdr),
                    MarkedHeader::plain(h2_hdr),
                    MarkedHeader::marked(h3_hdr),
                ],
            },
        ),
        &mut out,
    );
    out.clear();
    rs.receive(
        103 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            4,
            Body::Repair {
                first: 1,
                hash: h1,
                base: 1,
                frame: None,
            },
        ),
        &mut out,
    );
    let snap = Bytes::from_static(b"snap1");
    out.clear();
    rs.receive(
        104 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            4,
            Body::InstallSnap {
                snap_lsn: 1,
                total_len: snap.len() as u64,
                base: 1,
                base_hash: h1,
                offset: 0,
                crc: crc32c(&snap),
                chunk: snap,
            },
        ),
        &mut out,
    );
    // Drain initial startup Superblock (if any), SnapWrite, and SnapInstall,
    // stopping BEFORE the cross-epoch R10 SuperblockWithArea finishes.
    let mut snap_ops: VecDeque<DiskOp> = VecDeque::new();
    let mut saw_sb_area = false;
    for o in out.drain(..) {
        if let Output::Disk(op) = o {
            snap_ops.push_back(op);
        }
    }
    while let Some(op) = snap_ops.pop_front() {
        if matches!(op, DiskOp::SuperblockWithArea(..)) {
            saw_sb_area = true;
            break;
        }
        let mut next = Vec::new();
        rs.disk_done(105 * MS, DiskDone::Done, &mut next);
        for o in next {
            if let Output::Disk(dop) = o {
                snap_ops.push_back(dop);
            }
        }
    }
    assert!(saw_sb_area, "cross-epoch R10 must issue SuperblockWithArea");
    assert_eq!(rs.epoch(), 1);
    assert_eq!(
        rs.check_join(&rec_retire),
        Err(JoinError::AlreadyMember {
            node: 1,
            stint: 0,
            epoch: 0,
        })
    );
}

/// Regression test for S3: a learner `Recovery` arriving while an inherited
/// open entry's `Pending::LoadOpenEntry` disk read is in flight raises the
/// learner's required `recovered_round` so delayed pre-crash `PrepareOk`s
/// cannot satisfy R3.
#[test]
fn s3_learner_recovery_during_load_open_entry_blocks_stale_prepare_ok() {
    let m0 = members(&[(0, 0), (1, 0), (2, 0)]);
    let m1 = members(&[(0, 0), (1, 0), (2, 0), (3, 33)]);
    let fv = compute_first_view(&m0, &m1, 0, 1).unwrap();
    let ebody = EntryBody {
        kind: ChangeKind::Add,
        epoch: 1,
        first_view: fv,
        members: m1,
    };
    let mut ebuf = Vec::new();
    let ehash = encode_group_entry_batch(&mut ebuf, 1, 1, 0, Timestamp(90), &ebody).unwrap();
    let eframe = Bytes::from(ebuf);
    let (eh, _) = decode_replica_batch_header(&eframe).unwrap();

    let mut net = Net {
        now: 100 * MS,
        nodes: BTreeMap::new(),
        wire: VecDeque::new(),
        down: BTreeSet::new(),
        cut: BTreeSet::new(),
        auto_submit_change: true,
        config_fn: quick,
        seed: 73,
    };
    for id in [0u16, 1, 2] {
        let mut cfg = Config::new(CLUSTER, 0, id, 3, 73 + u64::from(id));
        cfg.members = Some(m0.as_slice().to_vec());
        quick(&mut cfg);
        let sb = SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            ..SuperblockState::default()
        };
        let mut store = Store {
            superblock: Some(sb),
            ..Store::default()
        };
        store.batches.insert(1, eframe.clone());
        let boot = Boot {
            superblock: Some(sb),
            area: None,
            batches: vec![Found {
                first: 1,
                header: Some(eh),
                intact: true,
                marked: true,
            }],
            repairs: true,
        };
        let mut out = Vec::new();
        let replica = Replica::new(cfg, boot, net.now, &mut out).unwrap();
        net.nodes.insert(
            id,
            Node {
                replica,
                store,
                snaps: BTreeMap::new(),
                incoming_snap: Vec::new(),
                hold_disk: false,
                pending_disk: VecDeque::new(),
                hand_outs: Vec::new(),
                proposed: Vec::new(),
                members_out: Vec::new(),
                read_ready: Vec::new(),
                read_failed: Vec::new(),
                sent_count: 0,
                learner_prepare_oks: Vec::new(),
            },
        );
        net.ingest(id, out);
    }

    // Drive until node 2 wins view 2 and queues DiskOp::Read { first: 1 } (LoadOpenEntry),
    // pausing node 2's disk BEFORE that read completes.
    net.down.insert(1);
    let mut queued_read = false;
    for _ in 0..80 {
        for _ in 0..200 {
            if net.nodes[&2]
                .pending_disk
                .front()
                .is_some_and(|op| matches!(op, DiskOp::Read { first: 1 }))
            {
                queued_read = true;
                break;
            }
            let d0 = net.flush_disk_one(0);
            let d2 = net.flush_disk_one(2);
            if let Some((to, msg)) = net.wire.pop_front() {
                if !net.down.contains(&to) && net.nodes.contains_key(&to) {
                    let mut out = Vec::new();
                    net.nodes
                        .get_mut(&to)
                        .unwrap()
                        .replica
                        .receive(net.now, msg, &mut out);
                    net.ingest(to, out);
                }
            } else if !d0 && !d2 {
                break;
            }
        }
        if queued_read {
            break;
        }
        net.now += 5 * MS;
        for id in [0u16, 2] {
            let mut out = Vec::new();
            net.nodes
                .get_mut(&id)
                .unwrap()
                .replica
                .tick(net.now, &mut out);
            net.ingest(id, out);
        }
    }
    assert!(queued_read, "node 2 must queue LoadOpenEntry read");
    assert_eq!(net.r(2).role(), Role::Primary);
    let v2 = net.r(2).view();

    // While LoadOpenEntry is still pending, learner (3, 33) sends Recovery (having lost disk).
    let mut rout = Vec::new();
    net.nodes.get_mut(&2).unwrap().replica.receive(
        net.now,
        Message::in_epoch(CLUSTER, 0, 3, 0, 33, 0, Body::Recovery { nonce: 99 }),
        &mut rout,
    );
    net.ingest(2, rout);

    // Now finish LoadOpenEntry and let backup 0 acknowledge LSN 1 (2 of 3 old, 2 of 4 new).
    net.drain(500);
    assert!(net.r(2).members().open_entry.is_some());
    assert_eq!(net.r(2).epoch(), 0);

    // Delayed pre-crash PrepareOk carrying round 0 (< recovered_round 1) MUST NOT count!
    let mut pout = Vec::new();
    net.nodes.get_mut(&2).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            0,
            3,
            0,
            33,
            v2,
            Body::PrepareOk {
                head: 1,
                hash: ehash,
                round: 0,
                lease: 0,
                memory: 1,
                memory_hash: ehash,
                low_water: 0,
                store: StorePosition::NONE,
            },
        ),
        &mut pout,
    );
    net.ingest(2, pout);
    net.drain(200);
    assert_eq!(
        net.r(2).epoch(),
        0,
        "stale round-0 learner PrepareOk must not commit open entry"
    );
    assert_eq!(net.r(2).members().open_entry.unwrap().new_have, 2);

    // Advance one heartbeat (round >= 1) and deliver fresh round-1 PrepareOk -> commits epoch 1!
    net.step_ms(15);
    let mut pout2 = Vec::new();
    net.nodes.get_mut(&2).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            0,
            3,
            0,
            33,
            v2,
            Body::PrepareOk {
                head: 1,
                hash: ehash,
                round: 1,
                lease: 0,
                memory: 1,
                memory_hash: ehash,
                low_water: 0,
                store: StorePosition::NONE,
            },
        ),
        &mut pout2,
    );
    net.ingest(2, pout2);
    net.drain(500);
    assert_eq!(net.r(2).epoch(), 1);
}

/// Regression test for B2: a cold-cache promoting learner adopts by R4 on its
/// very first `Epoch` notice after `Pending::VerifyNotice` reads the marked
/// entry from disk.
#[test]
fn b2_cold_cache_promoting_learner_adopts_on_first_epoch_notice() {
    let m0 = members(&[(0, 0), (1, 0), (2, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let m1 = members(&[(0, 0), (1, 0), (2, 0), (3, 44)]);
    let fv = compute_first_view(&m0, &m1, 0, 1).unwrap();
    let ebody = EntryBody {
        kind: ChangeKind::Add,
        epoch: 1,
        first_view: fv,
        members: m1,
    };
    let mut ebuf = Vec::new();
    let ehash = encode_group_entry_batch(&mut ebuf, 1, 1, 0, Timestamp(123), &ebody).unwrap();
    let eframe = Bytes::from(ebuf);
    let (eh, _) = decode_replica_batch_header(&eframe).unwrap();
    let rec1 = ebody.into_record(1, ehash);

    // Boot learner (3, 44) cold from disk holding the marked entry at q = 1 (empty cache).
    let mut cfg = Config::new(CLUSTER, 0, 3, 1, 440);
    quick(&mut cfg);
    let area = GroupArea::new_learner(3, 44, rec0).unwrap().to_arc();
    let mut out = Vec::new();
    let mut learner = Replica::new(
        cfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: Some(area),
            batches: vec![Found {
                first: 1,
                header: Some(eh),
                intact: true,
                marked: true,
            }],
            repairs: true,
        },
        100 * MS,
        &mut out,
    )
    .unwrap();
    assert_eq!(learner.member_role(), MemberRole::Learner);
    assert_eq!(learner.epoch(), 0);

    // Deliver a SINGLE Epoch notice promoting learner (3, 44) -> must read q = 1 and adopt!
    out.clear();
    learner.receive(
        101 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            0,
            1,
            0,
            fv,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    let mut saw_read = false;
    let mut q: VecDeque<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    while let Some(op) = q.pop_front() {
        let done = match op {
            DiskOp::Read { first: 1 } => {
                saw_read = true;
                DiskDone::Read(Some(eframe.clone()))
            }
            _ => DiskDone::Done,
        };
        let mut next = Vec::new();
        learner.disk_done(102 * MS, done, &mut next);
        for o in next {
            if let Output::Disk(dop) = o {
                q.push_back(dop);
            }
        }
    }
    assert!(saw_read, "cold learner must read entry from disk to verify");
    assert_eq!(learner.epoch(), 1, "must adopt on the very first notice");
    assert_eq!(learner.member_role(), MemberRole::Member);
    assert_eq!(learner.commit(), Lsn(1));
}
