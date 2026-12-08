//! Directed tests for leaving, retirement, stateless `retired_notice`,
//! `Output::Retired`, old-disk stint fencing and B4 learner rejection, a full
//! walk off all original members passing through groups of 1 and 2, primary
//! self-removal of 4 and 2-to-1 handover, release capping around an open entry,
//! and fail-closed S5 `can_drop_partition` / `drop_change` refusals.

mod support;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use support::{CLUSTER, MS, Store};
use zero_rs_cluster::{
    AddressUse, AreaMark, Body, Boot, ChangeAccepted, ChangeError, ChangeKind, Config,
    DEFAULT_CHANGE_HOLD, DiskDone, DiskOp, EntryBody, Found, GroupArea, GroupRecord, Member,
    MemberAddress, MemberChange, MemberRole, Members, Message, NO_NODE, Output, Replica, Role,
    StorePosition, compute_first_view, decode_replica_batch_header, encode_group_entry_batch,
    retired_notice,
};
use zr_base::crc32c;
use zr_core::record::put_group_record;
use zr_core::{Lsn, Records, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::encode_batch;

fn quick(c: &mut Config) {
    c.heartbeat = 10 * MS;
    c.election_timeout = 80 * MS;
    c.request_timeout = 20 * MS;
    c.scrub_interval = 0;
}

fn member(node: u16, stint: u64) -> Member {
    Member {
        node,
        stint,
        addresses: vec![
            MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 7600 + node))
                .expect("valid peer address"),
        ],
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
    hold_disk: bool,
    pending_disk: VecDeque<DiskOp>,
    hand_outs: Vec<(u32, Bytes)>,
    retired_out: Vec<(u32, Bytes)>,
}

struct Net {
    now: u64,
    nodes: BTreeMap<u16, Node>,
    wire: VecDeque<(u16, Message)>,
    down: BTreeSet<u16>,
    cut: BTreeSet<(u16, u16)>,
    auto_submit: bool,
    seed: u64,
}

impl Net {
    fn formation(ids: &[u16]) -> Self {
        let pairs: Vec<(u16, u64)> = ids.iter().map(|&n| (n, 0)).collect();
        let list = members(&pairs);
        let mut net = Self {
            now: 100 * MS,
            nodes: BTreeMap::new(),
            wire: VecDeque::new(),
            down: BTreeSet::new(),
            cut: BTreeSet::new(),
            auto_submit: true,
            seed: 1,
        };
        for &id in ids {
            let mut cfg = Config::new(CLUSTER, 0, id, ids.len() as u16, 10 + u64::from(id));
            cfg.members = Some(list.as_slice().to_vec());
            quick(&mut cfg);
            let sb = SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            };
            let mut out = Vec::new();
            let replica = Replica::new(
                cfg,
                Boot {
                    superblock: Some(sb),
                    area: None,
                    batches: Vec::new(),
                    repairs: true,
                },
                net.now,
                &mut out,
            )
            .expect("boot");
            let store = Store {
                superblock: Some(sb),
                ..Store::default()
            };
            net.nodes.insert(
                id,
                Node {
                    replica,
                    store,
                    hold_disk: false,
                    pending_disk: VecDeque::new(),
                    hand_outs: Vec::new(),
                    retired_out: Vec::new(),
                },
            );
            net.ingest(id, out);
        }
        net.settle(200);
        net
    }

    fn from_record(rec: &GroupRecord) -> Self {
        let mut net = Self {
            now: 100 * MS,
            nodes: BTreeMap::new(),
            wire: VecDeque::new(),
            down: BTreeSet::new(),
            cut: BTreeSet::new(),
            auto_submit: true,
            seed: 5,
        };
        for m in rec.members.iter() {
            let mut cfg = Config::new(CLUSTER, 0, m.node, 1, 30 + u64::from(m.node));
            quick(&mut cfg);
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
            let mut out = Vec::new();
            let replica = Replica::new(
                cfg,
                Boot {
                    superblock: Some(sb),
                    area: Some(Arc::clone(&area)),
                    batches: Vec::new(),
                    repairs: true,
                },
                net.now,
                &mut out,
            )
            .expect("boot from record");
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
                    hold_disk: false,
                    pending_disk: VecDeque::new(),
                    hand_outs: Vec::new(),
                    retired_out: Vec::new(),
                },
            );
            net.ingest(m.node, out);
        }
        net.settle(200);
        net
    }

    fn join_learner(&mut self, id: u16, stint: u64, rec: GroupRecord) {
        let mut cfg = Config::new(CLUSTER, 0, id, 1, 100 + self.seed + u64::from(id));
        self.seed += 1;
        quick(&mut cfg);
        let area = GroupArea::new_learner(id, stint, rec).unwrap().to_arc();
        let sb = SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        };
        let mut out = Vec::new();
        let replica = Replica::new(
            cfg,
            Boot {
                superblock: Some(sb),
                area: Some(Arc::clone(&area)),
                batches: Vec::new(),
                repairs: true,
            },
            self.now,
            &mut out,
        )
        .expect("boot learner");
        let store = Store {
            superblock: Some(sb),
            area: Some(area),
            ..Store::default()
        };
        self.nodes.insert(
            id,
            Node {
                replica,
                store,
                hold_disk: false,
                pending_disk: VecDeque::new(),
                hand_outs: Vec::new(),
                retired_out: Vec::new(),
            },
        );
        self.ingest(id, out);
    }

    fn restart(&mut self, id: u16) -> Vec<(u32, Bytes)> {
        let old = self.nodes.get(&id).expect("node");
        let store = Store {
            superblock: old.store.superblock,
            area: old.store.area.clone(),
            batches: old.store.batches.clone(),
            pending: VecDeque::new(),
            truncated: Vec::new(),
            ..Store::default()
        };
        let mut cfg = Config::new(CLUSTER, 0, id, 1, 500 + self.seed + u64::from(id));
        self.seed += 1;
        quick(&mut cfg);
        let mut out = Vec::new();
        let replica = Replica::new(
            cfg,
            Boot {
                superblock: store.superblock,
                area: store.area.clone(),
                batches: scan_batches(&store),
                repairs: true,
            },
            self.now,
            &mut out,
        )
        .expect("restart");
        self.nodes.insert(
            id,
            Node {
                replica,
                store,
                hold_disk: false,
                pending_disk: VecDeque::new(),
                hand_outs: Vec::new(),
                retired_out: Vec::new(),
            },
        );
        self.ingest(id, out);
        self.nodes[&id].retired_out.clone()
    }

    fn ingest(&mut self, id: u16, out: Vec<Output>) {
        let mut auto = Vec::new();
        let Some(node) = self.nodes.get_mut(&id) else {
            return;
        };
        for o in out {
            match o {
                Output::Disk(op) => node.pending_disk.push_back(op),
                Output::Send { to, message } => {
                    if !self.down.contains(&id)
                        && !self.down.contains(&to)
                        && !self.cut.contains(&(id, to))
                    {
                        self.wire.push_back((to, message));
                    }
                }
                Output::HandOut { epoch, body } => {
                    node.hand_outs.push((epoch, body.clone()));
                    if self.auto_submit {
                        auto.push(body);
                    }
                }
                Output::Retired { epoch, record } => node.retired_out.push((epoch, record)),
                _ => {}
            }
        }
        for body in auto {
            let rec = group_record_bytes(self.now, &body);
            let mut sub = Vec::new();
            self.nodes
                .get_mut(&id)
                .unwrap()
                .replica
                .submit_change(&rec, &mut sub)
                .expect("submit_change");
            self.ingest(id, sub);
        }
    }

    fn flush_disk_one(&mut self, id: u16) -> bool {
        if self.down.contains(&id) {
            return false;
        }
        let op = {
            let Some(n) = self.nodes.get_mut(&id) else {
                return false;
            };
            if n.hold_disk {
                return false;
            }
            let Some(op) = n.pending_disk.pop_front() else {
                return false;
            };
            op
        };
        let done = {
            let n = self.nodes.get_mut(&id).unwrap();
            match op {
                DiskOp::Append { first, frame }
                | DiskOp::Replace { first, frame }
                | DiskOp::Overwrite { first, frame } => {
                    n.store.batches.insert(first, frame);
                    DiskDone::Done
                }
                DiskOp::Truncate { after } => {
                    n.store.batches.split_off(&(after + 1));
                    DiskDone::Done
                }
                DiskOp::Remove { first, last } => {
                    n.store.batches.retain(|at, _| !(first..=last).contains(at));
                    DiskDone::Done
                }
                DiskOp::Read { first } => DiskDone::Read(n.store.batches.get(&first).cloned()),
                DiskOp::Superblock(sb) => {
                    n.store.superblock = Some(sb);
                    DiskDone::Done
                }
                DiskOp::SuperblockWithArea(sb, area) => {
                    n.store.superblock = Some(sb);
                    n.store.area = Some(area);
                    DiskDone::Done
                }
                DiskOp::Release { upto } => {
                    n.store.batches = n.store.batches.split_off(&(upto + 1));
                    DiskDone::Done
                }
                DiskOp::SnapRead { .. } => DiskDone::Chunk {
                    total: 0,
                    bytes: Bytes::new(),
                },
                DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => DiskDone::Done,
            }
        };
        let mut out = Vec::new();
        self.nodes
            .get_mut(&id)
            .unwrap()
            .replica
            .disk_done(self.now, done, &mut out);
        self.ingest(id, out);
        true
    }

    fn drain(&mut self, max_steps: usize) {
        let mut steps = 0;
        while steps < max_steps {
            let mut moved = false;
            let ids: Vec<u16> = self.nodes.keys().copied().collect();
            for id in ids {
                while self.flush_disk_one(id) {
                    moved = true;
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
                        .unwrap()
                        .replica
                        .receive(self.now, msg, &mut out);
                    self.ingest(to, out);
                }
                moved = true;
                steps += 1;
            }
            if !moved {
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
                .unwrap()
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
                let k = (n.replica.epoch(), n.replica.view(), id);
                if best.is_none_or(|b| k > b) {
                    best = Some(k);
                }
            }
        }
        best.map(|(_, _, id)| id)
    }

    fn submit(&mut self, id: u16, data: &[u8]) -> Lsn {
        let mut out = Vec::new();
        let r = payload_records(data);
        let lsn = self
            .nodes
            .get_mut(&id)
            .unwrap()
            .replica
            .submit(&r, &mut out)
            .expect("submit");
        self.ingest(id, out);
        lsn
    }

    fn change(&mut self, id: u16, change: MemberChange) -> Result<ChangeAccepted, ChangeError> {
        let mut out = Vec::new();
        let now = self.now;
        let res = self.nodes.get_mut(&id).unwrap().replica.change(
            now,
            change,
            DEFAULT_CHANGE_HOLD,
            &mut out,
        );
        self.ingest(id, out);
        res
    }

    fn isolate(&mut self, a: &[u16], b: &[u16]) {
        for &x in a {
            for &y in b {
                self.cut.insert((x, y));
                self.cut.insert((y, x));
            }
        }
    }

    fn r(&self, id: u16) -> &Replica {
        &self.nodes[&id].replica
    }
}

/// Test 9: Removed replica returns, retires with `Output::Retired`, stateless
/// `retired_notice` answers older epochs only, rejoined node takes a new stint
/// with an empty log, its old disk (stint 0) is rejected with `stint_mismatches`
/// and retired, and a hand-crafted B4 learner under a present member's node
/// number is rejected and commits nothing.
#[test]
fn test9_removed_replica_retires_rejoin_new_stint_old_disk_and_b4_learner_rejected() {
    let mut net = Net::formation(&[0, 1, 2]);
    let p = net.primary().unwrap();
    let victim = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();
    let stay = [0, 1, 2]
        .into_iter()
        .find(|&n| n != p && n != victim)
        .unwrap();
    net.submit(p, b"before-remove");
    net.settle(30);

    // Snapshot victim's old disk before removing it while offline.
    net.down.insert(victim);
    let old_sb = net.nodes[&victim].store.superblock;
    let old_batches = net.nodes[&victim].store.batches.clone();
    let form_list = net.r(p).member_list().as_slice().to_vec();

    // Remove victim -> epoch 1 = {p, stay}.
    assert_eq!(
        net.change(
            p,
            MemberChange::Remove {
                node: victim,
                stint: 0,
            }
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.settle(60);
    assert_eq!(net.r(p).epoch(), 1);
    assert_eq!(net.r(stay).epoch(), 1);

    // Removed replica returns: receives Epoch notice, emits Output::Retired, counts nowhere.
    net.down.remove(&victim);
    net.settle(60);
    assert_eq!(net.r(victim).epoch(), 1);
    assert_eq!(net.r(victim).member_role(), MemberRole::Retired);
    assert_eq!(net.r(victim).can_drop_partition(), Ok(()));
    assert!(
        net.nodes[&victim]
            .retired_out
            .iter()
            .any(|(ep, _)| *ep == 1),
        "must emit Output::Retired on retirement"
    );

    // Stateless `retired_notice` checks.
    let retired_area = GroupArea::decode(net.nodes[&victim].store.area.as_deref().unwrap())
        .expect("decode retired area");
    assert_eq!(retired_area.role, MemberRole::Retired);
    let probe = |cluster_id, partition, from, epoch| {
        Message::in_epoch(
            cluster_id,
            partition,
            from,
            epoch,
            0,
            1,
            Body::StartViewChange,
        )
    };
    let ans = retired_notice(CLUSTER, 0, &retired_area, &probe(CLUSTER, 0, stay, 0))
        .expect("lower epoch gets notice");
    assert_eq!(ans.epoch, 1);
    assert_eq!(ans.from, victim);
    assert!(matches!(ans.body, Body::Epoch { .. }));
    assert!(retired_notice(CLUSTER, 0, &retired_area, &probe(CLUSTER, 0, stay, 1)).is_none());
    assert!(retired_notice(CLUSTER, 0, &retired_area, &probe(CLUSTER, 0, stay, 2)).is_none());
    assert!(retired_notice(CLUSTER, 0, &retired_area, &probe(CLUSTER + 1, 0, stay, 0)).is_none());
    assert!(retired_notice(CLUSTER, 0, &retired_area, &probe(CLUSTER, 9, stay, 0)).is_none());
    assert!(retired_notice(CLUSTER, 0, &retired_area, &probe(CLUSTER, 0, victim, 0)).is_none());
    assert!(retired_notice(CLUSTER, 0, &retired_area, &probe(CLUSTER, 0, NO_NODE, 0)).is_none());
    let mut non_retired = retired_area.clone();
    non_retired.role = MemberRole::Learner;
    assert!(retired_notice(CLUSTER, 0, &non_retired, &probe(CLUSTER, 0, stay, 0)).is_none());

    // Rejoin `victim` with a brand-new stint 777 and an empty directory -> epoch 2.
    let rec1 = net.r(p).group_record().clone();
    net.join_learner(victim, 777, rec1);
    assert_eq!(
        net.change(p, MemberChange::Add(member(victim, 777))),
        Ok(ChangeAccepted::UnderWay)
    );
    net.settle(80);
    assert_eq!(net.r(p).epoch(), 2);
    assert_eq!(net.r(victim).epoch(), 2);
    assert_eq!(net.r(victim).stint(), 777);
    assert_eq!(net.r(victim).member_role(), MemberRole::Member);

    // Boot `victim`'s OLD disk (stint 0, epoch 0) beside the live group.
    let mut old_cfg = Config::new(CLUSTER, 0, victim, 3, 999);
    old_cfg.members = Some(form_list);
    quick(&mut old_cfg);
    let mut old_store = Store {
        superblock: old_sb,
        batches: old_batches,
        ..Store::default()
    };
    let mut old_out = Vec::new();
    let mut old_rep = Replica::new(
        old_cfg,
        Boot {
            superblock: old_sb,
            area: None,
            batches: scan_batches(&old_store),
            repairs: true,
        },
        net.now,
        &mut old_out,
    )
    .unwrap();
    assert_eq!(old_rep.stint(), 0);
    // Flush any startup disk write on `old_rep` before driving retirement.
    let mut old_disk: VecDeque<DiskOp> = old_out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    // An epoch-2 forged PrepareOk with old stint 0 hits stint mismatch on
    // primary `p` and is silently dropped without a notice (R6).
    net.now += 20 * MS;
    let before_mm = net.r(p).counters().stint_mismatches;
    let pv = net.r(p).view();
    let ph1 = net.r(p).hash_at(Lsn(1)).unwrap();
    let mut pout = Vec::new();
    net.nodes.get_mut(&p).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            0,
            victim,
            2,
            0,
            pv,
            Body::PrepareOk {
                head: 1,
                hash: ph1,
                round: 1,
                lease: 0,
                memory: 1,
                memory_hash: ph1,
                low_water: 0,
                store: StorePosition::NONE,
            },
        ),
        &mut pout,
    );
    assert_eq!(net.r(p).counters().stint_mismatches, before_mm + 1);
    assert!(
        pout.is_empty(),
        "non-read-only same-epoch wrong-stint frame must be dropped without reply"
    );
    // A lower-epoch read-only request from the old disk (epoch 0, stint 0) is
    // refused for wrong stint (no Headers reply) and receives ONLY the epoch-2
    // notice (R5 + R6).
    net.nodes.get_mut(&p).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            0,
            victim,
            0,
            0,
            1,
            Body::HeadersRequest { after: 0 },
        ),
        &mut pout,
    );
    assert_eq!(net.r(p).counters().stint_mismatches, before_mm + 2);
    let replies: Vec<Message> = pout
        .into_iter()
        .filter_map(|o| match o {
            Output::Send { to, message } if to == victim => Some(message),
            _ => None,
        })
        .collect();
    assert_eq!(
        replies.len(),
        1,
        "wrong-stint read-only request must receive only the notice"
    );
    let notice = replies.into_iter().next().unwrap();
    assert!(matches!(notice.body, Body::Epoch { .. }));
    // Feed the epoch-2 notice back to old_rep -> retires cleanly while keeping
    // its old stint 0 (never takes stint 777), even though R6 denies headers!
    let mut to_old: VecDeque<Message> = VecDeque::from([notice]);
    let mut to_primary: VecDeque<Message> = VecDeque::new();
    let mut saw_retired = false;
    for _ in 0..200 {
        let mut progressed = false;
        while let Some(op) = old_disk.pop_front() {
            let done = match op {
                DiskOp::Append { first, frame }
                | DiskOp::Replace { first, frame }
                | DiskOp::Overwrite { first, frame } => {
                    old_store.batches.insert(first, frame);
                    DiskDone::Done
                }
                DiskOp::Truncate { after } => {
                    old_store.batches.split_off(&(after + 1));
                    DiskDone::Done
                }
                DiskOp::Read { first } => DiskDone::Read(old_store.batches.get(&first).cloned()),
                _ => DiskDone::Done,
            };
            let mut d_out = Vec::new();
            old_rep.disk_done(net.now, done, &mut d_out);
            for o in d_out {
                match o {
                    Output::Disk(next) => old_disk.push_back(next),
                    Output::Send { to, message } if to == p => to_primary.push_back(message),
                    Output::Retired { epoch: 2, .. } => saw_retired = true,
                    _ => {}
                }
            }
            progressed = true;
        }
        while let Some(msg) = to_old.pop_front() {
            let mut o = Vec::new();
            old_rep.receive(net.now, msg, &mut o);
            for item in o {
                match item {
                    Output::Disk(next) => old_disk.push_back(next),
                    Output::Send { to, message } if to == p => to_primary.push_back(message),
                    Output::Retired { epoch: 2, .. } => saw_retired = true,
                    _ => {}
                }
            }
            progressed = true;
        }
        while let Some(msg) = to_primary.pop_front() {
            let mut o = Vec::new();
            net.nodes
                .get_mut(&p)
                .unwrap()
                .replica
                .receive(net.now, msg, &mut o);
            for item in o {
                match item {
                    Output::Disk(op) => {
                        let done = match op {
                            DiskOp::Read { first } => {
                                DiskDone::Read(net.nodes[&p].store.batches.get(&first).cloned())
                            }
                            _ => DiskDone::Done,
                        };
                        let mut pd = Vec::new();
                        net.nodes
                            .get_mut(&p)
                            .unwrap()
                            .replica
                            .disk_done(net.now, done, &mut pd);
                        for pi in pd {
                            if let Output::Send { to, message } = pi
                                && to == victim
                            {
                                to_old.push_back(message);
                            }
                        }
                    }
                    Output::Send { to, message } if to == victim => to_old.push_back(message),
                    _ => {}
                }
            }
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    assert!(saw_retired);
    assert_eq!(old_rep.member_role(), MemberRole::Retired);
    assert_eq!(
        old_rep.stint(),
        0,
        "old disk must never adopt the new stint"
    );

    // B4 schedule: hand-crafted PrepareOk under present member `stay`'s node number with bogus stint.
    let p2 = net.primary().unwrap();
    net.down.insert(stay);
    net.down.insert(victim);
    let lsn = net.submit(p2, b"b4-uncommitted");
    net.flush_disk_one(p2);
    let h = net.r(p2).hash_at(lsn).unwrap();
    let mm_before = net.r(p2).counters().stint_mismatches;
    let commit_before = net.r(p2).commit();
    let p2v = net.r(p2).view();
    let mut b4_out = Vec::new();
    net.nodes.get_mut(&p2).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            0,
            stay,
            2,
            12_345,
            p2v,
            Body::PrepareOk {
                head: lsn.0,
                hash: h,
                round: 1,
                lease: 0,
                memory: lsn.0,
                memory_hash: h,
                low_water: 0,
                store: StorePosition::NONE,
            },
        ),
        &mut b4_out,
    );
    assert_eq!(net.r(p2).counters().stint_mismatches, mm_before + 1);
    assert_eq!(
        net.r(p2).commit(),
        commit_before,
        "hand-crafted learner under member node number must commit nothing"
    );
}

/// Test 20: Full membership walk `{0, 1, 2} -> {1, 2} -> {2} -> {2, 10} ->
/// {2, 10, 11} -> {2, 10, 11, 12} -> {10, 11, 12}` leaving ZERO original
/// members, including negative n/2 tests at n = 2 and n = 4 and byte-identical
/// logs across the final group.
#[test]
fn test20_full_walk_off_original_members_through_one_and_two() {
    let mut net = Net::formation(&[0, 1, 2]);
    let p0 = net.primary().unwrap();
    net.submit(p0, b"w0");
    net.settle(30);
    assert_eq!(net.r(p0).commit(), Lsn(1));

    // Step 1: {0, 1, 2} -> {1, 2} (remove node 0).
    let p = net.primary().unwrap();
    net.change(p, MemberChange::Remove { node: 0, stint: 0 })
        .unwrap();
    net.settle(80);
    assert_eq!(net.r(1).epoch(), 1);
    assert_eq!(net.r(2).epoch(), 1);
    assert_eq!(net.r(0).member_role(), MemberRole::Retired);

    // Ensure node 2 leads before removing node 1 (2 -> 1 must be asked of the staying member!).
    if net.primary() == Some(1) {
        net.restart(1);
        net.settle(120);
    }
    assert_eq!(net.primary(), Some(2));
    net.submit(2, b"w1");
    net.settle(30);

    // Step 2: {1, 2} -> {2} (group of 1 reached by removal!).
    net.change(2, MemberChange::Remove { node: 1, stint: 0 })
        .unwrap();
    net.settle(60);
    assert_eq!(net.r(2).epoch(), 2);
    assert_eq!(net.r(2).member_list().len(), 1);
    assert_eq!(net.r(1).member_role(), MemberRole::Retired);
    let solo_lsn = net.submit(2, b"solo-epoch2");
    net.settle(20);
    assert_eq!(net.r(2).commit(), solo_lsn);

    // Step 3: {2} -> {2, 10} (group of 2 reached from 1 by add!).
    let rec2 = net.r(2).group_record().clone();
    net.join_learner(10, 1001, rec2);
    net.change(2, MemberChange::Add(member(10, 1001))).unwrap();
    net.settle(80);
    assert_eq!(net.r(2).epoch(), 3);
    assert_eq!(net.r(10).epoch(), 3);
    assert_eq!(net.r(2).quorum(), 2);

    // Negative n = 2 check: 1 of 2 reachable commits nothing!
    let c_before_2 = net.r(2).commit();
    net.down.insert(10);
    let lsn_pair = net.submit(2, b"pair-write");
    net.settle(20);
    assert_eq!(net.r(2).commit(), c_before_2, "1 of 2 must not commit");
    net.down.remove(&10);
    net.settle(60);
    assert_eq!(net.r(2).commit(), lsn_pair);

    // Step 4: {2, 10} -> {2, 10, 11}.
    let p3 = net.primary().unwrap();
    let rec3 = net.r(p3).group_record().clone();
    net.join_learner(11, 1002, rec3);
    net.change(p3, MemberChange::Add(member(11, 1002))).unwrap();
    net.settle(80);
    assert_eq!(net.r(11).epoch(), 4);

    // Step 5: {2, 10, 11} -> {2, 10, 11, 12}.
    let p4 = net.primary().unwrap();
    let rec4 = net.r(p4).group_record().clone();
    net.join_learner(12, 1003, rec4);
    net.change(p4, MemberChange::Add(member(12, 1003))).unwrap();
    net.settle(80);
    assert_eq!(net.r(12).epoch(), 5);
    assert_eq!(net.r(12).quorum(), 3);

    // Negative n = 4 check: 2 of 4 reachable commits nothing!
    let p5 = net.primary().unwrap();
    let others: Vec<u16> = [2, 10, 11, 12].into_iter().filter(|&n| n != p5).collect();
    let c_before_4 = net.r(p5).commit();
    net.isolate(&[p5, others[0]], &[others[1], others[2]]);
    let lsn_four = net.submit(p5, b"four-write");
    net.settle(20);
    assert_eq!(net.r(p5).commit(), c_before_4, "2 of 4 must not commit");
    net.cut.clear();
    net.settle(60);
    assert_eq!(net.r(p5).commit(), lsn_four);

    // Step 6: {2, 10, 11, 12} -> {10, 11, 12} (remove last original member 2!).
    let p5 = net.primary().unwrap();
    net.change(p5, MemberChange::Remove { node: 2, stint: 0 })
        .unwrap();
    net.settle(100);
    assert_eq!(net.r(2).member_role(), MemberRole::Retired);
    for id in [10, 11, 12] {
        assert_eq!(net.r(id).epoch(), 6);
        assert_eq!(net.r(id).member_list().len(), 3);
        assert!(!net.r(id).member_list().contains_node(0));
        assert!(!net.r(id).member_list().contains_node(1));
        assert!(!net.r(id).member_list().contains_node(2));
    }
    let p6 = net.primary().unwrap();
    let final_lsn = net.submit(p6, b"all-new-members");
    net.settle(40);
    assert_eq!(net.r(p6).commit(), final_lsn);
    for pos in 1..=final_lsn.0 {
        let h10 = net.r(10).hash_at(Lsn(pos)).expect("hash on 10");
        assert_eq!(net.r(11).hash_at(Lsn(pos)), Some(h10));
        assert_eq!(net.r(12).hash_at(Lsn(pos)), Some(h10));
        assert_eq!(
            net.nodes[&10].store.batches.get(&pos),
            net.nodes[&11].store.batches.get(&pos)
        );
        assert_eq!(
            net.nodes[&10].store.batches.get(&pos),
            net.nodes[&12].store.batches.get(&pos)
        );
    }
}

/// Test 21: Primary of 4 removes itself, adopts as retired and restarts before
/// notifying anyone:
/// (A) others hear its notice from both `retired_notice` and the restarted replica;
/// (B) retired node stays silent -> remaining 3 elect and re-commit the entry alone;
/// (C) 2-to-1 refused on leaving member, succeeds on staying member.
#[test]
fn test21_primary_of_four_self_remove_restart_silent_and_two_to_one() {
    let rec4 = GroupRecord {
        epoch: 1,
        q: 1,
        hash: 0x2221,
        first_view: 4,
        members: members(&[(0, 1), (1, 2), (2, 3), (3, 4)]),
    };

    // (A) Self-removing primary restarts before notifying peers; others hear its notice and adopt.
    let mut na = Net::from_record(&rec4);
    let pa = na.primary().unwrap();
    let pa_stint = na.r(pa).stint();
    let stay_a: Vec<u16> = [0, 1, 2, 3].into_iter().filter(|&n| n != pa).collect();
    na.auto_submit = false;
    na.change(
        pa,
        MemberChange::Remove {
            node: pa,
            stint: pa_stint,
        },
    )
    .unwrap();
    na.settle(15);
    let (_, body_a) = na
        .nodes
        .get_mut(&pa)
        .unwrap()
        .hand_outs
        .pop()
        .expect("hand-out");
    let rec_a = group_record_bytes(na.now, &body_a);
    let mut out = Vec::new();
    na.nodes
        .get_mut(&pa)
        .unwrap()
        .replica
        .submit_change(&rec_a, &mut out)
        .unwrap();
    na.ingest(pa, out);
    // Flush primary's append, then hold its adopting SuperblockWithArea so we cut links before notices go out.
    na.flush_disk_one(pa);
    na.nodes.get_mut(&pa).unwrap().hold_disk = true;
    na.drain(600);
    na.isolate(&[pa], &stay_a);
    na.nodes.get_mut(&pa).unwrap().hold_disk = false;
    na.drain(200);
    assert_eq!(na.r(pa).epoch(), 2);
    assert_eq!(na.r(pa).member_role(), MemberRole::Retired);
    assert!(!na.nodes[&pa].retired_out.is_empty());

    // Restart retired primary before anyone in stay_a learned epoch 2 -> emits Output::Retired again!
    let reboot_retired = na.restart(pa);
    assert_eq!(reboot_retired.len(), 1);
    assert_eq!(reboot_retired[0].0, 2);
    for &id in &stay_a {
        assert_eq!(na.r(id).epoch(), 1);
    }
    // Check stateless `retired_notice` works on its persisted area too.
    let area = GroupArea::decode(na.nodes[&pa].store.area.as_deref().unwrap()).unwrap();
    assert!(
        retired_notice(
            CLUSTER,
            0,
            &area,
            &Message::in_epoch(
                CLUSTER,
                0,
                stay_a[0],
                1,
                na.r(stay_a[0]).stint(),
                5,
                Body::StartViewChange
            ),
        )
        .is_some()
    );
    // Reconnect restarted retired primary: peers hear its notice on their first message and adopt epoch 2.
    na.cut.clear();
    na.settle(120);
    for &id in &stay_a {
        assert_eq!(na.r(id).epoch(), 2, "node {id} adopted epoch 2");
        assert_eq!(na.r(id).member_list().len(), 3);
    }

    // (B) Retired node stays completely silent -> remaining 3 elect and re-commit entry alone!
    let mut nb = Net::from_record(&rec4);
    let pb = nb.primary().unwrap();
    let pb_stint = nb.r(pb).stint();
    let stay_b: Vec<u16> = [0, 1, 2, 3].into_iter().filter(|&n| n != pb).collect();
    nb.auto_submit = false;
    nb.change(
        pb,
        MemberChange::Remove {
            node: pb,
            stint: pb_stint,
        },
    )
    .unwrap();
    nb.settle(15);
    let (_, body_b) = nb
        .nodes
        .get_mut(&pb)
        .unwrap()
        .hand_outs
        .pop()
        .expect("hand-out");
    let rec_b = group_record_bytes(nb.now, &body_b);
    let mut out_b = Vec::new();
    nb.nodes
        .get_mut(&pb)
        .unwrap()
        .replica
        .submit_change(&rec_b, &mut out_b)
        .unwrap();
    nb.ingest(pb, out_b);
    nb.flush_disk_one(pb);
    nb.nodes.get_mut(&pb).unwrap().hold_disk = true;
    nb.drain(600);
    nb.isolate(&[pb], &stay_b);
    nb.nodes.get_mut(&pb).unwrap().hold_disk = false;
    nb.drain(200);
    assert_eq!(nb.r(pb).epoch(), 2);
    // Keep pb down forever!
    nb.down.insert(pb);
    nb.settle(160);
    for &id in &stay_b {
        assert_eq!(
            nb.r(id).epoch(),
            2,
            "node {id} re-committed epoch 2 without pb"
        );
        assert_eq!(nb.r(id).commit(), Lsn(2));
    }

    // (C) 2-to-1: refused on leaving member, succeeds on staying member.
    let rec2 = GroupRecord {
        epoch: 1,
        q: 1,
        hash: 0x2222,
        first_view: 2,
        members: members(&[(0, 1), (1, 2)]),
    };
    let mut nc = Net::from_record(&rec2);
    let p2 = nc.primary().unwrap();
    let other = if p2 == 0 { 1 } else { 0 };
    assert_eq!(
        nc.change(
            p2,
            MemberChange::Remove {
                node: p2,
                stint: nc.r(p2).stint(),
            },
        ),
        Err(ChangeError::LeavingToOne)
    );
    // Hand view on by restarting p2 so `other` leads.
    nc.restart(p2);
    nc.settle(120);
    assert_eq!(nc.primary(), Some(other));
    assert_eq!(
        nc.change(
            other,
            MemberChange::Remove {
                node: p2,
                stint: nc.r(p2).stint(),
            },
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    nc.settle(80);
    assert_eq!(nc.r(other).epoch(), 2);
    assert_eq!(nc.r(other).member_list().len(), 1);
    assert_eq!(nc.r(p2).member_role(), MemberRole::Retired);
}

/// Test 30 (S5) + release cap around an open entry:
/// - Member refuses `can_drop_partition` with `DropRefusedMember`.
/// - Learner holding an open marked entry naming itself refuses with `DropRefusedCounted`.
/// - Primary refuses `drop_change` once handed out (`HandedOut`) and once open (`EntryOpen`).
/// - After a view change cuts the entry, learner returns `Ok(())`.
/// - Unrelated marked entry (not naming learner) returns `Ok(())`.
/// - Uncached marked entry after learner restart fails closed (`DropRefusedCounted`).
/// - Headerless faulty batch above `record.q` on learner fails closed (`DropRefusedCounted`).
/// - In-flight adoption refuses with `EntryOpen`; retired replica returns `Ok(())`.
#[test]
fn test30_s5_can_drop_partition_drop_change_and_release_cap() {
    let mut net = Net::formation(&[0, 1, 2]);
    let p = net.primary().unwrap();
    let rest: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != p).collect();

    assert_eq!(
        net.r(p).can_drop_partition(),
        Err(ChangeError::DropRefusedMember)
    );

    let rec0 = net.r(p).group_record().clone();
    net.join_learner(3, 300, rec0.clone());
    net.settle(30);
    assert_eq!(net.r(3).can_drop_partition(), Ok(()));

    // Append batch 1 committed so we can also test release cap at q = 2.
    net.submit(p, b"first");
    net.settle(30);
    assert_eq!(net.r(p).commit(), Lsn(1));

    // Hand out Add(3): drop_change refused with HandedOut.
    net.auto_submit = false;
    net.change(p, MemberChange::Add(member(3, 300))).unwrap();
    net.settle(15);
    let mut dout = Vec::new();
    assert_eq!(
        net.nodes
            .get_mut(&p)
            .unwrap()
            .replica
            .drop_change(&mut dout),
        Err(ChangeError::HandedOut)
    );
    let (_, body) = net
        .nodes
        .get_mut(&p)
        .unwrap()
        .hand_outs
        .pop()
        .expect("hand-out");

    // Isolate both backups so ONLY {p, learner 3} receive the marked entry at q = 2.
    net.isolate(&rest, &[p, 3]);
    let rec = group_record_bytes(net.now, &body);
    let mut sout = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .submit_change(&rec, &mut sout)
        .unwrap();
    net.ingest(p, sout);
    net.settle(20);

    // Release on p is capped below open entry q = 2.
    let mut rout = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .release(net.now, Lsn(2), &mut rout);
    net.ingest(p, rout);
    net.drain(200);
    assert!(
        net.r(p).base() < Lsn(2),
        "release must stop below open entry q"
    );

    // Primary refuses drop_change with EntryOpen; learner refuses can_drop_partition with DropRefusedCounted!
    assert_eq!(
        net.nodes
            .get_mut(&p)
            .unwrap()
            .replica
            .drop_change(&mut dout),
        Err(ChangeError::EntryOpen)
    );
    assert_eq!(
        net.r(3).can_drop_partition(),
        Err(ChangeError::DropRefusedCounted { position: 2 })
    );

    // Restart learner 3 while marked entry 2 is still on disk: fails closed!
    net.restart(3);
    assert_eq!(
        net.r(3).can_drop_partition(),
        Err(ChangeError::DropRefusedCounted { position: 2 })
    );

    // Cut entry via view change on `rest` replacing LSN 2 with an ordinary batch.
    net.down.insert(p);
    net.cut.clear();
    net.settle(120);
    let np = net.primary().unwrap();
    net.submit(np, b"replaces-entry");
    net.settle(60);
    assert_eq!(net.r(3).epoch(), 0);
    assert_eq!(net.r(3).held(), Lsn(2));
    assert_eq!(
        net.r(3).can_drop_partition(),
        Ok(()),
        "learner may drop once view change cuts the entry"
    );

    // Unrelated marked entry (removing rest[1], NOT naming learner 4) allows drop while cached,
    // and fails closed after restart!
    net.down.remove(&p);
    net.settle(60);
    let p_now = net.primary().unwrap();
    let leave = [0, 1, 2].into_iter().find(|&n| n != p_now).unwrap();
    net.join_learner(4, 400, net.r(p_now).group_record().clone());
    net.settle(30);
    let v = net.r(p_now).view();
    let h2 = net.r(p_now).hash_at(Lsn(2)).unwrap();
    let m_rem: Vec<Member> = net
        .r(p_now)
        .member_list()
        .iter()
        .filter(|m| m.node != leave)
        .cloned()
        .collect();
    let m_rem = Members::from_vec(m_rem).unwrap();
    let ubody = EntryBody {
        kind: ChangeKind::Remove,
        epoch: 1,
        first_view: compute_first_view(net.r(p_now).member_list(), &m_rem, p_now, v).unwrap(),
        members: m_rem,
    };
    let mut ubuf = Vec::new();
    encode_group_entry_batch(&mut ubuf, 3, v, h2, Timestamp(77), &ubody).unwrap();
    let mut uout = Vec::new();
    net.nodes.get_mut(&4).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            0,
            p_now,
            0,
            0,
            v,
            Body::Prepare {
                commit: 2,
                commit_mem: 2,
                want: 0,
                frame: Bytes::from(ubuf),
            },
        ),
        &mut uout,
    );
    net.ingest(4, uout);
    while net.flush_disk_one(4) {}
    assert_eq!(net.r(4).held(), Lsn(3));
    assert_eq!(
        net.r(4).can_drop_partition(),
        Ok(()),
        "unrelated marked entry in memory does not block learner drop"
    );
    net.restart(4);
    assert_eq!(
        net.r(4).can_drop_partition(),
        Err(ChangeError::DropRefusedCounted { position: 3 }),
        "uncached marked entry after restart fails closed"
    );

    // Headerless faulty batch above record.q on learner fails closed!
    let mut hcfg = Config::new(CLUSTER, 0, 5, 1, 555);
    quick(&mut hcfg);
    let harea = GroupArea::new_learner(5, 500, rec0).unwrap().to_arc();
    let mut hout = Vec::new();
    let hrep = Replica::new(
        hcfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: Some(harea),
            batches: vec![Found {
                first: 1,
                header: None,
                intact: false,
                marked: false,
            }],
            repairs: true,
        },
        net.now,
        &mut hout,
    )
    .unwrap();
    assert_eq!(
        hrep.can_drop_partition(),
        Err(ChangeError::DropRefusedCounted { position: 1 })
    );
}

/// Regression test for S2: `can_drop_partition` refuses a headerless batch
/// starting at or below `record.q` whose end may straddle past `record.q`,
/// allows one whose next key proves it ends at or before `record.q`, and
/// clears `learner_named_marks` on a non-following snapshot install so moved
/// marked entries fail closed.
#[test]
fn s2_can_drop_partition_refuses_straddling_headerless_and_non_following_snap() {
    let rec1 = GroupRecord {
        epoch: 1,
        q: 3,
        hash: 0x3333,
        first_view: 4,
        members: members(&[(0, 0), (1, 0), (2, 0)]),
    };
    let area = GroupArea::new_learner(9, 900, rec1).unwrap().to_arc();
    let boot_with = |batches: Vec<Found>| {
        let mut cfg = Config::new(CLUSTER, 0, 9, 1, 901);
        quick(&mut cfg);
        let mut out = Vec::new();
        Replica::new(
            cfg,
            Boot {
                superblock: Some(SuperblockState {
                    cluster_id: CLUSTER,
                    recovering: true,
                    ..SuperblockState::default()
                }),
                area: Some(Arc::clone(&area)),
                batches,
                repairs: true,
            },
            100 * MS,
            &mut out,
        )
        .unwrap()
    };

    // Unbounded headerless entry starting at 2 (<= record.q = 3) may straddle past 3.
    let rep_open = boot_with(vec![Found {
        first: 2,
        header: None,
        intact: false,
        marked: false,
    }]);
    assert_eq!(
        rep_open.can_drop_partition(),
        Err(ChangeError::DropRefusedCounted { position: 2 })
    );

    // Headerless entry at 2 followed by intact unmarked batch at 6 (> floor + 1 = 4): straddles!
    let mut b6 = Vec::new();
    encode_batch(&mut b6, Lsn(6), 4, 0x5555, &payload_records(b"six"));
    let (h6, _) = decode_replica_batch_header(&b6).unwrap();
    let rep_straddle = boot_with(vec![
        Found {
            first: 2,
            header: None,
            intact: false,
            marked: false,
        },
        Found {
            first: 6,
            header: Some(h6),
            intact: true,
            marked: false,
        },
    ]);
    assert_eq!(
        rep_straddle.can_drop_partition(),
        Err(ChangeError::DropRefusedCounted { position: 2 })
    );

    // Headerless entry at 2 followed by intact unmarked batch at 4 (== floor + 1): ends at 3 <= floor.
    let mut b4 = Vec::new();
    encode_batch(&mut b4, Lsn(4), 4, 0x3333, &payload_records(b"four"));
    let (h4, _) = decode_replica_batch_header(&b4).unwrap();
    let rep_bounded = boot_with(vec![
        Found {
            first: 2,
            header: None,
            intact: false,
            marked: false,
        },
        Found {
            first: 4,
            header: Some(h4),
            intact: true,
            marked: false,
        },
    ]);
    assert_eq!(rep_bounded.can_drop_partition(), Ok(()));

    // Non-following snapshot install moves unrelated marked batch at LSN 2 into `past` and
    // clears `learner_named_marks`, so `can_drop_partition` fails closed!
    let mut net = Net::formation(&[0, 1, 2]);
    let p = net.primary().unwrap();
    let leave = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();
    net.join_learner(8, 800, net.r(p).group_record().clone());
    net.settle(30);
    let v = net.r(p).view();
    let mut b1 = Vec::new();
    let h1 = encode_batch(&mut b1, Lsn(1), v, 0, &payload_records(b"first"));
    let m_rem = Members::from_vec(
        net.r(p)
            .member_list()
            .iter()
            .filter(|m| m.node != leave)
            .cloned()
            .collect(),
    )
    .unwrap();
    let ubody = EntryBody {
        kind: ChangeKind::Remove,
        epoch: 1,
        first_view: compute_first_view(net.r(p).member_list(), &m_rem, p, v).unwrap(),
        members: m_rem,
    };
    let mut ubuf = Vec::new();
    encode_group_entry_batch(&mut ubuf, 2, v, h1, Timestamp(88), &ubody).unwrap();
    let mut uout = Vec::new();
    net.nodes.get_mut(&8).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            0,
            p,
            0,
            0,
            v,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: Bytes::from(b1),
            },
        ),
        &mut uout,
    );
    net.nodes.get_mut(&8).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            0,
            p,
            0,
            0,
            v,
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: Bytes::from(ubuf),
            },
        ),
        &mut uout,
    );
    net.ingest(8, uout);
    while net.flush_disk_one(8) {}
    assert_eq!(net.r(8).held(), Lsn(2));
    assert_eq!(net.r(8).can_drop_partition(), Ok(()));

    // Move learner to view `v + 3` (still led by `p`) with commit = 0 locally so sync sends
    // `HeadersRequest { after: 0 }`, then answer with `base = 1, alt_hash != h1` to trigger
    // a non-following snapshot install that moves LSN 2 to `past`.
    let v_next = v + 3;
    let alt_hash = h1 ^ 0xdead_beef;
    let snap = Bytes::from_static(b"alt-snap");
    let mut sout = Vec::new();
    net.nodes.get_mut(&8).unwrap().replica.receive(
        net.now + MS,
        Message::in_epoch(
            CLUSTER,
            0,
            p,
            0,
            0,
            v_next,
            Body::StartView {
                commit: 1,
                head: 3,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
        &mut sout,
    );
    net.nodes.get_mut(&8).unwrap().replica.receive(
        net.now + 2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            p,
            0,
            0,
            v_next,
            Body::Headers {
                normal: true,
                log_view: v_next,
                head: 3,
                head_hash: alt_hash,
                after: 0,
                after_hash: 0,
                base: 1,
                base_hash: alt_hash,
                headers: Vec::new(),
            },
        ),
        &mut sout,
    );
    net.nodes.get_mut(&8).unwrap().replica.receive(
        net.now + 3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            p,
            0,
            0,
            v_next,
            Body::InstallSnap {
                snap_lsn: 1,
                total_len: snap.len() as u64,
                base: 1,
                base_hash: alt_hash,
                offset: 0,
                crc: crc32c(&snap),
                chunk: snap,
            },
        ),
        &mut sout,
    );
    net.ingest(8, sout);
    while net.flush_disk_one(8) {}
    assert_eq!(net.r(8).base(), Lsn(1));
    assert_eq!(
        net.r(8).can_drop_partition(),
        Err(ChangeError::DropRefusedCounted { position: 2 })
    );
}

#[test]
fn retired_replica_stays_passive_with_faulty_log_and_consensus_traffic() {
    let mut net = Net::formation(&[0, 1, 2]);
    let p = net.primary().unwrap();
    let victim = [0u16, 1, 2].into_iter().find(|&n| n != p).unwrap();
    let stay = [0u16, 1, 2]
        .into_iter()
        .find(|&n| n != p && n != victim)
        .unwrap();
    let lsn1 = net.submit(p, b"batch-1");
    let lsn2 = net.submit(p, b"batch-2");
    net.settle(40);
    assert_eq!(net.r(victim).commit(), lsn2);

    // Corrupt batch 2 on `victim`'s disk before retiring it so the retired
    // replica has a faulty entry in its log.
    {
        let node = net.nodes.get_mut(&victim).unwrap();
        let corrupt = node
            .store
            .batches
            .get(&lsn2.0)
            .expect("victim holds batch 2")
            .clone();
        let mut flipped = corrupt.to_vec();
        *flipped.last_mut().unwrap() ^= 0xff;
        node.store.batches.insert(lsn2.0, Bytes::from(flipped));
    }
    let mut sout = Vec::new();
    net.nodes
        .get_mut(&victim)
        .unwrap()
        .replica
        .suspect(lsn2, &mut sout);
    net.ingest(victim, sout);
    while net.flush_disk_one(victim) {}

    // Remove `victim` so it transitions to `MemberRole::Retired` while holding
    // a faulty batch in its log.
    net.change(
        p,
        MemberChange::Remove {
            node: victim,
            stint: 0,
        },
    )
    .unwrap();
    net.settle(80);
    assert_eq!(net.r(victim).member_role(), MemberRole::Retired);
    assert_eq!(net.r(victim).epoch(), 1);

    // Enable scrubbing on a freshly rebooted copy of `victim`'s retired disk
    // (still containing the corrupted batch 2) and verify BOTH the live retired
    // replica and the rebooted retired replica stay strictly passive.
    let mut boot_cfg = Config::new(CLUSTER, 0, victim, 3, 99);
    quick(&mut boot_cfg);
    boot_cfg.scrub_interval = 10 * MS;
    let boot = net.nodes[&victim].store.boot();
    let mut init_out = Vec::new();
    let mut rebooted = Replica::new(boot_cfg, boot, net.now, &mut init_out).unwrap();
    assert_eq!(rebooted.member_role(), MemberRole::Retired);

    let is_passive_body = |body: &Body| {
        matches!(
            body,
            Body::Epoch { .. }
                | Body::Headers { .. }
                | Body::Repair { .. }
                | Body::InstallSnap { .. }
        )
    };
    for o in &init_out {
        if let Output::Send { message, .. } = o {
            assert!(
                is_passive_body(&message.body),
                "rebooted retired replica emitted non-passive message on start: {:?}",
                message.body
            );
        }
    }

    let check_passive = |rep: &mut Replica, now: &mut u64| {
        let mut out = Vec::new();
        for _ in 0..20 {
            *now += 15 * MS;
            rep.tick(*now, &mut out);
        }
        rep.suspect(lsn1, &mut out);
        // Same-epoch consensus frames from a real member must produce zero output.
        let v = rep.view();
        for body in [
            Body::StartViewChange,
            Body::PreVote { nonce: 7 },
            Body::Commit {
                commit: lsn2.0,
                commit_mem: lsn2.0,
                head: lsn2.0,
                round: 1,
            },
            Body::Recovery { nonce: 9 },
        ] {
            rep.receive(
                *now,
                Message::in_epoch(CLUSTER, 0, stay, 1, 0, v, body),
                &mut out,
            );
        }
        // Higher-epoch traffic must NEVER trigger a `HeadersRequest` probe.
        rep.receive(
            *now,
            Message::in_epoch(
                CLUSTER,
                0,
                stay,
                2,
                0,
                v + 1,
                Body::Commit {
                    commit: lsn2.0,
                    commit_mem: lsn2.0,
                    head: lsn2.0,
                    round: 2,
                },
            ),
            &mut out,
        );
        for o in &out {
            match o {
                Output::Send { message, .. } => {
                    assert!(
                        is_passive_body(&message.body),
                        "retired replica emitted active message {:?}",
                        message.body
                    );
                }
                Output::Disk(DiskOp::Read { .. }) => {
                    panic!("retired replica must not initiate scrub or suspect disk reads");
                }
                _ => {}
            }
        }
        // Lower-epoch sender still receives `Body::Epoch` notice, and read-only
        // `HeadersRequest` from a member still gets a passive `Body::Headers` reply.
        let mut ro_out = Vec::new();
        *now += 100 * MS;
        rep.receive(
            *now,
            Message::in_epoch(CLUSTER, 0, stay, 0, 0, 1, Body::StartViewChange),
            &mut ro_out,
        );
        assert!(
            ro_out
                .iter()
                .any(|o| matches!(o, Output::Send { message, .. } if matches!(message.body, Body::Epoch { .. }))),
            "retired replica must still send Body::Epoch notice to older-epoch peer"
        );
        ro_out.clear();
        rep.receive(
            *now,
            Message::in_epoch(CLUSTER, 0, stay, 1, 0, v, Body::HeadersRequest { after: 0 }),
            &mut ro_out,
        );
        assert!(
            ro_out
                .iter()
                .any(|o| matches!(o, Output::Send { message, .. } if matches!(message.body, Body::Headers { .. }))),
            "retired replica must still passively answer HeadersRequest"
        );
    };

    let mut now = net.now;
    check_passive(&mut net.nodes.get_mut(&victim).unwrap().replica, &mut now);
    check_passive(&mut rebooted, &mut now);
}

#[test]
fn members_info_exposes_settling_and_durable_log_view_across_view_change_and_adoption() {
    let init_rec = GroupRecord {
        epoch: 0,
        q: 0,
        hash: 0,
        first_view: 0,
        members: members(&[(0, 0), (1, 0), (2, 0)]),
    };
    let mut net = Net::from_record(&init_rec);
    let p = net.primary().unwrap();
    let backups: Vec<u16> = [0u16, 1, 2].into_iter().filter(|&n| n != p).collect();
    let (b1, b2) = (backups[0], backups[1]);
    net.submit(p, b"init");
    net.settle(30);
    let init_view = net.r(p).view();
    for n in [0u16, 1, 2] {
        let info = net.r(n).members();
        assert!(!info.settling, "settled member {n} must not be settling");
        assert_eq!(
            info.durable_log_view,
            Some(init_view),
            "settled member {n} must report durable_log_view == view"
        );
    }

    let tick_only = |net: &mut Net, ms: u64| {
        net.now += ms * MS;
        let ids: Vec<u16> = net.nodes.keys().copied().collect();
        for id in ids {
            if net.down.contains(&id) {
                continue;
            }
            let mut out = Vec::new();
            net.nodes
                .get_mut(&id)
                .unwrap()
                .replica
                .tick(net.now, &mut out);
            net.ingest(id, out);
        }
    };

    // Part A — durable_log_view lag across view change: after a view change to
    // `new_view`, a backup whose `declare()` superblock write has not yet
    // finished MUST report `durable_log_view < Some(new_view)` until its
    // superblock disk op finishes.
    net.down.insert(p);
    let mut new_primary = None;
    for _ in 0..80 {
        net.step_ms(10);
        for &id in &[b1, b2] {
            if net.r(id).role() == Role::Primary && net.r(id).view() > init_view {
                new_primary = Some(id);
                break;
            }
        }
        if new_primary.is_some() {
            break;
        }
    }
    let np = new_primary.expect("staying pair must elect new primary");
    let new_view = net.r(np).view();
    assert!(new_view > init_view);
    assert_eq!(net.r(np).durable_log_view(), Some(new_view));
    // Bring old primary `p` back with disk held so it receives `StartView` and
    // queues `declare()`'s superblock without flushing it yet.
    net.down.remove(&p);
    net.nodes.get_mut(&p).unwrap().hold_disk = true;
    for _ in 0..10 {
        net.step_ms(10);
    }
    assert_eq!(net.r(p).view(), new_view);
    assert!(
        net.r(p).durable_log_view().is_none_or(|v| v < new_view),
        "backup must NOT report durable_log_view == {new_view} before declare superblock completes, got {:?}",
        net.r(p).durable_log_view()
    );
    net.nodes.get_mut(&p).unwrap().hold_disk = false;
    net.settle(30);
    assert_eq!(
        net.r(p).durable_log_view(),
        Some(new_view),
        "backup must report durable_log_view == {new_view} once superblock completes"
    );

    // Part B — `loading_open_entry`: primary registers a Replace (`victim -> 10`),
    // waits for `Output::HandOut` while learner 10 is live, then isolates
    // `survivor` and learner `10` before submitting the marked batch so it
    // replicates to `{cur_p, victim}` (2/3 of old list, only 1/3 of new list
    // `{cur_p, survivor, 10}`) without committing. When `cur_p` crashes and
    // `{victim, survivor}` elect a new primary, while its `LoadOpenEntry` disk
    // read is in flight it reports `Role::Primary`, `open_entry == None`, AND
    // `settling == true`.
    let cur_p = net.primary().unwrap();
    // Choose `victim` to be the next view's primary (`(cur_p + 1) % 3`) so
    // after `cur_p` crashes, `victim` becomes primary with the marked batch
    // already intact on disk (evicted from cache) and issues `LoadOpenEntry`.
    let victim = (cur_p + 1) % 3;
    let survivor = (cur_p + 2) % 3;
    let rec0 = net.r(cur_p).group_record().clone();
    net.join_learner(10, 1001, rec0);
    net.settle(40);
    net.auto_submit = false;
    net.nodes.get_mut(&cur_p).unwrap().hand_outs.clear();
    net.change(
        cur_p,
        MemberChange::Replace {
            old_node: victim,
            old_stint: 0,
            new: member(10, 1001),
        },
    )
    .unwrap();
    for _ in 0..30 {
        if !net.nodes[&cur_p].hand_outs.is_empty() {
            break;
        }
        net.step_ms(10);
    }
    let (_, body) = net.nodes[&cur_p]
        .hand_outs
        .last()
        .cloned()
        .expect("primary must emit Output::HandOut once learner is caught up");
    // Cut `survivor` and learner `10` before submitting the marked batch so
    // only `{cur_p, victim}` hold it (`new_have == 1 < 2`, uncommitted!).
    for n in [0u16, 1, 2] {
        net.cut.insert((n, 10));
        net.cut.insert((10, n));
    }
    net.cut.insert((cur_p, survivor));
    net.cut.insert((survivor, cur_p));
    let rec_bytes = group_record_bytes(net.now, &body);
    let mut sub_out = Vec::new();
    net.nodes
        .get_mut(&cur_p)
        .unwrap()
        .replica
        .submit_change(&rec_bytes, &mut sub_out)
        .expect("submit_change");
    net.ingest(cur_p, sub_out);
    net.auto_submit = true;
    for _ in 0..15 {
        net.step_ms(10);
    }
    assert!(
        net.r(cur_p).members().open_entry.is_some(),
        "primary must hold the uncommitted open_entry"
    );
    assert_eq!(
        net.r(cur_p).epoch(),
        0,
        "must not have committed without a new-list majority"
    );
    assert!(
        net.r(victim).head() >= net.r(cur_p).head(),
        "victim must have replicated the marked batch before cur_p crashes"
    );
    // Restart `victim` from disk (evicting its in-memory batch cache while
    // keeping the uncommitted marked batch on disk) so the new primary MUST
    // issue `DiskOp::Read` (`LoadOpenEntry`), crash `cur_p`, restore
    // `cur_p <-> survivor`, and pause right before `DiskOp::Read` completes!
    net.restart(victim);
    net.down.insert(cur_p);
    net.cut.remove(&(cur_p, survivor));
    net.cut.remove(&(survivor, cur_p));
    let mut saw_loading_settling = false;
    let mut next_p = None;
    for _ in 0..80 {
        tick_only(&mut net, 10);
        // Step wire without flushing `DiskOp::Read` so we catch `LoadOpenEntry`.
        while let Some((to, msg)) = net.wire.pop_front() {
            if net.down.contains(&to) || net.cut.contains(&(msg.from, to)) {
                continue;
            }
            let mut out = Vec::new();
            net.nodes
                .get_mut(&to)
                .unwrap()
                .replica
                .receive(net.now, msg, &mut out);
            net.ingest(to, out);
        }
        for &id in &[victim, survivor] {
            loop {
                let is_read = matches!(
                    net.nodes[&id].pending_disk.front(),
                    Some(DiskOp::Read { .. })
                );
                if is_read {
                    break;
                }
                if !net.flush_disk_one(id) {
                    break;
                }
            }
            let r = net.r(id);
            if r.role() == Role::Primary {
                next_p = Some(id);
                let info = r.members();
                if info.open_entry.is_none() && info.settling {
                    saw_loading_settling = true;
                }
            }
        }
        if saw_loading_settling {
            break;
        }
    }
    let np2 = next_p.expect("survivors must elect a primary inheriting the marked batch");
    assert_eq!(np2, victim);
    assert!(
        saw_loading_settling,
        "newly elected primary loading inherited open entry must report MembersInfo::settling == true while open_entry is None"
    );
    assert!(matches!(
        net.nodes[&np2].pending_disk.front(),
        Some(DiskOp::Read { .. })
    ));
    assert!(net.r(np2).members().settling);
    assert!(net.r(np2).members().open_entry.is_none());
    // Flush the `LoadOpenEntry` read: `settling` flips false and `open_entry` appears.
    while net.flush_disk_one(np2) {}
    let loaded = net.r(np2).members();
    assert!(
        !loaded.settling,
        "expected !settling after flush, got loaded={loaded:?}, crossing={}, loading={}, head={}, commit={}, epoch={}",
        net.r(np2).is_crossing(),
        net.r(np2).is_loading_open_entry(),
        net.r(np2).head(),
        net.r(np2).commit().0,
        net.r(np2).epoch()
    );
    assert!(loaded.open_entry.is_some());

    // Part C — `stay_primary` adoption: reconnect learner 10 and `cur_p` so
    // epoch 1 commits, then verify deterministic `stay_primary` adoption on a
    // 2-to-1 removal where the sole remaining primary stays primary across the
    // epoch boundary and reports `settling == true` and `durable_log_view == None`
    // while `SuperblockWithArea` is in flight.
    for n in [0u16, 1, 2] {
        net.cut.remove(&(n, 10));
        net.cut.remove(&(10, n));
    }
    net.down.remove(&cur_p);
    net.settle(60);
    let p_ep1 = net.primary().expect("epoch-1 primary");
    assert_eq!(net.r(p_ep1).epoch(), 1);
    let ep1_info = net.r(p_ep1).members();
    assert!(!ep1_info.settling);
    assert_eq!(ep1_info.durable_log_view, Some(net.r(p_ep1).view()));
    // Explicitly test deterministic `stay_primary` adoption on a 2-to-1 removal
    // where the sole remaining primary ALWAYS stays primary across the epoch.
    let solo_rec = GroupRecord {
        epoch: 0,
        q: 0,
        hash: 0,
        first_view: 0,
        members: members(&[(0, 0), (1, 0)]),
    };
    let mut solo_net = Net::from_record(&solo_rec);
    let sp = solo_net.primary().unwrap();
    let other = if sp == 0 { 1 } else { 0 };
    solo_net.submit(sp, b"s1");
    solo_net.settle(30);
    solo_net
        .change(
            sp,
            MemberChange::Remove {
                node: other,
                stint: 0,
            },
        )
        .unwrap();
    let mut saw_solo_stay = false;
    for _ in 0..80 {
        tick_only(&mut solo_net, 10);
        while let Some((to, msg)) = solo_net.wire.pop_front() {
            if solo_net.down.contains(&to) || solo_net.cut.contains(&(msg.from, to)) {
                continue;
            }
            let mut out = Vec::new();
            solo_net
                .nodes
                .get_mut(&to)
                .unwrap()
                .replica
                .receive(solo_net.now, msg, &mut out);
            solo_net.ingest(to, out);
        }
        for &id in &[0u16, 1] {
            loop {
                let is_adopt_sb = matches!(
                    solo_net.nodes[&id].pending_disk.front(),
                    Some(DiskOp::SuperblockWithArea(_, _))
                );
                if is_adopt_sb && id == sp && solo_net.r(id).role() == Role::Primary {
                    let info = solo_net.r(id).members();
                    assert!(info.settling);
                    assert!(info.durable_log_view.is_none());
                    assert!(info.pending.is_none());
                    assert!(info.open_entry.is_none());
                    saw_solo_stay = true;
                    break;
                }
                if !solo_net.flush_disk_one(id) {
                    break;
                }
            }
        }
        if saw_solo_stay {
            break;
        }
    }
    assert!(
        saw_solo_stay,
        "2-to-1 removal must exercise stay_primary adoption with settling == true and durable_log_view == None"
    );
    solo_net.settle(40);
    assert_eq!(solo_net.r(sp).epoch(), 1);
    assert!(!solo_net.r(sp).members().settling);
    assert_eq!(
        solo_net.r(sp).members().durable_log_view,
        Some(solo_net.r(sp).view())
    );
}
