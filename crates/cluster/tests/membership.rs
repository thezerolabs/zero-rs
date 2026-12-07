//! Directed tests for member-list indexing and quorum counting at even and
//! odd group sizes (positive quorum `n / 2 + 1` and negative `n / 2` stalls).

mod support;

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use support::{CLUSTER, MS, Store, VERSION};
use zero_rs_cluster::{
    AddressUse, AreaMark, Body, Boot, ChangeKind, Config, DiskDone, DiskOp, EntryBody, GroupArea,
    GroupRecord, MarkedHeader, Member, MemberAddress, MemberRole, Members, Message, Output,
    QueryMode, Replica, Role, StorePosition, check_replica_batch, compute_first_view,
    encode_group_entry_batch, header_hash, quorum, recovery_quorum,
};
use zr_core::{Lsn, Records, Refusal, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::encode_batch;

/// In-memory cluster harness keyed by arbitrary `u16` node numbers so tests
/// exercise non-contiguous node identifiers and even member counts.
struct Pool {
    now: u64,
    members: Members,
    nodes: BTreeMap<u16, PoolNode>,
    net: VecDeque<(u16, Bytes)>,
    blocked: BTreeMap<(u16, u16), bool>,
    seed: u64,
    tune: Box<dyn Fn(&mut Config)>,
}

#[derive(Default)]
struct PoolNode {
    replica: Option<Replica>,
    store: Store,
    reads: Vec<(u64, Result<Lsn, Refusal>)>,
    roles: Vec<(u64, Role)>,
}

impl Pool {
    fn new(node_ids: &[u16], seed: u64, tune: impl Fn(&mut Config) + 'static) -> Self {
        let list: Vec<Member> = node_ids.iter().copied().map(Member::formation).collect();
        let members = Members::from_vec(list).expect("valid member list");
        let formation = GroupRecord::formation(members.clone());
        let mut nodes = BTreeMap::new();
        for &id in node_ids {
            let mut node = PoolNode::default();
            node.store.superblock = Some(SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            });
            node.store.area = Some(
                GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    node: id,
                    stint: 0,
                    record: formation.clone(),
                }
                .to_arc(),
            );
            nodes.insert(id, node);
        }
        let mut pool = Self {
            now: 0,
            members,
            nodes,
            net: VecDeque::new(),
            blocked: BTreeMap::new(),
            seed,
            tune: Box::new(tune),
        };
        for &id in node_ids {
            pool.start(id);
        }
        pool
    }

    fn config(&self, id: u16) -> Config {
        let mut c = Config::new(CLUSTER, 0, id, 1, self.seed * 100 + u64::from(id));
        (self.tune)(&mut c);
        c
    }

    fn start(&mut self, id: u16) {
        let store = &mut self.nodes.get_mut(&id).expect("known node").store;
        let boot = store.boot();
        store.pending.clear();
        let mut out = Vec::new();
        let r = Replica::new(self.config(id), boot, self.now, &mut out).expect("replica starts");
        self.nodes.get_mut(&id).expect("known node").replica = Some(r);
        self.handle(id, out);
    }

    fn crash(&mut self, id: u16) {
        let node = self.nodes.get_mut(&id).expect("known node");
        node.replica = None;
        node.store.pending.clear();
    }

    fn cut(&mut self, a: u16, b: u16, cut: bool) {
        self.blocked.insert((a, b), cut);
        self.blocked.insert((b, a), cut);
    }

    fn partition(&mut self, group_a: &[u16], group_b: &[u16], cut: bool) {
        for &a in group_a {
            for &b in group_b {
                self.cut(a, b, cut);
            }
        }
    }

    fn replica(&self, id: u16) -> &Replica {
        self.nodes[&id].replica.as_ref().expect("replica is up")
    }

    fn with(&mut self, id: u16, f: impl FnOnce(&mut Replica, u64, &mut Vec<Output>)) {
        let now = self.now;
        let mut out = Vec::new();
        let Some(r) = self.nodes.get_mut(&id).and_then(|n| n.replica.as_mut()) else {
            return;
        };
        f(r, now, &mut out);
        self.handle(id, out);
    }

    fn handle(&mut self, id: u16, out: Vec<Output>) {
        for o in out {
            match o {
                Output::Send { to, message } => {
                    assert_ne!(to, id, "a replica never sends to itself");
                    let mut buf = Vec::new();
                    message.encode_at(VERSION, &mut buf).expect("encode");
                    self.net.push_back((to, Bytes::from(buf)));
                }
                Output::Disk(op) => self
                    .nodes
                    .get_mut(&id)
                    .expect("known node")
                    .store
                    .pending
                    .push_back(op),
                Output::Committed { .. }
                | Output::Installed { .. }
                | Output::Members { .. }
                | Output::Proposed { .. }
                | Output::HandOut { .. }
                | Output::Retired { .. } => {}
                Output::ReadReady { id: rid, lsn } => self
                    .nodes
                    .get_mut(&id)
                    .expect("known node")
                    .reads
                    .push((rid, Ok(lsn))),
                Output::ReadFailed { id: rid, refusal } => self
                    .nodes
                    .get_mut(&id)
                    .expect("known node")
                    .reads
                    .push((rid, Err(refusal))),
                Output::Role {
                    epoch: _,
                    view,
                    role,
                } => self
                    .nodes
                    .get_mut(&id)
                    .expect("known node")
                    .roles
                    .push((view, role)),
            }
        }
    }

    fn step(&mut self) {
        let msgs: Vec<(u16, Bytes)> = self.net.drain(..).collect();
        for (to, bytes) in msgs {
            let m = Message::decode_at(VERSION, &bytes).expect("decode");
            if self.blocked.get(&(m.from, to)).copied().unwrap_or(false) {
                continue;
            }
            self.with(to, |r, now, out| r.receive(now, m, out));
        }
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for id in ids {
            let count = self.nodes[&id].store.pending.len();
            for _ in 0..count {
                let done = {
                    let node = self.nodes.get_mut(&id).expect("known node");
                    if node.store.paused || node.replica.is_none() {
                        break;
                    }
                    let Some(op) = node.store.pending.pop_front() else {
                        break;
                    };
                    apply_store_op(&mut node.store, op)
                };
                self.with(id, |r, now, out| r.disk_done(now, done, out));
            }
        }
        self.now += MS;
        for id in self.nodes.keys().copied().collect::<Vec<_>>() {
            self.with(id, |r, now, out| r.tick(now, out));
        }
    }

    fn run_until(&mut self, limit: usize, done: impl Fn(&Pool) -> bool) -> bool {
        for _ in 0..limit {
            if done(self) {
                return true;
            }
            self.step();
        }
        done(self)
    }

    fn run(&mut self, steps: usize) {
        for _ in 0..steps {
            self.step();
        }
    }

    fn primary(&self) -> Option<u16> {
        self.nodes
            .iter()
            .filter_map(|(&id, n)| n.replica.as_ref().map(|r| (id, r)))
            .filter(|(_, r)| r.role() == Role::Primary)
            .max_by_key(|(_, r)| r.view())
            .map(|(id, _)| id)
    }

    fn settled_among(&self, subset: &[u16]) -> bool {
        let Some(p) = subset.iter().copied().find(|&id| {
            self.nodes[&id]
                .replica
                .as_ref()
                .is_some_and(|r| r.role() == Role::Primary)
        }) else {
            return false;
        };
        let pr = self.replica(p);
        let head = pr.head();
        subset.iter().all(|&id| {
            self.nodes[&id].replica.as_ref().is_some_and(|r| {
                r.settled()
                    && r.view() == pr.view()
                    && r.head() == head
                    && r.hash_at(head) == pr.hash_at(head)
                    && r.commit() == head
                    && r.faulty() == 0
            })
        })
    }

    fn submit(&mut self, id: u16, payload: &[u8]) -> Result<Lsn, Refusal> {
        let mut records = Records::new();
        records.push(payload);
        let mut res = None;
        self.with(id, |r, _, out| res = Some(r.submit(&records, out)));
        res.expect("replica up")
    }

    fn read(&mut self, id: u16, rid: u64) -> Result<(), Refusal> {
        let mut res = None;
        self.with(id, |r, now, out| res = Some(r.read(now, rid, out)));
        res.expect("replica up")
    }
}

fn apply_store_op(store: &mut Store, op: DiskOp) -> DiskDone {
    match op {
        DiskOp::Append { first, frame } | DiskOp::Replace { first, frame } => {
            store.batches.insert(first, frame);
            DiskDone::Done
        }
        DiskOp::Truncate { after } => {
            store.batches.split_off(&(after + 1));
            DiskDone::Done
        }
        DiskOp::Remove { first, last } => {
            store.batches.retain(|at, _| !(first..=last).contains(at));
            DiskDone::Done
        }
        DiskOp::Read { first } => DiskDone::Read(store.batches.get(&first).cloned()),
        DiskOp::Superblock(state) => {
            store.superblock = Some(state);
            DiskDone::Done
        }
        DiskOp::SuperblockWithArea(state, area) => {
            store.superblock = Some(state);
            store.area = Some(area);
            DiskDone::Done
        }
        DiskOp::Release { upto } => {
            store.batches = store.batches.split_off(&(upto + 1));
            DiskDone::Done
        }
        DiskOp::Overwrite { first, frame } => {
            store.batches.insert(first, frame);
            DiskDone::Done
        }
        DiskOp::SnapRead { .. } => DiskDone::Chunk {
            total: 0,
            bytes: Bytes::new(),
        },
        DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => DiskDone::Done,
    }
}

fn quick(c: &mut Config) {
    c.heartbeat = 10 * MS;
    c.election_timeout = 80 * MS;
    c.request_timeout = 20 * MS;
    c.scrub_interval = 0;
}

fn quick_lease(c: &mut Config) {
    quick(c);
    c.query_mode = QueryMode::Lease;
    c.lease_duration = 50 * MS;
    c.max_clock_drift = 5 * MS;
}

/// Test 10 (n = 2): every quorum site decides with both members reachable and
/// decides nothing with only 1 of 2 (`n / 2`) reachable, using non-contiguous
/// node IDs `[100, 200]`.
#[test]
fn two_member_group_needs_both_for_quorum_and_stalls_with_one() {
    assert_eq!(quorum(2), 2);
    assert_eq!(recovery_quorum(2), 1);

    let ids = [100, 200];
    let mut g = Pool::new(&ids, 10, quick);
    assert!(g.run_until(2_000, |g| g.settled_among(&ids)));
    let p = g.primary().expect("primary elected with both up");
    let b = if p == 100 { 200 } else { 100 };

    // Positive: commit and read round succeed with 2 of 2.
    let lsn1 = g.submit(p, b"first").expect("submit");
    assert!(g.run_until(500, |g| g.replica(p).commit() >= lsn1));
    g.read(p, 1).expect("read");
    assert!(g.run_until(500, |g| {
        g.nodes[&p]
            .reads
            .iter()
            .any(|(id, r)| *id == 1 && *r == Ok(lsn1))
    }));
    assert!(g.replica(p).confirmed().is_some());

    // Negative (n / 2 = 1 reachable): cut the pair apart.
    g.cut(p, b, true);
    let view_before = g.replica(p).view();
    let lsn2 = g.submit(p, b"blocked").expect("submit before desertion");
    g.read(p, 2).expect("read queued");
    // Wait less than 2 * election_timeout first: neither commit nor read resolves.
    g.run(100);
    assert_eq!(g.replica(p).commit(), lsn1, "1 of 2 must not commit");
    assert!(
        !g.nodes[&p]
            .reads
            .iter()
            .any(|(id, r)| *id == 2 && r.is_ok()),
        "1 of 2 must not answer a read round"
    );
    // Backup alone must not win pre-vote or raise its view.
    assert_eq!(
        g.replica(b).view(),
        view_before,
        "1 of 2 must not win pre-vote"
    );
    // After 2 * election_timeout, primary becomes deserted and steps down.
    assert!(
        g.run_until(500, |g| g.replica(p).role() == Role::ViewChange),
        "primary with 1 of 2 reachable must step down as deserted"
    );
    assert!(g.replica(p).counters().step_downs >= 1);
    let vc_view = g.replica(p).view();
    g.run(300);
    assert_eq!(
        g.replica(p).role(),
        Role::ViewChange,
        "1 of 2 must not form a new view"
    );
    assert_eq!(
        g.replica(p).view(),
        vc_view,
        "1 of 2 cannot win another pre-vote"
    );

    // Reconnect: 2 of 2 elects a primary and commits both batches.
    g.cut(p, b, false);
    assert!(g.run_until(2_000, |g| g.settled_among(&ids)));
    let p2 = g.primary().expect("primary after heal");
    assert!(g.replica(p2).commit() >= lsn2);

    // Recovery count at n = 2: 1 other answer (from normal primary) finishes recovery.
    let b2 = if p2 == 100 { 200 } else { 100 };
    g.crash(b2);
    g.nodes.get_mut(&b2).expect("b2").store.superblock = Some(SuperblockState {
        cluster_id: CLUSTER,
        recovering: true,
        ..SuperblockState::default()
    });
    g.start(b2);
    assert_eq!(g.replica(b2).role(), Role::Recovering);
    assert!(g.run_until(2_000, |g| g.settled_among(&ids)));
}

/// Test 10 (n = 2, lease mode): lease needs the backup's promise; 1 of 2 never
/// acquires a lease.
#[test]
fn two_member_lease_requires_backup_promise_and_expires_when_isolated() {
    let ids = [301, 402];
    let mut g = Pool::new(&ids, 11, quick_lease);
    assert!(g.run_until(2_000, |g| g.settled_among(&ids)));
    let p = g.primary().expect("primary");
    let b = if p == 301 { 402 } else { 301 };
    let lsn = g.submit(p, b"lease-ok").expect("submit");
    assert!(g.run_until(500, |g| g.replica(p).commit() >= lsn));
    g.run(40);
    let before = g.replica(p).counters().leased_reads;
    g.read(p, 1).expect("leased read");
    assert!(
        g.replica(p).counters().leased_reads > before,
        "2 of 2 answers under lease"
    );

    // Isolate: once lease runs out, no leased read passes with 1 of 2.
    g.cut(p, b, true);
    g.run(70);
    let before_cut = g.replica(p).counters().leased_reads;
    g.read(p, 2).expect("read after lease lapse");
    g.run(50);
    assert_eq!(g.replica(p).counters().leased_reads, before_cut);
    assert!(
        !g.nodes[&p]
            .reads
            .iter()
            .any(|(id, r)| *id == 2 && r.is_ok())
    );
}

/// Test 10 (n = 4): quorum is 3 (`n / 2 + 1`), recovery needs 2 others
/// (`n - q + 1`, so succeeds with 1 of the 3 others down!), and with exactly 2
/// of 4 (`n / 2`) reachable nothing is decided. Uses non-contiguous node IDs
/// `[10, 20, 30, 40]` so any indexing or bit-shift by node number would fail.
#[test]
fn four_member_group_decides_on_three_and_stalls_on_two() {
    assert_eq!(quorum(4), 3);
    assert_eq!(recovery_quorum(4), 2);

    let ids = [10, 20, 30, 40];
    let mut g = Pool::new(&ids, 12, quick);
    assert!(g.run_until(3_000, |g| g.settled_among(&ids)));
    let p = g.primary().expect("primary");
    let others: Vec<u16> = ids.iter().copied().filter(|&id| id != p).collect();

    // Positive with 3 of 4 (1 crashed): commit, read round, view change succeed.
    let down = others[2];
    let three = [p, others[0], others[1]];
    g.crash(down);
    let lsn1 = g.submit(p, b"three-of-four").expect("submit");
    assert!(g.run_until(1_000, |g| g.settled_among(&three)));
    assert!(g.replica(p).commit() >= lsn1);
    g.read(p, 1).expect("read with 3 of 4");
    assert!(g.run_until(500, |g| {
        g.nodes[&p]
            .reads
            .iter()
            .any(|(id, r)| *id == 1 && *r == Ok(lsn1))
    }));

    // Negative: split the 4 nodes into two halves of 2 (`n / 2 = 2`).
    g.start(down);
    assert!(g.run_until(3_000, |g| g.settled_among(&ids)));
    let p = g.primary().expect("primary");
    let others: Vec<u16> = ids.iter().copied().filter(|&id| id != p).collect();
    let left = [p, others[0]];
    let right = [others[1], others[2]];
    let view_before = g.replica(p).view();
    let commit_before = g.replica(p).commit();
    g.partition(&left, &right, true);

    let lsn_blocked = g.submit(p, b"two-of-four").expect("submit");
    g.read(p, 2).expect("read queued");
    g.run(100);
    assert_eq!(
        g.replica(p).commit(),
        commit_before,
        "2 of 4 must NEVER commit (lsn {lsn_blocked:?})"
    );
    assert!(
        !g.nodes[&p]
            .reads
            .iter()
            .any(|(id, r)| *id == 2 && r.is_ok()),
        "2 of 4 must NEVER answer a read round"
    );
    // Right half (2 of 4) must not win pre-vote or elect a primary.
    assert!(
        right
            .iter()
            .all(|&id| g.replica(id).view() == view_before && g.replica(id).role() == Role::Backup),
        "right half of 2 of 4 must not win pre-vote"
    );
    // Primary on left half (2 of 4) becomes deserted and steps down.
    assert!(
        g.run_until(600, |g| g.replica(p).role() == Role::ViewChange),
        "primary with only 1 backup of 4 must step down"
    );
    let left_vc_view = g.replica(p).view();
    g.run(400);
    assert_eq!(
        g.replica(p).role(),
        Role::ViewChange,
        "2 of 4 must not form a view from StartViewChange/DoViewChange"
    );
    assert_eq!(
        g.replica(p).view(),
        left_vc_view,
        "2 of 4 must not win pre-vote while in view change"
    );
    assert!(
        right
            .iter()
            .all(|&id| g.replica(id).role() != Role::Primary),
        "right half of 2 of 4 must never elect a primary"
    );

    // Direct StartViewChange / DoViewChange negative check with only 1 other (2 of 4 total).
    let target_view = left_vc_view + 1;
    let target_primary = g.members.primary_of(target_view);
    let other_in_half = if left.contains(&target_primary) {
        if left[0] == target_primary {
            left[1]
        } else {
            left[0]
        }
    } else if right[0] == target_primary {
        right[1]
    } else {
        right[0]
    };
    let svc = Message::new(
        CLUSTER,
        0,
        other_in_half,
        target_view,
        Body::StartViewChange,
    );
    g.with(target_primary, |r, now, out| r.receive(now, svc, out));
    let dvc = Message::new(
        CLUSTER,
        0,
        other_in_half,
        target_view,
        Body::DoViewChange {
            log_view: view_before,
            commit: commit_before.0,
            head: commit_before.0,
            head_hash: g.replica(other_in_half).hash_at(commit_before).unwrap_or(0),
            whole: true,
            flags: 0,
            q_rec: 0,
            incarnation: 0,
            incarnation_at: 0,
        },
    );
    g.with(target_primary, |r, now, out| r.receive(now, dvc, out));
    g.run(200);
    assert_ne!(
        g.replica(target_primary).role(),
        Role::Primary,
        "2 of 4 SVC/DVC must never start a view"
    );

    // Heal partition: 4 of 4 settles.
    g.partition(&left, &right, false);
    assert!(g.run_until(3_000, |g| g.settled_among(&ids)));

    // Recovery negative (1 of 3 others reachable < recovery_quorum(4) = 2) and
    // positive (2 of 3 others reachable, 1 down == recovery_quorum(4) = 2).
    let p = g.primary().expect("primary");
    let others: Vec<u16> = ids.iter().copied().filter(|&id| id != p).collect();
    let rec = others[0];
    let helper = others[1];
    let absent = others[2];
    g.crash(rec);
    g.nodes.get_mut(&rec).expect("rec").store.superblock = Some(SuperblockState {
        cluster_id: CLUSTER,
        recovering: true,
        ..SuperblockState::default()
    });
    g.crash(absent);
    // Cut helper too so only primary (1 other) answers rec; stay under 2 * election_timeout
    // (160ms) so the primary remains in normal status while answering recovery retries.
    g.cut(rec, helper, true);
    g.start(rec);
    g.run(60);
    assert_eq!(g.replica(p).role(), Role::Primary);
    assert_eq!(
        g.replica(rec).role(),
        Role::Recovering,
        "1 other answer at n = 4 must NOT finish recovery (needs 2)"
    );
    // Reconnect helper (now primary + helper = 2 others, absent still down!).
    g.cut(rec, helper, false);
    assert!(
        g.run_until(2_000, |g| g.settled_among(&[p, helper, rec])),
        "2 other answers (primary + 1 backup) at n = 4 must finish recovery even with 1 down"
    );
    assert_eq!(g.replica(rec).member_list().len(), 4);
}

/// Test 10 (n = 4, lease mode): lease needs 2 backup promises (3 of 4 total);
/// 1 backup promise (2 of 4 total) must not grant a lease.
#[test]
fn four_member_lease_needs_two_backups_and_refuses_one() {
    let ids = [11, 22, 33, 44];
    let mut g = Pool::new(&ids, 13, quick_lease);
    assert!(g.run_until(3_000, |g| g.settled_among(&ids)));
    let p = g.primary().expect("primary");
    let others: Vec<u16> = ids.iter().copied().filter(|&id| id != p).collect();
    let lsn = g.submit(p, b"ok").expect("submit");
    assert!(g.run_until(500, |g| g.replica(p).commit() >= lsn));

    // Crash 1 backup: 2 backups remain (3 of 4) -> leased read succeeds.
    g.crash(others[2]);
    g.run(40);
    let before = g.replica(p).counters().leased_reads;
    g.read(p, 1).expect("leased read with 3 of 4");
    assert!(g.replica(p).counters().leased_reads > before);

    // Crash a second backup: only 1 backup remains (2 of 4) -> wait for old lease to expire.
    g.crash(others[1]);
    g.run(70);
    let before_two = g.replica(p).counters().leased_reads;
    g.read(p, 2).expect("read with 2 of 4");
    g.run(40);
    assert_eq!(
        g.replica(p).counters().leased_reads,
        before_two,
        "2 of 4 must not hold a lease"
    );
    assert!(
        !g.nodes[&p]
            .reads
            .iter()
            .any(|(id, r)| *id == 2 && r.is_ok())
    );
}

fn member_with_stint(node: u16, stint: u64) -> Member {
    Member {
        node,
        stint,
        addresses: Vec::new(),
    }
}

fn record_epoch(
    epoch: u32,
    q: u64,
    hash: u64,
    first_view: u64,
    pairs: &[(u16, u64)],
) -> GroupRecord {
    let members = Members::from_vec(
        pairs
            .iter()
            .map(|&(node, stint)| member_with_stint(node, stint))
            .collect(),
    )
    .expect("valid member list");
    GroupRecord {
        epoch,
        q,
        hash,
        first_view,
        members,
    }
}

fn sent_messages(out: &[Output]) -> Vec<(u16, &Message)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Send { to, message } => Some((*to, message)),
            _ => None,
        })
        .collect()
}

/// Test 12: stale pre-vote gets a membership notice (rate-limited) instead of a
/// pre-vote answer; a learner never asks or answers pre-votes; wrong-stint
/// votes, acknowledgements, and recovery answers are refused and counted.
#[test]
fn stale_pre_vote_receives_notice_learner_never_pre_votes_and_wrong_stint_votes_are_dropped() {
    let rec2 = record_epoch(2, 10, 0xaaaa, 3, &[(10, 1), (20, 5), (30, 9)]);
    let mut cfg = Config::new(CLUSTER, 0, 20, 3, 101);
    quick(&mut cfg);
    let hb = cfg.heartbeat;
    let election = cfg.election_timeout;
    let boot = Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 3,
            voted_view: 3,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: 20,
                stint: 5,
                record: rec2.clone(),
            }
            .to_arc(),
        ),
        batches: Vec::new(),
        repairs: true,
    };
    let mut out = Vec::new();
    let mut r = Replica::new(cfg.clone(), boot, 0, &mut out).expect("member starts");

    // Stale PreVote from epoch 1 gets a Body::Epoch notice (never PreVoteAnswer).
    out.clear();
    let stale_pv = Message::in_epoch(CLUSTER, 0, 10, 1, 1, 3, Body::PreVote { nonce: 77 });
    r.receive(10 * MS, stale_pv.clone(), &mut out);
    let sent = sent_messages(&out);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, 10);
    assert_eq!(sent[0].1.epoch, 2);
    assert_eq!(sent[0].1.stint, 5);
    assert_eq!(
        sent[0].1.body,
        Body::Epoch {
            record: rec2.to_bytes()
        }
    );

    // Rate-limited within one heartbeat, sent again once heartbeat elapses.
    out.clear();
    r.receive(10 * MS + hb - 1, stale_pv.clone(), &mut out);
    assert!(
        sent_messages(&out).is_empty(),
        "notice must be rate-limited"
    );
    r.receive(10 * MS + hb, stale_pv, &mut out);
    assert!(
        matches!(
            sent_messages(&out).as_slice(),
            [(
                10,
                Message {
                    body: Body::Epoch { .. },
                    ..
                }
            )]
        ),
        "notice sent again after heartbeat"
    );

    // Trigger a PreVote round on node 20, then send wrong-stint answers and votes.
    out.clear();
    let t_ask = 10 * MS + 3 * election;
    r.tick(t_ask, &mut out);
    let nonce = sent_messages(&out)
        .iter()
        .find_map(|(_, m)| match m.body {
            Body::PreVote { nonce } => Some(nonce),
            _ => None,
        })
        .expect("member asks pre-vote");
    let view_before = r.view();
    let mismatch_before = r.counters().stint_mismatches;
    let bad_frames = [
        Message::in_epoch(
            CLUSTER,
            0,
            10,
            2,
            0,
            view_before,
            Body::PreVoteAnswer { nonce, yes: true },
        ),
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            2,
            8,
            view_before,
            Body::PreVoteAnswer { nonce, yes: true },
        ),
        Message::in_epoch(CLUSTER, 0, 10, 2, 0, view_before + 1, Body::StartViewChange),
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            2,
            8,
            view_before + 1,
            Body::DoViewChange {
                log_view: view_before,
                commit: 0,
                head: 0,
                head_hash: 0,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
        Message::in_epoch(
            CLUSTER,
            0,
            10,
            2,
            0,
            view_before,
            Body::PrepareOk {
                head: 1,
                hash: 1,
                round: 1,
                lease: 0,
                memory: 1,
                memory_hash: 1,
                low_water: 0,
                store: StorePosition::NONE,
            },
        ),
    ];
    for frame in bad_frames {
        out.clear();
        r.receive(t_ask + MS, frame, &mut out);
        assert!(sent_messages(&out).is_empty());
    }
    assert_eq!(
        r.view(),
        view_before,
        "wrong-stint votes must not raise view"
    );
    assert_eq!(r.counters().stint_mismatches, mismatch_before + 5);

    // Recovering replica ignores wrong-stint RecoveryResponse and normal=false.
    let mut rec_out = Vec::new();
    let mut rec = Replica::new(
        cfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: Some(
                GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    node: 20,
                    stint: 5,
                    record: rec2.clone(),
                }
                .to_arc(),
            ),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut rec_out,
    )
    .expect("recovering starts");
    let rnonce = sent_messages(&rec_out)
        .iter()
        .find_map(|(_, m)| match m.body {
            Body::Recovery { nonce } => Some(nonce),
            _ => None,
        })
        .expect("recovery sent");
    rec_out.clear();
    rec.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            10,
            2,
            99,
            3,
            Body::RecoveryResponse {
                nonce: rnonce,
                commit: 0,
                head: 0,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 3,
                head_hash: 0,
            },
        ),
        &mut rec_out,
    );
    assert_eq!(rec.counters().stint_mismatches, 1);
    rec.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            10,
            2,
            1,
            3,
            Body::RecoveryResponse {
                nonce: rnonce,
                commit: 0,
                head: 0,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: 3,
                head_hash: 0,
            },
        ),
        &mut rec_out,
    );
    rec.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            2,
            9,
            3,
            Body::RecoveryResponse {
                nonce: rnonce,
                commit: 0,
                head: 0,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 3,
                head_hash: 0,
            },
        ),
        &mut rec_out,
    );
    assert_eq!(rec.role(), Role::Recovering);

    // Learner (node 40, stint 0) never asks or answers PreVote, SVC, DVC, or PrepareOk.
    let mut lcfg = Config::new(CLUSTER, 0, 40, 3, 202);
    quick(&mut lcfg);
    let mut lout = Vec::new();
    let mut learner = Replica::new(
        lcfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 3,
                voted_view: 3,
                ..SuperblockState::default()
            }),
            area: Some(
                GroupArea {
                    role: MemberRole::Learner,
                    mark: AreaMark::None,
                    node: 40,
                    stint: 0,
                    record: rec2,
                }
                .to_arc(),
            ),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut lout,
    )
    .expect("learner starts");
    lout.clear();
    learner.receive(
        3 * election,
        Message::in_epoch(CLUSTER, 0, 10, 2, 1, 3, Body::PreVote { nonce: 55 }),
        &mut lout,
    );
    assert!(
        !sent_messages(&lout)
            .iter()
            .any(|(_, m)| matches!(m.body, Body::PreVoteAnswer { .. })),
        "learner must never answer PreVote"
    );
    lout.clear();
    for step in 1..=20u64 {
        learner.tick(step * election, &mut lout);
    }
    assert!(
        !sent_messages(&lout).iter().any(|(_, m)| matches!(
            m.body,
            Body::PreVote { .. }
                | Body::PreVoteAnswer { .. }
                | Body::StartViewChange
                | Body::DoViewChange { .. }
                | Body::PrepareOk { .. }
        )),
        "learner must never send voting or pre-vote frames"
    );
}

/// Test 16 (wire half): every message kind from a lower or higher epoch respects
/// the epoch fence, rate limits, wrong-stint checks, and non-member read caps
/// without mutating view-change timers or slots.
#[test]
fn epoch_fence_handles_every_lower_and_higher_epoch_frame_and_non_member_snap() {
    let rec2 = record_epoch(2, 10, 0xbbbb, 3, &[(10, 1), (20, 5), (30, 9)]);
    let rec3 = record_epoch(3, 15, 0xcccc, 4, &[(10, 1), (20, 5), (30, 9)]);
    let mut cfg = Config::new(CLUSTER, 0, 20, 3, 303);
    quick(&mut cfg);
    let hb = cfg.heartbeat;
    let election = cfg.election_timeout;
    let mut out = Vec::new();
    let mut r = Replica::new(
        cfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 3,
                voted_view: 3,
                ..SuperblockState::default()
            }),
            area: Some(
                GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    node: 20,
                    stint: 5,
                    record: rec2.clone(),
                }
                .to_arc(),
            ),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut out,
    )
    .expect("starts");

    let all_non_ro = || -> Vec<Body> {
        vec![
            Body::Prepare {
                commit: 0,
                commit_mem: 0,
                want: 0,
                frame: Bytes::new(),
            },
            Body::PrepareOk {
                head: 0,
                hash: 0,
                round: 1,
                lease: 0,
                memory: 0,
                memory_hash: 0,
                low_water: 0,
                store: StorePosition::NONE,
            },
            Body::Commit {
                commit: 0,
                commit_mem: 0,
                head: 0,
                round: 1,
            },
            Body::StartViewChange,
            Body::DoViewChange {
                log_view: 3,
                commit: 0,
                head: 0,
                head_hash: 0,
                whole: true,
                flags: 0,
                q_rec: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::StartView {
                commit: 0,
                head: 0,
                incarnation: 0,
                incarnation_at: 0,
            },
            Body::Headers {
                normal: true,
                log_view: 3,
                head: 0,
                head_hash: 0,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: Vec::new(),
            },
            Body::Repair {
                first: 1,
                hash: 1,
                base: 0,
                frame: None,
            },
            Body::Recovery { nonce: 1 },
            Body::RecoveryResponse {
                nonce: 1,
                commit: 0,
                head: 0,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 3,
                head_hash: 0,
            },
            Body::InstallSnap {
                snap_lsn: 1,
                total_len: 0,
                base: 0,
                base_hash: 0,
                offset: 0,
                crc: 0,
                chunk: Bytes::new(),
            },
            Body::PreVote { nonce: 2 },
            Body::PreVoteAnswer {
                nonce: 2,
                yes: true,
            },
            Body::Epoch {
                record: rec2.to_bytes(),
            },
        ]
    };

    // Lower epoch (1) non-read-only frames: all dropped, each after hb gets only a notice.
    let mut now = hb;
    for body in all_non_ro() {
        out.clear();
        r.receive(
            now,
            Message::in_epoch(CLUSTER, 0, 10, 1, 1, 99, body),
            &mut out,
        );
        let sent = sent_messages(&out);
        assert_eq!(sent.len(), 1);
        assert!(matches!(sent[0].1.body, Body::Epoch { .. }));
        assert_eq!(r.view(), 3);
        assert_eq!(r.role(), Role::ViewChange);
        now += hb;
    }

    // Lower epoch read-only requests from matching stint get notice + read-only reply.
    for body in [
        Body::HeadersRequest { after: 0 },
        Body::RepairRequest { first: 1, hash: 9 },
        Body::SnapRequest {
            snap_lsn: 0,
            offset: 0,
        },
    ] {
        out.clear();
        r.receive(
            now,
            Message::in_epoch(CLUSTER, 0, 10, 1, 1, 3, body),
            &mut out,
        );
        let sent = sent_messages(&out);
        assert_eq!(sent.len(), 2, "expected notice + read-only reply");
        assert!(matches!(sent[0].1.body, Body::Epoch { .. }));
        assert_eq!(sent[1].1.epoch, 2);
        now += hb;
    }

    // Lower epoch read-only request from member node with WRONG stint gets ONLY notice.
    let sm_before = r.counters().stint_mismatches;
    out.clear();
    r.receive(
        now,
        Message::in_epoch(CLUSTER, 0, 10, 1, 999, 3, Body::HeadersRequest { after: 0 }),
        &mut out,
    );
    let sent = sent_messages(&out);
    assert_eq!(sent.len(), 1);
    assert!(matches!(sent[0].1.body, Body::Epoch { .. }));
    assert_eq!(r.counters().stint_mismatches, sm_before + 1);
    now += hb;

    // Higher epoch (3) non-Epoch non-read-only frames: dropped + rate-limited probe.
    for body in all_non_ro() {
        if matches!(body, Body::Epoch { .. }) {
            continue;
        }
        out.clear();
        r.receive(
            now,
            Message::in_epoch(CLUSTER, 0, 30, 3, 9, 4, body),
            &mut out,
        );
        let sent = sent_messages(&out);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].1.epoch, 2);
        assert!(matches!(sent[0].1.body, Body::HeadersRequest { after: 0 }));
        assert_eq!(r.view(), 3);
        now += hb;
    }

    // Higher epoch Body::Epoch with mismatched header epoch increments bad_notices.
    let bad_before = r.counters().bad_notices;
    out.clear();
    r.receive(
        now,
        Message::in_epoch(
            CLUSTER,
            0,
            30,
            4,
            9,
            4,
            Body::Epoch {
                record: rec3.to_bytes(),
            },
        ),
        &mut out,
    );
    assert_eq!(r.counters().bad_notices, bad_before + 1);

    // Non-member and cross-epoch SnapRequest in ViewChange: capped at 1 in-flight
    // DiskOp::SnapRead (even with snapshot_window = 4) and never resets the deadline.
    let mut scfg = Config::new(CLUSTER, 0, 20, 3, 404);
    quick(&mut scfg);
    scfg.snapshot_window = 4;
    let mut sout = Vec::new();
    let mut sr = Replica::new(
        scfg,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 3,
                voted_view: 3,
                base: Lsn(5),
                base_chain_hash: 0x55,
                commit_lsn: Lsn(5),
                commit_chain_hash: 0x55,
                ..SuperblockState::default()
            }),
            area: Some(
                GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    node: 20,
                    stint: 5,
                    record: rec2,
                }
                .to_arc(),
            ),
            batches: Vec::new(),
            repairs: true,
        },
        0,
        &mut sout,
    )
    .expect("starts");
    sr.note_time(Lsn(5), Timestamp(1), &[]);
    sr.snapshot_saved(Lsn(5));

    sout.clear();
    sr.receive(
        election,
        Message::in_epoch(
            CLUSTER,
            0,
            77,
            2,
            0,
            3,
            Body::SnapRequest {
                snap_lsn: 5,
                offset: 0,
            },
        ),
        &mut sout,
    );
    let snap_reads = sout
        .iter()
        .filter(|o| matches!(o, Output::Disk(DiskOp::SnapRead { .. })))
        .count();
    assert_eq!(
        snap_reads, 1,
        "non-member gets exactly 1 in-flight snap read"
    );

    // Second concurrent SnapRequest from same non-member before disk_done queues 0 reads.
    sout.clear();
    sr.receive(
        election + MS,
        Message::in_epoch(
            CLUSTER,
            0,
            77,
            2,
            0,
            3,
            Body::SnapRequest {
                snap_lsn: 5,
                offset: 4096,
            },
        ),
        &mut sout,
    );
    assert_eq!(
        sout.iter()
            .filter(|o| matches!(o, Output::Disk(DiskOp::SnapRead { .. })))
            .count(),
        0
    );

    // Lower-epoch SnapRequest even from primary_of(3) (node 10) must NOT delay deadline.
    sout.clear();
    sr.receive(
        2 * election - MS,
        Message::in_epoch(
            CLUSTER,
            0,
            10,
            1,
            1,
            3,
            Body::SnapRequest {
                snap_lsn: 5,
                offset: 0,
            },
        ),
        &mut sout,
    );
    sout.clear();
    sr.tick(2 * election, &mut sout);
    assert!(
        sent_messages(&sout)
            .iter()
            .any(|(_, m)| matches!(m.body, Body::PreVote { .. })),
        "non-member or cross-epoch SnapRequest must not delay view-change deadline"
    );
    assert_eq!(sr.counters().unnoted_base, 0);
}

fn addressed_member(node: u16, stint: u64) -> Member {
    Member {
        node,
        stint,
        addresses: vec![
            MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 7000 + node))
                .expect("valid peer address"),
        ],
    }
}

fn addressed_members(pairs: &[(u16, u64)]) -> Members {
    Members::from_vec(
        pairs
            .iter()
            .map(|&(node, stint)| addressed_member(node, stint))
            .collect(),
    )
    .expect("valid member list")
}

fn ord_batch(first: u64, view: u64, parent: u64, payload: &[u8]) -> (Bytes, u64) {
    let mut records = Records::new();
    records.push(payload);
    let mut buf = Vec::new();
    let hash = encode_batch(&mut buf, Lsn(first), view, parent, &records);
    (Bytes::from(buf), hash)
}

fn make_add_entry(
    m0: &Members,
    added: (u16, u64),
    writer: u16,
    first: u64,
    view: u64,
    parent: u64,
    epoch: u32,
) -> (EntryBody, GroupRecord, Bytes, u64) {
    let mut list = m0.as_slice().to_vec();
    list.push(addressed_member(added.0, added.1));
    let m1 = Members::from_vec(list).expect("valid next list");
    let fv = compute_first_view(m0, &m1, writer, view).expect("valid first view");
    let body = EntryBody {
        kind: ChangeKind::Add,
        epoch,
        first_view: fv,
        members: m1,
    };
    let mut buf = Vec::new();
    let hash = encode_group_entry_batch(&mut buf, first, view, parent, Timestamp(100), &body)
        .expect("encode marked batch");
    let rec = body.clone().into_record(first, hash);
    (body, rec, Bytes::from(buf), hash)
}

fn pool_with_record(
    rec: &GroupRecord,
    learners: &[(u16, u64)],
    sb: SuperblockState,
    seed: u64,
    seed_batches: impl Fn(u16, &mut BTreeMap<u64, Bytes>),
) -> Pool {
    let mut nodes = BTreeMap::new();
    for m in rec.members.iter() {
        let mut node = PoolNode::default();
        node.store.superblock = Some(sb);
        node.store.area = Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: m.node,
                stint: m.stint,
                record: rec.clone(),
            }
            .to_arc(),
        );
        seed_batches(m.node, &mut node.store.batches);
        nodes.insert(m.node, node);
    }
    for &(id, stint) in learners {
        let mut node = PoolNode::default();
        node.store.superblock = Some(sb);
        node.store.area = Some(
            GroupArea {
                role: MemberRole::Learner,
                mark: AreaMark::None,
                node: id,
                stint,
                record: rec.clone(),
            }
            .to_arc(),
        );
        seed_batches(id, &mut node.store.batches);
        nodes.insert(id, node);
    }
    let ids: Vec<u16> = nodes.keys().copied().collect();
    let mut pool = Pool {
        now: 0,
        members: rec.members.clone(),
        nodes,
        net: VecDeque::new(),
        blocked: BTreeMap::new(),
        seed,
        tune: Box::new(quick),
    };
    for id in ids {
        pool.start(id);
    }
    pool
}

/// Test 5: view change inherits a marked entry held by a majority, blocking
/// writes, reads, and commit until adoption; a minority member and a learner
/// holding an uncommitted marked entry replace it when the majority commits an
/// ordinary batch at the same position.
#[test]
fn view_change_inherits_majority_marked_entry_and_replaces_minority_and_learner() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let (_body, rec1, e_frame, hq) = make_add_entry(&m0, (40, 1), 20, 2, 1, h1, 1);
    let sb = SuperblockState {
        cluster_id: CLUSTER,
        view: 1,
        voted_view: 1,
        commit_lsn: Lsn(1),
        commit_chain_hash: h1,
        ..SuperblockState::default()
    };

    // Part A: majority [10, 20] holds E at q = 2; isolate node 30 first so old
    // majority (2 of 3) holds E while new majority (3 of 4) does not yet,
    // keeping E unadopted across the R9/R2/R7 checks.
    let mut ga = pool_with_record(&rec0, &[], sb, 50, |id, map| {
        map.insert(1, b1.clone());
        if id == 10 || id == 20 {
            map.insert(2, e_frame.clone());
        }
    });
    ga.partition(&[30], &[10, 20], true);
    assert!(
        ga.run_until(3_000, |g| {
            g.primary().is_some_and(|p| g.replica(p).view() >= 2)
                && [10, 20].iter().all(|&id| {
                    let r = g.replica(id);
                    r.head() == Lsn(2) && r.hash_at(Lsn(2)) == Some(hq)
                })
        }),
        "new primary and backup must inherit marked entry E intact"
    );
    let p = ga.primary().expect("primary elected");
    ga.run(80);
    assert_eq!(
        ga.replica(p).commit(),
        Lsn(1),
        "commit must stop strictly below unadopted marked entry q = 2"
    );
    assert!(
        ga.submit(p, b"blocked").is_err(),
        "primary must refuse new writes while marked entry is unadopted"
    );
    assert!(
        ga.read(p, 1).is_err(),
        "primary must refuse client reads while marked entry is unadopted"
    );

    // Reconnect node 30 and deliver epoch-1 notice: all three hold E and adopt
    // epoch 1 at first_view with commit == 2.
    ga.partition(&[30], &[10, 20], false);
    let notice = rec1.to_bytes();
    ga.with(p, |r, now, out| {
        r.receive(
            now,
            Message::in_epoch(
                CLUSTER,
                0,
                40,
                1,
                1,
                rec1.first_view,
                Body::Epoch {
                    record: notice.clone(),
                },
            ),
            out,
        );
    });
    assert!(
        ga.run_until(1_000, |g| {
            [10, 20, 30].iter().all(|&id| {
                let r = g.replica(id);
                r.epoch() == 1
                    && r.view() == rec1.first_view
                    && r.commit() == Lsn(2)
                    && r.head() == Lsn(2)
            })
        }),
        "epoch-1 notice must move all three members to epoch 1 at first_view"
    );
    // 3 of 4 is a quorum in epoch 1, so ordinary writes resume immediately.
    let p1 = ga.primary().expect("epoch-1 primary");
    let lsn3 = ga.submit(p1, b"epoch1").expect("submit after adoption");
    assert_eq!(lsn3, Lsn(3));
    assert!(ga.run_until(1_000, |g| g.replica(p1).commit() >= Lsn(3)));

    // Part B: minority member 10 and learner 99 hold E; majority [20, 30] has only b1.
    let mut gb = pool_with_record(&rec0, &[(99, 0)], sb, 51, |id, map| {
        map.insert(1, b1.clone());
        if id == 10 || id == 99 {
            map.insert(2, e_frame.clone());
        }
    });
    gb.partition(&[10, 99], &[20, 30], true);
    assert!(
        gb.run_until(3_000, |g| {
            [20, 30]
                .iter()
                .any(|&id| g.replica(id).role() == Role::Primary && g.replica(id).view() >= 2)
        }),
        "majority without E must elect a primary"
    );
    let maj_p = [20, 30]
        .into_iter()
        .find(|&id| gb.replica(id).role() == Role::Primary)
        .expect("majority primary");
    assert_eq!(gb.replica(maj_p).head(), Lsn(1));
    let lsn2 = gb.submit(maj_p, b"ordinary").expect("ordinary at q");
    assert_eq!(lsn2, Lsn(2));
    assert!(gb.run_until(1_000, |g| g.replica(maj_p).commit() >= Lsn(2)));
    let ord_hash = gb.replica(maj_p).hash_at(Lsn(2)).expect("ordinary hash");
    assert_ne!(ord_hash, hq);

    // Reconnect minority member 10 and learner 99: both replace E with ordinary batch.
    gb.partition(&[10, 99], &[20, 30], false);
    assert!(
        gb.run_until(5_000, |g| {
            [10, 20, 30, 99].iter().all(|&id| {
                let r = g.replica(id);
                r.epoch() == 0
                    && r.head() == Lsn(2)
                    && r.hash_at(Lsn(2)) == Some(ord_hash)
                    && r.commit() == Lsn(2)
            })
        }),
        "both minority member and learner must replace E with ordinary batch at q"
    );
}

/// Test 6: adoption cuts everything above `q` durably BEFORE writing the
/// adopting superblock pair, sends nothing stamped with the new epoch before
/// both finish, survives crashes at each step, notifies old and new lists once,
/// and refuses a notice pointed at an ordinary unmarked batch.
#[test]
fn r4_adoption_cuts_above_q_before_superblock_pair_and_survives_crash_points() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let (_body, rec1, e_frame, hq) = make_add_entry(&m0, (40, 1), 20, 2, 1, h1, 1);
    let (b3, _h3) = ord_batch(3, 1, hq, b"above-q");

    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: 10,
                stint: 0,
                record: rec0.clone(),
            }
            .to_arc(),
        ),
        ..Store::default()
    };
    store.batches.insert(1, b1);
    store.batches.insert(2, e_frame);
    store.batches.insert(3, b3);

    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 60);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg.clone(), store.boot(), 0, &mut out).expect("starts");
    assert_eq!(r.head(), Lsn(3));
    assert_eq!(r.commit(), Lsn(1));

    // Fake notice pointing at ordinary committed unmarked batch b1 at LSN 1 is rejected
    // immediately (even if a peer later sends an empty Headers reply).
    let fake_rec = GroupRecord {
        epoch: 1,
        q: 1,
        hash: h1,
        first_view: rec1.first_view,
        members: rec1.members.clone(),
    };
    let bad_before = r.counters().bad_notices;
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            fake_rec.first_view,
            Body::Epoch {
                record: fake_rec.to_bytes(),
            },
        ),
        &mut out,
    );
    assert_eq!(r.epoch(), 0);
    assert!(!r.is_crossing());
    assert_eq!(r.counters().bad_notices, bad_before + 1);
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            fake_rec.first_view,
            Body::Headers {
                normal: true,
                log_view: fake_rec.first_view,
                head: 1,
                head_hash: h1,
                after: 1,
                after_hash: h1,
                base: 0,
                base_hash: 0,
                headers: Vec::new(),
            },
        ),
        &mut out,
    );
    assert_eq!(r.epoch(), 0);
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::SuperblockWithArea(..)))),
        "notice pointing at an ordinary batch must not trigger adoption"
    );

    // Fake notice with matching (q = 2, hash = hq) of local marked batch on cold reboot
    // (cache miss) but tampered first_view is caught by disk verification read.
    let tampered_rec = GroupRecord {
        first_view: rec1.first_view + 4,
        ..rec1.clone()
    };
    let bad_before = r.counters().bad_notices;
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            tampered_rec.first_view,
            Body::Epoch {
                record: tampered_rec.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Disk(DiskOp::Read { first: 2 }))),
        "cold reboot must read marked batch from disk to verify notice body"
    );
    let read_done = apply_store_op(&mut store, DiskOp::Read { first: 2 });
    out.clear();
    r.disk_done(MS, read_done, &mut out);
    assert_eq!(r.epoch(), 0);
    assert_eq!(r.counters().bad_notices, bad_before + 1);
    assert!(!out.iter().any(|o| matches!(
        o,
        Output::Disk(DiskOp::Truncate { .. } | DiskOp::SuperblockWithArea(..))
    )));

    // Real notice for epoch 1 (q = 2, hq): restart cleanly (cold cache).
    out.clear();
    let mut r = Replica::new(cfg.clone(), store.boot(), 0, &mut out).expect("restarts");
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    // Cold cache issues DiskOp::Read { first: 2 } first to verify EntryBody before cutting.
    let verify_ops: Vec<&DiskOp> = out
        .iter()
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    assert_eq!(verify_ops.len(), 1);
    assert!(matches!(verify_ops[0], DiskOp::Read { first: 2 }));
    let verify_done = apply_store_op(&mut store, DiskOp::Read { first: 2 });
    out.clear();
    r.disk_done(MS, verify_done, &mut out);

    // Phase 1: ONLY Truncate { after: 2 } is issued; zero superblock write, zero epoch-1 frame.
    let disk_ops: Vec<&DiskOp> = out
        .iter()
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    assert_eq!(disk_ops.len(), 1);
    assert!(matches!(disk_ops[0], DiskOp::Truncate { after: 2 }));
    assert!(
        !sent_messages(&out).iter().any(|(_, m)| m.epoch == 1),
        "must send nothing stamped with the new epoch before adoption finishes"
    );

    // Crash point 1 (before Truncate completes): restarts in epoch 0 with head 3.
    let mut boot_out = Vec::new();
    let crashed1 = Replica::new(cfg.clone(), store.boot(), 2 * MS, &mut boot_out).expect("boot 1");
    assert_eq!(crashed1.epoch(), 0);
    assert_eq!(crashed1.head(), Lsn(3));
    assert_eq!(crashed1.commit(), Lsn(1));

    // Apply Truncate and deliver DiskDone::Done -> Phase 2 writes SuperblockWithArea.
    let trunc_done = apply_store_op(&mut store, DiskOp::Truncate { after: 2 });
    out.clear();
    r.disk_done(2 * MS, trunc_done, &mut out);
    let mut sb_op = None;
    for o in &out {
        if let Output::Disk(DiskOp::SuperblockWithArea(state, area)) = o {
            assert!(sb_op.is_none(), "expected one SuperblockWithArea op");
            sb_op = Some((*state, area.clone()));
        }
    }
    let (sb_state, area_bytes) = sb_op.expect("must emit SuperblockWithArea after Truncate");
    assert_eq!(sb_state.view, rec1.first_view);
    assert_eq!(sb_state.voted_view, rec1.first_view);
    assert_eq!(sb_state.commit_lsn, Lsn(2));
    assert_eq!(sb_state.commit_chain_hash, hq);
    assert!(!sb_state.recovering);
    let decoded_area = GroupArea::decode(&area_bytes).expect("valid group area");
    assert_eq!(decoded_area.record, rec1);
    assert_eq!(decoded_area.mark, AreaMark::None);
    assert_eq!(decoded_area.role, MemberRole::Member);
    assert!(
        !sent_messages(&out).iter().any(|(_, m)| m.epoch == 1),
        "must send nothing stamped epoch 1 before SuperblockWithArea completes"
    );

    // Crash point 2 (after Truncate, before SuperblockWithArea completes): epoch 0, head 2.
    boot_out.clear();
    let crashed2 = Replica::new(cfg.clone(), store.boot(), 3 * MS, &mut boot_out).expect("boot 2");
    assert_eq!(crashed2.epoch(), 0);
    assert_eq!(crashed2.head(), Lsn(2));
    assert_eq!(crashed2.commit(), Lsn(1));

    // Apply SuperblockWithArea and complete adoption.
    let sb_done = apply_store_op(&mut store, DiskOp::SuperblockWithArea(sb_state, area_bytes));
    out.clear();
    r.disk_done(3 * MS, sb_done, &mut out);
    assert_eq!(r.epoch(), 1);
    assert_eq!(r.view(), rec1.first_view);
    assert_eq!(r.commit(), Lsn(2));
    assert_eq!(r.head(), Lsn(2));
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::Committed { lsn } if *lsn == Lsn(2)))
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Members {
            epoch: 1,
            role: MemberRole::Member,
            ..
        }
    )));
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Role {
            epoch: 1,
            view,
            ..
        } if *view == rec1.first_view
    )));
    let mut notified: Vec<u16> = sent_messages(&out)
        .into_iter()
        .filter(|(_, m)| m.epoch == 1 && matches!(m.body, Body::Epoch { .. }))
        .map(|(to, _)| to)
        .collect();
    notified.sort_unstable();
    assert_eq!(
        notified,
        vec![20, 30, 40],
        "must notify every distinct peer across old and new member lists exactly once"
    );

    // Crash point 3 (after SuperblockWithArea completes): restarts in epoch 1.
    boot_out.clear();
    let restarted = Replica::new(cfg, store.boot(), 4 * MS, &mut boot_out).expect("boot 3");
    assert_eq!(restarted.epoch(), 1);
    assert_eq!(restarted.view(), rec1.first_view);
    assert_eq!(restarted.commit(), Lsn(2));
    assert_eq!(restarted.group_record(), &rec1);
}

/// Test 7: an old majority in a higher view than the new epoch's `first_view`
/// cannot commit or append past `q`, adopts the new epoch at the lower view
/// without anomaly, and boot rejects `view < first_view` and committed unadopted
/// marked batches.
#[test]
fn r8_epoch_crossing_allows_view_decrease_and_boot_checks_r8_and_r9() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let (_body, rec1, e_frame, hq) = make_add_entry(&m0, (40, 1), 20, 2, 1, h1, 1);
    assert_eq!(rec1.first_view, 5);

    // Boot epoch 0 in view 8 (> first_view 5).
    let sb = SuperblockState {
        cluster_id: CLUSTER,
        view: 8,
        voted_view: 8,
        commit_lsn: Lsn(1),
        commit_chain_hash: h1,
        ..SuperblockState::default()
    };
    let mut g = pool_with_record(&rec0, &[], sb, 70, |_, map| {
        map.insert(1, b1.clone());
        map.insert(2, e_frame.clone());
    });
    // Isolate node 30 first so old majority [10, 20] (2 of 3) stops below
    // unadopted marked entry q = 2 while new majority (3 of 4) is incomplete.
    g.partition(&[30], &[10, 20], true);
    assert!(g.run_until(2_000, |g| {
        g.primary()
            .is_some_and(|p| g.replica(p).view() > rec1.first_view)
    }));
    let p = g.primary().expect("old-epoch primary");
    let old_view = g.replica(p).view();
    assert!(old_view >= 8);
    g.run(60);
    assert_eq!(g.replica(p).commit(), Lsn(1));
    assert!(g.submit(p, b"blocked").is_err());
    assert!(g.read(p, 1).is_err());

    // Reconnect node 30 and adopt epoch 1: view lowers from >= 8 to first_view = 5 cleanly.
    g.partition(&[30], &[10, 20], false);
    g.with(p, |r, now, out| {
        r.receive(
            now,
            Message::in_epoch(
                CLUSTER,
                0,
                40,
                1,
                1,
                rec1.first_view,
                Body::Epoch {
                    record: rec1.to_bytes(),
                },
            ),
            out,
        );
    });
    assert!(g.run_until(1_000, |g| {
        [10, 20, 30].iter().all(|&id| {
            let r = g.replica(id);
            r.epoch() == 1
                && r.view() == rec1.first_view
                && r.view() < old_view
                && r.commit() == Lsn(2)
                && r.counters().anomalies == 0
        })
    }));
    let p1 = g.primary().expect("new-epoch primary");
    let lsn3 = g.submit(p1, b"after-decrease").expect("submit");
    assert!(g.run_until(1_000, |g| g.replica(p1).commit() >= lsn3));

    // Boot checks: view < first_view, voted_view < first_view, and commit >= unadopted q.
    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 71);
    quick(&mut cfg);
    let area1 = GroupArea {
        role: MemberRole::Member,
        mark: AreaMark::None,
        node: 10,
        stint: 0,
        record: rec1,
    }
    .to_arc();
    let mut out = Vec::new();
    assert!(
        Replica::new(
            cfg.clone(),
            Boot {
                superblock: Some(SuperblockState {
                    cluster_id: CLUSTER,
                    view: 4,
                    voted_view: 5,
                    commit_lsn: Lsn(2),
                    commit_chain_hash: hq,
                    base: Lsn(2),
                    base_chain_hash: hq,
                    ..SuperblockState::default()
                }),
                area: Some(area1.clone()),
                batches: Vec::new(),
                repairs: true,
            },
            0,
            &mut out,
        )
        .is_err(),
        "boot must refuse view < first_view"
    );
    assert!(
        Replica::new(
            cfg.clone(),
            Boot {
                superblock: Some(SuperblockState {
                    cluster_id: CLUSTER,
                    view: 5,
                    voted_view: 4,
                    commit_lsn: Lsn(2),
                    commit_chain_hash: hq,
                    base: Lsn(2),
                    base_chain_hash: hq,
                    ..SuperblockState::default()
                }),
                area: Some(area1),
                batches: Vec::new(),
                repairs: true,
            },
            0,
            &mut out,
        )
        .is_err(),
        "boot must refuse voted_view < first_view"
    );
    let mut bad_store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(2),
            commit_chain_hash: hq,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: 10,
                stint: 0,
                record: rec0,
            }
            .to_arc(),
        ),
        ..Store::default()
    };
    bad_store.batches.insert(1, b1);
    bad_store.batches.insert(2, e_frame);
    assert!(
        Replica::new(cfg, bad_store.boot(), 0, &mut out).is_err(),
        "boot must refuse commit >= unadopted marked batch position"
    );
}

/// Test 13: log release stops strictly below an unadopted marked entry,
/// including while the adopting superblock write is in flight, and passes it
/// once adoption is durable.
#[test]
fn release_stops_below_unadopted_marked_entry_including_in_flight_adoption() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let (b2, h2) = ord_batch(2, 0, h1, b"two");
    let (_body, rec1, e_frame, _hq) = make_add_entry(&m0, (40, 1), 20, 3, 1, h2, 1);

    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 1,
            voted_view: 1,
            commit_lsn: Lsn(2),
            commit_chain_hash: h2,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: 10,
                stint: 0,
                record: rec0,
            }
            .to_arc(),
        ),
        ..Store::default()
    };
    store.batches.insert(1, b1);
    store.batches.insert(2, b2);
    store.batches.insert(3, e_frame);

    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 130);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, store.boot(), 0, &mut out).expect("starts");
    r.snapshot_saved(Lsn(3));
    r.note_time(Lsn(3), Timestamp(300), &[]);

    // Before adoption: release stops at Lsn(2) (q - 1), never releasing q = 3.
    out.clear();
    r.release(MS, Lsn(3), &mut out);
    let ops: Vec<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    for op in ops {
        if let Some(sb) = op.superblock_state() {
            assert!(
                sb.base <= Lsn(2),
                "base must stay below q = 3 before adoption"
            );
        }
        let done = apply_store_op(&mut store, op);
        r.disk_done(2 * MS, done, &mut out);
    }
    let rel_ops: Vec<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    for op in rel_ops {
        if let DiskOp::Release { upto } = op {
            assert!(upto <= 2, "must not release q = 3 before adoption");
        }
        let done = apply_store_op(&mut store, op);
        r.disk_done(3 * MS, done, &mut out);
    }
    assert_eq!(r.base(), Lsn(2));
    assert!(store.batches.contains_key(&3));

    // Begin adoption so SuperblockWithArea is in flight (durable_record.q still 0).
    out.clear();
    r.receive(
        4 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    // Cold reboot issues verification DiskOp::Read { first: 3 } before SuperblockWithArea.
    let read_op = out
        .drain(..)
        .find_map(|o| match o {
            Output::Disk(op @ DiskOp::Read { first: 3 }) => Some(op),
            _ => None,
        })
        .expect("verification read of marked entry 3");
    let read_done = apply_store_op(&mut store, read_op);
    r.disk_done(4 * MS, read_done, &mut out);
    let adopt_ops: Vec<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    assert_eq!(adopt_ops.len(), 1);
    assert!(matches!(adopt_ops[0], DiskOp::SuperblockWithArea(..)));

    // Calling release while adoption write is still in flight must NOT advance past 2.
    out.clear();
    r.release(5 * MS, Lsn(3), &mut out);
    assert!(
        !out.iter().any(|o| match o {
            Output::Disk(DiskOp::Release { upto }) => *upto >= 3,
            Output::Disk(op) => op.superblock_state().is_some_and(|s| s.base >= Lsn(3)),
            _ => false,
        }),
        "release must not pass q while adopting superblock is in flight"
    );

    // Finish adopting superblock -> durable_record.q == 3, now release passes 3.
    let done = apply_store_op(&mut store, adopt_ops.into_iter().next().expect("op"));
    out.clear();
    r.disk_done(6 * MS, done, &mut out);
    assert_eq!(r.epoch(), 1);
    assert_eq!(r.commit(), Lsn(3));

    out.clear();
    r.release(7 * MS, Lsn(3), &mut out);
    let mut queue: VecDeque<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    let mut released_q = false;
    while let Some(op) = queue.pop_front() {
        if let DiskOp::Release { upto } = op
            && upto >= 3
        {
            released_q = true;
        }
        let d = apply_store_op(&mut store, op);
        r.disk_done(8 * MS, d, &mut out);
        for o in out.drain(..) {
            if let Output::Disk(next) = o {
                queue.push_back(next);
            }
        }
    }
    assert_eq!(r.base(), Lsn(3));
    assert!(released_q, "release must pass q once adoption is durable");
}

/// Test 16 (crossing half): crossing immediately steps down a primary and fails
/// open reads, sends requests stamped with the lower epoch, rejects a chain
/// whose hash at `q` contradicts the notice without touching the log, discards
/// headers above `q`, resumes in the old epoch on restart while crossing, and
/// adopts after receiving the verified marked batch.
#[test]
fn crossing_discards_headers_above_q_rejects_bad_hash_and_steps_down_primary() {
    let m0 = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let rec0 = GroupRecord::formation(m0.clone());
    let (b1, h1) = ord_batch(1, 0, 0, b"one");
    let (b2_old, h2_old) = ord_batch(2, 0, h1, b"stale-uncommitted");
    let (_body, rec1, e_frame, hq) = make_add_entry(&m0, (40, 1), 20, 2, 1, h1, 1);
    let (e_hdr, e_marked) = check_replica_batch(&e_frame).expect("valid marked frame");
    assert!(e_marked);
    assert_eq!(header_hash(&e_hdr, true), hq);
    let (b3_above, _) = ord_batch(3, rec1.first_view, hq, b"above-q-in-epoch-1");
    let (b3_hdr, b3_marked) = check_replica_batch(&b3_above).expect("valid batch 3");

    let mut store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: 0,
            voted_view: 0,
            commit_lsn: Lsn(1),
            commit_chain_hash: h1,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::None,
                node: 10,
                stint: 0,
                record: rec0,
            }
            .to_arc(),
        ),
        ..Store::default()
    };
    store.batches.insert(1, b1);
    store.batches.insert(2, b2_old);

    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 160);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg.clone(), store.boot(), 0, &mut out).expect("starts");
    // Drain the initial view-change superblock queued because node 10 was primary of view 0.
    let mut boot_ops: VecDeque<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    while let Some(op) = boot_ops.pop_front() {
        let d = apply_store_op(&mut store, op);
        r.disk_done(0, d, &mut out);
        for o in out.drain(..) {
            if let Output::Disk(next) = o {
                boot_ops.push_back(next);
            }
        }
    }
    // Let node 10 win view 3 (3 % 3 == 0 -> node 10).
    let mut now = MS;
    while r.role() != Role::Primary {
        out.clear();
        r.receive(
            now,
            Message::in_epoch(CLUSTER, 0, 20, 0, 0, 3, Body::StartViewChange),
            &mut out,
        );
        r.receive(
            now,
            Message::in_epoch(
                CLUSTER,
                0,
                20,
                0,
                0,
                3,
                Body::DoViewChange {
                    log_view: 0,
                    commit: 1,
                    head: 1,
                    head_hash: h1,
                    whole: true,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
            ),
            &mut out,
        );
        let mut queue: VecDeque<DiskOp> = out
            .drain(..)
            .filter_map(|o| match o {
                Output::Disk(op) => Some(op),
                _ => None,
            })
            .collect();
        while let Some(op) = queue.pop_front() {
            let d = apply_store_op(&mut store, op);
            r.disk_done(now, d, &mut out);
            for o in out.drain(..) {
                if let Output::Disk(next) = o {
                    queue.push_back(next);
                }
            }
        }
        now += MS;
        assert!(now < 20 * MS, "node 10 must become primary of view 3");
    }
    assert_eq!(r.view(), 3);
    assert_eq!(r.head(), Lsn(2));
    assert_eq!(r.hash_at(Lsn(2)), Some(h2_old));

    // Open a client read while primary.
    out.clear();
    r.read(now, 7, &mut out).expect("open read accepted");

    // Epoch-1 notice triggers crossing: primary steps down, fails read 7, writes NO superblock.
    out.clear();
    r.receive(
        now,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(r.is_crossing());
    assert_eq!(r.role(), Role::Recovering);
    assert!(
        out.iter()
            .any(|o| matches!(o, Output::ReadFailed { id: 7, .. })),
        "open client read must fail when primary starts crossing"
    );
    assert!(
        !out.iter()
            .any(|o| matches!(o, Output::Disk(op) if op.superblock_state().is_some())),
        "crossing must not write any superblock before entry is verified and held"
    );
    assert!(sent_messages(&out).iter().any(|&(to, m)| {
        to == 20 && m.epoch == 0 && matches!(m.body, Body::HeadersRequest { after: 1 })
    }));

    // Restart while crossing resumes cleanly in old epoch 0.
    let mut boot_out = Vec::new();
    let restarted = Replica::new(cfg, store.boot(), now, &mut boot_out).expect("restart");
    assert_eq!(restarted.epoch(), 0);
    assert_eq!(restarted.head(), Lsn(2));
    assert_eq!(restarted.hash_at(Lsn(2)), Some(h2_old));

    // Wrong hash at q(1) drops answer + notice, bumps bad_notices, leaves log untouched.
    let mut bad_hdr = e_hdr;
    bad_hdr.body_crc ^= 1;
    let bad_before = r.counters().bad_notices;
    out.clear();
    r.receive(
        now + MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Headers {
                normal: true,
                log_view: rec1.first_view,
                head: 2,
                head_hash: header_hash(&bad_hdr, true),
                after: 1,
                after_hash: h1,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader {
                    header: bad_hdr,
                    marked: true,
                }],
            },
        ),
        &mut out,
    );
    assert_eq!(r.counters().bad_notices, bad_before + 1);
    assert!(!r.is_crossing());
    assert_eq!(r.head(), Lsn(2));
    assert_eq!(r.hash_at(Lsn(2)), Some(h2_old));

    // Re-enter crossing and receive headers including batch 3 ABOVE q = 2.
    out.clear();
    r.receive(
        now + 2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Epoch {
                record: rec1.to_bytes(),
            },
        ),
        &mut out,
    );
    assert!(r.is_crossing());

    out.clear();
    r.receive(
        now + 3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Headers {
                normal: true,
                log_view: rec1.first_view,
                head: 3,
                head_hash: header_hash(&b3_hdr, b3_marked),
                after: 1,
                after_hash: h1,
                base: 0,
                base_hash: 0,
                headers: vec![
                    MarkedHeader {
                        header: e_hdr,
                        marked: true,
                    },
                    MarkedHeader {
                        header: b3_hdr,
                        marked: b3_marked,
                    },
                ],
            },
        ),
        &mut out,
    );
    let sent = sent_messages(&out);
    assert!(
        sent.iter().any(|&(to, m)| {
            to == 20
                && m.epoch == 0
                && matches!(m.body, Body::RepairRequest { first: 2, hash } if hash == hq)
        }),
        "must request marked batch q = 2 stamped with lower epoch 0"
    );
    assert!(
        !sent
            .iter()
            .any(|(_, m)| matches!(m.body, Body::RepairRequest { first: 3, .. })),
        "headers above q(1) must be discarded"
    );

    // Drain truncate of stale batch 2, then supply marked batch 2 -> adopts epoch 1.
    let mut ops: VecDeque<DiskOp> = out
        .drain(..)
        .filter_map(|o| match o {
            Output::Disk(op) => Some(op),
            _ => None,
        })
        .collect();
    while let Some(op) = ops.pop_front() {
        let d = apply_store_op(&mut store, op);
        r.disk_done(now + 4 * MS, d, &mut out);
        for o in out.drain(..) {
            if let Output::Disk(next) = o {
                ops.push_back(next);
            }
        }
    }
    r.receive(
        now + 5 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            rec1.first_view,
            Body::Repair {
                first: 2,
                hash: hq,
                base: 0,
                frame: Some(e_frame),
            },
        ),
        &mut out,
    );
    for o in out.drain(..) {
        if let Output::Disk(op) = o {
            ops.push_back(op);
        }
    }
    while let Some(op) = ops.pop_front() {
        let d = apply_store_op(&mut store, op);
        r.disk_done(now + 6 * MS, d, &mut out);
        for o in out.drain(..) {
            if let Output::Disk(next) = o {
                ops.push_back(next);
            }
        }
    }
    assert_eq!(r.epoch(), 1);
    assert_eq!(r.view(), rec1.first_view);
    assert_eq!(r.head(), Lsn(2));
    assert_eq!(r.commit(), Lsn(2));
    assert_eq!(r.hash_at(Lsn(2)), Some(hq));
}
