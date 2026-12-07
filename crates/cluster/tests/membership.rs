//! Directed tests for member-list indexing and quorum counting at even and
//! odd group sizes (positive quorum `n / 2 + 1` and negative `n / 2` stalls).

mod support;

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use support::{CLUSTER, MS, Store, VERSION};
use zero_rs_cluster::{
    Body, Boot, Config, DiskOp, GroupRecord, Member, MemberRole, Members, Message, Output,
    QueryMode, Replica, Role, StorePosition, quorum, recovery_quorum,
};
use zr_core::{Lsn, Records, Refusal, Timestamp};
use zr_wal::SuperblockState;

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
        let mut nodes = BTreeMap::new();
        for &id in node_ids {
            let mut node = PoolNode::default();
            node.store.superblock = Some(SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            });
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
        let r = Replica::with_members(
            self.config(id),
            self.members.clone(),
            boot,
            self.now,
            &mut out,
        )
        .expect("replica starts");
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
                Output::Committed { .. } | Output::Installed { .. } => {}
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
                Output::Role { view, role } => self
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

fn apply_store_op(store: &mut Store, op: zero_rs_cluster::DiskOp) -> zero_rs_cluster::DiskDone {
    use zero_rs_cluster::{DiskDone, DiskOp};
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
            .any(|&(id, r)| id == 1 && r == Ok(lsn1))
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
            .any(|&(id, r)| id == 2 && r.is_ok()),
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
    g.nodes.get_mut(&b2).expect("b2").store.superblock = None;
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
            .any(|&(id, r)| id == 2 && r.is_ok())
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
            .any(|&(id, r)| id == 1 && r == Ok(lsn1))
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
            .any(|&(id, r)| id == 2 && r.is_ok()),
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
    g.nodes.get_mut(&rec).expect("rec").store.superblock = None;
    g.crash(absent);
    // Cut helper too so only primary (1 other) answers rec.
    g.cut(rec, helper, true);
    g.start(rec);
    g.run(200);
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
            .any(|&(id, r)| id == 2 && r.is_ok())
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
        batches: Vec::new(),
        repairs: true,
    };
    let mut out = Vec::new();
    let mut r = Replica::with_record_and_role(
        cfg.clone(),
        rec2.clone(),
        5,
        MemberRole::Member,
        boot,
        0,
        &mut out,
    )
    .expect("member starts");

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
    let mut rec = Replica::with_record_and_role(
        cfg,
        rec2.clone(),
        5,
        MemberRole::Member,
        Boot {
            superblock: None,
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
    let mut learner = Replica::with_record_and_role(
        lcfg,
        rec2,
        0,
        MemberRole::Learner,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 3,
                voted_view: 3,
                ..SuperblockState::default()
            }),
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
    let mut r = Replica::with_record_and_role(
        cfg,
        rec2.clone(),
        5,
        MemberRole::Member,
        Boot {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                view: 3,
                voted_view: 3,
                ..SuperblockState::default()
            }),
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
    let mut sr = Replica::with_record_and_role(
        scfg,
        rec2,
        5,
        MemberRole::Member,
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
