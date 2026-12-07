//! Directed tests for recovery in a two-member replica group: answering
//! `Recovery` in normal and view-change status, exact log copy with retry when
//! the peer's log changes, both endings, healing-mark view semantics (`W` in
//! the normal-primary branch, `W + 1` otherwise under the at-least rule),
//! late `Prepare` frames from a replica's first life, simultaneous loss of
//! both anchors, and all four safety proof points (positive and negative).

#![forbid(unsafe_code)]

mod support;

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use support::{CLUSTER, MS, Store, VERSION};
use zero_rs_cluster::{
    AddressUse, AreaMark, Body, ChangeKind, Config, DEFAULT_MAX_UNSYNCED_BYTES, DiskDone, DiskOp,
    EntryBody, GroupArea, GroupRecord, HealingMark, LAST_VIEW, MarkedHeader, Member, MemberAddress,
    MemberChange, MemberRole, Members, MemoryAcks, MemoryQuorum, Message, Output, QueryMode,
    Replica, Role, StorePosition, check_replica_batch, compute_first_view,
    encode_group_entry_batch, recovery_quorum,
};
use zr_core::record::put_group_record;
use zr_core::{Lsn, Promise, Records, Refusal, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::encode_batch;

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

fn quick_memory(c: &mut Config) {
    quick(c);
    c.memory_acks = MemoryAcks::On {
        quorum: MemoryQuorum::All,
        max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
        max_unsynced_age: 2_000 * MS,
    };
}

fn addr(node: u16) -> MemberAddress {
    MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 7600 + node))
        .expect("valid peer address")
}

fn addressed_member(node: u16, stint: u64) -> Member {
    Member {
        node,
        stint,
        addresses: vec![addr(node)],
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

fn make_records(payload: &[u8]) -> Records {
    let mut r = Records::new();
    r.push(payload);
    r
}

fn ord_batch(first: u64, view: u64, parent: u64, payload: &[u8]) -> (Bytes, u64) {
    let records = make_records(payload);
    let mut buf = Vec::new();
    let hash = encode_batch(&mut buf, Lsn(first), view, parent, &records);
    (Bytes::from(buf), hash)
}

fn apply_op(store: &mut Store, op: DiskOp) -> DiskDone {
    match op {
        DiskOp::Append { first, frame }
        | DiskOp::Replace { first, frame }
        | DiskOp::Overwrite { first, frame } => {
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
        DiskOp::SnapRead { lsn, offset, len } => match store.snapshots.get(&lsn) {
            Some(data) => {
                let total = data.len() as u64;
                let start = (offset as usize).min(data.len());
                let end = start.saturating_add(len).min(data.len());
                DiskDone::Chunk {
                    total,
                    bytes: data.slice(start..end),
                }
            }
            None => DiskDone::Chunk {
                total: 0,
                bytes: Bytes::new(),
            },
        },
        DiskOp::SnapWrite { offset, bytes } => {
            let start = offset as usize;
            let end = start + bytes.len();
            if store.received.len() < end {
                store.received.resize(end, 0);
            }
            store.received[start..end].copy_from_slice(&bytes);
            DiskDone::Done
        }
        DiskOp::SnapInstall { lsn, len } => {
            let data =
                Bytes::from(store.received[..(len as usize).min(store.received.len())].to_vec());
            store.received.clear();
            store.snapshots.insert(lsn, data);
            DiskDone::Done
        }
    }
}

#[derive(Default)]
struct Node {
    replica: Option<Replica>,
    store: Store,
    reads: Vec<(u64, Result<Lsn, Refusal>)>,
    roles: Vec<(u32, u64, Role)>,
    hand_outs: Vec<Bytes>,
    sb_writes: Vec<(SuperblockState, Option<GroupArea>)>,
    formation_hint: Option<Vec<Member>>,
}

struct Net {
    now: u64,
    seed: u64,
    nodes: BTreeMap<u16, Node>,
    wire: VecDeque<(u16, u16, Bytes)>,
    sent: Vec<(u64, u16, u16, Message)>,
    blocked: BTreeMap<(u16, u16), bool>,
    recording: bool,
    tune: Box<dyn Fn(&mut Config)>,
}

impl Net {
    fn pair(ids: [u16; 2], seed: u64, tune: impl Fn(&mut Config) + 'static) -> Self {
        let members = addressed_members(&[(ids[0], 0), (ids[1], 0)]);
        let rec = GroupRecord::formation(members);
        Self::from_record(&ids, rec, seed, tune)
    }

    fn from_record(
        ids: &[u16],
        rec: GroupRecord,
        seed: u64,
        tune: impl Fn(&mut Config) + 'static,
    ) -> Self {
        let mut nodes = BTreeMap::new();
        for &id in ids {
            let mut node = Node::default();
            node.store.superblock = Some(SuperblockState {
                cluster_id: CLUSTER,
                view: rec.first_view,
                voted_view: rec.first_view,
                commit_lsn: Lsn(rec.q),
                commit_chain_hash: rec.hash,
                base: Lsn(rec.q),
                base_chain_hash: rec.hash,
                ..SuperblockState::default()
            });
            node.store.area = Some(
                GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::None,
                    node: id,
                    stint: 0,
                    record: rec.clone(),
                }
                .to_arc(),
            );
            nodes.insert(id, node);
        }
        let mut net = Self {
            now: 0,
            seed,
            nodes,
            wire: VecDeque::new(),
            sent: Vec::new(),
            blocked: BTreeMap::new(),
            recording: false,
            tune: Box::new(tune),
        };
        for &id in ids {
            net.start(id);
        }
        net
    }

    fn config(&self, id: u16) -> Config {
        let hint = self.nodes[&id].formation_hint.clone();
        let count = hint.as_ref().map_or(1u16, |m| m.len() as u16);
        let mut c = Config::new(CLUSTER, 0, id, count, self.seed * 100 + u64::from(id));
        c.members = hint;
        (self.tune)(&mut c);
        c
    }

    fn start(&mut self, id: u16) {
        let cfg = self.config(id);
        let boot = {
            let store = &mut self.nodes.get_mut(&id).expect("node").store;
            store.pending.clear();
            store.boot()
        };
        let mut out = Vec::new();
        let r = Replica::new(cfg, boot, self.now, &mut out).expect("replica boots");
        self.nodes.get_mut(&id).expect("node").replica = Some(r);
        self.handle(id, out);
    }

    fn crash(&mut self, id: u16) {
        let node = self.nodes.get_mut(&id).expect("node");
        node.replica = None;
        node.store.pending.clear();
    }

    /// Simulates a lost superblock (and empty log when `wipe_log` is true) on
    /// a node already knowing its epoch-K two-member group record in healing
    /// state (the state left after no whole copy survived and the first
    /// recovering pair write recorded `AreaMark::Healing`).
    fn lose_anchor_with_healing(&mut self, id: u16, rec: GroupRecord, wipe_log: bool) {
        self.crash(id);
        let node = self.nodes.get_mut(&id).expect("node");
        if wipe_log {
            node.store.batches.clear();
            node.store.snapshots.clear();
        }
        node.store.superblock = Some(SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        });
        node.store.area = Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::Healing,
                node: id,
                stint: 0,
                record: rec,
            }
            .to_arc(),
        );
        node.sb_writes.clear();
        node.roles.clear();
        self.start(id);
    }

    fn cut(&mut self, a: u16, b: u16, cut: bool) {
        self.blocked.insert((a, b), cut);
        self.blocked.insert((b, a), cut);
    }

    fn replica(&self, id: u16) -> &Replica {
        self.nodes[&id].replica.as_ref().expect("replica running")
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
                    assert_ne!(to, id, "replica must never send to itself");
                    if self.recording {
                        self.sent.push((self.now, id, to, message.clone()));
                    }
                    let mut buf = Vec::new();
                    message.encode_at(VERSION, &mut buf).expect("encode");
                    self.wire.push_back((id, to, Bytes::from(buf)));
                }
                Output::Disk(op) => {
                    let node = self.nodes.get_mut(&id).expect("node");
                    match &op {
                        DiskOp::Superblock(s) => node.sb_writes.push((*s, None)),
                        DiskOp::SuperblockWithArea(s, a) => {
                            node.sb_writes.push((*s, GroupArea::decode(a).ok()));
                        }
                        _ => {}
                    }
                    node.store.pending.push_back(op);
                }
                Output::Role { epoch, view, role } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node")
                        .roles
                        .push((epoch, view, role));
                }
                Output::ReadReady { id: rid, lsn } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node")
                        .reads
                        .push((rid, Ok(lsn)));
                }
                Output::ReadFailed { id: rid, refusal } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node")
                        .reads
                        .push((rid, Err(refusal)));
                }
                Output::HandOut { body, .. } => {
                    self.nodes.get_mut(&id).expect("node").hand_outs.push(body);
                }
                Output::Committed { .. }
                | Output::Installed { .. }
                | Output::Members { .. }
                | Output::Proposed { .. }
                | Output::Retired { .. } => {}
            }
        }
    }

    fn drain_disk(&mut self, id: u16) {
        loop {
            let done = {
                let node = self.nodes.get_mut(&id).expect("node");
                if node.store.paused || node.replica.is_none() {
                    break;
                }
                let Some(op) = node.store.pending.pop_front() else {
                    break;
                };
                apply_op(&mut node.store, op)
            };
            self.with(id, |r, now, out| r.disk_done(now, done, out));
        }
    }

    fn step(&mut self) {
        let msgs: Vec<(u16, u16, Bytes)> = self.wire.drain(..).collect();
        for (from, to, bytes) in msgs {
            if self.blocked.get(&(from, to)).copied().unwrap_or(false) {
                continue;
            }
            let m = Message::decode_at(VERSION, &bytes).expect("decode");
            self.with(to, |r, now, out| r.receive(now, m, out));
        }
        let ids: Vec<u16> = self.nodes.keys().copied().collect();
        for id in ids {
            self.drain_disk(id);
        }
        self.now += MS;
        for id in self.nodes.keys().copied().collect::<Vec<_>>() {
            self.with(id, |r, now, out| r.tick(now, out));
        }
    }

    fn run(&mut self, steps: usize) {
        for _ in 0..steps {
            self.step();
        }
    }

    fn run_until(&mut self, limit: usize, done: impl Fn(&Net) -> bool) -> bool {
        for _ in 0..limit {
            if done(self) {
                return true;
            }
            self.step();
        }
        done(self)
    }

    fn primary(&self, ids: &[u16]) -> Option<u16> {
        ids.iter()
            .copied()
            .filter_map(|id| self.nodes[&id].replica.as_ref().map(|r| (id, r)))
            .filter(|(_, r)| r.role() == Role::Primary)
            .max_by_key(|(_, r)| (r.epoch(), r.view()))
            .map(|(id, _)| id)
    }

    fn settled(&self, ids: &[u16]) -> bool {
        let Some(p) = self.primary(ids) else {
            return false;
        };
        let pr = self.replica(p);
        let (ep, view, head, commit) = (pr.epoch(), pr.view(), pr.head(), pr.commit());
        if commit != head || pr.faulty() != 0 {
            return false;
        }
        ids.iter().all(|&id| {
            self.nodes[&id].replica.as_ref().is_some_and(|r| {
                r.epoch() == ep
                    && r.view() == view
                    && r.head() == head
                    && r.commit() == commit
                    && r.held() == head
                    && r.faulty() == 0
                    && matches!(r.role(), Role::Primary | Role::Backup)
            })
        })
    }

    fn submit(&mut self, id: u16, payload: &[u8]) -> Result<Lsn, Refusal> {
        let recs = make_records(payload);
        let mut res = Err(Refusal::overloaded(1));
        self.with(id, |r, _, out| res = r.submit(&recs, out));
        res
    }

    fn commit_n(&mut self, ids: &[u16], count: usize, tag: &str) -> Vec<(Lsn, u64)> {
        let mut out = Vec::with_capacity(count);
        for k in 0..count {
            let p = self.primary(ids).expect("primary present");
            let lsn = self
                .submit(p, format!("{tag}-{k}").as_bytes())
                .expect("submit succeeds");
            assert!(
                self.run_until(500, |g| g.settled(ids) && g.replica(p).commit() >= lsn),
                "batch {k} commits and settles"
            );
            let h = self.replica(p).hash_at(lsn).expect("hash at committed lsn");
            out.push((lsn, h));
        }
        out
    }
}

fn is_read_only_or_recovery(body: &Body) -> bool {
    matches!(
        body,
        Body::Recovery { .. }
            | Body::HeadersRequest { .. }
            | Body::RepairRequest { .. }
            | Body::SnapRequest { .. }
    )
}

/// Schedule 1 (peer in normal status), both roles:
/// - X as old primary of `W`: peer P is normal backup -> branch 2 (`W + 1`),
///   mark `(W + 1, h)`, `StartViewChange(W + 1)` sent without a pre-vote,
///   X never leads `W` again or sends `DoViewChange(W)`.
/// - X as old backup of `W`: peer P is normal primary -> branch 1 (backup of `W`),
///   mark `(W, h)`.
///
/// Both finish strictly within copy + one election timeout and enforce read
/// rules (no `PrepareOk` before anchoring).
#[test]
fn schedule_one_normal_peer_recovers_for_both_old_primary_and_old_backup() {
    assert_eq!(recovery_quorum(2), 1);

    // --- 1a: X is old primary of W, P is normal backup of W (branch 2) ---
    let ids = [10, 20];
    let mut g = Net::pair(ids, 1, quick);
    assert!(g.run_until(1_000, |g| g.settled(&ids)));
    let committed = g.commit_n(&ids, 3, "s1a");
    let x = g.primary(&ids).expect("primary");
    let p = if x == 10 { 20 } else { 10 };
    let w = g.replica(x).view();
    let rec = g.replica(p).members().record;
    let h = g.replica(p).head().0;
    assert_eq!(h, 3);

    g.recording = true;
    g.sent.clear();
    let started_at = g.now;
    g.lose_anchor_with_healing(x, rec, true);
    assert_eq!(g.replica(x).role(), Role::Recovering);

    // Drive until X completes recovery and the pair settles in view W + 1.
    let election = g.config(x).election_timeout;
    assert!(
        g.run_until(500, |g| g.settled(&ids)),
        "pair must settle after old primary loses its superblock"
    );
    let elapsed = g.now - started_at;
    assert!(
        elapsed < election,
        "schedule 1a took {elapsed} ns, expected well under copy + election_timeout ({election} ns)"
    );
    assert_eq!(g.replica(p).view(), w + 1);
    assert_eq!(g.replica(x).view(), w + 1);
    assert_eq!(g.replica(p).role(), Role::Primary);
    assert_eq!(g.replica(x).role(), Role::Backup);
    assert_eq!(
        g.replica(x).counters().pre_votes,
        0,
        "branch 2 must send StartViewChange(W + 1) without a pre-vote"
    );

    // X never led view W again and never sent DoViewChange or StartViewChange for W.
    assert!(
        !g.nodes[&x].roles.contains(&(0, w, Role::Primary)),
        "X must never lead view W again"
    );
    assert!(
        !g.sent.iter().any(|(_, from, _, m)| {
            *from == x
                && m.view == w
                && matches!(
                    m.body,
                    Body::DoViewChange { .. }
                        | Body::StartViewChange
                        | Body::StartView { .. }
                        | Body::Prepare { .. }
                )
        }),
        "X must send no view-W voting or leader message"
    );

    // Exactly one anchoring superblock write transitioned X from recovering to
    // anchored, keeping P's log_view (`w`), voted_view `w + 1`, and mark `(w + 1, h)`.
    let anchor_write = g.nodes[&x]
        .sb_writes
        .iter()
        .find(|(s, _)| !s.recovering)
        .expect("anchoring superblock written");
    assert_eq!(anchor_write.0.view, w, "keeps P's answered log view");
    assert_eq!(anchor_write.0.voted_view, w + 1);
    let area = anchor_write.1.as_ref().expect("area written with mark");
    let expected_mark = HealingMark {
        view: w + 1,
        position: h,
    };
    assert_eq!(area.mark, AreaMark::Mark(expected_mark));
    assert_eq!(g.replica(x).members().mark, AreaMark::Mark(expected_mark));
    // Verify at-least boundary of the branch-2 mark (W + 1):
    assert!(!expected_mark.passes(w, h));
    assert!(expected_mark.passes(w + 1, h));
    assert!(expected_mark.passes(w, h + 1));

    // Before the first StartViewChange(W + 1), X emitted ONLY read-only/Recovery frames.
    let first_svc_idx = g
        .sent
        .iter()
        .position(|(_, from, _, m)| {
            *from == x && m.view == w + 1 && matches!(m.body, Body::StartViewChange)
        })
        .expect("X sent StartViewChange(W + 1)");
    for (_, from, _, m) in &g.sent[..first_svc_idx] {
        if *from == x {
            assert!(
                is_read_only_or_recovery(&m.body),
                "unanchored X sent non-read-only message: {:?}",
                m.body
            );
        }
    }

    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(x).hash_at(lsn), Some(hash));
    }
    let after = g.commit_n(&ids, 2, "s1a-after");
    for &(lsn, hash) in &after {
        assert_eq!(g.replica(x).hash_at(lsn), Some(hash));
    }

    // --- 1b: X is old backup of W, P is normal primary of W (branch 1) ---
    let mut g2 = Net::pair(ids, 2, quick);
    assert!(g2.run_until(1_000, |g| g.settled(&ids)));
    let committed2 = g2.commit_n(&ids, 3, "s1b");
    let p2 = g2.primary(&ids).expect("primary");
    let x2 = if p2 == 10 { 20 } else { 10 };
    let w2 = g2.replica(p2).view();
    let rec2 = g2.replica(p2).members().record;
    let h2 = g2.replica(p2).head().0;

    g2.recording = true;
    g2.sent.clear();
    let started2 = g2.now;
    g2.lose_anchor_with_healing(x2, rec2, true);
    assert_eq!(g2.replica(x2).role(), Role::Recovering);

    // Pause X2's disk briefly so we can verify P2 answers no read round and X2
    // sends no PrepareOk while unanchored.
    g2.nodes.get_mut(&x2).expect("x2").store.paused = true;
    let mut read_res = Ok(());
    g2.with(p2, |r, now, out| read_res = r.read(now, 99, out));
    assert!(read_res.is_ok());
    g2.run(15);
    assert!(
        g2.nodes[&p2].reads.is_empty(),
        "primary of pair must not answer a read while backup is unanchored"
    );
    assert!(
        !g2.sent
            .iter()
            .any(|(_, from, _, m)| *from == x2 && matches!(m.body, Body::PrepareOk { .. })),
        "unanchored X must not send PrepareOk"
    );
    g2.nodes.get_mut(&x2).expect("x2").store.paused = false;

    assert!(g2.run_until(500, |g| g.settled(&ids)));
    assert!(g2.now - started2 < g2.config(x2).election_timeout);
    assert_eq!(g2.replica(p2).view(), w2, "branch 1 stays in view W");
    assert_eq!(g2.replica(p2).role(), Role::Primary);
    assert_eq!(g2.replica(x2).view(), w2);
    assert_eq!(g2.replica(x2).role(), Role::Backup);
    let mark1 = HealingMark {
        view: w2,
        position: h2,
    };
    assert_eq!(g2.replica(x2).members().mark, AreaMark::Mark(mark1));
    assert!(mark1.passes(w2, h2));
    assert!(!mark1.passes(w2 - 1, h2));
    assert!(
        g2.run_until(100, |g| {
            g.nodes[&p2]
                .reads
                .iter()
                .any(|(id, r)| *id == 99 && r.is_ok())
        }),
        "read resolves once X anchors"
    );
    for &(lsn, hash) in &committed2 {
        assert_eq!(g2.replica(x2).hash_at(lsn), Some(hash));
    }
    g2.commit_n(&ids, 2, "s1b-after");
}

/// Schedule 1 under `QueryMode::Lease`: while X is unanchored, X grants no
/// lease promise; when old primary X recovers against leased backup P, X's
/// `StartViewChange(W + 1)` frees P's promise and settles in `W + 1`.
#[test]
fn schedule_one_under_leases_respects_read_rules_and_frees_backup_promise() {
    let ids = [30, 40];
    let mut g = Net::pair(ids, 3, quick_lease);
    assert!(g.run_until(1_000, |g| g.settled(&ids)));
    g.commit_n(&ids, 2, "lease");
    let x = g.primary(&ids).expect("primary");
    let p = if x == 30 { 40 } else { 30 };
    let w = g.replica(x).view();
    let rec = g.replica(p).members().record;
    // Wait one heartbeat so P holds a fresh lease promise to X in view W.
    g.run(12);
    assert!(g.replica(x).confirmed().is_some());

    let started = g.now;
    g.lose_anchor_with_healing(x, rec, true);
    assert!(g.run_until(500, |g| g.settled(&ids)));
    assert!(g.now - started < g.config(x).election_timeout);
    assert_eq!(g.replica(p).view(), w + 1);
    assert_eq!(g.replica(p).role(), Role::Primary);
    assert_eq!(g.replica(x).role(), Role::Backup);
    g.commit_n(&ids, 1, "lease-after");
}

/// Schedule 2 (peer in `ViewChange` status), both roles:
/// - 2a: X was old backup of `W`; P was old primary of `W` that gave up `W` as
///   deserted into `ViewChange(W + 1)`.
/// - 2b: X was old primary of `W`; P is in `ViewChange(W')` where `P` itself is
///   `primary_of(W')`, so X becomes primary of `W' + 1` carrying P's log.
#[test]
fn schedule_two_view_change_peer_recovers_for_both_roles() {
    // --- 2a: X is old backup; old primary P deserted into ViewChange(W + 1) ---
    let ids = [11, 22];
    let mut g = Net::pair(ids, 4, quick);
    assert!(g.run_until(1_000, |g| g.settled(&ids)));
    let committed = g.commit_n(&ids, 3, "s2a");
    let p = g.primary(&ids).expect("primary");
    let x = if p == 11 { 22 } else { 11 };
    let old_w = g.replica(p).view();
    let rec = g.replica(p).members().record;

    g.crash(x);
    assert!(
        g.run_until(400, |g| g.replica(p).role() == Role::ViewChange),
        "old primary must step down as deserted"
    );
    let w = g.replica(p).view();
    assert_eq!(w, old_w + 1);
    assert_eq!(g.replica(p).log_view(), old_w);
    let h = g.replica(p).head().0;

    g.recording = true;
    g.sent.clear();
    let started = g.now;
    g.lose_anchor_with_healing(x, rec, true);
    assert!(g.run_until(500, |g| g.settled(&ids)));
    assert!(g.now - started < g.config(x).election_timeout);
    assert_eq!(g.replica(p).view(), w + 1);
    assert_eq!(g.replica(x).view(), w + 1);
    assert_eq!(g.replica(x).counters().pre_votes, 0);
    assert_eq!(
        g.replica(x).members().mark,
        AreaMark::Mark(HealingMark {
            view: w + 1,
            position: h,
        })
    );
    // Verify P actually answered with `normal: false` and `log_view: old_w`.
    assert!(g.sent.iter().any(|(_, from, to, m)| {
        *from == p
            && *to == x
            && m.view == w
            && matches!(
                m.body,
                Body::RecoveryResponse {
                    normal: false,
                    log_view,
                    head,
                    ..
                } if log_view == old_w && head == h
            )
    }));
    // X's anchoring superblock stored P's log_view (`old_w`), not `w + 1`.
    let anchor = g.nodes[&x]
        .sb_writes
        .iter()
        .find(|(s, _)| !s.recovering)
        .expect("anchor write");
    assert_eq!((anchor.0.view, anchor.0.voted_view), (old_w, w + 1));
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(x).hash_at(lsn), Some(hash));
    }
    g.commit_n(&ids, 2, "s2a-after");

    // --- 2b: X is old primary; P restarts into ViewChange(W') with primary_of(W') == P,
    //         so X leads W' + 1 holding P's log. ---
    let mut g2 = Net::pair(ids, 5, quick);
    assert!(g2.run_until(1_000, |g| g.settled(&ids)));
    let committed2 = g2.commit_n(&ids, 3, "s2b");
    let x2 = g2.primary(&ids).expect("primary");
    let p2 = if x2 == 11 { 22 } else { 11 };
    let old_w2 = g2.replica(x2).view();
    let rec2 = g2.replica(p2).members().record;

    // Crash both; restart P2 alone with voted_view = old_w2 + 1 (where primary_of == P2
    // so P2 hands off? Wait: set voted_view = old_w2 + 2 if primary_of(old_w2 + 1) == P2).
    // Restart P2 with voted_view = old_w2 (where primary_of == X2), so P2 sits in
    // ViewChange(old_w2). Then deliver a StartViewChange from P2's peer only in test
    // or restart P2 after booting into ViewChange(w_p) where primary_of(w_p) == P2:
    // booting P2 from `voted_view = old_w2` puts P2 in ViewChange(old_w2) with
    // `primary_of(old_w2) == X2`, so `primary_of(old_w2 + 1) == P2`; instead boot P2
    // from `voted_view = old_w2 + 1` where `Replica::new` raises P2? Even simpler:
    // hand P2 a `StartViewChange` for `w_vc = old_w2 + 1` (primary_of == P2) so P2
    // stays in `ViewChange(w_vc)` with `primary_of(w_vc) == P2` and `primary_of(w_vc + 1) == X2`!
    g2.crash(x2);
    let w_vc = old_w2 + 1;
    assert_eq!(rec2.members.primary_of(w_vc), p2);
    assert_eq!(rec2.members.primary_of(w_vc + 1), x2);
    g2.with(p2, |r, now, out| {
        r.receive(
            now,
            Message::in_epoch(CLUSTER, 0, x2, 0, 0, w_vc, Body::StartViewChange),
            out,
        );
    });
    g2.drain_disk(p2);
    assert_eq!(g2.replica(p2).role(), Role::ViewChange);
    assert_eq!(g2.replica(p2).view(), w_vc);
    assert_eq!(g2.replica(p2).log_view(), old_w2);

    g2.recording = true;
    g2.sent.clear();
    let started2 = g2.now;
    g2.lose_anchor_with_healing(x2, rec2, true);
    assert!(g2.run_until(500, |g| g.settled(&ids)));
    assert!(g2.now - started2 < g2.config(x2).election_timeout);
    assert_eq!(g2.replica(x2).view(), w_vc + 1);
    assert_eq!(
        g2.replica(x2).role(),
        Role::Primary,
        "X leads W' + 1 after copying P's log from ViewChange(W')"
    );
    assert_eq!(g2.replica(p2).role(), Role::Backup);
    assert_eq!(g2.replica(x2).counters().pre_votes, 0);
    assert_eq!(
        g2.replica(x2).members().mark,
        AreaMark::Mark(HealingMark {
            view: w_vc + 1,
            position: 3,
        })
    );
    for &(lsn, hash) in &committed2 {
        assert_eq!(g2.replica(x2).hash_at(lsn), Some(hash));
    }
    g2.commit_n(&ids, 2, "s2b-after");
}

/// Snapshot-backed copy in a two-member group while `P` is in `ViewChange`, and
/// replacement of stale extra/divergent batches previously held on `X`'s disk.
#[test]
fn pair_recovery_copies_via_snapshot_and_replaces_stale_local_tail() {
    // --- Part A: P released up to snapshot at 3, holds tail 4..=5 in ViewChange ---
    let ids = [1, 2];
    let mut g = Net::pair(ids, 6, quick);
    assert!(g.run_until(1_000, |g| g.settled(&ids)));
    let committed = g.commit_n(&ids, 5, "snap");
    let p = g.primary(&ids).expect("primary");
    let x = if p == 1 { 2 } else { 1 };
    let rec = g.replica(p).members().record;

    g.nodes
        .get_mut(&p)
        .expect("p")
        .store
        .snapshots
        .insert(3, Bytes::from_static(b"pair-snapshot-state-at-3"));
    g.with(p, |r, now, out| {
        r.snapshot_saved(Lsn(3));
        r.release(now, Lsn(3), out);
    });
    g.drain_disk(p);
    assert_eq!(g.replica(p).base(), Lsn(3));

    g.crash(x);
    assert!(g.run_until(400, |g| g.replica(p).role() == Role::ViewChange));
    g.lose_anchor_with_healing(x, rec, true);
    assert!(g.run_until(800, |g| g.settled(&ids)));
    assert_eq!(g.replica(x).base(), Lsn(3));
    assert_eq!(g.replica(x).head(), Lsn(5));
    for &(lsn, hash) in &committed[2..] {
        assert_eq!(g.replica(x).hash_at(lsn), Some(hash));
    }
    g.commit_n(&ids, 1, "snap-after");

    // --- Part B: X's disk retains stale divergent batch 4 and extra tail 5 ---
    let mut g2 = Net::pair(ids, 7, quick);
    assert!(g2.run_until(1_000, |g| g.settled(&ids)));
    let committed2 = g2.commit_n(&ids, 3, "tail");
    let p2 = g2.primary(&ids).expect("primary");
    let x2 = if p2 == 1 { 2 } else { 1 };
    let w2 = g2.replica(p2).view();
    let rec2 = g2.replica(p2).members().record;
    let h3 = committed2[2].1;

    // P2 has uncommitted batch 4 (`p2-four`) while X2 crashes with divergent 4 and extra 5.
    g2.cut(p2, x2, true);
    let _ = g2.submit(p2, b"p2-four").expect("submit on p2");
    g2.drain_disk(p2);
    let h4_p = g2.replica(p2).hash_at(Lsn(4)).expect("p2 hash 4");
    assert!(g2.run_until(400, |g| g.replica(p2).role() == Role::ViewChange));

    let (stale4, h4_stale) = ord_batch(4, w2, h3, b"x2-stale-four");
    let (stale5, _) = ord_batch(5, w2, h4_stale, b"x2-stale-five");
    g2.crash(x2);
    {
        let st = &mut g2.nodes.get_mut(&x2).expect("x2").store;
        st.batches.insert(4, stale4);
        st.batches.insert(5, stale5);
    }
    g2.cut(p2, x2, false);
    g2.lose_anchor_with_healing(x2, rec2, false);
    assert!(g2.run_until(800, |g| g.settled(&ids)));
    assert_eq!(g2.replica(x2).head(), Lsn(4));
    assert_eq!(g2.replica(x2).hash_at(Lsn(4)), Some(h4_p));
    assert!(
        !g2.nodes[&x2].store.batches.contains_key(&5),
        "extra stale tail batch must be truncated from disk"
    );
}

/// Whenever `P`'s log changes between `RecoveryResponse` and the copy (head
/// grows, header chain fails to link, `Repair` returns `None` below `first`,
/// or `P` leaves normal primary status), `X` drops the answer, draws a fresh
/// nonce, ignores stale old-nonce responses, and recovers on the new round.
#[test]
fn peer_log_changing_between_answer_and_copy_makes_recoverer_ask_again() {
    let members = addressed_members(&[(10, 0), (20, 0)]);
    let rec = GroupRecord::formation(members);
    let (b1, h1) = ord_batch(1, 2, 0, b"one");
    let (b2, h2) = ord_batch(2, 2, h1, b"two");
    let (b3, h3) = ord_batch(3, 2, h2, b"three");
    let (mh1, _) = check_replica_batch(&b1).expect("mh1");
    let (mh2, _) = check_replica_batch(&b2).expect("mh2");
    let (mh3, _) = check_replica_batch(&b3).expect("mh3");

    let boot_x = || {
        let store = Store {
            superblock: Some(SuperblockState {
                cluster_id: CLUSTER,
                recovering: true,
                ..SuperblockState::default()
            }),
            area: Some(
                GroupArea {
                    role: MemberRole::Member,
                    mark: AreaMark::Healing,
                    node: 10,
                    stint: 0,
                    record: rec.clone(),
                }
                .to_arc(),
            ),
            ..Store::default()
        };
        let mut cfg = Config::new(CLUSTER, 0, 10, 1, 77);
        quick(&mut cfg);
        let mut out = Vec::new();
        let r = Replica::new(cfg, store.boot(), 0, &mut out).expect("boots");
        let n0 = out
            .iter()
            .find_map(|o| match o {
                Output::Send { message, .. } => match message.body {
                    Body::Recovery { nonce } => Some(nonce),
                    _ => None,
                },
                _ => None,
            })
            .expect("initial recovery nonce");
        (r, store, n0)
    };
    let next_nonce = |out: &[Output]| -> Option<u64> {
        out.iter().find_map(|o| match o {
            Output::Send { message, .. } => match message.body {
                Body::Recovery { nonce } => Some(nonce),
                _ => None,
            },
            _ => None,
        })
    };

    // Case 1: P's head grows (2 -> 3) between RecoveryResponse and Headers.
    let (mut r, mut store, n1) = boot_x();
    let mut out = Vec::new();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            2,
            Body::RecoveryResponse {
                nonce: n1,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: 2,
                head_hash: h2,
            },
        ),
        &mut out,
    );
    assert!(out.iter().any(|o| matches!(
        o,
        Output::Send { to: 20, message } if matches!(message.body, Body::HeadersRequest { after: 0 })
    )));
    out.clear();
    r.receive(
        2 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            2,
            Body::Headers {
                normal: false,
                log_view: 2,
                head: 3,
                head_hash: h3,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![
                    MarkedHeader::plain(mh1),
                    MarkedHeader::plain(mh2),
                    MarkedHeader::plain(mh3),
                ],
            },
        ),
        &mut out,
    );
    let n2 = next_nonce(&out).expect("asks again with fresh nonce when head grew");
    assert_ne!(n2, n1);
    assert_eq!(r.role(), Role::Recovering);

    // Negative: a delayed RecoveryResponse carrying stale nonce `n1` is ignored.
    out.clear();
    r.receive(
        3 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            2,
            Body::RecoveryResponse {
                nonce: n1,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: 2,
                head_hash: h2,
            },
        ),
        &mut out,
    );
    assert!(out.is_empty(), "stale nonce response must be ignored");

    // Case 2: Headers fail to end at answered `head_hash` -> asks again (`n3 != n2`).
    r.receive(
        4 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            2,
            Body::RecoveryResponse {
                nonce: n2,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: 2,
                head_hash: h2 ^ 0xff,
            },
        ),
        &mut out,
    );
    out.clear();
    r.receive(
        5 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            2,
            Body::Headers {
                normal: false,
                log_view: 2,
                head: 2,
                head_hash: h2 ^ 0xff,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader::plain(mh1), MarkedHeader::plain(mh2)],
            },
        ),
        &mut out,
    );
    let n3 = next_nonce(&out).expect("asks again when headers do not end at head_hash");
    assert_ne!(n3, n2);
    assert_eq!(r.role(), Role::Recovering);

    // Case 3: Repair returns `frame: None` with `base < first` -> asks again (`n4 != n3`).
    out.clear();
    r.receive(
        6 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            2,
            Body::RecoveryResponse {
                nonce: n3,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: 2,
                head_hash: h2,
            },
        ),
        &mut out,
    );
    out.clear();
    r.receive(
        7 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            2,
            Body::Headers {
                normal: false,
                log_view: 2,
                head: 2,
                head_hash: h2,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader::plain(mh1), MarkedHeader::plain(mh2)],
            },
        ),
        &mut out,
    );
    out.clear();
    r.receive(
        8 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            2,
            Body::Repair {
                first: 2,
                hash: h2,
                base: 0,
                frame: None,
            },
        ),
        &mut out,
    );
    let n4 = next_nonce(&out).expect("asks again when peer drops advertised batch");
    assert_ne!(n4, n3);

    // Case 4: P answered as normal primary of view 3, then steps down to `normal: false`
    // in Headers -> asks again (`n5 != n4`).
    assert_eq!(rec.members.primary_of(3), 20);
    out.clear();
    r.receive(
        9 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            3,
            Body::RecoveryResponse {
                nonce: n4,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: true,
                log_view: 3,
                head_hash: h2,
            },
        ),
        &mut out,
    );
    out.clear();
    r.receive(
        10 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            3,
            Body::Headers {
                normal: false,
                log_view: 3,
                head: 2,
                head_hash: h2,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader::plain(mh1), MarkedHeader::plain(mh2)],
            },
        ),
        &mut out,
    );
    let n5 = next_nonce(&out).expect("asks again when normal primary steps down mid-copy");
    assert_ne!(n5, n4);

    // Complete recovery cleanly on round `n5` with honest log 1..=2.
    out.clear();
    r.receive(
        11 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            3,
            Body::RecoveryResponse {
                nonce: n5,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: 2,
                head_hash: h2,
            },
        ),
        &mut out,
    );
    out.clear();
    r.receive(
        12 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            3,
            Body::Headers {
                normal: false,
                log_view: 2,
                head: 2,
                head_hash: h2,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: vec![MarkedHeader::plain(mh1), MarkedHeader::plain(mh2)],
            },
        ),
        &mut out,
    );
    out.clear();
    r.receive(
        13 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            3,
            Body::Repair {
                first: 1,
                hash: h1,
                base: 0,
                frame: Some(b1),
            },
        ),
        &mut out,
    );
    r.receive(
        13 * MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            3,
            Body::Repair {
                first: 2,
                hash: h2,
                base: 0,
                frame: Some(b2),
            },
        ),
        &mut out,
    );
    let mut disk_q = VecDeque::new();
    for o in out.drain(..) {
        if let Output::Disk(op) = o {
            disk_q.push_back(op);
        }
    }
    let mut saw_svc4 = false;
    while let Some(op) = disk_q.pop_front() {
        let done = apply_op(&mut store, op);
        r.disk_done(14 * MS, done, &mut out);
        for o in out.drain(..) {
            match o {
                Output::Disk(next) => disk_q.push_back(next),
                Output::Send { to: 20, message }
                    if message.view == 4 && matches!(message.body, Body::StartViewChange) =>
                {
                    saw_svc4 = true;
                }
                _ => {}
            }
        }
    }
    assert!(
        saw_svc4,
        "X anchors and sends StartViewChange(4) on honest round"
    );
    assert_eq!(r.role(), Role::ViewChange);
    assert_eq!(r.view(), 4);
    assert_eq!(r.log_view(), 2);
}

/// Proof points 3 & 4: a late `Prepare` from `X`'s first life in view `W`
/// arriving at `P` after `X` anchored at `W + 1` (with `P`'s `log_view`) is
/// preserved when `P` receives it before joining `W + 1` (even when `X` leads
/// `W + 1`!), and dropped when it arrives after `P` enters `W + 1`.
#[test]
fn late_prepare_from_first_life_is_kept_before_view_change_and_dropped_after() {
    // --- Part A: P receives late Prepare(3, view W) before joining W + 1; P leads W + 1 ---
    let ids = [10, 20];
    let mut g = Net::pair(ids, 8, quick);
    assert!(g.run_until(1_000, |g| g.settled(&ids)));
    let committed = g.commit_n(&ids, 2, "prep");
    let x = g.primary(&ids).expect("primary");
    let p = if x == 10 { 20 } else { 10 };
    let w = g.replica(x).view();
    let h2 = committed[1].1;
    let rec = g.replica(p).members().record;

    // Craft the batch X's first life sent in view W (held back on the wire).
    let (late_frame, h3_late) = ord_batch(3, w, h2, b"first-life-late-prepare");
    let late_msg = Message::in_epoch(
        CLUSTER,
        0,
        x,
        0,
        0,
        w,
        Body::Prepare {
            commit: 2,
            commit_mem: 2,
            want: 0,
            frame: late_frame,
        },
    );

    // X loses disk and recovers up to the moment X anchors in ViewChange(W + 1).
    g.lose_anchor_with_healing(x, rec.clone(), true);
    assert!(g.run_until(200, |g| {
        g.replica(x).role() == Role::ViewChange && g.replica(x).view() == w + 1
    }));
    // Intercept X's queued StartViewChange(W + 1) so P receives the late Prepare first.
    let held_wire: Vec<_> = g.wire.drain(..).collect();
    assert_eq!(g.replica(p).view(), w);
    g.with(p, |r, now, out| r.receive(now, late_msg, out));
    g.drain_disk(p);
    assert_eq!(
        g.replica(p).head(),
        Lsn(3),
        "P accepts first life's view-W Prepare while still in W"
    );
    assert_eq!(g.replica(p).commit(), Lsn(2), "remains uncommitted");

    // Re-queue X's StartViewChange(W + 1) and settle: P's (w, 3) outranks X's (w, 2).
    g.wire.extend(held_wire);
    assert!(g.run_until(500, |g| g.settled(&ids)));
    assert_eq!(g.replica(p).view(), w + 1);
    assert_eq!(g.replica(x).head(), Lsn(3));
    assert_eq!(g.replica(x).hash_at(Lsn(3)), Some(h3_late));
    assert_eq!(g.replica(p).hash_at(Lsn(3)), Some(h3_late));

    // Negative: another delayed Prepare of view W arriving after P is in W + 1 is dropped.
    let (too_late, _) = ord_batch(4, w, h3_late, b"dropped-old-view");
    g.with(p, |r, now, out| {
        r.receive(
            now,
            Message::in_epoch(
                CLUSTER,
                0,
                x,
                0,
                0,
                w,
                Body::Prepare {
                    commit: 2,
                    commit_mem: 2,
                    want: 0,
                    frame: too_late,
                },
            ),
            out,
        );
    });
    g.drain_disk(p);
    assert_eq!(
        g.replica(p).head(),
        Lsn(3),
        "view-W Prepare dropped in W + 1"
    );

    // --- Part B: X itself is primary_of(W' + 1) and P has a longer log (w, 3) > (w, 2) ---
    let mut g2 = Net::pair(ids, 9, quick);
    assert!(g2.run_until(1_000, |g| g.settled(&ids)));
    let c2 = g2.commit_n(&ids, 2, "xlead");
    let x2 = g2.primary(&ids).expect("primary");
    let p2 = if x2 == 10 { 20 } else { 10 };
    let w2 = g2.replica(x2).view();
    let h2_b = c2[1].1;
    let rec2 = g2.replica(p2).members().record;
    let (late_b, h3_b) = ord_batch(3, w2, h2_b, b"first-life-for-x-lead");

    // Put P2 in ViewChange(w2 + 1) (primary_of == p2), so X2 becomes primary_of(w2 + 2).
    // First have X2 copy (log_view = w2, head = 2) and anchor at voted_view = w2 + 2.
    g2.crash(x2);
    let w_vc = w2 + 1;
    assert_eq!(rec2.members.primary_of(w_vc), p2);
    assert_eq!(rec2.members.primary_of(w_vc + 1), x2);
    g2.with(p2, |r, now, out| {
        r.receive(
            now,
            Message::in_epoch(CLUSTER, 0, x2, 0, 0, w_vc, Body::StartViewChange),
            out,
        );
    });
    g2.drain_disk(p2);
    g2.lose_anchor_with_healing(x2, rec2, true);
    assert!(g2.run_until(200, |g| {
        g.replica(x2).role() == Role::ViewChange && g.replica(x2).view() == w_vc + 1
    }));
    let held2: Vec<_> = g2.wire.drain(..).collect();

    // Give P2 the additional committed-less batch 3 in view w2 (rebooting P2's store
    // with batch 3 intact in log_view = w2, voted_view = w_vc) before W_vc + 1 forms.
    g2.crash(p2);
    g2.nodes
        .get_mut(&p2)
        .expect("p2")
        .store
        .batches
        .insert(3, late_b);
    g2.start(p2);
    g2.drain_disk(p2);
    // Rebooting P2 from voted_view = w_vc (primary_of == p2) raises P2 to w_vc + 1 directly,
    // keeping log_view = w2 and head = 3.
    assert_eq!(g2.replica(p2).view(), w_vc + 1);
    assert_eq!(g2.replica(p2).log_view(), w2);
    assert_eq!(g2.replica(p2).head(), Lsn(3));
    assert_eq!(g2.replica(x2).log_view(), w2);
    assert_eq!(g2.replica(x2).head(), Lsn(2));

    g2.wire.extend(held2);
    assert!(g2.run_until(500, |g| g.settled(&ids)));
    assert_eq!(g2.replica(x2).role(), Role::Primary);
    assert_eq!(g2.replica(x2).view(), w_vc + 1);
    assert_eq!(
        g2.replica(x2).hash_at(Lsn(3)),
        Some(h3_b),
        "X as new primary must choose P's longer log (w2, 3) over its own (w2, 2)"
    );
}

/// Simultaneous loss of both anchors stops the pair and reports why on both
/// members; recovery at `LAST_VIEW` in branch 2 also stays unanchored and says why.
#[test]
fn both_without_anchor_and_last_view_branch_two_stop_and_report_reason() {
    let ids = [10, 20];
    let members = addressed_members(&[(10, 0), (20, 0)]);
    let rec = GroupRecord::formation(members);
    let mut g = Net::pair(ids, 10, quick);
    g.lose_anchor_with_healing(10, rec.clone(), true);
    g.lose_anchor_with_healing(20, rec.clone(), true);
    g.recording = true;
    g.sent.clear();
    g.run(400);

    for id in ids {
        let r = g.replica(id);
        assert_eq!(r.role(), Role::Recovering);
        let reason = r.wait_reason().expect("reports why pair is stopped");
        assert!(
            reason.contains("two-member") && reason.contains("anchor"),
            "unexpected wait_reason on node {id}: {reason}"
        );
        assert_eq!(r.members().wait_reason, Some(reason));
    }
    assert!(
        g.sent
            .iter()
            .all(|(_, _, _, m)| matches!(m.body, Body::Recovery { .. })),
        "two unanchored peers must only exchange Recovery messages"
    );

    // Branch 2 at LAST_VIEW cannot raise to LAST_VIEW + 1 and reports wait_reason.
    let store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::Healing,
                node: 10,
                stint: 0,
                record: rec,
            }
            .to_arc(),
        ),
        ..Store::default()
    };
    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 88);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, store.boot(), 0, &mut out).expect("boots");
    let nonce = out
        .iter()
        .find_map(|o| match o {
            Output::Send { message, .. } => match message.body {
                Body::Recovery { nonce } => Some(nonce),
                _ => None,
            },
            _ => None,
        })
        .expect("nonce");
    out.clear();
    r.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            0,
            0,
            LAST_VIEW,
            Body::RecoveryResponse {
                nonce,
                commit: 0,
                head: 0,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: LAST_VIEW,
                head_hash: 0,
            },
        ),
        &mut out,
    );
    assert_eq!(r.role(), Role::Recovering);
    assert!(
        r.wait_reason().is_some_and(|s| s.contains("last view")),
        "expected last-view wait_reason, got {:?}",
        r.wait_reason()
    );
    assert!(
        !out.iter().any(|o| matches!(
            o,
            Output::Disk(DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _))
        )),
        "must not write an anchoring superblock above LAST_VIEW"
    );
}

/// Proof point 1 & 2 negative checks:
/// - Delayed `PrepareOk` from `X`'s first life (old round) commits nothing on `P`.
/// - Malformed `RecoveryResponse` frames are rejected with `anomalies += 1`.
/// - Three-member groups and learners still ignore `normal: false` answers and
///   refuse to answer `Recovery` in `ViewChange`.
#[test]
fn proof_points_negative_stale_ack_malformed_answers_and_scope_limits() {
    // 1. Stale first-life PrepareOk (old round) after Recovery does not commit.
    let ids = [10, 20];
    let mut g = Net::pair(ids, 11, quick);
    assert!(g.run_until(1_000, |g| g.settled(&ids)));
    g.commit_n(&ids, 1, "base");
    let p = g.primary(&ids).expect("primary");
    let x = if p == 10 { 20 } else { 10 };
    let w = g.replica(p).view();

    g.cut(p, x, true);
    let lsn2 = g.submit(p, b"uncommitted").expect("submit");
    g.drain_disk(p);
    let h2 = g.replica(p).hash_at(lsn2).expect("h2");
    assert_eq!(g.replica(p).commit(), Lsn(1));

    // P hears X's Recovery request -> resets acks[x] and bumps recovered[x].
    g.with(p, |r, now, out| {
        r.receive(
            now,
            Message::in_epoch(CLUSTER, 0, x, 0, 0, 0, Body::Recovery { nonce: 42 }),
            out,
        );
    });
    // Now a delayed PrepareOk from X's first life (round 0) arrives: must NOT commit lsn2.
    g.with(p, |r, now, out| {
        r.receive(
            now,
            Message::in_epoch(
                CLUSTER,
                0,
                x,
                0,
                0,
                w,
                Body::PrepareOk {
                    head: lsn2.0,
                    hash: h2,
                    round: 0,
                    lease: 0,
                    memory: lsn2.0,
                    memory_hash: h2,
                    low_water: 0,
                    store: StorePosition::NONE,
                },
            ),
            out,
        );
    });
    assert_eq!(
        g.replica(p).commit(),
        Lsn(1),
        "stale PrepareOk from X's first life must not commit"
    );

    // 2. Malformed RecoveryResponse frames on an epoch-1 pair are rejected with anomaly.
    let m2 = addressed_members(&[(10, 0), (20, 0)]);
    let rec1 = GroupRecord {
        epoch: 1,
        q: 2,
        hash: 0xabc,
        first_view: 4,
        members: m2,
    };
    let store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::Healing,
                node: 10,
                stint: 0,
                record: rec1.clone(),
            }
            .to_arc(),
        ),
        ..Store::default()
    };
    let mut cfg = Config::new(CLUSTER, 0, 10, 1, 91);
    quick(&mut cfg);
    let mut out = Vec::new();
    let mut r = Replica::new(cfg, store.boot(), 0, &mut out).expect("boots");
    let nonce = out
        .iter()
        .find_map(|o| match o {
            Output::Send { message, .. } => match message.body {
                Body::Recovery { nonce } => Some(nonce),
                _ => None,
            },
            _ => None,
        })
        .expect("nonce");
    let bad_cases = [
        // log_view < first_view
        (5u64, false, 3u64, 2u64, 2u64, 0xabc),
        // log_view > view
        (5, false, 6, 2, 2, 0xabc),
        // commit > head
        (5, false, 5, 3, 2, 0xabc),
        // head < record.q
        (5, false, 5, 1, 1, 0xabc),
        // commit < record.q
        (5, false, 5, 1, 2, 0xabc),
        // normal primary with log_view != view (primary_of(5) == 20)
        (5, true, 4, 2, 2, 0xabc),
    ];
    for (view, normal, log_view, commit, head, head_hash) in bad_cases {
        let before = r.counters().anomalies;
        out.clear();
        r.receive(
            MS,
            Message::in_epoch(
                CLUSTER,
                0,
                20,
                1,
                0,
                view,
                Body::RecoveryResponse {
                    nonce,
                    commit,
                    head,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal,
                    log_view,
                    head_hash,
                },
            ),
            &mut out,
        );
        assert_eq!(r.counters().anomalies, before + 1);
        assert_eq!(r.role(), Role::Recovering);
        assert!(out.is_empty());
    }

    // 3. Scope limit: n = 3 does NOT answer Recovery in ViewChange, and a Learner
    //    following a 2-node group ignores `normal: false`.
    let m3 = addressed_members(&[(0, 0), (1, 0), (2, 0)]);
    let mut g3 = Net::from_record(&[0, 1, 2], GroupRecord::formation(m3), 12, quick);
    assert_eq!(g3.replica(0).role(), Role::ViewChange);
    g3.drain_disk(0);
    g3.recording = true;
    g3.sent.clear();
    g3.with(0, |r, now, out| {
        r.receive(
            now,
            Message::in_epoch(CLUSTER, 0, 1, 0, 0, 0, Body::Recovery { nonce: 777 }),
            out,
        );
    });
    assert!(
        !g3.sent
            .iter()
            .any(|(_, from, _, m)| *from == 0 && matches!(m.body, Body::RecoveryResponse { .. })),
        "3-member replica in ViewChange must not answer Recovery"
    );

    let lstore = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            recovering: true,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea::new_learner(99, 55, rec1)
                .expect("learner area")
                .to_arc(),
        ),
        ..Store::default()
    };
    let mut lcfg = Config::new(CLUSTER, 0, 99, 1, 92);
    quick(&mut lcfg);
    let mut lout = Vec::new();
    let mut lr = Replica::new(lcfg, lstore.boot(), 0, &mut lout).expect("learner boots");
    let lnonce = lout
        .iter()
        .find_map(|o| match o {
            Output::Send { message, .. } => match message.body {
                Body::Recovery { nonce } => Some(nonce),
                _ => None,
            },
            _ => None,
        })
        .expect("learner nonce");
    lout.clear();
    lr.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            1,
            0,
            5,
            Body::RecoveryResponse {
                nonce: lnonce,
                commit: 2,
                head: 2,
                incarnation: 0,
                incarnation_at: 0,
                normal: false,
                log_view: 5,
                head_hash: 0xabc,
            },
        ),
        &mut lout,
    );
    assert_eq!(lr.role(), Role::Recovering);
    assert!(
        lout.is_empty(),
        "learner must ignore ViewChange RecoveryResponse"
    );
}

/// End-to-end formation-hint recovery in an epoch-1 two-member group created
/// by removing one member from `[10, 20, 30]`: member `10` loses its entire
/// disk (`superblock = None, area = None`), learns epoch 1 via notice while
/// `20` is in `ViewChange`, completes two-member recovery with branch-2 mark
/// `(W + 1, h)`, and rejects an epoch-2 entry of view `W` at `<= h` via R10
/// while adopting an entry of view `W + 1` via R4.
#[test]
fn formation_hint_lost_disk_in_removed_pair_recovers_and_enforces_w_plus_one_mark() {
    let form_ids = [10, 20, 30];
    let form_members = addressed_members(&[(10, 0), (20, 0), (30, 0)]);
    let mut g = Net::from_record(
        &form_ids,
        GroupRecord::formation(form_members.clone()),
        13,
        quick,
    );
    for &id in &form_ids {
        g.nodes.get_mut(&id).expect("node").formation_hint = Some(form_members.as_slice().to_vec());
    }
    assert!(g.run_until(1_000, |g| g.settled(&form_ids)));
    g.commit_n(&form_ids, 2, "pre-rm");

    // Remove node 30 -> epoch 1 pair [10, 20].
    let p0 = g.primary(&form_ids).expect("primary");
    g.with(p0, |r, now, out| {
        let _ = r.change(now, MemberChange::Remove { node: 30, stint: 0 }, 0, out);
    });
    assert!(g.run_until(500, |g| !g.nodes[&p0].hand_outs.is_empty()));
    let body = g.nodes.get_mut(&p0).expect("p0").hand_outs.remove(0);
    let mut rec_bytes = Vec::new();
    put_group_record(&mut rec_bytes, Timestamp(500), &body).expect("group record");
    g.with(p0, |r, _, out| {
        r.submit_change(&rec_bytes, out).expect("submit_change");
    });
    let pair = [10, 20];
    assert!(g.run_until(1_000, |g| {
        g.settled(&pair) && g.replica(10).epoch() == 1 && g.replica(20).epoch() == 1
    }));
    g.crash(30);
    let committed = g.commit_n(&pair, 2, "ep1");
    let h = g.replica(20).head().0;

    // Wipe node 10 completely (no superblock, no area, no batches); wait for node 20
    // to enter ViewChange if it was primary, or remain normal backup if 10 was primary.
    g.crash(10);
    {
        let st = &mut g.nodes.get_mut(&10).expect("10").store;
        st.superblock = None;
        st.area = None;
        st.batches.clear();
        st.snapshots.clear();
    }
    if g.replica(20).role() == Role::Primary {
        assert!(g.run_until(400, |g| g.replica(20).role() == Role::ViewChange));
    }
    let w = g.replica(20).view();
    g.start(10);
    assert!(g.run_until(1_000, |g| g.settled(&pair)));
    assert_eq!(g.replica(10).epoch(), 1);
    assert_eq!(g.replica(10).view(), w + 1);
    let mark = HealingMark {
        view: w + 1,
        position: h,
    };
    assert_eq!(g.replica(10).members().mark, AreaMark::Mark(mark));
    for &(lsn, hash) in &committed {
        assert_eq!(g.replica(10).hash_at(lsn), Some(hash));
    }

    // Exercise the live R10 boundary on an epoch-2 notice at `pos = h`:
    // with `batch_view == w < mark.view (w + 1)`, the replica MUST enter epoch 2
    // via R10 (Recovering, view 0) rather than adopting by R4.
    let ep1_rec = g.replica(10).members().record;
    let m_next = addressed_members(&[(10, 0), (20, 0), (40, 1)]);
    let fv_low = compute_first_view(&ep1_rec.members, &m_next, 20, w).expect("fv");
    let low_body = EntryBody {
        kind: ChangeKind::Add,
        epoch: 2,
        first_view: fv_low,
        members: m_next,
    };
    let mut ebuf = Vec::new();
    let parent = g.replica(10).hash_at(Lsn(h - 1)).expect("parent");
    let eh = encode_group_entry_batch(&mut ebuf, h, w, parent, Timestamp(900), &low_body)
        .expect("encode entry");
    let low_frame = Bytes::from(ebuf);
    let low_rec = low_body.into_record(h, eh);
    let mut probe_store = Store {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            view: w,
            voted_view: w + 1,
            commit_lsn: Lsn(h - 1),
            commit_chain_hash: parent,
            ..SuperblockState::default()
        }),
        area: Some(
            GroupArea {
                role: MemberRole::Member,
                mark: AreaMark::Mark(mark),
                node: 10,
                stint: 0,
                record: ep1_rec,
            }
            .to_arc(),
        ),
        ..Store::default()
    };
    for (&first, frame) in &g.nodes[&10].store.batches {
        if first < h {
            probe_store.batches.insert(first, frame.clone());
        }
    }
    probe_store.batches.insert(h, low_frame);
    let mut pcfg = Config::new(CLUSTER, 0, 10, 1, 93);
    quick(&mut pcfg);
    let mut pout = Vec::new();
    let mut pr = Replica::new(pcfg, probe_store.boot(), 0, &mut pout).expect("probe boots");
    pout.clear();
    pr.receive(
        MS,
        Message::in_epoch(
            CLUSTER,
            0,
            20,
            2,
            0,
            fv_low,
            Body::Epoch {
                record: low_rec.to_bytes(),
            },
        ),
        &mut pout,
    );
    assert_eq!(pr.epoch(), 2);
    assert_eq!(
        pr.role(),
        Role::Recovering,
        "batch_view W at pos h must NOT pass branch-2 mark (W + 1, h); must enter via R10"
    );
    assert_eq!(pr.view(), 0);
    assert!(!mark.passes(w, h));
    assert!(mark.passes(w + 1, h));

    // An actual new change at position `h + 1` in view `w + 1` adopts by R4 and clears mark.
    let p_cur = g.primary(&pair).expect("primary");
    g.with(p_cur, |r, now, out| {
        let _ = r.change(
            now,
            MemberChange::NewAddress {
                node: 20,
                stint: 0,
                addresses: vec![
                    MemberAddress::new(AddressUse::Peer, "127.0.0.1:19020".to_string())
                        .expect("addr"),
                ],
            },
            0,
            out,
        );
    });
    assert!(g.run_until(500, |g| !g.nodes[&p_cur].hand_outs.is_empty()));
    let b2 = g.nodes.get_mut(&p_cur).expect("p_cur").hand_outs.remove(0);
    let mut rb2 = Vec::new();
    put_group_record(&mut rb2, Timestamp(950), &b2).expect("group record");
    g.with(p_cur, |r, _, out| {
        r.submit_change(&rb2, out).expect("submit_change");
    });
    assert!(g.run_until(1_000, |g| {
        g.settled(&pair) && g.replica(10).epoch() == 2 && g.replica(20).epoch() == 2
    }));
    assert_eq!(
        g.replica(10).members().mark,
        AreaMark::None,
        "R4 adoption past mark clears HealingMark"
    );
}

/// Replicated-memory recovery compatibility in a two-member group:
/// - Positive: when X loses its disk (`lost_memory = true`) while P kept its
///   memory (`k = 2 - 2 + 1 = 1`), Schedule 2 completes `W + 1` and clears
///   X's `lost_memory` once durable.
/// - Negative: when P also restarted exposed (`lost_memory = true`), `k = 1`
///   is unmet and the view change waits (`view_waiting_for_kept`).
#[test]
fn pair_recovery_preserves_replicated_memory_k_rule() {
    let ids = [10, 20];
    let mut g = Net::pair(ids, 14, quick_memory);
    assert!(g.run_until(1_000, |g| g.settled(&ids)));
    let p = g.primary(&ids).expect("primary");
    let x = if p == 10 { 20 } else { 10 };

    // Submit with Promise::Replicated so both members expose q_rec = 2.
    let recs = make_records(b"mem-expose");
    g.with(p, |r, _, out| {
        r.submit_with_promise(&recs, Promise::Replicated, out)
            .expect("submit");
    });
    assert!(g.run_until(500, |g| {
        g.settled(&ids) && g.replica(p).exposed() && g.replica(p).q_rec() == 2
    }));
    let rec = g.replica(p).members().record;

    // Positive: X loses disk (`lost_memory = true`), P stays up (`lost_memory = false`).
    g.crash(x);
    assert!(g.run_until(400, |g| g.replica(p).role() == Role::ViewChange));
    g.lose_anchor_with_healing(x, rec.clone(), true);
    assert!(g.replica(x).lost_memory());
    assert!(!g.replica(p).lost_memory());
    assert!(g.run_until(800, |g| g.settled(&ids)));
    assert!(
        !g.replica(x).lost_memory(),
        "cleared once caught up durably"
    );

    // Negative: both X (lost disk) and P (restarted with `exposed = true`) lost memory.
    let p2 = g.primary(&ids).expect("primary");
    let x2 = if p2 == 10 { 20 } else { 10 };
    let recs2 = make_records(b"mem-expose-2");
    g.with(p2, |r, _, out| {
        r.submit_with_promise(&recs2, Promise::Replicated, out)
            .expect("submit");
    });
    assert!(g.run_until(500, |g| g.settled(&ids) && g.replica(p2).exposed()));
    g.crash(p2);
    g.crash(x2);
    g.start(p2);
    assert!(g.replica(p2).lost_memory());
    assert!(g.replica(p2).exposed());
    g.lose_anchor_with_healing(x2, rec, true);
    assert!(g.replica(x2).lost_memory());
    g.run(300);
    assert!(
        g.primary(&ids).is_none(),
        "must not elect when both members lost volatile memory (`k = 1`)"
    );
    assert!(
        g.replica(p2).view_waiting_for_kept() || g.replica(x2).view_waiting_for_kept(),
        "collector must report waiting for kept-memory replicas"
    );
    assert_eq!(
        g.replica(x2).role(),
        Role::Recovering,
        "recoverer must not anchor from an exposed peer that lost volatile memory"
    );

    // Restarting `x2` must not clear `lost_memory` via an unexposed anchor written
    // during pair recovery: `x2` stays unanchored and no primary can be elected.
    g.crash(x2);
    g.start(x2);
    g.run(300);
    assert!(
        g.primary(&ids).is_none(),
        "restarting the recoverer must still not elect when both members lost memory"
    );
    assert!(
        g.replica(p2).view_waiting_for_kept() || g.replica(x2).view_waiting_for_kept(),
        "waiting for kept-memory replicas must persist across recoverer restart"
    );
    assert_eq!(g.replica(x2).role(), Role::Recovering);
    assert!(g.replica(x2).lost_memory());
}

/// Regression: an unexposed peer that still carries `lost_memory` after a
/// distrusting-boot branch-2 recovery (before returning to normal status) must
/// refuse an overlapping pair recovery so the second peer stays unanchored
/// across restarts rather than minting a trusted unexposed anchor or spinning
/// views indefinitely waiting on kept-memory replicas.
#[test]
fn unexposed_distrusting_boot_peer_refuses_overlapping_pair_recovery() {
    let ids = [10, 20];
    let mut g = Net::pair(ids, 15, quick);
    assert!(g.run_until(1_000, |g| g.settled(&ids)));
    g.commit_n(&ids, 2, "overlap");
    let p = g.primary(&ids).expect("primary");
    let a = if p == 10 { 20 } else { 10 };
    let rec = g.replica(p).members().record;

    // Put `p` in ViewChange, then recover `a` from an empty anchor via branch 2.
    g.crash(a);
    assert!(g.run_until(400, |g| g.replica(p).role() == Role::ViewChange));
    g.lose_anchor_with_healing(a, rec.clone(), true);
    assert!(g.run_until(400, |g| {
        g.replica(a).is_anchored() && g.replica(a).role() == Role::ViewChange
    }));
    assert!(g.replica(a).lost_memory());
    assert!(!g.replica(a).exposed());
    let vc_view = g.replica(a).view();

    // `p` loses its anchor before `a` exits ViewChange and clears `lost_memory`.
    g.lose_anchor_with_healing(p, rec, true);
    g.run(300);
    assert!(
        g.primary(&ids).is_none(),
        "must not elect when both members lost memory via overlapping recovery"
    );
    assert!(
        g.replica(a).view_waiting_for_kept(),
        "unexposed memory-lost peer must note waiting for kept-memory replicas"
    );
    assert_eq!(
        g.replica(a).view(),
        vc_view,
        "peer must not spin views while refusing overlapping recovery"
    );
    assert_eq!(g.replica(p).role(), Role::Recovering);
    assert!(!g.replica(p).is_anchored());

    // Restarting `p` must keep it unanchored and prevent any kept-memory bypass.
    g.crash(p);
    g.start(p);
    g.run(300);
    assert!(g.primary(&ids).is_none());
    assert!(g.replica(a).view_waiting_for_kept());
    assert_eq!(g.replica(a).view(), vc_view);
    assert_eq!(g.replica(p).role(), Role::Recovering);
    assert!(!g.replica(p).is_anchored());
    assert!(g.replica(p).lost_memory());
}
