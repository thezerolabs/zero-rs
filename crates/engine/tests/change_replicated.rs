//! End-to-end integration tests wiring real `Engine`, `Member`, `ReplicatedLog`,
//! `Feed`, and `Replica` instances across membership changes, `check_log_kind`
//! conformance for both single-node and replicated logs, `Durability::Relaxed`
//! gating of membership adoption and `Feed::settle_at`, and step-down after
//! `Engine::change` returns `Ok(at)`.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zero_rs_engine::{Caller, Core, Durability, EngineConfig, Member, Outcome};
use zr_cluster::{
    AddressUse, Boot, ChangeAccepted, Config, DEFAULT_CHANGE_HOLD, DiskDone, DiskOp, Found,
    GroupArea, Member as ClusterMember, MemberAddress, MemberChange, MemberRole, Members, Message,
    OpenReader, Output, ReadPoint, Replica, Role, check_replica_batch, decode_replica_batch_header,
    replicated,
};
use zr_core::record::{RecordView, put_group_record};
use zr_core::{Log, LogError, LogReader, Lsn, Position, Records, RefusalCode, Timestamp};
use zr_testkit::ledger::{Balance, Command, Ledger};
use zr_testkit::{LogKind, MemLog, check_log_kind};
use zr_wal::SuperblockState;
use zr_wal::batch::batch_records;

const CLUSTER: u64 = 17;
const MS: u64 = 1_000_000;

type Batches = Arc<Mutex<BTreeMap<u64, Bytes>>>;
type Out = Outcome<Ledger>;

struct ReplicaStoreReader(Batches);

impl LogReader for ReplicaStoreReader {
    fn last(&self) -> Lsn {
        let batches = self.0.lock().unwrap();
        batches
            .values()
            .next_back()
            .and_then(|b| decode_replica_batch_header(b).ok())
            .map_or(Lsn::ZERO, |(h, _)| h.last())
    }

    fn read(
        &mut self,
        from: Lsn,
        max: usize,
        visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        let batches = self.0.lock().unwrap().clone();
        let mut at = from;
        let mut count = 0;
        while count < max {
            let Some((&first, bytes)) = batches.range(..=at.0).next_back() else {
                break;
            };
            let (h, _) = check_replica_batch(bytes).map_err(|e| LogError::Corrupt {
                lsn: Lsn(first),
                detail: e.to_string(),
            })?;
            if h.last() < at {
                break;
            }
            for (k, record) in batch_records(bytes).enumerate() {
                let lsn = Lsn(first + k as u64);
                if lsn < at {
                    continue;
                }
                if count == max {
                    return Ok(at);
                }
                visit(lsn, record)?;
                at = lsn.next();
                count += 1;
            }
        }
        Ok(at)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

fn quick(c: &mut Config) {
    c.heartbeat = 10 * MS;
    c.election_timeout = 80 * MS;
    c.request_timeout = 20 * MS;
    c.scrub_interval = 0;
}

fn cmember(node: u16, stint: u64) -> ClusterMember {
    ClusterMember {
        node,
        stint,
        addresses: vec![
            MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 8200 + node)).unwrap(),
        ],
    }
}

fn accepted(lsn: u64, balance: u64) -> Out {
    Outcome::Accepted {
        position: Position {
            partition: 0,
            lsn: Lsn(lsn),
        },
        reply: Balance(balance),
        duplicate: false,
    }
}

struct Peer {
    replica: Replica,
    member: Member<Ledger, u64>,
    batches: Batches,
    pending: VecDeque<DiskOp>,
    hold_disk: bool,
    outcomes: Vec<(u64, Out)>,
    members_events: Vec<(u32, MemberRole)>,
}

struct Cluster {
    now: u64,
    peers: BTreeMap<u16, Peer>,
    wire: VecDeque<(u16, Message)>,
    down: std::collections::BTreeSet<u16>,
    cut: std::collections::BTreeSet<(u16, u16)>,
    engine_cfg: EngineConfig,
}

impl Cluster {
    fn new(ids: &[u16], engine_cfg: EngineConfig) -> Self {
        let list = Members::from_vec(ids.iter().map(|&n| cmember(n, 0)).collect()).unwrap();
        let mut c = Self {
            now: 100 * MS,
            peers: BTreeMap::new(),
            wire: VecDeque::new(),
            down: std::collections::BTreeSet::new(),
            cut: std::collections::BTreeSet::new(),
            engine_cfg: engine_cfg.clone(),
        };
        for &id in ids {
            let mut cfg = Config::new(CLUSTER, 0, id, ids.len() as u16, 1 + u64::from(id));
            cfg.members = Some(list.as_slice().to_vec());
            quick(&mut cfg);
            let sb = SuperblockState {
                cluster_id: CLUSTER,
                ..SuperblockState::default()
            };
            let boot = Boot {
                superblock: Some(sb),
                area: None,
                batches: Vec::<Found>::new(),
                repairs: true,
            };
            let mut out = Vec::new();
            let replica = Replica::new(cfg, boot, c.now, &mut out).unwrap();
            let batches: Batches = Arc::default();
            let r = batches.clone();
            let open: OpenReader =
                Arc::new(move || Ok(Box::new(ReplicaStoreReader(r.clone())) as Box<dyn LogReader>));
            let mut member = Member::new(engine_cfg.clone(), ReadPoint::new(), open);
            member.set_time(Timestamp(c.now));
            c.peers.insert(
                id,
                Peer {
                    replica,
                    member,
                    batches,
                    pending: VecDeque::new(),
                    hold_disk: false,
                    outcomes: Vec::new(),
                    members_events: Vec::new(),
                },
            );
            c.after(id, out);
        }
        c.settle(120);
        c
    }

    fn join_learner(&mut self, id: u16, stint: u64, from: u16) {
        let rec = self.peers[&from].replica.group_record().clone();
        let mut cfg = Config::new(CLUSTER, 0, id, 1, 50 + u64::from(id));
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
                area: Some(area),
                batches: Vec::new(),
                repairs: true,
            },
            self.now,
            &mut out,
        )
        .unwrap();
        let batches: Batches = Arc::default();
        let r = batches.clone();
        let open: OpenReader =
            Arc::new(move || Ok(Box::new(ReplicaStoreReader(r.clone())) as Box<dyn LogReader>));
        let mut member = Member::new(self.engine_cfg.clone(), ReadPoint::new(), open);
        member.set_time(Timestamp(self.now));
        self.peers.insert(
            id,
            Peer {
                replica,
                member,
                batches,
                pending: VecDeque::new(),
                hold_disk: false,
                outcomes: Vec::new(),
                members_events: Vec::new(),
            },
        );
        self.after(id, out);
    }

    fn after(&mut self, id: u16, mut out: Vec<Output>) {
        let peer = self.peers.get_mut(&id).unwrap();
        peer.member.set_time(Timestamp(self.now));
        peer.member
            .after(&mut peer.replica, &mut out, &mut |_, _| {});
        while let Some(o) = peer.member.next_outcome() {
            peer.outcomes.push(o);
        }
        for o in out {
            match o {
                Output::Disk(op) => peer.pending.push_back(op),
                Output::Send { to, message } => {
                    if !self.down.contains(&id)
                        && !self.down.contains(&to)
                        && !self.cut.contains(&(id, to))
                    {
                        self.wire.push_back((to, message));
                    }
                }
                Output::Members { epoch, role, .. } => peer.members_events.push((epoch, role)),
                _ => {}
            }
        }
    }

    fn promote_primary(&mut self) -> u16 {
        let p = self.primary().expect("primary");
        let peer = self.peers.get_mut(&p).unwrap();
        if peer.member.wants_core(&peer.replica).is_some() {
            let core = Core::new(Arc::new(Ledger), 0, 1000, 1 << 20);
            assert!(peer.member.promote(&peer.replica, core, ()).unwrap());
        }
        p
    }

    fn flush_disk_one(&mut self, id: u16) -> bool {
        if self.down.contains(&id) {
            return false;
        }
        let op = {
            let peer = self.peers.get_mut(&id).unwrap();
            if peer.hold_disk {
                return false;
            }
            let Some(op) = peer.pending.pop_front() else {
                return false;
            };
            op
        };
        let done = {
            let peer = self.peers.get_mut(&id).unwrap();
            let mut batches = peer.batches.lock().unwrap();
            match op {
                DiskOp::Append { first, frame }
                | DiskOp::Replace { first, frame }
                | DiskOp::Overwrite { first, frame } => {
                    batches.insert(first, frame);
                    DiskDone::Done
                }
                DiskOp::Truncate { after } => {
                    let _ = batches.split_off(&(after + 1));
                    DiskDone::Done
                }
                DiskOp::Remove { first, last } => {
                    batches.retain(|at, _| !(first..=last).contains(at));
                    DiskDone::Done
                }
                DiskOp::Read { first } => DiskDone::Read(batches.get(&first).cloned()),
                DiskOp::Release { upto } => {
                    *batches = batches.split_off(&(upto + 1));
                    DiskDone::Done
                }
                DiskOp::Superblock(_) | DiskOp::SuperblockWithArea(_, _) => DiskDone::Done,
                DiskOp::SnapRead { .. } => DiskDone::Chunk {
                    total: 0,
                    bytes: Bytes::new(),
                },
                DiskOp::SnapWrite { .. } | DiskOp::SnapInstall { .. } => DiskDone::Done,
            }
        };
        let mut out = Vec::new();
        self.peers
            .get_mut(&id)
            .unwrap()
            .replica
            .disk_done(self.now, done, &mut out);
        self.after(id, out);
        true
    }

    fn drain(&mut self, max_steps: usize) {
        let mut steps = 0;
        while steps < max_steps {
            let mut moved = false;
            let ids: Vec<u16> = self.peers.keys().copied().collect();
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
                    && self.peers.contains_key(&to)
                {
                    let mut out = Vec::new();
                    self.peers
                        .get_mut(&to)
                        .unwrap()
                        .replica
                        .receive(self.now, msg, &mut out);
                    self.after(to, out);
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
        let ids: Vec<u16> = self.peers.keys().copied().collect();
        for id in ids {
            if self.down.contains(&id) {
                continue;
            }
            let mut out = Vec::new();
            self.peers
                .get_mut(&id)
                .unwrap()
                .replica
                .tick(self.now, &mut out);
            self.after(id, out);
        }
        self.drain(1_500);
    }

    fn settle(&mut self, ticks: usize) {
        self.drain(1_500);
        for _ in 0..ticks {
            self.step_ms(5);
        }
    }

    fn primary(&self) -> Option<u16> {
        let mut best: Option<(u32, u64, u16)> = None;
        for (&id, p) in &self.peers {
            if self.down.contains(&id) {
                continue;
            }
            if p.replica.role() == Role::Primary {
                let k = (p.replica.epoch(), p.replica.view(), id);
                if best.is_none_or(|b| k > b) {
                    best = Some(k);
                }
            }
        }
        best.map(|(_, _, id)| id)
    }

    fn deposit(&mut self, id: u16, tok: u64, key: &[u8], amount: u64) {
        self.peers.get_mut(&id).unwrap().member.command(
            tok,
            &Caller::key(key),
            None,
            Command::Deposit(amount),
        );
        self.after(id, Vec::new());
    }

    fn isolate(&mut self, a: &[u16], b: &[u16]) {
        for &x in a {
            for &y in b {
                self.cut.insert((x, y));
                self.cut.insert((y, x));
            }
        }
    }
}

/// Real Engine + Member + ReplicatedLog + Replica end-to-end Add:
/// primary stays mounted across epoch adoption (zero step-downs), `before`
/// lands below `q`, marked group record sits alone at `q`, and `after` lands
/// at `q + 1` in epoch 1; then a self-removing primary DOES step down and
/// post-adoption commands get `NotLeader` naming the first-view primary.
#[test]
fn real_engine_and_member_stay_primary_on_add_and_step_down_on_self_remove() {
    let mut c = Cluster::new(&[0, 1, 2], EngineConfig::default());
    let p = c.promote_primary();
    assert_eq!(c.peers[&p].member.stats().promotions, 1);

    c.join_learner(3, 501, p);
    c.settle(30);

    // Hold backups' disks so `before` stays in flight (not yet committed) while
    // learner 3 echoes the primary's Commit and triggers Output::HandOut -> Engine::change.
    for id in [0, 1, 2] {
        if id != p {
            c.peers.get_mut(&id).unwrap().hold_disk = true;
        }
    }
    c.deposit(p, 1, b"acct", 10);

    // Register Add(3) and pump messages until Member::after feeds Output::HandOut
    // into Engine::change behind in-flight `before` (LSN 1).
    let mut out = Vec::new();
    let res = c.peers.get_mut(&p).unwrap().replica.change(
        c.now,
        MemberChange::Add(cmember(3, 501)),
        DEFAULT_CHANGE_HOLD,
        &mut out,
    );
    assert_eq!(res, Ok(ChangeAccepted::UnderWay));
    c.after(p, out);
    c.drain(200);
    assert!(
        c.peers[&p]
            .replica
            .members()
            .pending
            .as_ref()
            .is_some_and(|info| info.handed_out),
        "entry body must be handed out while LSN 1 is still in flight"
    );
    assert_eq!(c.peers[&p].replica.commit(), Lsn::ZERO);

    // Submit `after` while the entry is queued behind `before` -> gets LSN 3!
    c.deposit(p, 2, b"acct", 25);

    for id in [0, 1, 2] {
        c.peers.get_mut(&id).unwrap().hold_disk = false;
    }
    c.settle(80);

    // Primary stayed mounted continuously across epoch 0 -> epoch 1!
    assert_eq!(c.peers[&p].replica.epoch(), 1);
    assert_eq!(c.peers[&p].replica.role(), Role::Primary);
    assert_eq!(c.peers[&p].member.stats().step_downs, 0);
    assert_eq!(c.peers[&p].member.stats().promotions, 1);
    assert!(c.peers[&p].member.engine().is_some());

    // `before` at LSN 1, marked group entry ALONE at LSN 2, `after` at LSN 3!
    assert_eq!(
        c.peers[&p].outcomes,
        vec![(1, accepted(1, 10)), (2, accepted(3, 35))]
    );
    let b2 = c.peers[&p].batches.lock().unwrap()[&2].clone();
    let (h2, marked2) = decode_replica_batch_header(&b2).unwrap();
    assert!(marked2);
    assert_eq!(h2.count, 1);
    let rec2 = batch_records(&b2).next().unwrap();
    assert!(RecordView::parse(rec2).unwrap().body.is_some());

    // Post-change batch at LSN 3 carries the new epoch's first view.
    let fv = c.peers[&p].replica.group_record().first_view;
    let b3 = c.peers[&p].batches.lock().unwrap()[&3].clone();
    let (h3, marked3) = decode_replica_batch_header(&b3).unwrap();
    assert!(!marked3);
    assert_eq!(h3.view, fv);

    // Learner 3 is now a member holding all 3 batches matching primary byte-for-byte.
    assert_eq!(c.peers[&3].replica.epoch(), 1);
    assert_eq!(c.peers[&3].replica.member_role(), MemberRole::Member);
    assert_eq!(c.peers[&3].replica.commit(), Lsn(3));
    for first in [1u64, 2, 3] {
        assert_eq!(
            c.peers[&3].batches.lock().unwrap()[&first],
            c.peers[&p].batches.lock().unwrap()[&first]
        );
    }

    // Now primary removes itself: Member MUST step down and refuse as NotLeader naming next primary.
    let mut rout = Vec::new();
    let rem = c.peers.get_mut(&p).unwrap().replica.change(
        c.now,
        MemberChange::Remove { node: p, stint: 0 },
        DEFAULT_CHANGE_HOLD,
        &mut rout,
    );
    assert_eq!(rem, Ok(ChangeAccepted::UnderWay));
    c.after(p, rout);
    c.settle(80);
    assert_eq!(c.peers[&p].replica.epoch(), 2);
    assert_eq!(c.peers[&p].replica.member_role(), MemberRole::Retired);
    assert_eq!(c.peers[&p].member.stats().step_downs, 1);
    assert!(c.peers[&p].member.engine().is_none());
    let expected_leader = c.peers[&p]
        .replica
        .member_list()
        .primary_of(c.peers[&p].replica.group_record().first_view);
    c.peers.get_mut(&p).unwrap().outcomes.clear();
    c.deposit(p, 3, b"acct", 5);
    assert_eq!(c.peers[&p].outcomes.len(), 1);
    let refusal = c.peers[&p].outcomes[0].1.refusal().expect("refusal");
    assert_eq!(refusal.code, RefusalCode::NotLeader);
    assert_eq!(refusal.leader, Some(expected_leader));
}

/// Conformance rules for `begin_change` via `check_log_kind` on both a
/// single-node log (`MemLog`) and a real `ReplicatedLog` backed by `Replica`.
#[test]
fn check_log_kind_single_and_replicated() {
    let mem = MemLog::new();
    check_log_kind(&mut || Box::new(mem.reopen()), LogKind::Single);

    // Build a single-node Replica driver wrapping ReplicatedLog + Feed.
    struct Driven {
        replica: Replica,
        batches: Batches,
        point: ReadPoint,
        open: OpenReader,
        now: u64,
        last_body: Option<Bytes>,
    }
    impl Driven {
        fn new() -> Arc<Mutex<Self>> {
            let mut cfg = Config::new(CLUSTER, 0, 0, 1, 77);
            cfg.members = Some(vec![cmember(0, 0)]);
            cfg.max_batch_bytes = 8192;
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
                100 * MS,
                &mut out,
            )
            .unwrap();
            let batches: Batches = Arc::default();
            let r = batches.clone();
            let open: OpenReader =
                Arc::new(move || Ok(Box::new(ReplicaStoreReader(r.clone())) as Box<dyn LogReader>));
            let d = Arc::new(Mutex::new(Self {
                replica,
                batches,
                point: ReadPoint::new(),
                open,
                now: 100 * MS,
                last_body: None,
            }));
            d.lock().unwrap().drain_ops(out);
            d
        }

        fn drain_ops(&mut self, initial: Vec<Output>) {
            let mut q = VecDeque::new();
            for o in initial {
                if let Output::Disk(op) = o {
                    q.push_back(op);
                } else if let Output::HandOut { body, .. } = o {
                    self.last_body = Some(body);
                }
            }
            while let Some(op) = q.pop_front() {
                let done = {
                    let mut b = self.batches.lock().unwrap();
                    match op {
                        DiskOp::Append { first, frame }
                        | DiskOp::Replace { first, frame }
                        | DiskOp::Overwrite { first, frame } => {
                            b.insert(first, frame);
                            DiskDone::Done
                        }
                        DiskOp::Truncate { after } => {
                            let _ = b.split_off(&(after + 1));
                            DiskDone::Done
                        }
                        DiskOp::Remove { first, last } => {
                            b.retain(|at, _| !(first..=last).contains(at));
                            DiskDone::Done
                        }
                        DiskOp::Read { first } => DiskDone::Read(b.get(&first).cloned()),
                        DiskOp::Release { upto } => {
                            *b = b.split_off(&(upto + 1));
                            DiskDone::Done
                        }
                        _ => DiskDone::Done,
                    }
                };
                let mut out = Vec::new();
                self.replica.disk_done(self.now, done, &mut out);
                for o in out {
                    if let Output::Disk(op) = o {
                        q.push_back(op);
                    } else if let Output::HandOut { body, .. } = o {
                        self.last_body = Some(body);
                    }
                }
            }
            self.point.set_first(self.replica.base().next());
            self.point.set(self.replica.readable());
        }

        fn hand_out_new_address(&mut self) -> Vec<u8> {
            let mut out = Vec::new();
            self.replica
                .change(
                    self.now,
                    MemberChange::NewAddress {
                        node: 0,
                        stint: 0,
                        addresses: vec![
                            MemberAddress::new(AddressUse::Peer, "127.0.0.1:9111").unwrap(),
                        ],
                    },
                    0,
                    &mut out,
                )
                .unwrap();
            self.drain_ops(out);
            let body = self.last_body.clone().expect("hand-out emitted");
            let mut rec = Vec::new();
            put_group_record(&mut rec, Timestamp(self.now), &body).unwrap();
            rec
        }
    }

    struct Handle {
        driven: Arc<Mutex<Driven>>,
        log: zr_cluster::ReplicatedLog,
        feed: zr_cluster::Feed,
    }
    impl Log for Handle {
        fn last(&self) -> Lsn {
            self.log.last()
        }
        fn first(&self) -> Lsn {
            self.log.first()
        }
        fn max_batch(&self) -> usize {
            self.log.max_batch()
        }
        fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
            self.log.begin_append(records)
        }
        fn begin_change(&mut self, record: &[u8]) -> Result<(), LogError> {
            self.log.begin_change(record)
        }
        fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
            let mut d = self.driven.lock().unwrap();
            let mut out = Vec::new();
            self.feed.submit(&mut d.replica, &mut out, &mut |_, _| {});
            d.drain_ops(out);
            self.feed.settle(&d.replica);
            self.log.poll_append()
        }
        fn replay(
            &mut self,
            from: Lsn,
            visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
        ) -> Result<(), LogError> {
            self.log.replay(from, visit)
        }
        fn release_before(&mut self, lsn: Lsn) -> Result<(), LogError> {
            self.log.release_before(lsn)?;
            let mut d = self.driven.lock().unwrap();
            if lsn.0 > 1 {
                let now = d.now;
                let mut out = Vec::new();
                d.replica.release(now, Lsn(lsn.0 - 1), &mut out);
                d.drain_ops(out);
            }
            Ok(())
        }
        fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
            self.log.reader()
        }
    }

    let driven = Driven::new();
    let change_rec = driven.lock().unwrap().hand_out_new_address();
    check_log_kind(
        &mut || {
            let d = driven.lock().unwrap();
            let (log, feed) = replicated(
                d.replica.commit(),
                d.point.clone(),
                d.open.clone(),
                d.replica.config().max_batch_bytes,
            );
            Box::new(Handle {
                driven: driven.clone(),
                log,
                feed,
            })
        },
        LogKind::Replicated(&change_rec),
    );
    assert_eq!(driven.lock().unwrap().replica.epoch(), 1);
}

/// Under `Durability::Relaxed`, a speculative `Feed::settle_at` point cannot
/// settle an in-flight membership change ahead of `replica.commit()`; epoch
/// adoption and `Output::Members` wait strictly for durable R3 and the adopting
/// superblock pair, while post-change commands still proceed under Relaxed.
#[test]
fn relaxed_durability_never_settles_or_adopts_change_before_durable_quorums() {
    let mut c = Cluster::new(
        &[0, 1, 2],
        EngineConfig {
            durability: Durability::Relaxed,
            ..EngineConfig::default()
        },
    );
    let p = c.promote_primary();
    let leave = [0, 1, 2].into_iter().find(|&n| n != p).unwrap();
    let stay = [0, 1, 2]
        .into_iter()
        .find(|&n| n != p && n != leave)
        .unwrap();

    // 1. Standalone Feed::settle_at clamp check on an uncommitted marked entry.
    let mut raw_c = Cluster::new(&[0, 1, 2], EngineConfig::default());
    let rp = raw_c.primary().unwrap();
    let rleave = [0, 1, 2].into_iter().find(|&n| n != rp).unwrap();
    let open = raw_c.peers[&rp].batches.clone();
    let open_fn: OpenReader =
        Arc::new(move || Ok(Box::new(ReplicaStoreReader(open.clone())) as Box<dyn LogReader>));
    let (mut rlog, rfeed) = replicated(
        Lsn::ZERO,
        ReadPoint::new(),
        open_fn,
        raw_c.peers[&rp].replica.config().max_batch_bytes,
    );
    let mut cout = Vec::new();
    raw_c
        .peers
        .get_mut(&rp)
        .unwrap()
        .replica
        .change(
            raw_c.now,
            MemberChange::Remove {
                node: rleave,
                stint: 0,
            },
            0,
            &mut cout,
        )
        .unwrap();
    let body = cout
        .iter()
        .find_map(|o| match o {
            Output::HandOut { body, .. } => Some(body.clone()),
            _ => None,
        })
        .expect("hand-out");
    let mut grecord = Vec::new();
    put_group_record(&mut grecord, Timestamp(raw_c.now), &body).unwrap();
    rlog.begin_change(&grecord).unwrap();
    let mut sout = Vec::new();
    assert!(rfeed.submit(
        &mut raw_c.peers.get_mut(&rp).unwrap().replica,
        &mut sout,
        &mut |_, _| {}
    ));
    // Replica head is now 1, commit is still 0. Speculative settle_at(Lsn(1)) MUST NOT settle!
    assert_eq!(raw_c.peers[&rp].replica.head(), Lsn(1));
    assert_eq!(raw_c.peers[&rp].replica.commit(), Lsn(0));
    assert!(!rfeed.settle_at(&raw_c.peers[&rp].replica, Lsn(1)));
    assert!(rlog.poll_append().is_none());

    // 2. End-to-end Member under Durability::Relaxed: isolate `stay` so old majority holds q,
    // new majority does not; epoch must stay 0 and Members(1) must not emit until `stay` persists q
    // and primary finishes its adopting superblock pair.
    c.peers.get_mut(&p).unwrap().members_events.clear();
    let mut mout = Vec::new();
    c.peers
        .get_mut(&p)
        .unwrap()
        .replica
        .change(
            c.now,
            MemberChange::Remove {
                node: leave,
                stint: 0,
            },
            0,
            &mut mout,
        )
        .unwrap();
    c.peers.get_mut(&stay).unwrap().hold_disk = true;
    c.after(p, mout);
    c.settle(20);
    assert_eq!(c.peers[&p].replica.epoch(), 0);
    assert!(c.peers[&p].members_events.is_empty());

    // Now release `stay`, but hold primary's adopting SuperblockWithArea.
    c.peers.get_mut(&p).unwrap().hold_disk = true;
    c.peers.get_mut(&stay).unwrap().hold_disk = false;
    c.drain(400);
    assert_eq!(c.peers[&p].replica.epoch(), 0);
    assert!(c.peers[&p].members_events.is_empty());

    // Finish adopting superblock write: epoch advances to 1, Members emitted, Relaxed command proceeds!
    c.peers.get_mut(&p).unwrap().hold_disk = false;
    c.settle(40);
    assert_eq!(c.peers[&p].replica.epoch(), 1);
    assert!(
        c.peers[&p]
            .members_events
            .contains(&(1, MemberRole::Member))
    );
    assert_eq!(c.peers[&p].member.stats().step_downs, 0);

    // Post-change command under Relaxed completes cleanly in epoch 1.
    c.deposit(p, 7, b"k", 42);
    c.settle(30);
    assert_eq!(c.peers[&p].outcomes, vec![(7, accepted(2, 42))]);
}

/// Stepping down after `Engine::change` returns `Ok(at)` resolves the change
/// strictly from the log: either cut off (epoch stays 0 and position `at` is
/// reused) or retained on a majority (new primary commits and adopts epoch 1).
#[test]
fn step_down_after_engine_change_ok_resolves_from_log() {
    // Case A: entry cut off before reaching any backup -> epoch stays 0, LSN 1 reused.
    let mut ca = Cluster::new(&[0, 1, 2], EngineConfig::default());
    let pa = ca.promote_primary();
    let rest_a: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != pa).collect();
    let mut out_a = Vec::new();
    ca.peers
        .get_mut(&pa)
        .unwrap()
        .replica
        .change(
            ca.now,
            MemberChange::Remove {
                node: rest_a[1],
                stint: 0,
            },
            0,
            &mut out_a,
        )
        .unwrap();
    // Cut primary off right as Member::after hands the body to Engine::change -> Ok(Lsn(1)).
    ca.isolate(&[pa], &rest_a);
    ca.after(pa, out_a);
    ca.flush_disk_one(pa);
    assert_eq!(ca.peers[&pa].replica.head(), Lsn(1));

    // Rest of group elects a new primary and writes an ordinary command at LSN 1.
    ca.settle(120);
    let npa = rest_a
        .iter()
        .copied()
        .find(|&id| ca.peers[&id].replica.role() == Role::Primary)
        .expect("new primary in rest_a");
    let core = Core::new(Arc::new(Ledger), 0, 1000, 1 << 20);
    let peer = ca.peers.get_mut(&npa).unwrap();
    assert!(peer.member.promote(&peer.replica, core, ()).unwrap());
    ca.deposit(npa, 11, b"x", 9);
    ca.settle(40);
    assert_eq!(ca.peers[&npa].replica.epoch(), 0);
    assert_eq!(ca.peers[&npa].outcomes, vec![(11, accepted(1, 9))]);

    // Reconnect old primary: it steps down and adopts the ordinary batch at LSN 1.
    ca.cut.clear();
    ca.settle(60);
    assert_eq!(ca.peers[&pa].member.stats().step_downs, 1);
    assert_eq!(ca.peers[&pa].replica.epoch(), 0);
    assert_eq!(
        ca.peers[&pa].replica.hash_at(Lsn(1)),
        ca.peers[&npa].replica.hash_at(Lsn(1))
    );

    // Case B: entry replicated to a majority before old primary steps down -> epoch 1 commits!
    let mut cb = Cluster::new(&[0, 1, 2], EngineConfig::default());
    let pb = cb.promote_primary();
    let rest_b: Vec<u16> = [0, 1, 2].into_iter().filter(|&n| n != pb).collect();
    let leave_b = rest_b[1];
    let stay_b = rest_b[0];
    let mut out_b = Vec::new();
    cb.peers
        .get_mut(&pb)
        .unwrap()
        .replica
        .change(
            cb.now,
            MemberChange::Remove {
                node: leave_b,
                stint: 0,
            },
            0,
            &mut out_b,
        )
        .unwrap();
    // Hold stay_b's disk so entry hits {pb, leave_b} (old majority) without finishing new majority yet.
    cb.peers.get_mut(&stay_b).unwrap().hold_disk = true;
    cb.after(pb, out_b);
    cb.drain(400);
    assert_eq!(cb.peers[&pb].replica.epoch(), 0);
    assert_eq!(cb.peers[&leave_b].replica.held(), Lsn(1));

    // Drop old primary pb; release stay_b so {stay_b, leave_b} elect and inherit entry at LSN 1.
    cb.isolate(&[pb], &rest_b);
    cb.peers.get_mut(&stay_b).unwrap().hold_disk = false;
    cb.settle(120);
    // Bring pb back: stepped down, and group reaches epoch 1 without repeating `change`!
    cb.cut.clear();
    cb.settle(80);
    assert_eq!(cb.peers[&pb].replica.epoch(), 1);
    assert_eq!(cb.peers[&stay_b].replica.epoch(), 1);
    assert_eq!(
        cb.peers[&leave_b].replica.member_role(),
        MemberRole::Retired
    );
}
