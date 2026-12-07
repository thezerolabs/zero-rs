//! Deterministic in-memory tests for opt-in replicated-memory acknowledgements
//! in `Replica`: early `PrepareOk` before disk completion, strict durable
//! `commit` and `readable` separation, `All` vs `Majority` voting quorums,
//! learner exclusion, control-entry barrier, byte and age backlog bounds plus
//! primary `Overloaded` refusal, `pipeline` anchored on durable commit,
//! `commit_mem` monotonicity, config refusals for single-node groups and
//! relaxed durability, view-change backlog flushing, and peer protocol version
//! 1 fallback.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use zero_rs_cluster::{
    AddressUse, AreaMark, Body, Boot, Config, DEFAULT_MAX_UNSYNCED_AGE, DEFAULT_MAX_UNSYNCED_BYTES,
    DiskDone, DiskOp, Found, GroupArea, GroupRecord, MarkedHeader, Member, MemberAddress,
    MemberChange, MemberRole, Members, MemoryAcks, MemoryQuorum, Message, Output, ReadPoint,
    Replica, Role, StorePosition, Versions, check_replica_batch, decode_replica_batch_header,
    encode_marked_batch, replicated,
};
use zr_core::record::put_group_record;
use zr_core::{Log, LogError, LogReader, Lsn, Promise, Records, Refusal, RefusalCode, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::batch_len;

const CLUSTER: u64 = 7;
const MS: u64 = 1_000_000;
const V2: u16 = Versions::RELEASED.highest();

fn quick_base(c: &mut Config) {
    c.heartbeat = 10 * MS;
    c.election_timeout = 80 * MS;
    c.request_timeout = 20 * MS;
    c.scrub_interval = 0;
}

fn addr(node: u16) -> MemberAddress {
    MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 7500 + node))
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

struct EmptyReader;

impl LogReader for EmptyReader {
    fn last(&self) -> Lsn {
        Lsn::ZERO
    }

    fn read(
        &mut self,
        from: Lsn,
        _max: usize,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        Ok(from)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

#[derive(Default)]
struct MemStore {
    superblock: Option<SuperblockState>,
    area: Option<Arc<[u8]>>,
    batches: BTreeMap<u64, Bytes>,
}

impl MemStore {
    fn scan(&self) -> Vec<Found> {
        self.batches
            .iter()
            .map(|(&first, bytes)| match check_replica_batch(bytes) {
                Ok((h, marked)) => Found {
                    first,
                    header: Some(h),
                    intact: true,
                    marked,
                },
                Err(_) => match decode_replica_batch_header(bytes) {
                    Ok((h, marked)) => Found {
                        first,
                        header: Some(h),
                        intact: false,
                        marked,
                    },
                    Err(_) => Found {
                        first,
                        header: None,
                        intact: false,
                        marked: false,
                    },
                },
            })
            .collect()
    }
}

struct Node {
    replica: Replica,
    store: MemStore,
    hold_disk: bool,
    pending_disk: VecDeque<DiskOp>,
    committed: Vec<Lsn>,
    hand_outs: Vec<(u32, Bytes)>,
    read_ready: Vec<(u64, Lsn)>,
    max_commit_mem: u64,
}

struct Net {
    now: u64,
    nodes: BTreeMap<u16, Node>,
    /// Encoded frames in flight: `(from, to, version, bytes)`.
    wire: VecDeque<(u16, u16, u16, Bytes)>,
    cut: BTreeSet<(u16, u16)>,
    link_versions: BTreeMap<(u16, u16), u16>,
    sent: Vec<(u16, u16, Message)>,
    tune: Box<dyn Fn(&mut Config)>,
    seed: u64,
}

impl Net {
    fn new(node_ids: &[u16], tune: impl Fn(&mut Config) + 'static) -> Self {
        let list: Vec<Member> = node_ids.iter().map(|&id| make_member(id, 0)).collect();
        let mut net = Self {
            now: 100 * MS,
            nodes: BTreeMap::new(),
            wire: VecDeque::new(),
            cut: BTreeSet::new(),
            link_versions: BTreeMap::new(),
            sent: Vec::new(),
            tune: Box::new(tune),
            seed: 17,
        };
        for &id in node_ids {
            let mut cfg = Config::new(CLUSTER, 0, id, node_ids.len() as u16, 10 + u64::from(id));
            cfg.members = Some(list.clone());
            quick_base(&mut cfg);
            (net.tune)(&mut cfg);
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
                    committed: Vec::new(),
                    hand_outs: Vec::new(),
                    read_ready: Vec::new(),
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
        (self.tune)(&mut cfg);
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
                committed: Vec::new(),
                hand_outs: Vec::new(),
                read_ready: Vec::new(),
                max_commit_mem,
            },
        );
        self.ingest(node_id, out);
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
        assert!(
            commit_mem >= commit,
            "node {id}: commit_mem ({commit_mem}) fell below commit ({commit})"
        );
        assert!(
            commit_mem >= n.max_commit_mem,
            "node {id}: commit_mem moved backward from {} to {commit_mem}",
            n.max_commit_mem
        );
        assert!(
            readable <= commit,
            "node {id}: readable ({readable}) passed durable commit ({commit})"
        );
        if let Some(sb) = n.store.superblock {
            assert!(
                sb.commit_lsn.0 <= commit,
                "node {id}: superblock commit ({}) passed durable commit ({commit})",
                sb.commit_lsn.0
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
                Output::Committed { lsn } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node exists")
                        .committed
                        .push(lsn);
                }
                Output::HandOut { epoch, body } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node exists")
                        .hand_outs
                        .push((epoch, body));
                }
                Output::ReadReady { id: rid, lsn } => {
                    self.nodes
                        .get_mut(&id)
                        .expect("node exists")
                        .read_ready
                        .push((rid, lsn));
                }
                Output::ReadFailed { .. }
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
                DiskOp::SnapRead { .. } => DiskDone::Chunk {
                    total: 0,
                    bytes: Bytes::new(),
                },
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

    /// Delivers messages in flight without executing paused disks or advancing time.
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
        self.nodes
            .values()
            .filter(|n| n.replica.member_role() == MemberRole::Member)
            .all(|n| {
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
            .expect("exposure warmup accepted");
        assert!(
            self.run_until(800, |g| {
                let pr = g.r(p);
                let head = pr.head();
                pr.commit() >= lsn
                    && members.iter().all(|id| {
                        let n = &g.nodes[id];
                        let r = &n.replica;
                        r.settled()
                            && r.epoch() == pr.epoch()
                            && r.view() == pr.view()
                            && r.head() == head
                            && r.commit() == head
                            && r.held() == head
                            && r.faulty() == 0
                            && n.pending_disk.is_empty()
                            && (!r.memory_acks_active() || r.exposed())
                    })
            }),
            "group failed to record exposure durably"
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

// Test 1: early memory acknowledgement leaves before disk write completes, queued after Append.
#[test]
fn a_backup_answering_from_memory_acknowledges_a_wanted_batch_before_its_write_completes() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
    });
    let p = net.settle(500);
    let prev = net.prime_exposure();
    let backups = net.backups(p);
    let b1 = backups[0];

    // Hold backup disk writes so the append never completes yet.
    net.nodes.get_mut(&b1).expect("b1").hold_disk = true;
    net.sent.clear();
    let last = net
        .submit_with_promise(p, b"wanted", Promise::Replicated)
        .expect("replicated submit");
    let expected_hash = net.r(p).hash_at(last).expect("hash exists");

    // Extract the raw Prepare sent to b1 and call receive directly to inspect output order.
    let prepare = net
        .sent
        .iter()
        .find(|&(src, dst, m)| {
            *src == p && *dst == b1 && matches!(m.body, Body::Prepare { want: 3, .. })
        })
        .map(|(_, _, m)| m.clone())
        .expect("primary sent Prepare with want = 3");
    net.wire.clear();

    let now = net.now;
    let mut out = Vec::new();
    net.nodes
        .get_mut(&b1)
        .expect("b1")
        .replica
        .receive(now, prepare, &mut out);

    let append_idx = out
        .iter()
        .position(|o| matches!(o, Output::Disk(DiskOp::Append { first, .. }) if *first == last.0))
        .expect("backup queued DiskOp::Append");
    let ok_idx = out
        .iter()
        .position(|o| {
            matches!(
                o,
                Output::Send { to, message }
                    if *to == p
                        && matches!(
                            message.body,
                            Body::PrepareOk {
                                head,
                                memory,
                                memory_hash,
                                ..
                            } if head == prev.0
                                && memory == last.0
                                && memory_hash == expected_hash
                        )
            )
        })
        .expect("backup emitted early PrepareOk before write completion");
    assert!(
        append_idx < ok_idx,
        "DiskOp::Append ({append_idx}) must precede early PrepareOk ({ok_idx})"
    );
    net.ingest(b1, out);
    assert_eq!(net.r(b1).held(), prev, "append has not finished on disk");
    assert!(
        net.nodes[&b1]
            .pending_disk
            .iter()
            .any(|op| matches!(op, DiskOp::Append { first, .. } if *first == last.0)),
        "append must still be pending in store"
    );
    assert_eq!(net.r(b1).counters().memory_acks_sent, 1);

    // A Durable-only batch (want = 0) must NOT send an early memory ack before disk completes.
    net.sent.clear();
    let dur = net
        .submit_durable(p, b"durable-only")
        .expect("durable submit");
    let dur_prep = net
        .sent
        .iter()
        .find(|&(src, dst, m)| {
            *src == p && *dst == b1 && matches!(m.body, Body::Prepare { want: 0, .. })
        })
        .map(|(_, _, m)| m.clone())
        .expect("durable Prepare has want = 0");
    net.wire.clear();
    net.sent.clear();
    net.deliver_raw(b1, dur_prep);
    assert!(
        prepare_oks_from(&net, b1)
            .iter()
            .all(|&(_, _, _, mem, _)| mem < dur.0),
        "durable-only batch must not be early memory acknowledged"
    );
}

// Test 2: durable head in PrepareOk never passes completed writes in either mode (plus default Off).
#[test]
fn the_durable_head_in_a_prepare_ok_never_passes_the_backups_completed_writes_in_either_mode() {
    for mode in [
        MemoryAcks::Off,
        MemoryAcks::with_defaults(MemoryQuorum::All),
        MemoryAcks::with_defaults(MemoryQuorum::Majority),
    ] {
        let mut net = Net::new(&[0, 1, 2], move |c| {
            c.memory_acks = mode;
        });
        let p = net.settle(500);
        let base = if mode.is_on() {
            net.prime_exposure()
        } else {
            net.commit_durable(b"init")
        };
        let backups = net.backups(p);
        let slow = backups[0];

        net.nodes.get_mut(&slow).expect("slow").hold_disk = true;
        net.sent.clear();

        let b1 = net
            .submit_with_promise(p, b"one", Promise::Replicated)
            .expect("submit 1");
        let _b2 = net.submit_durable(p, b"two").expect("submit 2");
        let b3 = net
            .submit_with_promise(p, b"three", Promise::Replicated)
            .expect("submit 3");
        assert!(
            net.run_until(400, |g| g.r(p).commit() >= b3),
            "primary commits durably with fast backup under mode {mode:?}"
        );
        net.run(40);
        assert_eq!(net.r(slow).held(), base);
        assert!(net.r(slow).commit() >= b3);

        let oks = prepare_oks_from(&net, slow);
        assert!(!oks.is_empty(), "slow backup replied under {mode:?}");
        for &(head, hash, _, memory, memory_hash) in &oks {
            assert!(
                head <= base.0,
                "mode {mode:?}: PrepareOk head {head} passed completed writes {}",
                base.0
            );
            if !mode.is_on() {
                assert_eq!(memory, head, "Off mode must set memory == head");
                assert_eq!(memory_hash, hash, "Off mode must set memory_hash == hash");
            }
        }
        if !mode.is_on() {
            for (_, _, m) in &net.sent {
                match m.body {
                    Body::Prepare {
                        commit,
                        commit_mem,
                        want,
                        ..
                    } => {
                        assert_eq!(commit_mem, commit);
                        assert_eq!(want, 0);
                    }
                    Body::Commit {
                        commit, commit_mem, ..
                    } => {
                        assert_eq!(commit_mem, commit);
                    }
                    _ => {}
                }
            }
            for &id in &[0u16, 1, 2] {
                assert_eq!(net.r(id).commit_mem(), net.r(id).commit());
                assert!(!net.r(id).memory_acks_active());
            }
        } else {
            assert!(
                oks.iter().any(|&(_, _, _, mem, _)| mem >= b1.0),
                "mode {mode:?}: slow backup should early-ack wanted batch in memory"
            );
        }

        // Once the slow backup's disk unpauses, its durable head catches up to b3.
        net.nodes.get_mut(&slow).expect("slow").hold_disk = false;
        assert!(
            net.run_until(400, |g| {
                prepare_oks_from(g, slow)
                    .iter()
                    .any(|&(head, ..)| head == b3.0)
            }),
            "slow backup failed to acknowledge durable head after disk unpaused"
        );
    }
}

// Test 3: durable commit moves only on durable acks of f + 1 (and Feed durable() waits for commit).
#[test]
fn the_durable_commit_point_moves_only_on_durable_acknowledgements_of_f_plus_one() {
    for quorum in [MemoryQuorum::All, MemoryQuorum::Majority] {
        let mut net = Net::new(&[0, 1, 2], move |c| {
            c.memory_acks = MemoryAcks::On {
                quorum,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 1_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        let backups = net.backups(p);
        let b1 = backups[0];

        net.hold_all_disks(true);
        net.nodes.get_mut(&p).expect("p").committed.clear();

        let last = net
            .submit_with_promise(p, b"mem-first", Promise::Replicated)
            .expect("submit");
        net.exchange_net();

        assert_eq!(net.r(p).commit_mem(), last, "{quorum:?}: commit_mem moved");
        assert_eq!(net.r(p).commit(), base, "{quorum:?}: durable commit stayed");
        assert!(
            net.nodes[&p].committed.is_empty(),
            "Output::Committed must not fire for memory-only commit"
        );

        // Unpause primary disk only (1 durable copy < f + 1 = 2): durable commit stays at base.
        net.nodes.get_mut(&p).expect("p").hold_disk = false;
        while net.flush_disk_one(p, false) {}
        net.exchange_net();
        assert_eq!(net.r(p).held(), last);
        assert_eq!(
            net.r(p).commit(),
            base,
            "single durable copy must not advance commit"
        );

        // Unpause one backup disk (2 durable copies == f + 1): now durable commit advances.
        net.nodes.get_mut(&b1).expect("b1").hold_disk = false;
        while net.flush_disk_one(b1, false) {}
        net.exchange_net();
        assert_eq!(net.r(p).commit(), last);
        assert_eq!(net.nodes[&p].committed, vec![last]);
    }

    // Verify ReplicatedLog / Feed exposes settled (commit_mem) and durable (commit) separately.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let point = ReadPoint::new();
    point.set(base);
    let (mut rlog, feed) = replicated(
        base,
        point,
        Arc::new(|| Ok(Box::new(EmptyReader))),
        net.r(p).config().max_batch_bytes,
    );
    net.hold_all_disks(true);
    let recs = make_records(b"via-feed");
    rlog.begin_append(&recs).expect("begin_append");
    let mut out = Vec::new();
    assert!(feed.submit(
        &mut net.nodes.get_mut(&p).expect("p").replica,
        &mut out,
        &mut |_, _| {},
    ));
    net.ingest(p, out);
    // Feed::submit sends Durable (want = 0), so submit a trailing Replicated batch to push commit_mem.
    let last = net
        .submit_with_promise(p, b"push-mem", Promise::Replicated)
        .expect("push-mem");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), last);
    assert_eq!(net.r(p).commit(), base);
    // Default Feed::settle waits for durable commit.
    assert!(!feed.settle(net.r(p)));
    // Feed::settle_at at commit_mem completes the append while durable() stays at base.
    assert!(feed.settle_at(net.r(p), net.r(p).commit_mem()));
    assert_eq!(rlog.poll_append().expect("done").expect("ok"), base.next());
    assert_eq!(rlog.last(), base.next());
    assert_eq!(rlog.durable(), base);
    // Once disks complete, durable() catches up.
    net.hold_all_disks(false);
    assert!(net.run_until(400, |g| g.r(p).commit() >= last));
    feed.settle(net.r(p));
    assert_eq!(rlog.durable(), base.next());
}

// Test 4: quorum All waits for every voting member, reports slowest member, and counts fallback.
#[test]
fn with_quorum_all_the_memory_point_waits_for_every_replica() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);

    net.hold_all_disks(true);
    net.sent.clear();
    let lsn = net
        .submit_with_promise(p, b"all-needed", Promise::Replicated)
        .expect("submit");

    // Hold back b2's Prepare; deliver only to b1 (2 of 3 = majority, NOT All).
    let mut held_for_b2 = Vec::new();
    let mut keep = VecDeque::new();
    while let Some(item) = net.wire.pop_front() {
        if item.1 == b2 {
            held_for_b2.push(item);
        } else {
            keep.push_back(item);
        }
    }
    net.wire = keep;
    net.exchange_net();

    assert_eq!(
        net.r(p).commit_mem(),
        base,
        "All must not advance with only f + 1 (2 of 3) in memory"
    );
    assert_eq!(net.r(p).memory_stats(net.now).slowest_member, Some(b2));

    // Deliver the held Prepare to b2 (all disks remain paused): now all 3 hold it in memory.
    for item in held_for_b2 {
        net.wire.push_back(item);
    }
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), lsn);
    assert_eq!(net.r(p).commit(), base);
    assert_eq!(net.r(p).memory_stats(net.now).slowest_member, None);

    // Isolate b2 and unpause p + b1 disks: next Replicated batch falls back to Durable and counts it.
    net.isolate(b2, true);
    net.nodes.get_mut(&p).expect("p").hold_disk = false;
    net.nodes.get_mut(&b1).expect("b1").hold_disk = false;
    let before_fb = net.r(p).counters().memory_fallback_member_behind;
    let lsn2 = net
        .submit_with_promise(p, b"fallback-durable", Promise::Replicated)
        .expect("submit 2");
    assert!(net.run_until(400, |g| g.r(p).commit() >= lsn2));
    assert_eq!(net.r(p).commit_mem(), lsn2);
    assert!(
        net.r(p).counters().memory_fallback_member_behind > before_fb,
        "expected member-behind fallback counter to increment"
    );
}

// Test 5: quorum Majority needs exactly f + 1 voting members in memory (tested for n = 3 and n = 5).
#[test]
fn with_quorum_majority_the_memory_point_needs_f_plus_one_in_memory() {
    // n = 3, Q = 2.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::Majority,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 1_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        let backups = net.backups(p);
        let b2 = backups[1];
        net.hold_all_disks(true);
        net.isolate(b2, true);

        let lsn = net
            .submit_with_promise(p, b"maj-3", Promise::Replicated)
            .expect("submit");
        // Before delivering to b1, primary alone (1 < 2) cannot advance commit_mem.
        assert_eq!(net.r(p).commit_mem(), base);
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), lsn);
        assert_eq!(net.r(p).commit(), base);
    }

    // n = 5, Q = 3.
    {
        let mut net = Net::new(&[0, 1, 2, 3, 4], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::Majority,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 1_000 * MS,
            };
        });
        let p = net.settle(800);
        let base = net.prime_exposure();
        let backups = net.backups(p);
        let (b2, b3, b4) = (backups[1], backups[2], backups[3]);

        net.hold_all_disks(true);
        net.isolate(b3, true);
        net.isolate(b4, true);

        let lsn = net
            .submit_with_promise(p, b"maj-5", Promise::Replicated)
            .expect("submit");
        // Hold b2's Prepare so only p + b1 (2 < 3) have it in memory.
        let mut held_b2 = Vec::new();
        let mut keep = VecDeque::new();
        while let Some(item) = net.wire.pop_front() {
            if item.1 == b2 {
                held_b2.push(item);
            } else {
                keep.push_back(item);
            }
        }
        net.wire = keep;
        net.exchange_net();
        assert_eq!(
            net.r(p).commit_mem(),
            base,
            "n = 5 Majority must not advance with only 2 of 5 in memory"
        );

        // Deliver to b2 (now p + b1 + b2 = 3 == f + 1 in memory; b3, b4 still isolated).
        for item in held_b2 {
            net.wire.push_back(item);
        }
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), lsn);
        assert_eq!(net.r(p).commit(), base);
    }
}

// Test 9: readable point, read barriers, and superblock commit never pass durable commit.
#[test]
fn the_readable_point_never_passes_the_durable_commit_point_when_answering_from_memory() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let backups = net.backups(p);
    for &b in &backups {
        net.nodes.get_mut(&b).expect("backup").hold_disk = true;
    }

    // Primary's own disk stays active so primary.held() == last while durable commit stays at base.
    let last = net
        .submit_with_promise(p, b"mem-only", Promise::Replicated)
        .expect("submit");
    net.exchange();
    net.exchange_net();
    assert_eq!(net.r(p).held(), last);
    assert_eq!(net.r(p).commit_mem(), last);
    assert_eq!(net.r(p).commit(), base);
    assert_eq!(net.r(p).readable(), base);

    // Issue a quorum read barrier at the primary and let heartbeats propagate commit_mem to backups.
    let now = net.now;
    let mut out = Vec::new();
    net.nodes
        .get_mut(&p)
        .expect("p")
        .replica
        .read(now, 42, &mut out)
        .expect("read accepted");
    net.ingest(p, out);
    net.run(25);

    assert_eq!(net.r(p).commit(), base);
    assert_eq!(net.r(p).readable(), base);
    assert!(
        net.nodes[&p].read_ready.is_empty(),
        "default read barrier must wait for durable commit"
    );
    for &b in &backups {
        assert_eq!(net.r(b).commit_mem(), last, "backup learned commit_mem");
        assert_eq!(net.r(b).commit(), base);
        assert_eq!(net.r(b).readable(), base);
    }

    // Unpause one backup disk: durable commit, readable, and ReadReady advance together.
    net.nodes.get_mut(&backups[0]).expect("b0").hold_disk = false;
    assert!(net.run_until(400, |g| g.r(p).commit() >= last));
    assert_eq!(net.r(p).readable(), last);
    assert_eq!(net.nodes[&p].read_ready, vec![(42, last)]);
}

// Test 19: per-replica byte and age bounds, primary Overloaded refusal, and durable pipeline bound.
#[test]
fn the_memory_head_stops_at_the_bound_on_unsynced_bytes_and_on_age() {
    let sample_bytes = batch_len(&make_records(b"0123456789abcdef")) as u64;
    let byte_bound = sample_bytes * 2 + sample_bytes / 2; // allows 2 batches, blocks 3rd

    // Part A & B: byte bound caps backup/primary memory head and refuses further primary appends.
    {
        let mut net = Net::new(&[0, 1, 2], move |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: byte_bound,
                max_unsynced_age: 1_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        let backups = net.backups(p);
        let b1 = backups[0];

        net.hold_all_disks(true);
        net.sent.clear();
        // Submit a burst of 3 batches before exchanging (commit_mem == commit during burst).
        let l1 = net
            .submit_with_promise(p, b"0123456789abcdef", Promise::Replicated)
            .expect("batch 1");
        let l2 = net
            .submit_with_promise(p, b"0123456789abcdef", Promise::Replicated)
            .expect("batch 2");
        let l3 = net
            .submit_with_promise(p, b"0123456789abcdef", Promise::Replicated)
            .expect("batch 3");
        net.exchange_net();

        assert_eq!(
            net.r(p).commit_mem(),
            l2,
            "byte bound must cap commit_mem at batch 2 ({l2:?}), not batch 3 ({l3:?})"
        );
        assert_eq!(net.r(p).commit(), base);
        assert!(
            prepare_oks_from(&net, b1)
                .iter()
                .all(|&(_, _, _, mem, _)| mem <= l2.0),
            "backup memory head must stop at byte bound"
        );
        assert!(net.r(b1).counters().memory_fallback_bound >= 1);
        assert!(net.r(p).counters().memory_fallback_bound >= 1);
        let stats = net.r(p).memory_stats(net.now);
        assert_eq!(stats.unsynced_batches, 3);
        assert_eq!(stats.unsynced_bytes, sample_bytes * 3);

        // While commit_mem > commit and backlog >= max_unsynced_bytes, Replicated submit
        // fails Overloaded immediately, while Durable submit still pipelines without advancing
        // commit_mem past the byte bound.
        let refused_rep = net
            .submit_with_promise(p, b"0123456789abcdef", Promise::Replicated)
            .expect_err("byte backlog must refuse replicated submit");
        assert_eq!(refused_rep.code, RefusalCode::Overloaded);
        assert_eq!(net.r(p).counters().memory_backlog_refused, 1);

        let l4_dur = net
            .submit_durable(p, b"0123456789abcdef")
            .expect("durable submit must still pipeline under memory byte backlog");
        assert_eq!(l4_dur, l3.next());
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l2);
        assert_eq!(net.r(p).counters().memory_backlog_refused, 1);

        // Flushing batch 1's disk write across the group brings batches 2+3 inside the byte bound,
        // while batch 4 (durable) does not advance commit_mem.
        for &id in &[0u16, 1, 2] {
            assert!(net.flush_disk_one(id, true));
        }
        net.exchange_net();
        assert_eq!(net.r(p).commit(), l1);
        assert_eq!(net.r(p).commit_mem(), l3);

        // Flushing batch 2 leaves 2 batches (l3 + l4_dur) unsynced, still at the byte bound.
        for &id in &[0u16, 1, 2] {
            assert!(net.flush_disk_one(id, true));
        }
        net.exchange_net();
        assert_eq!(net.r(p).commit(), l2);
        assert_eq!(net.r(p).commit_mem(), l3);
        let still_refused = net
            .submit_with_promise(p, b"0123456789abcdef", Promise::Replicated)
            .expect_err("two unsynced batches remain at byte bound");
        assert_eq!(still_refused.code, RefusalCode::Overloaded);
        assert_eq!(net.r(p).counters().memory_backlog_refused, 2);

        // Flushing batch 3 drains commit up to commit_mem (leaving only l4_dur unsynced), so a
        // new replicated batch fits inside the byte bound again.
        for &id in &[0u16, 1, 2] {
            assert!(net.flush_disk_one(id, true));
        }
        net.exchange_net();
        assert_eq!(net.r(p).commit(), l3);
        let _l5 = net
            .submit_with_promise(p, b"0123456789abcdef", Promise::Replicated)
            .expect("submit succeeds once backlog drains below byte bound");
    }

    // Part C: age bound forces memory head back to held and triggers primary Overloaded refusal.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: DEFAULT_MAX_UNSYNCED_AGE,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        let backups = net.backups(p);
        let b1 = backups[0];

        net.hold_all_disks(true);
        let l1 = net
            .submit_with_promise(p, b"age-1", Promise::Replicated)
            .expect("batch 1");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), l1);
        assert_eq!(net.r(p).commit(), base);

        // Queue batch 2 at age 0, then hold its Prepare to b1 until age exceeds 10 ms.
        let l2 = net
            .submit_with_promise(p, b"age-2", Promise::Replicated)
            .expect("batch 2");
        let held_prep = net
            .wire
            .iter()
            .find(|&&(src, dst, _, _)| src == p && dst == b1)
            .cloned()
            .expect("Prepare for b1");
        net.wire.clear();

        // Advance time 11 ms past enqueue without draining disks.
        net.now += DEFAULT_MAX_UNSYNCED_AGE + MS;
        for &id in &[0u16, 1, 2] {
            let now = net.now;
            let mut out = Vec::new();
            net.nodes
                .get_mut(&id)
                .expect("node")
                .replica
                .tick(now, &mut out);
            net.ingest(id, out);
        }
        net.wire.clear();
        net.sent.clear();

        assert!(net.r(b1).memory_stats(net.now).oldest_unsynced_age > DEFAULT_MAX_UNSYNCED_AGE);
        let refused_age = net
            .submit_with_promise(p, b"age-3", Promise::Replicated)
            .expect_err("age bound must refuse submit with Overloaded");
        assert_eq!(refused_age.code, RefusalCode::Overloaded);
        assert_eq!(net.r(p).counters().memory_backlog_refused, 1);

        // Deliver held batch 2 to b1 while batch 1 is > 10 ms old: backup reports no more than held.
        let prep_msg = Message::decode_at(held_prep.2, &held_prep.3).expect("decode");
        net.deliver_raw(b1, prep_msg);
        assert_eq!(net.r(b1).head(), l2);
        assert!(net.r(b1).counters().memory_fallback_bound >= 1);
        assert!(
            prepare_oks_from(&net, b1)
                .iter()
                .all(|&(_, _, _, mem, _)| mem <= base.0),
            "expired age bound must suppress early memory ack"
        );

        // Even on a heartbeat echo, backup reports memory == held while oldest batch is too old.
        let hb = Message::new(
            CLUSTER,
            0,
            p,
            net.r(p).view(),
            Body::Commit {
                commit: base.0,
                commit_mem: l1.0,
                head: l2.0,
                round: 99,
            },
        );
        net.sent.clear();
        net.deliver_raw(b1, hb);
        let oks = prepare_oks_from(&net, b1);
        assert_eq!(oks.len(), 1);
        assert_eq!(oks[0].0, base.0);
        assert_eq!(
            oks[0].3, base.0,
            "memory head must equal held past age bound"
        );

        // Completing batch 1 on b1's disk leaves only fresh batch 2 (age 0): early ack resumes.
        net.sent.clear();
        assert!(net.flush_disk_one(b1, true));
        let oks = prepare_oks_from(&net, b1);
        assert!(
            oks.iter()
                .any(|&(head, _, _, mem, _)| head == l1.0 && mem == l2.0),
            "expected coalesced PrepareOk(head={l1:?}, memory={l2:?}), got {oks:?}"
        );
    }

    // Part D: pipeline remains anchored on durable commit even when commit_mem advances.
    {
        let mut net = Net::new(&[0, 1, 2], |c| {
            c.pipeline = 4;
            c.memory_acks = MemoryAcks::On {
                quorum: MemoryQuorum::All,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 1_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        net.hold_all_disks(true);
        for k in 0..4u8 {
            let lsn = net
                .submit_with_promise(p, &[k], Promise::Replicated)
                .expect("within durable pipeline");
            net.exchange_net();
            assert_eq!(net.r(p).commit_mem(), lsn);
            assert_eq!(net.r(p).commit(), base);
        }
        let err = net
            .submit_with_promise(p, b"fifth", Promise::Replicated)
            .expect_err("pipeline above durable commit must refuse 5th batch");
        assert_eq!(err.code, RefusalCode::Overloaded);
        assert_eq!(
            net.r(p).counters().memory_backlog_refused,
            0,
            "refusal should come from durable pipeline, not memory backlog bound"
        );
    }
}

// Test 26: group of one, relaxed durability, and zero bounds are refused with MemoryAcks::On.
#[test]
fn answering_from_memory_is_refused_for_a_group_of_one_and_with_relaxed_durability() {
    let blank_boot = || Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            ..SuperblockState::default()
        }),
        area: None,
        batches: Vec::new(),
        repairs: true,
    };

    // Group of one via shorthand and via explicit members list.
    for quorum in [MemoryQuorum::All, MemoryQuorum::Majority] {
        let mut single = Config::new(CLUSTER, 0, 0, 1, 1);
        single.memory_acks = MemoryAcks::with_defaults(quorum);
        assert!(single.check().is_err());
        let mut out = Vec::new();
        assert!(Replica::new(single, blank_boot(), 0, &mut out).is_err());

        let mut explicit = Config::new(CLUSTER, 0, 10, 1, 2);
        explicit.members = Some(vec![make_member(10, 0)]);
        explicit.memory_acks = MemoryAcks::with_defaults(quorum);
        assert!(explicit.check().is_err());
        assert!(Replica::new(explicit, blank_boot(), 0, &mut out).is_err());
    }

    // Group of one loaded from a durable superblock group area.
    let one_rec =
        GroupRecord::formation(Members::from_vec(vec![make_member(0, 0)]).expect("single member"));
    let area = GroupArea {
        role: MemberRole::Member,
        mark: AreaMark::None,
        node: 0,
        stint: 0,
        record: one_rec,
    }
    .to_arc();
    let mut area_cfg = Config::new(CLUSTER, 0, 0, 3, 3);
    area_cfg.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
    let area_boot = Boot {
        superblock: Some(SuperblockState {
            cluster_id: CLUSTER,
            ..SuperblockState::default()
        }),
        area: Some(area),
        batches: Vec::new(),
        repairs: true,
    };
    let mut out = Vec::new();
    assert!(Replica::new(area_cfg, area_boot, 0, &mut out).is_err());

    // Relaxed durability together with MemoryAcks::On.
    let mut relaxed = Config::new(CLUSTER, 0, 0, 3, 4);
    relaxed.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
    relaxed.relaxed_durability = true;
    assert!(relaxed.check().is_err());
    assert!(Replica::new(relaxed, blank_boot(), 0, &mut out).is_err());

    // Zero byte or age bounds.
    let mut zero_bytes = Config::new(CLUSTER, 0, 0, 3, 5);
    zero_bytes.memory_acks = MemoryAcks::On {
        quorum: MemoryQuorum::All,
        max_unsynced_bytes: 0,
        max_unsynced_age: DEFAULT_MAX_UNSYNCED_AGE,
    };
    assert!(zero_bytes.check().is_err());

    let mut zero_age = Config::new(CLUSTER, 0, 0, 3, 6);
    zero_age.memory_acks = MemoryAcks::On {
        quorum: MemoryQuorum::Majority,
        max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
        max_unsynced_age: 0,
    };
    assert!(zero_age.check().is_err());

    // MemoryAcks::Off permits both group of one and relaxed durability.
    let mut off_single = Config::new(CLUSTER, 0, 0, 1, 7);
    off_single.relaxed_durability = true;
    assert_eq!(off_single.memory_acks, MemoryAcks::Off);
    assert!(off_single.check().is_ok());
}

// Test 42: control (BATCH_FLAG_GROUP) entries never commit from memory and cap commit_mem below q.
#[test]
fn the_memory_point_stops_before_a_control_entry_that_is_not_durably_committed() {
    for quorum in [MemoryQuorum::All, MemoryQuorum::Majority] {
        let mut net = Net::new(&[0, 1, 2], move |c| {
            c.memory_acks = MemoryAcks::On {
                quorum,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 1_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        net.run(30); // refresh peer_heard across all voting members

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
        assert!(
            net.run_until(500, |g| !g.nodes[&p].hand_outs.is_empty()),
            "primary did not emit HandOut"
        );
        let (_, body) = net.nodes[&p].hand_outs[0].clone();
        let change_record = group_record_bytes(net.now, &body);

        // Pause all disks, advance commit_mem on an ordinary batch, then append marked entry q.
        net.hold_all_disks(true);
        let ord = net
            .submit_with_promise(p, b"ordinary", Promise::Replicated)
            .expect("ordinary batch");
        net.exchange_net();
        assert_eq!(net.r(p).commit_mem(), ord);
        assert_eq!(net.r(p).commit(), base);

        net.sent.clear();
        let mut sub_out = Vec::new();
        let q_lsn = net
            .nodes
            .get_mut(&p)
            .expect("p")
            .replica
            .submit_change(&change_record, &mut sub_out)
            .expect("submit_change");
        net.ingest(p, sub_out);
        assert_eq!(q_lsn, ord.next());

        // Outgoing Prepare for the marked control entry must have want == 0.
        let prep_wants: Vec<u8> = net
            .sent
            .iter()
            .filter(|(src, _, _)| *src == p)
            .filter_map(|(_, _, m)| match m.body {
                Body::Prepare { want, .. } => Some(want),
                _ => None,
            })
            .collect();
        assert!(!prep_wants.is_empty());
        assert!(prep_wants.iter().all(|&w| w == 0));

        net.sent.clear();
        net.exchange_net();
        let backups = net.backups(p);
        for &b in &backups {
            assert!(
                prepare_oks_from(&net, b)
                    .iter()
                    .all(|&(_, _, _, mem, _)| mem < q_lsn.0),
                "backup {b} must not early-ack marked control entry"
            );
        }
        assert_eq!(net.r(p).commit_mem(), ord);

        // Even spoofed PrepareOks claiming memory == q_lsn with the matching hash cannot cross q.
        let q_hash = net.r(p).hash_at(q_lsn).expect("q hash");
        let base_hash = net.r(p).hash_at(base).expect("base hash");
        let view = net.r(p).view();
        for &b in &backups {
            let spoof = Message::new(
                CLUSTER,
                0,
                b,
                view,
                Body::PrepareOk {
                    head: base.0,
                    hash: base_hash,
                    round: 100,
                    lease: 0,
                    memory: q_lsn.0,
                    memory_hash: q_hash,
                    low_water: 0,
                    store: StorePosition::NONE,
                },
            );
            net.deliver_raw(p, spoof);
        }
        assert_eq!(
            net.r(p).commit_mem(),
            ord,
            "{quorum:?}: commit_mem must stay strictly below control entry {q_lsn:?}"
        );

        // A spoofed Prepare carrying want > 0 on a marked batch counts an anomaly and never acks q.
        let b0 = backups[0];
        let parent = net.r(p).hash_at(ord).expect("ord hash");
        let mut marked_frame = Vec::new();
        let _ = encode_marked_batch(&mut marked_frame, q_lsn.0, view, parent, &change_record);
        let anomalies_before = net.r(b0).counters().anomalies;
        let bad_prep = Message::new(
            CLUSTER,
            0,
            p,
            view,
            Body::Prepare {
                commit: base.0,
                commit_mem: ord.0,
                want: 3,
                frame: Bytes::from(marked_frame),
            },
        );
        net.deliver_raw(b0, bad_prep);
        assert!(net.r(b0).counters().anomalies > anomalies_before);

        // Unpause p + b0 (old quorum = 2 met, new quorum = 3 NOT met): commit stops at ord.
        net.nodes.get_mut(&p).expect("p").hold_disk = false;
        net.nodes.get_mut(&b0).expect("b0").hold_disk = false;
        assert!(net.run_until(300, |g| g.r(p).commit() == ord));
        assert_eq!(net.r(p).epoch(), 0);
        assert_eq!(net.r(p).commit_mem(), ord);

        // Unpause b1 so both old (3 >= 2) and new (3 >= 3) majorities hold q durably: adopts epoch 1.
        net.nodes.get_mut(&backups[1]).expect("b1").hold_disk = false;
        assert!(net.run_until(500, |g| g.r(p).epoch() == 1));
        assert_eq!(net.r(p).commit(), q_lsn);
        assert_eq!(net.r(p).commit_mem(), q_lsn);
    }
}

// Test 71: commit_mem never moves backward across Recovery acks_mem reset, view change, v1 downgrade, or age expiry.
#[test]
fn the_memory_point_never_moves_back() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 120 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);

    // 1. Recovery announcement resets acks_mem[b1] and ignores stale rounds without lowering commit_mem.
    net.hold_all_disks(true);
    let l2 = net
        .submit_with_promise(p, b"m2", Promise::Replicated)
        .expect("l2");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), l2);
    assert_eq!(net.r(p).commit(), base);

    net.sent.clear();
    let l3 = net
        .submit_with_promise(p, b"m3", Promise::Replicated)
        .expect("l3");
    // Deliver Prepare(l3) to both backups, capturing b1's PrepareOk before p sees it.
    net.deliver_all_wire();
    let mut stale_b1_ok = None;
    let mut rest = VecDeque::new();
    while let Some(item) = net.wire.pop_front() {
        if item.0 == b1 && item.1 == p {
            stale_b1_ok = Some(Message::decode_at(item.2, &item.3).expect("decode"));
        } else {
            rest.push_back(item);
        }
    }
    net.wire = rest;
    net.exchange_net();
    let stale_b1_ok = stale_b1_ok.expect("captured b1 early PrepareOk for l3");
    assert_eq!(net.r(p).commit_mem(), l2);

    // Send Recovery from b1 to p: resets acks[b1] and acks_mem[b1] to 0, sets recovered[b1] = round + 1.
    net.deliver_raw(
        p,
        Message::new(CLUSTER, 0, b1, 0, Body::Recovery { nonce: 777 }),
    );
    assert_eq!(
        net.r(p).commit_mem(),
        l2,
        "resetting acks_mem[b1] must never lower commit_mem"
    );

    // Delivering the late stale-round PrepareOk must NOT advance commit_mem to l3.
    net.deliver_raw(p, stale_b1_ok);
    assert_eq!(
        net.r(p).commit_mem(),
        l2,
        "stale-round memory ack after Recovery must be ignored"
    );

    // Next heartbeat carries a fresh round >= recovered[b1]: b1's fresh echo advances commit_mem to l3.
    assert!(net.run_until(40, |g| g.r(p).commit_mem() == l3));
    assert_eq!(net.r(p).commit(), base);
    // Let one heartbeat propagate commit_mem == l3 to both backups before testing downgrade/view-change.
    net.run(15);
    assert_eq!(net.r(b1).commit_mem(), l3);
    assert_eq!(net.r(b2).commit_mem(), l3);

    // 2. Downgrading a peer link to version 1 keeps commit_mem at l3 while emitting commit_mem == commit.
    net.set_link_version(p, b2, 1);
    assert!(!net.r(p).memory_acks_active());
    assert_eq!(net.r(p).commit_mem(), l3);
    net.sent.clear();
    net.run(15); // triggers heartbeat encoded via Message::encode_at(1, ..) on p<->b2
    assert_eq!(net.r(p).commit_mem(), l3);
    for &(src, dst, ref m) in &net.sent {
        if src == p
            && dst == b2
            && let Body::Commit {
                commit, commit_mem, ..
            } = m.body
        {
            assert_eq!(commit_mem, commit);
        }
    }
    net.set_link_version(p, b2, 2);

    // 3. Age-bound expiry never lowers commit_mem (step with heartbeats to keep the view alive).
    net.run(130);
    assert!(net.r(p).memory_stats(net.now).oldest_unsynced_age > 120 * MS);
    assert_eq!(net.r(p).commit_mem(), l3);
    assert_eq!(net.r(b1).commit_mem(), l3);
    assert_eq!(net.r(b2).commit_mem(), l3);

    // 4. View change never lowers commit_mem on any surviving replica (checked every step by ingest).
    let old_view = net.r(p).view();
    net.isolate(p, true);
    net.nodes.get_mut(&b1).expect("b1").hold_disk = false;
    net.nodes.get_mut(&b2).expect("b2").hold_disk = false;
    assert!(
        net.run_until(800, |g| {
            g.nodes
                .iter()
                .filter(|&(&id, _)| id != p)
                .any(|(_, n)| n.replica.role() == Role::Primary && n.replica.view() > old_view)
        }),
        "surviving backups should elect a new primary"
    );
    assert!(net.r(p).commit_mem() >= l3);
    assert!(net.r(b1).commit_mem() >= l3);
    assert!(net.r(b2).commit_mem() >= l3);
}

// Test 73: a learner's memory acknowledgements never count toward Q (All or Majority).
#[test]
fn a_learners_memory_acknowledgement_never_counts_toward_q() {
    for quorum in [MemoryQuorum::All, MemoryQuorum::Majority] {
        let mut net = Net::new(&[0, 1, 2], move |c| {
            c.memory_acks = MemoryAcks::On {
                quorum,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 1_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.prime_exposure();
        net.run(30);

        let rec0 = net.r(p).group_record().clone();
        net.join_learner(3, 1, rec0);
        assert_eq!(net.r(3).member_role(), MemberRole::Learner);
        assert!(!net.r(3).memory_acks_active());

        let now = net.now;
        let mut out = Vec::new();
        net.nodes
            .get_mut(&p)
            .expect("p")
            .replica
            .change(now, MemberChange::Add(make_member(3, 1)), 0, &mut out)
            .expect("register learner");
        net.ingest(p, out);
        assert!(
            net.run_until(500, |g| g.r(3).held() == base),
            "learner failed to catch up to base"
        );

        let backups = net.backups(p);
        let (b1, b2) = (backups[0], backups[1]);
        net.hold_all_disks(true);

        // Cut enough voting backups so p + learner (+ remaining backup) falls 1 voting member short of Q.
        net.isolate(b2, true);
        if quorum == MemoryQuorum::Majority {
            net.isolate(b1, true);
        }

        net.sent.clear();
        let lsn = net
            .submit_with_promise(p, b"no-learner-vote", Promise::Replicated)
            .expect("submit");
        net.exchange_net();

        assert_eq!(net.r(3).head(), lsn, "learner received batch in memory");
        for &(head, hash, _, mem, mem_hash) in &prepare_oks_from(&net, 3) {
            assert_eq!(mem, head, "learner must never emit memory > head");
            assert_eq!(mem_hash, hash);
        }
        assert_eq!(net.r(p).commit_mem(), base);

        // Even a crafted PrepareOk from the learner carrying matching memory_hash (or head) is ignored for Q.
        let h = net.r(p).hash_at(lsn).expect("lsn hash");
        let base_h = net.r(p).hash_at(base).expect("base hash");
        let view = net.r(p).view();
        let spoof_mem = Message::in_epoch(
            CLUSTER,
            0,
            3,
            0,
            1,
            view,
            Body::PrepareOk {
                head: base.0,
                hash: base_h,
                round: 50,
                lease: 0,
                memory: lsn.0,
                memory_hash: h,
                low_water: 0,
                store: StorePosition::NONE,
            },
        );
        net.deliver_raw(p, spoof_mem);
        assert_eq!(
            net.r(p).commit_mem(),
            base,
            "{quorum:?}: learner memory ack must never count toward Q"
        );

        let spoof_dur = Message::in_epoch(
            CLUSTER,
            0,
            3,
            0,
            1,
            view,
            Body::PrepareOk {
                head: lsn.0,
                hash: h,
                round: 51,
                lease: 0,
                memory: lsn.0,
                memory_hash: h,
                low_water: 0,
                store: StorePosition::NONE,
            },
        );
        net.deliver_raw(p, spoof_dur);
        assert_eq!(net.r(p).commit(), base);
        assert_eq!(net.r(p).commit_mem(), base);

        // Reconnect the needed voting backup and send a new wanted batch (disks stay paused): now Q is met.
        if quorum == MemoryQuorum::Majority {
            net.isolate(b1, false);
        } else {
            net.isolate(b2, false);
        }
        let lsn2 = net
            .submit_with_promise(p, b"voter-back", Promise::Replicated)
            .expect("submit 2");
        assert!(
            net.run_until(200, |g| g.r(p).commit_mem() == lsn2),
            "{quorum:?}: commit_mem should advance once voting quorum replies"
        );
        assert_eq!(net.r(p).commit(), base);
    }
}

// Test 78: a replica sends DoViewChange only after its unsynced memory backlog is written to disk.
#[test]
fn a_replica_sends_its_do_view_change_only_once_its_backlog_is_written() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);
    let old_view = net.r(p).view();

    net.hold_all_disks(true);
    let mut last = base;
    for k in 0..3u8 {
        last = net
            .submit_with_promise(p, &[b'b', k], Promise::Replicated)
            .expect("submit backlog");
        net.exchange_net();
    }
    assert_eq!(net.r(p).commit_mem(), last);
    assert_eq!(net.r(p).commit(), base);
    assert_eq!(net.r(b1).held(), base);
    assert_eq!(net.r(b2).held(), base);

    // Cut primary so backups start pre-vote and enter ViewChange with 3 appends still queued.
    net.isolate(p, true);
    net.sent.clear();
    assert!(
        net.run_until(800, |g| {
            g.r(b1).role() == Role::ViewChange
                && g.r(b2).role() == Role::ViewChange
                && g.r(b1).view() > old_view
                && g.r(b2).view() > old_view
        }),
        "backups should enter ViewChange"
    );

    let dvc_count = |g: &Net| {
        g.sent
            .iter()
            .filter(|(_, _, m)| matches!(m.body, Body::DoViewChange { .. }))
            .count()
    };
    assert_eq!(dvc_count(&net), 0, "no DoViewChange while backlog waits");

    // Flush the first two backlog appends on both backups: 3rd append is still pending -> still no DVC.
    for _ in 0..2 {
        assert!(net.flush_disk_one(b1, true));
        assert!(net.flush_disk_one(b2, true));
        net.exchange_net();
        assert!(net.r(b1).held() < last);
        assert!(net.r(b2).held() < last);
        assert_eq!(
            dvc_count(&net),
            0,
            "DoViewChange sent before entire unsynced backlog completed"
        );
    }

    // Flush remaining pending ops (3rd append + ViewChange superblock): now DVC carries head == last.
    net.nodes.get_mut(&b1).expect("b1").hold_disk = false;
    net.nodes.get_mut(&b2).expect("b2").hold_disk = false;
    assert!(
        net.run_until(800, |g| {
            [b1, b2]
                .iter()
                .any(|&id| g.r(id).role() == Role::Primary && g.r(id).view() > old_view)
        }),
        "new view should start once backlog is flushed"
    );
    let dvcs: Vec<(u16, u64)> = net
        .sent
        .iter()
        .filter_map(|&(from, _, ref m)| match m.body {
            Body::DoViewChange { head, .. } => Some((from, head)),
            _ => None,
        })
        .collect();
    assert!(!dvcs.is_empty(), "expected DoViewChange after flush");
    for (from, head) in dvcs {
        assert_eq!(
            head, last.0,
            "replica {from} offered truncated head {head} instead of {last:?}"
        );
    }
    let new_p = if net.r(b1).role() == Role::Primary {
        b1
    } else {
        b2
    };
    assert!(net.run_until(300, |g| g.r(new_p).commit() == last));
    assert_eq!(net.r(new_p).head(), last);
}

// Test 89: any peer link at version 1 disables memory acks cleanly and emits only v1-encodable messages.
#[test]
fn a_link_at_peer_version_one_turns_the_mode_off_for_the_group_and_no_memory_acknowledgement_is_sent()
 {
    for quorum in [MemoryQuorum::All, MemoryQuorum::Majority] {
        let mut net = Net::new(&[0, 1, 2], move |c| {
            c.memory_acks = MemoryAcks::On {
                quorum,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 1_000 * MS,
            };
        });
        let p = net.settle(500);
        let base = net.commit_durable(b"base");
        let backups = net.backups(p);
        let (b1, b2) = (backups[0], backups[1]);

        // Node b2 negotiates peer protocol version 1 on both of its links.
        net.set_link_version(p, b2, 1);
        net.set_link_version(b1, b2, 1);
        for &id in &[0u16, 1, 2] {
            assert!(!net.r(id).memory_acks_active());
        }

        net.hold_all_disks(true);
        net.sent.clear();
        let lsn = net
            .submit_with_promise(p, b"v1-mixed", Promise::Replicated)
            .expect("submit");
        assert_eq!(net.r(p).counters().memory_fallback_peer_version, 1);

        // All outgoing Prepares must have want == 0 and commit_mem == commit (ingest also calls encode_at(1)).
        for &(src, _, ref m) in &net.sent {
            if src == p
                && let Body::Prepare {
                    commit,
                    commit_mem,
                    want,
                    ..
                } = m.body
            {
                assert_eq!(want, 0);
                assert_eq!(commit_mem, commit);
            }
        }

        net.exchange_net();
        for &id in &[0u16, 1, 2] {
            assert_eq!(net.r(id).counters().memory_acks_sent, 0);
            assert_eq!(net.r(id).commit_mem(), base);
            assert_eq!(net.r(id).commit(), base);
        }

        // Even if a crafted Prepare with want > 0 reaches b1 (which has a v1 link to b2), b1 refuses memory ack.
        let view = net.r(p).view();
        let parent = net.r(p).hash_at(lsn).expect("lsn hash");
        let mut raw_frame = Vec::new();
        let _ = zr_wal::batch::encode_batch(
            &mut raw_frame,
            lsn.next(),
            view,
            parent,
            &make_records(b"crafted"),
        );
        let fb_before = net.r(b1).counters().memory_fallback_peer_version;
        net.sent.clear();
        net.deliver_raw(
            b1,
            Message::new(
                CLUSTER,
                0,
                p,
                view,
                Body::Prepare {
                    commit: base.0,
                    commit_mem: lsn.0,
                    want: quorum.count(3) as u8,
                    frame: Bytes::from(raw_frame),
                },
            ),
        );
        assert_eq!(
            net.r(b1).counters().memory_fallback_peer_version,
            fb_before + 1
        );
        assert_eq!(net.r(b1).counters().memory_acks_sent, 0);
        assert_eq!(net.r(b1).commit_mem(), base);

        // Even if a crafted PrepareOk with memory > head reaches p while v1 link is present, p ignores it.
        let lsn_h = net.r(p).hash_at(lsn).expect("lsn hash");
        let base_h = net.r(p).hash_at(base).expect("base hash");
        for &b in &backups {
            net.deliver_raw(
                p,
                Message::new(
                    CLUSTER,
                    0,
                    b,
                    view,
                    Body::PrepareOk {
                        head: base.0,
                        hash: base_h,
                        round: 50,
                        lease: 0,
                        memory: lsn.0,
                        memory_hash: lsn_h,
                        low_water: 0,
                        store: StorePosition::NONE,
                    },
                ),
            );
        }
        assert_eq!(net.r(p).commit_mem(), base);

        // Unpause disks so the group commits durably, then upgrade both links to version 2.
        net.hold_all_disks(false);
        assert!(net.run_until(400, |g| g.r(p).commit() >= lsn));
        net.set_link_version(p, b2, 2);
        net.set_link_version(b1, b2, 2);
        // Clear any leftover crafted batch on b1 by settling only after a fresh group below.
        for &id in &[0u16, 1, 2] {
            assert!(net.r(id).memory_acks_active());
        }
    }

    // Upgrading all links from version 1 to version 2 re-enables early memory acknowledgements.
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let _ = net.commit_durable(b"base");
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);
    net.set_link_version(p, b2, 1);
    net.set_link_version(b1, b2, 1);
    assert!(!net.r(p).memory_acks_active());

    net.set_link_version(p, b2, 2);
    net.set_link_version(b1, b2, 2);
    assert!(net.r(p).memory_acks_active());

    let base = net.prime_exposure();
    net.hold_all_disks(true);
    let lsn = net
        .submit_with_promise(p, b"after-upgrade", Promise::Replicated)
        .expect("submit");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), lsn);
    assert_eq!(net.r(p).commit(), base);
}

#[test]
fn memory_acks_reject_mismatched_hash_and_invalid_want_and_keep_clear_peer_version() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let backups = net.backups(p);
    let (b1, b2) = (backups[0], backups[1]);

    // Check clear_peer_version restores active status.
    net.nodes
        .get_mut(&p)
        .expect("p")
        .replica
        .set_peer_version(b2, 1);
    assert!(!net.r(p).memory_acks_active());
    net.nodes
        .get_mut(&p)
        .expect("p")
        .replica
        .clear_peer_version(b2);
    assert!(net.r(p).memory_acks_active());

    net.hold_all_disks(true);
    let lsn = net
        .submit_with_promise(p, b"check-hash", Promise::Replicated)
        .expect("submit");
    net.wire.clear();

    let view = net.r(p).view();
    let base_h = net.r(p).hash_at(base).expect("base hash");
    let good_h = net.r(p).hash_at(lsn).expect("lsn hash");

    // Wrong memory_hash must be ignored by the primary.
    for &b in &[b1, b2] {
        net.deliver_raw(
            p,
            Message::new(
                CLUSTER,
                0,
                b,
                view,
                Body::PrepareOk {
                    head: base.0,
                    hash: base_h,
                    round: 10,
                    lease: 0,
                    memory: lsn.0,
                    memory_hash: good_h ^ 0xdead_beef,
                    low_water: 0,
                    store: StorePosition::NONE,
                },
            ),
        );
    }
    assert_eq!(net.r(p).commit_mem(), base);

    // Invalid want (< quorum or > n) on a backup is counted as an anomaly and ignored.
    let mut frame = Vec::new();
    let _ =
        zr_wal::batch::encode_batch(&mut frame, lsn, view, base_h, &make_records(b"check-hash"));
    let frame = Bytes::from(frame);
    for bad_want in [1u8, 4u8] {
        let before = net.r(b1).counters().anomalies;
        net.sent.clear();
        net.deliver_raw(
            b1,
            Message::new(
                CLUSTER,
                0,
                p,
                view,
                Body::Prepare {
                    commit: base.0,
                    commit_mem: base.0,
                    want: bad_want,
                    frame: frame.clone(),
                },
            ),
        );
        assert!(net.r(b1).counters().anomalies > before);
        assert_eq!(net.r(b1).counters().memory_acks_sent, 0);
    }
}

#[test]
fn mem_store_scan_compiles_cleanly_for_restarted_volatile_commit_mem() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.commit_durable(b"durable");
    let b1 = net.backups(p)[0];
    let sb = net.nodes[&b1].store.superblock.expect("sb");
    let batches = net.nodes[&b1].store.scan();
    let mut cfg = net.r(b1).config().clone();
    cfg.seed += 1;
    let boot = Boot {
        superblock: Some(sb),
        area: net.nodes[&b1].store.area.clone(),
        batches,
        repairs: true,
    };
    let mut out = Vec::new();
    let restarted = Replica::new(cfg, boot, net.now, &mut out).expect("restart");
    assert_eq!(restarted.commit(), sb.commit_lsn);
    assert_eq!(restarted.commit_mem(), restarted.commit());
    assert!(restarted.commit() <= base);
}

#[test]
fn peer_version_reupgrade_reemits_early_memory_ack() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let backups = net.backups(p);
    let b1 = backups[0];

    net.hold_all_disks(true);
    net.sent.clear();
    let l1 = net
        .submit_with_promise(p, b"reupgrade", Promise::Replicated)
        .expect("submit");
    let prepare_b1 = net
        .sent
        .iter()
        .find(|&&(src, dst, _)| src == p && dst == b1)
        .map(|(_, _, m)| m.clone())
        .expect("Prepare to b1");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), l1);
    assert_eq!(net.r(p).commit(), base);
    let acks_before = net.r(b1).counters().memory_acks_sent;
    assert!(acks_before >= 1);

    // Downgrade link to v1 (clears acks_mem, wanted_mem, and sent_mem_ack back to durable).
    net.set_link_version(p, b1, 1);
    assert!(!net.r(p).memory_acks_active());
    assert!(!net.r(b1).memory_acks_active());

    // Upgrade link back to v2 and re-deliver the Prepare carrying want = 3 for the same range.
    net.set_link_version(p, b1, V2);
    assert!(net.r(p).memory_acks_active());
    assert!(net.r(b1).memory_acks_active());
    net.sent.clear();
    net.deliver_raw(b1, prepare_b1);

    assert!(
        prepare_oks_from(&net, b1)
            .iter()
            .any(|&(head, _, _, mem, _)| head == base.0 && mem == l1.0),
        "backup must re-emit early memory PrepareOk for l1 after v1->v2 re-upgrade"
    );
    assert!(net.r(b1).counters().memory_acks_sent > acks_before);
}

#[test]
fn disk_failure_with_unsynced_memory_commit_stops_replica() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let b1 = net.backups(p)[0];

    net.hold_all_disks(true);
    let l1 = net
        .submit_with_promise(p, b"unsynced", Promise::Replicated)
        .expect("submit");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), l1);
    assert_eq!(net.r(p).commit(), base);

    // Fail the pending append on backup b1.
    let popped_b1 = net.nodes.get_mut(&b1).expect("b1").pending_disk.pop_front();
    assert!(matches!(popped_b1, Some(DiskOp::Append { .. })));
    net.sent.clear();
    let now = net.now;
    let mut out = Vec::new();
    net.nodes
        .get_mut(&b1)
        .expect("b1")
        .replica
        .disk_done(now, DiskDone::Failed, &mut out);
    net.ingest(b1, out);
    assert_eq!(net.r(b1).role(), Role::Stopped);
    assert!(prepare_oks_from(&net, b1).is_empty());

    // Fail the pending append on primary p.
    let popped_p = net.nodes.get_mut(&p).expect("p").pending_disk.pop_front();
    assert!(matches!(popped_p, Some(DiskOp::Append { .. })));
    let mut out_p = Vec::new();
    net.nodes
        .get_mut(&p)
        .expect("p")
        .replica
        .disk_done(now, DiskDone::Failed, &mut out_p);
    net.ingest(p, out_p);
    assert_eq!(net.r(p).role(), Role::Stopped);
    assert_eq!(net.r(p).commit_mem(), l1);
    assert_eq!(net.r(p).commit(), base);
    let err = net
        .submit_with_promise(p, b"after-fail", Promise::Replicated)
        .expect_err("stopped primary refuses submit");
    assert_eq!(err.code, RefusalCode::Stopped);
}

#[test]
fn membership_add_remove_replace_recalculates_memory_quorum() {
    fn adopt_change(
        net: &mut Net,
        target_epoch: u32,
        members: &[u16],
        change: MemberChange,
    ) -> u16 {
        let p = net.primary().expect("active primary");
        net.run(30);
        net.nodes.get_mut(&p).expect("p").hand_outs.clear();
        let now = net.now;
        let mut out = Vec::new();
        net.nodes
            .get_mut(&p)
            .expect("p")
            .replica
            .change(now, change, 0, &mut out)
            .expect("register change");
        net.ingest(p, out);
        assert!(
            net.run_until(800, |g| !g.nodes[&p].hand_outs.is_empty()),
            "primary did not emit HandOut for epoch {target_epoch}"
        );
        let (_, body) = net.nodes[&p].hand_outs[0].clone();
        let rec_bytes = group_record_bytes(net.now, &body);
        let mut sub_out = Vec::new();
        let _ = net
            .nodes
            .get_mut(&p)
            .expect("p")
            .replica
            .submit_change(&rec_bytes, &mut sub_out)
            .expect("submit_change");
        net.ingest(p, sub_out);
        assert!(
            net.run_until(1200, |g| {
                members.iter().all(|id| {
                    g.r(*id).epoch() == target_epoch
                        && matches!(g.r(*id).role(), Role::Primary | Role::Backup)
                }) && g
                    .primary()
                    .is_some_and(|pr| members.contains(&pr) && g.r(pr).epoch() == target_epoch)
            }),
            "members {members:?} did not adopt epoch {target_epoch}"
        );
        let new_p = net.primary().expect("new epoch primary");
        assert!(members.contains(&new_p));
        net.run(30);
        for &id in members {
            assert!(!net.r(id).exposed(), "adoption must clear exposed on {id}");
            assert_eq!(net.r(id).q_rec(), 0, "adoption must clear q_rec on {id}");
        }
        let _ = net.prime_exposure();
        new_p
    }

    fn want_sent(net: &Net, primary: u16) -> u8 {
        net.sent
            .iter()
            .filter(|&&(src, _, _)| src == primary)
            .find_map(|(_, _, m)| match m.body {
                Body::Prepare { want, .. } if want > 0 => Some(want),
                _ => None,
            })
            .expect("primary sent Prepare with want > 0")
    }

    for quorum in [MemoryQuorum::All, MemoryQuorum::Majority] {
        let mut net = Net::new(&[0, 1, 2], move |c| {
            c.memory_acks = MemoryAcks::On {
                quorum,
                max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
                max_unsynced_age: 2_000 * MS,
            };
        });
        let p0 = net.settle(500);
        let _ = net.prime_exposure();

        // Epoch 0 (3 voting members): All -> 3, Majority -> 2.
        let expected_3 = quorum.count(3) as u8;
        net.sent.clear();
        net.hold_all_disks(true);
        let l0 = net
            .submit_with_promise(p0, b"m0", Promise::Replicated)
            .expect("m0");
        assert_eq!(want_sent(&net, p0), expected_3);
        net.exchange_net();
        assert_eq!(net.r(p0).commit_mem(), l0);
        net.hold_all_disks(false);
        assert!(net.run_until(400, |g| g.r(p0).commit() >= l0));

        // Add node 3 -> epoch 1 (4 voting members): All -> 4, Majority -> 3.
        let rec0 = net.r(p0).group_record().clone();
        net.join_learner(3, 1, rec0);
        let p1 = adopt_change(
            &mut net,
            1,
            &[0, 1, 2, 3],
            MemberChange::Add(make_member(3, 1)),
        );
        let expected_4 = quorum.count(4) as u8;
        let b_e1: Vec<u16> = [0, 1, 2, 3].into_iter().filter(|&id| id != p1).collect();
        net.hold_all_disks(true);
        // Cut one voting backup: 3 of 4 reachable (enough for Majority=3, not enough for All=4).
        net.cut_pair(p1, b_e1[0], true);
        net.sent.clear();
        let l1 = net
            .submit_with_promise(p1, b"m1", Promise::Replicated)
            .expect("m1");
        assert_eq!(want_sent(&net, p1), expected_4);
        net.exchange_net();
        match quorum {
            MemoryQuorum::All => assert!(net.r(p1).commit_mem() < l1),
            MemoryQuorum::Majority => assert_eq!(net.r(p1).commit_mem(), l1),
        }
        net.cut_pair(p1, b_e1[0], false);
        net.hold_all_disks(false);
        assert!(net.run_until(500, |g| g.r(p1).commit() >= l1));

        // Remove backup b_e1[0] -> epoch 2 (3 voting members): All -> 3, Majority -> 2.
        let victim = b_e1[0];
        let rec1 = net.r(p1).group_record().clone();
        let victim_pos = rec1
            .members
            .position_of_node(victim)
            .expect("victim in epoch 1");
        let victim_stint = rec1.members.stint(victim_pos);
        let rem_e2: Vec<u16> = [0, 1, 2, 3]
            .into_iter()
            .filter(|&id| id != victim)
            .collect();
        let p2 = adopt_change(
            &mut net,
            2,
            &rem_e2,
            MemberChange::Remove {
                node: victim,
                stint: victim_stint,
            },
        );
        net.isolate(victim, true);
        net.hold_all_disks(true);
        net.sent.clear();
        let l2 = net
            .submit_with_promise(p2, b"m2", Promise::Replicated)
            .expect("m2");
        assert_eq!(want_sent(&net, p2), expected_3);
        net.exchange_net();
        assert_eq!(net.r(p2).commit_mem(), l2);
        net.hold_all_disks(false);
        assert!(net.run_until(500, |g| g.r(p2).commit() >= l2));

        // Replace one epoch-2 backup with node 4 -> epoch 3 (3 voting members): All -> 3, Majority -> 2.
        let old_node = rem_e2
            .iter()
            .copied()
            .find(|&id| id != p2)
            .expect("backup in epoch 2");
        let rec2 = net.r(p2).group_record().clone();
        let old_pos = rec2
            .members
            .position_of_node(old_node)
            .expect("old_node in epoch 2");
        let old_stint = rec2.members.stint(old_pos);
        net.join_learner(4, 1, rec2);
        let mut mem_e3: Vec<u16> = rem_e2
            .iter()
            .copied()
            .filter(|&id| id != old_node)
            .collect();
        mem_e3.push(4);
        let p3 = adopt_change(
            &mut net,
            3,
            &mem_e3,
            MemberChange::Replace {
                old_node,
                old_stint,
                new: make_member(4, 1),
            },
        );
        net.isolate(old_node, true);
        net.hold_all_disks(true);
        net.sent.clear();
        let l3 = net
            .submit_with_promise(p3, b"m3", Promise::Replicated)
            .expect("m3");
        assert_eq!(want_sent(&net, p3), expected_3);
        net.exchange_net();
        assert_eq!(net.r(p3).commit_mem(), l3);
        net.hold_all_disks(false);
        assert!(net.run_until(500, |g| g.r(p3).commit() >= l3));
    }
}

#[test]
fn truncation_and_view_declare_refuse_cutting_below_commit_mem() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();
    let base_h = net.r(p).hash_at(base).expect("base hash");
    let b1 = net.backups(p)[0];
    let old_view = net.r(p).view();

    net.hold_all_disks(true);
    let l1 = net
        .submit_with_promise(p, b"protected", Promise::Replicated)
        .expect("submit");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), l1);
    // Propagate commit_mem == l1 to backup b1 via a heartbeat.
    net.run(15);
    assert_eq!(net.r(b1).commit_mem(), l1);
    assert_eq!(net.r(b1).commit(), base);
    assert_eq!(net.r(b1).head(), l1);

    // 1. Forged StartView claiming head == base < commit_mem must be refused by declare().
    let members = net.r(b1).group_record().members.clone();
    let v_short = if members.primary_of(old_view + 1) != b1 {
        old_view + 1
    } else {
        old_view + 2
    };
    let sender_short = members.primary_of(v_short);
    net.nodes.get_mut(&b1).expect("b1").pending_disk.clear();
    let anomalies_before = net.r(b1).counters().anomalies;
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            sender_short,
            v_short,
            Body::StartView {
                commit: base.0,
                head: base.0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
    );
    assert!(net.r(b1).counters().anomalies > anomalies_before);
    assert_eq!(net.r(b1).head(), l1);
    assert_eq!(net.r(b1).commit_mem(), l1);
    assert!(
        net.nodes[&b1]
            .pending_disk
            .iter()
            .all(|op| !matches!(op, DiskOp::Truncate { after } if *after < l1.0)),
        "declare must not issue Truncate below commit_mem"
    );
    assert!(
        net.nodes[&b1]
            .pending_disk
            .iter()
            .all(|op| !matches!(op, DiskOp::Superblock(sb) if sb.view == v_short)),
        "declare must not write superblock stamping log_view when cut below commit_mem is refused"
    );

    // 2. Forged divergent header at l1 must be refused by take_header() without truncating l1.
    let v_div = if members.primary_of(v_short + 1) != b1 {
        v_short + 1
    } else {
        v_short + 2
    };
    let sender_div = members.primary_of(v_div);
    let mut div_frame = Vec::new();
    let _ = zr_wal::batch::encode_batch(&mut div_frame, l1, v_div, base_h, &make_records(b"evil"));
    let (div_hdr, div_marked) =
        decode_replica_batch_header(&div_frame).expect("decode divergent header");
    let div_mh = MarkedHeader::from_group_flag(div_hdr, div_marked);
    let div_hash = div_mh.hash();
    net.nodes.get_mut(&b1).expect("b1").pending_disk.clear();
    let anomalies_before = net.r(b1).counters().anomalies;
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            sender_div,
            v_div,
            Body::StartView {
                commit: base.0,
                head: l1.0,
                incarnation: 0,
                incarnation_at: 0,
            },
        ),
    );
    net.deliver_raw(
        b1,
        Message::new(
            CLUSTER,
            0,
            sender_div,
            v_div,
            Body::Headers {
                normal: true,
                log_view: v_div,
                head: l1.0,
                head_hash: div_hash,
                after: base.0,
                after_hash: base_h,
                base: 0,
                base_hash: 0,
                headers: vec![div_mh],
            },
        ),
    );
    assert!(net.r(b1).counters().anomalies > anomalies_before);
    assert_eq!(net.r(b1).head(), l1);
    assert_eq!(net.r(b1).commit_mem(), l1);
    assert!(
        net.nodes[&b1]
            .pending_disk
            .iter()
            .all(|op| !matches!(op, DiskOp::Truncate { after } if *after < l1.0)),
        "take_header must not issue Truncate below commit_mem"
    );
}

#[test]
fn read_with_replicated_passes_at_memory_commit_without_blocking_behind_durable_read() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::All,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();

    net.hold_all_disks(true);
    let lsn = net
        .submit_with_promise(p, b"mem-only", Promise::Replicated)
        .expect("submit replicated");
    net.exchange_net();
    assert_eq!(net.r(p).commit_mem(), lsn);
    assert_eq!(net.r(p).commit(), base);

    net.nodes.get_mut(&p).expect("p").read_ready.clear();

    // Queue a Durable read first (must wait for durable commit), then a
    // Replicated read behind it (must pass once commit_mem covers lsn and the
    // heartbeat round / lease check succeeds, without head-of-line blocking).
    let now = net.now;
    let mut out = Vec::new();
    net.nodes
        .get_mut(&p)
        .expect("p")
        .replica
        .read_with(now, 10, Promise::Durable, &mut out)
        .expect("durable read");
    net.nodes
        .get_mut(&p)
        .expect("p")
        .replica
        .read_with(now, 11, Promise::Replicated, &mut out)
        .expect("replicated read");
    net.ingest(p, out);
    net.exchange_net();

    assert_eq!(
        net.nodes[&p].read_ready,
        vec![(11, lsn)],
        "replicated read must pass at commit_mem while durable read waits"
    );

    // Release disk syncs: durable commit reaches lsn and releases read 10.
    net.hold_all_disks(false);
    assert!(net.run_until(400, |g| g.r(p).commit() >= lsn));
    assert_eq!(
        net.nodes[&p].read_ready,
        vec![(11, lsn), (10, lsn)],
        "durable read must pass once durable commit covers lsn"
    );
}

#[test]
fn want_memory_promotes_in_flight_durable_batch_to_memory_commit() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::On {
            quorum: MemoryQuorum::Majority,
            max_unsynced_bytes: DEFAULT_MAX_UNSYNCED_BYTES,
            max_unsynced_age: 1_000 * MS,
        };
    });
    let p = net.settle(500);
    let base = net.prime_exposure();

    net.hold_all_disks(true);
    let durable_lsn = net
        .submit_with_promise(p, b"durable-first", Promise::Durable)
        .expect("submit durable");
    net.exchange_net();
    assert_eq!(
        net.r(p).commit_mem(),
        base,
        "durable batch alone sends want=0 and does not advance commit_mem"
    );
    assert_eq!(net.r(p).commit(), base);

    // Promote the in-flight batch so a waiting Replicated batch can follow.
    let mut out = Vec::new();
    net.nodes
        .get_mut(&p)
        .expect("p")
        .replica
        .want_memory(durable_lsn, &mut out);
    net.ingest(p, out);
    net.exchange_net();

    assert_eq!(
        net.r(p).commit_mem(),
        durable_lsn,
        "want_memory must advance commit_mem without waiting for disks"
    );
    assert_eq!(net.r(p).commit(), base);

    // Calling want_memory again for an already-wanted position is a no-op.
    let mut again = Vec::new();
    net.nodes
        .get_mut(&p)
        .expect("p")
        .replica
        .want_memory(durable_lsn, &mut again);
    assert!(again.is_empty());
}

#[test]
fn set_now_prevents_stale_clock_from_age_capping_fresh_batch_under_all() {
    let mut net = Net::new(&[0, 1, 2], |c| {
        c.memory_acks = MemoryAcks::with_defaults(MemoryQuorum::All);
    });
    let p = net.settle(500);
    let base = net.prime_exposure();

    // Advance monotonic time by 50 ms (> DEFAULT_MAX_UNSYNCED_AGE = 10 ms)
    // without running a tick on the primary, then refresh the primary clock
    // with set_now before submitting a fresh Replicated batch.
    net.now += 50 * MS;
    net.hold_all_disks(true);
    let now = net.now;
    net.nodes.get_mut(&p).expect("p").replica.set_now(now);
    let lsn = net
        .submit_with_promise(p, b"after-idle", Promise::Replicated)
        .expect("submit after idle");
    net.exchange_net();

    assert_eq!(
        net.r(p).commit_mem(),
        lsn,
        "fresh batch submitted after idle gap must not be age-capped on the primary"
    );
    assert_eq!(net.r(p).commit(), base);
}
