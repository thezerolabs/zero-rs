//! Protocol-level integration tests for replicated blobs across membership
//! changes: primary-only uploads, step-down cancellation, view fencing,
//! staying-primary adoption, open-entry loading, quorum thresholds, epoch and
//! stint fencing, learner read-only/proposed exceptions, stateless retired
//! notices, and deadlock-free wholeness checks.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use zero_rs_cluster::{
    AddressUse, AreaMark, BlobBody, BlobConfig, BlobCopier, BlobDone, BlobMembers, BlobMessage,
    BlobName, BlobOp, BlobOutput, BlobRead, BlobStart, BlobStat, BlobWholeQuestion, Body, Boot,
    ChangeAccepted, Config, DEFAULT_CHANGE_HOLD, DiskDone, DiskOp, Found, GroupArea, GroupRecord,
    Member, MemberAddress, MemberChange, MemberRole, Members, Message, Output, Replica, Role,
    decode_replica_batch_header, retired_blob_notice,
};
use zr_base::crc32c;
use zr_core::record::put_group_record;
use zr_core::{BlobRef, BlobWriteId, Nanos, RefusalCode, Timestamp};
use zr_wal::SuperblockState;

const CLUSTER: u64 = 7;
const PARTITION: u32 = 0;
const MS: Nanos = 1_000_000;

fn make_blob(seed: u8, data: &[u8]) -> (BlobRef, [u8; 32]) {
    let mut hash = [0u8; 32];
    let mut sha = [0u8; 32];
    for i in 0..32 {
        hash[i] = seed.wrapping_add(i as u8);
        sha[i] = seed.wrapping_mul(3).wrapping_add(i as u8);
    }
    (
        BlobRef {
            hash,
            len: data.len() as u64,
        },
        sha,
    )
}

fn msg(from: u16, epoch: u32, stint: u64, view: u64, ask: u64, body: BlobBody) -> BlobMessage {
    BlobMessage {
        cluster_id: CLUSTER,
        partition: PARTITION,
        from,
        epoch,
        stint,
        view,
        ask,
        body,
    }
}

fn peer_addr(node: u16, port_base: u16) -> MemberAddress {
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
        addresses: vec![peer_addr(node, 7600)],
    }
}

fn members(pairs: &[(u16, u64)]) -> Members {
    Members::from_vec(pairs.iter().map(|&(n, s)| member(n, s)).collect()).expect("valid members")
}

fn copier_cfg(replica: u16, seed: u64) -> BlobConfig {
    let mut cfg = BlobConfig::new(CLUSTER, replica, seed);
    cfg.chunk = 256;
    cfg.retry = 50 * MS;
    cfg.pause = 200 * MS;
    cfg.offer_timeout = 500 * MS;
    cfg.load_timeout = 500 * MS;
    cfg
}

type BlobKey = ([u8; 32], u64);
type StoredBlob = (Bytes, [u8; 32], u64);

/// Minimal in-memory blob store keyed by `(hash, len)` for deterministic copier
/// unit tests.
#[derive(Default)]
struct MemBlobStore {
    blobs: BTreeMap<BlobKey, StoredBlob>,
    next_write: u64,
    writes: BTreeMap<u64, Vec<u8>>,
}

impl MemBlobStore {
    fn key(blob: &BlobRef) -> BlobKey {
        (blob.hash, blob.len)
    }

    fn put(&mut self, blob: BlobRef, sha256: [u8; 32], data: &[u8], expires: u64) {
        self.blobs.insert(
            Self::key(&blob),
            (Bytes::copy_from_slice(data), sha256, expires),
        );
    }

    fn contains(&self, blob: &BlobRef) -> bool {
        self.blobs.contains_key(&Self::key(blob))
    }

    fn exec(&mut self, op: BlobOp) -> BlobDone {
        match op {
            BlobOp::Stat { blob } => match self.blobs.get(&Self::key(&blob)) {
                Some((_, sha256, expires)) => BlobDone::Stat(Some(BlobStat {
                    sha256: *sha256,
                    expires: *expires,
                })),
                None => BlobDone::Stat(None),
            },
            BlobOp::ReadRaw { blob, offset, len } => match self.blobs.get(&Self::key(&blob)) {
                Some((data, sha256, expires)) => {
                    let start = (offset as usize).min(data.len());
                    let end = start.saturating_add(len).min(data.len());
                    BlobDone::ReadRaw(Some(BlobRead {
                        stat: BlobStat {
                            sha256: *sha256,
                            expires: *expires,
                        },
                        data: data.slice(start..end),
                    }))
                }
                None => BlobDone::ReadRaw(None),
            },
            BlobOp::Begin => {
                self.next_write += 1;
                let id = BlobWriteId(self.next_write);
                self.writes.insert(id.0, Vec::new());
                BlobDone::Begun(id)
            }
            BlobOp::Write { id, data } => {
                if let Some(buf) = self.writes.get_mut(&id.0) {
                    buf.extend_from_slice(&data);
                    BlobDone::Done
                } else {
                    BlobDone::Failed
                }
            }
            BlobOp::FinishCopy {
                id,
                blob,
                sha256,
                expires,
            } => {
                let Some(buf) = self.writes.remove(&id.0) else {
                    return BlobDone::Failed;
                };
                if buf.len() as u64 != blob.len {
                    return BlobDone::Mismatch;
                }
                let k = Self::key(&blob);
                let eff = self
                    .blobs
                    .get(&k)
                    .map(|(_, _, old)| {
                        if *old == 0 || expires == 0 {
                            0
                        } else {
                            (*old).max(expires)
                        }
                    })
                    .unwrap_or(expires);
                self.blobs.insert(k, (Bytes::from(buf), sha256, eff));
                BlobDone::Finished { expires: eff }
            }
            BlobOp::Restage {
                blob,
                expected_sha256,
                expires,
            } => {
                let k = Self::key(&blob);
                let Some((_, actual_sha, old)) = self.blobs.get_mut(&k) else {
                    return BlobDone::Stat(None);
                };
                if expected_sha256.is_some_and(|exp| exp != *actual_sha) {
                    return BlobDone::Mismatch;
                }
                let eff = if *old == 0 || expires == 0 {
                    0
                } else {
                    (*old).max(expires)
                };
                *old = eff;
                BlobDone::Stat(Some(BlobStat {
                    sha256: *actual_sha,
                    expires: eff,
                }))
            }
            BlobOp::Abort { id } => {
                self.writes.remove(&id.0);
                BlobDone::Done
            }
            BlobOp::Names { after, max } => {
                let mut entries = Vec::new();
                let mut more = false;
                for (&(hash, len), &(_, _, expires)) in &self.blobs {
                    if let Some(prev) = after
                        && (hash, len) <= (prev.hash, prev.len)
                    {
                        continue;
                    }
                    if entries.len() >= max {
                        more = true;
                        break;
                    }
                    entries.push(BlobName {
                        blob: BlobRef { hash, len },
                        expires,
                    });
                }
                BlobDone::Names {
                    entries,
                    end: !more,
                }
            }
            _ => BlobDone::Failed,
        }
    }
}

/// Minimal in-memory consensus network for testing `Replica` membership + blob
/// hooks directly without simulator wrappers.
struct MiniNode {
    replica: Replica,
    batches: BTreeMap<u64, Bytes>,
    superblock: Option<SuperblockState>,
    area: Option<Arc<[u8]>>,
    pending_disk: VecDeque<DiskOp>,
    hold_disk: bool,
    proposed_log: Vec<(u32, Option<Members>)>,
    members_log: Vec<(u32, MemberRole)>,
    roles_log: Vec<(u32, u64, Role)>,
    hand_outs: Vec<(u32, Bytes)>,
}

struct MiniNet {
    now: Nanos,
    nodes: BTreeMap<u16, MiniNode>,
    wire: VecDeque<(u16, Message)>,
    down: BTreeSet<u16>,
    auto_submit_change: bool,
}

impl MiniNet {
    fn formation(node_ids: &[u16], replicates_blobs: bool) -> Self {
        let pairs: Vec<(u16, u64)> = node_ids.iter().map(|&n| (n, 0)).collect();
        let list = members(&pairs);
        let mut net = Self {
            now: 100 * MS,
            nodes: BTreeMap::new(),
            wire: VecDeque::new(),
            down: BTreeSet::new(),
            auto_submit_change: true,
        };
        for &id in node_ids {
            let mut cfg = Config::new(
                CLUSTER,
                PARTITION,
                id,
                node_ids.len() as u16,
                10 + u64::from(id),
            );
            cfg.members = Some(list.as_slice().to_vec());
            cfg.replicates_blobs = replicates_blobs;
            cfg.heartbeat = 10 * MS;
            cfg.election_timeout = 80 * MS;
            cfg.request_timeout = 20 * MS;
            cfg.scrub_interval = 0;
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
            net.nodes.insert(
                id,
                MiniNode {
                    replica,
                    batches: BTreeMap::new(),
                    superblock: Some(sb),
                    area: None,
                    pending_disk: VecDeque::new(),
                    hold_disk: false,
                    proposed_log: Vec::new(),
                    members_log: Vec::new(),
                    roles_log: Vec::new(),
                    hand_outs: Vec::new(),
                },
            );
            net.apply(id, out);
        }
        net.drain_all();
        // Run two heartbeat intervals so backups echo PrepareOk and populate
        // `peer_heard` on the primary (satisfying catch-up Clause 2).
        for _ in 0..2 {
            net.now += 10 * MS;
            let now = net.now;
            let ids: Vec<u16> = net.nodes.keys().copied().collect();
            for id in ids {
                let mut out = Vec::new();
                net.nodes.get_mut(&id).unwrap().replica.tick(now, &mut out);
                net.apply(id, out);
            }
            net.drain_all();
        }
        net
    }

    fn apply(&mut self, id: u16, out: Vec<Output>) {
        let now = self.now;
        let auto = self.auto_submit_change;
        let mut submit_after = Vec::new();
        let node = self.nodes.get_mut(&id).expect("known node");
        for o in out {
            match o {
                Output::Send { to, message } => self.wire.push_back((to, message)),
                Output::Disk(op) => node.pending_disk.push_back(op),
                Output::Proposed {
                    epoch,
                    members: raw,
                } => {
                    let parsed = raw.map(|b| Members::decode(&b).expect("valid proposed members"));
                    node.proposed_log.push((epoch, parsed));
                }
                Output::Members { epoch, role, .. } => {
                    node.members_log.push((epoch, role));
                }
                Output::Role { epoch, view, role } => {
                    node.roles_log.push((epoch, view, role));
                }
                Output::HandOut { epoch, body } => {
                    node.hand_outs.push((epoch, body.clone()));
                    if auto {
                        submit_after.push(body);
                    }
                }
                _ => {}
            }
        }
        for body in submit_after {
            let mut rec = Vec::new();
            put_group_record(&mut rec, Timestamp(now), &body).expect("group record encodes");
            let mut more = Vec::new();
            let _ = self
                .nodes
                .get_mut(&id)
                .unwrap()
                .replica
                .submit_change(&rec, &mut more);
            self.apply(id, more);
        }
    }

    fn step_disk(&mut self, id: u16) -> bool {
        if self.down.contains(&id) {
            return false;
        }
        let op = {
            let n = self.nodes.get_mut(&id).unwrap();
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
                    n.batches.insert(first, frame);
                    DiskDone::Done
                }
                DiskOp::Truncate { after } => {
                    n.batches.retain(|&first, _| first <= after);
                    DiskDone::Done
                }
                DiskOp::Remove { first, last } => {
                    n.batches.retain(|&f, _| f < first || f > last);
                    DiskDone::Done
                }
                DiskOp::Release { upto } => {
                    n.batches.retain(|&f, _| f > upto);
                    DiskDone::Done
                }
                DiskOp::Superblock(sb) => {
                    n.superblock = Some(sb);
                    DiskDone::Done
                }
                DiskOp::SuperblockWithArea(sb, area) => {
                    n.superblock = Some(sb);
                    n.area = Some(area);
                    DiskDone::Done
                }
                DiskOp::Read { first } => DiskDone::Read(n.batches.get(&first).cloned()),
                _ => DiskDone::Done,
            }
        };
        let now = self.now;
        let mut out = Vec::new();
        self.nodes
            .get_mut(&id)
            .unwrap()
            .replica
            .disk_done(now, done, &mut out);
        self.apply(id, out);
        true
    }

    fn drain_all(&mut self) {
        for _ in 0..500 {
            let mut moved = false;
            let ids: Vec<u16> = self.nodes.keys().copied().collect();
            for id in ids {
                while self.step_disk(id) {
                    moved = true;
                }
            }
            while let Some((to, m)) = self.wire.pop_front() {
                moved = true;
                if self.down.contains(&to) || !self.nodes.contains_key(&to) {
                    continue;
                }
                let now = self.now;
                let mut out = Vec::new();
                self.nodes
                    .get_mut(&to)
                    .unwrap()
                    .replica
                    .receive(now, m, &mut out);
                self.apply(to, out);
            }
            if !moved {
                break;
            }
        }
    }

    fn primary(&self) -> Option<u16> {
        self.nodes
            .iter()
            .find(|(id, n)| !self.down.contains(*id) && n.replica.role() == Role::Primary)
            .map(|(id, _)| *id)
    }

    fn restart_from_disk(&mut self, id: u16) {
        let old = self.nodes.get(&id).expect("known node");
        let batches: Vec<Found> = old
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
            .collect();
        let boot = Boot {
            superblock: old.superblock,
            area: old.area.clone(),
            batches,
            repairs: true,
        };
        let cfg = old.replica.config().clone();
        let mut out = Vec::new();
        let replica = Replica::new(cfg, boot, self.now, &mut out).expect("replica restarts");
        let n = self.nodes.get_mut(&id).unwrap();
        n.replica = replica;
        n.pending_disk.clear();
        n.proposed_log.clear();
        n.members_log.clear();
        n.roles_log.clear();
        n.hand_outs.clear();
        self.down.remove(&id);
        self.apply(id, out);
    }
}

/// Helper that drains local store ops synchronously for one copier and collects
/// emitted non-store outputs.
fn exec_all_store_ops(
    copier: &mut BlobCopier,
    store: &mut MemBlobStore,
    now: Nanos,
    initial: &mut Vec<BlobOutput>,
) -> Vec<BlobOutput> {
    let mut queue: VecDeque<BlobOutput> = initial.drain(..).collect();
    let mut emitted = Vec::new();
    while let Some(item) = queue.pop_front() {
        match item {
            BlobOutput::Store { id, op } => {
                let done = store.exec(op);
                let mut next = Vec::new();
                copier.store_done(now, id, done, &mut next);
                queue.extend(next);
            }
            other => emitted.push(other),
        }
    }
    emitted
}

// ---------------------------------------------------------------------------
// 1. Primary-only uploads and open-entry loading refusal (Race C)
// ---------------------------------------------------------------------------

#[test]
fn non_primary_and_open_entry_loading_refuse_blob_uploads() {
    let members_3 = BlobMembers::group(3).unwrap();
    let (blob, sha) = make_blob(1, b"primary-only payload");
    let mut out = Vec::new();

    // Backup (default role on new) refuses with NotLeader and increments counter.
    let mut backup = BlobCopier::new(
        copier_cfg(1, 11),
        PARTITION,
        members_3.clone(),
        BlobStart::Whole,
    )
    .unwrap();
    let err = backup
        .offer(0, 1, blob, sha, 0, &mut out)
        .expect_err("backup must refuse offer");
    assert_eq!(err.code, RefusalCode::NotLeader);
    assert_eq!(backup.counters().non_primary_offers_refused, 1);
    assert!(out.is_empty());

    // Learner refuses with NotLeader even if set_role(Primary) is mistakenly called.
    let mut learner = BlobCopier::new(
        copier_cfg(9, 12),
        PARTITION,
        members_3.clone(),
        BlobStart::Whole,
    )
    .unwrap();
    assert_eq!(learner.member_role(), MemberRole::Learner);
    learner.set_role(0, Role::Primary, 0, false, &mut out);
    assert!(!learner.is_primary());
    let err = learner
        .offer(0, 1, blob, sha, 0, &mut out)
        .expect_err("learner must refuse offer");
    assert_eq!(err.code, RefusalCode::NotLeader);

    // Retired refuses with NotLeader.
    let mut retired = BlobCopier::new(
        copier_cfg(0, 13),
        PARTITION,
        members_3.clone(),
        BlobStart::Whole,
    )
    .unwrap();
    retired.set_role(0, Role::Primary, 0, false, &mut out);
    retired.set_retired(1, &mut out);
    let err = retired
        .offer(0, 1, blob, sha, 0, &mut out)
        .expect_err("retired must refuse offer");
    assert_eq!(err.code, RefusalCode::NotLeader);

    // Race C: primary loading an inherited open entry refuses with Overloaded
    // until loading_open_entry clears.
    let mut primary =
        BlobCopier::new(copier_cfg(0, 14), PARTITION, members_3, BlobStart::Whole).unwrap();
    primary.set_role(0, Role::Primary, 1, true, &mut out);
    let err = primary
        .offer(10, 1, blob, sha, 0, &mut out)
        .expect_err("loading_open_entry must refuse offer");
    assert_eq!(err.code, RefusalCode::Overloaded);
    assert_eq!(primary.counters().non_primary_offers_refused, 1);

    primary.set_role(20, Role::Primary, 1, false, &mut out);
    primary
        .offer(20, 1, blob, sha, 0, &mut out)
        .expect("primary accepts offer once open entry loaded");
    assert_eq!(primary.open_offers(), 1);
}

#[test]
fn replica_reports_loading_open_entry_until_inherited_entry_emits_proposed() {
    // 3-node group {0, 1, 2}. Initial primary `p0` registers Remove(b_other),
    // confirms wholeness, hands out the marked entry, and replicates it to
    // `b_next` (the next view's primary) without committing; after `p0` crashes
    // and `b_next` restarts from disk (empty RAM cache), electing `b_next`
    // must issue `DiskOp::Read(1)` and report `is_loading_open_entry() == true`
    // until `Output::Proposed(Some)` emits.
    let mut net = MiniNet::formation(&[0, 1, 2], true);
    let p0 = net.primary().expect("initial primary");
    let b_next = (p0 + 1) % 3;
    let b_other = (p0 + 2) % 3;

    net.down.insert(b_other);
    net.nodes.get_mut(&b_next).unwrap().hold_disk = true;

    let mut out = Vec::new();
    assert_eq!(
        net.nodes.get_mut(&p0).unwrap().replica.change(
            net.now,
            MemberChange::Remove {
                node: b_other,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
            &mut out
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.apply(p0, out);
    let q = net.nodes[&p0]
        .replica
        .blob_whole_question()
        .expect("clause 3 question active");
    for &(node_id, stint) in &[(p0, 0), (b_next, 0)] {
        let mut out = Vec::new();
        net.nodes
            .get_mut(&p0)
            .unwrap()
            .replica
            .note_blob_whole(net.now, q.epoch, q.view, node_id, stint, q.nonce, &mut out);
        net.apply(p0, out);
    }
    net.drain_all();
    // `p0` wrote the marked entry at LSN 1 and sent Prepare to `b_next`;
    // `b_next` has the marked batch queued in `pending_disk`. Flush ONLY
    // `b_next`'s Append so `b_next` has the uncommitted marked entry durably on
    // disk, drop its PrepareOk, crash `p0`, and restart `b_next` from disk
    // (empty RAM cache) so electing `b_next` must issue `DiskOp::Read(1)`.
    assert!(net.nodes[&p0].replica.head().0 >= 1);
    assert_eq!(net.nodes[&p0].replica.commit().0, 0);
    net.nodes.get_mut(&b_next).unwrap().hold_disk = false;
    while net.step_disk(b_next) {}
    net.wire.clear();
    assert!(net.nodes[&b_next].batches.contains_key(&1));
    assert_eq!(net.nodes[&b_next].replica.commit().0, 0);

    // Crash `p0`, restart `b_next` from disk (clears RAM cache), bring
    // `b_other` back, and elect `b_next` in the next view.
    net.down.insert(p0);
    net.restart_from_disk(b_next);
    net.down.remove(&b_other);
    let mut saw_loading = false;
    for _ in 0..40 {
        net.now += 10 * MS;
        let now = net.now;
        for &id in &[b_next, b_other] {
            let mut out = Vec::new();
            net.nodes.get_mut(&id).unwrap().replica.tick(now, &mut out);
            net.apply(id, out);
        }
        // Deliver messages first, inspect before completing Read ops on `b_next`.
        while let Some((to, m)) = net.wire.pop_front() {
            if net.down.contains(&to) {
                continue;
            }
            let mut out = Vec::new();
            net.nodes
                .get_mut(&to)
                .unwrap()
                .replica
                .receive(now, m, &mut out);
            net.apply(to, out);
            if net.nodes[&b_next].replica.role() == Role::Primary
                && net.nodes[&b_next].replica.is_loading_open_entry()
            {
                saw_loading = true;
            }
        }
        for &id in &[b_next, b_other] {
            while net.step_disk(id) {
                if net.nodes[&b_next].replica.role() == Role::Primary
                    && net.nodes[&b_next].replica.is_loading_open_entry()
                {
                    saw_loading = true;
                }
            }
        }
        if saw_loading && !net.nodes[&b_next].replica.is_loading_open_entry() {
            break;
        }
    }
    assert!(
        saw_loading,
        "new primary inheriting an uncommitted marked entry must report is_loading_open_entry()"
    );
    assert!(
        !net.nodes[&b_next].replica.is_loading_open_entry(),
        "is_loading_open_entry() must clear once open entry is loaded"
    );
    assert!(
        net.nodes[&b_next]
            .proposed_log
            .iter()
            .any(|(_, m)| m.is_some()),
        "loading inherited open entry must emit Output::Proposed(Some)"
    );
}

// ---------------------------------------------------------------------------
// 2. Step-down cancellation trap vs live-primary drop_change
// ---------------------------------------------------------------------------

#[test]
fn step_down_cancels_open_offers_and_never_completes_on_old_list_alone() {
    let mut store = MemBlobStore::default();
    let (blob, sha) = make_blob(2, b"joint step-down payload");
    store.put(blob, sha, b"joint step-down payload", 0);

    // Joint membership {0, 1, 2} -> {1, 2, 3}: {0, 1} is quorum in current (2/3)
    // and only 1/3 in next.
    let mut copier = BlobCopier::new(
        copier_cfg(0, 22),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 0), (1, 0), (2, 0)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut out = Vec::new();
    copier.set_role(0, Role::Primary, 1, false, &mut out);
    copier
        .set_proposed_stints(0, 0, Some(vec![(1, 0), (2, 0), (3, 10)]), &mut out)
        .unwrap();
    out.clear();
    copier.offer(10, 1, blob, sha, 0, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut copier, &mut store, 10, &mut out);
    let ask_1 = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 1, message } => Some(message.ask),
            _ => None,
        })
        .expect("Have sent to backup 1");

    out.clear();
    copier.receive(
        20,
        msg(1, 0, 0, 1, ask_1, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(
        out.is_empty(),
        "offer must not complete with only {{0, 1}} (1/3 in next)"
    );

    // Step-down output order: Output::Proposed(None) arrives BEFORE Output::Role(ViewChange).
    // set_proposed(None) MUST NOT synchronously emit BlobOutput::Held!
    out.clear();
    copier.set_proposed_stints(30, 0, None, &mut out).unwrap();
    assert!(
        !out.iter().any(|o| matches!(o, BlobOutput::Held { .. })),
        "set_proposed(None) must never synchronously auto-complete open offers"
    );

    // Then set_role(ViewChange) cancels the open offer with NotLeader!
    out.clear();
    copier.set_role(30, Role::ViewChange, 2, false, &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            BlobOutput::TimedOut { id: 1, refusal, .. } if refusal.code == RefusalCode::NotLeader
        )),
        "leaving Primary must cancel open offers with NotLeader, got {out:?}"
    );
    assert_eq!(copier.open_offers(), 0);

    // Contrast: live primary drops an un-handed-out change (`drop_change`) while
    // STAYING primary -> the offer still needs the quorum of the dropped set it
    // was open under, and completes once member 2 holds the body as well.
    let mut live = BlobCopier::new(
        copier_cfg(0, 23),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 0), (1, 0), (2, 0)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    out.clear();
    live.set_role(0, Role::Primary, 1, false, &mut out);
    live.set_proposed_stints(0, 0, Some(vec![(1, 0), (2, 0), (3, 10)]), &mut out)
        .unwrap();
    out.clear();
    live.offer(10, 7, blob, sha, 0, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut live, &mut store, 10, &mut out);
    let ask_of = |node: u16| {
        emitted
            .iter()
            .find_map(|o| match o {
                BlobOutput::Send { to, message } if *to == node => Some(message.ask),
                _ => None,
            })
            .unwrap()
    };
    let (ask_1, ask_2) = (ask_of(1), ask_of(2));
    out.clear();
    live.receive(
        20,
        msg(1, 0, 0, 1, ask_1, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(out.is_empty());
    live.set_proposed_stints(30, 0, None, &mut out).unwrap();
    assert!(!out.iter().any(|o| matches!(o, BlobOutput::Held { .. })));
    out.clear();
    live.tick(40, &mut out);
    assert!(
        !out.iter().any(|o| matches!(o, BlobOutput::Held { .. })),
        "{{0, 1}} is one of three in the dropped set, got {out:?}"
    );
    out.clear();
    live.receive(
        45,
        msg(2, 0, 0, 1, ask_2, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, BlobOutput::Held { id: 7, .. })),
        "live primary completes the offer once the dropped set has its quorum, got {out:?}"
    );

    // Calling `set_members` with a member set excluding self clears `is_primary`
    // and cancels open offers with `NotLeader`.
    out.clear();
    live.offer(50, 8, blob, sha, 0, &mut out).unwrap();
    let _ = exec_all_store_ops(&mut live, &mut store, 50, &mut out);
    assert_eq!(live.open_offers(), 1);
    out.clear();
    live.set_members(
        60,
        BlobMembers::single_stints(vec![(1, 0), (2, 0), (3, 10)]).unwrap(),
        &mut out,
    )
    .unwrap();
    assert!(!live.is_primary());
    assert_eq!(live.member_role(), MemberRole::Learner);
    assert!(
        out.iter().any(|o| matches!(
            o,
            BlobOutput::TimedOut { id: 8, refusal, .. } if refusal.code == RefusalCode::NotLeader
        )),
        "set_members dropping self from current must cancel open offers with NotLeader, got {out:?}"
    );
    assert_eq!(live.open_offers(), 0);
}

/// Opens offer `id` on a primary of `{0, 1, 2}` with `proposed` registered,
/// confirms the local copy and delivers `Held` from member 1. Returns the
/// copier and the asks sent to members 1 and 2.
fn primary_with_offer_held_by_one_backup(
    seed: u64,
    proposed: Vec<(u16, u64)>,
    id: u64,
    blob: BlobRef,
    sha: [u8; 32],
    store: &mut MemBlobStore,
) -> (BlobCopier, u64, u64) {
    let mut copier = BlobCopier::new(
        copier_cfg(0, seed),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 0), (1, 0), (2, 0)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut out = Vec::new();
    copier.set_role(0, Role::Primary, 1, false, &mut out);
    copier
        .set_proposed_stints(0, 0, Some(proposed), &mut out)
        .unwrap();
    out.clear();
    copier.offer(10, id, blob, sha, 0, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut copier, store, 10, &mut out);
    let ask_of = |node: u16| {
        emitted
            .iter()
            .find_map(|o| match o {
                BlobOutput::Send { to, message } if *to == node => Some(message.ask),
                _ => None,
            })
            .expect("Have sent to the backup")
    };
    let (ask_1, ask_2) = (ask_of(1), ask_of(2));
    out.clear();
    copier.receive(
        20,
        msg(1, 0, 0, 1, ask_1, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(
        out.is_empty(),
        "holders {{0, 1}} are one of three in the proposed set, got {out:?}"
    );
    (copier, ask_1, ask_2)
}

#[test]
fn dropped_proposed_set_is_still_needed_before_the_role_change_arrives() {
    let mut store = MemBlobStore::default();
    let (blob, sha) = make_blob(21, b"dropped proposal payload");
    store.put(blob, sha, b"dropped proposal payload", 0);

    // {0, 1, 2} -> {1, 2, 3}: holders {0, 1} are a quorum of the current set
    // and one of three in the proposed set.
    let (mut copier, ask_1, _) = primary_with_offer_held_by_one_backup(
        24,
        vec![(1, 0), (2, 0), (3, 10)],
        1,
        blob,
        sha,
        &mut store,
    );
    let mut out = Vec::new();

    // A step-down reaches the copier as two calls. Between them a tick runs
    // and a holder repeats its `Held`.
    copier.set_proposed_stints(30, 0, None, &mut out).unwrap();
    copier.tick(31, &mut out);
    copier.receive(
        32,
        msg(1, 0, 0, 1, ask_1, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    copier.tick(33, &mut out);
    assert!(
        !out.iter().any(|o| matches!(o, BlobOutput::Held { .. })),
        "an offer opened under a proposed set must not complete on the current set alone, got {out:?}"
    );
    assert_eq!(copier.open_offers(), 1);

    out.clear();
    copier.set_role(34, Role::ViewChange, 2, false, &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            BlobOutput::TimedOut { id: 1, refusal, .. } if refusal.code == RefusalCode::NotLeader
        )),
        "the role change cancels the offer with NotLeader, got {out:?}"
    );
    assert_eq!(copier.open_offers(), 0);
}

#[test]
fn offer_opened_between_step_down_member_update_and_role_change_cannot_complete_on_current_alone() {
    let mut store = MemBlobStore::default();
    let (blob, sha) = make_blob(29, b"new offer in step-down window");
    store.put(blob, sha, b"new offer in step-down window", 0);

    // {0, 1, 2} with proposed {1, 2, 3}: holders {0, 1} are a quorum of current
    // (2 of 3) and only 1 of 3 in the proposed set.
    let mut copier = BlobCopier::new(
        copier_cfg(0, 29),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 0), (1, 0), (2, 0)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut out = Vec::new();
    copier.set_role(0, Role::Primary, 1, false, &mut out);
    copier
        .set_proposed_stints(0, 0, Some(vec![(1, 0), (2, 0), (3, 10)]), &mut out)
        .unwrap();
    out.clear();

    // First half of step-down arrives: proposed set is dropped while role is
    // still Primary until set_role arrives.
    copier.set_proposed_stints(10, 0, None, &mut out).unwrap();
    out.clear();

    // A new offer is opened in the window before set_role arrives and finishes
    // local stat + backup 1's Held (reaching 2 of 3 in current {0, 1, 2}).
    copier.offer(11, 99, blob, sha, 0, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut copier, &mut store, 11, &mut out);
    let ask_1 = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to, message } if *to == 1 => Some(message.ask),
            _ => None,
        })
        .expect("Have sent to backup 1");
    out.clear();
    copier.receive(
        12,
        msg(1, 0, 0, 1, ask_1, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    copier.tick(13, &mut out);
    assert!(
        !out.iter().any(|o| matches!(o, BlobOutput::Held { .. })),
        "new offer opened before role change must not complete on current members alone, got {out:?}"
    );
    assert_eq!(copier.open_offers(), 1);

    // Second half of step-down arrives and cancels the offer with NotLeader.
    out.clear();
    copier.set_role(14, Role::ViewChange, 2, false, &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            BlobOutput::TimedOut { id: 99, refusal, .. } if refusal.code == RefusalCode::NotLeader
        )),
        "step-down role change must cancel the offer with NotLeader, got {out:?}"
    );
    assert_eq!(copier.open_offers(), 0);

    // Conversely, when a primary explicitly drops a change and confirms
    // Role::Primary via set_role, subsequent offers need current alone.
    let (blob2, sha2) = make_blob(30, b"after confirmed primary drop_change");
    store.put(blob2, sha2, b"after confirmed primary drop_change", 0);
    copier.set_role(20, Role::Primary, 3, false, &mut out);
    copier
        .set_proposed_stints(21, 0, Some(vec![(1, 0), (2, 0), (3, 10)]), &mut out)
        .unwrap();
    copier.set_proposed_stints(22, 0, None, &mut out).unwrap();
    copier.set_role(22, Role::Primary, 3, false, &mut out);
    out.clear();
    copier.offer(23, 100, blob2, sha2, 0, &mut out).unwrap();
    let emitted2 = exec_all_store_ops(&mut copier, &mut store, 23, &mut out);
    let ask2_1 = emitted2
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to, message } if *to == 1 => Some(message.ask),
            _ => None,
        })
        .expect("Have sent to backup 1");
    out.clear();
    copier.receive(
        24,
        msg(
            1,
            0,
            0,
            3,
            ask2_1,
            BlobBody::Held {
                blob: blob2,
                expires: 0,
            },
        ),
        &mut out,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, BlobOutput::Held { id: 100, .. })),
        "confirmed primary after drop_change completes new offer on current quorum, got {out:?}"
    );
}

#[test]
fn offer_completes_after_a_dropped_change_once_both_sets_have_a_quorum() {
    let mut store = MemBlobStore::default();
    let (blob, sha) = make_blob(22, b"dropped change, live primary");
    store.put(blob, sha, b"dropped change, live primary", 0);

    let (mut copier, _, ask_2) = primary_with_offer_held_by_one_backup(
        25,
        vec![(1, 0), (2, 0), (3, 10)],
        7,
        blob,
        sha,
        &mut store,
    );
    let mut out = Vec::new();

    // The primary drops the change and stays primary.
    copier.set_proposed_stints(30, 0, None, &mut out).unwrap();
    copier.tick(40, &mut out);
    assert!(
        !out.iter().any(|o| matches!(o, BlobOutput::Held { .. })),
        "holders {{0, 1}} are not a quorum of the dropped set, got {out:?}"
    );

    // Member 2 confirms: {0, 1, 2} holds a quorum of {0, 1, 2} and of
    // {1, 2, 3}.
    out.clear();
    copier.receive(
        50,
        msg(2, 0, 0, 1, ask_2, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, BlobOutput::Held { id: 7, .. })),
        "the offer completes once the dropped set has its quorum too, got {out:?}"
    );
    assert_eq!(copier.open_offers(), 0);
}

#[test]
fn offer_that_cannot_reach_a_dropped_set_ends_at_its_deadline() {
    let mut store = MemBlobStore::default();
    let (blob, sha) = make_blob(23, b"dropped change, unreachable set");
    store.put(blob, sha, b"dropped change, unreachable set", 0);

    // The proposed set {0, 3, 4} needs member 3 or 4 beside the primary.
    let (mut copier, _, ask_2) = primary_with_offer_held_by_one_backup(
        26,
        vec![(0, 0), (3, 10), (4, 10)],
        9,
        blob,
        sha,
        &mut store,
    );
    let mut out = Vec::new();
    copier.set_proposed_stints(30, 0, None, &mut out).unwrap();
    copier.receive(
        40,
        msg(2, 0, 0, 1, ask_2, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    copier.tick(41, &mut out);
    assert!(
        !out.iter().any(|o| matches!(o, BlobOutput::Held { .. })),
        "every current member holds the body, the dropped set does not, got {out:?}"
    );

    out.clear();
    copier.tick(10 * 1_000 * MS, &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            BlobOutput::TimedOut { id: 9, refusal, .. } if refusal.code == RefusalCode::Overloaded
        )),
        "the offer ends at its deadline, got {out:?}"
    );
    assert_eq!(copier.open_offers(), 0);
}

// ---------------------------------------------------------------------------
// 3. Primary self-removal counts self ONLY toward current, NEVER toward next
// ---------------------------------------------------------------------------

#[test]
fn primary_self_removal_counts_self_only_toward_current_and_not_proposed() {
    let mut store = MemBlobStore::default();
    let (blob, sha) = make_blob(3, b"self-removal body");
    store.put(blob, sha, b"self-removal body", 0);

    // Case A: Remove(primary 0): {0, 1, 2} -> {1, 2}.
    // Quorum(current) = 2, Quorum(next) = 2. Primary 0 is NOT in next!
    let mut copier = BlobCopier::new(
        copier_cfg(0, 31),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 0), (1, 0), (2, 0)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut out = Vec::new();
    copier.set_role(0, Role::Primary, 1, false, &mut out);
    copier
        .set_proposed_stints(0, 0, Some(vec![(1, 0), (2, 0)]), &mut out)
        .unwrap();
    out.clear();
    copier.offer(10, 1, blob, sha, 0, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut copier, &mut store, 10, &mut out);
    let ask_1 = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 1, message } => Some(message.ask),
            _ => None,
        })
        .unwrap();
    let ask_2 = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 2, message } => Some(message.ask),
            _ => None,
        })
        .unwrap();

    // Only peer 1 replies: holders = {0, 1} -> 2/3 in current, ONLY 1/2 in next!
    out.clear();
    copier.receive(
        20,
        msg(1, 0, 0, 1, ask_1, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(
        out.is_empty(),
        "self must not count toward proposed list {{1, 2}}"
    );

    // Peer 2 replies: holders = {0, 1, 2} -> 2/2 in next!
    out.clear();
    copier.receive(
        30,
        msg(2, 0, 0, 1, ask_2, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, BlobOutput::Held { id: 1, .. })),
        "offer must complete once both 1 and 2 confirm, got {out:?}"
    );
}

// ---------------------------------------------------------------------------
// 4. Race A view fencing (n = 3, n = 5, and List view fence)
// ---------------------------------------------------------------------------

#[test]
fn race_a_view_fencing_blocks_stale_primary_have_and_outdated_list_for_three_and_five_replicas() {
    let (blob, sha) = make_blob(4, b"stale view body");

    // Part A (n = 3): backup 1 advances fence_view to 2; old primary 0's view-1 Have is dropped.
    let mut b1 = BlobCopier::new(
        copier_cfg(1, 41),
        PARTITION,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut out = Vec::new();
    b1.set_role(0, Role::Backup, 2, false, &mut out);
    out.clear();
    b1.receive(
        10,
        msg(
            0,
            0,
            0,
            1, // stale view 1 < fence_view 2
            99,
            BlobBody::Have {
                scope: 0,
                blob,
                sha256: sha,
                expires: 0,
            },
        ),
        &mut out,
    );
    assert!(out.is_empty(), "stale-view Have must be dropped");
    assert_eq!(b1.counters().dropped_messages, 1);

    // Even if Have arrived in view 1 BEFORE fence_view bumped to 2, bumping
    // fence_view to 2 before HaveStat completes must suppress Held!
    let mut b1_race = BlobCopier::new(
        copier_cfg(1, 42),
        PARTITION,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    b1_race.set_role(0, Role::Backup, 1, false, &mut out);
    out.clear();
    b1_race.receive(
        10,
        msg(
            0,
            0,
            0,
            1,
            100,
            BlobBody::Have {
                scope: 0,
                blob,
                sha256: sha,
                expires: 0,
            },
        ),
        &mut out,
    );
    let BlobOutput::Store { id: stat_id, .. } = out.remove(0) else {
        panic!("expected HaveStat");
    };
    // Backup votes for view 2 before HaveStat returns!
    out.clear();
    b1_race.set_role(15, Role::ViewChange, 2, false, &mut out);
    out.clear();
    b1_race.store_done(
        20,
        stat_id,
        BlobDone::Stat(Some(BlobStat {
            sha256: sha,
            expires: 0,
        })),
        &mut out,
    );
    assert!(
        !out.iter().any(|o| matches!(
            o,
            BlobOutput::Send {
                message: BlobMessage {
                    body: BlobBody::Held { .. },
                    ..
                },
                ..
            }
        )),
        "backup must never emit view-1 Held after advancing fence_view to 2, got {out:?}"
    );

    // Part B (n = 5): primary 0 in view 1 sends Have; 1 is still in view 1 (accepts),
    // while 2, 3, 4 already voted for view 2 (all reject view-1 Have -> 0 cannot reach 3/5).
    let mut p0 = BlobCopier::new(
        copier_cfg(0, 43),
        PARTITION,
        BlobMembers::group(5).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut store0 = MemBlobStore::default();
    store0.put(blob, sha, b"stale view body", 0);
    p0.set_role(0, Role::Primary, 1, false, &mut out);
    out.clear();
    p0.offer(10, 1, blob, sha, 0, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut p0, &mut store0, 10, &mut out);

    let mut backups: BTreeMap<u16, (BlobCopier, MemBlobStore)> = BTreeMap::new();
    for id in 1..5u16 {
        let mut c = BlobCopier::new(
            copier_cfg(id, 43 + u64::from(id)),
            PARTITION,
            BlobMembers::group(5).unwrap(),
            BlobStart::Whole,
        )
        .unwrap();
        let mut s = MemBlobStore::default();
        s.put(blob, sha, b"stale view body", 0);
        let fv = if id == 1 { 1 } else { 2 };
        c.set_role(0, Role::Backup, fv, false, &mut Vec::new());
        backups.insert(id, (c, s));
    }
    let mut replies = Vec::new();
    for o in emitted {
        if let BlobOutput::Send { to, message } = o {
            let (c, s) = backups.get_mut(&to).unwrap();
            let mut bout = Vec::new();
            c.receive(20, message, &mut bout);
            for bo in exec_all_store_ops(c, s, 20, &mut bout) {
                if let BlobOutput::Send { message: rm, .. } = bo {
                    replies.push(rm);
                }
            }
        }
    }
    assert_eq!(replies.len(), 1, "only unfenced backup 1 may reply Held");
    assert_eq!(replies[0].from, 1);
    for rm in replies {
        let mut pout = Vec::new();
        p0.receive(30, rm, &mut pout);
        assert!(
            !pout.iter().any(|o| matches!(o, BlobOutput::Held { .. })),
            "stale view-1 primary must not reach 3/5 quorum"
        );
    }

    // Part C: `on_list` returns `covers: false` when responder's `view < msg.view`.
    let mut old_backup = BlobCopier::new(
        copier_cfg(2, 49),
        PARTITION,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut store2 = MemBlobStore::default();
    old_backup.set_role(0, Role::Backup, 1, false, &mut out);
    out.clear();
    old_backup.receive(
        10,
        msg(
            1,
            0,
            0,
            2, // requester is in view 2 > responder's view 1
            77,
            BlobBody::List {
                after: None,
                max: 16,
                pins: Vec::new(),
            },
        ),
        &mut out,
    );
    let emitted = exec_all_store_ops(&mut old_backup, &mut store2, 10, &mut out);
    assert!(
        emitted.iter().any(|o| matches!(
            o,
            BlobOutput::Send {
                to: 1,
                message: BlobMessage {
                    body: BlobBody::Names {
                        covers: false,
                        end: false,
                        ..
                    },
                    ..
                }
            }
        )),
        "stale-view responder must reply covers: false to higher-view List, got {emitted:?}"
    );
}

// ---------------------------------------------------------------------------
// 5. Race B: stay_primary adoption keeps Proposed active until epoch advances
// ---------------------------------------------------------------------------

#[test]
fn race_b_stay_primary_adoption_keeps_proposed_active_until_epoch_advances() {
    let mut net = MiniNet::formation(&[0, 1, 2], true);
    let p = net.primary().expect("initial primary");
    let removed = (p + 2) % 3;
    let survivor = (p + 1) % 3;

    // Register Remove(removed): primary `p` stays primary in epoch 1!
    let mut out = Vec::new();
    assert_eq!(
        net.nodes.get_mut(&p).unwrap().replica.change(
            net.now,
            MemberChange::Remove {
                node: removed,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
            &mut out
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.apply(p, out);
    assert_eq!(net.nodes[&p].proposed_log.len(), 1);
    assert!(net.nodes[&p].proposed_log[0].1.is_some());

    // Satisfy Clause 3 so primary `p` hands out and appends the entry.
    let q = net.nodes[&p]
        .replica
        .blob_whole_question()
        .expect("clause 3 question active");
    for &(node_id, stint) in &[(p, 0), (survivor, 0)] {
        let mut out = Vec::new();
        net.nodes
            .get_mut(&p)
            .unwrap()
            .replica
            .note_blob_whole(net.now, q.epoch, q.view, node_id, stint, q.nonce, &mut out);
        net.apply(p, out);
    }

    // Hold disk on `p` once the entry is appended so we catch `begin_adoption`
    // mid-flight (adopting superblock write queued on disk, not yet complete!).
    while net.step_disk(p) {}
    net.nodes.get_mut(&p).unwrap().hold_disk = true;
    net.nodes.get_mut(&p).unwrap().proposed_log.clear();
    net.nodes.get_mut(&p).unwrap().roles_log.clear();
    net.nodes.get_mut(&p).unwrap().members_log.clear();

    // Deliver Prepare to peers, flush their disks, deliver PrepareOk back to `p`.
    // Primary `p` commits the entry and calls `begin_adoption` with `stay_primary == true`!
    net.drain_all();
    assert_eq!(
        net.nodes[&p].replica.epoch(),
        0,
        "primary is still mid-adoption while its superblock write is held"
    );
    assert_eq!(
        net.nodes[&p].replica.role(),
        Role::Primary,
        "stay_primary adoption keeps Role::Primary"
    );
    assert!(
        !net.nodes[&p].proposed_log.iter().any(|(_, m)| m.is_none()),
        "stay_primary begin_adoption must NOT emit Output::Proposed(None): {:?}",
        net.nodes[&p].proposed_log
    );
    assert!(
        !net.nodes[&p]
            .roles_log
            .iter()
            .any(|(_, _, r)| *r != Role::Primary),
        "stay_primary begin_adoption must NOT emit Recovering role: {:?}",
        net.nodes[&p].roles_log
    );

    // Release `p`'s adopting superblock write -> emits Output::Members { epoch: 1 }.
    net.nodes.get_mut(&p).unwrap().hold_disk = false;
    net.drain_all();
    assert_eq!(net.nodes[&p].replica.epoch(), 1);
    assert_eq!(net.nodes[&p].replica.role(), Role::Primary);
    assert!(
        net.nodes[&p]
            .members_log
            .iter()
            .any(|&(ep, role)| ep == 1 && role == MemberRole::Member),
        "finish_adoption must emit Output::Members for epoch 1"
    );
}

// ---------------------------------------------------------------------------
// 6. Clause 3 wholeness checks: S2 pt 1, deadlock-free shrink, S2 pt 2,
//    recovery revocation, and NewAddress skip
// ---------------------------------------------------------------------------

#[test]
fn clause_3_wholeness_check_deadlock_free_and_fenced_by_nonce_and_recovery() {
    let (blob_x, sha_x) = make_blob(6, b"body held on A and C");
    let (blob_y, sha_y) = make_blob(7, b"body held on B and C");

    // Part A (S2 point 1): Learner D merges names from A and C showing blob_x,
    // but must NOT send WholeStatement until blob_x's body is durable locally!
    let mut learner_d = BlobCopier::new(
        copier_cfg(3, 61),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 0), (1, 0), (2, 0)]).unwrap(),
        BlobStart::Whole, // already finished initial sync before upload of blob_x
    )
    .unwrap();
    let mut store_d = MemBlobStore::default();
    let mut out = Vec::new();
    learner_d
        .set_epoch_members(
            0,
            0,
            1,
            55,
            MemberRole::Learner,
            vec![(0, 0), (1, 0), (2, 0)],
            &mut out,
        )
        .unwrap();
    learner_d.set_pin(PARTITION, 10).unwrap();
    out.clear();
    learner_d.receive(
        10,
        msg(
            0,
            0,
            0,
            1,
            0,
            BlobBody::WholeCheck {
                nonce: 1,
                pin_lsn: 10,
            },
        ),
        &mut out,
    );
    let list_asks: BTreeMap<u16, u64> = out
        .iter()
        .filter_map(|o| match o {
            BlobOutput::Send {
                to,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::List { .. },
                        ..
                    },
            } => Some((*to, *ask)),
            _ => None,
        })
        .collect();
    assert!(list_asks.contains_key(&0) && list_asks.contains_key(&2));

    // A (0) and C (2) answer Names containing blob_x (`w(3) = 2` whole members).
    out.clear();
    learner_d.receive(
        20,
        msg(
            0,
            0,
            0,
            1,
            list_asks[&0],
            BlobBody::Names {
                covers: true,
                end: true,
                entries: vec![BlobName {
                    blob: blob_x,
                    expires: 0,
                }],
            },
        ),
        &mut out,
    );
    learner_d.receive(
        20,
        msg(
            2,
            0,
            0,
            1,
            list_asks[&2],
            BlobBody::Names {
                covers: true,
                end: true,
                entries: vec![BlobName {
                    blob: blob_x,
                    expires: 0,
                }],
            },
        ),
        &mut out,
    );
    let emitted = exec_all_store_ops(&mut learner_d, &mut store_d, 20, &mut out);
    // D has merged w(3)=2 whole name lists, but blob_x is NOT on D's disk yet!
    assert!(
        !emitted.iter().any(|o| matches!(
            o,
            BlobOutput::Send {
                message: BlobMessage {
                    body: BlobBody::WholeStatement { .. },
                    ..
                },
                ..
            }
        )),
        "learner with merged names but missing body must NOT emit WholeStatement"
    );
    let want_msg = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send {
                to,
                message:
                    BlobMessage {
                        ask,
                        body: BlobBody::Want { blob, offset: 0 },
                        ..
                    },
            } if *blob == blob_x => Some((*to, *ask)),
            _ => None,
        })
        .expect("D must fetch missing blob_x");

    // Deliver blob_x's chunk -> FinishCopy makes it durable -> NOW D sends WholeStatement!
    let data_x = Bytes::from_static(b"body held on A and C");
    out.clear();
    learner_d.receive(
        30,
        msg(
            want_msg.0,
            0,
            0,
            1,
            want_msg.1,
            BlobBody::Chunk {
                blob: blob_x,
                sha256: sha_x,
                expires: 0,
                offset: 0,
                crc: crc32c(&data_x),
                chunk: data_x,
            },
        ),
        &mut out,
    );
    let emitted = exec_all_store_ops(&mut learner_d, &mut store_d, 30, &mut out);
    assert!(store_d.contains(&blob_x));
    assert!(
        emitted.iter().any(|o| matches!(
            o,
            BlobOutput::Send {
                to: 0,
                message: BlobMessage {
                    body: BlobBody::WholeStatement { nonce: 1 },
                    ..
                }
            }
        )),
        "learner emits WholeStatement once blob_x is durable, got {emitted:?}"
    );

    // Part B: Deadlock-free shrink {A=0, B=1, C=2} -> {A=0, B=1} with C DEAD!
    // Neither A nor B drops `is_whole()`, each needs `w(3) - 1 = 1` OTHER whole
    // member (`A` pulls `blob_y` from `B`, `B` pulls `blob_x` from `A`).
    let mut ca = BlobCopier::new(
        copier_cfg(0, 62),
        PARTITION,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut cb = BlobCopier::new(
        copier_cfg(1, 63),
        PARTITION,
        BlobMembers::group(3).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut sa = MemBlobStore::default();
    let mut sb = MemBlobStore::default();
    sa.put(blob_x, sha_x, b"body held on A and C", 0);
    sb.put(blob_y, sha_y, b"body held on B and C", 0);
    ca.set_role(0, Role::Primary, 1, false, &mut Vec::new());
    cb.set_role(0, Role::Backup, 1, false, &mut Vec::new());
    ca.set_pin(PARTITION, 5).unwrap();
    cb.set_pin(PARTITION, 5).unwrap();
    ca.set_proposed_stints(0, 0, Some(vec![(0, 0), (1, 0)]), &mut Vec::new())
        .unwrap();

    let question = BlobWholeQuestion {
        epoch: 0,
        view: 1,
        nonce: 1,
        pin_lsn: 5,
        missing: vec![(0, 0), (1, 0)],
    };
    let mut wire_ab: VecDeque<(u16, BlobMessage)> = VecDeque::new();
    let mut reported: BTreeSet<(u16, u64)> = BTreeSet::new();
    let mut out = Vec::new();
    ca.sync_whole_question(10, Some(&question), &mut out);
    for o in exec_all_store_ops(&mut ca, &mut sa, 10, &mut out) {
        match o {
            BlobOutput::Send { to: 1, message } => wire_ab.push_back((1, message)),
            BlobOutput::WholeReported { node, stint, .. } => {
                reported.insert((node, stint));
            }
            _ => {}
        }
    }
    let mut now = 10;
    for _ in 0..40 {
        while let Some((to, m)) = wire_ab.pop_front() {
            let (target, store) = if to == 0 {
                (&mut ca, &mut sa)
            } else {
                (&mut cb, &mut sb)
            };
            let mut o = Vec::new();
            target.receive(now, m, &mut o);
            for item in exec_all_store_ops(target, store, now, &mut o) {
                match item {
                    BlobOutput::Send { to: dst, message } if dst == 0 || dst == 1 => {
                        wire_ab.push_back((dst, message));
                    }
                    BlobOutput::WholeReported { node, stint, .. } => {
                        reported.insert((node, stint));
                    }
                    _ => {}
                }
            }
            assert!(
                ca.is_whole(),
                "A must never drop self.whole during QuestionRound"
            );
            assert!(
                cb.is_whole(),
                "B must never drop self.whole during QuestionRound"
            );
        }
        if reported.len() == 2 {
            break;
        }
        now += 20 * MS;
        for (target, store) in [(&mut ca, &mut sa), (&mut cb, &mut sb)] {
            let mut o = Vec::new();
            target.tick(now, &mut o);
            for item in exec_all_store_ops(target, store, now, &mut o) {
                match item {
                    BlobOutput::Send { to: dst, message } if dst == 0 || dst == 1 => {
                        wire_ab.push_back((dst, message));
                    }
                    BlobOutput::WholeReported { node, stint, .. } => {
                        reported.insert((node, stint));
                    }
                    _ => {}
                }
            }
        }
    }
    assert_eq!(
        reported,
        BTreeSet::from([(0, 0), (1, 0)]),
        "both A and B must confirm wholeness with C dead"
    );
    assert!(sa.contains(&blob_y), "A pulled blob_y from B");
    assert!(sb.contains(&blob_x), "B pulled blob_x from A");

    // Part C (S2 point 2 + Recovery revocation + NewAddress skip) on real Replica:
    let mut net = MiniNet::formation(&[0, 1, 2], true);
    net.auto_submit_change = false;
    let p = net.primary().expect("initial primary");
    let survivor = (p + 1) % 3;
    let removed = (p + 2) % 3;

    // Register Remove(removed) -> gets nonce_1.
    let mut out = Vec::new();
    assert_eq!(
        net.nodes.get_mut(&p).unwrap().replica.change(
            net.now,
            MemberChange::Remove {
                node: removed,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
            &mut out
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.apply(p, out);
    let q1 = net.nodes[&p]
        .replica
        .blob_whole_question()
        .expect("question 1 active");
    assert!(net.nodes[&p].hand_outs.is_empty());

    // Drop change 1 and re-register Remove(removed) -> strictly higher nonce_2!
    let mut out = Vec::new();
    assert_eq!(
        net.nodes.get_mut(&p).unwrap().replica.drop_change(&mut out),
        Ok(true)
    );
    net.apply(p, out);
    assert!(net.nodes[&p].replica.blob_whole_question().is_none());

    let mut out = Vec::new();
    assert_eq!(
        net.nodes.get_mut(&p).unwrap().replica.change(
            net.now,
            MemberChange::Remove {
                node: removed,
                stint: 0,
            },
            DEFAULT_CHANGE_HOLD,
            &mut out
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net.apply(p, out);
    let q2 = net.nodes[&p]
        .replica
        .blob_whole_question()
        .expect("question 2 active");
    assert!(
        q2.nonce > q1.nonce,
        "re-registered change must mint a higher nonce"
    );

    // Stale nonce_1 statements MUST be ignored!
    for &(node_id, stint) in &[(p, 0), (survivor, 0)] {
        let mut out = Vec::new();
        net.nodes.get_mut(&p).unwrap().replica.note_blob_whole(
            net.now, q1.epoch, q1.view, node_id, stint, q1.nonce, &mut out,
        );
        net.apply(p, out);
    }
    assert!(
        net.nodes[&p].hand_outs.is_empty(),
        "stale nonce_1 must not release Output::HandOut"
    );

    // Confirm survivor under nonce_2, then simulate survivor sending Body::Recovery
    // (disk loss / restart) -> survivor MUST be revoked from blob_whole.reported!
    let mut out = Vec::new();
    net.nodes
        .get_mut(&p)
        .unwrap()
        .replica
        .note_blob_whole(net.now, q2.epoch, q2.view, survivor, 0, q2.nonce, &mut out);
    net.apply(p, out);
    let q_after_1 = net.nodes[&p]
        .replica
        .blob_whole_question()
        .expect("still waiting on primary");
    assert!(!q_after_1.missing.contains(&(survivor, 0)));

    let mut out = Vec::new();
    net.nodes.get_mut(&p).unwrap().replica.receive(
        net.now,
        Message::in_epoch(
            CLUSTER,
            PARTITION,
            survivor,
            q2.epoch,
            0,
            q2.view,
            Body::Recovery { nonce: 777 },
        ),
        &mut out,
    );
    net.apply(p, out);
    let q_revoked = net.nodes[&p]
        .replica
        .blob_whole_question()
        .expect("still waiting");
    assert!(
        q_revoked.missing.contains(&(survivor, 0)),
        "Body::Recovery must revoke prior blob wholeness confirmation for survivor"
    );

    // Confirm both `p` and `survivor` under nonce_2 -> NOW Output::HandOut fires!
    for &(node_id, stint) in &[(p, 0), (survivor, 0)] {
        let mut out = Vec::new();
        net.nodes.get_mut(&p).unwrap().replica.note_blob_whole(
            net.now, q2.epoch, q2.view, node_id, stint, q2.nonce, &mut out,
        );
        net.apply(p, out);
    }
    assert_eq!(
        net.nodes[&p].hand_outs.len(),
        1,
        "valid nonce_2 statements must emit Output::HandOut"
    );

    // NewAddress skips Clause 3 entirely!
    let mut net2 = MiniNet::formation(&[0, 1, 2], true);
    net2.auto_submit_change = false;
    let p2 = net2.primary().expect("primary");
    let peer2 = (p2 + 1) % 3;
    let mut out = Vec::new();
    assert_eq!(
        net2.nodes.get_mut(&p2).unwrap().replica.change(
            net2.now,
            MemberChange::NewAddress {
                node: peer2,
                stint: 0,
                addresses: vec![peer_addr(peer2, 9100)],
            },
            DEFAULT_CHANGE_HOLD,
            &mut out,
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net2.apply(p2, out);
    assert!(
        net2.nodes[&p2].replica.blob_whole_question().is_none(),
        "NewAddress must skip Clause 3 blob wholeness check"
    );
    assert_eq!(
        net2.nodes[&p2].hand_outs.len(),
        1,
        "NewAddress must hand out immediately without WholeCheck"
    );

    // Learner recovery also revokes a learner's prior wholeness statement!
    let mut net3 = MiniNet::formation(&[0, 1, 2], true);
    net3.auto_submit_change = false;
    let p3 = net3.primary().expect("primary");
    let mut out = Vec::new();
    assert_eq!(
        net3.nodes.get_mut(&p3).unwrap().replica.change(
            net3.now,
            MemberChange::Add(member(3, 88)),
            DEFAULT_CHANGE_HOLD,
            &mut out,
        ),
        Ok(ChangeAccepted::UnderWay)
    );
    net3.apply(p3, out);
    let ql = net3.nodes[&p3]
        .replica
        .blob_whole_question()
        .expect("add learner question active");
    let mut out = Vec::new();
    net3.nodes
        .get_mut(&p3)
        .unwrap()
        .replica
        .note_blob_whole(net3.now, ql.epoch, ql.view, 3, 88, ql.nonce, &mut out);
    net3.apply(p3, out);
    assert!(
        !net3.nodes[&p3]
            .replica
            .blob_whole_question()
            .unwrap()
            .missing
            .contains(&(3, 88))
    );
    let mut out = Vec::new();
    net3.nodes.get_mut(&p3).unwrap().replica.receive(
        net3.now,
        Message::in_epoch(
            CLUSTER,
            PARTITION,
            3,
            ql.epoch,
            88,
            ql.view,
            Body::Recovery { nonce: 999 },
        ),
        &mut out,
    );
    net3.apply(p3, out);
    assert!(
        net3.nodes[&p3]
            .replica
            .blob_whole_question()
            .unwrap()
            .missing
            .contains(&(3, 88)),
        "learner Body::Recovery must revoke prior wholeness confirmation"
    );
}

// ---------------------------------------------------------------------------
// 7. R5 epoch fencing, R6 stint & learner rules (S2 pt 3), retired notices
// ---------------------------------------------------------------------------

#[test]
fn epoch_stint_learner_fencing_and_stateless_retired_blob_notice() {
    let (blob, sha) = make_blob(8, b"stint and learner body");
    let mut store = MemBlobStore::default();
    store.put(blob, sha, b"stint and learner body", 0);

    // R5: active member at epoch 2 drops epoch-1 message + emits rate-limited EpochNotice,
    // and silently drops epoch-3 message.
    let mut active = BlobCopier::new(
        copier_cfg(0, 71),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 10), (1, 20), (2, 30)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut out = Vec::new();
    active
        .set_epoch_members(
            0,
            2,
            1,
            10,
            MemberRole::Member,
            vec![(0, 10), (1, 20), (2, 30)],
            &mut out,
        )
        .unwrap();
    active.set_role(0, Role::Primary, 1, false, &mut out);

    // Lower epoch -> EpochNotice (first sent, second within retry window rate-limited).
    out.clear();
    active.receive(
        10,
        msg(1, 1, 20, 1, 1, BlobBody::Want { blob, offset: 0 }),
        &mut out,
    );
    assert_eq!(out, vec![BlobOutput::EpochNotice { to: 1 }]);
    out.clear();
    active.receive(
        20,
        msg(1, 1, 20, 1, 2, BlobBody::Want { blob, offset: 0 }),
        &mut out,
    );
    assert!(out.is_empty(), "lower-epoch notice must be rate-limited");

    // Higher epoch -> silently dropped (no EpochNotice).
    out.clear();
    active.receive(
        100 * MS,
        msg(1, 3, 20, 1, 3, BlobBody::Want { blob, offset: 0 }),
        &mut out,
    );
    assert!(out.is_empty());

    // Stateless `retired_blob_notice`: answers lower epoch only when Retired.
    let rec2 = GroupRecord {
        epoch: 2,
        q: 10,
        hash: 0xabcd,
        first_view: 0,
        members: members(&[(0, 10), (1, 20), (3, 40)]),
    };
    let retired_area = GroupArea {
        role: MemberRole::Retired,
        mark: AreaMark::None,
        node: 2,
        stint: 30,
        record: rec2.clone(),
    };
    let old_blob_msg = msg(1, 1, 20, 0, 5, BlobBody::Want { blob, offset: 0 });
    let notice = retired_blob_notice(CLUSTER, PARTITION, &retired_area, &old_blob_msg)
        .expect("retired area answers lower-epoch blob frame");
    assert_eq!(notice.epoch, 2);
    assert_eq!(notice.from, 2);
    assert_eq!(notice.stint, 30);
    assert!(matches!(notice.body, Body::Epoch { .. }));
    let same_epoch_msg = msg(1, 2, 20, 0, 5, BlobBody::Want { blob, offset: 0 });
    assert!(retired_blob_notice(CLUSTER, PARTITION, &retired_area, &same_epoch_msg).is_none());
    let active_area = GroupArea {
        role: MemberRole::Member,
        ..retired_area
    };
    assert!(retired_blob_notice(CLUSTER, PARTITION, &active_area, &old_blob_msg).is_none());

    // R6: wrong stint from a listed node is dropped + increments stint_mismatches
    // EVEN on read-only Want/List!
    let before_mm = active.counters().stint_mismatches;
    out.clear();
    active.receive(
        200 * MS,
        msg(1, 2, 999, 1, 4, BlobBody::Want { blob, offset: 0 }),
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(active.counters().stint_mismatches, before_mm + 1);

    // R6 Exception 1: Backup (with NO proposed list) serves read-only Want and List
    // to an unknown learner (3, 40), while NEVER counting learner None/Names toward R2/R3.
    let mut backup = BlobCopier::new(
        copier_cfg(1, 72),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 10), (1, 20), (2, 30)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    backup
        .set_epoch_members(
            0,
            2,
            1,
            20,
            MemberRole::Member,
            vec![(0, 10), (1, 20), (2, 30)],
            &mut out,
        )
        .unwrap();
    backup.set_role(0, Role::Backup, 1, false, &mut out);
    out.clear();
    backup.receive(
        10,
        msg(3, 2, 40, 1, 55, BlobBody::Want { blob, offset: 0 }),
        &mut out,
    );
    let emitted = exec_all_store_ops(&mut backup, &mut store, 10, &mut out);
    assert!(
        emitted.iter().any(|o| matches!(
            o,
            BlobOutput::Send {
                to: 3,
                message: BlobMessage {
                    body: BlobBody::Chunk { .. },
                    ..
                }
            }
        )),
        "backup must serve Want to unknown learner, got {emitted:?}"
    );
    out.clear();
    backup.receive(
        20,
        msg(
            3,
            2,
            40,
            1,
            56,
            BlobBody::List {
                after: None,
                max: 16,
                pins: Vec::new(),
            },
        ),
        &mut out,
    );
    let emitted = exec_all_store_ops(&mut backup, &mut store, 20, &mut out);
    assert!(
        emitted.iter().any(|o| matches!(
            o,
            BlobOutput::Send {
                to: 3,
                message: BlobMessage {
                    body: BlobBody::Names {
                        covers: true,
                        end: true,
                        ..
                    },
                    ..
                }
            }
        )),
        "backup must serve List to unknown learner, got {emitted:?}"
    );

    // R6 Exception 2 (S2 point 3): Primary with proposed = {(0,10),(1,20),(3,40)}
    // accepts Held from exact (3, 40) ONLY toward `next` (NEVER toward `current`!),
    // and rejects wrong stint (3, 41) and unlisted (4, 50).
    out.clear();
    active
        .set_proposed_stints(210 * MS, 2, Some(vec![(0, 10), (1, 20), (3, 40)]), &mut out)
        .unwrap();
    out.clear();
    active.offer(210 * MS, 1, blob, sha, 0, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut active, &mut store, 210 * MS, &mut out);
    let ask_3 = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 3, message } => Some(message.ask),
            _ => None,
        })
        .expect("primary sends Have to proposed learner 3");
    let ask_1 = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 1, message } => Some(message.ask),
            _ => None,
        })
        .unwrap();

    // Wrong stint (3, 41) -> dropped + stint_mismatches incremented.
    let mm_before = active.counters().stint_mismatches;
    out.clear();
    active.receive(
        220 * MS,
        msg(3, 2, 41, 1, ask_3, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(active.counters().stint_mismatches, mm_before + 1);

    // Exact learner (3, 40) confirms -> {0, 3} satisfies `next` (2/3), NOT `current` (1/3)!
    out.clear();
    active.receive(
        230 * MS,
        msg(3, 2, 40, 1, ask_3, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(
        out.is_empty(),
        "learner Held must count ONLY toward next and never satisfy current quorum"
    );

    // Now current member (1, 20) confirms -> {0, 1} in current AND {0, 1, 3} in next -> Held!
    out.clear();
    active.receive(
        240 * MS,
        msg(1, 2, 20, 1, ask_1, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, BlobOutput::Held { id: 1, .. })),
        "offer completes once both current and next reach quorum, got {out:?}"
    );

    // Rejoined node with new stint (2, 99) gets zero credit from old stint (2, 30).
    let mut rejoined = BlobCopier::new(
        copier_cfg(0, 74),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 10), (1, 20)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    rejoined
        .set_epoch_members(
            0,
            3,
            0,
            10,
            MemberRole::Member,
            vec![(0, 10), (1, 20)],
            &mut Vec::new(),
        )
        .unwrap();
    rejoined.set_role(0, Role::Primary, 0, false, &mut Vec::new());
    rejoined
        .set_proposed_stints(0, 3, Some(vec![(0, 10), (1, 20), (2, 99)]), &mut Vec::new())
        .unwrap();
    out.clear();
    rejoined.offer(10, 1, blob, sha, 0, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut rejoined, &mut store, 10, &mut out);
    let ask_2 = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send { to: 2, message } => Some(message.ask),
            _ => None,
        })
        .expect("Have sent to rejoined learner 2");
    let mm_rejoin = rejoined.counters().stint_mismatches;
    out.clear();
    rejoined.receive(
        20,
        msg(2, 3, 30, 0, ask_2, BlobBody::Held { blob, expires: 0 }),
        &mut out,
    );
    assert!(out.is_empty());
    assert_eq!(rejoined.counters().stint_mismatches, mm_rejoin + 1);

    // Unknown learner `Want` must NOT extend an open offer deadline on primary.
    let mut p_dead = BlobCopier::new(
        copier_cfg(0, 73),
        PARTITION,
        BlobMembers::single_stints(vec![(0, 10), (1, 20), (2, 30)]).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut big_store = MemBlobStore::default();
    let big_bytes = vec![0x5au8; 2048];
    let (big_blob, big_sha) = make_blob(12, &big_bytes);
    big_store.put(big_blob, big_sha, &big_bytes, 0);
    p_dead
        .set_epoch_members(
            0,
            2,
            1,
            10,
            MemberRole::Member,
            vec![(0, 10), (1, 20), (2, 30)],
            &mut Vec::new(),
        )
        .unwrap();
    p_dead.set_role(0, Role::Primary, 1, false, &mut Vec::new());
    out.clear();
    p_dead.offer(0, 1, big_blob, big_sha, 0, &mut out).unwrap();
    let _ = exec_all_store_ops(&mut p_dead, &mut big_store, 0, &mut out);
    // Unlisted learner (9, 900) pulls chunks across offsets up to 450ms ->
    // offer_timeout (500ms) MUST still fire at 500ms without extension!
    for step in 1..=4u64 {
        let now = step * 100 * MS;
        out.clear();
        p_dead.receive(
            now,
            msg(
                9,
                2,
                900,
                1,
                step,
                BlobBody::Want {
                    blob: big_blob,
                    offset: (step - 1) * 256,
                },
            ),
            &mut out,
        );
        let _ = exec_all_store_ops(&mut p_dead, &mut big_store, now, &mut out);
    }
    out.clear();
    p_dead.tick(500 * MS, &mut out);
    assert!(
        out.iter().any(|o| matches!(
            o,
            BlobOutput::TimedOut { id: 1, refusal, .. } if refusal.code == RefusalCode::Overloaded
        )),
        "unknown learner Want must not extend open offer deadline, got {out:?}"
    );
}

// ---------------------------------------------------------------------------
// 8. Small and even groups: R1/R2/R3 thresholds for n = 1, 2, 3, 4, 5
// ---------------------------------------------------------------------------

#[test]
fn small_and_even_groups_r1_r2_r3_thresholds() {
    assert_eq!(
        (BlobMembers::quorum_of(1), BlobMembers::whole_quorum_of(1)),
        (1, 1)
    );
    assert_eq!(
        (BlobMembers::quorum_of(2), BlobMembers::whole_quorum_of(2)),
        (2, 1)
    );
    assert_eq!(
        (BlobMembers::quorum_of(3), BlobMembers::whole_quorum_of(3)),
        (2, 2)
    );
    assert_eq!(
        (BlobMembers::quorum_of(4), BlobMembers::whole_quorum_of(4)),
        (3, 2)
    );
    assert_eq!(
        (BlobMembers::quorum_of(5), BlobMembers::whole_quorum_of(5)),
        (3, 3)
    );

    // n = 2: w(2) = 1 -> node 1 NotWhole becomes Whole from node 0 alone!
    let mut c2 = BlobCopier::new(
        copier_cfg(1, 81),
        PARTITION,
        BlobMembers::group(2).unwrap(),
        BlobStart::NotWhole { pins: Vec::new() },
    )
    .unwrap();
    let mut out = Vec::new();
    c2.tick(10, &mut out);
    let ask0 = out
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send {
                to: 0,
                message: BlobMessage { ask, .. },
            } => Some(*ask),
            _ => None,
        })
        .expect("List sent to peer 0");
    out.clear();
    c2.receive(
        20,
        msg(
            0,
            0,
            0,
            0,
            ask0,
            BlobBody::Names {
                covers: true,
                end: true,
                entries: Vec::new(),
            },
        ),
        &mut out,
    );
    assert!(c2.is_whole(), "n=2 sync completes from w(2)=1 peer");
    assert!(out.contains(&BlobOutput::Whole));

    // n = 4 with 1 peer down: w(4) = 2 -> R2 Absent needs 2 whole members (self + 1 peer)
    // and R3 sync needs 2 other whole members (succeeds with 1 of 3 peers down, NOT with 1 peer).
    let mut c4_sync = BlobCopier::new(
        copier_cfg(0, 82),
        PARTITION,
        BlobMembers::group(4).unwrap(),
        BlobStart::NotWhole { pins: Vec::new() },
    )
    .unwrap();
    out.clear();
    c4_sync.tick(10, &mut out);
    let asks: BTreeMap<u16, u64> = out
        .iter()
        .filter_map(|o| match o {
            BlobOutput::Send {
                to,
                message: BlobMessage { ask, .. },
            } => Some((*to, *ask)),
            _ => None,
        })
        .collect();
    assert_eq!(asks.len(), 3);

    // Peer 1 alone is NOT enough (1 < w(4) = 2).
    out.clear();
    c4_sync.receive(
        20,
        msg(
            1,
            0,
            0,
            0,
            asks[&1],
            BlobBody::Names {
                covers: true,
                end: true,
                entries: Vec::new(),
            },
        ),
        &mut out,
    );
    assert!(!c4_sync.is_whole(), "n=4 sync must wait for w(4)=2 peers");

    // Peer 2 answers while peer 3 stays dead -> 2 == w(4) -> Whole!
    out.clear();
    c4_sync.receive(
        30,
        msg(
            2,
            0,
            0,
            0,
            asks[&2],
            BlobBody::Names {
                covers: true,
                end: true,
                entries: Vec::new(),
            },
        ),
        &mut out,
    );
    assert!(c4_sync.is_whole(), "n=4 sync completes with 1 peer down");
    assert!(out.contains(&BlobOutput::Whole));

    // R2 Absent on n = 4 (whole node 0 + 1 whole peer = w(4) = 2).
    let mut c4_abs = BlobCopier::new(
        copier_cfg(0, 83),
        PARTITION,
        BlobMembers::group(4).unwrap(),
        BlobStart::Whole,
    )
    .unwrap();
    let mut empty_store = MemBlobStore::default();
    let (ghost, _) = make_blob(9, b"ghost body");
    out.clear();
    c4_abs.want(10, ghost, &mut out).unwrap();
    let emitted = exec_all_store_ops(&mut c4_abs, &mut empty_store, 10, &mut out);
    let (peer, want_ask) = emitted
        .iter()
        .find_map(|o| match o {
            BlobOutput::Send {
                to,
                message: BlobMessage { ask, .. },
            } => Some((*to, *ask)),
            _ => None,
        })
        .unwrap();
    // 1 whole peer sends None + self (whole) = 2 == w(4) -> Absent!
    out.clear();
    c4_abs.receive(
        20,
        msg(peer, 0, 0, 0, want_ask, BlobBody::None { blob: ghost }),
        &mut out,
    );
    assert!(
        out.contains(&BlobOutput::Absent { blob: ghost }),
        "n=4 R2 Absent needs w(4)=2 whole members (self + 1 peer), got {out:?}"
    );
}
