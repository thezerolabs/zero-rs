//! What the clients of a simulated group asked and were told, and the
//! checks made against it once the group has settled.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use zr_base::crc::crc32c_append;
use zr_cluster::{
    ChangeKind, EntryBody, GroupRecord, IncarnationCause, IncarnationChange, MemberChange,
    MemberRole, Members, Role, parse_incarnation_batch_body,
};
use zr_core::record::{RecordView, RecordWriter};
use zr_core::{Nanos, Promise, Timestamp};
use zr_wal::SuperblockState;
use zr_wal::batch::{BatchHeader, BatchMark, batch_header_hash_for, batch_records};

use super::store::Held;
use crate::history::Rule;
use crate::linear::{Op, OpKind, check_linearizable};

/// A rule of the replicated cluster that a simulated run checks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ClusterRule {
    /// Committed batches are the same everywhere: no two replicas, and no
    /// replica at two moments, saw different chain hashes committed at one
    /// position, and once the group settles every replica holds the same
    /// bytes.
    Agreement,
    /// A write acknowledged to its client is in the log, at the position it
    /// was given, after every crash, while a majority of the replicas
    /// survive.
    Durability,
    /// Damage to at most f replicas heals once every replica is up and
    /// every link restored: every batch on every disk reads back whole.
    Recovery,
    /// Appends and reads, placed in the order of the log, agree with the
    /// order in which they were answered and asked, and every read saw a
    /// prefix of the group's log.
    Linearizable,
    /// At most one replica is the primary of a view.
    OnePrimary,
    /// The log holds only what clients appended, each at the position it
    /// was given, and nothing that was refused.
    Invented,
    /// No replica saw an event the protocol rules out (its `anomalies`
    /// counter).
    Anomaly,
    /// Once faults stop, the group settles within the time allowed.
    Liveness,
    /// Every replica starts from what its store found.
    Boot,
    /// At every start, a replica trusts the log beside its superblock (its
    /// `distrusted_logs` counter), unless its disk lost or misplaced a write
    /// it reported durable, or failed a directory sync. Crashes and the
    /// other faults leave a log that follows on from where the superblock
    /// says it starts and reaches the commit point it records. A replica
    /// that does not trust its log forgets the views it voted in, keeps its
    /// batches on disk, and judges each past the first fault against its
    /// primary's log before anchoring; that is safe only on at most f
    /// replicas.
    TrustedLog,
    /// A replica acknowledges a batch to its primary only once its own
    /// store has answered its write of that batch, and of every batch
    /// before it: an append or a repair that was only given to the store
    /// is not yet held. Nor does a replica acknowledge a batch, or a
    /// primary count its own copy of one, at or past a batch of its log
    /// that it knows is damaged or whose chain hash it does not know.
    OwnWrite,
    /// Once a replica's store has answered a cut, no start of the replica
    /// finds a batch the cut removed, until a write of a batch there has
    /// begun again: after every crash, and under every fault but those
    /// that make a disk lie (a write lost or misdirected after its sync).
    /// On the store of a file for each batch, a cut that failed binds too
    /// from the next start that succeeds: a batch the cut was to remove
    /// that the start does not find, no later start finds either.
    Cut,
    /// At every trusted start, a replica's superblock holds a log view and a
    /// voted view no lower than the last superblock write its store answered,
    /// and stays marked as recovering while that write was marked unless a
    /// higher generation was written since; cleared at a lost disk and at an
    /// untrusted start, and excepted when the disk ever lost or misplaced a
    /// write or failed a directory sync.
    NoOlderVote,
    /// Once a replica's store has answered a superblock write since its last
    /// lost disk or untrusted start, every later start trusts its superblock
    /// unless damage at rest struck either superblock file or the disk ever
    /// lost or misplaced a write or failed a directory sync.
    SuperblockKept,
    /// A rule of the engine, held across failovers in a group that serves
    /// an application: each means for the group what it means for one
    /// engine on one disk, with the group's commit point for durability
    /// (D345).
    Engine(Rule),
    /// A rule of replicated blob storage: an upload is acknowledged only once
    /// a quorum of replicas holds it durably with a covering expiry, and every
    /// acknowledged upload named by a committed fact before expiry reads back
    /// intact from every whole replica.
    Blobs,
    /// Every replica's record of an epoch is the same record, every epoch
    /// entry in the settled log is a standalone marked batch whose body matches
    /// that record, no superblock commits at or past an entry its record does
    /// not cover, and no anchored superblock has a base at or past such an
    /// entry.
    Members,
    /// Whenever a commit is reported, every committed position is held durably
    /// by a quorum (`n / 2 + 1`) of the list in force (the highest epoch any
    /// replica has durably adopted), counted by node number and stint.
    QuorumHeld,
    /// Every primary reported for an epoch and view matches the member that the
    /// epoch's list maps that view to with the listed stint, learners and
    /// retired replicas never report primary or view-change roles, and
    /// same-epoch messages carrying a wrong stint are never acted on.
    Counted,
    /// In the settled log, no batch that follows a group-entry batch carries a
    /// view below the first view that entry names.
    Stretch,
    /// A node enters each epoch above 0 by R4 adoption at most once across its
    /// lifetime, restarts and lost disks included.
    OneEntry,
    /// Every batch covered by the replicated-memory commit point stays in the
    /// settled log unless a valid incarnation change closes its incarnation
    /// below it, and an automatic incarnation change drops only batches whose
    /// memory acknowledgers all suffered an unclean stop before disk durability.
    MemoryKept,
    /// Every durable answer, default read, standby, snapshot, and default
    /// subscriber stays at or below the durable commit point, and no durably
    /// committed batch is ever lost across an incarnation change.
    DefaultUntouched,
    /// Every replicated-memory answer missing from the settled log lies above a
    /// committed closed incarnation boundary, and every replicated-memory answer
    /// not above its closed boundary remains intact in the settled log.
    MemoryReported,
    /// No replica sends a memory acknowledgement or counts its own unsynced
    /// head beyond its configured unsynced byte or age bounds.
    BacklogBounded,
    /// Within an incarnation each idempotency key has one outcome, and across
    /// an incarnation boundary a lost replicated-memory command never reappears
    /// while its retry in the new incarnation decides cleanly once.
    MemoryOneOutcome,
    /// No reader, standby, or snapshot holds a position of a closed incarnation
    /// above its kept boundary as if it belonged to a newer incarnation.
    ReaderBoundary,
    /// Once settled after any incarnation change, every active member agrees on
    /// incarnation number, decision time, closed boundaries, and log bytes.
    IncarnationAgreement,
    /// Whenever a replica sends a memory acknowledgement (`memory > head`) or a
    /// primary advances `commit_mem` counting its own unsynced head past `held`,
    /// every superblock state durable, in flight, or queued on that replica
    /// holds `exposed` with `0 < q_rec <= Q`.
    ExposureOrder,
    /// A replica with `lost_memory` never claims kept memory in a view change,
    /// never clears `exposed` on clean shutdown while `lost_memory` holds, and
    /// clears `lost_memory` only after durable catch-up or an incarnation
    /// change; a collector never starts a view without an incarnation change
    /// unless at least `k = n - q_min + 1` senders kept memory.
    LostMemoryRule,
    /// While replicated-memory acknowledgements are off on a replica, it never
    /// requests memory acknowledgements, never sends `memory > head`, and never
    /// advances `commit_mem` above `commit`.
    DiskModeUnchanged,
    /// A replica's log incarnation rises only by taking a verified incarnation
    /// entry or installing a snapshot past one and falls only on truncation
    /// cutting one, no sound replica halts on a valid incarnation entry, and
    /// every collector incarnation decision satisfies its automatic or operator
    /// waiver preconditions.
    OneDecider,
    /// No query, subscription, or durability wait naming an incarnation and
    /// position strictly past that incarnation's closed boundary is answered;
    /// each is refused with `PositionLost` naming that incarnation and boundary.
    NoStalePosition,
    /// No durable answer, `after_commit` hook, default query, default push,
    /// rejection, or held refusal is released above the engine's durable point,
    /// including at step-down, halt, or shutdown.
    NothingPastDurable,
}

/// One broken rule, and what broke it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterViolation {
    /// The rule.
    pub rule: ClusterRule,
    /// What was seen.
    pub detail: String,
}

impl fmt::Display for ClusterViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.rule, self.detail)
    }
}

/// The bytes of record `j` of write `op`: the two numbers, then padding
/// that follows from them.
pub(crate) fn payload(op: u64, j: u16, pad: usize) -> Vec<u8> {
    let mut p = Vec::with_capacity(10 + pad);
    p.extend_from_slice(&op.to_le_bytes());
    p.extend_from_slice(&j.to_le_bytes());
    let seed = (op as u8).wrapping_mul(31).wrapping_add(j as u8);
    p.extend((0..pad).map(|k| seed.wrapping_add(k as u8)));
    p
}

/// Wraps [`payload`] in a version-1 [`RecordWriter`] record carrying timestamp
/// `at`, so raw-mode replicated-memory tests provide valid record timestamps
/// when deciding incarnation entries and noting snapshot times.
pub(crate) fn payload_record(op: u64, j: u16, pad: usize, at: Timestamp) -> Vec<u8> {
    let inner = payload(op, j, pad);
    let mut out = Vec::with_capacity(inner.len() + 32);
    let mut writer = RecordWriter::begin(&mut out, at, None, None, b"sim", &[]);
    writer.fact(|buf| buf.extend_from_slice(&inner));
    writer.finish();
    out
}

fn parse_raw(record: &[u8]) -> Option<(u64, u16)> {
    let op = u64::from_le_bytes(record.get(..8)?.try_into().ok()?);
    let j = u16::from_le_bytes(record.get(8..10)?.try_into().ok()?);
    (payload(op, j, record.len() - 10) == record).then_some((op, j))
}

fn parse(record: &[u8]) -> Option<(u64, u16)> {
    if let Some(found) = parse_raw(record) {
        return Some(found);
    }
    let view = RecordView::parse(record).ok()?;
    if view.key != b"sim" {
        return None;
    }
    let mut facts = view.facts();
    let first = facts.next()?;
    if facts.next().is_some() {
        return None;
    }
    parse_raw(first)
}

/// A write a replica took.
#[derive(Clone, Debug)]
pub(crate) struct Write {
    pub op: u64,
    pub node: usize,
    pub first: u64,
    pub last: u64,
    pub hash: u64,
    pub count: u32,
    /// The CRC-32C of its payloads, one after another.
    pub digest: u32,
    pub invoked: u64,
    pub acked: Option<u64>,
    /// Promise requested when the batch was submitted.
    pub promise: Promise,
    /// Sequence number and incarnation at which `commit_mem` acknowledged a
    /// `Promise::Replicated` write.
    pub mem_acked: Option<(u64, u32)>,
}

/// A read a replica took.
#[derive(Clone, Debug)]
pub(crate) struct Read {
    pub node: usize,
    pub invoked: u64,
    /// When it was answered, the position it saw, and the chain hash
    /// there.
    pub answered: Option<(u64, u64, Option<u64>)>,
}

/// One batch of the group's log once it has settled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Batch {
    pub header: BatchHeader,
    pub mark: BatchMark,
    pub bytes: Vec<u8>,
}

impl Batch {
    /// The batch's chain hash, folding the control mark bits (`Plain`, `Group`,
    /// or `Incarnation`) into the header word.
    pub(crate) fn hash(&self) -> u64 {
        batch_header_hash_for(&self.header, self.mark)
    }
}

/// Computes the expected `(ChangeKind, Members)` resulting from applying
/// `change` to `current`, for checking settled entries against operator
/// requests ([`ClusterRule::Invented`]).
pub(crate) fn expected_change_result(
    current: &Members,
    change: &MemberChange,
) -> Option<(ChangeKind, Members)> {
    let mut list = current.as_slice().to_vec();
    let kind = match change {
        MemberChange::Add(member) => {
            if current.contains_node(member.node) {
                return None;
            }
            list.push(member.clone());
            ChangeKind::Add
        }
        MemberChange::Remove { node, stint } => {
            let pos = current.position_of(*node, *stint)?;
            list.remove(pos);
            ChangeKind::Remove
        }
        MemberChange::Replace {
            old_node,
            old_stint,
            new,
        } => {
            let pos = current.position_of(*old_node, *old_stint)?;
            if current.contains_node(new.node) {
                return None;
            }
            list[pos] = new.clone();
            ChangeKind::Replace
        }
        MemberChange::NewAddress {
            node,
            stint,
            addresses,
        } => {
            let pos = current.position_of(*node, *stint)?;
            list[pos].addresses = addresses.clone();
            ChangeKind::NewAddress
        }
    };
    let next = Members::from_vec(list).ok()?;
    Some((kind, next))
}

/// Everything the clients saw, in the order it happened.
#[derive(Default)]
pub(crate) struct History {
    /// The order of events: every request and answer takes the next
    /// number.
    pub seq: u64,
    pub writes: Vec<Write>,
    pub refused: BTreeSet<u64>,
    /// Writes not yet acknowledged, by replica slot: indexes into `writes`.
    pub pending: Vec<Vec<usize>>,
    pub reads: BTreeMap<u64, Read>,
    /// Every commit point seen, at any replica: the chain hash there.
    pub committed: BTreeMap<u64, u64>,
    /// The primary of each `(epoch, view)`, as replicas reported it (node id).
    pub primaries: BTreeMap<(u32, u64), u16>,
    /// The writes an engine (or raw hand-out) made, by their first position and
    /// their chain hash: an engine's records are its own, not the payloads of
    /// [`payload`]. Two engines can write the same records at the same
    /// position, as when both decide a command sent to one and then, with
    /// its idempotency key, to the other; their batches differ in their
    /// view, and so in their chain hash (D349).
    pub engine: BTreeMap<(u64, u64), u64>,
    /// What each replica slot's store was given and has not answered, oldest
    /// first: the first position of a batch to append or to write again,
    /// and nothing for any other operation. A store answers in the order
    /// it was given.
    pub writing: Vec<VecDeque<Option<u64>>>,
    /// How many acknowledgements of batches the replicas sent their
    /// primaries, each held to [`ClusterRule::OwnWrite`].
    pub acks: u64,
    /// Canonical [`GroupRecord`] observed per epoch across all nodes.
    pub epoch_records: BTreeMap<u32, GroupRecord>,
    /// Operator-requested membership changes `(target_epoch, kind, resulting_members)`
    /// that may legally appear as marked entries in the settled log.
    pub allowed_changes: Vec<(u32, ChangeKind, Members)>,
    /// Maximum `(commit_lsn, base_lsn)` ever durably stored by
    /// `(node_id, epoch, recovering)` on a trusted boot or answered superblock.
    pub observed_superblocks: BTreeMap<(u16, u32, bool), (u64, u64)>,
    /// `(node_id, epoch)` pairs entered by R4 adoption over the run's lifetime
    /// (never cleared on crash, kill, or lost disk).
    pub r4_entered: BTreeSet<(u16, u32)>,
    /// Ground-truth durable batches currently held by `(node_id, stint)`:
    /// `first -> chain_hash`.
    pub durable_held: BTreeMap<(u16, u64), BTreeMap<u64, u64>>,
    /// Ground-truth durable batches held by `(node_id, stint)` when its disk
    /// was lost whole.
    pub durable_lost: BTreeMap<(u16, u64), BTreeSet<(u64, u64)>>,
    /// Highest durable snapshot/release base held by `(node_id, stint)`.
    pub durable_base: BTreeMap<(u16, u64), u64>,
    /// Highest durable snapshot/release base held by `(node_id, stint)` when
    /// its disk was lost whole.
    pub durable_lost_base: BTreeMap<(u16, u64), u64>,
    /// Committed batches checked by [`ClusterRule::QuorumHeld`]:
    /// `last -> (first, chain_hash)`.
    pub committed_batches: BTreeMap<u64, (u64, u64)>,
    /// Deduplication set for `(epoch, last)` quorum-held violations.
    quorum_violated: BTreeSet<(u32, u64)>,
    /// Highest durable commit position observed per incarnation (`M2`).
    pub durable_commit_in_inc: BTreeMap<u32, u64>,
    /// Memory-committed batches observed via `commit_mem`:
    /// `(incarnation, last) -> (first, chain_hash)`.
    pub mem_committed: BTreeMap<(u32, u64), (u64, u64)>,
    /// Members `(node_id, stint)` that acknowledged `(incarnation, first, hash)`
    /// in memory (`PrepareOk { memory > head }` or primary's unsynced head).
    pub mem_acked_by: BTreeMap<(u32, u64, u64), BTreeSet<(u16, u64)>>,
    /// Batches `(first, hash)` acknowledged in memory by `(node_id, stint)`
    /// that had not yet reached disk durability when `(node_id, stint)` suffered
    /// an unclean stop (`crash`, `kill`, or `lose_disk`).
    pub unclean_mem_loss: BTreeMap<(u16, u64), BTreeSet<(u64, u64)>>,
    /// Collector incarnation changes recorded during the run, keyed by
    /// `(new_incarnation, view)`.
    pub decided_incarnations: BTreeMap<(u32, u64), IncarnationChange>,
    /// Closed incarnation boundaries found in the settled log:
    /// `closed_incarnation -> (boundary, boundary_hash, decided_at_ms)`.
    pub settled_boundaries: BTreeMap<u32, (u64, u64, u64)>,
    pub violations: Vec<ClusterViolation>,
}

impl History {
    pub fn new(n: usize) -> History {
        History {
            pending: vec![Vec::new(); n],
            writing: vec![VecDeque::new(); n],
            ..History::default()
        }
    }

    /// A replica's store was given an operation: the write of the batch
    /// that starts at `write`, or one that writes no batch.
    pub fn given(&mut self, node: usize, write: Option<u64>) {
        self.writing[node].push_back(write);
    }

    /// A replica's store answered the oldest operation it held. One that
    /// failed takes every later one with it.
    pub fn answered(&mut self, node: usize, failed: bool) {
        if failed {
            self.writing[node].clear();
        } else {
            self.writing[node].pop_front();
        }
    }

    /// A replica's store is gone, and with it what it had not answered.
    pub fn store_gone(&mut self, node: usize) {
        self.writing[node].clear();
    }

    /// A replica told its primary that it holds its log up to `head`.
    pub fn acknowledged(&mut self, node: usize, head: u64) {
        self.acks += 1;
        let early = self.writing[node]
            .iter()
            .flatten()
            .copied()
            .find(|&first| first <= head);
        if let Some(first) = early {
            self.broke(
                ClusterRule::OwnWrite,
                format!(
                    "replica {node} acknowledged its log up to position {head} before its store answered the write of the batch at {first}"
                ),
            );
        }
    }

    /// A replica counted its log as held up to `upto`: it acknowledged it
    /// to its primary, or, as the primary, counted its own copy toward a
    /// commit point there. `faulty` is the first position of its lowest
    /// batch that it knows is damaged or whose chain hash it does not know.
    pub fn held_to(&mut self, node: usize, upto: u64, faulty: Option<u64>, primary: bool) {
        let Some(first) = faulty.filter(|&first| first <= upto) else {
            return;
        };
        let what = if primary {
            "as the primary counted its own copy toward the commit point at"
        } else {
            "acknowledged its log up to"
        };
        self.broke(
            ClusterRule::OwnWrite,
            format!(
                "replica {node} {what} position {upto}, past the batch at {first}, which it knows is damaged or of unknown chain hash"
            ),
        );
    }

    pub fn next(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    pub fn broke(&mut self, rule: ClusterRule, detail: String) {
        if self.violations.len() < 64 {
            self.violations.push(ClusterViolation { rule, detail });
        }
    }

    /// A replica's commit point moved to `lsn`, where its chain hash is
    /// `hash`. Writes pending at it up to there are acknowledged.
    pub fn committed(
        &mut self,
        node: usize,
        lsn: u64,
        hash: Option<u64>,
        at: &dyn Fn(u64) -> Option<u64>,
    ) {
        if let Some(hash) = hash {
            let seen = self.committed.get(&lsn).copied();
            match seen {
                Some(seen) if seen != hash => self.broke(
                    ClusterRule::Agreement,
                    format!(
                        "replica {node} committed chain hash {hash:#x} at position {lsn}, where {seen:#x} was committed before"
                    ),
                ),
                Some(_) => {}
                None => {
                    self.committed.insert(lsn, hash);
                }
            }
        }
        let pending = std::mem::take(&mut self.pending[node]);
        let mut left = Vec::with_capacity(pending.len());
        for w in pending {
            if self.writes[w].last > lsn {
                left.push(w);
                continue;
            }
            let (last, want) = (self.writes[w].last, self.writes[w].hash);
            if at(last) != Some(want) {
                let op = self.writes[w].op;
                self.broke(
                    ClusterRule::Agreement,
                    format!("the primary's log changed under write {op} at position {last} within its view"),
                );
                continue;
            }
            let seq = self.next();
            self.writes[w].acked = Some(seq);
        }
        self.pending[node] = left;
    }

    /// A replica's volatile memory commit point moved to `lsn` in `incarnation`:
    /// pending `Promise::Replicated` writes on `node` up to `lsn` are recorded
    /// as acknowledged from replicated memory.
    pub fn mem_committed(
        &mut self,
        node: usize,
        incarnation: u32,
        lsn: u64,
        at: &dyn Fn(u64) -> Option<u64>,
    ) {
        let pending = std::mem::take(&mut self.pending[node]);
        let mut left = Vec::with_capacity(pending.len());
        for w in pending {
            let write = &self.writes[w];
            if write.promise == Promise::Replicated
                && write.mem_acked.is_none()
                && write.last <= lsn
            {
                let (first, last, want) = (write.first, write.last, write.hash);
                if at(last) != Some(want) {
                    let op = write.op;
                    self.broke(
                        ClusterRule::Agreement,
                        format!(
                            "the primary's log changed under replicated write {op} at position {last} within its view"
                        ),
                    );
                } else {
                    let seq = self.next();
                    self.writes[w].mem_acked = Some((seq, incarnation));
                    self.mem_committed
                        .entry((incarnation, last))
                        .or_insert((first, want));
                }
            }
            // Keep pending until durable commit covers it as well, so durable
            // commit records `acked` when reached.
            left.push(w);
        }
        self.pending[node] = left;
    }

    /// Records a durable commit observed at `lsn` in `incarnation` for
    /// [`ClusterRule::DefaultUntouched`].
    pub fn note_durable_in_incarnation(&mut self, incarnation: u32, lsn: u64) {
        let entry = self.durable_commit_in_inc.entry(incarnation).or_insert(0);
        *entry = (*entry).max(lsn);
    }

    /// Records that batch `(first..=last, hash)` reached `commit_mem` during
    /// `incarnation`.
    pub fn note_mem_committed(&mut self, incarnation: u32, first: u64, last: u64, hash: u64) {
        self.mem_committed
            .entry((incarnation, last))
            .or_insert((first, hash));
    }

    /// Records that `(node_id, stint)` acknowledged batch `(first, hash)` in
    /// replicated memory during `incarnation` (without marking it committed
    /// until `commit_mem` actually covers it).
    pub fn note_mem_ack(
        &mut self,
        incarnation: u32,
        node_id: u16,
        stint: u64,
        first: u64,
        hash: u64,
    ) {
        self.mem_acked_by
            .entry((incarnation, first, hash))
            .or_default()
            .insert((node_id, stint));
    }

    /// Records that `(node_id, stint)` suffered an unclean stop (`crash`,
    /// `kill`, or `lose_disk`), marking every memory-acknowledged batch not yet
    /// held durably on its disk as lost from volatile memory.
    pub fn note_unclean_stop(&mut self, node_id: u16, stint: u64) {
        let key = (node_id, stint);
        let held = self.durable_held.get(&key);
        let base = self.durable_base.get(&key).copied().unwrap_or(0);
        let lost_entry = self.unclean_mem_loss.entry(key).or_default();
        for (&(_, first, hash), ackers) in &self.mem_acked_by {
            if !ackers.contains(&key) {
                continue;
            }
            let is_durable = held.is_some_and(|h| h.get(&first) == Some(&hash)) || base >= first;
            if !is_durable {
                lost_entry.insert((first, hash));
            }
        }
    }

    /// Records a collector incarnation decision for [`ClusterRule::MemoryKept`]
    /// and [`ClusterRule::OneDecider`].
    pub fn note_incarnation_decision(&mut self, change: &IncarnationChange) {
        let key = (change.incarnation, change.view);
        if let Some(prev) = self.decided_incarnations.get(&key) {
            if prev.boundary != change.boundary
                || prev.boundary_hash != change.boundary_hash
                || prev.decided_at != change.decided_at
                || prev.cause != change.cause
            {
                self.broke(
                    ClusterRule::OneDecider,
                    format!(
                        "conflicting incarnation {} decisions in view {}: boundary {} ({:#x}, {:?}) at {} vs boundary {} ({:#x}, {:?}) at {}",
                        change.incarnation,
                        change.view,
                        prev.boundary,
                        prev.boundary_hash,
                        prev.cause,
                        prev.decided_at,
                        change.boundary,
                        change.boundary_hash,
                        change.cause,
                        change.decided_at
                    ),
                );
            }
            return;
        }
        self.decided_incarnations.insert(key, *change);
    }

    /// Checks [`ClusterRule::ExposureOrder`]: every superblock state durable,
    /// in flight, or queued on `node_id` must have `exposed` set and
    /// `0 < q_rec <= required_q`.
    pub fn check_exposure_order(
        &mut self,
        node_id: u16,
        required_q: u8,
        states: &[SuperblockState],
        what: &str,
    ) {
        for (idx, sb) in states.iter().enumerate() {
            if !sb.exposed || sb.q_rec == 0 || (required_q > 0 && sb.q_rec > required_q) {
                self.broke(
                    ClusterRule::ExposureOrder,
                    format!(
                        "node {node_id} {what} while superblock state #{idx} had exposed={} q_rec={} (need exposed=true, 0 < q_rec <= {required_q})",
                        sb.exposed, sb.q_rec
                    ),
                );
                return;
            }
        }
    }

    /// Checks [`ClusterRule::LostMemoryRule`] (`M9`) when a collector starts a
    /// `view` without an incarnation change: at least one quorum subset `S`
    /// (`|S| >= quorum(n)`) of the received `DoViewChange` `(q_rec, kept)` facts
    /// must satisfy `kept(S) >= k(S)`.
    pub fn check_start_view_memory_kept(
        &mut self,
        node_id: u16,
        view: u64,
        n: usize,
        dvcs: &[(u8, bool)],
    ) {
        let Some(qm) = dvcs
            .iter()
            .filter(|&&(q_rec, _)| q_rec > 0)
            .map(|&(q_rec, _)| usize::from(q_rec))
            .min()
        else {
            return;
        };
        let q = zr_cluster::quorum(n);
        // Check whether ANY quorum subset `S` (`|S| >= q`) of the received
        // DVCs satisfies `kept(S) >= k(S)`: the primary may lock its view-change
        // choice on a valid unexposed quorum before a stale lower-incarnation
        // DVC carrying an older `q_rec` arrives.
        let valid_quorum_exists = std::iter::once(None)
            .chain(
                dvcs.iter()
                    .filter(|&&(q_rec, _)| q_rec > 0)
                    .map(|&(q_rec, _)| Some(usize::from(q_rec))),
            )
            .any(|thresh| {
                let need_k = match thresh {
                    None => 1,
                    Some(t) => n.saturating_sub(t).saturating_add(1).max(1),
                };
                let (mut eligible, mut kept_e) = (0usize, 0usize);
                for &(q_rec, kept) in dvcs {
                    let ok = match thresh {
                        None => q_rec == 0,
                        Some(t) => q_rec == 0 || usize::from(q_rec) >= t,
                    };
                    if ok {
                        eligible += 1;
                        if kept {
                            kept_e += 1;
                        }
                    }
                }
                eligible >= q && kept_e >= need_k
            });
        if !valid_quorum_exists {
            let k = n.saturating_sub(qm).saturating_add(1);
            let kept = dvcs.iter().filter(|&&(_, kept)| kept).count();
            self.broke(
                ClusterRule::LostMemoryRule,
                format!(
                    "node {node_id} started view {view} without an incarnation change with only {kept} kept-memory DVC(s), need k={k} (n={n}, q_min={qm})"
                ),
            );
        }
    }

    /// Checks [`ClusterRule::BacklogBounded`]: memory-acknowledged unsynced
    /// bytes and oldest unsynced age must stay within configured bounds.
    pub fn check_backlog_bounded(
        &mut self,
        node_id: u16,
        acked_bytes: u64,
        max_bytes: u64,
        oldest_age: Nanos,
        max_age: Nanos,
        what: &str,
    ) {
        if acked_bytes > max_bytes {
            self.broke(
                ClusterRule::BacklogBounded,
                format!(
                    "node {node_id} {what} covering {acked_bytes} unsynced bytes above bound {max_bytes}"
                ),
            );
        }
        if oldest_age > max_age {
            self.broke(
                ClusterRule::BacklogBounded,
                format!(
                    "node {node_id} {what} with oldest unsynced age {oldest_age} ns above bound {max_age} ns"
                ),
            );
        }
    }

    /// A replica changed its view or its role, or went down: what its
    /// clients were waiting for has an unknown outcome.
    pub fn left(&mut self, node: usize) {
        self.pending[node].clear();
    }

    /// A replica reported that it is the primary of `(epoch, view)`. Each
    /// `(epoch, view)` may have at most one primary, reported at most once
    /// across restarts (L5).
    pub fn primary(&mut self, epoch: u32, node_id: u16, view: u64) {
        let seen = self.primaries.get(&(epoch, view)).copied();
        match seen {
            Some(other) if other != node_id => self.broke(
                ClusterRule::OnePrimary,
                format!(
                    "nodes {other} and {node_id} were both primary of epoch {epoch} view {view}"
                ),
            ),
            Some(_) => self.broke(
                ClusterRule::OnePrimary,
                format!(
                    "node {node_id} reported primary more than once for epoch {epoch} view {view}"
                ),
            ),
            None => {
                self.primaries.insert((epoch, view), node_id);
            }
        }
    }

    /// Checks a role transition against the node's membership role and the
    /// epoch's record ([`ClusterRule::Counted`]).
    #[allow(
        clippy::too_many_arguments,
        reason = "role check takes explicit Output::Role and GroupRecord fields"
    )]
    pub fn check_role(
        &mut self,
        epoch: u32,
        view: u64,
        node_id: u16,
        stint: u64,
        member_role: MemberRole,
        role: Role,
        record: &GroupRecord,
    ) {
        if matches!(member_role, MemberRole::Learner | MemberRole::Retired)
            && matches!(role, Role::Primary | Role::ViewChange)
        {
            self.broke(
                ClusterRule::Counted,
                format!(
                    "node {node_id} ({member_role:?}, stint {stint}) reported {role:?} in epoch {epoch} view {view}"
                ),
            );
        }
        if role == Role::Primary {
            let expected = record.members.primary_of(view);
            if expected != node_id {
                self.broke(
                    ClusterRule::Counted,
                    format!(
                        "node {node_id} reported primary of epoch {epoch} view {view}, where the list maps to node {expected}"
                    ),
                );
            }
            if record.members.position_of(node_id, stint).is_none() {
                self.broke(
                    ClusterRule::Counted,
                    format!(
                        "node {node_id} (stint {stint}) reported primary of epoch {epoch} view {view} without matching the epoch list"
                    ),
                );
            }
        }
    }

    /// Records a durable [`GroupRecord`] observed for an epoch and enforces
    /// agreement across all replicas ([`ClusterRule::Members`]).
    pub fn observe_record(&mut self, node_id: u16, record: &GroupRecord) {
        match self.epoch_records.get(&record.epoch) {
            Some(existing) if existing != record => self.broke(
                ClusterRule::Members,
                format!(
                    "node {node_id} holds a different record for epoch {} (q={}, hash={:#x}) than previously seen (q={}, hash={:#x})",
                    record.epoch, record.q, record.hash, existing.q, existing.hash
                ),
            ),
            Some(_) => {}
            None => {
                self.epoch_records.insert(record.epoch, record.clone());
            }
        }
    }

    /// Authorizes an operator-requested membership change result for
    /// `target_epoch` ([`ClusterRule::Invented`]).
    pub fn allow_change(&mut self, target_epoch: u32, kind: ChangeKind, members: Members) {
        let entry = (target_epoch, kind, members);
        if !self.allowed_changes.contains(&entry) {
            self.allowed_changes.push(entry);
        }
    }

    /// Returns all resulting member lists authorized for `target_epoch`.
    pub(crate) fn allowed_changes_for_epoch(&self, target_epoch: u32) -> Vec<Members> {
        self.allowed_changes
            .iter()
            .filter(|(ep, _, _)| *ep == target_epoch)
            .map(|(_, _, members)| members.clone())
            .collect()
    }

    /// Returns whether ground-truth durability state already records `(node_id, stint)`.
    pub fn has_stint(&self, node_id: u16, stint: u64) -> bool {
        let key = (node_id, stint);
        self.durable_held.contains_key(&key)
            || self.durable_lost.contains_key(&key)
            || self.durable_base.contains_key(&key)
            || self.durable_lost_base.contains_key(&key)
    }

    /// Records a durable superblock's `(commit_lsn, base_lsn)` under
    /// `(node_id, epoch, recovering)` for R9 checking ([`ClusterRule::Members`]).
    pub fn observe_superblock(
        &mut self,
        node_id: u16,
        epoch: u32,
        recovering: bool,
        commit_lsn: u64,
        base_lsn: u64,
    ) {
        let slot = self
            .observed_superblocks
            .entry((node_id, epoch, recovering))
            .or_insert((0, 0));
        slot.0 = slot.0.max(commit_lsn);
        slot.1 = slot.1.max(base_lsn);
    }

    /// Records that `node_id` completed an R4 adoption into `epoch` (`> 0`),
    /// enforcing [`ClusterRule::OneEntry`] across restarts and lost disks.
    pub fn note_r4_entry(&mut self, node_id: u16, epoch: u32) {
        if epoch == 0 {
            return;
        }
        if !self.r4_entered.insert((node_id, epoch)) {
            self.broke(
                ClusterRule::OneEntry,
                format!("node {node_id} entered epoch {epoch} by R4 adoption more than once"),
            );
        }
    }

    /// Applies one ground-truth store durability change for `(node_id, stint)`.
    pub fn note_held(&mut self, node_id: u16, stint: u64, h: Held) {
        let held = self.durable_held.entry((node_id, stint)).or_default();
        match h {
            Held::Durable { first, hash } => {
                held.insert(first, hash);
            }
            Held::Writing { first, hash } => {
                if held.get(&first) != Some(&hash) {
                    held.remove(&first);
                }
            }
            Held::Above { after } => {
                let _ = held.split_off(&(after + 1));
            }
            Held::Between { first, last } => {
                held.retain(|at, _| !(first..=last).contains(at));
            }
            Held::Below { .. } => {}
        }
    }

    /// Records a durable snapshot/release `base` for `(node_id, stint)`.
    pub fn note_base(&mut self, node_id: u16, stint: u64, base: u64) {
        if base == 0 {
            return;
        }
        let slot = self.durable_base.entry((node_id, stint)).or_insert(0);
        *slot = (*slot).max(base);
    }

    /// Moves durable batches/base for `(node_id, stint)` to the lost-disk set
    /// when its disk is wiped whole.
    pub fn note_lost_disk(&mut self, node_id: u16, stint: u64) {
        if let Some(held) = self.durable_held.remove(&(node_id, stint)) {
            self.durable_lost
                .entry((node_id, stint))
                .or_default()
                .extend(held);
        }
        if let Some(base) = self.durable_base.remove(&(node_id, stint)) {
            let slot = self.durable_lost_base.entry((node_id, stint)).or_insert(0);
            *slot = (*slot).max(base);
        }
    }

    /// Counts how many members of `members` (by exact `(node, stint)`) durably
    /// hold `(first..=last, hash)` directly, via snapshot base `>= last`, or
    /// held it prior to losing their disk.
    pub fn count_holders(&self, members: &Members, first: u64, last: u64, hash: u64) -> usize {
        members
            .iter()
            .filter(|m| {
                let key = (m.node, m.stint);
                self.durable_held
                    .get(&key)
                    .is_some_and(|h| h.get(&first) == Some(&hash))
                    || self
                        .durable_lost
                        .get(&key)
                        .is_some_and(|l| l.contains(&(first, hash)))
                    || self.durable_base.get(&key).is_some_and(|&b| b >= last)
                    || self.durable_lost_base.get(&key).is_some_and(|&b| b >= last)
            })
            .count()
    }

    /// Records committed batch `(first..=last, hash)` and verifies it is held
    /// by `quorum(active.members)` counted by `(node, stint)`
    /// ([`ClusterRule::QuorumHeld`]).
    pub fn note_committed_batch(
        &mut self,
        active: &GroupRecord,
        first: u64,
        last: u64,
        hash: u64,
        reporter: u16,
    ) {
        self.committed_batches.entry(last).or_insert((first, hash));
        let need = zr_cluster::quorum(active.members.len());
        let have = self.count_holders(&active.members, first, last, hash);
        if have < need && self.quorum_violated.insert((active.epoch, last)) {
            self.broke(
                ClusterRule::QuorumHeld,
                format!(
                    "node {reporter} reported commit covering batch {first}..={last} ({hash:#x}) held by {have} of {} required members in epoch {}",
                    need, active.epoch
                ),
            );
        }
    }

    /// Re-verifies every previously committed batch against a newly adopted
    /// `active` record ([`ClusterRule::QuorumHeld`]).
    pub fn check_all_committed_quorum(&mut self, active: &GroupRecord) {
        let need = zr_cluster::quorum(active.members.len());
        let batches: Vec<(u64, u64, u64)> = self
            .committed_batches
            .iter()
            .map(|(&last, &(first, hash))| (first, last, hash))
            .collect();
        for (first, last, hash) in batches {
            let have = self.count_holders(&active.members, first, last, hash);
            if have < need && self.quorum_violated.insert((active.epoch, last)) {
                self.broke(
                    ClusterRule::QuorumHeld,
                    format!(
                        "on adoption of epoch {}, committed batch {first}..={last} ({hash:#x}) is held by {have} of {need} required members",
                        active.epoch
                    ),
                );
            }
        }
    }

    /// Checks the history against the log the group settled on and the final
    /// active group record, if available.
    pub fn check(&mut self, log: &[Batch], active_record: Option<&GroupRecord>) {
        // Where each position ends a batch, and the chain hash there.
        let ends: BTreeMap<u64, u64> = log.iter().map(|b| (b.header.last().0, b.hash())).collect();
        let committed: Vec<(u64, u64)> = self.committed.iter().map(|(&l, &h)| (l, h)).collect();
        for (lsn, hash) in committed {
            if ends.get(&lsn) != Some(&hash) {
                self.broke(
                    ClusterRule::Agreement,
                    format!("chain hash {hash:#x} was committed at position {lsn}, and the settled log does not have it there"),
                );
                if !self.decided_incarnations.is_empty() {
                    self.broke(
                        ClusterRule::DefaultUntouched,
                        format!(
                            "durably committed chain hash {hash:#x} at position {lsn} was lost across an incarnation change"
                        ),
                    );
                }
            }
        }

        // Check `Stretch`, `Members`, and incarnation entries across every
        // batch in the settled log.
        let mut min_view = 0u64;
        let mut expected_epoch = 1u32;
        let mut expected_inc = 1u32;
        let mut settled_entries: Vec<(u32, u64)> = Vec::new();
        let mut settled_incarnation_causes: BTreeMap<u32, IncarnationCause> = BTreeMap::new();
        self.settled_boundaries.clear();
        for b in log {
            let first = b.header.first.0;
            if b.header.view < min_view {
                self.broke(
                    ClusterRule::Stretch,
                    format!(
                        "settled batch at position {first} has view {} below preceding entry first_view {min_view}",
                        b.header.view
                    ),
                );
            }
            if b.mark == BatchMark::Incarnation {
                match parse_incarnation_batch_body(&b.bytes) {
                    Ok((hdr, _, body)) => {
                        if hdr.count != 1 || body.incarnation != expected_inc {
                            self.broke(
                                ClusterRule::IncarnationAgreement,
                                format!(
                                    "incarnation entry at position {first} names incarnation {} (count {}), expected incarnation {expected_inc}",
                                    body.incarnation, hdr.count
                                ),
                            );
                        }
                        let boundary_hash = if body.boundary.0 == 0 {
                            Some(0)
                        } else {
                            ends.get(&body.boundary.0).copied()
                        };
                        if body.boundary.0 >= first || boundary_hash != Some(body.hash) {
                            self.broke(
                                ClusterRule::IncarnationAgreement,
                                format!(
                                    "incarnation {} entry at {first} names boundary {} ({:#x}), settled log holds {boundary_hash:?}",
                                    body.incarnation, body.boundary, body.hash
                                ),
                            );
                        }
                        let closed = body.incarnation.saturating_sub(1);
                        self.settled_boundaries
                            .insert(closed, (body.boundary.0, body.hash, body.decided_at));
                        if let Some(dec) = self
                            .decided_incarnations
                            .get(&(body.incarnation, hdr.view))
                            .copied()
                        {
                            if dec.boundary != body.boundary
                                || dec.boundary_hash != body.hash
                                || dec.decided_at != body.decided_at
                            {
                                self.broke(
                                    ClusterRule::OneDecider,
                                    format!(
                                        "settled incarnation {} entry in view {} ({} / {:#x} at {}) disagrees with collector decision ({} / {:#x} at {})",
                                        body.incarnation,
                                        hdr.view,
                                        body.boundary,
                                        body.hash,
                                        body.decided_at,
                                        dec.boundary,
                                        dec.boundary_hash,
                                        dec.decided_at
                                    ),
                                );
                            }
                            settled_incarnation_causes.insert(body.incarnation, dec.cause);
                        } else if let Some(dec) = self.decided_incarnations.values().find(|dec| {
                            dec.incarnation == body.incarnation
                                && dec.boundary == body.boundary
                                && dec.boundary_hash == body.hash
                                && dec.decided_at == body.decided_at
                        }) {
                            settled_incarnation_causes.insert(body.incarnation, dec.cause);
                        }
                        expected_inc = body.incarnation.saturating_add(1);
                    }
                    Err(e) => {
                        self.broke(
                            ClusterRule::IncarnationAgreement,
                            format!(
                                "incarnation-marked batch at position {first} failed decode: {e}"
                            ),
                        );
                    }
                }
                continue;
            }
            if b.mark != BatchMark::Group {
                continue;
            }
            let records: Vec<&[u8]> = batch_records(&b.bytes).collect();
            if b.header.count != 1 || records.len() != 1 {
                self.broke(
                    ClusterRule::Members,
                    format!(
                        "marked batch at position {first} holds {} record(s), expected 1",
                        records.len()
                    ),
                );
                continue;
            }
            let body_bytes = match RecordView::parse(records[0]) {
                Ok(view) => match view.body {
                    Some(body) => body,
                    None => {
                        self.broke(
                            ClusterRule::Members,
                            format!("marked batch at position {first} holds no group record body"),
                        );
                        continue;
                    }
                },
                Err(e) => {
                    self.broke(
                        ClusterRule::Members,
                        format!("marked batch at position {first} failed record parse: {e}"),
                    );
                    continue;
                }
            };
            let entry = match EntryBody::decode(body_bytes) {
                Ok(entry) => entry,
                Err(e) => {
                    self.broke(
                        ClusterRule::Members,
                        format!("marked batch at position {first} failed entry decode: {e}"),
                    );
                    continue;
                }
            };
            if entry.first_view <= b.header.view {
                self.broke(
                    ClusterRule::Stretch,
                    format!(
                        "marked entry at position {first} names first_view {} not above batch view {}",
                        entry.first_view, b.header.view
                    ),
                );
            }
            min_view = min_view.max(entry.first_view);
            if entry.epoch != expected_epoch {
                self.broke(
                    ClusterRule::Members,
                    format!(
                        "marked entry at position {first} has epoch {}, expected {expected_epoch}",
                        entry.epoch
                    ),
                );
            }
            expected_epoch = entry.epoch.saturating_add(1);
            if !self
                .allowed_changes
                .iter()
                .any(|(ep, k, m)| *ep == entry.epoch && *k == entry.kind && *m == entry.members)
            {
                self.broke(
                    ClusterRule::Invented,
                    format!(
                        "marked entry for epoch {} at position {first} ({:?}) was not requested by the operator",
                        entry.epoch, entry.kind
                    ),
                );
            }
            settled_entries.push((entry.epoch, first));
            let rec = entry.into_record(first, b.hash());
            match self.epoch_records.get(&rec.epoch) {
                Some(seen) if seen != &rec => self.broke(
                    ClusterRule::Members,
                    format!(
                        "settled entry for epoch {} at position {first} differs from observed replica record",
                        rec.epoch
                    ),
                ),
                Some(_) => {}
                None => {
                    self.epoch_records.insert(rec.epoch, rec);
                }
            }
        }
        if let Some(active) = active_record {
            if active.epoch != expected_epoch.saturating_sub(1) {
                self.broke(
                    ClusterRule::Members,
                    format!(
                        "active epoch is {}, but settled log contains entries through epoch {}",
                        active.epoch,
                        expected_epoch.saturating_sub(1)
                    ),
                );
            }
            if let Some(seen) = self.epoch_records.get(&active.epoch)
                && seen != active
            {
                self.broke(
                    ClusterRule::Members,
                    format!(
                        "active record for epoch {} differs from settled epoch record",
                        active.epoch
                    ),
                );
            }
            let need = zr_cluster::quorum(active.members.len());
            for b in log {
                let first = b.header.first.0;
                let last = b.header.last().0;
                let hash = b.hash();
                let have = self.count_holders(&active.members, first, last, hash);
                if have < need && self.quorum_violated.insert((active.epoch, last)) {
                    self.broke(
                        ClusterRule::QuorumHeld,
                        format!(
                            "settled batch {first}..={last} ({hash:#x}) is held by {have} of {need} required members in final epoch {}",
                            active.epoch
                        ),
                    );
                }
            }
        }
        // R9 (and B1): no durable superblock may commit at or past an entry its
        // record does not cover, and no anchored superblock may hold a base at
        // or past such an entry.
        let sbs: Vec<_> = self
            .observed_superblocks
            .iter()
            .map(|(&k, &v)| (k, v))
            .collect();
        for ((node_id, sb_epoch, recovering), (max_commit, max_base)) in sbs {
            for &(entry_epoch, entry_q) in &settled_entries {
                if sb_epoch < entry_epoch && max_commit >= entry_q {
                    self.broke(
                        ClusterRule::Members,
                        format!(
                            "node {node_id} persisted commit {max_commit} at or past epoch {entry_epoch} entry {entry_q} while still in epoch {sb_epoch}"
                        ),
                    );
                }
                if !recovering && sb_epoch < entry_epoch && max_base >= entry_q {
                    self.broke(
                        ClusterRule::Members,
                        format!(
                            "node {node_id} persisted anchored base {max_base} at or past epoch {entry_epoch} entry {entry_q} while still in epoch {sb_epoch}"
                        ),
                    );
                }
            }
        }

        // Which write each batch of the log holds.
        let by_op: BTreeMap<u64, usize> = self
            .writes
            .iter()
            .enumerate()
            .map(|(i, w)| (w.op, i))
            .collect();
        let mut placed: BTreeMap<u64, u64> = BTreeMap::new();
        for b in log {
            let first = b.header.first.0;
            let records: Vec<&[u8]> = batch_records(&b.bytes).collect();
            let mut op = None;
            let mut digest = 0u32;
            let mut whole = records.len() == b.header.count as usize;
            if b.mark == BatchMark::Plain {
                for (j, record) in records.iter().enumerate() {
                    match parse(record) {
                        Some((o, k)) if usize::from(k) == j && op.is_none_or(|x| x == o) => {
                            op = Some(o);
                            digest = crc32c_append(digest, record);
                        }
                        _ => whole = false,
                    }
                }
            } else {
                whole = false;
            }
            // A batch an engine (or raw hand-out) wrote holds records of its
            // own, known by where it starts and its chain hash.
            if (!whole || op.is_none()) && records.len() == b.header.count as usize {
                let all = records.iter().fold(0, |d, r| crc32c_append(d, r));
                if let Some(&o) = self.engine.get(&(first, b.hash())) {
                    op = Some(o);
                    digest = all;
                    whole = true;
                }
            }
            if b.mark != BatchMark::Plain && op.is_none() {
                // Group entries and incarnation entries are validated in the
                // pass above.
                continue;
            }
            let Some(op) = op.filter(|_| whole) else {
                self.broke(
                    ClusterRule::Invented,
                    format!("the batch at position {first} holds records no client wrote"),
                );
                continue;
            };
            if self.refused.contains(&op) {
                self.broke(
                    ClusterRule::Invented,
                    format!("the batch at position {first} holds write {op}, which was refused"),
                );
                continue;
            }
            let Some(&w) = by_op.get(&op) else {
                self.broke(
                    ClusterRule::Invented,
                    format!(
                        "the batch at position {first} holds write {op}, which no replica took"
                    ),
                );
                continue;
            };
            let w = &self.writes[w];
            if w.first != first || w.count != b.header.count || w.digest != digest {
                let detail = format!(
                    "the batch at position {first} holds write {op}, which was given position {} and {} record(s)",
                    w.first, w.count
                );
                self.broke(ClusterRule::Invented, detail);
                continue;
            }
            if placed.insert(op, first).is_some() {
                self.broke(
                    ClusterRule::Invented,
                    format!("write {op} is in the log twice"),
                );
            }
        }

        let mut ops = Vec::new();
        let lost: Vec<u64> = self
            .writes
            .iter()
            .filter(|w| w.acked.is_some() && !placed.contains_key(&w.op))
            .map(|w| w.op)
            .collect();
        for op in lost.iter().take(5) {
            let w = &self.writes[by_op[op]];
            let detail = format!(
                "write {op}, acknowledged by replica {} at position {}, is not in the log",
                w.node, w.first
            );
            self.broke(ClusterRule::Durability, detail);
        }

        // Check M2: no closed incarnation boundary falls below any durable
        // commit reached in that incarnation.
        let durable_in_inc: Vec<(u32, u64)> = self
            .durable_commit_in_inc
            .iter()
            .map(|(&inc, &max_lsn)| (inc, max_lsn))
            .collect();
        for (inc, max_durable) in durable_in_inc {
            if let Some(&(boundary, _, _)) = self.settled_boundaries.get(&inc)
                && boundary < max_durable
            {
                self.broke(
                    ClusterRule::DefaultUntouched,
                    format!(
                        "incarnation {inc} closed at boundary {boundary}, below durable commit {max_durable} reached in that incarnation"
                    ),
                );
            }
        }

        // Check M1 (`MemoryKept`) and M3 (`MemoryReported`) for every raw
        // `Promise::Replicated` write acknowledged from replicated memory.
        let mem_writes: Vec<(u64, u32, u64, u64, u64, bool)> = self
            .writes
            .iter()
            .filter_map(|w| {
                let (_, inc) = w.mem_acked?;
                Some((
                    w.op,
                    inc,
                    w.first,
                    w.last,
                    w.hash,
                    placed.contains_key(&w.op),
                ))
            })
            .collect();
        for (op, inc, first, last, hash, is_kept) in mem_writes {
            match self.settled_boundaries.get(&inc).copied() {
                None => {
                    if !is_kept {
                        self.broke(
                            ClusterRule::MemoryKept,
                            format!(
                                "replicated-memory write {op} ({first}..={last}) in open incarnation {inc} disappeared without an incarnation change"
                            ),
                        );
                        self.broke(
                            ClusterRule::MemoryReported,
                            format!(
                                "replicated-memory write {op} ({first}..={last}) in open incarnation {inc} was lost with no reported boundary"
                            ),
                        );
                    }
                }
                Some((boundary, _, _)) => {
                    if is_kept && last > boundary {
                        self.broke(
                            ClusterRule::MemoryReported,
                            format!(
                                "replicated-memory write {op} ({first}..={last}) of incarnation {inc} is still in the settled log past reported boundary {boundary}"
                            ),
                        );
                    } else if !is_kept && last <= boundary {
                        self.broke(
                            ClusterRule::MemoryKept,
                            format!(
                                "replicated-memory write {op} ({first}..={last}) of incarnation {inc} is missing even though boundary {boundary} kept it"
                            ),
                        );
                        self.broke(
                            ClusterRule::MemoryReported,
                            format!(
                                "replicated-memory write {op} ({first}..={last}) of incarnation {inc} was lost despite reported boundary {boundary}"
                            ),
                        );
                    } else if !is_kept
                        && settled_incarnation_causes.get(&(inc + 1))
                            == Some(&IncarnationCause::Automatic)
                        && let Some(ackers) = self.mem_acked_by.get(&(inc, first, hash)).cloned()
                    {
                        for (node_id, stint) in ackers {
                            let lost_unclean = self
                                .unclean_mem_loss
                                .get(&(node_id, stint))
                                .is_some_and(|set| set.contains(&(first, hash)));
                            if !lost_unclean {
                                self.broke(
                                    ClusterRule::MemoryKept,
                                    format!(
                                        "automatic incarnation {} dropped replicated-memory write {op} ({first}..={last}) even though node {node_id} (stint {stint}) acknowledged it without losing unsynced memory",
                                        inc + 1
                                    ),
                                );
                            }
                        }
                    }
                }
            }
        }

        // Also verify every memory-committed batch in `mem_committed` that is
        // absent from the settled log is explained by a closed incarnation
        // boundary below it (`M1`).
        let mem_batches: Vec<(u32, u64, u64, u64)> = self
            .mem_committed
            .iter()
            .map(|(&(inc, last), &(first, hash))| (inc, first, last, hash))
            .collect();
        for (inc, first, last, hash) in mem_batches {
            if ends.get(&last) == Some(&hash) {
                continue;
            }
            match self.settled_boundaries.get(&inc).copied() {
                Some((boundary, _, _)) if last > boundary => {
                    if settled_incarnation_causes.get(&(inc + 1))
                        == Some(&IncarnationCause::Automatic)
                        && let Some(ackers) = self.mem_acked_by.get(&(inc, first, hash)).cloned()
                    {
                        for (node_id, stint) in ackers {
                            let lost_unclean = self
                                .unclean_mem_loss
                                .get(&(node_id, stint))
                                .is_some_and(|set| set.contains(&(first, hash)));
                            if !lost_unclean {
                                self.broke(
                                    ClusterRule::MemoryKept,
                                    format!(
                                        "automatic incarnation {} dropped memory-committed batch {first}..={last} ({hash:#x}) even though node {node_id} (stint {stint}) kept it",
                                        inc + 1
                                    ),
                                );
                            }
                        }
                    }
                }
                other => {
                    self.broke(
                        ClusterRule::MemoryKept,
                        format!(
                            "memory-committed batch {first}..={last} ({hash:#x}) of incarnation {inc} left the settled log without a closing boundary below it (boundary: {other:?})"
                        ),
                    );
                }
            }
        }
        for w in &self.writes {
            if placed.contains_key(&w.op) {
                ops.push(Op {
                    invoked: w.invoked,
                    answered: w.acked,
                    kind: OpKind::Append { first: w.first },
                });
            }
        }
        let mut stale = Vec::new();
        for (id, r) in &self.reads {
            let Some((answered, at, hash)) = r.answered else {
                continue;
            };
            let known = if at == 0 {
                Some(0)
            } else {
                ends.get(&at).copied()
            };
            if hash.is_none() || known != hash {
                stale.push(format!(
                    "read {id} at replica {} saw position {at} with chain hash {hash:?}, and the settled log has {known:?} there",
                    r.node
                ));
                continue;
            }
            ops.push(Op {
                invoked: r.invoked,
                answered: Some(answered),
                kind: OpKind::Read { at },
            });
        }
        for detail in stale.into_iter().take(5) {
            self.broke(ClusterRule::Linearizable, detail);
        }
        if let Err(detail) = check_linearizable(&ops) {
            self.broke(ClusterRule::Linearizable, detail);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payload_reads_back_and_a_changed_one_does_not() {
        let p = payload(77, 3, 40);
        assert_eq!(parse(&p), Some((77, 3)));
        let mut q = p.clone();
        q[20] ^= 1;
        assert_eq!(parse(&q), None);
        assert_eq!(parse(&p[..9]), None);
    }

    #[test]
    fn an_acknowledgement_that_covers_a_write_its_store_has_not_answered_breaks_the_rule() {
        let mut h = History::new(2);
        // Replica 1's store holds an append at 5, a superblock write, and
        // a repair of the batch at 2.
        h.given(1, Some(5));
        h.given(1, None);
        h.given(1, Some(2));
        h.acknowledged(1, 1);
        h.acknowledged(0, 9);
        assert!(h.violations.is_empty(), "{:?}", h.violations);
        h.acknowledged(1, 4);
        assert_eq!(h.violations.len(), 1);
        assert_eq!(h.violations[0].rule, ClusterRule::OwnWrite);
        assert!(h.violations[0].detail.contains("the batch at 2"));
        // The append and the superblock are answered: the repair is still
        // with the store.
        h.answered(1, false);
        h.answered(1, false);
        h.acknowledged(1, 9);
        assert_eq!(h.violations.len(), 2);
        h.answered(1, false);
        h.acknowledged(1, 9);
        assert_eq!(h.violations.len(), 2);
        // A failed write takes what was given after it along, and so does
        // the end of the store.
        h.given(1, Some(10));
        h.given(1, Some(11));
        h.answered(1, true);
        h.given(0, Some(3));
        h.store_gone(0);
        h.acknowledged(1, 20);
        h.acknowledged(0, 20);
        assert_eq!(h.violations.len(), 2);
        assert_eq!(h.acks, 7);
    }

    #[test]
    fn a_copy_counted_at_or_past_a_batch_its_replica_knows_is_damaged_breaks_the_rule() {
        let mut h = History::new(3);
        // Replica 1 knows the batch at 6 is damaged: up to 5 it may count.
        h.held_to(1, 5, Some(6), false);
        h.held_to(2, 40, None, false);
        h.held_to(0, 5, Some(6), true);
        assert!(h.violations.is_empty(), "{:?}", h.violations);
        h.held_to(1, 6, Some(6), false);
        h.held_to(0, 9, Some(6), true);
        assert_eq!(h.violations.len(), 2);
        assert!(h.violations.iter().all(|v| v.rule == ClusterRule::OwnWrite));
        assert!(
            h.violations[0]
                .detail
                .contains("acknowledged its log up to position 6")
        );
        assert!(h.violations[1].detail.contains("its own copy"));
        assert!(h.violations[1].detail.contains("the batch at 6"));
    }

    #[test]
    fn membership_rules_catch_violations() {
        use zr_cluster::{AddressUse, Member, MemberAddress, encode_group_entry_batch};
        use zr_core::{Lsn, Records, Timestamp};
        use zr_wal::batch::{decode_replica_batch_header_mark, encode_batch};

        let mk = |n: u16, s: u64| Member {
            node: n,
            stint: s,
            addresses: vec![
                MemberAddress::new(AddressUse::Peer, format!("127.0.0.1:{}", 7000 + n)).unwrap(),
            ],
        };
        let m3 = Members::from_vec(vec![mk(0, 0), mk(1, 0), mk(2, 0)]).unwrap();
        let m4 = Members::from_vec(vec![mk(0, 0), mk(1, 0), mk(2, 0), mk(3, 11)]).unwrap();
        let rec0 = GroupRecord::formation(m3.clone());

        // OnePrimary: same view in different epochs is allowed (R8); same (epoch, view) twice fails (L5).
        let mut h = History::new(4);
        h.primary(0, 1, 4);
        h.primary(1, 2, 4);
        assert!(h.violations.is_empty());
        h.primary(0, 1, 4);
        assert!(
            h.violations
                .iter()
                .any(|v| v.rule == ClusterRule::OnePrimary)
        );

        // OneEntry: entering epoch 1 via R4 twice fails.
        let mut h = History::new(4);
        h.note_r4_entry(0, 1);
        assert!(h.violations.is_empty());
        h.note_r4_entry(0, 1);
        assert!(h.violations.iter().any(|v| v.rule == ClusterRule::OneEntry));

        // Counted: learner reporting Primary or wrong node reporting Primary fails.
        let mut h = History::new(4);
        h.check_role(0, 1, 3, 11, MemberRole::Learner, Role::Primary, &rec0);
        h.check_role(0, 1, 0, 0, MemberRole::Member, Role::Primary, &rec0);
        assert_eq!(
            h.violations
                .iter()
                .filter(|v| v.rule == ClusterRule::Counted)
                .count(),
            4
        );

        // QuorumHeld: 2 of 4 (plus wrong stint 99 on node 3) fails quorum(4) = 3; adding (3, 11) passes.
        let entry = EntryBody {
            kind: ChangeKind::Add,
            epoch: 1,
            first_view: 5,
            members: m4.clone(),
        };
        let mut e_buf = Vec::new();
        let eh = encode_group_entry_batch(&mut e_buf, 1, 2, 0, Timestamp(10), &entry).unwrap();
        let (ehdr, emark) = decode_replica_batch_header_mark(&e_buf).unwrap();
        assert_eq!(emark, BatchMark::Group);
        let rec1 = entry.clone().into_record(1, eh);

        let mut h = History::new(4);
        h.note_held(0, 0, Held::Durable { first: 1, hash: eh });
        h.note_held(1, 0, Held::Durable { first: 1, hash: eh });
        h.note_held(3, 99, Held::Durable { first: 1, hash: eh });
        h.note_committed_batch(&rec1, 1, 1, eh, 0);
        assert!(
            h.violations
                .iter()
                .any(|v| v.rule == ClusterRule::QuorumHeld)
        );
        assert_eq!(h.count_holders(&m4, 1, 1, eh), 2);
        h.note_held(3, 11, Held::Durable { first: 1, hash: eh });
        assert_eq!(h.count_holders(&m4, 1, 1, eh), 3);

        // Stretch, Invented (unrequested entry), and Members (R9 commit + B1 anchored base).
        let mut b2_recs = Records::new();
        let p = payload(1, 0, 4);
        b2_recs.push(&p);
        let mut b2_buf = Vec::new();
        let b2h = encode_batch(&mut b2_buf, Lsn(2), 4, eh, &b2_recs); // view 4 < first_view 5!
        let (b2hdr, b2mark) = decode_replica_batch_header_mark(&b2_buf).unwrap();
        let log = vec![
            Batch {
                header: ehdr,
                mark: BatchMark::Group,
                bytes: e_buf,
            },
            Batch {
                header: b2hdr,
                mark: b2mark,
                bytes: b2_buf,
            },
        ];
        let mut h = History::new(4);
        h.writes.push(Write {
            op: 1,
            node: 0,
            first: 2,
            last: 2,
            hash: b2h,
            count: 1,
            digest: crc32c_append(0, &p),
            invoked: 1,
            acked: Some(2),
            promise: Promise::Durable,
            mem_acked: None,
        });
        for (n, s) in [(0, 0), (1, 0), (2, 0)] {
            h.note_held(n, s, Held::Durable { first: 1, hash: eh });
            h.note_held(
                n,
                s,
                Held::Durable {
                    first: 2,
                    hash: b2h,
                },
            );
        }
        // Authorizing the same change for a different target epoch (2 != 1) must
        // still fail `Invented` (S3 target-epoch binding).
        h.allow_change(2, ChangeKind::Add, m4.clone());
        // Uncovered epoch-0 superblock with commit 1 (R9) and anchored base 1 (B1).
        h.observe_superblock(2, 0, false, 1, 1);
        h.check(&log, Some(&rec1));
        assert!(h.violations.iter().any(|v| v.rule == ClusterRule::Stretch));
        assert!(h.violations.iter().any(|v| v.rule == ClusterRule::Invented));
        assert_eq!(
            h.violations
                .iter()
                .filter(|v| v.rule == ClusterRule::Members)
                .count(),
            2
        );
    }

    #[test]
    fn memory_kept_catches_dropped_memory_committed_batch() {
        use zr_cluster::encode_incarnation_entry_batch;
        use zr_core::record::IncarnationBody;
        use zr_core::{Lsn, Records, Timestamp};
        use zr_wal::batch::{decode_replica_batch_header_mark, encode_batch};

        let mut recs = Records::new();
        let p = payload(1, 0, 4);
        recs.push(&p);
        let mut buf = Vec::new();
        let b1h = encode_batch(&mut buf, Lsn(1), 1, 0, &recs);

        // Case A: memory-committed batch in open incarnation 0 missing from
        // the settled log without any closing incarnation boundary.
        let mut h = History::new(3);
        h.note_mem_committed(0, 1, 1, b1h);
        h.check(&[], None);
        assert!(
            h.violations
                .iter()
                .any(|v| v.rule == ClusterRule::MemoryKept),
            "expected MemoryKept violation for dropped open-incarnation batch, got {:?}",
            h.violations
        );

        // Case B: automatic incarnation 1 drops a memory-committed batch even
        // though an acknowledging member did not suffer an unclean stop.
        let mut inc_buf = Vec::new();
        encode_incarnation_entry_batch(
            &mut inc_buf,
            1,
            2,
            0,
            Timestamp(10),
            IncarnationBody {
                incarnation: 1,
                boundary: Lsn::ZERO,
                hash: 0,
                decided_at: 100,
            },
        )
        .unwrap();
        let (inc_hdr, inc_mark) = decode_replica_batch_header_mark(&inc_buf).unwrap();
        assert_eq!(inc_mark, BatchMark::Incarnation);
        let inc_log = vec![Batch {
            header: inc_hdr,
            mark: BatchMark::Incarnation,
            bytes: inc_buf,
        }];

        let mut h2 = History::new(3);
        h2.note_mem_committed(0, 1, 1, b1h);
        h2.note_mem_ack(0, 0, 0, 1, b1h);
        h2.note_incarnation_decision(&IncarnationChange {
            partition: 0,
            view: 2,
            incarnation: 1,
            boundary: Lsn::ZERO,
            boundary_hash: 0,
            decided_at: 100,
            cause: IncarnationCause::Automatic,
        });
        h2.check(&inc_log, None);
        assert!(
            h2.violations
                .iter()
                .any(|v| v.rule == ClusterRule::MemoryKept),
            "expected MemoryKept violation for automatic drop of kept batch, got {:?}",
            h2.violations
        );
    }

    #[test]
    fn default_untouched_catches_boundary_below_durable_commit() {
        use zr_cluster::encode_incarnation_entry_batch;
        use zr_core::record::IncarnationBody;
        use zr_core::{Lsn, Records, Timestamp};
        use zr_wal::batch::{decode_replica_batch_header_mark, encode_batch};

        let mut recs = Records::new();
        let p = payload(1, 0, 4);
        recs.push(&p);
        let mut b1_buf = Vec::new();
        let b1h = encode_batch(&mut b1_buf, Lsn(1), 1, 0, &recs);
        let (b1hdr, b1mark) = decode_replica_batch_header_mark(&b1_buf).unwrap();

        let mut inc_buf = Vec::new();
        encode_incarnation_entry_batch(
            &mut inc_buf,
            2,
            2,
            b1h,
            Timestamp(20),
            IncarnationBody {
                incarnation: 1,
                boundary: Lsn(1),
                hash: b1h,
                decided_at: 200,
            },
        )
        .unwrap();
        let (inc_hdr, inc_mark) = decode_replica_batch_header_mark(&inc_buf).unwrap();
        assert_eq!(inc_mark, BatchMark::Incarnation);
        let log = vec![
            Batch {
                header: b1hdr,
                mark: b1mark,
                bytes: b1_buf,
            },
            Batch {
                header: inc_hdr,
                mark: BatchMark::Incarnation,
                bytes: inc_buf,
            },
        ];

        let mut h = History::new(3);
        h.writes.push(Write {
            op: 1,
            node: 0,
            first: 1,
            last: 1,
            hash: b1h,
            count: 1,
            digest: crc32c_append(0, &p),
            invoked: 1,
            acked: Some(2),
            promise: Promise::Durable,
            mem_acked: None,
        });
        // Durable commit reached LSN 2 in incarnation 0, while incarnation 1
        // closed incarnation 0 at boundary 1.
        h.note_durable_in_incarnation(0, 2);
        h.check(&log, None);
        assert!(
            h.violations
                .iter()
                .any(|v| v.rule == ClusterRule::DefaultUntouched
                    && v.detail.contains("below durable commit 2")),
            "expected DefaultUntouched violation for boundary below durable commit, got {:?}",
            h.violations
        );
    }

    #[test]
    fn lost_memory_rule_catches_view_start_without_kept_quorum() {
        // Positive sanity: n=3, q_min=3 -> k=1; one kept DVC in a quorum passes.
        let mut ok = History::new(3);
        ok.check_start_view_memory_kept(0, 2, 3, &[(3, true), (3, false)]);
        assert!(ok.violations.is_empty(), "{:?}", ok.violations);

        // Negative case A: n=3, q_min=3 -> k=1, zero kept DVCs.
        let mut h1 = History::new(3);
        h1.check_start_view_memory_kept(0, 2, 3, &[(3, false), (3, false)]);
        assert!(
            h1.violations
                .iter()
                .any(|v| v.rule == ClusterRule::LostMemoryRule),
            "expected LostMemoryRule violation for 0 kept DVCs, got {:?}",
            h1.violations
        );

        // Negative case B: n=3, q_min=2 -> k=2, only one kept DVC.
        let mut h2 = History::new(3);
        h2.check_start_view_memory_kept(1, 3, 3, &[(2, true), (2, false)]);
        assert!(
            h2.violations
                .iter()
                .any(|v| v.rule == ClusterRule::LostMemoryRule && v.detail.contains("need k=2")),
            "expected LostMemoryRule violation for kept=1 < k=2, got {:?}",
            h2.violations
        );
    }
}
