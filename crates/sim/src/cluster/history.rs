//! What the clients of a simulated group asked and were told, and the
//! checks made against it once the group has settled.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use zr_base::crc::crc32c_append;
use zr_wal::batch::{BatchHeader, batch_records};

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

fn parse(record: &[u8]) -> Option<(u64, u16)> {
    let op = u64::from_le_bytes(record.get(..8)?.try_into().ok()?);
    let j = u16::from_le_bytes(record.get(8..10)?.try_into().ok()?);
    (payload(op, j, record.len() - 10) == record).then_some((op, j))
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
    pub bytes: Vec<u8>,
}

/// Everything the clients saw, in the order it happened.
#[derive(Default)]
pub(crate) struct History {
    /// The order of events: every request and answer takes the next
    /// number.
    pub seq: u64,
    pub writes: Vec<Write>,
    pub refused: BTreeSet<u64>,
    /// Writes not yet acknowledged, by replica: indexes into `writes`.
    pub pending: Vec<Vec<usize>>,
    pub reads: BTreeMap<u64, Read>,
    /// Every commit point seen, at any replica: the chain hash there.
    pub committed: BTreeMap<u64, u64>,
    /// The primary of each view, as replicas reported it.
    pub primaries: BTreeMap<u64, usize>,
    /// The writes an engine made, by their first position and their chain
    /// hash: an engine's records are its own, not the payloads of
    /// [`payload`]. Two engines can write the same records at the same
    /// position, as when both decide a command sent to one and then, with
    /// its idempotency key, to the other; their batches differ in their
    /// view, and so in their chain hash (D349).
    pub engine: BTreeMap<(u64, u64), u64>,
    /// What each replica's store was given and has not answered, oldest
    /// first: the first position of a batch to append or to write again,
    /// and nothing for any other operation. A store answers in the order
    /// it was given.
    pub writing: Vec<VecDeque<Option<u64>>>,
    /// How many acknowledgements of batches the replicas sent their
    /// primaries, each held to [`ClusterRule::OwnWrite`].
    pub acks: u64,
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

    /// A replica changed its view or its role, or went down: what its
    /// clients were waiting for has an unknown outcome.
    pub fn left(&mut self, node: usize) {
        self.pending[node].clear();
    }

    /// A replica reported that it is the primary of `view`.
    pub fn primary(&mut self, node: usize, view: u64) {
        let seen = self.primaries.get(&view).copied();
        match seen {
            Some(other) if other != node => self.broke(
                ClusterRule::OnePrimary,
                format!("replicas {other} and {node} were both primary of view {view}"),
            ),
            Some(_) => {}
            None => {
                self.primaries.insert(view, node);
            }
        }
    }

    /// Checks the history against the log the group settled on.
    pub fn check(&mut self, log: &[Batch]) {
        // Where each position ends a batch, and the chain hash there.
        let ends: BTreeMap<u64, u64> = log
            .iter()
            .map(|b| (b.header.last().0, b.header.hash()))
            .collect();
        let committed: Vec<(u64, u64)> = self.committed.iter().map(|(&l, &h)| (l, h)).collect();
        for (lsn, hash) in committed {
            if ends.get(&lsn) != Some(&hash) {
                self.broke(
                    ClusterRule::Agreement,
                    format!("chain hash {hash:#x} was committed at position {lsn}, and the settled log does not have it there"),
                );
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
            for (j, record) in records.iter().enumerate() {
                match parse(record) {
                    Some((o, k)) if usize::from(k) == j && op.is_none_or(|x| x == o) => {
                        op = Some(o);
                        digest = crc32c_append(digest, record);
                    }
                    _ => whole = false,
                }
            }
            // A batch an engine wrote holds records of its own, known by
            // where it starts and its chain hash.
            if (!whole || op.is_none()) && records.len() == b.header.count as usize {
                let all = records.iter().fold(0, |d, r| crc32c_append(d, r));
                if let Some(&o) = self.engine.get(&(first, b.header.hash())) {
                    op = Some(o);
                    digest = all;
                    whole = true;
                }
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
}
