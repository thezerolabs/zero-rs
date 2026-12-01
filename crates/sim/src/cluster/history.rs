//! What the clients of a simulated group asked and were told, and the
//! checks made against it once the group has settled.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use zr_base::crc::crc32c_append;
use zr_wal::batch::{BatchHeader, batch_records};

use crate::history::Rule;
use crate::linear::{Op, OpKind, check_linearizable};

/// A rule of the replicated cluster that a simulated run checks.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    /// A rule of the engine, held across failovers in a group that serves
    /// an application: each means for the group what it means for one
    /// engine on one disk, with the group's commit point for durability
    /// (DX0544).
    Engine(Rule),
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
    /// view, and so in their chain hash (DX0548).
    pub engine: BTreeMap<(u64, u64), u64>,
    pub violations: Vec<ClusterViolation>,
}

impl History {
    pub fn new(n: usize) -> History {
        History {
            pending: vec![Vec::new(); n],
            ..History::default()
        }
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
}
