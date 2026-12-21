//! Pure sans-IO cryptographic erasure lifecycle controller for a partition.
//!
//! Enforces the strict erasure ordering from `docs/ERASURE.md`:
//!
//! 1. An erasure committed at position `q` remains
//!    [`ErasurePhase::AwaitingDurable`] until `q.lsn <= durable_commit`. Under
//!    replicated-memory acknowledgements, a restart between memory commit and
//!    durable commit therefore never tombstones or destroys the key before `q`
//!    is durable.
//! 2. Once `q.lsn <= durable_commit`, the controller emits
//!    [`ErasureAction::Tombstone`] and enters [`ErasurePhase::Tombstoned`]
//!    anchored at `durable_at = now`.
//! 3. Once either the partition's reported replay low-water mark strictly
//!    exceeds `q.lsn` (`replay_low_water > q.lsn`) or `erase_deadline` has
//!    elapsed since `durable_at`, the controller emits
//!    [`ErasureAction::Destroy`] with the corresponding [`DestroyReason`] and
//!    enters [`ErasurePhase::Destroyed`].
//! 4. For live-member convergence, [`ErasureGate::required_snapshot_lsn`]
//!    reports the highest tombstoned or destroyed erasure LSN strictly above a
//!    member's local applied position so that the member installs a peer
//!    snapshot at or past `q` rather than replaying across a destroyed key.

use std::collections::BTreeMap;
use std::fmt;

use zr_core::{Lsn, Nanos, PartitionId, Position};

use crate::config::DEFAULT_ERASE_DEADLINE;
use crate::replica::Replica;

/// Error returned when configuring or scheduling on an [`ErasureGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErasureGateError {
    /// Configured `erase_deadline` was zero.
    ZeroDeadline,
    /// Scheduled erasure position had `Lsn(0)`, which cannot hold a record.
    InvalidPosition {
        /// Key identifier that was scheduled.
        key_id: Vec<u8>,
        /// Invalid position supplied by the caller.
        at: Position,
    },
    /// The same key identifier was already scheduled at a different position.
    ConflictingPosition {
        /// Key identifier that conflicted.
        key_id: Vec<u8>,
        /// Position already recorded in the gate.
        existing: Position,
        /// Conflicting position passed to [`ErasureGate::schedule`].
        requested: Position,
    },
}

impl fmt::Display for ErasureGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErasureGateError::ZeroDeadline => write!(f, "erase deadline must be non-zero"),
            ErasureGateError::InvalidPosition { at, .. } => {
                write!(
                    f,
                    "erasure position must have non-zero LSN, got {}:{}",
                    at.partition, at.lsn
                )
            }
            ErasureGateError::ConflictingPosition {
                existing,
                requested,
                ..
            } => write!(
                f,
                "erasure key already scheduled at {}:{}, cannot reschedule at {}:{}",
                existing.partition, existing.lsn, requested.partition, requested.lsn
            ),
        }
    }
}

impl std::error::Error for ErasureGateError {}

/// Why a key passed the gate and became eligible for destruction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DestroyReason {
    /// Every group member reported a replay low-water mark strictly past `q`.
    LowWaterPassed,
    /// `erase_deadline` elapsed since `q` became durably committed.
    DeadlineElapsed,
}

/// Lifecycle phase of a single scheduled cryptographic erasure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ErasurePhase {
    /// Record `q` is scheduled (e.g. memory-committed), waiting for
    /// `q.lsn <= durable_commit`.
    AwaitingDurable,
    /// Record `q` is durably committed; the key store holds tombstone
    /// `(key_id, q)` while destruction awaits `replay_low_water > q.lsn` or
    /// `durable_at + erase_deadline`.
    Tombstoned {
        /// Monotonic timestamp when `q <= durable_commit` was first observed.
        durable_at: Nanos,
    },
    /// Key material may be wiped and destroyed; tombstone `(key_id, q)` stays
    /// permanently in the key store.
    Destroyed {
        /// Monotonic timestamp when `q <= durable_commit` was first observed.
        durable_at: Nanos,
        /// Monotonic timestamp when key destruction was emitted.
        destroyed_at: Nanos,
        /// Which condition triggered key destruction.
        reason: DestroyReason,
    },
}

/// Action emitted by [`ErasureGate::step`] for the caller to apply to its key
/// store in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErasureAction {
    /// Record permanent tombstone `(key_id, at)` in the key store before
    /// destroying the key.
    Tombstone {
        /// Scope key identifier to tombstone.
        key_id: Vec<u8>,
        /// Durable position `q` of the erasure record.
        at: Position,
    },
    /// Wipe and destroy key material for `key_id` while retaining the
    /// permanent tombstone `(key_id, at)`.
    Destroy {
        /// Scope key identifier to destroy.
        key_id: Vec<u8>,
        /// Durable position `q` of the erasure record.
        at: Position,
        /// Why destruction became eligible.
        reason: DestroyReason,
    },
}

/// One tracked key inside an [`ErasureGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErasureEntry {
    /// Scope key identifier.
    pub key_id: Vec<u8>,
    /// Position `q` of the erasure record.
    pub at: Position,
    /// Current lifecycle phase.
    pub phase: ErasurePhase,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct EntryBinding {
    chain_hash: u64,
    incarnation: u32,
}

fn replica_incarnation_at(boundaries: &[(u32, Lsn, u64)], head_incarnation: u32, lsn: Lsn) -> u32 {
    for &(inc, boundary, _) in boundaries {
        if lsn <= boundary {
            return inc;
        }
    }
    head_incarnation
}

/// Pure sans-IO controller governing tombstone timing, low-water/deadline key
/// destruction, and live-member snapshot floors across cryptographic erasures.
#[derive(Clone, Debug)]
pub struct ErasureGate {
    erase_deadline: Nanos,
    entries: BTreeMap<Vec<u8>, ErasureEntry>,
    bindings: BTreeMap<Vec<u8>, EntryBinding>,
    pruned_destroyed_lsn: BTreeMap<PartitionId, Lsn>,
}

impl Default for ErasureGate {
    fn default() -> ErasureGate {
        ErasureGate::with_default_deadline()
    }
}

impl ErasureGate {
    /// Creates an erasure gate with the given non-zero `erase_deadline`.
    pub fn new(erase_deadline: Nanos) -> Result<ErasureGate, ErasureGateError> {
        if erase_deadline == 0 {
            return Err(ErasureGateError::ZeroDeadline);
        }
        Ok(ErasureGate {
            erase_deadline,
            entries: BTreeMap::new(),
            bindings: BTreeMap::new(),
            pruned_destroyed_lsn: BTreeMap::new(),
        })
    }

    /// Creates an erasure gate with [`DEFAULT_ERASE_DEADLINE`] (24 hours).
    pub fn with_default_deadline() -> ErasureGate {
        ErasureGate {
            erase_deadline: DEFAULT_ERASE_DEADLINE,
            entries: BTreeMap::new(),
            bindings: BTreeMap::new(),
            pruned_destroyed_lsn: BTreeMap::new(),
        }
    }

    /// The configured maximum duration between `q` becoming durable and key
    /// destruction, in nanoseconds.
    pub fn erase_deadline(&self) -> Nanos {
        self.erase_deadline
    }

    /// Schedules `key_id` for cryptographic erasure at record position `at`.
    ///
    /// Repeating the identical `(key_id, at)` is idempotent and returns
    /// `Ok(false)`. A zero LSN returns [`ErasureGateError::InvalidPosition`];
    /// a different position for an already-scheduled `key_id` returns
    /// [`ErasureGateError::ConflictingPosition`].
    pub fn schedule(
        &mut self,
        key_id: impl Into<Vec<u8>>,
        at: Position,
    ) -> Result<bool, ErasureGateError> {
        let key_id = key_id.into();
        if at.lsn == Lsn::ZERO {
            return Err(ErasureGateError::InvalidPosition { key_id, at });
        }
        if let Some(existing) = self.entries.get(&key_id) {
            if existing.at == at {
                return Ok(false);
            }
            return Err(ErasureGateError::ConflictingPosition {
                key_id,
                existing: existing.at,
                requested: at,
            });
        }
        self.entries.insert(
            key_id.clone(),
            ErasureEntry {
                key_id,
                at,
                phase: ErasurePhase::AwaitingDurable,
            },
        );
        Ok(true)
    }

    /// Schedules `key_id` at `at` bound to the batch `chain_hash` and log
    /// `incarnation` that held the erasure record when scheduled.
    ///
    /// Before tombstoning `key_id`, [`ErasureGate::step_replica`] verifies that
    /// the replica's durably committed record at `at.lsn` still belongs to
    /// `incarnation` and carries `chain_hash`. If an incarnation boundary cuts
    /// `incarnation` below `at.lsn` or a different batch commits at `at.lsn`,
    /// the uncommitted entry is dropped so the key is not destroyed and a new
    /// erasure of `key_id` can be scheduled at its new position.
    pub fn schedule_bound(
        &mut self,
        key_id: impl Into<Vec<u8>>,
        at: Position,
        chain_hash: u64,
        incarnation: u32,
    ) -> Result<bool, ErasureGateError> {
        let key_id = key_id.into();
        if at.lsn == Lsn::ZERO {
            return Err(ErasureGateError::InvalidPosition { key_id, at });
        }
        let next_binding = EntryBinding {
            chain_hash,
            incarnation,
        };
        if let Some(existing) = self.entries.get(&key_id) {
            if existing.at == at {
                if let Some(&prev) = self.bindings.get(&key_id) {
                    if prev == next_binding {
                        return Ok(false);
                    }
                    if matches!(existing.phase, ErasurePhase::AwaitingDurable) {
                        self.bindings.insert(key_id, next_binding);
                        return Ok(true);
                    }
                } else {
                    self.bindings.insert(key_id, next_binding);
                    return Ok(false);
                }
            }
            return Err(ErasureGateError::ConflictingPosition {
                key_id,
                existing: existing.at,
                requested: at,
            });
        }
        self.bindings.insert(key_id.clone(), next_binding);
        self.entries.insert(
            key_id.clone(),
            ErasureEntry {
                key_id,
                at,
                phase: ErasurePhase::AwaitingDurable,
            },
        );
        Ok(true)
    }

    /// Schedules `key_id` at `lsn` on `replica`, binding the entry to
    /// `replica`'s current [`Replica::chain_hash_at`] and log incarnation at
    /// `lsn` after pruning any previously scheduled uncommitted entries whose
    /// log branch has been replaced on `replica`.
    ///
    /// Returns [`ErasureGateError::InvalidPosition`] when `lsn` is zero or its
    /// batch chain hash is not held in `replica`'s log.
    pub fn schedule_replica(
        &mut self,
        replica: &Replica,
        key_id: impl Into<Vec<u8>>,
        lsn: Lsn,
    ) -> Result<bool, ErasureGateError> {
        self.prune_abandoned(replica);
        let key_id = key_id.into();
        let at = Position {
            partition: replica.partition(),
            lsn,
        };
        if lsn == Lsn::ZERO {
            return Err(ErasureGateError::InvalidPosition { key_id, at });
        }
        let Some(chain_hash) = replica.chain_hash_at(lsn) else {
            return Err(ErasureGateError::InvalidPosition { key_id, at });
        };
        let boundaries = replica.committed_boundaries();
        let incarnation = replica_incarnation_at(&boundaries, replica.incarnation(), lsn);
        self.schedule_bound(key_id, at, chain_hash, incarnation)
    }

    /// Returns the `(chain_hash, incarnation)` binding recorded for `key_id` by
    /// [`ErasureGate::schedule_bound`] or [`ErasureGate::schedule_replica`], if
    /// any.
    pub fn binding(&self, key_id: &[u8]) -> Option<(u64, u32)> {
        self.bindings
            .get(key_id)
            .map(|b| (b.chain_hash, b.incarnation))
    }

    /// Drops all uncommitted ([`ErasurePhase::AwaitingDurable`]) entries on
    /// `partition` at or above `from`, returning how many entries were removed.
    ///
    /// Already-tombstoned or destroyed entries are never removed.
    pub fn cancel_uncommitted_from(&mut self, partition: PartitionId, from: Lsn) -> usize {
        let doomed: Vec<Vec<u8>> = self
            .entries
            .values()
            .filter(|e| {
                e.at.partition == partition
                    && matches!(e.phase, ErasurePhase::AwaitingDurable)
                    && e.at.lsn >= from
            })
            .map(|e| e.key_id.clone())
            .collect();
        let removed = doomed.len();
        for key in doomed {
            self.entries.remove(&key);
            self.bindings.remove(&key);
        }
        removed
    }

    fn prune_abandoned(&mut self, replica: &Replica) {
        let partition = replica.partition();
        let commit = replica.commit();
        let head_inc = replica.incarnation();
        let boundaries = replica.committed_boundaries();
        let doomed: Vec<Vec<u8>> = self
            .entries
            .values()
            .filter(|entry| {
                if entry.at.partition != partition
                    || !matches!(entry.phase, ErasurePhase::AwaitingDurable)
                {
                    return false;
                }
                let Some(binding) = self.bindings.get(&entry.key_id) else {
                    return false;
                };
                if boundaries
                    .iter()
                    .any(|&(j, h_j, _)| j == binding.incarnation && h_j < entry.at.lsn)
                {
                    return true;
                }
                if entry.at.lsn <= commit {
                    let committed_inc = replica_incarnation_at(&boundaries, head_inc, entry.at.lsn);
                    if committed_inc != binding.incarnation {
                        return true;
                    }
                    if let Some(now_hash) = replica.chain_hash_at(entry.at.lsn)
                        && now_hash != binding.chain_hash
                    {
                        return true;
                    }
                }
                false
            })
            .map(|entry| entry.key_id.clone())
            .collect();
        for key in doomed {
            self.entries.remove(&key);
            self.bindings.remove(&key);
        }
    }

    /// Advances all tracked erasures on `partition` against the partition's
    /// **durable** commit point `durable_commit`, its aggregated
    /// `replay_low_water`, and monotonic time `now`.
    ///
    /// Never tombstones or destroys a key while `q.lsn > durable_commit`.
    pub fn step(
        &mut self,
        partition: PartitionId,
        durable_commit: Lsn,
        replay_low_water: Lsn,
        now: Nanos,
        out: &mut Vec<ErasureAction>,
    ) {
        let mut pruned = Vec::new();
        let mut pruned_max: Option<Lsn> = None;
        for entry in self.entries.values_mut() {
            if entry.at.partition != partition {
                continue;
            }
            if matches!(entry.phase, ErasurePhase::AwaitingDurable)
                && !self.bindings.contains_key(&entry.key_id)
                && entry.at.lsn <= durable_commit
            {
                entry.phase = ErasurePhase::Tombstoned { durable_at: now };
                out.push(ErasureAction::Tombstone {
                    key_id: entry.key_id.clone(),
                    at: entry.at,
                });
            }
            match entry.phase {
                ErasurePhase::AwaitingDurable => {}
                ErasurePhase::Tombstoned { durable_at } => {
                    if replay_low_water > entry.at.lsn {
                        out.push(ErasureAction::Destroy {
                            key_id: entry.key_id.clone(),
                            at: entry.at,
                            reason: DestroyReason::LowWaterPassed,
                        });
                        pruned_max = Some(pruned_max.map_or(entry.at.lsn, |m| m.max(entry.at.lsn)));
                        pruned.push(entry.key_id.clone());
                    } else if now.saturating_sub(durable_at) >= self.erase_deadline {
                        entry.phase = ErasurePhase::Destroyed {
                            durable_at,
                            destroyed_at: now,
                            reason: DestroyReason::DeadlineElapsed,
                        };
                        out.push(ErasureAction::Destroy {
                            key_id: entry.key_id.clone(),
                            at: entry.at,
                            reason: DestroyReason::DeadlineElapsed,
                        });
                    }
                }
                ErasurePhase::Destroyed { .. } => {
                    if replay_low_water > entry.at.lsn {
                        pruned_max = Some(pruned_max.map_or(entry.at.lsn, |m| m.max(entry.at.lsn)));
                        pruned.push(entry.key_id.clone());
                    }
                }
            }
        }
        if let Some(lsn) = pruned_max {
            self.pruned_destroyed_lsn
                .entry(partition)
                .and_modify(|prev| *prev = (*prev).max(lsn))
                .or_insert(lsn);
        }
        for key in pruned {
            self.entries.remove(&key);
            self.bindings.remove(&key);
        }
    }

    /// Advances all tracked erasures on `replica`'s partition against its
    /// **durable** commit point ([`Replica::commit`], never `commit_mem`),
    /// [`Replica::replay_low_water`], and committed batch chain hashes and
    /// incarnation boundaries.
    pub fn step_replica(&mut self, replica: &Replica, now: Nanos, out: &mut Vec<ErasureAction>) {
        self.prune_abandoned(replica);
        let partition = replica.partition();
        let durable_commit = replica.commit();
        let replay_low_water = replica.replay_low_water();
        let head_inc = replica.incarnation();
        let boundaries = replica.committed_boundaries();
        let mut pruned = Vec::new();
        let mut pruned_max: Option<Lsn> = None;
        for entry in self.entries.values_mut() {
            if entry.at.partition != partition {
                continue;
            }
            if matches!(entry.phase, ErasurePhase::AwaitingDurable)
                && entry.at.lsn <= durable_commit
            {
                let verified = match self.bindings.get(&entry.key_id) {
                    None => true,
                    Some(binding) => {
                        replica_incarnation_at(&boundaries, head_inc, entry.at.lsn)
                            == binding.incarnation
                            && replica.chain_hash_at(entry.at.lsn) == Some(binding.chain_hash)
                    }
                };
                if verified {
                    entry.phase = ErasurePhase::Tombstoned { durable_at: now };
                    out.push(ErasureAction::Tombstone {
                        key_id: entry.key_id.clone(),
                        at: entry.at,
                    });
                }
            }
            match entry.phase {
                ErasurePhase::AwaitingDurable => {}
                ErasurePhase::Tombstoned { durable_at } => {
                    if replay_low_water > entry.at.lsn {
                        out.push(ErasureAction::Destroy {
                            key_id: entry.key_id.clone(),
                            at: entry.at,
                            reason: DestroyReason::LowWaterPassed,
                        });
                        pruned_max = Some(pruned_max.map_or(entry.at.lsn, |m| m.max(entry.at.lsn)));
                        pruned.push(entry.key_id.clone());
                    } else if now.saturating_sub(durable_at) >= self.erase_deadline {
                        entry.phase = ErasurePhase::Destroyed {
                            durable_at,
                            destroyed_at: now,
                            reason: DestroyReason::DeadlineElapsed,
                        };
                        out.push(ErasureAction::Destroy {
                            key_id: entry.key_id.clone(),
                            at: entry.at,
                            reason: DestroyReason::DeadlineElapsed,
                        });
                    }
                }
                ErasurePhase::Destroyed { .. } => {
                    if replay_low_water > entry.at.lsn {
                        pruned_max = Some(pruned_max.map_or(entry.at.lsn, |m| m.max(entry.at.lsn)));
                        pruned.push(entry.key_id.clone());
                    }
                }
            }
        }
        if let Some(lsn) = pruned_max {
            self.pruned_destroyed_lsn
                .entry(partition)
                .and_modify(|prev| *prev = (*prev).max(lsn))
                .or_insert(lsn);
        }
        for key in pruned {
            self.entries.remove(&key);
            self.bindings.remove(&key);
        }
    }

    /// Earliest monotonic timestamp at which a tombstoned key on `partition`
    /// will reach `erase_deadline`, if any key is currently tombstoned.
    pub fn next_deadline(&self, partition: PartitionId) -> Option<Nanos> {
        self.entries
            .values()
            .filter(|e| e.at.partition == partition)
            .filter_map(|e| match e.phase {
                ErasurePhase::Tombstoned { durable_at } => {
                    Some(durable_at.saturating_add(self.erase_deadline))
                }
                ErasurePhase::AwaitingDurable | ErasurePhase::Destroyed { .. } => None,
            })
            .min()
    }

    /// Returns the highest tombstoned or destroyed erasure LSN on `partition`
    /// strictly above `local_applied`, if any.
    ///
    /// A live group member whose local state is at `local_applied` would cross
    /// that erasure during log replay and must instead install a peer snapshot
    /// at or past the returned LSN via [`Replica::need_snapshot_at`].
    pub fn required_snapshot_lsn(&self, partition: PartitionId, local_applied: Lsn) -> Option<Lsn> {
        let active = self
            .entries
            .values()
            .filter(|e| {
                e.at.partition == partition
                    && !matches!(e.phase, ErasurePhase::AwaitingDurable)
                    && e.at.lsn > local_applied
            })
            .map(|e| e.at.lsn)
            .max();
        let pruned = self
            .pruned_destroyed_lsn
            .get(&partition)
            .copied()
            .filter(|&lsn| lsn > local_applied);
        match (active, pruned) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Number of entries currently tracked in memory by this gate.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether this gate currently tracks no entries in memory.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current lifecycle phase of `key_id`, if scheduled.
    pub fn phase(&self, key_id: &[u8]) -> Option<ErasurePhase> {
        self.entries.get(key_id).map(|e| e.phase)
    }

    /// Full entry for `key_id`, if scheduled.
    pub fn entry(&self, key_id: &[u8]) -> Option<&ErasureEntry> {
        self.entries.get(key_id)
    }

    /// Iterates over all tracked entries in canonical key order.
    pub fn entries(&self) -> impl Iterator<Item = &ErasureEntry> {
        self.entries.values()
    }

    /// Restores a previously persisted [`ErasureEntry`] on boot without
    /// re-emitting already-completed stage transitions.
    pub fn restore_entry(&mut self, entry: ErasureEntry) -> Result<(), ErasureGateError> {
        if entry.at.lsn == Lsn::ZERO {
            return Err(ErasureGateError::InvalidPosition {
                key_id: entry.key_id,
                at: entry.at,
            });
        }
        if let Some(existing) = self.entries.get(&entry.key_id)
            && existing.at != entry.at
        {
            return Err(ErasureGateError::ConflictingPosition {
                key_id: entry.key_id,
                existing: existing.at,
                requested: entry.at,
            });
        }
        self.entries.insert(entry.key_id.clone(), entry);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos(lsn: u64) -> Position {
        Position {
            partition: 0,
            lsn: Lsn(lsn),
        }
    }

    #[test]
    fn waits_for_durable_commit_then_destroys_at_low_water_or_deadline() {
        let mut gate = ErasureGate::new(1000).unwrap();
        assert_eq!(gate.schedule(b"k1".to_vec(), pos(10)), Ok(true));
        assert_eq!(gate.schedule(b"k1".to_vec(), pos(10)), Ok(false));
        assert!(matches!(
            gate.schedule(b"k1".to_vec(), pos(11)),
            Err(ErasureGateError::ConflictingPosition { .. })
        ));
        assert!(matches!(
            gate.schedule(b"k0".to_vec(), pos(0)),
            Err(ErasureGateError::InvalidPosition { .. })
        ));

        let mut actions = Vec::new();
        // Memory-committed at 10, durable only at 9: nothing emitted.
        gate.step(0, Lsn(9), Lsn(20), 500, &mut actions);
        assert!(actions.is_empty());
        assert_eq!(gate.phase(b"k1"), Some(ErasurePhase::AwaitingDurable));
        assert_eq!(gate.required_snapshot_lsn(0, Lsn(0)), None);

        // Durable reaches 10, low_water still at 10 (must strictly exceed 10).
        gate.step(0, Lsn(10), Lsn(10), 600, &mut actions);
        assert_eq!(
            actions,
            vec![ErasureAction::Tombstone {
                key_id: b"k1".to_vec(),
                at: pos(10),
            }]
        );
        assert_eq!(
            gate.phase(b"k1"),
            Some(ErasurePhase::Tombstoned { durable_at: 600 })
        );
        assert_eq!(gate.next_deadline(0), Some(1600));
        assert_eq!(gate.required_snapshot_lsn(0, Lsn(9)), Some(Lsn(10)));
        assert_eq!(gate.required_snapshot_lsn(0, Lsn(10)), None);

        // Low water passes 10 -> immediate destruction via LowWaterPassed.
        actions.clear();
        gate.step(0, Lsn(12), Lsn(11), 700, &mut actions);
        assert_eq!(
            actions,
            vec![ErasureAction::Destroy {
                key_id: b"k1".to_vec(),
                at: pos(10),
                reason: DestroyReason::LowWaterPassed,
            }]
        );
        assert_eq!(gate.next_deadline(0), None);
        assert_eq!(gate.required_snapshot_lsn(0, Lsn(5)), Some(Lsn(10)));

        // Second key destroyed by deadline elapsed while low_water stays 0.
        assert_eq!(gate.schedule(b"k2".to_vec(), pos(15)), Ok(true));
        actions.clear();
        gate.step(0, Lsn(15), Lsn(0), 2000, &mut actions);
        assert_eq!(actions.len(), 1);
        actions.clear();
        gate.step(0, Lsn(15), Lsn(0), 2999, &mut actions);
        assert!(actions.is_empty());
        gate.step(0, Lsn(15), Lsn(0), 3000, &mut actions);
        assert_eq!(
            actions,
            vec![ErasureAction::Destroy {
                key_id: b"k2".to_vec(),
                at: pos(15),
                reason: DestroyReason::DeadlineElapsed,
            }]
        );
    }

    #[test]
    fn bound_entry_awaits_matching_replica_hash_and_cancel_uncommitted_clears_cut_suffix() {
        let mut gate = ErasureGate::new(1000).unwrap();
        assert_eq!(
            gate.schedule_bound(b"kb".to_vec(), pos(7), 0xdead_beef, 0),
            Ok(true)
        );
        assert_eq!(gate.binding(b"kb"), Some((0xdead_beef, 0)));
        assert_eq!(
            gate.schedule_bound(b"kb".to_vec(), pos(7), 0xdead_beef, 0),
            Ok(false)
        );

        // Plain `step` without replica hash proof never tombstones a bound entry.
        let mut actions = Vec::new();
        gate.step(0, Lsn(10), Lsn(20), 500, &mut actions);
        assert!(actions.is_empty());
        assert_eq!(gate.phase(b"kb"), Some(ErasurePhase::AwaitingDurable));

        // Cancelling uncommitted entries from Lsn(6) drops `kb` so it can be
        // rescheduled cleanly at a new position.
        assert_eq!(gate.cancel_uncommitted_from(0, Lsn(8)), 0);
        assert_eq!(gate.cancel_uncommitted_from(0, Lsn(6)), 1);
        assert_eq!(gate.phase(b"kb"), None);
        assert_eq!(gate.binding(b"kb"), None);
        assert_eq!(
            gate.schedule_bound(b"kb".to_vec(), pos(9), 0xcafe_babe, 1),
            Ok(true)
        );
    }

    #[test]
    fn restore_entry_preserves_original_erase_deadline_across_restart() {
        let mut gate1 = ErasureGate::new(1_000).unwrap();
        assert_eq!(gate1.schedule(b"k1".to_vec(), pos(10)), Ok(true));

        let mut actions = Vec::new();
        gate1.step(0, Lsn(10), Lsn(0), 600, &mut actions);
        assert_eq!(
            actions,
            vec![ErasureAction::Tombstone {
                key_id: b"k1".to_vec(),
                at: pos(10),
            }]
        );
        assert_eq!(gate1.next_deadline(0), Some(1_600));

        // Simulate restart at t = 1_550 shortly before the 1_600 deadline.
        let saved: Vec<ErasureEntry> = gate1.entries().cloned().collect();
        let mut gate2 = ErasureGate::new(1_000).unwrap();
        for entry in saved {
            gate2.restore_entry(entry).unwrap();
        }
        assert_eq!(gate2.len(), 1);
        assert_eq!(gate2.next_deadline(0), Some(1_600));

        actions.clear();
        gate2.step(0, Lsn(10), Lsn(0), 1_599, &mut actions);
        assert!(actions.is_empty());
        assert_eq!(gate2.len(), 1);

        gate2.step(0, Lsn(10), Lsn(0), 1_600, &mut actions);
        assert_eq!(
            actions,
            vec![ErasureAction::Destroy {
                key_id: b"k1".to_vec(),
                at: pos(10),
                reason: DestroyReason::DeadlineElapsed,
            }]
        );
        // Kept until replay_low_water strictly exceeds 10.
        assert_eq!(gate2.len(), 1);
        assert_eq!(gate2.required_snapshot_lsn(0, Lsn(0)), Some(Lsn(10)));

        // Once replay_low_water passes 10, the entry is pruned with no duplicate action.
        actions.clear();
        gate2.step(0, Lsn(12), Lsn(11), 1_700, &mut actions);
        assert!(actions.is_empty());
        assert!(gate2.is_empty());
        assert_eq!(gate2.entries().count(), 0);
        assert_eq!(gate2.required_snapshot_lsn(0, Lsn(0)), Some(Lsn(10)));
        assert_eq!(gate2.required_snapshot_lsn(0, Lsn(10)), None);
    }

    #[test]
    fn entry_count_returns_to_zero_after_low_water_passes_on_direct_and_backup_replica() {
        use crate::config::Config;
        use crate::disk::{Boot, DiskDone, Found};
        use crate::message::{Body, Message};
        use crate::replica::Replica;
        use zr_wal::SuperblockState;
        use zr_wal::batch::BatchHeader;

        // Direct LowWaterPassed pruning in `ErasureGate::step`.
        let mut gate = ErasureGate::new(1_000).unwrap();
        assert_eq!(gate.schedule(b"direct".to_vec(), pos(10)), Ok(true));
        let mut actions = Vec::new();
        gate.step(0, Lsn(10), Lsn(11), 100, &mut actions);
        assert_eq!(
            actions,
            vec![
                ErasureAction::Tombstone {
                    key_id: b"direct".to_vec(),
                    at: pos(10),
                },
                ErasureAction::Destroy {
                    key_id: b"direct".to_vec(),
                    at: pos(10),
                    reason: DestroyReason::LowWaterPassed,
                },
            ]
        );
        assert_eq!(gate.entries().count(), 0);
        assert!(gate.is_empty());
        assert_eq!(gate.required_snapshot_lsn(0, Lsn(0)), Some(Lsn(10)));

        // Backup `Replica` via `step_replica` after receiving `Body::LowWater`.
        let cluster_id = 0x51a7;
        let cfg = Config::new(cluster_id, 0, 1, 3, 5);
        let h1 = BatchHeader {
            first: Lsn(1),
            count: 1,
            view: 0,
            parent: 0,
            body_len: 0,
            body_crc: 0,
        };
        let boot = Boot {
            superblock: Some(SuperblockState {
                cluster_id,
                view: 0,
                voted_view: 0,
                commit_lsn: Lsn(1),
                commit_chain_hash: h1.hash(),
                ..SuperblockState::default()
            }),
            area: None,
            batches: vec![Found {
                first: 1,
                header: Some(h1),
                intact: true,
                marked: false,
            }],
            repairs: true,
        };
        let mut out = Vec::new();
        let mut backup = Replica::new(cfg, boot, 0, &mut out).unwrap();
        // Enter normal backup mode following primary node 0 in view 0.
        out.clear();
        backup.receive(
            1,
            Message::new(
                cluster_id,
                0,
                0,
                0,
                Body::Commit {
                    commit: 1,
                    commit_mem: 1,
                    head: 1,
                    round: 1,
                },
            ),
            &mut out,
        );
        for item in out.drain(..) {
            if matches!(item, crate::replica::Output::Disk(_)) {
                backup.disk_done(2, DiskDone::Done, &mut Vec::new());
            }
        }
        backup.set_local_replay_floor(Lsn(2));
        backup.receive(
            3,
            Message::new(cluster_id, 0, 0, 0, Body::LowWater { low_water: 2 }),
            &mut out,
        );
        assert_eq!(backup.replay_low_water(), Lsn(2));

        let mut replica_gate = ErasureGate::new(1_000).unwrap();
        assert_eq!(
            replica_gate.schedule_replica(&backup, b"bk".to_vec(), Lsn(1)),
            Ok(true)
        );
        actions.clear();
        replica_gate.step_replica(&backup, 10, &mut actions);
        assert_eq!(
            actions,
            vec![
                ErasureAction::Tombstone {
                    key_id: b"bk".to_vec(),
                    at: pos(1),
                },
                ErasureAction::Destroy {
                    key_id: b"bk".to_vec(),
                    at: pos(1),
                    reason: DestroyReason::LowWaterPassed,
                },
            ]
        );
        assert_eq!(replica_gate.entries().count(), 0);
        assert!(replica_gate.is_empty());
        assert_eq!(replica_gate.required_snapshot_lsn(0, Lsn(0)), Some(Lsn(1)));
    }
}
