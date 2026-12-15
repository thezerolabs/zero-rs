//! Per-[`NamespaceId`] migration freeze lifecycle and cluster-wide monotonic
//! epoch-gated read-only write fencing.
//!
//! Two complementary sans-IO state machines live here:
//!
//! * [`NamespaceFenceTable`] manages per-namespace lifecycle transitions
//!   (`Active -> Frozen -> Dropped`, plus clean rollback `Frozen -> Active`).
//!   Freezing a migrating namespace rejects new mutations and durable timer
//!   commits for that namespace with [`MovedOrFrozen`] during the brief final
//!   WAL delta cutover while every other namespace stays [`NamespaceLifecycleState::Active`]
//!   and completely unaffected.
//! * [`ReadOnlyFence`] implements cluster-wide monotonic epoch-gated hard write
//!   fencing (`fence_read_only(epoch)`). Once fenced, **every** write path —
//!   live client commands, namespace mutations, and background durable timer
//!   commits — is hard-rejected with [`FencedReadOnly`] while reads continue
//!   unimpeded, eliminating split-brain before disaster-recovery promotion.
//! * [`ClusterWriteFence`] combines both fences into a single partition/cell
//!   write admission gate.

use std::collections::BTreeMap;
use std::fmt;

use zr_base::NamespaceId;
use zr_core::{Refusal, RefusalCode};

/// Default client retry hint in milliseconds attached to a [`MovedOrFrozen`]
/// refusal during the brief migration cutover window.
pub const DEFAULT_FROZEN_RETRY_AFTER_MS: u32 = 50;

/// Lifecycle state of a single [`NamespaceId`] on a cluster cell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum NamespaceLifecycleState {
    /// Normal operation: reads, writes, and background durable timer commits
    /// proceed uninterrupted.
    #[default]
    Active,
    /// Frozen for live migration cutover: new writes and background durable
    /// timer commits are refused with [`MovedOrFrozen`], while reads and all
    /// other namespaces continue uninterrupted.
    Frozen {
        /// Source log sequence number at which writes were frozen.
        freeze_lsn: u64,
        /// Optional destination cluster or endpoint hint for client redirection.
        target_hint: Option<String>,
    },
    /// Permanently dropped after migration cutover or deletion: writes, reads,
    /// and timer commits are refused with [`MovedOrFrozen`] and run-file space
    /// is eligible for physical compaction reclamation.
    Dropped,
}

/// Typed refusal returned when a mutation targets a [`NamespaceId`] that is
/// frozen for migration cutover or has already moved/been dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovedOrFrozen {
    /// Namespace that refused the request.
    pub namespace_id: NamespaceId,
    /// Freeze or drop cutover log sequence number (`0` if dropped without a prior freeze LSN).
    pub freeze_lsn: u64,
    /// Optional destination cluster or endpoint hint for client redirection.
    pub target_hint: Option<String>,
}

impl MovedOrFrozen {
    /// Constructs a [`MovedOrFrozen`] refusal for `namespace_id`.
    pub fn new(namespace_id: NamespaceId, freeze_lsn: u64, target_hint: Option<String>) -> Self {
        Self {
            namespace_id,
            freeze_lsn,
            target_hint,
        }
    }

    /// Converts this typed refusal into a canonical [`zr_core::Refusal`] carrying
    /// [`RefusalCode::Moved`] and any non-empty `target_hint` routing address.
    pub fn to_refusal(&self) -> Refusal {
        let mut refusal = Refusal::moved(None, self.to_string());
        refusal.retry_after_ms = DEFAULT_FROZEN_RETRY_AFTER_MS;
        if let Some(hint) = self.target_hint.as_deref()
            && !hint.is_empty()
        {
            refusal = refusal.with_leader_address(hint);
        }
        refusal
    }
}

impl From<MovedOrFrozen> for Refusal {
    fn from(value: MovedOrFrozen) -> Refusal {
        value.to_refusal()
    }
}

impl From<&MovedOrFrozen> for Refusal {
    fn from(value: &MovedOrFrozen) -> Refusal {
        value.to_refusal()
    }
}

impl fmt::Display for MovedOrFrozen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "namespace {} is moved or frozen at lsn {}",
            self.namespace_id, self.freeze_lsn
        )?;
        if let Some(hint) = self.target_hint.as_deref()
            && !hint.is_empty()
        {
            write!(f, " (target: {hint})")?;
        }
        Ok(())
    }
}

impl std::error::Error for MovedOrFrozen {}

/// Errors returned by invalid lifecycle transitions on [`NamespaceFenceTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NamespaceFenceError {
    /// Attempted to freeze a namespace that is already frozen.
    AlreadyFrozen {
        /// Target namespace identifier.
        namespace_id: NamespaceId,
        /// Existing freeze LSN.
        freeze_lsn: u64,
    },
    /// Attempted to freeze or unfreeze a namespace that has already been dropped.
    AlreadyDropped {
        /// Target namespace identifier.
        namespace_id: NamespaceId,
    },
    /// Attempted to unfreeze a namespace that is not currently frozen.
    NotFrozen {
        /// Target namespace identifier.
        namespace_id: NamespaceId,
    },
}

impl fmt::Display for NamespaceFenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NamespaceFenceError::AlreadyFrozen {
                namespace_id,
                freeze_lsn,
            } => write!(
                f,
                "namespace {namespace_id} is already frozen at lsn {freeze_lsn}"
            ),
            NamespaceFenceError::AlreadyDropped { namespace_id } => {
                write!(f, "namespace {namespace_id} is already dropped")
            }
            NamespaceFenceError::NotFrozen { namespace_id } => {
                write!(f, "namespace {namespace_id} is not frozen")
            }
        }
    }
}

impl std::error::Error for NamespaceFenceError {}

/// Internal per-namespace fence entry preserving last known cutover metadata
/// after a namespace transitions to [`NamespaceLifecycleState::Dropped`].
#[derive(Clone, Debug, PartialEq, Eq)]
enum FenceEntry {
    Frozen {
        freeze_lsn: u64,
        target_hint: Option<String>,
    },
    Dropped {
        last_lsn: u64,
        target_hint: Option<String>,
    },
}

/// Sans-IO table tracking per-[`NamespaceId`] freeze and drop lifecycle states.
///
/// Any namespace absent from the table is implicitly
/// [`NamespaceLifecycleState::Active`], so unaffected namespaces incur zero
/// memory overhead and remain completely unblocked during single-namespace
/// live migrations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamespaceFenceTable {
    entries: BTreeMap<NamespaceId, FenceEntry>,
}

impl NamespaceFenceTable {
    /// Creates an empty fence table where all namespaces default to
    /// [`NamespaceLifecycleState::Active`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current [`NamespaceLifecycleState`] of `namespace_id`.
    pub fn state(&self, namespace_id: NamespaceId) -> NamespaceLifecycleState {
        match self.entries.get(&namespace_id) {
            None => NamespaceLifecycleState::Active,
            Some(FenceEntry::Frozen {
                freeze_lsn,
                target_hint,
            }) => NamespaceLifecycleState::Frozen {
                freeze_lsn: *freeze_lsn,
                target_hint: target_hint.clone(),
            },
            Some(FenceEntry::Dropped { .. }) => NamespaceLifecycleState::Dropped,
        }
    }

    /// Returns `true` when `namespace_id` is [`NamespaceLifecycleState::Active`].
    #[inline]
    pub fn is_active(&self, namespace_id: NamespaceId) -> bool {
        !self.entries.contains_key(&namespace_id)
    }

    /// Returns `true` when `namespace_id` is [`NamespaceLifecycleState::Frozen`].
    #[inline]
    pub fn is_frozen(&self, namespace_id: NamespaceId) -> bool {
        matches!(
            self.entries.get(&namespace_id),
            Some(FenceEntry::Frozen { .. })
        )
    }

    /// Returns `true` when `namespace_id` is [`NamespaceLifecycleState::Dropped`].
    #[inline]
    pub fn is_dropped(&self, namespace_id: NamespaceId) -> bool {
        matches!(
            self.entries.get(&namespace_id),
            Some(FenceEntry::Dropped { .. })
        )
    }

    /// Transitions `namespace_id` from `Active` to `Frozen`, causing all new
    /// writes and durable timer commits for `namespace_id` to fail with
    /// [`MovedOrFrozen`] while every other namespace remains `Active`.
    pub fn freeze_namespace(
        &mut self,
        namespace_id: NamespaceId,
        freeze_lsn: u64,
        target_hint: Option<String>,
    ) -> Result<(), NamespaceFenceError> {
        match self.entries.get(&namespace_id) {
            Some(FenceEntry::Frozen {
                freeze_lsn: existing,
                ..
            }) => Err(NamespaceFenceError::AlreadyFrozen {
                namespace_id,
                freeze_lsn: *existing,
            }),
            Some(FenceEntry::Dropped { .. }) => {
                Err(NamespaceFenceError::AlreadyDropped { namespace_id })
            }
            None => {
                self.entries.insert(
                    namespace_id,
                    FenceEntry::Frozen {
                        freeze_lsn,
                        target_hint,
                    },
                );
                Ok(())
            }
        }
    }

    /// Rolls back a [`NamespaceLifecycleState::Frozen`] namespace to
    /// [`NamespaceLifecycleState::Active`] (for example after an aborted
    /// migration).
    pub fn unfreeze_namespace(
        &mut self,
        namespace_id: NamespaceId,
    ) -> Result<(), NamespaceFenceError> {
        match self.entries.get(&namespace_id) {
            Some(FenceEntry::Frozen { .. }) => {
                self.entries.remove(&namespace_id);
                Ok(())
            }
            Some(FenceEntry::Dropped { .. }) => {
                Err(NamespaceFenceError::AlreadyDropped { namespace_id })
            }
            None => Err(NamespaceFenceError::NotFrozen { namespace_id }),
        }
    }

    /// Transitions `namespace_id` to [`NamespaceLifecycleState::Dropped`],
    /// preserving any prior freeze LSN and destination routing hint so late
    /// client requests still receive an actionable [`MovedOrFrozen`] refusal.
    pub fn mark_dropped(&mut self, namespace_id: NamespaceId) {
        let (last_lsn, target_hint) = match self.entries.get(&namespace_id) {
            Some(FenceEntry::Frozen {
                freeze_lsn,
                target_hint,
            }) => (*freeze_lsn, target_hint.clone()),
            Some(FenceEntry::Dropped {
                last_lsn,
                target_hint,
            }) => (*last_lsn, target_hint.clone()),
            None => (0, None),
        };
        self.entries.insert(
            namespace_id,
            FenceEntry::Dropped {
                last_lsn,
                target_hint,
            },
        );
    }

    /// Transitions `namespace_id` to [`NamespaceLifecycleState::Dropped`] with
    /// an explicit drop LSN and optional destination hint.
    pub fn mark_dropped_with_hint(
        &mut self,
        namespace_id: NamespaceId,
        drop_lsn: u64,
        target_hint: Option<String>,
    ) {
        let existing_hint = match self.entries.get(&namespace_id) {
            Some(FenceEntry::Frozen { target_hint: h, .. })
            | Some(FenceEntry::Dropped { target_hint: h, .. }) => h.clone(),
            None => None,
        };
        self.entries.insert(
            namespace_id,
            FenceEntry::Dropped {
                last_lsn: drop_lsn,
                target_hint: target_hint.or(existing_hint),
            },
        );
    }

    /// Clears any `Frozen` or `Dropped` state for `namespace_id` so the cell
    /// can host it as [`NamespaceLifecycleState::Active`] (for example when
    /// importing a namespace onto a cell that previously dropped it).
    pub fn reactivate(&mut self, namespace_id: NamespaceId) {
        self.entries.remove(&namespace_id);
    }

    /// Checks whether a write or durable timer commit targeting `namespace_id`
    /// is permitted, returning [`MovedOrFrozen`] if frozen or dropped.
    pub fn check_write(&self, namespace_id: NamespaceId) -> Result<(), MovedOrFrozen> {
        match self.entries.get(&namespace_id) {
            None => Ok(()),
            Some(FenceEntry::Frozen {
                freeze_lsn,
                target_hint,
            }) => Err(MovedOrFrozen {
                namespace_id,
                freeze_lsn: *freeze_lsn,
                target_hint: target_hint.clone(),
            }),
            Some(FenceEntry::Dropped {
                last_lsn,
                target_hint,
            }) => Err(MovedOrFrozen {
                namespace_id,
                freeze_lsn: *last_lsn,
                target_hint: target_hint.clone(),
            }),
        }
    }

    /// Checks whether a read targeting `namespace_id` is permitted.
    ///
    /// Reads remain allowed while `Active` or `Frozen`, and are refused with
    /// [`MovedOrFrozen`] once the namespace has been [`NamespaceLifecycleState::Dropped`].
    pub fn check_read(&self, namespace_id: NamespaceId) -> Result<(), MovedOrFrozen> {
        match self.entries.get(&namespace_id) {
            None | Some(FenceEntry::Frozen { .. }) => Ok(()),
            Some(FenceEntry::Dropped {
                last_lsn,
                target_hint,
            }) => Err(MovedOrFrozen {
                namespace_id,
                freeze_lsn: *last_lsn,
                target_hint: target_hint.clone(),
            }),
        }
    }

    /// Returns `true` when background durable timers belonging to `namespace_id`
    /// are allowed to fire and commit on this cell.
    #[inline]
    pub fn can_fire_timer(&self, namespace_id: NamespaceId) -> bool {
        self.is_active(namespace_id)
    }

    /// Number of namespaces currently in [`NamespaceLifecycleState::Frozen`].
    pub fn frozen_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e, FenceEntry::Frozen { .. }))
            .count()
    }

    /// Number of namespaces currently in [`NamespaceLifecycleState::Dropped`].
    pub fn dropped_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| matches!(e, FenceEntry::Dropped { .. }))
            .count()
    }

    /// Lists all currently frozen namespaces as `(namespace_id, freeze_lsn, target_hint)`.
    pub fn frozen_namespaces(&self) -> Vec<(NamespaceId, u64, Option<String>)> {
        self.entries
            .iter()
            .filter_map(|(&ns, entry)| match entry {
                FenceEntry::Frozen {
                    freeze_lsn,
                    target_hint,
                } => Some((ns, *freeze_lsn, target_hint.clone())),
                FenceEntry::Dropped { .. } => None,
            })
            .collect()
    }

    /// Lists all currently dropped namespaces in ascending order.
    pub fn dropped_namespaces(&self) -> Vec<NamespaceId> {
        self.entries
            .iter()
            .filter_map(|(&ns, entry)| match entry {
                FenceEntry::Dropped { .. } => Some(ns),
                FenceEntry::Frozen { .. } => None,
            })
            .collect()
    }
}

/// Typed refusal returned when a write path is blocked by a cluster-wide
/// read-only epoch fence ([`ReadOnlyFence`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FencedReadOnly {
    /// Monotonic epoch at which the cluster cell was hard-fenced read-only.
    pub fenced_epoch: u64,
}

impl FencedReadOnly {
    /// Converts this refusal into a [`zr_core::Refusal`] with
    /// [`RefusalCode::Unavailable`].
    pub fn to_refusal(self) -> Refusal {
        Refusal::unavailable(0, self.to_string())
    }
}

impl From<FencedReadOnly> for Refusal {
    fn from(value: FencedReadOnly) -> Refusal {
        value.to_refusal()
    }
}

impl fmt::Display for FencedReadOnly {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "cluster cell is fenced read-only at epoch {}",
            self.fenced_epoch
        )
    }
}

impl std::error::Error for FencedReadOnly {}

/// Error returned when a fence or unfence call supplies a stale epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FenceEpochError {
    /// Requested epoch violates monotonic epoch progression against `current_epoch`.
    StaleEpoch {
        /// Epoch supplied by the caller.
        requested_epoch: u64,
        /// Current monotonic epoch enforced by this cell.
        current_epoch: u64,
    },
}

impl FenceEpochError {
    /// Converts this error into a [`zr_core::Refusal`] with [`RefusalCode::BadMessage`].
    pub fn to_refusal(self) -> Refusal {
        Refusal::new(RefusalCode::BadMessage, self.to_string())
    }
}

impl From<FenceEpochError> for Refusal {
    fn from(value: FenceEpochError) -> Refusal {
        value.to_refusal()
    }
}

impl fmt::Display for FenceEpochError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FenceEpochError::StaleEpoch {
                requested_epoch,
                current_epoch,
            } => write!(
                f,
                "stale fence epoch {requested_epoch}: current monotonic epoch is {current_epoch}"
            ),
        }
    }
}

impl std::error::Error for FenceEpochError {}

/// Classification of write paths gated by [`ReadOnlyFence`] and
/// [`ClusterWriteFence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WritePath {
    /// Live client command write.
    ClientCommand,
    /// Namespace state or administrative mutation.
    NamespaceMutation,
    /// Background durable timer fire / deletion commit.
    TimerCommit,
}

/// Cumulative count of writes hard-blocked while [`ReadOnlyFence`] is active.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadOnlyFenceStats {
    /// Live client commands rejected with [`FencedReadOnly`].
    pub blocked_client_commands: u64,
    /// Namespace mutations rejected with [`FencedReadOnly`].
    pub blocked_namespace_mutations: u64,
    /// Background durable timer commits rejected with [`FencedReadOnly`].
    pub blocked_timer_commits: u64,
}

impl ReadOnlyFenceStats {
    /// Total write attempts blocked across all write paths.
    #[inline]
    pub const fn total_blocked(&self) -> u64 {
        self.blocked_client_commands
            .saturating_add(self.blocked_namespace_mutations)
            .saturating_add(self.blocked_timer_commits)
    }
}

/// Monotonic epoch-gated cluster-wide hard write fence (`fence_read_only(epoch)`).
///
/// Once fenced at `epoch >= current_epoch`, every write path — live client
/// commands, namespace mutations, and background durable timer commits — is
/// hard-rejected with [`FencedReadOnly`] while reads remain allowed. Stale
/// epochs `< current_epoch` are always rejected with [`FenceEpochError::StaleEpoch`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadOnlyFence {
    current_epoch: u64,
    fenced_epoch: Option<u64>,
    stats: ReadOnlyFenceStats,
}

impl ReadOnlyFence {
    /// Creates an unfenced [`ReadOnlyFence`] starting at epoch `0`.
    pub const fn new() -> Self {
        Self {
            current_epoch: 0,
            fenced_epoch: None,
            stats: ReadOnlyFenceStats {
                blocked_client_commands: 0,
                blocked_namespace_mutations: 0,
                blocked_timer_commits: 0,
            },
        }
    }

    /// Creates an unfenced [`ReadOnlyFence`] initialized at `epoch`.
    pub const fn with_epoch(epoch: u64) -> Self {
        Self {
            current_epoch: epoch,
            fenced_epoch: None,
            stats: ReadOnlyFenceStats {
                blocked_client_commands: 0,
                blocked_namespace_mutations: 0,
                blocked_timer_commits: 0,
            },
        }
    }

    /// Reconstructs a [`ReadOnlyFence`] from persisted `(current_epoch, fenced)`
    /// superblock or snapshot metadata.
    pub const fn from_persisted(current_epoch: u64, fenced: bool) -> Self {
        Self::from_parts(
            current_epoch,
            fenced,
            ReadOnlyFenceStats {
                blocked_client_commands: 0,
                blocked_namespace_mutations: 0,
                blocked_timer_commits: 0,
            },
        )
    }

    /// Reconstructs a [`ReadOnlyFence`] from `(current_epoch, fenced, stats)`
    /// published lock-free across threads.
    pub const fn from_parts(current_epoch: u64, fenced: bool, stats: ReadOnlyFenceStats) -> Self {
        Self {
            current_epoch,
            fenced_epoch: if fenced { Some(current_epoch) } else { None },
            stats,
        }
    }

    /// Highest monotonic epoch observed by this fence.
    #[inline]
    pub const fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    /// Epoch at which the cell is currently fenced read-only, or `None` when writable.
    #[inline]
    pub const fn fenced_epoch(&self) -> Option<u64> {
        self.fenced_epoch
    }

    /// Returns `true` while the cluster-wide read-only write fence is active.
    #[inline]
    pub const fn is_fenced(&self) -> bool {
        self.fenced_epoch.is_some()
    }

    /// Reads are always permitted even while hard-fenced read-only.
    #[inline]
    pub const fn allows_read(&self) -> bool {
        true
    }

    /// Cumulative blocked-write counters.
    #[inline]
    pub const fn stats(&self) -> ReadOnlyFenceStats {
        self.stats
    }

    /// Hard-fences this cluster cell into read-only mode at monotonic `epoch`.
    ///
    /// Rejects any stale `epoch < current_epoch` with [`FenceEpochError::StaleEpoch`]
    /// without altering the active fence. Calling again with the same `epoch`
    /// is idempotent; calling with a higher `epoch` monotonically raises the
    /// fenced epoch.
    pub fn fence_read_only(&mut self, epoch: u64) -> Result<u64, FenceEpochError> {
        if epoch < self.current_epoch {
            return Err(FenceEpochError::StaleEpoch {
                requested_epoch: epoch,
                current_epoch: self.current_epoch,
            });
        }
        self.current_epoch = epoch;
        self.fenced_epoch = Some(epoch);
        Ok(epoch)
    }

    /// Advances the cell's monotonic epoch without changing whether the fence
    /// is active (cannot clear an active fence — use [`Self::unfence`] with a
    /// strictly higher epoch).
    pub fn advance_epoch(&mut self, epoch: u64) -> Result<u64, FenceEpochError> {
        if epoch < self.current_epoch {
            return Err(FenceEpochError::StaleEpoch {
                requested_epoch: epoch,
                current_epoch: self.current_epoch,
            });
        }
        self.current_epoch = epoch;
        if let Some(fenced) = self.fenced_epoch.as_mut() {
            *fenced = epoch;
        }
        Ok(epoch)
    }

    /// Clears the read-only fence only when presented with a strictly higher
    /// monotonic epoch (`new_epoch > current_epoch`).
    pub fn unfence(&mut self, new_epoch: u64) -> Result<u64, FenceEpochError> {
        if new_epoch <= self.current_epoch {
            return Err(FenceEpochError::StaleEpoch {
                requested_epoch: new_epoch,
                current_epoch: self.current_epoch,
            });
        }
        self.current_epoch = new_epoch;
        self.fenced_epoch = None;
        Ok(new_epoch)
    }

    /// Non-mutating check of whether writes are currently permitted.
    #[inline]
    pub const fn check_write(&self) -> Result<(), FencedReadOnly> {
        match self.fenced_epoch {
            None => Ok(()),
            Some(fenced_epoch) => Err(FencedReadOnly { fenced_epoch }),
        }
    }

    /// Checks whether a write on `path` is permitted, recording blocked counts
    /// when fenced read-only.
    pub fn check_write_path(&mut self, path: WritePath) -> Result<(), FencedReadOnly> {
        match self.fenced_epoch {
            None => Ok(()),
            Some(fenced_epoch) => {
                match path {
                    WritePath::ClientCommand => {
                        self.stats.blocked_client_commands =
                            self.stats.blocked_client_commands.saturating_add(1);
                    }
                    WritePath::NamespaceMutation => {
                        self.stats.blocked_namespace_mutations =
                            self.stats.blocked_namespace_mutations.saturating_add(1);
                    }
                    WritePath::TimerCommit => {
                        self.stats.blocked_timer_commits =
                            self.stats.blocked_timer_commits.saturating_add(1);
                    }
                }
                Err(FencedReadOnly { fenced_epoch })
            }
        }
    }

    /// Checks live client command write admission.
    #[inline]
    pub fn check_client_command(&mut self) -> Result<(), FencedReadOnly> {
        self.check_write_path(WritePath::ClientCommand)
    }

    /// Checks namespace mutation write admission.
    #[inline]
    pub fn check_namespace_mutation(&mut self) -> Result<(), FencedReadOnly> {
        self.check_write_path(WritePath::NamespaceMutation)
    }

    /// Checks background durable timer commit write admission.
    #[inline]
    pub fn check_timer_commit(&mut self) -> Result<(), FencedReadOnly> {
        self.check_write_path(WritePath::TimerCommit)
    }
}

/// Combined write refusal from either the cluster-wide [`ReadOnlyFence`] or a
/// per-namespace [`NamespaceFenceTable`] entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteFenceRefusal {
    /// Cluster cell is hard-fenced read-only at `fenced_epoch`.
    ReadOnly(FencedReadOnly),
    /// Target namespace is frozen for migration cutover or dropped.
    Namespace(MovedOrFrozen),
}

impl WriteFenceRefusal {
    /// Converts this refusal into a canonical [`zr_core::Refusal`].
    pub fn to_refusal(&self) -> Refusal {
        match self {
            WriteFenceRefusal::ReadOnly(err) => err.to_refusal(),
            WriteFenceRefusal::Namespace(err) => err.to_refusal(),
        }
    }
}

impl From<FencedReadOnly> for WriteFenceRefusal {
    fn from(value: FencedReadOnly) -> Self {
        Self::ReadOnly(value)
    }
}

impl From<MovedOrFrozen> for WriteFenceRefusal {
    fn from(value: MovedOrFrozen) -> Self {
        Self::Namespace(value)
    }
}

impl From<WriteFenceRefusal> for Refusal {
    fn from(value: WriteFenceRefusal) -> Refusal {
        value.to_refusal()
    }
}

impl fmt::Display for WriteFenceRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteFenceRefusal::ReadOnly(err) => write!(f, "{err}"),
            WriteFenceRefusal::Namespace(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for WriteFenceRefusal {}

/// Unified write and read admission fence combining cluster-wide
/// [`ReadOnlyFence`] with per-namespace [`NamespaceFenceTable`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClusterWriteFence {
    read_only: ReadOnlyFence,
    namespaces: NamespaceFenceTable,
}

impl ClusterWriteFence {
    /// Creates a new unfenced [`ClusterWriteFence`] at epoch `0` with all
    /// namespaces active.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new unfenced [`ClusterWriteFence`] starting at `epoch`.
    pub fn with_epoch(epoch: u64) -> Self {
        Self {
            read_only: ReadOnlyFence::with_epoch(epoch),
            namespaces: NamespaceFenceTable::new(),
        }
    }

    /// Read-only access to the cluster-wide [`ReadOnlyFence`].
    #[inline]
    pub const fn read_only(&self) -> &ReadOnlyFence {
        &self.read_only
    }

    /// Mutable access to the cluster-wide [`ReadOnlyFence`].
    #[inline]
    pub fn read_only_mut(&mut self) -> &mut ReadOnlyFence {
        &mut self.read_only
    }

    /// Read-only access to the per-namespace [`NamespaceFenceTable`].
    #[inline]
    pub const fn namespaces(&self) -> &NamespaceFenceTable {
        &self.namespaces
    }

    /// Mutable access to the per-namespace [`NamespaceFenceTable`].
    #[inline]
    pub fn namespaces_mut(&mut self) -> &mut NamespaceFenceTable {
        &mut self.namespaces
    }

    /// Hard-fences all write paths (client commands, namespace mutations, and
    /// background timer commits) into read-only mode at monotonic `epoch`.
    pub fn fence_read_only(&mut self, epoch: u64) -> Result<u64, FenceEpochError> {
        self.read_only.fence_read_only(epoch)
    }

    /// Clears the cluster-wide read-only fence at a strictly higher `new_epoch`.
    pub fn unfence(&mut self, new_epoch: u64) -> Result<u64, FenceEpochError> {
        self.read_only.unfence(new_epoch)
    }

    /// Returns `true` if the cluster-wide read-only fence is active.
    #[inline]
    pub const fn is_fenced_read_only(&self) -> bool {
        self.read_only.is_fenced()
    }

    /// Returns the active cluster-wide fenced epoch, if fenced.
    #[inline]
    pub const fn fenced_epoch(&self) -> Option<u64> {
        self.read_only.fenced_epoch()
    }

    /// Freezes `namespace_id` for live migration cutover at `freeze_lsn`.
    pub fn freeze_namespace(
        &mut self,
        namespace_id: NamespaceId,
        freeze_lsn: u64,
        target_hint: Option<String>,
    ) -> Result<(), NamespaceFenceError> {
        self.namespaces
            .freeze_namespace(namespace_id, freeze_lsn, target_hint)
    }

    /// Unfreezes `namespace_id` back to [`NamespaceLifecycleState::Active`].
    pub fn unfreeze_namespace(
        &mut self,
        namespace_id: NamespaceId,
    ) -> Result<(), NamespaceFenceError> {
        self.namespaces.unfreeze_namespace(namespace_id)
    }

    /// Marks `namespace_id` as permanently [`NamespaceLifecycleState::Dropped`].
    pub fn mark_dropped(&mut self, namespace_id: NamespaceId) {
        self.namespaces.mark_dropped(namespace_id);
    }

    /// Marks `namespace_id` as [`NamespaceLifecycleState::Dropped`] with an
    /// explicit drop LSN and optional destination hint.
    pub fn mark_dropped_with_hint(
        &mut self,
        namespace_id: NamespaceId,
        drop_lsn: u64,
        target_hint: Option<String>,
    ) {
        self.namespaces
            .mark_dropped_with_hint(namespace_id, drop_lsn, target_hint);
    }

    /// Returns the lifecycle state of `namespace_id`.
    pub fn namespace_state(&self, namespace_id: NamespaceId) -> NamespaceLifecycleState {
        self.namespaces.state(namespace_id)
    }

    /// Validates a write on `path` targeting `namespace_id`.
    ///
    /// Cluster-wide [`ReadOnlyFence`] is enforced first so a partitioned
    /// primary can never mutate state or commit timers under any namespace.
    pub fn check_write(
        &mut self,
        namespace_id: NamespaceId,
        path: WritePath,
    ) -> Result<(), WriteFenceRefusal> {
        self.read_only.check_write_path(path)?;
        self.namespaces.check_write(namespace_id)?;
        Ok(())
    }

    /// Validates a live client command write targeting `namespace_id`.
    pub fn check_client_command(
        &mut self,
        namespace_id: NamespaceId,
    ) -> Result<(), WriteFenceRefusal> {
        self.check_write(namespace_id, WritePath::ClientCommand)
    }

    /// Validates a namespace mutation targeting `namespace_id`.
    pub fn check_namespace_mutation(
        &mut self,
        namespace_id: NamespaceId,
    ) -> Result<(), WriteFenceRefusal> {
        self.check_write(namespace_id, WritePath::NamespaceMutation)
    }

    /// Validates a background durable timer commit targeting `namespace_id`.
    pub fn check_timer_commit(
        &mut self,
        namespace_id: NamespaceId,
    ) -> Result<(), WriteFenceRefusal> {
        self.check_write(namespace_id, WritePath::TimerCommit)
    }

    /// Validates a read targeting `namespace_id`.
    ///
    /// Reads stay allowed even while the cluster-wide read-only fence is active
    /// and while `namespace_id` is frozen; only dropped namespaces are refused.
    pub fn check_read(&self, namespace_id: NamespaceId) -> Result<(), MovedOrFrozen> {
        self.namespaces.check_read(namespace_id)
    }

    /// Returns `true` if background durable timers for `namespace_id` may fire
    /// (neither cluster-fenced read-only nor namespace-frozen/dropped).
    #[inline]
    pub fn can_fire_timer(&self, namespace_id: NamespaceId) -> bool {
        !self.read_only.is_fenced() && self.namespaces.can_fire_timer(namespace_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_freeze_unfreeze_and_drop_isolate_single_namespace() {
        let mut table = NamespaceFenceTable::new();
        let ns_mig = NamespaceId::new(42);
        let ns_other = NamespaceId::new(99);

        assert_eq!(table.state(ns_mig), NamespaceLifecycleState::Active);
        assert!(table.check_write(ns_mig).is_ok());
        assert!(table.can_fire_timer(ns_mig));

        table
            .freeze_namespace(ns_mig, 500, Some("cell-b:7070".to_string()))
            .unwrap();
        assert_eq!(
            table.state(ns_mig),
            NamespaceLifecycleState::Frozen {
                freeze_lsn: 500,
                target_hint: Some("cell-b:7070".to_string()),
            }
        );
        assert!(!table.can_fire_timer(ns_mig));
        assert!(table.check_read(ns_mig).is_ok());

        let err = table.check_write(ns_mig).unwrap_err();
        assert_eq!(err.namespace_id, ns_mig);
        assert_eq!(err.freeze_lsn, 500);
        assert_eq!(err.target_hint.as_deref(), Some("cell-b:7070"));
        let refusal: Refusal = err.into();
        assert_eq!(refusal.code, RefusalCode::Moved);
        assert_eq!(
            refusal.route.as_deref().and_then(|r| r.address.as_deref()),
            Some("cell-b:7070")
        );

        // Neighboring namespace remains completely active and unaffected.
        assert_eq!(table.state(ns_other), NamespaceLifecycleState::Active);
        assert!(table.check_write(ns_other).is_ok());
        assert!(table.can_fire_timer(ns_other));

        // Rollback via unfreeze restores Active state.
        table.unfreeze_namespace(ns_mig).unwrap();
        assert!(table.check_write(ns_mig).is_ok());
        assert!(table.can_fire_timer(ns_mig));

        // Re-freeze then mark dropped preserves target hint for late clients.
        table
            .freeze_namespace(ns_mig, 700, Some("cell-b:7070".to_string()))
            .unwrap();
        table.mark_dropped(ns_mig);
        assert_eq!(table.state(ns_mig), NamespaceLifecycleState::Dropped);
        let dropped_err = table.check_write(ns_mig).unwrap_err();
        assert_eq!(dropped_err.freeze_lsn, 700);
        assert_eq!(dropped_err.target_hint.as_deref(), Some("cell-b:7070"));
        assert!(table.check_read(ns_mig).is_err());
        assert!(matches!(
            table.unfreeze_namespace(ns_mig),
            Err(NamespaceFenceError::AlreadyDropped { .. })
        ));
    }

    #[test]
    fn read_only_fence_enforces_monotonic_epochs_and_blocks_all_write_paths() {
        let mut fence = ClusterWriteFence::with_epoch(3);
        let ns = NamespaceId::new(1);

        assert!(fence.check_client_command(ns).is_ok());
        assert!(fence.check_timer_commit(ns).is_ok());
        assert!(fence.can_fire_timer(ns));

        // Stale epoch below current epoch 3 is rejected.
        assert_eq!(
            fence.fence_read_only(2),
            Err(FenceEpochError::StaleEpoch {
                requested_epoch: 2,
                current_epoch: 3,
            })
        );
        assert!(!fence.is_fenced_read_only());

        // Fence at epoch 5 blocks client commands, namespace mutations, AND timers.
        assert_eq!(fence.fence_read_only(5), Ok(5));
        assert!(fence.is_fenced_read_only());
        assert_eq!(fence.fenced_epoch(), Some(5));
        assert!(!fence.can_fire_timer(ns));

        assert_eq!(
            fence.check_client_command(ns),
            Err(WriteFenceRefusal::ReadOnly(FencedReadOnly {
                fenced_epoch: 5
            }))
        );
        assert_eq!(
            fence.check_namespace_mutation(ns),
            Err(WriteFenceRefusal::ReadOnly(FencedReadOnly {
                fenced_epoch: 5
            }))
        );
        assert_eq!(
            fence.check_timer_commit(ns),
            Err(WriteFenceRefusal::ReadOnly(FencedReadOnly {
                fenced_epoch: 5
            }))
        );

        // Reads continue uninterrupted while fenced.
        assert!(fence.check_read(ns).is_ok());

        // Stale lower-epoch fence and unfence calls are rejected.
        assert_eq!(
            fence.fence_read_only(4),
            Err(FenceEpochError::StaleEpoch {
                requested_epoch: 4,
                current_epoch: 5,
            })
        );
        assert_eq!(
            fence.unfence(5),
            Err(FenceEpochError::StaleEpoch {
                requested_epoch: 5,
                current_epoch: 5,
            })
        );

        let stats = fence.read_only().stats();
        assert_eq!(stats.blocked_client_commands, 1);
        assert_eq!(stats.blocked_namespace_mutations, 1);
        assert_eq!(stats.blocked_timer_commits, 1);
        assert_eq!(stats.total_blocked(), 3);

        // Only a strictly higher epoch unfences.
        assert_eq!(fence.unfence(6), Ok(6));
        assert!(!fence.is_fenced_read_only());
        assert!(fence.check_client_command(ns).is_ok());
        assert!(fence.check_timer_commit(ns).is_ok());
    }
}
